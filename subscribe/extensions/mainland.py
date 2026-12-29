"""Test eligible targets through confirmed mainland entrances before the GitHub fallback."""
from __future__ import annotations

import http.client
import json
import re
import ssl
import tempfile
import time
from collections import Counter, deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from extensions import connection_check as live
from extensions.client_nodes import candidate_probes, core_binary
from extensions.node_dns import host_name, public_ip
from extensions.verified_nodes import node_identity
from logger import logger

# These are concurrency and wall-clock budgets, never per-target path limits.
BATCH_SIZE = 32
PER_EXIT = 2
SOURCE_SECONDS, DISCOVERY_SECONDS = 360, 150
HEALTH_SECONDS, HEALTH_FAILURES = 180, 10
SERVICES = (("api.ip.sb", "/geoip"), ("ipwho.is", "/"), ("ipinfo.io", "/json"))
HINT = re.compile(r"回国|大陆|中国|国内|电信|联通|移动|北京|上海|广东|广州|深圳|江苏|浙江|杭州|"
                  r"🇨🇳|(?:^|[^a-z])(?:cn|china|mainland|chinanet|unicom|cmnet)(?:$|[^a-z])", re.I)
CARRIERS = (
    ("电信", r"电信|telecom|chinanet|as(?:4134|4809)\b"),
    ("联通", r"联通|unicom|as(?:4837|9929)\b"),
    ("移动", r"移动|china mobile|cmnet|as(?:9808|58453)\b"),
)
TRANSIT = {"ss", "ssr", "vmess", "vless", "trojan", "hysteria", "hysteria2", "tuic",
           "anytls", "http", "socks5", "snell", "mieru"}


@dataclass(frozen=True)
class Exit:
    ip: str
    country: str
    carrier: str = ""
    region: str = ""


@dataclass(frozen=True, eq=False)
class Relay:
    node: dict = field(repr=False, compare=False)
    exit: Exit
    seconds: float
    confirmed: float = field(default_factory=time.monotonic, compare=False)


@dataclass(frozen=True)
class Route:
    relay: Relay
    country: str
    seconds: float = 0.0


def _eligible(node, *, target=False):
    kind, host = node.get("type"), str(node.get("server", "")).strip("[]").lower().rstrip(".")
    if kind not in TRANSIT or node.get("dialer-proxy") or not host or (target and node.get("_relay_only")):
        return False
    if not (public_ip(host) or host_name(host)) or "%" in host:
        return False
    if target:
        # Never send cleartext proxy credentials through another subscriber's exit.
        tls = node.get("tls") is True and not node.get("skip-cert-verify")
        if kind in {"http", "socks5"} and (node.get("username") or node.get("password")) and not tls:
            return False
        if kind in {"vless", "trojan", "hysteria", "hysteria2", "tuic", "anytls"} and node.get("skip-cert-verify"):
            return False
        if kind == "vless" and not tls and not node.get("reality-opts"):
            return False
        if kind in {"ss", "ssr"} and str(node.get("cipher", "")).lower() in {"", "none", "plain"}:
            return False
    return True


def _parse_exit(data):
    from location import ISO_TO_CHINESE, is_cdn_label

    if not isinstance(data, dict) or data.get("success") is False or data.get("error"):
        return None
    address = public_ip(data.get("ip"))
    code = str(data.get("country_code") or data.get("country") or "").upper()
    if not address or code not in ISO_TO_CHINESE:
        return None
    connection = data.get("connection") or {}
    if not isinstance(connection, dict):
        return None
    org = " ".join(str(x.get(k, "")) for x in (data, connection)
                   for k in ("isp", "org", "organization", "asn_organization"))
    if is_cdn_label(org):
        return None
    org += " AS" + str(data.get("asn") or connection.get("asn") or "").upper().removeprefix("AS")
    carrier = next((name for name, pattern in CARRIERS if re.search(pattern, org, re.I)), "")
    region = str(data.get("region") or "").strip().casefold()[:64]
    return Exit(address, code, carrier, region)


def _lookup(port, context, service):
    host, path = service
    conn = http.client.HTTPSConnection("127.0.0.1", port, timeout=5, context=context)
    try:
        conn.set_tunnel(host, 443)
        conn.request("GET", path, headers={"Host": host, "Connection": "close", "Accept": "application/json",
                                           "User-Agent": "Aggregator/Refresh"})
        with conn.getresponse() as response:
            if response.status != 200:
                return None
            raw = response.read(16385)
            return _parse_exit(json.loads(raw)) if len(raw) <= 16384 else None
    except (OSError, ValueError, http.client.HTTPException):
        return None
    finally:
        conn.close()


def _confirm(port, context, deadline):
    """Two distinct TLS services must observe the same mainland public IP."""
    first = None
    for service in SERVICES:
        if time.monotonic() >= deadline:
            break
        info = _lookup(port, context, service)
        if not info:
            continue
        if info.country != "CN":
            break
        if first:
            if first.ip != info.ip:
                break
            return Exit(info.ip, "CN", first.carrier or info.carrier, first.region or info.region)
        first = info
    return None


def _target(port, context, deadline, relay):
    if not live._https_204(port, live.TEST_URL, 7, context):
        return None
    for service in SERVICES:
        if time.monotonic() >= deadline:
            break
        info = _lookup(port, context, service)
        if info:
            return info if info.ip != relay.exit.ip and info.country != "CN" else None
    return None


def _batch(entries, deadline):
    """Return (exit, elapsed) per listener. The only dialer links live in a private temp dir."""
    probes = candidate_probes([node for node, _ in entries])
    hops = {}
    for probe, (_, relay) in zip(probes, entries, strict=True):
        probe.pop("dialer-proxy", None)
        if relay:
            if relay not in hops:
                hop = candidate_probes([relay.node])[0]
                hop.pop("dialer-proxy", None)
                hop["name"] = f"cn-hop-{len(hops)}"
                hops[relay] = hop
            probe["dialer-proxy"] = hops[relay]["name"]

    context = ssl.create_default_context()

    def check(item):
        port, (_, relay) = item
        started = time.monotonic()
        if started >= deadline:
            return None, 0
        try:
            result = _target(port, context, deadline, relay) if relay else _confirm(port, context, deadline)
            return result, time.monotonic() - started
        except Exception:
            return None, time.monotonic() - started

    with tempfile.TemporaryDirectory(prefix="cn-recheck-") as tmp:
        folder = Path(tmp)
        with live.listeners(probes, folder, core_binary(folder), hops=hops.values()) as (ports, proc):
            with ThreadPoolExecutor(max_workers=min(BATCH_SIZE if hops else 16, len(entries))) as pool:
                results = list(pool.map(check, zip(ports, entries, strict=True)))
            if proc.poll() is not None:
                raise RuntimeError("临时复测内核已退出")
            return results


def _prioritize(nodes):
    """The CN-only mmdb and original names only affect order, never acceptance."""
    hinted, other = [], []
    reader = None
    try:
        import maxminddb
        reader = maxminddb.open_database(str(Path(__file__).resolve().parents[2] / "clash/Country.mmdb"))
    except (OSError, ImportError, ValueError, RuntimeError):
        pass
    try:
        for node in nodes:
            if not _eligible(node):
                continue
            hint = HINT.search(str(node.get("name", "")))
            if not hint and reader:
                try:
                    record = reader.get(str(node["server"]).strip("[]")) or {}
                    hint = record.get("country", {}).get("iso_code") == "CN"
                except (TypeError, ValueError):
                    pass
            (hinted if hint else other).append(node)
    finally:
        if reader:
            reader.close()
    return hinted + other


def discover(pool, stats, *, deadline=float("inf")):
    """Retain distinct entrances, even when two of them share an outbound IP."""
    dedicated = [n for n in pool if n.get("_relay_only") and _eligible(n)]
    ordinary = _prioritize([n for n in pool if not n.get("_relay_only")])
    seen, relays = set(), []
    stats["候选总数"] = len(dedicated) + len(ordinary)
    for candidates, budget in ((dedicated, SOURCE_SECONDS), (ordinary, DISCOVERY_SECONDS)):
        end = min(deadline, time.monotonic() + budget)
        for start in range(0, len(candidates), 48):
            if time.monotonic() >= end:
                break
            batch = []
            for node in candidates[start:start + 48]:
                key = node_identity(node)
                if key not in seen:
                    seen.add(key)
                    batch.append(node)
            if not batch:
                continue
            try:
                results = _batch([(node, None) for node in batch], end)
            except Exception as exc:
                logger.warning("跳过异常入口批次（%s），继续其他批次", type(exc).__name__)
                stats["异常出口批次"] += 1
                continue
            for node, (info, seconds) in zip(batch, results, strict=True):
                stats["已查出口"] += int(bool(seconds))
                if node.get("_relay_only") and seconds:
                    stats["专用源已查"] += 1
                if info and info.country == "CN":
                    relays.append(Relay(node, info, seconds))
    stats["专用源独立出口"] = len({r.exit.ip for r in relays if r.node.get("_relay_only")})
    stats["未查出口"] = stats["候选总数"] - stats["已查出口"]
    return sorted(relays, key=lambda r: r.seconds)


@dataclass
class Selection:
    # Only the verified targets enter the converter. All route metadata stays in memory.
    routes: dict[str, Route] = field(default_factory=dict)
    excluded: set[str] = field(default_factory=set)
    exhausted: set[str] = field(default_factory=set)
    stats: Counter = field(default_factory=Counter)


def _health(check, deadline, stats):
    """One short-lived network failure must not permanently evict an entrance."""
    pending = list(check)
    for attempt in range(2):
        if not pending or time.monotonic() >= deadline:
            break
        results = _batch([(r.node, None) for r in pending], deadline)
        failed = [r for r, (info, _) in zip(pending, results, strict=True)
                  if not info or info.country != "CN" or info.ip != r.exit.ip]
        if attempt:
            stats["二次确认恢复"] += len(pending) - len(failed)
        pending = failed
    return set(pending)


def _recover(targets, relays, stats, deadline, *, exhausted=None, attempted=None):
    """Round-robin across targets. A failure uses one entrance, a success finishes the target."""
    active = list(relays)
    attempted = attempted if attempted is not None else set()
    pending = deque((n, set()) for n in targets)
    load, failures = Counter(), Counter()
    confirmed = {r: r.confirmed for r in active}
    passed = []
    batches = 0
    while pending and active and time.monotonic() < deadline:
        now = time.monotonic()
        stale = [r for r in active if failures[r] >= HEALTH_FAILURES or now - confirmed[r] >= HEALTH_SECONDS]
        if stale:
            try:
                invalid = _health(stale, deadline, stats)
            except Exception as exc:
                logger.warning("入口健康检查中断（%s），保留已验证结果", type(exc).__name__)
                stats["健康检查中断"] += 1
                break
            active = [r for r in active if r not in invalid]
            stats["失效退出"] += len(invalid)
            for relay in stale:
                confirmed[relay] = time.monotonic()
                failures[relay] = 0
            if not active or time.monotonic() >= deadline:
                break

        entries, attempts, assigned = [], [], Counter()
        capacity = min(BATCH_SIZE, PER_EXIT * len({r.exit.ip for r in active}))
        for _ in range(len(pending)):
            if len(entries) >= capacity:
                break
            node, used = pending.popleft()
            choices = [r for r in active if r not in used and live._endpoint(r.node) != live._endpoint(node)]
            if not choices:
                continue
            available = [r for r in choices if assigned[r.exit.ip] < PER_EXIT]
            if not available:
                pending.append((node, used))
                continue
            carriers = {r.exit.carrier for r in used}
            regions = {r.exit.region for r in used}
            ips = {r.exit.ip for r in used}

            def priority(r):
                e = r.exit
                return (e.ip in ips, bool(used) and (not e.carrier or e.carrier in carriers),
                        bool(used) and (not e.region or e.region in regions),
                        assigned[e.ip], load[r], failures[r], r.seconds)

            relay = min(available, key=priority)
            entries.append((node, relay))
            attempts.append(used)
            assigned[relay.exit.ip] += 1
        if not entries:
            break
        try:
            results = _batch(entries, deadline)
        except Exception as exc:
            # A broken local core or listener is not a negative observation.
            logger.warning("本地链路测试中断（%s），已通过的节点继续发布", type(exc).__name__)
            stats["批次中断"] += 1
            break
        batches += 1
        for (node, relay), used, (info, seconds) in zip(entries, attempts, results, strict=True):
            if not seconds:
                continue
            load[relay] += 1
            stats["链路尝试"] += 1
            if not used:
                attempted.add(node_identity(node))
                stats["实际首测节点"] = len(attempted)
            if info and info.country != "CN" and info.ip != relay.exit.ip:
                failures[relay] = 0
                passed.append((node, Route(relay, info.country, seconds)))
                stats["换入口后通过"] += int(bool(used))
            else:
                failures[relay] += 1
                used.add(relay)
                if len(used) == len(relays):
                    if exhausted is not None:
                        exhausted.add(node_identity(node))
                elif any(r not in used for r in active):
                    pending.append((node, used))
        if batches % 20 == 0:
            logger.info("大陆首测：已测 %d/%d，已通 %d，入口可用 %d，累计链路 %d",
                        stats["实际首测节点"], len(targets), len(passed), len(active), stats["链路尝试"])
    stats["启用过的入口"] += len(load)
    stats["成功转发的入口"] += len({route.relay for _, route in passed})
    return passed


def screen(pool, candidates, deadline):
    """Use all confirmed entrances, with no per-node limit and no premature sufficiency cutoff."""
    selection = Selection()
    stats = selection.stats
    stats.update(dict.fromkeys(("大陆入口", "大陆独立出口", "实际首测节点", "链路尝试", "启用过的入口",
                               "成功转发的入口", "换入口后通过", "失效退出", "二次确认恢复", "补入新入口"), 0))
    stats["候选节点"] = len(candidates)
    if time.monotonic() >= deadline:
        stats["时间不足未测"] = len(candidates)
        return selection
    try:
        relays = discover(pool, stats, deadline=deadline)
        selection.excluded = {node_identity(r.node) for r in relays}
        targets = [n for n in candidates if node_identity(n) not in selection.excluded and _eligible(n, target=True)]
        stats["可经大陆测试"] = len(targets)
        attempted = set()
        if relays and targets:
            passed = _recover(targets, relays, stats, deadline, exhausted=selection.exhausted, attempted=attempted)
            selection.routes = {node_identity(n): route for n, route in passed}
            # If the original pool went offline, revalidate previously unavailable
            # dedicated entries once. Never repeat a winning target or a tried pair.
            if stats["失效退出"] == len(relays) and time.monotonic() < deadline:
                pending = [n for n in targets if node_identity(n) not in selection.routes]
                reserve = [n for n in pool if n.get("_relay_only") and node_identity(n) not in selection.excluded]
                if pending and reserve:
                    audit = Counter()
                    fresh = discover(reserve, audit, deadline=deadline)
                    stats["备用入口复核"] = audit["已查出口"]
                    stats["补入新入口"] = len(fresh)
                    if fresh:
                        relays.extend(fresh)
                        selection.excluded.update(node_identity(r.node) for r in fresh)
                        exhausted = set()
                        more = _recover(pending, fresh, stats, deadline, exhausted=exhausted, attempted=attempted)
                        selection.routes.update({node_identity(n): route for n, route in more})
                        selection.exhausted.intersection_update(exhausted)
        stats["大陆入口"] = len(relays)
        stats["大陆独立出口"] = len({r.exit.ip for r in relays})
        for name, _ in CARRIERS:
            stats["独立出口 " + name] = len({r.exit.ip for r in relays if r.exit.carrier == name})
    except Exception as exc:
        logger.warning("大陆首测异常（%s），继续 GitHub 检测", type(exc).__name__)
        stats["首测异常"] += 1
    stats["大陆验证通过"] = len(selection.routes)
    stats["其中专用源通过"] = sum(bool(r.relay.node.get("_relay_only")) for r in selection.routes.values())
    stats["全部入口均未通"] = len(selection.exhausted)
    stats["未测完"] = stats["可经大陆测试"] - len(selection.exhausted) - len(selection.routes)
    stats["未完成首条路径"] = stats["可经大陆测试"] - stats["实际首测节点"]
    return selection
