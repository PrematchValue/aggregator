"""Optional second vantage point for Refresh. No relay configuration is persisted."""
from __future__ import annotations

import http.client
import json
import re
import ssl
import tempfile
import time
from collections import Counter, defaultdict, deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from extensions import connection_check as live
from extensions.client_nodes import candidate_probes, core_binary
from extensions.geo_labels import label_groups
from extensions.node_dns import host_name, public_ip
from extensions.verified_nodes import node_identity
from logger import logger

MAX_ACTIVE = 6
MAX_PATHS = 3
SOURCE_SECONDS = 90
DISCOVERY_SECONDS, RECOVERY_SECONDS, FINAL_SECONDS = 240, 720, 240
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


@dataclass(frozen=True)
class Relay:
    node: dict = field(repr=False, compare=False)
    exit: Exit
    seconds: float
    confirmed: float = field(default_factory=time.monotonic, compare=False)


@dataclass(frozen=True)
class Route:
    relay: Relay
    country: str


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
            if relay.exit.ip not in hops:
                hop = candidate_probes([relay.node])[0]
                hop.pop("dialer-proxy", None)
                hop["name"] = f"cn-hop-{len(hops)}"
                hops[relay.exit.ip] = hop
            probe["dialer-proxy"] = hops[relay.exit.ip]["name"]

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
            with ThreadPoolExecutor(max_workers=12 if not hops else min(12, 2 * len(hops))) as pool:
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


def discover(pool, stats):
    # Time spent on a slow external feed must not eat the original discovery budget.
    dedicated = [n for n in pool if n.get("_relay_only") and _eligible(n)]
    ordinary = _prioritize([n for n in pool if not n.get("_relay_only")])
    unique = {}
    stats["候选总数"] = len(dedicated) + len(ordinary)
    stats["专用源已查"] = 0
    for candidates, budget in ((dedicated, SOURCE_SECONDS), (ordinary, DISCOVERY_SECONDS)):
        deadline = time.monotonic() + budget
        for start in range(0, len(candidates), 48):
            if time.monotonic() >= deadline:
                break
            if len(unique) >= 12 and len({r.exit.carrier for r in unique.values()} - {""}) >= 3:
                break
            batch = candidates[start:start + 48]
            try:
                results = _batch([(node, None) for node in batch], deadline)
            except Exception as exc:
                logger.warning("跳过异常出口批次（%s），保留已确认结果", type(exc).__name__)
                stats["异常出口批次"] += 1
                break
            for node, (info, seconds) in zip(batch, results, strict=True):
                stats["已查出口"] += int(bool(seconds))
                if node.get("_relay_only") and seconds:
                    stats["专用源已查"] += 1
                if info and info.country == "CN":
                    stats["双重确认大陆"] += 1
                    if info.ip not in unique or seconds < unique[info.ip].seconds:
                        unique[info.ip] = Relay(node, info, seconds)
    stats["专用源独立出口"] = sum(bool(r.node.get("_relay_only")) for r in unique.values())
    stats["未查出口"] = stats["候选总数"] - stats["已查出口"]
    return list(unique.values())


def _pick(relays, used, load):
    """Prefer new carriers, then provinces, with a balanced load and fast stable exits."""
    carriers = {r.exit.carrier for r in used}
    regions = {r.exit.region for r in used}

    def rank(r):
        e = r.exit
        return (not e.carrier or e.carrier in carriers, not e.region or e.region in regions,
                load[e.ip], r.seconds)
    return min(relays, key=rank)


def _recover(targets, relays, stats, deadline):
    active, spare = [], list(relays)
    pending = deque((node, []) for node in targets)
    load, failures = Counter(), Counter()
    passed = []
    confirmed = {r: r.confirmed for r in relays}
    while pending and (active or spare) and time.monotonic() < deadline:
        while spare and len(active) < MAX_ACTIVE:
            relay = _pick(spare, active, load)
            active.append(relay)
            spare.remove(relay)
        # Discovery can take minutes. Check older or persistently failing
        # exits independently, without asking any mainland hop to reach Google.
        check = [r for r in active if failures[r] >= 4 or time.monotonic() - confirmed[r] > 90]
        if check:
            health = _batch([(r.node, None) for r in check], deadline)
            for relay, (info, _) in zip(check, health, strict=True):
                confirmed[relay] = time.monotonic()
                if not info or info.ip != relay.exit.ip or info.country != "CN":
                    active.remove(relay)
                    stats["失效退出"] += 1
                elif failures[relay] >= 4 and spare:
                    active.remove(relay)
                    spare.append(relay)
                    stats["备用轮换"] += 1
                failures[relay] = 0
            continue
        entries, attempted = [], []
        assigned = Counter()
        for _ in range(len(pending)):
            if len(entries) >= 4 * len(active):
                break
            node, used = pending.popleft()
            choices = [r for r in active if r not in used and live._endpoint(node) != live._endpoint(r.node)]
            available = [r for r in choices if assigned[r.exit.ip] < 4]
            if available:
                relay = (_pick(available, used, load) if used else
                         min(available, key=lambda r: (load[r.exit.ip], r.seconds)))
                entries.append((node, relay))
                attempted.append(used)
                assigned[relay.exit.ip] += 1
                load[relay.exit.ip] += 1
            elif choices:
                pending.append((node, used))
        if not entries:
            break
        results = _batch(entries, deadline)
        for (node, relay), used, (info, seconds) in zip(entries, attempted, results, strict=True):
            if not seconds:
                continue
            stats["链路尝试"] += 1
            if not used:
                stats["实际复测节点"] += 1
                stats["复测 " + node["type"]] += 1
            if info:
                failures[relay] = 0
                passed.append((node, Route(relay, info.country)))
                stats["通过 " + node["type"]] += 1
            else:
                failures[relay] += 1
                if len(used) + 1 < MAX_PATHS:
                    pending.append((node, [*used, relay]))
    stats["启用过的出口"] = len(load)
    stats["成功转发的出口"] = len({r.relay for _, r in passed})
    stats["未完成首条路径"] = len(targets) - stats["实际复测节点"]
    return passed


def recover(pool, remaining, existing, *, sample=(), confirmed=None):
    """Recover only explicit failures. Return clean targets and a separate in-memory route table."""
    stats = Counter({"两轮未通过": len(remaining), "大陆独立出口": 0, "实际复测节点": 0,
                     "新增": 0, "其中专用源找回": 0})
    try:
        targets = [n for n in remaining if _eligible(n, target=True)]
        stats["可安全复测"] = len(targets)
        if not targets and not sample:
            return [], {}, stats
        relays = discover(pool, stats)
        stats["大陆独立出口"] = len(relays)
        stats["最多同时使用"] = min(len(relays), MAX_ACTIVE)
        stats["备用出口"] = max(0, len(relays) - MAX_ACTIVE)
        for name, _ in CARRIERS:
            stats["独立出口 " + name] = sum(r.exit.carrier == name for r in relays)
        if not relays:
            return [], {}, stats
        relay_servers = {live._endpoint(r.node) for r in relays}
        targets = [n for n in targets if live._endpoint(n) not in relay_servers]
        passed = _recover(targets, relays, stats, time.monotonic() + RECOVERY_SECONDS)
        grouped, routes = defaultdict(list), {}
        for node, route in passed:
            grouped[route.country].append(node)
            routes[node_identity(node)] = route
        additions = label_groups(grouped, existing)
        by_name = {node["name"]: routes[node_identity(node)] for node in additions}
        stats["新增"] = len(additions)
        stats["其中专用源找回"] = sum(bool(route.relay.node.get("_relay_only")) for route in by_name.values())
        # An optional small sample of already-live public endpoints is evidence only.
        # It never replaces successful nodes or consumes the recovery budget.
        if sample and confirmed is not None:
            try:
                candidates = [n for n in sample if _eligible(n, target=True)
                              and live._endpoint(n) not in relay_servers][:12]
                audit = Counter()
                checked = _recover(candidates, relays, audit, time.monotonic() + 45)
                confirmed.update(node_identity(n) for n, _ in checked)
                stats["已通节点大陆抽测"] = audit["实际复测节点"]
                stats["抽测通过"] = len(checked)
            except Exception:
                stats["抽测异常跳过"] = 1
        return additions, by_name, stats
    except Exception as exc:
        logger.warning("大陆出口复测跳过（%s），保留原流程结果", type(exc).__name__)
        stats["复测异常跳过"] = 1
        return [], {}, stats


def recheck(nodes, routes, deadline):
    """After conversion require the same hop, same final country and a fresh TLS 204."""
    results = [live.FAILED] * len(nodes)
    try:
        for start in range(0, len(nodes), 24):
            if time.monotonic() >= deadline:
                break
            batch = nodes[start:start + 24]
            hops = [routes[node["name"]].relay for node in batch]
            distinct = list(dict.fromkeys(hops))
            health = _batch([(r.node, None) for r in distinct], deadline)
            valid = {r for r, (info, _) in zip(distinct, health, strict=True)
                     if info and info.country == "CN" and info.ip == r.exit.ip}
            indices = [i for i, n in enumerate(batch) if hops[i] in valid and _eligible(n, target=True)]
            if not indices:
                continue
            checked = _batch([(batch[i], hops[i]) for i in indices], deadline)
            for i, (info, _) in zip(indices, checked, strict=True):
                if info and info.country == routes[batch[i]["name"]].country:
                    results[start + i] = live.FIRST
    except Exception as exc:
        logger.warning("大陆新增节点发布前复测中止（%s），其余订阅检查继续", type(exc).__name__)
    return results
