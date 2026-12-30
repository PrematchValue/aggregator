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
COOLDOWN = (60, 180, 300)
REFILL_SECONDS, EMPTY_ROUNDS = 300, 3
UNKNOWN = object()  # No reliable observation from the test infrastructure.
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
            if response.status in (403, 429) or response.status >= 500:
                return UNKNOWN
            if response.status != 200:
                return None
            raw = response.read(16385)
            if len(raw) > 16384:
                return None
            data = json.loads(raw)
            if isinstance(data, dict) and (data.get("error") or data.get("success") is False):
                return UNKNOWN
            return _parse_exit(data)
    except json.JSONDecodeError:
        return UNKNOWN
    except (OSError, ValueError, http.client.HTTPException):
        return None
    finally:
        conn.close()


def _confirm(port, context, deadline):
    """Two distinct TLS services must observe the same mainland public IP."""
    first, uncertain = None, False
    for service in SERVICES:
        if time.monotonic() >= deadline:
            break
        info = _lookup(port, context, service)
        if info is UNKNOWN:
            uncertain = True
            continue
        if not info:
            continue
        if info.country != "CN":
            return None
        if first:
            if first.ip != info.ip:
                return None
            return Exit(info.ip, "CN", first.carrier or info.carrier, first.region or info.region)
        first = info
    return UNKNOWN if uncertain else None


def _target(port, context, deadline, relay):
    if not live._https_204(port, live.TEST_URL, 7, context):
        return None
    for service in SERVICES:
        if time.monotonic() >= deadline:
            break
        info = _lookup(port, context, service)
        if info is not UNKNOWN and info:
            return info if info.ip != relay.exit.ip and info.country != "CN" else None
    return UNKNOWN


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
            end = time.monotonic()
            if result is None and end >= deadline:
                result = UNKNOWN
            return result, end - started
        except Exception:
            return UNKNOWN, time.monotonic() - started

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
                if info is UNKNOWN:
                    stats["入口核验异常"] += 1
                elif info and info.country == "CN":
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


@dataclass
class _Entrance:
    relay: Relay
    load: int = 0
    failures: int = 0
    paused: float | None = None
    retry: int = 0
    inconclusive: bool = False
    # Negative paths since the last independent check need a healthy entrance.
    pending: set[str] = field(default_factory=set)

    def due(self):
        if self.paused is not None:
            return self.paused + COOLDOWN[self.retry]
        if self.failures >= HEALTH_FAILURES:
            return 0
        return self.relay.confirmed + HEALTH_SECONDS


class _Sweep:
    """One run owns the target queues, including while there are no usable entrances."""

    def __init__(self, pool, candidates, relays, selection, refill, clock):
        self.result, self.stats = selection, selection.stats
        self.clock, self.refill = clock, refill
        self.known = {node_identity(r.node): _Entrance(r) for r in relays}
        selection.excluded.update(self.known)
        self.targets = {key: n for n in candidates if _eligible(n, target=True)
                        and (key := node_identity(n)) not in selection.excluded}
        self.stats["可经大陆测试"] = len(self.targets)
        self.first, self.again = deque(self.targets), deque()
        self.used = {key: set() for key in self.targets}
        self.uncertain = set()
        # Only dedicated candidates that never qualified get a second discovery pass.
        # Confirmed entrances (including retired ones) stay in known for the whole run.
        self.reserve = {node_identity(n): n for n in pool if n.get("_relay_only") and _eligible(n)}
        for key in self.known:
            self.reserve.pop(key, None)
        self.fresh = deque()
        self.seen = set(self.known) | self.reserve.keys() | self.targets.keys()
        self.empty = 0
        self.last_gain = clock.monotonic()
        self.next_draw = self.last_gain + REFILL_SECONDS

    def _draw(self, now):
        self.next_draw = now + REFILL_SECONDS
        self.empty += 1
        self.stats["补采轮数"] += 1
        try:
            for node in self.refill():
                key = node_identity(node)
                if key in self.seen or not node.get("_relay_only") or not _eligible(node):
                    continue
                self.seen.add(key)
                self.fresh.append(node)
                self.stats["补采新候选"] += 1
        except Exception as exc:
            self.stats["补采源异常"] += 1
            logger.warning("回国列表补采异常（%s），继续已有入口和冷却复检", type(exc).__name__)
        logger.info("大陆补采第 %d 轮，新增待核验 %d，首测进度 %d/%d",
                    self.stats["补采轮数"], len(self.fresh), self.stats["实际首测节点"], len(self.targets))

    def _verify(self, node, info, seconds, now):
        key = node_identity(node)
        state = self.known.get(key)
        valid = info is not UNKNOWN and info and info.country == "CN"
        if info is UNKNOWN:
            self.stats["入口核验异常"] += 1
        if state is None:
            self.stats["补充核验"] += 1
            if valid:
                self.known[key] = _Entrance(Relay(node, info, seconds, now))
                self.result.excluded.add(key)
                self.stats["补入新入口"] += 1
                self.empty = 0
                self.last_gain = now
            return

        cooling = state.paused is not None
        self.stats["冷却复检" if cooling else "健康检查"] += 1
        stable = valid and info.ip == state.relay.exit.ip
        if not stable:
            self.uncertain.update(state.pending)
        state.pending.clear()
        if stable or (cooling and valid):
            if cooling:
                self.stats["冷却恢复"] += 1
            state.relay = Relay(node, info, seconds, now)
            state.failures, state.paused, state.retry = 0, None, 0
            state.inconclusive = False
        elif not cooling:
            state.paused = now
            self.stats["进入冷却"] += 1
        else:
            state.retry += 1
            state.inconclusive |= info is UNKNOWN
            if state.retry == len(COOLDOWN):
                self.stats["复检未定" if state.inconclusive else "失效退出"] += 1

    def _assign(self, active, queue, capacity):
        """A batch never mixes initial target attempts with retries."""
        assigned, jobs = Counter(), []
        capacity = min(capacity, PER_EXIT * len({s.relay.exit.ip for s in active.values()}))
        for _ in range(len(queue)):
            if len(jobs) >= capacity:
                break
            key = queue.popleft()
            used, node = self.used[key], self.targets[key]
            endpoint = live._endpoint(node)
            choices = [k for k, s in active.items() if k not in used and assigned[s.relay.exit.ip] < PER_EXIT
                       and live._endpoint(s.relay.node) != endpoint]
            if not choices:
                queue.append(key)
                continue
            previous = [self.known[k].relay.exit for k in used]
            ips = {e.ip for e in previous}
            carriers = {e.carrier for e in previous}
            regions = {e.region for e in previous}

            def priority(k):
                state = active[k]
                e = state.relay.exit
                return (e.ip in ips, bool(used) and (not e.carrier or e.carrier in carriers),
                        bool(used) and (not e.region or e.region in regions), assigned[e.ip],
                        state.load, state.failures, state.relay.seconds)

            relay = active[min(choices, key=priority)].relay
            jobs.append((node, relay))
            assigned[relay.exit.ip] += 1
        return jobs

    def _observe(self, node, relay, info, seconds):
        key, entrance = node_identity(node), node_identity(relay.node)
        state, used = self.known[entrance], self.used[key]
        if not seconds:
            (self.again if used else self.first).appendleft(key)
            return
        state.load += 1
        self.stats["链路尝试"] += 1
        self.stats["实际首测节点"] += int(not used)
        used.add(entrance)
        if info is not UNKNOWN and info and info.country != "CN" and info.ip != relay.exit.ip:
            state.failures = 0
            self.result.routes[key] = Route(relay, info.country, seconds)
            self.stats["换入口后通过"] += int(len(used) > 1)
            return
        if info is UNKNOWN:
            self.stats["链路核验异常"] += 1
            self.uncertain.add(key)
        else:
            state.failures += 1
            state.pending.add(key)
        self.again.append(key)

    def _jobs(self, now):
        active, checks, wake = {}, [], []
        if self.refill:
            if self.empty < EMPTY_ROUNDS:
                wake.append(self.next_draw)
            elif now < self.last_gain + EMPTY_ROUNDS * REFILL_SECONDS:
                # The verification that supplied the last entrance may have finished
                # several batches after its feed was downloaded.
                wake.append(self.last_gain + EMPTY_ROUNDS * REFILL_SECONDS)
        for key, state in self.known.items():
            if state.retry == len(COOLDOWN):
                continue
            due = state.due()
            if now >= due:
                if len(checks) < BATCH_SIZE:
                    checks.append(state.relay.node)
            elif state.paused is not None:
                wake.append(due)
            else:
                active[key] = state

        # Give due health checks precedence. Share each listener batch with targets,
        # so a large standby list doesn't block a healthy entrance for several minutes.
        while len(checks) < BATCH_SIZE // 2:
            if self.fresh:
                checks.append(self.fresh.popleft())
            elif self.stats["补采轮数"] and self.reserve:
                checks.append(self.reserve.popitem()[1])
            else:
                break
        slots = BATCH_SIZE - len(checks)
        paths = self._assign(active, self.first, slots)
        if not paths and (not self.first or (not checks and not wake)):
            # An endpoint cannot be its own entrance. If no other entrance can
            # become available, don't let that self-pair block unrelated retries.
            paths = self._assign(active, self.again, slots)
        if not checks and not paths:
            checks = [s.relay.node for s in active.values() if s.pending][:BATCH_SIZE]
        return [(n, None) for n in checks] + paths, min(wake, default=None)

    def run(self, deadline):
        batches = 0
        while self.first or self.again:
            now = self.clock.monotonic()
            if now >= deadline:
                self.stats["达到大陆阶段时限"] = 1
                break
            if self.refill and self.empty < EMPTY_ROUNDS and now >= self.next_draw and not self.fresh:
                self._draw(now)
                continue
            entries, wake = self._jobs(now)
            if not entries:
                if wake is None:
                    break
                self.clock.sleep(max(0, min(wake, deadline) - self.clock.monotonic()))
                continue
            try:
                results = _batch(entries, deadline)
            except Exception as exc:
                logger.warning("本地检测中断（%s），保留已通过节点", type(exc).__name__)
                self.stats["批次中断"] += 1
                break
            now = self.clock.monotonic()
            for (node, relay), (info, seconds) in zip(entries, results, strict=True):
                if relay:
                    self._observe(node, relay, info, seconds)
                elif seconds:
                    self._verify(node, info, seconds, now)
                else:
                    self.stats["入口未及核验"] += 1
            batches += 1
            if batches % 20 == 0:
                logger.info("大陆首测：已测 %d/%d，已通 %d，累计链路 %d，补入 %d，冷却恢复 %d",
                            self.stats["实际首测节点"], len(self.targets), len(self.result.routes),
                            self.stats["链路尝试"], self.stats["补入新入口"], self.stats["冷却恢复"])

        self.stats["连续未补入轮数"] = self.empty
        self.stats["待核验入口"] = len(self.fresh) + (len(self.reserve) if self.refill else 0)
        self.stats["冷却中入口"] = sum(s.paused is not None and s.retry < len(COOLDOWN)
                                     for s in self.known.values())
        self.stats["启用过的入口"] = sum(bool(s.load) for s in self.known.values())
        self.stats["成功转发的入口"] = len({node_identity(r.relay.node) for r in self.result.routes.values()})
        exits = [s.relay.exit for s in self.known.values()]
        self.stats["大陆入口"] = len(exits)
        self.stats["结束时可用入口"] = sum(s.paused is None for s in self.known.values())
        self.stats["大陆独立出口"] = len({e.ip for e in exits})
        for name, _ in CARRIERS:
            self.stats["独立出口 " + name] = len({e.ip for e in exits if e.carrier == name})
        if self.stats["批次中断"] or self.stats["达到大陆阶段时限"]:
            return
        if self.empty >= EMPTY_ROUNDS and not self.stats["结束时可用入口"] and (self.first or self.again):
            incomplete = any(self.stats[k] for k in ("入口核验异常", "补采源异常", "异常出口批次", "入口未及核验"))
            self.stats["未能确认可用入口" if incomplete else "本轮无可用入口"] = 1
        # No negative result is final until all distinct entrances have been tried
        # and their health confirmed. An interrupted sweep never spends a retry.
        for state in self.known.values():
            self.uncertain.update(state.pending)
        self.result.exhausted = {k for k in self.again if k not in self.uncertain
                                 and self.used[k] and len(self.used[k]) == len(self.known)}


def screen(pool, candidates, deadline, *, refill=None, clock=time):
    """Pass once through any entrance. Apply publication thresholds only after the sweep."""
    selection = Selection()
    stats = selection.stats
    stats.update(dict.fromkeys(("大陆入口", "大陆独立出口", "实际首测节点", "链路尝试", "启用过的入口",
                               "成功转发的入口", "换入口后通过", "进入冷却", "冷却复检", "冷却恢复",
                               "失效退出", "补采轮数", "补入新入口"), 0))
    stats["候选节点"] = len(candidates)
    if clock.monotonic() >= deadline:
        stats["时间不足未测"] = len(candidates)
        return selection
    try:
        relays = discover(pool, stats, deadline=deadline)
        _Sweep(pool, candidates, relays, selection, refill, clock).run(deadline)
    except Exception as exc:
        logger.warning("大陆首测异常（%s），继续 GitHub 检测", type(exc).__name__)
        stats["首测异常"] += 1
    stats["大陆验证通过"] = len(selection.routes)
    stats["其中专用源通过"] = sum(bool(r.relay.node.get("_relay_only")) for r in selection.routes.values())
    stats["全部入口均未通"] = len(selection.exhausted)
    stats["未测完"] = stats["可经大陆测试"] - len(selection.exhausted) - len(selection.routes)
    stats["未完成首条路径"] = stats["可经大陆测试"] - stats["实际首测节点"]
    return selection
