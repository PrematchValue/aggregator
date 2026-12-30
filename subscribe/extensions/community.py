"""Read fixed public node lists and already published CN observations. Never submit targets."""
from __future__ import annotations

import json
import time
import urllib.request
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

import yaml

from extensions import client_nodes
from extensions.node_dns import host_name, public_ip
from extensions.verified_nodes import node_identity
from outbound import endpoint_key, proxy_exists, verify

BASE = "LeilaoMi/AutoMergePublicNodes-Optimized/"
FEEDS = {
    "AutoMerge": (BASE + "main/output/verified.yaml", BASE + "main/output/global.yaml"),
    "FreeNodes": ("Barabama/FreeNodes/main/nodes/merged.yaml",),
}
CACHE = BASE + "data/output/china_cache.json"
KINDS = {"ss", "vmess", "vless", "trojan", "anytls", "hysteria", "hysteria2", "http", "socks5"}
UDP_ONLY = {"hysteria", "hysteria2", "tuic", "wireguard", "mieru"}
FIELDS = frozenset("""
    server port type username password uuid cipher alterId udp tfo tls servername sni
    skip-cert-verify alpn client-fingerprint reality-opts network ws-opts grpc-opts
    http-opts xhttp-opts flow packet-encoding encryption xudp up down auth-str obfs
    obfs-password idle-session-check-interval idle-session-timeout min-idle-session
""".split())
LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)


def _key(host, port):
    return str(host).lower().strip("[]").rstrip("."), int(port)


def _duplicate(node, hosts):
    # An existing HTTP/SOCKS proxy could otherwise be displaced when Clash sorts by name.
    return proxy_exists(node, hosts) or any(
        n["type"] in ("http", "socks5") for n in hosts.get(endpoint_key(node), ()))


def _observations(body, now):
    payload = json.loads(body)
    if payload.get("version") != 1 or not isinstance(payload.get("entries"), dict):
        raise ValueError("unknown probe format")
    result = {}
    for address, item in payload["entries"].items():
        host, _, port = address.rpartition(":")
        if not (host and port.isascii() and port.isdigit() and len(port) <= 5 and isinstance(item, dict)):
            continue
        ts, ok = item.get("ts"), item.get("ok")
        if type(ts) is int and type(ok) is bool and 0 <= now - ts <= (12 if ok else 24) * 3600:
            result[_key(host, port)] = ok
    return result


def _plain(value, depth=0):
    if depth > 5:
        return False
    if isinstance(value, dict):
        return len(value) <= 64 and all(isinstance(k, str) and _plain(k, depth + 1) and
                                        _plain(v, depth + 1) for k, v in value.items())
    if isinstance(value, list):
        return len(value) <= 32 and all(_plain(v, depth + 1) for v in value)
    return type(value) in (int, bool) or (isinstance(value, str) and len(value) <= 4096 and
                                         all(ord(c) >= 32 for c in value))


def _parse(body):
    # Reject cycles, anchors and explicit tags before constructing untrusted data.
    depth = 0
    for event in yaml.parse(body, Loader=LOADER):
        if getattr(event, "anchor", None) or getattr(event, "tag", None) or depth > 12:
            raise ValueError("non-literal node data")
        if isinstance(event, yaml.events.CollectionStartEvent):
            depth += 1
        elif isinstance(event, yaml.events.CollectionEndEvent):
            depth -= 1
    rows = yaml.load(body, Loader=LOADER)["proxies"]
    if not isinstance(rows, list) or len(rows) > 20000:
        raise ValueError("invalid list")
    valid = []
    for row in rows:
        if not isinstance(row, dict) or not _plain(row) or not isinstance(row.get("type"), str):
            continue
        if row["type"] not in KINDS or "dialer-proxy" in row or "_relay_only" in row or "回国" in str(row.get("name")):
            continue
        host = row.get("server")
        if not isinstance(host, str) or "%" in host or not (public_ip(host.strip("[]")) or host_name(host)):
            continue
        if not row.keys() <= FIELDS | {"name", "sub_tag", "x-toolall-mihomo"}:
            continue
        node = {key: value for key, value in row.items() if key in FIELDS}
        node["name"] = "community"
        if verify(node):
            valid.append(node)
    return len(rows), client_nodes.normalize_nodes(valid, Counter())


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def download_public(path, limit):
    """Respect the runner's HTTPS proxy without forwarding tokens or following redirects."""
    request = urllib.request.Request("https://raw.githubusercontent.com/" + path,
                                     headers={"User-Agent": "Aggregator/Refresh"})
    with urllib.request.build_opener(_NoRedirect()).open(request, timeout=12) as response:
        if response.status != 200:
            raise ValueError("feed unavailable")
        data = response.read(limit + 1)
        if len(data) > limit:
            raise ValueError("feed too large")
        return data.decode("utf-8-sig")


def _read(path):
    try:
        body = download_public(path, 1024 * 1024 if path == CACHE else 6 * 1024 * 1024)
        return _observations(body, int(time.time())) if path == CACHE else _parse(body)
    except Exception:
        # A changed data format, upstream error or private parse error must stay local.
        return None


@dataclass
class Community:
    probes: dict = field(default_factory=dict)
    sources: dict = field(default_factory=dict)
    stats: Counter = field(default_factory=Counter)

    def signal(self, node):
        if node.get("type") in UDP_ONLY or node.get("network") in ("quic", "kcp", "mkcp"):
            return None
        return self.probes.get(_key(node["server"], node["port"]))

    def collect(self, options, existing, publishable):
        limits = {k: min(v, 1024) for k, v in options.items() if k in FEEDS and type(v) is int and v > 0}
        paths = [path for key in FEEDS if key in limits for path in FEEDS[key]]
        if options.get("china_probe") is True:
            paths.append(CACHE)
        if not paths:
            return []
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = dict(zip(paths, pool.map(_read, paths), strict=True))
        self.probes = results.get(CACHE) or {}
        self.stats.update({"获取文件": len(paths), "异常文件": sum(v is None for v in results.values()),
                           "国内探针有效记录": len(self.probes)})
        hosts = defaultdict(list)
        for node in existing:
            hosts[endpoint_key(node)].append(node)
        additions = []
        for source, files in FEEDS.items():
            if source not in limits:
                continue
            # Verified precedes global. Known endpoints never consume a new-source slot.
            available, priority = {}, set()
            for path in files:
                total, nodes = results[path] or (0, [])
                self.stats[source + " 原始条目"] += total
                for node in nodes:
                    if not publishable(node) or _duplicate(node, hosts):
                        continue
                    key = node_identity(node)
                    available.setdefault(key, node)
                    if path.endswith("/verified.yaml") or self.signal(node):
                        priority.add(key)
            self.stats[source + " 可选"] = len(available)
            # Rotate only extra candidates. Never cap or rotate the original pipeline or verified history.
            limit = limits[source]
            rest = sorted(available.keys() - priority)
            step = max(1, limit - len(priority))
            offset = int(time.time() // 14400) * step % max(1, len(rest))
            picks = sorted(priority) + rest[offset:] + rest[:offset]
            batch, selected = [], defaultdict(list)
            for key in picks:
                node = available[key]
                if _duplicate(node, selected):
                    continue
                node["name"] = source + "-" + key[:16]
                selected[endpoint_key(node)].append(node)
                batch.append(node)
                if len(batch) >= limit:
                    break
            if batch:
                try:
                    batch = client_nodes.core_filter(batch, self.stats, candidates=True)
                except Exception:
                    self.stats[source + " 内核检查异常"] += 1
                    continue
            self.stats[source + " 新增候选"] = len(batch)
            for node in batch:
                self.sources[node_identity(node)] = source
                hosts[endpoint_key(node)].append(node)
                additions.append(node)
        return additions
