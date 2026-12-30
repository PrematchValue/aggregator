"""Fixed public data feeds for the mainland recheck. Never create subscription tasks."""
from __future__ import annotations

import http.client
import json
import random
import re
import time
import urllib.request
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from itertools import zip_longest

from extensions.node_dns import public_ip

# The two SolVPN lists count as ONE project when corroborating an endpoint.
# monosans uses GeoLite data created by MaxMind (https://www.maxmind.com/).
# Read only its country hint. Do not copy the geolocation database into exports.
FEEDS = (
    ("monosans", "monosans/proxy-list/main/proxies.json", "json"),
    ("Proxifly", "proxifly/free-proxy-list/main/proxies/countries/CN/data.txt", "uri"),
    ("OpenRay", "sakha1370/OpenRay/main/output/country/CN.txt", "uri"),
    ("maximilianfeix", "maximilianfeix/free-proxy-list/main/countries/cn.txt", "uri"),
    ("SolVPN", "SoliSpirit/SolVPN/main/ProxyList/Countries/socks5/China.txt", "socks5"),
    ("SolVPN", "SoliSpirit/SolVPN/main/ProxyList/Countries/http/China.txt", "http"),
)
LIMIT = 320
_ADDRESS = re.compile(r"([0-9.]{7,15}):([0-9]{1,5})")


def _download(path, fmt):
    limit = 4 * 1024 * 1024 if fmt == "json" else 512 * 1024
    return download_public(path, limit)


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


def _rows(body, fmt):
    if fmt == "json":
        rows = json.loads(body)
        if not isinstance(rows, list):
            return
        for row in rows:
            if not isinstance(row, dict) or row.get("username") or row.get("password"):
                continue
            geo = row.get("geolocation")
            country = geo.get("country") if isinstance(geo, dict) else None
            if isinstance(country, dict) and country.get("iso_code") == "CN":
                yield row.get("protocol"), row.get("host"), row.get("port")
        return
    for line in body.splitlines():
        item = line.partition("#")[0].strip()
        kind, address = fmt, item
        if fmt == "uri":
            kind, _, address = item.partition("://")
        if match := _ADDRESS.fullmatch(address):
            yield kind, match[1], int(match[2])


def _read(feed):
    _, path, fmt = feed
    try:
        try:
            body = _download(path, fmt)
        except (OSError, http.client.HTTPException):
            # One retry for a transient read failure. Never relax TLS or follow a redirect.
            body = _download(path, fmt)
        # Never import upstream YAML, credentials, hostnames, routes or executable settings.
        return {(kind, host, port) for kind, host, port in _rows(body, fmt)
                if kind in ("http", "socks5") and type(port) is int and 0 < port <= 65535
                and isinstance(host, str) and _ADDRESS.fullmatch(f"{host}:{port}") and public_ip(host)}
    except (OSError, ValueError, http.client.HTTPException, RecursionError):
        return set()


def collect(stats, *, exclude=frozenset(), limit=LIMIT):
    """Choose a bounded, rotating sample, distinct IPs first across all feeds."""
    sources = defaultdict(set)
    with ThreadPoolExecutor(max_workers=4) as pool:
        for (project, _, _), keys in zip(FEEDS, pool.map(_read, FEEDS), strict=True):
            sources[project].update(keys - exclude)
            stats["有候选的文件"] += bool(keys)
    stats["来源文件"] = len(FEEDS)
    votes = defaultdict(set)
    for project, keys in sources.items():
        stats[project + " 候选"] = len(keys)
        for key in keys:
            votes[key].add(project)

    # Give small lists a turn even when a large list has thousands of entries.
    rng = random.Random(int(time.time() // 14400))
    queues = []
    for keys in sources.values():
        ordered = sorted(keys)
        rng.shuffle(ordered)
        ordered.sort(key=lambda key: -len(votes[key]))
        queues.append(ordered)
    chosen = {}
    for row in zip_longest(*queues):
        for key in row:
            if key is None or key[1] in chosen:
                continue
            chosen[key[1]] = key
            if len(chosen) >= limit:
                break
        if len(chosen) >= limit:
            break
    selected = sorted(chosen.values(), key=lambda key: -len(votes[key]))
    # Different ports/protocols on one address can expose different ingress paths.
    # Preserve diversity first and use the remaining budget for corroborated alternatives.
    if len(selected) < limit:
        unused = sorted(votes.keys() - set(selected))
        rng.shuffle(unused)
        unused.sort(key=lambda key: -len(votes[key]))
        selected.extend(unused[:limit - len(selected)])
    stats["去重地址与协议"] = len(votes)
    stats["多项目共同收录"] = sum(len(votes[key]) > 1 for key in selected)
    stats["本轮专用候选"] = len(selected)
    return [{"type": kind, "server": host, "port": port, "name": f"回国复测 {i}", "_relay_only": True}
            for i, (kind, host, port) in enumerate(selected)]


def make_refill(pool, limit=48):
    """Share one exclusion set across draws, including endpoints already in normal use."""
    def address(n):
        return n["type"], n["server"], int(n["port"])

    seen = {address(n) for n in pool if n.get("type") in ("http", "socks5")}
    size = min(LIMIT, max(1, limit)) if type(limit) is int else 48

    def refill():
        audit = Counter()
        fresh = collect(audit, exclude=seen, limit=size)
        if not audit["有候选的文件"]:
            raise ValueError("回国列表暂无有效数据")
        seen.update(map(address, fresh))
        return fresh

    return refill
