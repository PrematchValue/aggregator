"""Recover failed Refresh candidates and check proxies rendered by SubConverter.

Use per-node loopback listeners like the GEO step, with no global proxy, API,
provider, subscription, or imported client routes. Check the destination's
actual HTTPS response. A local core failure is not a negative proxy result.
"""
from __future__ import annotations

import http.client
import os
import ssl
import subprocess
import tempfile
import time
from collections import Counter, defaultdict
from contextlib import contextmanager
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import urlsplit

from extensions.client_nodes import candidate_probes, core_binary, write_core_config
from extensions.profile_layout import TEST_URL
from logger import logger

RETRY_URL = "https://www.google.com/generate_204"
RECOVERY_URL = "https://cp.cloudflare.com/generate_204"
FIRST, RETRY, FAILED = "首测通过", "复测通过", "两次未通过"
RESTORED, OMITTED = "原参数恢复", "本轮未收录"
UNMATCHED = "地址不匹配"
_BATCH = 64
_LIMIT = 20 * 60
_PROTOCOLS = frozenset("http socks5 ss ssr vmess vless trojan hysteria hysteria2 tuic "
                       "snell anytls mieru wireguard ssh".split())


def _https_204(port, url, timeout, context):
    target = urlsplit(url)
    conn = http.client.HTTPSConnection("127.0.0.1", port, timeout=timeout, context=context)
    try:
        conn.set_tunnel(target.hostname, 443)
        conn.request("HEAD", target.path, headers={"Host": target.hostname, "Connection": "close"})
        with conn.getresponse() as response:
            return response.status == 204
    except ConnectionRefusedError:
        raise RuntimeError("本机 Mihomo 测试端口拒绝连接") from None
    except (OSError, http.client.HTTPException):
        return False
    finally:
        conn.close()


@contextmanager
def listeners(nodes, folder, binary, *, hops=()):
    """Isolated loopback listeners. Auxiliary hops have no public listener."""
    from location import PortReservation, _wait_listener

    reservation = PortReservation()
    path = folder / "recheck.yaml"
    try:
        ports = reservation.reserve(len(nodes))
        listeners = [{"name": f"check-{i}", "type": "http", "port": port,
                      "listen": "127.0.0.1", "proxy": node["name"], "users": []}
                     for i, (port, node) in enumerate(zip(ports, nodes, strict=True))]
        write_core_config(path, {"proxies": [*hops, *nodes], "listeners": listeners, "log-level": "silent",
                                 "allow-lan": False, "rules": ["MATCH,REJECT"]})
    finally:
        reservation.close()
    proc = subprocess.Popen([str(binary), "-d", str(folder), "-f", str(path)], cwd=folder,
                            env={"PATH": os.defpath, "HOME": str(folder)},
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for port in ports:
            _wait_listener(port, proc, timeout=10)
        yield ports, proc
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def _test_batch(nodes, folder, binary, context, *, recovery=False, recovered_names=frozenset()):
    with listeners(nodes, folder, binary) as (ports, proc):
        results = [FAILED] * len(nodes)
        # One independent attempt before GEO. After conversion keep both tests,
        # using the proven alternate target for recovered nodes on the second try.
        rounds = ((RECOVERY_URL, 8, 8, RETRY),) if recovery else (
            (TEST_URL, 5, 12, FIRST), (RETRY_URL, 8, 6, RETRY))
        for url, timeout, workers, passed in rounds:
            with ThreadPoolExecutor(max_workers=workers) as pool:
                pending = {}
                for i, result in enumerate(results):
                    if result == FAILED:
                        alternate = passed == RETRY and nodes[i]["name"] in recovered_names
                        target = RECOVERY_URL if alternate else url
                        pending[i] = pool.submit(_https_204, ports[i], target, timeout, context)
                for i, task in pending.items():
                    if task.result():
                        results[i] = passed
            if proc.poll() is not None:
                raise RuntimeError("Mihomo 复测进程提前退出")
        return results


def _batches(nodes, deadline, *, recovery=False, recovered_names=frozenset()):
    if not nodes:
        return
    label = "首轮落选节点补测" if recovery else "订阅复测"
    context = ssl.create_default_context()
    with tempfile.TemporaryDirectory(prefix="profile-recheck-") as tmp:
        folder = Path(tmp)
        binary = core_binary(folder)
        for start in range(0, len(nodes), _BATCH):
            if time.monotonic() >= deadline:
                raise TimeoutError(f"{label}超时")
            batch = nodes[start:start + _BATCH]
            probes = candidate_probes(batch) if recovery else batch
            results = _test_batch(probes, folder, binary, context,
                                  recovery=recovery, recovered_names=recovered_names)
            if len(results) != len(batch):
                raise RuntimeError(f"{label}结果不完整")
            logger.info("Mihomo %s进度 %d/%d", label, start + len(batch), len(nodes))
            yield batch, results


def _probe(nodes, deadline, *, recovered_names=frozenset()):
    return [result for _, results in _batches(nodes, deadline, recovered_names=recovered_names)
            for result in results]


def recover_failed(nodes):
    """Only completed batches may add candidates. Never fail the primary pass."""
    recovered, checked = [], 0
    try:
        for batch, results in _batches(nodes, time.monotonic() + _LIMIT, recovery=True):
            recovered.extend(node for node, result in zip(batch, results, strict=True) if result == RETRY)
            checked += len(batch)
    except Exception as exc:
        # The core or a local listener may fail. Do not log potentially sensitive node details.
        logger.warning("补测提前结束（%s），保留首轮通过和已确认的补测结果", type(exc).__name__)
    return recovered, checked


def _endpoint(node):
    return (str(node["server"]).strip("[]").lower(), int(node["port"]))


def _report(rows):
    columns = ("转换后", "大陆已验证", FIRST, RETRY, FAILED, UNMATCHED, RESTORED, OMITTED)
    lines = ["### Clash 与 Smart 发布前校验（大陆保留实测参数，直测节点复测）", "",
             "|协议|" + "|".join(columns) + "|", "|---|" + "---:|" * len(columns)]
    for key, counts in sorted(rows.items()):
        lines.append("|" + key + "|" + "|".join(str(counts[c]) for c in columns) + "|")
    lines.append("\n原参数恢复包含在两次未通过中。本轮未收录只影响 Clash 与 Smart，保留原历史复检流程。")
    logger.info("\n%s", "\n".join(lines))
    if path := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(path, "a", encoding="utf-8") as summary:
            summary.write("\n" + "\n".join(lines) + "\n")


def recheck(rendered, verified, stats, *, recovered_names=frozenset(), cn_routes=None):
    """Preserve exact mainland passes. Recheck direct candidates after conversion."""
    cn_routes = cn_routes or {}
    sources = defaultdict(list)
    endpoints = set()
    for node in verified:
        endpoint = _endpoint(node)
        if node["name"] not in cn_routes:
            endpoints.add(endpoint)
        sources[(node["name"], node["type"], endpoint)].append(node)
    # Never send a probe to a new destination introduced during conversion.
    deadline = time.monotonic() + _LIMIT
    routed_sources = {}

    def probe(batch):
        direct = []
        results = [UNMATCHED] * len(batch)
        for i, node in enumerate(batch):
            endpoint = _endpoint(node)
            name = node["name"]
            if name in cn_routes:
                matches = sources.get((name, node["type"], endpoint), ())
                if len(matches) == 1:
                    # Use exactly the settings that passed the relay test in this run.
                    # A second probe through a now-stale hop would veto a proven success.
                    routed_sources[name] = matches[0]
                    results[i] = "大陆已验证"
            elif endpoint in endpoints:
                direct.append(i)
        if direct:
            checked = _probe([batch[i] for i in direct], deadline, recovered_names=recovered_names)
            for i, result in zip(direct, checked, strict=True):
                results[i] = result
        return results

    results = probe(rendered)
    candidates, rows = {}, defaultdict(Counter)

    def row(node):
        kind = node["type"]
        return rows[kind if kind in _PROTOCOLS else "其他"]

    for i, (node, result) in enumerate(zip(rendered, results, strict=True)):
        counts = row(node)
        counts["转换后"] += 1
        counts[result] += 1
        if result == FAILED:
            matches = sources[(node["name"], node["type"], _endpoint(node))]
            if len(matches) == 1 and matches[0] != node:
                candidates[i] = matches[0]
    retest = probe(list(candidates.values())) if candidates else []
    restored = {idx: candidates[idx] for idx, result in zip(candidates, retest, strict=True)
                if result in (FIRST, RETRY)}
    kept = []
    for i, node in enumerate(rendered):
        if results[i] == "大陆已验证":
            source = routed_sources[node["name"]]
            kept.append(source)
            stats["大陆原参数还原"] += int(source != node)
        elif results[i] in (FIRST, RETRY):
            kept.append(node)
        elif i in restored:
            kept.append(restored[i])
            row(node)[RESTORED] += 1
        else:
            row(node)[OMITTED] += 1
    for counts in rows.values():
        stats.update(counts)
    stats["补测收录"] = sum(n["name"] in recovered_names for n in kept)
    stats["大陆收录"] = sum(n["name"] in cn_routes for n in kept)
    stats["专用源收录"] = sum(bool(cn_routes[n["name"]].relay.node.get("_relay_only"))
                            for n in kept if n["name"] in cn_routes)
    _report(rows)
    if not kept:
        raise RuntimeError("转换后复测没有可用节点，保留原 Clash 与 Smart 订阅")
    return kept
