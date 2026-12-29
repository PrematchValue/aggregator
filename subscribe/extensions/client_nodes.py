"""Normalize transport fields before live tests, then check converted nodes before grouping."""
from __future__ import annotations

import ipaddress
import os
import re
import shutil
import subprocess
import tempfile
from collections import Counter
from pathlib import Path

import yaml

from extensions.node_dns import _replace_root_block, clean_nodes

_BAD = re.compile(r"[\s\x00-\x1f\x7f]")
_LABEL = re.compile(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?")
_INDEX = re.compile(r"\bproxy ([0-9]{1,6}):", re.I)


def server_name(value: str) -> str:
    """Accept a hostname/IP, repairing only a known repeated country suffix."""
    if not isinstance(value, str) or _BAD.search(value):
        raise ValueError("sni")
    # Some source feeds re-encode the same delimiter (%2C, %252C, ...).
    # Decode only that delimiter here, never a URL, password or WS query.
    host, *tail = re.split(r",|%(?:25)*2[cC]", value)
    if tail:
        from location import ISO_TO_CHINESE
        # Be conservative: ambiguous lists of domains or options are not salvageable.
        if (not re.fullmatch("[a-zA-Z]{2}", tail[0]) or tail[0].upper() not in ISO_TO_CHINESE
                or any(s.lower() != tail[0].lower() for s in tail)
                or ("." not in host.rstrip(".") and host != "off" and ":" not in host)):
            raise ValueError("sni")
    if "%" in host:
        raise ValueError("sni")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        return host
    domain = host.removesuffix(".").encode("idna").decode("ascii")
    if not domain or len(domain) > 253 or not all(_LABEL.fullmatch(v) for v in domain.split(".")):
        raise ValueError("sni")
    return host


def ws_path(value: str) -> str:
    """Only add a missing leading slash. Preserve path case, query and escaping."""
    if (not isinstance(value, str) or _BAD.search(value) or "\\" in value or '"' in value
            or re.match(r"^[a-zA-Z][\w+.-]*://", value)):
        raise ValueError("ws-path")
    return value if value.startswith("/") else "/" + value


# Only for converted Surge policies. The shared node pool also serves Mihomo,
# whose set of supported methods is different.
# https://manual.nssurge.com/policies/shadowsocks.html
_SURGE_SS_METHODS = frozenset({
    "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm",
    "aes-128-gcm", "aes-192-gcm", "aes-256-gcm",
    "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
    "rc4", "rc4-md5", "aes-128-cfb", "aes-192-cfb", "aes-256-cfb",
    "aes-128-ctr", "aes-192-ctr", "aes-256-ctr", "salsa20", "chacha20", "chacha20-ietf",
    "none",
})


class SurgeSSMethodError(ValueError):
    """Missing or unsupported encrypt-method in a Surge SS declaration."""


def validate_surge_ss(method: str, password: str) -> None:
    """Check the converted fields without substituting a cipher or changing credentials."""
    if method not in _SURGE_SS_METHODS:
        raise SurgeSSMethodError("encrypt-method")
    if method != "none" and not password:
        raise ValueError("missing SS password")
    if method.startswith("2022-"):
        from outbound.shadowsocks import verify_ss_2022_password
        # Surge accepts one key, or a serverKey:userKey pair.
        if (password.count(":") > 1 or password != password.strip()
                or not verify_ss_2022_password(method, password)):
            raise ValueError("invalid SS 2022 key format")


def normalize_nodes(entries, stats: Counter) -> list[dict]:
    """Copy changed fields without touching the subscription, credentials or DNS metadata."""
    valid = []
    for entry in entries:
        try:
            if not isinstance(entry, dict):
                raise ValueError("node")
            node = dict(entry)
            node.pop("dialer-proxy", None)
            if not isinstance(node.get("server"), str) or not node["server"] or re.search(
                    r"[,\s\x00-\x1f\x7f]", node["server"]):
                raise ValueError("server")
            port = str(node.get("port", ""))
            if not re.fullmatch("[0-9]{1,5}", port) or not 1 <= int(port) <= 65535:
                raise ValueError("port")
            for key in ("sni", "servername"):
                if key in node and node[key] != "":
                    node[key] = server_name(node[key])
            if "ws-opts" in node:
                opts = node["ws-opts"]
                if not isinstance(opts, dict):
                    raise ValueError("ws-opts")
                if "path" in opts:
                    node["ws-opts"] = {**opts, "path": ws_path(opts["path"])}
            if "ws-path" in node:
                node["ws-path"] = ws_path(node["ws-path"])
            if node.get("network") in ("ws", "httpupgrade") and "path" in node:
                node["path"] = ws_path(node["path"])
        except (TypeError, ValueError, KeyError):
            stats["字段异常剔除"] += 1
            continue
        if node != entry:
            stats["字段修正"] += 1
        valid.append(node)
    return valid


def core_binary(folder: Path) -> Path:
    from executable import which_bin

    binary = Path(__file__).resolve().parents[2] / "clash" / which_bin()[0]
    if not os.access(binary, os.X_OK):
        binary = Path(shutil.copyfile(binary, folder / binary.name))
        binary.chmod(0o700)
    return binary


def write_core_config(path: Path, config: dict) -> None:
    from outbound import QuotedStr, quoted_scalar

    class Dumper(yaml.SafeDumper):
        pass
    Dumper.add_representer(QuotedStr, quoted_scalar)
    with path.open("w", encoding="utf-8") as handle:
        yaml.dump(config, handle, Dumper=Dumper, allow_unicode=True, sort_keys=False)


def _core_test(batch, binary: Path, folder: Path) -> int | None:
    """Return only a zero-based parsing error index. Never log core output or secrets."""
    path = folder / "check.yaml"
    write_core_config(path, {"proxies": batch, "rules": ["MATCH,DIRECT"]})
    try:
        result = subprocess.run([str(binary), "-t", "-d", str(folder), "-f", str(path)],
                                cwd=folder, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                timeout=30, env={"PATH": os.defpath, "HOME": str(folder)})
    except (OSError, subprocess.TimeoutExpired):
        raise RuntimeError("Mihomo 配置检查未完成") from None
    if result.returncode == 0:
        return None
    match = _INDEX.search(result.stdout.decode("utf-8", errors="replace"))
    if not match or int(match[1]) >= len(batch):
        raise RuntimeError("Mihomo 未返回可定位的节点错误，停止本次发布")
    return int(match[1])


def candidate_probes(nodes):
    """Isolate pre-GEO tests from user labels, reserved names and DNS output metadata."""
    probes = clean_nodes(nodes)
    for i, node in enumerate(probes):
        node.pop("_relay_only", None)
        node["name"] = f"probe-{i}"
    return probes


def core_filter(nodes, stats: Counter, *, candidates=False) -> list[dict]:
    """Test the actual proxy definitions, independent of rules and Smart groups."""
    kept = list(nodes)
    # During discovery, names can still collide. Production names are assigned after GEO.
    probes = candidate_probes(kept) if candidates else clean_nodes(kept)
    with tempfile.TemporaryDirectory(prefix="proxy-check-") as tmp:
        folder = Path(tmp)
        binary = core_binary(folder)
        while probes:
            index = _core_test(probes, binary, folder)
            if index is None:
                return kept
            # Confirm the specific node fails alone before removing it and checking the remainder.
            if _core_test([probes[index]], binary, folder) != 0:
                raise RuntimeError("无法单独复现节点错误，停止本次发布")
            del probes[index], kept[index]
            stats["内核解析剔除"] += 1
    raise ValueError("无节点通过 Mihomo 配置检查")


class _ConvertedLoader(yaml.SafeLoader):
    """Treat unquoted SNI 'off' emitted by SubConverter as a string only in SNI fields."""
    def construct_mapping(self, node, deep=False):
        if isinstance(node, yaml.MappingNode):
            for index, (key, value) in enumerate(node.value):
                if (isinstance(key, yaml.ScalarNode) and key.value in ("sni", "servername")
                        and isinstance(value, yaml.ScalarNode) and value.tag == "tag:yaml.org,2002:bool"
                        and value.value.lower() == "off"):
                    node.value[index] = (key, yaml.ScalarNode("tag:yaml.org,2002:str", value.value))
        return super().construct_mapping(node, deep=deep)


def check_clash(profile: str, stats: Counter, *, verified=None, recovered_names=frozenset(),
                cn_routes=None, arrivals=None) -> str:
    """Prune before policy generation. Smart inherits this exact same checked proxy block."""
    doc = yaml.load(profile, Loader=_ConvertedLoader)
    if not isinstance(doc, dict) or ("proxies" in doc) == ("Proxy" in doc):
        raise ValueError("Clash 节点列表无效")
    key = "proxies" if "proxies" in doc else "Proxy"
    original = doc[key]
    if not isinstance(original, list) or not original:
        raise ValueError("Clash 节点列表为空")
    nodes = normalize_nodes(original, stats)
    if not nodes:
        raise ValueError("没有可用的 Clash 节点")
    kept = core_filter(nodes, stats)
    if verified is not None:
        from extensions.connection_check import recheck
        kept = recheck(kept, verified, stats, recovered_names=recovered_names, cn_routes=cn_routes)
        if stats["原参数恢复"] or stats["大陆原参数还原"]:
            kept = core_filter(kept, stats)
    stats["保留"] = len(kept)
    if arrivals:
        stats.update(arrivals[n["name"]] for n in kept if n.get("name") in arrivals)
    if kept == original and yaml.safe_load(profile) == doc:
        return profile
    result = _replace_root_block(profile, key, kept)
    if yaml.safe_load(result) != {**doc, key: kept}:
        raise ValueError("清理节点时其他配置发生变化")
    return result
