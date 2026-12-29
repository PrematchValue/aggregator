"""Convert a Surge profile into a strict external policy-path proxy list.

A policy-path resource only needs proxy declarations. A built-in DIRECT/REJECT
policy, traffic rule or policy group must never appear as an airport node.
"""

from __future__ import annotations

import ipaddress
import re

from extensions.client_nodes import SurgeSSMethodError, server_name, validate_surge_ss, ws_path

# The supported outbound families for Surge policy-path, aligned to the
# aggregator's Surge artifact validation. Unsupported protocols are omitted.
PROXY_TYPES = frozenset({
    "ss", "ssr", "vmess", "trojan", "http", "https", "socks5",
    "socks5-tls", "snell", "tuic", "tuic-v5", "hysteria2", "wireguard",
    "vless", "anytls", "masque", "ssh", "h2-connect", "trust-tunnel",
})
SECTION_RE = re.compile(r"^\[([^\]]+)\]$")
POLICY_RE = re.compile(r"^([^=\r\n]+?)\s*=\s*([a-zA-Z][a-zA-Z0-9-]*)\s*,\s*(\S.*)$")


def _fields(text: str) -> list[str]:
    """Split Surge's commas only outside double-quoted option values."""
    fields = []
    quoted = escaped = False
    start = 0
    for i, ch in enumerate(text):
        if escaped:
            escaped = False
        elif ch == "\\" and quoted:
            escaped = True
        elif ch == '"':
            quoted = not quoted
        elif ch == "," and not quoted:
            fields.append(text[start:i].strip())
            start = i + 1
    if quoted:
        raise ValueError("unclosed quote")
    fields.append(text[start:].strip())
    return fields


def _vmess_key(name, host, port, uuid):
    return (str(name).strip(), str(host).strip("[]").lower(), str(port), str(uuid).lower())


def _vmess_names(nodes):
    """SubConverter can omit the TLS name when a VMess endpoint is an IP."""
    names = {}
    for node in nodes:
        if node.get("type") != "vmess" or not node.get("uuid"):
            continue
        key = _vmess_key(node.get("name"), node.get("server"), node.get("port"), node["uuid"])
        if key in names:
            names[key] = None  # Never resolve an ambiguous match by order.
            continue
        names[key] = None
        if node.get("tls") is not True:
            continue
        try:
            value = server_name(node.get("servername") or node.get("sni"))
            if value.lower() == "off" or (node.get("sni") and value != node["sni"]):
                continue
            value = value.removesuffix(".").encode("idna").decode("ascii")
        except (TypeError, ValueError):
            continue
        try:
            ipaddress.ip_address(value)
        except ValueError:
            names[key] = value
    return names


def _policy(protocol: str, params: str, *, name="", tls_names=None, stats=None) -> str:
    fields = _fields(params)
    if len(fields) < 2 or not fields[0] or re.search(r'[,\s\x00-\x1f\x7f]', fields[0]):
        raise ValueError("server")
    if not re.fullmatch("[0-9]{1,5}", fields[1]) or not 1 <= int(fields[1]) <= 65535:
        raise ValueError("port")
    # Legacy HTTP/SOCKS have optional positional username and password.
    positional = protocol in {"http", "https", "socks5", "socks5-tls"}
    options = {}
    changed = False
    i = 2
    while i < len(fields):
        field = fields[i]
        key, sep, raw = field.partition("=")
        key, raw = key.strip().lower(), raw.strip()
        if not sep and positional and i < 4:
            i += 1
            continue
        positional = False
        if not sep or not re.fullmatch("[a-z][a-z0-9_-]*", key) or key in options:
            raise ValueError("orphan or duplicate option")
        quoted = len(raw) >= 2 and raw.startswith('"') and raw.endswith('"')
        value = raw[1:-1] if quoted else raw
        if protocol == "ss" and key == "encrypt-method":
            value = value.lower()
            if raw != value:
                fields[i] = key + "=" + value
                changed = True
        options[key] = value
        if key in ("sni", "ws-path"):
            if key == "sni":
                # Only recognize known trailing region labels, and only immediately after SNI.
                while i + 1 < len(fields) and "=" not in fields[i + 1]:
                    value += "," + fields.pop(i + 1)
                safe = server_name(value)
            else:
                safe = ws_path(value)
            if safe != value:
                fields[i] = key + "=" + ('"' + safe + '"' if quoted else safe)
                changed = True
        i += 1
    if protocol == "ss":
        validate_surge_ss(options.get("encrypt-method", ""), options.get("password", ""))
    if (protocol == "vmess" and tls_names and "sni" not in options
            and options.get("tls", "").lower() == "true" and options.get("username")):
        key = _vmess_key(name, fields[0], fields[1], options["username"])
        if host := tls_names.get(key):
            fields.append("sni=" + host)
            changed = True
            stats["VMess SNI 补回"] += 1
    return ", ".join(fields) if changed else params


def check_surge(profile, stats, *, source_nodes=(), recovered_names=frozenset(), cn_names=frozenset(),
                dedicated_names=frozenset(), arrivals=None):
    """Isolate invalid proxies before building policy groups and the policy-path file."""
    tls_names = _vmess_names(source_nodes)
    cn_sources = {n["name"]: (n["type"], n["server"].strip("[]").lower(), int(n["port"]))
                  for n in source_nodes if n.get("name") in cn_names}
    aliases = {"https": "http", "socks5-tls": "socks5", "tuic-v5": "tuic"}
    inside, sections, kept = False, 0, 0
    output = []
    for original in profile.splitlines(keepends=True):
        line = original.strip()
        heading = SECTION_RE.fullmatch(line)
        if heading:
            inside = heading[1].strip().lower() == "proxy"
            sections += int(inside)
        elif inside and line and not line.startswith(("#", ";", "//")):
            if re.fullmatch(r"[^=]+\s*=\s*(?:direct|reject|reject-tinygif)", line, re.I):
                output.append(original)
                continue
            m = POLICY_RE.fullmatch(line)
            try:
                if not m or m[2].lower() not in PROXY_TYPES:
                    raise ValueError("policy")
                params = _policy(m[2].lower(), m[3], name=m[1], tls_names=tls_names, stats=stats)
                if m[1].strip() in cn_names:
                    host, port = _fields(params)[:2]
                    protocol = m[2].lower()
                    identity = (aliases.get(protocol, protocol), host.strip("[]").lower(), int(port))
                    if cn_sources.get(m[1].strip()) != identity:
                        raise ValueError("changed mainland-tested endpoint")
            except ValueError as exc:
                stats["字段异常剔除"] += 1
                if isinstance(exc, SurgeSSMethodError):
                    stats["SS 加密方式异常"] += 1
                continue
            if params != m[3]:
                original = line[:m.start(3)] + params + "\n"
                stats["字段修正"] += 1
            if m[1].strip() in recovered_names:
                stats["补测收录"] += 1
            if arrivals and m[1].strip() in arrivals:
                stats[arrivals[m[1].strip()]] += 1
            if m[1].strip() in cn_names:
                stats["大陆收录"] += 1
                if m[1].strip() in dedicated_names:
                    stats["专用源收录"] += 1
            kept += 1
        output.append(original)
    if sections != 1 or not kept:
        raise ValueError("没有可发布的 Surge 代理")
    stats["保留"] = kept
    return "".join(output)


def proxy_lines_only(profile: str) -> str:
    """Return a bare policy list that Surge can import via policy-path.

    Supports both full Surge profiles and bare proxy declaration lists.
    Raises instead of publishing an empty or malformed resource.
    """
    if not isinstance(profile, str) or not profile.strip():
        raise ValueError("empty Surge conversion")
    sections = [m.group(1).strip().lower() for line in profile.splitlines()
                if (m := SECTION_RE.fullmatch(line.strip()))]
    with_sections = bool(sections)
    if with_sections and "proxy" not in sections:
        raise ValueError("Surge profile has no [Proxy] section")
    in_proxy = not with_sections
    policies: list[str] = []
    names: set[str] = set()
    for line in profile.splitlines():
        line = line.strip()
        match_section = SECTION_RE.fullmatch(line)
        if match_section:
            in_proxy = match_section.group(1).strip().lower() == "proxy"
            continue
        if not in_proxy or not line or line.startswith(("#", ";", "//")):
            continue
        match = POLICY_RE.fullmatch(line)
        if not match:
            continue
        name, protocol, parameters = match.groups()
        name, protocol = name.strip(), protocol.lower()
        # DIRECT, REJECT and named policies such as 全球直连 are deliberately
        # excluded by the outbound family allowlist, not by their display name.
        if protocol not in PROXY_TYPES or not name:
            continue
        # Bare policy lists may reach this helper without passing through check_surge.
        if protocol == "ss":
            try:
                parameters = _policy(protocol, parameters)
            except ValueError:
                continue
        key = name.casefold()
        if key in names:
            raise ValueError("duplicate Surge proxy name")
        names.add(key)
        policies.append(f"{name} = {protocol}, {parameters}")
    if not policies:
        raise ValueError("Surge conversion contains no supported proxy nodes")
    return "\n".join(policies) + "\n"


def fix_managed_gist_url(profile: str, username: str, gist_id: str) -> str:
    """Point Surge managed updates at the live Gist without changing interval.

    SubConverter sometimes emits a localhost /sub URL. Surge iOS cannot
    reach that address. Keep existing interval/strict parameters verbatim.
    """
    if not isinstance(profile, str) or not profile.strip():
        raise ValueError("empty Surge profile")
    if not re.fullmatch(r"[A-Za-z0-9-]{1,39}", username or ""):
        raise ValueError("invalid Gist username")
    if not re.fullmatch(r"[0-9a-fA-F]{8,64}", gist_id or ""):
        raise ValueError("invalid Gist ID")
    url = f"https://gist.githubusercontent.com/{username}/{gist_id}/raw/surge.conf"
    lines = profile.splitlines(keepends=True)
    # Preserve whatever update interval/strict settings SubConverter produced.
    found = []
    for index, line in enumerate(lines):
        if "#!MANAGED-CONFIG" in line:
            match = re.fullmatch(r"[ \t]*#!MANAGED-CONFIG[ \t]+\S+([^\r\n]*)\r?\n?", line)
            if not match:
                raise ValueError("invalid Surge managed header")
            found.append((index, match.group(1)))
    if len(found) > 1:
        raise ValueError("duplicate Surge managed headers")
    suffix = found[0][1] if found else ""
    if found:
        del lines[found[0][0]]
    # Surge's default for a missing interval is 86400s; never substitute 4h.
    header = f"#!MANAGED-CONFIG {url}{suffix}\n"
    return header + "".join(lines)
