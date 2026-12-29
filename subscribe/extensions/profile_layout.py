"""One output-only group layout for the existing SubConverter Clash / Surge profiles.

Rules and protocol conversion remain owned by SubConverter. This layer only
replaces policy groups with a deterministic, icon-bearing regional hierarchy.
It never edits proxy endpoints, DNS, subscription data, or converted rules.
"""
from __future__ import annotations

import re
from itertools import zip_longest

import yaml

ICON_BASE = "https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/Color/"
LOCAL_ICON_BASE = "https://raw.githubusercontent.com/PrematchValue/aggregator/main/subscribe/extensions/icons/"
ICONS = {
    "节点选择": "Proxy.png",
    "故障转移": "Auto.png",
    "苹果服务": "Apple.png",
    "苹果推送": LOCAL_ICON_BASE + "ApplePush.png",
    "谷歌服务": "Google_Search.png",
    "GitHub": "GitHub.png",
    "微软服务": "Windows.png",
    "国际媒体": "Netflix.png",
    "港台番剧": "bilibili_3.png",
    "人工智能": "ChatGPT.png",
    "TikTok": "TikTok.png",
    "电报代理": "Telegram.png",
    "交易所": LOCAL_ICON_BASE + "Binance.png",
    "冷钱包": LOCAL_ICON_BASE + "ColdWallet.png",
    "漏网之鱼": "Final.png",
    "香港节点": "Hong_Kong.png",
    "台湾节点": "Taiwan.png",
    "日本节点": "Japan.png",
    "狮城节点": "Singapore.png",
    "美国节点": "United_States.png",
    "特殊节点": "Rocket.png",
    "特殊自动": "Rocket.png",
}

def icon_url(name: str) -> str:
    icon = ICONS[name]
    return icon if icon.startswith("https://") else ICON_BASE + icon


SERVICES = (
    "人工智能", "苹果推送", "苹果服务", "微软服务", "谷歌服务",
    "GitHub", "TikTok", "国际媒体", "港台番剧",
    "电报代理", "交易所", "冷钱包", "漏网之鱼",
)
REGIONS = (
    ("香港节点", "🇭🇰 香港 "),
    ("台湾节点", "🇹🇼 台湾 "),
    ("日本节点", "🇯🇵 日本 "),
    ("狮城节点", "🇸🇬 新加坡 "),
    ("美国节点", "🇺🇸 美国 "),
)
SPECIAL = "特殊节点"
SPECIAL_AUTO = "特殊自动"
FALLBACK = "故障转移"
BACKUP = "备用测速"
TEST_URL = "https://www.gstatic.com/generate_204"


def region_of(name: str) -> str:
    for group, prefix in REGIONS:
        if name.startswith(prefix):
            return group
    return SPECIAL


def build_members(names: list[str]) -> tuple[list[str], dict[str, list[str]]]:
    if not names or len(names) != len(set(names)):
        raise ValueError("empty or duplicate proxy names")
    if any(n in ICONS or n in {"DIRECT", "REJECT", "国内直连", BACKUP} for n in names):
        raise ValueError("proxy name conflicts with policy group")
    by_region: dict[str, list[str]] = {group: [] for group, _ in REGIONS}
    by_region[SPECIAL] = []
    for name in names:
        by_region[region_of(name)].append(name)
    enabled = [name for name, _ in REGIONS if by_region[name]]
    if by_region[SPECIAL]:
        enabled.append(SPECIAL)
    if not enabled:
        raise ValueError("no region with supported proxies")
    return enabled, by_region


def service_choices(name: str, enabled: list[str], direct: str, *, with_fallback: bool = False) -> list[str]:
    """Keep the original sing-box choices; opt in to shared fallback on Clash/Surge."""
    if name == "漏网之鱼":
        return ["节点选择", direct]
    choices = [*([FALLBACK] if with_fallback else []), *enabled, direct]
    defaults = {"苹果服务": direct, "港台番剧": direct,
                "人工智能": "日本节点", "TikTok": "日本节点",
                "GitHub": "香港节点", "微软服务": "美国节点"}
    if with_fallback:
        defaults.update({"交易所": "台湾节点", "谷歌服务": "日本节点",
                         "GitHub": FALLBACK, "国际媒体": FALLBACK})
    first = defaults.get(name, FALLBACK if with_fallback else None)
    if first in choices:
        choices.remove(first)
        choices.insert(0, first)
    return choices


def fallback_members(enabled: list[str]) -> list[str]:
    """Fallback must only reference automatically selected regional policies."""
    return [SPECIAL_AUTO if name == SPECIAL else name for name in enabled]


def _backup_members(entries):
    """Small on-device test group. Never rank mobile routes by a CI runner's RTT."""
    types = {"http": "http", "https": "http", "socks5": "socks5",
             "socks5-tls": "socks5", "hysteria2": "hysteria2"}
    families, seen = {}, set()
    for name, kind, server in entries:
        family = types.get(kind.lower())
        key = family, server.lower().strip("[]")
        if not family or not server or key in seen or re.search(r"[,=\r\n]", name):
            continue
        seen.add(key)
        regions = families.setdefault(family, {})
        regions.setdefault(region_of(name), []).append(name)

    def interleave(buckets):
        return [name for turn in zip_longest(*buckets) for name in turn if name]

    # Keep the Surge declaration short and limit work on mobile. The regular
    # regions still expose every eligible node, including the rest of these hosts.
    return interleave(interleave(regions.values()) for regions in families.values())[:24]


def _with_backup(name, choices, backup):
    if not backup or name == "漏网之鱼":
        return choices
    pos = len(choices) - int(choices[-1] == "国内直连")
    return [*choices[:pos], BACKUP, *choices[pos:]]


def groups_for_clash(names: list[str], *, backup=()) -> list[dict]:
    enabled, by_region = build_members(names)
    groups = [{"name": "节点选择", "type": "select", "proxies": _with_backup("节点选择", [FALLBACK, *enabled], backup),
               "icon": icon_url("节点选择")}]
    for name in SERVICES:
        choices = service_choices(name, enabled, "国内直连", with_fallback=True)
        groups.append({"name": name, "type": "select",
                       "proxies": _with_backup(name, choices, backup),
                       "icon": icon_url(name)})
    for name in enabled:
        group = {"name": name, "type": "select", "proxies": by_region[name],
                 "icon": icon_url(name)}
        if name != SPECIAL:
            group.update(type="url-test", url=TEST_URL,
                         interval=600, tolerance=50, lazy=True)
        groups.append(group)
    if backup:
        groups.append({"name": BACKUP, "type": "url-test", "proxies": backup, "url": TEST_URL,
                       "interval": 300, "tolerance": 50, "lazy": True, "icon": icon_url(FALLBACK)})
    if SPECIAL in enabled:
        groups.append({"name": SPECIAL_AUTO, "type": "url-test",
                       "proxies": by_region[SPECIAL], "url": TEST_URL,
                       "interval": 600, "tolerance": 50, "lazy": True,
                       "hidden": True, "icon": icon_url(SPECIAL_AUTO)})
    groups.append({"name": FALLBACK, "type": "fallback", "proxies": fallback_members(enabled),
                   "url": TEST_URL, "interval": 600, "lazy": True,
                   "hidden": True, "icon": icon_url(FALLBACK)})
    return groups


def _replace_yaml_root_group(text: str, groups: list[dict]) -> str:
    # Preserve existing DNS, proxy and rule formatting instead of re-dumping
    # the entire full profile (which would drop comments and rewrite nodes).
    new_part = yaml.safe_dump({"proxy-groups": groups}, allow_unicode=True,
                              sort_keys=False, width=1000).rstrip() + "\n"
    lines = text.splitlines(keepends=True)
    starts = [i for i, line in enumerate(lines)
              if re.match(r"^(?:proxy-groups|Proxy Group)\s*:", line)]
    if len(starts) > 1:
        raise ValueError("multiple root proxy group sections")
    if starts:
        a = starts[0]
        b = next((i for i in range(a + 1, len(lines))
                  if re.match(r"^[A-Za-z][^\n]*:\s*", lines[i])), len(lines))
        lines[a:b] = [new_part]
        return "".join(lines)
    insert = next((i for i, line in enumerate(lines)
                   if re.match(r"^(?:rules|Rule)\s*:", line)), None)
    if insert is None:
        raise ValueError("no rule root in Clash profile")
    lines.insert(insert, new_part)
    return "".join(lines)


def _add_clash_direct_alias(text: str) -> str:
    """Append a native Mihomo direct proxy without altering real proxy entries."""
    lines = text.splitlines(keepends=True)
    headers = [i for i, line in enumerate(lines)
               if re.fullmatch(r"(?:proxies|Proxy):[ \t]*\r?\n?", line)]
    if len(headers) != 1:
        raise ValueError("Clash proxy list must use a single block-style root")
    a = headers[0]
    b = next((i for i in range(a + 1, len(lines))
              if re.match(r"^[A-Za-z][^\n]*:", lines[i])), len(lines))
    if b <= a + 1:
        raise ValueError("empty Clash proxy block")
    # Group generation is already complete. A native outbound alias is not a group.
    first = next((re.match(r"^([ 	]*)-\s", line) for line in lines[a + 1:b]
                  if re.match(r"^[ 	]*-\s", line)), None)
    if first is None:
        raise ValueError("Clash proxy entries must use a block list")
    indent = first.group(1)
    alias = f"{indent}- name: 国内直连\n{indent}  type: direct\n"
    lines.insert(b, alias)
    return "".join(lines)


def _add_surge_direct_alias(text: str) -> str:
    """Surge built-in policy alias: one [Proxy] line, no extra selector."""
    if re.search(r"(?m)^国内直连[ \t]*=", text):
        raise ValueError("duplicate 国内直连 policy")
    marker = "[Proxy]\n"
    if text.count(marker) != 1:
        raise ValueError("expected one [Proxy] section")
    return text.replace(marker, marker + "国内直连 = direct\n", 1)


def _clash_layout(text: str) -> str:
    obj = yaml.safe_load(text)
    if not isinstance(obj, dict):
        raise ValueError("Clash profile is not a mapping")
    proxies = obj.get("proxies", obj.get("Proxy"))
    if not isinstance(proxies, list) or not proxies:
        raise ValueError("Clash profile has no nodes")
    names = [p.get("name") for p in proxies if isinstance(p, dict)]
    if len(names) != len(proxies) or not all(isinstance(n, str) and n for n in names):
        raise ValueError("invalid Clash proxy name")
    backup = _backup_members((p["name"], p.get("type", ""), p.get("server", "")) for p in proxies)
    result = _replace_yaml_root_group(text, groups_for_clash(names, backup=backup))
    result = _add_clash_direct_alias(result)
    changed = yaml.safe_load(result)
    changed_proxies = changed.get("proxies", changed.get("Proxy"))
    if changed_proxies != [*proxies, {"name": "国内直连", "type": "direct"}]:
        raise ValueError("node definitions changed while adding direct alias")
    if changed.get("rules", changed.get("Rule")) != obj.get("rules", obj.get("Rule")):
        raise ValueError("routing rules changed while generating groups")
    if changed.get("dns") != obj.get("dns"):
        raise ValueError("DNS changed while generating groups")
    return result


def _sections(text: str) -> list[tuple[str, int, int]]:
    headings = list(re.finditer(r"(?m)^\[([^\]\r\n]+)\][ \t]*$", text))
    return [(m.group(1).strip().lower(), m.start(), headings[i + 1].start()
             if i + 1 < len(headings) else len(text)) for i, m in enumerate(headings)]


def _surge_layout(text: str) -> str:
    sections = _sections(text)
    proxy = next(((a, b) for n, a, b in sections if n == "proxy"), None)
    if not proxy or not any(n == "rule" for n, _, _ in sections):
        raise ValueError("Surge profile lacks [Proxy] or [Rule]")
    entries = text[proxy[0]:proxy[1]].splitlines()[1:]
    names, candidates = [], []
    for line in entries:
        if not line.strip() or line.lstrip().startswith(("#", ";")):
            continue
        matched = re.match(r"\s*([^=\r\n]+?)\s*=\s*([A-Za-z][\w-]*)\s*,\s*([^,]*)", line)
        if matched:
            names.append(matched.group(1).strip())
            candidates.append((names[-1], matched[2], matched[3].strip()))
    enabled, _ = build_members(names)
    backup = _backup_members(candidates)
    main = _with_backup("节点选择", [FALLBACK, *enabled], backup)
    icon = lambda name: f"icon-url={icon_url(name)}"
    group_lines = ["[Proxy Group]",
                   "节点选择 = select, " + ", ".join([*main, icon("节点选择")])]
    for name in SERVICES:
        choices = service_choices(name, enabled, "国内直连", with_fallback=True)
        group_lines.append(f"{name} = select, {', '.join(_with_backup(name, choices, backup))}, {icon(name)}")
    for name in enabled:
        if name == SPECIAL:
            excluded = "|".join([*(prefix for _, prefix in REGIONS), "国内直连$"])
            pattern = f"^(?!(?:{excluded}))"
        else:
            pattern = "^" + next(p for n, p in REGIONS if n == name)
        kind = "select" if name == SPECIAL else "smart"
        group_lines.append(f"{name} = {kind}, include-all-proxies=true, "
                           f"policy-regex-filter={pattern}, {icon(name)}")
        if name == SPECIAL:
            group_lines.append(f"{SPECIAL_AUTO} = smart, include-all-proxies=true, "
                               f"policy-regex-filter={pattern}, hidden=1, {icon(SPECIAL_AUTO)}")
    if backup:
        group_lines.append(f"{BACKUP} = url-test, {', '.join(backup)}, url={TEST_URL}, "
                           f"interval=300, tolerance=50, {icon(FALLBACK)}")
    group_lines.append(f"{FALLBACK} = fallback, {', '.join(fallback_members(enabled))}, "
                       f"url={TEST_URL}, interval=600, hidden=1, "
                       f"no-alert=1, {icon(FALLBACK)}")
    replacement = "\n".join(group_lines) + "\n\n"
    existing = next(((a, b) for n, a, b in sections if n == "proxy group"), None)
    if existing:
        updated = text[:existing[0]] + replacement + text[existing[1]:]
    else:
        rule_start = next(a for n, a, _ in sections if n == "rule")
        updated = text[:rule_start] + replacement + text[rule_start:]
    return _add_surge_direct_alias(updated)


def apply_profile_layout(profile: str, target: str) -> str:
    if not profile or not profile.strip():
        raise ValueError("empty profile")
    if target == "clash":
        return _clash_layout(profile)
    if target == "surge":
        return _surge_layout(profile)
    raise ValueError(f"unsupported layout target: {target}")
