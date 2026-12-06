"""Derive Smart client profiles from the already validated standard Clash output."""
from __future__ import annotations

from copy import deepcopy
import yaml

from .profile_layout import REGIONS, SPECIAL, SPECIAL_AUTO, FALLBACK, _replace_yaml_root_group

SMART_OUTPUTS = (("clash-smart", "clash-smart.yaml"),
                 ("flclash-smart", "flclash-smart.yaml"))
REGION_SMART = {name: name.removesuffix("节点") + "Smart" for name, _ in REGIONS}
SPECIAL_SMART = "特殊Smart"


def _smart(group: dict, name: str, *, hidden: bool) -> dict:
    result = deepcopy(group)
    result.update(name=name, type="smart", uselightgbm=False, collectdata=False)
    if hidden:
        result["hidden"] = True
    else:
        result.pop("hidden", None)
    return result


def derive_smart_profile(profile: str, variant: str) -> str:
    """Only replace proxy-groups; fail rather than emit an incomplete profile."""
    if variant not in {name for name, _ in SMART_OUTPUTS}:
        raise ValueError("unknown Smart profile variant")
    source = yaml.safe_load(profile)
    if not isinstance(source, dict) or not isinstance(source.get("proxy-groups"), list):
        raise ValueError("invalid standard Clash policy groups")
    if not source.get("rules", source.get("Rule")) or source.get("rule-providers"):
        raise ValueError("expected complete inline Clash rules")
    proxies = source.get("proxies", source.get("Proxy"))
    if not isinstance(proxies, list) or not proxies:
        raise ValueError("missing proxy list")
    node_names = [p["name"] for p in proxies]
    if len(set(node_names)) != len(node_names):
        raise ValueError("duplicate proxy names")
    nodes = set(node_names)
    original = source["proxy-groups"]
    by_name = {g["name"]: g for g in original}
    if len(by_name) != len(original) or nodes.intersection(by_name):
        raise ValueError("duplicate policy names or node collision")
    if (SPECIAL in by_name) != (SPECIAL_AUTO in by_name):
        raise ValueError("inconsistent special region policies")
    if SPECIAL in by_name and (by_name[SPECIAL]["type"] != "select" or
                              by_name[SPECIAL_AUTO]["proxies"] != by_name[SPECIAL]["proxies"]):
        raise ValueError("invalid special region members")
    enabled = [name for name in REGION_SMART if name in by_name]
    expected = [*enabled, *([SPECIAL_AUTO] if SPECIAL in by_name else [])]
    if not expected or by_name[FALLBACK]["type"] != "fallback" or by_name[FALLBACK]["proxies"] != expected:
        raise ValueError("unexpected standard fallback members")
    dual = variant == "flclash-smart"
    renamed = {SPECIAL_AUTO: SPECIAL_SMART}
    if dual:
        renamed.update({name: REGION_SMART[name] for name in enabled})
    new_names = {renamed[name] for name in expected if name in renamed}
    if new_names.intersection(nodes | set(by_name)):
        raise ValueError("Smart policy name collision")
    groups = []
    for group in original:
        name = group["name"]
        if not group.get("icon") or not group.get("proxies"):
            raise ValueError(f"missing icon or policy members: {name}")
        if name in expected:
            if group["type"] != "url-test" or not set(group["proxies"]) <= nodes or "国内直连" in group["proxies"]:
                raise ValueError(f"invalid automatic policy: {name}")
            smart_name = renamed.get(name, name)
            if dual and name != SPECIAL_AUTO:
                # Explicitly preserve icon on both layers. The UI renders the
                # select layer; the core executes the Smart child.
                groups.append({"name": name, "type": "select", "icon": group["icon"],
                               "proxies": [smart_name, *group["proxies"]]})
            groups.append(_smart(group, smart_name, hidden=dual or name == SPECIAL_AUTO))
        elif name == FALLBACK:
            updated = deepcopy(group)
            updated.update(proxies=[renamed.get(n, n) for n in expected], hidden=True, lazy=False)
            groups.append(updated)
        else:
            if SPECIAL_AUTO in group["proxies"]:
                raise ValueError(f"unexpected special automatic reference: {name}")
            groups.append(deepcopy(group))
    # Verify all edges, all Smart leaves, and absence of cycles.
    index = {g["name"]: g for g in groups}
    if len(index) != len(groups) or nodes.intersection(index):
        raise ValueError("duplicate generated group name")
    done, active = set(), set()
    def visit(name):
        if name in done:
            return
        if name in active:
            raise ValueError("cyclic Smart policy reference")
        active.add(name)
        g = index[name]
        for member in g["proxies"]:
            if member in index:
                if g["type"] == "smart":
                    raise ValueError("Smart policy must contain independent nodes")
                visit(member)
            elif member not in nodes and member not in {"DIRECT", "REJECT"}:
                raise ValueError(f"missing policy reference: {member}")
        active.remove(name)
        done.add(name)
    for name in index:
        visit(name)
    if any(index[name]["type"] != "smart" for name in index[FALLBACK]["proxies"]):
        raise ValueError("fallback must reference Smart policies only")
    result = _replace_yaml_root_group(profile, groups)
    parsed = yaml.safe_load(result)
    if parsed.get("proxy-groups") != groups or {k:v for k,v in parsed.items() if k != "proxy-groups"} != {k:v for k,v in source.items() if k != "proxy-groups"}:
        raise ValueError("Smart derivation changed non-policy configuration")
    return result
