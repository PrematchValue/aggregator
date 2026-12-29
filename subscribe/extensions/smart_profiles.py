"""Derive Smart client profiles from the already validated standard Clash output."""
from __future__ import annotations

from copy import deepcopy
import yaml

from .external_rule_sets import smart_rules
from .node_dns import _replace_root_block
from .profile_layout import REGIONS, SPECIAL, SPECIAL_AUTO, FALLBACK, _replace_yaml_root_group

SMART_OUTPUTS = (("clash-smart", "clash-smart.yaml"),)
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
    """Derive Smart groups and providers without modifying the standalone Mi profile."""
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
    enabled = [name for name, _ in REGIONS if name in by_name]
    expected = [*enabled, *([SPECIAL_AUTO] if SPECIAL in by_name else [])]
    if not expected or by_name[FALLBACK]["type"] != "fallback" or by_name[FALLBACK]["proxies"] != expected:
        raise ValueError("unexpected standard fallback members")
    renamed = {SPECIAL_AUTO: SPECIAL_SMART}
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
            groups.append(_smart(group, smart_name, hidden=name == SPECIAL_AUTO))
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
    providers, rules = smart_rules(set(index) | (nodes & {"国内直连"}))
    key = "rules" if "rules" in source else "Rule"
    result = _replace_root_block(result, key, rules)
    result = _replace_root_block(result, "rule-providers", providers)
    expected_doc = {**source, "proxy-groups": groups, key: rules, "rule-providers": providers}
    if yaml.safe_load(result) != expected_doc:
        raise ValueError("Smart derivation changed unrelated configuration")
    return result
