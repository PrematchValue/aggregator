"""Offline regression checks for the shared Smart profile and publishing."""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "subscribe"))
from profile_layout import apply_profile_layout, REGIONS
from extensions.smart_profiles import derive_smart_profile, SMART_OUTPUTS
from extensions.external_rule_sets import RAW_BASE, registry, tag_for
from output_publish import publication_groups

NAMES = [prefix + "001" for _, prefix in REGIONS] + ["🇩🇪 德国 001", "🇩🇪 德国 002"]


def base(names):
    return apply_profile_layout(yaml.safe_dump({
        "ipv6": True,
        "dns": {"enable": True, "nameserver-policy": {"node.example": ["https://doh.pub/dns-query"]}},
        "proxies": [{"name": n, "type": "ss", "server": "node.example", "port": 443,
                     "cipher": "aes-128-gcm", "password": "dummy"} for n in names],
        "proxy-groups": [],
        "rules": ["DOMAIN-SUFFIX,aave.com,冷钱包", "DOMAIN-SUFFIX,bybit.com,交易所", "MATCH,漏网之鱼"],
    }, allow_unicode=True, sort_keys=False), "clash")


class SmartProfilesTests(unittest.TestCase):
    def test_all_regions_and_identical_non_group_data(self):
        source = base(NAMES)
        standard = yaml.safe_load(source)
        orig = {g["name"]: g for g in standard["proxy-groups"]}
        for variant, _ in SMART_OUTPUTS:
            with self.subTest(variant=variant):
                result = yaml.safe_load(derive_smart_profile(source, variant))
                groups = {g["name"]: g for g in result.pop("proxy-groups")}
                providers, rules = result.pop("rule-providers"), result.pop("rules")
                self.assertNotIn("rule-providers", standard)
                self.assertEqual(result, {k:v for k,v in standard.items() if k not in ("proxy-groups", "rules")})
                self.assertEqual(rules[-2:], ["GEOIP,CN,国内直连", "MATCH,漏网之鱼"])
                items = registry()[:-2]
                self.assertEqual(len(providers), len(items))
                for entry, rule in zip(items, rules[:-2], strict=True):
                    path, policy = entry["ruleset"], entry["group"]
                    tag = tag_for(path)
                    policy = "国内直连" if policy == "DIRECT" else policy
                    self.assertEqual(rule, f"RULE-SET,{tag},{policy}")
                    self.assertEqual(providers[tag], {
                        "type": "http", "behavior": "classical", "format": "text",
                        "url": RAW_BASE + path, "interval": 86400, "proxy": "GitHub",
                        "path": f"./ruleset/aggregator/{tag}.list",
                    })
                fallback = []
                for region, _ in REGIONS:
                    inner = region
                    fallback.append(inner)
                    self.assertEqual(groups[inner]["type"], "smart")
                    self.assertEqual(groups[inner]["proxies"], orig[region]["proxies"])
                    self.assertEqual(groups[inner]["icon"], orig[region]["icon"])
                    self.assertFalse(groups[inner].get("hidden", False))
                    self.assertIs(groups[inner]["uselightgbm"], False)
                    self.assertIs(groups[inner]["collectdata"], False)
                self.assertEqual(groups["特殊节点"], orig["特殊节点"])
                self.assertNotIn("特殊自动", groups)
                self.assertEqual(groups["特殊Smart"]["type"], "smart")
                self.assertIs(groups["特殊Smart"]["hidden"], True)
                self.assertEqual(groups["特殊Smart"]["icon"], orig["特殊节点"]["icon"])
                self.assertEqual(groups["特殊Smart"]["proxies"], NAMES[-2:])
                self.assertEqual(groups["故障转移"]["proxies"], [*fallback, "特殊Smart"])
                self.assertIs(groups["故障转移"]["hidden"], True)
                self.assertIs(groups["故障转移"]["lazy"], False)
                self.assertEqual(groups["故障转移"]["icon"], orig["故障转移"]["icon"])
                for name in ("节点选择", "人工智能", "交易所", "冷钱包", "GitHub", "国际媒体", "漏网之鱼"):
                    self.assertEqual(groups[name], orig[name])
        self.assertEqual(orig["特殊自动"]["type"], "url-test")
        self.assertTrue(orig["特殊自动"]["hidden"])

    def test_missing_regions_and_only_special(self):
        for names in ([NAMES[0]], [NAMES[-1]], [NAMES[0], NAMES[-1]]):
            for variant, _ in SMART_OUTPUTS:
                with self.subTest(names=names, variant=variant):
                    groups = {g["name"]:g for g in yaml.safe_load(derive_smart_profile(base(names), variant))["proxy-groups"]}
                    has_special = NAMES[-1] in names
                    self.assertEqual("特殊节点" in groups, has_special)
                    self.assertEqual("特殊Smart" in groups, has_special)
                    for n in groups["故障转移"]["proxies"]:
                        self.assertEqual(groups[n]["type"], "smart")
                    if has_special:
                        self.assertEqual(groups["故障转移"]["proxies"][-1], "特殊Smart")
                    self.assertNotIn("日本节点", groups)

    def test_bundled_core_parses_all_classical_snapshots_offline(self):
        from executable import which_bin
        from extensions.client_nodes import core_binary, write_core_config

        if not sys.platform.startswith("linux") or not (ROOT / "clash" / which_bin()[0]).is_file():
            self.skipTest("GitHub checkout includes the Linux core")
        doc = yaml.safe_load(derive_smart_profile(base(NAMES), "clash-smart"))
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            # Exercise the complete rules and all text files. The collection kernel
            # need not support the client's Smart scheduler or download anything.
            shutil.copyfile(ROOT / "clash/Country.mmdb", folder / "Country.mmdb")
            for tag, provider in doc["rule-providers"].items():
                dest = folder / provider["path"]
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / "subconverter" / provider["url"].removeprefix(RAW_BASE), dest)
                doc["rule-providers"][tag] = {"type": "file", "path": provider["path"],
                                              "format": provider["format"], "behavior": provider["behavior"]}
            for group in doc["proxy-groups"]:
                if group["type"] == "smart":
                    group["type"] = "url-test"
            doc.pop("dns")
            path = folder / "offline.yaml"
            write_core_config(path, doc)
            result = subprocess.run([str(core_binary(folder)), "-t", "-d", tmp, "-f", str(path)],
                                    cwd=tmp, capture_output=True, timeout=25)
            self.assertEqual(result.returncode, 0, result.stdout[-1000:])

    def test_collision_and_invalid_fallback_rejected(self):
        for variant, _ in SMART_OUTPUTS:
            with self.assertRaises(ValueError):
                derive_smart_profile(base(["特殊Smart"]), variant)
            doc = yaml.safe_load(base(NAMES))
            next(g for g in doc["proxy-groups"] if g["name"] == "故障转移")["proxies"] = ["特殊节点"]
            with self.assertRaises(ValueError):
                derive_smart_profile(yaml.safe_dump(doc, allow_unicode=True), variant)

    def test_publish_independence(self):
        self.assertEqual(SMART_OUTPUTS, (("clash-smart", "clash-smart.yaml"),))
        with self.assertRaises(ValueError):
            derive_smart_profile(base(NAMES), "flclash-smart")
        targets = [("convert_clash", "clash.yaml", "clash"), ("convert_v2ray", "v2ray.txt", "v2ray")]
        self.assertEqual(publication_groups(targets, {"clash.yaml":"base", "flclash-smart.yaml":"fl", "v2ray.txt":"v"}),
                         [("clash", ["clash.yaml"]), ("v2ray", ["v2ray.txt"])])
        self.assertEqual(publication_groups(targets, {"clash.yaml":"base", "clash-smart.yaml":"smart"}),
                         [("clash", ["clash.yaml"]), ("clash-smart", ["clash-smart.yaml"])])
        self.assertEqual(publication_groups(targets, {"clash-smart.yaml":"stale", "v2ray.txt":"v"}), [("v2ray", ["v2ray.txt"])])

    def test_upstream_protection_and_output_hook(self):
        wf = (ROOT / ".github/workflows/collect.yaml").read_text(encoding="utf-8")
        self.assertIn("subscribe/extensions", wf)
        self.assertIn("tests/test_smart_profiles.py", wf)
        code = (ROOT / "subscribe/extensions/profile_publish.py").read_text(encoding="utf-8")
        self.assertIn('if "clash.yaml" in records:', code)
        self.assertIn('derive_smart_profile(standard_clash, smart_target)', code)
        self.assertIn('failed_targets[smart_target]', code)
        self.assertLess(code.index('derive_smart_profile(standard_clash, smart_target)'), code.index('groups = publication_groups(targets, records)'))


if __name__ == "__main__":
    unittest.main()
