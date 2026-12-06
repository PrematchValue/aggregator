"""Offline regression checks for both Smart derivatives and publishing."""
from pathlib import Path
import sys
import unittest
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "subscribe"))
from profile_layout import apply_profile_layout, REGIONS
from extensions.smart_profiles import derive_smart_profile, SMART_OUTPUTS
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
                self.assertEqual(result, {k:v for k,v in standard.items() if k != "proxy-groups"})
                dual = variant == "flclash-smart"
                fallback = []
                for region, _ in REGIONS:
                    inner = region.removesuffix("节点") + "Smart" if dual else region
                    fallback.append(inner)
                    self.assertEqual(groups[inner]["type"], "smart")
                    self.assertEqual(groups[inner]["proxies"], orig[region]["proxies"])
                    self.assertEqual(groups[inner]["icon"], orig[region]["icon"])
                    self.assertEqual(groups[inner].get("hidden", False), dual)
                    self.assertIs(groups[inner]["uselightgbm"], False)
                    self.assertIs(groups[inner]["collectdata"], False)
                    if dual:
                        self.assertEqual(groups[region]["type"], "select")
                        self.assertEqual(groups[region]["proxies"], [inner, *orig[region]["proxies"]])
                        self.assertEqual(groups[region]["icon"], orig[region]["icon"])
                        self.assertFalse(groups[region].get("hidden"))
                        order = list(groups)
                        self.assertEqual(order.index(inner), order.index(region)+1)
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

    def test_collision_and_invalid_fallback_rejected(self):
        for variant, _ in SMART_OUTPUTS:
            with self.assertRaises(ValueError):
                derive_smart_profile(base(["特殊Smart"]), variant)
            doc = yaml.safe_load(base(NAMES))
            next(g for g in doc["proxy-groups"] if g["name"] == "故障转移")["proxies"] = ["特殊节点"]
            with self.assertRaises(ValueError):
                derive_smart_profile(yaml.safe_dump(doc, allow_unicode=True), variant)

    def test_publish_independence(self):
        targets = [("convert_clash", "clash.yaml", "clash"), ("convert_v2ray", "v2ray.txt", "v2ray")]
        self.assertEqual(publication_groups(targets, {"clash.yaml":"base", "flclash-smart.yaml":"fl", "v2ray.txt":"v"}),
                         [("clash", ["clash.yaml"]), ("flclash-smart", ["flclash-smart.yaml"]), ("v2ray", ["v2ray.txt"])])
        self.assertEqual(publication_groups(targets, {"clash.yaml":"base", "clash-smart.yaml":"smart"}),
                         [("clash", ["clash.yaml"]), ("clash-smart", ["clash-smart.yaml"])])
        self.assertEqual(publication_groups(targets, {"clash-smart.yaml":"stale", "v2ray.txt":"v"}), [("v2ray", ["v2ray.txt"])])

    def test_upstream_protection_and_output_hook(self):
        wf = (ROOT / ".github/workflows/collect.yaml").read_text(encoding="utf-8")
        self.assertIn("subscribe/extensions", wf)
        self.assertIn("tests/test_smart_profiles.py", wf)
        code = (ROOT / "subscribe/collect.py").read_text(encoding="utf-8")
        self.assertIn('if "clash.yaml" in records:', code)
        self.assertIn('derive_smart_profile(standard_clash, smart_target)', code)
        self.assertIn('failed_targets[smart_target]', code)
        self.assertLess(code.index('derive_smart_profile(standard_clash, smart_target)'), code.index('groups = publication_groups(targets, records)'))


if __name__ == "__main__":
    unittest.main()
