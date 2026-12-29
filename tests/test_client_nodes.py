"""Regression cases for malformed source nodes and converted Surge/Mihomo input."""
from base64 import b64encode
from collections import Counter
from copy import deepcopy
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "subscribe"))
from extensions import client_nodes as client
from extensions.profile_layout import apply_profile_layout
from extensions.smart_profiles import derive_smart_profile
from extensions.surge_provider import check_surge, proxy_lines_only
from extensions.verified_nodes import merge_candidates


def proxy(**props):
    return {"name": "🇯🇵 日本 001", "type": "trojan", "server": "edge.example", "port": 443,
            "password": "test-only", **props}


def surge(*lines):
    return "[General]\nloglevel = notify\n[Proxy]\n" + "\n".join(lines) + "\n[Rule]\nFINAL,DIRECT\n"


def clash(*nodes):
    return yaml.safe_dump({"dns": {"enable": True}, "proxies": list(nodes),
                           "proxy-groups": [], "rules": ["MATCH,漏网之鱼"]}, allow_unicode=True, sort_keys=False)


class InputTests(unittest.TestCase):
    def test_relative_path_is_fixed_without_mutation_and_before_dedup(self):
        raw = proxy(network="ws", **{"ws-opts": {"path": "Ab-X-vm?ed=2048&v=A%2CB", "headers": {"Host": "A"}}})
        saved = deepcopy(raw)
        previous = deepcopy(raw)
        previous["ws-opts"]["path"] = "/" + previous["ws-opts"]["path"]
        stats = Counter()
        nodes, old = merge_candidates(client.normalize_nodes([raw], stats),
                                      client.normalize_nodes([previous], stats))
        self.assertEqual((nodes, old), ([previous], 0))
        self.assertEqual(raw, saved)
        self.assertEqual(stats["字段修正"], 1)

    def test_snapshot_and_fresh_nodes_are_normalized_identically(self):
        raw = proxy(type="hysteria2", sni="example.com,jp,jp")
        stats = Counter()
        a = client.normalize_nodes([raw], stats)
        b = client.normalize_nodes([raw], stats)
        self.assertEqual(a, [dict(raw, sni="example.com")])
        self.assertEqual(merge_candidates(a, b), (a, 0))
        self.assertEqual(client.normalize_nodes(a, stats), a)
        self.assertEqual(stats["字段修正"], 2)

    def test_known_and_multiply_escaped_labels_only(self):
        for value in ("example.com,jp", "example.com,JP,jp", "example.com%252Cjp%2cjp",
                      "example.com%2525252Cjp"):
            with self.subTest(value=value):
                self.assertEqual(client.server_name(value), "example.com")
        for value in ("example.com,other.example", "example.com,hk,jp", "example.com,udp=true",
                      "example.com%23noise", "example.com\nnew=on", "https://example.com", "a..example",
                      "example.com,zz", ",jp", 99, ["example.com"]):
            with self.subTest(value=value), self.assertRaises(ValueError):
                client.server_name(value)

    def test_keep_ip_off_and_other_transports(self):
        for name in ("off", "192.0.2.8", "2001:db8::2", "test.example.", "测试.example"):
            self.assertEqual(client.server_name(name), name)
        raw = proxy(network="grpc", path="unrelated", **{"grpc-opts": {"grpc-service-name": "KeepCase"}})
        self.assertEqual(client.normalize_nodes([raw], Counter()), [raw])

    def test_unquoted_sni_off_is_str_and_tls_flags_remain_boolean(self):
        profile = ("proxies:\n  - {name: jp, type: hysteria2, server: node.example, port: 443, "
                   "sni: off, skip-cert-verify: false}\n  - {name: jp2, type: vmess, server: node.example, "
                   "port: 444, servername: off, tls: true}\nrules: [MATCH]\n")
        with patch.object(client, "core_filter", side_effect=lambda ns, stats: ns):
            output = yaml.safe_load(client.check_clash(profile, Counter()))
        a, b = output["proxies"]
        self.assertEqual((a["sni"], b["servername"]), ("off", "off"))
        self.assertIs(a["skip-cert-verify"], False)
        self.assertIs(b["tls"], True)

    def test_legacy_path_and_servername(self):
        raw = proxy(servername="test.example,jp", **{"ws-path": "?ed=2048"})
        self.assertEqual(client.normalize_nodes([raw], Counter()),
                         [dict(raw, servername="test.example", **{"ws-path": "/?ed=2048"})])
        self.assertEqual(client.ws_path(""), "/")
        self.assertEqual(client.ws_path("/A%2cB?u=x=y"), "/A%2cB?u=x=y")

    def test_unrecoverable_nodes_are_independent(self):
        batch = [proxy(), proxy(sni="a.example,b.example"), proxy(**{"ws-opts": {"path": ["not valid"]}}),
                 proxy(**{"ws-path": "http://wrong.example"}), proxy(port=0), proxy(port=65536),
                 proxy(server="a.example,extra"), proxy(**{"ws-opts": {"path": "a\nb"}})]
        stats = Counter()
        self.assertEqual(client.normalize_nodes(batch, stats), batch[:1])
        self.assertEqual(stats["字段异常剔除"], len(batch) - 1)


class SurgeTests(unittest.TestCase):
    def test_ss2022_chacha_isolated_before_groups_and_policy_path(self):
        key = b64encode(bytes(range(32))).decode()
        bad = ("🇩🇪 德国 023 = ss, bad.example, 443, encrypt-method=2022-blake3-chacha20-poly1305, "
               f"password={key}, udp-relay=true")
        good = ('🇯🇵 日本 001 = ss, ok.example, 443, password="p,a==", '
                'encrypt-method=chacha20-ietf-poly1305, udp-relay=true')
        stats = Counter()
        filtered = check_surge(surge(bad, good), stats)
        self.assertEqual(filtered, surge(good))
        self.assertEqual(stats, {"字段异常剔除": 1, "SS 加密方式异常": 1, "保留": 1})
        full = apply_profile_layout(filtered, "surge")
        self.assertNotIn("德国 023", full)
        self.assertNotIn("特殊节点 =", full)
        self.assertEqual(proxy_lines_only(full), good + "\n")
        self.assertEqual(proxy_lines_only(bad + "\n" + good), good + "\n")
        with self.assertRaises(ValueError):
            check_surge(surge(bad), Counter())
        with self.assertRaises(ValueError):
            proxy_lines_only(bad)

    def test_ss2022_aes_single_and_identity_keys_survive_unchanged(self):
        for bits in (128, 256):
            key = b64encode(bytes(range(bits // 8))).decode()
            user = b64encode(bytes(reversed(range(bits // 8)))).decode()
            for password in (key, f'"{key}:{user}"'):
                line = (f"test = ss, edge.example, 443, password={password}, "
                        f"encrypt-method=2022-blake3-aes-{bits}-gcm")
                with self.subTest(bits=bits, pair=":" in password):
                    self.assertEqual(check_surge(surge(line), Counter()), surge(line))
                    self.assertEqual(proxy_lines_only(line), line + "\n")

    def test_ss_missing_unknown_duplicate_methods_and_malformed_keys(self):
        key = b64encode(bytes(16)).decode()
        aes = "encrypt-method=2022-blake3-aes-128-gcm, password="
        bad = ("password=x", "encrypt-method=, password=x", "encrypt-method=unknown, password=x",
               "encrypt-method=aes-128-ccm, password=x", "encrypt-method=aes-128-gcm",
               'encrypt-method=aes-256-gcm, password=""',
               "encrypt-method=aes-256-gcm, ENCRYPT-METHOD=none, password=x",
               aes + "not-base64!", aes + key + ":", aes + f"{key}:{key}:{key}",
               aes + key + ":" + b64encode(bytes(32)).decode(),
               f"encrypt-method=2022-blake3-aes-256-gcm, password={key}")
        good = "ok = ss, edge.example, 443, encrypt-method=xchacha20-ietf-poly1305, password=test"
        stats = Counter()
        rendered = check_surge(surge(good, *(f"n{i} = ss, e, 443, {s}" for i, s in enumerate(bad))), stats)
        self.assertEqual(rendered, surge(good))
        self.assertEqual(stats["字段异常剔除"], len(bad))
        self.assertEqual(stats["SS 加密方式异常"], 4)

    def test_ss_canonical_spelling_only_no_fallback_or_credential_edits(self):
        text = surge('A = ss, h, 443, encrypt-method="AES-128-GCM", password="A,bc=="',
                     'B = ss, h, 443, encrypt-method=none',
                     'C = ss, h, 443, encrypt-method=aes-256-cfb, password=AbC==',
                     'D = trojan, h, 443, password="encrypt-method=unknown,ss"')
        stats = Counter()
        result = check_surge(text, stats)
        self.assertEqual(result, text.replace('"AES-128-GCM"', "aes-128-gcm"))
        self.assertEqual(check_surge(result, Counter()), result)
        self.assertEqual(stats["字段修正"], 1)

    def test_two_ios_reports_and_provider_use_the_same_repaired_lines(self):
        first = "🇯🇵 日本 012 = vmess, edge.example, 8880, username=fixture, tls=false, ws=true, ws-path=abc-vm, udp-relay=true"
        second = "🇯🇵 日本 002 = hysteria2, edge.example, 8443, password=fixture, sni=example.com,jp,jp, udp-relay=true"
        stats = Counter()
        rendered = check_surge(surge(first, second), stats)
        self.assertEqual(rendered, surge(first.replace("=abc-vm", "=/abc-vm"), second.replace(",jp,jp", "")))
        self.assertEqual(stats["字段修正"], 2)
        self.assertEqual(check_surge(rendered, Counter()), rendered)
        final = apply_profile_layout(rendered, "surge")
        pure = proxy_lines_only(final)
        self.assertIn("ws-path=/abc-vm", pure)
        self.assertIn("sni=example.com, udp-relay=true", pure)
        self.assertNotIn("国内直连", pure)
        self.assertEqual(len(pure.splitlines()), 2)
        self.assertTrue(all(line in final for line in pure.splitlines()))

    def test_not_global_replace_keep_quotes_credential_padding_and_positionals(self):
        value = surge('🇯🇵 日本 001 = trojan, e.example, 443, password="a,b==", sni=test.example',
                      '🇺🇸 美国 001 = vmess, b, 80, ws=true, ws-path="/A,b?key=a=b", ws-headers=Host:example.com',
                      '🇭🇰 香港 001 = socks5, e, 8888, alice, xyz, udp-relay=true',
                      '🇭🇰 香港 002 = ss, h, 80, password=abc==, encrypt-method=aes-128-gcm',
                      'DIRECT = direct', '# sni=sample,us')
        self.assertEqual(check_surge(value, Counter()), value)

    def test_bad_surges_do_not_leave_empty_country_groups(self):
        good = '🇺🇸 美国 001 = trojan, e, 443, password=abc'
        profile = surge(good, '🇯🇵 日本 001 = vmess, host, 80, ws-path=bad path',
                        '🇯🇵 日本 002 = hysteria2, h, 443, sni=a.example,b.example, udp-relay=true',
                        '🇯🇵 日本 003 = trojan, h, 443, password=abc,orphan',
                        '🇯🇵 日本 004 = trojan, h, 443, sni=a.example, sni=b.example',
                        '🇯🇵 日本 005 = trojan, h, 443, password="unfinished',
                        '🇯🇵 日本 006 = trojan, h, 0, password=a')
        stats = Counter()
        result = apply_profile_layout(check_surge(profile, stats), "surge")
        self.assertNotIn("日本节点", result)
        self.assertEqual(proxy_lines_only(result), good + "\n")
        self.assertEqual(stats["字段异常剔除"], 6)

    def test_empty_or_ambiguous_surge_never_replaces_last_publication(self):
        for profile in ("", surge("国内直连 = direct"), surge("node = trojan, e, 0"),
                        surge("p = ss, h, 2") + "[Proxy]\n"):
            with self.subTest(profile=profile), self.assertRaises(ValueError):
                check_surge(profile, Counter())


class MihomoTests(unittest.TestCase):
    def test_surge_ss_method_filter_is_not_shared_by_clash_or_smart(self):
        node = proxy(type="ss", cipher="2022-blake3-chacha20-poly1305",
                     password=b64encode(bytes(range(32))).decode())
        self.assertEqual(client.normalize_nodes([node], Counter()), [node])
        with patch.object(client, "core_filter", side_effect=lambda n, s: n):
            source = client.check_clash(clash(node), Counter())
        standard = apply_profile_layout(source, "clash")
        for profile in (standard, derive_smart_profile(standard, "clash-smart")):
            self.assertIn(node, yaml.safe_load(profile)["proxies"])

    def test_checked_nodes_are_shared_by_regular_and_smart(self):
        good = proxy(network="ws", **{"ws-opts": {"path": "stream"}})
        broken = proxy(name="🇺🇸 美国 001", sni="x.example,foo.example")
        with patch.object(client, "core_filter", side_effect=lambda n, s: n):
            original = client.check_clash(clash(good, broken), Counter())
        standard = apply_profile_layout(original, "clash")
        smart = derive_smart_profile(standard, "clash-smart")
        for body in (standard, smart):
            doc = yaml.safe_load(body)
            self.assertEqual(doc["proxies"][0]["ws-opts"]["path"], "/stream")
            self.assertEqual(len(doc["proxies"]), 2)
            self.assertNotIn("美国节点", body)
            self.assertEqual(doc["dns"], {"enable": True})
        self.assertEqual(yaml.safe_load(standard)["rules"], ["MATCH,漏网之鱼"])
        self.assertEqual(yaml.safe_load(smart)["rules"][-2:], ["GEOIP,CN,国内直连", "MATCH,漏网之鱼"])
        self.assertEqual(yaml.safe_load(standard)["proxies"], yaml.safe_load(smart)["proxies"])

    def test_empty_clash_is_rejected(self):
        with self.assertRaises(ValueError):
            client.check_clash(clash(proxy(sni="x,y")), Counter())

    def test_isolates_only_reproduced_failures_and_rechecks(self):
        items = [proxy(), proxy(name="bad"), proxy(name="third"), proxy(name="bad2")]
        with patch("executable.which_bin", return_value=(sys.executable, "")), \
             patch.object(client, "_core_test", side_effect=[1, 0, 2, 0, None]) as test:
            stats = Counter()
            result = client.core_filter(items, stats)
            self.assertEqual(result, [items[0], items[2]])
            self.assertEqual(stats["内核解析剔除"], 2)
            self.assertEqual(test.call_args_list[-1].args[0], result)
            self.assertEqual(len(items), 4)

    def test_all_bad_or_unconfirmed_error_fails_closed(self):
        with patch("executable.which_bin", return_value=(sys.executable, "")):
            for indices, error in (([0, 0], ValueError), ([0, None], RuntimeError)):
                with patch.object(client, "_core_test", side_effect=indices), self.assertRaises(error):
                    client.core_filter([proxy()], Counter())

    def test_command_never_logs_credentials_or_propagates_secrets(self):
        with tempfile.TemporaryDirectory() as tmp:
            def run(args, **kw):
                self.assertIn("-t", args)
                self.assertNotIn("GIST_PAT", kw["env"])
                self.assertEqual(yaml.safe_load(Path(args[-1]).read_text())["proxies"], [proxy()])
                return subprocess.CompletedProcess(args, 1, b"Parse config error: proxy 0: sample-password")
            with patch("subprocess.run", side_effect=run):
                self.assertEqual(client._core_test([proxy()], Path("core"), Path(tmp)), 0)
            for output in (b"failed: sample-password", b"proxy 9: sample-password"):
                with patch("subprocess.run", return_value=subprocess.CompletedProcess([], 1, output)), \
                     self.assertRaises(RuntimeError) as error:
                    client._core_test([proxy()], Path("core"), Path(tmp))
                self.assertNotIn("sample-password", str(error.exception))

    def test_candidate_names_do_not_collide_or_leak_into_output(self):
        batch = [proxy(), proxy(server="alt.example")]
        with patch("executable.which_bin", return_value=(sys.executable, "")), \
             patch.object(client, "_core_test", return_value=None) as test:
            self.assertEqual(client.core_filter(batch, Counter(), candidates=True), batch)
            self.assertEqual(len({n["name"] for n in test.call_args.args[0]}), 2)
            self.assertEqual(batch[0]["name"], "🇯🇵 日本 001")
