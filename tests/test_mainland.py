"""No Internet or real subscriptions. Only fixed synthetic exits and TLS mocks."""
import json
import ssl
import sys
import unittest
from collections import Counter, defaultdict
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "subscribe"))
import airport
import subconverter
from extensions import connection_check as live, mainland as cn
from extensions.client_nodes import normalize_nodes
from extensions.surge_provider import check_surge

CN = cn.Exit("223.5.5.5", "CN", "电信", "guangdong")
JP = cn.Exit("1.1.1.1", "JP")
INF = float("inf")


def node(i, **options):
    return {"name": f"节点 {i}", "server": f"test{i}.example", "port": 443, "type": "ss",
            "cipher": "aes-128-gcm", "password": "test", **options}


def relay(i, **options):
    return cn.Relay(node(1000 + i, **options), cn.Exit(f"223.5.5.{i}", "CN",
                    ("电信", "移动", "联通")[i % 3], f"region{i % 4}"), i)


class DiscoveryTests(unittest.TestCase):
    def test_geo_uses_real_public_ip_and_rejects_failed_or_cdn_answers(self):
        payload = {"ip": CN.ip, "country_code": "CN", "region": "Guangdong", "asn": 4134}
        self.assertEqual(cn._parse_exit(payload), CN)
        self.assertEqual(cn._parse_exit(dict(payload, asn=None, connection={"isp": "China Mobile"})).carrier, "移动")
        self.assertEqual(cn._parse_exit({"ip": CN.ip, "country": "CN", "org": "AS4837 China Unicom"}).carrier, "联通")
        for change in ({"ip": ""}, {"ip": "192.168.1.1"}, {"country_code": "XX"}, {"success": False},
                       {"error": True}, {"org": "Cloudflare, Inc."}, {"connection": "untrusted"}):
            self.assertIsNone(cn._parse_exit(dict(payload, **change)))

    def test_tls_no_redirect_oversize_or_certificate_fallback(self):
        context = ssl.create_default_context()
        with patch.object(cn.http.client, "HTTPSConnection") as factory:
            conn = factory.return_value
            resp = conn.getresponse.return_value.__enter__.return_value
            resp.status = 200
            resp.read.return_value = json.dumps({"ip": JP.ip, "country": JP.country}).encode()
            self.assertEqual(cn._lookup(1234, context, cn.SERVICES[0]), JP)
            factory.assert_called_once_with("127.0.0.1", 1234, timeout=5, context=context)
            conn.set_tunnel.assert_called_once_with("api.ip.sb", 443)
            for status in (200, 302, 407):
                resp.read.return_value = b"x" * 16385
                resp.status = status
                self.assertIsNone(cn._lookup(1234, context, cn.SERVICES[0]))
            conn.request.side_effect = ssl.SSLCertVerificationError()
            self.assertIsNone(cn._lookup(1234, context, cn.SERVICES[0]))
            self.assertEqual(conn.close.call_count, 5)

    def test_two_services_stable_ip_and_no_region_guess(self):
        for code in ("HK", "MO", "TW", "JP", ""):
            with patch.object(cn, "_lookup", return_value=cn.Exit(CN.ip, code)):
                self.assertIsNone(cn._confirm(0, None, INF))
        for responses in ([CN, None, None], [CN, JP], [CN, cn.Exit("8.8.8.8", "CN")]):
            with patch.object(cn, "_lookup", side_effect=responses):
                self.assertIsNone(cn._confirm(0, None, INF))
        with patch.object(cn, "_lookup", side_effect=[None, CN, CN]) as request:
            self.assertEqual(cn._confirm(0, None, INF), CN)
            self.assertEqual([c.args[2] for c in request.call_args_list], list(cn.SERVICES))
        with patch.object(cn, "_lookup") as request:
            self.assertIsNone(cn._confirm(0, None, 0))
            request.assert_not_called()

    def test_hint_only_for_order_and_dedup_by_fastest_same_egress(self):
        pool = [node(1), node(2, name="回国"), node(3, server="223.5.5.5")]
        self.assertEqual(cn._prioritize(pool), [pool[1], pool[2], pool[0]])
        with patch.object(cn, "_batch", return_value=[(None, 1), (CN, 4), (CN, 2)]):
            exits = cn.discover(pool, Counter())
        self.assertEqual(len(exits), 1)
        self.assertEqual(exits[0].node, pool[0])

    def test_only_relaxes_one_filter_on_full_discovery(self):
        with TemporaryDirectory() as tmp:
            folder = Path(tmp) / "subconverter"
            folder.mkdir()
            path = folder / "generate.ini"
            def convert(**kwargs):
                (folder / "test.yaml").write_text(yaml.safe_dump({"proxies": [node(1, name="回国"), node(2)]}))
                return True
            with patch.object(airport, "PATH", tmp), patch.object(airport.time, "sleep"), \
                 patch.object(subconverter, "convert", side_effect=convert), \
                 patch.dict(airport.os.environ, {"AGGREGATOR_CN_RELAYS": "1"}):
                result = airport.AirPort.decode("sample", "bin", "test", do_verify=False)
                self.assertTrue(result[0]["_relay_only"])
                self.assertNotIn("_relay_only", result[1])
                self.assertIn("|更新|telegram|", path.read_text())
                self.assertNotIn("|回国|", path.read_text())
                path.unlink()
                airport.os.environ["AGGREGATOR_CN_RELAYS"] = "0"
                normal = airport.AirPort.decode("sample", "bin", "test", do_verify=False)
                self.assertNotIn("_relay_only", normal[0])
                self.assertNotIn("exclude=", path.read_text())

    def test_skip_unsuitable_destinations_and_never_accept_external_chaining(self):
        for bad in ("localhost", "foo.local", "127.0.0.1", "10.0.0.1", "169.254.169.254", "::1", "0.0.0.0"):
            self.assertFalse(cn._eligible(node(1, server=bad)))
        for bad in ({"type": "direct"}, {"type": "http"}, {"type": "socks5"}, {"cipher": "none"},
                    {"dialer-proxy": "rogue"}, {"type": "vless", "tls": False}):
            self.assertFalse(cn._eligible(node(1, **bad), target=True))
        self.assertTrue(cn._eligible(node(1, type="vmess"), target=True))
        self.assertTrue(cn._eligible(node(1, type="vless", tls=True), target=True))
        self.assertNotIn("dialer-proxy", normalize_nodes([node(1, **{"dialer-proxy": "rogue"})], Counter())[0])


class RecoveryTests(unittest.TestCase):
    def test_surge_keeps_only_verified_endpoint_for_a_recovered_name(self):
        extra = node(1, type="trojan")
        template = "[Proxy]\nok = trojan, good.example, 443, password=a\n节点 1 = trojan, {}, 443, password=b\n"
        for host, count in (("test1.example", 1), ("good.example", 0)):
            stats = Counter()
            body = check_surge(template.format(host), stats, source_nodes=[extra], cn_names={extra["name"]})
            self.assertEqual(stats["大陆收录"], count)
            self.assertEqual("节点 1" in body, bool(count))
            self.assertIn("ok = trojan", body)

    def test_no_relays_no_candidates_and_discovery_errors_keep_originals(self):
        original = [node(0)]
        with patch.object(cn, "discover", return_value=[]) as find, patch.object(cn, "_batch") as batch:
            self.assertEqual(cn.recover([], [], original)[:2], ([], {}))
            find.assert_not_called()
            self.assertEqual(cn.recover([], [node(2)], original)[:2], ([], {}))
            find.side_effect = TimeoutError()
            self.assertEqual(cn.recover([], [node(2)], original)[:2], ([], {}))
            batch.assert_not_called()
        self.assertEqual(original, [node(0)])

    def test_single_relay_no_self_and_uses_target_geography_without_mutation(self):
        source = node(1, sub="hidden", liveness=True)
        before = deepcopy(source)
        via = relay(1)
        with patch.object(cn, "discover", return_value=[via]), \
             patch.object(cn, "_batch", return_value=[(JP, 1)]) as batch:
            nodes, routes, stats = cn.recover([], [via.node, source], [node(0, name="🇯🇵 日本 001")])
        self.assertEqual(batch.call_args.args[0], [(source, via)])
        self.assertEqual(nodes, [node(1, name="🇯🇵 日本 002")])
        self.assertEqual(routes, {"🇯🇵 日本 002": cn.Route(via, "JP")})
        self.assertEqual(stats["新增"], 1)
        self.assertEqual(source, before)

    def test_third_distinct_carrier_can_succeed_no_fourth_attempt(self):
        hops = [relay(i) for i in range(1, 7)]
        for at in (1, 2, 3, 4):
            with patch.object(cn, "_batch", side_effect=[[(None, 1)]] * (at - 1) + [[(JP, 1)]]) as batch:
                passed = cn._recover([node(1)], hops, Counter(), INF)
            self.assertEqual(len(passed), int(at <= 3))
            used = [c.args[0][0][1].exit for c in batch.call_args_list]
            self.assertEqual(len(used), min(at, 3))
            self.assertEqual(len({r.carrier for r in used}), len(used))
            self.assertEqual(len({r.region for r in used}), len(used))

    def test_dead_relay_replaced_from_spares_and_active_limit(self):
        hops = [relay(i) for i in range(1, 8)]
        batches, attempts, stats = [], defaultdict(list), Counter()

        def check(entries, deadline):
            if entries[0][1] is None:
                return [(None if n == hops[0].node else next(h.exit for h in hops if h.node == n), 1)
                        for n, _ in entries]
            batches.append({r for _, r in entries})
            for n, r in entries:
                attempts[n["name"]].append(r)
            return [(None if r == hops[0] else JP, 1) for _, r in entries]

        with patch.object(cn, "_batch", side_effect=check):
            passed = cn._recover([node(i) for i in range(40)], hops, stats, INF)
        self.assertTrue(all(len(batch) <= 6 for batch in batches))
        self.assertIn(hops[6], set.union(*batches))
        self.assertNotIn(hops[0], set.union(*batches[1:]))
        self.assertEqual(stats["失效退出"], 1)
        self.assertEqual(len(passed), 40)
        self.assertTrue(all(len(set(r)) == len(r) <= 3 for r in attempts.values()))

    def test_expired_budget_and_partial_local_failure(self):
        with patch.object(cn, "_batch") as batch:
            self.assertEqual(cn._recover([node(1)], [relay(1)], Counter(), 0), [])
            batch.assert_not_called()
        with patch.object(cn, "_batch", side_effect=RuntimeError("do-not-log")), \
             patch.object(cn, "discover", return_value=[relay(1)]):
            returned = cn.recover([], [node(1)], [node(2)])
        self.assertEqual(returned[:2], ([], {}))
        self.assertEqual(returned[2]["复测异常跳过"], 1)

    def test_204_and_distinct_exit_both_required(self):
        hop = relay(1)
        with patch.object(live, "_https_204", return_value=False), patch.object(cn, "_lookup") as lookup:
            self.assertIsNone(cn._target(0, None, INF, hop))
            lookup.assert_not_called()
        with patch.object(live, "_https_204", return_value=True), \
             patch.object(cn, "_lookup", side_effect=[hop.exit, None, None, None, None, JP]):
            self.assertIsNone(cn._target(0, None, INF, hop))
            self.assertIsNone(cn._target(0, None, INF, hop))
            self.assertEqual(cn._target(0, None, INF, hop), JP)

    def test_converted_check_isolated_no_direct_fallback_or_changed_endpoint(self):
        direct, extra = node(1), node(2)
        hop = relay(1)
        routes = {extra["name"]: cn.Route(hop, "JP")}
        for result in ([[(None, 1)]], [[(hop.exit, 1)], [(CN, 1)]], RuntimeError()):
            with patch.object(live, "_probe", return_value=[live.FIRST]) as ordinary, \
                 patch.object(cn, "_batch", side_effect=result):
                kept = live.recheck([direct, extra], [direct, extra], Counter(), cn_routes=routes)
                self.assertEqual(kept, [direct])
                self.assertEqual(ordinary.call_args.args[0], [direct])
        with patch.object(live, "_probe", return_value=[live.FIRST]), patch.object(cn, "_batch") as batch:
            changed = dict(extra, server=direct["server"])
            self.assertEqual(live.recheck([direct, changed], [direct, extra], Counter(), cn_routes=routes), [direct])
            batch.assert_not_called()

    def test_original_parameter_recovery_reuses_same_route(self):
        extra, hop = node(1), relay(1)
        routes = {extra["name"]: cn.Route(hop, "JP")}
        with patch.object(live, "_probe") as ordinary, patch.object(cn, "_batch", side_effect=[
                [(hop.exit, 1)], [(None, 1)], [(hop.exit, 1)], [(JP, 1)]]) as batch:
            kept = live.recheck([dict(extra, password="changed")], [extra], Counter(), cn_routes=routes)
        self.assertEqual(kept, [extra])
        ordinary.assert_not_called()
        self.assertEqual(batch.call_args_list[-1].args[0], [(extra, hop)])
