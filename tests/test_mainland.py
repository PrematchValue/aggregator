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

    def test_hint_only_for_order_and_distinct_entrances_sharing_an_exit(self):
        pool = [node(1), node(2, name="回国"), node(3, server="223.5.5.5")]
        self.assertEqual(cn._prioritize(pool), [pool[1], pool[2], pool[0]])
        with patch.object(cn, "_batch", return_value=[(None, 1), (CN, 4), (CN, 2)]):
            exits = cn.discover(pool, Counter())
        self.assertEqual([r.node for r in exits], [pool[0], pool[2]])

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

    def test_no_relays_deadline_and_discovery_errors_leave_targets_unmeasured(self):
        originals = [node(0), node(2)]
        with patch.object(cn, "discover", return_value=[]) as find, patch.object(cn, "_batch") as batch:
            self.assertEqual(cn.screen([], originals, 0).routes, {})
            find.assert_not_called()
            result = cn.screen([], originals, INF)
            self.assertEqual(result.routes, {})
            self.assertEqual(result.stats["未测完"], 2)
            self.assertFalse(result.exhausted)
            find.side_effect = TimeoutError()
            self.assertEqual(cn.screen([], originals, INF).stats["首测异常"], 1)
            batch.assert_not_called()
        self.assertEqual(originals, [node(0), node(2)])

    def test_single_relay_no_self_and_uses_target_geography_without_mutation(self):
        source = node(1, sub="hidden", liveness=True)
        before = deepcopy(source)
        via = relay(1)
        with patch.object(cn, "discover", return_value=[via]), patch.object(cn, "_batch", return_value=[(JP, 1)]) as batch:
            selection = cn.screen([], [via.node, source], INF)
        self.assertEqual(batch.call_args.args[0], [(source, via)])
        self.assertEqual(selection.routes, {cn.node_identity(source): cn.Route(via, "JP", 1)})
        self.assertEqual(selection.excluded, {cn.node_identity(via.node)})
        self.assertEqual(source, before)

    def test_first_pass_wins_including_last_of_many_entrances(self):
        hops = [relay(i) for i in range(1, 16)]
        for at in (1, 2, 3, 4, 9, 15):
            with patch.object(cn, "_batch", side_effect=[[(None, 1)]] * (at - 1) + [[(JP, 1)]]) as batch:
                passed = cn._recover([node(1)], hops, Counter(), INF)
            self.assertEqual(len(passed), 1)
            used = [c.args[0][0][1] for c in batch.call_args_list]
            self.assertEqual(len(set(used)), at)
            self.assertEqual(len(used), at)
            self.assertEqual(len({r.exit.carrier for r in used}), min(at, 3))

    def test_every_failed_target_tries_all_entrances_once_even_with_shared_exit(self):
        hops = [cn.Relay(node(2000+i), CN, 1) for i in range(5)] + [relay(i) for i in range(6, 25)]
        inputs = [node(i) for i in range(9)]
        seen = defaultdict(list)
        sizes = []
        def check(entries, deadline):
            sizes.append(Counter(hop.exit.ip for n, hop in entries))
            for n, hop in entries:
                seen[n["name"]].append(hop)
            return [(None, 1)] * len(entries)
        with patch.object(cn, "discover", return_value=hops), patch.object(cn, "_batch", side_effect=check):
            result = cn.screen([], inputs, INF)
        self.assertEqual(len(result.exhausted), len(inputs))
        self.assertEqual(result.stats["链路尝试"], len(hops)*len(inputs))
        self.assertEqual(result.stats["未测完"], 0)
        for n in inputs:
            self.assertCountEqual(seen[n["name"]], hops)
        self.assertTrue(all(max(size.values()) <= cn.PER_EXIT for size in sizes))

    def test_entrance_health_retry_and_removal(self):
        hops = [relay(i) for i in range(1, 4)]
        attempts, stats = defaultdict(list), Counter()
        calls = []
        def check(entries, deadline):
            if entries[0][1] is None:
                calls.append(len(entries))
                return [(None if n == hops[0].node or len(calls)==1 else
                         next(h.exit for h in hops if h.node == n), 1) for n, _ in entries]
            for n, h in entries:
                attempts[n["name"]].append(h)
            return [(None if h in hops[:2] and not calls else JP, 1) for _, h in entries]
        with patch.object(cn, "_batch", side_effect=check), patch.object(cn, "HEALTH_FAILURES", 2):
            passed = cn._recover([node(i) for i in range(40)], hops, stats, INF)
        self.assertEqual(calls, [2, 2])
        self.assertEqual(stats["二次确认恢复"], 1)
        self.assertEqual(stats["失效退出"], 1)
        self.assertEqual(len(passed), 40)
        self.assertTrue(all(len(set(r)) == len(r) for r in attempts.values()))

    def test_pool_outage_replenishes_without_repeating_winners(self):
        first, backup = relay(1, _relay_only=True), relay(2, _relay_only=True)
        nodes = [node(i) for i in range(4)]
        seen = []
        def test(entries, deadline):
            if entries[0][1] is None:
                return [(None, 1)]
            seen.extend((n["name"], hop) for n, hop in entries)
            return [(JP if hop is backup or n == nodes[0] else None, 1) for n, hop in entries]
        with patch.object(cn, "discover", side_effect=[[first], [backup]]) as lookup, \
             patch.object(cn, "HEALTH_FAILURES", 1), patch.object(cn, "_batch", side_effect=test):
            result = cn.screen([first.node, backup.node], nodes, INF)
        self.assertEqual(lookup.call_args.args[0], [backup.node])
        self.assertEqual(len(result.routes), 4)
        self.assertEqual(len(seen), len(set(seen)))
        self.assertNotIn((nodes[0]["name"], backup), seen)
        self.assertEqual(result.stats["实际首测节点"], 4)
        self.assertEqual(result.stats["未测完"], 0)
        self.assertEqual(result.stats["补入新入口"], 1)
        self.assertFalse(result.exhausted)

    def test_expiry_and_local_batch_error_never_erase_passed_or_charge_incomplete(self):
        with patch.object(cn, "_batch") as batch:
            self.assertEqual(cn._recover([node(1)], [relay(1)], Counter(), 0), [])
            batch.assert_not_called()
        with patch.object(cn, "_batch", side_effect=[[(JP, 1), (None, 0)], RuntimeError("not logged")]), \
             patch.object(cn, "discover", return_value=[relay(1)]):
            result = cn.screen([], [node(i) for i in range(5)], INF)
        self.assertEqual(len(result.routes), 1)
        self.assertFalse(result.exhausted)
        self.assertEqual(result.stats["批次中断"], 1)
        self.assertEqual(result.stats["未测完"], 4)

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
        with patch.object(live, "_probe", return_value=[live.FIRST]) as ordinary, patch.object(cn, "_batch") as batch:
            kept = live.recheck([direct, extra], [direct, extra], Counter(), cn_routes=routes)
            self.assertEqual(kept, [direct, extra])
            self.assertEqual(ordinary.call_args.args[0], [direct])
            changed = dict(extra, server=direct["server"])
            self.assertEqual(live.recheck([direct, changed], [direct, extra], Counter(), cn_routes=routes), [direct])
            batch.assert_not_called()

    def test_already_verified_parameters_survive_a_later_relay_outage(self):
        extra, hop = node(1), relay(1)
        routes = {extra["name"]: cn.Route(hop, "JP")}
        with patch.object(live, "_probe") as ordinary, patch.object(cn, "_batch") as batch:
            stats = Counter()
            kept = live.recheck([dict(extra, password="changed")], [extra], stats, cn_routes=routes)
        self.assertEqual(kept, [extra])
        self.assertEqual(stats["大陆原参数还原"], 1)
        ordinary.assert_not_called()
        batch.assert_not_called()
