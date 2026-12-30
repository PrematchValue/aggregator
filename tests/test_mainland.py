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

    def test_rate_limit_can_use_another_service_or_report_unknown(self):
        with patch.object(cn.http.client, "HTTPSConnection") as factory:
            resp = factory.return_value.getresponse.return_value.__enter__.return_value
            for status in (403, 429, 503):
                resp.status = status
                self.assertIs(cn._lookup(1234, None, cn.SERVICES[0]), cn.UNKNOWN)
        with patch.object(cn, "_lookup", side_effect=[cn.UNKNOWN, CN, CN]):
            self.assertEqual(cn._confirm(0, None, INF), CN)
        with patch.object(cn, "_lookup", side_effect=[CN, cn.UNKNOWN, None]):
            self.assertIs(cn._confirm(0, None, INF), cn.UNKNOWN)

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


class Clock:
    now = 0

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        if seconds <= 0:
            raise AssertionError("busy wait")
        self.now += seconds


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
            used = []
            def check(entries, deadline):
                self.assertEqual(len(entries), 1)
                used.append(entries[0][1])
                return [(JP if len(used) == at else None, 1)]
            with patch.object(cn, "discover", return_value=hops), patch.object(cn, "_batch", side_effect=check):
                result = cn.screen([], [node(1)], INF)
            self.assertEqual(len(result.routes), 1)
            self.assertEqual(len(set(used)), at)
            self.assertEqual(len(used), at)
            self.assertEqual(len({r.exit.carrier for r in used}), min(at, 3))

    def test_every_failed_target_tries_all_entrances_once_even_with_shared_exit(self):
        hops = [cn.Relay(node(2000+i), CN, 1) for i in range(5)] + [relay(i) for i in range(6, 25)]
        inputs = [node(i) for i in range(9)]
        seen, order = defaultdict(list), []
        sizes = []
        def check(entries, deadline):
            sizes.append(Counter(hop.exit.ip for n, hop in entries if hop))
            results = []
            for n, hop in entries:
                if hop:
                    order.append(n["name"])
                    seen[n["name"]].append(hop.node)
                    results.append((None, 1))
                else:
                    results.append((next(r.exit for r in hops if r.node == n), 1))
            return results
        with patch.object(cn, "discover", return_value=hops), patch.object(cn, "_batch", side_effect=check):
            result = cn.screen([], inputs, INF)
        self.assertEqual(len(result.exhausted), len(inputs))
        self.assertEqual(result.stats["链路尝试"], len(hops)*len(inputs))
        self.assertEqual(result.stats["实际首测节点"], len(inputs))
        self.assertEqual(result.stats["未测完"], 0)
        self.assertEqual(order[:len(inputs)], [n["name"] for n in inputs])
        for n in inputs:
            self.assertCountEqual(seen[n["name"]], [r.node for r in hops])
        self.assertTrue(all(max(size.values(), default=0) <= cn.PER_EXIT for size in sizes))

    def test_outage_after_492_resumes_at_493_then_retries_only_misses(self):
        first, second = relay(1, _relay_only=True), relay(2, _relay_only=True)
        nodes = [node(f"target{i}") for i in range(1, 1961)]
        clock, paths, draws = Clock(), [], []
        def supply():
            draws.append(clock.now)
            return [dict(first.node, name="renamed"), second.node, dict(second.node, name="duplicate")]
        def check(entries, deadline):
            results = []
            for n, via in entries:
                if via:
                    paths.append((n["name"], via.node["name"]))
                    info = JP if len(paths) <= 22 or via.node == second.node else None
                elif n == first.node:
                    info = first.exit if len(paths) < 492 else None
                else:
                    info = second.exit
                results.append((info, 1))
            return results
        with patch.object(cn, "discover", return_value=[first]), patch.object(cn, "_batch", side_effect=check):
            result = cn.screen([first.node], nodes, 3600, refill=supply, clock=clock)
        self.assertEqual(draws, [300])
        self.assertEqual(paths[492], (nodes[492]["name"], second.node["name"]))
        self.assertEqual([name for name, _ in paths[:1960]], [n["name"] for n in nodes])
        self.assertEqual(len(paths), len(set(paths)))
        self.assertEqual(len(paths), 1960 + 470)
        self.assertEqual(result.stats["实际首测节点"], 1960)
        self.assertEqual(result.stats["换入口后通过"], 470)
        self.assertEqual(result.stats["补入新入口"], 1)
        self.assertEqual(result.stats["失效退出"], 1)
        self.assertEqual(len(result.routes), 1960)
        self.assertEqual(result.stats["未测完"], 0)
        self.assertFalse(result.exhausted)

    def test_healthy_pool_keeps_drawing_and_new_hop_rescues_old_misses(self):
        first, second = relay(1), relay(2, _relay_only=True)
        clock, draws, paths = Clock(), [], []
        def supply():
            draws.append(clock.now)
            return [second.node] if len(draws) == 2 else []
        def check(entries, deadline):
            results = []
            for n, via in entries:
                if via:
                    paths.append((n["name"], via.node["name"]))
                    info = JP if via.node == second.node or n == node(0) else None
                else:
                    info = first.exit if n == first.node else second.exit
                results.append((info, 1))
            return results
        with patch.object(cn, "discover", return_value=[first]), patch.object(cn, "_batch", side_effect=check):
            result = cn.screen([], [node(0), node(1), node(2)], 1800, refill=supply, clock=clock)
        self.assertEqual(draws, [300, 600])
        self.assertEqual(len(result.routes), 3)
        self.assertEqual(result.stats["换入口后通过"], 2)
        self.assertEqual(len(paths), 5)
        self.assertEqual(len(paths), len(set(paths)))
        self.assertNotIn((node(0)["name"], second.node["name"]), paths)
        self.assertEqual(result.stats["进入冷却"], 0)

    def test_cooldown_rechecks_at_one_three_five_minutes_and_keeps_pair_history(self):
        hop = relay(1)
        for recover_at in (60, 180, 300, None):
            clock, audits, paths = Clock(), [], []
            def check(entries, deadline):
                if entries[0][1] is None:
                    audits.append(clock.now)
                    return [(hop.exit if clock.now == recover_at else None, 1)]
                paths.extend(n["name"] for n, _ in entries)
                return [(JP if clock.now else None, 1) for _ in entries]
            with patch.object(cn, "discover", return_value=[hop]), patch.object(cn, "HEALTH_FAILURES", 2), \
                 patch.object(cn, "_batch", side_effect=check):
                result = cn.screen([], [node(i) for i in range(5)], 900, clock=clock)
            self.assertEqual(audits, [t for t in (0, 60, 180, 300) if t <= (recover_at or 300)])
            self.assertEqual(len(result.routes), 3 if recover_at else 0)
            self.assertEqual(result.stats["冷却恢复"], int(bool(recover_at)))
            self.assertEqual(result.stats["失效退出"], int(not recover_at))
            self.assertEqual(len(set(paths)), len(paths))
            self.assertFalse(result.exhausted)
            self.assertEqual(result.stats["未完成首条路径"], 0 if recover_at else 3)

    def test_initially_empty_checks_three_rounds_and_distinguishes_source_outage(self):
        for outage in (False, True):
            clock, draws = Clock(), []
            def supply():
                draws.append(clock.now)
                if outage:
                    raise OSError("not logged")
                return []
            with patch.object(cn, "discover", return_value=[]), patch.object(cn, "_batch") as batch:
                result = cn.screen([], [node(1)], 1200, refill=supply, clock=clock)
            self.assertEqual(draws, [300, 600, 900])
            self.assertEqual(result.stats["本轮无可用入口"], int(not outage))
            self.assertEqual(result.stats["未能确认可用入口"], int(outage))
            self.assertEqual(result.stats["未完成首条路径"], 1)
            self.assertFalse(result.exhausted)
            batch.assert_not_called()

    def test_third_draw_waits_for_last_candidate_and_uses_it_immediately(self):
        hops = [relay(i, _relay_only=True) for i in range(1, 18)]
        clock, draws = Clock(), []
        def supply():
            draws.append(clock.now)
            return [r.node for r in hops] if len(draws) == 3 else []
        def check(entries, deadline):
            return [(JP if via else CN if n == hops[-1].node else None, 1) for n, via in entries]
        with patch.object(cn, "discover", return_value=[]), patch.object(cn, "_batch", side_effect=check):
            result = cn.screen([], [node(1)], 1800, refill=supply, clock=clock)
        self.assertEqual(draws, [300, 600, 900])
        self.assertEqual(result.stats["补充核验"], 17)
        self.assertEqual(result.stats["补入新入口"], 1)
        self.assertEqual(result.stats["本轮无可用入口"], 0)
        self.assertEqual(result.routes[cn.node_identity(node(1))].relay.node, hops[-1].node)

    def test_both_cooling_and_pending_work_survive_last_empty_round(self):
        hop, clock, audits, draws = relay(1), Clock(), [], []
        def supply():
            draws.append(clock.now)
            return []
        def check(entries, deadline):
            if entries[0][1] is None:
                audits.append(clock.now)
                return [(hop.exit if len(audits) == 4 else None, 1)]
            if not audits:
                clock.now = 10
                return [(None, 1)] * len(entries)
            return [(JP, 1)] * len(entries)
        with patch.object(cn, "discover", return_value=[hop]), patch.object(cn, "HEALTH_FAILURES", 2), \
             patch.object(cn, "COOLDOWN", (60, 180, 960)), patch.object(cn, "_batch", side_effect=check):
            result = cn.screen([], [node(i) for i in range(4)], 1200, refill=supply, clock=clock)
        self.assertEqual(draws, [300, 600, 900])
        self.assertEqual(audits, [10, 70, 190, 970])
        self.assertEqual(result.stats["本轮无可用入口"], 0)
        self.assertEqual(result.stats["实际首测节点"], 4)
        self.assertEqual(result.stats["冷却恢复"], 1)
        self.assertEqual(len(result.routes), 2)
        self.assertFalse(result.exhausted)

    def test_fresh_verification_shares_a_batch_with_running_first_pass(self):
        start, extra, clock = relay(1), relay(2, _relay_only=True), Clock()
        observed, draws, mixed = [], [], []
        def supply():
            draws.append(clock.now)
            return [extra.node]
        def check(entries, deadline):
            if any(r is None for _, r in entries) and any(r for _, r in entries):
                mixed.append(clock.now)
            results = []
            for n, via in entries:
                if via:
                    observed.append((n["name"], via.node))
                    results.append((JP, 1))
                else:
                    results.append((extra.exit if n == extra.node else start.exit, 1))
            clock.now += 10
            return results
        targets = [node(i) for i in range(80)]
        with patch.object(cn, "discover", return_value=[start]), patch.object(cn, "_batch", side_effect=check):
            result = cn.screen([], targets, 1200, refill=supply, clock=clock)
        self.assertEqual(draws, [300])
        self.assertIn(300, mixed)
        self.assertIn(extra.node, [n for _, n in observed])
        self.assertEqual([key for key, _ in observed], [t["name"] for t in targets])
        self.assertEqual(len(result.routes), len(targets))

    def test_no_active_waits_for_pending_standby_then_resets_empty_rounds(self):
        hop = relay(1, _relay_only=True)
        clock, draws = Clock(), []
        def supply():
            draws.append(clock.now)
            return []
        def check(entries, deadline):
            return [(None if via else hop.exit, 1) for _, via in entries]
        with patch.object(cn, "discover", return_value=[]), patch.object(cn, "_batch", side_effect=check):
            result = cn.screen([hop.node], [node(1)], 1500, refill=supply, clock=clock)
        self.assertEqual(draws, [300, 600, 900, 1200])
        self.assertEqual(result.stats["补入新入口"], 1)
        self.assertEqual(result.stats["链路尝试"], 1)
        self.assertEqual(result.stats["全部入口均未通"], 1)
        self.assertEqual(result.stats["本轮无可用入口"], 0)

    def test_health_and_target_infrastructure_errors_are_inconclusive(self):
        hop, clock = relay(1), Clock()
        def check(entries, deadline):
            return [(None if via and n == node(1) else cn.UNKNOWN, 1) for n, via in entries]
        with patch.object(cn, "discover", return_value=[hop]), patch.object(cn, "_batch", side_effect=check):
            result = cn.screen([], [node(1), node(2)], 1800, refill=lambda: [], clock=clock)
        self.assertEqual(result.stats["链路核验异常"], 1)
        self.assertEqual(result.stats["复检未定"], 1)
        self.assertEqual(result.stats["失效退出"], 0)
        self.assertEqual(result.stats["本轮无可用入口"], 0)
        self.assertEqual(result.stats["未测完"], 2)
        self.assertFalse(result.exhausted)

    def test_deadline_clamps_idle_wait_and_partial_failures_do_not_count(self):
        hop, clock = relay(1), Clock()
        with patch.object(cn, "discover", return_value=[hop]), \
             patch.object(cn, "_batch", side_effect=[[(JP, 1), (None, 1)], [(None, 1)]]):
            result = cn.screen([], [node(1), node(2)], 45, refill=lambda: [], clock=clock)
        self.assertEqual(clock.now, 45)
        self.assertEqual(len(result.routes), 1)
        self.assertFalse(result.exhausted)
        self.assertEqual(result.stats["冷却中入口"], 1)
        self.assertEqual(result.stats["达到大陆阶段时限"], 1)
        self.assertFalse(result.stats["本轮无可用入口"])

    def test_local_batch_error_never_erases_passed_or_charges_incomplete(self):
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
            self.assertIs(cn._target(0, None, INF, hop), cn.UNKNOWN)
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
