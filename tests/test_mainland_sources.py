"""Offline fixtures for the public mainland feed boundary. No external connections."""
import json
import os
import sys
import time
import unittest
from collections import Counter
from pathlib import Path
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "subscribe"))
from extensions import full_refresh as full, mainland as cn, mainland_sources as feeds
from extensions.client_nodes import candidate_probes
from extensions.profile_publish import publish_profiles
from extensions.verified_nodes import snapshot_content

HOP = {"type": "socks5", "server": "8.8.4.4", "port": 1080, "name": "回国复测 0", "_relay_only": True}
OTHER = {"type": "http", "server": "1.1.1.1", "port": 8080, "name": "normal"}
EGRESS = cn.Exit("223.5.5.5", "CN", "电信")


class FeedTests(unittest.TestCase):
    def test_only_simple_public_endpoints_and_explicit_protocols(self):
        body = "\n".join(("socks5://8.8.4.4:1080#title", "http://1.1.1.1:8080", "http://1.1.1.1:8080",
                          "http://127.0.0.1:1", "http://192.168.1.2:3128", "http://169.254.169.254:80",
                          "http://0.0.0.0:80", "http://[::1]:80", "http://1.1.1.1:65536", "http://1.1.1.1:0",
                          "http://secret@1.1.1.1:80", "http://x.example:80", "http://1.1.1.1:80/subscribe",
                          "socks4://8.8.8.8:80", "https://8.8.8.8:443", "8.8.8.8:443", "file://sample"))
        with patch.object(feeds, "_download", return_value=body):
            self.assertEqual(feeds._read(("a", "b", "uri")),
                             {("socks5", "8.8.4.4", 1080), ("http", "1.1.1.1", 8080)})
            self.assertEqual(feeds._read(("a", "b", "http")), {("http", "8.8.8.8", 443)})

    def test_metadata_requires_cn_and_does_not_import_credentials(self):
        row = {"protocol": "socks5", "host": "8.8.4.4", "port": 1080,
               "geolocation": {"country": {"iso_code": "CN"}}, "dialer-proxy": "untrusted"}
        rows = [None, "text", row, dict(row, host="8.8.8.8", username="hidden"), dict(row, port=True),
                dict(row, host="9.9.9.9", geolocation=None), dict(row, host="10.0.0.1")]
        rows += [dict(row, host="1.1.1.1", geolocation={"country": {"iso_code": c}})
                 for c in ("HK", "MO", "TW", "JP", "")]
        with patch.object(feeds, "_download", return_value=json.dumps(rows)):
            self.assertEqual(feeds._read(("a", "b", "json")), {("socks5", "8.8.4.4", 1080)})

    def test_temporary_errors_redirects_and_size_limits(self):
        with patch.object(feeds.urllib.request, "build_opener") as factory:
            conn = factory.return_value
            resp = conn.open.return_value.__enter__.return_value
            resp.status = 302
            self.assertEqual(feeds._read(feeds.FEEDS[1]), set())
            resp.read.assert_not_called()
            resp.status = 200
            resp.read.return_value = b"x" * (512 * 1024 + 1)
            with self.assertRaises(ValueError):
                feeds._download("a", "uri")
            conn.open.side_effect = TimeoutError("sensitive")
            self.assertEqual(feeds.collect(Counter()), [])
            self.assertIsInstance(factory.call_args.args[0], feeds._NoRedirect)
            self.assertIsNone(factory.call_args.args[0].redirect_request())
            self.assertEqual(conn.open.call_args.args[0].host, "raw.githubusercontent.com")
            self.assertEqual(conn.open.return_value.__exit__.call_count, 2)
            self.assertEqual(conn.open.call_count, 2 + 2 * len(feeds.FEEDS))

    def test_diverse_rotating_selection_and_project_level_agreement(self):
        data = {"one": "\n".join(f"8.8.{8 + i//250}.{i%250}:80" for i in range(1, 600)), "two": "8.8.8.1:80\n9.9.9.9:80",
                "other": "http://8.8.8.1:80\nsocks5://8.8.8.1:81\nhttp://1.1.1.1:81"}
        files = (("A", "one", "http"), ("A", "two", "http"), ("B", "other", "uri"),
                 ("malformed", "other", "json"))
        with patch.object(feeds, "FEEDS", files), patch.object(feeds, "_download", side_effect=lambda p, f: data[p]):
            stats = Counter()
            with patch.object(feeds.time, "time", return_value=0):
                first = feeds.collect(stats)
                self.assertEqual(first, feeds.collect(Counter()))
            with patch.object(feeds.time, "time", return_value=14400):
                second = feeds.collect(Counter())
        self.assertNotEqual({n["server"] for n in first}, {n["server"] for n in second})
        self.assertEqual(first[0]["server"], "8.8.8.1")
        self.assertEqual(first[0]["port"], 80)
        self.assertEqual(len(first), feeds.LIMIT)
        self.assertEqual(len({n["server"] for n in first}), feeds.LIMIT)
        self.assertIn("1.1.1.1", {n["server"] for n in first})
        self.assertEqual(stats["多项目共同收录"], 1)
        self.assertEqual(stats["有候选的文件"], 3)
        self.assertTrue(all(n["_relay_only"] for n in first))
        self.assertNotIn("8.8.", str(stats))

    def test_refill_excludes_previous_endpoints_before_sampling_unchanged_files(self):
        rows = {("http", f"8.8.4.{i}", 80) for i in range(1, 130)}
        rows.add(("http", OTHER["server"], OTHER["port"]))
        rows.add(("socks5", HOP["server"], HOP["port"]))
        rows.add(("socks5", HOP["server"], 1081))
        with patch.object(feeds, "_read", return_value=rows), patch.object(feeds.time, "time", return_value=0):
            refill = feeds.make_refill([dict(HOP, port="1080"), OTHER], 48)
            draws = [refill() for _ in range(4)]
        self.assertEqual(list(map(len, draws)), [48, 48, 34, 0])
        actual = [(n["type"], n["server"], n["port"]) for draw in draws for n in draw]
        self.assertEqual(len(set(actual)), 130)
        self.assertNotIn(("http", OTHER["server"], OTHER["port"]), actual)
        self.assertNotIn(("socks5", HOP["server"], HOP["port"]), actual)
        self.assertIn(("socks5", HOP["server"], 1081), actual)
        self.assertTrue(all(n["_relay_only"] for draw in draws for n in draw))

    def test_refill_reports_unavailable_feeds_separately(self):
        with patch.object(feeds, "_read", return_value=set()):
            with self.assertRaises(ValueError):
                feeds.make_refill([])()


class RelayBoundaryTests(unittest.TestCase):
    def test_relay_cannot_be_target_snapshot_or_provider(self):
        self.assertFalse(cn._eligible(HOP, target=True))
        self.assertTrue(cn._eligible(HOP))
        self.assertNotIn("_relay_only", candidate_probes([HOP])[0])
        self.assertTrue(HOP["_relay_only"])
        for forbidden in (HOP, dict(OTHER, **{"dialer-proxy": "untrusted"})):
            self.assertEqual(json.loads(snapshot_content([OTHER, forbidden]))["nodes"], [OTHER])
            with self.assertRaises(ValueError):
                publish_profiles([forbidden], {}, "", "", "", "")

    def test_dedicated_first_with_independent_timeout_and_shared_exit(self):
        stats = Counter()
        with patch.object(cn, "_batch", side_effect=[[(EGRESS, 1)], [(EGRESS, 3)]]) as batch:
            relays = cn.discover([OTHER, HOP], stats)
        self.assertEqual([r.node for r in relays], [HOP, OTHER])
        self.assertEqual(batch.call_args_list[0].args[0], [(HOP, None)])
        delta = batch.call_args_list[0].args[1] - batch.call_args_list[1].args[1]
        self.assertAlmostEqual(delta, cn.SOURCE_SECONDS - cn.DISCOVERY_SECONDS, delta=2)
        self.assertEqual(stats["专用源独立出口"], 1)
        self.assertEqual(stats["已查出口"], 2)

    def test_source_probe_failure_and_regular_probe_failure_are_independent(self):
        for results, expected in (([TimeoutError(), [(EGRESS, 1)]], OTHER), ([[(EGRESS, 1)], OSError()], HOP)):
            stats = Counter()
            with patch.object(cn, "_batch", side_effect=results):
                relays = cn.discover([OTHER, HOP], stats)
            self.assertEqual([r.node for r in relays], [expected])
            self.assertEqual(stats["异常出口批次"], 1)

    def test_previously_published_duplicate_isolated_without_blocking_other_accounts(self):
        session = full.FullRefresh.__new__(full.FullRefresh)
        session.options = {}
        session.started = time.monotonic()
        session.history = Mock(stats=Counter())
        session.previous = [dict(OTHER, name="old", server=HOP["server"], port="1080", type="socks5")]
        auth = dict(session.previous[0], username="user", password="fixture")
        fresh = [dict(OTHER, name="回国线路", server="9.9.9.9"), auth, OTHER,
                 dict(OTHER, name="same under a different name", server="9.9.9.9")]
        with patch.object(feeds, "collect", return_value=[HOP]), \
             patch.object(full, "core_filter", side_effect=lambda ns, *a, **k: ns), \
             patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": ""}):
            output = session.prepare(fresh, [], {})
        self.assertEqual([n["name"] for n in output], ["old", "normal"])
        self.assertEqual(output[0]["username"], "user")
        self.assertIn(HOP, session.relay_pool)
        self.assertIn("9.9.9.9", {n["server"] for n in session.relay_pool})

    @unittest.skipUnless((ROOT / "clash/clash-linux-amd").exists() and sys.platform == "linux",
                         "requires the repository's Linux Mihomo binary")
    def test_real_core_loads_ephemeral_listeners_without_sending_any_requests(self):
        with patch.object(cn, "_confirm", return_value=EGRESS), patch.object(cn, "_target", return_value=EGRESS):
            for entry in ((HOP, None), (OTHER, cn.Relay(HOP, EGRESS, 1))):
                self.assertEqual(cn._batch([entry], time.monotonic() + 15)[0][0], EGRESS)
            mixed = [(dict(HOP, port=1081), None), (OTHER, cn.Relay(HOP, EGRESS, 1))]
            self.assertEqual([e for e, _ in cn._batch(mixed, time.monotonic() + 15)], [EGRESS, EGRESS])
