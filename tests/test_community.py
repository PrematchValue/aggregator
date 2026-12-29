"""Network-free regression tests for public inputs, probe evidence and quality ranking."""
import json
import os
import shutil
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "subscribe"))
import clash
from extensions import community as feeds, mainland, quality
from extensions.verified_nodes import node_identity as ident, nodes_from_files, snapshot_content


def node(host="a.example", index=1, **kwargs):
    return dict(name=f"🇯🇵 日本 {index:03d}", type="trojan", server=host, port=443, password="example", **kwargs)


class CommunityTests(unittest.TestCase):
    def run_feeds(self, files, existing=(), limits=None):
        data = feeds.Community()
        self.enterContext(patch.object(feeds, "download_public", side_effect=lambda path, limit: files[path]))
        self.core = self.enterContext(patch.object(feeds.client_nodes, "core_filter", side_effect=lambda ns, *a, **k: ns))
        out = data.collect(limits or {"FreeNodes": 512, "AutoMerge": 320, "china_probe": True},
                           existing, lambda n: n["server"] != "reserved.example")
        return data, out

    def test_only_public_nodes_no_remote_settings_or_relays(self):
        bad = [node("localhost"), node("127.0.0.1"), node("169.254.169.254"), node("::1"),
               node("private.lan"), node("x.example", **{"dialer-proxy": "proxy"}),
               node("x.example", _relay_only=True), dict(node(), name="回国专用"),
               node("x.example", certificate="/some/path"), node("x.example", sub="private"),
               node("x.example", script="run"), node("x.example", **{"ws-opts": {"path": "\n"}})]
        total, good = feeds._parse(yaml.safe_dump({"proxies": [*bad, node()],
                                                  "rules": ["MATCH,REJECT"], "dns": {"enable": True}}))
        self.assertEqual(total, len(bad) + 1)
        self.assertEqual([p["server"] for p in good], ["a.example"])
        self.assertNotIn("rules", good[0])
        for malformed in ("proxies: [&n {server: x}, *n]", "proxies: !!python/object/apply:os.system []",
                          "proxies: " + "[" * 20 + "]" * 20):
            with self.assertRaises((ValueError, yaml.YAMLError)):
                feeds._parse(malformed)

    def test_existing_wins_over_duplicate_credentials_and_external_limits(self):
        first, second = feeds.FEEDS["AutoMerge"]
        existing = [node(), node("old.example")]
        items = [node(t) for t in ("verified.example", "old.example", "a.example", "reserved.example")]
        files = {first: yaml.safe_dump({"proxies": items}),
                 second: yaml.safe_dump({"proxies": [node("global.example")]}),
                 feeds.FEEDS["FreeNodes"][0]: yaml.safe_dump({"proxies": [*items, node("free.example")]})}
        data, out = self.run_feeds(files, existing, {"AutoMerge": 1, "FreeNodes": 1})
        self.assertEqual([n["server"] for n in out], ["verified.example", "free.example"])
        self.assertEqual([data.sources[ident(n)] for n in out], ["AutoMerge", "FreeNodes"])
        self.assertEqual([n["name"] for n in existing], ["🇯🇵 日本 001"] * 2)
        self.assertEqual(len(clash.filter_proxies(existing + out)["proxies"]), 4)

    def test_unavailable_source_and_core_error_do_not_break_others(self):
        files = {feeds.FEEDS["FreeNodes"][0]: yaml.safe_dump({"proxies": [node()]})}
        data, out = self.run_feeds(files)
        self.assertEqual(len(out), 1)
        self.assertEqual(data.stats["异常文件"], 3)
        self.core.side_effect = RuntimeError
        self.assertEqual(feeds.Community().collect({"FreeNodes": 1}, [], lambda n: True), [])

    def test_probe_ttl_exact_port_and_transport(self):
        now = 1000000
        values = [(True, 43200), (True, 43201), (False, 86400), (False, 86401), (True, -1), (1, 5)]
        payload = {f"a.example:{443+i}": {"ok": ok, "ts": now-age} for i, (ok, age) in enumerate(values)}
        matches = feeds._observations(json.dumps({"version": 1, "entries": payload}), now)
        data = feeds.Community(probes=matches)
        self.assertEqual(len(matches), 2)
        self.assertIs(data.signal(node("A.example.")), True)
        self.assertIs(data.signal(dict(node(), port="445")), False)
        self.assertIsNone(data.signal(dict(node(), port=444)))
        self.assertIsNone(data.signal(dict(node(), type="hysteria2")))
        self.assertIsNone(data.signal(node(network="quic")))
        self.assertIsNone(data.signal(node("b.example")))

    def test_mainland_sample_does_not_become_a_route_or_replacement(self):
        target = node()
        hop = mainland.Relay(node("relay.example"), mainland.Exit("8.8.8.8", "CN", "移动"), 1)
        result = mainland.Exit("1.1.1.1", "JP")
        seen = set()
        with patch.object(mainland, "discover", return_value=[hop]), \
             patch.object(mainland, "_batch", return_value=[(result, 1)]) as batch:
            extra, routes, counts = mainland.recover([], [], [target], sample=[target], confirmed=seen)
        self.assertEqual((extra, routes), ([], {}))
        self.assertEqual(batch.call_args.args[0], [(target, hop)])
        self.assertEqual(seen, {ident(target)})
        self.assertEqual(counts["抽测通过"], 1)


class QualityTests(unittest.TestCase):
    def test_same_region_only_no_loss_and_no_penalty_for_unknown_or_failed_tcp(self):
        a, b, c = node(), node("b.example", 2), dict(node("c.example"), name="🇭🇰 香港 001")
        nodes = [a, c, b]
        data = feeds.Community(probes={("a.example", 443): False, ("b.example", 443): True})
        ranked, state, retry, stats = quality.rank(nodes, [], nodes, [], set(), data, {}, {}, set())
        self.assertEqual(ranked, [b, c, a])
        self.assertEqual(state["nodes"][ident(a)]["score"], state["nodes"][ident(c)]["score"])
        self.assertEqual((retry, stats["国内 TCP 未通仍收录"]), ([], 1))
        self.assertEqual(b["name"], "🇯🇵 日本 002")
        self.assertNotIn("score", str(ranked))

    def test_delay_only_from_the_first_url_and_only_when_both_passed(self):
        a, b = node(), node("b.example")
        with patch.dict(os.environ, {"AGGREGATOR_CAPTURE_DELAY": "1"}), \
             patch("utils.http_get", side_effect=['{"delay":152}', '{"delay":341}', '{"delay":12}', '{}']):
            self.assertTrue(clash.check(a, "localhost", 20, "https://example.org", 1000))
            self.assertFalse(clash.check(b, "localhost", 20, "https://example.org", 1000))
        self.assertEqual(a["delay"], 152)
        self.assertNotIn("delay", b)
        self.assertEqual(ident(a), ident(node()))

    def test_history_survival_latency_variation_and_source_tracking(self):
        a, b = node(), node("b.example", 2)
        data = feeds.Community(sources={ident(b): "FreeNodes"})
        state = {}
        for i in range(9):
            ms = {ident(a): 600 if i % 2 else 1200, ident(b): 120}
            ranked, state, retry, stats = quality.rank([a, b], [a, b], [a, b], [], set(), data, state, ms, set())
            data = feeds.Community()
        self.assertEqual(ranked, [b, a])
        self.assertEqual(len(state["nodes"][ident(b)]["ms"]), 6)
        self.assertEqual(state["nodes"][ident(b)]["source"], "FreeNodes")
        self.assertEqual(stats["跨轮延迟可比较"], 2)

    def test_bounded_retry_never_published_and_recovery(self):
        a, b = node(), node("old.example")
        state, data = {}, feeds.Community()
        for i in range(3):
            ranked, state, retry, _ = quality.rank([a], [a, b], [a], [b], set(), data, state, {}, set())
            self.assertEqual(retry, [b] if i < 2 else [])
            snap = snapshot_content(ranked, quality=state, retry=retry)
            loaded = {}
            self.assertEqual(nodes_from_files({"verified-nodes.json": {"content": snap}}, state=loaded), [a])
            self.assertEqual(loaded["retry"], retry)
            if i == 0:
                _, recovered, pending, stats = quality.rank([a,b], [a,b], [a,b], [], set(), data,
                                                            loaded["quality"], {}, set())
                self.assertEqual(recovered["nodes"][ident(b)]["history"], [1, 0, 1])
                self.assertEqual((pending, stats["历史重试恢复"]), ([], 1))

    @unittest.skipUnless(shutil.which("node"), "requires Node for Worker tests")
    def test_subscription_routes_and_scheduling(self):
        subprocess.run(["node", str(ROOT / "tests/workers.mjs")], check=True, capture_output=True, timeout=20)
