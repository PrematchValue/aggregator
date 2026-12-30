"""Network-free tests of the production Process path, Gist migration and publishing."""
from __future__ import annotations

import argparse
import io
import json
import os
import sys
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.error import HTTPError
from unittest.mock import Mock, patch

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "subscribe"))
import process
import workflow
from crawl import helpers
from extensions import full_refresh as full, profile_publish as output, subscription_history as history, mainland
from extensions.verified_nodes import snapshot_content

CONF = ROOT / "subscribe/extensions/refresh.json"
OLD = "https://source.example/sub/OLD"
LOST = "https://source.example/sub/LOST"
LATE = "https://source.example/sub/SLOW"
SITE = "https://source.example/sub/NEW"
TOKEN = "fixture-value"
ENV = {"GIST_LINK": "owner/abcdef0123456789", "GIST_PAT": TOKEN, "CUSTOMIZE_LINK": "",
       "GITHUB_STEP_SUMMARY": "", "GITHUB_ACTIONS": "false"}


def source_files(*urls):
    return {history.SOURCES: {"content": "\n".join(urls)}}


def node(host, **props):
    return dict(name=host, type="trojan", server=host, port=443, password="fixture", **props)


class PoolTests(unittest.TestCase):
    def test_pages_dates_dedup_and_rolling_migration(self):
        first = [{"version": "a" * 40, "committed_at": "2026-12-15T11:55:00Z"}] * 100
        second = [{"version": "b" * 40, "committed_at": "2026-12-15T03:54:00Z"},
                  {"version": "c" * 40, "committed_at": "2026-12-10T20:00:00Z"}]
        pool = history.SubscriptionHistory.load(source_files(OLD), 6)
        with patch.object(history, "_read_url", side_effect=[json.dumps(first), json.dumps(second)]) as fetch, \
             patch.object(history, "gist_files", return_value=source_files(LOST, OLD)) as get:
            pool.recover("abc", TOKEN)
            self.assertEqual(fetch.call_count, 2)
            self.assertIn("page=2", fetch.call_args_list[-1].args[0])
            self.assertEqual([c.args[2] for c in get.call_args_list], ["b" * 40, "c" * 40])
            self.assertEqual(pool.recovered, {LOST})
            files = pool.finish({OLD, LOST})
            current = history.SubscriptionHistory.load(files, 6)
            current.recover("abc", TOKEN)
            self.assertEqual(fetch.call_count, 2)
            self.assertEqual(current.current, {OLD, LOST})

    def test_error_reading_history_is_retried_without_erasing_current(self):
        pool = history.SubscriptionHistory.load(source_files(OLD), 6)
        with patch.object(history, "_read_url", side_effect=OSError):
            pool.recover("abc", TOKEN)
        self.assertFalse(pool.completed)
        self.assertEqual(pool.stats["历史待读取"], 2)
        self.assertEqual(history.SubscriptionHistory.load(pool.finish({OLD}), 6).current, {OLD})

    def test_slow_source_survives_six_retries_and_resets_on_success(self):
        pool = history.SubscriptionHistory.load(source_files(LATE), 6)
        for attempt in range(6):
            with patch.object(history, "check_status", side_effect=TimeoutError):
                self.assertEqual(pool.validate(set(), 4), [])
            data = pool.finish(set())
            self.assertNotIn(LATE, data[history.HEALTH]["content"])
            pool = history.SubscriptionHistory.load(data, 6)
            self.assertEqual(pool.current, {LATE})
            self.assertEqual(list(pool.failures.values()), [attempt + 1])
        self.assertFalse(history.SubscriptionHistory.load(pool.finish(set()), 6).current)
        reset = history.SubscriptionHistory.load(pool.finish({LATE}), 6)
        self.assertFalse(reset.failures)
        self.assertEqual(reset.current, {LATE})

    def test_expired_is_removed_but_parse_failure_is_retryable(self):
        pool = history.SubscriptionHistory.load(source_files(OLD, LOST, LATE), 6)
        with patch.object(history, "check_status", side_effect=lambda u, **kw: (u != OLD, u == OLD)) as check:
            self.assertEqual(pool.validate({LOST}, 2), [LATE])
            self.assertEqual(check.call_count, 2)
        updated = history.SubscriptionHistory.load(pool.finish({LOST, SITE}), 6)
        self.assertEqual(updated.current, {LOST, SITE, LATE})
        self.assertEqual(list(updated.failures.values()), [1])

    def test_404_is_temporary_unless_explicitly_invalid(self):
        for code, message, expired in [(404, b"not found", False), (410, b"", True),
                                       (404, b"token is error", True), (503, b"", False)]:
            with self.subTest(code=code, message=message):
                def fail(*a, **kw):
                    raise HTTPError(OLD, code, "test", {}, io.BytesIO(message))
                with patch.object(helpers.urllib.request, "urlopen", side_effect=fail):
                    self.assertEqual(history._probe(OLD), (False, expired))

    def test_broken_state_cannot_overwrite_history(self):
        with self.assertRaises(ValueError):
            history.SubscriptionHistory.load({history.HEALTH: {"content": "{}"}}, 6)
        with self.assertRaises(ValueError):
            history.SubscriptionHistory.load(source_files("not a source list"), 6)

    def test_truncated_gist_uses_approved_raw_host(self):
        files = {history.SOURCES: {"truncated": True, "raw_url": "https://untrusted.example/sub"}}
        with self.assertRaises(ValueError):
            history.SubscriptionHistory.load(files, 6)


class ProcessIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, ENV))
        self.tmp = Path(self.enterContext(TemporaryDirectory()))
        (self.tmp / "subconverter").mkdir()
        self.enterContext(patch.object(process, "PATH", str(self.tmp)))
        self.enterContext(patch.object(output, "PATH", str(self.tmp)))
        self.enterContext(patch.object(output, "DATA_BASE", str(self.tmp / "data")))
        self.enterContext(patch("airport.is_mihomo", return_value=True))
        self.enterContext(patch("crawl.engine.check_status", return_value=(True, False)))
        self.enterContext(patch("utils.http_get", side_effect=self.public_page))
        self.args = argparse.Namespace(server=str(CONF), refresh=True, mode=0, check=False, skip_alive_check=False,
                                       overwrite=False, retry=3, num=4, invisible=True, flexible=False,
                                       special_protocols=True, timeout=5000, url="https://example.org/")
        self.calls = []
        self.cn_fetch = self.enterContext(patch.object(full.mainland_sources, "_download", return_value=""))
        self.public_fetch = self.enterContext(patch.object(full.community, "download_public", return_value=""))
        self.refills = self.enterContext(patch.object(full.mainland_sources, "make_refill", return_value=None))
        self.discover_real = mainland.discover
        self.cn_discover = self.enterContext(patch("extensions.mainland.discover", return_value=[]))

    @staticmethod
    def public_page(url, **kw):
        return (url.removesuffix("README.md") + "sub\n" + url.removesuffix("README.md") + "sub.png\n"
                "trojan://AbcXyZ01@test.example:443#MixedCase\n"
                "https://excluded.example/sub/" + "a" * 32)

    def test_config_reaches_engine_and_assign_preserves_inline_task(self):
        pc = process.load_configs(str(CONF), display=False, refresh=True)
        self.assertEqual(pc.storage.token, TOKEN)
        self.assertEqual(pc.storage.items["clash.yaml"].gist_id, "abcdef0123456789")
        tasks, grouped = process.assign(pc, 3, "converter", False, process.push.get_instance(pc.storage))
        urls = [u for t in tasks for u in t.nodes.subscribe_list()]
        self.assertEqual(len(urls), 5)
        self.assertTrue(all(u.startswith("https://raw.githubusercontent.com/") for u in urls))
        self.assertEqual([u for t in tasks for u in t.nodes.uris], ["trojan://AbcXyZ01@test.example:443#MixedCase"])
        self.assertEqual(grouped["refresh"], [t.taskid for t in tasks])

    def test_unsafe_modes_fail_before_fetch(self):
        for key, value in [("check", True), ("skip_alive_check", True), ("mode", 2), ("mode", 1)]:
            args = argparse.Namespace(**vars(self.args))
            setattr(args, key, value)
            with self.assertRaises(ValueError):
                process.aggregate(args)
        with patch.dict(os.environ, {"GIST_PAT": ""}), self.assertRaises(SystemExit) as ex:
            process.aggregate(self.args)
        self.assertEqual(ex.exception.code, 1)

    def test_task_exception_does_not_abandon_other_sources(self):
        task = workflow.TaskConfig(name="mock", taskid=4, bin_name="fixture")
        with patch.object(workflow, "execute", side_effect=ValueError("invalid subscription")):
            self.assertEqual(workflow.executewrapper(task), (4, []))

    def test_public_and_history_survive_directory_failure(self):
        with patch.object(full, "collect_airport", side_effect=TimeoutError):
            self.assertEqual(full.discover(2, False), [])

    def fake_converter(self, binname, artifact):
        folder = self.tmp / "subconverter"
        nodes = yaml.safe_load((folder / "proxies.yaml").read_text())["proxies"]
        tag = nodes[0]["name"]
        if artifact == "convert_clash":
            body = yaml.safe_dump({"proxies": nodes, "proxy-groups": [], "rules": ["MATCH,漏网之鱼"]},
                                  allow_unicode=True, sort_keys=False)
            (folder / "clash.yaml").write_text(body)
        elif artifact == "convert_surge":
            policies = "".join(f"{n['name']} = trojan, {n['server']}, 443, password=test\n" for n in nodes)
            (folder / "surge.conf").write_text(
                f"[General]\n[Proxy]\n{policies}[Rule]\nFINAL,DIRECT\n")
        elif artifact == "convert_singbox":
            (folder / "singbox.json").write_text(json.dumps({
                "dns": {"servers": [{"type": "https", "tag": "dns_proxy", "server": "1.1.1.1"}]},
                "outbounds": [{"type": "trojan", "tag": tag, "server": "x.example"}], "route": {"rules": []}}))
        elif artifact == "convert_v2ray":
            (folder / "v2ray.txt").write_text("")
        else:
            raise AssertionError(artifact)
        return True

    def exercise(self, *, alive=True, smart=True, known=True, transport=False, post_probe=None, sample=None,
                 recover=(), recovery_error=False):
        fields = ({"network": "ws", "ws-opts": {"path": "Abc?ed=2048"}, "sni": "edge.example,jp,jp"}
                  if transport else {})
        old = source_files(OLD, LATE)
        old["verified-nodes.json"] = {"content": snapshot_content([node("y.example"), node("z.example", **fields)])}
        self.enterContext(patch.object(full, "gist_files", return_value=old))
        self.enterContext(patch.object(history, "_versions", return_value={history.ANCHORS[0]: "a" * 40}))
        self.enterContext(patch.object(history, "gist_files", return_value=source_files(LOST)))
        self.enterContext(patch.object(history, "_probe", side_effect=lambda u: (u != LATE, False)))
        self.enterContext(patch.object(full, "collect_airport", return_value={}))
        def fake_execute(task_conf):
            source = task_conf.nodes.subscribe_list()
            if source == [LOST]:
                return [node("x.example", sub=LOST, liveness=False, **fields)]
            if source == [OLD]:
                return [node("y.example", sub=OLD, liveness=False)]
            return []
        self.enterContext(patch("workflow.execute", side_effect=fake_execute))
        self.enterContext(patch("utils.multi_process_run", side_effect=lambda func, tasks: list(map(func, tasks))))
        self.enterContext(patch("utils.chmod"))
        self.enterContext(patch("pipeline.subprocess.Popen"))
        self.enterContext(patch("extensions.full_refresh.core_filter", side_effect=lambda n, *a, **kw: n))
        self.enterContext(patch("extensions.client_nodes.core_filter", side_effect=lambda n, *a, **kw: n))
        self.enterContext(patch("extensions.connection_check.core_binary", return_value=Path("core")))
        def second(batch, *args, **kwargs):
            if recovery_error:
                raise RuntimeError("local core")
            return ["复测通过" if n["server"] in recover else "两次未通过" for n in batch]
        self.second = self.enterContext(patch("extensions.connection_check._test_batch", side_effect=second))
        if post_probe is None:
            post_probe = lambda nodes, deadline, **kw: ["首测通过"] * len(nodes)
        self.after_conversion = self.enterContext(patch("extensions.connection_check._probe", side_effect=post_probe))
        self.enterContext(patch("pipeline.time.sleep"))
        self.checked = set()
        self.probes = {}
        def check(p, *args):
            self.checked.add(p["server"])
            self.probes[p["server"]] = p
            return alive and p["server"] != "z.example"
        self.enterContext(patch("clash.check", side_effect=check))
        def locate(batch, num_threads):
            selected = [dict(n, name="🇯🇵 日本 001") for n in batch if n["server"] == "x.example" and known]
            selected += [dict(n, name="🇺🇸 美国 001") for n in batch if n["server"] == "z.example" and known]
            selected += [dict(n, name="🇹🇼 台湾 001") for n in batch if n["server"] == "free.example" and known]
            selected += [dict(n, name="🇭🇰 香港 001") for n in batch if n["server"] == "auto.example" and known]
            if sample and selected:
                selected = [dict(sample, name=selected[0]["name"])]
            return selected, {"checked": len(batch), "unknown": len(batch) - len(selected)}
        self.locate = self.enterContext(patch.object(full, "label_verified_nodes", side_effect=locate))
        self.enterContext(patch("subconverter.convert", side_effect=self.fake_converter))
        def capture(**kwargs):
            self.calls.append((kwargs["group"], kwargs["payload"]["files"]))
            return True
        self.enterContext(patch("push.PushToGist.push_to", side_effect=capture))
        if not smart:
            self.enterContext(patch("extensions.smart_profiles.derive_smart_profile", side_effect=ValueError))
        process.aggregate(self.args)

    def test_full_pipeline_merge_check_geolocate_and_only_official_smart(self):
        self.exercise()
        self.assertEqual(self.checked, {"x.example", "y.example", "z.example"})
        self.after_conversion.assert_called_once()
        self.assertEqual([n["server"] for n in self.after_conversion.call_args.args[0]], ["x.example"])
        groups = dict(self.calls)
        self.assertEqual(set(groups), {"clash", "clash-smart", "singbox", "surge"})
        self.assertEqual(set(groups["surge"]), {"surge.conf", "surge-proxy.conf", "surge-node-dns.sgmodule"})
        self.assertEqual(set(groups["clash-smart"]), {"clash-smart.yaml"})
        state = history.SubscriptionHistory.load(groups["clash"], 6)
        self.assertEqual(state.current, {OLD, LATE, LOST})
        self.assertEqual(len(state.failures), 1)
        saved = json.loads(groups["clash"]["verified-nodes.json"]["content"])["nodes"]
        self.assertEqual([n["server"] for n in saved], ["x.example"])
        self.assertNotIn("sub", saved[0])
        for fmt, typ in [("clash", "url-test"), ("clash-smart", "smart")]:
            content = groups[fmt][fmt + ".yaml"]["content"]
            self.assertNotIn("source.example", content)
            profile = yaml.safe_load(content)
            self.assertEqual(next(g["type"] for g in profile["proxy-groups"] if g["name"] == "日本节点"), typ)

    def test_community_candidates_appear_only_after_normal_checks_and_are_counted_by_client(self):
        summary = self.tmp / "summary.md"
        self.enterContext(patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(summary)}))
        auto, other = full.community.FEEDS["AutoMerge"]
        free = full.community.FEEDS["FreeNodes"][0]
        entries = {host + ".example:443": {"ok": host == "auto", "ts": int(time.time())}
                   for host in ("auto", "free", "z")}
        files = {auto: yaml.safe_dump({"proxies": [node("auto.example")]}),
                 other: yaml.safe_dump({"proxies": [node("auto.example"), node("x.example")]}),
                 free: yaml.safe_dump({"proxies": [node("free.example"), node("z.example"),
                                                    dict(node("relay.example"), name="回国专用")]}),
                 full.community.CACHE: json.dumps({"version": 1, "entries": entries})}
        self.public_fetch.side_effect = lambda path, size: files[path]
        self.exercise()
        self.assertEqual(self.checked, {"x.example", "y.example", "z.example", "free.example", "auto.example"})
        groups = dict(self.calls)
        saved = json.loads(groups["clash"]["verified-nodes.json"]["content"])
        self.assertEqual({n["server"] for n in saved["nodes"]}, {"x.example", "free.example", "auto.example"})
        self.assertEqual({n["server"] for n in saved["retry"]}, {"y.example", "z.example"})
        self.assertEqual(len(saved["quality"]["nodes"]), 5)
        for fmt, name in (("clash", "clash.yaml"), ("clash-smart", "clash-smart.yaml"),
                          ("surge", "surge.conf"), ("surge", "surge-proxy.conf")):
            content = groups[fmt][name]["content"]
            for host in ("x.example", "free.example", "auto.example"):
                self.assertIn(host, content)
            for marker in ("relay.example", "z.example", "quality", "china_cache", "dialer-proxy", "FreeNodes"):
                self.assertNotIn(marker, content)
        report = summary.read_text()
        self.assertEqual(report.count("FreeNodes 新增收录=1，AutoMerge 新增收录=1"), 2)
        self.assertIn("|国内 TCP 未通仍收录|1|", report)

    def test_only_first_pass_rejects_enter_recovery_then_regular_geo_and_both_clients(self):
        summary = self.tmp / "summary.md"
        self.enterContext(patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(summary)}))
        self.exercise(recover={"z.example"})
        self.cn_discover.assert_called_once()
        self.second.assert_called_once()
        self.assertTrue(self.second.call_args.kwargs["recovery"])
        self.assertEqual([n["server"] for n in self.second.call_args.args[0]], ["z.example"])
        self.assertCountEqual([n["server"] for n in self.locate.call_args.args[0]],
                              ["x.example", "y.example", "z.example"])
        self.assertEqual(self.after_conversion.call_args.kwargs["recovered_names"], {"🇺🇸 美国 001"})
        groups = dict(self.calls)
        saved = json.loads(groups["clash"]["verified-nodes.json"]["content"])["nodes"]
        self.assertEqual([n["server"] for n in saved], ["x.example", "z.example"])
        for fmt in ("clash", "clash-smart"):
            profile = yaml.safe_load(groups[fmt][fmt + ".yaml"]["content"])
            self.assertEqual([n["server"] for n in profile["proxies"][:-1]], ["x.example", "z.example"])
            usa = next(g for g in profile["proxy-groups"] if g["name"] == "美国节点")
            self.assertEqual(usa["proxies"], ["🇺🇸 美国 001"])
        for name in ("surge.conf", "surge-proxy.conf"):
            self.assertIn("🇺🇸 美国 001 = trojan, z.example", groups["surge"][name]["content"])
        report = summary.read_text()
        self.assertIn("|首轮通过|2|", report)
        self.assertIn("|其中补测且出口确认|1|", report)
        self.assertEqual(report.count("其中补测收录=1"), 2)
        self.assertNotIn("z.example", report)

    def test_mainland_success_keeps_primary_and_only_exports_the_final_node(self):
        relay = mainland.Relay(node("relay.example"), mainland.Exit("8.8.8.8", "CN", "联通"), 1)
        self.cn_discover.return_value = [relay]
        target = mainland.Exit("1.1.1.1", "JP")
        summary = self.tmp / "summary.md"
        self.enterContext(patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(summary)}))

        def simulate(batch, deadline):
            return [(relay.exit if not via else target if item["server"] == "z.example" else None, 1)
                    for item, via in batch]

        with patch.object(mainland, "_batch", side_effect=simulate) as test:
            self.exercise()
        self.assertEqual(sum(bool(r) for c in test.call_args_list for _, r in c.args[0]), 3)
        self.assertEqual(self.checked, {"x.example", "y.example"})
        self.assertCountEqual([n["server"] for n in self.cn_discover.call_args.args[0]],
                              ["x.example", "y.example", "z.example"])
        self.assertEqual([n["server"] for n in self.after_conversion.call_args.args[0]], ["x.example"])
        groups = dict(self.calls)
        for fmt in ("clash", "clash-smart"):
            doc = yaml.safe_load(groups[fmt][fmt + ".yaml"]["content"])
            self.assertEqual([n["server"] for n in doc["proxies"][:-1]], ["z.example", "x.example"])
            japan = next(g for g in doc["proxy-groups"] if g["name"] == "日本节点")
            self.assertEqual(japan["proxies"], ["🇯🇵 日本 001", "🇯🇵 日本 002"])
            self.assertEqual("rule-providers" in doc, fmt == "clash-smart")
        self.assertIn("🇯🇵 日本 001 = trojan, z.example", groups["surge"]["surge-proxy.conf"]["content"])
        saved = json.loads(groups["clash"]["verified-nodes.json"]["content"])["nodes"]
        self.assertEqual([n["server"] for n in saved], ["z.example", "x.example"])
        report = summary.read_text()
        self.assertEqual(report.count("大陆首测收录=1"), 2)
        for secret in ("relay.example", "8.8.8.8", "dialer-proxy", "cn-hop-"):
            self.assertNotIn(secret, str(groups) + report)

    def test_incomplete_github_recovery_does_not_consume_retries(self):
        self.exercise(recovery_error=True)
        self.cn_discover.assert_called_once()
        state = json.loads(dict(self.calls)["clash"]["verified-nodes.json"]["content"])
        missed = state["quality"]["nodes"][full.node_identity(node("z.example"))]["missed"]
        self.assertEqual(missed, 0)

    def test_sufficient_mainland_skips_direct_and_does_not_reprobe_one_good_path(self):
        via = mainland.Relay(node("hop.example"), mainland.Exit("8.8.8.8", "CN"), 1)
        self.cn_discover.return_value = [via]
        def run(batch, deadline):
            return [(via.exit if not r else mainland.Exit("1.1.1.1", "JP") if n["server"] != "y.example" else None, 1)
                    for n, r in batch]
        with patch.object(output, "MINIMUMS", {"总数": 2, "日本节点": 2}), \
             patch.object(mainland, "_batch", side_effect=run) as checker, \
             patch("pipeline.check_alive_proxies") as direct:
            self.exercise()
        self.assertEqual(sum(bool(r) for c in checker.call_args_list for _, r in c.args[0]), 3)
        direct.assert_not_called()
        self.after_conversion.assert_not_called()
        self.locate.assert_not_called()
        self.second.assert_not_called()
        self.assertFalse(self.checked)
        self.assertEqual(len(self.calls), 4)
        self.assertNotIn("y.example", dict(self.calls)["clash"]["clash.yaml"]["content"])

    def test_surge_conversion_shortfall_supplements_before_any_upload(self):
        via = mainland.Relay(node("hop.example"), mainland.Exit("8.8.8.8", "CN"), 1)
        self.cn_discover.return_value = [via]
        def run(batch, deadline):
            return [(via.exit if not r else mainland.Exit("1.1.1.1", "JP") if n["server"] != "x.example" else None, 1)
                    for n, r in batch]
        converted = self.fake_converter
        observed = []
        def without_one_protocol(binname, artifact):
            result = converted(binname, artifact)
            if artifact == "convert_surge":
                path = self.tmp / "subconverter/surge.conf"
                observed.append(len(self.calls))
                path.write_text("".join(line for line in path.read_text().splitlines(True) if "y.example" not in line))
            return result
        self.fake_converter = without_one_protocol
        with patch.object(output, "MINIMUMS", {"总数": 2, "日本节点": 2}), \
             patch.object(mainland, "_batch", side_effect=run):
            self.exercise()
        self.assertEqual(observed, [0, 0])
        self.assertEqual(self.checked, {"x.example"})
        self.assertEqual(len(self.calls), 4)
        pure = dict(self.calls)["surge"]["surge-proxy.conf"]["content"]
        self.assertIn("日本 001 = trojan, z.example", pure)
        self.assertIn("日本 002 = trojan, x.example", pure)
        self.assertNotIn("日本 003", pure)

    def test_complete_mainland_failure_runs_full_github_checks(self):
        via = mainland.Relay(node("hop.example"), mainland.Exit("8.8.8.8", "CN"), 1)
        self.cn_discover.return_value = [via]
        with patch.object(mainland, "_batch", side_effect=lambda entries, _: [(None if r else via.exit, 1) for n, r in entries]):
            self.exercise(recover={"z.example"})
        self.assertEqual(self.checked, {"x.example", "y.example", "z.example"})
        saved = json.loads(dict(self.calls)["clash"]["verified-nodes.json"]["content"])
        self.assertEqual([n["server"] for n in saved["nodes"]], ["x.example", "z.example"])
        self.assertFalse(any(n["mainland"] for n in saved["quality"]["nodes"].values()))

    def test_shortages_protect_main_regions_even_when_total_is_large(self):
        names = [f"🇺🇸 美国 {i:03}" for i in range(150)]
        missing = output.shortages(names)
        self.assertEqual(missing["总数"], 0)
        self.assertEqual(missing["台湾节点"], 2)
        self.assertEqual(missing["香港节点"], 5)
        self.assertEqual(missing["日本节点"], 5)
        self.assertEqual(missing["狮城节点"], 5)
        self.assertEqual(missing["美国节点"], 0)


    def test_public_return_sources_only_reach_the_hop_and_never_the_outputs(self):
        summary = self.tmp / "summary.md"
        self.enterContext(patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(summary)}))
        self.cn_fetch.side_effect = lambda path, fmt: "socks5://8.8.4.4:1080#private-label" if fmt == "uri" else ""
        self.cn_discover.side_effect = self.discover_real
        real_convert = self.fake_converter

        def convert(binname, artifact):
            converted = real_convert(binname, artifact)
            if artifact == "convert_v2ray":
                folder = self.tmp / "subconverter"
                (folder / "v2ray.txt").write_text((folder / "proxies.yaml").read_text())
            return converted

        self.fake_converter = convert
        observed = []

        def simulate(batch, deadline):
            results = []
            for n, via in batch:
                observed.append((n["server"], via.node["server"] if via else None))
                if via:
                    results.append((mainland.Exit("1.1.1.1", "JP"), 1))
                elif n["server"] == "8.8.4.4":
                    results.append((mainland.Exit("223.5.5.5", "CN", "电信"), 1))
                else:
                    results.append((None, 1))
            return results

        with patch.object(mainland, "_batch", side_effect=simulate):
            self.exercise()
        self.assertEqual(observed[0], ("8.8.4.4", None))
        self.assertEqual(observed.count(("z.example", "8.8.4.4")), 1)
        self.assertFalse(self.checked)
        self.after_conversion.assert_not_called()
        groups = dict(self.calls)
        self.assertEqual(set(groups), {"clash", "clash-smart", "surge", "singbox", "v2ray"})
        saved = json.loads(groups["clash"]["verified-nodes.json"]["content"])["nodes"]
        self.assertCountEqual([n["server"] for n in saved], ["x.example", "y.example", "z.example"])
        report = summary.read_text()
        for text in ("|专用源已查|1|", "|专用源独立出口|1|", "|其中专用源通过|3|"):
            self.assertIn(text, report)
        self.assertEqual(report.count("其中专用源收录=3"), 2)
        for value in ("8.8.4.4", "223.5.5.5", "private-label", "dialer-proxy",
                      "_relay_only", "cn-hop-", "回国复测 0", "proxies/countries/CN"):
            self.assertNotIn(value, str(groups) + report)

    def test_late_refill_reaches_both_clients_but_relays_never_leave_memory(self):
        summary = self.tmp / "summary.md"
        self.enterContext(patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(summary)}))
        hop = {"type": "socks5", "name": "private-hop", "server": "8.8.4.4", "port": 1080, "_relay_only": True}
        self.refills.return_value = lambda: [hop]
        seen = []

        def simulate(entries, deadline):
            seen.extend((n["server"], via.node["server"] if via else None) for n, via in entries)
            return [(mainland.Exit("1.1.1.1", "JP") if via else mainland.Exit("223.5.5.5", "CN"), 1)
                    for n, via in entries]

        clock = Mock(now=time.monotonic())
        clock.monotonic.side_effect = lambda: clock.now
        clock.sleep.side_effect = lambda dt: setattr(clock, "now", clock.now + dt)
        screen = mainland.screen
        with patch.object(mainland, "_batch", side_effect=simulate), \
             patch.object(mainland, "screen", side_effect=lambda *a, **kw: screen(*a, clock=clock, **kw)):
            self.exercise()
        clock.sleep.assert_called_once_with(300)
        self.assertEqual(self.refills.call_args.args[1], 48)
        self.assertEqual(seen[0], ("8.8.4.4", None))
        self.assertCountEqual(seen[1:], [(host + ".example", "8.8.4.4") for host in "xyz"])
        self.assertFalse(self.checked)
        groups = dict(self.calls)
        self.assertIn("x.example", groups["clash"]["clash.yaml"]["content"])
        self.assertIn("x.example", groups["surge"]["surge-proxy.conf"]["content"])
        report = summary.read_text()
        self.assertIn("|补入新入口|1|", report)
        self.assertIn("|实际首测节点|3|", report)
        for value in ("8.8.4.4", "223.5.5.5", "private-hop", "_relay_only", "cn-hop-", "dialer-proxy"):
            self.assertNotIn(value, str(groups) + report)

    def test_return_source_failure_preserves_regular_recovery_and_publication(self):
        self.cn_fetch.side_effect = TimeoutError("private-url")
        self.exercise(recover={"z.example"})
        groups = dict(self.calls)
        self.assertIn("z.example", groups["clash"]["clash.yaml"]["content"])
        self.assertNotIn("private-url", str(groups))

    def test_even_if_first_round_is_empty_only_recovered_and_located_nodes_survive(self):
        self.exercise(alive=False, recover={"x.example", "y.example"})
        self.assertCountEqual([n["server"] for n in self.locate.call_args.args[0]], ["x.example", "y.example"])
        saved = dict(self.calls)["clash"]["verified-nodes.json"]["content"]
        self.assertEqual([n["server"] for n in json.loads(saved)["nodes"]], ["x.example"])

    def test_recovery_outage_keeps_first_round(self):
        self.exercise(recovery_error=True)
        self.assertEqual({n["server"] for n in self.locate.call_args.args[0]}, {"x.example", "y.example"})
        self.assertIn("clash-smart", dict(self.calls))

    def test_recovered_profile_still_requires_final_connection_check(self):
        self.exercise(recover={"z.example"}, post_probe=[["首测通过", "两次未通过"]])
        for fmt in ("clash", "clash-smart"):
            content = dict(self.calls)[fmt][fmt + ".yaml"]["content"]
            self.assertNotIn("z.example", content)
            self.assertIn("x.example", content)

    def test_smart_failure_does_not_delete_the_only_working_smart_profile(self):
        with self.assertRaises(RuntimeError):
            self.exercise(smart=False)
        self.assertIn("surge", dict(self.calls))
        self.assertTrue(all("flclash-smart.yaml" not in payload for _, payload in self.calls))

    def test_two_unreachable_destinations_do_not_replace_existing_clash_files(self):
        with self.assertRaises(RuntimeError):
            self.exercise(post_probe=lambda nodes, deadline, **kw: ["两次未通过"] * len(nodes))
        groups = dict(self.calls)
        self.assertTrue({"clash", "clash-smart"}.isdisjoint(groups))
        self.assertIn("surge", groups)
        self.assertTrue(any("verified-nodes.json" in group for group in groups.values()))

    def test_check_process_failure_preserves_existing_clash_and_smart(self):
        with self.assertRaises(RuntimeError):
            self.exercise(post_probe=TimeoutError("no listener"))
        groups = dict(self.calls)
        self.assertTrue({"clash", "clash-smart"}.isdisjoint(groups))
        self.assertIn("surge", groups)
        self.assertTrue(all("flclash-smart.yaml" not in payload for _, payload in self.calls))

    def test_vmess_sni_and_recovered_source_reach_all_four_artifacts(self):
        old_converter = self.fake_converter
        summary = self.tmp / "summary.md"
        self.enterContext(patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(summary)}))
        sample = dict(type="vmess", tls=True, servername="tls.example", server="192.0.2.12", port=443,
                      uuid="testonly", network="tcp", cipher="auto", alterId=0)
        def converted(binname, artifact):
            result = old_converter(binname, artifact)
            if artifact == "convert_surge":
                path = self.tmp / "subconverter/surge.conf"
                path.write_text(path.read_text().replace("trojan, 192.0.2.12, 443, password=test",
                                                         "vmess, 192.0.2.12, 443, username=testonly, tls=true"))
            elif artifact == "convert_clash":
                path = self.tmp / "subconverter/clash.yaml"
                doc = yaml.safe_load(path.read_text())
                del doc["proxies"][0]["servername"]
                path.write_text(yaml.safe_dump(doc, allow_unicode=True, sort_keys=False))
            return result

        self.fake_converter = converted
        self.exercise(post_probe=[["两次未通过"], ["首测通过"]], sample=sample)
        groups = dict(self.calls)
        for key in ("surge.conf", "surge-proxy.conf"):
            self.assertIn("sni=tls.example", groups["surge"][key]["content"])
        for fmt in ("clash", "clash-smart"):
            proxy = yaml.safe_load(groups[fmt][fmt + ".yaml"]["content"])["proxies"][0]
            self.assertEqual(proxy, dict(sample, name="🇯🇵 日本 001"))
        self.assertIn("VMess SNI 补回=1", summary.read_text())
        self.assertIn("原参数恢复=1", summary.read_text())
        self.assertNotIn("testonly", summary.read_text())

    def test_repaired_settings_used_for_live_probe_snapshot_and_final_clients(self):
        old_converter = self.fake_converter

        def converted(binname, artifact):
            result = old_converter(binname, artifact)
            if artifact == "convert_surge":
                path = self.tmp / "subconverter/surge.conf"
                path.write_text(path.read_text().replace(
                    "password=test", "password=test, ws=true, ws-path=Abc?ed=2048, sni=edge.example,jp,jp"))
            return result

        self.fake_converter = converted
        self.exercise(transport=True)
        for server in ("x.example", "z.example"):
            self.assertEqual(self.probes[server]["sni"], "edge.example")
            self.assertEqual(self.probes[server]["ws-opts"]["path"], "/Abc?ed=2048")
        groups = dict(self.calls)
        saved = json.loads(groups["clash"]["verified-nodes.json"]["content"])["nodes"][0]
        self.assertEqual(saved["sni"], "edge.example")
        self.assertEqual(saved["ws-opts"]["path"], "/Abc?ed=2048")
        for fmt in ("clash", "clash-smart"):
            rendered = yaml.safe_load(groups[fmt][fmt + ".yaml"]["content"])
            self.assertEqual(rendered["proxies"][0], saved)
        for key in ("surge.conf", "surge-proxy.conf"):
            text = groups["surge"][key]["content"]
            self.assertIn("ws-path=/Abc?ed=2048", text)
            self.assertNotIn(",jp", text)

    def test_surge_ss_method_filter_precedes_both_gist_outputs(self):
        old_converter = self.fake_converter
        summary = self.tmp / "summary.md"
        self.enterContext(patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(summary)}))

        def converted(binname, artifact):
            result = old_converter(binname, artifact)
            if artifact == "convert_surge":
                path = self.tmp / "subconverter/surge.conf"
                extra = ("🇩🇪 德国 023 = ss, bad.example, 443, encrypt-method=2022-blake3-chacha20-poly1305, "
                         "password=fixture-rejected, udp-relay=true\n")
                path.write_text(path.read_text().replace("[Rule]", extra + "[Rule]").replace(
                    "trojan, z.example, 443, password=test",
                    "ss, z.example, 443, encrypt-method=aes-256-gcm, password=fixture-ok"))
            return result

        self.fake_converter = converted
        self.exercise(recover={"z.example"})
        group = dict(self.calls)["surge"]
        for key in ("surge.conf", "surge-proxy.conf"):
            text = group[key]["content"]
            self.assertIn("日本 001", text)
            self.assertIn("美国 001", text)
            self.assertNotIn("德国 023", text)
            self.assertNotIn("bad.example", text)
        self.assertIn("SS 加密方式异常=1", summary.read_text())
        self.assertNotIn("fixture-rejected", summary.read_text())

    def test_no_valid_surge_nodes_keeps_all_surge_files_unchanged(self):
        old_converter = self.fake_converter

        def converted(binname, artifact):
            result = old_converter(binname, artifact)
            if artifact == "convert_surge":
                path = self.tmp / "subconverter/surge.conf"
                path.write_text(path.read_text().replace("password=test", "password=test, sni=a.example,b.example"))
            return result

        self.fake_converter = converted
        with self.assertRaises(RuntimeError):
            self.exercise()
        groups = dict(self.calls)
        self.assertNotIn("surge", groups)
        self.assertIn("clash-smart", groups)

    def test_no_valid_clash_output_does_not_replace_either_yaml(self):
        old_converter = self.fake_converter

        def converted(binname, artifact):
            result = old_converter(binname, artifact)
            if artifact == "convert_clash":
                path = self.tmp / "subconverter/clash.yaml"
                doc = yaml.safe_load(path.read_text())
                doc["proxies"][0]["sni"] = "a.example,b.example"
                path.write_text(yaml.safe_dump(doc, allow_unicode=True))
            return result

        self.fake_converter = converted
        with self.assertRaises(RuntimeError):
            self.exercise()
        groups = dict(self.calls)
        self.assertTrue({"clash", "clash-smart"}.isdisjoint(groups))
        self.assertIn("surge", groups)

    def test_no_live_nodes_no_remote_writes(self):
        with self.assertRaises(RuntimeError):
            self.exercise(alive=False)
        self.assertFalse(self.calls)

    def test_no_known_country_no_remote_writes(self):
        with self.assertRaises(RuntimeError):
            self.exercise(known=False)
        self.assertFalse(self.calls)
