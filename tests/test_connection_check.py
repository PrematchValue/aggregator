"""Offline tests for the post-conversion connection checks and client selectors."""
from collections import Counter
from copy import deepcopy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import MagicMock, patch

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "subscribe"))
from extensions import client_nodes, connection_check as live, mainland
from extensions.profile_layout import BACKUP, FALLBACK, TEST_URL, apply_profile_layout
from extensions.smart_profiles import derive_smart_profile
from extensions.surge_provider import check_surge, proxy_lines_only


def node(idx=1, kind="vmess", **extra):
    return {"type": kind, "name": f"🇯🇵 日本 {idx:03d}", "server": f"node{idx}.example", "port": 443, **extra}


def profile(nodes):
    return yaml.safe_dump({"proxies": nodes, "proxy-groups": [], "rules": ["MATCH,漏网之鱼"],
                           "dns": {"enable": True}, "ipv6": True}, sort_keys=False, allow_unicode=True)


def surge(*lines):
    return "[General]\n[Proxy]\n" + "\n".join(lines) + "\n[Rule]\nFINAL,漏网之鱼\n"


class SurgeSniTests(unittest.TestCase):
    def setUp(self):
        self.src = node(server="192.0.2.10", tls=True, servername="edge.example", uuid="ABCD")
        self.line = ('🇯🇵 日本 001 = vmess, 192.0.2.10, 443, username="abcd", tls=true, '
                     'vmess-aead=true, skip-cert-verify=false, ws=true, ws-path="/v?x=1,2"')

    def test_ip_endpoint_retains_hostname_on_both_surge_outputs(self):
        stats = Counter()
        result = check_surge(surge(self.line), stats, source_nodes=[self.src])
        self.assertEqual(result, surge(self.line + ", sni=edge.example"))
        self.assertEqual(stats["VMess SNI 补回"], 1)
        self.assertEqual(check_surge(result, stats, source_nodes=[self.src]), result)
        self.assertEqual(stats["VMess SNI 补回"], 1)
        self.assertEqual(proxy_lines_only(apply_profile_layout(result, "surge")),
                         self.line + ", sni=edge.example\n")

    def test_does_not_guess_sni(self):
        for fields in ({"name": "🇯🇵 日本 010"}, {"type": "vless"}, {"server": "192.0.2.11"},
                       {"uuid": "other"}, {"port": 8443}, {"tls": False}, {"tls": "false"},
                       {"servername": "192.0.2.20"}, {"servername": "wrong.example,option=bad"},
                       {"servername": "\ninvalid"}, {"servername": "off"}, {"sni": "conflict.example"}):
            with self.subTest(fields=fields):
                text = surge(self.line)
                self.assertEqual(check_surge(text, Counter(), source_nodes=[{**self.src, **fields}]), text)
        others = [self.src, dict(self.src, servername="other.example")]
        self.assertEqual(check_surge(text, Counter(), source_nodes=others), text)

    def test_preserves_explicit_sni_and_plaintext(self):
        for line in (self.line + ", sni=off", self.line + ", sni=custom.example",
                     self.line.replace("tls=true", "tls=false"), self.line.replace("tls=true, ", "")):
            text = surge(line)
            self.assertEqual(check_surge(text, Counter(), source_nodes=[self.src]), text)


class RecheckTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.summary = self.tmp / "summary.md"
        self.enterContext(patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(self.summary)}))

    def test_preserve_success_recover_retested_source_and_remove_failed_before_groups(self):
        a, b = node(), node(2, "http")
        before = node(3, servername="tls.example", uuid="private-fixture", tls=True)
        changed = {k: v for k, v in before.items() if k != "servername"}
        bad = node(4, "socks5", password="password-fixture")
        missing = node(5, "http")
        source = [a, b, before, bad, missing]
        rendered = [a, b, changed, bad, dict(missing, server="new-address.example")]
        untouched = deepcopy(source)
        stats = Counter()
        with patch.object(live, "_probe", side_effect=[
                [live.FIRST, live.RETRY, live.FAILED, live.FAILED], [live.FIRST]]) as test, \
             patch.object(client_nodes, "core_filter", side_effect=lambda n, s: n) as core:
            clean = client_nodes.check_clash(profile(rendered), stats, verified=source)
        self.assertEqual(source, untouched)
        self.assertEqual(test.call_args_list[0].args[0], rendered[:-1])
        self.assertEqual(test.call_args_list[1].args[0], [before])
        self.assertEqual(core.call_count, 2)
        self.assertEqual(stats["保留"], 3)
        self.assertEqual(stats[live.RESTORED], 1)
        self.assertEqual(stats[live.OMITTED], 2)
        self.assertEqual(stats[live.UNMATCHED], 1)
        regular = apply_profile_layout(clean, "clash")
        for output in (regular, derive_smart_profile(regular, "clash-smart")):
            doc = yaml.safe_load(output)
            self.assertTrue(doc["ipv6"])
            self.assertEqual(doc["proxies"][:-1], [a, b, before])
            self.assertNotIn(bad["name"], output)
            self.assertNotIn(missing["name"], output)
        report = self.summary.read_text()
        self.assertIn("|vmess|2|1|0|1|0|1|0|", report)
        for private in ("fixture", "example", "日本", "uuid"):
            self.assertNotIn(private, report)

    def test_empty_incomplete_and_ambiguous_checks_cannot_rescue_or_overwrite(self):
        item = node()
        old = dict(item, sni="original.example")
        with patch.object(live, "_probe", return_value=[live.FAILED]) as test:
            with self.assertRaises(RuntimeError):
                live.recheck([item], [old, dict(old, sni="other.example")], Counter())
            test.assert_called_once()
        with patch.object(live, "_probe", return_value=[]), self.assertRaises(ValueError):
            live.recheck([item], [item], Counter())
        with patch.object(live, "_probe", side_effect=[[live.FAILED], [live.FAILED]]), \
             self.assertRaises(RuntimeError):
            live.recheck([item], [old], Counter())

    def test_http_204_only_no_redirects_and_no_plaintext(self):
        context = ssl.create_default_context()
        with patch.object(live.http.client, "HTTPSConnection") as factory:
            conn = factory.return_value
            response = conn.getresponse.return_value.__enter__.return_value
            for status in (204, 200, 301, 403, 502):
                response.status = status
                self.assertEqual(live._https_204(31337, TEST_URL, 5, context), status == 204)
            conn.getresponse.side_effect = ssl.SSLCertVerificationError("fixture")
            self.assertFalse(live._https_204(31337, TEST_URL, 5, context))
            conn.getresponse.side_effect = ConnectionRefusedError()
            with self.assertRaises(RuntimeError):
                live._https_204(31337, TEST_URL, 5, context)
            factory.assert_called_with("127.0.0.1", 31337, timeout=5, context=context)
            conn.set_tunnel.assert_called_with("www.gstatic.com", 443)
            self.assertEqual(conn.request.call_args.args, ("HEAD", "/generate_204"))
            self.assertEqual(conn.close.call_count, 7)

    def test_restart_isolated_and_smaller_retry_only_for_failures(self):
        proc = MagicMock()
        proc.poll.return_value = None
        proc.wait.side_effect = [subprocess.TimeoutExpired("core", 5), 0]
        ports = [12345, 12346, 12347]
        def response(port, url, timeout, context):
            return port == 12345 or (port == 12346 and url == live.RETRY_URL)
        nodes = [node(i) for i in range(1, 4)]
        with patch("location.PortReservation.reserve", return_value=ports), \
             patch("location._wait_listener"), patch.object(live.subprocess, "Popen", return_value=proc) as run, \
             patch.object(live, "_https_204", side_effect=response) as request:
            results = live._test_batch(nodes, self.tmp, Path("core"), None)
        self.assertEqual(results, [live.FIRST, live.RETRY, live.FAILED])
        self.assertCountEqual([c.args[:3] for c in request.call_args_list],
                              [(p, TEST_URL, 5) for p in ports] + [(p, live.RETRY_URL, 8) for p in ports[1:]])
        config = yaml.safe_load((self.tmp / "recheck.yaml").read_text())
        self.assertEqual(config["proxies"], nodes)
        self.assertEqual([p["proxy"] for p in config["listeners"]], [n["name"] for n in nodes])
        self.assertTrue(all(p["listen"] == "127.0.0.1" for p in config["listeners"]))
        self.assertEqual(config["rules"], ["MATCH,REJECT"])
        self.assertNotIn("external-controller", config)
        self.assertEqual(set(run.call_args.kwargs["env"]), {"PATH", "HOME"})
        proc.terminate.assert_called_once()
        proc.kill.assert_called_once()

    def test_bad_listener_is_not_a_node_failure_and_stops_the_core(self):
        with patch("location._wait_listener", side_effect=RuntimeError), \
             patch.object(live.subprocess, "Popen") as run, self.assertRaises(RuntimeError):
            live._test_batch([node()], self.tmp, Path("core"), None)
        run.return_value.terminate.assert_called_once()
        run.return_value.wait.assert_called_once()

    def test_batching_and_budget(self):
        nodes = [node(i) for i in range(130)]
        with patch.object(live, "core_binary", return_value=Path("core")), \
             patch.object(live, "_test_batch", side_effect=lambda batch, *a, **kw: [live.FIRST] * len(batch)) as test:
            self.assertEqual(live._probe(nodes, float("inf")), [live.FIRST] * len(nodes))
            self.assertEqual([len(c.args[0]) for c in test.call_args_list], [64, 64, 2])
            self.assertFalse(test.call_args.args[1].exists())
            with self.assertRaises(TimeoutError):
                live._probe(nodes, 0)

    def test_failed_candidate_gets_one_isolated_tls_probe_with_original_data_preserved(self):
        nodes = [node(1, "ss", name="DIRECT", _airport_dns={"secret": "fixture"}),
                 node(2, name="DIRECT", password="fixture")]
        before = deepcopy(nodes)
        proc = MagicMock()
        proc.poll.return_value = None
        config = {}

        def spawn(args, **kwargs):
            config.update(yaml.safe_load(Path(args[-1]).read_text()))
            return proc

        with patch.object(live, "core_binary", return_value=Path("core")), \
             patch("location.PortReservation.reserve", return_value=[13331, 13332]), \
             patch("location._wait_listener"), patch.object(live.subprocess, "Popen", side_effect=spawn), \
             patch.object(live, "_https_204", side_effect=lambda port, *args: port == 13331) as request:
            recovered, checked = live.recover_failed(nodes)
        self.assertEqual(checked, 2)
        self.assertEqual(recovered, nodes[:1])
        self.assertEqual(nodes, before)
        self.assertNotIn("_airport_dns", config["proxies"][0])
        self.assertEqual([p["name"] for p in config["proxies"]], ["probe-0", "probe-1"])
        self.assertEqual([p["proxy"] for p in config["listeners"]], ["probe-0", "probe-1"])
        self.assertCountEqual([c.args[:3] for c in request.call_args_list],
                              [(port, "https://cp.cloudflare.com/generate_204", 8) for port in (13331, 13332)])
        self.assertTrue(request.call_args.args[3].check_hostname)
        self.assertEqual(request.call_args.args[3].verify_mode, ssl.CERT_REQUIRED)

    def test_partial_recovery_preserves_completed_batches_only(self):
        nodes = [node(i) for i in range(65)]
        for error in (TimeoutError("fixture"), RuntimeError("fixture"), [], [live.RETRY, live.RETRY]):
            with patch.object(live, "core_binary", return_value=Path("core")), \
                 patch.object(live, "_test_batch", side_effect=[[live.RETRY] + [live.FAILED] * 63, error]):
                self.assertEqual(live.recover_failed(nodes), (nodes[:1], 64))
        with patch.object(live, "core_binary") as binary:
            self.assertEqual(live.recover_failed([]), ([], 0))
            binary.assert_not_called()

    def test_only_recovered_nodes_switch_second_rendered_target(self):
        first, recovered = node(1), node(2)
        proc = MagicMock()
        proc.poll.return_value = None
        with patch("location.PortReservation.reserve", return_value=[13101, 13102]), \
             patch("location._wait_listener"), patch.object(live.subprocess, "Popen", return_value=proc), \
             patch.object(live, "_https_204", side_effect=lambda p, url, *a: url == live.RECOVERY_URL) as request:
            result = live._test_batch([first, recovered], self.tmp, Path("core"), None,
                                      recovered_names={recovered["name"]})
        self.assertEqual(result, [live.FAILED, live.RETRY])
        self.assertCountEqual([c.args[:2] for c in request.call_args_list],
                              [(13101, TEST_URL), (13102, TEST_URL), (13101, live.RETRY_URL),
                               (13102, live.RECOVERY_URL)])

    @unittest.skipUnless(shutil.which("openssl"), "loopback certificate requires openssl")
    def test_loopback_https_and_bundled_core_when_installed(self):
        # No external name or IP. Each fake HTTP proxy serves the TLS response
        # inside CONNECT itself. The ephemeral certificate is trusted only here.
        from executable import which_bin
        key, cert = self.tmp / "test.key", self.tmp / "test.crt"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
                        "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True)
        server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_context.load_cert_chain(cert, key)
        client_context = ssl.create_default_context(cafile=str(cert))

        class Destination(BaseHTTPRequestHandler):
            def do_HEAD(self):
                self.send_response_only(self.server.test_status)
                self.send_header("Content-Length", "0")
                self.end_headers()

        class Proxy(BaseHTTPRequestHandler):
            def do_CONNECT(self):
                self.send_response_only(200, "Connection Established")
                self.end_headers()
                self.close_connection = True
                with server_context.wrap_socket(self.connection, server_side=True) as tls:
                    Destination(tls, self.client_address, self.server)

        url = "https://127.0.0.1/generate_204"
        samples = []
        for i, status in enumerate((204, 200), start=1):
            server = self.enterContext(ThreadingHTTPServer(("127.0.0.1", 0), Proxy))
            threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True).start()
            self.addCleanup(server.shutdown)
            port = server.server_port
            server.test_status = status
            self.assertEqual(live._https_204(port, url, 3, client_context), status == 204)
            samples.append(node(i, "http", server="127.0.0.1", port=port))
        if sys.platform.startswith("linux") and (ROOT / "clash" / which_bin()[0]).is_file():
            with patch.object(live, "TEST_URL", url), patch.object(live, "RETRY_URL", url):
                actual = live._test_batch(samples, self.tmp, live.core_binary(self.tmp), client_context)
            self.assertEqual(actual, [live.FIRST, live.FAILED])
            with patch.object(live, "RECOVERY_URL", url), \
                 patch.object(live.ssl, "create_default_context", return_value=client_context):
                self.assertEqual(live.recover_failed(samples), (samples[:1], 2))

            # The outer CONNECT terminates locally, then our fake *inner* proxy receives
            # the destination CONNECT. The target port itself never serves a successful 204.
            seen = []

            class Outer(BaseHTTPRequestHandler):
                def do_CONNECT(self):
                    seen.append(self.path)
                    self.send_response_only(200, "Connection Established")
                    self.end_headers()
                    self.close_connection = True
                    Proxy(self.connection, self.client_address, self.server)

            outer = self.enterContext(ThreadingHTTPServer(("127.0.0.1", 0), Outer))
            outer.test_status = 204
            threading.Thread(target=outer.serve_forever, args=(0.05,), daemon=True).start()
            self.addCleanup(outer.shutdown)
            hop = mainland.Relay(dict(samples[0], port=outer.server_port),
                                 mainland.Exit("1.2.3.4", "CN"), 1)
            final = mainland.Exit("1.1.1.1", "JP")
            with patch.object(live, "TEST_URL", url), patch.object(mainland, "_lookup", return_value=final), \
                 patch.object(live.ssl, "create_default_context", return_value=client_context):
                results = mainland._batch([(samples[1], hop)], float("inf"))
            self.assertEqual(seen, [f"127.0.0.1:{samples[1]['port']}"])
            self.assertEqual(results[0][0], final)
            self.assertNotIn("dialer-proxy", samples[1])


class ClientBackupTests(unittest.TestCase):
    def test_manual_only_balanced_and_identical_in_both_clash_variants(self):
        nodes = [node(i, "http") for i in range(1, 50)]
        nodes += [node(50, "hysteria2", name="🇹🇼 台湾 001"), node(51, "socks5", name="🇭🇰 香港 001"),
                  node(52, "http", name="🇺🇸 美国 001"), node(53, "vmess"), node(54, "ss")]
        regular = apply_profile_layout(profile(nodes), "clash")
        for text in (regular, derive_smart_profile(regular, "clash-smart")):
            doc = yaml.safe_load(text)
            self.assertEqual(doc["proxies"][:-1], nodes)
            groups = {g["name"]: g for g in doc["proxy-groups"]}
            backup = groups[BACKUP]
            self.assertEqual(backup["type"], "url-test")
            self.assertEqual(backup["url"], TEST_URL)
            self.assertEqual(len(backup["proxies"]), 24)
            self.assertTrue({n["name"] for n in nodes[49:52]} <= set(backup["proxies"]))
            self.assertNotIn(nodes[-1]["name"], backup["proxies"])
            self.assertNotIn(nodes[-2]["name"], backup["proxies"])
            self.assertNotIn(BACKUP, groups[FALLBACK]["proxies"])
            self.assertIn(BACKUP, groups["节点选择"]["proxies"])
            self.assertEqual(groups["节点选择"]["proxies"][0], FALLBACK)
            self.assertEqual(groups["交易所"]["proxies"][0], "台湾节点")
            self.assertEqual(groups["苹果服务"]["proxies"][0], "国内直连")
            self.assertEqual(groups["漏网之鱼"]["proxies"], ["节点选择", "国内直连"])

    def test_surge_aliases_and_no_group_leaking_to_provider(self):
        lines = ["🇯🇵 日本 001 = https, a.example, 443", "🇯🇵 日本 002 = socks5-tls, b.example, 443",
                 "🇯🇵 日本 003 = hysteria2, c.example, 443, password=test",
                 "🇯🇵 日本 004 = http, a.example, 8443", "🇯🇵 日本 005 = vmess, z.example, 443"]
        output = apply_profile_layout(surge(*lines), "surge")
        self.assertIn("备用测速 = url-test, 🇯🇵 日本 001, 🇯🇵 日本 002, 🇯🇵 日本 003, url=" + TEST_URL, output)
        self.assertIn("节点选择 = select, 故障转移, 日本节点, 备用测速,", output)
        self.assertIn("谷歌服务 = select, 日本节点, 故障转移, 备用测速, 国内直连,", output)
        self.assertEqual(proxy_lines_only(output), "\n".join(lines) + "\n")
        self.assertNotIn(BACKUP, apply_profile_layout(surge(lines[-1]), "surge"))
