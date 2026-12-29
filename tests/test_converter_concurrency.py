"""Exercise independent converter jobs without using live subscriptions or real credentials."""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "subscribe"))
import airport
import subconverter


class ConcurrentConverterTests(unittest.TestCase):
    def test_parallel_generators_preserve_other_sections_and_remove_just_their_own(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        ini = str(folder / "generate.ini")
        env = dict(os.environ, PYTHONPATH=str(ROOT / "subscribe") + os.pathsep + os.getenv("PYTHONPATH", ""))
        program = """
import sys, subconverter as sc
for i in range(5):
    name = sys.argv[2] + '-' + str(i)
    assert sc.generate_conf(sys.argv[1], name, name+'.txt', name+'.yaml', 'clash')
"""
        def generate(prefix):
            subprocess.run([sys.executable, "-c", program, ini, prefix], env=env, check=True,
                           capture_output=True, timeout=45)

        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(generate, "abcd"))
        self.assertTrue(subconverter.generate_conf(ini, "a-0", "new.txt", "new.yaml", "clash"))
        self.assertTrue(subconverter.remove_conf(ini, "d-4"))
        content = Path(ini).read_text("utf8")
        self.assertEqual(content.count("target=clash"), 19)
        self.assertEqual(content.count("[a-0]"), 1)
        self.assertIn("url=new.txt", content)
        self.assertNotIn("[d-4]", content)
        self.assertTrue(subconverter.clear_conf(ini))
        self.assertFalse(Path(ini).exists())

    @unittest.skipUnless(sys.platform == "linux" and os.uname().machine == "x86_64", "Linux amd64")
    def test_bundled_tools_and_parallel_decoding_preserve_connections(self):
        # Fail the weekly upstream check before any migration can remove the installed runtime.
        binary = "subconverter-linux-amd"
        for path in ("clash/clash-linux-amd", "subconverter/" + binary):
            self.assertTrue((ROOT / path).is_file(), path)
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        out = folder / "subconverter"
        shutil.copytree(ROOT / "subconverter", out, ignore=shutil.ignore_patterns(
            "subconverter-darwin-*", "subconverter-windows-*", "subconverter-linux-arm",
            "generate.ini", "*.log"))
        self.enterContext(patch.object(airport, "PATH", str(folder)))
        self.enterContext(patch.object(subconverter, "PATH", str(folder)))
        self.enterContext(patch.dict(os.environ, {"AGGREGATOR_CN_RELAYS": "1"}))

        def convert(i):
            item = dict(name=f"fixture-{i}", type="trojan", server=f"server-{i}.example",
                        port=443, password="fixture", sni="example.org")
            parsed = airport.AirPort.decode(yaml.safe_dump({"proxies": [item]}), binary,
                                            artifact=f"test-job-{i}", do_verify=False)
            self.assertEqual([p["server"] for p in parsed], [item["server"]])

        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(convert, range(8)))
        self.assertFalse(list(out.glob("test-job-*")))
        self.assertFalse((out / "generate.ini").read_text("utf-8").strip())
