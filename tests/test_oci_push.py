#!/usr/bin/env python3
"""The OCI registry serves only its own store. Run: python3 tests/test_oci_push.py"""

import http.client
import json
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "src" / "deploy" / "oci-push.py"


class RegistryServesOnlyItsStore(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        root = Path(cls.tmp.name)
        (root / "secret").write_text("host secret")
        (root / "app").write_bytes(b"\x7fELF test")
        cls.store = root / "store"
        pack = ["pack", "--store", cls.store, "--bin", root / "app", "--name", "app"]
        subprocess.run(
            [sys.executable, SCRIPT, *pack, "--repo", "virtax/sentry-gw", "--tag", "0.1.0"],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            cls.port = s.getsockname()[1]
        serve = ["serve", "--store", cls.store, "--bind", "127.0.0.1", "--port", str(cls.port)]
        cls.server = subprocess.Popen([sys.executable, SCRIPT, *serve], stdout=subprocess.DEVNULL)
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", cls.port)).close()
                return
            except OSError:
                time.sleep(0.05)
        raise RuntimeError("registry did not start")

    @classmethod
    def tearDownClass(cls):
        cls.server.terminate()
        cls.server.wait()
        cls.tmp.cleanup()

    def get(self, path):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request("GET", path)
        resp = conn.getresponse()
        body = resp.read()
        conn.close()
        return resp.status, body

    def test_packed_image_is_served(self):
        status, body = self.get("/v2/virtax/sentry-gw/manifests/0.1.0")
        self.assertEqual(status, 200)
        manifest = json.loads(body)
        for item in [manifest["config"], *manifest["layers"]]:
            status, blob = self.get(f"/v2/virtax/sentry-gw/blobs/{item['digest']}")
            self.assertEqual((status, len(blob)), (200, item["size"]))

    def test_paths_outside_the_store_are_refused(self):
        secret = Path(self.tmp.name) / "secret"
        link = "sha256:" + "0" * 64
        (self.store / "blobs" / link).symlink_to(secret)
        for path in [
            "/v2/a/blobs/../../secret",
            f"/v2/a/blobs/{secret}",
            f"/v2/a/blobs/{link}",
            "/v2/a/manifests/../../../secret",
            "/v2/../../manifests/secret",
            "/v2/../blobs/manifests/" + link,
            f"/v2/{secret.parent}/manifests/secret",
            "/v2/virtax/sentry-gw/manifests/..",
        ]:
            status, body = self.get(path)
            self.assertEqual(status, 404, path)
            self.assertNotIn(b"host secret", body, path)


if __name__ == "__main__":
    unittest.main()
