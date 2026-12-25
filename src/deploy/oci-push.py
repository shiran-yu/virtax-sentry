#!/usr/bin/env python3
"""Minimal dependency-free OCI Image Registry v2 + single-layer static binary pusher.

Builds a reproducible OCI image for a Virtax Host Service (`sentry-gw`) without
Docker or Go, and serves it over HTTP v2 so `virtax-install` / `virtax-worker`
can pull it as the `image` of a `[[cluster.host_services]]` block.
"""

from __future__ import annotations  # Python 3.9 cannot evaluate "Path | None"

import argparse
import gzip
import hashlib
import http.server
import io
import json
import os
import re
import socketserver
import tarfile
from pathlib import Path


DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
TAG = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,127}")
REPO = re.compile(r"[a-z0-9]+(?:[._-]+[a-z0-9]+)*(?:/[a-z0-9]+(?:[._-]+[a-z0-9]+)*)*")


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def stored_file(root: Path, *parts: str) -> Path | None:
    """The regular file at root/parts, or None if it is missing or resolves outside root."""
    path = root.joinpath(*parts).resolve()
    return path if path.is_relative_to(root.resolve()) and path.is_file() else None


def build_oci_image(bin_path: Path, container_bin_name: str, out_dir: Path, repo: str, tag: str) -> str:
    blobs_dir = out_dir / "blobs"
    manifests_dir = out_dir / "manifests" / repo
    blobs_dir.mkdir(parents=True, exist_ok=True)
    manifests_dir.mkdir(parents=True, exist_ok=True)

    # 1. Build deterministic single-layer tar containing /bin/<container_bin_name>
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w", format=tarfile.PAX_FORMAT) as tf:
        d = tarfile.TarInfo("bin")
        d.type = tarfile.DIRTYPE
        d.mode = 0o755
        d.uid = 0
        d.gid = 0
        d.mtime = 0
        tf.addfile(d)

        raw = bin_path.read_bytes()
        f = tarfile.TarInfo(f"bin/{container_bin_name}")
        f.size = len(raw)
        f.mode = 0o755
        f.uid = 0
        f.gid = 0
        f.mtime = 0
        tf.addfile(f, io.BytesIO(raw))

    raw_tar = tar_buf.getvalue()
    diff_id = sha256_bytes(raw_tar)

    gz_buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=gz_buf, mtime=0) as gz:
        gz.write(raw_tar)
    layer_bytes = gz_buf.getvalue()
    layer_digest = sha256_bytes(layer_bytes)
    (blobs_dir / layer_digest).write_bytes(layer_bytes)

    # 2. Build OCI image config
    config_obj = {
        "architecture": "amd64",
        "os": "linux",
        "config": {
            "Entrypoint": [f"/bin/{container_bin_name}"],
            "Env": ["PATH=/bin"],
        },
        "rootfs": {
            "type": "layers",
            "diff_ids": [diff_id],
        },
    }
    config_bytes = json.dumps(config_obj, separators=(",", ":"), sort_keys=True).encode()
    config_digest = sha256_bytes(config_bytes)
    (blobs_dir / config_digest).write_bytes(config_bytes)

    # 3. Build OCI image manifest
    manifest_obj = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": config_digest,
            "size": len(config_bytes),
        },
        "layers": [
            {
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": layer_digest,
                "size": len(layer_bytes),
            }
        ],
    }
    manifest_bytes = json.dumps(manifest_obj, separators=(",", ":"), sort_keys=True).encode()
    manifest_digest = sha256_bytes(manifest_bytes)
    (manifests_dir / tag).write_bytes(manifest_bytes)
    (manifests_dir / manifest_digest).write_bytes(manifest_bytes)
    return manifest_digest


def serve_registry(store_dir: Path, bind: str, port: int) -> None:
    blobs_dir = store_dir / "blobs"
    manifests_root = store_dir / "manifests"

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def _send(self, code: int, body: bytes, content_type: str, digest: str | None = None, head_only: bool = False):
            self.send_response(code)
            self.send_header("Docker-Distribution-Api-Version", "registry/2.0")
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            if digest:
                self.send_header("Docker-Content-Digest", digest)
            self.end_headers()
            if not head_only and body:
                self.wfile.write(body)

        def _handle(self, head_only: bool):
            path = self.path.split("?", 1)[0]
            if path in ("/v2", "/v2/"):
                self._send(200, b"{}", "application/json", head_only=head_only)
                return
            if not path.startswith("/v2/"):
                self._send(404, b"not found", "text/plain", head_only=head_only)
                return
            rest = path[len("/v2/"):]
            if "/manifests/" in rest:
                repo, ref = rest.split("/manifests/", 1)
                valid = REPO.fullmatch(repo) and (TAG.fullmatch(ref) or DIGEST.fullmatch(ref))
                mpath = stored_file(manifests_root, repo, ref) if valid else None
                if mpath is None:
                    self._send(404, b'{"errors":[{"code":"MANIFEST_UNKNOWN"}]}', "application/json", head_only=head_only)
                    return
                data = mpath.read_bytes()
                self._send(200, data, "application/vnd.oci.image.manifest.v1+json", sha256_bytes(data), head_only=head_only)
                return
            if "/blobs/" in rest:
                repo, digest = rest.split("/blobs/", 1)
                valid = REPO.fullmatch(repo) and DIGEST.fullmatch(digest)
                bpath = stored_file(blobs_dir, digest) if valid else None
                if bpath is None:
                    self._send(404, b'{"errors":[{"code":"BLOB_UNKNOWN"}]}', "application/json", head_only=head_only)
                    return
                data = bpath.read_bytes()
                self._send(200, data, "application/octet-stream", digest, head_only=head_only)
                return
            self._send(404, b"not found", "text/plain", head_only=head_only)

        def do_GET(self):
            self._handle(head_only=False)

        def do_HEAD(self):
            self._handle(head_only=True)

    class ReuseTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
        allow_reuse_address = True

    with ReuseTCPServer((bind, port), Handler) as srv:
        print(f"virtax-sentry OCI registry serving http://{bind}:{port}/v2/", flush=True)
        srv.serve_forever()


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_pack = sub.add_parser("pack")
    p_pack.add_argument("--store", required=True, type=Path)
    p_pack.add_argument("--bin", required=True, type=Path)
    p_pack.add_argument("--name", required=True)
    p_pack.add_argument("--repo", required=True)
    p_pack.add_argument("--tag", default="0.1.0")

    p_serve = sub.add_parser("serve")
    p_serve.add_argument("--store", required=True, type=Path)
    p_serve.add_argument("--bind", default="10.0.2.15")
    p_serve.add_argument("--port", type=int, default=5000)

    args = ap.parse_args()
    if args.cmd == "pack":
        digest = build_oci_image(args.bin, args.name, args.store, args.repo, args.tag)
        print(f"{args.repo}:{args.tag}@{digest}")
    elif args.cmd == "serve":
        serve_registry(args.store, args.bind, args.port)


if __name__ == "__main__":
    main()
