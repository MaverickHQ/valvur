"""Every source a fetch reaches, on loopback (04, seam S4).

A scan and `valvur update` fetch six datasets. Two come from an OCI registry (the
package-name index and the malicious list); three are files over HTTP (KEV, EPSS, OSV's
databases); the sixth, Trivy's database, is fetched by Trivy inside the image, which is the
container runtime's side and is faked by `Runner`. `Sources` stands all of them up with
small, valid data and records what each was asked.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import threading
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from conftest import write_name_index
from fake_registry import MANIFEST_TYPE, FakeRegistry

from valvur.invocation import ScannerOutput
from valvur.name_index import malicious

REPOSITORY = "acme/idx"
EPSS_FILE = "epss_scores-current.csv.gz"


class Static:
    """Files over HTTP on loopback, and each request made of them."""

    def __init__(self, files: dict[str, bytes]):
        self.files = files
        self.requests: list[str] = []
        static = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):  # quiet
                pass

            def do_GET(self):
                static.requests.append(f"GET {self.path}")
                body = static.files.get(self.path)
                self.send_response(200 if body is not None else 404)
                self.send_header("Content-Length", str(len(body or b"")))
                self.end_headers()
                self.wfile.write(body or b"")

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self._server.server_address[1]}"

    def __enter__(self) -> Static:
        threading.Thread(target=self._server.serve_forever, args=(0.02,), daemon=True).start()
        return self

    def __exit__(self, *_: object) -> None:
        self._server.shutdown()
        self._server.server_close()


def push_malicious(registry: FakeRegistry, name: str, directory: Path) -> str:
    """The malicious list as `index.yml` publishes it: its metadata as the config blob,
    each ecosystem's file gzip-compressed as a layer, under the list's own tag."""
    def blob(data: bytes) -> dict:
        digest = "sha256:" + hashlib.sha256(data).hexdigest()
        registry.blobs[digest] = data
        return {"digest": digest, "size": len(data)}

    config = blob((directory / "metadata.json").read_bytes())
    layers = [{"mediaType": malicious.LAYER_TYPE,
               **blob(gzip.compress((directory / file).read_bytes(), mtime=0)),
               "annotations": {"org.opencontainers.image.title": f"{file}.gz"}}
              for file in malicious.FILES.values()]
    raw = json.dumps({"schemaVersion": 2, "mediaType": MANIFEST_TYPE,
                      "artifactType": malicious.ARTIFACT_TYPE,
                      "config": {"mediaType": malicious.CONFIG_TYPE, **config},
                      "layers": layers}, separators=(",", ":")).encode()
    digest = "sha256:" + hashlib.sha256(raw).hexdigest()
    registry.manifests[f"{name}:{malicious.TAG}"] = (raw, MANIFEST_TYPE)
    registry.manifests[f"{name}:{digest}"] = (raw, MANIFEST_TYPE)
    return digest


def kev_catalog() -> bytes:
    released = datetime.now(UTC)
    return json.dumps({
        "catalogVersion": released.strftime("%Y.%m.%d"),
        "dateReleased": released.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
        "vulnerabilities": [{"cveID": "CVE-2026-0001", "dateAdded": "2026-09-01",
                             "knownRansomwareCampaignUse": "Unknown"}]}).encode()


def epss_file() -> bytes:
    scored = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    return gzip.compress((f"#model_version:v2026.06.15,score_date:{scored}\n"
                          "cve,epss,percentile\nCVE-2026-0001,0.12345,0.50000\n").encode())


class Runner:
    """The container runtime's side of a fetch: the image is there, and Trivy's
    database is 'fetched' by recording that it was asked for."""

    image = "valvur:dev"
    runtime = "docker"
    cancelled = False
    fetches = True

    def __init__(self, asked: list[str], *, database_fails: bool = False):
        self.asked = asked
        self.database_fails = database_fails

    def image_present(self) -> bool:
        return True

    def db_size_mb(self) -> int | None:
        self.asked.append("database: size")
        return 116

    def update_db(self) -> ScannerOutput:
        self.asked.append("database: fetch")
        return ScannerOutput("trivy", "", "", "no route to host" if self.database_fails else "",
                             1 if self.database_fails else 0)


class Sources:
    """A registry and a file server holding one small copy of everything, and the
    settings that point a fetch at them. `asked()` is every request made since the
    last call, by source."""

    def __init__(self, root: Path):
        self.root = root
        index = write_name_index(root / "published", pip=["requests"], npm=["react"],
                                 gem=["rack"], composer=["monolog/monolog"], cargo=["serde"],
                                 built_at="2026-12-20T02:00:00Z")
        self.index = index
        self.registry = FakeRegistry()
        self.files = Static({"/kev.json": kev_catalog(), f"/{EPSS_FILE}": epss_file(),
                             "/osv/npm/all.zip": b"PK\x03\x04 a zip"})

    def __enter__(self) -> Sources:
        self.registry.__enter__()
        self.files.__enter__()
        self.registry.push_index(REPOSITORY, "latest", self.index)
        push_malicious(self.registry, REPOSITORY, self.index / "malicious")
        return self

    def __exit__(self, *exc: object) -> None:
        self.files.__exit__(*exc)
        self.registry.__exit__(*exc)

    def environment(self) -> dict[str, str]:
        return {"VALVUR_INDEX_REPOSITORY": self.registry.reference(REPOSITORY),
                "VALVUR_INDEX_INSECURE": "1",
                "VALVUR_KEV_URL": f"{self.files.url}/kev.json",
                "VALVUR_EPSS_URL": f"{self.files.url}/{EPSS_FILE}",
                "VALVUR_OSV_URL": f"{self.files.url}/osv"}

    def asked(self) -> dict[str, list[str]]:
        made = {"registry": [f"GET {path}" for path in self.registry.requests],
                "files": list(self.files.requests)}
        self.registry.requests.clear()
        self.files.requests.clear()
        return made
