"""Opengrep's signer, as its releases name it (task 15.2, moved for 1.31.0 and for 2.1.0).

Opengrep signs each release keylessly with sigstore, from its `rolling-release.yml`. Up to
1.30.0 the workflow ran on `main`; from 1.30.2 to 1.33.1 it ran on a branch named for the
release, `release-v<version>` (read from each release's certificate, 2026-10-25); 2.0.0,
2.1.0 and 2.2.0 are signed on `main` again (read 2026-11-24, 2026-12-10 and 2026-12-26).
The check accepts the
one identity the pinned release has: the same repository, the same workflow, and that one
ref, exactly. A release signed from anywhere else fails the build and is read by a person.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


def test_the_signature_check_accepts_one_identity_exactly():
    script = (REPO / "scripts" / "verify-opengrep.sh").read_text()

    [identity] = re.findall(r'^IDENTITY="([^"]+)"$', script, re.M)
    assert identity == ("https://github.com/opengrep/opengrep/.github/workflows/"
                        "rolling-release.yml@refs/heads/main")
    assert "--certificate-identity \"$IDENTITY\"" in script
    assert "regexp" not in script


def test_the_dockerfile_names_the_same_signer_and_the_script_checks_the_version_it_pins():
    dockerfile = (REPO / "Dockerfile").read_text()
    script = (REPO / "scripts" / "verify-opengrep.sh").read_text()
    version = re.search(r"^ARG OPENGREP_URL=\S+/download/(v[\d.]+)$", dockerfile, re.M)[1]

    assert ("#   identity  https://github.com/opengrep/opengrep/.github/workflows/"
            "rolling-release.yml@refs/heads/main") in dockerfile
    assert f'VERSION="${{OPENGREP_VERSION:-{version}}}"' in script
