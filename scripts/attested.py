#!/usr/bin/env python3
"""Is each file the predicate of an attestation that cosign verified? (R52.3; 04, Req. 10)

    cosign verify-attestation "$IMAGE@$DIGEST" --type cyclonedx … > attested.jsonl
    python3 scripts/attested.py --digest sha256:… attested.jsonl one.cdx.json two.cdx.json

`cosign verify-attestation` checks the signature and the signer, and prints one envelope
a line for each attestation that passed. It does not say what was attested. This reads
those envelopes and holds each file given to be the predicate of at least one of them
whose subject is the digest: the SBOM a release attaches is then the SBOM that was
attested, byte for byte as JSON, and not another document of the same type.

An envelope that matches no file is passed over: an image built twice from one commit has
one digest, and an earlier run's attestations stay on it.

Exit 0 when every file is attested, 1 naming each that is not, 2 naming what cannot be
read. Standard library only.
"""

from __future__ import annotations

import argparse
import base64
import json
import sys
from pathlib import Path


def statements(text: str) -> list[dict]:
    """The in-toto statement inside each envelope, one envelope a line."""
    found = []
    for line in text.splitlines():
        if line.strip():
            found.append(json.loads(base64.b64decode(json.loads(line)["payload"])))
    return found


def _about(statement: dict, digest: str) -> bool:
    algorithm, _, value = digest.partition(":")
    return any((subject.get("digest") or {}).get(algorithm) == value
               for subject in statement.get("subject") or [])


def _predicates(statement: dict) -> list[object]:
    """The predicate, and what it wraps where cosign wraps one in `Data`."""
    predicate = statement.get("predicate")
    wrapped = predicate.get("Data") if isinstance(predicate, dict) else None
    if isinstance(wrapped, str):
        try:
            wrapped = json.loads(wrapped)
        except ValueError:
            wrapped = None
    return [predicate, wrapped]


def unattested(envelopes: str, digest: str, files: list[Path]) -> list[Path]:
    """The files that are the predicate of no statement about `digest`."""
    about = [statement for statement in statements(envelopes) if _about(statement, digest)]
    return [path for path in files
            if not any(json.loads(path.read_text(encoding="utf-8")) in _predicates(statement)
                       for statement in about)]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("envelopes", type=Path, help="what cosign verify-attestation printed")
    parser.add_argument("files", nargs="+", type=Path)
    parser.add_argument("--digest", required=True, help="the image's, as sha256:…")
    args = parser.parse_args(argv)
    try:
        missing = unattested(args.envelopes.read_text(encoding="utf-8"), args.digest,
                             args.files)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"attested: cannot be read: {exc}", file=sys.stderr)
        return 2
    for path in args.files:
        print(f"attested: {path.name}: "
              + ("NOT the predicate of any verified attestation" if path in missing
                 else f"attested on {args.digest}"))
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main())
