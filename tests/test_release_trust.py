"""Write access is not release authority (task 28.0.2, D1).

Measured 2026-09-23, four facts that were fine alone and an open door together: no
tag protection; `verify` checking only that the tag matched `pyproject.toml`; the
`release` environment with no reviewer; and a cosign identity of
`^https://github.com/MaverickHQ/valvur/` — in the shim, the README and both
workflows — which matches **every workflow on every branch**. A write-scoped token
could push `v9.9.9` on any commit and the pipeline would sign it under the identity
users are told to trust. These tests hold the door shut from the tree's side; the
ruleset test holds it from GitHub's.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from collections.abc import Iterator
from pathlib import Path

import pytest

from valvur import oci

REPO = Path(__file__).resolve().parent.parent
REPOSITORY = "MaverickHQ/valvur"

#: What signs the image a user pulls: the release workflow, run by a version tag.
#: One workflow, one ref pattern — a rehearsal signs from `refs/heads/<branch>` and
#: this regex refuses it, which is the point: the README's command is the one a
#: user runs, and it must not verify a rehearsal, a probe, or a branch.
IMAGE_IDENTITY = r"^https://github.com/MaverickHQ/valvur/.github/workflows/release.yml@refs/tags/v"
#: What signs the daily index: the index workflow, on main. 27.0.1 made a branch
#: dispatch push nothing; this makes a branch's signature verify nothing.
INDEX_IDENTITY = r"^https://github.com/MaverickHQ/valvur/.github/workflows/index.yml@refs/heads/main$"
#: The identity that verified anything at all.
BROAD = "^https://github.com/MaverickHQ/valvur/'"

ALLOWED_SIGNERS = REPO / ".github" / "allowed_signers"


def _text(path: str) -> str:
    return (REPO / path).read_text()


def test_the_shim_verifies_the_index_against_the_index_workflow_on_main():
    """The shim's regex is the escaped form of the one the documents show; both
    must accept the daily index's identity and refuse every neighbour of it."""
    assert oci.SIGNING_IDENTITY.replace("\\.", ".") == INDEX_IDENTITY, oci.SIGNING_IDENTITY
    right = "https://github.com/MaverickHQ/valvur/.github/workflows/index.yml@refs/heads/main"
    assert re.match(oci.SIGNING_IDENTITY, right) and re.match(INDEX_IDENTITY, right)
    for wrong in (
        "https://github.com/MaverickHQ/valvur/.github/workflows/index.yml@refs/heads/feature",
        "https://github.com/MaverickHQ/valvur/.github/workflows/release.yml@refs/tags/v0.3.1",
        "https://github.com/MaverickHQ/valvur/.github/workflows/macos-probe.yml@refs/heads/main",
        "https://github.com/MaverickHQ/valvur-fork/.github/workflows/index.yml@refs/heads/main",
    ):
        assert not re.match(oci.SIGNING_IDENTITY, wrong), wrong


def test_every_command_a_user_is_given_names_the_release_workflow_and_a_version_tag():
    """The README, EVALUATING.md, RELEASING.md and the release notes the pipeline
    writes all show one verify command; it names the identity a real release
    signs under and nothing wider."""
    documents = {
        "README.md": _text("README.md"),
        "docs/EVALUATING.md": _text("docs/EVALUATING.md"),
        "docs/RELEASING.md": _text("docs/RELEASING.md"),
        ".github/workflows/release.yml": _text(".github/workflows/release.yml"),
    }
    for name, text in documents.items():
        assert BROAD not in text, f"{name} still shows the identity that verified anything"
    for name in ("docs/RELEASING.md", ".github/workflows/release.yml"):
        assert IMAGE_IDENTITY in documents[name], f"{name} does not show the image identity"
    # The README shows no command of its own; it sends the reader to EVALUATING.md,
    # and must keep doing so rather than growing a second, wider copy.
    readme = documents["README.md"]
    assert "cosign verify" not in readme or IMAGE_IDENTITY in readme
    # EVALUATING.md shows both: the image's, and the index's for the index.
    assert IMAGE_IDENTITY in documents["docs/EVALUATING.md"]
    assert INDEX_IDENTITY in documents["docs/EVALUATING.md"]
    assert INDEX_IDENTITY in _text(".github/workflows/index.yml")
    assert BROAD not in _text(".github/workflows/index.yml")


def test_the_pipeline_verifies_the_image_against_exactly_this_runs_identity():
    """`artifact` runs in a rehearsal (signed from `refs/heads/<branch>`) and in a
    release (`refs/tags/vX.Y.Z`); a regexp wide enough for both is the one just
    removed. So it verifies the EXACT identity of this run — `release.yml` at
    `github.ref` — which is stricter than any pattern and true in both. Read from
    the runner's environment, not interpolated into the script (zizmor's
    template-injection, R4)."""
    release = _text(".github/workflows/release.yml")
    exact = ("--certificate-identity "
             '"https://github.com/${GITHUB_REPOSITORY}'
             '/.github/workflows/release.yml@${GITHUB_REF}"')
    assert exact in release, "artifact does not pin the signature to this run's own identity"
    artifact = release.split("\n  artifact:", 1)[1].split("\n  promote:", 1)[0]
    assert "--certificate-identity-regexp" not in artifact, \
        "artifact still verifies against a pattern"


def test_a_real_tag_must_be_signed_by_a_known_key_and_sit_on_main():
    """`verify` checked only the version string. Now: `git tag -v` against the
    committed allowed-signers file, and `merge-base --is-ancestor` against main —
    both skipped in a rehearsal, which has no tag."""
    release = _text(".github/workflows/release.yml")
    verify = release.split("\n  verify:", 1)[1].split("\n  build:", 1)[0]
    assert " tag -v " in verify, "verify does not check the tag's signature"
    assert "allowed_signers" in verify, "verify does not say which key may sign a release"
    assert "merge-base --is-ancestor" in verify, "verify does not check the tag is on main"


SSH_SIGNATURE = "-----BEGIN SSH SIGNATURE-----"


def _commit_object(git: str, repo: Path, ref: str) -> str:
    """The commit as stored, or "" when the object is not here — a shallow clone."""
    done = subprocess.run([git, "-C", str(repo), "cat-file", "-p", f"{ref}^{{commit}}"],
                          capture_output=True, text=True, check=False)
    return done.stdout if done.returncode == 0 else ""


def _newest_ssh_signed(git: str, repo: Path, start: str, limit: int = 20) -> str | None:
    """The first commit on `start`'s first-parent chain carrying an SSH signature —
    the kind `.github/allowed_signers` can verify — as a full id, or None when the
    chain runs out (a shallow clone) or `limit` commits pass without one.

    A commit signed with GPG, or not signed, is passed over rather than failed.
    Measured 2026-09-26 on PRs #103 to #107: Dependabot's commits are GPG-signed by
    GitHub, and the required lint job failed all five on this test — the
    repository's own dependency updates, which `dependabot.yml` calls necessary,
    could not land. The signers file is a claim about the maintainer's key; a
    commit by anyone else is nobody's claim about it.
    """
    return next(_ssh_signed(git, repo, start, limit), None)


def _ssh_signed(git: str, repo: Path, start: str, limit: int = 20) -> Iterator[str]:
    """Each commit on `start`'s first-parent chain carrying an SSH signature, newest
    first, as full ids. The walk ends when the chain runs out (a shallow clone) or
    after `limit` commits."""
    ref = start
    for _ in range(limit):
        raw = _commit_object(git, repo, ref)
        if not raw:
            return
        header, _, _ = raw.partition("\n\n")
        if SSH_SIGNATURE in header:
            done = subprocess.run(
                [git, "-C", str(repo), "rev-parse", "--verify", f"{ref}^{{commit}}"],
                capture_output=True, text=True, check=False)
            if done.stdout.strip():
                yield done.stdout.strip()
        parents = [line.split()[1] for line in header.splitlines() if line.startswith("parent ")]
        if not parents:
            return
        ref = parents[0]


def _verify(git: str, keygen: str, repo: Path, signers: Path, commit: str) -> str | None:
    """None when `commit`'s signature verifies with `signers`, else why not. Always
    through `ssh-keygen`, never the signing program git is configured with: a Claude
    Code cloud session's can only sign (`-Y sign`), so verifying through it failed
    every signature (D61, measured 2026-10-03)."""
    done = subprocess.run(
        [git, "-C", str(repo), "-c", f"gpg.ssh.program={keygen}",
         "-c", f"gpg.ssh.allowedSignersFile={signers}", "verify-commit", commit],
        capture_output=True, text=True, check=False, timeout=30)
    return None if done.returncode == 0 else done.stderr.strip()


def _newest_verified(git: str, keygen: str, repo: Path, signers: Path, start: str,
                     limit: int = 1000) -> tuple[str | None, list[str]]:
    """The newest SSH-signed commit on `start`'s chain that `signers` verifies, and the
    SSH-signed commits passed over on the way to it.

    A cloud session signs its commits with its own key, which GitHub verifies and the
    signers file does not name (D61, measured 2026-10-03). Like Dependabot's, those
    commits are nobody's claim about the maintainer's key, so they are stepped over.
    `limit` is wide because a stack of cloud-built phases can be hundreds of commits
    deep before the maintainer's newest."""
    passed = []
    for commit in _ssh_signed(git, repo, start, limit):
        if _verify(git, keygen, repo, signers, commit) is None:
            return commit, passed
        passed.append(commit)
    return None, passed


def _git_or_skip() -> str:
    git = shutil.which("git")
    if git is None:
        pytest.skip("git is not installed")
    return git


def test_the_walk_stops_at_the_newest_ssh_signed_commit_and_passes_over_the_rest(tmp_path):
    """The helper the signers test relies on, on a repository built here: one
    SSH-signed commit under two that are not. A commit that is not SSH-signed is
    stepped over, not reported; a chain with none reports None rather than the
    nearest thing."""
    git = _git_or_skip()
    keygen = shutil.which("ssh-keygen")
    if keygen is None:
        pytest.skip("ssh-keygen is not installed")
    key = tmp_path / "key"
    subprocess.run([keygen, "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
    repo = tmp_path / "repo"
    repo.mkdir()

    def run(*args: str) -> str:
        done = subprocess.run([git, "-C", str(repo), *args],
                              capture_output=True, text=True, check=False)
        assert done.returncode == 0, (args, done.stderr)
        return done.stdout.strip()

    run("init", "-q")
    run("config", "user.email", "t@example.invalid")
    run("config", "user.name", "t")
    run("config", "gpg.format", "ssh")
    run("config", "user.signingkey", str(key.with_suffix(".pub")))
    (repo / "a").write_text("a")
    run("add", "a")
    run("commit", "-q", "--no-gpg-sign", "-m", "unsigned root")
    assert _newest_ssh_signed(git, repo, "HEAD") is None, "an unsigned chain reported a commit"

    (repo / "b").write_text("b")
    run("add", "b")
    run("commit", "-q", "-S", "-m", "signed")
    signed = run("rev-parse", "HEAD")
    assert SSH_SIGNATURE in _commit_object(git, repo, signed), "the fixture is not SSH-signed"

    (repo / "c").write_text("c")
    run("add", "c")
    run("commit", "-q", "--no-gpg-sign", "-m", "unsigned tip — Dependabot's shape")

    assert _newest_ssh_signed(git, repo, "HEAD") == signed
    assert _newest_ssh_signed(git, repo, signed) == signed
    assert _newest_ssh_signed(git, repo, "HEAD", limit=1) is None, "the limit did not hold"


def test_the_allowed_signers_file_verifies_the_tree_it_is_committed_to():
    """Not a literal: the same file, applied by the same git, must verify a real
    signature from this tree — the newest SSH-signed commit on `main`'s chain,
    which is the maintainer's. A file that cannot verify that could not verify a
    tag either.

    On a `pull_request` run HEAD is the merge commit GitHub makes for the event,
    GPG-signed by GitHub: its first parent is the base, its second the PR's
    commit (read from the raw object — a shallow checkout grafts them away from
    `%P`; PR #88). The base's chain is the target, the PR's the fallback: the
    PR's own commit is deliberately not the claim under test, because a
    contributor's key, or Dependabot's GPG signature, says nothing about the
    release key — and until 2026-09-26 this test failed every Dependabot PR
    (#103 to #107) for exactly that reason. A commit signed by a key the file does
    not name, a cloud session's (D61), is stepped over the same way."""
    assert ALLOWED_SIGNERS.is_file(), "no .github/allowed_signers"
    lines = [line for line in ALLOWED_SIGNERS.read_text().splitlines()
             if line.strip() and not line.startswith("#")]
    assert lines and all(len(line.split()) >= 3 and "ssh-" in line for line in lines), lines

    git = _git_or_skip()
    if not (REPO / ".git").exists():
        pytest.skip("not a git checkout")

    head = _commit_object(git, REPO, "HEAD")
    committer = re.search(r"^committer .*<([^>]*)>", head, re.M)
    parents = [line.split()[1] for line in head.splitlines() if line.startswith("parent ")]
    candidates = ["HEAD"]
    if committer and committer.group(1) == "noreply@github.com" and len(parents) == 2:
        candidates = [parents[0], parents[1]]

    keygen = shutil.which("ssh-keygen")
    if keygen is None:
        pytest.skip("ssh-keygen is not installed")
    verified, passed = None, []
    for candidate in candidates:
        verified, over = _newest_verified(git, keygen, REPO, ALLOWED_SIGNERS, candidate)
        passed += over
        if verified:
            break
    if verified is None and not passed:
        pytest.skip("no SSH-signed commit within reach of HEAD — a shallow clone of "
                    "GPG-signed or unsigned history")

    assert verified, (
        f"{len(passed)} SSH-signed commits within reach and none verifies with the "
        f"committed signers; the newest, {passed[0]}: "
        f"{_verify(git, keygen, REPO, ALLOWED_SIGNERS, passed[0])}")


def _gh(*args: str) -> str:
    gh = shutil.which("gh")
    if gh is None:
        pytest.skip("gh is not installed")
    done = subprocess.run([gh, *args], capture_output=True, text=True, check=False, timeout=60)
    if done.returncode != 0:
        pytest.skip(f"gh could not ask GitHub: {done.stderr.strip()[:120]}")
    return done.stdout


@pytest.mark.e2e
def test_a_release_tag_can_only_be_created_by_the_owner_and_must_be_signed():
    """The ruleset, read back from GitHub: active, targeting `refs/tags/v*`, with
    creation, update and deletion restricted and signatures required; bypass for
    the repository's admin role and nobody else."""
    rulesets = json.loads(_gh("api", f"repos/{REPOSITORY}/rulesets?targets=tag"))
    tags = [r for r in rulesets if r.get("target") == "tag" and r.get("enforcement") == "active"]
    assert tags, "no active tag ruleset: anyone with write can push a release tag"

    [rid] = [r["id"] for r in tags if r["name"] == "release tags"]
    ruleset = json.loads(_gh("api", f"repos/{REPOSITORY}/rulesets/{rid}"))
    assert ruleset["conditions"]["ref_name"]["include"] == ["refs/tags/v*"], ruleset["conditions"]
    rules = {rule["type"] for rule in ruleset["rules"]}
    assert {"creation", "update", "deletion", "required_signatures"} <= rules, sorted(rules)
    actors = ruleset.get("bypass_actors") or []
    assert all(a["actor_type"] == "RepositoryRole" and a["actor_id"] == 5 for a in actors), actors


def test_everyone_who_may_sign_a_release_is_named_as_a_maintainer():
    """28.1.3. `.github/allowed_signers` decides whose tag releases; `MAINTAINERS.md`
    says who that is and what to do if they cannot be reached. Held together: a
    key added to one without a person added to the other fails here, in either
    direction."""
    maintainers = (REPO / "MAINTAINERS.md").read_text(encoding="utf-8")
    principals = [line.split()[0] for line in ALLOWED_SIGNERS.read_text().splitlines()
                  if line.strip() and not line.startswith("#")]

    assert principals, "no signer at all"
    for principal in principals:
        assert principal in maintainers, f"{principal} may sign a release and is not a maintainer"
    assert "unreachable" in maintainers.lower(), "MAINTAINERS.md does not say what to do then"


def test_ci_gives_the_signers_test_the_history_its_walk_reads():
    """Depth 2 reached only the merge's two parents. With a Dependabot commit at
    `main`'s tip and a cloud session's on the PR, neither verifies, and the walk
    above never reached the maintainer's newest (#259, run 40832216518).

    The same on a push, at depth 1: when the weekly routine's pull request landed alone
    on 2026-12-24, `main`'s tip was a cloud session's commit, the only one the three
    Python jobs' checkouts held, and all three failed there (run 51547045687) while the
    job with the whole history passed. Every job that runs the unit suite has it now."""
    ci = (REPO / ".github" / "workflows" / "ci.yml").read_text()
    for name in ("lint, types, tests", "the tests on Python ${{ matrix.python }}"):
        job = ci[ci.index(f"    name: {name}\n"):]
        checkout = job[:job.index("      - uses: astral-sh/setup-uv@")]

        assert "          fetch-depth: 0\n" in checkout, f"{name}: {checkout}"
