"""The container tests count only what they made (04, Requirement 4.4)."""

from __future__ import annotations

import subprocess
import uuid
from pathlib import Path

import pytest

TESTS = Path(__file__).parent
#: The three tests that listed every container or volume on the machine.
COUNTED = ("test_constraints_interruption.py", "test_two_scan_containers.py", "test_snapshot.py")


class _Runtime:
    """A runtime object that named two containers; `echo` stands in for the program."""

    runtime = "echo"
    _names = frozenset({"valvur-aaaa", "valvur-bbbb"})


def test_the_machine_is_asked_about_this_runtimes_names_alone(monkeypatch):
    import own_containers

    asked: list[list[str]] = []
    real = subprocess.run

    def run(argv, **kwargs):
        asked.append(list(argv))
        return real(["true"], **kwargs)

    monkeypatch.setattr(subprocess, "run", run)
    assert own_containers.present(_Runtime()) == set()
    assert own_containers.volumes(_Runtime()) == set()

    filters = sorted(argv[argv.index("--filter") + 1] for argv in asked)
    assert filters == ["name=^valvur-aaaa$", "name=^valvur-aaaa-snapshot$",
                       "name=^valvur-bbbb$", "name=^valvur-bbbb-snapshot$"]


@pytest.mark.parametrize("name", COUNTED)
def test_no_container_test_lists_what_every_scan_run_shares(name):
    text = (TESTS / name).read_text(encoding="utf-8")
    assert "name=valvur-" not in text
    assert "name=-snapshot" not in text
    assert "own_containers." in text


@pytest.mark.e2e
def test_the_container_tests_count_only_what_they_made(mountable_tmp):
    """Another Scan Run's container is on the machine before, during and after: a
    container of this test's own runtime comes and goes, and the count is of that one."""
    import own_containers

    from valvur.engine_host import ContainerRuntime, snapshot
    from valvur.invocation import Invocation
    from valvur.runner import IMAGE

    runtime = ContainerRuntime()
    another = f"valvur-{uuid.uuid4().hex[:16]}"
    subprocess.run([runtime.runtime, "run", "-d", "--rm", "--name", another, "--network=none",
                    "--entrypoint", "sleep", IMAGE, "120"], check=True, capture_output=True)
    try:
        ws = mountable_tmp / "ws"
        ws.mkdir()
        (ws / "app.py").write_text("x = 1\n")
        scratch = mountable_tmp / "scratch"
        scratch.mkdir()
        runtime.run([Invocation(tool="probe", version="0", argv=("true",))],
                    snapshot(ws, ["app.py"]), scratch)

        assert len(runtime._names) == 1
        assert own_containers.present(runtime) == set()
        assert own_containers.volumes(runtime) == set()
        still = subprocess.run([runtime.runtime, "ps", "--filter", f"name=^{another}$",
                                "--format", "{{.Names}}"], capture_output=True, text=True,
                               check=True).stdout.split()
        assert still == [another]
    finally:
        subprocess.run([runtime.runtime, "rm", "-f", another], capture_output=True, check=False)
