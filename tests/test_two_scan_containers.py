"""R3.8: `full` adds one networked Scan Container (D4; N2.1, ADR-0010, ADR-0016).

The constraint tests hold the argv; this runs a real `full` scan through both
containers on the image and reads what came back.
"""

from __future__ import annotations

from pathlib import Path

import own_containers
import pytest
from fixture_copy import copy_fixture

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.mark.e2e
def test_a_full_scan_runs_both_containers_and_leaves_neither(mountable_tmp, monkeypatch):
    from valvur import api
    from valvur.engine_host import ContainerRuntime

    monkeypatch.setenv("VALVUR_ENGINE", "2")
    ws = mountable_tmp / "ws"
    copy_fixture(FIXTURES / "broken-repo", ws)

    runtime = ContainerRuntime()
    run = api.scan(ws, runner=runtime, profile="full")
    by_tool = {s.tool: s for s in run.scanners}
    assert by_tool["osv-scanner"].ok, by_tool["osv-scanner"]
    assert by_tool["trivy"].ok, by_tool["trivy"]
    assert by_tool["dependency-reality"].ok, by_tool["dependency-reality"]
    assert run.network_used
    assert own_containers.named(runtime), "no Scan Container was started"
    assert own_containers.present(runtime) == set()
