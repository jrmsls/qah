"""Comparative slow tests: angr-only vs QAH.

- test_angr_from_entry_times_out: angr starts from entry and should not find "Correct!"
  within a small wall-clock time budget on the path_boom binary (path explosion demo).

- test_qah_pipeline_succeeds_fast: the QAH CLI stops at strcmp, applies a symbolic
  pointer for RDI, and finds "Correct!" quickly.
"""

import os
import subprocess
import sys
import time

import pytest


PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
ROOTFS = os.path.join(PROJECT_ROOT, "examples", "rootfs", "x86_linux")


@pytest.mark.slow
def test_angr_from_entry_times_out(path_boom_bin):
    """angr-only exploration from entry should fail quickly due to path explosion."""
    import angr

    proj = angr.Project(path_boom_bin, auto_load_libs=False)
    state = proj.factory.entry_state()
    sm = proj.factory.simgr(state)

    # Slightly larger budget to reduce flakiness across machines.
    deadline = time.time() + 2.0
    found = False

    while sm.active and time.time() < deadline:
        sm.step()
        for s in sm.active:
            out = (s.posix.dumps(1) or b"")
            if b"Correct!" in out:
                found = True
                break
        if found:
            break

    assert not found, "angr unexpectedly found a solution from entry; demo should explode paths."


def test_qah_pipeline_succeeds_fast(path_boom_bin):
    """QAH should reach the goal quickly by snapshotting at strcmp and solving there."""
    if not os.path.isdir(ROOTFS):
        pytest.skip("Qiling rootfs not available at ./examples/rootfs/x86_linux")

    cmd = [
        sys.executable, "-m", "qah.cli",
        "--binary", path_boom_bin,
        "--rootfs", ROOTFS,
        "--stop-func", "strcmp",
        "--symbolic", "reg:rdi:32:pw",
        "--find-text", "Correct!",
    ]
    out = subprocess.check_output(cmd, text=True, timeout=7, cwd=PROJECT_ROOT)
    assert "pw" in out and "QAHOK" in out
