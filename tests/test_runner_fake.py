"""Runner happy-path test with fakes.

This test avoids Qiling/angr and validates the pipeline wiring.
"""

from qah.runner import run_pipeline
from qah.parsing import SymbolicSpec


def test_runner_with_fakes(monkeypatch):
    """Ensure run_pipeline returns the model produced by the fake solver."""
    fake_snap = {
        "addr": 0x401000,
        "regs": {"rdi": 0x500000, "rsp": 0x600000},
        "sp": 0x600000,
        "stack": b"\x00" * 256,
    }

    def fake_run_with_qiling(*a, **k):
        return fake_snap

    def fake_solve_with_angr(*a, **k):
        return {"passwd": b"CTF123"}

    monkeypatch.setattr("qah.runner.run_with_qiling", fake_run_with_qiling)
    monkeypatch.setattr("qah.runner.solve_with_angr", fake_solve_with_angr)

    res = run_pipeline(
        binary="./path_boom",
        rootfs="./rootfs",
        stop_func="strcmp",
        stop_addr=None,
        symbolics=[SymbolicSpec("reg", "rdi", 32, "passwd")],
        find_text=b"Correct!",
        find_addr=None,
        avoid_addr=None,
        stack_dump_size=0x800,
    )
    assert res == {"passwd": b"CTF123"}
