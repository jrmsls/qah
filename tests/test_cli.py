"""CLI smoke test for QAH.

This test does not run Qiling/angr; it validates CLI argument parsing and output formatting.
"""

from qah.cli import main


def test_cli_parsing_smoke(monkeypatch, capsys):
    """Simulate a successful pipeline via monkeypatch and check printed output."""
    def fake_run_pipeline(**kwargs):
        return {"passwd": b"CTF123"}

    monkeypatch.setattr("qah.cli.run_pipeline", fake_run_pipeline)

    main(
        [
            "--binary",
            "./path_boom",
            "--rootfs",
            "./examples/rootfs/x86_linux",
            "--stop-func",
            "strcmp",
            "--symbolic",
            "reg:rdi:32:passwd",
            "--find-text",
            "Correct!",
        ]
    )
    out = capsys.readouterr().out
    assert "passwd" in out
