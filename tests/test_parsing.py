"""Unit tests for parsing helpers."""

from qah.parsing import parse_symbolic, parse_symbolics


def test_parse_symbolic_reg():
    """Parse a 'reg' spec and validate the fields."""
    s = parse_symbolic("reg:rdi:32:passwd")
    assert (s.kind, s.ref, s.size, s.name) == ("reg", "rdi", 32, "passwd")


def test_parse_symbolics_list():
    """Parse a list of mixed specs and ensure both are returned."""
    specs = parse_symbolics(["reg:rsi:8:x", "stack:4:8:y"])
    assert len(specs) == 2
