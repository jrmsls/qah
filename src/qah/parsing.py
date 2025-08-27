"""Parsing helpers for QAH CLI arguments.

All routines in this module are pure and test-friendly.
"""

from dataclasses import dataclass


def parse_int(s: str) -> int:
    """Parse an integer in decimal or hexadecimal notation.

    Underscores are allowed and ignored. Hex is detected by a '0x' prefix.

    Args:
        s: The input string representing an integer (e.g., "123", "0x1f", "0x1_000").

    Returns:
        Parsed integer value.

    Raises:
        ValueError: If the input cannot be parsed as an integer.
    """
    s = s.strip().lower().replace("_", "")
    base = 16 if s.startswith("0x") else 10
    return int(s, base)


@dataclass(frozen=True)
class SymbolicSpec:
    """A normalized specification for a symbolic memory region.

    Attributes:
        kind: One of {"reg", "stack", "abs"}.
        ref:  For "reg": the register name; for "stack": the offset from SP; for "abs": an absolute address.
        size: Size in bytes of the symbolic region.
        name: Name of the symbolic variable to create.
    """

    kind: str  # "reg" | "stack" | "abs"
    ref: str   # reg name | offset | addr (stringified)
    size: int  # bytes
    name: str  # symbolic var name


def parse_symbolic(spec: str) -> SymbolicSpec:
    """Parse a single symbolic spec 'kind:ref:size:name' into a SymbolicSpec.

    Examples:
        - "reg:rdi:32:passwd"
        - "stack:0x10:32:passwd"
        - "abs:0x401000:16:key"

    Args:
        spec: Raw symbolic spec string.

    Returns:
        A SymbolicSpec instance.

    Raises:
        ValueError: If the spec is malformed or uses an unknown kind.
    """
    parts = spec.split(":")
    if len(parts) != 4:
        raise ValueError(f"Invalid symbolic spec: {spec!r}")
    kind, ref, size, name = parts
    kind = kind.strip().lower()
    if kind not in {"reg", "stack", "abs"}:
        raise ValueError(f"Unknown symbolic type: {kind!r}")
    size_i = parse_int(size)
    ref_v = ref.strip() if kind == "reg" else parse_int(ref)
    return SymbolicSpec(kind, str(ref_v), size_i, name.strip())


def parse_symbolics(specs):
    """Parse a list of symbolic spec strings into SymbolicSpec objects."""
    return [parse_symbolic(s) for s in specs]
