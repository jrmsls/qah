"""Triton bridge for QAH.

This backend performs *local* concolic solving at the hook point
(e.g., on strcmp) without any path exploration. It expects the
Qiling snapshot to include metadata such as the right-hand side
string of a strcmp call.

Typical flow:
- Qiling runs concretely and stops at strcmp(...).
- The snapshot includes `strcmp_rhs` (NUL-terminated bytes).
- We symbolize the user's buffer (from CLI specs) and constrain
  it to equal `strcmp_rhs`. Triton then provides a model.
"""

from __future__ import annotations

from typing import Dict, List, Optional

from .parsing import SymbolicSpec


def _arch_from_regs(regs: dict) -> int:
    """Infer Triton architecture from snapshot register names.

    Very small heuristic: presence of 'rip'/'rdi' → x86_64, else x86.
    Constants are inlined so we don't import Triton at module import time.
    """
    lower = {k.lower() for k in regs.keys()}
    ARCH_X86_64 = 0x3E  # triton.ARCH.X86_64
    ARCH_X86 = 0x03     # triton.ARCH.X86
    if "rip" in lower or "rdi" in lower:
        return ARCH_X86_64
    return ARCH_X86


def _addr_from_spec(snap: dict, spec: SymbolicSpec) -> int:
    """Resolve the base address from a SymbolicSpec against the snapshot."""
    if spec.kind == "reg":
        regv = snap["regs"].get(spec.ref)
        if regv is None:
            raise ValueError(f"Unknown register in snapshot: {spec.ref!r}")
        return int(regv)
    if spec.kind == "stack":
        sp = snap.get("sp") or 0
        return int(sp) + int(spec.ref)
    # "abs"
    return int(spec.ref)


def solve_with_triton(
    snap: dict,
    *,
    specs: List[SymbolicSpec],
) -> Optional[Dict[str, bytes]]:
    """Solve locally from a Qiling snapshot using Triton, without exploration.

    Requirements:
      - `snap["strcmp_rhs"]` must be present and contain the NUL-terminated
        byte string that the user input is compared against (e.g., "QAHOK\\0").
      - One SymbolicSpec is expected (the user's buffer), e.g. "reg:rdi:32:pw".

    Returns:
        Mapping from symbolic name to concrete bytes (NUL-stripped), or None if
        the snapshot does not contain enough information to build constraints.

    Raises:
        ImportError: If Triton is not installed.
    """
    # Lazy import so that Triton remains optional.
    try:
        from triton import TritonContext, AST_REPRESENTATION, MemoryAccess
    except Exception as e:  # noqa: BLE001
        raise ImportError(
            "Triton backend requested but 'triton' is not installed. "
            "Install with: pip install .[triton]"
        ) from e

    rhs: bytes = snap.get("strcmp_rhs", b"")
    if not rhs:
        # Without a known RHS (e.g., no strcmp hook), we have nothing to solve.
        return None

    if not specs:
        raise ValueError("No symbolic specs provided.")
    # For this backend we typically use a single spec (user buffer).
    spec = specs[0]
    addr = _addr_from_spec(snap, spec)

    ctx = TritonContext()
    ctx.setArchitecture(_arch_from_regs(snap["regs"]))
    ctx.setAstRepresentationMode(AST_REPRESENTATION.PYTHON)
    ast = ctx.getAstContext()

    # Symbolize len(rhs) bytes starting at `addr` and constrain equality.
    syms = []
    constraints = []
    for i, c in enumerate(rhs):
        # Optional concrete seed (not required, but harmless).
        try:
            ctx.setConcreteMemoryValue(addr + i, 0)
        except Exception:
            pass

        sym = ctx.symbolizeMemory(MemoryAccess(addr + i, 1), f"{spec.name}_{i}")
        syms.append(sym)
        m = ctx.getSymbolicMemory(MemoryAccess(addr + i, 1)).getAst()
        constraints.append(ast.equal(m, ast.bv(c, 8)))

    model = ctx.getModel(ast.land(constraints))

    out = bytearray()
    for i, s in enumerate(syms):
        out.append(model[s.getId()].getValue())

    return {spec.name: bytes(out).rstrip(b"\x00")}
