"""angr bridge for QAH.

This module converts a Qiling snapshot into an angr state, applies user-defined
symbolic regions, and explores toward a success condition (address or stdout
substring). It also provides an optional convenience:
- zero-termination for C-strings stored at a target address.
"""

from .parsing import SymbolicSpec


def _build_state(proj, snap: dict):
    """Build an angr state from a Qiling snapshot.

    The snapshot must contain:
      - "addr": the program counter to start from,
      - "regs": a mapping of register names to integer values,
      - "sp":   stack pointer value (optional but recommended),
      - "stack": a bytes object with a stack window to restore (optional).

    Args:
        proj: angr.Project instance.
        snap: Snapshot dictionary (as returned by qiling_bridge.run_with_qiling).

    Returns:
        angr.SimState initialized at the snapshot address with registers and
        stack restored (when available).
    """
    state = proj.factory.blank_state(addr=snap["addr"])
    for r, v in snap["regs"].items():
        if hasattr(state.regs, r):
            try:
                setattr(state.regs, r, v)
            except Exception:
                # Be resilient to arch/register mismatches.
                pass
    if snap.get("sp") and snap.get("stack"):
        try:
            state.memory.store(snap["sp"], snap["stack"])
        except Exception:
            # If the stack mapping is not valid, proceed with registers only.
            pass
    return state


def _apply_symbolics(
    state,
    snap: dict,
    specs: list[SymbolicSpec],
    *,
    zero_terminate: bool = False,
):
    """Apply symbolic regions to the angr state based on CLI specs.

    Supported kinds:
      - "reg":   treat the register value as an address where to store symbolic bytes.
      - "stack": treat (SP + offset) as the address.
      - "abs":   treat ref as an absolute address.

    Args:
        state: angr.SimState to mutate.
        snap:  Snapshot dict (used for SP if needed).
        specs: List of SymbolicSpec.
        zero_terminate: If True, write an extra NUL byte just after each symbolic
                        region to help C-string consumers like strcmp.

    Returns:
        Dict[str, claripy.ast.BV]: mapping from symbolic name to the created BV.
    """
    syms = {}
    for s in specs:
        if s.kind == "reg":
            if not hasattr(state.regs, s.ref):
                continue
            reg_val = getattr(state.regs, s.ref)
            # Register may be symbolic; concretize to an address.
            addr = int(state.solver.eval(reg_val, cast_to=int))
        elif s.kind == "stack":
            addr = (snap.get("sp") or 0) + int(s.ref)
        else:  # "abs"
            addr = int(s.ref)

        sym = state.solver.BVS(s.name, 8 * int(s.size))
        state.memory.store(addr, sym)
        if zero_terminate:
            try:
                state.memory.store(addr + int(s.size), state.solver.BVV(0, 8))
            except Exception:
                # Ignore failures (e.g., invalid address).
                pass
        syms[s.name] = sym
    return syms


def solve_with_angr(
    binary_path,
    snap: dict,
    *,
    specs,
    find_addr=None,
    avoid_addr=None,
    find_text=None,
):
    """Explore from a snapshot using angr to satisfy a success condition.

    Exactly one success mode must be provided:
      - find_addr: an address to reach, or
      - find_text: a substring expected to appear in stdout.

    Args:
        binary_path: Path to the analyzed binary.
        snap: Snapshot dict built by Qiling.
        specs: List[SymbolicSpec] to apply prior to exploration.
        find_addr: Optional[int], address to find.
        avoid_addr: Optional[int], address to avoid.
        find_text: Optional[bytes], stdout substring to detect.

    Returns:
        Dict[str, bytes] mapping symbolic names to concrete byte strings (without
        trailing NUL), or None if no satisfying state was found.
    """
    import angr

    proj = angr.Project(binary_path, auto_load_libs=False)
    state = _build_state(proj, snap)
    syms = _apply_symbolics(state, snap, specs, zero_terminate=True)

    sm = proj.factory.simulation_manager(state)

    if find_addr is not None:
        def _find(s):  # noqa: N801
            return s.addr == find_addr
    elif find_text:
        def _find(s):  # noqa: N801
            out = (s.posix.dumps(1) or b"")
            return find_text in out
    else:
        raise ValueError("Specify --find-addr or --find-text")

    _avoid = (lambda s: s.addr == avoid_addr) if avoid_addr is not None else None

    # Let angr handle the search with its built-in explore.
    sm.explore(find=_find, avoid=_avoid)
    if not sm.found:
        return None

    found_state = sm.found[0]

    model = {}
    for name, sym in syms.items():
        try:
            model[name] = found_state.solver.eval(sym, cast_to=bytes).rstrip(b"\x00")
        except Exception:
            model[name] = b""
    return model
