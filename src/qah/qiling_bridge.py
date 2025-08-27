"""Qiling bridge for QAH.

This module runs a binary under Qiling, stops at a user-defined hook
(function name or address), captures a concrete snapshot (PC, registers,
stack window), and returns it for angr or Triton.

When hooking C library comparators like strcmp/strncmp, we also extract
the right-hand-side (RHS) NUL-terminated string from RSI on SysV x86-64,
so that the Triton backend can formulate equality constraints directly.
"""


def _capture_state(ql, address: int, stack_dump_size: int):
    """Capture registers and a slice of the stack at the given address.

    Args:
        ql: Qiling instance.
        address: The current program counter (hook location).
        stack_dump_size: Number of bytes to copy from SP into the snapshot.

    Returns:
        Dict with "addr", "regs", "sp", and "stack".
    """
    reg_names = getattr(ql.arch, "regs", None)
    if not reg_names:
        # Fallback for environments that don't expose ql.arch.regs
        reg_names = [n for n in dir(ql.reg) if n.isalpha() and not n.startswith("_")]
    regs = {r: getattr(ql.reg, r) for r in reg_names if hasattr(ql.reg, r)}

    sp = regs.get("rsp") or regs.get("esp") or regs.get("sp")
    try:
        stack = ql.mem.read(sp, stack_dump_size) if sp else b""
    except Exception:
        stack = b""
    return {"addr": address, "regs": regs, "sp": sp, "stack": stack}


def _read_c_string(ql, ptr: int, max_len: int = 0x1000) -> bytes:
    """Read a NUL-terminated C string from Qiling memory."""
    out = bytearray()
    if not ptr:
        return b""
    try:
        for i in range(max_len):
            b = ql.mem.read(ptr + i, 1)[0]
            out.append(b)
            if b == 0:
                break
    except Exception:
        # If memory is not mapped or unreadable, return what we have.
        pass
    return bytes(out)


def run_with_qiling(
    binary_path,
    rootfs_path,
    *,
    stop_func=None,
    stop_addr=None,
    stack_dump_size=0x800
):
    """Run the target binary in Qiling and stop at the desired hook.

    Hooks can be specified either by function name (OS API interception) or by absolute address.

    Args:
        binary_path: Path to the executable to run.
        rootfs_path: Path to the Qiling rootfs matching the target OS/arch.
        stop_func: Optional[str], function name to intercept (e.g., "strcmp").
        stop_addr: Optional[int], absolute address at which to stop.
        stack_dump_size: Number of bytes to capture from SP into the snapshot.

    Returns:
        A snapshot dictionary suitable for angr state reconstruction (and
        optionally enriched with comparator-specific metadata for Triton).

    Raises:
        RuntimeError: If execution completed without hitting the specified hook.
    """
    from qiling import Qiling

    ql = Qiling([binary_path], rootfs_path)

    def _on_func(ql, address, params):
        snap = _capture_state(ql, address, stack_dump_size)

        # If we hooked strcmp/strncmp, capture RHS for Triton backend.
        try:
            fname = (stop_func or "").lower()
            if fname in {"strcmp", "strncmp"}:
                # SysV x86-64 calling convention: RDI, RSI, RDX, ...
                rsi = getattr(ql.reg, "rsi", 0)
                rhs = _read_c_string(ql, int(rsi))
                snap["strcmp_rhs"] = rhs
        except Exception:
            # Non-fatal: proceed with the basic snapshot.
            pass

        ql.user_data = snap
        ql.emu_stop()

    def _on_addr(ql, address, size):
        ql.user_data = _capture_state(ql, address, stack_dump_size)
        ql.emu_stop()

    if stop_func:
        # Prefer the canonical API; fallback if a legacy attribute is used.
        try:
            ql.os.set_api(stop_func, _on_func)
        except AttributeError:
            ql.set_api(stop_func, _on_func)

    if stop_addr is not None:
        try:
            ql.hook_address(_on_addr, stop_addr)
        except Exception:
            # Fallback to a single-instruction window.
            ql.hook_code(_on_addr, begin=stop_addr, end=stop_addr + 1)

    ql.run()
    snap = getattr(ql, "user_data", None)
    if not snap:
        raise RuntimeError("Hook not hit — adjust --stop-func/--stop-addr.")
    return snap
