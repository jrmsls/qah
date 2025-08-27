"""End-to-end pipeline orchestration for QAH.

This module ties together the Qiling capture (concrete snapshot)
and symbolic solving using either angr (exploration) or Triton (local solve).
"""

from .qiling_bridge import run_with_qiling
from .angr_bridge import solve_with_angr
from .parsing import SymbolicSpec


def run_pipeline(
    *,
    binary,
    rootfs,
    stop_func,
    stop_addr,
    symbolics: list[SymbolicSpec],
    find_text,
    find_addr,
    avoid_addr,
    stack_dump_size,
    backend: str = "angr",
):
    """Run the QAH pipeline: Qiling snapshot → solver backend.

    Args:
        binary: Path to the target binary.
        rootfs: Path to the Qiling rootfs.
        stop_func: Optional function name to hook (e.g., "strcmp").
        stop_addr: Optional absolute address to hook.
        symbolics: List of SymbolicSpec to apply in the solver.
        find_text: Optional[bytes] substring to detect in stdout (angr only).
        find_addr: Optional[int] address to reach (angr only).
        avoid_addr: Optional[int] address to avoid (angr only).
        stack_dump_size: Size of the stack window to capture.
        backend: "angr" (default) or "triton".

    Returns:
        Dict[str, bytes] with concrete values for symbolic variables, or None
        if not found.
    """
    snap = run_with_qiling(
        binary,
        rootfs,
        stop_func=stop_func,
        stop_addr=stop_addr,
        stack_dump_size=stack_dump_size,
    )

    if backend == "triton":
        # Lazy import to keep Triton optional at install time.
        try:
            from .triton_bridge import solve_with_triton
        except Exception as e:  # noqa: BLE001
            raise RuntimeError(
                "Triton backend requested but not available. "
                "Install optional deps with: pip install .[triton]"
            ) from e
        return solve_with_triton(snap, specs=symbolics)

    # Default: use angr exploration from the snapshot.
    return solve_with_angr(
        binary,
        snap,
        specs=symbolics,
        find_addr=find_addr,
        avoid_addr=avoid_addr,
        find_text=find_text,
    )
