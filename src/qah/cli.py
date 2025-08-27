"""Command-line interface for QAH."""

import argparse
from .parsing import parse_symbolics, parse_int
from .runner import run_pipeline


def main(argv=None):
    """CLI entry point.

    Parses arguments, invokes the QAH pipeline, and prints results.
    """
    p = argparse.ArgumentParser(description="QAH - Qiling→(angr|Triton) hybrid")
    p.add_argument("--binary", required=True, help="Path to the target binary.")
    p.add_argument("--rootfs", required=True, help="Path to the Qiling rootfs.")

    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--stop-func", help="Function name to hook (e.g., strcmp).")
    g.add_argument("--stop-addr", help="Absolute address to hook (hex or dec).")

    p.add_argument(
        "--symbolic", action="append", default=[], help="Ex: reg:rdi:32:passwd"
    )

    # Backend selection: angr (exploration) or triton (local solve).
    p.add_argument(
        "--backend",
        choices=["angr", "triton"],
        default="angr",
        help="Solver backend: angr (default) or Triton (no exploration).",
    )

    h = p.add_mutually_exclusive_group(required=True)
    h.add_argument(
        "--find-text",
        help="stdout substring to look for, e.g. Correct! (angr only; ignored by Triton)",
    )
    h.add_argument("--find-addr", help="Address to reach (hex or dec, angr only).")

    p.add_argument(
        "--avoid-addr", default=None, help="Address to avoid (hex or dec, angr only)."
    )
    p.add_argument(
        "--stack-dump-size", default="0x800", help="Bytes of stack to capture."
    )

    args = p.parse_args(argv)

    stop_addr = parse_int(args.stop_addr) if args.stop_addr else None
    find_addr = parse_int(args.find_addr) if args.find_addr else None
    avoid_addr = parse_int(args.avoid_addr) if args.avoid_addr else None
    symbolics = parse_symbolics(args.symbolic)
    find_text = args.find_text.encode() if args.find_text else None
    stack_dump_size = parse_int(args.stack_dump_size)

    model = run_pipeline(
        binary=args.binary,
        rootfs=args.rootfs,
        stop_func=args.stop_func,
        stop_addr=stop_addr,
        symbolics=symbolics,
        find_text=find_text,
        find_addr=find_addr,
        avoid_addr=avoid_addr,
        stack_dump_size=stack_dump_size,
        backend=args.backend,
    )

    if not model:
        print("[-] No model found.")
        raise SystemExit(1)
    for k, v in model.items():
        try:
            print(f"[+] {k} = {v.decode(errors='ignore')}")
        except Exception:
            print(f"[+] {k} = {v!r}")


if __name__ == "__main__":
    main()
