# QAH – Qiling + angr Hybrid

[![builds.sr.ht status](https://builds.sr.ht/~jcdenton/qah.svg)](https://builds.sr.ht/~jcdenton/qah?)
[![License: CC0-1.0](https://img.shields.io/badge/license-CC0%201.0-blue.svg)](https://creativecommons.org/publicdomain/zero/1.0/)

QAH is a small template that connects Qiling and angr to combine concrete execution with symbolic solving.  
The goal is to avoid path explosion by running a program concretely under Qiling until a chosen hotspot, then resuming under angr from a snapshot.

## Quick start

```
cd qah
pip install hatch
hatch env create
hatch run test
```

## Example

Compile the demo program that produces a path explosion:

```
gcc -O0 -fno-pie -no-pie -o path_boom examples/path_boom.c
```

Run QAH to stop at strcmp and solve for the string that prints Correct!:

```
qah --binary ./path_boom --rootfs ./examples/rootfs/x86_linux \
    --stop-func strcmp \
    --symbolic reg:rdi:32:pw \
    --find-text Correct!
```

Expected output:

```
[+] pw = QAHOK
```

## Symbolic spec format

--symbolic accepts multiple entries:

- reg:<regname>:<size_bytes>:<symname>  
- stack:<offset_from_SP>:<size_bytes>:<symname>  
- abs:<absolute_addr>:<size_bytes>:<symname>

## How it works

1. Qiling runs the binary and stops at the given function or address.  
2. A snapshot is captured: registers, program counter, and a stack window.  
3. angr resumes from that snapshot with registers and memory restored.  
4. Selected regions are marked as symbolic.  
5. angr explores until a success condition is reached.

## Why use Qiling instead of crafting an angr state manually?

In theory you could jump directly into angr at the target address by hand-setting
registers, the stack pointer, and memory regions (with values recovered from a
disassembler such as Ghidra or radare2). In practice this is fragile:

- you must guess consistent register values and ABI details,
- rebuild a realistic stack frame (return addresses, locals, canaries, alignment),
- ensure pointed buffers and strings exist at the right addresses,
- emulate loader, relocations, and libraries correctly.

Qiling does all of this automatically by concretely executing the program until
the hook point. The snapshot it produces is guaranteed to be internally
consistent and faithful to the binary’s environment. This lets angr focus only
on the symbolic search, avoiding manual reconstruction errors and making the
workflow far more reliable.

## Triton backend — local solve (no exploration)

QAH can also solve locally at the hook using Triton instead of exploring with angr. This is ideal when you stop on a comparator like strcmp and only need the input that satisfies that check, without paying the cost of path exploration.

### Why use Triton here?
- Zero exploration cost: constraints are built directly at the hook (e.g., input == "QAHOK").
- Fast on hotspots such as strcmp/memcmp, where the target predicate is obvious.
- Deterministic: no state queue or search strategy to tune.

### How it works
1. Qiling runs concretely until your hook (e.g., --stop-func strcmp).
2. At strcmp, QAH captures the RHS C-string pointer (RSI on SysV x86-64) and reads the bytes into the snapshot as strcmp_rhs.
3. Triton symbolizes the user buffer according to your --symbolic spec (for example reg:rdi:32:pw) and adds byte-wise equality constraints against strcmp_rhs (including the trailing NUL).
4. Triton solves and returns a concrete model for your symbolic variable(s).

Note: we do not store the LHS pointer in the snapshot. The LHS address comes from your --symbolic spec plus the snapshot registers (e.g., RDI). strcmp_rhs is required because it provides both what to match and how many bytes.

### Usage
Install the optional dependency and run with the Triton backend:
```bash
pip install -e .[triton]

qah --binary ./path_boom --rootfs ./examples/rootfs/x86_linux \
    --stop-func strcmp \
    --symbolic reg:rdi:32:pw \
    --backend triton
