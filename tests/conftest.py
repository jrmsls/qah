"""Pytest fixtures for QAH tests.

This module provides a session-scoped fixture that compiles examples/path_boom.c
into a native binary (./path_boom) if needed.
"""

import os
import shutil
import subprocess
import pytest

HERE = os.path.abspath(os.path.dirname(__file__))
PROJECT_ROOT = os.path.abspath(os.path.join(HERE, ".."))
SRC_C = os.path.join(PROJECT_ROOT, "examples", "path_boom.c")
BIN = os.path.join(PROJECT_ROOT, "path_boom")


@pytest.fixture(scope="session")
def path_boom_bin():
    """Ensure the path_boom example is compiled and return its binary path.

    Skips tests gracefully if GCC is unavailable or compilation fails.
    """
    if not os.path.exists(SRC_C):
        pytest.skip("Missing examples/path_boom.c")

    gcc = shutil.which("gcc")
    if not gcc:
        pytest.skip("gcc not available to build path_boom.")

    need_build = True
    if os.path.exists(BIN):
        src_mtime = os.path.getmtime(SRC_C)
        bin_mtime = os.path.getmtime(BIN)
        if bin_mtime >= src_mtime:
            need_build = False

    if need_build:
        cmd = [gcc, "-O0", "-fno-pie", "-no-pie", "-o", BIN, SRC_C]
        try:
            subprocess.check_call(
                cmd,
                cwd=PROJECT_ROOT,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except Exception as e:
            pytest.skip(f"Failed to compile path_boom.c: {e}")

    return BIN
