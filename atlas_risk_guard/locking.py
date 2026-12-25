"""Unified cross-platform timed exclusive file lock (Windows msvcrt + POSIX fcntl).

Both platforms enforce identical non-blocking polling with a bounded timeout (`TimeoutError`),
eliminating the Windows-timeout vs POSIX-infinite-block inconsistency.
"""
from __future__ import annotations

import contextlib
import os
import pathlib
import time
from typing import Iterator

if os.name == "nt":
    import msvcrt
else:
    import fcntl


@contextlib.contextmanager
def timed_file_lock(lock_path: pathlib.Path | str, *, timeout_s: float = 10.0, poll_s: float = 0.002) -> Iterator[None]:
    """Acquire an OS-level exclusive cross-process lock with bounded timeout on Windows and POSIX."""
    p = pathlib.Path(lock_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    deadline = time.perf_counter() + max(0.05, float(timeout_s))
    fd: int | None = None
    locked = False
    try:
        while True:
            try:
                if fd is None:
                    fd = os.open(str(p), os.O_CREAT | os.O_RDWR)
                if os.name == "nt":
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                else:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                locked = True
                break
            except (OSError, BlockingIOError):
                if time.perf_counter() >= deadline:
                    raise TimeoutError(f"Timed out after {timeout_s:.2f}s acquiring lock {p}")
                time.sleep(poll_s)
        yield
    finally:
        if fd is not None:
            if locked:
                try:
                    if os.name == "nt":
                        os.lseek(fd, 0, os.SEEK_SET)
                        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                    else:
                        fcntl.flock(fd, fcntl.LOCK_UN)
                except OSError:
                    pass
            try:
                os.close(fd)
            except OSError:
                pass
