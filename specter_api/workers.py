from __future__ import annotations

import asyncio
import multiprocessing
import os
import signal
import threading
from concurrent.futures import ProcessPoolExecutor
from concurrent.futures.process import BrokenProcessPool
from typing import Any

from specter_api.analysis import analyze_static_bytes

ANALYSIS_WORKERS = 2

_pool: ProcessPoolExecutor | None = None


class AnalysisUnavailable(RuntimeError):
    pass


async def analyze_in_worker(data: bytes, filename: str) -> dict[str, Any]:
    pool = _current_pool()
    try:
        return await asyncio.get_running_loop().run_in_executor(pool, analyze_static_bytes, data, filename)
    except BrokenProcessPool as error:
        _discard(pool)
        raise AnalysisUnavailable from error


def shut_down_workers() -> None:
    if _pool is not None:
        _discard(_pool)


def _current_pool() -> ProcessPoolExecutor:
    global _pool
    if _pool is None:
        _pool = ProcessPoolExecutor(
            max_workers=ANALYSIS_WORKERS,
            mp_context=multiprocessing.get_context("spawn"),
            initializer=_prepare_worker,
        )
    return _pool


def _discard(pool: ProcessPoolExecutor) -> None:
    global _pool
    if _pool is pool:
        _pool = None
    pool.shutdown(wait=False, cancel_futures=True)


def _prepare_worker() -> None:
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    threading.Thread(target=_exit_with_parent, daemon=True).start()


def _exit_with_parent() -> None:
    parent = multiprocessing.parent_process()
    if parent is not None:
        parent.join()
        os._exit(0)
