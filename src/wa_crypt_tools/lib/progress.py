"""The progress bar of a low-memory decryption. Optional: it needs the `progress` extra."""

from __future__ import annotations

import logging
import os
import stat
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any


def _bytes_left(stream) -> int:
    """How much of a regular file is unread, or 0. It never seeks: decryption resumes from here."""
    try:
        info = os.fstat(stream.fileno())
        return info.st_size - stream.tell() if stat.S_ISREG(info.st_mode) else 0
    except OSError:
        return 0


@contextmanager
def reading_progress(stream, *loggers: logging.Logger) -> Iterator[Any]:
    """
    Yields `stream`, wrapped so that reading it moves a bar on stderr if that can be drawn.

    While it is up, `loggers` and the library's own print above it, not on the end of its line.
    """
    # stderr is None in the console-less wagui.exe.
    if sys.stderr is None or not sys.stderr.isatty() or (left := _bytes_left(stream)) <= 0:
        yield stream
        return
    try:
        from tqdm import tqdm
        from tqdm.contrib.logging import logging_redirect_tqdm
        from tqdm.utils import CallbackIOWrapper
    except ImportError:
        yield stream
        return
    # Older tqdm releases give a console handler to every logger they are handed, wanted or not.
    noisy = [logger for logger in (*loggers, logging.getLogger("wa_crypt_tools.lib")) if logger.handlers]
    options: dict[str, Any] = {"unit": "B", "unit_scale": True, "unit_divisor": 1024, "miniters": 1}
    with tqdm(total=left, desc="Decrypting", **options) as bar, logging_redirect_tqdm(noisy):
        yield CallbackIOWrapper(bar.update, stream, "read")
