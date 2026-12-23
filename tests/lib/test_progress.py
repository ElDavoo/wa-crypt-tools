"""The progress bar of a low-memory decryption, and the cases in which there must not be one."""

from __future__ import annotations

import io
import logging
import os
import sys
from contextlib import redirect_stderr
from types import SimpleNamespace

import pytest
from tqdm import tqdm

from wa_crypt_tools import wadecrypt
from wa_crypt_tools.lib.errors import IntegrityError
from wa_crypt_tools.lib.logformat import setup_logging
from wa_crypt_tools.lib.progress import reading_progress

KEY15 = "tests/res/encrypted_backup.key"
KEY14 = "tests/res/key"


class Terminal(io.StringIO):
    def isatty(self):
        return True


def decrypt(stderr, key, version, output, buffer_size=None):
    args = SimpleNamespace(keyfile=key, decrypted=output, no_mem=True, buffer_size=buffer_size)
    args.no_decompress = args.force = args.yes = False
    with redirect_stderr(stderr), open(f"tests/res/msgstore.db.crypt{version}", "rb") as args.encrypted:
        handler = setup_logging(wadecrypt.log)
        try:
            wadecrypt.decrypt(args)
        finally:
            for logger in (wadecrypt.log, logging.getLogger("wa_crypt_tools.lib")):
                logger.removeHandler(handler)
                logger.setLevel(logging.NOTSET)
    with open(output, "rb") as out, open("tests/res/msgstore.db", "rb") as expected:
        assert out.read() == expected.read()


@pytest.mark.parametrize("key, version", [(KEY14, 12), (KEY14, 14), (KEY15, 15)])
@pytest.mark.parametrize("trailer", [None, 0, 20, 36])  # how much of the 36 bytes the last read gets
def test_the_bar_ends_at_exactly_the_size_of_the_ciphertext(monkeypatch, tmp_path, key, version, trailer):
    ends, close = set(), tqdm.close
    monkeypatch.setattr(tqdm, "close", lambda bar: (ends.add((bar.n, bar.total)), close(bar)))
    with open(f"tests/res/msgstore.db.crypt{version}", "rb") as f:
        wadecrypt.DatabaseFactory.from_file(f)
        size = len(f.read())
    terminal = Terminal()
    decrypt(terminal, key, version, tmp_path / "out", None if trailer is None else size - trailer)
    assert ends == {(size, size)}
    assert "Decrypting: 100%" in terminal.getvalue()


def test_an_error_gets_its_own_line_and_the_bar_is_closed(tmp_path):
    terminal = Terminal()
    with pytest.raises(IntegrityError):
        decrypt(terminal, KEY14, 15, tmp_path / "out", 4096)
    line = next(line for line in terminal.getvalue().split("\n") if "I can't recognize" in line)
    bar, blanks, message = line.rsplit("\r", 2)
    assert "Decrypting" in bar
    assert blanks.isspace()
    assert message.startswith("\x1b[31;20mwadecrypt.py:")
    assert terminal.getvalue().endswith("\n")


@pytest.mark.parametrize("case", ["no stderr", "redirected", "no tqdm"])
def test_no_bar_and_the_same_output(monkeypatch, tmp_path, case):
    stderr = {"no stderr": None, "redirected": io.StringIO(), "no tqdm": Terminal()}[case]
    if case == "no tqdm":
        monkeypatch.setitem(sys.modules, "tqdm", None)
    decrypt(stderr, KEY15, 15, tmp_path / "out")
    assert stderr is None or stderr.getvalue().count("\n") == 1  # "Raw key loaded", as ever


def test_an_input_of_unknown_size_is_left_alone():
    reader, writer = os.pipe()
    os.close(writer)
    with open(reader, "rb") as pipe, redirect_stderr(Terminal()):
        for stream in (pipe, io.BytesIO(b"no file descriptor")):
            with reading_progress(stream) as wrapped:
                assert wrapped is stream
