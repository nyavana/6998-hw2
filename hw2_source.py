"""Bounded reads of complete physical lines from host-selected Python source."""

from io import TextIOWrapper
from tokenize import detect_encoding
from typing import TypedDict


class SourceLine(TypedDict):
    path: str
    line: int
    text: str


class ReadResult(TypedDict):
    lines: list[SourceLine]
    truncated: bool


def read_source_lines(stream, path: str, start_line: int, end_line: int) -> ReadResult:
    """Read a one-based inclusive range, keeping line endings and the caller's stream open."""
    if (type(start_line) is not int or type(end_line) is not int
            or not 1 <= start_line <= end_line or end_line - start_line >= 200):
        raise ValueError("expected an ordered range of at most 200 lines")
    lines = []
    remaining = 16 * 1024
    try:
        stream.seek(0)
        encoding, _ = detect_encoding(stream.readline)
        stream.seek(0)
        source = TextIOWrapper(stream, encoding=encoding, newline="")
        try:
            for number, text in enumerate(source, 1):
                if number < start_line:
                    continue
                if "\x00" in text:
                    raise ValueError("expected Python source text")
                size = len(text.encode("utf-8"))
                if size > remaining:
                    return {"lines": lines, "truncated": True}
                lines.append({"path": path, "line": number, "text": text})
                remaining -= size
                if number == end_line:
                    break
        finally:
            source.detach()
    except (SyntaxError, UnicodeError, LookupError):
        raise ValueError("invalid Python source encoding") from None
    return {"lines": lines, "truncated": False}
