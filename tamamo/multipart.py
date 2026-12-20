"""multipart/form-data encoding, requests-compatible.

Laid out the way requests and urllib3 lay them out: fields first, then files,
CRLF-terminated parts, percent-escaped CR/LF/quote in names, Chrome-style
boundary. File specs accept bare file objects/bytes/str or tuples of
(filename, content[, content type[, extra part headers]]).

This module is intentionally standalone: tweak it without touching the core.
"""
from __future__ import annotations

import mimetypes
import os
import uuid
from typing import Any, Iterable, Mapping, Union

__all__ = ["encode_multipart", "choose_boundary"]

# a field or file name as requests takes it: bytes in UTF-8, a number as its text
FieldName = Union[str, bytes, int, float]


class FieldError(TypeError, ValueError):
    """A field of data or a file that cannot be encoded, with its name in the message:
    ``argument`` is "data" or "files", so that the caller can say which one. A TypeError
    and a ValueError, as encode_multipart raised before."""

    def __init__(self, message: str, argument: str) -> None:
        super().__init__(message)
        self.argument = argument

    def __reduce__(self) -> tuple[Any, ...]:  # pickle and copy: both arguments, and notes (add_note)
        return type(self), (str(self), self.argument), self.__dict__


def choose_boundary() -> str:
    """Chrome-style boundary: ----WebKitFormBoundary + 16 hex chars."""
    return "----WebKitFormBoundary" + uuid.uuid4().hex[:16]


def _guessMimetype(filename: str | None) -> str:
    if not filename: return "application/octet-stream"
    return mimetypes.guess_type(filename)[0] or "application/octet-stream"


def _quotePartValue(key: str, value: str) -> str:
    # percent-escape ", CR and LF exactly like requests/urllib3 and browsers do
    return f'{key}="{value.translate({10: "%0A", 13: "%0D", 34: "%22"})}"'


def _text(what: str, value: Any) -> str:
    """A name or a filename as text: bytes in UTF-8 (as requests and urllib3 decode them),
    a number as its text (as urlencode writes it; requests fails on one). ``what`` names
    it in an error ("name", "filename b'...'")."""
    if isinstance(value, str): return value
    if isinstance(value, (bytes, bytearray)):
        try: return bytes(value).decode("utf-8")
        except UnicodeDecodeError as exc: raise TypeError(f"the {what} is not UTF-8: {exc}") from None
    if isinstance(value, (int, float)): return str(value)
    raise TypeError(f"the {what} must be a str, bytes, or a number; got {type(value).__name__}")


def _content(content: Any) -> bytes:
    if isinstance(content, int): content = str(content)  # as urllib3: an integer is its text
    if isinstance(content, str): return content.encode()
    try: return memoryview(content).tobytes()  # bytes, bytearray, memoryview, array, mmap...
    except TypeError:
        raise TypeError(f"the content of a file must be bytes, a str, or a file object; got "
                        f"{type(content).__name__}") from None


def _guessFilename(fileobj: Any) -> str | bytes | None:
    """As requests (guess_filename): the basename of the name of an open file, str or
    bytes, but not a name that starts with "<" or ends with ">", such as "<stdin>"."""
    name = getattr(fileobj, "name", None)
    if isinstance(name, str) and name and not (name.startswith("<") or name.endswith(">")):
        return os.path.basename(name)
    if isinstance(name, bytes) and name and not (name.startswith(b"<") or name.endswith(b">")):
        return os.path.basename(name)
    return None


def _multipartEntries(value: Any) -> list[tuple[str, Any]]:
    if value is None: return []
    return list(value.items()) if hasattr(value, "items") else list(value)


def encode_multipart(data: Mapping[Any, Any] | Iterable[tuple[FieldName, Any] | list[Any]] | None,
                     files: Mapping[Any, Any] | Iterable[tuple[FieldName, Any] | list[Any]] | None,
                     boundary: str | None = None) -> tuple[bytes, str]:
    """Encode multipart/form-data like requests+urllib3: file tuple len 2..4,
    mimetype guessed from filename, quoted CR/LF/quote in names, Chrome-style boundary,
    CRLF, fields before files, order preserved. Names and filenames are str, bytes (UTF-8)
    or numbers. A field or file that cannot be encoded raises FieldError."""
    boundary = boundary or choose_boundary()
    parts: list[bytes] = []

    def part(name: str, filename: str | None, content: Any,
             contentType: str | None = None, extraHeaders: Mapping[str, str] | None = None) -> None:
        body = _content(content)
        disposition = f'form-data; {_quotePartValue("name", name)}'
        if filename is not None:
            disposition += f'; {_quotePartValue("filename", filename)}'
        partHeaders = {"Content-Disposition": disposition}
        if filename is not None:
            partHeaders["Content-Type"] = contentType if contentType is not None else _guessMimetype(filename)
        elif contentType is not None:
            partHeaders["Content-Type"] = contentType
        if extraHeaders: partHeaders.update(extraHeaders)
        head = f"--{boundary}\r\n" + "".join(f"{key}: {value}\r\n" for key, value in partHeaders.items()) + "\r\n"
        parts.append(head.encode())
        parts.append(body)
        parts.append(b"\r\n")

    # fields: scalar/list values, None items skipped, bytes sent raw
    for name, value in _multipartEntries(data):
        if isinstance(value, (list, tuple)):
            items: list[Any] = list(value)
        elif isinstance(value, (str, bytes, bytearray)) or not hasattr(value, "__iter__"):
            items = [value]
        else:
            items = list(value)
        for item in items:
            if item is None: continue
            # UnicodeError: a str with a lone surrogate, which UTF-8 cannot encode
            try: part(_text("name", name), None, item if isinstance(item, (bytes, bytearray)) else str(item))
            except (TypeError, UnicodeError) as exc: raise FieldError(f"the field {name!r}: {exc}", "data") from None

    # files: bare file objects/bytes/str or (filename, content[, content type[, extra headers]])
    for name, spec in _multipartEntries(files):
        try: _filePart(part, name, spec)
        except (TypeError, ValueError) as exc: raise FieldError(f"the file {name!r}: {exc}", "files") from None

    parts.append(f"--{boundary}--\r\n".encode())
    return b"".join(parts), f"multipart/form-data; boundary={boundary}"


def _filePart(part: Any, name: Any, spec: Any) -> None:
    fieldName = _text("name", name)  # before it is the filename too: an error names it
    contentType: str | None = None
    extraHeaders: Mapping[str, str] | None = None
    if isinstance(spec, (tuple, list)):
        if len(spec) == 2:
            filename, content = spec
        elif len(spec) == 3:
            filename, content, contentType = spec
        elif len(spec) == 4:
            filename, content, contentType, extraHeaders = spec
        else:
            raise ValueError(f"file spec must be (filename, content[, content type[, headers]]), got {len(spec)} items")
    else:
        content = spec
        filename = _guessFilename(spec) or fieldName
    if content is None: return
    if hasattr(content, "read"): content = content.read()
    if filename is not None: filename = _text(f"filename {filename!r}", filename)
    if filename is not None and contentType is None:
        contentType = _guessMimetype(filename)
    part(fieldName, filename, content, contentType, extraHeaders)
