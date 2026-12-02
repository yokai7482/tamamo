"""File uploads: send multipart/form-data with files and form fields.

This example shows how to:

* Upload files together with form fields, using the same files= format as
  requests.
* Give a file as bytes, a str, or a binary file object, with or without a
  file name and content type.
* Encode a multipart body yourself with encode_multipart().

Run it from the repository root:

    python examples/upload_files.py

By default the example talks to https://httpbin.org. To use another
httpbin-compatible server, set the HTTPBIN environment variable, for example
HTTPBIN=http://127.0.0.1:8080.
"""

import io
import os

from tamamo import Session, encode_multipart

BASE = os.environ.get("HTTPBIN", "https://httpbin.org")


def upload_form() -> None:
    """Post files and form fields in one multipart request."""
    files = {
        # A tuple is (file name, content) or (file name, content, type).
        "avatar": ("me.png", b"\x89PNG\r\n\x1a\nnot really a png", "image/png"),
        # Content can be a binary file object, for example from open(..., "rb").
        "notes": ("notes.txt", io.BytesIO(b"line 1\nline 2\n")),
        # Plain bytes have no file name; the part is named after the field.
        "raw": b"just bytes",
    }
    with Session(timeout=30) as s:
        # data= adds ordinary form fields to the same multipart body.
        r = s.post(f"{BASE}/post", data={"title": "upload", "public": "1"}, files=files)
        body = r.json()
        print("form fields:", body["form"])
        print("files:", {name: len(content) for name, content in body["files"].items()})
        print("content type:", body["headers"]["Content-Type"][:30], "...")


def encode_by_hand() -> None:
    """Build a multipart body without sending it."""
    # encode_multipart() is the encoder that files= uses. Call it when you
    # need the body and its Content-Type, for example to sign the request.
    payload, content_type = encode_multipart(
        {"field": "value"}, {"doc": ("a.txt", b"hello")}
    )
    print(len(payload), "bytes,", content_type)


if __name__ == "__main__":
    upload_form()
    encode_by_hand()
