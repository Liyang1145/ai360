"""Strict, in-memory single text attachment validation."""
import base64
import binascii
import hashlib
import unicodedata
from dataclasses import dataclass


@dataclass(frozen=True)
class TextAttachment:
    filename: str
    raw: bytes
    text: str
    sha256: str


def parse_attachment(filename, content_b64):
    if (type(filename) is not str or not 1 <= len(filename) <= 128 or
        filename in ('.', '..') or ':' in filename or '/' in filename or '\\' in filename or
        any(unicodedata.category(c) in ('Cc', 'Cs') for c in filename) or
        not filename.lower().endswith('.txt')):
        raise ValueError('invalid filename')
    if type(content_b64) is not str or not 1 <= len(content_b64) <= 10924:
        raise ValueError('invalid content')
    try:
        raw = base64.b64decode(content_b64, validate=True)
        if base64.b64encode(raw).decode('ascii') != content_b64 or not 1 <= len(raw) <= 8192 or raw.startswith(b'\xef\xbb\xbf'):
            raise ValueError('invalid content')
        text = raw.decode('utf-8', errors='strict')
    except (UnicodeError, binascii.Error) as exc:
        raise ValueError('invalid content') from exc
    if (len(text) > 2048 or not text.strip() or
        any((ord(c) < 32 and c not in '\r\n\t') or ord(c) == 127 for c in text)):
        raise ValueError('invalid content')
    return TextAttachment(filename, raw, text, hashlib.sha256(raw).hexdigest())
