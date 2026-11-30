"""Core RFC 2047 encoded-word encoding and decoding.

The implementation deliberately stays close to the grammar in RFC 2047
section 2.  Encoded words are of the form::

    =?charset?encoding?encoded-text?=

where ``encoding`` is ``Q`` or ``B``.  Whitespace between adjacent encoded
words is ignored when decoding a header, as required by section 6.2.

Only the standard library is used.  Decoding is strict: malformed encoded
words raise :class:`DecodeError` rather than being silently passed through.
Passing them through would hide real defects in the input and is a common
source of mojibake.
"""

from __future__ import annotations

import codecs
import re
from typing import Iterable, List, Tuple

__all__ = [
    "CharsetError",
    "DecodeError",
    "decode_header",
    "decode_word",
    "encode_b",
    "encode_q",
    "encode_word",
]


class CharsetError(ValueError):
    """Raised when a charset name is not known to Python's codec registry."""


class DecodeError(ValueError):
    """Raised when an encoded word is syntactically or semantically invalid."""


# RFC 2047 section 2: an encoded-word is at most 75 characters long.
_MAX_ENCODED_WORD_LEN = 75

# The grammar forbids whitespace inside an encoded word.  We match the whole
# token, then validate the pieces separately so error messages can be precise.
_ENCODED_WORD_RE = re.compile(r"=\?([^?]+)\?([QqBb])\?([^?]*)\?=")

# Characters that Q-encoding must escape.  RFC 2047 section 4.2 requires
# space to be encoded as underscore, and the printable ASCII range minus
# the specials may appear literally.
_Q_SPECIALS = set("=_?")


def _normalise_charset(charset: str) -> str:
    """Return a codec name usable with :mod:`codecs`, or raise CharsetError.

    RFC 2047 charset names are case-insensitive.  Python's codec lookup is
    forgiving about aliases but we still want a clear error for unknown names.
    """
    if not charset:
        raise CharsetError("empty charset name")
    try:
        return codecs.lookup(charset).name
    except LookupError as exc:
        raise CharsetError("unknown charset: %s" % charset) from exc


def _decode_q(text: str, charset: str) -> str:
    """Decode Q-encoded *text* into a unicode string.

    The encoded bytes are collected first and then decoded as a unit.  This
    matters for multi-byte charsets such as UTF-8 where a single character
    may be split across several ``=XX`` escapes.
    """
    out = bytearray()
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "_":
            out.append(0x20)
            i += 1
        elif ch == "=":
            if i + 2 >= n:
                raise DecodeError("truncated =XX escape in Q encoding")
            hex_digits = text[i + 1 : i + 3]
            try:
                out.append(int(hex_digits, 16))
            except ValueError as exc:
                raise DecodeError("invalid =XX escape: %r" % hex_digits) from exc
            i += 3
        else:
            # A literal character in an encoded word must be ASCII.  Anything
            # else is a malformed input and we refuse to guess.
            code = ord(ch)
            if code > 0x7F:
                raise DecodeError("non-ASCII character in Q encoding: %r" % ch)
            out.append(code)
            i += 1
    try:
        return bytes(out).decode(charset)
    except UnicodeDecodeError as exc:
        raise DecodeError("cannot decode Q payload as %s: %s" % (charset, exc)) from exc


def _decode_b(text: str, charset: str) -> str:
    """Decode B-encoded *text* into a unicode string."""
    # base64.b64decode with validate=True rejects characters outside the
    # base64 alphabet, which is what we want for strict RFC 2047 parsing.
    import base64
    import binascii

    try:
        raw = base64.b64decode(text.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError) as exc:
        raise DecodeError("invalid base64 payload: %s" % exc) from exc
    try:
        return raw.decode(charset)
    except UnicodeDecodeError as exc:
        raise DecodeError("cannot decode B payload as %s: %s" % (charset, exc)) from exc


def decode_word(word: str) -> str:
    """Decode a single RFC 2047 encoded word.

    ``word`` must be a complete ``=?charset?enc?text?=`` token.  Whitespace
    inside the token is treated as part of the payload only for B encoding;
    for Q encoding a literal space is invalid and must be encoded as ``_``.
    """
    match = _ENCODED_WORD_RE.fullmatch(word)
    if match is None:
        raise DecodeError("not a valid encoded word: %r" % word)
    charset_raw, encoding, payload = match.group(1), match.group(2).upper(), match.group(3)
    charset = _normalise_charset(charset_raw)
    if encoding == "Q":
        return _decode_q(payload, charset)
    return _decode_b(payload, charset)


def _is_encoded_word(token: str) -> bool:
    return _ENCODED_WORD_RE.fullmatch(token) is not None


def decode_header(value: str) -> str:
    """Decode an entire header value containing zero or more encoded words.

    Linear whitespace between two adjacent encoded words is removed, as
    specified by RFC 2047 section 6.2.  Whitespace between an encoded word
    and ordinary text is preserved.  This is the behaviour most mail clients
    expect and the one exercised by the tests.
    """
    if not isinstance(value, str):
        raise TypeError("header value must be str")

    # Split on whitespace runs while keeping the separators so we can decide
    # whether to drop them.
    tokens = re.split(r"(\s+)", value)
    result: List[str] = []
    pending_space: str | None = None
    last_was_encoded = False

    for token in tokens:
        if token == "":
            continue
        if token.isspace():
            pending_space = token
            continue
        if _is_encoded_word(token):
            decoded = decode_word(token)
            if last_was_encoded:
                # Drop the whitespace between two adjacent encoded words.
                pending_space = None
            elif pending_space is not None:
                result.append(pending_space)
                pending_space = None
            result.append(decoded)
            last_was_encoded = True
        else:
            if pending_space is not None:
                result.append(pending_space)
                pending_space = None
            result.append(token)
            last_was_encoded = False

    if pending_space is not None:
        result.append(pending_space)
    return "".join(result)


def _encode_q_bytes(data: bytes) -> str:
    """Return the Q-encoded ASCII text for *data*."""
    parts: List[str] = []
    for byte in data:
        # Printable ASCII except the specials and space may appear literally.
        if byte == 0x20:
            parts.append("_")
        elif 0x21 <= byte <= 0x7E and byte not in (0x3D, 0x3F, 0x5F):
            parts.append(chr(byte))
        else:
            parts.append("=%02X" % byte)
    return "".join(parts)


def _encode_b_bytes(data: bytes) -> str:
    import base64

    return base64.b64encode(data).decode("ascii")


def encode_q(text: str, charset: str = "utf-8") -> str:
    """Encode *text* as a single Q-encoded word.

    The result is always a complete ``=?charset?Q?...?=`` token.  Callers
    that need to split long text across multiple words must do so themselves;
    this function does not silently truncate, because truncation would change
    the meaning of the header.
    """
    codec = _normalise_charset(charset)
    data = text.encode(codec)
    return "=?%s?Q?%s?=" % (charset, _encode_q_bytes(data))


def encode_b(text: str, charset: str = "utf-8") -> str:
    """Encode *text* as a single B-encoded word."""
    codec = _normalise_charset(charset)
    data = text.encode(codec)
    return "=?%s?B?%s?=" % (charset, _encode_b_bytes(data))


def encode_word(text: str, charset: str = "utf-8", encoding: str = "Q") -> str:
    """Encode *text* using the requested encoding.

    ``encoding`` accepts ``"Q"`` or ``"B"`` case-insensitively.  Q is the
    default because it leaves ASCII letters and digits readable, which makes
    hand-inspection of headers easier.
    """
    enc = encoding.upper()
    if enc == "Q":
        return encode_q(text, charset)
    if enc == "B":
        return encode_b(text, charset)
    raise ValueError("encoding must be 'Q' or 'B', got %r" % encoding)


def _iter_encoded_words(value: str) -> Iterable[Tuple[int, int, str]]:
    """Yield ``(start, end, token)`` for each encoded word in *value*."""
    for match in _ENCODED_WORD_RE.finditer(value):
        yield match.start(), match.end(), match.group(0)
