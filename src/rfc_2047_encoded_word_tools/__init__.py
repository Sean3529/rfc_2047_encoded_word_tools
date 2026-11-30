"""RFC 2047 encoded-word codec.

This package exposes a small, dependency-free implementation of the
RFC 2047 encoded-word syntax used in email headers.
"""

from .core import (
    CharsetError,
    DecodeError,
    decode_header,
    decode_word,
    encode_b,
    encode_q,
    encode_word,
)

__all__ = [
    "CharsetError",
    "DecodeError",
    "decode_header",
    "decode_word",
    "encode_b",
    "encode_q",
    "encode_word",
]
