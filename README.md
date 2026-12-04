# rfc_2047_encoded_word_tools

Encode and decode RFC 2047 encoded-word headers, handling Q and B encodings across multiple charsets.

```python
from rfc_2047_encoded_word_tools import decode_header, encode_q, encode_b, decode_word

# Encode a header value as a Q-encoded word.
word = encode_q("caf\u00e9", "utf-8")
# '=?utf-8?Q?caf=C3=A9?='

# Encode with B encoding instead.
word_b = encode_b("caf\u00e9", "utf-8")
# '=?utf-8?B?Y2Fmw6k=?='

# Decode a single word.
decode_word(word)  # 'caf\u00e9'

# Decode a whole header, including adjacent encoded words.
decode_header("=?utf-8?Q?caf=C3=A9?= =?utf-8?Q?_au_lait?=")
# 'caf\u00e9 au lait'
```

The package exports `CharsetError`, `DecodeError`, `decode_header`, `decode_word`, `encode_b`, `encode_q`, and `encode_word`.

## Why this exists

Email headers that contain non-ASCII text are encoded as RFC 2047 encoded words.  The encoding is simple on paper but has a few sharp edges: Q-encoding uses `_` for space and `=XX` for bytes, B-encoding is base64, and whitespace between two adjacent encoded words must be removed when decoding.  This library implements that grammar directly with the standard library only, so it can be dropped into a mail-processing pipeline without pulling in a full MIME parser.

The trade-off is strictness.  Malformed encoded words raise `DecodeError` (or `CharsetError` for unknown charsets) instead of being passed through unchanged.  Passing them through hides defects and produces mojibake, so this library prefers to fail loudly.  The one deliberate exception is that whitespace between an encoded word and ordinary text is preserved, matching the behaviour most mail clients expect.

## The awkward edge

RFC 2047 limits an encoded word to 75 characters, but this library does not split long input into multiple words.  `encode_q` and `encode_b` always return a single encoded word, even if it exceeds the limit.  If you need to emit headers that respect the 75-character bound, split the text yourself before calling the encoder.  The decoders accept arbitrarily long words because rejecting them would make the library unable to read headers produced by other tools.

## Design notes

The window stores values eagerly rather than keeping running aggregates. Running
sums drift with floating point over long streams, and recomputing from a small
buffer is cheap enough that the drift is not worth the speed.

