import unittest

from rfc_2047_encoded_word_tools import (
    CharsetError,
    DecodeError,
    decode_header,
    decode_word,
    encode_b,
    encode_q,
    encode_word,
)


class EncodeQTests(unittest.TestCase):
    def test_ascii_round_trip(self):
        self.assertEqual(encode_q("hello world", "us-ascii"), "=?us-ascii?Q?hello_world?=")

    def test_specials_are_escaped(self):
        self.assertEqual(encode_q("a=b?c_d", "us-ascii"), "=?us-ascii?Q?a=3Db=3Fc=5Fd?=")

    def test_utf8_multibyte(self):
        self.assertEqual(encode_q("\u00e9", "utf-8"), "=?utf-8?Q?=C3=A9?=")

    def test_unknown_charset_raises(self):
        with self.assertRaises(CharsetError):
            encode_q("x", "no-such-charset")


class EncodeBTests(unittest.TestCase):
    def test_ascii(self):
        self.assertEqual(encode_b("hello", "us-ascii"), "=?us-ascii?B?aGVsbG8=?=")

    def test_utf8_multibyte(self):
        self.assertEqual(encode_b("\u00e9", "utf-8"), "=?utf-8?B?w6k=?=")

    def test_unknown_charset_raises(self):
        with self.assertRaises(CharsetError):
            encode_b("x", "no-such-charset")


class EncodeWordTests(unittest.TestCase):
    def test_default_is_q(self):
        self.assertEqual(encode_word("a b"), "=?utf-8?Q?a_b?=")

    def test_explicit_b(self):
        self.assertEqual(encode_word("a b", encoding="b"), "=?utf-8?B?YSBi?=")

    def test_bad_encoding_raises(self):
        with self.assertRaises(ValueError):
            encode_word("x", encoding="X")


class DecodeWordTests(unittest.TestCase):
    def test_q_space_underscore(self):
        self.assertEqual(decode_word("=?us-ascii?Q?hello_world?="), "hello world")

    def test_q_hex_escape(self):
        self.assertEqual(decode_word("=?utf-8?Q?=C3=A9?="), "\u00e9")

    def test_b_base64(self):
        self.assertEqual(decode_word("=?utf-8?B?w6k=?="), "\u00e9")

    def test_case_insensitive_encoding_letter(self):
        self.assertEqual(decode_word("=?us-ascii?q?hi?="), "hi")

    def test_unknown_charset_raises(self):
        with self.assertRaises(CharsetError):
            decode_word("=?no-such-charset?Q?hi?=")

    def test_bad_q_escape_raises(self):
        with self.assertRaises(DecodeError):
            decode_word("=?us-ascii?Q?=ZZ?=")

    def test_truncated_q_escape_raises(self):
        with self.assertRaises(DecodeError):
            decode_word("=?us-ascii?Q?=A?=")

    def test_non_ascii_literal_in_q_raises(self):
        with self.assertRaises(DecodeError):
            decode_word("=?us-ascii?Q?\u00e9?=")

    def test_bad_base64_raises(self):
        with self.assertRaises(DecodeError):
            decode_word("=?us-ascii?B?***?=")

    def test_bad_utf8_raises(self):
        with self.assertRaises(DecodeError):
            decode_word("=?utf-8?B?////?=")

    def test_not_an_encoded_word_raises(self):
        with self.assertRaises(DecodeError):
            decode_word("hello")


class DecodeHeaderTests(unittest.TestCase):
    def test_plain_text_unchanged(self):
        self.assertEqual(decode_header("hello world"), "hello world")

    def test_single_encoded_word(self):
        self.assertEqual(decode_header("=?utf-8?Q?hello_world?="), "hello world")

    def test_adjacent_encoded_words_drop_space(self):
        value = "=?utf-8?Q?hello?= =?utf-8?Q?world?="
        self.assertEqual(decode_header(value), "helloworld")

    def test_encoded_word_with_surrounding_text_keeps_space(self):
        value = "pre =?utf-8?Q?mid?= post"
        self.assertEqual(decode_header(value), "pre mid post")

    def test_b_encoding_in_header(self):
        value = "=?utf-8?B?w6k=?="
        self.assertEqual(decode_header(value), "\u00e9")

    def test_mixed_encodings(self):
        value = "=?us-ascii?Q?hello?= =?utf-8?B?w6k=?="
        self.assertEqual(decode_header(value), "hello\u00e9")

    def test_empty_string(self):
        self.assertEqual(decode_header(""), "")

    def test_invalid_encoded_word_raises(self):
        with self.assertRaises(DecodeError):
            decode_header("=?us-ascii?Q?=ZZ?=")


if __name__ == "__main__":
    unittest.main()
