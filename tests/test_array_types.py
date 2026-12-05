import struct

import pytest

import Evtx.Nodes as e_nodes


def value(type_, data, length=None):
    return e_nodes.get_variant_value(data, 0, None, None, type_, length=len(data) if length is None else length)


def test_unsigned_qword_array():
    node = value(0x8A, struct.pack("<3Q", 1, 2, 2**64 - 1))
    assert node.string() == "<string>1</string>\n<string>2</string>\n<string>18446744073709551615</string>\n"
    assert node.length() == 24


def test_other_fixed_width_arrays():
    assert value(0x84, bytes([0xFF, 0x01])).string() == "<string>255</string>\n<string>1</string>\n"
    assert value(0x83, bytes([0xFF, 0x01])).string() == "<string>-1</string>\n<string>1</string>\n"
    assert value(0x88, struct.pack("<2I", 9, 10)).string() == "<string>9</string>\n<string>10</string>\n"
    assert value(0x95, struct.pack("<Q", 0x0706050403020100)).string() == "<string>0x0706050403020100</string>\n"


def test_empty_array():
    assert value(0x8A, b"").string() == ""


def test_partial_element_raises():
    with pytest.raises(e_nodes.ParseException):
        value(0x8A, bytes(12))


def test_unknown_type_raises_not_implemented():
    with pytest.raises(NotImplementedError):
        value(0x93, bytes(8))


def wstrings(*strings):
    return b"".join(s.encode("utf-16-le") + b"\x00\x00" for s in strings)


def test_wstring_array():
    node = value(0x81, wstrings("a", "", "bc"))
    assert node.string() == "<string>a</string>\n<string></string>\n<string>bc</string>\n"


def test_wstring_array_leading_empty_strings():
    node = value(0x81, wstrings("", "", "a"))
    assert node.string() == "<string></string>\n<string></string>\n<string>a</string>\n"


def test_wstring_array_chars_with_zero_low_byte():
    # U+4E00 and U+3000 are stored as 00 4E and 00 30, so their first byte is NUL
    node = value(0x81, wstrings("\u4e00", "a\u4e00b", "\u3000x"))
    assert node.string() == "<string>\u4e00</string>\n<string>a\u4e00b</string>\n<string>\u3000x</string>\n"


def test_wstring_array_chars_with_newline_high_byte():
    # U+0A95 is stored as 95 0A, so its second byte is a newline
    node = value(0x81, wstrings("\u0a95\u0ab0", "b"))
    assert node.string() == "<string>\u0a95\u0ab0</string>\n<string>b</string>\n"


def test_wstring_array_odd_length_raises():
    with pytest.raises(e_nodes.ParseException):
        value(0x81, wstrings("a") + b"x").string()
