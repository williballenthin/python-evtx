import struct
import datetime

import pytest

import Evtx.Evtx as evtx
import Evtx.Nodes as e_nodes
from Evtx.BinaryParser import parse_filetime

UNIX_EPOCH = 116444736000000000  # FILETIME ticks (100ns) at 1970-01-01


def utc(*args):
    return datetime.datetime(*args, tzinfo=datetime.timezone.utc)


@pytest.mark.parametrize(
    "qword, expected",
    [
        # 2024-01-17 21:20:00.1234567; float math gave .123455
        (133500000001234567, utc(2024, 1, 17, 21, 20, 0, 123457)),
        # 2027-04-18 01:06:08.5787291; float math gave .578730
        (134524839685787291, utc(2027, 4, 18, 1, 6, 8, 578729)),
        # 6 ticks = 0.6us rounds up to 1us; float math gave 0us
        (UNIX_EPOCH + 6, utc(1970, 1, 1, 0, 0, 0, 1)),
        # exact half rounds to even: 0.5us -> 0, 1.5us -> 2, 2.5us -> 2
        (UNIX_EPOCH + 5, utc(1970, 1, 1)),
        (UNIX_EPOCH + 15, utc(1970, 1, 1, 0, 0, 0, 2)),
        (UNIX_EPOCH + 25, utc(1970, 1, 1, 0, 0, 0, 2)),
        # 999999.5us rounds to even, 1000000us, which rolls over to the next second
        (UNIX_EPOCH + 9999995, utc(1970, 1, 1, 0, 0, 1)),
        (UNIX_EPOCH + 9999999, utc(1970, 1, 1, 0, 0, 1)),
    ],
)
def test_parse_filetime_rounds_half_even(qword, expected):
    assert parse_filetime(qword) == expected


def test_parse_filetime_zero_and_overflow_are_min():
    assert parse_filetime(0) == datetime.datetime.min
    assert parse_filetime(2**64 - 1) == datetime.datetime.min


def test_filetime_variant_string():
    data = struct.pack("<Q", 133500000001234567)
    node = e_nodes.get_variant_value(data, 0, None, None, 0x11, length=len(data))
    assert node.string() == "2024-01-17 21:20:00.123457+00:00"


def test_record_timestamp_security(security):
    # record 3 of security.evtx has FILETIME 131124751717596409 (.7596409 s); float math gave .759642
    fh = evtx.FileHeader(security, 0x0)
    record = [r for c in fh.chunks() for r in c.records() if r.record_num() == 3][0]
    assert record.timestamp() == utc(2016, 7, 8, 18, 12, 51, 759641)
