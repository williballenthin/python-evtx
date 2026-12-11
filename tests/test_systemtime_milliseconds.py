import struct

import Evtx.Nodes as e_nodes


def test_systemtime_milliseconds():
    # SYSTEMTIME: year, month, day of week, day, hour, minute, second, milliseconds
    data = struct.pack("<8H", 2020, 1, 4, 2, 3, 4, 5, 678)
    node = e_nodes.get_variant_value(data, 0, None, None, 0x12, length=len(data))
    assert node.systemtime().microsecond == 678000
    assert node.string() == "2020-01-02 03:04:05.678000"
