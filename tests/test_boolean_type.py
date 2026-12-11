import struct

import pytest

import Evtx.Nodes as e_nodes


@pytest.mark.parametrize("value,expected", [(0, "False"), (1, "True"), (2, "True"), (-1, "True"), (-(2**31), "True")])
def test_boolean_nonzero_is_true(value, expected):
    # a Windows BOOL is true for any non-zero value, including negative ones
    data = struct.pack("<i", value)
    node = e_nodes.get_variant_value(data, 0, None, None, 0x0D, length=len(data))
    assert node.string() == expected
