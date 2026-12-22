import struct

import Evtx.Nodes as e_nodes


def _wstring_node(text):
    data = text.encode("utf-16le")
    return e_nodes.get_variant_value(data, 0, None, None, 0x01, length=len(data))


def test_wstring_truncates_at_first_nul():
    # Windows returns the value up to the first NUL (Kernel-PnP event 225)
    node = _wstring_node("C:\\wmiprvse.exe\x00-Embedding")
    assert node.string() == "C:\\wmiprvse.exe"


def test_wstring_strips_trailing_nuls():
    assert _wstring_node("abc\x00\x00").string() == "abc"


def test_wstring_embedded_nul_in_committed_evtx():
    # tests/data/wstring_embedded_nul.evtx is issue_38.evtx with the Channel value
    # "Security" patched to "Secu\x00ity" (same length) and the chunk CRC32s
    # recomputed, so other EVTX parsers can be run on it for cross validation.
    # Windows (and other parsers) report the value up to the first NUL: "Secu".
    import os

    from Evtx.Evtx import Evtx

    path = os.path.join(os.path.dirname(__file__), "data", "wstring_embedded_nul.evtx")
    with Evtx(path) as log:
        record = next(log.records())
        assert "<Channel>Secu</Channel>" in record.xml()
