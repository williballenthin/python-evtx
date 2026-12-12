import pathlib

import pytest

import Evtx.Evtx as evtx
import Evtx.Views as e_views

lxml = pytest.importorskip("lxml.etree")

EVENT_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"


def patch_utf16(data, old, new, start=0):
    """replace the first UTF-16LE occurrence of `old` (after `start`) with `new`, which must have the same length."""
    assert len(old) == len(new)
    old = old.encode("utf-16-le")
    offset = data.find(old, start)
    assert offset != -1
    data[offset : offset + len(old)] = new.encode("utf-16-le")


def first_record_xml(path):
    with evtx.Evtx(path) as log:
        return next(log.records()).xml()


def test_attribute_value_with_double_quote(data_path, tmp_path):
    """
    a double quote in an attribute value must not end the attribute in the rendered XML.
    """
    data = bytearray(pathlib.Path(data_path, "system.evtx").read_bytes())
    patch_utf16(data, "Microsoft-Windows-Eventlog", 'X" Forged="1" Name="Spoof"')

    path = tmp_path / "quote.evtx"
    path.write_bytes(bytes(data))

    xml = first_record_xml(str(path))
    root = lxml.fromstring(xml)
    provider = root.find(EVENT_NS + "System/" + EVENT_NS + "Provider")
    assert provider.get("Name") == 'X" Forged="1" Name="Spoof"'
    assert provider.get("Forged") is None


def test_tag_name_must_be_a_valid_name(data_path, tmp_path):
    """
    an element name that only starts like a valid name must be rejected, not rendered as markup.
    """
    data = bytearray(pathlib.Path(data_path, "system.evtx").read_bytes())
    # 0x1000 skips the file header, so this patches the name in the first chunk's string table.
    patch_utf16(data, "Channel", 'C a="1"', start=0x1000)

    path = tmp_path / "name.evtx"
    path.write_bytes(bytes(data))

    with pytest.raises(RuntimeError, match="invalid xml name"):
        first_record_xml(str(path))


@pytest.mark.parametrize("name", ["Event", "xmlns", "xmlns:auto-ns3", "Data", "_a.b-c", "Ünïcode"])
def test_validate_name_accepts_valid_names(name):
    assert e_views.validate_name(name) == name


@pytest.mark.parametrize("name", ["", "1abc", "a b", "a>", 'a="1"', "a/", "a\n"])
def test_validate_name_rejects_invalid_names(name):
    with pytest.raises(RuntimeError):
        e_views.validate_name(name)
