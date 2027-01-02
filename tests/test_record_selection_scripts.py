import os
import sys

import pytest
import lxml.etree

import Evtx.Evtx as evtx
from evtx_scripts import evtx_dates, evtx_filter_records, evtx_eid_record_numbers

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"


@pytest.fixture
def log_path(data_path):
    return os.path.join(data_path, "issue_39.evtx")


def run(monkeypatch, capsys, script, *args):
    monkeypatch.setattr(sys, "argv", [script.__name__, *args])
    script.main()
    return capsys.readouterr().out


def record_nums(out):
    """
    parse the printed events, and return their record numbers.
    """
    doc = lxml.etree.fromstring("<Events>" + out + "</Events>")
    return [int(event.findtext(f"{NS}System/{NS}EventRecordID")) for event in doc]


def expected_nums(path, predicate):
    with evtx.Evtx(path) as log:
        return [record.record_num() for record in log.records() if predicate(record)]


def has_eid(eid):
    return lambda record: record.lxml().findtext(f"{NS}System/{NS}EventID") == str(eid)


def test_filter_records(monkeypatch, capsys, log_path):
    """
    regression test demonstrating issue 54.
    """
    out = run(monkeypatch, capsys, evtx_filter_records, log_path, "2024")
    nums = record_nums(out)
    assert nums[:2] == [1, 8]
    assert nums == expected_nums(log_path, has_eid(2024))


def test_eid_record_numbers(monkeypatch, capsys, log_path):
    out = run(monkeypatch, capsys, evtx_eid_record_numbers, log_path, "2024")
    nums = [int(line) for line in out.splitlines()]
    assert nums[:2] == [1, 8]
    assert nums == expected_nums(log_path, has_eid(2024))


@pytest.mark.parametrize(
    "args,expected",
    [
        # record 2 is at 11:08:06.661888 and record 8 at 11:08:52.491901, both UTC
        (["2016-07-01 11:08:06.661888", "-e", "2016-07-01 11:08:07"], [2, 3, 4]),
        (["2016-07-01 11:08:10", "-e", "2016-07-01 11:09:00"], [8]),
        (["2016-07-01 13:08:10+02:00", "-e", "2016-07-01 13:09:00+02:00"], [8]),
        # without an end, everything up to now
        (["2017-06-19 15:16:01"], [393, 394]),
    ],
)
def test_dates(monkeypatch, capsys, log_path, args, expected):
    out = run(monkeypatch, capsys, evtx_dates, log_path, *args)
    assert record_nums(out) == expected
