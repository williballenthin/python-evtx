import os
import sys

import pytest

from evtx_scripts import evtx_dump


@pytest.mark.parametrize(
    "filename, total, bad",
    [
        # issue 37: invalid ASCII in all records but the first
        ("dns_log_malformed.evtx", 5, [2, 3, 4, 5]),
        # issue 43: an unpaired UTF-16 surrogate, with 1222 good records after it
        ("issue_43.evtx", 1730, [508]),
    ],
)
def test_dump_continues_after_bad_record(data_path, monkeypatch, capsys, filename, total, bad):
    monkeypatch.setattr(sys, "argv", ["evtx_dump", os.path.join(data_path, filename)])

    with pytest.raises(SystemExit) as exit_info:
        evtx_dump.main()

    out, err = capsys.readouterr()
    assert exit_info.value.code == 1
    assert out.count("<Event ") == total - len(bad)
    assert out.endswith("</Events>\n")
    assert [line.split(":")[1] for line in err.splitlines()] == [f" record {num}" for num in bad]
