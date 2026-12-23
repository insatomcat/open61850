# Copyright 2026 Florent Carli
# SPDX-License-Identifier: Apache-2.0

"""The examples start, and the one that needs no network runs on a file.

tests/test_interop_libiec61850.py runs the others against libiec61850.
"""

from __future__ import annotations

import json
import os
import runpy
import subprocess
import sys
import time

import pytest
from conftest import DATA_DIR, ROOT

EXAMPLES = sorted((ROOT / "examples").glob("*.py"))
ENV = {**os.environ, "PYTHONPATH": str(ROOT / "src")}


def test_there_are_examples() -> None:
    assert len(EXAMPLES) >= 7


@pytest.mark.parametrize("example", EXAMPLES, ids=lambda p: p.name)
def test_example_help(example) -> None:
    run = subprocess.run([sys.executable, str(example), "--help"], capture_output=True, text=True, env=ENV)
    assert run.returncode == 0, run.stderr
    assert run.stdout.startswith("usage:")


def test_supervise_bus_on_a_file(tmp_path) -> None:
    capture = tmp_path / "bus.pcapng"
    capture.write_bytes(bytes.fromhex(json.loads((DATA_DIR / "editcap_pcapng.json").read_text())["ns"]))
    run = subprocess.run([sys.executable, str(ROOT / "examples" / "supervise_bus.py"), str(capture)],
                         capture_output=True, text=True, env=ENV, check=True)
    assert run.stdout.splitlines()[-1] == "frames: 1 goose, 5 sv"


def test_goose_trip_publishes_the_types_of_the_scl(monkeypatch: pytest.MonkeyPatch, capsys) -> None:
    """Every member went out as a BOOLEAN, the qualities too: no subscriber could take the message."""
    from open61850 import goose, goose_publisher
    from open61850.data import BitStringData, BoolData, StructureData

    sent: list[bytes] = []

    class OffLine(goose_publisher.GoosePublisher):
        def __init__(self, iface, control, values) -> None:
            super().__init__(iface, control, values, send=sent.append)

    monkeypatch.setattr(goose_publisher, "GoosePublisher", OffLine)
    monkeypatch.setattr(time, "sleep", lambda _s, wait=time.sleep: wait(0.05))
    monkeypatch.setattr(sys, "argv", ["goose_trip.py", "unused", str(DATA_DIR / "goose_sv.scd.xml"), "gcbTrip",
                                      "02:00:00:00:00:01"])
    runpy.run_path(str(ROOT / "examples" / "goose_trip.py"), run_name="__main__")
    pdus = [goose.decode_goose_frame(frame)[1] for frame in sent]
    states = {p.st_num: p.all_data for p in pdus}
    assert states[1][0] == BoolData(False) and states[2][0] == BoolData(True)
    current = states[1][1]
    assert isinstance(current, StructureData) and current.members[1] == BitStringData(b"\x00\x00", 3)
    assert states[2][1] == current
    assert "trip sent (IED01_Protection/PTRC1$ST$Tr$general)" in capsys.readouterr().out
