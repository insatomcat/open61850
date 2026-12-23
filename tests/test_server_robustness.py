# Copyright 2026 Florent Carli
# SPDX-License-Identifier: Apache-2.0

"""What a client, or the application, may write to the MMS server without harming it, and the edges of its reports
and commands (tests/test_server.py has the ordinary use)."""

from __future__ import annotations

import queue
import re
import socket
import threading
import time
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from conftest import DATA_DIR

from open61850.data import (
    ArrayData,
    BitStringData,
    BoolData,
    FloatData,
    IECData,
    IntData,
    OctetStringData,
    StructureData,
    TimestampData,
    UIntData,
    VisibleStringData,
)
from open61850.mms import (
    ControlError,
    MmsClient,
    MmsError,
    MmsReject,
    ObjectName,
    ServiceError,
    decode_report,
    operate,
    rcb,
)
from open61850.mms.association import AssociationParameters
from open61850.mms.control import Origin, oper_value
from open61850.server import IedModel, MmsServer

SCD = DATA_DIR / "goose_sv.scd.xml"
PROT = "IED01_Protection"
BRCB = ObjectName("LLN0$BR$brcbTrip01", PROT)
BLOCK = f"{PROT}/LLN0$BR$brcbTrip01"
TRIP = f"{PROT}/PTRC1.Tr.general[ST]"
MAG = "IED01MU/IMMXU1.A.phsA.cVal.mag.f[MX]"
CTRL = "IED01CTRL"
QUIET = rcb.RcbSettings(intg_pd_ms=0, general_interrogation=False)


@pytest.fixture
def model() -> IedModel:
    return IedModel.from_scl(SCD)


@pytest.fixture
def server(model: IedModel) -> Iterator[MmsServer]:
    with MmsServer(model, "127.0.0.1", 0) as srv:
        srv.start()
        yield srv


@pytest.fixture
def switches() -> Iterator[MmsServer]:
    with MmsServer(IedModel.from_scl(DATA_DIR / "controls.scd.xml"), "127.0.0.1", 0) as srv:
        srv.start()
        yield srv


def _connect(server: MmsServer, reports: queue.Queue | None = None, **kwargs) -> MmsClient:
    return MmsClient.connect("127.0.0.1", server.port, on_information_report=reports.put if reports is not None else None,
                             **kwargs)


def _taken(q: queue.Queue, wait: float = 0.2) -> list:
    time.sleep(wait)
    out = []
    while not q.empty():
        out.append(decode_report(q.get()))
    return out


def _error(client: MmsClient, name: str, value: IECData) -> int | None:
    (error,) = client.write_many([name], [value])
    return None if error is None else error.code


def _until(condition, timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while not condition():
        if time.monotonic() > deadline:
            return False
        time.sleep(0.01)
    return True


# --- values --------------------------------------------------------------------------


def test_a_negative_integrity_period_is_refused(server: MmsServer, model: IedModel) -> None:
    """It made the report thread loop for ever, the model's lock held."""
    with _connect(server) as client:
        for attribute in ("IntgPd", "BufTm"):
            assert _error(client, f"{BLOCK}${attribute}", IntData(-1)) == 7
        client.write(f"{BLOCK}$IntgPd", IntData(1000))  # an integer in range for an unsigned: taken


def test_the_shortest_integrity_period_leaves_the_server_working(server: MmsServer, model: IedModel) -> None:
    q: queue.Queue = queue.Queue()
    with _connect(server, q) as client:
        rcb.enable(client, BRCB, rcb.RcbSettings(intg_pd_ms=1, general_interrogation=False))
        start = time.monotonic()
        for i in range(20):
            model.set(MAG, float(i))
        assert time.monotonic() - start < 2
        reports = _taken(q, 0.3)
        assert 2 <= len(reports) <= 60  # 10 ms apart at least
        rcb.disable(client, BRCB)


def test_a_bit_string_with_impossible_unused_bits_is_refused(server: MmsServer) -> None:
    """It was kept, and no client could read the block any more: a read of it was rejected."""
    with _connect(server) as client:
        assert _error(client, f"{BLOCK}$OptFlds", UIntData(1)) == 7
        content = b"\x84\x03\x09\x00\x00"  # 9 unused bits
        name = ObjectName("LLN0$BR$brcbTrip01$OptFlds", PROT)
        from open61850.mms import pdu

        request = pdu.write_request([name], [BitStringData(b"\x00\x00", 6)]).replace(b"\x84\x03\x06\x00\x00", content)
        assert pdu.write_response(client.request(request).content)[0].code == 7
        assert isinstance(client.read(f"{PROT}/LLN0"), StructureData)


@pytest.mark.parametrize("reference, value", [
    (MAG, FloatData(1e39)),
    (f"{BLOCK}$ConfRev", UIntData(-5)),
    (f"{BLOCK}$ConfRev", UIntData(1 << 32)),
    (f"{BLOCK}$TimeOfEntry", datetime(1970, 1, 1, tzinfo=timezone.utc)),
    (f"{PROT}/LLN0$ST$Mod$stVal", 128),
    (f"{PROT}/PTRC1.Tr.q[ST]", BitStringData(b"", 3)),
])
def test_the_application_cannot_set_what_no_read_could_send(model: IedModel, reference: str, value: object) -> None:
    before = model.get(reference)
    with pytest.raises((TypeError, ValueError)):
        model.set(reference, value)
    assert model.get(reference) == before


def test_times_a_utc_time_cannot_write_are_refused() -> None:
    model = IedModel.from_scl(DATA_DIR / "controls.scd.xml")
    t = f"{CTRL}/CSWI1.Pos.t[ST]"
    model.set(t, datetime(2026, 1, 2, tzinfo=timezone.utc))
    for year in (1969, 2107):
        with pytest.raises(TypeError):
            model.set(t, datetime(year, 1, 1, tzinfo=timezone.utc))


def test_a_value_nested_without_end_is_rejected(server: MmsServer) -> None:
    from open61850 import ber
    from open61850.mms import pdu

    with _connect(server) as client:
        nested = b""
        for _ in range(3000):
            nested = ber.encode_tlv(0xA2, nested)
        request = pdu.write_request([ObjectName("LLN0", PROT)], [BoolData(True)])
        plain = b"\x83\x01\xff"
        assert request.endswith(b"\xa0\x03" + plain)
        outer = ber.decode_tlv(request).value
        body = ber.encode_tlv(0xA5, outer[:-5] + ber.encode_tlv(0xA0, nested))
        with pytest.raises(MmsReject):
            client.request(body)
        assert client.read(TRIP) == BoolData(False)  # the association goes on


# --- PDU size ---------------------------------------------------------------------------


def test_responses_stay_within_the_pdu_size(server: MmsServer, monkeypatch: pytest.MonkeyPatch) -> None:
    from open61850.mms import transport

    sizes: list[int] = []
    receive = transport.IsoConnection.recv

    def recv(self: transport.IsoConnection) -> bytes | None:
        data = receive(self)
        sizes.append(len(data or b""))
        return data

    with _connect(server, association=AssociationParameters(max_pdu_size=300)) as client:
        assert client.association is not None and client.association.max_pdu_size == 300
        monkeypatch.setattr(transport.IsoConnection, "recv", recv)
        for ask in (lambda: client.read(f"{PROT}/LLN0"), lambda: client.get_type(f"{PROT}/LLN0")):
            with pytest.raises(ServiceError) as refused:
                ask()
            assert refused.value.error_class == 4
        assert client.read(TRIP) == BoolData(False)
        assert max(sizes) <= 320  # the MMS PDU, in its session and presentation envelope


def test_a_report_larger_than_the_pdu_goes_in_segments(tmp_path: Path) -> None:
    text = SCD.read_text().replace(
        '<FCDA ldInst="PROT" lnClass="PTRC" lnInst="1" doName="Tr" daName="general" fc="ST"/>',
        '<FCDA ldInst="PROT" lnClass="PTRC" lnInst="1" doName="Tr" daName="general" fc="ST"/>' * 40)
    path = tmp_path / "large.scd.xml"
    path.write_text(text)
    model = IedModel.from_scl(path)
    count = len(model.data_sets[ObjectName("LLN0$DS_TRIP", PROT)])
    assert count >= 40
    q: queue.Queue = queue.Queue()
    with MmsServer(model, "127.0.0.1", 0) as server:
        server.start()
        with _connect(server, q, association=AssociationParameters(max_pdu_size=400)) as client:
            flags = rcb.OptFlds(sequence_number=True, reason_for_inclusion=True, data_reference=True, entry_id=True,
                                segmentation=True)
            rcb.enable(client, BRCB, rcb.RcbSettings(opt_flds=flags, intg_pd_ms=0))
            segments = _taken(q)
            assert len(segments) > 1
            assert {s.seq_num for s in segments} == {0} and len({s.entry_id for s in segments}) == 1
            assert [s.sub_seq_num for s in segments] == list(range(len(segments)))
            assert [s.more_segments_follow for s in segments] == [True] * (len(segments) - 1) + [False]
            entries = [e for s in segments for e in s.entries]
            assert [e.index for e in entries] == list(range(count))
            assert all(e.reason.general_interrogation for e in entries)
            assert entries[0].reference == f"{PROT}/PTRC1$ST$Tr$general"
        with _connect(server, q) as client:  # room for all of it: one report, without the segmentation fields
            rcb.enable(client, BRCB, rcb.RcbSettings(opt_flds=flags, intg_pd_ms=0))
            (whole,) = _taken(q)
            assert not whole.opt_flds.segmentation and whole.sub_seq_num is None and len(whole.entries) == count


# --- report control blocks -----------------------------------------------------------------


def test_a_new_data_set_empties_the_buffer_and_changes_conf_rev(server: MmsServer, model: IedModel) -> None:
    """The entries made with the former data set were sent as if they were the new one's."""
    q: queue.Queue = queue.Queue()
    with _connect(server, q) as client:
        rcb.enable(client, BRCB, QUIET)
        client.write(f"{BLOCK}$RptEna", BoolData(False))
        model.set(TRIP, True)
        model.set(TRIP, False)
        conf_rev = model.get(f"{BLOCK}$ConfRev").value
        assert _error(client, f"{BLOCK}$DatSet", VisibleStringData(f"{PROT}/LLN0$NoSuchSet")) == 11
        assert _error(client, f"{BLOCK}$DatSet", VisibleStringData(f"{PROT}/LLN0$DS_TRIP")) is None  # the same: nothing
        assert model.get(f"{BLOCK}$ConfRev").value == conf_rev and len(server.reports.controls[(PROT, BRCB.item)].buffer) == 2
        client.write(f"{BLOCK}$DatSet", VisibleStringData(""))
        client.write(f"{BLOCK}$DatSet", VisibleStringData(f"{PROT}/LLN0$DS_TRIP"))
        assert model.get(f"{BLOCK}$ConfRev").value == conf_rev + 2
        client.write(f"{BLOCK}$EntryID", OctetStringData(bytes(8)))
        client.write(f"{BLOCK}$RptEna", BoolData(True))
        assert _taken(q) == []
        assert _error(client, f"{BLOCK}$ConfRev", UIntData(1)) == 3
        rcb.disable(client, BRCB)


@pytest.mark.parametrize("attribute, value, purged", [
    ("TrgOps", BitStringData(b"\x40", 2), True), ("BufTm", UIntData(10), True), ("IntgPd", UIntData(5000), True),
    ("RptID", VisibleStringData("other"), True), ("OptFlds", BitStringData(b"\x40\x00", 6), False),
])
def test_a_configuration_change_empties_the_buffer(server: MmsServer, model: IedModel, attribute: str, value: IECData,
                                                   purged: bool) -> None:
    with _connect(server) as client:
        rcb.enable(client, BRCB, QUIET)
        client.write(f"{BLOCK}$RptEna", BoolData(False))
        model.set(TRIP, True)
        buffer = server.reports.controls[(PROT, BRCB.item)].buffer
        assert len(buffer) == 1
        client.write(f"{BLOCK}${attribute}", value)
        assert len(buffer) == (0 if purged else 1)


def test_an_scl_naming_a_data_set_it_lacks_gives_a_block_no_one_enables(tmp_path: Path) -> None:
    path = tmp_path / "dangling.scd.xml"
    path.write_text(re.sub(r'(<ReportControl [^>]*datSet=")DS_TRIP"', r'\1DS_GONE"', SCD.read_text()))
    with MmsServer(IedModel.from_scl(path), "127.0.0.1", 0) as server:
        server.start()
        with _connect(server) as client, pytest.raises(rcb.RcbError) as refused:
            rcb.enable(client, BRCB, QUIET)
        assert refused.value.attribute == "RptEna" and refused.value.cause.code == 11


def test_an_entry_id_from_before_a_restart_gets_the_whole_buffer(model: IedModel) -> None:
    """EntryIDs started at 1 again: the EntryID of a returning client hid what the new server had buffered."""
    q: queue.Queue = queue.Queue()
    with MmsServer(model, "127.0.0.1", 0) as server:
        server.start()
        with _connect(server, q) as client:
            rcb.enable(client, BRCB, rcb.RcbSettings(intg_pd_ms=0))
            for i in range(5):
                model.set(TRIP, i % 2 == 0)
            last = _taken(q)[-1].entry_id
    time.sleep(0.01)
    again = IedModel.from_scl(SCD)
    with MmsServer(again, "127.0.0.1", 0) as server:
        server.start()
        with _connect(server) as client:  # someone makes the block buffer
            rcb.enable(client, BRCB, QUIET)
            rcb.disable(client, BRCB)
        again.set(TRIP, True)
        again.set(TRIP, False)
        with _connect(server, q) as client:
            rcb.enable(client, BRCB, rcb.RcbSettings(intg_pd_ms=0, entry_id=last, general_interrogation=False))
            assert [r.entries[0].value for r in _taken(q)] == [BoolData(True), BoolData(False)]
            rcb.disable(client, BRCB)
            unknown = (1 << 60).to_bytes(8, "big")
            assert _error(client, f"{BLOCK}$EntryID", OctetStringData(unknown)) == 11
            # rcb.enable starts over with zeros: the whole buffer
            rcb.enable(client, BRCB, rcb.RcbSettings(intg_pd_ms=0, entry_id=unknown, general_interrogation=False))
            assert len(_taken(q)) == 2


def test_a_block_enabled_without_reservation_is_free_once_disabled(server: MmsServer) -> None:
    with _connect(server) as client, _connect(server) as other:
        client.write(f"{BLOCK}$RptEna", BoolData(True))
        assert _error(other, f"{BLOCK}$RptEna", BoolData(True)) == 2
        client.write(f"{BLOCK}$RptEna", BoolData(False))
        assert rcb.read_status(other, BRCB).free
        other.write(f"{BLOCK}$RptEna", BoolData(True))
        assert _error(client, f"{BLOCK}$ResvTms", IntData(0)) == 2
        rcb.disable(other, BRCB)


def test_a_negative_reservation_is_refused(server: MmsServer, model: IedModel) -> None:
    with _connect(server) as client:
        assert _error(client, f"{BLOCK}$ResvTms", IntData(-1)) == 11
    assert model.get(f"{BLOCK}$ResvTms") == IntData(0)


def test_sq_num_starts_again_at_each_enabling(server: MmsServer, model: IedModel) -> None:
    q: queue.Queue = queue.Queue()
    with _connect(server, q) as client:
        for _ in range(2):
            rcb.enable(client, BRCB, rcb.RcbSettings(intg_pd_ms=0))
            model.set(TRIP, not model.get(TRIP).value)
            assert [r.seq_num for r in _taken(q)] == [0, 1]
            rcb.disable(client, BRCB)


def test_a_data_update_is_reported_for_the_same_value(tmp_path: Path) -> None:
    path = tmp_path / "dupd.scd.xml"
    path.write_text(re.sub(r'(<DA name="general"[^>]*?)dchg="true"', r'\1dchg="1" dupd="1"', SCD.read_text()))
    model = IedModel.from_scl(path)
    seen: list = []
    model.add_listener(seen.append)
    q: queue.Queue = queue.Queue()
    with MmsServer(model, "127.0.0.1", 0) as server:
        server.start()
        with _connect(server, q) as client:
            trg = rcb.TrgOps(data_change=True, data_update=True)
            rcb.enable(client, BRCB, rcb.RcbSettings(trg_ops=trg, intg_pd_ms=0, general_interrogation=False))
            model.set(TRIP, True)
            model.set(TRIP, True)
            reports = _taken(q)
            assert [(r.entries[0].reason.data_change, r.entries[0].reason.data_update) for r in reports] == [
                (True, True), (False, True)]
            rcb.disable(client, BRCB)
            rcb.enable(client, BRCB, rcb.RcbSettings(trg_ops=rcb.TrgOps(data_change=True), intg_pd_ms=0,
                                                     general_interrogation=False))
            model.set(TRIP, True)
            assert _taken(q) == []
    assert len(seen) == 1  # the listeners of changes are told of changes


def test_reports_go_on_after_a_stop_and_a_start(model: IedModel) -> None:
    q: queue.Queue = queue.Queue()
    server = MmsServer(model, "127.0.0.1", 0)
    for _ in range(2):
        server.start()
        with _connect(server, q) as client:
            rcb.enable(client, BRCB, rcb.RcbSettings(intg_pd_ms=50, general_interrogation=False))
            assert any(r.entries[0].reason.integrity for r in _taken(q, 0.3))
        server.stop()
        assert not model._update_listeners and len(server.close_hooks) <= 2
    with pytest.raises(OSError), socket.create_connection(("127.0.0.1", server.port), timeout=1):
        pass


# --- connections --------------------------------------------------------------------------


def test_connections_beyond_the_bound_are_closed(model: IedModel) -> None:
    with MmsServer(model, "127.0.0.1", 0, max_connections=2) as server:
        server.start()
        with _connect(server), _connect(server):
            with pytest.raises(MmsError):
                _connect(server, timeout=2)
        assert _until(lambda: server._serving == 0)
        _connect(server).close()


def test_the_server_listens_on_ipv6(model: IedModel) -> None:
    try:
        with socket.socket(socket.AF_INET6) as probe:
            probe.bind(("::1", 0))
    except OSError:
        pytest.skip("no IPv6 loopback")
    with MmsServer(model, "::1", 0) as server:
        server.start()
        with MmsClient.connect("::1", server.port) as client:
            rcb.enable(client, BRCB, QUIET)
            assert client.read(f"{BLOCK}$RptEna") == BoolData(True)
            assert server.connections[0].address == "::1" == client.local_address


def test_a_truncated_connection_request_is_refused(server: MmsServer) -> None:
    from open61850.server import protocol

    a, b = socket.socketpair()
    with a, b:
        cr = bytes([9, 0xE0, 0, 0, 0, 1, 0, 0xC0, 1])  # the TPDU size, without its value
        a.sendall(b"\x03\x00" + (4 + len(cr)).to_bytes(2, "big") + cr)
        with pytest.raises(OSError, match="truncated"):
            protocol.accept_cotp(b)


# --- controls ---------------------------------------------------------------------------------


def test_an_oper_that_differs_from_its_selection_is_refused(switches: MmsServer) -> None:
    """The breaker selected to open was closed."""
    executed: list = []
    switches.controls.set_handler(f"{CTRL}/CSWI4.Pos", executed.append)
    pos = f"{CTRL}/CSWI4$CO$Pos"
    good = {"ctl_num": 1, "origin": Origin(2, b"a")}
    with _connect(switches) as client:
        for differs in ({**good, "ctl_num": 9}, {**good, "origin": Origin(3, b"a")}, {**good, "test": True},
                        {**good, "interlock_check": False}, {**good, "synchro_check": False}):
            client.write(f"{pos}$SBOw", oper_value(False, **good))
            assert _error(client, f"{pos}$Oper", oper_value(False, **differs)) == 3
            assert _error(client, f"{pos}$Oper", oper_value(False, **good)) == 3  # the selection has ended
        client.write(f"{pos}$SBOw", oper_value(False, **good))
        assert _error(client, f"{pos}$Oper", oper_value(True, **good)) == 3
        assert executed == []
        operate(client, f"{CTRL}/CSWI4.Pos", True)
        assert [c.ctl_val for c in executed] == [BoolData(True)]


def test_a_client_does_not_change_the_control_model(switches: MmsServer) -> None:
    ctl_model = f"{CTRL}/CSWI4$CF$Pos$ctlModel"
    with _connect(switches) as client:
        assert _error(client, ctl_model, IntData(1)) == 3
        group = client.read(f"{CTRL}/CSWI4$CF$Pos")
        client.write(f"{CTRL}/CSWI4$CF$Pos", group)  # as it is
        names = list(switches.model.node(f"{CTRL}/CSWI4$CF$Pos").children)
        group.members[names.index("ctlModel")] = IntData(1)
        assert _error(client, f"{CTRL}/CSWI4$CF$Pos", group) == 3
        assert client.read(ctl_model) == IntData(4)
        switches.model.set(ctl_model, 3)  # the application may
        operate(client, f"{CTRL}/CSWI4.Pos", True)


def test_a_malformed_command_is_refused_and_the_association_goes_on(switches: MmsServer) -> None:
    oper = oper_value(True)
    names = list(switches.model.node(f"{CTRL}/CSWI1$CO$Pos$Oper").children)
    oper.members[names.index("origin")] = IntData(2)
    with _connect(switches) as client:
        assert _error(client, f"{CTRL}/CSWI1$CO$Pos$Oper", oper) == 7
        assert _error(client, f"{CTRL}/CSWI1$CO$Pos$Oper", ArrayData(oper.members)) == 7
        operate(client, f"{CTRL}/CSWI1.Pos", True)


def test_a_slow_handler_holds_up_its_own_object_only(switches: MmsServer) -> None:
    entered, leave = threading.Event(), threading.Event()

    def slow(_command: object) -> None:
        entered.set()
        leave.wait(5)

    switches.controls.set_handler(f"{CTRL}/CSWI1.Pos", slow)
    with _connect(switches) as client, _connect(switches) as other:
        thread = threading.Thread(target=operate, args=(client, f"{CTRL}/CSWI1.Pos", True))
        thread.start()
        assert entered.wait(5)
        start = time.monotonic()
        operate(other, f"{CTRL}/CSWI2.Pos", True)
        with pytest.raises(ControlError) as refused:
            operate(other, f"{CTRL}/CSWI1.Pos", False)
        assert refused.value.last_appl_error.add_cause == 12  # command-already-in-execution
        assert time.monotonic() - start < 2
        leave.set()
        thread.join(5)
        switches.controls.set_handler(f"{CTRL}/CSWI1.Pos", lambda _c: None)
        operate(other, f"{CTRL}/CSWI1.Pos", False)


def test_a_command_finished_while_its_handler_runs_has_one_termination(switches: MmsServer) -> None:
    from open61850.server.control import IN_EXECUTION

    def quick(_command: object) -> int:  # the position is reached before the handler has returned
        assert switches.controls.finish(f"{CTRL}/CSWI3.Pos")
        return IN_EXECUTION

    switches.controls.set_handler(f"{CTRL}/CSWI3.Pos", quick)
    q: queue.Queue = queue.Queue()
    with _connect(switches, q) as client:
        assert operate(client, f"{CTRL}/CSWI3.Pos", True).terminated
        time.sleep(0.1)
        assert q.qsize() == 1 and not switches.controls.executing(f"{CTRL}/CSWI3.Pos")


# --- the model from SCL --------------------------------------------------------------------------


def test_addresses_of_goose_and_sv_blocks_come_from_the_communication_section(model: IedModel) -> None:
    goose = f"{PROT}/LLN0$GO$gcbTrip"
    assert model.get(f"{goose}$DstAddress") == StructureData([
        OctetStringData(bytes.fromhex("010ccd01002a")), UIntData(4), UIntData(0x64), UIntData(0x2A)])
    assert (model.get(f"{goose}$MinTime"), model.get(f"{goose}$MaxTime")) == (UIntData(4), UIntData(1000))
    sv = "IED01MU/LLN0$MS$msvcb01"
    assert model.get(f"{sv}$DstAddress").members[3] == UIntData(0x4000)
    assert model.get(f"{sv}$SmpMod") == IntData(1)


def test_scl_types_values_and_booleans(tmp_path: Path) -> None:
    text = SCD.read_text()
    text = text.replace('<BDA name="orCat" bType="Enum" type="OrCat"/>',
                        '<BDA name="orCat" bType="Enum" type="OrCat"/><BDA name="mac" bType="Octet6"/>'
                        '<BDA name="id" bType="Octet16"/><BDA name="log" bType="LogOptFlds"/>')
    text = text.replace('<DA name="angRef" bType="Enum" type="AngRef" fc="CF"/>',
                        '<DA name="angRef" bType="Enum" type="AngRef" fc="CF"/>'
                        '<DA name="since" bType="Timestamp" fc="CF"><Val>2026-01-02T03:04:05.5Z</Val></DA>'
                        '<DA name="key" bType="Octet64" fc="CF"><Val>AQID</Val></DA>'
                        '<DA name="tap" bType="Tcmd" fc="CF"><Val>higher</Val></DA>')
    text = re.sub(r'buffered="true"', 'buffered="1"', text)
    path = tmp_path / "types.scd.xml"
    path.write_text(text)
    model = IedModel.from_scl(path)
    assert model.get(f"{BLOCK}$RptEna") == BoolData(False)  # buffered="1": a BRCB
    when = datetime(2026, 1, 2, 3, 4, 5, 500_000, tzinfo=timezone.utc)
    assert model.get("IED01MU/IMMXU1.A.since[CF]") == TimestampData(when)
    assert model.get("IED01MU/IMMXU1.A.key[CF]") == OctetStringData(b"\x01\x02\x03")
    assert model.get("IED01MU/IMMXU1.A.tap[CF]") == BitStringData(b"\x80", 6)
    assert model.get(f"{PROT}/LLN0$CO$Mod$Oper$origin$mac") == OctetStringData(bytes(6))


def test_dai_of_an_array_element(tmp_path: Path) -> None:
    """The ``ix`` of an SDI names the element of the array."""
    text = SCD.read_text().replace(
        '<LN prefix="I" lnClass="MMXU" inst="1" lnType="MMXU_T"/>',
        '<LN prefix="I" lnClass="MMXU" inst="1" lnType="MMXU_T"><DOI name="A"><SDI name="phsA"><SDI name="hist" ix="2">'
        '<SDI name="mag"><DAI name="f"><Val>1.5</Val></DAI></SDI></SDI></SDI></DOI></LN>')
    path = tmp_path / "array.scd.xml"
    path.write_text(text)
    hist = IedModel.from_scl(path).get("IED01MU/IMMXU1.A.phsA.hist[MX]")
    assert isinstance(hist, ArrayData)
    values = [e.members[0].members[0].value for e in hist.elements]
    assert values == [0.0, 0.0, 1.5, 0.0]


def test_a_time_activated_command_beyond_the_termination_timeout(tmp_path: Path) -> None:
    """The client gave up after termination_timeout, and the command was executed later."""
    path = tmp_path / "timed.scd.xml"
    path.write_text((DATA_DIR / "controls.scd.xml").read_text().replace(
        '<BDA name="ctlVal" bType="BOOLEAN"/>\n      <BDA name="origin"',
        '<BDA name="ctlVal" bType="BOOLEAN"/>\n      <BDA name="operTm" bType="Timestamp"/>\n      <BDA name="origin"', 1))
    with MmsServer(IedModel.from_scl(path), "127.0.0.1", 0) as server:
        server.start()
        with _connect(server) as client:
            when = datetime.now(timezone.utc) + timedelta(seconds=1.2)
            assert operate(client, f"{CTRL}/CSWI3.Pos", True, oper_tm=when, termination_timeout=0.8).terminated


def test_a_file_that_is_not_scl_is_said_so(tmp_path, monkeypatch: pytest.MonkeyPatch, server: MmsServer,
                                           capsys: pytest.CaptureFixture[str]) -> None:
    from open61850.mms.__main__ import main
    from open61850.server.__main__ import main as serve

    bad = tmp_path / "bad.xml"
    bad.write_text("<not-scl/>")
    assert serve([str(bad)]) == 1
    assert "is not SCL" in capsys.readouterr().err
    monkeypatch.setattr("sys.argv", ["open61850-mms", f"127.0.0.1:{server.port}", "compare-scl", str(bad)])
    assert main() == 1
    assert "is not SCL" in capsys.readouterr().err
