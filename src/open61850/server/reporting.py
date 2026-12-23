# Copyright 2026 Florent Carli
# SPDX-License-Identifier: Apache-2.0

"""Reports of the MMS server (IEC 61850-7-2 clause 17, IEC 61850-8-1 clause 17).

A :class:`ReportEngine` attached to an :class:`~.server.MmsServer` makes its
report control blocks work:

- writes to a block's attributes go through it: reservation (Resv of a
  URCB, ResvTms and Owner of a BRCB; a block reserved or enabled by another
  client refuses with temporarily-unavailable; one enabled without ResvTms
  is free again once disabled), no configuration change while enabled,
  RptEna, GI (a general-interrogation report, then GI goes back to FALSE),
  PurgeBuf;
- a change of RptID, DatSet, BufTm, TrgOps or IntgPd empties the BRCB's
  buffer, whose entries were made under the former one, and a change of
  DatSet adds one to ConfRev; a DatSet the model does not have is refused
  (object-value-invalid), an empty one reports nothing;
- value changes of the model (:meth:`~.model.IedModel.set`) become entries
  when a data set member covers the changed attribute and TrgOps asks for
  the reason (dchg, qchg, dupd of the attribute's SCL trigger options, dupd
  for a value written again too); BufTm gathers the entries of that many
  milliseconds into one report;
- IntgPd sends integrity reports, :data:`MIN_INTEGRITY_S` apart at least; a
  BRCB keeps its entries in a buffer (EntryID, BufOvfl) that an enabling
  client receives from the entry after
  EntryID (all of it when EntryID is zero); EntryID and TimeOfEntry name
  the last entry sent, so a client that enables the block again without
  writing EntryID gets what was buffered since; BufOvfl is TRUE in the first
  report after the full buffer dropped an entry no client had been sent.
  EntryIDs count from the clock at the start: one from before a restart of
  the server stands before every entry of the buffer, one greater than the
  last given is refused (object-value-invalid);
- an entry larger than the PDU agreed with the client goes in several
  reports with the same SqNum, SubSeqNum counting them and
  MoreSegmentsFollow FALSE in the last; OptFlds' segmentation bit is set in
  those reports alone;
- the buffer is bounded twice, the oldest entries dropped first: at most
  :data:`BUFFER_ENTRIES` entries, and at most the server's
  ``report_buffer_bytes`` of memory (:data:`BUFFER_BYTES` unless it says),
  or its share of the server's ``report_memory``, which all BRCBs share
  equally; the newest entry is always kept. An entry is encoded once, when
  it is made, and buffered as one bytes object (its EntryID, time, members,
  values and reasons), counted as the allocator rounds it: the bound is
  the memory the buffer takes, and the garbage collector has nothing to
  walk in it whatever the number of blocks. The memory of all the buffers
  is thus bounded from the start (:attr:`ReportEngine.buffer_budget`),
  whatever the clients do. On a protection relay's data sets (6 to 35
  members) an entry takes 438 bytes and counts 446; an entry of five
  objects took 706 and counted the 356 of its values and reasons, so
  that a server whose clients enabled one block after another could go
  past the memory it was given;
- when a client goes, its blocks are disabled; a BRCB stays reserved for
  ResvTms seconds, then ResvTms goes back to 0 and the block is free.

Reports are informationReports on ``RPT``: RptID, OptFlds, then the
optional fields OptFlds asks for, the inclusion bit string, the data
references, the values and the reason codes (8-1 table 60).
"""

from __future__ import annotations

import collections
import dataclasses
import functools
import heapq
import ipaddress
import itertools
import struct
import sys
import threading
import time
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional, Union

from .. import ber
from ..data import (
    BitStringData,
    BoolData,
    IECData,
    IntData,
    OctetStringData,
    RawData,
    UIntData,
    VisibleStringData,
    encode_binary_time,
    encode_data,
)
from ..mms.pdu import ObjectName
from ..mms.report import OptFlds, ReasonCode, TrgOps, bitstring_of
from . import protocol
from .model import (
    ACCESS_OBJECT_ACCESS_DENIED,
    ACCESS_OBJECT_INVALIDATED,
    ACCESS_OBJECT_NON_EXISTENT,
    ACCESS_OBJECT_VALUE_INVALID,
    ACCESS_TEMPORARILY_UNAVAILABLE,
    ACCESS_TYPE_INCONSISTENT,
    IedModel,
    Node,
    _fits,
)

__all__ = ["ReportEngine", "ReportControl", "BUFFER_ENTRIES", "BUFFER_BYTES", "MIN_INTEGRITY_S"]

BUFFER_ENTRIES = 1000  # entries a BRCB keeps
BUFFER_BYTES = 256 * 1024  # the memory a BRCB's buffer takes, unless the server says
_HEADER = struct.Struct(">Q6sHI")  # a buffered entry: EntryID, TimeOfEntry, members included, length of their values
MIN_INTEGRITY_S = 0.01  # integrity reports of a block are at least this far apart, whatever its IntgPd
_CONFIG = {"RptID", "DatSet", "OptFlds", "BufTm", "TrgOps", "IntgPd"}
_PURGING = _CONFIG - {"OptFlds"}  # a change of one empties a BRCB's buffer (7-2: its entries were made under the old one)
_REPORT_ROOM = 64  # octets around a report's access results: the PDU, the informationReport, the name RPT


@dataclass
class _Gathered:
    """The changes BufTm gathers, until they make an entry."""

    reasons: dict[int, ReasonCode] = field(default_factory=dict)  # member index -> reason
    values: dict[int, Union[IECData, int]] = field(default_factory=dict)  # an int: a DataAccessError code


@dataclass(slots=True)
class _Entry:
    """An entry as it will be sent: its members' values and reasons encoded once, in the members' order."""

    entry_id: int
    time: bytes  # TimeOfEntry, a BinaryTime
    indexes: tuple[int, ...]  # the members included
    values: bytes  # their access results
    reasons: bytes  # their reason codes

    def pack(self) -> bytes:
        """The entry as the buffer keeps it: one object."""
        count = len(self.indexes)
        return (_HEADER.pack(self.entry_id, self.time, count, len(self.values))
                + struct.pack(f">{count}H", *self.indexes) + self.values + self.reasons)

    @classmethod
    def unpack(cls, packed: bytes) -> _Entry:
        entry_id, time_, count, length = _HEADER.unpack_from(packed)
        start = _HEADER.size + 2 * count
        indexes = struct.unpack_from(f">{count}H", packed, _HEADER.size)
        return cls(entry_id, time_, indexes, packed[start:start + length], packed[start + length:])


def _entry_id(packed: bytes) -> int:
    return int.from_bytes(packed[:8], "big")


def _memory(packed: bytes) -> int:
    """The memory a buffered entry takes: the object, in the allocator's 16-byte steps, and its place in the deque."""
    return ((sys.getsizeof(packed) + 15) & ~15) + 8


class ReportControl:
    """One report control block instance (``LN$BR$name01``)."""

    def __init__(self, engine: ReportEngine, domain: str, node: Node) -> None:
        self.engine = engine
        self.domain = domain
        self.node = node
        self.buffered = node.fc == "BR"
        self.owner: object = None  # the ServerConnection that reserved or enabled it
        self.owner_address: Optional[str] = None
        self.reserved_until: Optional[float] = None  # a BRCB kept after its client left
        self.pending: Optional[_Gathered] = None  # gathered for BufTm
        self.buffer: collections.deque[bytes] = collections.deque()  # packed entries (_Entry.pack)
        self.buffer_bytes = 0  # the memory the buffer's entries take
        self.max_entries, self.max_bytes = BUFFER_ENTRIES, engine.buffer_bytes
        self.overflowed = False  # the buffer dropped an entry no client had been sent
        self.sent = 0  # EntryID of the last entry sent to a client
        # EntryIDs count from the clock (ms since 1970), so that they go on growing when the server restarts: the
        # EntryID of a client that comes back stands before the new entries, which it is then sent.
        self.next_entry = int(time.time() * 1000)
        self.integrity_due: Optional[float] = None
        self.ever_enabled = False  # a BRCB buffers from its first enabling on

    # --- attributes --------------------------------------------------------------

    def attr(self, name: str) -> Optional[IECData]:
        child = self.node.child(name) or (self.node.child("TimeofEntry") if name == "TimeOfEntry" else None)
        return None if child is None else child.data()

    def set_attr(self, name: str, value: IECData) -> None:
        child = self.node.child(name) or (self.node.child("TimeofEntry") if name == "TimeOfEntry" else None)
        if child is not None:
            child.assign(value)
            if name == "DatSet":
                self.engine._index = None

    @property
    def enabled(self) -> bool:
        value = self.attr("RptEna")
        return isinstance(value, BoolData) and value.value

    def members(self) -> list[ObjectName]:
        dat_set = self.attr("DatSet")
        if not isinstance(dat_set, VisibleStringData) or "/" not in dat_set.value:
            return []
        domain, item = dat_set.value.split("/", 1)
        return self.engine.model.data_sets.get(ObjectName(item, domain), [])

    def knows_data_set(self, reference: str) -> bool:
        """Whether a DatSet names a data set of the model, or none (empty)."""
        domain, slash, item = reference.partition("/")
        return not reference or (bool(slash) and ObjectName(item, domain) in self.engine.model.data_sets)

    def trg_ops(self) -> TrgOps:
        value = self.attr("TrgOps")
        return TrgOps.from_bitstring(value) if isinstance(value, BitStringData) else TrgOps()

    def opt_flds(self) -> OptFlds:
        value = self.attr("OptFlds")
        return OptFlds.from_bitstring(value) if isinstance(value, BitStringData) else OptFlds()

    def _uint(self, name: str) -> int:
        value = self.attr(name)
        return value.value if isinstance(value, (UIntData, IntData)) else 0

    # --- buffer ------------------------------------------------------------------

    def keep(self, entry: _Entry) -> None:
        """``entry`` buffered, the oldest dropped beyond the bounds; one never sent sets BufOvfl."""
        packed = entry.pack()
        self.buffer.append(packed)
        self.buffer_bytes += _memory(packed)
        while len(self.buffer) > 1 and (len(self.buffer) > self.max_entries or self.buffer_bytes > self.max_bytes):
            dropped = self.buffer.popleft()
            self.buffer_bytes -= _memory(dropped)
            if _entry_id(dropped) > self.sent:
                self.overflowed = True

    def purge(self) -> None:
        self.buffer.clear()
        self.buffer_bytes = 0
        self.overflowed = False

    # --- reservation -------------------------------------------------------------

    def held_by_other(self, connection: object) -> bool:
        if self.owner is not None:
            return self.owner is not connection
        if self.reserved_until is not None and time.monotonic() < self.reserved_until:
            return getattr(connection, "address", None) != self.owner_address
        return False

    def take(self, connection: object) -> None:
        self.owner = connection
        self.reserved_until = None
        self.owner_address = getattr(connection, "address", None)
        if self.node.child("Owner") is not None:
            self.set_attr("Owner", OctetStringData(_address_bytes(self.owner_address)))
        if not self.buffered:
            self.set_attr("Resv", BoolData(True))

    def release(self, keep_seconds: float = 0.0) -> None:
        self.owner = None
        if keep_seconds > 0:
            self.reserved_until = time.monotonic() + keep_seconds
            return
        self.reserved_until = None
        self.owner_address = None
        if self.node.child("Owner") is not None:
            self.set_attr("Owner", OctetStringData(b""))
        if not self.buffered:
            self.set_attr("Resv", BoolData(False))


def _address_bytes(address: Optional[str]) -> bytes:
    try:
        return ipaddress.ip_address(address or "").packed
    except ValueError:
        return b""


class ReportEngine:
    """The report control blocks of a server's model, driven by writes, changes and time."""

    def __init__(self, server: object) -> None:
        from .server import MmsServer

        assert isinstance(server, MmsServer)
        self.server = server
        self.model: IedModel = server.model
        self.buffer_bytes: int = server.report_buffer_bytes
        self.controls: dict[tuple[str, str], ReportControl] = {}  # (domain, item) -> block
        for domain, lns in self.model.logical_devices.items():
            for ln in lns.values():
                for fc in ("BR", "RP"):
                    fc_node = ln.child(fc)
                    for block in (fc_node.children.values() if fc_node is not None else ()):
                        self.controls[(domain, block.item)] = ReportControl(self, domain, block)
        buffered = [rcb for rcb in self.controls.values() if rcb.buffered]
        if server.report_memory is not None and buffered:
            self.buffer_bytes = server.report_memory // len(buffered)
            for rcb in buffered:
                rcb.max_bytes = self.buffer_bytes
        # each data set member's blocks and places in their data sets, by (domain, item): what a change reaches
        self._index: Optional[dict[tuple[str, str], list[tuple[ReportControl, int]]]] = None
        self._roots: dict[int, tuple[Node, str]] = {}  # a logical node's domain, by the node's id
        self._lock = threading.RLock()
        self._timers: list[tuple[float, int, Callable[[], None]]] = []
        self._counter = itertools.count()
        self._wake = threading.Condition(self._lock)
        self._stopped = True
        self._thread: Optional[threading.Thread] = None
        self.start()

    def start(self) -> None:
        """Take the server's writes and the model's changes, and run the timers; after :meth:`stop`, with the blocks
        and buffers as they were left."""
        with self._lock:
            if not self._stopped:
                return
            self._stopped = False
            self.server.write_hooks.append(self._on_write)
            self.server.close_hooks.append(self._on_close)
            self.model.add_update_listener(self._on_change)
            self._thread = threading.Thread(target=self._run, name="mms-reports", daemon=True)
            self._thread.start()

    @property
    def buffer_budget(self) -> int:
        """The memory all the BRCB buffers may take together (each keeps at least its newest entry)."""
        return sum(rcb.max_bytes for rcb in self.controls.values() if rcb.buffered)

    def stop(self) -> None:
        with self._lock:
            if self._stopped:
                return
            self._stopped = True
            self._wake.notify()
            self.server.write_hooks.remove(self._on_write)
            self.server.close_hooks.remove(self._on_close)
            self.model.remove_update_listener(self._on_change)
        if self._thread is not None and self._thread is not threading.current_thread():
            self._thread.join(timeout=5)

    # --- scheduling ----------------------------------------------------------------

    def _at(self, due: float, action: Callable[[], None]) -> None:
        heapq.heappush(self._timers, (due, next(self._counter), action))
        self._wake.notify()

    def _run(self) -> None:
        me = threading.current_thread()
        while True:
            with self._lock:
                if self._stopped or self._thread is not me:
                    return
                now = time.monotonic()
                ran = False
                while self._timers and self._timers[0][0] <= now:  # those due now: what they schedule waits its turn
                    _due, _n, action = heapq.heappop(self._timers)
                    ran = True
                    try:
                        action()
                    except Exception:
                        pass
                if not ran:
                    self._wake.wait(self._timers[0][0] - now if self._timers else None)
            if ran:
                time.sleep(0.0005)  # out of the lock: the writes and changes waiting for it go before the next timers

    # --- writes ------------------------------------------------------------------------

    def _on_write(self, connection: object, name: ObjectName, value: IECData) -> Optional[int | bool]:
        parts = name.item.split("$")
        if len(parts) < 3 or parts[1] not in ("BR", "RP"):
            return None
        rcb = self.controls.get((name.domain or "", "$".join(parts[:3])))
        if rcb is None:
            return ACCESS_OBJECT_NON_EXISTENT
        if len(parts) != 4:
            return ACCESS_OBJECT_ACCESS_DENIED  # the whole block, or inside an attribute
        attribute = parts[3]
        node = rcb.node.child(attribute)
        if node is None or not _fits(node.mms_type, value):
            return ACCESS_TYPE_INCONSISTENT if node is not None else ACCESS_OBJECT_NON_EXISTENT
        with self._lock, self.model.lock:
            if rcb.held_by_other(connection):
                return ACCESS_TEMPORARILY_UNAVAILABLE
            if attribute in ("SqNum", "Owner", "ConfRev", "TimeOfEntry", "TimeofEntry"):
                return ACCESS_OBJECT_ACCESS_DENIED
            if rcb.enabled and attribute in _CONFIG | {"PurgeBuf", "EntryID", "Resv", "ResvTms"}:
                return ACCESS_TEMPORARILY_UNAVAILABLE
            if attribute == "Resv":
                assert isinstance(value, BoolData)
                if value.value:
                    rcb.take(connection)
                else:
                    rcb.release()
                return True
            if attribute == "ResvTms":
                assert isinstance(value, IntData)
                if value.value < 0:  # -1, a block assigned by configuration, is the server's to say
                    return ACCESS_OBJECT_VALUE_INVALID
                node.assign(value)
                if value.value:
                    rcb.take(connection)
                elif rcb.owner is connection:
                    rcb.release()
                return True
            if attribute == "PurgeBuf":
                if isinstance(value, BoolData) and value.value:
                    rcb.purge()
                return True
            if attribute == "GI":
                if isinstance(value, BoolData) and value.value and rcb.enabled:
                    self._general_interrogation(rcb)
                return True
            if attribute == "RptEna":
                assert isinstance(value, BoolData)
                if value.value and not rcb.enabled:
                    if not rcb.knows_data_set(_text(rcb.attr("DatSet"))):  # the SCL names one it does not have
                        return ACCESS_OBJECT_VALUE_INVALID
                    rcb.take(connection)
                    node.assign(value)
                    self._enabled(rcb)
                elif not value.value and rcb.enabled:
                    node.assign(value)
                    self._flush(rcb)
                    rcb.integrity_due = None
                    if rcb.buffered and not rcb._uint("ResvTms"):
                        rcb.release()  # enabled without a reservation: nothing holds it any more
                return True
            if attribute == "EntryID":
                assert isinstance(value, OctetStringData)
                if int.from_bytes(value.value, "big") >= rcb.next_entry:
                    return ACCESS_OBJECT_VALUE_INVALID  # none of ours: the client starts over with zeros
                node.assign(value)
                return True
            if attribute == "DatSet" and not rcb.knows_data_set(_text(value)):
                return ACCESS_OBJECT_VALUE_INVALID
            if node.assign(value) and attribute in _PURGING:
                if rcb.buffered:
                    rcb.purge()
                if attribute == "DatSet":
                    self._index = None
                    rcb.set_attr("ConfRev", UIntData(rcb._uint("ConfRev") % 0xFFFFFFFF + 1))
            return True

    def _on_close(self, connection: object) -> None:
        with self._lock, self.model.lock:
            for rcb in self.controls.values():
                if rcb.owner is not connection:
                    continue
                rcb.set_attr("RptEna", BoolData(False))
                rcb.integrity_due = None
                resv_tms = rcb.attr("ResvTms")
                keep = resv_tms.value if isinstance(resv_tms, IntData) and resv_tms.value > 0 else 0
                rcb.release(keep_seconds=keep if rcb.buffered else 0)
                if rcb.reserved_until is not None:
                    self._at(rcb.reserved_until, functools.partial(self._lapse, rcb, rcb.reserved_until))

    def _lapse(self, rcb: ReportControl, due: float) -> None:
        """The reservation kept for a client that left ends: the block is free again, and says so (ResvTms 0)."""
        with self.model.lock:
            if rcb.owner is None and rcb.reserved_until == due:
                rcb.release()
                rcb.set_attr("ResvTms", IntData(0))

    # --- enabling ------------------------------------------------------------------------

    def _enabled(self, rcb: ReportControl) -> None:
        rcb.ever_enabled = True
        rcb.set_attr("SqNum", UIntData(0))  # the first report after an enabling has the number 0
        if rcb.buffered:
            entry_id = rcb.attr("EntryID")
            start = int.from_bytes(entry_id.value, "big") if isinstance(entry_id, OctetStringData) else 0
            for packed in [p for p in rcb.buffer if _entry_id(p) > start]:
                self._send(rcb, _Entry.unpack(packed))
        self._schedule_integrity(rcb)

    def _schedule_integrity(self, rcb: ReportControl) -> None:
        period = rcb._uint("IntgPd")
        if period <= 0 or not rcb.trg_ops().integrity:
            return
        due = time.monotonic() + max(period / 1000, MIN_INTEGRITY_S)
        rcb.integrity_due = due

        def fire() -> None:
            if rcb.enabled and rcb.integrity_due == due:
                self._flush(rcb)
                self._report_all(rcb, ReasonCode(integrity=True))
                self._schedule_integrity(rcb)

        self._at(due, fire)

    def _general_interrogation(self, rcb: ReportControl) -> None:
        if rcb.trg_ops().general_interrogation:
            self._flush(rcb)
            self._report_all(rcb, ReasonCode(general_interrogation=True))

    def _report_all(self, rcb: ReportControl, reason: ReasonCode) -> None:
        members = rcb.members()
        entry = self._new_entry(rcb, {i: reason for i in range(len(members))})
        self._deliver(rcb, entry)

    # --- changes ------------------------------------------------------------------------

    def _on_change(self, changed: list[Node], updated: Sequence[Node] = ()) -> None:
        """The blocks a change reaches, each with the reasons of its members: a leaf is looked up by itself and each
        object above it, so that the cost is that of the leaves changed, whatever the number of blocks. ``updated``:
        the leaves written with the value they had, for a data update alone."""
        with self._lock, self.model.lock:
            index = self._members()
            found: dict[ReportControl, dict[int, ReasonCode]] = {}
            live: dict[ReportControl, Optional[TrgOps]] = {}  # each block reached: its TrgOps, None when it reports nothing
            for leaf, new in itertools.chain(((leaf, True) for leaf in changed), ((leaf, False) for leaf in updated)):
                if not leaf.triggers:
                    continue
                domain = self._domain_of(leaf)
                parts = leaf.item.split("$")
                for n in range(len(parts), 0, -1):
                    for rcb, place in index.get((domain, "$".join(parts[:n])), ()):
                        if rcb not in live:
                            live[rcb] = rcb.trg_ops() if rcb.enabled or (rcb.buffered and rcb.ever_enabled) else None
                        trg = live[rcb]
                        if trg is None:
                            continue
                        reason = ReasonCode(
                            data_change=new and "dchg" in leaf.triggers and trg.data_change,
                            quality_change=new and "qchg" in leaf.triggers and trg.quality_change,
                            data_update="dupd" in leaf.triggers and trg.data_update,
                        )
                        if reason != ReasonCode():
                            reasons = found.setdefault(rcb, {})
                            reasons[place] = _merge(reasons.get(place), reason)
            for rcb in self.controls.values():  # in the blocks' order, as before
                if rcb in found:
                    self._add(rcb, found[rcb])

    def _members(self) -> dict[tuple[str, str], list[tuple[ReportControl, int]]]:
        """Each data set member's blocks, made again once a client writes a DatSet."""
        if self._index is None:
            index: dict[tuple[str, str], list[tuple[ReportControl, int]]] = {}
            for rcb in self.controls.values():
                for place, member in enumerate(rcb.members()):
                    index.setdefault((member.domain or "", member.item), []).append((rcb, place))
            self._index = index
        return self._index

    def _domain_of(self, leaf: Node) -> str:
        root = leaf
        while root.parent is not None:
            root = root.parent
        known = self._roots.get(id(root))
        if known is not None and known[0] is root:
            return known[1]
        for domain, lns in self.model.logical_devices.items():
            if lns.get(root.name) is root:
                self._roots[id(root)] = (root, domain)
                return domain
        return ""

    def _add(self, rcb: ReportControl, reasons: dict[int, ReasonCode]) -> None:
        members = rcb.members()
        values = {i: self.model.read(members[i]) for i in reasons}  # the values of this change
        buf_tm = rcb._uint("BufTm")
        if buf_tm > 0 and rcb.enabled:
            if rcb.pending is None:
                rcb.pending = _Gathered()
                pending = rcb.pending
                self._at(time.monotonic() + buf_tm / 1000, lambda: self._flush(rcb) if rcb.pending is pending else None)
            if any(i in rcb.pending.reasons for i in reasons):
                self._flush(rcb)  # a member again: the gathered entry goes first
                self._add(rcb, reasons)
                return
            rcb.pending.reasons.update(reasons)
            rcb.pending.values.update(values)
            return
        self._deliver(rcb, self._new_entry(rcb, reasons, values))

    def _flush(self, rcb: ReportControl) -> None:
        pending, rcb.pending = rcb.pending, None
        if pending is not None and pending.reasons:
            self._deliver(rcb, self._new_entry(rcb, pending.reasons, pending.values))

    def _new_entry(self, rcb: ReportControl, reasons: dict[int, ReasonCode],
                   values: Optional[dict[int, Union[IECData, int]]] = None) -> _Entry:
        """An entry with ``values`` as they were at the change (read now when not given)."""
        members = rcb.members()
        indexes = tuple(sorted(reasons))
        values = values or {}
        entry = _Entry(rcb.next_entry, encode_binary_time(datetime.now(timezone.utc)), indexes,
                       protocol.access_results([values[i] if i in values else self.model.read(members[i])
                                                for i in indexes]),
                       b"".join(encode_data(reasons[i].to_bitstring()) for i in indexes))
        rcb.next_entry += 1
        return entry

    def _deliver(self, rcb: ReportControl, entry: _Entry) -> None:
        if rcb.buffered:
            rcb.keep(entry)
        if rcb.enabled:
            self._send(rcb, entry)

    # --- encoding ------------------------------------------------------------------------

    def _send(self, rcb: ReportControl, entry: _Entry) -> None:
        opt = rcb.opt_flds()
        if not rcb.buffered:
            # An unbuffered report has no BufOvfl and no EntryID: their bits go out cleared (as libiec61850 does).
            opt = dataclasses.replace(opt, buffer_overflow=False, entry_id=False)
        members = rcb.members()
        sq_num = rcb._uint("SqNum")
        head, encoded = self._encoded(rcb, opt, entry, members, sq_num, entry.indexes, None), entry.values
        if opt.data_reference:
            encoded = b"".join(_reference(members[i]) for i in entry.indexes) + encoded
        if opt.reason_for_inclusion:
            encoded += entry.reasons
        connection = rcb.owner
        room = getattr(connection, "pdu_size", 0) - _REPORT_ROOM
        if connection is not None and len(head) + len(encoded) <= room:
            reports = [head + encoded]
        elif connection is not None:
            reports = self._segments(rcb, opt, entry, members, sq_num, room)
        else:
            reports = []
        size = rcb.node.child("SqNum")
        modulo = 256 if size is not None and getattr(size.mms_type, "size", 8) == 8 else 65536
        rcb.set_attr("SqNum", UIntData((sq_num + 1) % modulo))
        rcb.overflowed = False
        rcb.sent = max(rcb.sent, entry.entry_id)
        if rcb.buffered:
            # EntryID and TimeOfEntry name the last entry sent: a client that enables the block again without
            # writing EntryID gets what was buffered since (what a VMC7 does when IEDscout reconnects).
            rcb.set_attr("EntryID", OctetStringData(entry.entry_id.to_bytes(8, "big")))
            rcb.set_attr("TimeOfEntry", RawData(0x8C, entry.time))
        for report in reports:
            self.server.broadcast(protocol.information_report([], list_name="RPT", encoded=report), to=connection)  # type: ignore[arg-type]

    @staticmethod
    def _encoded(rcb: ReportControl, opt: OptFlds, entry: _Entry, members: list[ObjectName], sq_num: int,
                 indexes: Sequence[int], segment: Optional[tuple[int, bool]]) -> bytes:
        """A report's access results up to its inclusion bit string, for the members of ``indexes``; ``segment``:
        SubSeqNum and MoreSegmentsFollow of a report sent in several PDUs."""
        opt = dataclasses.replace(opt, segmentation=segment is not None)
        values: list[Union[IECData, int]] = [rcb.attr("RptID") or VisibleStringData(""), opt.to_bitstring()]
        if opt.sequence_number:
            values.append(UIntData(sq_num))
        if opt.report_time_stamp:
            values.append(RawData(0x8C, entry.time))
        if opt.data_set_name:
            values.append(rcb.attr("DatSet") or VisibleStringData(""))
        if rcb.buffered and opt.buffer_overflow:
            values.append(BoolData(rcb.overflowed))
        if rcb.buffered and opt.entry_id:
            values.append(OctetStringData(entry.entry_id.to_bytes(8, "big")))
        if opt.conf_revision:
            values.append(UIntData(rcb._uint("ConfRev")))
        if segment is not None:
            values += [UIntData(segment[0]), BoolData(segment[1])]
        included = set(indexes)
        values.append(bitstring_of([i in included for i in range(len(members))]))
        return protocol.access_results(values)

    def _segments(self, rcb: ReportControl, opt: OptFlds, entry: _Entry, members: list[ObjectName], sq_num: int,
                  room: int) -> list[bytes]:
        """An entry larger than the PDU agreed, as several reports with the same SqNum: SubSeqNum from 0, the members
        shared out in their order (IEC 61850-8-1). A member that no PDU can hold goes as an access error."""
        room -= len(self._encoded(rcb, opt, entry, members, sq_num, (), (0xFFFF, True)))
        parts: list[tuple[int, bytes, bytes, bytes]] = []  # each member: its index, reference, value and reason
        for i, value, reason in zip(entry.indexes, _split(entry.values), _split(entry.reasons)):
            reference = _reference(members[i]) if opt.data_reference else b""
            reason = reason if opt.reason_for_inclusion else b""
            if len(reference) + len(value) + len(reason) > room:
                value = protocol.access_results([ACCESS_OBJECT_INVALIDATED])
            parts.append((i, reference, value, reason))
        groups: list[list[tuple[int, bytes, bytes, bytes]]] = [[]]
        used = 0
        for part in parts:
            size = sum(len(octets) for octets in part[1:])
            if groups[-1] and used + size > room:
                groups.append([])
                used = 0
            groups[-1].append(part)
            used += size
        return [self._encoded(rcb, opt, entry, members, sq_num, [p[0] for p in group], (n, n < len(groups) - 1))
                + b"".join([p[1] for p in group] + [p[2] for p in group] + [p[3] for p in group])
                for n, group in enumerate(groups)]


def _reference(member: ObjectName) -> bytes:
    return encode_data(VisibleStringData(f"{member.domain}/{member.item}"))


def _split(data: bytes) -> Iterator[bytes]:
    """Consecutive TLVs, each as its octets."""
    start = 0
    for tlv in ber.iter_tlvs(data):
        yield data[start:tlv.end]
        start = tlv.end


def _text(value: Optional[IECData]) -> str:
    return value.value if isinstance(value, VisibleStringData) else ""


def _merge(a: Optional[ReasonCode], b: ReasonCode) -> ReasonCode:
    if a is None:
        return b
    return ReasonCode(**{k: getattr(a, k) or getattr(b, k) for k in vars(b)})
