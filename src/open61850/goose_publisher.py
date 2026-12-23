# Copyright 2026 Florent Carli
# SPDX-License-Identifier: Apache-2.0

"""GOOSE publication with the IEC 61850-8-1 retransmission scheme.

A :class:`GoosePublisher` sends the data set values of one GOOSE control
block. :meth:`GoosePublisher.publish` makes a new state: stNum + 1, sqNum 0,
``t`` = now, sent at once; the message is then repeated after
``min_time_ms``, twice that, four times... up to ``max_time_ms``, then every
``max_time_ms``, sqNum counting each repetition. timeAllowedtoLive is
``tal_factor`` times the wait until the next message (3, as libiec61850
does), so a subscriber declares the stream lost after three missed
messages.

::

    control = GooseControl("IED01_LD0/LLN0$GO$gcbTrip", "IED01_LD0/LLN0$DS_TRIP", app_id=0x0001,
                           dst_mac="01:0c:cd:01:00:01", src_mac="02:00:00:00:00:01")
    with GoosePublisher("eth1", control, [BoolData(False)]) as pub:
        pub.start()
        ...
        pub.publish([BoolData(True)])   # trip

Linux, AF_PACKET (root or CAP_NET_RAW), unless ``send`` is given. The
sending thread wakes up with the precision of ``threading.Condition.wait``:
on a loaded machine a fast repetition (a few ms) can go out tens of ms
late, past its timeAllowedtoLive; raise ``min_time_ms`` there.
``open61850-goose`` (``python -m open61850.goose_publisher``) publishes from
the command line, with new values read from standard input.
"""

from __future__ import annotations

import argparse
import collections
import socket
import sys
import threading
import time
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional

from . import ethernet, goose
from .data import BoolData, FloatData, IECData, IntData, VisibleStringData

__all__ = [
    "GooseControl",
    "GoosePublisher",
    "retransmission_intervals",
    "RESYNC_S",
    "parse_values",
    "main",
]

_UINT32_MAX = 0xFFFFFFFF
# A message sent this late (s) starts the schedule again, where the messages missed would go out at once.
RESYNC_S = 1.0


@dataclass(frozen=True)
class GooseControl:
    """What a GOOSE control block and its GSE address give: identity, addresses, timing."""

    gocb_ref: str
    dat_set: str
    app_id: int
    dst_mac: str
    src_mac: str
    go_id: Optional[str] = None
    conf_rev: int = 1
    vlan_id: Optional[int] = None
    vlan_priority: Optional[int] = None
    min_time_ms: int = 4
    max_time_ms: int = 1000
    tal_factor: int = 3
    simulation: bool = False
    nds_com: bool = False
    time_quality: int = 0

    def __post_init__(self) -> None:
        if not 0 < self.min_time_ms <= self.max_time_ms:
            raise ValueError("need 0 < min_time_ms <= max_time_ms")
        if self.tal_factor < 1:
            raise ValueError("tal_factor must be at least 1")


def retransmission_intervals(min_time_ms: int, max_time_ms: int) -> Iterator[int]:
    """Waits after each message of a state, in ms: min, 2 min, 4 min... then max for ever."""
    interval = min_time_ms
    while True:
        yield min(interval, max_time_ms)
        interval *= 2


_Parts = tuple[bytes, bytes, bytes]  # goose._state_parts


@dataclass(frozen=True)
class _State:
    """A state published: what its first message needs."""

    st_num: int
    t: datetime
    values: list[IECData]
    parts: _Parts


class GoosePublisher:
    """Publishes one GOOSE control block from ``iface`` (or through ``send``)."""

    def __init__(self, iface: str, control: GooseControl, values: Sequence[IECData], *,
                 send: Optional[Callable[[bytes], object]] = None) -> None:
        self.iface = iface
        self.control = control
        self._values = list(values)  # of the state being sent
        self._states: collections.deque[_State] = collections.deque()  # published, their first message not sent yet
        self._send = send
        self._sock: Optional[socket.socket] = None
        self._cond = threading.Condition()
        self._thread: Optional[threading.Thread] = None
        self._stopping = False
        self.st_num = 0
        self.sq_num = 0
        self._t = datetime.now(timezone.utc)
        self.frames_sent = 0
        self.send_errors = 0
        self.last_error: Optional[BaseException] = None  # what the last failed send raised
        # The repetition schedule, shared by the thread and publish(send_now=True).
        self._intervals: Iterator[int] = retransmission_intervals(control.min_time_ms, control.max_time_ms)
        self._due = time.monotonic()
        # The state's fields encoded once for all its repetitions: (stNum, t, values) and the parts.
        self._parts: Optional[tuple[tuple[int, datetime, int], _Parts]] = None

    # --- state -----------------------------------------------------------------

    def frame(self, time_allowed_to_live: int) -> bytes:
        """The frame of the current stNum and sqNum.

        A state's fields other than timeAllowedtoLive and sqNum are encoded once, at its first message:
        its repetitions only put those two in (the octets of :func:`goose.encode_goose_frame`).
        """
        key = (self.st_num, self._t, id(self._values))
        if self._parts is None or self._parts[0] != key:
            self._parts = (key, self._encode(self.st_num, self._t, self._values))
        return self._build(self._parts[1], time_allowed_to_live, self.sq_num)

    def _encode(self, st_num: int, t: datetime, values: list[IECData]) -> _Parts:
        c = self.control
        return goose._state_parts(goose.GoosePDU(
            gocb_ref=c.gocb_ref, time_allowed_to_live=0, dat_set=c.dat_set, go_id=c.go_id,
            timestamp=t, st_num=st_num, sq_num=0, simulation=c.simulation,
            conf_rev=c.conf_rev, nds_com=c.nds_com, num_dat_set_entries=len(values),
            all_data=values, time_quality=c.time_quality,
        ))

    def _build(self, parts: _Parts, time_allowed_to_live: int, sq_num: int) -> bytes:
        c = self.control
        return ethernet.build_frame(
            dst_mac=c.dst_mac, src_mac=c.src_mac, ethertype=ethernet.ETHERTYPE_GOOSE, app_id=c.app_id,
            apdu=goose._assemble(parts, time_allowed_to_live, sq_num),
            vlan_id=c.vlan_id, vlan_priority=c.vlan_priority,
            reserved1=ethernet.SIMULATION_BIT if c.simulation else 0,
        )

    @property
    def values(self) -> list[IECData]:
        """The values last published."""
        with self._cond:
            return list(self._states[-1].values if self._states else self._values)

    def publish(self, values: Sequence[IECData], *, send_now: bool = False) -> None:
        """A new state: sent at once, then repeated fast, then slower.

        States published one after the other are each sent, in order, with their own stNum and t, however little
        time there is between them; the last one alone is repeated. Values that cannot be encoded raise ValueError or
        TypeError here, and the state being sent goes on. Before :meth:`start`, the values replace the first state's.

        The publisher's thread sends it, when it next runs. With ``send_now``
        (once started) the caller sends the first message itself, before
        returning, and the thread only repeats it: a protection trips from the
        thread that decided, without waiting for another thread to be scheduled.
        """
        values = list(values)
        with self._cond:
            if len(values) != len(self._values):
                raise ValueError(f"the data set has {len(self._values)} entries, got {len(values)}")
            state = self._new_state(values)
            if self._thread is None:
                self._values = values
                return
            self._states.append(state)
            if send_now:
                while self._states:  # those the thread has not sent yet go first
                    self._send_first()
            self._cond.notify()

    def _new_state(self, values: list[IECData]) -> _State:
        """The state after the last one published, encoded: a value that cannot be is refused here."""
        st_num = self._states[-1].st_num if self._states else self.st_num
        st_num = 1 if st_num == _UINT32_MAX else st_num + 1
        t = datetime.now(timezone.utc)
        try:
            parts = self._encode(st_num, t, values)
        except OverflowError as exc:  # a float beyond a float32
            raise ValueError(f"cannot encode {values!r}: {exc}") from exc
        self._build(parts, _UINT32_MAX, _UINT32_MAX)  # its largest frame: the length, the addresses
        return _State(st_num, t, values, parts)

    def _next_sq(self) -> None:
        self.sq_num = 1 if self.sq_num == _UINT32_MAX else self.sq_num + 1

    # --- sending ---------------------------------------------------------------

    def start(self) -> None:
        """Send the first state (stNum 1) and keep repeating it from a thread."""
        if self._thread is not None:
            raise RuntimeError("already started")
        first = self._new_state(self._values)
        if self._send is None:
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
            try:
                sock.bind((self.iface, 0))
            except OSError:
                sock.close()
                raise
            self._sock = sock
            self._send = sock.send
        self._stopping = False
        self._states.append(first)
        self._thread = threading.Thread(target=self._run, name="goose-publisher", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        with self._cond:
            self._stopping = True
            self._cond.notify()
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None
        if self._states:  # published as it stopped: what a later start() sends
            self._values = self._states[-1].values
            self._states.clear()
        if self._sock is not None:
            self._sock.close()
            self._sock = None
            self._send = None

    def _transmit(self, interval_ms: int) -> None:
        frame = self.frame(self.control.tal_factor * interval_ms)
        assert self._send is not None
        try:
            self._send(frame)
            self.frames_sent += 1
        except Exception as exc:  # the interface down, or ``send``'s own: the next message may go
            self.send_errors += 1
            self.last_error = exc

    def _send_first(self) -> None:
        """The first message of the oldest state published, and its schedule (the condition held)."""
        state = self._states.popleft()
        self._values, self._t, self.st_num, self.sq_num = state.values, state.t, state.st_num, 0
        self._parts = ((state.st_num, state.t, id(state.values)), state.parts)
        self._intervals = retransmission_intervals(self.control.min_time_ms, self.control.max_time_ms)
        self._due = time.monotonic()
        self._send_due()

    def _send_due(self) -> None:
        """Send the message now due and schedule the next (the condition held).

        The schedule counts from the state's first message, so a late message makes the next leave at once. One
        more than :data:`RESYNC_S` late (the process stood still, a debugger, a suspended VM) starts the schedule
        again from now: the messages missed are not sent in a burst. Below that the catching up stays bounded:
        at most about log2(RESYNC_S / min_time) messages, the intervals doubling.
        """
        interval = next(self._intervals)
        self._transmit(interval)
        self._due += interval / 1000
        now = time.monotonic()
        if now - self._due > RESYNC_S:  # this message counts as sent on time now: the next one an interval later
            self._due = now + interval / 1000
        self._next_sq()

    def _run(self) -> None:
        with self._cond:
            while not self._stopping:
                if self._states:
                    self._send_first()
                    continue
                wait = self._due - time.monotonic()
                if wait > 0:
                    self._cond.wait(wait)
                    continue
                self._send_due()

    def __enter__(self) -> GoosePublisher:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.stop()


# --- command line ------------------------------------------------------------


def parse_values(text: str) -> list[IECData]:
    """``true,false,12,-3,0.5,'text'``: booleans, integers, floats and quoted visible strings."""
    values: list[IECData] = []
    for item in (part.strip() for part in text.split(",")):
        lowered = item.lower()
        if lowered in ("true", "false"):
            values.append(BoolData(lowered == "true"))
        elif len(item) >= 2 and item[0] == item[-1] and item[0] in "'\"":
            values.append(VisibleStringData(item[1:-1]))
        else:
            try:
                values.append(IntData(int(item, 0)))
            except ValueError:
                try:
                    values.append(FloatData(float(item)))
                except ValueError:
                    raise ValueError(f"cannot read {item!r} as a value") from None
    return values


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="open61850-goose",
        description="Publish one GOOSE control block; each line on standard input is a new state (same syntax as VALUES).",
    )
    parser.add_argument("iface")
    parser.add_argument("src_mac")
    parser.add_argument("dst_mac")
    parser.add_argument("gocb_ref", help="LD/LLN0$GO$name")
    parser.add_argument("dat_set", help="LD/LLN0$DSName")
    parser.add_argument("values", help="initial values: true,false,12,0.5,'text'")
    parser.add_argument("--appid", type=lambda t: int(t, 0), required=True)
    parser.add_argument("--go-id")
    parser.add_argument("--conf-rev", type=int, default=1)
    parser.add_argument("--vlan-id", type=int)
    parser.add_argument("--vlan-priority", type=int, default=4)
    parser.add_argument("--min-time", type=int, default=4, help="first repetition, ms (default 4)")
    parser.add_argument("--max-time", type=int, default=1000, help="steady repetition, ms (default 1000)")
    parser.add_argument("--simulation", action="store_true")
    parser.add_argument("--duration", type=float, help="stop after this many seconds instead of at end of input")
    args = parser.parse_args(argv)
    control = GooseControl(
        args.gocb_ref, args.dat_set, args.appid, args.dst_mac, args.src_mac, go_id=args.go_id, conf_rev=args.conf_rev,
        vlan_id=args.vlan_id, vlan_priority=args.vlan_priority if args.vlan_id is not None else None,
        min_time_ms=args.min_time, max_time_ms=args.max_time, simulation=args.simulation,
    )
    with GoosePublisher(args.iface, control, parse_values(args.values)) as publisher:
        publisher.start()
        print(f"open61850-goose: {args.gocb_ref} APPID 0x{args.appid:04x} on {args.iface}, stNum 1", file=sys.stderr)
        try:
            if args.duration is not None:
                time.sleep(args.duration)
            else:
                for line in sys.stdin:
                    if line.strip():
                        publisher.publish(parse_values(line))
                        print("open61850-goose: new state", file=sys.stderr)
        except KeyboardInterrupt:
            pass
        except ValueError as exc:
            print(f"open61850-goose: {exc}", file=sys.stderr)
            return 1
    print(f"open61850-goose: {publisher.frames_sent} frames sent, {publisher.send_errors} errors", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
