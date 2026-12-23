# Copyright 2026 Florent Carli
# SPDX-License-Identifier: Apache-2.0

"""Sampled Values publication: streams, waveforms, frame templates and publishers.

A :class:`SvStream` describes one SV stream (addresses, APPID, svID, confRev,
smpSynch, VLAN) and the value of each channel over time (:class:`Wave`,
optionally a periodic :class:`Fault`, optionally recorded samples played
back with :class:`Playback`, from a capture or a COMTRADE record). A :class:`Publisher` sends one or more
streams at ``rate`` samples per second, ``asdus_per_frame`` samples per frame,
from an Ethernet interface (Linux, AF_PACKET, root or CAP_NET_RAW).

Timing follows the usual merging-unit convention: sample ``smpCnt`` of second
``s`` is taken at ``s + smpCnt / rate`` (UNIX time), smpCnt wraps every
second, and a frame goes out at the time of its first sample. Waveforms are
functions of that absolute time, so separate streams, processes or machines
synchronised on the same clock produce coherent phases. A publisher's
:class:`Clock` moves its merging unit's time off true time (a grandmaster
step, a holdover) to test subscribers.

Two engines send the frames:

- ``"native"``: the real-time engine of the ``open61850-rt`` package
  (``pip install "open61850[rt]"``): absolute-time sleeps on
  ``CLOCK_REALTIME``, optional real-time priority and CPU pinning, batched
  sends. This is the one for merging units and simulators.
- ``"python"``: the same frames from a Python thread. Its timing is only
  as good as ``time.sleep``; it serves tests, low rates and platforms without
  the native engine.

Both send each frame at its time, catching up at once on a frame they sent
late. A frame sent more than a second late (a start second in the past, the
process stopped, the system clock stepped forward) makes the engine skip to
the frame now due: the frames between are counted
(:attr:`PublisherStats.skipped_frames`), never sent in a burst.

The frames themselves are built here in both cases: :func:`build_template`
encodes a frame once with :mod:`open61850.sv` and records where smpCnt and
the samples sit; :func:`render_frame` fills them in. The native engine
receives the templates and the waveform parameters and must produce the
same bytes as :func:`render_frame` (the tests check it).
"""

from __future__ import annotations

import argparse
import array
import bisect
import collections
import dataclasses
import math
import signal
import socket
import struct
import sys
import threading
import time
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any, Optional, Union, overload

from . import ber, ethernet, sv

__all__ = [
    "SIMULATION_BIT",
    "Wave",
    "Fault",
    "Playback",
    "PackedRows",
    "Trajectory",
    "Clock",
    "ClockState",
    "TRUE_TIME",
    "RESYNC_NS",
    "SvStream",
    "Template",
    "PublisherStats",
    "Publisher",
    "three_phase",
    "build_template",
    "render_frame",
    "sample_values",
    "native_available",
    "main",
]

SIMULATION_BIT = ethernet.SIMULATION_BIT
_I_SCALE = 1000  # 9-2LE: currents in mA
_V_SCALE = 100  # 9-2LE: voltages in 10 mV


@dataclass(frozen=True)
class Wave:
    """One channel: ``offset + amplitude * sin(2 pi freq_hz t + phase_deg)``, in engineering units.

    The value sent is that quantity times ``scale``, rounded to an INT32
    (9-2LE: 1000 for amperes, 100 for volts), followed by ``quality``.
    ``freq_hz`` 0 gives a constant ``offset``.
    """

    amplitude: float = 0.0
    phase_deg: float = 0.0
    freq_hz: float = 50.0
    offset: float = 0.0
    scale: float = 1.0
    quality: int = 0

    def __post_init__(self) -> None:
        if not all(map(math.isfinite, (self.amplitude, self.phase_deg, self.freq_hz, self.offset, self.scale))):
            raise ValueError(f"a wave needs finite numbers: {self}")
        if not 0 <= self.quality <= 0xFFFFFFFF:
            raise ValueError(f"quality {self.quality} does not fit 32 bits")

    def value(self, second: int, smp_cnt: int, rate: int, shift_ns: int = 0) -> int:
        """The INT32 sent for sample ``smp_cnt`` of UNIX second ``second``.

        ``shift_ns``: the sample is taken that much before its label's time
        (a merging unit's clock ahead of true time, :class:`ClockState`).
        """
        if self.freq_hz == 0.0 or self.amplitude == 0.0:
            x = self.offset
        else:
            # The phase is taken per second so that large UNIX times keep
            # their precision: frac(f * s) needs ~37 bits, leaving ~16 for the fraction.
            cycles = math.fmod(self.freq_hz * second, 1.0) + self.freq_hz * smp_cnt / rate - self.freq_hz * shift_ns / 1e9
            x = self.offset + self.amplitude * math.sin(2.0 * math.pi * cycles + math.radians(self.phase_deg))
        return _int32(x * self.scale)


@dataclass(frozen=True)
class Fault:
    """A periodic fault, aligned on the UNIX epoch.

    Every ``cycle_s`` seconds, from second ``offset_s`` of the cycle and
    sample ``start_smp`` of that second, the stream sends ``waves`` instead of
    its normal ones for ``duration_s`` seconds (half the cycle by default).
    """

    waves: tuple[Wave, ...]
    cycle_s: int
    offset_s: int = 0
    start_smp: int = 0
    duration_s: Optional[float] = None

    def __post_init__(self) -> None:
        if self.duration_s is not None and not math.isfinite(self.duration_s):
            raise ValueError("duration_s must be a finite number")

    def active(self, second: int, smp_cnt: int, rate: int) -> bool:
        cycle = max(1, self.cycle_s)
        period = cycle * rate
        start = (self.offset_s % cycle) * rate + min(max(self.start_smp, 0), rate - 1)
        length = period // 2 if self.duration_s is None else max(0, min(period, round(self.duration_s * rate)))
        return (second * rate + smp_cnt - start) % period < length


class PackedRows(Sequence[tuple[int, ...]]):
    """Rows of ``channels`` integers held in one flat ``array.array`` (a long playback without a tuple per row)."""

    def __init__(self, data: array.array, channels: int) -> None:
        if channels < 1 or len(data) % channels:
            raise ValueError("the array must hold whole rows")
        self.data = data
        self.channels = channels

    def __len__(self) -> int:
        return len(self.data) // self.channels

    @overload
    def __getitem__(self, row: int) -> tuple[int, ...]: ...

    @overload
    def __getitem__(self, row: slice) -> list[tuple[int, ...]]: ...

    def __getitem__(self, row: Union[int, slice]) -> Union[tuple[int, ...], list[tuple[int, ...]]]:
        if isinstance(row, slice):
            return [self[i] for i in range(*row.indices(len(self)))]
        if row < 0:
            row += len(self)
        if not 0 <= row < len(self):
            raise IndexError(row)
        k = row * self.channels
        return tuple(self.data[k:k + self.channels])

    def tobytes(self, typecode: str) -> bytes:
        """The rows one after the other as native 32-bit integers of ``typecode`` ("i" or "I")."""
        if self.data.typecode == typecode and self.data.itemsize == 4:
            return self.data.tobytes()
        return array.array(typecode, self.data).tobytes()


def _check_range(rows: Union[tuple[tuple[int, ...], ...], PackedRows], typecode: str, low: int, high: int,
                 what: str) -> None:
    if isinstance(rows, PackedRows):
        if rows.data.typecode == typecode and rows.data.itemsize == 4:
            return
        out = min(rows.data) < low or max(rows.data) > high
    else:
        out = any(row and (min(row) < low or max(row) > high) for row in rows)
    if out:
        raise ValueError(f"the {what} of a playback must be from {low} to {high}")


@dataclass(frozen=True)
class Playback:
    """Recorded samples sent instead of the waveforms (and of the fault).

    ``values[n][ch]`` is the INT32 of channel ``ch`` at the ``n``-th sample
    played, ``qualities`` the same for the quality (the normal waves' quality
    when ``None``). Sample 0 goes out as smpCnt ``start_smp`` of UNIX second
    ``start_second`` (``None``: the second the publisher starts); with
    ``repeat_s`` the recording starts again every ``repeat_s`` seconds.
    Outside the recording the stream sends its waves. The values must be at
    the publisher's rate: :meth:`from_sv_frames` and :meth:`from_comtrade`
    build them.
    """

    values: Union[tuple[tuple[int, ...], ...], PackedRows]
    start_second: Optional[int] = None
    start_smp: int = 0
    repeat_s: Optional[int] = None
    qualities: Optional[Union[tuple[tuple[int, ...], ...], PackedRows]] = None

    def __post_init__(self) -> None:
        if not isinstance(self.values, PackedRows):
            object.__setattr__(self, "values", tuple(tuple(int(v) for v in row) for row in self.values))
        if self.qualities is not None and not isinstance(self.qualities, PackedRows):
            object.__setattr__(self, "qualities", tuple(tuple(int(q) for q in row) for row in self.qualities))
        if self.qualities is not None and len(self.qualities) != len(self.values):
            raise ValueError("qualities must have one row per sample")
        if not self.values:
            raise ValueError("a playback needs samples")
        width = len(self.values[0])
        for rows in (self.values, self.qualities or ()):
            if isinstance(rows, PackedRows):
                if rows.channels != width:
                    raise ValueError("every sample must have the same number of channels")
            elif any(len(row) != width for row in rows):
                raise ValueError("every sample must have the same number of channels")
        if self.repeat_s is not None and self.repeat_s < 1:
            raise ValueError("repeat_s must be at least 1")
        _check_range(self.values, "i", -(1 << 31), (1 << 31) - 1, "values")
        if self.qualities is not None:
            _check_range(self.qualities, "I", 0, 0xFFFFFFFF, "qualities")

    @property
    def channels(self) -> int:
        return len(self.values[0])

    def index(self, second: int, smp_cnt: int, rate: int) -> Optional[int]:
        """Row of ``values`` sent at this sample, or ``None`` outside the recording.

        A playback whose start the publisher has not set yet never plays.
        """
        if self.start_second is None:
            return None
        i = second * rate + smp_cnt - (self.start_second * rate + self.start_smp)
        if self.repeat_s is not None:
            i %= self.repeat_s * rate
        return i if 0 <= i < len(self.values) else None

    @classmethod
    def from_array(cls, values: Any, channels: int, qualities: Any = None, **kwargs: Any) -> Playback:
        """A playback from flat rows: ``values[n * channels + ch]`` is channel ``ch`` of sample ``n``.

        ``values`` (and ``qualities``) is anything ``array.array`` takes, a
        NumPy array included; the rows stay packed, four bytes a value, where
        the plain constructor keeps a tuple per row (some 350 bytes for eight
        channels): an hour at 4800 samples/s on eight channels is 553 MB
        here.
        """
        def packed(x: Any, typecode: str) -> PackedRows:
            if isinstance(x, array.array) and x.typecode == typecode:
                data = x
            elif hasattr(x, "astype") and hasattr(x, "tobytes"):  # NumPy, without importing it
                data = array.array(typecode)
                data.frombytes(x.astype("=i4" if typecode == "i" else "=u4", copy=False).ravel().tobytes())
            else:
                data = array.array(typecode, x)
            return PackedRows(data, channels)

        return cls(packed(values, "i"), qualities=None if qualities is None else packed(qualities, "I"), **kwargs)

    @classmethod
    def from_sv_frames(cls, frames: Iterable[bytes], sv_id: str, *, rate: Optional[int] = None,
                       **kwargs: Any) -> Playback:
        """The samples of stream ``sv_id`` in captured SV frames (INT32 + quality data sets), each at its smpCnt.

        Frames of other streams, and samples received already (a duplicated
        frame), are skipped; a late one takes its place. A sample the
        capture lacks repeats the one before with the quality invalid, so
        that the others keep their time. ``rate`` is where smpCnt wraps
        (samples per second): by default the frames' smpRate when smpMod
        says per second, else learnt from the highest smpCnt before a wrap.
        A smpCnt back by more than 64, or ahead by half a second or more, is
        the stream starting again: it is played right after the samples
        before it.
        """
        received: list[tuple[int, tuple[tuple[int, int], ...]]] = []
        highest = 0
        wrapped = False
        for raw in frames:
            decoded = sv.decode_sv_frame(raw)
            if decoded is None:
                continue
            for asdu in decoded[1].asdus:
                if asdu.sv_id != sv_id:
                    continue
                wrapped = wrapped or (bool(received) and received[-1][0] - asdu.smp_cnt > _LATE_SAMPLES)
                highest = max(highest, asdu.smp_cnt)
                if rate is None and asdu.smp_rate and asdu.smp_mod == 1:  # samples per second
                    rate = asdu.smp_rate
                received.append((asdu.smp_cnt, tuple(sv.decode_int32_samples(asdu.sample))))
        if not received:
            raise ValueError(f"no sample of {sv_id!r} in the frames")
        rows = _in_order(received, rate or (highest + 1 if wrapped else None))
        return cls(tuple(tuple(v for v, _q in row) for row in rows),
                   qualities=tuple(tuple(q for _v, q in row) for row in rows), **kwargs)

    @classmethod
    def from_comtrade(cls, record: Any, channels: Sequence[Union[int, str, None]], rate: int,
                      scales: Sequence[float], **kwargs: Any) -> Playback:
        """A COMTRADE record's analog channels, resampled to ``rate`` (primary values).

        ``channels`` names, for each channel of the stream, the record's
        analog channel (index or ch_id), or ``None`` for zero; ``scales``
        multiplies each before rounding (9-2LE: 1000 for A, 100 for V).
        """
        from .comtrade import resample

        if len(scales) != len(channels):
            raise ValueError("one scale per channel")
        times = record.times()
        columns: list[Optional[list[int]]] = []
        for ref, scale in zip(channels, scales):
            if ref is None:
                columns.append(None)
                continue
            resampled = resample(times, record.analog(ref), rate)
            columns.append([_int32(x * scale) for x in resampled])
        length = max((len(c) for c in columns if c is not None), default=0)
        if not length:
            raise ValueError("no channel taken from the record")
        rows = tuple(tuple(0 if c is None else c[n] for c in columns) for n in range(length))
        return cls(rows, **kwargs)


_LATE_SAMPLES = 64  # a captured smpCnt this far back is a late or repeated sample, further back a new start
_INVALID = 1  # the validity of a quality


def _in_order(received: Sequence[tuple[int, tuple[tuple[int, int], ...]]],
              wrap: Optional[int]) -> list[tuple[tuple[int, int], ...]]:
    """The (value, quality) pairs of captured samples at their smpCnt, the ones missing filled in."""
    rows: list[Optional[tuple[tuple[int, int], ...]]] = []
    last = None  # smpCnt of the last row
    for smp_cnt, pairs in received:
        ahead = 1 if last is None else smp_cnt - last
        if wrap is not None and last is not None and max(smp_cnt, last) < wrap:
            ahead %= wrap
            if ahead >= wrap // 2:
                ahead -= wrap
        if -_LATE_SAMPLES < ahead <= 0:
            at = len(rows) - 1 + ahead
            if at >= 0 and rows[at] is None:
                rows[at] = pairs
            continue
        if ahead > 0:
            rows += [None] * (ahead - 1)
        rows.append(pairs)
        last = smp_cnt
    out: list[tuple[tuple[int, int], ...]] = []
    for row in rows:
        out.append(row if row is not None else tuple((value, _INVALID) for value, _quality in out[-1]))
    return out


_TWO_PI = 2.0 * math.pi
_NS = 1_000_000_000


def _wrap(angle: float) -> float:
    """``angle`` brought into [-pi, pi) (the native engine does the same operations)."""
    return angle - _TWO_PI * math.floor(angle / _TWO_PI + 0.5)


def _point(phasors: Sequence[tuple[float, float]], channels: int) -> tuple[tuple[float, float], ...]:
    point = tuple((float(m), float(a)) for m, a in phasors)
    if len(point) != channels:
        raise ValueError(f"a point needs {channels} phasors, not {len(point)}")
    if not all(math.isfinite(m) and math.isfinite(a) for m, a in point):
        raise ValueError("a point needs finite magnitudes and angles")
    return point


class Trajectory:
    """Phasors given while the stream runs, sent as waveforms rebuilt from them.

    Each channel sends ``magnitude(t) * cos(2 pi f0 t + angle(t))``, ``t``
    being UNIX time, in engineering units (then ``scale`` and ``quality`` of
    the stream's wave of that channel). ``magnitude`` is the peak value and
    ``angle`` the angle in radians against a cosine at ``f0`` that peaks at
    every whole UNIX second: with ``f0`` the nominal frequency, the
    synchrophasor of IEC/IEEE 60255-118-1 is ``magnitude / sqrt(2)`` at
    ``angle``, and a frequency off nominal is an angle that turns.

    :meth:`push` adds a point (a time in UNIX nanoseconds, one
    ``(magnitude, angle)`` per channel), times increasing. Between two
    points the magnitude and the angle are interpolated linearly, the angle
    by the shorter way round (a step under half a turn: under 25 Hz off
    nominal for points 20 ms apart). Before the first point the stream
    sends its waves. After the last point the magnitude is held and the
    angle goes on turning at the speed of the last two points (held when
    there is one): each sample sent so is counted as an underrun, the
    points having come too late. Points behind the time sent are dropped.

    The publisher pushes to the stream's trajectory before it starts and to
    its engine after (:meth:`Publisher.push`). An engine fills each frame
    one frame period before its time, the first one as it starts: the
    points of the first frames are pushed before the start, the others at
    least a frame period ahead, plus the pusher's own jitter.
    """

    def __init__(self, channels: int, f0: float = 50.0) -> None:
        if channels < 1:
            raise ValueError("a trajectory needs channels")
        self.channels = channels
        self.f0 = float(f0)
        self.underruns = 0
        self._points: collections.deque[tuple[int, tuple[tuple[float, float], ...]]] = collections.deque()
        self._lock = threading.Lock()

    def push(self, t_ns: int, phasors: Sequence[tuple[float, float]]) -> None:
        point = _point(phasors, self.channels)
        with self._lock:
            if self._points and t_ns <= self._points[-1][0]:
                raise ValueError("trajectory points must come in increasing time")
            self._points.append((int(t_ns), point))

    def points(self) -> list[tuple[int, tuple[tuple[float, float], ...]]]:
        with self._lock:
            return list(self._points)

    def values(self, second: int, smp_cnt: int, rate: int, shift_ns: int = 0) -> Optional[list[tuple[float, float]]]:
        """The (magnitude, total angle) of each channel at this sample, ``None`` before the first point.

        The total angle includes ``2 pi f0 t``. Called in increasing time
        (it drops the points behind). ``shift_ns``: the sample is taken that
        much before its label's time (:meth:`Wave.value`).
        """
        # Exact comparisons: point time t_p is at or before the sample when t_p * rate <= key.
        key = second * _NS * rate + smp_cnt * _NS - shift_ns * rate
        with self._lock:
            pts = self._points
            while len(pts) >= 3 and pts[1][0] * rate <= key:
                pts.popleft()
            if not pts or pts[0][0] * rate > key:
                return None
            if len(pts) >= 2 and pts[1][0] * rate > key:
                (ta, a), (tb, b) = pts[0], pts[1]
                w = (float(second * _NS - ta - shift_ns) + smp_cnt * 1e9 / rate) / float(tb - ta)
                out = [(ma + w * (mb - ma), pa + w * _wrap(pb - pa)) for (ma, pa), (mb, pb) in zip(a, b)]
            else:
                self.underruns += 1
                ta, a = pts[-1]
                if len(pts) >= 2:
                    tp, p = pts[-2]
                    w = (float(second * _NS - ta - shift_ns) + smp_cnt * 1e9 / rate) / float(ta - tp)
                    out = [(ma, pa + w * _wrap(pa - pp)) for (ma, pa), (_mp, pp) in zip(a, p)]
                else:
                    out = list(a)
        cycles = math.fmod(self.f0 * second, 1.0) + self.f0 * smp_cnt / rate - self.f0 * shift_ns / 1e9
        return [(m, _TWO_PI * cycles + angle) for m, angle in out]


@dataclass(frozen=True)
class ClockState:
    """A merging unit's clock from true UNIX time ``at_ns`` on.

    Its time is true time plus ``offset_ns``, plus ``drift_ppb`` ns for
    each second past ``at_ns`` (a clock in holdover, its oscillator off).
    ``smp_synch`` is the smpSynch every stream sends from then on (0 none,
    1 local, 2 global; ``None``: each stream's own).
    """

    at_ns: int
    offset_ns: int = 0
    drift_ppb: float = 0.0
    smp_synch: Optional[int] = None

    def __post_init__(self) -> None:
        if self.smp_synch is not None and not 0 <= self.smp_synch <= 255:
            raise ValueError("smp_synch must be an octet")
        if not -1e8 < self.drift_ppb < 1e8:
            raise ValueError("drift_ppb must be under 10 % in size")

    def offset_at_label(self, label_ns: int) -> int:
        """The offset (ns) of the sample labelled ``label_ns``: its true time is ``label_ns`` minus it."""
        if self.drift_ppb == 0.0:
            return self.offset_ns
        d = self.drift_ppb * 1e-9
        return self.offset_ns + round(d * float(label_ns - self.offset_ns - self.at_ns) / (1.0 + d))

    def offset_at(self, t_ns: int) -> int:
        """The offset (ns) at true time ``t_ns``."""
        if self.drift_ppb == 0.0:
            return self.offset_ns
        return self.offset_ns + round(self.drift_ppb * 1e-9 * float(t_ns - self.at_ns))

    def label_at(self, t_ns: int, rate: int) -> int:
        """The first sample number (second * rate + smpCnt) taken at or after true time ``t_ns``."""
        return -((-(t_ns + self.offset_at(t_ns)) * rate) // _NS)


class Clock:
    """The merging unit's clock of a :class:`Publisher`: states in true time, one after the other.

    A frame is sent at the true time its first sample is taken; each sample
    carries the merging unit's time as its second and smpCnt, and the value
    of the signal at the true time it is taken. Before the first state the
    clock is true time. A state that moves the clock ahead makes smpCnt
    skip the samples between, one that moves it back sends the samples of
    the time it goes back again (repeated smpCnt). The engines change state
    between two frames: at the first frame whose time under the old state
    reaches ``at_ns``, from the first sample the new state takes at or
    after that frame's time.

    Playback and fault rows, which are on the true sample grid, are taken
    at the nearest sample; waves and trajectories at the exact time.
    """

    def __init__(self, states: Iterable[ClockState] = ()) -> None:
        self._states: list[ClockState] = []  # in increasing at_ns: found by bisection, every frame
        self._lock = threading.Lock()
        for st in states:
            self.set(st)

    def set(self, state: ClockState) -> None:
        """Add a state; their ``at_ns`` must increase."""
        with self._lock:
            if self._states and state.at_ns <= self._states[-1].at_ns:
                raise ValueError("clock states must come in increasing time")
            self._states.append(state)

    def states(self) -> list[ClockState]:
        with self._lock:
            return list(self._states)

    def next_after(self, current: ClockState) -> Optional[ClockState]:
        """The state that follows ``current``."""
        with self._lock:
            i = bisect.bisect_right(self._states, current.at_ns, key=_at_ns)
            return self._states[i] if i < len(self._states) else None


def _at_ns(state: ClockState) -> int:
    return state.at_ns


TRUE_TIME = ClockState(at_ns=-(1 << 62))  # the clock before any state: true time
# A frame sent this late (ns) makes an engine skip to the frame now due, where it would send every frame in between.
RESYNC_NS = 1_000_000_000


def _label_ns(n: int, rate: int) -> int:
    """UNIX nanoseconds of sample number ``n`` (second * rate + smpCnt), as the deadlines are computed."""
    second, smp = divmod(n, rate)
    return second * _NS + smp * _NS // rate


@dataclass
class SvStream:
    """One SV stream. ``waves`` gives the channels in data set order.

    ``trajectory``, when given, replaces the waves' values once its first
    point is reached (the waves still give each channel's scale and
    quality); a playback goes before it, and it before the fault.
    """

    sv_id: str
    app_id: int
    dst_mac: str
    src_mac: str
    waves: Sequence[Wave]
    conf_rev: int = 1
    smp_synch: int = sv.SMP_SYNCH_NONE
    vlan_id: Optional[int] = None
    vlan_priority: Optional[int] = None
    dat_set: Optional[str] = None
    simulation: bool = False
    fault: Optional[Fault] = None
    playback: Optional[Playback] = None
    trajectory: Optional[Trajectory] = None

    def __post_init__(self) -> None:
        if self.trajectory is not None and self.trajectory.channels != len(self.waves):
            raise ValueError("the trajectory must have as many channels as the stream")

    def waves_at(self, second: int, smp_cnt: int, rate: int) -> Sequence[Wave]:
        if self.fault is not None and self.fault.active(second, smp_cnt, rate):
            return self.fault.waves
        return self.waves


def three_phase(
    *,
    i_peak: float,
    v_peak: float,
    freq_hz: float = 50.0,
    i_lag_deg: float = 0.0,
    layout: str = "6I3U",
    ia_peak: Optional[float] = None,
    ia_lag_deg: Optional[float] = None,
    va_peak: Optional[float] = None,
    i_scale: float = _I_SCALE,
    v_scale: float = _V_SCALE,
) -> tuple[Wave, ...]:
    """Balanced three-phase channels, phase A optionally overridden (e.g. for a fault).

    ``layout`` "6I3U" (IEC 61869-9 F6I3U: Ia Ib Ic Ires In Ih Va Vb Vc) or
    "4I4U" (9-2LE: Ia Ib Ic In Va Vb Vc Vn). Currents lag the voltages by
    ``i_lag_deg``; Ires (and In in 4I4U) is the sum of the three currents.
    """

    def current(peak: float, lag: float, shift: float) -> Wave:
        return Wave(peak, -lag - shift, freq_hz, scale=i_scale)

    ia = current(i_peak if ia_peak is None else ia_peak, i_lag_deg if ia_lag_deg is None else ia_lag_deg, 0.0)
    ib = current(i_peak, i_lag_deg, 120.0)
    ic = current(i_peak, i_lag_deg, 240.0)
    residual = _phasor_sum((ia, ib, ic), freq_hz, i_scale)
    va = Wave(v_peak if va_peak is None else va_peak, 0.0, freq_hz, scale=v_scale)
    vb = Wave(v_peak, -120.0, freq_hz, scale=v_scale)
    vc = Wave(v_peak, -240.0, freq_hz, scale=v_scale)
    zero_i = Wave(scale=i_scale)
    if layout.upper() == "6I3U":
        return (ia, ib, ic, residual, zero_i, zero_i, va, vb, vc)
    if layout.upper() == "4I4U":
        return (ia, ib, ic, residual, va, vb, vc, _phasor_sum((va, vb, vc), freq_hz, v_scale))
    raise ValueError(f"unknown layout {layout!r} (6I3U or 4I4U)")


def _phasor_sum(waves: Sequence[Wave], freq_hz: float, scale: float) -> Wave:
    re = sum(w.amplitude * math.cos(math.radians(w.phase_deg)) for w in waves)
    im = sum(w.amplitude * math.sin(math.radians(w.phase_deg)) for w in waves)
    amplitude = math.hypot(re, im)
    if amplitude < 1e-9:
        return Wave(freq_hz=freq_hz, scale=scale)
    return Wave(amplitude, math.degrees(math.atan2(im, re)), freq_hz, scale=scale)


def _int32(value: float) -> int:
    """``value`` rounded (half to even), held to an INT32, 0 for NaN: as the native engine does."""
    if value != value:
        return 0
    return round(max(-2147483648.0, min(2147483647.0, value)))


# --- frames ------------------------------------------------------------------


@dataclass(frozen=True)
class Template:
    """An encoded frame and where each ASDU keeps its smpCnt (2 bytes) and samples (8 bytes per channel)."""

    frame: bytes
    smp_cnt_offsets: tuple[int, ...]
    sample_offsets: tuple[int, ...]
    channels: int
    smp_synch_offsets: tuple[int, ...] = ()


def build_template(stream: SvStream, asdus_per_frame: int, rate: int) -> Template:
    """Encode one frame of ``stream`` with zero samples and locate its variable fields."""
    if not 1 <= asdus_per_frame <= 16:
        raise ValueError("asdus_per_frame must be 1 to 16")
    channels = len(stream.waves)
    if stream.fault is not None and len(stream.fault.waves) != channels:
        raise ValueError("the fault waves must have as many channels as the stream")
    if stream.playback is not None and stream.playback.channels != channels:
        raise ValueError("the playback must have as many channels as the stream")
    asdu = sv.SvAsdu(
        sv_id=stream.sv_id,
        smp_cnt=0,
        conf_rev=stream.conf_rev,
        smp_synch=stream.smp_synch,
        sample=bytes(8 * channels),
        dat_set=stream.dat_set,
    )
    frame = sv.encode_sv_frame(
        sv.SvPDU([asdu] * asdus_per_frame),
        dst_mac=stream.dst_mac,
        src_mac=stream.src_mac,
        app_id=stream.app_id,
        vlan_id=stream.vlan_id,
        vlan_priority=stream.vlan_priority,
    )
    if stream.simulation:
        frame = _set_reserved1(frame, SIMULATION_BIT)
    smp_offsets, sample_offsets, synch_offsets = _locate(frame, asdus_per_frame)
    return Template(frame, tuple(smp_offsets), tuple(sample_offsets), channels, tuple(synch_offsets))


def _set_reserved1(frame: bytes, bits: int) -> bytes:
    at = 18 if frame[12:14] == b"\x81\x00" else 14
    reserved1 = int.from_bytes(frame[at + 4 : at + 6], "big") | bits
    return frame[: at + 4] + reserved1.to_bytes(2, "big") + frame[at + 6 :]


def _locate(frame: bytes, asdus: int) -> tuple[list[int], list[int], list[int]]:
    """Offsets of smpCnt, sample and smpSynch in each ASDU of an encoded SV frame."""
    header = (18 if frame[12:14] == b"\x81\x00" else 14) + 8
    sav = ber.decode_tlv(frame, header)
    sav_start = sav.end - len(sav.value)
    seq = next(t for t in _tlvs_at(frame, sav_start, sav.end) if t.tag == 0xA2)
    smp_offsets, sample_offsets, synch_offsets = [], [], []
    for item in _tlvs_at(frame, seq.end - len(seq.value), seq.end):
        for fld in _tlvs_at(frame, item.end - len(item.value), item.end):
            if fld.tag == 0x82:
                smp_offsets.append(fld.end - len(fld.value))
            elif fld.tag == 0x85:
                synch_offsets.append(fld.end - len(fld.value))
            elif fld.tag == 0x87:
                sample_offsets.append(fld.end - len(fld.value))
    if len(smp_offsets) != asdus or len(sample_offsets) != asdus or len(synch_offsets) != asdus:
        raise ValueError("unexpected SV frame layout")
    return smp_offsets, sample_offsets, synch_offsets


def _tlvs_at(data: bytes, start: int, end: int) -> list[ber.Tlv]:
    out, offset = [], start
    while offset < end:
        tlv = ber.decode_tlv(data, offset)
        out.append(tlv)
        offset = tlv.end
    return out


def sample_values(stream: SvStream, second: int, smp_cnt: int, rate: int, shift_ns: int = 0) -> list[int]:
    """The INT32 values of every channel of ``stream`` at one sample (``shift_ns``: :meth:`Wave.value`)."""
    return [value for value, _quality in _samples(stream, second, smp_cnt, rate, shift_ns)]


def _true_sample(second: int, smp_cnt: int, rate: int, shift_ns: int) -> tuple[int, int]:
    """The (second, smpCnt) of the true sample grid nearest the time a shifted sample is taken."""
    if shift_ns == 0:
        return second, smp_cnt
    back = (shift_ns * rate + _NS // 2) // _NS
    return divmod(second * rate + smp_cnt - back, rate)


def _samples(stream: SvStream, second: int, smp_cnt: int, rate: int, shift_ns: int = 0) -> list[tuple[int, int]]:
    playback = stream.playback
    if playback is not None:
        row = playback.index(*_true_sample(second, smp_cnt, rate, shift_ns), rate)
        if row is not None:
            qualities = playback.qualities[row] if playback.qualities is not None else [w.quality for w in stream.waves]
            return list(zip(playback.values[row], qualities))
    if stream.trajectory is not None:
        phasors = stream.trajectory.values(second, smp_cnt, rate, shift_ns)
        if phasors is not None:
            return [(_int32(m * math.cos(angle) * w.scale), w.quality) for (m, angle), w in zip(phasors, stream.waves)]
    waves = stream.waves_at(*_true_sample(second, smp_cnt, rate, shift_ns), rate)
    return [(w.value(second, smp_cnt, rate, shift_ns), w.quality) for w in waves]


def render_frame(template: Template, stream: SvStream, second: int, first_smp: int, rate: int,
                 shift_ns: int = 0, smp_synch: Optional[int] = None) -> bytes:
    """The frame carrying samples ``first_smp``, ``first_smp + 1``... of UNIX second ``second``.

    ``shift_ns`` and ``smp_synch`` come from the publisher's :class:`Clock`:
    the samples are taken ``shift_ns`` before their labels' time, and
    ``smp_synch``, when given, replaces the stream's own.
    """
    frame = bytearray(template.frame)
    for i, (smp_at, sample_at) in enumerate(zip(template.smp_cnt_offsets, template.sample_offsets)):
        sec, smp = divmod(first_smp + i, rate)
        sec += second
        struct.pack_into("!H", frame, smp_at, smp)
        for ch, (value, quality) in enumerate(_samples(stream, sec, smp, rate, shift_ns)):
            struct.pack_into("!iI", frame, sample_at + 8 * ch, value, quality)
    if smp_synch is not None:
        for at in template.smp_synch_offsets:
            frame[at] = smp_synch
    return bytes(frame)


# --- publisher ---------------------------------------------------------------


def native_available() -> bool:
    """Whether the real-time engine (``open61850-rt``) is installed."""
    try:
        import open61850_rt  # noqa: F401
    except ImportError:
        return False
    return True


@dataclass
class PublisherStats:
    frames_sent: int = 0
    send_errors: int = 0
    late_frames: int = 0  # sent more than one frame period after their time
    max_lateness_ns: int = 0
    trajectory_underruns: int = 0  # samples sent past a trajectory's last point
    skipped_frames: int = 0  # frames of each stream skipped after one sent more than RESYNC_NS late
    engine: str = ""


_MAX_RATE = 65536  # smpCnt goes from 0 to the rate less one, in 16 bits


@dataclass
class Publisher:
    """Sends SV streams from ``iface``.

    ``engine`` "auto" takes the native engine when installed, else Python.
    ``rt_priority`` (1-99, SCHED_FIFO) and ``cpu`` apply to the native engine.
    ``clock`` is the merging unit's clock against true time (:class:`Clock`;
    true time when it has no state), changed while running by :meth:`set_clock`.
    """

    iface: str
    rate: int = 4800
    asdus_per_frame: int = 2
    engine: str = "auto"
    rt_priority: Optional[int] = None
    cpu: Optional[int] = None
    streams: list[SvStream] = field(default_factory=list)
    clock: Clock = field(default_factory=Clock)

    def __post_init__(self) -> None:
        if not 1 <= self.asdus_per_frame <= 16:
            raise ValueError("asdus_per_frame must be 1 to 16")
        if not 1 <= self.rate <= _MAX_RATE:
            raise ValueError(f"rate must be 1 to {_MAX_RATE}: smpCnt has 16 bits")
        if self.rate % self.asdus_per_frame:
            raise ValueError("rate must be a multiple of asdus_per_frame")
        if self.engine not in ("auto", "native", "python"):
            raise ValueError("engine must be auto, native or python")
        self._runner: Any = None

    def add(self, stream: SvStream) -> None:
        if self._runner is not None:
            raise RuntimeError("add the streams before start()")
        self.streams.append(stream)

    @property
    def engine_name(self) -> str:
        if self.engine != "auto":
            return self.engine
        return "native" if native_available() else "python"

    def start(self, at_second: Optional[int] = None) -> None:
        """Start sending at the next whole second (or at UNIX second ``at_second``).

        A start that fails (no such interface, no permission) can be tried again.
        """
        if self._runner is not None:
            raise RuntimeError("already started")
        if not self.streams:
            raise ValueError("no stream to publish")
        start = at_second if at_second is not None else int(time.time()) + 1
        streams = [_resolve_playback(s, start) for s in self.streams]
        templates = [build_template(s, self.asdus_per_frame, self.rate) for s in streams]
        runner: Any
        if self.engine_name == "native":
            import open61850_rt

            version = tuple(int(x) for x in open61850_rt.__version__.split(".")[:2])
            if version < (0, 4) and any(s.playback is not None for s in self.streams):
                raise RuntimeError(f"open61850-rt {open61850_rt.__version__} cannot play back samples: 0.4 or later")
            if not hasattr(open61850_rt.Engine, "push") and any(s.trajectory is not None for s in self.streams):
                raise RuntimeError(f"open61850-rt {open61850_rt.__version__} cannot follow a trajectory: 0.9.19 or later")
            clock_states = self.clock.states()
            if not hasattr(open61850_rt.Engine, "set_clock") and clock_states:
                raise RuntimeError(f"open61850-rt {open61850_rt.__version__} has no merging unit clock: 0.9.22 or later")

            runner = open61850_rt.Engine(
                self.iface, self.rate, self.asdus_per_frame, _native_streams(streams, templates, self.rate),
                start, self.rt_priority, self.cpu,
            )
            for st in clock_states:
                runner.set_clock(*_native_clock_state(st))
        else:
            runner = _PythonEngine(self.iface, self.rate, self.asdus_per_frame, streams, templates, start, self.clock)
        runner.start()
        self.streams, self._runner = streams, runner

    def stop(self) -> None:
        if self._runner is not None:
            self._runner.stop()

    def push(self, stream: int, t_ns: int, phasors: Sequence[tuple[float, float]]) -> None:
        """Add a point to the trajectory of stream number ``stream`` (see :class:`Trajectory`).

        Before :meth:`start` the point goes to the stream's trajectory, after
        it to the engine that sends it.
        """
        trajectory = self.streams[stream].trajectory
        if trajectory is None:
            raise ValueError(f"stream {stream} has no trajectory")
        if self._runner is not None and self.engine_name == "native":
            self._runner.push(stream, int(t_ns), list(_point(phasors, trajectory.channels)))
        else:
            trajectory.push(t_ns, phasors)

    def set_clock(self, state: ClockState) -> None:
        """Add a state to the merging unit's clock (:class:`Clock`), before :meth:`start` or while running."""
        self.clock.set(state)
        if self._runner is not None and self.engine_name == "native":
            self._runner.set_clock(*_native_clock_state(state))

    def stats(self) -> PublisherStats:
        if self._runner is None:
            return PublisherStats(engine=self.engine_name)
        known = {f.name for f in dataclasses.fields(PublisherStats)}
        return PublisherStats(**{k: v for k, v in self._runner.stats().items() if k in known}, engine=self.engine_name)

    def __enter__(self) -> Publisher:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.stop()


def _resolve_playback(stream: SvStream, start: int) -> SvStream:
    """A playback without start second begins when the publisher does."""
    if stream.playback is None or stream.playback.start_second is not None:
        return stream
    return dataclasses.replace(stream, playback=dataclasses.replace(stream.playback, start_second=start))


def _native_clock_state(st: ClockState) -> tuple[int, int, float, int]:
    """A clock state as the native engine takes it (smpSynch -1: each stream's own)."""
    return st.at_ns, st.offset_ns, st.drift_ppb, -1 if st.smp_synch is None else st.smp_synch


def _native_streams(streams: Sequence[SvStream], templates: Sequence[Template], rate: int) -> list[dict[str, Any]]:
    """The plain data the native engine takes (see open61850_rt.Engine)."""

    def waves(ws: Sequence[Wave]) -> list[tuple[float, float, float, float, float, int]]:
        return [(w.amplitude, w.phase_deg, w.freq_hz, w.offset, w.scale, w.quality) for w in ws]

    out = []
    for stream, template in zip(streams, templates):
        fault = None
        if stream.fault is not None:
            f = stream.fault
            fault = {"waves": waves(f.waves), "cycle_s": f.cycle_s, "offset_s": f.offset_s,
                     "start_smp": f.start_smp, "duration_s": f.duration_s}
        playback = None
        pb = stream.playback
        if pb is not None and pb.start_second is not None:
            playback = {
                # Native-endian 32-bit integers, one row after the other.
                "values": pb.values.tobytes("i") if isinstance(pb.values, PackedRows) else
                array.array("i", [v for row in pb.values for v in row]).tobytes(),
                "qualities": None if pb.qualities is None else
                pb.qualities.tobytes("I") if isinstance(pb.qualities, PackedRows) else
                array.array("I", [q for row in pb.qualities for q in row]).tobytes(),
                "channels": pb.channels,
                "start": pb.start_second * rate + pb.start_smp,
                "period": None if pb.repeat_s is None else pb.repeat_s * rate,
            }
        trajectory = None
        if stream.trajectory is not None:
            trajectory = {"f0": stream.trajectory.f0, "points": [(t, list(p)) for t, p in stream.trajectory.points()]}
        out.append({
            "frame": template.frame,
            "smp_cnt_offsets": list(template.smp_cnt_offsets),
            "smp_synch_offsets": list(template.smp_synch_offsets),
            "sample_offsets": list(template.sample_offsets),
            "waves": waves(stream.waves),
            "fault": fault,
            "playback": playback,
            "trajectory": trajectory,
        })
    return out


def _clock_start(clock: Clock, start_second: int, rate: int) -> tuple[ClockState, int]:
    """The clock's state at the start and the number of the first sample sent."""
    start_ns = start_second * _NS
    state = TRUE_TIME
    while (nxt := clock.next_after(state)) is not None and nxt.at_ns <= start_ns:
        state = nxt
    return state, state.label_at(start_ns, rate)


def _clock_next(clock: Clock, state: ClockState, n: int, rate: int) -> tuple[ClockState, int, int, int]:
    """For the frame of sample number ``n``: the clock state, the sample number, its shift and its send time.

    The state changes when the frame's true time reaches the next state's
    ``at_ns``: the frame then starts at the first sample the new state takes
    at or after that frame's true time, so that a change in the middle of a
    frame sends no sample twice unless the clock went back.
    The native engine does the same operations (``Clock`` in native/src/lib.rs).
    """
    label = _label_ns(n, rate)
    shift = state.offset_at_label(label)
    while (nxt := clock.next_after(state)) is not None and label - shift >= nxt.at_ns:
        state = nxt
        n = state.label_at(label - shift, rate)
        label = _label_ns(n, rate)
        shift = state.offset_at_label(label)
    return state, n, shift, label - shift


class _PythonEngine:
    def __init__(
        self, iface: str, rate: int, asdus: int, streams: Sequence[SvStream], templates: Sequence[Template], start: int,
        clock: Optional[Clock] = None,
    ) -> None:
        self.iface, self.rate, self.asdus = iface, rate, asdus
        self.streams, self.templates, self.start_second = list(streams), list(templates), start
        self.clock = clock if clock is not None else Clock()
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._stats = {"frames_sent": 0, "send_errors": 0, "late_frames": 0, "max_lateness_ns": 0, "skipped_frames": 0}
        self._lock = threading.Lock()

    def start(self) -> None:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
        try:
            sock.bind((self.iface, 0))
        except OSError:
            sock.close()
            raise
        self._thread = threading.Thread(target=self._run, args=(sock,), name="sv-publisher", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5)

    def stats(self) -> dict[str, int]:
        with self._lock:
            stats = dict(self._stats)
        stats["trajectory_underruns"] = sum(s.trajectory.underruns for s in self.streams if s.trajectory is not None)
        return stats

    def _run(self, sock: socket.socket) -> None:
        period_ns = 1_000_000_000 * self.asdus // self.rate
        rate = self.rate
        # Each deadline is computed from the sample number, so rounding never accumulates.
        state, n = _clock_start(self.clock, self.start_second, rate)
        with sock:
            while not self._stop.is_set():
                state, n, shift, target = _clock_next(self.clock, state, n, rate)
                second, first = divmod(n, rate)
                delay = target - time.time_ns()
                if delay > 0:
                    if self._stop.wait(delay / 1e9):
                        break
                lateness = time.time_ns() - target
                sent = errors = 0
                for stream, template in zip(self.streams, self.templates):
                    try:
                        sock.send(render_frame(template, stream, second, first, rate, shift, state.smp_synch))
                        sent += 1
                    except OSError:
                        errors += 1
                with self._lock:
                    s = self._stats
                    s["frames_sent"] += sent
                    s["send_errors"] += errors
                    s["max_lateness_ns"] = max(s["max_lateness_ns"], lateness)
                    if lateness > period_ns:
                        s["late_frames"] += sent
                    skip = lateness // period_ns if lateness > RESYNC_NS else 0
                    s["skipped_frames"] += skip
                n += self.asdus * (1 + skip)


# --- command line ------------------------------------------------------------


def _int_auto(text: str) -> int:
    return int(text, 0)


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="open61850-sv",
        description="Publish one Sampled Values stream until stopped (SIGINT or SIGTERM). "
        "Options follow PO's rt_sender; waveforms are aligned on the UNIX epoch.",
    )
    p.add_argument("iface")
    p.add_argument("src_mac")
    p.add_argument("dst_mac")
    p.add_argument("svid")
    p.add_argument("--appid", type=_int_auto, required=True)
    p.add_argument("--conf-rev", type=_int_auto, required=True)
    p.add_argument("--smp-synch", type=int, default=0, choices=(0, 1, 2))
    p.add_argument("--vlan-id", type=int)
    p.add_argument("--vlan-priority", type=int, default=0)
    p.add_argument("--dat-set")
    p.add_argument("--simulation", action="store_true", help="set the Simulate bit (Reserved1)")
    p.add_argument("--rate", type=int, default=4800, help="samples per second (default 4800)")
    p.add_argument("--asdus", type=int, default=2, help="ASDUs per frame (default 2)")
    p.add_argument("--layout", default="6I3U", choices=("6I3U", "4I4U"))
    p.add_argument("--freq", type=float, default=50.0, help="Hz; 0 sends zeros")
    p.add_argument("--zero", action="store_true", help="send zeros")
    p.add_argument("--i-peak", type=float, default=10.0, help="peak current, A")
    p.add_argument("--v-peak", type=float, default=100.0, help="peak phase voltage, V")
    p.add_argument("--phase", type=float, default=0.0, help="current lag behind voltage, degrees")
    p.add_argument("--fault", action="store_true", help="periodic fault on phase A")
    p.add_argument("--fault-i-peak", type=float, default=0.0)
    p.add_argument("--fault-v-peak", type=float, default=0.0)
    p.add_argument("--fault-phase", type=float, default=0.0, help="phase A current lag during the fault")
    p.add_argument("--fault-cycle", type=int, default=2, help="seconds between fault starts")
    p.add_argument("--fault-smpcnt", type=int, default=0, help="smpCnt of the first fault sample")
    p.add_argument("--fault-offset", type=int, default=0, help="seconds into the cycle")
    p.add_argument("--replay-pcap", metavar="FILE", help="replay the samples of an SV stream captured in a pcap/pcapng")
    p.add_argument("--replay-svid", help="svID to take from --replay-pcap (default: SVID)")
    p.add_argument("--comtrade", metavar="CFG", help="replay a COMTRADE record, resampled to --rate")
    p.add_argument("--comtrade-channels", metavar="A,B,...",
                   help="record channel (ch_id or index from 0) for each stream channel, empty for zero")
    p.add_argument("--replay-delay", type=int, default=0, help="seconds after the start before the replay")
    p.add_argument("--replay-repeat", type=int, help="replay again every this many seconds")
    p.add_argument("--rt-priority", type=int, help="SCHED_FIFO priority of the sending thread (native engine)")
    p.add_argument("--cpu", type=int, help="pin the sending thread to this CPU (native engine)")
    p.add_argument("--engine", default="auto", choices=("auto", "native", "python"))
    p.add_argument("--duration", type=float, help="stop after this many seconds")
    p.add_argument("--dump", action="store_true", help="print the first frame in hex and exit")
    return p


def playback_from_args(args: argparse.Namespace, channels: Sequence[Wave], start: int) -> Optional[Playback]:
    """The --replay-pcap or --comtrade playback, starting ``--replay-delay`` seconds after ``start``."""
    timing = {"start_second": start + args.replay_delay, "repeat_s": args.replay_repeat}
    if args.replay_pcap and args.comtrade:
        raise SystemExit("open61850-sv: --replay-pcap and --comtrade exclude each other")
    if args.replay_pcap:
        from .pcap import read_pcap

        frames = (f.data for f in read_pcap(args.replay_pcap))
        return Playback.from_sv_frames(frames, args.replay_svid or args.svid, rate=args.rate, **timing)
    if args.comtrade:
        from .comtrade import load_comtrade

        refs: list[Union[int, str, None]] = []
        for text in (args.comtrade_channels or "").split(","):
            text = text.strip()
            refs.append(None if not text else int(text) if text.isdigit() else text)
        if len(refs) != len(channels):
            raise SystemExit(f"open61850-sv: --comtrade-channels needs {len(channels)} entries for {args.layout}")
        record = load_comtrade(args.comtrade)
        return Playback.from_comtrade(record, refs, args.rate, [w.scale for w in channels], **timing)
    return None


def stream_from_args(args: argparse.Namespace) -> SvStream:
    freq = 0.0 if args.zero else args.freq
    waves = three_phase(i_peak=args.i_peak, v_peak=args.v_peak, freq_hz=freq, i_lag_deg=args.phase, layout=args.layout)
    if freq == 0.0:
        waves = tuple(Wave(freq_hz=0.0, scale=w.scale) for w in waves)
    fault = None
    if args.fault:
        fault_waves = three_phase(i_peak=args.i_peak, v_peak=args.v_peak, freq_hz=freq, i_lag_deg=args.phase,
                                  layout=args.layout, ia_peak=args.fault_i_peak, ia_lag_deg=args.fault_phase,
                                  va_peak=args.fault_v_peak)
        if freq == 0.0:
            fault_waves = waves
        fault = Fault(fault_waves, cycle_s=args.fault_cycle, offset_s=args.fault_offset, start_smp=args.fault_smpcnt)
    return SvStream(
        sv_id=args.svid, app_id=args.appid, dst_mac=args.dst_mac, src_mac=args.src_mac, waves=waves,
        conf_rev=args.conf_rev, smp_synch=args.smp_synch, vlan_id=args.vlan_id,
        vlan_priority=args.vlan_priority if args.vlan_id is not None else None,
        dat_set=args.dat_set, simulation=args.simulation, fault=fault,
    )


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = _parser().parse_args(argv)
    stream = stream_from_args(args)
    start = int(time.time()) + 1
    playback = playback_from_args(args, stream.waves, start)
    if playback is not None:
        stream = dataclasses.replace(stream, playback=playback)
    if args.dump:
        template = build_template(stream, args.asdus, args.rate)
        print(render_frame(template, stream, int(time.time()), 0, args.rate).hex())
        return 0
    publisher = Publisher(args.iface, rate=args.rate, asdus_per_frame=args.asdus, engine=args.engine,
                          rt_priority=args.rt_priority, cpu=args.cpu)
    publisher.add(stream)
    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())
    start = max(start, int(time.time()) + 1)
    if playback is not None and playback.start_second != start + args.replay_delay:  # loading took a while
        stream = dataclasses.replace(stream, playback=dataclasses.replace(playback, start_second=start + args.replay_delay))
        publisher.streams[0] = stream
    publisher.start(at_second=start)
    vlan = f"VLAN {args.vlan_id} priority {args.vlan_priority}" if args.vlan_id is not None else "no VLAN"
    print(f"open61850-sv: {args.svid} APPID 0x{args.appid:04x} on {args.iface} ({vlan}), {args.rate} samples/s, "
          f"{args.asdus} ASDUs per frame, {args.layout}, engine {publisher.engine_name}, from {start}", file=sys.stderr)
    if playback is not None:
        again = f", every {args.replay_repeat} s" if args.replay_repeat else ""
        print(f"open61850-sv: replaying {len(playback.values)} samples from {start + args.replay_delay}{again}",
              file=sys.stderr)
    stop.wait(None if args.duration is None else max(0.0, start + args.duration - time.time()))
    publisher.stop()
    print(f"open61850-sv: {publisher.stats()}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
