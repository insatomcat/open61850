# Copyright 2026 Florent Carli
# SPDX-License-Identifier: Apache-2.0

"""COMTRADE records (IEEE C37.111 / IEC 60255-24), read and written with no dependency.

A record is a ``.cfg`` file (channels, rates, times, data format) and a
``.dat`` file (the samples), in ASCII, BINARY (16 bits), BINARY32 or
FLOAT32; revisions 1991, 1999 and 2013 (``.cff`` single files are not
read). :func:`load_comtrade` returns a :class:`Comtrade` whose analog
channels come out in primary or secondary values, with the time of every
sample. :func:`resample` puts a channel on a regular grid, which is how a
fault record becomes Sampled Values (:meth:`open61850.sv_publisher.Playback.from_comtrade`)::

    record = load_comtrade("fault.cfg")
    print(record.analog_channels[0].ch_id, record.analog(0)[:5])

:func:`save_comtrade` writes a :class:`Comtrade` back, in revision 1999 or
2013 (a disturbance recorder's output). :func:`viewer_script` is the same
reading in a browser, with a viewer that draws a record in a page.
"""

from __future__ import annotations

import bisect
import contextlib
import math
import os
import struct
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Optional, Union

__all__ = [
    "AnalogChannel",
    "DigitalChannel",
    "Comtrade",
    "ComtradeError",
    "load_comtrade",
    "parse_cfg",
    "resample",
    "save_comtrade",
    "viewer_script",
]


class ComtradeError(ValueError):
    """The files do not follow C37.111."""


@dataclass
class AnalogChannel:
    index: int  # An, from 1
    ch_id: str
    phase: str
    ccbm: str
    unit: str
    a: float  # value = a * raw + b, in the file's primary or secondary values (ps)
    b: float
    skew_us: float
    min: float
    max: float
    primary: float = 1.0
    secondary: float = 1.0
    ps: str = "P"


@dataclass
class DigitalChannel:
    index: int
    ch_id: str
    phase: str
    ccbm: str
    normal: int


@dataclass
class Comtrade:
    station: str
    device: str
    revision: str
    analog_channels: list[AnalogChannel]
    digital_channels: list[DigitalChannel]
    frequency: float
    rates: list[tuple[float, int]]  # (samples per second, last sample number)
    start: Optional[datetime]
    trigger: Optional[datetime]
    data_format: str
    timemult: float = 1.0
    numbers: list[int] = field(default_factory=list)
    timestamps: list[Optional[int]] = field(default_factory=list)  # in microseconds times timemult
    raw_analog: list[list[Optional[float]]] = field(default_factory=list)  # per channel, None = missing
    raw_digital: list[list[int]] = field(default_factory=list)
    # Revision 2013: the time code and local code (offsets from UTC, "-5h30"), the time quality (a hex digit,
    # 0 locked, F clock failure) and the leap second indicator; None when the file has no such lines.
    time_code: Optional[str] = None
    local_code: Optional[str] = None
    tmq_code: Optional[str] = None
    leap_second: Optional[int] = None

    def _channel(self, ref: Union[int, str]) -> int:
        if isinstance(ref, int):
            if not 0 <= ref < len(self.analog_channels):
                raise IndexError(f"no analog channel {ref}")
            return ref
        for i, channel in enumerate(self.analog_channels):
            if channel.ch_id == ref:
                return i
        raise KeyError(f"no analog channel {ref!r}")

    def analog(self, ref: Union[int, str], primary: bool = True) -> list[float]:
        """Values of an analog channel (index from 0, or ch_id); missing samples are NaN."""
        i = self._channel(ref)
        channel = self.analog_channels[i]
        factor = 1.0
        if primary and channel.ps.upper() == "S" and channel.secondary:
            factor = channel.primary / channel.secondary
        elif not primary and channel.ps.upper() == "P" and channel.primary:
            factor = channel.secondary / channel.primary
        return [math.nan if raw is None else (channel.a * raw + channel.b) * factor for raw in self.raw_analog[i]]

    def digital(self, ref: Union[int, str]) -> list[int]:
        if isinstance(ref, str):
            ref = next((i for i, c in enumerate(self.digital_channels) if c.ch_id == ref), -1)
            if ref < 0:
                raise KeyError("no such digital channel")
        return self.raw_digital[ref]

    def times(self) -> list[float]:
        """Time of each sample in seconds from the first one: from the rates, else from the timestamps."""
        count = len(self.numbers)
        if self.rates and all(rate > 0 for rate, _ in self.rates):
            out, t, n = [], 0.0, 1
            for rate, last in self.rates:
                while n <= min(last, count):
                    out.append(t)
                    t += 1.0 / rate
                    n += 1
            while len(out) < count:  # samples past the last endsamp keep the last rate
                out.append(t)
                t += 1.0 / self.rates[-1][0]
            return out
        if any(ts is None for ts in self.timestamps):
            raise ComtradeError("no sample rate and missing timestamps")
        first = self.timestamps[0] or 0
        return [((ts or 0) - first) * self.timemult * 1e-6 for ts in self.timestamps]


def _fields(line: str) -> list[str]:
    return [f.strip() for f in line.split(",")]


def _float(text: str, default: float = 0.0) -> float:
    return float(text) if text.strip() else default


def _datetime(text: str, revision: str) -> Optional[datetime]:
    date, _, clock = text.partition(",")
    date, clock = date.strip(), clock.strip()
    if not date or not clock:
        return None
    first, second, year = (int(x) for x in date.split("/"))
    day, month = (second, first) if revision == "1991" else (first, second)
    if year < 100:
        year += 1900 if year >= 70 else 2000
    hms, _, frac = clock.partition(".")
    hour, minute, sec = (int(x) for x in hms.split(":"))
    micro = int((frac + "000000")[:6]) if frac else 0
    return datetime(year, month, day, hour, minute, sec, micro)


def parse_cfg(text: str) -> Comtrade:
    """A record's configuration (no samples yet)."""
    lines = [line.rstrip("\r") for line in text.splitlines()]
    try:
        head = _fields(lines[0])
        revision = head[2] if len(head) > 2 and head[2] else "1991"
        counts = _fields(lines[1])
        total = int(counts[0])
        n_analog = int(counts[1].rstrip("Aa"))
        n_digital = int(counts[2].rstrip("Dd"))
        if n_analog + n_digital != total:
            raise ComtradeError(f"{total} channels announced, {n_analog}A + {n_digital}D given")
        pos = 2
        analog = []
        for _ in range(n_analog):
            f = _fields(lines[pos]) + [""] * 13
            analog.append(AnalogChannel(
                int(f[0]), f[1], f[2], f[3], f[4], _float(f[5], 1.0), _float(f[6]), _float(f[7]),
                _float(f[8]), _float(f[9]), _float(f[10], 1.0), _float(f[11], 1.0), f[12] or "P",
            ))
            pos += 1
        digital = []
        for _ in range(n_digital):
            f = _fields(lines[pos]) + [""] * 5
            if revision == "1991":  # Dn,ch_id,y
                digital.append(DigitalChannel(int(f[0]), f[1], "", "", int(f[2] or 0)))
            else:
                digital.append(DigitalChannel(int(f[0]), f[1], f[2], f[3], int(f[4] or 0)))
            pos += 1
        frequency = _float(lines[pos])
        nrates = int(lines[pos + 1].strip())
        pos += 2
        rates = []
        for _ in range(max(nrates, 1)):  # nrates 0 still has a "0,endsamp" line
            f = _fields(lines[pos])
            rates.append((_float(f[0]), int(f[1])))
            pos += 1
        start = _datetime(lines[pos], revision)
        trigger = _datetime(lines[pos + 1], revision)
        data_format = lines[pos + 2].strip().upper() if pos + 2 < len(lines) else "ASCII"
        timemult = _float(lines[pos + 3], 1.0) if pos + 3 < len(lines) and lines[pos + 3].strip() else 1.0
        codes = _fields(lines[pos + 4]) if pos + 4 < len(lines) and lines[pos + 4].strip() else []
        quality = _fields(lines[pos + 5]) if pos + 5 < len(lines) and lines[pos + 5].strip() else []
    except (IndexError, ValueError) as exc:
        if isinstance(exc, ComtradeError):
            raise
        raise ComtradeError(f"bad .cfg: {exc}") from exc
    if data_format not in ("ASCII", "BINARY", "BINARY32", "FLOAT32"):
        raise ComtradeError(f"unknown data format {data_format!r}")
    if nrates == 0:
        rates = []
    record = Comtrade(head[0], head[1] if len(head) > 1 else "", revision, analog, digital, frequency, rates,
                      start, trigger, data_format, timemult)
    if codes:
        record.time_code, record.local_code = codes[0], codes[1] if len(codes) > 1 else None
    if quality:
        record.tmq_code = quality[0]
        record.leap_second = int(quality[1]) if len(quality) > 1 and quality[1] else None
    return record


def _read_ascii(record: Comtrade, data: bytes) -> None:
    n_a, n_d = len(record.analog_channels), len(record.digital_channels)
    for line in data.decode("latin-1").splitlines():
        if not line.strip() or line.strip() == "\x1a":
            continue
        f = _fields(line)
        if len(f) < 2 + n_a + n_d:
            raise ComtradeError(f"sample line with {len(f)} fields, {2 + n_a + n_d} expected")
        try:
            number, timestamp = int(f[0]), int(f[1]) if f[1] else None
            values = [float(text) if text else None for text in f[2:2 + n_a]]
            states = [int(text) for text in f[2 + n_a:2 + n_a + n_d]]
        except ValueError as exc:
            raise ComtradeError(f"bad sample line {line[:80]!r}: {exc}") from exc
        record.numbers.append(number)
        record.timestamps.append(timestamp)
        for column, value in zip(record.raw_analog, values):
            column.append(None if value is None or value == 99999 or math.isnan(value) else value)
        for channel, state in zip(record.raw_digital, states):
            channel.append(state)


_BINARY = {"BINARY": ("h", -0x8000), "BINARY32": ("i", -0x80000000), "FLOAT32": ("f", None)}


def _read_binary(record: Comtrade, data: bytes) -> None:
    code, missing = _BINARY[record.data_format]
    n_a, n_d = len(record.analog_channels), len(record.digital_channels)
    words = (n_d + 15) // 16
    row = struct.Struct(f"<II{n_a}{code}{words}H")
    if len(data) % row.size:
        raise ComtradeError(f".dat of {len(data)} bytes is not a whole number of {row.size}-byte samples")
    for values in row.iter_unpack(data):
        record.numbers.append(values[0])
        record.timestamps.append(None if values[1] == 0xFFFFFFFF else values[1])
        for i in range(n_a):
            raw = values[2 + i]
            record.raw_analog[i].append(None if raw == missing or (missing is None and math.isnan(raw)) else raw)
        for i in range(n_d):
            record.raw_digital[i].append((values[2 + n_a + i // 16] >> (i % 16)) & 1)


def load_comtrade(cfg: Union[str, Path], dat: Union[str, Path, None] = None) -> Comtrade:
    """Read ``cfg`` and its data file (``dat``, by default the ``.cfg`` with a ``.dat`` suffix, any case)."""
    cfg_path = Path(cfg)
    record = parse_cfg(cfg_path.read_bytes().decode("latin-1"))
    if dat is None:
        candidates = [cfg_path.with_suffix(s) for s in (".dat", ".DAT", ".Dat")]
        dat = next((c for c in candidates if c.exists()), candidates[0])
    data = Path(dat).read_bytes()
    record.raw_analog = [[] for _ in record.analog_channels]
    record.raw_digital = [[] for _ in record.digital_channels]
    if record.data_format == "ASCII":
        _read_ascii(record, data)
    else:
        _read_binary(record, data)
    return record


_MISSING_ASCII = {"1999": "99999", "2013": ""}


def _number(value: float) -> str:
    """A .cfg number: an integer without its point, else the shortest text that reads back the same float."""
    if math.isfinite(value) and value == int(value) and abs(value) < 1e15:
        return str(int(value))
    return repr(float(value))


def _name(text: str) -> str:
    """A name as a .cfg field holds it: a comma or a line break would end the field."""
    return " ".join(text.replace(",", " ").split())


def _clock(when: Optional[datetime]) -> str:
    return when.strftime("%d/%m/%Y,%H:%M:%S.%f") if when is not None else ","


def _cfg_text(record: Comtrade) -> str:
    n_a, n_d = len(record.analog_channels), len(record.digital_channels)
    lines = [f"{_name(record.station)},{_name(record.device)},{record.revision}", f"{n_a + n_d},{n_a}A,{n_d}D"]
    for k, c in enumerate(record.analog_channels, 1):
        lines.append(",".join([str(k), _name(c.ch_id), _name(c.phase), _name(c.ccbm), _name(c.unit), _number(c.a), _number(c.b),
                               _number(c.skew_us), _number(c.min), _number(c.max), _number(c.primary),
                               _number(c.secondary), c.ps]))
    for k, d in enumerate(record.digital_channels, 1):
        lines.append(",".join([str(k), _name(d.ch_id), _name(d.phase), _name(d.ccbm), str(d.normal)]))
    lines.append(_number(record.frequency))
    lines.append(str(len(record.rates)))
    lines += [f"{_number(rate)},{last}" for rate, last in record.rates] or [f"0,{len(record.numbers)}"]
    lines += [_clock(record.start), _clock(record.trigger), record.data_format, _number(record.timemult)]
    if record.revision == "2013":
        lines.append(f"{record.time_code or '0'},{record.local_code or '0'}")
        lines.append(f"{record.tmq_code or 'F'},{record.leap_second or 0}")
    return "\r\n".join(lines) + "\r\n"


def _dat_ascii(record: Comtrade) -> bytes:
    missing = _MISSING_ASCII[record.revision]
    rows = []
    for k, number in enumerate(record.numbers):
        timestamp = record.timestamps[k] if k < len(record.timestamps) else None
        fields = [str(number), "" if timestamp is None else str(timestamp)]
        for raw in record.raw_analog:
            value = raw[k]
            fields.append(missing if value is None or math.isnan(value) else _number(value))
        fields += [str(states[k]) for states in record.raw_digital]
        rows.append(",".join(fields))
    return ("\r\n".join(rows) + "\r\n").encode("latin-1") if rows else b""


# Per bit of a byte: a digital state at that bit, whatever its value but 0.
_STATE_AT_BIT = [bytes([0] + [1 << bit] * 255) for bit in range(8)]


def _analog_column(raw: Sequence[Any], code: str, missing: Optional[int]) -> bytes:
    """A channel's samples one after the other; OverflowError or struct.error when one does not fit the format."""
    gaps = 0
    if missing is None:
        column = [math.nan if v is None or v != v else v for v in raw]  # one NaN for all: theirs differ in bits
    else:
        try:
            column = list(map(round, raw))
        except (TypeError, ValueError):  # None, NaN: missing samples
            column = [missing if v is None or v != v else round(v) for v in raw]
            gaps = sum(v is None or v != v for v in raw)
        if column.count(missing) != gaps:  # struct refuses the values further out
            raise OverflowError("a value reads as a missing sample")
    return struct.pack(f"<{len(column)}{code}", *column)


def _state_bytes(states: Sequence[int]) -> Union[bytes, bytearray]:
    """A digital channel's samples, one byte each, 0 when the state is false."""
    if isinstance(states, (bytes, bytearray)):
        return states
    if isinstance(states, list):
        with contextlib.suppress(TypeError, ValueError):  # not all integers of a byte
            return bytes(states)
    return bytes(map(bool, states))


def _misfit(record: Comtrade) -> ComtradeError:
    """Names the first sample that ``record``'s binary format cannot hold."""
    code, missing = _BINARY[record.data_format]
    row = struct.Struct(f"<II{len(record.analog_channels)}{code}")
    for k, number in enumerate(record.numbers):
        timestamp = record.timestamps[k] if k < len(record.timestamps) else None
        if timestamp is not None and not 0 <= timestamp < 0xFFFFFFFF:  # 71 minutes in microseconds
            if not record.rates:
                return ComtradeError(f"sample {number}: timestamp {timestamp} does not fit 32 bits (a larger timemult, "
                                     "or the sample rate)")
            timestamp = None
        values: list[Union[int, float]] = [number, 0 if timestamp is None else timestamp]
        for raw in record.raw_analog:
            value = raw[k]
            if value is None or value != value:
                value = 0
            elif missing is not None:
                try:
                    integer = round(value)
                except OverflowError:  # infinite
                    integer = missing
                if not missing < integer <= ~missing:
                    return ComtradeError(f"sample {number}: {value} does not fit {record.data_format}")
                value = integer
            values.append(value)
        try:
            row.pack(*values)
        except (struct.error, OverflowError) as exc:
            return ComtradeError(f"sample {number} does not fit {record.data_format}: {exc}")
    return ComtradeError(f"a sample does not fit {record.data_format}")


def _dat_binary(record: Comtrade) -> bytes:
    """The samples, filled in channel by channel: sample by sample, each value costs a turn of a Python loop."""
    code, missing = _BINARY[record.data_format]
    count, n_a, n_d = len(record.numbers), len(record.analog_channels), len(record.digital_channels)
    width = struct.calcsize(f"<{code}")
    digital = 8 + n_a * width  # where the digital channels start in a sample
    size = digital + 2 * ((n_d + 15) // 16)
    out = bytearray(size * count)

    def put(column: bytes, offset: int, width: int) -> None:
        for b in range(width):
            out[offset + b::size] = column[b::width]

    timestamps = list(record.timestamps[:count])
    timestamps += [None] * (count - len(timestamps))
    stamps = [t if t is not None and 0 <= t < 0xFFFFFFFF else 0xFFFFFFFF for t in timestamps]
    try:
        if not record.rates and stamps.count(0xFFFFFFFF) != timestamps.count(None):  # else the rate gives the times
            raise OverflowError("a timestamp does not fit 32 bits")
        put(struct.pack(f"<{count}I", *record.numbers), 0, 4)
        put(struct.pack(f"<{count}I", *stamps), 4, 4)
        for i, raw in enumerate(record.raw_analog):
            put(_analog_column(raw, code, missing), 8 + i * width, width)
    except (struct.error, OverflowError) as exc:
        raise _misfit(record) from exc
    for first in range(0, n_d, 8):  # eight channels to a byte, all their samples in one integer
        packed = 0
        for at_bit, states in zip(_STATE_AT_BIT, record.raw_digital[first:first + 8]):
            packed |= int.from_bytes(_state_bytes(states).translate(at_bit), "little")
        put(packed.to_bytes(count, "little"), digital + first // 8, 1)
    return bytes(out)


def save_comtrade(record: Comtrade, cfg: Union[str, Path], dat: Union[str, Path, None] = None) -> None:
    """Write ``record`` as ``cfg`` and its data file (``dat``, by default the ``.cfg`` with a ``.dat`` suffix).

    Revision 1999 or 2013, in ``record.data_format``. The analog values are
    the raw ones (``raw_analog``: the file's value is ``a * raw + b``), None
    or NaN for a missing sample; BINARY and BINARY32 round them to integers.
    ``numbers`` gives the sample numbers, ``timestamps`` their times (None:
    none; so are, in the binary formats of a record with a sample rate,
    those beyond 32 bits). In names, a comma becomes a space, and a
    character outside Latin-1 a question mark. The two files are written
    whole, or neither: on a failure (a full disk) nothing is left of them.
    """
    if record.revision not in _MISSING_ASCII:
        raise ComtradeError(f"revision {record.revision!r} is not written (1999, 2013)")
    if record.data_format not in ("ASCII", "BINARY", "BINARY32", "FLOAT32"):
        raise ComtradeError(f"unknown data format {record.data_format!r}")
    count = len(record.numbers)
    if len(record.raw_analog) != len(record.analog_channels) or len(record.raw_digital) != len(record.digital_channels):
        raise ComtradeError("raw_analog and raw_digital must have one list per channel")
    if any(len(values) != count for values in record.raw_analog) or any(len(v) != count for v in record.raw_digital):
        raise ComtradeError(f"every channel must have {count} samples, one per sample number")
    cfg_path = Path(cfg)
    dat_path = Path(dat) if dat is not None else cfg_path.with_suffix(".dat")
    data = _dat_ascii(record) if record.data_format == "ASCII" else _dat_binary(record)
    contents = ((dat_path, data), (cfg_path, _cfg_text(record).encode("latin-1", "replace")))
    temporaries = [path.with_name(f".{path.name}.tmp") for path, _content in contents]
    try:
        for temporary, (_path, content) in zip(temporaries, contents):
            temporary.write_bytes(content)
        for temporary, (path, _content) in zip(temporaries, contents):  # the .cfg last: it says the record is there
            os.replace(temporary, path)
    except BaseException:
        for temporary in temporaries:
            with contextlib.suppress(OSError):
                temporary.unlink()
        raise


def resample(times: list[float], values: list[float], rate: int) -> list[float]:
    """``values`` taken at ``times`` (seconds, increasing), linearly interpolated every ``1 / rate`` s.

    The grid starts at ``times[0]`` and stops at the last time; a missing
    value (NaN) counts as 0.
    """
    if len(times) != len(values):
        raise ValueError("times and values differ in length")
    if not times:
        return []
    clean = [0.0 if math.isnan(v) else v for v in values]
    t0, span = times[0], times[-1] - times[0]
    out = []
    for k in range(math.floor(span * rate + 1e-9) + 1):
        t = t0 + k / rate
        j = bisect.bisect_right(times, t) - 1
        if j >= len(times) - 1:
            out.append(clean[-1])
            continue
        t_a, t_b = times[j], times[j + 1]
        weight = 0.0 if t_b == t_a else (t - t_a) / (t_b - t_a)
        out.append(clean[j] + (clean[j + 1] - clean[j]) * weight)
    return out


def viewer_script() -> str:
    """The COMTRADE viewer for a browser page, a script of its own (``comtrade_viewer.js``, beside this module): it
    defines ``ComtradeViewer``, whose ``parse`` reads a .cfg and its .dat as this module does, ``fromZip`` a record's
    zip, and ``create`` draws one in a box of the page. A server puts it in its page, inside a ``<script>`` element,
    so that the page stays one file."""
    return (Path(__file__).parent / "comtrade_viewer.js").read_text(encoding="utf-8")
