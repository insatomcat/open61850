# Copyright 2026 Florent Carli
# SPDX-License-Identifier: Apache-2.0

"""open61850.sv_publisher: templates, waveforms, faults, and the Python engine on lo."""

from __future__ import annotations

import itertools
import math
import socket
import sys
import threading
import time
from fractions import Fraction

import pytest

from open61850 import sv
from open61850.sv_publisher import (
    SIMULATION_BIT,
    TRUE_TIME,
    Clock,
    ClockState,
    Fault,
    PackedRows,
    Playback,
    Publisher,
    SvStream,
    Trajectory,
    Wave,
    _clock_next,
    _clock_start,
    build_template,
    render_frame,
    sample_values,
    three_phase,
)

RATE = 4800


def _stream(**kwargs: object) -> SvStream:
    base = dict(sv_id="IED01_MU01_SV1", app_id=0x4000, dst_mac="01:0c:cd:04:00:01", src_mac="02:00:00:00:00:01",
                waves=three_phase(i_peak=10, v_peak=100), conf_rev=10000, smp_synch=sv.SMP_SYNCH_GLOBAL)
    base.update(kwargs)
    return SvStream(**base)  # type: ignore[arg-type]


def test_rendered_frames_decode() -> None:
    stream = _stream(vlan_id=100, vlan_priority=4, dat_set="IED01MU01/LLN0$PhsMeas1")
    template = build_template(stream, 2, RATE)
    raw = render_frame(template, stream, 1_790_000_000, 4798, RATE)  # crosses the second
    frame, pdu = sv.decode_sv_frame(raw)  # type: ignore[misc]
    assert frame.vlan_id == 100 and frame.app_id == 0x4000
    assert [(a.sv_id, a.smp_cnt, a.conf_rev, a.smp_synch, a.dat_set) for a in pdu.asdus] == [
        ("IED01_MU01_SV1", 4798, 10000, 2, "IED01MU01/LLN0$PhsMeas1"),
        ("IED01_MU01_SV1", 4799, 10000, 2, "IED01MU01/LLN0$PhsMeas1"),
    ]
    assert [v for v, _q in sv.decode_int32_samples(pdu.asdus[0].sample)] == sample_values(stream, 1_790_000_000, 4798, RATE)
    assert [v for v, _q in sv.decode_int32_samples(pdu.asdus[1].sample)] == sample_values(stream, 1_790_000_000, 4799, RATE)


def test_next_second_starts_at_smp_cnt_zero() -> None:
    stream = _stream()
    template = build_template(stream, 4, RATE)
    raw = render_frame(template, stream, 1_790_000_000, 4798, RATE)
    _frame, pdu = sv.decode_sv_frame(raw)  # type: ignore[misc]
    assert [a.smp_cnt for a in pdu.asdus] == [4798, 4799, 0, 1]
    assert [v for v, _q in sv.decode_int32_samples(pdu.asdus[2].sample)] == sample_values(stream, 1_790_000_001, 0, RATE)


def test_simulation_bit_and_template_checks() -> None:
    raw = build_template(_stream(simulation=True), 1, RATE).frame
    assert int.from_bytes(raw[18:20], "big") & SIMULATION_BIT
    with pytest.raises(ValueError):
        build_template(_stream(), 0, RATE)
    with pytest.raises(ValueError):
        build_template(_stream(fault=Fault(waves=(Wave(),), cycle_s=4)), 2, RATE)


# --- the rt_sender formulas, as PO's generator computes them -----------------


def _rt_sender_6i3u(smp: int, freq: float, i_peak: float, v_peak: float, lag: float,
                    fault: bool, fi: float, fv: float, fphase: float) -> list[int]:
    t = smp / RATE
    phase = 2 * math.pi * freq * t
    ia = (fi if fault else i_peak) * math.sin(phase - math.radians(fphase if fault else lag))
    ib = i_peak * math.sin(phase - math.radians(lag) - 2 * math.pi / 3)
    ic = i_peak * math.sin(phase - math.radians(lag) - 4 * math.pi / 3)
    va = (fv if fault else v_peak) * math.sin(phase)
    vb = v_peak * math.sin(phase - 2 * math.pi / 3)
    vc = v_peak * math.sin(phase - 4 * math.pi / 3)
    return [round(ia * 1000), round(ib * 1000), round(ic * 1000), round((ia + ib + ic) * 1000), 0, 0,
            round(va * 100), round(vb * 100), round(vc * 100)]


def _rt_sender_in_fault(sec: int, smp: int, cycle: int, offset: int, fault_smp: int) -> bool:
    period = cycle * RATE
    phase = (offset % cycle) * RATE + fault_smp
    return (sec * RATE + smp - phase) % period < period // 2


@pytest.mark.parametrize("smp", [0, 1, 17, 1200, 2401, 4799])
def test_values_match_rt_sender(smp: int) -> None:
    normal = three_phase(i_peak=10, v_peak=100, i_lag_deg=30)
    faulty = three_phase(i_peak=10, v_peak=100, i_lag_deg=30, ia_peak=50, ia_lag_deg=80, va_peak=20)
    for fault, waves in ((False, normal), (True, faulty)):
        ours = [w.value(1_790_000_000, smp, RATE) for w in waves]
        theirs = _rt_sender_6i3u(smp, 50, 10, 100, 30, fault, 50, 20, 80)
        assert ours[:3] + ours[4:] == theirs[:3] + theirs[4:]
        assert abs(ours[3] - theirs[3]) <= 1  # Ires: one rounding instead of three


def test_fault_schedule_matches_rt_sender() -> None:
    fault = Fault(waves=three_phase(i_peak=50, v_peak=20), cycle_s=4, offset_s=1, start_smp=24)
    for sec in range(1_790_000_000, 1_790_000_009):
        for smp in (0, 23, 24, 25, 2400, 4799):
            assert fault.active(sec, smp, RATE) == _rt_sender_in_fault(sec, smp, 4, 1, 24)
    assert not Fault(waves=(), cycle_s=4, duration_s=0).active(1_790_000_000, 0, RATE)


def test_phase_is_continuous_across_seconds_at_any_frequency() -> None:
    wave = Wave(amplitude=1.0, freq_hz=49.5, scale=1_000_000)
    for second in (0, 1_790_000_000, 1_790_000_001):
        for smp in (0, RATE - 1):
            cycles = Fraction(99, 2) * (second * RATE + smp) / RATE
            exact = math.sin(2 * math.pi * float(cycles % 1))
            assert wave.value(second, smp, RATE) == round(exact * 1_000_000)


def test_four_i_four_u_layout() -> None:
    waves = three_phase(i_peak=10, v_peak=100, layout="4I4U")
    assert len(waves) == 8 and waves[3].amplitude < 1e-6 and waves[7].amplitude < 1e-6
    with pytest.raises(ValueError):
        three_phase(i_peak=1, v_peak=1, layout="7I")


def test_publisher_configuration() -> None:
    with pytest.raises(ValueError):
        Publisher("lo", rate=4800, asdus_per_frame=7)
    with pytest.raises(ValueError):
        Publisher("lo", engine="gpu")
    with pytest.raises(ValueError):
        Publisher("lo", engine="python").start()
    assert Publisher("lo", engine="python").stats().frames_sent == 0


# --- the Python engine on lo (Linux, root) -----------------------------------

linux_only = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="AF_PACKET is Linux only")


@linux_only
def test_python_engine_sends_every_sample_on_time() -> None:
    from open61850.capture import PacketCapture

    try:
        cap = PacketCapture("lo", (0x88BA,), timeout=0.05, outgoing=False)
    except PermissionError:
        pytest.skip("needs CAP_NET_RAW")
    rate = 400  # low enough for a Python thread
    stream = _stream(waves=three_phase(i_peak=10, v_peak=100))
    publisher = Publisher("lo", rate=rate, asdus_per_frame=2, engine="python")
    publisher.add(stream)
    start = int(time.time()) + 1
    with cap:
        publisher.start(at_second=start)
        frames = []
        deadline = start + 1.3
        while time.time() < deadline:
            got = cap.recv()
            if got is not None:
                frames.append(got)
        publisher.stop()
    decoded = [(f.timestamp, sv.decode_sv_frame(f.data)[1]) for f in frames]  # type: ignore[index]
    first_second = [(ts, pdu) for ts, pdu in decoded if int(ts) == start]
    assert [a.smp_cnt for _ts, pdu in first_second for a in pdu.asdus] == list(range(rate))
    lateness = [ts - (start + pdu.asdus[0].smp_cnt / rate) for ts, pdu in first_second]
    assert 0 <= min(lateness) and max(lateness) < 0.02
    stats = publisher.stats()
    assert stats.engine == "python" and stats.frames_sent >= rate // 2 and stats.send_errors == 0


def test_command_line_matches_rt_sender_options(capsys: pytest.CaptureFixture[str]) -> None:
    from open61850.sv_publisher import _parser, main, stream_from_args

    args = _parser().parse_args(
        "processbus 02:00:00:00:0f:01 01:0c:cd:04:0f:01 IED01_TEST_SV1 --appid 0x4F01 --conf-rev 20000 --smp-synch 2 "
        "--vlan-id 105 --vlan-priority 5 --freq 50 --i-peak 354 --v-peak 51440 --phase 20 --fault --fault-i-peak 5000 "
        "--fault-v-peak 20000 --fault-phase 80 --fault-cycle 4 --fault-smpcnt 24 --fault-offset 1".split()
    )
    stream = stream_from_args(args)
    assert (stream.app_id, stream.conf_rev, stream.smp_synch, stream.vlan_id, stream.vlan_priority) == (0x4F01, 20000, 2, 105, 5)
    for sec, smp in [(1_790_000_000, 0), (1_790_000_001, 30), (1_790_000_002, 2400)]:
        fault = _rt_sender_in_fault(sec, smp, 4, 1, 24)
        theirs = _rt_sender_6i3u(smp, 50, 354, 51440, 20, fault, 5000, 20000, 80)
        ours = sample_values(stream, sec, smp, RATE)
        assert ours[:3] + ours[4:] == theirs[:3] + theirs[4:] and abs(ours[3] - theirs[3]) <= 1
    zero = stream_from_args(_parser().parse_args("lo 02:00:00:00:00:01 01:0c:cd:04:00:01 SV --appid 1 --conf-rev 1 --zero".split()))
    assert sample_values(zero, 1_790_000_000, 7, RATE) == [0] * 9
    assert main("lo 02:00:00:00:00:01 01:0c:cd:04:00:01 SV --appid 1 --conf-rev 1 --dump".split()) == 0
    raw = bytes.fromhex(capsys.readouterr().out.strip())
    assert sv.decode_sv_frame(raw)[1].asdus[0].sv_id == "SV"  # type: ignore[index]


# --- playback --------------------------------------------------------------------


def _pb_stream(**kwargs) -> SvStream:
    return SvStream("MU01", 0x4000, "01:0c:cd:04:00:01", "02:00:00:00:00:01",
                    (Wave(10, scale=1, quality=0x11), Wave(20, scale=1, quality=0x22)), **kwargs)


def test_playback_replaces_the_waves_for_its_duration() -> None:
    playback = Playback([(1, 2), (3, 4), (5, 6)], start_second=100, start_smp=10)
    stream = _pb_stream(playback=playback)
    rate = 4000
    assert sample_values(stream, 100, 9, rate) == sample_values(_pb_stream(), 100, 9, rate)
    assert [sample_values(stream, 100, n, rate) for n in (10, 11, 12)] == [[1, 2], [3, 4], [5, 6]]
    assert sample_values(stream, 100, 13, rate) == sample_values(_pb_stream(), 100, 13, rate)
    frame = render_frame(build_template(stream, 2, rate), stream, 100, 10, rate)
    asdus = sv.decode_sv_frame(frame)[1].asdus
    # without qualities, those of the normal waves
    assert [sv.decode_int32_samples(a.sample) for a in asdus] == [[(1, 0x11), (2, 0x22)], [(3, 0x11), (4, 0x22)]]


def test_playback_repeats_and_carries_qualities() -> None:
    playback = Playback([(7, 8)], start_second=0, repeat_s=2, qualities=[(0x1, 0x2)])
    stream = _pb_stream(playback=playback)
    template = build_template(stream, 1, 4000)
    for second in (0, 2, 4000):
        asdu = sv.decode_sv_frame(render_frame(template, stream, second, 0, 4000))[1].asdus[0]
        assert sv.decode_int32_samples(asdu.sample) == [(7, 1), (8, 2)]
    assert sample_values(stream, 1, 0, 4000) == sample_values(_pb_stream(), 1, 0, 4000)


def test_playback_checks() -> None:
    with pytest.raises(ValueError):
        Playback([])
    with pytest.raises(ValueError):
        Playback([(1, 2), (3,)])
    with pytest.raises(ValueError):
        Playback([(1, 2)], qualities=[(1, 2), (3, 4)])
    with pytest.raises(ValueError):
        build_template(_pb_stream(playback=Playback([(1, 2, 3)])), 1, 4000)
    unresolved = _pb_stream(playback=Playback([(1, 2)]))
    assert sample_values(unresolved, 0, 0, 4000) == sample_values(_pb_stream(), 0, 0, 4000)


def test_playback_from_array_keeps_the_rows_packed() -> None:
    import array

    rows = [(1, 2), (3, 4), (-5, 2**31 - 1)]
    flat = [v for r in rows for v in r]
    plain = Playback(rows, start_second=100, start_smp=10, qualities=[(1, 2)] * 3)
    for values in (flat, array.array("i", flat), array.array("q", flat)):
        packed = Playback.from_array(values, 2, qualities=[1, 2] * 3, start_second=100, start_smp=10)
        assert isinstance(packed.values, PackedRows) and packed.values.data.itemsize == 4
        assert len(packed.values) == 3 and packed.channels == 2 and packed.values[-1] == (-5, 2**31 - 1)
        assert list(packed.values) == list(plain.values) and list(packed.qualities) == list(plain.qualities)
        a, b = _pb_stream(playback=plain), _pb_stream(playback=packed)
        for n in range(8, 15):
            assert sample_values(a, 100, n, 4000) == sample_values(b, 100, n, 4000)
    with pytest.raises(ValueError):
        Playback.from_array([1, 2, 3], 2)
    with pytest.raises(ValueError):
        Playback.from_array([1, 2], 2, qualities=[1, 2, 3, 4])
    with pytest.raises(ValueError):
        Playback.from_array([], 2)


def test_playback_starts_with_the_publisher() -> None:
    from open61850.sv_publisher import _resolve_playback

    resolved = _resolve_playback(_pb_stream(playback=Playback([(1, 2)], start_smp=5)), 1234)
    assert resolved.playback.start_second == 1234 and resolved.playback.start_smp == 5
    fixed = _pb_stream(playback=Playback([(1, 2)], start_second=9))
    assert _resolve_playback(fixed, 1234) is fixed


def test_playback_from_captured_frames() -> None:
    source = SvStream("MU09", 0x4001, "01:0c:cd:04:00:02", "02:00:00:00:00:09", three_phase(i_peak=10, v_peak=100))
    template = build_template(source, 2, 4800)
    frames = [render_frame(template, source, 7, first, 4800) for first in range(0, 12, 2)]
    frames.insert(2, frames[1])  # a duplicated frame is played once
    other = _pb_stream()
    frames.insert(0, render_frame(build_template(other, 1, 4800), other, 7, 0, 4800))
    playback = Playback.from_sv_frames(frames, "MU09", start_second=50)
    assert len(playback.values) == 12
    assert list(playback.values[3]) == sample_values(source, 7, 3, 4800)
    assert playback.qualities is not None and playback.channels == 9
    with pytest.raises(ValueError, match="no sample"):
        Playback.from_sv_frames(frames, "NOPE")


@pytest.mark.parametrize("rate", [4000, None])
def test_playback_from_a_capture_with_lost_samples(rate) -> None:
    """Every sample after a loss was played early, by as many samples as were lost."""
    source = SvStream("MU09", 0x4001, "01:0c:cd:04:00:02", "02:00:00:00:00:09", (Wave(1000), Wave(2000, 90)))
    template = build_template(source, 1, 4000)

    def frames(*counts: int) -> list[bytes]:
        return [render_frame(template, source, 7, n, 4000) for n in counts]

    captured = frames(*range(3990, 4000), 0, 1, 2, 5, 3, 6, 6, 8)  # 4 and 7 lost, 3 late, 6 twice
    playback = Playback.from_sv_frames(captured, "MU09", rate=rate, start_second=50)
    assert len(playback.values) == 10 + 9
    for row, count in enumerate([*range(3990, 4000), *range(9)]):
        lost = count in (4, 7)
        assert list(playback.values[row]) == sample_values(source, 7, count - lost, 4000)
        assert (playback.qualities[row][0] == 1) == lost
    again = frames(100, 101, 3000, 3001, 2000)  # a stream that starts again: no time to keep
    assert len(Playback.from_sv_frames(again, "MU09", rate=4000).values) == 5


def test_values_that_no_engine_can_send_are_refused_early() -> None:
    """They raised in the Python engine's thread, which ended: the publisher went silent."""
    for wrong in ({"amplitude": math.nan}, {"offset": math.inf}, {"quality": 1 << 32}):
        with pytest.raises(ValueError):
            Wave(**wrong)
    assert Wave(offset=1e300, scale=1e300).value(0, 0, 4000) == 2**31 - 1
    assert Wave(offset=-1e300, scale=1e300).value(0, 0, 4000) == -(2**31)
    with pytest.raises(ValueError, match="values"):
        Playback([(1 << 31,)])
    with pytest.raises(ValueError, match="qualities"):
        Playback([(1,)], qualities=[(-1,)])
    with pytest.raises(ValueError, match="finite"):
        Trajectory(1).push(0, [(math.nan, 0.0)])
    with pytest.raises(ValueError, match="16 bits"):
        Publisher("lo", rate=96000, asdus_per_frame=8)
    with pytest.raises(ValueError, match="asdus_per_frame"):
        Publisher("lo", asdus_per_frame=0)


@pytest.mark.parametrize("engine", ["python", "native"])
def test_a_start_that_failed_can_be_tried_again(engine: str, monkeypatch: pytest.MonkeyPatch) -> None:
    if engine == "native":
        pytest.importorskip("open61850_rt")
    publisher = Publisher("no-such-if0", rate=4000, asdus_per_frame=1, engine=engine)
    publisher.add(_pb_stream(playback=Playback([(1, 2)])))
    if sys.platform != "linux":
        monkeypatch.setattr(socket, "AF_PACKET", socket.AF_INET, raising=False)
    for _ in range(2):  # the second one said "already started"
        with pytest.raises((OSError, RuntimeError)) as refused:
            publisher.start()
        assert "already" not in str(refused.value)
    assert publisher.streams[0].playback.start_second is None  # still to come with the start


def test_command_line_replay_options(tmp_path) -> None:
    from test_comtrade import _write

    from open61850.pcap import PcapWriter
    from open61850.sv_publisher import _parser, playback_from_args

    base = ["lo", "02:00:00:00:00:01", "01:0c:cd:04:00:01", "MU01", "--appid", "0x4000", "--conf-rev", "1"]
    cfg = _write(tmp_path, "ASCII")
    args = _parser().parse_args(base + ["--comtrade", cfg, "--comtrade-channels", "IA,,,,,,1,,", "--replay-delay", "2",
                                        "--replay-repeat", "10"])
    waves = three_phase(i_peak=1, v_peak=1)
    playback = playback_from_args(args, waves, 1000)
    assert (playback.start_second, playback.repeat_s, playback.channels) == (1002, 10, 9)
    assert playback.values[0][1] == 0 and playback.values[0][6] != 0
    with pytest.raises(SystemExit, match="needs 9 entries"):
        playback_from_args(_parser().parse_args(base + ["--comtrade", cfg, "--comtrade-channels", "IA"]), waves, 0)

    source = SvStream("MU09", 0x4001, "01:0c:cd:04:00:02", "02:00:00:00:00:09", waves)
    template = build_template(source, 2, 4800)
    capture = tmp_path / "mu09.pcap"
    with PcapWriter(capture) as writer:
        for first in range(0, 20, 2):
            writer.write(render_frame(template, source, 3, first, 4800), 3 + first / 4800)
    args = _parser().parse_args(base + ["--replay-pcap", str(capture), "--replay-svid", "MU09"])
    playback = playback_from_args(args, waves, 1000)
    assert playback.start_second == 1000 and len(playback.values) == 20
    assert list(playback.values[5]) == sample_values(source, 3, 5, 4800)
    assert playback_from_args(_parser().parse_args(base), waves, 0) is None


def _traj_stream(trajectory: Trajectory) -> SvStream:
    return _stream(waves=tuple(Wave(scale=100, quality=0x2000) for _ in range(trajectory.channels)),
                   trajectory=trajectory)


def test_trajectory_rebuilds_the_phasor_it_was_given() -> None:
    # A phasor at 1 Hz off nominal: the angle turns by 2 pi in a second, the magnitude ramps.
    t = Trajectory(1, f0=50.0)
    second = 1_790_000_000
    for k in range(51):
        t.push(second * 1_000_000_000 + k * 20_000_000, [(1000.0 + k, 0.3 + 2 * math.pi * 1.0 * k * 0.02)])
    stream = _traj_stream(t)
    for smp in range(0, 4800, 7):
        x = smp / RATE
        expected = (1000.0 + x / 0.02) * math.cos(2 * math.pi * 51.0 * x + 0.3)
        assert abs(sample_values(stream, second, smp, RATE)[0] / 100 - expected) < 0.011
    assert t.underruns == 0


def test_trajectory_before_between_and_after_its_points() -> None:
    t = Trajectory(2)
    stream = _stream(waves=(Wave(5, freq_hz=0, offset=7, scale=1), Wave(scale=1)), trajectory=t)
    assert sample_values(stream, 10, 0, RATE) == [7, 0]  # no point: the waves
    t.push(10 * 10**9 + 10**8, [(100.0, 0.0), (100.0, math.pi / 2)])
    assert sample_values(stream, 10, 0, RATE) == [7, 0]  # before the first point: the waves
    assert sample_values(stream, 10, 480, RATE) == [100, 0]  # on it: cos(2 pi 50 * 0.1) = 1
    assert t.underruns == 1  # past the only point, held
    t.push(10 * 10**9 + 2 * 10**8, [(200.0, 2 * math.pi - 0.2), (200.0, math.pi / 2)])
    # between: the angle goes the short way, from 0 to -0.2, not up by 2 pi - 0.2
    assert sample_values(stream, 10, 720, RATE) == [-round(150 * math.cos(-0.1)), 0]  # 0.15 s: cos(15 pi) = -1
    # past the last point: magnitude held, the angle goes on at -2 rad/s
    assert sample_values(stream, 10, 1440, RATE) == [round(200 * math.cos(-0.4)), 0]
    assert t.underruns == 2


def test_trajectory_checks() -> None:
    t = Trajectory(2)
    with pytest.raises(ValueError):
        _stream(trajectory=t)  # three_phase has 8 channels
    t.push(10, [(1, 0), (1, 0)])
    with pytest.raises(ValueError):
        t.push(10, [(1, 0), (1, 0)])
    with pytest.raises(ValueError):
        t.push(11, [(1, 0)])
    with pytest.raises(ValueError):
        Trajectory(0)
    publisher = Publisher("lo", rate=RATE, engine="python")
    publisher.add(_stream())
    with pytest.raises(ValueError):
        publisher.push(0, 10, [])
    publisher.add(_traj_stream(Trajectory(1)))
    publisher.push(1, 10, [(1.0, 0.0)])
    assert publisher.streams[1].trajectory.points() == [(10, ((1.0, 0.0),))]  # type: ignore[union-attr]


def test_trajectory_drops_the_points_behind() -> None:
    t = Trajectory(1)
    for k in range(100):
        t.push(k * 20_000_000, [(1.0, 0.0)])
    _traj_stream(t)
    t.values(1, 0, RATE)  # 1 s is point 50: those before it dropped
    assert [p[0] for p in t.points()][:2] == [50 * 20_000_000, 51 * 20_000_000]


# --- the merging unit's clock --------------------------------------------------

NS = 1_000_000_000


def test_clock_true_time_keeps_the_deadlines() -> None:
    clock = Clock()
    state, n = _clock_start(clock, 1_790_000_000, RATE)
    assert state == TRUE_TIME and n == 1_790_000_000 * RATE
    for k in range(5000):
        state, m, shift, target = _clock_next(clock, state, n + 2 * k, RATE)
        second, smp = divmod(m, RATE)
        assert (m, shift) == (n + 2 * k, 0)
        assert target == second * NS + smp * NS // RATE  # the formula the engines had


def test_clock_step_ahead_skips_and_step_back_repeats_smp_cnt() -> None:
    t0 = 1_790_000_000 * NS
    clock = Clock([ClockState(t0 + NS // 2, offset_ns=1_000_000), ClockState(t0 + NS, offset_ns=-2_000_000)])
    state, n = _clock_start(clock, 1_790_000_000, RATE)
    labels, shifts, times = [], [], []
    while n < (1_790_000_001 + 1) * RATE:
        state, n, shift, target = _clock_next(clock, state, n, RATE)
        labels.append(n)
        shifts.append(shift)
        times.append(target)
        n += 2
    assert all(b > a for a, b in itertools.pairwise(times))  # sent in true time order
    jumps = [(b - a, s) for a, b, s in zip(labels, labels[1:], shifts[1:]) if b - a != 2]
    # +1 ms: from 2398 (sent before 0.5 s) to 2405, the first sample at or after 0.5 s + 1 ms;
    # -3 ms: from 4803 (the last before 1 s + 1 ms) back to 4791, the first at or after 1 s - 2 ms
    assert [j for j, _s in jumps] == [7, -12]
    assert shifts[0] == 0 and shifts[-1] == -2_000_000
    # each frame goes out at the true time its first sample is taken
    for n, shift, target in zip(labels, shifts, times):
        second, smp = divmod(n, RATE)
        assert target == second * NS + smp * NS // RATE - shift


def test_clock_drift_moves_the_samples_steadily() -> None:
    t0 = 1_790_000_000 * NS
    clock = Clock([ClockState(t0, drift_ppb=5000.0, smp_synch=sv.SMP_SYNCH_LOCAL)])  # 5 us a second
    state, n = _clock_start(clock, 1_790_000_000, RATE)
    assert state.smp_synch == 1
    gaps = set()
    last = None
    while n < (1_790_000_010) * RATE:
        state, m, shift, target = _clock_next(clock, state, n, RATE)
        if last is not None:
            gaps.add(m - last)
        last, n = m, m + 2
    assert gaps == {2}  # a drifting clock skips no sample: its frames come a little slower or faster
    assert abs(shift - 50_000) <= 5  # 10 s at 5 ppm
    # the last frame, two samples before 10 s of the clock, goes out 50 us earlier in true time
    assert m == 1_790_000_010 * RATE - 2 and abs((target - t0) - (10 * NS - 416_667 - 50_000)) <= 5


def test_clock_states_set_before_the_start() -> None:
    t0 = 1_790_000_000 * NS
    clock = Clock([ClockState(t0 - 5 * NS, offset_ns=37 * NS, smp_synch=2)])  # 37 s ahead (TAI for UTC)
    state, n = _clock_start(clock, 1_790_000_000, RATE)
    assert state.offset_ns == 37 * NS and n == (1_790_000_037) * RATE


def test_clock_checks() -> None:
    clock = Clock([ClockState(10)])
    with pytest.raises(ValueError):
        clock.set(ClockState(10))
    with pytest.raises(ValueError):
        ClockState(0, smp_synch=256)
    with pytest.raises(ValueError):
        ClockState(0, drift_ppb=2e8)
    publisher = Publisher("lo", rate=RATE, engine="python")
    publisher.set_clock(ClockState(20, smp_synch=1))
    assert publisher.clock.states()[-1].smp_synch == 1


def test_shifted_samples_take_the_signal_at_their_true_time() -> None:
    rate = 4000  # 250 us a sample: a shift of whole samples is exact
    stream = _stream(waves=three_phase(i_peak=10, v_peak=100, freq_hz=49.7))
    template = build_template(stream, 2, rate)
    for second, smp in [(1_790_000_000, 0), (1_790_000_003, 1999), (1_790_000_007, 3998)]:
        shifted = sv.decode_sv_frame(render_frame(template, stream, second, smp, rate, shift_ns=3 * 250_000))[1]
        earlier = [sample_values(stream, *divmod(second * rate + smp + i - 3, rate), rate) for i in range(2)]
        for asdu, values in zip(shifted.asdus, earlier):
            got = [v for v, _q in sv.decode_int32_samples(asdu.sample)]
            assert all(abs(a - b) <= 1 for a, b in zip(got, values))
        assert [a.smp_cnt for a in shifted.asdus] == [smp, (smp + 1) % rate]


def test_clock_replaces_smp_synch() -> None:
    stream = _stream()
    template = build_template(stream, 2, RATE)
    plain = sv.decode_sv_frame(render_frame(template, stream, 1_790_000_000, 0, RATE))[1]
    local = sv.decode_sv_frame(render_frame(template, stream, 1_790_000_000, 0, RATE, smp_synch=1))[1]
    assert [a.smp_synch for a in plain.asdus] == [2, 2] and [a.smp_synch for a in local.asdus] == [1, 1]


def test_shifted_playback_takes_the_nearest_row() -> None:
    rows = [[k] * 9 for k in range(100)]
    stream = _stream(playback=Playback(rows, start_second=1_790_000_000))
    template = build_template(stream, 2, RATE)
    frame = sv.decode_sv_frame(render_frame(template, stream, 1_790_000_000, 50, RATE, shift_ns=1_000_000))[1]
    assert [sv.decode_int32_samples(a.sample)[0][0] for a in frame.asdus] == [45, 46]  # 4.8 samples back: 5


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="AF_PACKET is Linux only")
def test_python_engine_follows_its_clock() -> None:
    from open61850.capture import PacketCapture

    try:
        cap = PacketCapture("lo", (0x88BA,), timeout=0.05, outgoing=False)
    except PermissionError:
        pytest.skip("needs CAP_NET_RAW")
    rate = 400  # 2.5 ms a sample
    publisher = Publisher("lo", rate=rate, asdus_per_frame=2, engine="python")
    publisher.add(_stream())
    start = int(time.time()) + 1
    with cap:
        publisher.start(at_second=start)
        publisher.set_clock(ClockState(start * NS + NS // 2, offset_ns=10_000_000, smp_synch=1))  # 10 ms ahead
        frames = []
        while time.time() < start + 1.2:
            got = cap.recv()
            if got is not None:
                frames.append(got)
        publisher.stop()
    asdus = [(f.timestamp, a) for f in frames for a in sv.decode_sv_frame(f.data)[1].asdus]  # type: ignore[index]
    first = [(ts, a) for ts, a in asdus if start <= ts < start + 1]
    counts = [a.smp_cnt for _ts, a in first]
    # 200 samples, then 4 skipped (10 ms at 400/s), smpSynch local from then on
    assert counts[:200] == list(range(200)) and counts[200:202] == [204, 205]
    assert {a.smp_synch for _ts, a in first[:200]} == {2} and {a.smp_synch for _ts, a in first[200:]} == {1}


def test_clock_change_within_a_frame_repeats_no_sample() -> None:
    t0 = 1_790_000_000 * NS
    # smpSynch and drift change at a time inside a frame (between its two samples): no offset change
    clock = Clock([ClockState(t0 + NS // 2 + 100_000, drift_ppb=1000.0, smp_synch=1)])
    state, n = _clock_start(clock, 1_790_000_000, RATE)
    labels = []
    while n < 1_790_000_001 * RATE:
        state, n, _shift, _t = _clock_next(clock, state, n, RATE)
        labels += [n, n + 1]
        n += 2
    assert labels == list(range(labels[0], labels[0] + len(labels)))  # none skipped, none repeated


def test_clock_finds_the_next_state_among_many() -> None:
    states = [ClockState(at_ns=k * 1_000_000_000, offset_ns=k) for k in range(1, 5001)]
    clock = Clock(states)
    assert clock.next_after(TRUE_TIME) == states[0]
    assert all(clock.next_after(states[k]) == states[k + 1] for k in range(0, 5000, 7))
    assert clock.next_after(states[-1]) is None
    assert clock.next_after(ClockState(at_ns=2_500_000_000)) == states[2]


def test_python_engine_skips_ahead_after_a_long_delay() -> None:
    """A frame sent more than a second late makes the engine skip to the frame now due: no burst."""
    from open61850.sv_publisher import _PythonEngine

    class Wire:
        def __init__(self) -> None:
            self.sent: list[tuple[float, bytes]] = []

        def send(self, frame: bytes) -> None:
            self.sent.append((time.time(), frame))

        def __enter__(self) -> Wire:
            return self

        def __exit__(self, *_exc: object) -> None:
            pass

    rate = 400
    stream = _stream(waves=three_phase(i_peak=10, v_peak=100))
    start = int(time.time()) - 3  # three seconds late from the first frame
    engine = _PythonEngine("lo", rate, 2, [stream], [build_template(stream, 2, rate)], start)
    wire = Wire()
    thread = threading.Thread(target=engine._run, args=(wire,))
    thread.start()
    time.sleep(0.3)
    engine.stop()
    thread.join(5)
    stats = engine.stats()
    assert 3 * rate // 2 <= stats["skipped_frames"] <= 4 * rate // 2
    assert len(wire.sent) < 0.6 * rate // 2  # 0.3 s of frames, where the 600 behind went at once
    when, frame = wire.sent[1]
    pdu = sv.decode_sv_frame(frame)[1]  # type: ignore[index]
    late = (when - pdu.asdus[0].smp_cnt / rate) % 1.0  # modulo the second: the last frame of one may go in the next
    assert min(late, 1.0 - late) < 0.05  # the frame now due
