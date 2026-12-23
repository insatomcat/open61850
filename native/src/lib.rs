// Copyright 2026 Florent Carli
// SPDX-License-Identifier: Apache-2.0

//! Real-time Sampled Values engine of open61850.
//!
//! Python (`open61850.sv_publisher`) prepares one frame template per stream
//! and the positions of smpCnt and of the samples in each ASDU; this engine
//! fills them and sends the frames on absolute `CLOCK_REALTIME` deadlines,
//! one `sendmmsg` per frame period for every stream. The sample values are
//! computed exactly as `open61850.sv_publisher.render_frame` does (same
//! floating-point operations in the same order, ties rounded to even), so
//! both produce the same bytes.

use std::collections::VecDeque;
use std::f64::consts::PI;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use open61850_core::data::Data;
use open61850_core::ethernet::{Address, Vlan};
use open61850_core::goose::{self, GoosePdu};
use open61850_core::sv;
use open61850_core::time::UtcTime;
use pyo3::exceptions::{PyOSError, PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict};

mod receiver;
mod synchrophasor;

const NS_PER_S: i64 = 1_000_000_000;
/// A frame sent this late (ns) makes the engine skip to the frame now due (`sv_publisher.RESYNC_NS`).
const RESYNC_NS: i64 = NS_PER_S;
/// The longest sleep between two looks at `stop()`: a start time an hour ahead, or a clock stepped back.
const SLEEP_SLICE_NS: i64 = NS_PER_S / 10;

#[derive(Clone)]
struct Wave {
    amplitude: f64,
    phase_deg: f64,
    freq_hz: f64,
    offset: f64,
    scale: f64,
    quality: u32,
}

impl Wave {
    /// `shift`: the sample is taken that much (ns) before its label's time (`Wave.value`).
    fn value(&self, second: i64, smp: i64, rate: i64, shift: i64) -> i32 {
        let x = if self.freq_hz == 0.0 || self.amplitude == 0.0 {
            self.offset
        } else {
            let cycles = (self.freq_hz * second as f64) % 1.0 + self.freq_hz * smp as f64 / rate as f64
                - self.freq_hz * shift as f64 / 1e9;
            self.offset + self.amplitude * (2.0 * PI * cycles + self.phase_deg.to_radians()).sin()
        };
        let v = (x * self.scale).round_ties_even();
        v.clamp(i32::MIN as f64, i32::MAX as f64) as i32
    }
}

#[derive(Clone)]
struct Fault {
    waves: Vec<Wave>,
    cycle_s: i64,
    offset_s: i64,
    start_smp: i64,
    duration_s: Option<f64>,
}

impl Fault {
    fn active(&self, second: i64, smp: i64, rate: i64) -> bool {
        let cycle = self.cycle_s.max(1);
        let period = cycle * rate;
        let start = self.offset_s.rem_euclid(cycle) * rate + self.start_smp.clamp(0, rate - 1);
        let length = match self.duration_s {
            None => period / 2,
            Some(d) => ((d * rate as f64).round_ties_even() as i64).clamp(0, period),
        };
        (second * rate + smp - start).rem_euclid(period) < length
    }
}

/// Recorded samples played instead of the waves (`open61850.sv_publisher.Playback`).
#[derive(Clone)]
struct Playback {
    values: Vec<i32>,
    qualities: Option<Vec<u32>>,
    channels: usize,
    start: i64,          // absolute sample number (second * rate + smpCnt) of row 0
    period: Option<i64>, // in samples, when the recording repeats
}

impl Playback {
    fn rows(&self) -> i64 {
        (self.values.len() / self.channels) as i64
    }

    fn index(&self, second: i64, smp: i64, rate: i64) -> Option<usize> {
        let mut i = second * rate + smp - self.start;
        if let Some(p) = self.period {
            i = i.rem_euclid(p);
        }
        (0..self.rows()).contains(&i).then_some(i as usize)
    }
}

/// A trajectory point: UNIX nanoseconds, then (magnitude, angle) per channel.
type Point = (i64, Vec<(f64, f64)>);

/// Phasors pushed while the engine runs (`open61850.sv_publisher.Trajectory`).
struct Trajectory {
    f0: f64,
    channels: usize,
    points: Mutex<VecDeque<Point>>,
}

/// The angle brought into [-pi, pi), as `sv_publisher._wrap`.
fn wrap(angle: f64) -> f64 {
    angle - 2.0 * PI * (angle / (2.0 * PI) + 0.5).floor()
}

impl Trajectory {
    /// (magnitude, total angle) per channel at this sample, `None` before the first point;
    /// `underrun` is set past the last point. The operations are `Trajectory.values`'s.
    fn values(
        &self,
        second: i64,
        smp: i64,
        rate: i64,
        shift: i64,
        out: &mut Vec<(f64, f64)>,
        underrun: &mut bool,
    ) -> bool {
        let key = second as i128 * NS_PER_S as i128 * rate as i128 + smp as i128 * NS_PER_S as i128
            - shift as i128 * rate as i128;
        let at_or_before = |t: i64| (t as i128) * (rate as i128) <= key;
        out.clear();
        let mut pts = self.points.lock().unwrap();
        while pts.len() >= 3 && at_or_before(pts[1].0) {
            pts.pop_front();
        }
        if pts.is_empty() || !at_or_before(pts[0].0) {
            return false;
        }
        let since = |t: i64| (second * NS_PER_S - t - shift) as f64 + smp as f64 * 1e9 / rate as f64;
        if pts.len() >= 2 && !at_or_before(pts[1].0) {
            let (ta, a) = &pts[0];
            let (tb, b) = &pts[1];
            let w = since(*ta) / (tb - ta) as f64;
            out.extend(a.iter().zip(b).map(|(&(ma, pa), &(mb, pb))| (ma + w * (mb - ma), pa + w * wrap(pb - pa))));
        } else {
            *underrun = true;
            let (ta, a) = &pts[pts.len() - 1];
            if pts.len() >= 2 {
                let (tp, p) = &pts[pts.len() - 2];
                let w = since(*ta) / (ta - tp) as f64;
                out.extend(a.iter().zip(p).map(|(&(ma, pa), &(_mp, pp))| (ma, pa + w * wrap(pa - pp))));
            } else {
                out.extend(a.iter().copied());
            }
        }
        drop(pts);
        let cycles =
            (self.f0 * second as f64) % 1.0 + self.f0 * smp as f64 / rate as f64 - self.f0 * shift as f64 / 1e9;
        for v in out.iter_mut() {
            v.1 += 2.0 * PI * cycles;
        }
        true
    }

    fn push(&self, t_ns: i64, point: Vec<(f64, f64)>) -> PyResult<()> {
        if point.len() != self.channels {
            return Err(PyValueError::new_err(format!("a point needs {} phasors, not {}", self.channels, point.len())));
        }
        let mut pts = self.points.lock().unwrap();
        if pts.back().is_some_and(|(t, _)| t_ns <= *t) {
            return Err(PyValueError::new_err("trajectory points must come in increasing time"));
        }
        pts.push_back((t_ns, point));
        Ok(())
    }
}

#[derive(Clone)]
struct Stream {
    frame: Vec<u8>,
    smp_offsets: Vec<usize>,
    sample_offsets: Vec<usize>,
    smp_synch_offsets: Vec<usize>,
    waves: Vec<Wave>,
    fault: Option<Fault>,
    playback: Option<Playback>,
    trajectory: Option<Arc<Trajectory>>,
}

impl Stream {
    /// Fills the frame; returns the samples sent past the trajectory's last point.
    /// `shift` and `synch` (-1: the template's) come from the clock (`render_frame`).
    /// `phasors` is the caller's, kept from frame to frame: no allocation once it has its size.
    #[allow(clippy::too_many_arguments)]
    fn render(
        &self,
        buf: &mut [u8],
        second: i64,
        first_smp: i64,
        rate: i64,
        shift: i64,
        synch: i32,
        phasors: &mut Vec<(f64, f64)>,
    ) -> u64 {
        let mut underruns = 0;
        for (i, (&smp_at, &sample_at)) in self.smp_offsets.iter().zip(&self.sample_offsets).enumerate() {
            let n = first_smp + i as i64;
            let sec = second + n.div_euclid(rate);
            let smp = n.rem_euclid(rate);
            buf[smp_at..smp_at + 2].copy_from_slice(&(smp as u16).to_be_bytes());
            let (tsec, tsmp) = true_sample(sec, smp, rate, shift);
            if let Some((p, row)) = self.playback.as_ref().and_then(|p| p.index(tsec, tsmp, rate).map(|r| (p, r))) {
                for ch in 0..p.channels {
                    let at = sample_at + 8 * ch;
                    let quality = match &p.qualities {
                        Some(q) => q[row * p.channels + ch],
                        None => self.waves[ch].quality,
                    };
                    buf[at..at + 4].copy_from_slice(&p.values[row * p.channels + ch].to_be_bytes());
                    buf[at + 4..at + 8].copy_from_slice(&quality.to_be_bytes());
                }
                continue;
            }
            if let Some(t) = &self.trajectory {
                let mut underrun = false;
                if t.values(sec, smp, rate, shift, phasors, &mut underrun) {
                    underruns += underrun as u64;
                    for (ch, (&(m, angle), w)) in phasors.iter().zip(&self.waves).enumerate() {
                        let at = sample_at + 8 * ch;
                        let v = (m * angle.cos() * w.scale).round_ties_even();
                        let v = v.clamp(i32::MIN as f64, i32::MAX as f64) as i32;
                        buf[at..at + 4].copy_from_slice(&v.to_be_bytes());
                        buf[at + 4..at + 8].copy_from_slice(&w.quality.to_be_bytes());
                    }
                    continue;
                }
            }
            let waves = match &self.fault {
                Some(f) if f.active(tsec, tsmp, rate) => &f.waves,
                _ => &self.waves,
            };
            for (ch, w) in waves.iter().enumerate() {
                let at = sample_at + 8 * ch;
                buf[at..at + 4].copy_from_slice(&w.value(sec, smp, rate, shift).to_be_bytes());
                buf[at + 4..at + 8].copy_from_slice(&w.quality.to_be_bytes());
            }
        }
        // The engine keeps its buffers from frame to frame: without a clock's smpSynch, the template's again.
        for &at in &self.smp_synch_offsets {
            buf[at] = if synch >= 0 { synch as u8 } else { self.frame[at] };
        }
        underruns
    }
}

/// The (second, smpCnt) of the true sample grid nearest the time a shifted sample is taken (`_true_sample`).
fn true_sample(second: i64, smp: i64, rate: i64, shift: i64) -> (i64, i64) {
    if shift == 0 {
        return (second, smp);
    }
    let back = ((shift as i128 * rate as i128 + (NS_PER_S / 2) as i128).div_euclid(NS_PER_S as i128)) as i64;
    let n = second * rate + smp - back;
    (n.div_euclid(rate), n.rem_euclid(rate))
}

/// A merging unit's clock state (`open61850.sv_publisher.ClockState`); `synch` -1 keeps each stream's own.
#[derive(Clone, Copy)]
struct ClockState {
    at: i64,
    offset: i64,
    drift_ppb: f64,
    synch: i32,
}

const TRUE_TIME: ClockState = ClockState { at: -(1 << 62), offset: 0, drift_ppb: 0.0, synch: -1 };

impl ClockState {
    fn offset_at_label(&self, label: i64) -> i64 {
        if self.drift_ppb == 0.0 {
            return self.offset;
        }
        let d = self.drift_ppb * 1e-9;
        self.offset + (d * (label - self.offset - self.at) as f64 / (1.0 + d)).round_ties_even() as i64
    }

    fn offset_at(&self, t: i64) -> i64 {
        if self.drift_ppb == 0.0 {
            return self.offset;
        }
        self.offset + (self.drift_ppb * 1e-9 * (t - self.at) as f64).round_ties_even() as i64
    }

    fn label_at(&self, t: i64, rate: i64) -> i64 {
        let x = (t + self.offset_at(t)) as i128 * rate as i128;
        -((-x).div_euclid(NS_PER_S as i128)) as i64
    }
}

/// UNIX nanoseconds of sample number `n` (`_label_ns`).
fn label_ns(n: i64, rate: i64) -> i64 {
    n.div_euclid(rate) * NS_PER_S + n.rem_euclid(rate) * NS_PER_S / rate
}

/// The clock's states, in increasing `at` (`open61850.sv_publisher.Clock`).
#[derive(Default)]
struct Clock {
    states: Mutex<Vec<ClockState>>,
}

impl Clock {
    fn set(&self, state: ClockState) -> PyResult<()> {
        if !(-1..=255).contains(&state.synch) {
            return Err(PyValueError::new_err("smp_synch must be an octet"));
        }
        if !(state.drift_ppb > -1e8 && state.drift_ppb < 1e8) {
            return Err(PyValueError::new_err("drift_ppb must be under 10 % in size"));
        }
        let mut states = self.states.lock().unwrap();
        if states.last().is_some_and(|s| state.at <= s.at) {
            return Err(PyValueError::new_err("clock states must come in increasing time"));
        }
        states.push(state);
        Ok(())
    }

    /// The state after `current`, found by bisection: every frame asks, and states are never removed.
    fn next_after(&self, current: &ClockState) -> Option<ClockState> {
        let states = self.states.lock().unwrap();
        states.get(states.partition_point(|s| s.at <= current.at)).copied()
    }

    /// The state at the start and the first sample number (`_clock_start`).
    fn start(&self, start_second: i64, rate: i64) -> (ClockState, i64) {
        let start = start_second * NS_PER_S;
        let mut state = TRUE_TIME;
        while let Some(next) = self.next_after(&state).filter(|n| n.at <= start) {
            state = next;
        }
        (state, state.label_at(start, rate))
    }

    /// The frame of sample number `n`: state, sample number, shift, send time (`_clock_next`).
    fn next(&self, mut state: ClockState, mut n: i64, rate: i64) -> (ClockState, i64, i64, i64) {
        let mut label = label_ns(n, rate);
        let mut shift = state.offset_at_label(label);
        while let Some(next) = self.next_after(&state).filter(|s| label - shift >= s.at) {
            state = next;
            n = state.label_at(label - shift, rate);
            label = label_ns(n, rate);
            shift = state.offset_at_label(label);
        }
        (state, n, shift, label - shift)
    }
}

#[derive(Default)]
struct Counters {
    stop: AtomicBool,
    frames_sent: AtomicU64,
    send_errors: AtomicU64,
    late_frames: AtomicU64,
    max_lateness_ns: AtomicI64,
    trajectory_underruns: AtomicU64,
    skipped_frames: AtomicU64,
}

struct Config {
    iface: String,
    rate: i64,
    asdus: i64,
    streams: Vec<Stream>,
    start_second: i64,
    rt_priority: Option<i32>,
    cpu: Option<usize>,
    clock: Clock,
}

/// The engine behind `open61850.sv.Publisher(engine="native")`.
///
/// `Engine(iface, rate, asdus_per_frame, streams, start_second, rt_priority, cpu)`,
/// `streams` being the dicts built by `open61850.sv_publisher._native_streams`.
#[pyclass(module = "open61850_rt")]
struct Engine {
    config: Arc<Config>,
    counters: Arc<Counters>,
    started: AtomicBool,
    // Never held while the thread sets itself up or ends: whoever waits for it would keep the GIL those need.
    thread: Mutex<Option<JoinHandle<()>>>,
}

fn item<'py>(d: &Bound<'py, PyDict>, key: &str) -> PyResult<Bound<'py, PyAny>> {
    d.get_item(key)?.ok_or_else(|| PyValueError::new_err(format!("stream without {key}")))
}

fn waves_from(obj: &Bound<'_, PyAny>) -> PyResult<Vec<Wave>> {
    let raw: Vec<(f64, f64, f64, f64, f64, u32)> = obj.extract()?;
    Ok(raw
        .into_iter()
        .map(|(amplitude, phase_deg, freq_hz, offset, scale, quality)| Wave {
            amplitude,
            phase_deg,
            freq_hz,
            offset,
            scale,
            quality,
        })
        .collect())
}

fn stream_from(obj: &Bound<'_, PyAny>) -> PyResult<Stream> {
    let d = obj.cast::<PyDict>()?;
    let frame: Vec<u8> = item(d, "frame")?.extract()?;
    let smp_offsets: Vec<usize> = item(d, "smp_cnt_offsets")?.extract()?;
    let smp_synch_offsets: Vec<usize> = match d.get_item("smp_synch_offsets")? {
        Some(obj) if !obj.is_none() => obj.extract()?,
        _ => Vec::new(),
    };
    let sample_offsets: Vec<usize> = item(d, "sample_offsets")?.extract()?;
    let waves = waves_from(&item(d, "waves")?)?;
    let fault_obj = item(d, "fault")?;
    let fault = if fault_obj.is_none() {
        None
    } else {
        let f = fault_obj.cast::<PyDict>()?;
        Some(Fault {
            waves: waves_from(&item(f, "waves")?)?,
            cycle_s: item(f, "cycle_s")?.extract()?,
            offset_s: item(f, "offset_s")?.extract()?,
            start_smp: item(f, "start_smp")?.extract()?,
            duration_s: item(f, "duration_s")?.extract()?,
        })
    };
    let playback = match d.get_item("playback")? {
        Some(obj) if !obj.is_none() => Some(playback_from(obj.cast::<PyDict>()?)?),
        _ => None,
    };
    if smp_offsets.len() != sample_offsets.len() || smp_offsets.is_empty() {
        return Err(PyValueError::new_err("smp_cnt_offsets and sample_offsets must match"));
    }
    let channels = waves.len();
    if fault.as_ref().is_some_and(|f| f.waves.len() != channels) {
        return Err(PyValueError::new_err("the fault waves must have as many channels as the stream"));
    }
    for (&s, &a) in smp_offsets.iter().zip(&sample_offsets) {
        if s + 2 > frame.len() || a + 8 * channels > frame.len() {
            return Err(PyValueError::new_err("offset outside the frame"));
        }
    }
    if smp_synch_offsets.iter().any(|&o| o >= frame.len()) {
        return Err(PyValueError::new_err("offset outside the frame"));
    }
    if playback.as_ref().is_some_and(|p| p.channels != channels) {
        return Err(PyValueError::new_err("the playback must have as many channels as the stream"));
    }
    let trajectory = match d.get_item("trajectory")? {
        Some(obj) if !obj.is_none() => {
            let t = obj.cast::<PyDict>()?;
            let traj = Trajectory { f0: item(t, "f0")?.extract()?, channels, points: Mutex::new(VecDeque::new()) };
            let points: Vec<Point> = item(t, "points")?.extract()?;
            for (t_ns, point) in points {
                traj.push(t_ns, point)?;
            }
            Some(Arc::new(traj))
        }
        _ => None,
    };
    Ok(Stream { frame, smp_offsets, sample_offsets, smp_synch_offsets, waves, fault, playback, trajectory })
}

fn ints<T>(bytes: &[u8], convert: fn([u8; 4]) -> T) -> PyResult<Vec<T>> {
    if !bytes.len().is_multiple_of(4) {
        return Err(PyValueError::new_err("playback data must be 32-bit integers"));
    }
    Ok(bytes.as_chunks::<4>().0.iter().map(|&c| convert(c)).collect())
}

fn playback_from(d: &Bound<'_, PyDict>) -> PyResult<Playback> {
    let channels: usize = item(d, "channels")?.extract()?;
    let values = ints(&item(d, "values")?.extract::<Vec<u8>>()?, i32::from_ne_bytes)?;
    let qualities_obj = item(d, "qualities")?;
    let qualities = if qualities_obj.is_none() {
        None
    } else {
        Some(ints(&qualities_obj.extract::<Vec<u8>>()?, u32::from_ne_bytes)?)
    };
    if channels == 0 || values.is_empty() || values.len() % channels != 0 {
        return Err(PyValueError::new_err("playback values must fill whole rows of channels"));
    }
    if qualities.as_ref().is_some_and(|q| q.len() != values.len()) {
        return Err(PyValueError::new_err("playback qualities must match the values"));
    }
    let period: Option<i64> = item(d, "period")?.extract()?;
    if period.is_some_and(|p| p <= 0) {
        return Err(PyValueError::new_err("playback period must be positive"));
    }
    Ok(Playback { values, qualities, channels, start: item(d, "start")?.extract()?, period })
}

#[pymethods]
impl Engine {
    #[new]
    #[pyo3(signature = (iface, rate, asdus_per_frame, streams, start_second, rt_priority=None, cpu=None))]
    fn new(
        iface: String,
        rate: i64,
        asdus_per_frame: i64,
        streams: Vec<Bound<'_, PyAny>>,
        start_second: i64,
        rt_priority: Option<i32>,
        cpu: Option<usize>,
    ) -> PyResult<Self> {
        if rate <= 0 || asdus_per_frame <= 0 || rate % asdus_per_frame != 0 {
            return Err(PyValueError::new_err("rate must be a positive multiple of asdus_per_frame"));
        }
        let streams = streams.iter().map(stream_from).collect::<PyResult<Vec<_>>>()?;
        if streams.iter().any(|s| s.smp_offsets.len() as i64 != asdus_per_frame) {
            return Err(PyValueError::new_err("every template must carry asdus_per_frame ASDUs"));
        }
        Ok(Engine {
            config: Arc::new(Config {
                iface,
                rate,
                asdus: asdus_per_frame,
                streams,
                start_second,
                rt_priority,
                cpu,
                clock: Clock::default(),
            }),
            counters: Arc::new(Counters::default()),
            started: AtomicBool::new(false),
            thread: Mutex::new(None),
        })
    }

    /// Frame of stream `stream` carrying samples `first_smp`... of UNIX second `second` (for tests);
    /// `shift_ns` and `smp_synch` as `render_frame`'s.
    #[pyo3(signature = (stream, second, first_smp, shift_ns=0, smp_synch=None))]
    fn render<'py>(
        &self,
        py: Python<'py>,
        stream: usize,
        second: i64,
        first_smp: i64,
        shift_ns: i64,
        smp_synch: Option<u8>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let s = self.config.streams.get(stream).ok_or_else(|| PyValueError::new_err("no such stream"))?;
        let mut buf = s.frame.clone();
        let synch = smp_synch.map_or(-1, i32::from);
        let underruns = s.render(&mut buf, second, first_smp, self.config.rate, shift_ns, synch, &mut Vec::new());
        self.counters.trajectory_underruns.fetch_add(underruns, Ordering::Relaxed);
        Ok(PyBytes::new(py, &buf))
    }

    /// Adds a point to the trajectory of stream `stream`: UNIX nanoseconds, one (magnitude, angle) per channel.
    fn push(&self, stream: usize, t_ns: i64, phasors: Vec<(f64, f64)>) -> PyResult<()> {
        let s = self.config.streams.get(stream).ok_or_else(|| PyValueError::new_err("no such stream"))?;
        let t = s.trajectory.as_ref().ok_or_else(|| PyValueError::new_err("the stream has no trajectory"))?;
        t.push(t_ns, phasors)
    }

    /// Adds a state to the merging unit's clock: true UNIX ns from which it holds, offset (ns),
    /// drift (ppb), smpSynch (-1: each stream's own). States come in increasing time.
    fn set_clock(&self, at_ns: i64, offset_ns: i64, drift_ppb: f64, smp_synch: i32) -> PyResult<()> {
        self.config.clock.set(ClockState { at: at_ns, offset: offset_ns, drift_ppb, synch: smp_synch })
    }

    /// The frame of sample number `n` under clock state (at, offset, drift, synch), as the engine
    /// computes it: (state's at, sample number, shift, send time). For tests.
    fn clock_next(&self, state: (i64, i64, f64, i32), n: i64) -> (i64, i64, i64, i64) {
        let (at, offset, drift_ppb, synch) = state;
        let current = if at == TRUE_TIME.at { TRUE_TIME } else { ClockState { at, offset, drift_ppb, synch } };
        let (st, n, shift, t) = self.config.clock.next(current, n, self.config.rate);
        (st.at, n, shift, t)
    }

    /// Open the socket, then send from a thread of its own until `stop()`.
    fn start(&self, py: Python<'_>) -> PyResult<()> {
        if self.started.swap(true, Ordering::SeqCst) {
            return Err(PyRuntimeError::new_err("already started"));
        }
        let launched = self.launch(py);
        match launched {
            Ok(handle) => {
                *self.thread.lock().unwrap() = Some(handle);
                Ok(())
            }
            Err(e) => {
                self.started.store(false, Ordering::SeqCst);
                Err(e)
            }
        }
    }

    fn stop(&self, py: Python<'_>) {
        self.counters.stop.store(true, Ordering::SeqCst);
        let handle = self.thread.lock().unwrap().take();
        if let Some(h) = handle {
            py.detach(|| {
                let _ = h.join();
            });
        }
    }

    fn stats<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let c = &self.counters;
        let d = PyDict::new(py);
        d.set_item("frames_sent", c.frames_sent.load(Ordering::Relaxed))?;
        d.set_item("send_errors", c.send_errors.load(Ordering::Relaxed))?;
        d.set_item("late_frames", c.late_frames.load(Ordering::Relaxed))?;
        d.set_item("max_lateness_ns", c.max_lateness_ns.load(Ordering::Relaxed))?;
        d.set_item("trajectory_underruns", c.trajectory_underruns.load(Ordering::Relaxed))?;
        d.set_item("skipped_frames", c.skipped_frames.load(Ordering::Relaxed))?;
        Ok(d)
    }
}

impl Engine {
    /// The thread, once it is ready to send.
    fn launch(&self, py: Python<'_>) -> PyResult<JoinHandle<()>> {
        let fd = open_socket(&self.config.iface).map_err(PyOSError::new_err)?;
        let config = Arc::clone(&self.config);
        let counters = Arc::clone(&self.counters);
        let (ready_tx, ready_rx) = mpsc::channel::<Result<(), String>>();
        let handle = std::thread::Builder::new()
            .name("sv-engine".into())
            .spawn(move || run(fd, &config, &counters, ready_tx))
            .map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        let setup = py.detach(move || ready_rx.recv());
        match setup {
            Ok(Ok(())) => Ok(handle),
            Ok(Err(msg)) => {
                let _ = handle.join();
                Err(PyOSError::new_err(msg))
            }
            Err(_) => Err(PyRuntimeError::new_err("the engine thread ended during setup")),
        }
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.counters.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.thread.lock().unwrap().take() {
            let _ = h.join();
        }
    }
}

fn os_error(what: &str) -> String {
    format!("{what}: {}", std::io::Error::last_os_error())
}

fn open_socket(iface: &str) -> Result<i32, String> {
    let name = std::ffi::CString::new(iface).map_err(|_| "bad interface name".to_string())?;
    // SAFETY: plain libc calls on a fresh socket and a zeroed sockaddr_ll.
    unsafe {
        let index = libc::if_nametoindex(name.as_ptr());
        if index == 0 {
            return Err(os_error(&format!("interface {iface}")));
        }
        let fd = libc::socket(libc::AF_PACKET, libc::SOCK_RAW, 0);
        if fd < 0 {
            return Err(os_error("AF_PACKET socket"));
        }
        let mut addr: libc::sockaddr_ll = std::mem::zeroed();
        addr.sll_family = libc::AF_PACKET as u16;
        addr.sll_ifindex = index as i32;
        let len = std::mem::size_of::<libc::sockaddr_ll>() as u32;
        if libc::bind(fd, &addr as *const _ as *const libc::sockaddr, len) != 0 {
            let e = os_error("bind");
            libc::close(fd);
            return Err(e);
        }
        Ok(fd)
    }
}

fn setup_thread(config: &Config) -> Result<(), String> {
    // SAFETY: affinity and scheduling of the calling thread.
    unsafe {
        if let Some(cpu) = config.cpu {
            if cpu >= libc::CPU_SETSIZE as usize {
                return Err(format!("no CPU {cpu}"));
            }
            let mut set: libc::cpu_set_t = std::mem::zeroed();
            libc::CPU_SET(cpu, &mut set);
            if libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &set) != 0 {
                return Err(os_error(&format!("pin to CPU {cpu}")));
            }
        }
        if let Some(prio) = config.rt_priority {
            let param = libc::sched_param { sched_priority: prio };
            let rc = libc::pthread_setschedparam(libc::pthread_self(), libc::SCHED_FIFO, &param);
            if rc != 0 {
                return Err(format!("SCHED_FIFO priority {prio}: {}", std::io::Error::from_raw_os_error(rc)));
            }
        }
    }
    Ok(())
}

fn now_ns() -> i64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: valid pointer to a timespec.
    unsafe { libc::clock_gettime(libc::CLOCK_REALTIME, &mut ts) };
    ts.tv_sec * NS_PER_S + ts.tv_nsec
}

fn sleep_until(target_ns: i64) {
    let ts = libc::timespec { tv_sec: target_ns.div_euclid(NS_PER_S), tv_nsec: target_ns.rem_euclid(NS_PER_S) };
    loop {
        // SAFETY: valid timespec; absolute sleep, restarted on EINTR.
        let rc = unsafe { libc::clock_nanosleep(libc::CLOCK_REALTIME, libc::TIMER_ABSTIME, &ts, std::ptr::null_mut()) };
        if rc != libc::EINTR {
            break;
        }
    }
}

fn run(fd: i32, config: &Config, counters: &Counters, ready: mpsc::Sender<Result<(), String>>) {
    if let Err(msg) = setup_thread(config) {
        let _ = ready.send(Err(msg));
        // SAFETY: the socket belongs to this thread.
        unsafe { libc::close(fd) };
        return;
    }
    let _ = ready.send(Ok(()));

    let rate = config.rate;
    let asdus = config.asdus;
    let mut buffers: Vec<Vec<u8>> = config.streams.iter().map(|s| s.frame.clone()).collect();
    let mut iovecs: Vec<libc::iovec> = buffers
        .iter_mut()
        .map(|b| libc::iovec { iov_base: b.as_mut_ptr() as *mut libc::c_void, iov_len: b.len() })
        .collect();
    // SAFETY: zeroed mmsghdr are valid; each points at one iovec that outlives the loop.
    let mut msgs: Vec<libc::mmsghdr> = (0..iovecs.len()).map(|_| unsafe { std::mem::zeroed() }).collect();
    for (m, iov) in msgs.iter_mut().zip(iovecs.iter_mut()) {
        m.msg_hdr.msg_iov = iov as *mut libc::iovec;
        m.msg_hdr.msg_iovlen = 1;
    }
    let period_ns = NS_PER_S * asdus / rate;
    let mut phasors: Vec<(f64, f64)> = Vec::new();

    // Each deadline is computed from the sample number, so rounding never accumulates.
    let (mut state, mut n) = config.clock.start(config.start_second, rate);
    while !counters.stop.load(Ordering::Relaxed) {
        let (st, first, shift, target) = config.clock.next(state, n, rate);
        state = st;
        n = first;
        // Fill before sleeping: the frame is ready when its time comes.
        let mut underruns = 0;
        for (stream, buf) in config.streams.iter().zip(buffers.iter_mut()) {
            underruns +=
                stream.render(buf, n.div_euclid(rate), n.rem_euclid(rate), rate, shift, state.synch, &mut phasors);
        }
        if underruns > 0 {
            counters.trajectory_underruns.fetch_add(underruns, Ordering::Relaxed);
        }
        // The last sleep, the one that ends at the frame's time, is a single one.
        while target - now_ns() > 2 * SLEEP_SLICE_NS && !counters.stop.load(Ordering::Relaxed) {
            sleep_until(now_ns() + SLEEP_SLICE_NS);
        }
        if counters.stop.load(Ordering::Relaxed) {
            break;
        }
        sleep_until(target);
        let lateness = now_ns() - target;
        let mut sent = 0usize;
        while sent < msgs.len() {
            // SAFETY: msgs[sent..] point at valid buffers of this thread.
            let n = unsafe { libc::sendmmsg(fd, msgs[sent..].as_mut_ptr(), (msgs.len() - sent) as u32, 0) };
            if n <= 0 {
                counters.send_errors.fetch_add((msgs.len() - sent) as u64, Ordering::Relaxed);
                break;
            }
            sent += n as usize;
        }
        counters.frames_sent.fetch_add(sent as u64, Ordering::Relaxed);
        counters.max_lateness_ns.fetch_max(lateness, Ordering::Relaxed);
        if lateness > period_ns {
            counters.late_frames.fetch_add(sent as u64, Ordering::Relaxed);
        }
        // More than a second late (a start in the past, a stop, the clock stepped forward): skip to the frame
        // now due instead of sending every frame in between at once.
        let skip = if lateness > RESYNC_NS { lateness / period_ns } else { 0 };
        counters.skipped_frames.fetch_add(skip as u64, Ordering::Relaxed);
        n += asdus * (1 + skip);
    }
    // SAFETY: the socket belongs to this thread.
    unsafe { libc::close(fd) };
}

// --- SV decoding (open61850-core), exposed to compare it with open61850.sv ---

type DecodedPdu<'py> = (Option<Bound<'py, PyBytes>>, Vec<Bound<'py, PyDict>>);

fn pdu_to_py<'py>(py: Python<'py>, pdu: &sv::SvPdu<'_>) -> PyResult<DecodedPdu<'py>> {
    let bytes = |b: &[u8]| PyBytes::new(py, b);
    let mut asdus = Vec::with_capacity(pdu.len());
    for a in pdu.asdus() {
        let d = PyDict::new(py);
        d.set_item("sv_id", bytes(a.sv_id))?;
        d.set_item("dat_set", a.dat_set.map(bytes))?;
        d.set_item("smp_cnt", a.smp_cnt)?;
        d.set_item("conf_rev", a.conf_rev)?;
        d.set_item("refr_tm", a.refr_tm.map(|t| (t.seconds, t.fraction, t.quality)))?;
        d.set_item("smp_synch", a.smp_synch)?;
        d.set_item("smp_rate", a.smp_rate)?;
        d.set_item("sample", bytes(a.sample))?;
        d.set_item("smp_mod", a.smp_mod)?;
        d.set_item("gm_identity", a.gm_identity.map(bytes))?;
        asdus.push(d);
    }
    Ok((pdu.security.map(bytes), asdus))
}

/// `(security, [asdu dicts])` of a SavPdu; ValueError when it is invalid (for tests).
#[pyfunction]
fn decode_sv_pdu<'py>(py: Python<'py>, apdu: &[u8]) -> PyResult<DecodedPdu<'py>> {
    let pdu = sv::decode_pdu(apdu).map_err(|e| PyValueError::new_err(e.to_string()))?;
    pdu_to_py(py, &pdu)
}

/// `None` for a frame that is not SV, else `(frame dict, security, [asdu dicts])` (for tests).
#[pyfunction]
fn decode_sv_frame<'py>(py: Python<'py>, raw: &[u8]) -> PyResult<Option<(Bound<'py, PyDict>, DecodedPdu<'py>)>> {
    let Some((frame, pdu)) = sv::decode_frame(raw).map_err(|e| PyValueError::new_err(e.to_string()))? else {
        return Ok(None);
    };
    let d = PyDict::new(py);
    d.set_item("dst_mac", PyBytes::new(py, &frame.dst_mac))?;
    d.set_item("src_mac", PyBytes::new(py, &frame.src_mac))?;
    d.set_item("vlan_id", frame.vlan_id)?;
    d.set_item("vlan_priority", frame.vlan_priority)?;
    d.set_item("app_id", frame.header.app_id)?;
    d.set_item("reserved1", frame.header.reserved1)?;
    d.set_item("reserved2", frame.header.reserved2)?;
    Ok(Some((d, pdu_to_py(py, &pdu)?)))
}

// --- GOOSE encoding (open61850-core), exposed to compare it with open61850.goose ---

/// A `Data` value with its octets owned, in preorder.
enum Owned {
    Leaf(OwnedLeaf),
    Structure(usize),
    Array(usize),
}

enum OwnedLeaf {
    Boolean(bool),
    Integer(i64),
    Unsigned(u64),
    Float32(f32),
    Float64(f64),
    BitString(Vec<u8>, u8),
    OctetString(Vec<u8>),
    VisibleString(Vec<u8>),
    MmsString(Vec<u8>),
    UtcTime(UtcTime),
    BinaryTime([u8; 6]),
    Raw(u32, Vec<u8>),
}

fn utc_time(value: &Bound<'_, PyAny>, quality: &Bound<'_, PyAny>) -> PyResult<UtcTime> {
    let py = value.py();
    let raw = py.import("open61850.data")?.getattr("encode_utc_time")?.call1((value, quality))?;
    UtcTime::decode(&raw.extract::<Vec<u8>>()?).ok_or_else(|| PyValueError::new_err("bad utc-time"))
}

/// Flatten an `open61850.data` value (and its members) into `out`.
fn flatten(obj: &Bound<'_, PyAny>, out: &mut Vec<Owned>) -> PyResult<()> {
    let kind = obj.get_type().name()?.to_string();
    let attr = |name: &str| obj.getattr(name);
    let leaf = match kind.as_str() {
        "BoolData" => OwnedLeaf::Boolean(attr("value")?.extract()?),
        "IntData" => OwnedLeaf::Integer(attr("value")?.extract()?),
        "UIntData" => OwnedLeaf::Unsigned(attr("value")?.extract()?),
        "FloatData" if attr("double")?.extract()? => OwnedLeaf::Float64(attr("value")?.extract()?),
        "FloatData" => OwnedLeaf::Float32(attr("value")?.extract::<f64>()? as f32),
        "BitStringData" => OwnedLeaf::BitString(attr("value")?.extract()?, attr("unused_bits")?.extract()?),
        "OctetStringData" => OwnedLeaf::OctetString(attr("value")?.extract()?),
        // str.encode("ascii", errors="replace"): one "?" per other character.
        "VisibleStringData" => OwnedLeaf::VisibleString(
            attr("value")?.extract::<String>()?.chars().map(|c| if c.is_ascii() { c as u8 } else { b'?' }).collect(),
        ),
        "MmsStringData" => OwnedLeaf::MmsString(attr("value")?.extract::<String>()?.into_bytes()),
        "TimestampData" if attr("binary")?.extract()? => {
            let raw = obj.py().import("open61850.data")?.getattr("encode_binary_time")?.call1((attr("value")?,))?;
            let octets: Vec<u8> = raw.extract()?;
            OwnedLeaf::BinaryTime(octets.try_into().map_err(|_| PyValueError::new_err("bad binary-time"))?)
        }
        "TimestampData" => OwnedLeaf::UtcTime(utc_time(&attr("value")?, &attr("quality")?)?),
        "RawData" => OwnedLeaf::Raw(attr("tag")?.extract()?, attr("value")?.extract()?),
        "StructureData" | "ArrayData" => {
            let members: Vec<Bound<'_, PyAny>> =
                attr(if kind == "StructureData" { "members" } else { "elements" })?.extract()?;
            out.push(if kind == "StructureData" { Owned::Structure(members.len()) } else { Owned::Array(members.len()) });
            for m in &members {
                flatten(m, out)?;
            }
            return Ok(());
        }
        _ => return Err(PyValueError::new_err(format!("not an IEC 61850 Data value: {kind}"))),
    };
    out.push(Owned::Leaf(leaf));
    Ok(())
}

fn borrow(owned: &Owned) -> Data<'_> {
    match owned {
        Owned::Structure(n) => Data::Structure(*n),
        Owned::Array(n) => Data::Array(*n),
        Owned::Leaf(leaf) => match leaf {
            OwnedLeaf::Boolean(v) => Data::Boolean(*v),
            OwnedLeaf::Integer(v) => Data::Integer(*v),
            OwnedLeaf::Unsigned(v) => Data::Unsigned(*v),
            OwnedLeaf::Float32(v) => Data::Float32(*v),
            OwnedLeaf::Float64(v) => Data::Float64(*v),
            OwnedLeaf::BitString(bits, unused) => Data::BitString { bits, unused: *unused },
            OwnedLeaf::OctetString(s) => Data::OctetString(s),
            OwnedLeaf::VisibleString(s) => Data::VisibleString(s),
            OwnedLeaf::MmsString(s) => Data::MmsString(s),
            OwnedLeaf::UtcTime(t) => Data::UtcTime(*t),
            OwnedLeaf::BinaryTime(t) => Data::BinaryTime(*t),
            OwnedLeaf::Raw(tag, value) => Data::Raw { tag: *tag, value },
        },
    }
}

/// Encode an `open61850.goose.GoosePDU` (`address` = None for the PDU alone).
fn encode_goose(pdu: &Bound<'_, PyAny>, address: Option<Address>) -> PyResult<Vec<u8>> {
    let ascii = |name: &str| -> PyResult<Vec<u8>> {
        let s: String = pdu.getattr(name)?.extract()?;
        if !s.is_ascii() {
            return Err(PyValueError::new_err(format!("{name} is not ASCII")));
        }
        Ok(s.into_bytes())
    };
    let go_id = if pdu.getattr("go_id")?.is_none() { None } else { Some(ascii("go_id")?) };
    let (gocb_ref, dat_set) = (ascii("gocb_ref")?, ascii("dat_set")?);
    let mut owned = Vec::new();
    for item in pdu.getattr("all_data")?.try_iter()? {
        flatten(&item?, &mut owned)?;
    }
    let all_data: Vec<Data<'_>> = owned.iter().map(borrow).collect();
    let message = GoosePdu {
        gocb_ref: &gocb_ref,
        time_allowed_to_live: pdu.getattr("time_allowed_to_live")?.extract()?,
        dat_set: &dat_set,
        go_id: go_id.as_deref(),
        t: utc_time(&pdu.getattr("timestamp")?, &pdu.getattr("time_quality")?)?,
        st_num: pdu.getattr("st_num")?.extract()?,
        sq_num: pdu.getattr("sq_num")?.extract()?,
        simulation: pdu.getattr("simulation")?.extract()?,
        conf_rev: pdu.getattr("conf_rev")?.extract()?,
        nds_com: pdu.getattr("nds_com")?.extract()?,
        num_dat_set_entries: pdu.getattr("num_dat_set_entries")?.extract()?,
        all_data: all_data.as_slice(),
    };
    let err = |e: goose::EncodeError| PyValueError::new_err(e.to_string());
    let len = goose::pdu_len(&message).map_err(err)? + address.map_or(0, |a| a.header_len());
    let mut out = vec![0u8; len];
    let n = match address {
        Some(a) => goose::encode_frame(&message, &a, &mut out),
        None => goose::encode_pdu(&message, &mut out),
    }
    .map_err(err)?;
    out.truncate(n);
    Ok(out)
}

/// The IECGoosePdu of an `open61850.goose.GoosePDU` (for tests).
#[pyfunction]
fn encode_goose_pdu<'py>(py: Python<'py>, pdu: &Bound<'py, PyAny>) -> PyResult<Bound<'py, PyBytes>> {
    Ok(PyBytes::new(py, &encode_goose(pdu, None)?))
}

/// The Ethernet frame of an `open61850.goose.GoosePDU` (for tests).
#[pyfunction]
#[pyo3(signature = (pdu, dst_mac, src_mac, app_id, vlan_id=None, vlan_priority=None))]
fn encode_goose_frame<'py>(
    py: Python<'py>,
    pdu: &Bound<'py, PyAny>,
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    app_id: u16,
    vlan_id: Option<u16>,
    vlan_priority: Option<u8>,
) -> PyResult<Bound<'py, PyBytes>> {
    let vlan = vlan_id.map(|id| Vlan { id, priority: vlan_priority.unwrap_or(0) });
    Ok(PyBytes::new(py, &encode_goose(pdu, Some(Address { dst_mac, src_mac, app_id, vlan }))?))
}

// --- GOOSE decoding (open61850-core), exposed to compare it with open61850.goose ---

/// A value as a tuple: `(kind, ...)`; `f32` carries the IEEE 754 bits.
fn value_to_py<'py>(py: Python<'py>, value: Data<'_>) -> PyResult<Bound<'py, PyAny>> {
    let b = |octets: &[u8]| PyBytes::new(py, octets);
    Ok(match value {
        Data::Boolean(v) => ("bool", v).into_pyobject(py)?.into_any(),
        Data::Integer(v) => ("int", v).into_pyobject(py)?.into_any(),
        Data::Unsigned(v) => ("uint", v).into_pyobject(py)?.into_any(),
        Data::Float32(v) => ("f32", v.to_bits()).into_pyobject(py)?.into_any(),
        Data::Float64(v) => ("f64", v).into_pyobject(py)?.into_any(),
        Data::BitString { bits, unused } => ("bits", b(bits), unused).into_pyobject(py)?.into_any(),
        Data::OctetString(v) => ("octets", b(v)).into_pyobject(py)?.into_any(),
        Data::VisibleString(v) => ("visible", b(v)).into_pyobject(py)?.into_any(),
        Data::MmsString(v) => ("mms", b(v)).into_pyobject(py)?.into_any(),
        Data::UtcTime(t) => ("utc", b(&t.encode())).into_pyobject(py)?.into_any(),
        Data::BinaryTime(t) => ("btime", b(&t)).into_pyobject(py)?.into_any(),
        Data::Structure(n) => ("struct", n).into_pyobject(py)?.into_any(),
        Data::Array(n) => ("array", n).into_pyobject(py)?.into_any(),
        Data::Raw { tag, value } => ("raw", tag, b(value)).into_pyobject(py)?.into_any(),
    })
}

fn received_to_py<'py>(py: Python<'py>, m: &goose::Received<'_>) -> PyResult<Bound<'py, PyDict>> {
    let d = PyDict::new(py);
    d.set_item("gocb_ref", PyBytes::new(py, m.gocb_ref))?;
    d.set_item("time_allowed_to_live", m.time_allowed_to_live)?;
    d.set_item("dat_set", PyBytes::new(py, m.dat_set))?;
    d.set_item("go_id", m.go_id.map(|g| PyBytes::new(py, g)))?;
    d.set_item("t", PyBytes::new(py, &m.t.encode()))?;
    d.set_item("st_num", m.st_num)?;
    d.set_item("sq_num", m.sq_num)?;
    d.set_item("simulation", m.simulation)?;
    d.set_item("conf_rev", m.conf_rev)?;
    d.set_item("nds_com", m.nds_com)?;
    d.set_item("num_dat_set_entries", m.num_dat_set_entries)?;
    d.set_item("entries", m.entries)?;
    d.set_item("all_data", m.values().map(|v| value_to_py(py, v)).collect::<PyResult<Vec<_>>>()?)?;
    Ok(d)
}

/// The fields of an IECGoosePdu as a dict; ValueError when it is invalid, or
/// not conformant with `strict` (for tests).
#[pyfunction]
#[pyo3(signature = (apdu, strict=false))]
fn decode_goose_pdu<'py>(py: Python<'py>, apdu: &[u8], strict: bool) -> PyResult<Bound<'py, PyDict>> {
    let m = if strict { goose::decode_pdu_strict(apdu) } else { goose::decode_pdu(apdu) }
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    received_to_py(py, &m)
}

/// `None` for a frame that is not GOOSE, else `(frame dict, pdu dict)` (for tests).
#[pyfunction]
#[pyo3(signature = (raw, strict=false))]
fn decode_goose_frame<'py>(
    py: Python<'py>,
    raw: &[u8],
    strict: bool,
) -> PyResult<Option<(Bound<'py, PyDict>, Bound<'py, PyDict>)>> {
    let decoded = if strict { goose::decode_frame_strict(raw) } else { goose::decode_frame(raw) };
    let Some((frame, m)) = decoded.map_err(|e| PyValueError::new_err(e.to_string()))? else {
        return Ok(None);
    };
    let d = PyDict::new(py);
    d.set_item("dst_mac", PyBytes::new(py, &frame.dst_mac))?;
    d.set_item("src_mac", PyBytes::new(py, &frame.src_mac))?;
    d.set_item("vlan_id", frame.vlan_id)?;
    d.set_item("vlan_priority", frame.vlan_priority)?;
    d.set_item("app_id", frame.header.app_id)?;
    d.set_item("reserved1", frame.header.reserved1)?;
    d.set_item("reserved2", frame.header.reserved2)?;
    Ok(Some((d, received_to_py(py, &m)?)))
}

#[pymodule]
fn open61850_rt(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<Engine>()?;
    m.add_class::<receiver::Receiver>()?;
    m.add_class::<synchrophasor::PhasorUnit>()?;
    m.add_function(wrap_pyfunction!(decode_sv_pdu, m)?)?;
    m.add_function(wrap_pyfunction!(decode_sv_frame, m)?)?;
    m.add_function(wrap_pyfunction!(encode_goose_pdu, m)?)?;
    m.add_function(wrap_pyfunction!(encode_goose_frame, m)?)?;
    m.add_function(wrap_pyfunction!(decode_goose_pdu, m)?)?;
    m.add_function(wrap_pyfunction!(decode_goose_frame, m)?)?;
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    Ok(())
}
