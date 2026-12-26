# Changelog

## 0.9.35 (2026-12-26)

- `save_comtrade` writes the binary formats four to five times faster,
  the same bytes: the `.dat` is filled channel by channel. 5 s of 155
  analog and 897 digital channels at 4800 samples/s take 0.6 s on a Xeon
  Gold server, 2.7 s before.
- An infinite value in BINARY or BINARY32 is a `ComtradeError` that names
  its sample; the `OverflowError` of `round` came out.

## 0.9.34 (2026-12-25)

- `save_comtrade` leaves nothing of a record it cannot write: on a full
  disk its hidden temporary file stayed (`.<name>.dat.tmp`), or the
  `.dat` without its `.cfg`.

## 0.9.33 (2026-12-24)

From an audit of the whole code. What a client of the server may notice:
`ctlModel` read-only, an Oper that must match its SBOw, unknown DatSet
and EntryID refused, a buffer emptied by a change of its block's
configuration, 100 connections at most.

Server:

- A client can no longer write `ctlModel`: an object in
  select-before-operate could be made direct, then operated without a
  selection. The application still sets it.
- An Oper that does not repeat the ctlVal, origin, ctlNum, Test and
  Check of its SBOw is refused (inconsistent-parameters) and ends the
  selection: a client could select an opening and operate a closing. An
  Oper, SBOw or Cancel without the structure of the object's type is
  refused before anything runs.
- Control checks and handlers run outside the engine's lock: a slow one
  held up every other object's commands. An object still takes one
  command at a time; handlers of two objects may now run at once.
- A report entry larger than the PDU agreed with the client goes in
  segments (SubSeqNum, MoreSegmentsFollow), and a response larger than
  it is a confirmed error: both went out whole, and a client that checks
  its limit dropped the association.
- Reports: a change of RptID, DatSet, BufTm, TrgOps or IntgPd empties a
  BRCB's buffer and one of DatSet increments ConfRev (IEC 61850-7-2); a
  DatSet that does not exist, an EntryID never given and a negative
  ResvTms are refused; ConfRev is read-only; SqNum starts from 0 at each
  enabling; a value written again gives a dupd report; a BRCB enabled
  without ResvTms is free again once disabled. EntryIDs start from the
  clock: after a restart of the server, the EntryID a client kept named
  entries it had never received.
- IntgPd is held to 10 ms at least and the reports' thread gives its
  lock back between two passes: a client that wrote 1 stopped the
  server's other work.
- Values are checked against the type's size and range, from a client
  (type-inconsistent) and from `IedModel.set` (`TypeError` or
  `ValueError`): an INT8U of 300 or a text too long was stored, then
  failed to encode in the thread of whoever read it.
- SCL: `true` and `1` are the same boolean everywhere; bTypes Octet6,
  Octet16 and LogOptFlds; `Val` of Timestamp, Octet and Tcmd; `ix` of
  DAI and SDI; DstAddress, MinTime, MaxTime and FixedOffs of a GoCB,
  DstAddress, SmpMod and OptFlds of an MSVCB; an Enum wider than an INT8
  when its ordinals ask for it.
- `MmsServer(host=...)` takes an IPv6 address (`::` for both), and
  `max_connections` (100) bounds what it accepts: each connection is two
  threads. `stop()` then `start()` works, and a port already taken
  raises before the engines are attached.
- A COTP connection request with a truncated parameter, or a Data nested
  without end, no longer raises in the client's thread;
  `open61850-server` says in a line that a file is not SCL.

Client:

- `discover` raises when the association is lost or a request times out:
  it returned the part of the model it had. It keeps up to 8 requests in
  flight, within the association's limit.
- `MmsClient.connect(keepalive=20.0)`: a server that vanished without
  closing (host down, cable) is noticed, where a subscription waited for
  ever. A send that fails ends the association, a connection reset
  during the association is an `MmsConnectionError`, and a response that
  does not decode an `MmsProtocolError` (`ValueError` or `IndexError`
  came out).
- `rcb`: a block whose RptEna cannot be read is not free (one that does
  not exist was); `enable` releases the block when a write fails, and
  asks for the whole buffer when the server refuses the EntryID.
- `operate`: the wait for the CommandTermination counts from operTm, and
  ends when the association does.
- `open61850-mms`: `[IPV6]:PORT` addresses, `operate --originator`, and
  `subscribe` exits with 1 when the association is lost (it said nothing
  and exited with 0).

GOOSE and data:

- `GoosePublisher.publish`: each state is sent, with its own stNum and
  t. Two states published before the thread had run made one, and a trip
  that dropped out at once was never sent. A value that cannot be
  encoded raises in `publish`; it ended the thread, and the publisher
  was silent from then on.
- A simulated GOOSE has the Simulation bit of its header (Reserved 1, IEC
  61850-8-1 edition 2) as well as the flag of its PDU, in Python, Rust
  and C.
- MMSString is written and read with its tag, [16] (0x90): it was [15].
- A binary-time is written back as one (`TimestampData.binary`), it
  became a utc-time; `SvAsdu.time_quality` keeps the TimeQuality of
  refrTm.
- Supervision: a simulated stream is followed apart from the real one of
  the same gocbRef or svID (`"<gocbRef> (simulated)"`), which gave a
  restart at every message; the last messages of a state that arrive
  after the next has begun (PRP) are late or duplicate, they were
  restarts. `BusSupervisor.feed` takes the same time whatever the number
  of streams (9.9 us a frame with 120 SV streams, 13.5 before).
  `open61850-supervise --live` prints the kernel's drops after a Ctrl-C
  too.
- `examples/goose_trip.py` takes the members' types and initial values
  from the SCL: it published a BOOLEAN for each, the qualities and
  structures too.

Sampled Values:

- `Playback.from_sv_frames` puts each sample at its smpCnt: every sample
  after a loss was played early. A lost one repeats the one before, with
  the quality invalid.
- `Publisher.start` can be tried again after a failure (it said "already
  started"). What no engine can send is refused when it is given: a NaN,
  a quality or a playback value beyond 32 bits, a rate above 65,536
  samples/s; in the Python engine it ended the thread.
- Native engine: `stop()` from another thread while `start()` waits no
  longer hangs the process, nor does it wait for a start time far ahead;
  `Receiver.wait` takes an infinite timeout; `PhasorUnit` refuses a
  capacity too small for its reports, and a CPU number that cannot exist
  is an error (all three panicked).

Files:

- COMTRADE: a comma or a line break in a name is written as a space (the
  .cfg did not read back), NaN as the missing value in ASCII, and a
  record of more than 71 minutes is written in the binary formats when
  it has a sample rate; a bad sample line is a `ComtradeError`.
- pcap: a file whose link type carries the FCS length is read, and a
  truncated packet block is a `PcapError`.

Project:

- CI tests Python 3.10 to 3.14, the workflows name their actions by
  commit, and `tools/release` waits for the CI of main before it tags
  (`--no-wait` skips it): 0.9.31 was tagged, then failed.
- The README says what to know before exposing a server.

## 0.9.32 (2026-11-29)

- 0.9.31 was tagged but never published: the release workflow's tests
  failed on Python 3.13 (and 3.10), in the test that compares what the
  BRCB buffer counts with what tracemalloc sees. Those versions kept 200
  blocks of freed objects that a full collection gives back; the test
  now collects before its snapshot. 0.9.32 carries 0.9.31's changes.

## 0.9.31 (2026-11-29)

- The server's BRCB buffers are bounded in the memory they take: an
  entry is buffered as one bytes object, counted as the allocator rounds
  it, where `report_buffer_bytes` counted the encoded values and reasons
  alone. An entry of a protection relay's data sets (6 to 35 members)
  took 706 bytes for 356 counted; it now takes 438 and counts 446. A
  server whose clients enabled one block after another (a SCADA that
  reconnects took the next instance each time) could go past its
  container's memory limit. `MmsServer(report_memory=...)` bounds all
  the BRCB buffers together, each an equal share, so that the bound
  stays the same whatever the number of blocks;
  `ReportEngine.buffer_budget` says what they may take.
- `rcb.usable` and `rcb.find_free` put the blocks this client's address
  reserved without enabling before the free ones: a client back within
  ResvTms takes its own block again, with what the server buffered for
  it. It took a free instance first, so each quick reconnection moved it
  to another block and left one more buffering for nobody.

## 0.9.30 (2026-11-27)

- `ethertype_filter`, `PacketCapture` and `set_ethertypes` take the
  APPIDs per ethertype: `app_ids={ETHERTYPE_GOOSE: (...)}` keeps every
  SV stream and only the GOOSE named. A receiver of the whole SV bus
  that follows a few GOOSE had to let every GOOSE in: each took a slot of
  its TPACKET_V2 ring, and an emitter preempted between taking the slot
  and marking it ready held the SV written behind (up to 3.9 ms measured
  with automata publishing in SCHED_OTHER on the same host). A tuple
  still applies to every ethertype, with the same program as before.

## 0.9.29 (2026-11-15)

- `MmsClient` survives a report callback or listener that raises: the
  exception killed its receive thread, the client still said it was
  connected and every request after it timed out. The exception is
  counted (`callback_errors`, `last_callback_error`) and the other
  callbacks still run. A PDU that does not decode no longer ends the
  association: the request it answers fails at once with
  `MmsProtocolError` when its invokeID can be read (`undecodable`).
- The server's BRCB EntryID and TimeOfEntry now name the last entry
  sent, where they named the last one buffered. A client that came back
  and enabled its block with RptEna alone, as IEDscout does, got nothing
  of what was buffered while it was away; a VMC7 sends it all.
- `GooseSupervisor` follows a publisher that restarts with the same
  stNum (one that reboots before its first state change sends stNum 1
  again): a sqNum that goes back with another t, or by more than 16, is a
  RESTART. Every message was OUT_OF_ORDER and dropped until the sqNum
  passed the old one, and each took one off the missed count.
- The MMS server goes on accepting after a failed `accept()` (EMFILE,
  ECONNABORTED): one such error stopped it for good. A connection that
  has not associated within `association_timeout` (10 s by default) is
  dropped, and a TSDU that never ends is refused (64 KiB before the
  association, the agreed PDU size after; `IsoConnection.max_tsdu`):
  either held a thread, or memory, without end. A write to a data set
  the server does not have is answered object-undefined (it was a
  success with no result), one with fewer values than variables is
  rejected. A GetNameList's names are made once for all its pages.
- The server's controls: a Cancel from the client of a time-activated
  Oper, before its operTm, stops it. The Oper ran at operTm anyway, and
  the object refused every other command until then.
- `CapturedFrame.timestamp_ns`: the capture time in nanoseconds, exact,
  from a capture and from pcap and pcapng files (the float `timestamp`
  keeps about 240 ns today); `time_ns()` falls back on the float for a
  frame made by hand. `PcapWriter` and the Python SV receiver use it.
  `CaptureStats.received` no longer counts the dropped frames: the
  kernel adds them to the packet count it hands over.
- `GoosePublisher` encodes a state once: a repetition only puts its
  timeAllowedtoLive and sqNum in (3 us where it took 31 for 10 entries,
  same octets). After standing still for more than a second (a suspended
  VM, a debugger) it sends one message and starts the schedule again,
  where it sent every missed message at once.
- The SV publisher (both engines) skips to the frame now due after
  sending one more than a second late (`RESYNC_NS`), and counts the frames
  skipped (`PublisherStats.skipped_frames`). A start second in the past, a
  stopped process or the system clock stepped forward (ptp4l, NTP) made
  it send every frame in between at line rate: 7200 frames per stream for
  three seconds at 4800 samples/s.
- The merging unit clock finds its next state by bisection: both engines
  scanned every state at each frame, under the lock, in the real-time
  thread, and states are never removed (one a second for ten hours made
  the scan 36,000 states long). The native engine renders a trajectory
  without allocating.
- The native SV receiver hands its records over without holding the lock
  its thread needs during the copy (a swap with a spare buffer), and
  allocates its buffers at full capacity: the thread, at SCHED_FIFO, no
  longer waits for a copy of up to `capacity` records or grows a buffer.
  The Python receiver wakes a waiter only once its need is met, where it
  woke it at every frame.
- The server's controls: a command in enhanced security that the
  application ends with `finish()` before its handler has run (the object
  is `executing()` from the Oper's acceptance) is no longer run after:
  its handler started it again, and no termination ever followed.
- Faster Python decoding of short TLVs (`ber.iter_tlvs`,
  `decode_data_sequence`, GOOSE fields and the strict checks): a GOOSE
  frame of 10 structures decodes in 26 us where it took 40, 47 where it
  took 74 in strict mode; a 2-ASDU SV frame in 7.4 us (recent Mac).

## 0.9.28 (2026-11-11)

- A capture whose socket holds an error (ENETDOWN, when it was bound
  while its interface was still down, or when the interface went down)
  no longer makes its reader spin: poll() returned at once until the
  error was read, and nothing read it. `PacketCapture.recv` and the
  native receiver's thread now read `SO_ERROR` on `POLLERR`, which
  clears it, and count it (`CaptureStats.errors`,
  `ReceiverStats.errors`). A PMU of vpac-wams that started while its
  pod's veth was being made spun at 100 % of its CPU at SCHED_FIFO and
  starved its own main thread: no report went out until the error was
  read by hand.

## 0.9.27 (2026-11-11)

- `PhasorUnit` no longer makes the rest of a stream's buffer NaN each
  time it moves the samples a pending report needs to its start (every
  4 s): that part is written before it is read. Every stream of one
  clock moved at the same wake, and with 64 streams on a Xeon Silver
  4310 that wake took 7 ms where the others took 1.4, which made the
  last streams' reports late: one PMU process of vpac-wams now follows
  96 streams within class P's latency at 50 frames/s, where it
  followed 32.

## 0.9.26 (2026-11-11)

- open61850-rt has `PhasorUnit`, a PMU's work per report on the
  records of `sv_receiver`: the samples placed in time, the merging
  unit's time checked, the synchrophasors, frequency and ROCOF of
  IEC/IEEE 60255-118-1's Annex D (the filter's taps given by the
  caller), each report as an IEEE C37.118.2 data frame. It is
  vpac-wams' Python PMU written again in Rust, which that PMU's tests
  compare frame by frame; a report takes 3.2 us in class P where it
  took 123 in Python, and one PMU process followed 32 streams within
  class P's latency at 50 frames/s, where it followed 8.
- A capture's APPID filter tests consecutive APPIDs as one range: 128
  streams numbered in a row went past classic BPF's jumps of 255
  instructions and the capture refused them; 1000 in a row now take
  two tests.

## 0.9.25 (2026-11-11)

- `PacketCapture(..., app_ids=...)` keeps only the frames of these
  APPIDs (GOOSE, SV), tagged or not: the kernel's BPF program checks the
  APPID after the ethertype (`ethertype_filter(ethertypes, app_ids)`,
  `set_ethertypes(ethertypes, app_ids)`). A subscriber to a few streams
  of a bus no longer receives the others' frames. On a veth carrying 32
  SV streams to 8 capturing processes, each process read every frame of
  the bus and the copies to every socket took a whole core of the
  sender's; with the filter, 64 streams to 16 processes took 56 % of it
  (vpac-wams' load test). The sv_receiver reads the same capture, so
  both its engines take the filter.

## 0.9.24 (2026-11-10)

- A clock state that begins inside a frame (between its first sample
  and the next frame) no longer makes the publisher send a sample
  twice: the new state's first sample is the first it takes at or
  after the frame's own time, where it was the first at or after the
  state's time, which a frame already sent could hold. Only a clock
  going back sends samples again now. A subscriber saw a step back at
  every change of smpSynch or drift (vpac-wams' PMUs: a few invalid
  reports at each GPS loss and return asked from its page).

## 0.9.23 (2026-11-10)

- open61850-rt sends each stream's own smpSynch again after a clock
  state that replaced it ends (`ClockState(smp_synch=None)`): 0.9.22's
  engine reused its frame buffers and kept the replaced value, so a
  merging unit back in synchronisation still said local (the Python
  engine was right). Found by vpac-wams' degraded runs.

## 0.9.22 (2026-11-10)

- The SV publisher has a merging unit's clock (`Clock`, `ClockState`,
  `Publisher.set_clock`, before the start or while running): from a
  true time on, the merging unit's time is ahead by an offset, drifts
  by so many parts per billion (holdover), and every stream sends a
  given smpSynch. Samples are taken at the true time and labelled with
  the merging unit's: a step ahead skips smpCnt values, a step back
  sends some again, a drift skips none. Both engines (open61850-rt
  0.9.22) give the same bytes. Made to test PMUs on a grandmaster
  step, a holdover and a loss of synchronisation (vpac-wams).

## 0.9.21 (2026-11-10)

- `open61850.sv_receiver.Receiver` receives a few SV streams of a busy
  process bus and hands over each one's samples as fixed-size records
  (capture time, smpCnt, smpSynch, the Simulation bit, confRev, INT32
  values and qualities), many at a time: `wait` blocks until a stream
  holds the samples asked for, `take` gives them as one `bytes`. With
  open61850-rt (0.9.21) a Rust thread reads the low-latency capture's
  ring and decodes without the GIL; a Python thread does the same
  otherwise. Made for software PMUs, which a Python loop over every
  frame of eight streams kept at 30 to 50 % of a core (vpac-wams).

## 0.9.20 (2026-11-10)

- `Playback.from_array` builds a playback from flat rows (a list, an
  `array.array` or a NumPy array) and keeps them packed, four bytes a
  value (`PackedRows`), where the constructor keeps a tuple per row,
  some 350 bytes for eight channels: half an hour of eight channels at
  4800 samples/s is 276 MB, not about 3 GB. Both engines play it as
  before. Made for IEC/IEEE 60255-118-1's compliance signals played to
  PMUs through the process bus (vpac-wams).

## 0.9.19 (2026-11-10)

- SV streams can follow a trajectory of phasors pushed while they run
  (`Trajectory`, `Publisher.push`): each point gives a time and a peak
  magnitude and angle per channel, the angle against a cosine at the
  nominal frequency peaking on every UNIX second (the synchrophasor a
  PMU should measure); both engines interpolate between points and
  count the samples sent past the last one
  (`stats().trajectory_underruns`). Made for a phasor-domain network
  simulator played live to PMUs (vpac-wams).

## 0.9.18 (2026-11-07)

- The strict GOOSE decoders, Python's and libopen61850's, refuse an
  allData BIT STRING of no bits that says unused bits (`84 01 02`):
  X.690 8.6.2.3 has a bit string of no bits say 0. Such a value went
  through to the subscribers, and open61850-protect's C subscriber read
  one octet past it. Found by vpac-endurance's fuzzing.

## 0.9.17 (2026-11-07)

- The MMS server answers a conclude before it closes the connection.
  The response was queued for the connection's writer thread, then
  closing the connection emptied the queue: no client ever got it (200
  of 200), and one that waits for it saw the connection closed
  instead. The connection now waits for its queue to have gone, up to
  `send_timeout`, before it closes. Found by vpac-endurance's MMS
  driver.
- open61850-rt is built with PyO3 0.29 (0.25 before), which fixes
  RUSTSEC advisories of PyO3 0.25 (one high, one medium). Found by
  `cargo audit`.

## 0.9.16 (2026-11-07)

- A FLOAT32 at the largest float32, 3.4028235e38 or its negative, a
  common sentinel, is decoded: the search for its shortest decimal
  rounded past the largest float32 and raised OverflowError, out of
  every decoder of MMS and GOOSE data. A read response or a report
  holding it ended a client's receive thread with the association left
  open, a GOOSE holding it a subscriber's reading thread, a write
  holding it the server's connection. Found by fuzzing.

## 0.9.15 (2026-10-28)

- The COMTRADE viewer's R-X diagram takes in a fault's loops past the
  line's reach: the view holds the zones and the line, and the loops
  that held a cycle within three times as far (a load's, farther, stays
  out). A three phase fault through 25 ohms on a feeder without zones
  was drawn out of the view, with nothing to say so. A loop out of the
  view at the cursor has an arrow on the view's edge, its R and X beside.

## 0.9.14 (2026-10-27)

- The MMS server sends through a queue and a writer thread per
  connection. A client that stopped reading held its reports' sends,
  which ran under the model's lock: the model, the other clients'
  reports and every request waited behind it. Such a client is now
  dropped once a PDU has waited `send_timeout` seconds (10 by default)
  or its queue passes `send_queue_bytes` (16 MiB), and its blocks are
  released.
- Accepted connections use TCP keepalive and TCP_USER_TIMEOUT
  (`keepalive`, 20 s by default, None for the system's defaults): a
  client that vanished without closing (host down, cable, a Scada
  restarted elsewhere) is dropped within about that time instead of
  holding its association and its reserved report blocks for good, or
  for the 15 minutes of TCP retransmissions when reports flowed.

## 0.9.13 (2026-10-27)

- A change of the model reaches the report control blocks through an
  index of their data sets' members, made once and again when a client
  writes a DatSet: its cost is that of the attributes changed. Each change
  went through every block and each block's members, finding each
  attribute's logical device among them all, under the model's lock: on a
  relay of 14 bays (1748 blocks) whose measurements moved at each
  computation, the server took a core and answered no read.
- The COMTRADE viewer's side starts at the top beside the record's
  description and stays still as the cursor moves: the digital channels
  are named in the digital panel, the R-X diagram shrinks to hold in its
  box; clear() makes the canvases again; the zones choice is hidden
  when there is no zone.

## 0.9.12 (2026-10-26)

- The COMTRADE viewer draws the six impedance loops on an R-X diagram,
  as a distance protection computes them, under the readout: on the
  settings the page gives (`show(..., {settings})`, `settings()`,
  `settingsFor(stream)`; `lineSettings(r1, x1, r0, x0)` for a line's
  k0 and Z1), a relay's zones included. It was open61850-protection's
  own, beside the viewer. Without zones, the diagram is framed on the
  line.
- The channels are named without their stream's name, which the
  selector says; the digital channels drawn by default are those that
  change (a position on all along was a line of its own); the readout's
  digital channels wrap instead of widening the side panel; the grid
  falls back on the page's `--line`, the loops on colours of their own.

## 0.9.11 (2026-10-26)

- `comtrade.viewer_script()`: a COMTRADE viewer for a browser page
  (`comtrade_viewer.js`, shipped in the package), which a server puts in
  its page. It reads a record as `load_comtrade` does (the four formats,
  the three revisions; a test runs it in node and compares), from its
  files or a zip of them, and draws it: the currents, the voltages and
  the other analog channels, the digital channels that are on or
  change, a cursor with each channel's value, RMS and angle over the
  cycle, a zoom. A file of several streams (each channel's ccbm, a
  merging unit's svID) shows one at a time. It was open61850-protection's
  records analyser; simu-scope uses it too.

## 0.9.10 (2026-10-14)

- The MMS server keeps a buffered block's entries encoded, made once when
  the entry is: one object per entry for the garbage collector, whatever
  the data set. An entry kept its values as decoded data, about twenty
  objects each, so that a relay of 118 logical devices whose blocks two
  clients had enabled held 18 million objects and 2 GB in its buffers,
  and each full collection stopped every thread of the server for
  seconds (5 s measured), long enough for a client's request to time
  out. On that model, the process takes 270 MB instead of 2.1 GB, and a
  full collection 70 ms instead of 850 ms on a developer's machine.
- A block's buffer is also bounded in bytes of encoded values and
  reasons: `MmsServer(report_buffer_bytes=...)`, 256 KiB by default
  (`reporting.BUFFER_BYTES`), besides the 1000 entries. The oldest
  entries go first, the newest always stays, and `BufOvfl` says when one
  never sent was dropped.
- `protocol.information_report` takes access results already encoded
  (`encoded`), and `protocol.access_results` encodes them.

## 0.9.9 (2026-10-13)

- `operate` writes Cancel when an object it selected (SBO or SBOw) does
  not accept the Oper that follows, refused or unanswered. The selection
  stayed held until the server's `sboTimeout` (30 s by default), and
  every other command on the object, from any client, got
  `object-already-selected` in the meantime.
- `operate` gives each command the next ctlNum of a counter shared by the
  process (`next_ctl_num`) when the call gives none. It sent 0 for every
  command, so that a server's log and its LastApplError could not tell
  one command from the next. `cancel_value` builds the Cancel structure.

## 0.9.8 (2026-10-11)

- The MMS server ends the reservation it keeps for a buffered block's
  client that left: after `ResvTms` seconds, `ResvTms` goes back to 0
  (and `Owner` to none). It stayed at its value, so that a client looking
  for a free instance (`rcb.find_free`) found the block reserved for
  ever, and a client that associated again a few times found none left.

## 0.9.7 (2026-10-11)

- `MmsServer.stop()` no longer leaves its accept thread ending on an
  AttributeError when a client connected as the server stopped.
- The MMS server's buffered reports say `BufOvfl` only when the full
  buffer dropped an entry no client had been sent. Once a block had made
  1000 entries, every report to its enabled client said TRUE, though the
  entry dropped had been sent.

## 0.9.6 (2026-10-09)

- `IedModel.batch()`: the changes a thread makes inside reach the
  listeners together at its end, so a data object written attribute by
  attribute, or several written at the same instant, make one report
  entry instead of one per attribute (a server application writing a
  status's `general`, then its phases, sent a report for each).
- Controls show IEC 61850-7-3 edition 2.1's `opRcvd`, `opOk` and `tOpOk`
  (FC OR) when the object's type has them: `opRcvd` TRUE from an
  accepted Oper, `opOk` TRUE with `tOpOk` once the handler has given the
  order (done, or in execution), both FALSE again when the command ends
  (`finish` for one in execution). A test command is received, never
  given.

## 0.9.5 (2026-10-09)

- The MMS server's controls: `ControlEngine.set_check` runs a check
  before the response to SBOw and Oper, in every control model, and
  refuses with its AddCause (libiec61850's check handler): an
  interlocking or authority refusal now reaches an enhanced security
  client at Oper instead of in a negative CommandTermination. A handler
  may return `IN_EXECUTION` for a command whose end comes later (a
  switch reaching its position): the object refuses other commands
  (command-already-in-execution) until the application calls
  `ControlEngine.finish(reference, cause)`, which sends the
  CommandTermination, negative with an AddCause such as
  time-limit-over. `ControlEngine.executing` tells whether a command is
  in execution, and `ADD_CAUSE_*` names the causes of IEC 61850-7-2.

## 0.9.4 (2026-10-04)

- The MMS server has setting groups (IEC 61850-7-2 clause 16): a
  logical device whose LLN0 has a `SettingControl` gets its SGCB
  (`LLN0$SP$SGCB`, libiec61850's layout) and `IedModel.setting_groups`,
  each group's values from the SCL's `Val sGroup`. `SettingGroupEngine`
  (`MmsServer.setting_groups`) serves SelectActiveSG, SelectEditSG with
  its reservation (ResvTms, the client's going) and ConfirmEditSGValues
  as libiec61850 does; the application follows or refuses them with
  `on_active`, `on_edit`, `on_confirm`, and changes the groups with
  `select_active` and `set_values`. Checked against libiec61850's
  `server_example_sg` in the interoperability tests.
- `open61850.mms`: `read_sgcb`, `select_active_sg`, `select_edit_sg`,
  `confirm_edit_sg_values` for the client.
- An SCL attribute in FC SE has its SG twin, in the server's model and in
  `scl.load_model`, as libiec61850 builds it; `discover` and `compare`
  count the SGCB as a control block.

## 0.9.3 (2026-09-28)

- `comtrade.save_comtrade` writes a `Comtrade` record in revision 1999 or
  2013, in any of the four data formats (a disturbance recorder's
  output). The reader keeps the 2013 time code and time quality lines
  (`time_code`, `local_code`, `tmq_code`, `leap_second`).

## 0.9.2 (2026-09-28)

- `PacketCapture.ring()` and `next_slot` open the low-latency capture's
  TPACKET_V2 ring to a reader of its own: a loop in C that takes each
  frame without a Python object, `recv()` resuming where it stopped. The
  module's notes give the slot protocol.

## 0.9.1 (2026-09-28)

- `PacketCapture(..., busy_poll=0)` turns the host's busy polling off for
  the capture's socket (`SO_BUSY_POLL`), and `busy_poll` reads it back.
  The tuned profiles `network-latency` and `realtime` set
  `net.core.busy_poll` and `busy_read` to 50 us, which an AF_PACKET socket
  cannot use: a protection on a SEAPATH hypervisor spent 57.8 us of system
  time per SV frame spinning in poll(), 6.6 without, for the same latency.

## 0.9.0 (2026-09-26)

- `GoosePublisher.publish(values, send_now=True)`: the caller sends the
  first message of the new state before returning, and the publisher's
  thread only repeats it. A protection trips from the thread that decided,
  without waiting for another thread to be scheduled.
- `PacketCapture(..., low_latency=True)` reads a TPACKET_V2 ring: each
  frame reaches Python as soon as the kernel wrote it, where a TPACKET_V3
  block waits for a timer counted in kernel ticks (8.4 ms in the median,
  up to 16 ms, on a process bus host). For a protection acting on each
  sample; the default stays the block ring.

## 0.8.1 (2026-09-26)

- The READMEs published on PyPI (open61850, open61850-rt) link to GitHub
  with absolute URLs; their relative links led nowhere there.

## 0.8.0 (2026-09-26)

- GOOSE strict decoding, for protection use: `goose.decode_goose_pdu(...,
  strict=True)`, `open61850-core`'s `decode_pdu_strict` and
  `o61850_goose_decode_frame_strict` / `_payload_strict` in the C API
  refuse what IEC 61850-8-1 forbids and the lenient decoding accepts:
  octets after the PDU, fields out of order or of another class or form,
  strings other than VisibleString129, t other than 8 octets, counters
  above 32 bits, allData missing or with another count than
  numDatSetEntries, Data of the wrong class, form or size. The lenient
  decoding stays the default.
- C API, GOOSE decoding: broken BER inside allData gives `O61850_ERR_DATA`
  (was `O61850_ERR_BER`), an empty header counter `O61850_ERR_FIELD`, a
  header Length leaving no room for a PDU `O61850_ERR_HEADER`.

## 0.7.0 (2026-09-26)

- `open61850-core`, a Rust crate in the `native/` workspace: process bus
  codecs for real-time callers (`no_std`, no allocation, no unsafe code).
  Sampled Values decoding, GOOSE encoding and decoding, MMS `Data` values
  as a flat preorder sequence. Each codec accepts what the Python codec
  accepts and writes the octets it writes: tests compare them on random and
  mutated input, and the decoders and the encoder are fuzzed.
- `libopen61850`, the C API of these codecs (`native/capi`, header
  `open61850.h`): no allocation, no state, return codes, decoded strings
  pointing into the caller's frame. Tested from C under ASan and UBSan.
  Each release carries it for x86_64 and aarch64 Linux (glibc 2.17 and
  later): header, static and shared libraries, pkg-config files.
- `goose.encode_goose_pdu` writes allData for an empty data set (`ab 00`)
  instead of leaving it out: it is not OPTIONAL in IEC 61850-8-1.
- `goose.decode_goose_pdu` refuses a timeAllowedtoLive, stNum, sqNum,
  confRev or numDatSetEntries above 64 bits (these are INT32U; leading
  zeros are still accepted).

## 0.6.0 (2026-09-25)

- The MMS server executes controls: direct and select-before-operate, normal
  and enhanced security (CommandTermination, LastApplError), selection
  timeout, Cancel, Test, time-activated operate; handlers decide what a
  command does (by default ctlVal goes to stVal). libiec61850's control
  client operates it.
- `operate(..., oper_tm=...)` and `oper_value(..., oper_tm=...)`:
  time-activated controls (an Oper with operTm).

## 0.5.0 (2026-09-25)

- `open61850.server`: an MMS server. `IedModel.from_scl` builds typed values,
  data sets and control blocks from a CID/ICD/SCD; `MmsServer` serves them
  (association, GetNameList, Identify, Read, Write, type and data set
  descriptions) and runs buffered and unbuffered reports (reservation,
  TrgOps, BufTm, integrity, GI, EntryID replay). `open61850-server` serves
  an SCL file from the command line. libiec61850's clients browse, read,
  write and receive reports from it. Controls are not executed yet.
- `open61850.mms.types.encode_type_description`; `pdu.wrap` takes the
  presentation context.

## 0.4.0 (2026-09-25)

- `open61850.pcap`: pcap and pcapng files read on any OS (as the
  `CapturedFrame` of a live capture), classic pcap written with nanosecond
  timestamps.
- `open61850.supervision`: GOOSE and SV stream supervision. stNum/sqNum and
  smpCnt followed (gaps, duplicates, late messages, restarts, wraps),
  timeAllowedtoLive and SV timeouts, confRev/datSet/goID changes, simulation,
  ndsCom, smpSynch. `BusSupervisor` takes raw frames.
- `open61850-supervise`: supervision of a capture file or, on Linux, of an
  interface.
- `open61850.mms.reference`: IEC 61850 references (`LD/LN.DO.DA [FC]`);
  every client method, `operate` and the command line take them as well as
  MMS names.
- `open61850.mms.model`: `discover` reads the server's data model (logical
  devices and nodes, data objects and attributes with their FCs, control
  blocks, data sets, optionally types); `resolve` finds a reference's FC.
- `open61850-mms browse`: the data model as a tree or one reference per line.
- Interoperability tests against libiec61850's example programs
  (`tools/interop/run.sh`, and CI).
- SV playback: `Playback` sends recorded samples instead of the waveforms,
  once or periodically, from a captured stream (`Playback.from_sv_frames`)
  or a COMTRADE record (`Playback.from_comtrade`); `open61850-sv
  --replay-pcap` and `--comtrade`. Both engines; `open61850-rt` 0.4.0.
- `open61850.goose_publisher`: GOOSE publication with the 8-1 retransmission
  scheme (min time doubling up to max time, TAL three times the wait);
  `open61850-goose` publishes from the command line. libiec61850's GOOSE
  subscriber reads it in the interoperability tests.
- `open61850.scl`: data sets and their members, GOOSE and SV control blocks
  with their GSE/SMV addresses (a `GooseControl` for the publisher), ldName,
  and the data model of the DataTypeTemplates (`load_model`).
  `open61850.mms.model.compare` and `open61850-mms compare-scl` check an IED
  against its SCL; libiec61850's examples match theirs exactly.
- `examples/`: seven runnable programs, run in CI against libiec61850.
- CI: ruff and mypy, macOS and Windows for the pure Python part.
- `open61850.comtrade`: COMTRADE records read (1991, 1999, 2013; ASCII and
  binary formats) and resampled.

## 0.3.0

- `open61850-sv` (`python -m open61850.sv_publisher`): publishes one SV stream
  until stopped, with the options of PO's rt_sender (addresses, APPID,
  confRev, smpSynch, VLAN, three-phase waveform, periodic phase A fault) plus
  the rate, ASDUs per frame, data set layout, simulation bit, real-time
  priority, CPU and engine.

## 0.2.0

- Sampled Values publication (`open61850.sv_publisher`, re-exported by
  `open61850.sv`): streams, waveforms aligned on the UNIX epoch, periodic
  faults, 6I3U and 4I4U data sets, simulation bit, frame templates.
- `open61850-rt`: the real-time engine in Rust (`pip install "open61850[rt]"`),
  which produces the same bytes as the Python renderer; a Python thread
  engine otherwise.

## 0.1.1 (2026-09-25)

First release on PyPI; same code as 0.1.0, plus the release workflow.

## 0.1.0 (2026-09-25)

First release as a separate package; the code and its history come from the
`iec61850/` package of PO.

- MMS client: association built from `AssociationParameters` and decoded
  down to the initiate-ResponsePDU, negotiated outstanding requests honoured,
  reads, writes, GetNameList, type and data set descriptions, typed errors.
- Reports decoded from their own OptFlds and inclusion bit string.
- Report control blocks: status, free instance, reservation (edition 1 and 2
  BRCBs, URCBs), enabling with checked writes, release.
- Controls: direct and select-before-operate, normal and enhanced security.
- GOOSE and Sampled Values codecs, Ethernet/802.1Q framing, MMS data values,
  quality, SCL reader.
- Linux AF_PACKET capture for GOOSE and SV.
- `open61850-mms` command line.
