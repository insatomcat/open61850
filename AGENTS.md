# open61850: maintainer notes

IEC 61850 in pure Python (Apache 2.0), standard library only, Python 3.10+.
It grew inside PO, a test and diagnostic platform for a digital substation
process bus, as `iec61850/`, and moved to its own repository at 0.1.0 with
its history. PO is its first user. Scope: the MMS client and server, GOOSE
and Sampled Values both ways, the files around them (SCL, pcap, COMTRADE),
kept simple. The client is tested against a Schneider VMC7 and an ABB
SSC600, both sides against libiec61850.

Everything is in English. No em-dash in code, comments, commits or docs.
Commit messages in English with the DCO `Signed-off-by` trailer.

## Layout

`src/open61850/` (src layout), tests in `tests/` (they add `src` to the path
through `conftest.py`, no install needed), `tools/bench_sv_decode.py`.

| Module | Content |
|--------|---------|
| `ber.py` | X.690 primitives: tags as the int of their identifier octets (`0x83`, `0xBF48`), definite lengths, minimal INTEGER, lenient unsigned decode, OBJECT IDENTIFIER, `iter_tlvs`, `expect_tlv`, `BerError`. `decode_tlv` has fast paths for short tags and lengths. |
| `data.py` | MMS `Data` CHOICE (`BoolData` ... `RawData`), `encode_data` / `decode_data*`, UtcTime and binary-time helpers. `TimestampData.quality` keeps the TimeQuality octet, `binary` a binary-time (written back as one), `FloatData.double` the width; float32 decodes to its shortest decimal (six digits tried first: they always survive a normal float32). mMSString is [16] (0x90), as ISO 9506-2 and libiec61850 have it. Data nested beyond Python's recursion is a `BerError`. Unsigned values get a leading `00` when the high bit is set. |
| `display.py` | Readable text of values (positions, octet strings). |
| `ethernet.py` | Ethernet II / 802.1Q + APPID header: `parse_frame`, `build_frame`, `EthernetFrame`. `SIMULATION_BIT` of Reserved1: the GOOSE and SV encoders set it for a simulated message (8-1 and 9-2 Ed2), the GOOSE one along with the PDU's flag. |
| `goose.py` | `GoosePDU` (with `time_quality`), PDU and frame codec, `GooseDecodeError` on missing mandatory fields and on header counters above 64 bits (INT32U, read leniently). `strict=True` also refuses what 8-1 forbids (`_check_strict`: PDU ending with the APDU, fields in SEQUENCE order and form, VisibleString129, t on 8 octets, INT32U counters, one-octet booleans, allData present with numDatSetEntries entries, Data of the right class, form and size, at any depth), for protection use. |
| `sv.py` | `SvPDU` / `SvAsdu` with every 9-2 / 61869-9 field (datSet, refrTm and its `time_quality`, smpRate, smpMod, gmIdentity), PDU and frame codec, INT32+quality sample helpers. `_asdu_fields` has a fast path (22 us per 2-ASDU frame on a Xeon Gold server, 7.4 us on a recent Mac: `tools/bench_sv_decode.py`). |
| `quality.py` | `Quality` (7-3, 13-bit bit string) and `TimeQuality` (UtcTime octet) in readable form. |
| `scl.py` | SCL reader: IEDs, ConnectedAP addresses, LDevice instances (ldName honoured), ReportControl blocks with their data sets and instance counts, DataSets with FCDA members as `Reference`s, GSEControl / SampledValueControl with their GSE / SMV addresses (APPID and VLAN-ID hexadecimal, MinTime/MaxTime), `GooseControlBlock.goose_control()` for the publisher. Booleans are xs:boolean, "true" or "1" (`_flag`). `load_model` / `ied_model` build a `ServerModel` from the DataTypeTemplates (DO, SDO, DA, BDA; arrays are leaves; indexed RCBs get their instances); `mms.model.compare` lists the differences. |
| `pcap.py` | pcap (micro and nanosecond, both byte orders) and pcapng (sections, `if_tsresol`, `if_tsoffset`, EPB direction flag, SPB, obsolete PB) read as `CapturedFrame` (`timestamp_ns` exact, the float `timestamp` to about 240 ns); Ethernet only. `PcapWriter`: classic pcap, nanoseconds. Checked against editcap 4.0.17 output (`tests/data/editcap_pcapng.json`), and tshark reads what the writer produces. |
| `supervision.py` | `GooseSupervisor` / `SvSupervisor`: state only, fed with decoded messages and a time, return `Event`s (`EventKind`); `check(now)` for timeouts. `BusSupervisor` takes raw frames and counts malformed ones; `open61850-supervise` runs it on files or live. See below. |
| `capture.py` | Linux capture without libpcap: `PacketCapture` reads an AF_PACKET TPACKET_V3 ring (mmap, one poll per block), classic BPF on ethertypes (and APPIDs when asked: `app_ids`, for all of them or per ethertype in a mapping) that works with or without a stripped tag, 802.1Q tag put back from the ring header, kernel timestamps (`timestamp_ns` exact), promiscuous membership, `PACKET_STATISTICS` drops (`received` without them: the kernel adds them to its packet count). |
| `mms/transport.py` | `watch_peer`: send timeout, TCP keepalive and TCP_USER_TIMEOUT, for the client and the server. TPKT + COTP class 0: `IsoConnection` (CR/CC, segmentation on send, EOT reassembly on receive up to `max_tsdu`, 16 MiB unless set, DR = closed). |
| `mms/association.py` | Association request built from `AssociationParameters` (Session CONNECT, Presentation CP-type, ACSE AARQ, MMS initiate-RequestPDU) and `decode_association_response` (ACCEPT/CPA/AARE/initiate-ResponsePDU to an `Association`; refusal at any layer raises `AssociationError`). The defaults give the 180 bytes PO replayed from a capture before the encoder existed; a test pins them. |
| `mms/pdu.py` | Session/presentation envelope (`wrap`/`unwrap`), `ObjectName`, Read / Write / GetNameList / GetVariableAccessAttributes / GetNamedVariableListAttributes requests and responses, confirmed-Error, Reject, informationReport. Requests match IEDscout captures. |
| `mms/client.py` | `MmsClient`: one receive thread, responses matched by invokeID (several requests in flight, from any thread, up to the negotiated `max_outstanding_calling`), informationReports to a callback and to listeners on the receive thread, typed errors (`DataAccessError`, `ServiceError`, `MmsReject`, `MmsTimeout`, `MmsConnectionError`, `MmsProtocolError` for a response that does not decode). `keepalive` (20 s) notices a server that vanished; a send that fails or stalls ends the association, since part of the request may have gone; `conclude` returns whether the server answered. |
| `mms/report.py` | Report decoding driven by the report's own OptFlds and inclusion bit string (data references, ConfRev, segmentation, reason codes); `OptFlds` / `TrgOps` / `ReasonCode` flag classes. |
| `mms/reference.py` | `Reference` (ld, ln, path, fc): `LD/LN.DO.DA [FC]` <-> `LN$FC$DO$DA` in domain LD, `parse` takes both notations (`[FC]` suffix or `fc=`), `to_object_name` (MMS text goes through untouched), `data_set_object_name` (`LD/LLN0.DS1` -> `LLN0$DS1`). |
| `mms/model.py` | `discover`: GetNameList of variables and variable lists per domain (plus GetVariableAccessAttributes per LN with `types=True`) into `ServerModel` / `LogicalDevice` / `LogicalNode`, up to 8 requests in flight within the association's limit; what the server refuses is left out, a timeout or a lost association raises (never part of a model); leaves, data objects, control blocks (FC BR RP LG GO GS MS US), data sets, `type_of`, `resolve` (finds the FC, refuses an ambiguous one). |
| `mms/types.py` | GetVariableAccessAttributes type descriptions (`StructureType`, `ArrayType`, `PrimitiveType`) and `label()`, which names every leaf of a value after its type (`cVal.mag.f`). |
| `mms/rcb.py` | RCB status (RptEna, Resv/ResvTms, Owner, RptID, DatSet), `usable` / `find_free` among instances (`group_instances` strips the trailing number): the ones our own address reserved without enabling first, then free ones; `enable` reserves a BRCB with ResvTms first (the VMC7 refuses configuration writes otherwise; edition 1 BRCBs have no ResvTms), then typed, checked writes, and releases the block when one fails; a server that refuses the EntryID asked for (object-value-invalid: restarted since) is asked for its whole buffer. A block whose RptEna cannot be read is not free. `disable` also releases (ResvTms = 0 or Resv = FALSE). |
| `mms/sgcb.py` | SGCB (`LLN0$SP$SGCB`): `read_sgcb` (NumOfSG, ActSG, EditSG, CnfEdit, LActTm, ResvTms when there), `select_active_sg`, `select_edit_sg` (0 ends the edit), `confirm_edit_sg_values`, each one write. `discover`/`compare` and `scl.load_model` count the SGCB as a control block of LLN0 (`LLN0.SGCB [SP]`), not as attributes. |
| `mms/control.py` | `operate()`: ctlModel read from `CF`, then Oper (direct), SBO read + Oper, or SBOw + Oper; enhanced security waits for the CommandTermination. An Oper not accepted after a selection sends Cancel (`cancel_value`: Oper's structure without Check). `ctl_num` defaults to `next_ctl_num()`, a counter shared by the process (1 to 255, then 0). Refusals raise `ControlError` with the `LastApplError` (AddCause names per 7-2 Ed2). `Origin` defaults to station-control (orCat 2). Report listeners carry the LastApplError / termination to the waiting call, whose timeout counts from operTm, and which ends with the association. |
| `mms/__main__.py` | The `open61850-mms` command line. |
| `goose_publisher.py` | `GooseControl` (identity, addresses, min/max time, TAL factor), `GoosePublisher`: a thread waits on a condition; `publish` makes a new state (stNum + 1, sqNum 0, t = now), encodes it (what cannot be is refused there, in the caller's thread) and queues it: every state's first message goes out, in order, however fast they come; the last one is repeated: it waits min, 2 min... max, max on a schedule that does not drift (a message more than `RESYNC_S`, 1 s, late starts it again from now: no burst after a stall; a shorter lateness is caught up, which runners slower than 10 ms need); a state is encoded once, its repetitions only put TAL and sqNum in (3 us instead of 31 for 10 entries); TAL = 3 x the wait, like libiec61850 (`mms_goose.c`). `send` can replace the socket (tests); whatever a send raises is counted (`send_errors`, `last_error`), the thread goes on. `open61850-goose` reads new states on stdin. |
| `comtrade.py` | COMTRADE reader (C37.111 1991/1999/2013, ASCII, BINARY, BINARY32, FLOAT32; `.cff` not read): `analog()` in primary or secondary values (the `ps` field and the ratio), missing samples NaN (99999, empty, 0x8000, 0x80000000, NaN), `times()` from the rates or the timestamps, `resample` (linear, NaN as 0). Checked against the `comtrade` package from PyPI on the four formats: same values within float32 rounding, same digital states and times. `save_comtrade` writes a `Comtrade` in revision 1999 or 2013 (time code and time quality lines, read back too), each file through a temporary renamed over it; a comma in a name becomes a space, NaN the missing value, a timestamp beyond 32 bits "missing" when the rate gives the times; `_dat_binary` fills the file channel by channel (sample by sample took five times as long; the tests keep that loop as the reference of the bytes), and `_misfit` looks for the sample to name only once something did not fit; the package reads its eight format and revision pairs back with the same values, states, times and trigger. `viewer_script()`: `comtrade_viewer.js` (package data), the same reading in a browser and a viewer that draws a record (currents, voltages, digital channels, a cursor with values, RMS and angles, zoom; one stream at a time of a file of several, by the ccbm field), with the six impedance loops on an R-X diagram on the settings a page gives (k0, the line, a relay's zones), which a server puts in its page; a test runs its parser in node against `load_comtrade`. |
| `server/model.py` | `IedModel` from SCL: a `Node` tree per LN (FC, DO, SDO, DA, BDA), bType to MMS type with libiec61850's sizes (Quality `bit-string(<=13)`, Enum `integer8`, Check `bit-string(<=2)`...), `Val` and DOI/DAI initial values (Enum names through EnumType), control blocks as 8-1 structures (BRCB, URCB, GoCB, MSVCB, and the SGCB first in LLN0's SP when it has a `SettingControl`: NumOfSG ActSG EditSG CnfEdit LActTm, ResvTms in edition 2, libiec61850's layout), `setting_groups` (each group's values from `Val sGroup`, else the attribute's own; SG and SE start with the active group's; an SE attribute without an SG one gets its SG twin, as libiec61850's generator does), FCs in libiec61850's order (MX ST CO CF DC SP SG RP LG BR GO SV SE MS US EX SR OR BL). DAI and SDI `ix` reach array elements. Edition 1 files spell `TimeofEntry` and have no BRCB ResvTms; `gi` and `bufOvfl` default to true. `set` (application, any FC) and `write` (client: CF DC SP SV SE BL) with type, size and range checks (`_fits`; `_encodable`: what BER cannot carry would fail later, in a client's thread); change listeners, update listeners (values written again too, for dupd); `batch()` holds a thread's notifications until its end (one report entry for several writes). |
| `server/protocol.py` | Server side of COTP (CR/CC), association (CONNECT/CP/AARQ/initiate-Request decoded; ACCEPT/CPA/AARE/initiate-Response laid out like the VMC7's, with the client's presentation contexts), MMS requests and responses, errors, rejects, informationReport (`encoded`: access results already encoded, appended). |
| `server/server.py` | `MmsServer`: accept thread, one thread per client; GetNameList (sorted by string, continueAfter, pages within the PDU size), Identify, Read (variables or a data set), Write (through `write_hooks` first), GetVariableAccessAttributes, GetNamedVariableListAttributes, Conclude; Reject otherwise. A response beyond the agreed PDU size becomes a confirmed error (class service, other). `host` is IPv4 or IPv6 (`::` for both); `max_connections` (100) bounds the threads. No authentication. `stop()` shuts the listening socket down first (Linux leaves accept() blocked and the port bound on close alone). Each connection sends through its own queue and writer thread (`ServerConnection.send` never waits): report sends run under the model's lock, and one client that stopped reading froze the whole server. A PDU waiting longer than `send_timeout`, or a queue past `send_queue_bytes`, drops the client; SO_SNDTIMEO bounds a send without progress, and the age check catches one that trickles (macOS loopback lets a byte through now and then). TCP keepalive and TCP_USER_TIMEOUT (`keepalive`) drop a peer that vanished without closing. A connection that has not associated within `association_timeout` (10 s) is dropped, and a TSDU is refused beyond 64 KiB before the association and beyond the agreed PDU size after. A failed `accept()` (EMFILE...) is retried; only `stop()` ends the loop. A GetNameList's names are made at its first page and kept for its continueAfter pages. |
| `server/reporting.py` | `ReportEngine`, attached by `MmsServer.start`: RCB writes through a write hook (Resv / ResvTms + Owner reservation, temporarily-unavailable when held by another client, configuration frozen while enabled, GI then back to FALSE, PurgeBuf; an unknown DatSet or a ResvTms below 0 object-value-invalid, ConfRev read-only; a change of RptID, DatSet, BufTm, TrgOps or IntgPd purges, 7-2, and one of DatSet increments ConfRev; SqNum from 0 at each enabling), model changes to entries when a data set member covers the changed leaf and TrgOps asks for the leaf's SCL trigger (dchg/qchg/dupd, dupd for a value written again too), values captured at the change, BufTm gathering (a member changing again flushes first), IntgPd (`MIN_INTEGRITY_S`, 10 ms, at least: IntgPd 1 took the whole server), a BRCB buffer (at most 1000 entries and `report_buffer_bytes`, 256 KiB by default, of memory, or an equal share of the server's `report_memory` for all BRCBs, `buffer_budget` the sum; EntryID, BufOvfl) replayed after EntryID on enabling. An entry is encoded once, when it is made (`_Entry`: the members' access results and reasons as bytes), and buffered as one bytes object (`_Entry.pack`: EntryID, TimeOfEntry, members, values, reasons) counted as the allocator rounds it: a px1 of 118 logical devices with two Scadas held 18 M objects in its buffers, and a full collection stopped the server for 5 s; later an entry of five objects took 706 bytes for the 356 counted, so that a server whose clients enabled one block after another could go past its container's limit. URCB reports go out with the OptFlds bits bufOvfl and entryID cleared, as libiec61850 does (their fields are absent). An entry larger than the client's PDU goes in segments (`_segments`: same SqNum, SubSeqNum, MoreSegmentsFollow; the segmentation bit only then, as libiec61850), a member that alone does not fit as an access error. EntryIDs start from the clock's milliseconds, then count by one: one from before a restart is older than every entry, one beyond the last given is refused. On disconnection blocks are disabled; a BRCB stays reserved for its address ResvTms seconds. One scheduler thread, which gives the lock back between two passes; `start`/`stop` add and remove the engine's listener and hooks, and keep the buffers. |
| `server/settings.py` | `SettingGroupEngine`, attached by `MmsServer.start` when the model has an SGCB, as libiec61850's `mms_mapping.c`: ActSG 1..NumOfSG (same group: done, no handler) loads SG, stamps LActTm; EditSG reserves the group for its client (another's EditSG or SE write: temporarily-unavailable), loads SE, ResvTms = the reservation (SettingControl `resvTms`, else 300 s), which lapses then, on EditSG 0, and when the client goes; CnfEdit TRUE stores SE (and SG for the active group) and ends the edit, FALSE value-invalid, without an edit object-access-denied; other attributes object-access-denied. Handlers `on_active`/`on_edit`/`on_confirm` (client, LD, group) run first: None goes on, an int refuses. The application: `select_active`, `set_values`, `values`, `active`. |
| `server/control.py` | `ControlEngine`, attached by `MmsServer.start`: ctlModel from `CF$DO$ctlModel`; read of SBO selects (sbo-normal; the reference, or "" when refused), SBOw selects (sbo-enhanced), Cancel releases; a selection is its client's and lapses after `CF$DO$sboTimeout` (30 s default); an Oper that differs from the SBOw's ctlVal, origin, ctlNum, Test or Check gets inconsistent-parameters (T and operTm may differ). A client cannot write `ctlModel` (an SBO object became direct). Checks and handlers run on the client's thread outside the engine's lock (`_Execution` holds the object meanwhile), so those of two objects may overlap. Oper executes through a handler (None = done, int = AddCause); the default copies ctlVal to `ST$DO$stVal` (Dbpos from a boolean) and stamps t, origin, ctlNum. Refusals: LastApplError informationReport, then object-access-denied. Enhanced security: positive write response, then (through `ServerConnection.after_response`) execution and the CommandTermination, negative with LastApplError. operTm in the future: accepted, executed at that time, unless the same client's Cancel comes first (nothing executed, no termination). Test: checked, not executed. `set_check`: a check run before the response to SBOw and Oper in every control model (libiec61850's check handler), an AddCause refuses. A handler may return `IN_EXECUTION`: the object refuses other commands (command-already-in-execution) until `finish(reference, cause)`, which sends the CommandTermination in enhanced security; an object accepted in enhanced security or for an operTm is taken from the response on. `ADD_CAUSE_*` constants for the causes a server application returns. 7-3 Ed2.1's `opRcvd` / `opOk` / `tOpOk` (FC OR), when the type has them: received from an accepted Oper, given (with its time) once the handler has given the order, both FALSE when the command ends. |
| `server/__main__.py` | `open61850-server`: serves an SCL file's IED (exit 1 and a line for a file that is not SCL); `REFERENCE VALUE` lines on stdin set values (booleans, numbers, Dbpos names, text). Stdin closing does not stop it. |
| `sv_receiver.py` | SV reception for a few streams. `Receiver(sv_ids, channels, capture=...)`: a thread reads a `PacketCapture` and keeps each stream's ASDUs as fixed-size records (`=qHBBI` then INT32 values and qualities, `record_size`), FLAG_SIMULATION, FLAG_CHANNELS (fewer channels padded with value 0 and quality 1, more cut); `take(k)` hands a stream's records over as one `bytes`, `wait(need, timeout)` blocks until a stream holds `need[k]`; a full buffer (`capacity`) drops the new record (`overflows`). The native buffers are allocated at full capacity, and `take` swaps a stream's buffer for its spare under the lock and copies after it: the thread at SCHED_FIFO never waits for a copy or grows a buffer. The Python engine wakes a waiter only once its need is met. Engines: native (`open61850_rt.Receiver`, Rust thread reading the low-latency ring at the address of a ctypes view the module keeps, so the mmap refuses to close; decodes with open61850-core, no GIL; `cpu`, `rt_priority`; `next_slot` given back on stop) or Python (thread on `recv`, frames without any svID's octets left undecoded); `feed` by hand on both, same bytes (a test). |
| `sv_publisher.py` | SV publication. `Wave` (value = offset + amplitude sin(2 pi f t + phase), times scale, rounded half to even), `Fault` (periodic, aligned on the UNIX epoch, same schedule as PO's rt_sender), `SvStream`, `three_phase` (6I3U / 4I4U, phase A overridable), `build_template` (a frame encoded once, offsets of smpCnt and samples found by walking the TLVs), `render_frame` (the reference renderer), `Publisher` (native engine, or a Python thread). `Playback`: INT32 rows (and optional qualities) sent instead of the waves and fault from sample `start_second * rate + start_smp`, optionally every `repeat_s`; `start_second=None` is set by `Publisher.start`; `from_sv_frames` (captured stream, each sample at its smpCnt: duplicates skipped, late ones put back, lost ones the previous values with quality 1), `from_comtrade` (resampled), `from_array` (flat rows kept packed in `PackedRows`, 4 bytes a value, given to the native engine as they are). `Trajectory`: phasors (peak, angle against a cosine at f0 peaking on every UNIX second) pushed while it runs (`Publisher.push`: to the trajectory before start, to the engine after), interpolated (magnitude linear, angle the short way, `_wrap` with floor), the waves before the first point, angle extrapolated at the last speed after the last (counted, `trajectory_underruns`); points behind dropped as the samples are rendered, so the parity test renders in increasing time; point times compared exactly (`t * rate <= second * 1e9 * rate + smp * 1e9`, i128 in Rust). Precedence: playback, trajectory, fault, waves. `Clock` (the publisher's, `Publisher.set_clock` before or after start): `ClockState`s in true time (offset, drift in ppb, smpSynch replacing each stream's, at the template's `smp_synch_offsets`); the engines loop over the merging unit's sample numbers, `_clock_next` giving each frame its state, first sample, shift and send time (label time minus the offset): a state is taken at the first frame whose true time reaches it, starting at `label_at(at)`, so a step ahead skips smpCnt and one back repeats them; values are taken `shift` before their label (waves and trajectories exactly, playback and fault rows at the nearest sample, `_true_sample`). Without states the deadlines are the former ones. `next_after` finds the next state by bisection (every frame asks, states are never removed: a linear scan grew with them, under the lock, in the real-time thread). A frame sent more than `RESYNC_NS` (1 s) late makes both engines skip to the frame now due (`skipped_frames`), where they sent every frame in between at once: a start second in the past, a stopped process, `CLOCK_REALTIME` stepped forward by PTP or NTP. |

Public API: each module's `__all__` (the `mms` package re-exports the usual
names). Only `mms`, `server`, `capture`, `GoosePublisher`, the SV `Publisher`
and the SV `Receiver` do network I/O; `pcap`, `comtrade` and `scl` read files,
the first two write some. The library configures no logging and
imports nothing outside the standard library (a test checks it).

## MMS on the wire

Every confirmed request after the association is built as:

```
01 00 01 00                 Session: Give-Tokens + Data-Transfer SPDUs (fixed)
61 L  30 L                  Presentation: fully-encoded-data, PDV-list
      02 01 03              presentation-context-identifier = 3 (MMS context)
      a0 L                  single-ASN1-type
         a0 L               MMS confirmed-RequestPDU
            02 02 xx xx     invokeID
            a4|a5|a1 ...    read | write | getNameList
```

Only the association uses the full Session, Presentation and ACSE layers.
Answers to the default request (`tests/data/association_responses.json`): a
VMC7 accepts 5 outstanding requests and nesting level 7, an ABB SSC600 only 1
outstanding request and nesting level 5, so a client that pipelines must
honour the negotiated value.

GetNameList follows ISO 9506 and matches IEDscout byte for byte:
`a1 { a0 { 80 01 <class> } a1 { 80 00 | 81 <domain> } [82 <continueAfter>] }`.
Names come in pages followed with continueAfter (the VMC7 answers 100 names
per page); only `<LN>$BR|RP$<name>` are blocks. Responses above ~1 KB arrive
in several COTP DT segments, joined until the EOT bit.

What IEDscout captures on a VMC7 taught (fixtures in `tests/data/iedscout_*.json`):
- IEDscout pipelines requests, so responses must be matched by invokeID.
- A confirmed-ErrorPDU carries its invokeID as `80 ..` ([0] IMPLICIT), where
  requests and responses use `02 ..`.
- IEDscout's own Initiate is 204 bytes, ours 180; both are accepted.
- IEDscout enables a BRCB with RptEna=FALSE, a read of the whole block,
  ResvTms=42, RptEna=TRUE: it keeps the IED's TrgOps/OptFlds and does not
  purge, so ~500 buffered reports arrive at once.
- Data-change reports include 1 to 3 of 19 members: partial inclusion is the
  normal case once dchg/qchg are enabled.
- Control is direct-with-enhanced-security: one Oper write per command
  (ctlVal TRUE = close, FALSE = open, orCat 2, Check c0), write response in
  ~2 ms, then a CommandTermination (informationReport on `...$CO$Pos$Oper`
  echoing the Oper) 60 to 90 ms later. Checked with `operate()` on a
  simulated breaker: open then close, termination after 65 and 86 ms.
- BOOLEAN TRUE goes out as `ff` (DER) where IEDscout sends `01`; the VMC7
  accepts both.

VMC7 reservations: a BRCB reserved with ResvTms = 5 stays reserved, with
Owner = the client IP, as long as any association from that IP is alive. A
client that restarts and reconnects within a second therefore leaks its
instances unless it releases them (`rcb.disable`) or reclaims its own
(`usable(..., reclaim_own=True)`).

`rcb.enable` writes in this order, each write checked: ResvTms, IntgPd,
TrgOps, OptFlds, PurgeBuf, EntryID=0, RptEna, then GI.

## Interoperability with libiec61850

`tools/interop/run.sh` builds libiec61850 (tag pinned in
`tools/interop/Dockerfile`) and runs `tests/test_interop_libiec61850.py`
in a privileged container; CI does the same. It checks, against
`server_example_basic_io`, `server_example_control`,
`server_example_goose` and `sv_publisher_example`: association, model
discovery with types, reads in both notations, data set members, a
buffered report control block enabled then released, direct and SBO
controls with normal and enhanced security (and a refused one with its
LastApplError), GOOSE (two GoCBs, supervised without anomaly), SV, and
libiec61850's GOOSE subscriber reading our GoosePublisher (every message
valid, values and TAL as sent). On `lo` each frame arrives twice and
libiec61850 flags the second copy (same sqNum) INVALID. The model built
from each example's CID matches the one its server exposes, with no
difference (106 attributes for basic_io), and the GSE/SMV addresses of the
CIDs are those the publishers send (APPID `1000` in SCL is 0x1000). What
the examples taught: libiec61850 lists names in an order of its own (the
same set as ours, which sorts by string), and its GOOSE example updates
its values every second.

The server, loaded with basic_io's CID, is read by libiec61850's
`mms_utility` (identify, domains), browsed by `iec61850_client_example2`,
and read, written and asked for its data set and RCB by
`iec61850_client_example1`. Built from the same CIDs, its model has the
names, types and initial values of libiec61850's servers, checked
attribute by attribute (the differences are runtime values). libiec61850's
`client_example1` and `client_example_reporting` enable URCBs on it and
receive its GI, data change and integrity reports; `client_example_control`
operates its four control models (terminations positive, and negative with
AddCause 10 from a refusing handler). The open61850 client's `oper_tm`
operates libiec61850's time-activated objects (SPCSO5 to 8).

## The native SV engine (`native/`)

Rust crate `open61850-rt` built with maturin (PyO3, abi3 for Python 3.10+),
published as the `open61850-rt` distribution; `open61850[rt]` pulls it on
Linux. Python passes the templates, offsets and waveform parameters
(`sv_publisher._native_streams`); the engine renders into one buffer per
stream before each deadline, sleeps with `clock_nanosleep(CLOCK_REALTIME,
TIMER_ABSTIME)` until the time of the frame's first sample, and sends all
streams with one `sendmmsg`. Deadlines are computed from the sample number
(no accumulated rounding), through the merging unit's clock (`Clock` in
`lib.rs`, the same operations as `_clock_start` and `_clock_next`; 0.9.22
added it, `set_clock`, and `Publisher` refuses clock states with an older
engine). Priority (`SCHED_FIFO`) and CPU pinning are applied
to the engine thread before it reports ready, so a refusal raises at
`start()`. More than 200 ms ahead of a frame it sleeps in slices of 100 ms,
so that `stop()` does not wait for a start an hour away. No lock that a
Python thread takes with the GIL is held while the GIL is given back
(`Engine.start`, `Receiver.start`: a stop from another thread hung both).

A playback reaches the engine as native-endian 32-bit arrays (values,
optional qualities), its channel count, its first absolute sample number
and its period in samples; row = (second * rate + smpCnt - start) mod
period, taken only inside the recording, as `Playback.index` does. Engine
0.4 added it: `Publisher` refuses a playback with an older engine, which
would ignore it.

The sample maths mirrors `Wave.value` operation for operation: phase from
`fmod(f * second, 1) + f * smpCnt / rate` (keeps precision at large UNIX
times), `2 pi * cycles + to_radians(phase)`, libm `sin`, `round_ties_even`
like Python's `round`; a clock's shift subtracts `f * shift / 1e9` last.
`tests/test_sv_native.py` compares the bytes of both renderers on random
streams, shifted or not, and the clocks' frames (`clock_next`) on random
states; keep them identical when changing either.

`PhasorUnit` (`native/src/synchrophasor.rs`, 0.9.26) is a PMU's work per
report for a subscriber of `sv_receiver`: one stream's records placed on
the global sample index (gaps NaN or filled, a step back made NaN, a
silence restarting), the merging unit's time checked, IEC/IEEE
60255-118-1 Annex D's synchrophasors, frequency and ROCOF, and each
report as a C37.118.2 data frame (polar float, STAT, time quality). It
is vpac-wams' Python PMU (`vpac_wams.pmu`) written again step for step,
the filter's taps given by it; that PMU stays the reference and its
tests compare the frames (`tests/test_pmu_native.py` there: the same
times and STAT, floats within 2e-6). There a report took 3.2 us in
class P (123 in Python), 6.4 in class M (217). Change both together.

Measured on a Xeon Gold server (loopback, 10 s, 3 streams at 4800
samples/s): no priority, median 62 µs after the nominal time, p99 73 µs,
max 0.9 ms; `SCHED_FIFO` 50, median 6 µs, p99 14 µs, max 46 µs. PO's C
rt_sender at the same priority (1 stream): median 4 µs, p99 11 µs, max 38 µs.

`native/` is a Cargo workspace: the engine at its root, `core/` and `capi/`
beside it (`fuzz/` is excluded, it builds on nightly). `open61850-core`
holds process bus codecs for real-time callers (a protection runtime in C
is the target): `no_std`, no unsafe code, no allocation, decoding borrows
from the input.
Each module mirrors the Python module of the same name: it accepts exactly
what the Python decoder accepts and writes the octets the Python encoder
writes. `ber` (tags as the int of their identifier octets, lenient
unsigned; `Writer` into a caller's buffer, minimal lengths and INTEGERs),
`ethernet` (`parse_header` starts after the EtherType, `parse_frame` at the
MAC; `Address` writes the header), `time` (UtcTime), `sv` (`decode_pdu`
checks every ASDU and noASDU, then `asdus()` walks them again;
`decode_payload` and `decode_frame`; `decode_pdu_with` and its `_payload`
and `_frame` variants hand each ASDU over in one pass, which the C API
uses; `int32_samples`), `data` (MMS `Data`
as a flat preorder sequence: `Structure(n)` and `Array(n)` are followed by
their members; written with `sequence_len` then `write_sequence`, nesting
at most 32 deep; read with `check_sequence`, which checks every structure
at any depth without recursion or stack (each structure's members tile it,
then one pass walks the values in preorder), then `iter_sequence`; an
INTEGER beyond 64 bits reads as `Raw`), `goose` (`encode_pdu`,
`encode_frame`: lengths measured first, then written once into the buffer;
`BufferTooSmall` says how many octets are needed; stNum, sqNum, t and
retransmission stay with the caller. `decode_pdu`, `decode_payload`,
`decode_frame` return a `Received`: header fields found by tag number
whatever their class and form, last occurrence winning, counters up to 64
bits, allData checked, `values()` to read it; `decode_pdu_strict` and its
`_payload` and `_frame` variants add the checks of `goose._check_strict`,
in the same order, with the same messages (`Deviation`)). The engine exposes
`decode_sv_pdu`, `decode_sv_frame`, `encode_goose_pdu`,
`encode_goose_frame`, `decode_goose_pdu` and `decode_goose_frame` to Python
for the tests.
`tests/test_sv_decode_native.py` compares the SV decoder with
`open61850.sv` on random PDUs and frames, BER forms the encoder never
writes (long and non-minimal lengths, high tags, unknown, repeated and
shuffled fields) and byte mutations of each: same refusals, same fields.
`tests/test_goose_encode_native.py` compares the GOOSE encoder with
`open61850.goose` on random messages (every Data type, nesting, INTEGER
and length boundaries, non-ASCII VisibleStrings): same octets, same
refusals. `tests/test_goose_decode_native.py` compares the GOOSE decoder
with `open61850.goose` on encoded messages, PDUs written TLV by TLV in
forms the encoder never uses (fields of any class, padded high tag numbers,
repeated and shuffled fields, counters with leading zeros or above 64
bits, IA5 strings, floats and times of other sizes, INTEGERs beyond 64
bits, 10 to 80 nested structures) and byte mutations: same refusals, same
values; its strict mode gives the same verdicts with the same messages,
on the same corpus and on each deviation applied to conformant messages.
Docker on the dev Mac (`cargo run --release -p open61850-core
--example ...`): the 2-ASDU frame of `tools/bench_sv_decode.py` decodes,
samples read, in about 97 ns (`bench_sv_decode`); a 168-byte trip GOOSE
of 10 entries encodes in about 113 ns and decodes, values read, in about
100 ns (`bench_goose`).

The encoder reads allData through the `DataList` trait (a slice, an
array, or the C API's array read in place); `measure` returns tags and
lengths only: returning the whole `Data` through the recursion cost 40 %
on the trip frame.

`open61850-c` (`native/capi`) is the C API: `staticlib` and `cdylib`
`libopen61850`, header `include/open61850.h` generated by cbindgen 0.29.4
and committed (`tests/run.sh` fails when it is stale). `o61850_*`
functions return 0 or a negative `O61850_ERR_*`, allocate nothing, keep
no state; decoded `o61850_bytes` point into the caller's frame; a too
small output gives `O61850_ERR_BUFFER` with the size needed; a refused
frame still reports its MACs and VLAN (own-echo filtering); a panic is
caught as `O61850_ERR_INTERNAL`. GOOSE refusals say where: broken BER
inside allData is `O61850_ERR_DATA` (`DecodeError::AllData`), an empty
counter `O61850_ERR_FIELD`, a header Length leaving no PDU
`O61850_ERR_HEADER`. allData values are `o61850_data` (kind +
union) in preorder, read in place by the encoder. `tests/run.sh` builds
`tests/test_capi.c` with ASan and UBSan: frames written by the Python
codecs, every return code, 200,000 mutations through every decoder; it
compiles the header as C++ too. `package.sh OUTDIR` writes
`libopen61850-VERSION-ARCH-linux-gnu.tar.gz` (header, static library,
shared library with soname `libopen61850.so.0.MINOR` from `build.rs`,
`open61850.pc` and `open61850-static.pc`, whose Libs.private are what
rustc reports as native-static-libs); `package-manylinux.sh` runs it in
manylinux2014 (glibc 2.17) and `tests/test_package.sh` builds and runs
`test_capi.c` from the archive through both pkg-config files. CI packages
x86_64 and tests it on the runner; a tag attaches both architectures to a
GitHub release, with the CHANGELOG section as notes. Checked locally: the
aarch64 archive built on glibc 2.17 runs on Debian 13 (glibc 2.41).
`native/fuzz` (cargo-fuzz): `sv_decode`
and `goose_decode` (no panic, counts consistent), `goose_roundtrip` (a
frame the encoder writes decodes to the same fields and values, floats by
their bits); CI runs each for a minute. A first local minute each: 38.6 M,
15.8 M and 1.8 M runs, nothing found; a BinaryTime written backwards was
found in seconds.

Compared with the C codecs of a private protection runtime (a first-ASDU
SV decoder, a flat GOOSE encoder, a structural GOOSE decoder; their code
stays out of this repository), through the C API on the same 220,000
frames (9-2LE and 2-ASDU 61869-9 streams, trip GOOSE, the odd forms of the
parity tests, byte mutations of all) and 200,000 random GOOSE messages:
- Realistic traffic: same fields on every frame. Their SV decoder reads the
  first ASDU only: half the samples of a 2-ASDU stream are lost silently.
- It keeps only the low 5 bits of a tag: an application-class TLV
  `62 02 0f a0` was read as smpCnt (4000 instead of 2291), another as the
  svID; accepted frames, wrong values. It checks neither noASDU nor the
  mandatory fields (an ASDU without smpCnt reports 0) nor what follows the
  first ASDU. It refuses sample buffers other than 8 channels, lengths on
  more than 2 octets and high tag numbers.
- Their GOOSE decoder is stricter than ours: numDatSetEntries against the
  entries present, VisibleString alphabet, fields in order and in context
  class, 32-bit counters, simulation and ndsCom on one octet, t on 8
  octets, Data sizes, nesting up to 8, nothing after the PDU inside
  Length. The strict mode of `goose.py` and `open61850-core`
  (`o61850_goose_decode_frame_strict` in C) now makes the same checks,
  mapped to `O61850_ERR_HEADER`, `_FIELD` and `_DATA`, and keeps what is
  conformant and theirs refuses: any nesting depth, lengths on 3 octets or
  more, simulation and ndsCom absent (BOOLEAN DEFAULT FALSE). It also
  applies VisibleString129 to datSet and goID.
- Encoding: identical octets on every message, once ours wrote allData for
  an empty data set (`ab 00`): allData is not OPTIONAL in 8-1, libiec61850
  writes it too, and `goose.py` used to leave it out.
- Speed through the C API (arm64 Docker on the dev Mac): SV 1 ASDU x 8
  channels 20 ns for theirs, 39 ns for ours with every check; 2 ASDUs 21 ns
  (first only) and 67 ns (both); trip GOOSE encoding 71 and 186 ns (the C
  array is read in place, twice: measure, then write), decoding 88 and
  108 ns without values, 145 ns with them.

Building locally without Rust installed: Docker (`rust:1-slim-bookworm`
plus `maturin`), or `quay.io/pypa/manylinux2014_x86_64` for an x86_64 wheel.

## Capture

Linux only (AF_PACKET), root or `CAP_NET_RAW`. It replaced pcapy in PO after
a side-by-side check on a real process bus, 10 s: the same 152,633 frames
byte for byte (tags included), timestamps within 1.2 us, no drops; CPU
2.1 us/frame against 1.4 us for pcapy. A first version with one `recvmsg`
per frame cost 30 us/frame: keep the ring. With libpcap, the `vlan` keyword
shifted the offsets of every later test (across `or` too) and let only the
host's own SV streams through on a NIC that strips tags; `ethertype_filter`
checks both positions instead. On `lo` every frame shows up twice
(`PACKET_OUTGOING`): pass `outgoing=False`.

A TPACKET_V3 block reaches user space when full or when its timer, counted
in kernel ticks, expires. On a SEAPATH hypervisor (HZ=250, isolated CPU,
the ~17,000 frames/s of a real process bus) frames waited 8.4 ms in the
median and up to 16 ms before Python saw them. `low_latency=True` reads a
TPACKET_V2 ring of 2048-octet slots instead, each visible as soon as it is
written: 7 us in the median, 0.1 ms at most, nothing dropped. PO measures
with kernel timestamps and keeps the block ring; a protection needs V2.

A socket bound while its interface is down holds ENETDOWN (`packet_do_bind`
in `af_packet.c`), and so does one whose interface goes down; the hook is
put back when the interface comes up, but the error stays, and poll()
returns `POLLERR` at once until `SO_ERROR` is read. Every reader reads it
on `POLLERR` and counts it (`errors`). Unread, both receivers spun: a PMU
started while the player made its pod's veth pair (`ip link add`, then
`up`) held its CPU at 100 % at SCHED_FIFO and starved its own main thread.

## Supervision

The ideas come from a private GOOSE/SV package of a protection project,
shared by its maintainer, and are rewritten here. Its subscribers dropped
every frame whose stNum was below the last one seen: a restarted IED was
ignored until its stNum passed the old value. Here a counter behind the reference is a duplicate if
it is among the last 16 accepted, late otherwise (and comes off the missed
count); further behind, a restart that becomes the new reference. Within one stNum, a sqNum that
goes back with another t (the time of the state change, the same in every
message of a state) is a restart too: a publisher that reboots before its
first state change sends stNum 1 again, and was ignored until its sqNum
passed the old one.

smpCnt wraps once per second. The wrap comes from `sample_rate`, from smpRate
when smpMod = 1 (samples per second), or from the highest count seen before
the first wrap. Distances are taken modulo the wrap: half a second or more
ahead is a restart, because a loss count would mean nothing. With 2 ASDUs per
frame, a duplicated frame gives two DUPLICATE events (one per ASDU).

On a 10 s synthetic capture (24,000 frames, 4800 samples/s, 2 ASDUs), reading
the file, decoding and supervising take 12 us per frame on a recent Mac.
Checked live in Docker: `open61850-sv` on `lo` for 3 s, 7,208 frames, all
supervised, none missed.

A simulated stream is one of its own (`"<gocbRef> (simulated)"`, from the PDU's
flag for GOOSE, Reserved1 for SV): a test set injecting beside the real IED
gave a RESTART at each message. The four states before the current one are kept
(`GooseStream.left`) with the sqNums received: over PRP, the end of a state
arrives after the start of the next, within `_LATE_STATE_S` (1 s), and is
DUPLICATE or OUT_OF_ORDER. `check` is asked at every frame; it goes through the
streams only once the earliest deadline has passed.

## Tests

`python -m pytest`. `ruff check src tests tools examples` and `mypy` (configured in
`pyproject.toml`, versions pinned in CI) must pass: typed accessors over
`# type: ignore`, and `Optional[...]` as the code writes it. Golden bytes come from IED captures (IEDscout), round
trips, and a fake IED on a socketpair for the client. The AF_PACKET tests
need Linux and root (`sudo python -m pytest tests/test_capture.py`; CI does
it). Golden bytes changing means the wire format changed: check it against
a capture before updating them. Captures stay out of git; only the few
bytes a test needs go to `tests/data/`.

No infrastructure details in git: no host names, lab addresses, IED
instance names or stream names of a real site. Use `IED01_...` and
`192.0.2.x` (RFC 5737).
