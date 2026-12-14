<div align="center">

# FrankenFirmware

**Replacement firmware for the Sonos hardware you already own**, written in
memory-safe Rust. The fleet: eight Play:5 Gen1, four Play:1, a Play:3, a Sub,
a Playbar, three Bridges. Two instruction-set families appear in the
extracted firmware images (big-endian PowerPC and big-endian MIPS; the exact
SoCs and which units run which image are still unresolved), two firmware
generations (S1 and S2), one target codebase.

![status: research](https://img.shields.io/badge/status-research%2Fpre--alpha-orange)
![language: Rust 2021/2024](https://img.shields.io/badge/Rust-2021%2F2024-dea584)
![license: MIT + rider](https://img.shields.io/badge/license-MIT%20%2B%20OpenAI%2FAnthropic%20rider-blue)
![toolchain targets: mips BE · powerpc BE](https://img.shields.io/badge/toolchain%20targets-mips%20BE%20%C2%B7%20powerpc%20BE-7b4bff)
![safety: forbid(unsafe_code) app crates](https://img.shields.io/badge/safety-forbid%28unsafe_code%29%20app%20crates-blue)

</div>

> **Status: research workspace, pre-alpha.** The live tracker has 56 beads;
> the 2026-11-05 review found six closed (E01, E03, E05, E06, E07 and Q00).
> Use `br list --all --deferred --limit 0 --json` for current counts and
> `br ready --json` for actionable work. The Rust workspace, offline suites
> and cross-target evidence are implemented in this tree; each open bead
> still requires its own acceptance review. Passing host tests or cross-checks
> does not qualify playback on Sonos hardware.

---

## Build and test

Start with the host executable. Use a Linux host or VM with a C linker, Git,
Python 3.11+ and [rustup](https://rust-lang.org/install). The
[complete build guide](docs/BUILDING.md) includes fresh Ubuntu setup, an exact
source revision, release builds, feature selection, tests, and the optional
MIPS/PowerPC cross-build and QEMU recipes.

```bash
git clone https://github.com/Dicklesworthstone/franken_firmware.git
cd franken_firmware
rustup toolchain install 1.99.0 --profile minimal --component rustfmt --component clippy
cargo +1.99.0 fetch --locked
cargo +1.99.0 build --locked --workspace --target-dir target
./target/debug/franken-speaker --catalog
./target/debug/franken-speaker --services
```

The catalog command prints JSON; the service report describes the selected
features. These commands need no Sonos firmware, `.aa` files, private captures,
QEMU, or sibling repository checkout. Keep the committed `Cargo.lock`: `--locked`
refuses dependency drift. For an exact source replay, use the revision in the
guide before building.

To exercise the host workspace, including the opt-in harness and journal worker:

```bash
cargo +1.99.0 test --locked --workspace --target-dir target \
  --features franken-speaker/harness,franken-speaker/journal-process \
  -- --test-threads=1
```

The Cargo commands above describe a human-operated build. Agents and the
maintainer verification workflow must use the strict remote execution policy
in [AGENTS.md](AGENTS.md); see [remote verification](docs/BUILDING.md#remote-verification).

For QEMU, follow [the bootstrap recipe](docs/BUILDING.md#qemu-bootstrap).
It boots a repository-built PID-1 probe on generic Malta and g3beige machines.
The repository does not provide an emulated Sonos board or a ready-made Sonos
speaker on the LAN.

For offline image composition, the [initramfs payload guide](docs/INITRAMFS_PAYLOADS.md)
shows how to package an existing executable and hash-pinned configuration
files, generate their parent directories, and verify the complete archive
without needing the original payload files.

For offline releases, the [signed update package guide](scripts/update/README.md)
shows how to create a U02 package from an existing userspace artifact and an
explicit release configuration, then verify the signature and complete payload
against a separately provisioned public key. The package uses the same bounded
FFWM manifest consumed by `franken-update`; board admission and activation remain
with that engine and the U03 handoff.

## Why

Sonos hardware lasts for years; the software around it does not keep up. The
S1 line is frozen, S2 dropped it, and the two generations cannot share a
group. The companion project
[**FrankenSonos**](https://github.com/Dicklesworthstone/frankensonos) already
replaced the controller side with a Rust daemon that runs the whole house
over the speakers' own UPnP/SOAP/GENA protocols. FrankenFirmware is the
firmware side of that plan: new software on hardware the owner already
possesses, on the owner's own LAN.

The architecture follows the assessment (two independent peer reviews) and
the bead graph.

Retained kernel first: a static-musl Rust userspace runs under the stock
kernel layout class; a from-scratch OS is a later, separate ambition. The
audio path uses the retained stock drivers behind audited HAL adapters
(E04, P04, D04).

Host coordination can provide shared sessions and decode-once PCM distribution.
Required native integrations, including native Tailscale, remain in scope and
must qualify under each selected board profile; host assistance cannot stand
in for native qualification. The 32 MiB endpoints (the eight Play:5 Gen1 units
are the fleet's center of gravity) need a bounded render and network runtime.
Per-profile resource and service evidence decides which configurations can run.

The fsonos contract survives: a compatibility adapter (G03) keeps the
existing daemon, CLI and MCP surfaces working over the new firmware, so the
house keeps working through the migration.

Reversibility is designed in from the start: signed staged artifacts with
anti-rollback (U02), a human-led activation runbook with rollback triggers
(U03), and calibration/state custody handled before any activation (U01).

Native integrations are gated. Spotify (S01-S03) is the first source;
AirPlay (A01-A02), Alexa (X01-X05, including optional local voice on
microphone-bearing boards), Tailscale (T01-T04) and video sync (V01-V02)
each carry their own qualification beads, and a bead closes only when its
qualification evidence does.

## The plan: 56 beads

Task state lives in `.beads/` (the beads tracker). The graph has two roots,
E01 (reconcile device/firmware identity evidence) and Q00 (deterministic
test/receipt infrastructure); everything else waits on them in a dependency
graph 19 waves deep, with no cycles (`br dep cycles` is clean). Run
`br ready --json` for what is actionable right now. The families:

| Family | Beads | What it covers |
|---|---|---|
| E — Evidence | 7 | board/firmware identity reconciliation, incumbent baselines, legacy kernel ABI matrix, retained audio driver ownership, boot/rollback semantics, dependency audit, BE bootstrap harness repair |
| P — Platform | 6 | Rust workspace and build profiles, legacy platform capability layer, bounded Asupersync execution profile, board HAL adapters, Asupersync upstream adaptation, portable Franken library subsets |
| D — DSP/render | 4 | fixed-size audio blocks, board protection DSP, drift correction and resampling, render scheduling against the retained HAL |
| N — Network transport | 7 | authenticated stream framing, bounded control channel, group clock and synchronized join, jitter and concealment, RaptorQ evaluation, bounded FEC, link lifecycle and paced delivery |
| G — Groups/control | 3 | unified cross-generation group state machine, volume/mute/roles, fsonos compatibility adapter |
| S — Spotify | 3 | source session contract, codec profile qualification, cache and source placement |
| U — Update/state | 4 | persistent state and calibration custody, signed staged artifacts, reversible activation handoff, readiness/recovery UX |
| Q — Qualification | 8 | test infrastructure, virtual-house harness, footprint and deadline budgets, acoustic/network qualification, combined-candidate qualification, release handoff, external-gate validation, real-process E2E |
| T/A/X/V/L — Integrations | 14 | Tailscale (4), AirPlay (2), Alexa (5), video sync (2), line-in (1) |

## Repository layout

```
AGENTS.md                  rules for AI agents (also the human onboarding path)
FIRMWARE_ASSESSMENT.md     engineering assessment with two peer-review reconciliations
inventory/                 sanitized fleet inventory + capture scripts (no personal data)
toolchain/                 bake-off sources, initramfs builder, boot scripts, results
docs/                      per-bead contracts and sanitized planning artifacts
.beads/                    local task graph managed with br (git-ignored)
.local-real/               git-ignored raw captures with real IPs/MACs/serials
```

## What is proven so far

Evidence lives in `toolchain/results/` with committed serial logs.

| Gate | Target | Status |
|---|---|---|
| Hello `/init` builds | `mips-unknown-linux-musl` (BE) | done: 2,068 B static ELF, `file(1)`-verified |
| Hello `/init` builds | `powerpc-unknown-linux-musl` (BE) | done: 1,588 B static ELF |
| Boot as PID 1, banner on serial, clean reboot | BE-MIPS (QEMU Malta, 4.19 kernel) | done, full cycle |
| Initramfs unpack, `/init` exec, user→kernel syscalls, clean reboot | BE-PPC (QEMU g3beige/OpenBIOS, 4.9 kernel) | done; userspace output reaches the serial console through the `pmac_zilog` driver (`/dev/ttyPZ0`, `console=ttyPZ0`); run `toolchain/results/runs/1412ac47120d4e5b865f9de6e05f50fe` |
| std + full dependency graph cross-compiles | BE-PPC via `-Z build-std` | done |
| asupersync legacy runtime on BE-PPC | | the initial `AtomicU64` compile blocker has been addressed; P05 remains open for its bounded-runtime acceptance and target evidence (`docs/contracts/p05.md`) |
| Caller-driven Asupersync probe under the E07 supervisor | BE-MIPS and BE-PPC, 64 MiB generic QEMU guests | actual execution: both complete 30 operations with one observed process thread; [serial logs and receipts](toolchain/results/p05/20261109-caller-driven-guests/RUN.md) |
| Same caller-driven probe at 32 MiB | BE-MIPS / BE-PPC | MIPS completes; PowerPC stops in the early Linux/Open Firmware allocation path before userspace and times out. The failed capture is retained; production RAM fit remains unqualified. |
| New immutable prepared-cleanup consumer | BE-MIPS at 32/64 MiB; BE-PPC at 64 MiB and a separate Debian 3.16/OpenBIOS 32 MiB profile | Each completes 30 operations with twelve single-thread census samples. [Commands, serial logs and qualification limits](toolchain/results/p05/20261115-prepared-cleanup-guests/RUN.md). These generic guests do not qualify production RAM fit; the older 4.9/32 MiB failure remains recorded. |

These are cross-build and emulation results on generic QEMU machines (Malta,
g3beige). They show the toolchain and boot path work for the two big-endian
instruction-set families; they say nothing about Sonos silicon. The committed
image evidence records no ISA revision, ABI or float ABI for the MIPS image
(`abi: null` in `inventory/image-evidence.json`), and no live unit is mapped to
that image (`inventory/INVENTORY.md`, `docs/contracts/e01.md` §11).

Two porting bugs were found and fixed along the way, and both are documented
in `toolchain/results/RESULTS.md`: MIPS o32 syscall numbers are 4000-based
(`write` is 4004; using the generic numbers fails silently), and `asm!` on
these targets needs `asm_experimental_arch` with explicit `$N` register
bindings.

## Measure group timing and interruptions

Given a simultaneous multichannel recording, the [output-skew analyzer](docs/contracts/q03.md)
measures how far apart each pair of rooms plays the same audio. It can use
either an indexed marker track or excerpts of the program being played.
For a recording that also includes a source-reference channel, the
[dropout analyzer](docs/contracts/q03-dropouts.md) reports the intervals when
an output was quiet while the source was active. Both tools retain counts
of intervals where the recording could not resolve the measurement.

## Render a local file through a speaker group

On a Linux host with Python 3.11+ and a built `franken-speaker`, start one to
eight localhost members at a common presentation time. The coordinator admits
the file, provisions the processes, waits for per-member delivery and playout,
and writes a standard 48 kHz stereo WAV for each member. For example:

```bash
python3 scripts/playback/group.py --binary target/debug/franken-speaker \
  --input crates/franken-codec/tests/vectors/vorbis_48000.ogg \
  --members 3 --output-dir build/local-song-001
```

For a lossless excerpt from a 48 kHz stereo PCM16 recording, specify offsets
in stereo frames. This example sends exactly four seconds starting one minute
into the file:

```bash
python3 scripts/playback/group.py --binary target/debug/franken-speaker \
  --input recording.wav --wav-start-frame 2880000 --wav-frames 192000 \
  --members 2 --output-dir build/local-pcm-001
```

Use a fresh output directory each time. The complete group appears under
`audio/` with a session summary, frame count and sample hashes. Vorbis and
tagged gapless MPEG-1 Layer III use one Rust decoder and its rate bridge. For
WAV, the host reads the selected range directly, sends the original samples
in authenticated N01 packets, and compares every capture with the source.
Both paths use the speaker receiver's N04 playout decisions. Each prepared
receiver supports a finite JSONL capture of 4 MiB, roughly ten seconds of
stereo audio. The coordinator checks the exact size before playback.
Captured samples represent the localhost software playout timeline.
Physical audio and service sessions require separate qualification.

### Render a whole song on one timeline

For a song longer than one prepared capture, use the continuous host coordinator.
It accepts a 48 kHz stereo PCM16 WAV directly or decodes a complete local file
once with FFmpeg when you add `--decode`.

```bash
python3 scripts/playback/continuous.py --binary target/debug/franken-speaker \
  --program song.flac --decode --members 2 --output-dir build/song-001
```

For several whole songs use `--program-playlist songs.json` in place of
`--program song.flac`. Use the [whole-file playlist format](docs/PLAYBACK_SESSION.md#start-with-a-whole-file-playlist).
The coordinator pins every input before decoding, keeps the same 32-segment
admission budget across songs, and packs the output into ten-second windows.
Song boundaries may fall inside a packet. The summary's `playlist.programs`
lists each song's starting frame and length. Repacking can use up to another
64 MiB of disk space for canonical PCM.

Add `--mix mix.json` to schedule [room changes](docs/PLAYBACK_MIX.md) across
the whole song. Frame zero is the first sample of the song. Gain ramps and
room fades continue through segment boundaries, even when a new transition
interrupts an earlier one. The final summary records the original PCM hash
and each room's individual output hash.

Use `--room-catalog rooms.json --group downstairs` in place of `--members 2`
to keep the same [saved room IDs](#play-a-saved-group-by-id) through every
song. All rooms in the selection must use the `prepared` profile. Use those
IDs in the mix and in output filenames such as `audio/member-701.wav`.
The coordinator checks the catalog digest at every receiver start and again
before publishing. A changed catalog stops the run. The summary includes
the admitted group and `catalog_sha256`.

To change the mix during playback, pass `--mix-control-fd` with the read
end of a pipe. One [control stream](docs/PLAYBACK_MIX.md#live-controls-for-whole-songs)
follows the entire program. Commands can move audio between rooms while a
song plays, and the final summary gives their exact positions.

Add `--pcm-copies 2` to send a second copy of each packet after 10 ms when
the delivery deadline permits. This can recover a lost original and costs
up to twice the media traffic. Both copies contain the same mixed samples,
sequence and timestamp. The final summary reports each room's sent and
expired duplicates. Every room still has to supply all expected samples.

The default modes prepare up to 32 ten-second segments. The host starts each successor's
receivers in advance and computes their presentation time from the original
anchor and total preceding frames. At most two receiver groups run at once.
A late START, a clock step outside the two-millisecond tolerance, or failure
of either group aborts the program. SIGINT and SIGTERM request shutdown of
both groups. Per-segment files stay in the private run directory.

After all segments finish, the coordinator checks the timestamps, transport
receipts and every room's WAV against the admitted input. It publishes one
full-length WAV per room and `audio/session.json` together. Allow space for
the input snapshots, per-room JSONL and WAV segments and final WAVs. This
mode targets prepared localhost receivers only. Interactive `--album` sessions
use this continuous coordinator; finite excerpt queues retain independent starts.
Acoustic continuity
and retained-driver transitions require separate evidence.

### Play a full album

For a longer recording or playlist, save this whole-file manifest as
`album.json`. Paths resolve relative to the manifest.

```json
{
  "schema": "ffw.program-playlist.v1",
  "tracks": [{"path": "opening.flac"}, {"path": "concert.flac"}]
}
```

```bash
python3 scripts/playback/continuous.py --binary target/debug/franken-speaker \
  --album album.json --decode --members 2 --output-dir build/concert-001
```

Omit `--decode` when every file is already 48 kHz stereo PCM16 WAV. The
album accepts up to 128 entries, two hours of audio, a 64 KiB manifest and
2 GiB of original files in total. Repeated tracks count each time. The host
pins every local input and finishes all decoding within a shared ten-minute
preparation budget before it starts any room. A partial packet at a song
boundary continues straight into the next song. The final `playlist.programs`
array gives each song's start frame and length.

To start 30 seconds into song 4 and play through song 7, add
`--start-song 4 --song-offset-frames 1440000 --end-song 7`. Song numbers
start at one and the last song is included. Only selected songs need to be
present. The offset counts canonical 48 kHz frames in the first selected
song and must leave at least one sample. Frame zero for the mix and output
is the first selected sample. The summary retains the original song numbers,
offset and manifest digest.

For live progress, pass the write end of a separate pipe as `--progress-fd`.
For example, this Bash command sends progress to standard error while the
final summary stays on standard output.

```bash
python3 scripts/playback/continuous.py --binary target/debug/franken-speaker \
  --album album.json --decode --output-dir build/concert-002 \
  --progress-fd 3 3> >(cat >&2)
```

Progress records use newline-delimited JSON. `song` and `frame_in_song`
locate the next frame after the minimum transport credit across all rooms.
Credit can precede playout or skip missing packets. `verified_frames` counts
the contiguous prefix of completed, checked receiver windows. An overlapping
successor cannot advance either count past a missing predecessor.
The host emits `complete` only after it publishes the entire output. It
reports `interrupted` on failure after monitoring starts. A full or closed
pipe can lose events, including the final event. Use the exit status and
final summary to confirm success.

To continue after Ctrl-C or a transport failure, look for `restart.json`
in the interrupted output directory. The host writes it only after every
started receiver has stopped or completed and at least one window remains.
Use the same album, decode mode and group with a fresh output directory.

```bash
python3 scripts/playback/continuous.py --binary target/debug/franken-speaker \
  --album album.json --decode --members 2 --resume-from build/concert-001/restart.json \
  --output-dir build/concert-restarted
```

The host rechecks the manifest, selected PCM (including completed windows)
and room selection before starting. The restart file restores the original
song range, offset, scheduled mix and accepted live changes. Omit `--mix`
and song selection flags. When reconnecting a control pipe, continue above
`last_sequence` in the restart file. Retried volume changes are ignored.
Use only your own restart files. The checksum detects accidental changes.

Replay begins at the first unfinished ten-second window, so some audio can
repeat. The new run has its own clock and publishes only the remaining audio.
For a nonzero start, `restart_frame` gives its position in the original
selection. Song positions and gain ramps keep their original timing.

The host keeps at most two receiver groups active. It retains the source
snapshots, up to 1.38 GB of canonical WAVs and about 5.7 GB per room for a
two-hour run including JSONL captures, window WAVs and the final WAV.
It checks available space for recordings before starting. Allow extra space
for metadata and other writes. The same mix, live controls, saved groups and
packet redundancy options apply throughout an album.

### Control a continuous album interactively

Use the same whole-file manifest with the existing session controller or local
service. The owner prepares the album once and starts paused.

```bash
python3 scripts/playback/session_server.py --binary target/debug/franken-speaker \
  --album album.json --decode --room-catalog rooms.json --group downstairs \
  --output-dir build/album-session-001

python3 scripts/playback/session_client.py --socket build/album-session-001/control.sock programs
python3 scripts/playback/session_client.py --socket build/album-session-001/control.sock \
  command '{"command":"play"}'
python3 scripts/playback/session_client.py --socket build/album-session-001/control.sock \
  command '{"command":"pause"}'
```

The [album controls](docs/PLAYBACK_SESSION.md#control-a-continuous-album) support
play, pause, resume, song and album seeks, previous/next songs, halt and live room
gain/mute/routing through the same client. Song listing covers all 128 entries.
Playback continues across song and ten-second receiver boundaries. Pause, seek
and restart deliberately retire the old receivers and begin a fresh timeline.
An exact resume position requires a common, contiguous source prefix confirmed
by every old receiver; otherwise choose a position explicitly before resuming.
Applied room settings persist across those transitions. Full PCM windows are
reused and only partial edges are copied when seeking.

Catalog-backed album sessions also accept `group` commands to select another
saved group or a custom set of prepared rooms. Every old room must confirm STOP
before the new group starts, including rooms being removed. Exact source
positions and each room's observed gain/mute/routing survive the handoff. An
unknown position keeps the new group paused for an explicit seek.

Add `--checkpoint-on-stop` to retain the prepared album, stopped position,
selected group and room settings after orderly shutdown. Wait for process exit,
then use `--restore-album build/album-session-001 --output-dir build/album-session-002`
with the same session or service entry point. The new owner verifies and copies
the saved PCM, starts paused, and requires an explicit play or resume. Original
media and a decoder are unnecessary. An unknown position still requires a seek.

Use `--recover-attempts 1`, `2` or `3` for bounded automatic recovery from a
transport failure. Each retry waits for all old workers and receiver STOPs,
resumes only a proven common source prefix, and keeps applied room controls.
Unapplied mute/volume commands, uncertain positions and configuration errors
leave playback paused. The controller stays responsive during backoff, and a
valid pause or playback change cancels the pending retry. Failures remain in
history and keep the invocation's exit status nonzero after a successful retry.

Album mode has a fixed admitted song list and uses prepared receivers.
Mutable queue editing, imports and repeat remain features of the finite
session mode. Continuous albums still use software
captures and do not establish physical speaker output or acoustic continuity.

### Play a saved group by ID

For recurring groups, save a local room catalog and select a group by its ID.
The example uses synthetic room labels and stable numeric peer IDs.

```json
{
  "schema": "ffw.room-catalog.v1",
  "rooms": [
    {"id": 19, "label": "Room A", "profile": "prepared"},
    {"id": 701, "label": "Room B", "profile": "prepared"}
  ],
  "groups": [
    {"id": "downstairs", "label": "Downstairs", "rooms": [19, 701]}
  ]
}
```

```bash
python3 scripts/playback/group.py --binary target/debug/franken-speaker \
  --input program.wav --wav-frames 96000 --room-catalog rooms.json \
  --group downstairs --output-dir build/downstairs-001
```

Keep room IDs stable across renames and membership edits. They identify the
receiver in transport, mix controls, capture filenames and recovery diagnostics.
For example, a mix targeting member `701` continues to target that room when
`19` leaves the group. An absent member in a mix is an admission error.
Display labels may repeat. Group selection uses the group ID. Catalogs admit
up to 64 rooms and 64 groups, with one to eight distinct rooms per group.
Use IDs from 1 through 16,777,215. Room profiles are `prepared`, `play1`, or
`play5`. Each run snapshots its selection and starts fresh localhost processes.

### Set room gain, mute and channel routing

Pass `--mix mix.json` to apply group master gain, independent room gain/mute,
and stereo, left, right or mono routing. The [room control guide](docs/PLAYBACK_MIX.md)
includes a complete example and the bounded JSON format. It can also schedule
smooth changes at exact frame positions on the common program timeline,
including transitions inside a transport packet. During playback, a local controller
can send gain and mute commands through `--mix-control-fd`. The session record
identifies the first frame affected by each accepted command.

Each room receives its own authenticated samples from the same source read or
decoder. Prepared captures must match that room's expected sample hash; the
original source hash remains separate. WAV, managed decoding, playlists and
raw PCM pipes support mixing, including the existing protected receiver path.
This is a finite host processing option; interactive native controls remain
part of the runtime work.

To decode a local WAV, FLAC, MP3, Ogg, ADTS AAC or AAC/ALAC M4A file through an owned FFmpeg process,
use `--decode-frames`. The coordinator converts mono/stereo audio and other
supported input rates to 48 kHz stereo PCM16, then selects the requested range.
Frame offsets always refer to that converted timeline. This example decodes
four seconds starting one minute into a local file:

```bash
python3 scripts/playback/group.py --binary target/debug/franken-speaker \
  --input program.flac --decode-start-frame 2880000 --decode-frames 192000 \
  --members 2 --output-dir build/decoded-group-001
```

Install FFmpeg on the host or select its executable with `--decoder-binary`.
The coordinator snapshots at most 32 MiB of local input, forces the detected
demuxer, and feeds it the open input descriptor. M4A needs FFmpeg with the
`fd` protocol so the decoder can seek to a trailing index. Output uses a pipe.
External MOV track references are disabled. The coordinator sends samples
while decoding, with bounded stderr handling and process cleanup. Before any
successful or recovered member output is published, the decoder must supply
exactly the declared samples, reach EOF and exit successfully. A short, surplus,
failed or hanging decoder cannot produce a completed group. The session summary
records the input hash, canonical range, output hash and verified decoder status.
This is a host decoding option; it does not admit another native firmware codec
or a provider session. The existing finite receiver limits still apply.

### Play exact track transitions on one timeline

Use `--playlist` to concatenate local excerpts into one gapless group program.
Create a JSON manifest such as `playlist.json`; relative source paths are
relative to that manifest, and every range uses canonical 48 kHz stereo frames:

```json
{
  "schema": "ffw.playlist.v1",
  "tracks": [
    {"path": "first.wav", "start_frame": 37, "frames": 96001},
    {"path": "second.flac", "start_frame": 101, "frames": 95999}
  ]
}
```

```bash
python3 scripts/playback/group.py --binary target/debug/franken-speaker \
  --playlist playlist.json --members 2 --output-dir build/playlist-group-001
```

The coordinator snapshots every input, then uses one supervised FFmpeg decoder
at a time to prepare and verify every excerpt before starting any receiver.
It joins the exact samples before transport packetization: a track can end
inside a packet without silence, repeated frames, a new presentation anchor or
a receiver restart. The complete playlist uses one stream and epoch. A later
track that is short, corrupt, fails decoding or exceeds the preparation deadline
prevents the playlist from starting. `--decoder-binary` selects the decoder;
the per-track manifest ranges replace the single-file range flags.

`audio/session.json` records each track's canonical source range, contiguous
output-frame offsets, source and sample hashes, and verified decoder completion.
It includes no source paths. Without `--mix`, prepared member samples must match
the assembled program hash; with it, each member must match its own transformed
sample hash. If transport fails, a verified healthy member can still publish
its complete program under `partial/`, with the track map retained in
`transport-failure.json`.

Playlists admit at most 32 entries, a 64 KiB manifest, 32 MiB per input and
64 MiB of aggregate source snapshots. Preparation has one 60-second deadline.
The assembled sample payload is bounded to 1,000,000 frames (4,000,000 bytes);
assembly buffers and the host decoder add memory overhead. The existing
per-receiver capture limit can impose a smaller total. This provides finite
host-assisted track transitions. For interactive pause, resume, seek and
next/previous and editable queues over admitted excerpts, use the session
controller below. Arbitrary-length continuous streaming still requires the
runtime control path.

For a caller-managed external decoder, pipe interleaved signed 16-bit little-endian PCM at
48 kHz, stereo, directly into the coordinator. Declare the exact frame horizon.
This example sends four seconds from a local audio file through two receivers:

```bash
ffmpeg -v error -i program.flac -t 4 -f s16le -ac 2 -ar 48000 pipe:1 | \
  python3 scripts/playback/group.py --binary target/debug/franken-speaker \
    --pcm-stdin --pcm-frames 192000 --members 2 --output-dir build/pipe-group-001
```

The coordinator sends blocks as they arrive, applies per-member credit, and
hashes the original samples. It consumes exactly the declared range. Early
EOF and missed send deadlines fail the group. Each prepared output must match
the input hash, or its own transformed hash with `--mix`, before the group
becomes visible in `audio/`.
This pipe interface does not own or verify the upstream producer's exit status;
use the managed file option above when that check is required.

WAV, playlists, managed decoded files and raw PCM inputs with `prepared` receivers also
accept `--pcm-copies 2`. The host sends each sealed packet twice, with a 10 ms
spacing, to tolerate losing one copy. Both copies
carry the same sequence, samples and authentication tag; the receiver admits
an unseen reordered packet and rejects a duplicate it already accepted. The
extra copy is sent only before the original audio deadline. This uses up to
twice the media bandwidth, with bounded per-member queues; the default remains
one copy. It is proactive redundancy: the existing credit reports the highest
accepted position and cannot identify every missing earlier packet. Captured
samples still determine whether playback was complete. Per-member transport
counters distinguish original packets, duplicate packets and expired copies.
Protected `play1` and `play5` profiles currently reject this option: their
ingress summaries do not distinguish a harmless duplicate from another refused
packet, and their strict completion checks remain required.

If a member stalls, the sender continues serving healthy members. On a failed
transfer the coordinator records per-peer delivery evidence in
`transport-failure.json`. Only a member with verified final credit can
receive permission to finish. Each such member must also pass its own
playout or HAL-stop checks before its complete WAV is exposed under
`partial/`. The command exits unsuccessfully and leaves `audio/` unpublished.

Partial recovery observes every receiver's process exit and diagnostic EOFs
against one five-second budget before checking its completion and samples.
Malformed output is attributed to the member that emitted it. A broken or
unresponsive member cannot transfer its diagnostic failure to another room's
complete capture, and eligible members keep their completion window before
the failed run's final stop handling.

### Cancel a running group

Press **Ctrl-C** or send `SIGTERM` to the coordinator to cancel preparation or
playback. The signal handler records the request; bounded checkpoints stop
source work and send `STOP` to every receiver that received `START`, plus the
compressed sender when present. Receivers still awaiting `START` are retired
without claiming a protocol acknowledgment. Managed decoders are terminated
through their owned process groups; a caller-managed stdin producer remains
the caller's responsibility.

The coordinator observes all stop responses against one five-second deadline.
A stalled member cannot hide another member's acknowledgment. Protected
receivers must report an acknowledged stop and release every output buffer;
an already completed receiver is recorded separately. Repeated signals preserve
the first request while cleanup finishes. Cancellation after `END` still checks
the receiver's actual stop and buffer ownership.

`cancellation.json` records started, stopped, completed and unstarted members,
member errors, sender state and whether the stop was confirmed. A request alone
never counts as confirmation. The command exits **130 for SIGINT** or **143 for
SIGTERM**, including when a member's stop remains unconfirmed. An observed
cancellation publishes no complete or partial WAV output; private staging and
diagnostics remain available. The final publication is the completion boundary:
a signal arriving after a result is published does not retract that result.

Ordinary playback failures also request and independently observe `STOP` before
retiring owned processes. This covers failed admission, uncertain `START` writes,
source or subprocess errors, and rejected completion checks. The original error
remains the command's failure reason. After cleanup, `failure-stop.json` records
the phase, a bounded error category, and each member's confirmed stop or remaining
uncertainty. An unresponsive or malformed member cannot hide a healthy sibling's
response, and forced process cleanup never counts as an acknowledged output stop.

A `harness` build can render the same program through several synthetic board
profiles in one group. List profiles in member order. For example:

```bash
python3 scripts/playback/group.py --binary target/debug/franken-speaker \
  --input crates/franken-codec/tests/vectors/vorbis_48000.ogg \
  --profiles prepared,play1,play5 --output-dir build/mixed-render-001
```

Member 1 exports the prepared stereo source. Members 2 and 3 export the two
and five interleaved driver channels produced by the respective protected
renderers. Their WAVs retain the final hardware block, including padding.
The session summary records source and submitted frame counts. The group
publishes its outputs after every protected renderer accounts for the full
source and acknowledges HAL stop with all buffers released. The prepared
capture cap applies whenever a group includes a `prepared` member. A group
made entirely of protected renderers admits up to one million source frames.

### Control a local playback session

The [session controller](docs/PLAYBACK_SESSION.md) keeps a queue of local
48 kHz stereo PCM16 WAV excerpts available for interactive playback commands:

```bash
python3 scripts/playback/session.py --binary target/debug/franken-speaker \
  --input program.wav --frames 192000 --members 2 \
  --output-dir build/interactive-session-001
```

It starts paused and reads one JSON command per line from stdin. Send commands
with increasing sequence numbers, waiting for the relevant event before the
next action:

```json
{"seq":1,"command":"play"}
{"seq":2,"command":"pause"}
{"seq":3,"command":"resume"}
{"seq":4,"command":"seek","frame":48000}
{"seq":5,"command":"stop"}
```

A command's `accepted` event is separate from its `completed` event. Every
replacement waits for all old receivers to confirm STOP and retire, then uses
fresh transport credentials and one new shared presentation anchor. Pause
preserves an automatic resume position only when every prepared receiver
reports the same clean PCM prefix. If positions differ, or a protected output
position is unknown, the controller stays paused and requires an explicit
seek. An unconfirmed stop ends the session without starting a replacement.

Use `--playlist` with the existing excerpt manifest format for automatic queue
advancement and `next`/`previous` commands. Inspect the queue, enqueue an admitted
source again, reorder or remove entries, and select an entry by its stable ID.
Edits away from the current entry leave its receivers and cursor running;
replacing the current entry waits for every old receiver's confirmed stop.
Each entry is a separate finite run
with a rebuffer interval; use `group.py --playlist` for a single gapless program.
Stable room catalogs and static gain/mute/routing plans are supported. Inputs
are snapshotted before playback, and snapshot changes are checked before each
attempt. See the guide for command receipts, bounds, and cancellation behavior.

For catalog-backed sessions, a `group` command can move playback to another
saved group. Every old room must confirm its stop, including rooms being removed.
The new group resumes the exact shared suffix when the old receivers provide a
common position; otherwise it stays paused for an explicit seek. Master settings
and per-room gain/mute/routing survive by stable room ID. The transition includes
rebuffering and uses a fresh shared timeline.

An ordinary playback failure with independently confirmed STOP and completed
cleanup leaves the session paused and available for commands, retaining its
queue, group and observed room settings. It reports `playback_failed`; retrying
requires a new explicit command and an exact cursor, or an explicit seek when
the cursor is unknown. Unconfirmed stops and controller or snapshot failures
remain terminal. A recovered failure keeps the eventual process exit nonzero,
so a later successful attempt cannot hide it.

This controller operates the existing localhost software playback/capture
path. Use `--album` for the bounded two-hour continuous mode described above.
Native provider sessions, physical speaker output and unbounded playback remain
separate work.

### Attach independent clients to a playback session

The [local playback service](docs/PLAYBACK_SERVICE.md) keeps the same session
owner alive behind a private Unix socket. A controlling application can connect,
play, disconnect, reconnect and reconcile its command result without ending the
audio session. Queue edits, group changes, mix controls and failure recovery use
the same receiver observations as the stdin controller.

```bash
python3 scripts/playback/session_server.py --binary target/debug/franken-speaker \
  --input program.wav --frames 192000 --members 2 \
  --output-dir build/attachable-session-001
```

The service starts paused and prints its socket path and new instance ID.
In another terminal, the client can inspect it and request playback:

```bash
python3 scripts/playback/session_client.py --socket build/attachable-session-001/control.sock status
python3 scripts/playback/session_client.py --socket build/attachable-session-001/control.sock \
  command '{"command":"play"}'
```

The client waits for the playback owner's terminal command receipt by default;
`--no-wait` returns only transport admission. It also exposes queue inspection,
retained events, and read-only reconciliation by the original instance and
sequence. A possible write followed by a lost connection produces an explicit
`outcome_unknown`, without automatically sending the mutation again.
`events --after CURSOR --wait 5` can wait for a live playback observation without
claiming writer authority; an idle deadline returns an empty batch.

`session_client.py --socket SOCKET --timeout 60 import-program next-song.flac --decode`
prepares an entire local music file in the running owner and enqueues all of its
bounded segments together. Playback and controls continue during preparation;
the completion receipt supplies stable entry IDs without changing the current
selection. Segments retain the finite receiver path's rebuffer intervals.

Filesystem permissions restrict access to the local owner. One renewable writer
lease controls command submission; read-only observers can inspect state and
retained results without consuming the session's command budget. A disconnected
or slow client does not stop playback. Explicit `stop`, SIGINT or SIGTERM still
uses the observed receiver shutdown. See the guide for the JSON protocol,
reconnection rules and finite-session bounds.

## Finite-source host process path

The normal `franken-speaker` executable includes opt-in
`--source-loopback-send` and `--source-loopback-receive` modes. They compose
finite Ogg Vorbis/MP3 decoding, owned source policy, paced authenticated UDP
and N04 preparation over localhost. The sender bounds presentation lookahead;
the receiver exports prepared PCM to a file. This path provisions its test
key through stdin and uses an explicitly bounded same-host clock mapping.

Use an already built executable with the process check:

```bash
scripts/e2e/run-source-loopback --binary target/debug/franken-speaker \
  --output-dir build/source-loopback-new-run
```

The output directory must be new; input copies, captured PCM, diagnostics and
failure artifacts are retained. The script never invokes Cargo. It checks
the complete short Vorbis and longer MP3 fixtures against independent scalar
references, exact frame positions and presentation times, plus a wrong-key
control. Builds and Rust execution follow the repository's centralized RCH
workflow. These host fixtures do not qualify Spotify/AirPlay sessions, a
legacy guest runtime, radio performance, a driver or physical audio.

The same sender can decode once and distribute to several explicitly
provisioned local receiver processes. Use `--peers` instead of the single
`--media`/`--control` pair: each comma-separated entry is
`ID@127.0.0.1:MEDIA_PORT@127.0.0.1:CONTROL_PORT`. Start each receiver with its
matching `--peer-id ID` (the original default is 1). The existing carrier
admits at most eight peers within one shared pacing and queue budget; peer
IDs and all endpoints must be distinct. One stalled peer does not stop
publication to healthy peers, but incomplete group delivery exits nonzero
with per-peer diagnostics. All receivers use the same admitted presentation
anchor; this is a host fixture clock mapping, not a distributed clock claim.

The multi-receiver process check uses the same independently checked PCM
fixtures and retains per-process logs and captures:

```bash
scripts/e2e/run-source-group --binary target/debug/franken-speaker \
  --output-dir build/source-group-new-run
```

This checks two- and three-member local groups and wrong-key member
isolation. It neither discovers Sonos devices nor establishes physical
output synchronization, native service support, or production group control.

### Replay offline stereo RTP audio into a group

A finite `rtpdump` 1.0 recording of clear RTP/L16 media can supply the
samples for the same host group. Use the payload type and clock rate from
the source's negotiated profile. For a dynamic payload type of 97:

```bash
python3 scripts/playback/group.py --binary target/debug/franken-speaker \
  --rtp-l16 build/synthetic.rtpdump --rtp-rate 48000 --rtp-payload-type 97 \
  --members 2 --output-dir build/rtp-group-run
```

The input is stereo, signed big-endian 16-bit PCM at 48 or 44.1 kHz. For
the 44.1 kHz stereo profile use `--rtp-rate 44100` and either static payload
type 10 or the negotiated dynamic value. The supervised host FFmpeg process
converts the admitted PCM once for all rooms. The output has
`ceil(source_frames × 48000 / 44100)` frames. The private converter input
has 64 trailing zero frames for filter context, including on very short
captures. The published output ends at the source duration. The receipt
includes separate native and canonical PCM digests, the source clock rate
and the converter's completion record. The 48 kHz path copies samples
directly into the group transport.

A run
accepts one SSRC, 8 MiB of input, 16,384 records and up to 16 sequence
positions of reordering. The coordinator restores sample order across sequence
and timestamp wrap, removes byte-identical duplicates, and checks the RTP
timestamp increment against every packet's frame count before starting any
renderer. Gaps, source changes, truncated captures and conflicting duplicates
fail admission. The first RTP sample maps to the group's new presentation
anchor. The receipt records the source clock, sequence and packet counts.
An interleaved RTCP Sender Report for the media SSRC also supplies an NTP
anchor. With one report the coordinator projects frame zero at the nominal
rate. With multiple reports it uses the slope of the adjacent pair nearest
frame zero, handling RTP and NTP wrap. The receipt retains the full 64-bit
sender time as hexadecimal alongside the independently chosen local group
anchor. The replay profile admits reports within 60 seconds of the captured
media and requires successive clock rates to agree within 1% of nominal.
Zero sender times and unrelated senders supply no clock mapping.
Only sanitized synthetic captures belong in tests. This path exercises the
media portion of a receiver offline. AirPlay discovery, pairing, encryption
and physical output qualification remain separate work.

### Protected output through the retained HAL model

An explicit build with the `harness` feature also provides
`--source-loopback-render`. This receiver carries the same authenticated
finite source through N04 playout, D03 resampling, D02 per-driver protection,
and the retained HAL model. Select the synthetic two-channel Play:1 or
five-channel Play:5 profile with `--board play1` or `--board play5`.
The default device build excludes this adapter.

The receiver accepts `KEY` and `START sender-control anchor-ns frame-count`
on stdin. Its finite horizon is bounded to one million source frames.
`END frame-count` permits completion after sender credit has drained; `STOP`
cancels the source. Completion and cancellation both retain buffers until
the HAL acknowledges stop. Output is created exclusively and exported as
JSONL with every submitted big-endian driver sample, channel count, frame
position, and nominal presentation time. A capture limit or outstanding
buffer cannot be reported as a complete capture. Successful completion also
requires every declared source frame: a naturally finished timeline that
concealed a missing packet or filled a short packet with silence is refused.
Settled partial output remains available for diagnostics.

Run the protected-output check against an already built harness executable:

```bash
scripts/e2e/run-source-protected --binary target/debug/franken-speaker \
  --output-dir build/source-protected-new-run
```

It runs five process cases: Vorbis/Play:1, longer MP3/Play:5, wrong-key
rejection, a short authenticated packet, and a missing middle packet. The
two incomplete-source cases require the receiver to refuse success after
the finite timeline has naturally finished and the HAL has released every
buffer. An independent Python scalar filter chain checks every driver sample
in the complete-source cases, including startup fades and finite tail
padding, against the committed codec references. The comparison performs
no alignment search, trimming, or amplitude rescaling. It also checks exact
frame/channel ordering, the complete source horizon, acknowledged stop,
and zero remaining buffer custody.

The board calibration, HAL, device tick mapping and render-cost input are
explicit host fixtures. Capture copies allocate on the host. These results
do not qualify a real driver, acoustic calibration, distributed clock,
physical playback, native provider, or target real-time/memory budget.

## Safety and scope

This repo never touches hardware. Flashing, device experiments and
unlock/exploit work are human-led and live in the frankensonos project
(`docs/SCOPE.md` there). Activation of anything onto a speaker is bead U03:
a human-led runbook with rollback.

Public repo hygiene: no real IPs, MACs, serials, household IDs, captures,
keys or firmware images. Raw captures live in git-ignored `.local-real/`.

Memory-safety contract: `forbid(unsafe_code)` in application, protocol and
DSP crates; minimal audited `unsafe` only in platform crates (startup, MMIO,
DMA), per the assessment.

## Working on this repo

`AGENTS.md` is the onboarding path. The tracker is beads: `br ready --json`
shows actionable work, `br show <id> --json` gives scope and acceptance
criteria, and each bead's owned outputs (a contract doc under
`docs/contracts/` plus code) land as the bead is worked. Beads commit
alongside code (`br sync --flush-only` before `git add .beads/`).

## Related

- [FrankenSonos](https://github.com/Dicklesworthstone/frankensonos): the live
  host-side controller and daemon; its docs hold the installed-firmware
  ground truth and the human-led hardware process.
- asupersync, franken_kernel, frankenlibc, frankenfs, franken_remote: the
  franken library stack; bead P06 owns extracting the portable subsets.

## License

MIT with an OpenAI/Anthropic rider; see [LICENSE](LICENSE).
