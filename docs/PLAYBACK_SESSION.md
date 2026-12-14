# Control a local playback session

`scripts/playback/session.py` keeps a bounded queue of local audio excerpts under
one command owner. It supports play, pause, resume, halt, absolute seek, queue editing,
entry selection, next, previous and stop. Each run uses the existing localhost group transport and
receiver completion checks. A replacement run starts only after the old group
has independently confirmed its stop.

This is a host development controller. It produces the same software captures
as `scripts/playback/group.py`; it does not play through a physical audio device
or implement a Spotify, AirPlay or other native provider session.

## Start a session

Use a built `franken-speaker`, Python 3.11+ and a local 48 kHz, stereo,
signed 16-bit PCM WAV. Select a finite range in stereo frames:

```bash
python3 scripts/playback/session.py \
  --binary target/debug/franken-speaker \
  --input program.wav --start-frame 48000 --frames 192000 \
  --members 2 --output-dir build/session-001
```

The controller snapshots the source and starts paused. It reads one JSON command
per line from stdin and writes JSON events to stdout. In a terminal, enter:

```json
{"seq":1,"command":"play"}
{"seq":2,"command":"pause"}
{"seq":3,"command":"resume"}
{"seq":4,"command":"seek","frame":96000}
{"seq":5,"command":"status"}
{"seq":6,"command":"stop"}
```

Send commands while the session is running. Closing stdin requests an orderly
stop and exits. `stop` also exits. SIGINT and SIGTERM use the same observed
group shutdown; the process exits 130 or 143 respectively after cleanup.
Piping all commands at once is valid, but a later pause or stop can interrupt a
start before any receiver begins. A controlling application should wait for the
corresponding `completed` event before issuing the next dependent command.

New `seq` values must be strictly increasing integers from 1 through
9,007,199,254,740,991. Retrying an identical command with a retained sequence
replays its latest accepted, completed or rejected event with `replayed: true`.
It never repeats the operation. Reusing a sequence with different command fields
is rejected as `sequence_conflict`; the original result remains intact. A
structurally valid command consumes its sequence even when its operation is
unavailable. Use a new sequence to retry with corrected arguments.

Clients can also reconcile a lost acknowledgment without resending a mutation:

```json
{"seq":7,"command":"result","result_seq":4}
```

The completed response contains a bounded `result` with the earlier command,
sequence, event and observed state or rejection reason. An `accepted` result
still means pending; it does not imply START or STOP completion. Result queries
never recursively include prior query results. The controller retains the latest
128 results, pins pending commands until they terminate, and refreshes completed
results when their terminal observation arrives. A query can retrieve the oldest
available result even when recording the query evicts that entry. Evicted
sequences remain stale and cannot execute again; an unavailable query is rejected
as `result_unavailable`. This cache belongs to the running controller and does
not restore authority or command results across process restarts.

Command traffic has no lifetime quota: repeated status checks, result queries,
retries and rejected requests cannot exhaust the owner's control lifetime.
Each owner checkpoint processes at most one command, and the existing bounded
input, output and result buffers continue to protect playback progress. Media
capacity and receiver-attempt limits still apply independently.

## Control a continuous album

`--album` connects the continuous receiver coordinator to the stdin controller
and attachable service. It accepts the `ffw.program-playlist.v1` whole-file
manifest, up to 128 songs and two hours of canonical 48 kHz stereo PCM16 audio.
Every original is pinned and decoded before the owner becomes ready. Add
`--decode` for FLAC, MP3, Ogg, AAC or M4A; omit it for canonical WAV files.

```bash
python3 scripts/playback/session.py --binary target/debug/franken-speaker \
  --album album.json --decode --members 2 --output-dir build/album-session-001
```

Replace `session.py` with `session_server.py` for an independent controller
connected through its private Unix socket. The shipped `session_client.py`
uses the same leases, command sequences, replay and result reconciliation.
All receivers in an album selection must use the `prepared` profile. A saved
group uses `--room-catalog rooms.json --group downstairs` in place of `--members`.
`--start-frame` optionally selects the initial absolute album position, without
discarding earlier songs from the admitted inventory.

The owner starts paused. Its `mode` is `album`, and `capabilities` lists the
supported command names. For example:

```json
{"seq":1,"command":"programs"}
{"seq":2,"command":"select_program","program":4}
{"seq":3,"command":"seek_program","program":4,"frame":1440000}
{"seq":4,"command":"play"}
{"seq":5,"command":"mix","ramp_frames":4800,"master":{"gain_percent":70}}
{"seq":6,"command":"pause"}
{"seq":7,"command":"resume"}
{"seq":8,"command":"next_program"}
{"seq":9,"command":"halt"}
{"seq":10,"command":"stop"}
```

Choose a frame that exists in the selected song and wait for dependent command
completions. Frames count stereo samples at 48 kHz. `seek` addresses the current
song, `seek_program` names a one-based song, and `seek_queue` addresses the whole
album. `next`/`previous` and `next_program`/`previous_program` select adjacent
songs. `halt` stops playback and returns to the current song's start while
retaining the owner. At natural album completion the owner stays available;
`play` or `resume` from the final endpoint restarts the album.

The `programs` response uses four-song pages, includes `mode: "album"`, and
retains original song IDs and absolute album intervals. Pass its `queue_revision`
when requesting later pages or when a navigation command depends on that view.
The revision changes when the current song changes, so a client cannot assemble
pages from incompatible current positions. The shipped client collects all
pages and preserves the finite mode's smaller admission limits.

While playing, `queue_frame` and `program_frame` are unknown. Status exposes
separate `transport.credit_frames` and `transport.verified_frames` relative to
the current attempt's `attempt_start_frame`. Credit describes acknowledged
transport progress; verified frames describe a contiguous prefix of completed
and independently checked software captures. Neither is an audible position.
An overlapping successor cannot advance these counts past an incomplete
predecessor.

Pause or a replacement command cancels both possible receiver windows and
waits for every old receiver supervisor to retire. An unconfirmed STOP ends
the owner without any replacement. A confirmed STOP supplies an automatic
resume cursor only when all stopped source positions form one common,
contiguous prefix. Otherwise the owner remains paused with an unknown cursor;
an explicit seek chooses a new position after retirement. Playback is continuous
between normal receiver windows; these deliberate control transitions begin
new stream identities and a new presentation timeline.

Seeks reuse the admitted canonical PCM and verify its hashes before launch.
Only partial edge windows are copied, so a seek does not decode or copy the
whole album again. `attempt-NNNN/audio/` holds each completed attempt's checked
WAVs and summary, with a rebased playlist retaining original song numbers and
the first song's original offset. Interrupted attempts retain their individual
receiver evidence but do not publish a completed album capture.

Live `mix` commands use one shared source envelope across overlapping windows.
Only observed applied changes become the settings inherited by a later attempt;
unapplied commands are rejected on retirement. Paused mix changes are stored
for the next start. Static `--mix` plans are accepted; scheduled initial changes
are rejected because interactive seeks would change their meaning.

Catalog-backed album sessions support the same saved-group command and custom
room selection as the finite owner:

```json
{"seq":11,"command":"group","group_id":"upstairs"}
{"seq":12,"command":"group","group_id":"downstairs","rooms":[19,900]}
```

The service's read-only `catalog` query lists the pinned presets and full room
labels. Admission checks every distinct album window horizon and requires
prepared profiles before disturbing current output. Selecting the same group
and room set reports `group_unchanged` without another attempt. Other selections
wait for every old receiver's confirmed STOP and completed cleanup, including
removed rooms. The new group automatically starts the remaining album only
when the old group's common source position is exact; an unknown position
selects the new group but leaves it paused for an explicit seek. Applied master
settings persist, and room gain, mute and routing follow their stable IDs when
rooms leave and return. Paused group changes preserve the selected position.
The pinned catalog is rechecked after retirement and at receiver startup; a
changed snapshot prevents the replacement and preserves the previous selection.

### Restore a stopped continuous album

Add `--checkpoint-on-stop` to an album session or service to preserve its
prepared audio, complete song map, selected song and absolute stopped position,
group and custom membership, and applied master/room gain, mute, routing and
standby settings. Retained settings for rooms that left the selected group also
survive. Publication requires confirmed STOP from every old receiver, completed
worker retirement, successful controller cleanup, and verified source custody.
Wait for the old process to exit: a `stopped` event alone does not establish
that `checkpoint.json` was durably published.

```bash
python3 scripts/playback/session.py --binary target/debug/franken-speaker \
  --album album.json --decode --members 2 --output-dir build/saved-album \
  --checkpoint-on-stop

python3 scripts/playback/session.py --binary target/debug/franken-speaker \
  --restore-album build/saved-album --output-dir build/restored-album \
  --checkpoint-on-stop
```

The restore source is a previously stopped album's run directory. The same
arguments work with `session_server.py`. The new owner verifies the complete
manifest, every canonical WAV and PCM digest, selected catalog membership and
retained mix, then copies only the admitted canonical windows and optional room
catalog into a new private directory. It does not need the original files or a
decoder. Source, decode, range, group, mix and compact-restore overrides are
rejected; select new playback intent with ordinary commands after startup.

Restoration always starts paused. A known cursor resumes at the exact saved
sample only after an explicit play/resume command. An unknown cursor remains
unknown, with the selected original song retained for a subsequent explicit
seek. The new owner has fresh attempt and command counters, result history,
service identity, receiver credentials and presentation timeline. Saved failure
history remains visible; `previous_exit_code` records the old invocation's
outcome while the new invocation starts with its own exit status.

This is an orderly-stop checkpoint, not automatic crash recovery. Existing
checkpoints are never replaced. Source and directory fsyncs precede exclusive
manifest publication; interrupted preparation never reports a durable success.
The new `ffw.album-session-checkpoint.v1` schema keeps the album's own limits:
128 songs, 720 canonical windows, two hours, a 256 KiB manifest, and at most
1,382,431,680 canonical WAV bytes, plus a 64 KiB room catalog. Copying uses
bounded chunks and validation uses at most one audio window at a time. The
finite session's smaller admission limits remain unchanged. Checkpoints detect
accidental corruption and enforce local file custody; they do not authenticate
an untrusted producer or preserve live output authority.

### Recover a continuous album automatically

Add `--recover-attempts 1`, `2` or `3` to a new or restored album session to
enable the shared [bounded retry policy](#retry-a-transient-transport-failure-automatically).
The default remains zero. Eligible transport/process failures must occur after
observed START, during playback, with clean retirement of every overlapping
worker and confirmed STOP from all original rooms. The complete attempted
suffix must have one exact common source prefix; a completed predecessor does
not hide a hole followed by output from a successor window.

Recovery stays paused for 250, 500 and 1,000 ms before successive retries.
`recovery_scheduled`, `recovery_retry` and `recovery_cancelled` are accepted by
the shipped client, and `status`/service snapshots expose the lifetime budget.
The new attempt uses fresh transport credentials and an anchor and starts only
the remaining samples. Commands already queued are processed before dispatch.
An admitted pause, halt, seek, play/resume, changed group or stop cancels the
timer; queries, rejected commands and identical sequence retries do not.
Applied room controls survive. Mix changes made while paused update the next
attempt without requiring a new retry timer.

An unapplied mix command, pending playback transition, unknown cursor,
unconfirmed STOP, source/catalog change, setup/cleanup error, or capture
validation failure cannot authorize automatic replay. Exhausting the lifetime
budget leaves the owner paused; a successful retry never replenishes it or
erases failure history and the nonzero exit status. A restored owner always
starts paused and requires a fresh explicit `--recover-attempts` opt-in.

Album mode has a fixed song inventory. Queue edits,
imports and repeat are unavailable in this mode. It permits up to 256
receiver attempts and retains the existing 128 command results. A transport
failure with confirmed retirement leaves the owner paused for explicit recovery
unless the optional bounded retry policy admits another attempt. The failure
keeps the final exit status nonzero. Closing stdin, `stop` or a signal
retires active receivers before the owner exits.

The source-selection and retirement tests run with
`PYTHONPATH=scripts/playback:tests/playback python3 -m unittest test_album_view test_album_evidence test_album`.
The observed result for this change was 36 passing tests. The independent process
fixtures exercise actual command pipes, localhost media transport, receiver STOP
and exported sample comparisons; they validate the host process contract and
software captures, not hardware rendering or acoustic continuity.

## Start before choosing media

Use `--empty` to start an owner without an input file or seed queue:

```bash
python3 scripts/playback/session.py --binary target/debug/franken-speaker \
  --empty --members 2 --output-dir build/empty-session
```

The attachable `session_server.py` accepts the same option. The owner exposes
its controls immediately after preparing its room configuration and import
worker. It starts no receiver. `--room-catalog`, `--group`, `--mix` and receiver
profiles can be configured before choosing media. `--decoder-binary` configures
future decoded imports; `--decode`, `--frames` and a nonzero `--start-frame`
are incompatible with empty startup.

An empty owner is `paused` with no selected entry, track or program. The cursor
fields are `null`, queue/program frame totals are zero, and `resume_available`
is false. Queue and program inspection return empty lists. Play, resume and
navigation return `queue_empty` until an entry is available. Status, room and
mix changes, source imports, pause, halt and stop remain usable.

The first successful excerpt, whole-program or RTP import selects its first
entry at frame zero and remains paused. Send `play` to start it. A failed or
cancelled first import leaves the empty owner available for another request.
This separates service startup from the controller's eventual media choice.

## Play a whole local program

Use `--program` to load a complete 48 kHz stereo PCM16 WAV into the queue:

```bash
python3 scripts/playback/session.py --binary target/debug/franken-speaker \
  --program music.wav --members 2 --output-dir build/program-session
```

Add `--decode` for a complete WAV, FLAC, MP3, Ogg, ADTS AAC or supported
M4A source. FFmpeg opens the pinned source once, converts it to 48 kHz
stereo PCM16, and decodes through EOF. Use `--program` without `--frames`;
container duration metadata is optional. Decoded input files have a 32 MiB limit.
Empty audio, incomplete sample frames, excess duration and decoder failures
abort startup before any room receives START.

The owner starts paused. Send `{"seq":1,"command":"play"}` to play from the
first sample through the final sample. The same option works with
`session_server.py`. A program occupies one queue entry per ten seconds,
up to 32 entries (5 minutes 20 seconds). The last entry can be shorter.
Each entry starts a new receiver run with a fresh presentation anchor, so
listeners can hear a gap at each boundary. Seek positions are relative to
the selected entry. To seek directly to 31 seconds in the current queue,
send `{"seq":2,"command":"seek_queue","frame":1488000}`. The startup `session.json` records each entry's
`source_start_frame` in the original program.

Admission opens the source once and copies consecutive PCM ranges into
immutable WAV snapshots. It checks the source for concurrent changes before
advertising readiness. Direct PCM WAV input and retained canonical files
each have a 64 MiB ceiling. Once ready, the owner can play, edit, checkpoint and restore
the queue after the original file moves or changes.

## Start with a whole-file playlist

Use `--program-playlist` to start with several complete local songs, without
measuring their durations or specifying excerpt ranges. Save a manifest such as
`selection.json`:

```json
{
  "schema": "ffw.program-playlist.v1",
  "tracks": [
    {"path": "first-song.flac"},
    {"path": "second-song.wav"}
  ]
}
```

```bash
python3 scripts/playback/session.py --binary target/debug/franken-speaker \
  --program-playlist selection.json --decode --members 2 \
  --output-dir build/program-playlist-session --checkpoint-on-stop
```

The same arguments work with `session_server.py`. Each manifest row contains
only `path`; relative paths resolve against the manifest's directory. `--decode`
converts every whole file to 48 kHz stereo PCM16 through verified EOF. Omit it
when every input is already a canonical WAV. `--program-playlist` is exclusive
with other startup source options, and does not accept `--frames` or a nonzero
`--start-frame`. `--playlist` retains its finite excerpt manifest format.

All inputs are pinned and snapshotted before decoding. Preparation uses one
60-second deadline, and every song must finish before the owner advertises
readiness or exposes its service socket. A malformed later file or an exceeded
limit rejects the complete selection. The owner starts paused; send `play` to
begin. A song retains one source-program identity across its ten-second
segments, so `next_program`, `previous_program`, and `seek_program` address the
original songs. The startup `session.json` records the admitted manifest hash,
each segment's `source_program`, and its `source_start_frame` within that song.

The complete selection must fit 32 source segments and 32 queue entries after
segmentation. Raw WAV inputs have a 64 MiB per-file limit; decoded inputs have
a 32 MiB per-file limit. Retained input snapshots share a 64 MiB pool, and
canonical output shares another 64 MiB pool. These startup reservations carry
into later imports and ordinary checkpoint restores. Original files and the
manifest are no longer needed after admission. Room/mix settings, program
identity, queue edits and position use the existing checkpoint/restore flow.
Each segment still starts a fresh finite receiver run with a rebuffer interval;
this option does not provide continuous or gapless playback.

## Navigate whole programs

Whole files admitted with `--program`, `--program-playlist`, `import_program`,
`replace_program`, or a runtime `ffw.program-playlist.v1` selection retain each original file's logical
program boundary even when it occupies several ten-second receiver runs.
Ordinary startup excerpts, `ffw.playlist.v1` entries, and `import` excerpts each
begin as a separate program. Segment-level commands such as `next`, `previous`,
`select`, and `seek` retain their existing behavior.

Inspect the logical queue with:

```json
{"seq":10,"command":"programs"}
```

The completed receipt's `programs` object contains `queue_revision`,
`current_program`, `offset`, `next_offset`, and up to four program rows.
Each row contains the occurrence's `program` ID, its original
`source_program` ID, the actual `entries` and `tracks`, its total `frames`,
and its `queue_start_frame` and `queue_end_frame`. Follow a non-null
`next_offset` with a new command and the first page's `queue_revision`.
Offsets after zero require that revision; omitting it returns
`program_revision_required`. A changed queue rejects the stale revision instead
of combining incompatible pages.

Use an occurrence's returned `program` ID for the following controls. For
example, if inspection returns program 4 at queue revision 7, this seeks to
15 seconds within that occurrence:

```json
{"seq":11,"command":"seek_program","program":4,"frame":720000,"queue_revision":7}
```

| Command | Effect |
| --- | --- |
| `next_program` / `previous_program` | Select the adjacent logical occurrence at its first frame, including when the current position is in an interior segment. |
| `select_program` with `program` | Select that occurrence's first segment and rewind to frame zero, including when it is already selected. |
| `seek_program` with `program` and `frame` | Seek relative to the entire occurrence using canonical 48 kHz stereo frames. |

All four commands accept an optional `queue_revision`. Supplying the revision
from inspection prevents an intervening queue edit or automatic advancement
from changing the meaning of the request. While playing, the owner confirms
every old receiver's STOP before starting the selected range with fresh
transport identity and a shared anchor. While paused, it changes selection
without starting output. An unconfirmed stop prevents a successor. A seek to an
interior segment boundary selects the next segment at frame zero. A seek to the
exact program end selects the final segment's one-past-end position without
automatically starting the following program.

Status and command receipts report `program`, `program_frames`, and
`program_frame` alongside the existing segment and queue positions.
`program_frame` is unknown while playing or when receiver evidence cannot
establish the cursor; it is never extrapolated from elapsed time.

An occurrence consists only of adjacent, successive segments from one source
program. Repeating, removing or reordering queue entries can split or combine
those runs. The occurrence ID is its first present queue entry ID, so removing
that first entry changes the occurrence's ID. The separate `source_program`
ID identifies the admitted source grouping; it is not a navigation target.
No operation fills a removed segment back in or silently merges a repeated
segment with the original program.

Whole-program import completion also reports `imported_program` and
`source_program`. Orderly checkpoints preserve these source groupings and
the queue's stable entry IDs. Older checkpoints without grouping metadata
restore each saved source as its own program. This navigation layer preserves
the existing finite receiver runs, rebuffer intervals, 32-source and 32-entry
limits, and retained-byte budgets.


### Edit complete programs

The owner can enqueue, move or remove a logical program in one transaction:

| Command | Required identity | Placement and behavior |
| --- | --- | --- |
| `enqueue_program` | `source_program` | Queue every segment of that originally admitted source group with fresh entry IDs. Optional `after_program` inserts after an existing occurrence's final segment; omission appends. |
| `move_program` | `program` | Move all entries in that current occurrence together. Optional `before_program` places it before another occurrence; omission moves it to the tail. |
| `remove_program` | `program` | Remove all entries in that current occurrence. Removing the final occurrence leaves the owner paused with an empty queue. |

All three accept an optional `queue_revision`. Use the inspected revision when
the request depends on the displayed queue. For example, if revision 8 contains
occurrence 4 and source program 1 remains admitted:

```json
{"seq":12,"command":"enqueue_program","source_program":1,"after_program":4,"queue_revision":8}
```

An enqueue recreates the original source grouping, including segments previously
removed from the queue. Its completion contains `effect: "program_enqueued"`,
`source_program`, the new occurrence's `enqueued_program`, and the complete
`imported_entries` and `affected_entries` lists. A move or removal reports
`program_moved` or `program_removed`, `affected_program`, and
`affected_entries`. Result reconciliation retains these fields.

Every changing batch consumes one queue revision. Capacity and identity checks
cover the entire batch before publication; a refusal cannot leave a prefix
inserted, moved or removed. Retrying an identical retained sequence replays its
receipt without repeating the edit. New enqueues always allocate fresh queue
IDs, including after an earlier occurrence was removed.

Moves, enqueues and removal of another occurrence preserve the current receiver,
selection and cursor. Removing the current occurrence first confirms every
receiver's STOP, then selects the first segment of the following program. At
the tail it selects the first segment of the preceding program when one remains. Selection
starts at frame zero, preserving paused or playing intent. An unconfirmed stop
leaves the queue unchanged and prevents a successor.

A move or removal acts on the occurrence currently shown by `programs`.
If earlier segment edits split a program, another occurrence from the same
source group remains independent. These operations retain admitted source
snapshots and their byte reservations. Removal releases queue-entry capacity;
the 32-source inventory and retained-byte limits still apply.

### Select a playlist from retained songs

Use `replace_programs` to choose an ordered selection from `sources`, including
repeated songs, without importing their original paths again:

```json
{"seq":13,"command":"replace_programs","source_programs":[31,1,31],"queue_revision":8,"play":true}
```

Each ID names a complete retained original program, including segments that
were previously removed from the queue. The nonempty selection may contain up
to 32 IDs; its expanded segments must fit the 32-entry queue. All IDs, capacity
and optional `queue_revision` are checked before current audio is disturbed.
Selection works even with all 32 retained source slots occupied and after
the original media and manifest have become unavailable.

When audio is active, every old receiver must confirm STOP before the owner
publishes the complete replacement in one queue revision with fresh entry IDs.
Default completion leaves its first program selected at frame zero and paused.
`play: true` completes normally only after the new START is observed; a later
pause or halt can instead produce an interrupted outcome. An unconfirmed STOP
leaves the old queue intact and prevents a successor. Pending append publication
waits for this queue transaction; an older background replacement is superseded.

Completion reports `effect: "programs_replaced"`, `stop_confirmed: true`, the
requested `source_programs`, `enqueued_programs` for the new occurrence heads,
and `enqueued_entries` for all their segments. Retained retries replay this
receipt without selecting an older queue again. Source IDs, files, original
groupings and storage charges are unchanged, as are room, mix and repeat
settings. Orderly checkpoint/restore retains the selected order and repeated
occurrences. See the attached client's
[`replace-programs`](PLAYBACK_SERVICE.md#select-retained-songs-together) command.


## Command behavior

| Command | Effect |
| --- | --- |
| `play` / `resume` | Start the selected excerpt at the known paused position, using fresh transport keys, stream identity and a common future anchor. |
| `pause` | Stop all current receivers and retain an exact shared software cursor when their terminal evidence supports one. |
| `halt` | Confirm receiver STOP and rewind the current logical program to its first frame, keeping the owner paused and available. |
| `set_repeat` with `mode` | Set natural-completion behavior to `off`, `program`, or `queue` without interrupting the current attempt. |
| `replace_programs` with `source_programs` and optional `queue_revision`, `play` | Select complete retained songs in one STOP-fenced queue replacement, allocating no source slots. Default paused; `play: true` waits for the new START. |
| `seek` with `frame` | Select an absolute frame within the current excerpt. While playing, first confirm the old group stop, then start the new range. While paused, only change the selected position. |
| `seek_queue` with `frame` and optional `queue_revision` | Seek in the complete current queue at 48,000 frames per second. Repeated entries count separately. A revision mismatch rejects a stale view. Active output must confirm STOP before a successor starts. |
| `next` / `previous` | Select the adjacent queue entry at its first frame. Continue playing only if the session was playing. |
| `queue` | Inspect the current entry, queue order, revision and number of admitted sources. |
| `programs` with optional `offset` and `queue_revision` | Inspect up to four logical program occurrences; pages after offset zero require the first page's revision. |
| `sources` with optional `offset` and `source_revision` | Inspect retained original programs independently of the queue, including after clear or restore; later pages require the first page's source revision. |
| `enqueue` with `track` and optional `after` | Insert another use of an admitted source after a stable entry ID, or append when `after` is omitted. |
| `import` with `path`, `frames` and optional `start_frame`, `decode`, `after` | Prepare a new local excerpt in the background and insert it into the queue without interrupting the current source or changing its selection or cursor. |
| `import_program` with `path` and optional `decode`, `after` | Prepare an entire local music file in the background and insert all of its bounded segments together, preserving the current playback entry. |
| `replace_program` with `path` and optional `decode`, `play` | Prepare a complete local program while current audio continues; confirm old receiver STOP before replacing the whole queue. Default to paused; `play: true` waits for the new START. |
| `import_playlist` with `path` and optional `decode`, `after` | Prepare every excerpt or whole file in a playlist manifest, then append or insert the complete selection in one revision while preserving current audio. |
| `replace_playlist` with `path` and optional `decode`, `play` | Prepare the complete playlist before confirming old STOP and replacing the whole queue. Default to paused; `play: true` waits for the new START. |
| `cancel_import` with `import_seq` | Cancel one pending excerpt, program, playlist, replacement or RTP import; complete only after producer cleanup, preserving current playback. |
| `move` with `entry` and optional `before` | Move an entry before another entry ID, or to the end when `before` is omitted. Keep the current audio and cursor. |
| `remove` with `entry` | Remove an entry. Removing the current entry first confirms STOP, then selects its successor or, at the tail, its predecessor at frame zero. Removing the final entry leaves a paused empty queue. |
| `clear_queue` | Confirm any current receiver STOP, remove every queued entry together and keep the owner paused and available. Retain admitted source snapshots and room/mix settings. |
| `select` with `entry` | Select an entry at frame zero after confirming any active group stop; selecting the current entry is a no-op. |
| `status` | Return the state, selected track, retained mix/group settings and bounded failure diagnostics. Active playback reports `frame: null`; it does not estimate the current position from a clock. |
| `result` with `result_seq` | Retrieve a retained command's latest accepted or terminal result without repeating its effect. |
| `mix` with `ramp_frames` and any of `master`, `members`, `active_rooms` | Change gain/mute for the selected rooms, observing the common source frame for live changes. |
| `group` with `group_id` | Select another group from the frozen room catalog. Stop every old member first; resume only at an exact common source position, otherwise remain paused for an explicit seek. |
| `stop` | Confirm any active group stop, emit terminal state and exit. |

Seek positions are relative to the selected excerpt, not the beginning of its
original WAV. In the first example, seeking to frame 96,000 selects frame
144,000 of `program.wav`. Seeking to the excerpt's exact end leaves it ended;
seek to an earlier position before playing again. `next` at the last entry and
`previous` at the first entry are rejected.

Position and status report `queue_frames`, the combined length of the committed
entries, and `queue_frame`, the current excerpt cursor plus the lengths of all
preceding entries. A playing or uncertain position has `queue_frame: null`.
Queue edits update these values immediately. A queue seek at an interior
boundary selects frame zero of the next entry. A seek to `queue_frames`
selects the end of the last entry. The completed seek receipt records the
admitted `target_queue_frame` and entry-relative `target_frame`.

## Halt playback while keeping the owner

Use `halt` to stop the current receivers and rewind the current logical
program without ending the command session:

```json
{"seq":20,"command":"halt"}
```

After every receiver confirms STOP, the owner selects the current occurrence's
first segment at frame zero and remains paused. The completed receipt reports
`effect: "playback_halted"` and `stop_confirmed: true`. A later `play` or
`resume` starts that program from the beginning with fresh transport identity.
Halting from an interior segment changes the selected entry and queue revision;
inspect the current revision before issuing a fenced queue edit.

Queue order, admitted sources, room selection, applied mix settings and failure
history remain available. A pending append import continues and may finish while
the owner is paused. A pending replacement is superseded by the later halt.
Status, program navigation and queue edits remain usable.
An identical retained `halt` retry only replays its receipt, including after a
later playback attempt has started.

Halting is an explicit rewind, so it can establish frame zero when a prior pause
could not establish a common cursor. It still requires confirmed STOP; an
unconfirmed stop terminates the owner with failure and prevents a successor.
`stop`, stdin closure and signals retain their terminal behavior.
With `--checkpoint-on-stop`, the checkpoint is written on terminal shutdown,
not on `halt`.

## Repeat a song or the queue

Set repeat policy independently of play, pause and selection:

```json
{"seq":21,"command":"set_repeat","mode":"program"}
```

| Mode | Behavior after successful natural completion |
|---|---|
| `off` | Advance normally, then end after the final queue entry. This is the default. |
| `program` | Finish every remaining segment of the current logical occurrence, then select its first segment at frame zero and play it again. |
| `queue` | Advance normally, then select the first queued entry at frame zero after the final entry completes. |

Program repeat uses the current committed occurrence, so a song split into
ten-second segments repeats as a song. If explicit segment edits split it into
separate occurrences, repeat follows the occurrence shown by `programs`.
Repeated occurrences keep their existing entry and source IDs; no new sources
are decoded or enqueued. Each receiver run still has a fresh transport identity
and a rebuffer interval.

`set_repeat` accepts only the three exact strings and completes with
`effect: "repeat_changed"`, `repeat` and a boolean `changed`. Repeating the
current mode succeeds with `changed: false`. Status, lifecycle events and
terminal command receipts expose `repeat`; retained retries and `result`
reconciliation preserve the originally observed policy. The setting itself
does not change the queue revision. Automatic advance or wrap to another entry
uses the ordinary selection revision rules.

Policy changes are allowed while playing, paused, ended or empty. They do not
stop receivers, seek, start an ended queue or supersede a pending prepared
replacement. Explicit next, previous, selection, seek, pause, halt, clear and
stop retain their existing behavior. Only clean natural completion can repeat;
an interrupted or failed attempt never loops automatically. The existing
256-attempt owner limit remains in force, including repeated runs.

Orderly checkpoint/restore retains repeat policy and the selected program and
cursor. Restoration remains paused; the policy takes effect after an explicit
play or resume. Older checkpoints without this field restore with `off`.
The attached client exposes the same setting through
[`set-repeat`](PLAYBACK_SERVICE.md#repeat-the-current-song-or-queue).

## Clear the queue and choose again

Use `clear_queue` to remove every queued entry in one transaction while keeping
the same owner:

```json
{"seq":21,"command":"clear_queue"}
```

During playback, the admitted queue remains intact until all old receivers
confirm STOP. This also applies while START is still pending. An unconfirmed
stop leaves the queue unchanged and fails the owner; it cannot produce a
successful clear or start a successor. Confirmed clearing reports
`effect: "queue_cleared"`, `stop_confirmed: true`, and `queue_changed: true`.
The owner becomes paused with no selected entry or cursor. Clearing an already
empty queue completes with `queue_changed: false` and leaves its revision intact.
An exact retained retry replays its old receipt and cannot clear later media.

Removing the final entry or final program also leaves this reusable empty
state. All admitted source files and original source-program groupings remain
available: `enqueue` or `enqueue_program` can select them again without decoding.
New entries receive fresh IDs, including after checkpoint/restore. The source
inventory and retained-byte limits are unchanged; clearing releases queue-entry
capacity only. The first subsequent enqueue or import selects frame zero and
remains paused until an explicit play request.

Room selection, mix and failure history remain available. An independently
pending append import continues across a clear and can later populate the empty queue,
paused. Use `cancel_import` to withdraw that separate operation. A replacement
still preparing is superseded by the later clear. An orderly
checkpoint can preserve either a never-populated owner or a cleared queue with
retained media; both restore paused without starting receivers.

## Prepare and replace the whole queue

Use one `replace_program` request to choose a new complete local program while
keeping the current program usable throughout preparation:

```json
{"seq":23,"command":"replace_program","path":"/absolute/path/next-song.flac","decode":true,"play":true}
```

`path` follows the existing local import rules. `decode` and `play` are strict
booleans, both defaulting to `false`. There are no excerpt ranges or insertion
positions. The same worker prepares and verifies the complete file through EOF;
its bounded segments must all fit the remaining source inventory. Replacing a
full 32-entry queue is allowed when enough source capacity remains, because the
new entries replace the old queue together.

An `accepted` receipt reserves the single preparation slot. Current audio,
selection and queue remain available during decoding. Invalid input, decoder
failure, insufficient capacity and cancelled preparation leave that queue
intact. Once every segment is validated, the owner reports
`source_import.state: "switching"` to attached readers and waits for every old
receiver's STOP acknowledgement. New mutations wait behind this handoff. An
unconfirmed STOP rejects the replacement and fails the owner with the old queue
still intact; it cannot start the new program or save a clean checkpoint.

After confirmed STOP, all new sources and queue entries become visible in one
transaction. The queue consumes one revision, uses fresh entry IDs, and selects
the new first sample. With the default `play: false`, completion reports paused
frame zero. With `play: true`, the command remains pending until the replacement's
actual receiver START is observed. A later pause, halt or stop can interrupt that
START; its completion then explicitly reports `outcome: "interrupted"` and
confirmed STOP instead of claiming playing state. If new receiver startup fails,
the committed new program remains available under the ordinary recoverable
playback-failure rules.

The completion reports `effect: "program_replaced"`, `stop_confirmed: true`,
`imported_program`, `source_program`, all `imported_tracks` and `imported_entries`,
and exact `imported_sources` and `imported_frames`. Result reconciliation retains
these identities. An identical retained retry replays its receipt and cannot
replace media selected later.

A later accepted pause, halt, play/resume, seek, selection, queue-changing edit,
clear, or changed room selection supersedes a replacement still preparing. The
original request receives `source_replacement_superseded`; the slot remains
busy until worker retirement, and a racing successful result is discarded.
Read-only queries, mix updates and rejected commands do not supersede it. An
already accepted explicit `cancel_import` retains its own cancellation receipts.
Once a prepared candidate owns the STOP handoff, later queued commands execute
after that publication rather than overwriting it.

Replacement retains old source files and their original program groups, so
`sources` and `enqueue_program` can reuse them. Room and mix settings survive.
It does not refund lifetime storage charges or bypass the 32-source inventory
limit. An orderly checkpoint preserves both the replacement queue and retained
sources; restoration starts paused. See the
[attached client command](PLAYBACK_SERVICE.md#replace-the-program-after-preparation)
for CLI and Python usage.

## Discover and reuse retained sources

The queue describes upcoming occurrences. `sources` describes every original
program still admitted to the owner, even when none of its entries remain
queued:

```json
{"seq":22,"command":"sources"}
```

The completed receipt's `sources` page contains `source_revision`, `offset`,
`next_offset`, and up to four `source_programs`. Each row has the stable
`source_program` ID, ordered `tracks`, corresponding `segment_frames`, and the
total `frames`. These describe the original grouping, so removing or reordering
queue segments never changes what `enqueue_program` will recreate. No local
pathname or decoder diagnostics are exposed.

Follow a non-null `next_offset` using a fresh command sequence and the first
page's `source_revision`. The revision is the admitted source count. A successful
source publication changes it; queue edits, playback, failed preparation and
cancellation do not. Later pages without a revision return
`source_revision_required`; a changed or invalid revision returns
`source_revision_mismatch`. Clients must inspect again instead of combining
pages from different inventories. Empty startup returns an empty catalog at
revision zero.

After clearing or restoring an empty queue, inspect `sources`, then use a
returned ID with `enqueue_program` and send `play`. This works after the original
input files have moved or disappeared: checkpoint restoration already verifies
and copies the retained playback files and their original program boundaries.
Source IDs belong to their owner instance, so attached clients should retain
the service identity along with the catalog.

## Pause and resume evidence

Prepared receivers report how many clean source frames they prepared before
STOP. Automatic resume is available only when every started receiver provides
the same exact prefix and its stop is confirmed. The next attempt adds that
prefix to the original excerpt offset. No transmitted packets, elapsed time or
maximum member cursor can substitute for this observation.

If members stopped at different positions, or a protected receiver can report
only consumed source and submitted output counters, the session remains paused
with `frame: null` and `resume_available: false`. `resume` is then rejected with
`resume_position_unknown`. An explicit absolute seek selects a new position;
play can follow. Confirmed STOP is still required before that replacement.

The prepared cursor describes the software PCM prefix. It does not certify
physical DAC playback. Protected renderer input consumption is deliberately not
treated as an audible cursor.

An unconfirmed stop terminates the session with failure and prevents every
successor. Accepted operations that cannot finish receive terminal rejections
with the actual stop-confirmation status, so a failed seek cannot remain
indefinitely accepted. The existing attempt directory retains `cancellation.json` or
`failure-stop.json`, including independently observed member state and any
remaining uncertainty. Process retirement alone never counts as output-stop
confirmation.

## Recover after an observed playback failure

An ordinary group playback failure no longer discards a usable command session
when every receiver has independently confirmed STOP and cleanup has completed.
The controller emits `playback_failed` with `recoverable: true` and
`stop_confirmed: true`, preserves the selected queue entry, source snapshots,
group and observed mix targets, and becomes paused. It never restarts or advances
the queue automatically after that failure unless the explicit bounded transport
recovery option below applies.

The same cursor rules apply as after pause. A common exact source prefix gives a
known excerpt-relative `frame`; send a new `resume` command to retry the remaining
samples. If the position is uncertain, the event contains `frame: null` and
`resume_available: false`. Send an explicit `seek`, then `play`, or select another
queue entry. Each attempt uses fresh transport credentials and a new shared
anchor. The failure's accepted but unfinished commands receive terminal
rejections; retrying their old sequence replays that result instead of starting
another attempt. Use a new sequence for the requested recovery action.

`status` includes `failure_count` and `last_failure`. The latter contains only
the failed attempt number and bounded `failure_kind` and `phase` codes; the
attempt's `failure-stop.json` retains the detailed observation. Recovery does
not relabel the failed attempt as successful: once a recoverable failure occurs,
the session's eventual exit status remains 1 even if a later attempt succeeds
and the user stops normally. SIGINT and SIGTERM still use exit 130 and 143.

Recovery requires the group's failure-stop schema, a matching frame horizon,
confirmed STOP and successful cleanup. Missing or unconfirmed stop evidence,
source/configuration snapshot changes, controller callback failures, failed
command/event I/O, and setup or cleanup failures remain terminal. A receiver's
process exit alone cannot satisfy the stop requirement. Unapplied mix changes
and uncommitted queue or group transitions are rejected and cleared, preserving
only settings and selections that actually took effect.

### Retry a transient transport failure automatically

Add `--recover-attempts 1`, `2` or `3` when starting either `session.py` or
`session_server.py` to permit that many automatic retries in this owner. The
default is zero. A retry requires an observed START, a transport or process
failure during playback, confirmed STOP from every old receiver, completed
cleanup, and a common exact source position strictly before the excerpt's end.
The owner also requires that no unfinished user transition or unapplied mix
change takes precedence. An accepted mute or volume change that did not reach
the source transform leaves the session paused after failure.
An uncertain audible cursor, an invalid START, a source/configuration error,
or a setup, export, controller or cleanup failure cannot authorize a retry.

Eligible failures still produce `playback_failed` and increment failure history.
The owner then emits `recovery_scheduled` and stays paused for 250 ms before
its first retry, 500 ms before its second, and 1,000 ms before its third.
Commands and signals remain serviced during the delay. A valid pause, halt,
stop, seek or other command that changes playback cancels the pending retry;
status queries and mix controls remain available. Rejected commands and exact
command retries do not cancel it. `recovery_cancelled` reports cancellation.

`recovery_retry` means the owner dispatched the retry, not that receivers have
started. The usual subsequent `started` event supplies that observation and
has `seq: null`, because no new user command caused it. The retry uses fresh
transport credentials and a fresh common presentation anchor, playing only the
remaining samples from the proven cursor. It includes a stop and rebuffer
interval; this is not seamless playback or native group rejoin.

`ready`, `status` and service snapshots include `recovery` with `max_attempts`,
`attempts`, `remaining_attempts`, and either a null `pending` or its `retry`
number and `delay_ms`. The budget counts automatic retries actually dispatched.
Cancellation before dispatch consumes none, and successful playback never
replenishes it. Exhausting the budget leaves an otherwise recoverable session
paused for explicit user action. A later successful retry retains the failure
history and eventual exit status 1.

The option belongs to this owner invocation. Checkpoint restoration preserves
failure history but requires an explicit `--recover-attempts` again to enable
automatic retries in the new owner. Existing per-session attempt limits and
all source and receiver admission checks continue to apply.

## Restore a stopped owner

Start an owner with `--checkpoint-on-stop` to save its settled queue, room
settings, source snapshots and excerpt-relative cursor on orderly shutdown.
After `stop`, wait for the owner process to exit before using the saved run.
The STOP receipt confirms receiver state. Checkpoint publication also requires
clean importer retirement and file verification. If either fails, the process
reports failure. An unconfirmed receiver STOP leaves no usable checkpoint.

A run directory containing a published `checkpoint.json` and its frozen media
can start a new paused owner. Supply a fresh output directory:

```bash
python3 scripts/playback/session.py --binary target/debug/franken-speaker \
  --restore-session build/saved-run --output-dir build/restored-run
```

The attachable `session_server.py` accepts the same options. The owner verifies
the stored file hashes, exact PCM ranges, room catalog, queue and mix, then
copies admitted files into its own private directory before reporting ready.
The queue retains the selected entry and its ID high-water mark. The new owner
uses the saved group, room controls and excerpt-relative cursor. An unknown
cursor requires an explicit seek. A fresh command sequence starts at one, and
a socket service generates a new instance identity. The owner starts no
receiver until requested. Future source imports inherit the saved byte
reservations. `--decoder-binary` may name the decoder for those future imports.

Imported RTP sources also retain their validated `rtp` metadata, including an
optional RTCP `sender_clock`. Restore binds it to the verified canonical PCM
hash and frame count. Capture and native-PCM hashes remain historical provenance;
restore does not need the original dump. Sender timing describes the captured
source. A later START chooses a fresh local presentation anchor.

### Move sound between rooms without stopping the source

Provision all potential rooms in one group. Set `active_rooms` in the initial
mix file to start with a subset. This command shifts output to rooms 19 and 701
over 480 frames, lowers the group gain by five percentage points and raises
room 19 by three points in one transition.

```json
{"seq":21,"command":"mix","ramp_frames":480,"active_rooms":[19,701],"master":{"gain_delta_percent":-5},"members":{"19":{"gain_delta_percent":3}}}
```

During playback the transition starts on one observed source frame for all
rooms. Standby receivers continue on the same timeline with silent PCM so
they can fade back in without replaying the beginning or restarting the other
rooms. An empty list puts every room on standby. All provisioned rooms still
consume transport resources and participate in delivery and STOP checks.
Use `group` for a change to the provisioned receivers.

Standby preserves each room's trim, mute and role across pauses, group
changes and checkpoint restoration. A newly provisioned room defaults to
active. Omitting `active_rooms` leaves the current selection intact.
`gain_delta_percent` takes an integer from −100 to 100, clamps the result
to 0–100, and excludes `gain_percent` on the same target. Deltas use the
last applied target even during a ramp. A rejected update has no effect.
Retry the identical sequence in the same session to avoid applying it twice.
Status shows the resulting absolute targets.

### Inspect live group delivery

During playback, both the `status` command and service snapshot include
`transport`. Its `attempt_start_frame` is the starting offset in the selected
entry and `attempt_frames` is the remaining length admitted by START.
`credit_frames` starts at zero on each attempt and advances with the minimum
authenticated transport credit across all original receivers, including a
stalled receiver. The last packet contributes only its actual frames.
Outside playback `transport` is null.

Credit can skip missing packets and lead presentation. Even a full count
cannot establish complete audio or a resume point. Active `frame`,
`program_frame` and `queue_frame` stay null. Only terminal receiver evidence
can establish the exact continuation cursor after STOP.

### Reclaim retired sources in a fresh owner

Ordinary restore retains every admitted source and its lifetime byte charges,
including sources no longer queued. To recover that capacity, explicitly add
`--compact-restore` when starting a new owner from a stopped checkpoint:

```bash
python3 scripts/playback/session.py --binary target/debug/franken-speaker \
  --restore-session build/saved-run --compact-restore \
  --output-dir build/compacted-run --checkpoint-on-stop
```

The new private run retains every complete original source program with at
least one queued segment. If only a song's final segment is queued, its earlier
segments are still copied so whole-song seeking and later reuse remain valid.
Duplicate queue entries share those retained sources. An empty queue retains
no media and starts with zero source charges.

Queue entry IDs, order, revision, selected entry, cursor and the entry-ID
high-water mark remain unchanged. Saved room groups, mix controls, repeat
policy and history also survive. Source track indices and `source_program`
IDs can change in this new owner: query `sources` again before referring to
them. An attachable service also has its usual fresh instance identity.

Each full copied WAV is charged to the new owner's source-snapshot pool;
canonical-output charges start at zero because this restore does not decode
media. The retained WAVs must fit the 64 MiB source pool, otherwise restore
refuses with `compact_snapshot_byte_limit` before creating the destination.
Future imports use the remaining source slots and byte capacity. This is a
fresh owner with fresh accounting; it does not refund a running owner's
reservations or alter the old run.

All checkpoint metadata is still validated, including metadata for retired
sources. Retired media files may be unavailable, but every segment of each
retained original program and the saved room catalog must pass the existing
hash, PCM and file-custody checks. The owner starts paused only after copying
and verifying its retained files. The flag requires `--restore-session` and is
also supported by `session_server.py`.

## Import new media into the owner

A session can admit a new local file after startup, including while playing:

```json
{"seq":8,"command":"import","path":"/absolute/path/new.wav","start_frame":48000,"frames":96000}
```

`frames` is required. Ranges use 48 kHz stereo frames; `start_frame` defaults to
zero. Without `decode`, the input must already be stereo PCM16 at 48 kHz. Add
`"decode": true` for a locally installed FFmpeg to prepare a WAV, FLAC, MP3, Ogg,
ADTS AAC or AAC/ALAC M4A excerpt using the same managed decoder as startup admission. The decoder
executable is controlled by the owner's startup configuration. Commands cannot
choose an executable or fetch a URL. Source paths must be absolute, at most
1,024 UTF-8 bytes, and refer to ordinary files; final-component symlinks are
refused. File paths and decoder stderr never appear in command receipts.

The owner snapshots and validates the new source before publishing its source
index and queue entry together. The `completed` receipt has
`effect: "source_imported"`, `imported_track`, `imported_frames`, and
`affected_entry`. It establishes queue admission. It does not establish START
or change the current frame, selected entry, group, or mix. The existing queue
advance can reach the new entry when the current attempt completes. While
paused, use `select` with the returned stable entry ID and then `play` to run
the new excerpt through the host capture path. A source published after the
queue has ended does not restart playback automatically. Optional `after`
inserts after an existing stable entry
ID; omission appends. Existing `enqueue` can reuse the new source index.

Malformed or short audio, decode failure, exhausted capacity, and invalid queue
targets reject the import while preserving the old program. An identical retry
of a retained sequence replays the original result and never copies, decodes or
enqueues again. The frozen playback bytes are hashed again before a later START;
editing the original source after admission cannot alter the imported program.

Both CLI entry points start one preparation worker before exposing the ready
owner. The worker performs snapshot copying, media decoding, hashing and file
syncing. Active owner checkpoints only exchange bounded nonblocking records
and publish memory state. At most one import is pending; another import is
rejected as `source_import_busy`. Status, queue editing, pause, seek, group
selection and mix commands remain available while preparation runs. `status`
and the socket state snapshot expose `source_import` with its sequence and
`state: "preparing"`, `state: "cancelling"` with `cancel_seq` after cancellation
is admitted, or `null` when no import is pending.

Publication revalidates the requested insertion target, current queue capacity
and selected group's receiver limits. Removing that target or selecting an
incompatible group during preparation rejects the import without partially
adding a source. Publication waits for any already-admitted queue/group handoff
to finish its STOP fence, then uses the new state. A pending retry replays
`accepted`; it does not submit another decoder job.

The inventory and queue each admit at most 32 entries. Removed queue entries do
not release source indices. Original snapshots and canonical decoded WAVs each
have a cumulative 64 MiB session budget, including startup bytes and capacity
reserved by failed or cancelled imports. Preparation reserves capacity before
writing files and retains bounded private diagnostics on failure. Each attempt
has a 60-second preparation budget and a 65-second owner-side deadline. Worker
failure disables further imports without replacing the worker during playback;
already-admitted sources remain available. An ordinary invalid file or decoder
rejection permits the next import when producer cleanup was confirmed.

Stop, stdin EOF and signals terminally reject any unfinished import, then retire
the preparer after receiver cleanup. A rejected operation cannot later publish
its result. Recovery from a playback failure also rejects pending imports;
`state: "discarding"` means the worker is still finishing a result that will be
discarded. Worker shutdown requires a clean acknowledgment, output EOF and a
successful process exit. Missing cleanup evidence makes the CLI exit nonzero;
killing the worker alone does not establish decoder cleanup. The service still
gives healthy clients a bounded opportunity to receive its observed receiver
STOP and import-rejection receipts.

### Cancel an unfinished import

Use the original import's sequence to cancel its preparation without stopping
the owner or current audio. This works for `import`, `import_program`,
`replace_program`, `import_playlist`, `replace_playlist` and `import_rtp`.
For example, to cancel import 8:

```json
{"seq":10,"command":"cancel_import","import_seq":8}
```

The cancellation has its own sequence and receipt. `accepted` means the worker
has been asked to cancel; it does not establish decoder cleanup. Both commands
remain pending and the preparation slot stays occupied until a terminal worker
result arrives. Status reports
`{"seq":8,"state":"cancelling","cancel_seq":10}` in `source_import`.
Current playback, cursor, queue, room selection and mix remain available.

Confirmed cancellation rejects the original import with
`reason: "source_import_cancelled"` and `cancel_seq: 10`, then completes command
10 with `effect: "source_import_cancelled"` and `import_seq: 8`. Those identities
also survive result reconciliation. The source is never published, including
when successful preparation races with an already accepted cancellation. A
subsequent import can reuse the same worker after this terminal observation.
Retained files and reservations from the cancelled attempt remain charged to
the bounded session storage budget and survive checkpoint/restore.

If the worker has already reported completion when cancellation is requested,
the cancellation is rejected as `source_import_already_finished` and the original
import settles normally. A target that is no longer pending receives
`source_import_not_pending`. Retrying the same retained cancellation sequence
replays its receipt; issuing another cancellation while one is pending receives
`source_import_cancel_pending`. Neither an old retry nor an old target can cancel
a later import.

A worker failure preserves its actual cause for both commands. Unconfirmed
cleanup rejects cancellation, disables further imports and makes the eventual
owner exit fail. Terminal shutdown rejects unfinished commands as
`session_stopped`, then waits for worker retirement before checkpoint publication.
An admitted cancellation alone never establishes a clean shutdown.

### Import an entire program while the owner keeps running

Use `import_program` when the entire local file should enter the queue:

```json
{"seq":9,"command":"import_program","path":"/absolute/path/next-song.flac","decode":true}
```

Omit `decode` for an existing 48 kHz stereo PCM16 WAV. The same local formats
and pinned-input checks as startup program admission apply. This command takes
no frame range. FFmpeg runs once for a decoded program and must reach verified
EOF with a successful exit before any segment enters the queue.

The worker prepares consecutive ten-second canonical WAV segments, with a
shorter final segment when needed. All segments are published in one queue
revision after rechecking the insertion target, available source/entry slots,
and the current group's receiver limits. Optional `after` inserts the entire
program after that stable entry; omission appends it. Rejection leaves the
queue and admitted source inventory unchanged. Preparation shares the one
worker slot with excerpt imports, so playback, pause, seek, mix, group and
status commands remain available.

The terminal receipt reports `effect: "program_imported"`, `imported_tracks`
(source indices), `imported_entries` (stable queue IDs), `imported_sources`
(segment count), and `imported_frames` (the complete 48 kHz frame count).
It preserves the currently selected entry and its cursor. A paused or ended
owner does not start automatically; select a returned entry and issue `play`,
or let an already-playing queue advance normally. The ordinary `seek_queue`
command can locate positions across the new segments.

Both the source inventory and queue remain bounded at 32 entries, including
existing entries. The worker receives the capacity available at submission
and rejects an oversized program instead of publishing a prefix. Canonical
bytes are reserved before each segment write; failed or canceled preparation
keeps those charges, without charging unused capacity for the rest of a short
program. Accepted segments and the complete accounting survive an orderly
checkpoint/restore even if the original media moves or changes.

Each segment still uses a separate receiver run and presentation anchor, with
a rebuffer interval. Whole-program import does not make this host capture path
gapless or replace the pending continuous receiver implementation.

### Import an offline RTP capture

An owner can import a complete, finite clear stereo L16 `rtpdump` 1.0 file
while its existing queue keeps playing:

```json
{"seq":10,"command":"import_rtp","path":"/absolute/path/capture.rtpdump","rate":48000,"payload_type":97}
```

`rate` and `payload_type` are required: rates are `44100` or `48000`, with
dynamic payload types `96`–`127`; static type `10` is also accepted at 44.1 kHz.
The command takes the complete packet timeline, so it accepts neither a frame
range nor `decode`. Optional `after` inserts after a stable queue entry;
omission appends. The ordinary local-file path rules apply. Attached clients
can use [`import-rtp`](PLAYBACK_SERVICE.md#add-an-offline-rtp-capture).

The worker validates a single SSRC, contiguous sequence numbers and timestamps,
and byte-identical duplicates. It handles sequence/timestamp wrap and reordering
within a 16-packet sequence window. Missing packets, conflicting duplicates,
source changes or discontinuous sender clocks reject the complete import.
Limits are 8 MiB per dump, 16,384 RTP/RTCP records, 128 RTCP sender reports,
and 1,000,000 frames at both the native and canonical rates. The selected
group's receiver limits also apply: prepared receivers require their complete
JSONL capture to fit 4 MiB, which admits roughly ten seconds. The actual final
horizon is checked before publication; the owner never truncates an oversized
capture or divides it into separate receiver runs. This remains an offline
synthetic host capture path with no live RTP endpoint.

At 48 kHz, validated L16 samples become canonical stereo PCM16 without a
decoder. At 44.1 kHz, the worker runs the configured FFmpeg converter against
its private, hashed native-rate WAV and verifies the output length, EOF and
successful decoder exit. The canonical frame count is
`ceil(source_frames * 48000 / 44100)`. Converter padding supplies resampling
context; it adds no frames to playback. The `rtp` object in the completed
receipt and retained `result` uses schema `ffw.host-rtp-source.v1`, with separate
capture, native-PCM and canonical-PCM hashes, rates, frame counts and packet
accounting. Optional `sender_clock` records the validated RTCP mapping; 44.1 kHz
imports also include conversion evidence. These records expose no source paths
or network addresses and survive [checkpoint restore](#restore-a-stopped-owner).

Completion reports `effect: "source_imported"`, `imported_track`,
`imported_frames` and `affected_entry`. It atomically publishes one source,
one queue entry and one logical program, retaining the current selection,
cursor, group and mix. Queue advance or explicit selection and `play` can
subsequently reach it. The shared preparation slot, 32-source/32-entry limits,
preparation deadlines, insertion/group revalidation and identical-sequence
retry behavior described above all apply. A replayed sequence never rereads,
reconverts or enqueues the capture again. The raw dump is read into bounded
memory; retained canonical WAVs charge the 64 MiB canonical budget. A 44.1 kHz
import also charges its padded native WAV to the 64 MiB source budget. Both
reservations are made before writing, remain charged after failure or
cancellation, and carry into a restored owner.

### Import or replace a complete playlist while audio continues

Use `ffw.program-playlist.v1` to admit complete local music files in one
background job, without measuring durations or specifying frame ranges:

```json
{
  "schema": "ffw.program-playlist.v1",
  "tracks": [
    {"path": "first-song.flac"},
    {"path": "second-song.wav"}
  ]
}
```

Each row contains only `path`; relative media paths resolve against the
manifest's directory. Submit the saved manifest through the existing commands:

```json
{"seq":24,"command":"import_playlist","path":"/absolute/path/selection.json","decode":true}
{"seq":25,"command":"replace_playlist","path":"/absolute/path/selection.json","decode":true,"play":true}
```

`import_playlist` appends the entire selection, or inserts it after the stable
entry supplied by optional `after`. Existing selection, playback and cursor
remain unchanged. `replace_playlist` replaces the queue after confirmed old
receiver STOP, selects the first new program at frame zero, and remains paused
unless `play` is true. Its completion, START observation, supersession and
unconfirmed-STOP behavior match [program replacement](#prepare-and-replace-the-whole-queue).
The append command has no `play` option; replacement has no `after` option.

The existing `ffw.playlist.v1` format also remains accepted: each row specifies
finite `frames`, optional `start_frame`, and its local `path`. That format keeps
one independent excerpt per row. Startup `--playlist` takes that finite excerpt
format; use [`--program-playlist`](#start-with-a-whole-file-playlist) to begin
with a whole-file selection. An `--empty` owner can also accept
`replace_playlist` after startup.

`decode` is a strict boolean shared by the batch, defaulting to false for
48 kHz stereo PCM16 WAV inputs. Decoded mode accepts the same bounded local
formats as excerpt imports and converts each whole file through verified EOF.
The configured worker pins and snapshots every input before any decoder runs,
checks every format before starting conversion, and uses one 60-second
preparation deadline for the whole batch. Whole files become consecutive
480,000-frame segments plus a final short segment when needed; every retained
canonical WAV starts at frame zero. Later changes to original paths cannot
alter an already prepared selection. All files must finish successfully before
publication, including the last decoder's EOF and exit status.

No prefix becomes visible if a later file is malformed, too short or fails
decoding. All entries, current group limits and the insertion target are checked
again before publication. The successful batch consumes one queue revision and
fresh entry IDs. Each whole-file row retains one original source program across
all of its segments. Program navigation, seeking, halt and retained-source reuse
address the original file, while segment controls remain available. In the
finite format, each excerpt remains its own original source program, including
repeated excerpts from the same file.

The completion reports `effect: "playlist_imported"` or `"playlist_replaced"`,
`imported_tracks`, `imported_entries`, `imported_programs` (new queue occurrence
IDs at the first entry of each original program), `source_programs` (retained
original IDs), total `imported_sources` and
`imported_frames`, and `playlist_sha256` of the exact admitted manifest bytes.
Result reconciliation preserves these fields. Replacement also reports
`stop_confirmed: true`. Identical retained retries replay the original result
without rereading or republishing the selection.

The selection has at most 32 rows and must fit the remaining 32-source inventory
and 32-entry queue **after segmentation**. Replacement can reuse all queue slots
but retains old source inventory. There is no extra one-million-frame cap on the
combined playlist. Whole files use the complete-program bounds: 64 MiB per raw
WAV, or 32 MiB per decoded source. Finite excerpts keep their 32 MiB source bound.
Source snapshots and canonical output each have a 64 MiB lifetime pool.

The worker reserves all source snapshots before writing them. Finite excerpts
also reserve their known canonical total up front; whole files reserve each
complete canonical segment before writing it. Failed and cancelled jobs retain
these conservative charges, including failures after earlier files finish.
A job that fails before producing its first segment can have zero canonical
charge. Capacity or output exhaustion rejects the whole selection rather than
publishing a truncated song. `cancel_import` cancels the entire job after
producer retirement. The preparation slot is shared with other source commands.

Orderly checkpoint/restore preserves all admitted canonical segments and their
original program groups without needing the original manifest or media.
Entries still use separate finite receiver runs with rebuffering. For attached
CLI and Python usage, see [runtime playlists](PLAYBACK_SERVICE.md#append-or-replace-a-playlist).

## Queue local excerpts

Use the existing playlist manifest shape with WAV inputs:

```json
{
  "schema": "ffw.playlist.v1",
  "tracks": [
    {"path": "first.wav", "start_frame": 37, "frames": 96000},
    {"path": "second.wav", "start_frame": 101, "frames": 144000}
  ]
}
```

```bash
python3 scripts/playback/session.py \
  --binary target/debug/franken-speaker \
  --playlist queue.json --members 2 --output-dir build/session-queue-001
```

Relative source paths are relative to the manifest. Every source is snapshotted
and admitted before any receiver starts. A malformed later track prevents the
whole queue from starting. On natural completion the controller advances to the
next entry. Each entry starts a fresh group timeline, so this queue includes
rebuffering between tracks. For sample-contiguous gapless transitions in one
finite run, use `group.py --playlist`.

The session queue permits up to 32 entries, with at most 32 MiB per source and
64 MiB of aggregate snapshots. Each entry independently obeys the one-million
frame source cap and its selected receiver's capture limit. A prepared receiver's
4 MiB JSONL limit normally restricts an entry to roughly ten seconds. A queue can
contain more than one receiver horizon because entries are separate runs.
The controller permits at most 256 attempts and 1,024 command records; it does
not provide arbitrary-length seamless streaming.

### Edit the queue while the session runs

The manifest is an immutable source inventory. Its `track` indexes begin at zero
and continue to identify the same verified excerpt after any reorder or removal.
The playback queue has separate stable `entry` IDs, initially 1 through the
number of sources. Appending the same source twice creates two distinct entries.
Removed IDs are never reused during the session.

For a session prepared with at least two sources:

```json
{"seq":10,"command":"queue"}
{"seq":11,"command":"enqueue","track":0}
{"seq":12,"command":"move","entry":2,"before":1}
{"seq":13,"command":"select","entry":2}
{"seq":14,"command":"remove","entry":1}
```

Wait for each dependent command's completion. The `queue` response contains
`queue.entries`, each with an `entry` ID and its admitted `track` index,
`queue.current_entry`, and `queue.revision`. State responses include the selected
`entry`, zero-based `queue_index`, and `queue_revision`. Edit results identify
`affected_entry`, `target_entry`, `target_track`, and whether the queue changed.
Revisions advance on actual edits and selection changes, including natural
advancement; a no-op does not advance the revision.

Enqueue, move, and removal of a noncurrent entry leave the current source,
cursor and receivers untouched. Natural completion and `next`/`previous` follow
the edited order. Selecting another entry or removing the current entry uses
the same observed STOP fence as seek: no queue selection is committed and no
successor starts if any old member's stop remains unconfirmed. A paused edit
stays paused; an active replacement starts from the new excerpt's first frame
only after the old group has stopped. An invalid edit leaves playback unchanged.

The mutable queue holds at most 32 entries and always retains at least one.
Enqueue references only the sources admitted at startup; it does not read a new
path, run a decoder, or increase snapshot storage during playback. The original
source remains available for later enqueue even after all of its queue entries
are removed. Identical sequence retries replay the retained result, including
the assigned entry ID, without inserting, moving or removing anything twice.

## Decode local audio sources

Add `--decode` to prepare local files through the existing supervised FFmpeg
decoder. An `--input` selection requires an explicit `--frames` horizon;
`--start-frame` and all queue ranges refer to the converted 48 kHz stereo PCM16
timeline. AAC and Apple Lossless in M4A use the FFmpeg `fd` input protocol
to seek in the snapshotted file. This also supports indexes written at the end
of the container. Raw AAC input must begin with an ADTS frame header.
For example, select four seconds beginning one minute into a FLAC:

```bash
python3 scripts/playback/session.py \
  --binary target/debug/franken-speaker \
  --input program.flac --decode --start-frame 2880000 --frames 192000 \
  --members 2 --output-dir build/flac-session-001
```

The same option admits a mixed queue using the existing manifest format:

```bash
python3 scripts/playback/session.py \
  --binary target/debug/franken-speaker \
  --playlist queue.json --decode --members 2 \
  --output-dir build/decoded-queue-001
```

Install FFmpeg on the host or select its executable with `--decoder-binary`,
which requires `--decode`. Omit `--decode` to retain the direct canonical WAV
path. This is an explicit host decoding mode; it adds no native firmware codec
or provider session.

Every input is opened and snapshotted before any decoder starts. The selected
ranges, receiver horizons, source-byte budget and canonical-output budget are
checked for the whole queue first. A later missing or unsupported input cannot
start an earlier decoder. Every decoder must provide exactly its declared
samples, reach EOF and exit successfully; a corrupt, short, surplus or stalled
entry prevents the session from becoming ready. Snapshotting, decoding and
canonical-file writes share one 60-second preparation deadline. Only one
bounded PCM excerpt is assembled in memory at a time.

Decoded entries have independent receiver horizons, so the queue may exceed
one million frames in total while every individual entry remains within its
receiver's limit. Source snapshots retain the existing 32 MiB per-file and
64 MiB aggregate caps. Canonical WAV output has a separate aggregate 64 MiB cap,
including file headers.

Each prepared entry starts at frame zero in its private canonical WAV. The
session inventory preserves its original source hash and converted source
offset separately from the canonical file and PCM hashes. Pausing, seeking,
resuming and navigating entries reuse those admitted samples; original source
edits do not trigger another decode or change the queue.

Before START, the group reader checks the admitted whole-file digest and reads
the selected range through the same open file descriptor. Its final file stamp
rejects in-place mutations during that work. Replacing the source between the
session's earlier check and the group's open cannot substitute different audio
under the old source identity. This binding applies to direct WAV sessions too.

## Preserve room identities and control the mix

The room catalog options match `group.py`:

```bash
python3 scripts/playback/session.py \
  --binary target/debug/franken-speaker \
  --input program.wav --frames 192000 \
  --room-catalog rooms.json --group downstairs --mix mix.json \
  --output-dir build/downstairs-session-001
```

The session snapshots the catalog and mix so source transitions preserve the
same room IDs, profiles, gain, mute and channel routing. A direct selection can
instead use `--members` and `--profiles prepared,play1,play5`. Protected profiles
require a harness-enabled binary and retain their normal admission checks.

Before each attempt, the controller verifies the selected source snapshot and
the saved configuration hashes again. Changed, replaced or missing snapshots
fail the session before another receiver starts.

### Move playback to another saved room group

A session started with `--room-catalog` can select any group in that catalog:

```json
{"seq":20,"command":"group","group_id":"upstairs"}
{"seq":21,"command":"status"}
```

To choose the individual rooms for this session, include their stable catalog IDs.
For example, this keeps the `downstairs` group name and sends its program to
rooms 19 and 900, even if that combination has no saved preset.

```json
{"seq":22,"command":"group","group_id":"downstairs","rooms":[19,900]}
```

Supply one to eight distinct IDs. The owner reads each room's receiver profile
from its frozen catalog and applies the same STOP and resume rules as a preset
switch. Reordering the same IDs leaves playback running. Status shows the
active membership, and a clean-stop checkpoint restores it. Send the group ID
alone to select the catalog preset again.

The catalog is frozen at session preparation. The controller checks the target
group and every admitted source's receiver horizon before disturbing playback.
This admission uses the bounded catalog already in memory, so a group command
does not read disk during a media checkpoint. Unknown IDs and incompatible
receiver horizons are rejected without stopping the current group. Selecting
the current group completes as `group_unchanged` without another attempt.

A different group uses a deliberate stop and rebuffer interval. Every old
receiver, including rooms absent from the new group, must confirm STOP and
retire before any new receiver starts. An excluded or disconnected room cannot
be treated as stopped merely because the new group omits it. An unconfirmed
stop leaves the original selection unchanged and terminates the session.

If all old receivers reported the same exact source prefix, the selected group
starts the remaining excerpt with fresh credentials and one new presentation
anchor. Its command completes only after every new receiver acknowledges START.
Otherwise the new group is selected but remains paused with `frame: null`,
`resume_available: false`, and `outcome: "position_unknown"`. Send an explicit
`seek`, then `play`. A group change made while already paused stays paused and
preserves any known position. This is coordinated regrouping with rebuffering;
it does not provide seamless joining of an already running receiver timeline.

Master gain and mute persist. Individual room gain, mute and routing follow
stable room IDs, including rooms that leave and later rejoin. Previously unseen
rooms start at unity room gain, unmuted stereo routing, under the retained master
settings and the selected profile's normal output protection. Up to 64 rooms'
targets can be retained, matching the catalog bound. A pending live mix change
that never reached the source transform is rejected before the group switches;
it cannot become a returning room's saved setting.

Status includes `group` with the selected ID, label and member/profile list.
State and result records include `group_id`; identical command retries replay
their retained results without another handoff. Sessions started with a fixed
`--members`/`--profiles` selection reject this command as `group_catalog_required`.

After STOP, the group owner verifies that the saved catalog still has its admitted
digest. The group reader also checks that digest against the exact bytes it
parses before provisioning receivers, so replacing the catalog between an earlier
check and its later use cannot switch member identities or board profiles. A
changed snapshot prevents the successor; the confirmed old STOP remains recorded.

The initial `--mix` file admits static settings. A file containing scheduled
events is rejected before playback, because replaying event offsets after a seek
would silently change their meaning. Use the single-run mix interface for a
predeclared timeline of scheduled changes.

### Change volume and mute during a session

The `mix` command accepts absolute group and per-room linear amplitude gains
from 0 through 100 percent, boolean mute settings, and a ramp from 1 through
48,000 frames. For example, select a 50 ms ramp at 48 kHz:

```json
{"seq":8,"command":"mix","ramp_frames":2400,"master":{"gain_percent":50},"members":{"701":{"muted":true}}}
```

Room IDs must belong to the selected group. Channel routing remains the value
chosen at admission; live commands cannot change a stereo/left/right/mono role.
Master mute and room mute keep their existing priority over gain settings.
These percentages are linear amplitude controls, not calibrated acoustic volume.

While paused, a valid command completes with
`effect: "stored_for_next_start"`. It changes the settings for the next attempt
without claiming an audible effect. While starting or playing, acceptance
places the command in a bounded, owned control pipe. Completion arrives only
when the shared PCM renderer selects the change for a source block, with
`effect: "source_mix"`, `attempt`, `applied_frame` and `ramp_frames`.
The applied frame is relative to the selected excerpt, including any seek or
resume offset. It identifies the common source transform, before delivery or
playout; it does not establish a physical output time.

An applied command's target gain/mute settings persist across pause/resume,
seek and track navigation. A new attempt starts with those targets; it does not
replay an old ramp at a different source offset. `status` includes the retained
mix settings, and result queries and identical retries retain the applied
coordinate without inserting another change.

A command still waiting in the pipe when an attempt stops or finishes receives
`mix_not_applied` and does not change retained settings. A ramp that cannot fit
before the finite source ends is rejected by the renderer, also without changing
future settings. The controller admits at most 16 pending changes; the existing
renderer admits at most 128 changes per attempt. A slow control writer cannot
block source work, and callback failures follow normal group shutdown.

## Observe accepted and completed operations

Every output record has `schema: "ffw.playback-session.v1"`:

| Event | Meaning |
| --- | --- |
| `ready` | Sources and settings are frozen; the session is initially paused. |
| `accepted` | A new command was admitted. It has not necessarily changed receiver state yet. |
| `started` | Every receiver acknowledged the same new timeline. Contains attempt, track, excerpt-relative source offset, remaining frames, stream identity, anchor and selected member IDs/profiles. |
| `completed` | The command reached its stated state. A playing state confirms START admission; it does not claim that all audio has played. Paused/stopped completions include confirmed STOP. |
| `rejected` | The command was unavailable or invalid; `reason` is a bounded diagnostic code. |
| `track_completed` | The existing group coordinator verified this attempt's complete output. |
| `queue_ended` | The last selected entry completed; the controller remains available for seek or previous. |
| `playback_failed` | This attempt failed, every receiver confirmed STOP, and cleanup completed. The session is paused for an explicit recovery command; the event includes `recoverable: true`, cursor availability and bounded failure diagnostics. |
| `failed` | Playback or stop verification failed; the controller will not start a successor. |
| `stopped` | The controller is terminating after stop, EOF or signal. |

A start interrupted before all acknowledgments receives a `completed` event
with `outcome: "interrupted"`; this does not claim that the requested playback
started. JSON commands are limited to 2,048 bytes. The controller considers at
most one command at each media checkpoint. Output is nonblocking with a bounded
queue; an unavailable or persistently stalled event consumer fails the session
and invokes normal group cleanup. Descriptor modes are restored in reverse
acquisition order, including when stdin and stdout share a terminal or duplex
socket, so final output draining remains bounded.

The private session directory contains immutable source/configuration snapshots,
a path-free source-hash inventory in `session.json`, and one `attempt-NNNN`
directory per playback attempt. Completed attempts retain their existing
`audio/session.json` and verified member WAV captures. Interrupted attempts do
not publish a complete capture.
