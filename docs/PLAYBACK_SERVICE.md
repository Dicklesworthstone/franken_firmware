# Attach to a local playback session

`scripts/playback/session_server.py` exposes the existing playback owner through
a private Unix socket. It lets applications attach, issue commands, disconnect,
and return to the same session without tying audio lifetime to one stdin pipe.
The service reuses source admission, queue edits, group switching, mix controls,
receiver stop evidence and failure recovery from the
[session controller](PLAYBACK_SESSION.md).

This is a host service over finite, admitted audio excerpts. It does not supply
native Spotify/AirPlay/tailnet services, a native fsonos endpoint, continuous
arbitrary-length streaming, seamless group joins, or physical audio output.

## Start the owner

Use the same built receiver and source options as `session.py`:

```bash
python3 scripts/playback/session_server.py \
  --binary target/debug/franken-speaker \
  --input program.wav --frames 192000 --members 2 \
  --output-dir build/attachable-session-001
```

`--playlist`, `--program-playlist`, `--decode`, `--decoder-binary`, `--room-catalog`, `--group`,
`--profiles`, and `--mix` retain the existing admission rules. Sources and
configuration are frozen before the listener is exposed. For a full local track, use `--program music.flac --decode` or
`--program music.wav` in place of `--input` and `--frames`. The owner
queues consecutive ten-second segments and starts a new receiver run per
segment. The service starts paused. It prints one startup JSON record with `event: "service_ready"`, its
`socket` path and a newly generated `session` instance ID. Subsequent playback
events travel over the control socket.

To start with several complete songs, use a `ffw.program-playlist.v1` manifest
whose rows contain only local `path` values:

```bash
python3 scripts/playback/session_server.py --binary target/debug/franken-speaker \
  --program-playlist selection.json --decode --members 2 \
  --output-dir build/playlist-service --checkpoint-on-stop
```

All songs finish admission before the socket is exposed, and the service starts
paused with original-song identities available for navigation. Relative paths
resolve against the manifest directory. Omit `--decode` for canonical WAVs.
The existing 32-segment source/queue limits, 64 MiB source and canonical pools,
60-second batch preparation deadline, and finite receiver runs still apply.
See [whole-file playlist startup](PLAYBACK_SESSION.md#start-with-a-whole-file-playlist)
for the manifest, storage rules and checkpoint behavior.

To expose a service before choosing media, replace the input options with
`--empty`:

```bash
python3 scripts/playback/session_server.py --binary target/debug/franken-speaker \
  --empty --members 2 --output-dir build/empty-service
```

The service starts paused with an empty queue and no receivers. Room selection
and static mix can be configured at startup or through an attached controller.
`--decoder-binary` can select the decoder for future imports without `--decode`.
The first successful import selects its first entry at frame zero, paused;
send an explicit play command to start it. Failed or cancelled preparation
leaves the empty service available. See
[empty startup](PLAYBACK_SESSION.md#start-before-choosing-media).

The default endpoint is `OUTPUT_DIR/control.sock`. An explicit `--socket` must
also name a new socket in a private directory owned by the current user. The
listener is owner-only. Existing paths are refused and never unlinked or reused.
Use a fresh output directory and endpoint for each owner invocation; the socket
pathname can remain after shutdown, but it grants no continuing session authority.

Clients disconnecting, closing their output pipes, or failing to read events do
not request STOP. A terminal `stop` command, SIGINT, or SIGTERM invokes the same
observed group cleanup as the stdin controller. The service gives healthy
clients a bounded final delivery interval before closing its sockets. A client
that did not receive the terminal result must retain an unknown outcome.

Temporary errors accepting a new connection, including descriptor exhaustion
or socket memory pressure, defer admission for 50 ms. Existing clients retain
their control and event paths while playback continues. The idle owner avoids
spinning on a pending connection during that interval. Raw `hello`, `state`
and `claim` responses include an `admission` summary with a saturating failure
count, the last bounded error category and `retry_after_ms`. Permanent listener
faults still fail the owner through its normal observed cleanup path.

To keep settled playback state across service restarts, add
`--checkpoint-on-stop` to the server command. After the old process exits,
start `session_server.py` with `--binary`, `--restore-session OLD_RUN` and
`--output-dir NEW_RUN`. The fresh service starts paused at the saved entry
and cursor. Discover its new instance ID and socket from `service_ready`.
See the [checkpoint and restore guide](PLAYBACK_SESSION.md#restore-a-stopped-owner).

For continuous `--album` owners, use `--restore-album OLD_RUN` instead of
`--restore-session`. It preserves the full prepared album, selected song and
stopped cursor, custom room membership and retained room settings. The new
service verifies and copies the canonical audio, starts paused, and issues a
fresh service identity. Original media and decoder availability are unnecessary.
An unknown stopped position still requires an explicit seek. See
[album checkpoint restoration](PLAYBACK_SESSION.md#restore-a-stopped-continuous-album)
for durability, bounds and the required orderly shutdown.

Add `--compact-restore` to that restart command to retain only complete source
programs needed by the saved queue and recover retired source capacity in the
new owner. Queue entry IDs, order, cursor, room controls and repeat policy are
preserved. Query `sources` again after discovering the new service instance:
source indices and source-program IDs may change. The old run remains intact.
See [compact restore](PLAYBACK_SESSION.md#reclaim-retired-sources-in-a-fresh-owner)
for the file checks and fresh byte accounting.

For bounded recovery after an interrupted transport, start the server with
`--recover-attempts N` (zero by default, at most three per owner). A retry needs
confirmed STOP, clean receiver retirement and an exact shared resume position;
it receives fresh transport credentials and does not erase the failed attempt.
The command service remains responsive during retry delays, and a valid pause
or playback change can cancel the retry. Snapshots and `status` expose its
remaining budget and pending state. See
[automatic transport recovery](PLAYBACK_SESSION.md#retry-a-transient-transport-failure-automatically)
for eligibility, events and restart behavior.

## Use the client

`scripts/playback/session_client.py` provides both a standard-library Python API
and a CLI. It attaches to an existing owner and exits without ending playback.
For example, run these commands from another terminal:

```bash
python3 scripts/playback/session_client.py --socket build/attachable-session-001/control.sock status
python3 scripts/playback/session_client.py --socket build/attachable-session-001/control.sock queue
python3 scripts/playback/session_client.py --socket build/attachable-session-001/control.sock \
  command '{"command":"play"}'
python3 scripts/playback/session_client.py --socket build/attachable-session-001/control.sock \
  command '{"command":"pause"}'
```

Supply the same command fields as the stdin controller, omitting `seq`; the
client obtains the next sequence while holding the writer lease. This includes
queue edits, seeking, saved-group selection, and live mix changes. It renews the
lease while awaiting results and releases it before writing CLI output. A
blocked output consumer therefore cannot retain writer authority.

By default, `command` waits for an observed `completed` or `rejected` receipt.
A completed `play` establishes START admission, while track completion is a
later event. `command '{"command":"play"}' --no-wait` returns the `queued`
receipt and closes; retain its `session` and `seq` for reconciliation.

If a connection fails after a possible write, the CLI emits `outcome_unknown`
with that exact instance and sequence. Query them without issuing another
mutation:

```bash
python3 scripts/playback/session_client.py --socket build/attachable-session-001/control.sock \
  --session INSTANCE_FROM_RECEIPT result 3
```

An identical deliberate retry uses `command JSON --seq 3` together with the
same `--session`. The client refuses an externally supplied sequence without
that instance fence. It never silently assigns a new sequence to an uncertain
request. A stale service instance, unavailable receipt, or connection failure
cannot establish that the original mutation did not happen.

The `events --after CURSOR` operation returns a bounded retained prefix through
the subscription acknowledgement's cursor. Use the returned cursor for the
next call. Add `--wait 5` to wait up to five seconds for the next live event when
no retained event is available:

```bash
python3 scripts/playback/session_client.py --socket build/attachable-session-001/control.sock \
  events --after 7 --wait 5
```

Retained events return immediately. An idle deadline returns an empty `events`
array and the unchanged cursor, so callers can wait again without inventing an
observation. Waiting uses neither a writer lease nor a playback sequence. The
overall `--timeout` still bounds connection, replay, and idle waiting together.
A waiting client can return a terminal shutdown event even if the owner closes
the socket immediately after sending it. After a reported history gap, read
`status` and subscribe after the cursor paired with that snapshot; reconcile
outstanding command receipts separately.

| CLI exit status | Meaning |
| --- | --- |
| `0` | Read succeeded, command completed, or `--no-wait` received transport admission. |
| `1` | Local, connection, protocol, or transport refusal. |
| `2` | The playback owner rejected the command; argument-parser usage errors also use `2`. |
| `3` | The mutation's outcome is unknown after a possible write. |

The Python entry point is `SessionClient(socket_path, expected_session=None,
timeout=10)`. Use it as a context manager and call `status()`, `queue()`,
`result(seq)`, `events(after, wait_timeout=0)`, or
`command(payload, seq=None, wait=True)`.
`OutcomeUnknown` exposes `.session`, `.seq`, and a bounded diagnostic `.code`.
Explicit reconnects through the same client instance retain its original
service identity. Calls are synchronous and admit one caller at a time. Each
operation has a finite deadline, configurable above zero and at most 60 seconds.

### Halt and replay the current program

The `halt` operation stops playback, rewinds the current logical program and
keeps the same service instance available:

```bash
python3 scripts/playback/session_client.py --socket build/session/control.sock halt
python3 scripts/playback/session_client.py --socket build/session/control.sock status
python3 scripts/playback/session_client.py --socket build/session/control.sock \
  command '{"command":"resume"}'
```

The Python method is `client.halt(seq=None, wait=True)`. Its completed receipt
reports `effect: "playback_halted"`, confirmed receiver STOP, a paused state and
program frame zero. Resume starts a fresh receiver attempt from the current
occurrence's first segment. The queue, frozen media, selected rooms, applied mix
and any pending append import remain in the running owner. A slow replacement
is superseded by this later halt. A halt never requests a
terminal checkpoint or releases the service instance.

The CLI accepts `--no-wait` and fenced `--seq` with the same lease and result
reconciliation rules as other mutations. Replaying a retained halt sequence
cannot stop a later attempt. An unconfirmed STOP still fails the owner; only a
completed halt establishes a reusable paused session. To end the service, use
the terminal `stop` command.

### Repeat the current song or queue

```bash
python3 scripts/playback/session_client.py --socket build/session/control.sock \
  set-repeat program
python3 scripts/playback/session_client.py --socket build/session/control.sock \
  set-repeat queue
python3 scripts/playback/session_client.py --socket build/session/control.sock \
  set-repeat off
```

The Python method is `client.set_repeat(mode, seq=None, wait=True)`. `program`
repeats the complete current logical occurrence after its last segment;
`queue` wraps after the final entry; `off` restores ordinary queue completion.
The command changes policy without stopping, seeking or starting audio, and
is also usable on an empty or ended owner. It uses the normal writer lease,
instance fencing, `--no-wait` and exact `--seq` retry rules.

Completion reports `effect: "repeat_changed"`, the chosen `repeat` and whether
it `changed`. This acknowledges the policy, not a new playback START. A retry
replays its original receipt without reapplying an older mode. Status and
events expose the current policy. Checkpoint/restore preserves it while
remaining paused; older checkpoints default to `off`.

Explicit pause, halt, selection and stop retain their ordinary behavior.
Failures and interrupted attempts never trigger a repeat. The existing finite
receiver runs, rebuffering and 256-attempt session limit still apply. See
[repeat behavior](PLAYBACK_SESSION.md#repeat-a-song-or-the-queue) for occurrence
boundaries and queue revisions.

### Clear playback and keep the service

Use `clear-queue` to return to a paused empty queue without replacing the owner:

```bash
python3 scripts/playback/session_client.py --socket build/empty-service/control.sock clear-queue
python3 scripts/playback/session_client.py --socket build/empty-service/control.sock \
  import-program next-song.wav
python3 scripts/playback/session_client.py --socket build/empty-service/control.sock \
  command '{"command":"play"}'
```

The Python method is `client.clear_queue(seq=None, wait=True)`. Completion reports
`effect: "queue_cleared"` only after any active receivers confirm STOP; the owner
then remains paused with no selected entry or resumable cursor. An already empty
queue completes without changing its revision. The ordinary `--no-wait`, fenced
`--seq`, lease and unknown-outcome rules still apply. A replay of an old clear
receipt cannot remove entries admitted later.

Removing the final entry or program also leaves the same empty state. Admitted
sources, room selection, mix settings and failure history stay available.
Enqueueing a retained source or importing new media selects its first entry
paused. An independent pending append import continues across a clear; cancel it
explicitly when its publication is no longer wanted. A pending replacement is
superseded by the clear. Empty queues, including
their retained sources and entry-ID history, survive orderly checkpoint/restore.
See the [queue clearing contract](PLAYBACK_SESSION.md#clear-the-queue-and-choose-again).

### Discover retained programs after clear or restore

The `sources` read lists original admitted programs independently of the current
queue. It remains useful after `clear-queue` or restoration of an empty queue:

```bash
python3 scripts/playback/session_client.py --socket build/empty-service/control.sock sources
python3 scripts/playback/session_client.py --socket build/empty-service/control.sock \
  --session INSTANCE_FROM_SOURCES enqueue-program 1
python3 scripts/playback/session_client.py --socket build/empty-service/control.sock \
  --session INSTANCE_FROM_SOURCES command '{"command":"play"}'
```

Use an actual `source_program` ID from the first response in place of `1`.
The Python method is `client.sources()`. It collects bounded pages into
`source_revision` and `source_programs`, validating each original program's
source indices, segment lengths and total frames. The result identifies all
retained source groupings without revealing local paths. An empty inventory
returns an empty list.

This is a reader operation: it does not claim the writer lease, consume a
playback command sequence or interrupt another controller. All pages share one
deadline and source revision. An intervening successful import causes an
explicit mismatch; queue-only changes do not. The client never returns a partial
catalog or silently retries across an inventory change. Raw socket clients use
`sources` with `offset` and, after the first page, `source_revision`.

Keep the instance ID when using a returned source ID in a separate CLI call.
A single `SessionClient` already retains that identity across reads, mutations
and reconnects. See the [retained source contract](PLAYBACK_SESSION.md#discover-and-reuse-retained-sources)
for paging and checkpoint behavior.

### Pick rooms from a running owner's catalog

`catalog` lists the frozen room IDs, labels, receiver profiles and saved group
presets. It is available to readers while another client holds the writer
lease. `status` reports the current selection. For example, these commands
inspect the choices, then move the program to two catalog rooms.

```sh
python3 scripts/playback/session_client.py --socket build/session/control.sock catalog
python3 scripts/playback/session_client.py --socket build/session/control.sock \
  command '{"command":"group","group_id":"downstairs","rooms":[19,900]}'
```

The Python API is `client.catalog()`. The wire operation `catalog` takes an
integer `offset` starting at zero and returns up to four rooms and four presets.
Use `next_offset` until it is null. Catalog reads share the client's operation
deadline and leave the command sequence untouched. An owner started without a
room catalog returns `group_catalog_required`.

### Add a new local source

The client can import media that was not in the owner's startup inventory:

```bash
python3 scripts/playback/session_client.py --socket build/attachable-session-001/control.sock \
  --timeout 60 import new.flac --decode --start-frame 48000 --frames 96000
```

The command prepares and enqueues the excerpt in the same owner while existing
playback and controls continue. It keeps the current entry, cursor, group and
mix. Its completion reports `imported_track` and the new stable
`affected_entry`; it does not start playback. While paused, select that entry
and issue `play`; during playback, the existing queue can naturally advance
into it. `--after ENTRY` chooses an insertion point.
`--no-wait` returns transport admission while preparation continues;
retain the instance and sequence for a later `result` query.

There is one preparation slot. Another import receives `source_import_busy`
while it is occupied; observing status and changing playback, mix or queue
state remain available. The status snapshot's `source_import` identifies the
pending sequence without exposing its local pathname. Disconnecting the client
does not withdraw an accepted import or stop the current audio. If a queue
target disappears or the selected group's limits no longer fit when preparation
finishes, publication is rejected and the current program is preserved.

The Python equivalent is `client.import_source(path, frames=96000,
start_frame=48000, decode=True, after=None, seq=None, wait=True)`. Relative paths
are converted to absolute paths in the client; the owner opens them on its local
filesystem. The same sequence and instance rules apply to import retries. A
timeout after a possible write is an unknown outcome, not a reason to allocate
a new sequence. See [source admission limits](PLAYBACK_SESSION.md#import-new-media-into-the-owner)
for finite ranges, snapshot budgets and failure behavior.

For a complete music file, use `import-program` without frame arguments:

```bash
python3 scripts/playback/session_client.py --socket build/attachable-session-001/control.sock \
  --timeout 60 import-program next-song.flac --decode
```

The Python API is `client.import_program(path, decode=True, after=None,
seq=None, wait=True)`. It prepares the complete file once and publishes all
ten-second segments together. The receipt contains `imported_tracks`,
`imported_entries`, `imported_sources` and the total `imported_frames`.
Current playback and selection remain in place. The same writer lease,
instance fence, `--no-wait`, result reconciliation, and source/queue capacity
rules apply. Each segment remains a finite receiver run with rebuffering;
see [whole-program admission](PLAYBACK_SESSION.md#import-an-entire-program-while-the-owner-keeps-running).

### Add an offline RTP capture

Use `import-rtp` to admit a finite, clear stereo L16 `rtpdump` 1.0 capture:

```bash
python3 scripts/playback/session_client.py --socket build/attachable-session-001/control.sock \
  --timeout 60 import-rtp capture.rtpdump --rate 48000 --payload-type 97
```

Select the capture's negotiated clock rate (`44100` or `48000`) and payload
type (dynamic `96`–`127`, or static `10` for 44.1 kHz stereo L16). A 44.1 kHz
capture undergoes actual FFmpeg conversion using the owner's configured
decoder. The Python API is `client.import_rtp(path, rate=48000,
payload_type=97, after=None, seq=None, wait=True)`.

The completed import adds one source, one queue entry and one logical program,
with the same `imported_track`, `imported_frames` and `affected_entry` fields
as an excerpt import. Its `rtp` object records capture/PCM hashes, frame counts,
packet accounting and optional sender-clock provenance. `result` reconciliation
retains that metadata. Existing playback, selection, group and mix continue.

`--after`, `--no-wait`, the shared preparation slot, and the session/sequence
retry rules work as above. The complete capture must fit the selected group's
finite receiver limits; an oversized capture is rejected without a partial
queue entry. This is offline synthetic capture replay through the host path.
See [RTP admission and provenance](PLAYBACK_SESSION.md#import-an-offline-rtp-capture)
for format limits, conversion, storage budgets and checkpoint behavior.

### Replace the program after preparation

Use `replace-program` to prepare a complete new local file and replace the whole
queue in the same running owner:

```bash
python3 scripts/playback/session_client.py --socket build/session/control.sock \
  --timeout 60 replace-program next-song.flac --decode --play
```

The Python method is `client.replace_program(path, decode=False, play=False,
seq=None, wait=True)`. Omit `--play` to select the prepared program at frame zero
and remain paused. With `--play`, normal completion waits for the new receivers'
observed START. A later interrupt can instead produce a completed receipt with
`outcome: "interrupted"` and confirmed STOP. Check the terminal state and outcome.

Preparation leaves current audio and the old queue usable. The complete candidate
must pass validation before the owner asks old receivers to STOP; only confirmed
STOP permits the atomic replacement. Decoder errors, cancellation or exhausted
source capacity preserve the old queue. A full queue can be replaced when the
new program fits the remaining retained-source capacity. Room and mix settings
remain in the owner, and old admitted programs remain available through `sources`.

`--no-wait` returns transport admission; retain the instance and sequence for
reconciliation. An exact fenced `--seq` retry never repeats a completed switch.
A later accepted pause, halt, selection, seek, queue change or changed room
selection supersedes a replacement still preparing, so an old request cannot
restart audio after a newer playback choice. Explicit `cancel-import` also
supports replacements. During the final STOP handoff, later mutations wait;
attached status readers can observe `source_import.state: "switching"`.

The normal terminal receipt reports `effect: "program_replaced"`, confirmed
STOP, new entry/source IDs and the exact imported frame total. A deadline or
lost connection after a possible write still means `outcome_unknown`; reconcile
that exact request before retrying. See the
[replacement transaction](PLAYBACK_SESSION.md#prepare-and-replace-the-whole-queue)
for supersession, failure and checkpoint details.

### Append or replace a playlist

Use a `ffw.program-playlist.v1` manifest to admit complete songs while the owner
continues serving the current queue:

```json
{
  "schema": "ffw.program-playlist.v1",
  "tracks": [{"path": "first-song.flac"}, {"path": "second-song.wav"}]
}
```

The existing `ffw.playlist.v1` manifest with finite `frames` and optional
`start_frame` per row is also accepted. Both use the same commands:

```bash
python3 scripts/playback/session_client.py --socket build/session/control.sock \
  --timeout 65 import-playlist selection.json --decode

python3 scripts/playback/session_client.py --socket build/session/control.sock \
  --timeout 65 replace-playlist selection.json --decode --play
```

The Python methods are `client.import_playlist(path, decode=False, after=None,
seq=None, wait=True)` and `client.replace_playlist(path, decode=False, play=False,
seq=None, wait=True)`. Relative manifest paths become absolute in the client;
relative media paths resolve against the manifest's directory. Whole-file rows
contain only `path`, and each file is prepared completely through EOF. Omit `--decode` for already
canonical WAV inputs. `--after ENTRY` inserts a complete appended selection;
`--play` applies only to replacement and waits for actual new receiver START.
Replacement without `--play` leaves the first program selected and paused.
Startup `--program-playlist` accepts the same whole-file manifest; `--playlist`
retains its finite excerpt contract. An `--empty` owner can immediately accept
the whole-file replacement above.

Every input must finish preparation before any new entry is published. A later
file's error leaves the old queue intact. Append preserves current audio and
selection; replacement confirms all old receiver STOP acknowledgements before
one atomic queue switch. Both use the existing single preparation slot,
instance fencing, writer lease renewal, `--no-wait`, and exact `--seq` retry
rules. Cancellation targets the whole batch. A newer playback choice supersedes
a replacement still preparing under the same rules as `replace-program`.

The terminal receipt carries `imported_tracks`, `imported_entries`,
`imported_programs`, `source_programs`, `imported_sources`, `imported_frames`,
and the exact manifest's `playlist_sha256`. Every whole-file row remains one
logical program even when preparation divides it across several receiver runs.
`imported_programs` and `source_programs` identify those original files;
`imported_tracks` and `imported_entries` include all their segments. Program
navigation, whole-song seeking, halt, retained-source reuse and checkpoint/restore
preserve that grouping. Finite excerpts each remain an independent program.
The entire selection must fit the remaining 32 segments of retained-source
capacity and queue capacity, so a large selection can be refused before it is
published. Check the receipt's terminal
state and outcome before claiming a replacement is playing. A client timeout
after possible submission requires reconciliation of its original instance and
sequence. See [playlist admission](PLAYBACK_SESSION.md#import-or-replace-a-complete-playlist-while-audio-continues)
for capacity, storage, failure and restore behavior.

### Cancel a pending source import

Keep the `session` and `seq` from the original import's admission receipt. To
cancel import 8 while the existing program continues playing:

```bash
python3 scripts/playback/session_client.py --socket build/attachable-session-001/control.sock \
  --session INSTANCE_FROM_IMPORT_RECEIPT --timeout 60 cancel-import 8
```

Cancellation also applies to a pending `replace-program`. The CLI requires
`--session` because an import sequence only identifies work in
that owner instance. This applies to the raw JSON `cancel_import` command too.
The Python method is `client.cancel_import(import_seq, seq=None, wait=True)`.
It requires `expected_session` or a previous connection through the same client;
a client that submitted the import can immediately cancel its returned sequence.
Reconnecting retains that instance fence and refuses a replacement owner.

By default, the client waits for the cancellation's own terminal receipt, which
confirms cleanup and reports `effect: "source_import_cancelled"` with the target
`import_seq`. The original import separately receives
`reason: "source_import_cancelled"`. `--no-wait` returns transport admission
only; keep the cancellation's separate `seq` for `result` reconciliation or an
exact `--seq` retry. A lost reply or deadline after a possible write leaves the
cancellation outcome unknown, just like other mutations.

While cleanup is pending, status exposes `source_import.state: "cancelling"`
and its `cancel_seq`. The source slot remains busy, while playback, mix, room
selection and queue controls stay usable. Completed preparation can win before
cancellation is admitted; that cancellation receives
`source_import_already_finished` and the import settles normally. A late request
for an old target cannot affect a newer import. See the
[owner cancellation contract](PLAYBACK_SESSION.md#cancel-an-unfinished-import)
for publication races, storage reservations and shutdown behavior.

## Navigate complete programs through attached clients

The client can inspect the owner's logical programs without taking the writer
lease or consuming a playback sequence:

```bash
python3 scripts/playback/session_client.py --socket build/session/control.sock programs
```

The Python API is `client.programs()`. It returns `queue_revision`,
`current_program`, and the complete bounded list of program rows. A program
row lists its occurrence ID (`program`), original source grouping
(`source_program`), actual queue entries and source indexes, total frames,
and its range within the queue. The client reads pages under one revision and
fails if playback advancement or a queue edit invalidates that view.

Use a returned occurrence ID and revision with the ordinary command API. For
example, program 4 at revision 7 can seek to its fifteenth second:

```bash
python3 scripts/playback/session_client.py --socket build/session/control.sock \
  command '{"command":"seek_program","program":4,"frame":720000,"queue_revision":7}'
python3 scripts/playback/session_client.py --socket build/session/control.sock \
  command '{"command":"next_program"}'
```

`previous_program` selects the previous occurrence; `select_program` with
a `program` field rewinds that occurrence to its first sample. These commands
preserve paused or playing intent and use the same observed STOP boundary as
existing seek and queue selection. Their instance fencing, duplicate-result
replay, unknown-outcome handling and reconciliation are unchanged.

The wire operation `programs` accepts `offset` (0, 4, 8, and so on, below 32)
and `queue_revision`. Its `programs` response supplies up to four rows and a
`next_offset`. The revision is optional for offset zero and required for every
later page; use the first response's revision. The client handles this
automatically. This operation remains available while another connection holds
the writer lease.

See [whole-program navigation](PLAYBACK_SESSION.md#navigate-whole-programs)
for queue-edit semantics, frame positions, checkpoint compatibility and the
finite-run limits. Logical program navigation does not remove the rebuffer
interval between receiver runs.


### Edit complete program occurrences

The client exposes the owner's atomic program queue edits:

```bash
python3 scripts/playback/session_client.py --socket build/session/control.sock \
  enqueue-program 1 --after-program 4 --queue-revision 8
python3 scripts/playback/session_client.py --socket build/session/control.sock \
  move-program 9 --before-program 4
python3 scripts/playback/session_client.py --socket build/session/control.sock \
  remove-program 9
```

Use IDs and revisions returned by your own `programs` inspection; the examples
illustrate the argument forms. `enqueue-program` takes a `source_program` ID
and creates a new occurrence containing all original source segments.
`move-program` and `remove-program` take a queue occurrence's `program` ID.
Omitted `--after-program` or `--before-program` means append to the queue.

The Python methods are
`client.enqueue_program(source_program, after_program=None, ...)`,
`client.move_program(program, before_program=None, ...)`, and
`client.remove_program(program, ...)`. Each accepts `queue_revision`, `seq`
and `wait`; the CLI retains `--queue-revision`, fenced `--seq` and
`--no-wait`. Their receipts identify every affected entry, and retries and
result reconciliation preserve the existing single-command semantics.

Moving, enqueuing or removing another program keeps the active receiver running.
Removing the current occurrence confirms the old group stop before selecting
the next program's first segment, or the preceding program's first segment
when removing the tail. It retains paused or playing intent. Removing the final
occurrence leaves the owner paused with an empty queue. See [complete-program editing](PLAYBACK_SESSION.md#edit-complete-programs)
for capacity, source retention and split-occurrence behavior.


### Select retained songs together

Read `sources` to obtain the retained original program IDs, then select an
ordered playlist in one command:

```bash
python3 scripts/playback/session_client.py --socket build/session/control.sock sources
python3 scripts/playback/session_client.py --socket build/session/control.sock \
  replace-programs 31 1 31 --play --queue-revision 8
```

Use IDs and the queue revision from your own owner. Repeated IDs deliberately
create repeated song occurrences. The Python method is
`client.replace_programs(source_programs, play=False, queue_revision=None,
seq=None, wait=True)`. It uses retained canonical media and needs no free source
slots, original paths, decoder work or additional storage reservations.

The complete selection must fit the queue after each song expands to its
original segments. It is validated before STOP, then published atomically
after old receivers stop. Without `--play`, the new selection remains paused;
with `--play`, normal completion waits for actual START. Completion reports
`programs_replaced`, the requested `source_programs`, new `enqueued_programs`
and all `enqueued_entries`. Check the terminal outcome, especially if a pause
or halt interrupts a pending START. The usual writer lease, instance fence,
`--no-wait`, exact `--seq` retry and unknown-outcome reconciliation apply.

See [retained playlist selection](PLAYBACK_SESSION.md#select-a-playlist-from-retained-songs)
for queue transactions, concurrent imports and checkpoint behavior.


## The control protocol

Each request is one UTF-8 JSON object followed by a newline. Requests carry a
positive integer `id` for matching their response. IDs are connection-local and
are distinct from the playback command's global `seq`. Responses use
`schema: "ffw.session-control.v1"`, the current `session` ID, the matching `id`,
and an `event` discriminator. Unsolicited session events have an event cursor
instead of a request ID.

Begin each connection with:

```json
{"op":"hello","id":1}
```

The `hello` response gives `session`, `next_seq`, the latest event `cursor`,
`oldest_cursor`, and `pending_commands`. Every subsequent request must include that exact session ID.
A stale instance is refused before any command reaches the playback owner.
This identity is a restart fence, not a replacement for the private socket's
filesystem access policy.

IDs, command sequences and cursors stay within JSON's safe integer range.
`next_seq: null` means no new sequence is available; inspection and deliberate
retries of an existing sequence remain possible.

| Operation | Additional request fields | Response and effect |
| --- | --- | --- |
| `state` | none | `state` contains a read-only owner snapshot, plus a paired event cursor and next sequence. It includes queue, selected group, mix, failure diagnostics and observed position. |
| `programs` | `offset`, plus `queue_revision` after offset zero | Return a page of up to four logical program occurrences without taking a writer lease or playback sequence. |
| `claim` | none | `claimed` grants the connection a writer `lease` and reports `lease_seconds`, `next_seq` and current cursor; an existing writer produces `writer_busy`. |
| `heartbeat` | `lease` | `renewed` extends the current connection's writer lease. |
| `release` | `lease` | `released` relinquishes that connection's writer authority. |
| `command` | `lease`, `command` | `queued` with `seq` confirms bounded transport admission. The inner object is an existing session command, including its global `seq`. |
| `result` | `seq` | `result` returns the retained command receipt, or reports `result_unavailable`. It never repeats the command. |
| `subscribe` | `after` | `subscribed`, followed by retained and new session events after that cursor. An expired history position produces `event_history_unavailable`. |

Malformed records, duplicate fields, unsupported fields, invalid numeric types,
nonfinite JSON values and excessive nesting are refused. Input records are
bounded to 4 KiB and 16 nesting levels. Transport errors use `event: "error"`
with a bounded `reason`. Oversized or persistently slow connections can be
closed without affecting the playback owner.

### One writer, multiple observers

The service admits at most eight connections and one current writer. A writer
lease is bound to both its connection and its generation. A token from another
connection, a released lease, or an expired lease cannot admit a new command.
The default lease is ten seconds; `--lease-seconds` admits values from 1 through
60. Renew before expiry when retaining control across several commands.

Once a command is queued under a valid lease, it belongs to the owner. Closing
the client or letting its lease expire does not withdraw that already admitted
intent. A new writer receives a sequence above all queued commands as well as
the owner's processed high-water mark. Work remains ordered through one bounded
FIFO and the existing session command ledger.

`hello`, `state`, and `claim` pair `pending_commands` with their event cursor and
next sequence on the owner thread. Before subscribing for a new mutation, the
client holds its lease and waits for this count to reach zero, then uses that
same response's cursor and sequence. This fences receipts from a previous
writer's queued duplicates: an old replay cannot falsely complete a different
retry before the owner checks its payload. Waiting for the FIFO does not wait
for a currently playing track to finish.

`state`, `result`, subscriptions, handshakes, and lease maintenance do not consume
the playback command budget. Monitoring a paused session does not eventually
exhaust its 1,024-command allowance. Active position remains `frame: null` until
receiver evidence qualifies a common cursor; the service never estimates it
from elapsed time.

### Submission and completion are different observations

A `queued` reply only says that the service owns the request. It does not prove
that the session accepted the operation, that receivers acknowledged START, or
that STOP completed. Follow the inner session receipt:

```json
{
  "schema":"ffw.session-control.v1",
  "event":"session_event",
  "session":"the-current-instance-id",
  "cursor":7,
  "record":{"schema":"ffw.playback-session.v1","event":"completed","seq":3,"command":"pause","stop_confirmed":true}
}
```

The inner receipt retains the original `ffw.playback-session.v1` semantics.
`accepted` can still be pending; `completed` or `rejected` terminates that
command. A completed `play` confirms START admission, not the end of the track.
Playback failures, unknown resume positions and unconfirmed stops keep their
existing distinctions.

A terminal STOP ends the owner; queued commands behind it are not executed.
Their transport receipt alone cannot establish a successful outcome.

Record the instance ID and global sequence before sending a mutation. If the
connection breaks after a possible write, the operation may already have taken
effect. Reconnect to the same instance and query `result` with the original
sequence. An identical deliberate retry remains subject to the owner's existing
deduplication; changing the command under a retained sequence yields
`sequence_conflict`. Evicted results remain unavailable and old sequences cannot
execute again. Never turn an unavailable result into an automatic new command.

### Event replay and reconnection

Each emitted session event has an increasing cursor. Subscribing with `after`
replays retained events in order, then follows live observations. Retention and
per-client output are bounded. If an observer falls behind the retained history,
the service reports the gap or closes that connection; it does not fabricate
missing events or stall audio while waiting for the reader.

After a history gap, read `state` and use the cursor paired with that snapshot
for a new subscription. Separately reconcile any outstanding mutation through
`result`. A current state alone does not establish which earlier request caused
it. A new owner instance requires a fresh connection decision; old command or
event coordinates do not cross that boundary.

## Minimal independent client

The following standard-library example submits one play request and prints its
transport receipt. It does not subscribe, so every line read is a direct reply:

```python
import itertools
import json
import socket

with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
    connection.settimeout(5)
    connection.connect("build/attachable-session-001/control.sock")
    reader = connection.makefile("rb")
    identifiers = itertools.count(1)

    def request(op, **fields):
        identifier = next(identifiers)
        connection.sendall((json.dumps({"op": op, "id": identifier, **fields}) + "\n").encode())
        reply = json.loads(reader.readline())
        assert reply["id"] == identifier
        if reply["event"] == "error":
            raise RuntimeError(reply["reason"])
        return reply

    instance = request("hello")["session"]
    writer = request("claim", session=instance)
    sequence = writer["next_seq"]
    if sequence is None:
        raise RuntimeError("session command sequence exhausted")
    print(request("command", session=instance, lease=writer["lease"],
                  command={"seq": sequence, "command": "play"}))
    reader.close()
```

Closing this client does not stop the accepted playback request. Query the saved
instance and sequence, or subscribe to events, to establish its terminal result.
The initial source and receiver horizons, queue capacity, command/attempt
limits, snapshot budgets and rebuffering behavior remain those documented in
the session guide.
