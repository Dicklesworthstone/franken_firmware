# Room gain, mute and channel routing

The localhost group coordinator can apply a different gain, mute state and channel
route to each member while preserving one source timeline. An optional JSON plan
also schedules smooth changes at exact 48 kHz frame positions, including positions
inside a transport packet. This is host processing before the existing receiver
and protection paths; it does not enable native remote volume commands or qualify
physical output.

## Play a group with room controls

Save this plan as `mix.json`:

```json
{
  "schema": "ffw.playback-mix.v1",
  "master": {"gain_percent": 80},
  "members": {
    "1": {"gain_percent": 75, "role": "left"},
    "2": {"gain_percent": 50, "role": "right"}
  },
  "events": [
    {
      "at_frame": 96000,
      "ramp_frames": 480,
      "master": {"gain_percent": 50}
    },
    {
      "at_frame": 144000,
      "ramp_frames": 480,
      "members": {"2": {"muted": true}}
    }
  ]
}
```

Then play four seconds from a 48 kHz stereo PCM16 WAV:

```bash
python3 scripts/playback/group.py --binary target/debug/franken-speaker \
  --input recording.wav --wav-frames 192000 --members 2 \
  --mix mix.json --output-dir build/mixed-group-001
```

The first member initially receives the left source channel at 60% amplitude;
the second receives the right channel at 40%. At two seconds, the master change
ramps their final gains to 37.5% and 25% over 480 frames (10 ms). At three seconds,
the second member ramps to silence. Both still use the same packet positions,
presentation anchor and finite frame horizon.

`--mix` also works with `--decode-frames`, `--playlist`, and `--pcm-stdin`.
For a compressed local file, select the managed decoder explicitly:

```bash
python3 scripts/playback/group.py --binary target/debug/franken-speaker \
  --input program.flac --decode-start-frame 2880000 --decode-frames 192000 \
  --members 2 --mix mix.json --output-dir build/decoded-mixed-group-001
```

Frame zero means the beginning of the selected excerpt or assembled playlist,
after conversion to canonical 48 kHz stereo PCM. Playlist changes use the entire
contiguous program timeline. The direct native MP3/Vorbis sender does not apply a
host mix; use `--decode-frames` to choose the managed PCM path for those files.

## Plan fields

Only `schema` is required. Omitted settings use these defaults:

| Field | Default | Accepted values |
|---|---|---|
| `master.gain_percent` | `100` | Integer 0 through 100 |
| `master.muted` | `false` | Boolean |
| `members.<id>.gain_percent` | `100` | Integer 0 through 100 |
| `members.<id>.muted` | `false` | Boolean |
| `members.<id>.role` | `"stereo"` | `"stereo"`, `"left"`, `"right"`, `"mono"` |
| `events` | `[]` | Up to 128 changes in strictly increasing frame order |

With `--room-catalog`, use the selected rooms’ stable numeric IDs as JSON keys,
for example `"701"`. With `--members` or `--profiles`, IDs run from `"1"` through
the member count. These IDs also identify each room’s output file. A member omitted from the plan retains the default settings.
Unknown members and fields are errors. Percentages describe **linear sample
amplitude**, not decibels, acoustic loudness or a device's calibrated volume scale.
The plan cannot boost above the source amplitude.

The stereo route preserves channel order. Left and right duplicate the selected
source channel into both canonical transport channels. Mono averages the two
source samples before applying gain. These routes do not bypass the downstream
Play:1 or Play:5 protection path, assign individual physical drivers, or implement
a Sub crossover. Routing remains fixed for the program.

Each event requires `at_frame` and `ramp_frames`, plus a nonempty `master` or
`members` update. Event settings accept `gain_percent` and `muted`; one event can
change both master and multiple room settings atomically. To make several changes
at one position, combine them in one event. Role changes during playback are
rejected.

Ramps last 1 through 48,000 frames. The target frame, `at_frame + ramp_frames`, must
be inside the program. At `at_frame`, the first affected sample uses the previous
gain; the target is reached exactly at the target frame. A new change during an
existing ramp starts at its current interpolated gain, without a discontinuity.

Master and room settings are combined into one bounded final gain **before**
interpolation. Either mute forces that member's target to zero. A muted room keeps
its volume intent, so changing its gain while muted does not unmute it. Unmuting a
room cannot override a muted master. An update that leaves a room's effective
target unchanged preserves its current ramp.

The engine represents gain in Q16 fixed point, with 65,536 representing unity.
Integer rounding uses nearest values with exact ties away from zero, for both
sample signs. An identity plan leaves every input sample bit unchanged.

## Change a room while the program is playing

Pass a local pipe to `--mix-control-fd` to change gain and mute during the run.
For example, to enter commands in a terminal while playing a local WAV, use
this shell pipeline. Type one JSON object followed by Enter for each change.

```bash
cat | python3 scripts/playback/group.py --binary target/debug/franken-speaker \
  --input recording.wav --wav-frames 384000 --members 2 \
  --mix-control-fd 0 --output-dir build/live-mix-001
```

Mute the second room over 10 ms, then restore its volume over 20 ms.

```jsonl
{"seq":1,"ramp_frames":480,"members":{"2":{"muted":true}}}
{"seq":2,"ramp_frames":960,"members":{"2":{"muted":false,"gain_percent":75}}}
```

A controller can supply another inherited descriptor for the commands, including
when stdin already carries raw PCM. Use a separate pipe with one reader and one
trusted local writer. Closing it leaves playback running with the most recently
accepted settings. Each sequence number must exceed the last accepted number
and be an integer from 1 through 9007199254740991. An invalid command leaves
the settings and sequence unchanged. A replay cannot restart a ramp.

The sender polls once when preparing a new 256-frame source block and admits at
most one complete command per block. It applies the update at the first frame of
that block for all rooms. Previously sealed packets, queued retries and samples
already buffered at a receiver retain their original gain. Expect the change at
the reported source frame after the transport lookahead. Commands arriving
after the final block has been sealed cannot affect that program.

An optional `--mix` supplies initial gains, channel routing and scheduled events.
A command can change the master and several rooms atomically using the same
gain, mute and ramp rules as a scheduled event. A scheduled event already at the
chosen block boundary takes precedence and the live command is rejected. A ramp
that cannot finish inside the program is also rejected. The combined limit is
128 events. Command lines must be UTF-8 JSON, newline-terminated and at most
2,048 bytes before the newline.

The session and partial transport reports include the combined, replayable
`mix` plan and a `mix_control` receipt. The receipt records accepted sequence
numbers and their effective frames, counts rejected commands by reason and
reports whether the reader observed EOF. Inputs still queued when the program
ends have no acceptance receipt.

## Delivery and output verification

The coordinator reads or decodes each original block once, then produces each
room's samples. Each member receives an independent ephemeral authentication key
over its owned command pipe. Both media and feedback use that member's key. A
valid packet for one room cannot authenticate at another room, even when their
stream identity, sequence and timestamps match.

With `--pcm-copies 2`, every second copy reuses the exact sealed bytes for that
member and sequence. The retained packet cache holds at most 64 sequence positions
and eight member variants per position. A stalled room cannot force another source
read or hold healthy rooms behind its credit window. The existing restriction to
`prepared` receivers for two-copy delivery remains in effect.

The published `audio/session.json` records:

- `source_pcm_sha256`: the original canonical samples before room processing.
- `mix`: the normalized plan, with no file paths.
- `authentication`: `"per-member"`.
- `transport.<id>.expected_pcm_sha256`: each complete transformed input program.
- `members.member-<id>.expected_pcm_sha256`: that member's expected input hash.
- `members.member-<id>.pcm_sha256`: the samples exported from its capture.

Every prepared member's captured hash must equal its own expectation. Different
room outputs are allowed only with these individual checks. For a protected
receiver, the expected hash identifies its stereo input; the exported driver
channels and padding have their own capture hash and retain the existing protected
completion checks.

After a transport failure, a healthy member may publish under `partial/` only after
its delivery, completion and own sample expectation have been verified. The failure
record retains the mix and original source hash. A short, surplus, failed or
unterminated managed decoder still prevents **all** completed or recovered output,
even if a muted room happens to have received only zero samples.

## Bounds and remaining runtime work

A plan is a regular JSON file of at most 64 KiB, with at most eight members and
128 events. Admission rejects duplicate keys, noninteger gains and frame positions,
invalid ranges, nonregular files and files changed during reading. The initial plan file is
snapshotted before playback. Mixing processes at most one 256-frame block
per call; it does not retain another full source copy per member.

The existing finite source and receiver limits still apply, including the prepared
receiver's 4 MiB capture limit. The control pipe operates on the host.
Continuous playback, runtime pause/seek, native G02 controls and physical audio
qualification remain separate work.
