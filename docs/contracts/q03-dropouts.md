# Measuring relative output inactivity in a simultaneous capture

Use `scripts/q03/output_dropout.py` on an existing multichannel recording made
on one capture clock. Put a reference copy of the program on one input and each
measured output on a separate input. Declare the expected recording length,
channel order and signal thresholds independently of the captured result.
The input format is an ordinary, uncompressed 16-bit PCM WAV. Keep recordings
private. The JSON result contains channel indices, interval frame numbers,
thresholds, a measured PCM digest and counts.

The following example analyzes one minute of 48 kHz audio with a 10 ms RMS
window and an allowed reference displacement of 1 ms in either direction.
Channel numbers start at one, matching the Q03 skew tool. The example thresholds are in signed PCM16
sample units. Establish thresholds and displacement for the actual capture
chain, including known output gain, noise floor and path delay.

```sh
python3 scripts/q03/output_dropout.py .local-real/simultaneous.wav \
  --sample-rate 48000 --expected-frames 2880000 \
  --window-frames 480 --delay-frames 48 \
  --reference-channel 1 --output-channel 2 --output-channel 3 \
  --reference-quiet-rms 32 --reference-active-rms 512 --output-quiet-rms 24
```

## Reading the result

Each output window receives exactly one category. For an output interval of
`n` frames, the detector computes the reference mean-square signal after removing each window’s mean
over all windows of length `n` whose start lies within the declared delay.
It compares `n × sum(x²) − sum(x)²` with `(n × threshold)²` using integer arithmetic. Constant DC bias and held samples have zero AC RMS. All
possible alignments must agree. The reported frames are the lengths of
classified windows. Event boundaries have the resolution of the analysis
window. A final partial window uses its actual length. One remaining frame has insufficient duration to measure AC energy and is indeterminate.

| Window category | Interpretation |
|---|---|
| `relative_inactivity` | Reference RMS is at or above its active threshold at every alignment, and output RMS is at or below its quiet threshold. |
| `active_output_present` | Reference is active at every alignment and output exceeds its quiet threshold. Other noise or an unrelated signal can satisfy this comparison. |
| `shared_quiet` | Reference is at or below its quiet threshold at every alignment, and output is quiet. |
| `output_during_reference_quiet` | Reference is quiet at every alignment and output exceeds its quiet threshold. |
| `reference_indeterminate` | One or more shifts cross a threshold or yield intermediate reference energy. |
| `alignment_unobserved` | A permitted shift would extend outside the measured capture. |

`reference_active_frames` is the denominator for relative inactivity in each
output. The frame categories sum to `measured_frames`, including ambiguous and
edge windows. A silent reference yields zero evaluable frames. Adjacent windows
of relative inactivity form one interval with an inclusive first frame and
exclusive end frame. The report retains the first `--interval-limit` intervals
per output and always counts all intervals, affected frames and the longest
interval. Each interval belongs to one output channel. A common interruption
can appear on multiple outputs.

`expected_frames` and `sample_rate` belong to the declared profile.
`declared_capture_frames` comes from the WAV header. `measured_frames` counts the
actual complete PCM frames read within the declared observation period, and
`missing_frames` counts the uncovered part of that period. Unavailable files,
invalid channels or formats, short or long recordings, partial frames, and
changes to the opened file produce an incomplete result and exit code 2. A
complete capture with zero active-reference windows is inconclusive and also
returns 2. Exit code 1 means relative inactivity was observed on at least one
output in a complete capture. Exit code 0 means the capture was complete,
had evaluable frames, and none of those windows showed relative inactivity.
The SHA-256 covers the interleaved complete PCM frames actually analyzed.

The analyzer buffers three windows and a reference-energy calculation. It
supports up to 16 capture channels, windows up to 16,384 frames, and 0 through
256 stored intervals per output. Delay tolerance is bounded to one analysis
window. The input must fit the recording format's RIFF size limit.

Relative inactivity measures recorded signal energy. It does not identify a
network fault, report an audio-device underrun, establish waveform fidelity or
qualify a board. Mute, gain changes, source routing, the recording chain, and
intentional differences between the reference and output can affect results.
For skew measurements use the separate Q03 timing analysis.
