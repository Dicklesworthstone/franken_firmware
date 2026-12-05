# Compose an offline userspace initramfs

`toolchain/src/mkinitramfs.py` packages an existing `/init` executable, speaker
executable, configuration and other regular files into a deterministic `newc`
CPIO/gzip archive. It does not compile or execute a payload, boot a guest, contact
a device or activate firmware. Rust builds retain the remote verification policy.

## Declare pinned payloads

Use schema `ffw.initramfs.files.v1`. Each file requires `source`, `path`, `mode`
and `sha256`. Replace these digest placeholders with the actual lowercase hashes:

```json
{
  "schema": "ffw.initramfs.files.v1",
  "files": [
    {
      "source": "artifacts/franken-speaker",
      "path": "usr/bin/franken-speaker",
      "mode": "0755",
      "sha256": "REPLACE_WITH_ACTUAL_64_CHARACTER_LOWERCASE_SHA256"
    },
    {
      "source": "config/profile.json",
      "path": "etc/franken/profile.json",
      "mode": "0600",
      "sha256": "REPLACE_WITH_ACTUAL_64_CHARACTER_LOWERCASE_SHA256"
    }
  ]
}
```

Relative source paths resolve against the manifest directory. The manifest and
its source paths are not embedded. Only listed files are copied; directories
are never scanned recursively. Keep actual firmware and private configuration
out of Git.

Destinations are relative to the archive root. Parent directories are generated
with mode `0755` before their children. Payload permissions are explicit four-digit
octal strings from `0000` through `0777`; special permission bits are refused.
`/init`, standard directories and standard device nodes cannot be replaced.
Duplicate names, file/directory prefix collisions, traversal, control characters,
overlong path components and unknown JSON fields are rejected.

## Compose and verify

```bash
python3 toolchain/src/mkinitramfs.py \
  --init build/artifacts/init \
  --expected-init-sha256 ACTUAL_INIT_SHA256 \
  --files-manifest build/payloads.json \
  --out build/speaker.cpio.gz \
  --exclusive

python3 toolchain/src/mkinitramfs.py \
  --verify build/speaker.cpio.gz \
  --expected-init-sha256 ACTUAL_INIT_SHA256 \
  --files-manifest build/payloads.json \
  --require-legacy-random
```

Composition hashes the exact snapshots encoded into the archive. Verification
checks the complete tree, file permissions and hashes without reopening source
files, so it works after the original build inputs become unavailable. Supplying
`--expected-init-sha256` also pins `/init`; it is enforced during creation and
verification.

The JSON result includes archive and raw CPIO hashes, `/init` hash, device-node
metadata, and each extra file's mode, size and hash. Manifest order does not
change archive bytes. Gzip timestamps and filename metadata are fixed.

`--exclusive` refuses an existing output, including a competing writer's new
file. Without it, historical replacement behavior remains available. Outputs
must be ordinary files; leaf symlinks, FIFOs and devices are refused. The CLI
rejects an output that aliases an input or the manifest, including existing
hard links. Composition writes and syncs the verified image in a private
staging directory on the output filesystem. It publishes the complete image
with an exclusive hard link or an atomic replacement, then syncs the output
directory. A replacement preserves the prior owner, group, ordinary permission
bits and Linux POSIX access ACL. Existing readers and hard links retain the
previous complete image.
An interruption before publication can leave a hidden staging directory.
A directory sync error after publication leaves durability unconfirmed.

## Bounds and interpretation

Ordinary-file inputs only; leaf symlinks, FIFOs and devices are refused. Combined
`/init` and payload contents are capped at 64 MiB. The complete tree is capped at
4,096 entries, manifest JSON at 1 MiB, and paths at 32 components with at most
255 bytes per component and fewer than 4,096 bytes total. Archive inputs and gzip
expansion are capped at 128 MiB. These host-tool bounds do not prove speaker fit.

For a target with an allocated image budget, pass `--max-archive-bytes N`
to limit the exact stored file and `--max-cpio-bytes M` to limit the entire
uncompressed CPIO, including headers, device nodes and padding. Supply the
same limits during composition and verification. Each limit accepts an
inclusive byte count from 1 through 134217728. An over-budget composition
fails before publishing its image. The JSON `image_budget` records measured
sizes and effective limits alongside the hashes. For a raw CPIO input both
limits apply to the same bytes. Runtime memory and boot-time allocations
require separate measurement.

The verifier rejects missing or late parents, hard-linked nondirectory entries,
and malformed numeric headers. This prevents archive extraction semantics from
invalidating apparently correct per-entry hashes. See the
[Linux initramfs format specification](https://www.kernel.org/doc/html/latest/driver-api/early-userspace/buffer-format.html).
The supported canonical single-archive profile is deliberately narrower than
all formats accepted by Linux.

Synthetic archive tests do not establish ISA compatibility, successful kernel
boot, signed-update admission or eligibility for hardware activation.

```bash
python3 -m unittest discover -s toolchain/tests -p 'test_initramfs*.py'
python3 -B scripts/test/test_support/test_newc_case.py
python3 -B toolchain/src/mkinitramfs.py --self-test
```

## Boot the exact assembled archives in the verification guests

For an image containing the E07 PID-1 probe, the QEMU verification runner can
boot a previously composed archive directly. Supply the SHA-256 of each whole
archive from its trusted composition or release record. Set `FFW_BUILD_DIR`
to the build directory containing the two guest kernels from the
[bootstrap instructions](BUILDING.md#qemu-bootstrap). The compressed and raw
`newc` formats from the composer are both supported.

```bash
python3 toolchain/src/run-qemu-verification.py \\
  --archive-mips build/mips.cpio.gz "$MIPS_ARCHIVE_SHA256" \\
  --archive-ppc build/powerpc.cpio.gz "$PPC_ARCHIVE_SHA256" \\
  --archive-speaker --results-dir build/replay-001 --timeout 60
```

Use `--archive-speaker` when both images contain the speaker-smoke build of the
probe and the matching executable at **/franken-speaker**. To exercise the P02
startup contract, include `--speaker-platform` for probes built with that step.
For plain bootstrap probes omit both flags. All modes require the existing PID-1
serial success markers. Probe-only images and speaker-smoke images have different
serial contracts.

The runner checks both archive digests, required nodes and ELF identities before
starting either guest. It snapshots each archive in the new results directory
and passes those exact bytes to QEMU, including extra configuration and original
compression metadata. The original build directories and loose executables can
be absent. Each guest receipt records the expected archive digest, the boot image
digest, the retained snapshot filename and the embedded PID-1 digest. These are
generic Malta and g3beige boot checks. They do not measure Sonos driver or board
behavior. The separate `--speaker-controls` runs deliberately rebuild altered
images and use the loose-binary workflow.

### Pass signed package payloads to QEMU

For both architectures, use a speaker-smoke PID-1 at `/init` and the matching
target executable at `/franken-speaker`. Put the per-architecture release
configuration and payload manifest in separate directories. Each `init.sha256`
below contains the trusted 64-character lowercase SHA-256 of its PID-1. Use
a public key provisioned separately from either package. The
[release package guide](../scripts/update/README.md) describes the formats.

```bash
set -eu
for arch in mips ppc; do
  init_sha=$(cat ".local-real/$arch/init.sha256")
  scripts/update/ffw-package create \
    --config ".local-real/$arch/release.json" --artifact "build/$arch.cpio.gz" \
    --private-key .local-real/release-key.pem --output-dir "build/$arch-package" \
    --initramfs-files ".local-real/$arch/files.json" --expected-init-sha256 "$init_sha"
  scripts/update/ffw-package verify \
    --bundle "build/$arch-package" --trusted-key .local-real/trusted-release-key.pub.pem \
    --initramfs-files ".local-real/$arch/files.json" --expected-init-sha256 "$init_sha" \
    > "build/$arch-verified.json"
done

signed_digest() {
  python3 -c 'import json,sys; print(json.load(sys.stdin)["artifact_sha256"])' < "$1"
}
mips_sha=$(signed_digest build/mips-verified.json)
ppc_sha=$(signed_digest build/ppc-verified.json)
python3 toolchain/src/run-qemu-verification.py \
  --archive-mips build/mips-package/artifact.bin "$mips_sha" \
  --archive-ppc build/ppc-package/artifact.bin "$ppc_sha" \
  --archive-speaker --results-dir build/signed-replay-001 --timeout 60
```

`verify` authenticates the complete archive digest and checks the payload tree
and executable identities against the release policy. The boot runner rechecks
that digest on its input snapshot. Replacement of `artifact.bin` after package
verification fails before guest startup.
