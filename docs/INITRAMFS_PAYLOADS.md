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
hard links. Validation precedes output creation. An operating-system write
failure may leave a partial output; independently verify before using or signing
any archive.

## Bounds and interpretation

Ordinary-file inputs only; leaf symlinks, FIFOs and devices are refused. Combined
`/init` and payload contents are capped at 64 MiB. The complete tree is capped at
4,096 entries, manifest JSON at 1 MiB, and paths at 32 components with at most
255 bytes per component and fewer than 4,096 bytes total. Archive inputs and gzip
expansion are capped at 128 MiB. These host-tool bounds do not prove speaker fit.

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
