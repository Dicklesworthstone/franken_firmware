# Offline signed userspace packages

`ffw-package` creates and verifies ordinary-file packages for the existing
[U02 update engine](../../docs/contracts/u02.md). It supplies the signed input
that `Engine::begin_stage` consumes; it does not activate software or contact a
speaker. No Rust compilation is needed to use this host tool.

## Prerequisites

Use a POSIX host with Python 3.11 or later, the `cryptography` Python package
with Ed25519 support, and the system libsodium library. Debian/Ubuntu packages
are `python3-cryptography` and `libsodium23`; use the interpreter into which the
Python package is installed. Missing native dependencies cause a named refusal,
never a fallback to the test-only Python signature implementation.

OpenSSL through `cryptography` imports and signs with the private key.
Libsodium supplies public-point validation. The wrapper also uses the upstream
[explicit subgroup check](https://doc.libsodium.org/advanced/point-arithmetic#point-validation)
to cover older libsodium versions, and enforces U02's strict signature rules.

Supply an Ed25519 PKCS#8 PEM private key from your signing process and a
separately provisioned Ed25519 SubjectPublicKeyInfo PEM public key for
verification. The private key file must be an ordinary file with no group or
other permission bits, normally mode `0600` or `0400`. The tool does not
generate, rotate, export, or copy private keys into packages.

## Create a package

Every configuration field below is required. This example describes an
**offline fixture**, not an attested board or a production firmware image:

```json
{
  "schema": "ffw.u02.package-config.v1",
  "profile_id": "offline-test-board",
  "hw_rev": "R1",
  "kernel_profile": "offline-kernel-profile",
  "isa": "ppc32-be",
  "version": 100,
  "security_version": 5,
  "settings_schema": 3,
  "settings_read_min": 2,
  "calibration_schema": 1,
  "wire_schema": 2,
  "wire_read_min": 1,
  "wire_read_max": 2,
  "features": ["protected_render", "synchronized_groups"],
  "evidence_digest": null,
  "ssh": null
}
```

Save your configuration as `.local-real/release.json`. Keep private signing
material and real artifacts out of Git. Use an already-built userspace payload:

```bash
mkdir -p build
scripts/update/ffw-package create \
  --config .local-real/release.json \
  --artifact build/userspace-payload \
  --private-key .local-real/release-key.pem \
  --output-dir build/release-package-001
```

The output directory must not exist. Existing directories, files and symlinks
are refused. Creation copies the actual input bytes into an independent
snapshot; a later change to the source file does not alter the package.
The directory is private (`0700`) and its completed files are read-only (`0400`):

| File | Purpose |
|---|---|
| `artifact.bin` | Exact copied payload; size and SHA-256 are signed. |
| `manifest.ffwm` | The binary U02 FFWM v1 manifest, at most 512 bytes. |
| `bundle.json` | A bounded completion descriptor binding the two files; it is not a trust source. |

No private key, passphrase, original input path, timestamp or unsigned
configuration copy is included. With identical configuration, payload and
signing key, all three output files are byte-for-byte reproducible.

For an encrypted private key, provide its passphrase through an already-open
regular-file or pipe descriptor using `--passphrase-fd N`. For example, when
your signing process already supplies a protected passphrase file:

```bash
scripts/update/ffw-package create \
  --config .local-real/release.json \
  --artifact build/userspace-payload \
  --private-key .local-real/encrypted-release-key.pem \
  --output-dir build/release-package-002 \
  --passphrase-fd 3 3< .local-real/release-key.passphrase
```

A pipe must reach EOF within five seconds. Passphrases are at most 4,096 bytes;
one terminal LF or CRLF is stripped, and embedded line breaks are refused.
The caller retains ownership of the descriptor. FIFO reads temporarily become
nonblocking and restore their prior mode on success or failure. The signing
process should be the only reader of its passphrase stream. There is no argv
passphrase option, environment-variable password lookup or interactive prompt.

## Verify with independent trust

```bash
scripts/update/ffw-package verify \
  --bundle build/release-package-001 \
  --trusted-key .local-real/release-public.pem
```

The public key must come from your own trust provisioning, not from the
untrusted package being checked. The package contains no public key to trust
automatically. Verification checks strict key admission, the domain-separated
Ed25519 signature, release declarations, the exact payload size and SHA-256,
and agreement with the completion descriptor. Filenames are fixed; descriptor
values can never redirect a read. Missing, extra, aliased or nonregular entries
are refused. Manifest and descriptor handles stay open through payload hashing
so mutation or replacement during verification prevents success.

Success prints one bounded JSON object with `status` equal to `created` or
`verified`, signed identifiers and digests, `signature: "verified"`,
`payload: "verified"`, and `device_admission: "not_evaluated"`.
Refusals exit with code 2 and print a stable reason code on stderr; paths,
rejected argument values and passphrases are omitted. An interruption exits 130.

## Sign and verify a pinned speaker initramfs

When the payload is an initramfs built with `toolchain/src/mkinitramfs.py`, supply
the same trusted payload manifest and a separately obtained digest for PID 1.
Both options work on creation and verification. For example, with the manifest
from the [composition guide](../../docs/INITRAMFS_PAYLOADS.md) and the expected
digest in the shell variable `INIT_SHA256`:

```bash
scripts/update/ffw-package create \
  --artifact build/speaker.cpio.gz --config .local-real/release.json \
  --private-key .local-real/release-key.pem --output-dir build/speaker-release \
  --initramfs-files build/payloads.json --expected-init-sha256 "$INIT_SHA256"

scripts/update/ffw-package verify \
  --bundle build/speaker-release --trusted-key .local-real/release-public.pem \
  --initramfs-files build/payloads.json --expected-init-sha256 "$INIT_SHA256"
```

Before signing, creation checks the copied archive against the `/init` digest,
all declared paths, modes and file digests, and the canonical devices including
`dev/random`. It checks the ELF class, endianness, machine, program headers,
load-segment bounds and executable entry point for PID 1 and either supported
speaker path (`/franken-speaker` or `/usr/bin/franken-speaker`) when present.
This profile requires static ELF32 big-endian executables. For MIPS it requires
the MIPS32r2 architecture flag and rejects n32 and conflicting ABI fields.
The complete tree must be root-owned. The consumer repeats these checks on
the artifact bytes bound by the authenticated manifest using its own pins.
Only archive contents are read, so the original binaries can be offline.
The `initramfs` result reports the inspected PID-1 digest, target, entry count,
number of pinned files, and number of inspected speaker executables.

The archive is bounded to 128 MiB compressed and expanded and 64 MiB of total
payload. Without the two image options, opaque-package hashing and the existing
FFWM wire format work as before. Image checks do not run the code or qualify its
float ABI, instruction use, retained kernel, driver contract or physical board.

### Require image inspection throughout planning and recovery

`plan-rollout`, `plan-migration`, both forms of `plan-recovery`, and
`prepare-route-kit` accept repeatable image policies tied to exact signed
manifest bytes:

```bash
scripts/update/ffw-package prepare-route-kit \
  --route build/ppc-current build/ppc-recovery \
  --trust-store .local-real/release-trust.json --output-dir build/checked-recovery-kit \
  --allow-downgrade \
  --initramfs-policy "$CURRENT_MANIFEST_SHA256" build/current-payloads.json "$CURRENT_INIT_SHA256" \
  --initramfs-policy "$RECOVERY_MANIFEST_SHA256" build/recovery-payloads.json "$RECOVERY_INIT_SHA256"
```

Each `--initramfs-policy MANIFEST_SHA256 FILES_JSON INIT_SHA256` supplies the
same independent file-tree pins and PID-1 digest used by single-package image
verification. Supply one policy for **every distinct manifest** in the complete
input, including current, intermediate, final and held releases. Repeated uses
of a manifest share one policy. Missing, unused or duplicate declarations are
refused. Different releases and ISAs can have different expected trees and
executables. Every package is authenticated and its archive inspected under
one pinned trust snapshot before a plan is returned or a kit directory is
created. A bad later image therefore cannot leave a usable partial plan.

The Python planners and `prepare_route_kit` take
`initramfs_policies={manifest_sha256: InitramfsPolicy(...)}`. Omitting the
argument, or passing `None`, preserves opaque package verification. An explicit
empty mapping requests checked mode and fails the full-coverage requirement.
Checked planning receipts add `initramfs_policies`, with each exact manifest,
policy SHA-256 and encoded byte count; existing plan schemas and ordering rules
remain the same.

Checked route kits use `ffw.u02.recovery-route-kit.v3`, or v4 when retaining
[actual settings copies](#retain-and-restore-settings-for-a-recovery-route). They retain deterministic
sanitized policies under `policies/<manifest-sha256>.json`; `kit.json` binds their
digests and lengths under the independently saved `kit_sha256`. A policy stores
only its schema, expected PID-1 hash, and extra file paths, modes and hashes.
Build-source paths and signing material are excluded. The kit also retains
member-wide or step-specific settings-backup declarations. Policy storage is
bounded at 160 files, 1 MiB per policy, 8 MiB combined, and 4,096 extra files per
policy; the kit record remains bounded at 128 KiB.

Use the ordinary `open-route-kit` command with the saved kit pin, current trust
store, observed member states and fresh recovery consent. It automatically
enforces v3's retained policies; there is no switch that drops image checking
or substitutes fresh unbound pins. Original packages, payload manifests and
build binaries can be offline. Reopening rechecks all current and remaining
archives, copied-policy hashes, current signatures, observed security floors,
settings requirements and route compatibility before selecting any next step.
Completed-only package and policy copies may be retired once independently
confirmed progress makes them unnecessary. A repeated manifest needed again
later remains required.

For checked kits, `next_step` also reports the inspected `initramfs` summary and
`policy_sha256`, and the selection lists current and remaining policy bindings.
The existing v1/v2 route kits and two-package kit commands retain their original
behavior. These archive checks establish image contents and target admission;
they do not boot an image or perform device installation.

## Signing-key rotation and revocation

Use an independently provisioned trust-store file when releases span more than
one signing key. Replace these explanatory placeholders with the 32 raw public
key bytes encoded as 64 lowercase hexadecimal characters:

```json
{
  "schema": "ffw.u02.trust-store.v1",
  "keys": [
    {"public_key": "<old public key hex>", "revoked": true},
    {"public_key": "<current public key hex>", "revoked": false}
  ]
}
```

```bash
scripts/update/ffw-package verify \
  --bundle build/release-package-001 \
  --trust-store .local-real/release-trust.json
```

Verification requires exactly one of `--trusted-key` and `--trust-store`. The
store admits at most four keys, including revoked entries, within 4 KiB of JSON.
All keys undergo U02's native public-point checks. IDs are derived from the
first eight SHA-256 bytes; duplicate IDs, unknown fields and nonboolean
revocation values are refused. Empty stores admit no signer. Unknown or revoked
signers fail before payload processing, without falling back to another key.

During rotation, provision both active keys and verify releases signed by each,
then explicitly mark the retired key revoked. Optional `--trust-store PATH` on
`create` also requires the private key's full public key to be active before
creating an output directory. The selected store stays open throughout the
operation; mutation or replacement prevents success. Results include
`trust_store_sha256`, binding the exact policy bytes used. Neither policy nor
public keys are added to the package, and FFWM bytes remain unchanged.

This is an external policy snapshot. The tool does not distribute trust,
authenticate policy updates, establish their freshness or rollback protection,
or change a device's independently provisioned trust. U02 must still apply its
own current device policy. Trust stores work with opaque payloads or the optional
initramfs and standalone-executable inspections.

## Require a standalone static executable

Add `--require-static-elf` to both creation and verification when the artifact
must be a standalone executable for the release's declared ISA:

```bash
scripts/update/ffw-package create \
  --config .local-real/release.json --artifact build/franken-speaker \
  --private-key .local-real/release-key.pem \
  --trust-store .local-real/release-trust.json \
  --output-dir build/executable-package-001 --require-static-elf

scripts/update/ffw-package verify \
  --bundle build/executable-package-001 \
  --trust-store .local-real/release-trust.json --require-static-elf
```

This explicit profile requires ELF32 big-endian `ET_EXEC`, the declared machine
and header ABI, bounded tables and spans, ordered nonoverlapping load ranges,
4 KiB load-page congruence, distinct mapped pages for nonempty load segments,
and four file-backed bytes at the executable entry point. Dynamic
linking/interpreters, PIE and incompatible MIPS
ISA/ABI declarations are refused. Present MIPS ABI-flags sections and segments
must agree and declare the selected ISA; stripped files remain supported.
The limits are 1,024 program headers and 4,096 section headers. No executable is
mapped or run. This standalone profile cannot be combined with the initramfs
options, which inspect a different artifact representation.

Creation inspects the copied payload after destination hash verification and
before signing, retaining that descriptor until publication finishes. The
consumer repeats inspection on the descriptor whose bytes matched the signed
digest. Late mutation or replacement cannot return successful creation or
verification; partial files remain available for inspection.

The `executable` result reports its structural profile, explicit MIPS revision
evidence, `mapping_page_bytes: 4096` and declared load memory. It retains
`runtime_compatibility: "not_evaluated"`. Declared memory is not RSS or a measured
kernel/driver/process budget. Headers do not prove actual instruction use,
floating-point support, syscall or board compatibility, other kernel page sizes,
safe DSP or execution. The MIPS r2 header flag also represents revisions 3/5;
absent ABI-flags metadata cannot resolve that distinction.

The option leaves package bytes unchanged and records no new signed capability.
Default opaque-payload support remains; consumers that require an executable
must request their own check. A preflight refusal publishes no signed manifest.

## Configuration and admission boundaries

Only `ppc32-be` and `mips32r2-be` are representable by this manifest format.
Use the actual board's profile and kernel capability identity; an ISA name is
not evidence that a particular speaker has that ISA. Labels and schema bounds
follow U02 exactly. Version/security version are unsigned 32-bit integers;
schema fields are nonzero unsigned 16-bit integers with valid read windows.
Duplicate JSON keys, unknown fields, numeric booleans and invalid feature names
are refused before the output directory is created.

Feature names are `airplay2`, `alexa_bridge`, `protected_render`,
`spotify_connect`, `synchronized_groups`, and `tailnet_native`. List only the
features actually declared by your selected artifact. The package tool neither
proves implementation of a feature nor changes the consumer's required-feature
policy. A missing required feature remains an admission refusal in U02.

`evidence_digest` is 64 lowercase hexadecimal characters or explicit `null`
for absent evidence. Absence remains all-zero evidence on the wire and cannot
qualify production admission. A signed package does not establish an attested
board, an adequate staging capacity, an anti-rollback floor, calibration
compatibility, compatible group members, vendor acceptance or a healthy boot.

`ssh` must be explicitly `null` when the release declares no SSH daemon. That
declaration is not inferred from filenames and does not scan an opaque payload.
If the image adds or retains SSH, supply every field below:

```json
{
  "source_digest": "<64 lowercase hexadecimal characters>",
  "build_digest": "<64 lowercase hexadecimal characters>",
  "libc": "musl-1.2.5",
  "major": 10,
  "minor": 6,
  "portable": 2,
  "fix": "upstream",
  "fix_evidence": null,
  "auth": ["public_key_only", "include_match_resolved"],
  "qualification": "<64 lowercase hexadecimal characters>"
}
```

The angle-bracket strings are explanatory placeholders, not valid digests.
Source, build and qualification digests must be nonzero. `fix: "upstream"`
must meet U02's fixed-release threshold; `fix: "reviewed"` requires a nonzero
review digest in `fix_evidence`. The producer requires public-key-only resolved
authentication and the qualification digest. These are signed declarations:
the separately authorized daemon/guest qualification remains external.

The producer always encodes the **userspace** stage and zero vendor/bypass/A/B
claim flags. It cannot manufacture factory trust or two-slot capacity.

## Prepare an offline recovery kit

Keep verified copies of the installed package and its proposed replacement
together before the original release files go offline.

```bash
scripts/update/ffw-package prepare-kit \
  --previous build/installed-release --candidate build/proposed-release \
  --trust-store .local-real/release-trust.json --output-dir build/recovery-kit
```

Supply the package known to be installed. The candidate must pass the single-member
forward-upgrade checks, including board identity, settings compatibility and
security version. This command copies both complete signed bundles to ordinary
files under `previous/` and `candidate/`. It streams each payload, independently
verifies the copied bundles under the same external trust snapshot, and synchronizes
them before publishing `kit.json`. Keep the returned `kit_sha256` independently.
The output directory must be new. A failed preparation can leave partial files.
Retry into a fresh directory. Both the kit and source directories must be under
the cooperating release owner's control.

Each archived bundle can be verified with the normal `verify` command after
restart, under the then-current trust store. The kit occupies both bundles'
combined size on the host. It grants no device capacity, activation or rollback
authority. The real update engine owns device state and trial reservations.

### Reopen a saved package after restart

Use the digest recorded during preparation and supply the current trust store,
installed manifest digest, persisted security floor and actual stored settings
schema from an independent source. The command prints the selected package
subdirectory, signed manifest and artifact digests after rechecking its bytes.

```bash
scripts/update/ffw-package open-kit --kit build/recovery-kit \
  --kit-sha256 "$SAVED_KIT_SHA256" --trust-store .local-real/release-trust.json \
  --select previous --installed-manifest "$INSTALLED_MANIFEST_SHA256" \
  --security-floor "$PERSISTED_FLOOR" --settings-schema "$STORED_SCHEMA"
```

Choose `candidate` to reopen the staged update. Choose `previous` to reopen the
saved recovery package. After an unconfirmed, failed trial the installed manifest
and floor still describe the previous release. A healthy committed trial changes
both. Going back to a lower release version after confirmation also requires
`--allow-downgrade`; even with consent, the selected package must meet the
current floor and the security version of the known installed release. An
unknown installed manifest or unreadable stored settings schema stops selection.
If separate recovery work restores settings, supply its verified resulting schema.

Current trust applies to the package being selected. Revocation or damage of
an abandoned candidate cannot prevent selection of a valid previous package.
The external kit pin binds both roles, so a different validly signed package
cannot replace the one reserved for recovery. Keep that pin independently of
the kit, and use the latest observed state on each invocation. This is a host
custody check. It issues no trial tickets, launches no payload and leaves actual
device admission, group policy and boot decisions with the update engine.

### Archive and resume a complete group recovery route

Use `prepare-route-kit` to retain every signed intermediate needed by
[bridge-assisted recovery](#recover-through-signed-compatibility-releases).
It accepts the same ordered routes and explicit downgrade/backup policy as
`plan-recovery --route`:

```bash
scripts/update/ffw-package prepare-route-kit \
  --route build/ppc-current build/ppc-read-both build/ppc-emit-old build/ppc-recovery \
  --route build/mips-current build/mips-read-both build/mips-emit-old build/mips-recovery \
  --trust-store .local-real/release-trust.json --output-dir build/group-recovery-kit \
  --allow-downgrade --settings-backup 1 2 --settings-backup 2 2
```

Preparation first verifies all packages and finds a complete compatible
schedule. It then copies each distinct manifest's complete bundle once, under
`packages/<manifest-sha256>/`, verifies the destination bytes independently and
synchronizes them. Only then does it publish `kit.json`. Package ordering and
the completion record are deterministic. Identical packages used by several
members share one saved copy; original input directories remain unchanged.
The output directory must be new, and a failed attempt preserves its partial
files without publishing successful completion.

Keep the returned `kit_sha256` independently of the kit. It binds the complete
ordered routes, original step policies, declared backup schemas and preparation
trust digest. Member-wide backup policies use `ffw.u02.recovery-route-kit.v1`;
step-specific policies use `ffw.u02.recovery-route-kit.v2` to bind each original
transition's declaration. Both have a 128 KiB bound; ordinary bundle descriptors
retain their 4 KiB bound. At most
32 members, five packages per route and 160 distinct bundles can be retained.
Payloads are copied in bounded chunks. Original package paths and signing keys
are not stored, so the kit can be moved and reopened after those paths go offline.
The existing two-package `prepare-kit` and `open-kit` formats remain supported.

After a restart, use `open-route-kit` with the independently retained pin,
current trust store and **observed state for every member in the original input
order**, including held members. Each `--member-state` has four values:

| Value | Meaning |
|---|---|
| `POSITION` | Number of completed transitions within that member's original route: zero for its starting package. |
| `INSTALLED_MANIFEST` | Independently observed installed manifest SHA-256, which must equal the package at that exact position. |
| `SECURITY_FLOOR` | Independently observed persisted security floor. |
| `SETTINGS_SCHEMA` | Actual stored settings schema, including any separately verified restoration. |

For example, with both members still at the beginning and their observed
values in the named shell variables:

```bash
scripts/update/ffw-package open-route-kit --kit build/group-recovery-kit \
  --kit-sha256 "$SAVED_KIT_SHA256" --trust-store .local-real/release-trust.json \
  --member-state 0 "$PPC_MANIFEST" "$PPC_FLOOR" "$PPC_SETTINGS" \
  --member-state 0 "$MIPS_MANIFEST" "$MIPS_FLOOR" "$MIPS_SETTINGS" \
  --allow-downgrade --settings-backup 1 2 --settings-backup 2 2
```

A manifest can appear more than once in a route, such as `A → B → A → C`.
The explicit position distinguishes those occurrences. Reopening never guesses
that a previously selected step was installed. Supply updated observations
after the separate update owner has confirmed a transition.

Reopening replays the saved step indices and checks the external pin, then
verifies every current and remaining package under one current trust snapshot.
It recomputes a complete compatible continuation from all supplied positions
before selecting a next step. Every future candidate must satisfy its member's
observed security floor, the signed current security version and all subsequent
increases. The first transition consumes the actual observed settings schema;
later transitions consume the schema written by their immediate predecessor.
An already installed held package is an observed peer, not a fresh installation
request against its floor.

Downgrade consent and any required backup declarations must be supplied again.
Fresh backup declarations must match the schemas and policy form pinned during preparation.
If an actual stored schema is already readable, reopening does not request an
unnecessary restore. These schema-only declarations do not archive settings
contents. Use [retained settings copies](#retain-and-restore-settings-for-a-recovery-route)
when the kit must supply the actual restore bytes. Calibration and credential
state always come from the independently pinned current journal.

For a route whose settings schemas change from 5 to 3 to 2 and whose targets
can read only their respective schemas, pin separate preserved copies:

```bash
scripts/update/ffw-package prepare-route-kit \
  --route build/current-schema5 build/bridge-schema3 build/recovery-schema2 \
  --trust-store .local-real/release-trust.json --output-dir build/settings-recovery-kit \
  --allow-downgrade --settings-backup-step 1 1 3 --settings-backup-step 1 2 2
```

`--settings-backup-step MEMBER ROUTE_STEP SCHEMA` binds the copy to an original
one-based transition, independently of the order in which other members move.
The v2 kit stores these declarations with the exact signed manifest routes under
the external kit pin. Member-wide and step-specific declarations may be used for
different members, but cannot be mixed for the same member.

After independently confirming installation of the bridge at original position
1, reopen with the remaining transition's **original** index, 2:

```bash
scripts/update/ffw-package open-route-kit --kit build/settings-recovery-kit \
  --kit-sha256 "$SAVED_KIT_SHA256" --trust-store .local-real/release-trust.json \
  --member-state 1 "$BRIDGE_MANIFEST" "$PERSISTED_FLOOR" 3 \
  --allow-downgrade --settings-backup-step 1 2 2
```

Do not renumber that declaration to step 1 after resuming. Each supplied member,
original step and schema must match its pinned declaration before completed
steps are filtered out. Correct declarations for completed transitions may be
supplied again, allowing reuse of the full original policy. They do not authorize
another transition. Required remaining restores need fresh matching declarations;
already readable observed settings avoid an unnecessary restore. The complete
remaining route is checked before returning any next step, so a missing backup
for a later transition refuses the continuation too. Existing v1 kits continue
to use their original member-wide policy.

The result uses `ffw.u02.recovery-route-selection.v1`. `remaining_steps` gives
the complete new schedule using the **original** per-member `route_step`
indices, exact manifest hashes and required restores. `next_step` adds the
fixed relative `bundle` path and the verified artifact digest, size and signed
security version, so the update owner can open the retained bytes. When the
supplied observations are at every route's end, `status` is `complete` and
`next_step` is `null`; this describes the supplied route positions, not a
device-health or installation claim.

Completed packages that no member still needs may be retired or have their
signers revoked without blocking continuation. Current, held and future
packages remain mandatory and subject to current trust. Their directories and
file descriptors stay in custody through the entire selection, so changes to
an earlier verified package during later verification prevent success. No
continuation is returned for an incomplete group observation, an incompatible
current group, a rejected future step or a route whose remaining steps cannot
all be scheduled. Selection changes no device, kit progress or settings and
retains `device_admission: "not_evaluated"`.

## Export and restore actual U01 settings

Export a settings-only backup from a quiescent standard U01 file journal:

```bash
scripts/update/ffw-package export-settings-backup \
  --journal .local-real/schema3.journal --journal-sha256 "$SCHEMA3_JOURNAL_SHA256" \
  --settings-schema 3 --output .local-real/schema3-settings.json
```

The input must be a private, ordinary, unlocked `FFWJFILE` v1 file using the
selected native journal profile. The default `standard` profile has a 32-byte
file header and two 8,192-byte segments.
The tool validates the envelope, checksums, active segment, committed records
and all five namespaces before exporting namespace 1. Dirty tails, incomplete
records, ambiguous active segments, unsupported geometry and inconsistent
state require the existing journal recovery owner; this command refuses them.
The caller supplies the independently known **application settings schema**;
the generic journal format does not encode it.

For an existing journal created by the native worker with its explicit fleet
control development profile, add `--journal-profile fleet`:

```bash
scripts/update/ffw-package export-settings-backup \
  --journal .local-real/fleet.journal --journal-profile fleet \
  --journal-sha256 "$FLEET_JOURNAL_SHA256" --settings-schema 3 \
  --output .local-real/fleet-settings.json
```

| Profile | Complete file | Segment size | Credential identities, including tombstones | Maximum opaque record value |
|---|---:|---:|---:|---:|
| `standard` | 16,416 bytes | 8,192 bytes | 16 | 256 bytes |
| `fleet` | 32,800 bytes | 16,384 bytes | 33 | 464 bytes |

These are the two committed native profiles; arbitrary sizes and limits are
refused. `fleet` remains a host-development control profile, with no implied
device qualification. The selected profile must match the current file exactly;
restoration preserves its envelope and geometry. The command never grows a
standard journal into a fleet journal or shrinks one in the other direction.

Save the returned `backup_sha256` independently. The canonical
`ffw.u01.settings-backup.v1` file binds the source journal digest, application
schema and exact settings keys and values. It contains no credential,
calibration, opaque-record or monotonic-mark namespace. Settings themselves
may be private, so the output is mode `0600`, and existing paths are refused.
Each backup is at most 4 KiB. Receipts contain counts and digests, not settings
contents or input paths.

To apply a saved copy to a separate current journal:

```bash
scripts/update/ffw-package restore-settings-backup \
  --journal .local-real/current.journal --journal-sha256 "$CURRENT_JOURNAL_SHA256" \
  --backup .local-real/schema3-settings.json --backup-sha256 "$SCHEMA3_BACKUP_SHA256" \
  --output .local-real/restored-schema3.journal
```

Both independent digests are mandatory. The source journal is held under an
exclusive nonblocking lock throughout validation and output publication. The
new native-format journal contains the saved settings and the **current**
credentials, credential versions and revocation tombstones, calibration,
opaque records and monotonic marks. A changed state advances the native
generation and sequence through a compacted snapshot and retires the previous
segment; an identical settings state is copied byte-for-byte. Exhausted
counters are refused. Original journals and backups are never overwritten.

`restore-settings-backup` and `restore-route-settings` also accept
`--journal-profile fleet` for their **current** journal. Settings limits are
identical in both profiles, so the existing settings-only backup format can be
used across profiles without copying the old journal's geometry or non-settings
namespaces. Fleet restoration preserves all 33 current credential slots,
including revocations, and full-size control records. Python callers use the
`journal_profile="fleet"` keyword on the corresponding export, snapshot and
restore functions. Omission retains the original standard behavior and receipts.

The new `0600` file is read back and both it and its parent directory are
synced before success. The `ffw.u01.settings-result.v1` receipt includes the
output digest, generation, sequence and `changed` flag. A failed output may
remain for inspection; retries must use a new destination. This command
prepares a file for the existing journal/update owner. It does not select or
activate a release, replace a live journal, or claim device admission.

## Retain and restore settings for a recovery route

A v4 route kit retains the actual copies required for each original
transition. For a route that needs settings schemas 5 → 3 → 2, export the
preserved schema-3 and schema-2 journals as above, then prepare:

```bash
scripts/update/ffw-package prepare-route-kit \
  --route build/current-schema5 build/bridge-schema3 build/recovery-schema2 \
  --trust-store .local-real/release-trust.json --output-dir build/copied-settings-kit \
  --allow-downgrade \
  --settings-copy 1 1 .local-real/schema3-settings.json "$SCHEMA3_BACKUP_SHA256" \
  --settings-copy 1 2 .local-real/schema2-settings.json "$SCHEMA2_BACKUP_SHA256"
```

`--settings-copy MEMBER ROUTE_STEP FILE SHA256` binds each independently pinned
copy to a one-based member and its original transition index. Preparation
derives the schema declaration from the copy itself. Copied mode requires
complete coverage of needed restores and cannot mix in schema-only backup
declarations. All packages, copies and the complete route must pass admission
before the kit is created.

The `ffw.u02.recovery-route-kit.v4` record binds copied files at
`settings/<backup-sha256>.json` under the returned external `kit_sha256` pin.
Identical copies share storage. There are at most 128 bindings, each at most
4 KiB, with a 512 KiB aggregate bound. Original packages, journals and backup
paths can then be offline. Adding `--initramfs-policy` retains the same complete
image coverage and checks described above; omitting it keeps opaque signed
package verification. Existing v1/v2/v3 kit consumers remain supported.

To prepare settings for the next admitted transition, supply all observed
member states, fresh recovery consent, the selected journal's member and its
independent current digest:

```bash
scripts/update/ffw-package restore-route-settings \
  --kit build/copied-settings-kit --kit-sha256 "$SAVED_KIT_SHA256" \
  --trust-store .local-real/release-trust.json \
  --member-state 0 "$CURRENT_MANIFEST_SHA256" "$PERSISTED_FLOOR" 5 \
  --allow-downgrade --settings-backup-step 1 1 3 --settings-backup-step 1 2 2 \
  --member 1 --journal .local-real/current.journal \
  --journal-sha256 "$CURRENT_JOURNAL_SHA256" \
  --output .local-real/next-step.journal
```

The command rechecks current trust, security floors, every remaining package
and settings copy, and a complete compatible continuation before writing.
`--member` must match the next selected member; restoration requires a retained
copy and an actual settings mismatch at that step. The destination must be
outside the kit. All retained inputs stay in custody through creation of the
separate journal, whose non-settings state comes from the supplied current
journal exactly as in standalone restoration.

The `ffw.u02.recovery-route-settings.v1` receipt has `status: "prepared"`, the
ordinary route selection, and `settings_restore` with the new journal digest.
`next_step.settings_backup` identifies the exact retained copy. The receipt
does not advance a route position or confirm installation. After the update
owner independently confirms the bridge, supply position 1 and its actual
manifest, settings schema and current journal. The next copy remains bound
to original step 2. Completed-only copies may be retired; a copy needed again
later remains mandatory. Ordinary `open-route-kit` also checks v4 copies and
returns their bindings without creating a journal.

### Bind recovery to the native journal's update state

For a current journal maintained by the native U02 engine, add
`--require-journal-update-state` to `restore-route-settings`. It works with
either `--journal-profile standard` or `--journal-profile fleet`. The check
runs under the same exclusive journal lock used to prepare the settings copy:

- The committed `u02.inst` record must match every installed-summary field
  and the manifest digest of the authenticated package at the observed route
  position. A matching digest alone is insufficient.
- The actual `u02.floor` monotonic mark must equal the supplied security-floor
  observation. A missing mark means zero, as in the native engine.
- Any `u02.upd` record refuses with `journal_update_owner_required`. The native
  owner must resolve an outstanding update or trial before preparing a settings
  copy; this command does not interpret or clear that transaction.
- An existing `u02.fail` record must have the native version and length. If its
  digest appears anywhere in this member's remaining route, preparation refuses
  with `candidate_previously_failed`, even when the failed release is a later
  transition. A valid unrelated failure is retained.

Missing installed state, malformed records, an installed-summary mismatch or
a floor mismatch refuses before output creation. Successful receipts add
`settings_restore.journal_update_state` containing
`installed_manifest_sha256`, `security_floor` and `failed_manifest_sha256`
(null when no failed marker exists). All update records, monotonic marks and
other non-settings namespaces remain unchanged in the prepared journal.

The flag binds only the selected member's supplied journal. Observations for
other members still come from the caller, and the actual application settings
schema remains an independent observation: an installed firmware summary does
not prove which schema is currently stored. A prepared journal does not confirm
installation or advance native update state. Without the flag, the existing
generic-journal behavior and receipt remain unchanged.

## Plan a rolling group update

Use `plan-rollout` to find an order in which a group can take signed updates
one speaker at a time while every member can still read every peer's wire
schema. Pass a current and candidate package directory for **each member**.
Supply its current package twice to keep a member on its present version.

```bash
scripts/update/ffw-package plan-rollout --trust-store .local-real/release-trust.json \
  --member build/ppc-current build/ppc-candidate \
  --member build/mips-current build/mips-candidate \
  --member build/held-current build/held-current
```

The tool checks complete packages, including unchanged ones, against one
external trust-store snapshot. The result binds one-based input positions to
the verified current and candidate manifest hashes. For example, an
`upgrade_order` of `[2, 1]` means update the second speaker, then the first;
the third stays on its current package. Identical manifest hashes require no
step. Input paths are omitted.

This forward-upgrade preflight assumes each current package describes the
installed image and its written settings schema. Changed packages must match
the member's board profile, hardware revision, ISA, kernel profile and
calibration schema, increase version, preserve or raise security version,
and read the current settings without a backup. Members may have different
ISAs and run different versions. For a group of two or more, the current and
candidate packages of every member must declare `synchronized_groups`, including
members held at their current version. A standalone upgrade has no peer capability
requirement. Up to 32 members can be supplied.

The planner checks both directions of communication across the whole starting
and final group. For each pair, if one candidate cannot communicate with the
other speaker's current image, that other speaker must change first. The result
orders these dependencies or reports the members in a dependency cycle. In
the latter case neither a different input order nor updating a compatible
unrelated speaker will allow a serial rollout with those packages. Compatibility
refusals include input positions on stderr and emit no partial plan.

This checks signed declarations offline. Include disconnected members using
their known current packages. When a member's state is unknown, the caller
cannot establish the complete group input. The result records
`device_admission: "not_evaluated"`. Each device's current trust, floors,
settings, capacity, staging and trial-boot decisions still apply.

## Cross a wire or settings transition with intermediate releases

When the current and final packages cannot be installed one member at a time,
supply signed compatibility releases with `plan-migration`. For example, an old
group that speaks and reads only wire schema 1 cannot move directly to releases
that speak and read only schema 2. In the example below the PPC bridge emits
schema 1 and reads either version. The MIPS bridge emits schema 2 and also
reads either version.

```bash
scripts/update/ffw-package plan-migration --trust-store .local-real/release-trust.json \
  --route build/ppc-current build/ppc-bridge build/ppc-final \
  --route build/mips-current build/mips-bridge build/mips-final
```

An order of `[1, 2, 1, 2]` moves PPC to its bridge, MIPS to its bridge, then
PPC and MIPS to their final releases. Each occurrence advances that member
exactly one position in its supplied route. A one-package route holds the
member at its current release throughout. The JSON receipt lists the verified
manifest hashes for every route in order and the digest of the external trust
store. Each unique supplied path undergoes full package verification under the
same trust snapshot, including intermediate and held releases.

The planner checks the forward-upgrade policy for every adjacent release,
including board identity, security version and the settings schema written by
its immediate predecessor. Each multi-member group state must support synchronized
playback and bidirectional wire communication, including every held member.
The tool can interleave routes and reconsider a locally compatible step that
leaves another member stranded. Every supplied intermediate is mandatory.

The bounds are 32 members and four upgrades per member. Direct routes use the
same dependency ordering as `plan-rollout`. For multi-hop routes the planner
schedules independent subsets of the group separately. Two subsets can be
scheduled separately only when every combination of their members’ supplied
releases is wire-compatible. The planner explores at most 16,384 nonterminal
states across all searches combined. A
`no_serial_migration_order` refusal means no valid ordering exists for the
supplied routes. A `migration_search_limit` refusal leaves feasibility
undetermined. Neither refusal emits a partial plan. The same installed-state
assumptions and device-admission boundaries as `plan-rollout` apply.

## Discover the required compatibility bridges

When several signed intermediate releases are available, `discover-migration`
can choose the necessary bridges and their installation order together. Supply
each member's fixed current and final package, then explicitly list optional
bridge packages by one-based member position:

```bash
scripts/update/ffw-package discover-migration \
  --trust-store .local-real/release-trust.json \
  --member build/ppc-current build/ppc-final \
  --member build/mips-current build/mips-final \
  --bridge 1 build/ppc-bridge --bridge 1 build/ppc-other-release \
  --bridge 2 build/mips-bridge
```

The planner searches complete group states. It can select a bridge that changes
which wire schemas a member reads before changing the schema it emits, or one
that makes a later settings transition readable. Each selected transition must
retain board, hardware, ISA, kernel and calibration identity, increase release
version, preserve or raise security version, and read its predecessor's settings.
Every intermediate group must retain synchronized-group capability and mutual
wire compatibility. Repeating a member's current package as its target holds
that member throughout; optional bridges cannot move it.

A successful result minimizes the number of actual installations among routes
within the supplied pool and bounds. Direct compatible upgrades need no bridge.
Ties are deterministic even if bridge arguments are reordered. An unsuitable or
unnecessary bridge can remain unselected, but every supplied package still
undergoes full signature, payload and trust verification before search. No
directory scanning or release downloading occurs.

The `ffw.u02.migration-discovery.v1` receipt contains `members` with each chosen
`route_manifest_sha256`, an `upgrade_order` of member advances, the external
`trust_store_sha256`, and `states_explored`. It contains no local paths. The
limits are 32 members, six bridge inputs per member, four installations per
member, and 16,384 admitted search states across all searches, including queued
states. Independent compatible components can be searched separately. A direct
solution reports zero searched states. `no_serial_migration_order` means no
route exists within these candidates and transition bounds;
`migration_search_limit` means the bounded search could not decide. Neither
refusal returns a partial plan.

### Keep the discovered migration as a portable kit

Use the same inputs with `prepare-migration-kit` and a new output directory to
retain exactly the selected packages:

```bash
scripts/update/ffw-package prepare-migration-kit \
  --trust-store .local-real/release-trust.json \
  --member build/ppc-current build/ppc-final \
  --member build/mips-current build/mips-final \
  --bridge 1 build/ppc-bridge --bridge 1 build/ppc-other-release \
  --bridge 2 build/mips-bridge \
  --output-dir build/discovered-migration-kit
```

All supplied packages and the trust store remain in custody through creation.
The resulting kit uses the existing `ffw.u02.recovery-route-kit.v1` format, or
v3 when initramfs policies are enabled. Unselected candidates are not copied.
The command's receipt adds `discovery` to the ordinary prepared-kit result;
the saved `kit.json` format is unchanged. Retain its external `kit_sha256` and
use `open-route-kit` with each member's actual observed position, installed
manifest, security floor and settings schema. The kit can resume after the
original candidate paths become unavailable.

Both commands accept `--initramfs-policy`. When enabled, policies must cover
every unique supplied package, including unused bridges, and all artifacts
undergo image inspection. Only selected policies are retained in the kit and
listed in the discovery receipt. Existing image-policy limits still apply:
160 unique policies and 8 MiB aggregate encoded policy data.

These two migration commands remain forward-only. For recovery releases and
explicit settings-backup declarations, use the recovery discovery commands
below or the explicit recovery-route tools. As with `plan-rollout`, current
packages must accurately describe the known installed state. A chosen route or
prepared kit does not install firmware or replace each device's native
admission, staging and trial-boot decisions.

## Discover signed recovery bridges

When a group cannot move directly to its recovery releases, `discover-recovery`
chooses compatible intermediates from explicitly supplied signed packages.
Each `--member` fixes a current and final package; repeated current packages
hold that member in every group compatibility check. The search admits at most
four transitions per member and chooses a complete route with the fewest total
transitions. It does not scan directories or download releases.

```bash
scripts/update/ffw-package discover-recovery \
  --trust-store .local-real/release-trust.json \
  --member build/ppc-current build/ppc-recovery \
  --member build/mips-current build/mips-recovery \
  --bridge 1 build/ppc-recovery-bridge \
  --bridge 2 build/mips-recovery-bridge \
  --allow-downgrade --settings-backup 1 2 --settings-backup 2 2
```

The same inputs work with `prepare-recovery-kit --output-dir NEW_DIRECTORY`.
That command copies the selected releases into the existing portable route-kit
format, retains the chosen member routes and explicit recovery policy, and
returns an external `kit_sha256` pin. All supplied packages, including unused
bridges, must authenticate under the same external trust snapshot and remain
unchanged through copying. No unselected release is copied. The kit can be
reopened with `open-route-kit` after the original input paths are unavailable.

Recovery may move through higher or lower release versions. A lower version
at **any** selected transition requires `--allow-downgrade`, including an
intermediate rollback on the way to a newer corrective release. Every step
must preserve board, hardware revision, ISA, kernel and calibration identity,
and may never lower its predecessor's security version. Every intermediate
installed group must retain bidirectional wire compatibility. A changed
member may revisit a release when another member needs that temporary bridge;
the route's observed position distinguishes repeated manifests on reopening.

`--settings-backup MEMBER SCHEMA` declares one independently preserved settings
schema available to that member. Discovery uses the settings written by each
preceding release and selects a restore only if the next release cannot read
them. A declaration neither creates a backup nor proves that its bytes are
available. The receipt identifies every necessary restore at its selected
member and route-step position. Use the explicit route tools when different
steps require different backups. Reopening the prepared kit still requires
fresh downgrade consent, required backup declarations, the actual installed
manifest and route position, observed security floor and current settings
schema. A saved plan never overrides that observed state or current trust.

### Carry pinned settings copies through discovery

`prepare-recovery-kit` can retain the actual preserved settings instead of
schema-only declarations. Export each backup as described in
[settings preservation](#retain-and-restore-settings-for-a-recovery-route),
then provide its independent SHA-256 pin:

```bash
scripts/update/ffw-package prepare-recovery-kit \
  --trust-store .local-real/release-trust.json \
  --member build/ppc-current build/ppc-recovery \
  --member build/mips-current build/mips-recovery \
  --bridge 1 build/ppc-recovery-bridge \
  --bridge 2 build/mips-recovery-bridge \
  --allow-downgrade --output-dir build/discovered-settings-kit \
  --settings-copy 1 .local-real/ppc-schema2-settings.json "$PPC_BACKUP_SHA256" \
  --settings-copy 2 .local-real/mips-schema2-settings.json "$MIPS_BACKUP_SHA256"
```

Here `--settings-copy MEMBER FILE SHA256` supplies **one copy per member**;
discovery chooses the route-step positions. The copy's own settings schema
determines which recovery transitions are possible. All supplied copies must
pass private-file, digest and content checks, including unused copies. The
complete declaration list is validated before any backup opens. There are at
most 32 copies, each at most 4 KiB, with a 128 KiB aggregate input bound.
Python callers pass `settings_copies={member: SettingsBackup(...)}` to
`prepare_recovery_kit`; the consumer freezes and validates every copy before
opening packages, trust or output.

Only copies needed by selected transitions are retained, bound to the exact
member and original route-step index in a v4 kit. The same member's copy may
serve several transitions, and identical retained bytes share storage. A route
requiring no restoration keeps the ordinary kit format and omits unused
copies. Copied mode cannot be combined with `--settings-backup`. Use the
explicit `prepare-route-kit --settings-copy MEMBER ROUTE_STEP FILE SHA256`
form when a member's route needs several different preserved schemas.

The returned `kit_sha256` pins packages, selected policy and retained settings.
Original backup files and packages may then be offline. Reopen with
`open-route-kit`, supplying fresh state and consent; the saved copy itself
does not authorize restoration. The selected `steps` and
`step_settings_backups` identify the positions for fresh
`--settings-backup-step MEMBER STEP SCHEMA` declarations. The existing
`restore-route-settings` workflow prepares a separate current journal using
those retained bytes, preserving current credentials, revocations, calibration
and update records. It never overwrites the supplied current journal.

### Discovery receipts and bounds

The `ffw.u02.recovery-discovery.v1` receipt contains `recovery_order`, `steps`,
`members`, the external `trust_store_sha256`, and `states_explored`. Each step
binds the current/target manifest hashes, downgrade status, and any required
`settings_restore_schema`; it contains no input paths. A portable kit may
choose another valid interleaving of the same member routes. Its transition
identities, consent requirements and necessary restores remain identical.

The bounds are 32 members, six bridge inputs per member, four transitions per
member, and a shared limit of 16,384 discovered states, including queued and
terminal states. Ties are deterministic regardless of bridge input ordering.
An immediately compatible direct recovery needs no search.
`no_serial_recovery_order` means the supplied candidates and transition limits
have no complete route; `recovery_search_limit` means the bounded search could
not decide. Neither result returns a partial recovery. Unknown endpoints,
incompatible initial/final groups and prohibited security decreases retain
their specific refusal reasons.

Both commands support `--initramfs-policy` for every supplied unique package,
including unused candidates. Only selected policies are retained in the kit.
`device_admission` remains `not_evaluated`: these commands prepare offline
recovery choices and never install a package, advance native journal state,
or alter a speaker.

## Plan group recovery

Use `plan-recovery` when a partially or fully updated group needs to move to
known recovery packages. Pass each member's **present** package and its desired
target. The target may be a previous release or a newer corrective release;
repeat the current package to leave a member unchanged.

```bash
scripts/update/ffw-package plan-recovery --trust-store .local-real/release-trust.json \
  --member build/ppc-current build/ppc-recovery \
  --member build/mips-current build/mips-recovery \
  --member build/held-current build/held-current \
  --allow-downgrade --settings-backup 1 2
```

`--allow-downgrade` explicitly permits lower release versions for this plan.
A newer corrective release needs no downgrade consent. Neither option nor a
settings backup permits a lower security version: a previous package below
the current security version is refused. Reissuing different bytes under the
same release version is also refused. Recovery preserves each member's board,
hardware revision, ISA, kernel profile and calibration schema.

If a target cannot read the settings schema written by its current package,
`--settings-backup MEMBER SCHEMA` declares an already preserved settings copy
whose schema the target can read. `MEMBER` is the one-based `--member` position;
`SCHEMA` is from 1 through 65535. Repeat the option for other members. Duplicate
or unknown member declarations are refused. A compatible current schema is
preferred: merely declaring an available backup never schedules its restoration.

The JSON result uses `ffw.u02.recovery.v1`. `recovery_order` lists the members
to change, `downgrade_members` identifies lower release versions requiring
device-side downgrade consent, and `settings_restores` lists only the required
`{"member": 1, "schema": 2}` restorations, in recovery order. Each member is
bound to the hashes of its verified current and target manifests. Unchanged
members appear in that binding but have no recovery step or settings restore.

Every current and target package is fully verified against the same external
trust snapshot, including unchanged members. Revoked keys and corrupt payloads
cannot participate. The planner keeps the starting group, final group and each
intermediate group bidirectionally wire-compatible, and requires synchronized
group capability from every member of a multi-member group. Recovery order can
be the reverse of an earlier upgrade order; it is computed from the packages,
not by reversing a caller-supplied list. If no serial order exists, the command
refuses without emitting a partial plan.

As with `plan-rollout`, include every member, even disconnected ones, using its
known current package. Unknown installed state cannot establish a complete
input. The plan assumes that each current package describes both the installed
image and its written settings schema. A backup schema declaration does not
verify backup bytes, durability, freshness or credential-revocation history.
The recovery owner must validate the preserved copy through U01 before restoring
settings; calibration remains separate. This command writes no device state,
restores no files and installs no package. The result retains
`device_admission: "not_evaluated"`: actual trust, security floors, failed-candidate
records, settings custody, staging capacity and trial-boot policy are still
enforced by the device's update engine and the U03 handoff.

### Recover through signed compatibility releases

Use `--route` instead of `--member` when recovery needs intermediate releases.
Each route starts with that member's present package, followed by the complete
ordered sequence of releases it must take. Supply a one-package route for a
held member. Every member participates in the compatibility checks throughout.

For example, a group whose present releases emit and read only wire schema 2
cannot return directly to releases that emit and read only schema 1. Each
member can instead take two signed compatibility releases: one that still
emits 2 but reads both schemas, followed by one that emits 1 and reads both.
The last step installs the schema-1-only recovery release:

```bash
scripts/update/ffw-package plan-recovery --trust-store .local-real/release-trust.json \
  --route build/ppc-current build/ppc-read-both build/ppc-emit-old build/ppc-recovery \
  --route build/mips-current build/mips-read-both build/mips-emit-old build/mips-recovery \
  --allow-downgrade
```

For those wire declarations, `recovery_order: [1, 2, 1, 2, 1, 2]` advances
each member through all three transitions while keeping the whole group
bidirectionally compatible. The planner can reconsider a legal first move if
it would strand a later transition. It also verifies the final fleet state;
finding an immediately compatible bridge does not establish a complete route.

Every supplied release undergoes full signature and payload verification under
one external trust snapshot. Each transition preserves board identity and
calibration and applies the existing recovery policy against its immediate
predecessor. `--allow-downgrade` is required for any decreasing release version,
even if the final version is newer than the starting version. Security versions
may only stay equal or rise at every step: a bridge that raises a floor prevents
a subsequent return to a lower-security package. Corrective forward releases
can be mixed with explicitly permitted downgrades.

Settings checks use the schema written by the preceding release. The existing
`--settings-backup MEMBER SCHEMA` option declares one preserved schema per
member, using the one-based `--route` position. For a route needing different
copies at different transitions, use repeatable
`--settings-backup-step MEMBER ROUTE_STEP SCHEMA` declarations instead:

```bash
scripts/update/ffw-package plan-recovery --trust-store .local-real/release-trust.json \
  --route build/current-schema5 build/bridge-schema3 build/recovery-schema2 \
  --allow-downgrade --settings-backup-step 1 1 3 --settings-backup-step 1 2 2
```

This example can recover from settings schema 5 through a schema-3-only bridge
to a schema-2-only target using independently preserved copies of schemas 3 and
2. The Python route APIs accept `step_settings_backups={(1, 1): 3, (1, 2): 2}`.
The first tuple element identifies the member; the second identifies its
original one-based transition. Declaration order does not change scheduling.

The planner prefers the predecessor's stored settings and records a restore
only when necessary. A member-wide backup can be reused at several transitions;
each step-specific backup applies only to its named transition. Missing or
incompatible required copies refuse the complete route. Duplicate step keys,
nonexistent or held-member steps, invalid schemas and mixed policy forms for the
same member are rejected. Other members may independently use the member-wide
form. Step-specific declarations are route-only and cannot be used with direct
`--member` recovery. There are at most 128 declarations, one per possible
transition. The recovery owner must independently validate backup bytes and
revocation history before every restore; these declarations do not create,
migrate, validate or restore settings bytes.

Route input produces `ffw.u02.recovery-migration.v1`. `members` binds each
member to `route_manifest_sha256` in supplied order. Each occurrence in
`recovery_order` advances that member by one release. The matching ordered
`steps` array contains its one-based `member` and `route_step`, the predecessor
and target manifest digests, a `downgrade` boolean and
`settings_restore_schema` (a required schema, or `null` when no restore is
needed). This identifies permissions and restore requirements for individual
transitions even when one member changes several times. Pair input continues
to produce `ffw.u02.recovery.v1`; `--route` and `--member` cannot be mixed.

The bounds are 32 members, four transitions per member and 16,384 searched
nonterminal states shared across all interacting subsets. All supplied
intermediates are mandatory and adjacent releases must differ. A
`no_serial_recovery_order` refusal means no valid order exists for those routes;
`recovery_search_limit` leaves feasibility undetermined. Both emit no partial
plan. The installed-state assumptions, independent backup checks and device
admission boundary described above continue to apply to every step.

## Handoff, failures and bounds

Feed `manifest.ffwm` to the real engine's `begin_stage`, then stream
`artifact.bin` through `write_chunk` and finish with `finish_stage`. The engine
must apply its current trust store, revocations, board evidence, installed
state, feature requirements, capacity and rollback policy.
**Do not open the package directory with `FileStaging::open_existing`.**
The consumer owns its own fresh staging store and journal; the package tool
never fabricates `staging.meta`, trial reservations or installation records.

Payload copying and hashing use 64 KiB chunks. U02 bounds a nonempty artifact
to `2^32 - 1` bytes; configuration and PEM inputs are each capped at 16 KiB,
the manifest at 512 bytes and the descriptor at 4 KiB. Metadata is checked
before allocation. Symlinks, extra hard links and special files are rejected,
and source identity/size/timestamps are checked for concurrent changes.

Files are read back and synchronized before the completion descriptor is
written; the directory and parent are synchronized before success returns.
Failures retain the new directory and all partial files for inspection.
A failure during or after the final descriptor synchronization can leave a
partial or complete descriptor. Creation still reports failure. A later
verification establishes current signature and byte integrity, not whether a
failed synchronization made the package durable. Always retry creation into a
new directory. No failure path deletes or reformats an existing path.

Input files and containing directories belong to the cooperating release owner.
These checks do not turn an attacker-controlled directory into a sandbox,
zero private-key material from Python memory, or qualify target flash durability.

## Checks

```bash
python3 -B -W error -m unittest discover -s tests/update -p 'test_*.py'
```

The independent interoperability tests replay the committed U02 key, signature
and parser vectors, reproduce a committed manifest byte-for-byte, and feed
generated packages for both ISAs through the independent staging/restart/boot
model. Recovery tests compare the planned order against exhaustive independent
intermediate-group transitions and exercise signed packages, downgrade consent,
required settings restores, anti-rollback and held members. The file/CLI tests
exercise real ordinary-file output, short writes,
destination corruption, source and metadata races, synchronization failures,
passphrase deadlines, partial packages, tampering and external-key refusals.
They require both native crypto dependencies and do not silently skip them.
No test or successful package verification qualifies physical playback,
device activation, a retained kernel or provider compatibility.
