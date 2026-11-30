#!/usr/bin/env python3
"""Mutation check for the E01 tests (bead ffw-xdi).  Offline; stdlib only; no builds.

Plants ONE deliberate defect at a time in a temporary copy of `inventory/reconcile.py` and runs the
tests against that copy.  A mutant that the tests do not detect is reported as SURVIVED and makes
this script exit non-zero.  Nothing in the repository is modified; copies live in temp directories.

    python3 -B -I tests/e01/mutation_check.py [--layer unit|e2e|real|all]

`real` mutants need the owner's private `.local-real/` (symlinked read-only into the temp tree); they
are reported SKIPPED, not passed, when it is absent.  A mutant whose edit no longer applies (the
source moved) is reported NOT-APPLIED and also fails the run, so this list cannot rot silently.
"""
from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = (ROOT / "inventory" / "reconcile.py").read_text()
SRC_IMG = (ROOT / "inventory" / "image_evidence.py").read_text()  # layer "img" mutates this file instead
SRC_RUN = (ROOT / "tests" / "e01" / "run_cases.py").read_text()  # layer "run" mutates the e2e runner
COPY = ("inventory/test_reconcile.py", "inventory/test_image_evidence.py", "inventory/image_evidence.py",
        "inventory/image-evidence.json", "inventory/hardware-profiles.json",
        "inventory/identity.py", "inventory/enrich.py", "inventory/elf_attributes.py",  # reconcile.py loads these siblings; without them every mutant would "die" for the wrong reason
        "docs/contracts/e01.md", "tests/e01/run_cases.py", "tests/e01/cases.json")

ORDER_DEP = [('devices.sort(key=lambda d: d["tokens"])', 'pass'),
             ('entries = [_build_entry(k, groups[k], registry, hypotheses) for k in sorted(groups)]',
              'entries = [_build_entry(k, groups[k], registry, hypotheses) for k in groups]')]
LEAK_OFF = ('assert_public_clean(public, ids, names)', 'pass')

# (layer, name, [(old, new)...], what should catch it)
MUTANTS = [
    ("unit", "XML device matched by local name (namespace ignored)", [('        if el.tag == _UPNP_PREFIX + "device":', '        if el.tag.split("}")[-1] == "device":')], "XML-NS-REFUSED"),
    ("unit", "XML namespace matched by prefix, not exactly", [('        if el.tag == _UPNP_PREFIX + "device":', '        if el.tag.startswith("{urn:schemas-upnp-org:") and el.tag.endswith("}device"):')], "XML-NS-REFUSED"),
    ("unit", "XML foreign-namespace fields accepted", [('        if len(child) != 0 or not child.tag.startswith(_UPNP_PREFIX):\n            continue\n        tag = child.tag[len(_UPNP_PREFIX):]', '        if len(child) != 0:\n            continue\n        tag = child.tag.split("}")[-1]')], "XML-NS-FOREIGN-FIELD"),
    ("unit", "XML namespace error reported as a shape error", [('raise InputError("xml_namespace", f"{label}: <device> is not in the UPnP device namespace")', 'raise InputError("xml_shape", f"{label}: <device> is not in the UPnP device namespace")')], "XML-HAZARDS"),
    ("unit", "firmware tie not a conflict", [('if len(top) > 1:\n        return ("conflict",)', 'if False:\n        return ("conflict",)')], "FW-TIE"),
    ("unit", "undated firmware not a conflict", [('if any(ts is None for ts, _ in pairs):\n        return ("conflict",)', 'if False:\n        return ("conflict",)')], "FW-UNORDERED"),
    ("unit", "firmware: oldest wins", [('latest = max(ts for ts, _ in pairs)', 'latest = min(ts for ts, _ in pairs)')], "FW-ORDERED"),
    ("unit", "UDN suffix not stripped", [('(?:_[A-Z]{1,3})?$", re.I)', '$", re.I)')], "UDN-SUFFIX"),
    ("unit", "MAC case kept", [('h = re.sub(r"[^0-9A-Fa-f]", "", v).lower()', 'h = re.sub(r"[^0-9A-Fa-f]", "", v)')], "MAC-FORMATS"),
    ("unit", "no transitive identity", [('        ra, rb = self.find(a), self.find(b)\n        if ra != rb:', '        ra, rb = self.find(a), self.find(b)\n        if False:')], "ID-TRANSITIVE"),
    ("unit", "conflicted device kept in a profile", [('if d["conflicts"]:\n            sig =', 'if False:\n            sig =')], "ID-SERIAL-MAC-CONFLICT"),
    ("unit", "duplicates miscounted", [('            dups += 1', '            dups += 2')], "DEDUP-EXACT"),
    ("unit", "duplicate batch not ignored", [('        if bid in seen:', '        if False:')], "DEDUP-BATCH"),
    ("unit", "status/zp source ignored", [('    if skey:\n        v = o["status"].get(skey)', '    if False:\n        v = o["status"].get(skey)')], "XSOURCE-CONFLICT"),
    ("unit", "bare size assumed MB", [('        return ("bare", str(int(digits)) if digits else "0"), "unknown"', '        return ("ok", f"{int(digits)} MB"), "assumed"')], "MEM-BARE"),
    ("unit", "declared unit overrides stated unit", [('        unit = _stated_unit(raw, factors)', '        unit = declared_unit or _stated_unit(raw, factors)')], "MEM-SUFFIX"),
    ("unit", "private profile-id formula", [('        return idm.profile_id_for(model_number, hardware_revision)', '        return "bp-" + __import__("hashlib").sha256((model_number + hardware_revision).encode()).hexdigest()[:16]')], "ID-CROSSCHECK"),
    ("unit", "model not canonicalised", [('        return "ok", idm.make_claim(subject, field, raw, source, unit=unit).value', '        _v = idm.make_claim(subject, field, raw, source, unit=unit).value\n        return "ok", (raw if field == "product_model" else _v)')], "CANON-SPELLINGS"),
    ("unit", "shared scanner gate off", [('    if shared:', '    if False:')], "LEAK-SHARED"),
    ("unit", "shared module fallback instead of failing", [('            raise InputError("shared_module_missing", f"required sibling module {name}.py is missing")', '            return None')], "IDENTITY-REQUIRED"),
    ("unit", "rejected sw_gen emitted", [('        state[logical] = ("malformed",) if pick[1] == _BAD else ("ok", pick[1])', '        state[logical] = ("ok", pick[1])')], "SWGEN-MALFORMED"),
    ("unit", "name-inferred join accepted", [('ACCEPTED_JOIN_BASES = ("image-verified", "owner-attested")', 'ACCEPTED_JOIN_BASES = ("image-verified", "owner-attested", "name-inferred")')], "ISA-UNATTESTED"),
    ("unit", "firmware line ignored in matching", [('fw_ok = fw_line in r["firmware_lines"]', 'fw_ok = True')], "ISA-FWLINE-MISMATCH"),
    ("unit", "ISA conflict ignored", [('if len(isas) > 1 or len(abis) > 1 or len(fabis) > 1 or len(atoms) > 1 \\\n            or any(r["id"] in registry["contradicted"] for r in matched):', 'if False:')], "ISA-CONFLICT"),
    ("unit", "digest contradiction pre-pass off", [('if len({g["isa"] for g in group}) > 1:', 'if False:')], "ISA-DIGEST-CONTRADICTION"),
    ("unit", "missing digest silent", [('        reasons.add(("image_digest_absent", None))', '        pass')], "DIGEST-ABSENT"),
    ("unit", "forced S5 hypothesis", [('hyp = hypotheses.get(model) if model else None', 'hyp = (hypotheses.get(model) or hypotheses.get("S5")) if model else None')], "NO-FORCED-S5"),
    ("unit", "leak guard off", [LEAK_OFF], "LEAK-GUARD"),
    ("unit", "ipv4 not exempt for revision", [('if kind == "ipv4" and path.endswith("hardware_revision"):', 'if False:')], "LEAK-PATTERNS"),
    ("unit", "error text echoes content", [('not valid JSON (offset {e.pos})"', 'not valid JSON (offset {e.pos}) near {e.doc[:60]}"')], "ERRORS-NO-ECHO"),
    ("unit", "DOCTYPE allowed", [('if re.search(rb"<!\\s*(DOCTYPE|ENTITY)", data, re.I):', 'if False:')], "XML-HAZARDS"),
    ("unit", "output may be an input", [('if p in protected:', 'if False:')], "OUT-NOT-INPUT"),
    ("unit", "clobber check removed", [('if p.exists() and not args.overwrite:', 'if False:')], "OUT-NOCLOBBER"),
    ("unit", "private-out location unchecked", [('if priv is not None and not _is_private_location(priv):', 'if False:')], "PRIVATE-LOCATION"),
    ("unit", "temp file leaked on failure", [('        try:\n            os.unlink(tmp)\n        except FileNotFoundError:\n            pass\n        raise', '        raise')], "WRITE-FAILURE"),
    ("unit", "incomplete exits 0", [('    return EXIT_INCOMPLETE if (not clean and not args.allow_incomplete) else EXIT_OK', '    return EXIT_OK')], "INCOMPLETE-EXIT"),
    ("unit", "ordinals follow arrival order", [('devices.sort(key=lambda d: d["tokens"])', 'pass')], "ORDINALS"),
    ("img", "digest over the header only", [('h.update(chunk)', 'h.update(chunk[:64])')], "IMG-MEASURED"),
    ("img", "private-path guard removed", [('if args.join_model and not rc._is_private_location(out):', 'if False:')], "IMG-PRIVATE"),
    ("img", "blanket join allowed", [('if args.join_model and (not args.join_basis or not args.revision):', 'if args.join_model and not args.join_basis:')], "IMG-JOIN-GUARDS"),
    ("img", "join basis not required", [('if args.join_model and (not args.join_basis or not args.revision):\n            raise ToolError("usage", "--join-model needs --join-basis and at least one --revision (no blanket joins)")', 'if False:\n            raise ToolError("usage", "x")')], "IMG-JOIN-GUARDS"),
    ("img", "--expect-isa ignored", [('if args.expect_isa and args.expect_isa != claims["arch.isa"]:', 'if False:')], "IMG-EXPECT"),
    ("img", "--expect-sha256 ignored", [('if args.expect_sha256 and args.expect_sha256.lower() != digest:', 'if False:')], "IMG-EXPECT"),
    ("img", "ABI invented", [('"abi": claims.get("arch.abi"),', '"abi": claims.get("arch.abi") or "sysv",')], "IMG-MEASURED"),
    ("img", "float ABI invented", [('"float_abi": claims.get("arch.float_abi"), "atomic_widths": None}', '"float_abi": "hard", "atomic_widths": None}')], "IMG-MEASURED"),
    ("img", "attestation written world-readable", [('0o600 if args.join_model else 0o644', '0o644')], "IMG-JOIN"),
    ("img", "may overwrite the image", [('if out == Path(args.image).resolve():', 'if False:')], "IMG-OUTPUT"),
    ("img", "size cap ignored", [('if before.st_size > MAX_IMAGE_BYTES:', 'if False:'),
                                ('if total > MAX_IMAGE_BYTES:', 'if False:')], "IMG-BOUNDS"),
    ("img", "registry validation skipped", [('        rc._validate_evidence(rec, 0)', '        pass')], "IMG-VALIDATED"),
    ("run", "evidence loss does not change the verdict", [('    if receipts.lost:\n        print(f"RESULT: INCOMPLETE', '    if False:\n        print(f"RESULT: INCOMPLETE')], "RUNNER-EVIDENCE-LOSS"),
    ("run", "dropped count is a constant", [('"dropped_events": receipts.lost, **res}', '"dropped_events": 0, **res}')], "RUNNER-DROPPED-COUNT"),
    ("run", "expected-oracle digest is a constant", [('"expected_sha256": expected_digest(c)', '"expected_sha256": "0" * 64')], "RUNNER-RECEIPTS"),
    ("run", "identity.py digest not recorded", [('"identity_sha256": sha((ROOT / "inventory" / "identity.py").read_bytes()),', '"identity_sha256": "",')], "RUNNER-RECEIPTS"),
    ("run", "enrich.py digest not recorded", [('"enrich_sha256": sha((ROOT / "inventory" / "enrich.py").read_bytes()),', '"enrich_sha256": "",')], "RUNNER-RECEIPTS"),
    ("run", "earlier receipts may be truncated", [('os.O_WRONLY | os.O_CREAT | os.O_EXCL', 'os.O_WRONLY | os.O_CREAT | os.O_TRUNC')], "RUNNER-NO-EVIDENCE-DIR"),
    ("run", "interrupt not handled", [('    except KeyboardInterrupt:\n        receipts.append', '    except ZeroDivisionError:\n        receipts.append')], "RUNNER-INTERRUPT"),
    ("run", "no summary record", [('    receipts.append(summary)\n', '    pass\n')], "RUNNER-RECEIPTS"),
    ("run", "no header record", [('    receipts.append({"schema": "ffw.e01.receipt.v1", "record": "header"', '    (lambda *_: None)({"schema": "ffw.e01.receipt.v1", "record": "header"')], "RUNNER-RECEIPTS"),
    ("run", "fsync skipped", [('            os.fsync(self.fh.fileno())\n', '            pass\n')], "RUNNER-EVIDENCE-LOSS"),
    ("run", "empty plan qualifies", [('and not_run == 0 and bool(planned)', 'and not_run == 0')], "RUNNER-EMPTY-PLAN"),
    ("e2e", "ISA guessed from model", [('    model, revision, fw_line = _val(s["model_number"]), _val(s["hardware_revision"]), _val(s["firmware_line"])\n    reasons = set(_key_reasons(key))',
        '    model, revision, fw_line = _val(s["model_number"]), _val(s["hardware_revision"]), _val(s["firmware_line"])\n    reasons = set(_key_reasons(key))\n    _guess = model == "S5"'),
        ('    severities = {REASONS[c][0] for c, _ in reasons}', '    if _guess and evidence["isa"] is None:\n        evidence["isa"] = {"machine": "powerpc", "elf_class": 32, "endianness": "big"}\n    severities = {REASONS[c][0] for c, _ in reasons}')], "E01-E2E-002"),
    ("e2e", "contradictory evidence resolved", [('if len(isas) > 1 or len(abis) > 1 or len(fabis) > 1 or len(atoms) > 1 \\\n            or any(r["id"] in registry["contradicted"] for r in matched):', 'if False:')], "E01-E2E-003"),
    ("e2e", "identifier collision merged", [('ambiguous = sorted(k for k, v in ids.items() if len(v) > 1)', 'ambiguous = []')], "E01-E2E-004"),
    ("e2e", "duplicates uncounted", [('            dups += 1', '            dups += 0')], "E01-E2E-005"),
    ("e2e", "output depends on input order", ORDER_DEP, "E01-E2E-006"),
    ("e2e", "profile_id depends on device count", [('"profile_id": profile_id_for(model, revision),', '"profile_id": profile_id_for(model, revision + str(len(devices))) if revision else None,')], "E01-E2E-006"),
    ("e2e", "leak guard off", [LEAK_OFF], "E01-E2E-007"),
    ("e2e", "identifier-by-value guard off", [('    ids = sorted(x.lower() for x in private_ids if len(x) >= 6)', '    ids = []')], "E01-E2E-012"),
    ("e2e", "DOCTYPE allowed", [('if re.search(rb"<!\\s*(DOCTYPE|ENTITY)", data, re.I):', 'if False:')], "E01-E2E-008"),
    ("e2e", "private-out location unchecked", [('if priv is not None and not _is_private_location(priv):', 'if False:')], "E01-E2E-009"),
    ("e2e", "rerun clobbers", [('if p.exists() and not args.overwrite:', 'if False:'), ('        if overwrite:\n            os.replace(tmp, path)', '        if True:\n            os.replace(tmp, path)')], "E01-E2E-010"),
    ("e2e", "profile_id from a different revision", [('        return idm.profile_id_for(model_number, hardware_revision)', '        return idm.profile_id_for(model_number, hardware_revision.replace("-5.", "-6."))')], "E01-E2E-014"),
    ("e2e", "interrupt exits 0", [('        return EXIT_INTERRUPT', '        return EXIT_OK')], "E01-E2E-013"),
    ("real", "XML flattened whole-tree, last wins (scan.py behaviour)", [('    fields = {}\n    for child in dev:\n        if len(child) != 0 or not child.tag.startswith(_UPNP_PREFIX):', '    fields = {el.tag.split("}")[-1]: (el.text or "").strip() for el in root.iter() if len(el) == 0}\n    return fields\n    for child in dev:\n        if len(child) != 0 or not child.tag.startswith(_UPNP_PREFIX):')], "E01-E2E-015"),
    ("real", "XML rule reads every device, not the first", [('        if el.tag == _UPNP_PREFIX + "device":\n            dev = el\n            break\n', '        if el.tag == _UPNP_PREFIX + "device":\n            dev = el\n')], "E01-E2E-015"),
    ("real", "serial leaks into public output", [LEAK_OFF, ('"sanitization": {"policy": "allowlist-v1",', '"sanitization": {"leak": observations[0]["fields"].get("serialNum"), "policy": "allowlist-v1",')], "E01-E2E-011"),
    ("real", "a device is dropped", [('        if not tokens[i]:\n            unidentifiable.append(o)', '        if not tokens[i] or i == 0:\n            unidentifiable.append(o)')], "E01-E2E-011"),
    ("real", "output depends on input order", ORDER_DEP, "E01-E2E-011"),
]


def run_unit(t: Path, pattern: str = "test_reconcile.py"):
    r = subprocess.run([sys.executable, "-B", "-I", "-m", "unittest", "discover", "-s", "inventory", "-p", pattern],
                       cwd=t, capture_output=True, text=True, timeout=600)
    # Report each failing test by the stable case ID that starts its docstring (E01-...).
    failed, pending = [], False
    for line in r.stderr.splitlines():
        if line.startswith(("FAIL:", "ERROR:")):
            pending, name = True, line.split()[1]
        elif pending and line.strip():
            failed.append(line.strip().split(":")[0] if line.strip().startswith("E01-") else name)
            pending = False
    return r.returncode != 0, failed


def run_e2e(t: Path, tier: str):
    r = subprocess.run([sys.executable, "-B", "-I", str(t / "tests/e01/run_cases.py"), "--tier", tier, "--receipts", str(t / "receipts")],
                       cwd=t, capture_output=True, text=True, timeout=600)
    failed = [l.split()[1] for l in r.stdout.splitlines() if l.startswith(("FAIL", "BLOCKED"))]
    return r.returncode != 0, failed


def run_layer(t: Path, lay: str):
    if lay == "unit":
        return run_unit(t)
    if lay == "img":
        return run_unit(t, "test_image_evidence.py")
    if lay == "run":  # runner behaviour is pinned by TestRunnerEvidence inside test_reconcile.py
        return run_unit(t)
    return run_e2e(t, "real" if lay == "real" else "full")


def stage(td: Path, source: str, lay: str):
    for rel in COPY:
        (td / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / rel, td / rel)
    if lay == "img":  # the tool under test is mutated; reconcile.py and its siblings stay as shipped
        (td / "inventory" / "image_evidence.py").write_text(source)
        (td / "inventory" / "reconcile.py").write_text(SRC)
    elif lay == "run":  # the runner under test is mutated; everything it drives stays as shipped
        (td / "tests" / "e01" / "run_cases.py").write_text(source)
        (td / "inventory" / "reconcile.py").write_text(SRC)
    else:
        (td / "inventory" / "reconcile.py").write_text(source)
    if lay == "real":
        (td / ".local-real").symlink_to(ROOT / ".local-real")


def controls(layer: str):
    """The UNMUTATED source must pass every layer, or a "kill" below would prove nothing."""
    ok = True
    for lay in ("unit", "img", "run", "e2e", "real"):
        if layer not in ("all", lay):
            continue
        if lay == "real" and not (ROOT / ".local-real" / "devices.json").exists():
            continue
        with tempfile.TemporaryDirectory(prefix="ffw-e01-mut-") as td:
            t = Path(td)
            stage(t, {"img": SRC_IMG, "run": SRC_RUN}.get(lay, SRC), lay)
            detected, failed = run_layer(t, lay)
        print(f"control     [{lay}] unmutated source {'FAILED: ' + ', '.join(failed[:3]) if detected else 'passes'}")
        ok = ok and not detected
    return ok


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0], allow_abbrev=False)
    ap.add_argument("--layer", choices=("unit", "img", "run", "e2e", "real", "all"), default="all")
    layer = ap.parse_args(argv).layer
    killed = survived = skipped = unapplied = 0
    if not controls(layer):
        print("\nINVALID RUN: the unmutated control fails, so no kill below would mean anything.")
        return 2
    for lay, name, edits, want in MUTANTS:
        if layer not in ("all", lay):
            continue
        if lay == "real" and not (ROOT / ".local-real" / "devices.json").exists():
            print(f"SKIPPED     [{lay}] {name}  (owner-local .local-real/devices.json absent)")
            skipped += 1
            continue
        s, ok = {"img": SRC_IMG, "run": SRC_RUN}.get(lay, SRC), True
        for old, new in edits:
            if s.count(old) != 1:
                ok = False
                break
            s = s.replace(old, new)
        if not ok:
            print(f"NOT-APPLIED [{lay}] {name}  (source changed; update this list)")
            unapplied += 1
            continue
        with tempfile.TemporaryDirectory(prefix="ffw-e01-mut-") as td:
            t = Path(td)
            stage(t, s, lay)
            detected, failed = run_layer(t, lay)
        hit = any(f.startswith(want if want.startswith("E01-") else "E01-" + want) for f in failed)
        if detected:
            killed += 1
            print(f"killed      [{lay}] {name:44} by {', '.join(failed[:2])}{'' if hit else '   (not by the expected case ' + want + ')'}")
        else:
            survived += 1
            print(f"SURVIVED    [{lay}] {name}")
    print(f"\nkilled={killed} survived={survived} not_applied={unapplied} skipped={skipped}")
    return 0 if (survived == 0 and unapplied == 0) else 1


if __name__ == "__main__":
    sys.exit(main())
