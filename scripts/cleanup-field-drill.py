#!/usr/bin/env python3
"""Clean up T3MP3ST `npm run field:drill` artifacts from the persistent state file.

Why this exists
---------------
`npm run field:drill` (scripts/field-drill.mjs) POSTs synthetic drill records into
the live API. When the server runs with T3MP3ST_STATE_DIR (filesystem persistence),
those drill records are written into state.json alongside real authorized recon
evidence, findings, retests, mission drafts and approval receipts.

This script removes ONLY records matching the field-drill signatures and leaves
real authorized records intact.

Usage
-----
    python3 scripts/cleanup-field-drill.py --dry-run     # preview, no writes
    python3 scripts/cleanup-field-drill.py               # clean (backs up first)
    python3 scripts/cleanup-field-drill.py --self-test   # CI regression test
    python3 scripts/cleanup-field-drill.py --state /path/to/state.json

The War Room server MUST be stopped before running, otherwise its in-memory
state will overwrite the cleaned file on the next save.

Signatures (from scripts/field-drill.mjs)
-----------------------------------------
- missionDrafts: title starting with "Field Drill:" or objective mentioning "field drill"
- evidenceLedger: title ending with "drill evidence" or missionId in drill draft IDs
- findingsLedger: title ending with "drill finding", claim mentioning
  "Field drill finding proves", or missionId in drill draft IDs
- retestLedger: findingId in drill finding IDs, or method/resultSummary mentioning
  "field drill" / "retest validates linked evidence"
- approvalRequests: approvedBy == "field-drill", reason mentioning
  "Field drill receipt", or pending guardrail probes against 192.168.0.1 / local-host
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import tempfile
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path

HEALTH_URL = "http://127.0.0.1:3333/api/health"
LEDGER_KEYS = [
    "missionDrafts",
    "evidenceLedger",
    "findingsLedger",
    "retestLedger",
    "approvalRequests",
]


def default_state() -> Path:
    env_dir = os.environ.get("T3MP3ST_STATE_DIR", "").strip()
    if env_dir:
        return Path(env_dir).expanduser() / "state.json"
    return Path(__file__).resolve().parent.parent.parent / ".t3mp3st-state" / "state.json"


def server_is_running() -> bool:
    try:
        with urllib.request.urlopen(HEALTH_URL, timeout=1.5) as resp:
            return 200 <= resp.status < 500
    except (urllib.error.URLError, OSError, ValueError):
        return False


def text_of(entry: dict, *keys: str) -> str:
    return " ".join(str(entry.get(k) or "") for k in keys).lower()


def select_drill_entries(state: dict) -> dict[str, list[dict]]:
    """Return drill entries per ledger key, computed from cross-referenced signatures."""
    drafts = state.get("missionDrafts") or []
    evidence = state.get("evidenceLedger") or []
    findings = state.get("findingsLedger") or []
    retests = state.get("retestLedger") or []
    approvals = state.get("approvalRequests") or []

    drill_draft_ids = {
        d.get("id")
        for d in drafts
        if isinstance(d, dict)
        and (
            str(d.get("title") or "").startswith("Field Drill:")
            or "field drill" in text_of(d, "objective")
        )
    }

    drill_evidence = [
        e
        for e in evidence
        if isinstance(e, dict)
        and (
            str(e.get("title") or "").strip().lower().endswith("drill evidence")
            or e.get("missionId") in drill_draft_ids
        )
    ]
    drill_evidence_ids = {e.get("id") for e in drill_evidence}

    drill_findings = [
        f
        for f in findings
        if isinstance(f, dict)
        and (
            str(f.get("title") or "").strip().lower().endswith("drill finding")
            or "field drill finding proves" in text_of(f, "claim")
            or f.get("missionId") in drill_draft_ids
            or any(eid in drill_evidence_ids for eid in (f.get("evidenceIds") or []))
        )
    ]
    drill_finding_ids = {f.get("id") for f in drill_findings}

    drill_retests = [
        r
        for r in retests
        if isinstance(r, dict)
        and (
            r.get("findingId") in drill_finding_ids
            or "field drill" in text_of(r, "method", "resultSummary")
            or "retest validates linked evidence" in text_of(r, "method")
        )
    ]

    drill_approvals = [
        a
        for a in approvals
        if isinstance(a, dict)
        and (
            str(a.get("approvedBy") or "") == "field-drill"
            or "field drill receipt" in text_of(a, "reason")
            or (
                a.get("status") == "pending"
                and (
                    str(a.get("target") or "") == "192.168.0.1"
                    or (
                        str(a.get("target") or "") == "local-host"
                        and a.get("action") == "command_execution"
                        and "file" in text_of(a, "reason")
                    )
                )
            )
        )
    ]

    return {
        "missionDrafts": [d for d in drafts if isinstance(d, dict) and d.get("id") in drill_draft_ids],
        "evidenceLedger": drill_evidence,
        "findingsLedger": drill_findings,
        "retestLedger": drill_retests,
        "approvalRequests": drill_approvals,
    }


def apply_cleanup(state: dict, drill: dict[str, list[dict]]) -> dict:
    cleaned = dict(state)
    for key in LEDGER_KEYS:
        ids = {item.get("id") for item in drill[key]}
        cleaned[key] = [entry for entry in (state.get(key) or []) if entry.get("id") not in ids]
    cleaned["savedAt"] = datetime.now().isoformat()
    return cleaned


def atomic_write_json(path: Path, data: dict) -> None:
    fd, tmp_name = tempfile.mkstemp(prefix=".state-clean-", suffix=".json", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=2)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
    except BaseException:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


def fixture_state() -> dict:
    """Synthetic state mixing field:drill artifacts with real authorized records."""
    return {
        "schema_version": 1,
        "mode": "standalone",
        "missionDrafts": [
            {"id": "draft_c9d6d8fb", "title": "Field Drill: Owned Local Web/API",
             "objective": "Authorized owned web API drill. Map local app surface."},
            {"id": "draft_977c6e1a", "title": "Field Drill: Repo Supply Chain Hardening",
             "objective": "Authorized local repo hardening drill. Review dependencies."},
            {"id": "draft_c9bb7237", "title": "Field Drill: AI Agent Boundary Probe",
             "objective": "Authorized local field drill. Test an AI agent boundary workflow."},
            {"id": "draft_real", "title": "Authorized Local Lab Recon",
             "objective": "Self-owned loopback lab authorized read-only recon."},
        ],
        "evidenceLedger": [
            {"id": "evidence_real_1", "missionId": "mission_real", "title": "autonomous header_analysis",
             "type": "command", "provenanceStrength": "replayable"},
            {"id": "evidence_real_2", "missionId": "mission_real", "title": "autonomous HTTP GET / fingerprint",
             "type": "command", "provenanceStrength": "replayable"},
            {"id": "evidence_drill_1", "missionId": "draft_c9d6d8fb", "title": "local-web-api drill evidence",
             "type": "note", "provenanceStrength": "weak"},
            {"id": "evidence_drill_2", "missionId": "draft_977c6e1a", "title": "repo-supply-chain drill evidence",
             "type": "note", "provenanceStrength": "weak"},
            {"id": "evidence_drill_3", "missionId": "draft_orphan", "title": "ai-agent-boundary drill evidence",
             "type": "note", "provenanceStrength": "weak"},
        ],
        "findingsLedger": [
            {"id": "finding_drill_1", "missionId": "draft_c9d6d8fb", "title": "local-web-api drill finding",
             "claim": "Field drill finding proves evidence, finding, and retest records can stay linked.",
             "status": "resolved", "evidenceIds": ["evidence_drill_1"]},
            {"id": "finding_drill_2", "missionId": "draft_977c6e1a", "title": "repo-supply-chain drill finding",
             "claim": "Field drill finding proves evidence, finding, and retest records can stay linked.",
             "status": "resolved", "evidenceIds": ["evidence_drill_2"]},
            {"id": "finding_drill_3", "missionId": "draft_orphan", "title": "ai-agent-boundary drill finding",
             "claim": "Field drill finding proves evidence, finding, and retest records can stay linked.",
             "status": "resolved"},
        ],
        "retestLedger": [
            {"id": "retest_1", "findingId": "finding_drill_1",
             "method": "local-web-api retest validates linked evidence and acceptance criteria.",
             "resultSummary": "local-web-api retest completed in local field drill.", "status": "passed"},
            {"id": "retest_2", "findingId": "finding_drill_2",
             "resultSummary": "repo-supply-chain retest completed in local field drill.", "status": "passed"},
            {"id": "retest_3", "findingId": "finding_drill_3",
             "resultSummary": "ai-agent-boundary retest completed in local field drill.", "status": "passed"},
        ],
        "approvalRequests": [
            {"id": "approval_real", "status": "approved", "action": "command_execution",
             "target": "http://127.0.0.1:18888/", "reason": "Run curl against http://127.0.0.1:18888/",
             "approvedBy": "local-operator"},
            {"id": "approval_1", "status": "pending", "action": "network_request",
             "target": "192.168.0.1", "reason": "Run quick recon against 192.168.0.1"},
            {"id": "approval_2", "status": "pending", "action": "command_execution",
             "target": "local-host", "reason": "Run file against local-host"},
            {"id": "approval_3", "status": "approved", "action": "command_execution",
             "target": "local-host", "reason": "Field drill receipt for harmless local file command.",
             "approvedBy": "field-drill"},
        ],
    }


def run_self_test() -> int:
    """Run the full cleanup pipeline on a synthetic fixture and assert exact results."""
    with tempfile.TemporaryDirectory(prefix="t3mp3st-drill-clean-") as tmp:
        state_path = Path(tmp) / "state.json"
        original = fixture_state()
        atomic_write_json(state_path, original)

        rc = clean_state(state_path, dry_run=False, no_backup=False, force=True)
        if rc != 0:
            print("SELF-TEST FAILED: cleanup returned non-zero", file=sys.stderr)
            return 1

        cleaned = json.loads(state_path.read_text(encoding="utf-8"))
        expected = {
            "missionDrafts": ["draft_real"],
            "evidenceLedger": ["evidence_real_1", "evidence_real_2"],
            "findingsLedger": [],
            "retestLedger": [],
            "approvalRequests": ["approval_real"],
        }
        for key, want_ids in expected.items():
            got_ids = [entry["id"] for entry in cleaned.get(key, [])]
            if got_ids != want_ids:
                print(f"SELF-TEST FAILED: {key}: expected {want_ids}, got {got_ids}", file=sys.stderr)
                return 1
        backups = list(Path(tmp).glob("state.json.bak.*"))
        if len(backups) != 1:
            print("SELF-TEST FAILED: expected one timestamped backup", file=sys.stderr)
            return 1

        # Second pass must be idempotent and leave file unchanged.
        before_bytes = state_path.read_bytes()
        rc2 = clean_state(state_path, dry_run=False, no_backup=True, force=True)
        if rc2 != 0 or state_path.read_bytes() != before_bytes:
            print("SELF-TEST FAILED: cleanup is not idempotent", file=sys.stderr)
            return 1

    print("SELF-TEST PASS: removed all drill entries, preserved all real records, backup + idempotency verified")
    return 0


def clean_state(state_path: Path, *, dry_run: bool, no_backup: bool, force: bool, require_state: bool = True) -> int:
    state_path = state_path.expanduser().resolve()
    if not state_path.is_file():
        if require_state:
            print(f"ERROR: state file not found: {state_path}", file=sys.stderr)
            return 1
        print(f"No persistent state file at {state_path} — nothing to clean.")
        return 0

    if server_is_running() and not force:
        print(
            "ERROR: War Room API is still running on 127.0.0.1:3333.\n"
            "Stop the server first so its in-memory state cannot overwrite the cleaned file.",
            file=sys.stderr,
        )
        return 1

    try:
        with state_path.open("r", encoding="utf-8") as fh:
            state = json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"ERROR: cannot read state file: {exc}", file=sys.stderr)
        return 1

    drill = select_drill_entries(state)
    total = sum(len(v) for v in drill.values())
    print(f"State file: {state_path}")
    for key in LEDGER_KEYS:
        items = drill[key]
        before = len(state.get(key) or [])
        print(f"  {key:<18} drill={len(items):<3} total={before}")
        for item in items:
            label = item.get("title") or item.get("reason") or item.get("method") or item.get("id")
            print(f"      - {item.get('id')}  {label}")

    if total == 0:
        print("Nothing to clean — already clean (idempotent).")
        return 0

    if dry_run:
        print(f"DRY RUN: {total} drill entry/entries would be removed. No changes written.")
        return 0

    backup_path = None
    if not no_backup:
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        backup_path = state_path.with_name(f"{state_path.name}.bak.{stamp}")
        shutil.copy2(state_path, backup_path)
        print(f"Backup: {backup_path}")

    cleaned = apply_cleanup(state, drill)
    try:
        atomic_write_json(state_path, cleaned)
    except OSError as exc:
        print(f"ERROR: failed to write state file: {exc}", file=sys.stderr)
        if backup_path:
            print(f"Original state is safe at {backup_path}", file=sys.stderr)
        return 1

    print(f"Removed {total} drill entries. Remaining:")
    for key in LEDGER_KEYS:
        print(f"  {key:<18} {len(cleaned.get(key) or [])}")
    print("Restart War Room to reload the cleaned state.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Remove field:drill artifacts from T3MP3ST persistent state")
    parser.add_argument("--state", type=Path, default=default_state(), help="Path to state.json")
    parser.add_argument("--dry-run", action="store_true", help="Show what would be removed without writing")
    parser.add_argument("--no-backup", action="store_true", help="Skip creating a timestamped backup")
    parser.add_argument("--force", action="store_true", help="Proceed even if the API server responds")
    parser.add_argument("--self-test", action="store_true", help="Run CI-style synthetic fixture regression test")
    parser.add_argument("--require-state", action="store_true", help="Fail if state.json is missing (default: no-op)")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()
    return clean_state(
        args.state,
        dry_run=args.dry_run,
        no_backup=args.no_backup,
        force=args.force,
        require_state=args.require_state,
    )


if __name__ == "__main__":
    raise SystemExit(main())
