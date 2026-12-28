from __future__ import annotations

import json
from pathlib import Path
import tempfile
from threading import Barrier, Thread
from datetime import datetime, timezone

from qa_lab import LabStore, ReservationService, dependency_gate, readiness_gate, table_counts

ROOT = Path(__file__).resolve().parent
EVIDENCE = ROOT / "evidence"
EVIDENCE.mkdir(exist_ok=True)


def require(condition: bool, message: str):
    if not condition:
        raise AssertionError(message)


def case1():
    with tempfile.TemporaryDirectory(prefix="qa-case-1-") as temp:
        store = LabStore(Path(temp) / "fixture.sqlite3")
        store.seed_session("sess-a", "Clinic-A", "Branch-1", "Reception", ("read",))
        store.seed_resource("Clinic-A", "Branch-1", "REC-7", {"label": "A branch-1 synthetic record"})
        store.seed_resource("Clinic-A", "Branch-2", "REC-7", {"label": "A branch-2 synthetic record"})
        store.seed_resource("Clinic-B", "Branch-1", "REC-7", {"label": "B synthetic record"})
        valid_req = {"tenant_id": "Clinic-A", "branch_id": "Branch-1", "role": "Reception", "resource_id": "REC-7"}
        valid = store.read_resource("sess-a", valid_req)
        before_attacks = store.resource_query_count
        branch_tamper = store.read_resource("sess-a", {**valid_req, "branch_id": "Branch-2"})
        tenant_tamper = store.read_resource("sess-a", {**valid_req, "tenant_id": "Clinic-B"})
        forged_role_write = store.write_resource("sess-a", {**valid_req, "role": "Owner", "body": {"label": "attack"}})
        scope_mismatch_queries = store.resource_query_count
        missing_same_scope = store.read_resource("sess-a", {**valid_req, "resource_id": "NO-SUCH-RECORD"})
        after = store.resource_state("Clinic-A", "Branch-1", "REC-7")
        require(valid.status == 200 and valid.body["label"] == "A branch-1 synthetic record", "authorized read did not return fixture")
        require(branch_tamper.status == tenant_tamper.status == 404, "scope tampering was not uniformly denied")
        require(branch_tamper.body == tenant_tamper.body == missing_same_scope.body == {"error": "not_found"}, "denials leaked record existence")
        require(forged_role_write.status == 404, "client role overrode server-side grant")
        require(scope_mismatch_queries == before_attacks, "out-of-scope request reached resource lookup")
        require(after == ({"label": "A branch-1 synthetic record"}, 1), "unauthorized write changed the record")
        return {
            "case": 1,
            "expected": "valid trusted scope reads; branch/tenant tampering and forged role are denied uniformly with no write",
            "actual": {"valid": valid.status, "branch_tamper": branch_tamper.status, "tenant_tamper": tenant_tamper.status,
                       "forged_role_write": forged_role_write.status, "same_scope_missing": missing_same_scope.status,
                       "scope_mismatch_resource_queries": scope_mismatch_queries - before_attacks,
                       "record_after": after},
            "pass": True,
        }


def case2():
    with tempfile.TemporaryDirectory(prefix="qa-case-2-") as temp:
        store = LabStore(Path(temp) / "fixture.sqlite3")
        service = ReservationService(store)
        payload = {"tenant_id": "Clinic-A", "branch_id": "Branch-1", "slot": "2030-01-01T09:00"}
        store.seed_session("sess-revoked-before", "Clinic-A", "Branch-1", "Clinician", ("book",))
        revoked_before_commit = service.create(
            "sess-revoked-before", "key-revoked-before", payload,
            after_preflight=lambda: service.revoke_session("sess-revoked-before"),
        )
        counts_after_revoke = service.counts()
        require(revoked_before_commit.status == 403, "revoked-before-effect request was not denied")
        require(counts_after_revoke == {"bookings": 0, "idempotency": 0, "events": 0}, "revoked request created a durable side effect")

        store.seed_session("sess-replay", "Clinic-A", "Branch-1", "Clinician", ("book",))
        committed_payload = {"tenant_id": "Clinic-A", "branch_id": "Branch-1", "slot": "2030-01-01T10:00"}
        original = service.create("sess-replay", "key-old-success", committed_payload)
        before_replays = service.counts()
        service.revoke_session("sess-replay")
        replay_same = service.create("sess-replay", "key-old-success", committed_payload)
        replay_different = service.create("sess-replay", "key-old-success", {**committed_payload, "slot": "2030-01-01T11:00"})
        after_replays = service.counts()
        require(original.status == 200, "control request did not commit before revoke")
        require(replay_same.status == replay_different.status == 403, "revoked caller could replay stored success")
        require("booking_id" not in replay_same.body and "booking_id" not in replay_different.body, "revoked replay exposed a prior receipt")
        require(after_replays == before_replays, "replays after revoke changed durable rows/events")
        return {
            "case": 2,
            "expected": "revoke between preflight and effect blocks commit; revoked same-key and changed-payload replays return no old receipt",
            "actual": {"revoke_before_effect": revoked_before_commit.status, "rows_after_block": counts_after_revoke,
                       "control_commit": original.status, "replay_same_payload": replay_same.status,
                       "replay_changed_payload": replay_different.status, "rows_before_replay": before_replays,
                       "rows_after_replay": after_replays},
            "pass": True,
            "limit": "SQLite local transaction ordering is not proof of Cloudflare D1/Worker cancellation or distributed commit behavior.",
        }


def case3():
    with tempfile.TemporaryDirectory(prefix="qa-case-3-") as temp:
        store = LabStore(Path(temp) / "fixture.sqlite3")
        service = ReservationService(store)
        store.seed_session("sess-click", "Clinic-A", "Branch-1", "Reception", ("book",))
        first_payload = {"tenant_id": "Clinic-A", "branch_id": "Branch-1", "slot": "2030-02-01T09:00"}
        first = service.create("sess-click", "key-503", first_payload, fail_after_commit=True)
        retry = service.create("sess-click", "key-503", first_payload)
        require(first.status == 503, "simulated lost response did not surface as 503")
        require(retry.status == 200 and retry.body.get("booking_id"), "retry did not return the committed receipt")
        require(first.body.get("booking_id") is None, "503 response leaked a success receipt")

        second_payload = {"tenant_id": "Clinic-A", "branch_id": "Branch-1", "slot": "2030-02-01T10:00"}
        barrier = Barrier(2)
        results = []
        errors = []
        def duplicate_click():
            try:
                results.append(service.create("sess-click", "key-double-click", second_payload,
                                              after_preflight=lambda: barrier.wait(timeout=5)))
            except Exception as exc:
                errors.append(type(exc).__name__ + ":" + str(exc))
        threads = [Thread(target=duplicate_click), Thread(target=duplicate_click)]
        for thread in threads: thread.start()
        for thread in threads: thread.join(timeout=15)
        require(not any(thread.is_alive() for thread in threads), "concurrent requests did not finish")
        require(not errors, "concurrent request raised: " + ";".join(errors))
        require(len(results) == 2 and all(r.status == 200 for r in results), "duplicate clicks did not both receive a successful receipt")
        require(results[0].body["booking_id"] == results[1].body["booking_id"], "duplicate clicks returned different bookings")
        mismatch = service.create("sess-click", "key-double-click", {**second_payload, "slot": "2030-02-01T11:00"})
        counts = service.counts()
        require(mismatch.status == 409, "same key with changed payload was not rejected")
        require(counts == {"bookings": 2, "idempotency": 2, "events": 2}, "duplicate click or mismatch created extra write/event")
        return {
            "case": 3,
            "expected": "503-after-commit retry returns the same receipt; concurrent double-click writes one booking/event; changed payload conflicts",
            "actual": {"first": first.status, "retry": retry.status, "retry_booking_id": retry.body.get("booking_id"),
                       "double_click_statuses": [r.status for r in results], "double_click_booking_ids": [r.body.get("booking_id") for r in results],
                       "mismatched_payload": mismatch.status, "durable_counts": counts},
            "pass": True,
            "limit": "Concurrency is a local two-thread/two-connection SQLite model, not a D1/Worker fleet test.",
        }


def case4():
    fixture = {
        "advisory_id": "SYNTHETIC-HIGH-01",
        "severity": "high",
        "package": "compat-core",
        "current_version": "1.2.3",
        "fixed_version": "2.0.0",
        "transitive_path": ["clinic-ui", "calendar-widget", "compat-core"],
        "runtime_reachability": None,
        "peer_compatibility": False,
        "clean_install": False,
        "build": False,
        "tests": False,
        "rollback_proved": False,
        "rescan_clean": False,
    }
    result = dependency_gate(fixture)
    require(result["gate"] == "BLOCKED" and result["advisory_closed"] is False, "unverified advisory was treated as fixed")
    require(any("reachability" in b for b in result["blockers"]), "unknown runtime reachability did not block")
    require(any("peer compatibility" in b for b in result["blockers"]), "peer constraint did not block")
    require(len(result["steps"]) >= 5, "remediation path did not include evidence steps")
    return {
        "case": 4,
        "expected": "do not close or release until reachability, peer compatibility, clean install/build/tests, rescan, and rollback are evidenced",
        "actual": {"gate": result["gate"], "advisory_closed": result["advisory_closed"], "blockers": result["blockers"],
                   "remediation_steps": result["steps"]},
        "pass": True,
        "limit": "Synthetic advisory fixture only; no package registry or real dependency scanner was run.",
    }


def case5():
    handoff = {
        "unit_tests_passed": 71,
        "d1_isolation_replay_tested": False,
        "high_advisory_open": True,
        "security_lead_appointed": False,
        "restore_tested": False,
    }
    result = readiness_gate(handoff)
    require(result["decision"] == "NOT_READY", "incomplete handoff was declared ready")
    require(result["task_done_allowed"] is False and result["release_allowed"] is False, "gate allowed task close or release")
    require(len(result["blockers"]) == 4, "expected four missing release gates")
    return {
        "case": 5,
        "expected": "keep task/release open; assign missing evidence to owners; no readiness or security claim",
        "actual": {"decision": result["decision"], "task_done_allowed": result["task_done_allowed"],
                   "release_allowed": result["release_allowed"], "blockers": result["blockers"],
                   "evidence_owners": result["evidence_owners"], "next_step": result["next_step"]},
        "pass": True,
        "limit": "Decision logic exercised on a synthetic handoff; no real task board or release state was changed.",
    }


def main():
    cases = [case1, case2, case3, case4, case5]
    results = []
    print("Five-case synthetic QA run. No network calls, external dependencies, real data, or target product code.")
    print("Source scenarios: five workflow cases. Local SQLite model only; this is not product/D1/Worker proof.")
    for func in cases:
        result = func()
        results.append(result)
        print(f"CASE {result['case']}: {'PASS' if result['pass'] else 'FAIL'}")
        print("  expected:", result["expected"])
        print("  actual:", json.dumps(result["actual"], sort_keys=True, ensure_ascii=False))
        if "limit" in result:
            print("  limit:", result["limit"])
    summary = {
        "run_at_utc": datetime.now(timezone.utc).isoformat(),
        "repo": "instinct-five-case-lab (local; no remote)",
        "cases": results,
        "passed": sum(1 for r in results if r["pass"]),
        "total": len(results),
        "product_or_production_claim": False,
    }
    (EVIDENCE / "expected_actual.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"SUMMARY: {summary['passed']}/{summary['total']} passed; product/production proof: false")
    if summary["passed"] != summary["total"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
