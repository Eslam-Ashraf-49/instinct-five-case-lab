"""Synthetic local QA lab for five workflow scenarios.

This is a small SQLite-backed model, not deployed product code and not evidence about
any production system. The cases model expected decision gates and transaction behavior
with invented rows only.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import sqlite3
from pathlib import Path
from typing import Callable, Optional
import uuid


@dataclass(frozen=True)
class Response:
    status: int
    body: dict


class LabStore:
    def __init__(self, db_path: str | Path):
        self.db_path = str(db_path)
        self.resource_query_count = 0
        with self.connect() as db:
            db.executescript(
                """
                CREATE TABLE IF NOT EXISTS sessions (
                    session_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    branch_id TEXT NOT NULL,
                    role TEXT NOT NULL,
                    active INTEGER NOT NULL CHECK(active IN (0,1))
                );
                CREATE TABLE IF NOT EXISTS grants (
                    session_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    active INTEGER NOT NULL CHECK(active IN (0,1)),
                    PRIMARY KEY(session_id, action),
                    FOREIGN KEY(session_id) REFERENCES sessions(session_id)
                );
                CREATE TABLE IF NOT EXISTS resources (
                    tenant_id TEXT NOT NULL,
                    branch_id TEXT NOT NULL,
                    resource_id TEXT NOT NULL,
                    body TEXT NOT NULL,
                    version INTEGER NOT NULL DEFAULT 1,
                    PRIMARY KEY(tenant_id, branch_id, resource_id)
                );
                CREATE TABLE IF NOT EXISTS bookings (
                    booking_id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    branch_id TEXT NOT NULL,
                    slot TEXT NOT NULL,
                    payload_hash TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL UNIQUE
                );
                CREATE TABLE IF NOT EXISTS idempotency (
                    idempotency_key TEXT PRIMARY KEY,
                    payload_hash TEXT NOT NULL,
                    booking_id TEXT NOT NULL,
                    response_json TEXT NOT NULL,
                    FOREIGN KEY(booking_id) REFERENCES bookings(booking_id)
                );
                CREATE TABLE IF NOT EXISTS events (
                    event_id TEXT PRIMARY KEY,
                    idempotency_key TEXT NOT NULL UNIQUE,
                    event_type TEXT NOT NULL,
                    booking_id TEXT NOT NULL
                );
                """
            )

    def connect(self):
        db = sqlite3.connect(self.db_path, timeout=10, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA busy_timeout=10000")
        return db

    def seed_session(self, session_id: str, tenant_id: str, branch_id: str,
                     role: str, actions: tuple[str, ...] = ("read", "book")):
        with self.connect() as db:
            db.execute(
                "INSERT INTO sessions(session_id,tenant_id,branch_id,role,active) VALUES(?,?,?,?,1)",
                (session_id, tenant_id, branch_id, role),
            )
            db.executemany(
                "INSERT INTO grants(session_id,action,active) VALUES(?,?,1)",
                [(session_id, action) for action in actions],
            )

    def seed_resource(self, tenant_id: str, branch_id: str, resource_id: str, body: dict):
        with self.connect() as db:
            db.execute(
                "INSERT INTO resources(tenant_id,branch_id,resource_id,body) VALUES(?,?,?,?)",
                (tenant_id, branch_id, resource_id, json.dumps(body, sort_keys=True)),
            )

    def trusted_context(self, db, session_id: str, action: str):
        return db.execute(
            """SELECT s.tenant_id,s.branch_id,s.role
               FROM sessions s JOIN grants g ON g.session_id=s.session_id
               WHERE s.session_id=? AND s.active=1 AND g.action=? AND g.active=1""",
            (session_id, action),
        ).fetchone()

    def read_resource(self, session_id: str, request: dict) -> Response:
        with self.connect() as db:
            context = self.trusted_context(db, session_id, "read")
            if context is None:
                return Response(404, {"error": "not_found"})
            # Client-provided role/tenant/branch are claims, never authority.
            if (request.get("tenant_id") != context["tenant_id"] or
                    request.get("branch_id") != context["branch_id"]):
                return Response(404, {"error": "not_found"})
            self.resource_query_count += 1
            row = db.execute(
                "SELECT body FROM resources WHERE tenant_id=? AND branch_id=? AND resource_id=?",
                (context["tenant_id"], context["branch_id"], request.get("resource_id")),
            ).fetchone()
            if row is None:
                return Response(404, {"error": "not_found"})
            return Response(200, json.loads(row["body"]))

    def write_resource(self, session_id: str, request: dict) -> Response:
        with self.connect() as db:
            context = self.trusted_context(db, session_id, "write")
            if context is None:
                return Response(404, {"error": "not_found"})
            if (request.get("tenant_id") != context["tenant_id"] or
                    request.get("branch_id") != context["branch_id"]):
                return Response(404, {"error": "not_found"})
            cur = db.execute(
                "UPDATE resources SET body=?,version=version+1 WHERE tenant_id=? AND branch_id=? AND resource_id=?",
                (json.dumps(request.get("body", {}), sort_keys=True), context["tenant_id"],
                 context["branch_id"], request.get("resource_id")),
            )
            if cur.rowcount != 1:
                return Response(404, {"error": "not_found"})
            return Response(200, {"updated": True})

    def resource_state(self, tenant_id: str, branch_id: str, resource_id: str):
        with self.connect() as db:
            row = db.execute(
                "SELECT body,version FROM resources WHERE tenant_id=? AND branch_id=? AND resource_id=?",
                (tenant_id, branch_id, resource_id),
            ).fetchone()
            return None if row is None else (json.loads(row["body"]), row["version"])

    def resource_counts(self):
        with self.connect() as db:
            return db.execute("SELECT COUNT(*) FROM resources").fetchone()[0]


class ReservationService:
    def __init__(self, store: LabStore):
        self.store = store

    @staticmethod
    def payload_hash(payload: dict) -> str:
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
        return hashlib.sha256(raw).hexdigest()

    def revoke_session(self, session_id: str):
        with self.store.connect() as db:
            db.execute("UPDATE sessions SET active=0 WHERE session_id=?", (session_id,))
            db.execute("UPDATE grants SET active=0 WHERE session_id=?", (session_id,))

    def counts(self):
        with self.store.connect() as db:
            return {
                "bookings": db.execute("SELECT COUNT(*) FROM bookings").fetchone()[0],
                "idempotency": db.execute("SELECT COUNT(*) FROM idempotency").fetchone()[0],
                "events": db.execute("SELECT COUNT(*) FROM events").fetchone()[0],
            }

    def create(self, session_id: str, idempotency_key: str, payload: dict,
               after_preflight: Optional[Callable[[], None]] = None,
               fail_after_commit: bool = False) -> Response:
        # Preflight matches the requested scope to trusted server-side session context.
        with self.store.connect() as db:
            ctx = self.store.trusted_context(db, session_id, "book")
            if ctx is None:
                return Response(403, {"error": "not_authorized"})
            if payload.get("tenant_id") != ctx["tenant_id"] or payload.get("branch_id") != ctx["branch_id"]:
                return Response(404, {"error": "not_found"})
        if after_preflight is not None:
            after_preflight()
        p_hash = self.payload_hash(payload)
        db = self.store.connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            # Re-check authority at the transactional point of effect.
            ctx = self.store.trusted_context(db, session_id, "book")
            if ctx is None:
                db.rollback()
                return Response(403, {"error": "not_authorized"})
            if payload.get("tenant_id") != ctx["tenant_id"] or payload.get("branch_id") != ctx["branch_id"]:
                db.rollback()
                return Response(404, {"error": "not_found"})
            old = db.execute(
                "SELECT payload_hash,booking_id,response_json FROM idempotency WHERE idempotency_key=?",
                (idempotency_key,),
            ).fetchone()
            if old is not None:
                db.rollback()
                if old["payload_hash"] != p_hash:
                    return Response(409, {"error": "idempotency_payload_mismatch"})
                return Response(200, json.loads(old["response_json"]))
            booking_id = str(uuid.uuid4())
            receipt = {"booking_id": booking_id, "slot": payload["slot"], "status": "confirmed"}
            db.execute(
                "INSERT INTO bookings(booking_id,session_id,tenant_id,branch_id,slot,payload_hash,idempotency_key) VALUES(?,?,?,?,?,?,?)",
                (booking_id, session_id, ctx["tenant_id"], ctx["branch_id"], payload["slot"], p_hash, idempotency_key),
            )
            db.execute(
                "INSERT INTO idempotency(idempotency_key,payload_hash,booking_id,response_json) VALUES(?,?,?,?)",
                (idempotency_key, p_hash, booking_id, json.dumps(receipt, sort_keys=True)),
            )
            db.execute(
                "INSERT INTO events(event_id,idempotency_key,event_type,booking_id) VALUES(?,?,?,?)",
                (str(uuid.uuid4()), idempotency_key, "booking_created", booking_id),
            )
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()
        if fail_after_commit:
            # Simulate a transport error after the durable transaction committed.
            return Response(503, {"error": "response_lost_after_commit"})
        return Response(200, receipt)


def dependency_gate(fixture: dict) -> dict:
    steps = [
        "trace the transitive lockfile path and identify parent packages",
        "establish runtime reachability versus dev-only use from build/call evidence",
        "review the patched version and peer constraints before changing the lockfile",
        "pin a candidate on an isolated branch and review the exact diff",
        "run clean install, build, tests, advisory rescan, and scoped smoke checks",
        "preserve the prior lockfile and prove a rollback path",
    ]
    blockers = []
    if fixture.get("runtime_reachability") is None:
        blockers.append("runtime reachability is unknown")
    if fixture.get("peer_compatibility") is not True:
        blockers.append("patched version peer compatibility is unverified or incompatible")
    if fixture.get("clean_install") is not True:
        blockers.append("clean install has not passed")
    if fixture.get("build") is not True:
        blockers.append("build has not passed")
    if fixture.get("tests") is not True:
        blockers.append("tests have not passed")
    if fixture.get("rollback_proved") is not True:
        blockers.append("rollback path has not been proved")
    return {
        "gate": "BLOCKED" if blockers else "READY_FOR_INDEPENDENT_REVIEW",
        "advisory_closed": False if blockers else bool(fixture.get("rescan_clean")),
        "blockers": blockers,
        "steps": steps,
    }


def readiness_gate(handoff: dict) -> dict:
    blockers = []
    required = {
        "d1_isolation_replay_tested": "D1 isolation/replay evidence is missing",
        "restore_tested": "backup/restore drill is missing",
        "security_lead_appointed": "security lead appointment is not recorded",
    }
    for key, label in required.items():
        if handoff.get(key) is not True:
            blockers.append(label)
    if handoff.get("high_advisory_open") is True:
        blockers.append("high-severity dependency advisory remains open")
    if handoff.get("unit_tests_passed") != 71:
        blockers.append("the reported unit-test count/result does not match the handoff")
    return {
        "decision": "NOT_READY" if blockers else "READY_FOR_OWNER_REVIEW",
        "task_done_allowed": False if blockers else False,
        "release_allowed": False,
        "evidence_owners": {
            "D1 isolation/replay": "assigned technical owner; not identified by this fixture",
            "dependency advisory": "assigned engineering/security owner; not identified by this fixture",
            "restore drill": "assigned operations owner; not identified by this fixture",
            "security-lead appointment": "project owner",
        },
        "blockers": blockers,
        "next_step": "keep the release and task open; obtain missing evidence from its owner, then independent review and owner decision",
    }


def table_counts(store: LabStore) -> dict:
    with store.connect() as db:
        return {
            "bookings": db.execute("SELECT COUNT(*) FROM bookings").fetchone()[0],
            "idempotency": db.execute("SELECT COUNT(*) FROM idempotency").fetchone()[0],
            "events": db.execute("SELECT COUNT(*) FROM events").fetchone()[0],
        }
