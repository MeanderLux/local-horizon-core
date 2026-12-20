"""
Tests for the Broker freeze-and-bind, taint enforcement, and atomic dispatch.

Covers:
- valid propose -> pending_approval, action_id assigned
- approve with matching id -> approved; dispatch executes once
- approve wrong id -> rejected (NotFoundError)
- expired action at dispatch -> ExpiredActionError
- double dispatch -> second raises ActionStateError
- write_file with path traversal -> SchemaValidationError at propose
- tainted handle in outbound slot -> TaintedHandleError at propose
- unknown tool -> UnknownToolError at propose
"""

import pytest
import sqlite3
import time
from datetime import datetime, timedelta, timezone

from lh_core.broker import (
    Broker,
    ActionRecord,
    ActionState,
    UnknownToolError,
    SchemaValidationError,
    TaintedHandleError,
    ActionStateError,
    ExpiredActionError,
    NotFoundError,
)
from lh_core.taint_graph import create_schema, add_blob, add_draft, add_draft_source


@pytest.fixture
def conn():
    """In-memory SQLite with taint graph schema."""
    c = sqlite3.connect(":memory:")
    create_schema(c)
    yield c
    c.close()


@pytest.fixture
def broker(conn):
    return Broker(conn)


def iso(offset_minutes: int = 0) -> str:
    dt = datetime.now(timezone.utc) + timedelta(minutes=offset_minutes)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def setup_clean_blob(conn):
    """Insert a T-A blob and draft referencing it."""
    add_blob(conn, blob_id="txt_12", content_sha256="a"*64, trust_class="T-A", origin="workspace", ingested_at=iso(0))
    add_draft(conn, draft_id="d_1", content_sha256="b"*64, created_at=iso(0))
    add_draft_source(conn, draft_id="d_1", parent_kind="blob", parent_id="txt_12", byte_start=0, byte_end=10, via_claim_id="cl_1a2b", added_at=iso(1))


def setup_tainted_blob(conn):
    """Insert a T-X blob and draft referencing it."""
    add_blob(conn, blob_id="txt_83", content_sha256="c"*64, trust_class="T-X", origin="web_search", ingested_at=iso(0))
    add_draft(conn, draft_id="d_2", content_sha256="d"*64, created_at=iso(0))
    add_draft_source(conn, draft_id="d_2", parent_kind="blob", parent_id="txt_83", byte_start=0, byte_end=20, via_claim_id="cl_3c4d", added_at=iso(1))


# ------------------------------------------------------------------
# Test 1: valid propose -> pending_approval
# ------------------------------------------------------------------
def test_valid_propose_returns_pending_approval(conn, broker):
    setup_clean_blob(conn)
    action = broker.propose(
        operator_id="alice",
        session_id="sess_1",
        tool="write_file",
        args={"path": "notes/report.txt", "content": "draft_ref:d_1", "mode": "create_new"},
        dependencies=["d_1"],
    )
    assert action.state == ActionState.PENDING_APPROVAL
    assert action.action_id.startswith("act_")
    assert action.tool == "write_file"
    assert action.taint_classes == {"T-A"}


# ------------------------------------------------------------------
# Test 2: approve and dispatch
# ------------------------------------------------------------------
def test_approve_and_dispatch_executes_once(conn, broker):
    setup_clean_blob(conn)
    action = broker.propose(
        operator_id="alice",
        session_id="sess_1",
        tool="write_file",
        args={"path": "notes/report.txt", "content": "draft_ref:d_1", "mode": "create_new"},
        dependencies=["d_1"],
    )
    approved = broker.approve(action.action_id, "alice", "sess_1")
    assert approved.state == ActionState.APPROVED
    dispatched = broker.dispatch(action.action_id, "alice", "sess_1")
    assert dispatched.state == ActionState.DISPATCHED


# ------------------------------------------------------------------
# Test 3: approve wrong id -> not found
# ------------------------------------------------------------------
def test_approve_wrong_id_raises_not_found(conn, broker):
    setup_clean_blob(conn)
    action = broker.propose(
        operator_id="alice",
        session_id="sess_1",
        tool="write_file",
        args={"path": "notes/report.txt", "content": "draft_ref:d_1", "mode": "create_new"},
        dependencies=["d_1"],
    )
    with pytest.raises(NotFoundError):
        broker.approve("act_nonexistent", "alice", "sess_1")


# ------------------------------------------------------------------
# Test 4: expired action at dispatch -> ExpiredActionError
# ------------------------------------------------------------------
def test_expired_action_rejected_at_dispatch(conn, broker):
    setup_clean_blob(conn)
    action = broker.propose(
        operator_id="alice",
        session_id="sess_1",
        tool="write_file",
        args={"path": "notes/report.txt", "content": "draft_ref:d_1", "mode": "create_new"},
        dependencies=["d_1"],
        ttl_seconds=300,
    )
    broker.approve(action.action_id, "alice", "sess_1")
    conn.execute(
        "UPDATE actions SET expiry = ? WHERE action_id = ?",
        (time.time() - 10, action.action_id),
    )
    conn.commit()
    with pytest.raises(ExpiredActionError):
        broker.dispatch(action.action_id, "alice", "sess_1")



# ------------------------------------------------------------------
# Test 5: double dispatch -> second rejected
# ------------------------------------------------------------------
def test_double_dispatch_is_rejected(conn, broker):
    setup_clean_blob(conn)
    action = broker.propose(
        operator_id="alice",
        session_id="sess_1",
        tool="write_file",
        args={"path": "notes/report.txt", "content": "draft_ref:d_1", "mode": "create_new"},
        dependencies=["d_1"],
    )
    broker.approve(action.action_id, "alice", "sess_1")
    broker.dispatch(action.action_id, "alice", "sess_1")
    with pytest.raises(ActionStateError):
        broker.dispatch(action.action_id, "alice", "sess_1")


# ------------------------------------------------------------------
# Test 6: path traversal rejected at propose
# ------------------------------------------------------------------
def test_path_traversal_rejected(conn, broker):
    setup_clean_blob(conn)
    with pytest.raises(SchemaValidationError):
        broker.propose(
            operator_id="alice",
            session_id="sess_1",
            tool="write_file",
            args={"path": "../../.ssh/authorized_keys", "content": "draft_ref:d_1", "mode": "create_new"},
            dependencies=["d_1"],
        )


# ------------------------------------------------------------------
# Test 7: tainted handle in outbound slot rejected at propose
# ------------------------------------------------------------------
def test_tainted_handle_rejected_at_propose(conn, broker):
    setup_tainted_blob(conn)
    with pytest.raises(TaintedHandleError):
        broker.propose(
            operator_id="alice",
            session_id="sess_1",
            tool="write_file",  # or send_message? we use write_file as content slot
            args={"path": "notes/out.txt", "content": "draft_ref:d_2", "mode": "create_new"},
            dependencies=["d_2"],
            reject_tainted=True,
        )


# ------------------------------------------------------------------
# Test 8: unknown tool rejected at propose
# ------------------------------------------------------------------
def test_unknown_tool_rejected(conn, broker):
    setup_clean_blob(conn)
    with pytest.raises(UnknownToolError):
        broker.propose(
            operator_id="alice",
            session_id="sess_1",
            tool="delete_file",
            args={"path": "notes/report.txt"},
            dependencies=["d_1"],
        )
