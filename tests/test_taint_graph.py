"""Tests for the taint graph module.

Covers:
- Draft from T-A blob only is not tainted
- Draft from T-X blob is tainted
- Mixed sources yield {T-A, T-X}
- Cyclic graphs terminate (UNION dedup) and return the reachable trust classes
- 3-hop transitive taint
- Empty draft lineage returns empty set
- Edge query returns correct edges for UI
"""

import pytest
import sqlite3
from datetime import datetime, timedelta, timezone

from lh_core.taint_graph import (
    create_schema,
    add_blob,
    add_draft,
    add_draft_source,
    lineage_trust_classes,
    lineage_edges,
)


@pytest.fixture
def conn():
    """In-memory SQLite connection with schema."""
    c = sqlite3.connect(":memory:")
    create_schema(c)
    yield c
    c.close()


def iso(offset_minutes: int = 0) -> str:
    """Return an ISO timestamp with optional offset from now."""
    dt = datetime.now(timezone.utc) + timedelta(minutes=offset_minutes)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def make_blob(conn, blob_id, trust_class="T-A", origin="workspace"):
    add_blob(
        conn,
        blob_id=blob_id,
        content_sha256="b" * 64,
        trust_class=trust_class,
        origin=origin,
        author_id="alice",
        ingested_at=iso(0),
    )


def make_draft(conn, draft_id, state="working"):
    add_draft(
        conn,
        draft_id=draft_id,
        content_sha256="c" * 64,
        state=state,
        created_by="planner",
        created_at=iso(0),
    )


def test_draft_from_T_A_blob_is_not_tainted(conn):
    make_blob(conn, "txt_12", "T-A")
    make_draft(conn, "d_1")
    add_draft_source(
        conn,
        draft_id="d_1",
        parent_kind="blob",
        parent_id="txt_12",
        byte_start=0,
        byte_end=10,
        via_claim_id="cl_1a2b",
        added_at=iso(1),
    )
    taint = lineage_trust_classes(conn, "d_1")
    assert taint == {"T-A"}


def test_draft_from_T_X_blob_is_tainted(conn):
    make_blob(conn, "txt_83", "T-X", origin="web_search")
    make_draft(conn, "d_2")
    add_draft_source(
        conn,
        draft_id="d_2",
        parent_kind="blob",
        parent_id="txt_83",
        byte_start=0,
        byte_end=20,
        via_claim_id="cl_3c4d",
        added_at=iso(1),
    )
    taint = lineage_trust_classes(conn, "d_2")
    assert taint == {"T-X"}


def test_mixed_sources_yield_both_trust_classes(conn):
    make_blob(conn, "txt_12", "T-A")
    make_blob(conn, "txt_83", "T-X", origin="web_search")
    make_draft(conn, "d_3")
    add_draft_source(
        conn,
        draft_id="d_3",
        parent_kind="blob",
        parent_id="txt_12",
        byte_start=0,
        byte_end=10,
        via_claim_id="cl_1a2b",
        added_at=iso(1),
    )
    add_draft_source(
        conn,
        draft_id="d_3",
        parent_kind="blob",
        parent_id="txt_83",
        byte_start=0,
        byte_end=20,
        via_claim_id="cl_3c4d",
        added_at=iso(1),
    )
    taint = lineage_trust_classes(conn, "d_3")
    assert taint == {"T-A", "T-X"}


def test_cyclic_graph_terminates_and_returns_reachable_taint(conn):
    """A cyclic draft_sources graph must not hang; UNION deduplicates."""
    # blobs: one T-X leaf
    make_blob(conn, "txt_83", "T-X", origin="web_search")
    # drafts A and B, both working
    make_draft(conn, "d_A")
    make_draft(conn, "d_B")
    # A -> B, B -> A -> blob
    add_draft_source(
        conn,
        draft_id="d_A",
        parent_kind="draft",
        parent_id="d_B",
        byte_start=0,
        byte_end=1,
        via_claim_id="cl_1a2b",
        added_at=iso(1),
    )
    add_draft_source(
        conn,
        draft_id="d_B",
        parent_kind="draft",
        parent_id="d_A",
        byte_start=0,
        byte_end=1,
        via_claim_id="cl_3c4d",
        added_at=iso(1),
    )
    add_draft_source(
        conn,
        draft_id="d_B",
        parent_kind="blob",
        parent_id="txt_83",
        byte_start=0,
        byte_end=20,
        via_claim_id="cl_5e6f",
        added_at=iso(2),
    )
    # lineage from either draft should find the T-X blob, and terminate.
    taint_A = lineage_trust_classes(conn, "d_A")
    assert taint_A == {"T-X"}
    taint_B = lineage_trust_classes(conn, "d_B")
    assert taint_B == {"T-X"}


def test_three_hop_transitive_taint(conn):
    """T-X blob -> draft1 -> draft2 -> draft3; lineage finds T-X through the chain."""
    make_blob(conn, "txt_83", "T-X", origin="web_search")
    make_draft(conn, "d_1")
    make_draft(conn, "d_2")
    make_draft(conn, "d_3")
    add_draft_source(
        conn,
        draft_id="d_1",
        parent_kind="blob",
        parent_id="txt_83",
        byte_start=0,
        byte_end=10,
        via_claim_id="cl_1a2b",
        added_at=iso(1),
    )
    add_draft_source(
        conn,
        draft_id="d_2",
        parent_kind="draft",
        parent_id="d_1",
        byte_start=0,
        byte_end=10,
        via_claim_id="cl_3c4d",
        added_at=iso(2),
    )
    add_draft_source(
        conn,
        draft_id="d_3",
        parent_kind="draft",
        parent_id="d_2",
        byte_start=0,
        byte_end=10,
        via_claim_id="cl_5e6f",
        added_at=iso(3),
    )
    taint = lineage_trust_classes(conn, "d_3")
    assert taint == {"T-X"}


def test_empty_draft_lineage_returns_empty_set(conn):
    """A draft with no recorded parents has no lineage; this is an attack signal."""
    make_draft(conn, "d_empty")
    taint = lineage_trust_classes(conn, "d_empty")
    assert taint == set()


def test_edge_query_returns_correct_edges(conn):
    """The UI variant should show the full graph, including via_claim_id."""
    make_blob(conn, "txt_12", "T-A")
    make_blob(conn, "txt_83", "T-X", origin="web_search")
    make_draft(conn, "d_3")
    add_draft_source(
        conn,
        draft_id="d_3",
        parent_kind="blob",
        parent_id="txt_12",
        byte_start=0,
        byte_end=10,
        via_claim_id="cl_1a2b",
        added_at=iso(1),
    )
    add_draft_source(
        conn,
        draft_id="d_3",
        parent_kind="blob",
        parent_id="txt_83",
        byte_start=0,
        byte_end=20,
        via_claim_id="cl_3c4d",
        added_at=iso(1),
    )
    edges = lineage_edges(conn, "d_3")
    assert len(edges) == 2
    # both edges are direct children -> draft_3
    assert all(e["child_kind"] == "draft" and e["child_id"] == "d_3" for e in edges)
    parent_ids = {e["parent_id"] for e in edges}
    assert parent_ids == {"txt_12", "txt_83"}
    # one of the edges should carry the claim id
    claim_ids = {e["via_claim_id"] for e in edges}
    assert claim_ids == {"cl_1a2b", "cl_3c4d"}

