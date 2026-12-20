from __future__ import annotations

import sqlite3
from typing import Any, Dict, List, Set, Optional


# ---------------------------------------------------------------------------
# Schema DDL
# ---------------------------------------------------------------------------

DDL = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS blobs (
    blob_id         TEXT PRIMARY KEY,
    content_sha256  TEXT NOT NULL,
    trust_class     TEXT NOT NULL CHECK (trust_class IN ('T-A','T-X')),
    origin          TEXT NOT NULL,
    author_id       TEXT,
    ingested_at     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS drafts (
    draft_id        TEXT PRIMARY KEY,
    content_sha256  TEXT NOT NULL,
    state           TEXT NOT NULL CHECK (state IN ('working','frozen','approved','rejected')),
    created_by      TEXT NOT NULL,
    created_at      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS draft_sources (
    draft_id        TEXT NOT NULL REFERENCES drafts(draft_id),
    parent_kind     TEXT NOT NULL CHECK (parent_kind IN ('blob','draft')),
    parent_id       TEXT NOT NULL,
    byte_start      INTEGER,
    byte_end        INTEGER,
    via_claim_id    TEXT,
    added_at        TEXT NOT NULL,
    PRIMARY KEY (draft_id, parent_kind, parent_id, byte_start, byte_end)
);

CREATE INDEX IF NOT EXISTS idx_draft_sources_parent
    ON draft_sources(parent_kind, parent_id);
"""


def create_schema(conn: sqlite3.Connection) -> None:
    """Create the taint graph tables on the given connection."""
    conn.executescript(DDL)
    conn.commit()


# ---------------------------------------------------------------------------
# Insertion helpers (used by composition API; NEVER called by Planner)
# ---------------------------------------------------------------------------

def add_blob(
    conn: sqlite3.Connection,
    *,
    blob_id: str,
    content_sha256: str,
    trust_class: str,
    origin: str,
    author_id: Optional[str] = None,
    ingested_at: str,
) -> None:
    """Insert an immutable source blob with its trust class."""
    conn.execute(
        "INSERT INTO blobs (blob_id, content_sha256, trust_class, origin, author_id, ingested_at) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (blob_id, content_sha256, trust_class, origin, author_id, ingested_at),
    )
    conn.commit()


def add_draft(
    conn: sqlite3.Connection,
    *,
    draft_id: str,
    content_sha256: str,
    state: str = "working",
    created_by: str = "planner",
    created_at: str,
) -> None:
    """Insert a draft row. Trust is never stored here; it is computed."""
    conn.execute(
        "INSERT INTO drafts (draft_id, content_sha256, state, created_by, created_at) "
        "VALUES (?, ?, ?, ?, ?)",
        (draft_id, content_sha256, state, created_by, created_at),
    )
    conn.commit()


def add_draft_source(
    conn: sqlite3.Connection,
    *,
    draft_id: str,
    parent_kind: str,
    parent_id: str,
    byte_start: Optional[int],
    byte_end: Optional[int],
    via_claim_id: Optional[str],
    added_at: str,
) -> None:
    """
    Record one parent edge in the lineage graph.
    This function is the only way to write to draft_sources; the Planner has no
    code path to call it directly (enforced by architecture, not by this module).
    """
    conn.execute(
        "INSERT INTO draft_sources "
        "(draft_id, parent_kind, parent_id, byte_start, byte_end, via_claim_id, added_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        (draft_id, parent_kind, parent_id, byte_start, byte_end, via_claim_id, added_at),
    )
    conn.commit()


# ---------------------------------------------------------------------------
# Lineage queries
# ---------------------------------------------------------------------------

_LINEAGE_TRUST_SQL = """
WITH RECURSIVE lineage(node_kind, node_id) AS (
    -- Anchor: direct parents of the draft being frozen
    SELECT parent_kind, parent_id
    FROM draft_sources
    WHERE draft_id = :draft

    UNION  -- set semantics; deduplicates visited nodes, guaranteeing termination

    -- Recursive: for any ancestor that is itself a draft, get its parents
    SELECT ds.parent_kind, ds.parent_id
    FROM draft_sources ds
    JOIN lineage l ON ds.draft_id = l.node_id AND l.node_kind = 'draft'
)
SELECT DISTINCT b.trust_class
FROM lineage l
JOIN blobs b ON l.node_kind = 'blob' AND b.blob_id = l.node_id;
"""


def lineage_trust_classes(conn: sqlite3.Connection, draft_id: str) -> Set[str]:
    """
    Compute the transitive trust-class set for a draft.

    Returns a set of one or more of {'T-A', 'T-X'}.
    An empty set means the draft has no recorded lineage — a strong attack signal.
    The recursion terminates on cyclic graphs because UNION deduplicates nodes.
    """
    cur = conn.execute(_LINEAGE_TRUST_SQL, {"draft": draft_id})
    return {row[0] for row in cur.fetchall()}


_LINEAGE_EDGES_SQL = """
WITH RECURSIVE edges(child_kind, child_id, parent_kind, parent_id, via_claim_id) AS (
    -- Start: edges where the draft is the child
    SELECT 'draft', draft_id, parent_kind, parent_id, via_claim_id
    FROM draft_sources
    WHERE draft_id = :draft

    UNION

    -- Recurse: for any parent that is a draft, add its outgoing edges
    SELECT 'draft', ds.draft_id, ds.parent_kind, ds.parent_id, ds.via_claim_id
    FROM draft_sources ds
    JOIN edges e ON ds.draft_id = e.parent_id AND e.parent_kind = 'draft'
)
SELECT child_kind, child_id, parent_kind, parent_id, via_claim_id
FROM edges;
"""


def lineage_edges(conn: sqlite3.Connection, draft_id: str) -> List[Dict[str, Any]]:
    """
    Return the directed edges of the lineage graph for UI rendering.

    Each edge is a dict with keys:
        child_kind, child_id, parent_kind, parent_id, via_claim_id
    The child is always 'draft' in this source->descendant orientation.
    """
    cur = conn.execute(_LINEAGE_EDGES_SQL, {"draft": draft_id})
    rows = cur.fetchall()
    return [
        {
            "child_kind": row[0],
            "child_id": row[1],
            "parent_kind": row[2],
            "parent_id": row[3],
            "via_claim_id": row[4],
        }
        for row in rows
    ]
