"""Values that PostgreSQL rejects must never reach it."""
from __future__ import annotations

from malsight.db.models import scrub_nul


def test_scrub_nul_recurses_through_json():
    value = {"matched": ["V\x00M\x00w\x00a\x00r\x00e\x00", 4], "k\x00": {"x": "a\x00b"}}
    cleaned = scrub_nul(value)
    assert cleaned == {"matched": ["V\\x00M\\x00w\\x00a\\x00r\\x00e\\x00", 4],
                       "k\\x00": {"x": "a\\x00b"}}


def test_scrub_nul_leaves_clean_values_untouched():
    value = {"a": "plain", "b": [1, 2.5, None, True]}
    assert scrub_nul(value) == value
    plain = "plain"
    assert scrub_nul(plain) is plain        # untouched strings are not copied


def test_nul_in_evidence_is_stored_escaped():
    """End to end through the ORM: a NUL in a JSON column and a text column."""
    from malsight.db.base import SessionLocal, init_db
    from malsight.db.models import AuditLog

    init_db()
    session = SessionLocal()
    try:
        row = AuditLog(action="test.nul", actor="te\x00st", target_type="t",
                       target_id="x", detail={"wide": "A\x00B\x00"})
        session.add(row)
        session.commit()
        session.refresh(row)
        assert row.actor == "te\\x00st"
        assert row.detail == {"wide": "A\\x00B\\x00"}
        session.delete(row)
        session.commit()
    finally:
        session.close()
