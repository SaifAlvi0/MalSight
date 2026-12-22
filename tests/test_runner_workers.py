"""SQLite takes one writer at a time: analyses run one after another there."""
from malsight.agent import runner
from malsight.config import settings


def test_sqlite_runs_one_analysis_at_a_time(monkeypatch):
    monkeypatch.setattr(type(settings), "is_sqlite", property(lambda self: True), raising=False)
    assert runner.default_workers() == 1
    assert runner.AnalysisRunner().max_workers == 1


def test_postgresql_keeps_two_workers(monkeypatch):
    monkeypatch.setattr(type(settings), "is_sqlite", property(lambda self: False), raising=False)
    assert runner.default_workers() == runner.MAX_WORKERS == 2
