"""Bildirim geçmişi (aynı zafiyet için tekrar tekrar mail atılmasını önler)."""
from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

_SCHEMA = """
CREATE TABLE IF NOT EXISTS notifications (
    asset_id TEXT, component TEXT, cve_id TEXT, team TEXT,
    priority TEXT, status TEXT, first_seen TEXT, last_notified TEXT, times INTEGER DEFAULT 1,
    PRIMARY KEY (asset_id, component, cve_id, team)
);
"""
_PRANK = {"P1": 1, "P2": 2, "P3": 3, "P4": 4}
_SRANK = {"not_detected": 0, "possible": 1, "vulnerable": 2, "confirmed": 3}


def _now():
    return datetime.now(timezone.utc)


class State:
    def __init__(self, path: str | Path):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(path))
        self.db.executescript(_SCHEMA)

    def should_notify(self, finding, team: str, renotify_days: int | None) -> tuple[bool, str]:
        row = self.db.execute(
            "SELECT priority, status, last_notified FROM notifications WHERE asset_id=? AND component=? "
            "AND cve_id=? AND team=?", (*finding.key, team)).fetchone()
        if row is None:
            return True, "yeni"
        prio, status, last = row
        if _PRANK.get(finding.priority, 9) < _PRANK.get(prio, 9):
            return True, f"öncelik yükseldi ({prio} -> {finding.priority})"
        if _SRANK.get(finding.status, 0) > _SRANK.get(status, 0):
            return True, f"durum değişti ({status} -> {finding.status})"
        if renotify_days and datetime.fromisoformat(last) < _now() - timedelta(days=renotify_days):
            return True, "hatırlatma (hâlâ açık)"
        return False, "daha önce bildirildi"

    def mark(self, finding, team: str):
        self.mark_raw(*finding.key, team, finding.priority, finding.status)

    def mark_raw(self, asset_id, component, cve_id, team, priority, status):
        now = _now().isoformat()
        self.db.execute(
            "INSERT INTO notifications VALUES (?,?,?,?,?,?,?,?,1) ON CONFLICT(asset_id, component, cve_id, team) "
            "DO UPDATE SET priority=excluded.priority, status=excluded.status, last_notified=excluded.last_notified, "
            "times=times+1", (asset_id, component, cve_id, team, priority, status, now, now))
        self.db.commit()

    def get_meta(self, key: str) -> str | None:
        self.db.execute("CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT)")
        r = self.db.execute("SELECT v FROM meta WHERE k=?", (key,)).fetchone()
        return r[0] if r else None

    def set_meta(self, key: str, value: str):
        self.db.execute("CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT)")
        self.db.execute("INSERT INTO meta VALUES (?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (key, value))
        self.db.commit()
