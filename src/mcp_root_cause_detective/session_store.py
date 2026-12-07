"""Aşamalı Keşif (Progressive Disclosure) için Bellek İçi Oturum Deposu.

Ana analiz araçları büyük logları sıkıştırılmış bir özete indirger. LLM ajanı
bir hatanın tam stack trace'ini, belirli bir `trace_id` akışını veya şüpheli bir
an etrafındaki ham satırları incelemek istediğinde; dosyaları baştan okumadan
bu depodaki `StoredAnalysisSession` nesnesi üzerinden hızlıca derinleşebilir.
"""

from __future__ import annotations

import json
import sqlite3
import uuid
from collections import OrderedDict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from .parser import LogEntry


@dataclass
class StoredAnalysisSession:
    """Tek bir analiz çalışmasına ait ham kayıtları ve özet raporu saklar."""

    analysis_id: str
    created_at: str
    sources: List[str]
    entries: List[LogEntry]
    report_dict: Dict[str, Any] = field(default_factory=dict)


class AnalysisSessionStore:
    """Sınırlı kapasiteli (LRU) bellek içi analiz oturum deposu.

    Bellek sızıntısını önlemek için en fazla `max_sessions` kadar son analizi tutar;
    kapasite dolduğunda en eski oturumu otomatik olarak siler.
    """

    def __init__(self, max_sessions: int = 10, db_path: Optional[str] = None) -> None:
        self.max_sessions = max_sessions
        self._sessions: OrderedDict[str, StoredAnalysisSession] = OrderedDict()
        self._db: Optional[sqlite3.Connection] = None
        if db_path:
            self.enable_persistence(db_path)

    def enable_persistence(self, db_path: str) -> None:
        """Oturumları SQLite'a yazar ve önceki çalışmadan kalanları yükler.

        Varsayılan kapalıdır: maskelenmiş olsa da log içeriği kullanıcı istemeden diske yazılmaz.
        """
        self._db = sqlite3.connect(db_path, check_same_thread=False)
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS sessions ("
            "analysis_id TEXT PRIMARY KEY, created_at TEXT NOT NULL, payload TEXT NOT NULL)"
        )
        rows = self._db.execute(
            "SELECT payload FROM sessions ORDER BY created_at DESC LIMIT ?", (self.max_sessions,)
        ).fetchall()
        for (payload,) in reversed(rows):
            session = _session_from_json(payload)
            self._sessions[session.analysis_id] = session

    def _persist(self, session: StoredAnalysisSession) -> None:
        if self._db is None:
            return
        self._db.execute(
            "INSERT OR REPLACE INTO sessions VALUES (?, ?, ?)",
            (session.analysis_id, session.created_at, _session_to_json(session)),
        )
        self._db.execute(
            "DELETE FROM sessions WHERE analysis_id NOT IN "
            "(SELECT analysis_id FROM sessions ORDER BY created_at DESC LIMIT ?)",
            (self.max_sessions,),
        )
        self._db.commit()

    def save(
        self,
        entries: List[LogEntry],
        sources: List[str],
        report_dict: Dict[str, Any],
    ) -> str:
        """Yeni bir analiz oturumunu kaydeder ve benzersiz `analysis_id` döndürür."""
        analysis_id = uuid.uuid4().hex[:10]
        created_at = datetime.now(timezone.utc).isoformat()
        report_with_id = dict(report_dict)
        report_with_id["analysis_id"] = analysis_id

        session = StoredAnalysisSession(
            analysis_id=analysis_id,
            created_at=created_at,
            sources=list(sources),
            entries=list(entries),
            report_dict=report_with_id,
        )
        self._sessions[analysis_id] = session
        self._sessions.move_to_end(analysis_id)

        # Kapasite aşılırsa en eski oturumu çıkar
        while len(self._sessions) > self.max_sessions:
            self._sessions.popitem(last=False)

        self._persist(session)
        return analysis_id

    def get(self, analysis_id: Optional[str] = None) -> Optional[StoredAnalysisSession]:
        """Belirtilen `analysis_id` oturumunu (boşsa en son oturumu) döndürür."""
        if not self._sessions:
            return None
        if analysis_id is None:
            latest_key = next(reversed(self._sessions))
            return self._sessions[latest_key]
        return self._sessions.get(analysis_id)

    def list_sessions(self) -> List[Dict[str, Any]]:
        """Kayıtlı oturumların kısa özet listesini (en yeniden eskiye) döndürür."""
        summaries: List[Dict[str, Any]] = []
        for session in reversed(self._sessions.values()):
            summaries.append(
                {
                    "analysis_id": session.analysis_id,
                    "created_at": session.created_at,
                    "sources": session.sources,
                    "total_entries": len(session.entries),
                    "total_errors": session.report_dict.get("total_errors_found", 0),
                }
            )
        return summaries

    def clear(self) -> None:
        """Tüm kayıtlı oturumları temizler (özellikle test izolasyonu için)."""
        self._sessions.clear()
        if self._db is not None:
            self._db.execute("DELETE FROM sessions")
            self._db.commit()


def _session_to_json(session: StoredAnalysisSession) -> str:
    """Oturumu JSON'a çevirir (pickle yok: dosya bozulsa/değişse bile kod çalıştırılamaz)."""
    data = asdict(session)
    for entry in data["entries"]:
        ts = entry["timestamp"]
        entry["timestamp"] = ts.isoformat() if ts else None
    return json.dumps(data, default=str, ensure_ascii=False)


def _session_from_json(payload: str) -> StoredAnalysisSession:
    data = json.loads(payload)
    entries = []
    for e in data["entries"]:
        if e["timestamp"]:
            e["timestamp"] = datetime.fromisoformat(e["timestamp"])
        entries.append(LogEntry(**e))
    data["entries"] = entries
    return StoredAnalysisSession(**data)
