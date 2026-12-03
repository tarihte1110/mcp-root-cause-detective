"""Gizli Anahtar ve Kişisel Veri Maskeleme (Secret & PII Redaction).

Bu modül log kayıtları LLM'e veya bellek içi oturum deposuna ulaşmadan önce
hassas kimlik bilgilerini (API key, Bearer token, veritabanı bağlantı şifresi,
JWT, AWS/GitHub anahtarları, e-posta ve kart numaraları) otomatik olarak maskeler.

Tasarım Prensibi:
- Hata ayıklama için kritik olan zaman damgaları, `trace_id`, `request_id`, UUID ve
  hata mesajı yapısını bozmadan yalnızca hassas değerleri `<REDACTED_*>` ile değiştirir.
"""

from __future__ import annotations

import re
from typing import Iterable, List, Tuple

from .parser import LogEntry

# ---------------------------------------------------------------------------
# Hassas Veri Maskeleme Desenleri (Spesifikten genele sıralanmıştır)
# ---------------------------------------------------------------------------

# 1. URL / Veritabanı bağlantı dizelerindeki kullanıcı:şifre kısmı
# Örn: postgresql://admin:SuperSecret123@db.prod:5432/orders -> postgresql://<REDACTED_CREDENTIALS>@db.prod:5432/orders
DB_URI_CREDENTIALS_REGEX = re.compile(
    r"((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|amqp|https?)://)"
    r"([^\s/:@\"']+:[^\s@\"']+)@",
    re.IGNORECASE,
)

# 2. HTTP Authorization: Bearer / Basic başlıkları
AUTH_HEADER_REGEX = re.compile(
    r"(\bAuthorization\s*[:=]\s*(?:Bearer|Basic|Token)\s+)([A-Za-z0-9._~+/=-]{8,})",
    re.IGNORECASE,
)

# 3. JWT (JSON Web Token) desenleri
JWT_SECRET_REGEX = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")

# 4. Bulut ve sürüm kontrolü API anahtarları (AWS, GitHub, Slack, Stripe/OpenAI)
AWS_ACCESS_KEY_REGEX = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
GITHUB_TOKEN_REGEX = re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")
API_PREFIX_TOKEN_REGEX = re.compile(
    r"\b(?:sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})\b"
)

# 5. Key=Value veya JSON biçimindeki şifre/token/secret alanları
# Örn: password=myPass123, "api_key": "xyz", client_secret='abc'
KV_SECRET_REGEX = re.compile(
    r"([\"']?\b(?:password|passwd|pwd|secret|client_secret|api_?key|access_?token|"
    r"refresh_?token|private_?key|auth_?token|token)\b[\"']?\s*[:=]\s*[\"']?)"
    r"([^\"'\s,;}\]]{3,})([\"']?)",
    re.IGNORECASE,
)

# 6. Kişisel Veriler (PII): E-posta adresleri
EMAIL_REGEX = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")

# 7. 16 haneli tire/boşluk ayrılmış olası kredi kartı numaraları (1234-5678-9012-3456)
CARD_NUMBER_REGEX = re.compile(r"\b(?:\d{4}[-\s]){3}\d{4}\b")

# Uygulanan kuralların sıralı listesi: (Regex, Yer Tutucu/Fonksiyon)
REDACTION_RULES: List[Tuple[re.Pattern[str], str]] = [
    (DB_URI_CREDENTIALS_REGEX, r"\1<REDACTED_CREDENTIALS>@"),
    (AUTH_HEADER_REGEX, r"\1<REDACTED_SECRET>"),
    (JWT_SECRET_REGEX, "<REDACTED_JWT>"),
    (AWS_ACCESS_KEY_REGEX, "<REDACTED_AWS_KEY>"),
    (GITHUB_TOKEN_REGEX, "<REDACTED_GITHUB_TOKEN>"),
    (API_PREFIX_TOKEN_REGEX, "<REDACTED_API_KEY>"),
    (KV_SECRET_REGEX, r"\1<REDACTED_SECRET>\3"),
    (CARD_NUMBER_REGEX, "<REDACTED_CARD>"),
    (EMAIL_REGEX, "<REDACTED_EMAIL>"),
]


def redact_text(text: str) -> str:
    """Verilen metindeki tüm gizli anahtarları, şifreleri ve PII verilerini maskeler."""
    if not text:
        return text

    sanitized = text
    for pattern, replacement in REDACTION_RULES:
        sanitized = pattern.sub(replacement, sanitized)
    return sanitized


def redact_entries(entries: Iterable[LogEntry]) -> List[LogEntry]:
    """`LogEntry` listesinin `message`, `raw` ve `stacktrace` alanlarını yerinde temizler.

    `trace_id`, `request_id`, `timestamp` ve `level` gibi korelasyon alanlarına dokunmaz.
    """
    cleaned: List[LogEntry] = []
    for entry in entries:
        entry.message = redact_text(entry.message)
        entry.raw = redact_text(entry.raw)
        if entry.stacktrace:
            entry.stacktrace = redact_text(entry.stacktrace)
        cleaned.append(entry)
    return cleaned
