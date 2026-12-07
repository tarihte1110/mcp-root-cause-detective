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
from typing import Callable, Iterable, List, Tuple, Union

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
    r"([\"']?\b(?:password|passwd|pwd|secret|client_secret|secret[-_]?key|api[-_]?key|"
    r"x-api-key|access[-_]?token|refresh[-_]?token|private[-_]?key|auth[-_]?token|token|"
    r"accountkey|sharedaccesskey)\b[\"']?\s*[:=]\s*)"
    r"(\"[^\"]*\"|'[^']*'|[^\"'\s,;}\]&]{3,})",
    re.IGNORECASE,
)

# 5b. Cookie / Set-Cookie başlıkları: tüm çerez değerleri maskelenir (adlar kalır)
COOKIE_REGEX = re.compile(r"(\b(?:Set-)?Cookie\s*:\s*)([^\r\n]+)", re.IGNORECASE)
COOKIE_VALUE_REGEX = re.compile(r"([\w.-]+=)[^;\s]+")

# 5c. Başlıksız Bearer token, PEM özel anahtar blokları, ek sağlayıcı anahtarları
BARE_BEARER_REGEX = re.compile(r"(\bBearer\s+)([A-Za-z0-9._~+/=-]{16,})", re.IGNORECASE)
PEM_PRIVATE_KEY_REGEX = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.DOTALL
)
PROVIDER_KEY_REGEX = re.compile(
    r"\b(?:AIza[0-9A-Za-z_-]{35}|(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,})\b"
    r"|https://hooks\.slack\.com/services/[A-Za-z0-9/]+"
)
# MySQL/Go DSN: kullanici:sifre@tcp(host:port)/db
GO_DSN_REGEX = re.compile(r"\b([\w.-]+):([^\s:@/]+)(@(?:tcp|unix)\()")

# 6. Kişisel Veriler (PII): E-posta adresleri
EMAIL_REGEX = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")

# 7. Kredi kartı: 13-19 hane (tire/boşluk serbest), yalnızca Luhn doğrulamasını geçenler
CARD_NUMBER_REGEX = re.compile(r"\b\d(?:[-\s]?\d){12,18}\b")

# 8. IBAN: ülke kodu + 2 kontrol hanesi + BBAN, yalnızca mod-97 doğrulamasını geçenler
IBAN_REGEX = re.compile(r"\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){2,7}(?:\s?[A-Z0-9]{1,4})?\b")


GROUPED_CARD_REGEX = re.compile(r"\d{4}([-\s])\d{4}\1\d{4}\1\d{4}")


def _luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch) * (2 if i % 2 else 1)
        total += n - 9 if n > 9 else n
    return total % 10 == 0


def _redact_card(match: "re.Match[str]") -> str:
    text = match.group(0)
    if GROUPED_CARD_REGEX.fullmatch(text):  # 1234-5678-9012-3456: Luhn aramadan maskele
        return "<REDACTED_CARD>"
    digits = re.sub(r"\D", "", text)
    return "<REDACTED_CARD>" if 13 <= len(digits) <= 19 and _luhn_ok(digits) else text


def _redact_iban(match: "re.Match[str]") -> str:
    compact = re.sub(r"\s", "", match.group(0))
    if not 15 <= len(compact) <= 34:
        return match.group(0)
    number = "".join(str(int(c, 36)) for c in compact[4:] + compact[:4])
    return "<REDACTED_IBAN>" if int(number) % 97 == 1 else match.group(0)


def _redact_cookie(match: "re.Match[str]") -> str:
    return match.group(1) + COOKIE_VALUE_REGEX.sub(r"\1<REDACTED_SECRET>", match.group(2))


# Uygulanan kuralların sıralı listesi: (Regex, Yer Tutucu/Fonksiyon)
REDACTION_RULES: List[Tuple[re.Pattern[str], Union[str, Callable[["re.Match[str]"], str]]]] = [
    (PEM_PRIVATE_KEY_REGEX, "<REDACTED_PRIVATE_KEY>"),
    (DB_URI_CREDENTIALS_REGEX, r"\1<REDACTED_CREDENTIALS>@"),
    (GO_DSN_REGEX, r"\1:<REDACTED_CREDENTIALS>\3"),
    (AUTH_HEADER_REGEX, r"\1<REDACTED_SECRET>"),
    (BARE_BEARER_REGEX, r"\1<REDACTED_SECRET>"),
    (COOKIE_REGEX, _redact_cookie),
    (JWT_SECRET_REGEX, "<REDACTED_JWT>"),
    (AWS_ACCESS_KEY_REGEX, "<REDACTED_AWS_KEY>"),
    (GITHUB_TOKEN_REGEX, "<REDACTED_GITHUB_TOKEN>"),
    (API_PREFIX_TOKEN_REGEX, "<REDACTED_API_KEY>"),
    (PROVIDER_KEY_REGEX, "<REDACTED_API_KEY>"),
    (KV_SECRET_REGEX, r"\1<REDACTED_SECRET>"),
    (CARD_NUMBER_REGEX, _redact_card),
    (IBAN_REGEX, _redact_iban),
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
