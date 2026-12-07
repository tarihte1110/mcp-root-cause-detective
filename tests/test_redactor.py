"""redactor.py modülü için güvenlik ve PII maskeleme testleri."""

from mcp_root_cause_detective.parser import parse_log_lines
from mcp_root_cause_detective.redactor import redact_entries, redact_text


def test_redact_text_masks_secrets_and_pii_preserves_debug_context() -> None:
    """Bearer, DB şifresi, AWS/GitHub/API key, JWT, kart ve e-postaları maskeler."""
    raw = (
        "2026-12-03T03:00:12Z ERROR trace_id=tr-9988 "
        "Authorization: Bearer super_secret_token_12345 "
        "db=postgresql://admin:MyDbPass99@db.internal:5432/orders "
        "aws=AKIAIOSFODNN7EXAMPLE gh=ghp_1234567890abcdefghij123456 "
        "openai=sk-proj-abcdefghijklmnopqrstuvwxyz1234 "
        "password=topsecret user=alice@example.com card=4111-2222-3333-4444"
    )
    cleaned = redact_text(raw)

    assert "super_secret_token_12345" not in cleaned
    assert "MyDbPass99" not in cleaned
    assert "AKIAIOSFODNN7EXAMPLE" not in cleaned
    assert "ghp_1234567890abcdefghij123456" not in cleaned
    assert "sk-proj-abcdefghijklmnopqrstuvwxyz1234" not in cleaned
    assert "topsecret" not in cleaned
    assert "alice@example.com" not in cleaned
    assert "4111-2222-3333-4444" not in cleaned

    assert "<REDACTED_SECRET>" in cleaned
    assert "<REDACTED_CREDENTIALS>@db.internal:5432/orders" in cleaned
    assert "<REDACTED_AWS_KEY>" in cleaned
    assert "<REDACTED_GITHUB_TOKEN>" in cleaned
    assert "<REDACTED_API_KEY>" in cleaned
    assert "<REDACTED_EMAIL>" in cleaned
    assert "<REDACTED_CARD>" in cleaned
    # Hata ayıklama bağlamı korunmalıdır
    assert "trace_id=tr-9988" in cleaned


def test_redact_entries_sanitizes_message_raw_and_stacktrace() -> None:
    """`redact_entries` fonksiyonunun stack trace içindeki gizli verileri temizlediğini doğrular."""
    lines = [
        "2026-12-03T03:00:12Z ERROR trace_id=tr-555 Auth failed with api_key=secret_key_987",
        "Traceback (most recent call last):",
        '  File "auth.py", line 12, in verify',
        "RuntimeError: token=Bearer_Token_Secret_XYZ rejected for bob@corp.com",
    ]
    entries = parse_log_lines(lines, source="auth.log")
    redact_entries(entries)

    assert len(entries) == 1
    assert entries[0].trace_id == "tr-555"
    assert "secret_key_987" not in entries[0].message
    assert "Bearer_Token_Secret_XYZ" not in entries[0].stacktrace
    assert "bob@corp.com" not in entries[0].stacktrace
    assert "<REDACTED_SECRET>" in entries[0].stacktrace
    assert "<REDACTED_EMAIL>" in entries[0].stacktrace


def test_redact_known_leak_cases() -> None:
    """Önceden sızan biçimlerin (cookie, PEM, DSN, IBAN, Luhn kart vb.) artık maskelendiği."""
    cases = [
        ('password="my secret pass"', "secret pass"),
        ("header authorization Bearer abcdefghijklmnop", "abcdefghijklmnop"),
        ("X-Api-Key: 9f8e7d6c5b4a39281716", "9f8e7d6c5b4a39281716"),
        ("Cookie: session=abcdef1234567890; other=1", "abcdef1234567890"),
        ("Set-Cookie: sid=abcdef1234567890; HttpOnly", "abcdef1234567890"),
        ("https://hooks.slack.com/services/T000/B000/XXXXXXXXXXXXXXXXXXXX", "XXXXXXXXXXXXXXXX"),
        ("AIzaSyA1234567890abcdefghijklmnopqrstuv", "AIzaSyA1234567890"),
        (
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----",
            "MIIEowIB",
        ),
        ("sk_live_abcdefghijklmnop1234", "abcdefghijklmnop1234"),
        ("AccountKey=abcDEF123456789+/==;", "abcDEF123456789"),
        ("card 4111111111111111 declined", "4111111111111111"),
        ("iban TR330006100519786457841326", "TR330006100519786457841326"),
        ('{"password" : "p@ss w0rd!"}', "w0rd"),
        ("user:pa55word@tcp(db:3306)/app", "pa55word"),
    ]
    for text, secret in cases:
        assert secret not in redact_text(text), text


def test_redact_keeps_non_secrets() -> None:
    """Luhn/mod-97 geçmeyen sayılar ve zaman damgaları bozulmaz."""
    text = "order=1234567890123 ts=2026-12-03T03:00:12Z trace_id=abc123 took 120ms"
    assert redact_text(text) == text
