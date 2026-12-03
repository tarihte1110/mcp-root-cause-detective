"""template_miner.py modülü için birim testleri."""

from mcp_root_cause_detective.template_miner import DrainTemplateMiner, mask_dynamic_values


def test_mask_dynamic_values_semantic_tokens() -> None:
    """JWT, URL, UUID, IP:port, hex adres, dosya yolu ve sayıların maskelendiğini doğrular."""
    raw = (
        "Auth failed for token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig123 "
        "from 10.20.30.40:8080 calling https://api.example.com/v1/pay?id=5 "
        "req 550e8400-e29b-41d4-a716-446655440000 ptr 0x7fff1234 "
        "file /var/log/app/error.log code 503"
    )
    masked = mask_dynamic_values(raw)

    assert "<JWT>" in masked
    assert "<IP>" in masked
    assert "<URL>" in masked
    assert "<UUID>" in masked
    assert "<HEX>" in masked
    assert "<PATH>" in masked
    assert "<NUM>" in masked
    assert "eyJhbGci" not in masked
    assert "10.20.30.40" not in masked


def test_drain_miner_merges_variable_string_tokens_into_wildcard() -> None:
    """Değişken kullanıcı adı/bölge içeren benzer hataların `<*>` ile birleştiğini doğrular."""
    miner = DrainTemplateMiner(similarity_threshold=0.55)

    c1 = miner.add_message("Payment failed for user alice in region eu-west")
    c2 = miner.add_message("Payment failed for user bob in region us-east")
    c3 = miner.add_message("Redis connection pool exhausted on shard 3")

    assert c1.cluster_id == c2.cluster_id
    assert c1.count == 2
    assert c1.template == "Payment failed for user <*> in region <*>"
    assert c3.cluster_id != c1.cluster_id
    assert c3.template == "Redis connection pool exhausted on shard <NUM>"
