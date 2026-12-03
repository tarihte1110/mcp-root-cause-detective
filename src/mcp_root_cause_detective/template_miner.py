"""Drain Tabanlı Log Şablon Madenciliği (Log Template Miner).

Bu modül yüksek kardinaliteli ham log mesajlarını dinamik kısımlarından arındırarak
tekrar kullanılabilir yapısal şablonlara (template) dönüştürür.

Örnek:
    1) "Failed auth for user alice from 10.0.0.1"
    2) "Failed auth for user bob from 192.168.1.5"
    -> Üretilen Şablon: "Failed auth for user <*> from <IP>"

Tasarım Prensipleri:
- Harici ağır bağımlılık gerektirmez; saf Python ile hızlı önek/uzunluk kümelemesi yapar.
- İki aşamalı çalışır:
  1) Ön Maskeleme (Pre-masking): UUID, IP, JWT, URL, dosya yolu, hex adres ve sayılar
     anlamlı etiketlere (<UUID>, <IP>, <JWT>, <URL>, <PATH>, <HEX>, <NUM>) çevrilir.
  2) Drain Benzeri Kümeleme: Aynı kelime sayısına (token length) sahip mesajlar
     benzerlik eşiği (`similarity_threshold`) üzerinden karşılaştırılır; farklılaşan
     kelimeler otomatik `<*>` joker karakterine dönüştürülür.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Dict, List, Tuple

# ---------------------------------------------------------------------------
# Ön Maskeleme Regex Desenleri (Sıra önemlidir: Spesifikten genele doğru)
# ---------------------------------------------------------------------------

# JWT tokenları (header.payload.signature)
JWT_REGEX = re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b")

# Tam HTTP/HTTPS URL'leri (query parametreleri dahil)
URL_REGEX = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)

# Standart UUID v1-v5 değerleri
UUID_REGEX = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
    re.IGNORECASE,
)

# IPv4 (isteğe bağlı port ile)
IPV4_REGEX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b")

# Onaltılık bellek adresleri ve uzun hash değerleri (ör. 0x7f9a1c, 32+ hex)
HEX_ADDR_REGEX = re.compile(r"\b0x[0-9a-fA-F]+\b")
LONG_HEX_REGEX = re.compile(r"\b[0-9a-f]{24,64}\b", re.IGNORECASE)

# Unix/Windows dosya yolları (en az 2 dizin seviyesi içerenler)
FILE_PATH_REGEX = re.compile(r"(?:[A-Za-z]:\\|/)[\w./\\-]+/[\w./\\-]+")

# Key=value biçimindeki sayılar veya bağımsız sayılar
NUMBER_REGEX = re.compile(r"(?<![A-Za-z0-9_])\d+(?:\.\d+)?(?![A-Za-z0-9_])")

# Çoklu boşlukları teke indirgemek için
WHITESPACE_REGEX = re.compile(r"\s+")


def mask_dynamic_values(message: str) -> str:
    """Log mesajındaki bilinen değişken türlerini semantik etiketlerle maskeler.

    Bu adım hem LLM'e giden çıktıyı okunabilir kılar hem de kümeleme algoritmasının
    değişken parametreler yüzünden gereksiz yere yeni küme açmasını önler.
    """
    masked = JWT_REGEX.sub("<JWT>", message)
    masked = URL_REGEX.sub("<URL>", masked)
    masked = UUID_REGEX.sub("<UUID>", masked)
    masked = IPV4_REGEX.sub("<IP>", masked)
    masked = HEX_ADDR_REGEX.sub("<HEX>", masked)
    masked = LONG_HEX_REGEX.sub("<HASH>", masked)
    masked = FILE_PATH_REGEX.sub("<PATH>", masked)
    masked = NUMBER_REGEX.sub("<NUM>", masked)
    return WHITESPACE_REGEX.sub(" ", masked).strip()


def _tokenize(text: str) -> List[str]:
    """Maskelenmiş mesajı boşluklara göre kelime (token) listesine böler."""
    return [tok for tok in text.split(" ") if tok]


def _is_wildcard(token: str) -> bool:
    """Bir token'ın maske veya joker (`<*>`, `<NUM>` vb.) olup olmadığını kontrol eder."""
    return token == "<*>" or (token.startswith("<") and token.endswith(">"))


def _compute_similarity(template_tokens: List[str], msg_tokens: List[str]) -> Tuple[float, int]:
    """Şablon ile gelen mesaj arasındaki token benzerlik oranını hesaplar.

    Returns:
        (benzerlik_orani_0_ile_1, sabit_eslesen_token_sayisi)
    """
    if len(template_tokens) != len(msg_tokens) or not template_tokens:
        return 0.0, 0

    exact_matches = 0
    wildcard_matches = 0
    for tmpl_tok, msg_tok in zip(template_tokens, msg_tokens):
        if tmpl_tok == msg_tok:
            exact_matches += 1
        elif tmpl_tok == "<*>":
            # Joker token her kelimeyle uyumludur ama sabit eşleşme kadar güçlü sayılmaz
            wildcard_matches += 1

    # Benzerlik skorunda sabit kelimelere tam, jokerlere yarım ağırlık verilir
    score = (exact_matches + 0.5 * wildcard_matches) / len(template_tokens)
    return score, exact_matches


@dataclass
class TemplateCluster:
    """Tek bir log şablonunu ve bu şablona uyan kayıt sayısını tutar."""

    cluster_id: str
    tokens: List[str]
    count: int = 0
    _signature_seed: str = field(default="", repr=False)

    @property
    def template(self) -> str:
        """Kümenin güncel okunabilir şablon metnini döndürür."""
        return " ".join(self.tokens)


class DrainTemplateMiner:
    """Drain algoritmasından esinlenen hafif ve hızlı log şablon madencisi.

    Algoritma Akışı:
    1. Gelen mesaj ön maskelemeden geçirilir (`mask_dynamic_values`).
    2. Mesaj token uzunluğuna göre ilgili kovaya (bucket) yönlendirilir.
    3. Kova içindeki mevcut kümelerle token bazlı benzerlik hesaplanır.
    4. Eşiği aşan en yakın küme bulunursa farklılaşan tokenlar `<*>` yapılır;
       bulunamazsa yeni bir şablon kümesi oluşturulur.
    """

    def __init__(self, similarity_threshold: float = 0.55, max_clusters_per_len: int = 64) -> None:
        self.similarity_threshold = similarity_threshold
        self.max_clusters_per_len = max_clusters_per_len
        # Token uzunluğu -> o uzunluktaki TemplateCluster listesi
        self._buckets: Dict[int, List[TemplateCluster]] = {}
        # Hızlı erişim için cluster_id -> TemplateCluster indeksi
        self._clusters_by_id: Dict[str, TemplateCluster] = {}

    @staticmethod
    def _make_cluster_id(seed_text: str) -> str:
        """İlk görülen şablon metninden kararlı ve kısa bir 12 karakterlik ID üretir."""
        return hashlib.sha256(seed_text.encode("utf-8")).hexdigest()[:12]

    def add_message(self, message: str) -> TemplateCluster:
        """Bir log mesajını madenciye besler ve eşleşen/yeni şablon kümesini döndürür."""
        masked = mask_dynamic_values(message)
        tokens = _tokenize(masked)

        # Boş veya çok kısa mesajlar için güvenli geri dönüş
        if not tokens:
            empty_id = self._make_cluster_id("<EMPTY>")
            if empty_id not in self._clusters_by_id:
                self._clusters_by_id[empty_id] = TemplateCluster(
                    cluster_id=empty_id,
                    tokens=["<EMPTY>"],
                    _signature_seed="<EMPTY>",
                )
            cluster = self._clusters_by_id[empty_id]
            cluster.count += 1
            return cluster

        length = len(tokens)
        candidates = self._buckets.setdefault(length, [])

        best_cluster: TemplateCluster | None = None
        best_score = -1.0
        best_exact = -1

        for candidate in candidates:
            score, exact = _compute_similarity(candidate.tokens, tokens)
            # İlk tokenı (genelde fiil/servis adı) tamamen uyuşmayan çok kısa mesajları zorlama
            if length >= 3 and exact == 0:
                continue
            if score >= self.similarity_threshold and (
                score > best_score or (score == best_score and exact > best_exact)
            ):
                best_score = score
                best_exact = exact
                best_cluster = candidate

        if best_cluster is not None:
            # Mevcut şablonda farklılaşan pozisyonları `<*>` jokerine dönüştür
            merged_tokens = [
                tmpl_tok if tmpl_tok == msg_tok else "<*>"
                for tmpl_tok, msg_tok in zip(best_cluster.tokens, tokens)
            ]
            best_cluster.tokens = merged_tokens
            best_cluster.count += 1
            return best_cluster

        # Eşleşen küme yoksa ve kova limiti dolmadıysa yeni şablon oluştur
        seed = " ".join(tokens)
        cid = self._make_cluster_id(seed)

        # Aynı başlangıç imzasına sahip küme zaten varsa onu kullan (çakışma koruması)
        if cid in self._clusters_by_id:
            existing = self._clusters_by_id[cid]
            existing.count += 1
            return existing

        new_cluster = TemplateCluster(
            cluster_id=cid,
            tokens=tokens,
            count=1,
            _signature_seed=seed,
        )
        if len(candidates) < self.max_clusters_per_len:
            candidates.append(new_cluster)
        self._clusters_by_id[cid] = new_cluster
        return new_cluster
