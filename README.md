# 🕵️‍♂️ mcp-root-cause-detective

[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![MCP Compatible](https://img.shields.io/badge/MCP-Compatible-emerald.svg)](https://modelcontextprotocol.io/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**Çok kaynaklı uygulama, veritabanı, Nginx, Kubernetes, Docker ve Git değişiklik geçmişini UTC ekseninde normalleştiren; Drain şablon madenciliği, dağıtık `trace_id` izleme ve nedensellik puanlamasıyla yapay zeka ajanlarına doğrudan "kök neden analizi" sunan Model Context Protocol (MCP) sunucusu.**

> **English summary:** an MCP server that turns thousands of raw log lines (files, Docker, Kubernetes,
> stack traces) into a compact, secret-redacted root-cause report so a coding agent spends ~3-5k
> tokens instead of 60k-300k+. It normalizes formats to UTC, clusters errors with Drain, links
> cross-service `trace_id`s, ranks causal candidates, and lets the agent drill down on demand.
> Quick start: `uvx mcp-root-cause-detective --allowed-roots ./logs` (after the PyPI release; until then
> `uvx --from git+https://github.com/tarihte1110/mcp-root-cause-detective mcp-root-cause-detective`).
> Claude Code: `claude mcp add root-cause-detective -- uvx mcp-root-cause-detective --allowed-roots ./logs`.
> Measured results are in [Ölçülen Sonuçlar](#-ölçülen-sonuçlar-benchmark) below.

---

## 🎯 Neden `mcp-root-cause-detective`?

Geleneksel yaklaşımlarda yapay zeka asistanına binlerce satırlık ham log dosyası yapıştırılır. Bu durum hem **context penceresini hızla tüketir**, hem hassas verileri (API anahtarı, şifre, PII) sızdırabilir hem de farklı servislerdeki zincirleme hataların gözden kaçmasına yol açar.

`mcp-root-cause-detective`, veriyi LLM'e göndermeden önce Python katmanında şu işlemleri yapar:

1. **Sıfır Kayıplı Çoklu Format Ayrıştırma ([parser.py](src/mcp_root_cause_detective/parser.py)):** ISO-8601, Docker nanosaniye, JSON/OpenTelemetry/Pino, PostgreSQL (`ERROR`/`DETAIL`/`STATEMENT`), Nginx/Apache access (otomatik `5xx -> ERROR`, `4xx -> WARN`), Syslog ve çok satırlı stack trace çıktılarını UTC zaman ekseninde tekilleştirir.
2. **Otomatik Secret & PII Maskeleme ([redactor.py](src/mcp_root_cause_detective/redactor.py)):** Bearer token, JWT, AWS/GitHub/API anahtarları, DB bağlantı şifreleri, e-posta ve kart numaralarını LLM'e ve belleğe ulaşmadan `<REDACTED_*>` etiketleriyle temizler.
3. **Drain Tabanlı Şablon Madenciliği ([template_miner.py](src/mcp_root_cause_detective/template_miner.py)):** Dinamik değişkenleri (`<UUID>`, `<IP>`, `<URL>`, `<NUM>`, `<*>`) maskeleyerek tekrarlayan binlerce hatayı tek bir okunabilir şablona indirger.
4. **Nedensellik Puanlaması & Trace Korelasyonu ([correlator.py](src/mcp_root_cause_detective/correlator.py)):**
   - Aynı `trace_id` / `request_id` / W3C `traceparent` değerine sahip servis adımlarını uçtan uca birleştirir.
   - Hata öncesi `WARN`, `deadlock`, `timeout`, yüksek gecikme (`latency_ms`) ve servisler arası öncelik sinyallerini güven skoruyla (`root_cause_hypotheses`) sıralar.
   - Ani hata patlamalarını (`error_spikes`) yakalar ve çoklu servis akışları için otomatik **Mermaid `sequenceDiagram`** üretir.
5. **Aşamalı Keşif (Progressive Disclosure):** İlk adımda kompakt özet (`analysis_id`) döndürür; ajan ihtiyaç duyduğunda `inspect_error_cluster`, `trace_request_flow` ve `get_timeline_slice` araçlarıyla detaya iner.

---

## 🏗️ Mimari Akış

```text
┌───────────────────┐  ┌───────────────────┐  ┌───────────────────┐
│  Dosya / .gz Log  │  │ Docker / K8s Pods │  │  Git Geçmişi /    │
│ (.log/.jsonl/.gz) │  │  (+ K8s Events)   │  │ Ham Stack Trace   │
└─────────┬─────────┘  └─────────┬─────────┘  └─────────┬─────────┘
          │                      │                      │
          └──────────────────────┼──────────────────────┘
                                 ▼
                  ┌─────────────────────────────┐
                  │  parser.py + redactor.py    │
                  │ UTC + Stack Folding + PII   │
                  └──────────────┬──────────────┘
                                 ▼
                  ┌─────────────────────────────┐
                  │ template_miner + correlator │
                  │ Drain + Trace + Causal Skor │
                  └──────────────┬──────────────┘
                                 ▼
                  ┌─────────────────────────────┐
                  │   MCPServer (v1 & v2 SDK)   │
                  │ Tools · Resources · Prompts │
                  └──────────────┬──────────────┘
                                 │ stdio / streamable-http / sse
                                 ▼
                  ┌─────────────────────────────┐
                  │ Cursor / Claude / VS Code   │
                  │  Kanıta Dayalı Teşhis       │
                  └─────────────────────────────┘
```

---

## 🛠️ Sunulan MCP Araçları, Kaynaklar ve Promptlar

### Araçlar (Tools — Tümü `readOnlyHint=True` & `structured_output=True`)

| Araç Adı | Açıklama | Temel Parametreler |
| :--- | :--- | :--- |
| **`analyze_log_files`** | Yerel, glob (`*.log`) ve `.gz` log dosyalarını paralel ve bellek dostu okuyarak analiz eder. | `file_paths`, `window_seconds=5`, `tail_lines=1000` |
| **`compare_log_windows`** | Sağlıklı (baseline) ve sorunlu (incident) dönemleri karşılaştırıp yeni hata, regresyon ve `p95` gecikme farklarını çıkarır. | `baseline_paths`, `incident_paths`, `split_timestamp`, `tail_lines=2000` |
| **`analyze_docker_containers`** | Çalışan Docker konteynerlerinin loglarını paralel ve zaman aşımı korumasıyla toplar. | `container_names`, `tail_lines=300`, `window_seconds=5`, `since` |
| **`analyze_kubernetes_pods`** | `kubectl logs` (paralel) ve `kubectl get events` (`OOMKilling`, `BackOff`) sinyallerini birleştirir. | `namespace="default"`, `label_selector`, `pod_names`, `include_events=True` |
| **`diagnose_raw_stacktrace`** | Terminalden yapıştırılan stack trace çıktılarını katlayıp kök çerçeveyi (`root_frame`) ayıklar. | `raw_log_text`, `source_name="terminal_output"` |
| **`inspect_error_cluster`** | Belirli bir hata kümesinin (`signature`) tam stack trace ve ham örneklerini getirir. | `signature`, `analysis_id`, `max_samples=5` |
| **`trace_request_flow`** | Belirli bir `trace_id` / `request_id` akışını tüm servislerde kronolojik izler. | `correlation_id`, `analysis_id` |
| **`get_timeline_slice`** | Şüpheli bir UTC zaman damgası etrafındaki filtrelenmiş ham log kesitini döndürür. | `center_timestamp`, `window_seconds=5`, `sources`, `min_level="DEBUG"` |
| **`correlate_with_git_changes`** | Olay başlangıç zamanından önceki son Git commit'lerini şüpheli olarak işaretler. | `repo_path="."`, `incident_timestamp`, `lookback_hours=24` |

### Kaynaklar (Resources) ve İstem Şablonları (Prompts)

- **Resources:** `detective://sessions`, `detective://analysis/latest`, `detective://analysis/{analysis_id}`
- **Prompts:** `incident_postmortem`, `k8s_pod_triage`, `db_bottleneck_investigation`

---

## 📊 Ölçülen Sonuçlar (Benchmark)

Sentetik ama tekrarlanabilir senaryolar (`benchmarks/`): gürültü logları + bilinen bir kök neden.

```bash
python benchmarks/token_savings.py   # ham log vs. ajana dönen özet (token ≈ karakter/4)
python benchmarks/accuracy.py        # gerçek kök neden hipotez listesinde kaçıncı sırada?
```

| Log satırı | Ham token | Özet token | Tasarruf |
| ---: | ---: | ---: | ---: |
| ~330 | ~7.000 | ~3.000-4.900 | %29-57 |
| ~3.000 | ~66.000 | ~3.200-5.400 | %92-95 |
| ~15.000 | ~327.000 | ~3.300-5.500 | %98-99 |

- Özet boyutu log boyutundan bağımsız (yaklaşık sabit). `max_output_tokens` (varsayılan 6000) ile sert üst sınır konur; atılan öğeler `omitted` alanında raporlanır, tam veri `analysis_id` ile drill-down araçlarında kalır.
- Kök neden doğruluğu (6 senaryo): **top-1 4/6, top-3 6/6**. Bilinen zayıflık: aynı anda oluşan downstream belirtiler (`connection refused`, `503`) gerçek nedenin önüne geçebilir. Bu yüzden ajan ilk 3 hipotezi birlikte değerlendirmelidir.
- Ayrıştırma hızı: ~25.000 satır/sn (90k satır ≈ 3,7 sn). Varsayılan `tail_lines=1000` ile gecikme ihmal edilebilir.

---

## 🚀 Kurulum ve Çalıştırma

### 0. Hızlı başlangıç (klonlamadan)

```bash
# PyPI yayını sonrası
uvx mcp-root-cause-detective --allowed-roots ./logs

# Şimdiden, doğrudan GitHub'dan
uvx --from git+https://github.com/tarihte1110/mcp-root-cause-detective mcp-root-cause-detective

# Claude Code
claude mcp add root-cause-detective -- uvx mcp-root-cause-detective --allowed-roots ./logs
```

### 1. Repoyu Klonlayın ve `uv` (veya `pip`) ile Kurun

```bash
git clone https://github.com/tarihte1110/mcp-root-cause-detective.git
cd mcp-root-cause-detective

# uv ile sanal ortam + bağımlılık kurulumu
uv sync --extra dev

# veya klasik pip ile:
python -m venv .venv
source .venv/bin/activate  # Windows için: .venv\Scripts\activate
pip install -e ".[dev]"
```

### 2. MCP İstemcinize Ekleyin

#### Cursor (`.cursor/mcp.json` veya `~/.cursor/mcp.json`)
```json
{
  "mcpServers": {
    "root-cause-detective": {
      "command": "/tam/yol/mcp-root-cause-detective/.venv/bin/mcp-root-cause-detective",
      "args": ["--allowed-roots", "/var/log", "/app/logs"]
    }
  }
}
```

#### Claude Desktop (`claude_desktop_config.json`)
```json
{
  "mcpServers": {
    "root-cause-detective": {
      "command": "uv",
      "args": [
        "--directory",
        "/tam/yol/mcp-root-cause-detective",
        "run",
        "mcp-root-cause-detective"
      ]
    }
  }
}
```

### 3. Uzak Sunucu (`streamable-http`) veya Docker ile Çalıştırma

```bash
# Streamable HTTP modu
mcp-root-cause-detective --transport streamable-http --host 127.0.0.1 --port 8000 --allowed-roots ./logs

# Docker ile çalıştırma
docker build -t mcp-root-cause-detective .
docker run -p 8000:8000 -v /var/log:/logs:ro -e MCP_RCA_ALLOWED_ROOTS=/logs mcp-root-cause-detective
```

---

## 🔐 Güvenlik Seçenekleri

- **`--allowed-roots <dizin1> <dizin2>` (veya `MCP_RCA_ALLOWED_ROOTS`):** Dosya okuma ve `git log` erişimini yalnızca izin verilen dizinlerle sınırlar (path traversal koruması).
- **`--session-db <dosya.db>` (veya `MCP_RCA_SESSION_DB`):** Analiz oturumlarını SQLite'a kaydeder; sunucu yeniden başlasa da `analysis_id` geçerli kalır. Varsayılan kapalıdır (yalnızca bellek): maskelenmiş olsa bile log içeriği izinsiz diske yazılmaz. Oturumlar JSON olarak saklanır (pickle yok).
- **Maskeleme kapsamı:** Bearer/Basic/Cookie başlıkları, JWT, AWS/GitHub/GCP/Stripe/Slack/OpenAI anahtarları, PEM özel anahtarları, DB/DSN şifreleri, `password=`/`api_key=` çiftleri (tırnaklı ve boşluklu değerler dahil), Luhn doğrulamalı kart numaraları, mod-97 doğrulamalı IBAN ve e-postalar. Git commit mesajları da maskelenir. Kapsam dışı: serbest metin içindeki rastgele parolalar ve ad/adres gibi PII.
- **Otomatik Secret & PII Maskeleme:** Varsayılan olarak aktiftir. Yalnızca yerel güvendiğiniz testlerde kapatmak isterseniz `--no-redact` bayrağını kullanabilirsiniz.

---

## 🧪 Test, Lint ve MCP Inspector

```bash
# Tüm birim ve entegrasyon testlerini çalıştır
uv run pytest -v

# Kapsam raporu
uv run pytest --cov=mcp_root_cause_detective --cov-report=term-missing

# Statik kod kontrolü
uv run ruff check src tests benchmarks

# Tarayıcı üzerinden interaktif MCP testi
npx @modelcontextprotocol/inspector mcp-root-cause-detective
```

---

## 📄 Lisans

Bu proje [MIT Lisansı](LICENSE) altında lisanslanmıştır.
