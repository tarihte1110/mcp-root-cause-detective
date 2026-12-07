"""MCP Araçları için Pydantic Yapılandırılmış Çıktı Şemaları (Structured Outputs).

Bu modül tüm MCP araçlarının döndüreceği JSON şemalarını Pydantic `BaseModel`
sınıfları olarak tanımlar. Böylece MCP istemcileri ve LLM'ler her zaman
öngörülebilir, tipli ve doğrulanmış yanıtlar alır.
"""

from __future__ import annotations

from typing import Dict, List, Optional

from pydantic import BaseModel, Field


class ErrorClusterModel(BaseModel):
    """Tekilleştirilmiş bir hata şablonu kümesini temsil eder."""

    signature: str = Field(description="Drain kümesine ait benzersiz 12 karakterlik kimlik.")
    template: str = Field(description="Dinamik değişkenleri (<*>, <IP>, <NUM>) maskelenmiş şablon.")
    count: int = Field(description="Bu hata şablonunun toplam tekrar sayısı.")
    source: str = Field(description="Hatanın ilk görüldüğü birincil kaynak.")
    sources: List[str] = Field(default_factory=list, description="Hatanın görüldüğü tüm kaynaklar.")
    level: str = Field(description="Hata seviyesi (ERROR, CRITICAL vb.).")
    sample_message: str = Field(description="Kümeden örnek ham hata mesajı.")
    sample_stacktrace: Optional[str] = Field(
        default=None, description="Varsa katlanmış stack trace önizlemesi."
    )
    sample_line_number: Optional[int] = Field(
        default=None, description="Örnek satırın kaynak dosya içindeki numarası."
    )
    trace_ids_sample: List[str] = Field(
        default_factory=list, description="Bu hatayla ilişkili örnek trace_id/request_id listesi."
    )
    first_seen: str = Field(description="Hatanın ilk görüldüğü UTC zaman damgası.")
    last_seen: str = Field(description="Hatanın son görüldüğü UTC zaman damgası.")


class CausalCandidateModel(BaseModel):
    """Bir hatanın öncesindeki olası tetikleyici olayı ve güven skorunu tutar."""

    source: str
    level: str
    timestamp: str
    delta_ms_before_error: float
    confidence: float
    reasons: List[str]
    message: str


class TimelineCorrelationModel(BaseModel):
    """Tek bir kırılma anı etrafındaki zaman penceresi korelasyonunu temsil eder."""

    trigger_error: str
    signature: str
    template: str
    timestamp: str
    timeline_context: List[str]
    causal_candidates: List[CausalCandidateModel] = Field(default_factory=list)


class RootCauseHypothesisModel(BaseModel):
    """Nedensellik motoru tarafından sıralanmış en güçlü kök neden adayını temsil eder."""

    affected_error: str
    suspected_trigger_source: str
    suspected_trigger_message: str
    delta_ms_before_error: float
    confidence: float
    reasons: List[str]


class TraceStepModel(BaseModel):
    """Aynı trace_id/request_id akışındaki tek bir servis adımını temsil eder."""

    timestamp: Optional[str] = None
    source: str
    level: str
    message: str
    http_status: Optional[int] = None
    latency_ms: Optional[float] = None


class TraceCorrelationModel(BaseModel):
    """Dağıtık izleme kimliği üzerinden birleştirilmiş çapraz servis işlem zinciri."""

    correlation_key: str
    services_involved: List[str]
    total_events: int
    first_failure_source: str
    first_failure_message: str
    execution_path: List[TraceStepModel]


class ErrorSpikeModel(BaseModel):
    """Zaman serisi içinde tespit edilen ani hata yoğunluğu patlamasını temsil eder."""

    bucket_start: str
    bucket_end: str
    bucket_seconds: int
    error_count: int
    baseline_avg: float
    spike_ratio: float
    dominant_template: str


class StackFrameModel(BaseModel):
    """Stack trace içindeki tek bir dosya/satır/fonksiyon çağrı çerçevesi."""

    file: str
    line: int
    function: str


class StacktraceInsightModel(BaseModel):
    """Zaman damgasız ham stack trace'ten çıkarılan istisna özeti."""

    exception_type: str
    exception_message: str
    frames_count: int
    root_frame: Optional[StackFrameModel] = None
    frames_preview: List[StackFrameModel] = Field(default_factory=list)


class AnalysisReport(BaseModel):
    """Ana log ve konteyner analiz araçlarının döndürdüğü standart yapılandırılmış rapor."""

    analysis_id: Optional[str] = Field(
        default=None,
        description="Aşamalı inceleme (drill-down) araçlarında kullanılacak oturum kimliği.",
    )
    total_lines_scanned: int = 0
    timed_entries_count: int = 0
    untimed_entries_count: int = 0
    total_errors_found: int = 0
    sources_scanned: List[str] = Field(default_factory=list)
    unique_error_clusters: List[ErrorClusterModel] = Field(default_factory=list)
    timeline_correlations: List[TimelineCorrelationModel] = Field(default_factory=list)
    root_cause_hypotheses: List[RootCauseHypothesisModel] = Field(default_factory=list)
    trace_correlations: List[TraceCorrelationModel] = Field(default_factory=list)
    error_spikes: List[ErrorSpikeModel] = Field(default_factory=list)
    stacktrace_insights: List[StacktraceInsightModel] = Field(default_factory=list)
    mermaid_sequence_diagram: Optional[str] = Field(
        default=None,
        description="Çoklu servis olay akışını görselleştiren Mermaid sequenceDiagram metni.",
    )
    warnings: List[str] = Field(default_factory=list)
    omitted: Dict[str, int] = Field(
        default_factory=dict,
        description="Token bütçesi nedeniyle çıktıdan atılan öğe sayıları (alan -> adet).",
    )
    error: Optional[str] = None


class ClusterOccurrenceModel(BaseModel):
    """Belirli bir hata kümesine ait ham kayıt örneği."""

    timestamp: Optional[str] = None
    source: str
    line_number: Optional[int] = None
    level: str
    trace_id: Optional[str] = None
    request_id: Optional[str] = None
    message: str
    stacktrace: Optional[str] = None


class ClusterDetailsReport(BaseModel):
    """`inspect_error_cluster` aracının döndürdüğü ayrıntılı küme raporu."""

    analysis_id: str
    signature: str
    template: str = ""
    total_occurrences: int = 0
    sources: List[str] = Field(default_factory=list)
    samples: List[ClusterOccurrenceModel] = Field(default_factory=list)
    error: Optional[str] = None


class TraceFlowReport(BaseModel):
    """`trace_request_flow` aracının döndürdüğü tam istek yolculuğu raporu."""

    analysis_id: str
    correlation_id: str
    services_involved: List[str] = Field(default_factory=list)
    total_events: int = 0
    total_duration_ms: Optional[float] = None
    steps: List[TraceStepModel] = Field(default_factory=list)
    error: Optional[str] = None


class TimelineSliceEntryModel(BaseModel):
    """`get_timeline_slice` çıktısındaki tek bir filtrelenmiş zaman çizelgesi satırı."""

    timestamp: str
    source: str
    line_number: Optional[int] = None
    level: str
    trace_id: Optional[str] = None
    request_id: Optional[str] = None
    message: str
    stacktrace: Optional[str] = None


class TimelineSliceReport(BaseModel):
    """Belirli bir zaman penceresi için filtrelenmiş ham log kesiti raporu."""

    analysis_id: str
    center_timestamp: str
    window_seconds: int
    total_matched: int = 0
    entries: List[TimelineSliceEntryModel] = Field(default_factory=list)
    error: Optional[str] = None


class GitCommitModel(BaseModel):
    """Olay zamanı çevresinde yapılmış tek bir Git commit kaydı."""

    commit_hash: str
    author: str
    timestamp: str
    subject: str
    minutes_before_incident: Optional[float] = None
    is_recent_suspect: bool = False


class GitCorrelationReport(BaseModel):
    """`correlate_with_git_changes` aracının döndürdüğü değişiklik korelasyon raporu."""

    repo_path: str
    incident_timestamp: Optional[str] = None
    lookback_hours: int
    commits_analyzed: int = 0
    suspect_commits_count: int = 0
    commits: List[GitCommitModel] = Field(default_factory=list)
    error: Optional[str] = None


class DiffTemplateEntryModel(BaseModel):
    """Baseline ve incident dönemleri arasında karşılaştırılan tek bir hata şablonunu tutar."""

    signature: str
    template: str
    level: str
    sources: List[str] = Field(default_factory=list)
    baseline_count: int
    incident_count: int
    delta_count: int
    growth_ratio: Optional[float] = Field(
        default=None,
        description="Incident sayısının baseline sayısına oranı (yeni hatalarda None).",
    )
    sample_message: str
    first_seen_in_incident: Optional[str] = None


class LatencyDiffModel(BaseModel):
    """Kaynak bazlı gecikme (p50/p95) karşılaştırma metriğini temsil eder."""

    source: str
    baseline_samples: int
    incident_samples: int
    baseline_p50_ms: Optional[float] = None
    incident_p50_ms: Optional[float] = None
    baseline_p95_ms: Optional[float] = None
    incident_p95_ms: Optional[float] = None
    p95_delta_ms: Optional[float] = None
    p95_ratio: Optional[float] = None


class LogDiffReport(BaseModel):
    """`compare_log_windows` aracının döndürdüğü Baseline vs Incident fark raporu."""

    baseline_sources: List[str] = Field(default_factory=list)
    incident_sources: List[str] = Field(default_factory=list)
    split_timestamp: Optional[str] = None
    baseline_total_lines: int = 0
    incident_total_lines: int = 0
    baseline_error_count: int = 0
    incident_error_count: int = 0
    baseline_error_rate_pct: float = 0.0
    incident_error_rate_pct: float = 0.0
    error_rate_multiplier: Optional[float] = None
    new_error_templates: List[DiffTemplateEntryModel] = Field(default_factory=list)
    regression_spikes: List[DiffTemplateEntryModel] = Field(default_factory=list)
    resolved_error_templates: List[DiffTemplateEntryModel] = Field(default_factory=list)
    latency_regressions: List[LatencyDiffModel] = Field(default_factory=list)
    incident_root_cause_hypotheses: List[RootCauseHypothesisModel] = Field(default_factory=list)
    warnings: List[str] = Field(default_factory=list)
    error: Optional[str] = None
