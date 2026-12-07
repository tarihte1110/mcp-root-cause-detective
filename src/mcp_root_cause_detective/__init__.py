"""mcp-root-cause-detective paketi.

Çok kaynaklı uygulama, veritabanı, sistem ve konteyner loglarını
UTC zaman ekseninde normalleştirip Drain şablonları ve nedensellik skorlarıyla
ilişkilendiren Model Context Protocol (MCP) sunucusu.
"""

from .correlator import (
    ERROR_LEVELS,
    analyze_entries,
    analyze_raw_stacktrace,
    build_mermaid_sequence_diagram,
    build_trace_correlations,
    compare_log_entries,
    detect_error_spikes,
)
from .models import AnalysisReport
from .parser import LogEntry, normalize_to_utc, parse_log_line, parse_log_lines
from .redactor import redact_entries, redact_text
from .session_store import AnalysisSessionStore
from .template_miner import DrainTemplateMiner, mask_dynamic_values

__version__ = "1.1.0"

__all__ = [
    "AnalysisReport",
    "AnalysisSessionStore",
    "DrainTemplateMiner",
    "ERROR_LEVELS",
    "LogEntry",
    "__version__",
    "analyze_entries",
    "analyze_raw_stacktrace",
    "build_mermaid_sequence_diagram",
    "build_trace_correlations",
    "compare_log_entries",
    "detect_error_spikes",
    "mask_dynamic_values",
    "normalize_to_utc",
    "parse_log_line",
    "parse_log_lines",
    "redact_entries",
    "redact_text",
]
