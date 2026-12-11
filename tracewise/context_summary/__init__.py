"""Tóm tắt ngữ cảnh 3 khối (Thẻ cảnh báo, Sự kiện, Diễn giải AI) có kiểm chứng trích dẫn (FR-02)."""

from .summarizer import (
    DEFAULT_MAX_FREETEXT_TOKENS,
    DEFAULT_MAX_INTERP_TOKENS,
    DEFAULT_NUM_CTX,
    ContextSummaryResult,
    HostNotAllowedError,
    LLMReply,
    check_ollama_host,
    make_ollama_caller,
    summarize_alert,
)

__all__ = [
    "ContextSummaryResult",
    "DEFAULT_MAX_FREETEXT_TOKENS",
    "DEFAULT_MAX_INTERP_TOKENS",
    "DEFAULT_NUM_CTX",
    "HostNotAllowedError",
    "LLMReply",
    "check_ollama_host",
    "make_ollama_caller",
    "summarize_alert",
]
