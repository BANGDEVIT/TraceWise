"""FR-02: tóm tắt cảnh báo 3 khối (Thẻ cảnh báo, Sự kiện, Diễn giải AI) có kiểm chứng trích dẫn."""

from .summarizer import (
    DEFAULT_MAX_FREETEXT_TOKENS,
    DEFAULT_MAX_INTERP_TOKENS,
    DEFAULT_NUM_CTX,
    FR02Result,
    HostNotAllowedError,
    LLMReply,
    check_ollama_host,
    make_ollama_caller,
    summarize_alert,
)

__all__ = [
    "DEFAULT_MAX_FREETEXT_TOKENS",
    "DEFAULT_MAX_INTERP_TOKENS",
    "DEFAULT_NUM_CTX",
    "FR02Result",
    "HostNotAllowedError",
    "LLMReply",
    "check_ollama_host",
    "make_ollama_caller",
    "summarize_alert",
]
