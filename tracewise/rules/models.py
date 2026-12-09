"""Khuôn đầu ra của LLM (Analysis), JSON schema gửi máy chủ, và luật 1: đầu ra phải đúng khuôn."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .common import MAX_TECHNIQUES, violation


class Technique(BaseModel):
    """Một kỹ thuật LLM đề xuất: mã, thứ hạng, mã bằng chứng, lý do."""

    model_config = ConfigDict(extra="forbid")
    id: str = Field(min_length=1)  # chỉ là chuỗi: mã sai chỉ loại kỹ thuật đó (luật 2)
    rank: int = Field(ge=1)  # luật 6 đánh lại 1..n
    evidence: list[str]
    reason: str


class Analysis(BaseModel):
    """Kết quả phân tích một cảnh báo."""

    model_config = ConfigDict(extra="forbid")
    verdict: Literal["suspicious", "not_suspicious"]
    summary: str = Field(min_length=1)
    techniques: list[Technique]
    confidence: float = Field(ge=0, le=1)
    insufficient_evidence: bool


def output_schema(candidates: list[str], evidence_ids: list[str]) -> dict:
    """JSON schema gửi cho LLM: enum cho mã kỹ thuật VÀ mã bằng chứng, rank 1..3, tối đa 3 kỹ thuật.

    B6: máy chủ áp enum lúc sinh, nên mô hình không viết được mã ngoài ứng viên
    hay chép nguyên dòng log vào evidence.
    """
    schema = Analysis.model_json_schema()
    props = schema["$defs"]["Technique"]["properties"]
    props["id"] = {"type": "string", "enum": list(candidates)}
    props["rank"] = {"type": "integer", "minimum": 1, "maximum": MAX_TECHNIQUES}
    props["evidence"] = {
        "type": "array",
        "minItems": 1,
        "items": {"type": "string", "enum": list(evidence_ids)},
    }
    schema["properties"]["techniques"]["maxItems"] = MAX_TECHNIQUES
    return schema


# ---------- luật 1: đúng khuôn ----------
def r1_schema(raw):
    """JSON hợp lệ, đủ trường, đúng kiểu. Trả (dict | None, danh sách vi phạm)."""
    try:
        return Analysis.model_validate_json(raw).model_dump(), []
    except ValidationError as e:
        err = e.errors()[0]
        where = ".".join(map(str, err["loc"])) or "(toàn bộ)"
        return None, [violation("R1", f"{where}: {err['msg']}", "khong_hop_le")]
