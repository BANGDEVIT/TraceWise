"""Màn Cần người xem (hàng đợi) và màn Nhật ký (FR-08)."""

from typing import Literal

from fastapi import APIRouter, Query, Request

from ... import evaluate, store
from ..views import queue_item

router = APIRouter()


@router.get("/review-queue")
def review_queue(request: Request):
    """Cần người xem: lần chạy mới nhất của mỗi cảnh báo bị hậu kiểm đánh dấu. Ca có câu chèn xếp đầu.

    Thẻ có "label" là đã gán nhãn cho đúng lần chạy đó; chưa có là chưa xử lý.
    """
    items = [queue_item(r) for r in store.review_queue(request.app.state.svc.conn)]
    return sorted(
        items,
        key=lambda it: not (
            it["injection"] or it.get("pi_action") not in (None, "pass")
        ),
    )  # sort ổn định: giữ thứ tự mới nhất trước


@router.get("/logs")
def logs(
    request: Request,
    kind: Literal["analyze", "label"] | None = None,
    alert_id: str | None = Query(default=None, max_length=64),
    batch: str | None = Query(default=None, max_length=64),
    limit: int = Query(default=50, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
):
    """FR-08, màn Nhật ký: lần phân tích (mã thô và sau hậu kiểm) và lần lưu nhãn (mã người lưu)."""
    rows, total, batches = store.log_rows(
        request.app.state.svc.conn, kind, alert_id, batch, limit, offset
    )
    for r in rows:
        raw = r.pop("raw")
        r["raw_codes"] = evaluate.raw_codes(raw) if r["kind"] == "analyze" else None
        r["raw_verdict"] = evaluate.raw_verdict(raw) if r["kind"] == "analyze" else None
    return {"rows": rows, "total": total, "batches": batches}
