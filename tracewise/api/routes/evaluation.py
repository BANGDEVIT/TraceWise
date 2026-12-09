"""Màn Đánh giá (HD mục 6): các lượt chạy đã lưu và số chấm của một lượt."""

from typing import Literal

from fastapi import APIRouter, HTTPException, Query, Request

from ... import report, store

router = APIRouter()


@router.get("/evaluation/batches")
def evaluation_batches(request: Request):
    """Các lượt chạy (run_all.py --batch ...) có trong database, mới nhất trước."""
    return store.batches(request.app.state.svc.conn)


@router.get("/evaluation")
def evaluation(
    request: Request,
    batch: str = Query(min_length=1, max_length=64),
    labels: Literal["v1", "v2"] = "v2",
):
    """HD mục 6: chấm một lượt chạy đã lưu theo nhãn v1 hoặc v2 (giống scripts/rescore.py)."""
    state = request.app.state
    whitelist = {t["ma"] for t in state.whitelist}
    data = report.evaluation(
        state.svc.conn,
        batch,
        labels,
        whitelist,
        state.svc.settings.allowlist_file,
    )
    if data is None:
        raise HTTPException(404, f"Không có lượt chạy {batch}")
    return data
