"""Lần chạy: xem danh sách, xem một lần chạy, lưu nhãn người phân tích cho một lần chạy (FR-05)."""

from fastapi import APIRouter, HTTPException, Request

from ... import store
from ..schemas import LabelIn
from ..views import run_view

router = APIRouter()


@router.get("/runs")
def list_runs(request: Request, alert_id: str | None = None, limit: int = 20):
    return store.list_runs(request.app.state.svc.conn, alert_id, limit)


@router.get("/runs/{run_id}")
def get_run(run_id: int, request: Request):
    run = store.get_run(request.app.state.svc.conn, run_id)
    if run is None:
        raise HTTPException(404, f"Không có lần chạy {run_id}")
    return run_view(run)


@router.post("/runs/{run_id}/labels", status_code=201)
def save_label(run_id: int, label: LabelIn, request: Request):
    """Người phân tích lưu nhãn của mình cho một lần chạy. Kết quả của mô hình giữ nguyên."""
    state = request.app.state
    unknown = [c for c in label.ma_attack if c not in state.svc.attack]
    if unknown:
        raise HTTPException(
            422,
            f"Mã không có trong ATT&CK {state.svc.attack_version}: {unknown}",
        )
    with state.write_lock:
        pack = store.pack_of(state.svc.conn, run_id)
        if pack is None:
            raise HTTPException(404, f"Không có lần chạy {run_id}")
        missing = [e for e in label.bang_chung or [] if e not in pack]
        if missing:
            raise HTTPException(
                422, f"Dòng bằng chứng không có trong cảnh báo này: {missing}"
            )
        saved = store.save_label(
            state.svc.conn,
            run_id,
            label.nguoi_luu,
            label.du_can_cu,
            label.ma_attack,
            label.ghi_chu,
            label.tom_tat,
            label.bang_chung,
        )
    return saved
