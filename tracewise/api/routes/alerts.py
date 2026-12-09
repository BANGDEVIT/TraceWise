"""Cảnh báo: danh sách 35 cảnh báo lab, phân tích một cảnh báo (lab hoặc dán vào), nhãn người của một cảnh báo."""

from fastapi import APIRouter, HTTPException, Request

from ... import pipeline, store
from ..schemas import AlertIn
from ..views import run_view

router = APIRouter()


def run_and_save(state, alert: dict) -> dict:
    """Phân tích một cảnh báo, lưu kết quả và nhật ký. LLM lỗi thì 502 (lần chạy lỗi vẫn được lưu)."""
    svc = state.svc
    with state.lock:
        run = pipeline.analyze(alert, svc)
        with state.write_lock:
            run_id = store.save_run(svc.conn, run)
    if run["status"] == "error":
        raise HTTPException(502, {"run_id": run_id, "error": run["error"]})
    return run_view(store.get_run(svc.conn, run_id))


@router.get("/alerts")
def list_alerts(request: Request):
    """Các cảnh báo lab của thầy (35 cảnh báo), kèm lần chạy và nhãn người mới nhất của mỗi cảnh báo."""
    state = request.app.state
    runs, labels = store.latest_by_alert(state.svc.conn)
    return [
        {
            "id": a["id"],
            "host": a["agent"]["name"],
            "level": a["rule"]["level"],
            "rule": a["rule"]["description"],
            "timestamp": a.get("timestamp"),
            "injection": state.alert_injection[a["id"]],
            "last_run": runs.get(a["id"]),
            "label": labels.get(a["id"]),
        }
        for a in state.alerts.values()
    ]


@router.post("/alerts/{alert_id}/analyze")
def analyze(alert_id: str, request: Request):
    """Phân tích một cảnh báo lab, lưu kết quả và nhật ký, trả về lần chạy vừa lưu."""
    state = request.app.state
    alert = state.alerts.get(alert_id)
    if alert is None:
        raise HTTPException(404, f"Không có cảnh báo {alert_id}")
    return run_and_save(state, alert)


@router.post("/analyze")
def analyze_uploaded(alert: AlertIn, request: Request):
    """IF-01: phân tích một cảnh báo dán hoặc kéo thả vào giao diện. Trả về lần chạy vừa lưu."""
    return run_and_save(request.app.state, alert.to_alert())


@router.get("/alerts/{alert_id}/labels")
def alert_labels(alert_id: str, request: Request):
    """Các nhãn người phân tích đã lưu cho một cảnh báo, mới nhất trước."""
    state = request.app.state
    if alert_id not in state.alerts:
        raise HTTPException(404, f"Không có cảnh báo {alert_id}")
    return store.labels_of(state.svc.conn, alert_id)
