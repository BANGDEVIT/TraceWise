"""Hàng đợi phân tích chạy nền: gửi nhiều cảnh báo một lần, rời trang hay tải lại trang vẫn không mất.

Bỏ được cả hàng đợi (/jobs/{id}/cancel) hoặc từng cảnh báo đang chờ (/jobs/{id}/items/{index}/cancel)."""

from fastapi import APIRouter, HTTPException, Request

from ..schemas import JobIn

router = APIRouter()


@router.post("/jobs", status_code=202)
def create_job(body: JobIn, request: Request):
    """Thêm cảnh báo vào hàng đợi rồi trả về ngay (202). Backend phân tích lần lượt từng cảnh báo.

    alert_ids: mã trong bộ 35 cảnh báo lab. alerts: cảnh báo dán hoặc kéo thả vào (IF-01).
    """
    state = request.app.state
    if body.alert_ids:
        unknown = [i for i in body.alert_ids if i not in state.alerts]
        if unknown:
            raise HTTPException(404, f"Không có cảnh báo {', '.join(unknown)}")
        return state.jobs.submit([state.alerts[i] for i in body.alert_ids], "lab")
    return state.jobs.submit([a.to_alert() for a in body.alerts], "upload")


@router.get("/jobs")
def list_jobs(request: Request):
    """Các hàng đợi còn giữ trong bộ nhớ backend (đang chạy và 50 hàng đợi xong gần nhất), mới nhất trước."""
    return request.app.state.jobs.all()


@router.get("/jobs/{job_id}")
def get_job(job_id: str, request: Request):
    job = request.app.state.jobs.get(job_id)
    if job is None:
        raise HTTPException(
            404, f"Không có hàng đợi {job_id} (backend đã khởi động lại?)"
        )
    return job


@router.post("/jobs/{job_id}/cancel")
def cancel_job(job_id: str, request: Request):
    """Bỏ mọi cảnh báo chưa chạy. Cảnh báo đang chạy vẫn chạy xong và được lưu vào Nhật ký."""
    job = request.app.state.jobs.cancel(job_id)
    if job is None:
        raise HTTPException(404, f"Không có hàng đợi {job_id}")
    return job


@router.post("/jobs/{job_id}/items/{index}/cancel")
def cancel_job_item(job_id: str, index: int, request: Request):
    """Bỏ MỘT cảnh báo đang chờ (index tính từ 0). Cảnh báo đang chạy hoặc đã xong thì báo 409."""
    job, dropped = request.app.state.jobs.cancel_item(job_id, index)
    if job is None:
        raise HTTPException(
            404, f"Không có cảnh báo số {index + 1} trong hàng đợi {job_id}"
        )
    if not dropped:
        status = job["items"][index]["status"]
        raise HTTPException(
            409, f"Cảnh báo này không còn ở trạng thái chờ (đang là {status})"
        )
    return job
