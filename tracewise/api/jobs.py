"""Hàng đợi phân tích chạy ở backend.

Trình duyệt gửi danh sách cảnh báo một lần (POST /jobs) rồi nhận mã hàng đợi ngay. Một luồng chạy nền
lấy lần lượt từng cảnh báo đang chờ và gọi hàm phân tích (run_and_save), giống hệt khi bấm "Phân tích".
Vì vậy chuyển trang hay tải lại trang KHÔNG làm mất phiên phân tích: giao diện chỉ hỏi lại trạng thái.

Trạng thái hàng đợi nằm trong bộ nhớ backend. Tắt uvicorn thì các cảnh báo CHƯA chạy bị mất;
cảnh báo đã chạy xong thì đã nằm trong Postgres (analysis_run, analysis_log) như mọi lần chạy khác.
"""

import threading
import uuid
from collections import deque
from datetime import datetime, timezone
from typing import Callable

from fastapi import HTTPException

MAX_JOBS_KEPT = (
    50  # chỉ giữ 50 hàng đợi gần nhất đã xong; hàng đợi đang chạy thì luôn giữ
)

WAITING, RUNNING, DONE, ERROR, CANCELLED = (
    "waiting",
    "running",
    "done",
    "error",
    "cancelled",
)
STATUSES = (WAITING, RUNNING, DONE, ERROR, CANCELLED)


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


class JobQueue:
    """Hàng đợi FIFO, một luồng làm việc: mỗi lúc chỉ phân tích một cảnh báo (CPU chỉ chạy nổi một)."""

    def __init__(
        self, analyze_one: Callable[[dict], dict], max_kept: int = MAX_JOBS_KEPT
    ):
        # analyze_one(alert) -> lần chạy đã lưu (có id, status, needs_review); LLM lỗi thì ném HTTPException 502
        self._analyze_one = analyze_one
        self._max_kept = max_kept
        self._cond = threading.Condition()
        self._jobs: dict[str, dict] = {}  # theo thứ tự tạo
        self._alerts: dict[str, list[dict]] = {}  # cảnh báo gốc, không trả ra API
        self._pending: deque[tuple[str, int]] = deque()
        self._stopping = False
        self._thread: threading.Thread | None = None

    # ---------- vòng đời ----------

    def start(self) -> None:
        self._thread = threading.Thread(
            target=self._work, name="tracewise-jobs", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        """Báo luồng nền dừng sau cảnh báo đang chạy. Không chờ: một lần gọi LLM có thể mất vài phút."""
        with self._cond:
            self._stopping = True
            self._cond.notify_all()

    # ---------- dùng từ API ----------

    def submit(self, alerts: list[dict], source: str) -> dict:
        """Thêm một hàng đợi gồm nhiều cảnh báo. Trả về ngay, không chờ phân tích."""
        with self._cond:
            job_id = uuid.uuid4().hex[:12]
            self._jobs[job_id] = {
                "id": job_id,
                "source": source,  # "lab" (bộ 35 cảnh báo) hoặc "upload" (dán, kéo thả)
                "created_at": now(),
                "items": [
                    {
                        "index": i,
                        "alert_ref": a["id"],
                        "host": (a.get("agent") or {}).get("name"),
                        "status": WAITING,
                        "run_id": None,
                        "run_status": None,
                        "needs_review": None,
                        "error": None,
                        "started_at": None,
                        "finished_at": None,
                    }
                    for i, a in enumerate(alerts)
                ],
            }
            self._alerts[job_id] = list(alerts)
            self._pending.extend((job_id, i) for i in range(len(alerts)))
            self._trim()
            self._cond.notify_all()
            return self._view(self._jobs[job_id])

    def all(self) -> list[dict]:
        """Mọi hàng đợi còn giữ, mới nhất trước."""
        with self._cond:
            return [self._view(j) for j in reversed(self._jobs.values())]

    def get(self, job_id: str) -> dict | None:
        with self._cond:
            job = self._jobs.get(job_id)
            return self._view(job) if job else None

    def cancel(self, job_id: str) -> dict | None:
        """Bỏ MỌI cảnh báo CHƯA chạy của hàng đợi. Cảnh báo đang chạy vẫn chạy xong và được lưu."""
        with self._cond:
            job = self._jobs.get(job_id)
            if job is None:
                return None
            for item in job["items"]:
                self._drop(job_id, item)
            return self._view(job)

    def cancel_item(self, job_id: str, index: int) -> tuple[dict | None, bool]:
        """Bỏ MỘT cảnh báo đang chờ. -> (hàng đợi, đã bỏ được không).

        (None, False): không có hàng đợi / không có cảnh báo số index.
        (hàng đợi, False): cảnh báo đã chạy, đang chạy hoặc đã bỏ từ trước nên không bỏ được nữa.
        """
        with self._cond:
            job = self._jobs.get(job_id)
            if job is None or not 0 <= index < len(job["items"]):
                return None, False
            dropped = self._drop(job_id, job["items"][index])
            return self._view(job), dropped

    # ---------- bên trong ----------

    def _drop(self, job_id: str, item: dict) -> bool:
        """Gỡ một cảnh báo ĐANG CHỜ khỏi hàng đợi (gọi khi đã giữ khóa). True nếu gỡ được."""
        if item["status"] != WAITING:
            return False
        self._pending = deque(p for p in self._pending if p != (job_id, item["index"]))
        item["status"] = CANCELLED
        item["finished_at"] = now()
        return True

    def _work(self) -> None:
        while True:
            with self._cond:
                while not self._pending and not self._stopping:
                    self._cond.wait()
                if self._stopping:
                    return
                job_id, index = self._pending.popleft()
                item = self._jobs[job_id]["items"][index]
                alert = self._alerts[job_id][index]
                item["status"] = RUNNING
                item["started_at"] = now()

            result = self._run(alert)  # ngoài khóa: API vẫn trả lời trong lúc chờ LLM

            with self._cond:
                item.update(result, finished_at=now())
                self._cond.notify_all()

    def _run(self, alert: dict) -> dict:
        try:
            run = self._analyze_one(alert)
        except HTTPException as e:  # 502: LLM lỗi, lần chạy lỗi vẫn được lưu
            detail = e.detail if isinstance(e.detail, dict) else {}
            return {
                "status": ERROR,
                "run_id": detail.get("run_id"),
                "run_status": "error",
                "error": str(detail.get("error") or e.detail),
            }
        except Exception as e:  # noqa: BLE001 - lỗi bất ngờ không được làm chết luồng nền
            return {"status": ERROR, "error": f"{type(e).__name__}: {e}"}
        return {
            "status": DONE,
            "run_id": run["id"],
            "run_status": run["status"],
            "needs_review": run["needs_review"],
            "error": run.get("error"),
        }

    def _trim(self) -> None:
        """Bỏ bớt hàng đợi cũ đã xong cho bộ nhớ không phình mãi."""
        finished = [j for j in self._jobs.values() if not self._active(j)]
        for job in finished[: max(0, len(finished) - self._max_kept)]:
            del self._jobs[job["id"]]
            del self._alerts[job["id"]]

    @staticmethod
    def _active(job: dict) -> bool:
        return any(it["status"] in (WAITING, RUNNING) for it in job["items"])

    def _view(self, job: dict) -> dict:
        items = [dict(it) for it in job["items"]]
        counts = {s: sum(it["status"] == s for it in items) for s in STATUSES}
        active = counts[WAITING] + counts[RUNNING] > 0
        finished = [it["finished_at"] for it in items if it["finished_at"]]
        return {
            "id": job["id"],
            "source": job["source"],
            "created_at": job["created_at"],
            "finished_at": None if active or not finished else max(finished),
            "active": active,
            "counts": counts,
            "items": items,
        }
