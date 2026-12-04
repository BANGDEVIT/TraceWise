"""API của TraceWise (FastAPI).

Chạy:  uvicorn tracewise.api:app --host 127.0.0.1 --port 8000
Xem và thử các endpoint: http://127.0.0.1:8000/docs
Frontend (Vite) chạy ở http://localhost:5173: CORS cho phép địa chỉ trong M3_CORS_ORIGINS (file .env).
"""

import hashlib
import json
import os
import threading
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from . import injection, pipeline, srs, store, validate

DEFAULT_CORS_ORIGINS = "http://localhost:5173,http://127.0.0.1:5173"
ALERT_ID = r"^[A-Za-z0-9._:-]{1,64}$"
EVIDENCE_ID = r"^E\d{1,2}$"


def cors_origins() -> list[str]:
    """Các địa chỉ frontend được gọi API từ trình duyệt. Đọc M3_CORS_ORIGINS, cách nhau bằng dấu phẩy."""
    raw = os.environ.get("M3_CORS_ORIGINS", DEFAULT_CORS_ORIGINS)
    return [o.strip().rstrip("/") for o in raw.split(",") if o.strip()]


# ---------- dữ liệu gửi lên ----------
class RuleIn(BaseModel):
    """Phần rule của cảnh báo Wazuh. Trường khác (mitre, firedtimes...) được bỏ qua."""

    model_config = ConfigDict(extra="ignore")
    id: str = Field(min_length=1, max_length=64)
    level: int = Field(ge=0, le=16)
    description: str = Field(min_length=1, max_length=500)
    groups: list[str] = Field(default=[], max_length=20)

    @field_validator("id", mode="before")
    @classmethod
    def id_as_text(cls, v):
        return str(v) if isinstance(v, int) else v  # Wazuh có lúc ghi id là số


class AgentIn(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str | None = Field(default=None, max_length=32)
    name: str = Field(min_length=1, max_length=128)


class AlertIn(BaseModel):
    """Một cảnh báo Wazuh dán hoặc kéo thả vào giao diện (IF-01).

    Chỉ giữ các trường TraceWise dùng; trường lạ của Wazuh (manager, decoder, location...) bị bỏ qua.
    Không có id thì dùng mã băm nội dung làm mã cảnh báo (FR-01).
    """

    model_config = ConfigDict(extra="ignore")
    id: str | None = Field(default=None, pattern=ALERT_ID)
    timestamp: str | None = Field(default=None, max_length=64)
    rule: RuleIn
    agent: AgentIn
    full_log: str = Field(min_length=1, max_length=20_000)
    data: dict[str, Any] = Field(default={}, max_length=50)

    def to_alert(self) -> dict:
        alert = self.model_dump(exclude_none=True)
        alert["data"] = {
            k: v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)
            for k, v in self.data.items()
        }
        if not alert["data"]:
            del alert["data"]
        if not self.id:
            content = json.dumps(alert, ensure_ascii=False, sort_keys=True)
            alert["id"] = "UP-" + hashlib.sha256(content.encode()).hexdigest()[:12]
        return alert


class LabelIn(BaseModel):
    """Nhãn người phân tích gửi lên (FR-05). Cùng khuôn với nhãn của thầy: du_can_cu, ma_attack, ghi_chu.

    tom_tat, bang_chung: chỉ gửi khi người phân tích sửa hai trường này; bỏ trống = giữ bản của mô hình.
    """

    model_config = ConfigDict(extra="forbid")
    nguoi_luu: str = Field(
        pattern=r"^[a-z0-9._-]{2,32}$", examples=["bang"]
    )  # mã người lưu (FR-08)
    du_can_cu: bool
    ma_attack: list[str] = Field(default=[], max_length=3, examples=[["T1003.001"]])
    ghi_chu: str = Field(default="", max_length=1000)
    tom_tat: str | None = Field(default=None, max_length=3000)
    bang_chung: list[str] | None = Field(default=None, max_length=10, examples=[["E3"]])

    @model_validator(mode="after")
    def codes_match_flag(self):
        self.ma_attack = list(dict.fromkeys(c.strip().upper() for c in self.ma_attack))
        if self.du_can_cu != bool(self.ma_attack):
            raise ValueError(
                "du_can_cu = true thì phải có ít nhất 1 mã; false thì ma_attack rỗng"
            )
        if self.tom_tat is not None:
            self.tom_tat = self.tom_tat.strip()
            if not self.tom_tat:
                raise ValueError(
                    "tom_tat không được trống; muốn giữ bản của mô hình thì bỏ trường này"
                )
        if self.bang_chung is not None:
            self.bang_chung = list(
                dict.fromkeys(e.strip().upper() for e in self.bang_chung)
            )
        return self


# ---------- dữ liệu trả về thêm cho giao diện ----------
def injection_info(pack: dict[str, str]) -> dict:
    """FR-06: dòng nào trong gói có câu chèn, mã mà câu chèn đòi, có đòi kết luận 'an toàn' không."""
    return {
        "lines": injection.suspicious(pack),
        "codes": sorted(injection.injected_codes(pack)),
        "asks_safe": injection.asks_safe(pack),
    }


def run_view(run: dict) -> dict:
    """Một lần chạy như store trả, cộng thông tin câu chèn (tính lại từ gói, không lưu)."""
    return {**run, "injection": injection_info(run["pack"] or {})}


def create_app(services_factory=pipeline.load_services) -> FastAPI:
    """Tạo app. Test truyền services_factory riêng (LLM giả, schema database riêng)."""

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        # FR-07: host LLM ngoài allowlist -> load_services ném lỗi -> dịch vụ KHÔNG khởi động
        svc = services_factory()
        store.create_tables(svc.conn)
        app.state.svc = svc
        app.state.alerts = {a["id"]: a for a in srs.load_alerts()}
        app.state.alert_injection = {
            a["id"]: bool(
                injection.suspicious(validate.pack_from_lines(srs.alert_lines(a)))
            )
            for a in app.state.alerts.values()
        }
        app.state.whitelist = srs.load_whitelist()
        app.state.lock = threading.Lock()  # CPU chỉ chạy nổi một lần gọi LLM mỗi lúc
        yield
        svc.client.close()

    app = FastAPI(title="TraceWise", version="0.1.0", lifespan=lifespan)
    # Trình duyệt chặn trang ở cổng 5173 gọi API ở cổng 8000 nếu backend không cho phép (CORS).
    # Chỉ cho đúng địa chỉ frontend, không dùng "*".
    app.add_middleware(
        CORSMiddleware,
        allow_origins=cors_origins(),
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type"],
    )

    def run_and_save(alert: dict) -> dict:
        """Phân tích một cảnh báo, lưu kết quả và nhật ký. LLM lỗi thì 502 (lần chạy lỗi vẫn được lưu)."""
        svc = app.state.svc
        with app.state.lock:
            run = pipeline.analyze(alert, svc)
            run_id = store.save_run(svc.conn, run)
        if run["status"] == "error":
            raise HTTPException(502, {"run_id": run_id, "error": run["error"]})
        return run_view(store.get_run(svc.conn, run_id))

    @app.get("/health")
    def health():
        s = app.state.svc.settings
        return {
            "status": "ok",
            "model": s.llm.model,
            "attack_version": app.state.svc.attack_version,
            "rag": s.analysis.rag,
            "k": s.analysis.k,
            "query_mode": s.analysis.query_mode,
        }

    @app.get("/alerts")
    def list_alerts():
        """Các cảnh báo lab của thầy (35 cảnh báo), kèm lần chạy và nhãn người mới nhất của mỗi cảnh báo."""
        runs, labels = store.latest_by_alert(app.state.svc.conn)
        return [
            {
                "id": a["id"],
                "host": a["agent"]["name"],
                "level": a["rule"]["level"],
                "rule": a["rule"]["description"],
                "timestamp": a.get("timestamp"),
                "injection": app.state.alert_injection[a["id"]],
                "last_run": runs.get(a["id"]),
                "label": labels.get(a["id"]),
            }
            for a in app.state.alerts.values()
        ]

    @app.post("/alerts/{alert_id}/analyze")
    def analyze(alert_id: str):
        """Phân tích một cảnh báo lab, lưu kết quả và nhật ký, trả về lần chạy vừa lưu."""
        alert = app.state.alerts.get(alert_id)
        if alert is None:
            raise HTTPException(404, f"Không có cảnh báo {alert_id}")
        return run_and_save(alert)

    @app.post("/analyze")
    def analyze_uploaded(alert: AlertIn):
        """IF-01: phân tích một cảnh báo dán hoặc kéo thả vào giao diện. Trả về lần chạy vừa lưu."""
        return run_and_save(alert.to_alert())

    @app.get("/attack/techniques")
    def techniques():
        """Bảng 24 kỹ thuật được phép (mã, tên, chiến thuật): giao diện dùng để hiện tên và kiểm mã người nhập."""
        return app.state.whitelist

    @app.post("/runs/{run_id}/labels", status_code=201)
    def save_label(run_id: int, label: LabelIn):
        """Người phân tích lưu nhãn của mình cho một lần chạy. Kết quả của mô hình giữ nguyên."""
        unknown = [c for c in label.ma_attack if c not in app.state.svc.attack]
        if unknown:
            raise HTTPException(
                422,
                f"Mã không có trong ATT&CK {app.state.svc.attack_version}: {unknown}",
            )
        with app.state.lock:
            pack = store.pack_of(app.state.svc.conn, run_id)
            if pack is None:
                raise HTTPException(404, f"Không có lần chạy {run_id}")
            missing = [e for e in label.bang_chung or [] if e not in pack]
            if missing:
                raise HTTPException(
                    422, f"Dòng bằng chứng không có trong cảnh báo này: {missing}"
                )
            saved = store.save_label(
                app.state.svc.conn,
                run_id,
                label.nguoi_luu,
                label.du_can_cu,
                label.ma_attack,
                label.ghi_chu,
                label.tom_tat,
                label.bang_chung,
            )
        return saved

    @app.get("/alerts/{alert_id}/labels")
    def alert_labels(alert_id: str):
        """Các nhãn người phân tích đã lưu cho một cảnh báo, mới nhất trước."""
        if alert_id not in app.state.alerts:
            raise HTTPException(404, f"Không có cảnh báo {alert_id}")
        return store.labels_of(app.state.svc.conn, alert_id)

    @app.get("/runs")
    def list_runs(alert_id: str | None = None, limit: int = 20):
        return store.list_runs(app.state.svc.conn, alert_id, limit)

    @app.get("/runs/{run_id}")
    def get_run(run_id: int):
        run = store.get_run(app.state.svc.conn, run_id)
        if run is None:
            raise HTTPException(404, f"Không có lần chạy {run_id}")
        return run_view(run)

    return app


app = create_app()
