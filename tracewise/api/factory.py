"""Tạo app FastAPI: khởi động dịch vụ và hàng đợi chạy nền (lifespan), CORS, gắn các nhóm endpoint trong routes/."""

import os
import threading
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from .. import injection, pipeline, rules, srs, store
from .jobs import JobQueue
from .routes import ROUTERS
from .routes.alerts import run_and_save

DEFAULT_CORS_ORIGINS = "http://localhost:5173,http://127.0.0.1:5173"


def cors_origins() -> list[str]:
    """Các địa chỉ frontend được gọi API từ trình duyệt. Đọc M3_CORS_ORIGINS, cách nhau bằng dấu phẩy."""
    raw = os.environ.get("M3_CORS_ORIGINS", DEFAULT_CORS_ORIGINS)
    return [o.strip().rstrip("/") for o in raw.split(",") if o.strip()]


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
                injection.suspicious(rules.pack_from_lines(srs.alert_lines(a)))
            )
            for a in app.state.alerts.values()
        }
        app.state.whitelist = srs.load_whitelist()
        app.state.lock = threading.Lock()  # CPU chỉ chạy nổi một lần gọi LLM mỗi lúc
        # Ghi có giao dịch (lưu lần chạy, lưu nhãn) dùng chung MỘT kết nối: mỗi lúc một giao dịch.
        # Tách khỏi khoá LLM để lưu nhãn không phải chờ một lần phân tích 40 giây đang chạy.
        app.state.write_lock = threading.Lock()
        # Hàng đợi chạy nền: giao diện gửi cảnh báo rồi đi trang khác / tải lại trang vẫn không mất phiên
        app.state.jobs = JobQueue(lambda alert: run_and_save(app.state, alert))
        app.state.jobs.start()
        yield
        app.state.jobs.stop()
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
    for router in ROUTERS:
        app.include_router(router)
    return app
