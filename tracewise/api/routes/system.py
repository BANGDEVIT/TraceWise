"""Thông tin hệ thống: tình trạng dịch vụ, bảng kỹ thuật được phép, màn Cài đặt (IF-04, FR-07)."""

from fastapi import APIRouter, Request

from ... import report
from ..schemas import AddressIn

router = APIRouter()


@router.get("/health")
def health(request: Request):
    svc = request.app.state.svc
    s = svc.settings
    return {
        "status": "ok",
        "model": s.llm.model,
        "attack_version": svc.attack_version,
        "rag": s.analysis.rag,
        "k": s.analysis.k,
        "query_mode": s.analysis.query_mode,
    }


@router.get("/attack/techniques")
def techniques(request: Request):
    """Bảng 24 kỹ thuật được phép (mã, tên, chiến thuật): giao diện dùng để hiện tên và kiểm mã người nhập."""
    return request.app.state.whitelist


@router.get("/config")
def config(request: Request):
    """IF-04: cấu hình đang chạy (đọc từ config/m3.yaml lúc khởi động). Không có mật khẩu."""
    state = request.app.state
    svc = state.svc
    return report.config_view(
        svc.settings, svc.attack_version, len(state.whitelist), svc.conn
    )


@router.post("/config/check")
def config_check(address: AddressIn, request: Request):
    """IF-04, FR-07: thử một địa chỉ mô hình có được phép không. Chỉ kiểm, không lưu, không gọi tới."""
    return report.check_address(
        address.base_url, address.model, request.app.state.svc.settings
    )
