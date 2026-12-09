"""API của TraceWise (FastAPI).

Chạy:  uvicorn tracewise.api:app --host 127.0.0.1 --port 8000
Xem và thử các endpoint: http://127.0.0.1:8000/docs
Frontend (Vite) chạy ở http://localhost:5173: CORS cho phép địa chỉ trong M3_CORS_ORIGINS (file .env).

Các file:
    factory.py   create_app: khởi động dịch vụ, CORS, gắn các nhóm endpoint
    schemas.py   khuôn dữ liệu gửi lên (AlertIn, LabelIn, AddressIn)
    views.py     dữ liệu trả về thêm cho giao diện (thông tin câu chèn, thẻ cần người xem)
    routes/      các endpoint, mỗi nhóm một file
Thêm endpoint: viết hàm trong file nhóm phù hợp ở routes/ (hoặc file mới, rồi thêm router vào
routes/__init__.py), viết test trong tests/test_api*.py, ghi lại bản chụp openapi.
"""

from .factory import cors_origins, create_app

__all__ = ["app", "cors_origins", "create_app"]

app = create_app()
