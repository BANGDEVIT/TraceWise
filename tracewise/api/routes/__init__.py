"""Các nhóm endpoint, mỗi nhóm một file (một APIRouter). factory.py gắn tất cả vào app.

system.py      /health, /attack/techniques, /config, /config/check
alerts.py      /alerts, /alerts/{id}/analyze, /analyze, /alerts/{id}/labels
runs.py        /runs, /runs/{id}, /runs/{id}/labels
review.py      /review-queue, /logs
evaluation.py  /evaluation/batches, /evaluation
jobs.py        /jobs, /jobs/{id}, /jobs/{id}/cancel, /jobs/{id}/items/{index}/cancel (hàng đợi chạy nền)
"""

from . import alerts, evaluation, jobs, review, runs, system

ROUTERS = [
    system.router,
    alerts.router,
    runs.router,
    review.router,
    evaluation.router,
    jobs.router,
]
