"""Hàng đợi phân tích chạy nền (POST /jobs): rời trang hay tải lại trang không làm mất phiên phân tích."""

import threading
import time

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from tests.fakes import FakeLLM, core_settings
from tracewise import pipeline
from tracewise.api import create_app
from tracewise.api.jobs import JobQueue
from tracewise.settings import load_settings

S = core_settings(load_settings())


def wait_until(check, timeout=20.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        value = check()
        if value:
            return value
        time.sleep(0.02)
    raise AssertionError("hết giờ chờ hàng đợi")


def alert(i):
    return {"id": f"T-{i}", "agent": {"name": "lab-web01"}}


# ---------- JobQueue, không cần database ----------


def test_runs_items_in_order_and_records_results():
    seen = []

    def analyze(a):
        seen.append(a["id"])
        return {"id": len(seen), "status": "ok", "needs_review": a["id"] == "T-1"}

    q = JobQueue(analyze)
    q.start()
    job = q.submit([alert(0), alert(1)], "upload")
    assert job["active"] and job["counts"]["waiting"] + job["counts"]["running"] == 2
    done = wait_until(lambda: (j := q.get(job["id"])) and not j["active"] and j)
    q.stop()
    assert seen == ["T-0", "T-1"]
    assert [it["status"] for it in done["items"]] == ["done", "done"]
    assert [it["run_id"] for it in done["items"]] == [1, 2]
    assert done["items"][1]["needs_review"] is True
    assert done["finished_at"] is not None
    assert "_alert" not in done["items"][0] and "agent" not in done["items"][0]


def test_llm_error_keeps_saved_run_id_and_worker_keeps_going():
    def analyze(a):
        if a["id"] == "T-0":
            raise HTTPException(502, {"run_id": 7, "error": "LLMError: 404"})
        if a["id"] == "T-1":
            raise RuntimeError("database mất kết nối")
        return {"id": 8, "status": "ok", "needs_review": False}

    q = JobQueue(analyze)
    q.start()
    job = q.submit([alert(0), alert(1), alert(2)], "upload")
    done = wait_until(lambda: (j := q.get(job["id"])) and not j["active"] and j)
    q.stop()
    first, second, third = done["items"]
    assert (first["status"], first["run_id"], first["run_status"]) == (
        "error",
        7,
        "error",
    )
    assert "LLMError" in first["error"]
    assert second["status"] == "error" and "RuntimeError" in second["error"]
    assert (third["status"], third["run_id"]) == ("done", 8)


def test_cancel_drops_waiting_items_but_lets_running_one_finish():
    gate = threading.Event()
    started = threading.Event()

    def analyze(a):
        started.set()
        gate.wait(5)
        return {"id": 1, "status": "ok", "needs_review": False}

    q = JobQueue(analyze)
    q.start()
    job = q.submit([alert(0), alert(1), alert(2)], "upload")
    assert started.wait(5)
    cancelled = q.cancel(job["id"])
    assert [it["status"] for it in cancelled["items"]] == [
        "running",
        "cancelled",
        "cancelled",
    ]
    assert cancelled["active"] is True
    gate.set()
    done = wait_until(lambda: (j := q.get(job["id"])) and not j["active"] and j)
    q.stop()
    assert done["counts"] == {
        "waiting": 0,
        "running": 0,
        "done": 1,
        "error": 0,
        "cancelled": 2,
    }
    assert q.cancel("khong-co") is None and q.get("khong-co") is None


def test_cancel_one_waiting_item_keeps_the_others():
    seen = []
    q = JobQueue(
        lambda a: (
            seen.append(a["id"]) or {"id": 1, "status": "ok", "needs_review": False}
        )
    )
    job = q.submit(
        [alert(0), alert(1), alert(2), alert(3)], "lab"
    )  # chưa start: cả 4 đang chờ
    view, dropped = q.cancel_item(job["id"], 2)
    assert dropped and view["items"][2]["status"] == "cancelled"
    assert q.cancel_item(job["id"], 2) == (
        q.get(job["id"]),
        False,
    )  # bỏ lần hai: không còn chờ
    assert q.cancel_item(job["id"], 9) == (None, False)
    assert q.cancel_item("khong-co", 0) == (None, False)
    q.start()
    done = wait_until(lambda: (j := q.get(job["id"])) and not j["active"] and j)
    q.stop()
    assert seen == [
        "T-0",
        "T-1",
        "T-3",
    ]  # T-2 không chạy, các cảnh báo còn lại giữ đúng thứ tự
    assert [it["status"] for it in done["items"]] == [
        "done",
        "done",
        "cancelled",
        "done",
    ]
    assert q.cancel_item(job["id"], 0)[1] is False  # đã chạy xong: không bỏ được


def test_jobs_are_fifo_across_submissions_and_newest_listed_first():
    seen = []
    q = JobQueue(
        lambda a: (
            seen.append(a["id"]) or {"id": 1, "status": "ok", "needs_review": False}
        )
    )
    a = q.submit([alert(0)], "lab")  # chưa start: cả hai đều đang chờ
    b = q.submit([alert(1)], "lab")
    assert [j["id"] for j in q.all()] == [b["id"], a["id"]]
    q.start()
    wait_until(lambda: not any(j["active"] for j in q.all()))
    q.stop()
    assert seen == ["T-0", "T-1"]


def test_only_recent_finished_jobs_are_kept():
    q = JobQueue(lambda a: {"id": 1, "status": "ok", "needs_review": False}, max_kept=2)
    q.start()
    for i in range(4):
        job = q.submit([alert(i)], "upload")
        wait_until(lambda: not q.get(job["id"])["active"])
    q.submit([alert(9)], "upload")  # lần thêm này dọn bớt hàng đợi cũ
    q.stop()
    assert len(q.all()) == 3  # 2 hàng đợi xong gần nhất + 1 hàng đợi đang chạy


# ---------- qua API, pipeline thật với LLM giả ----------


@pytest.fixture
def api(db):
    fake = FakeLLM()
    app = create_app(
        lambda: pipeline.load_services(S, conn=db, transport=fake.transport())
    )
    with TestClient(app) as client:
        yield client


def test_lab_job_runs_in_background_and_saves_runs(api):
    r = api.post("/jobs", json={"alert_ids": ["LAB-0001", "LAB-0002"]})
    assert r.status_code == 202
    job = r.json()
    assert job["source"] == "lab" and len(job["items"]) == 2

    def finished():
        j = api.get(f"/jobs/{job['id']}").json()
        return j if not j["active"] else None

    done = wait_until(finished)
    assert [it["status"] for it in done["items"]] == ["done", "done"]
    for item in done["items"]:
        run = api.get(f"/runs/{item['run_id']}")
        assert run.status_code == 200 and run.json()["alert_ref"] == item["alert_ref"]
    assert api.get("/jobs").json()[0]["id"] == job["id"]


def test_uploaded_alert_job(api):
    body = {
        "alerts": [
            {
                "rule": {"id": 5712, "level": 10, "description": "sshd brute force"},
                "agent": {"name": "lab-web01"},
                "full_log": "sshd: Failed password for invalid user test from 10.10.20.17",
            }
        ]
    }
    job = api.post("/jobs", json=body).json()
    assert job["source"] == "upload" and job["items"][0]["alert_ref"].startswith("UP-")
    done = wait_until(
        lambda: (j := api.get(f"/jobs/{job['id']}").json()) and not j["active"] and j
    )
    assert done["items"][0]["status"] == "done"


@pytest.mark.parametrize(
    "body, code",
    [
        ({}, 422),
        ({"alert_ids": [], "alerts": []}, 422),
        ({"alert_ids": ["LAB-0001"], "alerts": [{"x": 1}]}, 422),
        ({"alert_ids": ["LAB-0001"] * 101}, 422),
        ({"alert_ids": ["LAB-9999"]}, 404),
    ],
)
def test_bad_job_is_rejected(api, body, code):
    assert api.post("/jobs", json=body).status_code == code


def test_unknown_job_is_404(api):
    assert api.get("/jobs/khong-co").status_code == 404
    assert api.post("/jobs/khong-co/cancel").status_code == 404
    assert api.post("/jobs/khong-co/items/0/cancel").status_code == 404


def test_cancel_item_through_api(api):
    job = api.post("/jobs", json={"alert_ids": ["LAB-0001", "LAB-0002"]}).json()
    done = wait_until(
        lambda: (j := api.get(f"/jobs/{job['id']}").json()) and not j["active"] and j
    )
    assert done["items"][0]["status"] == "done"
    assert api.post(f"/jobs/{job['id']}/items/0/cancel").status_code == 409  # đã xong
    assert api.post(f"/jobs/{job['id']}/items/5/cancel").status_code == 404
