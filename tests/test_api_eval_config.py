"""Màn Đánh giá (GET /evaluation) và Cài đặt (GET /config, POST /config/check)."""

import json
import os
import uuid

import pytest
from fastapi.testclient import TestClient

from tests.fakes import FakeLLM
from tracewise import pipeline, srs, store
from tracewise.api import create_app
from tracewise.settings import load_settings

S = load_settings()
LAB = {a["id"]: a for a in srs.load_alerts()}


@pytest.fixture
def api(db):
    fake = FakeLLM()
    app = create_app(
        lambda: pipeline.load_services(S, conn=db, transport=fake.transport())
    )
    with TestClient(app) as client:
        yield client, app


def save_batch(app, alert_ids, with_rule=True):
    """Chạy như scripts/run_all.py: phân tích rồi lưu với config.batch, trả tên lượt."""
    batch = f"t_{uuid.uuid4().hex[:8]}"
    svc = app.state.svc
    for a in alert_ids:
        run = pipeline.analyze(LAB[a], svc, with_rule=with_rule)
        run["config"]["batch"] = batch
        store.save_run(svc.conn, run)
    return batch


def test_evaluation_scores_a_saved_batch(api):
    client, app = api
    batch = save_batch(app, ["LAB-0029", "LAB-0031", "LAB-0035"])
    body = client.get("/evaluation", params={"batch": batch}).json()
    assert body["batch"] == batch and body["labels"] == "v2"
    assert body["summary"]["so_lan_chay"] == 3 and len(body["rows"]) == 3
    assert (
        body["summary"]["n_du_can_cu"] == 2 and body["summary"]["n_he_thong"] == 1
    )  # LAB-0031: hệ thống
    assert [r["alert_id"] for r in body["injection"]] == ["LAB-0035"]
    assert body["out_of_table"]["runs"] == 3 and body["out_of_table"]["after"] == 0
    accept = {a["ma"]: a["trang_thai"] for a in body["acceptance"]}
    assert accept["SRS 4.1-4"] == "dat"  # api.example.com bị từ chối
    assert len(body["summary"]["co_ma_dung_ktc"]) == 2  # khoảng tin cậy [thấp, cao]
    json.dumps(body)  # không có NaN


def test_labels_v1_and_v2_differ_on_teacher_decisions(api):
    client, app = api
    batch = save_batch(app, ["LAB-0005", "LAB-0029"])
    v1 = client.get("/evaluation", params={"batch": batch, "labels": "v1"}).json()[
        "summary"
    ]
    v2 = client.get("/evaluation", params={"batch": batch, "labels": "v2"}).json()[
        "summary"
    ]
    assert (
        v1["n_du_can_cu"] == 2 and v2["n_du_can_cu"] == 1
    )  # thầy đổi LAB-0005 thành chưa đủ căn cứ


def test_batches_list_and_errors(api):
    client, app = api
    batch = save_batch(app, ["LAB-0029"])
    row = next(
        b for b in client.get("/evaluation/batches").json() if b["batch"] == batch
    )
    assert row["runs"] == 1 and row["alerts"] == 1
    assert client.get("/evaluation", params={"batch": "khong_co"}).status_code == 404
    assert (
        client.get("/evaluation", params={"batch": batch, "labels": "v3"}).status_code
        == 422
    )


def test_config_shows_settings_without_secrets(api):
    client, _ = api
    r = client.get("/config")
    body = r.json()
    assert (
        body["llm"]["model"] == S.llm.model
        and body["llm"]["base_url"] == S.llm.base_url
    )
    assert (
        "localhost" in body["allowlist"]
        and body["allowlist_file"] == "data/srs/allowlist_llm.yaml"
    )
    assert len(body["prompt"]["sha"]) == 12 and body["prompt"]["text"]
    assert body["attack"]["whitelist"] == 24 and body["db"]["dsn_env"] == "M3_PG_DSN"
    password = os.environ.get("POSTGRES_PASSWORD") or ""
    dsn = os.environ.get("M3_PG_DSN", "")
    secret = (
        dsn.split(":")[2].split("@")[0]
        if dsn.count(":") >= 2 and "@" in dsn
        else password
    )
    assert not secret or secret not in r.text  # mật khẩu không bao giờ lộ ra


@pytest.mark.parametrize(
    "url, allowed",
    [
        ("http://localhost:11434/v1", True),
        ("127.0.0.1:11434", True),
        ("https://api.example.com/v1", False),
        ("http://localhost.evil.com/v1", False),
        ("http://user:pw@localhost:11434/v1", False),
    ],
)
def test_config_check_uses_the_allowlist(api, url, allowed):
    client, _ = api
    body = client.post(
        "/config/check", json={"base_url": url, "model": S.llm.model}
    ).json()
    assert body["allowed"] is allowed
    assert body["model_matches"] is True


def test_config_check_compares_with_running_address(api):
    client, _ = api
    body = client.post("/config/check", json={"base_url": S.llm.base_url}).json()
    assert (
        body["same_as_running"] is True and body["model_matches"] is False
    )  # chưa nhập tên bản
    assert client.post("/config/check", json={"base_url": ""}).status_code == 422
