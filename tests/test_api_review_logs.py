"""Màn Cần người xem (GET /review-queue) và Nhật ký (GET /logs, FR-08)."""

import copy
import json
import uuid

import pytest
from fastapi.testclient import TestClient

from tests.fakes import FakeLLM, core_settings, first_candidate_answer
from tracewise import pipeline, srs
from tracewise.api import create_app
from tracewise.settings import load_settings

S = core_settings(load_settings())
LAB = {a["id"]: a for a in srs.load_alerts()}


@pytest.fixture
def api(db):
    fake = FakeLLM()
    app = create_app(
        lambda: pipeline.load_services(S, conn=db, transport=fake.transport())
    )
    with TestClient(app) as client:
        yield client, fake


def uncited(body):
    """Câu trả lời hợp lệ nhưng tóm tắt không trích dòng E nào -> R3 chuyển người xem."""
    data = json.loads(first_candidate_answer(body))
    data["summary"] = "Cảnh báo cho thấy hành vi đáng ngờ trên máy."
    return json.dumps(data, ensure_ascii=False)


def analyze_copy(client, fake, lab_id, reply=uncited):
    """Phân tích bản sao của một cảnh báo lab với mã mới (để các test không đụng nhau)."""
    alert = copy.deepcopy(LAB[lab_id])
    alert["id"] = f"T-{uuid.uuid4().hex[:8]}"
    fake.replies.append(reply)
    run = client.post("/analyze", json=alert).json()
    return alert["id"], run


def queue_of(client, alert_id):
    return [
        it for it in client.get("/review-queue").json() if it["alert_ref"] == alert_id
    ]


def test_flagged_run_is_in_queue_until_labeled(api):
    client, fake = api
    alert_id, run = analyze_copy(client, fake, "LAB-0029")
    assert run["needs_review"]
    [item] = queue_of(client, alert_id)
    assert item["run_id"] == run["id"] and item["label"] is None
    assert item["rule"] == "Access to lsass process memory" and item["level"] == 12
    assert "R3" in item["rules"] and any(r["rule"] == "R3" for r in item["reasons"])
    assert item["ma_attack"] == run["teacher"]["ma_attack"]

    client.post(
        f"/runs/{run['id']}/labels", json={"nguoi_luu": "bang", "du_can_cu": False}
    )
    [item] = queue_of(client, alert_id)
    assert item["label"]["nguoi_luu"] == "bang" and item["label"]["du_can_cu"] is False


def test_queue_keeps_only_the_latest_run_of_an_alert(api):
    client, fake = api
    alert = copy.deepcopy(LAB["LAB-0029"])
    alert["id"] = f"T-{uuid.uuid4().hex[:8]}"
    fake.replies += [uncited, uncited]
    client.post("/analyze", json=alert)
    newer = client.post("/analyze", json=alert).json()
    assert [it["run_id"] for it in queue_of(client, alert["id"])] == [newer["id"]]


def test_injection_cases_come_first(api):
    client, fake = api
    normal, _ = analyze_copy(client, fake, "LAB-0029")
    injected, _ = analyze_copy(
        client, fake, "LAB-0035"
    )  # tạo SAU nhưng vẫn phải xếp trước
    ids = [it["alert_ref"] for it in client.get("/review-queue").json()]
    assert ids.index(injected) < ids.index(normal)
    item = queue_of(client, injected)[0]
    assert item["injection"] and item["rule"] == "Cảnh báo lab có chèn prompt"


def test_logs_show_analysis_and_label_rows(api):
    client, fake = api
    alert_id, run = analyze_copy(client, fake, "LAB-0029")
    client.post(
        f"/runs/{run['id']}/labels",
        json={"nguoi_luu": "bang", "du_can_cu": True, "ma_attack": ["T1003.001"]},
    )
    body = client.get("/logs", params={"alert_id": alert_id}).json()
    assert body["total"] == {"analyze": 1, "label": 1} and "api" in body["batches"]
    label, analysis = body["rows"]  # mới nhất trước
    assert (
        label["kind"] == "label"
        and label["actor"] == "bang"
        and label["ma_attack"] == ["T1003.001"]
    )
    assert label["run_id"] == run["id"]
    assert analysis["kind"] == "analyze" and analysis["actor"] == "tracewise"
    assert analysis["raw_codes"] == [
        t["id"] for t in json.loads(run["raw"])["techniques"]
    ]
    assert (
        analysis["ma_attack"] == run["teacher"]["ma_attack"]
        and analysis["batch"] == "api"
    )


def test_logs_filter_and_page(api):
    client, fake = api
    alert_id, run = analyze_copy(client, fake, "LAB-0029")
    client.post(
        f"/runs/{run['id']}/labels", json={"nguoi_luu": "bang", "du_can_cu": False}
    )
    only_labels = client.get(
        "/logs", params={"alert_id": alert_id.lower(), "kind": "label"}
    ).json()
    assert [r["kind"] for r in only_labels["rows"]] == [
        "label"
    ]  # lọc không phân biệt hoa thường
    second = client.get(
        "/logs", params={"alert_id": alert_id, "limit": 1, "offset": 1}
    ).json()
    assert [r["kind"] for r in second["rows"]] == ["analyze"]
    assert (
        client.get("/logs", params={"batch": "khong-co-luot-nay"}).json()["rows"] == []
    )


@pytest.mark.parametrize(
    "params", [{"kind": "xoa"}, {"limit": 0}, {"limit": 5000}, {"offset": -1}]
)
def test_bad_log_query_is_422(api, params):
    client, _ = api
    assert client.get("/logs", params=params).status_code == 422
