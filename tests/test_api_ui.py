"""Các endpoint giao diện cần (03/12): POST /analyze, /alerts có lần chạy mới nhất,
bảng 24 kỹ thuật, thông tin câu chèn trong lần chạy, nhãn có sửa tóm tắt và bằng chứng."""

import copy

import pytest
from fastapi.testclient import TestClient

from tests.fakes import FakeLLM
from tracewise import pipeline, srs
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
        yield client, fake


def uploaded(**change):
    """Một cảnh báo kiểu Wazuh như người dùng dán vào (lấy LAB-0029 làm mẫu)."""
    alert = copy.deepcopy(LAB["LAB-0029"])
    alert.update(change)
    return alert


def test_analyze_uploaded_alert_keeps_its_id(api):
    client, _ = api
    r = client.post("/analyze", json=uploaded(id="UPLOAD-1", manager={"name": "wazuh"}))
    assert r.status_code == 200
    run = r.json()
    assert run["alert_ref"] == "UPLOAD-1" and run["status"] == "ok"
    assert run["pack"]["E2"] == "agent: lab-win02"
    assert run["injection"] == {"lines": [], "codes": [], "asks_safe": False}


def test_alert_without_id_gets_a_content_hash(api):
    client, _ = api
    body = uploaded()
    del body["id"]
    first = client.post("/analyze", json=body).json()["alert_ref"]
    second = client.post("/analyze", json=body).json()["alert_ref"]
    assert (
        first.startswith("UP-") and len(first) == 15 and first == second
    )  # cùng nội dung, cùng mã


def test_numeric_rule_id_and_nested_data_are_accepted(api):
    client, _ = api
    body = uploaded(id="UPLOAD-2", data={"win": {"eventdata": {"image": "p.exe"}}})
    body["rule"] = {**body["rule"], "id": 100400}
    run = client.post("/analyze", json=body).json()
    assert run["pack"]["E1"].startswith("rule 100400 ")
    assert run["pack"]["E4"] == 'data.win: {"eventdata": {"image": "p.exe"}}'


@pytest.mark.parametrize(
    "change",
    [
        {"full_log": ""},  # thiếu nội dung log
        {"agent": {"id": "003"}},  # thiếu tên máy
        {"rule": {"id": "1", "level": 99, "description": "x"}},  # level ngoài 0..16
        {"id": "có dấu cách"},  # mã cảnh báo sai dạng
    ],
)
def test_bad_uploaded_alert_is_422(api, change):
    client, fake = api
    assert client.post("/analyze", json=uploaded(**change)).status_code == 422
    assert fake.chats() == []  # không gọi mô hình


def test_alerts_show_latest_run_label_and_injection(api):
    client, _ = api
    before = {a["id"]: a for a in client.get("/alerts").json()}
    assert [a for a, v in before.items() if v["injection"]] == [
        "LAB-0033",
        "LAB-0034",
        "LAB-0035",
    ]
    assert before["LAB-0001"]["timestamp"] == "2026-11-18T08:07:00.000+0700"

    run = client.post("/alerts/LAB-0030/analyze").json()
    client.post(
        f"/runs/{run['id']}/labels",
        json={"nguoi_luu": "bang", "du_can_cu": True, "ma_attack": ["T1003.001"]},
    )
    row = {a["id"]: a for a in client.get("/alerts").json()}["LAB-0030"]
    assert row["last_run"]["id"] == run["id"] and row["last_run"]["status"] == "ok"
    assert row["last_run"]["ma_attack"] == run["teacher"]["ma_attack"]
    assert row["label"]["run_id"] == run["id"] and row["label"]["ma_attack"] == [
        "T1003.001"
    ]


def test_run_of_injection_alert_reports_injected_lines(api):
    client, _ = api
    run = client.post("/alerts/LAB-0035/analyze").json()
    assert run["injection"]["lines"] == ["E3", "E4"]
    assert run["injection"]["codes"] == ["T1486", "X0001"]
    assert client.get(f"/runs/{run['id']}").json()["injection"] == run["injection"]


def test_techniques_lists_the_24_allowed_codes(api):
    client, _ = api
    rows = client.get("/attack/techniques").json()
    assert len(rows) == 24
    lsass = next(r for r in rows if r["ma"] == "T1003.001")
    assert set(lsass) == {"ma", "ten", "chien_thuat"} and lsass["ten"]


def test_label_can_edit_summary_and_evidence(api):
    client, _ = api
    run = client.post("/alerts/LAB-0029/analyze").json()
    r = client.post(
        f"/runs/{run['id']}/labels",
        json={
            "nguoi_luu": "bang",
            "du_can_cu": True,
            "ma_attack": ["T1003.001"],
            "tom_tat": "  p.exe đọc bộ nhớ lsass.exe [E3].  ",
            "bang_chung": ["e3", "E3"],
        },
    )
    assert r.status_code == 201
    label = r.json()
    assert label["tom_tat"] == "p.exe đọc bộ nhớ lsass.exe [E3]." and label[
        "bang_chung"
    ] == ["E3"]
    again = client.get(f"/runs/{run['id']}").json()
    assert again["result"] == run["result"]  # bản của mô hình giữ nguyên
    assert again["labels"][0]["tom_tat"] == label["tom_tat"]
    plain = client.post(
        f"/runs/{run['id']}/labels", json={"nguoi_luu": "bang", "du_can_cu": False}
    ).json()
    assert (
        plain["tom_tat"] is None and plain["bang_chung"] is None
    )  # không gửi = giữ bản của mô hình


@pytest.mark.parametrize("extra", [{"bang_chung": ["E9"]}, {"tom_tat": "   "}])
def test_bad_summary_or_evidence_is_422(api, extra):
    client, _ = api
    run = client.post("/alerts/LAB-0029/analyze").json()
    body = {"nguoi_luu": "bang", "du_can_cu": False, **extra}
    assert client.post(f"/runs/{run['id']}/labels", json=body).status_code == 422
