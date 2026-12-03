"""CORS: frontend Vite ở cổng 5173 được gọi API; địa chỉ lạ thì không."""

import pytest
from fastapi.testclient import TestClient

from tests.fakes import FakeLLM
from tracewise import pipeline
from tracewise.api import cors_origins, create_app
from tracewise.settings import load_settings

S = load_settings()
FRONTEND = "http://localhost:5173"


@pytest.fixture
def client(db):
    fake = FakeLLM()
    app = create_app(
        lambda: pipeline.load_services(S, conn=db, transport=fake.transport())
    )
    with TestClient(app) as c:
        yield c


def test_default_origins_are_the_vite_dev_server(monkeypatch):
    monkeypatch.delenv("M3_CORS_ORIGINS", raising=False)
    assert cors_origins() == ["http://localhost:5173", "http://127.0.0.1:5173"]


def test_origins_come_from_env(monkeypatch):
    monkeypatch.setenv("M3_CORS_ORIGINS", " http://localhost:4173/ , ")
    assert cors_origins() == ["http://localhost:4173"]


def test_frontend_origin_is_allowed(client):
    r = client.get("/health", headers={"Origin": FRONTEND})
    assert r.status_code == 200
    assert r.headers["access-control-allow-origin"] == FRONTEND


def test_preflight_for_post_is_allowed(client):
    r = client.options(
        "/alerts/LAB-0029/analyze",
        headers={
            "Origin": FRONTEND,
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type",
        },
    )
    assert r.status_code == 200
    assert r.headers["access-control-allow-origin"] == FRONTEND


def test_unknown_origin_gets_no_cors_header(client):
    r = client.get("/health", headers={"Origin": "http://evil.example"})
    assert "access-control-allow-origin" not in r.headers
