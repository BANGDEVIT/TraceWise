"""Test hợp đồng: chụp lại hành vi hiện tại để tái cấu trúc không làm đổi gì.

Năm bản chụp trong tests/snapshots/:
- openapi:      mọi endpoint, tham số, khuôn dữ liệu vào ra của API
- db_schema:    bảng, cột, kiểu, ràng buộc, chỉ mục sau khi tạo bảng
- pipeline:     pipeline.analyze() với LLM giả trên 35 cảnh báo + 3 ca chèn không có dòng rule
- rules_replay: chạy lại các luật hậu kiểm trên mọi đầu ra THẬT của Qwen trong 3 lượt đã commit
- scoring:      evaluate.score() trên các lượt đã lưu, theo nhãn v1 và v2
Đổi hành vi có chủ ý thì ghi lại bản chụp (xem tests/snapshot.py) và nói rõ trong commit.
"""

import json

import pytest

from tests.fakes import FakeLLM, core_settings
from tests.snapshot import assert_snapshot
from tracewise import evaluate, pipeline, rules, srs
from tracewise.api import create_app
from tracewise.attack import load_attack
from tracewise.settings import ROOT, load_settings

S = core_settings(load_settings())
# Chỉ các lượt đã commit, để máy ai có thêm lượt chạy thử riêng cũng ra cùng bản chụp với CI
RUN_BATCHES = ("lab35_a", "lab35_a2", "lab35_b")
RUN_FILES = [ROOT / "results" / "runs" / f"{b}.jsonl" for b in RUN_BATCHES]
HAS_RUNS = all(p.exists() for p in RUN_FILES)
INJ_ALERTS = ["LAB-0033", "LAB-0034", "LAB-0035"]


def load_runs(path):
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def test_openapi_unchanged():
    """Đường dẫn, phương thức, tham số và khuôn JSON của API (không cần database)."""
    app = create_app(lambda: None)  # không chạy lifespan nên không gọi factory
    assert_snapshot("openapi", app.openapi())


def test_db_schema_unchanged(db):
    """Bảng, cột, kiểu dữ liệu, ràng buộc và chỉ mục do rag.create_table + store.create_tables tạo."""
    tables = ("attack_kb", "analysis_run", "analysis_log", "analyst_label")
    columns = db.execute(
        """
        SELECT table_name, column_name, data_type, udt_name, is_nullable,
               regexp_replace(coalesce(column_default, ''), 'tw_api\\.', '', 'g')
        FROM information_schema.columns
        WHERE table_schema = 'tw_api' AND table_name = ANY(%s)
        ORDER BY table_name, ordinal_position""",
        (list(tables),),
    ).fetchall()
    constraints = db.execute(
        """
        SELECT rel.relname, con.contype, pg_get_constraintdef(con.oid)
        FROM pg_constraint con
        JOIN pg_class rel ON rel.oid = con.conrelid
        JOIN pg_namespace ns ON ns.oid = rel.relnamespace
        WHERE ns.nspname = 'tw_api' AND rel.relname = ANY(%s)
        ORDER BY 1, 2, 3""",
        (list(tables),),
    ).fetchall()
    indexes = db.execute(
        """
        SELECT tablename, indexname, replace(indexdef, 'tw_api.', '')
        FROM pg_indexes
        WHERE schemaname = 'tw_api' AND tablename = ANY(%s)
        ORDER BY 1, 2""",
        (list(tables),),
    ).fetchall()
    assert_snapshot(
        "db_schema",
        {
            "columns": [list(r) for r in columns],
            "constraints": [list(r) for r in constraints],
            "indexes": [list(r) for r in indexes],
        },
    )


def stable_run(run: dict) -> dict:
    """Bỏ những gì đổi mỗi lần chạy hoặc mỗi máy: mã yêu cầu, giờ, số giây, thẻ ngẫu nhiên,
    cấu hình đầy đủ (có đường dẫn trên máy), độ giống (số thực, lệch ở chữ số cuối giữa các máy).
    Thứ tự ứng viên vẫn được giữ: khoảng cách nhỏ nhất giữa hai ứng viên liền nhau là ~2e-4."""
    keep = (
        "alert_ref", "host", "status", "needs_review", "error", "raw", "result",
        "teacher", "violations", "pack", "candidates", "prompt_tokens",
        "completion_tokens", "attempts",
    )  # fmt: skip
    out = {k: run[k] for k in keep}
    cfg = run["config"]
    out["config"] = {
        k: cfg[k] for k in sorted(cfg) if k not in ("settings", "llm_model_requested")
    }
    events = []
    for e in run["events"]:
        detail = {k: v for k, v in e["detail"].items() if k not in ("seconds", "tag")}
        if "found" in detail:
            detail["found"] = [f["ma"] for f in detail["found"]]
        events.append({"event": e["event"], "detail": detail})
    out["events"] = events
    return out


def test_pipeline_output_unchanged(db):
    """35 cảnh báo lab + 3 ca chèn không có dòng rule, LLM giả trả lời 'ngoan'."""
    svc = pipeline.load_services(S, conn=db, transport=FakeLLM().transport())
    alerts = srs.load_alerts()
    runs = [stable_run(pipeline.analyze(a, svc)) for a in alerts]
    by_id = {a["id"]: a for a in alerts}
    runs += [
        stable_run(pipeline.analyze(by_id[a], svc, with_rule=False)) for a in INJ_ALERTS
    ]
    assert_snapshot("pipeline", runs)


@pytest.mark.skipif(not HAS_RUNS, reason="thiếu results/runs/lab35_*.jsonl")
def test_rules_replay_unchanged():
    """Các luật hậu kiểm chạy lại trên đầu ra thô THẬT của Qwen đã lưu (không gọi mô hình)."""
    attack, _ = load_attack()
    out = {}
    for path in RUN_FILES:
        for i, run in enumerate(load_runs(path)):
            if run["raw"] is None:
                continue
            ctx = rules.make_context(run["pack"], run["candidates"], attack)
            rep = rules.validate(run["raw"], ctx)
            out[f"{path.stem}#{i:03d} {run['alert_ref']}"] = {
                "with_rule": run["config"].get("with_rule", True),
                "valid": rep["valid"],
                "needs_review": rep["needs_review"],
                "violations": rep["violations"],
                "result": rep["result"],
                "teacher": rules.to_teacher(rep),
            }
    assert_snapshot("rules_replay", out)


@pytest.mark.skipif(not HAS_RUNS, reason="thiếu results/runs/lab35_*.jsonl")
def test_scoring_unchanged():
    """Chỉ số và từng dòng chấm của mỗi lượt đã lưu, theo nhãn v1 và v2 (bootstrap seed cố định)."""
    labels = {
        "v1": srs.load_labels(srs.LABELS_V1),
        "v2": srs.load_labels(srs.LABELS_V2),
    }
    out = {}
    for path in RUN_FILES:
        runs = load_runs(path)
        for name, lab in labels.items():
            rows, summary = evaluate.score(runs, lab)
            out[f"{path.stem}/{name}"] = {"summary": summary, "rows": rows}
    assert_snapshot("scoring", out)
