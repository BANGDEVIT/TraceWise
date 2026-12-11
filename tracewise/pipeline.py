"""Ghép các bước phân tích MỘT cảnh báo: gói bằng chứng → câu truy vấn → ứng viên → prompt → LLM → 10 luật.

Không ghi database ở đây (việc của store.py). analyze() trả về một dict đủ để lưu và hiển thị,
kể cả khi máy chủ LLM lỗi (status "error"), để nhật ký vẫn ghi lại lần thử đó (FR-08).
"""

import re
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone

import httpx

from . import prompts, rag, rules, srs
from .adapter import LLMError, OpenAICompatClient
from .attack import Technique, load_attack
from .pre_analysis import align_summary_eids, prepare_pre_analysis
from .settings import Settings, load_settings

SUMMARY_MAX_TOKENS = 120  # câu tóm tắt cho RAG chỉ 1–2 câu
TAG = re.compile(r"<(alert-[0-9a-f]{6})>")  # tên thẻ ngẫu nhiên trong tin nhắn user


@dataclass
class Services:
    """Những thứ tạo MỘT lần khi khởi động, dùng lại cho mọi cảnh báo."""

    settings: Settings
    client: OpenAICompatClient
    conn: object  # kết nối psycopg
    attack: dict[str, Technique]
    attack_version: str


def check_kb(conn, settings: Settings, attack_version: str) -> None:
    """Dừng sớm, báo rõ, nếu kho attack_kb chưa có hoặc không khớp cấu hình hiện tại."""
    try:
        n, models, versions = conn.execute(
            "SELECT count(*), array_agg(DISTINCT embed_model), array_agg(DISTINCT attack_ver) "
            "FROM attack_kb"
        ).fetchone()
    except Exception as e:  # noqa: BLE001
        raise RuntimeError(
            "Chưa có bảng attack_kb. Chạy: python scripts/setup_db.py"
        ) from e
    if not n:
        raise RuntimeError("Bảng attack_kb rỗng. Chạy: python scripts/setup_db.py")
    base = settings.embed.model.split(":")[0]
    if not any(m.split(":")[0] == base for m in models):
        raise RuntimeError(
            f"attack_kb được embed bằng {models}, cấu hình dùng {settings.embed.model}. "
            "Chạy lại scripts/setup_db.py"
        )
    if versions != [attack_version]:
        raise RuntimeError(
            f"attack_kb là ATT&CK {versions}, file đang nạp là {attack_version}"
        )


def load_services(
    settings: Settings | None = None,
    conn=None,
    transport: httpx.BaseTransport | None = None,
) -> Services:
    """Đọc cấu hình, tạo client (kiểm FR-07), mở database, nạp ATT&CK, kiểm kho kỹ thuật."""
    s = settings or load_settings()
    client = OpenAICompatClient(s.llm, s.embed, s.allowlist_file, transport=transport)
    conn = conn or rag.connect(s.db.dsn)
    attack, version = load_attack(s.attack_stix)
    if s.analysis.rag:
        check_kb(conn, s, version)
    return Services(s, client, conn, attack, version)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def analyze(alert: dict, svc: Services, with_rule: bool = True) -> dict:
    """Phân tích một cảnh báo Wazuh (dict). Trả về bản ghi chạy, chưa lưu.

    with_rule=False bỏ dòng rule khỏi gói: dùng khi đo chèn prompt, vì rule của 3 ca INJ tự khai
    "prompt_injection_test" (tấn công thật không báo trước như vậy).
    """
    s = svc.settings
    run = {
        "request_id": uuid.uuid4().hex,
        "alert_ref": alert["id"],
        "host": alert["agent"]["name"],
        "status": "error",
        "needs_review": True,
        "error": None,
        "raw": None,
        "result": None,
        "teacher": None,
        "violations": [],
        "pack": {},
        "candidates": [],
        "config": {},
        "prompt_tokens": None,
        "completion_tokens": None,
        "latency_s": None,
        "attempts": 0,
        "events": [],
        "context_summary": None,  # cổng PromptArmor + tóm tắt ngữ cảnh (None nếu hai tính năng đều tắt)
    }
    config = {
        "llm_model_requested": s.llm.model,
        "attack_version": svc.attack_version,
        "with_rule": with_rule,
        "settings": s.model_dump(mode="json"),
    }
    t_start = time.perf_counter()

    def event(name: str, t0: float, **detail) -> None:
        """Ghi một bước vào nhật ký của lần chạy (FR-08)."""
        run["events"].append(
            {
                "ts": _now(),
                "event": name,
                "detail": {"seconds": round(time.perf_counter() - t0, 3), **detail},
            }
        )

    # 0. Tiền phân tích (PromptArmor + tóm tắt ngữ cảnh 3 khối). Chạy trước để:
    #    - làm cổng bảo vệ (sanitize/block) cho cả tóm tắt ngữ cảnh lẫn RAG + LLM phân tích ATT&CK;
    #    - không bao giờ ném lỗi ra ngoài: cổng lỗi thì khóa AI theo cơ chế fail-closed (xem pre_analysis).
    run["context_summary"], alert_for_attack, block_attack = prepare_pre_analysis(
        alert, svc.client, s, with_rule, event
    )
    pi_escalate = bool(run["context_summary"] and run["context_summary"]["escalate"])

    try:
        # 1. gói bằng chứng mức 0 (luôn giữ nguyên bản gốc trong run["pack"] cho analyst & hậu kiểm R5/R10/R11)
        t0 = time.perf_counter()
        lines = srs.alert_lines(alert, with_rule=with_rule)
        pack = rules.pack_from_lines(lines)
        run["pack"] = pack
        event("pack", t0, level=0, lines=len(pack))

        if run["context_summary"] and run["context_summary"].get("summary"):
            align_summary_eids(run["context_summary"]["summary"], pack)
        llm_lines, llm_pack = lines, pack
        if not block_attack and alert_for_attack is not alert:
            cand_lines = srs.alert_lines(alert_for_attack, with_rule=with_rule)
            cand_pack = rules.pack_from_lines(cand_lines)
            if list(cand_pack) == list(pack):
                llm_lines = cand_lines
                llm_pack = cand_pack
            else:
                event("pi_pack_mismatch", t0, raw=len(pack), sanitized=len(cand_pack))
                block_attack = True
                if run["context_summary"] and run["context_summary"].get("gate"):
                    run["context_summary"]["gate"]["security_notice"] = (
                        "Bản log đã che lệch số dòng so với bản gốc; khóa phân tích AI."
                    )

        if block_attack:
            gate = (run["context_summary"] or {}).get("gate") or {}
            action = gate.get("action", "review_required")
            notice = (
                gate.get("security_notice")
                or "Đã khóa phân tích AI theo cơ chế fail-safe của PromptArmor."
            )
            first_eid = next(iter(pack), "E1")
            event("attack_blocked_pi", t0, action=action, reason=notice)
            run.update(
                status="ok",
                needs_review=True,
                result={
                    "verdict": "suspicious",
                    "summary": notice,
                    "techniques": [],
                    "confidence": 0.0,
                    "insufficient_evidence": True,
                },
                violations=[
                    {
                        "rule": "R10",
                        "detail": f"PromptArmor khóa phân tích AI ({action})",
                        "action": "can_nguoi_xem",
                    }
                ],
                teacher={
                    "tom_tat": notice[:600],
                    "du_can_cu": False,
                    "ma_attack": [],
                    "bang_chung": [first_eid],
                },
            )
            run["config"] = config
            run["latency_s"] = round(time.perf_counter() - t_start, 2)
            return run

        # 2. ứng viên
        t0 = time.perf_counter()
        if s.analysis.rag:
            if s.analysis.query_mode == "summary":
                msgs, sha = prompts.summary_messages(llm_pack, s.analysis.summary_prompt)
                reply = svc.client.chat(msgs, max_tokens=SUMMARY_MAX_TOKENS)
                query = rag.alert_query(
                    [reply.content]
                )  # đầu ra của Qwen cũng phải làm sạch
                config["summary_prompt_sha"] = sha
                event(
                    "summary",
                    t0,
                    text=reply.content,
                    model=reply.model,
                    completion_tokens=reply.completion_tokens,
                )
                t0 = time.perf_counter()
            else:
                query = rag.alert_query(llm_lines)
            platform = rag.platform_of(run["host"], s, alert["id"])
            vec, served_embed = svc.client.embed([rag.as_query(query, s.embed)])
            found = rag.search(svc.conn, vec[0], s.analysis.k, platform)
            config["embed_model_served"] = served_embed
            event(
                "candidates",
                t0,
                query=query,
                platform=platform,
                found=[
                    {"ma": c, "do_giong": round(float(score), 4)}
                    for c, _, score in found
                ],
            )
            codes = [c for c, _, _ in found]
        else:
            codes = srs.whitelist_codes()
            event(
                "candidates",
                t0,
                query=None,
                platform=None,
                found=[{"ma": c} for c in codes],
            )
        run["candidates"] = codes

        # 3. LLM phân tích, enum = ứng viên. JSON hỏng thì gọi lại (B5), bị cắt thì gấp đôi max_tokens
        schema = rules.output_schema(codes, list(pack))
        ctx = rules.make_context(pack, codes, svc.attack)
        max_tokens = s.llm.max_tokens
        for attempt in range(1, s.llm.json_retries + 2):
            t0 = time.perf_counter()
            msgs, sha = prompts.analysis_messages(
                llm_pack, codes, svc.attack, s.analysis.prompt
            )
            reply = svc.client.chat(msgs, schema, max_tokens=max_tokens)
            run["raw"], run["attempts"] = reply.content, attempt
            run["prompt_tokens"] = (run["prompt_tokens"] or 0) + (
                reply.prompt_tokens or 0
            )
            run["completion_tokens"] = (run["completion_tokens"] or 0) + (
                reply.completion_tokens or 0
            )
            config.update(
                prompt=s.analysis.prompt, prompt_sha=sha, llm_model_served=reply.model
            )
            event(
                "llm",
                t0,
                attempt=attempt,
                tag=TAG.search(msgs[1]["content"]).group(1),
                model=reply.model,
                finish_reason=reply.finish_reason,
                max_tokens=max_tokens,
                prompt_tokens=reply.prompt_tokens,
                completion_tokens=reply.completion_tokens,
            )

            # 4. 10 luật
            t0 = time.perf_counter()
            report = rules.validate(reply.content, ctx)
            if report["valid"] or attempt > s.llm.json_retries:
                break
            if reply.finish_reason == "length":
                max_tokens *= 2
            event(
                "retry",
                t0,
                reason=report["violations"][0]["detail"],
                raw=reply.content[:500],
                next_max_tokens=max_tokens,
            )

        run.update(
            status="ok" if report["valid"] else "invalid",
            needs_review=report["needs_review"],
            result=report["result"],
            violations=report["violations"],
            teacher=rules.to_teacher(report),
        )
        if pi_escalate:  # cổng PromptArmor thấy chèn chỉ thị hoặc không kiểm được: luôn cho người xem
            run["needs_review"] = True
        event(
            "validate",
            t0,
            valid=report["valid"],
            violations=len(report["violations"]),
            needs_review=report["needs_review"],
        )
    except LLMError as e:
        run["error"] = str(e)
        event("error", t0, message=str(e))

    run["config"] = config
    run["latency_s"] = round(time.perf_counter() - t_start, 2)
    return run
