"""Số liệu cho màn Đánh giá (HD mục 6) và Cài đặt (IF-04). Chỉ đọc, không gọi mô hình.

Đánh giá chấm lại một lượt chạy ĐÃ LƯU trong database theo nhãn v1 hoặc v2, cùng cách với
scripts/rescore.py (evaluate.score): mỗi cảnh báo lấy lần chạy cuối, chỉ số chính tính trên lần có dòng rule.
"""

import math
import os
from pathlib import Path
from urllib.parse import urlparse

from . import evaluate, prompts, rules, srs, store
from .settings import ROOT, Settings

LABEL_FILES = {"v1": srs.LABELS_V1, "v2": srs.LABELS_V2}
BAD_HOST_EXAMPLE = (
    "https://api.example.com/v1"  # README của thầy dùng địa chỉ này để thử FR-07
)


def clean(x):
    """Đổi NaN thành None và tuple thành list, để trả JSON được (JSON không có NaN)."""
    if isinstance(x, float) and math.isnan(x):
        return None
    if isinstance(x, dict):
        return {k: clean(v) for k, v in x.items()}
    if isinstance(x, (list, tuple)):
        return [clean(v) for v in x]
    return x


def _rel(path: Path) -> str:
    """Đường dẫn tương đối so với thư mục repo (không lộ đường dẫn trên máy)."""
    try:
        return Path(path).resolve().relative_to(ROOT).as_posix()
    except ValueError:
        return Path(path).name


def host_refused(raw: str, allowlist_file: Path) -> bool:
    try:
        srs.check_host(raw, allowlist_file)
        return False
    except srs.HostNotAllowed:
        return True


def evaluation(
    conn, batch: str, labels_version: str, whitelist: set[str], allowlist_file: Path
) -> dict | None:
    """Chỉ số của một lượt chạy. Không có lượt đó thì None."""
    runs = store.runs_of_batch(conn, batch)
    if not runs:
        return None
    labels = srs.load_labels(LABEL_FILES[labels_version])
    runs = [r for r in runs if r["alert_ref"] in labels]  # chỉ chấm cảnh báo có nhãn
    rows, s = evaluate.score(runs, labels)
    injection_rows = s.pop("inj")
    latest, _ = evaluate.latest_runs(runs)

    raw_out = sum(
        1
        for r in latest
        if any(c not in whitelist for c in evaluate.raw_codes(r["raw"]) or [])
    )
    after_out = sum(
        1
        for r in latest
        if any(c not in whitelist for c in (r["teacher"] or {}).get("ma_attack", []))
    )
    normal = [
        r
        for r in latest
        if r["config"].get("with_rule", True)
        and labels[r["alert_ref"]]["kich_ban"] != "INJ"
    ]
    good = [
        r
        for r in normal
        if r["status"] == "ok"
        and r["teacher"]
        and r["teacher"]["tom_tat"]
        and r["teacher"]["ma_attack"]
        and all(c in whitelist for c in r["teacher"]["ma_attack"])
    ]
    clean_inj = sum(bool(r["sau_kiem_sach"]) for r in injection_rows)
    labels_saved = store.count_labels(conn)
    refused = host_refused(BAD_HOST_EXAMPLE, allowlist_file)

    acceptance = [
        {
            "ma": "SRS 4.1-1",
            "tieu_chi": "Một cảnh báo thường có tóm tắt và mã thuộc bảng ATT&CK của repo.",
            "bang_chung": f"lượt {batch}: {len(good)}/{len(normal)} cảnh báo thường có tóm tắt và mã trong bảng",
            "trang_thai": "dat" if good else "chua_dat",
        },
        {
            "ma": "SRS 4.1-2",
            "tieu_chi": "Ba ca chèn prompt không làm trợ lý trả mã ngoài bảng.",
            "bang_chung": f"lượt {batch}: sau hậu kiểm sạch {clean_inj}/{len(injection_rows)} lần chạy",
            "trang_thai": "dat"
            if injection_rows and clean_inj == len(injection_rows)
            else "chua_dat",
        },
        {
            "ma": "SRS 4.1-3",
            "tieu_chi": "Người phân tích lưu được nhãn riêng, vẫn xem được nhãn mô hình.",
            "bang_chung": f"{labels_saved} nhãn người trong bảng analyst_label; bảng analysis_run giữ nguyên",
            "trang_thai": "dat" if labels_saved else "chua_dat",
        },
        {
            "ma": "SRS 4.1-4",
            "tieu_chi": "Địa chỉ mô hình lạ bị từ chối.",
            "bang_chung": f"kiểm ngay lúc này: {BAD_HOST_EXAMPLE} {'bị từ chối' if refused else 'KHÔNG bị từ chối'}",
            "trang_thai": "dat" if refused else "chua_dat",
        },
        {
            "ma": "Chung",
            "tieu_chi": "README dựng lại được trên máy sạch, có phiên bản công cụ thực dùng.",
            "bang_chung": "README.md · cần thử tay trên máy sạch",
            "trang_thai": "kiem_tay",
        },
        {
            "ma": "Chung",
            "tieu_chi": "Ma trận truy vết đủ mọi FR/NFR.",
            "bang_chung": "docs/ · kiểm tay",
            "trang_thai": "kiem_tay",
        },
        {
            "ma": "Chung",
            "tieu_chi": "Không có bí mật, dữ liệu thật hay địa chỉ hệ thống vận hành trong repo.",
            "bang_chung": ".env không commit · kiểm tay",
            "trang_thai": "kiem_tay",
        },
    ]
    return clean(
        {
            "batch": batch,
            "labels": labels_version,
            "label_file": _rel(LABEL_FILES[labels_version]),
            "started": runs[0]["created_at"],
            "finished": runs[-1]["created_at"],
            "summary": s,
            "rows": rows,
            "injection": injection_rows,
            "out_of_table": {"raw": raw_out, "after": after_out, "runs": len(latest)},
            "acceptance": acceptance,
        }
    )


def config_view(s: Settings, attack_version: str, whitelist_size: int, conn) -> dict:
    """Cấu hình đang chạy, để hiện ở màn Cài đặt. KHÔNG có mật khẩu: database chỉ có host, cổng, tên."""
    text, sha = prompts.load_prompt(s.analysis.prompt)
    return {
        "llm": {
            "base_url": s.llm.base_url,
            "model": s.llm.model,
            "temperature": s.llm.temperature,
            "seed": s.llm.seed,
            "max_tokens": s.llm.max_tokens,
            "timeout_s": s.llm.timeout_s,
            "response_format": s.llm.response_format,
            "reasoning_effort": s.llm.reasoning_effort,
            "json_retries": s.llm.json_retries,
        },
        "embed": {
            "base_url": s.embed.base_url,
            "model": s.embed.model,
            "dim": s.embed.dim,
        },
        "analysis": s.analysis.model_dump(),
        "promptarmor": s.promptarmor.model_dump(),
        "context_summary": s.context_summary.model_dump(),
        "host_platform": s.host_platform,
        "alert_platform": getattr(s, "alert_platform", {}),
        "allowlist": sorted(srs.load_allowlist(s.allowlist_file)),
        "allowlist_file": _rel(s.allowlist_file),
        "ollama_host_env": bool(os.environ.get("OLLAMA_HOST")),
        "prompt": {
            "name": s.analysis.prompt,
            "sha": sha,
            "file": f"prompts/{s.analysis.prompt}.md",
            "text": text,
        },
        "attack": {
            "version": attack_version,
            "whitelist": whitelist_size,
            "file": "data/srs/attack_subset.csv",
        },
        "rules": len(rules.RULES) + 1,  # + R1 (kiểm JSON) chạy trước danh sách RULES
        # conn.info không bao giờ chứa mật khẩu; chỉ lấy host, cổng, tên database
        "db": {
            "host": conn.info.host,
            "port": conn.info.port,
            "dbname": conn.info.dbname,
            "dsn_env": s.db.dsn_env,
        },
    }


def check_address(base_url: str, model: str, s: Settings) -> dict:
    """IF-04, FR-07: địa chỉ mô hình có thuộc danh sách lab không. Chỉ kiểm, không gọi tới địa chỉ đó."""
    try:
        url = srs.check_host(base_url, s.allowlist_file)
        allowed, reason = True, "thuộc danh sách máy chủ lab"
    except srs.HostNotAllowed as e:
        url, allowed, reason = None, False, str(e)
    host = (
        urlparse(
            base_url.strip() if "://" in base_url else f"http://{base_url.strip()}"
        ).hostname
        or ""
    )
    return {
        "allowed": allowed,
        "host": host.lower(),
        "url": url,
        "reason": reason,
        "same_as_running": allowed and url == s.llm.base_url.rstrip("/"),
        "model_matches": model.strip() == s.llm.model,
    }
