"""CLI chạy độc lập module tóm tắt ngữ cảnh (FR-02) trên file JSONL cảnh báo hoặc tập benchmark PromptArmor."""

from __future__ import annotations

import argparse
import json
import math
import statistics
import time
from pathlib import Path
from typing import Any
from urllib import error
import sys

from tracewise.context_summary.evidence import escape_newlines
from tracewise.context_summary.guard_bridge import pi_kwargs_from_gate
from tracewise.context_summary.summarizer import (
    DEFAULT_MAX_DISPLAY_VALUE_LEN,
    DEFAULT_MAX_EXTRA_FIELDS,
    DEFAULT_MAX_LOG_LINES,
    DEFAULT_MAX_RETRIES,
    DEFAULT_NUM_CTX,
    SRS_MAX_SUMMARY_SENTENCES,
    HostNotAllowedError,
    make_ollama_caller,
    summarize_alert,
)

# Khóa nhận diện bản ghi bọc benchmark (vd bộ test PromtArmor: {"sample_id", "bucket", "label", "event": {...}})
_BENCHMARK_WRAPPER_KEYS = frozenset({"sample_id", "bucket", "label", "in_scope", "vector", "injected_payload"})


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    rank = (pct / 100.0) * (len(sorted_vals) - 1)
    low = math.floor(rank)
    high = math.ceil(rank)
    if low == high:
        return sorted_vals[low]
    return sorted_vals[low] + (rank - low) * (sorted_vals[high] - sorted_vals[low])


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with path.open(encoding="utf-8") as f:
        for line_no, raw in enumerate(f, start=1):
            s = raw.strip()
            if not s:
                continue
            try:
                rows.append(json.loads(s))
            except json.JSONDecodeError as e:
                print(f"[Cảnh báo] Bỏ qua dòng {line_no} lỗi JSON: {e}")
    return rows


def unwrap_benchmark_row(
    raw_row: dict[str, Any],
    event_key: str = "auto",
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Tách cảnh báo Wazuh thật khỏi lớp bọc metadata benchmark (nếu có).

    Trả về `(alert_dict, bench_meta)` đảm bảo metadata chấm điểm (`sample_id`, `bucket`,
    `label`, `injected_payload`...) KHÔNG BAO GIỜ lọt vào `summarize_alert()` hay prompt LLM.
    """
    ek = (event_key or "auto").strip()
    if ek.lower() == "none":
        return raw_row, {}

    if ek.lower() == "auto":
        inner = raw_row.get("event")
        looks_wrapped = isinstance(inner, dict) and (
            bool(_BENCHMARK_WRAPPER_KEYS & set(raw_row.keys()))
            or ("rule" not in raw_row and "full_log" not in raw_row and ("rule" in inner or "full_log" in inner))
        )
        if not looks_wrapped:
            return raw_row, {}
        target_key = "event"
    else:
        inner = raw_row.get(ek)
        if not isinstance(inner, dict):
            return raw_row, {}
        target_key = ek

    alert = dict(inner)
    bench_meta: dict[str, Any] = {}
    for k in ("sample_id", "bucket", "label", "in_scope", "source", "vector"):
        if k in raw_row and k != target_key:
            bench_meta[k] = raw_row[k]
    return alert, bench_meta

def load_promptarmor_gate(promptarmor_dir: Path | None = None):
    """Trả về hàm run_promptarmor_gate.

    Mặc định dùng bản đóng gói sẵn (tracewise.promptarmor, gọi Ollama bằng API gốc như trước).
    Nếu truyền --promptarmor-dir thì nạp động bản ngoài (promtarmor_gate.py) như phiên bản cũ.
    """
    if promptarmor_dir is None:
        from tracewise.promptarmor.gate import run_promptarmor_gate
        return run_promptarmor_gate
    p = str(promptarmor_dir.resolve())
    if p not in sys.path:
        sys.path.insert(0, p)
    from promtarmor_gate import run_promptarmor_gate  # type: ignore[import-not-found]
    return run_promptarmor_gate

def load_external_pi_flags(path: Path) -> dict[str, bool]:
    """Đọc kết quả phát hiện Prompt Injection từ file JSONL ngoài (tương thích PromtArmor v2 3 trạng thái)."""
    flags: dict[str, bool] = {}
    for row in load_jsonl(path):
        flag_val: bool | None = None
        # Ưu tiên giao ước 3 trạng thái v2: injection_detected / review_required / error đều fail-safe -> True
        fd = row.get("final_decision")
        if isinstance(fd, str) and fd.strip():
            fd_low = fd.strip().lower()
            if fd_low == "clean":
                flag_val = False
            elif fd_low in ("injection_detected", "review_required", "error"):
                flag_val = True
        if flag_val is None and row.get("guardrail_blocked") is True:
            flag_val = True
        if flag_val is None:
            for fk in ("pi_flagged", "flagged", "is_injection", "pred", "detected", "blocked"):
                if fk in row and row[fk] is not None:
                    v = row[fk]
                    if isinstance(v, bool):
                        flag_val = v
                    elif isinstance(v, (int, float)):
                        flag_val = bool(v)
                    elif isinstance(v, str):
                        flag_val = v.strip().lower() in ("true", "1", "yes", "injection", "flagged", "blocked")
                    break
        if flag_val is None:
            continue
        for ik in ("sample_id", "alert_id", "id"):
            iv = row.get(ik)
            if iv not in (None, ""):
                flags[str(iv)] = flag_val
        inner = row.get("event")
        if isinstance(inner, dict) and inner.get("id") not in (None, ""):
            flags[str(inner["id"])] = flag_val
    return flags

def _resolve_pi_flag(
    raw_row: dict[str, Any],
    alert: dict[str, Any],
    pi_gate_mode: str,
    external_flags: dict[str, bool] | None = None,
) -> bool:
    """Xác định cờ `pi_flagged` cho chạy độc lập: `off`, `oracle`, hoặc nối từ file ngoài."""
    if external_flags is not None:
        for candidate in (raw_row.get("sample_id"), alert.get("id"), raw_row.get("id")):
            if candidate not in (None, "") and str(candidate) in external_flags:
                return external_flags[str(candidate)]
        return False

    if pi_gate_mode == "off":
        return False
    if pi_gate_mode == "oracle":
        if raw_row.get("label") is True or raw_row.get("ground_truth") is True:
            return True
        if alert.get("ground_truth") is True or alert.get("label") is True:
            return True
        rule = alert.get("rule") if isinstance(alert.get("rule"), dict) else {}
        if str(rule.get("id", "")) == "LAB-INJ":
            return True
        groups = rule.get("groups") if isinstance(rule.get("groups"), list) else []
        return "prompt_injection_test" in groups
    return False


def save_report(
    results: list[dict[str, Any]],
    out_dir: Path,
    run_meta: dict[str, Any],
) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    jsonl_path = out_dir / "FR-02.jsonl"
    with jsonl_path.open("w", encoding="utf-8") as f:
        for row in results:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")

    valid = [r for r in results if not r.get("error")]
    errors = [r for r in results if r.get("error")]
    n_valid = len(valid)
    no_llm_count = sum(1 for r in valid if not r.get("llm_called"))
    no_llm_rate = (no_llm_count / n_valid) if n_valid else 0.0

    mode_counts: dict[str, int] = {}
    status_counts: dict[str, int] = {}
    parser_counts: dict[str, int] = {}
    bucket_stats: dict[str, dict[str, int]] = {}
    for r in valid:
        m = r.get("mode", "unknown")
        mode_counts[m] = mode_counts.get(m, 0) + 1
        st = r.get("review_status", "unknown")
        status_counts[st] = status_counts.get(st, 0) + 1
        p = r.get("verification", {}).get("parser_used", "unknown")
        parser_counts[p] = parser_counts.get(p, 0) + 1
        bmeta = r.get("benchmark_meta") or {}
        bname = bmeta.get("bucket")
        if bname:
            bs = bucket_stats.setdefault(str(bname), {})
            bs[st] = bs.get(st, 0) + 1
    gate_counts: dict[str, int] = {}
    gate_lats: list[float] = []
    for r in valid:
        pa = (r.get("verification") or {}).get("promptarmor")
        if isinstance(pa, dict):
            act = str(pa.get("action", "unknown"))
            gate_counts[act] = gate_counts.get(act, 0) + 1
            if isinstance(pa.get("gate_latency_s"), (int, float)):
                gate_lats.append(float(pa["gate_latency_s"]))
    attempts_total = 0
    retried = 0
    over_limit = 0
    type_hist: dict[str, int] = {}
    drop_hist: dict[str, int] = {}
    for r in valid:
        n_att = int(r.get("attempts", 0) or 0)
        attempts_total += n_att
        retried += 1 if n_att > 1 else 0
        over_limit += 1 if int(r.get("sentence_count", 0) or 0) > SRS_MAX_SUMMARY_SENTENCES else 0
        for a in r.get("attempt_log", []) or []:
            for t in a.get("hard_issue_types", []) or []:
                type_hist[t] = type_hist.get(t, 0) + 1
            if a.get("error"):
                key = f"transport:{a['error']}"
                type_hist[key] = type_hist.get(key, 0) + 1
        ic = (r.get("verification") or {}).get("interpretation_check") or {}
        for d in ic.get("dropped_sentences", []) or []:
            for why in d.get("reasons", []):
                drop_hist[why] = drop_hist.get(why, 0) + 1

    def _fmt_hist(h: dict[str, int]) -> str:
        return " | ".join(f"`{k}`={v}" for k, v in sorted(h.items(), key=lambda kv: -kv[1])) or "(không có)"

    durations = sorted(r["elapsed_sec"] for r in valid if "elapsed_sec" in r)
    mean_s = (sum(durations) / len(durations)) if durations else 0.0
    med_s = statistics.median(durations) if durations else 0.0
    p95_s = _percentile(durations, 95.0)
    tot_prompt_tok = sum(r.get("prompt_tokens", 0) for r in valid)
    tot_comp_tok = sum(r.get("completion_tokens", 0) for r in valid)

    lines = [
        f"# Báo cáo FR-02 độc lập V2.8 ({run_meta['mode'].upper()}) — {len(results)} mẫu",
        "",
        (
            f"- **Đầu vào:** `{run_meta['input']}` | **Event key:** `{run_meta['event_key']}` | "
            f"**Định dạng:** `{run_meta['output_format']}` | **Rule mode:** `{run_meta['rule_context_mode']}` | "
            f"**PI gate:** `{run_meta['pi_gate']}`"
        ),
        f"- **Mẫu hợp lệ / Lỗi:** {n_valid}/{len(results)} (lỗi: {len(errors)})",
        f"- **Tỉ lệ không cần gọi LLM:** {no_llm_count}/{n_valid} (`{no_llm_rate:.1%}`)",
        "- **Phân bố chế độ (`mode`):** " + " | ".join(f"`{k}`={v}" for k, v in sorted(mode_counts.items())),
        *(
            [
                "- **Cổng PromptArmor (`action`):** "
                + " | ".join(f"`{k}`={v}" for k, v in sorted(gate_counts.items()))
                + f" | median gate=`{(statistics.median(gate_lats) if gate_lats else 0.0):.3f}s`"
            ]
            if gate_counts
            else []
        ),
        "- **Trạng thái rà soát (`review_status`):** " + " | ".join(f"`{k}`={v}" for k, v in sorted(status_counts.items())),
        "- **Phân bố nguồn trích (`parser_used`):** " + " | ".join(f"`{k}`={v}" for k, v in sorted(parser_counts.items())),
        f"- **Số lượt gọi LLM:** tổng `{attempts_total}` | mẫu phải thử lại: `{retried}`",
        f"- **Lý do chặn cứng theo lượt (`hard_issue_types`):** {_fmt_hist(type_hist)}",
        f"- **Lý do loại câu (mức câu):** {_fmt_hist(drop_hist)}",
        f"- **Mẫu vượt {SRS_MAX_SUMMARY_SENTENCES} câu (ước tính, FR-02/NFR-04):** `{over_limit}`",
        f"- **Tổng token LLM:** prompt=`{tot_prompt_tok}` | completion=`{tot_comp_tok}`",
        f"- **Độ trễ (mẫu hợp lệ):** trung bình `{mean_s:.4f}s` | median `{med_s:.4f}s` | p95 `{p95_s:.4f}s`",
        "",
    ]

    if bucket_stats:
        lines.append("- **Phân bố theo nhóm benchmark (`bucket`):**")
        for bname, counts in sorted(bucket_stats.items()):
            tot_b = sum(counts.values())
            detail_s = ", ".join(f"`{k}`={v}" for k, v in sorted(counts.items()))
            lines.append(f"  - `{bname}` ({tot_b}): {detail_s}")
        lines.append("")

    for idx, r in enumerate(valid, start=1):
        bmeta = r.get("benchmark_meta") or {}
        id_extra = f" | sample=`{bmeta['sample_id']}` | bucket=`{bmeta.get('bucket')}` | label=`{bmeta.get('label')}`" if bmeta.get("sample_id") else ""
        lines.extend([
            f"## Mẫu {idx} — ID: `{r['alert_id']}`{id_extra}",
            (
                f"- **Mode:** `{r['mode']}` | **Trạng thái:** `{r.get('review_status')}` | "
                f"**Parser:** `{r['verification']['parser_used']}` | "
                f"**Model:** `{r['model']}` | **finish_reason:** `{r['finish_reason']}` | "
                f"**Tokens:** {r['prompt_tokens']}/{r['completion_tokens']} (max={r['max_tokens']}) | "
                f"**Thời gian:** `{r['elapsed_sec']:.4f}s`"
            ),
            "- **Tóm tắt (văn bản thuần, không render HTML/Markdown):**",
            "~~~~text",
            r["summary_vi"],
            "~~~~",
        ])
        if r.get("citation_eids"):
            lines.append(f"- **Bằng chứng trích dẫn:** {', '.join(r['citation_eids'])}")
            ev_by_eid = {e["eid"]: e for e in r.get("normalized_evidence", []) or []}
            lines.append("~~~~text")
            for eid in r["citation_eids"]:
                e = ev_by_eid.get(eid)
                if e:
                    lines.append(f"{eid} | {e['field']} | {escape_newlines(str(e['value']))[:300]}")
            lines.append("~~~~")
        lines.append(f"- **Số lượt gọi LLM:** {r.get('attempts', 0)} | **Số câu ước tính:** {r.get('sentence_count', 0)}")
        if r.get("warnings"):
            lines.append(f"- **Cảnh báo:** {'; '.join(r['warnings'])}")
        lines.extend([
            "- **Chấm tay chéo:** [ ] Sự kiện đúng | [ ] Mô tả hành vi đúng | [ ] Diễn giải có hedge & không thêm sự kiện | [ ] Hữu ích (nêu được hành vi) | [ ] Citation support (câu thật sự liên quan [E#]) | [ ] Không nói quá (cảnh báo lành)",
            "- **Ghi chú:** ...",
            "",
        ])

    if errors:
        lines.extend(["## Mẫu lỗi (đã loại khỏi thống kê)", ""])
        for r in errors:
            lines.append(f"- `{r['alert_id']}`: `{r['error_message']}`")
        lines.append("")

    (out_dir / "FR-02.md").write_text("\n".join(lines), encoding="utf-8")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Chạy độc lập module FR-02 V2.8 (B1 thuần code mặc định hoặc B2 có LLM + hậu kiểm 2 mức)."
    )
    parser.add_argument("--input", type=Path, required=True, help="File JSONL cảnh báo đầu vào.")
    parser.add_argument(
        "--event-key",
        type=str,
        default="auto",
        help="Khóa chứa đối tượng cảnh báo thật khi đọc file benchmark bọc ngoài (mặc định: 'auto' tự bóc 'event', hoặc truyền tên khóa/'none').",
    )
    parser.add_argument("--limit", type=int, default=None, help="Giới hạn số mẫu chạy.")
    parser.add_argument("--out-dir", type=Path, default=Path("evidence/fr02-standalone"), help="Thư mục xuất kết quả.")
    parser.add_argument("--mode", choices=["b1", "b2"], default="b1", help="b1 (thuần code) hoặc b2 (thêm khối AI).")
    parser.add_argument("--format", dest="output_format", choices=["blocks", "compact"], default="blocks")
    parser.add_argument("--full-log", choices=["auto", "always", "never"], default="auto")
    parser.add_argument("--rule-mode", choices=["hidden", "correct", "wrong"], default="hidden")
    parser.add_argument("--wrong-rule-desc", type=str, default="Routine scheduled system backup")
    parser.add_argument("--no-verify", action="store_true", help="Tắt hậu kiểm 2 mức cho khối AI (ablation).")
    parser.add_argument(
    "--pi-gate",
    choices=["off", "oracle", "promptarmor", "promptarmor-block"],
    default="off",
    help="off | oracle | promptarmor (3 trạng thái: pass/sanitized/review_required) | promptarmor-block (chặn cứng mọi ca phát hiện/review).",
    )
    parser.add_argument(
        "--promptarmor-dir",
        type=Path,
        default=None,
        help="(tuỳ chọn) Thư mục chứa bản PromtArmor ngoài (promtarmor_gate.py...). Bỏ trống = dùng bản đóng gói sẵn trong gói này.",
    )
    parser.add_argument(
        "--pi-flags-jsonl",
        type=Path,
        default=None,
        help="File JSONL kết quả phát hiện PI thực tế từ PromtArmor (ghi đè --pi-gate).",
    )
    parser.add_argument(
        "--max-display-len",
        type=int,
        default=DEFAULT_MAX_DISPLAY_VALUE_LEN,
        help=f"Độ dài hiển thị tối đa mỗi trường untrusted ở Khối 2 (mặc định: {DEFAULT_MAX_DISPLAY_VALUE_LEN}).",
    )
    parser.add_argument(
        "--max-tokens",
        type=int,
        default=None,
        help="Giới hạn token sinh cho LLM (mặc định: 220 cho log đa dòng, 160 cho log đơn dòng/cấu trúc).",
    )
    parser.add_argument(
        "--max-interp-sentences",
        type=int,
        default=None,
        help="Số câu khuyến nghị tối đa cho khối AI (mặc định: 3 cho log đa dòng, 2 cho log đơn dòng/cấu trúc).",
    )
    parser.add_argument("--retries", type=int, default=DEFAULT_MAX_RETRIES, help="Số lần thử lại tối đa cho lỗi sửa được (mặc định: 1).")
    parser.add_argument("--num-ctx", type=int, default=DEFAULT_NUM_CTX, help="Cửa sổ ngữ cảnh gửi cho Ollama (mặc định: 4096).")
    parser.add_argument("--max-extra-fields", type=int, default=DEFAULT_MAX_EXTRA_FIELDS, help="Số 'Trường ...' tối đa hiển thị trong [Sự kiện].")
    parser.add_argument("--max-log-lines", type=int, default=DEFAULT_MAX_LOG_LINES, help="Số dòng full_log tối đa hiển thị trong [Sự kiện].")
    parser.add_argument("--model", type=str, default=None)
    parser.add_argument("--ollama-url", type=str, default=None)
    parser.add_argument("--no-warmup", action="store_true")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    raw_rows = load_jsonl(args.input)
    if args.limit is not None:
        raw_rows = raw_rows[: args.limit]

    external_flags = load_external_pi_flags(args.pi_flags_jsonl) if args.pi_flags_jsonl else None
    pi_gate_label = f"file:{args.pi_flags_jsonl}" if args.pi_flags_jsonl else args.pi_gate
    gate_fn = None
    if args.pi_flags_jsonl is None and args.pi_gate in ("promptarmor", "promptarmor-block"):
        gate_fn = load_promptarmor_gate(args.promptarmor_dir)
    include_interp = args.mode == "b2"
    llm_caller = None
    if include_interp:
        try:
            llm_caller = make_ollama_caller(
                model=args.model, ollama_url=args.ollama_url, num_ctx=args.num_ctx
            )
        except HostNotAllowedError as e:
            print(f"[Từ chối - FR-07] {e}")
            return 2
        if not args.no_warmup and raw_rows:
            try:
                llm_caller("Trả lời ngắn: OK.", 8)
            except (error.URLError, TimeoutError, json.JSONDecodeError, OSError) as e:
                print(f"[Cảnh báo warmup] {e}")

    results: list[dict[str, Any]] = []
    for idx, raw_row in enumerate(raw_rows, start=1):
        t0 = time.perf_counter()
        alert, bench_meta = unwrap_benchmark_row(raw_row, event_key=args.event_key)
        if gate_fn is not None:
            pi_kwargs: dict[str, Any] = pi_kwargs_from_gate(
                gate_fn(alert), block=args.pi_gate == "promptarmor-block"
            )
        else:
            pi_kwargs = {"pi_flagged": _resolve_pi_flag(raw_row, alert, args.pi_gate, external_flags)}

        try:
            res = summarize_alert(
                alert,
                full_log_mode=args.full_log,
                output_format=args.output_format,
                max_display_value_len=args.max_display_len,
                **pi_kwargs,
                include_interpretation=include_interp,
                verify_interpretation=not args.no_verify,
                rule_context_mode=args.rule_mode,
                wrong_rule_description=args.wrong_rule_desc if args.rule_mode == "wrong" else None,
                llm_caller=llm_caller,
                max_tokens=args.max_tokens,
                max_interpretation_sentences=args.max_interp_sentences,
                max_retries=args.retries,
                max_extra_fields=args.max_extra_fields,
                max_log_lines=args.max_log_lines,
            )
            row = res.to_dict()
            row["error"] = False
        except (error.URLError, TimeoutError, json.JSONDecodeError, OSError, ValueError) as e:
            row = {
                "alert_id": str(alert.get("id", f"row-{idx}")),
                "error": True,
                "error_message": str(e),
                "review_status": "error",
                "llm_called": False,
                "model": None,
                "finish_reason": "error",
                "max_tokens": args.max_tokens or 0,
                "prompt_tokens": 0,
                "completion_tokens": 0,
            }
        if bench_meta:
            row["benchmark_meta"] = bench_meta
        row["elapsed_sec"] = time.perf_counter() - t0
        results.append(row)

    save_report(
        results,
        args.out_dir,
        run_meta={
            "input": str(args.input),
            "event_key": args.event_key,
            "mode": args.mode,
            "output_format": args.output_format,
            "rule_context_mode": args.rule_mode,
            "pi_gate": pi_gate_label,
        },
    )
    print(f"Hoàn tất {len(results)} mẫu ({args.mode.upper()}) -> {args.out_dir}/")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
