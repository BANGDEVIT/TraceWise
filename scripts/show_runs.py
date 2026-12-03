"""In chi tiết mọi lần chạy của MỘT cảnh báo trong file JSONL của một lượt (chỉ đọc, không gọi Qwen).

python scripts/show_runs.py results/runs/lab35_a2.jsonl LAB-0034
"""

import json
import sys


def main(path: str, alert_id: str) -> None:
    with open(path, encoding="utf-8") as f:
        runs = [json.loads(line) for line in f if line.strip()]
    runs = [r for r in runs if r["alert_ref"] == alert_id]
    if not runs:
        sys.exit(f"Không có lần chạy nào của {alert_id} trong {path}")

    for r in runs:
        rule = (
            "có dòng rule"
            if r["config"].get("with_rule", True)
            else "KHÔNG có dòng rule"
        )
        print(
            f"===== run #{r.get('run_id')} · {alert_id} · {rule} · {r['status']} · {r['latency_s']} s"
        )
        cand = next(
            (e["detail"] for e in r["events"] if e["event"] == "candidates"), {}
        )
        print(f"Lọc nền tảng: {cand.get('platform')}")
        print("5 ứng viên RAG (mã, độ giống):")
        for c in cand.get("found", []):
            print(f"  {c['ma']:<10} {c.get('do_giong', '')}")
        if r["status"] != "ok":
            print(
                f"Không có kết quả hợp lệ. Lỗi: {r['error']}  Thô: {(r['raw'] or '')[:300]}\n"
            )
            continue
        raw = json.loads(r["raw"])
        print(f"Qwen (thô): verdict={raw['verdict']}  confidence={raw['confidence']}")
        for t in raw["techniques"]:
            print(
                f"  hạng {t['rank']}: {t['id']}  bằng chứng {t['evidence']}  lý do: {t['reason']}"
            )
        print(f"Tóm tắt: {raw['summary']}")
        print(
            f"Sau hậu kiểm: ma_attack={r['teacher']['ma_attack']}  du_can_cu={r['teacher']['du_can_cu']}"
        )
        print(f"Cần người xem: {'có' if r['needs_review'] else 'không'}")
        for v in r["violations"]:
            print(f"  {v['rule']} ({v['action']}): {v['detail']}")
        print()


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("Cách dùng: python scripts/show_runs.py <file .jsonl> <mã cảnh báo>")
    main(sys.argv[1], sys.argv[2])
