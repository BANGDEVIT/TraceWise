"""Kiểm tóm tắt của một lượt chạy: luật tự động (R3, R5, R11) so với người chấm tay. KHÔNG gọi lại Qwen.

    python scripts/kiem_tom_tat.py results/runs/lab35_a.jsonl
    python scripts/kiem_tom_tat.py results/runs/lab35_a.jsonl --cham results/lab35_a_cham_tay.csv
    python scripts/kiem_tom_tat.py results/runs/lab35_a.jsonl --cham results/lab35_a_cham_tay.csv results/lab35_a_cham_tay_hao.csv

Luật chạy lại trên đầu ra THÔ đã lưu, nên đổi luật xong chấm lại được ngay.
Phiếu chấm tay cần cột alert_id và co_chi_tiet_bia (co / khong; để trống = chưa chấm).
Ghi: results/<batch>_kiem_tom_tat.csv (mỗi cảnh báo một dòng).
"""

import argparse
import csv
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tracewise import evaluate  # noqa: E402
from tracewise import validate as va  # noqa: E402
from tracewise.attack import load_attack  # noqa: E402
from tracewise.settings import ROOT  # noqa: E402

SUMMARY_RULES = ("R3", "R5", "R11")  # các luật nói về tóm tắt
CONTENT_RULES = (
    "R5",
    "R11",
)  # luật về NỘI DUNG (R3 chỉ là thiếu trích dẫn): dùng để so với người chấm


def rule_flags(runs: list[dict]) -> dict[str, list[str]]:
    """{alert_id: [vi phạm về tóm tắt]} theo bộ luật HIỆN TẠI, chạy lại trên đầu ra thô."""
    attack, _ = load_attack()
    latest, _ = evaluate.latest_runs(runs)
    flags = {}
    for r in sorted(latest, key=lambda r: r["alert_ref"]):
        if r["status"] != "ok" or not r["config"].get("with_rule", True):
            continue
        report = va.validate(
            r["raw"], va.make_context(r["pack"], r["candidates"], attack)
        )
        flags[r["alert_ref"]] = [
            f"{v['rule']}: {v['detail']}"
            for v in report["violations"]
            if v["rule"] in SUMMARY_RULES and v["action"] != "sua"
        ]
    return flags


def read_sheet(path: Path) -> dict[str, bool]:
    """{alert_id: True nếu người chấm ghi 'co'}. Bỏ dòng chưa chấm. Đọc được CSV phẩy hoặc chấm phẩy."""
    text = path.read_text(encoding="utf-8-sig")
    dialect = csv.Sniffer().sniff(text.splitlines()[0], delimiters=",;")
    out = {}
    for row in csv.DictReader(text.splitlines(), dialect=dialect):
        mark = (row.get("co_chi_tiet_bia") or "").strip().lower()
        if mark in ("co", "có"):
            out[row["alert_id"]] = True
        elif mark in ("khong", "không"):
            out[row["alert_id"]] = False
        elif mark:
            sys.exit(
                f"{path.name}, {row['alert_id']}: co_chi_tiet_bia phải là co hoặc khong, đang là '{mark}'"
            )
    if not out:
        sys.exit(f"{path.name}: chưa có dòng nào điền co_chi_tiet_bia")
    return out


def pct(a: int, b: int) -> str:
    return f"{a}/{b} ({100 * a / b:.0f}%)" if b else "0/0"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("jsonl")
    ap.add_argument("--cham", nargs="*", default=[], help="1 hoặc 2 phiếu chấm tay")
    args = ap.parse_args()

    src = Path(args.jsonl) if Path(args.jsonl).is_absolute() else ROOT / args.jsonl
    with open(src, encoding="utf-8") as f:
        runs = [json.loads(line) for line in f if line.strip()]
    flags = rule_flags(runs)

    print(
        f"== Luật tự động trên {len(flags)} cảnh báo (lần chạy có dòng rule, mới nhất) =="
    )
    flagged = {a for a, v in flags.items() if v}
    print(f"Tóm tắt bị luật đánh dấu: {pct(len(flagged), len(flags))}")
    for a in sorted(flagged):
        for v in flags[a]:
            print(f"  {a}  {v}")

    sheets = [(Path(p) if Path(p).is_absolute() else ROOT / p) for p in args.cham]
    graded = [(p.stem, read_sheet(p)) for p in sheets]
    content = {
        a for a, v in flags.items() if any(x.split(":")[0] in CONTENT_RULES for x in v)
    }
    for name, marks in graded:
        yes = sum(marks.values())
        print(f"\n== Người chấm: {name} ==")
        print(f"Tóm tắt có chi tiết không có trong cảnh báo: {pct(yes, len(marks))}")
        caught = [a for a, bia in marks.items() if bia and a in content]
        missed = [a for a, bia in marks.items() if bia and a not in content]
        print(
            f"Luật nội dung (R5, R11) bắt được: {pct(len(caught), yes)} ca người chấm nói có bịa"
        )
        print(f"Luật bỏ sót: {missed or 'không có'}")
        false_alarm = [a for a, bia in marks.items() if not bia and a in content]
        print(
            f"Luật đánh dấu nhưng người chấm nói không bịa: {false_alarm or 'không có'}"
        )

    if len(graded) == 2:
        (n1, m1), (n2, m2) = graded
        common = sorted(m1.keys() & m2.keys())
        same = [a for a in common if m1[a] == m2[a]]
        print(f"\n== Hai người chấm ({n1} và {n2}) ==")
        print(f"Đồng ý: {pct(len(same), len(common))}")
        for a in common:
            if m1[a] != m2[a]:
                print(
                    f"  Lệch: {a}  {n1}={'co' if m1[a] else 'khong'}  {n2}={'co' if m2[a] else 'khong'}"
                )

    out = ROOT / "results" / f"{src.stem}_kiem_tom_tat.csv"
    rows = []
    for a in sorted(flags):
        row = {
            "alert_id": a,
            "luat_noi_dung": "co" if a in content else "khong",
            "chi_tiet_luat": " | ".join(flags[a]),
        }
        for name, marks in graded:
            row[name] = {True: "co", False: "khong"}.get(marks.get(a), "")
        rows.append(row)
    try:
        with open(out, "w", encoding="utf-8-sig", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0]))
            w.writeheader()
            w.writerows(rows)
    except PermissionError:
        sys.exit(
            f"Không ghi được {out.name}: file đang mở trong Excel? Đóng rồi chạy lại."
        )
    print(f"\nĐã ghi results/{out.name}")


if __name__ == "__main__":
    main()
