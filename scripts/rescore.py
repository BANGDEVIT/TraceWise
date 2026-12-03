"""Chấm lại một lượt chạy theo bộ nhãn chọn (v1 hoặc v2). KHÔNG gọi lại Qwen.

    python scripts/rescore.py results/runs/lab35_a.jsonl --labels v2
Ghi: results/<batch>_nhan_<v>_score.md và results/<batch>_nhan_<v>_per_alert.csv
"""

import argparse
import csv
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tracewise import evaluate, srs  # noqa: E402
from tracewise.settings import ROOT  # noqa: E402

LABEL_FILES = {"v1": srs.LABELS_V1, "v2": srs.LABELS_V2}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("jsonl")
    ap.add_argument("--labels", choices=sorted(LABEL_FILES), default="v2")
    args = ap.parse_args()

    src = Path(args.jsonl) if Path(args.jsonl).is_absolute() else ROOT / args.jsonl
    with open(src, encoding="utf-8") as f:
        runs = [json.loads(line) for line in f if line.strip()]
    rows, summary = evaluate.score(runs, srs.load_labels(LABEL_FILES[args.labels]))

    name = f"{src.stem}_nhan_{args.labels}"
    out = ROOT / "results"
    report = evaluate.report_md(name, summary)
    (out / f"{name}_score.md").write_text(report, encoding="utf-8")
    keys = list(dict.fromkeys(k for r in rows for k in r))
    try:
        with open(
            out / f"{name}_per_alert.csv", "w", encoding="utf-8-sig", newline=""
        ) as f:
            w = csv.DictWriter(f, fieldnames=keys)
            w.writeheader()
            w.writerows(rows)
    except PermissionError:
        sys.exit(
            f"Không ghi được results/{name}_per_alert.csv: file đang mở trong Excel? Đóng rồi chạy lại."
        )
    print(report)
    print(f"Đã ghi results/{name}_score.md, results/{name}_per_alert.csv")


if __name__ == "__main__":
    main()
