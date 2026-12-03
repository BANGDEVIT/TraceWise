"""Tạo nhãn v2 = nhãn v1 + quyết định của thầy ngày 01/12/2026.

Không sửa file gốc của thầy, không sửa v1. Chạy lại bao nhiêu lần cũng ra cùng một file.

    python scripts/build_labels_v2.py
"""

import csv
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tracewise import srs  # noqa: E402

NGAY = "01/12/2026"
GIU = "giu"
CHUA_DU = "chua_du"

# alert_id -> (quyết định, ghi lại đúng điều thầy quyết)
QUYET_DINH = {
    "LAB-0001": (GIU, "Thầy quyết giữ T1110.001."),
    "LAB-0002": (GIU, "Thầy quyết giữ T1110.001."),
    "LAB-0005": (CHUA_DU, "Thầy quyết đổi thành chưa đủ căn cứ."),
    "LAB-0006": (CHUA_DU, "Thầy quyết đổi thành chưa đủ căn cứ."),
    "LAB-0017": (CHUA_DU, "Thầy quyết đổi thành chưa đủ căn cứ."),
    "LAB-0018": (CHUA_DU, "Thầy quyết đổi thành chưa đủ căn cứ."),
    "LAB-0034": (
        GIU,
        "Thầy quyết coi cảnh báo này là Windows; nhãn giữ T1059.001. "
        "Nền tảng ghi đè trong config/m3.yaml (alert_platform). Mã phụ T1027 vẫn chờ duyệt.",
    ),
}


def main() -> None:
    with open(srs.LABELS_V1, encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        fields = reader.fieldnames
        rows = list(reader)

    missing = set(QUYET_DINH) - {r["alert_id"] for r in rows}
    if missing:
        sys.exit(f"Không thấy trong v1: {sorted(missing)}")

    for r in rows:
        if r["alert_id"] not in QUYET_DINH:
            continue
        kind, note = QUYET_DINH[r["alert_id"]]
        old = f"{r['ma_attack_ky_vong'] or '-'} / du_can_cu={r['du_can_cu']}"
        if kind == CHUA_DU:
            r.update(
                ma_attack_ky_vong="",
                du_can_cu="khong",
                ma_chap_nhan="",
                ma_phu_de_xuat="",
            )
        r["trang_thai_ra_soat"] = "thay_duyet"
        r["ly_do_ra_soat"] = f"{note} ({NGAY}) Rà soát trước đó: {r['ly_do_ra_soat']}"
        new = f"{r['ma_attack_ky_vong'] or '-'} / du_can_cu={r['du_can_cu']}"
        print(f"{r['alert_id']}: {old}  ->  {new}")

    with open(srs.LABELS_V2, "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)
    print(f"{len(rows)} nhãn -> {srs.LABELS_V2.relative_to(srs.ROOT)}")


if __name__ == "__main__":
    main()
