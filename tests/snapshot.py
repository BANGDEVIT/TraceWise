"""So dữ liệu với bản chụp đã lưu trong tests/snapshots/ (test hợp đồng: hành vi không được đổi).

Bản chụp chỉ được ghi lại khi CỐ Ý đổi hành vi, bằng biến môi trường UPDATE_SNAPSHOTS=1:
    PowerShell:  $env:UPDATE_SNAPSHOTS = "1"; python -m pytest tests/test_contract.py; Remove-Item Env:UPDATE_SNAPSHOTS
    bash:        UPDATE_SNAPSHOTS=1 python -m pytest tests/test_contract.py
"""

import difflib
import json
import os
from pathlib import Path

SNAPSHOT_DIR = Path(__file__).parent / "snapshots"


def canonical(data) -> str:
    """Một cách viết JSON duy nhất: sắp khóa, thụt 1, giữ tiếng Việt."""
    return (
        json.dumps(data, ensure_ascii=False, indent=1, sort_keys=True, default=str)
        + "\n"
    )


def assert_snapshot(name: str, data) -> None:
    path = SNAPSHOT_DIR / f"{name}.json"
    text = canonical(data)
    if os.environ.get("UPDATE_SNAPSHOTS") == "1":
        SNAPSHOT_DIR.mkdir(exist_ok=True)
        path.write_text(
            text, encoding="utf-8", newline="\n"
        )  # cùng LF trên Windows và Linux
        return
    assert path.exists(), (
        f"Chưa có bản chụp {path.name}. Ghi lần đầu bằng UPDATE_SNAPSHOTS=1 (xem đầu tests/snapshot.py)."
    )
    expected = path.read_text(encoding="utf-8")
    if text != expected:
        diff = difflib.unified_diff(
            expected.splitlines(keepends=True),
            text.splitlines(keepends=True),
            "bản chụp",
            "hiện tại",
            n=2,
        )
        shown = "".join(list(diff)[:80])
        raise AssertionError(f"Hành vi đã đổi so với {path.name}:\n{shown}")
