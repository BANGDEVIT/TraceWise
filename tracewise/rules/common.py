"""Phần dùng chung của các luật: hằng số, cách ghi một vi phạm, hạ tin cậy, tách câu, tìm thực thể."""

import re

CONF_CAP = 0.5  # vi phạm luật 2–5 hoặc 10: độ tin cậy không được vượt mức này
MAX_SENTENCES = 10  # FR-02 / NFR-04
MAX_TECHNIQUES = 3

CITE = re.compile(r"\[(E\d+)\]")  # trích dẫn [E3] trong summary
SENTENCE_END = re.compile(r"(?<=[.!?\u2026])\s+")  # \u2026 là dấu "…"


def violation(rule, detail, action):
    """Một vi phạm: luật nào, chi tiết, đã xử lý thế nào."""
    return {"rule": rule, "detail": detail, "action": action}


def lower_confidence(res):
    """Vi phạm nặng: độ tin cậy không được vượt CONF_CAP."""
    res["confidence"] = min(res["confidence"], CONF_CAP)


def sentences(summary):
    """Tách summary thành câu (theo dấu . ! ? … rồi khoảng trắng)."""
    return [s for s in SENTENCE_END.split(summary.strip()) if s]


# ---------- thực thể trong tóm tắt (luật 5 và luật 11 dùng) ----------
ENTITY = {
    "IP": re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b"),
    "đường dẫn": re.compile(
        r"\b[A-Za-z]:\\[^\s\"',;()]+|(?<![\w.])/(?:[\w.-]+/)+[\w.-]+"
    ),
    "tiến trình": re.compile(
        r"\b[\w-]+\.(?:exe|dll|ps1|bat|cmd|vbs|js|php|sh|py|sys)\b", re.I
    ),
    "người dùng": re.compile(
        r"(?<![\\\w:])[A-Za-z][\w.-]*\\[\w.$-]+"
        r"|(?:\buser|tài khoản|người dùng|account)\s+[\"'`]?([A-Za-z0-9._$-]{2,})(?=[\s,.;:)\]\"'`]|$)",
        re.I,
    ),
}


def entities(text):
    """Các (loại, giá trị) trông như IP, đường dẫn, tên tiến trình, tên người dùng trong text."""
    found = []
    for kind, rx in ENTITY.items():
        for m in rx.finditer(text):
            value = m.group(1) if m.lastindex else m.group(0)
            found.append((kind, value.rstrip(".")))
    return found


# text = "Tài khoản THESHIRE\\pgustavo chạy C:\\windows\\system32\\wsmprovhost.exe rồi whoami.exe. Script tải mã độc từ 10.10.30.5 về /tmp/tool.bin, người dùng admin đăng nhập."

# ('IP', '10.10.30.5')
# ('đường dẫn', 'C:\\windows\\system32\\wsmprovhost.exe')
# ('đường dẫn', '/tmp/tool.bin')
# ('tiến trình', 'wsmprovhost.exe')
# ('tiến trình', 'whoami.exe')
# ('người dùng', 'THESHIRE\\pgustavo')
# ('người dùng', 'admin')
