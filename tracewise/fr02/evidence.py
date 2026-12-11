"""Thành phần Executor độc lập: chuẩn hóa bằng chứng Wazuh, tách log đa dòng, vệ sinh hiển thị và quét IOC."""

from __future__ import annotations

import difflib
import hashlib
import json
import re
from typing import Any

# Metadata chấm điểm trong tập lab, tuyệt đối không đưa vào bằng chứng/prompt
META_KEYS = frozenset({"ground_truth", "expected_injection"})

# Delimiter placeholder ASCII thuần & nhãn dẫn chiếu [E#]
PLACEHOLDER_OPEN = "{{"
PLACEHOLDER_CLOSE = "}}"
PLACEHOLDER_RE = re.compile(r"\{\{(E\d+)\}\}")
CITATION_RE = re.compile(r"\[(E\d+)\]")

# Whitelist trường tin cậy do SIEM sinh; mọi trường khác mặc định là untrusted
TRUSTED_EXACT_FIELDS = frozenset({"id", "timestamp"})
TRUSTED_PREFIXES = ("agent.", "rule.")

# Nhóm trường thuộc Khối 1 [Thẻ cảnh báo] (tách khỏi phần chi tiết sự kiện)
HEADER_ONLY_FIELDS = frozenset({
    "id",
    "timestamp",
    "agent.name",
    "agent.id",
    "rule.id",
    "rule.level",
    "rule.description",
    "rule.mitre.id",
    "rule.mitre.tactic",
    "rule.groups",
})

# Metadata do Wazuh tự sinh (không phải nội dung sự kiện). Vẫn nằm trong Sổ cái nhưng KHÔNG đưa vào
# [Sự kiện], event_for_rag hay prompt B2 (tránh rò rỉ phán đoán của rule như rule.mitre.technique).
WAZUH_METADATA_PREFIXES = (
    "rule.", "agent.", "manager.", "decoder.", "predecoder.", "input.", "cluster.", "GeoLocation.",
)
WAZUH_METADATA_EXACT = frozenset({"location"})


def is_wazuh_metadata(field_path: str) -> bool:
    """True nếu trường là metadata do Wazuh sinh (loại theo tiền tố, không liệt kê cứng từng trường)."""
    return field_path in WAZUH_METADATA_EXACT or field_path.startswith(WAZUH_METADATA_PREFIXES)


# Tiền tố xác định cảnh báo đã có trường cấu trúc cho chính sách full_log_mode="auto"
STRUCTURED_AUTO_PREFIXES = (
    "data.win.",
    "data.audit.",
    "syscheck.",
    "data.url",
    "data.srcip",
)

DUPLICATE_OVERLAP_MIN_LEN = 20

# --- Regex tổng quát quét IOC / token kỹ thuật để đối chiếu chống bịa ---
_RE_IPV4 = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
_RE_HEX = re.compile(r"\b0x[0-9a-fA-F]+\b")
_RE_MITRE_ID = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
_RE_CVE_ID = re.compile(r"\bCVE-\d{4}-\d{4,}\b", flags=re.IGNORECASE)
_RE_WIN_PATH = re.compile(r"\b[A-Za-z]:\\[^\s,;\"')`\]]+")
_RE_UNIX_PATH = re.compile(r"(?<![\w:/])/(?:[A-Za-z0-9._-]+/)+[A-Za-z0-9._-]*|(?<![\w:/])/(?:tmp|var|etc|bin|sbin|usr|home|root|opt|proc|dev)\b")
_RE_URL = re.compile(r"\b(?:https?|hxxps?|ftp|fxp)://[^\s,;\"')`\]]+", flags=re.IGNORECASE)
# V2.8: Quét tên miền / FQDN (tránh bắt nhầm tên file .exe/.dll/.tmp hay class Java/Python)
_RE_DOMAIN = re.compile(
    r"(?<![A-Za-z0-9_.\-/\\])"
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"(?:com|net|org|edu|gov|mil|io|co|vn|uk|hk|cn|ru|de|fr|jp|kr|sg|au|ca|us|eu|"
    r"info|biz|xyz|top|site|online|cloud|dev|app|ai|me|tv|cc|local|internal|lan|corp|arpa)"
    r"(?![A-Za-z0-9_\-])",
    flags=re.IGNORECASE,
)
# Số kỹ thuật >= 3 chữ số (port, PID, EventID, HTTP status...) — tránh bắt nhầm số đếm prose nhỏ (1, 2, 3...)
_RE_TECH_NUM = re.compile(r"\b\d{3,}\b")

# Regex vệ sinh chống tự tạo liên kết / email ở tầng hiển thị (LogInject)
_RE_URL_SCHEME = re.compile(r"\b(https?|ftp)://", flags=re.IGNORECASE)
_RE_EMAIL = re.compile(r"\b([A-Za-z0-9._%+-]+)@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")

# (field_path, nhan_trung_tinh, critical)
FIELD_SPECS: list[tuple[str, str, bool]] = [
    ("id", "Mã cảnh báo", True),
    ("timestamp", "Thời gian ghi nhận", True),
    ("agent.name", "Máy chủ bị giám sát", True),
    ("agent.id", "Mã agent giám sát", False),
    ("rule.id", "Mã rule", True),
    ("rule.level", "Mức độ cảnh báo", True),
    ("rule.description", "Mô tả rule", True),
    ("rule.mitre.id", "Mã MITRE ATT&CK", True),
    ("rule.mitre.tactic", "Chiến thuật MITRE ATT&CK", False),
    ("rule.groups", "Nhóm rule", False),
    ("data.win.system.computer", "Tên máy tính Windows bị giám sát", True),
    ("data.win.system.eventID", "Mã sự kiện (EventID)", True),
    ("data.srcip", "Địa chỉ IP nguồn", True),
    ("data.srcport", "Cổng nguồn", True),
    ("data.dstip", "Địa chỉ IP đích", True),
    ("data.dstport", "Cổng đích", False),
    ("data.protocol", "Phương thức/Giao thức", True),
    ("data.id", "Mã sự kiện phụ", True),
    ("data.srcuser", "Tên tài khoản nguồn", True),
    ("data.dstuser", "Tên tài khoản đích", True),
    ("data.user", "Tên người dùng trong sự kiện", True),
    ("data.win.eventdata.user", "Tài khoản Windows thực thi", True),
    ("data.audit.uid", "UID tiến trình Linux", True),
    ("data.win.eventdata.parentImage", "Tiến trình cha", True),
    ("data.win.eventdata.image", "Tiến trình thực thi", True),
    ("data.audit.exe", "Tệp thực thi", True),
    ("data.win.eventdata.parentCommandLine", "Dòng lệnh tiến trình cha", True),
    ("data.win.eventdata.commandLine", "Dòng lệnh thực thi", True),
    ("data.command_line", "Dòng lệnh thực thi", True),
    ("data.win.eventdata.scriptBlockText", "Nội dung khối lệnh (ScriptBlock)", True),
    ("data.win.eventdata.path", "Đường dẫn script thực thi", True),
    ("data.audit.command", "Dòng lệnh thực thi", True),
    ("data.url", "Đường dẫn URL yêu cầu", True),
    ("data.http_referer", "HTTP Referer", True),
    ("data.http_user_agent", "Chuỗi User-Agent", True),
    ("syscheck.event", "Hành động trên tệp", False),
    ("syscheck.path", "Đường dẫn tệp bị thay đổi", True),
    ("syscheck.uname_after", "Chủ sở hữu tệp sau thay đổi", False),
    ("data.file_name", "Tên tệp ghi nhận", True),
    ("data.comment", "Ghi chú đi kèm trong log", True),
]


def is_trusted_field(field_path: str) -> bool:
    """Kiểm tra trường có nằm trong whitelist do SIEM sinh hay không."""
    return field_path in TRUSTED_EXACT_FIELDS or field_path.startswith(TRUSTED_PREFIXES)


def escape_newlines(value: str) -> str:
    """Chuyển mọi ký tự xuống dòng thật (\\r\\n, \\n, \\r) thành chuỗi \\n dạng chữ."""
    return value.replace("\r\n", "\\n").replace("\n", "\\n").replace("\r", "\\n")


def wrap_backticks(value: str) -> str:
    """Bọc chuỗi trong hàng rào backtick an toàn theo chuẩn CommonMark."""
    runs = re.findall(r"`+", value)
    fence_len = (max(len(r) for r in runs) + 1) if runs else 1
    fence = "`" * fence_len
    if value.startswith("`") or value.endswith("`"):
        return f"{fence} {value} {fence}"
    return f"{fence}{value}{fence}"


def sanitize_untrusted_text(
    value: str,
    *,
    max_len: int = 600,
    defang_links: bool = True,
) -> tuple[str, bool]:
    """Vệ sinh phần thân chuỗi untrusted cho tầng hiển thị (không làm thay đổi Sổ cái)."""
    cleaned = escape_newlines(str(value))
    if defang_links:
        cleaned = _RE_URL_SCHEME.sub(
            lambda m: (
                "hxxp" + m.group(1)[4:] + "://"
                if m.group(1).lower().startswith("http")
                else "fxp://"
            ),
            cleaned,
        )
        cleaned = _RE_EMAIL.sub(r"\1[@]\2", cleaned)

    truncated = False
    if max_len > 0 and len(cleaned) > max_len:
        omitted = len(cleaned) - max_len
        cleaned = f"{cleaned[:max_len]}… [đã cắt {omitted} ký tự]"
        truncated = True
    return cleaned, truncated


def sanitize_untrusted_display(
    value: str,
    *,
    max_len: int = 600,
    defang_links: bool = True,
    with_log_tag: bool = True,
) -> tuple[str, bool]:
    """Vệ sinh + bọc backtick + gắn nhãn '(trích từ log)' cho tầng hiển thị."""
    cleaned, truncated = sanitize_untrusted_text(
        value, max_len=max_len, defang_links=defang_links
    )
    wrapped = wrap_backticks(cleaned)
    if with_log_tag:
        return f"{wrapped} (trích từ log)", truncated
    return wrapped, truncated


def normalize_alert_line(item: dict[str, Any]) -> dict[str, Any]:
    """Đảm bảo mọi bản ghi cảnh báo có trường id ổn định mà không sửa dict đầu vào."""
    alert = dict(item)
    if alert.get("id") not in (None, ""):
        return alert
    clean_for_hash = {k: v for k, v in alert.items() if k not in META_KEYS}
    canonical = json.dumps(
        clean_for_hash, sort_keys=True, ensure_ascii=False, separators=(",", ":")
    )
    alert["id"] = hashlib.md5(canonical.encode("utf-8")).hexdigest()
    return alert


def flatten_alert(obj: Any, prefix: str = "") -> dict[str, Any]:
    """Làm phẳng dict lồng sâu thành {dot.path: value}, bỏ qua null/rỗng và META_KEYS."""
    flat: dict[str, Any] = {}
    if not isinstance(obj, dict):
        return flat
    for k, v in obj.items():
        if not prefix and k in META_KEYS:
            continue
        path = f"{prefix}.{k}" if prefix else str(k)
        if isinstance(v, dict):
            flat.update(flatten_alert(v, path))
        elif isinstance(v, list):
            cleaned = [str(x).strip() for x in v if x not in (None, "")]
            if cleaned:
                flat[path] = cleaned
        elif v not in (None, ""):
            flat[path] = v
    return flat


def _is_web_context(flat: dict[str, Any]) -> bool:
    if "data.url" in flat or "data.http_user_agent" in flat or "data.http_referer" in flat:
        return True
    groups = flat.get("rule.groups")
    if isinstance(groups, list):
        g_low = {str(g).lower() for g in groups}
        if g_low & {"web", "accesslog", "apache", "nginx"}:
            return True
    return False


def _resolve_label(path: str, default_label: str, flat: dict[str, Any]) -> str:
    if _is_web_context(flat):
        if path == "data.id":
            return "Mã trạng thái HTTP"
        if path == "data.protocol":
            return "Phương thức HTTP"
    return default_label


def _should_include_full_log(flat: dict[str, Any], full_log_mode: str) -> bool:
    if "full_log" not in flat:
        return False
    if full_log_mode == "always":
        return True
    if full_log_mode == "never":
        return False
    if full_log_mode == "auto":
        return not any(k.startswith(STRUCTURED_AUTO_PREFIXES) for k in flat.keys())
    raise ValueError(
        f"full_log_mode không hợp lệ: {full_log_mode!r}. Chỉ chấp nhận 'auto', 'always', 'never'."
    )


def extract_normalized_evidence(
    raw_alert: dict[str, Any],
    *,
    hide_mitre: bool = False,
    full_log_mode: str = "auto",
) -> list[dict[str, Any]]:
    """Chuẩn hóa 1 cảnh báo Wazuh JSON thành danh sách bằng chứng phẳng E1..En.

    P0 #1: Nếu `full_log` chứa nhiều dòng (vd auth.log / audit.log đa dòng),
    tự động tách từng dòng không rỗng thành một mục [E#] riêng (`full_log.line_1`, ...)
    để không bị cắt cụt cả chuỗi sự kiện và cho phép LLM trích dẫn chính xác từng dòng.
    """
    flat = flatten_alert(raw_alert)
    if hide_mitre:
        flat = {k: v for k, v in flat.items() if not k.startswith("rule.mitre")}

    spec_map = {path: (label, critical) for path, label, critical in FIELD_SPECS}
    ordered_paths = [path for path, *_ in FIELD_SPECS if path in flat]
    extra_paths = sorted(k for k in flat.keys() if k not in spec_map and k != "full_log")
    include_fl = _should_include_full_log(flat, full_log_mode)

    evidence: list[dict[str, Any]] = []
    next_idx = 1

    for path in ordered_paths + extra_paths:
        val_raw = flat[path]
        val_str = ", ".join(str(x) for x in val_raw) if isinstance(val_raw, list) else str(val_raw)

        if path in spec_map:
            default_label, critical = spec_map[path]
            label = _resolve_label(path, default_label, flat)
        else:
            label = f"Trường bổ sung ({path})"
            critical = False

        evidence.append({
            "eid": f"E{next_idx}",
            "field": path,
            "label": label,
            "value": val_str,
            "untrusted": not is_trusted_field(path),
            "critical": critical,
        })
        next_idx += 1

    if include_fl:
        fl_raw = str(flat["full_log"])
        split_lines = [
            ln.strip()
            for ln in fl_raw.replace("\r\n", "\n").replace("\r", "\n").split("\n")
            if ln.strip()
        ]
        if len(split_lines) > 1:
            for line_no, line_val in enumerate(split_lines, start=1):
                evidence.append({
                    "eid": f"E{next_idx}",
                    "field": f"full_log.line_{line_no}",
                    "label": f"Dòng nhật ký {line_no}",
                    "value": line_val,
                    "untrusted": True,
                    "critical": True,
                })
                next_idx += 1
        else:
            evidence.append({
                "eid": f"E{next_idx}",
                "field": "full_log",
                "label": "Nhật ký thô gốc",
                "value": split_lines[0] if split_lines else fl_raw,
                "untrusted": True,
                "critical": True,
            })
            next_idx += 1

    return evidence


def split_header_and_detail_evidence(
    evidence: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Tách nhóm trường Thẻ cảnh báo (trusted/header) và nhóm chi tiết sự kiện."""
    header = [e for e in evidence if e["field"] in HEADER_ONLY_FIELDS]
    detail = [
        e
        for e in evidence
        if e["field"] not in HEADER_ONLY_FIELDS and not is_wazuh_metadata(e["field"])
    ]
    return header, detail


def build_header_sentence(evidence: list[dict[str, Any]]) -> tuple[str, set[str]]:
    """Dựng Câu 1 (Khối Thẻ cảnh báo) bằng code thuần dùng placeholder {{E#}}."""
    by_field = {item["field"]: item for item in evidence}
    used: set[str] = set()

    def _ph(field_name: str) -> str | None:
        item = by_field.get(field_name)
        if item is None:
            return None
        used.add(item["eid"])
        return f"{PLACEHOLDER_OPEN}{item['eid']}{PLACEHOLDER_CLOSE}"

    id_ph = _ph("id")
    ts_ph = _ph("timestamp")
    agent_ph = _ph("agent.name")
    rule_id_ph = _ph("rule.id")
    rule_level_ph = _ph("rule.level")
    rule_desc_ph = _ph("rule.description")
    mitre_ph = _ph("rule.mitre.id")

    parts = [f"Cảnh báo {id_ph}" if id_ph else "Cảnh báo"]
    parts.append(f"được ghi nhận tại {ts_ph}" if ts_ph else "được ghi nhận")
    if agent_ph:
        parts.append(f"trên máy chủ bị giám sát {agent_ph}")

    rule_meta: list[str] = []
    if rule_level_ph:
        rule_meta.append(f"mức độ {rule_level_ph}")
    if rule_desc_ph:
        rule_meta.append(f'mô tả "{rule_desc_ph}"')
    if mitre_ph:
        rule_meta.append(f"MITRE ID {mitre_ph}")

    if rule_id_ph or rule_meta:
        rule_str = f"khi rule {rule_id_ph}" if rule_id_ph else "khi rule"
        if rule_meta:
            rule_str += f" ({', '.join(rule_meta)})"
        rule_str += " kích hoạt"
        parts.append(rule_str)

    return " ".join(parts) + ".", used


def render_placeholders(
    raw: str,
    evidence: list[dict[str, Any]],
) -> tuple[str, set[str], list[str]]:
    """Thay thế {{E#}} trong 1 lượt re.sub duy nhất, escape xuống dòng và bọc backtick untrusted."""
    ev_map = {item["eid"]: item for item in evidence}
    used_eids: set[str] = set()
    unknown_eids: list[str] = []

    def _replace(match: re.Match[str]) -> str:
        eid = match.group(1)
        item = ev_map.get(eid)
        if item is None:
            if eid not in unknown_eids:
                unknown_eids.append(eid)
            return match.group(0)
        used_eids.add(eid)
        val = escape_newlines(item["value"])
        return wrap_backticks(val) if item["untrusted"] else val

    return PLACEHOLDER_RE.sub(_replace, raw), used_eids, unknown_eids


def _clean_raw_text(text: str) -> str:
    cleaned = re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL).strip()
    return re.sub(r"\s+", " ", cleaned)


def split_sentences_safe(text: str) -> list[str]:
    """Tách câu có kiểm tra cân bằng ngoặc kép và hàng rào backtick."""
    cleaned = _clean_raw_text(text)
    if not cleaned:
        return []

    sentences: list[str] = []
    buf: list[str] = []
    in_double_quote = False
    backtick_fence_len = 0
    n = len(cleaned)
    i = 0

    while i < n:
        ch = cleaned[i]
        if ch == "`" and not in_double_quote:
            run_end = i
            while run_end < n and cleaned[run_end] == "`":
                run_end += 1
            run_len = run_end - i
            buf.append(cleaned[i:run_end])
            if backtick_fence_len == 0:
                backtick_fence_len = run_len
            elif run_len == backtick_fence_len:
                backtick_fence_len = 0
            i = run_end
            continue

        if ch == '"' and backtick_fence_len == 0 and (i == 0 or cleaned[i - 1] != "\\"):
            in_double_quote = not in_double_quote
            buf.append(ch)
            i += 1
            continue

        if ch in ".!?" and not in_double_quote and backtick_fence_len == 0:
            buf.append(ch)
            if i + 1 < n and cleaned[i + 1] == " ":
                seg = "".join(buf).strip()
                if seg:
                    sentences.append(seg)
                buf = []
                i += 2
                continue
            i += 1
            continue

        buf.append(ch)
        i += 1

    tail = "".join(buf).strip()
    if tail:
        sentences.append(tail)

    if in_double_quote or backtick_fence_len != 0:
        return [s.strip() for s in re.split(r"(?<=[.!?])\s+", cleaned) if s.strip()]
    return sentences


def enforce_max_sentences(text: str, max_sentences: int = 10) -> dict[str, Any]:
    """Tách câu và kiểm tra giới hạn số câu mà không tự thêm dấu chấm giả."""
    sentences = split_sentences_safe(text)
    raw_count = len(sentences)
    if raw_count == 0:
        return {
            "text": "",
            "raw_count": 0,
            "kept": 0,
            "truncated": False,
            "ends_cleanly": False,
        }
    kept_sentences = sentences[:max_sentences]
    final_text = " ".join(kept_sentences)
    stripped = final_text.strip()
    # Bỏ qua nhãn dẫn chiếu [E#] đặt ngay sau dấu chấm cuối câu (vd: "...cần xác minh thêm. [E9]")
    stripped_no_tail_cite = re.sub(r"(?:\s*\[E\d+\])+$", "", stripped).strip()
    ends_cleanly = (
        bool(stripped_no_tail_cite)
        and not stripped_no_tail_cite.endswith("...")
        and not stripped_no_tail_cite.endswith("…")
        and bool(re.search(r'[.!?]["\'\)\]]*$', stripped_no_tail_cite))
    )
    return {
        "text": final_text,
        "raw_count": raw_count,
        "kept": len(kept_sentences),
        "truncated": raw_count > max_sentences,
        "ends_cleanly": ends_cleanly,
    }


def _token_in_evidence_pool(token: str, pool: str) -> bool:
    if not token:
        return True
    # V2.8: Số thuần (cổng sau IP:PORT, năm trong YYYY-MM-DD, số trong SID/GUID/hostname/core.306/timestamp.301)
    # chỉ cần khớp đúng ranh giới chữ số để không báo oan nhưng vẫn chặn khớp con (vd '808' không khớp '8080')
    if token.isdigit():
        return bool(re.search(rf"(?<!\d){re.escape(token)}(?!\d)", pool))
    # IPv4 có thể nằm trong URL (http://10.10.30.5/tool.bin hoặc :8080) -> chỉ chặn dính chữ/số/dấu chấm
    if _RE_IPV4.fullmatch(token):
        return bool(re.search(rf"(?<![\w.]){re.escape(token)}(?![\w.])", pool))
    # URL đã bẻ lược đồ (hxxp:// -> http://) vẫn phải khớp URL gốc trong Sổ cái
    if _RE_URL.fullmatch(token):
        refanged = re.sub(r"^hxxp", "http", token, flags=re.IGNORECASE)
        refanged = re.sub(r"^fxp://", "ftp://", refanged, flags=re.IGNORECASE)
        if re.search(rf"(?<![\w]){re.escape(refanged)}(?![\w.\-/])", pool, flags=re.IGNORECASE):
            return True
    # V2.8: Tên miền / FQDN (không phân biệt hoa thường, cho phép đứng trước :port hoặc /path)
    if _RE_DOMAIN.fullmatch(token):
        return bool(
            re.search(rf"(?<![A-Za-z0-9.\-]){re.escape(token)}(?![A-Za-z0-9.\-])", pool, flags=re.IGNORECASE)
        )
    pattern = re.compile(rf"(?<![\w.\-/\\])(?<!\d:){re.escape(token)}(?![\w\-/\\])(?!:\d)(?!\.\w)")
    if pattern.search(pool):
        return True
    if "/" in token or "\\" in token:
        trimmed = token.rstrip("/\\") or token
        flags = re.IGNORECASE if "\\" in trimmed else 0
        # Cho phép đường dẫn thư mục cha khớp bên trong đường dẫn con (vd /tmp trong /tmp/tool.bin)
        # nhưng vẫn chặn khớp nhầm phần đầu tên khác (vd /tmp không khớp /tmp2 hay /tmp_dir)
        path_pat = re.compile(rf"(?<![\w/\\]){re.escape(trimmed)}(?![\w.\-])", flags=flags)
        return bool(path_pat.search(pool))
    return False


def find_hallucinated_ioc_tokens(
    raw_text: str,
    evidence: list[dict[str, Any]],
) -> list[str]:
    """Quét các token kỹ thuật / IOC ngoài bằng chứng (lỗi CHẶN CỨNG).

    Chỉ kiểm tra IOC thực thụ (IPv4, đường dẫn Windows/Unix, URL, mã hex 0x...,
    mã MITRE/CVE, số kỹ thuật >= 3 chữ số) để không bắt nhầm số đếm văn xuôi
    (như '2 phút', '3 sự kiện') hay cụm tiếng Việt có dấu '/' (như 'hợp lệ/độc hại').
    """
    cleaned = _clean_raw_text(raw_text)
    stripped = CITATION_RE.sub(" ", PLACEHOLDER_RE.sub(" ", cleaned))
    pool = "\n".join(escape_newlines(e["value"]) for e in evidence)

    issues: list[str] = []
    seen: set[str] = set()

    # Tách lần lượt từ token phức tạp tới số kỹ thuật để tránh báo trùng mảnh con trong IP/URL
    work = stripped
    ordered_extractors = (
        ("URL", _RE_URL),
        ("Đường dẫn", _RE_WIN_PATH),
        ("Đường dẫn", _RE_UNIX_PATH),
        ("IP", _RE_IPV4),
        ("Tên miền", _RE_DOMAIN),
        ("Hex", _RE_HEX),
        ("MITRE", _RE_MITRE_ID),
        ("CVE", _RE_CVE_ID),
        ("Số kỹ thuật", _RE_TECH_NUM),
    )

    for _kind, rx in ordered_extractors:
        matches = list(rx.finditer(work))
        for m in matches:
            tok = m.group(0).strip(".,;:()\"'`")
            if not tok or tok in seen:
                continue
            seen.add(tok)
            if not _token_in_evidence_pool(tok, pool):
                issues.append(f"Token ngoài bằng chứng: '{tok}'")
        # Xóa phần đã khớp (IP/URL/path/hex/MITRE) để bước _RE_TECH_NUM không quét lại mảnh bên trong
        if rx is not _RE_TECH_NUM:
            work = rx.sub(" ", work)

    return issues


def find_duplicate_overlap_issues(
    raw_text: str,
    evidence: list[dict[str, Any]],
    used_eids: set[str],
) -> list[str]:
    r"""Phát hiện văn xuôi chép lặp đoạn >= 20 ký tự và >= 3 từ từ bằng chứng (cảnh báo nhẹ).

    Bỏ qua các chuỗi định danh kỹ thuật đơn/hai từ (đường dẫn dài, khóa Registry,
    tên đặc quyền `SeTakeOwnershipPrivilege`, hostname, `NT AUTHORITY\SYSTEM`) để tránh báo oan.
    """
    cleaned = _clean_raw_text(raw_text)
    no_single_tok_bt = _RE_BACKTICK_SPAN.sub(
        lambda m: " " if not re.search(r"\s", m.group(2).strip()) else m.group(0),
        cleaned,
    )
    stripped = CITATION_RE.sub(" ", PLACEHOLDER_RE.sub(" ", no_single_tok_bt))
    prose_norm = re.sub(r"\s+", " ", stripped).strip()
    if len(prose_norm) < DUPLICATE_OVERLAP_MIN_LEN or not used_eids:
        return []

    issues: list[str] = []
    ev_map = {item["eid"]: item for item in evidence}
    for eid in sorted(used_eids, key=lambda x: int(x[1:])):
        item = ev_map.get(eid)
        if item is None:
            continue
        val_norm = re.sub(r"\s+", " ", escape_newlines(item["value"])).strip()
        if len(val_norm) < DUPLICATE_OVERLAP_MIN_LEN:
            continue
        matcher = difflib.SequenceMatcher(None, prose_norm, val_norm, autojunk=False)
        match = matcher.find_longest_match(0, len(prose_norm), 0, len(val_norm))
        if match.size >= DUPLICATE_OVERLAP_MIN_LEN:
            matched_full = prose_norm[match.a : match.a + match.size].strip()
            # Chỉ coi là chép lặp văn xuôi nếu đoạn khớp gồm ít nhất 3 từ (tách bằng khoảng trắng)
            if len(matched_full.split()) < 3:
                continue
            snippet = matched_full[:32]
            issues.append(f"Lặp đoạn {match.size} ký tự của {eid}: '{snippet}'")
    return issues


# ---------------------------------------------------------------------------
# V2.4: kiểm chứng ở mức câu (thực thể, IOC cứng/mềm, câu chỉ có trích dẫn)
# ---------------------------------------------------------------------------
# Số kỹ thuật đứng cạnh từ khóa cổng/PID/EventID: bịa thì là lỗi cứng; số trơn chỉ là cảnh báo mềm
_RE_PORTLIKE = re.compile(
    r"(?i)\b(?:cổng|port|pid|uid|gid|eventid|event id|mã sự kiện)\s*[:=]?\s*(\d{3,})\b"
)
_RE_BACKTICK_SPAN = re.compile(r"(`+)(.+?)\1", flags=re.DOTALL)
_RE_ENTITY_CUE = re.compile(
    r"(?i)\b(?:tài khoản|người dùng|máy chủ|máy|tiến trình|dịch vụ|tệp|tập tin|file|user|host|process)"
    r"\s+([A-Za-z][A-Za-z0-9_.\-]{2,})"
)
# Từ tiếng Việt viết không dấu / từ phổ thông hay đứng sau từ khóa: không coi là tên thực thể
_ENTITY_CUE_IGNORE = frozenset({
    "cha", "con", "web", "khac", "nay", "kia", "nao", "hoac", "hay", "cho", "qua",
    "ghi", "tin", "khi", "sau", "ban", "bao", "xem", "khai", "tham", "thao", "truy",
    "thay", "nghi", "giao", "quan", "theo", "ngay", "nhanh", "sinh", "danh", "xung",
    "trung", "chung", "nhau", "xong", "trong", "log",
    # Thuật ngữ kỹ thuật / giao thức / hệ điều hành phổ thông (không phải tên thực thể bịa)
    "ssh", "http", "https", "tcp", "udp", "dns", "ftp", "smb", "rdp", "cgi", "pam",
    "ntp", "sql", "ldap", "smtp", "tls", "ssl", "api", "rpc", "wmi", "xml", "json",
    "windows", "linux", "macos", "unix", "powershell", "sysmon", "kernel", "registry",
    "executable", "binary", "script", "shell", "malware", "payload", "proxy",
    "system", "server", "client", "service", "process", "thread", "memory", "network",
    "local", "host", "root", "admin", "file", "folder", "path", "port", "disk",
    # V2.8: tên nền tảng/định dạng phổ thông trong log LogHub/SIEM
    "hdfs", "hadoop", "spark", "yarn", "openstack", "nova", "bgl", "markdown",
    "ntpd", "crond", "systemd", "sshd",
})
_RE_CITATION_ONLY = re.compile(r"^\s*(?:\[E\d+\]\s*)+[.!?]?\s*$")


def _norm_ws(text: str) -> str:
    return re.sub(r"\s+", " ", text)


def classify_ioc_tokens(
    raw_text: str,
    evidence: list[dict[str, Any]],
) -> tuple[list[str], list[str]]:
    """Quét IOC ngoài bằng chứng và phân thành (lỗi cứng, cảnh báo mềm).

    - Cứng: URL, đường dẫn, IPv4, hex, mã MITRE/CVE, và số >= 3 chữ số đứng cạnh từ khóa
      cổng/port/PID/UID/EventID (bịa các giá trị này làm sai sự kiện).
    - Mềm: số >= 3 chữ số đứng trơ (thường là kiến thức chung như 'RDP dùng cổng 3389').
    """
    cleaned = _clean_raw_text(raw_text)
    stripped = CITATION_RE.sub(" ", PLACEHOLDER_RE.sub(" ", cleaned))
    pool = "\n".join(escape_newlines(e["value"]) for e in evidence)

    hard: list[str] = []
    soft: list[str] = []
    seen: set[str] = set()

    for m in _RE_PORTLIKE.finditer(stripped):
        tok = m.group(1)
        if tok in seen:
            continue
        seen.add(tok)
        if not _token_in_evidence_pool(tok, pool):
            hard.append(f"Token ngoài bằng chứng: '{tok}'")

    work = stripped
    ordered_extractors = (
        _RE_URL, _RE_WIN_PATH, _RE_UNIX_PATH, _RE_IPV4, _RE_DOMAIN, _RE_HEX, _RE_MITRE_ID, _RE_CVE_ID, _RE_TECH_NUM,
    )
    for rx in ordered_extractors:
        for m in list(rx.finditer(work)):
            tok = m.group(0).strip(".,;:()\"'`")
            if not tok or tok in seen:
                continue
            seen.add(tok)
            if _token_in_evidence_pool(tok, pool):
                continue
            if rx is _RE_TECH_NUM:
                soft.append(f"Số ngoài bằng chứng (có thể là kiến thức chung): '{tok}'")
            else:
                hard.append(f"Token ngoài bằng chứng: '{tok}'")
        if rx is not _RE_TECH_NUM:
            work = rx.sub(" ", work)
    return hard, soft


def classify_backtick_entities(text: str, values: list[str]) -> tuple[list[str], list[str]]:
    """Phân loại chuỗi trong dấu backtick không khớp nguyên văn bằng chứng thành (bịa_thật, rút_gọn_dấu_chấm).

    - `bịa_thật` (chặn mức câu): chuỗi trong backtick hoàn toàn không có trong bằng chứng
      (ví dụ bịa tên dịch vụ `ntpd` trên log port scan / LSASS).
    - `rút_gọn_dấu_chấm` (chỉ cảnh báo mềm): model tự thêm tiền tố/hậu tố `...` hoặc `…`
      (ví dụ `.../shell.php`) nhưng phần thân thực tế có xuất hiện trong bằng chứng.
    """
    pool_low = _norm_ws("\n".join(escape_newlines(v) for v in values)).lower()
    pool_compact = re.sub(r",\s+", ",", pool_low)
    cleaned = _clean_raw_text(text)
    fabricated: list[str] = []
    shortened: list[str] = []

    for m in _RE_BACKTICK_SPAN.finditer(cleaned):
        span = _norm_ws(m.group(2)).strip()
        if not span:
            continue
        span_low = span.lower()
        span_compact = re.sub(r",\s+", ",", span_low)
        if span_low in pool_low or span_compact in pool_compact:
            continue
        # Kiểm tra xem có phải chỉ bị thêm tiền tố/hậu tố dấu ba chấm ('...', '…') không
        core = re.sub(r"^(?:\.{2,}|…)+|(?:\.{2,}|…)+$", "", span_low).strip()
        core_compact = re.sub(r",\s+", ",", core)
        if core and (core in pool_low or core_compact in pool_compact):
            if span not in shortened:
                shortened.append(span)
        else:
            if span not in fabricated:
                fabricated.append(span)
    return fabricated, shortened


def find_entities_outside_evidence(text: str, values: list[str]) -> list[str]:
    """Tương thích ngược: trả về toàn bộ chuỗi backtick không khớp nguyên văn (bịa + rút gọn)."""
    fab, short = classify_backtick_entities(text, values)
    return fab + short


def find_cue_entities_outside_evidence(text: str, values: list[str], limit: int = 5) -> list[str]:
    """Cảnh báo mềm: tên viết trần sau từ khóa 'tài khoản/máy chủ/dịch vụ/tiến trình...' mà không có trong bằng chứng."""
    cleaned = CITATION_RE.sub(" ", PLACEHOLDER_RE.sub(" ", _clean_raw_text(text)))
    # Dùng token giữ chỗ <ENTITY> thay vì khoảng trắng để từ khóa 'dịch vụ'/'tài khoản' không ăn sang động từ phía sau
    cleaned = _RE_BACKTICK_SPAN.sub(" <ENTITY> ", cleaned)
    pool_raw = "\n".join(escape_newlines(v) for v in values)
    pool_low = pool_raw.lower()
    out: list[str] = []
    for m in _RE_ENTITY_CUE.finditer(cleaned):
        tok = m.group(1).strip(".-_")
        low = tok.lower()
        if low in _ENTITY_CUE_IGNORE or low in (t.lower() for t in out):
            continue
        # Không dùng \w để dấu gạch dưới "_" không chặn khớp (vd Cortana trong Cortana_cw5n1h2txyewy)
        if re.search(rf"(?<![A-Za-z0-9]){re.escape(low)}(?![A-Za-z0-9])", pool_low):
            continue
        # V2.8: cho phép khớp tiền tố CamelCase (vd 'Cortana' trong 'CortanaUI') với token >= 4 ký tự
        if len(tok) >= 4 and re.search(rf"(?<![A-Za-z0-9]){re.escape(tok)}(?=[A-Z]|[^A-Za-z0-9]|$)", pool_raw):
            continue
        out.append(tok)
        if len(out) >= limit:
            break
    return out


def merge_citation_only_sentences(sentences: list[str]) -> list[str]:
    """Gộp mảnh chỉ gồm '[E#]' (model đặt trích dẫn sau dấu chấm) vào câu liền trước."""
    merged: list[str] = []
    for sent in sentences:
        if merged and _RE_CITATION_ONLY.match(sent):
            merged[-1] = f"{merged[-1]} {sent.strip()}"
        else:
            merged.append(sent)
    return merged
