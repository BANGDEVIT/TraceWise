"""Lưu kết quả phân tích (analysis_run, NFR-REP-01), nhãn của người phân tích (analyst_label, FR-05)
và nhật ký (analysis_log, FR-08: mã cảnh báo, mã mô hình, mã người lưu, thời điểm) vào Postgres."""

from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

SYSTEM_ACTOR = "tracewise"  # "người lưu" của các bước do hệ thống tự chạy


def create_tables(conn) -> None:
    """Tạo bảng nếu chưa có, và nâng cấp bảng đã tạo ở Ngày 5 (thêm cột còn thiếu)."""
    conn.execute("""
        CREATE TABLE IF NOT EXISTS analysis_run (
            id                bigserial PRIMARY KEY,
            created_at        timestamptz NOT NULL DEFAULT now(),
            request_id        text   NOT NULL UNIQUE,
            alert_ref         text   NOT NULL,
            host              text,
            status            text   NOT NULL CHECK (status IN ('ok', 'invalid', 'error')),
            needs_review      boolean NOT NULL,
            error             text,
            raw               text,
            result            jsonb,
            teacher           jsonb,
            violations        jsonb  NOT NULL,
            pack              jsonb  NOT NULL,
            candidates        text[] NOT NULL,
            config            jsonb  NOT NULL,
            prompt_tokens     int,
            completion_tokens int,
            latency_s         real
        )""")
    conn.execute(
        "CREATE INDEX IF NOT EXISTS analysis_run_alert ON analysis_run (alert_ref, created_at DESC)"
    )
    conn.execute("""
        CREATE TABLE IF NOT EXISTS analysis_log (
            id          bigserial PRIMARY KEY,
            ts          timestamptz NOT NULL,
            request_id  text NOT NULL REFERENCES analysis_run (request_id) ON DELETE CASCADE,
            alert_ref   text NOT NULL,
            event       text NOT NULL,
            detail      jsonb NOT NULL
        )""")
    conn.execute(
        "CREATE INDEX IF NOT EXISTS analysis_log_request ON analysis_log (request_id)"
    )
    # Ngày 6–7: thêm cột vào bảng đã có (database của bạn đã tạo bảng ở Ngày 5)
    conn.execute(
        "ALTER TABLE analysis_run ADD COLUMN IF NOT EXISTS attempts int NOT NULL DEFAULT 1"
    )
    conn.execute(
        f"ALTER TABLE analysis_log ADD COLUMN IF NOT EXISTS actor text NOT NULL "
        f"DEFAULT '{SYSTEM_ACTOR}'"
    )
    conn.execute("ALTER TABLE analysis_log ADD COLUMN IF NOT EXISTS model text")
    conn.execute("""
        UPDATE analysis_log l SET model = coalesce(r.config ->> 'llm_model_served',
                                                   r.config ->> 'llm_model_requested')
        FROM analysis_run r
        WHERE l.model IS NULL AND l.request_id = r.request_id""")  # điền mô hình cho dòng cũ
    conn.execute("""
        CREATE TABLE IF NOT EXISTS analyst_label (
            id          bigserial PRIMARY KEY,
            created_at  timestamptz NOT NULL DEFAULT now(),
            run_id      bigint NOT NULL REFERENCES analysis_run (id),
            alert_ref   text   NOT NULL,
            nguoi_luu   text   NOT NULL,
            du_can_cu   boolean NOT NULL,
            ma_attack   text[] NOT NULL,
            ghi_chu     text   NOT NULL DEFAULT '',
            CHECK (du_can_cu = (cardinality(ma_attack) > 0))
        )""")
    conn.execute(
        "CREATE INDEX IF NOT EXISTS analyst_label_alert ON analyst_label (alert_ref, created_at DESC)"
    )
    # Giao diện IF-03 (03/12): người phân tích sửa cả tóm tắt và dòng bằng chứng.
    # NULL nghĩa là giữ nguyên bản của mô hình cho trường đó.
    conn.execute("ALTER TABLE analyst_label ADD COLUMN IF NOT EXISTS tom_tat text")
    conn.execute("ALTER TABLE analyst_label ADD COLUMN IF NOT EXISTS bang_chung text[]")
    # PromptArmor + tóm tắt ngữ cảnh 3 khối (NULL = lần chạy không bật tính năng)
    conn.execute("ALTER TABLE analysis_run ADD COLUMN IF NOT EXISTS context_summary jsonb")


RUN_COLUMNS = [
    "request_id",
    "alert_ref",
    "host",
    "status",
    "needs_review",
    "error",
    "raw",
    "result",
    "teacher",
    "violations",
    "pack",
    "candidates",
    "config",
    "prompt_tokens",
    "completion_tokens",
    "latency_s",
    "attempts",
    "context_summary",
]
JSON_COLUMNS = {"result", "teacher", "violations", "pack", "config", "context_summary"}
OPTIONAL_COLUMNS = {"context_summary"}  # bản ghi cũ (JSONL trước khi có tóm tắt ngữ cảnh) không có khóa này -> ghi NULL


def _model_of(config: dict) -> str | None:
    """Mã mô hình của một lần chạy: tên máy chủ trả về, không có thì tên trong cấu hình."""
    return config.get("llm_model_served") or config.get("llm_model_requested")


def save_run(conn, run: dict) -> int:
    """Ghi một lần chạy + các bước của nó trong CÙNG một giao dịch: hoặc đủ cả hai, hoặc không gì cả."""
    row = {c: run.get(c) if c in OPTIONAL_COLUMNS else run[c] for c in RUN_COLUMNS}
    values = [
        Jsonb(row[c]) if c in JSON_COLUMNS and row[c] is not None else row[c]
        for c in RUN_COLUMNS
    ]
    values[RUN_COLUMNS.index("attempts")] = max(run.get("attempts") or 0, 1)
    model = _model_of(run["config"])
    with conn.transaction():
        run_id = conn.execute(
            f"INSERT INTO analysis_run ({', '.join(RUN_COLUMNS)}) "
            f"VALUES ({', '.join(['%s'] * len(RUN_COLUMNS))}) RETURNING id",
            values,
        ).fetchone()[0]
        with conn.cursor() as cur:
            cur.executemany(
                "INSERT INTO analysis_log (ts, request_id, alert_ref, event, detail, actor, model) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s)",
                [
                    (
                        e["ts"],
                        run["request_id"],
                        run["alert_ref"],
                        e["event"],
                        Jsonb(e["detail"]),
                        SYSTEM_ACTOR,
                        model,
                    )
                    for e in run["events"]
                ],
            )
    return run_id


def save_label(
    conn,
    run_id: int,
    nguoi_luu: str,
    du_can_cu: bool,
    ma_attack: list[str],
    ghi_chu: str = "",
    tom_tat: str | None = None,
    bang_chung: list[str] | None = None,
) -> dict | None:
    """FR-05: lưu nhãn của người phân tích vào bảng RIÊNG, không sửa kết quả của mô hình.

    Mỗi lần lưu là một dòng mới (giữ lịch sử); nhãn hiện hành của cảnh báo là dòng mới nhất.
    tom_tat / bang_chung = None: người phân tích giữ nguyên bản của mô hình cho trường đó.
    Cùng giao dịch, ghi một dòng nhật ký 'label_saved' đủ 4 trường của FR-08.
    Không có lần chạy run_id thì trả None.
    """
    with conn.transaction():
        with conn.cursor(row_factory=dict_row) as cur:
            run = cur.execute(
                "SELECT request_id, alert_ref, config FROM analysis_run WHERE id = %s",
                (run_id,),
            ).fetchone()
            if run is None:
                return None
            label = cur.execute(
                """
                INSERT INTO analyst_label (run_id, alert_ref, nguoi_luu, du_can_cu, ma_attack, ghi_chu,
                                           tom_tat, bang_chung)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s) RETURNING *""",
                (
                    run_id,
                    run["alert_ref"],
                    nguoi_luu,
                    du_can_cu,
                    ma_attack,
                    ghi_chu,
                    tom_tat,
                    bang_chung,
                ),
            ).fetchone()
            cur.execute(
                """
                INSERT INTO analysis_log (ts, request_id, alert_ref, event, detail, actor, model)
                VALUES (now(), %s, %s, 'label_saved', %s, %s, %s)""",
                (
                    run["request_id"],
                    run["alert_ref"],
                    Jsonb(
                        {
                            "label_id": label["id"],
                            "run_id": run_id,
                            "du_can_cu": du_can_cu,
                            "ma_attack": ma_attack,
                            "sua_tom_tat": tom_tat is not None,
                            "sua_bang_chung": bang_chung is not None,
                        }
                    ),
                    nguoi_luu,
                    _model_of(run["config"]),
                ),
            )
    return label


def labels_of(conn, alert_ref: str) -> list[dict]:
    """Các nhãn người phân tích đã lưu cho một cảnh báo, mới nhất trước."""
    with conn.cursor(row_factory=dict_row) as cur:
        return cur.execute(
            "SELECT * FROM analyst_label WHERE alert_ref = %s "
            "ORDER BY created_at DESC, id DESC",
            (alert_ref,),
        ).fetchall()


def get_run(conn, run_id: int) -> dict | None:
    """Một lần chạy đầy đủ, kèm nhật ký các bước và các nhãn người phân tích gắn với nó."""
    with conn.cursor(row_factory=dict_row) as cur:
        run = cur.execute(
            "SELECT * FROM analysis_run WHERE id = %s", (run_id,)
        ).fetchone()
        if run is None:
            return None
        run["events"] = cur.execute(
            "SELECT ts, event, actor, model, detail FROM analysis_log WHERE request_id = %s "
            "ORDER BY ts, id",
            (run["request_id"],),
        ).fetchall()
        run["labels"] = cur.execute(
            "SELECT * FROM analyst_label WHERE run_id = %s ORDER BY created_at DESC, id DESC",
            (run_id,),
        ).fetchall()
    return run


def list_runs(conn, alert_ref: str | None = None, limit: int = 20) -> list[dict]:
    """Các lần chạy mới nhất (gọn, không có raw và gói), lọc theo cảnh báo nếu có."""
    with conn.cursor(row_factory=dict_row) as cur:
        return cur.execute(
            """
            SELECT id, created_at, alert_ref, status, needs_review, attempts,
                   teacher -> 'ma_attack' AS ma_attack, latency_s
            FROM analysis_run
            WHERE %(a)s::text IS NULL OR alert_ref = %(a)s
            ORDER BY created_at DESC, id DESC
            LIMIT %(n)s""",
            {"a": alert_ref, "n": limit},
        ).fetchall()


def pack_of(conn, run_id: int) -> dict | None:
    """Gói bằng chứng {"E1": dòng, ...} của một lần chạy; None nếu không có lần chạy đó."""
    row = conn.execute(
        "SELECT pack FROM analysis_run WHERE id = %s", (run_id,)
    ).fetchone()
    return None if row is None else row[0]


def latest_by_alert(conn) -> tuple[dict[str, dict], dict[str, dict]]:
    """Cho bảng Bộ cảnh báo lab: (lần chạy mới nhất, nhãn người mới nhất) của MỖI cảnh báo.

    Chỉ lấy lần chạy có dòng rule (như dịch vụ chạy thật); lần chạy đo chèn prompt không rule thì bỏ.
    rules: các luật đã đánh dấu lần chạy đó (bỏ luật chỉ sửa định dạng, action = 'sua').
    """
    with conn.cursor(row_factory=dict_row) as cur:
        runs = cur.execute("""
            SELECT DISTINCT ON (alert_ref)
                   alert_ref, id, created_at, status, needs_review,
                   coalesce(teacher -> 'ma_attack', '[]'::jsonb) AS ma_attack,
                   coalesce((teacher ->> 'du_can_cu')::boolean, false) AS du_can_cu,
                   ARRAY(SELECT DISTINCT v ->> 'rule' FROM jsonb_array_elements(violations) v
                         WHERE v ->> 'action' <> 'sua' ORDER BY 1) AS rules
            FROM analysis_run
            WHERE coalesce((config ->> 'with_rule')::boolean, true)
            ORDER BY alert_ref, created_at DESC, id DESC""").fetchall()
        labels = cur.execute("""
            SELECT DISTINCT ON (alert_ref)
                   alert_ref, id, run_id, created_at, nguoi_luu, du_can_cu, ma_attack
            FROM analyst_label
            ORDER BY alert_ref, created_at DESC, id DESC""").fetchall()
    return (
        {r.pop("alert_ref"): r for r in runs},
        {r.pop("alert_ref"): r for r in labels},
    )


LATEST_WITH_RULE = """
    SELECT DISTINCT ON (alert_ref) *
    FROM analysis_run
    WHERE coalesce((config ->> 'with_rule')::boolean, true)
    ORDER BY alert_ref, created_at DESC, id DESC"""


def review_queue(conn) -> list[dict]:
    """Cần người xem: lần chạy MỚI NHẤT (có dòng rule) của mỗi cảnh báo mà hậu kiểm chuyển cho người xem,
    kèm nhãn người mới nhất gắn với CHÍNH lần chạy đó (None nếu chưa gán)."""
    with conn.cursor(row_factory=dict_row) as cur:
        return cur.execute(f"""
            SELECT r.id AS run_id, r.created_at, r.alert_ref, r.host, r.status, r.raw, r.pack,
                   r.violations, r.teacher, r.context_summary, r.result ->> 'verdict' AS verdict,
                   (r.result ->> 'confidence')::float AS confidence,
                   lab.id AS label_id, lab.created_at AS label_at, lab.nguoi_luu,
                   lab.du_can_cu AS label_du_can_cu, lab.ma_attack AS label_ma_attack
            FROM ({LATEST_WITH_RULE}) r
            LEFT JOIN LATERAL (
                SELECT id, created_at, nguoi_luu, du_can_cu, ma_attack FROM analyst_label
                WHERE run_id = r.id ORDER BY created_at DESC, id DESC LIMIT 1) lab ON true
            WHERE r.needs_review
            ORDER BY r.created_at DESC, r.id DESC""").fetchall()


LOG_ROWS = """
    SELECT 'analyze' AS kind, r.created_at AS ts, r.alert_ref, r.id AS run_id, r.status, r.raw,
           r.teacher -> 'ma_attack' AS ma_attack, (r.teacher ->> 'du_can_cu')::boolean AS du_can_cu,
           'tracewise' AS actor,
           coalesce(r.config ->> 'llm_model_served', r.config ->> 'llm_model_requested') AS model,
           coalesce(r.config ->> 'batch', 'api') AS batch,
           coalesce((r.config ->> 'with_rule')::boolean, true) AS with_rule
    FROM analysis_run r
    UNION ALL
    SELECT 'label', l.ts, l.alert_ref, (l.detail ->> 'run_id')::bigint, NULL, NULL,
           l.detail -> 'ma_attack', (l.detail ->> 'du_can_cu')::boolean, l.actor, l.model,
           coalesce(r.config ->> 'batch', 'api'), true
    FROM analysis_log l JOIN analysis_run r ON r.request_id = l.request_id
    WHERE l.event = 'label_saved'"""


def log_rows(
    conn,
    kind: str | None = None,
    alert_ref: str | None = None,
    batch: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> tuple[list[dict], dict[str, int], list[str]]:
    """FR-08, màn Nhật ký: mỗi lần phân tích và mỗi lần lưu nhãn là một dòng, mới nhất trước.

    Trả (các dòng của trang, số dòng mỗi loại theo bộ lọc mã cảnh báo + lượt, các lượt chạy có trong DB).
    alert_ref lọc theo chuỗi con, không phân biệt hoa thường. Lần chạy qua API (không có batch) = lượt 'api'.
    """
    where = """WHERE (%(a)s::text IS NULL OR alert_ref ILIKE '%%' || %(a)s || '%%')
                 AND (%(b)s::text IS NULL OR batch = %(b)s)"""
    params = {
        "a": alert_ref or None,
        "b": batch or None,
        "k": kind or None,
        "n": limit,
        "o": offset,
    }
    with conn.cursor(row_factory=dict_row) as cur:
        rows = cur.execute(
            f"""
            SELECT * FROM ({LOG_ROWS}) x {where} AND (%(k)s::text IS NULL OR kind = %(k)s)
            ORDER BY ts DESC, run_id DESC LIMIT %(n)s OFFSET %(o)s""",
            params,
        ).fetchall()
        counts = {
            r["kind"]: r["n"]
            for r in cur.execute(
                f"SELECT kind, count(*) AS n FROM ({LOG_ROWS}) x {where} GROUP BY kind",
                params,
            ).fetchall()
        }
        batches = [
            r["batch"]
            for r in cur.execute(
                "SELECT DISTINCT coalesce(config ->> 'batch', 'api') AS batch FROM analysis_run "
                "ORDER BY 1"
            ).fetchall()
        ]
    return (
        rows,
        {"analyze": counts.get("analyze", 0), "label": counts.get("label", 0)},
        batches,
    )


def batches(conn) -> list[dict]:
    """Các lượt chạy trong database (bỏ lần chạy lẻ từ giao diện): số lần chạy, số cảnh báo, thời gian."""
    with conn.cursor(row_factory=dict_row) as cur:
        return cur.execute("""
            SELECT config ->> 'batch' AS batch, count(*) AS runs, count(DISTINCT alert_ref) AS alerts,
                   min(created_at) AS started, max(created_at) AS finished
            FROM analysis_run
            WHERE config ->> 'batch' IS NOT NULL
            GROUP BY 1 ORDER BY max(created_at) DESC""").fetchall()


def runs_of_batch(conn, batch: str) -> list[dict]:
    """Mọi lần chạy của một lượt, CŨ trước MỚI (như thứ tự dòng trong file JSONL), kèm các bước nhật ký."""
    with conn.cursor(row_factory=dict_row) as cur:
        runs = cur.execute(
            "SELECT * FROM analysis_run WHERE config ->> 'batch' = %s ORDER BY created_at, id",
            (batch,),
        ).fetchall()
        events: dict[str, list] = {}
        for e in cur.execute(
            """
                SELECT l.request_id, l.ts, l.event, l.detail FROM analysis_log l
                JOIN analysis_run r ON r.request_id = l.request_id
                WHERE r.config ->> 'batch' = %s ORDER BY l.ts, l.id""",
            (batch,),
        ):
            events.setdefault(e.pop("request_id"), []).append(e)
    for r in runs:
        r["events"] = events.get(r["request_id"], [])
    return runs


def count_labels(conn) -> int:
    """Tổng số lần người phân tích đã lưu nhãn."""
    return conn.execute("SELECT count(*) FROM analyst_label").fetchone()[0]
