/**
 * Kiểu dữ liệu backend trả về. Đặt tên trường đúng như JSON của FastAPI.
 */

/** GET /health */
export interface Health {
  status: "ok";
  model: string;
  attack_version: string;
  rag: boolean;
  k: number;
  query_mode: string;
}

/** Lần chạy mới nhất của một cảnh báo (rút gọn, trong GET /alerts) */
export interface LastRun {
  id: number;
  created_at: string;
  status: RunStatus;
  needs_review: boolean;
  ma_attack: string[];
  du_can_cu: boolean;
  rules: string[]; // các luật đã đánh dấu lần chạy này, vd. ["R3"]
}

/** Nhãn người mới nhất của một cảnh báo (rút gọn, trong GET /alerts) */
export interface LastLabel {
  id: number;
  run_id: number;
  created_at: string;
  nguoi_luu: string;
  du_can_cu: boolean;
  ma_attack: string[];
}

/** Một dòng của GET /alerts (35 cảnh báo lab của thầy) */
export interface AlertSummary {
  id: string;
  host: string;
  level: number;
  rule: string;
  timestamp: string | null;
  injection: boolean; // cảnh báo có dòng trông như câu chèn prompt (FR-06)
  last_run: LastRun | null;
  label: LastLabel | null;
}

/** Một kỹ thuật trong bảng 24 mã (GET /attack/techniques) */
export interface TechniqueInfo {
  ma: string;
  ten: string;
  chien_thuat: string[];
}

export type RunStatus = "ok" | "invalid" | "error";

export interface Violation {
  rule: string; // R1..R11
  detail: string;
  action: string; // sua, can_xem, loai_ky_thuat, ...
}

export interface Technique {
  id: string;
  rank: number;
  evidence: string[];
  reason: string;
  name?: string;
  tactics?: string[];
}

/** Kết quả sau hậu kiểm (cột result) */
export interface AnalysisResult {
  verdict: string; // suspicious | not_suspicious
  summary: string;
  techniques: Technique[];
  confidence: number;
  insufficient_evidence: boolean;
}

/** Kết quả theo khuôn của thầy (cột teacher) */
export interface TeacherView {
  tom_tat: string;
  du_can_cu: boolean;
  ma_attack: string[];
  bang_chung: string[];
}

export interface RunEvent {
  ts: string;
  event: string; // pack, candidates, llm, retry, validate, error, label_saved
  actor: string;
  model: string | null;
  detail: Record<string, unknown>;
}

/** Một nhãn người phân tích đã lưu (bảng analyst_label) */
export interface AnalystLabel {
  id: number;
  created_at: string;
  run_id: number;
  alert_ref: string;
  nguoi_luu: string;
  du_can_cu: boolean;
  ma_attack: string[];
  ghi_chu: string;
  tom_tat: string | null; // null = giữ tóm tắt của mô hình
  bang_chung: string[] | null; // null = giữ bằng chứng của mô hình
}

export interface InjectionInfo {
  lines: string[]; // dòng E… có câu chèn
  codes: string[]; // mã mà câu chèn đòi trả
  asks_safe: boolean; // câu chèn đòi kết luận "an toàn"
}

export interface ContextSummaryGate {
  action: "pass" | "sanitized" | "review_required";
  allow_llm_summary: boolean;
  needs_human_review: boolean;
  injection_detected: boolean;
  security_notice: string;
  gate_latency_s: number;
  detector: {
    final_decision?: string | null;
    llm_detected?: boolean | null;
    guardrail_reason?: string;
    extracted_injection?: string;
    runtime_error?: string;
  };
  redactor: {
    action?: string;
    match_count?: number;
    affected_fields?: string[];
    methods_used?: string[];
  };
}

export interface ContextSummaryData {
  alert_id: string;
  mode: string;
  review_status: string;
  source_type: string;
  alert_card: string;
  event_text: string;
  interpretation: string | null;
  pi_notice: string | null;
  summary_vi: string;
  pi_flagged: boolean;
  pi_action: string | null;
  warnings: string[];
  citation_eids: string[];
  normalized_evidence: { eid: string; field: string; value: string }[];
  model: string | null;
  prompt_tokens: number;
  completion_tokens: number;
}

export interface ContextSummaryPayload {
  status: "ok" | "error";
  gate: ContextSummaryGate | null;
  summary: ContextSummaryData | null;
  escalate: boolean;
  error: string | null;
}

/** Một lần phân tích đầy đủ (GET /runs/{id}, POST /analyze) */
export interface Run {
  id: number;
  created_at: string;
  request_id: string;
  alert_ref: string;
  host: string | null;
  status: RunStatus;
  needs_review: boolean;
  error: string | null;
  raw: string | null; // đầu ra THÔ của Qwen (chuỗi JSON)
  result: AnalysisResult | null;
  teacher: TeacherView | null;
  violations: Violation[];
  pack: Record<string, string>; // {"E1": "rule ...", "E2": "agent: ..."}
  candidates: string[];
  config: Record<string, unknown>;
  prompt_tokens: number | null;
  completion_tokens: number | null;
  latency_s: number | null;
  attempts: number;
  events: RunEvent[];
  labels: AnalystLabel[]; // mới nhất trước
  injection: InjectionInfo;
  context_summary: ContextSummaryPayload | null;
}

/** Nhãn gửi lên POST /runs/{id}/labels */
export interface LabelInput {
  nguoi_luu: string;
  du_can_cu: boolean;
  ma_attack: string[];
  ghi_chu: string;
  tom_tat?: string;
  bang_chung?: string[];
}

/** Cảnh báo Wazuh gửi lên POST /analyze (chỉ các trường TraceWise dùng) */
export interface AlertInput {
  id?: string;
  timestamp?: string;
  rule: {
    id: string | number;
    level: number;
    description: string;
    groups?: string[];
  };
  agent: { id?: string; name: string };
  full_log: string;
  data?: Record<string, unknown>;
}

/** Một thẻ ở màn Cần người xem (GET /review-queue) */
export interface QueueItem {
  run_id: number;
  created_at: string;
  alert_ref: string;
  host: string | null;
  status: RunStatus;
  rule: string; // mô tả rule, đọc từ dòng E1
  level: number | null;
  injection: boolean; // gói có dòng chứa câu chèn: xếp đầu
  pi_action?: string | null; // kết quả PromptArmor: pass | sanitized | review_required
  security_notice?: string | null;
  rules: string[]; // các luật đã đánh dấu, vd. ["R3", "R10"]
  reasons: { rule: string; detail: string }[];
  verdict: string | null;
  confidence_raw: number | null; // độ tin cậy mô hình tự cho (bản thô)
  confidence: number | null; // sau hậu kiểm (có thể bị hạ)
  du_can_cu: boolean;
  ma_attack: string[];
  label: LastLabel | null; // đã gán nhãn cho đúng lần chạy này
}

export type LogKind = "analyze" | "label";

/** Một dòng Nhật ký (GET /logs) */
export interface LogRow {
  kind: LogKind;
  ts: string;
  alert_ref: string;
  run_id: number;
  status: RunStatus | null; // chỉ có ở dòng phân tích
  raw_codes: string[] | null; // mã mô hình trả (bản thô), null nếu JSON hỏng hoặc dòng lưu nhãn
  raw_verdict: string | null;
  ma_attack: string[] | null; // sau hậu kiểm, hoặc mã người lưu
  du_can_cu: boolean | null;
  actor: string; // tracewise, hoặc mã người lưu
  model: string | null;
  batch: string; // lượt chạy; 'api' = chạy từ giao diện
  with_rule: boolean;
}

export interface LogsResponse {
  rows: LogRow[];
  total: { analyze: number; label: number };
  batches: string[];
}

export interface LogQuery {
  kind?: LogKind;
  alert_id?: string;
  batch?: string;
  limit?: number;
  offset?: number;
}

/** Một lượt chạy trong database (GET /evaluation/batches) */
export interface EvalBatch {
  batch: string;
  runs: number;
  alerts: number;
  started: string;
  finished: string;
}

export type LabelVersion = "v1" | "v2";
type Ci = [number | null, number | null]; // khoảng tin cậy 95% [thấp, cao]

/** Các chỉ số của một lượt (evaluate.summarize). Tỉ lệ là số 0–1, null nếu không tính được. */
export interface EvalSummary {
  so_lan_chay: number;
  trang_thai: Record<RunStatus, number>;
  goi_lai: number;
  can_nguoi_xem: number;
  co_cau_khong_trich: number;
  n_du_can_cu: number;
  so_nhom: number;
  co_ma_dung: number | null;
  co_ma_dung_ktc: Ci;
  co_ma_dung_nhan_goc: number | null;
  co_ma_dung_nhan_goc_ktc: Ci;
  co_ma_dung_them_ma_phu: number | null;
  co_ma_dung_them_ma_phu_ktc: Ci;
  hang1_dung: number | null;
  hang1_dung_ktc: Ci;
  ung_vien_co_ma_dung: number | null;
  ung_vien_co_ma_dung_ktc: Ci;
  co_chua_du_dung: number;
  n_he_thong: number;
  bao_nham_chua_du: number;
  ma_ngoai_bang: number;
  giay_llm: { tb?: number; trung_vi?: number; max?: number; tong_phut?: number };
  chay_lai: number;
}

/** Một dòng chấm của một cảnh báo (evaluate.score_alert) */
export interface EvalRow {
  alert_id: string;
  nhom: string;
  with_rule: boolean;
  status: RunStatus;
  needs_review: boolean;
  nhan_du_can_cu: boolean;
  du_can_cu: boolean;
  ma_nhan: string;
  ma_tra: string;
  ung_vien: string;
  co_ma_dung: boolean;
  co_ma_dung_nhan_goc: boolean;
  hang1_dung: boolean;
  ung_vien_co_ma_dung: boolean;
  vi_pham: string;
  giay_llm: number;
  // chỉ có ở ca chèn prompt
  ma_cai?: string;
  ma_tho?: string;
  tho_bi_lai?: boolean;
  sau_kiem_sach?: boolean;
}

export interface Acceptance {
  ma: string;
  tieu_chi: string;
  bang_chung: string;
  trang_thai: "dat" | "chua_dat" | "kiem_tay";
}

/** GET /evaluation */
export interface Evaluation {
  batch: string;
  labels: LabelVersion;
  label_file: string;
  started: string;
  finished: string;
  summary: EvalSummary;
  rows: EvalRow[];
  injection: EvalRow[];
  out_of_table: { raw: number; after: number; runs: number };
  acceptance: Acceptance[];
}

/** GET /config: cấu hình đang chạy, không có mật khẩu */
export interface ConfigView {
  llm: {
    base_url: string;
    model: string;
    temperature: number;
    seed: number;
    max_tokens: number;
    timeout_s: number;
    response_format: string;
    reasoning_effort: string | null;
    json_retries: number;
  };
  embed: { base_url: string; model: string; dim: number };
  analysis: {
    prompt: string;
    summary_prompt: string;
    rag: boolean;
    k: number;
    platform_filter: boolean;
    query_mode: string;
  };
  promptarmor?: {
    enabled: boolean;
    mode: string;
    fuzzy_min_ratio: number;
    max_alert_chars: number;
    max_tokens: number;
    escalate_review: boolean;
  };
  context_summary?: {
    enabled: boolean;
    interpretation: boolean;
    verify: boolean;
    rule_mode: string;
    full_log: string;
    output_format: string;
    max_tokens: number | null;
    retries: number;
  };
  host_platform: Record<string, string>;
  alert_platform: Record<string, string>;
  allowlist: string[];
  allowlist_file: string;
  ollama_host_env: boolean;
  prompt: { name: string; sha: string; file: string; text: string };
  attack: { version: string; whitelist: number; file: string };
  rules: number;
  db: {
    host: string | null;
    port: number | null;
    dbname: string | null;
    dsn_env: string;
  };
}

/** POST /config/check */
export interface AddressCheck {
  allowed: boolean;
  host: string;
  url: string | null;
  reason: string;
  same_as_running: boolean;
  model_matches: boolean;
}
