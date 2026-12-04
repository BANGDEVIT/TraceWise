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
