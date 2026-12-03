/**
 * Kiểu dữ liệu backend trả về. Đặt tên trường đúng như JSON của FastAPI.
 * Giai đoạn sau sẽ thêm kiểu cho lần chạy (Run), nhãn (Label), cấu hình...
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

/** Một dòng của GET /alerts (35 cảnh báo lab của thầy) */
export interface AlertSummary {
  id: string;
  host: string;
  level: number;
  rule: string;
}
