/** Đọc một lần chạy (Run) thành các giá trị màn Kết quả cần. Không gọi API. */
import type { AnalystLabel, Run, Technique } from "../../api/types";

/** Bốn trường người phân tích sửa được, cộng ghi chú. */
export interface LabelFields {
  summary: string;
  codes: string[];
  evidence: string[];
  du: boolean;
  note: string;
}

/** Bản của mô hình (sau hậu kiểm), theo khuôn của thầy. Kết quả hỏng / lỗi thì rỗng. */
export function modelFields(run: Run): LabelFields {
  const t = run.teacher;
  return {
    summary: t?.tom_tat ?? "",
    codes: t?.ma_attack ?? [],
    evidence: t?.bang_chung ?? [],
    du: t?.du_can_cu ?? false,
    note: "",
  };
}

/** Nhãn người đã lưu gần nhất, đổi về cùng khuôn (trường null = giữ bản của mô hình). */
export function savedFields(label: AnalystLabel | undefined): Partial<LabelFields> {
  if (!label) return {};
  return {
    du: label.du_can_cu,
    codes: label.ma_attack,
    note: label.ghi_chu,
    ...(label.tom_tat !== null && { summary: label.tom_tat }),
    ...(label.bang_chung !== null && { evidence: label.bang_chung }),
  };
}

export interface RawOutput {
  verdict: string;
  summary: string;
  techniques: Technique[];
}

/** Đầu ra THÔ của Qwen (chuỗi JSON). JSON hỏng thì null. */
export function parseRaw(raw: string | null): RawOutput | null {
  if (!raw) return null;
  try {
    const data = JSON.parse(raw) as Partial<RawOutput>;
    return {
      verdict: String(data.verdict ?? ""),
      summary: String(data.summary ?? ""),
      techniques: Array.isArray(data.techniques) ? data.techniques : [],
    };
  } catch {
    return null;
  }
}

/** Luật đã xử lý thế nào, đọc cho người. */
export const ACTION_TEXT: Record<string, string> = {
  sua: "đã sửa định dạng",
  can_xem: "cần người xem",
  can_nguoi_xem: "cần người xem",
  ha_tin_cay: "hạ độ tin cậy",
  loai_ky_thuat: "loại kỹ thuật",
  bo_bang_chung: "bỏ bằng chứng",
  chuyen_thieu_can_cu: "chuyển chưa đủ căn cứ",
};

export const LAB_ALERT = /^LAB-\d{4}$/;

/** Lấy chi tiết của một bước trong nhật ký lần chạy (vd. tag của bước llm). */
export function eventDetail(
  run: Run,
  name: string,
): Record<string, unknown> | undefined {
  return run.events.find((e) => e.event === name)?.detail;
}
