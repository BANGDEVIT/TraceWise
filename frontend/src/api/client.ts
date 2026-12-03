/**
 * Lớp gọi API chung: mọi request tới FastAPI đều đi qua hàm api().
 * - Địa chỉ backend lấy từ VITE_API_URL (file .env.local).
 * - Có thời gian chờ tối đa (timeout), vì Qwen chạy trên CPU có thể mất vài phút.
 * - Lỗi nào cũng được đổi thành ApiError với câu tiếng Việt để hiện cho người dùng.
 */

export const API_URL = (
  import.meta.env.VITE_API_URL ?? "http://127.0.0.1:8000"
).replace(/\/+$/, "");

/** Thời gian chờ mặc định cho request thường (đọc danh sách, đọc một lần chạy). */
export const DEFAULT_TIMEOUT_MS = 15_000;
/** Phân tích bằng Qwen: backend chờ LLM tối đa 900 giây (config timeout_s), FE chờ lâu hơn một chút. */
export const ANALYZE_TIMEOUT_MS = 960_000;

export type ApiErrorKind = "http" | "network" | "timeout" | "aborted";

export class ApiError extends Error {
  readonly kind: ApiErrorKind;
  readonly status: number; // 0 nếu không có phản hồi HTTP
  readonly detail: unknown; // nguyên phần "detail" FastAPI trả về (nếu có)

  constructor(
    kind: ApiErrorKind,
    status: number,
    message: string,
    detail?: unknown,
  ) {
    super(message);
    this.name = "ApiError";
    this.kind = kind;
    this.status = status;
    this.detail = detail;
  }
}

type Method = "GET" | "POST" | "PUT" | "DELETE";

export interface ApiOptions {
  method?: Method;
  body?: unknown; // object sẽ được gửi dạng JSON
  query?: Record<string, string | number | boolean | undefined | null>;
  signal?: AbortSignal; // để huỷ request khi rời trang
  timeoutMs?: number;
}

function buildUrl(path: string, query?: ApiOptions["query"]): string {
  const url = new URL(API_URL + path);
  for (const [key, value] of Object.entries(query ?? {})) {
    if (value !== undefined && value !== null && value !== "")
      url.searchParams.set(key, String(value));
  }
  return url.toString();
}

function parseJson(text: string): unknown {
  if (!text) return null;
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}

/** FastAPI trả lỗi dạng {"detail": ...}: chuỗi, object, hoặc danh sách lỗi kiểm dữ liệu (422). */
function messageFromError(status: number, data: unknown): string {
  const detail =
    data && typeof data === "object" && "detail" in data
      ? (data as { detail: unknown }).detail
      : data;
  if (typeof detail === "string" && detail) return detail;
  if (Array.isArray(detail)) {
    const parts = detail.map((d) => {
      const item = d as { loc?: unknown[]; msg?: string };
      const where = Array.isArray(item.loc)
        ? item.loc.filter((x) => x !== "body").join(".")
        : "";
      return where ? `${where}: ${item.msg ?? ""}` : (item.msg ?? "");
    });
    return `Dữ liệu gửi lên chưa hợp lệ. ${parts.join("; ")}`;
  }
  if (detail && typeof detail === "object" && "error" in detail)
    return String((detail as { error: unknown }).error);
  if (status === 404) return "Không tìm thấy dữ liệu yêu cầu (404).";
  if (status >= 500)
    return `Backend gặp lỗi (${status}). Xem cửa sổ uvicorn để biết chi tiết.`;
  return `Yêu cầu không thành công (${status}).`;
}

export async function api<T>(path: string, options: ApiOptions = {}): Promise<T> {
  const {
    method = "GET",
    body,
    query,
    signal,
    timeoutMs = DEFAULT_TIMEOUT_MS,
  } = options;

  // Một AbortController gộp 2 lý do dừng: hết giờ chờ, hoặc component bị huỷ (signal từ ngoài).
  const controller = new AbortController();
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, timeoutMs);
  const stopFromOutside = () => controller.abort();
  signal?.addEventListener("abort", stopFromOutside);

  let response: Response;
  try {
    response = await fetch(buildUrl(path, query), {
      method,
      headers:
        body !== undefined ? { "Content-Type": "application/json" } : undefined,
      body: body !== undefined ? JSON.stringify(body) : undefined,
      signal: controller.signal,
    });
  } catch {
    if (timedOut) {
      throw new ApiError(
        "timeout",
        0,
        `Quá ${Math.round(timeoutMs / 1000)} giây chưa có phản hồi từ backend.`,
      );
    }
    if (controller.signal.aborted)
      throw new ApiError("aborted", 0, "Đã huỷ yêu cầu.");
    throw new ApiError(
      "network",
      0,
      `Không kết nối được backend ở ${API_URL}. Kiểm tra uvicorn đã chạy và CORS cho phép địa chỉ này.`,
    );
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener("abort", stopFromOutside);
  }

  const data = parseJson(await response.text());
  if (!response.ok) {
    const detail =
      data && typeof data === "object" && "detail" in data
        ? (data as { detail: unknown }).detail
        : data;
    throw new ApiError(
      "http",
      response.status,
      messageFromError(response.status, data),
      detail,
    );
  }
  return data as T;
}

/** Đổi lỗi bất kỳ thành câu để hiện ra màn hình. */
export function errorMessage(error: unknown): string {
  if (error instanceof ApiError) return error.message;
  if (error instanceof Error) return error.message;
  return "Có lỗi không xác định.";
}
