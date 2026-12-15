/**
 * Hàng đợi phân tích chạy ở backend (POST /jobs).
 * Gửi cảnh báo một lần rồi nhận mã hàng đợi ngay; backend phân tích lần lượt từng cảnh báo.
 * Giao diện chỉ hỏi lại trạng thái, nên chuyển trang hay tải lại trang không làm mất phiên phân tích.
 */
import { api } from "./client";
import type { AlertInput, RunStatus } from "./types";

export type JobItemStatus = "waiting" | "running" | "done" | "error" | "cancelled";

export interface JobItem {
  index: number;
  alert_ref: string;
  host: string | null;
  status: JobItemStatus;
  run_id: number | null; // có khi đã lưu lần chạy (kể cả lần chạy lỗi mô hình)
  run_status: RunStatus | null;
  needs_review: boolean | null;
  error: string | null;
  started_at: string | null;
  finished_at: string | null;
}

export interface Job {
  id: string;
  source: "lab" | "upload";
  created_at: string;
  finished_at: string | null;
  active: boolean; // còn cảnh báo đang chờ hoặc đang chạy
  counts: Record<JobItemStatus, number>;
  items: JobItem[];
}

export type JobInput = { alert_ids: string[] } | { alerts: AlertInput[] };

export const createJob = (body: JobInput) =>
  api<Job>("/jobs", { method: "POST", body });

export const listJobs = (signal?: AbortSignal) =>
  api<Job[]>("/jobs", { signal, timeoutMs: 5_000 });

export const getJob = (jobId: string, signal?: AbortSignal) =>
  api<Job>(`/jobs/${encodeURIComponent(jobId)}`, { signal });

export const cancelJob = (jobId: string) =>
  api<Job>(`/jobs/${encodeURIComponent(jobId)}/cancel`, { method: "POST" });

/** Bỏ MỘT cảnh báo đang chờ (index tính từ 0). Đang chạy hoặc đã xong thì backend trả 409. */
export const cancelJobItem = (jobId: string, index: number) =>
  api<Job>(`/jobs/${encodeURIComponent(jobId)}/items/${index}/cancel`, {
    method: "POST",
  });

/** Cảnh báo đang chạy hoặc đang chờ của một mã cảnh báo (để biết nút "Phân tích" có đang bận không). */
export function activeItemFor(
  jobs: Job[] | undefined,
  alertRef: string,
): JobItem | undefined {
  for (const job of jobs ?? []) {
    const item = job.items.find(
      (it) =>
        it.alert_ref === alertRef &&
        (it.status === "running" || it.status === "waiting"),
    );
    if (item) return item;
  }
  return undefined;
}

/** Tổng số cảnh báo đang chờ + đang chạy trên mọi hàng đợi. */
export function pendingCount(jobs: Job[] | undefined): number {
  return (jobs ?? []).reduce(
    (sum, j) => sum + j.counts.waiting + j.counts.running,
    0,
  );
}
