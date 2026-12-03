/** Mỗi endpoint FastAPI là một hàm có kiểu rõ ràng. Component chỉ gọi các hàm này, không gọi fetch trực tiếp. */
import { api } from "./client";
import type { AlertSummary, Health } from "./types";

export const getHealth = (signal?: AbortSignal) =>
  api<Health>("/health", { signal, timeoutMs: 5_000 });

export const listAlerts = (signal?: AbortSignal) =>
  api<AlertSummary[]>("/alerts", { signal });
