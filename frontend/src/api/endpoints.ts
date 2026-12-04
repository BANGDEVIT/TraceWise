/** Mỗi endpoint FastAPI là một hàm có kiểu rõ ràng. Component chỉ gọi các hàm này, không gọi fetch trực tiếp. */
import { ANALYZE_TIMEOUT_MS, api } from "./client";
import type {
  AddressCheck,
  AlertInput,
  AlertSummary,
  AnalystLabel,
  ConfigView,
  EvalBatch,
  Evaluation,
  Health,
  LabelInput,
  LabelVersion,
  LogQuery,
  LogsResponse,
  QueueItem,
  Run,
  TechniqueInfo,
} from "./types";

export const getHealth = (signal?: AbortSignal) =>
  api<Health>("/health", { signal, timeoutMs: 5_000 });

export const listAlerts = (signal?: AbortSignal) =>
  api<AlertSummary[]>("/alerts", { signal });

export const listTechniques = (signal?: AbortSignal) =>
  api<TechniqueInfo[]>("/attack/techniques", { signal });

export const getRun = (runId: number, signal?: AbortSignal) =>
  api<Run>(`/runs/${runId}`, { signal });

/** Phân tích một cảnh báo lab theo mã (Qwen chạy 20–40 giây, có lúc vài phút). */
export const analyzeLabAlert = (alertId: string, signal?: AbortSignal) =>
  api<Run>(`/alerts/${encodeURIComponent(alertId)}/analyze`, {
    method: "POST",
    signal,
    timeoutMs: ANALYZE_TIMEOUT_MS,
  });

/** Phân tích một cảnh báo dán / kéo thả vào (IF-01). */
export const analyzeUploaded = (alert: AlertInput, signal?: AbortSignal) =>
  api<Run>("/analyze", {
    method: "POST",
    body: alert,
    signal,
    timeoutMs: ANALYZE_TIMEOUT_MS,
  });

export const saveLabel = (runId: number, label: LabelInput) =>
  api<AnalystLabel>(`/runs/${runId}/labels`, { method: "POST", body: label });

export const getReviewQueue = (signal?: AbortSignal) =>
  api<QueueItem[]>("/review-queue", { signal });

export const getLogs = (query: LogQuery, signal?: AbortSignal) =>
  api<LogsResponse>("/logs", { query: { ...query }, signal });

export const listBatches = (signal?: AbortSignal) =>
  api<EvalBatch[]>("/evaluation/batches", { signal });

/** Chấm lại một lượt đã lưu (bootstrap 2000 lần trên server: vài giây). */
export const getEvaluation = (
  batch: string,
  labels: LabelVersion,
  signal?: AbortSignal,
) =>
  api<Evaluation>("/evaluation", {
    query: { batch, labels },
    signal,
    timeoutMs: 60_000,
  });

export const getConfig = (signal?: AbortSignal) =>
  api<ConfigView>("/config", { signal });

export const checkAddress = (base_url: string, model: string) =>
  api<AddressCheck>("/config/check", { method: "POST", body: { base_url, model } });
