/**
 * Đọc nội dung người dùng dán / kéo thả vào (IF-01) thành danh sách cảnh báo,
 * và kiểm các trường giống backend (POST /analyze), để báo lỗi trước khi gửi.
 */
import type { AlertInput } from "../api/types";

export const MAX_ALERTS = 1000; // mỗi cảnh báo mất 20–40 giây, quá nhiều thì phải chờ lâu
export const MAX_FILE_BYTES = 2 * 1024 * 1024;
const ALERT_ID = /^[A-Za-z0-9._:-]{1,64}$/;

export interface ParsedInput {
  alerts: AlertInput[];
  error: string; // rỗng nếu hợp lệ
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Lỗi của một cảnh báo, rỗng nếu hợp lệ. */
function checkAlert(a: unknown): string {
  if (!isObject(a)) return "không phải một object JSON";
  if (a.id !== undefined && (typeof a.id !== "string" || !ALERT_ID.test(a.id))) {
    return "id chỉ gồm chữ không dấu, số và . _ : - (tối đa 64 ký tự)";
  }
  const rule = a.rule;
  if (!isObject(rule)) return "thiếu trường rule";
  if (rule.id === undefined || rule.id === "") return "thiếu rule.id";
  if (
    typeof rule.level !== "number" ||
    !Number.isInteger(rule.level) ||
    rule.level < 0 ||
    rule.level > 16
  ) {
    return "rule.level phải là số nguyên 0–16";
  }
  if (typeof rule.description !== "string" || !rule.description.trim())
    return "thiếu rule.description";
  if (!isObject(a.agent) || typeof a.agent.name !== "string" || !a.agent.name.trim())
    return "thiếu agent.name";
  if (typeof a.full_log !== "string" || !a.full_log.trim()) return "thiếu full_log";
  if (a.full_log.length > 20_000) return "full_log dài quá 20 000 ký tự";
  if (
    a.data !== undefined &&
    (!isObject(a.data) || Object.keys(a.data).length > 50)
  ) {
    return "data phải là object, tối đa 50 trường";
  }
  return "";
}

export function parseAlerts(text: string): ParsedInput {
  const t = text.trim();
  if (!t) return { alerts: [], error: "" };

  let items: unknown[];
  try {
    const one: unknown = JSON.parse(t);
    items = Array.isArray(one) ? one : [one];
  } catch {
    try {
      items = t
        .split(/\r?\n/)
        .filter((line) => line.trim())
        .map((line) => JSON.parse(line) as unknown);
    } catch {
      return {
        alerts: [],
        error:
          "Không đọc được nội dung. Cần JSON một cảnh báo, hoặc JSONL mỗi dòng một cảnh báo.",
      };
    }
  }

  if (items.length > MAX_ALERTS) {
    return {
      alerts: [],
      error: `Có ${items.length} cảnh báo; mỗi lần tối đa ${MAX_ALERTS}.`,
    };
  }
  for (const [i, item] of items.entries()) {
    const problem = checkAlert(item);
    if (problem) return { alerts: [], error: `Cảnh báo thứ ${i + 1}: ${problem}.` };
  }
  return { alerts: items as AlertInput[], error: "" };
}

/** Số dòng bằng chứng E… backend sẽ tạo: rule + agent + full_log + mỗi trường data. */
export function evidenceLineCount(alert: AlertInput): number {
  return 3 + Object.keys(alert.data ?? {}).length;
}

/** Mẫu để thử nhanh (giống LAB-0029). */
export const SAMPLE_ALERT = JSON.stringify(
  {
    id: "LAB-0029",
    timestamp: "2026-11-18T11:23:00.000+0700",
    rule: {
      id: "100400",
      level: 12,
      description: "Access to lsass process memory",
      groups: ["windows", "sysmon"],
    },
    agent: { id: "003", name: "lab-win02" },
    full_log:
      "SourceImage: C:\\Users\\Public\\p.exe TargetImage: C:\\Windows\\System32\\lsass.exe GrantedAccess: 0x1010",
  },
  null,
  2,
);
