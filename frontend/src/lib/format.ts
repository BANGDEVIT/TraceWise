/** Định dạng ngày giờ theo giờ Việt Nam. */

const TZ = "Asia/Bangkok";

/** "2026-11-18T08:07:00.000+0700" (Wazuh, thiếu dấu ':' ở múi giờ) -> Date. */
function toDate(value: string): Date | null {
  const fixed = value.replace(/([+-]\d{2})(\d{2})$/, "$1:$2");
  const d = new Date(fixed);
  return Number.isNaN(d.getTime()) ? null : d;
}

/** Lấy ngày, tháng, năm, giờ, phút, giây theo giờ Việt Nam rồi tự ghép, để thứ tự luôn là ngày/tháng giờ:phút. */
function parts(d: Date): Record<string, string> {
  const out: Record<string, string> = {};
  const fmt = new Intl.DateTimeFormat("en-GB", {
    timeZone: TZ,
    day: "2-digit",
    month: "2-digit",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });
  for (const p of fmt.formatToParts(d)) out[p.type] = p.value;
  return out;
}

/** 18/11 08:07 */
export function shortDateTime(value: string | null | undefined): string {
  const d = value ? toDate(value) : null;
  if (!d) return "—";
  const p = parts(d);
  return `${p.day}/${p.month} ${p.hour}:${p.minute}`;
}

/** 18/11/2026 08:07:05 */
export function fullDateTime(value: string | null | undefined): string {
  const d = value ? toDate(value) : null;
  if (!d) return "—";
  const p = parts(d);
  return `${p.day}/${p.month}/${p.year} ${p.hour}:${p.minute}:${p.second}`;
}

/** 08:07:05.128 (giờ Việt Nam, có phần nghìn giây: để thấy thứ tự các bước trong một lần chạy) */
export function timeWithMs(value: string | null | undefined): string {
  const d = value ? toDate(value) : null;
  if (!d) return "—";
  const p = parts(d);
  return `${p.hour}:${p.minute}:${p.second}.${String(d.getMilliseconds()).padStart(3, "0")}`;
}

/** 0.198 -> "0,198 s" */
export function seconds(value: unknown): string {
  return typeof value === "number" ? `${value.toFixed(3).replace(".", ",")} s` : "—";
}

/** 75 -> "1 phút 15 giây" */
export function duration(seconds: number): string {
  const s = Math.max(0, Math.round(seconds));
  if (s < 60) return `${s} giây`;
  return `${Math.floor(s / 60)} phút ${s % 60} giây`;
}
