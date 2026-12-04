/** Đổi danh sách object thành CSV (dấu phẩy, có BOM để Excel đọc đúng tiếng Việt). */
export function toCsv(rows: Record<string, unknown>[]): string {
  if (!rows.length) return "";
  const headers = Object.keys(rows[0]);
  const cell = (v: unknown) => {
    const s =
      v === null || v === undefined
        ? ""
        : typeof v === "boolean"
          ? v
            ? "co"
            : "khong"
          : String(v);
    return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  };
  return (
    "\ufeff" +
    [
      headers.join(","),
      ...rows.map((r) => headers.map((h) => cell(r[h])).join(",")),
    ].join("\n") +
    "\n"
  );
}
