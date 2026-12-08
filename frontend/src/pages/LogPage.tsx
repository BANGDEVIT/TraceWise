import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { errorMessage } from "../api/client";
import { getLogs } from "../api/endpoints";
import type { LogKind, LogQuery, LogRow } from "../api/types";
import { LabelAction, RunChip } from "../components/run/RunLinks";
import { Badge } from "../components/ui/Badge";
import { ErrorBox } from "../components/ui/ErrorBox";
import { PageHeader } from "../components/ui/PageHeader";
import { Spinner } from "../components/ui/Spinner";
import { btnSecondary, inputBase } from "../components/ui/styles";
import { downloadText } from "../lib/download";
import { fullDateTime } from "../lib/format";

const PAGE = 50;
const EXPORT_MAX = 1000;

/** Mã mô hình trả (bản thô) của dòng phân tích. */
function rawText(r: LogRow): string {
  if (r.status === "error") return "— (lỗi mô hình)";
  if (r.raw_codes === null) return "— (JSON hỏng)";
  if (r.raw_codes.length) return r.raw_codes.join(", ");
  return r.raw_verdict === "not_suspicious" ? "— (not_suspicious)" : "—";
}

/** Mã sau hậu kiểm (dòng phân tích) hoặc mã người lưu (dòng lưu nhãn). */
function codesText(r: LogRow): string {
  if (r.ma_attack === null) return "—";
  return r.ma_attack.length ? r.ma_attack.join(", ") : "— (chưa đủ căn cứ)";
}

/** Bản thô khác bản sau hậu kiểm: tô màu để người xem để ý. */
function differs(r: LogRow): boolean {
  return (
    r.kind === "analyze" &&
    r.raw_codes !== null &&
    r.raw_codes.join() !== (r.ma_attack ?? []).join()
  );
}

/** FR-08: nhật ký các lần phân tích và lưu nhãn. */
export function LogPage() {
  const [kind, setKind] = useState<LogKind | "all">("all");
  const [batch, setBatch] = useState("");
  const [alertId, setAlertId] = useState("");
  const [page, setPage] = useState(0);
  const [exporting, setExporting] = useState(false);
  const [exportError, setExportError] = useState("");

  const filters: LogQuery = {
    kind: kind === "all" ? undefined : kind,
    batch: batch || undefined,
    alert_id: alertId.trim() || undefined,
  };
  const logs = useQuery({
    queryKey: ["logs", filters, page],
    queryFn: ({ signal }) =>
      getLogs({ ...filters, limit: PAGE, offset: page * PAGE }, signal),
    placeholderData: keepPreviousData, // đổi trang vẫn giữ bảng cũ, không nháy trắng
    staleTime: 0,
  });

  // Đổi bộ lọc thì quay về trang đầu
  const change = (fn: () => void) => {
    fn();
    setPage(0);
  };

  async function exportJsonl() {
    setExporting(true);
    setExportError("");
    try {
      const all = await getLogs({ ...filters, limit: EXPORT_MAX, offset: 0 });
      downloadText(
        `tracewise_nhat_ky_${new Date().toISOString().slice(0, 10)}.jsonl`,
        all.rows.map((r) => JSON.stringify(r)).join("\n") + "\n",
        "application/x-ndjson",
      );
    } catch (error) {
      setExportError(errorMessage(error));
    } finally {
      setExporting(false);
    }
  }

  const total = logs.data?.total ?? { analyze: 0, label: 0 };
  const shown = kind === "all" ? total.analyze + total.label : total[kind];
  const pages = Math.max(1, Math.ceil(shown / PAGE));
  const tabs: { key: LogKind | "all"; label: string }[] = [
    { key: "all", label: "Tất cả" },
    { key: "analyze", label: `Phân tích · ${total.analyze}` },
    { key: "label", label: `Lưu nhãn · ${total.label}` },
  ];

  return (
    <>
      <PageHeader
        title="Nhật ký"
        code="FR-08"
        description="Mỗi lần phân tích và mỗi lần lưu nhãn ghi: mã cảnh báo, mã mô hình trả (bản thô và sau hậu kiểm), mã người lưu, người thực hiện và thời điểm."
        actions={
          <button
            type="button"
            className={btnSecondary}
            onClick={() => void exportJsonl()}
            disabled={exporting}
          >
            {exporting ? "Đang xuất…" : "Xuất JSON lines"}
          </button>
        }
      />
      {exportError && (
        <ErrorBox
          title="Chưa xuất được"
          error={new Error(exportError)}
        />
      )}

      <div className="flex flex-wrap items-end gap-3 rounded-xl border border-border bg-card px-4 py-3.5">
        <div
          role="tablist"
          aria-label="Loại sự kiện"
          className="flex flex-[2_1_320px] flex-wrap gap-2"
        >
          {tabs.map((t) => (
            <button
              key={t.key}
              type="button"
              role="tab"
              aria-selected={kind === t.key}
              onClick={() => change(() => setKind(t.key))}
              className={`min-h-10 rounded-lg border px-4 text-sm font-medium ${
                kind === t.key
                  ? "border-accent bg-accent-weak text-text"
                  : "border-border bg-bg text-text-2 hover:text-text"
              }`}
            >
              {t.label}
            </button>
          ))}
        </div>
        <label className="flex flex-[1_1_170px] flex-col gap-1.5 text-xs text-text-2">
          Lượt chạy
          <select
            value={batch}
            onChange={(e) => change(() => setBatch(e.target.value))}
            className={inputBase}
          >
            <option value="">Tất cả</option>
            {(logs.data?.batches ?? []).map((b) => (
              <option
                key={b}
                value={b}
              >
                {b === "api" ? "api (từ giao diện)" : b}
              </option>
            ))}
          </select>
        </label>
        <label className="flex flex-[1_1_170px] flex-col gap-1.5 text-xs text-text-2">
          Mã cảnh báo
          <input
            type="search"
            value={alertId}
            onChange={(e) => change(() => setAlertId(e.target.value))}
            placeholder="LAB-0029"
            className={inputBase}
          />
        </label>
      </div>

      {logs.isPending ? (
        <Spinner label="Đang tải nhật ký" />
      ) : logs.isError ? (
        <ErrorBox
          error={logs.error}
          onRetry={() => void logs.refetch()}
        />
      ) : logs.data.rows.length === 0 ? (
        <div className="flex flex-col items-center gap-2 rounded-xl border border-dashed border-border-muted bg-card px-6 py-9 text-center">
          <h2 className="m-0 text-base font-semibold">
            {kind === "label"
              ? "Chưa có lần lưu nhãn nào khớp bộ lọc"
              : "Không có dòng nào khớp bộ lọc"}
          </h2>
          <p className="m-0 max-w-[620px] text-sm text-text-2">
            Khi người phân tích lưu nhãn, một dòng label_saved được ghi với mã người
            chọn, tên người lưu và thời điểm. Mã mô hình của lần chạy đó vẫn giữ
            nguyên.
          </p>
        </div>
      ) : (
        <section
          aria-label="Các dòng nhật ký"
          className="overflow-hidden rounded-xl border border-border bg-card"
        >
          <div className="relative overflow-x-auto">
            <table className="w-full min-w-[1060px] border-collapse text-sm">
              <thead>
                <tr className="bg-raised text-left text-xs uppercase tracking-wider text-text-2">
                  <th
                    scope="col"
                    className="px-4 py-3 font-semibold"
                  >
                    Thời điểm
                  </th>
                  <th
                    scope="col"
                    className="p-3 font-semibold"
                  >
                    Sự kiện
                  </th>
                  <th
                    scope="col"
                    className="p-3 font-semibold"
                  >
                    Mã cảnh báo
                  </th>
                  <th
                    scope="col"
                    className="p-3 font-semibold"
                  >
                    Mã mô hình · thô
                  </th>
                  <th
                    scope="col"
                    className="p-3 font-semibold"
                  >
                    Sau hậu kiểm / người lưu
                  </th>
                  <th
                    scope="col"
                    className="p-3 font-semibold"
                  >
                    Người thực hiện
                  </th>
                  <th
                    scope="col"
                    className="p-3 font-semibold"
                  >
                    Lượt
                  </th>
                  <th
                    scope="col"
                    className="px-4 py-3 font-semibold"
                  >
                    Lần chạy
                  </th>
                </tr>
              </thead>
              <tbody>
                {logs.data.rows.map((r, i) => (
                  <tr
                    key={`${r.kind}-${r.run_id}-${r.ts}-${i}`}
                    className="border-t border-line align-middle"
                  >
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[13px] text-text-2">
                      {fullDateTime(r.ts)}
                    </td>
                    <td className="whitespace-nowrap p-3">
                      {r.kind === "analyze" ? (
                        <Badge tone="accent">
                          {r.with_rule ? "phân tích" : "phân tích · không rule"}
                        </Badge>
                      ) : (
                        <Badge tone="ok">lưu nhãn</Badge>
                      )}
                    </td>
                    <td className="whitespace-nowrap p-3 font-mono text-[13px]">
                      {r.alert_ref}
                    </td>
                    <td
                      className={`p-3 font-mono text-[13px] ${differs(r) ? "text-warn" : "text-text-2"}`}
                    >
                      {r.kind === "analyze" ? rawText(r) : "—"}
                    </td>
                    <td className="p-3 font-mono text-[13px]">{codesText(r)}</td>
                    <td className="p-3 text-[13px]">
                      {r.actor}
                      {r.model && (
                        <span className="block font-mono text-xs text-muted">
                          {r.model}
                        </span>
                      )}
                    </td>
                    <td className="whitespace-nowrap p-3 font-mono text-xs text-muted">
                      {r.batch}
                    </td>
                    <td className="whitespace-nowrap px-4 py-3">
                      <span className="flex items-center gap-2">
                        <RunChip runId={r.run_id} />
                        <LabelAction
                          runId={r.run_id}
                          alertRef={r.alert_ref}
                          status={r.status}
                        />
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="flex flex-wrap items-center justify-between gap-3 border-t border-line px-4 py-3 text-[13px] text-text-2">
            <span>
              {shown} dòng · trang {page + 1}/{pages} · màu cam: bản thô khác bản sau
              hậu kiểm
            </span>
            <span className="flex gap-2">
              <button
                type="button"
                className={`${btnSecondary} min-h-8 px-3`}
                disabled={page === 0 || logs.isFetching}
                onClick={() => setPage(page - 1)}
              >
                Trang trước
              </button>
              <button
                type="button"
                className={`${btnSecondary} min-h-8 px-3`}
                disabled={page + 1 >= pages || logs.isFetching}
                onClick={() => setPage(page + 1)}
              >
                Trang sau
              </button>
            </span>
          </div>
        </section>
      )}
    </>
  );
}
