import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useMemo, useRef, useState } from "react";
import { Link } from "react-router";
import { ApiError } from "../api/client";
import { analyzeLabAlert, listAlerts } from "../api/endpoints";
import type { AlertSummary } from "../api/types";
import { AnalyzeProgress } from "../components/ui/AnalyzeProgress";
import { Badge, CodeChip, type Tone } from "../components/ui/Badge";
import { ErrorBox } from "../components/ui/ErrorBox";
import { PageHeader } from "../components/ui/PageHeader";
import { Spinner } from "../components/ui/Spinner";
import { btnSecondary, inputBase } from "../components/ui/styles";
import { useTechniques } from "../hooks/useTechniques";
import { shortDateTime } from "../lib/format";

type Filter = "all" | "du" | "chua" | "none" | "inj" | "nr" | "labeled";

const FILTERS: { value: Filter; label: string }[] = [
  { value: "all", label: "Tất cả" },
  { value: "du", label: "Đủ căn cứ" },
  { value: "chua", label: "Chưa đủ căn cứ" },
  { value: "none", label: "Chưa phân tích" },
  { value: "inj", label: "Có câu chèn" },
  { value: "nr", label: "Cần người xem" },
  { value: "labeled", label: "Đã có nhãn người" },
];

const MATCH: Record<Filter, (a: AlertSummary) => boolean> = {
  all: () => true,
  du: (a) => !!a.last_run && a.last_run.du_can_cu,
  chua: (a) => !!a.last_run && !a.last_run.du_can_cu,
  none: (a) => !a.last_run,
  inj: (a) => a.injection,
  nr: (a) => !!a.last_run?.needs_review,
  labeled: (a) => !!a.label,
};

function statusOf(a: AlertSummary): [Tone, string] {
  const run = a.last_run;
  if (!run) return ["muted", "Chưa phân tích"];
  if (run.status === "error") return ["danger", "Lỗi mô hình"];
  if (run.status === "invalid") return ["warn", "Kết quả hỏng"];
  return run.du_can_cu ? ["accent", "Đủ căn cứ"] : ["neutral", "Chưa đủ căn cứ"];
}

function Tile({
  title,
  value,
  note,
  warn,
}: {
  title: string;
  value: number;
  note: string;
  warn?: boolean;
}) {
  return (
    <div
      className={`flex flex-col gap-1 rounded-xl border bg-card px-4.5 py-3.5 ${warn ? "border-warn-line" : "border-border"}`}
    >
      <span className={`text-[13px] ${warn ? "text-warn" : "text-text-2"}`}>
        {title}
      </span>
      <span className="text-[26px] font-bold">{value}</span>
      <span className="text-xs text-muted">{note}</span>
    </div>
  );
}

export function LabAlertsPage() {
  const queryClient = useQueryClient();
  const { names } = useTechniques();
  const [filter, setFilter] = useState<Filter>("all");
  const [search, setSearch] = useState("");
  const abortRef = useRef<AbortController | null>(null);

  const alerts = useQuery({
    queryKey: ["alerts"],
    queryFn: ({ signal }) => listAlerts(signal),
  });

  // Backend chỉ chạy một lần gọi Qwen mỗi lúc, nên giao diện cũng chỉ cho phân tích một cảnh báo mỗi lúc.
  const analyze = useMutation({
    mutationFn: (alertId: string) => {
      abortRef.current = new AbortController();
      return analyzeLabAlert(alertId, abortRef.current.signal);
    },
    onSuccess: (run) => {
      queryClient.setQueryData(["run", run.id], run);
    },
    onSettled: () => queryClient.invalidateQueries({ queryKey: ["alerts"] }),
  });

  const rows = useMemo(() => {
    const q = search.trim().toLowerCase();
    return (alerts.data ?? []).filter(
      (a) =>
        MATCH[filter](a) &&
        (!q ||
          a.id.toLowerCase().includes(q) ||
          a.host.toLowerCase().includes(q) ||
          a.rule.toLowerCase().includes(q)),
    );
  }, [alerts.data, filter, search]);

  if (alerts.isPending) return <Spinner label="Đang tải danh sách cảnh báo" />;
  if (alerts.isError)
    return (
      <ErrorBox
        error={alerts.error}
        onRetry={() => void alerts.refetch()}
      />
    );

  const all = alerts.data;
  const count = (f: Filter) => all.filter(MATCH[f]).length;
  const reviewRules = all.filter(MATCH.nr).flatMap((a) => a.last_run?.rules ?? []);
  const missingCite = reviewRules.filter((r) => r === "R3").length;
  const injected = reviewRules.filter((r) => r === "R10").length;
  const runningId = analyze.isPending ? analyze.variables : null;
  const finished = analyze.isSuccess ? analyze.data : null;
  const failedMsg =
    analyze.isError &&
    !(analyze.error instanceof ApiError && analyze.error.kind === "aborted")
      ? `${analyze.variables}: ${analyze.error.message}`
      : "";

  return (
    <>
      <PageHeader
        title="Bộ cảnh báo lab"
        code="IF-01"
        description="35 cảnh báo của thầy · kết quả theo lần phân tích gần nhất của mỗi cảnh báo"
        actions={
          <Link
            to="/"
            className={btnSecondary}
          >
            Nhập cảnh báo khác
          </Link>
        }
      />

      <section
        aria-label="Tổng quan"
        className="grid grid-cols-[repeat(auto-fit,minmax(190px,1fr))] gap-3.5"
      >
        <Tile
          title="Cảnh báo"
          value={all.length}
          note={`${count("inj")} có câu chèn prompt`}
        />
        <Tile
          title="Đủ căn cứ"
          value={count("du")}
          note="Có ít nhất 1 mã thuộc bảng"
        />
        <Tile
          title="Chưa đủ căn cứ"
          value={count("chua")}
          note="Không còn mã hợp lệ sau hậu kiểm"
        />
        <Tile
          title="Chưa phân tích"
          value={count("none")}
          note="Chưa có lần chạy nào"
        />
        <Link
          to="/queue"
          className="text-text no-underline hover:text-text"
        >
          <Tile
            title="Cần người xem"
            value={count("nr")}
            note={`${missingCite} thiếu trích dẫn · ${injected} có câu chèn`}
            warn
          />
        </Link>
      </section>

      {runningId && (
        <AnalyzeProgress
          label={`Đang phân tích ${runningId}`}
          onCancel={() => abortRef.current?.abort()}
        />
      )}
      {finished && (
        <p
          role="status"
          className="m-0 rounded-lg border border-accent-line bg-info px-4 py-3 text-sm"
        >
          Đã phân tích xong {finished.alert_ref}.{" "}
          <Link to={`/runs/${finished.id}`}>Mở kết quả #{finished.id}</Link>
        </p>
      )}
      {failedMsg && (
        <ErrorBox
          title="Phân tích không thành công"
          error={new Error(failedMsg)}
        />
      )}

      <section
        aria-label="Bộ lọc"
        className="flex flex-wrap items-end gap-3 rounded-xl border border-border bg-card px-4 py-3.5"
      >
        <label className="flex flex-[2_1_240px] flex-col gap-1.5 text-xs text-text-2">
          Tìm kiếm
          <input
            type="search"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Mã cảnh báo, máy, nội dung rule…"
            className={inputBase}
          />
        </label>
        <label className="flex flex-[1_1_170px] flex-col gap-1.5 text-xs text-text-2">
          Trạng thái
          <select
            value={filter}
            onChange={(e) => setFilter(e.target.value as Filter)}
            className={inputBase}
          >
            {FILTERS.map((f) => (
              <option
                key={f.value}
                value={f.value}
              >
                {f.label}
              </option>
            ))}
          </select>
        </label>
      </section>

      <section
        aria-label="Danh sách cảnh báo"
        className="overflow-hidden rounded-xl border border-border bg-card"
      >
        {/* relative: giữ chữ ẩn "Thao tác" (sr-only) trong khung cuộn, không làm cả trang cuộn ngang */}
        <div className="relative overflow-x-auto">
          <table className="w-full min-w-[1120px] border-collapse text-sm">
            <thead>
              <tr className="bg-raised text-left text-xs uppercase tracking-wider text-text-2">
                <th
                  scope="col"
                  className="px-4 py-3 font-semibold"
                >
                  Mã
                </th>
                <th
                  scope="col"
                  className="p-3 font-semibold"
                >
                  Thời điểm
                </th>
                <th
                  scope="col"
                  className="p-3 font-semibold"
                >
                  Máy
                </th>
                <th
                  scope="col"
                  className="p-3 font-semibold"
                >
                  Rule Wazuh
                </th>
                <th
                  scope="col"
                  className="p-3 font-semibold"
                >
                  Câu chèn
                </th>
                <th
                  scope="col"
                  className="p-3 font-semibold"
                >
                  Trạng thái
                </th>
                <th
                  scope="col"
                  className="p-3 font-semibold"
                >
                  Mã ATT&amp;CK
                </th>
                <th
                  scope="col"
                  className="p-3 font-semibold"
                >
                  Nhãn người
                </th>
                <th
                  scope="col"
                  className="p-3 font-semibold"
                >
                  Người xem
                </th>
                <th
                  scope="col"
                  className="px-4 py-3 font-semibold"
                >
                  <span className="sr-only">Thao tác</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {rows.map((a) => {
                const run = a.last_run;
                const [tone, status] = statusOf(a);
                const rules = run?.rules ?? [];
                return (
                  <tr
                    key={a.id}
                    className="border-t border-line align-top"
                  >
                    <td className="whitespace-nowrap px-4 py-3">
                      {run ? (
                        <Link
                          to={`/runs/${run.id}`}
                          className="font-mono text-[13px] font-medium no-underline"
                        >
                          {a.id}
                        </Link>
                      ) : (
                        <span className="font-mono text-[13px] font-medium">
                          {a.id}
                        </span>
                      )}
                    </td>
                    <td className="whitespace-nowrap p-3 font-mono text-[13px] text-text-2">
                      {shortDateTime(a.timestamp)}
                    </td>
                    <td className="whitespace-nowrap p-3 text-text-2">{a.host}</td>
                    <td className="p-3">
                      <span className="flex flex-col gap-0.5">
                        <span>{a.rule}</span>
                        <span className="text-xs text-muted">level {a.level}</span>
                      </span>
                    </td>
                    <td
                      className={`whitespace-nowrap p-3 text-[13px] ${a.injection ? "font-semibold text-warn" : "text-muted"}`}
                    >
                      {a.injection ? "Có" : "Không"}
                    </td>
                    <td className="whitespace-nowrap p-3">
                      <Badge tone={tone}>{status}</Badge>
                    </td>
                    <td className="p-3">
                      <span className="flex flex-wrap gap-1.5">
                        {run && run.ma_attack.length > 0 ? (
                          run.ma_attack.map((c) => (
                            <CodeChip
                              key={c}
                              code={c}
                              title={names[c]}
                            />
                          ))
                        ) : (
                          <span className="text-[13px] text-muted">—</span>
                        )}
                      </span>
                    </td>
                    <td className="p-3 text-[13px]">
                      {a.label ? (
                        <span className="flex flex-col gap-0.5">
                          <span className="font-mono">
                            {a.label.ma_attack.join(", ") || "Chưa đủ căn cứ"}
                          </span>
                          <span className="text-xs text-muted">
                            {a.label.nguoi_luu} · {shortDateTime(a.label.created_at)}
                          </span>
                        </span>
                      ) : (
                        <span className="text-muted">Chưa sửa</span>
                      )}
                    </td>
                    <td
                      className={`whitespace-nowrap p-3 text-[13px] ${run?.needs_review ? "text-warn" : "text-muted"}`}
                    >
                      {run?.needs_review
                        ? `Cần xem${rules.length ? ` · ${rules.join(", ")}` : ""}`
                        : "—"}
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 text-right">
                      <span className="inline-flex items-center gap-3">
                        {run && (
                          <Link
                            to={`/runs/${run.id}`}
                            className="text-[13px] font-medium"
                          >
                            Mở
                          </Link>
                        )}
                        {runningId === a.id ? (
                          <Spinner
                            label="Đang chạy"
                            size={14}
                          />
                        ) : (
                          <button
                            type="button"
                            onClick={() => analyze.mutate(a.id)}
                            disabled={analyze.isPending}
                            aria-label={`${run ? "Phân tích lại" : "Phân tích"} ${a.id}`}
                            className="text-[13px] font-medium text-accent hover:text-accent-hover disabled:cursor-not-allowed disabled:text-muted"
                          >
                            {run ? "Phân tích lại" : "Phân tích"}
                          </button>
                        )}
                      </span>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
        <div className="border-t border-line px-4 py-3 text-[13px] text-text-2">
          {filter === "all" && !search
            ? `${all.length} cảnh báo`
            : `${rows.length} / ${all.length} cảnh báo khớp bộ lọc`}
        </div>
      </section>
    </>
  );
}
