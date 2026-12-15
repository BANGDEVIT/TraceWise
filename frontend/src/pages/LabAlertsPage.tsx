import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useMemo, useState } from "react";
import { Link } from "react-router";
import { listAlerts } from "../api/endpoints";
import { activeItemFor, createJob, pendingCount, type Job } from "../api/jobs";
import type { AlertSummary } from "../api/types";
import { Badge, CodeChip, type Tone } from "../components/ui/Badge";
import { ErrorBox } from "../components/ui/ErrorBox";
import { JobProgress } from "../components/ui/JobProgress";
import { PageHeader } from "../components/ui/PageHeader";
import { Spinner } from "../components/ui/Spinner";
import { btnSecondary, inputBase } from "../components/ui/styles";
import { useJobs } from "../hooks/useJobs";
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
  const jobs = useJobs();

  const alerts = useQuery({
    queryKey: ["alerts"],
    queryFn: ({ signal }) => listAlerts(signal),
  });

  // Bấm "Phân tích" chỉ đưa cảnh báo vào hàng đợi ở backend rồi trả về ngay.
  // Backend chạy lần lượt; rời trang hay tải lại trang vẫn chạy tiếp (xem trang Đang phân tích).
  const analyze = useMutation({
    mutationFn: (alertId: string) => createJob({ alert_ids: [alertId] }),
    onSuccess: (created) => {
      queryClient.setQueryData<Job[]>(["jobs"], (old) => [created, ...(old ?? [])]);
      void queryClient.invalidateQueries({ queryKey: ["jobs"] });
    },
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
  // Hàng đợi đang chạy cảnh báo nào (của bất kỳ trang nào gửi): hiện tiến độ ở đầu trang
  const runningJob = jobs.data?.find((j) =>
    j.items.some((it) => it.status === "running"),
  );
  const waitingTotal = (jobs.data ?? []).reduce((n, j) => n + j.counts.waiting, 0);
  const failedMsg = analyze.isError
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

      {runningJob && pendingCount(jobs.data) > 0 && (
        <JobProgress
          job={runningJob}
          title={`Đang phân tích ${
            runningJob.items.find((it) => it.status === "running")?.alert_ref ?? ""
          }`}
          extra={waitingTotal > 0 ? `còn ${waitingTotal} cảnh báo chờ` : undefined}
        />
      )}
      {failedMsg && (
        <ErrorBox
          title="Không đưa được cảnh báo vào hàng đợi"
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
                const queued = activeItemFor(jobs.data, a.id);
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
                        {queued?.status === "running" ? (
                          <Spinner
                            label="Đang chạy"
                            size={14}
                          />
                        ) : queued ? (
                          <span className="text-[13px] text-muted">Đang chờ</span>
                        ) : (
                          <button
                            type="button"
                            onClick={() => analyze.mutate(a.id)}
                            disabled={
                              analyze.isPending && analyze.variables === a.id
                            }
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
