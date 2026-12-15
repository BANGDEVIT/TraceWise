import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { Link, useLocation, useNavigate, useParams } from "react-router";
import { getRun } from "../api/endpoints";
import { activeItemFor, createJob, type Job } from "../api/jobs";
import { ChecksCard } from "../components/run/ChecksCard";
import { ContextSummaryPanel } from "../components/run/ContextSummaryPanel";
import { EvidenceLines } from "../components/run/EvidenceLines";
import { InjectionPanel } from "../components/run/InjectionPanel";
import { LabelEditor } from "../components/run/LabelEditor";
import { LAB_ALERT } from "../components/run/runModel";
import { Badge } from "../components/ui/Badge";
import { ErrorBox } from "../components/ui/ErrorBox";
import { JobProgress } from "../components/ui/JobProgress";
import { PageHeader } from "../components/ui/PageHeader";
import { Spinner } from "../components/ui/Spinner";
import { btnSecondary } from "../components/ui/styles";
import { useJobs } from "../hooks/useJobs";
import { useTechniques } from "../hooks/useTechniques";
import { duration } from "../lib/format";
import { LABEL_ANCHOR } from "../lib/labelLink";

/** IF-02 + IF-03 (+ FR-06 khi có câu chèn): kết quả một lần phân tích và sửa nhãn từng trường. */
export function RunResultPage() {
  const { runId } = useParams();
  const id = Number(runId);
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const { names, allowed } = useTechniques();
  const { hash } = useLocation();
  const jobs = useJobs();
  // Hàng đợi do nút "Phân tích lại" ở trang này gửi: xong thì mở luôn lần chạy mới
  const [rerunJobId, setRerunJobId] = useState<string | null>(null);

  const run = useQuery({
    queryKey: ["run", id],
    queryFn: ({ signal }) => getRun(id, signal),
    enabled: Number.isInteger(id) && id > 0,
  });

  const rerun = useMutation({
    mutationFn: (alertId: string) => createJob({ alert_ids: [alertId] }),
    onSuccess: (created) => {
      setRerunJobId(created.id);
      queryClient.setQueryData<Job[]>(["jobs"], (old) => [created, ...(old ?? [])]);
      void queryClient.invalidateQueries({ queryKey: ["jobs"] });
    },
  });

  // Lần phân tích lại chạy xong mà người dùng vẫn ở trang này: mở lần chạy mới (một lần)
  const rerunItem = jobs.data?.find((j) => j.id === rerunJobId)?.items[0];
  const rerunDone =
    rerunItem !== undefined &&
    rerunItem.status !== "waiting" &&
    rerunItem.status !== "running";
  const nextRunId = rerunDone ? rerunItem.run_id : null;
  const rerunError =
    rerunDone && nextRunId === null
      ? (rerunItem.error ?? "Không rõ lỗi. Xem trang Đang phân tích.")
      : "";
  useEffect(() => {
    if (nextRunId !== null && nextRunId !== id) navigate(`/runs/${nextRunId}`);
  }, [nextRunId, id, navigate]);

  // Đến từ nút "Sửa nhãn" (đường dẫn có #gan-nhan): cuộn tới khung gán nhãn khi dữ liệu đã có
  const editorReady = run.isSuccess && run.data.status !== "error";
  useEffect(() => {
    if (hash !== `#${LABEL_ANCHOR}` || !editorReady) return;
    const el = document.getElementById(LABEL_ANCHOR);
    el?.scrollIntoView({ behavior: "smooth", block: "start" });
    el?.focus({ preventScroll: true });
  }, [hash, editorReady, id]);

  if (!Number.isInteger(id) || id <= 0) {
    return (
      <ErrorBox
        title="Đường dẫn sai"
        error={new Error(`"${runId}" không phải mã lần phân tích.`)}
      />
    );
  }
  if (run.isPending) return <Spinner label={`Đang tải lần phân tích #${id}`} />;
  if (run.isError)
    return (
      <ErrorBox
        error={run.error}
        onRetry={() => void run.refetch()}
      />
    );

  const r = run.data;
  const isLab = LAB_ALERT.test(r.alert_ref);
  // Cảnh báo này đang chờ / đang chạy trong hàng đợi (kể cả khi gửi từ trang khác, hoặc trước khi tải lại trang)
  const queued = activeItemFor(jobs.data, r.alert_ref);
  const queuedJob = queued
    ? jobs.data?.find((j) => j.items.includes(queued))
    : undefined;
  // Đã có lần chạy mới hơn của cùng cảnh báo (chạy xong lúc người dùng ở trang khác)
  const newer = Math.max(
    0,
    ...(jobs.data ?? []).flatMap((j) =>
      j.items
        .filter((it) => it.alert_ref === r.alert_ref && it.run_id !== null)
        .map((it) => it.run_id as number),
    ),
  );
  const hasInjection = r.injection.lines.length > 0;
  const ruleLine = r.pack.E1?.startsWith("rule ")
    ? r.pack.E1.replace(/^rule\s+/, "rule ").split(";")[0]
    : "";

  return (
    <>
      <nav
        aria-label="Vị trí"
        className="flex items-center gap-2 text-sm text-text-2"
      >
        {isLab ? (
          <Link to="/lab">Bộ cảnh báo lab</Link>
        ) : (
          <Link to="/">Nhập cảnh báo</Link>
        )}
        <span aria-hidden="true">/</span>
        <span className="font-mono text-text">{r.alert_ref}</span>
      </nav>

      <PageHeader
        title="Kết quả phân tích"
        code={`IF-02 · IF-03 · #${r.id}`}
        description={
          <span className="flex flex-wrap items-center gap-2">
            <span>{ruleLine || r.alert_ref}</span>
            {hasInjection && <Badge tone="warn">Có câu chèn prompt</Badge>}
            {r.context_summary?.gate && r.context_summary.gate.action !== "pass" && (
              <Badge
                tone={
                  r.context_summary.gate.action === "review_required"
                    ? "danger"
                    : "warn"
                }
              >
                {r.context_summary.gate.action === "review_required"
                  ? "PromptArmor: khóa AI"
                  : "PromptArmor: đã che"}
              </Badge>
            )}
            {r.latency_s !== null && (
              <span className="text-muted">· {duration(r.latency_s)}</span>
            )}
          </span>
        }
        actions={
          <>
            <Link
              to={`/logs/${r.id}`}
              className={btnSecondary}
            >
              Nhật ký lần chạy
            </Link>
            {isLab && (
              <button
                type="button"
                className={btnSecondary}
                onClick={() => rerun.mutate(r.alert_ref)}
                disabled={rerun.isPending || queued !== undefined}
              >
                Phân tích lại
              </button>
            )}
          </>
        }
      />

      {queuedJob && (
        <JobProgress
          job={queuedJob}
          title={
            queued?.status === "running"
              ? `Đang phân tích lại ${r.alert_ref}`
              : `${r.alert_ref} đang chờ tới lượt`
          }
        />
      )}
      {!queued && newer > r.id && (
        <p
          role="status"
          className="m-0 rounded-lg border border-accent-line bg-info px-4 py-3 text-sm"
        >
          Đã có lần phân tích mới hơn của {r.alert_ref}.{" "}
          <Link to={`/runs/${newer}`}>Mở kết quả #{newer}</Link>
        </p>
      )}
      {(rerun.isError || rerunError) && (
        <ErrorBox
          title="Phân tích lại không thành công"
          error={rerun.isError ? rerun.error : new Error(rerunError)}
        />
      )}

      {r.status === "error" ? (
        <>
          <ErrorBox
            title="Lần phân tích này bị lỗi khi gọi mô hình"
            error={new Error(r.error ?? "Không rõ lỗi. Xem Nhật ký lần chạy.")}
          />
          <p className="m-0 text-sm text-text-2">
            Mô hình không trả kết quả nên lần chạy này chưa có gì để sửa nhãn.{" "}
            {isLab
              ? 'Bấm "Phân tích lại" ở góc trên để chạy lần mới, rồi sửa nhãn trên lần đó.'
              : "Dán lại cảnh báo ở trang Nhập cảnh báo để chạy lần mới."}
          </p>
        </>
      ) : (
        <>
          {r.status === "invalid" && (
            <p
              role="alert"
              className="m-0 rounded-lg border border-warn-line bg-warn-weak px-4 py-3 text-sm"
            >
              Mô hình trả kết quả hỏng (luật R1) kể cả sau khi gọi lại. Cột mô hình
              để trống; người phân tích tự điền nhãn.
            </p>
          )}
          <div
            id={LABEL_ANCHOR}
            tabIndex={-1}
            className="flex scroll-mt-6 flex-col gap-6 outline-none"
          >
            <LabelEditor
              key={r.id}
              run={r}
              names={names}
              allowed={allowed}
            />
          </div>
          {r.context_summary && (
            <ContextSummaryPanel contextSummary={r.context_summary} />
          )}
          {hasInjection && (
            <InjectionPanel
              run={r}
              allowed={allowed}
            />
          )}
          <ChecksCard violations={r.violations} />
        </>
      )}

      <EvidenceLines
        pack={r.pack}
        cited={r.teacher?.bang_chung ?? []}
        injected={r.injection.lines}
      />
    </>
  );
}
