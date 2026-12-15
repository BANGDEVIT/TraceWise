import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router";
import {
  cancelJob,
  cancelJobItem,
  type Job,
  type JobItem,
  type JobItemStatus,
} from "../api/jobs";
import { Badge, type Tone } from "../components/ui/Badge";
import { ErrorBox } from "../components/ui/ErrorBox";
import { JobProgress } from "../components/ui/JobProgress";
import { PageHeader } from "../components/ui/PageHeader";
import { Spinner } from "../components/ui/Spinner";
import { useJobs } from "../hooks/useJobs";
import { secondsSince, useNow } from "../hooks/useNow";
import { duration, shortDateTime } from "../lib/format";

const STATUS: Record<JobItemStatus, [Tone, string]> = {
  waiting: ["muted", "Đang chờ"],
  running: ["accent", "Đang phân tích"],
  done: ["ok", "Xong"],
  error: ["danger", "Lỗi"],
  cancelled: ["neutral", "Đã bỏ"],
};

function ItemRow({
  item,
  now,
  onCancel,
  cancelling,
}: {
  item: JobItem;
  now: number;
  onCancel: () => void;
  cancelling: boolean;
}) {
  const [tone, text] = STATUS[item.status];
  const took =
    item.status === "running"
      ? secondsSince(item.started_at, now)
      : item.started_at && item.finished_at
        ? (Date.parse(item.finished_at) - Date.parse(item.started_at)) / 1000
        : null;
  return (
    <tr className="border-t border-line align-top">
      <td className="whitespace-nowrap px-4 py-2.5 font-mono text-[13px] text-text-2">
        {item.index + 1}
      </td>
      <td className="whitespace-nowrap p-2.5 font-mono text-[13px]">
        {item.alert_ref}
      </td>
      <td className="whitespace-nowrap p-2.5 text-text-2">{item.host ?? "—"}</td>
      <td className="whitespace-nowrap p-2.5">
        <Badge tone={tone}>{text}</Badge>
      </td>
      <td className="whitespace-nowrap p-2.5 font-mono text-[13px] text-text-2">
        {took === null ? "—" : duration(took)}
      </td>
      <td className="p-2.5 text-[13px]">
        {item.status === "done" && item.needs_review && (
          <span className="text-warn">Cần người xem</span>
        )}
        {item.status === "done" && item.run_status === "invalid" && (
          <span className="text-warn"> Kết quả hỏng (R1)</span>
        )}
        {item.error && (
          <span className="block text-xs text-danger [overflow-wrap:anywhere]">
            {item.error}
          </span>
        )}
      </td>
      <td className="whitespace-nowrap px-4 py-2.5 text-right">
        {item.status === "waiting" && (
          <button
            type="button"
            onClick={onCancel}
            disabled={cancelling}
            aria-label={`Bỏ ${item.alert_ref} khỏi hàng đợi`}
            className="text-[13px] font-medium text-text-2 underline hover:text-danger disabled:opacity-50"
          >
            Bỏ
          </button>
        )}
        {item.run_id !== null && (
          <Link
            to={`/runs/${item.run_id}`}
            className="text-[13px] font-medium"
          >
            Mở #{item.run_id}
          </Link>
        )}
      </td>
    </tr>
  );
}

function JobCard({ job, now }: { job: Job; now: number }) {
  const queryClient = useQueryClient();
  const cancel = useMutation({
    mutationFn: () => cancelJob(job.id),
    onSettled: () => queryClient.invalidateQueries({ queryKey: ["jobs"] }),
  });
  // Bỏ một cảnh báo đang chờ; các cảnh báo khác trong hàng đợi vẫn chạy theo thứ tự cũ
  const cancelItem = useMutation({
    mutationFn: (index: number) => cancelJobItem(job.id, index),
    onSettled: () => queryClient.invalidateQueries({ queryKey: ["jobs"] }),
  });
  const total = job.items.length;
  const source = job.source === "lab" ? "Bộ cảnh báo lab" : "Cảnh báo dán / kéo thả";

  return (
    <section className="overflow-hidden rounded-xl border border-border bg-card">
      <header className="flex flex-wrap items-center justify-between gap-3 px-4 py-3">
        <span className="flex flex-wrap items-center gap-2.5 text-sm">
          <span className="font-semibold">{source}</span>
          <span className="font-mono text-xs text-muted">#{job.id}</span>
          <span className="text-text-2">
            · gửi lúc {shortDateTime(job.created_at)}
          </span>
          <span className="text-text-2">· {total} cảnh báo</span>
        </span>
        <span className="flex flex-wrap items-center gap-2">
          {job.counts.done > 0 && <Badge tone="ok">{job.counts.done} xong</Badge>}
          {job.counts.error > 0 && (
            <Badge tone="danger">{job.counts.error} lỗi</Badge>
          )}
          {job.counts.cancelled > 0 && (
            <Badge tone="neutral">{job.counts.cancelled} đã bỏ</Badge>
          )}
          {!job.active && <Badge tone="muted">Đã kết thúc</Badge>}
        </span>
      </header>

      {cancelItem.isError && (
        <p
          role="alert"
          className="mx-4 mb-3 mt-0 rounded-lg border border-danger-line bg-danger-weak px-3 py-2 text-sm text-danger"
        >
          Không bỏ được: {cancelItem.error.message}
        </p>
      )}
      {job.active && (
        <div className="px-4 pb-3">
          <JobProgress
            job={job}
            onCancel={() => cancel.mutate()}
            cancelling={cancel.isPending}
          />
        </div>
      )}

      <div className="relative overflow-x-auto">
        <table className="w-full min-w-[760px] border-collapse text-sm">
          <thead>
            <tr className="bg-raised text-left text-xs uppercase tracking-wider text-text-2">
              <th
                scope="col"
                className="px-4 py-2.5 font-semibold"
              >
                #
              </th>
              <th
                scope="col"
                className="p-2.5 font-semibold"
              >
                Cảnh báo
              </th>
              <th
                scope="col"
                className="p-2.5 font-semibold"
              >
                Máy
              </th>
              <th
                scope="col"
                className="p-2.5 font-semibold"
              >
                Trạng thái
              </th>
              <th
                scope="col"
                className="p-2.5 font-semibold"
              >
                Thời gian
              </th>
              <th
                scope="col"
                className="p-2.5 font-semibold"
              >
                Ghi chú
              </th>
              <th
                scope="col"
                className="px-4 py-2.5 font-semibold"
              >
                <span className="sr-only">Thao tác</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {job.items.map((item) => (
              <ItemRow
                key={item.index}
                item={item}
                now={now}
                onCancel={() => cancelItem.mutate(item.index)}
                cancelling={
                  cancelItem.isPending && cancelItem.variables === item.index
                }
              />
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}

/** Giám sát các phiên phân tích đang chạy ở backend. Tải lại trang không làm mất phiên. */
export function JobsPage() {
  const jobs = useJobs();
  const anyActive = jobs.data?.some((j) => j.active) ?? false;
  const now = useNow(anyActive);

  if (jobs.isPending) return <Spinner label="Đang tải hàng đợi phân tích" />;
  if (jobs.isError)
    return (
      <ErrorBox
        error={jobs.error}
        onRetry={() => void jobs.refetch()}
      />
    );

  const active = jobs.data.filter((j) => j.active);
  const finished = jobs.data.filter((j) => !j.active);

  return (
    <>
      <PageHeader
        title="Đang phân tích"
        code="Hàng đợi"
        description="Các phiên phân tích chạy ở backend. Backend làm lần lượt từng cảnh báo; chuyển trang hay tải lại trang không làm mất phiên. Tắt backend (uvicorn) thì các cảnh báo chưa chạy bị bỏ; cảnh báo đã xong vẫn nằm trong Nhật ký."
      />

      <h2 className="m-0 text-base font-semibold">
        Đang chạy{active.length > 0 ? ` (${active.length})` : ""}
      </h2>
      {active.length === 0 ? (
        <p className="m-0 rounded-xl border border-dashed border-border px-4 py-5 text-sm text-muted">
          Không có phiên nào đang chạy. Bấm "Phân tích" ở trang{" "}
          <Link to="/">Nhập cảnh báo</Link> hoặc{" "}
          <Link to="/lab">Bộ cảnh báo lab</Link>.
        </p>
      ) : (
        active.map((job) => (
          <JobCard
            key={job.id}
            job={job}
            now={now}
          />
        ))
      )}

      {finished.length > 0 && (
        <>
          <h2 className="m-0 text-base font-semibold">Đã kết thúc gần đây</h2>
          {finished.map((job) => (
            <JobCard
              key={job.id}
              job={job}
              now={now}
            />
          ))}
        </>
      )}
    </>
  );
}
