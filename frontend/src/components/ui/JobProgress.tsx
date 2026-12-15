import { Link } from "react-router";
import type { Job } from "../../api/jobs";
import { secondsSince, useNow } from "../../hooks/useNow";
import { duration } from "../../lib/format";
import { Spinner } from "./Spinner";

interface Props {
  job: Job;
  title?: string; // vd. "Đang phân tích lại LAB-0003"
  extra?: string; // ghi chú nhỏ bên phải, vd. "còn 3 cảnh báo chờ"
  onCancel?: () => void;
  cancelling?: boolean;
}

/**
 * Tiến độ một hàng đợi đang chạy ở backend. Đếm giây theo started_at do backend ghi,
 * nên chuyển trang hay tải lại trang rồi quay lại vẫn đếm đúng.
 */
export function JobProgress({ job, title, extra, onCancel, cancelling }: Props) {
  const now = useNow(job.active);
  const total = job.items.length;
  const finished = job.counts.done + job.counts.error + job.counts.cancelled;
  const running = job.items.find((it) => it.status === "running");
  const label =
    title ??
    (running
      ? `Đang phân tích ${running.alert_ref}${total > 1 ? ` (${running.index + 1}/${total})` : ""}`
      : "Đang chờ tới lượt");

  return (
    <div className="flex flex-col gap-2 rounded-lg border border-accent-line bg-info px-4 py-3">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <Spinner
          label={
            running
              ? `${label} · ${duration(secondsSince(running.started_at, now))}`
              : label
          }
        />
        <span className="flex flex-wrap items-center gap-3 text-sm">
          {extra && <span className="text-text-2">{extra}</span>}
          {total > 1 && (
            <span className="font-mono text-text-2">
              {finished}/{total} xong
            </span>
          )}
          <Link
            to="/jobs"
            className="font-medium"
          >
            Xem hàng đợi
          </Link>
          {onCancel && job.counts.waiting > 0 && (
            <button
              type="button"
              onClick={onCancel}
              disabled={cancelling}
              className="font-medium text-text-2 underline hover:text-text disabled:opacity-50"
            >
              Bỏ các cảnh báo chưa chạy
            </button>
          )}
        </span>
      </div>
      {total > 1 && (
        <div
          className="h-1.5 overflow-hidden rounded-full bg-raised"
          role="progressbar"
          aria-valuemin={0}
          aria-valuemax={total}
          aria-valuenow={finished}
        >
          <div
            className="h-full bg-accent transition-[width]"
            style={{ width: `${(finished / total) * 100}%` }}
          />
        </div>
      )}
      <p className="m-0 text-xs text-text-2">
        Backend phân tích lần lượt từng cảnh báo (trên CPU thường khoảng 1 phút mỗi
        cảnh báo). Bạn có thể chuyển trang hoặc tải lại trang: phiên phân tích vẫn
        chạy tiếp.
      </p>
    </div>
  );
}
