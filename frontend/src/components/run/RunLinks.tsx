import { Link } from "react-router";
import type { RunStatus } from "../../api/types";
import { labelHref } from "../../lib/labelLink";
import { ChevronRightIcon, PencilIcon, RefreshIcon } from "../layout/icons";
import { btnPrimary, btnSecondary } from "../ui/styles";
import { LAB_ALERT } from "./runModel";

/** Mã lần chạy dạng chip. Bấm vào mở trang chi tiết nhật ký của lần chạy đó. */
export function RunChip({ runId }: { runId: number }) {
  return (
    <Link
      to={`/logs/${runId}`}
      title={`Xem chi tiết lần chạy #${runId}`}
      aria-label={`Chi tiết lần chạy #${runId}`}
      className="group inline-flex min-h-7 items-center gap-0.5 rounded-md border border-border bg-raised py-0.5 pr-1 pl-2 font-mono text-[13px] text-text no-underline transition-colors hover:border-accent hover:text-accent-text"
    >
      #{runId}
      <span className="text-muted transition-colors group-hover:text-accent-text">
        <ChevronRightIcon />
      </span>
    </Link>
  );
}

/**
 * Nút đi tới chỗ sửa nhãn của một lần chạy.
 * size "sm" (trong bảng): màn hẹp chỉ hiện biểu tượng, màn rộng (từ 1536px) hiện cả chữ.
 * Lần chạy lỗi không có kết quả để sửa: cảnh báo lab thì dẫn tới trang kết quả để phân tích lại,
 * cảnh báo dán vào thì chỉ ghi chú (trang kết quả không có nút phân tích lại cho loại này).
 */
export function LabelAction({
  runId,
  alertRef,
  status,
  size = "sm",
}: {
  runId: number;
  alertRef: string;
  status: RunStatus | null;
  size?: "sm" | "md";
}) {
  const small = size === "sm";
  const iconSize = small ? 14 : 16;
  const cls = small
    ? `${btnSecondary} min-h-8 px-2 text-[13px] 2xl:px-3`
    : btnSecondary;
  const text = (t: string) =>
    small ? <span className="hidden 2xl:inline">{t}</span> : t;
  if (status === "error") {
    if (!LAB_ALERT.test(alertRef)) {
      return (
        <span
          title="Lỗi mô hình, không có kết quả để sửa"
          className="text-xs text-muted"
        >
          {small ? "—" : "Lỗi mô hình · không có kết quả để sửa"}
        </span>
      );
    }
    return (
      <Link
        to={`/runs/${runId}`}
        title="Lần chạy này lỗi, chưa có kết quả để sửa. Mở trang kết quả để phân tích lại."
        aria-label={`Phân tích lại ${alertRef}`}
        className={cls}
      >
        <RefreshIcon size={iconSize} />
        {text("Phân tích lại")}
      </Link>
    );
  }
  return (
    <Link
      to={labelHref(runId)}
      aria-label={`Sửa nhãn lần chạy #${runId}`}
      title="Sửa nhãn"
      className={small ? cls : btnPrimary}
    >
      <PencilIcon size={iconSize} />
      {text("Sửa nhãn")}
    </Link>
  );
}
