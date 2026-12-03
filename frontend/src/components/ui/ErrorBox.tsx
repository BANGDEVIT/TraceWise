import { errorMessage } from "../../api/client";

interface Props {
  error: unknown;
  title?: string;
  onRetry?: () => void;
}

/** Hộp báo lỗi dùng chung: câu lỗi tiếng Việt từ ApiError, kèm nút thử lại nếu có. */
export function ErrorBox({
  error,
  title = "Không tải được dữ liệu",
  onRetry,
}: Props) {
  return (
    <div
      role="alert"
      className="flex flex-col gap-2 rounded-lg border border-danger-line bg-danger-weak px-4 py-3 text-sm"
    >
      <p className="m-0 font-semibold text-danger">{title}</p>
      <p className="m-0 text-text-2">{errorMessage(error)}</p>
      {onRetry && (
        <button
          type="button"
          onClick={onRetry}
          className="self-start rounded-lg border border-border bg-raised px-3 py-1.5 text-sm font-medium text-text hover:border-border-strong"
        >
          Thử lại
        </button>
      )}
    </div>
  );
}
