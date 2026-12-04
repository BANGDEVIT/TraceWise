import { useElapsed } from "../../hooks/useElapsed";
import { duration } from "../../lib/format";
import { Spinner } from "./Spinner";

interface Props {
  label?: string;
  onCancel?: () => void;
}

/**
 * Hiện khi đang chờ Qwen. Có đếm giây để người dùng biết hệ thống vẫn chạy.
 * Huỷ chỉ là thôi chờ ở trình duyệt; backend vẫn chạy xong và lưu vào Nhật ký.
 */
export function AnalyzeProgress({ label = "Đang phân tích", onCancel }: Props) {
  const seconds = useElapsed();
  return (
    <div className="flex flex-col gap-2 rounded-lg border border-accent-line bg-info px-4 py-3">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <Spinner label={`${label}… ${duration(seconds)}`} />
        {onCancel && (
          <button
            type="button"
            onClick={onCancel}
            className="text-sm font-medium text-text-2 underline hover:text-text"
          >
            Thôi chờ
          </button>
        )}
      </div>
      <p className="m-0 text-xs text-text-2">
        Qwen chạy trên CPU, thường 20–40 giây, có lúc vài phút.
        {seconds > 90 &&
          " Lâu hơn thường lệ: máy đang bận hoặc mô hình đang được nạp lại."}
      </p>
    </div>
  );
}
