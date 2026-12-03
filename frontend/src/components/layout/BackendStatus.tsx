import { useQuery } from "@tanstack/react-query";
import { API_URL } from "../../api/client";
import { getHealth } from "../../api/endpoints";

/** Chấm trạng thái kết nối backend, hỏi GET /health mỗi 30 giây. */
export function BackendStatus() {
  const health = useQuery({
    queryKey: ["health"],
    queryFn: ({ signal }) => getHealth(signal),
    refetchInterval: 30_000,
  });

  let dot = "bg-border-strong";
  let text = "Đang kết nối backend…";
  if (health.isSuccess) {
    dot = "bg-ok";
    text = `Backend sẵn sàng · ${health.data.model} · ATT&CK ${health.data.attack_version}`;
  } else if (health.isError) {
    dot = "bg-danger";
    text = "Không kết nối được backend";
  }

  return (
    <div
      className="flex items-start gap-2 px-1 text-xs text-muted"
      title={API_URL}
    >
      <span
        aria-hidden="true"
        className={`mt-1 size-2 shrink-0 rounded-full ${dot}`}
      />
      <span role="status">{text}</span>
    </div>
  );
}
