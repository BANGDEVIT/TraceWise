import { useEffect, useState } from "react";

/** Giờ hiện tại (ms), cập nhật mỗi giây khi `running` = true. Dùng để đếm "đã chạy bao lâu" từ started_at. */
export function useNow(running = true): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (!running) return;
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, [running]);
  return now;
}

/** Số giây từ một thời điểm ISO đến `now`. Không có thời điểm thì 0. */
export function secondsSince(iso: string | null | undefined, now: number): number {
  if (!iso) return 0;
  const t = Date.parse(iso);
  return Number.isNaN(t) ? 0 : Math.max(0, (now - t) / 1000);
}
