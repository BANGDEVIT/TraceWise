import { useEffect, useState } from "react";

/**
 * Số giây đã trôi qua kể từ lúc component được hiện (để hiện "Đang phân tích… 23 giây").
 * Dùng trong component chỉ hiện khi đang chờ, nên mỗi lần chờ mới lại đếm từ 0.
 */
export function useElapsed(): number {
  const [seconds, setSeconds] = useState(0);
  useEffect(() => {
    const start = Date.now();
    const timer = setInterval(
      () => setSeconds(Math.floor((Date.now() - start) / 1000)),
      1000,
    );
    return () => clearInterval(timer);
  }, []);
  return seconds;
}
