import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef } from "react";
import { listJobs, type Job } from "../api/jobs";

/** Danh sách hàng đợi phân tích. Đang có cảnh báo chạy thì hỏi lại mỗi 2 giây, rảnh thì 15 giây. */
export function useJobs() {
  return useQuery({
    queryKey: ["jobs"],
    queryFn: ({ signal }) => listJobs(signal),
    refetchInterval: (query) =>
      query.state.data?.some((j: Job) => j.active) ? 2_000 : 15_000,
    staleTime: 0,
  });
}

/**
 * Gọi MỘT lần ở khung trang (thanh điều hướng): mỗi khi có thêm cảnh báo phân tích xong,
 * tải lại danh sách cảnh báo lab, hàng Cần người xem và Nhật ký để số liệu ở mọi trang luôn mới.
 */
export function useJobsSync() {
  const jobs = useJobs();
  const queryClient = useQueryClient();
  const finished = (jobs.data ?? []).reduce(
    (sum, j) => sum + j.counts.done + j.counts.error,
    0,
  );
  const last = useRef<number | null>(null);

  useEffect(() => {
    if (last.current !== null && finished > last.current) {
      void queryClient.invalidateQueries({ queryKey: ["alerts"] });
      void queryClient.invalidateQueries({ queryKey: ["review-queue"] });
      void queryClient.invalidateQueries({ queryKey: ["logs"] });
    }
    last.current = finished;
  }, [finished, queryClient]);

  return jobs;
}
