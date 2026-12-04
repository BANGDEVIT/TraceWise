import { useQuery } from "@tanstack/react-query";
import { getReviewQueue } from "../api/endpoints";

/** Danh sách cần người xem. Dùng chung cho màn Cần người xem và số trên thanh điều hướng. */
export function useReviewQueue() {
  return useQuery({
    queryKey: ["review-queue"],
    queryFn: ({ signal }) => getReviewQueue(signal),
    refetchInterval: 60_000,
    staleTime: 0, // mở màn là tải lại: hàng đợi đổi sau mỗi lần gán nhãn
  });
}
