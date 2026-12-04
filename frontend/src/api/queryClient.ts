import { MutationCache, QueryClient } from "@tanstack/react-query";
import { ApiError } from "./client";

/**
 * TanStack Query lo phần "đang tải / lỗi / có dữ liệu" và bộ nhớ đệm.
 * Không thử lại khi lỗi 4xx (dữ liệu sai thì thử lại cũng sai) và khi hết giờ chờ.
 */
export const queryClient: QueryClient = new QueryClient({
  // Sau mỗi lần phân tích hoặc lưu nhãn (mutation), các danh sách tổng hợp đều có thể đã đổi:
  // đánh dấu cũ để lần xem sau tự tải lại (số "Cần người xem" trên thanh điều hướng cũng cập nhật).
  mutationCache: new MutationCache({
    onSettled: () => {
      for (const key of ["alerts", "review-queue", "logs"])
        void queryClient.invalidateQueries({ queryKey: [key] });
    },
  }),
  defaultOptions: {
    queries: {
      retry: (failureCount, error) => {
        if (
          error instanceof ApiError &&
          (error.kind === "timeout" || (error.status >= 400 && error.status < 500))
        ) {
          return false;
        }
        return failureCount < 1;
      },
      refetchOnWindowFocus: false,
      staleTime: 30_000,
    },
    mutations: { retry: false }, // phân tích tốn 20–40 giây: không tự gọi lại
  },
});
