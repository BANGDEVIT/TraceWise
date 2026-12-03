import { QueryClient } from "@tanstack/react-query";
import { ApiError } from "./client";

/**
 * TanStack Query lo phần "đang tải / lỗi / có dữ liệu" và bộ nhớ đệm.
 * Không thử lại khi lỗi 4xx (dữ liệu sai thì thử lại cũng sai) và khi hết giờ chờ.
 */
export const queryClient = new QueryClient({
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
