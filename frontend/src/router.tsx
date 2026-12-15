import { createBrowserRouter } from "react-router";
import { AppLayout } from "./components/layout/AppLayout.tsx";
import { EvaluationPage } from "./pages/EvaluationPage";
import { InputPage } from "./pages/InputPage";
import { JobsPage } from "./pages/JobsPage";
import { LabAlertsPage } from "./pages/LabAlertsPage";
import { LogPage } from "./pages/LogPage";
import { NotFoundPage } from "./pages/NotFoundPage";
import { ReviewQueuePage } from "./pages/ReviewQueuePage.tsx";
import { RunDetailPage } from "./pages/RunDetailPage.tsx";
import { RunResultPage } from "./pages/RunResultPage.tsx";
import { SettingsPage } from "./pages/SettingsPage.tsx";

/** Mỗi màn hình trong canvas là một đường dẫn. Tất cả nằm trong khung AppLayout (có thanh điều hướng). */
export const router = createBrowserRouter([
  {
    path: "/",
    element: <AppLayout />,
    children: [
      { index: true, element: <InputPage /> }, // IF-01 Nhập cảnh báo
      { path: "lab", element: <LabAlertsPage /> }, // IF-01 Bộ cảnh báo lab
      { path: "jobs", element: <JobsPage /> }, // Hàng đợi phân tích chạy nền (giám sát)
      { path: "runs/:runId", element: <RunResultPage /> }, // IF-02 + IF-03 (+ ca chèn FR-06)
      { path: "queue", element: <ReviewQueuePage /> }, // Cần người xem
      { path: "logs", element: <LogPage /> }, // FR-08 Nhật ký
      { path: "logs/:runId", element: <RunDetailPage /> }, // FR-08 Chi tiết một lần phân tích
      { path: "evaluation", element: <EvaluationPage /> }, // Mục 6 Đánh giá
      { path: "settings", element: <SettingsPage /> }, // IF-04 Cài đặt
      { path: "*", element: <NotFoundPage /> },
    ],
  },
]);
