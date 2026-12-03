import { PageHeader } from "../components/ui/PageHeader";
import { Planned } from "../components/ui/Planned";

export function LogPage() {
  return (
    <>
      <PageHeader
        title="Nhật ký"
        code="FR-08"
        description="Mã cảnh báo, mã mô hình, người lưu, thời điểm."
      />
      <Planned
        phase={4}
        items={["Bảng các lần phân tích (GET /runs)", "Lọc theo loại sự kiện"]}
      />
    </>
  );
}
