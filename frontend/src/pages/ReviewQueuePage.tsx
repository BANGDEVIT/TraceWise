import { PageHeader } from "../components/ui/PageHeader";
import { Planned } from "../components/ui/Planned";

export function ReviewQueuePage() {
  return (
    <>
      <PageHeader
        title="Cần người xem"
        description="Các lần phân tích bị luật kiểm đánh dấu."
      />
      <Planned
        phase={4}
        items={[
          "Danh sách cần người xem, ca chèn prompt xếp đầu",
          "Tab đã gán nhãn",
        ]}
      />
    </>
  );
}
