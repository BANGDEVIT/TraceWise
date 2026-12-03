import { PageHeader } from "../components/ui/PageHeader";
import { Planned } from "../components/ui/Planned";

export function EvaluationPage() {
  return (
    <>
      <PageHeader
        title="Đánh giá và nghiệm thu"
        description="Chỉ số mục 6 trên các lượt chạy 35 cảnh báo."
      />
      <Planned
        phase={5}
        items={[
          "API số liệu đánh giá",
          "Chỉ số và khoảng tin cậy, so sánh các lượt",
        ]}
      />
    </>
  );
}
