import { useParams } from "react-router";
import { PageHeader } from "../components/ui/PageHeader";
import { Planned } from "../components/ui/Planned";

export function RunDetailPage() {
  const { runId } = useParams();
  return (
    <>
      <PageHeader
        title={`Chi tiết lần phân tích #${runId}`}
        code="FR-08"
      />
      <Planned
        phase={4}
        items={[
          "Gói bằng chứng, ứng viên RAG, đầu ra thô",
          "Các luật kiểm và sự kiện theo thời gian",
        ]}
      />
    </>
  );
}
