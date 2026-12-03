import { PageHeader } from "../components/ui/PageHeader";
import { Planned } from "../components/ui/Planned";

export function LabAlertsPage() {
  return (
    <>
      <PageHeader
        title="Bộ cảnh báo lab"
        code="IF-01"
        description="35 cảnh báo lab của thầy."
      />
      <Planned
        phase={2}
        items={[
          "Bảng 35 cảnh báo (GET /alerts)",
          "Lọc theo trạng thái",
          "Phân tích một cảnh báo",
        ]}
      />
    </>
  );
}
