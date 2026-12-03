import { useParams } from "react-router";
import { PageHeader } from "../components/ui/PageHeader";
import { Planned } from "../components/ui/Planned";

export function RunResultPage() {
  const { runId } = useParams();
  return (
    <>
      <PageHeader
        title={`Kết quả phân tích #${runId}`}
        code="IF-02 + IF-03"
      />
      <Planned
        phase={3}
        items={[
          "Bảng các trường: tóm tắt, mã ATT&CK, bằng chứng, đủ căn cứ",
          "Nút Sửa từng trường, lưu nhãn người",
          "Ca chèn prompt (FR-06): đầu ra thô và sau hậu kiểm",
        ]}
      />
    </>
  );
}
