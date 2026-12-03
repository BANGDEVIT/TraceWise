import { PageHeader } from "../components/ui/PageHeader";
import { Planned } from "../components/ui/Planned";

export function SettingsPage() {
  return (
    <>
      <PageHeader
        title="Cài đặt"
        code="IF-04 · Cấu hình mô hình"
        description="Địa chỉ mô hình nội bộ, tên bản, thông số RAG."
      />
      <Planned
        phase={5}
        items={[
          "GET /config, POST /config/check (allowlist FR-07)",
          "Thông số RAG, tham số sinh, quy tắc gán",
        ]}
      />
    </>
  );
}
