import { PageHeader } from "../components/ui/PageHeader";
import { Planned } from "../components/ui/Planned";

export function InputPage() {
  return (
    <>
      <PageHeader
        title="Nhập cảnh báo"
        code="IF-01 · Ô cảnh báo"
        description="Kéo tệp cảnh báo vào, hoặc dán nội dung log. Trợ lý sẽ tóm tắt bằng tiếng Việt và gợi ý kỹ thuật ATT&CK."
      />
      <Planned
        phase={2}
        items={[
          "Kéo thả tệp .json / .jsonl, dán log",
          "Kiểm tra trường trước khi phân tích",
          "Gọi POST /analyze, hiện thời gian chờ",
        ]}
      />
    </>
  );
}
