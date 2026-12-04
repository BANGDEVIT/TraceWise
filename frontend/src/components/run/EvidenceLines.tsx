import { Badge } from "../ui/Badge";
import { Card } from "../ui/Card";

interface Props {
  pack: Record<string, string>;
  cited: string[]; // dòng mô hình dùng làm bằng chứng
  injected: string[]; // dòng có câu chèn prompt
}

/** Các dòng E… trích từ cảnh báo, để đối chiếu khi sửa. */
export function EvidenceLines({ pack, cited, injected }: Props) {
  return (
    <Card className="flex flex-col gap-2.5">
      <h2 className="m-0 text-base font-semibold">
        Dòng bằng chứng{" "}
        <span className="text-sm font-normal text-muted">
          trích từ cảnh báo, để đối chiếu khi sửa
        </span>
      </h2>
      {Object.entries(pack).map(([id, text]) => {
        const inj = injected.includes(id);
        return (
          <div
            key={id}
            className={`flex flex-wrap items-start gap-3 rounded-lg border bg-inset px-3.5 py-2.5 ${inj ? "border-warn-line" : "border-line"}`}
          >
            <span className="w-8 shrink-0 font-mono text-[13px] font-semibold text-accent-text">
              {id}
            </span>
            <span className="min-w-0 flex-[1_1_400px] font-mono text-[13px] leading-relaxed [overflow-wrap:anywhere]">
              {text}
            </span>
            <span className="flex gap-1.5">
              {cited.includes(id) && <Badge tone="accent">mô hình trích</Badge>}
              {inj && <Badge tone="warn">chứa câu chèn</Badge>}
            </span>
          </div>
        );
      })}
      <p className="m-0 text-xs text-muted">
        Mỗi dòng dài quá 400 ký tự bị cắt bớt trước khi gửi cho mô hình.
      </p>
    </Card>
  );
}
