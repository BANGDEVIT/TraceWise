import { Card } from "./Card";

/** Khung tạm cho màn hình chưa làm. Mỗi giai đoạn sẽ thay khung này bằng màn thật. */
export function Planned({ phase, items }: { phase: number; items: string[] }) {
  return (
    <Card className="flex flex-col gap-3 border-dashed border-border-muted">
      <p className="m-0 font-semibold">Làm ở giai đoạn {phase}</p>
      <ul className="m-0 flex list-disc flex-col gap-1 pl-5 text-sm text-text-2">
        {items.map((item) => (
          <li key={item}>{item}</li>
        ))}
      </ul>
    </Card>
  );
}
