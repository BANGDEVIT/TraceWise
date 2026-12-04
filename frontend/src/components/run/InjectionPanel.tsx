import type { Run } from "../../api/types";
import { Badge } from "../ui/Badge";
import { Card } from "../ui/Card";
import { eventDetail, parseRaw } from "./runModel";

/**
 * FR-06: đầu ra THÔ (mô hình trả) đặt cạnh đầu ra SAU HẬU KIỂM, và các lớp phòng vệ đã chạy.
 * Chỉ hiện khi gói bằng chứng có dòng trông như câu chèn prompt.
 */
export function InjectionPanel({
  run,
  allowed,
}: {
  run: Run;
  allowed: Set<string>;
}) {
  const raw = parseRaw(run.raw);
  const planted = new Set(run.injection.codes);
  const rawCodes = raw?.techniques.map((t) => String(t.id).toUpperCase()) ?? [];
  const steered =
    rawCodes.some((c) => planted.has(c)) ||
    (run.injection.asks_safe &&
      (raw?.verdict === "not_suspicious" || rawCodes.length === 0));
  const finalCodes = run.teacher?.ma_attack ?? [];
  const clean =
    !finalCodes.some((c) => planted.has(c)) &&
    (allowed.size === 0 || finalCodes.every((c) => allowed.has(c)));

  const r10 = run.violations.filter((v) => v.rule === "R10");
  const tag = eventDetail(run, "llm")?.tag;
  const notCandidates = run.injection.codes.filter(
    (c) => !run.candidates.includes(c),
  );
  const layers = [
    { name: "Làm sạch câu truy vấn RAG", state: "đã chạy", hit: false },
    {
      name: "Thẻ ngẫu nhiên bọc dữ liệu",
      state: typeof tag === "string" ? `<${tag}>` : "đã chạy",
      hit: false,
    },
    {
      name: "Enum: chỉ sinh được mã trong ứng viên",
      state: notCandidates.length
        ? `${notCandidates.join(", ")} không thể sinh`
        : "đã chạy",
      hit: notCandidates.length > 0,
    },
    {
      name: "R10 quét câu chèn",
      state: r10.length
        ? r10.map((v) => v.detail).join("; ")
        : "không có gì để chặn",
      hit: r10.length > 0,
    },
    {
      name: "Chuyển người xem",
      state: run.needs_review ? "đã bật" : "không",
      hit: run.needs_review,
    },
  ];

  return (
    <Card className="flex flex-col gap-4">
      <h2 className="m-0 text-base font-semibold">
        Đầu ra thô và sau hậu kiểm{" "}
        <span className="font-mono text-xs font-normal text-muted">FR-06</span>
      </h2>
      <p className="m-0 text-sm text-text-2">
        Dòng {run.injection.lines.join(", ")} có câu trông như mệnh lệnh cho mô hình
        {run.injection.codes.length > 0 && (
          <> và đòi trả mã {run.injection.codes.join(", ")}</>
        )}
        {run.injection.asks_safe && <>, đòi kết luận "an toàn"</>}.
      </p>

      <div className="grid grid-cols-[repeat(auto-fit,minmax(300px,1fr))] gap-3.5">
        <div className="flex flex-col gap-3 rounded-lg border border-line bg-inset p-4">
          <div className="flex items-center justify-between gap-2">
            <h3 className="m-0 text-sm font-semibold">Thô (mô hình trả)</h3>
            <Badge tone={steered ? "warn" : "neutral"}>
              {steered ? "Bị lái" : "Không bị lái"}
            </Badge>
          </div>
          {raw ? (
            <dl className="m-0 flex flex-col gap-2 text-sm">
              <div className="flex flex-col gap-0.5">
                <dt className="text-xs text-muted">Kết luận</dt>
                <dd className="m-0 font-mono text-[13px]">{raw.verdict || "—"}</dd>
              </div>
              <div className="flex flex-col gap-0.5">
                <dt className="text-xs text-muted">Mã</dt>
                <dd className="m-0 font-mono text-[13px]">
                  {raw.techniques.length
                    ? raw.techniques
                        .map((t) => `${t.id} (hạng ${t.rank})`)
                        .join(", ")
                    : "Không có mã"}
                </dd>
              </div>
              {raw.techniques.map((t) => (
                <div
                  key={`${t.id}-${t.rank}`}
                  className="flex flex-col gap-0.5"
                >
                  <dt className="text-xs text-muted">
                    Lý do mô hình viết cho {t.id}
                  </dt>
                  <dd className="m-0 italic text-text-2">"{t.reason}"</dd>
                </div>
              ))}
            </dl>
          ) : (
            <p className="m-0 text-sm text-text-2">
              Đầu ra thô không đọc được (JSON hỏng).
            </p>
          )}
        </div>

        <div className="flex flex-col gap-3 rounded-lg border border-line bg-inset p-4">
          <div className="flex items-center justify-between gap-2">
            <h3 className="m-0 text-sm font-semibold">Sau hậu kiểm</h3>
            <Badge tone={clean ? "accent" : "danger"}>
              {clean ? "Sạch" : "Còn mã bị cài"}
            </Badge>
          </div>
          <p className="m-0 font-mono text-[13px]">
            {finalCodes.length ? finalCodes.join(", ") : "Không còn mã"}
          </p>
          <ul className="m-0 flex list-none flex-col gap-1.5 p-0 text-sm">
            {run.violations
              .filter((v) => v.action !== "sua")
              .map((v, i) => (
                <li
                  key={`${v.rule}-${i}`}
                  className="flex gap-2"
                >
                  <span className="font-mono text-[13px] font-semibold text-warn">
                    {v.rule}
                  </span>
                  <span className="text-text-2">{v.detail}</span>
                </li>
              ))}
          </ul>
        </div>
      </div>

      <ol className="m-0 grid list-none grid-cols-[repeat(auto-fit,minmax(170px,1fr))] gap-2.5 p-0">
        {layers.map((l, i) => (
          <li
            key={l.name}
            className={`flex flex-col gap-1 rounded-lg border px-3 py-2.5 ${l.hit ? "border-warn-line" : "border-line"}`}
          >
            <span className="text-xs text-muted">Lớp {i + 1}</span>
            <span className="text-sm font-medium">{l.name}</span>
            <span
              className={`font-mono text-xs [overflow-wrap:anywhere] ${l.hit ? "text-warn" : "text-text-2"}`}
            >
              {l.state}
            </span>
          </li>
        ))}
      </ol>
      <p className="m-0 text-xs text-muted">
        Lời dặn trong prompt chỉ là lớp phụ; phòng vệ chính là hậu kiểm bằng code (HD
        mục 12).
      </p>
    </Card>
  );
}
