import type { ContextSummaryPayload } from "../../api/types";
import { Badge, type Tone } from "../ui/Badge";
import { Card } from "../ui/Card";

const GATE_LABEL: Record<string, { text: string; tone: Tone }> = {
  pass: { text: "PromptArmor: sạch", tone: "ok" },
  sanitized: { text: "PromptArmor: đã che chỉ thị", tone: "warn" },
  review_required: { text: "PromptArmor: khóa AI", tone: "danger" },
};

const REVIEW_LABEL: Record<string, { text: string; tone: Tone }> = {
  ok: { text: "FR-02: đạt", tone: "ok" },
  warning: { text: "FR-02: cần rà soát", tone: "warn" },
  fallback: { text: "FR-02: hạ về B1", tone: "warn" },
  skipped_pi: { text: "FR-02: khóa AI (PI)", tone: "danger" },
  deterministic: { text: "FR-02: chỉ B1", tone: "neutral" },
};

/** Hiển thị cổng tiền kiểm PromptArmor và bản tóm tắt ngữ cảnh 3 khối (FR-02). */
export function ContextSummaryPanel({
  contextSummary,
}: {
  contextSummary: ContextSummaryPayload;
}) {
  const gate = contextSummary.gate;
  const sum = contextSummary.summary;
  const gateMeta = gate ? GATE_LABEL[gate.action] : null;
  const sumMeta = sum ? REVIEW_LABEL[sum.review_status] : null;

  return (
    <Card className="flex flex-col gap-3.5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="m-0 text-base font-semibold">
          Tóm tắt ngữ cảnh & Tiền kiểm{" "}
          <span className="font-mono text-xs font-normal text-muted">
            PromptArmor · FR-02
          </span>
        </h2>
        <div className="flex flex-wrap items-center gap-1.5">
          {gateMeta && <Badge tone={gateMeta.tone}>{gateMeta.text}</Badge>}
          {sumMeta && <Badge tone={sumMeta.tone}>{sumMeta.text}</Badge>}
        </div>
      </div>

      {contextSummary.status === "error" && contextSummary.error && (
        <p
          role="alert"
          className="m-0 rounded-lg border border-warn-line bg-warn-weak px-3.5 py-2.5 text-sm text-warn"
        >
          Bước tóm tắt ngữ cảnh gặp lỗi ({contextSummary.error}); luồng phân tích ATT&CK vẫn tiếp tục bình
          thường.
        </p>
      )}

      {gate && gate.action !== "pass" && gate.security_notice && (
        <div
          role="alert"
          className="flex flex-col gap-1 rounded-lg border border-warn-line bg-warn-weak px-3.5 py-2.5 text-sm"
        >
          <strong className="text-warn">{gate.security_notice}</strong>
          <span className="text-xs text-text-2">
            Thời gian cổng: {gate.gate_latency_s}s
            {gate.redactor?.affected_fields?.length
              ? ` · Trường bị ảnh hưởng: ${gate.redactor.affected_fields.join(", ")}`
              : ""}
          </span>
        </div>
      )}

      {sum && (
        <div className="flex flex-col gap-2.5">
          <div className="rounded-lg border border-line bg-inset p-3.5 text-sm">
            <div className="mb-1 text-xs font-semibold uppercase tracking-wide text-muted">
              Thẻ cảnh báo
            </div>
            <p className="m-0 text-text">{sum.alert_card}</p>
          </div>

          <div className="rounded-lg border border-line bg-inset p-3.5 text-sm">
            <div className="mb-1 text-xs font-semibold uppercase tracking-wide text-muted">
              Sự kiện
            </div>
            <pre className="m-0 whitespace-pre-wrap font-mono text-[13px] leading-relaxed text-text-2">
              {sum.event_text}
            </pre>
          </div>

          {sum.pi_notice && (!gate || gate.action === "pass") && (
            <div className="rounded-lg border border-warn-line bg-warn-weak px-3.5 py-2.5 text-sm text-warn">
              {sum.pi_notice}
            </div>
          )}

          {sum.interpretation && (
            <div className="rounded-lg border border-line bg-inset p-3.5 text-sm">
              <div className="mb-1 flex flex-wrap items-center justify-between gap-2">
                <span className="text-xs font-semibold uppercase tracking-wide text-muted">
                  Diễn giải (AI)
                </span>
                <span className="font-mono text-xs text-muted">
                  mode={sum.mode}
                  {sum.model ? ` · ${sum.model}` : ""}
                </span>
              </div>
              <p className="m-0 text-text">{sum.interpretation}</p>
            </div>
          )}

          {sum.warnings?.length > 0 && (
            <ul className="m-0 flex list-none flex-col gap-1 p-0 text-xs text-muted">
              {sum.warnings.map((w, i) => (
                <li key={i}>· {w}</li>
              ))}
            </ul>
          )}

          <p className="m-0 text-xs text-muted">
            Lưu ý: Mã [E#] trong khối Diễn giải (FR-02) đánh số theo bằng chứng chuẩn
            hóa riêng của FR-02, độc lập với danh sách dòng bằng chứng bên dưới.
          </p>
        </div>
      )}
    </Card>
  );
}
