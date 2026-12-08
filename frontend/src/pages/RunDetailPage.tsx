import { useQuery } from "@tanstack/react-query";
import type { ReactNode } from "react";
import { Link, useParams } from "react-router";
import { getRun } from "../api/endpoints";
import type { Run, RunEvent } from "../api/types";
import { LabelAction } from "../components/run/RunLinks";
import { ACTION_TEXT } from "../components/run/runModel";
import { Badge } from "../components/ui/Badge";
import { Card } from "../components/ui/Card";
import { ErrorBox } from "../components/ui/ErrorBox";
import { PageHeader } from "../components/ui/PageHeader";
import { Spinner } from "../components/ui/Spinner";
import { btnSecondary } from "../components/ui/styles";
import { downloadText } from "../lib/download";
import { fullDateTime, seconds, timeWithMs } from "../lib/format";

const STEP_NAMES: Record<string, string> = {
  pack: "gói bằng chứng",
  summary: "tóm tắt cho RAG",
  candidates: "ứng viên RAG",
  llm: "gọi Qwen",
  retry: "gọi lại",
  validate: "hậu kiểm",
  error: "lỗi",
  label_saved: "lưu nhãn",
};

type Detail = Record<string, unknown>;
const list = (v: unknown) => (Array.isArray(v) ? v.map(String).join(", ") : "—");

/** Một câu tóm tắt chi tiết của từng bước, đọc từ cột detail của analysis_log. */
function describe(e: RunEvent): string {
  const d: Detail = e.detail;
  switch (e.event) {
    case "pack":
      return `Gói bằng chứng mức ${String(d.level ?? 0)}, ${String(d.lines)} dòng (E1–E${String(d.lines)})`;
    case "candidates": {
      const found = Array.isArray(d.found)
        ? (d.found as { ma: string; do_giong?: number }[])
        : [];
      const top = found[0];
      const platform = d.platform
        ? `Lọc nền tảng ${String(d.platform)}`
        : "Không lọc nền tảng";
      return `${platform}, ${found.length} ứng viên${
        top
          ? `; cao nhất ${top.ma}${top.do_giong !== undefined ? ` (${top.do_giong.toFixed(2).replace(".", ",")})` : ""}`
          : ""
      }`;
    }
    case "summary":
      return `Câu tóm tắt dùng làm truy vấn: ${String(d.text ?? "")}`;
    case "llm":
      return `Lần gọi ${String(d.attempt)} · thẻ ${String(d.tag)} · finish_reason ${String(d.finish_reason)} · max_tokens ${String(
        d.max_tokens,
      )} · ${String(d.prompt_tokens ?? "?")} / ${String(d.completion_tokens ?? "?")} token`;
    case "retry":
      return `Gọi lại vì: ${String(d.reason)} · lần sau max_tokens ${String(d.next_max_tokens)}`;
    case "validate":
      return `${d.valid ? "Hợp lệ" : "Không hợp lệ"} · ${String(d.violations)} vi phạm${d.needs_review ? " · cần người xem" : ""}`;
    case "error":
      return String(d.message ?? "Lỗi không rõ");
    case "label_saved":
      return `${d.du_can_cu ? "Đủ căn cứ" : "Chưa đủ căn cứ"} · mã ${list(d.ma_attack) || "—"}${
        d.sua_tom_tat ? " · sửa tóm tắt" : ""
      }${d.sua_bang_chung ? " · sửa bằng chứng" : ""}`;
    default:
      return JSON.stringify(d);
  }
}

/** Cấu hình lúc chạy (config.settings) đọc cho người. */
function configRows(run: Run): { k: string; v: string }[] {
  const c = run.config as Detail;
  const s = (c.settings ?? {}) as Detail;
  const llm = (s.llm ?? {}) as Detail;
  const embed = (s.embed ?? {}) as Detail;
  const an = (s.analysis ?? {}) as Detail;
  const show = (v: unknown) =>
    v === undefined || v === null || v === "" ? "—" : String(v);
  return [
    {
      k: "Mô hình yêu cầu / phục vụ",
      v: `${show(c.llm_model_requested)} / ${show(c.llm_model_served)}`,
    },
    { k: "Máy chủ LLM", v: show(llm.base_url) },
    { k: "Embedding", v: `${show(embed.model)} / ${show(c.embed_model_served)}` },
    { k: "ATT&CK", v: `Enterprise ${show(c.attack_version)}` },
    { k: "Prompt", v: `${show(c.prompt)} · ${show(c.prompt_sha)}` },
    {
      k: "Ứng viên RAG",
      v: `${an.rag === false ? "tắt" : `k = ${show(an.k)}`} · lọc nền tảng ${an.platform_filter ? "bật" : "tắt"}`,
    },
    { k: "Kiểu câu truy vấn", v: show(an.query_mode) },
    { k: "temperature / seed", v: `${show(llm.temperature)} / ${show(llm.seed)}` },
    { k: "max_tokens", v: show(llm.max_tokens) },
    { k: "reasoning_effort", v: show(llm.reasoning_effort) },
    { k: "Gọi lại khi JSON hỏng", v: `${show(llm.json_retries)} lần` },
    {
      k: "Có dòng rule",
      v: c.with_rule === false ? "không (đo chèn prompt)" : "có",
    },
    { k: "Lượt chạy", v: show(c.batch ?? "api (từ giao diện)") },
  ];
}

function pretty(text: string | null): string {
  if (!text) return "—";
  try {
    return JSON.stringify(JSON.parse(text), null, 2);
  } catch {
    return text; // JSON hỏng: hiện nguyên văn
  }
}

function Section({
  title,
  note,
  children,
}: {
  title: string;
  note?: string;
  children: ReactNode;
}) {
  return (
    <Card className="flex min-w-0 flex-col gap-3">
      <h2 className="m-0 text-base font-semibold">
        {title}{" "}
        {note && <span className="text-sm font-normal text-muted">{note}</span>}
      </h2>
      {children}
    </Card>
  );
}

const preClass =
  "m-0 max-h-[420px] overflow-auto whitespace-pre-wrap rounded-lg border border-line bg-inset p-3.5 font-mono text-[13px] leading-relaxed [overflow-wrap:anywhere]";

/** FR-08: chi tiết một lần phân tích, đủ để đối chiếu và chạy lại. */
export function RunDetailPage() {
  const { runId } = useParams();
  const id = Number(runId);
  const run = useQuery({
    queryKey: ["run", id],
    queryFn: ({ signal }) => getRun(id, signal),
    enabled: Number.isInteger(id) && id > 0,
  });

  if (!Number.isInteger(id) || id <= 0) {
    return (
      <ErrorBox
        title="Đường dẫn sai"
        error={new Error(`"${runId}" không phải mã lần phân tích.`)}
      />
    );
  }
  if (run.isPending) return <Spinner label={`Đang tải lần chạy #${id}`} />;
  if (run.isError)
    return (
      <ErrorBox
        error={run.error}
        onRetry={() => void run.refetch()}
      />
    );

  const r = run.data;
  const query = r.events.find((e) => e.event === "candidates")?.detail.query;
  const ruleLine = r.pack.E1?.startsWith("rule ") ? r.pack.E1.split(";")[0] : "";
  const llmCalls = r.events.filter((e) => e.event === "llm").length;

  return (
    <>
      <nav
        aria-label="Vị trí"
        className="flex items-center gap-2 text-sm text-text-2"
      >
        <Link to="/logs">Nhật ký</Link>
        <span aria-hidden="true">/</span>
        <span className="font-mono text-text">#{r.id}</span>
      </nav>

      <PageHeader
        title={`Lần chạy #${r.id}`}
        description={
          <span className="flex flex-col gap-2">
            <span className="flex flex-wrap items-center gap-2">
              <Link
                to={`/runs/${r.id}`}
                className="font-mono"
              >
                {r.alert_ref}
              </Link>
              <span>{ruleLine}</span>
            </span>
            <span className="flex flex-wrap gap-1.5">
              <Badge
                tone={
                  r.status === "ok"
                    ? "accent"
                    : r.status === "error"
                      ? "danger"
                      : "warn"
                }
              >
                {r.status}
              </Badge>
              {r.needs_review && <Badge tone="warn">Cần người xem</Badge>}
              <Badge tone="neutral">Gọi Qwen {llmCalls} lần</Badge>
              {r.latency_s !== null && (
                <Badge tone="neutral">{seconds(r.latency_s)}</Badge>
              )}
              <Badge tone="neutral">
                {r.prompt_tokens ?? "?"} / {r.completion_tokens ?? "?"} token
              </Badge>
              <Badge tone="neutral">{fullDateTime(r.created_at)}</Badge>
            </span>
            <span className="text-xs text-muted">
              request_id <span className="font-mono">{r.request_id}</span>
            </span>
          </span>
        }
        actions={
          <>
            <button
              type="button"
              className={btnSecondary}
              onClick={() =>
                downloadText(
                  `tracewise_run_${r.id}.json`,
                  JSON.stringify(r, null, 2),
                )
              }
            >
              Tải JSON
            </button>
            <LabelAction
              runId={r.id}
              alertRef={r.alert_ref}
              status={r.status}
              size="md"
            />
          </>
        }
      />

      <Section
        title="Nhật ký"
        note="analysis_log · FR-08 · giờ Việt Nam"
      >
        <div className="overflow-x-auto">
          <table className="w-full min-w-[860px] border-collapse text-sm">
            <thead>
              <tr className="bg-raised text-left text-xs uppercase tracking-wider text-text-2">
                <th
                  scope="col"
                  className="px-3 py-2.5 font-semibold"
                >
                  Thời điểm
                </th>
                <th
                  scope="col"
                  className="p-2.5 font-semibold"
                >
                  Bước
                </th>
                <th
                  scope="col"
                  className="p-2.5 font-semibold"
                >
                  Người thực hiện
                </th>
                <th
                  scope="col"
                  className="p-2.5 font-semibold"
                >
                  Mô hình
                </th>
                <th
                  scope="col"
                  className="p-2.5 font-semibold"
                >
                  Mất
                </th>
                <th
                  scope="col"
                  className="p-2.5 font-semibold"
                >
                  Chi tiết
                </th>
              </tr>
            </thead>
            <tbody>
              {r.events.map((e, i) => (
                <tr
                  key={`${e.ts}-${i}`}
                  className="border-t border-line align-top"
                >
                  <td className="whitespace-nowrap px-3 py-2.5 font-mono text-[13px] text-text-2">
                    {timeWithMs(e.ts)}
                  </td>
                  <td className="whitespace-nowrap p-2.5">
                    <Badge
                      tone={
                        e.event === "error"
                          ? "danger"
                          : e.event === "label_saved"
                            ? "ok"
                            : "neutral"
                      }
                    >
                      {e.event}
                    </Badge>
                    <span className="mt-1 block text-xs text-muted">
                      {STEP_NAMES[e.event] ?? ""}
                    </span>
                  </td>
                  <td className="whitespace-nowrap p-2.5 text-[13px]">{e.actor}</td>
                  <td className="whitespace-nowrap p-2.5 font-mono text-[13px] text-text-2">
                    {e.event === "candidates"
                      ? String(r.config.embed_model_served ?? "—")
                      : e.event === "llm"
                        ? (e.model ?? "—")
                        : "—"}
                  </td>
                  <td className="whitespace-nowrap p-2.5 font-mono text-[13px] text-text-2">
                    {seconds(e.detail.seconds)}
                  </td>
                  <td className="p-2.5 text-[13px] [overflow-wrap:anywhere]">
                    {describe(e)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Section>

      {typeof query === "string" && (
        <Section
          title="Câu truy vấn gửi EmbeddingGemma"
          note={`đã làm sạch · kiểu ${String(((r.config.settings as Detail | undefined)?.analysis as Detail | undefined)?.query_mode ?? "—")}`}
        >
          <pre className={preClass}>{query}</pre>
          <p className="m-0 font-mono text-xs text-muted">
            Ứng viên: {r.candidates.join(", ") || "—"}
          </p>
        </Section>
      )}

      <div className="grid grid-cols-[repeat(auto-fit,minmax(360px,1fr))] gap-5">
        <Section
          title="Đầu ra thô của Qwen"
          note="trước các luật hậu kiểm"
        >
          <pre className={preClass}>{pretty(r.raw)}</pre>
        </Section>
        <Section
          title="Sau hậu kiểm"
          note={`${r.violations.length} luật đã bật`}
        >
          {r.violations.length > 0 && (
            <ul className="m-0 flex list-none flex-col gap-1.5 p-0 text-sm">
              {r.violations.map((v, i) => (
                <li
                  key={`${v.rule}-${i}`}
                  className="flex flex-wrap gap-x-2"
                >
                  <span className="font-mono text-[13px] font-semibold text-warn">
                    {v.rule}
                  </span>
                  <span className="text-text-2">{v.detail}</span>
                  <span className="text-xs text-muted">
                    → {ACTION_TEXT[v.action] ?? v.action}
                  </span>
                </li>
              ))}
            </ul>
          )}
          <pre className={preClass}>
            {r.teacher
              ? JSON.stringify(r.teacher, null, 2)
              : "— (không có kết quả hợp lệ)"}
          </pre>
        </Section>
      </div>

      {r.labels.length > 0 && (
        <Section
          title="Nhãn người đã lưu"
          note={`${r.labels.length} lần, mới nhất trước`}
        >
          <ul className="m-0 flex list-none flex-col gap-2 p-0 text-sm">
            {r.labels.map((l) => (
              <li
                key={l.id}
                className="flex flex-wrap gap-x-3 gap-y-1 border-b border-line pb-2 last:border-b-0"
              >
                <span className="font-mono text-[13px] text-text-2">
                  {fullDateTime(l.created_at)}
                </span>
                <span className="font-medium">{l.nguoi_luu}</span>
                <span className="font-mono text-[13px]">
                  {l.ma_attack.join(", ") || "chưa đủ căn cứ"}
                </span>
                {l.tom_tat !== null && <Badge tone="neutral">sửa tóm tắt</Badge>}
                {l.bang_chung !== null && (
                  <Badge tone="neutral">
                    bằng chứng {l.bang_chung.join(", ") || "—"}
                  </Badge>
                )}
                {l.ghi_chu && (
                  <span className="w-full text-text-2">Ghi chú: {l.ghi_chu}</span>
                )}
              </li>
            ))}
          </ul>
        </Section>
      )}

      <Section
        title="Cấu hình lúc chạy"
        note="lưu kèm để chạy lại được"
      >
        <dl className="m-0 grid grid-cols-[repeat(auto-fit,minmax(280px,1fr))] gap-x-6 gap-y-2.5 text-sm">
          {configRows(r).map((c) => (
            <div
              key={c.k}
              className="flex justify-between gap-3 border-b border-line pb-2"
            >
              <dt className="text-text-2">{c.k}</dt>
              <dd className="m-0 text-right font-mono text-[13px] [overflow-wrap:anywhere]">
                {c.v}
              </dd>
            </div>
          ))}
        </dl>
      </Section>
    </>
  );
}
