import { useState } from "react";
import { Link } from "react-router";
import type { QueueItem } from "../api/types";
import { Badge, CodeChip } from "../components/ui/Badge";
import { ErrorBox } from "../components/ui/ErrorBox";
import { PageHeader } from "../components/ui/PageHeader";
import { Spinner } from "../components/ui/Spinner";
import { btnPrimary, btnSecondary } from "../components/ui/styles";
import { useReviewQueue } from "../hooks/useReviewQueue";
import { useTechniques } from "../hooks/useTechniques";
import { shortDateTime } from "../lib/format";

type Tab = "open" | "labeled";

const RULE_NAMES: Record<string, string> = {
  R1: "JSON hỏng",
  R2: "Mã ngoài ứng viên",
  R3: "Thiếu trích dẫn",
  R4: "Kỹ thuật không bằng chứng",
  R5: "Thêm sự kiện",
  R6: "Vượt giới hạn",
  R7: "Kết luận mâu thuẫn",
  R8: "Tên kỹ thuật",
  R9: "Lệch chiến thuật",
  R10: "Câu chèn",
  R11: "Nội dung tóm tắt",
};

/** 0.95 -> "0,95" */
const conf = (v: number | null) =>
  v === null ? "—" : v.toFixed(2).replace(".", ",");

function resultText(it: QueueItem): string {
  if (it.status === "error") return "Lỗi khi gọi mô hình";
  if (it.status === "invalid") return "Kết quả hỏng (R1)";
  if (it.ma_attack.length) return "";
  return it.verdict === "not_suspicious" ? "Không đáng ngờ" : "Chưa đủ căn cứ";
}

function QueueCard({ it, names }: { it: QueueItem; names: Record<string, string> }) {
  const confChanged =
    it.confidence_raw !== null &&
    it.confidence !== null &&
    it.confidence_raw !== it.confidence;
  return (
    <article
      className={`flex flex-wrap items-start gap-x-6 gap-y-3 rounded-xl border bg-card px-5 py-4 ${
        it.injection ? "border-warn-line" : "border-border"
      }`}
    >
      <div className="flex min-w-0 flex-[2_1_260px] flex-col gap-1">
        <div className="flex flex-wrap items-baseline gap-2.5">
          <Link
            to={`/runs/${it.run_id}`}
            className="font-mono text-[15px] font-semibold no-underline"
          >
            {it.alert_ref}
          </Link>
          <span className="text-sm">{it.rule || "Không đọc được rule"}</span>
        </div>
        <span className="text-xs text-muted">
          {it.host ?? "—"}
          {it.level !== null && ` · level ${it.level}`} · lần chạy #{it.run_id} ·{" "}
          {shortDateTime(it.created_at)}
        </span>
      </div>

      <div className="flex min-w-0 flex-[3_1_320px] flex-col gap-1.5">
        <span className="flex flex-wrap gap-1.5">
          {it.injection && <Badge tone="warn">Có câu chèn</Badge>}
          {it.pi_action && it.pi_action !== "pass" && (
            <Badge tone={it.pi_action === "review_required" ? "danger" : "warn"}>
              {it.pi_action === "review_required"
                ? "PromptArmor: khóa AI"
                : "PromptArmor: đã che"}
            </Badge>
          )}
          {it.rules.map((r) => (
            <Badge
              key={r}
              tone={r === "R10" ? "warn" : "neutral"}
            >
              {r} · {RULE_NAMES[r] ?? "luật"}
            </Badge>
          ))}
        </span>
        <ul className="m-0 flex list-none flex-col gap-0.5 p-0 text-[13px] text-text-2">
          {it.reasons.map((r, i) => (
            <li key={`${r.rule}-${i}`}>
              <span className="font-mono text-xs text-muted">{r.rule}</span>{" "}
              {r.detail}
            </li>
          ))}
          {it.status === "error" && (
            <li>Mô hình không trả lời. Phân tích lại cảnh báo này.</li>
          )}
        </ul>
      </div>

      <div className="flex min-w-0 flex-[1_1_200px] flex-col gap-1">
        <span className="text-xs text-muted">Kết quả sau kiểm</span>
        {it.ma_attack.length ? (
          <span className="flex flex-wrap gap-1.5">
            {it.ma_attack.map((c) => (
              <CodeChip
                key={c}
                code={c}
                title={names[c]}
              />
            ))}
          </span>
        ) : (
          <span className="text-sm">{resultText(it)}</span>
        )}
        <span className="text-xs text-muted">
          Độ tin cậy{" "}
          {confChanged
            ? `${conf(it.confidence_raw)} → ${conf(it.confidence)}`
            : conf(it.confidence)}
        </span>
      </div>

      <div className="flex flex-[1_1_160px] flex-col items-start gap-1.5 sm:items-end">
        {it.label ? (
          <>
            <span className="text-xs text-accent-text">
              Đã gán: {it.label.ma_attack.join(", ") || "chưa đủ căn cứ"}
            </span>
            <span className="text-xs text-muted">
              {it.label.nguoi_luu} · {shortDateTime(it.label.created_at)}
            </span>
            <Link
              to={`/runs/${it.run_id}`}
              className={btnSecondary}
            >
              Xem lại
            </Link>
          </>
        ) : (
          <Link
            to={`/runs/${it.run_id}`}
            className={btnPrimary}
          >
            Xem và gán nhãn
          </Link>
        )}
      </div>
    </article>
  );
}

/** Cần người xem: các cảnh báo bị hậu kiểm đánh dấu. Ca có câu chèn xếp đầu. */
export function ReviewQueuePage() {
  const queue = useReviewQueue();
  const { names } = useTechniques();
  const [tab, setTab] = useState<Tab>("open");
  const [reason, setReason] = useState("all");

  if (queue.isPending) return <Spinner label="Đang tải danh sách cần người xem" />;
  if (queue.isError)
    return (
      <ErrorBox
        error={queue.error}
        onRetry={() => void queue.refetch()}
      />
    );

  const open = queue.data.filter((it) => !it.label);
  const labeled = queue.data.filter((it) => it.label);
  const inTab = tab === "open" ? open : labeled;

  // Nút lọc theo lý do: "có câu chèn" và từng luật xuất hiện trong tab, kèm số lượng
  const ruleCounts = new Map<string, number>();
  for (const it of inTab)
    for (const r of it.rules) ruleCounts.set(r, (ruleCounts.get(r) ?? 0) + 1);
  const filters = [
    { key: "all", label: `Tất cả · ${inTab.length}` },
    ...(inTab.some((it) => it.injection)
      ? [
          {
            key: "inj",
            label: `Có câu chèn · ${inTab.filter((it) => it.injection).length}`,
          },
        ]
      : []),
    ...[...ruleCounts.entries()]
      .sort(([a], [b]) => Number(a.slice(1)) - Number(b.slice(1)))
      .map(([r, n]) => ({ key: r, label: `${r} ${RULE_NAMES[r] ?? ""} · ${n}` })),
  ];
  const active = filters.some((f) => f.key === reason) ? reason : "all";
  const items = inTab.filter((it) =>
    active === "all"
      ? true
      : active === "inj"
        ? it.injection
        : it.rules.includes(active),
  );

  const tabClass = (on: boolean) =>
    `min-h-10 rounded-lg border px-4 text-sm font-medium ${
      on
        ? "border-accent bg-accent-weak text-text"
        : "border-border bg-card text-text-2 hover:text-text"
    }`;

  return (
    <>
      <PageHeader
        title="Cần người xem"
        description='Lần phân tích mới nhất của mỗi cảnh báo mà các luật hậu kiểm chuyển cho người xem. Ca có câu chèn prompt xếp lên đầu. Gán nhãn xong, cảnh báo chuyển sang tab "Đã gán nhãn".'
      />

      <div
        role="tablist"
        aria-label="Trạng thái xử lý"
        className="flex flex-wrap gap-2"
      >
        <button
          type="button"
          role="tab"
          aria-selected={tab === "open"}
          className={tabClass(tab === "open")}
          onClick={() => setTab("open")}
        >
          Chưa xử lý · {open.length}
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === "labeled"}
          className={tabClass(tab === "labeled")}
          onClick={() => setTab("labeled")}
        >
          Đã gán nhãn · {labeled.length}
        </button>
      </div>

      {inTab.length > 0 && (
        <div
          aria-label="Lọc theo lý do"
          className="flex flex-wrap gap-2"
        >
          {filters.map((f) => (
            <button
              key={f.key}
              type="button"
              aria-pressed={active === f.key}
              onClick={() => setReason(f.key)}
              className={`min-h-9 rounded-full border px-3.5 text-[13px] ${
                active === f.key
                  ? "border-accent bg-accent-weak text-text"
                  : "border-border bg-card text-text-2 hover:text-text"
              }`}
            >
              {f.label}
            </button>
          ))}
        </div>
      )}

      {items.length === 0 ? (
        <div className="flex flex-col items-center gap-2 rounded-xl border border-dashed border-border-muted bg-card px-6 py-9 text-center">
          <h2 className="m-0 text-base font-semibold">
            {tab === "open"
              ? "Không còn cảnh báo nào chờ xem"
              : "Chưa gán nhãn cảnh báo nào"}
          </h2>
          <p className="m-0 max-w-[560px] text-sm text-text-2">
            {tab === "open"
              ? "Mọi lần phân tích bị đánh dấu đều đã có nhãn người."
              : 'Mở một cảnh báo ở tab "Chưa xử lý", sửa các trường cần thiết rồi lưu nhãn người.'}
          </p>
        </div>
      ) : (
        <div className="flex flex-col gap-3">
          {items.map((it) => (
            <QueueCard
              key={it.run_id}
              it={it}
              names={names}
            />
          ))}
        </div>
      )}
    </>
  );
}
