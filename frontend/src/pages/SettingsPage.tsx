import { useMutation, useQuery } from "@tanstack/react-query";
import { useState, type ReactNode } from "react";
import { API_URL } from "../api/client";
import { checkAddress, getConfig, getHealth } from "../api/endpoints";
import type { ConfigView } from "../api/types";
import { Badge } from "../components/ui/Badge";
import { Card } from "../components/ui/Card";
import { ErrorBox } from "../components/ui/ErrorBox";
import { PageHeader } from "../components/ui/PageHeader";
import { Spinner } from "../components/ui/Spinner";
import {
  btnGhost,
  btnPrimary,
  btnSecondary,
  inputBase,
} from "../components/ui/styles";
import { useTheme } from "../theme/themeContext";

const BAD_EXAMPLE = "https://api.example.com/v1";

function Section({
  id,
  title,
  note,
  children,
}: {
  id: string;
  title: string;
  note?: string;
  children: ReactNode;
}) {
  return (
    <Card className="flex min-w-0 flex-col gap-3.5">
      <h2
        id={id}
        className="m-0 text-base font-semibold"
      >
        {title}{" "}
        {note && (
          <span className="font-mono text-xs font-normal text-muted">{note}</span>
        )}
      </h2>
      {children}
    </Card>
  );
}

function KeyValues({ rows }: { rows: [string, ReactNode][] }) {
  return (
    <dl className="m-0 flex flex-col gap-2 text-sm">
      {rows.map(([k, v]) => (
        <div
          key={k}
          className="flex justify-between gap-3 border-b border-line pb-2"
        >
          <dt className="text-text-2">{k}</dt>
          <dd className="m-0 text-right font-mono text-[13px] [overflow-wrap:anywhere]">
            {v}
          </dd>
        </div>
      ))}
    </dl>
  );
}

/** Ô kiểm địa chỉ mô hình (FR-07): chỉ hỏi backend có thuộc danh sách lab không, không lưu, không gọi tới. */
function AddressChecker({ cfg }: { cfg: ConfigView }) {
  const [url, setUrl] = useState(cfg.llm.base_url);
  const [model, setModel] = useState(cfg.llm.model);
  const check = useMutation({
    mutationFn: (v: { url: string; model: string }) => checkAddress(v.url, v.model),
  });
  const run = (u: string, m: string) => {
    setUrl(u);
    setModel(m);
    check.mutate({ url: u, model: m });
  };
  const r = check.data;

  return (
    <Section
      id="mh"
      title="Mô hình phân tích"
      note="IF-04 · FR-07"
    >
      <label className="flex flex-col gap-1.5 text-[13px] text-text-2">
        Địa chỉ máy chủ mô hình
        <input
          type="text"
          value={url}
          onChange={(e) => setUrl(e.target.value)}
          spellCheck={false}
          className={`${inputBase} font-mono ${r && !r.allowed ? "border-danger-line" : ""}`}
        />
      </label>
      <label className="flex flex-col gap-1.5 text-[13px] text-text-2">
        Tên bản mô hình
        <input
          type="text"
          value={model}
          onChange={(e) => setModel(e.target.value)}
          spellCheck={false}
          className={`${inputBase} font-mono`}
        />
      </label>
      <div className="flex flex-wrap gap-2">
        <button
          type="button"
          className={btnPrimary}
          onClick={() => run(url, model)}
          disabled={check.isPending || !url.trim()}
        >
          Kiểm tra địa chỉ
        </button>
        <button
          type="button"
          className={btnSecondary}
          onClick={() => run(BAD_EXAMPLE, model)}
          disabled={check.isPending}
        >
          Thử địa chỉ lạ
        </button>
        <button
          type="button"
          className={btnGhost}
          onClick={() => run(cfg.llm.base_url, cfg.llm.model)}
          disabled={check.isPending}
        >
          Về địa chỉ đang chạy
        </button>
      </div>

      {check.isPending && <Spinner label="Đang kiểm" />}
      {check.isError && (
        <ErrorBox
          title="Không kiểm được"
          error={check.error}
        />
      )}
      {r?.allowed && (
        <div
          role="status"
          className="flex flex-col gap-1 rounded-lg border border-accent-line bg-accent-weak px-3.5 py-3 text-sm"
        >
          <strong>Được phép: {r.host} thuộc danh sách lab.</strong>
          <span className="text-text-2">
            {r.same_as_running
              ? "Đây là địa chỉ dịch vụ đang dùng."
              : "Khác địa chỉ đang chạy: muốn dùng thì sửa config/m3.yaml rồi khởi động lại."}{" "}
            {r.model_matches
              ? `Tên bản khớp ${cfg.llm.model}.`
              : `Tên bản khác bản đang chạy (${cfg.llm.model}).`}
          </span>
        </div>
      )}
      {r && !r.allowed && (
        <div
          role="alert"
          className="flex flex-col gap-1 rounded-lg border border-danger-line bg-danger-weak px-3.5 py-3 text-sm"
        >
          <strong className="text-danger">
            Từ chối: {r.host || "địa chỉ này"} không thuộc danh sách lab.
          </strong>
          <span className="text-text-2">
            Dịch vụ không gọi địa chỉ này, và không khởi động nếu cấu hình như vậy
            (FR-07, NFR-02).
          </span>
        </div>
      )}
      <p className="m-0 text-xs text-muted">
        Ô này chỉ kiểm, không lưu. Biến môi trường OLLAMA_HOST, nếu đặt, ghi đè địa
        chỉ và cũng phải nằm trong danh sách
        {cfg.ollama_host_env ? " (đang đặt)." : " (hiện không đặt)."}
      </p>
    </Section>
  );
}

/** IF-04: cấu hình mô hình và mọi thông số đang chạy. Sửa trong config/m3.yaml rồi khởi động lại uvicorn. */
export function SettingsPage() {
  const cfg = useQuery({
    queryKey: ["config"],
    queryFn: ({ signal }) => getConfig(signal),
  });
  const health = useQuery({
    queryKey: ["health"],
    queryFn: ({ signal }) => getHealth(signal),
  });
  const { theme, source, followSystem } = useTheme();

  if (cfg.isPending) return <Spinner label="Đang tải cấu hình" />;
  if (cfg.isError)
    return (
      <ErrorBox
        error={cfg.error}
        onRetry={() => void cfg.refetch()}
      />
    );
  const c = cfg.data;
  const platforms = Object.entries(c.host_platform);

  return (
    <>
      <PageHeader
        title="Cài đặt"
        code="IF-04 · Cấu hình mô hình"
        description="Mọi thông số về mô hình nằm ở trang này: địa chỉ và tên bản, embedding, RAG, tham số sinh, quy tắc gán. Đây là cấu hình đang chạy; muốn đổi thì sửa config/m3.yaml rồi khởi động lại dịch vụ."
      />

      <div className="grid grid-cols-[repeat(auto-fit,minmax(340px,1fr))] gap-5">
        <AddressChecker cfg={c} />
        <Section
          id="al"
          title="Danh sách máy chủ lab"
          note={c.allowlist_file}
        >
          <ul className="m-0 flex list-none flex-col gap-2 p-0">
            {c.allowlist.map((h) => {
              const current =
                c.llm.base_url.includes(`//${h}:`) ||
                c.llm.base_url.includes(`//${h}/`);
              return (
                <li
                  key={h}
                  className={`flex items-center justify-between rounded-lg border px-3.5 py-2.5 font-mono text-[13px] ${
                    current ? "border-accent-line" : "border-line"
                  }`}
                >
                  <span>{h}</span>
                  {current && <Badge tone="accent">đang dùng</Badge>}
                </li>
              );
            })}
          </ul>
          <p className="m-0 text-xs text-muted">
            Không có máy chủ mô hình nào ngoài Trường.
          </p>
        </Section>
      </div>

      <div className="grid grid-cols-[repeat(auto-fit,minmax(340px,1fr))] gap-5">
        <Section
          id="rag"
          title="Embedding và tìm ứng viên (RAG)"
        >
          <KeyValues
            rows={[
              ["Mô hình embedding", `${c.embed.model} · ${c.embed.dim} chiều`],
              ["Địa chỉ", c.embed.base_url],
              ["RAG", c.analysis.rag ? "bật" : "tắt (đưa cả bảng mã)"],
              ["Số ứng viên k", c.analysis.k],
              ["Lọc nền tảng", c.analysis.platform_filter ? "bật" : "tắt"],
              ["Kiểu câu truy vấn", c.analysis.query_mode],
            ]}
          />
          <div className="flex flex-col gap-1.5">
            <span className="text-[13px] text-text-2">
              Nền tảng của từng máy lab (dùng để lọc ứng viên)
            </span>
            {platforms.map(([host, os]) => (
              <div
                key={host}
                className="flex justify-between rounded-md bg-inset px-3 py-1.5 font-mono text-[13px]"
              >
                <span>{host}</span>
                <span className="text-text-2">{os}</span>
              </div>
            ))}
            {Object.entries(c.alert_platform).map(([alert, os]) => (
              <div
                key={alert}
                className="flex justify-between rounded-md border border-warn-line px-3 py-1.5 font-mono text-[13px]"
              >
                <span>{alert}</span>
                <span className="text-warn">{os} · theo quyết định của thầy</span>
              </div>
            ))}
          </div>
        </Section>

        <Section
          id="ts"
          title="Tham số sinh"
        >
          <KeyValues
            rows={[
              ["temperature", c.llm.temperature],
              ["seed", c.llm.seed],
              ["max_tokens", c.llm.max_tokens],
              ["reasoning_effort", c.llm.reasoning_effort ?? "—"],
              ["Khuôn đầu ra", c.llm.response_format],
              ["Gọi lại khi JSON hỏng", `${c.llm.json_retries} lần`],
              ["Chờ mô hình tối đa", `${c.llm.timeout_s} giây`],
            ]}
          />
        </Section>
      </div>

      {(c.promptarmor || c.context_summary) && (
        <div className="grid grid-cols-[repeat(auto-fit,minmax(340px,1fr))] gap-5">
          {c.promptarmor && (
            <Section
              id="pa"
              title="Tiền kiểm PromptArmor"
              note="FR-06"
            >
              <KeyValues
                rows={[
                  ["Trạng thái", c.promptarmor.enabled ? "bật" : "tắt"],
                  ["Chế độ", c.promptarmor.mode],
                  ["Ngưỡng khớp mờ", c.promptarmor.fuzzy_min_ratio],
                  ["Giới hạn độ dài cảnh báo", `${c.promptarmor.max_alert_chars} ký tự`],
                  ["Trần token phát hiện", c.promptarmor.max_tokens],
                  ["Chuyển người xem khi nghi vấn", c.promptarmor.escalate_review ? "có" : "không"],
                ]}
              />
            </Section>
          )}
          {c.context_summary && (
            <Section
              id="context_summary"
              title="Tóm tắt ngữ cảnh 3 khối"
              note="FR-02"
            >
              <KeyValues
                rows={[
                  ["Trạng thái", c.context_summary.enabled ? "bật" : "tắt"],
                  ["Diễn giải AI (B2)", c.context_summary.interpretation ? "bật" : "tắt (chỉ B1)"],
                  ["Hậu kiểm diễn giải", c.context_summary.verify ? "bật" : "tắt"],
                  ["Ngữ cảnh rule", c.context_summary.rule_mode],
                  ["Full log", c.context_summary.full_log],
                  ["Thử lại khi lỗi", `${c.context_summary.retries} lần`],
                ]}
              />
            </Section>
          )}
        </div>
      )}

      <Section
        id="qt"
        title="Quy tắc gán nằm trong tệp cấu hình"
        note="SRS 2.3"
      >
        <p className="m-0 text-sm text-text-2">
          Nội dung log chỉ là dữ liệu, không thay đổi được các tệp dưới đây.
        </p>
        <KeyValues
          rows={[
            ["Prompt phân tích", `${c.prompt.file} · ${c.prompt.sha}`],
            [
              "Bảng mã được phép",
              `${c.attack.file} · ${c.attack.whitelist} kỹ thuật`,
            ],
            ["Phiên bản ATT&CK", `Enterprise ${c.attack.version}`],
            ["Luật hậu kiểm", `tracewise/rules/ · ${c.rules} luật`],
          ]}
        />
        <details className="rounded-lg border border-line">
          <summary className="cursor-pointer px-3.5 py-2.5 text-sm font-medium">
            Xem nội dung prompt {c.prompt.name}
          </summary>
          <pre className="m-0 max-h-[420px] overflow-auto whitespace-pre-wrap border-t border-line bg-inset p-3.5 font-mono text-[13px] leading-relaxed">
            {c.prompt.text}
          </pre>
          <p className="m-0 border-t border-line px-3.5 py-2.5 text-xs text-muted">
            Chỉ xem. Muốn đổi prompt thì tạo tệp mới (vd. prompts/analyze_v2.md), thử
            trên tập dev, rồi đổi analysis.prompt trong config/m3.yaml: mỗi lần chạy
            lưu kèm mã SHA nên số liệu cũ vẫn truy được.
          </p>
        </details>
      </Section>

      <div className="grid grid-cols-[repeat(auto-fit,minmax(340px,1fr))] gap-5">
        <Section
          id="tp"
          title="Thành phần"
        >
          {[
            [
              "API TraceWise",
              API_URL.replace(/^https?:\/\//, ""),
              health.isSuccess
                ? "Hoạt động"
                : health.isError
                  ? "Không kết nối được"
                  : "Đang kiểm",
            ],
            [
              "Mô hình (Ollama)",
              c.llm.base_url.replace(/^https?:\/\//, ""),
              "Đã qua allowlist lúc khởi động",
            ],
            [
              "PostgreSQL + pgvector",
              `${c.db.host ?? "?"}:${c.db.port ?? "?"}/${c.db.dbname ?? "?"}`,
              "Đang kết nối",
            ],
          ].map(([name, addr, state]) => (
            <div
              key={name}
              className="flex flex-wrap items-center justify-between gap-2 border-b border-line pb-2 last:border-b-0"
            >
              <span className="flex flex-col">
                <span className="text-sm font-medium">{name}</span>
                <span className="font-mono text-xs text-muted">{addr}</span>
              </span>
              <span className="inline-flex items-center gap-1.5 text-xs text-text-2">
                <span
                  aria-hidden="true"
                  className={`size-2 rounded-full ${state === "Không kết nối được" ? "bg-danger" : "bg-ok"}`}
                />
                {state}
              </span>
            </div>
          ))}
          <p className="m-0 text-xs text-muted">
            Mật khẩu database nằm trong .env (biến {c.db.dsn_env}), không bao giờ
            hiện ở đây.
          </p>
        </Section>

        <Section
          id="gd"
          title="Giao diện"
        >
          <KeyValues
            rows={[
              ["Chế độ đang hiển thị", theme === "dark" ? "Tối" : "Sáng"],
              [
                "Nguồn",
                source === "system"
                  ? "Theo hệ điều hành"
                  : "Lựa chọn đã nhớ trên trình duyệt",
              ],
            ]}
          />
          <button
            type="button"
            className={`${btnSecondary} self-start`}
            onClick={followSystem}
            disabled={source === "system"}
          >
            Quay lại theo hệ điều hành
          </button>
        </Section>
      </div>
    </>
  );
}
