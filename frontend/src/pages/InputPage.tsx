import { useQueryClient } from "@tanstack/react-query";
import { useRef, useState, type ChangeEvent, type DragEvent } from "react";
import { Link, useNavigate } from "react-router";
import { ApiError, errorMessage } from "../api/client";
import { analyzeUploaded } from "../api/endpoints";
import type { AlertInput } from "../api/types";
import { UploadIcon } from "../components/layout/icons";
import { AnalyzeProgress } from "../components/ui/AnalyzeProgress";
import { Card } from "../components/ui/Card";
import { PageHeader } from "../components/ui/PageHeader";
import { btnPrimary, btnSecondary, btnGhost } from "../components/ui/styles";
import {
  evidenceLineCount,
  MAX_ALERTS,
  MAX_FILE_BYTES,
  parseAlerts,
  SAMPLE_ALERT,
} from "../lib/alertInput";

type ItemState = "waiting" | "running" | "done" | "error" | "stopped";

interface QueueItem {
  key: number;
  label: string;
  state: ItemState;
  runId?: number;
  message?: string;
}

const STATE_TEXT: Record<ItemState, string> = {
  waiting: "Đang chờ",
  running: "Đang phân tích",
  done: "Xong",
  error: "Lỗi",
  stopped: "Đã dừng",
};

export function InputPage() {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const [text, setText] = useState("");
  const [fileName, setFileName] = useState("");
  const [fileError, setFileError] = useState("");
  const [dragging, setDragging] = useState(false);
  const [busy, setBusy] = useState(false);
  const [queue, setQueue] = useState<QueueItem[]>([]);
  const abortRef = useRef<AbortController | null>(null);

  const parsed = parseAlerts(text);
  const first = parsed.alerts[0];

  function readFile(file: File | undefined) {
    setFileError("");
    if (!file) return;
    if (file.size > MAX_FILE_BYTES) {
      setFileError(`Tệp ${file.name} lớn hơn 2 MB.`);
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      setText(String(reader.result ?? ""));
      setFileName(file.name);
      setQueue([]);
    };
    reader.onerror = () => setFileError(`Không đọc được tệp ${file.name}.`);
    reader.readAsText(file);
  }

  function onDrop(e: DragEvent<HTMLElement>) {
    e.preventDefault();
    setDragging(false);
    readFile(e.dataTransfer.files[0]);
  }

  function onPickFile(e: ChangeEvent<HTMLInputElement>) {
    readFile(e.target.files?.[0]);
    e.target.value = ""; // chọn lại cùng tệp vẫn đọc được
  }

  function setItem(index: number, change: Partial<QueueItem>) {
    setQueue((items) =>
      items.map((item, i) => (i === index ? { ...item, ...change } : item)),
    );
  }

  /** Gửi lần lượt từng cảnh báo (backend chỉ chạy một lần gọi Qwen mỗi lúc). */
  async function analyzeAll(alerts: AlertInput[]) {
    const controller = new AbortController();
    abortRef.current = controller;
    setBusy(true);
    setQueue(
      alerts.map((a, i) => ({
        key: i,
        label: a.id ?? `Cảnh báo ${i + 1} (chưa có id)`,
        state: "waiting",
      })),
    );

    let lastRunId: number | undefined;
    for (const [i, alert] of alerts.entries()) {
      if (controller.signal.aborted) {
        setItem(i, { state: "stopped" });
        continue;
      }
      setItem(i, { state: "running" });
      try {
        const run = await analyzeUploaded(alert, controller.signal);
        queryClient.setQueryData(["run", run.id], run);
        lastRunId = run.id;
        setItem(i, { state: "done", runId: run.id, label: run.alert_ref });
      } catch (error) {
        const stopped = error instanceof ApiError && error.kind === "aborted";
        // 502: mô hình lỗi nhưng lần chạy vẫn được lưu, có run_id để xem
        const detail =
          error instanceof ApiError
            ? (error.detail as { run_id?: number } | undefined)
            : undefined;
        setItem(i, {
          state: stopped ? "stopped" : "error",
          message: stopped
            ? "Thôi chờ. Backend vẫn chạy xong và lưu vào Nhật ký."
            : errorMessage(error),
          runId: detail?.run_id,
        });
      }
    }

    setBusy(false);
    abortRef.current = null;
    await queryClient.invalidateQueries({ queryKey: ["alerts"] });
    // Chỉ một cảnh báo và thành công: mở luôn kết quả
    if (
      alerts.length === 1 &&
      lastRunId !== undefined &&
      !controller.signal.aborted
    ) {
      navigate(`/runs/${lastRunId}`);
    }
  }

  const checks = first
    ? [
        {
          k: "Số cảnh báo",
          v:
            parsed.alerts.length === 1
              ? "1"
              : `${parsed.alerts.length} (phân tích lần lượt)`,
        },
        { k: "Mã cảnh báo", v: first.id ?? "không có id → mã băm nội dung (FR-01)" },
        { k: "Máy", v: first.agent.name },
        { k: "Rule", v: `${first.rule.id} · level ${first.rule.level}` },
        {
          k: "Dòng bằng chứng",
          v: `${evidenceLineCount(first)} dòng (E1–E${evidenceLineCount(first)})`,
        },
      ]
    : [];

  return (
    <>
      <PageHeader
        title="Nhập cảnh báo"
        code="IF-01 · Ô cảnh báo"
        description="Kéo tệp cảnh báo vào, hoặc dán nội dung log. Trợ lý sẽ tóm tắt bằng tiếng Việt và gợi ý kỹ thuật ATT&CK."
        actions={
          <Link
            to="/lab"
            className={btnSecondary}
          >
            Chọn từ bộ cảnh báo lab
          </Link>
        }
      />

      <div className="flex flex-wrap items-start gap-5">
        <div className="flex min-w-0 flex-[3_1_540px] flex-col gap-4">
          <section
            aria-label="Kéo thả tệp"
            onDragOver={(e) => {
              e.preventDefault();
              setDragging(true);
            }}
            onDragLeave={() => setDragging(false)}
            onDrop={onDrop}
            className={`flex min-h-60 flex-col items-center justify-center gap-3 rounded-2xl border-2 border-dashed px-6 py-8 text-center ${
              dragging
                ? "border-accent bg-accent-weak"
                : "border-border-strong bg-drop"
            }`}
          >
            <span className="text-accent">
              <UploadIcon />
            </span>
            <span className="text-lg font-semibold">
              {dragging ? "Thả tệp vào đây" : "Kéo tệp cảnh báo vào đây"}
            </span>
            <span className="text-sm text-text-2">
              Tệp .json (một cảnh báo) hoặc .jsonl (mỗi dòng một cảnh báo)
            </span>
            <label className={`${btnSecondary} relative cursor-pointer`}>
              Chọn tệp từ máy
              <input
                type="file"
                accept=".json,.jsonl,.txt"
                onChange={onPickFile}
                className="absolute inset-0 cursor-pointer opacity-0"
              />
            </label>
            {fileName && (
              <span className="font-mono text-sm text-accent-text">
                Đã nhận: {fileName}
              </span>
            )}
            {fileError && (
              <span
                role="alert"
                className="text-sm text-danger"
              >
                {fileError}
              </span>
            )}
          </section>

          <div
            aria-hidden="true"
            className="flex items-center gap-3 text-sm text-muted"
          >
            <span className="h-px flex-1 bg-line" />
            hoặc dán nội dung
            <span className="h-px flex-1 bg-line" />
          </div>

          <Card className="flex flex-col gap-3">
            <label
              htmlFor="alertjson"
              className="text-sm font-semibold"
            >
              Nội dung cảnh báo
            </label>
            <textarea
              id="alertjson"
              rows={10}
              value={text}
              onChange={(e) => {
                setText(e.target.value);
                setFileName("");
                setQueue([]);
              }}
              placeholder='{"id": "LAB-0029", "rule": {...}, "agent": {...}, "full_log": "..."}'
              className="w-full resize-y rounded-lg border border-border bg-bg px-3.5 py-3 font-mono text-[13px] leading-relaxed text-text placeholder:text-muted"
            />
            <div className="flex flex-wrap gap-2.5">
              <button
                type="button"
                className={btnSecondary}
                onClick={() => setText(SAMPLE_ALERT)}
                disabled={busy}
              >
                Dán ví dụ LAB-0029
              </button>
              <button
                type="button"
                className={btnGhost}
                onClick={() => {
                  setText("");
                  setFileName("");
                  setQueue([]);
                }}
                disabled={busy}
              >
                Xoá
              </button>
            </div>
          </Card>
          <p className="m-0 text-[13px] text-muted">
            Chỉ nhập cảnh báo thuộc bộ lab. Không nhập log của hệ thống đang vận hành
            (SRS 1.2).
          </p>
        </div>

        <aside className="flex min-w-0 flex-[2_1_320px] flex-col gap-4">
          <Card className="flex flex-col gap-3">
            <h2 className="m-0 text-base font-semibold">
              Kiểm tra trước khi phân tích
            </h2>
            {!text.trim() && (
              <p className="m-0 text-sm text-muted">
                Chưa có cảnh báo. Kéo tệp vào hoặc dán nội dung.
              </p>
            )}
            {parsed.error && (
              <p
                role="alert"
                className="m-0 rounded-lg border border-danger-line bg-danger-weak px-3 py-2.5 text-sm text-danger"
              >
                {parsed.error}
              </p>
            )}
            {first && (
              <dl className="m-0 flex flex-col gap-2.5 text-sm">
                {checks.map((c) => (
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
            )}

            {busy ? (
              <AnalyzeProgress
                label={
                  parsed.alerts.length > 1
                    ? "Đang phân tích lần lượt"
                    : "Đang phân tích"
                }
                onCancel={() => abortRef.current?.abort()}
              />
            ) : (
              <button
                type="button"
                className={`${btnPrimary} min-h-[46px] text-[15px] font-semibold`}
                disabled={!first}
                onClick={() => void analyzeAll(parsed.alerts)}
              >
                {parsed.alerts.length > 1
                  ? `Phân tích ${parsed.alerts.length} cảnh báo`
                  : "Phân tích"}
              </button>
            )}
            <span className="text-xs text-muted">
              Mỗi lần tối đa {MAX_ALERTS} cảnh báo.
            </span>
          </Card>

          {queue.length > 0 && (
            <Card className="flex flex-col gap-2">
              <h2 className="m-0 text-base font-semibold">Kết quả lần này</h2>
              <ul className="m-0 flex list-none flex-col gap-2 p-0">
                {queue.map((item) => (
                  <li
                    key={item.key}
                    className="flex flex-col gap-1 border-b border-line pb-2 text-sm last:border-b-0"
                  >
                    <span className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-mono text-[13px]">{item.label}</span>
                      <span
                        className={
                          item.state === "error" ? "text-danger" : "text-text-2"
                        }
                      >
                        {STATE_TEXT[item.state]}
                      </span>
                    </span>
                    {item.message && (
                      <span className="text-xs text-text-2">{item.message}</span>
                    )}
                    {item.runId !== undefined && (
                      <Link to={`/runs/${item.runId}`}>
                        Mở kết quả #{item.runId}
                      </Link>
                    )}
                  </li>
                ))}
              </ul>
            </Card>
          )}

          <Card className="flex flex-col gap-2 text-[13px] leading-normal text-text-2">
            <h2 className="m-0 text-sm font-semibold text-text">Trường cần có</h2>
            <span>
              <code className="font-mono text-text">rule</code> (id, level,
              description) · <code className="font-mono text-text">agent.name</code>{" "}
              · <code className="font-mono text-text">full_log</code>
            </span>
            <span>
              Không có <code className="font-mono text-text">id</code> thì hệ thống
              dùng mã băm nội dung làm mã cảnh báo (FR-01).
            </span>
          </Card>
        </aside>
      </div>
    </>
  );
}
