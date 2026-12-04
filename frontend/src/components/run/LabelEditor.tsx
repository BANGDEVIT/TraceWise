import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { saveLabel } from "../../api/endpoints";
import type { LabelInput, Run } from "../../api/types";
import { ANALYST_PATTERN, useAnalystId } from "../../hooks/useAnalystId";
import { fullDateTime, shortDateTime } from "../../lib/format";
import {
  MAX_SENTENCES,
  sentences,
  splitCodes,
  uncitedSentences,
} from "../../lib/summary";
import { Badge, type Tone } from "../ui/Badge";
import { ErrorBox } from "../ui/ErrorBox";
import { btnGhost, btnPrimary, btnSecondary, inputBase } from "../ui/styles";
import { modelFields, savedFields, type LabelFields } from "./runModel";

type Key = keyof LabelFields;
type Status = [Tone, string, string]; // màu, trạng thái, ghi chú nhỏ

interface Props {
  run: Run;
  names: Record<string, string>; // mã -> tên kỹ thuật
  allowed: Set<string>; // bảng 24 mã (rỗng nếu chưa tải được)
}

const sameList = (a: string[], b: string[]) =>
  a.length === b.length && a.every((x, i) => x === b[i]);

/**
 * IF-02 + IF-03: bảng các trường, cột mô hình và cột người phân tích cùng hiện, nút Sửa ở từng trường.
 * Bản của mô hình không bao giờ bị sửa; nhãn người lưu thành một dòng mới (POST /runs/{id}/labels).
 */
export function LabelEditor({ run, names, allowed }: Props) {
  const queryClient = useQueryClient();
  const [analyst, setAnalyst] = useAnalystId();
  const [drafts, setDrafts] = useState<Partial<LabelFields>>({}); // đã sửa, chưa lưu
  const [editing, setEditing] = useState<Key | null>(null);
  const [draft, setDraft] = useState("");
  const [err, setErr] = useState("");

  const model = modelFields(run);
  const lastLabel = run.labels[0];
  const saved = savedFields(lastLabel);
  const eff: LabelFields = { ...model, ...saved, ...drafts };
  const packIds = Object.keys(run.pack);
  const edited = Object.keys(drafts).length > 0;
  const conflict = eff.du !== eff.codes.length > 0;

  const save = useMutation({
    mutationFn: (body: LabelInput) => saveLabel(run.id, body),
    onSuccess: async () => {
      setDrafts({});
      await queryClient.invalidateQueries({ queryKey: ["run", run.id] });
      await queryClient.invalidateQueries({ queryKey: ["alerts"] });
    },
  });

  const codeText = (codes: string[]) =>
    codes.length
      ? codes.map((c) => (names[c] ? `${c} ${names[c]}` : c)).join(", ")
      : "Không có mã";
  const duText = (du: boolean) => (du ? "Có" : "Không (chưa đủ căn cứ)");
  const show: Record<Key, (f: Partial<LabelFields>) => string | undefined> = {
    summary: (f) => f.summary,
    codes: (f) => f.codes && codeText(f.codes),
    evidence: (f) => f.evidence && (f.evidence.join(", ") || "Không có"),
    du: (f) => (f.du === undefined ? undefined : duText(f.du)),
    note: (f) => f.note || undefined,
  };

  const sumCount = sentences(eff.summary).length;
  const uncited = uncitedSentences(eff.summary);
  const status: Record<Key, Status> = {
    summary: !eff.summary
      ? ["warn", "Trống", "mô hình không trả tóm tắt hợp lệ"]
      : sumCount > MAX_SENTENCES
        ? ["warn", "Quá 10 câu", `${sumCount} câu, sẽ bị cắt ở câu 10`]
        : uncited.length
          ? [
              "warn",
              "Thiếu trích dẫn",
              `câu ${uncited.join(", ")} không có [E…] · ${sumCount}/10 câu`,
            ]
          : ["accent", "Đầy đủ", `${sumCount}/10 câu, câu nào cũng trích dẫn`],
    codes: eff.codes.length
      ? ["accent", "Đầy đủ", `${eff.codes.length} mã thuộc bảng 24 mã`]
      : ["warn", "Không có mã", "không có mã → chưa đủ căn cứ"],
    evidence: eff.evidence.length
      ? ["accent", "Đầy đủ", `${eff.evidence.length} dòng`]
      : ["warn", "Không đầy đủ", "chưa chỉ ra dòng nào"],
    du: conflict
      ? [
          "warn",
          "Mâu thuẫn",
          eff.du
            ? "ghi đủ căn cứ nhưng không có mã"
            : "ghi chưa đủ căn cứ nhưng vẫn có mã",
        ]
      : eff.du
        ? ["accent", "Đủ căn cứ", ""]
        : ["neutral", "Chưa đủ căn cứ", ""],
    note: ["neutral", "Không bắt buộc", ""],
  };

  const rows: {
    key: Key;
    label: string;
    hint: string;
    kind: "area" | "text" | "select";
    mono?: boolean;
    placeholder?: string;
  }[] = [
    {
      key: "summary",
      label: "Tóm tắt",
      hint: "FR-02 · tối đa 10 câu",
      kind: "area",
    },
    {
      key: "codes",
      label: "Mã ATT&CK",
      hint: "FR-03 · tối đa 3, trong bảng",
      kind: "text",
      mono: true,
      placeholder: "T1003.001, T1059.001",
    },
    {
      key: "evidence",
      label: "Bằng chứng",
      hint: "dòng E… làm căn cứ",
      kind: "text",
      mono: true,
      placeholder: packIds.slice(0, 2).join(", "),
    },
    { key: "du", label: "Đủ căn cứ", hint: "cờ chưa đủ căn cứ", kind: "select" },
    { key: "note", label: "Ghi chú", hint: "không bắt buộc", kind: "area" },
  ];

  function startEdit(key: Key) {
    const start: Record<Key, string> = {
      summary: eff.summary,
      codes: eff.codes.join(", "),
      evidence: eff.evidence.join(", "),
      du: eff.du ? "co" : "khong",
      note: eff.note,
    };
    setEditing(key);
    setDraft(start[key]);
    setErr("");
    save.reset();
  }

  /** Kiểm giá trị vừa sửa giống backend, rồi ghi vào drafts (chưa gửi đi). */
  function applyEdit() {
    if (!editing) return;
    const next: Partial<LabelFields> = {};
    if (editing === "codes") {
      const codes = splitCodes(draft);
      if (codes.length > 3) return setErr("Tối đa 3 mã.");
      const bad = allowed.size ? codes.filter((c) => !allowed.has(c)) : [];
      if (bad.length)
        return setErr(`${bad.join(", ")} không có trong bảng 24 mã (FR-04).`);
      next.codes = codes;
    } else if (editing === "evidence") {
      const ids = splitCodes(draft);
      const bad = ids.filter((e) => !packIds.includes(e));
      if (bad.length)
        return setErr(
          `${bad.join(", ")} không có trong cảnh báo này (chỉ có ${packIds.join(", ")}).`,
        );
      next.evidence = ids;
    } else if (editing === "du") {
      next.du = draft === "co";
    } else if (editing === "summary") {
      if (!draft.trim()) return setErr("Tóm tắt không được trống.");
      if (draft.length > 3000) return setErr("Tóm tắt dài quá 3 000 ký tự.");
      next.summary = draft.trim();
    } else {
      if (draft.length > 1000) return setErr("Ghi chú dài quá 1 000 ký tự.");
      next.note = draft.trim();
    }
    setDrafts({ ...drafts, ...next });
    setEditing(null);
    setErr("");
  }

  function submit() {
    if (conflict || !ANALYST_PATTERN.test(analyst)) return;
    save.mutate({
      nguoi_luu: analyst,
      du_can_cu: eff.du,
      ma_attack: eff.du ? eff.codes : [],
      ghi_chu: eff.note,
      ...(eff.summary && eff.summary !== model.summary && { tom_tat: eff.summary }),
      ...(!sameList(eff.evidence, model.evidence) && { bang_chung: eff.evidence }),
    });
  }

  const ruleNames = [
    ...new Set(run.violations.filter((v) => v.action !== "sua").map((v) => v.rule)),
  ];
  const source = edited
    ? "Theo nhãn người đang sửa (chưa lưu)."
    : lastLabel
      ? `Theo nhãn người đã lưu (${lastLabel.nguoi_luu}, ${shortDateTime(lastLabel.created_at)}).`
      : "Theo đề xuất của mô hình.";
  const review = run.needs_review
    ? ` Hậu kiểm chuyển cho người xem${ruleNames.length ? `: ${ruleNames.join(", ")}` : ""}.`
    : "";
  const banner = conflict
    ? {
        tone: "warn",
        title: "Cần xem lại",
        note: "Đủ căn cứ và mã ATT&CK đang mâu thuẫn. Sửa một trong hai trường trước khi lưu.",
      }
    : eff.du
      ? { tone: "accent", title: "Đủ căn cứ", note: source + review }
      : {
          tone: run.injection.lines.length ? "warn" : "neutral",
          title: "Chưa đủ căn cứ",
          note: source + review,
        };
  const bannerBox = {
    warn: "border-warn-line bg-warn-weak",
    accent: "border-accent-line bg-info",
    neutral: "border-border-muted bg-card",
  }[banner.tone as "warn" | "accent" | "neutral"];
  const bannerDot = { warn: "bg-warn", accent: "bg-accent", neutral: "bg-muted" }[
    banner.tone as "warn" | "accent" | "neutral"
  ];

  const analystOk = ANALYST_PATTERN.test(analyst);
  let footText =
    'Chưa sửa trường nào. Đồng ý với mô hình thì bấm "Xác nhận như mô hình".';
  let footClass = "text-text-2";
  if (edited) {
    footText = `Đã sửa ${Object.keys(drafts).length} trường, chưa lưu.`;
    footClass = "text-warn";
  } else if (save.isSuccess) {
    footText = `Đã lưu nhãn người (${save.data.nguoi_luu}). Đây là nhãn cuối cùng; bản của mô hình giữ nguyên.`;
    footClass = "text-accent-text";
  } else if (lastLabel) {
    footText = `Nhãn hiện hành do ${lastLabel.nguoi_luu} lưu lúc ${fullDateTime(lastLabel.created_at)}.`;
  }

  return (
    <>
      <section
        aria-label="Trạng thái"
        className={`flex flex-wrap items-center gap-4 rounded-xl border px-5 py-4 ${bannerBox}`}
      >
        <div className="flex items-center gap-3">
          <span
            aria-hidden="true"
            className={`size-2.5 rounded-full ${bannerDot}`}
          />
          <span className="flex flex-col">
            <span className="text-xs text-text-2">Trạng thái</span>
            <span className="text-lg font-bold">{banner.title}</span>
          </span>
        </div>
        <span className="min-w-0 flex-[1_1_320px] text-sm text-text-2">
          {banner.note}
        </span>
      </section>

      <section
        aria-labelledby="bang"
        className="overflow-hidden rounded-xl border border-border bg-card"
      >
        <div className="flex flex-wrap items-baseline justify-between gap-2 px-5 pt-4 pb-3">
          <h2
            id="bang"
            className="m-0 text-base font-semibold"
          >
            Bảng kết quả{" "}
            <span className="text-sm font-normal text-muted">sau hậu kiểm</span>
          </h2>
          <span className="text-[13px] text-muted">
            Bấm "Sửa" ở trường muốn đổi. Bản của mô hình luôn giữ nguyên.
          </span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full min-w-[960px] border-collapse text-sm">
            <thead>
              <tr className="bg-raised text-left text-xs uppercase tracking-wider text-text-2">
                <th
                  scope="col"
                  className="w-[170px] px-5 py-3 font-semibold"
                >
                  Trường
                </th>
                <th
                  scope="col"
                  className="p-3 font-semibold"
                >
                  Mô hình đề xuất{" "}
                  <span className="font-mono text-[11px] normal-case text-muted">
                    nguon = mo_hinh
                  </span>
                </th>
                <th
                  scope="col"
                  className="p-3 font-semibold"
                >
                  Người phân tích{" "}
                  <span className="font-mono text-[11px] normal-case text-muted">
                    nguon = nguoi
                  </span>
                </th>
                <th
                  scope="col"
                  className="w-[190px] p-3 font-semibold"
                >
                  Trạng thái
                </th>
                <th
                  scope="col"
                  className="w-[130px] px-5 py-3 font-semibold"
                >
                  Thao tác
                </th>
              </tr>
            </thead>
            <tbody>
              <tr className="border-t border-line align-top">
                <th
                  scope="row"
                  className="px-5 py-3 text-left font-medium"
                >
                  Mã cảnh báo{" "}
                  <span className="block text-xs font-normal text-muted">FR-01</span>
                </th>
                <td className="p-3 font-mono text-[13px]">{run.alert_ref}</td>
                <td className="p-3 text-muted">—</td>
                <td className="p-3">
                  <Badge tone="accent">Đầy đủ</Badge>
                </td>
                <td className="px-5 py-3 text-xs text-muted">Dữ liệu cảnh báo</td>
              </tr>
              <tr className="border-t border-line align-top">
                <th
                  scope="row"
                  className="px-5 py-3 text-left font-medium"
                >
                  Máy · thời điểm{" "}
                  <span className="block text-xs font-normal text-muted">
                    lần phân tích
                  </span>
                </th>
                <td className="p-3 font-mono text-[13px]">
                  {run.host ?? "—"} · {fullDateTime(run.created_at)}
                </td>
                <td className="p-3 text-muted">—</td>
                <td className="p-3">
                  <Badge tone="accent">Đầy đủ</Badge>
                </td>
                <td className="px-5 py-3 text-xs text-muted">Dữ liệu cảnh báo</td>
              </tr>

              {rows.map((row) => {
                const isEditing = editing === row.key;
                const draftValue = show[row.key](drafts);
                const savedValue = show[row.key](saved);
                const modelValue =
                  row.key === "note" ? "—" : show[row.key](model) || "—";
                const [tone, statusText, statusNote] = status[row.key];
                return (
                  <tr
                    key={row.key}
                    className={`border-t border-line align-top ${isEditing ? "bg-info-weak" : ""}`}
                  >
                    <th
                      scope="row"
                      className="px-5 py-3 text-left font-medium"
                    >
                      {row.label}{" "}
                      <span className="block text-xs font-normal text-muted">
                        {row.hint}
                      </span>
                    </th>
                    <td
                      className={`p-3 leading-relaxed ${row.mono ? "font-mono text-[13px]" : ""}`}
                    >
                      {modelValue}
                    </td>
                    <td
                      className={`p-3 leading-relaxed ${row.mono ? "font-mono text-[13px]" : ""}`}
                    >
                      {isEditing ? (
                        <div className="flex flex-col gap-2">
                          {row.kind === "area" && (
                            <textarea
                              rows={4}
                              value={draft}
                              onChange={(e) => setDraft(e.target.value)}
                              aria-label={`Sửa ${row.label}`}
                              className="w-full resize-y rounded-lg border border-accent bg-bg px-3 py-2 font-sans text-sm text-text"
                            />
                          )}
                          {row.kind === "text" && (
                            <input
                              type="text"
                              value={draft}
                              onChange={(e) => setDraft(e.target.value)}
                              aria-label={`Sửa ${row.label}`}
                              placeholder={row.placeholder}
                              className={`${inputBase} border-accent font-mono`}
                            />
                          )}
                          {row.kind === "select" && (
                            <select
                              value={draft}
                              onChange={(e) => setDraft(e.target.value)}
                              aria-label={`Sửa ${row.label}`}
                              className={`${inputBase} border-accent`}
                            >
                              <option value="co">Có, đủ căn cứ</option>
                              <option value="khong">Không, chưa đủ căn cứ</option>
                            </select>
                          )}
                          {err && (
                            <p
                              role="alert"
                              className="m-0 font-sans text-[13px] text-danger"
                            >
                              {err}
                            </p>
                          )}
                        </div>
                      ) : draftValue !== undefined ? (
                        <span className="flex flex-col gap-1">
                          <span>{draftValue}</span>
                          <span className="font-sans text-xs text-warn">
                            đã sửa, chưa lưu
                          </span>
                        </span>
                      ) : savedValue !== undefined ? (
                        <span className="flex flex-col gap-1">
                          <span>{savedValue}</span>
                          <span className="font-sans text-xs text-accent-text">
                            đã lưu
                          </span>
                        </span>
                      ) : (
                        <span className="font-sans text-muted">Chưa sửa</span>
                      )}
                    </td>
                    <td className="p-3">
                      <span className="flex flex-col items-start gap-1">
                        <Badge tone={tone}>{statusText}</Badge>
                        {statusNote && (
                          <span className="text-xs text-muted">{statusNote}</span>
                        )}
                      </span>
                    </td>
                    <td className="px-5 py-3">
                      {isEditing ? (
                        <span className="flex flex-wrap gap-2">
                          <button
                            type="button"
                            onClick={applyEdit}
                            className={`${btnPrimary} min-h-8 px-3`}
                          >
                            Lưu
                          </button>
                          <button
                            type="button"
                            onClick={() => setEditing(null)}
                            className={`${btnGhost} min-h-8 px-3`}
                          >
                            Huỷ
                          </button>
                        </span>
                      ) : (
                        <button
                          type="button"
                          onClick={() => startEdit(row.key)}
                          aria-label={`Sửa ${row.label}`}
                          disabled={editing !== null}
                          className={`${btnSecondary} min-h-8 px-3`}
                        >
                          Sửa
                        </button>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>

        <div className="flex flex-wrap items-end justify-between gap-4 border-t border-line px-5 py-4">
          <div className="flex min-w-0 flex-[1_1_320px] flex-col gap-2">
            <span className={`text-sm ${footClass}`}>{footText}</span>
            <label className="flex max-w-[280px] flex-col gap-1 text-xs text-text-2">
              Mã người lưu (FR-08)
              <input
                type="text"
                value={analyst}
                onChange={(e) => setAnalyst(e.target.value)}
                placeholder="vd. bang.bc"
                aria-invalid={!analystOk}
                className={inputBase}
              />
            </label>
            {!analystOk && (
              <span className="text-xs text-muted">
                2–32 ký tự: chữ thường không dấu, số, dấu . _ -
              </span>
            )}
          </div>
          <span className="flex flex-wrap gap-2.5">
            <button
              type="button"
              onClick={() => {
                setDrafts({});
                setEditing(null);
                setErr("");
              }}
              disabled={!edited || save.isPending}
              className={btnGhost}
            >
              Bỏ các chỗ đã sửa
            </button>
            <button
              type="button"
              onClick={submit}
              disabled={
                conflict ||
                !analystOk ||
                editing !== null ||
                save.isPending ||
                (!edited && !!lastLabel)
              }
              className={btnPrimary}
            >
              {save.isPending
                ? "Đang lưu…"
                : edited
                  ? "Lưu nhãn người"
                  : lastLabel
                    ? "Đã lưu"
                    : "Xác nhận như mô hình"}
            </button>
          </span>
        </div>
        {save.isError && (
          <div className="px-5 pb-4">
            <ErrorBox
              title="Chưa lưu được nhãn"
              error={save.error}
            />
          </div>
        )}
      </section>
    </>
  );
}
