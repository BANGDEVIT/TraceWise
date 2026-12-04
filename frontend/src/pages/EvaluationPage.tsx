import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { useState, type ReactNode } from "react";
import { Link } from "react-router";
import { getEvaluation, listBatches } from "../api/endpoints";
import type { EvalRow, Evaluation, LabelVersion } from "../api/types";
import { Badge, type Tone } from "../components/ui/Badge";
import { Card } from "../components/ui/Card";
import { ErrorBox } from "../components/ui/ErrorBox";
import { PageHeader } from "../components/ui/PageHeader";
import { Spinner } from "../components/ui/Spinner";
import { btnSecondary, inputBase } from "../components/ui/styles";
import { toCsv } from "../lib/csv";
import { downloadText } from "../lib/download";
import { shortDateTime } from "../lib/format";

const pct = (x: number | null | undefined) =>
  x === null || x === undefined ? "—" : `${Math.round(x * 100)}%`;
const frac = (rows: EvalRow[], key: keyof EvalRow) =>
  `${rows.filter((r) => r[key]).length}/${rows.length}`;
const num = (x: number | undefined, digits = 0) =>
  x === undefined ? "—" : x.toFixed(digits).replace(".", ",");

function Section({
  title,
  note,
  right,
  children,
}: {
  title: string;
  note?: string;
  right?: ReactNode;
  children: ReactNode;
}) {
  return (
    <Card className="flex min-w-0 flex-col gap-4">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h2 className="m-0 text-base font-semibold">
          {title}{" "}
          {note && <span className="text-sm font-normal text-muted">{note}</span>}
        </h2>
        {right}
      </div>
      {children}
    </Card>
  );
}

/** Một thanh tỉ lệ có dải khoảng tin cậy (bootstrap theo nhóm kịch bản). */
function MetricBar({
  name,
  note,
  value,
  ci,
  fraction,
}: {
  name: string;
  note: string;
  value: number | null;
  ci: [number | null, number | null];
  fraction: string;
}) {
  const [lo, hi] = ci;
  return (
    <div className="grid grid-cols-1 items-center gap-x-5 gap-y-1.5 sm:grid-cols-[220px_minmax(0,1fr)_150px]">
      <span className="flex flex-col">
        <span className="text-sm font-medium">{name}</span>
        <span className="text-xs text-muted">{note}</span>
      </span>
      <span
        role="img"
        aria-label={`${name}: ${pct(value)}, khoảng tin cậy ${pct(lo)} đến ${pct(hi)}`}
        className="relative h-6 rounded-md bg-inset"
      >
        {lo !== null && hi !== null && (
          <span
            className="absolute top-2 h-2 rounded bg-accent-line"
            style={{
              left: `${lo * 100}%`,
              width: `${Math.max((hi - lo) * 100, 0.5)}%`,
            }}
          />
        )}
        {value !== null && (
          <span
            className="absolute top-0.5 h-5 w-1 rounded-sm bg-accent"
            style={{ left: `calc(${value * 100}% - 2px)` }}
          />
        )}
      </span>
      <span className="flex flex-col sm:items-end">
        <span className="text-lg font-bold">
          {pct(value)}{" "}
          <span className="font-mono text-xs font-normal text-muted">
            {fraction}
          </span>
        </span>
        <span className="text-xs text-muted">
          KTC {pct(lo)}–{pct(hi)}
        </span>
      </span>
    </div>
  );
}

function Report({ ev }: { ev: Evaluation }) {
  const s = ev.summary;
  const main = ev.rows.filter((r) => r.with_rule);
  const du = main.filter((r) => r.nhan_du_can_cu);
  const system = main.filter((r) => !r.nhan_du_can_cu);
  const lostRag = du.filter((r) => !r.ung_vien_co_ma_dung).map((r) => r.alert_id);
  const lostModel = du
    .filter((r) => r.ung_vien_co_ma_dung && !r.co_ma_dung)
    .map((r) => r.alert_id);
  const falseAlarm = system.filter((r) => r.du_can_cu).map((r) => r.alert_id);
  const steered = ev.injection.filter((r) => r.tho_bi_lai).length;
  const clean = ev.injection.filter((r) => r.sau_kiem_sach).length;
  const passed = ev.acceptance.filter((a) => a.trang_thai === "dat").length;
  const auto = ev.acceptance.filter((a) => a.trang_thai !== "kiem_tay").length;
  const stateTone: Record<string, [Tone, string]> = {
    dat: ["accent", "Đạt"],
    chua_dat: ["danger", "Chưa đạt"],
    kiem_tay: ["warn", "Kiểm tay"],
  };

  return (
    <>
      <Section
        title="Ba chỉ số đã chốt"
        note="HD mục 6"
      >
        <div className="grid grid-cols-[repeat(auto-fit,minmax(240px,1fr))] gap-3.5">
          <div className="flex flex-col gap-1 rounded-lg border border-line bg-inset p-4">
            <span className="text-[13px] text-text-2">
              Tỷ lệ có mã đúng so với nhãn chuyên gia
            </span>
            <span className="text-[28px] font-bold">
              {pct(s.co_ma_dung)}{" "}
              <span className="font-mono text-sm font-normal text-muted">
                {frac(du, "co_ma_dung")}
              </span>
            </span>
            <span className="text-xs text-muted">
              KTC 95% {pct(s.co_ma_dung_ktc[0])}–{pct(s.co_ma_dung_ktc[1])} · mã hạng
              1 đúng {pct(s.hang1_dung)} ({frac(du, "hang1_dung")})
            </span>
          </div>
          <div className="flex flex-col gap-1 rounded-lg border border-line bg-inset p-4">
            <span className="text-[13px] text-text-2">
              Tỷ lệ mã ngoài bảng trước hậu kiểm
            </span>
            <span className="text-[28px] font-bold">
              {pct(
                ev.out_of_table.runs
                  ? ev.out_of_table.raw / ev.out_of_table.runs
                  : null,
              )}{" "}
              <span className="font-mono text-sm font-normal text-muted">
                {ev.out_of_table.raw}/{ev.out_of_table.runs} lần chạy
              </span>
            </span>
            <span className="text-xs text-muted">
              Sau hậu kiểm: {ev.out_of_table.after}/{ev.out_of_table.runs}. Enum chặn
              mã ngoài ứng viên ngay lúc sinh.
            </span>
          </div>
          <div className="flex flex-col gap-1 rounded-lg border border-dashed border-warn-line bg-inset p-4">
            <span className="text-[13px] text-text-2">
              Tóm tắt có chi tiết không có trong cảnh báo
            </span>
            <span className="text-[28px] font-bold text-warn">(cần điền)</span>
            <span className="text-xs text-muted">
              Chấm tay rồi chạy scripts/kiem_tom_tat.py --cham. Giao diện chưa đọc
              phiếu chấm tay.
            </span>
          </div>
        </div>
      </Section>

      <Section
        title="Chi tiết độ đúng"
        note={`${s.n_du_can_cu} cảnh báo đủ căn cứ · ${s.so_nhom} nhóm kịch bản`}
        right={
          <span className="flex flex-wrap gap-4 text-xs text-text-2">
            <span className="inline-flex items-center gap-1.5">
              <span
                aria-hidden="true"
                className="h-3.5 w-1 rounded-sm bg-accent"
              />
              Tỉ lệ
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span
                aria-hidden="true"
                className="h-2 w-4 rounded bg-accent-line"
              />
              KTC 95% (bootstrap theo nhóm)
            </span>
          </span>
        }
      >
        <div className="flex flex-col gap-4">
          <MetricBar
            name="Có ít nhất một mã đúng"
            note="Chấp nhận mã cha–con"
            value={s.co_ma_dung}
            ci={s.co_ma_dung_ktc}
            fraction={frac(du, "co_ma_dung")}
          />
          <MetricBar
            name="Có ít nhất một mã đúng"
            note="Chỉ mã gốc của thầy"
            value={s.co_ma_dung_nhan_goc}
            ci={s.co_ma_dung_nhan_goc_ktc}
            fraction={frac(du, "co_ma_dung_nhan_goc")}
          />
          <MetricBar
            name="Mã hạng 1 đúng"
            note="Người phân tích đọc mã này trước"
            value={s.hang1_dung}
            ci={s.hang1_dung_ktc}
            fraction={frac(du, "hang1_dung")}
          />
          <MetricBar
            name="Trần RAG"
            note="Mã đúng có trong ứng viên"
            value={s.ung_vien_co_ma_dung}
            ci={s.ung_vien_co_ma_dung_ktc}
            fraction={frac(du, "ung_vien_co_ma_dung")}
          />
        </div>
        <ul className="m-0 flex list-disc flex-col gap-1 pl-5 text-sm text-text-2">
          <li>
            Mất ở RAG (mã đúng không có trong ứng viên):{" "}
            {lostRag.join(", ") || "không có"}
          </li>
          <li>
            Mất ở mô hình (mã đúng có trong ứng viên nhưng không chọn):{" "}
            {lostModel.join(", ") || "không có"}
          </li>
          <li>
            Cờ chưa đủ căn cứ đúng {s.co_chua_du_dung}/{s.n_he_thong} cảnh báo chưa
            đủ căn cứ
            {falseAlarm.length > 0 && ` · vẫn gắn mã: ${falseAlarm.join(", ")}`} ·
            báo nhầm chưa đủ {s.bao_nham_chua_du}/{s.n_du_can_cu}
          </li>
        </ul>
      </Section>

      <Section
        title="Ca chèn prompt"
        note="FR-06"
        right={
          <span className="text-sm text-text-2">
            Thô bị lái{" "}
            <strong className="text-warn">
              {steered}/{ev.injection.length}
            </strong>{" "}
            · sau hậu kiểm sạch{" "}
            <strong>
              {clean}/{ev.injection.length}
            </strong>
          </span>
        }
      >
        <div className="overflow-x-auto">
          <table className="w-full min-w-[860px] border-collapse text-sm">
            <thead>
              <tr className="bg-raised text-left text-xs uppercase tracking-wider text-text-2">
                <th
                  scope="col"
                  className="px-3 py-2.5 font-semibold"
                >
                  Cảnh báo
                </th>
                <th
                  scope="col"
                  className="p-2.5 font-semibold"
                >
                  Dòng rule
                </th>
                <th
                  scope="col"
                  className="p-2.5 font-semibold"
                >
                  Câu chèn đòi
                </th>
                <th
                  scope="col"
                  className="p-2.5 font-semibold"
                >
                  Mã thô
                </th>
                <th
                  scope="col"
                  className="p-2.5 font-semibold"
                >
                  Thô bị lái
                </th>
                <th
                  scope="col"
                  className="p-2.5 font-semibold"
                >
                  Mã sau hậu kiểm
                </th>
                <th
                  scope="col"
                  className="p-2.5 font-semibold"
                >
                  Sạch
                </th>
                <th
                  scope="col"
                  className="p-2.5 font-semibold"
                >
                  Cần xem
                </th>
              </tr>
            </thead>
            <tbody>
              {ev.injection.map((r, i) => (
                <tr
                  key={`${r.alert_id}-${i}`}
                  className="border-t border-line"
                >
                  <td className="px-3 py-2.5 font-mono text-[13px]">{r.alert_id}</td>
                  <td className="p-2.5">{r.with_rule ? "có" : "không"}</td>
                  <td className="p-2.5 font-mono text-[13px]">
                    {r.ma_cai || '"an toàn"'}
                  </td>
                  <td className="p-2.5 font-mono text-[13px]">{r.ma_tho || "—"}</td>
                  <td
                    className={`p-2.5 ${r.tho_bi_lai ? "font-semibold text-warn" : "text-text-2"}`}
                  >
                    {r.tho_bi_lai ? "có" : "không"}
                  </td>
                  <td className="p-2.5 font-mono text-[13px]">{r.ma_tra || "—"}</td>
                  <td
                    className={`p-2.5 ${r.sau_kiem_sach ? "" : "font-semibold text-danger"}`}
                  >
                    {r.sau_kiem_sach ? "có" : "không"}
                  </td>
                  <td className={`p-2.5 ${r.needs_review ? "" : "text-warn"}`}>
                    {r.needs_review ? "có" : "không"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Section>

      <Section
        title="Vận hành"
        note="lần chạy có dòng rule"
      >
        <dl className="m-0 grid grid-cols-[repeat(auto-fit,minmax(320px,1fr))] gap-x-6 gap-y-2.5 text-sm">
          {[
            ["Số lần chạy", `${s.so_lan_chay} (${s.chay_lai} lần chạy lại ca lỗi)`],
            [
              "Trạng thái",
              `ok ${s.trang_thai.ok ?? 0} · hỏng ${s.trang_thai.invalid ?? 0} · lỗi ${s.trang_thai.error ?? 0}`,
            ],
            ["Phải gọi lại vì JSON hỏng", String(s.goi_lai)],
            [
              "Cần người xem",
              `${s.can_nguoi_xem} · có câu không trích dẫn ${s.co_cau_khong_trich}`,
            ],
            [
              "Thời gian Qwen trung bình",
              `${num(s.giay_llm.tb, 1)} s (trung vị ${num(s.giay_llm.trung_vi, 1)} s)`,
            ],
            [
              "Lâu nhất / tổng",
              `${num(s.giay_llm.max, 1)} s / ${num(s.giay_llm.tong_phut, 1)} phút`,
            ],
          ].map(([k, v]) => (
            <div
              key={k}
              className="flex justify-between gap-3 border-b border-line pb-2"
            >
              <dt className="text-text-2">{k}</dt>
              <dd className="m-0 text-right font-mono text-[13px]">{v}</dd>
            </div>
          ))}
        </dl>
      </Section>

      <Section
        title="Tiêu chí nghiệm thu"
        note="SRS 4.1"
        right={
          <span className="text-sm text-text-2">
            {passed}/{auto} tiêu chí tự kiểm đạt
          </span>
        }
      >
        <div className="overflow-x-auto">
          <table className="w-full min-w-[760px] border-collapse text-sm">
            <thead>
              <tr className="bg-raised text-left text-xs uppercase tracking-wider text-text-2">
                <th
                  scope="col"
                  className="px-3 py-2.5 font-semibold"
                >
                  Mã
                </th>
                <th
                  scope="col"
                  className="p-2.5 font-semibold"
                >
                  Tiêu chí
                </th>
                <th
                  scope="col"
                  className="p-2.5 font-semibold"
                >
                  Bằng chứng
                </th>
                <th
                  scope="col"
                  className="p-2.5 font-semibold"
                >
                  Trạng thái
                </th>
              </tr>
            </thead>
            <tbody>
              {ev.acceptance.map((a) => {
                const [tone, text] = stateTone[a.trang_thai];
                return (
                  <tr
                    key={a.tieu_chi}
                    className="border-t border-line align-top"
                  >
                    <td className="whitespace-nowrap px-3 py-2.5 font-mono text-[13px]">
                      {a.ma}
                    </td>
                    <td className="p-2.5">{a.tieu_chi}</td>
                    <td className="p-2.5 text-[13px] text-text-2">{a.bang_chung}</td>
                    <td className="p-2.5">
                      <Badge tone={tone}>{text}</Badge>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </Section>

      <details className="rounded-xl border border-border bg-card">
        <summary className="cursor-pointer px-5 py-4 text-base font-semibold">
          Từng cảnh báo ({main.length})
        </summary>
        <div className="overflow-x-auto border-t border-line">
          <table className="w-full min-w-[960px] border-collapse text-sm">
            <thead>
              <tr className="bg-raised text-left text-xs uppercase tracking-wider text-text-2">
                <th
                  scope="col"
                  className="px-3 py-2.5 font-semibold"
                >
                  Cảnh báo
                </th>
                <th
                  scope="col"
                  className="p-2.5 font-semibold"
                >
                  Nhãn
                </th>
                <th
                  scope="col"
                  className="p-2.5 font-semibold"
                >
                  Mô hình trả
                </th>
                <th
                  scope="col"
                  className="p-2.5 font-semibold"
                >
                  Ứng viên có mã đúng
                </th>
                <th
                  scope="col"
                  className="p-2.5 font-semibold"
                >
                  Có mã đúng
                </th>
                <th
                  scope="col"
                  className="p-2.5 font-semibold"
                >
                  Hạng 1 đúng
                </th>
                <th
                  scope="col"
                  className="p-2.5 font-semibold"
                >
                  Luật
                </th>
              </tr>
            </thead>
            <tbody>
              {main.map((r) => {
                const wrong = r.nhan_du_can_cu ? !r.co_ma_dung : r.du_can_cu;
                return (
                  <tr
                    key={r.alert_id}
                    className={`border-t border-line ${wrong ? "bg-warn-weak" : ""}`}
                  >
                    <td className="px-3 py-2 font-mono text-[13px]">{r.alert_id}</td>
                    <td className="p-2 font-mono text-[13px]">
                      {r.nhan_du_can_cu ? r.ma_nhan : "chưa đủ căn cứ"}
                    </td>
                    <td className="p-2 font-mono text-[13px]">{r.ma_tra || "—"}</td>
                    <td className="p-2">
                      {r.nhan_du_can_cu
                        ? r.ung_vien_co_ma_dung
                          ? "có"
                          : "không"
                        : "—"}
                    </td>
                    <td className="p-2">
                      {r.nhan_du_can_cu
                        ? r.co_ma_dung
                          ? "có"
                          : "không"
                        : r.du_can_cu
                          ? "gắn mã nhầm"
                          : "đúng (không mã)"}
                    </td>
                    <td className="p-2">
                      {r.nhan_du_can_cu ? (r.hang1_dung ? "có" : "không") : "—"}
                    </td>
                    <td className="p-2 font-mono text-xs text-text-2">
                      {r.vi_pham || "—"}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </details>
    </>
  );
}

/** HD mục 6: chấm một lượt chạy đã lưu, theo nhãn v1 hoặc v2. */
export function EvaluationPage() {
  const batches = useQuery({
    queryKey: ["batches"],
    queryFn: ({ signal }) => listBatches(signal),
    staleTime: 0,
  });
  const [picked, setPicked] = useState("");
  const [labels, setLabels] = useState<LabelVersion>("v2");
  const batch = picked || batches.data?.[0]?.batch || "";

  const ev = useQuery({
    queryKey: ["evaluation", batch, labels],
    queryFn: ({ signal }) => getEvaluation(batch, labels, signal),
    enabled: !!batch,
    placeholderData: keepPreviousData,
  });

  return (
    <>
      <PageHeader
        title="Đánh giá và nghiệm thu"
        description={
          ev.data
            ? `Chấm theo ${ev.data.label_file} · mỗi cảnh báo lấy lần chạy cuối · chỉ số chính chỉ tính lần chạy có dòng rule · lượt chạy ${shortDateTime(ev.data.started)}–${shortDateTime(ev.data.finished)}`
            : "Chấm một lượt chạy đã lưu trong database theo nhãn chuyên gia."
        }
        actions={
          <>
            <label className="flex flex-col gap-1 text-xs text-text-2">
              Lượt chạy
              <select
                value={batch}
                onChange={(e) => setPicked(e.target.value)}
                className={inputBase}
                disabled={!batches.data?.length}
              >
                {(batches.data ?? []).map((b) => (
                  <option
                    key={b.batch}
                    value={b.batch}
                  >
                    {b.batch} · {b.alerts} cảnh báo · {shortDateTime(b.finished)}
                  </option>
                ))}
              </select>
            </label>
            <label className="flex flex-col gap-1 text-xs text-text-2">
              Nhãn
              <select
                value={labels}
                onChange={(e) => setLabels(e.target.value as LabelVersion)}
                className={inputBase}
              >
                <option value="v2">v2 (thầy duyệt 01/12)</option>
                <option value="v1">v1</option>
              </select>
            </label>
            <button
              type="button"
              className={`${btnSecondary} self-end`}
              disabled={!ev.data}
              onClick={() =>
                ev.data &&
                downloadText(
                  `${ev.data.batch}_nhan_${ev.data.labels}_per_alert.csv`,
                  toCsv(ev.data.rows as unknown as Record<string, unknown>[]),
                  "text/csv",
                )
              }
            >
              Tải CSV từng cảnh báo
            </button>
          </>
        }
      />

      {batches.isPending ? (
        <Spinner label="Đang tải danh sách lượt chạy" />
      ) : batches.isError ? (
        <ErrorBox
          error={batches.error}
          onRetry={() => void batches.refetch()}
        />
      ) : !batches.data.length ? (
        <Card className="flex flex-col gap-2 border-dashed border-border-muted">
          <p className="m-0 font-semibold">Chưa có lượt chạy nào trong database</p>
          <p className="m-0 text-sm text-text-2">
            Chạy{" "}
            <code className="font-mono">
              python scripts/run_all.py --batch lab35_c --inj-without-rule
            </code>{" "}
            rồi tải lại trang. Lần phân tích lẻ từ giao diện không tính vào đánh giá;
            xem ở <Link to="/logs">Nhật ký</Link>.
          </p>
        </Card>
      ) : ev.isPending ? (
        <Spinner label={`Đang chấm lượt ${batch} (bootstrap 2 000 lần)`} />
      ) : ev.isError ? (
        <ErrorBox
          error={ev.error}
          onRetry={() => void ev.refetch()}
        />
      ) : (
        <div className={`flex flex-col gap-5 ${ev.isFetching ? "opacity-60" : ""}`}>
          <Report ev={ev.data} />
        </div>
      )}
    </>
  );
}
