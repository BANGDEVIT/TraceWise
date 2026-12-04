import type { Violation } from "../../api/types";
import { Card } from "../ui/Card";
import { ACTION_TEXT } from "./runModel";

/** Các luật hậu kiểm đã bật ở lần chạy này (R1–R11), mỗi luật một dòng. */
export function ChecksCard({ violations }: { violations: Violation[] }) {
  return (
    <Card className="flex flex-col gap-3">
      <h2 className="m-0 text-base font-semibold">
        Hậu kiểm{" "}
        <span className="text-sm font-normal text-muted">
          {violations.length} luật đã bật
        </span>
      </h2>
      {violations.length === 0 ? (
        <p className="m-0 text-sm text-text-2">
          Không luật nào bật: đầu ra của mô hình qua hết các luật kiểm.
        </p>
      ) : (
        <ul className="m-0 flex list-none flex-col gap-2 p-0">
          {violations.map((v, i) => (
            <li
              key={`${v.rule}-${i}`}
              className="flex flex-wrap items-baseline gap-x-3 gap-y-1 text-sm"
            >
              <span className="w-10 font-mono text-[13px] font-semibold text-warn">
                {v.rule}
              </span>
              <span className="min-w-0 flex-[1_1_360px] text-text-2">
                {v.detail}
              </span>
              <span className="text-xs text-muted">
                {ACTION_TEXT[v.action] ?? v.action}
              </span>
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}
