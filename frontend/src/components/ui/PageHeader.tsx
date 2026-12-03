import type { ReactNode } from "react";

interface Props {
  title: string;
  code?: string; // mã yêu cầu trong SRS, vd. "IF-01 · Ô cảnh báo"
  description?: ReactNode;
  actions?: ReactNode; // nút bên phải tiêu đề
}

export function PageHeader({ title, code, description, actions }: Props) {
  return (
    <header className="flex flex-wrap items-end justify-between gap-4">
      <div className="flex flex-col gap-2">
        <div className="flex flex-wrap items-center gap-3">
          <h1 className="m-0 text-[28px] font-bold tracking-tight">{title}</h1>
          {code && (
            <span className="rounded-md border border-border bg-raised px-2 py-0.5 font-mono text-xs text-text-2">
              {code}
            </span>
          )}
        </div>
        {description && (
          <p className="m-0 max-w-[760px] text-sm text-text-2">{description}</p>
        )}
      </div>
      {actions && <div className="flex flex-wrap gap-2">{actions}</div>}
    </header>
  );
}
