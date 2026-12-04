import type { ReactNode } from "react";

export type Tone = "accent" | "warn" | "danger" | "ok" | "neutral" | "muted";

const TONES: Record<Tone, string> = {
  accent: "border-accent-weak bg-accent-weak text-accent-text",
  warn: "border-warn-line bg-warn-weak text-warn",
  danger: "border-danger-line bg-danger-weak text-danger",
  ok: "border-ok-weak bg-ok-weak text-ok",
  neutral: "border-border-muted bg-transparent text-text",
  muted: "border-dashed border-border bg-transparent text-muted",
};

export function Badge({
  tone = "neutral",
  children,
}: {
  tone?: Tone;
  children: ReactNode;
}) {
  return (
    <span
      className={`inline-flex items-center whitespace-nowrap rounded-full border px-2.5 py-0.5 text-xs font-semibold ${TONES[tone]}`}
    >
      {children}
    </span>
  );
}

/** Mã kỹ thuật dạng "chip" chữ đơn cách. */
export function CodeChip({ code, title }: { code: string; title?: string }) {
  return (
    <span
      title={title}
      className="rounded-md bg-accent-weak px-2 py-0.5 font-mono text-xs text-accent-text"
    >
      {code}
    </span>
  );
}
