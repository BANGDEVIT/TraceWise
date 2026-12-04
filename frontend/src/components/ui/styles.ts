/** Class Tailwind dùng lại nhiều chỗ: nút, ô nhập. */

const base =
  "inline-flex min-h-10 items-center justify-center gap-2 rounded-lg px-4 text-sm font-medium no-underline transition-colors disabled:cursor-not-allowed disabled:opacity-50";

export const btnPrimary = `${base} bg-accent text-on-accent hover:bg-accent-hover hover:text-on-accent`;
export const btnSecondary = `${base} border border-border bg-raised text-text hover:border-border-strong hover:text-text`;
export const btnGhost = `${base} text-text-2 hover:bg-raised hover:text-text`;

export const inputBase =
  "min-h-10 w-full rounded-lg border border-border bg-bg px-3 text-sm text-text placeholder:text-muted focus:border-accent";
