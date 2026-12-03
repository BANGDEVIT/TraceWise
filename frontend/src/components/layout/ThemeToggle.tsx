import { useTheme } from "../../theme/themeContext";
import { MoonIcon, SunIcon } from "./icons.tsx";

/** Nút đổi sáng/tối ở cuối thanh điều hướng (giống canvas). */
export function ThemeToggle() {
  const { theme, source, toggle } = useTheme();
  const dark = theme === "dark";
  const label = dark
    ? "Chuyển giao diện sang chế độ sáng"
    : "Chuyển giao diện sang chế độ tối";

  return (
    <div className="flex flex-col gap-1.5">
      <button
        type="button"
        onClick={toggle}
        aria-label={label}
        title={label}
        className="flex min-h-11 items-center gap-2.5 rounded-lg border border-border bg-raised px-3 text-sm font-medium text-text hover:border-border-strong"
      >
        {dark ? <SunIcon /> : <MoonIcon />}
        <span className="flex-1 text-left">
          {dark ? "Chuyển sang sáng" : "Chuyển sang tối"}
        </span>
        <span className="text-[11px] text-muted">{dark ? "Tối" : "Sáng"}</span>
      </button>
      <span className="px-1 text-[11px] leading-snug text-muted">
        {source === "system"
          ? "Đang theo hệ điều hành. Bấm để chọn và nhớ lựa chọn."
          : "Đã nhớ lựa chọn trên trình duyệt này."}
      </span>
    </div>
  );
}
