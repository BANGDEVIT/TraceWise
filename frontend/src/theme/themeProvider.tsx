import { useCallback, useEffect, useMemo, useState, type ReactNode } from "react";
import { ThemeContext, type Theme } from "./themeContext";

const STORAGE_KEY = "tw-theme"; // cùng khoá với đoạn script trong index.html
const DARK_QUERY = "(prefers-color-scheme: dark)";

function readSaved(): Theme | null {
  try {
    const value = localStorage.getItem(STORAGE_KEY);
    return value === "light" || value === "dark" ? value : null;
  } catch {
    return null; // trình duyệt chặn localStorage (chế độ riêng tư): coi như chưa chọn
  }
}

function systemTheme(): Theme {
  return window.matchMedia(DARK_QUERY).matches ? "dark" : "light";
}

export function ThemeProvider({ children }: { children: ReactNode }) {
  const [saved, setSaved] = useState<Theme | null>(readSaved);
  const [system, setSystem] = useState<Theme>(systemTheme);

  // Hệ điều hành đổi sáng/tối (vd. Windows tự đổi buổi tối): cập nhật khi người dùng chưa tự chọn.
  useEffect(() => {
    const media = window.matchMedia(DARK_QUERY);
    const onChange = () => setSystem(media.matches ? "dark" : "light");
    media.addEventListener("change", onChange);
    return () => media.removeEventListener("change", onChange);
  }, []);

  const theme = saved ?? system;

  // Bật/tắt class "dark" trên <html>: toàn bộ biến màu trong index.css đổi theo.
  useEffect(() => {
    document.documentElement.classList.toggle("dark", theme === "dark");
  }, [theme]);

  const toggle = useCallback(() => {
    const next: Theme = theme === "dark" ? "light" : "dark";
    try {
      localStorage.setItem(STORAGE_KEY, next);
    } catch {
      // không lưu được thì vẫn đổi trong lần mở này
    }
    setSaved(next);
  }, [theme]);

  const followSystem = useCallback(() => {
    try {
      localStorage.removeItem(STORAGE_KEY);
    } catch {
      // bỏ qua
    }
    setSaved(null);
  }, []);

  const value = useMemo(
    () => ({
      theme,
      source: saved ? ("saved" as const) : ("system" as const),
      toggle,
      followSystem,
    }),
    [theme, saved, toggle, followSystem],
  );

  return <ThemeContext.Provider value={value}>{children}</ThemeContext.Provider>;
}
