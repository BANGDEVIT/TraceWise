import { createContext, useContext } from "react";

export type Theme = "light" | "dark";

export interface ThemeState {
  theme: Theme; // chế độ đang hiển thị
  source: "saved" | "system"; // do người dùng chọn, hay đang theo hệ điều hành
  toggle: () => void; // đổi sáng <-> tối và nhớ lựa chọn
  followSystem: () => void; // xoá lựa chọn đã nhớ, quay lại theo hệ điều hành
}

export const ThemeContext = createContext<ThemeState | null>(null);

export function useTheme(): ThemeState {
  const value = useContext(ThemeContext);
  if (!value) throw new Error("useTheme phải dùng bên trong <ThemeProvider>");
  return value;
}
