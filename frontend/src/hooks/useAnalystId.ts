import { useState } from "react";

const KEY = "tw-analyst";
export const ANALYST_PATTERN = /^[a-z0-9._-]{2,32}$/;

/** Mã người lưu nhãn (FR-08). Chưa có đăng nhập nên nhập tay và nhớ trên trình duyệt. */
export function useAnalystId(): [string, (value: string) => void] {
  const [value, setValue] = useState(() => {
    try {
      return localStorage.getItem(KEY) ?? "";
    } catch {
      return "";
    }
  });
  const update = (next: string) => {
    const clean = next.trim().toLowerCase();
    setValue(clean);
    try {
      if (ANALYST_PATTERN.test(clean)) localStorage.setItem(KEY, clean);
    } catch {
      // không lưu được thì thôi
    }
  };
  return [value, update];
}
