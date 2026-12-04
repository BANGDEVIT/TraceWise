/** Kiểm tóm tắt ngay trên giao diện (giống R3 ở backend, nhưng đọc được cả [E2, E3] và (E2, E3)). */

export const MAX_SENTENCES = 10;

export function sentences(text: string): string[] {
  return text
    .trim()
    .split(/(?<=[.!?…])\s+/)
    .filter(Boolean);
}

const CITE_GROUP = /[[(]\s*E\d+(?:\s*[,;]\s*E\d+)*\s*[\])]/i;

/** Số thứ tự (từ 1) các câu không trích dòng E… nào. */
export function uncitedSentences(text: string): number[] {
  return sentences(text)
    .map((s, i) => (CITE_GROUP.test(s) ? 0 : i + 1))
    .filter(Boolean);
}

/** "T1003.001, t1059.001;E3" -> ["T1003.001", "T1059.001", "E3"] (chữ hoa, bỏ trùng). */
export function splitCodes(text: string): string[] {
  return [
    ...new Set(
      text
        .toUpperCase()
        .split(/[\s,;]+/)
        .filter(Boolean),
    ),
  ];
}
