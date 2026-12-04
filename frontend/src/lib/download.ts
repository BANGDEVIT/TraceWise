/** Cho người dùng tải một tệp tạo ngay trên trình duyệt (không cần backend). */
export function downloadText(
  fileName: string,
  text: string,
  type = "application/json",
) {
  const url = URL.createObjectURL(
    new Blob([text], { type: `${type};charset=utf-8` }),
  );
  const a = document.createElement("a");
  a.href = url;
  a.download = fileName;
  a.click();
  URL.revokeObjectURL(url);
}
