/** id của khung gán nhãn trên trang kết quả; RunResultPage cuộn tới đây khi đường dẫn có #gan-nhan. */
export const LABEL_ANCHOR = "gan-nhan";

/** Đường dẫn mở trang kết quả của một lần chạy và cuộn thẳng tới khung gán nhãn. */
export const labelHref = (runId: number) => `/runs/${runId}#${LABEL_ANCHOR}`;
