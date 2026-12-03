/// <reference types="vite/client" />

// Khai báo kiểu cho biến môi trường, để import.meta.env.VITE_API_URL có kiểu string.
interface ImportMetaEnv {
  readonly VITE_API_URL?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
