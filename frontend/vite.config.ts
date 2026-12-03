import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// https://vite.dev/config/
export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    host: "127.0.0.1", // chỉ mở trên máy mình, giống backend
    port: 5173,
    strictPort: true, // cổng 5173 bận thì báo lỗi, không tự đổi cổng (CORS chỉ cho 5173)
  },
});
