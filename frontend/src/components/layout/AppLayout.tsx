import { Outlet } from "react-router";
import { Sidebar } from "./Sidebar.tsx";

/**
 * Khung chung: thanh điều hướng bên trái + nội dung bên phải.
 * Màn hẹp (điện thoại): flex-wrap đẩy thanh điều hướng lên trên nội dung.
 */
export function AppLayout() {
  return (
    <div className="flex min-h-screen flex-wrap bg-bg text-text">
      <aside className="flex w-full max-w-full border-line bg-nav md:w-[260px] md:border-r">
        <Sidebar />
      </aside>
      <main className="flex min-w-0 flex-[999_1_560px] flex-col gap-6 px-4 py-8 sm:px-10">
        <Outlet />
      </main>
    </div>
  );
}
