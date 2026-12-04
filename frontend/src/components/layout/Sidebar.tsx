import type { ReactNode } from "react";
import { NavLink } from "react-router";
import { useReviewQueue } from "../../hooks/useReviewQueue";
import { BackendStatus } from "./BackendStatus";
import { ThemeToggle } from "./ThemeToggle";
import {
  AlertIcon,
  ChartIcon,
  GearIcon,
  ListIcon,
  LogoMark,
  PersonIcon,
  UploadIcon,
} from "./icons";

interface Item {
  to: string;
  label: string;
  icon: ReactNode;
  tag?: string; // mã SRS hiện mờ bên phải
  end?: boolean; // true: chỉ sáng khi đúng đường dẫn này
  badge?: boolean; // hiện số "chưa xử lý" (chỉ mục Cần người xem)
}

const GROUPS: { title: string; items: Item[] }[] = [
  {
    title: "Phân tích",
    items: [
      {
        to: "/",
        label: "Nhập cảnh báo",
        icon: <UploadIcon />,
        tag: "IF-01",
        end: true,
      },
      { to: "/lab", label: "Bộ cảnh báo lab", icon: <AlertIcon />, tag: "35" },
      { to: "/queue", label: "Cần người xem", icon: <PersonIcon />, badge: true },
    ],
  },
  {
    title: "Theo dõi",
    items: [
      { to: "/logs", label: "Nhật ký", icon: <ListIcon />, tag: "FR-08" },
      { to: "/evaluation", label: "Đánh giá", icon: <ChartIcon /> },
    ],
  },
  {
    title: "Hệ thống",
    items: [{ to: "/settings", label: "Cài đặt", icon: <GearIcon />, tag: "IF-04" }],
  },
];

export function Sidebar() {
  const queue = useReviewQueue();
  const open = queue.data?.filter((it) => !it.label).length ?? 0;

  return (
    <nav
      aria-label="Điều hướng chính"
      className="flex w-full flex-col gap-5 px-3.5 py-5"
    >
      <NavLink
        to="/"
        className="flex items-center gap-2.5 px-1.5 text-text no-underline hover:text-text"
      >
        <LogoMark />
        <span className="flex flex-col leading-tight">
          <span className="text-[17px] font-bold tracking-tight">TraceWise</span>
          <span className="text-xs text-muted">Trợ lý phân tích SOC</span>
        </span>
      </NavLink>

      {GROUPS.map((group) => (
        <div
          key={group.title}
          className="flex flex-col gap-0.5"
        >
          <span className="px-2.5 pb-1.5 text-[11px] font-semibold uppercase tracking-[0.08em] text-muted">
            {group.title}
          </span>
          {group.items.map((item) => (
            <NavLink
              key={item.to}
              to={item.to}
              end={item.end}
              className={({ isActive }) =>
                `flex min-h-11 items-center gap-2.5 rounded-lg px-2.5 text-sm font-medium no-underline ${
                  isActive
                    ? "bg-accent-weak text-text hover:text-text"
                    : "text-text-2 hover:bg-raised hover:text-text"
                }`
              }
            >
              {item.icon}
              <span className="flex-1">{item.label}</span>
              {item.tag && (
                <span className="font-mono text-[11px] text-muted">{item.tag}</span>
              )}
              {item.badge && open > 0 && (
                <span
                  aria-label={`${open} chưa xử lý`}
                  className="rounded-full bg-warn px-2 py-px font-mono text-xs font-medium text-on-warn"
                >
                  {open}
                </span>
              )}
            </NavLink>
          ))}
        </div>
      ))}

      <div className="flex flex-col gap-3 border-t border-line px-1.5 pt-4">
        <ThemeToggle />
        <BackendStatus />
        <p className="m-0 text-xs leading-normal text-muted">
          Trợ lý chỉ gợi ý. Nhãn cuối cùng là nhãn người phân tích đã lưu.
        </p>
      </div>
    </nav>
  );
}
