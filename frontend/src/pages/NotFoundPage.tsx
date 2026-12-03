import { Link } from "react-router";
import { PageHeader } from "../components/ui/PageHeader";

export function NotFoundPage() {
  return (
    <>
      <PageHeader
        title="Không có trang này"
        description="Đường dẫn không tồn tại trong TraceWise."
      />
      <Link to="/">Về trang Nhập cảnh báo</Link>
    </>
  );
}
