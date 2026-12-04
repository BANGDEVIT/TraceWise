import { useQuery } from "@tanstack/react-query";
import { listTechniques } from "../api/endpoints";

/** Bảng 24 kỹ thuật (ít khi đổi): lấy một lần, giữ suốt phiên. */
export function useTechniques() {
  const query = useQuery({
    queryKey: ["techniques"],
    queryFn: ({ signal }) => listTechniques(signal),
    staleTime: Infinity,
  });
  const names: Record<string, string> = {};
  for (const t of query.data ?? []) names[t.ma] = t.ten;
  return { ...query, names, allowed: new Set(Object.keys(names)) };
}
