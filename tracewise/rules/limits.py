"""Luật 6: giới hạn độ dài tóm tắt, số kỹ thuật, mã lặp và thứ hạng."""

from .common import MAX_SENTENCES, MAX_TECHNIQUES, sentences, violation


def r6_limits(res, ctx):
    """Tóm tắt ≤ 10 câu (cắt bớt), mã không lặp (gộp bằng chứng), rank không trùng, tối đa 3 kỹ thuật."""
    out = []
    parts = sentences(res["summary"])
    if len(parts) > MAX_SENTENCES:
        res["summary"] = " ".join(parts[:MAX_SENTENCES])
        out.append(
            violation(
                "R6", f"summary có {len(parts)} câu, cắt còn {MAX_SENTENCES}", "sua"
            )
        )
    techs = sorted(
        res["techniques"], key=lambda t: t["rank"]
    )  # sorted giữ thứ tự khi bằng
    first, unique = {}, []
    for t in techs:
        if t["id"] in first:  # mã lặp: gộp bằng chứng vào lần xuất hiện đầu
            kept = first[t["id"]]
            kept["evidence"] = list(dict.fromkeys(kept["evidence"] + t["evidence"]))
            out.append(violation("R6", f"{t['id']} bị lặp, gộp bằng chứng", "sua"))
        else:
            first[t["id"]] = t
            unique.append(t)
    ranks = [t["rank"] for t in unique]
    if len(set(ranks)) < len(ranks):
        out.append(
            violation("R6", f"rank bị trùng {ranks}, đánh lại 1..{len(ranks)}", "sua")
        )
    if len(unique) > MAX_TECHNIQUES:
        out.append(
            violation(
                "R6",
                f"{len(unique)} kỹ thuật, giữ {MAX_TECHNIQUES} kỹ thuật rank cao nhất",
                "sua",
            )
        )
        unique = unique[:MAX_TECHNIQUES]
    for i, t in enumerate(unique):
        t["rank"] = i + 1
    res["techniques"] = unique
    return out
