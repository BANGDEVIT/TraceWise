"""Quy tắc phụ thuộc giữa các module trong tracewise/: chỉ import module ở tầng THẤP hơn.

Thêm module mới thì phải xếp nó vào LAYERS, nếu không test này báo lỗi.
Tầng 0 không import module nội bộ nào; api ở tầng cao nhất, không module nào được import api.
"""

import ast
from pathlib import Path

PACKAGE = Path(__file__).resolve().parents[1] / "tracewise"

LAYERS = {
    # 0: cấu hình, nhận diện câu chèn, lưu trữ, cổng tiền kiểm PromptArmor
    "settings": 0,
    "injection": 0,
    "store": 0,
    "promptarmor": 0,
    # 1: dữ liệu của thầy, bảng ATT&CK, tóm tắt ngữ cảnh
    "srs": 1,
    "attack": 1,
    "context_summary": 1,
    # 2: gọi mô hình, dựng prompt, tìm ứng viên, hậu kiểm, chấm điểm
    "adapter": 2,
    "prompts": 2,
    "rag": 2,
    "rules": 2,
    "evaluate": 2,
    # 3: bước tiền phân tích (PromptArmor + tóm tắt ngữ cảnh, gọi adapter)
    "pre_analysis": 3,
    # 4: ghép các bước
    "pipeline": 4,
    "report": 4,
    # 5: mở ra ngoài qua HTTP
    "api": 5,
}


def module_name(path: Path) -> str:
    rel = path.relative_to(PACKAGE).with_suffix("")
    parts = [p for p in rel.parts if p != "__init__"]
    return ".".join(parts) or "__init__"


def internal_imports(path: Path) -> set[str]:
    """Module nội bộ mà file này import, viết đủ đường dẫn từ gốc gói (vd. "rules.context")."""
    me = module_name(path).split(".")
    package = me if path.name == "__init__.py" else me[:-1]  # gói chứa file này
    tree = ast.parse(path.read_text(encoding="utf-8"))
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            if node.level >= 1:  # from . import x / from ..x import y
                base = package[: len(package) - (node.level - 1)]
            elif node.module and node.module.split(".")[0] == "tracewise":
                base = []
                node_module = node.module.split(".")[1:]
                if node_module:
                    found.add(".".join(node_module))
                    continue
            else:
                continue
            if node.level >= 1 and node.module:
                found.add(".".join(base + node.module.split(".")))
            else:
                found.update(".".join(base + [a.name]) for a in node.names)
        elif isinstance(node, ast.Import):
            for a in node.names:
                parts = a.name.split(".")
                if parts[0] == "tracewise" and len(parts) > 1:
                    found.add(".".join(parts[1:]))
    return found


def top_level(name: str) -> str:
    return name.split(".")[0]


def modules():
    return sorted(p for p in PACKAGE.rglob("*.py") if module_name(p) != "__init__")


def test_every_module_has_a_layer():
    missing = sorted({top_level(module_name(p)) for p in modules()} - set(LAYERS))
    assert not missing, (
        f"Chưa xếp tầng cho: {missing}. Thêm vào LAYERS trong tests/test_layers.py"
    )


def test_imports_only_go_down():
    wrong = []
    for path in modules():
        me = top_level(module_name(path))
        for dep in sorted({top_level(d) for d in internal_imports(path)}):
            if dep == me:
                continue  # import trong cùng một gói con
            if dep not in LAYERS:
                wrong.append(f"{module_name(path)} → {dep} (chưa có trong LAYERS)")
            elif LAYERS[dep] >= LAYERS[me]:
                wrong.append(
                    f"{module_name(path)} (tầng {LAYERS[me]}) → {dep} (tầng {LAYERS[dep]})"
                )
    assert not wrong, "Import ngược tầng:\n" + "\n".join(wrong)
