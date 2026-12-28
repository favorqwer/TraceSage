"""研究点一（attack_graph）自动化静态代码质量校验测试（零外部依赖，纳入全量单测）。

自动检查：
1. 三子包与根目录严格单向无环依赖（DAG）；
2. 零未用导入；
3. 统一 Python 3.12 现代类型注解（无 Dict[/List[/Tuple[/Set[/FrozenSet[/Optional[ 混用）；
4. 公开函数全部具备返回类型标注；
5. 单函数长度 <= 150 行、圈复杂度 <= 80；
6. 代码行宽 <= 120 字符（不含纯注释与文档字符串行）；
7. 主线生产模块不得导入评测工具目录（命令行入口显式评分除外）。
"""
from __future__ import annotations

import ast
from pathlib import Path
import unittest

AG_DIR = Path(__file__).resolve().parents[2]

_ALLOWED_CROSS_DEPS: dict[str, set[str]] = {
    "config_loader": set(),
    "os_ontology": set(),
    "report_merge": set(),
    "models": {"config_loader", "os_ontology"},
    "causal": {"config_loader", "os_ontology", "models"},
    "rule_engine": {"config_loader", "os_ontology", "models"},
    "bundle_judge": {"config_loader", "os_ontology", "models"},
    "reporting": {"config_loader", "os_ontology", "models", "causal", "bundle_judge", "report_merge"},
    "pipeline": {"config_loader", "os_ontology", "models", "causal", "rule_engine", "bundle_judge", "reporting"},
    "main": {"config_loader", "os_ontology", "models", "causal", "rule_engine", "bundle_judge", "reporting", "pipeline"},
}

_LEGACY_TYPING_TOKENS = ("Dict[", "List[", "Tuple[", "Set[", "FrozenSet[", "Optional[")
_TOOLS_DIR = AG_DIR.parent / "tools"


def _prod_files() -> list[Path]:
    return sorted(
        p for p in AG_DIR.rglob("*.py")
        if "__pycache__" not in p.parts and "tests" not in p.parts
    )


def _cyclomatic(node: ast.AST) -> int:
    c = 1
    for child in ast.walk(node):
        if isinstance(
            child,
            (ast.If, ast.While, ast.For, ast.AsyncFor, ast.ExceptHandler, ast.IfExp, ast.With, ast.AsyncWith, ast.Assert),
        ):
            c += 1
        elif isinstance(child, ast.BoolOp):
            c += len(child.values) - 1
        elif isinstance(child, ast.comprehension):
            c += 1 + len(child.ifs)
    return c


def _layer_of(rel: Path) -> str:
    return rel.parts[0] if len(rel.parts) > 1 else rel.stem


class AttackGraphCodeQualityTests(unittest.TestCase):
    def test_strict_dag_and_layer_boundaries(self) -> None:
        violations: list[str] = []
        known_layers = set(_ALLOWED_CROSS_DEPS)
        for p in _prod_files():
            rel = p.relative_to(AG_DIR)
            src_layer = _layer_of(rel)
            allowed = _ALLOWED_CROSS_DEPS.get(src_layer, set()) | {src_layer}
            tree = ast.parse(p.read_text(encoding="utf-8"), filename=str(rel))
            for node in ast.walk(tree):
                target: str | None = None
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        target = alias.name.split(".")[0]
                        if target in known_layers and target not in allowed:
                            violations.append(f"{rel}:L{node.lineno} imports forbidden layer {target}")
                elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                    target = node.module.split(".")[0]
                    if target in known_layers and target not in allowed:
                        violations.append(f"{rel}:L{node.lineno} imports forbidden layer {target}")
        self.assertEqual(violations, [], "\n".join(violations))

    def test_no_production_imports_of_tools(self) -> None:
        """主线生产代码不得导入评测工具目录（命令行入口显式评分除外）。"""
        tools_modules = {p.stem for p in _TOOLS_DIR.glob("*.py")}
        violations: list[str] = []
        for p in _prod_files():
            rel = p.relative_to(AG_DIR)
            if rel == Path("main.py"):
                continue
            tree = ast.parse(p.read_text(encoding="utf-8"), filename=str(rel))
            for node in ast.walk(tree):
                names: list[str] = []
                if isinstance(node, ast.Import):
                    names = [alias.name.split(".")[0] for alias in node.names]
                elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                    names = [node.module.split(".")[0]]
                for name in names:
                    if name in tools_modules:
                        violations.append(f"{rel}:L{node.lineno} imports tools module {name}")
        self.assertEqual(violations, [], "\n".join(violations))

    def test_no_unused_imports_in_production_modules(self) -> None:
        unused: list[str] = []
        for p in _prod_files():
            if p.name == "__init__.py":
                continue
            rel = p.relative_to(AG_DIR)
            txt = p.read_text(encoding="utf-8")
            lines = txt.splitlines()
            tree = ast.parse(txt, filename=str(rel))
            used = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)}
            for node in tree.body:
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        bound = alias.asname or alias.name.split(".")[0]
                        if bound not in used and "noqa" not in lines[node.lineno - 1]:
                            unused.append(f"{rel}:L{node.lineno} {bound}")
                elif isinstance(node, ast.ImportFrom) and node.module != "__future__":
                    for alias in node.names:
                        if alias.name == "*":
                            continue
                        bound = alias.asname or alias.name
                        if bound not in used and "noqa" not in lines[node.lineno - 1]:
                            unused.append(f"{rel}:L{node.lineno} {bound}")
        self.assertEqual(unused, [], "\n".join(unused))

    def test_modern_python_typing_and_return_annotations(self) -> None:
        legacy_hits: list[str] = []
        missing_returns: list[str] = []
        for p in _prod_files():
            if p.name == "__init__.py":
                continue
            rel = p.relative_to(AG_DIR)
            txt = p.read_text(encoding="utf-8")
            for tok in _LEGACY_TYPING_TOKENS:
                if tok in txt:
                    legacy_hits.append(f"{rel} contains {tok}")
            tree = ast.parse(txt, filename=str(rel))
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    if not node.name.startswith("_") and node.returns is None:
                        missing_returns.append(f"{rel}:L{node.lineno} {node.name}()")
        self.assertEqual(legacy_hits, [], "\n".join(legacy_hits))
        self.assertEqual(missing_returns, [], "\n".join(missing_returns))

    def test_function_size_complexity_and_line_width_ceilings(self) -> None:
        too_long: list[str] = []
        too_complex: list[str] = []
        too_wide: list[str] = []
        for p in _prod_files():
            rel = p.relative_to(AG_DIR)
            txt = p.read_text(encoding="utf-8")
            lines = txt.splitlines()
            tree = ast.parse(txt, filename=str(rel))
            doc_lines: set[int] = set()
            for node in ast.walk(tree):
                if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                    if node.body and isinstance(node.body[0], ast.Expr) and isinstance(node.body[0].value, ast.Constant):
                        if isinstance(node.body[0].value.value, str):
                            for ln in range(node.body[0].lineno, (node.body[0].end_lineno or node.body[0].lineno) + 1):
                                doc_lines.add(ln)
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    length = (node.end_lineno or node.lineno) - node.lineno + 1
                    cc = _cyclomatic(node)
                    if length > 150:
                        too_long.append(f"{rel}:L{node.lineno} {node.name}() = {length}L")
                    if cc > 80:
                        too_complex.append(f"{rel}:L{node.lineno} {node.name}() CC={cc}")
            for i, ln in enumerate(lines, 1):
                stripped = ln.strip()
                if i in doc_lines or stripped.startswith("#"):
                    continue
                if len(ln) > 120:
                    too_wide.append(f"{rel}:L{i} ({len(ln)} chars)")
        self.assertEqual(too_long, [], "单函数超过 150 行：\n" + "\n".join(too_long))
        self.assertEqual(too_complex, [], "单函数圈复杂度超过 80：\n" + "\n".join(too_complex))
        self.assertEqual(too_wide, [], "代码行超过 120 字符：\n" + "\n".join(too_wide))


if __name__ == "__main__":
    unittest.main()
