"""Python AST route, auth, and database-sink mapper.

The mapper is deterministic. It never executes target code and never calls
a model. It reads source files, finds FastAPI-style decorators, and applies
small, reviewable rules to produce candidate hypotheses.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .models import CandidateFinding, Endpoint

ROUTE_OWNERS = {"app", "router", "api", "api_router"}
HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options"}
PUBLIC_BY_DESIGN = {"/api/health", "/health", "/healthz", "/ready", "/live"}
SKIP_DIRS = {
    ".git",
    ".mypy_cache",
    ".pytest_cache",
    ".redline_tests",
    ".ruff_cache",
    ".venv",
    "__pycache__",
    "build",
    "dist",
    "env",
    "node_modules",
    "site-packages",
    "test",
    "tests",
    "venv",
}
ADMIN_DEPENDENCY_HINTS = {"require_admin", "admin_required", "get_current_admin"}
NON_AUTH_DEPENDENCIES = {"get_db", "get_session", "db_session", "get_database"}
_TABLE_RE = re.compile(r"\bFROM\s+([A-Za-z_][A-Za-z0-9_]*)", re.IGNORECASE)
_WHERE_RE = re.compile(r"\bWHERE\b", re.IGNORECASE)
_OWNERSHIP_PREDICATE_RE = re.compile(
    r"\b(?:owner_id|user_id|account_id|tenant_id|customer_id)\s*=",
    re.IGNORECASE,
)
_PATH_PARAM_RE = re.compile(r"{([A-Za-z_][A-Za-z0-9_]*)}")


@dataclass(frozen=True)
class _StringValue:
    kind: str  # "plain" or "fstring"
    text: str
    lineno: int


@dataclass(frozen=True)
class ExtractedRoute:
    """Internal route record with its candidate findings."""

    method: str
    path: str
    function_name: str
    file_path: str
    line: int
    auth: str
    auth_dependencies: tuple[str, ...]
    db_sink: str
    candidates: tuple[CandidateFinding, ...]

    def to_endpoint(self) -> Endpoint:
        return Endpoint(
            method=self.method,
            path=self.path,
            function_name=self.function_name,
            file_path=self.file_path,
            line=self.line,
            operation_id=self.function_name,
            summary="",
            auth=self.auth,
            auth_dependencies=self.auth_dependencies,
            db_sink=self.db_sink,
            risk="high" if self.candidates else "clean",
            finding_keys=tuple(candidate.key for candidate in self.candidates),
        )


def _call_name(node: ast.AST | None) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


def _depends_name(default: ast.expr | None) -> str | None:
    if not isinstance(default, ast.Call):
        return None
    if _call_name(default.func) != "Depends" or not default.args:
        return None
    name = _call_name(default.args[0])
    return name or None


def _is_auth_dependency(name: str) -> bool:
    """Separate identity checks from database-session plumbing."""
    if name in NON_AUTH_DEPENDENCIES:
        return False
    return not name.endswith("_db")


def _string_value(expr: ast.expr, lineno: int) -> _StringValue | None:
    """Classify an expression as a plain string or a dynamic SQL fragment."""
    if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
        return _StringValue(kind="plain", text=expr.value, lineno=lineno)
    if isinstance(expr, ast.JoinedStr):
        return _StringValue(kind="fstring", text=ast.unparse(expr), lineno=lineno)
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
        # Constant-only concatenation is folded by Python. A remaining BinOp
        # with a non-constant side is dynamic string building.
        is_plain = all(
            isinstance(part, ast.Constant) and isinstance(part.value, str)
            for part in (expr.left, expr.right)
        )
        return _StringValue(
            kind="plain" if is_plain else "fstring",
            text=ast.unparse(expr),
            lineno=lineno,
        )
    return None


def _unwrap_text_call(expr: ast.expr) -> ast.expr:
    if (
        isinstance(expr, ast.Call)
        and _call_name(expr.func) == "text"
        and expr.args
    ):
        return expr.args[0]
    return expr


def _route_table(sql_text: str) -> str:
    match = _TABLE_RE.search(sql_text)
    return match.group(1).lower() if match else ""


class _RouteVisitor(ast.NodeVisitor):
    def __init__(self, file_path: str, source: str, lines: list[str]) -> None:
        self.file_path = file_path
        self.source = source
        self.lines = lines
        self.routes: list[ExtractedRoute] = []

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        for decorator in node.decorator_list:
            route = self._parse_decorator(decorator)
            if route is not None:
                method, path = route
                self.routes.append(self._inspect_route(node, method, path))
        self.generic_visit(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        for decorator in node.decorator_list:
            route = self._parse_decorator(decorator)
            if route is not None:
                method, path = route
                self.routes.append(self._inspect_route(node, method, path))
        self.generic_visit(node)

    def _parse_decorator(self, decorator: ast.expr) -> tuple[str, str] | None:
        if not isinstance(decorator, ast.Call):
            return None
        if not isinstance(decorator.func, ast.Attribute):
            return None
        if _call_name(decorator.func.value) not in ROUTE_OWNERS:
            return None

        method = decorator.func.attr.lower()
        if method not in HTTP_METHODS:
            return None
        if not decorator.args:
            return None

        path_arg = decorator.args[0]
        if not isinstance(path_arg, ast.Constant) or not isinstance(path_arg.value, str):
            return None
        return method.upper(), path_arg.value

    def _inspect_route(
        self,
        node: ast.FunctionDef | ast.AsyncFunctionDef,
        method: str,
        path: str,
    ) -> ExtractedRoute:
        dependencies: list[str] = []
        positional = node.args.args
        defaults = node.args.defaults
        offset = len(positional) - len(defaults)
        for index, default in enumerate(defaults):
            dependency = _depends_name(default)
            if dependency and index + offset >= 0 and _is_auth_dependency(dependency):
                dependencies.append(dependency)

        if any(dep in ADMIN_DEPENDENCY_HINTS for dep in dependencies):
            auth = "admin"
        elif dependencies:
            auth = "user"
        else:
            auth = "none"

        assignments: dict[str, _StringValue] = {}
        for sub_node in ast.walk(node):
            if not isinstance(sub_node, ast.Assign) or len(sub_node.targets) != 1:
                continue
            target = sub_node.targets[0]
            if not isinstance(target, ast.Name):
                continue
            value = _string_value(sub_node.value, sub_node.lineno)
            if value is not None:
                assignments[target.id] = value

        fstring_sinks: list[tuple[_StringValue, int]] = []
        plain_sql: list[tuple[_StringValue, int]] = []

        for sub_node in ast.walk(node):
            if not isinstance(sub_node, ast.Call):
                continue
            if not isinstance(sub_node.func, ast.Attribute) or not sub_node.args:
                continue
            if sub_node.func.attr not in {"execute", "exec_driver_sql"}:
                continue

            inner = _unwrap_text_call(sub_node.args[0])
            value: _StringValue | None
            if isinstance(inner, ast.Name) and inner.id in assignments:
                value = assignments[inner.id]
            else:
                value = _string_value(inner, sub_node.lineno)
            if value is None:
                continue
            if value.kind == "fstring":
                fstring_sinks.append((value, value.lineno))
            else:
                plain_sql.append((value, sub_node.lineno))

        if fstring_sinks:
            db_sink = "sql_fstring"
        elif plain_sql:
            db_sink = "parameterized_sql"
        else:
            db_sink = "none"

        candidates: list[CandidateFinding] = []
        is_public = path.rstrip("/") in PUBLIC_BY_DESIGN

        if auth == "none" and not is_public:
            candidates.append(
                CandidateFinding(
                    rule_id="REDLINE-AUTH-001",
                    category="missing_auth",
                    title="Missing authentication on a non-public route",
                    severity="critical",
                    method=method,
                    path=path,
                    function_name=node.name,
                    file_path=self.file_path,
                    line=node.lineno,
                    description=(
                        f"{method} {path} has no FastAPI auth dependency and is not "
                        "on the public-by-design allowlist. A caller may use it "
                        "without a valid identity."
                    ),
                    remediation=(
                        "Require an authenticated identity. For administrative "
                        "actions, require an administrator role as well."
                    ),
                    metadata={"function_name": node.name, "public_by_design": False},
                )
            )

        if auth == "user" and not fstring_sinks:
            path_params = _PATH_PARAM_RE.findall(path)
            for statement, lineno in plain_sql:
                if not path_params or not _WHERE_RE.search(statement.text):
                    continue
                matched_param = next(
                    (param for param in path_params if f":{param}" in statement.text),
                    None,
                )
                if matched_param is None:
                    continue
                if _OWNERSHIP_PREDICATE_RE.search(statement.text):
                    continue
                candidates.append(
                    CandidateFinding(
                        rule_id="REDLINE-BOLA-001",
                        category="bola",
                        title="Object lookup without an ownership check",
                        severity="high",
                        method=method,
                        path=path,
                        function_name=node.name,
                        file_path=self.file_path,
                        line=lineno,
                        description=(
                            f"{method} {path} authenticates the caller but selects "
                            f"from `{_route_table(statement.text) or 'a table'}` by "
                            f"`{matched_param}` without an owner or tenant predicate. "
                            "Any signed-in user may read another user's object."
                        ),
                        remediation=(
                            "Add an ownership or tenant predicate to the database "
                            "query and bind the caller's identity as a parameter."
                        ),
                        metadata={
                            "function_name": node.name,
                            "table": _route_table(statement.text),
                            "identifier_param": matched_param,
                            "sink": "parameterized_sql_missing_ownership",
                        },
                    )
                )
                break

        if fstring_sinks:
            sink_value, sink_line = fstring_sinks[0]
            table = _route_table(sink_value.text)
            candidates.append(
                CandidateFinding(
                    rule_id="REDLINE-SQLI-001",
                    category="sqli",
                    title="SQL query built with string interpolation",
                    severity="critical",
                    method=method,
                    path=path,
                    function_name=node.name,
                    file_path=self.file_path,
                    line=sink_line,
                    description=(
                        f"{method} {path} builds SQL by interpolating values into "
                        f"a query string before calling `text()` on `{table or 'the database'}`. "
                        "Caller input can change SQL syntax."
                    ),
                    remediation=(
                        "Use bound parameters in the SQL text and pass user input "
                        "in the parameter mapping. Never format SQL with user input."
                    ),
                    metadata={
                        "function_name": node.name,
                        "table": table,
                        "sink": "sqlalchemy_text_fstring",
                    },
                )
            )

        return ExtractedRoute(
            method=method,
            path=path,
            function_name=node.name,
            file_path=self.file_path,
            line=node.lineno,
            auth=auth,
            auth_dependencies=tuple(dependencies),
            db_sink=db_sink,
            candidates=tuple(candidates),
        )


def _iter_target_files(root: Path) -> list[Path]:
    files: list[Path] = []
    for path in root.rglob("*.py"):
        try:
            relative_parts = path.relative_to(root).parts
        except ValueError:
            continue
        if any(part in SKIP_DIRS for part in relative_parts[:-1]):
            continue
        if path.is_file():
            files.append(path)
    return sorted(files, key=lambda item: item.relative_to(root).as_posix())


def extract_routes(target_dir: Path) -> list[ExtractedRoute]:
    """Parse all eligible Python files and return extracted routes in source order."""
    root = Path(target_dir).resolve()
    routes: list[ExtractedRoute] = []
    for path in _iter_target_files(root):
        relative = path.relative_to(root).as_posix()
        try:
            source = path.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=relative)
        except (OSError, UnicodeDecodeError, SyntaxError):
            continue
        visitor = _RouteVisitor(relative, source, source.splitlines())
        visitor.visit(tree)
        routes.extend(visitor.routes)
    return routes
