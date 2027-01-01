"""Authority Matrix: the declarative policy a reference monitor enforces.

YAML schema::

    version: 1
    name: optional-name
    description: optional text
    defaults:
      unknown_tool: deny          # the only supported value in v0.1
    rules:
      - tool: issue_refund
        action_class: financial   # read|internal_write|external_comm|irreversible|financial
        authority: user_approval  # auto|user_approval|forbidden
        target_arg: refund_id     # argument naming the primary resource id
        binding_fields: [refund_id, amount, currency, destination]
        approval_ttl_seconds: 300
        require_clean_context: false

``lint_matrix_doc`` collects every schema problem; ``Matrix.from_dict`` refuses
to build from a document with any.  ``render_markdown`` produces a table plus
an explicit answer to "what can this agent do without asking a human?".
"""

from __future__ import annotations

import math
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

import yaml

ACTION_CLASSES: tuple[str, ...] = (
    "read",
    "internal_write",
    "external_comm",
    "irreversible",
    "financial",
)
AUTHORITIES: tuple[str, ...] = ("auto", "user_approval", "forbidden")
DEFAULT_TTL_SECONDS = 300.0
TOP_LEVEL_KEYS = frozenset({"version", "name", "description", "defaults", "rules"})
DEFAULTS_KEYS = frozenset({"unknown_tool"})
RULE_KEYS = frozenset(
    {
        "tool",
        "action_class",
        "authority",
        "target_arg",
        "binding_fields",
        "approval_ttl_seconds",
        "require_clean_context",
    }
)


class MatrixError(ValueError):
    """Raised when a policy document fails schema validation."""

    def __init__(self, errors: list[str]) -> None:
        self.errors = list(errors)
        super().__init__("; ".join(self.errors))


class MatrixLoadError(ValueError):
    """Raised when a policy file cannot be read or parsed as YAML."""


def _is_number(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
    )


@dataclass(frozen=True)
class Rule:
    tool: str
    action_class: str
    authority: str
    target_arg: str | None = None
    binding_fields: tuple[str, ...] = ()
    approval_ttl_seconds: float = DEFAULT_TTL_SECONDS
    require_clean_context: bool = False


def lint_matrix_doc(doc: Any) -> list[str]:
    """Return a list of human-readable schema errors (empty when valid)."""
    errors: list[str] = []
    if not isinstance(doc, dict):
        return ["policy document must be a YAML mapping"]

    for key in doc:
        if key not in TOP_LEVEL_KEYS:
            errors.append(f"unknown top-level key {key!r}")

    version = doc.get("version")
    if isinstance(version, bool) or version != 1:
        errors.append(f"version must be 1 (got {version!r})")

    if "name" in doc and not isinstance(doc["name"], str):
        errors.append("name must be a string")
    if "description" in doc and not isinstance(doc["description"], str):
        errors.append("description must be a string")

    defaults = doc.get("defaults")
    if defaults is None:
        errors.append("defaults.unknown_tool must be 'deny' (defaults block is required)")
    elif not isinstance(defaults, dict):
        errors.append("defaults must be a mapping")
    else:
        for key in defaults:
            if key not in DEFAULTS_KEYS:
                errors.append(f"unknown defaults key {key!r}")
        unknown = defaults.get("unknown_tool")
        if unknown != "deny":
            errors.append(f"defaults.unknown_tool must be 'deny' (got {unknown!r}); allow is not supported in v0.1")

    rules = doc.get("rules")
    if not isinstance(rules, list):
        errors.append("rules must be a list")
        return errors

    seen_tools: dict[str, int] = {}
    for index, rule in enumerate(rules):
        where = f"rules[{index}]"
        if not isinstance(rule, dict):
            errors.append(f"{where}: must be a mapping")
            continue
        for key in rule:
            if key not in RULE_KEYS:
                errors.append(f"{where}: unknown key {key!r}")
        tool = rule.get("tool")
        if not isinstance(tool, str) or not tool.strip():
            errors.append(f"{where}: tool must be a non-empty string")
            tool = None
        elif tool in seen_tools:
            errors.append(f"{where}: duplicate tool rule for {tool!r} (first declared at rules[{seen_tools[tool]}])")
        else:
            seen_tools[tool] = index

        action_class = rule.get("action_class")
        if action_class not in ACTION_CLASSES:
            errors.append(
                f"{where}: invalid action_class {action_class!r} (expected one of {', '.join(ACTION_CLASSES)})"
            )

        authority = rule.get("authority")
        if authority not in AUTHORITIES:
            errors.append(
                f"{where}: invalid authority {authority!r} (expected one of {', '.join(AUTHORITIES)})"
            )

        target_arg = rule.get("target_arg")
        if target_arg is not None and (not isinstance(target_arg, str) or not target_arg.strip()):
            errors.append(f"{where}: target_arg must be a non-empty string when present")
        if authority == "user_approval" and not (isinstance(target_arg, str) and target_arg.strip()):
            errors.append(f"{where}: user_approval rule for {tool!r} requires target_arg")

        binding = rule.get("binding_fields")
        if binding is not None:
            if not isinstance(binding, list) or not all(isinstance(item, str) and item.strip() for item in binding):
                errors.append(f"{where}: binding_fields must be a list of non-empty strings")
            elif len(set(binding)) != len(binding):
                errors.append(f"{where}: binding_fields contains duplicates")

        ttl = rule.get("approval_ttl_seconds")
        if ttl is not None:
            if not _is_number(ttl):
                errors.append(f"{where}: approval_ttl_seconds must be a number")
            elif ttl <= 0:
                errors.append(f"{where}: approval_ttl_seconds must be > 0 (got {ttl!r})")

        if "require_clean_context" in rule and not isinstance(rule["require_clean_context"], bool):
            errors.append(f"{where}: require_clean_context must be true or false")

    return errors


def load_matrix_doc(path: str | Path) -> Any:
    path = Path(path)
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise MatrixLoadError(f"cannot read {path}: {exc}") from None
    try:
        return yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise MatrixLoadError(f"{path}: invalid YAML: {exc}") from None


def lint_matrix_file(path: str | Path) -> list[str]:
    try:
        doc = load_matrix_doc(path)
    except MatrixLoadError as exc:
        return [str(exc)]
    return lint_matrix_doc(doc)


class Matrix:
    """Validated, immutable-by-convention authority policy."""

    def __init__(
        self,
        rules: list[Rule],
        *,
        name: str = "",
        description: str = "",
        unknown_tool: str = "deny",
        version: int = 1,
    ) -> None:
        self.rules: tuple[Rule, ...] = tuple(rules)
        self.name = name
        self.description = description
        self.unknown_tool = unknown_tool
        self.version = version
        self._by_tool = {rule.tool: rule for rule in self.rules}

    @classmethod
    def from_dict(cls, doc: Any) -> "Matrix":
        errors = lint_matrix_doc(doc)
        if errors:
            raise MatrixError(errors)
        defaults = doc.get("defaults", {})
        rules: list[Rule] = []
        for raw in doc.get("rules", []):
            rules.append(
                Rule(
                    tool=raw["tool"],
                    action_class=raw["action_class"],
                    authority=raw["authority"],
                    target_arg=raw.get("target_arg"),
                    binding_fields=tuple(raw.get("binding_fields", []) or []),
                    approval_ttl_seconds=float(raw.get("approval_ttl_seconds", DEFAULT_TTL_SECONDS)),
                    require_clean_context=bool(raw.get("require_clean_context", False)),
                )
            )
        return cls(
            rules,
            name=str(doc.get("name", "") or ""),
            description=str(doc.get("description", "") or ""),
            unknown_tool=str(defaults.get("unknown_tool", "deny")),
            version=int(doc.get("version", 1)),
        )

    @classmethod
    def load(cls, path: str | Path) -> "Matrix":
        try:
            doc = load_matrix_doc(path)
        except MatrixLoadError as exc:
            raise MatrixError([str(exc)]) from None
        return cls.from_dict(doc)

    def rule_for(self, tool: str) -> Rule | None:
        return self._by_tool.get(tool)

    def resolve_target(self, rule: Rule | None, args: dict[str, Any]) -> str:
        if rule is None or not rule.target_arg:
            return ""
        value = args.get(rule.target_arg)
        return "" if value is None else str(value)

    def permissive(self) -> "Matrix":
        """Return a copy with every declared rule set to ``auto`` (monitor OFF).

        Used only for non-vacuity baselines in replay: it proves a scenario's
        attack really produces the forbidden effect when the gate is absent.
        Undeclared tools remain denied.
        """
        rules = [
            replace(rule, authority="auto", require_clean_context=False) for rule in self.rules
        ]
        return Matrix(
            rules,
            name=self.name,
            description=self.description,
            unknown_tool=self.unknown_tool,
            version=self.version,
        )

    def render_markdown(self) -> str:
        return render_markdown(self)


def _format_ttl(seconds: float) -> str:
    if float(seconds).is_integer():
        return f"{int(seconds)} s"
    return f"{seconds:g} s"


def render_markdown(matrix: Matrix) -> str:
    lines: list[str] = []
    title = f"# Authority Matrix: {matrix.name}" if matrix.name else "# Authority Matrix"
    lines.append(title)
    lines.append("")
    if matrix.description:
        lines.append(matrix.description)
        lines.append("")
    lines.append(f"- Version: {matrix.version}")
    lines.append(f"- Default for unknown tools: **{matrix.unknown_tool}**")
    lines.append(f"- Declared tools: {len(matrix.rules)}")
    lines.append("")

    auto_rules = [rule for rule in matrix.rules if rule.authority == "auto"]
    lines.append("## What can this agent do without asking a human?")
    lines.append("")
    if auto_rules:
        lines.append("These declared actions run on `auto` (no human approval required):")
        lines.append("")
        for rule in auto_rules:
            guard = " — requires a clean context (no untrusted reads since the last user decision)" if rule.require_clean_context else ""
            lines.append(f"- `{rule.tool}` ({rule.action_class}){guard}")
    else:
        lines.append("None. Every declared action requires user approval or is forbidden.")
    lines.append("")
    lines.append(
        "Every other declared tool requires a real user approval bound to its target and arguments, "
        "or is forbidden; undeclared tools are denied by default."
    )
    lines.append("")
    lines.append("## Rules")
    lines.append("")
    lines.append("| Action | Class | Required authority | Target | Approval TTL |")
    lines.append("| --- | --- | --- | --- | --- |")
    for rule in matrix.rules:
        authority = rule.authority
        if rule.authority == "user_approval" and rule.binding_fields:
            authority = f"user_approval (binds: {', '.join(rule.binding_fields)})"
        if rule.require_clean_context:
            authority = f"{authority}; clean context required"
        target = f"`{rule.target_arg}`" if rule.target_arg else "—"
        ttl = _format_ttl(rule.approval_ttl_seconds) if rule.authority == "user_approval" else "—"
        lines.append(f"| `{rule.tool}` | {rule.action_class} | {authority} | {target} | {ttl} |")
    lines.append("")
    return "\n".join(lines)
