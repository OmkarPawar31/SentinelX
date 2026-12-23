from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import ValidationError

from sentinelx.detection.models import Rule


class RuleLoadError(RuntimeError):
    """Raised when the rule pack cannot be loaded safely."""


def load_rules(rules_dir: str | Path) -> list[Rule]:
    """Load and validate every YAML rule in a directory.

    Any invalid file aborts loading with an error naming that file, as required
    by the rule-pack contract. YAML is parsed with ``safe_load`` only.
    """
    path = Path(rules_dir)
    if not path.is_dir():
        raise RuleLoadError(f"rules directory not found: {path}")

    rules: list[Rule] = []
    seen_ids: dict[str, str] = {}
    for file_path in sorted(path.glob("*.yaml")):
        try:
            data = yaml.safe_load(file_path.read_text(encoding="utf-8"))
        except yaml.YAMLError as exc:
            raise RuleLoadError(f"{file_path.name}: invalid YAML: {exc}") from exc
        if not isinstance(data, dict):
            raise RuleLoadError(f"{file_path.name}: rule must be a YAML mapping")
        try:
            rule = Rule.model_validate(data)
        except ValidationError as exc:
            raise RuleLoadError(f"{file_path.name}: {exc}") from exc
        if rule.id in seen_ids:
            raise RuleLoadError(
                f"{file_path.name}: duplicate rule id {rule.id} "
                f"(already defined in {seen_ids[rule.id]})"
            )
        seen_ids[rule.id] = file_path.name
        rules.append(rule)

    if not rules:
        raise RuleLoadError(f"no rules found in {path}")
    return rules
