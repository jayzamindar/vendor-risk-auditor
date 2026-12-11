"""Portable Agent Skills loader with path-traversal and symlink isolation."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from vendor_risk_auditor.models.telemetry import ActionType, validate_safe_identifier


class SkillManifest(BaseModel):
    """Frozen Pydantic v2 frontmatter contract for portable SKILL.md packages."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str = Field(min_length=3, max_length=64)
    version: str = Field(min_length=1, max_length=32)
    description: str = Field(min_length=1, max_length=512)
    input_contract: str = Field(min_length=1, max_length=128)
    output_contract: str = Field(min_length=1, max_length=128)
    guardrail_tools: tuple[str, ...] = ()
    allowed_actions: tuple[ActionType, ...] = ()

    @field_validator("name")
    @classmethod
    def _validate_name(cls, value: str) -> str:
        return validate_safe_identifier(value, "skill_name")


class LoadedSkill(BaseModel):
    """Validated skill manifest paired with its markdown instructions."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    manifest: SkillManifest
    instructions: str = Field(min_length=1)
    source_path: str


def _parse_frontmatter(raw_text: str) -> tuple[dict[str, Any], str]:
    """Parse strict YAML-subset or JSON frontmatter delimited by `---`."""
    lines = raw_text.splitlines()
    if not lines or lines[0].strip() != "---":
        raise ValueError("SKILL.md must begin with '---' frontmatter delimiter.")

    end_idx: int | None = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            end_idx = idx
            break
    if end_idx is None:
        raise ValueError("SKILL.md missing closing '---' frontmatter delimiter.")

    frontmatter_block = "\n".join(lines[1:end_idx]).strip()
    body = "\n".join(lines[end_idx + 1 :]).strip()
    if not body:
        raise ValueError("SKILL.md instructions body cannot be empty.")

    if frontmatter_block.startswith("{"):
        parsed = json.loads(frontmatter_block)
        if not isinstance(parsed, dict):
            raise ValueError("JSON frontmatter must be an object.")
        return parsed, body

    data: dict[str, Any] = {}
    for raw_line in frontmatter_block.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if ":" not in line:
            raise ValueError(f"Malformed frontmatter line: {raw_line!r}")
        key, val = line.split(":", 1)
        key_clean = key.strip()
        val_clean = val.strip()
        if val_clean.startswith("[") and val_clean.endswith("]"):
            inner = val_clean[1:-1].strip()
            items = [
                item.strip().strip('"').strip("'") for item in inner.split(",") if item.strip()
            ]
            data[key_clean] = items
        else:
            data[key_clean] = val_clean.strip('"').strip("'")
    return data, body


def load_skill_manifest(
    skill_name: str,
    skills_dir: Path = Path("skills"),
) -> LoadedSkill:
    """Load and validate a SKILL.md package with strict path-traversal & symlink guards."""
    safe_name = validate_safe_identifier(skill_name, "skill_name")
    base_resolved = skills_dir.resolve()
    skill_folder = skills_dir / safe_name
    if skill_folder.is_symlink():
        raise ValueError(f"Symlink skill directory forbidden: {skill_folder}")

    skill_file = skill_folder / "SKILL.md"
    if skill_file.is_symlink():
        raise ValueError(f"Symlink SKILL.md forbidden: {skill_file}")

    resolved_file = skill_file.resolve()
    if not resolved_file.is_relative_to(base_resolved):
        raise ValueError(f"Path traversal blocked for skill: {skill_file}")

    raw_text = resolved_file.read_text(encoding="utf-8")
    meta, instructions = _parse_frontmatter(raw_text)
    manifest = SkillManifest.model_validate(meta)
    return LoadedSkill(
        manifest=manifest,
        instructions=instructions,
        source_path=str(resolved_file),
    )
