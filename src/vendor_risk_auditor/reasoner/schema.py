"""OpenAPI 3.0 schema sanitization for Gemini responseSchema Protobuf compliance."""

from __future__ import annotations

from copy import deepcopy
from typing import Any

ALLOWED_GEMINI_FIELDS: frozenset[str] = frozenset(
    {
        "type",
        "description",
        "nullable",
        "enum",
        "properties",
        "items",
        "required",
        "title",
    }
)

DEFAULT_EXCLUDED_FIELDS: frozenset[str] = frozenset({"execution_payload"})


def _resolve_ref(ref: str, defs: dict[str, Any]) -> dict[str, Any]:
    """Resolve a JSON Schema local $ref pointer against $defs."""
    prefix = "#/$defs/"
    if ref.startswith(prefix):
        name = ref[len(prefix) :]
        target = defs.get(name)
        if isinstance(target, dict):
            return deepcopy(target)
    return {"type": "object"}


def _clean_node(
    node: dict[str, Any],
    defs: dict[str, Any],
    excluded_fields: frozenset[str],
    seen_refs: frozenset[str],
) -> dict[str, Any]:
    """Recursively inline $ref, collapse anyOf nullables, and enforce field allowlist."""
    working = deepcopy(node)

    if "$ref" in working:
        ref = str(working["$ref"])
        if ref in seen_refs:
            return {"type": "object"}
        resolved = _resolve_ref(ref, defs)
        merged = {**resolved, **{k: v for k, v in working.items() if k != "$ref"}}
        return _clean_node(merged, defs, excluded_fields, seen_refs | {ref})

    if "anyOf" in working and isinstance(working["anyOf"], list):
        variants = working["anyOf"]
        non_null = [v for v in variants if not (isinstance(v, dict) and v.get("type") == "null")]
        has_null = len(non_null) < len(variants)
        if len(non_null) == 1 and isinstance(non_null[0], dict):
            collapsed = _clean_node(non_null[0], defs, excluded_fields, seen_refs)
            if has_null:
                collapsed["nullable"] = True
            for meta_key in ("description", "title"):
                if meta_key in working and meta_key not in collapsed:
                    collapsed[meta_key] = working[meta_key]
            return collapsed

    had_object_hint = (
        working.get("type") == "object"
        or "properties" in working
        or "additionalProperties" in working
    )

    cleaned: dict[str, Any] = {}
    for key, value in working.items():
        if key not in ALLOWED_GEMINI_FIELDS:
            continue
        if key == "properties" and isinstance(value, dict):
            cleaned_props: dict[str, Any] = {}
            for prop_name, prop_schema in value.items():
                if prop_name in excluded_fields:
                    continue
                if isinstance(prop_schema, dict):
                    cleaned_props[prop_name] = _clean_node(
                        prop_schema, defs, excluded_fields, seen_refs
                    )
            cleaned["properties"] = cleaned_props
        elif key == "required" and isinstance(value, list):
            filtered_req = [r for r in value if isinstance(r, str) and r not in excluded_fields]
            if filtered_req:
                cleaned["required"] = filtered_req
        elif key == "items" and isinstance(value, dict):
            cleaned["items"] = _clean_node(value, defs, excluded_fields, seen_refs)
        else:
            cleaned[key] = value

    if (had_object_hint and "type" not in cleaned) or (
        "properties" in cleaned and cleaned.get("type") is None
    ):
        cleaned["type"] = "object"

    return cleaned


def clean_gemini_schema(
    schema: dict[str, Any],
    *,
    excluded_fields: frozenset[str] = DEFAULT_EXCLUDED_FIELDS,
) -> dict[str, Any]:
    """Sanitize a Pydantic JSON schema into Gemini-compatible OpenAPI 3.0 subset.

    - Dereferences and inlines all `$defs` / `$ref` pointers.
    - Collapses `anyOf` nullables into `{"type": "...", "nullable": True}`.
    - Strips unsupported keywords (`$schema`, `additionalProperties`, `minimum`, `maximum`).
    - Re-injects `{"type": "object"}` on cleaned dict/object nodes.
    - Excludes `execution_payload` and any configured excluded fields.
    """
    defs_raw = schema.get("$defs", {})
    defs: dict[str, Any] = defs_raw if isinstance(defs_raw, dict) else {}
    return _clean_node(schema, defs, excluded_fields, frozenset())
