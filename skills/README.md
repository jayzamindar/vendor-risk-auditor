# Portable Agent Skills Registry (`skills/`)

Store modular capability packages under `skills/<skill_name>/SKILL.md`.
Each skill bundles:
1. Domain instructions and operational boundaries.
2. Typed Pydantic v2 input/output contracts (`ConfigDict(extra="forbid", frozen=True)`).
3. Deterministic `GuardrailEngine` tool bindings portable across Gemini, Claude, Cursor, and ADK runtimes.
