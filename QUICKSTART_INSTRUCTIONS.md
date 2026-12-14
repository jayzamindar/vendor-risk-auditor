# Quickstart & Operator Instructions (`enterprise-ai-agent-blueprint` v1.7.0)

> **Purpose:** Your 1-page daily operator manual to spin up a new Tier-1 Enterprise AI project from GitHub into VS Code with `.venv`, refine plain-English ideas into architectural blueprints, run read-only forensic audits (`Forensics.md`), and safely add mid-build requirements (`CR-GUARD`).

---

## 1. Spin Up a New Project from GitHub Template → `.venv` → VS Code

### Option A: Automated 1-Command Setup (Windows PowerShell — Recommended)
Run this from `C:\WWORKING_folder\ProjectFolders` (replace `<new-repo>` with your kebab-case project ID, e.g., `finops-sre-autonomous-sentinel`):

```powershell
gh repo create jayzamindar/<new-repo> --template jayzamindar/enterprise-ai-agent-blueprint --private --clone; Set-Location <new-repo>; .\bootstrap.ps1 -ProjectId "<new-repo>"
```
*(Log a future template enhancement idea to the GitHub Issues backlog in one line:)*
```powershell
gh issue create --repo jayzamindar/enterprise-ai-agent-blueprint --title "<Your plain-English idea>" --label "enhancement"
```

*(Optional: pass `-BriefFile "..\my-brief.md"` / `--brief-file ../my-brief.md` to inject a pre-written business brief, or `-Idea "<1-sentence idea>"` / `--idea "<1-sentence idea>"` to pre-fill `docs/BUSINESS_BRIEF.md` during spin-up.)*

**What `bootstrap.ps1` automates automatically:**
1. Runs `python init_project.py --force --scaffold-dirs --domain-brief --git-init` to replace all `{{...}}` tokens, promote `README_TEMPLATE.md` → `README.md` and `CHEATSHEET_TEMPLATE.md` → `CHEATSHEET.md`, and verify zero residual strings.
2. Creates a clean local Python virtual environment (`.venv`) and upgrades `pip`.
3. Installs dev/lint tools (`ruff`, `mypy`, `pytest`, `pytest-cov`, `pytest-timeout`, `pre-commit`) if `pyproject.toml` exists.
4. Cleans up template-only installer scripts (`init_project.py`, `bootstrap.*`, `QUICKSTART_INSTRUCTIONS.md`) once `.venv` and pre-commit hooks are ready (whereas `-Retrofit` / `--retrofit` preserves existing project files and `*_TEMPLATE.md`).
5. Opens the initialized project directly in VS Code (`code .`).

### Option B: Manual Step-by-Step Setup (If Not Using `gh` CLI)
1. **Create Repo on GitHub:** Open `https://github.com` → click **Use this template** → **Create a new repository**.
2. **Clone Locally in PowerShell:**
   ```powershell
   Set-Location C:\WWORKING_folder\ProjectFolders
   git clone https://github.com/<username>/<new-repo>.git
   Set-Location <new-repo>
   ```
3. **Run Bootstrapper (Creates `.venv`, Reconfigures Governance & Opens VS Code):**
   ```powershell
   .\bootstrap.ps1 -ProjectId "<new-repo>" -DeployTarget "standard-cloud" -Orchestrator "orchestrated" -BriefFile "..\my-brief.md"
   # Or start from a 1-sentence idea instead of a brief file:
   .\bootstrap.ps1 -ProjectId "<new-repo>" -Idea "Audit cloud spend and quarantine unmitigated resource deletions"
   ```
   *(Omit `-BriefFile` / `-Idea` to scaffold the starter template; on macOS/Linux Bash, run: `chmod +x bootstrap.sh && ./bootstrap.sh <new-repo> standard-cloud orchestrated --brief-file ../my-brief.md` or `--idea "..."`)*

---

## 2. Translate a Plain-English Idea into an Architectural Brief (`Prompt Refiner`)

Before starting **Phase -1**, if you only have a rough 2–3 sentence idea, open your AI coding agent in VS Code (Gemini Hydrogen / Flash 3.8, Claude, Qwen, or Cursor) and paste:

```text
Refine Prompt: <Describe what you want to build in plain English, who will use it, and what data or tools it connects to.>
```

**What the agent will output:**
- A structured **Principal Architect Prompt** (with zero ambiguity).
- A complete draft for **`docs/BUSINESS_BRIEF.md`** (proposed `ActionType` Literal Enum, 1–5 risk tiers, deterministic safety floors, PII rules, and `vendor://` URI scheme) ready for Phase -1.

---

## 3. Initialize Architecture & Build Token Budget (`Phase -1` Gate)

Once `docs/BUSINESS_BRIEF.md` (or `URD.md` / `PRD.md`) is ready, tell your AI agent in VS Code:

> **Blank-Brief Guardrail (`v1.6.5`):** If `docs/BUSINESS_BRIEF.md` still contains template placeholders (`ACTION_ONE`, `Describe the core operational...`), Phase -1 **refuses to guess a domain** from the repository name and automatically prompts `Refine Prompt: <plain English idea>` first.

```text
Read GEMINI.md and docs/BUSINESS_BRIEF.md and execute Phase -1 (Interactive Architect PLAN Mode).
```

1. Review the agent's **Gap Analysis & Plain-English `A / B / C` Clarifying Questions** (and the generated `docs/Business_Brief_Questions.md` stakeholder handout).
2. Confirm your **Active Coding Model(s) & Token Pricing** (`[User-Confirmed Rate]` or `[Estimated Planning Rate]`).
3. Review the **Tech Stack Trade-Off Matrix** and **Upfront Build Token & Cost Budget Table** in `AUDIT_REMEDIATION_LOG.md`.
4. Edit any `[x]` checkboxes in `docs/Business_Brief_Questions.md` if needed, then reply **`APPROVED`** (or `"Read docs/Business_Brief_Questions.md and proceed"`) to unlock automatic `[DOMAIN REFERENCE]` customization and begin **Phase 0 → Phase 12** (one cohesive phase per chat session using the **5-Part Fresh-Session Handoff Prompt**).

> **Instant Session Recovery (`Where did we leave off?` / `Resume`):** Starting a fresh chat or returning after a break? Type **`Where did we leave off?`** or **`Resume`**—the agent will inspect `Enterprise_Blueprint.md`, `AUDIT_REMEDIATION_LOG.md`, and `git status --short` / `git log -n 2` and tell you in plain English what is done, whether Phase -1 domain adaptation is finished, and the exact 5-Part Fresh-Session Handoff Prompt to run next.

---

## 4. Run On-Demand Read-Only Forensic Audit (`AUDIT ONLY` Mode)

At any point—whether inspecting a legacy repo, auditing mid-build code, or verifying before release—run a **zero-mutation forensic check** by typing:

```text
Run Read-Only Forensic Audit
```

**What happens:**
- The agent is **strictly forbidden** from modifying `src/`, `tests/`, or governance configs.
- It executes the 5-point inspection: (1) `git`/`ruff`/`mypy`/`pytest` baseline, (2) doc-to-code assertion check, (3) `pyproject.toml` vs. `src/` ghost-dependency audit, (4) N-tier HITL architecture & color-harmony check, and (5) security/concurrency loophole scan.
- It writes all findings, risk severity, and **recommended better architectural options** exclusively to **`Forensics.md`**.

---

## 5. Safely Add New Requirements Mid-Build (`CR-GUARD` Mode)

If a new requirement arrives after **Phase 2+** is already built, never ask the agent to "just add feature X." Instead, trigger the **Mid-Build Change Request Guardrail**:

```text
Change Request: <Describe the new feature, schema field, rule, or endpoint>
```

**What `CR-GUARD` enforces before any code is edited:**
1. **Baseline Lock (`CR-GATE-1`):** Runs `ruff`, `mypy`, and `pytest` first—halts if existing tests are not 100% green.
2. **Additive-Only Compatibility (`CR-GATE-2`):** Prevents breaking existing Pydantic v2 fields, `ActionType` Enums, or `/v1/` routes.
3. **Blast-Radius Preview & `APPROVED` Gate (`CR-GATE-3`):** Shows affected modules, risk tiers, impacted tests, and incremental token cost, then waits for your **`APPROVED`** confirmation.
4. **Regression Lock (`CR-GATE-4`):** Adds new unit/security tests, keeps coverage $\ge 90\%$, and logs `CR-XXX` in `AUDIT_REMEDIATION_LOG.md` and `PROJECT_MAP.md`.

### Brownfield Retrofit Mode (`--retrofit`)

To apply the v1.7.0 governance suite (including `UNGROUNDED_CITATION` RRF grounding, `POST /v1/plans/{plan_id}/resume` HITL checkpointing, tenant-scoped semantic cache, and 4 Packaging Security Guardrails + 1-click rollback) to an **existing** repository without overwriting `src/`, `tests/`, `pyproject.toml`, `README.md`, `[x]` checklist progress, or historical Section 2/3 ledgers:

- **Windows PowerShell:**
  ```powershell
  .\bootstrap.ps1 -ProjectId "<existing-repo>" -Retrofit
  ```
- **macOS / Linux Bash:**
  ```bash
  ./bootstrap.sh <existing-repo> standard-cloud orchestrated --retrofit
  ```
