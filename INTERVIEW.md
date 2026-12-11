# Live Screen-Share Interview Playbook (`enterprise-ai-agent-blueprint`)

> **Purpose:** A practical, zero-jargon guide for walking hiring managers, VPs of Engineering, and Staff Engineers through this blueprint in **under 90 seconds** on a live screen-share—before pivoting to your live domain application.

---

## 1. The 90-Second Screen-Share Opening Hook (Word-for-Word Script)

**Say this as you share your screen:**

> *"Before I show you my [Multi-Agent / RAG] application, let me show you the production engineering foundation I built first—because in enterprise environments, the hardest part of AI isn't calling an LLM, it's stopping hallucinations, preventing security leaks, and controlling token costs."*

### The 4-Click Screen-Share Path (< 90 Seconds Total)

1. **Click 1 — [`README.md`](README.md) (20 sec):**
   - Scroll briefly to the **Architecture Diagram** and **File Inventory**.
   - **Say:** *"Every new AI service I build starts from this standardized template. It separates AI reasoning from deterministic security, audit logging, and cost controls from day one."*
2. **Click 2 — [`GEMINI.md`](GEMINI.md) (25 sec):**
   - Point to **Section 3 (Security Invariants)**—specifically the `ActionType` allowlist, deterministic execution overwrite, and 3-tier fallback cascade.
   - **Say:** *"This is the engineering constitution. The AI can suggest an action, but it can never write raw shell commands, SQL, or IAM policies—deterministic Python templates handle execution, and if the LLM goes down, it falls back cleanly."*
3. **Click 3 — [`Enterprise_Blueprint.md`](Enterprise_Blueprint.md) (20 sec):**
   - Show the **Phase -1 Architect Gate** and the **12-Phase Checklist**.
   - **Say:** *"Nothing gets coded until requirements, tech trade-offs, and a token cost budget are approved upfront. Every phase has strict lint, type-check, and 90%+ test coverage gates."*
4. **Click 4 — [`Blueprint_Debug_Log.md`](Blueprint_Debug_Log.md) (25 sec):**
   - Point to the **80 Historical Loophole Defenses (`GEM-LH-*` / `EBP-LH-*`)**.
   - **Say:** *"Whenever I hit a real production edge case—like Windows vs. Linux UTF-8 traps, replay-window off-by-one bugs, or chunked-upload memory exhaustion—I log it here so every future project inherits that immunity automatically."*

*(Then immediately switch browser/IDE tabs to your live portfolio repository using one of the 15-second bridges in Section 3.)*

> **Regulated-Industry & Enterprise-Scale Talking Point (15 sec):**
> *"Because execution is deterministic, plans are HMAC-sealed, and PII is scrubbed before logging, this blueprint fits regulated domains like Insurance, Healthcare, Pharmacy, and Banking out of the box. It ships as a lean single-container Golden Path (`SQLite WAL` + API-key/HMAC auth), and at Fortune 100 scale swaps cleanly to Managed PostgreSQL + `pgvector`, per-user OIDC RBAC, Terraform IaC, and Kafka/EventBridge."*

---

## 2. Plain-English Translation Table ("What I Built" → "Why Hiring Managers Care")

| What I Built (Technical Pillar) | Plain-English Explanation | Why Hiring Managers & SREs Care |
|---|---|---|
| **1. Zero-Hallucination Execution** (`ActionType` Enum + Python Overwrite) | The AI chooses *which* approved action to take from a strict menu, but deterministic Python code writes the actual commands, IAM policies, or SQL—never the LLM. | **Eliminates destructive AI mistakes.** Even if the model hallucinates or gets prompt-injected, it cannot invent arbitrary commands or wildcard permissions. |
| **2. 3-Tier Resilience & Memory Watchdog** | Primary Gemini → Secondary OpenRouter → Tertiary 100% offline deterministic rules, plus a live RAM ceiling guard. | **Zero downtime & no OOM crashes.** If an external AI API times out, rate-limits, or context grows too large for the container, the service degrades gracefully instead of crashing. |
| **3. Cryptographic Tamper-Proofing & Anti-Replay** | Every plan is sealed with a canonical JSON HMAC-SHA256 signature, a 5-minute expiration (`TTL`), and constant-time verification (`hmac.compare_digest`). | **Enterprise auditability & security.** Proves an approved plan wasn't altered in transit and blocks attackers from replaying old approvals. |
| **4. SQLite WAL Concurrency** (`MVCC` Read-Bypass + Per-Op `FileLock`) | Uses SQLite Write-Ahead Logging so readers never block writers, paired with short per-operation file locks so concurrent writes never deadlock on Windows or Linux. | **Simple, fast, zero-ops persistence.** Handles concurrent API traffic reliably inside a single container without forcing heavy database infrastructure on day one. |
| **5. Dual-Transport MCP (`stdio` + SSE) with 10MB Streaming Body Cap** | Supports both local CLI (`stdio`) and remote web (`SSE`) tool connections, counting incoming bytes on the fly and cutting off anything over 10MB immediately. | **Ready for both local IDEs and cloud APIs—and safe from DoS.** Prevents attackers from exhausting container memory with huge chunked-transfer payloads. |
| **6. FinOps Token Budget & `CR-GUARD` Change Control** | Estimates and tracks AI token spend phase-by-phase, and enforces a 4-gate check before any mid-build requirement change touches existing code. | **Predictable AI costs & no scope-creep regressions.** Leadership sees exact build spend, and new features don't silently break working APIs or tests. |
| **7. 80 Battle-Tested Loophole Defenses** (`Blueprint_Debug_Log.md`) | A permanent registry of real edge cases (UTF-8 encoding bugs, replay boundary checks, Unicode homoglyph spoofing, license audits) baked into every new repo. | **Compounding engineering velocity.** The team doesn't keep paying the "tuition" of rediscovering the same subtle production bugs on every project. |

---

## 3. How to Pivot Smoothly From This Template to Your Portfolio Project

Pick the 15-second bridge that matches the job description you are interviewing for:

- **Bridge A — Multi-Agent / AI Governance Role** *(e.g., `nemawashi-enterprise-governance-engine`)*:
  > *"Now let's switch to a live multi-agent system built on this exact guardrail foundation—where specialized agents debate and score proposals, while the deterministic guardrail engine enforces risk tiers and human-in-the-loop approvals."*
- **Bridge B — RAG / MCP / Enterprise Integration Role**:
  > *"Now let's look at how this same bounded-context, citation-verified pipeline powers an enterprise RAG and MCP server—connecting internal tools over `stdio` and `SSE` while keeping retrieval grounded and latency predictable."*
- **Bridge C — AI Security / FinOps / SRE Role** *(e.g., `zero-trust-llm-compliance-gateway` or `secops-identity-sentinel`)*:
  > *"Now let's zoom into how those fail-closed guardrails, cryptographic plan signatures, and OpenTelemetry traces behave under live attack and load—so you can see how we catch prompt injection, replay attempts, and cost spikes in real time."*

---

## 4. Top 16 Interview Questions & Crisp Plain-English Answers

### 1. *"Why build a template instead of starting from scratch?"*
> *"Starting from scratch means you end up rewriting the same boilerplate—auth, logging, rate-limit retries, tests, and security checks—or worse, skipping them under deadline pressure. This template lets me spin up a new AI service in one command with 90%+ test coverage, strict data contracts, and security guardrails already wired in, so I can spend 100% of my time on the actual business logic."*

### 2. *"How do you stop an LLM from hallucinating dangerous actions?"*
> *"I never let the LLM generate executable code, shell commands, or IAM policies directly. Instead, the model outputs a structured choice from a strict `ActionType` allowlist. My deterministic Python guardrail layer validates that choice, checks the risk score, and fills in the exact execution template itself. If the model outputs anything outside the allowlist—or a high-risk action without a rollback plan—it fails closed and quarantines the request."*

### 3. *"What happens if the LLM API goes down or times out?"*
> *"The system uses a 3-tier fallback cascade. First, it tries the primary model (Gemini) with exponential backoff and jitter. If that times out, hits a rate limit, or returns malformed output, it automatically falls back to a secondary model (via OpenRouter). If all external AI APIs are unreachable—or if container memory gets tight—it drops to a 100% offline deterministic rules engine so the service stays up."*

### 4. *"How do you keep AI token costs predictable?"*
> *"Two ways: at build time and at runtime. During the build, Phase -1 requires an upfront phase-by-phase token and dollar budget before any code is written, and we track actual spend at every milestone. At runtime, every request has a hard `maxOutputTokens` cap, a thinking-budget limit, and a memory watchdog that cuts off runaway context before it burns tokens or crashes the container."*

### 5. *"How do you prevent AI coding assistants from breaking existing code mid-project?"*
> *"I use a 4-gate change-control protocol called `CR-GUARD`. Before changing anything, the assistant must run the full lint, type-check, and test suite to lock a green baseline. It isn't allowed to delete or narrow existing API contracts, it has to show the blast radius and get approval first, and every change must ship with regression tests keeping coverage at or above 90%."*

### 6. *"Why SQLite WAL instead of jumping straight to heavy infrastructure?"*
> *"For single-node microservices, MCP servers, and audit ledgers, managed Postgres or distributed queues add network latency, ops overhead, and cost that you often don't need yet. SQLite in WAL mode gives us concurrent non-blocking reads (`MVCC`), and pairing it with per-operation file locks prevents write contention—all in a 512MB container with zero external dependencies. If we later outgrow a single node, the hexagonal repository layer makes swapping to Postgres clean."*

### 7. *"How do you test AI systems deterministically in CI/CD?"*
> *"CI/CD should never depend on live, non-deterministic LLM calls that cost money and flake out. We mock only the external HTTP boundary, run a golden evaluation dataset (`evals/golden_cases.json`) against our guardrails and heuristics, and test the offline deterministic fallback directly. That way `ruff`, `mypy`, and `pytest` run fast, free, and 100% deterministically on every pull request."*

### 8. *"How do you handle prompt injection?"*
> *"I assume untrusted input *will* try to hijack the prompt, so I enforce defense-in-depth after the LLM responds. First, inputs are Unicode-normalized (`NFKC`) to catch lookalike character tricks. Second, the LLM's output is constrained to a strict Pydantic v2 schema (`extra="forbid"`). Third, even if an injection tricks the LLM into asking for a dangerous action, the deterministic `ActionType` allowlist and risk-scoring guardrail block and quarantine it before anything executes."*

### 9. *"Why did you support both `stdio` and SSE for Model Context Protocol (MCP)?"*
> *"Because AI agents run in two very different places. Local desktop tools—like VS Code or Claude Desktop—talk over standard input/output (`stdio`) with zero network setup. Remote cloud agents and service-to-service gateways need HTTP with Server-Sent Events (`SSE`). Supporting both transports out of the box means the exact same tool server works locally on a laptop and remotely in production—while both paths share the same 10MB streaming body cap and timing-safe authentication layer."*

### 10. *"When should an AI agent act automatically vs. stop for human approval?"*
> *"I use a color-coded N-Tier Human-in-the-Loop (HITL) model instead of an all-or-nothing switch. Low-risk, reversible actions (Green) run automatically through deterministic templates. Higher-risk or impactful actions (Yellow/Red) pause and require a cryptographically signed human approval that expires after a strict 5-minute TTL. And anything invalid, unallowlisted, or missing a rollback plan (Quarantine) fails closed immediately so it can never run."*

### 11. *"How do you prevent hallucinations in RAG pipelines?"*
> *"I treat retrieval and generation as a bounded, contract-driven pipeline. Document ingestion is capped at under 4,000 tokens per batch so context stays focused and within memory limits, and every answer must fit a strict Pydantic v2 schema with explicit source-verified citations. If the retrieved chunks don't support a claim, the system refuses or quarantines the response rather than letting the model guess."*

### 12. *"When an AI agent makes a bad decision or slows down in production, how do you trace it?"*
> *"Every request gets end-to-end OpenTelemetry tracing across five clear stages: ingress → reasoner → fallback → guardrail → audit ledger. We track the Four Golden Signals—latency, traffic, errors, and memory/token saturation—so we know right away whether a slowdown is an upstream LLM timeout or our own code. On top of that, every decision writes a secret-scrubbed receipt to our JSONL and SQLite audit logs so we can replay the exact inputs and guardrail outcome."*

### 13. *"How does your background in enterprise integration and high availability influence how you architect AI systems?"*
> *"In traditional enterprise integration, you never trust an external dependency to stay fast or online—and I treat LLMs the exact same way. That's why every AI call has strict timeouts, exponential backoff with jitter, circuit breakers, idempotency keys to prevent duplicate side effects, fail-closed security, and an offline deterministic fallback. Those are classic high-availability patterns applied to modern AI."*

### 14. *"How do you keep third-party Python and AI packages safe in CI/CD?"*
> *"Every project ships with pinned, deterministic lockfiles so builds are reproducible. In CI/CD, we run `pip-audit` to catch known CVEs, enforce PEP 639 license checks to block copyleft packages from slipping into proprietary enterprise code, and run pre-commit secret scanning so API keys or signing secrets never get committed by mistake."*

### 15. *"What if a client already has an existing codebase—can you apply this governance without rewriting everything?"*
> *"Yes—that's what `--retrofit` mode and `CR-GUARD` are built for. Instead of wiping existing code or git history, we first lock a green baseline with the existing tests. Then we layer in additive-only Pydantic schemas, `GuardrailEngine` wrappers, and audit logging around the existing LLM calls—so the team gets enterprise safety and observability incrementally without breaking working features."*

### 16. *"Which industries is this blueprint best suited for, and how does it compare to a full Fortune 100 banking or insurance platform?"*
> *"It is purpose-built for regulated, high-stakes domains where hallucinated actions, math errors, or PII leaks are unacceptable: **Insurance** (claims adjudication, underwriting triage, SIU fraud escalation), **Medical & Healthcare** (clinical intake, prior-authorization validation, HIPAA PII masking), **Pharmacy** (formulary checks, drug-interaction escalation, controlled-substance guardrails), **Banking & FinTech** (transaction compliance, credit/limit policy gates, tamper-evident audit trails), and **Cloud SecOps / FinOps**. Compared to a full Fortune 100 platform, `v1.5.0` intentionally ships as a zero-bloat single-container Golden Path (`SQLite WAL` + `numpy`, API-key/HMAC auth, `512MB–2048MB` RAM) so teams can deploy securely in minutes. Because the persistence, auth, and transport layers sit behind clean hexagonal boundaries, scaling to Fortune 100 volume is additive: swap in per-user OAuth2/OIDC RBAC with RAG document ACLs, Managed PostgreSQL + `pgvector`, Terraform/Bicep IaC, and Kafka or EventBridge async queues."*

---

## 5. 30-Second Pre-Interview Screen-Share Checklist

- [ ] **Open tabs in exact click order:** `README.md` → `GEMINI.md` → `Enterprise_Blueprint.md` → `Blueprint_Debug_Log.md` → *(your live portfolio repo tab)*.
- [ ] **Zoom font to 130%** in your IDE or browser so hiring managers can read text effortlessly on compressed video calls.
- [ ] **Close or mute all notifications** (Slack, Teams, email, OS Do Not Disturb).
- [ ] **Keep `CHEATSHEET.md` open** (for your portfolio repo) on a second monitor or side window for quick metric/architecture recall during deep-dive Q&A.
