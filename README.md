<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/uaos-banner-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset=".github/assets/uaos-banner-light.svg">
  <img alt="Universal Agent Operating System (UAOS) by Astrova" src=".github/assets/uaos-banner-dark.svg" width="100%">
</picture>

<br/><br/>

<h3>Enterprise-Grade, Governance-Driven Engineering Platform for Orchestrating, Securing, and Verifying PHP &amp; Laravel Applications</h3>

<p>Published and maintained by <a href="https://www.astrova.online"><strong>Astrova</strong></a></p>

[![CI](https://img.shields.io/github/actions/workflow/status/astrova-eg/astrova-uaos/tests.yml?branch=main&style=for-the-badge&logo=githubactions&logoColor=white&label=CI)](https://github.com/astrova-eg/astrova-uaos/actions/workflows/tests.yml)
[![Release](https://img.shields.io/badge/Release-v3.0.0-D97706?style=for-the-badge&logo=semanticrelease&logoColor=white)](docs/12-release-management/changelog.md)
[![PHP](https://img.shields.io/badge/PHP-%3E%3D8.2%20(64--bit)-777BB4?style=for-the-badge&logo=php&logoColor=white)](composer.json)
[![Laravel](https://img.shields.io/badge/Laravel-11%20%7C%2012%20%7C%2013%20(Dev--Only)-FF2D20?style=for-the-badge&logo=laravel&logoColor=white)](composer.json)
[![Tests](https://img.shields.io/badge/Tests-5%2C678%20Local%20%7C%205%2C677%20CI-10B981?style=for-the-badge)](#13-verification-and-quality-assurance)
[![Governance](https://img.shields.io/badge/Gate%204%2F5-Ed25519%20%2B%20WORM-7C3AED?style=for-the-badge)](#6-security-architecture--auditability)
[![Mode](https://img.shields.io/badge/Operating%20Mode-No--LLM%20Ready-0891B2?style=for-the-badge)](#9-no-llm-operating-mode--optional-future-llm-integration)
[![MCP](https://img.shields.io/badge/MCP-STDIO%20%26%20HTTP-2563EB?style=for-the-badge)](#8-mcp-stdio--protocol-integration)
[![License](https://img.shields.io/badge/License-MIT-16A34A?style=for-the-badge)](LICENSE)

<br/>

<p>
  <a href="#1-overview-vision--problems-addressed">Overview</a> &nbsp;•&nbsp;
  <a href="#2-operational-status-matrix">Status Matrix</a> &nbsp;•&nbsp;
  <a href="#3-architecture-overview--core-systems">Architecture</a> &nbsp;•&nbsp;
  <a href="#4-agent-organization--shared-skills-registry">Agents &amp; Skills</a> &nbsp;•&nbsp;
  <a href="#5-governance-lifecycle-stages--execution-gates">Gates 0–5</a> &nbsp;•&nbsp;
  <a href="#6-security-architecture--auditability">Security</a> &nbsp;•&nbsp;
  <a href="#7-cli-capabilities--binaries">CLI &amp; Binaries</a> &nbsp;•&nbsp;
  <a href="#8-mcp-stdio--protocol-integration">MCP</a> &nbsp;•&nbsp;
  <a href="#9-no-llm-operating-mode--optional-future-llm-integration">No-LLM Mode</a> &nbsp;•&nbsp;
  <a href="#11-installation-configuration--quick-start">Quick Start</a> &nbsp;•&nbsp;
  <a href="#13-verification-and-quality-assurance">Verification</a> &nbsp;•&nbsp;
  <a href="#17-license--official-astrova-contact">Contact</a>
</p>

</div>

---

<table>
<tr>
<td width="50%" valign="top">

**Deterministic Control Plane**
Role-isolated DI containers (`UaosRuntimeFactory`), default-deny `AuthorityPolicyValidator`, Separation of Duties (`SodPolicyValidator`), and ordered SQLite-backed `GateCoordinator` transitions.

</td>
<td width="50%" valign="top">

**No-LLM Operational Core**
Run `init`, `profile:discover`, `doctor`, `research:reindex`, `audit:verify`, `gate4:verify`, `mcp:serve`, and Stage `1–9` workflows out of the box with zero API keys or external AI providers.

</td>
</tr>
<tr>
<td width="50%" valign="top">

**Cryptographic Gates & WORM Audit**
Stage `10+` and mutating commands fail closed without offline Ed25519 approval tokens (`Gate4Verifier`), replay-immune SQLite nonces, Named-Pipe trust anchors, and hash-chained `.jsonl` logs.

</td>
<td width="50%" valign="top">

**Strictly Dev-Only Laravel Isolation**
Installed strictly under `require-dev`; activates exclusively for non-production CLI execution (`DevConsoleRegistrar`) and excludes `.agent-os/` and dev artifacts from production deploys.

</td>
</tr>
</table>

<details>
<summary><strong>Full Table of Contents (All 17 Sections)</strong></summary>

1. [Overview, Vision & Problems Addressed](#1-overview-vision--problems-addressed)
2. [Operational Status Matrix](#2-operational-status-matrix)
3. [Architecture Overview & Core Systems](#3-architecture-overview--core-systems)
4. [Agent Organization & Shared Skills Registry](#4-agent-organization--shared-skills-registry)
5. [Governance, Lifecycle Stages & Execution Gates](#5-governance-lifecycle-stages--execution-gates)
6. [Security Architecture & Auditability](#6-security-architecture--auditability)
7. [CLI Capabilities & Binaries](#7-cli-capabilities--binaries)
8. [MCP STDIO & Protocol Integration](#8-mcp-stdio--protocol-integration)
9. [No-LLM Operating Mode & Optional Future LLM Integration](#9-no-llm-operating-mode--optional-future-llm-integration)
10. [Platform Requirements, Windows Helpers & Laravel Compatibility](#10-platform-requirements-windows-helpers--laravel-compatibility)
11. [Installation, Configuration & Quick Start](#11-installation-configuration--quick-start)
12. [Common Operational Workflows](#12-common-operational-workflows)
13. [Verification and Quality Assurance](#13-verification-and-quality-assurance)
14. [Project Directory Structure](#14-project-directory-structure)
15. [Development Guidelines, Contributions & Security](#15-development-guidelines-contributions--security)
16. [Roadmap, Versioning & Release Policy](#16-roadmap-versioning--release-policy)
17. [License & Official Astrova Contact](#17-license--official-astrova-contact)

</details>

---

## 1. Overview, Vision & Problems Addressed

**Universal Agent Operating System (UAOS)** is a standalone, IDE-agnostic engineering control plane and multi-agent governance framework built in strict PHP `>= 8.2` for PHP and Laravel workspaces, published by **[Astrova](https://www.astrova.online)**.

### What UAOS Is

UAOS separates **development governance and autonomous orchestration** from the **host application's production runtime**. Rather than trusting ad-hoc prompts with unrestricted filesystem and shell access, UAOS implements institutional checks in deterministic PHP: role-scoped DI containers (`UaosRuntimeFactory`), policy decision points (`AuthorityPolicyValidator`, `SodPolicyValidator`), ordered SQLite-backed approval gates (`GateCoordinator`), non-shell process sandboxing (`CommandPolicyValidator` + `ProcessRunner`), offline Ed25519 human approvals (`Gate4Verifier`), tamper-evident JSONL audit trails (`OutboxResultRecorder` + `AuditChainVerifier`), and Model Context Protocol (`McpServer` / `McpClient`) transport.

> [!IMPORTANT]
> UAOS is engineered strictly as a **development control plane** (`require-dev`). Production Laravel HTTP and queue workers never register UAOS services, commands, or signing primitives.

### Engineering Objectives & Problems Solved

| Problem in Unstructured AI Tooling | How UAOS Addresses It |
| :--- | :--- |
| **Unbounded filesystem & shell mutations** | `PathValidator`, `PathPolicyClassifier`, `PreWriteContentGuard`, and non-shell `CommandPolicyValidator` / `ProcessRunner` confine I/O to project roots and reject dangerous commands or unpinned binaries. |
| **Production dependency pollution** | Installed strictly under `require-dev`; `UniversalAgentOSServiceProvider` activates only for non-production CLI runs via `DevConsoleRegistrar` and production artifacts are excluded via `.gitattributes` and `production-exclude.txt`. |
| **No separation of duties (SoD)** | Enforces 14 distinct engineering departments across 112 agents; executors cannot approve their own specifications, code plans, or Stage 5 closures (`RVAL-001`, `STD-001`, `ARCH-001`, `AUD-008`). |
| **Bypassable or volatile state tracking** | SQLite WAL Schema v2 (`SqliteTaskRunRepository`), `StageOutcomeMapper`, atomic nonces (`PersistentNonceStore`), and `OutboxResultRecorder` guarantee deterministic transitions and crash recovery. |
| **Mandatory external LLM coupling** | Core governance, diagnostics, verification, research indexing, MCP STDIO serving, and Stage `1–9` workflows operate natively in **No-LLM mode** with zero API keys required. |
| **Monolithic unmaintainable AI edits** | Enforces a four-tier **150 physical line limit** (`PhysicalLineCounter` / `GovernanceRuleChecker`) unless covered by an offline Ed25519-signed exception record. |

---

## 2. Operational Status Matrix

UAOS explicitly distinguishes between verified runtime capabilities, optional integrations, future configuration-driven extensions, and deferred platforms:

| Category | Status | Scope & Notes |
| :--- | :---: | :--- |
| **No-LLM Core Runtime & CLI (`bin/agent-os`)** | `Operational` | `init`, `profile:discover`, `profile:review`, `doctor`, `research:reindex`, `audit:verify`, `gate4:verify`, `mcp:serve` (STDIO), and non-mutating Stage `1–9` `run` workflows without LLM configuration. |
| **Governance, Gates 0–5 & Outbox Audit** | `Operational` | Deterministic Gates `0–3`, RDEI research clearance (`Gate0ClearanceVerifier`), SQLite WAL v2 outbox (`OutboxResultRecorder`), hash-chained `.jsonl` verification (`AuditChainVerifier`), and fail-closed Gate `4–5` closure for Stage `10+`/mutating runs. |
| **Windows Native Helpers (`bin/win32/*.exe`)** | `Operational (Windows x64)` | `uaos-proc-launch.exe`, `uaos-fs-guard.exe`, and `uaos-win32-pipe.exe` provide restricted job-object spawns, S1–S4 TOCTOU checks, and SID-verified Named Pipe IPC. |
| **Dev-Only Laravel Console Integration** | `Optional Integration` | `UniversalAgentOSServiceProvider` exposes `agent-os:*` Artisan commands only outside production and outside HTTP requests via `DevConsoleRegistrar`. |
| **IDE Adapters (`src/Adapters/`)** | `Optional Integration` | Built-in adapters for `cli`, `antigravity`, `cursor`, `windsurf`, `vscode`, `cline`, and `jetbrains`. |
| **External Trust Anchor / WORM (`bin/agent-os-anchor`)** | `Optional / Req. Stage 10+` | Local Named-Pipe trust anchor server and `WormReplicationShipper` required for `AUDIT_ANCHOR_UNAVAILABLE`/`REMOTE_WORM` checks on Stage `10+` & mutating operations. |
| **LLM Autonomous Turn Loop (`HttpLlmProvider`)** | `Optional / Future Config` | Modular adapters (`OpenAiCompatibleAdapter`, `AnthropicAdapter`, `GeminiAdapter`) and `AgentExecutor` are implemented and dormant until an explicit `llm` config + ProgramData `llm.key` are provisioned. |
| **Clean-Room Linux / Docker Gate 6** | `Deferred Platform` | Packaging exclusion recipes (`verification/ci/production-independence-smoke.yml`, `production-exclude.txt`) exist, but full Linux runtime & Docker CI execution remain deferred outside native Windows `x64`. |

---

## 3. Architecture Overview & Core Systems

UAOS composes runtime containers strictly by execution role (`UaosRuntimeFactory`), isolating inspection roles (`dev_submitter`, `audit`) from orchestration and runner credentials (`cli`, `runner`):

```mermaid
flowchart TB
    CLI["bin/agent-os (CliKernel) / Artisan Dev Console"] --> Factory["UaosRuntimeFactory (64-bit & Role Isolation)"]
    Factory -->|cli / runner| Orchestrator["Orchestrator"]
    Factory -->|audit| ReadOnlyAudit["TaskRunRepository + AuditChainVerifier"]
    Factory -->|dev_submitter| BridgeClient["RunnerBridgeClient (M2M HMAC Pipe)"]

    Orchestrator --> Planner["TaskExecutionPlanner (TaskClassifier + SkillEngine + ResearchOrchestrator)"]
    Orchestrator --> Driver["VerifiedPipelineDriver (StageOutcomeMapper)"]

    Driver --> Gates03["GateCoordinator: Gates 0-3 (RDEI, Spec, 150-Line Gov, SoD)"]
    Driver -. "Stage 10+ / mutating / signed" .-> Gate4["Gate 4 (Ed25519 + PersistentNonceStore + Anchor)"]
    Driver -. "Optional if llm configured" .-> AgentExec["AgentExecutor -> HttpLlmProvider"]
    Driver --> Verify["VerificationRunner (CommandPolicyValidator + ProcessRunner)"]
    Driver -. "Stage 10+ / mutating" .-> Gate5["Gate 5 Closure (Checklist + WORM + Dept-M SoD)"]
    Driver --> Outbox["OutboxResultRecorder -> SQLite WAL v2 + JSONL Audit Chain"]

    AgentExec --> ToolGW["ToolGateway (PathValidator + PreWriteContentGuard + Win32FsGuard)"]
    MCP["McpServer (STDIO) / GovernedMcpProxy"] --> ToolGW
```

<details open>
<summary><strong>Core Systems &amp; Responsibilities (10 Subsystems)</strong></summary>

| Subsystem | Namespace / Module | Core Responsibility |
| :--- | :--- | :--- |
| **Runtime Bootstrap & DI** | `UniversalAgentOS\Runtime\Bootstrap` | `UaosRuntimeFactory`, `UaosRuntimeContainer`, `RuntimeRoleMode`, and registrars (`PersistenceRegistrar`, `SecurityRegistrar`, `GovernanceRegistrar`, `ResearchRegistrar`, `ExecutionRegistrar`) forbid `SigningKeyProvider` bindings inside runtime containers. |
| **Orchestration State Machine** | `UniversalAgentOS\Runtime` | `Orchestrator`, `TaskExecutionPlanner`, `VerifiedPipelineDriver`, `StageOutcomeMapper`, `RunStateRepository`, `HandoffCoordinator` drive legal transitions from `INIT` to `CLOSED_VERIFIED`, `AWAITING_GATE4`, `BLOCKED`, `CANCELLED`, or `HARD_LOCK`. |
| **Governance & Policy PDPs** | `UniversalAgentOS\Governance` | `GateCoordinator`, `Gate0Evaluator`–`Gate5ClosureEvaluator`, `AuthorityPolicyValidator` (default-deny), and `SodPolicyValidator` / `TaskActorLedger`. |
| **Validation & Static Governance** | `UniversalAgentOS\Validation` | `SpecificationChecker`, `GovernanceRuleChecker`, `PhysicalLineCounter`, `BladeExecutableExtractor`, `GovernanceTierClassifier`, `SizeExceptionVerifier`, `ProductionCouplingScanner`. |
| **Verification Engine** | `UniversalAgentOS\Verification` | `VerificationRunner`, `CategoryCommandResolver`, `VerificationOutputParser`, `VerificationRunRepository` enforce zero-skip execution and output metric parsing. |
| **RDEI Research Intelligence** | `UniversalAgentOS\Research` | `ResearchOrchestrator`, `ResearchDepthSelector`, `Gate0ClearanceVerifier`, `ResearchDossierRepository`, `SQLiteKnowledgeStore`, `TrustIntelligenceEngine`, `ConflictResolver`, SSRF-pinned `SecureHttpClient`. |
| **Security & Sandboxing** | `UniversalAgentOS\Security` | `PathValidator`, `PathPolicyClassifier`, `CommandPolicyValidator`, `ExecutableIntegrityVerifier`, `ProcessRunner`, `Gate4Verifier`, `PinnedEd25519KeyProvider`, `PersistentNonceStore`, `ToctouCommitGuard`, `PreWriteContentGuard`, `Win32FsGuard`, `EnvironmentSecurityInspector`. |
| **Persistence & Tamper-Evident Audit** | `UniversalAgentOS\Persistence`, `Audit` | `SqliteSchemaManager` (WAL v2), `SqliteTaskRunRepository`, `JsonlAuditLogWriter`, `AuditChainVerifier`, `AuditOutboxDispatcher`, `ResultAuditReconciler`, `AuditAnchorServer`, `AuditTrustAnchorClient`, `WormReplicationShipper`. |
| **CLI, MCP & Bridges** | `UniversalAgentOS\Runtime\Cli`, `Mcp`, `Runtime\Bridge` | `CliKernel`, pure-PHP handlers, `McpServer`, `McpClient`, `GovernedMcpProxy`, `StreamableHttpTransport`, `RunnerBridgeServer` / `RunnerBridgeClient`. |
| **Discovery, Adapters & Optional LLM** | `Discovery`, `Adapters`, `Llm`, `Laravel`, `Provisioning` | `ProjectDiscoveryEngine`, `AdapterRegistry` (7 IDE/CLI adapters), `HttpLlmProvider`, `LlmCredentialLoader`, dev-only `UniversalAgentOSServiceProvider`, `HostProvisioner` / `HostDeprovisioner`. |

</details>

---

## 4. Agent Organization & Shared Skills Registry

Agent definitions (`resources/agents/`) and canonical skills (`resources/skills/`) are indexed deterministically with SHA-256 integrity digests inside `resources/registry/`.

<details open>
<summary><strong>14 Functional Departments (112 Registered Agents)</strong></summary>

Verified directly from [`resources/registry/department-registry.json`](resources/registry/department-registry.json) (`total_departments: 14`, `112` total agents in `agent-registry.json`):

| Code | Department Name | Folder (`resources/agents/`) | Tier | Agents |
| :--- | :--- | :--- | :---: | :---: |
| `DEPT-A` | Engineering Leadership & Governance | `A_leadership_governance` | 1 | 8 |
| `DEPT-B` | Project Discovery & Requirements Engineering | `B_project_discovery` | 3 | 7 |
| `DEPT-C` | Software Architecture & Design | `C_architecture_design` | 2 | 8 |
| `DEPT-D` | Laravel & PHP Engineering | `D_laravel_php_engineering` | 3 | 12 |
| `DEPT-E` | Database & Data Engineering | `E_database_engineering` | 3 | 8 |
| `DEPT-F` | Security, Cryptography & Compliance | `F_security_cryptography` | 2 | 12 |
| `DEPT-G` | UI/UX, Design Systems & Usability | `G_ui_ux_design` | 3 | 8 |
| `DEPT-H` | Frontend Engineering | `H_frontend_engineering` | 3 | 8 |
| `DEPT-I` | API & Integrations | `I_api_integrations` | 3 | 6 |
| `DEPT-J` | Quality Assurance & Testing | `J_qa_testing` | 3 | 8 |
| `DEPT-K` | Performance, Scalability & Reliability | `K_performance_scalability` | 2 | 6 |
| `DEPT-L` | DevOps, Infrastructure & Release | `L_devops_infrastructure` | 3 | 7 |
| `DEPT-M` | Independent Review & Technical Audit | `M_independent_audit` | 2 | 8 |
| `DEPT-N` | Technical Documentation, Knowledge & Closure | `N_documentation_closure` | 3 | 6 |

</details>

<details open>
<summary><strong>23 Shared Canonical Skills</strong></summary>

Verified from [`resources/registry/skill-registry.json`](resources/registry/skill-registry.json) (`total_skills: 23`, loaded and digest-verified by `SkillEngine` / `SkillDigestVerifier`):

| Domain | Registered Skill IDs |
| :--- | :--- |
| **Core PHP & Laravel** | `SKILL-ARCH-001`, `SKILL-DESIGN-001`, `SKILL-LARAVEL-001`, `SKILL-PHP-001`, `SKILL-DB-001`, `SKILL-QUEUE-001` |
| **Security & Multi-Tenancy** | `SKILL-CRYP-001`, `SKILL-SEC-001`, `SKILL-TENANT-001`, `SKILL-ERR-001` |
| **UI, Frontend & Accessibility** | `SKILL-A11Y-001`, `SKILL-UIUX-001`, `SKILL-FILA-001`, `SKILL-REACT-001`, `SKILL-VUE-001` |
| **API, Performance & Verification** | `SKILL-API-001`, `SKILL-PERF-001`, `SKILL-REVIEW-001`, `SKILL-TEST-001` |
| **Governance, DevOps & Documentation** | `SKILL-DOC-001`, `SKILL-DEVOPS-001`, `SKILL-GIT-001`, `SKILL-VER-001` |

</details>

---

## 5. Governance, Lifecycle Stages & Execution Gates

UAOS models engineering work across **14 workflow specifications** (`resources/workflows/01-discovery-and-analysis.md` through `14-system-closure.md`) enforced by deterministic gates and state transitions (`StageOutcomeMapper`).

### 14 Lifecycle Workflow Stages

| Stage Range | Lifecycle Phases (`resources/workflows/`) | Governing Controls |
| :---: | :--- | :--- |
| **1 – 4** | Discovery & Analysis, Architecture & Design, Specification Engineering, Specification Review | RDEI Depth (`L0–L4`), **Gate 0** research clearance, **Gate 1** `SpecificationChecker` + `RVAL-001` SoD |
| **5 – 8** | Atomic Task Engineering, Atomic Task Review, Implementation Planning, Implementation Plan Review | **Gate 2** 150-line physical governance (`GovernanceRuleChecker` + `STD-001`), **Gate 3** plan review + `ARCH-001` SoD |
| **9** | Implementation Authorization | Non-mutating verification path (Stage `1–9` operational without LLM or `trust_anchor`) OR explicit authorization gate escalation (`--mutating`, `--requires-gate4`) |
| **10 – 14** | Code Implementation, Testing & Verification, Independent Technical Audit, Acceptance Verification, System Closure | Mandatory **Gate 4** offline Ed25519 signature + trust anchor + nonces, zero-skip `VerificationRunner`, **Gate 5** closure (`AUD-008` SoD + remote WORM) |

### Ordered Gate Pipeline (`Gate 0` through `Gate 5`)

```mermaid
flowchart LR
    Init["INIT"] --> G0["Gate 0\nContext + RDEI Clearance\n(+ Anchor if bound)"]
    G0 --> G1["Gate 1\nSpecificationChecker\n+ RVAL-001 SoD"]
    G1 --> G2["Gate 2\n150-Line & Decoupling\n+ STD-001 SoD"]
    G2 --> G3["Gate 3\nPlan Readiness\n+ ARCH-001 SoD"]
    G3 --> Decision{"Stage >= 10 OR\nmutating / gate4 / gate5?"}
    Decision -- "No (Stage 1-9 Non-Mutating)" --> ExecOpt["Optional AgentExecutor\n(Skipped if No LLM)"]
    ExecOpt --> Ver19["VerificationRunner\n(SYNTAX_CHECK or --verify)"]
    Ver19 --> OutboxLocal["OutboxResultRecorder\n(SQLite + JSONL Chain)"]
    OutboxLocal --> Closed["CLOSED_VERIFIED"]

    Decision -- "Yes" --> TokCheck{"Valid Ed25519 Token\n+ Trust Anchor?"}
    TokCheck -- "Token Missing" --> Pause["AWAITING_GATE4 (exit 3)"]
    TokCheck -- "Invalid / No Anchor" --> Halt["BLOCKED / HARD_LOCK (exit 2)"]
    TokCheck -- "Verified (Gate 4)" --> ExecMut["Execution + Commands"]
    ExecMut --> VerFull["Full Zero-Skip VerificationRunner"]
    VerFull --> Gate5["Gate 5 Closure\nChecklist + Gov + WORM + AUD-008"]
    Gate5 --> OutboxRemote["OutboxResultRecorder + Anchor Receipt"]
    OutboxRemote --> Closed
```

- **Quality-First Rules:** Trivial `L0` prompts bypass heavy research cleanly at Gate 0, whereas `L1–L4` architectural or implementation tasks fail closed unless backed by an eligible, fresh, SHA-256 sealed `ResearchDossier`.
- **Four-Tier 150-Line Governance ([FILE-SIZE-GOVERNANCE.md](resources/governance/FILE-SIZE-GOVERNANCE.md)):** Every executable source/test/script file is governed at `<= 150` physical lines unless exempted via a schema-verified, offline-signed record in `resources/governance/file-size-exceptions.json`.

---

## 6. Security Architecture & Auditability

UAOS implements defense-in-depth across file access, command execution, network retrieval, credentials, IPC, and audit logging:

> [!CAUTION]
> Any audit digest mismatch, un-audited terminal state, missing Gate 4 approval token on Stage `10+` / mutating operations, or unauthorized shell invocation fails closed and transitions execution to terminal `HARD_LOCK` or `BLOCKED`.

- **Tiered Path Confinement (`PathValidator` & `PathPolicyClassifier`):**
  - `ABSOLUTE_DENY`: `.agent-os/.secrets`, `.agent-os/state`, `.agent-os/audit`, `.agent-os/governance`, `.agent-os/research`, `.git`, `vendor`, `node_modules`, `composer.lock`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `bun.lockb`.
  - `GATE4_FILE_SENSITIVE`: `.agent-os/config.json`, `.agent-os/config/*`, `.agent-os/project-profile.json`, `composer.json`, `routes/console.php`, `bootstrap/providers.php`, `config/*`, `database/migrations/*`, `app/Http/Middleware/*`.
  - `WORKSPACE_WRITABLE`: Remaining workspace files verified via canonical path normalization and Windows safety guards (`Win32PathSafetyGuard`).
- **Pre-Write & TOCTOU Protection (`PreWriteContentGuard`, `ToctouCommitGuard`, `Win32FsGuard`):** Rejects writes containing private keys, credentials, or placeholder stubs (`// TODO`), and re-verifies file identities on Windows via `uaos-fs-guard.exe` S1–S4 atomic checks prior to swaps.
- **Non-Shell Allowlisted Command Runner (`CommandPolicyValidator`, `ExecutableIntegrityVerifier`, `ProcessRunner`):** Blocks shells (`cmd`, `powershell`, `bash`, `node`, `python`, `curl`, etc.), pins binary paths and SHA-256 digests (`php.exe`, `composer.phar` on Windows, `git`), strips host environment secrets with explicit `COMPOSER_HOME` isolation for `composer`, and enforces Job-Object timeouts via `uaos-proc-launch.exe`.
- **SSRF Defense (`SecureHttpClient`, `SsrfIpPinningGuard`):** Pins DNS resolution results, blocks loopback, link-local (`169.254.169.254`), and private RFC 1918 ranges by default, enforces header/body byte caps, and limits redirect hops.
- **Offline Ed25519 Gate 4 & Replay Immunity (`Gate4Verifier`, `PinnedEd25519KeyProvider`, `PersistentNonceStore`):** Verifies detached Ed25519 signatures against `.agent-os/.secrets/public/trusted-keys.json` using canonical JSON (`CanonicalJsonCodec`) and consumes 128-bit nonces atomically in SQLite WAL. No private signing keys exist inside `UaosRuntimeContainer`.
- **Tamper-Evident Audit & Crash Recovery (`JsonlAuditLogWriter`, `AuditChainVerifier`, `OutboxResultRecorder`, `AuditOutboxDispatcher`, `ResultAuditReconciler`):** Binds terminal execution results in a single SQLite transaction alongside an outbox entry dispatched to SHA-256 hash-chained `.jsonl` logs under `.agent-os/audit/runs/`. Any digest mismatch or un-audited terminal state transitions to terminal `HARD_LOCK`.

---

## 7. CLI Capabilities & Binaries

Composer installs **6 CLI executables** declared in [`composer.json`](composer.json):

| Binary (`vendor/bin/` or `bin/`) | Role / Purpose |
| :--- | :--- |
| `bin/agent-os` | Main pure-PHP CLI dispatcher (`CliKernel`), zero Illuminate dependencies |
| `bin/agent-os-anchor` | Windows Named-Pipe Audit Trust Anchor daemon (`--serve` / `--worker`, `uaos-win32-pipe.exe`) |
| `bin/agent-os-runner` | Privileged Windows Named-Pipe Runner Bridge worker executing orchestrator frames (`M2mHmacKeyProvider`) |
| `bin/uaos-host-provision` | Windows host ProgramData / service topology planner & provisioner (`--root=`, optional `--apply`) |
| `bin/uaos-host-deprovision` | Windows host deprovisioning utility (`--root=`) |
| `bin/uaos-phase1-close` | External Human Checkpoint Stage 13 closure tool (`--dossier=`, `--human-signature=`, `--root=`) |

### `bin/agent-os` Subcommands

Verified directly from [`CliKernel.php`](src/Runtime/Cli/CliKernel.php) and `src/Runtime/Cli/Handlers/*`:

| Command | Supported Options / Arguments | Exit Codes | Behavior |
| :--- | :--- | :---: | :--- |
| `init` | `--root=` | `0`, `1` | Scaffolds `.agent-os/` workspace directories, `.gitignore`, and default `config.json`. |
| `profile:discover` | `--root=` | `0`, `1` | Safely scans `composer.json` & project structure without reading `.env` secrets; writes `.agent-os/project-profile.json`. |
| `profile:review` | `--root=` | `0`, `1` | Outputs the generated `.agent-os/project-profile.json` or warns if uninitialized. |
| `research:reindex` | `--root=`, `--run=` | `0`, `1` | Re-verifies sealed research dossiers and rebuilds the SQLite knowledge index (`uaos.sqlite`). |
| `doctor` | `--root=`, `--role=` (`cli\|runner\|audit`), `--json` | `0`, `1` | Runs platform, PHP extension, Win32 binary, storage/key integrity, ACL, and dev-only isolation diagnostics. |
| `audit:verify` | `<runId>` or `--run=`, `--anchor-receipt=`, `--root=` | `0`, `1` | Verifies `.jsonl` SHA-256 hash chain continuity and optional Ed25519 checkpoint receipt. |
| `gate4:verify` | `<token>` or `--token=`, `--task=`, `--operation=`, `--stage=`, `--root=` | `0`, `1` | Cryptographically validates an Ed25519 Gate 4 clearance token against project, task, stage, and nonce store. |
| `run` | `--task=`, `--prompt=`, `--agent=`, `--stage=`, `--run=`, `--verify=`, `--mutating`, `--requires-gate4`, `--requires-gate5`, `--gate4-token=`, `--root=` | `0` (verified), `1` (error), `2` (blocked/locked), `3` (awaiting Gate 4) | Executes governed lifecycle workflows via `Orchestrator`. |
| `mcp:serve` | `--root=` | `0`, `1` | Launches the governed JSON-RPC 2.0 MCP server on `stdin`/`stdout`. |
| `--version` / `-v` | — | `0` | Displays `Universal Agent Operating System (UAOS) v2.0.0` (CLI constant). |

---

## 8. MCP STDIO & Protocol Integration

UAOS implements both an **MCP Server** (`src/Mcp/McpServer.php`) and a governed **MCP Client / Proxy** (`src/Mcp/McpClient.php`, `src/Mcp/GovernedMcpProxy.php`, `src/Mcp/StreamableHttpTransport.php`):

- **STDIO Server (`bin/agent-os mcp:serve --root=<project>`):** Speaks line-delimited JSON-RPC 2.0 (`initialize`, `tools/list`, `tools/call`) with zero LLM dependencies and exposes `uaos_read_file` and `uaos_write_file` routed strictly through `AuthorityPolicyValidator` and `ToolGateway` (`PathValidator`, `PreWriteContentGuard`, `Gate4Verifier`).
- **Streamable HTTP Client & Transport (`StreamableHttpTransport`):** Validates remote HTTPS/allowlisted endpoints with `SecureHttpClient` SSRF IP-pinning, bounded SSE header/body collectors (`HttpTransportStreamReader`), and fail-closed `GovernedMcpProxy` permission & secret scanning before dispatch.

**Example STDIO Session (`mcp:serve`):**

```json
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}
{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"uaos_read_file","arguments":{"agent_id":"ORCH-001","path":"composer.json"}}}
```

---

## 9. No-LLM Operating Mode & Optional Future LLM Integration

> [!TIP]
> You do **not** need OpenAI, Anthropic, Gemini, or any API key to operate UAOS. All core governance, diagnostics, research verification, audit verification, STDIO MCP serving, and non-mutating Stage `1–9` runs work natively out of the box.

### No-LLM Operating Mode (Default, Active Out of the Box)

When no `llm` section exists in `.agent-os/config.json` and no `llm_endpoint` option is passed to `UaosRuntimeFactory`:

- **Zero LLM Classes Instantiated:** `LlmProviderInterface`, `AgentExecutorInterface`, and `LlmEndpointConfig` are **not** registered in `UaosRuntimeContainer` (`$container->has(LlmProviderInterface::class) === false`).
- **Operational Workflows:** Workspace initialization, stack profiling, diagnostics (`doctor`), research dossier indexing (`research:reindex`), audit verification (`audit:verify`), Gate 4 signature checks (`gate4:verify`), STDIO MCP file access (`mcp:serve`), and non-mutating Stage `1–9` orchestrated runs (`bin/agent-os run`) execute end-to-end with real `VerificationRunner` checks and hash-chained SQLite/JSONL audit records without an API key or external AI service.

### Optional Future LLM Extensibility (Configuration-Driven)

UAOS retains full modularity to enable multi-turn model reasoning (`AgentExecutor` -> `HttpLlmProvider`) later with zero core code changes:

- **Supported Driver Adapters (`src/Llm/Adapters/`):**
  - `OpenAiCompatibleAdapter` (`openai` — Bearer authorization header)
  - `AnthropicAdapter` (`anthropic` — `x-api-key` + `anthropic-version`)
  - `GeminiAdapter` (`gemini` — `x-goog-api-key` header; API keys never placed in query URLs)
- **Strict Out-of-Workspace Key Storage (`LlmCredentialLoader`):** Credentials must reside strictly outside the workspace in `ProgramData` (`<ProgramDataBaseDir>/<project_hash>/secrets/runner/llm.key`). Attempting to load keys from `.agent-os/` or `.env*`, or from `dev_submitter` / web roles, throws `LlmConfigurationException`.
- **Enabling Later via `.agent-os/config.json` (Optional — Not Active by Default):**
  ```json
  {
    "llm": {
      "driver": "openai",
      "endpoint_url": "https://api.example.invalid/v1/chat/completions",
      "allowed_models": {
        "model-id": {
          "context_window": 128000,
          "input_cost_per_million_microusd": 150000,
          "output_cost_per_million_microusd": 600000
        }
      },
      "request_timeout_ms": 60000,
      "max_retries": 3
    }
  }
  ```
  When configured, `ResearchRegistrar` wires `SecureHttpClient`, `LlmCredentialLoader`, and `HttpLlmProvider`, and `ExecutionRegistrar` binds `AgentExecutor`, subject to `LlmUsageBudgetGuard` and pre-model `AuthorityPolicyValidator` checks.

---

## 10. Platform Requirements, Windows Helpers & Laravel Compatibility

### PHP & Extension Requirements (`composer.json`)

- **PHP:** `>= 8.2.0` (`64-bit` x64 enforced at boot by `UaosRuntimeFactory` & `PlatformGuard`; `8.2` & `8.3` verified in CI matrix)
- **Required Extensions:** `ext-json`, `ext-hash`, `ext-mbstring`, `ext-sodium`, `ext-pdo_sqlite`, `ext-intl`, `ext-curl`
- **Primary Validated OS:** Windows `x64` (`windows-latest` / native Laragon PHP)
- **Deferred Platform Support:** Clean-room Linux & Docker Gate 6 container testing (`verification/ci/production-independence-smoke.yml`) are deferred and not claimed complete.

> [!NOTE]
> Full Linux runtime daemons and Docker Gate 6 container execution remain deferred outside native Windows `x64`; packaging exclusion recipes (`verification/ci/production-independence-smoke.yml`, `production-exclude.txt`) are maintained alongside Windows CI verification.

### Windows Native Runtime Helpers (`bin/win32/` & `scripts/win32/`)

| Executable | Source (`scripts/win32/`) | Purpose |
| :--- | :--- | :--- |
| `bin/win32/uaos-proc-launch.exe` | `proc-launch/*.cs` | Restricted-token Win32 `CreateProcess` launcher with Job-Object hard timeouts (zero `cmd.exe` shell) |
| `bin/win32/uaos-fs-guard.exe` | `fs-guard/*.cs` | NTFS atomic S1–S4 TOCTOU file identity inspection & replacement |
| `bin/win32/uaos-win32-pipe.exe` | `pipe/*.cs` | Named Pipe IPC host enforcing Windows caller SID allowlists |

### Laravel Integration Compatibility (Strictly Dev-Only)

- **Composer Constraint:** `laravel/framework` is declared strictly in `"suggest"` (`^11.0 || ^12.0 || ^13.0`) with `"conflict": { "laravel/framework": "<11.0 || >=14.0" }`. UAOS runs cleanly **without** Laravel installed.
- **Zero Production Runtime Coupling:**
  - `UniversalAgentOSServiceProvider` registers no bindings or commands during HTTP requests or when `app()->isProduction()` / `app()->environment('production')` is true (`DevConsoleRegistrar`).
  - Artisan wrappers in `src/Laravel/Commands/` (`agent-os:init`, `agent-os:profile:discover`, `agent-os:run`, `agent-os:gate4:verify`, `agent-os:doctor`, `agent-os:audit:verify`, `agent-os:research:reindex`) delegate directly to pure-PHP handlers via `BaseArtisanCommand`.
  - Release deployment exclusions (`.gitattributes` and [`resources/deploy/production-exclude.txt`](resources/deploy/production-exclude.txt)) ensure `.agent-os/`, `.agents/`, `AGENTS.md`, `CLAUDE.md`, `*.sqlite*`, and `bin/win32/*.exe` are omitted from host production artifacts.
- **Built-In IDE / Platform Adapters (`AdapterRegistry`):** `cli`, `antigravity`, `cursor`, `windsurf`, `vscode`, `cline`, `jetbrains`.

---

## 11. Installation, Configuration & Quick Start

### Standalone UAOS Workspace / CLI Installation

```powershell
git clone https://github.com/astrova-eg/astrova-uaos.git
cd astrova-uaos
composer install --no-interaction
php bin/agent-os doctor --json
```

### Integrating into a Laravel Application (Dev Dependency Only)

```powershell
composer require --dev universal-agent-os/agent-os:^3.0
vendor/bin/agent-os init
vendor/bin/agent-os profile:discover
vendor/bin/agent-os doctor
```

On production builds, always install without dev dependencies:

```powershell
composer install --no-dev --no-interaction --optimize-autoloader
```

<details open>
<summary><strong>Generated <code>.agent-os/</code> Project Workspace Layout</strong></summary>

Running `php bin/agent-os init` initializes `.agent-os/` inside the target project root with a default `.gitignore` isolating mutable state and `.secrets/`:

```text
.agent-os/
├── .gitignore                 # Ignores state/, .secrets/, *.tmp
├── .secrets/                  # Public verification keys (never private runtime signing keys)
├── authorizations/            # Out-of-band human clearance artifacts
├── config/ & config.json      # Non-secret project orchestration & security configuration
├── evidence/                  # Session evidence logs
├── governance/                # Host governance manifests & exception records
├── reports/                   # Verification & execution reports
├── skills/                    # Workspace skill overrides (when applicable)
├── state/                     # SQLite WAL v2 database (uaos.sqlite), nonces & session locks
└── project-profile.json       # Auto-discovered stack metadata
```

</details>

---

## 12. Common Operational Workflows

```powershell
# 1. Initialize workspace and profile stack (No LLM needed)
php bin/agent-os init --root=C:\path\to\project
php bin/agent-os profile:discover --root=C:\path\to\project
php bin/agent-os profile:review --root=C:\path\to\project

# 2. Run environment, key, ACL, and isolation diagnostics
php bin/agent-os doctor --role=cli --json --root=C:\path\to\project

# 3. Execute a non-mutating Stage 1-9 governed run without an LLM
php bin/agent-os run --task=DIAG-01 --prompt="Fix typo in docblock" --stage=1 --run=RUN-DIAG-01 --root=C:\path\to\project

# 4. Run explicit verification categories through VerificationRunner
php bin/agent-os run --task=VER-09 --prompt="Fix typo in docblock" --stage=9 --verify=syntax,governance --run=RUN-VER-09 --root=C:\path\to\project

# 5. Stage 10+ or mutating operations enforce Gate 4 (returns exit code 3 AWAITING_GATE4 when unsigned)
php bin/agent-os run --task=REL-10 --prompt="Fix typo in README" --stage=10 --root=C:\path\to\project
php bin/agent-os run --task=MUT-02 --prompt="Fix typo in README" --stage=2 --mutating --root=C:\path\to\project

# 6. Verify tamper-evident audit chain & Ed25519 Gate 4 tokens
php bin/agent-os audit:verify RUN-DIAG-01 --root=C:\path\to\project
php bin/agent-os gate4:verify "<token-json>" --task=REL-10 --stage=10 --root=C:\path\to\project

# 7. Start STDIO MCP server
php bin/agent-os mcp:serve --root=C:\path\to\project

# 8. Rebuild SQLite knowledge index from sealed research dossiers
php bin/agent-os research:reindex --root=C:\path\to\project
```

---

## 13. Verification and Quality Assurance

UAOS ships a comprehensive automated test harness covering unit, integration, security/adversarial, MCP, adapter parity, outbox crash recovery, SSRF, TOCTOU, and end-to-end CLI/runtime checks:

```powershell
composer validate --strict --no-interaction
php tests/run-all-tests.php
```

**Verified Test Run Metrics (`v3.0.0` baseline & GitHub Actions CI):**
- **Test Runner (Local Baseline):** `php tests/run-all-tests.php` — **`5,678 / 5,678` assertions passed (`0` failed, `0` skipped)**
- **Zero-Skip Policy (`VerificationOutputParser`):** Rejects skipped/incomplete checks (`SKIPPED_CHECKS_FORBIDDEN`) and zero-assertion suite outputs (`ZERO_ASSERTIONS_REJECTED`) on behavioral/security suites.
- **Line Ceiling Check (`src/`, `bin/`, `verification/`):** `OVER_150_ALL=0` (every executable PHP file adheres to `<= 150` physical lines).
- **CI Workflow ([`.github/workflows/tests.yml`](.github/workflows/tests.yml)):** Active and passing on `windows-latest` (`PHP 8.2`, `PHP 8.3`) with isolated runner temp/ACL hardening and real `laravel/framework` fixture validation (`5,677 / 5,677` CI assertions passed), covering strict Composer validation, PHP lint, 150-line check, full test suite, and `.gitattributes` release archive hygiene verification.

---

## 14. Project Directory Structure

<details open>
<summary><strong>Repository Tree (<code>astrova-uaos/</code>)</strong></summary>

```text
astrova-uaos/
├── bin/                        # Pure-PHP CLI executables & bin/win32/*.exe native Windows helpers
├── docs/                       # 18-domain structured documentation tree (docs/README.md, docs/DOCUMENTATION-INDEX.md)
├── resources/
│   ├── agents/                 # 112 specialized agent definitions across 14 department folders
│   ├── baselines/              # Host baseline manifest contract
│   ├── departments/            # 14 institutional department charters
│   ├── deploy/                 # Production exclusion fragments (production-exclude.txt)
│   ├── governance/             # Constitutional policies, 150-line ceiling spec & signed exceptions schema
│   ├── registry/               # JSON indexes & SHA-256 checksums for agents, departments, skills, authority & SoD
│   ├── schemas/                # JSON schemas (agent spec, audit report, project profile)
│   ├── skills/                 # 23 canonical versioned engineering standards
│   ├── templates/              # Gate certificates (1-5), ADRs, closure templates
│   └── workflows/              # 14 lifecycle stage definitions + escalation matrix
├── scripts/win32/              # C# source code for Win32 helpers (fs-guard, pipe, proc-launch)
├── src/                        # PSR-4 library source (UniversalAgentOS\*)
│   ├── Adapters/               # CLI, Antigravity, Cursor, Windsurf, VS Code, Cline, JetBrains + Outbox/Gate4
│   ├── Audit/                  # JSONL hash chains, AuditChainVerifier, Outbox dispatcher, Anchor/WORM
│   ├── Contracts/              # Core interfaces & role/security boundaries
│   ├── Diagnostics/            # ProductionCouplingScanner
│   ├── Discovery/              # Safe heuristic ProjectDiscoveryEngine & detectors
│   ├── DTO/                    # Readonly immutable value objects & enums
│   ├── Exceptions/             # Fail-closed domain exceptions
│   ├── Governance/             # Authority/SoD PDPs, Gate0-Gate5 evaluators & Phase1 closure
│   ├── Laravel/                # Strictly dev-only ServiceProvider & thin Artisan adapters
│   ├── Llm/                    # Optional HttpLlmProvider, ProgramData key loader & OpenAI/Anthropic/Gemini adapters
│   ├── Mcp/                    # Governed STDIO & Streamable HTTP MCP server/client/proxy
│   ├── Persistence/            # SQLite WAL Schema v2 manager, repository & backup
│   ├── Provisioning/           # Host provisioner & deprovisioner
│   ├── Research/               # RDEI intelligence engines, dossier sealing & SSRF-pinned HTTP retrieval
│   ├── Runtime/                # UaosRuntimeFactory, Orchestrator, CliKernel, Execution, Handoff, Bridge
│   ├── Security/               # PathValidator, CommandPolicyValidator, Gate4Verifier, PreWrite, Win32FsGuard, Doctor
│   ├── Validation/             # GovernanceRuleChecker, PhysicalLineCounter, SpecificationChecker
│   └── Verification/           # VerificationRunner, CategoryCommandResolver, VerificationOutputParser
├── tests/                      # Unit, Integration, Security, Adapters, MCP & Feature suites (tests/run-all-tests.php)
└── verification/               # Clean-room probes, streaming/MCP fixtures & Linux gate recipe
```

</details>

### Detailed Documentation Links

- [Master Documentation Index](docs/DOCUMENTATION-INDEX.md) & [Documentation Portal](docs/README.md)
- [Architecture Overview](docs/02-architecture/architecture-overview.md) & [Core Systems Catalog](docs/03-core-systems/system-catalog.md)
- [Security Overview](docs/08-security/security-overview.md) & [File Size Governance](resources/governance/FILE-SIZE-GOVERNANCE.md)
- [Canonical Changelog](docs/12-release-management/changelog.md) & [Versioning Policy](docs/12-release-management/versioning-policy.md)

---

## 15. Development Guidelines, Contributions & Security

- **Contributions:** Review [CONTRIBUTING.md](CONTRIBUTING.md) and abide by the [Code of Conduct](CODE_OF_CONDUCT.md). All PRs must follow Conventional Commits, preserve the 150-line rule, keep `.agent-os/` artifacts uncommitted, and pass `php tests/run-all-tests.php` + `.github/pull_request_template.md`.
- **Security Vulnerabilities:** Do **not** disclose vulnerabilities publicly. Report privately via [GitHub Security Advisories](https://github.com/astrova-eg/astrova-uaos/security/advisories/new) or the private Astrova contacts in [SECURITY.md](SECURITY.md).

---

## 16. Roadmap, Versioning & Release Policy

UAOS strictly follows **Semantic Versioning 2.0.0** ([`resources/governance/VERSIONING-POLICY.md`](resources/governance/VERSIONING-POLICY.md), [`docs/12-release-management/versioning-policy.md`](docs/12-release-management/versioning-policy.md)). Git release tags are the authoritative package version (`composer.json` omits a root `version` key per Composer/Packagist convention).

- **Current Target Release (`v3.0.0`):** Completes all 36 Phase 1 remediation tasks across 8 waves, introduces No-LLM operational readiness, scopes Stage `1–9` vs Stage `10+`/mutating Gate 4–5 controls, enforces `ext-sodium`/`ext-pdo_sqlite`/`ext-intl`/`ext-curl`, removes legacy `LocalTestMcpServer` & runtime `class_alias` polyfills, and includes [`docs/12-release-management/changelog.md`](docs/12-release-management/changelog.md#L7).
- **Preserved Historical Baseline (`v2.0.0`):** Retains historical tag `v2.0.0` and `[2.0.0]` changelog entry untouched.
- **Planned / Future Extensibility:**
  - Enabling live LLM inference on top of `HttpLlmProvider` / `AgentExecutor` through configuration + `ProgramData` `llm.key`
  - Completing clean-room Linux and Docker Gate 6 CI validation and cross-platform non-Windows daemon runners

---

## 17. License & Official Astrova Contact

- **License:** Released under the [MIT License](LICENSE).
- **Publisher:** **Astrova**
- **Website:** [https://www.astrova.online](https://www.astrova.online)
- **Developer & Security Email:** [dev@astrova.online](mailto:dev@astrova.online)
- **WhatsApp:** [+20 106 735 7431](https://wa.me/201067357431)

---

<div align="center">
  <sub>Built &amp; governed with deterministic engineering discipline by <a href="https://www.astrova.online"><strong>Astrova</strong></a> &nbsp;•&nbsp; Universal Agent Operating System (UAOS) &nbsp;•&nbsp; MIT License</sub>
</div>
