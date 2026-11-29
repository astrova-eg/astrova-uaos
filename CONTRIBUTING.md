# Contributing to Universal Agent Operating System (UAOS)

Thank you for contributing to **UAOS**, maintained by **Astrova** (`https://www.astrova.online`). All contributions must preserve UAOS's architectural isolation, security boundaries, and deterministic verification guarantees.

---

## Code of Conduct

This repository follows the [Code of Conduct](CODE_OF_CONDUCT.md). Report violations privately to [dev@astrova.online](mailto:dev@astrova.online).

---

## Non-Negotiable Engineering Standards

Every contribution is verified against UAOS's core governance and security rules:

1. **Path Confinement (`PathValidator` / `PathPolicyClassifier`):** Tooling and runtime file access remain confined within the target project root under `ABSOLUTE_DENY > GATE4_FILE_SENSITIVE > WORKSPACE_WRITABLE` precedence. `.agent-os/.secrets/`, `.agent-os/state/`, `.agent-os/audit/`, `.git/`, `vendor/`, `node_modules/`, and lockfiles are denied unconditionally.
2. **Laravel Dev-Only & Host Immutability:** UAOS must stay strictly in Composer `require-dev` (`UniversalAgentOSServiceProvider` activates only for non-production console runs via `DevConsoleRegistrar`). Never mutate host `vendor/` or create production-runtime coupling.
3. **Allowlisted Non-Shell Execution:** `CommandPolicyValidator` and `ProcessRunner` forbid shell interpolation (`cmd`, `powershell`, `bash`, `curl`, etc.) and pin trusted executable SHA-256 checksums before spawn.
4. **Zero Placeholders & Strict 150-Line Ceiling:** Files across `src/`, `bin/`, and `verification/` must not exceed **150 physical lines** (`PhysicalLineCounter` / `GovernanceRuleChecker`) unless covered by a valid Ed25519-signed entry in `resources/governance/file-size-exceptions.json`. Placeholder implementations fail `PreWriteContentGuard`.
5. **Cryptographic Governance & Outbox Durability:** Stage `10+` and mutating operations require external **Ed25519 Gate 4** clearance (`Gate4Verifier` + `PersistentNonceStore`), trust-anchor verification (`AuditTrustAnchorInterface`), and Gate 5 closure (`Gate5ClosureEvaluator`).

---

## Reporting Bugs & Suggesting Features

- **Bugs & Feature Requests:** Search existing [Issues](https://github.com/astrova-eg/astrova-uaos/issues) first, then open an issue using the structured templates.
- **Security Vulnerabilities:** **Never** file a public issue. Follow [SECURITY.md](SECURITY.md) cleanly.

---

## Development Setup & Test Execution

### Supported Prerequisites (Validated Runtime)

- **OS:** Windows `x64` (native local runtime with `bin/win32/` helpers); clean-room Linux/Docker Gate 6 support is deferred.
- **PHP:** `>= 8.2` (`8.2`, `8.3` tested)
- **Required Extensions:** `ext-json`, `ext-hash`, `ext-mbstring`, `ext-sodium`, `ext-pdo_sqlite`, `ext-intl`, `ext-curl`
- **Composer:** `2.x`

### Local Workflow

```powershell
git clone https://github.com/astrova-eg/astrova-uaos.git
cd astrova-uaos
composer install --no-interaction
composer validate --strict --no-interaction
php tests/run-all-tests.php
```

Every PR modifying `src/`, `bin/`, `resources/`, or `verification/` must keep:
- **100% test pass rate** in `php tests/run-all-tests.php` (`5,678` assertions across Unit, Integration, Security, Assurance, Adapters, MCP, and Feature suites, `0` skipped)
- **Zero files exceeding 150 physical lines** across `src/`, `bin/`, and `verification/`
- **Valid Composer manifest** (`composer validate --strict --no-interaction`)

---

## Adding Agents, Skills, or Adapters

- **Agents & Departments:** Specs reside under `resources/agents/<department_folder>/` and are indexed in `resources/registry/agent-registry.json` (`14` departments, `112` agents).
- **Skills:** Standards live under `resources/skills/*.md` and are SHA-256 indexed in `resources/registry/skill-registry.json` (`23` skills).
- **Platform Adapters:** Implement `UniversalAgentOS\Contracts\AdapterInterface` (extending `AbstractAdapter`) in `src/Adapters/` and register with `AdapterRegistry`, accompanied by tests under `tests/Unit/Adapters/` or `tests/Adapters/`.
- **LLM Drivers (Optional Integration):** Implement `UniversalAgentOS\Contracts\LlmDriverAdapterInterface` under `src/Llm/Adapters/` and register safely via `HttpLlmProvider` without making LLM configuration mandatory for non-LLM workflows.

---

## Commit & Pull Request Guidelines

- Follow [Conventional Commits](https://www.conventionalcommits.org/) (`feat(scope): ...`, `fix(scope): ...`, `docs(...): ...`, `sec(...): ...`, `chore(release): ...`).
- Open Pull Requests against `astrova-eg/astrova-uaos` (`main`), complete the PR checklist cleanly, and never commit `.agent-os/` local runtime state, SQLite databases, `.env` secrets, or private keys.

---

## Contact

- **Publisher:** Astrova — [https://www.astrova.online](https://www.astrova.online)
- **Developer Contact:** [dev@astrova.online](mailto:dev@astrova.online) | [WhatsApp](https://wa.me/201067357431)
