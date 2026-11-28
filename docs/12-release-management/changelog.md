# Universal Core Changelog

All notable changes to the Universal Core codebase are documented in this file.

---

## [3.0.0] - 2026-11-27

### Highlights
- Completed Phase 1 Remediation across all **36 approved tasks in 8 execution waves** (`REM-A` through `REM-H`) alongside **No-LLM Operational Readiness** for supported workflows.

### Added & Improved
- **No-LLM Operational Readiness & Optional Future LLM Wiring:** Enabled `init`, `profile:discover`, `profile:review`, `doctor`, `research:reindex`, `audit:verify`, `gate4:verify`, `mcp:serve`, and non-mutating Stage `1–9` `bin/agent-os run` execution without instantiating any LLM provider or requiring API keys. Fixed `ResearchRegistrar` constructor DI for `HttpLlmProvider` (`openai`, `anthropic`, `gemini` adapters via `LlmEndpointConfig` or `.agent-os/config.json` and isolated ProgramData `llm.key` custody) and preserved pipeline state across `AgentExecutor` turns.
- **Governance, Execution Pipeline & Gate 4/5 Enforcement:** Implemented deterministic SQLite-backed `GateCoordinator` (`Gate 0`–`Gate 5`), `Orchestrator`, `VerifiedPipelineDriver`, `StageOutcomeMapper`, `AuthorityPolicyValidator`, `SodPolicyValidator`, four-tier 150-line physical governance (`GovernanceRuleChecker`, `ProductionCouplingScanner`), and SHA-256 sealed RDEI `ResearchDossier` verification. Enforced fail-closed Gate `4` / Gate `5` closure with `AuditTrustAnchorInterface`, remote WORM checks, and external Ed25519 approval tokens for Stage `10+`, `mutating`, `requires_gate4`, and `requires_gate5` operations.
- **Windows Runtime Helpers & Sandboxed Process Execution:** Added C# helper sources (`scripts/win32/`) and Win32 PE binaries (`bin/win32/uaos-proc-launch.exe`, `uaos-fs-guard.exe`, `uaos-win32-pipe.exe`) for non-shell job-object execution, S1–S4 TOCTOU filesystem swap guards, and ACL-verified Named Pipe IPC (`RunnerBridgeClient`/`RunnerBridgeServer`, `AuditAnchorServer`), plus `composer.phar` Win32 launch resolution and isolated `COMPOSER_HOME` in `CommandPolicyValidator`/`ExecutableIntegrityVerifier`.
- **MCP STDIO & Pure-PHP CLI:** Replaced inline script bootstrap with pure-PHP `CliKernel` and dedicated handlers (`bin/agent-os`, `bin/agent-os-anchor`, `bin/agent-os-runner`, `bin/uaos-host-provision`, `bin/uaos-host-deprovision`, `bin/uaos-phase1-close`), plus governed STDIO / SSRF-pinned Streamable HTTP MCP servers and proxies (`McpServer`, `GovernedMcpProxy`).
- **Security, Auditability & Verification:** Added SSRF IP-pinning (`SecureHttpClient`, `SsrfIpPinningGuard`), SHA-256 executable pinning, `PreWriteContentGuard`, SQLite WAL schema v2 + transactional audit outbox (`OutboxResultRecorder`, `AuditOutboxDispatcher`, `ResultAuditReconciler`), hash-chained JSONL audit verification (`AuditChainVerifier`), Ed25519 replay-protected nonces (`PersistentNonceStore`, `Gate4Verifier`), and zero-skip `VerificationRunner` / `VerificationOutputParser`.
- **Packaging & Compatibility Notes:** Added `.gitattributes` `export-ignore` exclusions and `resources/deploy/production-exclude.txt`. Full Linux/Docker clean-room verification (Gate 6) remains environment-dependent / deferred outside native Windows runs.

### Breaking Changes
- **Removed Legacy APIs & Commands:** Deleted `UniversalAgentOS\Mcp\LocalTestMcpServer` and removed legacy `mcp:test` and `gate4:keygen` CLI commands from `bin/agent-os`.
- **Updated Contracts (`src/Contracts/`):** Removed `Gate4VerifierInterface::issueToken()` and dropped `$secret` from `Gate4VerifierInterface::verifyToken()`; changed `AdapterInterface::recordResult()` return type from `bool` to `ResultRecordingReceipt`; added required methods/parameters across `NonceStoreInterface`, `PathResolverInterface`, `PathValidatorInterface`, and `ToolGatewayInterface`.
- **PHP Extensions & Framework Constraints (`composer.json`):** Promoted `ext-sodium`, `ext-pdo_sqlite`, `ext-intl`, and `ext-curl` to mandatory `require` entries on `php >=8.2.0`; added dev-only `laravel/framework` `suggest` (`^11.0 || ^12.0 || ^13.0`) and `conflict` (`<11.0 || >=14.0`); removed root `version` field in favor of authoritative Git tags.
- **Laravel Dev-Only Isolation:** Removed `Illuminate\Support\ServiceProvider` and `Illuminate\Console\Command` runtime `class_alias` polyfills from `UniversalAgentOSServiceProvider` and `BaseArtisanCommand`, restricting container/Artisan registration strictly to dev-console execution via `DevConsoleRegistrar`.

---

## [2.0.0] - 2026-11-15
- Completed Enterprise Documentation Engineering Standards (SKILL-DOC-001).
- Completed Enterprise Git & Version Control Engineering Standards (SKILL-GIT-001).
- Established 18-domain root-level `docs/` architecture.
- Enforced native Windows Laragon, PowerShell, PHP 8.3+, and Redis runtime standards.