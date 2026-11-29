# Security Policy & Vulnerability Reporting

Universal Agent Operating System (UAOS), published and maintained by **Astrova** ([https://www.astrova.online](https://www.astrova.online)), enforces cryptographic authorization, sandboxed tool execution, path confinement, SSRF protection, and tamper-evident auditing. Security disclosures are prioritized by our engineering team.

---

## Supported Versions

Security updates are maintained exclusively on the latest active major release series:

| Version | Supported | Notes |
| :--- | :--- | :--- |
| `3.0.x` | Supported | Current release (`ext-sodium` Ed25519 Gate 4, SQLite WAL v2 outbox, No-LLM runtime isolation) |
| `2.0.x` | End of Support | Pre-Phase-1 legacy release |
| `< 2.0` | Unsupported | — |

---

## Reporting a Vulnerability Privately

If you identify a vulnerability in UAOS — including Gate 4 signature or nonce-replay bypasses, TOCTOU race conditions, SSRF IP-pinning escapes, command policy bypasses, secret leakage, or cross-project isolation flaws:

**Do NOT open a public GitHub issue, pull request, or discussion.**

### Private Reporting Channels

1. **GitHub Private Vulnerability Reporting:** [Report a security advisory](https://github.com/astrova-eg/astrova-uaos/security/advisories/new)
2. **Developer Security Email:** [dev@astrova.online](mailto:dev@astrova.online) with subject `[SECURITY-UAOS] Vulnerability Report`
3. **Urgent Escalation (WhatsApp):** [+20 106 735 7431](https://wa.me/201067357431)

### Information to Include

- Affected component(s) (e.g., `Gate4Verifier`, `CommandPolicyValidator`, `SecureHttpClient`, `Win32FsGuard`, `PersistentNonceStore`, `OutboxResultRecorder`, `McpServer`)
- UAOS release tag / commit SHA, PHP version, and OS environment
- Minimal proof-of-concept or task envelope reproducing the bypass
- Expected security invariant vs. observed behavior

---

## Security Architecture Highlights

- **Asymmetric Gate 4 Authorization (`Gate4Verifier`):** Offline Ed25519 signature verification against `trusted-keys.json` (`PinnedEd25519KeyProvider`) paired with SQLite WAL atomic nonce consumption (`PersistentNonceStore`). No runtime signing key exists in the UAOS runtime container (`UaosRuntimeContainer`).
- **Path & Write Isolation (`PathValidator`, `PathPolicyClassifier`, `PreWriteContentGuard`, `Win32FsGuard`):** Enforces canonical project containment (`ABSOLUTE_DENY > GATE4_FILE_SENSITIVE > WORKSPACE_WRITABLE`), pre-write secret/placeholder blocking, and Windows S1–S4 TOCTOU verification.
- **Command & Transport Defense (`CommandPolicyValidator`, `ProcessRunner`, `SecureHttpClient`):** Non-shell allowlisted execution with binary SHA-256 pinning and restricted child environment (`uaos-proc-launch.exe` on Windows); SSRF DNS/IP pinning against loopback, RFC 1918, and cloud metadata endpoints.
- **Out-of-Workspace Credential Isolation (`LlmCredentialLoader`, `M2mHmacKeyProvider`):** LLM credentials (`llm.key`) and M2M IPC keys are loaded strictly outside `.agent-os/` and `.env*` (from `ProgramData`) and refused for `web` / `dev_submitter` roles.
- **Tamper-Evident Audit Chain (`JsonlAuditLogWriter`, `AuditChainVerifier`, `OutboxResultRecorder`, `AuditTrustAnchorClient`):** Transactional SQLite outbox + SHA-256 hash-chained `.jsonl` logs, with remote WORM anchoring required for Stage `10+` / mutating Gate 4 & Gate 5 closure.
