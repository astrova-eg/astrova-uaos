# Universal Agent Operating System: File Size Governance Policy

**Document ID:** GOV-POL-009  
**Authority:** Constitutional Invariant & Technical Architecture (ARCH-UAOS-002 / Section 6)  
**Standard Limit:** 150 Physical Lines per Executable Code File  

---

## 1. Authoritative 150-Line Ceiling & Counting Algorithm

The mandatory limit across UAOS and new/modified host files is **150 physical lines** (`PhysicalLineCounter`):
1. Empty content (`0` bytes) = `0` lines.
2. Normalize `\r\n` and `\r` to `\n`.
3. Strip at most one single trailing `\n`.
4. Count remaining `\n` characters `+ 1`.

## 2. Four-Tier Governance Scope

- **Tier A (UAOS Package Executables):** `src/`, `bin/`, `tests/`, `verification/`, `scripts/`, `templates/` (`<= 150` lines strict).
- **Tier B (New or Modified Host Application Code):** `app/`, `bootstrap/`, `config/`, `database/`, `routes/`, `resources/` including Blade `@php/@endphp`, `<?php ?>`, and executable `<script>` blocks excluding JSON/importmap data scripts (`<= 150` lines strict).
- **Tier C (Signed Host Baseline Exemption):** Pre-existing unmodified host configs/migrations/manifests attested by Ed25519-signed `.agent-os/governance/host-baseline-manifest.json`. Any 1-byte modification upgrades the file to Tier B (`<= 150`).
- **Tier D (Exclusions):** `vendor/`, `node_modules/`, `bootstrap/cache/`, `.git/`, non-executable `.md`/`.lock`, and compact/signed catalogs (`<= 150`-line catalogs or signed Tier D exception).

## 3. Zero Production Coupling (`ProductionCouplingScanner`)

Laravel production files (`app/`, `bootstrap/`, `config/`, `database/`, `routes/`, `resources/`, `bootstrap/providers.php`, and `composer.json::require`) MUST contain zero `UniversalAgentOS\*`, `RunnerBridgeClient`, `Orchestrator`, or `.agent-os/` references. UAOS belongs strictly in `require-dev`.

## 4. Non-Delegable Human Exceptions & Fragmentation Review

Any exception requires an offline Ed25519 signature inside `file-size-exceptions.json` (`v2` schema, bounded expiry stage/UTC, non-AI approver) and baseline SHA-256 parity. Excess tiny-wrapper proliferation triggers advisory `FRAGMENTATION_REVIEW_REQUIRED` (`ARCH-001` human sign-off). AI `@generated` markers never bypass limits.
