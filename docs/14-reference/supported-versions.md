# Supported Runtimes & Frameworks

- **Document ID:** REF-DOC-003
- **Version:** 3.0.0
- **Classification:** Reference
- **Status:** [Active Reference]

---

## Active Lifecycles
- PHP >= 8.2.0 64-bit (`8.2`, `8.3` verified in CI; required extensions: `json`, `hash`, `mbstring`, `sodium`, `pdo_sqlite`, `intl`, `curl`)
- Optional Dev-Only Laravel Integration: Laravel 11.x – 13.x (`composer.json` `suggest` + `<11.0 || >=14.0` conflict)
- Host Application Targets Profiled: MySQL 8.4 LTS, Redis 7.2
- Primary Validated OS: Windows x64 (Linux / Docker clean-room Gate 6 support deferred)