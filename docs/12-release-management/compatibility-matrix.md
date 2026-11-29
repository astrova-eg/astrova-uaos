# Software Compatibility Matrix

- **Document ID:** REL-DOC-003
- **Version:** 3.0.0
- **Classification:** Compatibility Reference
- **Status:** [Active Reference]

---

## 1. Supported Technology Baselines

| Component | Minimum Version | Supported Range | Status |
| :--- | :--- | :--- | :--- |
| **OS (Validated Host)** | Windows x64 | Windows 10/11 / Server x64 | Active (`Linux/Docker` deferred) |
| **PHP** | 8.2.0 (64-bit) | 8.2.x - 8.4.x | Mandatory |
| **Required PHP Extensions** | — | `json`, `hash`, `mbstring`, `sodium`, `pdo_sqlite`, `intl`, `curl` | Mandatory |
| **Laravel (Optional Dev-Only)** | 11.0 | 11.x - 13.x (`suggest`, `<11.0 \|\| >=14.0` conflict) | Optional (`require-dev`) |
| **UAOS State Store** | SQLite WAL v2 | `ext-pdo_sqlite` (`uaos.sqlite`) | Active |
| **Host DB / Cache (Target Stacks)** | MySQL 8.0 / Redis 7.0 | MySQL 8.0.x / 8.4 LTS; Redis 7.0.x - 7.2.x | Target Profiled |
| **Composer** | 2.7.0 | 2.x | Active |