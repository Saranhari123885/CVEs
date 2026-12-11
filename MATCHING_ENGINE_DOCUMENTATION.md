# Matching & Risk Engine Documentation

## 1. Multi-Signal Local Matching (`app/matching/engine.py`)
The matching engine runs **100% locally** against downloaded `cves` and `affected_products` records using a multi-token index:
1. **PURL Exact Match** (`pkg:...`)
2. **CPE Vendor:Product Match** (`cpe:2.3:a:vendor:product:...`)
3. **Exact Package Name Match** (`original_name`)
4. **Normalized Package Name Match** (`normalized_name`)
5. **Distribution Binary-to-Source Mapping** (e.g. `libssl3` -> `openssl`, `apache2-bin` -> `apache2`, `openssh-server` -> `openssh`)
6. **Vendor + Product Match**
7. **Curated Aliases** (`technology_aliases`)

## 2. False-Positive Prevention & Backport Handling (`app/matching/version_eval.py`)
- **Stopword & Short-Token Guard**: Rejects ambiguous tokens (`common`, `utils`, `core`, `tools`, `data`, `<3` chars) lacking vendor corroboration.
- **Ecosystem Cross-Contamination Guard**: Prevents Windows packages from matching Linux-distro-only advisories, and prevents unrelated language packages (e.g., `openjdk-11-jre` will NOT match `log4j-core`).
- **Debian/Ubuntu `dpkg` Comparison & Backport Protection**:
  - Evaluates epochs (`1:`), upstream versions, `~` pre-release sorting, and distro revision suffixes (`-0ubuntu1.15`).
  - Generic upstream NVD/CPE version ranges on Linux distro-managed packages NEVER auto-confirm vulnerability because Ubuntu/Debian/RHEL backport security fixes without bumping upstream version numbers.

## 3. Match Classifications
- `CONFIRMED_AFFECTED`: Verified package identity + OS/ecosystem context + explicit installed version falls within authoritative vulnerable bounds.
- `POTENTIAL_MATCH`: Package/product matches, but installed version (`UNKNOWN`, `STALE`, `IMPORTED_NAME_ONLY`) or distro backport verification is missing.
- `RELATED_MATCH`: Related family/ecosystem without direct proof of affected artifact installation.
- `NOT_AFFECTED`: Authoritative advisory or version comparison proves the installed version is patched or unaffected.
- `UNKNOWN`: Insufficient evidence.

Every `TechnologyCVEMatch` stores `evidence_available`, `evidence_missing`, `version_bounds`, `match_reason`, and `version_evaluation_reason` in `evidence_json`.

## 4. Explainable Risk Prioritization (`app/risk/engine.py`)
Combines CVSS score, severity, CISA KEV status, EPSS probability, match confidence multiplier, and optional asset criticality/exposure (never fabricated when `UNKNOWN`) into `P1` (Critical), `P2` (High), `P3` (Medium), `P4` (Low), and `Informational`.

