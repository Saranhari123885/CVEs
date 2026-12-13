"""Inventory Ingestion Engine supporting TXT, CSV, XLSX, and JSON.

Preserves original package names, strips blanks, detects invalid entries,
tracks duplicates, normalizes & classifies packages, reconciles snapshots
safely without deleting historical records, and ingests verified host JSON
output from read-only collection scripts.
"""

import csv
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import io
import json
from pathlib import Path
import re
from typing import Dict, List, Optional

import openpyxl
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.inventory import (
    InventoryImport,
    OperatingSystem,
    Technology,
    TechnologyAlias,
    TechnologyCategory,
    utcnow,
)
from app.services.classifier import CATEGORIES, classify_technology
from app.services.os_identifier import register_operating_system


INVALID_TOKENS = {"n/a", "na", "null", "none", "unknown", "-", "*", "?"}
CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")


@dataclass
class RawInventoryRow:
    name: str
    version: Optional[str] = None
    architecture: Optional[str] = None
    os_name: Optional[str] = None
    os_release: Optional[str] = None
    ecosystem: Optional[str] = None
    host_identifier: Optional[str] = None
    collection_timestamp: Optional[datetime] = None
    asset_criticality: Optional[str] = None
    exposure_status: Optional[str] = None


@dataclass
class ParsedInventoryBundle:
    fmt: str
    rows: List[RawInventoryRow] = field(default_factory=list)
    blank_count: int = 0
    invalid_entries: List[str] = field(default_factory=list)
    host_metadata: Optional[dict] = None


def is_invalid_entry(val: str) -> bool:
    s = val.strip()
    if len(s) < 2 or len(s) > 250:
        return True
    if s.lower() in INVALID_TOKENS:
        return True
    if CONTROL_CHAR_RE.search(s):
        return True
    # Reject lines made purely of punctuation
    if not any(ch.isalnum() for ch in s):
        return True
    return False


def _parse_ts(val: Optional[str]) -> Optional[datetime]:
    if not val:
        return None
    try:
        cleaned = str(val).strip()
        if cleaned.endswith("Z"):
            cleaned = cleaned[:-1] + "+00:00"
        dt = datetime.fromisoformat(cleaned)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def ensure_categories_seeded(db: Session) -> Dict[str, int]:
    existing = {c.name: c.id for c in db.scalars(select(TechnologyCategory)).all()}
    for name, desc in CATEGORIES:
        if name not in existing:
            cat = TechnologyCategory(name=name, description=desc)
            db.add(cat)
            db.flush()
            existing[name] = cat.id
    return existing


def _detect_ecosystem(os_name: Optional[str], pkg_mgr: Optional[str], pkg_name: str) -> str:
    os_low = (os_name or "").lower()
    pm_low = (pkg_mgr or "").lower()
    if "ubuntu" in os_low:
        return "Ubuntu"
    if "debian" in os_low:
        return "Debian"
    if any(r in os_low for r in ("red hat", "rhel", "rocky", "almalinux", "centos", "fedora")):
        return "RedHat"
    if "suse" in os_low or "sles" in os_low:
        return "SUSE"
    if "alpine" in os_low:
        return "Alpine"
    if "windows" in os_low:
        return "Windows"
    if pm_low == "dpkg":
        return "Debian/Ubuntu"
    if pm_low == "rpm":
        return "RPM"
    if pkg_name.lower().startswith("python3-"):
        return "PyPI/Distro"
    return "UNKNOWN"


def parse_inventory_bytes(content: bytes, filename: str) -> ParsedInventoryBundle:
    """Parse TXT, CSV, XLSX, or JSON into ParsedInventoryBundle."""
    ext = Path(filename).suffix.lower().lstrip(".")
    bundle = ParsedInventoryBundle(fmt=ext or "txt")

    if ext in ("txt", ""):
        bundle.fmt = "txt"
        text = content.decode("utf-8-sig", errors="replace")
        for line in text.splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                bundle.blank_count += 1
                continue
            if is_invalid_entry(s):
                bundle.invalid_entries.append(s[:80])
                continue
            bundle.rows.append(RawInventoryRow(name=s))
        return bundle

    if ext == "csv":
        text = content.decode("utf-8-sig", errors="replace")
        reader = csv.DictReader(io.StringIO(text))
        if reader.fieldnames:
            name_col = next(
                (f for f in reader.fieldnames if f.strip().lower() in ("application", "package", "name", "package_name", "software")),
                reader.fieldnames[0],
            )
            for rec in reader:
                val = (rec.get(name_col) or "").strip()
                if not val:
                    bundle.blank_count += 1
                    continue
                if is_invalid_entry(val):
                    bundle.invalid_entries.append(val[:80])
                    continue
                bundle.rows.append(
                    RawInventoryRow(
                        name=val,
                        version=(rec.get("version") or rec.get("installed_version") or "").strip() or None,
                        architecture=(rec.get("architecture") or "").strip() or None,
                        os_name=(rec.get("os") or rec.get("os_name") or "").strip() or None,
                        os_release=(rec.get("os_release") or rec.get("release_codename") or "").strip() or None,
                        ecosystem=(rec.get("ecosystem") or "").strip() or None,
                        host_identifier=(rec.get("hostname") or rec.get("host_identifier") or "").strip() or None,
                        collection_timestamp=_parse_ts(rec.get("collection_timestamp")),
                        asset_criticality=(rec.get("criticality") or "").strip() or None,
                        exposure_status=(rec.get("exposure") or "").strip() or None,
                    )
                )
        return bundle

    if ext == "xlsx":
        wb = openpyxl.load_workbook(io.BytesIO(content), read_only=True, data_only=True)
        ws = wb.active
        if ws is None:
            raise ValueError("Uploaded XLSX workbook has no active worksheet.")
        row_iter = ws.iter_rows(values_only=True)
        header = next(row_iter, None)
        header_idx = 0
        if header:
            lowered = [str(h).strip().lower() if h is not None else "" for h in header]
            for idx, col in enumerate(lowered):
                if col in ("application", "package", "name", "package_name", "software"):
                    header_idx = idx
                    break
            else:
                if header[0] is not None and str(header[0]).strip():
                    first = str(header[0]).strip()
                    if not is_invalid_entry(first):
                        bundle.rows.append(RawInventoryRow(name=first))
        for r in row_iter:
            cell = r[header_idx] if r and len(r) > header_idx else None
            val = str(cell).strip() if cell is not None else ""
            if not val:
                bundle.blank_count += 1
                continue
            if is_invalid_entry(val):
                bundle.invalid_entries.append(val[:80])
                continue
            bundle.rows.append(RawInventoryRow(name=val))
        wb.close()
        return bundle

    if ext == "json":
        payload = json.loads(content.decode("utf-8-sig"))
        host_meta = None
        if isinstance(payload, dict):
            items = payload.get("packages", [])
            os_info = payload.get("operating_system") or {}
            if payload.get("hostname") or os_info:
                host_meta = {
                    "hostname": str(payload.get("hostname") or "UNKNOWN").strip(),
                    "collection_date": _parse_ts(payload.get("collection_date")),
                    "os": os_info if isinstance(os_info, dict) else {},
                }
                bundle.host_metadata = host_meta
        else:
            items = payload

        if not isinstance(items, list):
            raise ValueError("JSON inventory must be a list of strings/objects or {'packages': [...]}")

        default_host = host_meta["hostname"] if host_meta else None
        default_ts = host_meta["collection_date"] if host_meta else None
        default_os_name = (host_meta["os"].get("distribution_name") if host_meta else None) or None
        default_os_rel = (
            (host_meta["os"].get("release_codename") or host_meta["os"].get("distribution_version"))
            if host_meta
            else None
        )
        default_pm = (host_meta["os"].get("package_manager") if host_meta else None) or None

        for item in items:
            if isinstance(item, str):
                val = item.strip()
                if not val:
                    bundle.blank_count += 1
                elif is_invalid_entry(val):
                    bundle.invalid_entries.append(val[:80])
                else:
                    bundle.rows.append(
                        RawInventoryRow(
                            name=val,
                            os_name=default_os_name,
                            os_release=default_os_rel,
                            host_identifier=default_host,
                            collection_timestamp=default_ts,
                        )
                    )
            elif isinstance(item, dict):
                val = str(item.get("name") or item.get("package") or item.get("application") or "").strip()
                if not val:
                    bundle.blank_count += 1
                    continue
                if is_invalid_entry(val):
                    bundle.invalid_entries.append(val[:80])
                    continue
                os_val = str(item.get("os") or default_os_name or "").strip() or None
                eco_val = str(item.get("ecosystem") or "").strip() or _detect_ecosystem(os_val, default_pm, val)
                bundle.rows.append(
                    RawInventoryRow(
                        name=val,
                        version=str(item["version"]).strip() if item.get("version") else None,
                        architecture=str(item["architecture"]).strip() if item.get("architecture") else None,
                        os_name=os_val,
                        os_release=str(item.get("os_release") or default_os_rel or "").strip() or None,
                        ecosystem=eco_val if eco_val != "UNKNOWN" else None,
                        host_identifier=str(item.get("hostname") or default_host or "").strip() or None,
                        collection_timestamp=_parse_ts(item.get("collection_timestamp")) or default_ts,
                        asset_criticality=str(item["criticality"]).strip() if item.get("criticality") else None,
                        exposure_status=str(item["exposure"]).strip() if item.get("exposure") else None,
                    )
                )
        return bundle

    raise ValueError(f"Unsupported inventory format '.{ext}'. Allowed: .txt, .csv, .xlsx, .json")


def import_inventory_bytes(
    db: Session,
    content: bytes,
    source_name: str,
    imported_by: str = "system",
    notes: Optional[str] = None,
    import_mode: str = "partial_update",
) -> InventoryImport:
    """Ingest inventory content safely, preserving history and avoiding false uninstalls."""
    if import_mode not in ("partial_update", "complete_snapshot"):
        raise ValueError("import_mode must be 'partial_update' or 'complete_snapshot'")

    file_hash = hashlib.sha256(content).hexdigest()
    bundle = parse_inventory_bytes(content, source_name)
    cat_map = ensure_categories_seeded(db)

    # Register verified host OS if present in host JSON payload
    if bundle.host_metadata:
        os_d = bundle.host_metadata["os"]
        register_operating_system(
            db,
            distribution_name=str(os_d.get("distribution_name") or "UNKNOWN"),
            distribution_version=str(os_d.get("distribution_version") or "UNKNOWN"),
            release_codename=str(os_d.get("release_codename") or "UNKNOWN"),
            architecture=str(os_d.get("architecture") or "UNKNOWN"),
            kernel_version=str(os_d.get("kernel_version") or "UNKNOWN"),
            package_manager=str(os_d.get("package_manager") or "UNKNOWN"),
            verification_status="VERIFIED_HOST",
            evidence_notes=f"Verified host collection from '{source_name}'",
            hostname=bundle.host_metadata.get("hostname"),
        )

    # Deduplicate by exact original name while keeping first occurrence (preferring rows with version)
    seen_names: Dict[str, RawInventoryRow] = {}
    dup_count = 0
    for r in bundle.rows:
        if r.name in seen_names:
            dup_count += 1
            if not seen_names[r.name].version and r.version:
                seen_names[r.name] = r
            continue
        seen_names[r.name] = r

    existing_techs = {t.original_name: t for t in db.scalars(select(Technology)).all()}
    previous_active = {name for name, t in existing_techs.items() if t.active_in_latest_import}
    incoming_names = set(seen_names.keys())

    added_names = sorted(incoming_names - set(existing_techs.keys()))
    missing_from_upload = sorted(previous_active - incoming_names)

    imp = InventoryImport(
        source_name=source_name,
        source_format=bundle.fmt,
        file_sha256=file_hash,
        imported_by=imported_by,
        total_raw_rows=len(bundle.rows) + bundle.blank_count + len(bundle.invalid_entries),
        blank_rows_skipped=bundle.blank_count,
        invalid_rows_skipped=len(bundle.invalid_entries),
        duplicate_rows_skipped=dup_count,
        import_mode=import_mode,
        unique_technologies_added=0,
        unique_technologies_updated=0,
        notes=notes,
    )
    db.add(imp)
    db.flush()

    now = utcnow()
    added_count = 0
    updated_count = 0
    os_clues_seen = set()

    # Safe reconciliation: ONLY mark missing entries STALE when import_mode == 'complete_snapshot'.
    # Never treat a partial/host upload as proof that packages from other hosts were uninstalled.
    stale_marked: List[str] = []
    if import_mode == "complete_snapshot" and previous_active:
        for name in missing_from_upload:
            t_old = existing_techs[name]
            t_old.version_status = "STALE"
            stale_marked.append(name)

    for name, raw_row in seen_names.items():
        cls = classify_technology(name)
        installed_version = raw_row.version or cls.installed_version
        version_status = "EXPLICIT_VERIFIED" if raw_row.version else cls.version_status
        arch = raw_row.architecture or cls.architecture
        os_clue = raw_row.os_name or cls.os_clue
        eco = raw_row.ecosystem or _detect_ecosystem(os_clue, cls.package_manager_clue, name)
        if os_clue != "UNKNOWN" and not bundle.host_metadata:
            os_clues_seen.add((os_clue, cls.package_manager_clue))

        tech = existing_techs.get(name)
        if tech is None:
            tech = Technology(
                original_name=cls.original_name,
                normalized_name=cls.normalized_name,
                package_family=cls.package_family,
                source_package_name=cls.source_package_name,
                vendor=cls.vendor,
                product=cls.product,
                purl=cls.purl,
                cpe_hint=cls.cpe_hint,
                installed_version=installed_version,
                version_status=version_status,
                architecture=arch,
                package_ecosystem=eco,
                host_identifier=raw_row.host_identifier or "UNKNOWN",
                os_release=raw_row.os_release or "UNKNOWN",
                inventory_source=source_name,
                collection_timestamp=raw_row.collection_timestamp or now,
                package_role=cls.package_role,
                is_library=cls.is_library,
                category_id=cat_map.get(cls.category_name),
                classification_confidence=cls.classification_confidence,
                classification_rationale=cls.classification_rationale,
                os_clue=os_clue,
                os_clue_confidence="VERIFIED" if bundle.host_metadata else cls.os_clue_confidence,
                package_manager_clue=cls.package_manager_clue,
                asset_criticality=raw_row.asset_criticality or "UNKNOWN",
                exposure_status=raw_row.exposure_status or "UNKNOWN",
                active_in_latest_import=True,
                last_import_id=imp.id,
                first_seen_at=now,
                last_seen_at=now,
            )
            db.add(tech)
            db.flush()
            seen_aliases = set()
            for alias_name, alias_type, conf in cls.aliases:
                akey = (alias_name, alias_type)
                if akey in seen_aliases:
                    continue
                seen_aliases.add(akey)
                db.add(
                    TechnologyAlias(
                        technology_id=tech.id,
                        alias_name=alias_name,
                        alias_type=alias_type,
                        confidence=conf,
                    )
                )
            added_count += 1
        else:
            tech.normalized_name = cls.normalized_name
            tech.package_family = cls.package_family
            tech.source_package_name = cls.source_package_name
            if tech.vendor == "UNKNOWN" and cls.vendor != "UNKNOWN":
                tech.vendor = cls.vendor
            if raw_row.version:
                tech.installed_version = raw_row.version
                tech.version_status = "EXPLICIT_VERIFIED"
            elif tech.version_status == "STALE":
                tech.version_status = cls.version_status
            if raw_row.architecture:
                tech.architecture = raw_row.architecture
            if eco != "UNKNOWN":
                tech.package_ecosystem = eco
            if raw_row.host_identifier:
                tech.host_identifier = raw_row.host_identifier
            if raw_row.os_release:
                tech.os_release = raw_row.os_release
            if raw_row.os_name and bundle.host_metadata:
                tech.os_clue = raw_row.os_name
                tech.os_clue_confidence = "VERIFIED"
            if raw_row.collection_timestamp:
                tech.collection_timestamp = raw_row.collection_timestamp
            tech.inventory_source = source_name
            if raw_row.asset_criticality:
                tech.asset_criticality = raw_row.asset_criticality
            if raw_row.exposure_status:
                tech.exposure_status = raw_row.exposure_status
            tech.category_id = cat_map.get(cls.category_name)
            tech.active_in_latest_import = True
            tech.last_import_id = imp.id
            tech.last_seen_at = now
            updated_count += 1

    # Record unverified OS clues in operating_systems table without claiming verification
    for clue_name, pkg_mgr in os_clues_seen:
        existing_os = db.scalar(
            select(OperatingSystem).where(
                OperatingSystem.distribution_name == clue_name,
                OperatingSystem.distribution_version == "UNKNOWN",
                OperatingSystem.release_codename == "UNKNOWN",
                OperatingSystem.architecture == "UNKNOWN",
                OperatingSystem.kernel_version == "UNKNOWN",
            )
        )
        if existing_os is None:
            db.add(
                OperatingSystem(
                    distribution_name=clue_name,
                    distribution_version="UNKNOWN",
                    release_codename="UNKNOWN",
                    architecture="UNKNOWN",
                    kernel_version="UNKNOWN",
                    package_manager=pkg_mgr,
                    verification_status="UNVERIFIED_CLUE",
                    evidence_notes="Inferred solely from package naming patterns in inventory import; not host-verified.",
                    inventory_collection_date=now,
                )
            )

    imp.unique_technologies_added = added_count
    imp.unique_technologies_updated = updated_count
    imp.diff_summary = {
        "import_mode": import_mode,
        "added_count": len(added_names),
        "stale_marked_count": len(stale_marked),
        "missing_from_partial_count": len(missing_from_upload) if import_mode == "partial_update" else 0,
        "invalid_entries_count": len(bundle.invalid_entries),
        "sample_invalid": bundle.invalid_entries[:15],
        "sample_added": added_names[:25],
        "sample_stale": stale_marked[:25],
    }
    db.flush()
    return imp


def import_inventory_file(
    db: Session,
    file_path: Path,
    imported_by: str = "system",
    notes: Optional[str] = None,
    import_mode: str = "partial_update",
) -> InventoryImport:
    content = file_path.read_bytes()
    return import_inventory_bytes(
        db,
        content,
        source_name=file_path.name,
        imported_by=imported_by,
        notes=notes,
        import_mode=import_mode,
    )
