"""Tests for Inventory Ingestion (TXT/CSV/JSON), Normalization, Classification & OS Clues."""

import json
from app.models.inventory import OperatingSystem, Technology
from app.services.inventory_importer import import_inventory_bytes
from sqlalchemy import select


def test_txt_import_deduplication_and_unknown_versions(db_session):
    raw = b"""# Synthetic sample inventory
openssl

openssl
libssl3
openjdk-11-jre
7-Zip 24.09 (x64)
sles_es-release-server
"""
    imp = import_inventory_bytes(db_session, raw, "synthetic.txt", imported_by="pytest")
    db_session.commit()

    assert imp.blank_rows_skipped == 2  # comment + blank line
    assert imp.duplicate_rows_skipped == 1  # second openssl
    assert imp.unique_technologies_added == 5

    techs = {t.original_name: t for t in db_session.scalars(select(Technology)).all()}
    # Missing version must stay UNKNOWN (never fabricated)
    assert techs["openssl"].installed_version == "UNKNOWN"
    assert techs["openssl"].version_status == "UNKNOWN"

    # Library must be marked is_library=True and role=LIBRARY
    assert techs["libssl3"].is_library is True
    assert techs["libssl3"].package_role == "LIBRARY"
    assert techs["libssl3"].source_package_name == "openssl"

    # Embedded name version preserved cleanly
    assert techs["7-Zip 24.09 (x64)"].installed_version == "24.09"
    assert techs["7-Zip 24.09 (x64)"].version_status == "EMBEDDED_IN_NAME"

    # OS clue recorded strictly as UNVERIFIED_CLUE
    os_rows = db_session.scalars(select(OperatingSystem)).all()
    assert any(o.verification_status == "UNVERIFIED_CLUE" for o in os_rows)


def test_csv_and_json_import_with_explicit_versions_and_diff(db_session):
    csv_bytes = b"Application,version,criticality,exposure\napache2,2.4.52-1ubuntu4.7,HIGH,INTERNET_FACING\nopenssl,,CRITICAL,UNKNOWN\n"
    imp1 = import_inventory_bytes(db_session, csv_bytes, "host1.csv")
    db_session.commit()
    assert imp1.unique_technologies_added == 2

    techs = {t.original_name: t for t in db_session.scalars(select(Technology)).all()}
    assert techs["apache2"].installed_version == "2.4.52-1ubuntu4.7"
    assert techs["apache2"].version_status == "EXPLICIT_VERIFIED"
    assert techs["openssl"].installed_version == "UNKNOWN"
    assert techs["openssl"].exposure_status == "UNKNOWN"

    json_bytes = json.dumps({"packages": ["apache2", "terraform"]}).encode("utf-8")
    imp2 = import_inventory_bytes(db_session, json_bytes, "host2.json", import_mode="partial_update")
    db_session.commit()
    assert imp2.diff_summary is not None
    assert imp2.diff_summary["added_count"] == 1
    assert imp2.diff_summary["stale_marked_count"] == 0
    # openssl must NOT be marked STALE on a partial upload
    ssl_row = db_session.scalar(select(Technology).where(Technology.original_name == "openssl"))
    assert ssl_row is not None
    assert ssl_row.version_status == "UNKNOWN"


def test_invalid_entries_host_json_and_complete_snapshot_stale(db_session):
    raw_bad = b"openssl\n-\nN/A\n*\nvalid-pkg\n"
    imp = import_inventory_bytes(db_session, raw_bad, "dirty.txt")
    db_session.commit()
    assert imp.invalid_rows_skipped == 3
    assert imp.unique_technologies_added == 2

    host_json = json.dumps({
        "collection_date": "2026-12-06T10:00:00Z",
        "hostname": "prod-web-01",
        "operating_system": {
            "distribution_name": "Ubuntu",
            "distribution_version": "22.04",
            "release_codename": "jammy",
            "architecture": "x86_64",
            "kernel_version": "6.8.0-106-generic",
            "package_manager": "dpkg",
        },
        "packages": [
            {"name": "openssl", "version": "3.0.2-0ubuntu1.15", "architecture": "amd64"}
        ],
    }).encode("utf-8")
    imp_host = import_inventory_bytes(db_session, host_json, "prod-web-01.json", import_mode="complete_snapshot")
    db_session.commit()
    assert imp_host.diff_summary is not None
    assert imp_host.diff_summary["stale_marked_count"] == 1  # valid-pkg marked STALE, not deleted
    tech_ssl = db_session.scalar(select(Technology).where(Technology.original_name == "openssl"))
    assert tech_ssl is not None
    assert tech_ssl.host_identifier == "prod-web-01"
    assert tech_ssl.version_status == "EXPLICIT_VERIFIED"
    assert tech_ssl.os_release == "jammy"
    tech_stale = db_session.scalar(select(Technology).where(Technology.original_name == "valid-pkg"))
    assert tech_stale is not None
    assert tech_stale.version_status == "STALE"

