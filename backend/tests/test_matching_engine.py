"""Tests for Matching Engine: exact, alias, distro backports, missing versions & FP prevention."""

from sqlalchemy import select

from app.collectors.base import NormalizedAffectedProduct, NormalizedCVE, upsert_normalized_cve
from app.matching.engine import run_matching_engine
from app.matching.version_eval import compare_dpkg_versions
from app.models.matching import TechnologyCVEMatch
from app.services.inventory_importer import import_inventory_bytes


def test_dpkg_ubuntu_backport_version_comparison():
    assert compare_dpkg_versions("3.0.2-0ubuntu1.10", "3.0.2-0ubuntu1.15") == -1
    assert compare_dpkg_versions("3.0.2-0ubuntu1.15", "3.0.2-0ubuntu1.15") == 0
    assert compare_dpkg_versions("3.0.2-0ubuntu1.16", "3.0.2-0ubuntu1.15") == 1
    assert compare_dpkg_versions("1:1.1.1f-1ubuntu2", "3.0.2-0ubuntu1") == 1  # epoch wins


def test_matching_exact_alias_missing_version_and_unrelated_rejection(db_session):
    # Inventory contains unversioned openssl, library alias libssl3, and openjdk-11-jre
    import_inventory_bytes(
        db_session,
        b"openssl\nlibssl3\nopenjdk-11-jre\n7-Zip 24.09 (x64)\n",
        "test_inv.txt",
    )

    # Synthetic Fixture 1: OpenSSL vulnerability (missing installed version -> POTENTIAL_MATCH)
    upsert_normalized_cve(
        db_session,
        NormalizedCVE(
            cve_id="CVE-TEST-2099-0001",
            title="[SYNTHETIC TEST FIXTURE] OpenSSL buffer check",
            description="Synthetic test fixture for OpenSSL matching.",
            primary_source_name="SYNTHETIC_FIXTURE",
            cvss_score=8.1,
            severity="HIGH",
            affected_products=[
                NormalizedAffectedProduct(
                    source_name="NVD",
                    vendor="openssl",
                    product="openssl",
                    package_name="openssl",
                    ecosystem="CPE",
                    version_end_excluding="3.0.14",
                )
            ],
        ),
    )

    # Synthetic Fixture 2: Java library log4j (must NOT match openjdk-11-jre!)
    upsert_normalized_cve(
        db_session,
        NormalizedCVE(
            cve_id="CVE-TEST-2099-0002",
            title="[SYNTHETIC TEST FIXTURE] Log4j unrelated library test",
            description="Synthetic test fixture ensuring openjdk does not match log4j.",
            primary_source_name="SYNTHETIC_FIXTURE",
            cvss_score=10.0,
            severity="CRITICAL",
            affected_products=[
                NormalizedAffectedProduct(
                    source_name="OSV",
                    vendor="apache",
                    product="log4j-core",
                    package_name="log4j-core",
                    ecosystem="Maven",
                    fixed_version="2.17.1",
                )
            ],
        ),
    )

    # Synthetic Fixture 3: 7-Zip < 24.08 (installed 24.09 embedded -> NOT_AFFECTED)
    upsert_normalized_cve(
        db_session,
        NormalizedCVE(
            cve_id="CVE-TEST-2099-0003",
            title="[SYNTHETIC TEST FIXTURE] 7-Zip version boundary test",
            description="Synthetic test fixture for 7-Zip version comparison.",
            primary_source_name="SYNTHETIC_FIXTURE",
            cvss_score=7.5,
            severity="HIGH",
            affected_products=[
                NormalizedAffectedProduct(
                    source_name="NVD",
                    vendor="7-zip",
                    product="7-zip",
                    package_name="7-zip",
                    ecosystem="Windows",
                    version_end_excluding="24.08",
                    fixed_version="24.08",
                )
            ],
        ),
    )
    db_session.commit()

    run_matching_engine(db_session)
    db_session.commit()

    matches = db_session.scalars(select(TechnologyCVEMatch)).all()
    by_pkg_cve = {(m.evidence_json["technology_original_name"], m.evidence_json["cve_id"]): m for m in matches}

    # Unversioned openssl and libssl3 (source_pkg=openssl) -> POTENTIAL_MATCH, NEVER CONFIRMED_AFFECTED
    assert by_pkg_cve[("openssl", "CVE-TEST-2099-0001")].match_classification == "POTENTIAL_MATCH"
    assert by_pkg_cve[("libssl3", "CVE-TEST-2099-0001")].match_classification == "POTENTIAL_MATCH"

    # Unrelated Java library log4j must NOT match openjdk-11-jre
    assert ("openjdk-11-jre", "CVE-TEST-2099-0002") not in by_pkg_cve

    # 7-Zip 24.09 >= fixed 24.08 -> NOT_AFFECTED
    assert by_pkg_cve[("7-Zip 24.09 (x64)", "CVE-TEST-2099-0003")].match_classification == "NOT_AFFECTED"


def test_ubuntu_specific_backport_confirmed_vs_not_affected(db_session):
    csv_bytes = b"Application,version,os\nopenssl,3.0.2-0ubuntu1.10,Ubuntu\n"
    import_inventory_bytes(db_session, csv_bytes, "ubuntu_host.csv")

    upsert_normalized_cve(
        db_session,
        NormalizedCVE(
            cve_id="CVE-TEST-2099-0004",
            title="[SYNTHETIC TEST FIXTURE] Ubuntu OpenSSL backport",
            description="Synthetic Ubuntu USN fixture.",
            primary_source_name="UBUNTU_USN",
            cvss_score=7.5,
            severity="HIGH",
            affected_products=[
                NormalizedAffectedProduct(
                    source_name="UBUNTU_USN",
                    vendor="ubuntu",
                    product="openssl",
                    package_name="openssl",
                    ecosystem="Ubuntu",
                    distro_release="jammy",
                    fixed_version="3.0.2-0ubuntu1.15",
                    affected_status="FIXED",
                )
            ],
        ),
    )
    db_session.commit()

    run_matching_engine(db_session)
    db_session.commit()

    m = db_session.scalar(select(TechnologyCVEMatch))
    assert m.match_classification == "CONFIRMED_AFFECTED"
    assert m.version_verification_status == "VERIFIED_AFFECTED"

