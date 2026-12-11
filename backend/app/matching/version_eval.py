"""Version comparison utilities including Debian/Ubuntu dpkg backport revision support."""

import re
from typing import Optional, Tuple

from packaging.version import InvalidVersion, Version


_DPKG_RE = re.compile(r"^(?:(\d+):)?([A-Za-z0-9.+:~-]+?)(?:-([A-Za-z0-9.+~]+))?$")


def _split_alnum_segments(s: str) -> list:
    """Split version string into tilde/digit/alpha/punct tokens following dpkg rules (letters sort before punctuation)."""
    tokens = []
    for part in re.findall(r"~|\d+|[A-Za-z]+|[^A-Za-z0-9~]+", s):
        if part == "~":
            tokens.append((0, ""))  # '~' sorts before everything, even empty
        elif part.isdigit():
            tokens.append((2, int(part)))
        elif part.isalpha():
            tokens.append((3, part))
        else:
            tokens.append((4, part))
    return tokens


def compare_dpkg_versions(v1: str, v2: str) -> int:
    """Compare two Debian/Ubuntu package versions. Returns -1, 0, or 1."""
    m1 = _DPKG_RE.match(v1.strip())
    m2 = _DPKG_RE.match(v2.strip())
    if not m1 or not m2:
        return -1 if v1 < v2 else (1 if v1 > v2 else 0)

    e1 = int(m1.group(1) or 0)
    e2 = int(m2.group(1) or 0)
    if e1 != e2:
        return -1 if e1 < e2 else 1

    def cmp_part(a: str, b: str) -> int:
        ta, tb = _split_alnum_segments(a), _split_alnum_segments(b)
        max_len = max(len(ta), len(tb))
        for i in range(max_len):
            xa = ta[i] if i < len(ta) else (1, "")  # empty sorts after '~' (0) and before digits (2)
            xb = tb[i] if i < len(tb) else (1, "")
            if xa[0] != xb[0]:
                return -1 if xa[0] < xb[0] else 1
            if xa[1] != xb[1]:
                return -1 if xa[1] < xb[1] else 1
        return 0

    up_cmp = cmp_part(m1.group(2) or "", m2.group(2) or "")
    if up_cmp != 0:
        return up_cmp
    return cmp_part(m1.group(3) or "", m2.group(3) or "")


def compare_generic_versions(v1: str, v2: str, ecosystem: str = "UNKNOWN") -> Optional[int]:
    """Compare two version strings safely; returns -1 (v1<v2), 0, 1 (v1>v2), or None if incomparable."""
    eco_low = (ecosystem or "").lower()
    if eco_low in ("ubuntu", "debian"):
        return compare_dpkg_versions(v1, v2)

    try:
        pv1 = Version(v1.strip())
        pv2 = Version(v2.strip())
        if pv1 < pv2:
            return -1
        if pv1 > pv2:
            return 1
        return 0
    except InvalidVersion:
        # Fallback numeric tuple comparison for e.g. 24.09, 14.44.35211, 8u441
        n1 = [int(x) for x in re.findall(r"\d+", v1)]
        n2 = [int(x) for x in re.findall(r"\d+", v2)]
        if not n1 or not n2:
            return None
        for a, b in zip(n1, n2, strict=False):
            if a < b:
                return -1
            if a > b:
                return 1
        if len(n1) < len(n2):
            return -1
        if len(n1) > len(n2):
            return 1
        return 0


def evaluate_version_against_range(
    installed_version: str,
    version_status: str,
    ecosystem: str,
    *,
    start_inc: Optional[str] = None,
    start_exc: Optional[str] = None,
    end_inc: Optional[str] = None,
    end_exc: Optional[str] = None,
    fixed_version: Optional[str] = None,
    affected_status: str = "AFFECTED",
    is_distro_package: bool = False,
) -> Tuple[str, str]:
    """Evaluate installed version against advisory bounds.

    Returns (evaluation_outcome, reason) where evaluation_outcome is one of:
    - AFFECTED_CONFIRMED
    - NOT_AFFECTED_CONFIRMED
    - MISSING_VERSION
    - BACKPORT_UNCERTAIN
    - INCOMPARABLE
    """
    if affected_status == "NOT_AFFECTED":
        return "NOT_AFFECTED_CONFIRMED", "Authoritative advisory marks this package/release as not affected."

    if not installed_version or installed_version == "UNKNOWN" or version_status in ("UNKNOWN", "STALE", "INVALID", "IMPORTED_NAME_ONLY"):
        return "MISSING_VERSION", f"Installed version status is {version_status}; cannot confirm or clear affected status."

    # Guard against distro backport false positives:
    # Upstream non-distro advisories (NVD/CPE/PyPI/npm/Maven/unknown) on Linux distro packages cannot prove
    # vulnerability because Ubuntu/Debian/RHEL/Alpine backport fixes without changing upstream version numbers.
    eco_low = (ecosystem or "").lower()
    if is_distro_package and eco_low not in ("ubuntu", "debian", "redhat", "rhel"):
        return (
            "BACKPORT_UNCERTAIN",
            "Package appears to be distribution-managed; upstream version range cannot rule out distro security backports.",
        )

    eff_end_exc = end_exc or fixed_version
    if not any([start_inc, start_exc, end_inc, eff_end_exc]):
        if affected_status == "FIXED" and fixed_version:
            cmp_res = compare_generic_versions(installed_version, fixed_version, ecosystem)
            if cmp_res is not None:
                if cmp_res >= 0:
                    return "NOT_AFFECTED_CONFIRMED", f"Installed version {installed_version} >= fixed version {fixed_version}."
                return "AFFECTED_CONFIRMED", f"Installed version {installed_version} < fixed version {fixed_version}."
        return "INCOMPARABLE", "Advisory does not specify bounded affected or fixed versions."

    if start_inc:
        c = compare_generic_versions(installed_version, start_inc, ecosystem)
        if c is None:
            return "INCOMPARABLE", f"Could not compare '{installed_version}' with start '{start_inc}'."
        if c < 0:
            return "NOT_AFFECTED_CONFIRMED", f"Installed version {installed_version} < vulnerable start {start_inc}."

    if start_exc:
        c = compare_generic_versions(installed_version, start_exc, ecosystem)
        if c is None:
            return "INCOMPARABLE", f"Could not compare '{installed_version}' with start_exc '{start_exc}'."
        if c <= 0:
            return "NOT_AFFECTED_CONFIRMED", f"Installed version {installed_version} <= excluded start {start_exc}."

    if end_inc:
        c = compare_generic_versions(installed_version, end_inc, ecosystem)
        if c is None:
            return "INCOMPARABLE", f"Could not compare '{installed_version}' with end_inc '{end_inc}'."
        if c > 0:
            return "NOT_AFFECTED_CONFIRMED", f"Installed version {installed_version} > vulnerable end {end_inc}."

    if eff_end_exc:
        c = compare_generic_versions(installed_version, eff_end_exc, ecosystem)
        if c is None:
            return "INCOMPARABLE", f"Could not compare '{installed_version}' with fixed/end_exc '{eff_end_exc}'."
        if c >= 0:
            return "NOT_AFFECTED_CONFIRMED", f"Installed version {installed_version} >= fixed version {eff_end_exc}."

    if version_status == "EMBEDDED_IN_NAME" and is_distro_package:
        return (
            "BACKPORT_UNCERTAIN",
            f"Version {installed_version} is only an embedded name string on a distro package; full patch revision unverified.",
        )

    return "AFFECTED_CONFIRMED", f"Installed version {installed_version} falls within vulnerable range."

