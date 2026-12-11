"""Package Normalization, Classification, Vendor/Product, and OS Clue Engine.

Carefully designed for heterogeneous enterprise inventories (Linux dpkg/rpm/apk,
Windows desktop/server software, and developer runtimes) without ever inventing
missing installed versions or treating OS clues as verified host facts.
"""

from dataclasses import dataclass, field
import re
from typing import Dict, List, Optional, Tuple


CATEGORIES = [
    ("Operating system", "Base OS packages, release metadata, and system utilities"),
    ("Linux kernel", "Linux kernel images, headers, modules, and firmware"),
    ("System libraries", "Shared libraries, C/C++ runtimes, bindings, and low-level libs"),
    ("Programming languages and runtimes", "Language interpreters, JDK/JRE, .NET, Python, Node, Go"),
    ("Development tools", "Compilers, build tools, IDEs, SDKs, and developer utilities"),
    ("Web servers", "HTTP servers, reverse proxies, and web application gateways"),
    ("Databases", "RDBMS, NoSQL engines, database drivers, and DB admin clients"),
    ("Container technologies", "Container runtimes, orchestration tools, and image builders"),
    ("Cloud and infrastructure tools", "IaC, cloud CLIs, automation, and virtualization tools"),
    ("Security software and agents", "EDR, AV, vulnerability agents, PAM/IAM, crypto tools"),
    ("Network utilities", "SSH, DNS, VPN, firewall, packet, and network transfer tools"),
    ("Desktop applications", "Browsers, office suites, GUI utilities, fonts, and desktop apps"),
    ("Other", "Identifiable packages not belonging to the primary security categories"),
    ("Unknown", "Insufficient metadata to confidently classify the software"),
]


# Known vendor/product/alias rules curated for accurate matching without false positives
KNOWN_PACKAGE_RULES: Dict[str, Dict[str, str]] = {
    "openssl": {"vendor": "openssl", "product": "openssl", "category": "Security software and agents", "role": "UTILITY", "family": "openssl"},
    "libssl3": {"vendor": "openssl", "product": "openssl", "category": "System libraries", "role": "LIBRARY", "family": "openssl", "source_pkg": "openssl"},
    "libssl1.1": {"vendor": "openssl", "product": "openssl", "category": "System libraries", "role": "LIBRARY", "family": "openssl", "source_pkg": "openssl"},
    "apache2": {"vendor": "apache", "product": "http_server", "category": "Web servers", "role": "APPLICATION", "family": "apache2"},
    "apache2-bin": {"vendor": "apache", "product": "http_server", "category": "Web servers", "role": "LIBRARY", "family": "apache2", "source_pkg": "apache2"},
    "apache2-data": {"vendor": "apache", "product": "http_server", "category": "Web servers", "role": "UTILITY", "family": "apache2", "source_pkg": "apache2"},
    "apache2-utils": {"vendor": "apache", "product": "http_server", "category": "Web servers", "role": "UTILITY", "family": "apache2", "source_pkg": "apache2"},
    "nginx": {"vendor": "nginx", "product": "nginx", "category": "Web servers", "role": "APPLICATION", "family": "nginx"},
    "docker.io": {"vendor": "docker", "product": "docker", "category": "Container technologies", "role": "APPLICATION", "family": "docker"},
    "docker-ce": {"vendor": "docker", "product": "docker", "category": "Container technologies", "role": "APPLICATION", "family": "docker"},
    "containerd": {"vendor": "linuxfoundation", "product": "containerd", "category": "Container technologies", "role": "APPLICATION", "family": "containerd"},
    "rancher-desktop": {"vendor": "suse", "product": "rancher_desktop", "category": "Container technologies", "role": "APPLICATION", "family": "rancher"},
    "terraform": {"vendor": "hashicorp", "product": "terraform", "category": "Cloud and infrastructure tools", "role": "APPLICATION", "family": "terraform"},
    "virtualbox": {"vendor": "oracle", "product": "virtualbox", "category": "Cloud and infrastructure tools", "role": "APPLICATION", "family": "virtualbox"},
    "openssh-server": {"vendor": "openbsd", "product": "openssh", "category": "Network utilities", "role": "APPLICATION", "family": "openssh", "source_pkg": "openssh"},
    "openssh-client": {"vendor": "openbsd", "product": "openssh", "category": "Network utilities", "role": "UTILITY", "family": "openssh", "source_pkg": "openssh"},
    "openssh-sftp-server": {"vendor": "openbsd", "product": "openssh", "category": "Network utilities", "role": "UTILITY", "family": "openssh", "source_pkg": "openssh"},
    "clamav": {"vendor": "cisco", "product": "clamav", "category": "Security software and agents", "role": "APPLICATION", "family": "clamav"},
    "sentinelagent": {"vendor": "sentinelone", "product": "sentinel_agent", "category": "Security software and agents", "role": "AGENT", "family": "sentinelone"},
    "sentinel agent": {"vendor": "sentinelone", "product": "sentinel_agent", "category": "Security software and agents", "role": "AGENT", "family": "sentinelone"},
    "nessus agent": {"vendor": "tenable", "product": "nessus_agent", "category": "Security software and agents", "role": "AGENT", "family": "tenable"},
    "trellix agent": {"vendor": "trellix", "product": "agent", "category": "Security software and agents", "role": "AGENT", "family": "trellix"},
    "mcafeert": {"vendor": "mcafee", "product": "endpoint_security", "category": "Security software and agents", "role": "AGENT", "family": "mcafee"},
    "mcafeeespaac": {"vendor": "mcafee", "product": "endpoint_security", "category": "Security software and agents", "role": "AGENT", "family": "mcafee"},
    "sssd": {"vendor": "sssd", "product": "sssd", "category": "Security software and agents", "role": "APPLICATION", "family": "sssd"},
    "samba-libs": {"vendor": "samba", "product": "samba", "category": "System libraries", "role": "LIBRARY", "family": "samba", "source_pkg": "samba"},
    "google-chrome-stable": {"vendor": "google", "product": "chrome", "category": "Desktop applications", "role": "APPLICATION", "family": "chrome"},
    "google chrome": {"vendor": "google", "product": "chrome", "category": "Desktop applications", "role": "APPLICATION", "family": "chrome"},
    "microsoft-edge-stable": {"vendor": "microsoft", "product": "edge", "category": "Desktop applications", "role": "APPLICATION", "family": "edge"},
    "microsoft edge": {"vendor": "microsoft", "product": "edge", "category": "Desktop applications", "role": "APPLICATION", "family": "edge"},
    "postgresql": {"vendor": "postgresql", "product": "postgresql", "category": "Databases", "role": "APPLICATION", "family": "postgresql"},
    "pgadmin 4": {"vendor": "pgadmin", "product": "pgadmin_4", "category": "Databases", "role": "APPLICATION", "family": "pgadmin"},
    "7-zip": {"vendor": "7-zip", "product": "7-zip", "category": "Desktop applications", "role": "UTILITY", "family": "7-zip"},
    "winscp": {"vendor": "winscp", "product": "winscp", "category": "Network utilities", "role": "APPLICATION", "family": "winscp"},
    "vmware tools": {"vendor": "vmware", "product": "tools", "category": "Cloud and infrastructure tools", "role": "AGENT", "family": "vmware"},
    "perl": {"vendor": "perl", "product": "perl", "category": "Programming languages and runtimes", "role": "RUNTIME", "family": "perl"},
    "sudo": {"vendor": "sudo_project", "product": "sudo", "category": "Operating system", "role": "UTILITY", "family": "sudo"},
    "curl": {"vendor": "haxx", "product": "curl", "category": "Network utilities", "role": "UTILITY", "family": "curl"},
    "libcurl4": {"vendor": "haxx", "product": "curl", "category": "System libraries", "role": "LIBRARY", "family": "curl", "source_pkg": "curl"},
    "systemd": {"vendor": "freedesktop", "product": "systemd", "category": "Operating system", "role": "APPLICATION", "family": "systemd"},
    "tcp_wrappers": {"vendor": "tcp_wrappers", "product": "tcp_wrappers", "category": "Network utilities", "role": "LIBRARY", "family": "tcp_wrappers"},
    "wpa_supplicant": {"vendor": "w1.fi", "product": "wpa_supplicant", "category": "Network utilities", "role": "APPLICATION", "family": "wpa_supplicant"},
    "iproute2": {"vendor": "iproute2_project", "product": "iproute2", "category": "Network utilities", "role": "UTILITY", "family": "iproute2"},
    "dmidecode": {"vendor": "nongnu", "product": "dmidecode", "category": "Operating system", "role": "UTILITY", "family": "dmidecode"},
}


@dataclass
class ClassificationResult:
    original_name: str
    normalized_name: str
    package_family: str
    source_package_name: Optional[str]
    vendor: str
    product: str
    installed_version: str
    version_status: str
    architecture: str
    package_role: str
    is_library: bool
    category_name: str
    classification_confidence: float
    classification_rationale: str
    os_clue: str
    os_clue_confidence: str
    package_manager_clue: str
    purl: Optional[str] = None
    cpe_hint: Optional[str] = None
    aliases: List[Tuple[str, str, float]] = field(default_factory=list)


_EMBEDDED_VERSION_PATTERNS = [
    # "linux-image-6.8.0-136-generic", "linux-modules-extra-6.8.0-106-generic"
    (re.compile(r"^(linux-(?:image|headers|modules|modules-extra))-(\d+\.\d+\.\d+(?:-\d+)?)(?:-[a-z0-9]+)?$", re.I), 1, 2),
    # "virtualbox-7.0"
    (re.compile(r"^([a-z][a-z0-9_-]+)-(\d+\.\d+(?:\.\d+)?)$", re.I), 1, 2),
    # "7-Zip 24.09 (x64)"
    (re.compile(r"^(7-Zip)\s+(\d+\.\d+(?:\.\d+)?)\b", re.I), 1, 2),
    # "pgAdmin 4 version 9.17"
    (re.compile(r"^(pgAdmin\s*4)\s+version\s+(\d+\.\d+(?:\.\d+)?)", re.I), 1, 2),
    # "Microsoft Visual C++ 2015-2022 Redistributable (x64) - 14.44.35211"
    (re.compile(r"^(Microsoft Visual C\+\+.*Redistributable).*?-\s*(?:x\d+\s+)?(\d+\.\d+\.\d+(?:\.\d+)?)$", re.I), 1, 2),
    # "DBeaver 25.0.1", "WinSCP 6.5.1", "Cloudbase-Init 1.1.4", "Python 3.13.7 (64-bit)"
    (re.compile(r"^([A-Za-z][A-Za-z0-9 ._+()-]+?)\s+(\d+\.\d+(?:\.\d+){0,3})(?:\s*\([^)]+\))?$"), 1, 2),
    # "PostgreSQL 15"
    (re.compile(r"^(PostgreSQL)\s+(\d+(?:\.\d+)?)$", re.I), 1, 2),
]

_ARCH_PATTERN = re.compile(r"\((x64|x86|64-bit|32-bit|amd64|arm64)\)|\b(x86_64|amd64|arm64)\b", re.I)


def extract_architecture(raw: str) -> str:
    m = _ARCH_PATTERN.search(raw)
    if not m:
        return "UNKNOWN"
    token = (m.group(1) or m.group(2)).lower()
    if token in ("x64", "64-bit", "amd64", "x86_64"):
        return "x86_64"
    if token in ("x86", "32-bit"):
        return "x86"
    if token == "arm64":
        return "arm64"
    return token


def extract_embedded_version(raw: str) -> Tuple[str, str, str]:
    """Extract version ONLY when explicitly embedded in the entry name.

    Returns (base_name, version_str_or_UNKNOWN, version_status).
    Never invents versions for unversioned package names.
    """
    stripped = raw.strip()
    # Do not confuse shared library ABI suffixes like libboost-regex1.74.0 or libpython3.10
    # with confirmed installed patch versions unless it's a known app/kernel pattern.
    for pattern, name_grp, ver_grp in _EMBEDDED_VERSION_PATTERNS:
        m = pattern.match(stripped)
        if m:
            base = m.group(name_grp).strip()
            ver = m.group(ver_grp).strip()
            # Guard against matching library ABI numbers like liblua5.3-0
            if base.lower().startswith("lib") and not base.lower().startswith("linux-"):
                continue
            return base, ver, "EMBEDDED_IN_NAME"

    # Special case: "Java 8 Update 441 (64-bit)" -> 8u441
    jm = re.match(r"^Java\s+(\d+)\s+Update\s+(\d+)", stripped, re.I)
    if jm:
        return f"java-{jm.group(1)}", f"{jm.group(1)}u{jm.group(2)}", "EMBEDDED_IN_NAME"

    # Special case: "Java(TM) SE Development Kit 21.0.12.1 (64-bit)"
    jdk_m = re.match(r"^Java\(TM\)\s+SE\s+Development\s+Kit\s+(\d+\.\d+\.\d+(?:\.\d+)?)", stripped, re.I)
    if jdk_m:
        return "oracle-jdk", jdk_m.group(1), "EMBEDDED_IN_NAME"

    return stripped, "UNKNOWN", "UNKNOWN"


def normalize_package_name(base_name: str) -> str:
    """Normalize package name into canonical lowercase identifier without losing meaning."""
    s = base_name.strip().lower()
    s = re.sub(r"\((x64|x86|64-bit|32-bit|user|english|isolated)\)", "", s, flags=re.I)
    s = re.sub(r"\s+", "-", s.strip())
    s = re.sub(r"-{2,}", "-", s).strip("-")
    return s


def detect_os_clue(raw: str) -> Tuple[str, str, str]:
    """Identify distribution/OS clues strictly as heuristics (never proof)."""
    low = raw.lower()
    if "ubuntu" in low or low.endswith("-generic") or "aptdaemon" in low or "snapd" in low:
        return "Ubuntu (clue)", "MEDIUM" if "ubuntu" in low else "LOW", "apt/dpkg (clue)"
    if "debian" in low or "debconf" in low:
        return "Debian/Ubuntu family (clue)", "MEDIUM" if "debian" in low else "LOW", "apt/dpkg (clue)"
    if low.startswith("sles_") or "sles_es" in low:
        return "SUSE Linux Enterprise (clue)", "HIGH", "rpm/zypper (clue)"
    if ".el7" in low or ".el8" in low or ".el9" in low or "rhel" in low or "centos" in low:
        return "RHEL-family Linux (clue)", "MEDIUM", "rpm/dnf (clue)"
    if any(k in low for k in ("microsoft ", "visual c++", "sql server", "winscp", "7-zip", "64-bit", "(x64)", "(x86)", "iis ")):
        return "Windows (clue)", "MEDIUM", "msi/exe (clue)"
    if low.startswith(("lib", "gir1.2-", "python3-", "fonts-", "xserver-xorg-", "gstreamer", "linux-image-", "linux-headers-", "linux-modules-", "linux-firmware")):
        return "Debian/Ubuntu-style dpkg naming (clue)", "LOW", "dpkg (clue)"
    if "_" in raw and " " not in raw and not raw.startswith("WS_"):
        return "RPM-style naming (clue)", "LOW", "rpm (clue)"
    return "UNKNOWN", "NONE", "UNKNOWN"


def classify_technology(raw_name: str) -> ClassificationResult:
    """Classify and enrich a raw inventory entry with full evidence rationale."""
    stripped = raw_name.strip()
    arch = extract_architecture(stripped)
    base_name, version, ver_status = extract_embedded_version(stripped)
    norm = normalize_package_name(base_name)
    low = stripped.lower()
    base_low = base_name.lower()
    os_clue, os_conf, pkg_mgr_clue = detect_os_clue(stripped)

    aliases: List[Tuple[str, str, float]] = []
    if norm != low:
        aliases.append((norm, "NORMALIZED", 0.95))
    if base_low != low:
        aliases.append((base_low, "NORMALIZED", 0.9))

    # 1. Check curated rules first
    rule = KNOWN_PACKAGE_RULES.get(low) or KNOWN_PACKAGE_RULES.get(base_low) or KNOWN_PACKAGE_RULES.get(norm)
    if rule:
        vendor = rule["vendor"]
        product = rule["product"]
        category = rule["category"]
        role = rule["role"]
        family = rule["family"]
        src_pkg = rule.get("source_pkg")
        is_lib = role == "LIBRARY"
        if src_pkg:
            aliases.append((src_pkg, "SOURCE_PKG", 0.92))
        aliases.append((f"{vendor}:{product}", "VENDOR_PRODUCT", 0.95))
        return ClassificationResult(
            original_name=stripped,
            normalized_name=norm,
            package_family=family,
            source_package_name=src_pkg,
            vendor=vendor,
            product=product,
            installed_version=version,
            version_status=ver_status,
            architecture=arch,
            package_role=role,
            is_library=is_lib,
            category_name=category,
            classification_confidence=0.95,
            classification_rationale=f"Matched curated package signature for '{vendor}/{product}'",
            os_clue=os_clue,
            os_clue_confidence=os_conf,
            package_manager_clue=pkg_mgr_clue,
            cpe_hint=f"cpe:2.3:a:{vendor}:{product}:*:*:*:*:*:*:*:*",
            aliases=aliases,
        )

    # 2. Linux Kernel components (only actual kernel images map to linux:linux_kernel CPE)
    if low.startswith(("linux-image", "linux-generic", "linux-virtual")) or low == "kernel":
        return ClassificationResult(
            original_name=stripped,
            normalized_name=norm,
            package_family="linux-kernel",
            source_package_name="linux",
            vendor="linux",
            product="linux_kernel",
            installed_version=version,
            version_status=ver_status,
            architecture=arch,
            package_role="KERNEL",
            is_library=False,
            category_name="Linux kernel",
            classification_confidence=0.95,
            classification_rationale="Running Linux kernel image package",
            os_clue=os_clue,
            os_clue_confidence=os_conf,
            package_manager_clue=pkg_mgr_clue,
            cpe_hint="cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*",
            aliases=aliases + [("linux", "SOURCE_PKG", 0.9), ("linux_kernel", "CPE_PRODUCT", 0.9)],
        )

    if low.startswith(("linux-headers", "linux-modules", "linux-firmware", "linux-tools", "linux-base", "microcode_ctl", "amd64-microcode", "intel-microcode")):
        return ClassificationResult(
            original_name=stripped,
            normalized_name=norm,
            package_family=norm.split("-")[0],
            source_package_name=None,
            vendor="UNKNOWN",
            product=norm,
            installed_version=version,
            version_status=ver_status,
            architecture=arch,
            package_role="KERNEL",
            is_library=False,
            category_name="Linux kernel",
            classification_confidence=0.9,
            classification_rationale="Kernel headers, modules, firmware, or microcode support package (not kernel image)",
            os_clue=os_clue,
            os_clue_confidence=os_conf,
            package_manager_clue=pkg_mgr_clue,
            aliases=aliases,
        )

    # 3. Security software & agents
    if any(k in low for k in ("sentinel", "trellix", "mcafee", "nessus", "clamav", "falcon", "crowdstrike", "logrhythm", "truesight", "bladelogic", "axon", "polkit", "apparmor", "ufw", "iptables", "nftables", "gpg", "gnupg", "ca-certificates", "kerberos", "krb5", "pam")):
        vendor = "UNKNOWN"
        product = norm
        if "trellix" in low:
            vendor, product = "trellix", "endpoint_security"
        elif "mcafee" in low:
            vendor, product = "mcafee", "endpoint_security"
        elif "nessus" in low:
            vendor, product = "tenable", "nessus_agent"
        elif "sentinel" in low:
            vendor, product = "sentinelone", "sentinel_agent"
        elif "logrhythm" in low:
            vendor, product = "logrhythm", "system_monitor"
        return ClassificationResult(
            original_name=stripped,
            normalized_name=norm,
            package_family=vendor if vendor != "UNKNOWN" else norm.split("-")[0],
            source_package_name=None,
            vendor=vendor,
            product=product,
            installed_version=version,
            version_status=ver_status,
            architecture=arch,
            package_role="AGENT" if any(a in low for a in ("agent", "rscd", "monitor", "rt")) else "UTILITY",
            is_library=False,
            category_name="Security software and agents",
            classification_confidence=0.88,
            classification_rationale="Security agent, endpoint protection, or host security utility pattern",
            os_clue=os_clue,
            os_clue_confidence=os_conf,
            package_manager_clue=pkg_mgr_clue,
            aliases=aliases,
        )

    # 4. System libraries (NEVER classify a library as an independently deployed application!)
    if low.startswith(("lib", "gir1.2-", "libc6", "zlib", "glibc")) or any(
        s in low for s in ("-libs", "-devel", "redistributable", "runtime engine", "clr types")
    ):
        # Extract underlying library family without ABI digits
        stripped_lib = norm.removeprefix("lib") if norm.startswith("lib") else norm
        fam = re.sub(r"(\d+(?:\.\d+)*|-\d+)$", "", stripped_lib).strip("-") or norm
        return ClassificationResult(
            original_name=stripped,
            normalized_name=norm,
            package_family=fam,
            source_package_name=None,
            vendor="microsoft" if "microsoft" in low or "visual c++" in low else "UNKNOWN",
            product=fam,
            installed_version=version,
            version_status=ver_status,
            architecture=arch,
            package_role="LIBRARY",
            is_library=True,
            category_name="System libraries",
            classification_confidence=0.9,
            classification_rationale="Shared library, binding, or runtime redistributable naming pattern; marked as LIBRARY (not standalone app)",
            os_clue=os_clue,
            os_clue_confidence=os_conf,
            package_manager_clue=pkg_mgr_clue,
            aliases=aliases,
        )

    # 5. Python / Perl / Ruby / Node / Java language packages & runtimes
    if low.startswith("python3-") or low.startswith("python-") or low.startswith("python "):
        pkg_part = re.sub(r"^python3?-", "", norm)
        is_runtime = low.startswith("python ") or low in ("python3", "python3-minimal")
        return ClassificationResult(
            original_name=stripped,
            normalized_name=norm,
            package_family="python",
            source_package_name=pkg_part if not is_runtime else "python",
            vendor="python" if is_runtime else "UNKNOWN",
            product="python" if is_runtime else pkg_part,
            installed_version=version,
            version_status=ver_status,
            architecture=arch,
            package_role="RUNTIME" if is_runtime else "LIBRARY",
            is_library=not is_runtime,
            category_name="Programming languages and runtimes",
            classification_confidence=0.92,
            classification_rationale="Python runtime or PyPI-packaged Debian/RPM dependency",
            os_clue=os_clue,
            os_clue_confidence=os_conf,
            package_manager_clue=pkg_mgr_clue,
            purl=f"pkg:pypi/{pkg_part}" if not is_runtime else None,
            aliases=aliases + ([(pkg_part, "SOURCE_PKG", 0.85)] if not is_runtime else []),
        )

    if any(k in low for k in ("openjdk", "java ", "java(tm)", "jdk", "jre", "golang", "nodejs", "dotnet", ".net ", "ruby", "php", "perl-")):
        vendor = "oracle" if "java(tm)" in low or "java 8" in low else ("openjdk" if "openjdk" in low else "UNKNOWN")
        product = "jdk" if "jdk" in low or "development kit" in low else ("jre" if "jre" in low or "java " in low else norm)
        is_lib = low.startswith(("perl-", "ruby-", "php-")) and "-" in low
        return ClassificationResult(
            original_name=stripped,
            normalized_name=norm,
            package_family="java" if "java" in low or "jdk" in low or "jre" in low else norm.split("-")[0],
            source_package_name=None,
            vendor=vendor,
            product=product,
            installed_version=version,
            version_status=ver_status,
            architecture=arch,
            package_role="LIBRARY" if is_lib else "RUNTIME",
            is_library=is_lib,
            category_name="Programming languages and runtimes",
            classification_confidence=0.88,
            classification_rationale="Language runtime, JDK/JRE, or language ecosystem package",
            os_clue=os_clue,
            os_clue_confidence=os_conf,
            package_manager_clue=pkg_mgr_clue,
            aliases=aliases,
        )

    # 6. Databases
    if any(k in low for k in ("sql server", "postgresql", "pgadmin", "mysql", "mariadb", "sqlite", "redis", "mongodb", "dbeaver", "odbc driver")):
        vendor = "microsoft" if "sql server" in low or "odbc" in low else ("postgresql" if "postgres" in low else "UNKNOWN")
        return ClassificationResult(
            original_name=stripped,
            normalized_name=norm,
            package_family="database",
            source_package_name=None,
            vendor=vendor,
            product=norm,
            installed_version=version,
            version_status=ver_status,
            architecture=arch,
            package_role="APPLICATION",
            is_library=False,
            category_name="Databases",
            classification_confidence=0.86,
            classification_rationale="Database engine, SQL Server component, or DB administration tool",
            os_clue=os_clue,
            os_clue_confidence=os_conf,
            package_manager_clue=pkg_mgr_clue,
            aliases=aliases,
        )

    # 7. Container & Cloud/Infra
    if any(k in low for k in ("docker", "podman", "containerd", "rancher", "kubernetes", "kubectl", "helm")):
        return ClassificationResult(
            original_name=stripped,
            normalized_name=norm,
            package_family="container",
            source_package_name=None,
            vendor="UNKNOWN",
            product=norm,
            installed_version=version,
            version_status=ver_status,
            architecture=arch,
            package_role="APPLICATION",
            is_library=False,
            category_name="Container technologies",
            classification_confidence=0.85,
            classification_rationale="Container runtime or orchestration package",
            os_clue=os_clue,
            os_clue_confidence=os_conf,
            package_manager_clue=pkg_mgr_clue,
            aliases=aliases,
        )

    if any(k in low for k in ("terraform", "ansible", "vmware", "virtualbox", "qemu", "kvm", "cloudbase", "cloud-init", "aws", "azure")):
        return ClassificationResult(
            original_name=stripped,
            normalized_name=norm,
            package_family=norm.split("-")[0],
            source_package_name=None,
            vendor="vmware" if "vmware" in low else ("oracle" if "virtualbox" in low else "UNKNOWN"),
            product=norm,
            installed_version=version,
            version_status=ver_status,
            architecture=arch,
            package_role="APPLICATION",
            is_library=False,
            category_name="Cloud and infrastructure tools",
            classification_confidence=0.84,
            classification_rationale="Cloud provisioning, virtualization, or IaC tool",
            os_clue=os_clue,
            os_clue_confidence=os_conf,
            package_manager_clue=pkg_mgr_clue,
            aliases=aliases,
        )

    # 8. Web servers & Dev tools
    if any(k in low for k in ("apache", "nginx", "iis ", "httpd", "tomcat", "caddy", "haproxy")):
        return ClassificationResult(
            original_name=stripped,
            normalized_name=norm,
            package_family="webserver",
            source_package_name=None,
            vendor="microsoft" if "iis " in low else "UNKNOWN",
            product=norm,
            installed_version=version,
            version_status=ver_status,
            architecture=arch,
            package_role="APPLICATION",
            is_library=False,
            category_name="Web servers",
            classification_confidence=0.84,
            classification_rationale="Web server or HTTP proxy component",
            os_clue=os_clue,
            os_clue_confidence=os_conf,
            package_manager_clue=pkg_mgr_clue,
            aliases=aliases,
        )

    if any(k in low for k in ("visual studio", "vscode", "android studio", "postman", "vim", "git", "gcc", "g++", "cmake", "make", "binutils", "autoconf")):
        return ClassificationResult(
            original_name=stripped,
            normalized_name=norm,
            package_family=norm.split("-")[0],
            source_package_name=None,
            vendor="microsoft" if "visual studio" in low else "UNKNOWN",
            product=norm,
            installed_version=version,
            version_status=ver_status,
            architecture=arch,
            package_role="APPLICATION",
            is_library=False,
            category_name="Development tools",
            classification_confidence=0.82,
            classification_rationale="IDE, compiler, debugger, or developer build tool",
            os_clue=os_clue,
            os_clue_confidence=os_conf,
            package_manager_clue=pkg_mgr_clue,
            aliases=aliases,
        )

    # 9. Network utilities
    if any(k in low for k in ("openssh", "winscp", "ws_ftp", "network-manager", "net-tools", "bind9", "dns", "curl", "wget", "rsync", "openvpn", "wireguard", "tcpdump", "nmap", "chrony", "ntp")):
        return ClassificationResult(
            original_name=stripped,
            normalized_name=norm,
            package_family=norm.split("-")[0],
            source_package_name=None,
            vendor="UNKNOWN",
            product=norm,
            installed_version=version,
            version_status=ver_status,
            architecture=arch,
            package_role="UTILITY",
            is_library=False,
            category_name="Network utilities",
            classification_confidence=0.8,
            classification_rationale="Network daemon, file transfer, or diagnostic utility",
            os_clue=os_clue,
            os_clue_confidence=os_conf,
            package_manager_clue=pkg_mgr_clue,
            aliases=aliases,
        )

    # 10. Desktop applications & fonts/themes
    if low.startswith(("fonts-", "gnome-", "xserver-", "x11-", "gtk", "qt", "pulseaudio", "pipewire", "plymouth", "libreoffice")) or any(
        k in low for k in ("chrome", "firefox", "office", "7-zip", "freefilesync", "wallpaper", "theme", "icons", "manpages", "docs")
    ):
        return ClassificationResult(
            original_name=stripped,
            normalized_name=norm,
            package_family=norm.split("-")[0],
            source_package_name=None,
            vendor="UNKNOWN",
            product=norm,
            installed_version=version,
            version_status=ver_status,
            architecture=arch,
            package_role="APPLICATION",
            is_library=False,
            category_name="Desktop applications",
            classification_confidence=0.8,
            classification_rationale="Desktop application, GUI environment, font, or documentation package",
            os_clue=os_clue,
            os_clue_confidence=os_conf,
            package_manager_clue=pkg_mgr_clue,
            aliases=aliases,
        )

    # 11. Operating system utilities
    if any(k in low for k in ("ubuntu-", "debianutils", "sles_", "apt", "dpkg", "rpm", "yum", "dnf", "acpi", "bash", "coreutils", "util-linux", "systemd", "udev", "grub", "initramfs", "dbus", "cron", "logrotate")):
        return ClassificationResult(
            original_name=stripped,
            normalized_name=norm,
            package_family=norm.split("-")[0],
            source_package_name=None,
            vendor="UNKNOWN",
            product=norm,
            installed_version=version,
            version_status=ver_status,
            architecture=arch,
            package_role="UTILITY",
            is_library=False,
            category_name="Operating system",
            classification_confidence=0.78,
            classification_rationale="Base operating system utility, package manager, or init component",
            os_clue=os_clue,
            os_clue_confidence=os_conf,
            package_manager_clue=pkg_mgr_clue,
            aliases=aliases,
        )

    # 12. Fallback to Unknown (never overclaim certainty)
    return ClassificationResult(
        original_name=stripped,
        normalized_name=norm,
        package_family=norm.split("-")[0] if "-" in norm else "UNKNOWN",
        source_package_name=None,
        vendor="UNKNOWN",
        product=norm,
        installed_version=version,
        version_status=ver_status,
        architecture=arch,
        package_role="UNKNOWN",
        is_library=False,
        category_name="Unknown",
        classification_confidence=0.35,
        classification_rationale="No authoritative package/vendor signature matched; classified as Unknown pending enrichment",
        os_clue=os_clue,
        os_clue_confidence=os_conf,
        package_manager_clue=pkg_mgr_clue,
        aliases=aliases,
    )

