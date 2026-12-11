# TechStack CVE Watch - Read-Only Windows Host Inventory Collector
# Purpose: Collect OS identity and installed Windows software (with exact versions)
#          from an authorized Windows host without installing any agents.
# Usage:   powershell -ExecutionPolicy Bypass -File collect_windows_inventory.ps1 > windows_host_inventory.json

$ErrorActionPreference = "Stop"
$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem

$regPaths = @(
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*",
    "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*"
)

$rawPackages = @(foreach ($rp in $regPaths) {
    if (Test-Path $rp) {
        Get-ItemProperty $rp -ErrorAction SilentlyContinue |
            Where-Object { $_.DisplayName -and $_.DisplayName.Trim() -ne "" } |
            ForEach-Object {
                [PSCustomObject]@{
                    name         = $_.DisplayName.Trim()
                    version      = if ($_.DisplayVersion) { $_.DisplayVersion.Trim() } else { $null }
                    architecture = if ($_.PSPath -match "WOW6432Node") { "x86" } else { "x86_64" }
                    ecosystem    = "Windows"
                    os           = "Windows"
                }
            }
    }
})

$packages = @($rawPackages | Sort-Object name, version, architecture -Unique)

$payload = [PSCustomObject]@{
    collection_date  = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    hostname         = $cs.Name
    operating_system = [PSCustomObject]@{
        distribution_name    = $os.Caption
        distribution_version = $os.Version
        release_codename     = $os.BuildNumber
        architecture         = $os.OSArchitecture
        kernel_version       = $os.Version
        package_manager      = "msi/registry"
    }
    packages         = $packages
}

$payload | ConvertTo-Json -Depth 4

