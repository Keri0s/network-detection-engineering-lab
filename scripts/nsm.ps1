[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("tshark", "capinfos", "zeek", "suricata")]
    [string]$Tool,

    [Parameter(Mandatory = $true)]
    [string]$Pcap,

    # Suricata HOME_NET. Default is the lab network; set it per dataset
    # (a wrong HOME_NET silently yields 0 alerts on both attack and benign data).
    [ValidatePattern('^\[?[0-9a-fA-F:.,/!\[\] ]+\]?$')]
    [string]$HomeNet = "10.10.20.0/24",

    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$ExtraArgs
)

$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
$PcapFileName = Split-Path -Leaf $Pcap
$PcapFullPath = Join-Path (Join-Path $RepoRoot "pcaps") $PcapFileName

if (-not (Test-Path $PcapFullPath)) {
    throw "PCAP file not found: $PcapFullPath"
}

$Stem = [System.IO.Path]::GetFileNameWithoutExtension($PcapFileName)

Push-Location $RepoRoot
try {
    switch ($Tool) {
        "zeek" {
            $OutDir = Join-Path $RepoRoot ("logs\zeek\" + $Stem)
            if (-not (Test-Path $OutDir)) {
                New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
            }
            $Cmd = "mkdir -p /logs/zeek/$Stem && cd /logs/zeek/$Stem && zeek -C -r /pcaps/$PcapFileName local"
            & docker compose --profile nsm run --rm zeek sh -c $Cmd
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
            Write-Host "[+] Zeek logs written to: $OutDir"
        }
        "suricata" {
            $OutDir = Join-Path $RepoRoot ("logs\suricata\" + $Stem)
            if (-not (Test-Path $OutDir)) {
                New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
            }
            $HomeNetValue = $HomeNet.Trim()
            if (-not $HomeNetValue.StartsWith("[")) { $HomeNetValue = "[$HomeNetValue]" }
            Write-Host "[*] Suricata HOME_NET = $HomeNetValue"
            $SuriArgs = @(
                "--set", "vars.address-groups.HOME_NET=$HomeNetValue",
                "--set", "app-layer.protocols.tls.ja3-fingerprints=yes",
                "--set", "app-layer.protocols.tls.ja4-fingerprints=yes",
                "-S", "/rules/local.rules",
                "-k", "none",
                "-l", "/logs/suricata/$Stem",
                "-r", "/pcaps/$PcapFileName"
            )
            if ($ExtraArgs) {
                $SuriArgs += $ExtraArgs
            }
            & docker compose --profile nsm run --rm suricata @SuriArgs
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
            Write-Host "[+] Suricata logs written to: $OutDir"
        }
        "tshark" {
            $TsharkArgs = @("-r", "/pcaps/$PcapFileName")
            if ($ExtraArgs) {
                $TsharkArgs += $ExtraArgs
            }
            & docker compose --profile nsm run --rm tshark tshark @TsharkArgs
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        }
        "capinfos" {
            $CapArgs = @("/pcaps/$PcapFileName")
            if ($ExtraArgs) {
                $CapArgs += $ExtraArgs
            }
            & docker compose --profile nsm run --rm tshark capinfos @CapArgs
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        }
    }
}
finally {
    Pop-Location
}
