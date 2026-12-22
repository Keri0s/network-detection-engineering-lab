<#
.SYNOPSIS
  Regression run of suricata/rules/local.rules on every capture with a known expected result.
  Exits 1 if any capture differs from its expected alerts per SID.

.EXAMPLE
  .\scripts\regression.ps1
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "Continue"
$RepoRoot = Split-Path -Parent $PSScriptRoot

# capture, HOME_NET, DNS_SERVERS, expected alerts per SID ("" = none)
$runs = @(
    @{ Pcap = "baseline_clean";     HomeNet = "10.10.20.0/24";   Dns = "10.10.20.10"; Expect = "" },
    @{ Pcap = "case01_delivery_c2"; HomeNet = "10.10.20.0/24";   Dns = "10.10.20.10"; Expect = "9000001x1 9000002x1 9000003x2 9000004x2 9000005x2" },
    @{ Pcap = "case02_dns_exfil";   HomeNet = "10.10.20.0/24";   Dns = "10.10.20.10"; Expect = "9000101x1 9000102x9" },
    @{ Pcap = "real_benign_dns";    HomeNet = "192.168.20.0/24"; Dns = "8.8.8.8";     Expect = "" }
)

$fail = 0
foreach ($r in $runs) {
    if (-not (Test-Path (Join-Path $RepoRoot "pcaps\$($r.Pcap).pcap"))) { Write-Host ("{0,-20} SKIP (pcap not present)" -f $r.Pcap); continue }
    $dir = Join-Path $RepoRoot "logs\suricata\$($r.Pcap)"
    New-Item -ItemType Directory $dir -Force | Out-Null
    Remove-Item "$dir\*" -Force -ErrorAction SilentlyContinue
    $eve = Join-Path $dir "eve.json"
    # Docker Desktop occasionally fails to open files in a just-emptied bind mount; retry once.
    foreach ($attempt in 1..2) {
        $null = & (Join-Path $PSScriptRoot "nsm.ps1") -Tool suricata -Pcap "$($r.Pcap).pcap" -HomeNet $r.HomeNet -DnsServers $r.Dns -ExtraArgs "--runmode", "single" *>&1
        if (Test-Path $eve) { break }
        Start-Sleep -Seconds 3
    }
    $got = ""
    if (-not (Test-Path $eve)) {
        $fail++
        Write-Host ("{0,-20} FAIL  Suricata wrote no eve.json (run failed)" -f $r.Pcap)
        continue
    }
    $got = (Select-String -Path $eve -Pattern '"event_type":"alert".*?"signature_id":(\d+)' |
        ForEach-Object { $_.Matches[0].Groups[1].Value } | Group-Object | Sort-Object Name |
        ForEach-Object { "$($_.Name)x$($_.Count)" }) -join " "
    $ok = ($got -eq $r.Expect)
    if (-not $ok) { $fail++ }
    Write-Host ("{0,-20} {1}  got=[{2}] expected=[{3}]" -f $r.Pcap, $(if ($ok) { "PASS" } else { "FAIL" }), $got, $r.Expect)
}
if ($fail) { exit 1 } else { exit 0 }
