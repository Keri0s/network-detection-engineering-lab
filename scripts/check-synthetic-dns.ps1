<#
.SYNOPSIS
  Run Suricata on the synthetic DNS test capture and compare alerts with the
  expected result of every test case (scripts/gen_dns_test_pcap.py).

.EXAMPLE
  python scripts\gen_dns_test_pcap.py ; .\scripts\check-synthetic-dns.ps1
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$Stem = "synthetic_dns_rule_tests"
$Expected = Import-Csv (Join-Path $RepoRoot "logs\tshark\${Stem}_expected.csv")
$LogDir = Join-Path $RepoRoot "logs\suricata\$Stem"

if (Test-Path $LogDir) { Remove-Item "$LogDir\*" -Force -ErrorAction SilentlyContinue }
& (Join-Path $PSScriptRoot "nsm.ps1") -Tool suricata -Pcap "$Stem.pcap" -ExtraArgs "--runmode", "single" | Out-Null

$alerts = @(Get-Content (Join-Path $LogDir "eve.json") | ConvertFrom-Json | Where-Object event_type -eq "alert" |
    Where-Object { $_.alert.signature_id -in 9000101, 9000102, 9000103, 9000104 })

$pass = 0
$rows = foreach ($c in $Expected) {
    $got = @($alerts | Where-Object src_ip -eq $c.src | ForEach-Object { [string]$_.alert.signature_id } | Sort-Object -Unique)
    $exp = @(if ($c.expect_sid) { $c.expect_sid })
    $ok = (($got -join ",") -eq ($exp -join ","))
    if ($ok) { $pass++ }
    [pscustomobject]@{
        Case = $c.case; Src = $c.src
        Expected = $(if ($exp) { $exp -join "," } else { "none" })
        Got = $(if ($got) { $got -join "," } else { "none" })
        Result = $(if ($ok) { "PASS" } else { "FAIL" })
        Reason = $c.reason
    }
}
$rows | Format-Table -AutoSize | Out-String -Width 220 | Write-Host
Write-Host ("[=] {0}/{1} cases passed; {2} alert(s) from SOC-LAB DNS rules" -f $pass, $Expected.Count, $alerts.Count)
if ($pass -ne $Expected.Count) { exit 1 }
exit 0
