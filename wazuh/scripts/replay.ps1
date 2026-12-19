<#
.SYNOPSIS
  Replay one lab capture into the Wazuh lab agent by appending its Suricata EVE lines
  and Zeek JSON dns.log lines to the replay files the agent watches.

.EXAMPLE
  .\wazuh\scripts\replay.ps1 -Pcap baseline_clean

.NOTES
  - Requires logs/suricata/<pcap>/eve.json (scripts/nsm.ps1 -Tool suricata) and
    logs/zeek/json/<pcap>/dns.log (Zeek with LogAscii::use_json=T).
  - Writes LF line endings, UTF-8 without BOM: a BOM or CRLF would break JSON decoding.
  - Lines are appended, never rewritten, so the agent reads only the new lines.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("baseline_clean", "case01_delivery_c2", "case02_dns_exfil")]
    [string]$Pcap
)

$ErrorActionPreference = "Stop"
$Repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$Utf8 = New-Object Text.UTF8Encoding $false

$pairs = @(
    @{ Src = "logs\suricata\$Pcap\eve.json";   Dst = "logs\suricata\replay\eve.json" },
    @{ Src = "logs\zeek\json\$Pcap\dns.log";   Dst = "logs\zeek\replay\dns.log" }
)

foreach ($p in $pairs) {
    $src = Join-Path $Repo $p.Src
    $dst = Join-Path $Repo $p.Dst
    if (-not (Test-Path $src)) { throw "Missing source: $src" }
    New-Item -ItemType Directory (Split-Path $dst) -Force | Out-Null
    $lines = @(Get-Content $src | Where-Object { $_.Trim() -ne "" })
    [IO.File]::AppendAllText($dst, (($lines -join "`n") + "`n"), $Utf8)
    Write-Host ("[+] {0}: appended {1} lines -> {2}" -f $Pcap, $lines.Count, $p.Dst)
}
