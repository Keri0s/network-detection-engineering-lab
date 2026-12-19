<#
.SYNOPSIS
  For each SOC-LAB Suricata SID, send one real EVE alert line through Wazuh 5.0
  Log test (normalization in the standard space, then detection against a given
  integration) and print the WCS fields and the matching rules.

.EXAMPLE
  .\wazuh\scripts\logtest-sids.ps1 -Space standard -IntegrationId 8427fc5e-0c6f-502d-816e-65d3995eb760
#>
[CmdletBinding()]
param(
    [string]$Space = "standard",
    [Parameter(Mandatory = $true)]
    [string]$IntegrationId
)

$ErrorActionPreference = "Stop"
$Repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$Wz = Join-Path $PSScriptRoot "wz.ps1"
$Tmp = Join-Path $Repo "wazuh\stack\tmp"
New-Item -ItemType Directory $Tmp -Force | Out-Null
$Utf8 = New-Object Text.UTF8Encoding $false

$Sources = @{
    "9000001" = "case01_delivery_c2"; "9000002" = "case01_delivery_c2"; "9000003" = "case01_delivery_c2"
    "9000004" = "case01_delivery_c2"; "9000005" = "case01_delivery_c2"
    "9000101" = "case02_dns_exfil";   "9000102" = "case02_dns_exfil"
}

foreach ($sid in ($Sources.Keys | Sort-Object)) {
    $eve = Join-Path $Repo ("logs\suricata\" + $Sources[$sid] + "\eve.json")
    $line = [string](Get-Content $eve | Where-Object { $_ -match ('"signature_id":' + $sid + ',') } | Select-Object -First 1)
    if (-not $line) { Write-Host "[$sid] no alert line in $eve"; continue }

    $normBody = [ordered]@{ space = "standard"; queue = 1; location = "/var/log/suricata-lab/replay/eve.json"; event = $line; trace_level = "NONE" }
    $normFile = Join-Path $Tmp "norm_$sid.json"
    [IO.File]::WriteAllText($normFile, ($normBody | ConvertTo-Json -Compress), $Utf8)
    $norm = (& $Wz -Action api -Method POST -Path "/_plugins/_content_manager/logtest/normalization" -BodyFile $normFile | Out-String) | ConvertFrom-Json
    $out = $norm.message.output

    $detBody = [ordered]@{ space = $Space; integration = $IntegrationId; input = $out }
    $detFile = Join-Path $Tmp "det_$sid.json"
    [IO.File]::WriteAllText($detFile, ($detBody | ConvertTo-Json -Compress -Depth 30), $Utf8)
    $det = (& $Wz -Action api -Method POST -Path "/_plugins/_content_manager/logtest/detection" -BodyFile $detFile | Out-String) | ConvertFrom-Json

    $matches = @($det.message.matches | ForEach-Object {
        $t = $_.rule.title; if (-not $t) { $t = $_.rule.metadata.title }; if (-not $t) { $t = ($_ | ConvertTo-Json -Compress -Depth 3) }
        "[" + $_.rule.level + "] " + $t
    })
    Write-Host ("[{0}] category='{1}' severity={2} src={3} -> {4}" -f $sid, $out.rule.category, $out.event.severity, $out.source.ip, $out.destination.ip)
    if ($matches.Count -eq 0) {
        $raw = ($det | ConvertTo-Json -Compress -Depth 4)
        Write-Host ("      matches: none  (raw: " + $raw.Substring(0, [Math]::Min(300, $raw.Length)) + ")")
    }
    else { $matches | ForEach-Object { Write-Host "      match: $_" } }
}
