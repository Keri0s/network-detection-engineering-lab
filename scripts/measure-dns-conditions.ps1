<#
.SYNOPSIS
  Measure candidate DNS label conditions on the feature CSVs written by
  dns-label-profile.ps1 (offline; no names are read or written).

.EXAMPLE
  .\scripts\measure-dns-conditions.ps1
#>
[CmdletBinding()]
param(
    [string]$Victim = "192.168.20.38",
    [string]$AttackServer = "192.168.20.72"
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$files = Get-ChildItem (Join-Path $RepoRoot "logs\tshark") -Filter "real_*_dns_label_features.csv" | Sort-Object Name

$conditions = [ordered]@{
    "R1 mixed case len>=28"   = { param($q) [int]$q.longest_len -ge 28 -and $q.longest_class -eq "base64-like" }
    "R1 mixed case len>=32"   = { param($q) [int]$q.longest_len -ge 32 -and $q.longest_class -eq "base64-like" }
    "R2 Base32 upper len>=24" = { param($q) [int]$q.longest_len -ge 24 -and $q.longest_class -eq "base32" }
}

$rows = foreach ($f in $files) {
    $name = $f.BaseName -replace "_dns_label_features$", "" -replace "^real_dns_exf_light_", "attack_" -replace "^real_", ""
    $all = @(Import-Csv $f.FullName | Where-Object { $_.src -eq $Victim })
    foreach ($grp in ($all | Group-Object { if ($_.dst -eq $AttackServer) { "to attacker" } else { "to other" } })) {
        $row = [ordered]@{ File = $name; Dest = $grp.Name; Queries = $grp.Count }
        foreach ($k in $conditions.Keys) {
            $hit = @($grp.Group | Where-Object { & $conditions[$k] $_ }).Count
            $row[$k] = "{0} ({1:N1}%)" -f $hit, (100 * $hit / $grp.Count)
        }
        [pscustomobject]$row
    }
}
$rows | Format-Table -AutoSize | Out-String -Width 220 | Write-Host
