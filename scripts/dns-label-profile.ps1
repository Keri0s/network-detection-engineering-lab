<#
.SYNOPSIS
  Profile DNS query names in a capture whose packets may be truncated (small snaplen).
  Parses the DNS question name straight from the UDP payload bytes, so it works when
  Suricata/Zeek drop truncated packets. Read-only, offline (tshark container).

.DESCRIPTION
  For every UDP/53 query it records only *features* (no names are written to disk):
  number of visible labels, longest visible label length, its character class, whether
  the name was cut by the snaplen, and whether a label would match the Suricata rule
  9000101 label condition (even-length pure hex >= 16 chars).

.EXAMPLE
  .\scripts\dns-label-profile.ps1 -Pcap real_dns_exf_light_text.pcap
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$Pcap,
    [string]$Source = ""
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$Stem = [IO.Path]::GetFileNameWithoutExtension($Pcap)
$Raw = Join-Path $env:TEMP "dnsprof_$Stem.txt"
$OutCsv = Join-Path $RepoRoot "logs\tshark\${Stem}_dns_label_features.csv"

Push-Location $RepoRoot
$prevEap = $ErrorActionPreference
$ErrorActionPreference = "Continue"   # docker compose writes progress to stderr
try {
    & docker compose --profile nsm run --rm tshark tshark -r "/pcaps/$Pcap" -Y "udp.dstport == 53" `
        -T fields -e frame.time_epoch -e ip.src -e ip.dst -e udp.payload 2>$null > $Raw
    if ($LASTEXITCODE -ne 0) { throw "tshark failed with exit code $LASTEXITCODE" }
}
finally { $ErrorActionPreference = $prevEap; Pop-Location }

function Get-Class([string]$s) {
    # Encoding classes only make sense for long labels; short ones are ordinary words.
    if ($s.Length -lt 16)             { return "short(<16)" }
    if ($s -cmatch '^[0-9a-fA-F]+$')  { return "hex" }
    if ($s -cmatch '^[A-Z2-7=]+$')    { return "base32" }
    if ($s -cmatch '^[A-Za-z0-9+/=_-]+$' -and $s -cmatch '[a-z]' -and $s -cmatch '[A-Z]') { return "base64-like" }
    if ($s -cmatch '^[a-z0-9-]+$')    { return "lower-alnum" }
    return "other"
}

$rows = foreach ($line in Get-Content $Raw) {
    $c = $line -split "`t"
    if ($c.Count -lt 4 -or -not $c[3]) { continue }
    if ($Source -and $c[1] -ne $Source) { continue }
    $hex = $c[3]
    $bytes = for ($i = 0; $i -lt $hex.Length - 1; $i += 2) { [Convert]::ToByte($hex.Substring($i, 2), 16) }
    if ($bytes.Count -lt 13) { continue }
    if (($bytes[2] -band 0x80) -ne 0) { continue }          # QR bit set -> response, skip

    $pos = 12; $labels = @(); $cut = $false; $terminated = $false
    while ($pos -lt $bytes.Count) {
        $len = [int]$bytes[$pos]
        if ($len -eq 0) { $terminated = $true; break }
        if ($len -ge 0xC0) { break }                          # compression pointer (not expected in queries)
        $end = $pos + 1 + $len
        if ($end -gt $bytes.Count) {                          # label cut by snaplen
            $part = -join ($bytes[($pos + 1)..($bytes.Count - 1)] | ForEach-Object { [char]$_ })
            $labels += $part; $cut = $true; break
        }
        $labels += -join ($bytes[($pos + 1)..($end - 1)] | ForEach-Object { [char]$_ })
        $pos = $end
    }
    if (-not $labels) { continue }
    # A name that runs to the end of the captured bytes without its 0x00 terminator is
    # also truncated, even when the last visible label happens to end exactly there.
    if (-not $terminated -and -not $cut) { $cut = $true }

    $complete = if ($cut) { @($labels | Select-Object -SkipLast 1) } else { $labels }
    $longest = $labels | Sort-Object Length -Descending | Select-Object -First 1
    [pscustomobject]@{
        ts              = $c[0]
        src             = $c[1]
        dst             = $c[2]
        visible_labels  = $labels.Count
        longest_len     = $longest.Length
        longest_class   = Get-Class $longest
        cut_by_snaplen  = $cut
        rule101_label   = [bool]($complete | Where-Object { $_ -match '^(?:[0-9a-fA-F]{2}){8,}$' })
        first_label_len = $labels[0].Length
    }
}

New-Item -ItemType Directory (Split-Path $OutCsv) -Force | Out-Null
$rows | Export-Csv -NoTypeInformation -Encoding UTF8 $OutCsv
Remove-Item $Raw -Force

Write-Host ("== {0}: {1} queries profiled -> {2}" -f $Pcap, @($rows).Count, $OutCsv.Replace("$RepoRoot\", ""))
$rows | Group-Object src, dst | Sort-Object Count -Descending | Select-Object -First 4 | ForEach-Object {
    $g = $_.Group
    Write-Host ("   {0}: n={1} | cut={2}% | longest>=16: {3}% | longest>=30: {4}% | rule101 label: {5} | classes: {6}" -f `
        $_.Name, $g.Count,
        [math]::Round(100 * @($g | Where-Object cut_by_snaplen).Count / $g.Count),
        [math]::Round(100 * @($g | Where-Object { $_.longest_len -ge 16 }).Count / $g.Count),
        [math]::Round(100 * @($g | Where-Object { $_.longest_len -ge 30 }).Count / $g.Count),
        @($g | Where-Object rule101_label).Count,
        (($g | Group-Object longest_class | Sort-Object Count -Descending | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ", "))
}
