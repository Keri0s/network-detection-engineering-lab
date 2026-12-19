<#
.SYNOPSIS
  Summarize what Wazuh indexed from the lab replay: events per integration, findings per
  rule / Suricata SID / source, and active Alerting monitor alerts.

.EXAMPLE
  .\wazuh\scripts\check-results.ps1
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
$Repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$Wz = Join-Path $PSScriptRoot "wz.ps1"
$Tmp = Join-Path $Repo "wazuh\stack\tmp"
New-Item -ItemType Directory $Tmp -Force | Out-Null
$Utf8 = New-Object Text.UTF8Encoding $false

function Invoke-Search([string]$Index, [string]$Body) {
    $f = Join-Path $Tmp "check_query.json"
    [IO.File]::WriteAllText($f, $Body, $Utf8)
    return ((& $Wz -Action api -Method POST -Path "/$Index/_search" -BodyFile $f | Out-String) | ConvertFrom-Json)
}

Write-Host "== Events per integration (wazuh-events-v5-*)"
$ev = Invoke-Search "wazuh-events-v5-*" '{"size":0,"aggs":{"i":{"terms":{"field":"wazuh.integration.name","size":20}}}}'
$ev.aggregations.i.buckets | ForEach-Object { Write-Host ("   {0,-12} {1}" -f $_.key, $_.doc_count) }

Write-Host "== Findings per rule title / Suricata SID / source (wazuh-findings-v5-*)"
$fq = '{"size":0,"aggs":{"t":{"terms":{"field":"wazuh.rule.title","size":50},"aggs":{"sid":{"terms":{"field":"rule.id","size":20},"aggs":{"src":{"terms":{"field":"source.ip","size":10}}}}}}}}'
$fd = Invoke-Search "wazuh-findings-v5-*" $fq
foreach ($t in $fd.aggregations.t.buckets) {
    $level = ""
    Write-Host ("   [{0}] {1}" -f $t.doc_count, $t.key)
    foreach ($s in $t.sid.buckets) {
        $srcs = ($s.src.buckets | ForEach-Object { "$($_.key) x$($_.doc_count)" }) -join ", "
        Write-Host ("        sid {0}: {1}  ({2})" -f $s.key, $s.doc_count, $srcs)
    }
}
if (-not $fd.aggregations.t.buckets) { Write-Host "   (none)" }

Write-Host "== Finding levels"
$lv = Invoke-Search "wazuh-findings-v5-*" '{"size":0,"aggs":{"l":{"terms":{"field":"wazuh.rule.level","size":10}}}}'
$lv.aggregations.l.buckets | ForEach-Object { Write-Host ("   {0,-14} {1}" -f $_.key, $_.doc_count) }

Write-Host "== Sample finding timestamps"
$sm = Invoke-Search "wazuh-findings-v5-*" '{"size":1,"_source":["@timestamp","event.start","event.ingested","rule.id"],"sort":[{"@timestamp":"desc"}]}'
$sm.hits.hits | ForEach-Object { Write-Host ("   sid {0}: @timestamp={1} event.start={2} event.ingested={3}" -f $_._source.rule.id, $_._source.'@timestamp', $_._source.event.start, $_._source.event.ingested) }

Write-Host "== Alerting monitor alerts"
$al = ((& $Wz -Action api -Method GET -Path "/_plugins/_alerting/monitors/alerts?size=50" | Out-String) | ConvertFrom-Json)
if ($al.alerts) {
    $al.alerts | ForEach-Object {
        $keys = ($_.agg_alert_content.bucket_keys -join " | ")
        Write-Host ("   {0} | {1} | state={2} | bucket={3}" -f $_.monitor_name, $_.trigger_name, $_.state, $keys)
    }
} else { Write-Host "   (none)" }
