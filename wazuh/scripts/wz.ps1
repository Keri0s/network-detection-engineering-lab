<#
.SYNOPSIS
  Helper for the local Wazuh 5.0 lab stack (wazuh/stack/wazuh-docker/single-node).

.EXAMPLE
  .\wazuh\scripts\wz.ps1 -Action status
  .\wazuh\scripts\wz.ps1 -Action api -Method GET -Path "/_cluster/health"
  .\wazuh\scripts\wz.ps1 -Action api -Method POST -Path "/_plugins/_content_manager/logtest/normalization" -BodyFile body.json
  .\wazuh\scripts\wz.ps1 -Action stop

.NOTES
  - Reads the indexer admin password from config/credentials/indexer.env at run time;
    the password is never printed or written anywhere else.
  - Uses curl.exe -k because the lab CA is self-signed (Windows PowerShell 5.1 has no
    -SkipCertificateCheck). The API is bound to 127.0.0.1 only.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("status", "api", "stop")]
    [string]$Action,

    [ValidateSet("GET", "POST", "PUT", "DELETE")]
    [string]$Method = "GET",

    [string]$Path = "/",

    [string]$BodyFile
)

$ErrorActionPreference = "Stop"
$StackDir = Join-Path (Split-Path -Parent $PSScriptRoot) "stack\wazuh-docker\single-node"
$CredFile = Join-Path $StackDir "config\credentials\indexer.env"

function Get-IndexerPassword {
    if (-not (Test-Path $CredFile)) { throw "Credentials not found: $CredFile" }
    $line = Get-Content $CredFile | Where-Object { $_ -like "WAZUH_INDEXER_ADMIN_PASSWORD=*" } | Select-Object -First 1
    if (-not $line) { throw "WAZUH_INDEXER_ADMIN_PASSWORD not found in $CredFile" }
    return $line.Substring("WAZUH_INDEXER_ADMIN_PASSWORD=".Length)
}

switch ($Action) {
    "status" {
        Push-Location $StackDir
        try {
            docker compose ps --format "table {{.Name}}\t{{.Status}}"
            Write-Host ""
            docker stats --no-stream --format "table {{.Name}}\t{{.MemUsage}}\t{{.CPUPerc}}"
        }
        finally { Pop-Location }
    }
    "api" {
        $pw = Get-IndexerPassword
        $url = "https://127.0.0.1:9200" + $Path
        $curlArgs = @("-sk", "-u", "admin:$pw", "-X", $Method, $url, "-H", "Content-Type: application/json")
        if ($BodyFile) {
            $resolved = (Resolve-Path $BodyFile).Path
            $curlArgs += @("--data-binary", "@$resolved")
        }
        & curl.exe @curlArgs
        Write-Host ""
    }
    "stop" {
        Push-Location $StackDir
        try { docker compose stop }
        finally { Pop-Location }
    }
}
