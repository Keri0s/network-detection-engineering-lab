<#
.SYNOPSIS
  Mint a Wazuh 5.0 agent enrollment token from the local manager API and write it to
  wazuh/stack/lab-agent/.env (git-ignored). The token is never printed.

.NOTES
  Address "wazuh.manager" must be in the manager agent certificate SAN (see
  single-node/config.yml). The lab agent container joins the single-node Compose
  network, so it resolves that name.
#>
[CmdletBinding()]
param(
    [string]$ManagerAddress = "wazuh.manager",
    [int]$TtlSeconds = 3600
)

$ErrorActionPreference = "Stop"
$WazuhDir = Split-Path -Parent $PSScriptRoot
$StackDir = Join-Path $WazuhDir "stack\wazuh-docker\single-node"
$AgentDir = Join-Path $WazuhDir "stack\lab-agent"
$Utf8 = New-Object Text.UTF8Encoding $false

$line = Get-Content (Join-Path $StackDir "config\credentials\manager.env") | Where-Object { $_ -like "WAZUH_MANAGER_API_PASSWORD=*" } | Select-Object -First 1
if (-not $line) { throw "WAZUH_MANAGER_API_PASSWORD not found" }
$pw = $line.Substring("WAZUH_MANAGER_API_PASSWORD=".Length)

$jwt = (& curl.exe -sk -u "wazuh:$pw" -X POST "https://127.0.0.1:55000/security/user/authenticate?raw=true" | Out-String).Trim()
if (-not $jwt -or $jwt.StartsWith("{")) { throw "Manager API authentication failed: $jwt" }

New-Item -ItemType Directory $AgentDir -Force | Out-Null
$bodyFile = Join-Path $AgentDir ".token-request.json"
$body = @{ address = $ManagerAddress; embed_ca = $true; ttl = "${TtlSeconds}s"; max_uses = 1; description = "SOC lab replay agent" } | ConvertTo-Json -Compress
[IO.File]::WriteAllText($bodyFile, $body, $Utf8)

$resp = (& curl.exe -sk -X POST "https://127.0.0.1:55000/agents/enrollment-tokens" -H "Authorization: Bearer $jwt" -H "Content-Type: application/json" --data-binary "@$bodyFile" | Out-String)
Remove-Item $bodyFile -Force
$obj = $resp | ConvertFrom-Json
$token = $obj.data.token
if (-not $token) { $token = $obj.token }
if (-not $token) { throw "No token in response: $resp" }

[IO.File]::WriteAllText((Join-Path $AgentDir ".env"), "WAZUH_ENROLLMENT_TOKEN=$token`n", $Utf8)
Write-Host "[+] Enrollment token written to $AgentDir\.env (ttl ${TtlSeconds}s, max_uses 1)"
