param(
    [string]$FrontendUrl = $env:ANDROIDSAFE_FRONTEND_URL,
    [string]$ApiBaseUrl = $env:VITE_API_BASE_URL
)

$ErrorActionPreference = "Stop"

function Require-Value([string]$Name, [string]$Value) {
    if ([string]::IsNullOrWhiteSpace($Value)) {
        throw "Set $Name before running the AWS staging smoke check."
    }
}

function Get-Json([string]$Url) {
    $content = (& curl.exe --fail --silent --show-error --location $Url | Out-String)
    if ($LASTEXITCODE -ne 0) { throw "Request failed: $Url" }
    return ($content | ConvertFrom-Json)
}

Require-Value "ANDROIDSAFE_FRONTEND_URL" $FrontendUrl
Require-Value "VITE_API_BASE_URL" $ApiBaseUrl

$frontend = (& curl.exe --fail --silent --show-error --location $FrontendUrl | Out-String)
if ($LASTEXITCODE -ne 0 -or $frontend -notmatch "AndroidSafe") {
    throw "CloudFront frontend did not return the expected application shell."
}
Write-Host "[OK]   CloudFront frontend"

$base = $ApiBaseUrl.TrimEnd("/")
$live = Get-Json "$base/health/live"
if ($live.status -ne "ok") { throw "Live health payload is not ready." }
Write-Host "[OK]   API health/live"

$ready = Get-Json "$base/health/ready"
if ($ready.status -ne "ready") { throw "Ready health payload is not ready." }
Write-Host "[OK]   API health/ready"

$probeFile = Join-Path ([System.IO.Path]::GetTempPath()) "androidsafe-unauthenticated-probe.json"
Set-Content -LiteralPath $probeFile -Value '{"sha256":"0000000000000000000000000000000000000000000000000000000000000000","size_bytes":1}' -Encoding utf8
try {
    Add-Type -AssemblyName System.Net.Http
    $client = [System.Net.Http.HttpClient]::new()
    $payload = [System.IO.File]::ReadAllText($probeFile)
    $content = [System.Net.Http.StringContent]::new($payload, [System.Text.Encoding]::UTF8, "application/json")
    $response = $client.PostAsync("$base/api/v1/scans/upload-url", $content).GetAwaiter().GetResult()
    $unauthenticatedStatus = [int]$response.StatusCode
} finally {
    if ($content) { $content.Dispose() }
    if ($client) { $client.Dispose() }
    Remove-Item -LiteralPath $probeFile -Force -ErrorAction SilentlyContinue
}
if ($LASTEXITCODE -ne 0 -or $unauthenticatedStatus -ne "401") {
    throw "Protected scan intake returned HTTP $unauthenticatedStatus instead of 401 without credentials."
}
Write-Host "[OK]   Protected scan intake rejects unauthenticated requests"

Write-Host "AWS staging public smoke check passed. No authenticated scan was submitted."
