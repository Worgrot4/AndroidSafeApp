param(
    [string]$Bucket = $(if ($env:ANDROIDSAFE_ARTIFACT_BUCKET) { $env:ANDROIDSAFE_ARTIFACT_BUCKET } else { "androidsafe-artifacts-20261211" }),
    [string]$AllowedOrigin = $(if ($env:ANDROIDSAFE_FRONTEND_URL) { $env:ANDROIDSAFE_FRONTEND_URL } else { "https://dfws01yr46qpv.cloudfront.net" }),
    [string]$Region = $(if ($env:AWS_REGION) { $env:AWS_REGION } else { "us-east-1" })
)

$ErrorActionPreference = "Stop"
if ([string]::IsNullOrWhiteSpace($Bucket) -or [string]::IsNullOrWhiteSpace($AllowedOrigin)) {
    throw "Bucket and allowed origin are required."
}

$configuration = @{
    CORSRules = @(
        @{
            AllowedOrigins = @($AllowedOrigin.TrimEnd('/'))
            AllowedMethods = @("PUT", "HEAD")
            AllowedHeaders = @("*")
            ExposeHeaders = @("ETag")
            MaxAgeSeconds = 300
        }
    )
} | ConvertTo-Json -Depth 5

$configPath = Join-Path ([IO.Path]::GetTempPath()) "androidsafe-artifact-cors.json"
try {
    [IO.File]::WriteAllText($configPath, $configuration, [Text.UTF8Encoding]::new($false))
    & aws s3api put-bucket-cors --bucket $Bucket --cors-configuration "file://$configPath" --region $Region
    if ($LASTEXITCODE -ne 0) { throw "AWS rejected the artifact bucket CORS configuration." }
    Write-Host "Configured private artifact upload CORS for $AllowedOrigin."
}
finally {
    Remove-Item -LiteralPath $configPath -Force -ErrorAction SilentlyContinue
}
