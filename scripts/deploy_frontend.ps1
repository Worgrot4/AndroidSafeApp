param(
    [string]$Bucket = $env:ANDROIDSAFE_FRONTEND_BUCKET,
    [string]$DistributionId = $env:ANDROIDSAFE_CLOUDFRONT_DISTRIBUTION_ID,
    [string]$ApiBaseUrl = $env:VITE_API_BASE_URL,
    [string]$CognitoUserPoolId = $env:VITE_COGNITO_USER_POOL_ID,
    [string]$CognitoClientId = $env:VITE_COGNITO_CLIENT_ID,
    [string]$Region = $(if ($env:AWS_REGION) { $env:AWS_REGION } else { "us-east-1" })
)

$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($Bucket)) {
    throw "Set ANDROIDSAFE_FRONTEND_BUCKET before deploying."
}
if ([string]::IsNullOrWhiteSpace($DistributionId)) {
    throw "Set ANDROIDSAFE_CLOUDFRONT_DISTRIBUTION_ID before deploying."
}
if ([string]::IsNullOrWhiteSpace($ApiBaseUrl)) {
    throw "Set VITE_API_BASE_URL before deploying."
}
if ([string]::IsNullOrWhiteSpace($CognitoUserPoolId) -or [string]::IsNullOrWhiteSpace($CognitoClientId)) {
    throw "Set VITE_COGNITO_USER_POOL_ID and VITE_COGNITO_CLIENT_ID before deploying."
}

$repo = Split-Path -Parent $PSScriptRoot
$frontend = Join-Path $repo "frontend"
$dist = Join-Path $frontend "dist"

Push-Location $frontend
try {
    $env:VITE_API_BASE_URL = $ApiBaseUrl.TrimEnd('/')
    $env:VITE_API_UPLOAD_MODE = "presigned"
    $env:VITE_COGNITO_USER_POOL_ID = $CognitoUserPoolId
    $env:VITE_COGNITO_CLIENT_ID = $CognitoClientId
    npm ci
    npm run build
}
finally {
    Pop-Location
}

if (-not (Test-Path (Join-Path $dist "index.html"))) {
    throw "Frontend build did not produce frontend/dist/index.html."
}

aws s3 sync $dist "s3://$Bucket" --delete --region $Region
if ($LASTEXITCODE -ne 0) {
    throw "S3 sync failed with exit code $LASTEXITCODE. Check AWS CLI credentials and permissions."
}

aws cloudfront create-invalidation --distribution-id $DistributionId --paths '/*' | Out-Host
if ($LASTEXITCODE -ne 0) {
    throw "CloudFront invalidation failed with exit code $LASTEXITCODE."
}

Write-Host "Frontend deployed to s3://$Bucket and CloudFront invalidation requested."
