param(
    [string]$Region = $(if ($env:AWS_REGION) { $env:AWS_REGION } else { "us-east-1" }),
    [string]$FrontendBucket = $env:ANDROIDSAFE_FRONTEND_BUCKET,
    [string]$DistributionId = $env:ANDROIDSAFE_CLOUDFRONT_DISTRIBUTION_ID,
    [string]$ApiFunction = $(if ($env:ANDROIDSAFE_API_FUNCTION) { $env:ANDROIDSAFE_API_FUNCTION } else { "AndroidSafeApi" }),
    [string]$WorkerFunction = $(if ($env:ANDROIDSAFE_WORKER_FUNCTION) { $env:ANDROIDSAFE_WORKER_FUNCTION } else { "AndroidSafeWorker" }),
    [string]$ArtifactBucket = $env:ANDROIDSAFE_ARTIFACT_BUCKET,
    [string]$QueueUrl = $env:ANDROIDSAFE_SCAN_QUEUE_URL,
    [string]$QueueArn = $env:ANDROIDSAFE_SCAN_QUEUE_ARN,
    [string]$DatabaseIdentifier = $(if ($env:ANDROIDSAFE_DATABASE_IDENTIFIER) { $env:ANDROIDSAFE_DATABASE_IDENTIFIER } elseif ($env:ANDROIDSAFE_RDS_IDENTIFIER) { $env:ANDROIDSAFE_RDS_IDENTIFIER } else { "androidsafe-postgres" })
)

$ErrorActionPreference = "Stop"
$failures = 0

function Check-Value([string]$Name, [string]$Value) {
    if ([string]::IsNullOrWhiteSpace($Value)) { Write-Host "[SKIP] $Name is not configured"; return $false }
    return $true
}

function Invoke-Check([string]$Name, [scriptblock]$Command) {
    try {
        & $Command
        if ($LASTEXITCODE -ne 0) { throw "AWS CLI exited with code $LASTEXITCODE" }
        Write-Host "[OK]   $Name"
    }
    catch { Write-Host "[FAIL] $Name - $($_.Exception.Message)"; $script:failures++ }
}

Invoke-Check "AWS identity" { aws sts get-caller-identity --output json | Out-Null }
if (Check-Value "frontend bucket" $FrontendBucket) {
    Invoke-Check "frontend bucket exists" { aws s3api head-bucket --bucket $FrontendBucket --region $Region }
}
if (Check-Value "CloudFront distribution" $DistributionId) {
    Invoke-Check "CloudFront distribution exists" { aws cloudfront get-distribution --id $DistributionId --output json | Out-Null }
}
Invoke-Check "API Lambda exists" { aws lambda get-function --function-name $ApiFunction --region $Region --output json | Out-Null }
if (Check-Value "worker function" $WorkerFunction) {
    Invoke-Check "worker Lambda exists" { aws lambda get-function --function-name $WorkerFunction --region $Region --output json | Out-Null }
    Invoke-Check "worker handler and runtime" {
        $configuration = aws lambda get-function-configuration --function-name $WorkerFunction --region $Region --output json | ConvertFrom-Json
        if ($configuration.Handler -ne "androidsafe.aws_worker.handler") { throw "Unexpected worker handler: $($configuration.Handler)" }
        if ($configuration.Runtime -ne "python3.12") { throw "Unexpected worker runtime: $($configuration.Runtime)" }
        if ([int]$configuration.Timeout -lt 1) { throw "Worker timeout is invalid." }
    }
}
if (Check-Value "artifact bucket" $ArtifactBucket) {
    Invoke-Check "artifact bucket exists" { aws s3api head-bucket --bucket $ArtifactBucket --region $Region }
}
if (Check-Value "queue URL" $QueueUrl) {
    Invoke-Check "scan queue exists" {
        $queue = aws sqs get-queue-attributes --queue-url $QueueUrl --attribute-names All --region $Region --output json | ConvertFrom-Json
        if ([int]$queue.Attributes.VisibilityTimeout -lt 300) { throw "Queue visibility timeout must be at least 300 seconds." }
    }
}
if (Check-Value "queue ARN" $QueueArn) {
    Invoke-Check "worker SQS mapping enabled" {
        $mappings = aws lambda list-event-source-mappings --function-name $WorkerFunction --event-source-arn $QueueArn --region $Region --output json | ConvertFrom-Json
        if (-not $mappings.EventSourceMappings -or $mappings.EventSourceMappings.Count -eq 0) { throw "No worker mapping exists for the configured queue." }
        $mapping = $mappings.EventSourceMappings | Select-Object -First 1
        if ($mapping.State -ne "Enabled") { throw "Worker SQS mapping is $($mapping.State)." }
        if ([int]$mapping.BatchSize -ne 1) { throw "Expected batch size 1, found $($mapping.BatchSize)." }
    }
}
Invoke-Check "RDS instance exists" { aws rds describe-db-instances --db-instance-identifier $DatabaseIdentifier --region $Region --output json | Out-Null }

if ($failures -gt 0) { throw "$failures AWS staging check(s) failed." }
Write-Host "Read-only AWS staging preflight passed."
