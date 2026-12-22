param(
    [string]$FunctionName = $(if ($env:ANDROIDSAFE_WORKER_FUNCTION) { $env:ANDROIDSAFE_WORKER_FUNCTION } else { "AndroidSafeWorker" }),
    [string]$QueueArn = $env:ANDROIDSAFE_SCAN_QUEUE_ARN,
    [string]$LayerName = $(if ($env:ANDROIDSAFE_WORKER_LAYER) { $env:ANDROIDSAFE_WORKER_LAYER } else { "AndroidSafeWorkerRuntime" }),
    [string]$Region = $(if ($env:AWS_REGION) { $env:AWS_REGION } else { "us-east-1" }),
    [int]$TimeoutSeconds = 300,
    [int]$MemorySize = 2048,
    [Nullable[int]]$ReservedConcurrency = $null,
    [string]$WorkerZip = "$PSScriptRoot\..\deploy\lambda\androidsafe-worker.zip",
    [string]$LayerZip = "$PSScriptRoot\..\deploy\lambda\androidsafe-worker-layer.zip",
    [string]$CodeS3Bucket = $env:ANDROIDSAFE_DEPLOY_BUCKET,
    [string]$CodeS3Key = $env:ANDROIDSAFE_WORKER_CODE_S3_KEY
)

$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($QueueArn)) {
    throw "Set ANDROIDSAFE_SCAN_QUEUE_ARN before deploying the worker."
}
if ($TimeoutSeconds -lt 1 -or $TimeoutSeconds -gt 900) { throw "Lambda timeout must be 1..900 seconds." }
if ($MemorySize -lt 128 -or $MemorySize -gt 10240) { throw "Lambda memory must be 128..10240 MB." }
if ($null -ne $ReservedConcurrency -and $ReservedConcurrency -lt 0) { throw "Reserved concurrency cannot be negative." }
foreach ($path in @($WorkerZip, $LayerZip)) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        throw "Missing private deployment artifact: $path"
    }
}

function Invoke-AwsJson([string[]]$Arguments) {
    $result = & aws @Arguments --region $Region | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0) { throw "AWS CLI command failed." }
    return $result
}

# Fail before publishing a new private layer if the target function has not
# been created yet. This keeps the script repeatable and avoids orphaned layer
# versions when AWS setup is incomplete.
$null = Invoke-AwsJson @("lambda", "get-function", "--function-name", $FunctionName, "--output", "json")

$layer = Invoke-AwsJson @(
    "lambda", "publish-layer-version", "--layer-name", $LayerName,
    "--description", "Private AndroidSafe APKTool and v2 calibration runtime",
    "--zip-file", "fileb://$([IO.Path]::GetFullPath($LayerZip))",
    "--compatible-runtimes", "python3.12", "--compatible-architectures", "x86_64",
    "--output", "json"
)

$workerPath = [IO.Path]::GetFullPath($WorkerZip)
if ($CodeS3Bucket -or $CodeS3Key) {
    if ([string]::IsNullOrWhiteSpace($CodeS3Bucket) -or [string]::IsNullOrWhiteSpace($CodeS3Key)) {
        throw "Set both ANDROIDSAFE_DEPLOY_BUCKET and ANDROIDSAFE_WORKER_CODE_S3_KEY when using S3 deployment."
    }
    & aws s3 cp $workerPath "s3://$CodeS3Bucket/$CodeS3Key" --sse AES256 --region $Region | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Worker ZIP upload failed." }
    & aws lambda update-function-code --function-name $FunctionName --s3-bucket $CodeS3Bucket --s3-key $CodeS3Key --region $Region | Out-Null
} else {
    & aws lambda update-function-code --function-name $FunctionName --zip-file "fileb://$workerPath" --region $Region | Out-Null
}
if ($LASTEXITCODE -ne 0) { throw "Worker Lambda code update failed." }

& aws lambda update-function-configuration --function-name $FunctionName --handler androidsafe.aws_worker.handler --runtime python3.12 --layers $layer.LayerVersionArn --timeout $TimeoutSeconds --memory-size $MemorySize --region $Region | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Worker Lambda configuration update failed." }

if ($null -ne $ReservedConcurrency) {
    if ($ReservedConcurrency -lt 0) { throw "Reserved concurrency cannot be negative." }
    & aws lambda put-function-concurrency --function-name $FunctionName --reserved-concurrent-executions $ReservedConcurrency --region $Region | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Worker reserved concurrency update failed." }
} else {
    Write-Host "Reserved concurrency unchanged; pass -ReservedConcurrency explicitly when the account quota permits it."
}

$existing = aws lambda list-event-source-mappings --function-name $FunctionName --event-source-arn $QueueArn --region $Region --output json | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw "Could not inspect SQS event-source mappings." }
if (-not $existing.EventSourceMappings -or $existing.EventSourceMappings.Count -eq 0) {
    & aws lambda create-event-source-mapping --function-name $FunctionName --event-source-arn $QueueArn --batch-size 1 --enabled --region $Region | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "SQS event-source mapping creation failed." }
    Write-Host "Created SQS event-source mapping with batch size 1."
} else {
    Write-Host "SQS event-source mapping already exists; left it unchanged."
}

Write-Host "Worker code, private layer, and SQS mapping deployed for $FunctionName."
