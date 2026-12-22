param(
    [Parameter(Mandatory=$true)][string]$QueueUrl,
    [int]$VisibilityTimeoutSeconds = 360,
    [int]$ReceiveWaitSeconds = 20,
    [string]$Region = $(if ($env:AWS_REGION) { $env:AWS_REGION } else { "us-east-1" })
)

$ErrorActionPreference = "Stop"
if ($VisibilityTimeoutSeconds -lt 1 -or $VisibilityTimeoutSeconds -gt 43200) { throw "Visibility timeout must be 1..43200 seconds." }
if ($ReceiveWaitSeconds -lt 0 -or $ReceiveWaitSeconds -gt 20) { throw "Receive wait must be 0..20 seconds." }

& aws sqs set-queue-attributes --queue-url $QueueUrl --attributes "VisibilityTimeout=$VisibilityTimeoutSeconds,ReceiveMessageWaitTimeSeconds=$ReceiveWaitSeconds" --region $Region
if ($LASTEXITCODE -ne 0) { throw "SQS queue configuration failed." }
Write-Host "Configured SQS visibility timeout to $VisibilityTimeoutSeconds seconds and long polling to $ReceiveWaitSeconds seconds."
