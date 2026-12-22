param(
    [Parameter(Mandatory=$true)][string]$ApiFunction,
    [Parameter(Mandatory=$true)][string]$WorkerFunction,
    [Parameter(Mandatory=$true)][string]$QueueName,
    [Parameter(Mandatory=$true)][string]$DeadLetterQueueName,
    [Parameter(Mandatory=$true)][string]$AlarmSnsArn,
    [string]$Region = $(if ($env:AWS_REGION) { $env:AWS_REGION } else { "us-east-1" })
)

$ErrorActionPreference = "Stop"
$common = @("--period", "300", "--evaluation-periods", "1", "--datapoints-to-alarm", "1", "--treat-missing-data", "notBreaching", "--alarm-actions", $AlarmSnsArn, "--region", $Region)

function Put-Alarm([string[]]$Arguments) {
    & aws cloudwatch put-metric-alarm @Arguments
    if ($LASTEXITCODE -ne 0) { throw "CloudWatch alarm creation failed." }
}

Put-Alarm (@("--alarm-name", "AndroidSafe-$ApiFunction-Errors", "--alarm-description", "API Lambda errors", "--namespace", "AWS/Lambda", "--metric-name", "Errors", "--dimensions", "Name=FunctionName,Value=$ApiFunction", "--statistic", "Sum", "--threshold", "0", "--comparison-operator", "GreaterThanThreshold") + $common)
Put-Alarm (@("--alarm-name", "AndroidSafe-$WorkerFunction-Errors", "--alarm-description", "worker Lambda errors", "--namespace", "AWS/Lambda", "--metric-name", "Errors", "--dimensions", "Name=FunctionName,Value=$WorkerFunction", "--statistic", "Sum", "--threshold", "0", "--comparison-operator", "GreaterThanThreshold") + $common)
Put-Alarm (@("--alarm-name", "AndroidSafe-$QueueName-Visible", "--alarm-description", "scan queue backlog", "--namespace", "AWS/SQS", "--metric-name", "ApproximateNumberOfMessagesVisible", "--dimensions", "Name=QueueName,Value=$QueueName", "--statistic", "Maximum", "--threshold", "0", "--comparison-operator", "GreaterThanThreshold") + $common)
Put-Alarm (@("--alarm-name", "AndroidSafe-$DeadLetterQueueName-Visible", "--alarm-description", "dead-letter queue backlog", "--namespace", "AWS/SQS", "--metric-name", "ApproximateNumberOfMessagesVisible", "--dimensions", "Name=QueueName,Value=$DeadLetterQueueName", "--statistic", "Maximum", "--threshold", "0", "--comparison-operator", "GreaterThanThreshold") + $common)
Write-Host "Created or updated four AndroidSafe staging alarms."
