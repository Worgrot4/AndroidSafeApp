# AWS staging operations checklist

This is the low-cost staging posture for AndroidSafe. It assumes one API
Lambda, one worker Lambda, one private RDS instance, one SQS queue, private S3
artifacts, and CloudFront for the static frontend.

## Before enabling live scans

- Confirm S3 Block Public Access is enabled on both buckets.
- Confirm the artifact bucket allows only the API and worker roles.
- Confirm RDS is not publicly accessible and accepts port 5432 only from the
  Lambda security group.
- Set the SQS visibility timeout above the worker Lambda timeout. Start with a
  300-second worker timeout and at least a 360-second queue visibility timeout.
- Set worker event-source batch size to 1 until failure and retry behavior has
  been demonstrated.
- Prefer reserved concurrency 1 for the first presentation deployment when
  the account quota permits it. If AWS rejects it because the account's
  unreserved-concurrency floor is higher, leave reserved concurrency unset
  and cap the SQS event-source mapping with \`MaximumConcurrency=1\` or \`2\`.
- Do not place datasets, raw APK archives, or private model source material in
  either public frontend storage or GitHub.

## Low-cost defaults

- Use one `db.t4g.micro` RDS instance for staging and stop it when not presenting.
- Use 256–1024 MB API memory and 1024–2048 MB worker memory after measuring a
  generated APK scan.
- Keep CloudWatch log retention at 7–14 days.
- Do not enable WAF managed rules or RDS Proxy until traffic requires them;
  both can add recurring cost.
- Use the S3 gateway endpoint for private-subnet S3 access. Avoid paid NAT
  gateways for this staging path.
- Review Billing, Cost Explorer, and the account budget after every demo.

## CloudWatch checks

Create alarms for:

- API Lambda `Errors` greater than zero over 5 minutes.
- Worker Lambda `Errors` greater than zero over 5 minutes.
- SQS `ApproximateNumberOfMessagesVisible` greater than zero for 10 minutes.
- SQS dead-letter queue visible messages greater than zero.
- RDS `DatabaseConnections` or `CPUUtilization` sustained above the staging
  threshold selected by the team.

The queue setting can be applied explicitly with:

```powershell
.\scripts\configure_sqs_staging.ps1 -QueueUrl $env:ANDROIDSAFE_SCAN_QUEUE_URL
```

After an SNS email topic is confirmed, create the four Lambda/SQS alarms with:

```powershell
.\scripts\create_cloudwatch_alarms.ps1 `
  -ApiFunction AndroidSafeApi `
  -WorkerFunction AndroidSafeWorker `
  -QueueName AndroidSafeScanQueue `
  -DeadLetterQueueName AndroidSafeScanDLQ `
  -AlarmSnsArn "arn:aws:sns:us-east-1:<account-id>:<topic>"
```

The example uses a five-minute evaluation window for staging. These commands
update only the named queue and alarms; they do not create NAT,
RDS Proxy, WAF, or other recurring-cost resources.

Keep alarm notifications private. Never include authorization headers, bearer
tokens, database URLs, APK bytes, or raw model outputs in logs.

## Acceptance path

1. Run `scripts/check_aws_staging.ps1`.
2. Verify `/health/live` and `/health/ready` through API Gateway.
3. Upload only a generated presentation APK.
4. Confirm the object appears under the private `incoming/` prefix.
5. Confirm one SQS message is consumed and no DLQ message appears.
6. Confirm the scan reaches a terminal state in the dashboard.
7. Confirm the CloudFront invalidation completes after a frontend change.
8. Remove the presentation artifact after verification if retention policy
   permits, and stop the RDS instance when the staging session ends.
