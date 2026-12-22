# AWS Lambda bridge

AndroidSafe keeps the local filesystem API as the default development runtime.
The optional `androidsafe.aws_bridge` module is the first cloud boundary for a
low-cost deployment:

1. A Lambda/API handler validates scan metadata and requests a short-lived S3
   PUT URL.
2. The browser uploads the APK directly to the private artifact bucket.
3. The handler publishes only the scan identifier, owner, content digest, size,
   bucket and object key to SQS.
4. A private analyzer consumes the message and verifies the S3 object digest
   before analysis.

The bridge never accepts an APK in an SQS message and never uses a user filename
as an object key. The supplied AMD, Drebin and benign archives remain outside
AWS. Only explicitly approved presentation samples may be used for staging.

Install the optional dependency locally with:

```powershell
.venv\Scripts\python -m pip install -e ".[aws]"
```

Required runtime settings are:

```text
AWS_REGION=us-east-1
ANDROIDSAFE_ARTIFACT_BUCKET=androidsafe-artifacts-<unique-suffix>
ANDROIDSAFE_SCAN_QUEUE_URL=https://sqs.us-east-1.amazonaws.com/<account>/<queue>
```

Presigned upload URLs expire in five minutes by default and require the APK
content type plus SSE-S3 header. The artifact bucket must keep Block Public
Access enabled. The Lambda entrypoint is
`androidsafe.aws_lambda.handler` and expects an API Gateway HTTP API payload
version 2.0. It uses the existing PostgreSQL snapshot schema without changing
the migrations. The SQS consumer still must verify the object digest before
invoking the private analyzer.

## Private worker Lambda

The worker entrypoint is `androidsafe.aws_worker.handler`. It accepts the
standard SQS event shape and raises on any record failure so the queue can retry
the batch. It downloads only the content-addressed object after validating the
bucket, key, declared size and SHA-256 digest.

Build the worker package without Docker:

```powershell
.venv\Scripts\python scripts/package_worker.py
```

The worker package does not contain datasets, raw APKs, or model artifacts.
Those must be supplied through a private Lambda layer or private mounted
storage. Required worker settings are:

```text
ANDROIDSAFE_ARTIFACT_BUCKET
ANDROIDSAFE_DATABASE_URL
ANDROIDSAFE_APKTOOL_JAR=/opt/apktool.jar
ANDROIDSAFE_CALIBRATION_ROOT=/opt/calibration/v2
ANDROIDSAFE_MODEL_NAME=logistic_regression
```

Create the private runtime layer only from explicitly selected local paths:

```powershell
.venv\Scripts\python scripts/package_worker_layer.py `
  --apktool .private/tools/apktool_2.12.1.jar `
  --calibration .private/models/calibration/v2 `
  --output deploy/lambda/androidsafe-worker-layer.zip
```

Keep the resulting layer ZIP private; it is intentionally ignored by the
repository artifact guard.

Configure the queue visibility timeout longer than the maximum scan deadline.
Do not delete messages in application code; Lambda's SQS integration handles
acknowledgement after the handler returns successfully.

After the worker ZIP and layer ZIP have been built in Linux/CloudShell, the
repeatable deployment command is:

```powershell
$env:ANDROIDSAFE_SCAN_QUEUE_ARN = "arn:aws:sqs:us-east-1:<account>:AndroidSafeScanQueue"
.\scripts\deploy_worker.ps1
```

The command publishes a new private layer version, updates the worker code and
handler, and creates the SQS event source mapping only when one does not
already exist. It leaves reserved concurrency unchanged by default; pass
\`-ReservedConcurrency 1\` only if the account quota allows it. If AWS rejects
that setting, leave reserved concurrency unset and use the event-source
mapping's maximum concurrency instead. It never uploads datasets, raw APKs,
credentials, or model archives to a public location. Configure the worker's
environment variables, VPC, execution-role permissions, timeout, memory, and
ephemeral storage in the Lambda console before invoking it.

Run the read-only preflight after deployment:

\`\`\`powershell
.\scripts\check_aws_staging.ps1
\`\`\`

The preflight checks AWS identity, resource existence, the worker handler and
runtime, and verifies that SQS visibility is long enough for the worker.

The role templates in `deploy/lambda/` are intentionally examples: replace
`<account-id>` and `<artifact-bucket>` before attaching the execution policy.
The worker needs CloudWatch Logs, read-only access to `incoming/*`, SQS
receive/delete/visibility permissions, and standard VPC network-interface
permissions. It does not need S3 write or public access.
