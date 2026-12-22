# AndroidSafe AWS staging runbook

This is the repeatable, low-cost deployment path for the current staging
account. It keeps the frontend public through CloudFront while the scan API,
worker, database, queue, and APK artifacts remain protected by their own
controls. Never place the supplied research archives or raw APKs in GitHub,
CloudFront, or a public S3 prefix.

## Read-only preflight

From PowerShell, configure only non-secret resource identifiers:

\`\`\`powershell
$env:AWS_REGION = "us-east-1"
$env:ANDROIDSAFE_FRONTEND_BUCKET = "<frontend-bucket>"
$env:ANDROIDSAFE_CLOUDFRONT_DISTRIBUTION_ID = "<distribution-id>"
$env:ANDROIDSAFE_ARTIFACT_BUCKET = "<artifact-bucket>"
$env:ANDROIDSAFE_SCAN_QUEUE_URL = "<queue-url>"
$env:ANDROIDSAFE_SCAN_QUEUE_ARN = "<queue-arn>"
$env:ANDROIDSAFE_DATABASE_IDENTIFIER = "androidsafe-postgres"
.\scripts\check_aws_staging.ps1
\`\`\`

The check is read-only. It validates AWS identity, S3 and CloudFront
resources, both Lambdas, the worker handler/runtime, RDS, SQS visibility, and
the worker's enabled batch-one event-source mapping.

## Frontend release

Build, upload, and invalidate CloudFront:

\`\`\`powershell
$env:ANDROIDSAFE_FRONTEND_BUCKET = "<frontend-bucket>"
$env:ANDROIDSAFE_CLOUDFRONT_DISTRIBUTION_ID = "<distribution-id>"
$env:VITE_API_BASE_URL = "<api-gateway-base-url>"
.\scripts\deploy_frontend.ps1
\`\`\`

The script uploads only \`frontend/dist\`, deletes obsolete frontend objects,
and requests a \`/*\` invalidation. It does not upload backend code, datasets,
credentials, or APKs. A successful S3 upload is not complete until the
invalidation reaches \`Completed\`.

## Worker release

Build the Linux-compatible worker ZIP and private layer in CloudShell, copy
them into \`deploy/lambda/\` in the deployment checkout, then run:

\`\`\`powershell
$env:ANDROIDSAFE_SCAN_QUEUE_ARN = "<queue-arn>"
.\scripts\deploy_worker.ps1
\`\`\`

The script publishes a new private layer, updates the worker code and handler,
and preserves an existing mapping. Reserved concurrency is unchanged unless
explicitly passed; this avoids failing accounts whose Lambda quota requires a
larger unreserved floor. Use the mapping's maximum concurrency as the
low-cost throttle.

## Public smoke check

Before an authenticated scan, verify the public edge, health endpoints, and
protected intake behavior:

~~~powershell
$env:ANDROIDSAFE_FRONTEND_URL = "https://<distribution>.cloudfront.net/"
$env:VITE_API_BASE_URL = "https://<api-id>.execute-api.us-east-1.amazonaws.com"
.\scripts\smoke_aws_staging.ps1
~~~

This check submits no APK, does not require an operator token, and confirms
that scan intake returns HTTP 401 when credentials are absent.

## Cognito migration path

The frontend supports Cognito username/password sign-in in live mode. Set these
public configuration values before building; they are not credentials:

```powershell
$env:VITE_COGNITO_USER_POOL_ID = "<user-pool-id>"
$env:VITE_COGNITO_CLIENT_ID = "<browser-app-client-id>"
```

The browser app client must have no client secret. User credentials and JWTs
remain in memory only and are cleared when the page reloads or the user selects
sample mode. The API Gateway protected routes validate the JWT issuer and
audience. Keep the operator-token fallback only for local development.

For local development, the API can use the short-lived operator bearer token
when `ANDROIDSAFE_API_GATEWAY_JWT_ENABLED` is unset or `false`. In staging,
attach an API Gateway JWT authorizer to every protected route, then set
`ANDROIDSAFE_API_GATEWAY_JWT_ENABLED=true` on `AndroidSafeApi`. In this mode,
the handler accepts only API Gateway-validated JWT claims and fails closed if
those claims are absent; it never falls back to the operator token. Verify the
authorizer and route attachment before enabling the flag, then remove the
`ANDROIDSAFE_API_TOKEN` environment variable from the staging function.

## Acceptance

1. Check \`/health/live\` and \`/health/ready\` through API Gateway.
2. Use the dashboard's live connection with an approved short-lived
   credential, or demo mode for presentation-only screenshots.
3. Upload only a generated or explicitly approved presentation APK.
4. Confirm the scan reaches a terminal state and the SQS queue and DLQ are
   empty afterward.
5. Inspect CloudWatch logs for status, identifiers, and timings only; never
   log authorization headers, database URLs, APK bytes, or private model data.
6. Stop RDS when the staging session ends and review the account budget.

Future code changes are not deployed automatically by a normal Git push.
Run the frontend deployment script after a verified frontend build, or enable
the scoped GitHub OIDC workflow described in \`docs/frontend-cicd.md\`.
