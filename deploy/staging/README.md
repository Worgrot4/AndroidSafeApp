# AndroidSafe staging

Verify the private v2 release with the [direct-host runbook](../../docs/local-release.md) before starting the systemd services. The selected model is `logistic_regression`.

The frontend stack serves the dashboard in sample mode. Create a CloudFormation change set from `frontend.yaml` in the staging account and review the resources and costs before execution. Build with `npm --prefix frontend run check`. Sync only `frontend/dist/` to the stack's DashboardBucket output, invalidate `/index.html`, and open DashboardURL in a new session. Run a sample scan, inspect its explanation, and export its JSON. Verify direct unauthenticated S3 reads return 403.

With the API parameters empty, the distribution has one read-only origin. The separate encrypted artifact bucket is private and expires staging objects after seven days. Keep research inputs, ledger files, and feature vectors on the research machine. Provision a verified runtime model privately on the worker.

## Private services

Use `database.yaml` with an existing VPC, two private subnets in different availability zones and the private services' security group. Review its change set separately. RDS manages its admin password in Secrets Manager. Provision a limited application role and inject its TLS connection string as `ANDROIDSAFE_DATABASE_URL` from a separate secret. Apply repository migrations before checking readiness.

The API and worker currently require a shared private filesystem for the queue, owner registry and intake. PostgreSQL mirrors scan metadata. The private S3 bucket alone cannot serve as that filesystem. For a private integration check, run both processes under the same service identity in the same isolated workspace. Start `python -m androidsafe.api`, then `python -m androidsafe.scan_worker --calibration-root .private/models/calibration/v2 --model <selected-model> watch` once a verified bundle exists. Keep the worker on private networking. Send only service status and aggregate counts to the stack log groups.

Check `/health/live` for HTTP process health and `/health/ready` for database connectivity. Use generated APKs for staging verification. An authenticated upload must return 202, survive polling, and yield a terminal result. Verify another owner receives 404 for the scan.

For a private host, install the two systemd units alongside a pinned virtual environment and verified APKTool JAR at the paths in the units. Provision the owner registry inside the shared workspace. Inject the service environment at boot from Secrets Manager using the keys in `service.env.example`. Configure the host log collector to send each unit's journal to its matching log group. Keep the API bound to loopback behind an HTTPS reverse proxy. Keep the worker free of inbound listeners.

For live browser traffic, provision a private HTTPS origin and supply its CloudFront VPC origin ID and TLS hostname as the two frontend stack parameters. The conditional scan behavior disables caching and forwards authorization. Same-origin browser requests require no cross-origin permission headers. Test worker isolation and a complete authenticated scan before enabling the origin. [AWS VPC origin prerequisites](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/private-content-vpc-origins.html)

For rollback, restore the prior dashboard build and invalidate the root document. Stop new intake before draining the worker. Retain the RDS snapshot and manage retained buckets separately when removing staging stacks.

Before creating a change set, run `python scripts/check_staging_templates.py` with PyYAML installed. This checks resource declarations and local references. AWS-side validation, database restore, and a real CloudFront scan are staging acceptance steps. For an internet-facing demo, attach a CloudFront-scoped WAF rule for excessive scan submissions and verify its threshold with generated uploads. Keep authorization headers and request bodies out of WAF logs. Use one worker with the shared private filesystem. After an interruption, reconcile the active scan before resubmission. Automatic leased retries across separate hosts require a shared queue backend.
