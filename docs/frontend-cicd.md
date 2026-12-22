# Frontend CI/CD

`frontend-deploy.yml` is ready to enable after the staging GitHub environment
contains these non-secret variables:

```text
AWS_DEPLOY_ROLE_ARN
ANDROIDSAFE_FRONTEND_BUCKET
ANDROIDSAFE_CLOUDFRONT_DISTRIBUTION_ID
VITE_API_BASE_URL
VITE_COGNITO_USER_POOL_ID
VITE_COGNITO_CLIENT_ID
```

The AWS role must trust this repository's GitHub OIDC subject and allow only
the frontend bucket's object writes/deletes and CloudFront invalidations. No
long-lived AWS access keys belong in GitHub secrets. The workflow runs only for
frontend-related changes on `main` or when manually dispatched.

Use `deploy/lambda/github-oidc-trust-policy.example.json` for the role trust
relationship and `github-frontend-deploy-policy.example.json` for its scoped
permissions. Replace every placeholder and restrict the trust subject to this
repository's `staging` environment. The read-only command
`scripts/check_aws_staging.ps1` verifies deployed resources before enabling
the workflow.

The workflow uses GitHub's OIDC identity `repo:denisMuso/AndroidSafe:environment:staging`
and audience `sts.amazonaws.com`. If the configure-credentials step reports
`Not authorized to perform sts:AssumeRoleWithWebIdentity`, first verify the
`staging` GitHub Environment and its `AWS_DEPLOY_ROLE_ARN` variable, then run
the read-only AWS role audit from PowerShell:

```powershell
.\scripts\check_github_oidc_role.ps1 -RoleArn $env:AWS_DEPLOY_ROLE_ARN
```

Set `$env:AWS_DEPLOY_ROLE_ARN` to the role ARN before running it. The audit
checks the role trust subject, audience, OIDC provider registration and the
frontend deployment permissions without changing AWS resources or printing
credential values. `workflow_dispatch` defaults to a dry run; enable publishing
only after the dry run succeeds.
