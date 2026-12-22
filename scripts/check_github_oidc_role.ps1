param(
    [Parameter(Mandatory = $true)]
    [string]$RoleArn,
    [string]$Region = $(if ($env:AWS_REGION) { $env:AWS_REGION } else { "us-east-1" }),
    [string]$Repository = "denisMuso/AndroidSafe",
    [string]$EnvironmentName = "staging"
)

$ErrorActionPreference = "Stop"
$issues = [System.Collections.Generic.List[string]]::new()
$expectedIssuer = "token.actions.githubusercontent.com"
$expectedAudience = "sts.amazonaws.com"
$expectedSubject = "repo:$Repository`:environment:$EnvironmentName"

function Invoke-AwsJson([string[]]$Arguments) {
    $raw = & aws @Arguments --output json 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "AWS CLI failed: $($raw -join ' ')"
    }
    return ($raw -join "`n") | ConvertFrom-Json
}

function Get-ConditionValues($Conditions, [string]$Operator, [string]$Claim) {
    if ($null -eq $Conditions) { return @() }
    $operatorProperty = $Conditions.PSObject.Properties[$Operator]
    if ($null -eq $operatorProperty -or $null -eq $operatorProperty.Value) { return @() }
    $claimProperty = $operatorProperty.Value.PSObject.Properties[$Claim]
    if ($null -eq $claimProperty -or $null -eq $claimProperty.Value) { return @() }
    return @($claimProperty.Value)
}

if ($RoleArn -notmatch '^arn:aws:iam::(?<account>\d{12}):role/.+$') {
    throw "RoleArn must be a complete IAM role ARN with a 12-digit account ID."
}
$accountId = $Matches.account
$roleName = ($RoleArn -split '/')[-1]

$identity = Invoke-AwsJson @('sts', 'get-caller-identity')
Write-Host "AWS caller account: $($identity.Account)"
if ($identity.Account -ne $accountId) {
    $issues.Add("Current AWS credentials are for account $($identity.Account), but the role belongs to $accountId.")
}

$role = Invoke-AwsJson @('iam', 'get-role', '--role-name', $roleName)
if ($role.Role.Arn -ne $RoleArn) { $issues.Add("The returned role ARN does not match the supplied ARN.") }
$trust = $role.Role.AssumeRolePolicyDocument
$trustStatements = @($trust.Statement)
$matchingStatement = $trustStatements | Where-Object {
    $_.Effect -eq 'Allow' -and
    @($_.Action) -contains 'sts:AssumeRoleWithWebIdentity' -and
    $_.Principal.Federated -eq "arn:aws:iam::${accountId}:oidc-provider/$expectedIssuer"
} | Select-Object -First 1
if (-not $matchingStatement) {
    $issues.Add("Role trust does not allow AssumeRoleWithWebIdentity from this account's GitHub OIDC provider.")
} else {
    $conditions = $matchingStatement.Condition
    $audienceValues = @(
        (Get-ConditionValues $conditions 'StringEquals' "${expectedIssuer}:aud") +
        (Get-ConditionValues $conditions 'StringLike' "${expectedIssuer}:aud")
    )
    if ($audienceValues -notcontains $expectedAudience) {
        $issues.Add("Role trust audience must include $expectedAudience.")
    }
    $subjectValues = @(
        (Get-ConditionValues $conditions 'StringEquals' "${expectedIssuer}:sub") +
        (Get-ConditionValues $conditions 'StringLike' "${expectedIssuer}:sub")
    )
    $subjectValues = @($subjectValues | Where-Object { $_ })
    if ($subjectValues -notcontains $expectedSubject) {
        $issues.Add("Role trust must allow the exact GitHub subject $expectedSubject.")
    }
}

$providerArn = "arn:aws:iam::${accountId}:oidc-provider/$expectedIssuer"
$providers = Invoke-AwsJson @('iam', 'list-open-id-connect-providers')
$provider = @($providers.OpenIDConnectProviderList | Where-Object { $_.Arn -eq $providerArn }) | Select-Object -First 1
if (-not $provider) {
    $issues.Add("The account has no IAM OIDC provider registered for $expectedIssuer.")
} else {
    $providerDetails = Invoke-AwsJson @('iam', 'get-open-id-connect-provider', '--open-id-connect-provider-arn', $providerArn)
    if (@($providerDetails.ClientIDList) -notcontains $expectedAudience) {
        $issues.Add("The IAM OIDC provider client ID list must include $expectedAudience.")
    }
}

$policyActions = [System.Collections.Generic.List[string]]::new()
$inlinePolicies = Invoke-AwsJson @('iam', 'list-role-policies', '--role-name', $roleName)
foreach ($policyName in @($inlinePolicies.PolicyNames)) {
    $policyResponse = Invoke-AwsJson @('iam', 'get-role-policy', '--role-name', $roleName, '--policy-name', $policyName)
    foreach ($statement in @($policyResponse.PolicyDocument.Statement)) {
        foreach ($action in @($statement.Action)) { $policyActions.Add([string]$action) }
    }
}
$attachedPolicies = Invoke-AwsJson @('iam', 'list-attached-role-policies', '--role-name', $roleName)
foreach ($attached in @($attachedPolicies.AttachedPolicies)) {
    $versions = Invoke-AwsJson @('iam', 'list-policy-versions', '--policy-arn', $attached.PolicyArn)
    $version = @($versions.Versions | Where-Object { $_.IsDefaultVersion }) | Select-Object -First 1
    if ($version) {
        $policyResponse = Invoke-AwsJson @('iam', 'get-policy-version', '--policy-arn', $attached.PolicyArn, '--version-id', $version.VersionId)
        foreach ($statement in @($policyResponse.PolicyVersion.Document.Statement)) {
            foreach ($action in @($statement.Action)) { $policyActions.Add([string]$action) }
        }
    }
}
foreach ($requiredAction in @('s3:ListBucket', 's3:PutObject', 's3:DeleteObject', 'cloudfront:CreateInvalidation')) {
    if (-not ($policyActions | Where-Object { $_ -eq $requiredAction -or $_ -eq '*' })) {
        $issues.Add("Role permissions do not include $requiredAction.")
    }
}

if ($issues.Count) {
    Write-Host "[FAIL] GitHub OIDC deployment-role audit found $($issues.Count) issue(s):" -ForegroundColor Red
    foreach ($issue in $issues) { Write-Host " - $issue" -ForegroundColor Red }
    exit 1
}

Write-Host "[OK] Role ARN, account, GitHub OIDC trust subject/audience, provider registration and required frontend permissions are present." -ForegroundColor Green
Write-Host "This is a read-only configuration check; GitHub must also have the staging environment and matching AWS_DEPLOY_ROLE_ARN variable."
