![Keeper Security Secrets Manager GitHub Action Header](https://github.com/user-attachments/assets/e770c6fe-66be-4384-81c3-24814678e225)

# Keeper Secrets Manager : GitHub Action

Keeper’s GitHub Actions integration lets DevOps and engineering teams securely pull secrets from Keeper Secrets Manager directly into their CI/CD workflows. By using the ksm-action in a GitHub Actions pipeline, you can fetch credentials, API keys, or files stored in Keeper and inject them as environment variables, workflow outputs, or files on the runner—while keeping them masked from logs. The setup requires a configured Secrets Manager application and a Keeper configuration file stored as a GitHub secret, making it easy to centralize secret management and eliminate hardcoded credentials in pipelines.

## Features

- Retrieve secrets from the Keeper Vault within the Github Actions runner
- Set secret credentials as build arguments or environment variables in Github Actions scripts
- Copy secure files from the Keeper Vault

## Folders

The action works with records in shared folders and in Nested Shared Folders (NSF).
Share each NSF folder with the Secrets Manager application directly.
A share on a parent folder does not extend to its child folders.

To create records with `create-if-missing`, set `folder-uid` to the UID of a shared folder or an NSF folder.
The application needs edit rights on that folder.
The action creates records at the top level of the folder.
It does not accept the UID of a subfolder in a shared folder.
An NSF folder must hold at least one record before the action can create a record in it.

If the folder is read-only, the action fails with a permission error that says the folder is not editable.

## `secrets` input syntax

- The record part of the notation is the record UID or title.
- If you use text from another source in the record part, put a backslash (`\`) before each slash (`/`) and backslash in that text.
  Do not escape the slashes in `keeper://` or the slashes between the parts of the notation.
- Do not use `<` in a label or file name in the notation.
- Use `>` in a label or file name in the notation only in retrieve lines.
- Do not put untrusted text in a label or file name in the notation.

## Store operations

The action reports each failed store operation.
If a store operation fails, the step fails unless `fail-on-store-error` is `false`.
For an existing record, the action can store valid fields even if another field fails validation.

If the action reports `Outcome unknown`, check the target record or folder in Keeper before you run the job again.

With `create-if-missing`, the action creates a record only if all field operations for that record pass validation.
Upload files in a separate step after the record exists.

For `date`, `birthDate`, and `expirationDate`, use ISO 8601 values.
For example, use the date `2024-01-15` or the date-time value `2000-12-31T23:59:59Z`.

## OIDC authentication

The action signs in with a GitHub OIDC token when the Keeper configuration sets `authType` to `oauth`.
This configuration has an application key but no client private key.
If your Keeper configuration uses a client private key, the job does not need `id-token: write` for Keeper.

1. Create the `production` environment in GitHub. Set [deployment protection rules](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments). Allow deployments only from trusted branches or tags.
2. [Create a federated client in Keeper](https://docs.keeper.io/keeperpam/secrets-manager/about/federated-identity-with-oauth-oidc/examples-usage#creating-a-federated-client-device).
   Set the issuer to the exact `iss` value in the job's OIDC token.
   Set the subject to the exact `sub` value in the token, including letter case.
   The default GitHub.com issuer is `https://token.actions.githubusercontent.com`.
   GitHub Enterprise Cloud can [add the enterprise slug](https://docs.github.com/en/enterprise-cloud@latest/actions/reference/security/oidc#customizing-the-issuer-value-for-an-enterprise) to this URL.
3. Store the federated configuration as the `KSM_OIDC_CONFIG` secret in the `production` environment.

Use a workflow such as this one. Replace `AbCdEf1234567890abcdEf` with the UID of a record that the Keeper application can read.

```yaml
name: Read a Keeper secret
on: workflow_dispatch

jobs:
  deploy:
    runs-on: ubuntu-latest
    environment: production
    permissions:
      id-token: write
    steps:
      - uses: Keeper-Security/ksm-action@v2
        with:
          keeper-secret-config: ${{ secrets.KSM_OIDC_CONFIG }}
          secrets: |
            AbCdEf1234567890abcdEf/field/password > env:DB_PASSWORD
```

GitHub requires `id-token: write` to issue a token.
The action requests a new token before each Keeper API request and masks it in logs.
The token audience is `https://<Keeper host from the configuration>`.
Each token request has a time limit of `30_000` ms. This limit includes the reply and any retries.

GitHub.com uses the immutable [subject format](https://docs.github.com/en/actions/reference/security/oidc#immutable-subject-claims) for repositories created, renamed, or transferred after 2026-07-15.
Older repositories can opt in to this format.

| Default subject format | Example `sub` for the `production` environment |
|---|---|
| Previous | `repo:my-org/my-repo:environment:production` |
| Immutable | `repo:my-org@1234567/my-repo@7654321:environment:production` |

Your repository or organization can customize the subject. A job without an environment can also have a different subject.
Use [`github/actions-oidc-debugger`](https://github.com/github/actions-oidc-debugger) in a test job to check the `iss` and `sub` claims.

### OIDC errors

- If the action cannot get a token, check that the job has `id-token: write`. If the job has this permission, check [GitHub Actions status](https://www.githubstatus.com/).
- If Keeper rejects the token, check the issuer, subject, and audience.
- If Keeper denies OIDC access for the client, ask your Keeper administrator to check the federated client settings.

In a store-only step, the action reports these errors but does not fail the step when `fail-on-store-error` is `false`.

## Get Started

- See our [official documentation page](https://docs.keeper.io/en/keeperpam/secrets-manager/integrations/github-actions) for GitHub Actions
- Learn more about [Keeper Secrets Manager](https://docs.keeper.io/en/keeperpam/secrets-manager/overview)
- Learn more about [KeeperPAM](https://docs.keeper.io/en/keeperpam)
