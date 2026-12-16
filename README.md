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

## Store operations

The action reports failed store operations and fails the step unless `fail-on-store-error` is `false`.
For an existing record, the action can store valid fields even if another field fails validation.

To create a record with `create-if-missing`, all field operations for that record must pass validation.
Upload files in a separate step after the record exists.

For `date`, `birthDate`, and `expirationDate`, use an ISO 8601 calendar date such as `2024-01-15` or a date-time value such as `2000-12-31T23:59:59Z`.

## Get Started

- See our [official documentation page](https://docs.keeper.io/en/keeperpam/secrets-manager/integrations/github-actions) for GitHub Actions
- Learn more about [Keeper Secrets Manager](https://docs.keeper.io/en/keeperpam/secrets-manager/overview)
- Learn more about [KeeperPAM](https://docs.keeper.io/en/keeperpam)
