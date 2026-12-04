# Changelog

All notable changes to this project are documented in this file. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). Before 1.0.0, an incompatible change
bumps the minor version.

## 0.3.0 (2026-12-04)

### Added

- `conative_arm_nsg_inbound_allow_rule` and `conative_arm_nsg_outbound_allow_rule`: Allow rules in an Azure
  network security group that pick their own priority. Create takes the lowest free priority of the rule's
  direction from 100 to 4094 with a create-only write and tries again when another writer takes it first, so
  several configurations can add rules to one shared group at the same time. A rule of the same name
  that already exists is never adopted or changed; it can be imported. Update, import and destroy are supported. The create-only write relies on Azure behaviour that
  Microsoft does not document, measured on API version `2024-07-01`.
- The `arm` provider setting, with `access_token`: a Microsoft Entra token for
  `https://management.azure.com/.default`, required only when an `arm` resource is used.
- `moved` blocks from `azapi_resource` and `azurerm_network_security_rule` into both resources (Terraform 1.8 or
  later): the rule keeps its priority and nothing is written to Azure.
- A `name` or `network_security_group_id` that is known only after apply is planned as an update in place. When
  it turns out to differ, the apply stops before any write and the next plan replaces the rule. A replacement
  that creates the new rule before it destroys the old one, as under `create_before_destroy`, fails with "A
  security rule with this name already exists" and leaves the rule in place.
- A create whose write may have reached Azure before it failed says that the rule may exist and gives its ID.
- A `moved` block for a rule that does not exist in Azure is refused with "Cannot move the security rule"
  instead of dropping the resource from state.
- Create, update and destroy wait out a busy group (`429`, `503`, `AnotherOperationInProgress` or an operation
  superseded by another one) until their timeout, and the
  error at the timeout names Azure's last busy answer.
- A create that got no answer from Azure, or that Terraform interrupted, reports "Cannot create the security
  rule" rather than "Azure rejected the security rule" or that the time ran out.

## 0.2.3 (2026-11-21)

### Changed

- Documentation: the permissions for an order are narrower. A test against Azure, with an identity that held
  exactly the documented data actions and with each one removed in turn, showed that Key Vault authorises
  every request to the pending-operation endpoint (`/certificates/<name>/pending`), whether it reads it,
  deletes a finished record, cancels or deletes an operation in progress, or merges the issued chain, as
  `certificates/create/action` alone. `certificates/update/action` and `certificates/delete` are neither
  needed nor sufficient for it, and are no longer listed for an order. Ordering and renewing need
  `certificates/read` and `certificates/create/action` on the certificate and `keys/read` and
  `keys/sign/action` on the account key. Identities that hold the wider 0.2.2 set keep working.
- The Key Vault test double requires only `certificates/create/action` for every request to a pending
  operation, as Key Vault does. The acceptance tests run an order with exactly the narrower set, show that
  an order succeeds without `certificates/update/action` and `certificates/delete`, and run a destroy with
  `revoke_on_destroy = true` with exactly the data actions the guide lists for it.

### Fixed

- Documentation: destroy with `revoke_on_destroy = true` also needs `keys/read` on the account key, which
  the 0.2.2 documentation omitted; without it the destroy fails with a 403 that names it.
- Documentation: with `dns_propagation_check = false`, validation can race DNS propagation and an apply can
  fail because the challenge record is not served yet; the guide now says so and suggests running the apply
  again.
- Documentation: the guide's section on how consumers pick up a new version records the delays observed in
  one deployment for Azure Container Apps (minutes) and Azure Front Door (hours, skipping an intermediate
  version).

## 0.2.2 (2026-11-21)

### Fixed

- Documentation: `conative_acme_certificate` with a `registration_id` that is not known at plan, because the
  registration is created or replaced in the same run, was documented as always ordering a new certificate.
  It does not: the plan shows an in-place update with `version`, `issued_version`, `thumbprint`, `not_after`
  and `certificate_pem` unknown, Terraform plans the certificate again during apply with the known
  `registration_id`, and the provider orders only when the authority (`server_url`), the names or the key
  type change or a renewal is due. Otherwise the apply sends nothing to Key Vault, DNS or the authority and
  only records the state. This also means that an `import` block for an existing certificate works in the
  same run that creates its registration; the guide's import section now says so. Acceptance tests cover
  these cases.
- Documentation: the permissions for an order now list `keys/read` on the account key, which the signer
  needs, and every data action that Key Vault may check when a pending operation is deleted:
  `certificates/create/action`, `certificates/update/action` and `certificates/delete`. Microsoft's REST
  reference names the update permission for that request, but Key Vault authorises the pending-operation
  endpoint differently from it (a read needs `certificates/create/action`), so all three are listed.
  *Key Vault Certificates Officer* grants them all.

### Changed

- A plan in which a value that decides whether to order is not known yet (for example `registration_id`)
  no longer reads the certificate's versions or the DNS zones; the plan that Terraform makes during apply
  does, if it orders. Such a plan therefore no longer needs zone read access when no order happens.
- The Key Vault test double requires `certificates/create/action`, `certificates/update/action` and
  `certificates/delete` to delete a pending operation, and an acceptance test runs orders with exactly the
  data actions the guide lists, so the documented permissions and the tests cannot drift apart.

## 0.2.1 (2026-11-21)

### Fixed

- `conative_acme_certificate`: a plan in which an order is due no longer needs write rights in Key Vault.
  The plan read the certificate's pending operation, and Key Vault authorises every request to that
  endpoint (`/certificates/<name>/pending`), even a read, as `certificates/create/action`. With an
  identity that may only read certificates, such as one with *Key Vault Reader*, the plan failed with
  `403 Forbidden`. Plan and refresh now only read the certificate and its versions (`certificates/read`)
  and show the in-place update with the new version's attributes unknown. The pending operation is read
  and handled only at apply, before the order: a finished record is deleted as before, a leftover of an
  earlier failed run is cancelled, and an operation in progress for another issuer fails the apply with
  an error that names the issuer, before anything is written. Plans in which nothing is due were not
  affected.
- The DNS propagation check fails at once, instead of after `dns_propagation_timeout`, when every name
  server of a zone answers SERVFAIL or REFUSED without the authoritative-answer flag in the first round,
  which is what a DNS-intercepting proxy may do. Such answers now always come with the hint to set
  `dns_propagation_check = false`; before, a SERVFAIL without the flag was reported without it. When a
  name server has several addresses, the check tries the next one after such an answer.
- Documentation: the permissions table says that a plan, also one with an order due, needs only
  `certificates/read` in Key Vault, and that the pending-operation endpoint needs
  `certificates/create/action` and is used only at apply. The guide has a new section on how consumers
  such as Azure Container Apps and Azure Front Door pick up a new version.

## 0.2.0 (2026-11-21)

### Added

- Provider settings `acme` with `key_vault_access_token` and `resource_manager_access_token` (both
  sensitive; never stored or logged), `dns_propagation_check` (default `true`) and
  `dns_propagation_timeout` (a duration from `10s` to `30m`, default `2m`). The settings are required
  only when an ACME resource is used, and the Resource Manager token only when an order runs for names
  that an `azure_dns` block serves.
- Resource `conative_acme_registration`: an account with an ACME certificate authority whose key is a
  Key Vault key; every request is signed by Key Vault. Importable as `server_url|account_key_id`.
  Refreshing and planning never sign.
- Resource `conative_acme_certificate`: a certificate in Key Vault issued through DNS-01 challenges in
  Azure DNS and Cloudflare, in one order if needed. The private key is generated in Key Vault and never
  stored in the state. Renewal updates the resource in place and adds a new version to the same Key
  Vault certificate.
  - `cloudflare.api_token` is a write-only argument and needs Terraform 1.11 or later. It is optional:
    it is needed only when an order runs, and a plan in which an order is due without it fails with an
    error that names the block. A read-only token can plan but not apply.
  - Refresh and plan only read, with read-only rights in Key Vault, and never sign. A plan in which an
    order is due also reads the DNS zones.
  - A changed `registration_id` that points at another certificate authority URL orders a new
    certificate; another account at the same URL only updates the state.
  - Importable by the versionless Key Vault certificate ID, including a certificate issued elsewhere
    and one without a subject common name. The first apply after an import records the arguments that
    Key Vault cannot report and sends no request; the plan after that is empty. The first renewal moves
    the certificate to a key generated in Key Vault.
  - A different spelling of `key_vault_url` (a trailing `/`, the case of the host) is never a change.
  - The propagation check waits five seconds, then queries the zone's authoritative name servers
    directly over UDP (TCP when truncated) without recursion, trusts only answers with the
    authoritative-answer flag, and polls until `dns_propagation_timeout`. It needs direct access to
    port 53 and does not work behind a DNS-intercepting proxy; turn it off with
    `dns_propagation_check = false`, which still waits five seconds before the authority validates.
  - Only a pending operation that is in progress blocks an order. The record Key Vault keeps after an
    operation has finished (for example from the `Self` issuer) is ignored or deleted, so such a
    certificate can be renewed in place.
  - Certificates whose names share a challenge record name can be ordered at the same time.
  - Destroy with `revoke_on_destroy = true` revokes with the account that ordered the certificate, also
    when `registration_id` has moved to another account at the authority since.
  - A failed first order keeps the Key Vault certificate, without an issued version, so that the next
    apply reuses it; the error explains how to remove it if you abandon the configuration.
  - DEBUG logs of each step of an order (name servers, authorizations, finalization, revocation), never
    with a secret or a TXT record value.
- The Key Vault URL, key IDs and import IDs of the ACME resources must name a vault under
  `vault.azure.net` with a vault name of 3 to 24 letters, digits or hyphens; access tokens are sent to no
  other host.
- A guide to the ACME resources, with the minimum Azure RBAC per operation, and documentation of the
  `acme` settings with the [`co-native-ab/azidentity`](https://registry.terraform.io/providers/co-native-ab/azidentity)
  provider as the token source.

## 0.1.1 (2026-11-21)

### Security

- Updated dependencies to address vulnerabilities reported by `govulncheck`:
  - `google.golang.org/grpc` 1.83.2, which fixes GO-2026-6443.
  - `golang.org/x/net` v0.63.0, which fixes GO-2026-6603, GO-2026-6611, GO-2026-6612 and GO-2026-6617.
  - Go 1.27.4, which fixes GO-2026-6859 in `net/http`.

## 0.1.0 (2026-11-21)

### Added

- Provider settings `azuresql` with `server`, `access_token` (sensitive; never stored or logged) and
  `retry_timeout`. The settings are required only when an Azure SQL resource or data source is used.
- Resource `conative_azuresql_database_user`: a contained database user for a Microsoft Entra
  application, user or group, created from its ID without a directory lookup. Importable as
  `database/name`.
- Resource `conative_azuresql_database_role_member`: membership of a user in one fixed database
  role. Importable as `database/role/member`.
- Resource `conative_azuresql_database_permission`: one `GRANT` or `DENY` of a permission on a database
  or a schema. Importable as `database/principal/STATE/PERMISSION[/schema]`.
- Data sources `conative_azuresql_database_user` and `conative_azuresql_database_users` to look up
  database users.
- Documentation, including a guide to the Azure SQL resources.
- Documentation of how to supply the access token with the ephemeral resources of the
  [`co-native-ab/azidentity`](https://registry.terraform.io/providers/co-native-ab/azidentity) provider,
  the recommended source, or from an ephemeral variable.
