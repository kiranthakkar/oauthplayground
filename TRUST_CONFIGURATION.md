# Trust Configuration

The approved UI has a provider selector in the left sidebar, then that provider's
capabilities. OCI IAM Domains exposes ID-JAG inbound, ID-JAG outbound, JWT → OAuth /
UPST and JWT → RPST. These are views of shared
IdentityPropagationTrust records, not separate resources or an exclusive type.
Only installed trusted adapters appear. No Okta adapter is implied.

## Classification and filtering

- ID-JAG inbound: JWT, idJagEnabled=true and a nested row with both
  idJagOauthClientIds and inboundIdJagCrossDomainClientId.
- ID-JAG outbound: JWT, idJagEnabled=true and a row with client IDs, permitted
  scopes and permitted resources.
- OAuth/UPST compatible: JWT, subjectType=User and user lookup or service-user
  mapping settings. One combined JWT → OAuth / UPST view shows these records: OCI has no separate
  OAuth-versus-UPST purpose discriminator. This is configuration compatibility,
  not a guarantee of successful exchange or configured client permissions.
- RPST: JWT and subjectType=Resource. Other required values are checked on prepare.
- Unflagged/incomplete ID-JAG and other records remain accessible through
  **Include all trusts**. Filtering never reads the server or discards drafts.

## Forms

Common fields stay inline: name, exact issuer, description, active state,
verification key and applicable OAuth-client controls. A key is required for new
JWT trusts, even outbound ID-JAG where issuance does not use it. Existing key
sources are preserved when unchanged. ID-JAG POSTs omit allowImpersonation.

| Capability | Required / conditional | Recommended / optional |
| --- | --- | --- |
| ID-JAG inbound | idJagEnabled; idJagClients entries with target idJagOauthClientIds and accepted source inboundIdJagCrossDomainClientId; key; subjectMappingAttribute | Description; subjectClaimName (normally sub); broader top-level oauthClients |
| ID-JAG outbound | idJagEnabled; idJagClients entries with issuing client IDs, outboundIdJagPermittedScopes and outboundIdJagPermittedResources; schema verification key | Description; top-level oauthClients; optional outboundIdJagAud where supported by the domain schema |
| JWT → OAuth / UPST | oauthClients; key; User subject type; user mapping when not impersonating; service-user rules when impersonating | subjectClaimName (defaults to sub at the provider); clientClaimName + clientClaimValues |
| JWT → RPST | Resource subject type; explicit allowImpersonation=true and impersonatingResource for the documented impersonation workflow; key | oauthClients (may be omitted for IPST authentication); at most 5 claimValidations and 3 ext_ claimPropagations; accountId; clock skew |

Runtime subjectType is displayed as a fixed value, not a disabled dropdown.
The combined OAuth / UPST form hides the unrelated ID-JAG-enabled indicator without
changing its saved value. It does not expose accountId or clockSkewSeconds; existing
saved values are retained when editing. RPST keeps these fields under collapsed
Optional advanced settings. OAuth and UPST runtime exchange screens stay separate.

The local clock-skew editor bounds explicit values to 0–300 seconds. This is a
local input limit, not a published Oracle schema maximum. Domain-specific API
validation may impose additional requirements. No runtime clients, users,
resources or scopes are created. The RPST resource value identifies the resource
kind (for example githubactions), not a user OCID.

Service-user impersonation is an explicit allowImpersonation setting with
impersonationServiceUsers rows (rule and existing user-ID value). Rules are
ordered; first match wins. The UI preserves their order. The workflow exposes
these documented settings rather than silently enabling them. ID-JAG settings
never substitute for impersonation configuration. A runtime capability form cannot safely
change an existing shared User/Resource subject type; preparation rejects those conflicts before a write. Inbound
ID-JAG does not manage subjectType: new inbound trusts (including duplicates) omit
it. Inbound edits preserve every existing subjectType value or its absence,
including User used by shared OAuth/UPST trusts; legacy browser inputs are ignored.
The actual PATCH and authoritative preview never modify that field. User mapping through
subjectMappingAttribute remains required.

Each provider/origin session holds independent capability drafts, filters and
selections in page memory. Administrative tokens are shared only within their
explicit domain session, never persisted or put in profiles/protocol traces.
Typing, filtering, switching views and Playground handoffs never send management
requests. Selecting a loaded record is read-only; Edit, Duplicate or Create is
explicit. Cancel restores the loaded baseline or closes a new draft.
Clear selection closes read-only details; Clear form closes the current editing
form and confirms before discarding changed values. Neither sends a request.
Clearing affects only this capability's draft/selection, preserves the domain,
admin token, trust list, filters, other drafts and apply history, and never resets
a required post-Apply reread. Clear is disabled during a submitted Apply.

## Management APIs and updates

| Action | Provider request |
| --- | --- |
| Load trusts | Paginated GET /admin/v1/IdentityPropagationTrusts with the adapter's explicit attribute projection |
| Read/check a selected record | GET /admin/v1/IdentityPropagationTrusts/{id} |
| Create or duplicate | POST /admin/v1/IdentityPropagationTrusts |
| Update fields, clients or policies | PATCH /admin/v1/IdentityPropagationTrusts/{id} |
| Delete reviewed whole trust | DELETE /admin/v1/IdentityPropagationTrusts/{id} |

Preparation reads only. The local relay retains an expiring authoritative plan.
Apply takes its ID and origin-bound administrative credential, rechecks the
snapshots, and uses If-Match when available. Oracle Operations enum values are
ADD, REMOVE and REPLACE (uppercase).

- Scalars: ADD or REPLACE for a changed value; REMOVE when explicitly cleared.
- oauthClients/clientClaimValues/claimPropagations: exact filtered REMOVE of old
  values, then ADD only new values. Remaining values are retained.
- idJagClients: original client-ID-filtered REMOVE of changed/deleted policy
  entries, then ADD changed/new entries, preserving opposite-direction and
  unknown row fields using authoritative original bindings.
- claimValidations: filtered by its schema composite key, name.
- impersonationServiceUsers: filtered by its composite key, rule and value;
  order is significant. Ambiguous original identities cannot be removed safely.
- Existing unrelated fields are absent from PATCH. No whole-trust PUT is used.
  Duplicates copy the adapter's supported writable projection, start inactive,
  require a new name, and do not modify the original.

After policy/client PATCHes, and all new runtime-capability PATCHes, a bounded
GET verifies reviewed values. A merge-only or ignored removal is an uncertain
outcome, never success, and is never retried automatically. The previously
reported live OCI ID-JAG policy-removal behavior is **not claimed resolved**;
read-back safeguards remain. Explicit Load trusts/reconciliation is required.

Deletion always removes the entire record. Review names its issuer, domain and
all detected compatible capabilities, warning that other uses may also be lost.
It requires acknowledgement and fresh preflight; it never force-deletes references.

## Sources checked for this implementation

- [ID-JAG outbound](https://docs.oracle.com/en-us/iaas/Content/Identity/api-getstarted/token_exchange_grant_type_id_jag.htm)
- [ID-JAG inbound](https://docs.oracle.com/en-us/iaas/Content/Identity/api-getstarted/token_exchange-grant_type_jag-oauth.htm)
- [JWT → OAuth access token](https://docs.oracle.com/en-us/iaas/Content/Identity/api-getstarted/token_exchange_grant_type_oauth.htm)
- [JWT → UPST](https://docs.oracle.com/en-us/iaas/Content/Identity/api-getstarted/json_web_token_exchange.htm)
- [JWT → RPST](https://docs.oracle.com/en-us/iaas/Content/Identity/api-getstarted/token_exchange_grant_type_workload_id-federation.htm)
- [Trust schema and composite keys](https://docs.oracle.com/en-us/iaas/tools/python/latest/api/identity_domains/models/oci.identity_domains.models.IdentityPropagationTrust.html)
- [Operations enum](https://docs.oracle.com/en-us/iaas/tools/python/latest/api/identity_domains/models/oci.identity_domains.models.Operations.html)

outboundIdJagAud is additionally based on the domain schema supplied during this
project; it is optional and not assumed available in every deployed IAM version.

## Token destinations and navigation

The Playground Client Credentials Use token menu names each supported OCI trust
capability. A selection activates the token's issuing domain from its result
snapshot and opens that capability. Different cached tokens require confirmation
before replacement; cancellation keeps the previous domain, page and draft. The
handoff never loads trusts or writes configuration.

Selecting a cached domain keeps the current capability page and restores that
domain/capability's own draft. A late reread refreshes only its originating view.

Authorization redirects carry only saved Source/Target profile IDs in the existing
pending authorization record. After a valid-state callback and the normal profile
load, selections are reconstructed from saved profiles without discovery or
additional credential persistence. Missing/deleted profiles are not restored;
newer edits made while loading take precedence. Unsaved connection secrets and
trust/admin drafts remain page-memory-only and do not survive a full page reload.

### Service users

OCI Service users is a separate supporting section. Load users explicitly using
the active domain token; create with a username and a reviewed minimal Users POST
setting the Oracle user extension serviceUser=true. Oracle documents Identity
Domain Administrator for creation. The app assigns no permissions or memberships.
Preparation and preflight check username uniqueness; creation outcomes use the
existing expiring reviewed-plan mechanism and are not automatically retried.
OAuth/UPST impersonation policies provide dropdowns from the loaded
service-user list. Creation never populates a trust draft automatically. Refresh
the list after creation; selection updates only the policy draft. RPST uses
resource impersonation instead. Existing policy IDs remain visible if not loaded.

Playground Client Credentials → Use token → Service users opens this separate
section with the issuing domain's token; no requests are sent automatically.
Choose Create new service user to reveal the username form. Cancel discards the
draft only after confirmation; the review button sits in its own action row.

JWT trust layout keeps the impersonation checkbox on a full-width row and the
client claim name/values together in a two-column group (stacked on small screens).
Impersonation rules have a compact explicit Load / refresh users action in their
heading and compact per-row Remove rule buttons. Use a native service-user dropdown
without a search input; show the selected ID below it and preserve unloaded saved IDs.

### RPST configuration and testing

The RPST capability is a Resource trust form with required explicit resource
impersonation and impersonatingResource; optional claimValidations and ext_
claimPropagations restrict workload identities. User mapping/service-user controls
and the unrelated ID-JAG flag are hidden. The issuer verification key in this form
is separate from the workload key supplied during runtime exchange. Review/apply
still performs read-only preparation, fresh preflight and saved-value verification.
UPST User and RPST Resource configurations are alternatives for one issuer/domain;
existing User trusts are not silently converted.

Runtime JWT → RPST uses the Target OAuth client, res_type from the request or JWT,
optional rpst_exp, and its own browser key/result/API-test state. Configuring a
trust does not grant OCI resource permissions: the target tenancy's IAM policies
must authorize the resulting resource principal separately.

RPST uses the documented claimValidations controls. The generic-schema fields
clientClaimName and clientClaimValues are not exposed or added to new RPST trusts,
including duplicates. Editing an existing RPST trust leaves any previously saved
client-claim restrictions untouched. OAuth/UPST continue to expose the pair.


## Reviewed and observed JSON

The authoritative request body and expected configuration are immutable plan
inputs. Apply adds a separate writeResult containing the projected provider
response, saved trust read back from the same retained ID, and verification
state/field names. A PATCH document is an operation list, not the full saved
resource. IDs, metadata, defaults and unchanged settings can appear only in the
saved representation. Every create/update is read back; ignored changes or a
failed read are uncertain and retain available observations without retrying.
The editor remains on its loaded snapshot until an explicit Load trusts.
