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
The authoritative update body and preview preserve that field. User mapping through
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
| Update an existing ID-JAG trust | PUT /admin/v1/IdentityPropagationTrusts/{id} with full reviewed writable trust JSON |
| Update OAuth/UPST or RPST configuration | PATCH /admin/v1/IdentityPropagationTrusts/{id} |
| Delete reviewed whole trust | DELETE /admin/v1/IdentityPropagationTrusts/{id} |

Preparation reads only. The local relay retains an expiring authoritative plan.
Apply takes its ID and origin-bound administrative credential, rechecks the
snapshots, and uses If-Match when available. ID-JAG stale-data checks ignore only
serialization order in set-valued client/policy lists; policy edits remain bound
to the loaded rows. Real field changes, unknown policy data and ordered rule
changes remain protected. A preparation conflict names changed fields without
including their values.

ID-JAG updates use full-resource PUT. Preparation reads the retained trust ID with
attributeSets=all and reads its declared Schemas. It preserves writable settings
outside the current form, including unknown policy fields and other capabilities,
and excludes server-managed read-only fields recursively. If a returned setting
has no usable schema definition, preparation stops rather than discarding it.
The full writable request appears in review without a PatchOp/Operations wrapper.
Fresh preflight checks both the complete trust and its schema before writing.

OAuth/UPST and RPST continue using narrow PATCH operations. Their Oracle
Operations enum values are ADD, REMOVE and REPLACE (uppercase):

- Scalars: ADD or REPLACE for a changed value; REMOVE when explicitly cleared.
- oauthClients/clientClaimValues/claimPropagations: filtered REMOVE of old
  values, then ADD only new values; retained values stay unchanged.
- claimValidations: filtered by its schema composite key, name.
- impersonationServiceUsers: filtered by rule and value; order is significant.
  Ambiguous original identities cannot be removed safely.

Duplicates still use POST with the supported writable projection, start inactive,
require a new name and do not modify the original.

A bounded GET verifies every create/update. PUT verifies the complete reviewed
writable configuration, including retained settings. Ignored/merged policies,
missing settings or failed read-back produce an uncertain outcome and are never
retried automatically. The user verified PUT on a disposable live trust and
subsequently confirmed ID-JAG inbound and outbound updates through Playground.
Explicit Load trusts/reconciliation is required after uncertain outcomes.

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
- [Full-resource trust PUT](https://docs.oracle.com/en-us/iaas/tools/python/latest/api/identity_domains/client/oci.identity_domains.IdentityDomainsClient.html#oci.identity_domains.IdentityDomainsClient.put_identity_propagation_trust)
- [Schema reads](https://docs.oracle.com/en/cloud/paas/identity-cloud/idcsa/op-admin-v1-schemas-id-get.html)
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
state/field names. Runtime PATCH documents contain operations; ID-JAG PUT
documents contain the complete reviewed writable trust. IDs and metadata are
excluded from PUT, while unedited writable settings are retained. Server defaults
may also appear in the saved representation. Every create/update is read back; ignored changes or a
failed read are uncertain and retain available observations without retrying.
The editor remains on its loaded snapshot until an explicit Load trusts.


## Simplified administration screens

Trust browsing, loaded forms, review and results are separate views. Selection
uses the same populated form as Edit, with controls disabled until explicit Edit.
Back to trusts retains the current capability draft; Resume restores it. Selecting
another trust confirms before discarding unsaved edits. Loaded capability fields remain visible in their usual form positions; saved
JSON remains available as collapsed details in read-only selection. The
active domain/token strip can be collapsed without losing its inputs.

Review shows field changes first and keeps exact request, expected configuration,
provider response and saved read-back JSON under Technical details. Shared-trust
warnings, whole-record deletion warnings and uncertain outcomes remain visible.
Acknowledgement still gates Apply; a completed or uncertain Apply still requires
an explicit reread before another change.

Service-user browsing, username entry, review and creation results use the same
progression. Returning to the list retains the draft/review, while Cancel keeps its
existing discard behavior. Back during pending preparation suppresses late review
navigation; submitted writes cannot be cancelled. These views add no automatic
management requests, storage or new administrative contracts.


## ID-JAG full-resource replacement

Existing ID-JAG trusts use PUT /admin/v1/IdentityPropagationTrusts/{id} with their
complete reviewed writable configuration. The body uses the trust schema, not
PatchOp, and contains the full final idJagClients array. For example, a minimal
outbound trust with one retained policy may look like:

```json
{
  "schemas": ["urn:ietf:params:scim:schemas:oracle:idcs:IdentityPropagationTrust"],
  "name": "Outbound trust",
  "type": "JWT",
  "issuer": "https://source.example/",
  "active": true,
  "idJagEnabled": true,
  "publicKeyEndpoint": "https://source.example/keys",
  "oauthClients": ["remaining-client"],
  "idJagClients": [
    {
      "idJagOauthClientIds": ["remaining-client"],
      "outboundIdJagPermittedScopes": ["https://api.example/read"],
      "outboundIdJagPermittedResources": ["https://api.example/"]
    }
  ]
}
```

Real requests retain all other writable settings from the full authoritative
read. Adding client IDs within a policy, adding a policy, editing and removing
policies all use this same method. Original row bindings preserve other policies,
opposite-direction settings and unknown row data. An ID-JAG inbound edit retains
an existing User subjectType and OAuth/UPST settings even though hidden in its form.
The separate top-level oauthClients setting retains its own reviewed value.

This supersedes ID-JAG PATCH REPLACE and filtered REMOVE/add attempts that did not
replace the live domain's policy array reliably. Schema reads, snapshot/version
checks, full JSON review and complete saved read-back remain mandatory. An
uncertain result is never retried automatically; load and reconcile explicitly.

Live validation checkpoint (2026-12-12): the user confirmed ID-JAG inbound and
outbound updates work through Playground. Final JWT-to-UPST/RPST testing and
enabling OAuth/UPST on an existing ID-JAG trust remain planned follow-up checks;
those runtime trust workflows retain their current PATCH updates.

Trust form guidance: lists use one value per line. Issuer remains editable and
shared across capabilities; name is immutable after creation. JWT type and the
runtime subject type are fixed by these capability forms, rather than marked
immutable in Oracle's schema. Saved trust forms expose a collapsed read-only
Trust identifiers section with id and ocid when returned. Duplicates omit the
original id/ocid/meta from new requests. Service-user rules display their priority
and support explicit Move up/down without dispatch; first matching rule wins.

Service-user PATCH/POST bodies omit the server-derived read-only $ref on
impersonationServiceUsers entries. Retained writable OCIDs and unknown settings
are preserved. Unchanged rules do not generate writes merely because saved
responses include $ref. Read-back ignores only that derived reference; rule
order, selected users and other reviewed writable settings remain verified.
