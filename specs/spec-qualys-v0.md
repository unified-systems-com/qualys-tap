# Qualys Plugin Specification

**A read-only collector for Qualys VMDR. On a schedule it reads the host detections Qualys holds, from Cloud Agents and from scanner-appliance scans, and the knowledge-base record behind each QID. It writes them to the grid as Qualys-owned nodes holding Qualys's data as Qualys returns it, with packages extracted from each detection's result text. Each node is linked to the AWS EC2 instance it concerns, the `computing_core` packages a parser vouches for, and the shared `compliance_core` vulnerability records, so a vulnerability detection and response (VDR) implementation can read what Qualys knows without going to Qualys. When nobody on the team has API access, the same data arrives as an export archive that someone with access produces, and the collector loads it the same way.**

## Plugin Identity

| Field | Value |
| --- | --- |
| Slug | `qualys` |
| Display name | Qualys TAP |
| Description | A read-only collector for Qualys VMDR that lands host detections, the QID knowledge base and the packages named in detection results on the grid, linked to the AWS EC2 instances they concern. |
| Kind | Leaf plugin. It writes `compliance_core`'s neutral finding, one per Qualys host and CVE, and creates the shared vulnerability record a CVE names when the grid holds none (`req-qualys-neutral`). It writes or links `computing_core` packages (by edge, only when a parser is sure, creating the package with its key fields when the grid holds none, `req-qualys-package-link`). It links to `aws_core`'s EC2 instance by exact instance id and never writes it, with `aws_core` an optional dependency (`req-qualys-ec2-link`). VDR plugins read it through the grid, with no import. |

**Default dimensions.**

| Key | Value | Why |
| --- | --- | --- |
| `qualys.area` | `run` on subscription and scan-run nodes; `observation` on host nodes; `finding` on detection nodes; `knowledge` on QID nodes | Lets a page or Search group the Qualys-owned nodes without listing types. The key is namespaced by this vocabulary, which only this plugin gives meaning. It is declared in the plugin's GRIFT dimension bundle with its four values. The `compliance_core`, `computing_core` and `aws_core` nodes this plugin writes or links keep their owners' dimensions and receive none from here. |

## Philosophy

Qualys already does the hard part. Its agents and scanners find vulnerabilities, its knowledge base says what each QID means, and it tracks when a detection was first found, last found and fixed. A VDR implementation needs those answers on the grid, next to the EC2 instances they concern, with their provenance. This plugin carries them across. It does not scan, does not decide what a detection means for any compliance factor, and never changes Qualys. It carries Qualys's data as Qualys returns it and does not interpret, consolidate or judge it: no severity scale, risk model or mapping is applied. How an organisation reads Qualys beside its other scanners is a later layer.

Eight consequences shape v0:

1. **Read-only actions only.** Every request the plugin can send is on an enumerated list of read operations, and the transport refuses everything else. Every detection and knowledge-base read is a GET, because every read Qualys documents for them accepts one. A POST is admitted only for a read that has no GET form, named on the list by a spec change (ruled 2026-11-20, Q8a); the two such reads are the tag search, whose body can carry paging and nothing else (ruled 2026-11-23, `req-qualys-tags`), and the host asset search (`req-qualys-host-assets`). One request goes to a second host: for a run configuration that asks for it, one login to the platform's gateway, whose token names the customer, so the run can confirm which account it reached (ruled 2026-11-29, Q52; `req-qualys-account-token`). It changes nothing in Qualys, and its token is decoded and dropped. The credential is a Reader user with API access only, scoped to the in-scope asset groups or tags, so a bug here cannot change Qualys.
2. **Qualys's data in Qualys's shape; link, never merge.** The subscription, scan run, host, detection and QID are Qualys-owned nodes. The EC2 instance, the package and the shared vulnerability belong to other plugins and are reached by edge. A ruled exception (2026-11-17, for every scanner): beside its own records the plugin writes `compliance_core`'s neutral finding, one per Qualys host and CVE. It also creates the shared vulnerability record a CVE names when the grid holds none, and gives a record with no CVSS score the one Qualys's knowledge base carries. Following the Tenable ruling of 2026-11-19 (Q62), adopted here on 2026-11-20 (Q8b), a package a parser is sure of is created with its key fields only when the grid holds none. Nothing else on a record another producer shares is changed. The EC2 instance is never written.
3. **Qualys says when a detection is fixed.** A detection resolves only when Qualys reports it `Fixed`. Qualys marks a detection fixed only after a scan or an agent check looked for it and did not find it, which is a better test than any absence the plugin could infer. So a detection that is merely absent from a read never resolves (ruled 2026-11-20, Q7c).
4. **Three states, never two.** Several situations are each recorded as what they are, never as clean or as "no package": a scope that could not be read, a page that failed validation, a QID with no knowledge-base record, a detection whose result text has no parser, and a parser that failed. A fact nothing observed is `null`.
5. **CVEs hang off the QID.** One QID can name many CVEs, and a host can carry hundreds of QIDs. So the CVE link is drawn once per QID, never once per detection, and the neutral finding is one per host and CVE however many QIDs name that CVE (Tenable's lesson, taken from Cartography).
6. **The API is a contract we can check.** Qualys publishes no OpenAPI file, but it publishes a document type definition (DTD) for each output. A generated extract of the elements the plugin reads is tested offline, compared on a schedule against what Qualys serves, and checked against every response before any node is written.
7. **The version is pinned and its end is visible.** Qualys retires API versions on a published timeline. Host detection versions 2.0 to 4.0 are past end of support. Knowledge base 2.0 reaches end of life in December 2026 and 3.0 in February 2027. v0 reads host detection 6.0 and knowledge base 4.0, each held in one constant, and any end-of-support warning Qualys puts in a response is recorded on the run.
8. **No access is not a blocker.** Someone with access runs a small read-only export script (`tools/qualys-export/`). The collector loads the archive it produces through the same parser, contract check and resolution rules as a live read, and records that the run came from a file (ruled 2026-11-20, Q9).

**Prior art, and what it changed.** Surveyed 2026-11-20 from Qualys's documentation and from each project's source, not by running against a subscription.

- Qualys's Host List Detection reference ([HLD](https://docs.qualys.com/en/vm/qweb-all-api/mergedProjects/qapi-assets/host_lists/host_detection.htm)) and versioning page ([VER](https://docs.qualys.com/en/vm/qweb-all-api/get_started/api_versioning_standards.htm)) moved v0 off the `/api/2.0/` paths most integrations still use, onto 6.0 and the knowledge base's 4.0 ([KB](https://docs.qualys.com/en/vm/qweb-all-api/mergedProjects/qapi-scan/kbase/knowledgebase.htm)).
- The same reference says one `UNIQUE_VULN_ID` can be shared by a vulnerability and an information-gathered finding, and to pair it with the QID. That is why the detection key carries both.
- It also says that without an explicit `status` list, Fixed detections never come back. That is why every read asks for all four statuses.
- The 10.12 release notes ([RN1012](https://cdn2.qualys.com/docs/release-notes/qualys-cloud-platform-10.12-api-release-notes.pdf)) moved the EC2 instance id to `CLOUD_RESOURCE_ID` and left `EC2_INSTANCE_ID` deprecated and also carrying Azure ids. That is why the join reads the former with the provider check.
- The limits document ([LIM](https://www.qualys.com/docs/qualys-api-limits.pdf)) gives 2 concurrent calls and 300 per hour per API, per subscription, and HTTP 409 with code 1960 or 1965 when throttled. That is why calls are serial and a 409 is classified by its code.
- Elastic's `qualys_vmdr` integration ([ELASTIC](https://github.com/elastic/integrations/tree/main/packages/qualys_vmdr)) supplied two things: the package-table parse (`Package / Installed Version / Required Version`) and the rule of asking the knowledge base only for QIDs seen, in batches of at most 500, after it hit HTTP 414. Its key of `UNIQUE_VULN_ID` alone is rejected.
- Microsoft Sentinel's Qualys connector supplied the incremental read: a `vm_processed_after` window with all four statuses. `detection_updated_since` is not used until it is observed, because Qualys's 10.37.2 release fixed inconsistent results from it.
- The `qualysapi` Python package is rejected as a dependency: it sends every call as a POST, hard-codes the 2.0 paths, and was last released in July 2023. The client is ours, over `requests`, as Anchore's is.
- QualysETL's release notes report knowledge-base XML that is sometimes not well-formed. That is why a malformed page is a recorded failure, not a crash.
- `anchore-tap` and `tenable-tap` (this organisation) supplied the structure this plugin inherits: three states, keys by assertion, operator settings never read from nodes, the observation command, the neutral finding and the parser registry.

**Provenance markers.** *Documented* (read from the Qualys pages and PDFs above and from each integration's source, 2026-11-20): every endpoint, parameter, field and limit named below. *Designed* (this document): every node, edge, key, rule and verdict. *Observed*: only the two output DTDs, which Qualys serves without a credential (fetched from `qualysapi.qualys.com` on 2026-11-21 and committed as the contract's sources). No Qualys subscription has been called and no export archive has been received. Every field mapping, parser and "Qualys returns X" claim is provisional until a recorded response or an export archive replaces it, and no requirement below reaches `Implemented` on a documented claim alone.

## Goals

| # | Name | Description |
| --- | --- | --- |
| 1 | What Qualys Knows About A Host | Every detection on every in-scope host, with Qualys's fields and result text as returned, and the knowledge-base record behind each QID. |
| 2 | Read-Only By Construction | Only an enumerated list of read operations can leave the client; a Reader credential with API access only is enough. |
| 3 | Reachable From The EC2 Instance | A Qualys host links to the EC2 instance `aws_core` holds, by exact instance id, so an instance's vulnerabilities are one traversal away. |
| 4 | Fixed Means Qualys Said So | A detection resolves only on Qualys's own Fixed status; absence and filters never resolve anything. |
| 5 | Never Clean By Omission | A scope not read, a QID with no record, a result with no parser and a parser that failed are each recorded as such; unobserved facts are `null`. |
| 6 | Seen By The Shared Pages | The neutral finding per host and CVE puts Qualys beside every other scanner on the shared vulnerability page. |
| 7 | Detect API Drift | A generated DTD extract, offline tests, a scheduled comparison and a per-response check catch a changed API before bad data lands. |
| 8 | Works Without Our Own Access | An export archive from someone with access loads through the same path as a live read. |
| 9 | Standard Pages, No Custom Surface | The plugin ships four pages built only from tap_web's standard panels over Gryphon searches (`req-qualys-pages`). It has no panel type, template, stylesheet or script of its own. Until 2026-12-13 this goal read "backend only, no page or panel ships". George asked for pages like anchore's on that date. |

## Requirements

| RID | Name | Status | Notes |
| --- | --- | --- | --- |
| req-qualys-connection | [Connection And Credential](#connection-and-credential) | In Development | One operator-owned envelope per login: the subscription's `instance_name` (its whole identity), the API and gateway hosts, Reader credential, optional CA bundle; never fields on a node |
| req-qualys-run-configuration | [Run Configuration](#run-configuration) | In Development | A run reads one configuration: its settings name the subscription, scope, sources, integrations and networks and the account source, every one declared; its `secret_ref` names the envelope; the account Qualys reports is confirmed before any batch |
| req-qualys-scope-filters | [Scope Filters](#scope-filters) | In Development | The standing scope declares a scan age and, with a tag scope, tags to exclude; Qualys applies both, and a host they leave out is withdrawn by a complete read |
| req-qualys-account-token | [The Account From A Gateway Token](#the-account-from-a-gateway-token) | In Development | A configuration whose account source is `gateway_token` logs in once at the declared gateway host and confirms the customer its token names before any batch; the token is decoded for that and dropped |
| req-qualys-transport | [The Read-Only Transport](#the-read-only-transport) | In Development | One `send` that admits only enumerated read operations, bound to the API host; serial calls; 409 classified by code; bounded input; `defusedxml` |
| req-qualys-probe | [Probe And Provenance](#probe-and-provenance) | In Development | A one-host first page confirms the credential and version; rate-limit headers and end-of-support text recorded on the run |
| req-qualys-contract-extract | [Contract Extract And Offline Tests](#contract-extract-and-offline-tests) | In Development | A generated extract of the DTD elements read, tests with no network, every response checked before any node is written |
| req-qualys-drift-ci | [Scheduled Drift Check](#scheduled-drift-check) | In Development | A scheduled read-only workflow compares the DTDs Qualys serves with the extract and fails on drift in what is read |
| req-qualys-observe | [The Observation Command](#the-observation-command) | In Development | A read-only command that records what a subscription returns, locally and privately, and settles the open-assumptions ledger |
| req-qualys-states | [Three States And Resolution](#three-states-and-resolution) | In Development | Not read is never clean; null is unobserved; only Qualys's Fixed resolves; re-opened reopens; an unreported host is withdrawn, its detections untouched |
| req-qualys-detection-read | [The Detection Read](#the-detection-read) | In Development | Complete first read, then a `vm_processed_after` window; all four statuses; ignored and disabled included; filter and watermark recorded |
| req-qualys-subscription-run | [Subscription And Scan Run](#subscription-and-scan-run) | In Development | The subscription node and one scan run per collection, with probe, filter, watermark, scopes not read, counters and warnings |
| req-qualys-host | [Hosts](#hosts) | In Development | A node per host as Qualys tracks it, with its cloud fields |
| req-qualys-detection | [Detections](#detections) | In Development | A node per detection keyed by subscription, host id, QID and unique vulnerability id, with Qualys's fields and result text as returned |
| req-qualys-qid | [Knowledge-Base Records](#knowledge-base-records) | In Development | A node per QID seen, from knowledge base 4.0, with CVSS and the CVE list; linked to each CVE's shared vulnerability record |
| req-qualys-ec2-link | [EC2 Instance Link](#ec2-instance-link) | In Development | A host links to `aws_core`'s EC2 instance by exact `CLOUD_RESOURCE_ID` with provider AWS, only when it exists; never written; optional dependency |
| req-qualys-neutral | [The Neutral Finding](#the-neutral-finding) | In Development | `compliance_core`'s finding per Qualys host and CVE, carried by the package or the host; vulnerability record created when absent and scored where unscored |
| req-qualys-parsers | [Result Parsers](#result-parsers) | In Development | A parser registry, four parse states, a fixture and a test each; the first parser reads Qualys's package table |
| req-qualys-package-link | [Package Link](#package-link) | In Development | A detection links to a `computing_core` package only when the parser is sure; an absent package is created with its key fields |
| req-qualys-file-import | [Export Archive Import](#export-archive-import) | In Development | The collector loads an archive from `tools/qualys-export/` through the same parser, contract check and resolution rules, recorded as file-sourced |
| req-qualys-fips | [FIPS Posture](#fips-posture) | In Development | `requests` over the system OpenSSL and pure-Python `defusedxml`, declared in `[fips]` |
| req-qualys-tags | [Asset Tags](#asset-tags) | In Development | Every tag the credential can see, from the tag search, as a node keyed by tag id, linked to its subscription and its children; a complete list withdraws a tag it lacks |
| req-qualys-sources | [Source Switches](#source-switches) | In Development | Detections, the knowledge base, tags and host assets each declared on or off in the run configuration; a source switched off is recorded as not read, never as empty |
| req-qualys-found-on | [Found On](#found-on) | In Development | Each neutral finding carries `FOUND_ON_COMPLIANCE_TARGET__compliance_core` to the shared computing_core host of its Qualys host, claimed whole so it lives on one host only; a host with no shared key gets none, so its finding fans out |
| req-qualys-run-report | [The Run Report](#the-run-report) | In Development | A run declares one scope, the subscription, and ends it complete only when everything switched on was read whole; partial or failed name the reason; reported only through core's run context |
| req-qualys-identity-drift | [Identity Drift](#identity-drift) | In Development | A subscription reached at another API or gateway host than it was last reached at is the same subscription; that run writes what it read but resolves nothing by absence, holds the watermark and standing scope, and ends partial (`identity_drift`) |
| req-qualys-host-assets | [Host Inventory](#host-inventory) | In Development | Opt-in: each read host's interfaces, open ports and software from the Asset Management host asset search, kept on the host as returned; ENIs minted with the AWS integration |
| req-qualys-chunked-write | [Chunked Write](#chunked-write) | In Development | A run is written as bounded batches, each its own transaction, opening first and a seal last, so memory stays bounded, a refused batch loses one part rather than the run, and a failure never moves the watermark |
| req-qualys-event-time | [Event Time](#event-time) | In Development | Each model's event time declared for core's `req-grid-entity-event-time`: a detection's first found time, a QID's published time, none for the rest |
| req-qualys-policy-compliance | Policy Compliance | Backlog | Qualys Policy Compliance (PC) posture results as their own type, like Tenable's compliance results |
| req-qualys-scan-list | Scan List | Backlog | The scans Qualys ran, as nodes a detection's last scan can point at |
| req-qualys-ignored-disabled | Acting On Ignored And Disabled | In Development | Where `ignored_leaves_open_set` is on, a detection Qualys reports ignored or disabled leaves the open set as withdrawn (`req-qualys-states-11`); otherwise both flags are stored and not acted on |
| req-qualys-json-api | JSON Detection API | Backlog | The `/vmrs/api/1.0` JSON host detection API, a limited release today, as a second read path behind the same vocabulary |
| req-qualys-installed-software | [Installed Software](#installed-software) | In Development | Every keyed host as its shared computing_core host; each host's software from the host asset search, as `INSTALLS_PACKAGE` from its shared computing_core host (`aws-ec2` when Qualys reports the instance, else `qualys-host`) to each package, the ecosystem and distro from the OS |
| req-qualys-host-network | [Host Network](#host-network) | In Development | Each shared host's interface addresses and open ports on computing_core, on the networks the run configuration declares (`Internet` for public addresses) |
| req-qualys-host-os | [Host Operating System](#host-operating-system) | In Development | Each shared host's operating system as computing_core keys it, `(os_id, version_id, "")`, with `RUNS_OPERATING_SYSTEM` from the host; a version Qualys does not give is computing_core's version unknown; an in-place upgrade replaces it; an OS naming no distribution is counted, never guessed |
| req-qualys-pages | [The Standard Pages](#the-standard-pages) | In Development | Four pages over the plugin's own data: vulnerabilities, hosts, one host, collection health; no known-exploited count, which Qualys's data does not carry |
| req-qualys-shared-facts | Shared Facts | Backlog | Interfaces, addresses and ports written to computing_core once it can key them (computing-core-tap#32 and #77; form-3 keys, unified-systems-com/tap#1355). No plugin writes these yet: Tenable has the plan and declared edges but no collector (survey 2026-11-24) |
| req-qualys-other-clouds | Azure And GCP Links | Backlog | The same exact-id link for hosts Qualys reports on Azure or GCP, once a provider plugin holds those instances |
| req-qualys-aws | [AWS Integration](#aws-integration) | In Development | Opt-in (`integrations.aws`): mint the aws_core nodes and edges Qualys's metadata names, only where aws_core holds none; supersedes the Backlog row for creating absent EC2 instances (ruled 2026-11-23, Q38) |
| req-qualys-neutral-scanner | Scanner And Run In The Neutral Shape | Backlog | The subscription and runs also written as `compliance_core`'s scanner and scan-run types |
| req-qualys-reconciler | Cross-Source Reconciliation | Backlog | Linking Qualys's hosts and detections to other scanners' views by evidence-carrying edges, never merges |
| req-qualys-report-import | Host Based Findings Import | Backlog | A parser for the Host Based Findings XML report, for a person with console access but no API access (ruled 2026-11-20, Q9c) |
| req-qualys-nongoals | [v0 Non-Goals](#v0-non-goals) | Approved for Development | What this plugin deliberately does not do, and who owns it |

### Connection And Credential
----
RID: `req-qualys-connection`

Status: `In Development`

How the collector authenticates to Qualys, and which subscription it reaches. The login lives in one operator-owned secret envelope, never in a field on a grid node. The envelope names the subscription, by `instance_name`, and holds the login and what a liveness check needs to reach it: the API host, the gateway host and the CA bundle (George, cares-config Q5/Q6/Q8, 2026-11-27; `req-tap-cares-runconfig-credential`; the fleet instance-identity rulings IR1–IR7, 2026-12-07, tap `handoffs/2026-12-07-instance-identity/RULING.md`). The name is the subscription's whole identity: every Qualys record keys on it, and the hosts are only where it was last reached (IR1, IR2), so a subscription reached through a proxy or another host name is still one subscription (`req-qualys-identity-drift`). What is in scope and what a run reads are the run configuration's settings (`req-qualys-run-configuration`). Whoever can edit an ordinary node must not be able to point a credential at another host.

#### Implementation

The secret is a plugin secret: its consumer is the Qualys collector, so the envelope's scope is `qualys`. Its key is chosen by the operator to name the subscription, and the file is `<key>.secret.json` under the secrets root, never in a repository. Its kind is `qualys_api_credential`, a kind this plugin owns and declares in the collector's `SECRET_KINDS`. Core resolves the envelope a configuration's `secret_ref` names and validates it at run start; the collector validates `data` against `tap_plugin/qualys/schemas/qualys_api_credential.schema.json` again before any request. `instance_name`, `api_host`, `gateway_host` and `ca_bundle` are marked `"x-tap-secret": false`, so the masker leaves them readable and reports may name them (IR7); the username and password stay masked. `instance_name` is marked `"x-tap-instance": "name"` and the two hosts `"address"` (tap `req-tap-cares-secrets-instance`): several envelopes may name one subscription, one per login, and core refuses a run whose envelope disagrees with another of the same name on either host, before any request (IR5). Nothing is marked `"invariant"`: the per-instance settings stay in the run configuration for now (ID2, tap#1860). The schema is strict, with a `description` on the top level and every field. `data` holds:

- `instance_name`: the operator's name for the subscription, such as `acme-prod`. Required, with no default: an envelope without one is refused, never given an invented name (IR1). Letters, digits, `.`, `_` and `-`, at most 128, starting with a letter or digit. Every envelope that logs in to this subscription uses the same name, and every other subscription a different one. Qualys never sees it.
- `api_host`: the platform's API root, such as `https://qualysapi.qg2.apps.qualys.com`, from Qualys's platform identification page. `https://` only. Required. Host and scheme are lower-cased. A URL with userinfo, a path, a query or a fragment is refused before any request.
- `gateway_host`: the platform's API gateway root from the same row of that page, such as `https://gateway.qg2.apps.qualys.com`. Required, and declared, never derived from `api_host`: Qualys's private platforms name their gateway `qualysgateway.<base>` rather than `gateway.<base>`, so no rule maps one to the other. The same refusals as `api_host`. Only a run configuration whose `account.source` is `gateway_token` sends anything to it (`req-qualys-account-token`).
- `username`, `password`: a Qualys user with the Reader role and the API Access permission, without UI access where the subscription allows. Required. A username containing `:` is refused, because HTTP Basic separates the user from the password with one.
- `ca_bundle`: the absolute path of a PEM file on the host, never its contents. Optional.

Nothing else: a run setting in the envelope (`subscription`, `scope`, `sources`, `integrations`, `networks`) is refused by the schema, so an envelope from before the run configuration fails loudly rather than being half read.

The envelope's description states the least-privilege shape: a Reader with API access only, scoped to the asset groups or tags that hold the in-scope AWS hosts. A run reads only the envelope its configuration names; the observation command, a host tool, still lists every envelope in scope `qualys`. An envelope that fails validation fails only the runs that name it, naming `qualys:<key>`. These credentials have no scannable shape: a Qualys username carries a subscription prefix but no issuer marker, and the password is free text. So no `CredentialPattern` and no entropy rule is added. Protection rests on the envelope layer, the leak guard, `.gitignore` and redaction. The credential reaches `requests` as an auth tuple, never in a URL. No object holding it shows it in its `__repr__`, and no log line, scan-run field or exception carries a value.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-qualys-connection-1 | The Login Is Not A Node | Proposed | No node type declares a credential or CA-bundle field, and the collector reads no connection setting from an ordinary node. The subscription node holds the envelope's `instance_name` as identity and the hosts it was last reached at, never read back to decide where to connect; the run configuration, which core guards with its own permission, holds the run settings. | Revised 2026-11-28 for the run configuration; 2026-12-08 for the instance name (IR1, IR2). |
| req-qualys-connection-2 | Secret Never Echoed | Proposed | The username and password are absent from logs, scan-run properties, exception text and every `__repr__`, including when a request fails; a test fails a request and searches all of them. | |
| req-qualys-connection-3 | HTTPS Only, Strict Host | Proposed | An `api_host` that is not `https://`, or carries userinfo, a path, a query or a fragment, is refused before any request; two spellings of one host are recorded as one host. | Qualys serves its API only over HTTPS. |
| req-qualys-connection-4 | One Envelope Per Run | Proposed | A run reads exactly the one envelope its configuration names, never discovers others; two configurations whose envelopes name one subscription serialize on its hold, and a run that finds a newer read held writes nothing. | Revised 2026-11-28; 2026-12-08: the name moved into the envelope (IR1), and core checks envelopes of one name agree (IR5). |
| req-qualys-connection-5 | Strict Credential Schema | Proposed | The schema admits only the fields above, every one described, and refuses a run setting; a wrong kind or shape fails the run before any request, naming `qualys:<key>` and never a value. | |
| req-qualys-connection-6 | Undetectability Is Recorded | Proposed | The spec states these credentials have no scannable shape; a test asserts no `CredentialPattern` was added. | Silence would look like coverage. |
| req-qualys-connection-7 | The Name Is Declared | Proposed | An envelope without `instance_name`, or with one outside its pattern, is refused naming `qualys:<key>`; the kind marks exactly one name and the two hosts as addresses, and core accepts the marks. | `test_qualys_credential.py`; owner rulings IR1, IR5, IR7. |

### Run Configuration
----
RID: `req-qualys-run-configuration`

Status: `In Development`

What one run reads. Core's run configuration (`tap_cares/specs/spec-tap-cares-run-configuration.md`, tap#308) gives every run exactly one configuration: its settings and the `secret_ref` of the envelope that logs in. The settings hold everything about a subscription that is not the login, so that a credential's envelope can be shared, rotated and liveness-checked without the grid's view of the subscription changing with it (George, cares-config Q5/Q6/Q8, 2026-11-27).

#### Implementation

The collector declares `CONFIG_SCHEMA` (`tap_plugin/qualys/schemas/qualys_run_configuration.schema.json`, form-safe) with `CONFIG_SCHEMA_VERSION = 4` (version 2 added the scope filters, `req-qualys-scope-filters-7`; version 3 the AWS network owner, `req-qualys-aws-4`; version 4 moved the subscription label into the envelope as `instance_name`, IR1); `OVERLAP_WITHIN_CONFIGURATION = False`, because two runs of one configuration read one subscription and the later writes nothing; `OVERLAP_ACROSS_CONFIGURATIONS = True`, because different configurations read independently, and two whose envelopes name one subscription still serialize on its hold; and `SECRET_KINDS = {"qualys_api_credential": <the envelope schema>}`. Every setting is required. The settings never restate the destination (IR2): which subscription a run reads is the envelope's `instance_name`. The step to version 4 refuses settings that still carry `subscription`, naming where it goes, rather than drop it, and a version 4 `subscription` is an unknown field.

- `scope`: the subscription's **standing scope**, a choice by `by`: `all` (everything the user can see), `asset_groups` with `asset_group_ids`, sent as Qualys's `ag_ids`, or `tags` with `tag_ids`, sent as `use_tags=1&tag_set_by=id&tag_include_selector=any&tag_set_include=<ids>` (a host matching any one of the tags). Every scope also declares `max_days_since_last_vm_scan`, and a tag scope declares `exclude_tag_ids` (`req-qualys-scope-filters`). It is recorded on the subscription node and on every run, and a read made with it is a complete read of that scope (`req-qualys-detection-read`, `req-qualys-states`).
- `sources`: `detections`, `knowledgebase`, `tags` and `host_assets`, each `true` or `false` (`req-qualys-sources`). Every source off is refused, because there is nothing to read.
- `integrations`: `aws`, `true` or `false`, and `aws_network_owner`, `instance_account` or `unknown` (`req-qualys-aws`, `req-qualys-aws-4`).
- `networks`: `{"mode": "declared", "default": ..., "vpcs": {...}}`, or `{"mode": "none"}`, which writes no address or port fact and records `NETWORKS_UNDECLARED` (`req-qualys-host-network`).
- `account`: `{"source": ...}`, where the run learns which account its credential reached: `gateway_token`, `powered_by` or `none` (`req-qualys-account-token`).

The plugin seeds no default configuration: no subscription is a sensible default. Operators' configurations come from the boot profile's `configurations` section or core's configuration service, and a schedule targets a configuration, never the collector.

Which account the credential reached (`req-tap-cares-runconfig-credential-6`): no Qualys response body names a subscription (the observation ledger's `subscription-identity`). The settings' `account.source` says where the run learns it (`req-qualys-account-token`). With `powered_by`, Qualys names it in the optional `X-Powered-By` response header, `Qualys:<POD_ID>:<SUB_UUID>:<USER_UUID>`, which Qualys Support enables per subscription (Qualys, "Tracking API usage by user"). The transport keeps that header from the first 200 it reads; after the reads, before any batch, the collector passes `powered_by:<POD_ID>:<SUB_UUID>` to core's `confirm_instance` (tap `req-tap-cares-secrets-instance`). It is the id Qualys reports for the install the envelope's `instance_name` names, so core compares it with the instance's acknowledged id and the latest record of every configuration naming the instance, and any difference ends the run `misconfigured` (`instance_id_mismatch`) before any batch, within a configuration and across them (owner ruling ID6). The recovery for a legitimate change is `manage.py acknowledge_instance_id qualys_api_credential <instance_name> --id <new id> --as <operator> --reason "<why>"`. The plugin keeps no comparison of its own, so core's acknowledgement clears every refusal; the subscription node records the id as `last_account`, a record only. The user part is left out: another user of the same subscription is the same install. Without the header the run records `ACCOUNT_UNCONFIRMED` and reads on (ruled Q51b, 2026-11-28). The id is evidence, never the key, because neither source is guaranteed to answer, and what may not answer cannot be identity (IR6).

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| :--- | :--- | :--- | :--- | :--- |
| req-qualys-run-configuration-1 | Declared, Not Defaulted | Proposed | The collector's declaration passes core's `check_declaration`: configurable, schema version 5 with its 1→2, 2→3, 3→4 and 4→5 steps, both overlap answers, and one secret kind. | `test_the_declaration_is_what_registration_accepts`. |
| req-qualys-run-configuration-2 | Every Setting Required | Proposed | Settings leaving out the scope, any source, any integration, the networks or the account source are refused, and so are settings with any other field, `subscription` included; nothing is filled in. | Q85c; IR2. |
| req-qualys-run-configuration-3 | One Configuration, One Envelope | Proposed | A run reads the settings it was started with and the one envelope its `secret_ref` names; no other envelope is read. | |
| req-qualys-run-configuration-4 | Refused Before Any Request | Proposed | A configuration with no `secret_ref`, an envelope not loaded, of another kind or failing its schema, and settings failing theirs each end the run as `NOT_CONFIGURED` before any request, naming no value; the self-test reports the same without reading anything remote. | |
| req-qualys-run-configuration-5 | The Reported Account Is Confirmed | Proposed | For a `powered_by` configuration, with `X-Powered-By` present the run confirms `powered_by:<POD_ID>:<SUB_UUID>` through `confirm_instance` before its first batch, and an id other than the one another configuration of the instance recorded, or the acknowledged one, ends it misconfigured (`instance_id_mismatch`) with nothing written; without the header, or with one of another shape (both UUIDs must be in canonical 8-4-4-4-12 hex form), it records `ACCOUNT_UNCONFIRMED` and reads on. | The header needs Qualys Support; a subscription without it is unconfirmed, and says so. |
| req-qualys-run-configuration-6 | No Default Configuration | Proposed | The plugin ships no configuration seed; an example settings document validates against the schema. | |
| req-qualys-run-configuration-7 | The Label Moved, Not Dropped | Proposed | The step from version 3 refuses settings that still carry `subscription`, naming `instance_name` as where it goes, and passes settings without it unchanged. | `test_version_3_settings_with_a_label_are_refused_not_migrated`; IR1. |
| req-qualys-run-configuration-8 | The Complete-Read Interval Is Declared | Proposed | Settings declare `absence_retires` and `ignored_leaves_open_set` (booleans), and `complete_read_interval_hours`, a whole number of hours from 0 with no ceiling, and leaving it out is refused. The step from version 4 refuses settings missing any of the three, naming each, and passes settings with all three unchanged. A run plans a complete read when that many hours have passed since the last complete read, so 0 makes every run complete; a two-run test shows 0 gives complete then complete, and 168 gives complete then window. | Ruled 2026-12-11 (Q48e); qualys-tap#148. |

### Scope Filters

RID: `req-qualys-scope-filters`

Status: `In Development`

Two filters narrow what the standing scope reads. Both are applied by Qualys, so a host left out is never downloaded (George, Q54, 2026-11-29; `unified-systems-com/qualys-tap#109`).

#### Implementation

- `scope.max_days_since_last_vm_scan`: a whole number of days, at least 1, or `null`, declared in every scope. It is sent as Qualys's own `max_days_since_last_vm_scan` on the Host List Detection GET. Qualys documents it as "Show only hosts scanned and processed in the past number of days", and as not combinable with `vm_scan_since` or `no_vm_scan_since`, neither of which the plugin sends. With a window read, a host is read only when it was processed after the window start and scanned within the age.
- `scope.exclude_tag_ids`: a list of tag ids, possibly empty, declared with `by: tags` and refused with `all` or `asset_groups`. Qualys documents `tag_set_exclude` as "Optional when use_tags=1" and says "You must select an include tag before selecting an exclude tag", so no other scope can carry it. It is sent as `tag_exclude_selector=any&tag_set_exclude=<ids>`, so a host matching any one excluded tag is left out. Ids only, as `tag_ids` are, so renaming a tag cannot change what is read. An id that is also in `tag_ids` is refused, and so is a number written with a fraction (`30.0`), which JSON Schema's integer would admit and Qualys would receive as `30.0`.

Adding them raised the run configuration to schema version 2. A configuration stamped version 1 is migrated by a step that passes it through when it already declares both, and refuses it otherwise, naming what is missing, so core marks it invalid and leaves it as it is until the operator edits it.

Both are part of the standing scope (`req-qualys-states`). A complete read withdraws a host it no longer returns, so a host that ages out, or gains an excluded tag, becomes `withdrawn` and keeps its detections as they were. Changing either filter is a scope change: the next read is complete and withdraws nothing. The subscription records a filter only when it filters. A `null` age and an empty exclusion list are left out of the recorded standing scope, so a subscription recorded before the filters existed matches the same read, and upgrading causes no scope change. The host inventory, the AWS minting and the shared hosts all follow the detection read, so they are filtered too.

The read-only allowlist (`req-qualys-transport`) admits `max_days_since_last_vm_scan` (digits), `tag_exclude_selector` (pinned to `any`) and `tag_set_exclude` (an id list) on the detection read. Only the v2.0 text of the Host List Detection page could be read, so the observation command checks that `/api/6.0/` accepts both: `--max-days-since-last-vm-scan` and `--exclude-tag-ids` (which needs `--tag-ids`) put them on its reads, and for each one it reads the same page again without it. An HTTP 200 alone is what an endpoint that ignored the parameter would also return, so the ledger's `scope-filters-accepted` settles a filter only when it leaves out at least one host over the host-id range both pages cover. HTTP 400, or a host the filter adds, contradicts it, and a filter that leaves no host out is not reached.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| :--- | :--- | :--- | :--- | :--- |
| req-qualys-scope-filters-1 | Both Declared | Proposed | Settings whose scope leaves out `max_days_since_last_vm_scan`, or a tag scope that leaves out `exclude_tag_ids`, are refused; an age below 1 is refused. | Q85c. |
| req-qualys-scope-filters-2 | Exclusion Needs Tags | Proposed | `exclude_tag_ids` with scope `all` or `asset_groups` is refused, naming the reason, and so is an id in both lists; the URL builder refuses an excluded set without an included one. | Qualys's own rule. |
| req-qualys-scope-filters-3 | Sent As Qualys's Parameters | Proposed | The detection read carries `max_days_since_last_vm_scan=<n>` and `tag_exclude_selector=any&tag_set_exclude=<ids>` when declared, and neither when `null` or empty; the transport admits exactly those shapes. | |
| req-qualys-scope-filters-4 | Recorded Only When Filtering | Proposed | The standing scope names a filter only when it filters, so a subscription recorded without them plans a window read, not a scope change; changing the age or the excluded set is a scope change. | |
| req-qualys-scope-filters-5 | Aged-Out Host Withdrawn | Proposed | A complete read under the filters withdraws a host it no longer returns and changes none of its detections. | `req-qualys-states-5`. |
| req-qualys-scope-filters-7 | Version 2, Refused Not Filled | Proposed | The run configuration is at schema version 2. Its 1→2 step passes through settings that already declare both filters, and raises, naming the missing field, for settings that do not; core then marks the configuration invalid and leaves it unchanged. No value is filled in. | `spec-tap-cares-run-configuration.md`: the version is raised when the shape changes; v0.16.0 left it at 1 (fixed in v0.16.1). |
| req-qualys-scope-filters-6 | Effect Observed | Proposed | The ledger's `scope-filters-accepted` is settled for a filter only when the read with it leaves out a host the read without it returned; HTTP 400 or an added host contradicts it; an HTTP 200 that leaves no host out, or no filter sent, is not reached. | An HTTP 200 alone cannot tell an applied filter from an ignored one (PR #110 review). |

### The Account From A Gateway Token
----
RID: `req-qualys-account-token`

Status: `In Development`

Which Qualys account a credential reached, for a subscription whose `X-Powered-By` header is off. Turning the header on needs a ticket to Qualys Support for each subscription, and an operator may not ask for one, so without another source every run of such a subscription is `ACCOUNT_UNCONFIRMED`. Qualys's gateway login answers with a JSON Web Token, and Qualys's Connector 2.18 API notes say the identity service's tokens carry "tenant identity (`customerUuid`, `customerIntId`)". This requirement reads the customer from that token (ruled 2026-11-29, Q52, after George's Q133 through the regscale session). Whether a Reader user's token carries `customerUuid` is not yet observed: the observation ledger's `gateway-token-identity` settles it.

#### Implementation

The settings declare `account.source`, one of three, required, never inferred:

- `gateway_token`: after the reads and before any batch, log in once at the envelope's `gateway_host` and confirm `gateway_token:<customerUuid>`.
- `powered_by`: confirm `powered_by:<POD_ID>:<SUB_UUID>` from the header (`req-qualys-run-configuration-5`). No gateway login is sent.
- `none`: confirm nothing and record `ACCOUNT_NOT_CHECKED`. No gateway login is sent.

The source is the configuration's, not a precedence between the two: a subscription that turns its header on later must not change what its runs confirm. Each identity is prefixed by its source, so the two never compare as one, and changing a configuration's source makes its next run misconfigured against the id the instance recorded (`confirm_instance`, ID6), until an operator acknowledges the new one with `manage.py acknowledge_instance_id`.

The login is the one request that leaves through a second session (`tap_plugin/qualys/client.py`, `_GatewaySession`), rooted at the declared gateway host. Qualys documents it as `POST <gateway>/auth`, `Content-Type: application/x-www-form-urlencoded`, with `username`, `password` and `token=true` (Qualys, "Authentication for Gateway URLs", CSAM "API Authentication", 2026). The session's `send` refuses before anything is sent: any other method, path, query or host; a body that is not exactly those three fields in that order with `token=true` and both halves present; any other content type; an `Authorization` header or a cookie; and the overrides the API session refuses (TLS verification, a client certificate, a proxy, following a redirect). `trust_env` is off and no cookie is kept. The API session's allowlist does not change: `/auth` on it is refused, and its two POSTs stay the only POSTs it sends (`req-qualys-transport-8`).

The login is sent once a run, inside the collector's per-request ceiling, and never retried, because repeated failed logins can lock a Qualys user. A 2xx answer must be a bare compact JWT; its payload is decoded without verifying the signature. That is the same trust as the header: both arrive over the TLS connection to the declared host. What leaves the transport is the claim names and `customerUuid` when it is a UUID in canonical 8-4-4-4-12 hex form, lower-cased. A claim name is reported only when it is an identifier (a letter or underscore, then letters, digits, `_`, `.`, `:` or `-`), because a JSON key can hold any text; the others are counted, never shown. The token, and every other claim's value, is dropped there: never logged, kept, recorded or written to the grid. A token lasts four hours by Qualys's documentation, and a run never needs it after reading its customer.

No customer is `ACCOUNT_UNCONFIRMED`, and the run reads on, as for a subscription with no header: a login answered with anything but 2xx (named by its status), one not answered (named by the error's type), an answer that is not a bare JWT, a payload that is not a JSON object, and a token with no `customerUuid` of that shape. The warning's data names the claims the token carried, and counts any name of another shape, never a value.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| :--- | :--- | :--- | :--- | :--- |
| req-qualys-account-token-1 | One Guarded Login | Proposed | The gateway session sends only `POST /auth` to the declared gateway host, form-encoded, with exactly `username`, `password` and `token=true`; any other method, path, query, host, body, content type, `Authorization` header, cookie or override is refused unsent; the API session refuses `/auth`; a failed login is not sent again. | `test_qualys_client.py::TestGatewayLogin`. |
| req-qualys-account-token-2 | The Token's Customer Is Confirmed | Proposed | For a `gateway_token` configuration the run confirms `gateway_token:<customerUuid>` through `confirm_instance` before its first batch; another customer, or a `powered_by:` identity recorded before, ends it misconfigured (`instance_id_mismatch`) with nothing written; the header is not consulted. | Owner ruling ID6. |
| req-qualys-account-token-3 | The Source Is Declared | Proposed | Settings without `account.source`, or with a value outside the three, are refused; `powered_by` and `none` send no gateway login, and `none` records `ACCOUNT_NOT_CHECKED`. | Explicit over silent defaults (Q85c). |
| req-qualys-account-token-4 | No Customer, Unconfirmed | Proposed | A login refused, redirected, failed or unanswered, an answer that is not a bare JWT, and a token without a `customerUuid` in canonical UUID form each record `ACCOUNT_UNCONFIRMED` and the run reads on; the warning names the claims and never a value, and no message, result or exception carries the token, a claim value or the login. | |
| req-qualys-account-token-5 | Observed By Its Claim Names | Proposed | The observation command makes the login once, after its reads, saves no recording of it, and settles `gateway-token-identity` from the claim names: settled with `customerUuid`, contradicted without it, not reached when no token came back. | `test_qualys_observe.py`. |

### The Read-Only Transport
----
RID: `req-qualys-transport`

Status: `In Development`

How requests leave the plugin. A small client of our own over `requests`. Every request passes through one `requests.Session` subclass whose `send` decides what may be sent.

#### Implementation

`tap_plugin/qualys/client.py`. The guard is in `Session.send`, so remounting an adapter does not bypass it, and the client does not expose its session. Before anything is sent, `send` refuses:

- any URL outside the configured `api_host`;
- any redirect;
- any override of TLS verification, client certificate or proxies, with `trust_env` off so no proxy, CA bundle or netrc credential is taken from the environment;
- any operation not on the allowlist.

The allowlist is the plugin's one definition of "read", and a change to it is a spec change. It holds six operations, four GET and two POST:

- `GET /api/6.0/fo/asset/host/vm/detection/` with `action=list`;
- `GET /api/4.0/fo/knowledge_base/vuln/` with `action=list`;
- `GET /api/6.0/fo/asset/host/vm/detection/dtd/output.dtd` and `GET /api/4.0/fo/knowledge_base/vuln/knowledge_base_vuln_list_output.dtd`, the two output DTDs, with no parameters at all. The observation command reads them (`req-qualys-observe`); the collector does not;
- `POST /qps/rest/2.0/search/am/tag`, the Asset Management and Tagging tag search (`req-qualys-tags`). It is the only way Qualys lists tags: the API's only tag GET returns one tag by id. The request has no query string, is sent as `text/xml`, and its body must match one fixed template exactly: `<ServiceRequest><preferences>`, an optional `<startFromId>` of digits, a `<limitResults>` of digits, and nothing else. The client builds that body itself, and `send` re-checks it, so the POST can carry no criteria, no tag data and no other operation. An anonymous client may not send it.
- `POST /qps/rest/2.0/search/am/hostasset`, the Asset Management host asset search (`req-qualys-host-assets`; admitted 2026-11-23, Q40a). Its body must match one template: the same paging preferences, then exactly one filter, `<Criteria field="qwebHostId" operator="IN">` with 1 to 100 comma-separated digit ids. The client builds it and `send` re-checks it, under the same rules as the tag search.

A client built with no credential (`ReadOnlyClient.anonymous`) sends no `Authorization` header and may send only the two DTD reads; a credentialed client refuses to be built with an empty username or password, and the transport treats anything short of both as no credential, so the observation command can learn whether Qualys serves them without one. An optional observer on the client sees every response, with the response headers minus `Set-Cookie` and only the names of the request headers, so the observation command can record it.

The two list operations each name the parameters they may carry, as pinned values or as free values of a stated shape (digits, a comma-separated id list, an ISO-8601 time). An unnamed parameter is refused. A POST is admitted only for a read Qualys offers in no GET form, added to the list by a spec change (ruled 2026-11-20, Q8a); the tag search is the one admitted (ruled 2026-11-23, when George chose to collect every tag in the subscription knowing the list needs a POST).

Authentication is HTTP Basic with the `X-Requested-With` header Qualys requires. The session-login endpoint (`/api/2.0/fo/session/`) is not on the list, so that path is unreachable. Calls run one at a time, because the standard tier allows 2 concurrent calls per API shared by every integration on the subscription.

A 409 is read by its `SIMPLE_RETURN` code. Code 1960 (concurrency) or 1965 (rate) means wait: `X-RateLimit-ToWait-Sec` is honoured, and retries are bounded in count and total time. Any other code is a recorded error, never a wait, because a 409 from the knowledge base has been reported to mean a missing permission. The concurrency headers are read under both documented spellings (`X-Concurrency-Limit-*` and `X-ConcurrencyLimit-*`), case-insensitively. A 1960 wait is at least 30 seconds: XSOAR's integration reports the header as 0 for 1960 and waits a fixed 60 (one vendor comment, not a Qualys statement), and 8 retries of a 1-second wait would be spent in 8 seconds (unified-systems-com/qualys-tap#48).

A transient failure is asked again: a 429, 500, 502, 503 or 504, a refused or reset connection, a connect or read timeout, or a body cut short. It is retried at most 3 times, after 5, 30 and 120 seconds, inside the same total wait bound as the throttle waits; then the read fails with the last status or network error (unified-systems-com/qualys-tap#47). Any other status, a certificate or TLS failure, a proxy error, a refusal by the transport and a body over the ceiling are never retried. Reading a list again is safe because every operation is a read. The observation command turns transient retries off, because it records what Qualys answered and a retry would hide the first answer.

The per-request ceiling bounds each attempt, the request and its body, and not the waits between attempts, which the total wait bound covers; otherwise a long 1965 wait would hit the 900-second ceiling before the 1800-second wait budget (unified-systems-com/qualys-tap#49). An attempt abandoned at the ceiling is not retried, and the transport replaces the session that attempt still holds, so no later request shares a connection pool with it. Until the abandoned attempt finishes, every further read is refused unsent, so calls stay one at a time against the subscription's shared concurrency limit. The run's total ceiling reaches inside the retries: no attempt starts once it has passed, and no wait starts that would reach it, so a run ends at most one per-request ceiling past its own (plus however late the operating system returns from a sleep, which no sleep can rule out), the bound it had before the per-request ceiling moved around each attempt (PR #62 round 4).

The next-page URL in `RESPONSE/WARNING/URL` is followed only when it names the same host and the same operation's path, and its parameters pass the same allowlist.

Responses are bounded before parsing: a body over 256 MiB is refused, and so is XML nested deeper than 64 levels or carrying a DTD that declares entities. XML is parsed with `defusedxml`, never the standard library parser. Each refusal is recorded as not read. A read also has a total time ceiling.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-qualys-transport-1 | Allowlist At The Transport | Proposed | Every request passes through one `send` that refuses any operation not on the list; a POST, a DELETE, the session-login path, an aliased method and a request from another module are each refused. | Negative tests for each; a source scan is secondary. |
| req-qualys-transport-2 | Bound To The Host | Proposed | A request to any other host, scheme or port is refused, and so is any redirect, before a second request is sent. | The session holds the credential. |
| req-qualys-transport-3 | Unnamed Parameters Refused | Proposed | A request carrying a parameter the allowlist does not name, or a named one in the wrong shape, is refused before it is sent. | |
| req-qualys-transport-4 | Throttling Is Waited, Other 409s Are Errors | Proposed | A 409 with code 1960 or 1965 waits the time Qualys gives, within the retry bound; a 409 with any other code is a recorded error; exhaustion is a recorded failure, never an empty result. | `LIM`; Microsoft's KB note. |
| req-qualys-transport-5 | Next Page Stays Put | Proposed | A next-page URL naming another host, another path or an unlisted parameter ends the read as a recorded failure. | |
| req-qualys-transport-6 | Hostile XML Refused | Proposed | A body over the size ceiling, nested past the depth ceiling, or declaring entities is refused and recorded as not read, never partly stored; tests feed each case. | `defusedxml`. |
| req-qualys-transport-7 | Verification Cannot Be Overridden | Proposed | A per-request `verify`, `cert` or `proxies` override is refused; the CA bundle is applied on the session by the plugin only. | |
| req-qualys-transport-8 | POST Only By Spec Change | Proposed | The allowlist holds exactly two POSTs, the tag search and the host asset search, and a test fails if the POST list changes; the host asset body is refused with any other criterion or more than 100 ids. That POST is refused unsent with a query string, with any content type but `text/xml`, with a body outside its template (criteria, tag data, anything else), from an anonymous client, and on any other path, the tag create, update and delete paths among them; a GET to the tag search path is refused too. | Ruled 2026-11-20 (Q8a); the tag search admitted 2026-11-23. `test_qualys_tags.py::TestTheOnePost`. |
| req-qualys-transport-9 | Transient Failures Retried, Waits Outside The Ceiling | Proposed | A 429 or 5xx in the transient set, or a network error, is retried at most 3 times with backoff inside the total wait bound; other failures are not retried; a 1960 wait is at least 30 seconds; the per-request ceiling wraps each attempt and no wait runs inside it; no attempt starts once the run's ceiling has passed, and no wait starts that would reach it. | unified-systems-com/qualys-tap#47, #48, #49. |

### Probe And Provenance
----
RID: `req-qualys-probe`

Status: `In Development`

Before reading data in earnest, the collector checks that the credential works and the pinned version answers, and records what the subscription says about itself, so a detection can be judged against the read behind it.

#### Implementation

The probe is the first detection page with `truncation_limit=1`. It is an ordinary allowlisted read, so the plugin needs no extra endpoint. A 401, or a response that is not a detection document, ends the run before any node is written, recorded as an error. From the probe and from every later response, the run records:

- the API versions used (from the constants);
- the rate-limit and concurrency headers as returned, under both spellings;
- any end-of-support or deprecation text Qualys puts in a response's warning element, as `API_VERSION_EOS` with the text bounded and stored.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-qualys-probe-1 | Probe Before Data | Proposed | The probe completes before the full read, and its results are on the scan run. | |
| req-qualys-probe-2 | Refused Credential Stops | Proposed | A 401 or a non-detection response to the probe ends the run with nothing written. | |
| req-qualys-probe-3 | End Of Support Is Visible | Proposed | Deprecation or end-of-support text in any response is recorded on the run as `API_VERSION_EOS`; a test feeds a response carrying it. | The text's shape is unobserved. |
| req-qualys-probe-4 | Limits Recorded | Proposed | The rate-limit and concurrency headers of the last response are on the run, `null` where absent. | |

### Contract Extract And Offline Tests
----
RID: `req-qualys-contract-extract`

Status: `In Development`

A committed extract of the part of Qualys's output DTDs this plugin reads, produced by a script and never typed, and tests that check the parser against it with no network. The plugin's `ci` boot record excludes network access, so nothing in the normal suite calls Qualys.

#### Implementation

`tap_plugin/qualys/contract/extract.json`, with a JSON Schema and a `description` on the top level and every entry. `tap_plugin/qualys/contract/reduce.py` produces it from a DTD and the element paths named in `contract/consumed.json`: each consumed element, its content model, its attributes and whether each is required. The committed sources are the host detection 6.0 output DTD and the knowledge base 4.0 output DTD, under `tests/vendor/`, with `provenance.json` recording where each came from, the fetch date and its hash. They are the DTDs Qualys serves at the documented paths, fetched without a credential from the US1 platform host and saved byte for byte. The first copies came from Qualys's DTD reference ([DTD](https://cdn2.qualys.com/docs/qualys-api-vmpc-dtd-reference.pdf)), which shows the `/api/2.0` outputs. The served 6.0 and 4.0 DTDs extend those with optional children only, and replaced them on 2026-11-21. `contract/build.py` regenerates the extract, and `--check` tests it.

Every response is checked against the extract before any node is written. A required element that is missing or malformed fails that page. An empty or whitespace-only page within the page-size ceiling (even with a 200) fails it too, refused as `EmptyBody` (an oversized one is refused for its size first, never scanned) so the run's record tells it from a malformed page: an empty answer is missing evidence, never a page with no hosts, because a complete read that took it for one would withdraw every host held (unified-systems-com/qualys-tap#52, ruled Q30a). An element the extract does not name is tolerated and not stored. A required child is checked only when the plugin reads it, so an unread element the DTD requires (the knowledge base's `DISCOVERY`) cannot fail a page. Where a DTD names an element in a content model but never declares it, `consumed.json` lists it under `named_not_declared` with the reason; the reducer checks the name really is named and really is undeclared, and records it with no content model. The reference PDF left `ASSET_ID` undeclared; the served DTD declares it, so no element is listed today. The served DTD declares `CLOUD_PROVIDER_TAGS` as `(CLOUD_TAG+)` and `CLOUD_TAG` as `(NAME, VALUE, LAST_SUCCESS_DATE)`. Each tag's `NAME` and `VALUE` are read into the host's `cloud_tags` (`req-qualys-aws`). `LAST_SUCCESS_DATE` is not read under `CLOUD_TAG`. The check matches children by name, and the same element is read under `ATTRIBUTE`, so the parser names it as not read under `CLOUD_TAG`. A tag that lacks it therefore refuses no page, while one lacking `NAME` or `VALUE` still does. Ledger `cloud-provider-tags-shape` stays open until a recording confirms the DTD. The reducer takes a DTD as data and never resolves an external entity or fetches anything. It refuses a document over a fixed size, treats a parameter-entity cycle as an error, and bounds expansion: at most 1,000 parameter-entity references expanded and at most 1 MiB of expanded text per document, so an acyclic chain cannot grow exponentially.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-qualys-contract-extract-1 | Generated, Not Typed | Proposed | The extract is the reducer's output from the committed DTDs; a test regenerates it and compares. | |
| req-qualys-contract-extract-2 | No Network In The Suite | Proposed | The plugin's tests open no socket; the client and parser run against fixtures. | |
| req-qualys-contract-extract-3 | Validate Before Write | Proposed | A page whose required elements fail the extract writes nothing; a required scope that fails is an error, an optional one is recorded as not read. | |
| req-qualys-contract-extract-4 | Reducer Is Bounded | Proposed | The reducer refuses an external entity, an entity cycle, an oversized document and an acyclic exponential parameter-entity chain, each without any I/O of its own; tests feed each case. | |
| req-qualys-contract-extract-5 | Malformed Knowledge Base Is A Recorded Failure | Proposed | A knowledge-base page that is not well-formed is recorded as not read for its QIDs, and the run continues. | QualysETL release notes. |
| req-qualys-contract-extract-6 | Empty Body Is A Named Failure | Proposed | An empty or whitespace-only page within the page-size ceiling is refused as `EmptyBody` (an oversized one is refused for its size), recorded as `not read: EmptyBody`; the walk is incomplete, nothing is withdrawn and the watermark holds. On the probe it is a failed probe. | unified-systems-com/qualys-tap#52, ruled Q30a. |

### Scheduled Drift Check
----
RID: `req-qualys-drift-ci`

Status: `In Development`

A scheduled workflow compares the DTDs Qualys serves with the committed sources, reduces both with the same reducer, and fails when what the plugin reads has changed.

#### Implementation

`.github/workflows/qualys-drift.yml`, scheduled weekly and on demand, with `contents: read` and no write token: the failing run is the signal, and no issue is opened. Its `served` job runs `python -m tap_plugin.qualys.contract.drift`, which uses only the standard library, so that job installs nothing. It fails on a changed consumed element and lists other changes in the run summary without failing.

Qualys serves its API DTDs without a credential: fetched from `qualysapi.qualys.com` on 2026-11-21. So the workflow fetches both from the documented DTD paths on that host (`drift served`), with no redirect followed and a size bound. Other platforms are not checked; the ledger entry `dtd-unauthenticated` stays open for them, and the observation command reports it per subscription. Two other modes stay available by hand:

- `drift reference` compares the reference PDF's hash with the one recorded in `provenance.json`, for a platform that does not serve its DTDs;
- `drift file <document> < <path>` compares a DTD on disk, read from standard input; the command takes no path.

The DTDs carried by each export archive are compared at load time through the same function (`req-qualys-file-import`).

A second job, `elastic-fixtures`, holds the parsers to third-party pages (unified-systems-com/qualys-tap#45, ruled Q28a). Elastic's `qualys_vmdr` integration ships a mock Qualys server whose configuration carries 5.0 detection pages and 4.0 knowledge-base pages from three platforms. It is under the Elastic License 2.0, so it is never committed here. `python -m tap_plugin.qualys.contract.elastic` fetches it at a pinned commit, refuses it unless its SHA-256 is the recorded one, and parses every page. The job fails if a page is refused, or if a page yields a different count of hosts, detections or QIDs than recorded. The parser needs `defusedxml`, which the job installs by hash into a throwaway virtual environment, at the same pin as `pyproject.toml`. The suite opens no socket (`req-qualys-contract-extract-2`), so the fetch lives here; the extraction and the expectations are tested offline. Moving the pin is one deliberate change: commit, hash and expectations together.

No credential is ever placed in CI.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-qualys-drift-ci-1 | Fails On Consumed Drift | Proposed | A change to a consumed element, attribute or content model fails the run. | |
| req-qualys-drift-ci-2 | Reports Other Changes Without Failing | Proposed | A change outside the consumed set is listed in the run summary and does not fail. | |
| req-qualys-drift-ci-3 | Read-Only Permissions, No Credential | Proposed | The workflow grants `contents: read` only, opens no issue and uses no Qualys credential. | |
| req-qualys-drift-ci-4 | DTDs In Hand Are Compared Too | Proposed | The DTDs an export archive or a live run carries are reduced and compared with the extract when they are loaded, and a consumed difference is recorded on the run as `CONTRACT_DRIFT`. | Covers the case where CI cannot reach a DTD. |
| req-qualys-drift-ci-5 | Third-Party Pages Are Parsed | Proposed | A scheduled job fetches Elastic's `qualys_vmdr` mock configuration at a pinned commit, refuses it unless its SHA-256 matches, and fails if any page is refused or yields other counts than recorded. | unified-systems-com/qualys-tap#45; not vendored (Elastic License 2.0). |

### The Observation Command
----
RID: `req-qualys-observe`

Status: `In Development`

A tool for whoever tests against a real subscription. It reads a subscription through the read-only client in a fixed order, records every raw response locally, and reports which entries in the open-assumptions ledger the responses answered. It is not the collector and writes nothing to the grid.

#### Implementation

`tap_plugin/qualys/observe.py`, run as `python -m tap_plugin.qualys.observe --list` to see the envelopes and `--key <key>` to observe one. `--key` needs its scope declared, `--asset-group-ids`, `--tag-ids` or `--unscoped`, because an envelope no longer carries one and an undeclared scope must not read as everything the Reader user sees. `--dry-run` prints the plan and sends nothing. It imports nothing from the grid, so it runs without Django. The order is:

1. the probe;
2. one full detection page with every parameter of `req-qualys-detection-read`;
3. the knowledge-base records for that page's QIDs, at most ten requests, no paging followed;
4. the comparison reads three ledger entries need: the probe's host again, pinned by its id, without `host_metadata` (`cloud-resource-id-without-metadata`; a different host returned is not compared), and, only when the page holds an ignored or disabled detection, the same page from its first host id without `include_ignored` and `include_disabled` (`ignored-disabled-default`); and, for each scope filter given (`--max-days-since-last-vm-scan`, `--exclude-tag-ids`), the same page without that one filter (`scope-filters-accepted`);
5. the two DTDs, first by a client with no credential (`dtd-unauthenticated`), then with the credential only if that was refused (HTTP 401 or 403); any other failure leaves the DTD unread;
6. the gateway login, once (`gateway-token-identity`, `req-qualys-account-token`). It is the one exchange the command does not save, because its answer is a live token: only its outcome and the token's claim names are kept.

Every read goes through `ReadOnlyClient` and its allowlist, and the gateway login through its own guarded session, each bounded by the collector's per-request ceiling. A read that fails is reported as a step outcome, and the reads after it still run, except that a failed probe skips the reads that depend on it.

A response is saved as one file with its status, the response headers minus any `Set-Cookie`, the names (never the values) of the request headers, and the body. A response whose body the transport refused to read (past the size ceiling, or a broken stream) is still saved, with its status and headers, an empty body and the reason. The file is a JSON header line, a blank line, then the body exactly as received. The files go under `~/.local/state/qualys-observe/<key>/<UTC time>/`, or under `--out`, refused when the directory is inside a repository or any directory below the checked base is a symbolic link, and refused when the base or key directory is writable by group or others, or the key directory belongs to another user. Each directory below the base is opened relative to the one above it without following a link, and every file is written through a handle held on the run directory, so renaming or replacing a directory on the path after its check cannot redirect a recording. Directories the command creates are owner-only (0700); an existing one keeps its mode and files owner-only (0600), never overwriting; a second observation of the same key in the same second gets its own directory, suffixed `-2`, `-3` and so on. The report prints shapes, counts and statuses, never a body, credential, host name, address or account id. It exits 0 when the probe was read, 1 when it was not, and 2 when it could not start.

The open-assumptions ledger is `tap_plugin/qualys/observe_assumptions.json`, with a JSON Schema. Its v0 entries, each settled only by a recording:

| Entry | The assumption |
| --- | --- |
| `subscription-identity` | Whether any read in the allowlist returns a subscription identifier |
| `ec2-account-attribute` | The EC2 account-id attribute name in `METADATA/EC2` |
| `cloud-resource-id-without-metadata` | Whether `CLOUD_RESOURCE_ID` is returned without `host_metadata` |
| `ignored-disabled-default` | Whether ignored and disabled detections are excluded when the parameters are omitted |
| `unique-vuln-id-collision` | Whether one `UNIQUE_VULN_ID` is seen under two QIDs |
| `kb-409-meaning` | Whether a knowledge-base 409 can carry a code other than 1960 or 1965 |
| `concurrency-header-spelling` | Which concurrency header spelling is returned |
| `dtd-unauthenticated` | Whether the API DTDs are served without a credential |
| `eos-warning-shape` | The shape of an end-of-support warning |
| `package-table-variants` | Which package-table header variants appear in result text |
| `cloud-provider-tags-shape` | The shape of `CLOUD_PROVIDER_TAGS`, which the DTD names but does not declare |
| `gateway-token-identity` | Whether a Reader user's gateway token carries `customerUuid` (`req-qualys-account-token`) |
| `scope-filters-accepted` | Whether `/api/6.0/` accepts and applies `max_days_since_last_vm_scan` and `tag_set_exclude` (`req-qualys-scope-filters`) |

Each entry states the question, the assumption the plugin works under today, and which response settles it. The report gives every entry one outcome: settled (a recording agrees with the assumption), contradicted (one disagrees) or not reached (nothing recorded could decide it). A contradicted entry is a spec change to make, citing the recording. A check that itself fails is reported as not reached, never hiding the others.

Recordings are never committed. A fixture is committed only after the operator has reviewed a trimmed copy.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-qualys-observe-1 | Only Allowlisted Reads | Proposed | Every request goes through the same transport; nothing outside the allowlist is reachable. | |
| req-qualys-observe-2 | Local And Private | Proposed | Recordings are written outside any repository with owner-only permissions, and nothing is written to the grid. | The repository is public. |
| req-qualys-observe-3 | Nothing Sensitive Printed | Proposed | The report contains no body, credential, host name, address or account id; text that came from Qualys is stripped of control characters and bounded before it is printed. | |
| req-qualys-observe-4 | Every Ledger Entry Reported | Proposed | Each ledger entry appears in the report as settled, contradicted or not reached. | |
| req-qualys-observe-5 | Dry Run Sends Nothing | Proposed | `--dry-run` and `--list` send no request. | |

### Three States And Resolution
----
RID: `req-qualys-states`

Status: `In Development`

How the collector records absence and change. Every place absence can occur has three outcomes, and the plugin keeps them apart. A detection resolves on Qualys's word alone.

#### Implementation

The following are each recorded as *not read* on the scan run with the reason, never as zero detections:

- a page that failed validation;
- a call that failed after its retries;
- a read refused by a filter Qualys rejected;
- a QID whose knowledge-base record could not be read.

A field nothing observed is `null`, an observed-empty list is `[]`, and an observed empty string stays `""`.

**Resolution.** A detection's state follows Qualys's `STATUS` as returned (`New`, `Active`, `Re-Opened`, `Fixed`) and is stored exactly. It is `resolved` exactly when Qualys reports `Fixed`, with `resolution_source: qualys_fixed` and Qualys's `LAST_FIXED_DATETIME`. When a later read reports the same detection `Re-Opened` or `Active`, it reopens. A detection absent from a read never changes state, whatever the read's scope: absence in a window read means only "not processed in this window", and absence in a complete read has no meaning Qualys has documented (ruled 2026-11-20, Q7c). Nothing is deleted. So a detection stays open, and its neutral finding with it, until Qualys says Fixed: a host purged from Qualys, an ignored or disabled detection Qualys never re-tests, and a QID Qualys stops returning all stay open. That is deliberate, and the README and the neutral finding's description state it so a consumer does not read it as a collector fault.

**Withdrawn hosts.** A host Qualys no longer reports in a complete read of the subscription's standing scope is marked `withdrawn`, with the run that saw it gone. A complete read has no time window and no filter beyond the standing scope, which is the least-privilege setup this spec recommends, so withdrawal works under it. With `absence_retires` on, its open detections are withdrawn as well (`req-qualys-states-10`). Otherwise its detections keep the state they had, because a host leaving the scope or the subscription is not evidence that anything on it was fixed. A host the read returns in a state its configuration lists is a different case, the host's own word about itself (`req-qualys-lifecycle`). A host that returns becomes `current`. A window read, a read narrower than the standing scope, a failed read and the first read after the standing scope changed withdraw nothing.

QID nodes carry no `state`: they are reference data, not assertions.

**Withdrawn, where the configuration opts in.** A detection or a neutral finding can leave the open set without a fix, as `withdrawn`, never `resolved`. Each withdrawn detection records the run that withdrew it (`withdrawn_in_run`) and its reason (`withdrawal_reason`). Nothing is deleted. Two settings decide it, and both are required with no default:
- **`absence_retires`** (George, Q48a-d; qualys-tap#147). After a fully complete read, which the detection walk alone decides, an open detection the read did not return is withdrawn: `absent from a complete read` on a host it returned, `host absent from a complete read` on one it did not. These rewrites, and the findings they change, ride in the seal, so a run whose write stops short withdraws nothing. A finding withdrawn this way is written as a node only: its edges stand, and no claim is sent for it.
- **`ignored_leaves_open_set`** (Q47c, Q50; qualys-tap#150). A detection Qualys reports with `IS_IGNORED` or `IS_DISABLED` set to 1, and not `Fixed`, is withdrawn as `ignored in Qualys` when read, honouring the operator's decision in Qualys.

A neutral finding is `open` while any of its detections is open, else `withdrawn` while any left without a fix, else `resolved`. A finding is never created withdrawn.

A host or detection that returns is the same node and is open again. A host the grid held withdrawn that comes back in a read that was not complete sets the subscription's `complete_read_due`, and the next run then reads the whole standing scope (Q48c), which clears it. With both settings false, absence and the ignore flags change no detection, as before.

**Claimed reference edges.** The reference edges qualys alone writes are claimed so that a superseded edge retires (qualys-tap#149):
- a host's `TRACKS_HOST` and `TRACKS_EC2_INSTANCE`, outbound from the qualys host, claimed for each type this run sent from it;
- a finding's `DETAILS_COMPLIANCE_FINDING`, inbound to the finding, complete only when every detection behind the finding was written this run;
- a QID's `ABOUT_VULNERABILITY`, outbound from the QID, claimed only when the knowledge base returned it this run.

A run that cannot say it saw each host once, or that drifted (ID3), claims partial.

**Retiring needs reconcile authority.** Core applies a run's edge-authority claims (these, and the carrier, found-on and child-tag claims) only when the run has reconcile authority, which from tap 0.10 is two switches, both on: the Collector's, which an operator arms with `manage.py arm_reconcile <collector_registry> --on --as <operator>` (a manual operator act; George, Q47a), and the run configuration's `reconcile_authority`, which every collector configuration states (`req-tap-cares-runconfig-reconcile`). The collector reads the effective value from its run context, the same value core's reconcile reads, and never from a node. Without it, superseded edges stay, and a run that sent any complete claim warns `RECONCILE_AUTHORITY_OFF` with the count (qualys-tap#151). The collector spends no reconcile budget: withdrawal is a host state the read itself decides (`req-qualys-states-5`).

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-qualys-states-1 | Not Read Is Not Clean | Proposed | A page or call not read produces no state change and is listed as not read on the run with its reason. | |
| req-qualys-states-2 | Null Is Unobserved | Proposed | A field the response did not carry is `null`, never `""`, `0` or `false`. | |
| req-qualys-states-3 | Only Fixed Resolves | Proposed | A detection is `resolved` only when Qualys reports it `Fixed`; a test drops a detection from a complete read and finds it unchanged. With `absence_retires` on, absence withdraws (states-10), and still never resolves. | Ruled 2026-11-20 (Q7c); opt-in amended 2026-12-11 (Q48). |
| req-qualys-states-4 | Re-Opened Reopens | Proposed | A resolved detection that Qualys reports `Re-Opened` or `Active` becomes open again, with every other field updated as returned. | |
| req-qualys-states-5 | Withdrawn Host, Untouched Detections | Proposed | A host absent from a complete read of the standing scope becomes `withdrawn` and none of its detections change state; a window read, a narrower read and the first read after a scope change withdraw nothing; a test sets a standing asset-group scope and withdraws a host that left the group. | Ruled 2026-11-20 (Q7c). |
| req-qualys-states-6 | Nothing Is Deleted | Proposed | No run deletes a node the plugin wrote. | |
| req-qualys-states-7 | Claimed Edge Removals Can Apply | Proposed | A run that writes its detections records one completeness surface for the detection listing (`subscription.host_detections`, subject the subscription key, `edge_type` null, its own walk, admission, filter and batches), so core's reconcile phase runs and applies the run's edge-authority claims (a finding's changed carriers) under the Collector's reconcile authority; with no containment edge named and no qualys type declaring `CONTAINMENT_EDGES`, core derives no retirement candidate, so host withdrawal stays this plugin's. | Ruled 2026-11-29 (Q59). The authority is an operator act per install: `manage.py arm_reconcile <collector> --on --as <operator>`. `test_qualys_collector.py::TestFirstRun::test_the_run_states_its_detection_listing_and_delegates_no_retirement`. |
| req-qualys-states-8 | Own Reference Edges Are Claimed | Proposed | A whole run sends a complete claim for each qualys host's `TRACKS_HOST` and `TRACKS_EC2_INSTANCE` it wrote, each finding's `DETAILS_COMPLIANCE_FINDING` whose detections it wrote all of, and each returned QID's `ABOUT_VULNERABILITY`; two-run tests retire the superseded edge of each of the first three. | qualys-tap#149 |
| req-qualys-states-9 | Unarmed Collector Warns | Proposed | A run that sends a complete claim on a Collector whose reconcile authority is off warns `RECONCILE_AUTHORITY_OFF` with the count and the command that arms it; an armed collector, or a run with no complete claim, does not. | Ruled 2026-12-11 (Q47a); qualys-tap#151 |
| req-qualys-states-10 | Absence Withdraws Where Opted In | Proposed | With `absence_retires` on, a fully complete read withdraws each open detection it did not return, with the run and the reason (`absent from a complete read`, or `host absent from a complete read`), and its neutral findings become `withdrawn`. A resolved detection stays resolved. A window read withdraws nothing, and with the setting off nothing changes. Two-run tests cover a detection and a host. | Ruled 2026-12-11 (Q48a, b, d); qualys-tap#147. |
| req-qualys-states-11 | Ignored In Qualys Leaves The Open Set Where Opted In | Proposed | With `ignored_leaves_open_set` on, a detection read with `IS_IGNORED` or `IS_DISABLED` 1, and not `Fixed`, is withdrawn as `ignored in Qualys`, and it is open again once read without the flag. Its findings follow, open while another detection keeps them open. With the setting off the flags are only stored. A three-run test covers open, withdrawn and open again. | Ruled 2026-12-11 (Q47c, Q50); qualys-tap#150. |
| req-qualys-states-12 | A Returning Host Forces A Complete Read | Proposed | With `absence_retires` on, a host the grid holds withdrawn that a read returns is current again, and the detections returned are open. If that read was not complete, the subscription's `complete_read_due` is set, the next run is planned complete, and a fully complete read clears it. A three-run test covers it. | Ruled 2026-12-11 (Q48c); qualys-tap#147. |
| req-qualys-states-13 | A Withdrawn Finding Says Why | Proposed | A withdrawn neutral finding carries compliance_core's `withdrawal_reason` (compliance-core-tap 0.9.6): `not_returned` for `absent from a complete read`, `target_not_returned` for `host absent from a complete read`, `ignored_at_source` for `ignored in Qualys`. Where its detections were withdrawn for different reasons, the detection withdrawn first gives it, ordered by the start of the withdrawing run, then QID and unique id, so the reason does not change on later runs. An open or resolved finding is written with `null`, which clears a reason when it reopens. | atc2, 2026-12-11 (first withdrawn wins); compliance-core-tap#136. |
| req-qualys-states-14 | And When | Proposed | A withdrawn neutral finding carries compliance_core's `withdrawn_at` (compliance-core-tap 0.9.7): the start of the run that withdrew the same detection that gives the reason, as an ISO date-time; `null` where that run's start is not known. An open or resolved finding is written with `null`, which clears it when it reopens. | George, Q56 option i; atc2 2026-12-12; compliance-core-tap#139. |

### The Detection Read
----
RID: `req-qualys-detection-read`

Status: `In Development`

What one run asks Qualys for, and how a run knows where the last one stopped.

#### Implementation

Every detection read sends `action=list`, `status=New,Active,Re-Opened,Fixed`, `show_results=1`, `show_reopened_info=1`, `include_ignored=1`, `include_disabled=1`, `show_asset_id=1`, `host_metadata=ec2`, `show_cloud_tags=1`, `show_qds=1` and `show_qds_factors=1` (without it Qualys returns no `QDS_FACTORS`, so `qds_factors` would always be null on a live read; unified-systems-com/qualys-tap#50), plus the run configuration's scope filter unless it is `all`. It pages by the next-page URL Qualys returns (`truncation_limit=1000`, documented default).

The first run for a subscription is **complete**: no time filter, and no filter beyond the standing scope. A later run is complete again once the run configuration's `complete_read_interval_hours` have passed since the last complete read (0: every run; George, Q48e). This is what lets absence be judged under the standing scope. Otherwise a later run is a **window** read: `vm_processed_after` set to the previous successful run's watermark, minus a fixed overlap of one hour so a detection processed during the last read is not missed. The watermark is the start time of a run whose every page was read and validated, and it is stored on the subscription node. A run that failed, stopped early, ended on a next-page URL it did not follow (`TRUNCATED`), holds pages that are not one unbroken next-page chain (`TRUNCATED`: a page other than the last with no link, or a following page whose first host is below the link's `id_min` or not above the linking page's last host; `unified-systems-com/qualys-tap#19`), hit a size or time ceiling, recorded any detection page in `scopes_not_read`, or read any page only partly (an unkeyable detection, `req-qualys-detection-5`) does not advance it. A complete read is repeated on a fixed interval (default 7 days, a constant in v0) so host withdrawal (`req-qualys-states`) can be judged. `detection_updated_since` is not used until the ledger settles it.

The run records:

- the canonical filter it applied;
- whether it was complete or a window, and the window bounds;
- the page count;
- whether the last page ended on a next-page URL that was not followed, and, when the pages are not one chain, where it broke.

The chain check cannot see a page dropped cleanly from the middle whose successor still starts above the link's `id_min`, because host ids are sparse and Qualys does not say where the next page starts. A live read builds its own chain, so this limit matters only for an archive, whose page list the operator vouches for (`req-qualys-file-import`).

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-qualys-detection-read-1 | All Statuses Requested | Proposed | Every detection read carries all four statuses; a test fails a request without `Fixed`. | Without it, Fixed never arrives. |
| req-qualys-detection-read-2 | Ignored And Disabled Collected | Proposed | Every detection read carries `include_ignored=1` and `include_disabled=1`, and the flags are stored on each detection. | Ruled 2026-11-20 (Q5b). |
| req-qualys-detection-read-3 | Watermark Only From A Clean Run | Proposed | The watermark advances only after a run whose every page was read and validated; a failed run, a `TRUNCATED` run, a run that hit a ceiling, a run with any detection page not read, and a run with a page holding one unkeyable detection each leave it as it was, and a test covers each. | |
| req-qualys-detection-read-4 | Filter Recorded | Proposed | The run records the canonical filter, the read kind and the window bounds exactly as sent. | |
| req-qualys-detection-read-5 | Invalid Filter Refuses | Proposed | A scope Qualys rejects ends the run before any node is written; it never falls back to an unfiltered read. | |

### Subscription And Scan Run
----
RID: `req-qualys-subscription-run`

Status: `In Development`

The record of which subscription was read and what each collection did.

#### Implementation

- `qualys_subscription` (`qualys.area: run`): one per `instance_name`, keyed by `subscription_key`: the compact JSON array `[instance_name]`, the key every other Qualys type carries, never a delimiter join (IR1). It carries the hosts and account it was last reached at (`last_reached_api_host`, `last_reached_gateway_host`, `last_account`; `req-qualys-identity-drift`), the watermark, the standing scope, the time of the last complete read and the API versions last used.
- `qualys_scan_run` (`qualys.area: run`): one per collection, keyed `(subscription_key, tap_run_id)`, so every edge a run's batch writes resolves to one run node. It is run-minted from tap 0.10 (`req-tap-cares-run-id`): `tap_run_id` is core's field, and the type has no run id of its own. A live collection sends its collection job's id, which is the run's id and the value core stamps (`req-tap-cares-run-id-11`); core refuses any other, and `cares.run.inspect` lists the scan run as the node that run minted. A file load (`req-qualys-file-import`) runs outside any TAP run, so it mints a UUID and states it; outside a run the stamp is asserted provenance (`req-tap-cares-run-id-17`; George, Q254a). Two consequences of that: a load's scan run is found by its id only, since no run node exists for a load, and loading the same archive again mints a new scan run, as it did before. The same id is what a run writes as `withdrawn_in_run` on the hosts, tags and detections it withdraws; it is a dashed UUID (before 0.10 it was 32 hexadecimal characters). It carries:
  - `source` (`api` or `file`);
  - the probe results;
  - the read kind, filter and window;
  - `scopes_not_read`, with a reason each;
  - the counters (hosts, detections, QIDs, neutral findings, packages, EC2 links found and unresolved);
  - the warning codes below, the one place they are defined.

`RUN_OF_SUBSCRIPTION__qualys` joins the run to its subscription.

| Warning | Meaning | Source |
| --- | --- | --- |
| `API_VERSION_EOS` | Qualys reported end of support for a version read | `req-qualys-probe-3` |
| `CONTRACT_DRIFT` | A DTD in hand differs from the extract in a consumed element | `req-qualys-drift-ci-4` |
| `THROTTLED` | At least one 409 wait occurred | `req-qualys-transport-4` |
| `TRUNCATED` | A read stopped with a next-page URL not followed | `req-qualys-detection-read-4` |
| `EC2_UNRESOLVED` | One or more hosts named an AWS instance `aws_core` does not hold | `req-qualys-ec2-link-3` |
| `AWS_CORE_ABSENT` | `aws_core` is not installed, so no EC2 link was attempted | `req-qualys-ec2-link-4` |
| `VALUE_DROPPED` | One or more values were stored as null because their column could not hold them; the detail names each | `req-qualys-detection` |
| `READ_KIND_DOWNGRADED` | A run labelled complete carried a filter other than the standing scope, so it was treated as narrower and withdrew nothing | `req-qualys-states-5` |
| `IDENTITY_DRIFT` | The subscription was reached at an API or gateway host other than the one it was last reached at, so the run resolved nothing by absence; the detail names each host that moved | `req-qualys-identity-drift` |

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-qualys-subscription-run-1 | One Subscription Per Name | Proposed | The subscription key is the JSON array of the envelope's `instance_name` alone; two names are two subscriptions, one name at two hosts is one, and a test shows that derived keys whose concatenations match (`("x.y", "z")` and `("x", "y.z")`) encode differently. | Revised 2026-12-08: the host left the key (IR1, IR2). |
| req-qualys-subscription-run-2 | Run Records Its Source | Proposed | Every run records `source` as `api` or `file`, with the export manifest's time for a file. | |
| req-qualys-subscription-run-3 | Warnings Defined Once | Proposed | Every warning code a run can record is in the table above; a test fails on an unlisted code. | |

### Hosts
----
RID: `req-qualys-host`

Status: `In Development`

A host as Qualys tracks it. This is Qualys's view of a machine, not the machine itself. The EC2 instance is `aws_core`'s, and this node links to it (`req-qualys-ec2-link`).

#### Implementation

`qualys_host` (`qualys.area: observation`), keyed `(subscription_key, host_id)` where `host_id` is Qualys's `ID`. It carries, as returned:

- identity and tracking: `ASSET_ID`, `IP`, `IPV6`, `TRACKING_METHOD` (for example `IP`, `DNS`, `AGENT`, `EC2`), `DNS`, `NETBIOS` and `OS`;
- scan times: `LAST_SCAN_DATETIME`, `LAST_VM_SCANNED_DATE`, `LAST_VM_AUTH_SCANNED_DATE` and the agent's last check-in where returned;
- cloud fields: `CLOUD_PROVIDER`, `CLOUD_SERVICE`, `CLOUD_RESOURCE_ID` and the deprecated `EC2_INSTANCE_ID`, each kept as returned;
- the EC2 metadata attributes as a JSON object of name to value;
- the cloud tags as a list.

`state` is `current` or `withdrawn` (`req-qualys-states-5`). Timestamps are stored as the strings Qualys returns, beside a parsed UTC value. `LAST_SEEN_IN_RUN__qualys` moves to the run that last read the host.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-qualys-host-1 | Keyed By Qualys's Host Id | Proposed | Two reads of one host id in one subscription are one node; the same id in two subscriptions is two nodes. | Whether host ids are unique across subscriptions is unobserved; the key does not rely on it. |
| req-qualys-host-2 | Cloud Fields As Returned | Proposed | `CLOUD_RESOURCE_ID`, `CLOUD_PROVIDER`, `CLOUD_SERVICE` and `EC2_INSTANCE_ID` are stored exactly as returned, each `null` when absent. | |
| req-qualys-host-3 | Agent And Scanner Alike | Proposed | Hosts tracked by agent and by IP or DNS are the same type, with `TRACKING_METHOD` telling them apart. | Ruled 2026-11-20 (Q1a). |

### Detections
----
RID: `req-qualys-detection`

Status: `In Development`

One detection: Qualys's assertion that a QID was found on a host.

#### Implementation

`qualys_detection` (`qualys.area: finding`), keyed `(subscription_key, host_id, qid, unique_vuln_id)`. Qualys documents that one `UNIQUE_VULN_ID` can be shared by a vulnerability and an information-gathered finding, so the QID is part of the key. The host id is in the key so that the key never rests on a fact the node does not carry. Port, protocol and SSL are properties, not key parts.

The node carries, as returned:

- the detection: `TYPE`, `PORT`, `PROTOCOL`, `FQDN`, `SSL`, `STATUS`, `SEVERITY`;
- its history: `FIRST_FOUND_DATETIME`, `LAST_FOUND_DATETIME`, `LAST_FIXED_DATETIME`, `LAST_REOPENED_DATETIME`, `TIMES_FOUND`, `TIMES_REOPENED`, `LAST_TEST_DATETIME`, `LAST_UPDATE_DATETIME`, `LAST_PROCESSED_DATETIME`;
- `IS_IGNORED`, `IS_DISABLED`;
- `QDS`, its `severity` attribute (`qds_severity`, unified-systems-com/qualys-tap#51) and its factors;
- `RESULTS` in full, never truncated into a key or a hash.

It also carries the resolution fields of `req-qualys-states` and, from `req-qualys-parsers`, the parse state, the parser id and version, and the observations.

Edges: `DETECTED_ON_HOST__qualys` (detection to host), `ABOUT_QID__qualys` (detection to QID) and `LAST_SEEN_IN_RUN__qualys` (to the run that last read it, moved each run). The detection draws no edge to a CVE; the QID does (`req-qualys-qid`).

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-qualys-detection-1 | Keyed By Assertion | Proposed | The key is subscription, host id, QID and unique vulnerability id, never the run; two reads of the same detection are one node. | |
| req-qualys-detection-2 | QID In The Key | Proposed | A vulnerability and an information-gathered detection sharing one `UNIQUE_VULN_ID` on one host are two nodes. | `HLD`. |
| req-qualys-detection-3 | Fields As Returned | Proposed | Severity, status, QDS and every timestamp are stored as Qualys returns them; no scale, mapping or selection is applied. | |
| req-qualys-detection-4 | Result Text Whole | Proposed | `RESULTS` is stored in full and is in no key, digest or index. | DefectDojo had to remove output from its hash. |
| req-qualys-detection-5 | Unkeyable Entries Counted | Proposed | A detection missing its QID or unique vulnerability id is not stored, is counted on the run, and its host's page is recorded as partly read. | |

### Knowledge-Base Records
----
RID: `req-qualys-qid`

Status: `In Development`

What a QID means, from Qualys's knowledge base: its title, severity, scores and the CVEs it names.

#### Implementation

`qualys_qid` (`qualys.area: knowledge`), keyed `(subscription_key, qid)`. The knowledge base is the same for every subscription on a platform, but Qualys documents that what a subscription may see can differ, and the key does not assume otherwise.

The records are read only for the QIDs the run's detections named: `details=All`, in batches of at most 500 ids so the request URL stays short. They are refreshed on later runs by `last_modified_after` for the QIDs already held.

The node carries, as returned:

- `VULN_TYPE`, `SEVERITY_LEVEL`, `TITLE`, `CATEGORY`, `PATCHABLE`, `PUBLISHED_DATETIME`, `LAST_SERVICE_MODIFICATION_DATETIME`;
- the CVSS v2 and v3 base scores and vectors, and CVSS v4 where the 4.0 output carries it;
- `VENDOR_REFERENCE_LIST`;
- `CVE_LIST` as a list of identifiers, each with its URL. Qualys's DTD requires at least one `CVE` inside `CVE_LIST`, so a returned QID that names no CVE leaves `CVE_LIST` out. That QID is stored as `[]`, observed-empty. A QID the knowledge base did not return keeps `null`, unknown. A held `null` beside `kb_returned` true, stored before this rule, is read as `[]` (qualys-tap#145).

A QID a detection names but the knowledge base did not return is recorded on the run as not read. Its detections keep their `ABOUT_QID__qualys` edge to a QID node written with its id and `kb_returned` false, so a record the knowledge base never returned is told apart from one whose fields Qualys left empty. `kb_returned` is true once a record is read, and null before any read was attempted.

`ABOUT_VULNERABILITY__qualys` goes from the QID to the shared `compliance_core__compliance_vulnerability`, one edge per CVE in the list. The record is matched exactly and case-sensitively, and created when the grid holds none (`req-qualys-neutral`). No alias is resolved.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-qualys-qid-1 | Only QIDs Seen | Proposed | The knowledge base is asked only for QIDs the run's detections named, in batches of at most 500. | Elastic's 414 lesson. |
| req-qualys-qid-2 | CVEs From The QID | Proposed | `ABOUT_VULNERABILITY__qualys` edges come from the QID, one per CVE; no detection carries a CVE edge. | Cartography's fan-out lesson. |
| req-qualys-qid-3 | Scores As Returned | Proposed | CVSS scores and vectors are stored per version as returned; none is chosen over another on this node. | |
| req-qualys-qid-4 | Missing Record Is Not Read | Proposed | A QID with no returned record is listed as not read on the run, and its node carries the id only. | |

### EC2 Instance Link
----
RID: `req-qualys-ec2-link`

Status: `In Development`

How a Qualys host reaches the EC2 instance it is. `aws_core` collects EC2 instances from AWS itself, the source of record, so the provider collector wins and this plugin only links (ruled 2026-11-20, Q2a; the Anchore stage-one rule).

#### Implementation

For a host whose `CLOUD_PROVIDER` is `AWS` and whose `CLOUD_SERVICE` is `EC2`, the plugin looks up `aws_core__aws_ec2_instance` by its natural key, `instance_id`, using the exact string in `CLOUD_RESOURCE_ID`.

- **Found:** it draws `TRACKS_EC2_INSTANCE__qualys` from the host to the instance, carrying the field the id came from. It changes nothing on the instance.
- **Not found:** the host is counted on the run as unresolved, with `EC2_UNRESOLVED`. Nothing is created.

`EC2_INSTANCE_ID` alone is never used to link. It is deprecated and also carries Azure ids, so a host with only `EC2_INSTANCE_ID` is counted as unresolved with that reason. `aws_core` is declared in `depends_on` with `optional = true`. Where it is not installed, no lookup is made and the run records `AWS_CORE_ABSENT`. Account and region from the EC2 metadata are stored on the host. They are not part of the link, because `aws_core` keys an instance by its id alone.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-qualys-ec2-link-1 | Exact Id, AWS Only | Proposed | The link is drawn only when `CLOUD_PROVIDER` is `AWS`, `CLOUD_SERVICE` is `EC2`, and `CLOUD_RESOURCE_ID` equals an instance's `instance_id` exactly. | |
| req-qualys-ec2-link-2 | Instance Never Written | Proposed | With the AWS integration off (the default), no node or field of `aws_core__aws_ec2_instance` is written by this plugin. With it on, an instance is created only where aws_core holds none, and one another source holds is never written (`req-qualys-aws-2`); only the `state` of one Qualys holds is updated (`req-qualys-aws-7`). With `provider_nodes: minted`, an instance Qualys holds is tombstoned when its host is read in a retire state, whether or not the integration is on (`req-qualys-lifecycle-7`). | Stage one; amended 2026-11-23 (Q38a reversed Q2a for the opt-in setting). |
| req-qualys-ec2-link-3 | Unresolved Is Counted | Proposed | A host naming an instance the grid does not hold is counted on the run and does not fail it. | |
| req-qualys-ec2-link-4 | Optional Dependency | Proposed | Without `aws_core` installed, no lookup is made, the run records `AWS_CORE_ABSENT`, and the run succeeds. | |
| req-qualys-ec2-link-5 | Deprecated Field Never Links | Proposed | A host carrying only `EC2_INSTANCE_ID` draws no link, and a test gives it an Azure-shaped id. | `RN1012`. |

### The Neutral Finding
----
RID: `req-qualys-neutral`

Status: `In Development`

The shared vulnerability page reads `compliance_core`'s types, not each scanner's. The rule ruled on 2026-11-17 for every scanner applies: a scanner writes the neutral finding beside its own records, may create the shared vulnerability record when it is absent, and uses its own CVSS score where the record has none. Qualys's QID fan-out sets the unit to the host and the CVE, as for Tenable.

#### Implementation

For each CVE in the CVE list of the QID of an open detection on a Qualys host, there is one `compliance_core__compliance_finding`, keyed `(source, source_key)`:

- `source` is `qualys`;
- `source_key` is the SHA-256 of the compact JSON array `[subscription_key, host_id, cve_id]` encoded as UTF-8, never of a concatenation, so distinct triples cannot collide by framing.

Two QIDs naming one CVE on one host make one neutral finding. Its status is `open` while any detection on that host whose QID names the CVE is open. It becomes `resolved` once every such detection is resolved under `req-qualys-states`, that is, once Qualys reported each one Fixed. Its name says the CVE and the host. Its summary gives the highest Qualys severity among the detections naming it, and `first_detected_at` the earliest `FIRST_FOUND_DATETIME` among them.

Edges:

- `DETAILS_COMPLIANCE_FINDING__qualys`, from each detection whose QID names the CVE to the neutral finding. It stays after the detection resolves.
- `CARRIES_COMPLIANCE_FINDING__compliance_core`, to the neutral finding from its carrier: every `computing_core` package parsers resolved across the detections naming the CVE on that host (`req-qualys-package-link`), one edge each, otherwise the Qualys host (ruled 2026-11-29, Q57a, replacing Q7b: a kernel advisory naming `kernel`, `kernel-tools` and `kernel-headers` is carried by all three, so the components to update are named). compliance_core gives `CARRIES_COMPLIANCE_FINDING` one edge per carrier and finding, so several carriers are one edge each. A host carrier reaches the EC2 instance through the host's own link. A package carrier reaches the host through the detections that `DETAILS_COMPLIANCE_FINDING` the finding, which are the host's, and the shared host's `INSTALLS_PACKAGE` names the same package (`req-qualys-installed-software`). Each run sends one edge-authority claim per neutral finding it writes, over its whole inbound carrier set, so a changed carrier set (the host to packages, or one package to three) proposes removing every edge it no longer names. Core applies the proposals in a collector run's reconcile phase when that collector's reconcile authority is on, and otherwise only records them (`req-grid-reconcile-edge-authority`), so until then an old carrier edge stays beside the new ones.
- `CONCERNS_COMPLIANCE_VULNERABILITY__compliance_core`, from the neutral finding to the vulnerability record. The packages parser gives the required version, which is carried as `fixed_versions` when every carrying package's rows give one and the same required version, and is otherwise absent: a package with none, or carriers that disagree, leave no single fix, and a host carrier gives none.

**The vulnerability record.** For each CVE id a QID names, the record is created with that id when the grid holds none, and nothing is invented. When the record has no CVSS score, the QID's is written: the v3 base score before the v2, with its vector and version, and `cvss_source` "Qualys knowledge base". That string is a contract (`req-qualys-neutral-7`). Nothing else on a held record changes. A CVE id over the record's 128 characters gets no record, edge or neutral finding.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-qualys-neutral-1 | One Per Host And CVE | Proposed | Two QIDs naming one CVE on one host give one neutral finding with source `qualys` and two detail edges; a second run writes no second finding or edge; the source key is a digest of a JSON array, and a test shows triples whose concatenations match give different keys. | |
| req-qualys-neutral-2 | Status Follows Qualys's Fixed | Proposed | The neutral finding is `open` while any detection naming the CVE on the host is open, and `resolved` once Qualys has reported every one Fixed. | |
| req-qualys-neutral-3 | Carried By The Packages Or The Host | Proposed | Every package parsers resolved for the CVE on the host carries the finding, one edge each, and the Qualys host carries it only when none was resolved; `fixed_versions` is written when every carrier's rows give one and the same required version; a fixture with two package rows sharing a fix gives two package carriers and that fix, and one whose rows disagree gives two carriers and no fix; a changed carrier set proposes removing each edge it no longer names, which core applies under reconcile authority. | Ruled 2026-11-29 (Q57a), replacing Q7b (2026-11-20). `TestImported.test_a_changed_carrier_set_proposes_removing_the_old_edge`. |
| req-qualys-neutral-4 | An Absent Record Is Created | Proposed | A vulnerability record the grid does not hold is created with the CVE's exact id; an id over 128 characters gets none. | |
| req-qualys-neutral-5 | Qualys's Score Fills, Never Replaces | Proposed | The QID's CVSS v3 base score, else its v2, is written to a record with no score, leaving its other fields as they were; a scored record is not written. Only a QID that names exactly that one CVE scores it. A QID naming several scores none of them and keeps its score on the QID, and the run counts it as `qids_not_scored_multi_cve`. Where several single-CVE QIDs name one CVE, the lowest-numbered with a score gives it. | Ruled 2026-12-11 (Q47b); qualys-tap#146 |
| req-qualys-neutral-6 | No Qualys Dimension | Proposed | The neutral finding carries no `qualys.*` dimension. | |
| req-qualys-neutral-8 | The Finding Source Is A Contract | Proposed | Every neutral finding carries `source` exactly `qualys`, which with `source_key` is its natural key; it changes only by a spec change and a breaking release that names it. The code marks the constant load-bearing, and a test pins the literal. | Ruled 2026-11-29 (Q56). Changing it would mint a second finding per host and CVE beside the first. |
| req-qualys-neutral-7 | The CVSS Source Is A Contract | Proposed | Every score Qualys writes to a vulnerability record carries `cvss_source` exactly `Qualys knowledge base`, and no other value; a record Qualys does not score is not given that value. Other plugins key on the exact string to tell Qualys's scores from other sources' (vuln_mosaic, from 2026-11-29), so it changes only by a spec change and a breaking release that names it. The code marks the constant load-bearing, and a test pins the literal. | George, 2026-11-29: "since that's becoming an affordance surface … formalize that as a requirement". |

### Result Parsers
----
RID: `req-qualys-parsers`

Status: `In Development`

What ties a detection to a package is in its result text, not in a structured field. Qualys's package QIDs print a tab-separated table headed `Package`, `Installed Version`, `Required Version`. That shape is far more uniform across distributions than Tenable's per-plugin output, so v0 starts from one table parser with per-ecosystem version rules, under the same registry contract as Tenable's.

#### Implementation

`tap_plugin/qualys/parsers/` holds one module per output format. A module declares the QIDs it reads explicitly, as `QIDS`, or by a header match it states, as `HEADERS`. A QID listed by a module is matched before a header match. A parser is a pure function `parse(detection) -> list[PackageObservation]` with no I/O, where `detection` is the validated fields (`RESULTS`, the QID, the host's `OS`).

A `PackageObservation` has `ecosystem`, `distro`, `name`, `installed_version`, `required_version`, `evidence` and `mapping_unambiguous`. Every field but the last is nullable. `mapping_unambiguous` is true only when `ecosystem`, `distro`, `name` and `installed_version` identify exactly one `computing_core` package. `evidence` is the exact line the values were read from. The ecosystem and the distro come from the host's `OS`, by one rule (`package_table.platform_of`), so the two cannot disagree. An `OS` the parser cannot place leaves both null and the mapping ambiguous.

**Distro from the host's OS (George, Q95, 2026-12-13).** computing_core keys a package by `(ecosystem, distro, name, version)` from 0.15.0 (qualys floors at 0.16.0, Q99). For a distribution package `distro` is the distribution's os-release `ID` with no release in it, the convention computing_core names so that every writer lands on one node (`spec-computing-core-v0.md`, "`distro` spellings"). Qualys states no purl and no os-release; the host's `OS` string is the only evidence, so it is the only source. The QID's knowledge-base category names the advisory's distribution, not the host's, and is not used. Qualys's spellings map as follows; the pattern is matched case-insensitively on word boundaries:

| `OS` names | `ecosystem` | `distro` |
| --- | --- | --- |
| `Debian` | `deb` | `debian` |
| `Ubuntu` | `deb` | `ubuntu` |
| `Amazon Linux` (every release) | `rpm` | `amzn` |
| `Red Hat`, `RedHat`, `RHEL` | `rpm` | `rhel` |
| `Oracle Linux` | `rpm` | `ol` |
| `CentOS` | `rpm` | `centos` |
| `Fedora` | `rpm` | `fedora` |
| `Rocky` | `rpm` | `rocky` |
| `AlmaLinux`, `Alma Linux` | `rpm` | `almalinux` |
| `SUSE Linux Enterprise`, `SLES` | `rpm` | `sles` |
| `openSUSE Leap` | `rpm` | `opensuse-leap` |
| `openSUSE Tumbleweed` | `rpm` | `opensuse-tumbleweed` (the distribution's own os-release `ID`; computing_core's list is open and does not name it yet) |

The release (`22.04`, `2023`) is not identity and is not written: a package Qualys creates carries its key fields only (Q8b), so `distro_release` stays null. Where the `OS` names no single distribution the distro is null and no package is linked or created: `openSUSE` or `SUSE` with no product named (Leap and Tumbleweed are two distributions, and SUSE alone is not `sles`), or two distributions named in one string. The package type is still recorded where it is certain. An `OS` naming none of these (Windows, macOS, Alpine, Arch, Azure Linux and every other) leaves both null, as before; a spelling is added here once a Qualys `OS` sample shows it. Every distro written passes computing_core's own rule (`package_identity.distro_problem`), imported rather than restated.

A parser is registered in `parsers.REGISTERED` with its `PARSER_VERSION`. A QID claimed by two modules is refused. QIDs known to carry no package information are listed with a reason in `parsers.NOT_APPLICABLE`. The collector records exactly one parse state per detection:

- `parsed`: the parser returned observations (an empty list is a recorded result);
- `no_parser`: none matches. This never means "no package";
- `parser_failed`: the text matched a header but not the format; the raw text is kept and the failure counted on the run;
- `not_applicable`: listed in the registry with a reason.

The first module is `package_table`. It reads results beginning with the `Package` / `Installed Version` / `Required Version` header, including the `Installed_Version` and `#table` variants Elastic handles. It splits on newlines and tabs and tolerates trailing lines that are not package rows. It keeps the dpkg epoch and the RPM architecture inside the raw version string. The `computing_core` version is the installed version with an RPM's trailing architecture token removed (`6.1.176-221.360.amzn2023.x86_64` is package version `6.1.176-221.360.amzn2023`). Qualys writes every installed RPM that way and the required version without it, and computing_core keeps architecture out of a package's identity (`spec-computing-core-v0.md`: two architectures of one release are one node), so the token is spelling and not a second release. The required version goes through the same rule before it becomes `fixed_versions`, and installed software (`req-qualys-installed-software`) keys its packages by it, so both land on one node. A dpkg epoch still marks the mapping ambiguous, and so does a version that is empty once the token is removed.

Every parser ships with a fixture at `tests/fixtures/<module>.txt` whose first line is `# fixture-evidence: documented (...)` or `# fixture-evidence: observed (...)`, plus a test. Parsing edits no stored Qualys field, so an improved parser re-parses stored detections without re-collecting.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-qualys-parsers-1 | Four States | Proposed | Every detection carries exactly one of parsed, no parser, parser failed, not applicable; no detection reads as "no package" without a parse. | |
| req-qualys-parsers-2 | Pure And Registered | Proposed | Parsers do no I/O, declare a version, and a QID claimed twice is refused at import. | |
| req-qualys-parsers-3 | Evidence Kept | Proposed | Each observation carries the exact line it came from, and the raw result text is unchanged. | |
| req-qualys-parsers-4 | Fixture Per Parser | Proposed | Every registered parser has a fixture with an evidence line and a test; a parser with a documented fixture does not reach `Implemented`. | Built blind. |
| req-qualys-parsers-6 | RPM Architecture Is Spelling | Proposed | An installed RPM version ending in an architecture token (`x86_64`, `i386`-`i686`, `aarch64`, `arm64`, `ppc64le`, `s390x`, `noarch`) maps unambiguously to the package version without it; the raw version is kept on the observation; the required version loses the same token before it becomes `fixed_versions`; installed software keys by the same rule; a dpkg epoch, or a version that is only the token, stays ambiguous. | unified-systems-com/qualys-tap#117: before this, every RPM observation was refused, so no package carried a finding on an RPM host. |
| req-qualys-parsers-7 | Distro From The OS | Proposed | The ecosystem and the distro come from one match on the host's `OS` by the table above; an `OS` naming two distributions, or SUSE or openSUSE with no product, gives no distro and an ambiguous mapping; every distro written passes computing_core's `distro_problem`; a package is keyed `(ecosystem, distro, name, version)` on every path that writes or links one (detection link, carrier, installed software, the held-package lookup). | George, Q95, 2026-12-13; computing-core-tap v0.15.0 (#142), floor v0.16.0 (Q99); unified-systems-com/qualys-tap#162. `test_qualys_parsers.py::TestPackageTable::test_ecosystem_and_distro_from_os`, `::test_every_distro_written_is_one_computing_core_accepts`. |
| req-qualys-parsers-5 | Package Table Variants | Proposed | The table parser reads the `Installed Version`, `Installed_Version` and `#table` header forms, and a test covers each. | Elastic's pipeline. |

### Package Link
----
RID: `req-qualys-package-link`

Status: `In Development`

A detection reaches the `computing_core` package it concerns only when the parser is sure which one it is.

#### Implementation

For a `parsed` observation with `mapping_unambiguous` true, `FOUND_IN_PACKAGE__qualys` goes from the detection to the `computing_core__package` keyed by `ecosystem`, `distro`, `name` and `installed_version` (`req-qualys-parsers-7`). When the grid holds none, the package is created with those key fields only (ruled 2026-11-20, Q8b, following the Tenable ruling of 2026-11-19, Q62). An existing package is never changed. An ambiguous observation draws no edge and is stored on the detection as it was parsed.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-qualys-package-link-1 | Only When Sure | Proposed | The edge is drawn only for an unambiguous observation; an ambiguous one draws none. | |
| req-qualys-package-link-2 | Absent Package Created With Keys Only | Proposed | A package the grid does not hold is created with its key fields and no others; a held package is never written. | Ruled 2026-11-20 (Q8b). |

### Export Archive Import
----
RID: `req-qualys-file-import`

Status: `In Development`

When nobody running the collector has API access, someone who does runs `tools/qualys-export/qualys-export.sh`. It is a standalone, read-only script with its own README, kept as simple as possible so anyone can run it (ruled 2026-11-20, Q9a). The collector loads the archive it produces onto the grid through the same code a live read uses.

#### Implementation

`python manage.py qualys_load <archive.tgz> --instance-name <name>`, a management command beside the collector. It:

1. Opens the archive without extracting outside a private temporary directory. Only regular files and directories are accepted: absolute paths, `..` segments, symbolic and hard links, devices and FIFOs are refused. Limits are enforced while reading, before anything is written: each member at most the response size ceiling, at most 10,000 members, at most 4 GiB expanded in total, a compression ratio of at most 100 to 1, and a wall-clock ceiling on the whole load.
2. Reads `export.json` (`script_version` 2 or 3) for the API host, the scope, the API versions and the file counts. An archive whose API versions differ from the plugin's constants, or whose counts disagree with its members, is refused. The manifest's `created_at` is recorded but trusted for nothing: the archive is not authenticated, so a time the archive asserts cannot gate state.
3. Reduces any DTDs the archive carries and compares them with the extract (`req-qualys-drift-ci-4`).
4. Feeds the `hld-*.xml` pages and `kb-*.xml` files, in order, through the same contract check, parsers and resolution rules as a live read, and submits the same GRIFT batch. Version 3 of the script asks again, by id, for the QIDs a cut-short knowledge-base batch left out, rather than following Qualys's link, and saves each further page as `kb-<batch>-NN.xml` (`unified-systems-com/qualys-tap#16`). The loader requires each batch's pages to be numbered from 1 without a gap, and refuses a continuation page in a version 2 archive. Only a link on a batch's last page makes the knowledge base incomplete, so the QIDs that batch did not return are unobserved, not absent.

The subscription key is the `--instance-name`, refused outside the envelope's pattern; the archive's API host is recorded as where the subscription was last reached, and compared like a live run's (`req-qualys-identity-drift`). An operator who later runs live reads uses the same name as the envelope's `instance_name`, so the two land on one subscription. The run's read time is the earliest `RESPONSE/DATETIME` Qualys stamped on the archive's detection pages, read from the data rather than the manifest. A read time later than the moment of loading is refused. The run records `source: file`, that read time, the manifest's `created_at` as reported, and the archive's SHA-256.

**Trust.** An archive is not authenticated, and v0 does not try to authenticate it: loading one is an operator act, and the operator who loads it vouches for where it came from, as with any other data an operator brings onto the grid (ruled 2026-11-20, Q12c). What the loader does guarantee is that a malformed or hostile archive cannot escape its limits (step 1), that its contents pass the same contract check as a live read, and that the run names exactly which archive was loaded, by SHA-256, so its effects can be traced and undone.

The manifest's `scope` is `null` or `{kind, values, tag_match}`, with `kind` one of `asset_group_ids`, `asset_group_titles`, `tag_ids` or `tag_names`. An archive is a complete read when its scope matches the subscription's standing scope exactly: both empty; or `asset_group_ids` with the same set of ids as the standing `asset_group_ids`; or `tag_ids` with the same set of ids as the standing `tag_ids` and `tag_match` `any`, the selector a live read sends. Every other archive is a narrower read and withdraws nothing, including one scoped by titles or names, which v0 does not resolve to ids, so it fails closed rather than guess. The withdrawal rules of `req-qualys-states` then apply unchanged: a matching-scope archive marks every current host it does not contain `withdrawn`, which changes no detection and deletes nothing, and the next read that reports the host makes it current again (ruled 2026-11-20, Q15a). Under the trust rule above, that is the only way a subscription fed by files notices a decommissioned host. A file load never advances the live watermark. An archive whose read time is older than the subscription's newest recorded read is refused, with no override: an old file must not reopen what a newer read showed fixed, nor add detections a newer read no longer showed.

The script is part of this requirement's surface. Its allowlist of reads is the transport's, written out in shell, and it is held to a static form: exactly one `curl` invocation, in one function, with fixed options; every URL built from the parsed API host and a literal path; no `eval`, no command built from a string. It keeps TLS verification on and the password off the command line, and it drops cookies from the saved headers. A change to what it requests is a change to this spec.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-qualys-file-import-1 | Same Path As A Live Read | Proposed | A recorded set of pages loaded from an archive and the same pages read through a faked transport produce the same nodes and edges, apart from the run's source fields. | |
| req-qualys-file-import-2 | Archive Is Untrusted | Proposed | Absolute paths, `..`, links, devices, FIFOs, an oversized member, too many members, too many expanded bytes and a compression bomb are each refused before anything is written; tests feed each. | |
| req-qualys-file-import-3 | Manifest Checked | Proposed | An archive whose versions or counts disagree with the plugin or with its own members is refused, naming the mismatch. | |
| req-qualys-file-import-4 | Older Archive Is Refused | Proposed | An archive whose read time, taken from Qualys's `RESPONSE/DATETIME` and never from the manifest, is older than the subscription's newest recorded read is refused with no override and changes nothing; a read time later than the load is refused; a test edits `created_at` to the future and finds the decision unchanged. | |
| req-qualys-file-import-6 | Only A Matching Scope Is Complete | Proposed | An archive is a complete read only when its scope equals the standing scope (both empty; the same asset-group id set; or the same tag id set with `tag_match` `any`); an archive scoped by titles or names, by a different set, or by tags with `tag_match` `all` is a narrower read and withdraws nothing; a test covers each. | A matching-scope archive withdraws, ruled 2026-11-20 (Q15a). |
| req-qualys-file-import-5 | Script Stays Read-Only | Proposed | An execution test runs the script with a recording `curl` stub first on `PATH` and canned responses, and fails if any invocation names a host other than the configured one, a path not on the transport's allowlist, a method other than GET, `-k`/`--insecure`, `-L`/`--location`, or a credential on the command line; a source check fails on more than one `curl` call, `eval`, or a URL not built from the parsed host. | Execution-level, not only a text scan. |

### FIPS Posture
----
RID: `req-qualys-fips`

Status: `In Development`

What the plugin declares about its cryptography.

#### Implementation

The client is `requests`, which reaches TLS through Python's `ssl` module and the system OpenSSL. `defusedxml` is pure Python. No dependency bundles its own OpenSSL. `[fips]` declares `status = "compatible"`, a declaration that `validate_plugin`'s crypto-providers report checks.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-qualys-fips-1 | Declared And Checked | Proposed | The manifest declares `[fips] status = "compatible"`, and the crypto-providers report finds no bundled OpenSSL in the plugin's closure. | |

### Host Inventory
----
RID: `req-qualys-host-assets`

Status: `In Development`

What Qualys holds about each host beyond its vulnerabilities: its network interfaces, open ports and installed software. The detection read carries none of them (field report, 2026-11-23); they live in the Asset Management host asset search. Phase 1, approved 2026-11-23 (Q40), keeps them on the Qualys host as returned. The generic computing_core picture waits on that plugin's keys and edges (computing-core-tap#32), and software becomes packages only once an ecosystem can be stated rather than guessed.

#### Implementation

With `sources.host_assets` on, a live run ends its detection and knowledge-base reads with the host asset search (`req-qualys-transport-8`) for the hosts the detection read returned. It asks for them by Qualys host id (`qwebHostId IN`), at most 100 a request, and pages each group to Qualys's last page by asset id, the same walk as the tag search. Each asset whose `qwebHostId` is one asked for supplies its host's:

- `host_asset_id`: the asset's own id;
- `interfaces`: `networkInterface` (interface id, name, MAC, address, gateway, hostname, type);
- `open_ports`: `openPort` (port, protocol, service id and name);
- `software`: `software` (name, version).

Every value is as returned. A list Qualys did not return is null; an empty one is `[]`.

A host node is written whole, so a host this run did not read an asset record for keeps the inventory the grid holds: not read is never "none". A group not read is listed on the run (`host asset group <n> page <m>`, `not read: <type>`), and so is every group the run's ceiling stopped. Neither touches the detection read. A walk that cannot prove its end, or stops at the page ceiling, warns `TRUNCATED` and is incomplete. With detections switched off there are no hosts to ask for, so the source is listed as not read for that reason, never read as empty.

With the AWS integration on (`req-qualys-aws`), each interface whose `interfaceId` is an ENI id of AWS's shape is minted as `aws_core__aws_ec2_network_interface`, `ATTACHED_TO_INSTANCE__aws_core` its host's instance, under the same create-if-absent rule.

Unverified until a field read: that `qwebHostId` equals the detection read's host id (Qualys's docs imply it but do not say so), and whether software is returned for hosts without a Cloud Agent (the documented samples show it only for agent hosts).

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-qualys-host-assets-1 | Inventory As Returned | Proposed | After a run with the source on, each host whose asset was returned carries its asset id, interfaces, open ports and software as returned; a list not returned is null, an empty one `[]`. | `test_qualys_host_assets.py::TestThePage`, `TestOnTheGrid`. Synthetic fixture from the documented shape. |
| req-qualys-host-assets-2 | Not Read Keeps What Was Held | Proposed | With the source off, or a group not read, a host keeps the inventory an earlier read gave it; the run lists the source as switched off or the group as not read; the detection read is untouched. | `TestOnTheGrid.test_a_run_that_reads_none_keeps_what_was_held`, `test_a_refused_search_is_listed_and_keeps_the_detection_read`. |
| req-qualys-host-assets-3 | ENIs With The AWS Integration | Proposed | With both on, an interface with an ENI id is minted as an aws_core network interface attached to its instance. | `TestOnTheGrid.test_with_the_aws_integration_an_eni_is_minted_and_attached`. |

### Installed Software
----
RID: `req-qualys-installed-software`

Status: `In Development`

What is installed on each machine, on the shared vocabulary every scanner uses, so a vulnerability can be traced to the package on the host whoever reported it (George, 2026-11-24, Q42a and Q42d).

#### Implementation

`tap_plugin/qualys/shared_host.py`. For every keyed host a run reads, a run writes the shared host and `TRACKS_HOST__qualys`, whether or not host assets were read, because the host is where its findings are found (`req-qualys-found-on`; atc2 under George's Q7a and Q8a, 2026-12-10 (qualys-Q1 a)). Where the host asset search returned its software or interfaces (`req-qualys-host-assets`), the run also writes its inventory:

- **The shared host.** `computing_core__host`, keyed as computing_core keys it, `(tap.computing.host_type, stable_id)`: the host type is an identity dimension on the envelope, never a payload field (form 3, unified-systems-com/tap#1355). For an EC2 instance that is host type `aws-ec2` (aws_core's convention, spelled in `shared_host.EC2_HOST_TYPE`; computing_core is AWS-agnostic and names no AWS type, `-8`) with the instance id, created only where the grid holds none, with its key fields alone and no dimension of this plugin's own (the shared-fact rule); a host another plugin holds is never rewritten. The issuer's id wins whenever Qualys reports one. Any other host, whatever its tracking method (IP, DNS, NetBIOS or agent), is host type `qualys-host`, numbered by Qualys within its subscription: its `stable_id` is the compact JSON array `[instance_name, host id]`, the values that key the `qualys__host` node, so the two are one to one (George, 2026-11-29, Q53a and Q53b). No other plugin writes that host type, so it also carries `name`, the DNS, NetBIOS or IP name Qualys reports, never part of the key. A host whose id is not digits, or whose key is longer than computing_core's `stable_id` holds, gets no shared host and is counted `shared_hosts_unkeyable`. A host Qualys sees only over the network (an RDS endpoint, say) thus gets its addresses and ports; nothing links it to aws_core, because Qualys reports no AWS id for it. Under IP tracking Qualys's host id follows the address, so one `qualys-host` host can name different machines over time, as its `qualys__host` does; the tracking method is on the `qualys__host`, one `TRACKS_HOST` away. Host identity is decided in `host_key()` alone, and references by key spell the entry as declared (`key_dimensions.HOST_TYPE_ENTRY`).
- **`TRACKS_HOST__qualys`**, from the Qualys host to the shared host, beside `TRACKS_EC2_INSTANCE__qualys` (the aws_core record).
- **Its interfaces.** Each interface Qualys names becomes `computing_core__network_interface`, keyed by the host-scope dimension `tap.computing.host` (the host's spine key, `aws-ec2|<instance id>`) and the interface name, created where absent with its MAC, with `CONTAINS_NETWORK_INTERFACE__computing_core` from the shared host. An empty MAC is unobserved (Qualys returns the EC2 metadata MAC empty). Interfaces are written when the run read them.
- **`INSTALLS_PACKAGE__computing_core`**, from the shared host to each package the software list names, with an absent package created with its key fields. The ecosystem and the distro come from the host's OS by the package-table parser's rule (`req-qualys-parsers-7`): Debian and Ubuntu `deb`, RPM distributions `rpm`, the distro the os-release `ID`. An OS it cannot place, or one that names no single distribution, writes no package, and neither does an ambiguous version (a deb epoch, an rpm architecture suffix). None is guessed.

  **NOT OBSERVED: what else the software list holds.** Every item in a host's software list is keyed under the OS's package type and distro. Whether the Cloud Agent ever lists software the OS package manager did not install there (a language package, a hand-installed binary) has not been observed: the fixtures carry Ubuntu and Windows hosts only, and no live response has been read with that question in mind. If it does, such an item is keyed as an OS package of that distribution, which it is not. This predates the distro (atc2, 2026-12-13).

Two Qualys hosts naming one instance (a re-registered agent, a stale record) are each linked, and the shared host installs what either reports.

**From `qualys-host` to `aws-ec2`.** When a Qualys host keyed `qualys-host` by an earlier run reports its EC2 instance, the run that writes its `aws-ec2` host retires the `qualys-host` host and every interface it contains, in the seal's `deletes` section (`shared_host.retirements`); their edges end with them, and the run counts `shared_hosts_retired` (George, 2026-11-29, Q53c). Qualys is the only writer of that host type, so the retirement removes nothing another plugin wrote. One machine is never left as two live hosts, and the two are never joined by inference (computing_core's multi-observer rule). Retiring a node ends every edge on it, whoever wrote it: an edge another plugin drew to a `qualys-host` host or one of its interfaces ends with it, as the endpoint rule ends any edge on a retired node, and that plugin draws it again to the `aws-ec2` host if it still holds. A host id repeated in one run is written once, from the record that names its instance if any does, else the first (`run_records`). The seal carries it, so a run that fails before the seal retires nothing. A row already retired or gone is the end state asked for, so neither fails the batch. The other way, a host that stops reporting its instance, is not reconciled: the `aws-ec2` host may be aws_core's, so the run keys the host `qualys-host` again and leaves the `aws-ec2` one alone.

The installs claim (`req-grid-reconcile-edge-authority`, outbound from the shared host) is always `partial`, so it proposes no removal. A claim's scope is every live edge of its type at the anchor, whoever wrote it (`-2`), and a shared host's installs are every scanner's, so a complete Qualys claim would propose retiring packages another scanner saw. Qualys therefore does not retire an install it no longer sees. Scoping a claim to its writer is the claim's reserved `dimensions` field (unified-systems-com/tap#907). A host whose software was not read this run gets its shared host and `TRACKS_HOST__qualys`, but no install edge or claim.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-qualys-installed-software-1 | The Instance Installs Its Packages | Proposed | An EC2 host whose software was read becomes `computing_core__host ("aws-ec2", instance id)` with key fields only, `TRACKS_HOST__qualys` from the Qualys host, and `INSTALLS_PACKAGE` to each package whose ecosystem and version are unambiguous. | `test_qualys_installed_software.py::TestHostKey`, `TestOnTheGrid`. |
| req-qualys-installed-software-2 | Held Hosts Kept, Unread Software Silent | Proposed | A shared host another plugin holds keeps every field and gains the edges; a run that read no software writes the shared host with its key fields only and no installs. | `TestOnTheGrid.test_a_host_another_plugin_holds_is_linked_and_never_rewritten`, `test_no_software_read_writes_the_host_and_no_installs`. Revised 2026-12-10: the host is always written (atc2 under George's Q7a and Q8a, 2026-12-10 (qualys-Q1 a)). |
| req-qualys-installed-software-3 | No Complete Claim On A Shared Host | Proposed | The installs claim on the shared host is always `partial`, so a Qualys run never proposes retiring an install another scanner wrote, and every install of a host already on the grid is written once, after the packages it names, at any batch bound. | `test_the_installs_claim_is_never_complete_on_a_shared_host`, `TestAHeldHostAtAnyBound`. |
| req-qualys-installed-software-5 | A Host With No EC2 Id Is A Qualys Host | Proposed | A host whose software or interfaces were read, with no EC2 instance id, becomes `computing_core__host ("qualys-host", [instance_name, host id])` with its key, its reported name, `TRACKS_HOST__qualys` and its interfaces, under every tracking method; an EC2 id wins when reported; two subscriptions give two hosts; a host id that is not digits gives none. | `test_qualys_qualys_host.py::TestTheKey`, `TestOnTheGrid::test_a_host_with_no_ec2_id_becomes_a_qualys_host_with_its_interfaces`. George, 2026-11-29, Q53a, Q53b. |
| req-qualys-installed-software-6 | The EC2 Host Replaces The Qualys Host | Proposed | A run that writes the `aws-ec2` host for a Qualys host whose `qualys-host` host the grid holds retires that host and the interfaces it contains, in the seal; a run that keys the host the same way retires nothing. | `TestOnTheGrid::test_an_ec2_id_reported_later_retires_the_qualys_host_and_its_interfaces`, `::test_a_run_that_keys_the_host_the_same_way_retires_nothing`. George, 2026-11-29, Q53c. |
| req-qualys-installed-software-4 | The Instance Contains Its Interfaces | Proposed | For an EC2 host whose interfaces the host asset search returned, each named interface becomes `computing_core__network_interface` keyed `(tap.computing.host, interface_name)`, created where absent with its MAC (an empty MAC is unobserved, `null`), with `CONTAINS_NETWORK_INTERFACE` from the shared host. An unnamed interface is not written, and an interface another plugin holds is linked and never rewritten. | `test_qualys_host_interfaces.py`. computing-core v0.11.1 (#105); qualys owns the interface key (George, 2026-11-24, Q45). |
| req-qualys-installed-software-7 | One Package Node Per Batch | Proposed | A package that both a detection (a link or a carrier) and a host's installed software name, absent from the grid, is created once in the read's batch, so a first read on an empty grid lands instead of being refused as a duplicate ref. | `TestOnTheGrid::test_a_package_both_a_detection_and_the_software_name_is_written_once`. qualys#125 report, 2026-11-30: v0.17.0's carriers made the two sets meet on Amazon Linux. |
| req-qualys-installed-software-8 | No AWS Name From computing_core | Proposed | qualys imports no AWS or EC2 name from computing_core: the `aws-ec2` host type is spelled in `shared_host.EC2_HOST_TYPE`, the value aws_core owns as a convention, and a test fails on any `tap_plugin.computing_core` import or attribute whose name says AWS or EC2. | `test_qualys_installed_software.py::test_qualys_takes_no_aws_name_from_computing_core`. George, atc2 Q25: "computing core stays aws agnostic, forever ... rip out anything that was accidentally put in, put it in aws core." |

### Host Network
----
RID: `req-qualys-host-network`

Status: `In Development`

Where each machine is reachable, on the shared vocabulary, so a scanner's address and port meet every other source's (George, 2026-11-24, Q47a and Q47b).

#### Implementation

`tap_plugin/qualys/shared_host.py`, for the same shared hosts as `req-qualys-installed-software`, `aws-ec2` and `qualys-host` alike. A `qualys-host` host has no VPC, so its private addresses are on the declared default network.

- **The network is declared, never guessed.** An address is keyed `(tap.computing.network_name, address)`, and 10.0.0.5 in two VPCs is two addresses. The run configuration's `networks` names them, following tenable's `network_name` (`req-tenable-connection-10`): `mode: declared` with a required `default`, plus an optional `vpcs` map from EC2 VPC id to name, or `mode: none`. A public address is always on `Internet`. A private address takes its host's VPC name from the map (Qualys reports `vpcId` per EC2 host), falling back to the default. With `mode: none` no address or port is written, and the run counts `networks_undeclared`: a guessed network would merge overlapping private addresses.
- **Addresses.** Each address an interface reports becomes `computing_core__ip_address`, with key fields only, created where absent, never rewritten. `USES_IP_ADDRESS__computing_core` runs from the interface to it. IPv4-mapped IPv6 is written as IPv4. Loopback, wildcard and link-local addresses are host-scoped (`req-computing-core-ip-4`) and are not written.
- **Open ports.** Qualys reports a host's open ports with no address of their own. Each `(transport, port)` with transport tcp, udp or sctp and a number from 1 to 65535 becomes `computing_core__port`, keyed `(network, host address, transport, port number)`. The host address is the one Qualys reports for the host (`IP`). The port is created where absent, with `AVAILABLE_AT_IP_ADDRESS__computing_core` to that address (computing-core `req-computing-core-ports-6`). The edge claims only that the port is reachable there, not which interface or program serves it.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-qualys-host-network-1 | Addresses On Their Networks | Proposed | A public address is on `Internet`, a private one on its host's VPC name or the default. Each is created where absent and used by the interface that reports it; host-scoped addresses are not written. | `test_qualys_host_network.py::TestTheRules`, `TestOnTheGrid::test_addresses_on_their_networks_used_by_their_interface` |
| req-qualys-host-network-2 | Open Ports At The Host's Address | Proposed | Each open port with a known transport and a real number is a port at the host's reported address, `AVAILABLE_AT` that address. | `::test_open_ports_are_available_at_the_hosts_address` |
| req-qualys-host-network-3 | Held Facts Kept, No Guessed Network | Proposed | An address another plugin holds is linked and never rewritten. Without declared networks, no address or port is written and the run counts `networks_undeclared`; interfaces still are. | `::test_an_address_another_plugin_holds_is_linked_and_never_rewritten`, `::test_no_declared_network_writes_no_address_or_port` |

### Host Operating System
----
RID: `req-qualys-host-os`

Status: `In Development`

The release each machine runs, on the shared vocabulary, so a consumer that needs a host's distribution can read it. fedramp_20x_vdr joins vendor VEX statements and groups exposures by source package only through the host's `RUNS_OPERATING_SYSTEM`; without it every package row on a Qualys host was `no_operating_system`, and one kernel CVE counted once per binary (QLY-12, qualys-tap#176).

#### Implementation

`tap_plugin/qualys/operating_system.py` reads the host's `OS`; `tap_plugin/qualys/shared_host.py` writes it, for the same shared hosts as `req-qualys-installed-software`.

- **The key, as computing_core's SBOM parser writes it.** computing_core keys `computing_core__operating_system` by `(os_id, version_id, build_id)`, the os-release `ID` and `VERSION_ID` and a build identifier (`req-computing-core-operating-system`); its SBOM parser writes `(syft:distro:id, syft:distro:versionID, "")`. `os_id` is the distribution `platform_of` names, the rule that keys the host's packages (`req-qualys-parsers-7`), so a package's distro and its host's operating system never disagree. `version_id` is read by one rule per distribution, spelled as that distribution writes `VERSION_ID` (Amazon Linux `2023` and `2`, Amazon Linux AMI `2018.03`, Ubuntu `22.04`, Debian `12`, RHEL `8.6`, SLES `15 SP5` as `15.5`); each rule cites the spelling it is held to. `build_id` is `""`: Qualys reports none, and these are point releases, not rolling distributions.
- **Written where read in full.** The operating system is created where absent with its key fields only, never rewritten (the shared-fact rule; one an SBOM wrote is linked as it is), with `RUNS_OPERATING_SYSTEM__computing_core` from the shared host. A shared host two Qualys hosts name is written only where every one that reports an `OS` reads the same key.
- **A version Qualys does not give is unknown, never invented.** Where the distribution is read and its version is not (`Red Hat Enterprise Linux 9` names no minor, `openSUSE Tumbleweed` is rolling), the host runs `(os_id, OPERATING_SYSTEM_VERSION_UNKNOWN, "")`, computing_core's reserved `(unknown)` (`req-computing-core-operating-system-6`), distinct from `""`, which says the OS reports none (George, Q243 a, Q245 a). The run also counts it `hosts_os_version_unread`.
- **The rest counted, never guessed.** Per shared host, one of: `hosts_os_unplaced` (no os-release distribution: Windows, or a text naming two), `hosts_os_conflicting` (its Qualys hosts name two operating systems, a known and an unknown version of one distribution included), `hosts_os_unreported` (no `OS`). None writes a node or an edge.
- **An in-place upgrade replaces it (V3).** Each host written sends one complete claim on `RUNS_OPERATING_SYSTEM`, outbound from the shared host: a host runs one operating system, so the release read this run is the whole set, and an armed Collector's reconcile retires the edge to the release before it (George, Q243 b). Only the edge ends; the old release stays for any host still on it. A version unknown is claimed the same way, so a later read that gives the version replaces it, and a release once read and now not becomes the version unknown: the latest observation wins (George, Q245 b). A host whose operating system names no distribution sends no claim, so missing information retires nothing. The shared host may be held and not written this run, so the claim rides in the batch carrying its edge, not one carrying its anchor.
- **The cross-writer risk, stated.** A claim's scope is every live edge of its type at the anchor, whoever wrote it (`req-grid-reconcile-edge-authority-2`). An SBOM import that draws `RUNS_OPERATING_SYSTEM` to the same host to another release would be proposed for removal by the next Qualys run, and the two would replace each other in turn. Scoping a claim to its writer is unified-systems-com/tap#907; until then this is accepted because a host runs one release, and two sources naming two releases is a disagreement to see, not one to keep silently.
- **Not here.** A Windows release, which has no os-release `ID` (computing_core's to define), and fedramp_20x_vdr's own table, which maps only Amazon Linux to a stream: Ubuntu and RHEL hosts now have their operating system and read `distro_not_mapped` there until it adds rows.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-qualys-host-os-1 | The Host Runs The Release It Reports | Implemented | A host whose `OS` names a distribution and its version gets `RUNS_OPERATING_SYSTEM` to `(os_id, version_id, "")`, spelled as os-release spells them (`Amazon Linux 2023` is `("amzn", "2023", "")`); an operating system the grid holds is linked and never rewritten. | `test_qualys_host_os.py::TestTheReading::test_a_named_release_is_keyed_as_os_release_spells_it`, `TestOnTheGrid::test_the_host_runs_the_release_it_reports`, `::test_a_held_operating_system_is_linked_and_never_rewritten`. QLY-12 V1. |
| req-qualys-host-os-2 | An Upgrade Replaces It | Implemented | Each host written sends one complete outbound claim on `RUNS_OPERATING_SYSTEM`, in the batch carrying its edge; applied, a later read's release replaces the earlier one; a read that names no distribution retires nothing. | `TestOnTheGrid::test_an_in_place_upgrade_replaces_the_operating_system`, `::test_an_os_this_run_could_not_name_retires_nothing`, `::test_the_claim_is_complete_and_rides_with_its_edge_never_sent`. QLY-12 V3; George, Q243 b. |
| req-qualys-host-os-3 | No Distribution, Counted | Implemented | An `OS` that names no os-release distribution writes no operating system and no edge, and the run counts it. | `TestTheReading::test_no_distribution_or_two_is_no_operating_system`, `TestOnTheGrid::test_an_os_with_no_distribution_is_counted_not_written`. |
| req-qualys-host-os-4 | A Version Unknown, Recorded | Implemented | A host whose `OS` names a distribution and not its version runs `(os_id, OPERATING_SYSTEM_VERSION_UNKNOWN, "")`, never `""` and never a guessed version, with the same complete claim: a version read later replaces it, and a release once read and now not becomes it. | `TestTheReading::test_a_distribution_without_its_version_is_keyed_version_unknown`, `TestOnTheGrid::test_a_distribution_without_its_version_runs_the_version_unknown`, `::test_a_version_read_later_replaces_the_unknown_one`, `::test_the_latest_observation_wins_when_the_version_goes_unread`. QLY-12 V2; George, Q243 a, Q245 a and b. |

### Chunked Write
----
RID: `req-qualys-chunked-write`

Status: `In Development`

How a run reaches the grid. Core takes one advisory lock for every natural key of every node and edge a batch writes, all held until the batch commits, and Postgres keeps those locks in one shared table of about `max_locks_per_transaction × max_connections` slots. A run written as one batch therefore fails once it names more keys than the table holds: near 1,300 detections at Postgres's defaults, at about five keys a detection. The field test met exactly that (unified-systems-com/qualys-tap#71, unified-systems-com/tap#1348). So a run is written as several batches, each its own transaction (George, 2026-11-23, Q36b). That reason is gone: tap#1348 made identity locks row claims (tap PR #1476, in tap 0.6.4), and a 23,398-envelope batch has since imported in one transaction without lock trouble (make-it-fast, 2026-12-03). The parts stay, for what they still buy: bounded memory, a refused batch that loses one part rather than the whole run, and phases (opening, shared records, body, seal) that are the unit a parallel import fans out (tap#1588). This closes unified-systems-com/qualys-tap#134.

#### Implementation

`decompose.documents` turns one run's nodes and edges into GRIFT documents of one batch each, in this order:

1. **Opening:** the run with `finished_at` null, naming its subscription by key. The subscription itself is written here only when the grid does not hold it yet (with no watermark, last complete read or standing scope), so an opening never writes back a held watermark that could undo a newer seal.
2. **Shared records:** vulnerability records and packages, then the QIDs, because later batches name them by key.
3. **Body:** every other node, in groups joined by batch-local refs. A ref means something only inside its batch, so a group is never split: a host, its detections, its neutral findings and their edges land together, and so do a tag and its children. Groups are packed into batches of at most `CHUNK_KEYS` (2,000) nodes plus edges, about one lock each. A single group bigger than that is written alone, over the bound. An edge that names the subscription by ref names it by key instead.
3a. An edge whose ends are both named by key, with no batch-local ref, rides in a body batch of its own after the shared records, never in the opening.
4. **Seal:** the subscription with its new watermark and last complete read, every withdrawn host (and tag) with any edge naming it by ref, and the finished run.

Each authority claim rides with the batch that holds its anchor, whose edges are the claim's asserted set. A claim whose anchor no batch holds is sent partial, so it proposes nothing.

A batch the grid refuses stops the write: the collector's abort default raises, and the file load refuses with the batch's number. What committed stays, since each batch holds true observations. The seal, the only batch that moves the watermark, records a complete read or withdraws anything, is never written, so the run's record keeps `finished_at` null and the next run plans from the old watermark.

`hold_subscription` is a session-level advisory lock, taken before the grid reads and released after the last batch, so a file load and a live run of one subscription still never interleave. An unlock that cannot be sent closes the connection, which releases the lock, because a persistent connection would otherwise hold it for its whole life. Its known gaps (a lock lost silently with a dropped connection, and no PgBouncer transaction mode) are unified-systems-com/qualys-tap#73, a lease row with a fencing token.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-qualys-chunked-write-1 | Every Record Once, No Ref Across Batches | Proposed | Across the body batches every node and edge of the run appears exactly once, every ref an edge names is a node of its own batch, and a run written in small parts lands the same hosts and detections as one batch. | `test_qualys_chunked_write.py::TestTheParts`, `TestTheCollectorWritesInParts`. |
| req-qualys-chunked-write-2 | Bounded Batches | Proposed | No body batch holds more than `CHUNK_KEYS` nodes plus edges unless it is a single ref-joined group. | `TestTheParts.test_each_body_batch_stays_inside_the_bound_unless_one_group_is_bigger`. |
| req-qualys-chunked-write-3 | Targets Before References, Seal Last | Proposed | The opening comes first, the seal last; every record an edge names by key lands in the same batch or an earlier one; each finding's claim rides with the finding. | `TestTheParts.test_opening_first_shared_records_next_seal_last`. |
| req-qualys-chunked-write-4 | A Failed Part Never Seals | Proposed | When a batch fails, the run's `finished_at` stays null and the subscription's watermark, last complete read and standing scope stay as held. | `TestTheCollectorWritesInParts.test_a_part_that_fails_keeps_what_landed_and_never_seals`. |

### AWS Integration
----
RID: `req-qualys-aws`

Status: `In Development`

Qualys's host detection reports what AWS's instance metadata says about each EC2 host it tracks. With the run configuration's `integrations.aws` set true and `aws_core` installed, a run mints the aws_core records that metadata names, so the AWS side of the grid fills in from Qualys where aws_core has not read it yet (George, 2026-11-23, Q38; this reverses Q2a for the opt-in setting only). It is declared on or off in every configuration, and inert without aws_core, which the run records as `AWS_CORE_ABSENT`.

#### Implementation

`tap_plugin/qualys/aws_mint.py` reads each host Qualys reports as provider `AWS`, service `EC2`, with an `i-` `CLOUD_RESOURCE_ID`. It uses the `METADATA/EC2` attribute names a live subscription returned (field report, 2026-11-23, Q38d): the instance identity document under `latest/dynamic/instance-identity/document/`, a few `latest/meta-data/` paths, and flat EC2 API names. It also reads the host's `CLOUD_PROVIDER_TAGS`. From these it derives:

- the **EC2 instance**: `instance_id`; `ec2_type` (`instanceType`); `ami_id` (`imageId`); `private_ip` (`privateIp`, or `local-ipv4`); `public_ip` (`public-ipv4`); `state` (`instanceState`); and `tags` as aws_core's `{Key: Value}` map. It gets `RESIDES_IN_SUBNET__aws_core` to its subnet and, where the installed aws_core defines it, `USES_SECURITY_GROUP__aws_core` to each group (unified-systems-com/aws-core-tap#293);
- the **VPC** (`vpcId`) and the **subnet** (`subnetId`, its `availability_zone` from `availabilityZone`), with `PARTITIONED_INTO_SUBNET__aws_core`;
- each **security group** (`groupId`), named by `groupName` only when exactly one of each is reported, with `RESIDES_IN_VPC__aws_core`;
- the **account** (`accountId`, else `ownerId`, twelve digits);
- the **region**, and the **account-region**, which `HOSTS_EC2_INSTANCE__aws_core`.

Which account and region a record is in follows aws_core's own rule (`req-aws-core-account-dimension`): the `aws.account` and `aws.region` dimensions, stamped on the instance and the account-region, never a `BELONGS_TO_ACCOUNT__aws_core` edge, which aws_core writes only for a resource another account owns. v0.8.0 wrote that edge, and this corrects it (George, 2026-11-23).

Qualys returns no network-interface id and no availability-zone id, so neither an interface nor a zone node is minted. A value of the wrong shape, or one naming more than one id where one is expected, is left out, never guessed; an empty value is not written. Who owns the network is the operator's declaration, `integrations.aws_network_owner`, required in every configuration since schema version 3 (ruled 2026-11-29, Q58a). The metadata names the instance's account and never the owner of its VPC, subnet or security groups, which in an AWS RAM shared VPC is another account. aws_core's `HOSTS_VPC`, `HOSTS_SUBNET` and `HOSTS_SECURITY_GROUP` are owner-only containment edges: "a resource shared into the account through AWS RAM is observed but not hosted". With `unknown`, a VPC, subnet, security group or interface gets the `aws.region` dimension alone, as before. With `instance_account`, the operator vouches that nothing is shared into these accounts: each gets its instance's `aws.account` too, and the VPC, subnet and security group are drawn under the instance's account-region by those three edges. An interface gets the account but no edge, because aws_core defines no `HOSTS` edge for one. A configuration at version 2 is migrated only when it already declares the setting, and is otherwise refused, naming it.

- the **launch template** the instance's `aws:ec2launchtemplate:id` tag names (an `aws:` tag EC2 stamps on every instance launched from one, which no one can change), when it is an `lt-` id: minted by `ec2_launch_template_id` with the region, and linked from the instance by `LAUNCHED_FROM_LAUNCH_TEMPLATE__aws_core` where the installed aws_core defines it (unified-systems-com/aws-core-tap#318; ruled Q58b).
- no **Auto Scaling group**: aws_core keys one by `auto_scaling_group_arn`, whose group UUID no Qualys field carries, so a group could only be minted by guessing its key (ruled Q58c).

Every attribute the read returns is kept on the Qualys host, whether or not it is minted. `ec2_metadata` holds each name's `VALUE`, and `ec2_metadata_status` holds its `LAST_STATUS`, `LAST_SUCCESS_DATE`, `LAST_ERROR_DATE` and `LAST_ERROR`, all as returned. These three dates and the error are optional in the DTD, so consuming them can refuse no page. Names vary by host and are kept as sent, including the doubled `latest/meta-data/latest/meta-data/ami-launch-index`.

**Create if absent.** A GRIFT node write overwrites every field it sends, so writing what Qualys knows over what aws_core read would replace aws_core's values. Each wanted record is looked up by its aws_core natural key. Only an absent one is created, and a held one is never rewritten, except the state of an instance Qualys holds (below). An edge is written only when at least one of its ends was minted by this run; an edge between two held nodes is aws_core's to write. The check and the write are two steps, so aws_core can create the same record between them, and this write then replaces it: `WORKAROUND(unified-systems-com/tap#1071)`, until core has an insert-only write. When aws_core next reads that resource, its own values win. The minted records are shared records of the chunked write (`req-qualys-chunked-write`), so they land before the hosts whose `TRACKS_EC2_INSTANCE__qualys` names an instance by key.

**The state of an instance Qualys holds is kept current.** An instance's `state` is the one field written after the create (unified-systems-com/qualys-tap#170, George Q206b). When a run reports an instance the grid already holds, with a state that differs from the held one, the run writes that state, as Qualys reports it, only where Qualys holds the instance; an instance aws_core or any other source holds keeps its state, and that source stays the source of record.

Qualys holds an instance when the batch that last changed it and the batch that last observed it were both written by this plugin, whose batches all declare the source `tap_plugin.qualys`. Both are read from the grid: the spine's `last_changed_batch_id` and `last_observed_batch_id` (`req-grid-entity-batch-pointers`) and each batch's `source`. Qualys changes only an instance it created or holds, so a last change of its own means no other source has changed the instance since Qualys created it; a last observation of its own means no other source has read it since, even without changing a value. This was chosen over the alternatives because it needs no id map or side table and no walk of the history: the history records changes only, so an aws_core read that found the values unchanged leaves no row there, and the first history row says who created the instance but not who read it last. The field-level provenance (FLIP) map has the same gap. A pointer that is empty, or that names a batch no longer on the grid, leaves the holder unknown, and an unknown holder is treated like another source's: the state is kept.

The update sends the instance's key and `state` alone. A node write keeps the fields it is not sent, and the envelope restates the held name and dimensions, which it is authoritative for. It names the version it read (`entity_expected_version`), so a write by another source between the read and the write refuses the batch rather than being overwritten, and the run stops as any refused batch stops it; the next run finds the other source holding the instance. A state kept is counted on the run with its reason: `aws_ec2_instance_state_kept_held_by_another_source`, or `aws_ec2_instance_state_kept_holder_unknown`; a state written is counted as `aws_ec2_instance_state_updated`. A held instance whose state is already the one reported, or for which Qualys reports none, is neither written nor counted. What a state means (whether an instance is shut down, and what follows for its host) is not decided here.

**The instance represents its host.** With the integration on, each `aws-ec2` shared host (`req-qualys-installed-software`) gets `REPRESENTS_HOST__aws_core` from its instance, when aws_core holds the instance or this run mints it, the same test as `TRACKS_EC2_INSTANCE__qualys` (George chose option b of atc2 Q9, "aws_core writes the host<->EC2 edge from its EC2 collection; qualys also writes it, behind its optional aws_core setting", source tap `handoffs/2026-12-10-stackarmor-vdr/RULING.md`). It is a plain reference with no properties. aws_core declares it with no discriminators, so qualys's write and aws_core's are one edge, and qualys sends no claim: retiring it is aws_core's, through its edge authority, scoped to what aws_core read. It is the one exception to "an edge between two held nodes is aws_core's to write" above, because the ruling makes qualys a writer of it. Without aws_core it is skipped and counted (`represents_host_aws_core_absent`). aws_core is optional, so no floor holds it to v0.10.6, the release that declares the edge: with an older aws_core, which would refuse the batch over an undeclared edge, it is skipped and counted too (`represents_host_undeclared`), the rule `USES_SECURITY_GROUP__aws_core` already follows.

The metadata paths are AWS's documented ones. Qualys's sample attribute (`latest/dynamic/instance-identity/document/region`) follows that scheme, but the full set Qualys returns is unconfirmed until a field host's attribute names are checked (Q38d). A path spelled otherwise leaves its field unminted, never wrong.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-qualys-aws-1 | Every Reported Record, aws_core's Edges | Proposed | With the integration on, a host's reported instance, VPC, subnet, security groups, account, region and account-region are minted with the fields reported and the edges above; its AWS tags land in the instance's `tags`; the host links to the instance; and every attribute's value and status are kept on the host. | `test_qualys_aws.py::TestMinting`, synthetic values under the field's names. |
| req-qualys-aws-2 | Never Rewrites What aws_core Holds | Proposed | A node aws_core or any other source holds keeps every field as it was; the run counts it as held. An instance Qualys holds may have its `state` updated (`req-qualys-aws-7`). | `TestMinting.test_a_node_aws_core_holds_is_never_rewritten`. Amended for #170 (George Q206b). |
| req-qualys-aws-4 | The Network Owner Is Declared | Proposed | `integrations.aws_network_owner` is required (`instance_account` or `unknown`); with `unknown` a minted VPC, subnet, security group or interface carries the region alone and no `HOSTS_*` edge is drawn; with `instance_account` each carries the instance's account and the VPC, subnet and security group are drawn under its account-region, except between two nodes aws_core holds; the 2→3 configuration step refuses settings without it, naming it. | Ruled 2026-11-29 (Q58a). `test_qualys_aws.py::TestTheNetworkOwner`, `test_qualys_scope_filters.py::TestVersionThree`. |
| req-qualys-aws-5 | The Launch Template, Never The Group | Proposed | The template an instance's `aws:ec2launchtemplate:id` tag names is minted when it is an `lt-` id, and linked from the instance where aws_core defines the edge; a malformed id is left out; no Auto Scaling group is minted. | Ruled 2026-11-29 (Q58b, Q58c). `TestTheLaunchTemplate`. |
| req-qualys-aws-6 | The Instance Represents Its Host | Proposed | With the integration on, each `aws-ec2` shared host gets `REPRESENTS_HOST__aws_core` from its instance, held by aws_core or minted this run: a plain reference with no properties and no claim, since aws_core's EC2 collection writes the same relationship and retires it through its own edge authority. With the integration off, without aws_core, or with an aws_core that does not declare the edge (before v0.10.6), none is written. | `test_qualys_found_on.py::TestRepresentsHost`, `test_on_the_grid_each_finding_is_found_on_its_host_and_the_instance_represents_it`. George chose option b of atc2 Q9 ("aws_core writes the host<->EC2 edge from its EC2 collection; qualys also writes it, behind its optional aws_core setting"), source tap `handoffs/2026-12-10-stackarmor-vdr/RULING.md`. |
| req-qualys-aws-7 | The State Of An Instance Qualys Holds | Proposed | A held instance whose last change and last observation were both by this plugin's batches gets the state Qualys now reports, as reported, with no other field, name or dimension changed, at the version it read; one another source changed or read last, or whose holder cannot be shown, keeps its state and is counted with the reason; an unchanged or unreported state is neither written nor counted. | `test_qualys_aws.py::TestTheInstanceState`, `TestTheStateDecision`. unified-systems-com/qualys-tap#170, George Q206b. |
| req-qualys-aws-3 | Off By Default, Inert Without aws_core | Proposed | With the setting absent nothing is minted, though the host's cloud tags are still read; without aws_core nothing is minted. | `TestMinting.test_off_by_default_mints_nothing`, `test_without_aws_core_it_mints_nothing`. |

### Host Lifecycle
----
RID: `req-qualys-lifecycle`

Status: `In Development`

What a run does with a host whose cloud provider says it is stopped or gone (unified-systems-com/qualys-tap#169 and #171, ruled by George, Q207 and Q208, 2026-12-17, "yes to all", relayed by atc2). Qualys keeps reporting a host after its cloud instance stops or terminates, and its open detections would otherwise stay open on a machine that no longer runs, or no longer exists.

#### Implementation

**The lifecycle table.** `tap_plugin/qualys/lifecycle.py` holds one documented, open table that maps `(cloud_provider, cloud_service, provider state)` to a lifecycle word: `running`, `stopped`, `terminated` or `unknown`. It starts with EC2, whose state is the host's `instanceState` metadata attribute (`req-qualys-aws`), compared without regard to case because Qualys's own examples spell it in capitals:

| Provider | Service | Provider state | Lifecycle |
| --- | --- | --- | --- |
| `AWS` | `EC2` | `pending`, `running` | `running` |
| `AWS` | `EC2` | `stopping`, `stopped` | `stopped` |
| `AWS` | `EC2` | `shutting-down`, `terminated` | `terminated` |

Any state not in the table, including a host with no cloud provider, reads as `unknown`. Azure and GCP rows are added only when a live subscription confirms how Qualys spells their states. `pending` (an instance launching) is read as `running` because EC2 runs it next. A host's lifecycle is counted on the run (`hosts_lifecycle_<word>`).

**Three required settings, no defaults** (run-configuration schema version 6):
- `retire_on`: lifecycle words. A host read in one of them is withdrawn, and its open detections are withdrawn with it. That is #169.
- `suspend_on`: lifecycle words. A host read in one of them stays `current`, and its open detections leave the open set without the host being withdrawn.
- `provider_nodes`: `none` or `minted`. With `minted`, the provider nodes Qualys itself created for a host read in a retire state are tombstoned. That is #171.

The lists accept `running`, `stopped` and `terminated`. `unknown` is refused, so it never suspends or retires anything. A word in both lists is refused, naming it. The 5→6 configuration step refuses settings that do not declare all three, naming each one, as every earlier step does. A file load (`req-qualys-file-import`) applies neither list and tombstones nothing: it carries no run configuration.

**Retire.** A host read in a retire state is written `withdrawn`, with `withdrawn_in_run` the run that first withdrew it, so a later read in the same state leaves the record unchanged. Each of its detections that Qualys does not report `Fixed` is withdrawn with the reason `host retired at source`, and the neutral finding takes `target_retired_at_source`. That covers the detections this read returned, the open ones the grid holds that it did not, and any the grid holds withdrawn for the host's other lifecycle state (a stop, then a termination): the host's state now gives the reason. A fix is still a fix. The withdrawal is a fact this read states about the host, not an inference from absence, so it rides with the host's own records rather than in the seal. It applies to a window read too, and it applies under identity drift, as the ignore flag does (`req-qualys-states-11`).

**Suspend.** On a host read in a suspend state, the same detections are withdrawn with the reason `host suspended at source`, and the neutral finding takes `suspended_at_source`. The host stays `current`. A withdrawn finding is not remediated (`req-compliance-core-finding-status`), so a suspend never reads as a fix. compliance_core's status vocabulary is closed (`open`, `resolved`, `withdrawn`), so leaving the open set is a withdrawal with its own reason, not a new status (atc2, 2026-12-17).

**Ignored first.** Under `ignored_leaves_open_set`, a detection Qualys reports ignored or disabled keeps the reason `ignored in Qualys` whatever its host's lifecycle, so a start, which reopens only lifecycle withdrawals, never reopens an ignored detection (PR #174 review).

**Coming back.** A host read again in a state on neither list is `current`. Every detection this plugin withdrew for the host's lifecycle (`host suspended at source` or `host retired at source`) is reopened by that read, whether or not the read returned it, so a start does not wait for a rescan. A detection the read returns is written as Qualys reports it, as always. Under `ignored_leaves_open_set` the ignore flag still withdraws it. A held detection withdrawn for any other reason is left as it is. A detection read in the same lifecycle state again keeps the run that first withdrew it, as an ignored one does, so a finding's `withdrawn_at` says when the stop took effect.

**The remediation clock survives a stop and a start.** A finding keeps `first_detected_at`. It is written on every run from the earliest `FIRST_FOUND_DATETIME` of its detections, which Qualys reports and does not reset, and a write that leaves the field out keeps the stored value (`req-compliance-core-finding-detection`). A test suspends a host, starts it again, and finds the finding's `first_detected_at` unchanged. Side effects in other plugins, stated so no one mistakes them for faults here:
- fedramp_20x_vdr closes an exposure when its finding is withdrawn and reopens it with a new `opened_at` when the finding reopens (`req-fedramp-20x-vdr-exposure-collector-3`). Its deadlines count from the finding's `first_detected_at`, not from `opened_at` (`tap_plugin/fedramp_20x_vdr/searches/clocks.py`, `req-fedramp-20x-vdr-effective`), so a stop and a start cannot reset a deadline.
- The person and analyzer records fedramp_20x_vdr keeps on an exposure lapse when it reopens (Q201c), so a stop and a start clears them. This is a known consequence of that ruling. It is not worked around here.
- regscale reports a withdrawn finding as withdrawn, not remediated (`req-fedramp-20x-vdr-mapping-16`). A suspend shows there as a withdrawal that later reopens.

**Provider nodes, minted.** With `provider_nodes: minted`, a host read in a retire state has its EC2 instance tombstoned, along with each network interface `ATTACHED_TO_INSTANCE` it and to no other live instance (one attached elsewhere now belongs there), but only where Qualys holds the node, by the test `req-qualys-aws-7` uses: the batch that last changed the node and the batch that last observed it were both this plugin's. A node another source holds, or one whose holder cannot be shown, is left alone and counted (`provider_nodes_kept_held_by_another_source`, `provider_nodes_kept_holder_unknown`). A tombstoned one is counted as `provider_nodes_retired`. An instance that another current Qualys host still names, whether it is read now or already held, is in use and is kept, counted as `provider_nodes_kept_named_by_a_current_host`. An interface attached to an instance that Qualys does not hold belongs to that holder's record and is kept. The VPC, subnet, security groups, launch template, account and region are not tombstoned: other instances share them, and one instance's end says nothing about them. Nothing else is tombstoned either. The tombstones ride in the seal, as the shared host's retirements do, and core ends their edges with them. While the setting is `minted`, a host in a retire state mints no AWS record and updates no state, so a terminated instance is not created again on every run only to be tombstoned. With `none`, the AWS integration treats the host as before, and its instance's state is updated where Qualys holds it (`req-qualys-aws-7`). The computing_core host is not a provider node and is not touched.

**Counted.** `hosts_retired`, `hosts_suspended`, `detections_withdrawn_retired`, `detections_withdrawn_suspended` and `detections_reopened_lifecycle` are counted on the run.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-qualys-lifecycle-1 | The Table | Proposed | EC2's `pending` and `running` read `running`, `stopping` and `stopped` read `stopped`, `shutting-down` and `terminated` read `terminated`, in any case. Any other state, provider or service reads `unknown`. | `test_qualys_lifecycle.py::TestTheTable`. George, Q207, 2026-12-17. |
| req-qualys-lifecycle-2 | Declared, Never Defaulted | Proposed | `retire_on`, `suspend_on` and `provider_nodes` are required. `unknown` in a list is refused, as is a word in both lists. The 5→6 step refuses settings missing any of them and names each. | `TestTheSettings`. |
| req-qualys-lifecycle-3 | Retire Withdraws The Host | Proposed | A host read in a retire state is `withdrawn`, and its detections not `Fixed`, returned or held open, are withdrawn as `host retired at source`. Its findings are `withdrawn` with `target_retired_at_source`. A later read in the same state keeps `withdrawn_in_run`. | `TestRetire`. #169. |
| req-qualys-lifecycle-4 | Suspend Keeps The Host | Proposed | A host read in a suspend state stays `current`, and its detections not `Fixed` are withdrawn as `host suspended at source`, with findings `suspended_at_source`. | `TestSuspend`. |
| req-qualys-lifecycle-5 | A Start Reopens Without A Rescan | Proposed | A host read in a state on neither list reopens each detection withdrawn for its lifecycle, including one the read did not return. The finding is open again, and its `first_detected_at` is what it was before the stop. | `TestSuspend.test_a_start_reopens_and_keeps_the_clock`. |
| req-qualys-lifecycle-6 | Unknown Never Retires Or Suspends | Proposed | A host whose state is not in the table is neither retired nor suspended, whatever the lists say; like any state on neither list, it is read as current. | `TestSuspend.test_an_unknown_state_changes_nothing`. |
| req-qualys-lifecycle-7 | Only What Qualys Holds Is Tombstoned | Proposed | With `provider_nodes: minted`, a retire-state host's instance and attached interfaces are tombstoned where Qualys holds them. One another source holds is kept and counted with the reason. Shared network records are never tombstoned. With `none`, nothing is tombstoned. A retire-state host mints nothing while the setting is `minted`. | `TestProviderNodes`. #171, George Q208. |

### Event Time
----
RID: `req-qualys-event-time`

Status: `In Development`

How this plugin's types meet core's event time (`req-grid-entity-event-time` in `tap_grid/specs/spec-grid-entity.md`, tap 0.4.6). Core derives `event_start`, `event_end`, `event_precision` and the time dimension (`tap.time` from tap 0.4.7) from a field a model names; this plugin only names the field. Event time needs `requires_tap >= 0.4.6`; the floor is `>= 0.4.8`, the release the field test runs, so CI tests at exactly that core.

#### Implementation

Qualys returns its times as `YYYY-MM-DDTHH:MM:SSZ` text, one of the FHIR forms core's reader accepts, so the declared fields are the typed fields as returned and the collector converts nothing.

| Type | Declaration | Why |
| --- | --- | --- |
| Detection | `Moment(first_found_datetime, first_seen)` | A finding is declared at its creation (core rule 13). Not an interval ending at `LAST_FIXED_DATETIME`: Qualys keeps that value when a fixed detection reopens, so the span would read closed while the detection is active again. |
| QID | `Moment(published_datetime, published)` | When Qualys published the record. `LAST_SERVICE_MODIFICATION_DATETIME` is Qualys editing its own record and is not declared (core rule 13). |
| Host | `NO_EVENT_TIME` | Its times are last-scan times, which are last-seen times and stay typed fields (core rule 14). The read carries no time for when the host came to exist. |
| Tag | `Moment(created_datetime, created)` | When Qualys records the tag was made. `modified` is its last change, not an end, and stays a typed field. |
| Scan Run | `NO_EVENT_TIME` | A run is a collection and its times are the collector's own clock: collection time, never declared (core rule 13; `req-grid-entity-collection-time`). |
| Subscription | `NO_EVENT_TIME` | Configuration; its watermark and last complete read are set by this plugin's reads, not stated by Qualys. |

No edge type carries a time property, so none declares an event time; core's default for an edge type is none.

A value core cannot read is kept in the typed field as Qualys sent it and left off the spine (core rule 12). Qualys's own documented sample carries one, `2019-1108T06:37:29Z`.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-qualys-event-time-1 | Every Model Declares | Proposed | Every model declares the event time in the table above, and core's `declaration_problems` finds nothing wrong with any of them. | `TestDeclarations`. |
| req-qualys-event-time-2 | Derived From Qualys's Text | Proposed | After an import, a detection's spine holds its first found time and a QID's its published time, each at precision `second` with its kind as the `time` dimension; a row whose field is empty, and every type declaring none, holds nothing. | `TestDerivedFromQualysText`. |
| req-qualys-event-time-3 | Malformed Value Kept, Not Guessed | Proposed | A detection whose first found time is not a readable value keeps the text in its typed field and has no event time. | `TestDerivedFromQualysText.test_a_malformed_time_is_kept_as_sent_and_left_off_the_spine`, on Qualys's documented sample. |

### Asset Tags
----
RID: `req-qualys-tags`

Status: `In Development`

Every asset tag of the subscription on the grid, kept current as tags are renamed, re-parented and deleted, so later work can filter by tag name and resolve a name to its id from the grid (asked 2026-11-23; filtering is not part of this requirement). Qualys has one tagging system across its applications, the Asset Management and Tagging tags, which VMDR's host detection filters on and Global AssetView shows; that these are the same objects is inferred from Qualys's documentation and not yet confirmed by a read.

#### Implementation

When the run configuration has `tags` on (`req-qualys-sources`), a live run ends with the tag search, `POST /qps/rest/2.0/search/am/tag` (`req-qualys-transport-8`). It asks for 100 tags a page, Qualys's documented default, and pages by tag id: each next page starts at the last id seen. Qualys does not document whether `startFromId` includes the id it names, so a tag already read is skipped and either reading gives every tag once. The list is **complete** only when a page says `hasMoreRecords` false. It is incomplete, with a `TRUNCATED` warning, when a page does not say, when a page that says more follow moves nothing forward, or when a page returns an unread tag below its start id, because the walk assumes id order and that tag means it may have skipped one. It is also incomplete when a page is not read (listed on the run as `tag page <n>`, `not read: <type>`), when the run's ceiling or the page ceiling stops it, and when a tag has no usable id. A response that is not `SUCCESS` is a page not read; only a code of the documented shape is named. A failed tag read never changes the detection read, its watermark or its withdrawals, and the collector records `TAGS_INCOMPLETE`.

Each tag is a `qualys__qualys_tag` node keyed by subscription and tag id, never by name, so a rename is the node's history. It holds Qualys's values as returned: `name`, `color`, `rule_type`, `rule_text`, `criticality_score`, `description`, `created_datetime`, `modified_datetime`, `parent_tag_id` and `child_tag_ids`. A field the response did not carry is null; a children list not returned is null, never "no children". Its dimension is `qualys.area: tagging`, and its event time is `Moment(created_datetime, created)`: when Qualys records the tag was made. `modified` is a last change, not an end, and stays a typed field.

`TAG_OF_SUBSCRIPTION__qualys` runs from each tag to its subscription. `LISTS_CHILD_TAG__qualys` runs from a tag to each child its children list names, when the list also holds that child. On a complete list whose every children list was returned, the run claims each tag's inbound child edges whole (`req-grid-reconcile-edge-authority`), so an edge to a parent Qualys no longer lists is proposed for removal; otherwise the claims say partial and propose nothing.

A tag a complete list does not contain is rewritten `withdrawn` with the run's id, every other field as held; it is unobserved, not deleted, and the next list that contains it makes it current again. An incomplete list withdraws nothing. A file run reads no tags and changes none.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-qualys-tags-1 | Every Tag As Returned | Proposed | After a run, every tag the list returned is a node with its fields as returned, an edge to its subscription, an edge to each listed child, `qualys.area: tagging`, and its creation as its event time; a children list not returned is null. | `test_qualys_tags.py::TestTagPage`, `TestTagsOnTheGrid`. Synthetic fixtures from the documented shape. |
| req-qualys-tags-2 | Complete Only At Qualys's Last Page | Proposed | The list is complete only when a page says no more follow; a page not read, a page that does not say, a page that moves nothing forward, a tag below its page's start and a tag with no usable id each leave it incomplete, and a failed tag read leaves the detection read untouched. | `TestTheWalk`, `TestTagsOnTheGrid.test_a_failed_tag_read_does_not_touch_the_detection_read`. |
| req-qualys-tags-3 | Keyed By Id | Proposed | A tag renamed in Qualys is the same node with its new name. | `TestTagsOnTheGrid.test_a_rename_is_the_same_node`. |
| req-qualys-tags-4 | Withdrawn Only By A Complete List | Proposed | A held tag a complete list lacks is rewritten `withdrawn` with the run's id; after an incomplete list no tag is withdrawn. | `TestTagsOnTheGrid.test_a_complete_list_withdraws_a_tag_it_lacks_and_an_incomplete_one_does_not`. |

### Source Switches
----
RID: `req-qualys-sources`

Status: `In Development`

Qualys is many services stacked on one another, and a subscription may want some of what this plugin reads and not the rest. The run configuration's `sources` switches each kind of Qualys data on or off (asked 2026-11-23). Every source is declared, on or off: nothing is inferred from absence (explicit over silent defaults, ruled Q85c), so a settings document that leaves one out is refused.

#### Implementation

- `detections`: the host detection walk, and with it the hosts, the detections, and everything derived from them (neutral findings, package links, EC2 links). Off, the run reads the probe only, because the probe is how the credential is checked; the run is `narrower`, so it withdraws no host and the watermark stays.
- `knowledgebase`: the knowledge-base read for the QIDs the detections name. Off, no QID is asked, so a QID the grid does not hold is written as a stub whose `kb_returned` is null (unobserved), and the neutral rules treat its CVE list as unknown, so no finding on that host is moved to resolved.
- `tags`: the tag search (`req-qualys-tags`). Off, no POST is sent and no tag is read or changed.
- `host_assets`: the host asset search (`req-qualys-host-assets`). Turn it on only where the user has the Asset Management permission "Read Asset" as well as API Access. Off, a host keeps the inventory an earlier read gave it.

A source switched off is listed on every run in `scopes_not_read` as `{scope: <source>, reason: switched off}`, never as an empty answer, and the run's summary names it. Settings with every source off are refused before any request.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-qualys-sources-1 | Declared, Recorded When Off | Proposed | Settings that leave a source out are refused; a source set false sends none of its requests and is listed on the run as switched off; every source off is refused. | `test_qualys_tags.py::TestSourceSwitches`. |
| req-qualys-sources-2 | Detections Off Changes No Host | Proposed | With detections off the run sends only the probe to host detection and none to the knowledge base, is `narrower`, leaves the watermark, and withdraws no host. | `TestSourceSwitches.test_detections_off_reads_the_probe_only_and_changes_no_host`. |
| req-qualys-sources-3 | Knowledge Base Off Leaves QIDs Unobserved | Proposed | With the knowledge base off no knowledge-base request is sent and a new QID's `kb_returned` is null. | `TestSourceSwitches.test_knowledgebase_off_leaves_new_qids_unobserved`. |

### The Run Report

RID: `req-qualys-run-report`

Status: `In Development`

Core gives each run a context and reads only what the run reports through it (`req-tap-cares-run-report`, `req-tap-cares-run-conclusion`); the run's conclusion follows from the scopes it declared. A qualys run reads one subscription, so it declares one scope, `Scope("subscription", <subscription key>)`, as soon as the configuration resolves.

#### Implementation

- `complete`: the read wrote, and everything switched on was read whole. A source switched off, a narrower or windowed read and an unconfirmed account are what the configuration asked for or a fact about the account, not a missing read, so none of them makes the scope partial.
- `partial`, with the first reason that applies: `identity_drift` (the subscription was reached somewhere new, so the run resolved nothing by absence, `req-qualys-identity-drift`), `walk_incomplete` (the detection walk stopped before its end), `detection_pages_not_read` (a page was not read, or not read whole), `tags_incomplete`, `host_assets_not_read`. What was read is written, as before.
- `failed`: `legacy_keys` (the grid still holds a subscription keyed by host and label, as before v0.19.0, so nothing was read, `req-qualys-identity-drift-5`), `probe_failed`, `newer_read_held` (a newer read landed during the run, so nothing was written), or `read_failed` (the read raised). The run still raises, so core records it failed with the diagnostics it already holds.
- A configuration that cannot be used names no subscription, so the run declares no scope, records `NOT_CONFIGURED` and raises.
- The run's counters are the report's component counts, its summary line is the report's summary, and every diagnostic goes through `ctx.report`; batches go through `ctx.submit_grift`, the install id through `ctx.confirm_instance` and the detection listing through `ctx.record_surface` (`req-qualys-states-7`).

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-qualys-run-report-1 | One Scope, Complete When Whole | Proposed | A whole read declares the one subscription scope and ends it `complete`; core seals the report valid and concluded `complete`, with the summary and the counters. | `test_qualys_collector.py::TestRunReport`. |
| req-qualys-run-report-2 | Partial And Failed Name Their Reason | Proposed | A walk that stopped short ends the scope `partial` (`walk_incomplete`); a failed probe ends it `failed` (`probe_failed`); a configuration that cannot be used declares no scope and the run fails. | `TestRunReport`. Cut-over to core's run report (tap `session/hard-things-runjob`, George Q108/Q113, 2026-12-01). |

### Found On

RID: `req-qualys-found-on`

Status: `In Development`

Where a finding was found, so VDR scores each finding on the host it is on, not on every host that installs the package (George chose option a of atc2 Q7 ("compliance_core declares a found-on edge from finding to where it was found, open on the target side; each scanner writes it"), source tap `handoffs/2026-12-10-stackarmor-vdr/RULING.md`; the stackarmor_vdr critical path, stackarmor-vdr-tap#61, fedramp-20x-vdr-tap#68).

#### Implementation

- Every neutral finding (one per Qualys host and CVE, `req-qualys-neutral`) carries `FOUND_ON_COMPLIANCE_TARGET__compliance_core` from the finding to the shared computing_core host of its Qualys host (`req-qualys-installed-software`): `aws-ec2` with the instance id when Qualys reports one, else `qualys-host`. It is a plain reference with no properties, one per finding and host.
- The host is named by ref when this run creates it and by key when the grid holds it. It rides in the same body batch as the finding, which the chunked write already joins through the host's refs (`req-qualys-chunked-write`).
- For that, the shared host is written for every keyed host a run reads, from the detection read itself, with its key fields only, created where absent and never rewritten; host assets only add its inventory (atc2 under George's Q7a and Q8a, 2026-12-10 (qualys-Q1 a)).
- A Qualys host with no shared key (an id that is not digits, or a key longer than computing_core stores) gets no edge, counted as `findings_found_on_unkeyed`. Its finding then reaches every host that installs the package, as a finding with no found-on edge does (George chose option a of atc2 Q11, "a finding with no found-on edge (Grype) keeps fanning out to every host that installs the package").
- Each finding sends a complete outbound `FOUND_ON` authority claim, anchored on the finding (complete exactly when its carrier claim is, so identity drift and an unsure host send it partial). The finding is qualys's alone, so its found-on edges are too: when its host's key moves (instance A to B, or `aws-ec2` to `qualys-host` when the id disappears), core's reconcile retires the edge to the old host, which itself stays live. A finding is never scored on two hosts (`req-qualys-found-on-4`; argued in https://github.com/unified-systems-com/qualys-tap/pull/139#issuecomment-7600600866).
- A `qualys-host` host is retired in favour of its `aws-ec2` host (`req-qualys-installed-software-6`) only by a run that rebuilds what it carried: one that read this host's software or interfaces. Any other run leaves it as it is, because it may hold inventory from an earlier host-assets run or from another configuration of the instance, and nothing would rewrite it (`req-qualys-found-on-5`; argued in https://github.com/unified-systems-com/qualys-tap/pull/139#issuecomment-7600669639). A configuration that never reads host assets keeps the old host beside the new one until a run that does moves it; the findings are found on the new host.
- Both writers create the host only where absent, so a host qualys creates first carries key fields only, without aws_core's `tap.computing.cloud`; that is the shared-fact limit, unified-systems-com/tap#1880.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-qualys-found-on-1 | Each Finding On Its Host | Proposed | Without host assets, every keyed host is written with key fields only and every finding carries one property-less found-on edge to it, by ref when created and by key when held; a host with no shared key gets none and is counted. | `test_qualys_found_on.py::TestFoundOn`. |
| req-qualys-found-on-2 | On The Grid | Proposed | A collector run lands one found-on edge from each neutral finding to a computing_core host, and, with the AWS integration on, `REPRESENTS_HOST__aws_core` from the instance to its `aws-ec2` host. | `test_on_the_grid_each_finding_is_found_on_its_host_and_the_instance_represents_it`. |
| req-qualys-found-on-3 | A Held Host Is Never Re-Enveloped | Proposed | A host another writer holds, with its own dimensions (such as `tap.computing.cloud`), keeps its version, dimensions and fields after a qualys run with host assets on or off: qualys names it by key only, because a GRIFT envelope for a held node replaces it, dimensions included. | `test_a_host_another_writer_holds_keeps_its_dimensions`; asked by atc2, 2026-12-10. |
| req-qualys-found-on-4 | Found On One Host Only | Proposed | Every finding sends a complete outbound `FOUND_ON` claim (partial under drift); after two runs on the same host and CVE, keyed on instance A then B, and core's edge authority applied, exactly one found-on edge per finding is live, on B. | `TestTheClaim`; a control without the claim leaves both live. |
| req-qualys-found-on-5 | Retired Only When Rebuilt | Proposed | A `qualys-host` host is retired only by a run that carries its inventory; any other run, a detections-only configuration included, retires nothing, so an inventoried `qualys-host` keeps its installs while the findings move to the `aws-ec2` host. | `TestRetirementWaitsForTheRebuild`, `test_an_inventoried_qualys_host_survives_a_detections_only_run`. |

### Identity Drift

RID: `req-qualys-identity-drift`

Status: `In Development`

What a run does when the subscription it names is reached somewhere new (the fleet instance-identity rulings, George, 2026-12-07: IR2, IR4, ID3 and ID5, tap `handoffs/2026-12-07-instance-identity/RULING.md`). The envelope's `instance_name` is the whole key (IR1), so a subscription reached through a proxy, a second host name or a moved gateway is still the one subscription, and every record under it stays where it is. But a read through an address the subscription was never reached at is a read the plugin cannot vouch for as the same whole view, so it may not stand as evidence of absence.

#### Implementation

- The subscription node records where it was last reached: `last_reached_api_host` (every run; a file run records the archive's API host) and `last_reached_gateway_host` (every live run; a file run names no gateway and keeps the one recorded). Both are canonical, so two spellings of one host are never drift.
- Before anything is written, the decomposer compares this run's hosts with the recorded ones, only where both are known: a first run, or a file run's missing gateway, is not drift. Any difference is identity drift: compared against the node, never the previous complete run, so a hold lasts exactly one run (ID5).
- A drifted run writes everything it read and resolves nothing by absence (ID3): no host or tag is withdrawn, every authority claim is sent partial, no complete read is recorded, the watermark is held and the standing scope stays as the grid holds it. It is treated as narrower (`READ_KIND_DOWNGRADED`) and carries `IDENTITY_DRIFT`, naming each host that moved; the collector also warns `IDENTITY_DRIFT` on the report, and ends the scope `partial` with reason `identity_drift` (`req-qualys-run-report`). The new hosts are recorded, so the next run compares against them.
- Drift covers addresses only. Qualys reports no credential view to compare. A changed install id (`customerUuid`, `SUB_UUID`) is not drift: it is core's to refuse before any batch through `confirm_instance` (ID6, `req-qualys-run-configuration-5`). `last_account` records the id last confirmed, and is never compared here.
- Instance name, hosts and account are not secrets (IR7): the warning names them.
- Migration 0002 renames the columns but cannot rekey (reload, not rekey: no field deployments). A grid upgraded in place still holds subscriptions keyed `[api_host, label]`, and a run written beside them would mint each subscription again and leave the old records open. So while any held subscription's key is not the one its name derives, a live run refuses before any request (`LEGACY_KEYS`, scope `failed` with reason `legacy_keys`) and `qualys_load` refuses before reading the archive, each naming them and pointing at the reload.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-qualys-identity-drift-1 | The Name Is The Key | Proposed | A run under one `instance_name` at another host keys the same subscription, and every record under it carries the same key. | `test_qualys_identity_drift.py::TestTheNameIsTheKey`. |
| req-qualys-identity-drift-2 | A Moved Host Resolves Nothing By Absence | Proposed | A run whose API or gateway host differs from the recorded one withdraws no host, sends every claim partial, records no complete read, holds the watermark and standing scope, carries `IDENTITY_DRIFT` naming the host that moved, writes every node it read, and records the new host. | `TestAnAddressChangeResolvesNothingByAbsence`. |
| req-qualys-identity-drift-3 | What Is Not Drift | Proposed | The same hosts withdraw as before; a first run, a file run's missing gateway and a changed account are not drift. | `TestWhatIsNotDrift`. |
| req-qualys-identity-drift-4 | Partial For One Run | Proposed | A collector run reached at a moved host ends its scope `partial` with reason `identity_drift` and warns `IDENTITY_DRIFT`, with one subscription on the grid; the next run at the same host ends `complete`. | `test_a_run_reached_somewhere_new_ends_partial_and_the_next_one_complete`. |
| req-qualys-identity-drift-5 | Old Keys Refuse, Not Duplicate | Proposed | While the grid holds a subscription keyed by host and label, a live run ends `failed` (`legacy_keys`) before any request, and a file load is refused, each writing nothing and naming the subscription. | `test_qualys_identity_drift.py::TestLegacyKeys`. |

### The Standard Pages
----
RID: `req-qualys-pages`

Status: `In Development`

A stack with this plugin had nowhere to see what Qualys reported. George, 2026-12-13, verbatim: "just now seeing the anchore pages that were created to display its findings - the pages are great, have the qualys and tenable collectors build something similar." These pages follow anchore-tap's `req-anchore-pages`. They read this plugin's own nodes and the `computing_core` host and package it writes, so they work on a stack that has only this plugin's dependencies.

`grift/pages.grift.json` is registered as the `pages` bundle. It is one batch of 4 pages, 29 panels and 18 searches. Every panel is a tap_web standard type (`table_panel`, `stat_card_panel`, `text_panel`, `html`), and every search is Gryphon. The plugin adds no Python, template, stylesheet or script for them.

| Page | Slug | Kind | Job |
| --- | --- | --- | --- |
| Qualys Vulnerabilities | `/qualys` | board | Someone deciding what to fix sees what Qualys reports open: by QID, by installed package, then by host. They open a host from there. |
| Qualys Hosts | `/qualys/hosts` | board | Someone checking coverage sees every host Qualys reports, how it is tracked and when it was last scanned, and which hosts carry open detections. |
| Qualys Host | `/qualys/host?subscription=&host_id=` | profile | Someone who picked a host sees Qualys's record of it, every detection on it in every state, and its installed packages. |
| Qualys Collection Health | `/qualys/health` | board | Someone asking whether to trust the other three sees every run, whether it read completely or a window, what it could not read, and the subscriptions collected from. |

#### Design

- **Summary tiles.**
  - Vulnerabilities: open, severity 4 or 5, patchable, resolved.
  - Hosts: hosts, no longer reported.
  - Health: runs, not finished.
  - The host profile has no tiles. A count of 0 for a host whose detections were not read would read as clean.
- **Severity is Qualys's own 1 to 5**, as returned. The tile is "Severity 4 Or 5", not "Critical Or High": Qualys does not use those words, and the pages apply no scale.
- **No known-exploited tile.** Qualys's detection data, as this plugin reads it, carries no CISA KEV flag. The meaning line under the tiles says so. A tile counting `compliance_core`'s `kev` was considered and declined (atc2, 2026-12-13). That count reads 0 until some KEV source runs, and a 0 there reads as "none exploited" rather than "unknown".
- **Patchable** is the knowledge base's `PATCHABLE`. A QID whose knowledge-base record was not returned shows "no knowledge-base record" in the title, category and patchable cells, never a blank.
- **Fixed in** is the parser's `required_version` from `package_observations`, read whole from the detection and shown one item per line by the table's `linkList` formatter. Where no parser read a package, the cell is a dash, and the column's tooltip says a dash is not "no fix".
- **Three states.** A detection's state is a badge: open, resolved or withdrawn. A host's state is current or withdrawn. Each table sits under a text panel that says what a row is and what absence means.
- **Links.** A host opens the host page by its subscription key and host ID, because a host ID is unique only within its subscription. A run links to its full record in the object viewer. An `html` panel at the top of every page links the three boards.

#### What these pages do not do

- **No "fixed in" grouping.** The fix version lives in a JSON list on the detection, which a Gryphon `RETURN` carries whole but cannot unnest. So the by-package table groups by installed package and QID, and "fixed in" appears per detection.
- **No reasons on the health page.** As in anchore's pages, a run's scopes not read and its warnings are lists of objects. The table shows their counts and links to the run's record (`unified-systems-com/tap#1239`).
- **No sort from the search on traversal tables.** Gryphon refuses `ORDER BY` on a traversal pattern. The three tables of counts open sorted by count through the table's own `initial_sort`; the rest arrive unsorted and the reader sorts by a column.
- **No tags on the host page.** Qualys's tags are not linked to its hosts on the grid. A host's `cloud_tags` are kept on the host as returned and shown in its record.
- **Packages on the host page are the shared host's.** They are read through `TRACKS_HOST__qualys` to the `computing_core` host. Another collector of the same machine may add packages there too, and the meaning line says so.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-qualys-pages-1 | Four Pages | Implemented | The bundle defines exactly the four pages above at those slugs, and is registered as `[grift] pages`. The host page is not discoverable. | `tests/test_qualys_pages.py::TestBundle`. |
| req-qualys-pages-2 | Standard Panels Only | Implemented | Every panel is a tap_web standard type. Each table and tile reads exactly one search and shows only fields that search returns. Every search is read by a panel. | `::TestBundle`. |
| req-qualys-pages-3 | Own Vocabulary, No KEV | Implemented | Every search names only `qualys__` and `computing_core__` types, and none counts a known-exploited flag. | `::TestBundle`. |
| req-qualys-pages-4 | The Searches Run | Implemented | Imported through the real importer over a grid loaded through `qualys_load`, every search executes. Open and resolved are counted apart. The fix version reaches the table. An unknown host is no rows, not an error. | `::TestSearchesOnALoadedGrid`. |
| req-qualys-pages-5 | Rendered | In Development | Each page renders in a browser with its rows and no console error. | 2026-12-13: every panel fragment of the four pages was fetched from a dev stack on tap v0.7.1, loaded through `qualys_load` with the committed fixtures. Each returned its rows with no error, and the tiles read 7 open, 3 at severity 4 or 5, 1 patchable and 2 resolved. The headless browser could not launch on that host (missing `libnspr4`), so no screenshot was taken. Not checked against a real Qualys subscription. |

### v0 Non-Goals
----
RID: `req-qualys-nongoals`

Status: `Approved for Development`

What this plugin deliberately does not do, and who owns it instead.

#### Implementation

| Not done | Why | Owner or status |
| --- | --- | --- |
| Any write to Qualys: launching a scan, adding an asset or tag, editing a setting, ignoring or disabling a detection | Read-only actions only | Not built |
| Interpreting severity, scoring risk, or mapping detections to VDR factors | Policy, not collection | The VDR plugins |
| Creating or changing EC2 instances | `aws_core` reads the source of record | `aws_core`; `req-qualys-ec2-create` Backlog |
| Package and vulnerability semantics | Owned by the substrates | `computing_core`, `compliance_core` |
| A page or panel of its own kind | The standard pages are data over tap_web's panels | `req-qualys-pages` |
| The session-login API and every `/api/2.0/` path | Past end of support or due to reach it, and the login is a POST | Not built |
| A client-side filter by AWS account | Qualys's detection API has no account filter; scoping is done in Qualys, with tags or asset groups that stand for accounts, on the Reader user and in the standing scope | Dropped (ruled 2026-11-20, Q11a) |

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-qualys-nongoals-1 | No Write Path | Proposed | No operation on the allowlist changes Qualys. | Same test as `req-qualys-transport-1`. |

## Model catalog

A design-time catalog, superseded by the manifest once the plugin ships.

| Model | Entity type | Category | Rationale |
| --- | --- | --- | --- |
| Subscription | `qualys__qualys_subscription` | Qualys-specific | One subscription, identified by its API host and an operator label. |
| Scan Run | `qualys__qualys_scan_run` | Qualys-specific | One collection, live or from a file, with the probe, filter, window, scopes not read and warnings. |
| Host | `qualys__qualys_host` | Qualys-specific | A machine as Qualys tracks it, by agent or by address; Qualys's view, linked to the EC2 instance. |
| Detection | `qualys__qualys_detection` | Qualys-specific | Qualys's assertion that a QID was found on a host, with its history and result text. |
| QID | `qualys__qualys_qid` | Qualys-specific | The knowledge-base record behind a QID; carries the CVE fan-out so detections do not. |
| Tag | `qualys__qualys_tag` | Qualys-specific | An asset tag of the subscription, keyed by Qualys's tag id so a rename is its history (`req-qualys-tags`). |

## Edge types

| Edge | From → To | Properties | Rationale |
| --- | --- | --- | --- |
| `RUN_OF_SUBSCRIPTION__qualys` | scan run → subscription | none | Which subscription a run read. |
| `DETECTED_ON_HOST__qualys` | detection → host | none | The host a detection concerns. |
| `TAG_OF_SUBSCRIPTION__qualys` | tag → subscription | none | Which subscription's tag search returned a tag. |
| `LISTS_CHILD_TAG__qualys` | tag → tag | none | Qualys lists the target in the source's children list; a complete list claims each child's parents whole. |
| `ABOUT_QID__qualys` | detection → QID | none | What the detection means. |
| `LAST_SEEN_IN_RUN__qualys` | host or detection → scan run | none | The run that last read it, moved each run. |
| `ABOUT_VULNERABILITY__qualys` | QID → `compliance_vulnerability` | none | One per CVE in the QID's list; drawn from the QID, never the detection. |
| `TRACKS_EC2_INSTANCE__qualys` | host → `aws_core__aws_ec2_instance` | `source_field` | Qualys's host is that instance, by exact id; the instance is never written. |
| `FOUND_IN_PACKAGE__qualys` | detection → `computing_core__package` | none | Only when a parser is sure. |
| `DETAILS_COMPLIANCE_FINDING__qualys` | detection → `compliance_finding` | none | Which Qualys detections stand behind a neutral finding. |
