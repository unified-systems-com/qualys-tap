# Qualys TAP

A read-only collector for Qualys VMDR, a plugin for [TAP](https://github.com/unified-systems-com/tap). It reads the host detections Qualys holds, from Cloud Agents and scanner appliances, and the QID knowledge base behind them. It lands them on the grid in Qualys's own shape, linked to the AWS EC2 instances they concern, the packages a parser reads from the result text, and the shared vulnerability records the VDR pages read.

**Read first:** [`specs/spec-qualys-v0.md`](specs/spec-qualys-v0.md), the specification. Every type, edge and rule here comes from it.

## What this plugin owns

| Type | What it is |
| --- | --- |
| `qualys__qualys_subscription` | One Qualys subscription, named by its envelope's `instance_name`, with the hosts it was last reached at |
| `qualys__qualys_scan_run` | One collection, live or from an export archive |
| `qualys__qualys_host` | A machine as Qualys tracks it, linked to its EC2 instance |
| `qualys__qualys_detection` | Qualys's assertion that a QID was found on a host |
| `qualys__qualys_qid` | The knowledge-base record behind a QID, carrying its CVE list |

It also writes `compliance_core`'s neutral finding, one per Qualys host and CVE, and creates a shared vulnerability record a CVE names when the grid holds none. It creates a `computing_core` package with its key fields only when a parser is sure of it and the grid holds none.

## What lives elsewhere

- **EC2 instances** belong to `aws_core`, which collects them from AWS. This plugin links to an instance by exact instance id and never writes one; `aws_core` is optional.
- **Severity, risk and VDR mapping** belong to the VDR plugins. Qualys's values are stored as returned.

## Two ways in

- **Live:** the collector reads a Qualys subscription with a Reader user that has API access only. It sends GET requests only.
- **From a file:** someone with Qualys access runs [`tools/qualys-export/`](tools/qualys-export/), a standalone read-only script, and the archive it produces is loaded onto the grid.

## A detection stays open until Qualys says Fixed, unless you opt in

A detection resolves only when Qualys reports it Fixed. By default, a detection that simply stops appearing never resolves or closes, and neither does its neutral finding. That covers a host purged from Qualys, an ignored or disabled detection Qualys never re-tests, and a QID Qualys stops returning. This is deliberate (`req-qualys-states`), not a collector fault.

Two run-configuration settings let an operator choose otherwise. Each one **withdraws** the detection instead of resolving it: a withdrawn finding is closed and not remediated.

- `absence_retires`: after a fully complete read, the open detections it did not return are withdrawn (`req-qualys-states-10`).
- `ignored_leaves_open_set`: a detection Qualys reports ignored or disabled is withdrawn (`req-qualys-states-11`).
- `retire_on` and `suspend_on`: a host whose cloud provider reports it in one of the listed lifecycle states (`running`, `stopped`, `terminated`, from the table in `tap_plugin/qualys/lifecycle.py`) has its open detections withdrawn. In a retire state the host is withdrawn too. In a suspend state it stays current, and its detections reopen as soon as a run reads it running again, with their first-detected time unchanged (`req-qualys-lifecycle`).

## Standing it up

Develop against a TAP session with this plugin checked out editable:

```bash
scripts/spawn-session.sh <label> --from 'git+https://github.com/unified-systems-com/qualys-tap@<tag>#ci' --dev-plugins qualys
```

The in-package `ci` record (`tap_plugin/qualys/boot/ci.boot.json`) installs exactly the plugins this one depends on: `computing_core`, `compliance_core` and `aws_core`. Run the tests in that stack with `pytest --pyargs tap_plugin.qualys`.

## Upgrading to v0.22.0

v0.22.0 acts on a host's cloud lifecycle (qualys-tap#169, #171; George, Q207 and Q208). It is a breaking change: **every run configuration must declare three new settings before you upgrade** (settings schema version 6). None of them has a default. A configuration that lacks any of them is refused, naming each one.

- `retire_on`: the lifecycle words in which a host is withdrawn with its open detections, for example `["terminated"]`.
- `suspend_on`: the lifecycle words in which a host's open detections leave the open set until it runs again, for example `["stopped"]`. A word may be in one list only, and `unknown` is in neither.
- `provider_nodes`: `minted` tombstones a retired host's EC2 instance and attached interfaces where Qualys created them and still holds them. `none` leaves them.

Declaring `[]`, `[]` and `none` changes nothing about what a run does. EC2 is the only provider in the lifecycle table so far, so any other host reads `unknown` and is never retired or suspended.

- **Consumers.** A suspended or retired finding is `withdrawn` (`suspended_at_source`, `target_retired_at_source`), never remediated. fedramp_20x_vdr closes the exposure and reopens it on a start with a new `opened_at`. Its deadlines count from `first_detected_at`, which a stop and a start do not change. The exposure's person and analyzer records lapse on the reopen (Q201c).

## Upgrading to v0.20.0

v0.20.0 makes re-runs converge on what Qualys holds (qualys-tap#147, #148, #150). It is a breaking change: **every run configuration must declare three new settings before you upgrade.** None of them has a default, and a configuration that lacks any of them is refused when the run starts, naming each missing setting.

- `complete_read_interval_hours`: how many hours may pass before the next run is a complete read rather than a window. An integer of 0 or more; 0 makes every run complete. v0.19 used a fixed 168 (seven days); declare 168 to keep that.
- `absence_retires`: `true` withdraws the open detections a fully complete read did not return, and a host the read did not return withdraws all its open detections. `false` keeps v0.19's behaviour.
- `ignored_leaves_open_set`: `true` withdraws a detection Qualys reports ignored or disabled. It reopens when Qualys reports it un-ignored. `false` keeps v0.19's behaviour.

Declaring `168`, `false` and `false` changes nothing about what a run does.

- **What it needs.** compliance_core 0.9.7 or later, for the `withdrawn` finding status, its `withdrawal_reason` and its `withdrawn_at`. See `pyproject.toml` and the `ci` record.
- **Consumers.** A withdrawn finding is not remediated. Check that every reader of the finding (VDR, RegScale) understands `withdrawn` before setting either option to `true`.
- **Migration.** `0003_withdrawal` adds `withdrawn_in_run` and `withdrawal_reason` to the detection and `complete_read_due` to the subscription. It is additive.
- **Reconcile.** Edge-authority claims retire superseded reference edges only when the run has reconcile authority: the Collector an operator armed (`manage.py arm_reconcile`) and the run configuration's `reconcile_authority`, both on. A run with complete claims and no authority warns `RECONCILE_AUTHORITY_OFF`.

## Upgrading to v0.19.1

v0.19.1 records where each finding was found, for VDR's per-host scoring (the stackarmor_vdr path).

- **What it needs.** compliance_core and aws_core releases that define `FOUND_ON_COMPLIANCE_TARGET__compliance_core` and `REPRESENTS_HOST__aws_core`. See `pyproject.toml` and the `ci` record for the exact floors.
- **Every keyed host becomes a computing_core host.** It no longer depends on the host assets source. Hosts are written with their key fields only, and only where the grid holds none. Host assets still add the software, interfaces and ports.
- **Each finding is found on its host**, through `FOUND_ON_COMPLIANCE_TARGET__compliance_core`. A host Qualys gives no usable key gets no edge, and its findings reach every host that installs the package, as before.
- **With `integrations.aws` on**, each EC2 instance gets `REPRESENTS_HOST__aws_core` to its host. aws_core writes the same edge and retires it.
- No configuration, secret or migration change.

## Upgrading to v0.19.0

v0.19.0 names each subscription by its envelope's `instance_name`, following TAP's instance-identity rules (IR1–IR7, 2026-12-07). Reload; don't rekey.

- **What it needs.**
  - TAP 0.7.1 or later.
  - `computing-core-tap` 0.13.1 or later and `compliance-core-tap` 0.9.3 or later. If `aws_core` is installed, it must be v0.10.5 or later.
- **Move the label into the envelope.** Each envelope gets a required `instance_name`: use the label the configuration's `subscription` held, such as `acme-prod`. Then remove `subscription` from each run configuration.
  - The run configuration is now at schema version 4. A configuration that still carries `subscription` is marked invalid, naming where the label goes, and is left as it is until you edit it.
  - Every envelope that logs in to one subscription uses the same `instance_name`, and the same `api_host` and `gateway_host`. Core refuses a run whose envelope disagrees with another of the same name.
  - `manage.py qualys_load` takes `--instance-name` instead of `--subscription`. Use the envelope's name, so a file load and a live run land on one subscription.
- **The name is the whole key.** The API host is no longer part of any key: it is recorded as where the subscription was last reached. Records written by earlier versions carry the old host-and-label key, so start a new database, or delete this plugin's data, and collect again. Until you do, a run fails with `LEGACY_KEYS` before it reads anything, and `qualys_load` refuses, so nothing is collected twice.
- **A run reached somewhere new resolves nothing by absence.** When the API or gateway host differs from the one the subscription was last reached at, the run writes everything it read, but withdraws nothing, sends no removal, and holds the watermark and standing scope. It warns `IDENTITY_DRIFT` and concludes partial with reason `identity_drift`. The next run compares against the new host, so it is complete again.
- **A changed Qualys id is refused.** The id a run confirms (`gateway_token:<customerUuid>` or `powered_by:<POD_ID>:<SUB_UUID>`) is the install's id, and core now checks it across every configuration naming the instance. An id other than the recorded one ends the run misconfigured (`instance_id_mismatch`), with nothing written. That includes switching between `gateway_token` and `powered_by`. When the change is legitimate, acknowledge it:

  ```bash
  manage.py acknowledge_instance_id qualys_api_credential <instance_name> --id <new id> --as <your username> --reason "<why>"
  ```

  The operator needs `cares.configure`, `grid.read` and `grid.write`.
- `networks` stays in the run configuration.

## Upgrading to the run report

This release reports each run through core's run report, so it needs TAP 0.6.4 or later.

- A run declares one scope, the configured subscription. It ends `complete` when everything switched on was read whole, `partial` when a read stopped short (the detection walk, a detection page, the tag list or the host assets), and `failed` when nothing could be written. Each non-complete outcome records its reason.
- A run that used to finish with warnings because a read stopped short now concludes partial.
- Nothing about configurations, secrets or the grid changes, and no migration runs.

## Upgrading to v0.17.0

Every run configuration's `integrations` declares a new setting, so edit each one before upgrading. A configuration without it is marked invalid when a run starts, naming the setting, and is left as it is until you edit it.

- `aws_network_owner` is `unknown` or `instance_account`. It decides how the AWS integration places the VPCs, subnets, security groups and interfaces it mints.
  - `unknown` writes what earlier versions wrote: those nodes carry their region only.
  - `instance_account` says no VPC, subnet or security group is shared into these accounts through AWS RAM. Each node then carries its instance's `aws.account`, and the VPC, subnet and security group are drawn under the instance's account-region with aws_core's `HOSTS_VPC`, `HOSTS_SUBNET` and `HOSTS_SECURITY_GROUP`. Declare it only when that is true: a shared VPC would be placed under the wrong account.
- With the AWS integration on, an instance's launch template is minted from its `aws:ec2launchtemplate:id` tag. It is linked to the instance once aws_core defines `LAUNCHED_FROM_LAUNCH_TEMPLATE` (aws-core-tap#318).
- A finding whose detections name several packages, such as `kernel`, `kernel-tools` and `kernel-headers`, is now carried by each package rather than by the host, and records the fix when they all name the same version.

## Upgrading to v0.16.0

Every run configuration's `scope` declares two new settings. A configuration without them is refused when the run starts, so edit each one before upgrading.

- `max_days_since_last_vm_scan` is required in every scope. A number of days reads only hosts scanned and processed within that many days. `null` reads hosts of any scan age, as before.
- `exclude_tag_ids` is required with `"by": "tags"`, and refused with any other scope, because Qualys excludes a tag only alongside an include tag. A host with any one of the listed tags is left out. `[]` excludes nothing, as before.
- Both are part of the standing scope. A host they leave out is withdrawn by the next complete read, and its detections are left as they were. Changing either one makes the next read complete, and that read withdraws nothing.
- A configuration declaring `null` and `[]` reads exactly what v0.15.0 read, and the upgrade causes no scope change.
- From v0.16.1 the run configuration is at schema version 2. A configuration saved earlier that already declares both settings migrates unchanged. One that does not is marked invalid, naming the missing setting, and is left as it is until you edit it.
- Before relying on the filters, run the observation command with `--max-days-since-last-vm-scan` or `--exclude-tag-ids`, and check the `scope-filters-accepted` ledger entry.

## Upgrading to v0.14.0

v0.14.0 is a breaking release for TAP 0.6.

- **What it needs.**
  - TAP 0.6.1 or later.
  - `computing-core-tap` 0.12.0 or later and `compliance-core-tap` 0.9.0 or later.
  - If `aws_core` is installed, it must be v0.10.0 or later.
- **Reload, don't upgrade.** The migrations are reset to one `0001_baseline`, the same as TAP 0.6.0 and its dependencies. A database built on 0.13.x is not upgraded. Start a new database and collect again.
- **The secret envelope holds only the login.** It holds `api_host`, `gateway_host`, `username`, `password` and an optional `ca_bundle`.
  - `gateway_host` is new and required. Take it from Qualys's [platform list](https://www.qualys.com/platform-identification/), for example `https://gateway.qg2.apps.qualys.com` beside `https://qualysapi.qg2.apps.qualys.com`.
  - The subscription label and the scope have moved to the run configuration.
  - See [`qualys-example.secret.example.json`](tap_plugin/qualys/schemas/examples/qualys-example.secret.example.json).
- **A run reads one run configuration.** Every setting is required. See [`qualys-example.settings.json`](tap_plugin/qualys/schemas/examples/qualys-example.settings.json). These settings are specific to each tenant:
  - `subscription` is the label that keys the subscription node. Never change it between runs.
  - `scope` holds the Qualys asset-group or tag ids that hold the in-scope hosts.
  - `networks.default` is the network name the subscription's private addresses are on.
  - `integrations.aws` should be on only if this TAP also holds that account's AWS data.
- **`account.source` says how a run confirms which Qualys account it reached.**
  - `gateway_token` logs in once at `gateway_host` (`POST /auth`) and confirms the customer the token names. The login needs SSO off for the Reader user. It is never retried, and the token is never stored or logged.
  - `powered_by` confirms the subscription in the `X-Powered-By` header, which Qualys Support must switch on for the subscription.
  - `none` records that the account was not checked.
  - The account is recorded with its source, so a run whose source names a different account than the configuration's last confirmed run fails as misconfigured. That includes switching between `gateway_token` and `powered_by`. Switching to `none`, or a run whose source yields no account, checks nothing: it records `ACCOUNT_NOT_CHECKED` or `ACCOUNT_UNCONFIRMED` and collects. Turning the check off is a declared edit, never a silent one.
  - If the source yields no account, the run warns `ACCOUNT_UNCONFIRMED` and still collects.
- **VDR needs its own steps, in order.** Nothing starts them after a Qualys run, so schedule or fire them after each Qualys collection. With fedramp_20x_vdr v0.3.0 or later, the order is: the Qualys collection, then `fedramp_20x_vdr:vdr_exposures`, then `fedramp_20x_vdr:vdr_max` and `stackarmor_vdr:stackarmor_eval`, then the RegScale emitter. The `max` evaluations the VDR pages and the emitter read come from `vdr_max`.

## Status

v0 is built without access to a Qualys subscription. Every field mapping comes from Qualys's documentation and is *documented*, not *observed*, until a recorded response or an export archive confirms it.

Licensed under the Apache License 2.0.
