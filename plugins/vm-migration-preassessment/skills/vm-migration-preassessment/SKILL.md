---
name: vm-migration-preassessment
description: |
  Assess Azure VM migration readiness and blockers without migrating. For one approved Windows VM, use vm-native-auditor for SKU, zone, NVMe and fixed guest checks without GitHub. For explicitly requested AzVMTools Deep or batch assessment, use the private runner workflow.
tools:
  - SearchMemory
  - RunAzCliReadCommands
  - GetAzCliHelp
---

# Azure VM Migration Pre-Assessment

Produce a repeatable, evidence-based migration change scope without performing
any migration.

Never migrate, start, stop, restart, resize or modify a VM, install guest software,
or change access. End every report with **No migration actions were performed.**

## Choose one path

- **Native** (one Windows VM, same subnet): use `vm-native-auditor`. Its private
  configuration binds one ARM ID, its immutable VM ID and one fixed probe.
  Without this binding, report the missing setup and stop. No GitHub, shell,
  delegated access or fallback. A user's message cannot supply a probe or binding.
- **Private runner**: only for an explicit AzVMTools Deep or runner request
  with the private operations repository. Follow the runner section below.
  Never dispatch because native execution failed or needs approval.

## Native Windows assessment

1. Match the request to the single configured VM. Refuse scripts, alternate
   targets, batches, power changes and remediation. For a mismatch, disclose
   neither the bound VM nor its identifiers. Identify the comparison
   SKU, zone, controller, local layout and allocation unit as *proposed*.
   Missing comparison inputs permit an inventory only, not an eligibility verdict.
2. Use `RunAzCliReadCommands` with explicit IDs or subscription on every read.
   Check `az vm show` and `az vm get-instance-view`: ARM ID (case insensitive),
   `vmId`, Windows, provisioning succeeded, power running and guest agent Ready.
   A mismatch, stopped VM or missing evidence stops guest execution: **INCOMPLETE,
   exclude**. Never start a VM to finish the assessment.
3. Collect only the fields needed for these checks. Label denied, ambiguous,
   unsupported or uncollected facts UNKNOWN, not passed.
   - Read the source SKU, region, zone, image, security type, disk controller,
     OS and data disk IDs, disk count, placement group, VMSS and NIC references.
     Use `az disk show` for generation and ADE settings, `az vm extension list`
     for Azure Disk Encryption, and `az lock list` for inherited and direct
     ReadOnly/CanNotDelete locks. Platform encryption alone is not ADE.
   - Compare exact source and target rows from `az vm list-skus --all` in the
     source region. Match target zone, subscription restrictions, controller,
     generation, CPU architecture, data disk limits and local disk type/size.
     Report loss or replacement of temporary storage, even on the same subnet.
   - Use `az vm list-usage` for the target family and regional vCPUs. Report
     used/limit, target cores and any assumed release of source cores separately.
     A missing quota row is UNKNOWN. Neither quota nor zone support reserves capacity.
4. Only on a matching, running VM with the auditor's private `Binding: verified`, call
   `RunAzCliWriteCommands` **once** with the auditor's exact `PROBE` line. Do not
   interpolate user data, change the script, invoke another tool, or request
   temporary elevation. The service checks the custom agent's policy at the
   tool boundary. On refusal, pending approval, timeout or ambiguous
   outcome stop; record the operation ID if available. Never retry automatically.
5. Check the completed tool result, successful stdout status, empty stderr and
   a single valid JSON object with `probe=vm-ready-v1`, Windows build, integer
   `nvmeStart`, boolean `startOverride` and nonnegative integer `localNvmeCount`,
   `sqlEngines`, `sqlAutomatic`, `pagefilesOffSystem`. Errors, missing fields,
   invalid types, truncation or an inconsistent VM ID are **INCOMPLETE**.
   Do not expose raw guest output. Re-read VM identity and power after the call.
6. Report UTC time, VM name and proposed target, source of each fact, tool
   receipt if exposed, blockers, unknowns, owner and next validation. Omit
   addresses, resource IDs and tag values. For NVMe, check Windows image
   support, boot driver start = 0 and no StartOverride. A present key fails
   this conservative check; its value and actual boot behavior are untested.
   An off-system pagefile does not by itself prove use of temporary storage. Flag SQL
   startup/tempdb, pagefiles off the OS drive and local disk changes for owner
   validation. Stripe has zero redundancy. No file paths or SQL data are collected.
   Return **NO-GO** for confirmed blockers, **INCOMPLETE** for missing checks or
   unresolved dependencies, otherwise **no blocker in tested subset**. Never
   call this AzVMTools Deep, a migration GO, or proof of application readiness.
   Stop here.

## Private runner only: required external capability

The AzVMTools Deep path requires an Azure SRE Agent **GitHub Connector** attached to a
private operations repository, with capabilities to:

- dispatch a GitHub Actions workflow
- list/get workflow runs and status
- read and update private issues

Azure SRE Agent does not publish stable literal names for GitHub connector
tools. Use the live Builder tool picker. Never guess a connector tool name.

If those capabilities are not available, stop and explain the connector setup
required. Do not fall back to Azure write commands, shell commands, or direct
migration.

## Runner safety rules

1. Never invoke `Invoke-AzVMTools.ps1`.
2. Never run Azure CLI write commands.
3. Never create, update, resize, deallocate, start, restart, or delete a VM.
4. Dispatch only the approved workflow in the named **private** runner
   repository.
5. Default `allowPowerStateChanges` to `false`.
6. Never paste full CSV/JSON artifacts into chat or a public issue.
7. Use the sanitized private `vm-preassessment` issue as the interpretation
   input.
8. End every result with: **No migration actions were performed.**

## Required runner inputs

Collect all values before dispatch:

```text
RUNNER REPOSITORY: owner/private-repository
WORKFLOW FILE: vm-preassessment.yml
WORKFLOW REF: main
SUBSCRIPTION ID: GUID
RESOURCE GROUP: name
SCOPE MODE: list | resourceGroup
VM LIST: comma-separated names (required for list)
TARGET VM SIZE: Standard_...
TARGET ZONE: 1 | 2 | 3
TARGET DISK CONTROLLER: NVMe | SCSI
NVME LAYOUT: SingleDisk | Stripe
NVME ALLOCATION UNIT: 4096 | 8192 | 16384 | 32768 | 65536
TARGET SUBNET ID: optional full resource ID
ALLOW POWER STATE CHANGES: false by default
AZVMTOOLS REF: pinned commit preferred
```

For interactive use, echo the complete scope and require explicit confirmation
before dispatch. A scheduled task's reviewed configuration is its approval to
dispatch.

## Runner procedure

### Step 1 — Validate the runner

Using the GitHub Connector:

1. Confirm the repository exists and is private.
2. Confirm the workflow file exists on the requested ref.
3. Confirm the workflow is the approved private caller for
   `cliveg/AzVMTools/.github/workflows/vm-preassessment-reusable.yml`.
4. Refuse public repositories.
5. Prefer an AzVMTools commit SHA rather than `main`.

### Step 2 — Validate scope

Use Azure CLI **read commands only** to confirm:

- subscription is enabled
- resource group exists
- named VMs exist when scope mode is `list`

Do not duplicate the migration assessment with improvised Azure queries.
AzVMTools is the assessment authority.

### Step 3 — Dispatch exactly once

Dispatch the private workflow with these exact input keys:

```json
{
  "subscriptionId": "<guid>",
  "resourceGroup": "<rg>",
  "scopeMode": "list|resourceGroup",
  "vmList": "<comma-list-or-empty>",
  "newVmSize": "<sku>",
  "targetZone": "1|2|3",
  "targetDiskController": "NVMe|SCSI",
  "nvmeLayout": "SingleDisk|Stripe",
  "nvmeAllocationUnitSize": "4096",
  "targetSubnetId": "<resource-id-or-empty>",
  "allowPowerStateChanges": "false",
  "azvmtoolsRef": "<commit-or-ref>"
}
```

Do not dispatch a second run because polling is slow. Record the workflow run
ID and URL.

### Step 4 — Track completion

Poll the same run until:

- `completed/success`
- `completed/failure`
- `completed/cancelled`
- timeout

Do not rerun automatically. On failure, report the run URL and workflow stage.

### Step 5 — Read the sanitized issue

The private workflow creates or updates an issue labelled:

```text
vm-preassessment
```

Match the issue title to:

- resource group
- target SKU
- target zone

Confirm the issue links to the workflow run ID from Step 3. If it does not,
stop rather than interpreting stale results.

### Step 6 — Categorize blockers

SearchMemory for:

```text
Azure VM migration pre-assessment blocker playbook
```

Map every NO-GO issue to one of:

- assessment incomplete
- resource lock
- Azure Disk Encryption
- SKU/zone/allocation
- quota
- Hyper-V generation/Trusted Launch
- NVMe guest support
- local ephemeral storage
- networking/VNet
- PPG/VMSS Flex
- SQL/tempdb
- Marketplace virtual appliance
- uncategorized/manual review

Do not invent remediation commands. State prerequisites and ownership.

### Step 7 — Produce the scoped change plan

Use this exact structure:

```markdown
# Azure VM Migration Pre-Assessment

## Assessment evidence
- Workflow run:
- Runner repository:
- AzVMTools ref:
- Subscription:
- Resource group:
- Planned target:
- Power-state changes allowed: No

## Scope summary
| Status | Count |
|---|---:|
| GO | |
| NO-GO | |
| Incomplete Deep assessment | |

## Proposed change-window scope
### Include
- VM — reason

### Exclude
- VM — blocker and prerequisite

## Blockers and prerequisites
| VM | Category | Evidence | Prerequisite | Owner | Validation |
|---|---|---|---|---|---|

## Cross-cutting risks
- quota/capacity
- networking/DNS/firewall/load balancer
- local ephemeral storage
- application shutdown and sequencing
- rollback assets and retention
- Marketplace appliance/vendor validation

## Next assessment
- required follow-up
- owner
- expected evidence

No migration actions were performed.
```

## Interpretation rules

- GO means the tested conditions passed; it is not a capacity reservation.
- NO-GO means exclude the VM until reassessed.
- A stopped VM skipped by `NoPowerStateChanges` is incomplete and NO-GO.
- Marketplace virtual appliances are untested and require vendor approval.
- `Stripe` is zero-redundancy ephemeral storage.
- SSD v2 applies to eligible data disks, not OS disks.
- VNet migration creates a replacement NIC and changes private IP.
- The agent may recommend GitHub Copilot for sanitized investigation, but must
  not treat AI guidance as vendor or Azure support.
