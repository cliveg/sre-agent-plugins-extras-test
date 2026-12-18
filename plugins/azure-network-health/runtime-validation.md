# Azure Network Health runtime validation

## NSP association provisioning flags (0.21.6, 2026-12-18 UTC)

The installed 0.21.5 reader passed terminal profile pages but stopped on
`Invalid reviewed configuration boolean`. An independent read of the populated
association list reproduced the failure with `hasProvisioningIssues: "no"`.
The empty list passed. The direct and native selectors in 0.21.6 then agreed
on all 13 in-memory ARM responses: one perimeter list, two association lists,
two profile lists, two rule lists and six child GETs. The association list
and GET both retained the original string. No provider responses were saved.

Offline tests exercised sealing, verification, replay and rejection of string
flags under the older Boolean-only profile. A separate compatibility check
combined a synthetic 0.21.6 snapshot with Resource Changes and Service Health
capsules produced by 0.21.5. The original events and files remained unchanged.
These checks did not retry an agent checkpoint, query Logs or run an installed
0.21.6 end-to-end capture.

## Terminal NSP pages and workspace reachability (0.21.5, 2026-12-18 UTC)

Two independent, scoped ARM profile-list reads each returned one row and
`nextLink: ""`. Replaying that shape against 0.21.4 reproduced the URL
validation failure. The configuration and native snapshot tests now exercise
terminal pages with children, real pagination and strict invalid-link rejection.
No existing checkpoint was modified or retried.

An agent-identity diagnostic confirmed a successful workspace metadata read
but a Logs summary HTTP 403 with `InsufficientAccessError` and nested
`PrivateLinkValidationFailedError`. This identifies the denial class, not the
specific network setting or any additional RBAC requirement. The 0.21.5 tests
use sanitized fixtures; the diagnostic was not a full live run of this release.

## Fresh workspace identity check (0.21.4, 2026-12-17 UTC)

The public 0.21.3 installation had both network skills but neither Az.Accounts
nor a populated WARA cache. The original test had run WARA first, masking the
dependency. A separate prerequisite-only thread verified the already installed
Python Azure Identity 1.25.3 and Azure Core 1.41.0 path with the configured
user-assigned identity: the subscription metadata call returned HTTP 200,
matching tenant, subscription and Enabled state. No package was installed.
This live check tested the SDK authentication mechanism, not a deployed
0.21.4 assessment or Log Analytics access.

`tests/test_managed_identity_rest.py` exercises the packaged PowerShell policies
with an empty module path and cache, a synthetic identity and mocked Azure HTTP
responses. It covers scoped ARM reads and denials, Resource Graph, workspace
binding and query audience, failure handling and offline evidence verification.
The stored context records SDK versions instead of inventing an Az.Accounts
version. Existing Az.Accounts evidence remains verifiable without the SDK.

## Installed reference-led comprehensive acceptance (2026-10-20 UTC)

Package **0.21.2** is released and installed at
`<implementation-commit>`, automatic updates off, with two
skills. One supported patch-install request succeeded; installation metadata
and all **42** actual canonical files were checked separately: 28 capture and
14 legacy-assessment files. The fresh sources were acquired by the previously
verified 0.21.0 pin `<implementation-commit>` and reused
unchanged through both processing fixes. No completed source was recollected.

The capability substantively adapts Usman's scope/evidence/reporting workflow
and Network Desk's Azure specialist procedures, composing existing core checks.
It covers all six approved areas but remains a **partial configuration
assessment**, not an effective-connectivity, compliance or operational-health
certification. Assessment/bundle **1.0.1** distinguishes collected entities from
other normalized nodes; observation/source/new specialist checks remain 1.0.0.
Published 1.0.0 reviews still verify with their original bytes and statistics.

| Measured result | Value |
|---|---|
| Final review | `6678011f-50e4-434d-b740-767e96c05f21` |
| Private output commit | `<output-commit>` |
| Branch / path | `network-review/6678011f-50e4-434d-b740-767e96c05f21` / `network-health/runs/6678011f-50e4-434d-b740-767e96c05f21/` |
| Original output-main parent | `<output-commit>`, unchanged |
| File count / total bytes | 80 / 10,870,483 |
| Largest member / observation JSON | 4,607,736 bytes; below the unchanged 5 MiB limit |
| Manifest SHA-256 | `740542245be0a0b21ba1dc65dbde70aafcf76785ccf5477ff903fc80cab326e9` |
| Network collection window | `2026-10-20T04:45:56.419207Z` through `2026-10-20T04:46:47.984211Z` |
| PaaS collection window | `2026-10-20T04:46:51.994947Z` through `2026-10-20T04:47:03.303586Z` |
| History query window | `2026-10-17T22:36:27.508871Z` through `2026-10-20T04:47:03.303586Z`; exact original-parent bindings / 24-hour overlaps |
| Network outcomes / selected rows | 34 successful outcomes / 652 rows |
| Normalized entity states | 581 collected, 12 context-only, 68 configuration objects, 52 reference-only; 713 total |
| Selected inventory | 13 VNets, 34 subnets, eight peerings, seven route tables, 16 routes, 34 NSGs / 216 rules, 32 Private Endpoints, 26 private DNS zones / 30 links, three hybrid resources |
| Recorded revisions / network context | 559 revisions: 87 resource changes / zero returned Service Health records / 472 workspace Activity records; 83 matched revisions across 20 network resources |
| Contextual records | 38: 18 architecture observations, ten context validations, eight evidence gaps, one positive observation and one potential risk |
| Impact / next action | One medium potential risk; validate connectivity intent before considering remediation |

Independent operator Git fetch verified every actual blob and adds-only run
membership. Public offline verification and JSON-derived Markdown checks passed
with external calls blocked and zero attempted calls. A separate checker
resolved **1,409** catalog references (including repeated catalog views) and
**1,217** local Markdown links. All **75** embedded source/component files are
byte-identical to the initial published review. Findings, coverage, technical
lineage, evidence catalogs and every normalized fact are unchanged; the new run
identity and explicitly versioned statistics distinguish the correction.

Direct ARM corroboration used the operator's already authenticated user context
in the same approved tenant/subscription, not identity substitution for the
collector. Two VNet GETs independently confirmed the overlap observation and
their configured peering context. An NSG list independently matched all 34
NSGs, 204 default / 12 custom rules and the selected custom-rule fields.
These later reads have their own collection times and do not validate every
indexed observation or demonstrate actual traffic.

All **456** local cases completed: **455 pass / one existing Windows skip**.
The plugin validator and documented generic extras dry run passed. Hosted
implementation CI [39377561127](https://github.com/cliveg/sre-agent-plugins-extras/actions/runs/39377561127)
succeeded. Pylance requests timed out; editor type-check success is not claimed.
Python syntax/import, actual runtime and public-seam tests provided validation.

The full SRE thread contains 30 terminal executions, 14 file reads and nine
completed prompt-only `evidence-checklist` Stop hooks. Reviewed action surfaces
show no memory-writer or unapproved workload-mutation action. Terminal readers
performed approved Azure collection; zero direct Azure-CLI tool entries is not
zero collection. Both final processing and independent offline verification
recorded zero external attempts. The original connected/WARA file baseline,
HEAD/status and output main were preserved. Runtime prerequisite restoration,
package installation and owned Git/report files are real approved environment
writes. This is not an OS sandbox or backend-wide memory/version audit; indexed
knowledge metadata and synthesized-memory file versions were not independently
compared in this final follow-up.

The initial review `a2f345ca-b31d-44a6-9c73-08fd665ff539` at
`<output-commit>`, original plaintext inputs and all
failed-driver traces remain unchanged. Missing effective rules/routes,
listeners, traffic, BGP/learned routes, rule usage and owner intent remain
explicit gaps. No firewall or existing flow-log/Connection Monitor resource was
returned in the scoped index; that is not proof of global absence or health.
Positive NSP/AMPLS qualification and scheduling remain gated/unconfigured.

## Reference-led comprehensive report candidate (approved 2026-10-19)

The owner selected fresh read-only evidence in the existing lab, all six
networking areas and end-to-end private release/install/report publication.
History refresh uses the existing approved sources/workspace and 24-hour
overlaps through the new snapshot end. No external references, role grants,
workload/logging changes, active tests, memory edits or schedules are authorized.
Public collector, assessment build/verify and publisher seams were confirmed.

The reference-led workflow adapts
Usman's actual workflow/report specification and Network Desk specialist
procedures, composes the existing normalizer/checks and retains old artifacts.
Source/observation 1.0.0 and assessment/bundle 1.0.1 are separate contracts; the legacy core
projection and original source catalog/version are identified explicitly.
NSG rules and public-IP references never certify reachability; coarse hybrid
and configured telemetry states do not become outage/health findings.

Readiness showed Python 3.12.3, jsonschema, PowerShell and Azure CLI available;
JMESPath and Az.Accounts were actually unavailable after a full existing-module
probe, not merely inferred from one missing default path. After explicit owner
approval, only WARA-pinned Az.Accounts **3.0.4** and JMESPath **1.1.0** were
restored into private runtime caches. Actual terminal results exited 0:
Az.Accounts package SHA-256
`7a6fc2202466d7fce424e4a15361c3d06863581a9abaed58e97eb045b1daca8a`;
JMESPath imported from `/root/.cache/azure-network-health/python/jmespath-1.1.0`.
These are real dependency writes, not zero-environment-write validation.
No authentication/Azure operation or global Python/CLI-extension installation
was performed by those prerequisite commands.

Current local regression: **456 cases, 455 pass/one existing Windows skip**.
Historical compact timeline, comparison and published restriction bundle still
verify with network/process access blocked. Candidate source/collector/report/
publisher, partial-source, safe retry/budget, self-contained composition,
contextual NSG/ingress, bounded diagram and JSON-only deterministic-render tests
pass. At the initial local gate, actual fresh Azure observations, installed
canonical bytes, report results, committed read-back and side-effect audit were
pending; the installed acceptance above completes that delivery gate.

Installed 0.21.0 collection subsequently verified all 42 canonical files and
sealed 34 successful network collection outcomes / 652 selected rows, the PaaS
snapshot and refreshed history (87 resource-change records, no returned Service
Health records and 472 workspace Activity records). An initial private-driver
path assumption stopped after capture; its reviewed plaintext recovery used
actual CLI receipt paths and reused both completed captures without recollection.
All prior receipts and failed execution evidence remain unchanged.

Offline assembly then correctly rejected the 5,480,343-byte observation view
under the existing 5,242,880-byte member limit. A read-only sizing replay
reproduced that exception; assessment JSON was 1,950,527 bytes. Patch 0.21.1 uses
lossless deterministic compact JSON only for the new observation profile and
its assessment hash. The public build/verify regression reproduces the original
failure with 500 synthetic NSG rules, then verifies every priority assertion,
source byte and deterministic report under the unchanged limit. No value,
source, finding or budget is removed or relaxed. Completed history, restriction
and timeline components are retained for processing-only acceptance.

Installed 0.21.1 processing and guarded publication succeeded from those
unchanged inputs: 80 files / 10,870,452 bytes, with a 4,607,736-byte observation
view and no processing external attempts or recollection. Independent Git
read-back verified all actual blob bytes, adds-only run membership and unchanged
output main. It also caught a metadata defect: 713 normalized entities included
581 `collected`, 12 `contextOnly`, 68 `configurationObject` and 52 `referenceOnly`
nodes, but the total had been labelled `collectedEntities`. Patch 0.21.2
separates the two counts. The public configuration-diagram fixture contains six
collected entities plus one context and one reference-only entity; the original
statistic incorrectly reports eight collected entities.
The initial report and its receipts are preserved; corrected acceptance uses a
new review identity and reuses the same captures/components.
Explicit assessment/bundle 1.0.1 dispatch preserves verification of published
1.0.0 reports with their original statistics. A compressed, entirely synthetic
golden bundle generated through the committed 0.21.1 public API exercises that
compatibility seam; no customer evidence is included in the test fixture.

## Installed offline restriction acceptance (2026-10-19 UTC)

Package **0.20.0** is released and installed at
`<implementation-commit>`, automatic updates off, with the same
two skills. One supported direct-install request succeeded; installation metadata
and actual runtime files were checked separately. All **35** canonical Git files
match: **22** evidence-capture files and **13** legacy-assessment files. The
legacy runtime/schema remains 0.13.0; source selection/formats, old timelines/
comparisons and restriction profile/check version 1.0.0 are unchanged.

Canonical fingerprints use Git blob bytes, not Windows checkout bytes. The
restriction processor differs between those copies only by CRLF/LF, with
identical parsed AST. Canonical fingerprint JSON SHA-256:
`c2cccbcd49f28318b35ebe9925348308c02fb4c5978e0b414dd534458defecaa`.
No package/dependency restoration or user-host runtime prerequisite was added.

| Measured installed result | Value |
|---|---|
| Assessment run | `bd3aee92-ab7f-4732-97f5-d3497addd0f2` |
| Retained source | `5f88092b-fd51-4e79-b168-c8f3c6c2b237`, original commit `<output-commit>` |
| Source manifest SHA-256 | `3ac85cde6e5d93d3f1dd67a00d29f2e388063d3e33e43beeeb77487fc088a2e5` |
| Original collection window | `2026-10-18T22:36:08.630000Z` through `2026-10-18T22:36:27.508871Z` |
| Resources / independent service paths | 36 / 50 |
| Local settings | 17 PUBLIC_DISABLED / 31 UNRESTRICTED / two UNKNOWN |
| Overall technical criterion | Three RESTRICTED / 47 UNKNOWN |
| Files / total / largest member / manifest | 50 / 735,161 / 264,073 / 11,088 bytes |
| Private output commit | `<output-commit>` |
| Branch | `network-restriction/bd3aee92-ab7f-4732-97f5-d3497addd0f2` |
| Published manifest SHA-256 | `0ff57a126f6bd39e935e96b9bfdbe60c3cfd5cac2f4b3b9f26f89f79daac1b10` |
| Assessment JSON SHA-256 | `5288b1b74dc78a4e777080194a1f277ce8d944bbb413958da1ac84103a9246f3` |

The existing skill's explicit offline branch and installed `--restriction`
publisher were exercised in the approved workspace. Processing ran with sockets,
URL opening and subprocess calls blocked; zero external attempts occurred.
Git restoration/publication was a separately authorized stage using the existing
connected repository, not Azure workload collection or a user-host tool flow.
The processor reused the source window rather than presenting it as current state.

Independent operator fetch checked all **50** actual Git blobs, adds-only run
path scope and the unchanged output-main parent. All **49** non-manifest files
match original local acceptance byte-for-byte; only actual processing time
differs in the manifest. A separate checker derived expected results from the
original GET facts rather than calling the classifier: all **50** cells,
**108** catalog references, **72** configuration observations and **95** local
Markdown links pass. All **45** original source files and original time/omission/
coverage metadata are unchanged. A fresh-process rebuild reproduces the same
non-manifest bytes. The runtime also hashed **72** existing connected/WARA
worktree files before/after and preserved their bytes, HEAD and status. Git
metadata changes are limited to approved private-input/publication/tracking
refs and FETCH_HEAD; an origin/main tracking refresh is not an output-main write.

The frozen 1.0.0 pilot renderer retains its original "unreleased companion
contract" banner. Package 0.20.0 installation and this private publication are
verified; that prototype wording is not an installation/publication failure.
It was not silently edited after acceptance. A wording/renderer revision needs
explicit versioning and a new run while keeping this published version verifiable.

### Controlled execution recovery and side-effect audit

The first preflight failed safely before source restoration, processing or Git:
the SRE Agent transcribed one expected byte count incorrectly (`checks.json`
5571 became 35187). Independent comparison confirmed the script itself was
unchanged and that this was the sole argument difference, not evidence of an
installed-file defect. The original failed directory/trace remain untouched.

A new acceptance ID used a frozen private Git input and a short hash-bound
command instead of asking the model to copy a large payload. Input commit:
`<output-commit>`; input-blob SHA-256:
`11130f280dbb4b6fab47e9e8bae0f7dbb66aaa39fab90d12287e889a45f1d399`.
The actual successful command matched every approved token and SHA-256
`17c91e768b2076795a5673341f500077d921453838f50631adfd055a7630cab3`,
exited 0 and was not truncated. Its installed acceptance receipt SHA-256 is
`80c89351696967d8f42c26bb6238d9802b9f3e799275f27cf68828e34ee7db84`.
No fingerprint check was weakened and no actual evidence/default was substituted.
Request nonce `3a9ee61a-b792-497b-8a4f-98f0af082610` and acceptance-workspace
ID `1a38d25f-18b2-47e0-9feb-f514cafc6d9a` are intentionally distinct and were
matched to the prepared request. Neither replaces assessment run `bd3aee92`.

Read-only audit of thread `<thread-id>` shows two terminal
attempts and three executions of the existing prompt-only Stop
`evidence-checklist` hook, all Allowed. The hook definition was inspected and left
unchanged. No memory-writer, file-writer tool, Azure-query or other action surface
was observed outside the approved terminal procedures. Indexed knowledge lists
the same ten documents before/after. That index is not synthesized-memory-file
version history: no global claim that automatic backend memory is disabled or
all memory-file bytes are independently unchanged is made. Processor counters
alone were not used as a whole-agent side-effect certificate.

Local regression: **439 cases, 438 pass/one existing Windows skip**. Nineteen
focused publisher/restriction cases, five-plugin validation, generic extras dry
run and prior artifact verification pass. Implementation
[CI run 39282522582](https://github.com/cliveg/sre-agent-plugins-extras/actions/runs/39282522582)
succeeded for the installed source pin. Pylance indexing of the isolated worktree
remained unavailable; editor type-diagnostic validation is not claimed.

### Separate targeted follow-up and open gates

After acceptance, three explicitly scoped read-only MCP operations were
performed separately from processing: two registry-group listings confirmed
both missing-firewall ACR targets remain **Basic**, and an approved-subscription
Resource Graph NSP/AMPLS-root query succeeded with zero rows, not truncated.
The official ACR IP-rule documentation requires Premium. This is feature
applicability context, not an assumed default Allow or a completed new rule.
The indexed empty result is not direct per-resource association evidence or
global/cross-subscription absence.

Those MCP responses expose neither collection timestamps nor principal IDs;
their private receipt records client receipt time and that identity limitation,
not the historical SRE managed identity. No fresh observations were merged into
the October 18 capsule or frozen assessment. No workload resource, permission, logging or
fixture changes occurred. Positive NSP/AMPLS service/path qualification remains
blocked on representative evidence. Any future SKU-aware/alternative-control
rule needs explicit versioning while preserving the published 1.0.0 run.

No schedule was created: cadence/timezone and retained-only versus fresh-source
operation have not been specified. The private
accepted bundle (private output repository)
is persistent; private validation inputs/receipts are distinct from its immutable
four-file/source contract.

## Offline restriction companion acceptance (2026-10-19 UTC; unreleased)

This is **local offline validation**, not released/installed SRE Agent
acceptance. The owner approved retained-data processing only. No new Azure
collection, authentication, remote agent chat, memory write, dependency
installation/restoration, release/install, commit, push or publication occurred.
The installed package remains **0.19.0** at the pin below; the historical
assessment runtime/schemas remain **0.13.0**.

The development `network_restriction.py` creates separate **1.0.0** companion
observation/assessment profiles and two deterministic Markdown views under
`runs/<id>/`. They are explicitly not legacy assessment/Observed Network Model
inputs. The shared bundle helper adds exact four-file membership for this
processor only; existing timeline/comparison bytes and versions are unchanged.

| Measured local result | Value |
|---|---|
| Run identity | `bd3aee92-ab7f-4732-97f5-d3497addd0f2` |
| Original source capsule | `5f88092b-fd51-4e79-b168-c8f3c6c2b237` |
| Source commit from prior verified read-back | `<output-commit>`; not fetched again |
| Source manifest SHA-256 | `3ac85cde6e5d93d3f1dd67a00d29f2e388063d3e33e43beeeb77487fc088a2e5` |
| Original collection window | `2026-10-18T22:36:08.630000Z` through `2026-10-18T22:36:27.508871Z` |
| Resources / service paths / source configuration observations | 36 / 50 / 72 |
| Families | Storage 12, Key Vault 5, ACR 5, Log Analytics 14 |
| Local service settings | 17 public-disabled; 31 unrestricted; two UNKNOWN |
| Overall technical criterion | Three RESTRICTED; 47 UNKNOWN |
| Files / total / largest member / manifest | 50 / 735,161 / 264,073 / 11,088 bytes |
| Manifest SHA-256 | `fe4a68054b0753495795271debeac7240981725dc24104ca1688be7b214c15a7` |
| Assessment JSON SHA-256 | `5288b1b74dc78a4e777080194a1f277ce8d944bbb413958da1ac84103a9246f3` |

Three ACR resources have explicit public-disabled settings and no contradictory
retained association, satisfying this pinned technical configuration criterion.
This is not private-only, anonymous-access, reachability, authorization or
owner-allowlist certification. The other two ACR resources have public-enabled
settings without returned firewall structures: UNKNOWN, not implicit Allow.
Nine Storage resources and all five Key Vault resources are locally
public-disabled. Three Storage resources have explicit Enabled/default-Allow;
all 14 Log Analytics workspaces have both public ingestion and query Enabled.
Those 31 locally unrestricted paths are not automatically final unrestricted
verdicts: unqualified NSP precedence and, for Monitor, AMPLS/path applicability
keep the overall result UNKNOWN.

Positive NSP/AMPLS qualification remains gated. Empty visible roots do not prove
global/cross-subscription absence. Synthetic Learning/Transition/Enforced/future
modes, PrivateOnly AMPLS and approved private-endpoint references never earn a
bare-presence pass; contradictory ACR associations remain UNKNOWN. Exact bounded
address unions use pinned IANA facts, preserve global exceptions/indeterminate
space, and reject false restrictions based only on private/reserved holes.
Unsupported IPv6, malformed or omitted selectors and missing/null/denied
evidence remain explicit; no size threshold, severity heuristic or cause is
invented. The actual snapshot did not exercise a public-enabled/Deny
address-union branch; those cases are synthetic tests, not live acceptance.

A separate retained-data checker, without invoking the classifier for expected
verdicts, checked all **50** results against original direct GET fields,
resolved all **108** evidence-catalog references and **95** local Markdown links,
and checked the exact original times, omissions, scope and hashes. All **45**
embedded source files are unchanged. Two retained rule-address values are not
printed in either report; resource IDs and source references remain private.
Thirteen pinned documentation links were checked by membership, not fetched.
A fresh-process rebuild reproduced all **49** non-manifest files; the manifest
differs only in actual processing time. All original byte limits hold.

Fifteen focused cases pass. The full network-health regression is **437 cases:
436 pass, one existing Windows skip**. Five-plugin validation and the generic
extras `--dry-run --with-skill` against a dummy endpoint pass, without
authentication/deployment. The prior 139-file compact timeline and 85-file
comparison still verify with network/process calls blocked. Python AST/import
validation passes; Pylance could not index this isolated worktree file, so editor
type-diagnostic validation is not claimed. No remote CI/release was triggered.

The run and independent acceptance receipt remain in private local session
storage; neither has been published to the output repository. This preserves
the owner's offline-first boundary and leaves the remote memory topic untouched.

## Installed compact timeline acceptance (2026-10-19 UTC)

Package **0.19.0** is released and installed at
`<implementation-commit>`, automatic updates off, with the
same two skills. All **21** installed supporting-file sizes/hashes match canonical
Git. Fingerprint JSON SHA-256:
`a1c457d918f5668870d20c8e4933595f5de5081d7abcd01cefe8866dffabe46c`.
No collection profile, source format, older view or budget was changed.

The owner-selected compact format processed all ten pinned inputs: both
configuration snapshots, all earlier history inputs and the three refreshed
sources through the newer snapshot's fixed end,
`2026-10-18T22:36:27.508871Z`. Compact processing itself made no Azure reads,
authentication, PowerShell/Azure CLI calls or dependency changes.

| Measured accepted result | Value |
|---|---|
| Timeline / storage | `88352d57-3587-40e5-bce3-f4a37ac5f568`, compact 1.1.0 |
| Input event witnesses / source identities / revisions | 3,747 / 3,373 / 3,418 |
| Configuration observations / configuration IDs | 128 / 36 |
| Resource contexts / correlation groups / unbound references | 394 / 850 / 26 |
| Parent bindings / source-member registry entries | Five / 102 |
| Source files / JSON-Markdown page pairs / total files | 112 unchanged / 12 / 139 |
| Total / largest member / manifest / root index | 15,034,995 / 1,784,824 / 29,099 / 209,350 bytes |
| Private output commit | `<output-commit>` |
| Branch | `network-timeline/88352d57-3587-40e5-bce3-f4a37ac5f568` |
| Manifest SHA-256 | `91f46dd25e5fbcba7ff45f5d22505a4a9958811bc93ce02299f86ef862752bd9` |
| Root index SHA-256 | `9746334e40c082501f4fd887f3e484944da7f311e648444e3282f8e956cee905` |
| Root Markdown SHA-256 | `0941730e909e3f08a4056b2fd19cdcfefe726a90a6f32d005191c1dea21fa1c9` |

All stored members, root, manifest and sources remain inside the original
5 MiB/member, 64 KiB/manifest and 20 MiB/total limits. The 13,992,672-byte
normalized logical view is reconstructed in process, not persisted as an
oversized member. Its complete SHA-256 equals the full legacy projection:
`3bafb6dbdf16237a9d8acf8abbf461e90e510ffe8a299cfe4fefb60a9457ecb9`.
No source, payload, omission, timestamp or witness was discarded to fit.

Installed guarded build/verify/read, publication, committed-object verify/read
and reversed-input rebuild exited 0 with zero external attempts in the offline
operations. All 138 non-manifest files reproduced byte-identically; the rebuilt
manifest differs only by its actual processing time. Existing timeline 1.0.0
(100 files) and comparison 1.0.0 (85 files) still match their original Git bytes
and verify. No earlier artifact was rebuilt over its identity.

Independent operator read-back checked all 139 Git blobs and adds-only path
scope. A separate validator traversed every actual compact page and all 102
registry entries, resolved all **3,747 event witnesses and 128 configuration
witnesses**, compared payload digests/omissions/original times/index memberships
with the complete logical view, and resolved **3,933 links across all 13 Markdown
files**. Receipt SHA-256:
`1af7afe07875b1d096ef452c29dd42fb3bc64edf1c7e00bbecf1719f976ae265`.
Installed acceptance SHA-256:
`d44360bb9662a5d9f6c822c6fffb625ac7d4edd257458dd865bab4cf70b74862`.

Refreshed context now matches all eight newly observed configuration IDs, not
only the one matched by the older history. It contains 104 source-scoped
revisions: 74 workspace entries and 30 Resource Graph records, including eight
recorded Create and 22 Update classifications. Recorded actor types on the
change records are User 18 and Application 12; these are not distinct-person
counts, initiating-human proof, customer impact or causal findings.

The fixed window was queried through the newer snapshot, not through current
processing time and not as proof every late event arrived. Source-specific
retention, permissions, omitted values, unavailable attribution and unbound
health contexts remain explicit. The old failed `81238627` source stayed
UNKNOWN with unchanged manifest/checkpoint hashes; it was not repaired or used
as a successful parent. Existing main/WARA/tag-governance trees and prior refs
were preserved; only the expected new publication/tracking refs and FETCH_HEAD
changed. Temporary helpers were hashed/removed; evidence was retained.

### Memory side effect and read-only follow-up

After data acceptance, the SRE Agent wrote a synthesized workflow topic and
edited a memory note to add its link. It reported overwriting an existing file
without reading it, but read-only management audit records identify the operation
as `create`; they provide no prior topic body. A genuine pre-edit index-note
snapshot is available. No earlier topic version was found in the six relevant
threads inspected, and prior existence/content loss is **not independently
established**. Absence from Git or the separate indexed knowledge base is not
proof that platform backups cannot exist.

The exposed read-only commands and inspected Microsoft memory documentation did
not provide a topic-file version rollback route. No new agent chat, memory
restore or reconstruction was performed during that investigation. The owner
explicitly selected leaving memory untouched and finalizing repository/session
acceptance documentation only. Source/evidence/repository bytes remain verified.
The earlier overwritten native read-back helper receipt is a separate known
audit limitation, not a source payload alteration.

All five plugins, generic deployer dry run, release CI and the 422-case local
regression passed (421 passes, one existing Windows symlink skip).

## Compact timeline 0.19.0 candidate validation

The owner explicitly chose compact paged storage after the refreshed ten-input
corpus exceeded both legacy view/total bounds. The public legacy builder
measured 13,992,672 JSON bytes and 23,196,441 source-plus-view bytes before
manifest, then failed without trimming, sharding or raising limits.

The new **opt-in** storage/processor 1.1.0 retains all selected source files and
uses source-backed payload/witness indexes with bounded JSON/Markdown pages.
Default inline timeline 1.0.0 and comparison 1.0.0 views remain byte-compatible.
The public normalized `read` interface returns complete logical 1.0.0 data from
either verified storage version; it never treats one index/page as the whole
timeline. No new acquisition, selected fields or Azure reads are introduced by
this storage change.

The real ten-capsule candidate fits unchanged bounds:

| Measured candidate | Value |
|---|---|
| Input event rows / configuration observations | 3,747 / 128 |
| Source-scoped identities / payload revisions | 3,373 / 3,418 |
| Resource contexts / recorded correlation groups / unbound references | 394 / 850 / 26 |
| Original source files | 112, all retained |
| Complete bundle files | 139 |
| Root index | 209,350 bytes |
| Largest member | 1,784,824 bytes, below 5 MiB |
| Manifest | 29,099 bytes, below 64 KiB |
| Total | 15,034,995 bytes, below 20 MiB |
| Event page counts | 500, 500, 500, 500, 500, 500, 418 |

The compact reader's canonical hash equals the **entire** legacy logical JSON
projection at the same identity, including every payload, witness, original
time, gap, revision and index. A second legacy build was used only as a bounded
diagnostic to compute that hash; the oversized view was not persisted as a
bundle member or published. Existing actually published timeline/comparison
artifacts still verify unchanged.

Five added compact tests cover 500/501/1,001 entry boundaries, actual byte-driven
subdivision with 320 large opaque IDs, complete legacy-equivalent reading,
source-pointer/payload binding, rehashed false witnesses/missing pages/unknown
versions, denied/empty/unknown-time states, offline public commands and
input-order deterministic parts. Real local Git publication verifies all compact
members alongside all old formats and preserves original work/main.
Full regression: **422 cases, 421 passed and one existing Windows symlink skip**.
Five-plugin validation and generic deployer dry run pass.

### Refreshed source acceptance preceding compact processing

The surgical 0.18.1 `strcmp` correction is now live-validated: new workspace
capsule `4179614a-be17-4d76-9c09-70e5c81b2ca3` completed six HTTP 200 pages
(500 each for pages 1-5, then 194), retaining 2,694 rows/copies. Categories are
2,635 Administrative, 58 ResourceHealth and one ServiceHealth. The independent
source RowKey/copy digest matches every row:
`5b94f47bccd369528c18704f8db31a0356cd25f6b69657cde16d55d52e337de1`.
It is privately published at `<output-commit>`.
The old failed `81238627` artifact/checkpoint stayed UNKNOWN and byte-identical;
it was neither rewritten nor resumed. The first patch installer returned 504;
metadata/actual old-byte/lock checks preceded one controlled installer retry
which succeeded. No manual runtime replacement was used.

Native refresh capsules are resource changes `27074ef3` (577 records/two pages)
at `<output-commit>`, and Service Health `84712a16`
(one Active HealthAdvisory) at `<output-commit>`.
A separate same-runtime existing-MI metadata query matched all 577 IDs/tuples;
this is not external operator access proof. Service Health's metadata matched an
independent operator ARM read. Fixed end was the newer snapshot's exact collection
end, `2026-10-18T22:36:27.508871Z`; no source watermark means all late data arrived.

Identity counts are not revision counts: workspace has 2,649 source IDs and
2,694 revisions. Relative to its 159-ID parent there are 2,490 new identities
and 2,535 new retained revisions. The earlier helper's `newIdentity=2535` label
was corrected in a separate receipt; its original remains unchanged.
A prior native read-back helper's false-mismatch file was overwritten by its
correction, so its original bytes are an explicit audit limitation, not
reconstructed or claimed preserved. Actual source Git bytes were independently
verified. Source/capsule/hash/row/request limits and no-resource-write boundaries
remained unchanged.

Offline candidate context now matches all eight newly observed configuration
IDs: 74 workspace revisions and 30 Resource Graph records, including eight
recorded Create classifications and 22 Update classifications. Recorded actor
types on those change records are User 18 and Application 12; they do not identify
the human initiating automation. Exact source ID context is not proof of customer
impact, policy compliance or causation.

At this candidate-validation point installed compact acceptance was pending.
The actual 0.19.0 pin, committed byte read-back and fresh runtime rebuild are now
recorded above, including the independent memory-side-effect follow-up.

## Workspace keyset correction 0.18.1

The approved three-source refresh used fixed end
`2026-10-18T22:36:27.508871Z`. Resource Graph completed 577 records on two pages
and the Service Health feed completed one HealthAdvisory; both were independently
verified and published. Workspace preflight observed 2,694 relevant rows, but
the first actual second-page request failed HTTP 400 after 500 retained rows.
That source remained UNKNOWN with no watermark and was not published or retried.
Its failed sealed artifact/checkpoint remain unchanged.

The failure was reproduced directly through Azure Monitor, then minimized to:
`print RowKey = '1' | where RowKey > '0' | count`. It returns HTTP 400,
`SEM0064`, because Kusto does not permit that string relational comparison.
Changing only the predicate to `strcmp(RowKey, '0') > 0` returns HTTP 200/count 1.
This rules out cursor timestamp precision and the SRE transport as the cause.

Patch 0.18.1 corrects both Python and PowerShell query producers. Reviewed KQL
templates/projections, the workspace contract hash, source/cursor formats,
seven-digit timestamps and all row/request/byte budgets are unchanged.
The public generated-query regression failed for three hash-boundary inputs
before the fix and passes afterward. The actual PowerShell query function was
also exercised offline without running its authentication/HTTP bootstrap.
All 15 targeted workspace cases pass; full regression is **417 cases, 416 passed
and one existing Windows symlink skip**. The five-plugin validator and generic
Bash deployment dry run pass.

A known retained HTTP failure is not an uncertain request. The old failed
capsule is immutable; completed resume cannot turn it into a successful source.
After release/install, the same approved window uses one explicit new capture
identity with the last successful parent, not `--retry-unconfirmed`, checkpoint
editing or a silent watermark advance. Actual live multi-page acceptance is
still pending at this candidate-validation point.

## Installed configuration comparison acceptance (2026-10-18 UTC)

Package **0.18.0** is released and installed at
`<implementation-commit>`, automatic updates off, the same two
skills. All **21** installed files match canonical Git; the exact fingerprint
JSON SHA-256 is
`3991fbb5116381a83c83ebc1d682ac85a3ffe496d75794d638ff5bb1e50469a4`.
Source 0.3.0 snapshots, the capture profile, timeline 1.0.0 views and the
assessment's original contracts remain unchanged.

The installed offline comparison used original capsule
`88e9b2ad-6710-48d7-8c94-ecfce08f6091` and the separately approved second
snapshot `5f88092b-fd51-4e79-b168-c8f3c6c2b237`. Both matched every pinned Git
member, original manifest and original replay hash. The actual second capture
required the explicitly approved Az.Accounts cache restore described below;
the comparison itself performed no Azure reads or authentication.

| Measured result | Value |
|---|---|
| Comparison | `48824180-c555-4ce4-9b97-ffd660fa5e1a`, bundle/processor/rules 1.0.0 |
| Input observations | 128: 56 before, 72 after |
| Resource contexts | 36 |
| Comparable direct-GET resource pairs | 28 |
| Retained settings / metadata differences | **0 / 0** |
| Newly observed resources without before GETs | Eight, UNKNOWN for before/after comparison; not confirmed creations |
| Not observed later | Zero |
| Evidence gaps | 19: eight missing comparable before GETs, eleven arrays containing omitted unreviewed fields |
| Self-contained output | 85 files: 82 unchanged source files plus JSON/Markdown/manifest |
| Private output commit | `<output-commit>` |
| Output branch | `network-comparison/48824180-c555-4ce4-9b97-ffd660fa5e1a` |
| Manifest SHA-256 | `0f27966888e67a1f81c0dc2afbfe0a5fa521aaa1506ecd494b9232a6d76396ce` |
| JSON SHA-256 | `5b924d4fea4d4da8ecb210ec09630cd2fe4a02e1a6a160ca38af2d3aea3b3e93` |
| Markdown SHA-256 | `01d20ed2fdff22c56b24b2a2716c09e69500080285825ec7e802329fec49bad4` |

Installed public build/verify, previous-timeline verify, guarded publication,
fresh committed-object verification and deterministic rebuild all exited 0.
External network/process-start failure guards recorded zero attempts for the
offline build/verify/rebuild operations. A new manifest retained a different
actual processing time; its JSON/Markdown views stayed byte-identical.

Independent raw source GET payload sets, without using comparison normalization,
confirmed all 28 common resource IDs have identical reviewed configurations.
Eight additional IDs are visible only in the later snapshot, with no missing
prior IDs or conflicting GET payloads. An independent operator materialized all
85 exact committed Git blobs, checked adds-only scope, reverified the bundle and
matched the cross-runtime JSON/Markdown hashes. All 128 original observation
references and 66 Markdown evidence links resolve inside the bundle. The
independent persisted receipt SHA-256 is
`513e41a03ecf9639b4f5aae740e553ac25d52851fac6fb0963121ddb537f10a9`.
The installed acceptance receipt SHA-256 is
`1e7392735409c94dc46907e2e5c350fc2b1587bd7b5222b28029fe183e4eddcd`.

The earlier published timeline's 55 files still match Git and verify under the
shared packaging module, without rebuilding or overwriting that artifact.
Current output main, prior source/timeline refs, WARA and the connected worktree
were preserved. Only the approved new local/remote comparison branch was added.
Available setup/stop/incorrect-harness receipts were preserved with separate
corrections, including the authoritative 36-GET/seven-list second-snapshot count.
Named temporary operator helpers were removed after recording their hashes;
evidence, sources, cache, baselines and receipts were retained.

This validates a **real zero-difference result**, not live nonempty changed-value
classification. Synthetic cases verify changed settings, metadata, unknowns and
normalization. Equal reviewed values do not certify omitted-field equality,
unchanged whole resources, absence of intermediate changes or policy compliance.
The newly observed resources are not asserted created. No desired-state,
security, slippage, impact or causal assessment was performed.

The owner-approved Az.Accounts restore was a real workspace dependency write;
it is not described as zero environment writes. No Azure resources, permissions,
logging, diagnostics, exports, retention or schedules were changed. No old direct
Activity Log checkpoint was reconstructed/resumed. Release CI, five-plugin
validation, generic deployer dry run and the 416-case regression passed (415
passes, one existing Windows symlink skip).

## Configuration comparison 0.18.0 candidate validation

The owner approved conservative before/after comparison, one new read-only
snapshot in the existing profile, self-contained private output and streamlined
release/installed validation. Focused checks and existing regression remain in
place. Source/assessment formats and acquisition scope are unchanged.

The offline processor compares chronological compatible configuration 0.3.0
capsules using successful direct GETs. Settings and metadata/provider state are
separate; missing/null/omitted/denied evidence and one-sided visibility retain
their distinct meanings. Versioned membership-array comparison preserves
duplicates and original source pointers. No creation/deletion, desired-state,
defect, security, slippage, impact or causal verdict is generated.

Self-contained membership/bounds/source copying and view rederivation are shared
with the timeline rather than duplicated. The actual published 0.17.0 timeline
still verifies byte-for-byte with the extracted mechanism.

Nine comparison cases plus the existing timeline and real-Git publisher cases
cover changed settings/metadata, missing versus explicit null, denied and
one-sided evidence, membership order/duplicates, nested provider metadata, exact
seven-digit chronology, scope guards, ARM reference casing, explicit omissions,
offline deterministic public commands, private Markdown, forged rehashed views
and immutable source placement. Real Git publication covers the new comparison
option alongside all earlier formats and the 20-capsule/223-member timeline case.
Full regression: **416 cases, 415 passed and one existing Windows symlink skip**.
All five plugins validate; the generic Bash deployment dry run passes.

### Second snapshot and real-data candidate

The replaced agent workspace lacked Az.Accounts and correctly stopped before
capture. The owner then separately approved restoring **only** WARA-pinned
Az.Accounts 3.0.4 from the official NuGet URI to its absent private module-cache
path. NuGet identity/author/version and ZIP path safety were checked. Observed
package SHA-256:
`7a6fc2202466d7fce424e4a15361c3d06863581a9abaed58e97eb045b1daca8a`.
This is an explicit workspace prerequisite change, not zero environment writes,
an independent package authenticity proof or automatic collector bootstrap.
No other packages, global settings, roles or Azure resources were changed.

The unchanged installed 0.17 collector produced capsule
`5f88092b-fd51-4e79-b168-c8f3c6c2b237`, privately published at
`<output-commit>`. Exact committed pages independently
show **43 successful HTTP 200 collections: 36 GETs and seven list pages**,
72 selected rows and 36 resource IDs. The earlier agent prose's 37/6 split was
an arithmetic error; committed evidence, not that narration, is authoritative.
The capsule has 44 evidence members plus manifest, and ten unperformed
NSP/AMPLS child operations remain explicit rather than proof of control absence.

Manifest SHA-256:
`3ac85cde6e5d93d3f1dd67a00d29f2e388063d3e33e43beeeb77487fc088a2e5`.
Replay SHA-256:
`cad45f6579e4b7aac654508271776a2a268d9752da569ddfa918dd376d026feb`.
Capture, verify, replay and publication exited 0. Original setup/stop and
over-strict harness flags are retained with separate reconciliation records.

An offline candidate compared that snapshot with the original pinned
`88e9b2ad-6710-48d7-8c94-ecfce08f6091` capsule: 128 input observations, 36
resource contexts, **28 comparable resources, zero settings differences and zero
metadata differences**, plus eight newly observed resources without a before GET.
Nineteen gaps comprise those eight comparability gaps and eleven arrays with
omitted unreviewed fields. An independent raw GET payload-set check confirmed
all 28 common resources have identical retained configurations, without using
the comparator's normalization. Zero differences are not manufactured changes
or whole-resource/omitted-field equality.

At this candidate-validation point installed acceptance was pending: local
verification and real source bytes alone did not establish the installed 0.18
pin or derived publication. The subsequent installed acceptance is recorded
above without changing this source evidence or claiming a nonempty live delta.

## Installed offline timeline acceptance (2026-10-18 UTC)

Package **0.17.0** is released and installed on the WARA-tested agent at
`<implementation-commit>`, automatic updates off, with the
same two skills. All **19** installed supporting files matched canonical Git
sizes/SHA-256 values. The fingerprint JSON SHA-256 is
`d0e25d09e6277d537af9069e6201999dda5a3e196e3e29857d240a784348efd0`.
The current runtime has no live `.sync-version` marker; pin verification used the
authoritative installation metadata plus those exact Git bytes, not a fabricated
marker or a downloaded replacement implementation.

Six previously published capsules were restored from their exact private Git
commits: one configuration 0.3.0, three workspace 0.5.0 and two native history
0.4.0 capsules. Every original manifest and replay hash matched. All 52 embedded
source files remain byte-identical to those inputs.

| Measured timeline result | Value |
|---|---|
| Timeline | `8ae2829f-f5a6-4c7b-8efd-9d101831354e`, bundle/view/processor 1.0.0 |
| Input event rows / retained witnesses | 475 / 475 |
| Source-bound event identities / revisions | 340 / 340: 159 workspace, 176 resource changes, five Service Health |
| Configuration | 56 observations across 28 configuration resource IDs |
| Resource context | 122 IDs; 94 have no configuration observation supplied, not confirmed deletion or absence |
| Recorded correlation groups | 116, context only |
| Unbound events | Five, retained without inferred resource impact |
| Incremental parent bindings | Two, exact manifest/source bindings verified |
| Self-contained membership | 55 files: 52 original source files plus JSON, Markdown and derived manifest |
| Private output commit | `<output-commit>` |
| Private output branch | `network-timeline/8ae2829f-f5a6-4c7b-8efd-9d101831354e` |
| Manifest SHA-256 | `84e08ce49ec43920da19d99410bcab3f5a9dcaf1bd3f2a31833ca68ff89dc730` |
| JSON SHA-256 | `2150af0cb579239a1ac29122d25cb11e2ed641e2acb06424228d076f59af73c2` |
| Markdown SHA-256 | `cb4e22a6bef131729fcbeb43e4651382e626e3b79ce9dff5f50431c109c9cb40` |

The installed public build and fresh-process verifier exited 0 under external
network/process-start failure guards, recording zero attempts. Publication used
the existing guarded publisher, a separate worktree and the approved private
output repository. GitHub independently confirmed exactly the 55 added files;
all committed blobs matched the bundle. The output repository's current main,
WARA/tag-governance trees and original connected worktree were preserved.

A separate operator read-back materialized those exact Git objects and checked
the public verifier plus independent raw source-page record/revision sets,
original time roles, every provenance witness, configuration observation and
resource/correlation index membership. All **537** Markdown evidence links resolve
inside the bundle. Its receipt SHA-256 is
`1b57cdde684c6b2be1dbbcf08f749665823910de3232885983565536237ee3c2`.
Fresh installed verification of another committed-object materialization also
passed. Rebuilding from its embedded inputs in reverse order with the same
timeline identity reproduced identical JSON/Markdown; a separate new manifest
retained its actual later processing time. No source collection time was
refreshed. The installed final read-back receipt SHA-256 is
`f6850a545a190105b35d23bed4d1dbe475abb9142a14245715841292dfe25f2c`.

An operator harness initially rejected the expected new local publication branch.
That original failed acceptance receipt remains unchanged. A separate
reconciliation verified the only added ref was the approved timeline branch at
the published commit, with main/WARA and other checks preserved; it records
PASS rather than rewriting the failed receipt. The installed implementation and
source evidence were not changed to satisfy that harness.

**Workspace-loss limitation:** the runtime was replaced between initial checks
and final acceptance. Its earlier local-only paused direct Activity Log
checkpoint and first marker-stop receipt are not available in the current
workspace. Their original hashes are known from prior retained external
receipts, but current bytes cannot be verified and are not claimed unchanged.
Neither file was reconstructed, deleted by this workflow, resumed or
recollected. The six durable published capsules were recoverable from Git.
Git-backed recovery of incomplete acquisition checkpoints remains unimplemented.

All current installed assets/cache and available earlier receipts were
preserved. Named temporary operator helpers were removed only after their
hashes/provenance were recorded; evidence, baselines, source copies and
reconciliation receipts remain retained. There were no Azure evidence reads,
managed-identity authentication, PowerShell/Azure CLI calls, resource/permission/
logging/retention changes or schedules in this offline acceptance.

Native direct Activity Log input was intentionally not supplied; workspace
Activity Log was supplied instead. Source-specific retention, omitted change
values and earlier acquisition/access gaps remain explicit. This is not a
configuration-difference assessment, impact match, causal conclusion, continuous
history guarantee or proof of source authenticity. The release's GitHub
validation passed; the local regression and review results are recorded below.

## Offline timeline 0.17.0 candidate validation

The owner approved a self-contained offline timeline with resource/correlation
context, the public build/verify and real-Git publisher test seams, and later
release/installed validation. The implementation composes the existing capsule
verifier/replayers; source formats 0.3.0/0.4.0/0.5.0 and the assessment contracts
remain unchanged. The new bundle/view/processor contract is 1.0.0.

Thirteen added timeline cases cover original source bytes, source-bound overlap/
revisions, seven-digit ordering and distinct time roles, configuration/resource/
correlation context, historical/unbound events, denied/retention/unknown-time
coverage, parent bindings, workspace identity separation, offline commands,
deterministic views, forged derived claims, immutable-output placement, mixed
scope and actual 20/21-capsule and 20,001-retained-row bounds. The existing real
local-Git fixture additionally exercises nested timeline publication, exact
remote bytes, approval guards, unchanged original work/main and existing-branch
read-back through the public publisher.

Full network-health regression: **407 cases, 406 passed and one existing Windows
symlink-creation skip**. The repository validator passes all five plugins.
The generic Bash deployer `--dry-run --with-skill` builds both skill bodies and
pushes nothing; it does not establish supporting-file installation.

The first full run used the editor-selected environment, which lacks existing
optional YAML/JMESPath development dependencies. The successful run used the
already installed validation interpreter with those dependencies; nothing was
installed. The Bash dry run likewise excluded the Windows Store `python3` stub
from that process's PATH, leaving user/global settings unchanged.

The real-Git fixture exposed Windows `git show` path-length handling for nested
source members. Process-scoped `core.longpaths=true` resolves that failure without
global Git changes; the unchanged-byte/publication regression passes. A separate
red/green case prevents output placement inside a source capsule before any
source membership can be modified.
The Markdown coverage table also preserves workspace readiness and its exact
UNKNOWN reason separately from successful HTTP/page outcomes.

The two-axis review used the owner-confirmed baseline
`<implementation-commit>`. Standards reported no significant
issues. Spec found one medium issue: passing every nested artifact to `git add`
can exceed Windows' separate process argument limit even within all bundle
budgets. A public real-Git fixture reproduced WinError 206 with 20 configuration
capsules, 120 observations and 223 published members. Publication now stages the
single uniquely owned artifact directory and retains the exact staged-member
check; that fixture and the complete regression pass. No global settings changed.

At this candidate-validation point installed acceptance was still pending:
synthetic/real-local-Git success alone did not prove the released asset pin,
live private Git access or an actual timeline over retained lab capsules.
The subsequent installed acceptance and its runtime-loss limitation are recorded
above. No Azure recollection, resource mutation, new assessment or causal
conclusion was performed by this increment.

## Installed native change and Service Health sources (2026-10-16 UTC)

The unchanged installed **0.16.0** package completed the two remaining native
source acquisitions in the WARA-tested agent. These use capsule **0.4.0**,
`hostless-event-history`, independently of workspace capsule 0.5.0. All 18
canonical installed assets still match implementation commit
`<implementation-commit>`.

Both runs retained the explicit requested interval
`2025-10-15T23:36:15.582Z` through `2026-10-15T23:36:15.582Z`. The recorded
collection/planning times are on 2026-10-16; the requested end was not expanded.
Resource Graph's native 14-day limit therefore produced an actual query start
of `2026-10-02T19:26:09.177256Z`, with the earlier requested interval preserved
as a retention gap, not silently treated as collected history.

| Source | Actual terminal outcome |
|---|---|
| Resource Graph `resourcechanges` | One HTTP 200 page, 176 returned/retained records: 22 Create and 154 Update |
| Subscription `Microsoft.ResourceHealth/events` | One HTTP 200 page, six returned, five retained, one outside the explicit `lastUpdateTime` window |

The change records contain 2,837 changed-path occurrences. Only two are within
the existing reviewed value-path policy; values for the other 2,835 are explicitly
omitted. Retaining path names is not equivalent to retaining their before/after
values. The source truncation marker was null for all 2,837 occurrences, which
does not establish that values were untruncated. Recorded actor types were
Application 117, User 40, System 11 and Unspecified eight; these are source
attribution, not proof of the human who initiated automation.

The retained feed events have `eventSource=ServiceHealth`: three
PlannedMaintenance, one HealthAdvisory and one ServiceIssue; source status was
Active for three and Resolved for two. This is the incident/advisory feed, not
Service Health alert-rule configuration. Selection is by the feed's current
`lastUpdateTime`, not a reconstruction of historical state or a guarantee of
one year of retained revisions. Event presence and listed impacted services/
regions do not prove that the captured environment was affected or establish
platform causation.

| Binding | Resource changes | Service Health feed |
|---|---|---|
| Capsule | `4b1097fc-9172-4332-a5d1-e5c8e3c71b73` | `454d34ee-b94f-4eb9-81b1-b1d57fa97ce6` |
| Private output commit | `<output-commit>` | `<output-commit>` |
| Manifest SHA-256 | `fec7bc915030e2235927253f668af19efdaa103675b9fff0b04fab80b4c6daa5` | `b703ccd83195d696cf758beb35c353a44b0112f5b8cee3bdd99bac29ac4f8e72` |
| Replay SHA-256 | `aa9eb7441737312295ff7c1ba5309ccb8e547e523fb2d848841aae15fba72c98` | `6320c42f1df65d794e92440458ef0f95349fca4472ba1954b78921d87178d539` |

Each source was verified/replayed and published to its own unique
`network-evidence/<capsule-id>` branch in the existing private
`<repo>/sre-outputs` repository. Capture, verify, replay and
publisher exits were 0; actual page status, HTTP outcome and terminal
continuations were checked rather than relying on CLI status alone. GitHub
independently confirmed exactly three added files per commit. Fresh processes
verified and replayed the exact committed Git objects, reproducing the original
replay and selected-record digest-set hashes without Azure recollection.

Independent Service Health operator ARM metadata matched all five retained
ID/update/source/type/status bindings, including the six-returned/one-discarded
accounting. Resource Graph operator corroboration was **not available**: the Azure
MCP query returned zero, while two explicit-subscription operator ARM requests
returned HTTP 400 `NoValidSubscriptionsInQueryRequest`. Those observations remain
in the private receipts; they are not evidence of no changes and their cause was
not resolved by changing credentials or permissions.

A separate metadata-only read of the underlying Resource Graph API in the
approved SRE runtime, using the same existing managed identity and explicit
subscription/window, returned all 176 records on one terminal page. Their ID set
and metadata binding matched the committed records exactly:
`9645ce11826f3cb1ce32ed4c145e8c2037d1296bf5098c12789044b1edab26fa`.
This is direct-source corroboration within that runtime, not a claim that the
external operator access gap is fixed. The combined validation receipt SHA-256 is
`63a7dd091b5c17982f403519c8ddeb70bd2cb6dbbad5ec4739ccef46cae7247c`.

The paused direct Activity Log checkpoint, prior workspace capsules/receipts,
installed assets/cache, output main and WARA worktree remained unchanged. No
resources, diagnostics, logging, exports, retention, roles, identities,
credentials, budgets or schedules changed. No capture resume, uncertain-response
retry, direct Activity Log fallback or workspace recollection occurred.

These results close nonempty single-page acquisition/replay/publication for the
two native sources. They do not validate live multi-page collection, the missing
AzureActivity **ServiceHealth category** in the workspace, broader change-value
coverage, continuous history or cross-source causal correlation. Earlier entries
below retain the gates as they stood at their respective acceptance times.

## Installed late-arrival pickup (2026-10-15 UTC)

A second live incremental run verified pickup of the two specific rows observed
after the previous capture completed. Both occurred before the parent's terminal
watermark but were ingested later. Each independently verified canonical RowKey
was absent from the 129-row parent and present exactly once in the new committed
page, with one copy. Neither the parent nor the new capsule was reconstructed or
edited to insert the supplied validation metadata.

The unchanged installed **0.16.0** package used the previous watermark minus 24
hours: `2026-10-14T21:57:26.716Z` through the explicit requested end
`2026-10-15T22:36:29.331Z`. Capture completed at
`2026-10-15T22:37:59.024674Z`; the watermark still describes terminal query
enumeration, not assurance that every event has arrived.

| Measured result | Value |
|---|---|
| Capsule | `9a71b4e2-7c8d-4387-9ef3-6e4094e04d2e`, format 0.5.0 |
| Parent capsule | `046e2400-2508-4266-af05-2ac50177a347` |
| Captured rows/copies | 159 on one page: 157 Administrative and two ResourceHealth |
| Parent overlap | All 129 identities unchanged; zero missing or revised |
| Newly observed identities | 30: two at/before the prior requested end, 28 after |
| Recorded Caller | 145 rows; 14 have no recorded Caller, without inferring a human actor |
| Known late arrivals | Both verified against independent source hashes, absent in parent and present once in new capsule |
| Private output commit | `<output-commit>` in `<repo>/sre-outputs` |
| Output branch | `network-evidence/9a71b4e2-7c8d-4387-9ef3-6e4094e04d2e` |
| Manifest SHA-256 | `b4f911e6d09ca548318a045aecba75b51fe205f604cf7f1e95e8e2b61d1c387b` |
| Replay SHA-256 | `32982822eb1085a4bc5ecfd7f23b5242cbdd10b8e089eb88f9d9ead1550ac5da` |

Capture, verification, replay, completed resume and publication exited 0. GitHub
independently confirmed exactly three added capsule files and exact manifest Git
bytes. Fresh processes verified and replayed the committed objects without Azure
recollection, reproducing the original replay hash and exact parent binding.
Independent Azure MCP validation, restricted to ingestion timestamps at or before
capture completion, matched all 159 ordered canonical bindings and their copy
count using the existing exact-precision timestamp helper:

- Ordered canonical binding SHA-256:
  `c394a3ec72d256740b5183477845651beabdb6a79b1c2b97cf62f6793a0b6dda`.
- Sorted source RowKey SHA-256:
  `3130c09376376937c210db4f0aa76932bc940624a4ea3990265912e9d1ca8e60`.

The first two live ResourceHealth category rows are now retained; no ServiceHealth
rows were observed in this window. This establishes category-row collection, not
complete health-field coverage, platform causation, outage impact or diagnosis.
Missing categories and unavailable attribution are not evidence of absence.

All 18 canonical installed assets, the parent, previous failed/reconciliation
receipts and the paused direct checkpoint stayed unchanged. Six pre-existing
bytecode cache files are outside that 18-file fingerprint set and were preserved
unchanged; this run used bytecode writes disabled. Completed resume added no
retained requests, outcomes or attempts. Output main/WARA and the excluded
workspace were untouched. No resources, logging, exports, retention, roles,
identities, credentials, budgets or schedules changed; there was no direct-source
fallback or uncertain-response retry.

This closes pickup validation for those two known late rows only. It does not
guarantee recovery of every late arrival, historical backfill or completeness.
Live paging over 500 rows, nonempty ServiceHealth rows, other native history
sources and causal correlation remain separate gates.

## Installed incremental workspace capture (2026-10-15 UTC)

The unchanged installed **0.16.0** package completed one live incremental run
from the first verified workspace capsule. The parent terminal watermark minus
24 hours produced the requested start `2026-10-14T16:32:31.957Z`; the explicit
end was `2026-10-15T21:57:26.716Z`. The parent ID, exact manifest hash and
selected workspace/source binding were verified. The supplied start already
matched that overlap; a different-start override was not exercised live.

| Measured result | Value |
|---|---|
| Capsule | `046e2400-2508-4266-af05-2ac50177a347`, format 0.5.0 |
| Parent capsule | `9bba5c4b-6e46-475e-aad4-4d1335cfbde5` |
| Captured rows | 129 Administrative records/copies on one page |
| Parent overlap | Six unchanged identities; zero missing parent identities or new revisions of those identities |
| Newly observed identities | 123, all occurring after the previous requested end |
| Recorded caller | 117 rows; the other 12 have no recorded Caller, not an inferred human actor |
| Private output commit | `<output-commit>` in `<repo>/sre-outputs` |
| Output branch | `network-evidence/046e2400-2508-4266-af05-2ac50177a347` |
| Manifest SHA-256 | `627a23d0f60e76962c2864c3d371adf2481169c396c58eb5139ebffdd7ff81a6` |
| Replay SHA-256 | `fbf861e0d8bbd02123ba30815a8305648c88f1fb0240bbc8b957ab023dac8e53` |

Capture, verification, replay, completed resume and guarded publication exited
0. GitHub independently confirmed exactly three added capsule files and the
manifest's exact Git bytes. Fresh-process verification/replay from committed
objects reproduced the original replay hash. Independent Azure MCP validation
matched all 129 unique canonical source RowKeys and their copy count, not only
the row total. The sorted RowKey digest was
`a2facc1ab8a80ec4cb2a972026091a7d5a78316a8aedf2c7a789054700c50d13`.
The private comparison is acceptance evidence, not a new reusable merged-timeline
or assessment command.

An auxiliary raw timestamp/string composite comparison initially failed. In 24
rows, retained timestamp strings omit trailing fractional zeros while Kusto's
string conversion renders seven digits. The existing installed `cursor_time`
helper canonicalized only the comparison input, reproducing the independent
ordered source composite exactly:
`6a9da0ad484685ea8db908e9886c0c6a80008341095bcc2d7297cddf94f18b53`.
The original failed operator receipt was preserved unchanged; a separate
reconciliation receipt records the measured representation difference. Capsule
bytes, event instants, source RowKeys, ordering and copies were not changed.

**Late ingestion was observed, not hidden.** Capture completed at
`2026-10-15T21:59:26.080527Z`. A later independent query initially saw 130 rows;
a subsequent query found two rows in the requested occurrence window whose
ingestion timestamps were after capture completion. Those query-time counts
are not a stable final total. Validation restricted to ingestion timestamps at
or before completion matched the 129 captured rows. The later rows were not
inserted into the sealed capsule or claimed collected: they remain for a future
24-hour-overlap run. The terminal enumeration watermark is not an assurance that
all events have arrived.

All 18 installed assets, the parent capsule and the paused direct-source
checkpoint stayed unchanged. Completed resume added no retained requests,
outcomes or attempts. Output main/WARA were preserved; the excluded export was
not queried. No resources, logging, exports, retention, roles, identities,
credentials, budgets or schedules were changed, and no uncertain-response retry
or direct-source fallback occurred.

Live paging over 500 rows, nonempty ResourceHealth/ServiceHealth categories,
historical completeness and the other native history sources remain unvalidated.
This run does not demonstrate pickup of the subsequently observed late arrivals.

## Installed nonempty Log Analytics capture (2026-10-15 UTC)

After the owner configured and selected a usable local export destination, the
unchanged installed **0.16.0** package completed its first live nonempty workspace
capture. All 18 installed assets still matched implementation commit
`<implementation-commit>`. The other export destination was
recorded as an unapproved reference and was not queried or followed.

Installed discovery and explicit-workspace preflight returned AVAILABLE. Workspace
metadata, table metadata, summary and the single data page all returned HTTP 200
using the existing managed identity inside SRE Agent. The selected export's
current configuration enables Administrative, ResourceHealth and ServiceHealth;
that configuration alone is not evidence of historical ingestion.

The explicit requested window was 365 days, ending
`2026-10-15T16:32:31.957Z`. Actual retained evidence was **six Administrative
records on one page**, all with recorded caller metadata, occurring between
`2026-10-15T16:30:02.8315625Z` and `2026-10-15T16:31:54.0088629Z`.
Ingestion occurred at approximately 16:40 UTC. Earlier history and the two health
categories remain UNKNOWN, not absent. The workspace default retention is 30
days; AzureActivity table/total retention is 90 days, with no archive retention.
Neither those settings nor a successful terminal query proves backfill,
continuous history, or that all late-arriving records have arrived.

| Retained acceptance binding | Value |
|---|---|
| Capsule | `9bba5c4b-6e46-475e-aad4-4d1335cfbde5`, format 0.5.0, `hostless-workspace-activity` |
| Membership | Two evidence members plus manifest; six returned/retained records, no discarded rows or uncertain attempts |
| Private output commit | `<output-commit>` in `<repo>/sre-outputs` |
| Output branch | `network-evidence/9bba5c4b-6e46-475e-aad4-4d1335cfbde5` |
| Manifest SHA-256 | `33f312febb44dd601f231977cfd983cc3ec2a01f089cd63b28388503d4763192` |
| Replay SHA-256 | `a3e9be99f5343b6f460428d7cc08d68263b8dc0870b18c33eeeaf1a4011d5885` |

Capture, verification, replay, completed resume and publication exited 0.
Completed resume changed no capsule/checkpoint bytes or retained requests,
outcomes or attempts. Publication added exactly the three capsule files on a new
branch, with remote-ref and committed-byte read-back checks; output main and the
existing WARA worktree were preserved.

Independent Azure MCP queries confirmed the resource/customer-ID binding, counts
and all six ordered source row hashes, exact seven-digit occurrence times, copy
counts and categories without returning actors or event bodies. GitHub separately
confirmed the commit/file set and exact manifest Git bytes. Fresh processes
verified and replayed the committed Git objects, reproducing the original replay
hash and matching all six independent row bindings with zero new Azure reads or
Git writes.

The paused direct Activity Log checkpoint retained SHA-256
`eefa2965dba58b74fc4ab2f37a86f5995c2b31395ab90bbd9b835eaf8fadcac9`.
No Azure resources, exports, logging, retention, roles, identities or credentials
were changed by the assessment workflow; there was no direct-source fallback or
uncertain-response retry. This proves live **single-page** nonempty acquisition,
not live paging over 500 rows, nonempty health events, historical completeness,
causal correlation or the other native history sources.

## Installed Log Analytics-first readiness (2026-10-15 UTC)

Package **0.16.0** is installed on the WARA-tested
`<lab-agent-name>` at implementation commit
`<implementation-commit>`, automatic updates **off**, two
imported skills. All **18** capture/history/workspace supporting-file sizes and
SHA-256 values were verified in the actual installed directory against canonical
Git bytes before any new data checks. The assessment skill and previously
published configuration capsules were not changed.

The owner selected Log Analytics-first after the installed direct Activity Log
pilot reached its declared byte budget. That earlier source retained 67 pages/
7,676 returned records, remained incomplete, and advanced no watermark. It was
not resumed, edited, replaced or recollected in this increment.

Actual installed `workspace_activity.py` commands exercised:

| Check | Actual result |
|---|---|
| Discovery without external workspace approval | UNKNOWN, `WorkspaceReadScopeApprovalRequired`; the external destination was not followed |
| Discovery with the named central workspace approved | UNKNOWN, `WorkspaceMetadataAuthorizationUnavailable`, HTTP 401; no identity/tenant switch or Logs query fallback |
| Preflight of an approved local workspace | Workspace, table and fixed Logs summary operations all HTTP 200; zero relevant rows, UNKNOWN, `NoRelevantAzureActivityRows` |

Each UNKNOWN result was saved as private readiness JSON with a compact receipt
and CLI exit status 2. Zero new history capsules or evidence pushes occurred.
The installed Logs query ran using the existing managed identity inside SRE
Agent, not a user-host collector. It used an explicit assessed-subscription/
category/UTC filter. Another Azure MCP query smoke-tested the exact reviewed
paging projection against an empty local source; syntax acceptance is not
nonempty acquisition acceptance.

| Private retained readiness record | SHA-256 |
|---|---|
| Discovery requiring external approval | `e4516af9f5026702974786d944946c6274c4fa70d6d5f305c5be7a2a72688049` |
| Discovery with approved but unauthorized central workspace | `3a4af7c00cd6985097dd92319095453edffdba7f8e4253144a9053ed7b366865` |
| Local workspace metadata/schema/query preflight | `50e685f5fb4d001683c446e75a8466a58dbad3137de0b6c09ae2b5ca58a77e23` |

The paused direct checkpoint SHA-256 stayed
`eefa2965dba58b74fc4ab2f37a86f5995c2b31395ab90bbd9b835eaf8fadcac9`.
Its original native-history profile fingerprint remained compatible. The
installed verifier/replayer reproduced the original configuration replay hash
`496c609e8e9cb3d5d7757905f48dd087013b4283ae18ff606815a3cb8f849c31`.
The two earlier real companion capsule 0.1.0/0.2.0 replay hashes and native
catalog fingerprint also remained byte-identical in offline regression.

Source selection now requires authoritative workspace resource/customer-ID
binding, Analytics schema (including both standard and custom column inventories),
current retention metadata and actual scoped rows. Export/connector/table
presence is not ingestion proof. Approved category filters apply to both summary
and data queries. HTTP-200 PartialError, denial, empty and unsupported sources
remain UNKNOWN, with no silent direct-source fallback or new logging.

Synthetic nonempty tests cover capsule **0.5.0**, fixed reviewed server-side
projection, source-bound metadata, exact seven-digit time/cursor ordering,
501-row lookahead/500-row pages, grouped-copy counts, offline replay, 24-hour
incremental overlap, interruption/retry, scope guards and private publication
through real local Git repositories. A positive preflight followed by an empty
first data page is explicitly preserved as UNKNOWN and cannot advance a
watermark or skip the interval on later incremental capture.

Standards review found the standard-column inventory issue; Spec review found
the empty-collection watermark and missing summary category filter. All three
were reproduced with failing tests and fixed before release. Final regression:
**393 cases, 392 passed and one existing Windows symlink-creation skip**.
Repository validation and the generic Bash deployer dry run passed.

At this initial readiness pass, nonempty live collection was not validated:
the central destination was inaccessible and the tested local workspace had no
relevant rows. The later owner-selected source and nonempty acceptance are
recorded above; the earlier negative-path evidence remains unchanged. This
adapter uses the selected existing managed identity, not automatic tenant/
identity switching or arbitrary credentialed connectors. Direct Resource Graph/
Service Health live acceptance, event correlation/causation, archives and
Git-backed partial-checkpoint recovery remain separate gates. No resources,
roles, diagnostics, exports, retention, credentials or output-repository history
were changed during this initial readiness pass.

## Installed hostless configuration-evidence acceptance (2026-10-13 local / 2026-10-14 UTC)

The owner approved a dedicated capture skill in the existing plugin, isolated
test-branch publication and, after the installer limitation below was observed,
promotion to main. Package **0.14.1** is installed on the WARA-tested
`<lab-agent-name>` at implementation commit
`<implementation-commit>`, with automatic updates **off**,
two imported skills, and no new MCP connectors or companion extras.
The existing assessment skill and its 0.13.0 processing/check/report contracts
were not changed by this increment.

Actual normal-repository direct-plugin installation imported the new
`azure-network-evidence-capture` skill and its full supporting bundle, not just
the Markdown content. All **eight** installed file sizes/SHA-256 values were
checked against canonical Git bytes. The fresh execution used the installed
scripts only, existing PowerShell/Az.Accounts and the configured managed identity;
no dependency bootstrap, interactive sign-in or host collector supplied data.

Capture `88e9b2ad-6710-48d7-8c94-ecfce08f6091` completed **35 planned configuration
source outcomes**: seven root-list pages (including a Key Vault continuation)
and 28 per-resource GETs. All outcomes were successful within visible scope.
The context verification/SDK authentication path is distinct from those counts;
they are not a claim about every physical SDK request or native CLI execution.
Retained resources: Storage 8, Key Vault 4, ACR 5, Log Analytics 11.
NSP and AMPLS roots were terminal and empty; no child/control reads were invented.
All five event/history sources remain explicitly not collected.

The sealed capsule has **36 evidence members plus its manifest**. The publisher
used the existing private output-repository connection and a separate worktree.
It added only the 37 capsule files on a unique `network-evidence/` branch,
preserved the original connected/WARA worktree, and did not update output main.
Remote committed bytes were verified by the installed publisher:
actual output commit (private output repository).
GitHub independently confirmed the exact 37 additions and the manifest's original
SHA-256 and Git blob hash.

| Verified artifact | SHA-256 |
|---|---|
| Original capsule manifest, 40,422 bytes | `c2d7761edd4f0d55fb63e97712a4689ace67862b72338b82dfa98249a1885d27` |
| Original and fresh-conversation replay | `496c609e8e9cb3d5d7757905f48dd087013b4283ae18ff606815a3cb8f849c31` |
| First full publication receipt | `57cea5d621c6b16d565b67103df1a9475488e9a91ab57cdd1d842dde3a9db089` |
| 0.14.1 existing-branch verification receipt | `ed6e9b70bbdd9fed0b669c156326574d2ae0f5787fb519e2fd622f517e794170` |

In a **fresh conversation/process**, the agent fetched the committed output
branch, reconstructed only the exact remote Git objects into a new private
directory, and ran the installed verifier/replayer. All member bindings and the
original replay bytes matched. Completed-capture resume was exercised with a
reader that rejects authentication/GET calls: it made zero reader calls. The
updated publisher verified the already existing remote branch and produced a
compact receipt with **no new evidence push**. No host attachment/collection
bridge or model-rewritten evidence was used.

A separately identified native Resource Graph spot-check acquired four selected
resources with a handwritten projection. Nineteen known values matched the
committed direct ARM fields; one Log Analytics feature was missing in both.
No default was substituted. This is indexed-source corroboration of selected
configuration, not strong consistency, complete-field validation or operational
enforcement. It occurred after the zero-read replay test and is not hidden in
that test's no-recollection claim.

Runtime issues observed and resolved:

- `/tree/<commit>` was cloned literally and rejected; zero skills were imported.
  The owner then authorized main promotion and normal URL installation. The
  returned `sourceCommit`, installed bytes and automatic-update state were
  explicitly verified; a branch URL was not presented as a supported selector.
- 0.14.0's full console publication receipt was truncated after a successful
  push. The persisted file was read to recover its result without repeating
  collection/publication. Patch 0.14.1 retains all hashes in that file and emits
  a compact summary; the actual installed summary was untruncated.

Local validation covered actual PowerShell protocol execution with a synthetic
Az.Accounts module, isolated installed-file imports, reviewed selection,
missing/null values, denial, parent/scope guards, paging, unconfirmed-read
explicit retry, retained-page recovery and real local-Git publication/readback.
The isolated package tree ran **369 tests: 368 passed, one Windows symlink-
creation test skipped**. The receipt-only patch's targeted capture/publication
tests passed. Manifest validation and generic deployer dry run passed. The two
previous actual capsule replay hashes and native catalog fingerprint stayed
unchanged. Related source work was committed separately from concurrent unrelated
tag-governance work; local customization/research/evidence stayed Git-excluded.

Remaining limits: nonempty NSP/AMPLS child compatibility and actual denied,
large-response/budget/time-limit cases remain synthetic or untested live.
Acquisition checkpoints currently persist in the workspace, not in Git; sandbox
loss before publication may require a new capture. Completed published capsules
are portable and replayable as shown, not automatically source-signed or
tamper-proof. A different agent needs its runtime, read identity and approved
private repository connection checked. Event history, comparisons, new findings,
effective traffic/enforcement and customer-wide completeness remain separate
increments. No assessed Azure resources, roles or diagnostics were changed.

## WARA-style hostless feasibility (2026-10-13)

The owner selected the WARA-proven `<lab-agent-name>` runtime and the
existing private output repository. This is a **small runtime/acquisition/
publication spike**, not acceptance of an installed hostless network skill or
the complete configuration/event collector.

Readiness was checked inside `RunInTerminal`: PowerShell 7.6.6, cached Az.Accounts
3.0.4, Python 3 and Git were available; managed-identity endpoint/header presence
was checked without exposing values. The connected output clone matched
`<repo>/sre-outputs` and its prior WARA report commit. No
dependencies were installed and no WARA assessment was executed.

An in-agent PowerShell process imported the cached module, disabled context
autosave for that process, authenticated only with the existing selected managed
identity, verified the approved subscription/tenant, and performed **one ARM
management GET** of an approved Storage Account. It wrote five reviewed
control settings, field-presence information, source/API/scope/time provenance,
and omissions directly from the parsed result. Full responses, tags, secret/key
values, credentials and diagnostics were not persisted. The model did not
reconstruct the evidence JSON; the original terminal output supplied hashes.

| Artifact | SHA-256 |
|---|---|
| Selected evidence, 1359 bytes | `dac0920e92b6d6fac01e5a8a84963c95d81b0995efc50e1958f3f9618e42f6bf` |
| Manifest | `cdc3e41adbb7b0e71bd847c54a7fdc11420cf5090b007ddac7175b574512f061` |
| Fresh-conversation replay | `404aeaf633c5585391ec40f21dc226361e6d8a5c62515ab64fdb5e85a6d08fd8` |

Publication ran inside the agent using the existing connected Git credential
path, a separate worktree, and a new feature branch. Only two captured files
were added; the original WARA worktree was preserved and output `main` was not
updated. Private destination:
hostless feasibility commit (private output repository).
The first attempt stopped before commit/push because the clone lacked
`refs/remotes/origin/main`. Explicit fetch plus `FETCH_HEAD` resolved that
connection-layout assumption. No uncertain push was repeated.

GitHub independently reported two file additions and the SRE-Agent committer.
In a **fresh SRE conversation**, a new Python process fetched the feature branch,
read only the committed Git objects, and verified original SHA-256 values and
independent GitHub blob IDs. Replay performed zero Azure reads, did not read the
original capture files, and rejected synthetic tampered bytes, unsafe member
names, unsupported manifest versions and scope mismatch.

This proves a viable no-user-host-tools route on the tested WARA environment:
existing runtime + managed-identity Az.Accounts reads + direct file serialization
+ authenticated connected-repository publication + hash-verified replay.
The external developer used tooling to drive and observe the spike; no host
collector or host credentials supplied its Azure result or publication bytes.

Remaining gates: package the runtime adapter/supporting files as the network
skill, preserve bounded paging and durable partial-failure/resume behavior,
exercise the broader four-family profile in this runtime, and validate actual
denied/unsupported/large-output cases. Nonempty NSP/AMPLS, source signing,
effective traffic/enforcement, history completeness and universal tool enforcement
are not established. Other agents may need runtime prerequisites and repository/
identity configuration; the tested cache/connection is not a universal default.
No Azure resources, roles or diagnostics were changed. Retention cleanup was
outside the requested work.

## Installed bounded NSP acceptance (2026-10-11 local / 2026-10-12 UTC)

Actual development-agent installation: **0.13.0** at
`<implementation-commit>`, auto-update false, one imported
skill and no MCP configuration/extras deployed. Installed processing thread
`<thread-id>` verified all thirteen supporting-file
hashes against canonical Git bytes. Helper SHA-256:
`73d147e567777d758058e45b06def768409d57f060c8d1b002f85cd4a34efb5c`;
skill SHA-256:
`17e0291b225b6c0a74b8ebfc7667de8fde91c8645418159a3dbbb71fd2f13061`.
The pinned regression archive ran **321 passing Linux cases**, alongside the
321 Windows cases. Archive helpers were used only for tests, never substituted
for installed processing; no dependencies were installed.

Installed helper processed unchanged actual selected input SHA-256
`4c5995b48f593b3e9a3c6d281e3c683d7405a9ffdfa54314f022dd52d95764b0`
for run `f234acfe-086d-4fd6-93ba-3bd4245ff78a`, with no customer intent/review
time or Azure queries. Sixteen checks/24 records include the canonical scoped-
zero NSP view and evidence gap. The single actual terminal root read returned
zero; no profile/association/rule child reads ran. Empty child outcomes are
parent-scope results, not executed RPCs, global absence or operational control
validation. No Enforced association, readiness or accepted exception was invented.

| Actual installed report | SHA-256 | Bytes |
|---|---|---:|
| observed-network.json | `bf5df65b9074508649114b364607436014c484057161ccf3d6cfceb2f2606c0c` | 3228702 |
| assessment.json | `c72c9fedd09760c371aa607ff316b2ef1c2bc9ee2d8dcde3a12271598a546f21` | 1209455 |
| network-assessment.md | `d1652a114d55e4e048fb2fbe4236349e4ad48f5cab61654ffbb407efcf91d57b` | 15077 |
| network-evidence.md | `56582c7e0e7ecf6002a47b0f15cc273f911f5ed70f8ae035c749a86c2d4f46b3` | 709201 |

Native immutable publication retained originals and saved four aliases plus the
final ledger. A host idle wait exceeded its deadline before the final response;
actual subsequent history showed completed processing/publication. No request,
processing or save was repeated. Ledger canonical digest:
`9686386928582976365506ad2004ce508ea3d42eeb6799137897f477bbeb52ba`;
byte SHA-256:
`7593a3d8cb5ff3c3e022665b6175ee620a5881097f7d200b0556983bbc9b40f5`
(3625 bytes). Actual authenticated downloads passed the production verifier and
all four retained bytes equalled the original golden reports. Structured
processing history contained zero native Azure executions; the exact original
set of 78 execution IDs across thirty collection IDs was unchanged.

Host proof SHA-256
`86b71a89fe0505a0db1990f5cc1d3eca66dee6b55b39d39bd37310208baf174c`
(1742 bytes) was uploaded once. The agent checked actual proof bytes/hash,
status/no remaining, run/subscription/thread/digest and four key/hash/size
bindings against the unchanged ledger, then closed external delivery without
queries, edits, recollection, processing or saves. Native phases remain
savedUnverified; this unsigned host-proof binding is not native remote read-back
or source authentication by the model.

Nonempty stable NSP child-list compatibility/modes/rules/associations, denied
and paginated live cases remain unvalidated; tests and exact projection
evaluation are synthetic, not customer observations. No lab resources were
created or diagnostic settings enabled. Effective enforcement, synchronization,
AMPLS, selector semantics/client traffic, approved exceptions and Contoso/OBO
remain unassessed/unvalidated. Delivery acceptance is not health or private-only
certification.

## Bounded NSP configuration: development gate (2026-10-11 local)

Version 0.13.0 adds owner-selected opt-in NSP association/profile/mode and
privacy-minimized rule metadata, not actual enforcement or exception approval.
All **321 Windows tests** pass, including fifteen new cases covering raw
Enforced/Learning/Transition/Audit/unknown modes, provisioning/profile gaps,
selector omission, unavailable arrays, partial/hostile pagination, external
references, parent guards and accepted-continuation recovery. Repository
validation and the generic extras deployer dry run pass; no extras are deployed.
The exact four new projections were also evaluated with the existing Azure CLI
JMESPath runtime against synthetic nonempty/missing/empty selector shapes:
all parse, counts match and missing arrays remain distinct from empty arrays.

Actual fresh run `f234acfe-086d-4fd6-93ba-3bd4245ff78a`, controlled collection
thread `<thread-id>`, stayed in the approved C6
workload/DNS scope. Acquisition 1.8.0/input-schema 0.9.0 completed **30 scoped
outcomes** with **78** audited native executions; sixteen checks produced
24 records. Actual selected-input upload was verified. Completed acquisition
replay added zero executions and current processing matched original golden.

The actual API 2024-07-01 NSP root list was successful, terminal and empty.
A separate host-operator ARM list with an independent ID/count projection
corroborated zero accessible roots and no continuation. Thus no NSP profile,
association or rule child request ran: their successful scoped empty outcomes
represent no discovered parent, not three performed list requests or global
absence. The canonical NSP view records scoped zero and an explicit alternative-
control evidence gap. No Enforced association or effective-enforcement result
was invented.

Nonempty NSP roots/children, configured modes, partial/denied cases and
continuation are **synthetic validation only**, not live customer evidence.
Requested child REST documentation views fell back to preview; stable schema
references and exact projection tests ground the adapter, but stable nonempty
child-list runtime compatibility remains unvalidated until actual evidence is
available. No resources were created merely to obtain that evidence.
AMPLS, rule values/semantics, service synchronization, client traffic, operational
enforcement and approved customer exceptions remain unassessed. Installed
0.13.0 processing/Linux/download acceptance are separate subsequent gates;
the earlier installed 0.12.0 remains authoritative at this development stage.

## Installed integrated ARM acceptance (2026-10-11 local / 2026-10-12 UTC)

Actual development-agent installation: **0.12.0** at
`<implementation-commit>`, auto-update false, one imported
skill, no MCP configuration or companion extras deployed. Installed processing
thread `<thread-id>` verified all thirteen supporting
asset hashes against canonical Git bytes. Helper SHA-256:
`2f6dde1339dc01f9eb7d338dc8b989c7fbf4218d98843c886c0995f5e93a8c1a`;
skill SHA-256:
`3d257552b2690dbe66c44287ab2dbdd21f1f53f01ea908315e435efe08a1fbb6`.
The pinned source archive ran **306 passing Linux tests**, alongside the 306
Windows cases. No dependency installation or archive-helper substitution for
installed processing occurred.

Installed processing used the unchanged actual selected-input hash
`d5ae701bb0e6f7ff4a95b89802c2617b0de5604acf4d32524d22c922a56cec8d`
for run `43241181-89c2-4215-ba38-074088b63c2e`. No customer intent/reference time
was supplied or invented. Fifteen checks/23 records retain indexed observations
and seventeen separate direct objects, each with its own API/read timestamp/
outcome. The source matrix has seventeen **service rows** and 102 **field
comparisons**, not eighty services or a health score: 80 non-null matches,
10 both-unavailable, 3 direct-unavailable and 9 outside-profile/not-applicable.
There are no actual different-known-value comparisons in this run.

| Actual installed report | SHA-256 | Bytes |
|---|---|---:|
| observed-network.json | `4a58ad9bdcd7a2ce8466282764058aa9580bcec7d88b3750ce2b9614b40ca4cb` | 3225609 |
| assessment.json | `7c910eecd284afdd253d0d52148df3d39a2afd8f50a294e44164139b3c142e45` | 1202164 |
| network-assessment.md | `c1e7d73d73d1c84492728dc399daf1a4222176d813afed3c0d6db8e85bd51c24` | 13033 |
| network-evidence.md | `611bb5e0f99493ef63a1396c51a5eaa63ffc7220a50f82d47c30ed875281d84f` | 704737 |

Native immutable plan/begin/record publication retained originals and exported
the final ledger. Actual authenticated downloads passed the production verifier;
all four retained bytes matched the original host golden bundle. Ledger
canonical digest
`61424dcba6c641fd7133ea06dfa3e22ac80f6447546104aac5bdfe4aa322ddc6`
differs intentionally from file-byte SHA-256
`2436222486aad939fc3d64638c0a08c8df5741cfe19fcf7d208ad01733bd8669`
(3597 bytes). Processing added zero native Azure executions. The host compared
the exact original set of **77 native execution IDs** against the collection
audit, unchanged; those executions span **26 collection IDs/outcomes**.

Host proof SHA-256
`8ee53318723ee928df3eda843be6334178b66d559345c4c4b250279b41689f6f`
(1742 bytes) was uploaded once. The agent checked actual bytes/hash, status/no
remaining, run/subscription/thread/canonical digest and four key/hash/size
bindings against the unchanged ledger, then closed external delivery without
queries, recollection, processing, edits or saves. It correctly distinguished
77 execution IDs from 26 collection IDs after an imprecise host phrase; the
host explicitly corrected that terminology and the 80-field/17-service
distinction without altering evidence. Native ledger phases remain
savedUnverified; the unsigned host proof is not model-authenticated source
proof or native remote read-back.

Independent host GETs corroborate all seventeen integrated direct projections,
including null fields; they do not establish indexed-source simultaneity or
effective controls. Three legacy ACR indexed-zero/direct-unavailable counts now
remain explicit within the canonical reports themselves, not external notes
only. No unavailable value is converted to matching zero or a defect.
Actual client/DNS/traffic, source currentness, permission-wide completeness,
approved exceptions and NSP/AMPLS enforcement remain unverified. Contoso/OBO
and live conflicting/denied/budget-limited cases remain unvalidated; their
synthetic coverage is not actual customer acceptance or health certification.

## Integrated direct ARM reconciliation: development gate (2026-10-11 local)

Version 0.12.0 adds explicitly selected direct ARM acquisition and per-field
source reconciliation for the existing Storage/Key Vault/ACR scope. All 306
Windows regression cases pass, including measured 100-parent bounds, continuing
after individual permission failures, invalid-response rejection, parent/API/
checkpoint guards, accepted-read recovery, per-parent timestamps with optional
age review and seventeen-check intent/time composition. Repository validation
and the generic extras deployer dry run pass; no extras are deployed.

Fresh native run `43241181-89c2-4215-ba38-074088b63c2e`, collection thread
`<thread-id>`, remained in the approved C6 workload/
DNS scope. Acquisition 1.7.0/input-schema 0.8.0 produced **26 successful**
accessible-scope outcomes, **77** strictly audited native executions, including
seventeen successful direct service GETs. Completed acquisition-only replay
added zero reads and current deterministic processing matched the original
four-file golden bundle. Actual input upload was verified.

Canonical assessment JSON and both Markdown reports now contain the source
comparison itself, not just a separate host validation artifact. Fifteen checks
produced 23 records without invented customer intent/review time. Of 102
selected field comparisons over seventeen supported services, **80** contain
two matching non-null values, **10** are unavailable from both sources, **3**
are unavailable directly while indexed legacy ACR VNet-rule counts are zero,
and **9** are outside the bounded family's resource-instance-rule projection.
There were no different-observed-value comparisons in this live sample;
actual known-value conflicts and permission/invalid/budget cases remain
synthetic regression coverage, not live customer validation.

Seventeen separate host-operator ARM GETs using independent projection
expressions matched all six selected direct values for each service, including
unavailable values preserved as null. This corroborates direct configuration,
not client behaviour, continuing validity, permission-wide completeness,
source simultaneity, accepted exceptions or NSP/AMPLS enforcement. Indexed
properties were not overwritten; direct configuration objects retain source/
collection/evidence references, actual API versions and parent read completion
times/outcomes. Missing fields are not matching zeros or absent controls.
At this development gate the installed plugin is still 0.11.0; installation,
Linux execution and authenticated report delivery for 0.12.0 are separate gates.

## Installed service access-control acceptance (2026-10-11 local / 2026-10-12 UTC)

The actual development-agent installation is now 0.11.0 at
`<implementation-commit>`, auto-update false, one imported
skill. No companion extras or assessed-resource changes were deployed.
Installed processing thread `<thread-id>` verified
all thirteen supporting-file hashes against canonical Git bytes at that pin.
Key hashes: installed helper
`b2b4c98b4dde9c64ea780d62a04bff3971f9c546d16578b9a792b415bf173e27`;
skill `f2a303ba1bc828b696ffd07a2a48b9e500a40d6d449174b3a143a80a6eaba61e`.
The same pinned regression archive ran **293 passing Linux tests**, in addition
to the 293 Windows tests recorded below; no packages were installed. Archive
helpers were used only for regression, never substituted for installed processing.

The installed helper processed unchanged selected input SHA-256
`5b5dc0d011facfb7d4f0713e91c81bf4b6c81bcece83abcbf272e8a82e7c1745`
for run `ae70703a-61ea-482a-8270-46bfbf1f3aae`, without customer intent/review
time or Azure queries. Fourteen checks produced 21 records (P2=12, P3=5,
INFO=4); the new access check produced five contextual/configuration/gap
records, not verified problems, severity escalation or private-only positives.

| Actual installed report | SHA-256 | Bytes |
|---|---|---:|
| observed-network.json | `988f4334bff483fe5b43c9719094966637af504ce9f15d20dc6cb5e47492a0fb` | 3096158 |
| assessment.json | `2bf44ea96c40ae2cdd92c914ba350805916c0113ffffdb4318d31a97dd5f36e9` | 1105447 |
| network-assessment.md | `253523a80ffa3ad2be7e8948dcc4e042367c81fcc825c09f9c2a10f63b038a3b` | 10731 |
| network-evidence.md | `89a31b68630d4a07ecb072cb45fbb40f8d3dfa22d7ec6dd480539faa91be7dc9` | 654545 |

Native plan/begin/record saved immutable aliases and a final ledger, bound to
the original helper-result manifest/run/thread. Host authenticated downloads
passed the production verifier and all four retained report bytes equalled the
final host golden bytes. Final ledger canonical digest:
`a7ffe591fe83a65d8e666d40f1a1a3d4fcb0a2bc606f127256961d2e4ccc4d4c`;
file-byte SHA-256
`b11ac6b8675b4a314625122f76a96d5815b07b75344043523f92f553178dfdcc`,
3601 bytes. The exact original sixty collection execution IDs remained unchanged;
processing made zero native Azure reads.

Host proof SHA-256
`4be0d817b64a99589169c2a83c67f876bf4c776fde3e37b903963818dbc5f5fb`
(1742 bytes) was uploaded once. A host receipt-serialization assumption failed
after the successful upload returned a list; recovery did not duplicate the
upload. The agent checked actual attachment bytes/hash, status/no remaining,
run/subscription/thread/canonical digest and all four key/hash/size bindings
against the unchanged ledger, then closed external delivery without queries,
reprocessing, edits or saves. Native ledger phases remain `savedUnverified`;
the unsigned host proof/binding check is not native remote read-back or source
authentication by the model.

The 22 unassessed rows are **resources in eight other families**, not 22
families. All 39 rows preserve actual reachability UNKNOWN and exception
approval not-assessed. Seventeen independent ARM reads corroborate access-mode/
firewall/bypass values only; the three indexed-zero/unavailable-ARM legacy ACR
VNet-rule differences remain explicit, not defects. NSP/AMPLS enforcement,
client DNS/traffic, permission-wide completeness, customer-approved exceptions
and Contoso/OBO remain unvalidated. This closes supported configuration-report
delivery, not customer health or private-only compliance.

## Service access-control increment: development validation (2026-10-11 local)

Version 0.11.0 adds the explicitly selected Storage/Key Vault/ACR configuration
review. Local validation passes 293 Windows unittest cases, repository
`tools/validate.py` and the generic extras deployer `--dry-run` with the explicit
lab endpoint. The dry run deploys nothing; this plugin still has no extras.
No Pylance/editor or strict type-check result is claimed.

Fresh native collection run `ae70703a-61ea-482a-8270-46bfbf1f3aae`, thread
`<thread-id>`, used only the approved C6 workload/DNS
subscription. Acquisition 1.6.0 changed only the existing mapped-service
projection/version, with 23 successful accessible-scope outcomes and **60**
strictly audited native read executions. The audit completed at
`2026-10-12T00:37:58.286886Z`. Actual input upload was verified; completed
acquisition-only resume added zero native reads and preserved selected input.

Of 39 mapped services, 17 are supported: eight Storage Accounts, four Key Vaults
and five Container Registries. Indexed configuration records thirteen Disabled,
two Enabled/Allow and two Enabled with unavailable firewall action. The remaining
22 services are explicitly unassessed. Missing settings retain gaps, not defaults
or automatically accepted exceptions. Fourteen checks execute without invented
customer DNS intent or review time; contract/schema 0.7.0 and check catalog 1.10.0.

Seventeen separate, selected direct ARM GETs through the host operator identity
matched every supported service's publicNetworkAccess, firewall action and
trusted-service bypass. This is independent configuration corroboration, not
client behaviour or the SRE identity's permissions. Three ACR legacy VNet-rule
counts differed: indexed zero versus unavailable in the chosen ARM API response.
Retain that source/API/field-availability distinction; do not convert null to
zero, claim all selected fields matched, or infer defects/private-only use.
No rule values or full service responses were retained by this increment.

The native bridge loaded development code before a final, acquisition-neutral
gap-label refinement. Its original four-file bundle remains immutable. Final
0.11.0 host processing used the unchanged selected input in a separate
`final-golden` output root; it did not overwrite the original or recollect.
At this development gate, the installed plugin is still the earlier 0.10.0 pin.
Installed 0.11.0 processing and verified remote delivery must be recorded
separately before claiming them.

## Scope and safety

Version `0.0.1` tests Marketplace delivery and processing only. No network
inventory or assessment is implemented. Both reference repositories remain
read-only. The spike packages no extras or MCP server configuration.

The approved Azure operation is an explicitly scoped subscription-context read.
Runtime permission/dependency failures must remain explicit. Artifact creation
is separate from byte retrieval and external publication.

## Evidence status

Validated on 2026-10-07 against the existing development SRE Agent. Runtime-tested
source commit: `<implementation-commit>`. This record is updated
after that installation; the recorded installed commit remains authoritative.

| Gate | Result and evidence |
|---|---|
| Local contract tests | PASS: 13 unittest cases, including scope mismatch, redaction, dates, failure outcomes, unknown fields and overwrite protection. |
| Repository Marketplace validation | PASS: `python tools/validate.py` validates all three plugins and both manifests. |
| GitHub CI | PASS: [prototype validation run](https://github.com/cliveg/sre-agent-plugins-extras/actions/runs/37688871177). |
| Actual Marketplace installation | PASS: existing app's `POST /api/v2/plugins/marketplaces/{name}/plugins/azure-network-health/install`, not direct skill upload. API reports one imported skill and the pinned source commit. |
| Supporting reference/schema/helper | PASS: installed supporting-file SHA-256 values match canonical Git object bytes at the pinned commit. |
| Deterministic processing | PASS: installed helper executed through native `RunInTerminal`, Python 3.12.3 and existing jsonschema 4.26.0, without rewriting code or installing packages. |
| Explicit scoped Azure read | PASS: raw thread API contains one completed `azCliExecution`, exact prescribed command, matching returned subscription ID and no error. It was executed through `RunAzCliReadCommands`. |
| Artifact creation | PASS: helper-produced JSON validates independently, with matching supporting-asset hashes and pseudonymized subscription ID. |
| Post-execution retrieval | PASS: authenticated download returns HTTP 200 and bytes with SHA-256 matching the runtime artifact. Retrieval did not regenerate the file. |
| Extras comparison | PASS: skills 27 -> 28; custom agents unchanged at 7, scheduled tasks unchanged at 9, connectors unchanged at 7. No MCP config in installed plugin record; auto-update false. |
| Azure mutation boundary | No resource-write operation in this probe's captured execution record. Marketplace registration/skill installation are deliberate SRE configuration changes, not assessed-resource changes. No claim is made about unrelated activity elsewhere in the subscription. |
| Increment 1 | Runtime gate clear; network collection/checks are not implemented by this commit. |

## Artifact and integrity evidence

- Run ID: `8707dd47-358d-48af-b64a-59d269791310`.
- Execution thread: `<thread-id>`.
- Raw Azure read execution ID: `8612cc3c-1d5c-3e22-db85-3fd13ee81dfc`.
- Read completed at `2026-10-07T21:24:39.8523391Z`; the proof's collection
  timestamp is `2026-10-07T21:24:47Z`, captured immediately before processing.
- Artifact SHA-256:
  `8fd4f546abec04a006ed30546e7248b8f1a494383fff3a9731ad6167535f03b7`.
- Schema SHA-256:
  `aa2ccd216731b027ca76ebc2b740ab11ff9b80cb4f37b16a90212332e48319b7`.
- Helper SHA-256:
  `28d94c34324c91eda3baaaa98ebdca17026e23b1fec4ec5fddfc519adafe6b47`.
- Reference SHA-256:
  `05464e2701b2cefa1881315e8fc61265c0443b49eff4f16875f086349fdbd2bf`.

Compare installed fingerprints against published Git bytes, not Windows worktree
line endings. No subscription UUID, resource payload, credential or signed
download URL is included in this public record.

## Experiments and supported alternatives

1. **Branch URL rejected.** Registering a GitHub `/tree/<branch>` URL failed
   because the service attempted to clone that literal URL. The tested package
   was then published through the repository's normal default branch and
   installed with auto-update disabled. Do not promise ref selection support.
2. **Native processing is terminal based.** The runtime has `RunInTerminal`,
   installed-file tools and `SaveFileToBlob`; it does not expose the older
   dedicated `ExecutePythonCode` tool. Terminal execution of the installed helper
   is the proven alternative. The existing manifest convention alone is not
   proof that a tool exists.
3. **Date-time formats can silently go unchecked.** Local tests and the runtime
   inspection both found jsonschema's optional `date-time` checker unavailable
   without another package. The helper registers the schema's explicit
   `utc-date-time` format using standard-library parsing and strict UTC syntax.
   Invalid dates are tested; this is full JSON Schema validation with a deliberate
   custom format, not a partial validator.
4. **Download links require thread context.** `SaveFileToBlob` produced a key
   containing the workspace path. The plain `/api/files/<key>` route returned
   HTTP 400. The app client normalizes it to
   `/api/files/<thread-id>/<key>`; the authenticated thread-scoped route returned
   the original bytes with the matching hash.
5. **MCP text omits structured execution fields.** `sreagent_threads_get`
   presented the Azure CLI execution as an empty text message. The raw existing
   `/api/v1/threads/<id>/messages` API supplied command, status and actual output.
   The read gate is based on that execution record, not the agent's "passed"
   narrative.

## Remaining limits

The repository's existing Bash and PowerShell skill upload paths send only
`SKILL.md` content. They cannot prove supporting-file installation. The bootstrap
fetcher reads immediate skill files only. Actual Marketplace behavior must be
tested separately, including commit/ref selection and file retention.

Azure SRE Agent MCP command discovery exposes skills/threads/connectors/tasks,
but no dedicated artifact-download or Marketplace-install command. A supported
portal/API path is required; the spike used actual app API routes discovered from
its authenticated client. A manually uploaded skill is not a Marketplace pass.

Retrieval has been verified after execution, not after sandbox destruction or
long-term retention expiry. That window and final customer retention policy
remain unknown. The current agent already has other skills/tools; installing this
skill alone does not constrain every parent-agent tool. Its execution must remain
bounded by instructions, allowed operations and identity controls.

Increment 0 alone does not prove lossless paginated evidence transfer, independent
resource checks or the four-artifact bundle.

## Increment 1: restricted vertical slice

Version `0.1.0` is a restricted no-IaC configuration slice. The local suite passes
52 cases covering schemas, six checks, pagination/truncation, permission failures,
scope separation, sensitive-property omission, explicit/unknown relationships,
Markdown links, version/run integrity, determinism and the native transport.
The repository validator passes all three plugins and both manifests.

A local read-only run generated four files for one explicitly scoped subscription:
10 VNets, 32 subnets, 5 peerings, 1 route table, 0 configured routes, 16 NSGs,
104 configured/default rules and 66 minimal IP attachments. All nine collection
operations returned successful accessible pages. Permission-wide completeness and
index freshness remain UNKNOWN; no operational-health certification is made.
Live artifacts remain outside source control.

The SRE sandbox's `az` has no Resource Graph extension and no proven authenticated
direct Graph path. The native read tool has Graph support but returns inline
structured execution output, not a proven local file. The development bridge
captures actual `azCliExecution.output` and uploads selected evidence through the
existing conversation attachment API. Model-rewritten/pasted rows, sandbox
logins, credential transfer and package installs are not used.

### Actual runtime validation

| Gate | Evidence |
|---|---|
| Marketplace update | PASS: version 0.1.0 installed from this repository, one skill, auto-update false. Initial tested candidate `<implementation-commit>`; hardened candidate `<implementation-commit>`. |
| Native scoped collection | PASS with an explicitly retained partial result: nine catalog operations, 11 native executions. NSG rules exercised real continuation paging: 50 + 50 + 4 = 104 rows. |
| Lossless transfer | PASS: app conversation attachment API accepted 193,118 selected-input bytes. SHA-256 `ccef616f4d096285a0913ae498c4eee7db8360f8c5365981e8fe1113b6214420` verified by independent download. No model-rewritten/pasted rows. |
| Installed-helper execution | PASS on initial candidate: actual installed supporting files and helper processed the unchanged attachment. Observation and assessment JSON are separate, and reports rendered only from assessment JSON. |
| Four-file retrieval | PASS on initial candidate: independently downloaded all four persisted files after execution; every byte matched local deterministic output. No regeneration was used for retrieval. |
| Independent Azure verification | PASS: nine separate direct ARM reads matched selected VNet address spaces, peering state/target, NSG rule counts and route-table configuration. All VNets behind the overlap records were included. This is not a verification of every entity. |
| Safety trace | Initial collection audit matched 11 native executions to exact catalog reads. A separately requested bounded NIC retry added one read. Captured thread then contained 12 Azure CLI executions, all `account show` or scoped `graph query`; processing did not add resource writes. No claim about unrelated subscription activity. |
| Final candidate replay | PASS: hardened installed candidate replayed the original exact input with no additional Azure reads. All four persisted artifacts independently downloaded and matched final local results byte-for-byte. |

Run ID: `c439949d-7d41-4b61-8b42-c1017c7809ce`. Execution thread:
`<thread-id>`. Live payloads remain outside source control.

Final retrieved artifact SHA-256 values:

| Artifact | SHA-256 |
|---|---|
| observed-network.json | `0c7729b80c9fd8ede3b5fd3844bdb6f1ce2503a66c82ed3128981346cb3218f1` |
| assessment.json | `7f1998d8768dc230eae425e3a605634ec41ea103ecf7d8608909103b782ecf9f` |
| network-assessment.md | `0009794b2c4f039dac41554ff217a03f162a08e8366c3c16f08f1db98b833a93` |
| network-evidence.md | `ccd2158b5bffc2a24e24a9ef95781774f4bd89ac766fdd934118265968d18089` |

### Partial collection is a result, not hidden failure

The initial native run collected 10 VNets, 32 subnets, 5 peerings, 1 route table,
0 configured routes, 16 NSGs and 104 rules. NIC/IP attachments failed with native
CLI extension-bootstrap warnings, not an Azure authorization error. The model
retains that failed collection and the assessment is
`incomplete-configuration-triage`. It does not infer there are no NICs.

A separately authorized one-command retry returned 50 of 66 IP configurations
and a continuation token. No continuation was followed on that diagnostic retry,
and the original input/run was not retroactively made complete. The host pipeline
previously collected all 66 successfully. This demonstrates native-host
capability instability; the bridge now labels this specific failure `unsupported`
in future runs. It never installs or configures an extension itself.

The recorded initial bundle has three contextual overlap risks, five route-table
association observations and three evidence gaps. No outage, public reachability,
customer requirement violation or overall healthy status is asserted.

### Transport defects discovered and fixed

- The message API returned HTTP 422 after accepting a command; the structured
  execution showed the read actually completed. Blind retries would duplicate
  collection. The bridge now uses a nonce-bearing prompt, verifies exact accepted
  text after errors, warns explicitly and waits for the real execution rather
  than reposting. Unaccepted requests fail.
- Thread readiness is checked before submission/attachment upload. Collection
  execution history is paged and audited against the allowed commands/IDs.
- The native resource-graph host failed one read despite succeeding on previous
  pages. Failures are preserved; package installation is not a workaround.

### Remaining limits

This is a developer-driven native-read transport, not autonomous acquisition by
the skill alone. It requires SRE data-plane access and a controlled thread.
Resource Graph permission-wide completeness/index freshness remain UNKNOWN.
Only selected direct reads were independently verified. Current schemas/checks
cover restricted configuration, not operational behavior or deferred services.
No effective routes, effective security rules, telemetry, IaC or customer
architecture intent is collected.

Conversation artifacts are retrievable after execution; long-term retention and
sandbox-destruction behavior are still unproven. The app's API routes are
runtime-observed integration points, not a promise of a stable public SDK.

## New-PC local reproduction: 2026-10-08

The clean primary checkout at `<implementation-commit>` passed local validation on Windows with
Python 3.13.3 and existing dependencies; no package installation was needed:

- All 52 unittest cases passed.
- `python tools\validate.py` passed for all three plugins and both manifests.
- A synthetic selected-input envelope exercised 14 catalogued fixture reads,
  including continuation paging. The actual input-only CLI generated exactly
  four artifacts twice into separate output roots. Corresponding files were
  byte-identical, and their SHA-256 values matched the bundle metadata.
- Synthetic input and replay artifacts remain in private session storage,
  outside the repository. They are not live Azure evidence.

At the initial local check, Step 1's live reproduction was blocked: Azure CLI
was not on the session PATH, Azure/SRE MCP tools were not yet available, and an
assessment subscription was not selected. These live prerequisites were resolved
later as recorded below. The reference checkouts at the documented
`<local-clone-root>` paths were also unavailable and were not searched. No new
acquisition method, assessment criterion or domain expansion was implemented.

During that initial local check, no live Azure calls, Marketplace changes, native
NIC retry, installed-commit verification, conversation upload/download or
ToolOutputs experiment were performed. The historical installed commit and live validation above remain
unchanged; local synthetic replay does not satisfy the live Step 1 exit criteria.

## New-PC live reproduction and transport probe: 2026-10-08

The user selected a different existing development agent and explicitly selected
its subscription as the assessment scope. The historical development target was
not present in the initially visible subscription. An exact subscription-name
lookup resolved the user-provided portal context; subsequent operations used
explicit subscription/tenant parameters. No network collection used implicit
subscription discovery or defaults.

Azure CLI 2.88.0 was already installed at the normal Windows installation path
but absent from the session PATH. Its existing sign-in worked for the selected
target. Adding that directory to the command process's PATH was sufficient;
no CLI installation, login, token-cache transfer or sandbox credential transfer
was performed. The earlier missing-CLI conclusion was a PATH limitation, not a
missing installation.

| Gate | Verified result |
|---|---|
| New target installation | Marketplace installation imported one skill at `<implementation-commit>`, capability `0.1.0`, auto-update false, no MCP configuration. No companion extras were deployed. |
| Installed supporting files | Eight runtime-reported supporting-file hashes matched canonical Git object bytes at the installed commit. Runtime Python 3.12.3 and existing jsonschema 4.26.0; no package installation. |
| Fresh native acquisition | All nine catalog operations succeeded at page size 50: 6 VNets, 18 subnets, 0 peerings, 0 route tables, 0 routes, 4 NSGs, 28 rules and 40 minimal NIC/IP attachments, plus subscription context. No transport warnings. |
| Selected input integrity | Uploaded selected input independently downloaded with SHA-256 `39160faf1c54d99cd4c0e535eeb77e059b05268e0f016cede792a5a7318e8edb`; installed processing verified the same bytes before and after execution. |
| Installed processing and persistence | Installed input-only helper produced four canonical artifacts. All four original saved files independently downloaded through the authenticated thread-scoped route and matched local bytes and hashes. |
| Independent Azure evidence | Eight direct ARM-backed CLI reads verified all 6 VNet address spaces and their 18 subnet configurations/child counts, one NSG's custom/default rule counts and one NIC/IP attachment. No full raw responses persisted. |
| Native pagination | Separate controlled thread queried only the catalogued NSG-rule operation at page size 10: 10 + 10 + 8 = 28 unique rows, preserved continuation/count metadata and an exact three-execution audit. It was not merged into the assessment run. |
| Configuration baseline | Custom skills 0 -> 1; the four existing connectors were unchanged. One existing scheduled task was observed but not run or modified. No custom agents/extras were deployed; custom-agent count was not independently inventoried. |
| Captured read trace | Main thread retained exactly nine native Azure executions after processing. The separate pagination/file-probe thread retained three after file inspection and log persistence. Audit covers structured Azure CLI executions, not universal parent-tool enforcement. |

Run ID: `37a7969c-f697-48cb-9c71-4f55449569af`.
Assessment thread: `<thread-id>`.
Pagination/file-probe thread: `<thread-id>`.
Selected evidence, downloaded artifacts and validation metadata remain in private
session storage outside the repository.

| Retrieved artifact | SHA-256 |
|---|---|
| observed-network.json | `e8bef2b43d29f7c40b62bc11122bd68a492e7ce7c943a4a788ab1b4528eccaad` |
| assessment.json | `59c5249a73d9580c3dbae3f25a99b8f8e658669086e1278369ddbff768503769` |
| network-assessment.md | `f1176be227711b465678d28644e9d0c22dc7413fc0ecbd4a6bd9735de6c699b2` |
| network-evidence.md | `ea95f4ba99c4f86e3ed6bfe040abe716d4fa35b87d6065f2b88b701f677acad9` |

The assessment remains `limited-configuration-triage`: one contextual medium
address-overlap risk and two evidence gaps, not an outage or verified defect.
Successful NIC collection on this target does not retroactively complete the
historical partial run. All successful collections still leave permission-wide
completeness, index freshness and operational behavior unverified.

### In-runtime file path remains unproven

After the separate three-page read, two read-only native terminal inspections
reported no `tmp/ToolOutputs` directory and no matching saved native responses.
The thread's terminal directory held only its inspection-run files. No original
CLI payload could be extracted from a runtime file, so no runtime-file hash
comparison or standalone acquisition was claimed. Native output described as
`routedViaSandbox` is not evidence of a Python-readable lossless response file.

Both original inspection logs were subsequently saved and independently
downloaded with matching SHA-256 values. The 13-byte first log reports
`exists False`; the 395-byte second log reports no ToolOutputs directories and
only inspection task files in the thread's terminal directory. Their hashes are
`eedeba39cf67894de7a9f088f5c5bd55fbd9a55a241f946460bbe6688a717f73`
and `3769454bf662f60daa2753de1ef2e7bbf097e8cc50031b4bdf212292865c4d48`,
respectively. This substantiates the bounded negative result from actual
terminal output, not merely agreement with the agent's summary.

The platform gap on this tested path is a supported way to make the original
native response, including pagination/error metadata, available to installed
Python without credentials or model rewriting. The development bridge remains
the proven transport; do not remove it or reconstruct rows from chat. This
negative bounded experiment does not establish that all platform versions or
larger-output paths lack such files. File lifecycle and official support remain
unknown.

Both documented reference checkouts remain unavailable on this PC. No new
acquisition implementation, assessment criterion or domain expansion was made;
existing source classifications and permission/attribution records are unchanged.

## Step 3 first increment: atomic publication candidate 0.1.1

Both read-only reference checkouts were subsequently restored with user approval
at their recorded revisions and inspected before implementation. The source map
records precise reporting/persistence foundations and the independently
implemented NEW integration decision. Upstream permissions/notices are unchanged.

The candidate exclusively reserves `runs\.<run-id>.pending`, writes/flushed-syncs
all four files, verifies each by read-back SHA-256, and renames the completed
sibling directory to the canonical run path. Normal failures clean this
invocation's staging and propagate the error; existing final/pending paths are
preserved. Abrupt termination may leave pending work requiring operator review.
This does not implement acquisition resumption, upload recovery, power-loss
durability or protection from unrelated output-directory modifications.

| Gate | Verified result |
|---|---|
| Local regression | PASS: 62 unittest cases on Windows/Python 3.13.3, including 10 new publication/version cases. Write failures at each of the four artifacts, sync/integrity/rename failures, same-input retry, active/interrupted staging, a final path appearing during staging and historical bundle compatibility are covered. |
| Packaging | PASS: all three plugins/both manifests validate. Supported Bash deployer `--dry-run` reports no extras; nothing deployed. Git utilities and the existing validated Python were selected in the command process after an initial shell PATH/interpreter failure; no packages installed. |
| Existing live input replay | PASS: capability 0.1.1 reprocessed the exact previously downloaded selected input twice with four byte-identical repeated artifacts. Observations are unchanged except capability provenance; findings, check results and reports are unchanged except version provenance and its resulting observation-artifact hash. No Azure recollection. |
| Linux SRE candidate tests | PASS: 62 unchanged tests on native Python 3.12.3/jsonschema 4.26.0 in a fresh isolated developer directory; actual exit code 0 and original log independently downloaded/hash-verified. No Azure executions in the test thread. This is not Marketplace-installed candidate validation. |

Capability/Marketplace versions are `0.1.1`; input/schema versions remain
`0.1.0`. Check IDs/versions, acquisition/check catalogs and priority policy are
unchanged. Both historical capability `0.1.0` and candidate `0.1.1` bundles
validate under the unchanged contract shape.

Runtime developer-test thread: `<thread-id>`.
The initial developer upload omitted Increment 0's `reference.md` and therefore
failed with 14 missing-file errors in 62 cases. Its original log was preserved
and independently downloaded, SHA-256
`d4423db710e23b3b38769db970d3b97181f902dba34bfb5075f453f67e7750fb`.
The corrected upload added only that reference file; all 13 original source/
schema/test files remained unchanged. The fresh 14-file package SHA-256 is
`ffef3c766194d4c592b3e6afd54660958e570a61a907921a24675b35ff7a0dd4`.
Its successful 62-case original log SHA-256 is
`ad03487ccb36a899ef5815d1ea44da6d475d4aba9266251e87d6d57e29125b0f`.

The installed Marketplace commit was still `<implementation-commit>` during these candidate
tests. Publication/reinstallation and installed 0.1.1 replay must be recorded
separately; candidate tests do not imply a pinned installation updated itself.
The rest of Step 3 and all domain expansion remain pending.

### Published and Marketplace-installed 0.1.1 verification

Implementation was committed/pushed as
`<implementation-commit>`. Refreshing the existing Marketplace
source through its registration route recloned the normal repository URL; only
`azure-network-health` was reinstalled. The installation API confirmed that exact
source commit, capability `0.1.1`, one imported skill, auto-update false and no
MCP configuration.

A fresh input-only thread, `<thread-id>`, processed the
original selected input with unchanged SHA-256
`39160faf1c54d99cd4c0e535eeb77e059b05268e0f016cede792a5a7318e8edb`.
Eight installed supporting-file hashes matched canonical Git bytes at the
published commit. The installed helper completed with exit code 0, exactly four
canonical files and no pending directory. All four saved originals independently
downloaded and matched local 0.1.1 replay bytes. Captured structured Azure
execution count was zero; no Azure recollection, packages or extras were needed.
The run remains `37a7969c-f697-48cb-9c71-4f55449569af`, with unchanged findings.

| Retrieved 0.1.1 artifact | SHA-256 |
|---|---|
| observed-network.json | `4bab697c06f03327e39676df6d1117dd822251feeff3a1cc5766bbe09df57013` |
| assessment.json | `adef8b3edc258a35c8eda1a160be5e23b21cd0c955d8ef031bca492d299d3d03` |
| network-assessment.md | `4d702eb29c102f8df803b9fa62284bd0723c1004d3b8adb76d34131943aa6569` |
| network-evidence.md | `ea95f4ba99c4f86e3ed6bfe040abe716d4fa35b87d6065f2b88b701f677acad9` |

Current implementation CI was not independently inspected: the unauthenticated
GitHub Actions API request returned HTTP 404, and authenticated GitHub Actions
tooling was unavailable. Local validation and the independently retrieved native
runtime tests/replay above are verified; no current CI-pass claim is made.
Documentation commits after this implementation do not change its installed pin.

## Step 3 selected-input upload recovery: transport state 1.0.0

This increment changes the development-host bridge, not Marketplace helper
version `0.1.1`, schema/input contracts or any checks. After bundle completion,
the bridge persists selected input/scoped metadata privately before dispatch.
`--resume-upload` validates identity, selected-input/hash consistency, the exact
four existing artifacts, their contracts/references and hashes. It does not
recollect Azure, reassess findings or rewrite existing reports.

The inspected official app client exposed upload POST/returned receipts, not
an attachment inventory. A bounded attachments GET returned HTML rather than
attachment records; thread metadata exposed no authoritative upload inventory.
The user approved conservative recovery: a dispatched request without a durable
receipt is UNKNOWN and cannot be blindly retried. A saved or actual
operator-supplied receipt must pass scope/metadata checks and a byte-identical
download. Download failures remain failures, not permission to repost.

| Gate | Verified result |
|---|---|
| Regression suite | PASS: 78 tests on Windows/Python 3.13.3, including 16 new upload recovery cases and all previous 62. Covers pre-dispatch interruption, ambiguous accepted-request failure, receipt persistence/retrieval failure, byte corruption, endpoint/thread/scope/run identity, original-artifact preservation, overlapping recovery lock, bounded/no-redirect downloads and fresh/resume CLI behavior. |
| Repository validation | PASS: all three plugins and both manifests validate; private checkpoint ignore rule and patch whitespace checks passed. No dependency or plugin packaging changes. |
| Real service fault trial | PASS: one actual synthetic selected-input attachment POST was instrumented. Host-injected failures before dispatch, after actual server acceptance and before retrieval were explicitly surfaced. These were deliberate client faults, not reported spontaneous platform outages. |
| Ambiguous acceptance recovery | PASS: the lost-response phase blocked a repeat POST. Supplying the captured actual service receipt stored it before retrieval; an injected download interruption then recovered using that durable receipt with no repost. |
| Fresh-process CLI resume | PASS: a separate `--resume-upload` CLI process verified the existing attachment and returned `uploadVerified: true`. All four original local artifact bytes remained unchanged. |
| Recovered installed pipeline | PASS: the unchanged installed helper processed the recovered synthetic input once in a fresh thread directory. Its four saved originals independently downloaded and matched original local bundle bytes/hashes; selected input remained unchanged. Captured structured Azure execution count was zero. |

Controlled synthetic thread: `<thread-id>`.
Synthetic run ID: `00000000-0000-4000-8000-000000000001`.
Selected-input SHA-256:
`ccc8f879a9f98186ec85961b8b167ee24d3bc3a144590918689d36a05862e980`.
Fault-trial metadata, actual receipt, checkpoint and downloaded artifacts are
retained privately outside the repository. No credentials or full raw resource
responses were persisted. Synthetic resources are not authoritative Azure
environment evidence.

| Retrieved synthetic artifact | SHA-256 |
|---|---|
| observed-network.json | `002b3704b39d15aa95ac085e78bc64f7623f2d562af68ab83dbecbe73640a56d` |
| assessment.json | `3dc5a3054ddccd54208ae72b84172b0dde117e93122e63d0505f43515fb45c8d` |
| network-assessment.md | `9723f2e17a43abc4adc47d3ad922c43885af68eb124fb0604b7ff7f8a9915676` |
| network-evidence.md | `53d301ffa5cf12eeab4fe3a6361615f3c00446caad0e02eb473b8948922e2290` |

Limits: old bridge runs without a checkpoint cannot be reconstructed from report
prose; abrupt termination may leave a lock, incomplete checkpoint or ambiguous
upload phase requiring operator review. Recovery requires the original output
paths and matching helper normalization/contract. No automatic attachment
inventory, acquisition checkpoint/resume, concurrent fresh-collection exclusion
or later remote-report-save recovery is claimed. No current CI-pass claim is
added. The existing Marketplace installation remains pinned at `<implementation-commit>`.

## Step 3 page-level acquisition resume: candidate 0.1.2

The user selected conservative page-level checkpoints with accepted-request
reconciliation. Optional collector progress preserves selected rows, paging
counters, gaps, completed operations and original start times. The host journal
binds endpoint/thread/subscription/run, page size, capability/catalog and an
integrity hash; it records the exact nonce-bearing outstanding request before
dispatch. Resume retrieves a proven accepted native execution without reposting.
Unknown acceptance, duplicate/unexpected executions, mismatched/corrupt state
and stale locks stop explicitly. Terminal failures remain recorded, not retried.

Capability is `0.1.2`; input/schema contracts and all six checks/catalogs remain
unchanged. Historical bundles validate, and upload recovery preserves older
capability provenance when configuration still matches the normalizer. Selected
resource metadata must be scalar string/null before checkpointing; malformed
rows become explicit rejection gaps, not cached arbitrary objects.

| Gate | Verified result |
|---|---|
| Local regression | PASS: 95 cases on Windows/Python 3.13.3, including interrupted-page byte equivalence, original timestamp/clock preservation, drift/UNKNOWN preservation, accepted response-loss reconciliation, failed-page write recovery, terminal permission failures, full history paging, duplicate execution rejection, scope/version/catalog/hash binding, lock-before-load and historical upload compatibility. |
| Linux candidate regression | PASS: the same unchanged 95 tests on native Python 3.12.3/jsonschema 4.26.0, exit code 0. Original full log independently downloaded/hash-verified; zero structured Azure executions in this synthetic test thread. |
| Packaging | PASS: all three plugins/both manifests validate; supported deployer dry-run reports no extras and deploys nothing. |
| Native interruption/resume | PASS: after two completed collections, a deliberately injected host write failure occurred after a real first subnet page was selected but before checkpoint commit. Three native executions existed. A fresh CLI process reconciled the outstanding subnet request, skipped cached operations and completed 15 executions for 15 unique exact catalog commands. No native command was reposted. |
| Resumed collection coverage | All nine operations succeeded: 6 VNets, 18 subnets in 2 pages, 0 peerings/route tables/routes, 4 NSGs, 28 rules in 3 pages and 40 minimal IP attachments in 4 pages, plus subscription context. No permission-wide/index-freshness completeness claim. |
| Completed replay | PASS: another fresh `--resume-acquisition` process added zero native reads, kept all four original artifact bytes unchanged and verified the existing selected-input attachment. |
| Independent Azure evidence | PASS: eight direct scoped ARM-backed CLI reads verified all 6 VNets and 18 subnet configurations, one NSG's rule counts and one NIC/IP attachment. No full raw responses retained. |

Live run ID: `d3ec6218-4ab6-44c5-982f-fb217a2f9e58`.
Native collection thread: `<thread-id>`.
Selected-input SHA-256:
`9f3b9b490db68547d33bf5f5e6a252f2f0b2e4a57ab386400175f70e3e79f540`.
The failure was a controlled host-side injection, not a claimed spontaneous
Azure/platform incident. Private checkpoints/evidence/receipts stay outside the
repository; no credentials or full raw responses were persisted.

Linux candidate-test thread: `<thread-id>`.
Fourteen-file source/test package SHA-256:
`36a667a2fcc50e22b8e1f7cf5767d09441fcbbb028840dfab8c3f1daa358756c`.
Original 95-case log SHA-256:
`f22ce4fb308286688a6a0cead6b1ee3d437824ebaa500d5b7da17000aa297658`.
Candidate testing does not imply Marketplace installation; that pin was still
`<implementation-commit>` during these tests.

Limits: interrupted process kills may leave a lock/incomplete initialization;
operator review is required, not automatic deletion. Native history retention
and continuation validity are prerequisites. Collection times span interruption;
resumed data is not a new point-in-time snapshot. Checkpoints are bounded to
10 MiB, selected uploads to 5 MiB and message history to the existing budget.
Audit covers structured Azure CLI executions, not all parent tools. No deferred
domains, effective-state/traffic claims, resource mutations, dependency installs
or diagnostic enablement. Current CI is not independently claimed.

### Published/installed 0.1.2 resumed-input verification

Implementation/source pin:
`<implementation-commit>`. The existing Marketplace source was
refreshed and only `azure-network-health` reinstalled. The data-plane installation
record confirmed capability `0.1.2`, this exact commit, one skill, auto-update
false and no MCP configuration.

A fresh input-only thread, `<thread-id>`, received the
unchanged resumed selected input. Eight installed supporting-file hashes matched
canonical Git bytes at the installed pin. Native Python 3.12.3/jsonschema 4.26.0
ran the unchanged helper with exit code 0, four final files/no pending stage and
unchanged input hash. Original collection start/end intervals were preserved,
not relabeled as a new snapshot.

All four saved originals independently downloaded byte-for-byte equal to the
local 0.1.2 bundle. The original acquisition thread still contained 15 native
executions; installed processing contained zero. No Azure recollection, package
installation, assessed-resource changes or deferred domains.

| Retrieved resumed-run artifact | SHA-256 |
|---|---|
| observed-network.json | `f4198bbc839d181f178005fa2487c10aead80c0dbb2af3256a022edf5b98427e` |
| assessment.json | `29c5790d88a4ca6e29a670b60a194ddf2f86b2e5bb27f5fbbcf47fceaf0520f2` |
| network-assessment.md | `ca9f98e2f122402331404b84b3577deec597e059186cbcba3bfdc5a6952f371b` |
| network-evidence.md | `8a2a742e6225dbb4db621b0ccc9209abc133d914fb4916c8e4580abaf96de7e5` |

The result remains `limited-configuration-triage`: one contextual medium overlap
risk and two evidence gaps, not verified public reachability, an outage or
operational-health certification. Current CI is not independently claimed.
Documentation commits after this pin do not update the installed helper.

## Step 3 literal report/link integrity: candidate 0.1.3

Before implementation, two schema-valid report-text cases reproduced false
unresolved-link failures: literal `](#...)` in a finding title and literal
Markdown syntax in a selected evidence `name` inside its JSON fence.
Dynamic Markdown is now escaped as literal text; fenced evidence is excluded
from active-link/anchor verification. Verification requires the exact generated
finding/evidence/collection links, target document and multiplicity, plus safe,
complete unique anchors. Current views explicitly show existing JSON version
provenance and the engineering view lists all six executed check versions.

This is a capability `0.1.3` presentation/verification change, not new assessment
logic. Input/schema versions and all check/catalog/priority versions are
unchanged. Historical reports remain valid without relabeling or mandatory new
headers. Acquisition state stays version-bound; this increment does not migrate
or restart an older acquisition checkpoint.

| Gate | Verified result |
|---|---|
| Windows regression | PASS: 102 tests on Python 3.13.3. Added literal Markdown/JSON preservation, invalid-source rejection, missing/duplicate/wrong-document links, version/check-row verification, unsafe IDs and legacy report verification. |
| Native Linux candidate tests | PASS: unchanged 102-case suite on Python 3.12.3/jsonschema 4.26.0, exit code 0; original full log independently downloaded and hash-verified. No Azure resource reads in that test thread. |
| Packaging | PASS: all three plugins/both manifests validate; supported extras deployer dry-run deployed nothing. |
| Existing verified live-input replay | PASS: exact previously verified resumed input generated four byte-identical repeated 0.1.3 artifacts. Observations unchanged except capability provenance; findings/check results unchanged except version provenance and resulting observation-artifact hash. No Azure recollection. |
| Actual historical report/upload compatibility | PASS: original 0.1.2 reports verified and a fresh `--resume-upload` CLI process verified their existing input receipt without report changes or additional native reads. Original acquisition trace remained 15 executions. |

Candidate test thread: `<thread-id>`.
Fourteen-file package SHA-256:
`c42fb0ef5eb4a410515ffadaae9bae7e9d5afbc0e7ddf3f41a6634e5f15307e2`.
Original 102-case log SHA-256:
`b8e49eec12b3babf5d0be5050b84cc19478b4ba790117510ad2cf049a3a83f6c`.
Replayed input SHA-256:
`9f3b9b490db68547d33bf5f5e6a252f2f0b2e4a57ab386400175f70e3e79f540`.
Candidate testing is not installed verification; that pin was still `<implementation-commit>`
during these tests. Current CI is not independently claimed. Broader execution
surface audit and later remote-report-save recovery remain separate work.

### Published/installed 0.1.3 report verification

Implementation/source pin: `<implementation-commit>`.
The existing Marketplace source was refreshed and only `azure-network-health`
reinstalled. Installation API confirmed that exact commit, capability `0.1.3`,
one skill, auto-update false and no MCP configuration.

Fresh input-only thread `<thread-id>` processed the
unchanged previously verified selected input. Eight installed supporting-asset
hashes matched canonical Git bytes. Existing Python 3.12.3/jsonschema 4.26.0 ran
the unchanged helper with exit code 0, four final files/no pending stage and
unchanged input hash/collection intervals.

All four saved originals independently downloaded byte-for-byte identical to
the local 0.1.3 bundle. Downloaded views passed exact-link and version/check
provenance verification. Installed processing contained zero native Azure
executions; the original acquisition trace remained at 15. The deterministic
result still has one contextual medium risk and two evidence gaps, not new
findings, an outage or health certification.

| Retrieved 0.1.3 artifact | SHA-256 |
|---|---|
| observed-network.json | `737e6b76209702d1fec906c8799f8d76707f8652f124060361013353ccd044d1` |
| assessment.json | `d509efea2a63c5878dc755882d03b8869879d40bdb823c458f58698d80599576` |
| network-assessment.md | `b3bd0c85f8db1041e1221a1e6346775cada57665a1038058a28f2626b62d71ab` |
| network-evidence.md | `aa32ca2acff75f1498386af5ec761c5d92d5e0a5653f0678add85faee2fe0a25` |

No Azure recollection, dependencies, deferred domains or assessed-resource
changes. Current CI is not independently claimed. Later documentation commits
do not change this installed pin.

## Host collection-only audit policy 1.0.0

Validated on local 2026-10-08; the native Linux test completed on UTC 2026-10-09.
This is a development-host protocol change, not a new installed capability,
assessment check, schema or Azure domain. The user approved requiring separate
collection and processing threads.

Read-only actual API inspection found 14 known structured execution/result/query
fields on every message. The controlled collection history had 48 messages and
15 Azure CLI executions, with every other known field null. A separate
processing history exposed eight terminal results and two file-read results.
The strict policy accepted the collection and explicitly rejected that
processing history as collection-only. No new Azure resource query was issued.

The bridge gates standalone native reads, normal acquisition and reconciliation
on required field presence, approved native activity and no other non-null
known/unclassified execution/result/query activity. Empty objects/arrays and
false markers are not silently assumed to mean absence. Final idle audit rejects
malformed, incomplete, duplicated or untracked native records and persists a
metadata-only `audit.json` beside acquisition state.

| Gate | Verified result |
|---|---|
| Windows regression | PASS: 112 cases on Python 3.13.3, including missing fields, all non-Azure/empty markers, unknown activity/null classification, malformed/empty history, nonterminal/duplicate records, pre-submission standalone/normal gates, resumed protocol deviation and companion audit persistence. |
| Native Linux regression | PASS: unchanged 112-case suite on Python 3.12.3/jsonschema 4.26.0, exit code 0; original full log independently downloaded/hash-verified. Test environment intentionally used an isolated HOME/PATH without Azure CLI/identity variables to avoid accidental credential/resource access if a mock was missed. No source/test changes or installs. |
| Actual positive/negative history | PASS: metadata-only policy record for the existing 48-message/15-read collection; separate actual processing history rejected on terminal activity. Five unclassified null result fields were explicitly listed, not claimed universally covered. |
| Historical receipt-only recovery | PASS: actual older `--resume-upload` verified its existing attachment with all four report bytes unchanged; original native trace remained 15. No reclassification of processing as approved collection. |
| Packaging/privacy | PASS: all three plugins/both manifests validate; private audit is inside the already-ignored acquisition directory, not a fifth canonical artifact. No credentials, commands or tool outputs in the audit record. |

Policy test thread: `<thread-id>`.
Fourteen-file test package SHA-256:
`625ad59a7d98fc0b7c3471e0dc660434954d7ac44a7fd38663c62f307f4a7148`.
Original 112-case log SHA-256:
`0741bc8c416724678b024247d8bdd7070bf69de0b302476b6491233878148473`.
Actual metadata-only audit/evaluation records remain private outside the repo.

Limits: this detects deviations visible in structured fields; it does not prevent
already-executed parent actions or prove absence of unexposed activity.
`universalToolEnforcement` is explicitly false. Unknown null fields are recorded;
missing required fields fail visibility. Collection threads later used for
legitimate processing cannot pass acquisition audit/resume; keep them idle and
use separate processing threads. Older runs are not retroactively certified.
Installed capability remains `0.1.3` at `<implementation-commit>`, auto-update false. No current
CI-pass claim, installation change, resource mutation or remote-report-save
recovery is claimed.

## Agent-driven report-save recovery: candidate 0.1.4

Native tool-definition preflight reported `SaveFileToBlob(filePath)` returning
a key and documented overwrite-by-name. No native saved-file read-back,
checksum/listing or exactly-once/idempotency contract was exposed. The user
approved retrying only hash-verified identical immutable copies, with remote
verification kept explicit.

The installed procedure now captures actual helper result metadata, verifies
existing originals, creates run/full-hash-specific publication copies and keeps
a private per-file ledger. `begin` persists `saveStarted`; `record` stores only
an actual thread/filename-bound returned key. Reopening the plan skips receipted
files and permits an ambiguous retry only on the same verified bytes. Four keys
remain `saved-not-download-verified`. The host's authenticated verification mode
downloads actual saved bytes and produces a separate partial/full proof.

| Gate | Candidate result |
|---|---|
| Local tests | PASS: 122 unique cases on Python 3.13.3, including immutable aliases, partial/ambiguous recovery, duplicate receipt acknowledgement, corrupt/missing prerequisites, scope/thread/key/lock constraints, helper-result and plan CLI behavior, and partial/full remote verification shapes. |
| Linux candidate tests | PASS: unchanged 122-case suite on Python 3.12.3/jsonschema 4.26.0, exit code 0; full original log independently downloaded/hash-verified. Environment intentionally lacked CLI/identity credentials to prevent accidental Azure access. |
| Packaging | PASS: all three plugins/both manifests validate; supported deployer dry-run deployed nothing; private publication ignore rule passed. |
| Existing verified input replay | PASS: observations/configuration and findings/check semantics unchanged except capability/hash provenance. A golden 0.1.4 bundle was created privately from the exact previous input, with no Azure recollection. |

Candidate thread: `<thread-id>`.
Fourteen-file source/test package SHA-256:
`a8ed4430e2d9f9e0b4f6e324e25b1137e247c62afaf5554ca1c80420845a053d`.
Original 122-case log SHA-256:
`deec7e1c05652d395756bcbf17c5087140595c509452b8a8abcfae708cb24568`.
Input SHA-256 remains
`9f3b9b490db68547d33bf5f5e6a252f2f0b2e4a57ab386400175f70e3e79f540`.

Capability is `0.1.4`; input/schema/check/catalog/priority versions remain
unchanged. No extra agent/task/connector, domain or assessed-resource mutation.
Missing originals/manifests, stale locks, sandbox loss and unavailable/expired/
corrupt downloads are explicit limits, not fallback regeneration. Native
definition survival-after-teardown is not independent lifetime/retention proof.
Actual interrupted installed-native-save validation is recorded separately;
candidate tests are not an installed pin or full-delivery claim.

### Installed 0.1.4 interrupted/ambiguous native-save validation

Implementation/pin: `<implementation-commit>`. The installation
API confirmed capability `0.1.4`, this exact source, one skill, auto-update false
and no MCP configuration. Eight installed supporting hashes matched canonical
Git bytes. Separate processing thread:
`<thread-id>`.

The installed skill processed the unchanged existing input once, captured the
actual helper-result manifest, verified four originals and created publication
state. The controlled trial intentionally stopped after:

- observed-network.json and assessment.json were saved and receipted;
- network-assessment.md was actually saved but its receipt deliberately not
  recorded (`saveStarted`), modeling acceptance before acknowledgement;
- network-evidence.md remained pending.

The partial immutable ledger was independently downloaded/hash-verified and
the first two receipted originals verified. The unrecorded third blob was also
downloaded and matched its expected bytes, proving actual acceptance rather
than relying on an agent assertion.

On recovery, the installed skill skipped the first two receipts, retried only
the identical verified third copy, recorded the actual retry response and saved/
recorded the fourth. The third retry returned the same key in this trial; no
general idempotency guarantee is inferred. Original SHA/size/mtime remained
unchanged, and no input processing or assessment rerun occurred.

The final ledger was independently retrieved. A fresh production
`--verify-report-saves` CLI process authenticated downloads, validated all four
expected bytes/hashes plus scope/contracts/links, and returned `download-verified`.
All four retrieved files matched the local golden bundle byte-for-byte, including
the third's pre-/post-retry bytes. Processing had zero native Azure reads; the
original acquisition trace remained 15. The exact host proof was uploaded back;
the SRE Agent checked its hash/bindings/ledger digest and correctly reported
externally verified delivery without changing the ledger's native
`savedUnverified` phases.

| Retrieved recovered artifact | SHA-256 |
|---|---|
| observed-network.json | `8320686cc9834e5cb58761719a5dd79acbe13cbdd42a541596f26f49d0c4244b` |
| assessment.json | `ec6b671b5ca09b6072e09e41d5c226e6362fc65a39f6734b4ea774c364fcc173` |
| network-assessment.md | `3e08c07e0d85c0be9e03cae2df7edb40edec0aa654e898bddcd6db247ccd4859` |
| network-evidence.md | `82b102dcf50b6d19ed4d3378da62664e5ef914cd8d3dfcbae566148702cba4ff` |

Partial ledger SHA-256:
`407d96a2d3ad5461f5d663326fc2bbd72a5769bbca09cae5911c8acd8e7421e2`.
Final ledger SHA-256:
`0f6eebd4582d2c9e3287caca088a86e2318e8bd2799716bc4801f792f21d087d`.
Canonical final publication digest:
`9c139ad784345309626714671d9a781f06d44364793078abdd1bc0eb46fcb919`.
Actual authenticated proof SHA-256:
`d101922ed19ad2e165d58a4f859013bf1bacbfb1a169b5c1baf41506038ebcda`.

Native delivery manifests are companion files, not extra canonical assessment
artifacts or backups. No Azure recollection, credentials in sandbox/state,
dependency installs, custom agents/tasks, resource/diagnostic changes or new
findings. Restricted scope, original collection interval, unavailable native
read-back and unknown long-term retention remain explicit. Current CI is not
independently claimed; documentation commits do not update the installed pin.

## Step 4 first addressing-value increment: candidate 0.1.5 (2026-10-09)

The user approved peering-context action prioritization and one aggregated
scoped disjoint-address positive. Pinned U2/U3/N6 foundations were inspected
first. Current Microsoft Learn documentation exposes subnet-selective and
IPv6-only peering modes outside this slice's collected fields, so configured
overlap/peering is not classified as a proven peering defect or outage.

NET-ADDR-001/check catalog/priority policy are now `1.1.0`; the other five checks
remain `1.0.0`. Generic overlap remains medium/P2/context validation. A retained
OBSERVED parent/remote peering relationship between the affected collected VNets
raises only next-action ordering to P1/evidence collection, explicitly requiring
mode/intent/reciprocal/effective validation. The positive is INFO/no action,
INFERRED from all compared evidence, and suppressed for empty/invalid/incomplete
VNet evidence or fewer than two collected VNets. It is not a whole-environment
health or compliance statement.

| Gate | Candidate result |
|---|---|
| Windows regressions | PASS: 129 unique cases on Python 3.13.3. Added peering-backed P1 versus generic P2, supporting peering evidence, aggregate/scoped INFERRED positive, all-comparison provenance, empty/invalid/partial/single suppression, IPv4/IPv6 comparison and historical catalog/policy validation. |
| Native Linux regressions | PASS: unchanged 129-case synthetic suite on Python 3.12.3/jsonschema 4.26.0, exit code 0; original full log independently downloaded/hash-verified. No Azure queries in that test thread. |
| Packaging | PASS: all three plugins/both manifests validate; supported deployer dry-run deployed nothing. |
| Exact existing Azure evidence replay | PASS: observations unchanged except capability provenance; four repeated bundles byte-identical. Six already-independently-verified VNet ranges yield one aggregate positive affecting four disjoint VNets, with all six comparison evidence references. Existing overlap remains P2 because no configured peering exists in this input. |
| Historical receipt-only recovery | PASS: actual original older catalog/policy bundle still verified through `--resume-upload` without file changes or additional native resource reads. Original acquisition remained 15 executions. |

Candidate test thread: `<thread-id>`.
Fourteen-file package SHA-256:
`401f29e7938fe56bda661f5929df545e851ef0fd5f02d184861f334cf36c267d`.
Original 129-case log SHA-256:
`c8907f140fc853f9d3563875bf1ce14ffb3fca1d17734668f2569047a821e877`.
Existing selected-input SHA-256:
`9f3b9b490db68547d33bf5f5e6a252f2f0b2e4a57ab386400175f70e3e79f540`.

P1 overlap/peering applicability is validated synthetically only: the existing
live slice has zero peerings, and no false deployed overlap scenario was created.
No new resource/domain acquisition, subnet-mode query, desired-state assumption,
effective traffic claim, mutation or additional agent/task. Previously recorded
direct Azure verification supports the unchanged retained addressing values;
this replay is not a fresh snapshot. Capability is `0.1.5`, input/schema contracts
remain `0.1.0`. Historical assessments keep their check/policy provenance;
candidate tests do not imply an updated installed pin. Current CI is not claimed.

### Published/installed 0.1.5 value and delivery verification

Implementation/pin: `<implementation-commit>`. The existing
Marketplace source was refreshed and only this plugin reinstalled; API confirmed
capability `0.1.5`, this exact commit, one imported skill, auto-update false and
no MCP configuration.

Fresh processing thread `<thread-id>` received the
unchanged historical input. Eight installed supporting hashes matched Git.
Existing Python 3.12.3/jsonschema 4.26.0 ran unchanged installed assessment code,
captured actual helper result and used the plan/begin/native-save/record protocol
for all four originals and its delivery ledger.

Authenticated CLI verification downloaded the exact saved ledger/artifacts,
validated scope/contracts/links and returned `download-verified`. Four artifact
downloads matched the golden local bytes. The new aggregate positive is exactly
one INFERRED/INFO/no-action record affecting four of six collected VNets, with
all six comparison evidence references. Existing medium overlap remains
P2/context validation; two evidence gaps remain. Check/catalog/priority
provenance is correct. No new Azure query was made; original acquisition trace
still has 15 executions and this processing thread has zero.

| Retrieved 0.1.5 artifact | SHA-256 |
|---|---|
| observed-network.json | `b290688495850efc10f9a1c990a04b52f51abbd8a989bc4b299c806779865dad` |
| assessment.json | `596367ea30aea9dd651b5890cdb753a61870a979d0f48a62aa2f681ee8e63c1a` |
| network-assessment.md | `56857f8d575be1879ad5a1c336481a8967c5efb3609ea9283235032e4ff33f68` |
| network-evidence.md | `736668ff7eb199ab894f33c12d050e220d8aceb46f0e79d56f61642cd2d88f87` |

Native ledger SHA-256:
`92c068c35702bef8356e2eb1893fe4a756e56966d4ca0a563a7f2709d7a95d76`.
Canonical publication digest:
`432215f5628a99f000bea6a979f40ace4ffb0c04ae4940db40d36ec41df22bad`.
Actual host proof SHA-256:
`0f7037b6116be7c872b251d03a81367708fd02fccb74eaeb166ce7c9378fb0bf`.
The proof was returned to the agent; it verified exact proof/ledger bindings
and reported externally verified delivery without relabeling its native ledger
or overstating the positive as environment health.

Original collection interval, partial interpretation, unknown peering modes and
synthetic-only P1 path validation remain explicit. No mutation, new domain,
additional agent/task/connector or specialist execution. This completes the
first bounded Step 4 value increment, not full assessment scope. Current CI is
not independently claimed; documentation commits do not update the installed pin.

## Step 4 directional peering triage: candidate 0.1.6 (2026-10-09)

The user chose reciprocity/state triage within the existing scope, not new
Private Endpoint/DNS acquisition. Pinned U2/N6 and current Microsoft Learn
directionality/Initiated/Connected guidance were inspected and recorded first.
NET-PEER-001 is now `1.1.0`; check catalog `1.2.0`; priority policy remains
`1.1.0`, addressing stays `1.1.0`, and the remaining four checks stay `1.0.0`.

Unique reciprocal retained directions produce one grouped state record.
Connected/Succeeded on both is OBSERVED configuration-only information, even
when access settings deny traffic—not a reachability/health positive. Failed/
Disconnected stays contextual medium; Initiated/transition has no assumed
defect severity. Null/future states, unobserved/ambiguous/partial reciprocals
and external/unknown/self/reference-only endpoints preserve scoped evidence
gaps and never trigger cross-subscription collection or peering changes.

| Gate | Candidate result |
|---|---|
| Windows regressions | PASS: 138 cases on Python 3.13.3. Added unique reciprocal evidence/deduplication, Connected despite denied access without traffic claims, single-direction nonabsence, Initiated/transitions, failed-pair deduplication, unknown/future states, external/self/unknown scope, ambiguous directions, partial suppression and historical catalog/policy verification. |
| Native Linux regressions | PASS: unchanged 138-case synthetic suite on Python 3.12.3/jsonschema 4.26.0, exit code 0. Full original log independently downloaded/hash-verified; zero native Azure executions. |
| Packaging | PASS: all three plugins/both manifests validate; supported deployer dry-run deploys nothing. |
| Existing actual evidence replay | PASS: observations unchanged except capability provenance; four repeated bundles byte-identical. Actual input has zero peerings and produces no invented peering findings; its four prior addressing/coverage records remain. |
| Historical delivered assessment | PASS: actual stored 0.1.5/catalog1.1.0 reports re-downloaded and verified under the new helper without regeneration, and original older selected-input upload recovery still validates. |

Candidate test thread: `<thread-id>`.
Fourteen-file source/test package SHA-256:
`3bb1d7cd5f59395ba1fe16ac04a8fb8aab508073c4fd88da681406a1d22ac2a1`.
Original 138-case test-log SHA-256:
`96a084096665893f1f1d1c43fe5f112d93bdf121f8d901f65d3311ef277e32df`.
Reused selected-input SHA-256:
`9f3b9b490db68547d33bf5f5e6a252f2f0b2e4a57ab386400175f70e3e79f540`.

All richer peering cases are synthetic, not deployed/live peering validation:
the actual selected environment input contains no peerings. No false fixture
was deployed to manufacture a fault. No new Azure/resource/domain queries,
dependency installs, extra agents/tasks or mutation. Peering mode, timing,
intent, access/NSG/routes and effective behavior remain unverified. Candidate
tests are not an installed pin; current CI is not claimed.

### Published/installed 0.1.6 deterministic delivery

Implementation/pin: `<implementation-commit>`. Installation API
confirmed this exact source, capability `0.1.6`, one skill, auto-update false and
no MCP configuration. Fresh processing thread:
`<thread-id>`.

Unchanged historical input was processed once with existing Python 3.12.3/
jsonschema 4.26.0 and installed code. Eight supporting-file hashes matched Git.
The captured helper result and plan/begin/native-save/record protocol produced
four originals plus a delivery ledger. Authenticated production CLI verification
downloaded all four, validated original scope/contracts/check versions/links
and returned `download-verified`. Every byte matched the golden local bundle.

The real input still has no peerings, so no NET-PEER-001 findings were invented.
The prior contextual addressing/coverage result is four records, including one
INFERRED scoped four-of-six positive with all six comparison evidence references.
The processing thread had zero native Azure reads; original collection remained
15. Richer peering cases remain synthetic-only, not demonstrated live peerings.

| Retrieved 0.1.6 artifact | SHA-256 |
|---|---|
| observed-network.json | `c390c73cb6a715fa60ec0327b11ae9402eb3f69250c295bd849bdc4a3128ae28` |
| assessment.json | `4d178d116d25aeb3afd18967b11b00219ab4a5c3cf219eba9d37d709faf163b8` |
| network-assessment.md | `e98b1bb92bc4c4fb66f9cf0e6db55bda23a5dc13d1ed2238b98ca0429ac4adb6` |
| network-evidence.md | `0cfe93ef0b8c44e23bbc0620f74f61d28f635bbd3a8b3e70659ef267bfce9c76` |

Ledger file-byte SHA-256:
`c4aa4c78616a7a268ef8cc8961d30aa441c78fa9859a12249f3a2e2f4208087e`.
Canonical publication digest (the ledger filename suffix):
`660c11bb1b3abc2529bbab1cb9bce8a8c23bd02527f710d89b0ca8ad401e27e0`.
These are deliberately different serialization/hash scopes, both verified,
not a corruption signal. Actual host proof SHA-256:
`7cf75b917f05a81691acc26fb5d34dba6ae4126b391f73a156a6d482ba5ffd61`.
The proof was returned to the agent; it checked hash/identity/artifact metadata
and closed externally verified delivery without changing reports or claiming
its own remote read-back.

No resource recollection/mutation, dependency installs, custom agents/tasks,
new domains or unrequested specialist calls. Original collection interval,
permission/index/traffic/peering-mode uncertainty and synthetic-only peer
evaluation remain explicit. Current CI is not independently claimed; later
documentation commits do not change the installed pin.

## Opt-in Private Endpoint/Private DNS: candidate 0.2.0 (2026-10-09)

The user explicitly approved this first read-only domain expansion. Default
collection stays nine operations/six checks, input/schema 0.1.0 and catalog
1.2.0. Opt-in collection uses fourteen operations/eight checks, input/schema
0.2.0, acquisition 1.1.0 and check catalog 1.3.0. Priority policy stays 1.1.0.
NET-PRIVATE-001 and NET-PRIVATE-DNS-001 are 1.0.0. See source-map C12/C13:
U2 contextual discipline and N11/N12 guidance are attributed; acquisition/
normalization/deterministic integration is independently implemented.

Native collection thread `<thread-id>`, run
`9bfde7eb-1310-4121-bade-fe32a54da1ff`, completed all fourteen operations using
43 unique approved reads in the previously approved subscription. Retained:
6 VNets, 18 subnets, zero peerings/routes/tables, 17 NSGs, 110 rules,
40 IP attachments, 28 endpoints/connections/groups and 24 DNS zones/links.
Input SHA-256:
`ace4a57ca6892870c058943b361056a9abdb6f549f77e3fbdb201fcd651124f1`.
Upload download-verification and strict metadata-only collection audit passed.
Completed acquisition replay restored saved opt-in mode, added no reads and
preserved all four files byte-for-byte.

Four new ARG projections were sampled against actual Azure. Zone groups are
not ARG-indexed and are not embedded in endpoint properties; direct parent
lists were proved before implementing that adapter. Generic ARM MCP effective
context returned zero while correctly scoped host/native collection returned
the above rows; the former is not absence evidence. Twelve independent
ARM-backed reads validated three endpoint/connection/group/zone/link chains.
Only validation metadata was retained, not full responses.

Seven records include aggregate Approved connection configuration, aggregate
configured zone-group/zone/completed endpoint-VNet-link information, and an
explicit DNS/public-access/effective-behavior gap. None claims resolution,
traffic, private-only access or healthy private connectivity. Successful empty
groups invite custom/manual/shared DNS context; unavailable/rejected evidence
remains UNKNOWN rather than missing-control findings.

The unchanged 149-case suite passed locally and on native Linux Python 3.12.3/
jsonschema 4.26.0. Isolated processing thread:
`<thread-id>`; package fourteen files, SHA-256
`29ecb143b5562f775218414d8e9bd09253ccfaa615f4675cad90eff0e3ae4d4a`.
All source/per-file/disk hashes matched; 149 unique cases, exit 0, no skips.
Original log (including recorded command/version/exit headers), 24,920 bytes:
`3846460af07b66c135d88e580c4019a402de11a6946b9d78a5a11b564776f8ea`.
Independently downloaded bytes/hash and actual test names/result matched.
Processing made zero native Azure reads; no dependencies were installed.
Actual 0.1.6 delivered reports also passed authenticated verification under
the additive candidate schemas. Packaging deployer dry-run passed; it deployed
no extras. Installed 0.2.0 replay is not implied by candidate validation.

### Published/installed 0.2.0 enriched delivery

Published pin `<implementation-commit>` includes the verified
candidate and a non-conflicting merge of upstream WARA packaging. Validator
passed all four plugins. Only network-health was installed: exact sourceCommit,
version 0.2.0, one skill, auto-update false and no MCP configuration were
confirmed from the installation API. This network-health workflow performed no
WARA installation/execution; independent WARA work is documented separately.
Processing thread `<thread-id>` verified all eight
supporting hashes against canonical Git object bytes and processed the unchanged
enriched input with the installed helper, capturing its actual bundle result.

Native plan/begin/save/record persisted four immutable aliases and the final
ledger. Authenticated production `--verify-report-saves` downloaded all four,
validated contracts/links and exact scope/run/thread bindings. Independently
retained downloads were byte-for-byte identical to the native-run golden
bundle, including fourteen collections/eight checks/seven records. Processing
made zero native Azure reads; the collection still had the same 43 execution IDs
as its original strict audit. No active tests or resource/dependency changes.

| Retrieved 0.2.0 artifact | SHA-256 |
|---|---|
| observed-network.json | `beba35c49337785647bd8a87ed75e60733d9b9235e11abfb8bb8e6bab99ffb88` |
| assessment.json | `924e03a0090bc210c506029eafa4de909ac3dc5c900583949ce12e2e23ce4da1` |
| network-assessment.md | `385327eac1ab4e6bccac72206ed84592d07e8916e4a5c2f396d8ef99658dad5a` |
| network-evidence.md | `74e03381fda1a881ddbfcfee37c28fdc9c93cc966842b169f307ec37b96e9c22` |

Ledger byte SHA-256:
`f32aa71145f693f4dfc538cfe4e8ad0d4bc5173d2659f2fd61e4c51fc4252a77`;
canonical digest:
`0e149a838c0a74aa1c4b8c1241566a2af704427cbb77d24a622eb8bad3b251a8`.
Both scopes were verified, not assumed equal. Actual host proof SHA-256:
`9e5d674ba01d91b578e93fdf52928742d95382cf753d8372f34177dc87f38699`.
The agent verified actual proof bytes/hash, status/no remaining artifacts,
run/thread/subscription/publication digest and all four keys/hashes/sizes, then
closed externally authenticated download-verified without altering originals.
Native ledger states remain savedUnverified, with authenticated download
verification a separate fact. The proof records download integrity, not the
separately verified golden comparison or acquisition execution counts.
Records/resolution/forwarding/effective traffic/target public access remain
unverified. Current CI and long-term sandbox/blob retention are not claimed.

## Service-to-DNS planning and repeated-zone review: candidate 0.3.0

The user approved read-only service metadata inventory in the existing
subscription and implementation of an explicit DNS-hosting subscription
allowlist. Live validation is limited to that same subscription; additional
central-host scopes are exercised synthetically, not queried live.
Workload scope remains separate from DNS-hosting scope. Unspecified central
hosts and failed/partial reads stay UNKNOWN; endpoints in other workload/
consumer subscriptions are not automatically collected.

Planning selects fifteen workload operations plus two zone/link outcomes for
each additional approved DNS host, with input/schema 0.3.0, acquisition 1.2.0
and ten checks/catalog 1.4.0. Default nine/six and private-only fourteen/eight
modes preserve their prior contracts/check catalogs. Priority policy remains
1.1.0. New NET-DNS-PLAN-001 and NET-DNS-REPEAT-001 are 1.0.0.
The separately attributed Microsoft catalog has 91 structured mappings for
all 71 commercial resource types in inspected revision
`3e5a15284eb79de0cba78c4dc29ece41a2db44d2`. An independent comparison to that
exact public source found no missing types/subresources/zone values after
documented ACR/SCM record-name exclusions. Regional/conditional/retired mapping
limitations remain explicit; listing is not current feature eligibility.

170 local tests pass, including central-only zone hosting, undeclared/failed
hosting, repeated names across RGs/subscriptions, causal independence of zone/
connection presence, metadata privacy, exact catalog counts, injected scope
rejection and accepted central-page reconciliation without reposting.
The earlier 165-case Linux candidate also passed; its independently retrieved
27,301-byte original log hash is
`03a96175ac2a22e98f40678e0b849d2d7874748b538313fb9f0cb146cef6aa9c`.
The final 170-case release package supersedes earlier candidate packages.
Isolated Linux thread `<thread-id>` verified the
sixteen-file package hash
`020383f31642bc861deb203a04734d22f7e2517d7bc0626ce44c6c49b74918b1`,
all text/disk hashes and exclusive extraction, then passed 170 unique cases
with real exit 0 on Python 3.12.3/jsonschema 4.26.0. Original raw stdout/stderr,
28,195 bytes, was independently downloaded and hash-verified:
`1a0edacf30db38c526be4437ebc4137dd88f40c34034522cf25fc0a58115331f`.
No skipped cases or runtime dependencies installed; zero native Azure reads.

Actual previously delivered 0.2.0 private reports still pass authenticated
download/schema/check/link verification under the additive candidate.
Validator passed all four plugins and supported deployer dry-run deployed no
extras. No SRE-runtime dependencies were installed.

A direct host probe confirmed the target account's commercial `AzureCloud`
context, selected 39 service resources of eleven resource types, and validated
three resource IDs/types/names via independent ARM-backed reads. No raw
responses were persisted. This probe emitted an unexpected automatic
`resource-graph` extension-install warning on the development host; it was not
a sandbox install or resource mutation. Subsequent host probes explicitly
disable dynamic extension installation. Do not describe this trial as having
no possible host dependency changes.

Native collection thread `<thread-id>`, run
`ce75ee57-13e6-4034-9f21-9c818e661b47`, completed all fifteen operations with
44 unique approved native reads and strict structured collection audit.
Input SHA-256:
`b950dfd7c4906426714b48855a6c93b4fe6e476632a06f7e6c6114d1e897aac1`.
Selected evidence retained 39 mapped service resources of eleven types and
24 DNS zones. Assessment has ten checks and thirteen records, including five
P2 context-only repeated-name reviews and the scoped service planning matrix.
The five names have 3/4/2/2/4 distinct zone IDs for ACR/Blob/Queue/Table/Key Vault
respectively. An independent ARM-backed zone list verified all 24 IDs/names
and the exact five repeated-name groups. These are not confirmed mistakes.
Nineteen of the 39 service resources had no observed connection targeting them
in this workload subscription; this is not proof of absent consumer endpoints
elsewhere, a missing DNS cause, required subresource use or private-access defects.

Completed acquisition replay restored both modes and explicit DNS scope, added
no native reads and preserved all four report bytes/input hash. No additional
subscriptions were queried. Real cross-subscription centralized hosting,
records, owners, forwarding, consumer dependencies, DNS resolution and
consolidation safety are not established by this trial.

### Published/installed 0.3.0 planning delivery

Installation API confirmed exact pin
`<implementation-commit>`, version 0.3.0, one imported skill,
auto-update false and no MCP configuration. Independent upstream WARA
documentation was preserved without installing/executing it in this workflow.
Processing thread `<thread-id>` checked all nine
supporting assets, including the mapping, against canonical Git bytes and ran
the installed helper unchanged on the existing selected input.

Native publication used plan/begin/save/record with exact immutable aliases
and actual returned keys. The host independently downloaded the final ledger
and used production `--verify-report-saves` to authenticate/validate all four
downloads, contracts, links and scope/run/thread/publication bindings. Actual
retained downloads were byte-identical to the golden bundle. Shape verified:
schema 0.3.0/acquisition 1.2.0/catalog 1.4.0, fifteen collections/ten checks/
thirteen records, 91 mappings/71 types, 39 services/24 zones/five repeated names.
Processing had zero native Azure reads; collection retained the same 44
execution IDs as its original strict audit. No Azure recollection or mutation.

| Retrieved 0.3.0 artifact | SHA-256 |
|---|---|
| observed-network.json | `e606c3e1312ef4304301c520ddaded01d038c5accb4ae36875667db56a1a2359` |
| assessment.json | `2327e3c88fd3c5baf3036649c79784a4a061bcbbe8233bd3110a87fb97a03f62` |
| network-assessment.md | `536b7654287aaee1978832326c684f23b7fc3ba186d153cf4b4e8f774564a313` |
| network-evidence.md | `bc42be7a8c175664578fb41b36a1b339c6ff8963b9102ae351443200f5eee3e4` |

Ledger byte SHA-256:
`8b88ba0ab1c78c185b30d4254daed2c0c613c3346f136ca5fa4db23512350893`;
canonical digest:
`9c95c0729262950e6c77921c1954b95ece2dee2581babd39bbe117e78a970282`.
Both serialization/hash scopes were independently checked. Actual host proof:
`fd5c28858d3590a1c97efd3e7e541df5ec2b498a1d0dad4b21787f5dd2955d29`.
The agent checked actual proof bytes/hash, download-verified/no remaining,
run/thread/subscription/canonical digest and all four keys/hashes/sizes against
its unchanged ledger, then closed externally authenticated delivery. This was
not native read-back or ledger mutation. The proof documents downloaded integrity; golden comparison
and acquisition counts are separately verified facts. Native ledger phases
remain savedUnverified.

Repeated-name records are contextual ownership reviews with no severity or
safe-deletion certification. Central/custom DNS beyond approved scopes,
cross-subscription consumers, service feature/private-access intent, records,
forwarders, owners, resolution, traffic and service public access remain
unverified. Sovereign clouds and real additional DNS-host subscriptions were
not validated. Current CI and long-term blob/sandbox retention are not claimed.

## Repeated-zone record-set metadata: candidate 0.4.0

The user explicitly approved privacy-minimized read-only metadata for repeated
zone-name groups in the currently approved subscription. No additional
subscriptions, record names/IDs/values, active DNS tests or resource changes.
The mode adds one parent-scoped metadata operation per approved workload/
DNS-host scope, acquisition 1.3.0/input-schema 0.4.0/eleven checks/catalog 1.5.0.
Existing default/private/planning modes and priority policy 1.1.0 remain.
NET-DNS-META-001 is 1.0.0; record summaries are collector-derived configuration
objects, not actual Azure child-resource IDs or proof of equivalent records.

Two direct host Core CLI probes confirmed the exact type/TTL-only projection
against known repeated ACR zones, three sets each (A/SOA, TTL 10/3600).
Only validation metadata was retained; dynamic extension installs were disabled.
No record values were emitted or persisted. Projection selects at most 2,000
sets per parent with a total count; truncation/invalid metadata are explicit.
Each parent scope is bounded at 100 requests. No-summary and failed discovery
are UNKNOWN, not empty/successful-absence evidence.

185 tests passed locally and in isolated native Linux Python 3.12.3/jsonschema
4.26.0. Candidate thread `<thread-id>` verified
whole package SHA-256
`ee9779c8b225a0cec12fbb9c3386d76d298e65e383365b8f0f60726c33fa592e`,
seventeen per-file/disk hashes and exclusive extraction before execution.
All 185 unique cases passed, real exit 0, no skips/repairs/installs. Original
stderr (30,906 bytes) independently downloaded/hash-verified:
`3e7bca3d9fe0314982c4b5a680417fca1ff993137316f17f3a3400e97456e14c`.
Original stdout was independently downloaded and empty. Tests include record
name/value sentinel omission, no singleton reads, partial/failed/zero metadata,
TTL/type count validation, success-shaped incomplete-input rejection, explicit
cross-host scope and accepted parent-request resume without reposting.

Actual delivered 0.3.0/catalog 1.4 reports still passed authenticated download/
schema/link/check verification under the additive candidate. All four plugins
validate and generic extras deployer dry-run deployed nothing. Installed 0.4.0
and live summary validation are not implied by synthetic suite success.

The final release package adds fail-closed review behavior: if every metadata
read fails, only the explicit gap is emitted, not a success-shaped metadata
availability record. Exact seventeen-file release package SHA-256:
`451b2db666a2a0983f918e280034e2f11d5f1c525bf6a3ba9a92de2181a735d4`.
The same isolated Linux thread passed all 185 unique cases, exit 0, with all
source/disk hashes matching. Independently downloaded final raw stderr,
30,906 bytes:
`c2ec73d2fc7a22654691b5a1f6a6d18283cf233abdccd4a4ab3760f7844801f6`.
Final stdout was independently downloaded and empty. Earlier logs were
preserved; only the final package is the release source.

Native collection thread `<thread-id>`, run
`7f80f3f2-07b0-406c-b86a-8ac9eb802770`, completed all sixteen operations with
59 unique approved reads (44 planning reads plus fifteen repeated-zone metadata
lists). Strict structured collection audit and selected-input upload download
verification passed. Input SHA-256:
`9bc20b70e6ec54b5b6791d7b4f741927282445850d1e97552645e24c4507a8da`.
Assessment has eleven checks/fourteen records; metadata is context only, with
no new defect severity or cleanup certification.

All fifteen repeated-zone summaries independently matched separate Core CLI
ARM-backed projections using per-type totals and min/max TTL arithmetic,
without using the summary helper or persisting raw responses. Selected totals:
39 record sets, 24 A sets and fifteen SOA sets, TTL range 10-3600 seconds;
none was SOA-only in this trial. Per-instance set counts were ACR 3/3/3,
Blob 4/2/3/2, Queue 3/2, Table 4/2, Key Vault 2/2/2/2. These counts do not
demonstrate content equality or accidental duplicates. Metadata includes no
record-set names/IDs/values. No extra subscription, active DNS query, resource
mutation or host/runtime dependency install occurred in this increment.

Completed acquisition replay restored metadata/planning/private modes and
explicit hosting scope, added no reads and preserved all four file bytes and
selected-input hash under the final helper. All original timestamps and
coverage limits are retained. Additional DNS-host metadata is synthetic-only;
owners, names/values, forwarding, external consumers, resolution, record
equivalence and safe cleanup remain unverified.

### Published/installed 0.4.0 metadata delivery

Installation API confirmed exact source pin
`<implementation-commit>`, version 0.4.0, one imported skill,
auto-update false and no MCP configuration. Processing thread
`<thread-id>` matched nine supporting hashes to
canonical Git bytes and ran the installed helper unchanged on the selected
input. No Azure recollection, dependency install, active test or resource change.

Native plan/begin/save/record persisted four immutable aliases and the final
ledger. Actual authenticated host downloads passed production contract/check/
link/hash/scope/run/thread verification and were byte-identical to the golden
bundle. Required shape was independently confirmed: sixteen collections/
eleven checks/fourteen records, fifteen zone summaries/39 selected sets/
24 A/fifteen SOA. Processing had zero native Azure executions; collection
still contained exactly the original 59 audited execution IDs.

| Retrieved 0.4.0 artifact | SHA-256 |
|---|---|
| observed-network.json | `d7cea47b9d9e776c37a188f2f6fe6b80e2e33973874ba3ef07c516163d5cccd9` |
| assessment.json | `9a8b02aef33c0e57857744b10230e9780560eb2414f1cfd1e8e4a3631e03291a` |
| network-assessment.md | `f879480f1b1f1efc6bcc73e8a3c80273e02a30ca615fd42585bede13118f65a8` |
| network-evidence.md | `d41234932cc5166ec950ffbfbfa782e458540aec4247c328a76bc535e3224cbb` |

Ledger byte SHA-256:
`b9e00991bf59b94082588a1345cc3d77a6dce7134776b85abfd327db92262194`;
canonical publication digest:
`024236a8242c3a76c875d3ad3b2cbe685db406c0e8a9e14f820ee176b8b2e1d2`.
Both scopes were independently verified. Actual host proof SHA-256:
`f747d5861dd711a091ad36ee20897b2b47d7ce4828faadd8d81defb2ff7fb1d7`.
The agent verified actual proof bytes/hash, status/no remaining, exact
run/thread/subscription/publication digest and all four keys/hashes/sizes
against its unchanged ledger, then closed externally authenticated delivery.
It preserved intermediate immutable exports. This was not native read-back
or ledger mutation. Native phases remain savedUnverified; the proof
documents external download integrity, with golden comparison and native read
counts separately checked.

No zone is certified equivalent, unused or safe to delete. Owners, omitted
record names/values, forwarding, external consumers, actual client resolution,
traffic and service public access remain unverified. Live collection stayed
in the current subscription; cross-host metadata cases are synthetic-only.
Current CI and long-term sandbox/blob retention are not independently claimed.

## Configured VNet DNS/resolver/forwarding paths: candidate 0.5.0

The user explicitly approved existing VNet DNS defaults and Azure DNS Private
Resolver/endpoint/ruleset/rule/VNet-link configuration in the current workload
subscription. Selected domain suffixes and target IP/port pairs are
customer-internal engineering evidence only. No customer-managed DNS-server
inspection, active lookup, diagnostics enablement, resource change or extra
subscription. Seven new operations include exact extension-free ARM GET root/
parent lists at commercial management origin, stable API 2022-07-01; first-page
continuation is an explicit partial gap, never silently followed or complete.

DNS-path mode includes metadata/planning/private collection: 23 workload
outcomes/twelve checks, acquisition 1.4.0/input-schema 0.5.0/catalog 1.6.0.
NET-DNS-PATH-001 is 1.0.0; priority policy remains 1.1.0. Old modes keep
contracts/check sets. Additional DNS-host scopes do not authorize implicit
resolver/workload acquisition. VNet DNS settings are separate configuration
objects, preserving topology/address evidence.

198 tests passed on Windows and unchanged Linux Python 3.12.3/jsonschema
4.26.0. Isolated candidate thread:
`<thread-id>`, eighteen-file package SHA-256:
`c454bfef4b674a47be149cd22dfe7e641e7fc92c5137c32549c9f52150eec6b1`.
All source/disk hashes matched; 198 unique cases, real exit 0, no skips/
repairs/installs, zero native Azure reads. Actual raw stderr independently
downloaded/hash-verified, 33,037 bytes:
`755ffc3d34050ffe09faf8e47226bbad1180363ee9a3bff1fdcfec97d0172733`;
stdout was independently downloaded and empty. Tests cover exact GET
origin/API/method/scope/projection, rejected writes, parent discovery failures,
uncollected continuation, DNS field/port/state uncertainty, positional pairing,
configured-only relationships, additional-host boundary, accepted REST-read
reconciliation without reposting and view integrity. Six exact ARM JMESPath
projections also passed separate synthetic runtime evaluation; not live
nonempty resolver validation.

Pylance syntax tools were attempted but unavailable after MCP catalog timeout.
No editor-interpreter/type-check claim is made; existing unittest imports and
execution verified Python syntax/runtime calls. Repository validator and
deployer dry-run passed; no extras deployed. Actual delivered 0.4.0 metadata
reports still passed authenticated schema/check/link/hash verification.

Native thread `<thread-id>`, run
`f1d249a9-8b80-4570-adbc-9dd1d5b1f9c9`, completed all 23 outcomes with 62
unique approved reads and strict collection audit. Selected input SHA-256:
`f4720a36e5fc72f280a3ac196bb1708503fcad58f9c0191726efb9c338eb2524`.
Upload bytes were independently downloaded/verified. Six VNet DNS objects
have known empty server arrays: Azure-provided DNS configuration only, not
demonstrated client DNS-server choice. Both scoped ARM resolver/ruleset root
lists returned zero accessible rows/no continuation; derived child operations
made no calls. This is not absence of custom/on-premises/external DNS.
Assessment has twelve checks/sixteen records, including configuration context
and the explicit actual-DNS-behavior gap, not a new verified defect.

Eight independent host reads verified each of the six VNet DNS-server arrays
and both ARM root empty/no-continuation results. VNet `--ids` reads bind their
full resource IDs to the approved subscription (CLI warns the redundant
`--subscription` flag is ignored); no unscoped discovery occurred. Raw responses
were not persisted. Completed acquisition replay restored saved modes/hosts,
added no reads and preserved all four output bytes/input hash. No nonempty
resolver/endpoints/rules exist in this accessible live sample; those richer
cases are synthetic-only. Client/NIC/OS overrides, custom DNS/forwarders,
logs/cache, actual resolution/traffic/public access and cleanup safety remain
unverified.

### Published/installed 0.5.0 configured DNS delivery

Installation API confirmed exact source pin
`<implementation-commit>`, version 0.5.0, one imported skill,
auto-update false and no MCP configuration. Concurrent WARA reporting work
was merged/preserved, not installed or executed by this workflow.
Processing thread `<thread-id>` matched nine supporting
hashes to canonical Git bytes and processed unchanged selected input with the
installed helper. No Azure recollection, active DNS query, credential use,
dependency install or resource mutation.

Native verified-original plan/begin/save/record persisted four immutable
aliases and an immutable ledger. The authenticated host downloaded the exact
ledger and production verifier checked all four hashes/bytes/contracts/checks/
links/run/subscription/thread bindings. Actual retained downloads were
byte-identical to the golden bundle. Required shape confirmed: 23 collections/
twelve checks/sixteen records, schema 0.5.0/catalog 1.6.0, six known empty
VNet DNS-server arrays. Processing had zero native Azure reads; collection
still contained exactly its original 62 audited execution IDs.

| Retrieved 0.5.0 artifact | SHA-256 |
|---|---|
| observed-network.json | `27736288b40f641b7e578d9574aec73bea9760dc1b8a380c2bddac6290e07564` |
| assessment.json | `00b6f40423a99924e905ae714dcf3ed862dbff83166bb27b237a35c9c90bee4e` |
| network-assessment.md | `198216ff788be109c895dff67fa5b727e4733378192cda714745e66a2f0e0bc7` |
| network-evidence.md | `52ecafd1d6cc7cfc1783dc668a3b362a65da9bc817eba139a8e1de87aaae629e` |

Ledger byte SHA-256:
`cd1cb7e2e3dcc30823294a950dc76097e20e5d31fb0bbf00fabbc8f0c379ae61`;
canonical publication digest:
`4905c9f154ddce2c3ff2374d58daab884faa33b4dbf0dcb4c46bf6f80306b7ff`.
Actual host proof:
`27cca899adadbb15471e22dc83c4ef19457b5df65e077c1f9b80bcaaf7e2cd4e`.
The agent checked actual proof bytes/hash, status/no remaining, exact
run/thread/subscription/canonical digest and all four keys/hashes/sizes, then
closed externally authenticated delivery without editing reports/ledger.
Native ledger states remain savedUnverified; host proof documents external download
integrity, with golden comparison and read counts separately verified.

The agent's initial narrative conflated ordinal `priority.rank` with a P-band.
Actual immutable JSON has only P2/P3/INFO, with medium-impact address overlap
at P2/ordinal rank 1, not P1. The host supplied this exact correction, and the
agent explicitly corrected its narrative from actual JSON at closure; reports
themselves were correct and were not rewritten. Installation
flags were verified through the host API, not inferred from the agent's
installed-file metadata snapshot.

Nonempty resolver/endpoint/rules remain synthetic-only; scoped empty roots
do not establish absence of custom/on-premises/external DNS. Client/NIC/OS
overrides, actual forwarding/rule use, resolution, traffic, external consumers
and safe cleanup remain unverified. No domain/target values were promoted to
executive/public narrative. Current CI and long-term retention remain unclaimed.

## Resolver adoption / partial-transition review: candidate 0.6.0

The user requested contextual detection of deployed resolvers with partly
transitioned/inconsistently configured or linked consumers. This increment
uses existing selected configuration only; no new acquisition, subscription,
Azure read, active DNS test, diagnostic enablement or resource change.
Input/schema 0.5.0 and acquisition 1.4.0 remain; path processing now executes
thirteen checks/catalog 1.7.0, including NET-DNS-ADOPT-001 1.0.0. Existing
default/private/planning/metadata check sets and priority policy 1.1.0 remain.

Assessment `dnsResolverAdoption` renders a deterministic per-VNet/per-ruleset
matrix. It separates configured DNS modes, candidate inbound-IP matches,
observed associations, succeeded-link references, unready links, parent-list
coverage, enabled/disabled/unknown-state rules and unverified outbound
references. Migration intent and actual client use are always UNKNOWN here.
Mixed cohorts and uneven associations can generate P2 contextual findings,
not defects or migration percentages. Successful empty parent lists support
scoped observations, not universal required-link/rule requirements. Failed/
missing/partial/continuation evidence stays UNKNOWN. Inbound-only, custom/
on-premises, isolated and intentionally staged patterns remain valid.

216 tests passed on Windows and unchanged native Linux Python 3.12.3/
jsonschema 4.26.0, isolated thread
`<thread-id>`. Nineteen-file package SHA-256:
`fe6e4f37778018b71c14b9cb4c142789e883f2cae27f7569e3aa18699de01144`.
Whole/text/disk hashes matched, exclusive extraction; 216 unique cases,
actual exit 0, no skips/repairs/dependency installs. Original raw stderr,
36,319 bytes, independently downloaded/hash-verified:
`af37064ca2c8b682c30c33f5f2bc1810146ff6d80150a037b3f29e6943540e74`.
Original stdout was downloaded and empty; actual saved exit-code bytes were
`0\n`. Processing exposed zero native Azure executions. Tests mock token/network
paths but were not OS network-isolated; do not claim universal network prevention.

The existing selected live input SHA-256
`f4720a36e5fc72f280a3ac196bb1708503fcad58f9c0191726efb9c338eb2524`
was replayed locally with no Azure reads. Observations, collection times,
selected evidence, properties and relationships matched the prior model
exactly except capability producer version. It produced six descriptive
consumer rows, zero resolver/ruleset rows, thirteen checks and the existing
sixteen records; no NET-DNS-ADOPT-001 findings were invented. Real nonempty
partial-transition validation remains unavailable in this approved sample.
Actual prior 0.5.0/catalog 1.6 delivered reports also passed authenticated
download/hash/schema/check/link verification under the additive candidate.
All four plugins validate; generic deployer dry-run deployed no extras.
No unavailable Pylance tools were called or editor/type-check results claimed.

Final release source adds direct selected DNS-setting/link/outbound evidence
references to contextual cohort/dependency findings. Nineteen-file release
package SHA-256:
`af81e0fd09b35593a3544ac47363720ed351a0c7ce33dc2676cc222c5c672c7f`.
The unchanged release suite passed all 216 unique cases on Linux, exit 0,
with all source/disk hashes matched. Final original stderr (36,319 bytes) was
independently downloaded/hash-verified:
`5228d60c83ba2a44da9232598b100924df8b6d689183cb1cfd825631ef805c9a`.
Final stdout was empty and saved exit-code bytes were independently `0\n`.
The persisted real-input golden files were compared against recomputation by
this exact final helper and matched all four bytes, without Azure queries.

### Published/installed 0.6.0 resolver adoption delivery

Installation API confirmed pin
`<implementation-commit>`, version 0.6.0, one imported skill,
auto-update false and no MCP configuration. Processing thread
`<thread-id>` matched nine supporting asset hashes
against canonical Git bytes and processed unchanged existing selected input
with the installed helper. No Azure resource recollection, active tests,
dependency installs or resource changes.

Native plan/begin/save/record saved immutable aliases and ledger exports.
Authenticated production verification downloaded the actual ledger/reports
and checked contracts, check versions, hashes/bytes, links and exact scope/
run/thread/publication bindings. All four retained downloads matched golden
bytes. Observations/provenance matched the prior model except producer
version. Shape confirmed: 23 collections/thirteen checks/catalog 1.7.0/
sixteen records, six adoption consumers/zero resolver IDs/zero rulesets,
UNKNOWN migration intent/client use and no invented NET-DNS-ADOPT-001 finding.
Processing exposed zero native Azure executions; original collection still
had the same 62 IDs as its original strict audit. No resource queries were
added for this interpretation-only increment.

| Retrieved 0.6.0 artifact | SHA-256 |
|---|---|
| observed-network.json | `8afbcace2ea37b1941d08e02f9b500d6004ef24dfba8f1cf17e516192b4beddf` |
| assessment.json | `fc49f88fbf99f6664580d76e7dc8316bb55c0448bf49eb314b654e92f794f4fb` |
| network-assessment.md | `6c711066f20d981d2cceef22b2c7eb4f31b929223bda6b911e6396bfd17a9caa` |
| network-evidence.md | `763f0bd47664b32604d82a98bc529a8242560a004bba4030419ac9b86e6641f8` |

Ledger byte SHA-256:
`05d6eba70bb6de46b1ff4531a5e02c2e3892a83d7636fcb91d8eb14a317a8674`;
canonical digest:
`76e271ada3b639c17cef8c4507f32f557de1933501ab31b1907cfe7be64d7a1e`.
Actual host proof:
`fc1cb31ff4975c46847490ce50c8144a890fe77a4f02dae184be8beb252545de`.
The agent checked actual proof bytes/hash, status/no remaining, exact
run/thread/subscription/canonical digest and all four keys/hashes/sizes
against its unchanged ledger, then closed externally authenticated delivery
without further reads/saves/edits. Native ledger phases remain savedUnverified, with external download integrity separate
from golden comparison and historical acquisition counts.

The skill explicitly distinguishes valid contextValidation review records
from defects and priority.band from ordinal rank; neither context findings
nor evidence gaps are suppressed as "not findings." Nonempty transition
patterns remain synthetic-only. Customer intent/cohorts, external consumer
scope, actual client DNS use, live forwarding/resolution and cleanup safety
remain unverified. No universal link policy, readiness score or migrated
percentage was invented. Current CI/long-term retention are not claimed.

## Declared customer DNS intent: candidate 0.7.0 (2026-10-10)

The user selected structured customer DNS intent/cohort comparison. This
increment is processing-only: no Azure resource acquisition, source retrieval,
deployment/IaC, resource change, active DNS test or customer intent invention.
Existing input/schema 0.5.0/acquisition 1.4.0 remain. Supplied intent runs
NET-DNS-INTENT-001 1.0.0, fourteen checks/catalog 1.8.0; no-intent paths retain
thirteen/catalog 1.7.0. Earlier modes retain their check sets.

Intent is independently schema-validated and bound to run/workload subscription,
document identity/revision/owner/declared/reviewed times and disjoint VNet
cohorts. Expectations name configured DNS mode, ruleset links and inbound-IP
assignments, with planned/in-progress/required-now/excluded stages. It is
persisted as DECLARED in assessment only with canonical supplied-JSON hash;
provenance is operator-supplied, not authenticated/current source-document
evidence. No desired state is emitted. Missing/partial/unready/out-of-scope
target/parent evidence and intent newer than observations remain UNKNOWN.

237 cases passed on Windows and unchanged native Linux Python 3.12.3/jsonschema
4.26.0, isolated thread `<thread-id>`. Twenty-one-file
package SHA-256:
`1c7a250a4c87a8ffb14fac592bfb0eb00a515f8a518460693a4a1019dff16b4c`.
Whole/text/disk hashes matched; exclusive extraction, 237 unique cases, exit
0/no skips/repairs/installs. Original raw stderr (39,991 bytes) independently
downloaded and hash-verified:
`39826c2801395264db654103fc41eae5bb7d4e3044187aae7c64997ee9d70a14`.
Original stdout was empty and saved exit-code bytes were `0\n`. No native
Azure executions occurred in the test thread. Tests mock external paths, not
OS-level network isolation.

Actual prior 0.6.0/catalog 1.7 report downloads still pass authenticated
schema/check/link/hash validation. Replaying the existing live selected input
without intent preserves observations exactly except capability producer,
thirteen checks/sixteen records and no invented customer expectations. No
resource evidence was recollected. Validator and generic deployer dry-run
passed; no extras deployed.

A separate synthetic evaluation persists a wholly synthetic observed model
and explicitly labelled synthetic source/owner/intent, not customer policy.
Run `cd4b917b-1de4-4882-bf4a-b28b6c30d79b` includes required-alpha configured
match, in-progress beta configured difference (P3 context), required-now delta
configured difference (P2 owner validation), excluded gamma (not compared).
It has 23 outcomes/fourteen checks/22 records; observations contain no intent.
No real customer intent, source authentication, actual DNS-client use, migration
completion or authoritative desired state is claimed.

### Published/installed 0.7.0 synthetic intent delivery

Initial implementation pin `<implementation-commit>`
was installed with one skill, auto-update false and no MCP configuration.
Final pin `<implementation-commit>` changes only the skill
discovery description to name declared DNS intent/cohort comparison; all ten
validated supporting script/schema/catalog files are identical. Installation
API confirmed the final exact pin/version/flags.

Processing thread `<thread-id>` verified all ten
supporting hashes against Git bytes and both actual synthetic attachments.
It ran installed `--input` plus `--dns-intent` unchanged, captured the actual
helper result and used native immutable plan/begin/save/record. This is
synthetic-only, not customer policy or customer intent.

Authenticated production verification downloaded the actual ledger/reports,
checked embedded intent schema/hash/recomputed comparison as well as report
hashes/contracts/links/scope/run/thread, and all four retained downloads matched
golden bytes. Required shape confirmed: 23 collections/fourteen checks/catalog
1.8.0/22 records, four intent rows with the expected match/staged/required-now/
excluded results, three context-only intent findings. Required-alpha's match
is P3 context, in-progress beta's difference P3 context, required-now delta's
difference P2 owner validation; excluded gamma has no finding. No new severity,
client-use/readiness/migration-completion claim or Azure resource query.
Native Azure execution count in processing was zero.

| Retrieved 0.7.0 artifact | SHA-256 |
|---|---|
| observed-network.json | `f6954167e222f60e2d797aca1abf95122bd48ae972846b0dffe1f5a2af7d57a0` |
| assessment.json | `fcaa159be168dcd6907db7903aceb3943b9af440157a1c90f142b31af62b12d0` |
| network-assessment.md | `07ed6cf73999beaf27ebe91f98dd6524c81ec71bdc5c02eade2dad54c505decb` |
| network-evidence.md | `aa54f2995cd982687a426661813a85e7b82326cd55e3b8518749e61c87a13b9e` |

Ledger byte SHA-256:
`bce89ac8073dab6a688fb6e3dabebbf923b921bd89456580c23a5693fa5260e7`;
canonical publication digest:
`e82802a06d544a6f4e114a979e1f404070132ad71a35033f6056749ed1314b4c`.
Actual external host proof:
`3eb44d6391c8ca1680640365900dee4b4149f6f34cc0fa2088a7aa2eb9074f30`.
The agent checked actual proof bytes/hash, status/no remaining, exact synthetic
run/subscription/thread/canonical digest and all four keys/hashes/sizes, then
closed externally authenticated delivery without modifying reports/ledger.
Native ledger remains savedUnverified with external download integrity a separate fact.
The discovery-only refresh does not regenerate or alter delivered files.

Discovery hash verification initially failed because the host supplied Windows
worktree bytes rather than canonical Git bytes. `git show` at the final pin
independently confirmed SKILL.md's canonical 22,871 bytes/SHA-256
`0886d0334108e8fee5152b52306c0957b1db6d38dc88d52114974cebadaf96c0`,
matching both installed and cloned-source copies. The agent reported the
mismatch instead of silently accepting it, then acknowledged the canonical
correction; no file/line-ending changes or report reruns were performed.
All ten supporting hashes remained matched.

No real customer document/intent was provided; its source identity/currentness
is not authenticated by these tests. No Azure resources or DNS behavior were
validated using synthetic expectations. Existing actual input without supplied
intent remains unchanged apart from producer provenance. Current CI and
long-term sandbox/blob retention are not claimed.

## Scope-validated ARM pagination: candidate 0.8.0 (2026-10-10)

The user approved bounded ARM pagination/resume for existing resolver lists,
not new resource types/subscriptions. Acquisition 1.5.0 derives new nextLink
projections (ARM operation versions 1.1.0) while retaining historical 1.4.0
queries and their first-page limitation. Current DNS-path input/schema is
0.6.0; check catalogs/versions remain unchanged. Private transport cursors
separate parent iteration from page continuation. Only exact commercial ARM
HTTPS origin/resource path/subscription/API 2022-07-01 and a bounded opaque
skip token are accepted. Credentials/signatures, malformed URLs, extra/duplicate
query parameters and cross-scope navigation are rejected before dispatch.
Empty intermediate/terminal pages do not skip parents. Repeated/missing
continuation, invalid counts, page budgets and permissions remain explicit gaps.

251 tests passed on Windows and unchanged native Linux Python 3.12.3/jsonschema
4.26.0 in thread `<thread-id>`. Twenty-two-file package:
`b2683d340262ccf3fac1d14682b0b9cec77ba3dee4c9ac5ab25aa645a50484b7`.
Whole/text/disk hashes matched; exclusive extraction, 251 unique cases,
exit 0/no skips/repairs/installs. Original raw stderr (42,474 bytes),
independently downloaded/hash-verified:
`60b09805c8f86a8f6c131e99d0c9ee2c6765563696660bda1147e22cd5e7ddc0`.
Stdout was empty and exit-code bytes were `0\n`. The agent used an empty
PATH/home/config and dead local proxy settings to reduce unintended external
access; this is not an OS-level network-isolation guarantee.

Native collection-only thread `<thread-id>` executed
two exact new root projections in the previously approved subscription.
Both returned count zero/data empty/nextLink null and independently matched
direct ARM-backed queries. Strict collection audit recorded two executions.
No resource mutations, active DNS, dependency installs or customer scope changes.
This establishes new projection compatibility, not live nonempty pagination.

Actual delivered 0.7.0 intent reports (historical input/schema 0.5.0/acquisition
1.4.0) still pass authenticated hash/schema/check/link/embedded-intent
verification. All four plugins validate; generic deployer dry-run deployed no
extras. Synthetic evaluation run `425a5125-726e-409e-a798-ab39346c4b66`
exercises two root pages and three inbound pages across two resolver parents,
with 23 outcomes/thirteen checks/nineteen records. All selected collections
are successful and no actual client-use/permission-completeness claim is made.
The full nonempty collector trial is synthetic-only, not customer evidence.

### Published/installed 0.8.0 paginated-input delivery

Installation API confirmed pin
`<implementation-commit>`, version 0.8.0, one imported skill,
auto-update false and no MCP configuration. Processing thread
`<thread-id>` verified all ten supporting hashes
against canonical Git bytes and processed the unchanged synthetic paginated
input SHA-256:
`5754ab96345188d2e6918743a5aa8b5f336cb66d139890b5317b67b9b692f940`.
No Azure resource recollection, active tests, credentials or dependency installs.

Native immutable plan/begin/save/record saved four artifacts and the final
ledger. Production authenticated download verification checked all four
bytes/hashes/contracts/checks/links/run/synthetic-subscription/thread bindings.
Retained downloads were byte-identical to golden files. Exact shape verified:
input/schema 0.6.0/acquisition 1.5.0/check catalog 1.7.0, 23 outcomes/
thirteen checks/nineteen records, two resolver root pages and three inbound
pages across two resolver parents. All selected collection outcomes succeeded;
processing exposed zero native Azure executions. This is synthetic nonempty
pagination, not live customer validation or permission-wide completeness.

| Retrieved 0.8.0 artifact | SHA-256 |
|---|---|
| observed-network.json | `079b0b8deb63cfb02a161ded310ff33df820b9ad74cb9c0f95537ab373f68b02` |
| assessment.json | `f814751a4a653ad11f952f13be29177f4a364f10c54da78df152701171b62e26` |
| network-assessment.md | `3487541b42ee6a02b0e061905cee7a10be5b0394f1f281569332392c7acd246f` |
| network-evidence.md | `d7857c33ad27bbb1daf7ab172464f92c9c4496f9ef39216200dca10d1a53d9be` |

Ledger byte SHA-256:
`fb257d1ad0cda273a66f7da6822204805e371d59a3bca9547b3953c90c7661c1`;
canonical publication digest:
`bfe71b102e94597b399e4945857445db0eec3897f4b8ce98b71db84be9a3f629`.
Actual external host proof:
`3ccf70dd0bd8a2345fbb6d4a52ac3a9fc2e0f1788829fddf770fa2e39ac54d0a`.
The agent checked actual proof bytes/hash, status/no remaining, exact synthetic
run/subscription/thread/canonical digest and all four keys/hashes/sizes, then
closed externally authenticated delivery without further queries/saves/edits.
This was not native read-back or ledger mutation. Native phases remain savedUnverified.
Earlier delivered intent reports still verify with their original first-page
scope/gaps. No migration intent, successful resolution, client use, readiness,
cleanup or universal collection guarantees are claimed. Current CI and
long-term sandbox/blob retention remain unverified.

## Ages and provenance without expiry thresholds: candidate 0.9.0 (2026-10-11)

The user selected age/provenance review, explicitly choosing no expiry
thresholds. Processing-only `--review-at` requires an explicit UTC Z timestamp;
no implicit wall clock, collection refresh, customer validity policy or source
authentication. Observations/intent are not rewritten. Existing input/acquisition
contracts remain; NET-EVID-TIME-001 1.0.0 selects check catalog 1.9.0 only with
a supplied review reference. Check counts are seven/base, nine/private,
eleven/planning, twelve/metadata, fourteen/paths, fifteen/paths-plus-intent.
Without review time, existing check catalogs and behavior remain.

The deterministic assessment/view records observation and per-collection
start/completion timestamps, exact integer microsecond ages, outcomes, absent
page/read evidence, interval and evidence timestamp disagreements. Future
timestamps produce UNKNOWN ages with explicit gaps, not zero clamps. Optional
DECLARED intent records source/revision/owner, declaration/review ages and
unauthenticated/currentness limits. Validity remains UNKNOWN; no fresh/stale/
expired score, age-based severity, readiness or automatic recollection.

265 tests passed on Windows and unchanged Linux Python 3.12.3/jsonschema
4.26.0 in thread `<thread-id>`. Twenty-three-file final
release package SHA-256:
`6e5b5d61f680f67342aacf3eb13f62cb69f55c69a54674e749f72abbff4b5d96`.
Whole/text/disk hashes matched; exclusive extraction, 265 unique cases, exit
0/no skips/repairs/installs. Original final stderr (44,962 bytes) independently
downloaded/hash-verified:
`7999d19170be33fe78a6bb07a88b2d5c8c527615bd3aec1a65a975339bd71d15`.
Stdout was empty and exact saved exit-code bytes were `0`. Earlier 264-case
logs were preserved; only the final test package is the release source.
Tests mock external paths; no OS-level network-prevention claim is made.

Actual 0.8.0 report delivery remains authenticated/hash/schema/check/link
verified under the new producer. Actual prior live selected input without
review/intent preserves observations except producer provenance, thirteen
checks/sixteen records and no invented temporal or customer source metadata.
All four plugins validate and generic deployer dry-run deployed nothing.

Installed evaluation is explicitly synthetic, using the existing synthetic
DNS input/intent with reference `2026-10-11T12:00:00.123456Z`, run
`cd4b917b-1de4-4882-bf4a-b28b6c30d79b`. Observation/collection completion age
is exactly 313,200.123456 seconds (313200123456 microseconds). It has 23
collection rows/fifteen checks/24 records. Intent/source validity is UNKNOWN;
operator-supplied source authenticity gap is retained. No Azure resource
queries, active DNS, customer document validation or expiry inference.

### Published/installed 0.9.0 exact-reference age review

Installation API confirmed pin
`<implementation-commit>`, version 0.9.0, one imported skill,
auto-update false and no MCP configuration. Processing thread
`<thread-id>` matched ten supporting hashes against
canonical Git bytes and processed unchanged labelled synthetic input/intent
with the explicit reference `2026-10-11T12:00:00.123456Z`. No resource reads,
active DNS, credential use, dependencies or expiry policy.

Native immutable plan/begin/save/record persisted four reports and ledger.
The host authenticated exact ledger/report downloads and production verification
recomputed intent/temporal views from embedded inputs and stored reference time,
not wall clock. All four retained downloads were byte-identical to golden
files. Exact shape independently confirmed: fifteen checks/catalog 1.9.0/
24 records/23 temporal rows, completion/declaration age 313200123456 microseconds,
UNKNOWN observation/intent validity, original provenance gap and no thresholds.
Processing exposed zero native Azure executions.

| Retrieved 0.9.0 artifact | SHA-256 |
|---|---|
| observed-network.json | `6b411368618c8b12f7e5cbdc46b66656157133884dc0125859a3eb99e738f635` |
| assessment.json | `8504738e7c30d31fbee969ac2a4b4ac1f14a837c8ba5456786ab0cb9821fb8bd` |
| network-assessment.md | `431699866950fae47ca199aabe81c4347d61749233071bc14005f92675c90d1c` |
| network-evidence.md | `3806d5f4e76515dda513c5b69a1311b68261917b4bca4dfa86598e1563d3cb0b` |

Ledger byte SHA-256:
`3f6b04c54db85ee88afad3c88ce5f4b5e5f5f7d9d5b8a985c762e34c2ec6cbca`;
canonical publication digest:
`3d3fd09b9442566a65badfb0767b44b2ea8813c6ea4b41543ad723631d8ab8b9`.
Actual external host proof:
`c19c92c3c8399543910da127d23651325806fc87ec979c974e72b08a4d6c6251`.
The agent checked actual proof bytes/hash, status/no remaining, exact synthetic
run/subscription/thread/canonical digest and all four keys/hashes/sizes, then
closed externally verified delivery without queries/saves/edits/recalculation.
This was not native read-back or ledger mutation; authenticated download is
a host-side fact, not a signed proof-file guarantee. Native phases remain savedUnverified. Reopening reports
does not recalculate ages. This remains synthetic intent/evidence validation,
not an authenticated customer-source or continuing configuration-validity claim.
No fresh/stale/expired/readiness labels, automatic refresh or remediation.
Current CI and long-term sandbox/blob retention remain unverified.

## End-to-end customer assessment acceptance: candidate 0.9.1 (2026-10-11)

The user chose a composed customer-ready acceptance workflow using synthetic
cases/existing approved evidence, not new resource scope or assessment checks.
README and installed skill now define nine gates: explicit scope/handling,
installation pin/hash/tool prerequisites, audited acquisition, durable resume/
ambiguous upload recovery, separate input-only processing, honest partial
assessment review, immutable report publication/recovery, authenticated actual
downloads and provenance-aware closure/retention.

`test_customer_acceptance.py` has three cross-stage acceptance cases:
complete and partial-central-permission journeys, plus contaminated-thread
rejection before any native read. Production collector/bridge/processing CLI/
publication/verification are reused with simulated external native/read/upload/
blob boundaries. Accepted continuation response loss is reconciled without
repost; changed DNS scope fails before request; ambiguous upload cannot retry
without an actual receipt; processing reproduces exactly the original four
artifacts with intent/reference provenance; two report saves are receipted,
one save loses its receipt, and recovery retries only identical bytes. Partial
download proof is not full completion; corrupted/wrong-scope downloads and
canonical reruns fail. Completed collection replay makes no extra requests.
Partial assessment delivery remains incomplete assessment, not inventory/
permission/health acceptance.

All 268 cases passed on Windows and unchanged Linux Python 3.12.3/jsonschema
4.26.0 in thread `<thread-id>`. Twenty-four-file
package SHA-256:
`1bc2d4f851918e3f40c885cc10344cda4ddc6e338877418c633b4cfe84ac3a0c`.
Whole/text/disk hashes matched, exclusive extraction; 268 unique cases,
exit 0/no skips/repairs/installs. Original raw stderr (45,578 bytes),
independently downloaded/hash-verified:
`f2a3dc4f78b68c34846d90a2faeb6a5c00fc73b6e514f84565f324f50cd4831f`.
Original stdout was empty and exact saved exit bytes were `0\n`.
Tests use mocked external boundaries; no OS network-isolation claim.
Actual previous 0.9.0 age/intent report downloads still pass verification.
All four plugins validate; generic extras dry-run deployed nothing.

Installed evaluation uses explicitly synthetic partial-central-permission
input and staged intent, run `cafc4f51-df2d-4fef-8ccc-5de4b7bae85f`,
fixture workload/DNS-host subscriptions, explicit reference
`2026-10-11T12:00:00.123456Z`. It has 26 collection outcomes/fifteen checks/
24 records; zone/link permissionDenied and uncollected central metadata remain
explicit. This is not actual customer policy or live permission validation.

### Published/installed 0.9.1 acceptance and interrupted delivery

Installation API confirmed exact pin
`<implementation-commit>`, version 0.9.1, one imported skill,
auto-update false and no MCP configuration. Processing thread
`<thread-id>` verified eleven canonical Git hashes,
including the installed workflow description, plus both synthetic input/
intent attachments. Installed helper processed the existing evidence once,
with explicit review time and no Azure queries/resource changes/active tests/
credential use/dependency installs.

The controlled interruption left observed-network/assessment receipted,
network-assessment saved but receipt deliberately not recorded, and
network-evidence pending. The agent initially reported the plan-time export
instead of the current interrupted-state export. When asked to save it, the
agent explicitly detected that it contained zero receipts, stopped for
clarification and identified the current snapshot; it did not silently present
the wrong snapshot as partial delivery proof. The host confirmed the correct
existing snapshot, without changing ledger state or reprocessing.

Current interrupted ledger canonical digest:
`3ad15de889bcd8a20eee472b1a7a81355c375e9b642a00812ac98840b885dde7`;
byte SHA-256 (3,323 bytes):
`55b933a3e8732c03258ed3496e8c5d59a5a091dd26114c8c462b2572b2e4cd86`.
Authenticated host verification downloaded exactly two recorded reports and
returned partially-download-verified, not full completion.

Publication-only resume skipped the two recorded files, verified/retried the
identical immutable network-assessment copy and recorded the actual key,
then saved/recorded network-evidence. Originals, input/intent/helper result
and earlier immutable exports retained their bytes/size/mtime in the agent's
preservation checks; no canonical regeneration or deletion. Retry is
identical-copy recovery, not exactly-once save certification.

The host independently downloaded final ledger/reports, validated production
contracts/checks/evidence links/intent/time views and scope/run/thread binding,
and retained actual copies byte-identical to golden outputs. Exact final shape:
26 outcomes/fifteen checks/24 records, **incomplete-configuration-triage**,
central zones/links permissionDenied, central metadata partial, DECLARED intent,
UNKNOWN validity and unchanged explicit review reference. Delivered integrity
does not make this a complete inventory or health/customer acceptance result.
Processing exposed zero native Azure executions; no resource acquisition.

| Retrieved 0.9.1 artifact | SHA-256 |
|---|---|
| observed-network.json | `51b66b4b3fe4ed76a3f48fd05f34797ea3d0eadc74e8b6d1d3da6cfcc70fd942` |
| assessment.json | `617eea23a5c2381ef964a67e8b3d463a2557018ebe55323110fc55681500bf90` |
| network-assessment.md | `755b0ce7b1ff40a81ab180d2bb3134cd6e44a9c97f40ff7cf250505eda224d92` |
| network-evidence.md | `a46c4d7fb2512e68089a3a2332bf15e4e010eef5d429abba19cf220ce860fd61` |

Final ledger byte SHA-256 (3,681 bytes):
`38df76238091bcd72af8283ff77ca2423ce6508a1de063b53f4d338c0d99c040`;
canonical digest:
`9e8942fb564f218a23584c3da5b921f91125c59420f1b494f0b84bdf5fe7e117`.
Actual host proof:
`2183191b33c6cccc857a95797bcab3a26781857dcbd47652f513eb8a704ff5df`.
The agent checked actual proof bytes/hash, status/no remaining, exact synthetic
run/subscription/thread/canonical digest and all four keys/hashes/sizes, then
closed delivery only while explicitly preserving incomplete assessment status
and unchanged files/snapshots. Native ledger phases remain savedUnverified; authenticated host download is separate from
a signed proof-file guarantee or native read-back.

This exercise validates the installed workflow and real save/download recovery
on synthetic partial-permission data, not real denied customer permissions or
customer intent. Cross-stage acquisition/upload failures are simulated in the
repeatable acceptance tests; actual native acquisition compatibility was
validated in earlier increments. Current CI, universal tool enforcement,
actual client behavior and long-term retention remain unverified.

## First-pass test readiness: 0.10.0 (2026-10-11)

Owner authorized tenant-scoped visible subscription discovery and bounded
component reads without redundant approval prompts, stopping at initial
summary before a separate full-inspection trigger. Implementation pin:
`<implementation-commit>`. Installation API confirmed
version 0.10.0/one skill/auto-update false/no MCP configuration. Companion
first-pass acquisition uses the existing strict native transport/audit and
accepted-request recovery. Operator collection runs the same collector with
existing signed-in CLI, labelled operator-not-SRE. No role grants/OBO token
exchange, resource mutations, diagnostics or autonomous full inspection.

279 tests passed on Windows and unchanged Linux Python 3.12.3/jsonschema
4.26.0. Final 27-file package SHA-256:
`260f81d4394691ef9a57b5bc20bbb78a15c9b409390def053c66205189d0613c`.
Whole/text/disk hashes matched; 279 unique tests, exit 0/no skips/repairs/
installs. Original Linux stderr (47,564 bytes) independently downloaded and
hash-verified:
`88cf7a7bcd43fa6d8d32ca48f2538f7a5b8e974bb1c428f6039b248909edb417`.
Stdout was empty and exact saved exit bytes were `0\n`. Previous full-report
downloads without the new declared preference still pass verification.
Generic deployer dry-run deployed no extras; all four plugins validate.

Actual first-pass run `5042697d-415c-44d6-b518-12a2d6b878d7` used fresh
collection thread `<thread-id>`, tenant
`<tenant-id>`. Exactly two native reads: selected
subscription list and component ARG query. One visible subscription,
89 selected rows: six VNets/28 PEs/24 DNS zones/17 NSGs/11 Log Analytics
workspaces/two NAT gateways/one Bastion. No roles were inferred from the
opaque subscription name; no unsupported hub/spoke/vWAN signs invented.
Independent host ARG rows matched all selected component IDs/properties.
Completed resume added no reads and preserved all three artifacts.
The operator-only fallback was separately exercised successfully with its
explicit identity-source label. Neither source certifies SRE UAMI RBAC scope.

Installed processing thread `<thread-id>` checked
canonical Git hashes for first_pass.py/network_health.py/SKILL.md and the
actual selected input, rendered the initial summary unchanged and saved three
actual files. Host authenticated downloads were byte-identical to originals:

| First-pass artifact | SHA-256 |
|---|---|
| selected-input.json | `db0d0d09cf91a4c20175a295b6d849189cbd00d3f5fe55ceb92985ac1f6dbe65` |
| scope-summary.json | `1dcb27fb8e25f48343ea0be6bf6b082536fa59208344aa909376cbdc378c291a` |
| scope-summary.md | `beec132b2f7561d3b73b787dd3d6c6f7be7f484209b32fdf1c42975610ca2595` |

Processing exposed zero native Azure executions and stopped after initial
summary; full inspection was not triggered. These first-pass files are
separate from the detailed four-file assessment contract. The summary retains
identity/accessible-indexed scope limits and DECLARED private-preferred
assessment baseline, not exposure/noncompliance proof.

Microsoft Learn was independently checked: Monitor NSP integration lists
Log Analytics and states Monitor workspace collection/querying is unsupported
by that integration; Monitor workspaces have Private Link guidance. No automatic
NSP/public exception is accepted. OBO is documented temporary access through
eligible administrator permissions/platform consent, not an access grant.
No CLI OBO endpoint, Contoso access/tenant inventory, signed source guarantees,
effective network behavior or complete health assessment was validated.

## First-pass to fresh full supported lab inspection (2026-10-11)

After the verified initial summary, the owner's continue triggered the full
supported read-only lab inspection. Scope remained the one discovered lab
workload subscription `<lab-subscription-id>`, also explicitly
the DNS-host scope. No extra tenant/subscriptions, role grants, mutations,
diagnostic enablement or active DNS/traffic tests. Capability was unchanged:
installation API confirmed 0.10.0 pin
`<implementation-commit>`, one skill/auto-update false/no MCP
configuration. No customer DNS intent or explicit review time was supplied;
neither was invented. Private-preferred remains the DECLARED owner baseline.

Fresh run `421ac747-434d-4554-bda5-56d88ffa4ae2` used separate collection thread
`<thread-id>` and processing thread
`<thread-id>`. Existing bridge completed all 23
operation outcomes with 62 unique native reads, strict structured audit and
selected-input upload download verification. Input SHA-256:
`b465d08c7c012a3ea2c7786d9bf3f95c70e65ffd9a6b1079fa36894f81306ac1`.
Completed same-scope acquisition resume added no native reads and preserved
all four canonical bytes/input hash.

Selected counts: six VNets/18 subnets/17 NSGs/110 rules/40 IP attachments,
28 private endpoints/connections/zone groups, 24 private DNS zones/VNet links,
39 mapped service resources and fifteen repeated-zone record metadata
summaries. No collected peerings/routes/route tables or scoped resolver/
ruleset resources; empty results remain accessible-scope-only, not external
DNS absence or tenant completeness.

Fourteen independent operator ARM-backed reads corroborated important selected
observations: both overlapping VNet prefix/DNS-default sets, three endpoint
placement/provisioning/count/target/subresource/approval chains plus zone-group
references, all private-zone IDs/names, three type/count/TTL summaries and the
two scoped empty resolver/ruleset root lists. Raw responses were not persisted.
No agreement between agent narratives was used as authority.

Assessment is limited-configuration-triage, schema 0.6.0/check catalog 1.7.0/
thirteen checks/sixteen records: one medium-impact potential addressing overlap
(P2, ordinal rank 1, not verified outage), eight contextValidation records,
four evidenceGap records, one INFERRED scoped address positive and two observed
configuration architecture records. Priority bands P2=9/P3=4/INFO=3.
Five repeated-name zone ownership reviews are not mistakes or deletion approval.
The four-of-six disjoint address positive does not contradict the other two
overlapping VNets. Approved endpoint/DNS-chain configuration is not demonstrated
resolution, traffic or private-only service access.

The installed helper verified twelve supporting hashes against canonical Git
bytes, processed unchanged fresh selected input once and captured its actual
result. It wrote the DECLARED private baseline in both deterministic Markdown
views. Native immutable plan/begin/save/record persisted exact returned keys/
ledger exports; authenticated production downloads validated all contracts/
checks/links/scope/run/thread/baseline and retained actual copies byte-identical
to local golden output. Processing made zero native Azure reads; collection
still contained exactly its original 62 audited IDs.

| Fresh full-lab artifact | SHA-256 |
|---|---|
| observed-network.json | `3539572abf66f2428abc3d3812fc5fba1c1f37d5d27e33df0d15c7e4d6586049` |
| assessment.json | `2150c93cd5d090c2267392002c70fac9af87f51faf13e6a2f9b9678d06941649` |
| network-assessment.md | `47e71b5194b4ddd08b131398b621e2a2413038b6d2b4f653196f00e7c5290474` |
| network-evidence.md | `e066cd17bcefeeaaca853ea4b1da851fb4bf30e388352895aaae6894a1491007` |

Ledger byte SHA-256 (3,632 bytes):
`543658e22e0344457704d3cfa227233b77862fc1ddb178a4e5a3d71fcd3ab512`;
canonical publication digest:
`9aad03465a410d70791906e9a1cd1af1daffc2a94846a6024d54c00fbf222870`.
Actual authenticated host proof:
`315e5356404753f70a13a2777428753edaf9e7c2859bad1efa047563362eea1a`.
The agent checked actual proof bytes/hash, status/no remaining, exact run/
subscription/thread/canonical digest and all four keys/hashes/sizes against
the unchanged ledger, then closed delivery without queries/reprocessing/edits.
Host authentication is not a signed proof-file guarantee or native read-back. Native ledger phases
remain savedUnverified.

This validates first-pass then full **supported MVP** acquisition/reporting in
the actual lab. It does not include all specialist domains, effective network
behavior, telemetry, actual client DNS use, public-network access settings/
enforced NSP/AMPLS controls or private-preferred customer compliance. No public
exception was automatically accepted. Contoso scope/access/OBO and actual
customer migration intent remain unvalidated. Existing 279-case Windows/Linux
regression record still applies; no runtime code was changed for this trial.
