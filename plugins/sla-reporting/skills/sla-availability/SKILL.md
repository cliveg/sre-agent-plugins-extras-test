---
name: sla-availability
description: |
  Estimate Azure availability (SLA) by region, service and month with a heatmap and Service Health context. History needs AzureActivity in Log Analytics. Configure the Log Analytics Workspace connector for recurring queries and workspace-backed Live Reports. Read-only.
tools:
  - RunAzCliReadCommands
  - GetAzCliHelp
  - QueryLogAnalyticsByWorkspaceId
  - ExecutePythonCode
  - RunInTerminal
  - ReadFile
  - CreateFile
  - SaveFileToBlob
---

# Azure SLA / Availability Estimation

Estimates per-region, per-service-category availability from Azure Resource
Health and Service Health signals. Produces a Markdown report with heatmap.

> **Estimation only — not an official SLA measurement.** Availability is
> approximated from Resource Health data. Service Health incidents are listed
> for context but do not change the availability percentage.

## Service categories

| Category | Resource types |
|----------|----------------|
| Compute | `microsoft.compute/virtualmachines`, `microsoft.compute/virtualmachinescalesets` |
| SQL DB | `microsoft.sql/servers/databases`, `microsoft.sql/servers`, `microsoft.sql/managedinstances` |
| Web Apps | `microsoft.web/sites`, `microsoft.web/serverfarms` |
| Storage | `microsoft.storage/storageaccounts` |

VMSS instances are included in resource counts (Steps 1–2) but **excluded**
from Activity Log queries (Steps 4b/4c) and Section 5 detail.

## Prerequisites

- Agent identity needs **Reader** on target subscription(s).
- `Microsoft.ResourceHealth` provider must be registered.
- Before querying history, check the **Log Analytics Workspace connector**
  for the selected destination and the query identity's workspace read access.
  If missing or unverified, warn once: "Log Analytics connector not verified
  for this workspace. Connect it and check query access before relying on
  Live Report refresh." A snapshot may still use an authorized workspace ID.
  This skill does not create a Live Report.
- Use existing exports only. Never create or change diagnostic settings.
  Resolve each approved subscription's Resource Health destination separately:

```bash
az monitor diagnostic-settings subscription list --subscription <sub> \
  --query "value[?contains(to_string(logs), 'ResourceHealth') || contains(to_string(logs), 'ServiceHealth')].workspaceId" \
  -o tsv
```

## Determinism rules

1. Run `az graph query` commands **exactly** as written, including pagination.
2. Run the Step 5 Python script **verbatim** in the private workspace.
3. Emit the report using the exact section order the script prints.
4. Separate successful empty queries from failed, denied or truncated reads.
   Stop on incomplete inventory. Missing history is not measured uptime.

## Step 0 — Enumerate subscriptions & handle paging

```bash
az account list --query "[?state=='Enabled'].id" -o tsv
```

Intersect enabled subscriptions with the requested scope. For an explicit
subscription, use only that ID. Run separately for each workspace group.
Substitute its actual scoped IDs for `$SUBS` and the KQL subscription list,
and use the same requested UTC window throughout (maximum 365 days).
Pass to every graph call as `--subscriptions $SUBS`. Page with skip tokens
(max 1000 rows per call):

```bash
az graph query -q "<QUERY>" --subscriptions $SUBS --first 1000 -o json
# If skip_token is non-empty, request next page:
az graph query -q "<QUERY>" --subscriptions $SUBS --first 1000 --skip-token "<token>" -o json
```

## Step 1 — Resource counts per region + category

```bash
az graph query -q "Resources
| where type in~ ('microsoft.compute/virtualmachines','microsoft.compute/virtualmachinescalesets','microsoft.sql/servers/databases','microsoft.sql/servers','microsoft.sql/managedinstances','microsoft.web/sites','microsoft.web/serverfarms','microsoft.storage/storageaccounts')
| extend ServiceCategory = case(
    type =~ 'microsoft.compute/virtualmachines','Compute',
    type =~ 'microsoft.compute/virtualmachinescalesets','Compute',
    type startswith 'microsoft.sql/','SQL DB',
    type startswith 'microsoft.web/','Web Apps',
    type =~ 'microsoft.storage/storageaccounts','Storage','Other')
| summarize ResourceCount = count() by location, ServiceCategory
| order by location asc, ServiceCategory asc" --subscriptions $SUBS --first 1000 -o json
```

Summarise by `location, ServiceCategory` only — do **not** add `subscriptionId`.
Zero resources = `N/A`, not 100%.

## Step 2 — Current health snapshot (HealthResources)

```bash
az graph query -q "HealthResources
| where type == 'microsoft.resourcehealth/availabilitystatuses'
| extend resourceId = tolower(tostring(properties.targetResourceId))
| extend availabilityState = tostring(properties.availabilityState)
| extend occurredTime = todatetime(properties.occurredTime)
| extend reasonType = tostring(properties.reasonType)
| extend resourceType = tostring(properties.targetResourceType)
| extend healthLocation = tostring(properties.location)
| where resourceType in~ ('microsoft.compute/virtualmachines','microsoft.compute/virtualmachinescalesets','microsoft.sql/servers/databases','microsoft.sql/servers','microsoft.sql/managedinstances','microsoft.web/sites','microsoft.web/serverfarms','microsoft.storage/storageaccounts')
| extend ServiceCategory = case(
    resourceType =~ 'microsoft.compute/virtualmachines','Compute',
    resourceType =~ 'microsoft.compute/virtualmachinescalesets','Compute',
    resourceType startswith 'microsoft.sql/','SQL DB',
    resourceType startswith 'microsoft.web/','Web Apps',
    resourceType =~ 'microsoft.storage/storageaccounts','Storage','Other')
| project id, resourceId, availabilityState, occurredTime, reasonType, location=healthLocation, ServiceCategory
| order by location asc, ServiceCategory asc, occurredTime desc" --subscriptions $SUBS --first 1000 -o json
```

Step 5 fills missing snapshot locations locally from the exact resource IDs
in Step 4e. A missing match stays unknown; do not infer a region.

HealthResources is **current-state only** — historical outages require Step 4.

## Step 3 — Service Health incidents (servicehealthresources)

`ImpactStartTime` / `ImpactMitigationTime` are **.NET ticks** — cast to string
to avoid Int64 precision loss. Convert in Python (Step 5).

```bash
az graph query -q "servicehealthresources
| where type =~ 'microsoft.resourcehealth/events'
| where tostring(properties.EventType) =~ 'ServiceIssue'
| extend status = tostring(properties.Status)
| extend summary = tostring(properties.Summary)
| extend eventLevel = tostring(properties.EventLevel)
| extend impactedServices = properties.Impact
| extend ImpactStartTime = tostring(properties.ImpactStartTime)
| extend ImpactMitigationTime = tostring(properties.ImpactMitigationTime)
| project id, name, Title = tostring(properties.Title), status, summary, eventLevel, impactedServices, ImpactStartTime, ImpactMitigationTime" --subscriptions $SUBS --first 1000 -o json
```

De-duplicate by `name` (tracking ID). Region names in `impactedServices` are
display names (`"East US"`); the Step 5 script's `norm_region()` normalises
them to match location codes (`"eastus"`).

## Step 4 — Activity Log (history)

Choose the Log Analytics workspace in priority order:

1. **Explicit override** — `WORKSPACE OVERRIDE:` directive in the prompt.
2. **Agent connector** — if it matches the approved export destination.
3. **Discover** from diagnostic export:

```bash
WS_ID=$(az monitor diagnostic-settings subscription list --subscription <sub> \
  --query "value[?contains(to_string(logs), 'ResourceHealth')].workspaceId | [0]" -o tsv)
az monitor log-analytics workspace show --ids "$WS_ID" --query customerId -o tsv
```

Use `QueryLogAnalyticsByWorkspaceId` on the selected workspace. An override
selects a workspace, not a connector or permission grant. If the destination
is ambiguous, the tool is unavailable or access is denied, warn with the
affected scope and reason. Do not silently switch sources. Keep the ARG
snapshot, set `HISTORY_AVAILABLE` false for that group and show **No data**
for missing history, never 100%.

Collect `history_rows` for coverage, not just one workspace-wide timestamp:

```kql
AzureActivity
| where TimeGenerated >= ago(365d) and CategoryValue =~ "ResourceHealth"
| where SubscriptionId in~ ("<sub1>", "<sub2>", ...)
| extend resId=tolower(_ResourceId), state=tostring(parse_json(Properties).currentHealthStatus)
| extend parts=split(resId, "/")
| extend rt=strcat(tostring(parts[6]), "/", tostring(parts[7]))
| where array_length(parts) == 9 or (array_length(parts) == 11 and rt == "microsoft.sql/servers" and tostring(parts[9]) == "databases")
| where rt in ("microsoft.compute/virtualmachines", "microsoft.sql/servers",
    "microsoft.sql/managedinstances", "microsoft.web/sites", "microsoft.web/serverfarms",
    "microsoft.storage/storageaccounts")
| where isnotempty(resId) and state in~ ("Available","Unavailable","Degraded")
| summarize HistoryStart=min(TimeGenerated) by resId, mo=format_datetime(TimeGenerated, "yyyy-MM")
```

**Interpret the result and set the Step 5 inputs accordingly:**

- Keep `HistoryStart` on each row. Use the earliest valid scoped start as
  `HISTORY_START`. Record the query time and the requested start and end.
  Late arrivals can change a later run; never silently refresh an old result.
  Set `HISTORY_AVAILABLE` true only if coverage and incident queries completed
  without errors or truncation. Set it false on missing evidence and disclose why.
  An empty result does not establish that diagnostics are disabled.
- Only estimate a cell when every counted resource has a health record that
  month. This is event coverage, not continuous monitoring. Service Health
  and the current snapshot cannot establish historical coverage.

### Step 4c — Per-incident detail

Keep recovery events until after grouping by resource and correlation ID.
Exclude user-initiated groups. A missing or ambiguous recovery is an unknown
duration, not zero downtime. Keep `CorrelationId` in `impacted_detail`.

```kql
AzureActivity
| where TimeGenerated >= ago(365d) and CategoryValue =~ "ResourceHealth"
| where SubscriptionId in~ ("<sub1>", "<sub2>", ...)
| extend parsed = parse_json(Properties)
| extend availState = tostring(parsed.currentHealthStatus)
| extend cause = tostring(parsed.cause)
| extend resId = tolower(_ResourceId)
| extend subId = tolower(tostring(split(resId, "/")[2]))
| extend segments = split(resId, "/")
| extend resType = strcat(tostring(segments[6]), "/", tostring(segments[7]))
| where array_length(segments) == 9 or (array_length(segments) == 11 and resType == "microsoft.sql/servers" and tostring(segments[9]) == "databases")
| where resType in ("microsoft.compute/virtualmachines",
    "microsoft.sql/servers", "microsoft.sql/managedinstances",
    "microsoft.web/sites", "microsoft.web/serverfarms",
    "microsoft.storage/storageaccounts")
| extend ServiceCategory = case(
    resType contains "virtualmachine", "Compute",
    resType startswith "microsoft.sql/", "SQL DB",
    resType startswith "microsoft.web/", "Web Apps",
    resType contains "storageaccounts", "Storage", "Other")
| summarize
    Events=countif(availState =~ "Unavailable"),
    UserEvents=countif(cause =~ "UserInitiated"),
    ImpactStart=minif(TimeGenerated, availState =~ "Unavailable"),
    LastDown=maxif(TimeGenerated, availState =~ "Unavailable"),
    FirstRecovery=minif(TimeGenerated, availState =~ "Available"),
    FinalCause=take_anyif(cause, isnotempty(cause) and cause !~ "Unknown")
  by CorrelationId, resId, subId, ServiceCategory
| where Events > 0 and UserEvents == 0
| extend ImpactEnd=iff(isnotempty(CorrelationId) and FirstRecovery > LastDown, FirstRecovery, datetime(null))
| extend DurationMin=datetime_diff('second', ImpactEnd, ImpactStart) / 60.0
| project CorrelationId, resId, subId, ServiceCategory, Events, ImpactStart, ImpactEnd, DurationMin, cause=FinalCause
| order by DurationMin desc
```

### Step 4d — Customer deallocate events (false-positive filter)

```kql
AzureActivity
| where TimeGenerated >= ago(365d) and SubscriptionId in~ ("<sub1>", "<sub2>", ...)
| where CategoryValue == "Administrative"
| where OperationNameValue in~ (
    "Microsoft.Compute/virtualMachines/deallocate/action",
    "Microsoft.Compute/virtualMachines/powerOff/action")
| where ActivityStatusValue == "Success"
| project resId = tolower(_ResourceId), DeallocTime = TimeGenerated
| distinct resId, DeallocTime
| order by resId asc, DeallocTime asc
```

### Step 4e — Resource-to-cell lookup (Resource Graph)

```bash
az graph query -q "Resources
| where type in~ ('microsoft.compute/virtualmachines','microsoft.compute/virtualmachinescalesets','microsoft.sql/servers/databases','microsoft.sql/servers','microsoft.sql/managedinstances','microsoft.web/sites','microsoft.web/serverfarms','microsoft.storage/storageaccounts')
| extend ServiceCategory = case(type startswith 'microsoft.compute/', 'Compute', type startswith 'microsoft.sql/', 'SQL DB', type startswith 'microsoft.web/', 'Web Apps', 'Storage')
| project id, name, resourceGroup, location, ServiceCategory
| order by id asc" --subscriptions $SUBS --first 1000 -o json
```

Page with skip tokens if >1000 rows.

## Step 5 — Compute availability (run verbatim)

Use a fresh private working directory. Save `sla-inputs.json` with the actual
JSON arrays `count_rows` (1), `health_rows` (2), `incident_rows` (3),
`history_rows` (4), `impacted_detail` (4c), `deallocate_events` (4d),
`vm_tags` (4e; no tag values) and `HISTORY_START` (UTC string or null),
`HISTORY_AVAILABLE` (boolean) and `WINDOW_END` (the UTC query cutoff, not
the time the report is rendered). Use empty arrays for unavailable history only
with the coverage flag false. Keep data out of executable code. Extract the
single Python block below unchanged and run it with `python3` via `RunInTerminal`
or `ExecutePythonCode` where it can access the same files.

Availability formula per (region, category, month) cell:

```
Availability % = (FleetMinutes - DowntimeMinutes) / FleetMinutes * 100
```

where `DowntimeMinutes` counts the portion of each paired interval in the cell
and `FleetMinutes` uses only the elapsed portion of the covered month.

The deallocate filter runs **before** the availability calculation so SLA
Overview, heatmap, and Section 5 all use the same filtered dataset.

```python
# ============================================================
# SLA availability report — DETERMINISTIC. Do not edit logic.
# Run in a private directory containing the collected JSON input.
# ============================================================
from datetime import datetime, timezone, timedelta
import calendar
import json

with open("sla-inputs.json", encoding="utf-8-sig") as source:
    inputs = json.load(source)
count_rows = inputs["count_rows"]
health_rows = inputs["health_rows"]
incident_rows = inputs["incident_rows"]
history_rows = inputs["history_rows"]
impacted_detail = inputs["impacted_detail"]
vm_tags = inputs["vm_tags"]
deallocate_events = inputs["deallocate_events"]
REPORT_MONTHS = 12   # max months (capped by HISTORY_START)
HISTORY_START = inputs["HISTORY_START"]
HISTORY_AVAILABLE = inputs["HISTORY_AVAILABLE"]

CATEGORIES   = ["Compute", "SQL DB", "Web Apps", "Storage"]
SVC_KEYWORDS  = {
    "Compute": ["virtual machine", "compute", "vm scale"],
    "SQL DB":  ["sql"],
    "Web Apps":["app service", "web app", "web sites"],
    "Storage": ["storage"],
}

def ticks_to_dt(ticks):
    if ticks in (None, "", "0"): return None
    try: t = int(ticks)
    except (TypeError, ValueError): return None
    if t <= 0: return None
    dt = datetime(1, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=t // 10)
    return dt if dt.year >= 2000 else None

def incident_category(inc):
    text = (str(inc.get("impactedServices", "")) + " " + str(inc.get("Title", ""))).lower()
    return [c for c, kws in SVC_KEYWORDS.items() if any(k in text for k in kws)]

def norm_region(name):
    return "".join(str(name).lower().split()) if name else ""

def incident_regions(inc):
    out = set()
    imp = inc.get("impactedServices")
    if isinstance(imp, list):
        for svc in imp:
            if not isinstance(svc, dict): continue
            for rg in svc.get("ImpactedRegions", []) or []:
                if isinstance(rg, dict):
                    name = rg.get("ImpactedRegion") or rg.get("RegionName")
                else:
                    name = rg
                if name: out.add(norm_region(name))
    return out

def utc(value):
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)

now = datetime.now(timezone.utc)
cutoff = utc(inputs["WINDOW_END"])
if not cutoff or cutoff > now:
    raise ValueError("Expected a valid, elapsed UTC query cutoff")
tag_map = {t["id"].lower(): t for t in vm_tags}
covered = set()
first_seen = {}
for row in history_rows:
    rid = row["resId"].lower()
    if rid not in tag_map: continue
    stamp = utc(row.get("HistoryStart"))
    if not stamp or stamp > cutoff or stamp.strftime("%Y-%m") != row["mo"]:
        raise ValueError("Missing or inconsistent Resource Health month boundary")
    covered.add((rid, row["mo"]))
    first_seen[rid] = min(first_seen.get(rid, stamp), stamp)

_hist = utc(HISTORY_START)
NO_HISTORY = HISTORY_AVAILABLE is not True or not covered or _hist is None or _hist >= cutoff
last = cutoff - timedelta(microseconds=1)
if not NO_HISTORY:
    _hist = max(_hist, min(first_seen.values()))
    hist_months = (last.year - _hist.year) * 12 + (last.month - _hist.month) + 1
    REPORT_MONTHS = min(REPORT_MONTHS, max(1, hist_months))

months = []
y, m = last.year, last.month
for _ in range(REPORT_MONTHS):
    months.append((y, m)); m -= 1
    if m == 0: m = 12; y -= 1
months.reverse()
month_labels = [f"{calendar.month_abbr[m]} {y}" for (y, m) in months]

counts = {}
for r in count_rows:
    k = (norm_region(r["location"]), r["ServiceCategory"])
    counts[k] = counts.get(k, 0) + int(r["ResourceCount"])
regions = sorted({loc for (loc, _) in counts})

members = {}
for rid, t in tag_map.items():
    members.setdefault((norm_region(t["location"]), t["ServiceCategory"]), set()).add(rid)
for row in health_rows:
    if not row.get("location"):
        row["location"] = tag_map.get(row["resourceId"].lower(), {}).get("location")

seen, incidents = set(), []
for inc in incident_rows:
    nm = inc.get("name")
    if nm in seen: continue
    seen.add(nm)
    s = ticks_to_dt(inc.get("ImpactStartTime")); e = ticks_to_dt(inc.get("ImpactMitigationTime"))
    incidents.append({**inc, "_start": s, "_end": e,
                      "_regions": incident_regions(inc), "_cats": incident_category(inc)})

# --- DEALLOCATE FILTER (before availability) ---
dealloc_days = set()
for de in deallocate_events:
    rid = de.get("resId", "").lower()
    dt_str = str(de.get("DeallocTime", ""))[:10]
    if rid and dt_str:
        dealloc_days.add((rid, dt_str))
        try:
            _d = datetime.strptime(dt_str, "%Y-%m-%d")
            dealloc_days.add((rid, (_d + timedelta(days=1)).strftime("%Y-%m-%d")))
        except ValueError:
            pass

_filtered_detail = []
_excluded_dealloc = 0
for d in impacted_detail:
    rid = d.get("resId", "").lower()
    impact_day = str(d.get("ImpactStart", ""))[:10]
    if (rid, impact_day) in dealloc_days:
        _excluded_dealloc += 1
        continue
    _filtered_detail.append(d)
impacted_detail = _filtered_detail

# --- PER-MONTH DOWNTIME ---
intervals = {}
unpaired = 0
for d in impacted_detail:
    start, end = utc(d.get("ImpactStart")), utc(d.get("ImpactEnd"))
    if start is None or end is None or end <= start or not d.get("CorrelationId"):
        end = None
        unpaired += 1
    d["DurationMin"] = round((end - start).total_seconds() / 60, 2) if end else None
    intervals.setdefault(d["resId"].lower(), []).append((start, end))

def availability(region, cat, y, mo):
    rc = counts.get((region, cat), 0)
    ids = members.get((region, cat), set())
    if NO_HISTORY or not rc or len(ids) != rc: return None
    month = datetime(y, mo, 1, tzinfo=timezone.utc)
    if not all((rid, month.strftime("%Y-%m")) in covered for rid in ids): return None
    left = max(month, _hist, max(first_seen[rid] for rid in ids))
    right = min(month + timedelta(days=calendar.monthrange(y, mo)[1]), cutoff)
    if right <= left: return None
    down = 0
    for rid in ids:
        spans = []
        for start, end in intervals.get(rid, []):
            if start is None: return None
            if start >= right: continue
            if end is None: return None
            if end > left: spans.append((max(start, left), min(end, right)))
        # Count overlapping outage windows on the same resource only once.
        cursor = left
        for start, end in sorted(spans):
            down += max(0, (end - max(cursor, start)).total_seconds())
            cursor = max(cursor, end)
    return 100 * (1 - down / (rc * (right - left).total_seconds()))

SLA_BANDS = [
    (99.9, 0, "\U0001F7E2", "#2E7D32", ">=99.9% (no credit)"),
    (99.0, 1, "\U0001F7E1", "#F2C744", "<99.9% (10% credit)"),
    (95.0, 2, "\U0001F7E0", "#E8862E", "<99% (25% credit)"),
    (0.0,  3, "\U0001F534", "#C62828", "<95% (100% credit)"),
]

def band_index(p):
    for thr, idx, _emoji, _hex, _lbl in SLA_BANDS:
        if p >= thr: return idx
    return 3

# "No data" band: a month with no collected Resource Health history. Distinct
# from N/A (no resources). Rendered slate, never counted toward availability.
NODATA_INDEX = len(SLA_BANDS)  # 4

def band(p):
    if p is None: return "N/A"
    return f"{SLA_BANDS[band_index(p)][2]} {p:.4f}%"

# --- SECTION 1: SLA Overview ---
print("> **Estimation only -- not an official SLA measurement.** Validate against your own monitoring.\n")
print(f"_Reporting window: {month_labels[0]} -- {month_labels[-1]} . Cutoff: {cutoff:%Y-%m-%d %H:%M UTC} . Regions: {len(regions)} . Generated: {now:%Y-%m-%d %H:%M UTC}_\n")
if not NO_HISTORY:
    print(f"_Resource Health records start {_hist:%Y-%m-%d %H:%M UTC}. Estimates require monthly records for every counted resource, not continuous monitoring._\n")
if NO_HISTORY:
    print("> **No verified Resource Health history.** Check workspace, export, permissions, time range and retention. Missing data is not uptime.\n")
print(f"_Snapshot: {len(health_rows)} status rows; {sum(not r.get('location') for r in health_rows)} without a location. Unpaired intervals: {unpaired}._\n")
print("_Legend: \U0001F7E2 >=99.9% no credit . \U0001F7E1 <99.9% 10% . \U0001F7E0 <99% 25% . \U0001F534 <95% 100% . N/A no resources . \U0001F537 No data (history not collected)_\n")
print("## 1. SLA Overview\n")
hdr = ["Region", "Service", "Resource Count"] + month_labels
print("| " + " | ".join(hdr) + " |")
print("|" + "---|" * len(hdr))
breaches = []
measured = 0
for region in regions:
    for cat in CATEGORIES:
        rc = counts.get((region, cat), 0)
        cells = []
        for (yy, mm) in months:
            if rc == 0:
                cells.append("N/A")
                continue
            p = availability(region, cat, yy, mm)
            if p is None:
                cells.append("No data")
                continue
            measured += 1
            cells.append(band(p))
            if p is not None and p < 99.9:
                breaches.append((region, cat, f"{calendar.month_abbr[mm]} {yy}", p))
        print("| " + " | ".join([region, cat, str(rc)] + cells) + " |")

# --- SECTION 2: Incidents & Alerts (last month) ---
print("\n## 2. Incidents & Alerts (last month)\n")
last_y, last_m = months[-1]
recent = [i for i in incidents if i["_start"] and (i["_start"].year, i["_start"].month) == (last_y, last_m)]
if not recent:
    print("_No ServiceIssue incidents recorded in the last month._")
else:
    print("| Status | Title | Impact Start | Impact End | Regions | Summary |")
    print("|---|---|---|---|---|---|")
    for i in sorted(recent, key=lambda x: x["_start"]):
        print(f"| {i.get('status','')} | {str(i.get('Title',''))[:60]} | "
              f"{i['_start']:%Y-%m-%d %H:%M} | {(i['_end'].strftime('%Y-%m-%d %H:%M') if i['_end'] else 'ongoing')} | "
              f"{', '.join(sorted(i['_regions'])) or 'n/a'} | {str(i.get('summary',''))[:80]} |")

# --- SECTION 3: Health Timeline ---
print("\n## 3. Health Timeline (full window)\n")
if not regions:
    print("No in-scope resources.")
elif not measured:
    print("Insufficient coverage to estimate availability. No SLA conclusion.")
elif not breaches:
    print("No measured cell was below 99.9%. Unassessed cells are excluded.")
else:
    print("Cells below 99.9% (SLA service credit may apply):\n")
    for region, cat, label, p in breaches:
        print(f"- {SLA_BANDS[band_index(p)][2]} **{region} / {cat} / {label}** -- {p:.4f}% ({SLA_BANDS[band_index(p)][4]})")

# --- HEATMAP ---
heatmap_rows, heatmap_pct, heatmap_band, heatmap_counts = [], [], [], []
for region in regions:
    for cat in CATEGORIES:
        rc = counts.get((region, cat), 0)
        pct_row, band_row = [], []
        for (yy, mm) in months:
            if rc == 0:
                pct_row.append(None); band_row.append(None)
            else:
                p = availability(region, cat, yy, mm)
                pct_row.append(round(p, 4) if p is not None else None)
                band_row.append(band_index(p) if p is not None else NODATA_INDEX)
        heatmap_rows.append(f"{region} / {cat} ({rc})")
        heatmap_pct.append(pct_row)
        heatmap_band.append(band_row)
        heatmap_counts.append(rc)

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from matplotlib.colors import ListedColormap, BoundaryNorm
from matplotlib.patches import Patch

NA_COLOR = "#BDBDBD"
NODATA_COLOR = "#90A4AE"
band_cmap = ListedColormap([b[3] for b in SLA_BANDS] + [NODATA_COLOR])
band_cmap.set_bad(NA_COLOR)
band_norm = BoundaryNorm([0, 1, 2, 3, 4, 5], band_cmap.N)

nrows, ncols = len(heatmap_rows), len(month_labels)
Z = np.ma.masked_invalid(np.array(
    [[(np.nan if b is None else b) for b in row] for row in heatmap_band],
    dtype=float))

fig_w = max(8.0, 0.95 * ncols + 3.0)
fig_h = max(2.5, 0.55 * nrows + 2.0)
fig, ax = plt.subplots(figsize=(fig_w, fig_h))
if nrows:
    ax.imshow(Z, aspect="auto", cmap=band_cmap, norm=band_norm)
else:
    ax.set_axis_off()
    ax.text(0.5, 0.5, "No in-scope resources", ha="center", va="center")

ax.set_xticks(range(ncols))
ax.set_xticklabels(month_labels, rotation=45, ha="right", fontsize=8)
ax.set_yticks(range(nrows))
ax.set_yticklabels(heatmap_rows, fontsize=8)
ax.set_title(
    f"Azure Estimated Availability (%) -- {month_labels[0]} to {month_labels[-1]}",
    fontsize=11, fontweight="bold", loc="left")
ax.set_xticks(np.arange(-0.5, ncols, 1), minor=True)
ax.set_yticks(np.arange(-0.5, nrows, 1), minor=True)
ax.grid(which="minor", color="white", linewidth=1.5)
ax.tick_params(which="minor", length=0)

for i in range(nrows):
    for j in range(ncols):
        b = heatmap_band[i][j]
        p = heatmap_pct[i][j]
        if heatmap_counts[i] == 0:
            txt, fg = "N/A", "#666666"
        elif b == NODATA_INDEX:
            txt, fg = "n/d", "white"
        elif b is None:
            txt, fg = "--", "#333333"
        else:
            txt = f"{p:.2f}" if p is not None else "--"
            fg = "black" if b == 1 else "white"
        ax.text(j, i, txt, ha="center", va="center", fontsize=7, color=fg)

legend_handles = [Patch(facecolor=b[3], label=b[4]) for b in SLA_BANDS] + \
                 [Patch(facecolor=NA_COLOR, label="N/A (no resources)"),
                  Patch(facecolor=NODATA_COLOR, label="No data (history not collected)")]
ax.legend(handles=legend_handles, loc="upper center", bbox_to_anchor=(0.5, -0.22),
          ncol=6, fontsize=7, frameon=False)

import os
HEATMAP_PNG = os.path.abspath("sla_availability_heatmap.png")
fig.savefig(HEATMAP_PNG, dpi=150, bbox_inches="tight")
plt.close(fig)
print("\n## 4. Heatmap\n")
print(f"Heatmap image saved -- ATTACH THIS FILE to the report: {HEATMAP_PNG}")
print("Do NOT re-plot with PlotHeatmap (wrong palette and column ordering).")

# --- SECTION 5: Impacted Resource Detail (Top 10 + downloadable CSV) ---
if impacted_detail:
    print("\n## 5. Impacted Resource Detail\n")
    print("Resources that reported `Unavailable` Resource Health events")
    print("(excluding UserInitiated and customer-deallocated VMs).\n")

    if _excluded_dealloc > 0:
        print(f"_Excluded {_excluded_dealloc} deallocate false positive(s)._\n")

    # Per-incident rows (one row per CorrelationId x resource) -> full CSV export.
    rows_out = []
    for d in impacted_detail:
        rid = d.get("resId", "")
        t = tag_map.get(rid.lower(), {})
        parts = rid.rstrip("/").split("/")
        res_name = t.get("name", parts[-1] if parts else rid)
        rg = t.get("resourceGroup", "")
        if not rg and len(parts) > 4:
            rg = parts[4]
        rows_out.append({
            "name": res_name,
            "resId": rid,
            "rg": rg,
            "sub": d.get("subId", ""),
            "cat": d.get("ServiceCategory", ""),
            "cause": d.get("cause", ""),
            "events": int(d.get("Events", 0)),
            "start": str(d.get("ImpactStart", ""))[:19],
            "end": str(d.get("ImpactEnd") or "")[:19],
            "dur": d["DurationMin"],
            "incident_id": d.get("CorrelationId", ""),
        })
    rows_out.sort(key=lambda r: -(r["dur"] or 0))

    # Write the downloadable CSV of ALL impacted resources.
    import csv
    CSV_PATH = os.path.abspath("sla_impacted_resources.csv")
    with open(CSV_PATH, "w", newline="", encoding="utf-8") as _f:
        _w = csv.writer(_f)
        _w.writerow(["Name", "ResourceId", "ResourceGroup", "SubscriptionId",
                     "ServiceCategory", "Reason", "Events",
                     "ImpactStartUTC", "ImpactEndUTC", "DurationMinutes",
                     "IncidentId"])
        for r in rows_out:
            _w.writerow([r["name"], r["resId"], r["rg"], r["sub"], r["cat"],
                         r["cause"], r["events"], r["start"], r["end"],
                         r["dur"], r["incident_id"]])

    # Top 10 resources by TOTAL downtime (aggregated across their incidents).
    per_res = {}
    for r in rows_out:
        if r["dur"] is None: continue
        a = per_res.get(r["resId"])
        if a is None:
            a = {"name": r["name"], "rg": r["rg"], "sub": r["sub"],
                 "cat": r["cat"], "dur": 0, "events": 0,
                 "incidents": set(), "causes": set(),
                 "start": r["start"], "end": r["end"]}
            per_res[r["resId"]] = a
        a["dur"] += r["dur"]
        a["events"] += r["events"]
        if r["incident_id"]: a["incidents"].add(r["incident_id"])
        if r["cause"]: a["causes"].add(r["cause"])
        if r["start"] and (not a["start"] or r["start"] < a["start"]): a["start"] = r["start"]
        if r["end"] and r["end"] > a["end"]: a["end"] = r["end"]
    top10 = sorted(per_res.values(), key=lambda x: -x["dur"])[:10]

    print("### Top 10 impacted resources by known incident minutes (unpaired intervals excluded)\n")
    print("| # | Resource | Resource Group | Subscription | Category | Reason(s) | Incidents | Total Downtime (min) | First Impact (UTC) | Last Impact (UTC) |")
    print("|---|---|---|---|---|---|---|---|---|---|")
    for n, a in enumerate(top10, 1):
        reasons = ", ".join(sorted(a["causes"])) or "Unknown"
        inc = ", ".join(sorted(a["incidents"])) or "-"
        print(f"| {n} | {a['name']} | {a['rg']} | {a['sub']} | {a['cat']} | "
              f"{reasons[:60]} | {inc[:40]} | {a['dur']} | {a['start']} | {a['end']} |")

    print(f"\n_Top 10 of {len(per_res)} impacted resource(s); {len(rows_out)} total impact incident-row(s)._")
    print(f"\n**Downloadable CSV (all impacted resources) -- ATTACH THIS FILE to the report:** {CSV_PATH}")
    print("_CSV columns: Name, ResourceId, ResourceGroup, SubscriptionId, ServiceCategory, Reason, Events, ImpactStartUTC, ImpactEndUTC, DurationMinutes, IncidentId._")
else:
    print("\n## 5. Impacted Resource Detail\n")
    print("_No incident rows to export; no CSV was generated._")
```

## Step 5b — Accuracy rubberduck of the Top 10 (cross-check with utilization metrics)

After Step 5, **rubberduck the Top 10 impacted resources** (the table the script
printed in Section 5) to verify each claimed impact is real. A genuinely
*Unavailable* resource cannot serve traffic — so if utilization/availability
metrics show it was actively running and reachable **during the claimed impact
window**, the Resource Health event is suspect and we must say so transparently.

For each of the Top 10, query metrics over a window of **6h before -> 6h after**
the impact (use `AnalyzeMetrics` or `az monitor metrics list`), picking the
signal that proves reachability for that resource type:

| Category | Resource type | Primary signal | Corroborating signals |
|----------|---------------|----------------|------------------------|
| Compute  | `Microsoft.Compute/virtualMachines` | `VmAvailabilityMetric` (Average) | `Percentage CPU`, `Network In/Out Total` |
| Compute  | `Microsoft.Compute/virtualMachineScaleSets` | `VmAvailabilityMetric` | `Percentage CPU` |
| SQL DB   | `Microsoft.Sql/servers/databases` | `cpu_percent` / `dtu_consumption_percent` | `connection_successful`, `storage_percent` |
| Web Apps | `Microsoft.Web/sites` | `Requests` + `Http5xx` | `CpuTime`, `HealthCheckStatus` |
| Storage  | `Microsoft.Storage/storageAccounts` | `Availability` (Average %) | `Transactions`, `SuccessE2ELatency` |

Interpretation (per resource, during the impact window):

- **Confirmed** — the signal shows the resource was down/unreachable (VM
  `VmAvailabilityMetric` ~0, Storage `Availability` < 100%, Web Apps serving
  only `Http5xx` with no successful `Requests`, SQL no successful connections).
- **Contradicted (transparency flag)** — the resource was clearly *up and
  serving* during the window (steady non-zero CPU, successful requests/
  transactions, `VmAvailabilityMetric` = 1.0, Storage `Availability` = 100%).
  The Resource Health *Unavailable* event likely does **not** reflect real
  customer impact (platform annotation, health-probe blip, metadata event).
  **Disclose it** — keep the row but mark it Contradicted.
- **Customer-off** — `VmAvailabilityMetric` all-zero with no CPU/network and a
  nearby deallocate/stop -> false positive; remove from Section 5 totals.
- **Inconclusive** — metric missing, resource deleted (404), or flat at the
  default with no corroboration -> cannot verify; state so.

Emit a **Section 5a** table and be explicit about anything we could not stand
behind:

```markdown
### 5a. Accuracy validation -- Top 10 rubberduck

| # | Resource | Category | Claimed Downtime (min) | Signal checked | Observed during window | Verdict |
|---|---|---|---|---|---|---|
```

Transparency rule: if **any** Top 10 row is *Contradicted* or *Customer-off*,
add a short note under the table naming those resources and stating that their
Resource Health events were not corroborated by utilization metrics, so the
real availability impact is likely lower than the Resource Health-derived
estimate. Only *Customer-off* rows are removed from totals; *Contradicted* rows
stay but are flagged. Step 5b adjusts Sections 5 and 5a only — it does NOT change
the SLA Overview or heatmap (those remain the deterministic Resource Health
estimate).

## Step 6 — Report output

Attach the heatmap PNG at the top of the report. Do **not** call `PlotHeatmap`
(wrong palette, alphabetical column sort). The script renders the heatmap with
correct SLA-credit-tier colours and chronological months.

If Step 4c has retained incidents, the script also writes a **downloadable CSV**
of impacted resources (blank duration means recovery was not confirmed)
(`sla_impacted_resources.csv`, path printed in Section 5). **Attach that CSV**
to the report alongside the heatmap PNG.

Report sections (in order):
1. **SLA Overview** — region × category, one column per month, colour-banded
   (`No data` = month has no collected Resource Health history; `N/A` = no resources)
2. **Incidents & Alerts** — Service Health incidents from the last month
3. **Health Timeline** — SLA breach callouts across the full window
4. **Heatmap** — attached PNG
5. **Impacted Resource Detail** — Top 10 by total downtime + downloadable CSV (all impacted resources)
5a. **Accuracy validation** — Top 10 rubberducked against utilization/availability metrics (transparency flags)