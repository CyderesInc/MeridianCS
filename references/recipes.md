# Meridian recipe library — ready-to-run answers for common questions

Map a user's question to a command. Every command is `python scripts/meridian.py <verb> ...` (run from
the skill directory, or pass an absolute path) and returns JSON to format per SKILL.md §4. Field names
are case-sensitive and vary by stack — run `meridian.py refresh-fields --search <term>` first if
unsure a field exists.

`--where` takes one `"<FieldName> <operator> <Type> <value>"` clause and is **repeatable**; repeated
clauses are ANDed. Numeric values are unquoted, and `==`/`in` are case-sensitive (see
query-syntax.md).

## Verb cheat-sheet

The verb for each question shape. For a verb's exact flags run `meridian.py <verb> --help`: this list
carries none on purpose, because a copy of the flags drifts behind the code.

- **api** (ask) — raw call, for an endpoint no other verb covers
- **top** (rank) — top-N by a numeric field
- **profile** (investigate) — one entity and its blast radius
- **compare** — two entities side by side
- **list** — everything matching a filter, or just the count
- **summary** — group-by breakdown, or whole-stack totals
- **worklist** — one exposure's assets grouped by who owns them, to hand to each team
- **check** — token capability preflight
- **refresh-fields** — cache and search this stack's fields
- **labels** — the customer's own SmartLabels
- **digest** — a whole periodic posture review in one call
- **report** — Cyderes-branded PDF from any verb's JSON

## Picking the cheapest shape of the answer

The row-returning verbs take `--format csv --out` (`top`, `list`, `summary`) and `--select` (`top`, `list`), and
which one you reach for decides whether an answer costs a few hundred characters or a few hundred
thousand. Measured on the demo stack, the same 1,198 KEV-carrying assets:

| the question | the shape | cost |
|---|---|---|
| "how many X?" | `--count-only` | 101 chars |
| "show me the worst ones" | `top --top 5 --select` | 547 chars |
| "the first page of them" | `--limit 10 --select` | 995 chars |
| "list them all" (readable) | `--all --select Asset_Name,Count_KEV` | 94,294 chars |
| "list them all" (bare) | `--all` | **288,137 chars** |
| a set to work from | `--all --format csv --out kev.csv` | **347 chars** + 75KB on disk |

- **Always pass `--select`** with just the columns the answer uses. Without it every row carries
  the default six fields whether the answer needs them or not.
- **Past a few hundred rows, use `--format csv --out <file>`.** The JSON envelope still prints —
  `totalRecords`, `truncated`, the completeness flags — so report the count, name the file, and read
  back only the slice the question needs. `--all` at the 5,000-row ceiling is roughly 229,000 tokens
  of raw rows: the ceiling is a rate-limit fact *and* a context fact.
- A narrower `--where` beats a wider one plus filtering afterwards — the API charges the same per
  page either way, and the narrow one never enters the answer.

## Posture & inventory

- "How many assets/users? overall posture" → `meridian.py summary --metrics`
- "Break assets down by risk level" → `meridian.py summary --table asset --by Risk_Level`
- "Assets by OS / by cloud / by type" → `--by OS` · `--by sourcetype` · `--by Lucidum_Asset_Type`
- "Users by department" → `meridian.py summary --table user --by Owner_Department`
- "High-risk users by department" → `meridian.py summary --table user --by Owner_Department --where "Risk_Level == String 3-high"`

## Risk ranking

Read the [Risk model](field-map.md#risk-model-both-asset-and-user) first: order by `Risk_Score`,
tier by `Risk_Level`, and never threshold or compare the raw score across tables.

- "Top 10 riskiest assets / users" → `meridian.py top --table asset --field Risk_Score --top 10`
- "Riskiest users in Legal" → `meridian.py top --table user --field Risk_Score --top 10 --where "Owner_Department == String Legal"`
  (assets carry `Owner_Department` too: `--table asset` for "riskiest assets in Legal")
- "What's driving our risk?" / "why are users high risk?" → `meridian.py summary --table user --by RiskReason1 --where "Risk_Level == String 3-high"`
  (`--table asset` likewise). Records with no `RiskReason1` had no factor identified: report
  `recordsWithoutField` as that, not as low risk.
- "Is an asset riskier than a user?" → compare `Risk_STD` (both 1–100), never `Risk_Score`
- "Our own risk ranking" / crown jewels / department weighting → `meridian.py labels --search risk`,
  then `top --field <that label's field>`
- "Most-vulnerable assets by KEV count" → `meridian.py top --table asset --field Count_KEV --top 10`

## Vulnerability / exposure

- "Assets with known-exploited vulns (KEVs)" → `meridian.py list --table asset --where "Count_KEV >= Integer 1" --count-only` (drop `--count-only` for rows; add `--all` for every match rather than the first 50)
- "Public assets with KEVs" → `meridian.py list --table asset --where "Is_Public == Binary 1" --where "Count_KEV >= Integer 1"`
- "Unencrypted assets holding confidential data" → `meridian.py list --table asset --where "Is_Encrypted == Binary 0" --where "Data_Classification == String Confidential"`
- "End-of-life OS inventory" → `meridian.py list --table asset --where "OS match String Windows XP"` (repeat for `Windows Server 2012`, `Ubuntu 16.04`, etc., or `--by OS` on `summary` to see all)

## Agent / tool coverage ("what's missing CrowdStrike?")

**Use `controls`. One command, never a subtraction.** Meridian holds one asset node per data source
(joined by `SAME_AS`, which `/CMDB/v2/data/cmdb` does not traverse), so `count(all) − count(has_agent)`
counts covered machines' other representations as gaps. `controls` counts inside one deduplicated
population and puts each figure beside its own denominator; see [field-map.md](field-map.md)
response quirks for the measured overstatements.

```bash
python scripts/meridian.py controls                                 # all four controls
python scripts/meridian.py controls --connector crowdstrike         # one named tool
python scripts/meridian.py controls --missing edr --select Asset_Name,OS   # the assets themselves
python scripts/meridian.py controls --control mdm --by Lucidum_Asset_Type  # split one gap
python scripts/meridian.py controls --control edr --population "Lucidum_Asset_Type == String Workstation"
```

- **Show its `markdown` as it stands.** The four controls are endpoint protection (`edr`), device
  management (`mdm`), vulnerability scanning (`vuln`) and disk encryption (`encryption`).
- **A `state` other than `measured` is not a gap.** `not_configured`: no recognised source for that
  control feeds this stack. `no_data`: a source is configured and no record carries it. `unknown`:
  it could not be measured, and `reason` says why. None of them is zero and none is "nothing is
  covered".
- **The encryption share is of the assets that report the field**, and the row says how many do
  not. When it gives no share (`shareWithheld`), quote the counts and the reason, not a percentage
  of your own.
- **The population is the stack's `Online Compute` label.** If the stack has none the verb says so
  and gives no figure; pass `--population "<where>"` with a filter the user agrees describes their
  fleet. `labels --search compute` shows what this stack offers.
- **Don't reach for `Missing_Sources`**: it exists in metadata on both tables and is entirely
  unpopulated (see [field-map.md](field-map.md) response quirks).
- **If the customer's console disagrees, the console is right**: it traverses `SAME_AS`. Say so,
  correct the figure, and reconcile by grouping the surplus records by `sourcetype` combination.
- **By hand, only for what `controls` does not cover** (a user-table signal, say). The same rules
  hold: one query inside a deduplicated population, `sourcetype not in List <values>` for the gap,
  the complement `in` as a check that the two add up, and the exact `sourcetype` values confirmed
  first, because a value matching nothing returns 0 records and reads as "none anywhere".

## Whose is it (owner worklist)

**Read [worklist.md](worklist.md) first.** It has what to say with the list, and when there is no
list. `<out-dir>` is the user's own folder and `<scratch>` the session scratchpad.

- "Which teams own our known-exploited assets?" / "give each department its list to fix" →

  ```bash
  python scripts/meridian.py worklist --exposure kev --out "<out-dir>/kev.csv" --json-out <scratch>/kev.json
  python scripts/meridian.py report --input <scratch>/kev.json --out "<out-dir>/KEV-Worklist.pdf"
  ```

- "One file per team" → add `--split-dir "<out-dir>/kev-by-team"`, a new folder for each run.
- "By manager" / "by owner" / by one of their own labels → `--by manager`, `--by owner`, `--by <field>`.
- Critical vulnerabilities, or the top risk tier → `--exposure critical`, `--exposure risk`.
- "How big would that be?" → `--count-only`, which reads no record.

## Identity / hygiene

- "Users with MFA disabled" → `meridian.py list --table user --where "Count_No_MFA >= Integer 1"`
- "Users with leaked credentials" → `meridian.py list --table user --where "Threat_List match List Leaked Password"`
- "Non-compliant users (SailPoint)" → `meridian.py list --table user --where "Count_Non_Compliance >= Integer 1"`
- "Investigate <person>" / "their risks and recommendations" → `meridian.py profile --name "<name>"` (accepts partial/display names). A name taken from earlier Meridian output, such as the top row of `top`, goes through `--args-file` and is never typed into the command (SKILL.md §5). The response carries `findings` and `recommendations` already — present those; don't re-derive them and don't render a report just to read them.

## Certificates & time-based

**Never use the windowed operators** (`within past`, `within future`, `within`, …). They don't work —
half return HTTP 400, half return every record while silently ignoring the window. `meridian.py`
refuses them. Use a relative value, which it resolves to an absolute timestamp client-side; see
query-syntax.md for the measurements.

- "Certs expiring in the next 90 days" →

  ```bash
  python scripts/meridian.py list --table asset --where "Lucidum_Asset_Type match String Certificate" --where "Expired_Datetime >= Datetime today" --where "Expired_Datetime <= Datetime +90d"
  ```

  (a lower bound opens at 00:00:00, an upper bound closes at 23:59:59, so the range is inclusive)
- "Certs already expired" → `--where "Expired_Datetime < Datetime today"`
- "Assets first seen in the last 7 days" → `--where "First_Discovered_Datetime >= Datetime -7d"`
  (**not** `First_Time_Seen` — this file claimed that name for a while and no such field exists on the
  demo stack's 570; `refresh-fields --search Discovered` is how to confirm it on any given stack)
- "Assets not discovered in the last 30 days" → `--where "Last_Discovered_Datetime < Datetime -30d"`

## Trend / change

The API keeps no history beyond a 30-day average of totals, so trends come from snapshots this tool
stores. **There is no backfill** — a trend can only answer what was already being captured.

- "Set up a weekly snapshot" → schedule this one command (Task Scheduler on Windows, `launchd` on
  macOS, `cron`/`systemd` on Linux, or Claude Code's own scheduling — the skill provides the command,
  not the timer; per-OS setup and gotchas in `references/scheduling.md`):

  ```bash
  python scripts/meridian.py digest --snapshot > <out-dir>/digest.json
  ```

  It appends to the history at **zero extra API calls**, and `digest.json` still pipes to `report`.
- "How has our asset count / risk mix changed since June?" →

  ```bash
  python scripts/meridian.py trend --since 2026-06-01
  ```

  **State `coverageChanged` / `insufficientHistory` / `unverifiable` before quoting any percentage**
  (SKILL.md). A count that fell because its connector broke is not an improvement.
- "Trend our **crown jewels** exposure" → their own vocabulary, so track it as a SmartLabel metric:

  ```bash
  python scripts/meridian.py metrics add --name crown-jewels --label "Crown jewels" --smart-label "crown jewels"
  python scripts/meridian.py trend --metric crown-jewels
  ```

  One API call per snapshot. If it isn't tracked yet, `trend` says so, gives today's value as a
  baseline, and registers it in one step:

  ```bash
  python scripts/meridian.py trend --metric crown-jewels --derive-smart-label "crown jewels" --derive-label "Crown jewels"
  ```

  That writes to the user's config — **say so in the answer.**
- "What got worse since Friday?" → needs snapshots taken with an entity scope:

  ```bash
  python scripts/meridian.py snapshot --entities top500:asset:Risk_Score     # on a cadence
  python scripts/meridian.py trend --since 2026-08-01 --name-entities
  ```

  Ids are salted hashes on disk; `--name-entities` resolves them live. `disappeared` means dropped
  below the top-500 cutoff, **not** removed from the inventory — say which.
- "What are we tracking?" / "start tracking X" → `meridian.py metrics list` / `metrics add`
  (cap 20, one call each). Prefer a metric over a breakdown: `Risk_Level` costs 13 to 22 calls, `OS` ~51.
- "How much history do we have?" → `meridian.py snapshots list` (count, oldest, newest, bytes).
  Trim with `snapshots prune --keep N`; it reports exactly what it dropped.
- "Asset & user counts for a past date" → `meridian.py api 'CMDB/v2/system/metrics/data?date=2026-06-01'`
  — the one genuinely historical endpoint, and only for totals.
- "What changed on <asset>/<user>" → `meridian.py api 'CMDB/v2/data/cmdb/asset/change?id=<name>'`

> Omit the leading slash on `api` endpoints — Git Bash on Windows rewrites a leading `/` into a
> Windows path. Only `api` takes a raw endpoint.

## Reports (branded PDF)

`<scratch>` is the session scratchpad (intermediate JSON) and `<out-dir>` the user's own folder
(the deliverable). Neither may be the skill folder: self-update deletes whatever is saved there.

- "Give me a PDF of the top 10 riskiest assets" →

  ```bash
  python scripts/meridian.py top --table asset --field Risk_Score --top 10 --select "Asset_Name,Risk_Score,Risk_Level,IP_Address,OS,Count_KEV" > <scratch>/top.json
  python scripts/meridian.py report --input <scratch>/top.json --out "<out-dir>/Cyderes-Top10-Assets.pdf" --title "Top 10 Riskiest Assets" --date <today>
  ```

- Works for `list` and `summary` output too — pipe the JSON to `report`. Add `--html` for HTML instead of PDF.

## The customer's own vocabulary

- "Which **crown jewels / PCI-scope / tier-1** assets are exposed?" → `meridian.py labels --search "crown jewels"` **first**, then query the `field` it returns. The label's `purpose` text is the customer's own definition — use it to frame the answer.
- "What labels do we have?" → `meridian.py labels` (add `--table user`). Anything with `queryable: false` has a definition but no live field.
- "We just created a label and it isn't showing" / a search misses a label the user is sure exists → `meridian.py labels --refresh` (the cache doesn't expire on its own).
- Output carries `fieldMetadataUnavailable` → the label lookup failed, so **report it as unavailable**; do not report the term as not being one of their labels.

## Recurring reporting & exports

- "Send me a weekly posture report" →

  ```bash
  python scripts/meridian.py digest > <scratch>/digest.json
  python scripts/meridian.py report --input <scratch>/digest.json --out "<out-dir>/Weekly-Posture.pdf" --title "Weekly Meridian Posture Digest"
  ```

  Drive it from Task Scheduler (Windows), `launchd` (macOS), `cron`/`systemd` (Linux), or Claude Code
  scheduling — the skill provides the one command, not the timer; see `references/scheduling.md` for
  per-OS setup and the silent-failure gotchas each one has.
- "Give me that in Excel" → add `--format csv --out <out-dir>/<file>.csv` to `top` / `list` / `summary`. The JSON envelope still prints — pass on its `truncated` / `complete` / `unaccountedRecords` rather than letting the file imply the set is whole.
- "Export everything matching X" → `meridian.py list --table asset --where "<clause>" --all --format csv --out <out-dir>/x.csv`

## Operations

- "Which connectors are failing?" / "what data do we actually have?" → `meridian.py connectors` — enabled connectors, connection-test status, and records ingested per source; see SKILL.md §1.5. Don't query `/CMDB/v2/connector/profile` directly; its response can carry sensitive connector configuration
- "When does data ingestion next run?" → `meridian.py api 'CMDB/v2/system/metrics/data-ingestion/next'` — **needs elevated permissions**; verified to return 403 on a normal User Generated token, so expect it to fail and fall back to `connectors` for last-ingest times
- "Can my token do X?" → `meridian.py check`

> Building a new recipe: pick the verb (list for sets, summary for counts, top for ranking,
> profile for one entity), then express the filter as `"<FieldName> <operator> <Type> <value>"`.
> Remember numeric values are unquoted and `==`/`in` are case-sensitive (see query-syntax.md).
