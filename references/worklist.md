# Owner worklist

Read this before running `worklist`, and before drawing its file with `report` (SKILL.md's verb
table sends you here).

`worklist` takes one exposure and lists the asset records that have it, grouped by who owns them,
as rows to hand to each team. It answers "whose are these?". `summary --by` gives counts with no
rows, and `list` gives rows with no groups.

```bash
python scripts/meridian.py worklist --exposure kev --count-only     # the counts and the size of the read; reads no record
python scripts/meridian.py worklist --exposure kev --out "<out-dir>/kev.csv" --json-out "<scratch>/kev.json"
python scripts/meridian.py worklist --exposure kev --by manager --split-dir "<out-dir>/kev-by-manager"
python scripts/meridian.py report --input "<scratch>/kev.json" --out "<out-dir>/kev-worklist.pdf"
```

`<out-dir>` is the user's own folder and `<scratch>` the session scratchpad. Never the skill folder.

- **`--exposure` is `kev`, `critical` or `risk`, and nothing else.** A known-exploited
  vulnerability, a critical-severity vulnerability, or the top risk tier. `--where` narrows one
  (`--where "Is_Public == Binary 1"`). For assets missing a control use `controls --missing`. For
  any other filter use `list --where … --format csv` and say it is not grouped by owner.
  **`risk` is every record in Meridian's top risk tier, not a top-N per group.** Say which you
  used when the user said "top" or "riskiest".
- **`--by` is `department` (the default), `manager`, `owner`, or one single-valued field**, such
  as one of the customer's own ownership SmartLabels. A multi-valued field is refused.
- **One run feeds every file.** Name every file the answer needs on the same run, out of
  `--out`, `--json-out` and `--split-dir`. Each run reads every matching record again.
- **It reads every matching record, so it can take minutes** on a large stack, and the time
  cannot be predicted. When the size is unknown, run `--count-only` first and say what it found.
  That is a size to tell the user, not a reason to stop: go on to the list unless the answer was
  `overCeiling` or `keyUnusable`, or the user asked only how big it is.

## What the answer has to say

Each rule exists because the list is handed to a team as theirs.

1. **Give three numbers with any list:** how many records match (`matched`), how many are in
   "Not reported" (`notReported`), and whether the list is whole (`complete`).
2. **"Not reported" is those words.** It means no source reported the field for that record. Never
   say "no owner", "unowned", "unassigned" or "none": nobody established that. In the JSON it is
   `"group": null`. A group a source literally named "Not reported" is a different group.
3. **A list that is not `complete` is never called the list.** Say how many records could not be
   read (`recordsNotRead`) and give `completeReason`. Every group is then "at least" its size,
   except a group with `complete: true`, which was checked against its own count. With
   `completeUnverified`, every record was read but the list is not shown to be whole: say that,
   not that it is short. Re-run only when the reason says a rebuild happened during the read.
   **`duplicateRows` beside `complete: true` needs no caveat.** The stack returned some records
   twice, the ones it left out were read again, and the count confirmed the result. SKILL.md's
   `duplicateRows` rule is for `list` and `top`: never say records are missing from a whole list.
4. **`overCeiling` means there is no list.** Give `matched` and offer the commands in `narrow`.
   Do not get the rows another way: the first 5,000 of a larger set is an arbitrary slice.
5. **`keyUnusable` is answered with the other keys.** No matching record carries that field. Give
   `keyCoverage` and offer the key that covers most. Never present an empty list.
6. **Say where manager and department come from when it matters.** `ownerSource.hrState` of
   `none_configured` means no HR system feeds this stack and they come from identity sources. Say
   so. `unknown` means it could not be checked. Say that, never that there is no HR system. With
   `has_data` there is nothing to add unless the user asks where the values come from.
7. **Rows are records, not machines.** One machine can be on the list more than once. Say so
   when quoting a count, and offer the `--where` that `rowsAreRecords` names when it names one.
8. **Never choose an owner for the user.** `candidateOwnerFields` lists the stack's own ownership
   labels and how many "Not reported" records carry one. Offer to group by one. Do not re-run by
   one unasked, and never describe those records as owned by a label's value. With several labels
   the count is for all of them together, so name them and ask which one means the team
   responsible.
9. **Pass on what the list says about its own groups.** `mixedLabelForms`: one person may appear
   as two groups, and they are not merged. `placeholderLabels`: groups such as "Unknown" are what
   a source wrote. `coverageMismatch`: the stack's own counts disagree with the rows.
   `notReportedUnverified`: the size of "Not reported" could not be checked.
10. **Do not paste the rows.** With a file flag the rows are not printed, and the printed groups
    are the 40 largest plus "Not reported" (`groupsOmitted` counts the rest). Give the file paths,
    the three numbers and the group sizes.
11. **A file that was not written is not this answer.** `filesNotWritten` names a file or folder
    no list was written to. `staleFiles` names one that exists from an earlier run: say it is not
    this list, and do not hand it over.
12. **When "Not reported" is a large share of the list, say so and give `keyCoverage`.** Another
    key may cover more records, and which to use is the user's choice.

## The files

- **Write what was asked for, in one run.** A list to send each team is `--split-dir`, with
  `--out` for the whole list. A PDF or a report is `--json-out` and then `report`, with `--out`
  as well, because without `--detail` the page sends its reader to the spreadsheet. Do not draw a
  PDF nobody asked for.
- **`--out <file.csv>` is the spreadsheet.** Every row carries its group, the group's size, the
  matched total and whether the list was whole, because the file gets forwarded without this
  answer. It also carries each record's `findings` and `recommendations`.
- **`--split-dir <folder>` writes one spreadsheet per group and `index.csv`**, so each team can be
  sent its own rows and nobody else's. Give it a folder that is empty or does not exist yet, new
  for each run. Anything else is refused and nothing is deleted. The files are named for their
  groups, so under `--by owner` or `--by manager` **the file names are people's names**: say so
  before the folder is sent anywhere. Only the folder, the file count and the index are printed.
- **`--json-out <file.json>` is what `report` draws.** `report --input <file.json> --out
  <name>.pdf` gives a summary and one section per group, each on its own page so the document can
  be split by hand. A record is one row.
- **`report --detail` prints each record's findings and recommended actions under it**, at about
  three times the pages. Without it they are in the spreadsheet, and the page says so. Pass it
  when the user wants the reasons or the actions on paper. Offer it for `--exposure risk`, where
  a row alone does not say why a record is in the top tier.
- **`report` says what it drew.** `worklist.complete: false` means the PDF holds a list that is
  not whole: say so when you name the file. `worklist.listInReport: false` means the input had no
  rows and the PDF says there is no list, so do not call it a worklist.

## What it does not do

- **It remembers nothing.** There is no "new since last week": nothing naming a person is kept
  between runs. For movement over time use `trend`.
- **It sends nothing and opens no ticket.** It writes the files that were asked for.
- **It does not merge records into machines, or two spellings into one person.**

## Shape of the inline answer

**This shape is the one to use for a worklist**: a plain table of groups and their sizes, with no
severity dots or bars. SKILL.md §4's formats are for findings about a record. The coverage caveats
from the launch summary apply as they do to any answer. The numbers and the label here are
invented. The last line is the SKILL.md §4.1 stamp, as on any answer from current data.

> **120 asset records have a known-exploited vulnerability**, grouped by department. The list is
> whole.
>
> | Group | Records |
> |---|---:|
> | Engineering | 48 |
> | Finance | 31 |
> | Not reported | 41 |
>
> 41 records have no department reported. 30 of them carry one of your own ownership labels
> (`Team_Owner`). Do you want the list grouped by that instead?
>
> Spreadsheet: `<out-dir>/kev.csv`. Rows are records, so one machine can appear more than once.
>
> _Data as of 2026-09-24 10:12 UTC (latest Meridian rebuild) · company.meridian-cyderes.com_
