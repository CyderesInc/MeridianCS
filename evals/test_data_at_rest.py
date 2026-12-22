"""What the skill leaves on disk, and who can read it (2026-12-21 security pass).

Two gaps, both about data at rest rather than data in an answer:

* The aggregate cache served an entry for 15 minutes and then kept it. Nothing removed an entry by
  age, only by count (200), so a `summary --by Owner_Manager` breakdown, which is a list of people's
  names, stayed in `rescache.<fqdn>.json` until 200 newer entries pushed it out. A breakdown that
  names people is now never written, and every entry leaves the file once it can no longer be
  served.
* Exports (`--out`, `--json-out`, `--split-dir`, `report`) were written with a plain open(), so on a
  POSIX machine they landed readable by every local user, unlike every file under ~/.meridian. They
  hold the same records.

Each behaviour test here was run against the code before the change and failed there.
"""
import ast
import json
import os
import re
import stat
import subprocess
import time

import pytest
import pytest_check

from test_connect import MERIDIAN_PY, load_meridian
from test_worklist import FIELDS, STAMP, asset, world

POSIX = os.name == "posix"


def check(name, got, want):
    pytest_check.equal(got, want, name)


@pytest.fixture
def m(monkeypatch, tmp_path):
    mod = load_meridian()
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    fields = dict(FIELDS, Team_Tag="String", Is_New_Owner_Name="Binary")
    monkeypatch.setattr(mod, "CFG_DIR", str(cfg))
    monkeypatch.setattr(mod, "load_config", lambda: ("s.example", "tok", None))
    monkeypatch.setattr(mod, "load_field_map", lambda t, allow_fetch=True: dict(fields))
    monkeypatch.setattr(mod, "_refetch_field_map", lambda t: False)
    monkeypatch.setattr(mod, "ldg_rebuild", lambda: dict(STAMP))
    monkeypatch.delenv("MERIDIAN_NO_CACHE", raising=False)   # so a cache write lands, and is seen
    return mod


def people_fleet():
    """60 records: two departments, three owners, two managers, and a neutral-named field holding
    email addresses."""
    return [asset(i, dept=("Engineering", "Sales")[i % 2], owner="Pat Example %d" % (i % 3),
                  manager="Lee Sample %d" % (i % 2), Team_Tag="team%d@example.com" % (i % 2))
            for i in range(60)]


def summary(m, capsys, *argv):
    a = m.build_parser().parse_args(["summary", "--table", "asset", *argv])
    capsys.readouterr()
    a.func(a)
    return json.loads(capsys.readouterr().out)


def cache_text(m):
    try:
        with open(m._rescache_path(), encoding="utf-8") as f:
            return f.read()
    except OSError:
        return ""


def counts(out):
    return {g["value"]: g["count"] for g in out["groups"]}


# --- the aggregate cache ---------------------------------------------------------------------------

def test_a_breakdown_that_names_people_is_answered_and_not_kept(m, monkeypatch, capsys):
    world(m, monkeypatch, people_fleet())

    first = summary(m, capsys, "--by", "Risk_Level")
    check("a category breakdown is answered", counts(first), {"2-medium": 60})
    check("...and kept, as before", '"2-medium"' in cache_text(m), True)
    check("...so asking again is served from the cache", summary(m, capsys, "--by", "Risk_Level").get("fromCache"), True)

    puts = []
    real_put = m.rescache_put
    monkeypatch.setattr(m, "rescache_put", lambda kind, value, **k: (puts.append(value.get("by")), real_put(kind, value, **k))[1])
    by_manager = summary(m, capsys, "--by", "Owner_Manager")
    check("a breakdown by manager is never handed to the cache", puts, [])
    check("a breakdown by manager is answered in full", counts(by_manager), {"Lee Sample 0": 30, "Lee Sample 1": 30})
    check("...and complete", by_manager.get("complete"), True)
    check("...but no manager's name is written to the cache file", "Lee Sample" in cache_text(m), False)
    again = summary(m, capsys, "--by", "Owner_Manager")
    check("asking again measures again, with the same answer",
          (again.get("fromCache"), counts(again)), (None, counts(by_manager)))

    summary(m, capsys, "--by", "Owner_Name")
    check("nor an owner's name", "Pat Example" in cache_text(m), False)

    by_dept = summary(m, capsys, "--by", "Owner_Department")
    check("a department is not a person: that breakdown is kept", '"Engineering"' in cache_text(m), True)
    check("...and served", summary(m, capsys, "--by", "Owner_Department").get("fromCache"), True)
    check("...unchanged", counts(by_dept), {"Engineering": 30, "Sales": 30})

    # A filter that names a person: the entry is kept, and holds the counts and nothing of the filter.
    narrowed = summary(m, capsys, "--by", "Risk_Level", "--where", "Owner_Name == String Pat Example 1")
    check("a breakdown filtered to one owner is answered", counts(narrowed), {"2-medium": 20})
    check("...and the cache file still names no owner", "Pat Example" in cache_text(m), False)

    # A field whose NAME says nothing, holding addresses: caught by the values.
    by_tag = summary(m, capsys, "--by", "Team_Tag")
    check("a breakdown whose values are email addresses is answered",
          counts(by_tag), {"team0@example.com": 30, "team1@example.com": 30})
    check("...and not kept", "@example.com" in cache_text(m), False)


def test_which_fields_name_people(m):
    people = ["Owner_Name", "Owner_Manager", "Owner_Email", "Owner_ID", "Owner_Member", "Details.Owner_Name",
              "Source_User_Name", "Owner_Status.Source_User_Name", "displayName", "High_Risk_User",
              "List_Users.Owner_Name", "Is_Password_Enabled.Account", "Service Account",
              "alias_hr_employee_displayName", "Team_Owner_SmartLabel", "App_Contact_SmartLabel", "Assignee",
              "Owner_Job_Title", "alias_idp_user_Owner_Manager"]
    categories = ["Risk_Level", "OS", "sourcetype", "Asset_Type", "Lucidum_Asset_Type", "Asset_Name",
                  "Cloud_Account_Name", "Location_Country_Name", "Owner_Department", "Details.Owner_Department",
                  "Owner_Type", "Owner_Status.Status", "Owner_Status.sourcetype", "alias_idp_user_Status",
                  "AD User Status", "User_Agent", "Vuln_Name", "Online_Compute_SmartLabel"]
    check("fields that name a person or an account", [f for f in people if not m._names_people(f)], [])
    check("fields that do not", [f for f in categories if m._names_people(f)], [])
    check("a yes/no or a number cannot name anyone, whatever it is called",
          [t for t in ("Binary", "Integer", "Float", "Datetime") if m._names_people("Is_New_Owner_Name", t)], [])
    check("...and a String or List of that name can",
          [m._names_people("Owner_Name", t) for t in ("String", "List", None)], [True, True, True])


def _seed(m, entries):
    """Write cache entries directly: {key: (kind, age in seconds, value)}."""
    now = time.time()
    m._private_write(m._rescache_path(), {
        "schema": m.RESCACHE_SCHEMA, "fqdn": "s.example",
        "entries": {k: {"at": now - age, "kind": kind, "value": value} for k, (kind, age, value) in entries.items()}})


def _kept(m):
    with open(m._rescache_path(), encoding="utf-8") as f:
        return sorted((json.load(f).get("entries") or {}))


def test_an_entry_leaves_the_file_when_it_can_no_longer_be_served(m, monkeypatch):
    day = 86400
    seeded = {
        "breakdown-expired": ("summary_by", m.RESCACHE_TTL + 5, {"by": "Risk_Level", "groups": [{"value": "OLD-BREAKDOWN"}]}),
        "breakdown-live": ("summary_by", m.RESCACHE_TTL - 60, {"by": "Risk_Level", "groups": [{"value": "LIVE-BREAKDOWN"}]}),
        "coverage-expired": ("connectors", m.RESCACHE_CONNECTOR_TTL + 5, {"note": "OLD-COVERAGE"}),
        "coverage-live": ("connectors", m.RESCACHE_TTL + 5, {"note": "LIVE-COVERAGE"}),     # past 15 min, inside its hour
        "merge-live": ("ldg_failed", 30 * day, {"rebuiltUtc": "2026-01-01T00:00:00Z"}),
        "merge-expired": ("ldg_failed", m.LDG_FAILED_CACHE_TTL + 5, {"rebuiltUtc": "2025-01-01T00:00:00Z"}),
        "unknown-kind-old": ("something_newer", m.RESCACHE_TTL + 5, {"x": 1}),
        "unknown-kind-new": ("something_newer", 5, {"x": 1}),
        "from-the-future": ("summary_by", -2 * m.RESCACHE_TTL, {"by": "Risk_Level", "groups": []}),
    }
    live = ["breakdown-live", "coverage-live", "merge-live", "unknown-kind-new"]

    _seed(m, seeded)
    check("a read that misses still clears what has expired",
          (m.rescache_get("connectors", m.RESCACHE_CONNECTOR_TTL, nothing="matches"), _kept(m)), ((None, None), live))
    check("...so the old breakdown is not in the file", "OLD-BREAKDOWN" in cache_text(m), False)
    check("...nor the old coverage block", "OLD-COVERAGE" in cache_text(m), False)

    _seed(m, seeded)
    m.rescache_put("connectors", {"note": "NEW"}, q=1)
    check("a write clears them too", len(_kept(m)), len(live) + 1)
    check("...and what it wrote is served", m.rescache_get("connectors", m.RESCACHE_CONNECTOR_TTL, q=1)[0], {"note": "NEW"})

    # A read that finds nothing to clear must not rewrite the file: it runs at every session's start.
    writes = []
    real = m._private_write
    monkeypatch.setattr(m, "_private_write", lambda *a, **k: (writes.append(a[0]), real(*a, **k))[1])
    m.rescache_get("connectors", m.RESCACHE_CONNECTOR_TTL, q=1)
    m.rescache_get("summary_by", m.RESCACHE_TTL, nothing="matches")
    check("a read with nothing expired writes nothing", writes, [])

    # An entry kept by an earlier version that names people goes at the first read, whatever its age.
    _seed(m, {"legacy-by-owner": ("summary_by", 5, {"table": "asset", "by": "Owner_Name", "fieldType": "String",
                                                    "groups": [{"value": "Pat Example 1", "count": 3}]}),
              "legacy-by-address": ("summary_by", 5, {"table": "asset", "by": "Team_Tag", "fieldType": "String",
                                                      "groups": [{"value": "pat@example.com", "count": 3}]}),
              "by-level": ("summary_by", 5, {"table": "asset", "by": "Risk_Level", "fieldType": "String",
                                             "groups": [{"value": "2-medium", "count": 3}]})})
    m.rescache_get("summary_by", m.RESCACHE_TTL, nothing="matches")
    check("a breakdown by owner written before this change is removed", _kept(m), ["by-level"])

    monkeypatch.setenv("MERIDIAN_NO_CACHE", "1")
    check("the cache switched off still reads and writes nothing",
          (m.rescache_get("summary_by", m.RESCACHE_TTL, nothing="matches"), _kept(m)), ((None, None), ["by-level"]))


def test_every_cache_kind_has_a_lifetime(m):
    """A new kind with no entry in the table would be cleared at the shortest lifetime, silently:
    this makes adding one a decision."""
    with open(MERIDIAN_PY, encoding="utf-8") as f:
        src = f.read()
    used = set(re.findall(r'rescache_(?:get|put|scope_live)\(\s*"([a-z_]+)"', src))
    check("the kinds the code reads and writes", sorted(used), sorted(m._rescache_lifetimes()))
    check("...each served for exactly as long as it is kept",
          (m._rescache_lifetimes()["summary_by"], m._rescache_lifetimes()["connectors"],
           m._rescache_lifetimes()["ldg_failed"]),
          (m.RESCACHE_TTL, m.RESCACHE_CONNECTOR_TTL, m.LDG_FAILED_CACHE_TTL))


# --- exports ---------------------------------------------------------------------------------------

def _worklist(m, capsys, *argv):
    a = m.build_parser().parse_args(["worklist", *argv])
    capsys.readouterr()
    a.func(a)
    return json.loads(capsys.readouterr().out)


def _modes(folder):
    found = {}
    for root, dirs, files in os.walk(str(folder)):
        for name in dirs + files:
            p = os.path.join(root, name)
            found[os.path.relpath(p, str(folder)).replace(os.sep, "/")] = oct(stat.S_IMODE(os.stat(p).st_mode))
    return found


def test_exports_are_written_for_their_owner_only(m, monkeypatch, capsys, tmp_path):
    """Every export goes through one opener that asks for 0600, and a new folder is 0700. The
    request is checked on every platform; the resulting mode where the platform has one."""
    world(m, monkeypatch, people_fleet())
    out = tmp_path / "deliver"
    out.mkdir()
    asked, made, tightened = {}, {}, []
    real_open, real_mkdir, real_tighten = os.open, os.mkdir, m._owner_only
    under = lambda p: os.path.abspath(str(p)).startswith(str(out))   # noqa: E731

    def spy_open(path, flags, mode=0o777, **k):
        if under(path) and flags & os.O_CREAT:
            asked[os.path.basename(str(path))] = oct(mode)
        return real_open(path, flags, mode, **k)

    def spy_mkdir(path, mode=0o777, **k):
        if under(path):
            made[os.path.basename(str(path))] = oct(mode)
        return real_mkdir(path, mode, **k)

    monkeypatch.setattr(os, "open", spy_open)
    monkeypatch.setattr(os, "mkdir", spy_mkdir)
    monkeypatch.setattr(m, "_owner_only", lambda p: (tightened.append(os.path.basename(p)), real_tighten(p))[1])

    old = out / "a.csv"
    old.write_text("left by an earlier version", encoding="utf-8")
    if POSIX:
        os.chmod(str(old), 0o644)

    _worklist(m, capsys, "--exposure", "kev", "--by", "owner", "--format", "csv", "--out", str(old),
              "--json-out", str(out / "a.json"), "--split-dir", str(out / "split"))
    a = m.build_parser().parse_args(["report", "--input", str(out / "a.json"), "--html", "--out", str(out / "r.html")])
    a.func(a)

    # A PDF is written by the browser, not by this script.
    monkeypatch.setattr(m, "_find_browser", lambda: "fake-chrome")
    started = []

    def fake_browser(cmd, **kw):
        started.append(kw)
        target = [c.split("=", 1)[1] for c in cmd if c.startswith("--print-to-pdf=")][0]
        with open(target, "wb") as f:
            f.write(b"%PDF-1.7 " + b"x" * 2000)
        if POSIX:
            os.chmod(target, 0o644)       # what a browser under the default umask leaves
        return subprocess.CompletedProcess(cmd, 0, b"", b"")

    monkeypatch.setattr(subprocess, "run", fake_browser)
    a = m.build_parser().parse_args(["report", "--input", str(out / "a.json"), "--out", str(out / "r.pdf")])
    a.func(a)
    capsys.readouterr()

    split = sorted(os.listdir(str(out / "split")))
    check("the run wrote what was asked for", sorted(os.listdir(str(out))), ["a.csv", "a.json", "r.html", "r.pdf", "split"])
    check("the split folder holds an index and a file per owner", (len(split), "index.csv" in split), (4, True))
    check("every file this script created was asked for owner-only",
          sorted(n for n, mode in asked.items() if mode != "0o600"), [])
    check("...the spreadsheet, the JSON, the page, the page a PDF is printed from and every split file",
          sorted(asked), sorted(["a.csv", "a.json", "r.html", "r.pdf.tmp.html"] + split))
    check("the split folder is made for its owner only", made, {"split": "0o700"})
    check("the PDF the browser wrote is tightened afterwards", "r.pdf" in tightened, True)
    check("the browser is started with the scrubbed environment", ["env" in kw for kw in started], [True])
    check("...and, where there is one, a umask that keeps its files private",
          [kw.get("umask") for kw in started], [0o077 if POSIX else None])
    if POSIX:
        modes = _modes(out)
        check("on disk: every file is 0600", sorted(n for n, mode in modes.items() if n != "split" and mode != "0o600"), [])
        check("...including the one an earlier version left at 0644", modes["a.csv"], "0o600")
        check("...and the folder is 0700", modes["split"], "0o700")


def test_nothing_writes_a_file_with_a_plain_open_unnoticed():
    """A plain open(path, "w") makes a file every local user can read under the default umask. The
    ones that remain write inside ~/.meridian, which is 0700, or unpack an update. A new one fails
    here until someone decides which kind it is."""
    with open(MERIDIAN_PY, encoding="utf-8") as f:
        tree = ast.parse(f.read())
    plain = set()

    def visit(node, fn):
        for child in ast.iter_child_nodes(node):
            inside = child.name if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)) else fn
            if (isinstance(child, ast.Call) and isinstance(child.func, ast.Name) and child.func.id == "open"
                    and len(child.args) >= 2 and isinstance(child.args[1], ast.Constant)
                    and isinstance(child.args[1].value, str) and set(child.args[1].value) & set("wax")):
                plain.add(inside)
            visit(child, inside)

    visit(tree, "<module>")
    check("functions that still write with a plain open()", sorted(plain), sorted([
        "<module>",                 # os.devnull, when a scheduled run has no log to write to
        "__enter__",                # ~/.meridian (0700): the rate limiter's empty lock file
        "_pace_locked",             # ~/.meridian: the rate limiter's timestamps
        "_top_cache_put",           # ~/.meridian: numbers a ranking remembers
        "_fetch_field_meta",        # ~/.meridian: field names and types
        "cmd_refresh_fields",       # ~/.meridian: field names and types
        "load_labels",              # ~/.meridian: the stack's SmartLabel names
        "save_metrics",             # ~/.meridian: metric definitions
        "_download_asset",          # the update package, beside the install
        "_extract_package",         # ...and its files
    ]))
