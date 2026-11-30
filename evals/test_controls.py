"""Control coverage: "which assets are missing endpoint protection / device management / ...".

The obvious answer to that question is wrong by a large multiple, and the rules that prevent it were
prose the model had to follow. `controls` makes them code (design/control-coverage.md). What has to
stay true, and what each test here pins:

- the gap is counted inside one deduplicated population, never by subtracting whole-table counts,
  and the fixture demonstrably contains that trap;
- a yes/no field is divided by the records that report it, never by the population, and no share is
  given when too few report it or the field is only ever recorded one way;
- `in` and `not in` have to add up to the population, or there is no figure;
- a control that was not measured is a state with a reason: never a gap, never a zero;
- a connector's discovery service is not evidence that a machine is protected;
- a warning on a connector says nothing, a failure that can change the count does, and a control
  whose every source is failing has no figure;
- every rendered figure sits beside its own denominator.

Offline: the API is `_FakeCmdb`, which evaluates the query, and every file lives in a temp directory.
"""
import json
import os
import re
import subprocess
import sys

import pytest
import pytest_check

from test_connect import MERIDIAN_PY, SKILL_MD, _FakeCmdb, load_meridian

ANCHOR = "Online_Compute_SmartLabel"
FIELDS = {"Asset_Name": "String", "sourcetype": "List", "Is_Encrypted": "Float", "Count_CVE": "Integer",
          ANCHOR: "Binary", "Lucidum_Asset_Type": "String", "IP_Address": "List", "OS": "String",
          "Risk_Score": "Float", "Risk_Level": "String"}
LABEL = {"name": "Online Compute", "field": ANCHOR, "table": "asset", "type": "Binary",
         "purpose": "", "queryable": True}


def check(name, got, want):
    pytest_check.equal(got, want, name)


@pytest.fixture
def m(monkeypatch, tmp_path):
    mod = load_meridian()
    monkeypatch.setattr(mod, "CFG_DIR", str(tmp_path))
    monkeypatch.setattr(mod, "load_config", lambda: ("s.example", "tok", None))
    monkeypatch.setattr(mod, "load_field_map", lambda t, allow_fetch=True: dict(FIELDS))
    monkeypatch.setattr(mod, "_refetch_field_map", lambda t: False)
    monkeypatch.setattr(mod, "ldg_rebuild", lambda: {
        t: {"rebuiltUtc": "2026-01-01T00:00:00Z", "dagRunId": "run-1"} for t in ("asset", "user")})
    return mod


def rec(name, sources, enc=None, cve=None, anchor=True, kind="Workstation"):
    r = {"Asset_Name": name, "_id": "id-%s" % name, "sourcetype": list(sources), "Lucidum_Asset_Type": kind}
    if anchor:
        r[ANCHOR] = "Yes"
    if enc is not None:
        r["Is_Encrypted"] = float(enc)
    if cve is not None:
        r["Count_CVE"] = cve
    return r


def fleet():
    """Twelve machines, and seventeen more records that are other views of the same machines.

    Meridian holds one asset record per data source. The twelve labelled records are the machines;
    the rest are what the device-management, identity and discovery sources each hold for some of
    them. Those extra records carry no endpoint agent, which is why subtracting whole-table counts
    reports covered machines as gaps."""
    full = ["crowdstrike_host", "intune_device", "tenable_scan"]
    machines = [rec("a%d" % i, full, enc=1) for i in range(1, 6)]
    machines += [
        rec("a6", full, enc=0),
        rec("a7", ["intune_device", "tenable_asset"], enc=0),            # no endpoint agent
        rec("a8", ["intune_device"], cve=3),                              # no agent, no scanner
        rec("a9", ["crowdstrike_host", "tenable_scan"], enc=1, kind="Server"),   # no device management
        rec("a10", ["okta_device"], kind="Server"),                       # nothing
        rec("a11", ["crowdstrike_discover_asset"]),                       # seen by discovery only
        rec("a12", ["crowdstrike_host", "intune_device"], cve=1),         # no scanner
    ]
    views = []
    for i in range(1, 7):
        views.append(rec("a%d-mdm" % i, ["intune_device"], anchor=False))
        views.append(rec("a%d-idp" % i, ["okta_device"], anchor=False))
    views += [rec("seen-%d" % i, ["crowdstrike_discover_asset"], anchor=False) for i in range(5)]
    return machines + views


def prof(connector, bridge, services, profile="Prod", failing=()):
    return {"connector": connector, "bridge": bridge, "profile": profile, "group": "any",
            "services": [{"service": s, "enabled": on, "message": "",
                          "testStatus": "FAIL" if s in failing else "OK"} for s, on in services]}


def connectors():
    return [prof("CrowdStrike Falcon", "crowdstrike", [("crowdstrike_host", True),
                                                       ("crowdstrike_discover_asset", True),
                                                       ("crowdstrike_discover_user", True)]),
            prof("Microsoft Intune", "intune", [("intune_device", True), ("intune_user", True)]),
            prof("Tenable VM", "tenable_io", [("tenable_scan", True), ("tenable_asset", True),
                                              ("tenable_user", True)]),
            prof("Okta", "okta", [("okta_device", True)])]


def world(m, monkeypatch, records=None, profiles=None, labels=(LABEL,), health=None, **fake_kw):
    """A fake stack. `health` maps a connector name to its row from summarize_connectors(), or is an
    exception to raise from it; an unlisted connector is healthy."""
    api = _FakeCmdb(fleet() if records is None else records, **fake_kw)
    profiles = connectors() if profiles is None else profiles
    secret = "s3cret-value"

    def fake_profiles():
        if isinstance(profiles, Exception):
            raise profiles
        return [dict(p) for p in profiles], {secret}

    def fake_summary(brief=True, refresh=False, **k):
        if isinstance(health, Exception):
            raise health
        rows = []
        for p in profiles:
            row = {"connector": p["connector"], "profile": p["profile"], "health": "ok",
                   "lastIngest": {"health": "ok", "utc": "2026-01-01T04:00:00Z", "records": 10}}
            row.update((health or {}).get(p["connector"], {}))
            rows.append(row)
        return {"fetched": {"profiles": "ok", "ingestion": "ok"}, "connectors": rows}

    monkeypatch.setattr(m, "call", api.call)
    monkeypatch.setattr(m, "_fetch_connector_profiles", fake_profiles)
    monkeypatch.setattr(m, "summarize_connectors", fake_summary)
    monkeypatch.setattr(m, "load_labels", lambda allow_fetch=True: [dict(l) for l in labels])
    monkeypatch.setattr(m, "_LABELS_PROVISIONAL", False)
    return api


def by_control(cov):
    return {r["control"]: r for r in cov["controls"]}


def cells(md, name):
    """The cells of one control's rendered row."""
    line = next(l for l in md.splitlines() if l.startswith("| %s |" % name))
    return [c.strip() for c in line.strip("|").split(" | ")]


def run(m, capsys, *argv):
    a = m.build_parser().parse_args(["controls", *argv])
    capsys.readouterr()
    a.func(a)
    return json.loads(capsys.readouterr().out)


def names(api, clauses):
    q = [[m_clause] for m_clause in clauses]
    return sorted(r["Asset_Name"] for r in api.records
                  if all(any(api._clause(r, c) for c in g) for g in q))


def test_gap_is_counted_inside_the_population_not_by_subtraction(m, monkeypatch):
    """The first measured failure: `count(all) - count(has agent)` over the asset table.

    The fixture has to contain the trap, or passing proves nothing: so the wrong answer is computed
    here too, from the same fake stack, and shown to be a different and larger number."""
    api = world(m, monkeypatch)
    cov = m.control_coverage()
    c = by_control(cov)

    every = len(api.records)
    with_agent = sum(1 for r in api.records if "crowdstrike_host" in r["sourcetype"])
    check("the fixture holds more records than machines", (every, cov["population"]["records"]), (29, 12))
    check("...so the subtraction is wrong, and larger", every - with_agent, 21)

    check("endpoint protection: missing, of, share",
          (c["edr"]["state"], c["edr"]["missing"], c["edr"]["of"], c["edr"]["percentMissing"]),
          ("measured", 4, 12, 33.3))
    check("...which is not the subtraction", c["edr"]["missing"] != every - with_agent, True)
    check("...and covered plus missing is the population",
          (c["edr"]["covered"] + c["edr"]["missing"], c["edr"]["selfCheck"]), (12, "ok"))
    check("device management", (c["mdm"]["missing"], c["mdm"]["of"]), (3, 12))
    check("vulnerability scanning", (c["vuln"]["missing"], c["vuln"]["of"]), (4, 12))

    # `missingWhere` is what another verb, or `--missing`, lists from: it has to select those machines.
    parsed = [m.clause_or_problem(w)[0] for w in c["edr"]["missingWhere"]]
    check("missingWhere selects exactly the machines without the agent",
          names(api, parsed), ["a10", "a11", "a7", "a8"])
    check("every `not in` count was made inside the population", all(
        any(cl["searchFieldName"] == ANCHOR for g in body["query"] for cl in g)
        for body in api.calls
        if any(cl["operator"] == "not in" for g in body["query"] for cl in g)), True)
    check("the whole-table record count is reported, never used as a denominator",
          (cov["population"]["tableRecords"], [r.get("of") for r in cov["controls"]]), (29, [12, 12, 12, 12]))


def test_discovery_service_is_not_evidence(m, monkeypatch):
    """A connector's services are not all evidence of its control. One machine here is known only
    because the endpoint product's discovery service saw it on the network."""
    world(m, monkeypatch)
    edr = by_control(m.control_coverage(["edr"]))["edr"]
    check("only the sensor service is evidence", [e["sourcetype"] for e in edr["evidence"]], ["crowdstrike_host"])
    check("...so the discovered-only machine is missing protection, not covered", edr["covered"], 8)
    check("...and nothing is flagged as assumed", edr.get("evidenceUnreviewed"), None)

    # A recognised connector nobody has read on a real stack: its services are used, and it says so.
    records = [rec("b1", ["jamf_computer"]), rec("b2", ["okta_device"])]
    world(m, monkeypatch, records=records,
          profiles=[prof("Jamf Pro", "jamf_server", [("jamf_computer", True), ("jamf_user", True)])])
    cov = m.control_coverage(["mdm"])
    mdm = by_control(cov)["mdm"]
    check("an unreviewed connector's asset services are used", [e["sourcetype"] for e in mdm["evidence"]],
          ["jamf_computer"])
    check("...flagged", (mdm["evidenceUnreviewed"], mdm["evidence"][0]["reviewed"]), (True, False))
    check("...and the rendered row says they were assumed",
          "Jamf Pro (services assumed)" in cells(m.controls_markdown(cov), "Device management")[4], True)

    # The reviewed connector with only its discovery service switched on is not a source at all.
    world(m, monkeypatch, profiles=[prof("CrowdStrike Falcon", "crowdstrike", [
        ("crowdstrike_host", False), ("crowdstrike_discover_asset", True)])])
    edr = by_control(m.control_coverage(["edr"]))["edr"]
    check("discovery alone is not a configured source", edr["state"], "not_configured")
    check("...and the reason names the connector", "CrowdStrike Falcon is configured" in edr["reason"], True)
    check("...with no figure", [k for k in ("missing", "covered", "percentMissing") if k in edr], [])


def test_sparse_field_divides_by_the_records_that_report_it(m, monkeypatch):
    """The second measured failure: a share over a population that mostly lacks the field."""
    world(m, monkeypatch)
    cov = m.control_coverage(["encryption"])
    enc = by_control(cov)["encryption"]
    check("yes / no / reporting / not reported / of",
          (enc["yes"], enc["no"], enc["reporting"], enc["notReported"], enc["of"]), (6, 2, 8, 4, 12))
    check("both shares are of the reporting records",
          (enc["percentNoOfReporting"], enc["percentYesOfReporting"]), (25.0, 75.0))
    check("...and no key holds a share of the population",
          sorted(k for k in enc if "percent" in k.lower()), ["percentNoOfReporting", "percentYesOfReporting"])
    row = cells(m.controls_markdown(cov), "Disk encryption")
    check("rendered: the count, its own denominator, the share", row[1:4], ["2", "8 reporting", "25.0%"])
    check("...and the yes share, so nobody has to derive it",
          "6 encrypted, 75.0% of those reporting" in row[4], True)
    check("...and the unknown remainder, as unknown",
          "4 of 12 not reported: unknown, not unencrypted" in row[4], True)

    # Exactly half reporting keeps its share; one fewer does not.
    half = [rec("h%d" % i, ["x"], enc=(1 if i < 4 else 0)) for i in range(6)] + \
           [rec("u%d" % i, ["x"]) for i in range(6)]
    world(m, monkeypatch, records=half)
    enc = by_control(m.control_coverage(["encryption"]))["encryption"]
    check("half the population reporting keeps the share", (enc["reporting"], enc["percentNoOfReporting"]), (6, 33.3))

    thin = half[:5] + [rec("u%d" % i, ["x"]) for i in range(6, 13)]
    world(m, monkeypatch, records=thin)
    cov = m.control_coverage(["encryption"])
    enc = by_control(cov)["encryption"]
    check("under half: the counts stand", (enc["state"], enc["yes"], enc["no"], enc["reporting"], enc["of"]),
          ("measured", 4, 1, 5, 12))
    check("...flagged sparse, with no share in any key",
          (enc["sparse"], [k for k in enc if "percent" in k.lower()]), (True, []))
    row = cells(m.controls_markdown(cov), "Disk encryption")
    check("...and the share cell is an em dash with the reason beside it",
          (row[3], "fewer than half of the population reports the field" in row[4]), ("—", True))

    # Nobody reports it: unknown for everyone, never "12 unencrypted".
    world(m, monkeypatch, records=[rec("n%d" % i, ["x"]) for i in range(12)])
    enc = by_control(m.control_coverage(["encryption"]))["encryption"]
    check("no record reporting is no_data, not a gap", (enc["state"], enc.get("no"), enc["notReported"]),
          ("no_data", None, 12))


def test_field_recorded_one_way_only_gives_no_share(m, monkeypatch):
    """A field recorded only where the answer is yes cannot tell "no" from "not recorded". (A count
    field recorded only where it is 1 or more is the measured case.) Gating on `exists` then makes
    the denominator the passing set and the answer a permanent 0.0%."""
    only_yes = [rec("y%d" % i, ["x"], enc=1) for i in range(8)] + [rec("z%d" % i, ["x"]) for i in range(4)]
    world(m, monkeypatch, records=only_yes)
    cov = m.control_coverage(["encryption"])
    enc = by_control(cov)["encryption"]
    check("one-sided: flagged, no share", (enc["oneSided"], [k for k in enc if "percent" in k.lower()]), (True, []))
    check("...with the reason", "only where the answer is yes" in enc["shareWithheld"], True)
    check("...rendered as an em dash, not 0.0%", cells(m.controls_markdown(cov), "Disk encryption")[3], "—")

    # The same population where the field IS recorded as no elsewhere on the stack: a real 0.0%.
    world(m, monkeypatch, records=only_yes + [rec("elsewhere", ["x"], enc=0, anchor=False)])
    enc = by_control(m.control_coverage(["encryption"]))["encryption"]
    check("a genuinely all-yes population keeps its share", (enc.get("oneSided"), enc["percentNoOfReporting"]),
          (None, 0.0))

    # A value that is neither yes nor no: the parts do not add up, and the share is withheld.
    odd = [rec("o1", ["x"], enc=1), rec("o2", ["x"], enc=0), rec("o3", ["x"], enc=0.5), rec("o4", ["x"], enc=1)]
    world(m, monkeypatch, records=odd)
    enc = by_control(m.control_coverage(["encryption"]))["encryption"]
    check("yes + no short of reporting withholds the share",
          (enc["selfCheck"], "percentNoOfReporting" in enc, "do not add up" in enc["shareWithheld"]),
          ("failed", False, True))


def test_parts_must_add_up(m, monkeypatch):
    """`in` and `not in` partition a population when the stack honours both. A stack that ignores the
    negation answers `not in` with the whole population, which reads as "nothing is covered"."""
    world(m, monkeypatch, ignore_negation=True)
    cov = m.control_coverage()
    c = by_control(cov)
    for key in ("edr", "mdm", "vuln"):
        check("%s: no figure when the halves do not add up" % key,
              (c[key]["state"], c[key]["selfCheck"], [k for k in ("missing", "covered", "percentMissing") if k in c[key]]),
              ("unknown", "failed", []))
    check("...the reason gives both halves and the population",
          "8 with the source and 12 without, in a population of 12" in c["edr"]["reason"], True)
    row = cells(m.controls_markdown(cov), "Endpoint protection")
    check("...rendered with em dashes, never the bogus count", row[1:4], ["—", "—", "—"])
    check("the field control does not use negation and still answers", c["encryption"]["state"], "measured")


def test_states_are_never_a_gap_or_a_zero(m, monkeypatch):
    """Everything that is not `measured` is a state with a reason."""
    figures = ("missing", "covered", "percentMissing", "of")

    # No recognised source: not measurable from here. Not "nothing is protected".
    world(m, monkeypatch, profiles=[prof("Okta", "okta", [("okta_device", True)])])
    cov = m.control_coverage()
    c = by_control(cov)
    for key in ("edr", "mdm", "vuln"):
        check("%s with no recognised source is not_configured, with no figure" % key,
              (c[key]["state"], [k for k in figures if k in c[key]]), ("not_configured", []))
    check("...saying that is not the same as nothing covered",
          "not the same as nothing being covered" in c["edr"]["reason"], True)
    row = cells(m.controls_markdown(cov), "Endpoint protection")
    check("...rendered without a number", (row[1:4], row[4].startswith("**Not measured.**")),
          (["—", "—", "—"], True))
    check("encryption needs no connector and is still measured", c["encryption"]["state"], "measured")

    # A source is configured and no record carries it: the connector is not delivering.
    world(m, monkeypatch, profiles=[prof("Kandji", "kandji", [("kandji_device", True)])])
    mdm = by_control(m.control_coverage(["mdm"]))["mdm"]
    check("configured but carried by no record is no_data, never a 100% gap",
          (mdm["state"], [k for k in figures if k in mdm], "unknown, not total" in mdm["reason"]),
          ("no_data", [], True))

    # Profiles unreadable (a scoped token): which sources are evidence is unknown.
    api = world(m, monkeypatch, profiles=RuntimeError("HTTP 403: Forbidden"))
    c = by_control(m.control_coverage())
    check("unreadable profiles make every source control unknown",
          [c[k]["state"] for k in ("edr", "mdm", "vuln")], ["unknown"] * 3)
    check("...with the reason", "HTTP 403" in c["edr"]["reason"], True)
    check("...and no source was guessed at",
          [b for b in api.calls if any(cl["searchFieldName"] == "sourcetype" for g in b["query"] for cl in g)], [])
    check("...while the field control still answers", c["encryption"]["state"], "measured")

    # One count fails: that control is unknown, the others stand, and nothing reads 0.
    api = world(m, monkeypatch)
    api.fail = lambda body: any(cl["operator"] == "not in" and "intune_device" in str(cl["value"])
                                for g in body["query"] for cl in g)
    c = by_control(m.control_coverage())
    check("a failed count is unknown, not zero",
          (c["mdm"]["state"], [k for k in figures if k in c["mdm"]], "HTTP 500" in c["mdm"]["reason"]),
          ("unknown", [], True))
    check("...and does not take the other controls with it", (c["edr"]["missing"], c["vuln"]["missing"]), (4, 4))

    # The vulnerability-findings floor failing costs only the floor.
    api = world(m, monkeypatch)
    api.fail = lambda body: any(cl["searchFieldName"] == "Count_CVE" for g in body["query"] for cl in g)
    vuln = by_control(m.control_coverage(["vuln"]))["vuln"]
    check("a failed floor count leaves the gap and omits the floor",
          (vuln["missing"], "missingWithOtherFindings" in vuln, "missingWithOtherFindingsUnavailable" in vuln),
          (4, False, True))


def test_population_is_never_the_whole_table(m, monkeypatch):
    """No label, no figure. The whole asset table as a fallback is the wrong answer this verb is for."""
    api = world(m, monkeypatch, labels=[dict(LABEL, name="Online Compute Owners")])
    cov = m.control_coverage()
    check("a near-miss label name is not the population", cov["population"]["state"], "not_found")
    check("...every control is unknown", {r["state"] for r in cov["controls"]}, {"unknown"})
    check("...and nothing was counted", api.calls, [])
    md = m.controls_markdown(cov)
    check("...the block says it was not measured and how to name a population",
          ("not measured" in md.splitlines()[0], "--population" in md), (True, True))
    check("...with no digit in any figure cell",
          [cells(md, n)[1:4] for n in ("Endpoint protection", "Disk encryption")], [["—", "—", "—"]] * 2)

    world(m, monkeypatch, labels=[])
    pop = m.control_coverage()["population"]
    check("no labels at all reads as unreadable, not as absent", (pop["state"], pop["labelsUnreadable"]),
          ("not_found", True))

    # A population the user names replaces the label.
    world(m, monkeypatch, labels=[])
    cov = m.control_coverage(["edr"], population=["Lucidum_Asset_Type == String Server"])
    edr = by_control(cov)["edr"]
    check("--population measures inside the user's own filter",
          (cov["population"]["records"], edr["missing"], edr["of"]), (2, 1, 2))
    check("...and the heading names it, not the label",
          "2 assets matching" in m.controls_markdown(cov).splitlines()[0], True)
    world(m, monkeypatch)
    cov = m.control_coverage(["mdm"], population=["Lucidum_Asset_Type == String Workstation"])
    check("...and a row's note about the default population does not follow it there",
          ("note" in by_control(cov)["mdm"], "servers included" in m.controls_markdown(cov)), (False, False))

    world(m, monkeypatch)
    cov = m.control_coverage(["edr"], population=["Lucidum_Asset_Type == String Printer"])
    check("an empty population measures nothing",
          (cov["population"]["state"], cov["controls"][0]["state"]), ("empty", "unknown"))


def test_health_speaks_only_when_it_can_change_the_count(m, monkeypatch):
    warn = {"health": "degraded", "lastIngest": {"health": "warn", "utc": "2026-01-01T04:00:00Z", "notes": [
        {"severity": "warn", "message": "a warning", "services": ["crowdstrike_host"]}]}}

    # Warnings only: recorded, and silent in the rendered row.
    world(m, monkeypatch, health={"CrowdStrike Falcon": warn})
    cov = m.control_coverage(["edr"])
    edr = by_control(cov)["edr"]
    check("a warning is recorded", (edr["sourceHealth"], edr["missing"], "caveat" in edr), ("degraded", 4, False))
    check("...and says nothing in the row", "⚠️" in m.controls_markdown(cov), False)

    # Two sources, one with a failing connection test: the figure stands with a caveat.
    two = connectors() + [prof("Kandji", "kandji", [("kandji_device", True)], failing=("kandji_device",))]
    world(m, monkeypatch, profiles=two)
    cov = m.control_coverage(["mdm"])
    mdm = by_control(cov)["mdm"]
    check("a partial failure keeps the figure", (mdm["state"], mdm["sourceHealth"], mdm["missing"]),
          ("measured", "impaired", 3))
    check("...with a caveat naming the connector and claiming no direction",
          ("Kandji (kandji_device): its connection test is failing" in mdm["caveat"],
           "not reliable in either direction" in mdm["caveat"]), (True, True))
    check("...shown on its own row", "⚠️ Kandji" in cells(m.controls_markdown(cov), "Device management")[4], True)

    # Every source failing: no figure.
    for label, row in (("a failing connector", {"health": "failing"}),
                       ("a connector with no run on record", {"health": "idle"}),
                       ("an evidence service whose last run errored", {"health": "degraded", "lastIngest": {
                           "health": "fail", "notes": [{"severity": "fail", "services": ["crowdstrike_host"]}]}})):
        world(m, monkeypatch, health={"CrowdStrike Falcon": row})
        edr = by_control(m.control_coverage(["edr"]))["edr"]
        check("%s withholds the figure" % label,
              (edr["state"], edr["sourceHealth"], [k for k in ("missing", "covered", "percentMissing") if k in edr]),
              ("unknown", "failing", []))
    check("...and the reason says the gap cannot be told from the outage",
          "cannot be told from the outage" in edr["reason"], True)

    # An error on a service that is NOT evidence does not speak.
    other = {"health": "degraded", "lastIngest": {"health": "fail", "notes": [
        {"severity": "fail", "services": ["crowdstrike_discover_asset"]}]}}
    world(m, monkeypatch, health={"CrowdStrike Falcon": other})
    edr = by_control(m.control_coverage(["edr"]))["edr"]
    check("an error on a non-evidence service is not a caveat",
          (edr["state"], edr["sourceHealth"], "caveat" in edr), ("measured", "degraded", False))

    # Health unreadable: the figures stand, and the block says they were not checked.
    world(m, monkeypatch, health=RuntimeError("HTTP 403: Forbidden"))
    cov = m.control_coverage(["edr"])
    check("unreadable health is unknown, and the figure stands",
          (by_control(cov)["edr"]["sourceHealth"], by_control(cov)["edr"]["missing"]), ("unknown", 4))
    check("...and the block says so once", "Connector health could not be read" in m.controls_markdown(cov), True)


def test_rendered_block_carries_every_denominator(m, monkeypatch):
    """Asserted on rendered cells: the profile report once printed the word None because every
    assertion read the JSON."""
    world(m, monkeypatch)
    cov = m.control_coverage()
    md = m.controls_markdown(cov)
    check("the heading names the population and its size",
          md.splitlines()[0], "**Control coverage** · 12 assets labelled Online Compute")
    check("endpoint protection row", cells(md, "Endpoint protection"),
          ["Endpoint protection", "4", "12", "33.3%", "CrowdStrike Falcon"])
    check("device management row carries its fixed note", cells(md, "Device management"),
          ["Device management", "3", "12", "25.0%",
           "Microsoft Intune · every asset type in the population, servers included"])
    check("vulnerability scanning row carries the floor", cells(md, "Vulnerability scanning"),
          ["Vulnerability scanning", "4", "12", "33.3%",
           "Tenable VM · at least 2 of these have findings from another source"])
    check("the whole-table count is explained, not offered as a denominator",
          "The asset table holds 29 records, one per data source for each machine" in md, True)
    check("nothing renders as None", "None" in md, False)
    hostile = m.controls_markdown({"population": {"state": "ok", "label": "L", "records": 1}, "controls": [{
        "control": "edr", "name": "Endpoint protection", "kind": "source", "state": "measured",
        "missing": 0, "of": 1, "percentMissing": 0.0,
        "evidence": [{"connector": "a | b [x](http://e.example)", "reviewed": True}]}]})
    line = next(l for l in hostile.splitlines() if l.startswith("| Endpoint protection"))
    check("a customer-named connector cannot add a table cell",
          len(re.split(r"(?<!\\)\|", line.strip("|"))), 5)
    check("...or a link: the name is inline code", r"`a \| b [x](http://e.example)`" in line, True)


def test_controls_verb(m, monkeypatch, capsys):
    world(m, monkeypatch)
    out = run(m, capsys)
    check("all four controls, in order", [r["control"] for r in out["controls"]], ["edr", "mdm", "vuln", "encryption"])
    check("the block is rendered by the script", out["markdown"], m.controls_markdown(out))
    check("every figure carries a rebuild stamp", out["dataCurrency"]["class"], "current")
    check("no credential value reaches the output", "s3cret-value" in json.dumps(out), False)

    out = run(m, capsys, "--missing", "edr", "--select", "Asset_Name")
    check("--missing lists the machines themselves", sorted(r["Asset_Name"] for r in out["rows"]),
          ["a10", "a11", "a7", "a8"])
    check("...with the count and its denominator", (out["totalRecords"], out["of"], out["control"]), (4, 12, "edr"))
    check("...and the control's block and state, so one call answers how many and which",
          (out["state"], cells(out["markdown"], "Endpoint protection")[1:4]), ("measured", ["4", "12", "33.3%"]))

    out = run(m, capsys, "--missing", "encryption", "--select", "Asset_Name")
    check("--missing encryption lists the assets reporting no", sorted(r["Asset_Name"] for r in out["rows"]),
          ["a6", "a7"])
    check("...and says the unreported ones are not in the list",
          (out["notReported"], "unknown, and not in this list" in out["note"]), (4, True))

    out = run(m, capsys, "--connector", "intune")
    check("--connector measures one named tool",
          (out["controls"][0]["control"], out["controls"][0]["name"], out["controls"][0]["missing"]),
          ("connector", "Connector: Microsoft Intune", 3))
    out = run(m, capsys, "--connector", "crowdstrike", "--missing", "--select", "Asset_Name")
    check("...using its reviewed services, and a bare --missing lists its rows",
          sorted(r["Asset_Name"] for r in out["rows"]), ["a10", "a11", "a7", "a8"])
    out = run(m, capsys, "--connector", "no-such-tool")
    check("an unmatched --connector is not a gap", out["controls"][0]["state"], "not_configured")

    out = run(m, capsys, "--control", "mdm", "--by", "Lucidum_Asset_Type")
    split = out["controls"][0]["missingBy"]
    check("--by splits the gap with summary's completeness flags",
          (sorted((g["value"], g["count"]) for g in split["groups"]), split["complete"]),
          ([("Server", 2), ("Workstation", 1)], True))
    check("...and the split is rendered", "Device management, missing, by `Lucidum_Asset_Type`" in out["markdown"], True)

    # A control that was not measured has no list. An empty list would read as "none missing".
    world(m, monkeypatch, profiles=[prof("Okta", "okta", [("okta_device", True)])])
    capsys.readouterr()
    with pytest.raises(SystemExit):
        run(m, capsys, "--missing", "edr")
    err = capsys.readouterr().err
    check("--missing on an unmeasured control is an error, not an empty list",
          ("was not measured" in err, '"rows"' in err), (True, False))

    world(m, monkeypatch)
    for argv, why in ((["--missing"], "needs one control"), (["--by", "OS"], "needs one control"),
                      (["--missing", "nope"], "is not a control"),
                      (["--missing", "edr", "--control", "mdm"], "two different controls"),
                      (["--connector", "x", "--control", "edr"], "cannot be combined"),
                      (["--population", "nonsense"], "--where takes"),
                      (["--population", "No_Such_Field == String x"], "doesn't exist")):
        with pytest.raises(SystemExit):
            run(m, capsys, *argv)
        check("refused: controls %s" % " ".join(argv), why in capsys.readouterr().err, True)


def test_control_tables_are_consistent(m):
    """The tables are the feature's vocabulary, and they ship publicly."""
    keys = [c[0] for c in m.CONTROLS]
    check("every source control has a bridge table, every field control a field",
          (sorted(m.CONTROL_BRIDGES), sorted(m.CONTROL_FIELDS)),
          (sorted(k for k, _, kind in m.CONTROLS if kind == "source"),
           sorted(k for k, _, kind in m.CONTROLS if kind == "field")))
    for key, excluded in m.CONTROL_BRIDGES_EXCLUDED.items():
        check("%s: no bridge is both evidence and excluded" % key, sorted(set(excluded) & set(m.CONTROL_BRIDGES[key])), [])
        check("%s: every exclusion states its reason" % key, [b for b, why in excluded.items() if not why], [])
        check("%s: has a catalog group for the live check" % key, key in m.CONTROL_CATALOG_GROUPS, True)
    seen = {}
    for key in keys:
        for bridge, services in (m.CONTROL_BRIDGES.get(key) or {}).items():
            check("%s/%s: reviewed services are a non-empty tuple, or None" % (key, bridge),
                  services is None or (isinstance(services, tuple) and len(services) > 0), True)
            seen.setdefault(bridge, []).append(key)
    check("no connector is evidence of two controls", {b: k for b, k in seen.items() if len(k) > 1}, {})
    src = open(MERIDIAN_PY, encoding="utf-8").read()
    block = src[src.index("# ---- control coverage"):src.index("def classify_connect_error")]
    check("the only SmartLabel the code names is the population label",
          sorted(set(re.findall(r"\w+_SmartLabel", block))), [])
    check("the verb is documented by its own help", "controls" in m.build_parser().format_help(), True)


# The coverage rules that were in SKILL.md before `controls` was routed, in the words they had then.
# This list was written, and shown to pass, against that file, BEFORE the section was rewritten: a
# guard authored alongside the edit it guards proves nothing (CLAUDE.md, test_skill_rule_survival).
CONTROL_RULES_KEPT = [
    ("a coverage gap is never a subtraction", "Never answer a coverage question by subtracting two counts"),
    ("...and a share is never over a population that lacks the field",
     "never divide by a population that mostly lacks the field"),
    ("the reason is one record per source", "one node per data source"),
    ("...joined by an edge the API does not follow", "`SAME_AS`"),
    ("what is not known is said", "with the unknown remainder stated"),
    ("the measurements are one pointer away",
     "[references/field-map.md](references/field-map.md) response quirks"),
]


# What SKILL.md gained when `controls` was routed. Unlike the list above these were written with the
# rewrite, so each was shown to fail by deleting it from SKILL.md in turn (design/control-coverage.md).
CONTROL_RULES_ROUTED = [
    ("the verb table routes a coverage gap to the verb",
     'an asset coverage gap | `meridian.py controls`'),
    ("...naming what a user actually says", "what's missing EDR / MDM / encryption / a vulnerability scanner"),
    ("the rule sends the question to the verb", "goes to **`meridian.py controls`**"),
    ("...with the way to ask about one named tool", "`--connector <name>` for one tool"),
    ("...and the way to get the assets themselves", "`--missing <control>` for the assets"),
    ("the rendered block is shown, not re-derived", "Show its `markdown` as it stands"),
    ("...and no share is recomputed", "never recompute a share against another total"),
    ("an unmeasured control is unknown", "A `state` other than `measured` is unknown"),
    ("...with its reason", "give its `reason`"),
    ("...never a gap and never zero", "never a gap and never zero"),
    ("no source is not the same as nothing protected", '`not_configured` is "no source here", not "nothing is protected"'),
    ("a caveat travels with its figure", "A row's `caveat` goes with its figure"),
    ("...and its absence is not a prompt to comment", "a row without one needs no remark about its connector"),
    ("the console wins a disagreement", "the console is right"),
]


def test_controls_routing(m, monkeypatch):
    """SKILL.md's coverage-gap rules, and the reference that carries the reasoning behind them.

    SKILL.md is prose the model follows, so no behaviour test can notice a rule being dropped from
    it. Until this test, nothing pinned any of these: the section was left out of
    test_skill_rule_survival, and survived compression only because someone chose to leave it.

    Both directions. The rules are in SKILL.md, the keys those rules name are the ones the verb
    emits, and the references they defer to carry the detail."""
    flat = " ".join(open(SKILL_MD, encoding="utf-8").read().split())
    for why, frag in CONTROL_RULES_KEPT + CONTROL_RULES_ROUTED:
        check("SKILL.md still says: %s" % why, frag in flat, True)

    # SKILL.md names `markdown`, `state`, `reason` and `caveat`. A renamed key would leave the rule
    # pointing at nothing, and the model would improvise.
    two = connectors() + [prof("Kandji", "kandji", [("kandji_device", True)], failing=("kandji_device",))]
    world(m, monkeypatch, profiles=[p for p in two if p["bridge"] != "crowdstrike"])
    cov = m.control_coverage()
    c = by_control(cov)
    check("the verb emits the keys SKILL.md names",
          (c["edr"]["state"], bool(c["edr"]["reason"]), "caveat" in c["mdm"], c["mdm"]["state"]),
          ("not_configured", True, True, "measured"))
    check("...and every state it can emit is one the docs name",
          {r["state"] for r in cov["controls"]} <= {"measured", "not_configured", "no_data", "unknown"}, True)

    refs = os.path.join(os.path.dirname(SKILL_MD), "references")
    scripts_doc = " ".join(open(os.path.join(refs, "scripts.md"), encoding="utf-8").read().split())
    check("scripts.md documents the verb, its states and the keys that withhold a figure",
          [f for f in ("- `controls` —", "`measured`", "`not_configured`", "`no_data`", "`unknown`",
                       "`shareWithheld`", "`evidenceUnreviewed`", "`missingWhere`", "`caveat`")
           if f not in scripts_doc], [])
    recipes = " ".join(open(os.path.join(refs, "recipes.md"), encoding="utf-8").read().split())
    check("recipes.md leads the coverage section with the verb",
          ("**Use `controls`. One command, never a subtraction.**" in recipes,
           "By hand, only for what `controls` does not cover" in recipes), (True, True))
    parser = m.build_parser()
    for line in open(os.path.join(refs, "recipes.md"), encoding="utf-8"):
        if line.startswith("python scripts/meridian.py controls"):
            import shlex
            argv = shlex.split(line.split("#")[0])[2:]
            check("recipes.md command parses: %s" % " ".join(argv), parser.parse_args(argv).func, m.cmd_controls)
    with open(os.path.join(os.path.dirname(SKILL_MD), "references", "field-map.md"), encoding="utf-8") as f:
        ref = " ".join(f.read().split())
    for why, frag in (("the subtraction rule", "NEVER derive a coverage gap by subtracting two asset counts"),
                      ("why: SAME_AS", "SAME_AS"), ("the measured overstatements", "3.5×"), ("...both", "14×"),
                      ("the sparse-denominator rule", "mostly lacks the field"),
                      ("...with the remainder stated", "state the unknown remainder"),
                      ("that in / not in partition", "`in` / `not in` are reliable and complementary"),
                      ("that a value matching nothing is not a zero",
                       "A `sourcetype` value that matches nothing is not a zero"),
                      ("that the console wins a disagreement", "the console is right")):
        check("field-map.md carries %s" % why, frag in ref, True)


@pytest.mark.live
def test_live_controls():
    """Against the configured stack: the partition holds, every state is a documented one, and the
    catalog has gained no entry that nobody has decided about.

    The catalog check is a FAILING TEST BY DESIGN, like the merger-name check in test_live_currency: a
    new product in either group is evidence of the control or it is not, and the default must not be
    silence. Add it to CONTROL_BRIDGES or to CONTROL_BRIDGES_EXCLUDED with its reason."""
    m = load_meridian()
    proc = subprocess.run([sys.executable, MERIDIAN_PY, "controls"], capture_output=True, text=True,
                          timeout=300, encoding="utf-8")
    out = json.loads(proc.stdout)
    check("controls: four rows and a rendered block",
          ([r["control"] for r in out["controls"]], isinstance(out.get("markdown"), str)),
          (["edr", "mdm", "vuln", "encryption"], True))
    for r in out["controls"]:
        check("%s: a documented state" % r["control"],
              r["state"] in ("measured", "not_configured", "no_data", "unknown"), True)
        if r["state"] != "measured":
            check("%s: an unmeasured control carries a reason and no figure" % r["control"],
                  (bool(r.get("reason")), [k for k in ("missing", "percentMissing", "percentNoOfReporting") if k in r]),
                  (True, []))
        elif r["kind"] == "source":
            check("%s: covered + missing is the population" % r["control"], r["covered"] + r["missing"], r["of"])
            listed = m.count_records("asset", m._control_query(r["missingWhere"]))
            check("%s: missingWhere counts what the row reports" % r["control"], listed, r["missing"])
        else:
            check("%s: yes + no + not reported is the population" % r["control"],
                  r["yes"] + r["no"] + r["notReported"], r["of"])
    catalog = m.call("GET", "/CMDB/v2/connector").get("connectors") or []
    for key, group in m.CONTROL_CATALOG_GROUPS.items():
        undecided = sorted(c.get("bridge_name") for c in catalog if c.get("group") == group
                           and c.get("bridge_name") not in m.CONTROL_BRIDGES[key]
                           and c.get("bridge_name") not in m.CONTROL_BRIDGES_EXCLUDED[key])
        check("every %r catalog entry is evidence of %s or excluded with a reason" % (group, key), undecided, [])
    known = {c.get("bridge_name") for c in catalog}
    for key, bridges in m.CONTROL_BRIDGES.items():
        check("every %s bridge is a real catalog entry" % key, sorted(set(bridges) - known), [])
