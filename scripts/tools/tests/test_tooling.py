import importlib.util
import os
import re
import sys

import pytest

TOOLS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# The scripts import toolkit as a sibling module.
sys.path.insert(0, TOOLS)


@pytest.fixture(scope="module")
def pii_gate():
    spec = importlib.util.spec_from_file_location("check_docs_pii", os.path.join(TOOLS, "check-docs-pii.py"))
    gate = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gate)
    return gate


def test_internal_only_exemption_stays_out_of_the_publication_audit(pii_gate):
    """design/oss-release.md must name the identifiers it removed, so the repo sweep exempts it --
    safe only because design/ never ships. make-public.py's audit reads SKIP_FILES, not the wider
    REPO_SWEEP_SKIP, so the two sets must stay disjoint or that exemption reaches a public tree."""
    assert not pii_gate.INTERNAL_ONLY_FILES & pii_gate.SKIP_FILES
    assert pii_gate.REPO_SWEEP_SKIP == pii_gate.SKIP_FILES | pii_gate.INTERNAL_ONLY_FILES


def test_a_stack_nickname_may_sit_in_internal_notes_but_not_in_anything_that_ships(pii_gate):
    """Internal notes say which stack a measurement came from; shipped files must not. Three comments
    in scripts/meridian.py carried a nickname into public releases before this existed.

    Both directions, as everywhere in this gate: the files that never ship stay exempt, or CLAUDE.md
    could no longer record where a figure was measured, and nothing else is exempt, or the next
    comment gets through the same way."""
    if not pii_gate.KNOWN_AVAILABLE:
        pytest.skip("design/known-identifiers.json is not part of a public checkout")
    assert pii_gate.STACK_NAMES, "design/known-identifiers.json lists no stack names"
    name = pii_gate.STACK_NAMES[0]
    assert pii_gate.stack_names("up to ~115MB on %s; projecting" % name) == [name]
    assert pii_gate.stack_names("measured on %s" % name.upper()) == [name]
    assert pii_gate.stack_names("up to ~115MB on a larger one") == []
    assert pii_gate.never_ships("CLAUDE.md") and pii_gate.never_ships("design/trends.md")
    for shipped in ("scripts/meridian.py", "SKILL.md", "references/internals.md", "evals/test_paging.py",
                    "scripts/tools/make-impact.py", "README.md", "CHANGELOG.md"):
        assert not pii_gate.never_ships(shipped), shipped
    # The tree itself: nothing that ships names one today.
    offenders = [rel for rel in pii_gate.tracked_text_files()
                 if not pii_gate.never_ships(rel) and pii_gate.stack_names(pii_gate.read(rel))]
    assert offenders == []


@pytest.mark.parametrize("ref", ["pre-commit/action@v3.0.1", "actions/checkout@v4", "ruff-pre-commit@v0.16.4"])
def test_version_ref_is_not_an_email_address(pii_gate, ref):
    assert re.findall(pii_gate.PATTERNS["email address"], ref) == []


@pytest.mark.parametrize("address", ["someone@example.com", "first.last+tag@mail.example.org",
                                     "svc_account@corp.example"])
def test_real_email_address_is_still_caught(pii_gate, address):
    """Both directions: silencing the version-ref noise must not silence a real address, which is
    the failure that leaves no trace."""
    assert re.findall(pii_gate.PATTERNS["email address"], address)


def test_internal_record_is_never_published():
    """Decided 2026-09-23 on counsel's advice (design/oss-release.md): CLAUDE.md and design/ hold
    privileged material. Pinned here so publishing it takes a visible change to a test."""
    spec = importlib.util.spec_from_file_location("make_public", os.path.join(TOOLS, "make-public.py"))
    make_public = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(make_public)
    assert make_public.PUBLISH_INTERNAL_DOCS is False


def test_only_release_workflow_can_sign():
    """Vault binds the signing roles to release.yml, so a Vault login, an OIDC token or a signing
    step anywhere else is a signing capability added, and a pull_request trigger on release.yml
    would hand one to a PR (design/release-signing.md, decision 6)."""
    workflows = os.path.join(os.path.dirname(os.path.dirname(TOOLS)), ".github", "workflows")
    for name in os.listdir(workflows):
        with open(os.path.join(workflows, name), encoding="utf-8") as f:
            code = "\n".join(line.split("#", 1)[0] for line in f.read().splitlines())
        if name == "release.yml":
            assert "pull_request" not in code.split("\njobs:", 1)[0]
        else:
            assert not [w for w in ("vault-action", "id-token", "sign-release.py") if w in code], name


RELEASE_WORKFLOW = os.path.join(os.path.dirname(os.path.dirname(TOOLS)), ".github", "workflows", "release.yml")


def _release_workflow_code():
    with open(RELEASE_WORKFLOW, encoding="utf-8") as f:
        return "\n".join(line.split("#", 1)[0].rstrip() for line in f.read().splitlines())


@pytest.mark.skipif(not os.path.exists(RELEASE_WORKFLOW), reason="make-public.py drops release.yml")
def test_public_release_follows_the_internal_one_after_approval():
    """The environment is the public release's only approval, since Vault doesn't bind it. `needs:
    release` is the job's only proof that the tag is on main, the suite passed and the internal
    release exists."""
    jobs = _release_workflow_code().split("\njobs:", 1)[1]
    public = next(job for job in re.split(r"\n  (?=\S)", jobs) if "publish-public.py" in job)
    assert "needs: release" in public
    assert "environment: public-release" in public


@pytest.fixture(scope="module")
def publish_public():
    spec = importlib.util.spec_from_file_location("publish_public", os.path.join(TOOLS, "publish-public.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("head, released, refused", [
    ("abc1234 Release v2.28.1", False, True),
    ("abc1234 Release v2.28.1", True, False),
    ("abc1234 Release v2.28.0", False, False),
])
def test_rerun_refuses_a_pushed_but_unreleased_commit(publish_public, monkeypatch, head, released, refused):
    """A re-run after a pushed but unpublished release commit used to go green with nothing
    released. An older release commit is an internal-only change."""
    monkeypatch.setattr(publish_public.toolkit, "git", lambda *args, cwd: head)
    monkeypatch.setattr(publish_public, "release_exists", lambda repo, tag: released)
    if refused:
        with pytest.raises(SystemExit, match="v2.28.1 has no release"):
            publish_public.refuse_unpublished_release_commit("clone", "owner/public", "2.28.1")
    else:
        publish_public.refuse_unpublished_release_commit("clone", "owner/public", "2.28.1")


def _tool(name):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), os.path.join(TOOLS, name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_package_text_ships_lf():
    """v2.27.4 was built on Windows and shipped SKILL.md CRLF; a parser that splits on LF then reads
    `---\\r` and never finds the front matter's close. Text is normalised, binaries are untouched."""
    mp = _tool("make-package")
    assert mp.lf_endings(b"---\r\nname: x\r\n---\r\n") == b"---\nname: x\n---\n"
    font = b"\x00\x01\r\n\x00"
    assert mp.lf_endings(font) == font
    not_utf8 = b"caf\xe9\r\n"
    assert mp.lf_endings(not_utf8) == not_utf8
    # This checkout's own SKILL.md, whatever line endings it holds on disk (CRLF on Windows).
    assert b"\r" not in mp.read_bytes("SKILL.md")


def test_verify_package_refuses_crlf():
    """Both directions: a clean package passes, and the v2.27.4 shape -- or an unclosed front
    matter -- is refused before it can ship."""
    vp = _tool("verify-package")
    good = {"SKILL.md": b"---\nname: x\n---\n\n# t\n", "assets/f.ttf": b"\x00\r\n", "README.md": b"a\n"}
    assert vp.eol_problems(good) == []
    crlf = dict(good, **{"SKILL.md": b"---\r\nname: x\r\n---\r\n"})
    problems = vp.eol_problems(crlf)
    assert any(p.startswith("SKILL.md has CR") for p in problems)
    assert any("front matter" in p for p in problems)
    assert vp.eol_problems(dict(good, **{"README.md": b"a\r\n"})) == [
        "README.md has CR line endings; packages ship text with LF"]
    assert any("front matter" in p for p in vp.eol_problems({"SKILL.md": b"---\nname: x\n# t\n"}))


def test_symlinks_never_ship():
    """A tracked symlink is a real link on a Linux checkout, and read_bytes() follows it, so the
    package would carry its target's bytes. make-package refuses one; verify-package refuses a zip
    with a symlink member or a source tree whose packaged file is one. Both directions each time."""
    import zipfile
    import toolkit
    # \x00, not \0: "\0120000" is the octal escape \012 (a newline) followed by "0000".
    listing = ("100644 aaa 0\tSKILL.md\x00120000 bbb 0\treferences/evil.md\x00"
               "100755 ccc 0\tscripts/meridian.py\x00120000 ddd 0\tdir with space/l\x00")
    assert toolkit.symlink_entries(listing) == ["references/evil.md", "dir with space/l"]
    assert toolkit.symlink_entries("") == []
    # This repo has none today; a new one should be a deliberate, reviewed decision.
    assert toolkit.tracked_symlinks() == set()

    mp = _tool("make-package")
    mp.refuse_symlinks(["SKILL.md"], {"elsewhere"})
    with pytest.raises(SystemExit, match="references/evil.md"):
        mp.refuse_symlinks(["SKILL.md", "references/evil.md"], {"references/evil.md"})

    vp = _tool("verify-package")
    plain = zipfile.ZipInfo("meridiancs/SKILL.md")
    plain.external_attr = 0o100644 << 16
    link = zipfile.ZipInfo("meridiancs/references/evil.md")
    link.external_attr = 0o120777 << 16
    assert vp.symlink_problems([plain], ["SKILL.md"], set()) == []
    assert vp.symlink_problems([plain, link], ["SKILL.md"], set()) == [
        "meridiancs/references/evil.md is a symlink entry in the zip"]
    assert vp.symlink_problems([plain], ["SKILL.md"], {"SKILL.md"}) == [
        "SKILL.md is a symlink in the source tree (git mode 120000)"]


def test_candidate_tags_stay_outside_the_release_tag_namespace():
    """The internal repo's v* tag ruleset lets only admins create release tags, and Vault's prod
    role is bound to refs/tags/v*. Candidates are tagged by CI's bot on every merge, so a candidate
    named v... is refused by the ruleset (no candidate ships) and sits inside the prod glob."""
    import fnmatch
    rm = _tool("release-meta")
    tag = rm.candidate_tag("2.31.1", "41", "d2d3468")
    assert tag == "rc-2.31.1-41-d2d3468"
    assert not fnmatch.fnmatchcase("refs/tags/" + tag, "refs/tags/v*")


@pytest.mark.skipif(not os.path.exists(RELEASE_WORKFLOW), reason="make-public.py drops release.yml")
def test_release_tags_still_trigger_the_release_job():
    """The other half of the tag split: a vX.Y.Z tag still triggers the release job. A separate
    test so the public tree, which has no release.yml, still runs the candidate-name half."""
    assert 'tags: ["v[0-9]+.[0-9]+.[0-9]+"]' in _release_workflow_code()


def test_published_pdfs_reach_the_public_tree_and_no_package():
    """docs/ holds the two PDFs the public repository publishes (decided 2026-12-17). People read
    them before they install, so no package carries them: an install has no use for a guide to
    installing, and every self-update would download both again. The three PDFs at the root ship in
    the branded package and stay out of the public tree."""
    mpub, mp, vp = _tool("make-public"), _tool("make-package"), _tool("verify-package")
    assert all(rel.startswith("docs/") for rel in mpub.PUBLISHED_PDFS)

    root_pdfs = [f for f in mpub.BRANDED_DOCS if f.endswith(".pdf")]
    keep, _subs, dropped, _missing = mpub.plan(sorted(mpub.PUBLISHED_PDFS) + root_pdfs + ["SKILL.md"])
    assert set(keep) == mpub.PUBLISHED_PDFS | {"SKILL.md"}
    assert sorted(dropped) == sorted(root_pdfs)

    # Whichever tree this runs in, both are tracked and neither is packaged.
    assert mpub.PUBLISHED_PDFS <= set(mp.toolkit.tracked_files())
    assert not [f for f in mp.packaged_files() if f.startswith("docs/")]
    for rel in sorted(mpub.PUBLISHED_PDFS):
        assert vp.member_problems(list(vp.REQUIRED) + [rel]) == ["must not ship: %s" % rel]


def test_public_audit_refuses_a_pdf_nobody_decided_on(tmp_path):
    """No gate here can read a PDF: the PII sweep, the tenant-figure check and the dangling-link
    check all pass on one without looking. So the public tree holds a named list of them, and the
    audit fails on anything else and on a listed one that is missing (README links to both)."""
    mpub = _tool("make-public")
    for rel in mpub.PUBLISHED_PDFS:
        path = tmp_path.joinpath(*rel.split("/"))
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"%PDF-1.4")
    assert mpub.pdf_problems(str(tmp_path)) == []

    (tmp_path / "docs" / "Weekly-Posture.PDF").write_bytes(b"%PDF-1.4")
    assert mpub.pdf_problems(str(tmp_path)) == [
        "a PDF nobody decided to publish is in the output: docs/Weekly-Posture.PDF"]

    (tmp_path / "docs" / "Weekly-Posture.PDF").unlink()
    gone = sorted(mpub.PUBLISHED_PDFS)[0]
    tmp_path.joinpath(*gone.split("/")).unlink()
    assert mpub.pdf_problems(str(tmp_path)) == ["missing published PDF: %s" % gone]


BRIEF_GENERATOR = os.path.join(TOOLS, "make-brief.py")


@pytest.mark.skipif(not os.path.exists(BRIEF_GENERATOR), reason="make-public.py drops the generators")
def test_public_brief_never_promises_a_branded_report():
    """The package people download from the public repository has no Cyderes theme and renders
    neutral reports, so the brief published beside it must not promise branded ones. The branded
    package's brief keeps the claim, because there it is true. Both directions: a public edition
    that still says it is refused, and the internal one has not lost it."""
    brief = _tool("make-brief")
    _title, body = brief.build()
    internal, public = brief.edition(body, public=False), brief.edition(body, public=True)
    assert "Cyderes-branded PDF" in internal and "wordmarks" in internal
    assert not brief.BRAND_CLAIM_RE.search(public)
    assert "[[" not in internal + public and "||" not in internal + public
    assert len(brief.EDITION_RE.findall(body)) >= 10

    with pytest.raises(SystemExit, match="brand styling"):
        brief.edition("<p>Any answer becomes a Cyderes-branded PDF.</p>", public=True)
    assert brief.edition("<p>Any answer becomes a Cyderes-branded PDF.</p>", public=False)
    with pytest.raises(SystemExit, match="malformed"):
        brief.edition("<p>a [[branded PDF||PDF</p>", public=False)
