import argparse
import json
import os
import zipfile

import toolkit

# Unversioned, so extracting into ~/.claude/skills/ lands SKILL.md where the install steps say.
PREFIX = "meridiancs/"
# Kept in sync with meridian.py's VERSION_PATH / VERSION_SCHEMA.
VERSION_MEMBER = "VERSION.json"
VERSION_SCHEMA = 1
ZIP_EPOCH = (1980, 1, 1, 0, 0, 0)

EXCLUDE = {
    ".gitignore",
    "CLAUDE.md",
    "CONTRIBUTING.md",
    "SECURITY.md",
    ".pre-commit-config.yaml",
    ".markdownlint-cli2.jsonc",
    "references/.public-sync.json",
}
# Directories and a suffix rather than names, so a new tool or variant cannot ship by being forgotten.
# docs/ holds the PDFs the public repository publishes for people to read before they install; an
# install has no use for them, and every self-update would download them again.
EXCLUDE_DIRS = ("evals/", "design/", ".github/", "scripts/tools/", "docs/")
EXCLUDE_SUFFIXES = (".public.md",)


def main():
    args = parse_args()
    label = "v%s" % args.version if args.version else args.label
    out = os.path.join(args.out_dir, toolkit.package_name(label))
    members = packaged_files()
    write_zip(out, members, version_stamp(args.version))
    print("%s (%d files, %d bytes)" % (out, len(members) + 1, os.path.getsize(out)))


def parse_args():
    ap = argparse.ArgumentParser(description="Build meridiancs.<label>.skill.zip from the tracked files.")
    name = ap.add_mutually_exclusive_group(required=True)
    name.add_argument("--version", type=toolkit.release_version, help="release X.Y.Z (a leading v is fine)")
    name.add_argument("--label", help="non-release label for the filename; the stamp says version null")
    ap.add_argument("--out-dir", default=".", help="where to write the package (default: here)")
    return ap.parse_args()


def packaged_files():
    # Tracked files only: generated report PDFs carry customer data and are untracked by policy.
    files = [f for f in toolkit.tracked_files() if f not in EXCLUDE
             and not f.startswith(EXCLUDE_DIRS) and not f.endswith(EXCLUDE_SUFFIXES)]
    refuse_symlinks(files, toolkit.tracked_symlinks())
    return files


def refuse_symlinks(files, links):
    # read_bytes() follows a link, so a tracked symlink would ship the bytes of its target -- on a build
    # machine, possibly a file outside the repo, ~/.meridian included. Refused, not skipped: a link
    # someone committed is a file they meant to ship, and leaving it out quietly is a different bug.
    found = sorted(set(files) & set(links))
    if found:
        raise SystemExit("refusing to package symlinks (git mode 120000): %s" % ", ".join(found))


def version_stamp(version):
    # No timestamp: verify-package.py rebuilds and requires identical bytes.
    stamp = {"schema": VERSION_SCHEMA, "version": version, "commit": toolkit.git("rev-parse", "HEAD")}
    if toolkit.is_dirty():
        stamp["dirty"] = True
    return json.dumps(stamp, indent=2, sort_keys=True) + "\n"


def write_zip(out, files, stamp):
    members = sorted([(rel, None) for rel in files] + [(VERSION_MEMBER, stamp)])
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for rel, generated in members:
            info = zipfile.ZipInfo(PREFIX + rel, date_time=ZIP_EPOCH)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            z.writestr(info, generated.encode("utf-8") if generated else read_bytes(rel))


def read_bytes(rel):
    with open(os.path.join(toolkit.ROOT, rel), "rb") as f:
        return lf_endings(f.read())


def lf_endings(data):
    # A Windows checkout stores text CRLF (core.autocrlf, no .gitattributes), and the package used to
    # carry whatever the checkout held: v2.27.4, built on a Windows laptop, shipped SKILL.md CRLF. A
    # parser that splits on LF never finds the front matter's closing `---` (it reads `---\r`), which
    # fits a Mac listing the skill with a table rule as its description. v2.28.x were built by CI on
    # Linux and are LF. Normalising also makes a Windows and a Linux build of one commit identical.
    return data.replace(b"\r\n", b"\n") if toolkit.is_text(data) else data


if __name__ == "__main__":
    main()
