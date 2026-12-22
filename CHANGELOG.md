What changed in each release of the meridiancs skill, newest first. The skill reads this file to
tell you what's new in the first session after it updates. Ask "what's new in the Meridian skill?"
at any time for the full list. To get started, see [Install](README.md#install) and
[Connect](README.md#connect) in the README.

## 2.36.1 - 2026-12-22

- **A getting-started guide to hand to a colleague.** It walks through installing the skill on a Mac
  or on Windows, connecting it to Meridian and asking the first questions, for someone who has
  never used it.
- **A brief on what the skill can do.** Three pages to share with someone deciding whether to use
  it. Both are PDFs under [docs](https://github.com/CyderesInc/MeridianCS/tree/main/docs) in the
  skill's public repository, not inside the skill.
- **People's names are no longer kept on disk.** A breakdown by owner, manager or user is answered
  and not saved, so asking again takes as long as the first time. Other saved answers are now
  deleted when they expire.
- **Files the skill writes are readable only by you.** On macOS and Linux, a spreadsheet or report
  it wrote could be read by other accounts on the same computer. Nothing changes on Windows.

## 2.36.0 - 2026-11-30

- **Find out whose it is.** Ask which teams own the assets with a known-exploited vulnerability, a
  critical vulnerability or a top risk score. The skill lists them by department, manager or
  owner, as a spreadsheet, a file per team or a PDF.
- **The list says whether it is whole.** The skill counts what matches and checks that it read
  every one. Every group and every row says so. If some could not be read, it tells you how many
  and does not present it as the full list.
- **Assets with no owner on record are shown, not dropped.** They are grouped as "Not reported",
  with how many there are and what kinds of machine they are. The skill does not guess an owner
  for them.
- **A top-risk asset always comes with a next step.** A profile of a top-tier asset or user could
  say "no immediate action required". It now says to find out what is driving the score, starting
  from the risk factors Meridian reports.

## 2.35.0 - 2026-11-30

- **Coverage gaps are measured, not estimated.** Ask what's missing endpoint protection, device
  management, vulnerability scanning or disk encryption. Each is counted among your active machines
  and shown beside what it was measured against.
- **"Could not measure" is said plainly.** If no source for a control is connected, or the one
  behind it is failing, the skill says the gap is unknown and why. It does not show a zero, or a
  number that looks like a gap.
- **Encryption is a share of the machines that report it.** Machines with no encryption status are
  counted as unknown, and the answer says how many there are. They are not counted as unencrypted.
- **Ask about one tool, or for the list.** Name a tool ("what's missing CrowdStrike?") and the skill
  measures that one connector. You can also ask for the machines themselves, on screen or as a
  spreadsheet.

## 2.34.0 - 2026-11-25

- **Breakdowns find the rare categories.** A breakdown used to sample records, so it could miss a
  small category and say only how many records it could not place. It now goes back for what it
  missed, so far more come back complete.
- **Breakdowns are faster on large stacks.** They read far fewer records to learn which categories
  exist. On one large stack, users by risk level went from about 28 seconds to about 8, and showed
  all three levels where it had shown one.
- **A scheduled collection reports what it saved.** If the computer's clock was corrected while a
  collection ran, it could report that nothing was collected when the snapshot had been saved. It
  now checks for the snapshot itself.

## 2.33.1 - 2026-11-13

- **You're told when a list is missing records.** Some stacks return the same record on two pages,
  which leaves another out. The skill now says how many are missing, for a spreadsheet export too,
  instead of presenting the list as complete.
- **A ranking that may be incomplete is labelled.** It is shown as provisional, never as "the top
  10", and the skill offers to narrow the question so the ranking can be read in full.

## 2.33.0 - 2026-11-12

- **Faster answers on large stacks.** Rankings and lists now read fewer records, in smaller pages
  fetched together. On one large stack a top-10 ranking went from about 16 seconds to about 5, with
  the same result.
- **A list tells you when records are missing.** Some stacks return the same record on two pages,
  so another is left out. Lists and rankings now drop the repeats and say how many are missing.
- **Sessions start lighter.** The connector summary you see on connecting is now written by the
  skill itself, so it reads the same every time, and each session loads about a fifth less
  instruction text.
- **Secrets stay put, and data stays data.** Your token and alert settings no longer reach the
  browser that makes reports. Names from your stack are never run or shown as links, and any shaped
  like a command or an instruction are flagged.

## 2.32.0 - 2026-10-26

- **Severity is easier to read in reports.** High, medium and low severity words and graph markers
  are darker, so each meets the standard contrast for small text. High and medium used to fall
  below even the large-text minimum.
- **Every install gets a designed report.** Unbranded reports used to be near-unstyled text. They
  now use the full layout in a neutral theme, and each file is about 96% smaller. Branded reports
  are unchanged.
- **A report's styling can't hide what it says.** It now comes from a theme the skill checks first,
  so all text stays readable, including how current the data is. A theme that fails is set aside,
  and the report says why.

## 2.31.1 - 2026-10-22

- **Your saved token only goes to its own stack.** Pointing `MERIDIAN_FQDN` at another address no
  longer sends it there, and `stacks move` accepts only the stack's own new address unless you
  confirm another, with certificate checks on.
- **Connector credentials are harder to expose.** Messages and errors hide more secrets, such as
  quoted passwords, client secrets and AWS key ids, and raw API requests can't reach credentials
  via a redirect or another spelling of an address.
- **Safer stacks and updates.** A damaged stacks file stops the skill instead of being saved over,
  switching stacks keeps machine-wide settings such as a proxy certificate, and self-update never
  installs an older version, even when forced.
- **Quicker failures and sturdier reports.** A failed request reports straight away instead of
  waiting 2 seconds first, PDF reports work in folders with `#` in the name, and Slack alerts no
  longer expand link previews.

## 2.31.0 - 2026-10-13

- **Your saved Meridian tokens are encrypted on Windows.** The first time the skill connects, it
  encrypts them to your Windows account, so a copied `~/.meridian` folder is useless on another
  machine or account.
- **Ready for the move to meridian-cyderes.com.** `lucidum.cloud` addresses stop working on
  2026-12-05. The skill tells you when a stack is still on one and moves it for you, keeping its
  token, history and alert rules.
- **A stack that has already moved is recognised.** When an old address redirects to its new one,
  the skill says so and offers the move instead of reporting an error. Your token goes to the new
  address only once you agree.
- **Scheduled snapshots can be stopped cleanly.** `schedule rm` retires a job, so a task you removed
  is no longer reported as stopped at every session start. Its history is kept.

## 2.30.0 - 2026-10-09

- **Large inventories download much less.** The skill now asks Meridian to compress its responses: a
  page of 100 assets shrank 28 times on a test stack. How much faster a question gets depends on how
  fast your stack itself answers.
- **A busy stack slows an answer down instead of failing it.** When Meridian says it is getting too many
  requests, the skill waits as long as it asks, up to a minute, says so, and tries again.
- **Removing a stack stops using its credentials.** Before, its token stayed in use until you switched.
  Another saved stack now takes over and the skill says which; its cached data is deleted, and
  `--purge` deletes its history too.
- **Private keys are kept out of connector messages.** An error that quoted an uploaded key file, such
  as a cloud service-account file, is now cleaned by recognising the key itself.

## 2.29.0 - 2026-10-01

- **Snapshots can now be taken on a schedule.** Ask the skill to keep tracking something and it sets
  up a daily or weekly job for Windows, macOS or Linux. You see it and approve it before anything is
  registered.
- **You hear about a scheduled job that stops or fails.** Each run is recorded, failures included, and
  the next session says when a job has stopped, keeps failing, or is waiting on another stack.
- **A job collects for one stack only.** While another stack is active it writes nothing, and
  switching stacks tells you so.
- **"Start tracking X" now says whether anything will measure it.** Before, a metric could be
  registered with nothing ever taking a snapshot.

## 2.28.5 - 2026-09-30

- **Risk answers follow Meridian's own risk model.** Rankings order by `Risk_Score`, tiers come from
  `Risk_Level`, and a record with no risk factor is reported as "no risk factors identified", never
  as low risk.
- **Breakdowns by a number field now count correctly.** `summary --by` on a numeric field or
  SmartLabel used to report every group as 0.
- **The reference docs use illustrative figures throughout.**

## 2.28.4 - 2026-09-30

- **Works behind TLS-inspecting proxies such as Zscaler.** On a Mac the skill now also trusts the
  system keychain, so it works wherever `gh` and `curl` do. Elsewhere, set `MERIDIAN_CA_BUNDLE` to
  your proxy's root certificate.
- **A certificate problem is now reported instead of silently blocking updates,** at most once a day,
  with the fix. Connecting now names it too, rather than asking you to re-enter your address.
- **The skill's description shows correctly on macOS.** Packages are now always built with Unix line
  endings. An older Windows-built package broke the header that the skill list reads.

## 2.28.3 - 2026-09-30

- **No changes to the skill.** The install guide now says to install from the release zip: a
  copy made with `git clone` never updates itself, so it stays on its version until you pull.

## 2.28.2 - 2026-09-30

- **No changes to the skill.** This release fixes the public repository's automated checks.

## 2.28.1 - 2026-09-30

- **No changes to the skill.** This release is how 2.28.0's signed updates reach installs that
  update on their own.

## 2.28.0

- **Updates are now signed, and the skill checks the signature before installing one.** A release
  not signed by a trusted Cyderes key is refused before any of it is opened or run. Check one
  yourself with `ssh-keygen -Y verify`.
- Nothing changes in how updates reach you: they still install on their own, once a session.

## 2.27.4 - 2026-09-25

- **Answers get their data-currency stamp faster.** Checking when Meridian last rebuilt now
  downloads a sixteenth as much and overlaps other work, so a digest or breakdown finishes a
  second or two sooner.
- **"Do we have HR data?" makes one fewer request** when connector details aren't cached.

## 2.27.3 - 2026-09-25

- **"Top" questions and counts are faster on stacks with large records.** A count no longer
  downloads a record, and a top-10 that took about 25 seconds now takes about 9, with the same
  results.
- **The raw API command is safer.** It refuses the connector-runs endpoint, which can carry each
  connector's settings, and paths written to slip past that check, and it asks before starting a
  full data ingestion run.
- **Commands that read a file refuse your saved-credentials folder**, so a report or API request
  can never pick up your saved tokens.
- **An alert that fails to send is sent again next time.** Before, a change that reached nobody
  was treated as delivered.

## 2.27.2 - 2026-09-25

- **Breakdowns now count the records that have no value for the field.** Before, those records
  were in no group and nothing said so, so a breakdown could look complete while part of the
  population was missing. The answer now says how many.

## 2.27.1 - 2026-09-24

- **Percentages from an earlier answer are no longer reused after Meridian rebuilds.** If one part
  of a share was re-run and the other wasn't, the skill now re-runs both or marks the figure as out
  of date, instead of quoting it as current.

## 2.27.0 - 2026-09-24

- **Every answer now says which data it describes**: the time of Meridian's latest rebuild, for
  example "Data as of 2026-09-24 10:12 UTC". If that time can't be read, the answer says so instead
  of implying the data is current.
- **If Meridian rebuilds mid-conversation, the skill tells you** before its next answer, says which
  earlier figures may have changed, and offers to re-run them. It never combines numbers from two
  rebuilds.
- **Figures from the past are labelled "Historical" wherever they appear.** That covers trends,
  alerts, snapshot history, the 30-day averages and a user's change history, so a past value is
  never mistaken for today's.
- **Trends are more accurate on stacks that rebuild several times a day.** Same-day rebuilds are
  separate points, and a snapshot just after midnight no longer draws a false flat line. Older
  history is unchanged.
- **Reports show the same "as of" or "Historical" line under the title.**

## 2.26.1 - 2026-09-24

- **Questions about HR systems now find your HR data.** Ask about Dayforce, BambooHR, ADP, Workday,
  UKG, HiBob or Sage People, or about managers and employees, and the skill checks those
  connectors directly instead of sometimes saying you have no HR data. If an HR connector is set up
  but not delivering, it says so and why.
- A field that appears on your stack after the skill first looked, for example when you enable a
  new connector, is no longer reported as missing.
- An update from a deeply nested folder on Windows now says why it can't install, instead of
  failing with a file-not-found error.

## 2.26.0 - 2026-09-23

- **Teams alerts now arrive.** They were sent in a format the standard Teams Workflows webhook
  accepts and then silently drops, so no alert ever reached the channel. They now arrive as a card.
- **Keep reports and exports out of the skill's folder:** updates replace it and delete anything
  saved there. If you scheduled a report from the old examples, point it at `~/meridian-reports`.
  The skill now warns if one would land there.
- **A raw API call that could change your stack now needs `--allow-write`.** The skill adds it only
  after you confirm that specific change. Queries are unaffected.
- **Update downloads can't be redirected away from GitHub.** Every redirect on the way to a
  release is checked, not only the first address, and a switch to unencrypted `http` is refused.
- **Reports can't be hijacked by a file in the current folder.** To build a PDF, the skill now runs
  only a browser installed as a real program, never a script that happens to sit in the working
  folder.
- **Digest reports escape the values they show**, so text from your stack can no longer inject
  markup into one.
- **The connector summary at the start of each session takes up less of the conversation.** Each
  warning is stated once, and every connector it affects points back to it.

## 2.25.0 - 2026-09-23

- **The skill now tells you what changed when it updates.** The first session on a new version
  lists that release's highlights from this file, and "what's new?" reads the whole of it. A fresh
  install says nothing, because nothing is new to it.
- **This changelog ships with every release.** It is the single source for each release's notes,
  and a release cannot be built without an entry here.

## 2.24.3 - 2026-09-22

- **Self-update now works on Windows when the skill's folder is in use.** Windows refuses to
  replace a folder that any program has open as its working directory, and the assistant's own
  shell often does. Every update on such a machine used to fail silently. The update now swaps
  the folder's contents instead, and puts every file back if anything goes wrong.

## 2.24.2 - 2026-09-22

- **Connector error messages no longer carry connector credentials.** Hosts, service accounts,
  URLs with passwords in them, and bearer tokens quoted inside a connector's error text are
  replaced with `[redacted]` before the message reaches the chat, the cache, or a report.
- **Saving credentials goes through the skill's own writer**, which keeps the file owner-only and
  preserves the key that keeps historical snapshots comparable. Both tokens can be supplied on
  standard input, so they never appear on a command line.
- **Exports can't overwrite the wrong file.** `report --out` must end in `.pdf` or `.html`, and
  `--format csv --out` must end in `.csv`. Both are checked before any work is done.
- **Local caches stay private on shared machines**, and alert delivery refuses unencrypted
  webhooks and unencrypted mail logins, and escapes text that could ping a whole Slack channel.

## 2.24.1 - 2026-09-22

- Documentation-only release. No change to the skill.

## 2.24.0 - 2026-09-22

- **The skill keeps itself up to date.** Once per session it checks for a newer release, cached
  for a day, and installs it. A failed check changes nothing and never claims to be current.
- **The source is published** under the Apache 2.0 licence.
