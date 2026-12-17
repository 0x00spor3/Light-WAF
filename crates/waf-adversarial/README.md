<!--
SPDX-FileCopyrightText: 2026 0x00spor3
SPDX-License-Identifier: Apache-2.0
-->

# waf-adversarial

Offline adversarial payload search over the corpus harness: it mutates seed payloads (SQLi, XSS) with
grammar-aware mutators, runs them through the real pipeline at PL1–3, shrinks every bypass and
fingerprints it. Offline tooling: `publish = false`, never linked by the datapath
(`BOUNDARY.md` §1.7).

```sh
cargo run -p waf-adversarial -- --module xss --pl all --seed 1 --budget 2000 --out out/   # a search run
cargo run -p waf-adversarial -- --replay out/findings.jsonl                              # re-execute one finding
cargo run -p waf-adversarial -- --gate                                                   # the PR gate, every module
cargo run -p waf-adversarial -- --help
```

## The PR gate, for whoever changes detection

`cargo test -p waf-adversarial` (and so `cargo test --workspace`) runs the **PR gate** of every
gated module (`tests/pr_gate.rs`): SQLi (`baseline/gate.toml` → `baseline/sqli.json`) and XSS
(`baseline/gate-xss.toml` → `baseline/xss.json`). Each gate runs a fixed, small search
(fixed seed list, budget, PLs, master seed) and fails when:

- a bypass the search reaches has a fingerprint its baseline does not hold;
- an evaluation exposes `PREFILTER_UNSOUND` (the fast path disagrees with the full path), or a
  search panics;
- a gate seed is not searched at a PL (the unmutated seed already passes, or the transport guard
  excludes it): a seed that guards a covered family must stay blocked;
- the baseline was generated with another skeleton version of the module's grammar, or other
  gate parameters: it then says *"baseline must be regenerated"* and compares nothing.

A **fingerprint** is a hash of (skeleton version, class, module, channel type, PL, skeleton):
the skeleton is the minimized payload reduced to token classes, so the same technique with other
literals is the same fingerprint.

### What the gate is — and is not

**It is a regression alarm, not a measure of coverage.**

- It sees only the bypasses its own small search reaches, on its own seeds, with ONE master seed
  (`master_seed = 1`).
- Each baseline is the union of seven master seeds (`baseline_master_seeds = [1..7]`). The gate
  therefore judges only the entries whose `found_by` contains its master seed. When one of those
  is no longer reached, the gate lists it as *"no longer observed"*; that is a fix or a change of
  trajectory, never a failure. The entries only other master seeds found are counted as *"not
  checkable by this gate"*.
- A green gate does not mean "no bypass": the full picture is the search run's `report.md`
  (every seed, every assumption, setups and interactions the gate leaves out).
- An empty baseline is a valid state (the SQLi one is empty since M2 family 7, the XSS one since
  M2 XSS-APPTAG): the gate still
  fails on any new fingerprint and on a gate seed it cannot search. The tests of the gate's own
  mechanics (`tests/pr_gate.rs`: replay of a new finding, triage, hand edits, union of master
  seeds…) need findings, so they run on a **fixture gate**: the committed gate configuration on
  an ablated rule table that reopens a closed family (`tests/fixtures/ablated_rules.rs`), with a
  baseline built in memory. When a fix closes the gap a fixture relies on, the fixture keeps it
  open; do not make those tests depend on a gap of the real WAF.
- The XSS gate judges only the browser target with no assumption (`assumptions = ["none"]`),
  setup `complete` or `app-tag`; interaction is recorded, not filtered. Setup `missing`,
  `legacy-browser`, `app-strips-markup` and `app-decodes-*` stay in the report.
- The `app-tag` entries the XSS baseline held until M2 XSS-APPTAG (21, all closed by it) were two
  shapes: an attribute breakout with no tag of its own (a closing quote, then an out-of-list
  handler with a live body, also behind filler attributes) and a `javascript:` value with
  whitespace and a parenthesised callee after the colon. Both are blocked now. What the search
  cannot see: a breakout from an **unquoted** attribute (only whitespace before the handler) and
  a value reflected in **attribute-name** position (`<div {p}>`). They have no entry because no
  seed has those contexts (`attr-unq`, or a name position, which `LexContext` lacks), not
  because the WAF blocks them; they are documented residuals (`ARCHITECTURE.md` §8, rule tuning
  of `xss-event-handler`). A seed in such a context would reopen them in the report. The same
  section documented one false positive in the fallback text of malformed multipart, where
  U+FFFD also marked a framing line break; FIX-CANON gave the framing its own marker and it is
  gone.

### After a detection fix

1. Run `cargo run -p waf-adversarial -- --gate`. A fix usually makes some entries *no longer
   observed*. It may also make the fixed search reach a **pre-existing** bypass it did not reach
   before (a new fingerprint). Replay it on the base branch before concluding that your change
   introduced it (the failure message gives the `--replay` command and file).
2. Regenerate the baselines: `cargo run -p waf-adversarial -- --gate --update-baseline`. Add
   `--module sqli` or `--module xss` to regenerate only that one. Triage of surviving
   fingerprints is kept. Removed and added entries are printed (`- <fingerprint> PL<n> <channel>
   <skeleton> <payload>`).
3. **Copy the removed entries into the PR description.** They are the evidence that the fix closes
   what it claims: each one is a bypass the gate's search reached before and no longer reaches.
   An entry the fix should have removed but did not is worth a corpus case.
4. Commit the regenerated `baseline/*.json`. The diff is one line per entry, so a reviewer sees
   exactly what changed.

Every detection change also needs a corpus case (`crates/waf-corpus`, see `CLAUDE.md`). The gate
does not replace it.

### Triage by hand

`triage` is the only field of a baseline entry a human may edit; every other field is covered by
a fingerprint the loader checks. Add it at the end of the entry's line:

```json
{"fingerprint":"…","module":"xss", … ,"payload":"…", "triage": {"status": "open"}}
{"fingerprint":"…","module":"xss", … ,"payload":"…", "triage": {"status": "accepted", "reason": "app-tag only: the application never renders a tag here, see #123"}}
```

- `status` is `open` (known, not triaged yet, or being fixed) or `accepted` (an accepted limit).
  An `accepted` triage **needs a non-empty `reason`**.
- Key order and spacing are free; `--update-baseline` rewrites the entry in canonical form and
  **keeps the triage** while the fingerprint survives. When it disappears, the update lists it
  with its triage, so you see what you are dropping.
- If you get it wrong, the gate refuses to load the file, with a message that names the entry. This
  happens with an unknown `status`, an `accepted` without a `reason`, or a misspelled key. It also
  happens if you edit any other field (payload, skeleton, `found_by`…) or add or remove an entry
  by hand, because the entries' fingerprint no longer matches: regenerate with `--update-baseline`
  instead. Editing the `params` breaks the parameters' fingerprint in the same way.

### After a change to the mutators or a lexer

**Every change to a mutator (`src/mutator/`) or to a lexer (`src/sql_lex.rs`, `src/html_lex.rs`)
requires regenerating the baselines of the modules it affects, even if the WAF does not change.**

- A mutator change (a form, a point, the order in `sqli_mutators()` / `xss_mutators()`) changes
  the search's trajectories: the fixed gate search can reach other bypasses, or stop reaching
  some.
- The gate's recorded parameters hold a fingerprint of the module's mutator registry
  (`mutator_registry`: every mutator's id and declared forms, `Mutator::forms`, in
  `sqli_mutators()` / `xss_mutators()` order). Adding, removing, reordering or renaming a
  mutator, or adding a form, therefore makes the gate say *"baseline must be regenerated
  (gate parameters changed: mutator_registry: …)"* on its own, even with no lexer change. A
  change inside a form (what it writes, where it applies) does not change the fingerprint:
  regenerate by hand then. Every form a mutator can emit must be declared in `forms()`
  (`tests/mutators*.rs`, `declared_forms_cover_every_point`).
- A lexer change also changes skeletons, so fingerprints. Increment that grammar's skeleton
  version (`SKELETON_VERSION` in `src/skeleton.rs` for SQL, `XSS_SKELETON_VERSION` in
  `src/html_target.rs` for HTML) and leave the other one alone: the gate then refuses the old
  baseline (*"baseline must be regenerated"*) instead of comparing fingerprints that no longer
  mean the same thing.
- Regenerate only the affected module (`--gate --update-baseline --module <m>`) and check the
  other module's baseline and reference run are byte-identical. In the PR, report the
  reference run's diff by cause (the change itself vs a change of trajectory).

### Changing the gate itself

The seed list, budget, PLs, master seeds and the judged dimensions live in the module's gate file
(`baseline/gate.toml`, `baseline/gate-xss.toml`), with the reason each seed was chosen. Changing
anything there, a gate seed's definition (in `seeds/*.toml` or in the corpus), the module's
mutator registry or the search defaults changes the recorded parameters. Only that module's gate then asks to regenerate its
baseline (`--update-baseline --module <m>`). A gate seed id that no longer exists is an error,
never a skipped seed.
