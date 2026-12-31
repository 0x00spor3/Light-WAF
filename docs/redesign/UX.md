<!-- SPDX-FileCopyrightText: 2026 0x00spor3
     SPDX-License-Identifier: Apache-2.0 -->

# Control-plane UI redesign: UX

Phase 1 of [`BRIEF.md`](BRIEF.md): what an operator does, on which pages, and how we check it works.
No visual design here. Based on commit `7e66685` (v1.0.11).

Tags in square brackets name the problem a choice solves: `[A1]`…`[E5]` are the brief's findings,
`[N1]`…`[N15]` are new ones, listed in section 3.

## 1. Summary

1. **Following an attack is the main path.** Alert → events → source → block, in at most four steps,
   with the filters in the URL.
2. **Overview states facts, not a promise.** "Blocking on 2 of 2 nodes", with the checks behind it. Any
   check we cannot make is shown as unknown and prevents a green headline.
3. **Every event has its own address.** Today a click can open a different request `[N1]`.
4. **Rules go draft → checked by the nodes → diff → publish.** Nobody can publish over a version they
   have not seen.
5. **A block ends an investigation.** IP blocks always expire, unless an admin says otherwise.
6. **Two fixes come before any page**: a text with no rules wipes the managed ruleset on real nodes
   `[N2]`, and request ids repeat `[N1]`.

## 2. Who, how much, what for

Answers from the maintainer (December 2026):

| Question | Answer | What it changes |
|---|---|---|
| Who opens it | A security team / SOC, and people who install the project | Shift handover and permalinks; first-run and empty states are real screens |
| Size | 2-10 nodes, 1k-50k denied requests a day | Server-side counts, ranking and paging; one row per node is still fine |
| Most frequent task | Following an attack | It gets the shortest path |
| What can wait | Nothing | Section 11 is an order, not a cut |
| How an attack ends | Block the IP, hand evidence over, write a targeted rule | Source page, evidence export, draft from an event |
| Where alerts are worked | Depends on the installation | Three simple states here, permanent links for other tools |
| Who validates rules | The nodes, on the draft | No new dependency for the control plane |
| Second approval | Optional, off by default | One extra draft state |
| Who may block an IP | Operator, always with an expiry | No-expiry blocks are admin only |
| Rollout | All nodes together | No per-node versions |
| Core changes | Yes, additive only | Section 9.4 |

## 3. New findings

"Observed" means reproduced on the demo. "Parser" means run through the real
`waf_detection::crs::CrsModule`, the check the node agent uses. "Code" means read.

| # | Finding | Evidence |
|---|---|---|
| N1 | Request ids are a per-process counter starting at 0, so they repeat across nodes and after each restart. Clicking an `edge-1` event opened a different request from `edge-2`. Captures are keyed by the same id alone, so a capture can belong to another request. | Observed (event), Code (capture). `waf-proxy/src/lib.rs` `next_request_id`, `store.rs` `get_decision_event`, migration `0007` |
| N2 | The parser ignores directives it does not know. `this is not a rule` is **accepted** with 0 rules: a real node replaces its managed file and reports a green `applied`. A typo such as `SecRul` silently loses one rule. | Parser, Code. `waf-node-agent/src/lib.rs` `validate_ruleset`, `crs/parse.rs` |
| N3 | The `allow` action is ignored, so an "allow" rule **adds** points (3 when it has no severity). Two rules with the same id are both loaded. | Parser, Code. `crs/parse.rs` `assemble` |
| N4 | After rolling back from a rejected version the nodes stay `rejected v4` for good: the agent returns `Unchanged` without reporting. | Observed, Code. `poll_once` |
| N5 | The agent reports only when something changes, so a converged node and a dead agent look the same. | Code. `poll_once` |
| N6 | Two operators edit version 5; the second publish silently drops the first one's rule. | Observed |
| N7 | "Load into editor" discards typed text without asking and copies the old note into the new version. | Observed. `routes/Rules.tsx` |
| N8 | An event's `rule_id` is only the **last** rule that contributed. `sqli-union-select` counts 47 instead of 91; `sqli-tautology-and` counts 0 instead of 13. Alerts grouped by rule and the compliance "Top rule" table inherit this. | Observed. `ingest.rs`, `store.rs` `top_rules_between` |
| N9 | A configured node that never answered is not listed; a node removed from the configuration stays. | Code. `store.rs` `cluster_status` reads `metric_totals` |
| N10 | `applied` means "file written, reload command returned 0", not "the WAF loaded it". | Code. `poll_once` |
| N11 | A managed rule cannot match a client address: `REMOTE_ADDR` and `@ipMatch` are unsupported. | Parser |
| N12 | Audit entries hide their `details`. A rollback does not say which version it left. A user change names a numeric id. Operators get a 403. | Observed, Code. `rule_api.rs`, `gov_api.rs` |
| N13 | A blocked visitor sees only `Forbidden`, with nothing to quote. Events cannot be searched by path or request id. | Code, Observed |
| N14 | "Block rate" includes rejected requests, and the total includes upstream errors, so the tiles do not add up. | Observed. `routes/Overview.tsx` |
| N15 | The events chart joins points across empty buckets, so quiet periods look active. | Observed. The API returns non-empty buckets only |

## 4. Where I disagree with the brief

1. **B2 is worse than described.** The brief says nodes reject bad text. Only the demo's fake node does;
   a real one accepts it and drops every managed rule `[N2]`. The demo must use the real parser's
   verdicts, or it will keep hiding this.
2. **"Is the WAF protecting us right now" cannot be answered with today's data.** The brief lists the
   missing mode and threshold as a fact to respect. I treat them as a gap to close: without them the
   first goal of phase 1 is not met. Until a node reports them, Overview says "unknown".
3. **Do not parse the threshold from `reason`.** It works today, but ties the UI to an English sentence.
   Add a `threshold` field to the log line and keep parsing only as a fallback for older nodes.
4. **C3 cannot reuse `top_rules_between`.** It ranks by the last rule `[N8]`. Rank by any contributing
   rule.
5. **One landing page, not three.** The brief sends operators to "Alerts or Events". Open alerts sit
   directly under the headline on Overview instead: one screen answers "are we fine" and "what needs me".
   A per-user landing page stays in phase 2.
6. **Scope grows by one feature.** The brief has no way to act on an attacker. The maintainer asked for
   IP blocking, which needs a small core module `[N11]`.
7. **Agreed, and worth repeating:** no "exclude this rule" button for built-in rules until the core
   supports it, and detection-only hits never enter `decision_events`.

## 5. The six tasks today

Walked in Chrome on the demo as `omar` (operator), and as `admin` for the audit log.

### T1. Are we protected right now?

| | |
|---|---|
| Steps | Land on Overview, read four panels, scroll to Cluster status (it starts at 863 px of a 900 px window). |
| Dead ends | Tiles are not links. With `edge-2` stopped for 18 s, both dots stay green `[A2]`. With the control plane stopped, four panels still say LIVE and none shows an error `[A1]`. |
| Missing | Mode, threshold, ruleset version, open alerts, whether the event log still arrives. |

### T2. Why was this legitimate request blocked?

A customer says: "login failed a few minutes ago, my address is 203.0.113.42, the page said Forbidden".

| | |
|---|---|
| Steps | Events → type the IP → Search → scan 83 rows by eye for `/api/v1/login` → open → reveal the capture. |
| Dead ends | No path or request id filter `[N13]`. Back loses the filter: 83 rows become 100 `[C1]`. The IP and rule are plain text `[C2]`. No next step for a false positive `[C7]`. A rate-limited event has no IP, method or path: 67 of 434 events (15 %). |
| Missing | Threshold on the meter `[C5]`, what the rule looks for, whether others hit it on the same path. |

### T3. Who is attacking us, and what are they after?

| | |
|---|---|
| Steps | Alerts → open the alert (34 events) → retype the IP in Events. To rank attackers: set the limit to 1000 and count 434 rows by hand. |
| Dead ends | The alert page links only back `[C2]`. `rule_id=sqli` finds nothing: it must be an exact id. Inventory rows are not links. The alert summary is cut off at 1440 px. |
| Missing | Top sources, rules, paths `[C3]`; one page about one address; any action. |

### T4. Add a rule without losing the others

| | |
|---|---|
| Steps | Rules → notice that the editor is empty → "Load into editor" on the current version → append → publish. |
| Dead ends | Skipping the second step deletes every other rule, with no warning `[B1]`. Nine seconds after publishing, the page still showed version 2; it needed a manual reload `[A3]`. |
| Missing | Diff, rule count, whether the text is valid `[B2]`, whether someone else published meanwhile `[N6]`. |

### T5. Go back after a wrong rule

| | |
|---|---|
| Steps | Rules → find the version → "Roll back to this" → native confirm. |
| Dead ends | The version list does not say which versions ever worked. The confirm does not say what changes. After success the nodes still read `rejected v4` `[N4]`. |
| Missing | What the rollback adds and removes, and proof that it worked `[N10]`. |

### T6. Who changed what?

| | |
|---|---|
| Steps | Sign in as admin → Audit → read `rule.publish 4` → go to Rules → load version 4 into the editor to see it. |
| Dead ends | No filter, no link, no export. Operators see nothing, not even their own rule changes `[N12]`. |
| Missing | The change itself, the version a rollback left, the name of the changed user. |

## 6. How others solve it, and what we take

Only pages I opened are cited; section 13 lists them with the ones that failed.

| Task | Solution seen | What we take |
|---|---|---|
| T1 | AWS separates rules that only count from those that act, behind a [switch](https://docs.aws.amazon.com/waf/latest/developerguide/web-acl-dashboards.html). Fastly drops an agent from its list after [3 days offline](https://www.fastly.com/documentation/guides/next-gen-waf/monitoring/monitoring-the-agent). | Never mix "would block" with "blocked" `[C6]`. We do the opposite of Fastly: a configured node never disappears `[N9]`. |
| T2 | Azure logs each matched rule, then a final entry with the [total score against the threshold](https://learn.microsoft.com/en-us/azure/web-application-firewall/ag/web-application-firewall-troubleshoot), and its tuning guide asks for the [narrowest exclusion](https://learn.microsoft.com/en-us/azure/web-application-firewall/afds/waf-front-door-tuning). CRS says to [never edit a rule](https://coreruleset.org/docs/2-how-crs-works/2-3-false-positives-and-tuning/) to fix a false positive. | A verdict written as a sum: rules, points, total, threshold `[C5]`. For CRS rules the narrow path first; for built-in rules, a report `[C7]`. |
| T3 | Cloudflare puts [Filter and Exclude](https://developers.cloudflare.com/waf/analytics/security-events/) on every top-list entry and log field, keeps filters in a shareable URL, and says when logs are sampled. Fastly opens the request list [already filtered by the flagged IP](https://www.fastly.com/documentation/guides/next-gen-waf/monitoring/monitoring-flagged-sources.md). Azure's workbook ranks [rules by occurrences](https://techcommunity.microsoft.com/blog/azurenetworksecurityblog/introducing-the-application-gateway-waf-triage-workbook/2973341). | The value menu, top lists that filter, the URL as the view, an honest count `[A4, C1, C2, C3]`. |
| T3, acting | Datadog blocks attacking IPs from the signal, [for a duration or permanently](https://docs.datadoghq.com/security/application_security/security_signals/), and has three triage states. CrowdSec decisions expire, and each one [links to the alert](https://docs.crowdsec.net/docs/getting_started/crowdsec_tour) that caused it. | Expiring blocks that keep their reason and alert; open, acknowledged, closed `[C8, N11]`. |
| T4 | Cloudflare builds a rule [from the current filters](https://developers.cloudflare.com/waf/analytics/security-analytics/). AWS advises [count mode first](https://docs.aws.amazon.com/waf/latest/developerguide/web-acl-testing-activities.html). BunkerWeb keeps a [draft that is stored but not applied](https://docs.bunkerweb.io/latest/web-ui/). | "Draft a rule" from an event, and a draft state that nodes check before it is live `[B1, B2]`. |
| T5 | Cloudflare's "Roll back" [assigns the previous version](https://developers.cloudflare.com/version-management/how-to/environments/) to the environment again. Its page describes no diff before promoting. | Keep our pointer move, and add the diff. |
| T6 | Cloudflare's audit log offers a [side-by-side diff](https://developers.cloudflare.com/fundamentals/account/account-security/audit-logs/) of the changed fields per resource. | Each entry opens the change, and each object links to its history `[C9, N12]`. |

## 7. Rules for every page

### 7.1 Four states `[A1, A2, A3]`

| State | When | What the reader sees |
|---|---|---|
| Fresh | Last success within 2 refresh intervals | `Updated 15:04:12`. The word "live" only on panels that the stream refreshes, and only while it is connected. |
| Stale | Data on screen, but the last refresh failed or is overdue | Amber bar on the panel: `Not updated since 15:02:10 (2 min). Retrying in 8 s. [Retry now]`. Data stays, status colours turn grey. Colours that tell chart series apart stay: in grey, allowed and rejected look the same. |
| Failed | No data was ever loaded | Reason in plain words, `Retry`, and what still works. |
| Empty | Loaded, zero rows | Why it is empty and the next step. Never just "No data". |

If every request fails, one bar on top replaces the panel bars: `Control plane unreachable since 15:02.
Your WAF nodes keep working without it.` A session that ended gets a bar in the same place, with a way to
sign in again. A database outage is neither: the control plane answers, and each panel says it failed.

Node states come from the server, which compares its own clock: **answering** (last scrape within 2
intervals), **late** (up to 4), **silent** (more), **never seen**. Each has a word and a shape, not only a
colour.

### 7.2 Every value is a pivot `[C2, D1]`

IP, rule, path, node and decision look the same everywhere. A click filters Events by that value. The
button beside it opens a menu: Filter, Exclude, Copy, and for an IP "Open source" and "Block…" (operators).
Rows contain a real link, so Tab, Enter and "open in new tab" work. Path and header text comes from
attackers: always shown as text, with control characters visible.

### 7.3 The URL is the view `[C1]`

Range, filters, sort, tab and page live in the query string. A relative range (`range=24h`) moves with
time; a fixed one (`from=`, `to=`) does not. "Copy link" always writes the fixed form, so the next shift
sees the same thing. Times are local, with the offset visible and UTC on hover; exports use UTC.

### 7.4 Lists tell the truth `[A4]`

Always `1-50 of 434`. New rows do not move the list: a `12 new events, show` button appears.

### 7.5 Dangerous actions `[B1, B3, B4]`

One in-page dialog replaces `alert`, `confirm` and `prompt`. It states the action, the consequence with
numbers, and names the button after the verb ("Publish version 7", never "OK"). Focus starts on Cancel and
returns to where it was.

### 7.6 Accessibility `[D1-D4]`

Visible labels on every field, a visible focus ring `[D2]`, text contrast of at least 4.5:1 `[D3]`, and an
announcement when a state changes. At 390 px tables become stacked rows, and every task can be completed.

## 8. Pages

### 8.1 Map

| Group | Page | URL | Who |
|---|---|---|---|
| Monitor | Overview | `/` | all |
| | Alerts, alert | `/alerts`, `/alerts/{id}` | all; operators act |
| | Events, event | `/events`, `/events/{id}` | all; captures for operators |
| | Source (new) | `/sources/{ip}` | all; operators block |
| | API Inventory | `/inventory` | all |
| Respond | Rules, draft, version | `/rules`, `/rules/drafts/{id}`, `/rules/versions/{id}` | operator |
| | Blocked IPs (new) | `/blocks` | operator |
| Govern | Users, Tokens, Audit, Compliance | as today | admin |
| You | Account | `/account` | sessions |
| none | Sign in, Not found | any | all |

"Manage" becomes "Respond", because it now holds what you do after an investigation. `/events/req-…`
links keep working: if several events share that id, the page lists them and asks which one `[N1]`.

Numbers in the wireframes are examples. Tags in a title name the problems the whole page solves.

### 8.2 Overview `[A1-A3, A5, C4, N9, N14, N15]`

```
┌ Protection ─────────────────────────────────────────── Updated 15:04:12 ──┐
│ ● Blocking on 2 of 2 nodes                                                │
│   ✓ Nodes       2 of 2 answering         ✓ Mode     blocking, threshold 5 │
│   ✓ Rules       version 6 on 2 of 2      ✓ Event log last event 2 min ago │
├ Open alerts (2) ─────────────────────────────────────────── All alerts → ─┤
│ critical  block-burst-per-ip  203.0.113.77   34 / 20   41 min ago   Open  │
│ warning   rejected-spike      all sources    31 / 25   3 h ago      Open  │
├ Last 24 h ▾ ───────────────────────────────── compared with the day before┤
│ Requests 307k (+2 %)  Blocked 356 (+61 %)  Rejected 78 (−4 %)  Errors 28  │
│ Denied 0.14 %   [bars, one per hour, empty hours drawn as zero]           │
│ Latency p95: edge-1 17 ms, edge-2 21 ms, in this range                    │
├ Top sources ───────────┬ Top rules ───────────────┬ Top paths ────────────┤
│ 203.0.113.42       83  │ sqli-union-select    91  │ /products        104  │
│ no address         67  │ sqli-tautology-or    65  │ /search          104  │
├ Nodes ────────────────────────────────────────────────────────────────────┤
│ edge-1  answering 4 s ago  1.0.11  blocking  rules v6  agent 9 s ago      │
└───────────────────────────────────────────────────────────────────────────┘
```

The headline takes the worst check, in this order: not blocking (red), unknown (grey), attention (amber),
blocking (green). It never says "protected": we know what the nodes do, not what gets past them.

| Check | Attention | Unknown | Not blocking |
|---|---|---|---|
| Nodes | one is late | one is silent or never seen | all are silent |
| Mode | nodes differ in threshold | a node does not report it | any node in detection-only |
| Rules | not converged after 2 polls | agent silent | none: old rules still protect |
| Event log | nodes counted blocked requests that never arrived | no event yet | none |

- **Empty (first run):** a checklist in place of the panels: 1 node configured, 2 node answering, 3 first
  event received, 4 first alert rule. Each step shows its state and links to the documentation.
- **Stale:** the headline becomes `Unknown since 15:02`, with the last known value beside it.
- **Failed:** each panel fails alone; the headline is unknown.

### 8.3 Alerts and alert `[C2, C8, D1]`

```
┌ Alerts   [Open 2] [Acknowledged 1] [Closed] [All]      Rule ▾  Range 7d ▾─┐
│ critical  203.0.113.77      block-burst-per-ip                            │
│           34 in 60 s (limit 20), fired 3 times, last 41 min ago   [Ack]   │
└ Alert rules (2): how to change them → docs ───────────────────────────────┘

┌ Alert 3: 34 blocked requests in 60 s from 203.0.113.77 ─ Open ────────────┐
│ What happened  34 requests, 3 paths, 1 node. Stopped 41 min ago.          │
│ Looking for    /static/…/etc/passwd 12, /.env 11, /wp-login.php 11        │
│ This source    34 denied in 24 h, not blocked                             │
│ Next   [Block source…] [Open source] [Draft a rule…] [Copy evidence]      │
│ State  [Acknowledge] [Close as ▾ attack | false positive | expected]      │
│ Note   ______________________________________________                     │
├ Timeline ─────────────────────────────────────────────────────────────────┤
│ 15:19 fired   15:31 acknowledged by omar                                  │
├ Events 1-34 of 34 ────────────────────────────────── Open in Events → ────┤
└───────────────────────────────────────────────────────────────────────────┘
```

Repeated firings of the same rule and group fold into one row while the alert is open. Closing needs an
outcome; the note is optional. Any operator can reopen. In token mode the actor is `api-token`, and the
page says so.

- **Empty:** `No open alerts. 2 rules are watching.` If alerting is off: how to turn it on.
- **Stale:** the "stopped 41 min ago" line is hidden, because it would be a guess.
- **Failed:** the list and the rule table fail separately. An alert whose events were pruned says so.

### 8.4 Events `[A4, C1-C3, C6, D1, D4, N8, N13]`

```
┌ [Denied 434] [Would block 0]                      Range 24h ▾  [Copy link]┐
│ Filters: IP = 203.0.113.42 ×   Path contains /login ×   [+ Add filter]    │
│ Find by request id: ____________                                          │
├ [bars over time; drag or use the arrow keys to narrow the range] ─────────┤
│ Sources 1        │ Rules 9              │ Paths 11       │ Nodes 2        │
├ 1-50 of 83, newest first ──────────────────────────────── [Export ▾] ─────┤
│ 15:56:00 POST /api/v1/login  203.0.113.42  blocked 6/5  sqli-tautology-or │
└──────────────────────────────────────────────────────────── Older → ──────┘
```

Filters: IP or range, rule or module (`sqli` matches the family), path, method, node, decision, request
id. A rule matches when it contributed at all, not only when it was last. "Would block" is a separate tab
with its own counts and badge, and never feeds alerts, SIEM, inventory or compliance.

- **Empty, no filter:** `No denied requests in the last 24 h`, plus the last event ever received and
  whether nodes report blocks that did not arrive.
- **Empty, filtered:** the active filters with a remove button each, and the count without them.
- **Stale and failed:** as in 7.1. Filters stay editable.

### 8.5 Event `[C2, C5, C7, N1, N3]`

```
┌ Blocked: score 6 reached the threshold of 5 ──────────────────────────────┐
│ 0 ├████████████████┊███┤         sqli-tautology-or (critical)  +6         │
│                    5   6                                       total 6    │
│ POST /api/v1/login   203.0.113.42   edge-1   15:56:00   req-51c9e [Copy]  │
├ Is this usual? ───────────────────────────────────────────────────────────┤
│ This rule on this path: 1 request from 1 source in 7 days                 │
│ This source: 83 denied in 24 h, 9 rules → Open source                     │
├ What next ────────────────────────────────────────────────────────────────┤
│ [It is an attack ▾ block source, draft a rule] [It is a false positive…]  │
├ Captured request ── opening it is recorded in the audit log ── [Reveal] ──┤
└ ← Newer   Older → (within the current filters) ───────────────────────────┘
```

The false-positive dialog marks the event, then offers what really works for that rule:

| Rule | Offered |
|---|---|
| CRS or managed rule | A draft that removes or narrows it |
| Built-in rule | A filled-in report for the project's template, with a reminder to redact. It says that no per-rule exclusion exists yet. |

It never suggests an `allow` rule, which would add points `[N3]`.

- **Empty:** a rejection with no score shows its reason and no meter. A missing capture names the likely
  cause; a capture from another node or time is never shown.
- **Stale:** does not apply, an event never changes. Only "Is this usual?" can be stale.
- **Failed:** unknown id gives `No such event. It may be older than the 30-day retention.`

### 8.6 Source `[C2, C3, N11]`

```
┌ 203.0.113.77 ── not blocked ────────────────────── Range 24h ▾ ───────────┐
│ 34 denied, first 15:18:05, last 15:19:00, 1 alert                         │
│ [Block…]  [Draft a rule…]  [Copy evidence]  [Export ▾]  [Open in Events]  │
│ Note: we see only denied requests. We cannot tell how much legitimate     │
│ traffic comes from this address.                                          │
├ [bars over time] ─────────────────────────────────────────────────────────┤
│ Looking for: path traversal 12, scanner 22   Paths …  Nodes …             │
├ History: alerts, blocks (who, why, until when) ───────────────────────────┤
└───────────────────────────────────────────────────────────────────────────┘
```

"Copy evidence" writes Markdown: address, period, counts, rules, paths, five sample events, links. It never
includes captured content.

- **Empty:** `Nothing denied from this address in this range`, with a button for the full retention.
- **Stale:** the block state shows its age. **Failed:** Block stays available, the counts do not.

### 8.7 Rules `[A3, B1, B2, N2-N7, N10]`

```
┌ Live: version 6 by admin, 2 h ago, 5 rules ── loaded on 1 of 2 nodes ─────┐
│ edge-1  loaded v6, 5 rules, checked 9 s ago                               │
│ edge-2  still on v5: agent silent for 4 min                               │
│ [Edit live version]                                                       │
├ Drafts (1) ───────────────────────────────────────────────────────────────┤
│ Block newattack   omar   based on v6   ✗ refused by edge-2     [Review]   │
├ History ──────────────────────────────────────────────────────────────────┤
│ 15:20 admin published v6 (+1 rule)              [View] [Compare] [Go back]│
│ 15:11 omar went back from v4 to v3                                        │
└───────────────────────────────────────────────────────────────────────────┘

┌ Draft "Block newattack" ─ based on v6 ─ saved 15:24:10 ───────────────────┐
│ [ editor, always starting from the live version ]                         │
├ Node check ───────────────────────────────────────────────────────────────┤
│ ✓ edge-1 (1.0.11): 6 rules load                                           │
│ ✗ edge-2 (older version): line 9, operator not supported there            │
├ Changes against live ─────────────────────────────────────────────────────┤
│ + 9004 newattack        1 added, 0 changed, 0 removed                     │
├───────────────────────────────────────────────────────────────────────────┤
│ Note (required) ____________________   [Publish…] off: edge-2 refuses it  │
└───────────────────────────────────────────────────────────────────────────┘
```

- The editor always opens from the live version. There is no empty editor once a version exists.
- Every online node must accept the text before Publish is enabled. A silent node is a warning, not a veto.
- If no node can check (all silent, or agents too old), publishing needs a typed reason, which goes to the
  audit log.
- Removing rules is stated in the dialog: `This removes 39 of 40 rules`. Zero rules needs typing
  `remove all rules`, which adds the `# allow-empty-ruleset` line the nodes ask for.
- If someone published meanwhile: `Version 7 went live while you were editing`, with both changes side by
  side. Nothing is overwritten `[N6]`.
- Going back uses the same dialog and diff. Versions that no node ever loaded are marked.
- With approval turned on, "Publish" becomes "Ask for approval", and a different operator publishes.
- "Loaded" means the WAF itself reports that ruleset `[N10]`. Older nodes show `file written, load not
  confirmed`.

States: **empty**, `No managed rules yet. Built-in protection is active and does not depend on this page`,
with a commented example to insert. **Stale**, node rows turn grey and Publish is disabled. **Failed**, the
draft text is kept in the browser and offered again.

### 8.8 Blocked IPs `[N11]`

```
┌ Blocked now 3 ── active on 2 of 2 nodes ───────────────── [Block an IP…] ─┐
│ 203.0.113.77  53 min left  omar: alert 3   212 stopped   [Extend][Unblock]│
├ Ended ────────────────────────────────────────────────────────────────────┤
│ 198.51.100.23  expired 02:10  vera: scanner                               │
└───────────────────────────────────────────────────────────────────────────┘

┌ Block 203.0.113.77 ───────────────────────────────────────────────────────┐
│ For   (15 min) (•1 hour) (24 hours) (7 days) ( ) no expiry, admin only    │
│ Why   alert 3, path traversal______________                               │
│ In 24 h: 34 denied requests. Legitimate traffic from it: unknown.         │
│                                     [Cancel]  [Block for 1 hour]          │
└───────────────────────────────────────────────────────────────────────────┘
```

A block starts within one agent poll (15 s by default). The page shows "active on 1 of 2 nodes" until all
confirm. Nodes expire entries by themselves, so a lost control plane never leaves a block in place. Nodes
refuse their own trusted proxies, and the page shows which node refused and why. IPv6 suggests the /64.

- **Empty:** what blocking does, and which node setting it needs.
- **Stale:** time left is counted from the expiry, so it stays right; node confirmation turns grey.
- **Failed:** `Your block was not saved`, with the form intact.

### 8.9 API Inventory `[A6, C9]`

As today, with its own title, value menus, a Hits link to filtered Events, and a line on top:
`5 undeclared endpoints are being hit`.

- **Empty:** says it lists denied requests only. Without a spec: how to configure one.
- **Stale and failed:** as in 7.1.

### 8.10 Govern and account `[B3, B4, C9, D4, N12]`

```
┌ Audit   Actor ▾  Action ▾  Object ▾  Range 7d ▾    [Verify chain] [Export]┐
│ 15:20 admin   published version 6 (+1 rule)                    [Diff]     │
│ 15:12 admin   changed omar: operator → admin                   [User]     │
│ 15:11 omar    went back from version 4 to version 3            [Diff]     │
│ 15:02 omar    opened the captured request of an event          [Event]    │
└ raw record ▸ action, target, details, hash, signature ────────────────────┘

┌ Users   [Add user…] ───────────────┐ ┌ Service tokens   [Create token…] ──┐
│ omar  operator  local  active  [⋯] │ │ log-shipper  operator  active  [⋯] │
└ ⋯ change role, reset, disable ─────┘ └ ⋯ revoke ───────────────────────────┘
```

| Page | Change | Empty | Stale | Failed |
|---|---|---|---|---|
| Audit | Sentences instead of codes, filters, links, export. The raw record stays one click away. | `No entries match`, filters listed | bar; Verify still runs | Verify failure and load failure are different messages |
| Users | Role change asks first and names both roles. Reset uses a hidden field with "show". The last admin cannot be demoted. | Not possible: you are listed | actions disabled | list fails, "Add user" stays |
| Tokens | Dialog on create and revoke; the token is shown once | why a shipper and an agent need one | actions disabled | as Users |
| Compliance | "Top rules" says it counts the deciding rule. SIEM export lag is shown here. | `No evidence in this period` | not applicable, a report is a snapshot | which section failed |
| Account | Labels, session list with "this device" | one session | bar | per panel |

Operators do not get the audit log. They get the rule history on the Rules page, which answers T6 for
their own work without widening a permission.

### 8.11 Sign in and Not found `[A6, D4]`

```
┌ Light WAF ───────────────┐      ┌ Page not found ─────────────────────────┐
│ Username ____            │      │ /no-such-page does not exist.           │
│ Password ____   [Sign in]│      │ [Overview] [Events] [Alerts]            │
└──────────────────────────┘      └─────────────────────────────────────────┘
```

Signing in returns to the requested URL, so a link in an alert works. **Failed:** a wrong password, a
throttled account and an unreachable server are three different messages. **Empty** and **stale** do not
apply. A session that expires keeps unsent text and returns to the same view.

## 9. Main paths and API

### 9.1 Paths

| Path | Steps | Target |
|---|---|---|
| **P1. Follow an attack** (main) | Overview → alert → Block source → confirm | 4 actions, no typing |
| **P2. Same, without an alert** | Overview → menu of a top source → Block… → confirm | 3 actions |
| **P3. Explain a block** | Events → paste the request id | 1 action. Without an id: IP and path filters, 2 actions |
| **P4. Add a rule** | Rules → Edit live → type → Review → Publish | Other rules cannot be lost by accident |
| **P5. Go back** | Rules → Go back → confirm | 2 actions, then "loaded on 2 of 2" |
| **P6. Who changed it** | Rules history, or Audit → Diff | 2 actions |
| **P7. Hand over a shift** | Alerts → Acknowledged → Copy link | The next person sees the same view |

### 9.2 Control plane: read

All additive; existing routes keep their shape. Lists return `{items, total, next_cursor, as_of}`.

| Method and path | Purpose | Solves |
|---|---|---|
| `GET /api/posture` | Headline and checks, computed on the server | A1, A2 |
| `GET /api/nodes` | Every configured node: scrape state and age, version, mode, threshold, ruleset, agent, last event | A2, N5, N9 |
| `GET /api/metrics/window?from=&to=` | Volumes and latency in a range and in the previous one, reset-aware | A5, C4, N14 |
| `GET /api/events/search` | All filters, cursor, total; `dataset=denied\|would_block` | A4, C1, C6, N13 |
| `GET /api/events/summary` | Series with zero buckets and top lists, rules counted by contribution | C3, N8, N15 |
| `GET /api/events/rows/{id}` and `/capture`, **done** | One event by its own id. A capture matches request id, method, path and time, and the node when it has one (nodes do not send it), or is absent: also when it fits two events | N1 |
| `GET /api/events?request_id=`, **done** | Every event with that id, for old links | N1 |
| `GET /api/events/export?format=csv\|ndjson` | At most 10 000 rows, says when cut, audited. CSV cells that start a formula are escaped | A4 |
| `GET /api/sources/{ip}` | Counts, rules, paths, alerts, blocks for one address | C3 |
| `GET /api/audit/search` and `/export` | Filters, cursor, resolved names (admin) | N12 |

### 9.3 Control plane: write

| Method and path | Purpose | Permission |
|---|---|---|
| `PATCH /api/alerts/{id}` | Acknowledge, close with an outcome, reopen, note | `ManageAlerts` |
| `POST /api/rules/drafts`, `GET/PUT/DELETE …/{id}` | Save a draft with its `base_version` | `ManageRules` |
| `POST /api/rules/drafts/{id}/publish` | Needs `expected_current`; 409 if it moved | `ManageRules` |
| `POST /api/rules/drafts/{id}/approve` | Only when approval is on; never the author | `ManageRules` |
| `GET /api/rules/activations` | Every change of the live version: who, when, from, to | `ManageRules` |
| `GET/POST /api/ip-blocks`, `PATCH/DELETE …/{id}` | Expiring blocks | new `ManageBlocks`, operator |
| `GET /api/rules/drafts/pending`, `POST …/{id}/checks` | The agent fetches a draft and returns the result per line | agent token |
| `GET /api/ip-blocks/active` | The list the agent writes | agent token |

`POST /api/rules/versions` and `/rollback` keep working and gain an optional `expected_current`. Drafts,
activations, alert states, blocks and would-block events each get a new table. New settings, all off by
default: `[controlplane.rules] require_approval` (refused at load without governance) and
`[controlplane.ip_blocks] enabled, max_duration`.

### 9.4 Nodes

| Where | Addition | Solves |
|---|---|---|
| Agent, **done** | Reject unknown directives, duplicate ids, `allow`, unknown severities, a `chain` with nothing after it, and zero rules unless the text has the line `# allow-empty-ruleset`. Warn on known directives that have no effect here (`SecMarker`, `SecRuleUpdate*`) | B2, N2, N3 |
| Agent, **done** | Report on every poll, with its interval | N4, N5 |
| Core, **done** | Unique request id: a random prefix per process, then the counter | N1 |
| Capture, **done** | A captured request says when it arrived, on the node's clock | N1 |
| Ingest, **done** | The two log lines of a request are joined by node and id, not by id alone | N1 |
| Core | Optional `x-request-id` and a reference line in the refusal, off by default | N13 |
| Core | Metrics for mode, threshold, loaded managed rules, ruleset hash, last reload result | A3, N10 |
| Core | `client_ip`, `method`, `path`, `threshold` on every denied log line | C5, backlog 1 |
| Core | A `request would be blocked` line, once per request, in detection-only | C6 |
| Core, **done** | The parser lists what it accepts but does not do | N2 |
| Core | `ip_block` module: reads a file, honours expiry and mode, refuses trusted proxies. Off by default | N11 |

`BOUNDARY.md` placement to confirm: IP blocking and draft checks are SPLIT (enforcement and parser in the
core, distribution in the control plane); the rest is CORE or COMPONENT as listed. The control plane still
does not link `waf-core`.

## 10. Acceptance criteria

`E` is a Playwright test, `R` a Rust test, `P` a Postgres-backed Rust test. Each must fail on today's code.

**Truth**

1. `E` Control plane stopped: within 2 refresh intervals no panel says "live", and one bar shows the time of
   the last success. `[A1]`
2. `E` One node stopped: within 5 scrape intervals it reads "silent" and the headline is not green. `[A2]`
3. `P` A configured node that never answered is returned as "never seen". `[N9]`
4. `E` A node in detection-only makes the headline "Not blocking". A node without a mode makes it "Unknown".
5. `P` Blocked requests counted by a node but not received raise the event-log check.
6. `E` Segment widths equal the shares within 1 px, and tiles add up to the total. `[A5, N14]`
7. `E` Every route has its own title, and an unknown URL shows "Page not found". `[A6]`

**Investigation**

8. `P` Two events with the same request id on two nodes: each row opens its own event and its own capture.
   `[N1]`
9. `R` Two processes started together never produce the same request id in 100 000 requests. `[N1]`
10. `E` Filter, open an event, press Back: same rows, same URL. Pasted in a new session, the link shows the
    same rows. `[C1]`
11. `E` With 434 events the list says `1-50 of 434`, and paging reaches the last one without repeats. `[A4]`
12. `P` On the demo data, top rules return `sqli-union-select` = 91. `[N8]`
13. `E` From an alert to a confirmed block of its source: at most 4 clicks and no typing. `[C2, N11]`
14. `E` The meter shows the threshold, and its position matches the value the node sent. `[C5]`
15. `P` Would-block events change no count in alerts, SIEM, inventory or compliance. `[C6]`
16. `P` A rate-limited event has a client IP, method and path.
17. `E` "It is a false positive" on a built-in rule yields a report with all required template fields. `[C7]`
18. `P` Acknowledge, close and reopen are audited; a viewer gets 403. `[C8]`
19. `R` A path starting with `=` is escaped in the CSV export.

**Rules and blocks**

20. `R` The agent rejects `this is not a rule`, `SecRul …`, a duplicate id and an `allow` rule, each with a
    line number, and leaves the managed file unchanged. `[B2, N2, N3]`
21. `E` The editor opens with the live version. Replacing 40 rules with 1 shows `removes 39 of 40` before
    publishing. `[B1]`
22. `E` Publish stays disabled until every online node has accepted the draft. `[B2]`
23. `P` Two drafts from the same version: the second publish gets 409, and the first rule is still live. `[N6]`
24. `E` After publishing, node rows update without a reload; "loaded" appears only when the node's metrics
    report that ruleset. `[A3, N10]`
25. `R` After going back from a rejected version, the next agent poll reports the live version. `[N4]`
26. `P` With approval on, the author cannot publish their own draft. In token mode the setting stops the
    start with a clear message.
27. `R` A block ends at its expiry with the control plane stopped, and an address in `trusted_proxies` is
    refused. `[N11]`
28. `P` An operator cannot create a block without an expiry; an admin can.

**Governance and accessibility**

29. `E` A role change needs a confirmation that names both roles. No page uses `alert`, `confirm` or
    `prompt`. `[B3, B4]`
30. `P` A rollback entry records both versions, and a user change records the username. `[N12]`
31. `E` P1, P3, P4 and P5 can be completed with the keyboard only, with visible focus at every step. `[D1, D2]`
32. `E` Every field has a label, and text contrast is at least 4.5:1 on all surfaces. `[D3, D4]`
33. `E` Every page in 8.1 is captured in four states (data, empty, stale, failed) at 1440 and 390 px, with
    no horizontal page scroll.
34. `P` With 1.5 million denied events (30 days at 50k), Events and its summary over 24 h answer in under
    500 ms on the CI database.

## 11. Order of work

Nothing is cut. This order puts safety first and keeps each step usable alone. One row is one pull request,
in this order. A pull request marks its own row `Done`.

| PR | What | Criteria | Base | State |
|---|---|---|---|---|
| 1 | Agent strictness and reporting, with the parser addition it needs | 20, 25 | `main` | Done |
| 2 | Request identity: unique ids in the core; events and captures opened by their own row `[N1]` | 8, 9 | `main` | Done |
| 3a | Honest states: the refresh hook, one shared stream `[E5]`, security headers `[E4]`. Rules too: `agent silent` still needs a reload | 1 | `redesign/main` | Done |
| 3b | Titles, Not found, dialogs, focus, labels, contrast | 7, 29, 31 (pages that exist), 32 | `redesign/main` | |
| 4a | Events data: missing fields on denied log lines, optional `x-request-id` `[N13]`, search and summary API | 12, 16, 34 | `redesign/main` | |
| 4b | Events and event pages | 10, 11, 14 | `redesign/main` | |
| 4c | Source page, false-positive dialog, export | 17, 19 | `redesign/main` | |
| 5 | Alert states, and P1 up to the source page | 18 | `redesign/main` | |
| 6a | Core metrics: mode, threshold, loaded rules, ruleset hash, last reload `[N10]` | tests of its own | `redesign/main` | |
| 6b | Posture, nodes and metrics-window API; a detection-only node in the demo | 3, 5 | `redesign/main` | |
| 6c | Overview | 2, 4, 6 | `redesign/main` | |
| 7a | Drafts, node checks, activations, approval: control plane and agent | 23, 26 | `redesign/main` | |
| 7b | Rules pages: editor, diff, history | 21, 22, 24 | `redesign/main` | |
| 8a | IP blocking: the core module | 27 | `redesign/main` | |
| 8b | IP blocking: control plane, agent, Blocked IPs page | 13, 28 | `redesign/main` | |
| 9a | Would-block events | 15 | `redesign/main` | |
| 9b | Audit and the remaining pages; keyboard and four-state checks on every page | 30, 31, 33 | `redesign/main` | |

- Fixes to what is already released (1 and 2) go straight to `main`, so that they do not wait for the redesign.
- When the last pull request of a step is merged, `redesign/main` goes to `main`. Before starting the next
  one, `main` is merged back into `redesign/main`, never rebased.
- A page shows only what works: a button that needs a later step (Block source, Draft a rule) comes with
  that step.

The demo's nodes run the real agent, so they give the real parser's answers.

Left to phase 2, because they block configuration and not the tasks above: `[E1]`, `[E2]`, `[E3]`.
`[E4]` comes early, in 3a, because these pages display text written by attackers.

## 12. Not decided

- **How often a real SOC gets false positives here.** I assumed rarely, which is why the false-positive path
  is a dialog and not a page.
- **How installers fail on the first run.** The checklist is my guess at the four usual gaps. Watch one
  person install it before building the screen.
- **Phones.** I assumed on-call use: every task works at 390 px, but the layout is designed for a desk.
- **Threshold for "event log behind".** It needs real traffic to choose a tolerance that does not cry wolf.
- **Fixing the compliance "Top rules" count.** It would change signed evidence between versions, so I only
  relabel it here.

## 13. Sources

Opened in December 2026 and used above:

- Cloudflare: [Security Events](https://developers.cloudflare.com/waf/analytics/security-events/),
  [Security Analytics](https://developers.cloudflare.com/waf/analytics/security-analytics/),
  [environments](https://developers.cloudflare.com/version-management/how-to/environments/),
  [audit logs](https://developers.cloudflare.com/fundamentals/account/account-security/audit-logs/)
- AWS WAF: [dashboards](https://docs.aws.amazon.com/waf/latest/developerguide/web-acl-dashboards.html),
  [testing and tuning](https://docs.aws.amazon.com/waf/latest/developerguide/web-acl-testing-activities.html)
- Azure WAF: [troubleshooting](https://learn.microsoft.com/en-us/azure/web-application-firewall/ag/web-application-firewall-troubleshoot),
  [tuning](https://learn.microsoft.com/en-us/azure/web-application-firewall/afds/waf-front-door-tuning),
  [triage workbook](https://techcommunity.microsoft.com/blog/azurenetworksecurityblog/introducing-the-application-gateway-waf-triage-workbook/2973341)
- Fastly: [flagged sources](https://www.fastly.com/documentation/guides/next-gen-waf/monitoring/monitoring-flagged-sources.md),
  [agents](https://www.fastly.com/documentation/guides/next-gen-waf/monitoring/monitoring-the-agent)
- Datadog: [security signals](https://docs.datadoghq.com/security/application_security/security_signals/)
- Open source: [BunkerWeb web UI](https://docs.bunkerweb.io/latest/web-ui/),
  [CrowdSec tour](https://docs.crowdsec.net/docs/getting_started/crowdsec_tour),
  [OWASP CRS tuning](https://coreruleset.org/docs/2-how-crs-works/2-3-false-positives-and-tuning/)

Tried without a usable result: the AWS security analytics blog post (body not served), Fastly service
versions (404), the SafeLine documentation (404; its README has no steps for these tasks). I read
documentation, not the products themselves: how these screens behave in use is not verified.
