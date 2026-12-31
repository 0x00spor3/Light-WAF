<!-- SPDX-FileCopyrightText: 2026 0x00spor3
     SPDX-License-Identifier: Apache-2.0 -->

# 5. Rule management

Governed rule management lets you change the WAF's rules from the dashboard — with versioning,
rollback, an audit trail, and per-node convergence — **without touching the WAF's code path**. The
control plane versions one managed SecRule `.conf`; a small agent on each node pulls it and triggers a
reload. Nothing about this is on the request path.

## The model

- The control plane owns **one managed ruleset file** per deployment.
- Every publish creates a new **immutable version** (id, author, note, timestamp). Versions are never
  edited or deleted.
- A single **current pointer** marks the live version. **Rollback** re-points it to an existing
  version — it does not create a new one.
- Each node reports its **applied version** and last outcome, so you can watch the cluster converge.

Publishing and rolling back require the `ManageRules` permission (operator or admin) and are recorded
in the [audit log](06-governance.md#the-audit-log). The agent-facing endpoints require only read
access.

## What the agent checks

The agent checks a new version with the same parser the WAF uses, *before* writing the file. A version
that would not do what it says is refused: the node reports `rejected` with the line numbers, and the
WAF keeps the rules it has.

The agent is the only check. On reload the WAF validates its own configuration, not the rules: it loads
the ones it understands and leaves out the rest. So a file you edit by hand gets no such protection.

**Refused:**

| In the text | Why |
|---|---|
| A rule outside the supported subset: bad regex, no `id`, unsupported operator, variable, transform or action | the WAF would leave the rule out |
| An unknown directive: a typo such as `SecRul`, or `Include`, `SecRuleEngine`, `SecRuleRemoveByTag`… | the WAF would ignore the line |
| The same `id` on two rules | both would count, and events could not tell them apart |
| `allow` | it does not let a request through here: a match **adds** to its score |
| An unknown `severity`, such as `CRITCAL` | the rule would count as `WARNING` |
| `chain` with no `SecRule` after it | the rule would match without its last condition |
| No rules at all | every managed rule would be removed |

To remove every managed rule on purpose, publish a version with this line:

```
# allow-empty-ruleset
```

**Accepted with a warning**, which the node reports next to `applied`: `SecAction`, `SecMarker`,
`SecComponentSignature` and `SecRuleUpdate…`, which do nothing here, and a `SecRuleRemoveById` whose id
is not in this ruleset. It cannot turn off a built-in rule.

## Set up the agent

One `waf-node-agent` runs on each WAF node. The critical detail: its `managed_file` **must be the same
path** the WAF loads via `[modules.crs].files`. The agent overwrites that file atomically and runs
`reload_command` to signal the WAF (SIGHUP).

```toml
# node-agent.toml
[agent]
control_plane_url = "http://127.0.0.1:9600"
node_name         = "edge-1"                  # this node's identity in the convergence view
managed_file      = "/etc/waf/managed.conf"   # == the WAF's [modules.crs].files entry
reload_command    = "kill -HUP $(cat /run/waf.pid)"   # e.g. "systemctl reload waf"
poll_interval_seconds = 15
```

```sh
WAF_AGENT_TOKEN=<control-plane service token> waf-node-agent node-agent.toml
```

The token is any control-plane service token (rules are not secret — the agent needs read access to
pull the current version and to report status). Create one under [Tokens](06-governance.md#service-tokens).

## Publish a version

From the dashboard **Rules** view (operator or admin):

1. Paste the SecRule content into the editor and add a change note.
2. **Publish & make current** — the new version becomes the current pointer.
3. Watch **Node convergence**: each node picks up the change on its next poll, validates it, writes the
   file, reloads, and reports `applied` (or `rejected` with a reason if the ruleset was invalid).
   The page refreshes every 10 seconds.

Equivalently via the API:

```sh
# publish
curl -X POST "$CP/api/rules/versions" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"content":"SecRule ARGS \"@rx (?i)attack\" \"id:9001,phase:2,block\"","note":"block probe"}'

# see per-node convergence
curl "$CP/api/rules/nodes" -H "Authorization: Bearer $TOKEN"
```

## Roll back

In **Rules**, find an earlier version and choose **Roll back to this**. The current pointer moves to
that version; nodes converge to it on their next poll. Rollback is audited like a publish.

```sh
curl -X POST "$CP/api/rules/rollback" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"version": 13}'
```

## Convergence outcomes

| Status | Meaning |
|---|---|
| `applied` | the node validated the current version, wrote it and ran the reload command; the detail lists any warnings |
| `rejected` | the node found the version invalid; it kept the previous file (WAF unaffected) |
| `error` | the node hit an operational error (e.g. couldn't write the file or run the reload command); it tries again at every poll |
| `waiting` | the agent is connected, and no version has been published yet |
| `agent silent` | four reports in a row are missing: the agent or its node is down, or cannot reach the control plane. The detail shows the last status |

A healthy cluster shows every node `applied` at the current version. A `rejected` on one node with the
others `applied` usually means different agent versions — check the detail message.

An agent reports on every poll, so **Reported** is never older than a few polls while it runs. Agents
older than 1.0.12 report only when something changes: the dashboard cannot tell when they stop.

## Upgrading agents to 1.0.12

Older agents accepted some of the text that is now refused. An upgraded agent checks the live version
again when it starts. If it refuses it, the node keeps the managed file it has on disk. **On Kubernetes
a new pod starts with an empty file, so it would run without managed rules.**

So check first. Run one new agent next to the old ones, with its own `node_name`, a throwaway
`managed_file` and `reload_command = "true"`. It touches no WAF, and **Node convergence** shows
`applied` or `rejected` with the lines to fix. Publish a fixed version, then upgrade. The test node stays
in the list, as `agent silent`.

Next: [Governance & access control](06-governance.md).
