// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

import { useState } from "react";
import { Link, useParams } from "react-router";
import { api, type AlertDetail as AlertDetailDto } from "../api";
import { useApi, type AsyncState } from "../hooks/useApi";
import { EventTable } from "../components/EventTable";
import { Empty, ErrorState, Loading, Panel, SeverityBadge } from "../components/ui";
import { fmtTime } from "../theme";
import { matchSummary } from "./Alerts";

const PAGE = 50;

export function AlertDetail() {
  const { id = "" } = useParams();
  const alertId = Number(id);
  // The alert does not change, but whether it is still above its threshold does.
  const query = useApi((cancel) => api.alert(alertId, cancel), [alertId], { pollMs: 30_000 });
  const { data, loading, error, reload } = query;

  return (
    <div className="stack">
      <div className="crumbs">
        <Link to="/alerts">← Alerts</Link>
      </div>

      {loading ? (
        <Panel>
          <Loading />
        </Panel>
      ) : error ? (
        <Panel>
          <ErrorState error={error} onRetry={reload} />
        </Panel>
      ) : !data ? null : (
        <>
          <AlertSummary alert={data} query={query} />
          {data.match_source !== "unavailable" && <AlertEventsPanel alert={data} />}
        </>
      )}
    </div>
  );
}

function AlertSummary({ alert, query }: { alert: AlertDetailDto; query: AsyncState<unknown> }) {
  const m = alert.match;
  return (
    <Panel testId="alert-summary" title="Alert" subtitle={`#${alert.id} · ${alert.rule_name}`} query={query}>
      <dl className="kv">
        <div>
          <dt>Rule</dt>
          <dd className="mono">{alert.rule_name}</dd>
        </div>
        <div>
          <dt>Group</dt>
          <dd className="mono">{m && m.group_by !== "none" ? `${m.group_by}=${alert.group_key || "—"}` : "—"}</dd>
        </div>
        <div>
          <dt>Severity</dt>
          <dd>
            <SeverityBadge severity={alert.severity} />
          </dd>
        </div>
        <div>
          <dt>Fired at</dt>
          <dd className="mono">{fmtTime(alert.fired_at)}</dd>
        </div>
        <div>
          <dt>Value / Threshold</dt>
          <dd className="mono">
            <span className="over">{alert.value}</span> / {alert.threshold}
          </dd>
        </div>
        <div>
          <dt>Window</dt>
          <dd className="mono">
            {m && alert.window_start
              ? `${fmtTime(alert.window_start)} → ${fmtTime(alert.fired_at)} (${m.window_seconds}s)`
              : "—"}
          </dd>
        </div>
        <div>
          <dt>Match</dt>
          <dd className="muted">{m ? matchSummary(m.decision, m.rule_id, m.client_ip) : "—"}</dd>
        </div>
        <div>
          <dt>Now</dt>
          <dd>
            {m && alert.current ? (
              <>
                <span className={alert.current.above_threshold ? "over" : undefined}>{alert.current.count}</span>{" "}
                matching events in the last {m.window_seconds}s —{" "}
                {alert.current.above_threshold ? "still above threshold" : "below threshold"}
              </>
            ) : (
              "—"
            )}
          </dd>
        </div>
      </dl>
      {alert.match_source === "current_config" && (
        <p className="alert-notice" data-testid="alert-notice">
          This alert fired before rule snapshots were stored, so its events are selected with the rule
          as it is configured now. If the rule changed since, the events below may not be the ones that
          fired it.
        </p>
      )}
      {alert.match_source === "unavailable" && (
        <p className="alert-notice" data-testid="alert-notice">
          This alert fired before rule snapshots were stored and no rule named{" "}
          <code className="mono">{alert.rule_name}</code> is configured any more, so the events behind
          it cannot be resolved.
        </p>
      )}
    </Panel>
  );
}

function AlertEventsPanel({ alert }: { alert: AlertDetailDto }) {
  const [offset, setOffset] = useState(0);
  const query = useApi((cancel) => api.alertEvents(alert.id, PAGE, offset, cancel), [alert.id, offset]);
  const { data, loading, error, reload } = query;

  const total = data?.total ?? 0;
  const pager =
    data && total > PAGE ? (
      <div className="pager">
        <button className="ghost" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>
          ← Newer
        </button>
        <span className="muted">
          {offset + 1}–{Math.min(offset + PAGE, total)} of {total}
        </span>
        <button className="ghost" disabled={offset + PAGE >= total} onClick={() => setOffset(offset + PAGE)}>
          Older →
        </button>
      </div>
    ) : undefined;

  return (
    <Panel
      testId="alert-events"
      title="Events"
      subtitle="Denied requests in the window that matched the rule and the fired group, newest first"
      query={query}
      actions={pager}
    >
      {loading ? (
        <Loading />
      ) : error ? (
        <ErrorState error={error} onRetry={reload} />
      ) : !data || data.events.length === 0 ? (
        <Empty label="No matching events are stored any more (pruned by retention)." />
      ) : (
        <>
          {total !== alert.value && (
            <p className="muted" style={{ marginTop: 0 }}>
              {total} events match now; the alert counted {alert.value} when it fired. The difference is
              events that arrived after the evaluation or were since removed by retention.
            </p>
          )}
          <EventTable events={data.events} />
        </>
      )}
    </Panel>
  );
}
