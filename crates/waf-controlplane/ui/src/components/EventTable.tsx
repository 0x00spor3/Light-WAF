// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

import { useNavigate } from "react-router";
import type { DecisionEvent } from "../api";
import { fmtTime } from "../theme";
import { DecisionBadge } from "./ui";

/// Denied events, one per row; a row opens that event, by its own id (a request id can repeat).
export function EventTable({ events }: { events: DecisionEvent[] }) {
  const navigate = useNavigate();
  return (
    <div className="table-wrap">
      <table className="rows-hover">
        <thead>
          <tr>
            <th>Time</th>
            <th>Node</th>
            <th>Method</th>
            <th>Path</th>
            <th>Client IP</th>
            <th>Decision</th>
            <th>Rule</th>
            <th className="num">Score</th>
          </tr>
        </thead>
        <tbody>
          {events.map((ev) => (
            <tr key={ev.id} className="clickable" data-testid="event-row" onClick={() => navigate(`/events/${ev.id}`)}>
              <td className="muted nowrap">{fmtTime(ev.ts)}</td>
              <td>{ev.node}</td>
              <td>{ev.method ?? "—"}</td>
              <td className="path" title={ev.path ?? ""}>
                {ev.path ?? "—"}
              </td>
              <td className="mono">{ev.client_ip ?? "—"}</td>
              <td>
                <DecisionBadge decision={ev.decision} />
              </td>
              <td className="mono">{ev.rule_id ?? "—"}</td>
              <td className="num">{ev.score}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
