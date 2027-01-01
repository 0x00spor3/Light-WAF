// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

// How old what is on screen is (docs/redesign/UX.md 7.1). Each bar sits in a `role="status"` that is
// always there, so that a screen reader announces the bar when it appears. The parts that change every
// second are hidden from it.

import { useEffect, useState } from "react";
import { checkConnection, useConnection } from "../connection";
import type { AsyncState } from "../hooks/useApi";
import { fmtAge, fmtClockSeconds } from "../theme";

/// The current time, every second while mounted.
function useNow(): number {
  const [now, setNow] = useState(Date.now);
  useEffect(() => {
    const id = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(id);
  }, []);
  return now;
}

function Clock({ at }: { at: number }) {
  return <time dateTime={new Date(at).toISOString()}>{fmtClockSeconds(at)}</time>;
}

function Age({ since }: { since: number }) {
  return <span aria-hidden="true"> ({fmtAge(useNow() - since)})</span>;
}

/// When the next attempt starts, or that one is running.
function NextTry({ at }: { at: number | null }) {
  const now = useNow();
  return <span aria-hidden="true">{at === null ? "Trying now…" : `Retrying in ${Math.max(1, Math.ceil((at - now) / 1000))} s.`}</span>;
}

/// "Updated 15:04:12", for a panel that refreshes by itself. "Live" only while the live stream feeds it.
export function Freshness({ at, live }: { at: number; live: boolean }) {
  return (
    <span className="live" data-testid={live ? "live-indicator" : "updated"}>
      {live && <span className="live-dot" />}
      {live && <span className="live-label">live</span>}
      <span className="live-time">
        Updated <Clock at={at} />
      </span>
    </span>
  );
}

/// Says that a panel's data is old. Silent while the bar on top speaks for the whole page.
export function StaleBar({ query }: { query: AsyncState<unknown> }) {
  const { status } = useConnection();
  const { stale, lastUpdated, nextTryAt, busy, polled, reload } = query;
  const shown = stale !== null && lastUpdated !== null && status === "ok";
  return (
    <div role="status">
      {shown && (
        <div className="stale-bar" data-testid="stale-bar">
          <span>
            Not updated since <Clock at={lastUpdated} />
            <Age since={lastUpdated} />. {stale.reason ? stale.reason.text : "No answer yet."}
          </span>
          {(polled || busy) && <NextTry at={nextTryAt} />}
          <button className="ghost" onClick={reload}>
            Retry now
          </button>
        </div>
      )}
    </div>
  );
}

/// The state of the whole page: the control plane does not answer, or no longer knows who is asking.
export function ConnectionBar({ onSignIn }: { onSignIn: () => void }) {
  const { status, lastSuccess, nextCheckAt } = useConnection();
  return (
    <div role="status">
      {status === "unreachable" && (
        <div className="connection-bar" data-testid="connection-bar">
          <span>
            Control plane unreachable
            {lastSuccess !== null && (
              <>
                {" "}
                since <Clock at={lastSuccess} />
              </>
            )}
            . Your WAF nodes keep working without it.
          </span>
          <NextTry at={nextCheckAt} />
          <button className="ghost" onClick={() => void checkConnection()}>
            Retry now
          </button>
        </div>
      )}
      {status === "signed-out" && (
        <div className="connection-bar" data-testid="connection-bar">
          <span>
            You are signed out: your session ended or your token was refused. This page is no longer updated.
          </span>
          <button className="ghost" onClick={onSignIn}>
            Sign in again
          </button>
        </div>
      )}
    </div>
  );
}
