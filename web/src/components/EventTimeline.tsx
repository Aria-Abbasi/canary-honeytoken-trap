import { formatRelative, formatTimestamp } from "../lib/format";
import type { EventRecord } from "../types";
import { StatusPill } from "./StatusPill";

interface EventTimelineProps {
  events: EventRecord[];
}

export function EventTimeline({ events }: EventTimelineProps): JSX.Element {
  return (
    <section className="panel" aria-labelledby="events-heading">
      <div className="panel-head">
        <div>
          <h2 id="events-heading">Beacon timeline</h2>
          <p className="muted">Newest first, refreshed while the feed is live</p>
        </div>
      </div>
      {events.length === 0 ? (
        <div className="empty">
          <p>No beacons captured yet.</p>
          <p className="muted">
            Plant a decoy and open it, or request its beacon URL, to see the first hit here.
          </p>
        </div>
      ) : (
        <ol className="timeline">
          {events.map((event) => (
            <li
              key={event.id}
              className={event.status === "active" ? "timeline-item active" : "timeline-item suppressed"}
            >
              <div className="timeline-meta">
                <time dateTime={event.received_at} title={formatTimestamp(event.received_at)}>
                  {formatRelative(event.received_at)}
                </time>
                <StatusPill status={event.status} />
                <code className="mono fingerprint">{event.fingerprint}</code>
              </div>
              <div className="timeline-body">
                <p>
                  <strong>{event.method}</strong> <code>{event.path}</code>
                </p>
                <p className="muted">
                  {event.peer_ip} · {event.region}
                  {event.reverse_dns !== null ? ` · ${event.reverse_dns}` : ""} · token{" "}
                  {event.token_id ?? "unregistered"}
                </p>
                <p className="muted">
                  UA {event.user_agent ?? "not sent"} ·{" "}
                  {event.suppress_reason ?? "alert raised"}
                </p>
              </div>
            </li>
          ))}
        </ol>
      )}
    </section>
  );
}
