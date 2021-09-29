import { truncateMiddle } from "../lib/format";
import type { FingerprintCount, RegionCount } from "../types";

interface FingerprintPanelProps {
  fingerprints: FingerprintCount[];
  regions: RegionCount[];
}

export function FingerprintPanel({ fingerprints, regions }: FingerprintPanelProps): JSX.Element {
  const max = Math.max(1, ...fingerprints.map((entry) => entry.count));
  return (
    <section className="panel" aria-labelledby="fingerprint-heading">
      <div className="panel-head">
        <h2 id="fingerprint-heading">Client fingerprints</h2>
        <p className="muted">Salt-hashed header stacks from active beacons</p>
      </div>
      {fingerprints.length === 0 ? (
        <p className="empty-inline">No active fingerprints yet.</p>
      ) : (
        <ul className="bars">
          {fingerprints.map((entry) => (
            <li key={entry.fingerprint}>
              <div className="bar-row">
                <code className="mono">{entry.fingerprint}</code>
                <span>{entry.count}</span>
              </div>
              <div className="bar-track" aria-hidden="true">
                <div
                  className="bar-fill"
                  style={{ width: `${Math.max(6, (entry.count / max) * 100)}%` }}
                />
              </div>
              <p className="muted">
                {entry.user_agent.length > 0 ? truncateMiddle(entry.user_agent, 46) : "no user agent"}
              </p>
            </li>
          ))}
        </ul>
      )}
      <h3>Region buckets</h3>
      {regions.length === 0 ? (
        <p className="empty-inline">No regions observed yet.</p>
      ) : (
        <ul className="region-list">
          {regions.map((region) => (
            <li key={region.region}>
              <span>{region.region}</span>
              <strong>{region.count}</strong>
            </li>
          ))}
        </ul>
      )}
      <p className="fineprint">
        Region labels bucket addresses by internet registry allocation. They are not geolocation
        and should never be treated as a person's location.
      </p>
    </section>
  );
}
