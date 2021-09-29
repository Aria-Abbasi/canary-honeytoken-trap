import { formatRelative, formatTimestamp } from "../lib/format";
import type { TokenRecord } from "../types";
import { StatusPill } from "./StatusPill";

interface TokenInventoryProps {
  tokens: TokenRecord[];
  busyTokenId: string | null;
  onRevoke: (tokenId: string) => void;
  onDownload: (tokenId: string) => void;
}

export function TokenInventory({
  tokens,
  busyTokenId,
  onRevoke,
  onDownload
}: TokenInventoryProps): JSX.Element {
  return (
    <section className="panel" aria-labelledby="inventory-heading">
      <div className="panel-head">
        <div>
          <h2 id="inventory-heading">Token inventory</h2>
          <p className="muted">
            {tokens.length === 0
              ? "No decoys planted"
              : `${tokens.length} decoy${tokens.length === 1 ? "" : "s"} on record`}
          </p>
        </div>
      </div>
      {tokens.length === 0 ? (
        <div className="empty">
          <p>No honeytokens planted yet.</p>
          <p className="muted">
            Mint a decoy below, place it where an intruder would look, and wait for the beacon.
          </p>
        </div>
      ) : (
        <div className="table-wrap">
          <table>
            <caption className="sr-only">
              Planted honeytokens with kind, label, state and actions
            </caption>
            <thead>
              <tr>
                <th scope="col">Token</th>
                <th scope="col">Kind</th>
                <th scope="col">Label</th>
                <th scope="col">State</th>
                <th scope="col">Planted</th>
                <th scope="col">Actions</th>
              </tr>
            </thead>
            <tbody>
              {tokens.map((token) => {
                const busy = busyTokenId === token.id;
                return (
                  <tr key={token.id}>
                    <td>
                      <code className="mono">{token.id}</code>
                    </td>
                    <td>
                      <span className="kind-chip">{token.kind}</span>
                    </td>
                    <td>
                      <span className="label-cell" title={token.notes.length > 0 ? token.notes : token.label}>
                        {token.label}
                      </span>
                    </td>
                    <td>
                      <StatusPill status={token.status} />
                    </td>
                    <td>
                      <time
                        dateTime={token.created_at}
                        title={formatTimestamp(token.created_at)}
                      >
                        {formatRelative(token.created_at)}
                      </time>
                    </td>
                    <td className="actions">
                      <button
                        type="button"
                        className="button ghost"
                        onClick={() => onDownload(token.id)}
                        disabled={busy}
                      >
                        Download
                      </button>
                      <button
                        type="button"
                        className="button danger"
                        onClick={() => onRevoke(token.id)}
                        disabled={busy || token.status === "revoked"}
                      >
                        {token.status === "revoked" ? "Revoked" : "Revoke"}
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
