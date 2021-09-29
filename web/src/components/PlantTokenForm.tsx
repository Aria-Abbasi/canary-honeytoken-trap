import { useState, type FormEvent } from "react";

import type { CreateTokenInput } from "../api";
import { formatTimestamp } from "../lib/format";
import type { ArtifactKind, ArtifactPayload, CreateTokenResponse } from "../types";

const KIND_OPTIONS: { value: ArtifactKind; label: string }[] = [
  { value: "env", label: "dotenv file" },
  { value: "credentials", label: "cloud credentials JSON" },
  { value: "pdf", label: "PDF statement" },
  { value: "docx", label: "DOCX agreement" },
  { value: "sqlite", label: "SQLite database" }
];

const TTL_OPTIONS = [
  { value: 60, label: "1 hour" },
  { value: 1440, label: "1 day" },
  { value: 10080, label: "7 days" },
  { value: 43200, label: "30 days" }
];

interface PlantTokenFormProps {
  onCreate: (input: CreateTokenInput) => Promise<CreateTokenResponse>;
  onDownload: (artifact: ArtifactPayload) => void;
}

export function PlantTokenForm({ onCreate, onDownload }: PlantTokenFormProps): JSX.Element {
  const [kind, setKind] = useState<ArtifactKind>("env");
  const [label, setLabel] = useState("");
  const [ttlMinutes, setTtlMinutes] = useState(10080);
  const [callbackHost, setCallbackHost] = useState("");
  const [notes, setNotes] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [created, setCreated] = useState<CreateTokenResponse | null>(null);
  const [copied, setCopied] = useState(false);

  async function handleSubmit(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    const trimmedLabel = label.trim();
    if (trimmedLabel.length === 0) {
      setError("Give the decoy a label so the inventory stays readable.");
      return;
    }
    setSubmitting(true);
    setError(null);
    try {
      const response = await onCreate({
        kind,
        label: trimmedLabel,
        ttl_minutes: ttlMinutes,
        callback_host: callbackHost.trim().length > 0 ? callbackHost.trim() : null,
        notes: notes.trim()
      });
      setCreated(response);
      setCopied(false);
      setLabel("");
      setCallbackHost("");
      setNotes("");
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "could not mint the token");
    } finally {
      setSubmitting(false);
    }
  }

  async function copyToken(): Promise<void> {
    if (created === null) {
      return;
    }
    if (typeof navigator === "undefined" || navigator.clipboard === undefined) {
      setError("Clipboard access is unavailable here; copy the token manually.");
      return;
    }
    try {
      await navigator.clipboard.writeText(created.value);
      setCopied(true);
    } catch {
      setError("Clipboard access was denied; copy the token manually.");
    }
  }

  return (
    <section className="panel" aria-labelledby="plant-heading">
      <div className="panel-head">
        <div>
          <h2 id="plant-heading">Plant a decoy</h2>
          <p className="muted">Artifacts are generated on demand and downloadable immediately</p>
        </div>
      </div>
      {created !== null ? (
        <div className="token-result" role="status">
          <h3>Decoy minted</h3>
          <p className="muted">
            {created.token.kind} · {created.token.label} · expires{" "}
            {formatTimestamp(created.token.expires_at)}
          </p>
          <code className="token-value">{created.value}</code>
          <div className="actions">
            <button type="button" className="button" onClick={() => void copyToken()}>
              {copied ? "Copied" : "Copy token"}
            </button>
            <button
              type="button"
              className="button ghost"
              onClick={() => onDownload(created.artifact)}
            >
              Download {created.artifact.filename}
            </button>
            <button type="button" className="button ghost" onClick={() => setCreated(null)}>
              Plant another
            </button>
          </div>
        </div>
      ) : null}
      <form className="plant-form" onSubmit={(event) => void handleSubmit(event)}>
        <div className="field">
          <label htmlFor="kind">Artifact kind</label>
          <select
            id="kind"
            value={kind}
            onChange={(event) => setKind(event.target.value as ArtifactKind)}
          >
            {KIND_OPTIONS.map((option) => (
              <option key={option.value} value={option.value}>
                {option.label}
              </option>
            ))}
          </select>
        </div>
        <div className="field">
          <label htmlFor="label">Label</label>
          <input
            id="label"
            value={label}
            maxLength={120}
            placeholder="billing worker production env"
            onChange={(event) => setLabel(event.target.value)}
          />
        </div>
        <div className="field">
          <label htmlFor="ttl">Lifetime</label>
          <select
            id="ttl"
            value={ttlMinutes}
            onChange={(event) => setTtlMinutes(Number(event.target.value))}
          >
            {TTL_OPTIONS.map((option) => (
              <option key={option.value} value={option.value}>
                {option.label}
              </option>
            ))}
          </select>
        </div>
        <div className="field">
          <label htmlFor="callback">Callback host (optional)</label>
          <input
            id="callback"
            value={callbackHost}
            maxLength={200}
            placeholder="payments.internal.example"
            onChange={(event) => setCallbackHost(event.target.value)}
          />
        </div>
        <div className="field field-wide">
          <label htmlFor="notes">Operator notes (optional)</label>
          <input
            id="notes"
            value={notes}
            maxLength={500}
            placeholder="Placed in /srv/billing/.env on web-03"
            onChange={(event) => setNotes(event.target.value)}
          />
        </div>
        {error !== null ? (
          <p className="form-error" role="alert">
            {error}
          </p>
        ) : null}
        <div className="form-actions">
          <button type="submit" className="button primary" disabled={submitting}>
            {submitting ? "Minting…" : "Mint decoy"}
          </button>
          <p className="fineprint">
            The wire token is shown once here. Artifacts can be regenerated from the inventory.
          </p>
        </div>
      </form>
    </section>
  );
}
