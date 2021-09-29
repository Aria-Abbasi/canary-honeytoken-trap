import { useCallback, useMemo, useState, type ReactElement } from "react";

import { createApiClient, type ApiClient, type CreateTokenInput } from "./api";
import { EventTimeline } from "./components/EventTimeline";
import { FingerprintPanel } from "./components/FingerprintPanel";
import { PlantTokenForm } from "./components/PlantTokenForm";
import { StatsStrip } from "./components/StatsStrip";
import { ThreatGauge } from "./components/ThreatGauge";
import { TokenInventory } from "./components/TokenInventory";
import { decodeBase64, triggerDownload } from "./lib/download";
import { formatRelative } from "./lib/format";
import type { ArtifactPayload, CreateTokenResponse } from "./types";
import { useConsoleData } from "./useConsoleData";

export function App(): ReactElement {
  const api = useMemo<ApiClient>(() => createApiClient(), []);
  const { snapshot, error, loading, refreshing, lastUpdated, paused, refresh, setPaused } =
    useConsoleData(api);
  const [actionError, setActionError] = useState<string | null>(null);
  const [busyTokenId, setBusyTokenId] = useState<string | null>(null);

  const saveArtifact = useCallback((artifact: ArtifactPayload) => {
    triggerDownload(
      artifact.filename,
      artifact.media_type,
      decodeBase64(artifact.content_base64)
    );
  }, []);

  const handleCreate = useCallback(
    async (input: CreateTokenInput): Promise<CreateTokenResponse> => {
      const created = await api.createToken(input);
      await refresh();
      return created;
    },
    [api, refresh]
  );

  const handleRevoke = useCallback(
    async (tokenId: string): Promise<void> => {
      setBusyTokenId(tokenId);
      setActionError(null);
      try {
        await api.revokeToken(tokenId);
        await refresh();
      } catch (caught) {
        setActionError(caught instanceof Error ? caught.message : "revoke failed");
      } finally {
        setBusyTokenId(null);
      }
    },
    [api, refresh]
  );

  const handleDownload = useCallback(
    async (tokenId: string): Promise<void> => {
      setBusyTokenId(tokenId);
      setActionError(null);
      try {
        const payload = await api.getArtifact(tokenId);
        saveArtifact(payload.artifact);
      } catch (caught) {
        setActionError(caught instanceof Error ? caught.message : "download failed");
      } finally {
        setBusyTokenId(null);
      }
    },
    [api, saveArtifact]
  );

  return (
    <div className="shell">
      <header className="topbar">
        <div className="brand">
          <span className="brand-mark" aria-hidden="true">
            ◈
          </span>
          <div>
            <h1>Canary Honeytoken Console</h1>
            <p className="muted">Signed decoys, beacon capture and tarpit telemetry</p>
          </div>
        </div>
        <div className="topbar-actions">
          {snapshot !== null ? (
            <span className={`threat-chip threat-${snapshot.stats.threat_level}`}>
              {snapshot.stats.threat_level} risk
            </span>
          ) : null}
          <button
            type="button"
            className="button ghost"
            onClick={() => setPaused(!paused)}
            disabled={snapshot === null}
          >
            {paused ? "Resume live feed" : "Pause live feed"}
          </button>
          <button
            type="button"
            className="button"
            onClick={() => void refresh()}
            disabled={refreshing || loading}
          >
            {refreshing ? "Refreshing…" : "Refresh now"}
          </button>
        </div>
      </header>

      <main className="layout">
        <p className="sync-line muted" role="status">
          {lastUpdated !== null
            ? `Last sync ${formatRelative(lastUpdated.toISOString())}`
            : "Waiting for the first synchronization"}
          {paused ? " · live feed paused" : ""}
        </p>

        {actionError !== null ? (
          <div className="banner banner-error" role="alert">
            <span>{actionError}</span>
            <button type="button" className="button ghost" onClick={() => setActionError(null)}>
              Dismiss
            </button>
          </div>
        ) : null}

        {error !== null && snapshot !== null ? (
          <div className="banner banner-warn" role="status">
            <span>Refresh failed: {error}. Showing the last successful snapshot.</span>
            <button type="button" className="button ghost" onClick={() => void refresh()}>
              Retry
            </button>
          </div>
        ) : null}

        {loading && snapshot === null ? (
          <div className="loading-grid" aria-live="polite">
            <div className="skeleton skeleton-wide" />
            <div className="skeleton" />
            <div className="skeleton" />
            <span className="sr-only">Loading the incident console</span>
          </div>
        ) : null}

        {error !== null && snapshot === null && !loading ? (
          <div className="error-state" role="alert">
            <h2>Cannot reach the canary API</h2>
            <p>{error}</p>
            <p className="muted">
              Confirm the service is running and that this console can reach /api/stats.
            </p>
            <button type="button" className="button" onClick={() => void refresh()}>
              Try again
            </button>
          </div>
        ) : null}

        {snapshot !== null ? (
          <>
            <StatsStrip stats={snapshot.stats} />
            <div className="grid">
              <div className="column-main">
                <TokenInventory
                  tokens={snapshot.tokens}
                  busyTokenId={busyTokenId}
                  onRevoke={(tokenId) => void handleRevoke(tokenId)}
                  onDownload={(tokenId) => void handleDownload(tokenId)}
                />
                <PlantTokenForm onCreate={handleCreate} onDownload={saveArtifact} />
              </div>
              <aside className="column-side">
                <ThreatGauge
                  score={snapshot.stats.threat_score}
                  level={snapshot.stats.threat_level}
                />
                <FingerprintPanel
                  fingerprints={snapshot.stats.top_fingerprints}
                  regions={snapshot.stats.top_regions}
                />
              </aside>
            </div>
            <EventTimeline events={snapshot.events} />
          </>
        ) : null}
      </main>

      <footer className="footer">
        <p className="muted">
          Beacon endpoints <code>/b/&lt;token&gt;.gif</code> and{" "}
          <code>/t/&lt;token&gt;</code>. Region labels are coarse registry buckets, not
          geolocation.
        </p>
      </footer>
    </div>
  );
}
