import { renderToString } from "react-dom/server";
import { describe, expect, it } from "vitest";

import type { EventRecord, TokenRecord } from "../types";
import { EventTimeline } from "./EventTimeline";
import { StatusPill } from "./StatusPill";
import { ThreatGauge } from "./ThreatGauge";
import { TokenInventory } from "./TokenInventory";

const TOKEN: TokenRecord = {
  id: "5167e154",
  kind: "env",
  label: "billing worker env",
  status: "active",
  created_at: "2021-09-14T08:00:00Z",
  expires_at: "2021-09-21T08:00:00Z",
  revoked_at: null,
  callback_host: null,
  notes: "planted on web-03"
};

const EVENT: EventRecord = {
  id: 9,
  token_id: "5167e154",
  token_kind: "env",
  received_at: "2021-09-14T08:00:00Z",
  peer_ip: "8.8.8.8",
  region: "AMER",
  method: "GET",
  path: "/b/cnry_5167e154_x.gif",
  status: "suppressed",
  suppress_reason: "revoked-token",
  user_agent: "probe/1.0",
  accept_language: "en-US",
  fingerprint: "aa25f7f1c256c158",
  reverse_dns: null,
  scheme: "https",
  tls_version: null,
  tls_sni: null
};

const noop = (): void => undefined;

describe("ThreatGauge", () => {
  it("renders the score and level", () => {
    const html = renderToString(<ThreatGauge score={42} level="elevated" />);
    expect(html).toContain("42");
    expect(html).toContain("elevated");
    expect(html).toContain("Threat score 42 out of 100");
    expect(html).toContain("gauge-elevated");
  });

  it("clamps scores outside the range", () => {
    const html = renderToString(<ThreatGauge score={-10} level="low" />);
    expect(html).toContain(">0<");
  });
});

describe("EventTimeline", () => {
  it("renders an empty state", () => {
    const html = renderToString(<EventTimeline events={[]} />);
    expect(html).toContain("No beacons captured yet.");
  });

  it("renders captured beacons", () => {
    const html = renderToString(<EventTimeline events={[EVENT]} />);
    expect(html).toContain("8.8.8.8");
    expect(html).toContain(EVENT.fingerprint);
    expect(html).toContain("revoked-token");
    expect(html).toContain("suppressed");
  });
});

describe("TokenInventory", () => {
  it("renders an empty state", () => {
    const html = renderToString(
      <TokenInventory tokens={[]} busyTokenId={null} onRevoke={noop} onDownload={noop} />
    );
    expect(html).toContain("No honeytokens planted yet.");
  });

  it("renders token rows with actions", () => {
    const html = renderToString(
      <TokenInventory
        tokens={[TOKEN]}
        busyTokenId={null}
        onRevoke={noop}
        onDownload={noop}
      />
    );
    expect(html).toContain(TOKEN.id);
    expect(html).toContain("billing worker env");
    expect(html).toContain("Download");
    expect(html).toContain("Revoke");
    expect(html).toContain("active");
  });
});

describe("StatusPill", () => {
  it("maps a revoked status to the warning tone", () => {
    const html = renderToString(<StatusPill status="revoked" />);
    expect(html).toContain("pill-warn");
    expect(html).toContain("revoked");
  });
});
