export type ArtifactKind = "env" | "credentials" | "pdf" | "docx" | "sqlite";

export type TokenStatus = "active" | "revoked" | "expired";

export type ThreatLevel = "low" | "elevated" | "high" | "critical";

export interface TokenRecord {
  id: string;
  kind: ArtifactKind;
  label: string;
  status: TokenStatus;
  created_at: string;
  expires_at: string | null;
  revoked_at: string | null;
  callback_host: string | null;
  notes: string;
}

export interface ArtifactPayload {
  kind: ArtifactKind;
  filename: string;
  media_type: string;
  size_bytes: number;
  content_base64: string;
}

export interface CreateTokenResponse {
  token: TokenRecord;
  value: string;
  artifact: ArtifactPayload;
}

export interface ArtifactResponse {
  token_id: string;
  value: string;
  artifact: ArtifactPayload;
}

export interface TokenListResponse {
  items: TokenRecord[];
  count: number;
}

export interface EventRecord {
  id: number;
  token_id: string | null;
  token_kind: string | null;
  received_at: string;
  peer_ip: string;
  region: string;
  method: string;
  path: string;
  status: "active" | "suppressed";
  suppress_reason: string | null;
  user_agent: string | null;
  accept_language: string | null;
  fingerprint: string;
  reverse_dns: string | null;
  scheme: string | null;
  tls_version: string | null;
  tls_sni: string | null;
}

export interface EventListResponse {
  items: EventRecord[];
  count: number;
  limit: number;
  offset: number;
}

export interface SparklineBucket {
  hour_start: string;
  count: number;
}

export interface FingerprintCount {
  fingerprint: string;
  count: number;
  last_seen: string;
  user_agent: string;
}

export interface RegionCount {
  region: string;
  count: number;
}

export interface TarpitSummary {
  hits: number;
  unique_ips: number;
  top_endpoints: { endpoint: string; hits: number }[];
  last_hit_at: string | null;
}

export interface StatsResponse {
  generated_at: string;
  tokens: {
    total: number;
    active: number;
    revoked: number;
    expired: number;
    by_kind: Record<ArtifactKind, number>;
  };
  events: {
    total: number;
    active: number;
    suppressed: number;
    last_24h: number;
  };
  alerts: {
    pending: number;
    sent: number;
    failed: number;
  };
  tarpit: TarpitSummary;
  top_fingerprints: FingerprintCount[];
  top_regions: RegionCount[];
  sparkline_24h: SparklineBucket[];
  distinct_tokens: number;
  distinct_fingerprints: number;
  threat_score: number;
  threat_level: ThreatLevel;
}
