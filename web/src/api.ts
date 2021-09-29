import type {
  ArtifactKind,
  ArtifactResponse,
  CreateTokenResponse,
  EventListResponse,
  StatsResponse,
  TokenListResponse,
  TokenRecord
} from "./types";

export interface CreateTokenInput {
  kind: ArtifactKind;
  label: string;
  ttl_minutes: number;
  callback_host?: string | null;
  notes?: string;
}

export interface ListTokensOptions {
  kind?: ArtifactKind;
  includeRevoked?: boolean;
  limit?: number;
}

export class ApiError extends Error {
  readonly status: number;

  constructor(message: string, status: number) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

export interface ApiClient {
  listTokens(options?: ListTokensOptions): Promise<TokenListResponse>;
  createToken(input: CreateTokenInput): Promise<CreateTokenResponse>;
  revokeToken(tokenId: string): Promise<TokenRecord>;
  getArtifact(tokenId: string): Promise<ArtifactResponse>;
  listEvents(limit?: number): Promise<EventListResponse>;
  getStats(): Promise<StatsResponse>;
}

export interface ApiClientOptions {
  baseUrl?: string;
  fetchImpl?: typeof fetch;
}

function describeError(body: unknown, status: number): string {
  if (body !== null && typeof body === "object") {
    const record = body as Record<string, unknown>;
    const detail = record["detail"];
    if (typeof detail === "string" && detail.length > 0) {
      return detail;
    }
    if (Array.isArray(detail)) {
      const messages = detail.map((item) => {
        if (item !== null && typeof item === "object" && "msg" in item) {
          return String((item as { msg: unknown }).msg);
        }
        return "invalid value";
      });
      if (messages.length > 0) {
        return messages.join("; ");
      }
    }
    if (detail !== null && typeof detail === "object") {
      const nested = detail as Record<string, unknown>;
      if (typeof nested["message"] === "string") {
        return nested["message"];
      }
    }
    if (typeof record["message"] === "string") {
      return record["message"];
    }
  }
  return `request failed with status ${status}`;
}

export function createApiClient(options: ApiClientOptions = {}): ApiClient {
  const baseUrl = (options.baseUrl ?? "").replace(/\/$/, "");
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  if (typeof fetchImpl !== "function") {
    throw new Error("fetch is not available in this environment");
  }

  async function request<T>(path: string, init?: RequestInit): Promise<T> {
    let response: Response;
    try {
      response = await fetchImpl(`${baseUrl}${path}`, init);
    } catch (caught) {
      throw new ApiError(
        caught instanceof Error ? caught.message : "network request failed",
        0
      );
    }
    const text = await response.text();
    let body: unknown = null;
    if (text.length > 0) {
      try {
        body = JSON.parse(text);
      } catch {
        body = null;
      }
    }
    if (!response.ok) {
      throw new ApiError(describeError(body, response.status), response.status);
    }
    return body as T;
  }

  return {
    listTokens(listOptions = {}) {
      const params = new URLSearchParams();
      if (listOptions.kind !== undefined) {
        params.set("kind", listOptions.kind);
      }
      params.set("include_revoked", String(listOptions.includeRevoked ?? true));
      params.set("limit", String(listOptions.limit ?? 100));
      return request<TokenListResponse>(`/api/tokens?${params.toString()}`);
    },
    createToken(input) {
      return request<CreateTokenResponse>("/api/tokens", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(input)
      });
    },
    revokeToken(tokenId) {
      return request<TokenRecord>(`/api/tokens/${encodeURIComponent(tokenId)}/revoke`, {
        method: "POST"
      });
    },
    getArtifact(tokenId) {
      return request<ArtifactResponse>(
        `/api/tokens/${encodeURIComponent(tokenId)}/artifact`
      );
    },
    listEvents(limit = 50) {
      return request<EventListResponse>(`/api/events?limit=${limit}`);
    },
    getStats() {
      return request<StatsResponse>("/api/stats");
    }
  };
}
