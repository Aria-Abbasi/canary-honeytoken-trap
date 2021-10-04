import { describe, expect, it } from "vitest";

import { ApiError, createApiClient } from "./api";

interface Call {
  url: string;
  init: RequestInit | undefined;
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" }
  });
}

function fakeFetch(body: unknown, status = 200): { calls: Call[]; impl: typeof fetch } {
  const calls: Call[] = [];
  const impl = (async (input: RequestInfo | URL, init?: RequestInit) => {
    calls.push({ url: String(input), init });
    return jsonResponse(body, status);
  }) as typeof fetch;
  return { calls, impl };
}

describe("api client", () => {
  it("lists tokens with encoded query parameters", async () => {
    const { calls, impl } = fakeFetch({ items: [], count: 0 });
    const client = createApiClient({ baseUrl: "http://canary.test/", fetchImpl: impl });
    const result = await client.listTokens({ kind: "pdf", limit: 25 });
    expect(result).toEqual({ items: [], count: 0 });
    expect(calls).toHaveLength(1);
    expect(calls[0].url).toBe(
      "http://canary.test/api/tokens?kind=pdf&include_revoked=true&limit=25"
    );
    expect(calls[0].init).toBeUndefined();
  });

  it("posts JSON when minting a token", async () => {
    const created = {
      token: { id: "5167e154" },
      value: "cnry_5167e154_ABC",
      artifact: { filename: "production.env" }
    };
    const { calls, impl } = fakeFetch(created, 201);
    const client = createApiClient({ baseUrl: "", fetchImpl: impl });
    const result = await client.createToken({ kind: "env", label: "probe", ttl_minutes: 60 });
    expect(result.value).toBe("cnry_5167e154_ABC");
    expect(calls[0].url).toBe("/api/tokens");
    expect(calls[0].init?.method).toBe("POST");
    expect(calls[0].init?.body).toBe(
      JSON.stringify({ kind: "env", label: "probe", ttl_minutes: 60 })
    );
    const headers = new Headers(calls[0].init?.headers);
    expect(headers.get("content-type")).toBe("application/json");
  });

  it("raises a typed error with the server detail", async () => {
    const { impl } = fakeFetch({ detail: "token id is not registered" }, 404);
    const client = createApiClient({ fetchImpl: impl });
    await expect(client.getArtifact("deadbeef")).rejects.toMatchObject({
      name: "ApiError",
      status: 404,
      message: "token id is not registered"
    });
  });

  it("joins validation detail messages", async () => {
    const { impl } = fakeFetch(
      { detail: [{ msg: "field required" }, { msg: "invalid artifact kind" }] },
      422
    );
    const client = createApiClient({ fetchImpl: impl });
    await expect(
      client.createToken({ kind: "env", label: "", ttl_minutes: 0 })
    ).rejects.toThrow("field required; invalid artifact kind");
  });

  it("wraps network failures as ApiError with status 0", async () => {
    const impl = (async () => {
      throw new TypeError("offline");
    }) as typeof fetch;
    const client = createApiClient({ fetchImpl: impl });
    const failure = client.getStats();
    await expect(failure).rejects.toBeInstanceOf(ApiError);
    await expect(client.getStats()).rejects.toMatchObject({ status: 0, message: "offline" });
  });
});
