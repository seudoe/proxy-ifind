import { env } from "cloudflare:test";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import worker, { type Env } from "../src";

// Every upstream call is faked: these tests must never reach a real origin.
const ORIGINS = "https://a.origin.test,https://b.origin.test";
const testEnv = { ...env, ORIGINS, RATE_LIMIT_PER_MIN: "1000", STRICT_RATE_PER_MIN: "3", DAILY_SOFT_BUDGET: "0", DAILY_HARD_BUDGET: "0" } as unknown as Env;

let calls: { url: string; headers: Headers }[] = [];
let upstream: () => Response = () => new Response("ok");

beforeEach(() => {
	calls = [];
	upstream = () => new Response("ok");
	vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
		calls.push({ url: String(input), headers: new Headers(init?.headers) });
		return upstream();
	});
});
afterEach(() => vi.restoreAllMocks());

let ip = 1;
function send(path: string, init: RequestInit = {}, from = `10.0.0.${ip++}`) {
	const headers = new Headers(init.headers);
	headers.set("cf-connecting-ip", from);
	const ctx = { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext;
	return worker.fetch(new Request(`https://proxy.test${path}`, { ...init, headers }) as never, testEnv, ctx);
}

describe("ifind-proxy", () => {
	it("reports its backends on /__proxy/health without calling them", async () => {
		const r = await send("/__proxy/health");
		const body = (await r.json()) as { ok: boolean; backends: { url: string }[] };
		expect(body.ok).toBe(true);
		expect(body.backends.map((b) => b.url)).toEqual(ORIGINS.split(","));
		expect(calls).toHaveLength(0);
	});

	it("redirects plain HTTP to HTTPS without calling an origin", async () => {
		const ctx = { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext;
		const r = await worker.fetch(new Request("http://proxy.test/user?q=1") as never, testEnv, ctx);
		expect(r.status).toBe(308);
		expect(r.headers.get("location")).toBe("https://proxy.test/user?q=1");
		expect(calls).toHaveLength(0);
	});

	it("forwards path and query to one origin and names it in x-served-by", async () => {
		const r = await send("/internships?q=react");
		expect(r.status).toBe(200);
		expect(calls).toHaveLength(1);
		expect(calls[0].url).toMatch(/^https:\/\/[ab]\.origin\.test\/internships\?q=react$/);
		expect(r.headers.get("x-served-by")).toMatch(/\.origin\.test$/);
		expect(calls[0].headers.get("x-public-host")).toBe("proxy.test");
	});

	it("blocks a cross-site write at the edge", async () => {
		const r = await send("/api/auth/logout", { method: "POST", headers: { origin: "https://evil.example" } });
		expect(r.status).toBe(403);
		expect(calls).toHaveLength(0);
	});

	it("rate limits sensitive paths per address", async () => {
		const statuses: number[] = [];
		for (let i = 0; i < 4; i++) statuses.push((await send("/api/auth/login", { method: "POST", body: "{}" }, "10.9.9.9")).status);
		expect(statuses).toEqual([200, 200, 200, 429]);
	});

	it("retries a failed read on the other origin", async () => {
		let n = 0;
		upstream = () => new Response("x", { status: n++ === 0 ? 503 : 200 });
		const r = await send("/faq");
		expect(r.status).toBe(200);
		expect(new Set(calls.map((c) => new URL(c.url).host)).size).toBe(2);
	});

	it("rewrites an origin redirect back to the public host", async () => {
		upstream = () => {
			const origin = new URL(calls.at(-1)!.url).origin;
			return new Response(null, { status: 307, headers: { location: `${origin}/user/login` } });
		};
		const r = await send("/user/x/overview");
		expect(r.headers.get("location")).toBe("https://proxy.test/user/login");
	});
});
