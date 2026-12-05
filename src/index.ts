// ifind-proxy: gateway in front of the Vercel origins.
// Load balancing (least in-flight, random ties), GET failover, per-isolate circuit breaker,
// per-IP token bucket (stricter on sensitive paths), edge cache for public GETs,
// daily quota guard (Durable Object, flushed in batches), origin-lock secret header.
// In-memory state (rate limit, breaker, in-flight) is per isolate, so limits are approximate.

import { DurableObject } from "cloudflare:workers";

export interface Env {
	ORIGINS: string; // comma-separated Vercel base URLs
	ORIGIN_SECRET?: string; // wrangler secret; ifind must check it
	ORIGIN_SECRET_HEADER: string;
	RATE_LIMIT_PER_MIN: string;
	STRICT_RATE_PER_MIN: string;
	STRICT_PATHS: string; // regex
	CACHE_PATHS: string; // regex of cacheable public GET paths
	CACHE_TTL_S: string;
	CACHE_SWR_S: string;
	MAX_BODY_BYTES: string;
	TIMEOUT_MS: string;
	BREAKER_FAILS: string;
	BREAKER_COOLDOWN_MS: string;
	DAILY_SOFT_BUDGET: string; // above: shed LOW_PRIORITY_PATHS
	DAILY_HARD_BUDGET: string; // above: shed everything except CRITICAL_PATHS
	LOW_PRIORITY_PATHS: string; // regex
	CRITICAL_PATHS: string; // regex
	QUOTA: DurableObjectNamespace<Quota>;
}

type Backend = { url: string; inflight: number; fails: number; openUntil: number };

const num = (v: string | undefined, d: number) => (v !== undefined && v !== "" ? Number(v) : d);
const re = (v: string | undefined) => (v ? new RegExp(v) : null);
const json = (status: number, body: unknown, headers: Record<string, string> = {}) =>
	new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", ...headers } });

const HOP = new Set(["connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade", "host"]);

// "ifind-usen.vercel.app" -> "usen"; bold() uses Unicode bold letters (logs are plain text).
const shortName = (host: string) => host.replace(/^https?:\/\//, "").replace(/^ifind-/, "").replace(/\.vercel\.app.*$/, "");
const bold = (t: string) => t.replace(/[a-z0-9]/g, (c) => String.fromCodePoint(c <= "9" ? 0x1d7ce + Number(c) : 0x1d41a + c.charCodeAt(0) - 97));

// ---- per-isolate state ---------------------------------------------------------------
let backends: Backend[] | null = null;
const buckets = new Map<string, { tokens: number; at: number }>();

function getBackends(env: Env): Backend[] {
	if (!backends) {
		backends = env.ORIGINS.split(",").map((s) => s.trim().replace(/\/+$/, "")).filter(Boolean).map((url) => ({ url, inflight: 0, fails: 0, openUntil: 0 }));
	}
	return backends;
}

function allow(key: string, perMin: number): boolean {
	if (!perMin) return true;
	const now = Date.now();
	const b = buckets.get(key) ?? { tokens: perMin, at: now };
	b.tokens = Math.min(perMin, b.tokens + ((now - b.at) / 60_000) * perMin);
	b.at = now;
	const ok = b.tokens >= 1;
	if (ok) b.tokens -= 1;
	buckets.set(key, b);
	if (buckets.size > 5000) {
		const cutoff = now - 10 * 60_000;
		for (const [k, v] of buckets) if (v.at < cutoff) buckets.delete(k);
	}
	return ok;
}

function pick(list: Backend[], exclude: Set<Backend>, pref?: string): Backend | null {
	const now = Date.now();
	const ok = list.filter((b) => !exclude.has(b) && b.openUntil <= now);
	if (!ok.length) return null;
	// Each Vercel project builds separately (different chunk hashes): stick a browser to the origin that served its HTML.
	const sticky = pref && ok.find((b) => new URL(b.url).hostname === pref);
	if (sticky) return sticky;
	const min = Math.min(...ok.map((b) => b.inflight));
	const ties = ok.filter((b) => b.inflight === min);
	return ties[Math.floor(Math.random() * ties.length)];
}

// ---- daily quota (Durable Object) ----------------------------------------------------
export class Quota extends DurableObject {
	async fetch(req: Request): Promise<Response> {
		const n = Number(new URL(req.url).searchParams.get("add") ?? 0);
		const day = new Date().toISOString().slice(0, 10);
		const cur = (await this.ctx.storage.get<{ day: string; count: number }>("q")) ?? { day, count: 0 };
		if (cur.day !== day) (cur.day = day), (cur.count = 0);
		cur.count += n;
		await this.ctx.storage.put("q", cur);
		return json(200, cur);
	}
}

let quotaCount = 0; // last known global count for today
let quotaDay = "";
let pending = 0; // forwarded here, not yet flushed
let lastFlush = 0;

async function quotaCheck(env: Env, ctx: ExecutionContext): Promise<number> {
	const day = new Date().toISOString().slice(0, 10);
	if (day !== quotaDay) (quotaDay = day), (quotaCount = 0), (pending = 0);
	pending++;
	if (pending >= 20 || Date.now() - lastFlush > 10_000) {
		const add = pending;
		pending = 0;
		lastFlush = Date.now();
		ctx.waitUntil(
			env.QUOTA.get(env.QUOTA.idFromName("global"))
				.fetch(`https://q/?add=${add}`)
				.then((r) => r.json<{ count: number }>())
				.then((j) => { quotaCount = j.count; })
				.catch(() => { pending += add; }),
		);
	}
	return quotaCount + pending;
}

// ---- helpers -------------------------------------------------------------------------
async function forward(b: Backend, req: Request, env: Env, ip: string, rid: string, publicHost: string): Promise<Response> {
	const u = new URL(req.url);
	const headers = new Headers();
	req.headers.forEach((v, k) => { if (!HOP.has(k) && !k.startsWith("cf-")) headers.set(k, v); });
	headers.set("x-request-id", rid);
	headers.set("x-forwarded-for", ip);
	headers.set("x-forwarded-host", publicHost);
	headers.set("x-forwarded-proto", "https");
	headers.set("x-public-host", publicHost);
	// Already verified against the public host at the edge; present the origin's own host so ifind's same-site check passes.
	if (headers.has("origin")) headers.set("origin", b.url);
	const ref = headers.get("referer");
	if (ref) headers.set("referer", ref.split(publicHost).join(new URL(b.url).host));
	if (env.ORIGIN_SECRET) headers.set(env.ORIGIN_SECRET_HEADER || "x-origin-secret", env.ORIGIN_SECRET);
	b.inflight++;
	try {
		return await fetch(b.url + u.pathname + u.search, {
			method: req.method,
			headers,
			body: req.method === "GET" || req.method === "HEAD" ? undefined : req.body,
			redirect: "manual",
			signal: AbortSignal.timeout(num(env.TIMEOUT_MS, 30_000)),
		});
	} finally {
		b.inflight--;
	}
}

function rewriteResponse(up: Response, b: Backend, publicOrigin: string, rid: string, extra: Record<string, string> = {}): Response {
	const h = new Headers(up.headers);
	const loc = h.get("location");
	if (loc) h.set("location", loc.split(b.url).join(publicOrigin));
	h.set("x-request-id", rid);
	for (const [k, v] of Object.entries(extra)) h.set(k, v);
	return new Response(up.body, { status: up.status, statusText: up.statusText, headers: h });
}

function markFail(b: Backend, env: Env) {
	if (++b.fails >= num(env.BREAKER_FAILS, 3)) {
		b.openUntil = Date.now() + num(env.BREAKER_COOLDOWN_MS, 30_000);
		b.fails = 0;
		console.log(JSON.stringify({ event: "breaker_open", backend: b.url }));
	}
}

// ---- handler -------------------------------------------------------------------------
export default {
	async fetch(request, env, ctx): Promise<Response> {
		const start = Date.now();
		const rid = request.headers.get("x-request-id") ?? crypto.randomUUID();
		const url = new URL(request.url);
		const ip = request.headers.get("cf-connecting-ip") ?? "unknown";
		const list = getBackends(env);
		const SENSITIVE_H = new Set(["cookie", "authorization", "x-origin-secret", "proxy-authorization"]);
		const SENSITIVE_Q = /token|key|secret|pass|code|auth|sig/i;
		const reqHeaders: Record<string, string> = {};
		request.headers.forEach((v, k) => { reqHeaders[k] = SENSITIVE_H.has(k) ? `[redacted ${v.length}b]` : v.slice(0, 300); });
		const query: Record<string, string> = {};
		url.searchParams.forEach((v, k) => { query[k] = SENSITIVE_Q.test(k) ? "[redacted]" : v.slice(0, 200); });
		const cf = (request.cf ?? {}) as Record<string, unknown>;
		const info: Record<string, unknown> = {
			client: { ip, country: cf.country, region: cf.region, city: cf.city, asn: cf.asn, as_org: cf.asOrganization, colo: cf.colo, tls: cf.tlsVersion, http: cf.httpProtocol },
			request: { host: url.host, path: url.pathname, query, content_type: request.headers.get("content-type"), content_length: request.headers.get("content-length"), user_agent: request.headers.get("user-agent"), referer: request.headers.get("referer"), origin_header: request.headers.get("origin"), has_cookie: request.headers.has("cookie"), has_auth: request.headers.has("authorization"), headers: reqHeaders },
			cf_ray: request.headers.get("cf-ray"),
			origins_configured: list.map((b) => ({ url: b.url, inflight: b.inflight, breaker_open: b.openUntil > Date.now() })),
		};
		const attemptsLog: Record<string, unknown>[] = [];
		const log = (status: number, extra: Record<string, unknown> = {}) => {
			const via = (extra.served_by ? shortName(extra.served_by as string) : null) ?? (extra.cache ? `edge-cache(${extra.cache})` : `none(${extra.reason ?? "blocked"})`);
			console.log({ message: `${request.method} ${url.pathname} -> ${extra.served_by ? bold(via) : via} ${status} ${Date.now() - start}ms ip=${ip}`, t: new Date().toISOString(), svc: "ifind-proxy", event: "req", rid, method: request.method, status, total_ms: Date.now() - start, ...info, attempts: attemptsLog, ...extra, served_by: via });
		};
		const reply = (res: Response, extra: Record<string, unknown> = {}) => (
			log(res.status, { response: { content_type: res.headers.get("content-type"), content_length: res.headers.get("content-length"), cache_control: res.headers.get("cache-control"), location: res.headers.get("location"), set_cookie: res.headers.has("set-cookie") }, ...extra }), res);

		// workers.dev also answers plain HTTP; send browsers to HTTPS before anything is forwarded (not for `wrangler dev`)
		if (url.protocol === "http:" && url.hostname !== "localhost" && url.hostname !== "127.0.0.1") {
			url.protocol = "https:";
			return new Response(null, { status: 308, headers: { location: url.toString() } });
		}

		if (url.pathname === "/__proxy/health") {
			return json(200, { ok: true, backends: list.map((b) => ({ url: b.url, inflight: b.inflight, open: b.openUntil > Date.now() })), quota: { day: quotaDay, count: quotaCount } });
		}
		if (!list.length) return reply(json(500, { error: "no origins configured" }));

		const method = request.method;
		const isRead = method === "GET" || method === "HEAD";

		// CSRF check moves to the edge: the origin only sees its own *.vercel.app host, so ifind's Origin-vs-Host check would reject the worker's host.
		if (!isRead && request.headers.get("origin")) {
			let same = false;
			try { same = new URL(request.headers.get("origin")!).host === url.host; } catch { /* "null" origin */ }
			if (!same) return reply(json(403, { success: false, error: "Cross-site request blocked" }), { reason: "csrf" });
		}

		// rate limit
		const strict = re(env.STRICT_PATHS)?.test(url.pathname) ?? false;
		const ok = strict ? allow(`s:${ip}`, num(env.STRICT_RATE_PER_MIN, 10)) : allow(`g:${ip}`, num(env.RATE_LIMIT_PER_MIN, 120));
		info.rate = { bucket: strict ? "strict" : "general", allowed: ok };
		if (!ok) return reply(json(429, { error: "rate limited" }, { "retry-after": "10" }), { reason: strict ? "strict_rate" : "rate" });

		// body limit
		if (!isRead && Number(request.headers.get("content-length") ?? 0) > num(env.MAX_BODY_BYTES, 4_500_000)) {
			return reply(json(413, { error: "payload too large" }));
		}

		// edge cache (public GET only, never with credentials)
		const cacheable = isRead && !request.headers.get("cookie") && !request.headers.get("authorization") && (re(env.CACHE_PATHS)?.test(url.pathname) ?? false);
		const cacheKey = new Request(url.toString(), { method: "GET" });
		const cache = (caches as unknown as { default: Cache }).default;
		if (cacheable) {
			const hit = await cache.match(cacheKey);
			if (hit) {
				const age = Number(hit.headers.get("x-cached-at") ? (Date.now() - Number(hit.headers.get("x-cached-at"))) / 1000 : 0);
				const stale = age > num(env.CACHE_TTL_S, 30);
				if (stale) ctx.waitUntil(refresh());
				return reply(new Response(hit.body, hit), { cache: stale ? "stale" : "hit" });
			}
		}

		// quota guard (only requests that reach Vercel count)
		const used = await quotaCheck(env, ctx);
		info.quota = { used_today: used, soft: num(env.DAILY_SOFT_BUDGET, 0), hard: num(env.DAILY_HARD_BUDGET, 0) };
		const hard = num(env.DAILY_HARD_BUDGET, 0);
		const soft = num(env.DAILY_SOFT_BUDGET, 0);
		if (hard && used > hard && !(re(env.CRITICAL_PATHS)?.test(url.pathname) ?? false)) {
			return reply(json(503, { error: "daily capacity reached, try later" }, { "retry-after": "600" }), { reason: "hard_budget" });
		}
		if (soft && used > soft && (re(env.LOW_PRIORITY_PATHS)?.test(url.pathname) ?? false)) {
			return reply(json(503, { error: "busy, try later" }, { "retry-after": "300" }), { reason: "soft_budget" });
		}

		const res = await proxy(request.clone());
		if (cacheable && res.status === 200 && !res.headers.has("set-cookie")) {
			const h = new Headers(res.headers);
			h.set("x-cached-at", String(Date.now()));
			h.set("cache-control", `public, max-age=${num(env.CACHE_TTL_S, 30) + num(env.CACHE_SWR_S, 60)}`);
			ctx.waitUntil(cache.put(cacheKey, new Response(res.clone().body, { status: 200, headers: h })));
		}
		return res;

		async function refresh() {
			const r = await proxy(new Request(request.url, { method: "GET" }));
			if (r.status === 200 && !r.headers.has("set-cookie")) {
				const h = new Headers(r.headers);
				h.set("x-cached-at", String(Date.now()));
				h.set("cache-control", `public, max-age=${num(env.CACHE_TTL_S, 30) + num(env.CACHE_SWR_S, 60)}`);
				await cache.put(cacheKey, new Response(r.body, { status: 200, headers: h }));
			}
		}

		async function proxy(req: Request): Promise<Response> {
			const tried = new Set<Backend>();
			let lastErr = "";
			const isStatic = url.pathname.startsWith("/_next/");
			const pref = /(?:^|;\s*)ifind_o=([^;]+)/.exec(request.headers.get("cookie") ?? "")?.[1];
			const attempts = isStatic ? list.length : isRead ? 2 : 1;
			for (let i = 0; i < attempts; i++) {
				const b = pick(list, tried, pref);
				if (!b) break;
				tried.add(b);
				const t0 = Date.now();
				const target = b.url + url.pathname; // query is logged redacted under request.query
				try {
					const up = await forward(b, req, env, ip, rid, url.host);
					attemptsLog.push({ n: i, forwarded_to: target, backend: new URL(b.url).hostname, upstream_status: up.status, upstream_ms: Date.now() - t0, inflight: b.inflight });
					if ([502, 503, 504].includes(up.status) && isRead && i === 0 && list.length > 1) {
						markFail(b, env);
						lastErr = `status ${up.status}`;
						up.body?.cancel();
						continue;
					}
					// chunk missing here = HTML came from another origin's build; try the others
					if (isStatic && up.status === 404 && i < attempts - 1) {
						up.body?.cancel();
						continue;
					}
					up.status >= 500 ? markFail(b, env) : (b.fails = 0);
					const out = rewriteResponse(up, b, url.origin, rid, { "x-served-by": new URL(b.url).hostname });
					if (!isStatic && (up.headers.get("content-type") ?? "").includes("text/html")) out.headers.append("set-cookie", `ifind_o=${new URL(b.url).hostname}; Path=/; Max-Age=86400; HttpOnly; Secure; SameSite=Lax`);
					return reply(out, { served_by: new URL(b.url).hostname, backend: b.url, attempt: i });
				} catch (e) {
					attemptsLog.push({ n: i, forwarded_to: target, backend: new URL(b.url).hostname, error: (e as Error).name === "TimeoutError" ? "timeout" : (e as Error).message, upstream_ms: Date.now() - t0 });
					markFail(b, env);
					lastErr = (e as Error).name === "TimeoutError" ? "timeout" : (e as Error).message;
				}
			}
			return reply(json(503, { error: "no healthy origin", detail: lastErr || undefined }, { "retry-after": "5" }), { reason: "unhealthy", detail: lastErr });
		}
	},
} satisfies ExportedHandler<Env>;
