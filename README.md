# proxy-ifind

Cloudflare Worker (`ifind`) that is the public front door for the iFind site. Public URL: `https://ifind.internships.workers.dev`.

It spreads traffic across six Vercel deployments of the same ifind app, so one Vercel Hobby quota is not a single point of failure.

## What it does

- **Balancing and failover:** picks the origin with the fewest in-flight requests from `ORIGINS` (random on ties), fails GET requests over to another origin, and opens a per-isolate circuit breaker after `BREAKER_FAILS` failures for `BREAKER_COOLDOWN_MS`.
- **CSRF at the edge:** a non-GET request with an `Origin` header must match the worker's host, otherwise `403 Cross-site request blocked`. The Origin and Referer are then rewritten to the chosen origin's host so ifind's own same-site check passes. `x-public-host` carries the public host (used for LinkedIn redirects).
- **Rate limiting:** `RATE_LIMIT_PER_MIN` per IP (120); `STRICT_RATE_PER_MIN` (10) for paths matching `STRICT_PATHS` (`login|register|upload|chat|career-assistant`).
- **Cache:** anonymous GETs for `CACHE_PATHS` (`/_next/static/`) for `CACHE_TTL_S`, stale-while-revalidate `CACHE_SWR_S`.
- **Budget guard:** a Durable Object (`QUOTA`) counts requests per day. Over `DAILY_SOFT_BUDGET` the `LOW_PRIORITY_PATHS` are refused; over `DAILY_HARD_BUDGET` everything except `CRITICAL_PATHS` is refused.
- **Limits:** body up to `MAX_BODY_BYTES` (4.5 MB), origin timeout `TIMEOUT_MS`.
- **Origin secret:** if `ORIGIN_SECRET` is set, it is sent in the `ORIGIN_SECRET_HEADER` (`x-origin-secret`) so origins can reject direct traffic.

## Endpoints

| Path | Purpose |
|---|---|
| `GET /__proxy/health` | `{ok, backends:[{url, inflight, open}], quota:{day, count}}` |
| everything else | forwarded to an origin |

## Config

Non-secret values are in `wrangler.jsonc` under `vars` (`ORIGINS`, rate limits, paths, budgets). Secret: `ORIGIN_SECRET` (optional), set with `npx wrangler secret put ORIGIN_SECRET`.

## Commands

```bash
npm install
npm run dev        # wrangler dev
npm test           # vitest
npm run deploy     # wrangler deploy (needs CLOUDFLARE_API_TOKEN / account login)
npx wrangler tail  # live logs (structured JSON, one line per request)
```

Add a Vercel origin: append it to `ORIGINS` and redeploy; also list its host in ifind's `TRUSTED_PUBLIC_HOSTS`. Renaming the worker (`name` in `wrangler.jsonc`) changes the public URL, which ifind's LinkedIn redirect URI and `NEXT_PUBLIC_APP_URL` depend on.
