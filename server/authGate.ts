import type { Request, Response, NextFunction } from "express";

// ─────────────────────────────────────────────────────────────────────
// Default-deny gate for /api.
//
// Every /api request needs a signed-in session UNLESS its path is on
// the allow-list below. Before this gate, each handler had to remember
// to check the session itself, and about a third of them didn't — so a
// missed check meant an open endpoint. Now a missed check is still
// covered.
//
// Allow-listed paths do their own authentication:
//   • /api/webhooks/*   Shopify HMAC, courier / IVR / Fastrr secrets
//   • /api/public/*     customer returns + tracking portal, PayU callbacks
//   • /api/cron/*       Vercel cron (CRON_SECRET bearer)
//   • auth + invite-acceptance endpoints used before sign-in
//
// Adding a new endpoint that must be reachable WITHOUT a session (a new
// webhook, a new public page) means adding it here deliberately.
// ─────────────────────────────────────────────────────────────────────

const PUBLIC_API_PATHS: RegExp[] = [
  /^\/api\/health\/?$/,
  /^\/api\/webhooks\//,
  /^\/api\/public(\/|$)/,
  /^\/api\/cron\//,
  /^\/api\/auth\/(login|logout|me|can-register-admin|register-admin)\/?$/,
  /^\/api\/invites\/verify\/[^/]+\/?$/,
  /^\/api\/invites\/accept\/?$/,
];

/** True for /api paths that may be called without a session. */
export function isPublicApiPath(path: string): boolean {
  // Express route matching is case-insensitive, so the gate must be too —
  // otherwise "/API/users" would skip the gate yet still hit the route.
  const p = path.toLowerCase();
  return PUBLIC_API_PATHS.some((re) => re.test(p));
}

/** True for any path Express could route to an /api handler. */
export function isApiPath(path: string): boolean {
  const p = path.toLowerCase();
  return p === "/api" || p.startsWith("/api/");
}

export function requireSessionForApi(req: Request, res: Response, next: NextFunction) {
  if (!isApiPath(req.path)) return next();
  // CORS preflights never carry cookies; the route-level CORS handlers
  // answer them.
  if (req.method === "OPTIONS") return next();
  if (isPublicApiPath(req.path)) return next();

  const userId = req.session?.userId;
  if (typeof userId === "string" && userId.length > 0) return next();

  res.status(401).json({ error: "Authentication required" });
}
