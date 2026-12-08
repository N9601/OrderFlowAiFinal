import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import { isPublicApiPath, requireSessionForApi } from "./authGate";

function run(path: string, method = "GET", userId?: string) {
  let status = 0;
  let nextCalled = false;
  const req: any = { path, method, session: userId ? { userId } : {} };
  const res: any = {
    status(s: number) { status = s; return this; },
    json() { return this; },
  };
  requireSessionForApi(req, res, () => { nextCalled = true; });
  return { status, nextCalled };
}

test("signed-in requests pass", () => {
  assert.equal(run("/api/users", "GET", "u1").nextCalled, true);
  assert.equal(run("/api/users/abc", "DELETE", "u1").nextCalled, true);
});

test("anonymous requests to private routes get 401", () => {
  for (const p of ["/api/users", "/api/users/", "/API/Users", "/api/invites", "/api/webhooks-config",
    "/api/abandoned-checkouts", "/api/attendance/today/x", "/api", "/api/auth/login/extra",
    "/api/invites/verify", "/api/publicx", "/api/cronjob"]) {
    const r = run(p);
    assert.equal(r.nextCalled, false, p);
    assert.equal(r.status, 401, p);
  }
});

test("allow-listed routes pass without a session", () => {
  for (const p of ["/api/health", "/api/webhooks/orders/create", "/api/webhooks/telecrm",
    "/api/webhooks/ivr-call-events", "/api/public/returns/lookup", "/api/public/webhooks/payu",
    "/api/cron/payroll-sync", "/api/auth/login", "/api/auth/logout", "/api/auth/me",
    "/api/auth/can-register-admin", "/api/auth/register-admin", "/api/invites/verify/tok123",
    "/api/invites/accept", "/API/WEBHOOKS/orders/create"]) {
    assert.equal(run(p).nextCalled, true, p);
  }
});

test("non-API paths and CORS preflights are untouched", () => {
  assert.equal(run("/login").nextCalled, true);
  assert.equal(run("/assets/index.js").nextCalled, true);
  assert.equal(run("/api/users", "OPTIONS").nextCalled, true);
});

test("every route in routes.ts is classified as intended", () => {
  const src = fs.readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), "routes.ts"), "utf8");
  const paths = [...src.matchAll(/app\.(?:get|post|put|patch|delete|all)\(\s*"([^"]+)"/g)].map((m) => m[1]);
  assert.ok(paths.length > 200, `found ${paths.length} routes`);
  const open = paths.filter((p) => isPublicApiPath(p.replace(/:[A-Za-z]+/g, "x")));
  // Anything that becomes public must be one of these families.
  for (const p of open) {
    assert.match(p, /^\/api\/(health|webhooks\/|public\/|cron\/|auth\/|invites\/(verify|accept))/, p);
  }
  // And these must stay public, or sign-in / webhooks / crons break.
  for (const must of ["/api/auth/login", "/api/invites/accept", "/api/invites/verify/:token",
    "/api/webhooks/orders/create", "/api/webhooks/delhivery", "/api/cron/attendance-auto-logout",
    "/api/public/returns/create"]) {
    assert.ok(open.includes(must), must);
  }
});
