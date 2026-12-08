// Security lockdown — differential + targeted tests, in-process against the
// DEV database. Never point this at prod.
//
// Builds the same middleware chain as server/index.ts (session → identity
// injection → store scope → [auth gate] → routes), with a test-only session
// shim (header X-Test-User → req.session.userId) instead of the cookie store.
//
//   diff mode — fires every safe GET route as: no session, each role, both
//   stores; prints one JSON line per request. Run once with ROOT pointing at
//   a checkout of the code before the change and once at this checkout, then
//   compare: the only differences allowed are the intended ones.
//     ROOT=<checkout> npx tsx server/scripts/test-lockdown.ts diff > out.json
//
//   checks mode — targeted pass/fail checks for each fix (writes only to
//   rows it creates, or uses ids that don't exist).
//     npx tsx server/scripts/test-lockdown.ts checks
import "dotenv/config";
import path from "path";
import { pathToFileURL, fileURLToPath } from "url";
import express from "express";
import type { AddressInfo } from "net";
import fs from "fs";

const ROOT = path.resolve(process.env.ROOT ?? path.join(path.dirname(fileURLToPath(import.meta.url)), "..", ".."));
const mod = (p: string) => import(pathToFileURL(path.join(ROOT, p)).href);
const NIL = "00000000-0000-0000-0000-000000000000";

async function buildApp() {
  const { registerRoutes } = await mod("server/routes.ts");
  const { attachStoreScope } = await mod("server/storeScope.ts");
  const gatePath = path.join(ROOT, "server", "authGate.ts");
  const gate = fs.existsSync(gatePath) ? (await mod("server/authGate.ts")).requireSessionForApi : null;

  const app = express();
  app.use(express.json({ verify: (req: any, _res, buf) => { req.rawBody = buf; } }));
  app.use(express.urlencoded({ extended: false }));
  app.use((req: any, _res, next) => {
    const u = req.header("x-test-user");
    req.session = u ? { userId: u, destroy: (cb: any) => cb?.() } : { destroy: (cb: any) => cb?.() };
    next();
  });
  // Copy of the identity middleware in server/index.ts.
  app.use((req: any, _res, next) => {
    const sid = req.session?.userId;
    const isObj = !!req.body && typeof req.body === "object" && !Array.isArray(req.body);
    if (!sid) { delete req.query.currentUserId; if (isObj) delete req.body.currentUserId; }
    else { req.query.currentUserId = sid; if (isObj) req.body.currentUserId = sid; }
    next();
  });
  app.use(attachStoreScope);
  if (gate) app.use(gate);
  const server = await registerRoutes(app);
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  return { base: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, hasGate: !!gate };
}

async function ctx() {
  const { db } = await mod("server/db.ts");
  const { sql } = await import("drizzle-orm");
  const rows = async (q: any) => ((await db.execute(q)) as any).rows as any[];
  const one = async (q: any) => (await rows(q))[0] ?? {};
  const users = await rows(sql`SELECT DISTINCT ON (role) id, role, admin_type FROM users WHERE is_active ORDER BY role, created_at`);
  const stores = await rows(sql`SELECT id, store_name FROM stores WHERE is_active ORDER BY created_at`);
  const order = await one(sql`SELECT id, store_id FROM orders WHERE store_id = ${stores[1]?.id ?? stores[0].id} ORDER BY created_at DESC LIMIT 1`);
  const ship = await one(sql`SELECT awb FROM shipments WHERE awb IS NOT NULL ORDER BY created_at DESC LIMIT 1`);
  const att = await one(sql`SELECT id FROM attendance ORDER BY created_at DESC LIMIT 1`);
  const cycle = await one(sql`SELECT id FROM payroll_cycles ORDER BY created_at DESC LIMIT 1`).catch(() => ({}));
  const course = await one(sql`SELECT id, slug FROM learning_courses LIMIT 1`).catch(() => ({}));
  const lesson = await one(sql`SELECT id, slug FROM learning_lessons LIMIT 1`).catch(() => ({}));
  const ret = await one(sql`SELECT id FROM returns LIMIT 1`).catch(() => ({}));
  const abandoned = await one(sql`SELECT id FROM abandoned_checkouts LIMIT 1`).catch(() => ({}));
  return { db, sql, rows, one, users, stores, order, ship, att, cycle, course, lesson, ret, abandoned };
}

async function call(base: string, method: string, url: string, o: { user?: string; store?: string; body?: any; headers?: Record<string, string> } = {}) {
  const headers: Record<string, string> = { ...(o.headers ?? {}) };
  if (o.user) headers["x-test-user"] = o.user;
  if (o.store) headers["X-Active-Store-Id"] = o.store;
  if (o.body !== undefined) headers["Content-Type"] = "application/json";
  const ac = new AbortController();
  const t = setTimeout(() => ac.abort(), 20000);
  try {
    const r = await fetch(base + url, { method, headers, body: o.body === undefined ? undefined : JSON.stringify(o.body), signal: ac.signal });
    const text = await r.text();
    let json: any = null;
    try { json = JSON.parse(text); } catch {}
    return { status: r.status, json, text };
  } catch (e: any) {
    return { status: e?.name === "AbortError" ? -1 : -2, json: null, text: String(e?.message ?? e) };
  } finally { clearTimeout(t); }
}

// GET routes that call third-party APIs or stream files — excluded from the
// diff (slow / external); the gate's coverage of them is unit-tested.
const SKIP = [
  /^\/api\/meta\/(ad-accounts|campaigns)/, /^\/api\/delhivery\/shipments\//, /^\/api\/shiprocket\//,
  /^\/api\/ivr\/test-credentials/, /^\/api\/pincode\//, /^\/api\/calls\/download\//, /\/pdf$/,
  /^\/api\/orders\/[^/]+\/couriers$/, /export/, /^\/api\/recon\//,
];

function getRoutes(): string[] {
  const src = fs.readFileSync(path.join(ROOT, "server", "routes.ts"), "utf8");
  return [...src.matchAll(/app\.get\(\s*"([^"]+)"/g)].map((m) => m[1]);
}

async function diff() {
  const { base } = await buildApp();
  const c = await ctx();
  const fill = (p: string) =>
    p.replace(":userId", c.users.find((u) => u.role === "agent")?.id ?? NIL)
      .replace(":id/ledger", `${c.cycle.id ?? NIL}/ledger`)
      .replace(/:(id|orderId)(?=\/|$)/g, c.order.id ?? NIL)
      .replace(":awb", c.ship.awb ?? "X").replace(":attendanceId", c.att.id ?? NIL)
      .replace(":agentId", c.users.find((u) => u.role === "agent")?.id ?? NIL)
      .replace(":courseId", c.course.id ?? NIL).replace(":lessonId", c.lesson.id ?? NIL)
      .replace(":slug", c.course.slug ?? "x").replace(":email", "nobody@example.invalid")
      .replace(":token", "not-a-real-token").replace(/:[A-Za-z]+/g, NIL);
  const routes = getRoutes().filter((r) => !SKIP.some((s) => s.test(r)));
  const actors = [{ role: "none", id: undefined as string | undefined }, ...c.users.map((u) => ({ role: u.role, id: u.id }))];
  for (const r of routes) {
    for (const a of actors) {
      for (const s of c.stores) {
        const url = fill(r);
        const res = await call(base, "GET", url, { user: a.id, store: s.id });
        const shape = Array.isArray(res.json) ? `array` : res.json && typeof res.json === "object" ? Object.keys(res.json).sort().join(",").slice(0, 200) : typeof res.json;
        console.log(JSON.stringify({ route: r, actor: a.role, store: s.store_name, status: res.status, shape }));
      }
    }
  }
  process.exit(0);
}

let pass = 0, fail = 0;
const check = (name: string, ok: boolean, detail = "") => {
  ok ? pass++ : fail++;
  console.log(`${ok ? "✓" : "✗"} ${name}${!ok && detail ? ` — ${detail}` : ""}`);
};

async function checks() {
  const { base, hasGate } = await buildApp();
  if (!hasGate) throw new Error("checks mode needs the new code (no authGate found)");
  const c = await ctx();
  const admin = c.users.find((u) => u.role === "admin")!;
  const agent = c.users.find((u) => u.role === "agent")!;
  const support = c.users.find((u) => u.role === "chat_support");
  const [s1, s2] = c.stores;
  const S = s2 ?? s1;
  const j = (r: any) => JSON.stringify(r.json ?? r.text).slice(0, 160);

  // ── Gate: open paths stay open ─────────────────────────────────────
  for (const [m, u, b] of [
    ["GET", "/api/health"], ["GET", "/api/auth/me"], ["POST", "/api/auth/login", { email: "x@example.invalid", password: "x" }],
    ["GET", "/api/auth/can-register-admin"], ["GET", "/api/invites/verify/not-a-real-token"],
    ["POST", "/api/public/tracking/lookup", {}], ["GET", "/api/cron/prune-webhook-logs"],
    ["POST", "/api/webhooks/courier-events", {}],
  ] as [string, string, any?][]) {
    const r = await call(base, m, u, { body: b });
    check(`open without login: ${m} ${u} → not blocked by gate (${r.status})`, !(r.status === 401 && r.json?.error === "Authentication required"), j(r));
  }
  // ── Gate: everything else needs a session ──────────────────────────
  for (const [m, u] of [
    ["GET", "/api/users"], ["GET", `/api/users/${agent.id}`], ["GET", "/api/users/by-email/x@example.invalid"],
    ["GET", "/api/abandoned-checkouts"], ["GET", "/api/attendance/today/" + agent.id], ["GET", "/api/webhooks-config"],
    ["GET", "/api/dashboard/metrics"], ["GET", "/API/USERS"], ["GET", "/api/users/"], ["POST", "/api/test-resend"],
    ["POST", "/api/integrations/analyze-call"], ["GET", "/api/learning/courses"],
  ]) {
    const r = await call(base, m, u, { body: m === "POST" ? {} : undefined });
    check(`login required: ${m} ${u} → 401`, r.status === 401, j(r));
  }
  // Logged-in users still reach ordinary pages.
  for (const who of [admin, agent, support].filter(Boolean) as any[]) {
    const r = await call(base, "GET", "/api/auth/me", { user: who.id, store: S.id });
    check(`${who.role}: /api/auth/me → 200`, r.status === 200, j(r));
    const r2 = await call(base, "GET", "/api/presence/me", { user: who.id, store: S.id });
    check(`${who.role}: /api/presence/me → 200`, r2.status === 200, j(r2));
  }

  // ── Invites ────────────────────────────────────────────────────────
  let r = await call(base, "POST", "/api/invites", { body: { email: "x@example.invalid", role: "admin", invitedBy: admin.id } });
  check("invite: no login, spoofed invitedBy=admin → 401", r.status === 401, j(r));
  r = await call(base, "POST", "/api/invites", { user: agent.id, body: { email: "x@example.invalid", role: "admin", invitedBy: admin.id } });
  check("invite: agent with spoofed invitedBy=admin → 403", r.status === 403, j(r));
  r = await call(base, "POST", "/api/invites", { user: admin.id, body: { email: "not-an-email", role: "agent", invitedBy: agent.id } });
  check("invite: admin reaches validation (bad email → 400)", r.status === 400, j(r));
  r = await call(base, "GET", "/api/invites", { user: admin.id });
  check("invite list: admin → 200, no token field", r.status === 200 && Array.isArray(r.json) && r.json.every((i: any) => !("token" in i)), j(r));
  r = await call(base, "GET", "/api/invites", { user: agent.id });
  check("invite list: agent → 403", r.status === 403, j(r));
  r = await call(base, "PATCH", `/api/invites/${NIL}/permissions`, { user: agent.id, body: { adminType: "full_control" } });
  check("invite permissions: agent → 403", r.status === 403, j(r));
  r = await call(base, "PATCH", `/api/invites/${NIL}/permissions`, { user: admin.id, body: { adminType: "full_control" } });
  check("invite permissions: full admin → passes guard (404 for missing invite)", r.status === 404, j(r));

  // ── Users: PATCH ───────────────────────────────────────────────────
  const agentRow = await c.one(c.sql`SELECT full_name, base_salary, module_access FROM users WHERE id = ${agent.id}`);
  r = await call(base, "PATCH", `/api/users/${agent.id}`, { body: { fullName: agentRow.full_name, currentUserId: agent.id } });
  check("user edit: no login (old self-fallback) → 401", r.status === 401, j(r));
  r = await call(base, "PATCH", `/api/users/${agent.id}`, { user: agent.id, body: { fullName: agentRow.full_name } });
  check("user edit: agent edits own name → 200", r.status === 200, j(r));
  r = await call(base, "PATCH", `/api/users/${agent.id}`, { user: agent.id, body: { baseSalary: "999999.00" } });
  check("user edit: agent sets own salary → 403", r.status === 403, j(r));
  r = await call(base, "PATCH", `/api/users/${agent.id}`, { user: agent.id, body: { moduleAccess: ["abandoned_carts"] } });
  check("user edit: agent grants self page access → 403", r.status === 403, j(r));
  r = await call(base, "PATCH", `/api/users/${admin.id}`, { user: agent.id, body: { fullName: "x" } });
  check("user edit: agent edits someone else → 403", r.status === 403, j(r));
  r = await call(base, "PATCH", `/api/users/${agent.id}`, { user: admin.id, body: { fullName: agentRow.full_name } });
  check("user edit: admin edits agent → 200", r.status === 200, j(r));
  const after = await c.one(c.sql`SELECT full_name, base_salary, module_access FROM users WHERE id = ${agent.id}`);
  check("user edit: agent row unchanged by the blocked edits", JSON.stringify(after) === JSON.stringify(agentRow), JSON.stringify(after));

  // ── Users: DELETE ──────────────────────────────────────────────────
  r = await call(base, "DELETE", `/api/users/${NIL}`);
  check("user delete: no login → 401", r.status === 401, j(r));
  r = await call(base, "DELETE", `/api/users/${NIL}`, { user: agent.id });
  check("user delete: agent → 403", r.status === 403, j(r));
  r = await call(base, "DELETE", `/api/users/${admin.id}`, { user: admin.id });
  check("user delete: admin deleting self → 400", r.status === 400, j(r));
  r = await call(base, "DELETE", `/api/users/${NIL}`, { user: admin.id });
  check("user delete: admin passes guard (404 for missing user)", r.status === 404, j(r));

  // ── Webhooks config + integration settings ─────────────────────────
  r = await call(base, "GET", "/api/webhooks-config", { user: admin.id });
  check("webhooks-config: admin GET → 200", r.status === 200, j(r));
  for (const [m, u] of [
    ["GET", "/api/webhooks-config"], ["POST", "/api/webhooks-config"], ["DELETE", "/api/webhooks-config/999999999"],
    ["PUT", "/api/meta/config"], ["PUT", "/api/delhivery/config"], ["PUT", "/api/resend/config"], ["PUT", "/api/payu/config"],
    ["POST", "/api/shopify/credentials/test"], ["DELETE", "/api/shopify/credentials"], ["POST", "/api/test-resend"],
  ]) {
    const ra = await call(base, m, u, { user: agent.id, store: S.id, body: m === "GET" || m === "DELETE" ? undefined : {} });
    check(`admin-only: agent ${m} ${u} → 403`, ra.status === 403, j(ra));
    if (support) {
      const rs = await call(base, m, u, { user: support.id, store: S.id, body: m === "GET" || m === "DELETE" ? undefined : {} });
      check(`admin-only: chat_support ${m} ${u} → 403`, rs.status === 403, j(rs));
    }
  }
  r = await call(base, "DELETE", "/api/webhooks-config/999999999", { user: admin.id });
  check("webhooks-config: admin DELETE (missing id) → 200 as before", r.status === 200, j(r));
  r = await call(base, "POST", "/api/test-resend", { user: admin.id, body: {} });
  check("test-resend: admin reaches validation (no toEmail → 400)", r.status === 400, j(r));

  // ── Shopify webhook: n8n header no longer bypasses HMAC ────────────
  const domain = (await c.one(c.sql`SELECT store_url FROM stores WHERE id = ${S.id}`)).store_url;
  const prev = process.env.N8N_RELAY_SECRET;
  delete process.env.N8N_RELAY_SECRET;
  r = await call(base, "POST", "/api/webhooks/orders/create", { headers: { "X-Forwarded-By": "n8n", "X-Shopify-Shop-Domain": domain }, body: { id: 1 } });
  check("webhook: X-Forwarded-By:n8n alone (no secret configured) → 401", r.status === 401, j(r));
  process.env.N8N_RELAY_SECRET = "test-relay-secret-123";
  r = await call(base, "POST", "/api/webhooks/orders/create", { headers: { "X-Forwarded-By": "n8n", "X-Shopify-Shop-Domain": domain, "X-Relay-Secret": "wrong" }, body: { id: 1 } });
  check("webhook: n8n with wrong relay secret → 401", r.status === 401, j(r));
  r = await call(base, "POST", "/api/webhooks/orders/create", { headers: { "X-Shopify-Shop-Domain": domain }, body: { id: 1 } });
  check("webhook: direct call without HMAC → 401 (unchanged)", r.status === 401, j(r));
  if (prev === undefined) delete process.env.N8N_RELAY_SECRET; else process.env.N8N_RELAY_SECRET = prev;

  console.log(`\n${pass} passed, ${fail} failed`);
  process.exit(fail ? 1 : 0);
}

(process.argv.includes("diff") ? diff() : checks()).catch((e) => { console.error(e); process.exit(1); });
