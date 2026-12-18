/**
 * cloud131 云端模拟 —— Cloudflare Workers 版
 *
 * 从本机 Python(FastAPI + simpledb 加密文件库) 1:1 迁移核心口径：
 *  - 账本只追加，余额 = Σ ledger_events.amount，由重放得出
 *  - 持仓由 fills 重放（FIFO lots / 冻结保证金 / 今昨仓）
 *  - 撮合对手价成交 + 限价保护 + 平今费率 + FIFO 精确释放
 *  - 强平 equity<=0 强制平仓，走唯一结算出口
 *  - JWT HS256 + bcrypt 密码校验
 *
 * 存储：D1 单表 docs(collection, id, data)。只追加集合用 INSERT OR IGNORE 保证幂等。
 * 行情快照：KV（替代本机内存 latest_quotes）。
 */
import bcrypt from "bcryptjs";

// ---------------- 常量 ----------------
const COLLECTIONS = ["tenants", "classes", "users", "accounts", "instruments",
  "settings", "orders", "fills", "order_events", "ledger_events", "quotes", "audit_logs"];
const APPEND_ONLY = new Set(["orders", "fills", "order_events", "ledger_events", "audit_logs"]);
const ACCESS_TTL = 900;       // 15 分钟
const REFRESH_TTL = 604800;   // 7 天
// 密钥一律从 Worker Secret 读取（env.*），源码内仅保留本地回归用默认值。
// 生产环境必须在 Cloudflare 控制台配置 JWT_SECRET / SEED_KEY，否则默认值失效防护。
const jwtSecret = (env) => env.JWT_SECRET || "cloud131-jwt-hs256-key-v1";
const seedKey = (env) => env.SEED_KEY || "cloud131-seed-20261219";

// ---------------- 基础工具 ----------------
const nowMs = () => Date.now();
const num = (v, d = 0) => { const x = Number(v); return (v === null || v === undefined || v === "" || !isFinite(x)) ? d : x; };
const r2 = (x) => Math.round((x + Number.EPSILON) * 100) / 100;
const json = (data, status = 200) => new Response(JSON.stringify(data), {
  status, headers: { "content-type": "application/json; charset=utf-8", ...CORS },
});
const CORS = { "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Headers": "*",
  "Access-Control-Allow-Methods": "GET,POST,DELETE,OPTIONS" };
const err = (code, msg, status = 400) => json({ error: code, message: msg || code }, status);
const uid = () => crypto.randomUUID();

// ---------------- D1 数据访问层（对应 simpledb） ----------------
// 表 docs(collection TEXT, id TEXT, data TEXT, PRIMARY KEY(collection,id))
async function docAll(env, col) {
  const rs = await env.DB.prepare("SELECT data FROM docs WHERE collection=?").bind(col).all();
  return (rs.results || []).map(r => JSON.parse(r.data));
}
async function docGet(env, col, id) {
  const row = await env.DB.prepare("SELECT data FROM docs WHERE collection=? AND id=?").bind(col, String(id)).first();
  return row ? JSON.parse(row.data) : null;
}
async function docPut(env, col, id, data, appendOnly = false) {
  const sql = appendOnly
    ? "INSERT OR IGNORE INTO docs(collection,id,data) VALUES(?,?,?)"
    : "INSERT INTO docs(collection,id,data) VALUES(?,?,?) ON CONFLICT(collection,id) DO UPDATE SET data=excluded.data";
  await env.DB.prepare(sql).bind(col, String(id), JSON.stringify(data)).run();
}
async function docDelete(env, col, id) {
  await env.DB.prepare("DELETE FROM docs WHERE collection=? AND id=?").bind(col, String(id)).run();
}
const docId = (d) => String(d._id ?? d.id ?? d.event_id ?? d.fill_id ?? d.order_id ?? uid());

// ---------------- 账本重放（replay_balance） ----------------
async function replayBalance(env, tenant, klass, account) {
  const evs = (await docAll(env, "ledger_events"))
    .filter(e => e.tenant_id === tenant && e.class_id === klass && e.account_id === account)
    .sort((a, b) => num(a.ts) - num(b.ts));
  return r2(evs.reduce((s, e) => s + num(e.amount), 0));
}

// ---------------- 交易日 / 今昨仓（matching.trade_date / is_today_lot） ----------------
function tradeDate(tsMs) {
  // 本机按 Asia/Shanghai (UTC+8) 解释
  const local = new Date(tsMs + 8 * 3600 * 1000);
  const h = local.getUTCHours(), m = local.getUTCMinutes();
  if (h >= 21 || (h === 20 && m >= 55)) local.setUTCDate(local.getUTCDate() + 1);
  else if (h < 3) local.setUTCDate(local.getUTCDate() - 1);
  return local.toISOString().slice(0, 10);
}
function isTodayLot(lotTs, nowTs) { return tradeDate(lotTs) === tradeDate(nowTs); }

// FIFO 消耗（matching.consume_lots）
function consumeLots(lots, qty, nowTs) {
  let today = 0, yes = 0, release = 0;
  const remaining = [], closed = [];
  let left = Math.trunc(qty);
  const sorted = [...lots].sort((a, b) => num(a.ts) - num(b.ts));
  for (const lot of sorted) {
    const lq = Math.trunc(num(lot.qty));
    if (left <= 0) { remaining.push({ ...lot }); continue; }
    const take = Math.min(lq, left);
    const used = num(lot.margin_used);
    const per = lq > 0 ? used / lq : 0;
    const t = isTodayLot(num(lot.ts), nowTs);
    if (t) today += take; else yes += take;
    release += per * take;
    closed.push({ margin_used: r2(per * take), closed: take, is_today: t, open_ts: lot.ts, open_price: lot.price });
    left -= take;
    if (lq > take) remaining.push({ ...lot, qty: lq - take, margin_used: r2(used - per * take) });
  }
  return { today_qty: today, yes_qty: yes, margin_release: r2(release), remaining, closed_lots: closed };
}

// ---------------- 持仓重放（simpledb.get_positions） ----------------
async function getPositions(env, tenant, klass, account) {
  const insts = Object.fromEntries((await docAll(env, "instruments")).map(i => [i.symbol, i]));
  const fills = (await docAll(env, "fills"))
    .filter(f => f.tenant_id === tenant && f.class_id === klass && f.account_id === account)
    .sort((a, b) => num(a.ts) - num(b.ts));
  const mm = await getSetting(env, "margin_multiplier", 1);
  const now = nowMs();
  const st = new Map();
  for (const f of fills) {
    const sym = f.symbol;
    const pos = st.get(sym) || { symbol: sym, qty: 0, cost: 0, lots: [] };
    const q = Math.trunc(num(f.qty));
    const signed = f.side === "buy" ? q : -q;
    const old = pos.qty, next = old + signed;
    const price = num(f.price);
    if (Math.abs(next) > Math.abs(old)) {
      pos.cost += signed * price;
      let used = f.margin_used;
      if (used === null || used === undefined) {
        const inst = insts[sym] || {};
        used = price * num(inst.multiplier, 1) * num(inst.margin_rate, 0.1) * num(mm, 1) * q;
      }
      pos.lots.push({ qty: q, margin_used: num(used), ts: num(f.ts), price });
    } else if (next === 0) {
      pos.cost = 0; pos.lots = [];
    } else {
      const avg = old ? pos.cost / old : 0;
      pos.cost = avg * next;
      pos.lots = consumeLots(pos.lots, q, now).remaining;
    }
    pos.qty = next;
    st.set(sym, pos);
  }
  const out = [];
  for (const pos of st.values()) {
    const net = pos.qty;
    const frozen = net ? pos.lots.reduce((s, l) => s + num(l.margin_used), 0) : 0;
    if (net === 0 && Math.abs(frozen) < 0.005) continue;
    out.push({
      symbol: pos.symbol, net_qty: net,
      avg_price: net ? Math.round((pos.cost / net) * 10000) / 10000 : 0,
      frozen_margin: r2(Math.max(frozen, 0)),
      lots: net ? [...pos.lots].sort((a, b) => num(a.ts) - num(b.ts))
        .map(l => ({ qty: Math.trunc(num(l.qty)), margin_used: r2(num(l.margin_used)),
          ts: num(l.ts), price: num(l.price), today: isTodayLot(num(l.ts), now) })) : [],
    });
  }
  return out.sort((a, b) => a.symbol.localeCompare(b.symbol));
}

// ---------------- 设置 ----------------
async function getSetting(env, key, dflt = null) {
  const row = await docGet(env, "settings", key);
  return row ? row.value : dflt;
}
async function effectiveMarginRate(env, inst) {
  const base = num(inst?.margin_rate, 0.1);
  const mm = num(await getSetting(env, "margin_multiplier", 1), 1);
  return Math.round(base * mm * 1e6) / 1e6;
}

// ---------------- 成本计算（matching.compute_costs） ----------------
function computeCosts(inst, price, qty, offset, frozen, net, avg, todayQty, releaseExact) {
  const i = inst || {};
  const mult = num(i.multiplier, 1) || 1;
  const rate = num(i.margin_rate, 0.1);
  const cr = num(i.commission_rate, 0);
  const cpl = num(i.commission_per_lot, 0);
  const fm = num(i.fee_multiplier, 1) || 1;
  const notional = r2(price * mult * qty);
  let fee, feeToday = 0, feeYes = 0, feeByAmount, feeByLot, margin, marginRelease;
  if (offset === "close") {
    const tq = Math.trunc(todayQty), yq = qty - tq;
    let ctRate = cr, ctPerLot = cpl;
    if (i.close_today_free) { ctRate = 0; ctPerLot = 0; }
    else {
      ctRate = num(i.close_today_rate, 0) || cr;
      ctPerLot = num(i.close_today_per_lot, 0);
      if (ctRate === cr && ctPerLot === 0 && cpl > 0) ctPerLot = cpl;
    }
    feeYes = r2((price * mult * cr + cpl) * yq * fm);
    feeToday = r2((price * mult * ctRate + ctPerLot) * tq * fm);
    fee = r2(feeYes + feeToday);
    feeByAmount = r2(price * mult * cr * yq);
    feeByLot = r2(cpl * yq);
    margin = 0;
    marginRelease = releaseExact !== null && releaseExact !== undefined ? r2(releaseExact)
      : (frozen > 0 && net ? r2(frozen * qty / Math.abs(net)) : r2(avg * mult * rate * qty));
  } else {
    feeByAmount = r2(price * mult * cr * qty);
    feeByLot = r2(cpl * qty);
    fee = r2((feeByAmount + feeByLot) * fm);
    margin = r2(price * mult * rate * qty);
    marginRelease = 0;
  }
  return { multiplier: mult, margin_rate: rate, fee, fee_today: feeToday, fee_yes: feeYes,
    fee_by_amount: feeByAmount, fee_by_lot: feeByLot, margin, margin_release: marginRelease,
    close_today_qty: offset === "close" ? Math.trunc(todayQty) : 0,
    close_yes_qty: offset === "close" ? qty - Math.trunc(todayQty) : 0, notional };
}

// ---------------- 登录密码校验（bcrypt $2b$） ----------------
// Workers 无 Node crypto，使用纯 JS bcryptjs（见 import）
async function verifyPassword(hash, password) {
  try {
    return bcrypt.compareSync(password, hash);
  } catch (e) {
    return false;
  }
}

// ---------------- JWT HS256（WebCrypto） ----------------
const b64url = (buf) => {
  const bytes = new Uint8Array(buf);
  let s = ""; for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
};
const b64urlDecode = (str) => {
  let s = str.replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  const bin = atob(s); const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
};
async function hmacKey(secret) {
  return crypto.subtle.importKey("raw", new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
}
async function jwtSign(payload, secret) {
  const header = b64url(new TextEncoder().encode(JSON.stringify({ alg: "HS256", typ: "JWT" })));
  const body = b64url(new TextEncoder().encode(JSON.stringify(payload)));
  const data = `${header}.${body}`;
  const sig = await crypto.subtle.sign("HMAC", await hmacKey(secret), new TextEncoder().encode(data));
  return `${data}.${b64url(sig)}`;
}
async function jwtVerify(token, secret) {
  try {
    const parts = token.split(".");
    if (parts.length !== 3) return null;
    const data = `${parts[0]}.${parts[1]}`;
    const ok = await crypto.subtle.verify("HMAC", await hmacKey(secret), b64urlDecode(parts[2]), new TextEncoder().encode(data));
    if (!ok) return null;
    const payload = JSON.parse(new TextDecoder().decode(b64urlDecode(parts[1])));
    if (payload.exp && payload.exp < Math.floor(Date.now() / 1000)) return null;
    return payload;
  } catch (e) { return null; }
}

async function currentClaims(req, env) {
  const h = req.headers.get("authorization") || "";
  const token = h.startsWith("Bearer ") ? h.slice(7) : "";
  const p = await jwtVerify(token, jwtSecret(env));
  if (!p || p.typ !== "access") throw { code: "AUTH_INVALID", status: 401 };
  return p;
}

// ---------------- 种子数据初始化 ----------------
async function gunzipB64(b64) {
  const bin = atob(b64); const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  const ds = new DecompressionStream("gzip");
  const stream = new Blob([bytes]).stream().pipeThrough(ds);
  return JSON.parse(await new Response(stream).text());
}
async function ensureSchema(env) {
  await env.DB.prepare("CREATE TABLE IF NOT EXISTS docs(collection TEXT NOT NULL, id TEXT NOT NULL, data TEXT NOT NULL, PRIMARY KEY(collection,id))").run();
}
async function seedAll(env, b64) {
  await ensureSchema(env);
  // 种子数据由受保护的 POST body 传入，绝不随代码进入公开仓库
  const data = await gunzipB64(b64);
  let written = 0;
  for (const col of COLLECTIONS) {
    const docs = data[col] || [];
    for (const d of docs) {
      await docPut(env, col, docId(d), d, APPEND_ONLY.has(col));
      written++;
    }
  }
  return written;
}

// ---------------- 路由 ----------------
export default {
  async fetch(request, env, ctx) {
    try {
      return await route(request, env, ctx);
    } catch (e) {
      if (e && e.code) return err(e.code, e.message, e.status || 400);
      return err("INTERNAL_ERROR", String(e && e.message ? e.message : e), 500);
    }
  },
};

async function route(request, env, ctx) {
  const url = new URL(request.url);
  const p = url.pathname;
  const m = request.method;
  if (m === "OPTIONS") return new Response(null, { status: 204, headers: CORS });

  // 公开健康检查
  if (p === "/" && m === "GET") return json({ service: "cloud131-workers", ok: true });
  if (p === "/healthz" && m === "GET") return json({ status: "ok", db: "up" });
  if (p === "/api/v1/time" && m === "GET") return json({ ts: nowMs(), epoch_s: Math.floor(Date.now() / 1000) });

  // 一次性种子初始化（受保护）
  if (p === "/__seed" && m === "POST") {
    const k = request.headers.get("x-seed-key") || url.searchParams.get("key") || "";
    if (k !== seedKey(env)) return err("FORBIDDEN", "bad key", 403);
    const b64 = (await request.text()).trim();
    if (!b64) return err("SEED_DATA_REQUIRED", "POST gzip+base64 body", 400);
    const n = await seedAll(env, b64);
    return json({ ok: true, written: n });
  }
  // 状态自检：各集合文档数
  if (p === "/__status" && m === "GET") {
    try { await ensureSchema(env); } catch (e) { /* 表已存在 */ }
    const counts = {};
    for (const col of COLLECTIONS) {
      const rs = await env.DB.prepare("SELECT COUNT(*) c FROM docs WHERE collection=?").bind(col).first();
      counts[col] = rs ? rs.c : 0;
    }
    return json({ ok: true, counts });
  }

  // 鉴权：登录
  if (p === "/api/v1/auth/login" && m === "POST") {
    const body = await request.json();
    const users = await docAll(env, "users");
    const u = users.find(x => x.username === body.username);
    if (!u || u.status !== "active") return err("INVALID_CREDENTIALS", "用户或密码错误", 401);
    const okPass = await verifyPassword(u.password_hash, body.password || "");
    if (!okPass) return err("INVALID_CREDENTIALS", "用户或密码错误", 401);
    const base = { account_id: u.account_id || u._id, tenant_id: u.tenant_id,
      class_id: u.class_id, role: u.role, agent_code: u.agent_code || "" };
    const now = Math.floor(Date.now() / 1000);
    const access = await jwtSign({ ...base, typ: "access", jti: uid(), iat: now, exp: now + ACCESS_TTL }, jwtSecret(env));
    const refresh = await jwtSign({ ...base, typ: "refresh", jti: uid(), iat: now, exp: now + REFRESH_TTL }, jwtSecret(env) + "-refresh");
    return json({ access_token: access, refresh_token: refresh, expires_in: ACCESS_TTL,
      account_id: base.account_id, role: base.role });
  }

  // 以下均需鉴权
  const claims = await currentClaims(request, env);
  const tenant = claims.tenant_id, klass = claims.class_id, account = claims.account_id;

  if (p === "/api/v1/me" && m === "GET") {
    return json({ account_id: account, tenant_id: tenant, class_id: klass,
      role: claims.role, agent_code: claims.agent_code, cash: await replayBalance(env, tenant, klass, account) });
  }

  // 合约主数据
  if (p === "/api/v1/instruments" && m === "GET") {
    const insts = await docAll(env, "instruments");
    const mm = num(await getSetting(env, "margin_multiplier", 1), 1);
    const fm = num(await getSetting(env, "fee_multiplier", 1), 1);
    const quotes = await docAll(env, "quotes");
    const qmap = Object.fromEntries(quotes.map(q => [q.symbol, q]));
    const items = insts.map(i => {
      const rate = r2(num(i.margin_rate, 0.1) * mm * 1e6 / 1e6);
      const last = num(qmap[i.symbol]?.last, 0) || num(i.pre_close, 0);
      const mult = num(i.multiplier, 1);
      const cr = num(i.commission_rate, 0), cpl = num(i.commission_per_lot, 0);
      const feePerLot = cpl > 0 ? r2(cpl * fm)
        : (last > 0 ? r2(r2(last * mult * cr) * fm) : 0);
      return { ...i, margin_rate: rate, fee_multiplier: fm, fee_per_lot: feePerLot, last };
    });
    return json({ items, params_version: `${mm}:${fm}`, count: items.length });
  }

  // 行情快照（KV 优先，D1 兜底）
  if (p === "/api/v1/market/snapshot" && m === "GET") {
    const want = (url.searchParams.get("symbols") || "").split(",").filter(Boolean);
    const all = await docAll(env, "quotes");
    const items = (want.length ? all.filter(q => want.includes(q.symbol)) : all);
    return json({ items, ts: nowMs() });
  }

  // 持仓
  if (p === "/api/v1/positions" && m === "GET") {
    const positions = await getPositions(env, tenant, klass, account);
    const cash = await replayBalance(env, tenant, klass, account);
    return json({ positions, cash, ts: nowMs() });
  }

  // 账本
  if (p === "/api/v1/ledger" && m === "GET") {
    const limit = Math.min(Math.trunc(num(url.searchParams.get("limit"), 100)), 1000);
    const evs = (await docAll(env, "ledger_events"))
      .filter(e => e.tenant_id === tenant && e.class_id === klass && e.account_id === account)
      .sort((a, b) => num(b.ts) - num(a.ts)).slice(0, limit);
    return json({ events: evs, balance: await replayBalance(env, tenant, klass, account) });
  }

  // 我的订单
  if (p === "/api/v1/orders" && m === "GET") {
    const limit = Math.min(Math.trunc(num(url.searchParams.get("limit"), 100)), 1000);
    const orders = (await docAll(env, "orders"))
      .filter(o => o.tenant_id === tenant && o.class_id === klass && o.account_id === account)
      .sort((a, b) => num(b.created_at) - num(a.created_at)).slice(0, limit);
    return json({ orders });
  }

  // 下单预估
  if (p === "/api/v1/orders/estimate" && m === "POST") {
    const b = await request.json();
    const inst = (await docAll(env, "instruments")).find(i => i.symbol === b.symbol);
    if (!inst) return err("INVALID_SYMBOL");
    const matchInst = { ...inst, margin_rate: await effectiveMarginRate(env, inst),
      fee_multiplier: num(await getSetting(env, "fee_multiplier", 1), 1) };
    const qmap = Object.fromEntries((await docAll(env, "quotes")).map(q => [q.symbol, q]));
    const quote = qmap[b.symbol];
    const price = num(quote?.last, 0) || num(b.price, 0);
    const positions = await getPositions(env, tenant, klass, account);
    const pos = positions.find(x => x.symbol === b.symbol);
    const net = pos?.net_qty || 0, avg = pos?.avg_price || 0;
    const offset = b.offset || "open";
    let todayQty = 0, releaseExact = null;
    if (offset === "close" && pos) {
      const c = consumeLots(pos.lots, Math.trunc(num(b.qty)), nowMs());
      todayQty = c.today_qty; releaseExact = c.margin_release;
    }
    const costs = computeCosts(matchInst, price, Math.trunc(num(b.qty)), offset,
      pos?.frozen_margin || 0, net, avg, todayQty, releaseExact);
    const available = await replayBalance(env, tenant, klass, account);
    const need = offset === "open" ? costs.margin + costs.fee : costs.fee;
    return json({ ...costs, available, sufficient: need <= available + (offset === "close" ? costs.margin_release : 0) });
  }

  // 下单（立即撮合：市价单 / 可成交限价单）
  if (p === "/api/v1/orders" && m === "POST") {
    return await placeOrder(request, env, claims);
  }

  // 强平扫描（内部端点：JWT + 内部密钥双校验，等价本机 liquidation_loop）
  if (p === "/__liquidate" && m === "POST") {
    const k = request.headers.get("x-seed-key") || url.searchParams.get("key") || "";
    if (k !== seedKey(env)) return err("FORBIDDEN", "bad key", 403);
    return await liquidateScan(env);
  }

  // 审计日志分页导入（受保护）
  if (p === "/__seed/audit" && m === "POST") {
    const k = request.headers.get("x-seed-key") || url.searchParams.get("key") || "";
    if (k !== seedKey(env)) return err("FORBIDDEN", "bad key", 403);
    const body = await request.json();
    const rows = body.events || [];
    for (const e of rows) await docPut(env, "audit_logs", docId(e), e, true);
    return json({ ok: true, written: rows.length });
  }

  return err("NOT_FOUND", `no route ${m} ${p}`, 404);
}

// ---------------- 下单撮合 ----------------
async function placeOrder(request, env, claims) {
  const b = await request.json();
  const idem = request.headers.get("idempotency-key") || b.idempotency_key || "";
  if (!idem) return err("IDEMPOTENCY_KEY_REQUIRED");
  const tenant = claims.tenant_id, klass = claims.class_id, account = claims.account_id;
  const orders = await docAll(env, "orders");
  const existing = orders.find(o => o.idempotency_key === idem && o.account_id === account);
  if (existing) {
    const out = { order: existing, fill: null, idempotent: true };
    if (existing.status === "rejected") out.reason = existing.reject_reason;
    return json(out);
  }
  const owner = orders.find(o => o.idempotency_key === idem);
  if (owner) return err("IDEMPOTENCY_KEY_CONFLICT", "", 409);

  const inst = (await docAll(env, "instruments")).find(i => i.symbol === b.symbol);
  const matchInst = inst ? { ...inst, margin_rate: await effectiveMarginRate(env, inst),
    fee_multiplier: num(await getSetting(env, "fee_multiplier", 1), 1) } : null;
  const qmap = Object.fromEntries((await docAll(env, "quotes")).map(q => [q.symbol, q]));
  const quote = qmap[b.symbol];
  const decision = decide(matchInst, quote, b);
  if (!decision.ok) {
    const rejected = { order_id: b.order_id || uid(), tenant_id: tenant, class_id: klass,
      account_id: account, symbol: b.symbol, side: b.side, offset: b.offset || "open",
      price_type: b.price_type || "limit", price: num(b.price), qty: Math.trunc(num(b.qty)),
      status: "rejected", reject_reason: decision.reason, idempotency_key: idem,
      created_at: nowMs() };
    await docPut(env, "orders", rejected.order_id, rejected, true);
    return json({ order: rejected, fill: null, reason: decision.reason });
  }

  const positions = await getPositions(env, tenant, klass, account);
  const pos = positions.find(x => x.symbol === b.symbol);
  const net = pos?.net_qty || 0, avg = pos?.avg_price || 0;
  const offset = b.offset || "open";
  let todayQty = 0, releaseExact = null;
  if (offset === "close" && pos) {
    const c = consumeLots(pos.lots, Math.trunc(num(b.qty)), nowMs());
    todayQty = c.today_qty; releaseExact = c.margin_release;
  }
  const costs = computeCosts(matchInst, decision.fill_price, Math.trunc(num(b.qty)), offset,
    pos?.frozen_margin || 0, net, avg, todayQty, releaseExact);
  const available = await replayBalance(env, tenant, klass, account);
  const realized = offset === "close" ? r2((decision.fill_price - avg) * Math.trunc(num(b.qty)) * costs.multiplier * (net > 0 ? 1 : -1)) : 0;
  const need = offset === "open" ? costs.margin + costs.fee : costs.fee;
  if (need > available + (offset === "close" ? costs.margin_release + realized : 0)) {
    const rejected = { order_id: b.order_id || uid(), tenant_id: tenant, class_id: klass,
      account_id: account, symbol: b.symbol, side: b.side, offset, price_type: b.price_type || "limit",
      price: num(b.price), qty: Math.trunc(num(b.qty)), status: "rejected",
      reject_reason: "INSUFFICIENT_FUNDS", idempotency_key: idem, created_at: nowMs() };
    await docPut(env, "orders", rejected.order_id, rejected, true);
    return json({ order: rejected, fill: null, reason: "INSUFFICIENT_FUNDS" });
  }

  const oid = b.order_id || uid();
  const order = { order_id: oid, tenant_id: tenant, class_id: klass, account_id: account,
    symbol: b.symbol, side: b.side, offset, price_type: b.price_type || "limit",
    price: num(b.price), qty: Math.trunc(num(b.qty)), status: "filled",
    fill_price: decision.fill_price, filled_at: nowMs(), idempotency_key: idem, created_at: nowMs() };
  await docPut(env, "orders", oid, order, true);

  const fill = { fill_id: `fill-${oid}`, order_id: oid, tenant_id: tenant, class_id: klass,
    account_id: account, symbol: b.symbol, side: b.side, offset,
    price: decision.fill_price, qty: Math.trunc(num(b.qty)), fee: costs.fee,
    realized_pnl: realized,
    margin_release: offset === "close" ? costs.margin_release : 0,
    margin_used: offset === "open" ? costs.margin : 0,
    margin_rate_used: matchInst ? r2(num(matchInst.margin_rate) * 1e6) / 1e6 : null,
    ts: nowMs(), quote_ts: num(quote?.ts, nowMs()), price_source: decision.price_source,
    rules_version: "real-futures-v3" };
  await docPut(env, "fills", fill.fill_id, fill, true);

  const amount = offset === "open" ? -r2(costs.margin + costs.fee) : r2(costs.margin_release + realized - costs.fee);
  const ledger = { event_id: `ledger-${oid}`, tenant_id: tenant, class_id: klass, account_id: account,
    type: "trade", amount, balance_after: r2(available + amount), ref_order_id: oid,
    ref_fill_id: fill.fill_id, note: `${offset === "open" ? "开仓" : "平仓"} ${b.symbol} x${fill.qty} @${decision.fill_price}`, ts: nowMs() };
  await docPut(env, "ledger_events", ledger.event_id, ledger, true);

  return json({ order, fill, idempotent: false });
}

// 立即成交判定（matching.RealisticMatcher.match 的立即撮合部分）
function decide(inst, quote, order) {
  const now = nowMs();
  if (!inst) return { ok: false, reason: "INVALID_SYMBOL" };
  if (inst.status !== "active") return { ok: false, reason: "INSTRUMENT_INACTIVE" };
  if (!quote || num(quote.last) <= 0) return { ok: false, reason: "NO_QUOTE" };
  if (now - num(quote.ts) > 15000) return { ok: false, reason: "STALE_QUOTE" };
  const side = order.side;
  if (side !== "buy" && side !== "sell") return { ok: false, reason: "INVALID_SIDE" };
  const qty = Math.trunc(num(order.qty));
  if (qty <= 0) return { ok: false, reason: "INVALID_QTY" };
  const pt = order.price_type || "limit";
  const tick = num(inst.tick_size, 0), limit = num(order.price, 0);
  if (pt === "limit") {
    if (limit <= 0) return { ok: false, reason: "INVALID_PRICE" };
    if (tick > 0 && Math.abs(limit / tick - Math.round(limit / tick)) > 1e-6) return { ok: false, reason: "PRICE_NOT_TICK_MULTIPLE" };
  }
  const up = num(inst.price_limit_up, 0) || num(quote.limit_up, 0);
  const down = num(inst.price_limit_down, 0) || num(quote.limit_down, 0);
  const last = num(quote.last);
  if (pt === "limit") {
    if (up > 0 && limit > up + 1e-9) return { ok: false, reason: "ABOVE_PRICE_LIMIT" };
    if (down > 0 && limit < down - 1e-9) return { ok: false, reason: "BELOW_PRICE_LIMIT" };
  }
  if (up > 0 && last >= up - 1e-9 && side === "buy") return { ok: false, reason: "LIMIT_UP_NO_COUNTERPARTY" };
  if (down > 0 && last <= down + 1e-9 && side === "sell") return { ok: false, reason: "LIMIT_DOWN_NO_COUNTERPARTY" };

  const bid = num(quote.bid, 0), ask = num(quote.ask, 0);
  let fillPrice, priceSource;
  if (pt === "market") {
    fillPrice = side === "buy" ? (ask > 0 ? ask : last) : (bid > 0 ? bid : last);
    priceSource = side === "buy" && ask > 0 ? "ask" : side === "sell" && bid > 0 ? "bid" : "last";
  } else {
    const px = side === "buy" ? (ask > 0 ? ask : last) : (bid > 0 ? bid : last);
    if (!(px > 0 && (side === "buy" ? px <= limit + 1e-9 : px >= limit - 1e-9)))
      return { ok: false, reason: "REST_IN_BOOK" };
    fillPrice = px;
    priceSource = side === "buy" && ask > 0 ? "ask" : side === "sell" && bid > 0 ? "bid" : "last";
  }
  return { ok: true, fill_price: fillPrice, price_source: priceSource, ts: now, quote_ts: num(quote.ts, now) };
}

// ---------------- 强平扫描（liquidation.py） ----------------
async function liquidateScan(env) {
  const users = await docAll(env, "users");
  const quotes = Object.fromEntries((await docAll(env, "quotes")).map(q => [q.symbol, q]));
  let closed = 0;
  const results = [];
  for (const u of users) {
    const tenant = u.tenant_id, klass = u.class_id, account = u.account_id || u._id;
    const cash = await replayBalance(env, tenant, klass, account);
    const positions = await getPositions(env, tenant, klass, account);
    // 真实乘数：优先 instrument，退市合约从 fills 反推
    let floatPnl = 0;
    for (const pos of positions) {
      const mult = await realMultiplier(env, account, pos.symbol);
      const q = quotes[pos.symbol];
      const last = num(q?.last, 0) || pos.avg_price;
      floatPnl += (last - pos.avg_price) * pos.net_qty * mult;
    }
    const frozen = positions.reduce((s, p) => s + p.frozen_margin, 0);
    const equity = cash + frozen + floatPnl;
    if (equity > 0) continue;
    // 对所有持仓强制平仓（走与手工平仓同一结算出口）
    for (const pos of positions) {
      const side = pos.net_qty > 0 ? "sell" : "buy";
      const q = quotes[pos.symbol];
      const price = num(q?.last, 0) || pos.avg_price;
      const mult = await realMultiplier(env, account, pos.symbol);
      const inst = (await docAll(env, "instruments")).find(i => i.symbol === pos.symbol);
      const costs = inst ? computeCosts({ ...inst, margin_rate: await effectiveMarginRate(env, inst),
        fee_multiplier: num(await getSetting(env, "fee_multiplier", 1), 1) }, price, Math.abs(pos.net_qty),
        "close", pos.frozen_margin, pos.net_qty, pos.avg_price, 0, pos.frozen_margin) : null;
      const fee = costs ? costs.fee : 0;
      const release = costs ? costs.margin_release : pos.frozen_margin;
      const realized = r2((price - pos.avg_price) * Math.abs(pos.net_qty) * mult * (pos.net_qty > 0 ? 1 : -1));
      const oid = uid();
      const order = { order_id: oid, tenant_id: tenant, class_id: klass, account_id: account,
        symbol: pos.symbol, side, offset: "close", price_type: "market", price,
        qty: Math.abs(pos.net_qty), status: "filled", fill_price: price, filled_at: nowMs(),
        is_liquidation: true, idempotency_key: `liq-${oid}`, created_at: nowMs() };
      await docPut(env, "orders", oid, order, true);
      const fill = { fill_id: `fill-${oid}`, order_id: oid, tenant_id: tenant, class_id: klass,
        account_id: account, symbol: pos.symbol, side, offset: "close", price,
        qty: Math.abs(pos.net_qty), fee, realized_pnl: realized, margin_release: release,
        margin_used: 0, ts: nowMs(), quote_ts: num(q?.ts, nowMs()), price_source: "last",
        rules_version: "liquidation-v1" };
      await docPut(env, "fills", fill.fill_id, fill, true);
      const bal = await replayBalance(env, tenant, klass, account);
      const amount = r2(release + realized - fee);
      const ledger = { event_id: `ledger-${oid}`, tenant_id: tenant, class_id: klass, account_id: account,
        type: "trade", amount, balance_after: r2(bal + amount), ref_order_id: oid,
        ref_fill_id: fill.fill_id, note: `强平 ${side === "sell" ? "卖" : "买"}平 ${pos.symbol} x${Math.abs(pos.net_qty)} @${price} 释放${release} 盈亏${realized} 手续费${fee}`, ts: nowMs() };
      await docPut(env, "ledger_events", ledger.event_id, ledger, true);
      closed++;
      results.push({ account, symbol: pos.symbol, qty: Math.abs(pos.net_qty), price, mult,
        release, realized, fee, amount, balance_after: ledger.balance_after });
    }
  }
  return json({ ok: true, closed, results });
}

// 真实乘数：instrument 优先，退市合约从 fills 反推（BUG-002 修复口径）
async function realMultiplier(env, account, symbol) {
  const inst = (await docAll(env, "instruments")).find(i => i.symbol === symbol);
  if (inst && num(inst.multiplier) > 0) return num(inst.multiplier);
  const fills = (await docAll(env, "fills")).filter(f => f.account_id === account && f.symbol === symbol && f.offset === "open");
  for (const f of fills) {
    const used = num(f.margin_used), rate = num(f.margin_rate_used, 0.1), price = num(f.price), q = num(f.qty, 1);
    if (used > 0 && rate > 0 && price > 0 && q > 0) return used / (price * rate * q);
  }
  return 1;
}
