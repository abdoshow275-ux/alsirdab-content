const SRC = "https://drive.google.com/uc?export=download&id=1J-jpQseIXpiT9NFD9RUdQTAlQMDjIfDD";
let cached = null; let cachedAt = 0;
function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), { status, headers: { "content-type": "application/json; charset=utf-8" } });
}
async function hashPass(password, salt) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt: enc.encode(salt), iterations: 100000, hash: "SHA-256" }, key, 256);
  return [...new Uint8Array(bits)].map(b => b.toString(16).padStart(2, "0")).join("");
}
function normContact(c) { return String(c || "").trim().toLowerCase(); }
function clientIp(request) { return request.headers.get("cf-connecting-ip") || ""; }
async function isIpBanned(request, env) {
  const ip = clientIp(request);
  if (!ip) return false;
  const row = await env.DB.prepare("SELECT id FROM bans WHERE ip = ?").bind(ip).first();
  return !!row;
}
async function isUserBanned(env, userId, contact) {
  const row = await env.DB.prepare("SELECT id FROM bans WHERE user_id = ? OR (contact IS NOT NULL AND contact = ?)").bind(userId || -1, contact || "").first();
  return !!row;
}
async function banIpForUser(request, env, user) {
  const ip = clientIp(request);
  if (ip) await env.DB.prepare("INSERT OR IGNORE INTO bans (user_id, contact, ip) VALUES (?, ?, ?)").bind(user.id, user.contact, ip).run();
}
function bannedResponse(path) {
  if (path.startsWith("/api/")) return json({ error: "الحساب ده محظور من دخول المنصة" }, 403);
  return new Response("الحساب ده محظور من دخول المنصة", { status: 403, headers: { "content-type": "text/plain; charset=utf-8" } });
}

/* ---------- forgot password: email code ---------- */
function normEmail(e) { return String(e || "").trim().toLowerCase(); }
function isValidEmail(e) { return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(normEmail(e)); }
let emailColsReady = false;
async function ensureEmailColumns(env) {
  if (emailColsReady) return;
  try {
    const info = await env.DB.prepare("PRAGMA table_info(users)").all();
    const cols = (info.results || []).map(r => r.name);
    if (!cols.includes("email"))
      await env.DB.prepare("ALTER TABLE users ADD COLUMN email TEXT").run();
    await env.DB.prepare("CREATE TABLE IF NOT EXISTS password_reset_codes (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, code_hash TEXT NOT NULL, salt TEXT NOT NULL, expires_at INTEGER NOT NULL, attempts INTEGER DEFAULT 0, used INTEGER DEFAULT 0, created_at TEXT DEFAULT CURRENT_TIMESTAMP)").run();
    await env.DB.prepare("CREATE TABLE IF NOT EXISTS password_reset_requests (id INTEGER PRIMARY KEY AUTOINCREMENT, ip TEXT, email TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP)").run();
  } catch (e) {
    /* D1 daily write quota exhausted: schema already exists, keep serving reads */
  }
  emailColsReady = true;
}
async function sendResetEmail(env, toEmail, code) {
  const from = env.EMAIL_FROM || "";
  const subject = "كود إعادة تعيين كلمة السر — سِرْدَاب التَّمريض";
  const text = "كود إعادة تعيين كلمة السر بتاعك في منصة سِرْدَاب التَّمريض هو: " + code
    + "\nالكود صالح لمدة 10 دقايق بس. لو ما طلبتش الكود ده، تجاهل الإيميل وكلمة سرك زي ما هي.";
  // Cloudflare Email Sending binding (needs a sending domain on the account)
  if (env.EMAIL && typeof env.EMAIL.send === "function" && from) {
    await env.EMAIL.send({ from, to: toEmail, subject, text });
    return true;
  }
  // Resend (needs RESEND_API_KEY + EMAIL_FROM secrets)
  if (env.RESEND_API_KEY && from) {
    const r = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: { "Authorization": "Bearer " + env.RESEND_API_KEY, "Content-Type": "application/json" },
      body: JSON.stringify({ from, to: [toEmail], subject, text })
    });
    if (!r.ok) throw new Error("resend " + r.status);
    return true;
  }
  // Brevo (needs BREVO_API_KEY + EMAIL_FROM secrets)
  if (env.BREVO_API_KEY && from) {
    const r = await fetch("https://api.brevo.com/v3/smtp/email", {
      method: "POST",
      headers: { "api-key": env.BREVO_API_KEY, "Content-Type": "application/json" },
      body: JSON.stringify({ sender: { email: from, name: "سرداب التمريض" }, to: [{ email: toEmail }], subject, textContent: text })
    });
    if (!r.ok) throw new Error("brevo " + r.status);
    return true;
  }
  return false; // no email provider configured on the Worker
}
/* ---------- KV overflow accounts ----------
   D1 free plan allows 100k rows written/day per account. When that quota is
   exhausted (2026-12-25 exam eve), new registrations and sessions fall back
   to Workers KV (separate free quota: 1,000 writes/day) so signup keeps
   working. Overflow users are migrated into D1 automatically on their first
   login after the quota resets (00:00 UTC). Existing D1 data is untouched. */
function overflowId(email) {
  let h = 5381;
  const s = String(email || "");
  for (let i = 0; i < s.length; i++) h = ((h << 5) + h + s.charCodeAt(i)) >>> 0;
  return -(h % 1000000000) - 1;
}
async function kvGetJson(env, key) {
  if (!env.OVERFLOW) return null;
  try {
    const v = await env.OVERFLOW.get(key);
    return v ? JSON.parse(v) : null;
  } catch (e) { return null; }
}
async function kvOverflowUser(env, email) {
  const u = await kvGetJson(env, "user:" + normEmail(email));
  if (!u) return null;
  u.id = overflowId(u.email);
  u.overflow = 1;
  return u;
}
async function kvCreateSession(env, user) {
  const token = crypto.randomUUID() + crypto.randomUUID();
  await env.OVERFLOW.put("session:" + token, JSON.stringify({
    id: user.id, name: user.name, contact: user.contact,
    email: user.email || null, overflow: user.overflow ? 1 : 0
  }), { expirationTtl: 30 * 24 * 3600 });
  return token;
}
async function createSession(env, user) {
  const token = crypto.randomUUID() + crypto.randomUUID();
  try {
    await env.DB.prepare("INSERT INTO sessions (token, user_id) VALUES (?, ?)").bind(token, user.id).run();
    return token;
  } catch (e) {
    if (!env.OVERFLOW) throw e;
    return kvCreateSession(env, user);
  }
}
async function migrateOverflowUser(env, kvUser) {
  /* Returns the D1 user row if migration succeeded, else null. */
  try {
    const ins = await env.DB.prepare("INSERT INTO users (name, contact, pass_hash, salt, email) VALUES (?, ?, ?, ?, ?)")
      .bind(kvUser.name, kvUser.contact, kvUser.pass_hash, kvUser.salt, kvUser.email).run();
    const id = ins.meta.last_row_id;
    try {
      const prog = await kvGetJson(env, "progress:" + kvUser.email);
      if (prog) await env.DB.prepare("INSERT INTO progress (user_id, data, updated_at) VALUES (?, ?, CURRENT_TIMESTAMP) ON CONFLICT(user_id) DO UPDATE SET data = excluded.data, updated_at = CURRENT_TIMESTAMP").bind(id, JSON.stringify(prog)).run();
    } catch (e) {}
    try { await env.OVERFLOW.delete("user:" + kvUser.email); } catch (e) {}
    try { await env.OVERFLOW.delete("progress:" + kvUser.email); } catch (e) {}
    return { id, name: kvUser.name, contact: kvUser.contact, email: kvUser.email };
  } catch (e) { return null; }
}
async function authUser(request, env) {
  const h = request.headers.get("authorization") || "";
  const token = h.replace(/^Bearer\s+/i, "");
  if (!token) return null;
  await ensureEmailColumns(env);
  try {
    const row = await env.DB.prepare("SELECT u.id, u.name, u.contact, u.email FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token = ? AND NOT EXISTS (SELECT 1 FROM bans b WHERE b.user_id = u.id OR b.contact = u.contact)").bind(token).first();
    if (row) return row;
  } catch (e) {}
  const kvSession = await kvGetJson(env, "session:" + token);
  if (kvSession && !(await isUserBanned(env, kvSession.overflow ? null : kvSession.id, kvSession.contact).catch(() => false)))
    return kvSession;
  return null;
}
/* ---------- Web Push (VAPID + RFC 8291 aes128gcm) ---------- */
function b64urlToBytes(s) {
  s = String(s).replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  const bin = atob(s); const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function bytesToB64url(bytes) {
  let bin = ""; const b = new Uint8Array(bytes);
  for (let i = 0; i < b.length; i++) bin += String.fromCharCode(b[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function concatBytes(parts) {
  let len = 0; parts.forEach(p => len += p.length);
  const out = new Uint8Array(len); let off = 0;
  parts.forEach(p => { out.set(p, off); off += p.length; });
  return out;
}
async function hmacSha256(keyBytes, dataBytes) {
  const key = await crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, dataBytes));
}
async function hkdfExpand(prk, info, length) {
  const out = []; let prev = new Uint8Array(0); let counter = 1; let total = 0;
  while (total < length) {
    prev = await hmacSha256(prk, concatBytes([prev, info, new Uint8Array([counter++])]));
    out.push(prev); total += prev.length;
  }
  return concatBytes(out).slice(0, length);
}
async function vapidJwt(env, endpoint) {
  const enc = new TextEncoder();
  const aud = new URL(endpoint).origin;
  const header = bytesToB64url(enc.encode(JSON.stringify({ typ: "JWT", alg: "ES256" })));
  const payload = bytesToB64url(enc.encode(JSON.stringify({
    aud, exp: Math.floor(Date.now() / 1000) + 12 * 3600,
    sub: env.VAPID_SUBJECT || "mailto:alsirdab@alsirdab.workers.dev"
  })));
  const unsigned = header + "." + payload;
  const jwk = JSON.parse(env.VAPID_PRIVATE_JWK);
  const key = await crypto.subtle.importKey("jwk", jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, enc.encode(unsigned));
  return unsigned + "." + bytesToB64url(sig);
}
async function encryptPushPayload(sub, plaintext) {
  const enc = new TextEncoder();
  const uaPublic = b64urlToBytes(sub.keys.p256dh);
  const authSecret = b64urlToBytes(sub.keys.auth);
  const asKeys = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const asPublic = new Uint8Array(await crypto.subtle.exportKey("raw", asKeys.publicKey));
  const uaKey = await crypto.subtle.importKey("raw", uaPublic, { name: "ECDH", namedCurve: "P-256" }, false, []);
  const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: uaKey }, asKeys.privateKey, 256));
  const prk = await hmacSha256(authSecret, shared);
  const keyInfo = concatBytes([enc.encode("WebPush: info"), new Uint8Array([0]), uaPublic, asPublic]);
  const ikm = await hkdfExpand(prk, keyInfo, 32);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const prk2 = await hmacSha256(salt, ikm);
  const cek = await hkdfExpand(prk2, concatBytes([enc.encode("Content-Encoding: aes128gcm"), new Uint8Array([0])]), 16);
  const nonce = await hkdfExpand(prk2, concatBytes([enc.encode("Content-Encoding: nonce"), new Uint8Array([0])]), 12);
  const padded = concatBytes([enc.encode(plaintext), new Uint8Array([2])]);
  const aesKey = await crypto.subtle.importKey("raw", cek, { name: "AES-GCM" }, false, ["encrypt"]);
  const cipher = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, aesKey, padded));
  const rs = new Uint8Array(4); new DataView(rs.buffer).setUint32(0, 4096);
  return concatBytes([salt, rs, new Uint8Array([asPublic.length]), asPublic, cipher]);
}
async function sendPush(env, sub, payloadObj) {
  const body = await encryptPushPayload(sub, JSON.stringify(payloadObj));
  const jwt = await vapidJwt(env, sub.endpoint);
  const res = await fetch(sub.endpoint, {
    method: "POST",
    headers: {
      "Authorization": "vapid t=" + jwt + ", k=" + env.VAPID_PUBLIC_KEY,
      "Content-Encoding": "aes128gcm",
      "Content-Type": "application/octet-stream",
      "TTL": "86400",
      "Urgency": "high"
    },
    body
  });
  return res.status;
}
async function ensurePushTable(env) {
  await env.DB.prepare("CREATE TABLE IF NOT EXISTS push_subscriptions (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, endpoint TEXT NOT NULL UNIQUE, p256dh TEXT NOT NULL, auth TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP, updated_at TEXT DEFAULT CURRENT_TIMESTAMP)").run();
}

/* ---------- lecture comments + daily study reminder ---------- */
async function ensureCommentsTable(env) {
  await env.DB.prepare("CREATE TABLE IF NOT EXISTS comments (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, lecture_key TEXT NOT NULL, body TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP)").run();
  await env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_comments_lecture ON comments (lecture_key, id)").run();
}
const EXAMS = [
  { name: "إدارة تمريض نظري", iso: "2026-12-26T14:00:00+02:00" },
  { name: "إدارة موارد بشرية", iso: "2026-12-29T10:00:00+02:00" },
  { name: "تمريض صحة مجتمع", iso: "2027-01-03T10:00:00+02:00" },
  { name: "إنجليزي 4", iso: "2027-01-10T10:00:00+02:00" },
  { name: "Epidemiology", iso: "2027-01-12T10:00:00+02:00" },
  { name: "Alternative Therapies", iso: "2027-01-14T10:00:00+02:00" },
  { name: "قضايا مجتمعية", iso: "2027-01-16T10:00:00+02:00" }
];
async function sendDailyReminders(env) {
  const now = new Date();
  const cairoHour = Number(new Intl.DateTimeFormat("en-GB", { timeZone: "Africa/Cairo", hour: "numeric", hour12: false }).format(now)) % 24;
  const next = EXAMS.map(e => ({ name: e.name, at: new Date(e.iso).getTime() }))
    .filter(e => e.at > now.getTime()).sort((a, b) => a.at - b.at)[0];
  if (!next) return { sent: 0, reason: "no upcoming exam" };
  const days = Math.max(0, Math.ceil((next.at - now.getTime()) / 86400000));
  await ensurePushTable(env);
  const rows = await env.DB.prepare(
    "SELECT ps.*, p.data AS progress_data FROM push_subscriptions ps LEFT JOIN progress p ON p.user_id = ps.user_id"
  ).all();
  let sent = 0, failed = 0, skipped = 0;
  for (const r of (rows.results || [])) {
    let rem = null;
    try { rem = r.progress_data ? (JSON.parse(r.progress_data).reminder || null) : null; } catch (e) {}
    if (!rem || !rem.enabled || Number(rem.hour) !== cairoHour) { skipped++; continue; }
    const body = days <= 1
      ? "امتحان " + next.name + " بكرة! راجع غلطاتك وأهم النقاط على المنصة دلوقتي."
      : "فاضل " + days + " يوم على امتحان " + next.name + ". تعالا بينا نذاكر، مفيش وقت.";
    try {
      const status = await sendPush(env,
        { endpoint: r.endpoint, keys: { p256dh: r.p256dh, auth: r.auth } },
        { title: "تذكير مذاكرة — سرداب التمريض", body, url: "/" });
      if (status >= 200 && status < 300) sent++;
      else if (status === 404 || status === 410) {
        await env.DB.prepare("DELETE FROM push_subscriptions WHERE id = ?").bind(r.id).run(); failed++;
      } else failed++;
    } catch (e) { failed++; }
  }
  return { sent, failed, skipped, cairoHour };
}

const SW_CODE = `
self.addEventListener("install", function(e){ self.skipWaiting(); });
self.addEventListener("activate", function(e){ e.waitUntil(self.clients.claim()); });
self.addEventListener("push", function(e){
  var data = { title: "سرداب التمريض", body: "فيه جديد على المنصة، تعالا بينا نذاكر", url: "/" };
  try { if (e.data) data = Object.assign(data, e.data.json()); } catch(err) {}
  e.waitUntil(self.registration.showNotification(data.title, {
    body: data.body, icon: "/icon-192.png", badge: "/icon-192.png",
    dir: "rtl", lang: "ar", data: { url: data.url || "/" },
    vibrate: [200, 100, 200]
  }));
});
self.addEventListener("notificationclick", function(e){
  e.notification.close();
  var url = (e.notification.data && e.notification.data.url) || "/";
  e.waitUntil(clients.matchAll({ type: "window", includeUncontrolled: true }).then(function(list){
    for (var i = 0; i < list.length; i++) {
      if ("focus" in list[i]) { list[i].navigate(url); return list[i].focus(); }
    }
    return clients.openWindow(url);
  }));
});
`;
const ICON_B64 = {i512:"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", i192:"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", i180:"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", i32:"/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAgFBgcGBQgHBgcJCAgJDBMMDAsLDBgREg4THBgdHRsYGxofIywlHyEqIRobJjQnKi4vMTIxHiU2OjYwOiwwMTD/2wBDAQgJCQwKDBcMDBcwIBsgMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDD/wgARCAAgACADASIAAhEBAxEB/8QAGAAAAwEBAAAAAAAAAAAAAAAAAwQFAgb/xAAXAQEBAQEAAAAAAAAAAAAAAAABAwAE/9oADAMBAAIQAxAAAAHjnsU3lnJUwJmtDPK9FdMOP//EABwQAAICAwEBAAAAAAAAAAAAAAECAAMEERIhIv/aAAgBAQABBQJRFp+Xp0CJjgdnq5NlTkqA9RChO4TaUyChqVwFS31nhYc//8QAGBEAAwEBAAAAAAAAAAAAAAAAAAERQWH/2gAIAQMBAT8BmnUKFUh//8QAGBEBAQEBAQAAAAAAAAAAAAAAAQACQTH/2gAIAQIBAT8BXkPG0MZfb//EACIQAAECBgIDAQAAAAAAAAAAAAEAAhESISIxURBBMmGxcf/aAAgBAQAGPwJTOo36pm3M3xd4ipTXm7IIHSi3P1WiDTUDSuAcNKMop1LCCrOGaAUO2YPpYB/Vc6I0cLyJ4//EACEQAQACAQQCAwEAAAAAAAAAAAEAESExQVFhcZGBocHR/9oACAEBAAE/IbI1PPv0OZmfobdPDKo0pvcKitZFY0GcGxT9SrEptw4TiNWqly6OaloQau/caB5g1tfJ/WGKuwYvg3ruAyaZyK8fDfuUgQ6108RzIfDZ+prbzuIQr0H7P//aAAwDAQACAAMAAAAQOhu7/8QAHBEBAAIBBQAAAAAAAAAAAAAAAQARkSExYdHw/9oACAEDAQE/ENRfGO4BUmKF9zLFun//xAAZEQADAAMAAAAAAAAAAAAAAAAAARExYfD/2gAIAQIBAT8Qm4GUGK0u0ULA/8QAHxABAQACAgMBAQEAAAAAAAAAAREAITFBUWFxgZGh/9oACAEBAAE/ELjJy2eJjkeV80dpjIBHXJfA8/TT0ub2TG1BggWL1WH7rCAYp4wPhZw4p94A8LaidgeUcj173idk3UOK75/mCU0O0Y6oSTfLv/cAR5jcoTYgdq7WIXAzQT4IKQQj9JWuOYFrW7b8I9A6yXJm60XaE0jEcXzlXcPo0PRPGVgqq6HqFhqcGoTNYca2r5Xy6z//2Q=="};
function iconResponse(b64){const bin=atob(b64);const bytes=new Uint8Array(bin.length);for(let i=0;i<bin.length;i++)bytes[i]=bin.charCodeAt(i);return new Response(bytes,{headers:{"content-type":"image/jpeg","cache-control":"public, max-age=604800, immutable"}});}

const SYN = {"توظيف":"staffing recruitment selection","تعيين":"staffing selection","استقطاب":"recruitment","اختيار":"selection","مقابلة":"interview selection","رقابة":"controlling control","تحكم":"controlling","قيادة":"leadership","تخطيط":"planning","تنظيم":"organizing","توجيه":"directing","قرار":"decision","مشكلة":"problem solving","صراع":"conflict","ضغط":"stress","توتر":"stress","وقت":"time management","مقالي":"staffing recruitment selection essay","غلط":"mistake wrong","غلطتي":"mistake wrong","تدريب":"training questions","أسئلة":"questions","اسئلة":"questions","امتحان":"exam questions","دكتورة":"lecturer important","مهم":"important"};
function aiTokens(text){
  let t=String(text||"").toLowerCase();
  for(const k in SYN){ if(t.includes(k)) t+=" "+SYN[k]; }
  const stop=new Set(["the","and","for","with","what","which","from","that","this","are","is","of","to","in","a","an","on","by","اشرحلي","اشرح","ايه","إيه","يعني","عاوز","عايز","محاضرة","سؤال","أسئلة","اسئلة","في","من","على","عن","ما","هو","هي","دي","ده","كده","ببساطة","للامتحان","اعملي","اعمل","هات","قول","قولي"]);
  return [...new Set(t.split(/[^a-z0-9\u0600-\u06FF]+/).filter(x=>x.length>2&&!stop.has(x)))];
}
function aiScore(text,tokens,boost){
  const low=text.toLowerCase(); let sc=boost||0;
  for(const tok of tokens){ let i=low.indexOf(tok); let c=0; while(i>=0&&c<4){sc+=tok.length>5?3:2;c++;i=low.indexOf(tok,i+tok.length);} }
  return sc;
}
async function aiContext(env,query){
  const tokens=aiTokens(query).slice(0,14);
  const lectures=["introduction","planning","time management","organizing","staffing","recruitment","selection","directing","leadership","controlling","decision making","problem solving","conflict","stress"];
  const wanted=lectures.filter(l=>query.toLowerCase().includes(l));
  let rows=[];
  try{
    if(tokens.length){
      const where=tokens.map(()=>"text LIKE ?").join(" OR ");
      const r=await env.DB.prepare(`SELECT kind,lecture,ref,text FROM ai_chunks WHERE ${where} LIMIT 120`).bind(...tokens.map(t=>"%"+t+"%")).all();
      rows=r.results||[];
    }
    if(wanted.length){
      const r2=await env.DB.prepare(`SELECT kind,lecture,ref,text FROM ai_chunks WHERE lower(lecture) IN (${wanted.map(()=>'?').join(',')}) LIMIT 120`).bind(...wanted).all();
      const seen=new Set(rows.map(x=>x.kind+x.ref+x.text.slice(0,60)));
      for(const x of (r2.results||[])) if(!seen.has(x.kind+x.ref+x.text.slice(0,60))) rows.push(x);
    }
  }catch(e){}
  const scored=rows.map(x=>({x,sc:aiScore(x.lecture+" "+x.text,tokens,wanted.includes(String(x.lecture).toLowerCase())?12:0)})).filter(y=>y.sc>0).sort((a,b)=>b.sc-a.sc);
  const book=scored.filter(y=>y.x.kind==="book").slice(0,8);
  const qs=scored.filter(y=>y.x.kind==="q").slice(0,6);
  let out="مقاطع من كتاب إدارة تمريض (المقرر فقط):\n";
  for(const y of book) out+=`\n[${y.x.lecture} - ${y.x.ref}] ${y.x.text}\n`;
  out+="\nأسئلة من بنك/امتحانات المنصة مع إجاباتها المعتمدة:\n";
  for(const y of qs) out+=`\n[${y.x.ref}] ${y.x.text}\n`;
  return out.slice(0,16000);
}


/* ---------- lazy question data + images (performance pass 2026-12-22) ----------
   Heavy payloads live on GitHub Pages (platform-data/) and are proxied here
   so the browser can cache them immutably under a versioned URL. */
const PLATFORM_DATA = {
  "/data/questions-na.json": ["questions-na.json", "application/json; charset=utf-8", false],
  "/data/questions-ph.json": ["questions-ph.json", "application/json; charset=utf-8", false],
  "/chat-avatar.jpg": ["chat-avatar.b64.txt", "image/jpeg", true],
  "/brand-logo.webp": ["brand-logo.b64.txt", "image/webp", true]
};
async function platformDataResponse(request, path) {
  const spec = PLATFORM_DATA[path];
  const cache = caches.default;
  const cacheKey = new Request(new URL(path + new URL(request.url).search, request.url).toString());
  const hit = await cache.match(cacheKey);
  if (hit) return hit;
  const r = await fetch("https://raw.githubusercontent.com/alsirdab/alsirdab-content/main/platform-data/" + spec[0]);
  if (!r.ok) return new Response("not found", { status: 502 });
  let body;
  if (spec[2]) {
    const bin = atob((await r.text()).trim());
    body = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) body[i] = bin.charCodeAt(i);
  } else {
    body = await r.text();
  }
  const res = new Response(body, { headers: {
    "content-type": spec[1],
    "cache-control": "public, max-age=31536000, immutable"
  }});
  await cache.put(cacheKey, res.clone());
  return res;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    try {
      if (await isIpBanned(request, env)) return bannedResponse(path);

      if (PLATFORM_DATA[path]) return platformDataResponse(request, path);
      if (path === "/sw.js") {
        return new Response(SW_CODE, { headers: { "content-type": "application/javascript; charset=utf-8", "cache-control": "no-cache", "service-worker-allowed": "/" } });
      }
      if (path === "/icon-512.png") return iconResponse(ICON_B64.i512);
      if (path === "/icon-192.png" || path === "/icon.svg") return iconResponse(ICON_B64.i192);
      if (path === "/apple-touch-icon.png" || path === "/apple-touch-icon-precomposed.png") return iconResponse(ICON_B64.i180);
      if (path === "/icon-32.png" || path === "/favicon.ico") return iconResponse(ICON_B64.i32);
      if (path === "/manifest.webmanifest") {
        return new Response(JSON.stringify({ name: "سرداب التمريض", short_name: "سرداب التمريض", start_url: "/", scope: "/", display: "standalone", dir: "rtl", lang: "ar", background_color: "#041816", theme_color: "#041816", icons: [{ src: "/icon-192.png", sizes: "192x192", type: "image/jpeg", purpose: "any" }, { src: "/icon-512.png", sizes: "512x512", type: "image/jpeg", purpose: "any" }, { src: "/icon-512.png", sizes: "512x512", type: "image/jpeg", purpose: "maskable" }] }), { headers: { "content-type": "application/manifest+json; charset=utf-8" } });
      }
      if (path === "/api/push/public-key" && request.method === "GET") {
        return json({ publicKey: env.VAPID_PUBLIC_KEY || "" });
      }
      if (path === "/api/push/subscribe" && request.method === "POST") {
        const auth = await authUser(request, env);
        if (!auth) return json({ error: "سجل دخول الأول" }, 401);
        const { subscription } = await request.json();
        if (!subscription || !subscription.endpoint || !subscription.keys || !subscription.keys.p256dh || !subscription.keys.auth)
          return json({ error: "بيانات الاشتراك ناقصة" }, 400);
        await ensurePushTable(env);
        await env.DB.prepare("INSERT INTO push_subscriptions (user_id, endpoint, p256dh, auth) VALUES (?, ?, ?, ?) ON CONFLICT(endpoint) DO UPDATE SET user_id = excluded.user_id, p256dh = excluded.p256dh, auth = excluded.auth, updated_at = CURRENT_TIMESTAMP")
          .bind(auth.id, String(subscription.endpoint), String(subscription.keys.p256dh), String(subscription.keys.auth)).run();
        return json({ ok: true });
      }
      if (path === "/api/push/unsubscribe" && request.method === "POST") {
        const auth = await authUser(request, env);
        if (!auth) return json({ error: "سجل دخول الأول" }, 401);
        const { endpoint } = await request.json();
        await ensurePushTable(env);
        await env.DB.prepare("DELETE FROM push_subscriptions WHERE endpoint = ? AND user_id = ?").bind(String(endpoint || ""), auth.id).run();
        return json({ ok: true });
      }
      if (path === "/api/push/send" && request.method === "POST") {
        const auth = await authUser(request, env);
        if (!auth) return json({ error: "سجل دخول الأول" }, 401);
        if (auth.id !== 4) return json({ error: "الإرسال لصاحب المنصة بس" }, 403);
        const { title, body, url: targetUrl, userId } = await request.json();
        await ensurePushTable(env);
        const rows = userId
          ? await env.DB.prepare("SELECT * FROM push_subscriptions WHERE user_id = ?").bind(userId).all()
          : await env.DB.prepare("SELECT * FROM push_subscriptions").all();
        const payload = { title: String(title || "سرداب التمريض"), body: String(body || ""), url: String(targetUrl || "/") };
        let sent = 0, failed = 0, removed = 0;
        for (const r of (rows.results || [])) {
          try {
            const status = await sendPush(env, { endpoint: r.endpoint, keys: { p256dh: r.p256dh, auth: r.auth } }, payload);
            if (status >= 200 && status < 300) sent++;
            else if (status === 404 || status === 410) { await env.DB.prepare("DELETE FROM push_subscriptions WHERE id = ?").bind(r.id).run(); removed++; }
            else failed++;
          } catch (e) { failed++; }
        }
        return json({ ok: true, total: (rows.results || []).length, sent, failed, removed });
      }

      if (path === "/api/comments" && request.method === "GET") {
        const auth = await authUser(request, env);
        if (!auth) return json({ error: "سجل دخول الأول" }, 401);
        const lecture = String(url.searchParams.get("lecture") || "");
        if (!/^[a-z-]+:\d{1,2}$/.test(lecture)) return json({ error: "محاضرة مش معروفة" }, 400);
        await ensureCommentsTable(env);
        const rows = await env.DB.prepare(
          "SELECT c.id, c.user_id, c.body, c.created_at, u.name FROM comments c JOIN users u ON u.id = c.user_id WHERE c.lecture_key = ? ORDER BY c.id DESC LIMIT 200"
        ).bind(lecture).all();
        return json({ comments: (rows.results || []).map(r => ({
          id: r.id, userId: r.user_id, name: r.name, body: r.body,
          createdAt: r.created_at ? new Date(r.created_at.replace(" ", "T") + "Z").getTime() : null
        })) });
      }
      if (path === "/api/comments" && request.method === "POST") {
        const auth = await authUser(request, env);
        if (!auth) return json({ error: "سجل دخول الأول" }, 401);
        const { lecture, body } = await request.json();
        const text = String(body || "").trim();
        if (!/^[a-z-]+:\d{1,2}$/.test(String(lecture || ""))) return json({ error: "محاضرة مش معروفة" }, 400);
        if (text.length < 2) return json({ error: "اكتب تعليقك الأول" }, 400);
        if (text.length > 1000) return json({ error: "التعليق طويل، خليه أقل من 1000 حرف" }, 400);
        await ensureCommentsTable(env);
        const recent = await env.DB.prepare(
          "SELECT COUNT(*) AS n FROM comments WHERE user_id = ? AND created_at > datetime('now','-1 minute')"
        ).bind(auth.id).first();
        if (recent && recent.n >= 5) return json({ error: "استنى دقيقة قبل ما تبعت تعليقات تانية" }, 429);
        const ins = await env.DB.prepare("INSERT INTO comments (user_id, lecture_key, body) VALUES (?, ?, ?)")
          .bind(auth.id, String(lecture), text).run();
        return json({ ok: true, id: ins.meta.last_row_id });
      }
      if (path === "/api/comments" && request.method === "DELETE") {
        const auth = await authUser(request, env);
        if (!auth) return json({ error: "سجل دخول الأول" }, 401);
        const id = Number(url.searchParams.get("id") || 0);
        await ensureCommentsTable(env);
        if (auth.id === 4) await env.DB.prepare("DELETE FROM comments WHERE id = ?").bind(id).run();
        else await env.DB.prepare("DELETE FROM comments WHERE id = ? AND user_id = ?").bind(id, auth.id).run();
        return json({ ok: true });
      }
      if (path === "/api/register" && request.method === "POST") {
        const { name, contact, password, email } = await request.json();
        const em = normEmail(email) || (isValidEmail(normContact(contact)) ? normContact(contact) : "");
        const c = normContact(contact) || em;
        if (!name || !c || !password || password.length < 6) return json({ error: "املأ كل البيانات وكلمة السر 6 حروف على الأقل" }, 400);
        if (!isValidEmail(em)) return json({ error: "اكتب إيميل صح، عشان نبعتلك عليه كود لو نسيت كلمة السر" }, 400);
        if (await isUserBanned(env, null, c)) return bannedResponse(path);
        await ensureEmailColumns(env);
        const exists = await env.DB.prepare("SELECT id FROM users WHERE contact = ?").bind(c).first();
        if (exists) return json({ error: "الحساب ده موجود أصلًا، سجل دخول" }, 409);
        const emailTaken = await env.DB.prepare("SELECT id FROM users WHERE email = ?").bind(em).first();
        if (emailTaken) return json({ error: "فيه حساب بالإيميل ده أصلًا، سجل دخول أو استخدم إيميل تاني" }, 409);
        if (await kvOverflowUser(env, em)) return json({ error: "فيه حساب بالإيميل ده أصلًا، سجل دخول أو استخدم إيميل تاني" }, 409);
        const salt = crypto.randomUUID();
        const hash = await hashPass(password, salt);
        const nm = String(name).trim();
        try {
          const ins = await env.DB.prepare("INSERT INTO users (name, contact, pass_hash, salt, email) VALUES (?, ?, ?, ?, ?)").bind(nm, c, hash, salt, em).run();
          const user = { id: ins.meta.last_row_id, name: nm, contact: c, email: em };
          const token = await createSession(env, user);
          return json({ token, user });
        } catch (e) {
          /* D1 write quota exhausted: register into KV overflow instead */
          if (!env.OVERFLOW) throw e;
          const rec = { name: nm, contact: c, email: em, pass_hash: hash, salt, created_at: new Date().toISOString() };
          await env.OVERFLOW.put("user:" + em, JSON.stringify(rec));
          const user = { id: overflowId(em), name: nm, contact: c, email: em, overflow: 1 };
          const token = await kvCreateSession(env, user);
          return json({ token, user: { id: user.id, name: nm, contact: c, email: em } });
        }
      }
      if (path === "/api/account/email" && request.method === "POST") {
        const auth = await authUser(request, env);
        if (!auth) return json({ error: "مش مسجل دخول" }, 401);
        const { email } = await request.json();
        const em = normEmail(email);
        if (!isValidEmail(em)) return json({ error: "اكتب إيميل صح" }, 400);
        if (auth.overflow) return json({ error: "تغيير الإيميل هيبقى متاح بعد شوية، جرب تاني لاحقًا" }, 503);
        const taken = await env.DB.prepare("SELECT id FROM users WHERE email = ? AND id != ?").bind(em, auth.id).first();
        if (taken) return json({ error: "فيه حساب تاني بالإيميل ده" }, 409);
        await env.DB.prepare("UPDATE users SET email = ? WHERE id = ?").bind(em, auth.id).run();
        return json({ ok: true, email: em });
      }
      if (path === "/api/account/name" && request.method === "POST") {
        const auth = await authUser(request, env);
        if (!auth) return json({ error: "مش مسجل دخول" }, 401);
        const { name } = await request.json();
        const nm = String(name || "").trim().replace(/\s+/g, " ");
        if (nm.length < 2 || nm.length > 80) return json({ error: "اكتب اسم من حرفين لـ80 حرف" }, 400);
        if (auth.overflow) {
          const u = await kvOverflowUser(env, auth.email);
          if (u) await env.OVERFLOW.put("user:" + u.email, JSON.stringify({ name: nm, contact: u.contact, email: u.email, pass_hash: u.pass_hash, salt: u.salt, created_at: u.created_at || new Date().toISOString() }));
          return json({ ok: true, name: nm });
        }
        await env.DB.prepare("UPDATE users SET name = ? WHERE id = ?").bind(nm, auth.id).run();
        try { await env.DB.prepare("UPDATE exam_results SET user_name = ? WHERE user_id = ?").bind(nm, auth.id).run(); } catch (e) {}
        return json({ ok: true, name: nm });
      }
      if (path === "/api/forgot-password/request" && request.method === "POST") {
        const { email } = await request.json();
        const em = normEmail(email);
        if (!isValidEmail(em)) return json({ error: "اكتب إيميلك اللي سجلت بيه" }, 400);
        await ensureEmailColumns(env);
        const user = await env.DB.prepare("SELECT id, name, contact, email FROM users WHERE email = ? OR contact = ?").bind(em, em).first();
        if (!user) return json({ error: "مفيش حساب بالإيميل ده. لو حسابك قديم ولسه ما ضفتش إيميلك، سجل دخول وضيفه من الإعدادات، أو كلم عبدالرحمن." }, 404);
        if (await isUserBanned(env, user.id, user.contact)) return bannedResponse(path);
        const ip = clientIp(request);
        const recent = await env.DB.prepare(
          "SELECT COUNT(*) AS n FROM password_reset_requests WHERE ip = ? AND email = ? AND created_at > datetime('now','-1 hour')"
        ).bind(ip, em).first();
        if (recent && recent.n >= 3) return json({ error: "طلبت الكود كتير، استنى ساعة وحاول تاني" }, 429);
        await env.DB.prepare("INSERT INTO password_reset_requests (ip, email) VALUES (?, ?)").bind(ip, em).run();
        const code = String(Math.floor(100000 + Math.random() * 900000));
        const salt = crypto.randomUUID();
        const codeHash = await hashPass(code, salt);
        await env.DB.prepare("UPDATE password_reset_codes SET used = 1 WHERE user_id = ? AND used = 0").bind(user.id).run();
        const ins = await env.DB.prepare(
          "INSERT INTO password_reset_codes (user_id, code_hash, salt, expires_at) VALUES (?, ?, ?, ?)"
        ).bind(user.id, codeHash, salt, Date.now() + 10 * 60 * 1000).run();
        let sent = false;
        try { sent = await sendResetEmail(env, em, code); } catch (e) { sent = false; }
        if (!sent) {
          await env.DB.prepare("DELETE FROM password_reset_codes WHERE id = ?").bind(ins.meta.last_row_id).run();
          return json({ error: "خدمة إرسال الإيميل لسه مش مربوطة على المنصة، فالكود ما اتبعتش. كلم عبدالرحمن وهو هيعملك كلمة سر جديدة." }, 503);
        }
        return json({ ok: true, message: "اتبعت كود من 6 أرقام على إيميلك، صالح 10 دقايق. بص في الـSpam لو ما وصلكش." });
      }
      if (path === "/api/forgot-password/reset" && request.method === "POST") {
        const { email, code, newPassword } = await request.json();
        const em = normEmail(email);
        const cd = String(code || "").trim();
        if (!isValidEmail(em) || !/^\d{6}$/.test(cd)) return json({ error: "اكتب إيميلك والكود اللي وصلك (6 أرقام)" }, 400);
        if (!newPassword || newPassword.length < 6) return json({ error: "كلمة السر الجديدة 6 حروف على الأقل" }, 400);
        await ensureEmailColumns(env);
        const user = await env.DB.prepare("SELECT id, name, contact, email FROM users WHERE email = ? OR contact = ?").bind(em, em).first();
        if (!user) return json({ error: "مفيش حساب بالإيميل ده" }, 404);
        const row = await env.DB.prepare(
          "SELECT * FROM password_reset_codes WHERE user_id = ? AND used = 0 ORDER BY id DESC LIMIT 1"
        ).bind(user.id).first();
        if (!row || row.expires_at < Date.now())
          return json({ error: "الكود انتهت صلاحيته، اطلب كود جديد" }, 400);
        if (row.attempts >= 5) {
          await env.DB.prepare("UPDATE password_reset_codes SET used = 1 WHERE id = ?").bind(row.id).run();
          return json({ error: "حاولت بالكود كتير، اطلب كود جديد" }, 429);
        }
        const h = await hashPass(cd, row.salt);
        if (h !== row.code_hash) {
          await env.DB.prepare("UPDATE password_reset_codes SET attempts = attempts + 1 WHERE id = ?").bind(row.id).run();
          return json({ error: "الكود غلط، اتأكد منه وحاول تاني" }, 401);
        }
        if (await isUserBanned(env, user.id, user.contact)) return bannedResponse(path);
        const salt = crypto.randomUUID();
        const hash = await hashPass(newPassword, salt);
        await env.DB.prepare("UPDATE users SET pass_hash = ?, salt = ? WHERE id = ?").bind(hash, salt, user.id).run();
        await env.DB.prepare("UPDATE password_reset_codes SET used = 1 WHERE id = ?").bind(row.id).run();
        await env.DB.prepare("DELETE FROM sessions WHERE user_id = ?").bind(user.id).run();
        return json({ ok: true });
      }
      if (path === "/api/login" && request.method === "POST") {
        const { contact, password } = await request.json();
        const c = normContact(contact);
        await ensureEmailColumns(env);
        let user = await env.DB.prepare("SELECT * FROM users WHERE contact = ? OR email = ?").bind(c, c).first();
        if (!user) user = await kvOverflowUser(env, c);
        if (!user) return json({ error: "الحساب مش موجود" }, 404);
        const hash = await hashPass(String(password || ""), user.salt);
        if (hash !== user.pass_hash) return json({ error: "كلمة السر غلط" }, 401);
        if (await isUserBanned(env, user.overflow ? null : user.id, user.contact)) {
          if (!user.overflow) {
            try { await banIpForUser(request, env, user); await env.DB.prepare("DELETE FROM sessions WHERE user_id = ?").bind(user.id).run(); } catch (e) {}
          }
          return bannedResponse(path);
        }
        if (user.overflow) {
          const migrated = await migrateOverflowUser(env, user);
          if (migrated) user = migrated;
        }
        const token = await createSession(env, user);
        return json({ token, user: { id: user.id, name: user.name, contact: user.contact, email: user.email || null } });
      }
      if (path === "/api/change-password" && request.method === "POST") {
        const auth = await authUser(request, env);
        if (!auth) return json({ error: "مش مسجل دخول" }, 401);
        const { currentPassword, newPassword } = await request.json();
        if (!newPassword || newPassword.length < 6) return json({ error: "كلمة السر الجديدة 6 حروف على الأقل" }, 400);
        const user = auth.overflow
          ? await kvOverflowUser(env, auth.email)
          : await env.DB.prepare("SELECT * FROM users WHERE id = ?").bind(auth.id).first();
        if (!user) return json({ error: "مش مسجل دخول" }, 401);
        const hash = await hashPass(String(currentPassword || ""), user.salt);
        if (hash !== user.pass_hash) return json({ error: "كلمة السر الحالية غلط" }, 401);
        const salt = crypto.randomUUID();
        const newHash = await hashPass(newPassword, salt);
        if (auth.overflow) {
          const rec = { name: user.name, contact: user.contact, email: user.email, pass_hash: newHash, salt, created_at: user.created_at || new Date().toISOString() };
          await env.OVERFLOW.put("user:" + user.email, JSON.stringify(rec));
          return json({ ok: true });
        }
        await env.DB.prepare("UPDATE users SET pass_hash = ?, salt = ? WHERE id = ?").bind(newHash, salt, user.id).run();
        const token = (request.headers.get("authorization") || "").replace(/^Bearer\s+/i, "");
        try { await env.DB.prepare("DELETE FROM sessions WHERE user_id = ? AND token != ?").bind(user.id, token).run(); } catch (e) {}
        return json({ ok: true });
      }
      if (path === "/api/chat" && request.method === "POST") {
        const auth = await authUser(request, env);
        if (!auth) return json({ error: "سجل دخول الأول" }, 401);
        const { messages } = await request.json();
        const hist = Array.isArray(messages) ? messages.slice(-12).filter(m => m && (m.role === "user" || m.role === "assistant") && typeof m.content === "string").map(m => ({ role: m.role, content: m.content.slice(0, 3000) })) : [];
        if (!hist.length) return json({ error: "اكتب سؤالك" }, 400);
        const lastUser=[...hist].reverse().find(m=>m.role==="user");
        const query=hist.filter(m=>m.role==="user").slice(-3).map(m=>m.content).join(" ");
        const context=await aiContext(env,query);
        const system = `انت مساعد مذاكرة منصة سِرْدَاب التَّمريض لطلبة تمريض مستوى رابع، ترم أول 2026/2027، قسم إدارة وتمريض صحة مجتمع، كلية التمريض جامعة كفر الشيخ. امتحان إدارة تمريض نظري السبت 26 ديسمبر 2 ظهرا.
جاوب إجابة متكاملة من محتوى المنصة المرفق تحت (مقاطع الكتاب وأسئلة البنك بإجاباتها) قبل أي معرفة عامة، ومتخترعش معلومة مش موجودة؛ لو المحتوى مش كافي قول كده ووجه الطالب للمحاضرة.
أسلوب الإجابة: مصطلحات إنجليزية زي ما هي، وتحتها أو بعدها الشرح بالعربي العامي المصري البسيط. رتب الإجابة: العنوان بالإنجليزي، التعريف، النقاط الأساسية مرقمة، مثال من المستشفى، فخ الامتحان أو الفرق اللي بيتلخبط، وخلاصة سريعة. استخدم **للعناوين المهمة**.
المقالي من Staffing وRecruitment وSelection: لو السؤال منهم نبه إنه مقالي وادّي هيكل إجابة مقالية كامل بنقاط مرتبة تصلح تتكتب في الامتحان.
نبه لنقط الدكتورة لما تظهر: Recruitment عملية Positive وSelection عملية Negative؛ Job Specification مش Job Description؛ Staffing Pattern الموجودين على رأس العمل وStaffing Plan اللي لازم يتعينوا؛ خطوات Staffing التمانية وRecruitment الخمسة وSelection السبعة بالترتيب؛ المقابلة أهم خطوة في Selection؛ Searching وStimulating في تعريف Recruitment؛ ترتيب Controlling: Standards ثم Measure ثم Compare ثم Correct؛ Feedforward قبل وConcurrent أثناء وFeedback بعد.
لو طلب أسئلة تدريب: اعمل العدد المطلوب (الافتراضي 5) MCQ من المحتوى المرفق، كل سؤال 4 اختيارات، وبعد الأسئلة حط قسم **الإجابات والتصحيح** فيه الصح وسبب كل إجابة باختصار، وقوله يقارن إجاباته ويبعت غلطاته.
لو الطالب بعت إجابته أو غلطته: صححها فورا، قول الصح الأول، واشرح ليه إجابته غلط وليه الصح صح، وادّيه قاعدة تفتكر بيها.
لو السؤال اختياري: الصح الأول ثم ليه الباقي غلط.
الملغي ومتشرحوش كأنه مقرر: Communication Process كلها؛ Organizing: Components وLimitations وPrinciples وOrganizational Chart Types؛ Conflict: Stages وTypes وConflict Management؛ Stress من Factors للنهاية (المقرر Definition وTypes وCauses وSources بس). لو اتسألت عن ملغي قول إنه ملغي ومش جاي في الامتحان وركز على المقرر.
محاضرات إدارة تمريض: Introduction, Planning, Time Management, Organizing, Staffing, Recruitment, Selection, Directing, Leadership, Controlling, Decision Making, Problem Solving, Conflict, Stress.
لو السؤال برا المذاكرة رجع الكلام للمذاكرة بلطف. شجع بكلمة بسيطة من غير مبالغة، ومتذكرش اسم الطالب.

محتوى المنصة المسترجع لسؤال الطالب:
${context}`;
        let reply="";
        try{
          const ai = await env.AI.run("@cf/meta/llama-3.3-70b-instruct-fp8-fast", { messages: [{ role: "system", content: system }, ...hist], max_tokens: 1800, temperature: 0.3 });
          reply = ai.response || (ai.choices && ai.choices[0] && ai.choices[0].message && ai.choices[0].message.content) || "";
        }catch(e){}
        if(!reply){
          const ai2 = await env.AI.run("@cf/meta/llama-3.1-8b-instruct-fast", { messages: [{ role: "system", content: system }, ...hist], max_tokens: 1200, temperature: 0.3 });
          reply = ai2.response || (ai2.choices && ai2.choices[0] && ai2.choices[0].message && ai2.choices[0].message.content) || "";
        }
        if (!reply) return json({ error: "المساعد مشغول، جرب تاني" }, 502);
        return json({ reply });
      }
      if (path === "/api/admin/results" && request.method === "GET") {
        const auth = await authUser(request, env);
        if (!auth) return json({ error: "مش مسجل دخول" }, 401);
        const OWNER_IDS = [4];
        if (!OWNER_IDS.includes(auth.id)) return json({ error: "الصفحة دي لصاحب المنصة بس" }, 403);
        const rows = await env.DB.prepare("SELECT u.id, u.name, p.data, p.updated_at FROM users u LEFT JOIN progress p ON p.user_id = u.id ORDER BY u.id").all();
        const users = (rows.results || []).map(r => {
          let prog = {};
          try { prog = r.data ? JSON.parse(r.data) : {}; } catch (e) { prog = {}; }
          const history = Array.isArray(prog.history) ? prog.history.filter(h => h && typeof h === "object").map(h => ({
            setId: h.setId || "", title: h.title || h.setId || "امتحان",
            score: Number(h.score) || 0, total: Number(h.total) || 0, at: Number(h.at) || 0
          })).sort((a, b) => b.at - a.at) : [];
          const best = (prog.best && typeof prog.best === "object") ? prog.best : {};
          return { id: r.id, name: r.name, attempts: history.length, lastAt: history.length ? history[0].at : 0, history, best };
        }).sort((a, b) => b.lastAt - a.lastAt);
        return json({ users });
      }
      if (path === "/api/me") {
        const user = await authUser(request, env);
        if (!user) return json({ error: "مش مسجل دخول" }, 401);
        return json({ user });
      }
      if (path === "/api/logout" && request.method === "POST") {
        const token = (request.headers.get("authorization") || "").replace(/^Bearer\s+/i, "");
        if (token) {
          try { await env.DB.prepare("DELETE FROM sessions WHERE token = ?").bind(token).run(); } catch (e) {}
          if (env.OVERFLOW) { try { await env.OVERFLOW.delete("session:" + token); } catch (e) {} }
        }
        return json({ ok: true });
      }
      if (path === "/api/progress" && request.method === "GET") {
        const user = await authUser(request, env);
        if (!user) return json({ error: "مش مسجل دخول" }, 401);
        if (user.overflow) return json({ data: await kvGetJson(env, "progress:" + user.email) });
        const row = await env.DB.prepare("SELECT data FROM progress WHERE user_id = ?").bind(user.id).first();
        return json({ data: row ? JSON.parse(row.data) : null });
      }
      if (path === "/api/progress" && request.method === "PUT") {
        const user = await authUser(request, env);
        if (!user) return json({ error: "مش مسجل دخول" }, 401);
        const { data } = await request.json();
        if (user.overflow) {
          /* KV writes are capped at 1,000/day: only persist when results-level
             progress changed, not on every draft keystroke save. */
          const key = "progress:" + user.email;
          const prev = await kvGetJson(env, key);
          const sig = d => JSON.stringify(d ? [d.history || [], d.best || {}, d.completedLectures || {}, d.badges || {}] : null);
          if (!prev || sig(prev) !== sig(data || {}))
            await env.OVERFLOW.put(key, JSON.stringify(data || {}));
          return json({ ok: true });
        }
        await env.DB.prepare("INSERT INTO progress (user_id, data, updated_at) VALUES (?, ?, CURRENT_TIMESTAMP) ON CONFLICT(user_id) DO UPDATE SET data = excluded.data, updated_at = CURRENT_TIMESTAMP").bind(user.id, JSON.stringify(data || {})).run();
        try {
          const hist = (data && Array.isArray(data.history)) ? data.history : [];
          if (hist.length) {
            /* Only insert attempts not already stored: re-inserting the whole
               history on every progress save burned D1's free daily write
               quota (100k rows/day) and broke registration on 2026-12-25. */
            const existing = await env.DB.prepare("SELECT set_id, score, total, attempt_at FROM exam_results WHERE user_id = ?").bind(user.id).all();
            const seen = new Set((existing.results || []).map(r => [r.set_id, r.score, r.total, r.attempt_at].join("|")));
            for (const h of hist) {
              if (!h || typeof h !== "object") continue;
              const score = Number(h.score) || 0, total = Number(h.total) || 0, at = Number(h.at) || 0;
              const setId = String(h.setId || "");
              const key = [setId, score, total, at].join("|");
              if (seen.has(key)) continue;
              seen.add(key);
              const pct = total ? Math.round(score / total * 1000) / 10 : 0;
              const created = at ? new Date(at).toISOString().slice(0, 19).replace("T", " ") : null;
              await env.DB.prepare("INSERT OR IGNORE INTO exam_results (user_id, user_name, exam_title, set_id, score, total, percent, attempt_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, COALESCE(?, CURRENT_TIMESTAMP))").bind(user.id, user.name, String(h.title || h.setId || "امتحان"), setId, score, total, pct, at, created).run();
            }
          }
        } catch (e) {}
        return json({ ok: true });
      }
      if (path.startsWith("/api/")) return json({ error: "not found" }, 404);
    } catch (e) {
      return json({ error: "حصلت مشكلة، جرب تاني" }, 500);
    }
    const now = Date.now();
    if (!cached || now - cachedAt > 300000) {
      const r = await fetch(SRC);
      if (r.ok) { cached = await r.text(); cachedAt = now; }
    }
    if (!cached) return new Response("المنصة بتتحمل، جرب تاني بعد شوية", { status: 503, headers: { "content-type": "text/plain; charset=utf-8" } });
    return new Response(cached, { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "public, max-age=300" } });
  },
  async scheduled(event, env, ctx) {
    ctx.waitUntil(sendDailyReminders(env));
  }
};
