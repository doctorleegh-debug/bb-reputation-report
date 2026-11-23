// Login gate for the 뷰티블라썸의원 report site (Cloudflare Pages Functions).
// One shared account. The account record lives in KV (binding AUTH_KV, key "auth"):
//   { user, salt, hash, iter, secret, v, updatedAt }
// Sessions are HMAC-signed cookies keyed by `secret`. Changing the password writes a new
// secret, so every other logged-in device is signed out at once.
// If KV has no record yet, the first request seeds the default account below.
// Reset to the default: `wrangler kv key delete auth --namespace-id <id> --remote`.

const DEFAULT_USER = '뷰티블라썸';
const DEFAULT_PASSWORD = '54321';
const COOKIE = 'bbr_session';
const SESSION_SECONDS = 30 * 24 * 3600;
const PATH_LOGIN = '/__login';
const PATH_LOGOUT = '/__logout';
const PATH_ACCOUNT = '/__account';
const MAX_FAILS = 10;
const LOCK_SECONDS = 15 * 60;
const MIN_PW = 4;
const MAX_PW = 64;
const PBKDF2_ITER = 10000;

export async function onRequest(context) {
  const { request, env, next } = context;
  const url = new URL(request.url);
  if (!env.AUTH_KV) return text(500, '로그인 저장소(KV)가 연결되지 않았습니다. 관리자에게 알려 주세요.');
  const auth = await loadAuth(env);
  const session = await readSession(request, auth);

  if (url.pathname === PATH_LOGIN) return handleLogin(request, env, auth);
  if (url.pathname === PATH_LOGOUT) return redirect('/', [clearCookie()]);
  if (url.pathname === PATH_ACCOUNT) {
    if (!session) return loginPage(401, { next: PATH_ACCOUNT });
    return handleAccount(request, env, auth);
  }
  if (!session) {
    if (wantsJson(request, url)) return json(401, { error: 'login required' });
    return loginPage(401, { next: safeNext(url.pathname + url.search) });
  }

  const res = await next();
  const out = new Response(res.body, res);
  out.headers.set('Cache-Control', 'private, no-store');
  out.headers.set('X-Robots-Tag', 'noindex, nofollow');
  const ct = out.headers.get('content-type') || '';
  if (ct.includes('text/html')) {
    return new HTMLRewriter().on('body', { element(el) { el.append(BAR_HTML, { html: true }); } }).transform(out);
  }
  return out;
}

// ---------- account record ----------
async function loadAuth(env) {
  let auth = await env.AUTH_KV.get('auth', 'json');
  if (!auth || !auth.hash || !auth.secret) {
    auth = await buildRecord(DEFAULT_USER, DEFAULT_PASSWORD, 1);
    await env.AUTH_KV.put('auth', JSON.stringify(auth));
  }
  return auth;
}

async function buildRecord(user, password, v) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const hash = await pbkdf2(password, salt, PBKDF2_ITER);
  return {
    user: user.normalize('NFC'),
    salt: b64u(salt),
    hash: b64u(hash),
    iter: PBKDF2_ITER,
    secret: b64u(crypto.getRandomValues(new Uint8Array(32))),
    v,
    updatedAt: new Date().toISOString(),
  };
}

// ---------- login / logout / password change ----------
async function handleLogin(request, env, auth) {
  if (request.method !== 'POST') return redirect('/');
  const form = await request.formData().catch(() => null);
  const user = String(form?.get('user') || '').trim().normalize('NFC');
  const password = String(form?.get('password') || '');
  const nextPath = safeNext(String(form?.get('next') || '/'));
  const ip = request.headers.get('cf-connecting-ip') || 'unknown';
  const failKey = 'fail:' + ip;
  const fails = Number(await env.AUTH_KV.get(failKey)) || 0;
  if (fails >= MAX_FAILS) {
    return loginPage(429, { next: nextPath, user, error: `로그인 실패가 ${MAX_FAILS}회를 넘어 15분 동안 잠겼습니다. 잠시 뒤 다시 시도해 주세요.` });
  }
  const ok = user === auth.user && (await verifyPassword(password, auth));
  if (!ok) {
    await env.AUTH_KV.put(failKey, String(fails + 1), { expirationTtl: LOCK_SECONDS });
    return loginPage(401, { next: nextPath, user, error: '아이디 또는 비밀번호가 맞지 않습니다.' });
  }
  if (fails) await env.AUTH_KV.delete(failKey);
  return redirect(nextPath, [await makeCookie(auth.secret)]);
}

async function handleAccount(request, env, auth) {
  if (request.method === 'GET') return accountPage(200, { auth });
  if (request.method !== 'POST') return redirect(PATH_ACCOUNT);
  const origin = request.headers.get('origin');
  if (origin && origin !== new URL(request.url).origin) return text(403, '허용되지 않은 요청입니다.');
  const form = await request.formData().catch(() => null);
  const pw1 = String(form?.get('password') || '');
  const pw2 = String(form?.get('password2') || '');
  if (pw1.length < MIN_PW || pw1.length > MAX_PW) {
    return accountPage(400, { auth, error: `비밀번호는 ${MIN_PW}자 이상 ${MAX_PW}자 이하로 적어 주세요.` });
  }
  if (pw1 !== pw2) return accountPage(400, { auth, error: '두 번 적은 비밀번호가 서로 다릅니다.' });
  const current = (await env.AUTH_KV.get('auth', 'json')) || auth;
  const record = await buildRecord(current.user, pw1, (Number(current.v) || 0) + 1);
  await env.AUTH_KV.put('auth', JSON.stringify(record));
  return accountPage(200, { auth: record, done: true }, [await makeCookie(record.secret)]);
}

// ---------- crypto ----------
const enc = new TextEncoder();

function b64u(buf) {
  let s = '';
  for (const b of new Uint8Array(buf)) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function unb64u(s) {
  const pad = s.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(s.length / 4) * 4, '=');
  return Uint8Array.from(atob(pad), (c) => c.charCodeAt(0));
}

async function pbkdf2(password, salt, iterations) {
  const key = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  return crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations, hash: 'SHA-256' }, key, 256);
}

async function verifyPassword(password, auth) {
  const hash = await pbkdf2(password, unb64u(auth.salt), Number(auth.iter) || PBKDF2_ITER);
  return timingSafeEqual(new Uint8Array(hash), unb64u(auth.hash));
}

function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false;
  let r = 0;
  for (let i = 0; i < a.length; i++) r |= a[i] ^ b[i];
  return r === 0;
}

async function hmacKey(secret) {
  return crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
}

async function makeCookie(secret) {
  const exp = Math.floor(Date.now() / 1000) + SESSION_SECONDS;
  const payload = `${exp}.${b64u(crypto.getRandomValues(new Uint8Array(8)))}`;
  const sig = await crypto.subtle.sign('HMAC', await hmacKey(secret), enc.encode(payload));
  return `${COOKIE}=${b64u(enc.encode(payload))}.${b64u(sig)}; Path=/; Max-Age=${SESSION_SECONDS}; HttpOnly; Secure; SameSite=Lax`;
}

function clearCookie() {
  return `${COOKIE}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax`;
}

async function readSession(request, auth) {
  const raw = (request.headers.get('cookie') || '').split(/;\s*/).find((c) => c.startsWith(COOKIE + '='));
  if (!raw) return null;
  const [p, s] = raw.slice(COOKIE.length + 1).split('.');
  if (!p || !s) return null;
  let payload;
  try { payload = new TextDecoder().decode(unb64u(p)); } catch { return null; }
  let ok = false;
  try { ok = await crypto.subtle.verify('HMAC', await hmacKey(auth.secret), unb64u(s), enc.encode(payload)); } catch { ok = false; }
  if (!ok) return null;
  const exp = Number(payload.split('.')[0]);
  if (!(exp > Date.now() / 1000)) return null;
  return { exp };
}

// ---------- helpers ----------
function safeNext(p) {
  return typeof p === 'string' && p.startsWith('/') && !p.startsWith('//') && !p.startsWith('/__') ? p : '/';
}

function wantsJson(request, url) {
  return url.pathname.endsWith('.json') || (request.headers.get('accept') || '').includes('application/json');
}

function esc(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
}

function redirect(location, cookies = []) {
  const h = new Headers({ Location: location, 'Cache-Control': 'no-store' });
  for (const c of cookies) h.append('Set-Cookie', c);
  return new Response(null, { status: 303, headers: h });
}

function text(status, body) {
  return new Response(body, { status, headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' } });
}

function json(status, body) {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' } });
}

function html(status, body, cookies = []) {
  const h = new Headers({ 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', 'X-Robots-Tag': 'noindex, nofollow' });
  for (const c of cookies) h.append('Set-Cookie', c);
  return new Response(body, { status, headers: h });
}

function fmtDate(iso) {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '';
  const k = new Date(d.getTime() + 9 * 3600 * 1000);
  const p = (n) => String(n).padStart(2, '0');
  return `${k.getUTCFullYear()}. ${k.getUTCMonth() + 1}. ${k.getUTCDate()}. ${p(k.getUTCHours())}:${p(k.getUTCMinutes())}`;
}

// ---------- pages ----------
const PAGE_CSS = `
:root{--bg:#f1f3f6;--card:#fff;--ink:#1f2937;--ink2:#4b5563;--mute:#6b7280;--line:#e5e7eb;--accent:#e11d48;--accent-ink:#9f1239;--sh:0 1px 2px rgba(16,24,40,.06),0 10px 28px rgba(16,24,40,.08)}
*{box-sizing:border-box}
html,body{margin:0}
body{min-height:100vh;min-height:100dvh;background:var(--bg);color:var(--ink);font-family:"Pretendard Variable",Pretendard,-apple-system,BlinkMacSystemFont,"Apple SD Gothic Neo","Noto Sans KR","Malgun Gothic",sans-serif;display:flex;align-items:center;justify-content:center;padding:24px 16px}
.card{width:100%;max-width:380px;background:var(--card);border-radius:16px;box-shadow:var(--sh);overflow:hidden}
.band{height:6px;background:linear-gradient(90deg,#e11d48,#fb7185)}
.inner{padding:26px 26px 24px}
.brand{font-size:13px;font-weight:600;color:var(--accent-ink);letter-spacing:.01em;margin:0 0 6px}
h1{font-size:21px;line-height:1.3;margin:0 0 18px;font-weight:700}
p.lead{margin:-8px 0 18px;color:var(--ink2);font-size:14px;line-height:1.55}
label{display:block;font-size:13px;font-weight:600;color:var(--ink2);margin:0 0 6px}
input{display:block;width:100%;font:inherit;font-size:16px;padding:11px 12px;border:1px solid var(--line);border-radius:10px;background:#fff;color:var(--ink);margin:0 0 14px;outline:none}
input:focus{border-color:#fb7185;box-shadow:0 0 0 3px rgba(225,29,72,.12)}
button{display:block;width:100%;font:inherit;font-size:15px;font-weight:700;padding:12px 14px;border:0;border-radius:10px;background:var(--accent);color:#fff;cursor:pointer;margin-top:4px}
button:hover{background:#be123c}
button:focus-visible{outline:3px solid rgba(225,29,72,.35);outline-offset:2px}
.err{margin:0 0 14px;padding:10px 12px;border-radius:10px;background:#fff1f2;color:var(--accent-ink);font-size:13.5px;line-height:1.5}
.ok{margin:0 0 14px;padding:10px 12px;border-radius:10px;background:#ecfdf5;color:#065f46;font-size:13.5px;line-height:1.5}
.links{margin:16px 0 0;display:flex;gap:14px;flex-wrap:wrap;font-size:13px}
.links a{color:var(--ink2);text-decoration:none;border-bottom:1px solid var(--line)}
.links a:hover{color:var(--ink);border-color:var(--ink2)}
.meta{margin:14px 0 0;font-size:12.5px;color:var(--mute)}
`;

function shell(title, body) {
  return `<!doctype html><html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>${esc(title)}</title><style>${PAGE_CSS}</style></head><body><main class="card"><div class="band"></div><div class="inner">${body}</div></main></body></html>`;
}

function loginPage(status, { next = '/', user = '', error = '' } = {}) {
  const body = `
<p class="brand">뷰티블라썸의원</p>
<h1>보고서 로그인</h1>
${error ? `<div class="err" role="alert">${esc(error)}</div>` : ''}
<form method="post" action="${PATH_LOGIN}">
<input type="hidden" name="next" value="${esc(next)}">
<label for="user">아이디</label>
<input id="user" name="user" type="text" value="${esc(user)}" autocomplete="username" autocapitalize="off" spellcheck="false" required autofocus>
<label for="password">비밀번호</label>
<input id="password" name="password" type="password" autocomplete="current-password" required>
<button type="submit">로그인</button>
</form>`;
  return html(status, shell('보고서 로그인', body));
}

function accountPage(status, { auth, error = '', done = false } = {}, cookies = []) {
  const when = auth?.updatedAt ? fmtDate(auth.updatedAt) : '';
  const body = `
<p class="brand">뷰티블라썸의원</p>
<h1>비밀번호 변경</h1>
<p class="lead">바꾸는 즉시 다른 기기에서 로그인된 사람은 모두 로그아웃됩니다. 이 기기는 로그인 상태가 유지됩니다.</p>
${error ? `<div class="err" role="alert">${esc(error)}</div>` : ''}
${done ? `<div class="ok" role="status">비밀번호를 바꿨습니다. 다른 기기는 새 비밀번호로 다시 로그인해야 합니다.</div>` : ''}
<form method="post" action="${PATH_ACCOUNT}">
<label for="password">새 비밀번호</label>
<input id="password" name="password" type="password" autocomplete="new-password" minlength="${MIN_PW}" maxlength="${MAX_PW}" required autofocus>
<label for="password2">새 비밀번호 확인</label>
<input id="password2" name="password2" type="password" autocomplete="new-password" minlength="${MIN_PW}" maxlength="${MAX_PW}" required>
<button type="submit">비밀번호 바꾸기</button>
</form>
<div class="links"><a href="/">보고서로 돌아가기</a><a href="${PATH_LOGOUT}">로그아웃</a></div>
${when ? `<p class="meta">아이디 ${esc(auth.user)} · 마지막 변경 ${esc(when)}</p>` : ''}`;
  return html(status, shell('비밀번호 변경', body), cookies);
}

const BAR_HTML = `<div id="bbr-bar" style="position:fixed;right:14px;bottom:14px;z-index:9999;display:flex;gap:6px;font-family:'Pretendard Variable',Pretendard,-apple-system,BlinkMacSystemFont,'Apple SD Gothic Neo','Noto Sans KR','Malgun Gothic',sans-serif">
<a href="${PATH_ACCOUNT}" style="display:inline-block;padding:7px 12px;border-radius:20px;border:1px solid #e5e7eb;background:#fff;color:#374151;font-size:12px;font-weight:600;text-decoration:none;box-shadow:0 1px 2px rgba(16,24,40,.08),0 4px 12px rgba(16,24,40,.08)">비밀번호 변경</a>
<a href="${PATH_LOGOUT}" style="display:inline-block;padding:7px 12px;border-radius:20px;border:1px solid #e5e7eb;background:#fff;color:#374151;font-size:12px;font-weight:600;text-decoration:none;box-shadow:0 1px 2px rgba(16,24,40,.08),0 4px 12px rgba(16,24,40,.08)">로그아웃</a>
</div>`;
