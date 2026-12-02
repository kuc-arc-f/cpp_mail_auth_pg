'use strict';
const $ = (s) => document.querySelector(s);
const views = { auth: $('#view-auth'), otp: $('#view-otp'), home: $('#view-home') };
let ttlTimer = null, resendTimer = null, otpPurpose = 'login';

function show(name) {
  Object.entries(views).forEach(([k, el]) => el.classList.toggle('hidden', k !== name));
  if (name !== 'otp') { clearInterval(ttlTimer); clearInterval(resendTimer); }
}
function msg(text, kind = 'info') {
  const el = $('#msg');
  el.textContent = text || '';
  el.className = 'msg ' + kind;
}
async function api(path, body, method = 'POST') {
  const opt = { method, credentials: 'same-origin', headers: {} };
  if (body !== undefined) {
    opt.headers['Content-Type'] = 'application/json';
    opt.body = JSON.stringify(body);
  }
  const r = await fetch(path, opt);
  let j = {};
  try { j = await r.json(); } catch (_) {}
  return { status: r.status, ok: r.ok, body: j };
}
function startTtl(sec) {
  clearInterval(ttlTimer);
  let left = sec;
  const tick = () => {
    const m = Math.floor(Math.max(left, 0) / 60), s = Math.max(left, 0) % 60;
    $('#otp-ttl').textContent = `${m}:${String(s).padStart(2, '0')}`;
    if (left-- <= 0) clearInterval(ttlTimer);
  };
  tick();
  ttlTimer = setInterval(tick, 1000);
}
function startResend(sec) {
  clearInterval(resendTimer);
  const btn = $('#btn-resend');
  let left = sec;
  const tick = () => {
    if (left <= 0) { btn.disabled = false; btn.textContent = 'コードを再送信'; clearInterval(resendTimer); return; }
    btn.disabled = true;
    btn.textContent = `再送信まで ${left--} 秒`;
  };
  tick();
  resendTimer = setInterval(tick, 1000);
}
function enterOtp(d) {
  otpPurpose = d.purpose || 'login';
  $('#otp-desc').textContent =
    `${d.email} に6桁のコードを送信しました。` +
    (otpPurpose === 'verify_email' ? 'メールアドレスの確認を行います。' : 'ログインを完了してください。');
  $('#otp-code').value = '';
  show('otp');
  $('#otp-code').focus();
  startTtl(d.expires_in ?? 600);
  startResend(d.resend_after ?? 60);
}
function enterHome(u) {
  $('#home-email').textContent = u.email;
  $('#home-verified').textContent = u.email_verified ? '確認済み' : '未確認';
  show('home');
}

// タブ切替
$('#tab-login').addEventListener('click', () => {
  $('#tab-login').classList.add('active'); $('#tab-register').classList.remove('active');
  $('#form-login').classList.remove('hidden'); $('#form-register').classList.add('hidden'); msg('');
});
$('#tab-register').addEventListener('click', () => {
  $('#tab-register').classList.add('active'); $('#tab-login').classList.remove('active');
  $('#form-register').classList.remove('hidden'); $('#form-login').classList.add('hidden'); msg('');
});

// 登録
$('#form-register').addEventListener('submit', async (e) => {
  e.preventDefault();
  const email = $('#rg-email').value.trim(), pw = $('#rg-pass').value;
  if (pw !== $('#rg-pass2').value) return msg('パスワードが一致しません', 'error');
  msg('送信中…');
  const r = await api('/api/register', { email, password: pw });
  if (r.ok) { msg('確認コードを送信しました', 'success'); enterOtp(r.body); }
  else msg(r.body.error || '登録に失敗しました', 'error');
});

// ログイン
$('#form-login').addEventListener('submit', async (e) => {
  e.preventDefault();
  msg('確認中…');
  const r = await api('/api/login', { email: $('#li-email').value.trim(), password: $('#li-pass').value });
  if (r.ok) { $('#li-pass').value = ''; msg('確認コードを送信しました', 'success'); enterOtp(r.body); }
  else msg(r.body.error || 'ログインに失敗しました', 'error');
});

// OTP
$('#form-otp').addEventListener('submit', async (e) => {
  e.preventDefault();
  msg('照合中…');
  const r = await api('/api/otp/verify', { code: $('#otp-code').value.trim() });
  if (r.ok) { msg('ログインしました', 'success'); enterHome(r.body.user); return; }
  let t = r.body.error || '認証に失敗しました';
  if (typeof r.body.remaining === 'number') t += `（残り ${r.body.remaining} 回）`;
  msg(t, 'error');
  if (['no_session', 'no_code', 'expired', 'too_many_attempts'].includes(r.body.code)) show('auth');
});

// 再送信
$('#btn-resend').addEventListener('click', async () => {
  msg('再送信しています…');
  const r = await api('/api/otp/resend', {});
  if (r.ok) {
    msg('コードを再送信しました', 'success');
    startTtl(r.body.expires_in ?? 600); startResend(r.body.resend_after ?? 60);
  } else {
    msg(r.body.error || '再送信に失敗しました', 'error');
    if (r.body.retry_after) startResend(r.body.retry_after);
    if (r.body.code === 'no_session') show('auth');
  }
});
$('#btn-cancel').addEventListener('click', async () => { await api('/api/logout', {}); show('auth'); msg(''); });
$('#btn-logout').addEventListener('click', async () => { await api('/api/logout', {}); show('auth'); msg('ログアウトしました'); });

// 初期表示（リロード復元）
(async () => {
  const r = await api('/api/session', undefined, 'GET');
  if (!r.ok) return show('auth');
  if (r.body.state === 'active') enterHome(r.body.user);
  else enterOtp(r.body);
})();