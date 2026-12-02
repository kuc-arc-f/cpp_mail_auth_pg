#include <httplib.h>
#include <nlohmann/json.hpp>
#include <sodium.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <csignal>
#include <iostream>
#include <memory>
#include <sstream>
#include <string>
#include <unordered_map>

#include "db.hpp"
#include "mailer.hpp"
#include "util.hpp"

using json = nlohmann::json;
using namespace std::chrono_literals;
using httplib::Request;
using httplib::Response;

// ---------------------------------------------------------------- Config
struct Config {
  std::string app_name  = "MyApp";
  std::string db_url, web_root = "./web", bind_addr = "127.0.0.1";
  std::string app_origin;                 // 例: https://app.example.com
  std::string pepper;                     // OTP ハッシュ用 비밀키
  std::string tls_cert, tls_key;
  SmtpConfig smtp;
  int  port              = 8080;
  int  db_pool           = 4;
  int  threads           = 8;
  int  otp_ttl           = 600;           // 10分
  int  otp_resend_cd     = 60;            // 再送クールダウン
  int  otp_max_per_hour  = 5;
  int  otp_max_attempts  = 5;
  int  pending_ttl       = 900;           // OTP入力画面の有効時間
  int  session_ttl       = 7 * 24 * 3600; // ログイン保持
  int  min_password_len  = 10;
  bool cookie_secure     = false;
  bool trust_proxy       = false;
};

static Config load_config() {
  Config c;
  c.app_name    = util::env("APP_NAME", c.app_name);
  c.db_url      = util::env("DATABASE_URL", "postgresql://otpapp:otpapp@127.0.0.1:5432/otpapp");
  c.web_root    = util::env("WEB_ROOT", c.web_root);
  c.bind_addr   = util::env("BIND_ADDR", c.bind_addr);
  c.app_origin  = util::env("APP_ORIGIN");
  c.port        = util::env_int("PORT", c.port);
  c.db_pool     = util::env_int("DB_POOL", c.db_pool);
  c.threads     = util::env_int("THREADS", c.threads);
  c.otp_ttl     = util::env_int("OTP_TTL_SEC", c.otp_ttl);
  c.otp_resend_cd = util::env_int("OTP_RESEND_COOLDOWN_SEC", c.otp_resend_cd);
  c.otp_max_per_hour = util::env_int("OTP_MAX_PER_HOUR", c.otp_max_per_hour);
  c.otp_max_attempts = util::env_int("OTP_MAX_ATTEMPTS", c.otp_max_attempts);
  c.pending_ttl = util::env_int("PENDING_TTL_SEC", c.pending_ttl);
  c.session_ttl = util::env_int("SESSION_TTL_SEC", c.session_ttl);
  c.cookie_secure = util::env_bool("COOKIE_SECURE", false);
  c.trust_proxy = util::env_bool("TRUST_PROXY", false);
  c.tls_cert    = util::env("TLS_CERT");
  c.tls_key     = util::env("TLS_KEY");
  c.pepper      = util::env("OTP_PEPPER");

  c.smtp.url       = util::env("SMTP_URL", c.smtp.url);
  c.smtp.username  = util::env("SMTP_USER");
  c.smtp.password  = util::remove_spaces(util::env("SMTP_APP_PASSWORD"));
  c.smtp.from      = util::env("SMTP_FROM", c.smtp.username);
  c.smtp.from_name = util::env("SMTP_FROM_NAME", c.app_name);
  c.smtp.debug     = util::env_bool("SMTP_DEBUG", false);
  return c;
}

// ---------------------------------------------------------------- Rate limiter
class RateLimiter {
public:
  bool allow(const std::string& key, int limit, std::chrono::seconds win) {
    std::lock_guard<std::mutex> g(m_);
    auto now = Clock::now();
    auto& b = b_[key];
    if (b.count == 0 || now - b.start >= win) { b.start = now; b.count = 0; b.win = win; }
    ++b.count;
    prune(now);
    return b.count <= limit;
  }
  int count(const std::string& key, std::chrono::seconds win) {
    std::lock_guard<std::mutex> g(m_);
    auto it = b_.find(key);
    if (it == b_.end() || Clock::now() - it->second.start >= win) return 0;
    return it->second.count;
  }
  void reset(const std::string& key) { std::lock_guard<std::mutex> g(m_); b_.erase(key); }

private:
  using Clock = std::chrono::steady_clock;
  struct B { Clock::time_point start{}; int count = 0; std::chrono::seconds win{60}; };
  void prune(Clock::time_point now) {
    if (b_.size() < 4096) return;
    for (auto it = b_.begin(); it != b_.end();) {
      if (now - it->second.start >= it->second.win) it = b_.erase(it); else ++it;
    }
  }
  std::mutex m_;
  std::unordered_map<std::string, B> b_;
};

// ---------------------------------------------------------------- HTTP helpers
static void send_json(Response& res, int status, const json& body) {
  res.status = status;
  res.set_content(body.dump(), "application/json; charset=utf-8");
}
static void send_err(Response& res, int status, const std::string& code,
                     const std::string& msg, json extra = json::object()) {
  json j = {{"code", code}, {"error", msg}};
  for (auto& el : extra.items()) j[el.key()] = el.value();
  send_json(res, status, j);
}
static bool parse_body(const Request& req, json& out) {
  if (req.body.size() > 8192) return false;
  out = json::parse(req.body, nullptr, false);
  return out.is_object();
}
static std::string jstr(const json& j, const char* key, size_t maxlen = 1024) {
  auto it = j.find(key);
  if (it == j.end() || !it->is_string()) return {};
  auto s = it->get<std::string>();
  if (s.size() > maxlen) return {};
  return s;
}
static std::string get_cookie(const Request& req, const std::string& name) {
  auto h = req.get_header_value("Cookie");
  size_t pos = 0;
  while (pos < h.size()) {
    auto semi = h.find(';', pos);
    auto part = util::trim(h.substr(pos, semi == std::string::npos ? std::string::npos : semi - pos));
    auto eq = part.find('=');
    if (eq != std::string::npos && part.substr(0, eq) == name) return part.substr(eq + 1);
    if (semi == std::string::npos) break;
    pos = semi + 1;
  }
  return {};
}
static void set_session_cookie(Response& res, const Config& c, const std::string& token, int max_age) {
  std::ostringstream o;
  o << "sid=" << token << "; Path=/; HttpOnly; SameSite=Strict; Max-Age=" << max_age;
  if (c.cookie_secure) o << "; Secure";
  res.set_header("Set-Cookie", o.str());
}
static std::string client_ip(const Request& req, const Config& c) {
  if (c.trust_proxy) {
    auto xf = req.get_header_value("X-Forwarded-For");
    if (!xf.empty()) return util::trim(xf.substr(0, xf.find(',')));
  }
  return req.remote_addr;
}
static bool origin_ok(const Request& req, const Config& c) {
  auto origin = req.get_header_value("Origin");
  if (!c.app_origin.empty()) return origin == c.app_origin;
  if (origin.empty()) return true;  // 開発時: Origin 無し(curl等)を許容
  auto host = req.get_header_value("Host");
  return origin == "http://" + host || origin == "https://" + host;
}

// ---------------------------------------------------------------- App
struct SessionRow {
  long long user_id = 0;
  std::string state, email;
  bool verified = false;
};

class App {
public:
  explicit App(Config c)
      : cfg(std::move(c)), db(cfg.db_url, (size_t)cfg.db_pool), mailer(cfg.smtp) {
    // ユーザ不存在時も同じ計算コストにするためのダミーハッシュ
    dummy_hash = hash_password(util::random_token(24));
    if (cfg.pepper.empty()) {
      cfg.pepper = util::random_hex(32);
      std::cerr << "[warn] OTP_PEPPER 未設定: 一時値を生成しました。"
                   "再起動で未検証OTPは無効になります。本番では必ず固定値を設定してください。\n";
    }
    if (!cfg.cookie_secure)
      std::cerr << "[warn] COOKIE_SECURE=0 (HTTP開発用)。本番は HTTPS + COOKIE_SECURE=1 に。\n";
  }

  Config cfg;
  DbPool db;
  Mailer mailer;
  RateLimiter rl;
  std::string dummy_hash;

  // ---- crypto ----
  std::string hash_password(const std::string& pw) {
    char out[crypto_pwhash_STRBYTES];
    if (crypto_pwhash_str(out, pw.c_str(), pw.size(),
                          crypto_pwhash_OPSLIMIT_INTERACTIVE,
                          crypto_pwhash_MEMLIMIT_INTERACTIVE) != 0)
      throw std::runtime_error("password hash: out of memory");
    return out;
  }
  bool verify_password(const std::string& hash, const std::string& pw) {
    return crypto_pwhash_str_verify(hash.c_str(), pw.c_str(), pw.size()) == 0;
  }
  std::string otp_hash(const std::string& sid_hash, const std::string& code) {
    return util::sha256_hex(cfg.pepper + "|" + sid_hash + "|" + code);
  }

  // ---- mail ----
  void send_otp_mail(const std::string& email, const std::string& code, const std::string& purpose) {
    std::string subject = "【" + cfg.app_name + "】" +
                          (purpose == "login" ? "ログイン確認コード" : "メールアドレス確認コード");
    std::ostringstream b;
    b << cfg.app_name << " です。\n\n"
      << "以下の6桁のコードを画面に入力してください。\n\n"
      << "    コード: " << code << "\n\n"
      << "有効期限: 約" << (cfg.otp_ttl / 60) << "分\n"
      << "入力できる回数は " << cfg.otp_max_attempts << " 回までです。\n\n"
      << "※ お心当たりがない場合は、このメールを破棄してください。\n"
      << "※ このメールへの返信はできません。\n";
    mailer.enqueue(email, subject, b.str());
  }

  // ---- DB helpers ----
  static bool load_session(pqxx::work& w, const std::string& sid, SessionRow& s,
                           const char* suffix = "") {
    std::string q =
        "SELECT s.user_id, s.state, u.email, u.email_verified "
        "FROM sessions s JOIN users u ON u.id = s.user_id "
        "WHERE s.id_hash=$1 AND s.expires_at > now()";
    q += suffix;
    auto r = w.exec_params(q, sid);
    if (r.empty()) return false;
    s.user_id  = r[0][0].as<long long>();
    s.state    = r[0][1].as<std::string>();
    s.email    = r[0][2].as<std::string>();
    s.verified = r[0][3].as<bool>();
    return true;
  }

  struct Challenge { std::string token, purpose, code; };

  // pending セッション + OTP を作る（Argon2 の外で呼ぶこと）
  Challenge create_challenge(long long uid, bool verified, const std::string& ip, const std::string& ua) {
    Challenge ch;
    ch.token   = util::random_token(32);
    ch.purpose = verified ? "login" : "verify_email";
    ch.code    = util::otp6();
    const std::string sid = util::sha256_hex(ch.token);
    const std::string h   = otp_hash(sid, ch.code);
    db.tx([&](pqxx::work& w) {
      w.exec_params(
          "INSERT INTO sessions(id_hash,user_id,state,ip,user_agent,expires_at) "
          "VALUES($1,$2,'pending',$3,$4, now()+make_interval(secs=>$5::int))",
          sid, uid, ip, ua, cfg.pending_ttl);
      w.exec_params(
          "INSERT INTO otp_codes(user_id,session_id,purpose,code_hash,expires_at) "
          "VALUES($1,$2,$3,$4, now()+make_interval(secs=>$5::int))",
          uid, sid, ch.purpose, h, cfg.otp_ttl);
    });
    return ch;
  }

  json challenge_json(const Challenge& ch, const std::string& email) {
    return {{"step", "otp"},
            {"purpose", ch.purpose},
            {"email", util::mask_email(email)},
            {"expires_in", cfg.otp_ttl},
            {"resend_after", cfg.otp_resend_cd}};
  }

  // ---------------------------------------------------------------- handlers
  void routes(httplib::Server& svr) {
    svr.Post("/api/register",     [this](const Request& q, Response& r) { h_register(q, r); });
    svr.Post("/api/login",        [this](const Request& q, Response& r) { h_login(q, r); });
    svr.Post("/api/otp/verify",   [this](const Request& q, Response& r) { h_otp_verify(q, r); });
    svr.Post("/api/otp/resend",   [this](const Request& q, Response& r) { h_otp_resend(q, r); });
    svr.Post("/api/logout",       [this](const Request& q, Response& r) { h_logout(q, r); });
    svr.Get ("/api/session",      [this](const Request& q, Response& r) { h_session(q, r); });
    svr.Get ("/api/me",           [this](const Request& q, Response& r) { h_me(q, r); });
    svr.Get ("/api/health",       [](const Request&, Response& r) { send_json(r, 200, {{"ok", true}}); });
  }

private:
  bool guard(const Request& q, Response& r, const std::string& ip, const char* bucket, int limit) {
    if (!origin_ok(q, cfg)) { send_err(r, 403, "bad_origin", "Origin が不正です"); return false; }
    if (!rl.allow(std::string(bucket) + ":" + ip, limit, 60s)) {
      send_err(r, 429, "rate_limited", "リクエストが多すぎます。しばらく待ってください。");
      return false;
    }
    return true;
  }
  std::string ua(const Request& q) { return util::strip_crlf(q.get_header_value("User-Agent")).substr(0, 300); }

  // ---- 新規登録 ----
  void h_register(const Request& q, Response& r) {
    const std::string ip = client_ip(q, cfg);
    if (!guard(q, r, ip, "reg", 5)) return;
    json b;
    if (!parse_body(q, b)) return send_err(r, 400, "bad_request", "JSON が不正です");
    const std::string email = util::normalize_email(jstr(b, "email", 254));
    const std::string pw    = jstr(b, "password", 200);
    if (!util::valid_email(email)) return send_err(r, 400, "invalid_email", "メールアドレスの形式が不正です");
    if ((int)pw.size() < cfg.min_password_len)
      return send_err(r, 400, "weak_password", "パスワードは" + std::to_string(cfg.min_password_len) + "文字以上にしてください");

    long long uid = 0;
    try {
      const std::string ph = hash_password(pw);   // 重い処理は DB 接続の外で
      db.tx([&](pqxx::work& w) {
        auto res = w.exec_params(
            "INSERT INTO users(email,password_hash) VALUES($1,$2) "
            "ON CONFLICT (email) DO NOTHING RETURNING id", email, ph);
        if (!res.empty()) uid = res[0][0].as<long long>();
      });
      if (uid == 0)
        return send_err(r, 409, "email_taken", "このメールアドレスは既に登録されています。ログインしてください。");
      auto ch = create_challenge(uid, false, ip, ua(q));
      send_otp_mail(email, ch.code, ch.purpose);
      set_session_cookie(r, cfg, ch.token, cfg.pending_ttl);
      send_json(r, 200, challenge_json(ch, email));
    } catch (const std::exception& e) {
      std::cerr << "[register] " << e.what() << "\n";
      send_err(r, 500, "server_error", "サーバエラーが発生しました");
    }
  }

  // ---- ログイン（パスワード照合 → OTP 送信）----
  void h_login(const Request& q, Response& r) {
    const std::string ip = client_ip(q, cfg);
    if (!guard(q, r, ip, "login", 20)) return;
    json b;
    if (!parse_body(q, b)) return send_err(r, 400, "bad_request", "JSON が不正です");
    const std::string email = util::normalize_email(jstr(b, "email", 254));
    const std::string pw    = jstr(b, "password", 200);
    const std::string generic = "メールアドレスまたはパスワードが正しくありません";
    if (email.empty() || pw.empty()) return send_err(r, 401, "invalid_credentials", generic);
    if (rl.count("lf:" + email, 900s) >= 10)
      return send_err(r, 429, "too_many_attempts", "試行回数が多すぎます。15分ほど待ってから再試行してください。");

    try {
      long long uid = 0; bool verified = false; std::string ph;
      db.tx([&](pqxx::work& w) {
        auto res = w.exec_params("SELECT id,password_hash,email_verified FROM users WHERE email=$1", email);
        if (!res.empty()) {
          uid = res[0][0].as<long long>();
          ph  = res[0][1].as<std::string>();
          verified = res[0][2].as<bool>();
        }
      });
      // ユーザが存在しない場合もダミー照合して応答時間を揃える
      const bool ok = verify_password(uid ? ph : dummy_hash, pw);
      if (!uid || !ok) {
        rl.allow("lf:" + email, 1000000, 900s);
        return send_err(r, 401, "invalid_credentials", generic);
      }
      rl.reset("lf:" + email);

      // パラメータ変更時の自動リハッシュ
      if (crypto_pwhash_str_needs_rehash(ph.c_str(), crypto_pwhash_OPSLIMIT_INTERACTIVE,
                                         crypto_pwhash_MEMLIMIT_INTERACTIVE) != 0) {
        auto nh = hash_password(pw);
        db.tx([&](pqxx::work& w) { w.exec_params("UPDATE users SET password_hash=$1 WHERE id=$2", nh, uid); });
      }

      auto ch = create_challenge(uid, verified, ip, ua(q));
      send_otp_mail(email, ch.code, ch.purpose);
      set_session_cookie(r, cfg, ch.token, cfg.pending_ttl);
      send_json(r, 200, challenge_json(ch, email));
    } catch (const std::exception& e) {
      std::cerr << "[login] " << e.what() << "\n";
      send_err(r, 500, "server_error", "サーバエラーが発生しました");
    }
  }

  // ---- OTP 照合 → セッション昇格（トークン回転）----
  void h_otp_verify(const Request& q, Response& r) {
    const std::string ip = client_ip(q, cfg);
    if (!guard(q, r, ip, "otp", 30)) return;
    json b;
    if (!parse_body(q, b)) return send_err(r, 400, "bad_request", "JSON が不正です");
    std::string code = jstr(b, "code", 16);
    code.erase(std::remove_if(code.begin(), code.end(),
                              [](unsigned char c) { return std::isspace(c) || c == '-'; }), code.end());
    if (code.size() != 6 || !std::all_of(code.begin(), code.end(), [](char c) { return c >= '0' && c <= '9'; }))
      return send_err(r, 400, "invalid_code", "6桁の数字を入力してください");

    const std::string token = get_cookie(q, "sid");
    if (token.empty()) return send_err(r, 401, "no_session", "セッションがありません。最初からやり直してください。");
    const std::string sid = util::sha256_hex(token);

    int status = 500;
    json out = {{"code", "server_error"}, {"error", "サーバエラーが発生しました"}};
    std::string new_token, mail_to, mail_code;

    try {
      db.tx([&](pqxx::work& w) {
        SessionRow s;
        if (!load_session(w, sid, s, " FOR UPDATE OF s")) {
          status = 401; out = {{"code", "no_session"}, {"error", "セッションの有効期限が切れました。最初からやり直してください。"}}; return;
        }
        if (s.state != "pending") {
          status = 400; out = {{"code", "bad_state"}, {"error", "このセッションは既に認証済みです"}}; return;
        }
        auto res = w.exec_params(
            "SELECT id, code_hash, attempts, (expires_at <= now()) AS expired "
            "FROM otp_codes WHERE session_id=$1 AND consumed_at IS NULL "
            "ORDER BY id DESC LIMIT 1 FOR UPDATE", sid);
        if (res.empty()) {
          status = 400; out = {{"code", "no_code"}, {"error", "コードがありません。再送信してください。"}}; return;
        }
        const long long oid   = res[0][0].as<long long>();
        const std::string exp = res[0][1].as<std::string>();
        const int attempts    = res[0][2].as<int>();
        const bool expired    = res[0][3].as<bool>();

        if (expired) {
          status = 400; out = {{"code", "expired"}, {"error", "コードの有効期限が切れました。再送信してください。"}}; return;
        }
        if (attempts >= cfg.otp_max_attempts) {
          w.exec_params("UPDATE otp_codes SET consumed_at=now() WHERE id=$1", oid);
          status = 400; out = {{"code", "too_many_attempts"}, {"error", "試行回数の上限に達しました。コードを再送信してください。"}}; return;
        }
        // 失敗しても attempts を確定させるため、例外を投げず正常 return (=COMMIT)
        w.exec_params("UPDATE otp_codes SET attempts=attempts+1 WHERE id=$1", oid);
        if (!util::ct_equal(otp_hash(sid, code), exp)) {
          status = 401;
          out = {{"code", "wrong_code"}, {"error", "コードが正しくありません"},
                 {"remaining", cfg.otp_max_attempts - (attempts + 1)}};
          return;
        }
        w.exec_params("UPDATE otp_codes SET consumed_at=now() WHERE id=$1", oid);
        w.exec_params("UPDATE users SET email_verified=TRUE, last_login_at=now() WHERE id=$1", s.user_id);
        w.exec_params("DELETE FROM sessions WHERE id_hash=$1", sid);  // 回転
        new_token = util::random_token(32);
        w.exec_params(
            "INSERT INTO sessions(id_hash,user_id,state,ip,user_agent,expires_at) "
            "VALUES($1,$2,'active',$3,$4, now()+make_interval(secs=>$5::int))",
            util::sha256_hex(new_token), s.user_id, ip, ua(q), cfg.session_ttl);
        status = 200;
        out = {{"ok", true}, {"user", {{"email", s.email}, {"email_verified", true}}}};
      });
      if (status == 200) set_session_cookie(r, cfg, new_token, cfg.session_ttl);
      send_json(r, status, out);
    } catch (const std::exception& e) {
      std::cerr << "[otp] " << e.what() << "\n";
      send_err(r, 500, "server_error", "サーバエラーが発生しました");
    }
  }

  // ---- OTP 再送 ----
  void h_otp_resend(const Request& q, Response& r) {
    const std::string ip = client_ip(q, cfg);
    if (!guard(q, r, ip, "resend", 10)) return;
    const std::string token = get_cookie(q, "sid");
    if (token.empty()) return send_err(r, 401, "no_session", "セッションがありません。最初からやり直してください。");
    const std::string sid = util::sha256_hex(token);

    int status = 500;
    json out = {{"code", "server_error"}, {"error", "サーバエラーが発生しました"}};
    std::string to, code, purpose;
    try {
      db.tx([&](pqxx::work& w) {
        SessionRow s;
        if (!load_session(w, sid, s, " FOR UPDATE OF s")) {
          status = 401; out = {{"code", "no_session"}, {"error", "セッションの有効期限が切れました。最初からやり直してください。"}}; return;
        }
        if (s.state != "pending") {
          status = 400; out = {{"code", "bad_state"}, {"error", "既に認証済みです"}}; return;
        }
        auto res = w.exec_params(
            "SELECT (SELECT COALESCE(EXTRACT(EPOCH FROM (now()-max(created_at)))::int, 999999) "
            "        FROM otp_codes WHERE session_id=$1) AS since, "
            "       (SELECT count(*) FROM otp_codes "
            "        WHERE user_id=$2 AND created_at > now()-interval '1 hour') AS hourly",
            sid, s.user_id);
        const int since  = res[0][0].as<int>();
        const int hourly = res[0][1].as<int>();
        if (since < cfg.otp_resend_cd) {
          status = 429;
          out = {{"code", "cooldown"}, {"error", "再送はもう少し待ってください"},
                 {"retry_after", cfg.otp_resend_cd - since}};
          return;
        }
        if (hourly >= cfg.otp_max_per_hour) {
          status = 429;
          out = {{"code", "hourly_limit"}, {"error", "1時間あたりの送信上限に達しました。時間をおいて再試行してください。"}};
          return;
        }
        w.exec_params("UPDATE otp_codes SET consumed_at=now() WHERE session_id=$1 AND consumed_at IS NULL", sid);
        code    = util::otp6();
        purpose = s.verified ? "login" : "verify_email";
        to      = s.email;
        w.exec_params(
            "INSERT INTO otp_codes(user_id,session_id,purpose,code_hash,expires_at) "
            "VALUES($1,$2,$3,$4, now()+make_interval(secs=>$5::int))",
            s.user_id, sid, purpose, otp_hash(sid, code), cfg.otp_ttl);
        status = 200;
        out = {{"ok", true}, {"expires_in", cfg.otp_ttl}, {"resend_after", cfg.otp_resend_cd}};
      });
      if (status == 200) send_otp_mail(to, code, purpose);
      send_json(r, status, out);
    } catch (const std::exception& e) {
      std::cerr << "[resend] " << e.what() << "\n";
      send_err(r, 500, "server_error", "サーバエラーが発生しました");
    }
  }

  // ---- ログアウト ----
  void h_logout(const Request& q, Response& r) {
    if (!origin_ok(q, cfg)) return send_err(r, 403, "bad_origin", "Origin が不正です");
    const std::string token = get_cookie(q, "sid");
    try {
      if (!token.empty()) {
        auto sid = util::sha256_hex(token);
        db.tx([&](pqxx::work& w) { w.exec_params("DELETE FROM sessions WHERE id_hash=$1", sid); });
      }
    } catch (const std::exception& e) { std::cerr << "[logout] " << e.what() << "\n"; }
    set_session_cookie(r, cfg, "", 0);
    send_json(r, 200, {{"ok", true}});
  }

  // ---- セッション状態（リロード復元用）----
  void h_session(const Request& q, Response& r) {
    const std::string token = get_cookie(q, "sid");
    if (token.empty()) return send_err(r, 401, "no_session", "未ログイン");
    try {
      auto sid = util::sha256_hex(token);
      SessionRow s;
      bool found = db.tx([&](pqxx::work& w) { return load_session(w, sid, s); });
      if (!found) { set_session_cookie(r, cfg, "", 0); return send_err(r, 401, "no_session", "未ログイン"); }
      if (s.state == "active")
        return send_json(r, 200, {{"state", "active"},
                                  {"user", {{"email", s.email}, {"email_verified", s.verified}}}});
      send_json(r, 200, {{"state", "pending"},
                         {"purpose", s.verified ? "login" : "verify_email"},
                         {"email", util::mask_email(s.email)},
                         {"expires_in", cfg.otp_ttl},
                         {"resend_after", cfg.otp_resend_cd}});
    } catch (const std::exception& e) {
      std::cerr << "[session] " << e.what() << "\n";
      send_err(r, 500, "server_error", "サーバエラーが発生しました");
    }
  }

  // ---- 保護 API の例 ----
  void h_me(const Request& q, Response& r) {
    const std::string token = get_cookie(q, "sid");
    if (token.empty()) return send_err(r, 401, "unauthorized", "ログインが必要です");
    try {
      auto sid = util::sha256_hex(token);
      SessionRow s;
      bool ok = db.tx([&](pqxx::work& w) {
        if (!load_session(w, sid, s)) return false;
        if (s.state != "active") return false;
        // スライディング更新（残りが半分以下なら延長）
        w.exec_params(
            "UPDATE sessions SET expires_at = now()+make_interval(secs=>$2::int) "
            "WHERE id_hash=$1 AND expires_at < now()+make_interval(secs=>$3::int)",
            sid, cfg.session_ttl, cfg.session_ttl / 2);
        return true;
      });
      if (!ok) return send_err(r, 401, "unauthorized", "ログインが必要です");
      send_json(r, 200, {{"email", s.email}, {"email_verified", s.verified}});
    } catch (const std::exception& e) {
      std::cerr << "[me] " << e.what() << "\n";
      send_err(r, 500, "server_error", "サーバエラーが発生しました");
    }
  }
};

// ---------------------------------------------------------------- main
static httplib::Server* g_svr = nullptr;
static void on_signal(int) { if (g_svr) g_svr->stop(); }

int main() {
  util::load_dotenv(util::env("ENV_FILE", ".env"));
  if (sodium_init() < 0) { std::cerr << "sodium_init 失敗\n"; return 1; }
  curl_global_init(CURL_GLOBAL_DEFAULT);
  std::signal(SIGPIPE, SIG_IGN);

  Config cfg = load_config();
  std::unique_ptr<App> app;
  try {
    app = std::make_unique<App>(cfg);
  } catch (const std::exception& e) {
    std::cerr << "起動失敗(DB接続など): " << e.what() << "\n";
    return 1;
  }
  cfg = app->cfg;

  std::unique_ptr<httplib::Server> svr;
#ifdef CPPHTTPLIB_OPENSSL_SUPPORT
  if (!cfg.tls_cert.empty() && !cfg.tls_key.empty())
    svr = std::make_unique<httplib::SSLServer>(cfg.tls_cert.c_str(), cfg.tls_key.c_str());
  else
#endif
    svr = std::make_unique<httplib::Server>();

  if (!svr->is_valid()) { std::cerr << "サーバ初期化失敗(TLS設定?)\n"; return 1; }

  app->routes(*svr);
  if (!svr->set_mount_point("/", cfg.web_root))
    std::cerr << "[warn] WEB_ROOT が見つかりません: " << cfg.web_root << "\n";

  svr->new_task_queue = [n = (size_t)cfg.threads] { return new httplib::ThreadPool(n); };
  svr->set_payload_max_length(64 * 1024);
  svr->set_read_timeout(10, 0);
  svr->set_write_timeout(20, 0);
  svr->set_keep_alive_max_count(50);
  svr->set_exception_handler([](const Request&, Response& res, std::exception_ptr ep) {
    try { if (ep) std::rethrow_exception(ep); }
    catch (const std::exception& e) { std::cerr << "[handler] " << e.what() << "\n"; }
    send_err(res, 500, "server_error", "サーバエラーが発生しました");
  });
  svr->set_post_routing_handler([](const Request& q, Response& res) {
    res.set_header("X-Content-Type-Options", "nosniff");
    res.set_header("X-Frame-Options", "DENY");
    res.set_header("Referrer-Policy", "no-referrer");
    res.set_header("Content-Security-Policy",
                   "default-src 'self'; script-src 'self'; style-src 'self'; "
                   "img-src 'self' data:; connect-src 'self'; "
                   "frame-ancestors 'none'; base-uri 'none'; form-action 'self'");
    if (q.path.rfind("/api/", 0) == 0) res.set_header("Cache-Control", "no-store");
  });

  // 期限切れレコードの掃除
  std::atomic<bool> stop{false};
  std::thread cleaner([&] {
    while (!stop) {
      for (int i = 0; i < 300 && !stop; ++i) std::this_thread::sleep_for(1s);
      if (stop) break;
      try {
        app->db.tx([](pqxx::work& w) {
          w.exec("DELETE FROM sessions WHERE expires_at < now()");
          w.exec("DELETE FROM otp_codes WHERE created_at < now() - interval '1 day'");
        });
      } catch (const std::exception& e) { std::cerr << "[cleanup] " << e.what() << "\n"; }
    }
  });

  g_svr = svr.get();
  std::signal(SIGINT, on_signal);
  std::signal(SIGTERM, on_signal);
  std::cout << "listening on " << cfg.bind_addr << ":" << cfg.port
            << "  (web_root=" << cfg.web_root << ")\n";
  if (!svr->listen(cfg.bind_addr, cfg.port)) std::cerr << "listen 失敗\n";

  stop = true;
  cleaner.join();
  curl_global_cleanup();
  std::cout << "bye\n";
  return 0;
}