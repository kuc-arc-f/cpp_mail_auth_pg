#pragma once
#include <sodium.h>
#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <fstream>
#include <regex>
#include <string>
#include <vector>

namespace util {

// ---------- env ----------
inline std::string env(const char* k, const std::string& def = "") {
  const char* v = std::getenv(k);
  return (v && *v) ? std::string(v) : def;
}
inline int env_int(const char* k, int def) {
  auto s = env(k);
  if (s.empty()) return def;
  try { return std::stoi(s); } catch (...) { return def; }
}
inline bool env_bool(const char* k, bool def) {
  auto s = env(k);
  if (s.empty()) return def;
  return s == "1" || s == "true" || s == "TRUE" || s == "yes" || s == "on";
}
inline std::string trim(const std::string& s) {
  size_t b = s.find_first_not_of(" \t\r\n");
  if (b == std::string::npos) return "";
  size_t e = s.find_last_not_of(" \t\r\n");
  return s.substr(b, e - b + 1);
}
// 簡易 .env ローダ（既存の環境変数を優先）
inline void load_dotenv(const std::string& path) {
  std::ifstream f(path);
  std::string line;
  while (std::getline(f, line)) {
    line = trim(line);
    if (line.empty() || line[0] == '#') continue;
    auto p = line.find('=');
    if (p == std::string::npos) continue;
    std::string k = trim(line.substr(0, p));
    std::string v = trim(line.substr(p + 1));
    if (v.size() >= 2 && ((v.front() == '"' && v.back() == '"') ||
                          (v.front() == '\'' && v.back() == '\'')))
      v = v.substr(1, v.size() - 2);
    ::setenv(k.c_str(), v.c_str(), 0);
  }
}

// ---------- encoding ----------
inline std::string base64(const unsigned char* d, size_t n, bool url = false, bool pad = true) {
  const char* T = url
      ? "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
      : "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string o;
  o.reserve(((n + 2) / 3) * 4);
  size_t i = 0;
  for (; i + 3 <= n; i += 3) {
    uint32_t v = (uint32_t(d[i]) << 16) | (uint32_t(d[i + 1]) << 8) | d[i + 2];
    o += T[(v >> 18) & 63]; o += T[(v >> 12) & 63];
    o += T[(v >> 6) & 63];  o += T[v & 63];
  }
  size_t rem = n - i;
  if (rem == 1) {
    uint32_t v = uint32_t(d[i]) << 16;
    o += T[(v >> 18) & 63]; o += T[(v >> 12) & 63];
    if (pad) o += "==";
  } else if (rem == 2) {
    uint32_t v = (uint32_t(d[i]) << 16) | (uint32_t(d[i + 1]) << 8);
    o += T[(v >> 18) & 63]; o += T[(v >> 12) & 63]; o += T[(v >> 6) & 63];
    if (pad) o += "=";
  }
  return o;
}
inline std::string base64_mime(const std::string& s) {  // 76桁折り返し
  auto b = base64(reinterpret_cast<const unsigned char*>(s.data()), s.size());
  std::string o;
  for (size_t i = 0; i < b.size(); i += 76) o += b.substr(i, 76) + "\r\n";
  return o;
}
inline std::string hex(const unsigned char* d, size_t n) {
  static const char* h = "0123456789abcdef";
  std::string o(n * 2, '0');
  for (size_t i = 0; i < n; ++i) { o[2 * i] = h[d[i] >> 4]; o[2 * i + 1] = h[d[i] & 15]; }
  return o;
}
inline std::string sha256_hex(const std::string& in) {
  unsigned char out[crypto_hash_sha256_BYTES];
  crypto_hash_sha256(out, reinterpret_cast<const unsigned char*>(in.data()), in.size());
  return hex(out, sizeof out);
}
inline std::string random_token(size_t nbytes = 32) {
  std::vector<unsigned char> b(nbytes);
  randombytes_buf(b.data(), b.size());
  return base64(b.data(), b.size(), /*url=*/true, /*pad=*/false);
}
inline std::string random_hex(size_t nbytes = 16) {
  std::vector<unsigned char> b(nbytes);
  randombytes_buf(b.data(), b.size());
  return hex(b.data(), b.size());
}
inline std::string otp6() {
  char buf[8];
  std::snprintf(buf, sizeof buf, "%06u", randombytes_uniform(1000000u));
  return buf;
}
inline bool ct_equal(const std::string& a, const std::string& b) {
  return a.size() == b.size() && sodium_memcmp(a.data(), b.data(), a.size()) == 0;
}

// ---------- mail helpers ----------
inline std::string lower(std::string s) {
  std::transform(s.begin(), s.end(), s.begin(),
                 [](unsigned char c) { return std::tolower(c); });
  return s;
}
inline std::string normalize_email(const std::string& s) { return lower(trim(s)); }
inline bool valid_email(const std::string& s) {
  if (s.size() < 3 || s.size() > 254) return false;
  static const std::regex re(R"(^[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}$)");
  return std::regex_match(s, re);
}
inline std::string mask_email(const std::string& e) {
  auto at = e.find('@');
  if (at == std::string::npos || at == 0) return "***";
  return e.substr(0, 1) + "***" + e.substr(at);
}
inline std::string strip_crlf(std::string s) {  // ヘッダインジェクション対策
  s.erase(std::remove_if(s.begin(), s.end(), [](char c) { return c == '\r' || c == '\n'; }), s.end());
  return s;
}
inline std::string remove_spaces(std::string s) {
  s.erase(std::remove_if(s.begin(), s.end(), [](unsigned char c) { return std::isspace(c); }), s.end());
  return s;
}
inline std::string rfc2822_now() {
  std::time_t t = std::time(nullptr);
  std::tm tm{};
  gmtime_r(&t, &tm);
  char buf[64];
  std::strftime(buf, sizeof buf, "%a, %d %b %Y %H:%M:%S +0000", &tm);
  return buf;
}
// RFC 2047 encoded-word（日本語件名用）
inline std::string encode_header(const std::string& s) {
  bool ascii = std::all_of(s.begin(), s.end(), [](unsigned char c) { return c >= 0x20 && c < 0x7f; });
  if (ascii) return strip_crlf(s);
  return "=?UTF-8?B?" + base64(reinterpret_cast<const unsigned char*>(s.data()), s.size()) + "?=";
}

}  // namespace util