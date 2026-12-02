#pragma once
#include <curl/curl.h>
#include <atomic>
#include <condition_variable>
#include <deque>
#include <iostream>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>
#include "util.hpp"

struct SmtpConfig {
  std::string url = "smtps://smtp.gmail.com:465";  // or smtp://smtp.gmail.com:587 (STARTTLS)
  std::string username, password, from, from_name;
  bool debug = false;
  long timeout_sec = 30;
};

class Mailer {
public:
  Mailer(SmtpConfig cfg, int workers = 2) : cfg_(std::move(cfg)) {
    for (int i = 0; i < workers; ++i) th_.emplace_back([this] { loop(); });
  }
  ~Mailer() {
    { std::lock_guard<std::mutex> g(m_); stop_ = true; }
    cv_.notify_all();
    for (auto& t : th_) t.join();
  }
  void enqueue(std::string to, std::string subject, std::string body) {
    { std::lock_guard<std::mutex> g(m_); q_.push_back(Msg{std::move(to), std::move(subject), std::move(body)}); }
    cv_.notify_one();
  }
  bool send_sync(const std::string& to, const std::string& subject, const std::string& body) {
    return smtp_send(Msg{to, subject, body});
  }

private:
  struct Msg { std::string to, subject, body; };
  struct Upload { std::string data; size_t pos = 0; };

  static size_t read_cb(char* ptr, size_t size, size_t nmemb, void* userp) {
    auto* u = static_cast<Upload*>(userp);
    size_t room = size * nmemb, left = u->data.size() - u->pos;
    size_t n = left < room ? left : room;
    if (n == 0) return 0;
    std::memcpy(ptr, u->data.data() + u->pos, n);
    u->pos += n;
    return n;
  }

  std::string build(const Msg& m) const {
    std::string domain = cfg_.from.substr(cfg_.from.find('@') + 1);
    std::ostringstream o;
    o << "Date: " << util::rfc2822_now() << "\r\n"
      << "To: " << util::strip_crlf(m.to) << "\r\n"
      << "From: " << (cfg_.from_name.empty()
                          ? util::strip_crlf(cfg_.from)
                          : util::encode_header(cfg_.from_name) + " <" + util::strip_crlf(cfg_.from) + ">") << "\r\n"
      << "Subject: " << util::encode_header(m.subject) << "\r\n"
      << "Message-ID: <" << util::random_hex(16) << "@" << util::strip_crlf(domain) << ">\r\n"
      << "MIME-Version: 1.0\r\n"
      << "Content-Type: text/plain; charset=UTF-8\r\n"
      << "Content-Transfer-Encoding: base64\r\n"
      << "Auto-Submitted: auto-generated\r\n"
      << "\r\n"
      << util::base64_mime(m.body);
    return o.str();
  }

  bool smtp_send(const Msg& m) {
    if (cfg_.username.empty() || cfg_.password.empty()) {
      std::cerr << "[mail] SMTP 未設定。DEV モードで本文を標準出力します:\n"
                << "---- To: " << m.to << " / " << m.subject << "\n" << m.body << "----\n";
      return true;  // 開発用フォールバック
    }
    Upload up{build(m), 0};
    CURL* curl = curl_easy_init();
    if (!curl) return false;

    curl_slist* rcpt = curl_slist_append(nullptr, ("<" + util::strip_crlf(m.to) + ">").c_str());
    std::string from = "<" + util::strip_crlf(cfg_.from) + ">";

    curl_easy_setopt(curl, CURLOPT_URL, cfg_.url.c_str());
    curl_easy_setopt(curl, CURLOPT_USERNAME, cfg_.username.c_str());
    curl_easy_setopt(curl, CURLOPT_PASSWORD, cfg_.password.c_str());
    if (cfg_.url.rfind("smtp://", 0) == 0)
      curl_easy_setopt(curl, CURLOPT_USE_SSL, (long)CURLUSESSL_ALL);  // 587: STARTTLS 必須
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
    curl_easy_setopt(curl, CURLOPT_MAIL_FROM, from.c_str());
    curl_easy_setopt(curl, CURLOPT_MAIL_RCPT, rcpt);
    curl_easy_setopt(curl, CURLOPT_UPLOAD, 1L);
    curl_easy_setopt(curl, CURLOPT_READFUNCTION, read_cb);
    curl_easy_setopt(curl, CURLOPT_READDATA, &up);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, cfg_.timeout_sec);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 10L);
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);  // マルチスレッド必須
    if (cfg_.debug) curl_easy_setopt(curl, CURLOPT_VERBOSE, 1L);

    CURLcode rc = curl_easy_perform(curl);
    curl_slist_free_all(rcpt);
    curl_easy_cleanup(curl);
    if (rc != CURLE_OK) {
      std::cerr << "[mail] SMTP 失敗: " << curl_easy_strerror(rc) << " (to=" << m.to << ")\n";
      return false;
    }
    std::cout << "[mail] 送信完了 to=" << m.to << " subject=" << m.subject << std::endl;
    return true;
  }

  void loop() {
    for (;;) {
      Msg m;
      {
        std::unique_lock<std::mutex> lk(m_);
        cv_.wait(lk, [&] { return stop_ || !q_.empty(); });
        if (stop_ && q_.empty()) return;
        m = std::move(q_.front());
        q_.pop_front();
      }
      for (int attempt = 1; attempt <= 3; ++attempt) {
        if (smtp_send(m)) break;
        if (attempt < 3) std::this_thread::sleep_for(std::chrono::seconds(2 * attempt));
      }
    }
  }

  SmtpConfig cfg_;
  std::deque<Msg> q_;
  std::mutex m_;
  std::condition_variable cv_;
  std::vector<std::thread> th_;
  bool stop_ = false;
};