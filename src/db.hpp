#pragma once
#include <pqxx/pqxx>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <type_traits>
#include <vector>

class DbPool {
public:
  DbPool(std::string conninfo, size_t n) : conninfo_(std::move(conninfo)) {
    if (n == 0) n = 1;
    for (size_t i = 0; i < n; ++i) {
      slots_.push_back({std::make_unique<pqxx::connection>(conninfo_)});
      free_.push_back(i);
    }
  }

  class Lease {
  public:
    Lease(DbPool* p, size_t i) : p_(p), i_(i) {}
    Lease(Lease&& o) noexcept : p_(o.p_), i_(o.i_) { o.p_ = nullptr; }
    Lease(const Lease&) = delete;
    Lease& operator=(const Lease&) = delete;
    ~Lease() { if (p_) p_->give_back(i_); }
    pqxx::connection& operator*() { return *p_->slots_[i_].conn; }
  private:
    DbPool* p_; size_t i_;
  };

  Lease take() {
    std::unique_lock<std::mutex> lk(m_);
    cv_.wait(lk, [&] { return !free_.empty(); });
    size_t i = free_.back();
    free_.pop_back();
    auto& c = slots_[i].conn;
    if (!c || !c->is_open()) {
      lk.unlock();
      try {
        auto nc = std::make_unique<pqxx::connection>(conninfo_);
        lk.lock();
        c = std::move(nc);
      } catch (...) {
        lk.lock();
        free_.push_back(i);
        cv_.notify_one();
        throw;
      }
    }
    return Lease(this, i);
  }

  // f(pqxx::work&) が正常終了したら COMMIT、例外なら ROLLBACK
  template <class F>
  auto tx(F&& f) -> std::invoke_result_t<F, pqxx::work&> {
    using R = std::invoke_result_t<F, pqxx::work&>;
    Lease l = take();
    pqxx::work w{*l};
    if constexpr (std::is_void_v<R>) {
      f(w);
      w.commit();
    } else {
      R r = f(w);
      w.commit();
      return r;
    }
  }

private:
  void give_back(size_t i) {
    { std::lock_guard<std::mutex> g(m_); free_.push_back(i); }
    cv_.notify_one();
  }
  struct Slot { std::unique_ptr<pqxx::connection> conn; };
  std::string conninfo_;
  std::vector<Slot> slots_;
  std::vector<size_t> free_;
  std::mutex m_;
  std::condition_variable cv_;
};