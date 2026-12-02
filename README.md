# cpp_mail_auth_pg

 Version: 0.9.1

 date    : 2026/12/02
 
 update :

***

C++ cpp-httplib , Mail Authrize PostgreSQL Example

* PostgreSQL DB
* cpp-httplib
* gcc version 14.2.0
* gmail use
* Linux

***
### setup

```
sudo apt update
sudo apt install -y build-essential cmake pkg-config git curl \
  libpq-dev libpqxx-dev libcurl4-openssl-dev libsodium-dev \
  nlohmann-json3-dev libssl-dev postgresql

mkdir -p third_party
curl -fsSL -o third_party/httplib.h \
  https://raw.githubusercontent.com/yhirose/cpp-httplib/master/httplib.h
# 本番はタグ固定推奨: .../cpp-httplib/v0.18.5/httplib.h
```
***
* Table: schema.sql

***
* .env
```
APP_NAME=MyApp
BIND_ADDR=127.0.0.1
PORT=8080
WEB_ROOT=./web

DATABASE_URL=postgresql://root:admin@127.0.0.1:5432/mydb
DB_POOL=4
THREADS=8

# OTP / セッション
OTP_PEPPER=CHANGE_ME_TO_LONG_RANDOM_HEX   # openssl rand -hex 32
OTP_TTL_SEC=600
OTP_RESEND_COOLDOWN_SEC=60
OTP_MAX_PER_HOUR=5
OTP_MAX_ATTEMPTS=5
PENDING_TTL_SEC=900
SESSION_TTL_SEC=604800

# Gmail SMTP（2段階認証を有効にしたアカウントの「アプリパスワード」）
SMTP_URL=smtps://smtp.gmail.com:465
SMTP_USER=you-mail
SMTP_APP_PASSWORD=you-pass
SMTP_FROM=you-from-mail
SMTP_FROM_NAME=MyApp
SMTP_DEBUG=0

# 本番: HTTPS 前提
#APP_ORIGIN=https://app.example.com
APP_ORIGIN=http://localhost:8080
COOKIE_SECURE=1
TRUST_PROXY=1

# cpp-httplib で直接 TLS 終端する場合（-DENABLE_HTTPS=ON でビルド）
# TLS_CERT=/etc/letsencrypt/live/app.example.com/fullchain.pem
# TLS_KEY=/etc/letsencrypt/live/app.example.com/privkey.pem
```


### --- ビルド ---
```
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j"$(nproc)"
```

### --- 設定 ---
```
cp .env.example .env
sed -i "s/CHANGE_ME_TO_LONG_RANDOM_HEX/$(openssl rand -hex 32)/" .env
vi .env   # DBパスワード / Gmail を記入
```

### --- 起動（.env は自動読込）---
```
./build/otp_auth
### → http://127.0.0.1:8080
```

***
### 登録 → OTP メール受信 → 照合 → me
```
curl -si -c jar.txt -X POST http://127.0.0.1:8080/api/register \
  -H 'Content-Type: application/json' \
  -d '{"email":"you@example.com","password":"SuperSecret123"}'
```

```
curl -si -b jar.txt -c jar.txt -X POST http://127.0.0.1:8080/api/otp/verify \
  -H 'Content-Type: application/json' -d '{"code":"123456"}'
```

```
curl -s -b jar.txt http://127.0.0.1:8080/api/me
```

***
### version
* V_0_9_1: new

***
### blog

https://zenn.dev/knaka0209/scraps/1b0bc3677e619e
