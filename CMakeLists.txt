cmake_minimum_required(VERSION 3.16)
project(otp_auth LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

option(ENABLE_HTTPS "cpp-httplib で TLS を直接終端する(通常は nginx 前段)" OFF)

find_package(Threads REQUIRED)
find_package(CURL REQUIRED)
find_package(PostgreSQL REQUIRED)
find_package(nlohmann_json REQUIRED)
find_package(PkgConfig REQUIRED)
pkg_check_modules(PQXX   REQUIRED IMPORTED_TARGET libpqxx)
pkg_check_modules(SODIUM REQUIRED IMPORTED_TARGET libsodium)

add_executable(otp_auth src/main.cpp)
target_include_directories(otp_auth PRIVATE src third_party)
target_compile_options(otp_auth PRIVATE -Wall -Wextra)
target_link_libraries(otp_auth PRIVATE
  PkgConfig::PQXX PkgConfig::SODIUM
  CURL::libcurl PostgreSQL::PostgreSQL
  nlohmann_json::nlohmann_json Threads::Threads)

if(ENABLE_HTTPS)
  find_package(OpenSSL REQUIRED)
  target_compile_definitions(otp_auth PRIVATE CPPHTTPLIB_OPENSSL_SUPPORT)
  target_link_libraries(otp_auth PRIVATE OpenSSL::SSL OpenSSL::Crypto)
endif()