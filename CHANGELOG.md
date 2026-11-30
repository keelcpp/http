# Changelog

All notable changes to `keelcpp/http` are documented in this file.

## [1.1.0] - 2026-11-30

### Added
- **Zero-allocation non-owning HTTP request descriptor (`keel/http.h`, `src/http.cpp`)**:
  - `HttpHeaderRef` (`StringRef name, value`) and `HttpRequestView` (`StringRef url`, `StringRef user_agent`, `ArrayRef<HttpHeaderRef> headers`, `ByteRef body`, plus full timeout, redirect, retry, `CookieJar*`, and `Atomic<bool>* cancel` options).
  - `HttpClient::execute(const HttpRequestView&, Allocator*)`, `HttpClient::execute_streaming(const HttpRequestView&, FunctionRef<bool(ByteRef)>, Allocator*)`, and `IHttpClient::execute(const HttpRequestView&, Allocator*)` (with a default virtual adapter preserving compatibility with existing `IHttpClient` mocks).

### Performance
- Eliminated intermediate upload body cloning inside `HttpClient::execute_internal`.

### CMake
- Switched `keel_httpConfigVersion.cmake` compatibility policy from `SameMinorVersion` to `SameMajorVersion`.
