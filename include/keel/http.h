#pragma once

#include "keel/array.h"
#include "keel/atomic.h"
#include "keel/error.h"
#include "keel/function.h"
#include "keel/function_ref.h"
#include "keel/result.h"
#include "keel/small_array.h"
#include "keel/string.h"

namespace keel::http {

// ============================================================================
// 1. RFC 3986 URL Parser, Percent-Encoding, Query Builder & Reference Resolver
// ============================================================================

struct ParsedUrl {
    FixedString<16> scheme{};   // "http", "https", "ws", "wss" (lowercase)
    String host{};              // Domain, IPv4, or unbracketed IPv6
    u16 port = 0;               // Explicit or default port (80 or 443)
    String path_and_query{};    // Starts with '/', includes '?query' if present
    bool is_secure = false;     // true for "https" and "wss"
    bool is_websocket = false;  // true for "ws" and "wss"

    ParsedUrl() noexcept = default;
    explicit ParsedUrl(Allocator* alloc) noexcept
        : host(alloc), path_and_query(alloc) {}
};

[[nodiscard]] Result<ParsedUrl> parse_url(StringRef url, Allocator* alloc = nullptr);

// RFC 3986 percent-encoding (unreserved A-Za-z0-9-_.~ preserved).
// When space_as_plus is true, ' ' is encoded as '+' (application/x-www-form-urlencoded).
[[nodiscard]] String url_encode(StringRef input, bool space_as_plus = false, Allocator* alloc = nullptr);

// Strict percent-decoding. Returns ErrorCode::InvalidData on truncated or malformed %XX escape.
[[nodiscard]] Result<String> url_decode(StringRef input, bool plus_as_space = false, Allocator* alloc = nullptr);

struct HttpQueryParam {
    String key{};
    String value{};

    HttpQueryParam() noexcept = default;
    explicit HttpQueryParam(Allocator* alloc) noexcept
        : key(alloc), value(alloc) {}
    HttpQueryParam(String k, String v) noexcept
        : key(keel::move(k)), value(keel::move(v)) {}
};

// Encodes key=value pairs separated by '&' using application/x-www-form-urlencoded rules.
[[nodiscard]] String build_query_string(ArrayRef<HttpQueryParam> params, Allocator* alloc = nullptr);

// Parses a query string (with or without leading '?') into decoded key/value pairs.
[[nodiscard]] Array<HttpQueryParam> parse_query_string(StringRef query, Allocator* alloc = nullptr);

// Resolves a relative or absolute RFC 3986 Location reference against a base URL.
// Returns ErrorCode::InvalidArgument if base_url is invalid or location cannot be resolved.
[[nodiscard]] Result<String> resolve_url(StringRef base_url, StringRef location, Allocator* alloc = nullptr);

class UrlBuilder {
public:
    explicit UrlBuilder(StringRef base_url, Allocator* alloc = nullptr);

    UrlBuilder& add_query(StringRef key, StringRef value);
    UrlBuilder& set_fragment(StringRef fragment);
    [[nodiscard]] String build(Allocator* alloc = nullptr) const;

private:
    Allocator* m_alloc = nullptr;
    String m_base{};
    Array<HttpQueryParam> m_params{};
    String m_fragment{};
};

// ============================================================================
// 2. HTTP Headers, Auth Helpers, Multipart Form Builder & RFC 6265 Cookie Jar
// ============================================================================

enum class HttpMethod : u8 {
    Get = 0,
    Post,
    Put,
    Delete,
    Head,
    Patch,
    Options
};

struct HttpHeader {
    String name{};
    String value{};

    HttpHeader() noexcept = default;
    explicit HttpHeader(Allocator* alloc) noexcept
        : name(alloc), value(alloc) {}
    HttpHeader(String n, String v) noexcept
        : name(keel::move(n)), value(keel::move(v)) {}
};

struct HttpHeaderRef {
    StringRef name{};
    StringRef value{};

    constexpr HttpHeaderRef() noexcept = default;
    constexpr HttpHeaderRef(StringRef n, StringRef v) noexcept : name(n), value(v) {}
    HttpHeaderRef(const HttpHeader& h) noexcept : name(h.name.as_ref()), value(h.value.as_ref()) {}
};

[[nodiscard]] HttpHeader make_bearer_auth_header(StringRef token, Allocator* alloc = nullptr);
[[nodiscard]] HttpHeader make_basic_auth_header(StringRef username, StringRef password, Allocator* alloc = nullptr);

struct MultipartPayload {
    Array<u8> body{};
    String content_type{};

    MultipartPayload() noexcept = default;
    explicit MultipartPayload(Allocator* alloc) noexcept
        : body(alloc), content_type(alloc) {}
    MultipartPayload(Array<u8> b, String ct) noexcept
        : body(keel::move(b)), content_type(keel::move(ct)) {}
};

// RFC 7578 multipart/form-data builder with OS-CSPRNG boundary generation.
class MultipartFormData {
public:
    MultipartFormData();
    explicit MultipartFormData(Allocator* alloc);
    explicit MultipartFormData(StringRef custom_boundary, Allocator* alloc = nullptr);

    MultipartFormData& add_field(StringRef name, StringRef value);
    MultipartFormData& add_file(
        StringRef name,
        StringRef filename,
        ByteRef data,
        StringRef content_type = "application/octet-stream"
    );

    [[nodiscard]] StringRef boundary() const noexcept KEEL_LIFETIMEBOUND { return m_boundary.as_ref(); }

    // Serializes the multipart payload and its matching "multipart/form-data; boundary=..." Content-Type.
    [[nodiscard]] MultipartPayload build(Allocator* alloc = nullptr) const;

private:
    struct Part {
        String name{};
        String filename{};
        String content_type{};
        Array<u8> data{};
        bool is_file = false;
    };

    Allocator* m_alloc = nullptr;
    String m_boundary{};
    Array<Part> m_parts{};
};

struct HttpCookie {
    String name{};
    String value{};
    String domain{};
    String path{};
    i64 expires_unix_s = 0; // Seconds since Unix epoch (when has_expiry == true)
    bool has_expiry = false;
    bool secure = false;
    bool http_only = false;
    bool host_only = true;

    HttpCookie() noexcept = default;
    explicit HttpCookie(Allocator* alloc) noexcept
        : name(alloc), value(alloc), domain(alloc), path(alloc) {}
};

// Thread-safe RFC 6265 cookie jar.
class CookieJar {
public:
    CookieJar();
    explicit CookieJar(Allocator* alloc);
    ~CookieJar() noexcept;

    CookieJar(const CookieJar&) = delete;
    CookieJar& operator=(const CookieJar&) = delete;
    CookieJar(CookieJar&& other) noexcept;
    CookieJar& operator=(CookieJar&& other) noexcept;

    void set_cookie(const HttpCookie& cookie);
    void store_from_headers(StringRef request_url, ArrayRef<HttpHeader> response_headers);
    [[nodiscard]] String cookie_header_for(StringRef request_url, Allocator* alloc = nullptr) const;
    [[nodiscard]] usize size() const noexcept;
    void clear() noexcept;

private:
    struct Impl;
    Impl* m_impl = nullptr;
};

// ============================================================================
// 3. Cross-Platform HTTP / HTTPS Client (WinHTTP / libcurl / Emscripten Fetch)
// ============================================================================

struct [[nodiscard]] HttpError {
    ErrorCode code = ErrorCode::Ok;
    i32 os_error = 0;
    u32 attempts = 0;
    u32 redirect_count = 0;
    FixedString<192> message{};

    [[nodiscard]] constexpr bool is_ok() const noexcept { return code == ErrorCode::Ok; }
    [[nodiscard]] constexpr bool is_err() const noexcept { return code != ErrorCode::Ok; }
    [[nodiscard]] explicit constexpr operator bool() const noexcept { return code == ErrorCode::Ok; }
    [[nodiscard]] constexpr Error to_error() const noexcept { return Error{code, os_error}; }

    [[nodiscard]] constexpr bool operator==(const HttpError& other) const noexcept {
        return code == other.code &&
               os_error == other.os_error &&
               attempts == other.attempts &&
               redirect_count == other.redirect_count &&
               message == other.message;
    }
};

struct HttpRetryPolicy {
    u32 max_retries = 0;               // 0 disables automatic retries
    u32 initial_delay_ms = 200;        // Base exponential backoff delay
    u32 max_delay_ms = 10000;          // Maximum sleep between retries (also caps Retry-After)
    bool retry_on_network_error = true;
    bool retry_on_5xx = true;          // 500, 502, 503, 504
    bool retry_on_429 = true;          // 429 Too Many Requests (honors Retry-After seconds)
    bool retry_non_idempotent = false; // When false, only retries GET/HEAD/OPTIONS/PUT/DELETE
};

struct HttpRequest {
    String url{};
    HttpMethod method = HttpMethod::Get;
    SmallArray<HttpHeader, 8> headers{};
    Array<u8> body{};
    String user_agent{};
    u32 connect_timeout_ms = 2500;
    u32 read_timeout_ms = 5000;
    usize max_response_bytes = 16u * 1024u * 1024u; // 16 MB safety cap
    bool follow_redirects = true;
    bool verify_tls_peer = true;
    u32 max_redirects = 10;
    HttpRetryPolicy retry{};
    CookieJar* cookie_jar = nullptr;   // Optional per-request jar (overrides HttpClient default)
    Atomic<bool>* cancel = nullptr;    // Optional cooperative cancellation flag

    HttpRequest() noexcept = default;
    explicit HttpRequest(Allocator* alloc) noexcept
        : url(alloc), headers(alloc), body(alloc), user_agent(alloc) {}
};

// Zero-allocation non-owning HTTP request descriptor (`execute(const HttpRequestView&)`).
struct HttpRequestView {
    StringRef url{};
    HttpMethod method = HttpMethod::Get;
    ArrayRef<HttpHeaderRef> headers{};
    ByteRef body{};
    StringRef user_agent{};
    u32 connect_timeout_ms = 2500;
    u32 read_timeout_ms = 5000;
    usize max_response_bytes = 16u * 1024u * 1024u; // 16 MB safety cap
    bool follow_redirects = true;
    bool verify_tls_peer = true;
    u32 max_redirects = 10;
    HttpRetryPolicy retry{};
    CookieJar* cookie_jar = nullptr;   // Optional per-request jar (overrides HttpClient default)
    Atomic<bool>* cancel = nullptr;    // Optional cooperative cancellation flag
};

struct HttpResponse {
    i32 status_code = 0;
    SmallArray<HttpHeader, 8> headers{};
    Array<u8> body{};
    String content_type{};
    f64 elapsed_ms = 0.0;
    String final_url{};
    u32 redirect_count = 0;
    u32 attempts = 1;
    usize bytes_received = 0;

    HttpResponse() noexcept = default;
    explicit HttpResponse(Allocator* alloc) noexcept
        : headers(alloc), body(alloc), content_type(alloc), final_url(alloc) {}

    [[nodiscard]] bool is_success() const noexcept {
        return status_code >= 200 && status_code < 300;
    }

    [[nodiscard]] StringRef body_as_text() const noexcept KEEL_LIFETIMEBOUND {
        if (body.empty()) return {};
        return StringRef(reinterpret_cast<const char*>(body.data()), body.size());
    }

    [[nodiscard]] StringRef get_header(StringRef name) const noexcept KEEL_LIFETIMEBOUND;
    [[nodiscard]] SmallArray<StringRef, 4> get_headers(StringRef name, Allocator* alloc = nullptr) const KEEL_LIFETIMEBOUND;
};

class IHttpClient {
public:
    virtual ~IHttpClient() = default;
    [[nodiscard]] virtual Result<HttpResponse, HttpError> execute(
        const HttpRequest& request,
        Allocator* alloc = nullptr
    ) const = 0;

    [[nodiscard]] virtual Result<HttpResponse, HttpError> execute(
        const HttpRequestView& request,
        Allocator* alloc = nullptr
    ) const;
};

class HttpClient final : public IHttpClient {
public:
    explicit HttpClient(StringRef default_user_agent = "keel-http/1.0", Allocator* alloc = nullptr);
    ~HttpClient() noexcept override;

    HttpClient(const HttpClient&) = delete;
    HttpClient& operator=(const HttpClient&) = delete;
    HttpClient(HttpClient&& other) noexcept;
    HttpClient& operator=(HttpClient&& other) noexcept;

    // Optional default CookieJar used whenever HttpRequest::cookie_jar is nullptr (caller owns lifetime).
    void set_cookie_jar(CookieJar* jar) noexcept;
    [[nodiscard]] CookieJar* cookie_jar() const noexcept;

    // Optional PEM CA bundle for HTTPS verification (routes HTTPS through pure keel::net + Native TLS 1.3).
    void set_ca_cert_pem(StringRef pem);
    [[nodiscard]] StringRef ca_cert_pem() const noexcept KEEL_LIFETIMEBOUND;

    // Forces the pure keel::net + Native TLS 1.3 HTTP backend even on platforms with WinHTTP/libcurl.
    void set_force_keel_net(bool enabled) noexcept;
    [[nodiscard]] bool force_keel_net() const noexcept;

    // Thread-safe synchronous HTTP/HTTPS execution reusing the underlying OS session pool.
    [[nodiscard]] Result<HttpResponse, HttpError> execute(
        const HttpRequest& request,
        Allocator* alloc = nullptr
    ) const override;

    [[nodiscard]] Result<HttpResponse, HttpError> execute(
        const HttpRequestView& request,
        Allocator* alloc = nullptr
    ) const override;

    // Streaming execution: delivers response body chunks to `on_chunk` without buffering
    // the full payload in HttpResponse::body. Returning false from `on_chunk` aborts with ErrorCode::Cancelled.
    [[nodiscard]] Result<HttpResponse, HttpError> execute_streaming(
        const HttpRequest& request,
        FunctionRef<bool(ByteRef)> on_chunk,
        Allocator* alloc = nullptr
    ) const;

    [[nodiscard]] Result<HttpResponse, HttpError> execute_streaming(
        const HttpRequestView& request,
        FunctionRef<bool(ByteRef)> on_chunk,
        Allocator* alloc = nullptr
    ) const;

    // Streams an HTTP GET response directly to a file on disk.
    [[nodiscard]] Result<HttpResponse, HttpError> download_to_file(
        StringRef url,
        StringRef dest_path,
        ArrayRef<HttpHeader> headers = {},
        u32 timeout_ms = 30000,
        Atomic<bool>* cancel = nullptr,
        Allocator* alloc = nullptr
    ) const;

    // Convenience HTTP verb helpers.
    [[nodiscard]] Result<HttpResponse, HttpError> get(
        StringRef url,
        ArrayRef<HttpHeader> headers = {},
        u32 timeout_ms = 3000,
        Allocator* alloc = nullptr
    ) const;

    [[nodiscard]] Result<HttpResponse, HttpError> head(
        StringRef url,
        ArrayRef<HttpHeader> headers = {},
        u32 timeout_ms = 3000,
        Allocator* alloc = nullptr
    ) const;

    [[nodiscard]] Result<HttpResponse, HttpError> options(
        StringRef url,
        ArrayRef<HttpHeader> headers = {},
        u32 timeout_ms = 3000,
        Allocator* alloc = nullptr
    ) const;

    [[nodiscard]] Result<HttpResponse, HttpError> post(
        StringRef url,
        ByteRef body,
        StringRef content_type = "application/octet-stream",
        ArrayRef<HttpHeader> headers = {},
        u32 timeout_ms = 5000,
        Allocator* alloc = nullptr
    ) const;

    [[nodiscard]] Result<HttpResponse, HttpError> put(
        StringRef url,
        ByteRef body,
        StringRef content_type = "application/octet-stream",
        ArrayRef<HttpHeader> headers = {},
        u32 timeout_ms = 5000,
        Allocator* alloc = nullptr
    ) const;

    [[nodiscard]] Result<HttpResponse, HttpError> patch(
        StringRef url,
        ByteRef body,
        StringRef content_type = "application/octet-stream",
        ArrayRef<HttpHeader> headers = {},
        u32 timeout_ms = 5000,
        Allocator* alloc = nullptr
    ) const;

    [[nodiscard]] Result<HttpResponse, HttpError> del(
        StringRef url,
        ArrayRef<HttpHeader> headers = {},
        u32 timeout_ms = 5000,
        Allocator* alloc = nullptr
    ) const;

    [[nodiscard]] Result<HttpResponse, HttpError> post_form(
        StringRef url,
        ArrayRef<HttpQueryParam> fields,
        ArrayRef<HttpHeader> headers = {},
        u32 timeout_ms = 5000,
        Allocator* alloc = nullptr
    ) const;

    [[nodiscard]] Result<HttpResponse, HttpError> post_multipart(
        StringRef url,
        const MultipartFormData& form,
        ArrayRef<HttpHeader> headers = {},
        u32 timeout_ms = 10000,
        Allocator* alloc = nullptr
    ) const;

    // Returns active native backend identifier ("WinHTTP", "libcurl", "EmscriptenFetch", or "OfflineStub").
    [[nodiscard]] static StringRef backend_name() noexcept;

private:
    struct Impl;
    Impl* m_impl = nullptr;

    [[nodiscard]] Result<HttpResponse, HttpError> execute_internal(
        const HttpRequestView& request,
        FunctionRef<bool(ByteRef)> on_chunk,
        bool streaming,
        Allocator* alloc
    ) const;
};

// ============================================================================
// 4. Cross-Platform WebSocket Client (WinHTTP WS / libcurl WS / Emscripten WS)
// ============================================================================

enum class WebSocketState : u8 {
    Disconnected = 0,
    Connecting,
    Connected,
    Closing,
    Error
};

enum class WebSocketFrameType : u8 {
    Text = 0,
    Binary,
    Close
};

struct WebSocketMessage {
    WebSocketFrameType type = WebSocketFrameType::Text;
    Array<u8> data{};
    u16 close_status = 1000;

    WebSocketMessage() noexcept = default;
    explicit WebSocketMessage(Allocator* alloc) noexcept
        : data(alloc) {}

    [[nodiscard]] StringRef as_text() const noexcept KEEL_LIFETIMEBOUND {
        if (data.empty()) return {};
        return StringRef(reinterpret_cast<const char*>(data.data()), data.size());
    }
};

struct WebSocketConnectOptions {
    SmallArray<HttpHeader, 8> headers{};
    String user_agent{};
    String ca_cert_pem{};
    u32 connect_timeout_ms = 5000;
    u32 read_timeout_ms = 5000;
    usize max_message_bytes = 16u * 1024u * 1024u;
    bool verify_tls_peer = true;
    bool force_keel_net = false;
    Atomic<bool>* cancel = nullptr;

    WebSocketConnectOptions() noexcept = default;
    explicit WebSocketConnectOptions(Allocator* alloc) noexcept
        : headers(alloc), user_agent(alloc), ca_cert_pem(alloc) {}
};

class IWebSocketClient {
public:
    virtual ~IWebSocketClient() = default;
    [[nodiscard]] virtual Error connect(StringRef url, const WebSocketConnectOptions& options = {}) = 0;
    [[nodiscard]] virtual Error send_text(StringRef text) = 0;
    [[nodiscard]] virtual Error send_binary(ByteRef payload) = 0;
    [[nodiscard]] virtual Result<WebSocketMessage> receive(u32 timeout_ms = 5000, Allocator* alloc = nullptr) = 0;
    [[nodiscard]] virtual Error receive_into(u32 timeout_ms, WebSocketMessage& out_message) = 0;
    [[nodiscard]] Error receive_into(WebSocketMessage& out_message) { return receive_into(5000, out_message); }
    virtual void close(u16 status_code = 1000, StringRef reason = "Normal closure") noexcept = 0;
    [[nodiscard]] virtual WebSocketState state() const noexcept = 0;
    [[nodiscard]] virtual FixedString<192> last_error() const noexcept = 0;
};

class WebSocketClient final : public IWebSocketClient {
public:
    WebSocketClient();
    explicit WebSocketClient(Allocator* alloc);
    ~WebSocketClient() noexcept override;

    WebSocketClient(const WebSocketClient&) = delete;
    WebSocketClient& operator=(const WebSocketClient&) = delete;
    WebSocketClient(WebSocketClient&& other) noexcept;
    WebSocketClient& operator=(WebSocketClient&& other) noexcept;

    [[nodiscard]] Error connect(StringRef url, const WebSocketConnectOptions& options = {}) override;
    [[nodiscard]] Error send_text(StringRef text) override;
    [[nodiscard]] Error send_binary(ByteRef payload) override;
    [[nodiscard]] Result<WebSocketMessage> receive(u32 timeout_ms = 5000, Allocator* alloc = nullptr) override;
    [[nodiscard]] Error receive_into(u32 timeout_ms, WebSocketMessage& out_message) override;
    [[nodiscard]] Error receive_into(WebSocketMessage& out_message) { return receive_into(5000, out_message); }
    void close(u16 status_code = 1000, StringRef reason = "Normal closure") noexcept override;

    [[nodiscard]] WebSocketState state() const noexcept override;
    [[nodiscard]] FixedString<192> last_error() const noexcept override;

private:
    struct Impl;
    Impl* m_impl = nullptr;
};

// ============================================================================
// 5. Embeddable HTTP/1.1 + HTTPS Server (backed by keel::net + Native TLS 1.3)
// ============================================================================

struct HttpServerRequest {
    HttpMethod method = HttpMethod::Get;
    String raw_method{};
    String path{};
    String query{};
    SmallArray<HttpHeader, 16> headers{};
    Array<u8> body{};
    String remote_addr{};
    bool is_tls = false;

    HttpServerRequest() noexcept = default;
    explicit HttpServerRequest(Allocator* alloc) noexcept
        : raw_method(alloc), path(alloc), query(alloc), headers(alloc), body(alloc), remote_addr(alloc) {}

    [[nodiscard]] StringRef get_header(StringRef name) const noexcept KEEL_LIFETIMEBOUND;
    [[nodiscard]] StringRef body_as_text() const noexcept KEEL_LIFETIMEBOUND {
        if (body.empty()) return {};
        return StringRef(reinterpret_cast<const char*>(body.data()), body.size());
    }
};

struct HttpServerResponse {
    i32 status_code = 200;
    SmallArray<HttpHeader, 8> headers{};
    Array<u8> body{};

    HttpServerResponse() noexcept = default;
    explicit HttpServerResponse(Allocator* alloc) noexcept
        : headers(alloc), body(alloc) {}

    void set_header(StringRef name, StringRef value);
    void set_text(StringRef text, StringRef content_type = "text/plain; charset=utf-8");
    void set_json(StringRef json);
    void set_bytes(ByteRef data, StringRef content_type = "application/octet-stream");
};

struct HttpServerConfig {
    String bind_host{};
    u16 port = 0;
    String cert_chain_pem{};
    String private_key_pem{};
    u32 max_clients = 32;
    u32 io_timeout_ms = 10000;
    usize max_header_bytes = 32u * 1024u;
    usize max_body_bytes = 16u * 1024u * 1024u;
    bool keep_alive = true;

    HttpServerConfig() noexcept = default;
    explicit HttpServerConfig(Allocator* alloc) noexcept
        : bind_host(alloc), cert_chain_pem(alloc), private_key_pem(alloc) {}
};

using HttpHandler = Function<void(const HttpServerRequest&, HttpServerResponse&)>;

class HttpServer {
public:
    constexpr HttpServer() noexcept = default;
    ~HttpServer() noexcept { stop(); }

    HttpServer(const HttpServer&) = delete;
    HttpServer& operator=(const HttpServer&) = delete;
    HttpServer(HttpServer&& other) noexcept : m_impl(other.m_impl) { other.m_impl = nullptr; }
    HttpServer& operator=(HttpServer&& other) noexcept;

    [[nodiscard]] static Result<HttpServer> create(
        const HttpServerConfig& cfg,
        HttpHandler handler,
        Allocator* alloc = nullptr
    );

    [[nodiscard]] Error start();
    void stop() noexcept;

    [[nodiscard]] bool is_running() const noexcept;
    [[nodiscard]] u16 port() const noexcept;
    [[nodiscard]] bool is_tls() const noexcept;

private:
    struct Impl;
    Impl* m_impl = nullptr;
};

} // namespace keel::http
