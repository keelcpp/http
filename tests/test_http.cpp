#include "keel/http.h"
#include "keel/arena.h"
#include "keel/format.h"
#include "keel/fs.h"
#if !defined(__EMSCRIPTEN__)
#include "keel/net/addr.h"
#include "keel/net/stream.h"
#include "keel/net/tcp.h"
#include "keel/net/tls.h"
#include "keel/thread.h"
#endif
#include "keel/time.h"

namespace {

using namespace keel::http;

keel::i32 g_failures = 0;

void check_impl(bool cond, const char* expr, const char* file, keel::i32 line) {
    if (!cond) {
        keel::eprintln("[FAIL] {}:{}: {}", file, line, expr);
        ++g_failures;
    }
}

#define CHECK(expr) check_impl((expr), #expr, __FILE__, __LINE__)

class MockHttpClient final : public IHttpClient {
public:
    keel::Result<HttpResponse, HttpError> execute(
        const HttpRequest& request,
        keel::Allocator* alloc = nullptr
    ) const override {
        if (request.cancel && request.cancel->load(keel::MemoryOrder::Acquire)) {
            HttpError err{};
            err.code = keel::ErrorCode::Cancelled;
            err.message.set("Cancelled");
            return err;
        }
        HttpResponse resp(alloc);
        if (request.url == "https://api.example.com/echo") {
            resp.status_code = 200;
            resp.content_type = keel::String::from("text/plain", alloc);
            resp.headers.push_back(HttpHeader(
                keel::String::from("X-Server", alloc),
                keel::String::from("keel-mock", alloc)
            ));
            resp.headers.push_back(HttpHeader(
                keel::String::from("Set-Cookie", alloc),
                keel::String::from("a=1", alloc)
            ));
            resp.headers.push_back(HttpHeader(
                keel::String::from("Set-Cookie", alloc),
                keel::String::from("b=2", alloc)
            ));
            resp.body.append(keel::ByteRef(request.body));
            resp.bytes_received = request.body.size();
        } else {
            resp.status_code = 404;
        }
        return resp;
    }
};

void test_url_parser_and_encoding() {
    {
        const auto ur = parse_url("https://tile.openstreetmap.org/14/9532/5841.png");
        CHECK(ur.is_ok());
        if (ur.is_ok()) {
            const auto& u = ur.value();
            CHECK(u.scheme == "https");
            CHECK(u.is_secure);
            CHECK(!u.is_websocket);
            CHECK(u.host == "tile.openstreetmap.org");
            CHECK(u.port == 443);
            CHECK(u.path_and_query == "/14/9532/5841.png");
        }
    }
    {
        const auto ur = parse_url("  HTTP://Example.COM:8080?foo=1&bar=2#section ");
        CHECK(ur.is_ok());
        if (ur.is_ok()) {
            const auto& u = ur.value();
            CHECK(u.scheme == "http");
            CHECK(!u.is_secure);
            CHECK(!u.is_websocket);
            CHECK(u.host == "Example.COM");
            CHECK(u.port == 8080);
            CHECK(u.path_and_query == "/?foo=1&bar=2");
        }
    }
    {
        const auto ur = parse_url("wss://user:pass@ais.stream.local:8443/live?v=2#frag");
        CHECK(ur.is_ok());
        if (ur.is_ok()) {
            const auto& u = ur.value();
            CHECK(u.scheme == "wss");
            CHECK(u.is_secure);
            CHECK(u.is_websocket);
            CHECK(u.host == "ais.stream.local");
            CHECK(u.port == 8443);
            CHECK(u.path_and_query == "/live?v=2");
        }
    }
    {
        const auto ur = parse_url("ws://[::1]:9001/socket");
        CHECK(ur.is_ok());
        if (ur.is_ok()) {
            const auto& u = ur.value();
            CHECK(u.scheme == "ws");
            CHECK(!u.is_secure);
            CHECK(u.is_websocket);
            CHECK(u.host == "::1");
            CHECK(u.port == 9001);
            CHECK(u.path_and_query == "/socket");
        }
    }
    {
        CHECK(parse_url("").is_err());
        CHECK(parse_url("ftp://example.com/file").is_err());
        CHECK(parse_url("http://example.com:0/").is_err());
        CHECK(parse_url("http://example.com:70000/").is_err());
        CHECK(parse_url("http://[::1/bad").is_err());
        // Reject embedded control characters (CRLF/NUL/TAB injection defense).
        CHECK(parse_url("http://example.com/a\r\nX-Evil: 1").is_err());
        CHECK(parse_url("http://example.com/a\nb").is_err());
        CHECK(parse_url(keel::StringRef("http://example.com/a\0b", 22)).is_err());
    }

    // Percent-encoding & decoding.
    CHECK(url_encode("hello world/a?b=c&d=1~_-.") == "hello%20world%2Fa%3Fb%3Dc%26d%3D1~_-.");
    CHECK(url_encode("a b+c", true) == "a+b%2Bc");
    const auto d1 = url_decode("hello%20world%2Fa");
    CHECK(d1.is_ok() && d1.value() == "hello world/a");
    const auto d2 = url_decode("a+b%2Bc", true);
    CHECK(d2.is_ok() && d2.value() == "a b+c");
    CHECK(url_decode("bad%2").is_err());
    CHECK(url_decode("bad%ZZ").is_err());

    // Query builder & parser with Arena allocator.
    keel::Arena arena(8192);
    keel::Allocator* alloc = arena.allocator();
    UrlBuilder ub("https://api.example.com/v1/search?lang=en", alloc);
    ub.add_query("q", "c++ & http").add_query("page", "2").set_fragment("top");
    const keel::String built = ub.build(alloc);
    CHECK(built == "https://api.example.com/v1/search?lang=en&q=c%2B%2B+%26+http&page=2#top");

    const auto parsed_q = parse_query_string("?lang=en&q=c%2B%2B+%26+http&empty=", alloc);
    CHECK(parsed_q.size() == 3);
    CHECK(parsed_q[0].key == "lang" && parsed_q[0].value == "en");
    CHECK(parsed_q[1].key == "q" && parsed_q[1].value == "c++ & http");
    CHECK(parsed_q[2].key == "empty" && parsed_q[2].value == "");

    // RFC 3986 relative URL resolution.
    const keel::StringRef base = "https://example.com:8443/a/b/c/d?old=1";
    CHECK(resolve_url(base, "http://other.test/x", alloc).value() == "http://other.test/x");
    const keel::StringRef scheme_rel = "//cdn.example.com/img.png";
    CHECK(resolve_url(base, scheme_rel, alloc).value() == "https://cdn.example.com/img.png");
    CHECK(resolve_url(base, "/root/file", alloc).value() == "https://example.com:8443/root/file");
    CHECK(resolve_url(base, "e", alloc).value() == "https://example.com:8443/a/b/c/e");
    CHECK(resolve_url(base, "../g", alloc).value() == "https://example.com:8443/a/b/g");
    CHECK(resolve_url(base, "../../x/y", alloc).value() == "https://example.com:8443/a/x/y");
    CHECK(resolve_url(base, "?new=2", alloc).value() == "https://example.com:8443/a/b/c/d?new=2");
    CHECK(resolve_url(base, "#frag", alloc).value() == "https://example.com:8443/a/b/c/d?old=1#frag");
    CHECK(resolve_url("http://[::1]:8080/dir/page", "../next", alloc).value() == "http://[::1]:8080/next");
    CHECK(resolve_url("not-a-valid-base", "/x").is_err());
}

void test_auth_and_multipart() {
    const auto bearer = make_bearer_auth_header("tok_12345");
    CHECK(bearer.name == "Authorization");
    CHECK(bearer.value == "Bearer tok_12345");

    // RFC 7617 example: "Aladdin:open sesame" -> "QWxhZGRpbjpvcGVuIHNlc2FtZQ=="
    const auto basic = make_basic_auth_header("Aladdin", "open sesame");
    CHECK(basic.name == "Authorization");
    CHECK(basic.value == "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==");

    MultipartFormData form("TestBound123");
    form.add_field("user", "alice");
    const keel::u8 bin[] = {0x00, 0x01, 0xFF, 0x42};
    form.add_file("upload", "a\"b\r\n.bin", keel::ByteRef(bin), "application/octet-stream");

    const MultipartPayload mp = form.build();
    CHECK(mp.content_type == "multipart/form-data; boundary=TestBound123");
    const keel::StringRef body_sv(reinterpret_cast<const char*>(mp.body.data()), mp.body.size());
    CHECK(body_sv.contains("--TestBound123\r\n"));
    CHECK(body_sv.contains("name=\"user\"\r\n\r\nalice\r\n"));
    CHECK(body_sv.contains("filename=\"a%22b.bin\""));
    CHECK(body_sv.contains("--TestBound123--\r\n"));

    // Auto-generated CSPRNG boundary is non-empty and unique.
    MultipartFormData f1;
    MultipartFormData f2;
    CHECK(!f1.boundary().empty());
    CHECK(f1.boundary() != f2.boundary());
}

void test_cookie_jar() {
    CookieJar jar;
    keel::SmallArray<HttpHeader, 8> hdrs;
    hdrs.push_back(HttpHeader(
        keel::String::from("Set-Cookie"),
        keel::String::from("sid=xyz; Path=/; HttpOnly")
    ));
    hdrs.push_back(HttpHeader(
        keel::String::from("Set-Cookie"),
        keel::String::from("admin=yes; Path=/api/admin; Secure")
    ));
    hdrs.push_back(HttpHeader(
        keel::String::from("Set-Cookie"),
        keel::String::from("shared=1; Domain=example.com; Path=/")
    ));
    // Security: evil domain must be rejected for sub.example.com!
    hdrs.push_back(HttpHeader(
        keel::String::from("Set-Cookie"),
        keel::String::from("hijack=1; Domain=other.com; Path=/")
    ));
    // Expired in past must not be stored!
    hdrs.push_back(HttpHeader(
        keel::String::from("Set-Cookie"),
        keel::String::from("old=1; Expires=Sun, 06 Nov 1994 08:49:37 GMT")
    ));

    jar.store_from_headers("https://sub.example.com/api/login", keel::ArrayRef<HttpHeader>(hdrs));
    CHECK(jar.size() == 3);

    // HTTP (non-secure) must NOT send Secure cookie `admin`.
    const keel::String http_cookies = jar.cookie_header_for("http://sub.example.com/api/admin/panel");
    CHECK(http_cookies.as_ref().contains("sid=xyz"));
    CHECK(http_cookies.as_ref().contains("shared=1"));
    CHECK(!http_cookies.as_ref().contains("admin=yes"));

    // HTTPS on /api/admin/panel gets all three, longest path (`admin`) first!
    const keel::String https_cookies = jar.cookie_header_for("https://sub.example.com/api/admin/panel");
    CHECK(https_cookies.as_ref().starts_with("admin=yes; "));
    CHECK(https_cookies.as_ref().contains("sid=xyz"));
    CHECK(https_cookies.as_ref().contains("shared=1"));

    // Another subdomain gets Domain=example.com cookie, NOT host-only `sid`.
    const keel::String other_sub = jar.cookie_header_for("https://other.example.com/");
    CHECK(other_sub == "shared=1");

    // Max-Age=0 deletes cookie (and takes precedence over future Expires per RFC 6265 §5.3).
    keel::SmallArray<HttpHeader, 4> del_hdrs;
    del_hdrs.push_back(HttpHeader(
        keel::String::from("Set-Cookie"),
        keel::String::from("sid=; Path=/; Expires=Wed, 21 Oct 2099 07:28:00 GMT; Max-Age=0")
    ));
    jar.store_from_headers("https://sub.example.com/api/logout", keel::ArrayRef<HttpHeader>(del_hdrs));
    CHECK(jar.size() == 2);
    CHECK(!jar.cookie_header_for("https://sub.example.com/").as_ref().contains("sid="));

    // Future Expires stores cookie; path boundary /api must NOT match /apiv2.
    keel::SmallArray<HttpHeader, 4> edge_hdrs;
    edge_hdrs.push_back(HttpHeader(
        keel::String::from("Set-Cookie"),
        keel::String::from("fut=ok; Path=/api; Expires=Wed, 21 Oct 2099 07:28:00 GMT")
    ));
    jar.store_from_headers("https://sub.example.com/api/v1", keel::ArrayRef<HttpHeader>(edge_hdrs));
    CHECK(jar.cookie_header_for("https://sub.example.com/api").as_ref().contains("fut=ok"));
    CHECK(jar.cookie_header_for("https://sub.example.com/api/items").as_ref().contains("fut=ok"));
    CHECK(!jar.cookie_header_for("https://sub.example.com/apiv2").as_ref().contains("fut=ok"));

    // RFC 6265 §5.1.3: IP literal must reject domain-suffix cookie attributes.
    CookieJar ip_jar;
    keel::SmallArray<HttpHeader, 2> ip_hdrs;
    ip_hdrs.push_back(HttpHeader(
        keel::String::from("Set-Cookie"),
        keel::String::from("bad=1; Domain=0.0.1; Path=/")
    ));
    ip_jar.store_from_headers("http://127.0.0.1:8080/", keel::ArrayRef<HttpHeader>(ip_hdrs));
    CHECK(ip_jar.size() == 0);
}

void test_http_types_and_mock() {
    HttpError ok_err{};
    CHECK(static_cast<bool>(ok_err));
    CHECK(ok_err == HttpError{});

    keel::Arena arena(16384);
    MockHttpClient mock;
    HttpRequest req(arena.allocator());
    req.url = keel::String::from("https://api.example.com/echo", arena.allocator());
    req.method = HttpMethod::Post;
    const keel::StringRef payload = "hello keel::http";
    req.body.append(keel::ByteRef(reinterpret_cast<const keel::u8*>(payload.data()), payload.size()));

    const auto res = mock.execute(req, arena.allocator());
    CHECK(res.is_ok());
    if (res.is_ok()) {
        const HttpResponse& resp = res.value();
        CHECK(resp.is_success());
        CHECK(resp.status_code == 200);
        CHECK(resp.body_as_text() == "hello keel::http");
        CHECK(resp.get_header("x-server") == "keel-mock");
        CHECK(resp.get_header("X-SERVER") == "keel-mock");
        CHECK(resp.get_header("missing").empty());
        const auto cookies = resp.get_headers("set-cookie", arena.allocator());
        CHECK(cookies.size() == 2 && cookies[0] == "a=1" && cookies[1] == "b=2");
    }

    keel::Atomic<bool> cancel_flag(true);
    req.cancel = &cancel_flag;
    const auto cancelled = mock.execute(req, arena.allocator());
    CHECK(cancelled.is_err());
    CHECK(!static_cast<bool>(cancelled.error()));
    CHECK(cancelled.error().code == keel::ErrorCode::Cancelled);

    // K-06: Zero-alloc HttpRequestView through both IHttpClient* and HttpClient
    const HttpHeaderRef view_hdrs[] = {
        HttpHeaderRef("Accept", "image/png"),
        HttpHeaderRef("X-Tile", "12/2048/1365"),
    };
    HttpRequestView rview{};
    rview.url = "https://api.example.com/echo";
    rview.method = HttpMethod::Post;
    rview.headers = keel::ArrayRef<HttpHeaderRef>(view_hdrs, 2);
    rview.body = keel::ByteRef(reinterpret_cast<const keel::u8*>(payload.data()), payload.size());
    rview.user_agent = "guikit-geo/1.1";

    const IHttpClient& iface = mock;
    const auto vres = iface.execute(rview, arena.allocator());
    CHECK(vres.is_ok());
    if (vres.is_ok()) {
        CHECK(vres.value().status_code == 200);
        CHECK(vres.value().body_as_text() == "hello keel::http");
    }

    rview.cancel = &cancel_flag;
    HttpClient real_client("keel-test/1.1", arena.allocator());
    const auto vcanc = real_client.execute(rview, arena.allocator());
    CHECK(vcanc.is_err());
    CHECK(vcanc.error().code == keel::ErrorCode::Cancelled);
}

void test_clients_lifecycle() {
    keel::Arena arena(32768);
    HttpClient http("keel-test/1.0", arena.allocator());
    CHECK(!HttpClient::backend_name().empty());

    // Invalid URLs fail immediately without network I/O
    const auto bad_resp = http.get("ws://not-an-http-url.local/stream");
    CHECK(bad_resp.is_err());
    CHECK(bad_resp.error().code == keel::ErrorCode::InvalidArgument);
    CHECK(!bad_resp.error().message.empty());

    // Pre-cancelled request fails immediately with Cancelled
    keel::Atomic<bool> cancel_flag(true);
    HttpRequest creq{};
    creq.url = keel::String::from("http://127.0.0.1:1/never");
    creq.cancel = &cancel_flag;
    const auto cresp = http.execute(creq);
    CHECK(cresp.is_err());
    CHECK(cresp.error().code == keel::ErrorCode::Cancelled);

    WebSocketClient ws(arena.allocator());
    CHECK(ws.state() == WebSocketState::Disconnected);
    const keel::Error ws_err = ws.connect("https://not-a-websocket-url.local");
    CHECK(ws_err.is_err());
    CHECK(ws_err.code == keel::ErrorCode::InvalidArgument);
    CHECK(ws.state() == WebSocketState::Error);
    CHECK(!ws.last_error().empty());
    ws.close();
    CHECK(ws.state() == WebSocketState::Disconnected);
}

// ============================================================================
// Live Loopback Integration Suite (driven by tests/verify_integration.py)
// ============================================================================
keel::i32 run_integration_suite(
    keel::StringRef base_url,
    keel::StringRef ws_url,
    keel::StringRef closed_url,
    keel::StringRef temp_dir
) {
    HttpClient client("keel-integration/1.0");

    auto url_of = [&base_url](keel::StringRef path) -> keel::String {
        keel::String u = keel::String::from(base_url);
        u.append(path);
        return u;
    };

    // 1. GET with UrlBuilder, custom headers, Bearer & Basic auth.
    {
        UrlBuilder ub(url_of("/echo"));
        ub.add_query("msg", "hello world").add_query("k", "a&b=c");
        keel::SmallArray<HttpHeader, 4> hdrs;
        hdrs.push_back(HttpHeader{keel::String::from("X-Custom"), keel::String::from("KeelValue")});
        hdrs.push_back(make_bearer_auth_header("secret_tok"));
        const auto res = client.get(ub.build(), keel::ArrayRef<HttpHeader>(hdrs), 5000);
        CHECK(res.is_ok());
        if (res.is_ok()) {
            const auto& resp = res.value();
            CHECK(resp.is_success());
            CHECK(resp.status_code == 200);
            CHECK(resp.body_as_text().contains("METHOD=GET"));
            CHECK(resp.body_as_text().contains("QUERY_msg=hello world"));
            CHECK(resp.body_as_text().contains("QUERY_k=a&b=c"));
            CHECK(resp.body_as_text().contains("HDR_x-custom=KeelValue"));
            CHECK(resp.body_as_text().contains("HDR_authorization=Bearer secret_tok"));
            CHECK(resp.body_as_text().contains("HDR_user-agent=keel-integration/1.0"));
        }
    }

    // 2. HEAD, OPTIONS, PUT, PATCH, DELETE, POST form.
    {
        const auto h = client.head(url_of("/head"), {}, 5000);
        CHECK(h.is_ok() && h.value().is_success());
        if (h.is_ok()) {
            CHECK(h.value().status_code == 200);
            CHECK(h.value().body.empty());
            CHECK(h.value().get_header("X-Head-Ok") == "yes");
        }

        const auto op = client.options(url_of("/echo"), {}, 5000);
        CHECK(op.is_ok() && op.value().is_success());
        if (op.is_ok()) {
            CHECK(op.value().status_code == 204);
            CHECK(op.value().get_header("Allow").contains("OPTIONS"));
        }

        const keel::StringRef put_data = "put-payload-123";
        const auto pu = client.put(
            url_of("/echo"),
            keel::ByteRef(reinterpret_cast<const keel::u8*>(put_data.data()), put_data.size()),
            "text/plain", {}, 5000
        );
        CHECK(pu.is_ok() && pu.value().is_success());
        if (pu.is_ok()) {
            CHECK(pu.value().body_as_text().contains("METHOD=PUT"));
            CHECK(pu.value().body_as_text().contains("BODY=put-payload-123"));
        }

        const keel::StringRef patch_data = "patch-payload";
        const auto pa = client.patch(
            url_of("/echo"),
            keel::ByteRef(reinterpret_cast<const keel::u8*>(patch_data.data()), patch_data.size()),
            "text/plain", {}, 5000
        );
        CHECK(pa.is_ok() && pa.value().is_success());
        if (pa.is_ok()) {
            CHECK(pa.value().body_as_text().contains("METHOD=PATCH"));
            CHECK(pa.value().body_as_text().contains("BODY=patch-payload"));
        }

        const auto dl = client.del(url_of("/echo"), {}, 5000);
        CHECK(dl.is_ok() && dl.value().is_success());
        if (dl.is_ok()) {
            CHECK(dl.value().body_as_text().contains("METHOD=DELETE"));
        }

        keel::SmallArray<HttpQueryParam, 4> fields;
        fields.push_back(HttpQueryParam{keel::String::from("name"), keel::String::from("Ada Lovelace")});
        fields.push_back(HttpQueryParam{keel::String::from("lang"), keel::String::from("C++20")});
        const auto pf = client.post_form(url_of("/form"), keel::ArrayRef<HttpQueryParam>(fields), {}, 5000);
        CHECK(pf.is_ok() && pf.value().is_success());
        if (pf.is_ok()) {
            CHECK(pf.value().body_as_text().contains("FIELD_name=Ada Lovelace"));
            CHECK(pf.value().body_as_text().contains("FIELD_lang=C++20"));
        }
    }

    // 3. Multipart upload (fields + binary file with NUL bytes).
    {
        MultipartFormData form;
        form.add_field("title", "hello multipart");
        keel::Array<keel::u8> bin;
        bin.reserve(256);
        for (keel::u32 i = 0; i < 256u; ++i) bin.push_back(keel::as<keel::u8>(i));
        form.add_file("blob", "all_bytes.bin", keel::ByteRef(bin), "application/octet-stream");
        const auto mp = client.post_multipart(url_of("/multipart"), form, {}, 5000);
        CHECK(mp.is_ok() && mp.value().is_success());
        if (mp.is_ok()) {
            CHECK(mp.value().body_as_text().contains("FIELD_title=hello multipart"));
            CHECK(mp.value().body_as_text().contains("FILE_blob=all_bytes.bin:256:OK"));
        }
    }

    // 4. Redirects: relative 302, POST->GET 302, POST->POST 307, loop limit, disabled, cross-origin strip!
    {
        const auto rel = client.get(url_of("/redirect/sub/rel"), {}, 5000);
        CHECK(rel.is_ok() && rel.value().is_success());
        if (rel.is_ok()) {
            CHECK(rel.value().redirect_count == 1);
            CHECK(rel.value().final_url.as_ref().ends_with("/redirect/target"));
            CHECK(rel.value().body_as_text() == "redirect-target-ok");
        }

        // 302 on POST must downgrade to GET and drop body.
        const keel::StringRef pbody = "secret-post-body";
        const auto r302 = client.post(
            url_of("/redirect/302-post"),
            keel::ByteRef(reinterpret_cast<const keel::u8*>(pbody.data()), pbody.size()),
            "text/plain", {}, 5000
        );
        CHECK(r302.is_ok() && r302.value().is_success());
        if (r302.is_ok()) {
            CHECK(r302.value().redirect_count == 1);
            CHECK(r302.value().body_as_text().contains("METHOD=GET"));
            CHECK(!r302.value().body_as_text().contains("secret-post-body"));
        }

        // 307 on POST must preserve POST and body.
        const auto r307 = client.post(
            url_of("/redirect/307-post"),
            keel::ByteRef(reinterpret_cast<const keel::u8*>(pbody.data()), pbody.size()),
            "text/plain", {}, 5000
        );
        CHECK(r307.is_ok() && r307.value().is_success());
        if (r307.is_ok()) {
            CHECK(r307.value().redirect_count == 1);
            CHECK(r307.value().body_as_text().contains("METHOD=POST"));
            CHECK(r307.value().body_as_text().contains("BODY=secret-post-body"));
        }

        // 303 on PUT must downgrade to GET and drop body.
        const auto r303 = client.put(
            url_of("/redirect/303-put"),
            keel::ByteRef(reinterpret_cast<const keel::u8*>(pbody.data()), pbody.size()),
            "text/plain", {}, 5000
        );
        CHECK(r303.is_ok() && r303.value().is_success());
        if (r303.is_ok()) {
            CHECK(r303.value().redirect_count == 1);
            CHECK(r303.value().body_as_text().contains("METHOD=GET"));
            CHECK(!r303.value().body_as_text().contains("secret-post-body"));
        }

        // 308 on POST must preserve POST and body.
        const auto r308 = client.post(
            url_of("/redirect/308-post"),
            keel::ByteRef(reinterpret_cast<const keel::u8*>(pbody.data()), pbody.size()),
            "text/plain", {}, 5000
        );
        CHECK(r308.is_ok() && r308.value().is_success());
        if (r308.is_ok()) {
            CHECK(r308.value().redirect_count == 1);
            CHECK(r308.value().body_as_text().contains("METHOD=POST"));
            CHECK(r308.value().body_as_text().contains("BODY=secret-post-body"));
        }

        // Redirect loop exceeds max_redirects.
        HttpRequest loop_req{};
        loop_req.url = url_of("/redirect/loop");
        loop_req.max_redirects = 3;
        const auto loop_r = client.execute(loop_req);
        CHECK(loop_r.is_err());
        if (loop_r.is_err()) {
            CHECK(loop_r.error().code == keel::ErrorCode::Overflow);
            CHECK(loop_r.error().redirect_count == 3);
            CHECK(loop_r.error().message == "Too many redirects");
        }

        // Disabled redirects return 302 directly.
        HttpRequest no_redir{};
        no_redir.url = url_of("/redirect/sub/rel");
        no_redir.follow_redirects = false;
        const auto nr = client.execute(no_redir);
        CHECK(nr.is_ok());
        if (nr.is_ok()) {
            CHECK(nr.value().status_code == 302);
            CHECK(nr.value().redirect_count == 0);
            CHECK(nr.value().get_header("Location") == "../target");
        }

        // Cross-origin redirect must strip Authorization and Cookie headers!
        keel::SmallArray<HttpHeader, 4> auth_hdrs;
        auth_hdrs.push_back(make_bearer_auth_header("top_secret"));
        auth_hdrs.push_back(HttpHeader{keel::String::from("Cookie"), keel::String::from("sess=keep_private")});
        auth_hdrs.push_back(HttpHeader{keel::String::from("X-Public"), keel::String::from("safe")});
        const auto xorig = client.get(url_of("/redirect/cross-origin"), keel::ArrayRef<HttpHeader>(auth_hdrs), 5000);
        CHECK(xorig.is_ok() && xorig.value().is_success());
        if (xorig.is_ok()) {
            CHECK(xorig.value().redirect_count == 1);
            CHECK(!xorig.value().body_as_text().contains("top_secret"));
            CHECK(!xorig.value().body_as_text().contains("keep_private"));
            CHECK(xorig.value().body_as_text().contains("HDR_x-public=safe"));
        }
    }

    // 5. CookieJar across redirect + persistence + Max-Age=0 deletion.
    {
        CookieJar jar;
        client.set_cookie_jar(&jar);
        const auto login = client.get(url_of("/cookie/login"), {}, 5000);
        CHECK(login.is_ok() && login.value().is_success());
        if (login.is_ok()) {
            CHECK(login.value().redirect_count == 1);
            CHECK(login.value().body_as_text().contains("COOKIE_sid=keel_session_42"));
        }
        CHECK(jar.size() == 1);

        const auto profile = client.get(url_of("/cookie/profile"), {}, 5000);
        CHECK(profile.is_ok() && profile.value().is_success());
        if (profile.is_ok()) {
            CHECK(profile.value().body_as_text().contains("COOKIE_sid=keel_session_42"));
        }

        const auto logout = client.get(url_of("/cookie/logout"), {}, 5000);
        CHECK(logout.is_ok() && logout.value().is_success());
        CHECK(jar.size() == 0);

        const auto after = client.get(url_of("/cookie/profile"), {}, 5000);
        CHECK(after.is_ok() && after.value().is_success());
        if (after.is_ok()) {
            CHECK(!after.value().body_as_text().contains("keel_session_42"));
        }

        // Cross-host CookieJar isolation: host-only cookie on 127.0.0.1 must NOT be sent to localhost!
        const auto login2 = client.get(url_of("/cookie/login"), {}, 5000);
        CHECK(login2.is_ok() && login2.value().is_success() && jar.size() == 1);
        const auto xhost = client.get(url_of("/redirect/cross-host"), {}, 5000);
        CHECK(xhost.is_ok() && xhost.value().is_success());
        if (xhost.is_ok()) {
            CHECK(xhost.value().redirect_count == 1);
            CHECK(!xhost.value().body_as_text().contains("keel_session_42"));
        }
        client.set_cookie_jar(nullptr);
    }

    // 6. Retry policy (503 x2 -> 200, 429 Retry-After -> 200, POST non-idempotent guard,
    //    network-error retry, streaming+redirect & streaming+retry body suppression).
    {
        HttpRequest req503{};
        req503.url = url_of("/retry/flaky503");
        req503.retry.max_retries = 3;
        req503.retry.initial_delay_ms = 20;
        req503.retry.max_delay_ms = 200;
        const auto r503 = client.execute(req503);
        CHECK(r503.is_ok() && r503.value().is_success());
        if (r503.is_ok()) {
            CHECK(r503.value().status_code == 200);
            CHECK(r503.value().attempts == 3);
            CHECK(r503.value().body_as_text() == "recovered-503");
        }

        HttpRequest req429{};
        req429.url = url_of("/retry/rate429");
        req429.retry.max_retries = 2;
        req429.retry.initial_delay_ms = 20;
        const auto r429 = client.execute(req429);
        CHECK(r429.is_ok() && r429.value().is_success());
        if (r429.is_ok()) {
            CHECK(r429.value().attempts == 2);
            CHECK(r429.value().body_as_text() == "recovered-429");
        }

        // POST is NOT retried when retry_non_idempotent == false (default), IS retried when true.
        HttpRequest post_no_retry{};
        post_no_retry.url = url_of("/retry/post503");
        post_no_retry.method = HttpMethod::Post;
        post_no_retry.retry.max_retries = 2;
        post_no_retry.retry.initial_delay_ms = 10;
        const auto pnr = client.execute(post_no_retry);
        CHECK(pnr.is_ok());
        if (pnr.is_ok()) {
            CHECK(!pnr.value().is_success());
            CHECK(pnr.value().status_code == 503);
            CHECK(pnr.value().attempts == 1);
        }

        HttpRequest post_yes_retry = keel::move(post_no_retry);
        post_yes_retry.retry.retry_non_idempotent = true;
        const auto pyr = client.execute(post_yes_retry);
        CHECK(pyr.is_ok() && pyr.value().is_success());
        if (pyr.is_ok()) {
            CHECK(pyr.value().attempts == 2);
            CHECK(pyr.value().body_as_text() == "post-recovered");
        }

        // Network-error retry against closed loopback port.
        HttpRequest net_req{};
        net_req.url = keel::String::from(closed_url);
        net_req.connect_timeout_ms = 500;
        net_req.read_timeout_ms = 500;
        net_req.retry.max_retries = 2;
        net_req.retry.initial_delay_ms = 10;
        net_req.retry.max_delay_ms = 50;
        const auto net_r = client.execute(net_req);
        CHECK(net_r.is_err());
        if (net_r.is_err()) {
            CHECK(net_r.error().attempts == 3);
        }

        // execute_streaming must NOT emit intermediate 302 redirect body into on_chunk!
        HttpRequest sr_redir{};
        sr_redir.url = url_of("/redirect/sub/rel");
        keel::String stream_redir_text;
        const auto sr_r = client.execute_streaming(sr_redir, [&](keel::ByteRef c) -> bool {
            stream_redir_text.append(keel::StringRef(reinterpret_cast<const char*>(c.data()), c.size()));
            return true;
        });
        CHECK(sr_r.is_ok() && sr_r.value().is_success());
        if (sr_r.is_ok()) {
            CHECK(sr_r.value().redirect_count == 1);
        }
        CHECK(stream_redir_text == "redirect-target-ok");

        // execute_streaming must NOT emit 503 error bodies on retries into on_chunk!
        HttpRequest sr_retry{};
        sr_retry.url = url_of("/retry/stream503");
        sr_retry.retry.max_retries = 3;
        sr_retry.retry.initial_delay_ms = 15;
        keel::String stream_retry_text;
        const auto sr_t = client.execute_streaming(sr_retry, [&](keel::ByteRef c) -> bool {
            stream_retry_text.append(keel::StringRef(reinterpret_cast<const char*>(c.data()), c.size()));
            return true;
        });
        CHECK(sr_t.is_ok() && sr_t.value().is_success());
        if (sr_t.is_ok()) {
            CHECK(sr_t.value().attempts == 3);
        }
        CHECK(stream_retry_text == "stream-recovered");
    }

    // 7. Streaming download, early abort, max_response_bytes cap, download_to_file.
    {
        HttpRequest sreq{};
        sreq.url = url_of("/stream/large");
        keel::Array<keel::u8> collected;
        keel::usize chunk_calls = 0;
        const auto sr = client.execute_streaming(sreq, [&](keel::ByteRef chunk) -> bool {
            ++chunk_calls;
            collected.append(chunk);
            return true;
        });
        CHECK(sr.is_ok() && sr.value().is_success());
        if (sr.is_ok()) {
            CHECK(sr.value().body.empty()); // streaming must not duplicate into response.body
            CHECK(sr.value().bytes_received == 256u * 1024u);
        }
        CHECK(collected.size() == 256u * 1024u);
        CHECK(chunk_calls >= 1u);
        bool pattern_ok = true;
        for (keel::usize i = 0; i < collected.size(); ++i) {
            if (collected[i] != keel::as<keel::u8>((i * 31u + 7u) & 0xFFu)) {
                pattern_ok = false;
                break;
            }
        }
        CHECK(pattern_ok);

        // Early abort via chunk callback.
        keel::usize seen = 0;
        const auto ab = client.execute_streaming(sreq, [&](keel::ByteRef chunk) -> bool {
            seen += chunk.size();
            return false; // abort immediately after first chunk
        });
        CHECK(ab.is_err());
        CHECK(seen > 0 && seen < 256u * 1024u);
        if (ab.is_err()) {
            CHECK(ab.error().code == keel::ErrorCode::Cancelled);
            CHECK(ab.error().message.as_ref().contains("Aborted"));
        }

        // max_response_bytes overflow guard.
        HttpRequest cap_req{};
        cap_req.url = url_of("/stream/large");
        cap_req.max_response_bytes = 1024;
        const auto cap_r = client.execute(cap_req);
        CHECK(cap_r.is_err());
        if (cap_r.is_err()) {
            CHECK(cap_r.error().code == keel::ErrorCode::Overflow);
            CHECK(cap_r.error().message.as_ref().contains("max_response_bytes"));
        }

        // download_to_file success + 404 cleanup.
        const keel::String dst = keel::path_join(temp_dir, "downloaded.bin");
        const auto dl_ok = client.download_to_file(url_of("/stream/large"), dst.as_ref(), {}, 10000);
        CHECK(dl_ok.is_ok() && dl_ok.value().is_success());
        if (dl_ok.is_ok()) {
            CHECK(dl_ok.value().bytes_received == 256u * 1024u);
        }
        auto disk = keel::fs_read_file(dst.as_ref());
        CHECK(disk.is_ok() && disk.value().size() == 256u * 1024u);
        if (disk.is_ok()) {
            CHECK(disk.value().size() == collected.size());
            bool eq = true;
            for (keel::usize i = 0; i < collected.size(); ++i) {
                if (disk.value()[i] != collected[i]) { eq = false; break; }
            }
            CHECK(eq);
        }
        keel::discard(keel::fs_remove(dst.as_ref()));

        const keel::String dst404 = keel::path_join(temp_dir, "should_not_exist.bin");
        const auto dl_404 = client.download_to_file(url_of("/not-found"), dst404.as_ref(), {}, 5000);
        CHECK(dl_404.is_ok());
        if (dl_404.is_ok()) {
            CHECK(!dl_404.value().is_success());
            CHECK(dl_404.value().status_code == 404);
        }
        CHECK(!keel::fs_exists(dst404.as_ref()));
    }

    // 8. Timeout test (also verifies sub-500ms WinHTTP infinite-timeout clamp).
    {
        HttpRequest treq{};
        treq.url = url_of("/slow");
        treq.connect_timeout_ms = 500;
        treq.read_timeout_ms = 150;
        const auto tr = client.execute(treq);
        CHECK(tr.is_err());
        if (tr.is_err()) {
            CHECK(tr.error().code == keel::ErrorCode::TimedOut || tr.error().code == keel::ErrorCode::IoError);
            CHECK(!tr.error().message.empty());
        }
    }

    // 9. Live RFC 6455 WebSocket handshake, text echo, binary echo (>125 bytes), receive timeout, and close.
    {
        WebSocketClient ws;
        WebSocketConnectOptions opts{};
        opts.connect_timeout_ms = 5000;
        CHECK(ws.connect(ws_url, opts).is_ok());
        CHECK(ws.state() == WebSocketState::Connected);

        CHECK(ws.send_text("hello websocket keel").is_ok());
        const auto msg_r = ws.receive(5000);
        CHECK(msg_r.is_ok());
        if (msg_r.is_ok()) {
            CHECK(msg_r.value().type == WebSocketFrameType::Text);
            CHECK(msg_r.value().as_text() == "hello websocket keel");
        }

        // Binary message of 512 bytes (exercises 16-bit extended RFC 6455 payload length + NULs).
        keel::Array<keel::u8> bin;
        bin.reserve(512);
        for (keel::u32 i = 0; i < 512u; ++i) {
            bin.push_back(keel::as<keel::u8>((i * 73u + 19u) & 0xFFu));
        }
        CHECK(ws.send_binary(keel::ByteRef(bin)).is_ok());
        WebSocketMessage bmsg{};
        CHECK(ws.receive_into(5000, bmsg).is_ok());
        CHECK(bmsg.type == WebSocketFrameType::Binary);
        CHECK(bmsg.data.size() == bin.size());
        bool bin_ok = (bmsg.data.size() == bin.size());
        for (keel::usize i = 0; bin_ok && i < bin.size(); ++i) {
            if (bmsg.data[i] != bin[i]) bin_ok = false;
        }
        CHECK(bin_ok);

        ws.close(1000, "done");
        CHECK(ws.state() == WebSocketState::Disconnected);
    }

    if (g_failures == 0) {
        keel::println("All keel_http integration tests passed.");
        return 0;
    }
    keel::eprintln("{} integration test(s) failed.", g_failures);
    return 1;
}

#if !defined(__EMSCRIPTEN__)
void test_http_server_and_keel_net_tls() {
    auto handler = [](const HttpServerRequest& req, HttpServerResponse& resp) {
        if (req.path == "/hello") {
            resp.status_code = 200;
            resp.set_header("X-Keel-Tls", req.is_tls ? "yes" : "no");
            resp.set_text("hello from keel http server");
        } else if (req.path == "/api/echo" && req.method == HttpMethod::Post) {
            resp.status_code = 200;
            resp.set_bytes(req.body.as_ref(), "application/octet-stream");
        } else if (req.path == "/big.bin") {
            keel::Array<keel::u8> payload;
            payload.resize(65536u);
            for (keel::usize i = 0u; i < payload.size(); ++i) {
                payload[i] = keel::as<keel::u8>((i * 37u + 11u) & 0xFFu);
            }
            resp.status_code = 200;
            resp.set_bytes(payload.as_ref(), "application/octet-stream");
        } else {
            resp.status_code = 404;
            resp.set_text("not found");
        }
    };

    // 1. Plain HTTP server + KeelNet client
    {
        HttpServerConfig scfg{};
        scfg.bind_host = keel::String::from("127.0.0.1");
        scfg.port = 0u;
        auto srv_r = HttpServer::create(scfg, handler);
        CHECK(srv_r.is_ok());
        if (srv_r.is_err()) return;
        HttpServer srv = keel::move(srv_r.value());
        CHECK(srv.start().is_ok());
        CHECK(srv.is_running() && !srv.is_tls());
        const keel::u16 port = srv.port();
        CHECK(port != 0u);

        HttpClient cli;
        cli.set_force_keel_net(true);
        keel::String url;
        keel::format_into(url, "http://127.0.0.1:{}/hello", keel::as<keel::u32>(port));
        auto gr = cli.get(url.as_ref());
        CHECK(gr.is_ok() && gr.value().status_code == 200);
        if (gr.is_ok()) {
            CHECK(gr.value().body_as_text() == "hello from keel http server");
            CHECK(gr.value().get_header("X-Keel-Tls") == "no");
        }
        srv.stop();
    }

    // 2. HTTPS server (Native TLS 1.3 P-256) + KeelNet CA-pinned client + untrusted rejection + WinHTTP interop
    keel::net::set_preferred_tls_backend(keel::net::TlsBackendKind::Native);
    auto cert_r = keel::net::generate_self_signed_cert("localhost");
    keel::net::set_preferred_tls_backend(keel::net::TlsBackendKind::None);
    CHECK(cert_r.is_ok());
    if (cert_r.is_err()) return;
    const auto& cert = cert_r.value();

    HttpServerConfig scfg{};
    scfg.bind_host = keel::String::from("127.0.0.1");
    scfg.port = 0u;
    scfg.cert_chain_pem = cert.cert_pem.clone();
    scfg.private_key_pem = cert.private_key_pem.clone();
    auto srv_r = HttpServer::create(scfg, handler);
    CHECK(srv_r.is_ok());
    if (srv_r.is_err()) return;
    HttpServer srv = keel::move(srv_r.value());
    CHECK(srv.start().is_ok());
    CHECK(srv.is_running() && srv.is_tls());
    const keel::u16 port = srv.port();

    keel::String base;
    keel::format_into(base, "https://localhost:{}", keel::as<keel::u32>(port));

    // 2a. KeelNet client with pinned CA PEM
    {
        HttpClient cli;
        cli.set_force_keel_net(true);
        cli.set_ca_cert_pem(cert.cert_pem.as_ref());

        keel::String u_hello = base.clone();
        u_hello.append("/hello");
        auto gr = cli.get(u_hello.as_ref());
        CHECK(gr.is_ok() && gr.value().status_code == 200);
        if (gr.is_ok()) {
            CHECK(gr.value().body_as_text() == "hello from keel http server");
            CHECK(gr.value().get_header("X-Keel-Tls") == "yes");
        }

        keel::String u_echo = base.clone();
        u_echo.append("/api/echo");
        const keel::u8 body_bytes[] = "keel-https-echo-payload-12345";
        auto pr = cli.post(u_echo.as_ref(), keel::ByteRef(body_bytes, sizeof(body_bytes) - 1u));
        CHECK(pr.is_ok() && pr.value().status_code == 200);
        if (pr.is_ok()) {
            CHECK(pr.value().body_as_text() == "keel-https-echo-payload-12345");
        }

        keel::String u_big = base.clone();
        u_big.append("/big.bin");
        const auto td = keel::fs_temp_dir();
        CHECK(td.is_ok());
        const keel::String tmp_file = keel::path_join(td.is_ok() ? td.value().as_ref() : keel::StringRef("."), "keel_http_tls_64k.bin");
        auto dl = cli.download_to_file(u_big.as_ref(), tmp_file.as_ref(), {}, 10000u);
        CHECK(dl.is_ok() && dl.value().status_code == 200);
        auto disk = keel::fs_read_file(tmp_file.as_ref());
        CHECK(disk.is_ok() && disk.value().size() == 65536u);
        if (disk.is_ok() && disk.value().size() == 65536u) {
            bool ok = true;
            for (keel::usize i = 0u; i < 65536u; ++i) {
                if (disk.value()[i] != keel::as<keel::u8>((i * 37u + 11u) & 0xFFu)) { ok = false; break; }
            }
            CHECK(ok);
        }
        keel::discard(keel::fs_remove(tmp_file.as_ref()));
    }

    // 2b. Untrusted KeelNet client (no CA PEM, verify_tls_peer = true) MUST reject self-signed cert
    {
        HttpClient bad_cli;
        bad_cli.set_force_keel_net(true);
        HttpRequest req{};
        req.url = base.clone();
        req.url.append("/hello");
        req.verify_tls_peer = true;
        auto br = bad_cli.execute(req);
        CHECK(br.is_err());
        if (br.is_err()) {
            CHECK(br.error().code == keel::ErrorCode::VerificationFailed);
        }
    }

    // 2c. Default OS backend (WinHTTP on Windows) talking to Native TLS 1.3 HttpServer
    {
        HttpClient os_cli;
        HttpRequest req{};
        req.url = base.clone();
        req.url.append("/hello");
        req.verify_tls_peer = false;
        auto or_res = os_cli.execute(req);
        CHECK(or_res.is_ok() && or_res.value().status_code == 200);
        if (or_res.is_ok()) {
            CHECK(or_res.value().get_header("X-Keel-Tls") == "yes");
        }
    }

    // 2d. HTTP/1.1 request smuggling protections (RFC 9112 §6.3 & §7.1)
    {
        auto send_raw_expect_400 = [&](keel::StringRef raw_req) {
            auto tcp_r = keel::net::TcpStream::connect(keel::net::SocketAddr(keel::net::Ipv4Addr::loopback(), port));
            CHECK(tcp_r.is_ok());
            if (tcp_r.is_err()) return;
            keel::net::TcpStream s = keel::move(tcp_r.value());
            keel::net::TlsClientConfig tcfg{};
            tcfg.verify_mode = keel::net::TlsVerifyMode::Peer;
            tcfg.ca_cert_pem = cert.cert_pem.as_ref();
            keel::net::NetStream ns(keel::move(s));
            CHECK(ns.upgrade_client("localhost", tcfg).is_ok());
            CHECK(ns.write_str(raw_req).is_ok());
            keel::net::LineReader lr(4096u);
            keel::String status_line;
            auto lr_r = lr.read_line(ns, status_line, 4096u);
            CHECK(lr_r.is_ok() && lr_r.value());
            CHECK(status_line.as_ref().contains(" 400 "));
            keel::discard(ns.close());
        };
        send_raw_expect_400("POST /api/echo HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n");
        send_raw_expect_400("POST /api/echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nContent-Length: 7\r\n\r\nhello");
        send_raw_expect_400("POST /api/echo HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhelloXX\r\n0\r\n\r\n");
    }

    srv.stop();

    // 3. WebSocketClient wss:// with custom ca_cert_pem over Native TLS 1.3
    {
        auto b64_enc = [](keel::ByteRef in) -> keel::String {
            static constexpr char kA[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            keel::String out;
            keel::usize i = 0u;
            while (i + 3u <= in.size()) {
                const keel::u32 v = (keel::as<keel::u32>(in[i]) << 16u) |
                                    (keel::as<keel::u32>(in[i + 1u]) << 8u) |
                                    keel::as<keel::u32>(in[i + 2u]);
                out.push_back(kA[(v >> 18u) & 0x3Fu]);
                out.push_back(kA[(v >> 12u) & 0x3Fu]);
                out.push_back(kA[(v >> 6u) & 0x3Fu]);
                out.push_back(kA[v & 0x3Fu]);
                i += 3u;
            }
            if (i < in.size()) {
                const keel::u32 v = (keel::as<keel::u32>(in[i]) << 16u) |
                                    ((i + 1u < in.size()) ? (keel::as<keel::u32>(in[i + 1u]) << 8u) : 0u);
                out.push_back(kA[(v >> 18u) & 0x3Fu]);
                out.push_back(kA[(v >> 12u) & 0x3Fu]);
                out.push_back((i + 1u < in.size()) ? kA[(v >> 6u) & 0x3Fu] : '=');
                out.push_back('=');
            }
            return out;
        };
        auto sha1_20 = [](keel::ByteRef data, keel::u8 out[20]) {
            auto rotl = [](keel::u32 x, keel::u32 n) noexcept -> keel::u32 { return (x << n) | (x >> (32u - n)); };
            keel::u32 h[5] = {0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u};
            keel::Array<keel::u8> m;
            m.append(data);
            const keel::u64 bits = keel::as<keel::u64>(data.size()) * 8u;
            m.push_back(0x80u);
            while ((m.size() % 64u) != 56u) m.push_back(0u);
            for (keel::usize i = 0u; i < 8u; ++i) m.push_back(keel::as<keel::u8>((bits >> (56u - i * 8u)) & 0xFFu));
            for (keel::usize off = 0u; off < m.size(); off += 64u) {
                keel::u32 w[80]{};
                for (keel::usize i = 0u; i < 16u; ++i) {
                    w[i] = (keel::as<keel::u32>(m[off + i * 4u]) << 24u) |
                           (keel::as<keel::u32>(m[off + i * 4u + 1u]) << 16u) |
                           (keel::as<keel::u32>(m[off + i * 4u + 2u]) << 8u) |
                           keel::as<keel::u32>(m[off + i * 4u + 3u]);
                }
                for (keel::usize i = 16u; i < 80u; ++i) w[i] = rotl(w[i - 3u] ^ w[i - 8u] ^ w[i - 14u] ^ w[i - 16u], 1u);
                keel::u32 a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
                for (keel::usize i = 0u; i < 80u; ++i) {
                    keel::u32 f = 0u, k = 0u;
                    if (i < 20u) { f = (b & c) | ((~b) & d); k = 0x5A827999u; }
                    else if (i < 40u) { f = b ^ c ^ d; k = 0x6ED9EBA1u; }
                    else if (i < 60u) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDCu; }
                    else { f = b ^ c ^ d; k = 0xCA62C1D6u; }
                    const keel::u32 t = rotl(a, 5u) + f + e + k + w[i];
                    e = d; d = c; c = rotl(b, 30u); b = a; a = t;
                }
                h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e;
            }
            for (keel::usize i = 0u; i < 5u; ++i) {
                out[i * 4u + 0u] = keel::as<keel::u8>((h[i] >> 24u) & 0xFFu);
                out[i * 4u + 1u] = keel::as<keel::u8>((h[i] >> 16u) & 0xFFu);
                out[i * 4u + 2u] = keel::as<keel::u8>((h[i] >> 8u) & 0xFFu);
                out[i * 4u + 3u] = keel::as<keel::u8>(h[i] & 0xFFu);
            }
        };

        keel::StringRef alpn[] = {"http/1.1"};
        keel::net::TlsServerConfig tcfg{};
        tcfg.cert_chain_pem = cert.cert_pem.as_ref();
        tcfg.private_key_pem = cert.private_key_pem.as_ref();
        tcfg.alpn_protocols = keel::ArrayRef<keel::StringRef>(alpn, 1u);
        keel::net::set_preferred_tls_backend(keel::net::TlsBackendKind::Native);
        auto sctx_r = keel::net::TlsServerContext::create(tcfg);
        keel::net::set_preferred_tls_backend(keel::net::TlsBackendKind::None);
        CHECK(sctx_r.is_ok());
        auto lres = keel::net::TcpListener::bind(keel::net::SocketAddr(keel::net::Ipv4Addr::loopback(), 0u));
        CHECK(lres.is_ok());
        if (sctx_r.is_ok() && lres.is_ok()) {
            keel::net::TlsServerContext sctx = keel::move(sctx_r.value());
            keel::net::TcpListener lis = keel::move(lres.value());
            const keel::u16 ws_port = lis.local_addr().value().port;
            auto thr = keel::Thread::spawn([&lis, &sctx, &b64_enc, &sha1_20]() {
                auto ar = lis.accept(5000u);
                if (ar.is_err()) return;
                keel::net::NetStream ns(keel::move(ar.value()));
                if (ns.upgrade_server(sctx).is_err()) return;
                keel::net::LineReader lr(4096u);
                keel::String line, ws_key;
                if (lr.read_line(ns, line, 4096u).is_err()) return;
                for (;;) {
                    auto hr = lr.read_line(ns, line, 4096u);
                    if (hr.is_err() || !hr.value() || line.empty()) break;
                    const keel::usize c = line.as_ref().find(':');
                    if (c != keel::StringRef::npos) {
                        keel::StringRef k = line.as_ref().substr(0u, c);
                        keel::StringRef v = line.as_ref().substr(c + 1u);
                        while (!v.empty() && (v.front() == ' ' || v.front() == '\t')) v = v.substr(1u);
                        if (k == "Sec-WebSocket-Key") ws_key = keel::String::from(v);
                    }
                }
                keel::String combined = ws_key.clone();
                combined.append("258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
                keel::u8 dig[20]{};
                sha1_20(keel::ByteRef(reinterpret_cast<const keel::u8*>(combined.data()), combined.size()), dig);
                const keel::String accept = b64_enc(keel::ByteRef(dig, 20u));
                keel::String resp;
                keel::format_into(resp, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n", accept.as_ref());
                if (ns.write_str(resp.as_ref()).is_err()) return;
                // Echo one text frame and one binary frame.
                for (keel::u32 fi = 0u; fi < 2u; ++fi) {
                    keel::u8 fh[2]{};
                    if (lr.read_exact(ns, keel::MutByteRef(fh, 2u)).is_err()) break;
                    const keel::u8 op = keel::as<keel::u8>(fh[0] & 0x0Fu);
                    const keel::usize len = keel::as<keel::usize>(fh[1] & 0x7Fu);
                    keel::u8 mask[4]{};
                    if (lr.read_exact(ns, keel::MutByteRef(mask, 4u)).is_err()) break;
                    keel::Array<keel::u8> payload;
                    payload.resize(len);
                    if (len > 0u && lr.read_exact(ns, payload.as_mut_ref()).is_err()) break;
                    for (keel::usize i = 0u; i < len; ++i) payload[i] ^= mask[i & 3u];
                    keel::u8 out_h[2] = {keel::as<keel::u8>(0x80u | op), keel::as<keel::u8>(len)};
                    keel::discard(ns.write_all(keel::ByteRef(out_h, 2u)));
                    if (len > 0u) keel::discard(ns.write_all(payload.as_ref()));
                }
                keel::discard(ns.close());
            });
            CHECK(thr.is_ok());

            keel::String ws_url;
            keel::format_into(ws_url, "wss://localhost:{}/ws", keel::as<keel::u32>(ws_port));
            WebSocketConnectOptions wopt{};
            wopt.ca_cert_pem = cert.cert_pem.clone();
            wopt.verify_tls_peer = true;
            WebSocketClient ws;
            CHECK(ws.connect(ws_url.as_ref(), wopt).is_ok());
            CHECK(ws.state() == WebSocketState::Connected);
            CHECK(ws.send_text("hello-wss").is_ok());
            auto m1 = ws.receive(5000u);
            CHECK(m1.is_ok() && m1.value().type == WebSocketFrameType::Text && m1.value().as_text() == "hello-wss");
            const keel::u8 bin[4] = {1u, 2u, 3u, 4u};
            CHECK(ws.send_binary(keel::ByteRef(bin, 4u)).is_ok());
            auto m2 = ws.receive(5000u);
            CHECK(m2.is_ok() && m2.value().type == WebSocketFrameType::Binary &&
                  m2.value().data.size() == 4u && keel::mem_cmp(m2.value().data.data(), bin, 4u) == 0);
            ws.close();
            if (thr.is_ok()) thr.value().join();
        }
    }
}
#endif

} // namespace

int main(int argc, char** argv) {
    if (argc == 6 && keel::StringRef(argv[1]) == "--integration") {
        return run_integration_suite(
            keel::StringRef(argv[2]),
            keel::StringRef(argv[3]),
            keel::StringRef(argv[4]),
            keel::StringRef(argv[5])
        );
    }
    if (argc == 4 && keel::StringRef(argv[1]) == "--resolve-url") {
        const auto r = resolve_url(keel::StringRef(argv[2]), keel::StringRef(argv[3]));
        if (r.is_err()) return 1;
        keel::println("{}", r.value());
        return 0;
    }

    test_url_parser_and_encoding();
    test_auth_and_multipart();
    test_cookie_jar();
    test_http_types_and_mock();
    test_clients_lifecycle();
#if !defined(__EMSCRIPTEN__)
    test_http_server_and_keel_net_tls();
#endif

    if (g_failures == 0) {
        keel::println("All keel_http tests passed.");
        return 0;
    }
    keel::eprintln("{} test(s) failed.", g_failures);
    return 1;
}
