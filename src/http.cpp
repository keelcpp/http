#include "keel/http.h"
#include "keel/algo.h"
#include "keel/format.h"
#include "keel/fs.h"
#include "keel/io.h"
#include "keel/memory.h"
#include "keel/number.h"
#include "keel/os_random.h"
#include "keel/ring.h"
#include "keel/sync.h"
#include "keel/time.h"

#if defined(_WIN32) && !defined(KEEL_FREESTANDING) && !defined(KEEL_HTTP_USE_KEEL_NET)
#define KEEL_HTTP_BACKEND_WINHTTP 1
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <winhttp.h>
#elif defined(__EMSCRIPTEN__)
#include <emscripten/fetch.h>
#include <emscripten/websocket.h>
#elif defined(KEEL_HTTP_HAS_CURL) && !defined(KEEL_FREESTANDING) && !defined(KEEL_HTTP_USE_KEEL_NET)
#define KEEL_HTTP_BACKEND_CURL 1
#include <curl/curl.h>
#endif

#if !defined(__EMSCRIPTEN__)
#define KEEL_HTTP_HAS_KEEL_NET 1
#include "keel/net/addr.h"
#include "keel/net/poll.h"
#include "keel/net/stream.h"
#include "keel/net/tcp.h"
#include "keel/net/tls.h"
#include "keel/thread.h"
#endif

namespace keel::http {

namespace {

[[nodiscard]] FixedString<192> make_fixed_msg(StringRef s) noexcept {
    FixedString<192> out{};
    out.set(s);
    return out;
}

constexpr char kHexUpper[16] = {'0', '1', '2', '3', '4', '5', '6', '7',
                                '8', '9', 'A', 'B', 'C', 'D', 'E', 'F'};

constexpr char kHexLower[16] = {'0', '1', '2', '3', '4', '5', '6', '7',
                                '8', '9', 'a', 'b', 'c', 'd', 'e', 'f'};

constexpr char kBase64Alphabet[64] = {
    'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J', 'K', 'L', 'M', 'N', 'O', 'P',
    'Q', 'R', 'S', 'T', 'U', 'V', 'W', 'X', 'Y', 'Z', 'a', 'b', 'c', 'd', 'e', 'f',
    'g', 'h', 'i', 'j', 'k', 'l', 'm', 'n', 'o', 'p', 'q', 'r', 's', 't', 'u', 'v',
    'w', 'x', 'y', 'z', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', '+', '/',
};

[[nodiscard]] char ascii_to_lower(char c) noexcept {
    if (c >= 'A' && c <= 'Z') {
        return static_cast<char>(c - 'A' + 'a');
    }
    return c;
}

[[nodiscard]] String to_lower_ascii(StringRef s, Allocator* alloc = nullptr) {
    String out(alloc);
    out.reserve(s.size());
    for (usize i = 0; i < s.size(); ++i) {
        out.push_back(ascii_to_lower(s[i]));
    }
    return out;
}

[[nodiscard]] bool equals_ignore_case(StringRef a, StringRef b) noexcept {
    if (a.size() != b.size()) return false;
    for (usize i = 0; i < a.size(); ++i) {
        if (ascii_to_lower(a[i]) != ascii_to_lower(b[i])) return false;
    }
    return true;
}

[[nodiscard]] StringRef trim_ascii(StringRef sv) noexcept {
    while (!sv.empty() && (sv[0] == ' ' || sv[0] == '\t' || sv[0] == '\r' || sv[0] == '\n')) {
        sv = sv.substr(1);
    }
    while (!sv.empty()) {
        const char back = sv[sv.size() - 1];
        if (back == ' ' || back == '\t' || back == '\r' || back == '\n') {
            sv = sv.substr(0, sv.size() - 1);
        } else {
            break;
        }
    }
    return sv;
}

[[nodiscard]] bool is_unreserved_uri_char(u8 c) noexcept {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
           c == '-' || c == '_' || c == '.' || c == '~';
}

[[nodiscard]] i32 hex_nibble(char c) noexcept {
    if (c >= '0' && c <= '9') return as<i32>(c - '0');
    if (c >= 'a' && c <= 'f') return 10 + as<i32>(c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + as<i32>(c - 'A');
    return -1;
}

// Guards against CRLF header injection in caller-supplied HTTP headers.
[[nodiscard]] bool is_safe_header_token(StringRef sv) noexcept {
    for (usize i = 0; i < sv.size(); ++i) {
        const char c = sv[i];
        if (c == '\r' || c == '\n' || c == '\0') {
            return false;
        }
    }
    return true;
}

[[maybe_unused]] [[nodiscard]] const char* http_method_to_cstr(HttpMethod method) noexcept {
    switch (method) {
        case HttpMethod::Get:     return "GET";
        case HttpMethod::Post:    return "POST";
        case HttpMethod::Put:     return "PUT";
        case HttpMethod::Delete:  return "DELETE";
        case HttpMethod::Head:    return "HEAD";
        case HttpMethod::Patch:   return "PATCH";
        case HttpMethod::Options: return "OPTIONS";
    }
    return "GET";
}

[[nodiscard]] String base64_encode(ByteRef data, Allocator* alloc = nullptr) {
    String out(alloc);
    out.reserve(((data.size() + 2u) / 3u) * 4u);
    usize i = 0;
    while (i + 3u <= data.size()) {
        const u32 triple = (as<u32>(data[i]) << 16) | (as<u32>(data[i + 1u]) << 8) | as<u32>(data[i + 2u]);
        out.push_back(kBase64Alphabet[(triple >> 18) & 0x3Fu]);
        out.push_back(kBase64Alphabet[(triple >> 12) & 0x3Fu]);
        out.push_back(kBase64Alphabet[(triple >> 6) & 0x3Fu]);
        out.push_back(kBase64Alphabet[triple & 0x3Fu]);
        i += 3u;
    }
    const usize rem = data.size() - i;
    if (rem == 1u) {
        const u32 v = as<u32>(data[i]) << 16;
        out.push_back(kBase64Alphabet[(v >> 18) & 0x3Fu]);
        out.push_back(kBase64Alphabet[(v >> 12) & 0x3Fu]);
        out.push_back('=');
        out.push_back('=');
    } else if (rem == 2u) {
        const u32 v = (as<u32>(data[i]) << 16) | (as<u32>(data[i + 1u]) << 8);
        out.push_back(kBase64Alphabet[(v >> 18) & 0x3Fu]);
        out.push_back(kBase64Alphabet[(v >> 12) & 0x3Fu]);
        out.push_back(kBase64Alphabet[(v >> 6) & 0x3Fu]);
        out.push_back('=');
    }
    return out;
}

[[nodiscard]] String sanitize_disposition_param(StringRef s, Allocator* alloc = nullptr) {
    String out(alloc);
    out.reserve(s.size());
    for (usize i = 0; i < s.size(); ++i) {
        const char c = s[i];
        if (c == '\r' || c == '\n' || c == '\0') continue;
        if (c == '"') {
            out.append("%22");
        } else {
            out.push_back(c);
        }
    }
    return out;
}

[[nodiscard]] String generate_multipart_boundary(Allocator* alloc = nullptr) {
    u8 rnd[16]{};
    if (os_random_bytes(MutByteRef(rnd, sizeof(rnd))).is_err()) {
        // Monotonic fallback if OS CSPRNG is unavailable.
        const u64 t = monotonic_ns();
        for (usize i = 0; i < 8u; ++i) {
            rnd[i] = as<u8>((t >> (i * 8u)) & 0xFFu);
            rnd[i + 8u] = as<u8>(rnd[i] ^ 0xA5u);
        }
    }
    String out = String::with_capacity(50, alloc);
    out.append("----KeelFormBoundary");
    for (usize i = 0; i < sizeof(rnd); ++i) {
        out.push_back(kHexLower[(rnd[i] >> 4) & 0xFu]);
        out.push_back(kHexLower[rnd[i] & 0xFu]);
    }
    return out;
}

// RFC 3986 §5.2.4 dot-segment removal.
[[nodiscard]] String normalize_url_path(StringRef path, Allocator* alloc = nullptr) {
    auto scratch = get_scratch(alloc);
    Array<StringRef> segs(scratch.allocator());
    usize i = 0;
    const bool trailing_slash = !path.empty() && path.back() == '/';
    bool ended_with_dot = false;

    while (i < path.size()) {
        while (i < path.size() && path[i] == '/') ++i;
        if (i >= path.size()) break;
        const usize start = i;
        while (i < path.size() && path[i] != '/') ++i;
        const StringRef seg = path.substr(start, i - start);
        if (seg == ".") {
            ended_with_dot = (i >= path.size());
        } else if (seg == "..") {
            if (!segs.empty()) segs.pop_back();
            ended_with_dot = (i >= path.size());
        } else {
            segs.push_back(seg);
            ended_with_dot = false;
        }
    }

    String out(alloc);
    out.push_back('/');
    for (usize k = 0; k < segs.size(); ++k) {
        if (k > 0) out.push_back('/');
        out.append(segs[k]);
    }
    if (!segs.empty() && (trailing_slash || ended_with_dot)) {
        out.push_back('/');
    }
    return out;
}

[[nodiscard]] String format_origin(const ParsedUrl& u, Allocator* alloc = nullptr) {
    String out(alloc);
    out.reserve(u.scheme.size() + u.host.size() + 16);
    out.append(u.scheme.as_ref());
    out.append("://");
    const bool is_ipv6 = u.host.as_ref().contains(':');
    if (is_ipv6) out.push_back('[');
    out.append(u.host.as_ref());
    if (is_ipv6) out.push_back(']');
    const u16 default_port = u.is_secure ? 443u : 80u;
    if (u.port != default_port) {
        char pbuf[16];
        const usize n = format_u64(as<u64>(u.port), pbuf, sizeof(pbuf));
        out.push_back(':');
        out.append(StringRef(pbuf, n));
    }
    return out;
}

[[nodiscard]] bool same_origin(const ParsedUrl& a, const ParsedUrl& b) noexcept {
    return a.scheme.as_ref() == b.scheme.as_ref() &&
           a.port == b.port &&
           equals_ignore_case(a.host.as_ref(), b.host.as_ref());
}

[[nodiscard]] bool is_redirect_status(i32 status) noexcept {
    return status == 301 || status == 302 || status == 303 || status == 307 || status == 308;
}

[[nodiscard]] bool is_idempotent_method(HttpMethod m) noexcept {
    return m == HttpMethod::Get || m == HttpMethod::Head || m == HttpMethod::Options ||
           m == HttpMethod::Put || m == HttpMethod::Delete;
}

// Civil calendar date (UTC) -> Unix seconds (Howard Hinnant's exact algorithm).
[[nodiscard]] i64 civil_to_unix_s(i32 year, i32 month, i32 day, i32 hour, i32 minute, i32 second) noexcept {
    const i64 y = as<i64>(year) - (month <= 2 ? 1 : 0);
    const i64 era = (y >= 0 ? y : y - 399) / 400;
    const i64 yoe = y - era * 400;
    const i64 m = as<i64>(month);
    const i64 doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + as<i64>(day) - 1;
    const i64 doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    const i64 days = era * 146097 + doe - 719468;
    return days * 86400LL + as<i64>(hour) * 3600LL + as<i64>(minute) * 60LL + as<i64>(second);
}

[[nodiscard]] i32 parse_http_month(StringRef mon) noexcept {
    static const char* kMonths[12] = {
        "jan", "feb", "mar", "apr", "may", "jun",
        "jul", "aug", "sep", "oct", "nov", "dec"
    };
    for (i32 i = 0; i < 12; ++i) {
        if (equals_ignore_case(mon, kMonths[i])) return i + 1;
    }
    return 0;
}

// Parses IMF-fixdate / RFC 1123 HTTP date: "Sun, 06 Nov 1994 08:49:37 GMT"
[[nodiscard]] Optional<i64> parse_http_date_unix_s(StringRef date_str) noexcept {
    date_str = trim_ascii(date_str);
    const usize comma = date_str.find(',');
    if (comma != StringRef::npos) {
        date_str = trim_ascii(date_str.substr(comma + 1));
    }
    // Expect: DD Mon YYYY HH:MM:SS GMT (space or '-' separated).
    SmallArray<StringRef, 8> parts;
    usize i = 0;
    while (i < date_str.size()) {
        while (i < date_str.size() && (date_str[i] == ' ' || date_str[i] == '-' || date_str[i] == '\t')) ++i;
        if (i >= date_str.size()) break;
        const usize start = i;
        while (i < date_str.size() && date_str[i] != ' ' && date_str[i] != '-' && date_str[i] != '\t') ++i;
        parts.push_back(date_str.substr(start, i - start));
        if (parts.size() >= 6) break;
    }
    if (parts.size() < 4) return kNullOpt;
    const auto day_r = parse_u64(parts[0]);
    const i32 mon = parse_http_month(parts[1]);
    const auto year_r = parse_u64(parts[2]);
    if (!day_r.is_ok() || mon == 0 || !year_r.is_ok()) return kNullOpt;
    i32 year = as<i32>(year_r.value());
    if (year < 70) year += 2000;
    else if (year < 100) year += 1900;
    const i32 day = as<i32>(day_r.value());
    if (day < 1 || day > 31) return kNullOpt;

    const StringRef hms = parts[3];
    const usize c1 = hms.find(':');
    if (c1 == StringRef::npos) return kNullOpt;
    const usize c2 = hms.find(':', c1 + 1);
    if (c2 == StringRef::npos) return kNullOpt;
    const auto h_r = parse_u64(hms.substr(0, c1));
    const auto m_r = parse_u64(hms.substr(c1 + 1, c2 - (c1 + 1)));
    const auto s_r = parse_u64(hms.substr(c2 + 1));
    if (!h_r.is_ok() || !m_r.is_ok() || !s_r.is_ok()) return kNullOpt;
    if (h_r.value() > 23 || m_r.value() > 59 || s_r.value() > 60) return kNullOpt;

    return civil_to_unix_s(
        year, mon, day,
        as<i32>(h_r.value()),
        as<i32>(m_r.value()),
        as<i32>(keel::min<u64>(s_r.value(), 59u))
    );
}

[[nodiscard]] bool is_ip_literal(StringRef host) noexcept {
    if (host.empty()) return false;
    // IPv6 literal (unbracketed in ParsedUrl::host) always contains ':'.
    if (host.contains(':')) return true;
    // IPv4 literal: 4 dot-separated decimal octets 0..255.
    usize dots = 0;
    usize seg_len = 0;
    u32 val = 0;
    for (usize i = 0; i < host.size(); ++i) {
        const char c = host[i];
        if (c == '.') {
            if (seg_len == 0 || val > 255u) return false;
            ++dots;
            seg_len = 0;
            val = 0;
        } else if (c >= '0' && c <= '9') {
            val = val * 10u + as<u32>(c - '0');
            ++seg_len;
            if (seg_len > 3u || val > 255u) return false;
        } else {
            return false;
        }
    }
    return dots == 3u && seg_len > 0 && val <= 255u;
}

[[nodiscard]] bool domain_matches(StringRef req_host_lower, StringRef cookie_domain_lower, bool host_only) noexcept {
    if (req_host_lower == cookie_domain_lower) return true;
    if (host_only) return false;
    // RFC 6265 §5.1.3: domain-suffix matching does not apply to IP address literals.
    if (is_ip_literal(req_host_lower)) return false;
    if (req_host_lower.size() <= cookie_domain_lower.size()) return false;
    if (!req_host_lower.ends_with(cookie_domain_lower)) return false;
    return req_host_lower[req_host_lower.size() - cookie_domain_lower.size() - 1] == '.';
}

[[nodiscard]] bool path_matches(StringRef req_path, StringRef cookie_path) noexcept {
    if (cookie_path.empty() || cookie_path == "/") return true;
    if (req_path == cookie_path) return true;
    if (!req_path.starts_with(cookie_path)) return false;
    if (cookie_path.back() == '/') return true;
    return req_path[cookie_path.size()] == '/';
}

[[nodiscard]] String default_cookie_path(StringRef path_and_query, Allocator* alloc = nullptr) {
    const usize qpos = path_and_query.find('?');
    const StringRef path = (qpos == StringRef::npos) ? path_and_query : path_and_query.substr(0, qpos);
    if (path.empty() || path[0] != '/') return String::from("/", alloc);
    const usize last_slash = path.rfind('/');
    if (last_slash == StringRef::npos || last_slash == 0) return String::from("/", alloc);
    return String::from(path.substr(0, last_slash), alloc);
}

#if defined(KEEL_HTTP_BACKEND_WINHTTP)
class ScopedWinHttpHandle {
public:
    ScopedWinHttpHandle() noexcept = default;
    explicit ScopedWinHttpHandle(HINTERNET h) noexcept : m_handle(h) {}
    ~ScopedWinHttpHandle() noexcept { reset(); }

    ScopedWinHttpHandle(const ScopedWinHttpHandle&) = delete;
    ScopedWinHttpHandle& operator=(const ScopedWinHttpHandle&) = delete;

    ScopedWinHttpHandle(ScopedWinHttpHandle&& other) noexcept
        : m_handle(other.release()) {}

    ScopedWinHttpHandle& operator=(ScopedWinHttpHandle&& other) noexcept {
        if (this != &other) {
            reset(other.release());
        }
        return *this;
    }

    void reset(HINTERNET new_handle = nullptr) noexcept {
        if (m_handle) {
            WinHttpCloseHandle(m_handle);
        }
        m_handle = new_handle;
    }

    [[nodiscard]] HINTERNET release() noexcept {
        HINTERNET tmp = m_handle;
        m_handle = nullptr;
        return tmp;
    }

    [[nodiscard]] HINTERNET get() const noexcept { return m_handle; }
    [[nodiscard]] explicit operator bool() const noexcept { return m_handle != nullptr; }

private:
    HINTERNET m_handle = nullptr;
};

[[nodiscard]] FixedString<192> format_winhttp_error(StringRef context, DWORD err_code) noexcept {
    char buf[192];
    const StringRef r = format_buf(buf, "%s (WinHTTP error=%u)", context, as<u32>(err_code));
    return make_fixed_msg(r);
}

[[nodiscard]] ErrorCode map_winhttp_error_code(DWORD err_code) noexcept {
    if (err_code == ERROR_WINHTTP_TIMEOUT) {
        return ErrorCode::TimedOut;
    }
    if (err_code == ERROR_WINHTTP_OPERATION_CANCELLED) {
        return ErrorCode::Cancelled;
    }
    if (err_code == ERROR_WINHTTP_UNRECOGNIZED_SCHEME || err_code == ERROR_WINHTTP_INVALID_URL) {
        return ErrorCode::InvalidArgument;
    }
    return ErrorCode::IoError;
}

// Null-terminated UTF-16 buffer for WinHTTP APIs.
struct WideBuffer {
    SmallArray<wchar_t, 256> chars{};

    WideBuffer() {
        chars.push_back(L'\0');
    }

    void append_utf8(StringRef utf8) {
        if (utf8.empty()) return;
        const i32 needed = MultiByteToWideChar(
            CP_UTF8, 0, utf8.data(), as<i32>(utf8.size()), nullptr, 0);
        if (needed <= 0) return;
        if (!chars.empty() && chars.back() == L'\0') {
            chars.pop_back();
        }
        const usize old_len = chars.size();
        chars.resize(old_len + as<usize>(needed) + 1, L'\0');
        MultiByteToWideChar(
            CP_UTF8, 0, utf8.data(), as<i32>(utf8.size()), chars.data() + old_len, needed);
        chars[old_len + as<usize>(needed)] = L'\0';
    }

    void append_literal(const wchar_t* lit) {
        if (!lit || !*lit) return;
        if (!chars.empty() && chars.back() == L'\0') {
            chars.pop_back();
        }
        while (*lit) {
            chars.push_back(*lit++);
        }
        chars.push_back(L'\0');
    }

    [[nodiscard]] const wchar_t* c_str() const noexcept {
        return chars.empty() ? L"" : chars.data();
    }

    [[nodiscard]] usize length() const noexcept {
        return chars.size() > 0 ? (chars.size() - 1) : 0;
    }

    [[nodiscard]] bool empty() const noexcept {
        return length() == 0;
    }
};

[[nodiscard]] WideBuffer utf8_to_wide(StringRef utf8) {
    WideBuffer wb;
    wb.append_utf8(utf8);
    return wb;
}

[[nodiscard]] String wide_to_utf8(const wchar_t* wide, usize wide_len, Allocator* alloc = nullptr) {
    if (!wide || wide_len == 0) return String(alloc);
    const i32 needed = WideCharToMultiByte(
        CP_UTF8, 0, wide, as<i32>(wide_len), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return String(alloc);
    auto scratch = get_scratch(alloc);
    Array<char> tmp(scratch.allocator());
    tmp.resize(as<usize>(needed));
    WideCharToMultiByte(
        CP_UTF8, 0, wide, as<i32>(wide_len), tmp.data(), needed, nullptr, nullptr);
    return String::from(StringRef(tmp.data(), tmp.size()), alloc);
}

[[nodiscard]] const wchar_t* http_method_to_wide_cstr(HttpMethod method) noexcept {
    switch (method) {
        case HttpMethod::Get:     return L"GET";
        case HttpMethod::Post:    return L"POST";
        case HttpMethod::Put:     return L"PUT";
        case HttpMethod::Delete:  return L"DELETE";
        case HttpMethod::Head:    return L"HEAD";
        case HttpMethod::Patch:   return L"PATCH";
        case HttpMethod::Options: return L"OPTIONS";
    }
    return L"GET";
}

void parse_winhttp_raw_headers(HINTERNET hRequest, SmallArray<HttpHeader, 8>& out_headers, String& out_content_type, Allocator* alloc) {
    DWORD byte_size = 0;
    WinHttpQueryHeaders(
        hRequest,
        WINHTTP_QUERY_RAW_HEADERS_CRLF,
        WINHTTP_HEADER_NAME_BY_INDEX,
        WINHTTP_NO_OUTPUT_BUFFER,
        &byte_size,
        WINHTTP_NO_HEADER_INDEX
    );
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || byte_size < sizeof(wchar_t)) {
        return;
    }

    auto scratch = get_scratch(alloc);
    Array<wchar_t> raw_buf(scratch.allocator());
    raw_buf.resize(byte_size / sizeof(wchar_t), L'\0');
    if (!WinHttpQueryHeaders(
            hRequest,
            WINHTTP_QUERY_RAW_HEADERS_CRLF,
            WINHTTP_HEADER_NAME_BY_INDEX,
            raw_buf.data(),
            &byte_size,
            WINHTTP_NO_HEADER_INDEX)) {
        return;
    }

    const usize actual_wchars = byte_size / sizeof(wchar_t);
    const String utf8_raw = wide_to_utf8(raw_buf.data(), actual_wchars, scratch.allocator());
    StringRef sv = utf8_raw.as_ref();
    bool first_line = true;
    while (!sv.empty()) {
        const usize eol = sv.find("\r\n");
        const StringRef line = (eol == StringRef::npos) ? sv : sv.substr(0, eol);
        if (eol == StringRef::npos) {
            sv = {};
        } else {
            sv = sv.substr(eol + 2);
        }

        if (first_line) {
            first_line = false;
            continue;
        }
        if (line.empty()) continue;

        const usize colon = line.find(':');
        if (colon == StringRef::npos || colon == 0) continue;

        const StringRef name_ref = trim_ascii(line.substr(0, colon));
        const StringRef val_ref = trim_ascii(line.substr(colon + 1));
        if (name_ref.empty()) continue;

        if (equals_ignore_case(name_ref, "content-type") && out_content_type.empty()) {
            out_content_type = String::from(val_ref, alloc);
        }
        HttpHeader hdr{};
        hdr.name = String::from(name_ref, alloc);
        hdr.value = String::from(val_ref, alloc);
        out_headers.push_back(keel::move(hdr));
    }
}
#endif

} // namespace

// ============================================================================
// 1. URL Parser, Percent-Encoding, Query Builder & Reference Resolver
// ============================================================================

Result<ParsedUrl> parse_url(StringRef url, Allocator* alloc) {
    ParsedUrl result(alloc);
    url = trim_ascii(url);
    if (url.empty()) return Error{ErrorCode::InvalidArgument};

    // Reject ASCII control characters (including CR, LF, NUL, TAB) to prevent request-line/header injection.
    for (usize i = 0; i < url.size(); ++i) {
        const u8 b = as<u8>(url[i]);
        if (b < 0x20u || b == 0x7Fu) return Error{ErrorCode::InvalidArgument};
    }

    const usize scheme_sep = url.find("://");
    if (scheme_sep == StringRef::npos || scheme_sep == 0 || scheme_sep >= 15) {
        return Error{ErrorCode::InvalidArgument};
    }

    char scheme_buf[16]{};
    for (usize i = 0; i < scheme_sep; ++i) {
        scheme_buf[i] = ascii_to_lower(url[i]);
    }
    result.scheme.set(StringRef(scheme_buf, scheme_sep));

    if (result.scheme == "http") {
        result.is_secure = false;
        result.is_websocket = false;
        result.port = 80;
    } else if (result.scheme == "https") {
        result.is_secure = true;
        result.is_websocket = false;
        result.port = 443;
    } else if (result.scheme == "ws") {
        result.is_secure = false;
        result.is_websocket = true;
        result.port = 80;
    } else if (result.scheme == "wss") {
        result.is_secure = true;
        result.is_websocket = true;
        result.port = 443;
    } else {
        return Error{ErrorCode::InvalidArgument};
    }

    StringRef remainder = url.substr(scheme_sep + 3);
    if (remainder.empty()) return Error{ErrorCode::InvalidArgument};

    usize path_pos = StringRef::npos;
    for (usize i = 0; i < remainder.size(); ++i) {
        const char c = remainder[i];
        if (c == '/' || c == '?' || c == '#') {
            path_pos = i;
            break;
        }
    }

    StringRef authority = (path_pos == StringRef::npos)
        ? remainder
        : remainder.substr(0, path_pos);

    StringRef path_part = (path_pos == StringRef::npos)
        ? StringRef{}
        : remainder.substr(path_pos);

    const usize hash_pos = path_part.find('#');
    if (hash_pos != StringRef::npos) {
        path_part = path_part.substr(0, hash_pos);
    }

    if (path_part.empty()) {
        result.path_and_query = String::from("/", alloc);
    } else if (path_part[0] == '?') {
        result.path_and_query = String::with_capacity(1 + path_part.size(), alloc);
        result.path_and_query.push_back('/');
        result.path_and_query.append(path_part);
    } else {
        result.path_and_query = String::from(path_part, alloc);
    }

    const usize at_pos = authority.rfind('@');
    if (at_pos != StringRef::npos) {
        authority = authority.substr(at_pos + 1);
    }
    if (authority.empty()) return Error{ErrorCode::InvalidArgument};

    if (authority[0] == '[') {
        const usize close_bracket = authority.find(']');
        if (close_bracket == StringRef::npos) return Error{ErrorCode::InvalidArgument};
        result.host = String::from(authority.substr(1, close_bracket - 1), alloc);
        StringRef port_part = authority.substr(close_bracket + 1);
        if (!port_part.empty()) {
            if (port_part[0] != ':') return Error{ErrorCode::InvalidArgument};
            port_part = port_part.substr(1);
            const auto port_res = parse_u64(port_part);
            if (!port_res.is_ok() || port_res.value() == 0 || port_res.value() > 65535) {
                return Error{ErrorCode::InvalidArgument};
            }
            result.port = as<u16>(port_res.value());
        }
    } else {
        const usize colon_pos = authority.rfind(':');
        if (colon_pos != StringRef::npos) {
            result.host = String::from(authority.substr(0, colon_pos), alloc);
            StringRef port_part = authority.substr(colon_pos + 1);
            const auto port_res = parse_u64(port_part);
            if (!port_res.is_ok() || port_res.value() == 0 || port_res.value() > 65535) {
                return Error{ErrorCode::InvalidArgument};
            }
            result.port = as<u16>(port_res.value());
        } else {
            result.host = String::from(authority, alloc);
        }
    }

    if (result.host.empty()) return Error{ErrorCode::InvalidArgument};
    return result;
}

String url_encode(StringRef input, bool space_as_plus, Allocator* alloc) {
    String out(alloc);
    out.reserve(input.size() + input.size() / 4u);
    for (usize i = 0; i < input.size(); ++i) {
        const u8 b = as<u8>(input[i]);
        if (is_unreserved_uri_char(b)) {
            out.push_back(input[i]);
        } else if (space_as_plus && b == ' ') {
            out.push_back('+');
        } else {
            out.push_back('%');
            out.push_back(kHexUpper[(b >> 4) & 0xFu]);
            out.push_back(kHexUpper[b & 0xFu]);
        }
    }
    return out;
}

Result<String> url_decode(StringRef input, bool plus_as_space, Allocator* alloc) {
    String out(alloc);
    out.reserve(input.size());
    for (usize i = 0; i < input.size(); ++i) {
        const char c = input[i];
        if (c == '%') {
            if (i + 2u >= input.size()) return Error{ErrorCode::InvalidData};
            const i32 hi = hex_nibble(input[i + 1u]);
            const i32 lo = hex_nibble(input[i + 2u]);
            if (hi < 0 || lo < 0) return Error{ErrorCode::InvalidData};
            out.push_back(as<char>((hi << 4) | lo));
            i += 2u;
        } else if (plus_as_space && c == '+') {
            out.push_back(' ');
        } else {
            out.push_back(c);
        }
    }
    return out;
}

String build_query_string(ArrayRef<HttpQueryParam> params, Allocator* alloc) {
    String out(alloc);
    ArenaTemp scratch = get_scratch(alloc);
    Allocator* salloc = scratch.allocator();
    for (usize i = 0; i < params.size(); ++i) {
        if (i > 0) out.push_back('&');
        out.append(url_encode(params[i].key.as_ref(), true, salloc));
        out.push_back('=');
        out.append(url_encode(params[i].value.as_ref(), true, salloc));
    }
    return out;
}

Array<HttpQueryParam> parse_query_string(StringRef query, Allocator* alloc) {
    Array<HttpQueryParam> out(alloc);
    if (!query.empty() && query[0] == '?') {
        query = query.substr(1);
    }
    const usize hash = query.find('#');
    if (hash != StringRef::npos) {
        query = query.substr(0, hash);
    }
    usize pos = 0;
    while (pos < query.size()) {
        usize amp = query.find('&', pos);
        if (amp == StringRef::npos) amp = query.size();
        const StringRef pair = query.substr(pos, amp - pos);
        pos = (amp < query.size()) ? (amp + 1u) : query.size();
        if (pair.empty()) continue;

        const usize eq = pair.find('=');
        const StringRef raw_k = (eq == StringRef::npos) ? pair : pair.substr(0, eq);
        const StringRef raw_v = (eq == StringRef::npos) ? StringRef{} : pair.substr(eq + 1u);
        auto dec_k = url_decode(raw_k, true, alloc);
        auto dec_v = url_decode(raw_v, true, alloc);
        HttpQueryParam param{};
        param.key = dec_k.is_ok() ? keel::move(dec_k.value()) : String::from(raw_k, alloc);
        param.value = dec_v.is_ok() ? keel::move(dec_v.value()) : String::from(raw_v, alloc);
        out.push_back(keel::move(param));
    }
    return out;
}

Result<String> resolve_url(StringRef base_url, StringRef location, Allocator* alloc) {
    location = trim_ascii(location);
    ArenaTemp scratch = get_scratch(alloc);
    Allocator* salloc = scratch.allocator();
    KEEL_TRY_ASSIGN(const ParsedUrl base, parse_url(base_url, salloc));
    if (location.empty()) return String::from(trim_ascii(base_url), alloc);

    // Absolute URL with scheme?
    const usize scheme_sep = location.find("://");
    if (scheme_sep != StringRef::npos && scheme_sep > 0 && scheme_sep < 15) {
        bool valid_scheme_chars = true;
        for (usize i = 0; i < scheme_sep; ++i) {
            const char c = location[i];
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                  c == '+' || c == '-' || c == '.')) {
                valid_scheme_chars = false;
                break;
            }
        }
        if (valid_scheme_chars) {
            KEEL_TRY(parse_url(location, salloc));
            return String::from(location, alloc);
        }
    }

    // Scheme-relative URL: "//host/path"
    if (location.starts_with("//")) {
        String combined(alloc);
        combined.reserve(base.scheme.size() + 1u + location.size());
        combined.append(base.scheme.as_ref());
        combined.push_back(':');
        combined.append(location);
        KEEL_TRY(parse_url(combined.as_ref(), salloc));
        return combined;
    }

    const String origin = format_origin(base, salloc);
    const usize base_q = base.path_and_query.as_ref().find('?');
    const StringRef base_path = (base_q == StringRef::npos)
        ? base.path_and_query.as_ref()
        : base.path_and_query.as_ref().substr(0, base_q);

    // Fragment-only reference
    if (location[0] == '#') {
        String out(alloc);
        out.append(origin);
        out.append(base.path_and_query);
        out.append(location);
        return out;
    }

    // Query-only reference
    if (location[0] == '?') {
        String out(alloc);
        out.append(origin);
        out.append(base_path);
        out.append(location);
        return out;
    }

    // Separate location into path + optional ?query + optional #fragment.
    usize tail_pos = StringRef::npos;
    for (usize i = 0; i < location.size(); ++i) {
        if (location[i] == '?' || location[i] == '#') {
            tail_pos = i;
            break;
        }
    }
    const StringRef loc_path = (tail_pos == StringRef::npos) ? location : location.substr(0, tail_pos);
    const StringRef loc_tail = (tail_pos == StringRef::npos) ? StringRef{} : location.substr(tail_pos);

    String merged_path(salloc);
    if (!loc_path.empty() && loc_path[0] == '/') {
        merged_path = normalize_url_path(loc_path, salloc);
    } else {
        const usize last_slash = base_path.rfind('/');
        String raw_merged(salloc);
        if (last_slash == StringRef::npos) {
            raw_merged.push_back('/');
        } else {
            raw_merged.append(base_path.substr(0, last_slash + 1u));
        }
        raw_merged.append(loc_path);
        merged_path = normalize_url_path(raw_merged.as_ref(), salloc);
    }

    String out(alloc);
    out.reserve(origin.size() + merged_path.size() + loc_tail.size());
    out.append(origin);
    out.append(merged_path);
    out.append(loc_tail);
    return out;
}

UrlBuilder::UrlBuilder(StringRef base_url, Allocator* alloc)
    : m_alloc(alloc ? alloc : default_allocator()),
      m_base(m_alloc),
      m_params(m_alloc),
      m_fragment(m_alloc) {
    const usize hash = base_url.find('#');
    if (hash != StringRef::npos) {
        m_fragment = String::from(base_url.substr(hash + 1u), m_alloc);
        base_url = base_url.substr(0, hash);
    }
    const usize q = base_url.find('?');
    if (q != StringRef::npos) {
        m_base = String::from(base_url.substr(0, q), m_alloc);
        ArenaTemp scratch = get_scratch(m_alloc);
        Array<HttpQueryParam> existing = parse_query_string(base_url.substr(q + 1u), scratch.allocator());
        for (usize i = 0; i < existing.size(); ++i) {
            HttpQueryParam p{};
            p.key = existing[i].key.clone(m_alloc);
            p.value = existing[i].value.clone(m_alloc);
            m_params.push_back(keel::move(p));
        }
    } else {
        m_base = String::from(base_url, m_alloc);
    }
}

UrlBuilder& UrlBuilder::add_query(StringRef key, StringRef value) {
    HttpQueryParam p{};
    p.key = String::from(key, m_alloc);
    p.value = String::from(value, m_alloc);
    m_params.push_back(keel::move(p));
    return *this;
}

UrlBuilder& UrlBuilder::set_fragment(StringRef fragment) {
    m_fragment = String::from(fragment, m_alloc);
    return *this;
}

String UrlBuilder::build(Allocator* alloc) const {
    Allocator* a = alloc ? alloc : m_alloc;
    String out(a);
    out.append(m_base);
    if (!m_params.empty()) {
        ArenaTemp scratch = get_scratch(a);
        out.push_back('?');
        out.append(build_query_string(ArrayRef<HttpQueryParam>(m_params), scratch.allocator()));
    }
    if (!m_fragment.empty()) {
        out.push_back('#');
        out.append(m_fragment);
    }
    return out;
}

// ============================================================================
// 2. Auth Helpers, MultipartFormData & RFC 6265 CookieJar
// ============================================================================

HttpHeader make_bearer_auth_header(StringRef token, Allocator* alloc) {
    HttpHeader h{};
    h.name = String::from("Authorization", alloc);
    h.value = String::with_capacity(7u + token.size(), alloc);
    h.value.append("Bearer ");
    h.value.append(token);
    return h;
}

HttpHeader make_basic_auth_header(StringRef username, StringRef password, Allocator* alloc) {
    ArenaTemp scratch = get_scratch(alloc);
    Allocator* salloc = scratch.allocator();
    String combined = String::with_capacity(username.size() + 1u + password.size(), salloc);
    combined.append(username);
    combined.push_back(':');
    combined.append(password);
    const String encoded = base64_encode(
        ByteRef(reinterpret_cast<const u8*>(combined.data()), combined.size()),
        salloc
    );
    HttpHeader h{};
    h.name = String::from("Authorization", alloc);
    h.value = String::with_capacity(6u + encoded.size(), alloc);
    h.value.append("Basic ");
    h.value.append(encoded);
    return h;
}

MultipartFormData::MultipartFormData() : MultipartFormData(nullptr) {}

MultipartFormData::MultipartFormData(Allocator* alloc)
    : m_alloc(alloc ? alloc : default_allocator()),
      m_boundary(generate_multipart_boundary(m_alloc)),
      m_parts(m_alloc) {}

MultipartFormData::MultipartFormData(StringRef custom_boundary, Allocator* alloc)
    : m_alloc(alloc ? alloc : default_allocator()),
      m_boundary(custom_boundary.empty() ? generate_multipart_boundary(m_alloc)
                                         : String::from(custom_boundary, m_alloc)),
      m_parts(m_alloc) {}

MultipartFormData& MultipartFormData::add_field(StringRef name, StringRef value) {
    Part part{};
    part.name = sanitize_disposition_param(name, m_alloc);
    part.data = Array<u8>(m_alloc);
    part.is_file = false;
    part.data.append(ByteRef(reinterpret_cast<const u8*>(value.data()), value.size()));
    m_parts.push_back(keel::move(part));
    return *this;
}

MultipartFormData& MultipartFormData::add_file(
    StringRef name,
    StringRef filename,
    ByteRef data,
    StringRef content_type
) {
    Part part{};
    part.name = sanitize_disposition_param(name, m_alloc);
    part.filename = sanitize_disposition_param(filename, m_alloc);
    part.content_type = String::from(
        (content_type.empty() || !is_safe_header_token(content_type))
            ? StringRef("application/octet-stream")
            : content_type,
        m_alloc
    );
    part.data = Array<u8>(m_alloc);
    part.data.append(data);
    part.is_file = true;
    m_parts.push_back(keel::move(part));
    return *this;
}

MultipartPayload MultipartFormData::build(Allocator* alloc) const {
    Allocator* a = alloc ? alloc : m_alloc;
    MultipartPayload out(
        Array<u8>(a),
        String::with_capacity(30u + m_boundary.size(), a)
    );
    out.content_type.append("multipart/form-data; boundary=");
    out.content_type.append(m_boundary);

    auto append_str = [&out](StringRef s) {
        if (!s.empty()) {
            out.body.append(ByteRef(reinterpret_cast<const u8*>(s.data()), s.size()));
        }
    };

    for (usize i = 0; i < m_parts.size(); ++i) {
        const Part& p = m_parts[i];
        append_str("--");
        append_str(m_boundary.as_ref());
        append_str("\r\nContent-Disposition: form-data; name=\"");
        append_str(p.name.as_ref());
        append_str("\"");
        if (p.is_file) {
            append_str("; filename=\"");
            append_str(p.filename.as_ref());
            append_str("\"\r\nContent-Type: ");
            append_str(p.content_type.as_ref());
        }
        append_str("\r\n\r\n");
        if (!p.data.empty()) {
            out.body.append(ByteRef(p.data));
        }
        append_str("\r\n");
    }
    append_str("--");
    append_str(m_boundary.as_ref());
    append_str("--\r\n");
    return out;
}

struct CookieJar::Impl {
    Allocator* alloc = nullptr;
    mutable Mutex mutex{};
    Array<HttpCookie> cookies;

    explicit Impl(Allocator* a) : alloc(a), cookies(a) {}
};

CookieJar::CookieJar() : CookieJar(nullptr) {}

CookieJar::CookieJar(Allocator* alloc) {
    Allocator* a = alloc ? alloc : default_allocator();
    m_impl = a->create<Impl>(a);
}

CookieJar::~CookieJar() noexcept {
    if (m_impl) {
        Allocator* a = m_impl->alloc;
        a->destroy(m_impl);
    }
}

CookieJar::CookieJar(CookieJar&& other) noexcept : m_impl(other.m_impl) { other.m_impl = nullptr; }

CookieJar& CookieJar::operator=(CookieJar&& other) noexcept {
    if (this != &other) {
        if (m_impl) {
            Allocator* a = m_impl->alloc;
            a->destroy(m_impl);
        }
        m_impl = other.m_impl;
        other.m_impl = nullptr;
    }
    return *this;
}

void CookieJar::set_cookie(const HttpCookie& cookie) {
    if (!m_impl || cookie.name.empty()) return;
    Allocator* a = m_impl->alloc;
    HttpCookie norm{};
    norm.name = cookie.name.clone(a);
    norm.value = cookie.value.clone(a);
    norm.domain = to_lower_ascii(cookie.domain.as_ref(), a);
    norm.path = cookie.path.empty() ? String::from("/", a) : cookie.path.clone(a);
    norm.expires_unix_s = cookie.expires_unix_s;
    norm.has_expiry = cookie.has_expiry;
    norm.secure = cookie.secure;
    norm.http_only = cookie.http_only;
    norm.host_only = cookie.host_only;

    const i64 now = wall_clock_sec();
    const bool expired = norm.has_expiry && norm.expires_unix_s <= now;

    LockGuard<Mutex> lk(m_impl->mutex);
    for (usize i = 0; i < m_impl->cookies.size(); ++i) {
        const HttpCookie& cur = m_impl->cookies[i];
        if (cur.name == norm.name && cur.domain == norm.domain && cur.path == norm.path) {
            if (expired) {
                m_impl->cookies.erase(i);
            } else {
                m_impl->cookies[i] = keel::move(norm);
            }
            return;
        }
    }
    if (!expired) {
        m_impl->cookies.push_back(keel::move(norm));
    }
}

void CookieJar::store_from_headers(StringRef request_url, ArrayRef<HttpHeader> response_headers) {
    if (!m_impl) return;
    Allocator* a = m_impl->alloc;
    auto scratch = get_scratch(a);
    Allocator* salloc = scratch.allocator();
    const auto parsed_r = parse_url(request_url, salloc);
    if (!parsed_r.is_ok()) return;
    const ParsedUrl& parsed = parsed_r.value();

    const String req_host_lower = to_lower_ascii(parsed.host.as_ref(), salloc);
    const String def_path = default_cookie_path(parsed.path_and_query.as_ref(), salloc);
    const i64 now = wall_clock_sec();

    for (usize h = 0; h < response_headers.size(); ++h) {
        if (!equals_ignore_case(response_headers[h].name.as_ref(), "Set-Cookie")) continue;
        StringRef raw = response_headers[h].value.as_ref();

        usize semi = raw.find(';');
        const StringRef nv = trim_ascii(semi == StringRef::npos ? raw : raw.substr(0, semi));
        const usize eq = nv.find('=');
        if (eq == StringRef::npos || eq == 0) continue;

        HttpCookie c{};
        c.name = String::from(trim_ascii(nv.substr(0, eq)), a);
        c.value = String::from(trim_ascii(nv.substr(eq + 1u)), a);
        if (c.name.empty()) continue;
        c.domain = req_host_lower.clone(a);
        c.path = def_path.clone(a);
        c.host_only = true;

        bool saw_max_age = false;
        bool domain_rejected = false;

        while (semi != StringRef::npos) {
            raw = raw.substr(semi + 1u);
            semi = raw.find(';');
            const StringRef attr = trim_ascii(semi == StringRef::npos ? raw : raw.substr(0, semi));
            if (attr.empty()) continue;

            const usize aeq = attr.find('=');
            const StringRef aname = trim_ascii(aeq == StringRef::npos ? attr : attr.substr(0, aeq));
            const StringRef aval = (aeq == StringRef::npos) ? StringRef{} : trim_ascii(attr.substr(aeq + 1u));

            if (equals_ignore_case(aname, "Domain")) {
                StringRef dom = aval;
                if (!dom.empty() && dom[0] == '.') dom = dom.substr(1);
                if (!dom.empty()) {
                    const String dom_lower = to_lower_ascii(dom, a);
                    if (!domain_matches(req_host_lower.as_ref(), dom_lower.as_ref(), false)) {
                        domain_rejected = true;
                        break;
                    }
                    c.domain = dom_lower.clone(a);
                    c.host_only = false;
                }
            } else if (equals_ignore_case(aname, "Path")) {
                if (!aval.empty() && aval[0] == '/') {
                    c.path = String::from(aval, a);
                }
            } else if (equals_ignore_case(aname, "Max-Age")) {
                const auto parsed_ma = parse_i64(aval);
                if (parsed_ma.is_ok()) {
                    saw_max_age = true;
                    c.has_expiry = true;
                    c.expires_unix_s = (parsed_ma.value() <= 0) ? 0 : (now + parsed_ma.value());
                }
            } else if (equals_ignore_case(aname, "Expires") && !saw_max_age) {
                auto ts = parse_http_date_unix_s(aval);
                if (ts) {
                    c.has_expiry = true;
                    c.expires_unix_s = *ts;
                }
            } else if (equals_ignore_case(aname, "Secure")) {
                c.secure = true;
            } else if (equals_ignore_case(aname, "HttpOnly")) {
                c.http_only = true;
            }
        }

        if (!domain_rejected) {
            set_cookie(c);
        }
    }
}

String CookieJar::cookie_header_for(StringRef request_url, Allocator* alloc) const {
    Allocator* a = alloc ? alloc : (m_impl ? m_impl->alloc : default_allocator());
    if (!m_impl) return String(a);
    auto scratch = get_scratch(a);
    Allocator* salloc = scratch.allocator();
    const auto parsed_r = parse_url(request_url, salloc);
    if (!parsed_r.is_ok()) return String(a);
    const ParsedUrl& parsed = parsed_r.value();

    const String req_host_lower = to_lower_ascii(parsed.host.as_ref(), salloc);
    const usize qpos = parsed.path_and_query.as_ref().find('?');
    const StringRef req_path = (qpos == StringRef::npos)
        ? parsed.path_and_query.as_ref()
        : parsed.path_and_query.as_ref().substr(0, qpos);
    const i64 now = wall_clock_sec();

    struct Matched {
        usize idx = 0;
        usize path_len = 0;
    };
    SmallArray<Matched, 8> matches(salloc);

    LockGuard<Mutex> lk(m_impl->mutex);
    for (usize i = 0; i < m_impl->cookies.size(); ++i) {
        const HttpCookie& c = m_impl->cookies[i];
        if (c.has_expiry && c.expires_unix_s <= now) continue;
        if (c.secure && !parsed.is_secure) continue;
        if (!domain_matches(req_host_lower.as_ref(), c.domain.as_ref(), c.host_only)) continue;
        if (!path_matches(req_path, c.path.as_ref())) continue;
        matches.push_back(Matched{i, c.path.size()});
    }

    // RFC 6265 §5.4: longer paths first.
    keel::sort(matches, [](const Matched& a_m, const Matched& b_m) {
        return a_m.path_len > b_m.path_len;
    });

    String out(a);
    for (usize k = 0; k < matches.size(); ++k) {
        if (k > 0) out.append("; ");
        const HttpCookie& c = m_impl->cookies[matches[k].idx];
        out.append(c.name);
        out.push_back('=');
        out.append(c.value);
    }
    return out;
}

usize CookieJar::size() const noexcept {
    if (!m_impl) return 0;
    LockGuard<Mutex> lk(m_impl->mutex);
    return m_impl->cookies.size();
}

void CookieJar::clear() noexcept {
    if (!m_impl) return;
    LockGuard<Mutex> lk(m_impl->mutex);
    m_impl->cookies.clear();
}

// ============================================================================
// 3. HttpResponse & HttpClient Implementation
// ============================================================================

StringRef HttpResponse::get_header(StringRef name) const noexcept {
    for (usize i = 0; i < headers.size(); ++i) {
        if (equals_ignore_case(headers[i].name.as_ref(), name)) {
            return headers[i].value.as_ref();
        }
    }
    return {};
}

SmallArray<StringRef, 4> HttpResponse::get_headers(StringRef name, Allocator* alloc) const {
    SmallArray<StringRef, 4> out(alloc);
    for (usize i = 0; i < headers.size(); ++i) {
        if (equals_ignore_case(headers[i].name.as_ref(), name)) {
            out.push_back(headers[i].value.as_ref());
        }
    }
    return out;
}

struct HttpClient::Impl {
    Allocator* alloc = nullptr;
    String default_user_agent;
    CookieJar* default_cookie_jar = nullptr;
    String ca_cert_pem;
    bool force_keel_net = false;

#if defined(KEEL_HTTP_BACKEND_WINHTTP)
    ScopedWinHttpHandle session{};

    Impl(StringRef ua, Allocator* a)
        : alloc(a),
          default_user_agent(String::from(ua.empty() ? StringRef("keel-http/1.0") : ua, a)),
          ca_cert_pem(a) {
        const WideBuffer w_ua = utf8_to_wide(default_user_agent.as_ref());
        HINTERNET raw_session = nullptr;
#ifdef WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY
        raw_session = WinHttpOpen(
            w_ua.empty() ? L"keel-http/1.0" : w_ua.c_str(),
            WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            WINHTTP_NO_PROXY_NAME,
            WINHTTP_NO_PROXY_BYPASS,
            0
        );
#endif
        if (!raw_session) {
            raw_session = WinHttpOpen(
                w_ua.empty() ? L"keel-http/1.0" : w_ua.c_str(),
                WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                WINHTTP_NO_PROXY_NAME,
                WINHTTP_NO_PROXY_BYPASS,
                0
            );
        }
        session.reset(raw_session);

        if (session) {
            DWORD secure_protocols = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
#ifdef WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3
            secure_protocols |= WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
#endif
            WinHttpSetOption(session.get(), WINHTTP_OPTION_SECURE_PROTOCOLS, &secure_protocols, sizeof(secure_protocols));

#ifdef WINHTTP_OPTION_ENABLE_HTTP_PROTOCOL
#ifdef WINHTTP_PROTOCOL_FLAG_HTTP2
            DWORD http2_flag = WINHTTP_PROTOCOL_FLAG_HTTP2;
            WinHttpSetOption(session.get(), WINHTTP_OPTION_ENABLE_HTTP_PROTOCOL, &http2_flag, sizeof(http2_flag));
#endif
#endif
        }
    }

#elif defined(KEEL_HTTP_BACKEND_CURL)
    mutable Mutex pool_mutex{};
    mutable SmallArray<CURL*, 16> handle_pool{};

    Impl(StringRef ua, Allocator* a)
        : alloc(a),
          default_user_agent(String::from(ua.empty() ? StringRef("keel-http/1.0") : ua, a)),
          ca_cert_pem(a) {
        static OnceFlag s_curl_init_flag;
        call_once(s_curl_init_flag, []() {
            curl_global_init(CURL_GLOBAL_DEFAULT);
        });
    }

    ~Impl() {
        LockGuard<Mutex> lk(pool_mutex);
        for (usize i = 0; i < handle_pool.size(); ++i) {
            if (handle_pool[i]) curl_easy_cleanup(handle_pool[i]);
        }
        handle_pool.clear();
    }

    [[nodiscard]] CURL* acquire_handle() const {
        {
            LockGuard<Mutex> lk(pool_mutex);
            if (!handle_pool.empty()) {
                CURL* h = handle_pool.back();
                handle_pool.pop_back();
                curl_easy_reset(h);
                return h;
            }
        }
        return curl_easy_init();
    }

    void release_handle(CURL* h) const noexcept {
        if (!h) return;
        LockGuard<Mutex> lk(pool_mutex);
        if (handle_pool.size() < 16) {
            handle_pool.push_back(h);
        } else {
            curl_easy_cleanup(h);
        }
    }
#else
    Impl(StringRef ua, Allocator* a)
        : alloc(a),
          default_user_agent(String::from(ua.empty() ? StringRef("keel-http/1.0") : ua, a)),
          ca_cert_pem(a) {}
#endif
};

HttpClient::HttpClient(StringRef default_user_agent, Allocator* alloc) {
    Allocator* a = alloc ? alloc : default_allocator();
    m_impl = a->create<Impl>(default_user_agent, a);
}

HttpClient::~HttpClient() noexcept {
    if (m_impl) {
        Allocator* a = m_impl->alloc;
        a->destroy(m_impl);
    }
}

HttpClient::HttpClient(HttpClient&& other) noexcept : m_impl(other.m_impl) {
    other.m_impl = nullptr;
}

HttpClient& HttpClient::operator=(HttpClient&& other) noexcept {
    if (this != &other) {
        if (m_impl) {
            Allocator* a = m_impl->alloc;
            a->destroy(m_impl);
        }
        m_impl = other.m_impl;
        other.m_impl = nullptr;
    }
    return *this;
}

void HttpClient::set_cookie_jar(CookieJar* jar) noexcept {
    if (m_impl) m_impl->default_cookie_jar = jar;
}

CookieJar* HttpClient::cookie_jar() const noexcept {
    return m_impl ? m_impl->default_cookie_jar : nullptr;
}

void HttpClient::set_ca_cert_pem(StringRef pem) {
    if (m_impl) m_impl->ca_cert_pem = String::from(pem, m_impl->alloc);
}

StringRef HttpClient::ca_cert_pem() const noexcept {
    return m_impl ? m_impl->ca_cert_pem.as_ref() : StringRef{};
}

void HttpClient::set_force_keel_net(bool enabled) noexcept {
    if (m_impl) m_impl->force_keel_net = enabled;
}

bool HttpClient::force_keel_net() const noexcept {
    return m_impl ? m_impl->force_keel_net : false;
}

StringRef HttpClient::backend_name() noexcept {
#if defined(KEEL_HTTP_BACKEND_WINHTTP)
    return "WinHTTP";
#elif defined(__EMSCRIPTEN__)
    return "EmscriptenFetch";
#elif defined(KEEL_HTTP_BACKEND_CURL)
    return "libcurl";
#elif defined(KEEL_HTTP_HAS_KEEL_NET)
    return "KeelNet";
#else
    return "OfflineStub";
#endif
}

namespace {

HttpRequest make_verb_request(
    HttpMethod method,
    StringRef url,
    ByteRef body,
    StringRef content_type,
    ArrayRef<HttpHeader> headers,
    StringRef default_ua,
    u32 timeout_ms,
    Allocator* req_alloc
) {
    HttpRequest req(req_alloc);
    req.url = String::from(url, req_alloc);
    req.method = method;
    if (!body.empty()) {
        req.body.append(body);
    }
    bool has_ct = false;
    for (usize i = 0; i < headers.size(); ++i) {
        if (equals_ignore_case(headers[i].name.as_ref(), "Content-Type")) {
            has_ct = true;
        }
        req.headers.push_back(HttpHeader(
            headers[i].name.clone(req_alloc),
            headers[i].value.clone(req_alloc)
        ));
    }
    if (!content_type.empty() && !has_ct) {
        req.headers.push_back(HttpHeader(
            String::from("Content-Type", req_alloc),
            String::from(content_type, req_alloc)
        ));
    }
    if (!default_ua.empty()) {
        req.user_agent = String::from(default_ua, req_alloc);
    }
    req.connect_timeout_ms = timeout_ms;
    req.read_timeout_ms = timeout_ms;
    return req;
}

[[nodiscard]] bool is_cancelled(const Atomic<bool>* cancel) noexcept {
    return cancel != nullptr && cancel->load(MemoryOrder::Acquire);
}

#if defined(KEEL_HTTP_HAS_KEEL_NET)

// Compact RFC 3174 SHA-1 helper for WebSocket Sec-WebSocket-Accept (no external crypto dep in keel_http).
void ws_sha1_compress(u32 state[5], const u8 block[64]) noexcept {
    auto rotl32 = [](u32 x, u32 n) noexcept -> u32 { return (x << n) | (x >> (32u - n)); };
    u32 w[80]{};
    for (usize i = 0u; i < 16u; ++i) {
        w[i] = (as<u32>(block[i * 4u]) << 24u) | (as<u32>(block[i * 4u + 1u]) << 16u) |
               (as<u32>(block[i * 4u + 2u]) << 8u) | as<u32>(block[i * 4u + 3u]);
    }
    for (usize i = 16u; i < 80u; ++i) {
        w[i] = rotl32(w[i - 3u] ^ w[i - 8u] ^ w[i - 14u] ^ w[i - 16u], 1u);
    }
    u32 a = state[0], b = state[1], c = state[2], d = state[3], e = state[4];
    for (usize i = 0u; i < 80u; ++i) {
        u32 f = 0u, k = 0u;
        if (i < 20u) { f = (b & c) | ((~b) & d); k = 0x5A827999u; }
        else if (i < 40u) { f = b ^ c ^ d; k = 0x6ED9EBA1u; }
        else if (i < 60u) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDCu; }
        else { f = b ^ c ^ d; k = 0xCA62C1D6u; }
        const u32 tmp = rotl32(a, 5u) + f + e + k + w[i];
        e = d; d = c; c = rotl32(b, 30u); b = a; a = tmp;
    }
    state[0] += a; state[1] += b; state[2] += c; state[3] += d; state[4] += e;
}

void ws_sha1(ByteRef msg, u8 out[20]) noexcept {
    u32 state[5] = {0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u};
    u8 buf[64]{};
    usize buf_len = 0u;
    usize off = 0u;
    while (off < msg.size()) {
        const usize take = keel::min<usize>(64u - buf_len, msg.size() - off);
        mem_copy(buf + buf_len, msg.data() + off, take);
        buf_len += take;
        off += take;
        if (buf_len == 64u) {
            ws_sha1_compress(state, buf);
            buf_len = 0u;
        }
    }
    const u64 bits = as<u64>(msg.size()) * 8u;
    buf[buf_len++] = 0x80u;
    if (buf_len > 56u) {
        while (buf_len < 64u) buf[buf_len++] = 0u;
        ws_sha1_compress(state, buf);
        buf_len = 0u;
    }
    while (buf_len < 56u) buf[buf_len++] = 0u;
    for (usize i = 0u; i < 8u; ++i) {
        buf[56u + i] = as<u8>((bits >> (56u - i * 8u)) & 0xFFu);
    }
    ws_sha1_compress(state, buf);
    for (usize i = 0u; i < 5u; ++i) {
        out[i * 4u] = as<u8>((state[i] >> 24u) & 0xFFu);
        out[i * 4u + 1u] = as<u8>((state[i] >> 16u) & 0xFFu);
        out[i * 4u + 2u] = as<u8>((state[i] >> 8u) & 0xFFu);
        out[i * 4u + 3u] = as<u8>(state[i] & 0xFFu);
    }
}

[[nodiscard]] String ws_compute_accept(StringRef key, Allocator* alloc) {
    String combined(alloc);
    combined.append(key);
    combined.append("258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    u8 digest[20]{};
    ws_sha1(ByteRef(reinterpret_cast<const u8*>(combined.data()), combined.size()), digest);
    return base64_encode(ByteRef(digest, 20u), alloc);
}

[[nodiscard]] bool is_ipv6_literal(StringRef host) noexcept {
    return host.find(':') != StringRef::npos;
}

[[nodiscard]] HttpMethod parse_http_method_str(StringRef m) noexcept {
    if (equals_ignore_case(m, "GET")) return HttpMethod::Get;
    if (equals_ignore_case(m, "POST")) return HttpMethod::Post;
    if (equals_ignore_case(m, "PUT")) return HttpMethod::Put;
    if (equals_ignore_case(m, "DELETE")) return HttpMethod::Delete;
    if (equals_ignore_case(m, "HEAD")) return HttpMethod::Head;
    if (equals_ignore_case(m, "PATCH")) return HttpMethod::Patch;
    if (equals_ignore_case(m, "OPTIONS")) return HttpMethod::Options;
    return HttpMethod::Get;
}

[[nodiscard]] StringRef http_status_reason(i32 code) noexcept {
    switch (code) {
    case 100: return "Continue";
    case 101: return "Switching Protocols";
    case 200: return "OK";
    case 201: return "Created";
    case 204: return "No Content";
    case 301: return "Moved Permanently";
    case 302: return "Found";
    case 304: return "Not Modified";
    case 400: return "Bad Request";
    case 401: return "Unauthorized";
    case 403: return "Forbidden";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    case 413: return "Payload Too Large";
    case 500: return "Internal Server Error";
    case 501: return "Not Implemented";
    case 503: return "Service Unavailable";
    default:  return "OK";
    }
}

[[nodiscard]] bool contains_icase(StringRef hay, StringRef needle) noexcept {
    if (needle.empty()) return true;
    if (needle.size() > hay.size()) return false;
    for (usize i = 0u; i <= hay.size() - needle.size(); ++i) {
        if (equals_ignore_case(hay.substr(i, needle.size()), needle)) return true;
    }
    return false;
}

[[nodiscard]] bool parse_hex_usize(StringRef s, usize& out) noexcept {
    StringRef t = trim_ascii(s);
    const usize semi = t.find(';');
    if (semi != StringRef::npos) t = trim_ascii(t.substr(0u, semi));
    if (t.empty()) return false;
    usize val = 0u;
    for (usize i = 0u; i < t.size(); ++i) {
        const i32 nib = hex_nibble(t[i]);
        if (nib < 0) return false;
        if (val > (Limits<usize>::kMax >> 4u)) return false;
        val = (val << 4u) | as<usize>(nib);
    }
    out = val;
    return true;
}

[[nodiscard]] bool read_http_chunked(
    net::NetStream& stream,
    net::LineReader& lr,
    usize max_bytes,
    usize& bytes_so_far,
    FunctionRef<bool(ByteRef)> deliver,
    Error& out_err,
    bool& out_overflow,
    bool& out_aborted,
    Allocator* alloc
) {
    String sz_line(alloc);
    u8 buf[8192];
    for (;;) {
        auto lres = lr.read_line(stream, sz_line, 4096u);
        if (lres.is_err() || !lres.value()) {
            out_err = lres.is_err() ? lres.error() : Error{ErrorCode::EndOfFile, 0};
            return false;
        }
        usize chunk_len = 0u;
        if (!parse_hex_usize(sz_line.as_ref(), chunk_len)) {
            out_err = Error{ErrorCode::InvalidData, 0};
            return false;
        }
        if (chunk_len == 0u) {
            for (;;) {
                auto tres = lr.read_line(stream, sz_line, 4096u);
                if (tres.is_err()) { out_err = tres.error(); return false; }
                if (!tres.value() || sz_line.empty()) break;
            }
            return true;
        }
        usize rem = chunk_len;
        while (rem > 0u) {
            const usize want = keel::min<usize>(rem, sizeof(buf));
            auto rr = lr.read_some(stream, MutByteRef(buf, want));
            if (rr.is_err() || rr.value() == 0u) {
                out_err = rr.is_err() ? rr.error() : Error{ErrorCode::EndOfFile, 0};
                return false;
            }
            const usize n = rr.value();
            if (n > max_bytes || bytes_so_far > max_bytes - n) {
                out_overflow = true;
                out_err = Error{ErrorCode::Overflow, 0};
                return false;
            }
            bytes_so_far += n;
            if (!deliver(ByteRef(buf, n))) {
                out_aborted = true;
                out_err = Error{ErrorCode::Cancelled, 0};
                return false;
            }
            rem -= n;
        }
        auto crlf = lr.read_line(stream, sz_line, 16u);
        if (crlf.is_err() || !crlf.value()) {
            out_err = crlf.is_err() ? crlf.error() : Error{ErrorCode::EndOfFile, 0};
            return false;
        }
        if (!sz_line.empty()) {
            out_err = Error{ErrorCode::InvalidData, 0};
            return false;
        }
    }
}

[[nodiscard]] bool net_send_ws_frame(net::NetStream& stream, u8 opcode, ByteRef payload) noexcept {
    u8 mask[4]{};
    if (os_random_bytes(MutArrayRef<u8>(mask, 4u)).is_err()) return false;
    u8 hdr[14]{};
    usize hlen = 0u;
    hdr[hlen++] = as<u8>(0x80u | (opcode & 0x0Fu));
    const usize n = payload.size();
    if (n <= 125u) {
        hdr[hlen++] = as<u8>(0x80u | n);
    } else if (n <= 65535u) {
        hdr[hlen++] = as<u8>(0x80u | 126u);
        hdr[hlen++] = as<u8>((n >> 8u) & 0xFFu);
        hdr[hlen++] = as<u8>(n & 0xFFu);
    } else {
        hdr[hlen++] = as<u8>(0x80u | 127u);
        const u64 n64 = as<u64>(n);
        for (usize i = 0u; i < 8u; ++i) {
            hdr[hlen++] = as<u8>((n64 >> (56u - i * 8u)) & 0xFFu);
        }
    }
    mem_copy(hdr + hlen, mask, 4u);
    hlen += 4u;
    if (stream.write_all(ByteRef(hdr, hlen)).is_err()) return false;

    u8 chunk[4096];
    usize off = 0u;
    while (off < n) {
        const usize take = keel::min<usize>(sizeof(chunk), n - off);
        for (usize i = 0u; i < take; ++i) {
            chunk[i] = as<u8>(payload[off + i] ^ mask[(off + i) & 3u]);
        }
        if (stream.write_all(ByteRef(chunk, take)).is_err()) return false;
        off += take;
    }
    return true;
}

#endif // KEEL_HTTP_HAS_KEEL_NET

struct HopResult {
    HttpResponse response{};
    HttpError err{};
    bool network_error = false;
    bool aborted = false;
    bool overflow = false;
};

[[nodiscard]] bool should_retry_hop(
    const HttpRetryPolicy& policy,
    HttpMethod method,
    const HopResult& hop,
    u32 retries_done
) noexcept {
    if (retries_done >= policy.max_retries) return false;
    if (hop.aborted || hop.overflow) return false;
    if (!policy.retry_non_idempotent && !is_idempotent_method(method)) return false;
    if (hop.network_error) return policy.retry_on_network_error;
    if (hop.err.is_err()) return false;
    const i32 s = hop.response.status_code;
    if (s == 429) return policy.retry_on_429;
    if (s == 500 || s == 502 || s == 503 || s == 504) return policy.retry_on_5xx;
    return false;
}

[[nodiscard]] u32 compute_retry_delay_ms(
    const HttpRetryPolicy& policy,
    const HttpResponse& resp,
    u32 retry_index
) noexcept {
    const u32 cap = keel::max<u32>(1u, policy.max_delay_ms);
    const StringRef ra = trim_ascii(resp.get_header("Retry-After"));
    if (!ra.empty()) {
        const auto secs = parse_u64(ra);
        if (secs.is_ok()) {
            const u64 ms = secs.value() * 1000ULL;
            return as<u32>(keel::min<u64>(ms, as<u64>(cap)));
        }
    }
    const u32 shift = keel::min<u32>(retry_index, 16u);
    u64 base = as<u64>(policy.initial_delay_ms) << shift;
    if (base > as<u64>(cap)) base = as<u64>(cap);
    const auto jitter_r = os_random_u32();
    const u64 jitter = (jitter_r.is_ok() && base >= 4ULL) ? (as<u64>(jitter_r.value()) % (base / 4ULL + 1ULL)) : 0ULL;
    return as<u32>(keel::min<u64>(base + jitter, as<u64>(cap)));
}

[[nodiscard]] bool sleep_with_cancel(u32 delay_ms, const Atomic<bool>* cancel) noexcept {
    u32 rem = delay_ms;
    while (rem > 0u) {
        if (is_cancelled(cancel)) return false;
        const u32 step = cancel ? keel::min<u32>(rem, 20u) : rem;
        sleep_ms(as<u64>(step));
        rem -= step;
    }
    return !is_cancelled(cancel);
}

} // namespace

Result<HttpResponse, HttpError> HttpClient::get(
    StringRef url, ArrayRef<HttpHeader> headers, u32 timeout_ms, Allocator* alloc) const {
    auto scratch = get_scratch(alloc);
    const StringRef ua = m_impl ? m_impl->default_user_agent.as_ref() : StringRef{};
    return execute(make_verb_request(HttpMethod::Get, url, {}, {}, headers, ua, timeout_ms, scratch.allocator()), alloc);
}

Result<HttpResponse, HttpError> HttpClient::head(
    StringRef url, ArrayRef<HttpHeader> headers, u32 timeout_ms, Allocator* alloc) const {
    auto scratch = get_scratch(alloc);
    const StringRef ua = m_impl ? m_impl->default_user_agent.as_ref() : StringRef{};
    return execute(make_verb_request(HttpMethod::Head, url, {}, {}, headers, ua, timeout_ms, scratch.allocator()), alloc);
}

Result<HttpResponse, HttpError> HttpClient::options(
    StringRef url, ArrayRef<HttpHeader> headers, u32 timeout_ms, Allocator* alloc) const {
    auto scratch = get_scratch(alloc);
    const StringRef ua = m_impl ? m_impl->default_user_agent.as_ref() : StringRef{};
    return execute(make_verb_request(HttpMethod::Options, url, {}, {}, headers, ua, timeout_ms, scratch.allocator()), alloc);
}

Result<HttpResponse, HttpError> HttpClient::post(
    StringRef url, ByteRef body, StringRef content_type,
    ArrayRef<HttpHeader> headers, u32 timeout_ms, Allocator* alloc
) const {
    auto scratch = get_scratch(alloc);
    const StringRef ua = m_impl ? m_impl->default_user_agent.as_ref() : StringRef{};
    return execute(make_verb_request(HttpMethod::Post, url, body, content_type, headers, ua, timeout_ms, scratch.allocator()), alloc);
}

Result<HttpResponse, HttpError> HttpClient::put(
    StringRef url, ByteRef body, StringRef content_type,
    ArrayRef<HttpHeader> headers, u32 timeout_ms, Allocator* alloc
) const {
    auto scratch = get_scratch(alloc);
    const StringRef ua = m_impl ? m_impl->default_user_agent.as_ref() : StringRef{};
    return execute(make_verb_request(HttpMethod::Put, url, body, content_type, headers, ua, timeout_ms, scratch.allocator()), alloc);
}

Result<HttpResponse, HttpError> HttpClient::patch(
    StringRef url, ByteRef body, StringRef content_type,
    ArrayRef<HttpHeader> headers, u32 timeout_ms, Allocator* alloc
) const {
    auto scratch = get_scratch(alloc);
    const StringRef ua = m_impl ? m_impl->default_user_agent.as_ref() : StringRef{};
    return execute(make_verb_request(HttpMethod::Patch, url, body, content_type, headers, ua, timeout_ms, scratch.allocator()), alloc);
}

Result<HttpResponse, HttpError> HttpClient::del(
    StringRef url, ArrayRef<HttpHeader> headers, u32 timeout_ms, Allocator* alloc) const {
    auto scratch = get_scratch(alloc);
    const StringRef ua = m_impl ? m_impl->default_user_agent.as_ref() : StringRef{};
    return execute(make_verb_request(HttpMethod::Delete, url, {}, {}, headers, ua, timeout_ms, scratch.allocator()), alloc);
}

Result<HttpResponse, HttpError> HttpClient::post_form(
    StringRef url, ArrayRef<HttpQueryParam> fields,
    ArrayRef<HttpHeader> headers, u32 timeout_ms, Allocator* alloc
) const {
    auto scratch = get_scratch(alloc);
    const String encoded = build_query_string(fields, scratch.allocator());
    const ByteRef body(reinterpret_cast<const u8*>(encoded.data()), encoded.size());
    return post(url, body, "application/x-www-form-urlencoded", headers, timeout_ms, alloc);
}

Result<HttpResponse, HttpError> HttpClient::post_multipart(
    StringRef url, const MultipartFormData& form,
    ArrayRef<HttpHeader> headers, u32 timeout_ms, Allocator* alloc
) const {
    auto scratch = get_scratch(alloc);
    MultipartPayload mp = form.build(scratch.allocator());
    return post(url, ByteRef(mp.body), mp.content_type.as_ref(), headers, timeout_ms, alloc);
}

Result<HttpResponse, HttpError> HttpClient::download_to_file(
    StringRef url, StringRef dest_path,
    ArrayRef<HttpHeader> headers, u32 timeout_ms,
    Atomic<bool>* cancel, Allocator* alloc
) const {
    auto scratch = get_scratch(alloc);
    const StringRef ua = m_impl ? m_impl->default_user_agent.as_ref() : StringRef{};
    HttpRequest req = make_verb_request(HttpMethod::Get, url, {}, {}, headers, ua, timeout_ms, scratch.allocator());
    req.max_response_bytes = Limits<usize>::kMax;
    req.cancel = cancel;

    auto opened = File::open(dest_path, FileMode::Write);
    if (opened.is_err()) {
        return HttpError{
            .code = opened.error().code,
            .os_error = opened.error().os_error,
            .attempts = 0,
            .redirect_count = 0,
            .message = make_fixed_msg("Failed to open destination file for writing")
        };
    }
    File file = keel::move(opened.value());

    Error disk_err = Error::ok();
    auto res = execute_streaming(req, [&](ByteRef chunk) -> bool {
        file.write(chunk);
        if (file.sticky_error().is_err()) {
            disk_err = file.sticky_error();
            return false;
        }
        return true;
    }, alloc);

    const Error close_err = file.close();
    if (disk_err.is_err() || close_err.is_err()) {
        keel::discard(fs_remove(dest_path));
        const Error e = disk_err.is_err() ? disk_err : close_err;
        return HttpError{
            .code = e.code,
            .os_error = e.os_error,
            .attempts = res.is_ok() ? res.value().attempts : res.error().attempts,
            .redirect_count = res.is_ok() ? res.value().redirect_count : res.error().redirect_count,
            .message = make_fixed_msg("Failed while writing downloaded data to disk")
        };
    }
    if (res.is_err()) {
        keel::discard(fs_remove(dest_path));
        return res;
    }
    if (!res.value().is_success()) {
        keel::discard(fs_remove(dest_path));
    }
    return res;
}

Result<HttpResponse, HttpError> IHttpClient::execute(const HttpRequestView& request, Allocator* alloc) const {
    auto scratch = get_scratch(alloc);
    Allocator* salloc = scratch.allocator();
    HttpRequest owned(salloc);
    owned.url = String::from(request.url, salloc);
    owned.method = request.method;
    owned.headers.reserve(request.headers.size());
    for (usize i = 0; i < request.headers.size(); ++i) {
        owned.headers.push_back(HttpHeader(
            String::from(request.headers[i].name, salloc),
            String::from(request.headers[i].value, salloc)
        ));
    }
    owned.body.append(request.body);
    owned.user_agent = String::from(request.user_agent, salloc);
    owned.connect_timeout_ms = request.connect_timeout_ms;
    owned.read_timeout_ms = request.read_timeout_ms;
    owned.max_response_bytes = request.max_response_bytes;
    owned.follow_redirects = request.follow_redirects;
    owned.verify_tls_peer = request.verify_tls_peer;
    owned.max_redirects = request.max_redirects;
    owned.retry = request.retry;
    owned.cookie_jar = request.cookie_jar;
    owned.cancel = request.cancel;
    return execute(owned, alloc);
}

Result<HttpResponse, HttpError> HttpClient::execute(const HttpRequest& request, Allocator* alloc) const {
    auto noop_chunk = [](ByteRef) -> bool { return true; };
    auto scratch = get_scratch(alloc);
    SmallArray<HttpHeaderRef, 8> hdr_refs(scratch.allocator());
    hdr_refs.reserve(request.headers.size());
    for (usize i = 0; i < request.headers.size(); ++i) {
        hdr_refs.push_back(HttpHeaderRef(request.headers[i]));
    }
    const HttpRequestView view{
        .url = request.url.as_ref(),
        .method = request.method,
        .headers = ArrayRef<HttpHeaderRef>(hdr_refs),
        .body = ByteRef(request.body),
        .user_agent = request.user_agent.as_ref(),
        .connect_timeout_ms = request.connect_timeout_ms,
        .read_timeout_ms = request.read_timeout_ms,
        .max_response_bytes = request.max_response_bytes,
        .follow_redirects = request.follow_redirects,
        .verify_tls_peer = request.verify_tls_peer,
        .max_redirects = request.max_redirects,
        .retry = request.retry,
        .cookie_jar = request.cookie_jar,
        .cancel = request.cancel,
    };
    return execute_internal(view, noop_chunk, false, alloc);
}

Result<HttpResponse, HttpError> HttpClient::execute(const HttpRequestView& request, Allocator* alloc) const {
    auto noop_chunk = [](ByteRef) -> bool { return true; };
    return execute_internal(request, noop_chunk, false, alloc);
}

Result<HttpResponse, HttpError> HttpClient::execute_streaming(
    const HttpRequest& request,
    FunctionRef<bool(ByteRef)> on_chunk,
    Allocator* alloc
) const {
    auto scratch = get_scratch(alloc);
    SmallArray<HttpHeaderRef, 8> hdr_refs(scratch.allocator());
    hdr_refs.reserve(request.headers.size());
    for (usize i = 0; i < request.headers.size(); ++i) {
        hdr_refs.push_back(HttpHeaderRef(request.headers[i]));
    }
    const HttpRequestView view{
        .url = request.url.as_ref(),
        .method = request.method,
        .headers = ArrayRef<HttpHeaderRef>(hdr_refs),
        .body = ByteRef(request.body),
        .user_agent = request.user_agent.as_ref(),
        .connect_timeout_ms = request.connect_timeout_ms,
        .read_timeout_ms = request.read_timeout_ms,
        .max_response_bytes = request.max_response_bytes,
        .follow_redirects = request.follow_redirects,
        .verify_tls_peer = request.verify_tls_peer,
        .max_redirects = request.max_redirects,
        .retry = request.retry,
        .cookie_jar = request.cookie_jar,
        .cancel = request.cancel,
    };
    return execute_internal(view, on_chunk, true, alloc);
}

Result<HttpResponse, HttpError> HttpClient::execute_streaming(
    const HttpRequestView& request,
    FunctionRef<bool(ByteRef)> on_chunk,
    Allocator* alloc
) const {
    return execute_internal(request, on_chunk, true, alloc);
}

Result<HttpResponse, HttpError> HttpClient::execute_internal(
    const HttpRequestView& request,
    FunctionRef<bool(ByteRef)> on_chunk,
    bool streaming,
    Allocator* alloc
) const {
    const u64 t0_ns = monotonic_ns();
    Allocator* resp_alloc = alloc ? alloc : (m_impl ? m_impl->alloc : default_allocator());
    auto hop_scratch = get_scratch(resp_alloc);
    Allocator* salloc = hop_scratch.allocator();

    if (is_cancelled(request.cancel)) {
        return HttpError{
            .code = ErrorCode::Cancelled,
            .os_error = 0,
            .attempts = 0,
            .redirect_count = 0,
            .message = make_fixed_msg("Request cancelled")
        };
    }

    const auto initial_parsed_r = parse_url(request.url, salloc);
    if (!initial_parsed_r.is_ok() || initial_parsed_r.value().is_websocket) {
        return HttpError{
            .code = ErrorCode::InvalidArgument,
            .os_error = 0,
            .attempts = 0,
            .redirect_count = 0,
            .message = make_fixed_msg("Invalid HTTP/HTTPS URL")
        };
    }

    CookieJar* active_jar = request.cookie_jar ? request.cookie_jar : (m_impl ? m_impl->default_cookie_jar : nullptr);

    auto run_single_hop = [&](
        const ParsedUrl& parsed,
        StringRef url_str,
        HttpMethod method,
        const SmallArray<HttpHeader, 8>& headers,
        ByteRef body,
        bool allow_stream_body,
        bool suppress_body_on_redirect_or_retry,
        u32 retries_done,
        u32 redirects_done
    ) -> HopResult {
        HopResult hop{};
        HttpResponse& response = hop.response;
        response = HttpResponse(resp_alloc);
        response.final_url = String::from(url_str, resp_alloc);

        if (is_cancelled(request.cancel)) {
            hop.err = HttpError{
                .code = ErrorCode::Cancelled,
                .message = make_fixed_msg("Request cancelled")
            };
            hop.aborted = true;
            return hop;
        }

        auto will_skip_body = [&](i32 status, const SmallArray<HttpHeader, 8>& resp_hdrs) -> bool {
            if (!suppress_body_on_redirect_or_retry) return false;
            if (request.follow_redirects && is_redirect_status(status) && redirects_done < request.max_redirects) {
                for (usize i = 0; i < resp_hdrs.size(); ++i) {
                    if (equals_ignore_case(resp_hdrs[i].name.as_ref(), "Location") && !resp_hdrs[i].value.empty()) {
                        return true;
                    }
                }
            }
            if (retries_done < request.retry.max_retries &&
                (request.retry.retry_non_idempotent || is_idempotent_method(method))) {
                if (status == 429 && request.retry.retry_on_429) return true;
                if ((status == 500 || status == 502 || status == 503 || status == 504) && request.retry.retry_on_5xx) {
                    return true;
                }
            }
            return false;
        };

        [[maybe_unused]] auto execute_hop_keel_net = [&]() {
#if defined(KEEL_HTTP_HAS_KEEL_NET)
            net::TcpOptions tcp_opts{};
            tcp_opts.connect_timeout_ms = as<u64>(keel::max<u32>(100u, request.connect_timeout_ms));
            tcp_opts.io_timeout_ms = as<u64>(keel::max<u32>(100u, request.read_timeout_ms));
            tcp_opts.cancel_flag = request.cancel;

            auto tcp_res = net::TcpStream::connect_host(parsed.host.as_ref(), parsed.port, tcp_opts);
            if (tcp_res.is_err()) {
                const Error e = tcp_res.error();
                hop.err = HttpError{
                    .code = e.code,
                    .os_error = e.os_error,
                    .message = make_fixed_msg("keel::net TCP connect failed")
                };
                hop.network_error = (e.code != ErrorCode::Cancelled);
                hop.aborted = (e.code == ErrorCode::Cancelled);
                return;
            }
            net::NetStream stream(keel::move(tcp_res.value()));
            if (parsed.is_secure) {
                StringRef alpn[] = {"http/1.1"};
                net::TlsClientConfig tcfg{};
                tcfg.verify_mode = request.verify_tls_peer ? net::TlsVerifyMode::Peer : net::TlsVerifyMode::None;
                tcfg.min_version = net::TlsVersion::Tls1_2;
                if (m_impl && !m_impl->ca_cert_pem.empty()) {
                    tcfg.ca_cert_pem = m_impl->ca_cert_pem.as_ref();
                }
                tcfg.alpn_protocols = ArrayRef<StringRef>(alpn, 1u);
                const Error uerr = stream.upgrade_client(parsed.host.as_ref(), tcfg, nullptr, resp_alloc);
                if (uerr.is_err()) {
                    hop.err = HttpError{
                        .code = uerr.code,
                        .os_error = uerr.os_error,
                        .message = make_fixed_msg("keel::net TLS handshake failed")
                    };
                    hop.network_error = (uerr.code != ErrorCode::VerificationFailed && uerr.code != ErrorCode::Cancelled);
                    hop.aborted = (uerr.code == ErrorCode::Cancelled);
                    return;
                }
            }

            String head(salloc);
            head.append(http_method_to_cstr(method));
            head.push_back(' ');
            head.append(parsed.path_and_query.empty() ? StringRef("/") : parsed.path_and_query.as_ref());
            head.append(" HTTP/1.1\r\nHost: ");
            const bool v6 = is_ipv6_literal(parsed.host.as_ref());
            if (v6) head.push_back('[');
            head.append(parsed.host.as_ref());
            if (v6) head.push_back(']');
            const u16 def_port = parsed.is_secure ? 443u : 80u;
            if (parsed.port != def_port) {
                head.push_back(':');
                format_into(head, "{}", as<u32>(parsed.port));
            }
            head.append("\r\n");

            bool has_ua = false;
            bool has_conn = false;
            bool has_cl = false;
            for (usize i = 0u; i < headers.size(); ++i) {
                const auto& h = headers[i];
                if (h.name.empty() || !is_safe_header_token(h.name.as_ref()) || !is_safe_header_token(h.value.as_ref())) {
                    continue;
                }
                if (equals_ignore_case(h.name.as_ref(), "Host")) continue;
                if (equals_ignore_case(h.name.as_ref(), "User-Agent")) has_ua = true;
                if (equals_ignore_case(h.name.as_ref(), "Connection")) has_conn = true;
                if (equals_ignore_case(h.name.as_ref(), "Content-Length")) has_cl = true;
                head.append(h.name.as_ref());
                head.append(": ");
                head.append(h.value.as_ref());
                head.append("\r\n");
            }
            if (!has_ua) {
                const StringRef effective_ua = request.user_agent.empty()
                    ? (m_impl ? m_impl->default_user_agent.as_ref() : StringRef("keel-http/1.0"))
                    : request.user_agent;
                if (!effective_ua.empty() && is_safe_header_token(effective_ua)) {
                    head.append("User-Agent: ");
                    head.append(effective_ua);
                    head.append("\r\n");
                }
            }
            if (!has_cl && (!body.empty() || method == HttpMethod::Post || method == HttpMethod::Put || method == HttpMethod::Patch)) {
                format_into(head, "Content-Length: {}\r\n", as<u64>(body.size()));
            }
            if (!has_conn) {
                head.append("Connection: close\r\n");
            }
            head.append("\r\n");

            Error werr = stream.write_all(ByteRef(reinterpret_cast<const u8*>(head.data()), head.size()));
            if (werr.is_ok() && !body.empty()) {
                werr = stream.write_all(body);
            }
            if (werr.is_err()) {
                hop.err = HttpError{
                    .code = werr.code,
                    .os_error = werr.os_error,
                    .message = make_fixed_msg("keel::net HTTP write failed")
                };
                hop.network_error = (werr.code != ErrorCode::Cancelled);
                hop.aborted = (werr.code == ErrorCode::Cancelled);
                return;
            }

            net::LineReader lr(8192u, salloc);
            String line(salloc);
            for (;;) {
                auto sres = lr.read_line(stream, line, 8192u);
                if (sres.is_err() || !sres.value()) {
                    const Error e = sres.is_err() ? sres.error() : Error{ErrorCode::EndOfFile, 0};
                    hop.err = HttpError{
                        .code = e.code,
                        .os_error = e.os_error,
                        .message = make_fixed_msg("keel::net failed reading HTTP status line")
                    };
                    hop.network_error = (e.code != ErrorCode::Cancelled);
                    hop.aborted = (e.code == ErrorCode::Cancelled);
                    return;
                }
                const usize sp1 = line.as_ref().find(' ');
                if (sp1 == StringRef::npos) {
                    hop.err = HttpError{.code = ErrorCode::InvalidData, .message = make_fixed_msg("Malformed HTTP status line")};
                    return;
                }
                StringRef rest = trim_ascii(line.as_ref().substr(sp1 + 1u));
                const usize sp2 = rest.find(' ');
                if (sp2 != StringRef::npos) rest = rest.substr(0u, sp2);
                const auto code_r = parse_i64(rest);
                if (code_r.is_err()) {
                    hop.err = HttpError{.code = ErrorCode::InvalidData, .message = make_fixed_msg("Malformed HTTP status code")};
                    return;
                }
                response.status_code = as<i32>(code_r.value());
                response.headers.clear();
                response.content_type.clear();

                bool is_chunked = false;
                bool has_content_len = false;
                usize content_len = 0u;
                for (;;) {
                    auto hres = lr.read_line(stream, line, 16384u);
                    if (hres.is_err() || !hres.value()) {
                        const Error e = hres.is_err() ? hres.error() : Error{ErrorCode::EndOfFile, 0};
                        hop.err = HttpError{.code = e.code, .os_error = e.os_error, .message = make_fixed_msg("keel::net failed reading HTTP headers")};
                        hop.network_error = true;
                        return;
                    }
                    if (line.empty()) break;
                    const usize colon = line.as_ref().find(':');
                    if (colon == StringRef::npos || colon == 0u) continue;
                    const StringRef hname = trim_ascii(line.as_ref().substr(0u, colon));
                    const StringRef hval = trim_ascii(line.as_ref().substr(colon + 1u));
                    if (equals_ignore_case(hname, "Content-Type") && response.content_type.empty()) {
                        response.content_type = String::from(hval, resp_alloc);
                    } else if (equals_ignore_case(hname, "Transfer-Encoding") && contains_icase(hval, "chunked")) {
                        is_chunked = true;
                    } else if (equals_ignore_case(hname, "Content-Length")) {
                        const auto clr = parse_u64(hval);
                        if (clr.is_ok()) {
                            has_content_len = true;
                            content_len = as<usize>(clr.value());
                        }
                    }
                    response.headers.push_back(HttpHeader(String::from(hname, resp_alloc), String::from(hval, resp_alloc)));
                }
                if (response.status_code >= 100 && response.status_code < 200 && response.status_code != 101) {
                    continue;
                }

                const bool skip_body = will_skip_body(response.status_code, response.headers) ||
                                       method == HttpMethod::Head ||
                                       response.status_code == 204 ||
                                       response.status_code == 304;
                if (skip_body) {
                    keel::discard(stream.close());
                    return;
                }

                auto deliver = [&](ByteRef chunk) -> bool {
                    if (allow_stream_body) {
                        return on_chunk(chunk);
                    }
                    response.body.append(chunk);
                    return true;
                };

                if (is_chunked) {
                    Error cerr = Error::ok();
                    if (!read_http_chunked(stream, lr, request.max_response_bytes, response.bytes_received,
                                           deliver, cerr, hop.overflow, hop.aborted, resp_alloc)) {
                        response.body.clear();
                        hop.err = HttpError{
                            .code = cerr.code,
                            .os_error = cerr.os_error,
                            .message = make_fixed_msg(hop.overflow ? "Response exceeded max_response_bytes limit"
                                                                   : (hop.aborted ? "Aborted by response chunk callback"
                                                                                  : "keel::net chunked body read failed"))
                        };
                        hop.network_error = (!hop.overflow && !hop.aborted && cerr.code != ErrorCode::Cancelled);
                    }
                } else if (has_content_len) {
                    if (content_len > request.max_response_bytes) {
                        hop.err = HttpError{
                            .code = ErrorCode::Overflow,
                            .message = make_fixed_msg("Response exceeded max_response_bytes limit")
                        };
                        hop.overflow = true;
                    } else {
                        u8 buf[8192];
                        usize rem = content_len;
                        while (rem > 0u) {
                            if (is_cancelled(request.cancel)) {
                                hop.err = HttpError{.code = ErrorCode::Cancelled, .message = make_fixed_msg("Request cancelled")};
                                hop.aborted = true;
                                break;
                            }
                            const usize want = keel::min<usize>(rem, sizeof(buf));
                            auto rr = lr.read_some(stream, MutByteRef(buf, want));
                            if (rr.is_err() || rr.value() == 0u) {
                                const Error e = rr.is_err() ? rr.error() : Error{ErrorCode::EndOfFile, 0};
                                hop.err = HttpError{.code = e.code, .os_error = e.os_error, .message = make_fixed_msg("keel::net body read failed")};
                                hop.network_error = true;
                                break;
                            }
                            const usize n = rr.value();
                            response.bytes_received += n;
                            if (!deliver(ByteRef(buf, n))) {
                                hop.err = HttpError{.code = ErrorCode::Cancelled, .message = make_fixed_msg("Aborted by response chunk callback")};
                                hop.aborted = true;
                                break;
                            }
                            rem -= n;
                        }
                    }
                } else {
                    u8 buf[8192];
                    for (;;) {
                        if (is_cancelled(request.cancel)) {
                            hop.err = HttpError{.code = ErrorCode::Cancelled, .message = make_fixed_msg("Request cancelled")};
                            hop.aborted = true;
                            break;
                        }
                        auto rr = lr.read_some(stream, MutByteRef(buf, sizeof(buf)));
                        if (rr.is_err()) {
                            hop.err = HttpError{.code = rr.error().code, .os_error = rr.error().os_error, .message = make_fixed_msg("keel::net body read failed")};
                            hop.network_error = true;
                            break;
                        }
                        if (rr.value() == 0u) break;
                        const usize n = rr.value();
                        if (n > request.max_response_bytes || response.bytes_received > request.max_response_bytes - n) {
                            response.body.clear();
                            hop.err = HttpError{.code = ErrorCode::Overflow, .message = make_fixed_msg("Response exceeded max_response_bytes limit")};
                            hop.overflow = true;
                            break;
                        }
                        response.bytes_received += n;
                        if (!deliver(ByteRef(buf, n))) {
                            hop.err = HttpError{.code = ErrorCode::Cancelled, .message = make_fixed_msg("Aborted by response chunk callback")};
                            hop.aborted = true;
                            break;
                        }
                    }
                }
                keel::discard(stream.close());
                return;
            }
#endif
        };

#if defined(KEEL_HTTP_HAS_KEEL_NET)
        if (m_impl && (m_impl->force_keel_net || (parsed.is_secure && !m_impl->ca_cert_pem.empty()))) {
            execute_hop_keel_net();
            return hop;
        }
#endif

#if defined(KEEL_HTTP_BACKEND_WINHTTP)
        if (!m_impl || !m_impl->session) {
            hop.err = HttpError{
                .code = ErrorCode::IoError,
                .message = make_fixed_msg("WinHTTP session not initialized")
            };
            return hop;
        }

        const WideBuffer w_host = utf8_to_wide(parsed.host.as_ref());
        ScopedWinHttpHandle h_connect(WinHttpConnect(
            m_impl->session.get(),
            w_host.c_str(),
            static_cast<INTERNET_PORT>(parsed.port),
            0
        ));
        if (!h_connect) {
            const DWORD err_code = GetLastError();
            hop.err = HttpError{
                .code = map_winhttp_error_code(err_code),
                .os_error = as<i32>(err_code),
                .message = format_winhttp_error("WinHttpConnect failed", err_code)
            };
            hop.network_error = true;
            return hop;
        }

        const WideBuffer w_path = utf8_to_wide(parsed.path_and_query.as_ref());
        const DWORD request_flags = parsed.is_secure ? WINHTTP_FLAG_SECURE : 0;
        ScopedWinHttpHandle h_request(WinHttpOpenRequest(
            h_connect.get(),
            http_method_to_wide_cstr(method),
            w_path.c_str(),
            nullptr,
            WINHTTP_NO_REFERER,
            WINHTTP_DEFAULT_ACCEPT_TYPES,
            request_flags
        ));
        if (!h_request) {
            const DWORD err_code = GetLastError();
            hop.err = HttpError{
                .code = map_winhttp_error_code(err_code),
                .os_error = as<i32>(err_code),
                .message = format_winhttp_error("WinHttpOpenRequest failed", err_code)
            };
            hop.network_error = true;
            return hop;
        }

        const u32 max_t = as<u32>(Limits<i32>::kMax);
        const i32 conn_timeout = as<i32>(keel::min<u32>(keel::max<u32>(500u, request.connect_timeout_ms), max_t));
        const i32 io_timeout = as<i32>(keel::min<u32>(keel::max<u32>(500u, request.read_timeout_ms), max_t));
        WinHttpSetTimeouts(h_request.get(), conn_timeout, conn_timeout, io_timeout, io_timeout);

        DWORD redirect_policy = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
        WinHttpSetOption(h_request.get(), WINHTTP_OPTION_REDIRECT_POLICY, &redirect_policy, sizeof(redirect_policy));
        DWORD disable_cookies = WINHTTP_DISABLE_COOKIES;
        WinHttpSetOption(h_request.get(), WINHTTP_OPTION_DISABLE_FEATURE, &disable_cookies, sizeof(disable_cookies));

        if (parsed.is_secure && !request.verify_tls_peer) {
            DWORD sec_flags = SECURITY_FLAG_IGNORE_UNKNOWN_CA |
                              SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE |
                              SECURITY_FLAG_IGNORE_CERT_CN_INVALID |
                              SECURITY_FLAG_IGNORE_CERT_DATE_INVALID;
            WinHttpSetOption(h_request.get(), WINHTTP_OPTION_SECURITY_FLAGS, &sec_flags, sizeof(sec_flags));
        }

        WideBuffer extra_headers;
        bool caller_has_ua = false;
        for (usize i = 0; i < headers.size(); ++i) {
            if (equals_ignore_case(headers[i].name.as_ref(), "User-Agent")) {
                caller_has_ua = true;
                break;
            }
        }
        if (!caller_has_ua) {
            const StringRef effective_ua = request.user_agent.empty()
                ? m_impl->default_user_agent.as_ref()
                : request.user_agent;
            if (!effective_ua.empty() && is_safe_header_token(effective_ua)) {
                extra_headers.append_literal(L"User-Agent: ");
                extra_headers.append_utf8(effective_ua);
                extra_headers.append_literal(L"\r\n");
            }
        }
        for (usize i = 0; i < headers.size(); ++i) {
            const auto& hdr = headers[i];
            if (!hdr.name.empty() && is_safe_header_token(hdr.name.as_ref()) && is_safe_header_token(hdr.value.as_ref())) {
                extra_headers.append_utf8(hdr.name.as_ref());
                extra_headers.append_literal(L": ");
                extra_headers.append_utf8(hdr.value.as_ref());
                extra_headers.append_literal(L"\r\n");
            }
        }

        LPVOID body_ptr = body.empty() ? WINHTTP_NO_REQUEST_DATA : const_cast<u8*>(body.data());
        const DWORD body_len = static_cast<DWORD>(body.size());

        if (!WinHttpSendRequest(
                h_request.get(),
                extra_headers.empty() ? WINHTTP_NO_ADDITIONAL_HEADERS : extra_headers.c_str(),
                extra_headers.empty() ? 0 : static_cast<DWORD>(extra_headers.length()),
                body_ptr,
                body_len,
                body_len,
                0)) {
            const DWORD err_code = GetLastError();
            hop.err = HttpError{
                .code = map_winhttp_error_code(err_code),
                .os_error = as<i32>(err_code),
                .message = format_winhttp_error("WinHttpSendRequest failed", err_code)
            };
            hop.network_error = true;
            return hop;
        }

        if (!WinHttpReceiveResponse(h_request.get(), nullptr)) {
            const DWORD err_code = GetLastError();
            hop.err = HttpError{
                .code = map_winhttp_error_code(err_code),
                .os_error = as<i32>(err_code),
                .message = format_winhttp_error("WinHttpReceiveResponse failed", err_code)
            };
            hop.network_error = true;
            return hop;
        }

        DWORD status_code = 0;
        DWORD status_size = sizeof(status_code);
        if (WinHttpQueryHeaders(
                h_request.get(),
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                WINHTTP_HEADER_NAME_BY_INDEX,
                &status_code,
                &status_size,
                WINHTTP_NO_HEADER_INDEX)) {
            response.status_code = as<i32>(status_code);
        }

        parse_winhttp_raw_headers(h_request.get(), response.headers, response.content_type, resp_alloc);

        if (method != HttpMethod::Head && !will_skip_body(response.status_code, response.headers)) {
            u8 stack_buf[16384];
            for (;;) {
                if (is_cancelled(request.cancel)) {
                    response.body.clear();
                    hop.err = HttpError{
                        .code = ErrorCode::Cancelled,
                        .message = make_fixed_msg("Request cancelled")
                    };
                    hop.aborted = true;
                    break;
                }
                DWORD dw_size = 0;
                if (!WinHttpQueryDataAvailable(h_request.get(), &dw_size)) {
                    const DWORD err_code = GetLastError();
                    response.body.clear();
                    hop.err = HttpError{
                        .code = map_winhttp_error_code(err_code),
                        .os_error = as<i32>(err_code),
                        .message = format_winhttp_error("WinHttpQueryDataAvailable failed", err_code)
                    };
                    hop.network_error = true;
                    break;
                }
                if (dw_size == 0) break;

                DWORD remaining = dw_size;
                bool stop = false;
                while (remaining > 0) {
                    if (is_cancelled(request.cancel)) {
                        response.body.clear();
                        hop.err = HttpError{
                            .code = ErrorCode::Cancelled,
                            .message = make_fixed_msg("Request cancelled")
                        };
                        hop.aborted = true;
                        stop = true;
                        break;
                    }
                    const DWORD to_read = remaining < sizeof(stack_buf) ? remaining : static_cast<DWORD>(sizeof(stack_buf));
                    DWORD dw_downloaded = 0;
                    if (!WinHttpReadData(h_request.get(), stack_buf, to_read, &dw_downloaded)) {
                        const DWORD err_code = GetLastError();
                        response.body.clear();
                        hop.err = HttpError{
                            .code = map_winhttp_error_code(err_code),
                            .os_error = as<i32>(err_code),
                            .message = format_winhttp_error("WinHttpReadData failed", err_code)
                        };
                        hop.network_error = true;
                        stop = true;
                        break;
                    }
                    if (dw_downloaded == 0) {
                        stop = true;
                        break;
                    }
                    if (dw_downloaded > request.max_response_bytes ||
                        response.bytes_received > request.max_response_bytes - as<usize>(dw_downloaded)) {
                        response.body.clear();
                        hop.err = HttpError{
                            .code = ErrorCode::Overflow,
                            .message = make_fixed_msg("Response exceeded max_response_bytes limit")
                        };
                        hop.overflow = true;
                        stop = true;
                        break;
                    }
                    response.bytes_received += as<usize>(dw_downloaded);
                    if (allow_stream_body) {
                        if (!on_chunk(ByteRef(stack_buf, as<usize>(dw_downloaded)))) {
                            hop.err = HttpError{
                                .code = ErrorCode::Cancelled,
                                .message = make_fixed_msg("Aborted by response chunk callback")
                            };
                            hop.aborted = true;
                            stop = true;
                            break;
                        }
                    } else {
                        response.body.append(ByteRef(stack_buf, as<usize>(dw_downloaded)));
                    }
                    remaining -= dw_downloaded;
                }
                if (stop) break;
            }
        }

#elif defined(__EMSCRIPTEN__)
        keel::unused(parsed, will_skip_body);
        emscripten_fetch_attr_t attr;
        emscripten_fetch_attr_init(&attr);
        const StringRef m_str = http_method_to_cstr(method);
        const usize m_len = keel::min<usize>(m_str.size(), sizeof(attr.requestMethod) - 1u);
        mem_copy(attr.requestMethod, m_str.data(), m_len);
        attr.requestMethod[m_len] = '\0';
        attr.attributes = EMSCRIPTEN_FETCH_LOAD_TO_MEMORY | EMSCRIPTEN_FETCH_SYNCHRONOUS | EMSCRIPTEN_FETCH_REPLACE;
        attr.timeoutMSecs = keel::max<u32>(request.connect_timeout_ms, request.read_timeout_ms);

        SmallArray<const char*, 18> header_kvs;
        for (usize i = 0; i < headers.size(); ++i) {
            const auto& h = headers[i];
            if (!h.name.empty() && is_safe_header_token(h.name.as_ref()) && is_safe_header_token(h.value.as_ref())) {
                header_kvs.push_back(h.name.c_str());
                header_kvs.push_back(h.value.c_str());
            }
        }
        header_kvs.push_back(nullptr);
        if (header_kvs.size() > 1) {
            attr.requestHeaders = header_kvs.data();
        }

        if (!body.empty()) {
            attr.requestData = reinterpret_cast<const char*>(body.data());
            attr.requestDataSize = body.size();
        }

        const String url_copy = String::from(url_str, resp_alloc);
        emscripten_fetch_t* fetch = emscripten_fetch(&attr, url_copy.c_str());
        if (!fetch) {
            hop.err = HttpError{
                .code = ErrorCode::IoError,
                .message = make_fixed_msg("emscripten_fetch failed to initialize")
            };
            hop.network_error = true;
            return hop;
        }

        response.status_code = as<i32>(fetch->status);
        if (response.status_code == 0) {
            emscripten_fetch_close(fetch);
            hop.err = HttpError{
                .code = ErrorCode::IoError,
                .message = make_fixed_msg("emscripten_fetch network failure")
            };
            hop.network_error = true;
            return hop;
        }
        if (fetch->data && fetch->numBytes > 0) {
            const usize nbytes = as<usize>(fetch->numBytes);
            if (nbytes <= request.max_response_bytes) {
                response.bytes_received = nbytes;
                const auto* bytes = reinterpret_cast<const u8*>(fetch->data);
                if (allow_stream_body) {
                    if (!on_chunk(ByteRef(bytes, nbytes))) {
                        hop.err = HttpError{
                            .code = ErrorCode::Cancelled,
                            .message = make_fixed_msg("Aborted by response chunk callback")
                        };
                        hop.aborted = true;
                    }
                } else {
                    response.body.append(ByteRef(bytes, nbytes));
                }
            } else {
                hop.err = HttpError{
                    .code = ErrorCode::Overflow,
                    .message = make_fixed_msg("Response exceeded max_response_bytes limit")
                };
                hop.overflow = true;
            }
        }
        emscripten_fetch_close(fetch);

#elif defined(KEEL_HTTP_BACKEND_CURL)
        keel::unused(parsed);
        if (!m_impl) {
            hop.err = HttpError{
                .code = ErrorCode::IoError,
                .message = make_fixed_msg("HttpClient not initialized")
            };
            return hop;
        }

        CURL* curl = m_impl->acquire_handle();
        if (!curl) {
            hop.err = HttpError{
                .code = ErrorCode::IoError,
                .message = make_fixed_msg("curl_easy_init failed")
            };
            hop.network_error = true;
            return hop;
        }

        struct WriteContext {
            HttpResponse* resp = nullptr;
            FunctionRef<bool(ByteRef)>* cb = nullptr;
            const Atomic<bool>* cancel = nullptr;
            Allocator* alloc = nullptr;
            usize max_bytes = 0;
            bool allow_stream = false;
            bool skip_body = false;
            bool decided_skip = false;
            bool overflow = false;
            bool aborted = false;
            bool cancelled = false;
            CURL* curl_handle = nullptr;
            bool follow_redirects = false;
            u32 redirects_done = 0;
            u32 max_redirects = 0;
            u32 retries_done = 0;
            HttpRetryPolicy retry{};
            HttpMethod method = HttpMethod::Get;
        } write_ctx{};
        write_ctx.resp = &response;
        write_ctx.cb = &on_chunk;
        write_ctx.cancel = request.cancel;
        write_ctx.alloc = resp_alloc;
        write_ctx.max_bytes = request.max_response_bytes;
        write_ctx.allow_stream = allow_stream_body;
        write_ctx.curl_handle = curl;
        write_ctx.follow_redirects = request.follow_redirects && suppress_body_on_redirect_or_retry;
        write_ctx.redirects_done = redirects_done;
        write_ctx.max_redirects = request.max_redirects;
        write_ctx.retries_done = retries_done;
        write_ctx.retry = request.retry;
        write_ctx.method = method;

        auto write_cb = +[](char* ptr, usize size, usize nmemb, void* userdata) -> usize {
            auto* ctx = static_cast<WriteContext*>(userdata);
            const usize total = size * nmemb;
            if (!ctx || !ctx->resp) return 0;
            if (is_cancelled(ctx->cancel)) {
                ctx->cancelled = true;
                return 0;
            }
            if (!ctx->decided_skip) {
                ctx->decided_skip = true;
                long code = 0; // keel-lint: ignore
                curl_easy_getinfo(ctx->curl_handle, CURLINFO_RESPONSE_CODE, &code);
                const i32 status = as<i32>(code);
                if (ctx->follow_redirects && is_redirect_status(status) && ctx->redirects_done < ctx->max_redirects) {
                    if (!ctx->resp->get_header("Location").empty()) {
                        ctx->skip_body = true;
                    }
                }
                if (!ctx->skip_body && ctx->retries_done < ctx->retry.max_retries &&
                    (ctx->retry.retry_non_idempotent || is_idempotent_method(ctx->method))) {
                    if ((status == 429 && ctx->retry.retry_on_429) ||
                        ((status == 500 || status == 502 || status == 503 || status == 504) && ctx->retry.retry_on_5xx)) {
                        ctx->skip_body = true;
                    }
                }
            }
            if (ctx->skip_body) return total;
            if (total > ctx->max_bytes || ctx->resp->bytes_received > ctx->max_bytes - total) {
                ctx->overflow = true;
                return 0;
            }
            ctx->resp->bytes_received += total;
            const ByteRef chunk(reinterpret_cast<const u8*>(ptr), total);
            if (ctx->allow_stream) {
                if (!(*ctx->cb)(chunk)) {
                    ctx->aborted = true;
                    return 0;
                }
            } else {
                ctx->resp->body.append(chunk);
            }
            return total;
        };

        struct HeaderCtx {
            HttpResponse* resp = nullptr;
            Allocator* alloc = nullptr;
        } hdr_ctx{&response, resp_alloc};

        auto header_cb = +[](char* buffer, usize size, usize nitems, void* userdata) -> usize {
            auto* hctx = static_cast<HeaderCtx*>(userdata);
            const usize total = size * nitems;
            if (!hctx || !hctx->resp || total == 0) return total;
            HttpResponse* resp = hctx->resp;
            StringRef line(buffer, total);
            line = trim_ascii(line);
            if (line.size() >= 5 && equals_ignore_case(line.substr(0, 5), "HTTP/")) {
                resp->headers.clear();
                resp->content_type.clear();
                return total;
            }
            const usize colon = line.find(':');
            if (colon != StringRef::npos && colon > 0) {
                const StringRef name_ref = trim_ascii(line.substr(0, colon));
                const StringRef val_ref = trim_ascii(line.substr(colon + 1));
                if (equals_ignore_case(name_ref, "content-type") && resp->content_type.empty()) {
                    resp->content_type = String::from(val_ref, hctx->alloc);
                }
                HttpHeader hdr{};
                hdr.name = String::from(name_ref, hctx->alloc);
                hdr.value = String::from(val_ref, hctx->alloc);
                resp->headers.push_back(keel::move(hdr));
            }
            return total;
        };

        const String url_copy = String::from(url_str, resp_alloc);
        curl_easy_setopt(curl, CURLOPT_URL, url_copy.c_str());
        curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
        curl_easy_setopt(curl, CURLOPT_TCP_KEEPALIVE, 1L);
        const u64 conn_ms = keel::max<u64>(100ULL, as<u64>(request.connect_timeout_ms));
        const u64 total_ms = keel::min<u64>(
            as<u64>(Limits<i32>::kMax),
            keel::max<u64>(100ULL, as<u64>(request.connect_timeout_ms) + as<u64>(request.read_timeout_ms))
        );
        curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, static_cast<long>(keel::min<u64>(conn_ms, as<u64>(Limits<i32>::kMax)))); // keel-lint: ignore
        curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, static_cast<long>(total_ms)); // keel-lint: ignore
        curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, request.verify_tls_peer ? 1L : 0L);
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, request.verify_tls_peer ? 2L : 0L);
        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_cb);
        curl_easy_setopt(curl, CURLOPT_WRITEDATA, &write_ctx);
        curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, header_cb);
        curl_easy_setopt(curl, CURLOPT_HEADERDATA, &hdr_ctx);

        const StringRef effective_ua = request.user_agent.empty()
            ? m_impl->default_user_agent.as_ref()
            : request.user_agent;
        String ua_str(resp_alloc);
        if (!effective_ua.empty() && is_safe_header_token(effective_ua)) {
            ua_str = String::from(effective_ua, resp_alloc);
            curl_easy_setopt(curl, CURLOPT_USERAGENT, ua_str.c_str());
        }

        if (method == HttpMethod::Head) {
            curl_easy_setopt(curl, CURLOPT_NOBODY, 1L);
        } else if (method == HttpMethod::Post) {
            curl_easy_setopt(curl, CURLOPT_POST, 1L);
            curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body.empty() ? "" : reinterpret_cast<const char*>(body.data()));
            curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, static_cast<long>(body.size())); // keel-lint: ignore
        } else if (method != HttpMethod::Get) {
            curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, http_method_to_cstr(method));
            if (!body.empty()) {
                curl_easy_setopt(curl, CURLOPT_POSTFIELDS, reinterpret_cast<const char*>(body.data()));
                curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, static_cast<long>(body.size())); // keel-lint: ignore
            }
        }

        struct curl_slist* header_list = nullptr;
        for (usize i = 0; i < headers.size(); ++i) {
            const auto& h = headers[i];
            if (!h.name.empty() && is_safe_header_token(h.name.as_ref()) && is_safe_header_token(h.value.as_ref())) {
                String combined = String::with_capacity(h.name.size() + 2u + h.value.size(), resp_alloc);
                combined.append(h.name.as_ref());
                combined.append(": ");
                combined.append(h.value.as_ref());
                header_list = curl_slist_append(header_list, combined.c_str());
            }
        }
        if (header_list) {
            curl_easy_setopt(curl, CURLOPT_HTTPHEADER, header_list);
        }

        const CURLcode res = curl_easy_perform(curl);
        if (res == CURLE_OK) {
            long http_code = 0; // keel-lint: ignore
            curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);
            response.status_code = as<i32>(http_code);
        } else if (write_ctx.overflow) {
            response.body.clear();
            hop.err = HttpError{
                .code = ErrorCode::Overflow,
                .os_error = as<i32>(res),
                .message = make_fixed_msg("Response exceeded max_response_bytes limit")
            };
            hop.overflow = true;
        } else if (write_ctx.cancelled) {
            hop.err = HttpError{
                .code = ErrorCode::Cancelled,
                .os_error = as<i32>(res),
                .message = make_fixed_msg("Request cancelled")
            };
            hop.aborted = true;
        } else if (write_ctx.aborted) {
            hop.err = HttpError{
                .code = ErrorCode::Cancelled,
                .os_error = as<i32>(res),
                .message = make_fixed_msg("Aborted by response chunk callback")
            };
            hop.aborted = true;
        } else {
            hop.err = HttpError{
                .code = (res == CURLE_OPERATION_TIMEDOUT) ? ErrorCode::TimedOut : ErrorCode::IoError,
                .os_error = as<i32>(res),
                .message = make_fixed_msg(curl_easy_strerror(res))
            };
            hop.network_error = true;
        }

        if (header_list) {
            curl_slist_free_all(header_list);
        }
        m_impl->release_handle(curl);
        keel::unused(will_skip_body);
#elif defined(KEEL_HTTP_HAS_KEEL_NET)
        execute_hop_keel_net();
#else
        keel::unused(parsed, method, headers, body, on_chunk, allow_stream_body, will_skip_body);
        hop.err = HttpError{
            .code = ErrorCode::NotSupported,
            .message = make_fixed_msg("No HTTP backend compiled for this platform")
        };
#endif
        return hop;
    };

    HttpResponse final_response(resp_alloc);
    u32 attempts = 0;

    for (u32 retry_idx = 0; ; ++retry_idx) {
        if (is_cancelled(request.cancel)) {
            return HttpError{
                .code = ErrorCode::Cancelled,
                .attempts = attempts,
                .redirect_count = 0,
                .message = make_fixed_msg("Request cancelled")
            };
        }
        ++attempts;

        String cur_url = String::from(request.url, salloc);
        ParsedUrl cur_parsed = parse_url(cur_url.as_ref(), salloc).value();
        HttpMethod cur_method = request.method;
        SmallArray<HttpHeader, 8> cur_headers(salloc);
        for (usize i = 0; i < request.headers.size(); ++i) {
            cur_headers.push_back(HttpHeader(
                String::from(request.headers[i].name, salloc),
                String::from(request.headers[i].value, salloc)
            ));
        }
        ByteRef cur_body = request.body;

        u32 redirects = 0;
        HopResult hop{};

        for (;;) {
            SmallArray<HttpHeader, 8> hop_headers(salloc);
            bool has_cookie_hdr = false;
            for (usize i = 0; i < cur_headers.size(); ++i) {
                if (equals_ignore_case(cur_headers[i].name.as_ref(), "Cookie")) {
                    has_cookie_hdr = true;
                }
                hop_headers.push_back(HttpHeader(
                    cur_headers[i].name.clone(salloc),
                    cur_headers[i].value.clone(salloc)
                ));
            }
            if (active_jar && !has_cookie_hdr) {
                String cookie_val = active_jar->cookie_header_for(cur_url.as_ref(), salloc);
                if (!cookie_val.empty()) {
                    hop_headers.push_back(HttpHeader(
                        String::from("Cookie", salloc),
                        keel::move(cookie_val)
                    ));
                }
            }

            hop = run_single_hop(
                cur_parsed,
                cur_url.as_ref(),
                cur_method,
                hop_headers,
                cur_body,
                streaming,
                true,
                retry_idx,
                redirects
            );

            if (active_jar && !hop.response.headers.empty()) {
                active_jar->store_from_headers(cur_url.as_ref(), ArrayRef<HttpHeader>(hop.response.headers));
            }

            if (request.follow_redirects && hop.err.is_ok() &&
                is_redirect_status(hop.response.status_code)) {
                const StringRef location = trim_ascii(hop.response.get_header("Location"));
                if (!location.empty()) {
                    if (redirects >= request.max_redirects) {
                        hop.err = HttpError{
                            .code = ErrorCode::Overflow,
                            .message = make_fixed_msg("Too many redirects")
                        };
                        break;
                    }
                    auto next_url_r = resolve_url(cur_url.as_ref(), location, salloc);
                    if (!next_url_r.is_ok()) {
                        hop.err = HttpError{
                            .code = ErrorCode::InvalidArgument,
                            .message = make_fixed_msg("Invalid redirect Location URL")
                        };
                        break;
                    }
                    auto next_parsed_r = parse_url(next_url_r.value().as_ref(), salloc);
                    if (!next_parsed_r.is_ok() || next_parsed_r.value().is_websocket) {
                        hop.err = HttpError{
                            .code = ErrorCode::InvalidArgument,
                            .message = make_fixed_msg("Invalid redirect Location URL")
                        };
                        break;
                    }

                    if (!same_origin(cur_parsed, next_parsed_r.value())) {
                        SmallArray<HttpHeader, 8> filtered(salloc);
                        for (usize i = 0; i < cur_headers.size(); ++i) {
                            const StringRef n = cur_headers[i].name.as_ref();
                            if (equals_ignore_case(n, "Authorization") ||
                                equals_ignore_case(n, "Proxy-Authorization") ||
                                equals_ignore_case(n, "Cookie")) {
                                continue;
                            }
                            filtered.push_back(keel::move(cur_headers[i]));
                        }
                        cur_headers = keel::move(filtered);
                    }

                    const i32 st = hop.response.status_code;
                    const bool downgrade_to_get =
                        (st == 303 && cur_method != HttpMethod::Get && cur_method != HttpMethod::Head) ||
                        ((st == 301 || st == 302) && cur_method == HttpMethod::Post);
                    if (downgrade_to_get) {
                        cur_method = HttpMethod::Get;
                        cur_body = ByteRef{};
                        SmallArray<HttpHeader, 8> filtered(salloc);
                        for (usize i = 0; i < cur_headers.size(); ++i) {
                            const StringRef n = cur_headers[i].name.as_ref();
                            if (equals_ignore_case(n, "Content-Type") ||
                                equals_ignore_case(n, "Content-Length")) {
                                continue;
                            }
                            filtered.push_back(keel::move(cur_headers[i]));
                        }
                        cur_headers = keel::move(filtered);
                    }

                    cur_url = keel::move(next_url_r.value());
                    cur_parsed = keel::move(next_parsed_r.value());
                    ++redirects;
                    continue;
                }
            }
            break;
        }

        hop.response.redirect_count = redirects;
        hop.response.attempts = attempts;
        hop.err.redirect_count = redirects;
        hop.err.attempts = attempts;

        if (should_retry_hop(request.retry, request.method, hop, retry_idx)) {
            const u32 delay_ms = compute_retry_delay_ms(request.retry, hop.response, retry_idx);
            if (!sleep_with_cancel(delay_ms, request.cancel)) {
                return HttpError{
                    .code = ErrorCode::Cancelled,
                    .attempts = attempts,
                    .redirect_count = redirects,
                    .message = make_fixed_msg("Request cancelled")
                };
            }
            continue;
        }

        if (hop.err.is_err()) {
            return hop.err;
        }

        final_response = keel::move(hop.response);
        break;
    }

    const u64 t1_ns = monotonic_ns();
    final_response.elapsed_ms = as<f64>(t1_ns - t0_ns) * 1e-6;
    return final_response;
}

// ============================================================================
// 4. WebSocketClient Implementation
// ============================================================================

struct WebSocketClient::Impl {
    Allocator* alloc = nullptr;
    mutable Mutex mutex{};
    WebSocketState state = WebSocketState::Disconnected;
    FixedString<192> last_error{};
    usize max_message_bytes = 16u * 1024u * 1024u;
    u32 read_timeout_ms = 5000;
    Atomic<bool>* cancel = nullptr;

    explicit Impl(Allocator* a) : alloc(a)
#if defined(__EMSCRIPTEN__)
        , incoming_queue(a)
#endif
#if defined(KEEL_HTTP_HAS_KEEL_NET)
        , kn_reader(4096u, a)
#endif
    {}

#if defined(KEEL_HTTP_HAS_KEEL_NET)
    bool using_keel_net = false;
    net::NetStream kn_stream{};
    net::LineReader kn_reader;

    void cleanup_keel_net() noexcept {
        keel::discard(kn_stream.close());
        kn_reader.clear();
        using_keel_net = false;
    }

    [[nodiscard]] Error kn_connect(const ParsedUrl& parsed, const WebSocketConnectOptions& options) {
        net::TcpOptions tcp_opts{};
        tcp_opts.connect_timeout_ms = as<u64>(keel::max<u32>(100u, options.connect_timeout_ms));
        tcp_opts.io_timeout_ms = as<u64>(keel::max<u32>(100u, options.read_timeout_ms));
        tcp_opts.cancel_flag = options.cancel;
        auto tcp_res = net::TcpStream::connect_host(parsed.host.as_ref(), parsed.port, tcp_opts);
        if (tcp_res.is_err()) {
            LockGuard<Mutex> lk(mutex);
            state = WebSocketState::Error;
            last_error = make_fixed_msg("WebSocket TCP connect failed");
            return tcp_res.error();
        }
        net::NetStream stream(keel::move(tcp_res.value()));
        if (parsed.is_secure) {
            StringRef alpn[] = {"http/1.1"};
            net::TlsClientConfig tcfg{};
            tcfg.verify_mode = options.verify_tls_peer ? net::TlsVerifyMode::Peer : net::TlsVerifyMode::None;
            tcfg.min_version = net::TlsVersion::Tls1_2;
            tcfg.alpn_protocols = ArrayRef<StringRef>(alpn, 1u);
            if (!options.ca_cert_pem.empty()) {
                tcfg.ca_cert_pem = options.ca_cert_pem.as_ref();
            }
            const Error uerr = stream.upgrade_client(parsed.host.as_ref(), tcfg, nullptr, alloc);
            if (uerr.is_err()) {
                LockGuard<Mutex> lk(mutex);
                state = WebSocketState::Error;
                last_error = make_fixed_msg("WebSocket TLS handshake failed");
                return uerr;
            }
        }

        u8 nonce[16]{};
        if (os_random_bytes(MutArrayRef<u8>(nonce, 16u)).is_err()) {
            return Error{ErrorCode::IoError, 0};
        }
        const String ws_key = base64_encode(ByteRef(nonce, 16u), alloc);
        const String expected_accept = ws_compute_accept(ws_key.as_ref(), alloc);

        String req(alloc);
        req.append("GET ");
        req.append(parsed.path_and_query.empty() ? StringRef("/") : parsed.path_and_query.as_ref());
        req.append(" HTTP/1.1\r\nHost: ");
        const bool v6 = is_ipv6_literal(parsed.host.as_ref());
        if (v6) req.push_back('[');
        req.append(parsed.host.as_ref());
        if (v6) req.push_back(']');
        if (parsed.port != (parsed.is_secure ? 443u : 80u)) {
            format_into(req, ":{}", as<u32>(parsed.port));
        }
        req.append("\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ");
        req.append(ws_key.as_ref());
        req.append("\r\nSec-WebSocket-Version: 13\r\n");
        if (!options.user_agent.empty() && is_safe_header_token(options.user_agent.as_ref())) {
            req.append("User-Agent: ");
            req.append(options.user_agent.as_ref());
            req.append("\r\n");
        }
        for (usize i = 0u; i < options.headers.size(); ++i) {
            const auto& h = options.headers[i];
            if (!h.name.empty() && is_safe_header_token(h.name.as_ref()) && is_safe_header_token(h.value.as_ref())) {
                req.append(h.name.as_ref());
                req.append(": ");
                req.append(h.value.as_ref());
                req.append("\r\n");
            }
        }
        req.append("\r\n");
        if (const Error werr = stream.write_all(ByteRef(reinterpret_cast<const u8*>(req.data()), req.size())); werr.is_err()) {
            LockGuard<Mutex> lk(mutex);
            state = WebSocketState::Error;
            last_error = make_fixed_msg("WebSocket upgrade write failed");
            return werr;
        }

        net::LineReader lr(4096u, alloc);
        String line(alloc);
        auto sres = lr.read_line(stream, line, 4096u);
        if (sres.is_err() || !sres.value() || !line.as_ref().contains(" 101")) {
            LockGuard<Mutex> lk(mutex);
            state = WebSocketState::Error;
            last_error = make_fixed_msg("WebSocket upgrade rejected by server");
            return sres.is_err() ? sres.error() : Error{ErrorCode::VerificationFailed, 0};
        }
        bool accept_ok = false;
        for (;;) {
            auto hres = lr.read_line(stream, line, 8192u);
            if (hres.is_err() || !hres.value()) {
                LockGuard<Mutex> lk(mutex);
                state = WebSocketState::Error;
                last_error = make_fixed_msg("WebSocket upgrade header read failed");
                return hres.is_err() ? hres.error() : Error{ErrorCode::EndOfFile, 0};
            }
            if (line.empty()) break;
            const usize colon = line.as_ref().find(':');
            if (colon != StringRef::npos) {
                const StringRef hn = trim_ascii(line.as_ref().substr(0u, colon));
                const StringRef hv = trim_ascii(line.as_ref().substr(colon + 1u));
                if (equals_ignore_case(hn, "Sec-WebSocket-Accept") && hv == expected_accept.as_ref()) {
                    accept_ok = true;
                }
            }
        }
        if (!accept_ok) {
            LockGuard<Mutex> lk(mutex);
            state = WebSocketState::Error;
            last_error = make_fixed_msg("Invalid Sec-WebSocket-Accept header");
            return Error{ErrorCode::VerificationFailed, 0};
        }
        {
            LockGuard<Mutex> lk(mutex);
            kn_stream = keel::move(stream);
            kn_reader = keel::move(lr);
            using_keel_net = true;
            state = WebSocketState::Connected;
        }
        return Error::ok();
    }

    [[nodiscard]] Error kn_send(u8 opcode, ByteRef payload) {
        LockGuard<Mutex> lk(mutex);
        if (state != WebSocketState::Connected || !kn_stream.is_open()) {
            return Error{ErrorCode::IoError};
        }
        if (is_cancelled(cancel)) return Error{ErrorCode::Cancelled};
        return net_send_ws_frame(kn_stream, opcode, payload) ? Error::ok() : Error{ErrorCode::IoError};
    }

    [[nodiscard]] Error kn_receive_into(u32 timeout_ms, WebSocketMessage& out_message) {
        LockGuard<Mutex> lk(mutex);
        if (state != WebSocketState::Connected || !kn_stream.is_open()) {
            return Error{ErrorCode::IoError};
        }
        if (is_cancelled(cancel)) return Error{ErrorCode::Cancelled};
        kn_stream.set_io_timeout_ms(as<u64>(timeout_ms > 0u ? timeout_ms : read_timeout_ms));
        bool have_data_opcode = false;
        WebSocketFrameType data_type = WebSocketFrameType::Binary;
        for (;;) {
            u8 fh[2]{};
            if (const Error err = kn_reader.read_exact(kn_stream, MutByteRef(fh, 2u)); err.is_err()) {
                return err;
            }
            const bool fin = (fh[0] & 0x80u) != 0u;
            const u8 opcode = as<u8>(fh[0] & 0x0Fu);
            const bool masked = (fh[1] & 0x80u) != 0u;
            u64 plen = as<u64>(fh[1] & 0x7Fu);
            if (plen == 126u) {
                u8 ext[2]{};
                KEEL_TRY(kn_reader.read_exact(kn_stream, MutByteRef(ext, 2u)));
                plen = (as<u64>(ext[0]) << 8u) | as<u64>(ext[1]);
            } else if (plen == 127u) {
                u8 ext[8]{};
                KEEL_TRY(kn_reader.read_exact(kn_stream, MutByteRef(ext, 8u)));
                plen = 0u;
                for (usize i = 0u; i < 8u; ++i) plen = (plen << 8u) | as<u64>(ext[i]);
            }
            u8 mask[4]{};
            if (masked) KEEL_TRY(kn_reader.read_exact(kn_stream, MutByteRef(mask, 4u)));
            if (plen > as<u64>(max_message_bytes) ||
                out_message.data.size() + as<usize>(plen) > max_message_bytes) {
                state = WebSocketState::Error;
                last_error = make_fixed_msg("WebSocket message exceeded max_message_bytes");
                return Error{ErrorCode::Overflow};
            }
            const usize old_sz = out_message.data.size();
            const usize add_sz = as<usize>(plen);
            if (opcode == 0x08u || opcode == 0x09u || opcode == 0x0Au) {
                Array<u8> ctrl(alloc);
                ctrl.resize(add_sz);
                if (add_sz > 0u) KEEL_TRY(kn_reader.read_exact(kn_stream, ctrl.as_mut_ref()));
                if (masked) for (usize i = 0u; i < add_sz; ++i) ctrl[i] ^= mask[i & 3u];
                if (opcode == 0x09u) {
                    keel::discard(net_send_ws_frame(kn_stream, 0x0Au, ctrl.as_ref()));
                    continue;
                }
                if (opcode == 0x0Au) continue;
                out_message.type = WebSocketFrameType::Close;
                if (add_sz >= 2u) {
                    out_message.close_status = as<u16>((as<u16>(ctrl[0]) << 8u) | as<u16>(ctrl[1]));
                    if (add_sz > 2u) out_message.data.append(ctrl.as_ref().slice(2u));
                }
                state = WebSocketState::Disconnected;
                return Error::ok();
            }
            if (opcode == 0x01u || opcode == 0x02u) {
                data_type = (opcode == 0x01u) ? WebSocketFrameType::Text : WebSocketFrameType::Binary;
                have_data_opcode = true;
            }
            if (add_sz > 0u) {
                out_message.data.resize(old_sz + add_sz);
                KEEL_TRY(kn_reader.read_exact(kn_stream, MutByteRef(out_message.data.data() + old_sz, add_sz)));
                if (masked) for (usize i = 0u; i < add_sz; ++i) out_message.data[old_sz + i] ^= mask[i & 3u];
            }
            if (fin && have_data_opcode) {
                out_message.type = data_type;
                return Error::ok();
            }
        }
    }

    void kn_close(u16 status_code, StringRef reason) noexcept {
        LockGuard<Mutex> lk(mutex);
        if (kn_stream.is_open() && state == WebSocketState::Connected) {
            const usize rlen = keel::min<usize>(reason.size(), 120u);
            u8 payload[122]{};
            payload[0] = as<u8>((status_code >> 8u) & 0xFFu);
            payload[1] = as<u8>(status_code & 0xFFu);
            if (rlen > 0u) mem_copy(payload + 2u, reason.data(), rlen);
            keel::discard(net_send_ws_frame(kn_stream, 0x08u, ByteRef(payload, 2u + rlen)));
        }
        cleanup_keel_net();
        state = WebSocketState::Disconnected;
    }
#endif

#if defined(KEEL_HTTP_BACKEND_WINHTTP)
    ScopedWinHttpHandle h_session{};
    ScopedWinHttpHandle h_connect{};
    ScopedWinHttpHandle h_websocket{};

    void cleanup_handles() noexcept {
        h_websocket.reset();
        h_connect.reset();
        h_session.reset();
#if defined(KEEL_HTTP_HAS_KEEL_NET)
        cleanup_keel_net();
#endif
    }
#elif defined(__EMSCRIPTEN__)
    EMSCRIPTEN_WEBSOCKET_T ws_handle = 0;
    Ring<WebSocketMessage> incoming_queue;

    void cleanup_handles() noexcept {
        if (ws_handle > 0) {
            emscripten_websocket_delete(ws_handle);
            ws_handle = 0;
        }
    }

    ~Impl() {
        cleanup_handles();
    }
#elif defined(KEEL_HTTP_BACKEND_CURL)
    CURL* curl = nullptr;

    void cleanup_handles() noexcept {
        if (curl) {
            curl_easy_cleanup(curl);
            curl = nullptr;
        }
#if defined(KEEL_HTTP_HAS_KEEL_NET)
        cleanup_keel_net();
#endif
    }

    ~Impl() {
        cleanup_handles();
    }
#elif defined(KEEL_HTTP_HAS_KEEL_NET)
    void cleanup_handles() noexcept {
        cleanup_keel_net();
    }

    ~Impl() {
        cleanup_handles();
    }
#else
    void cleanup_handles() noexcept {}
#endif
};

WebSocketClient::WebSocketClient() : WebSocketClient(nullptr) {}

WebSocketClient::WebSocketClient(Allocator* alloc) {
    Allocator* a = alloc ? alloc : default_allocator();
    m_impl = a->create<Impl>(a);
}

WebSocketClient::~WebSocketClient() noexcept {
    close();
    if (m_impl) {
        Allocator* a = m_impl->alloc;
        a->destroy(m_impl);
    }
}

WebSocketClient::WebSocketClient(WebSocketClient&& other) noexcept : m_impl(other.m_impl) {
    other.m_impl = nullptr;
}

WebSocketClient& WebSocketClient::operator=(WebSocketClient&& other) noexcept {
    if (this != &other) {
        close();
        if (m_impl) {
            Allocator* a = m_impl->alloc;
            a->destroy(m_impl);
        }
        m_impl = other.m_impl;
        other.m_impl = nullptr;
    }
    return *this;
}

WebSocketState WebSocketClient::state() const noexcept {
    if (!m_impl) return WebSocketState::Disconnected;
    LockGuard<Mutex> lk(m_impl->mutex);
    return m_impl->state;
}

FixedString<192> WebSocketClient::last_error() const noexcept {
    if (!m_impl) return FixedString<192>{};
    LockGuard<Mutex> lk(m_impl->mutex);
    return m_impl->last_error;
}

Error WebSocketClient::connect(StringRef url, const WebSocketConnectOptions& options) {
    if (!m_impl) return Error{ErrorCode::InvalidArgument};
    close();

    if (is_cancelled(options.cancel)) {
        LockGuard<Mutex> lk(m_impl->mutex);
        m_impl->state = WebSocketState::Error;
        m_impl->last_error = make_fixed_msg("WebSocket connect cancelled");
        return Error{ErrorCode::Cancelled};
    }

    const auto parsed_r = parse_url(url, m_impl->alloc);
    if (!parsed_r.is_ok() || !parsed_r.value().is_websocket) {
        LockGuard<Mutex> lk(m_impl->mutex);
        m_impl->state = WebSocketState::Error;
        m_impl->last_error = make_fixed_msg("Invalid WebSocket URL (expected ws:// or wss://)");
        return Error{ErrorCode::InvalidArgument};
    }

    {
        LockGuard<Mutex> lk(m_impl->mutex);
        m_impl->state = WebSocketState::Connecting;
        m_impl->last_error.clear();
        m_impl->max_message_bytes = options.max_message_bytes;
        m_impl->read_timeout_ms = options.read_timeout_ms;
        m_impl->cancel = options.cancel;
    }

#if defined(KEEL_HTTP_HAS_KEEL_NET)
    if (options.force_keel_net || (parsed_r.value().is_secure && !options.ca_cert_pem.empty())) {
        return m_impl->kn_connect(parsed_r.value(), options);
    }
#endif

#if defined(KEEL_HTTP_BACKEND_WINHTTP)
    const ParsedUrl& parsed = parsed_r.value();
    const WideBuffer w_ua = utf8_to_wide(options.user_agent.empty() ? StringRef("keel-http/1.0") : options.user_agent.as_ref());
    ScopedWinHttpHandle h_session(WinHttpOpen(
        w_ua.c_str(),
        WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
        WINHTTP_NO_PROXY_NAME,
        WINHTTP_NO_PROXY_BYPASS,
        0
    ));
    if (!h_session) {
        const DWORD err = ::GetLastError();
        LockGuard<Mutex> lk(m_impl->mutex);
        m_impl->state = WebSocketState::Error;
        m_impl->last_error = format_winhttp_error("WinHttpOpen failed for WebSocket", err);
        return Error{map_winhttp_error_code(err), as<i32>(err)};
    }

    const i32 conn_t = as<i32>(keel::max<u32>(500u, options.connect_timeout_ms));
    const i32 read_t = as<i32>(keel::max<u32>(500u, options.read_timeout_ms));
    WinHttpSetTimeouts(h_session.get(), conn_t, conn_t, conn_t, read_t);

    const WideBuffer w_host = utf8_to_wide(parsed.host.as_ref());
    ScopedWinHttpHandle h_connect(WinHttpConnect(
        h_session.get(),
        w_host.c_str(),
        static_cast<INTERNET_PORT>(parsed.port),
        0
    ));
    if (!h_connect) {
        const DWORD err = ::GetLastError();
        LockGuard<Mutex> lk(m_impl->mutex);
        m_impl->state = WebSocketState::Error;
        m_impl->last_error = format_winhttp_error("WinHttpConnect failed for WebSocket", err);
        return Error{map_winhttp_error_code(err), as<i32>(err)};
    }

    const WideBuffer w_path = utf8_to_wide(parsed.path_and_query.as_ref());
    ScopedWinHttpHandle h_request(WinHttpOpenRequest(
        h_connect.get(),
        L"GET",
        w_path.c_str(),
        nullptr,
        WINHTTP_NO_REFERER,
        WINHTTP_DEFAULT_ACCEPT_TYPES,
        parsed.is_secure ? WINHTTP_FLAG_SECURE : 0
    ));
    if (!h_request) {
        const DWORD err = ::GetLastError();
        LockGuard<Mutex> lk(m_impl->mutex);
        m_impl->state = WebSocketState::Error;
        m_impl->last_error = format_winhttp_error("WinHttpOpenRequest failed for WebSocket", err);
        return Error{map_winhttp_error_code(err), as<i32>(err)};
    }

    if (parsed.is_secure && !options.verify_tls_peer) {
        DWORD sec_flags = SECURITY_FLAG_IGNORE_UNKNOWN_CA |
                          SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE |
                          SECURITY_FLAG_IGNORE_CERT_CN_INVALID |
                          SECURITY_FLAG_IGNORE_CERT_DATE_INVALID;
        WinHttpSetOption(h_request.get(), WINHTTP_OPTION_SECURITY_FLAGS, &sec_flags, sizeof(sec_flags));
    }

    if (!WinHttpSetOption(h_request.get(), WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET, nullptr, 0)) {
        const DWORD err = ::GetLastError();
        LockGuard<Mutex> lk(m_impl->mutex);
        m_impl->state = WebSocketState::Error;
        m_impl->last_error = format_winhttp_error("WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET failed", err);
        return Error{map_winhttp_error_code(err), as<i32>(err)};
    }

    WideBuffer extra_headers;
    for (usize i = 0; i < options.headers.size(); ++i) {
        const auto& hdr = options.headers[i];
        if (!hdr.name.empty() && is_safe_header_token(hdr.name.as_ref()) && is_safe_header_token(hdr.value.as_ref())) {
            extra_headers.append_utf8(hdr.name.as_ref());
            extra_headers.append_literal(L": ");
            extra_headers.append_utf8(hdr.value.as_ref());
            extra_headers.append_literal(L"\r\n");
        }
    }

    if (!WinHttpSendRequest(
            h_request.get(),
            extra_headers.empty() ? WINHTTP_NO_ADDITIONAL_HEADERS : extra_headers.c_str(),
            extra_headers.empty() ? 0 : static_cast<DWORD>(extra_headers.length()),
            WINHTTP_NO_REQUEST_DATA,
            0,
            0,
            0) ||
        !WinHttpReceiveResponse(h_request.get(), nullptr)) {
        const DWORD err = ::GetLastError();
        LockGuard<Mutex> lk(m_impl->mutex);
        m_impl->state = WebSocketState::Error;
        m_impl->last_error = format_winhttp_error("WebSocket HTTP upgrade handshake failed", err);
        return Error{map_winhttp_error_code(err), as<i32>(err)};
    }

    DWORD status_code = 0;
    DWORD status_size = sizeof(status_code);
    if (WinHttpQueryHeaders(
            h_request.get(),
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            WINHTTP_HEADER_NAME_BY_INDEX,
            &status_code,
            &status_size,
            WINHTTP_NO_HEADER_INDEX) &&
        status_code != 101) {
        LockGuard<Mutex> lk(m_impl->mutex);
        m_impl->state = WebSocketState::Error;
        char buf[128];
        const StringRef r = format_buf(buf, "WebSocket upgrade rejected by server (HTTP %u)", as<u32>(status_code));
        m_impl->last_error = make_fixed_msg(r);
        return Error{ErrorCode::IoError, as<i32>(status_code)};
    }

    ScopedWinHttpHandle h_websocket(WinHttpWebSocketCompleteUpgrade(h_request.get(), 0));
    h_request.reset();

    if (!h_websocket) {
        const DWORD err = ::GetLastError();
        LockGuard<Mutex> lk(m_impl->mutex);
        m_impl->state = WebSocketState::Error;
        m_impl->last_error = format_winhttp_error("WinHttpWebSocketCompleteUpgrade failed", err);
        return Error{map_winhttp_error_code(err), as<i32>(err)};
    }

    {
        LockGuard<Mutex> lk(m_impl->mutex);
        m_impl->h_session = keel::move(h_session);
        m_impl->h_connect = keel::move(h_connect);
        m_impl->h_websocket = keel::move(h_websocket);
        m_impl->state = WebSocketState::Connected;
    }
    return Error::ok();

#elif defined(__EMSCRIPTEN__)
    if (!emscripten_websocket_is_supported()) {
        LockGuard<Mutex> lk(m_impl->mutex);
        m_impl->state = WebSocketState::Error;
        m_impl->last_error = make_fixed_msg("Emscripten WebSockets not supported in this environment");
        return Error{ErrorCode::NotSupported};
    }

    const String url_str = String::from(url, m_impl->alloc);
    EmscriptenWebSocketCreateAttributes ws_attr;
    emscripten_websocket_init_create_attributes(&ws_attr);
    ws_attr.url = url_str.c_str();
    ws_attr.createOnMainThread = EM_TRUE;

    EMSCRIPTEN_WEBSOCKET_T ws = emscripten_websocket_new(&ws_attr);
    if (ws <= 0) {
        LockGuard<Mutex> lk(m_impl->mutex);
        m_impl->state = WebSocketState::Error;
        m_impl->last_error = make_fixed_msg("emscripten_websocket_new failed");
        return Error{ErrorCode::IoError};
    }

    emscripten_websocket_set_onopen_callback(ws, m_impl, +[](int, const EmscriptenWebSocketOpenEvent*, void* user_data) -> EM_BOOL { // keel-lint: ignore
        auto* self = static_cast<Impl*>(user_data);
        LockGuard<Mutex> lk(self->mutex);
        self->state = WebSocketState::Connected;
        return EM_TRUE;
    });

    emscripten_websocket_set_onmessage_callback(ws, m_impl, +[](int, const EmscriptenWebSocketMessageEvent* ev, void* user_data) -> EM_BOOL { // keel-lint: ignore
        auto* self = static_cast<Impl*>(user_data);
        if (!ev) return EM_TRUE;
        LockGuard<Mutex> lk(self->mutex);
        if (ev->numBytes <= self->max_message_bytes) {
            WebSocketMessage msg{};
            msg.type = ev->isText ? WebSocketFrameType::Text : WebSocketFrameType::Binary;
            msg.data = Array<u8>(self->alloc);
            const usize len = (ev->isText && ev->numBytes > 0 && ev->data[ev->numBytes - 1] == 0)
                ? as<usize>(ev->numBytes - 1)
                : as<usize>(ev->numBytes);
            msg.data.append(ByteRef(ev->data, len));
            self->incoming_queue.push_back(keel::move(msg));
        }
        return EM_TRUE;
    });

    emscripten_websocket_set_onerror_callback(ws, m_impl, +[](int, const EmscriptenWebSocketErrorEvent*, void* user_data) -> EM_BOOL { // keel-lint: ignore
        auto* self = static_cast<Impl*>(user_data);
        LockGuard<Mutex> lk(self->mutex);
        self->state = WebSocketState::Error;
        self->last_error = make_fixed_msg("WebSocket error event");
        return EM_TRUE;
    });

    emscripten_websocket_set_onclose_callback(ws, m_impl, +[](int, const EmscriptenWebSocketCloseEvent* ev, void* user_data) -> EM_BOOL { // keel-lint: ignore
        auto* self = static_cast<Impl*>(user_data);
        LockGuard<Mutex> lk(self->mutex);
        self->state = WebSocketState::Disconnected;
        WebSocketMessage close_msg{};
        close_msg.type = WebSocketFrameType::Close;
        close_msg.data = Array<u8>(self->alloc);
        close_msg.close_status = ev ? ev->code : 1000;
        self->incoming_queue.push_back(keel::move(close_msg));
        return EM_TRUE;
    });

    {
        LockGuard<Mutex> lk(m_impl->mutex);
        m_impl->ws_handle = ws;
    }
    return Error::ok();

#elif defined(KEEL_HTTP_BACKEND_CURL) && (LIBCURL_VERSION_NUM >= 0x075600)
    CURL* curl = curl_easy_init();
    if (!curl) {
        LockGuard<Mutex> lk(m_impl->mutex);
        m_impl->state = WebSocketState::Error;
        m_impl->last_error = make_fixed_msg("curl_easy_init failed for WebSocket");
        return Error{ErrorCode::IoError};
    }

    const String url_str = String::from(url, m_impl->alloc);
    curl_easy_setopt(curl, CURLOPT_URL, url_str.c_str());
    curl_easy_setopt(curl, CURLOPT_CONNECT_ONLY, 2L);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, static_cast<long>(keel::max<u32>(500u, options.connect_timeout_ms))); // keel-lint: ignore
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, options.verify_tls_peer ? 1L : 0L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, options.verify_tls_peer ? 2L : 0L);
    if (!options.user_agent.empty() && is_safe_header_token(options.user_agent.as_ref())) {
        curl_easy_setopt(curl, CURLOPT_USERAGENT, options.user_agent.c_str());
    }

    struct curl_slist* header_list = nullptr;
    for (usize i = 0; i < options.headers.size(); ++i) {
        const auto& h = options.headers[i];
        if (!h.name.empty() && is_safe_header_token(h.name.as_ref()) && is_safe_header_token(h.value.as_ref())) {
            String combined = String::with_capacity(h.name.size() + 2 + h.value.size(), m_impl->alloc);
            combined.append(h.name.as_ref());
            combined.append(": ");
            combined.append(h.value.as_ref());
            header_list = curl_slist_append(header_list, combined.c_str());
        }
    }
    if (header_list) {
        curl_easy_setopt(curl, CURLOPT_HTTPHEADER, header_list);
    }

    const CURLcode res = curl_easy_perform(curl);
    if (header_list) {
        curl_slist_free_all(header_list);
    }
    if (res != CURLE_OK) {
        LockGuard<Mutex> lk(m_impl->mutex);
        m_impl->state = WebSocketState::Error;
        m_impl->last_error = make_fixed_msg(curl_easy_strerror(res));
        curl_easy_cleanup(curl);
        return Error{res == CURLE_OPERATION_TIMEDOUT ? ErrorCode::TimedOut : ErrorCode::IoError, as<i32>(res)};
    }

    {
        LockGuard<Mutex> lk(m_impl->mutex);
        m_impl->curl = curl;
        m_impl->read_timeout_ms = keel::max<u32>(500u, options.read_timeout_ms);
        m_impl->state = WebSocketState::Connected;
    }
    return Error::ok();
#elif defined(KEEL_HTTP_HAS_KEEL_NET)
    return m_impl->kn_connect(parsed_r.value(), options);
#else
    keel::unused(options);
    LockGuard<Mutex> lk(m_impl->mutex);
    m_impl->state = WebSocketState::Error;
    m_impl->last_error = make_fixed_msg("WebSocket backend not available in this build");
    return Error{ErrorCode::NotSupported};
#endif
}

Error WebSocketClient::send_text(StringRef text) {
    if (!m_impl) return Error{ErrorCode::InvalidArgument};
#if defined(KEEL_HTTP_HAS_KEEL_NET)
    {
        bool is_kn = false;
        { LockGuard<Mutex> lk(m_impl->mutex); is_kn = m_impl->using_keel_net; }
        if (is_kn) {
            return m_impl->kn_send(0x01u, ByteRef(reinterpret_cast<const u8*>(text.data()), text.size()));
        }
    }
#endif
#if defined(KEEL_HTTP_BACKEND_WINHTTP)
    HINTERNET h_ws = nullptr;
    {
        LockGuard<Mutex> lk(m_impl->mutex);
        if (m_impl->state != WebSocketState::Connected || !m_impl->h_websocket) return Error{ErrorCode::IoError};
        if (is_cancelled(m_impl->cancel)) return Error{ErrorCode::Cancelled};
        h_ws = m_impl->h_websocket.get();
    }
    const DWORD err = WinHttpWebSocketSend(
        h_ws,
        WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE,
        const_cast<char*>(text.data()),
        static_cast<DWORD>(text.size())
    );
    return (err == NO_ERROR) ? Error::ok() : Error{map_winhttp_error_code(err), as<i32>(err)};
#elif defined(__EMSCRIPTEN__)
    LockGuard<Mutex> lk(m_impl->mutex);
    if (m_impl->state != WebSocketState::Connected || m_impl->ws_handle <= 0) return Error{ErrorCode::IoError};
    const String copy = String::from(text, m_impl->alloc);
    return emscripten_websocket_send_utf8_text(m_impl->ws_handle, copy.c_str()) == EMSCRIPTEN_RESULT_SUCCESS
        ? Error::ok()
        : Error{ErrorCode::IoError};
#elif defined(KEEL_HTTP_BACKEND_CURL) && (LIBCURL_VERSION_NUM >= 0x075600)
    LockGuard<Mutex> lk(m_impl->mutex);
    if (m_impl->state != WebSocketState::Connected || !m_impl->curl) return Error{ErrorCode::IoError};
    usize sent = 0;
    const CURLcode res = curl_ws_send(m_impl->curl, text.data(), text.size(), &sent, 0, CURLWS_TEXT);
    return (res == CURLE_OK) ? Error::ok() : Error{ErrorCode::IoError, as<i32>(res)};
#elif defined(KEEL_HTTP_HAS_KEEL_NET)
    return m_impl->kn_send(0x01u, ByteRef(reinterpret_cast<const u8*>(text.data()), text.size()));
#else
    keel::unused(text);
    return Error{ErrorCode::NotSupported};
#endif
}

Error WebSocketClient::send_binary(ByteRef payload) {
    if (!m_impl) return Error{ErrorCode::InvalidArgument};
#if defined(KEEL_HTTP_HAS_KEEL_NET)
    {
        bool is_kn = false;
        { LockGuard<Mutex> lk(m_impl->mutex); is_kn = m_impl->using_keel_net; }
        if (is_kn) {
            return m_impl->kn_send(0x02u, payload);
        }
    }
#endif
#if defined(KEEL_HTTP_BACKEND_WINHTTP)
    HINTERNET h_ws = nullptr;
    {
        LockGuard<Mutex> lk(m_impl->mutex);
        if (m_impl->state != WebSocketState::Connected || !m_impl->h_websocket) return Error{ErrorCode::IoError};
        if (is_cancelled(m_impl->cancel)) return Error{ErrorCode::Cancelled};
        h_ws = m_impl->h_websocket.get();
    }
    const DWORD err = WinHttpWebSocketSend(
        h_ws,
        WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE,
        const_cast<u8*>(payload.data()),
        static_cast<DWORD>(payload.size())
    );
    return (err == NO_ERROR) ? Error::ok() : Error{map_winhttp_error_code(err), as<i32>(err)};
#elif defined(__EMSCRIPTEN__)
    LockGuard<Mutex> lk(m_impl->mutex);
    if (m_impl->state != WebSocketState::Connected || m_impl->ws_handle <= 0) return Error{ErrorCode::IoError};
    return emscripten_websocket_send_binary(
        m_impl->ws_handle,
        const_cast<u8*>(payload.data()),
        as<u32>(payload.size())
    ) == EMSCRIPTEN_RESULT_SUCCESS ? Error::ok() : Error{ErrorCode::IoError};
#elif defined(KEEL_HTTP_BACKEND_CURL) && (LIBCURL_VERSION_NUM >= 0x075600)
    LockGuard<Mutex> lk(m_impl->mutex);
    if (m_impl->state != WebSocketState::Connected || !m_impl->curl) return Error{ErrorCode::IoError};
    usize sent = 0;
    const CURLcode res = curl_ws_send(m_impl->curl, payload.data(), payload.size(), &sent, 0, CURLWS_BINARY);
    return (res == CURLE_OK) ? Error::ok() : Error{ErrorCode::IoError, as<i32>(res)};
#elif defined(KEEL_HTTP_HAS_KEEL_NET)
    return m_impl->kn_send(0x02u, payload);
#else
    keel::unused(payload);
    return Error{ErrorCode::NotSupported};
#endif
}

Error WebSocketClient::receive_into(u32 timeout_ms, WebSocketMessage& out_message) {
    out_message.type = WebSocketFrameType::Text;
    out_message.data.clear();
    out_message.close_status = 1000;
    if (!m_impl) return Error{ErrorCode::InvalidArgument};

#if defined(KEEL_HTTP_HAS_KEEL_NET)
    {
        bool is_kn = false;
        { LockGuard<Mutex> lk(m_impl->mutex); is_kn = m_impl->using_keel_net; }
        if (is_kn) {
            return m_impl->kn_receive_into(timeout_ms, out_message);
        }
    }
#endif

#if defined(KEEL_HTTP_BACKEND_WINHTTP)
    HINTERNET h_ws = nullptr;
    usize max_bytes = 0;
    const Atomic<bool>* cancel_ptr = nullptr;
    {
        LockGuard<Mutex> lk(m_impl->mutex);
        if (m_impl->state != WebSocketState::Connected || !m_impl->h_websocket) return Error{ErrorCode::IoError};
        if (is_cancelled(m_impl->cancel)) return Error{ErrorCode::Cancelled};
        h_ws = m_impl->h_websocket.get();
        max_bytes = m_impl->max_message_bytes;
        cancel_ptr = m_impl->cancel;
    }

    const u32 eff_ms = timeout_ms > 0u ? keel::max<u32>(500u, timeout_ms) : 0u;
    DWORD recv_timeout = static_cast<DWORD>(eff_ms);
    WinHttpSetOption(h_ws, WINHTTP_OPTION_RECEIVE_TIMEOUT, &recv_timeout, sizeof(recv_timeout));

    u8 chunk[8192];
    for (;;) {
        if (is_cancelled(cancel_ptr)) return Error{ErrorCode::Cancelled};
        DWORD bytes_read = 0;
        WINHTTP_WEB_SOCKET_BUFFER_TYPE buf_type = WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE;
        const DWORD err = WinHttpWebSocketReceive(h_ws, chunk, sizeof(chunk), &bytes_read, &buf_type);
        if (err != NO_ERROR) {
            LockGuard<Mutex> lk(m_impl->mutex);
            m_impl->last_error = format_winhttp_error("WinHttpWebSocketReceive failed", err);
            if (err == ERROR_WINHTTP_TIMEOUT) {
                return Error{ErrorCode::TimedOut, as<i32>(err)};
            }
            m_impl->state = WebSocketState::Error;
            return Error{map_winhttp_error_code(err), as<i32>(err)};
        }

        if (buf_type == WINHTTP_WEB_SOCKET_CLOSE_BUFFER_TYPE) {
            USHORT status = 1000;
            DWORD reason_consumed = 0;
            char reason_buf[128]{};
            WinHttpWebSocketQueryCloseStatus(h_ws, &status, reason_buf, sizeof(reason_buf), &reason_consumed);
            out_message.type = WebSocketFrameType::Close;
            out_message.close_status = status;
            out_message.data.append(ByteRef(reinterpret_cast<const u8*>(reason_buf), as<usize>(reason_consumed)));
            LockGuard<Mutex> lk(m_impl->mutex);
            m_impl->state = WebSocketState::Disconnected;
            return Error::ok();
        }

        if (out_message.data.size() + bytes_read > max_bytes) {
            LockGuard<Mutex> lk(m_impl->mutex);
            m_impl->state = WebSocketState::Error;
            m_impl->last_error = make_fixed_msg("WebSocket message exceeded max_message_bytes");
            return Error{ErrorCode::Overflow};
        }

        out_message.data.append(ByteRef(chunk, as<usize>(bytes_read)));
        if (buf_type == WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE) {
            out_message.type = WebSocketFrameType::Text;
            return Error::ok();
        }
        if (buf_type == WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE) {
            out_message.type = WebSocketFrameType::Binary;
            return Error::ok();
        }
    }

#elif defined(__EMSCRIPTEN__)
    keel::unused(timeout_ms);
    LockGuard<Mutex> lk(m_impl->mutex);
    if (is_cancelled(m_impl->cancel)) return Error{ErrorCode::Cancelled};
    if (m_impl->incoming_queue.empty()) return Error{ErrorCode::WouldBlock};
    out_message = keel::move(m_impl->incoming_queue.front());
    m_impl->incoming_queue.pop_front();
    return Error::ok();

#elif defined(KEEL_HTTP_BACKEND_CURL) && (LIBCURL_VERSION_NUM >= 0x075600)
    const u64 wait_ms = timeout_ms > 0u ? as<u64>(timeout_ms) : [&]() -> u64 {
        LockGuard<Mutex> lk(m_impl->mutex);
        return as<u64>(m_impl->read_timeout_ms);
    }();
    const u64 deadline_ns = monotonic_ns() + wait_ms * 1000000ULL;

    u8 chunk[8192];
    for (;;) {
        usize rlen = 0;
        const struct curl_ws_frame* meta = nullptr;
        CURLcode res = CURLE_OK;
        usize max_bytes = 0;
        const Atomic<bool>* cancel_ptr = nullptr;
        {
            LockGuard<Mutex> lk(m_impl->mutex);
            if (m_impl->state != WebSocketState::Connected || !m_impl->curl) return Error{ErrorCode::IoError};
            cancel_ptr = m_impl->cancel;
            if (is_cancelled(cancel_ptr)) return Error{ErrorCode::Cancelled};
            max_bytes = m_impl->max_message_bytes;
            res = curl_ws_recv(m_impl->curl, chunk, sizeof(chunk), &rlen, &meta);
            if (res != CURLE_OK && res != CURLE_AGAIN) {
                m_impl->state = WebSocketState::Error;
                m_impl->last_error = make_fixed_msg(curl_easy_strerror(res));
                return Error{ErrorCode::IoError, as<i32>(res)};
            }
            if (res == CURLE_OK && !meta) {
                m_impl->state = WebSocketState::Error;
                m_impl->last_error = make_fixed_msg("WebSocket frame metadata missing");
                return Error{ErrorCode::InvalidData};
            }
            if (res == CURLE_OK && (meta->flags & CURLWS_CLOSE)) {
                out_message.type = WebSocketFrameType::Close;
                m_impl->state = WebSocketState::Disconnected;
                return Error::ok();
            }
            if (res == CURLE_OK && out_message.data.size() + rlen > max_bytes) {
                m_impl->state = WebSocketState::Error;
                m_impl->last_error = make_fixed_msg("WebSocket message exceeded max_message_bytes");
                return Error{ErrorCode::Overflow};
            }
        }
        if (res == CURLE_AGAIN) {
            if (monotonic_ns() >= deadline_ns) {
                return Error{ErrorCode::TimedOut};
            }
            sleep_ms(2u);
            continue;
        }
        out_message.data.append(ByteRef(chunk, rlen));
        if (meta->bytesleft == 0 && !(meta->flags & CURLWS_CONT)) {
            out_message.type = (meta->flags & CURLWS_TEXT) ? WebSocketFrameType::Text : WebSocketFrameType::Binary;
            return Error::ok();
        }
    }
#elif defined(KEEL_HTTP_HAS_KEEL_NET)
    return m_impl->kn_receive_into(timeout_ms, out_message);
#else
    keel::unused(timeout_ms);
    return Error{ErrorCode::NotSupported};
#endif
}

Result<WebSocketMessage> WebSocketClient::receive(u32 timeout_ms, Allocator* alloc) {
    Allocator* a = alloc ? alloc : (m_impl ? m_impl->alloc : default_allocator());
    WebSocketMessage msg(a);
    KEEL_TRY(receive_into(timeout_ms, msg));
    return msg;
}

void WebSocketClient::close(u16 status_code, StringRef reason) noexcept {
    if (!m_impl) return;
#if defined(KEEL_HTTP_HAS_KEEL_NET)
    {
        bool is_kn = false;
        { LockGuard<Mutex> lk(m_impl->mutex); is_kn = m_impl->using_keel_net; }
        if (is_kn) {
            m_impl->kn_close(status_code, reason);
            return;
        }
    }
#endif
#if defined(KEEL_HTTP_BACKEND_WINHTTP)
    HINTERNET h_ws = nullptr;
    {
        LockGuard<Mutex> lk(m_impl->mutex);
        if (m_impl->h_websocket && m_impl->state == WebSocketState::Connected) {
            h_ws = m_impl->h_websocket.get();
            m_impl->state = WebSocketState::Closing;
        }
    }
    if (h_ws) {
        WinHttpWebSocketClose(
            h_ws,
            status_code,
            reason.empty() ? nullptr : const_cast<char*>(reason.data()),
            static_cast<DWORD>(keel::min<usize>(reason.size(), 120u))
        );
    }
    {
        LockGuard<Mutex> lk(m_impl->mutex);
        m_impl->cleanup_handles();
        m_impl->state = WebSocketState::Disconnected;
    }
#elif defined(__EMSCRIPTEN__)
    LockGuard<Mutex> lk(m_impl->mutex);
    if (m_impl->ws_handle > 0) {
        const String reason_str = String::from(reason.substr(0, keel::min<usize>(reason.size(), 120u)), m_impl->alloc);
        emscripten_websocket_close(m_impl->ws_handle, status_code, reason_str.c_str());
        m_impl->cleanup_handles();
    }
    m_impl->state = WebSocketState::Disconnected;
#elif defined(KEEL_HTTP_BACKEND_CURL) && (LIBCURL_VERSION_NUM >= 0x075600)
    LockGuard<Mutex> lk(m_impl->mutex);
    if (m_impl->curl && m_impl->state == WebSocketState::Connected) {
        usize sent = 0;
        curl_ws_send(m_impl->curl, "", 0, &sent, 0, CURLWS_CLOSE);
    }
    m_impl->cleanup_handles();
    m_impl->state = WebSocketState::Disconnected;
    keel::unused(status_code, reason);
#elif defined(KEEL_HTTP_HAS_KEEL_NET)
    m_impl->kn_close(status_code, reason);
#else
    keel::unused(status_code, reason);
    LockGuard<Mutex> lk(m_impl->mutex);
    m_impl->state = WebSocketState::Disconnected;
#endif
}

// ============================================================================
// 5. Embeddable HTTP/1.1 + HTTPS Server (backed by keel::net + Native TLS 1.3)
// ============================================================================

StringRef HttpServerRequest::get_header(StringRef name) const noexcept {
    for (usize i = 0u; i < headers.size(); ++i) {
        if (equals_ignore_case(headers[i].name.as_ref(), name)) {
            return headers[i].value.as_ref();
        }
    }
    return {};
}

void HttpServerResponse::set_header(StringRef name, StringRef value) {
    if (name.empty() || !is_safe_header_token(name) || !is_safe_header_token(value)) return;
    Allocator* a = headers.allocator() ? headers.allocator() : default_allocator();
    for (usize i = 0u; i < headers.size(); ++i) {
        if (equals_ignore_case(headers[i].name.as_ref(), name)) {
            headers[i].value = String::from(value, a);
            return;
        }
    }
    headers.push_back(HttpHeader(String::from(name, a), String::from(value, a)));
}

void HttpServerResponse::set_text(StringRef text, StringRef content_type) {
    set_header("Content-Type", content_type);
    body.clear();
    if (!text.empty()) {
        body.append(ByteRef(reinterpret_cast<const u8*>(text.data()), text.size()));
    }
}

void HttpServerResponse::set_json(StringRef json) {
    set_text(json, "application/json");
}

void HttpServerResponse::set_bytes(ByteRef data, StringRef content_type) {
    set_header("Content-Type", content_type);
    body.clear();
    if (!data.empty()) {
        body.append(data);
    }
}

#if defined(KEEL_HTTP_HAS_KEEL_NET)

struct HttpServer::Impl {
    Allocator* alloc = nullptr;
    HttpHandler handler{};
    net::TcpListener listener{};
    net::WakePipe wake{};
    net::TlsServerContext tls_ctx{};
    bool use_tls = false;
    u32 max_clients = 32u;
    u32 io_timeout_ms = 10000u;
    usize max_header_bytes = 32u * 1024u;
    usize max_body_bytes = 16u * 1024u * 1024u;
    bool keep_alive = true;

    struct WorkerSlot {
        Thread thread{};
        Atomic<bool> done{false};
    };

    Atomic<bool> running{false};
    Atomic<bool> stop_flag{false};
    Atomic<u32> active_clients{0u};
    Thread accept_thread{};
    Mutex workers_mutex{};
    Array<WorkerSlot*> workers;

    explicit Impl(Allocator* a) noexcept : alloc(a), workers(a) {}

    void reap_finished_workers_locked() noexcept {
        usize i = 0u;
        while (i < workers.size()) {
            WorkerSlot* slot = workers[i];
            if (slot->done.load(MemoryOrder::Acquire)) {
                slot->thread.join();
                alloc->destroy(slot);
                const usize last = workers.size() - 1u;
                if (i != last) workers[i] = workers[last];
                workers.pop_back();
            } else {
                ++i;
            }
        }
    }

    void serve_connection(net::TcpStream&& raw_tcp) {
        raw_tcp.set_io_timeout_ms(as<u64>(io_timeout_ms));
        raw_tcp.set_cancel_flag(&stop_flag);

        String remote_str(alloc);
        if (const auto pa = raw_tcp.peer_addr(); pa.is_ok()) {
            remote_str = String::from(pa.value().to_string().as_ref(), alloc);
        }

        net::NetStream stream(keel::move(raw_tcp));
        if (use_tls) {
            if (stream.upgrade_server(tls_ctx, alloc).is_err()) {
                return;
            }
        }

        net::LineReader lr(8192u, alloc);
        String line(alloc);
        while (!stop_flag.load(MemoryOrder::Acquire)) {
            auto rline = lr.read_line(stream, line, max_header_bytes);
            if (rline.is_err() || !rline.value()) break;
            if (line.empty()) continue;

            const usize sp1 = line.as_ref().find(' ');
            if (sp1 == StringRef::npos) break;
            const StringRef m_str = line.as_ref().substr(0u, sp1);
            const StringRef rest = trim_ascii(line.as_ref().substr(sp1 + 1u));
            const usize sp2 = rest.find(' ');
            const StringRef target = (sp2 == StringRef::npos) ? rest : rest.substr(0u, sp2);

            HttpServerRequest req(alloc);
            req.method = parse_http_method_str(m_str);
            req.raw_method = String::from(m_str, alloc);
            const usize qpos = target.find('?');
            if (qpos == StringRef::npos) {
                req.path = String::from(target, alloc);
            } else {
                req.path = String::from(target.substr(0u, qpos), alloc);
                req.query = String::from(target.substr(qpos + 1u), alloc);
            }
            req.remote_addr = remote_str.clone(alloc);
            req.is_tls = use_tls;

            usize hdr_bytes = line.size();
            bool has_te = false;
            bool is_chunked = false;
            bool has_req_cl = false;
            usize content_len = 0u;
            bool expect_continue = false;
            bool conn_close = !keep_alive;
            bool bad_req = false;
            bool bad_framing = false;

            for (;;) {
                auto hres = lr.read_line(stream, line, max_header_bytes);
                if (hres.is_err() || !hres.value()) { bad_req = true; break; }
                if (line.empty()) break;
                hdr_bytes += line.size();
                if (hdr_bytes > max_header_bytes) { bad_req = true; break; }
                const usize colon = line.as_ref().find(':');
                if (colon == StringRef::npos || colon == 0u) continue;
                const StringRef hn = trim_ascii(line.as_ref().substr(0u, colon));
                const StringRef hv = trim_ascii(line.as_ref().substr(colon + 1u));
                if (equals_ignore_case(hn, "Transfer-Encoding")) {
                    has_te = true;
                    if (equals_ignore_case(hv, "chunked")) {
                        is_chunked = true;
                    } else {
                        bad_framing = true;
                    }
                } else if (equals_ignore_case(hn, "Content-Length")) {
                    bool all_digits = !hv.empty();
                    for (usize di = 0u; di < hv.size(); ++di) {
                        if (hv[di] < '0' || hv[di] > '9') { all_digits = false; break; }
                    }
                    if (!all_digits) {
                        bad_framing = true;
                    } else {
                        const auto clr = parse_u64(hv);
                        if (clr.is_err() || clr.value() > as<u64>(Limits<usize>::kMax)) {
                            bad_framing = true;
                        } else {
                            const usize new_cl = as<usize>(clr.value());
                            if (has_req_cl && new_cl != content_len) bad_framing = true;
                            has_req_cl = true;
                            content_len = new_cl;
                        }
                    }
                } else if (equals_ignore_case(hn, "Expect") && contains_icase(hv, "100-continue")) {
                    expect_continue = true;
                } else if (equals_ignore_case(hn, "Connection")) {
                    if (contains_icase(hv, "close")) conn_close = true;
                    else if (contains_icase(hv, "keep-alive") && keep_alive) conn_close = false;
                }
                req.headers.push_back(HttpHeader(String::from(hn, alloc), String::from(hv, alloc)));
            }
            if (bad_req) break;
            if (bad_framing || (has_te && has_req_cl)) {
                // RFC 9112 §6.3: reject ambiguous or malformed framing to prevent request smuggling.
                keel::discard(stream.write_str("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"));
                break;
            }

            if (expect_continue) {
                keel::discard(stream.write_str("HTTP/1.1 100 Continue\r\n\r\n"));
            }

            if (is_chunked) {
                usize got = 0u;
                Error cerr = Error::ok();
                bool ovf = false;
                bool ab = false;
                auto append_fn = [&](ByteRef chunk) -> bool {
                    req.body.append(chunk);
                    return true;
                };
                if (!read_http_chunked(stream, lr, max_body_bytes, got, append_fn, cerr, ovf, ab, alloc)) {
                    if (ovf) {
                        keel::discard(stream.write_str("HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"));
                    } else {
                        keel::discard(stream.write_str("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"));
                    }
                    break;
                }
            } else if (content_len > 0u) {
                if (content_len > max_body_bytes) {
                    keel::discard(stream.write_str("HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"));
                    break;
                }
                req.body.resize(content_len);
                if (lr.read_exact(stream, req.body.as_mut_ref()).is_err()) break;
            }

            HttpServerResponse resp(alloc);
            if (handler) {
                handler(req, resp);
            } else {
                resp.status_code = 404;
            }

            String out(alloc);
            format_into(out, "HTTP/1.1 {} {}\r\n", resp.status_code, http_status_reason(resp.status_code));
            bool has_cl = false;
            bool has_conn = false;
            for (usize i = 0u; i < resp.headers.size(); ++i) {
                const auto& h = resp.headers[i];
                if (h.name.empty() || !is_safe_header_token(h.name.as_ref()) || !is_safe_header_token(h.value.as_ref())) {
                    continue;
                }
                if (equals_ignore_case(h.name.as_ref(), "Content-Length")) has_cl = true;
                if (equals_ignore_case(h.name.as_ref(), "Connection")) has_conn = true;
                out.append(h.name.as_ref());
                out.append(": ");
                out.append(h.value.as_ref());
                out.append("\r\n");
            }
            if (!has_cl) format_into(out, "Content-Length: {}\r\n", as<u64>(resp.body.size()));
            if (!has_conn) out.append(conn_close ? "Connection: close\r\n" : "Connection: keep-alive\r\n");
            out.append("\r\n");

            if (stream.write_all(ByteRef(reinterpret_cast<const u8*>(out.data()), out.size())).is_err()) break;
            if (req.method != HttpMethod::Head && !resp.body.empty()) {
                if (stream.write_all(resp.body.as_ref()).is_err()) break;
            }
            if (conn_close) break;
        }
        keel::discard(stream.close());
    }

    void accept_loop() {
        while (!stop_flag.load(MemoryOrder::Acquire)) {
            auto ares = listener.accept(500u, &wake);
            if (ares.is_err()) {
                if (stop_flag.load(MemoryOrder::Acquire)) break;
                if (ares.error().code == ErrorCode::TimedOut || ares.error().code == ErrorCode::Cancelled) {
                    wake.drain();
                    continue;
                }
                continue;
            }
            if (active_clients.load(MemoryOrder::Acquire) >= max_clients) {
                keel::discard(ares.value().close());
                continue;
            }
            net::TcpStream client = keel::move(ares.value());
            active_clients.fetch_add(1u, MemoryOrder::AcqRel);
            WorkerSlot* slot = alloc->create<WorkerSlot>();
            if (!slot) {
                keel::discard(client.close());
                active_clients.fetch_sub(1u, MemoryOrder::AcqRel);
                continue;
            }
            {
                LockGuard<Mutex> lk(workers_mutex);
                reap_finished_workers_locked();
                workers.reserve(workers.size() + 1u);
                auto tr = Thread::spawn([this, slot, c = keel::move(client)]() mutable {
                    serve_connection(keel::move(c));
                    active_clients.fetch_sub(1u, MemoryOrder::AcqRel);
                    slot->done.store(true, MemoryOrder::Release);
                });
                if (tr.is_ok()) {
                    slot->thread = keel::move(tr.value());
                    workers.push_back(slot);
                } else {
                    alloc->destroy(slot);
                    active_clients.fetch_sub(1u, MemoryOrder::AcqRel);
                }
            }
        }
    }
};

HttpServer& HttpServer::operator=(HttpServer&& other) noexcept {
    if (this != &other) {
        stop();
        m_impl = other.m_impl;
        other.m_impl = nullptr;
    }
    return *this;
}

Result<HttpServer> HttpServer::create(const HttpServerConfig& cfg, HttpHandler handler, Allocator* alloc) {
    Allocator* a = alloc ? alloc : default_allocator();
    auto* impl = a->create<Impl>(a);
    impl->handler = keel::move(handler);
    impl->max_clients = (cfg.max_clients > 0u) ? cfg.max_clients : 32u;
    impl->io_timeout_ms = (cfg.io_timeout_ms > 0u) ? cfg.io_timeout_ms : 10000u;
    impl->max_header_bytes = (cfg.max_header_bytes > 0u) ? cfg.max_header_bytes : 32u * 1024u;
    impl->max_body_bytes = (cfg.max_body_bytes > 0u) ? cfg.max_body_bytes : 16u * 1024u * 1024u;
    impl->keep_alive = cfg.keep_alive;

    if (!cfg.cert_chain_pem.empty() || !cfg.private_key_pem.empty()) {
        StringRef alpn[] = {"http/1.1"};
        net::TlsServerConfig scfg{};
        scfg.min_version = net::TlsVersion::Tls1_2;
        scfg.cert_chain_pem = cfg.cert_chain_pem.as_ref();
        scfg.private_key_pem = cfg.private_key_pem.as_ref();
        scfg.alpn_protocols = ArrayRef<StringRef>(alpn, 1u);
        auto tctx = net::TlsServerContext::create(scfg, a);
        if (tctx.is_err()) {
            a->destroy(impl);
            return tctx.error();
        }
        impl->tls_ctx = keel::move(tctx.value());
        impl->use_tls = true;
    }

    const StringRef bind_h = cfg.bind_host.empty() ? StringRef("127.0.0.1") : cfg.bind_host.as_ref();
    auto ip_r = net::IpAddr::parse(bind_h);
    net::SocketAddr bind_addr{};
    if (ip_r.is_ok()) {
        bind_addr = net::SocketAddr(ip_r.value(), cfg.port);
    } else {
        auto res = net::resolve_host(bind_h, cfg.port, net::ResolveFamily::Ipv4Only, a);
        if (res.is_err() || res.value().empty()) {
            a->destroy(impl);
            return res.is_err() ? res.error() : Error{ErrorCode::NotFound, 0};
        }
        bind_addr = res.value()[0];
    }

    auto lres = net::TcpListener::bind(bind_addr);
    if (lres.is_err()) {
        a->destroy(impl);
        return lres.error();
    }
    impl->listener = keel::move(lres.value());

    auto wres = net::WakePipe::create();
    if (wres.is_err()) {
        a->destroy(impl);
        return wres.error();
    }
    impl->wake = keel::move(wres.value());

    HttpServer srv{};
    srv.m_impl = impl;
    return srv;
}

Error HttpServer::start() {
    if (!m_impl) return Error{ErrorCode::InvalidArgument};
    if (m_impl->running.load(MemoryOrder::Acquire)) return Error::ok();
    m_impl->stop_flag.store(false, MemoryOrder::Release);
    m_impl->running.store(true, MemoryOrder::Release);
    Impl* impl = m_impl;
    auto tr = Thread::spawn([impl]() { impl->accept_loop(); });
    if (tr.is_err()) {
        m_impl->running.store(false, MemoryOrder::Release);
        return tr.error();
    }
    m_impl->accept_thread = keel::move(tr.value());
    return Error::ok();
}

void HttpServer::stop() noexcept {
    if (!m_impl) return;
    Allocator* a = m_impl->alloc;
    if (m_impl->running.load(MemoryOrder::Acquire)) {
        m_impl->stop_flag.store(true, MemoryOrder::Release);
        keel::discard(m_impl->wake.notify());
        m_impl->accept_thread.join();
        Array<Impl::WorkerSlot*> to_join(a);
        {
            LockGuard<Mutex> lk(m_impl->workers_mutex);
            to_join = keel::move(m_impl->workers);
        }
        for (usize i = 0u; i < to_join.size(); ++i) {
            to_join[i]->thread.join();
            a->destroy(to_join[i]);
        }
        m_impl->running.store(false, MemoryOrder::Release);
    }
    keel::discard(m_impl->listener.close());
    a->destroy(m_impl);
    m_impl = nullptr;
}

bool HttpServer::is_running() const noexcept {
    return m_impl && m_impl->running.load(MemoryOrder::Acquire);
}

u16 HttpServer::port() const noexcept {
    if (!m_impl) return 0u;
    const auto la = m_impl->listener.local_addr();
    return la.is_ok() ? la.value().port : 0u;
}

bool HttpServer::is_tls() const noexcept {
    return m_impl && m_impl->use_tls;
}

#else

struct HttpServer::Impl {
    Allocator* alloc = nullptr;
};

HttpServer& HttpServer::operator=(HttpServer&& other) noexcept {
    if (this != &other) {
        stop();
        m_impl = other.m_impl;
        other.m_impl = nullptr;
    }
    return *this;
}

Result<HttpServer> HttpServer::create(const HttpServerConfig&, HttpHandler, Allocator*) {
    return Error{ErrorCode::NotSupported, 0};
}

Error HttpServer::start() { return Error{ErrorCode::NotSupported, 0}; }
void HttpServer::stop() noexcept { m_impl = nullptr; }
bool HttpServer::is_running() const noexcept { return false; }
u16 HttpServer::port() const noexcept { return 0u; }
bool HttpServer::is_tls() const noexcept { return false; }

#endif // KEEL_HTTP_HAS_KEEL_NET

} // namespace keel::http
