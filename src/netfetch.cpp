/*
  Pikafish, a UCI chess playing engine derived from Stockfish
  Copyright (C) 2004-2026 The Stockfish developers (see AUTHORS file)

  Pikafish is free software: you can redistribute it and/or modify
  it under the terms of the GNU General Public License as published by
  the Free Software Foundation, either version 3 of the License, or
  (at your option) any later version.

  Pikafish is distributed in the hope that it will be useful,
  but WITHOUT ANY WARRANTY; without even the implied warranty of
  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
  GNU General Public License for more details.

  You should have received a copy of the GNU General Public License
  along with this program.  If not, see <http://www.gnu.org/licenses/>.
*/

#include "netfetch.h"

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <cctype>
#include <cstring>
#include <type_traits>

#if defined(NETFETCH_MBEDTLS)
    #include <fcntl.h>
    #include <netdb.h>
    #include <netinet/in.h>
    #include <netinet/tcp.h>
    #include <poll.h>
    #include <sys/socket.h>
    #include <unistd.h>

    #include <cerrno>
    #include <condition_variable>
    #include <memory>
    #include <mutex>
    #include <thread>
    #include <vector>

    #include <mbedtls/ctr_drbg.h>
    #include <mbedtls/entropy.h>
    #include <mbedtls/error.h>
    #include <mbedtls/net_sockets.h>
    #include <mbedtls/ssl.h>
    #include <mbedtls/x509_crt.h>
    #include <psa/crypto.h>
#elif defined(_WIN32)
    #ifndef NOMINMAX
        #define NOMINMAX
    #endif
    #include <windows.h>
    #include <winhttp.h>

    #include <condition_variable>
    #include <memory>
    #include <mutex>
    #include <thread>
#elif !defined(__ANDROID__) && !defined(__EMSCRIPTEN__)
    #define NETFETCH_CURL
    #include <dlfcn.h>
    #include <mutex>
#endif

namespace Stockfish::NetFetch {

namespace {

using Clock = std::chrono::steady_clock;

#if defined(NETFETCH_MBEDTLS) || defined(_WIN32) || defined(NETFETCH_CURL)
std::string range_header(std::uint64_t offset, std::uint64_t length) {
    return "bytes=" + std::to_string(offset) + "-" + std::to_string(offset + length - 1);
}

// "bytes 100-199/131315320" -> 131315320
std::uint64_t content_range_total(const std::string& v) {
    auto slash = v.find('/');
    if (slash == std::string::npos || slash + 1 >= v.size() || v[slash + 1] == '*')
        return 0;
    return std::strtoull(v.c_str() + slash + 1, nullptr, 10);
}
#endif

}  // namespace

bool is_url(const std::string& s) {
    auto starts = [&](const char* p) {
        std::size_t n = std::strlen(p);
        if (s.size() <= n)
            return false;
        for (std::size_t i = 0; i < n; ++i)
            if (std::tolower(static_cast<unsigned char>(s[i])) != p[i])
                return false;
        return true;
    };
    return starts("http://") || starts("https://");
}

#if defined(NETFETCH_MBEDTLS)

// Android (static bionic executables, no system HTTP library): a small HTTP/1.1
// client on plain sockets, with mbedTLS for https. Every step (DNS on a helper
// thread, connect, TLS handshake, request, response) is bounded by the deadline
// of the request; one keep-alive connection is reused between requests. The
// server certificate is always verified against the system CA store.

namespace {

int remaining_ms(Clock::time_point deadline) {
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now()).count();
    return int(std::max<long long>(ms, 0));
}

std::string lower(std::string s) {
    for (char& c : s)
        c = char(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

struct Url {
    bool        tls = false;
    std::string host, path;
    int         port = 0;
};

bool parse_url(const std::string& url, Url& u) {
    const std::string l = lower(url);
    std::size_t       p;
    if (l.rfind("https://", 0) == 0)
        u.tls = true, p = 8;
    else if (l.rfind("http://", 0) == 0)
        u.tls = false, p = 7;
    else
        return false;
    std::size_t end = url.find_first_of("/?#", p);
    std::string auth = url.substr(p, end == std::string::npos ? std::string::npos : end - p);
    u.path = end == std::string::npos ? "/" : url.substr(end);
    if (u.path[0] != '/')
        u.path = "/" + u.path;
    if (auto hash = u.path.find('#'); hash != std::string::npos)
        u.path.erase(hash);
    if (auto at = auth.rfind('@'); at != std::string::npos)
        auth.erase(0, at + 1);
    u.port = u.tls ? 443 : 80;
    std::size_t colon = std::string::npos;
    if (!auth.empty() && auth[0] == '[')  // [IPv6]:port
    {
        auto close = auth.find(']');
        if (close == std::string::npos)
            return false;
        u.host = auth.substr(1, close - 1);
        if (close + 1 < auth.size() && auth[close + 1] == ':')
            colon = close + 1;
    }
    else
    {
        colon  = auth.rfind(':');
        u.host = auth.substr(0, colon);
    }
    if (colon != std::string::npos)
    {
        u.port = std::atoi(auth.c_str() + colon + 1);
        if (u.port <= 0 || u.port > 65535)
            return false;
    }
    return !u.host.empty();
}

// Absolute URL of a redirect target
std::string resolve(const Url& base, const std::string& loc) {
    const std::string l = lower(loc);
    if (l.rfind("http://", 0) == 0 || l.rfind("https://", 0) == 0)
        return loc;
    std::string origin = std::string(base.tls ? "https://" : "http://")
                       + (base.host.find(':') != std::string::npos ? "[" + base.host + "]" : base.host)
                       + ":" + std::to_string(base.port);
    if (loc.rfind("//", 0) == 0)
        return std::string(base.tls ? "https:" : "http:") + loc;
    if (!loc.empty() && loc[0] == '/')
        return origin + loc;
    std::string dir = base.path.substr(0, base.path.find('?'));
    dir             = dir.substr(0, dir.rfind('/') + 1);
    return origin + dir + loc;
}

// getaddrinfo() has no timeout: it runs on a detached helper thread and the
// caller waits at most until the deadline. Results are cached for 5 minutes.
bool resolve_host(const std::string& host, int port, Clock::time_point deadline,
                  std::vector<sockaddr_storage>& addrs, std::vector<socklen_t>& lens,
                  std::string& err) {
    struct Cached {
        std::string                   key;
        std::vector<sockaddr_storage> addrs;
        std::vector<socklen_t>        lens;
        Clock::time_point             at;
    };
    static Cached cache;
    const std::string key = host + ":" + std::to_string(port);
    if (cache.key == key && Clock::now() - cache.at < std::chrono::minutes(5))
    {
        addrs = cache.addrs, lens = cache.lens;
        return true;
    }

    struct Job {
        std::string                   host, port;
        std::vector<sockaddr_storage> addrs;
        std::vector<socklen_t>        lens;
        int                           rc   = 0;
        bool                          done = false;
        std::mutex                    m;
        std::condition_variable       cv;
    };
    auto job  = std::make_shared<Job>();
    job->host = host;
    job->port = std::to_string(port);
    std::thread([job] {
        addrinfo hints{}, *res = nullptr;
        hints.ai_family   = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        int                           rc = getaddrinfo(job->host.c_str(), job->port.c_str(), &hints, &res);
        std::vector<sockaddr_storage> a;
        std::vector<socklen_t>        l;
        for (addrinfo* p = res; rc == 0 && p; p = p->ai_next)
            if (p->ai_addrlen <= sizeof(sockaddr_storage))
            {
                sockaddr_storage ss{};
                std::memcpy(&ss, p->ai_addr, p->ai_addrlen);
                a.push_back(ss);
                l.push_back(socklen_t(p->ai_addrlen));
            }
        if (res)
            freeaddrinfo(res);
        std::lock_guard<std::mutex> lk(job->m);
        job->rc    = rc;
        job->addrs = std::move(a);
        job->lens  = std::move(l);
        job->done  = true;
        job->cv.notify_all();
    }).detach();
    std::unique_lock<std::mutex> lk(job->m);
    if (!job->cv.wait_for(lk, std::chrono::milliseconds(remaining_ms(deadline)),
                          [&] { return job->done; }))
    {
        err = "timeout (DNS)";
        return false;
    }
    if (job->rc != 0 || job->addrs.empty())
    {
        err = std::string("could not resolve host (") + gai_strerror(job->rc) + ")";
        return false;
    }
    addrs = cache.addrs = job->addrs;
    lens = cache.lens = job->lens;
    cache.key         = key;
    cache.at          = Clock::now();
    return true;
}

bool wait_fd(int fd, bool write, Clock::time_point deadline) {
    for (;;)
    {
        const int left = remaining_ms(deadline);
        if (left <= 0)
            return false;
        pollfd p{fd, short(write ? POLLOUT : POLLIN), 0};
        const int r = poll(&p, 1, left);
        if (r > 0)
            return true;
        if (r == 0 || errno != EINTR)
            return false;
    }
}

int connect_to(const std::vector<sockaddr_storage>& addrs, const std::vector<socklen_t>& lens,
               Clock::time_point deadline, std::string& err) {
    std::string why = "could not connect";
    for (std::size_t i = 0; i < addrs.size(); ++i)
    {
        const int fd = socket(addrs[i].ss_family, SOCK_STREAM, 0);
        if (fd < 0)
            continue;
        fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK);
        fcntl(fd, F_SETFD, FD_CLOEXEC);
#if defined(SO_NOSIGPIPE)
        int one = 1;
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
        int flag = 1;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &flag, sizeof(flag));
        int r = ::connect(fd, reinterpret_cast<const sockaddr*>(&addrs[i]), lens[i]);
        if (r != 0 && errno == EINPROGRESS)
        {
            if (wait_fd(fd, true, deadline))
            {
                int       soerr = 0;
                socklen_t sl    = sizeof(soerr);
                getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &sl);
                r = soerr == 0 ? 0 : -1;
                if (soerr)
                    why = std::string("could not connect (") + std::strerror(soerr) + ")";
            }
            else
                why = remaining_ms(deadline) <= 0 ? "timeout (connect)" : "could not connect";
        }
        if (r == 0)
            return fd;
        close(fd);
        if (remaining_ms(deadline) <= 0)
            break;
    }
    err = why;
    return -1;
}

#if defined(MSG_NOSIGNAL)
constexpr int SendFlags = MSG_NOSIGNAL;
#else
constexpr int SendFlags = 0;
#endif

int bio_send(void* ctx, const unsigned char* buf, std::size_t len) {
    const ssize_t n = ::send(*static_cast<int*>(ctx), buf, len, SendFlags);
    if (n >= 0)
        return int(n);
    return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR ? MBEDTLS_ERR_SSL_WANT_WRITE
                                                                    : MBEDTLS_ERR_NET_SEND_FAILED;
}

int bio_recv(void* ctx, unsigned char* buf, std::size_t len) {
    const ssize_t n = ::recv(*static_cast<int*>(ctx), buf, len, 0);
    if (n >= 0)
        return int(n);
    return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR ? MBEDTLS_ERR_SSL_WANT_READ
                                                                    : MBEDTLS_ERR_NET_RECV_FAILED;
}

std::string tls_error(const char* what, int rc) {
    char buf[160];
    mbedtls_strerror(rc, buf, sizeof(buf));
    return std::string(what) + ": " + buf;
}

// Process wide TLS state: RNG and the CA certificates, loaded once
struct Tls {
    mbedtls_entropy_context  entropy;
    mbedtls_ctr_drbg_context drbg;
    mbedtls_x509_crt         ca;
    mbedtls_ssl_config       conf;
    bool                     ready = false, tried = false;
    std::string              error;

    bool init() {
        if (tried)
            return ready;
        tried = true;
        if (psa_crypto_init() != PSA_SUCCESS)
        {
            error = "PSA crypto initialisation failed";
            return false;
        }
        mbedtls_entropy_init(&entropy);
        mbedtls_ctr_drbg_init(&drbg);
        mbedtls_x509_crt_init(&ca);
        mbedtls_ssl_config_init(&conf);
        const char* pers = "HuanShen-EngineKnowledge";
        if (int rc = mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &entropy,
                                           reinterpret_cast<const unsigned char*>(pers),
                                           std::strlen(pers)))
        {
            error = tls_error("RNG", rc);
            return false;
        }
        // SSL_CERT_FILE / SSL_CERT_DIR first, then the Android and common
        // Linux CA stores
        int loaded = 0;
        auto add_file = [&](const char* f) {
            if (f && *f && access(f, R_OK) == 0)
            {
                const int before = count();
                mbedtls_x509_crt_parse_file(&ca, f);
                loaded += count() - before;
            }
        };
        auto add_dir = [&](const char* d) {
            if (d && *d && access(d, R_OK) == 0)
            {
                const int before = count();
                mbedtls_x509_crt_parse_path(&ca, d);
                loaded += count() - before;
            }
        };
        add_file(std::getenv("SSL_CERT_FILE"));
        add_dir(std::getenv("SSL_CERT_DIR"));
        if (!loaded)
            add_dir("/apex/com.android.conscrypt/cacerts");  // Android 14+
        if (!loaded)
            add_dir("/system/etc/security/cacerts");
        for (const char* f : {"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt",
                              "/etc/ssl/cert.pem"})
            if (!loaded)
                add_file(f);
        if (!loaded)
        {
            error = "no CA certificates found";
            return false;
        }
        if (int rc = mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_CLIENT,
                                                 MBEDTLS_SSL_TRANSPORT_STREAM,
                                                 MBEDTLS_SSL_PRESET_DEFAULT))
        {
            error = tls_error("TLS configuration", rc);
            return false;
        }
        mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_REQUIRED);
        mbedtls_ssl_conf_ca_chain(&conf, &ca, nullptr);
        mbedtls_ssl_conf_rng(&conf, mbedtls_ctr_drbg_random, &drbg);
        ready = true;
        return true;
    }

    int count() const {
        int n = 0;
        for (const mbedtls_x509_crt* c = &ca; c && c->raw.len; c = c->next)
            ++n;
        return n;
    }
};

Tls& tls_state() {
    static Tls t;
    return t;
}

// One connection (plain or TLS), kept alive between requests
struct Conn {
    int                 fd = -1;
    bool                tls = false, handshook = false;
    std::string         host;
    int                 port = 0;
    mbedtls_ssl_context ssl;
    std::string         buffered;  // bytes received but not consumed yet

    Conn() { mbedtls_ssl_init(&ssl); }
    ~Conn() { reset(); }

    void reset() {
        if (fd >= 0)
        {
            if (tls && handshook)
                mbedtls_ssl_close_notify(&ssl);
            close(fd);
        }
        mbedtls_ssl_free(&ssl);
        mbedtls_ssl_init(&ssl);
        fd        = -1;
        handshook = false;
        buffered.clear();
    }

    bool open(const Url& u, Clock::time_point deadline, std::string& err) {
        reset();
        tls  = u.tls;
        host = u.host;
        port = u.port;
        if (tls && !tls_state().init())
        {
            err = tls_state().error;
            return false;
        }
        std::vector<sockaddr_storage> addrs;
        std::vector<socklen_t>        lens;
        if (!resolve_host(u.host, u.port, deadline, addrs, lens, err))
            return false;
        if ((fd = connect_to(addrs, lens, deadline, err)) < 0)
            return false;
        if (!tls)
            return true;
        int rc = mbedtls_ssl_setup(&ssl, &tls_state().conf);
        if (!rc)
            rc = mbedtls_ssl_set_hostname(&ssl, u.host.c_str());
        if (rc)
        {
            err = tls_error("TLS setup", rc);
            reset();
            return false;
        }
        mbedtls_ssl_set_bio(&ssl, &fd, bio_send, bio_recv, nullptr);
        while ((rc = mbedtls_ssl_handshake(&ssl)) != 0)
        {
            if (rc != MBEDTLS_ERR_SSL_WANT_READ && rc != MBEDTLS_ERR_SSL_WANT_WRITE)
            {
                err = tls_error("TLS handshake", rc);
                if (rc == MBEDTLS_ERR_X509_CERT_VERIFY_FAILED)
                    err = "TLS certificate verification failed";
                reset();
                return false;
            }
            if (!wait_fd(fd, rc == MBEDTLS_ERR_SSL_WANT_WRITE, deadline))
            {
                err = "timeout (TLS handshake)";
                reset();
                return false;
            }
        }
        handshook = true;
        return true;
    }

    bool write_all(const std::string& data, Clock::time_point deadline) {
        std::size_t off = 0;
        while (off < data.size())
        {
            const auto* p = reinterpret_cast<const unsigned char*>(data.data()) + off;
            int         n;
            if (tls)
                n = mbedtls_ssl_write(&ssl, p, data.size() - off);
            else
                n = bio_send(&fd, p, data.size() - off);
            if (n > 0)
            {
                off += std::size_t(n);
                continue;
            }
            if ((n != MBEDTLS_ERR_SSL_WANT_READ && n != MBEDTLS_ERR_SSL_WANT_WRITE)
                || !wait_fd(fd, n == MBEDTLS_ERR_SSL_WANT_WRITE, deadline))
                return false;
        }
        return true;
    }

    // Some bytes into buffered: >0 read, 0 end of stream, <0 error or timeout
    int fill(Clock::time_point deadline) {
        unsigned char buf[16384];
        for (;;)
        {
            int n;
            if (tls)
            {
                n = mbedtls_ssl_read(&ssl, buf, sizeof(buf));
                if (n == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY)
                    n = 0;
#if defined(MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET)
                if (n == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET)
                    continue;
#endif
            }
            else
                n = bio_recv(&fd, buf, sizeof(buf));
            if (n > 0)
            {
                buffered.append(reinterpret_cast<char*>(buf), std::size_t(n));
                return n;
            }
            if (n == 0)
                return 0;
            if (tls && mbedtls_ssl_get_bytes_avail(&ssl))
                continue;
            if ((n != MBEDTLS_ERR_SSL_WANT_READ && n != MBEDTLS_ERR_SSL_WANT_WRITE)
                || !wait_fd(fd, n == MBEDTLS_ERR_SSL_WANT_WRITE, deadline))
                return -1;
        }
    }

    // Exactly n bytes (fewer only at the end of the stream when allowEof)
    bool take(std::size_t n, std::string& out, Clock::time_point deadline, bool allowEof = false) {
        while (buffered.size() < n)
        {
            const int r = fill(deadline);
            if (r < 0)
                return false;
            if (r == 0)
            {
                if (!allowEof)
                    return false;
                n = buffered.size();
            }
        }
        out.append(buffered, 0, n);
        buffered.erase(0, n);
        return true;
    }

    bool line(std::string& out, Clock::time_point deadline) {
        std::size_t eol;
        while ((eol = buffered.find("\r\n")) == std::string::npos)
            if (buffered.size() > 65536 || fill(deadline) <= 0)
                return false;
        out = buffered.substr(0, eol);
        buffered.erase(0, eol + 2);
        return true;
    }
};

// A few keep-alive connections, one per server (e.g. github.com and the host
// its release downloads redirect to)
Conn& connection(const Url& u) {
    static Conn              pool[4];
    static Clock::time_point used[4];
    int                      pick = 0;
    for (int i = 0; i < 4; ++i)
    {
        if (pool[i].fd >= 0 && pool[i].tls == u.tls && pool[i].host == u.host && pool[i].port == u.port)
        {
            pick = i;
            break;
        }
        if (used[i] < used[pick])
            pick = i;
    }
    Conn& c = pool[pick];
    if (!(c.fd >= 0 && c.tls == u.tls && c.host == u.host && c.port == u.port))
        c.reset();
    used[pick] = Clock::now();
    return c;
}

struct Response {
    int           status = 0;
    std::uint64_t contentLength = 0, total = 0;
    bool          hasLength = false, chunked = false, closeAfter = false;
    std::string   location;
};

// One request on the (possibly reused) connection; false with err on failure.
// When useRange is false, performs a plain HTTP GET (reading up to length bytes)
// and keeps the Keep-Alive connection open whenever the full body is consumed.
bool exchange(const Url& u, bool useRange, std::uint64_t offset, std::uint64_t length,
              std::string& out, Response& res, Clock::time_point deadline, std::string& err) {
    Conn& c = connection(u);
    for (int attempt = 0; attempt < 2; ++attempt)
    {
        const bool reused = c.fd >= 0;
        if (!reused && !c.open(u, deadline, err))
            return false;

        std::string hostHeader = u.host.find(':') != std::string::npos ? "[" + u.host + "]" : u.host;
        if (u.port != (u.tls ? 443 : 80))
            hostHeader += ":" + std::to_string(u.port);
        std::string req = "GET " + u.path + " HTTP/1.1\r\nHost: " + hostHeader;
        if (useRange)
            req += "\r\nRange: " + range_header(offset, length);
        req += "\r\nUser-Agent: HuanShen-EngineKnowledge/1.0"
               "\r\nAccept: */*\r\nAccept-Encoding: identity"
               "\r\nConnection: keep-alive\r\n\r\n";
        std::string status;
        if (!c.write_all(req, deadline) || !c.line(status, deadline))
        {
            c.reset();
            if (reused && remaining_ms(deadline) > 0)
                continue;  // a stale keep-alive connection: once more on a new one
            err = remaining_ms(deadline) <= 0 ? "timeout" : "connection closed by the server";
            return false;
        }
        res = Response{};
        if (status.rfind("HTTP/", 0) != 0 || status.find(' ') == std::string::npos)
        {
            c.reset();
            err = "not an HTTP response";
            return false;
        }
        res.status      = std::atoi(status.c_str() + status.find(' ') + 1);
        res.closeAfter  = status.rfind("HTTP/1.0", 0) == 0;
        for (std::string h;;)
        {
            if (!c.line(h, deadline))
            {
                c.reset();
                err = "timeout (headers)";
                return false;
            }
            if (h.empty())
                break;
            const auto  colon = h.find(':');
            if (colon == std::string::npos)
                continue;
            const std::string name = lower(h.substr(0, colon));
            std::string       v    = h.substr(colon + 1);
            v.erase(0, v.find_first_not_of(" \t"));
            if (name == "content-length")
                res.contentLength = std::strtoull(v.c_str(), nullptr, 10), res.hasLength = true;
            else if (name == "content-range")
                res.total = content_range_total(v);
            else if (name == "transfer-encoding")
                res.chunked = lower(v).find("chunked") != std::string::npos;
            else if (name == "connection")
                res.closeAfter = lower(v).find("close") != std::string::npos;
            else if (name == "location")
                res.location = v;
        }
        if (res.status == 200 && !res.total && res.hasLength)
            res.total = res.contentLength;

        // The body: for range requests, all of a 206 or the first `length` bytes
        // of a 200; for plain GET, all of a 200 (keeping keep-alive when bounded).
        const bool wanted = useRange ? (res.status == 206 || (res.status == 200 && offset == 0))
                                     : (res.status == 200);
        bool       ok     = true;
        if ((useRange && res.status == 200)
            || (!wanted && !(res.hasLength && res.contentLength <= 65536 && !res.chunked)))
        {
            if (wanted)
                ok = c.take(std::size_t(std::min<std::uint64_t>(length, res.hasLength ? res.contentLength : length)),
                            out, deadline, !res.hasLength);
            res.closeAfter = true;
        }
        else if (res.chunked)
        {
            for (std::string sz;;)
            {
                if (!(ok = c.line(sz, deadline)))
                    break;
                const std::uint64_t n = std::strtoull(sz.c_str(), nullptr, 16);
                if (n == 0)
                {
                    while ((ok = c.line(sz, deadline)) && !sz.empty())  // trailers
                    {}
                    break;
                }
                if (out.size() + n > length + 65536)
                {
                    ok = false;
                    break;
                }
                std::string crlf;
                if (!(ok = c.take(std::size_t(n), out, deadline) && c.take(2, crlf, deadline)))
                    break;
            }
        }
        else if (res.hasLength)
        {
            if (res.contentLength > length + 65536)
                ok = false, res.closeAfter = true;
            else
                ok = c.take(std::size_t(res.contentLength), out, deadline);
        }
        else
        {
            ok             = c.take(std::size_t(length), out, deadline, true);
            res.closeAfter = true;
        }
        if (!wanted)
            out.clear();
        if (!ok || res.closeAfter)
            c.reset();
        if (!ok)
        {
            err = remaining_ms(deadline) <= 0 ? "timeout" : "incomplete response";
            return false;
        }
        if (out.size() > length)
            out.resize(std::size_t(length));
        return true;
    }
    return false;
}

std::mutex& mbedtls_mutex() {
    static std::mutex m;
    return m;
}

}  // namespace

bool read_range(const std::string& url,
                std::uint64_t      offset,
                std::uint64_t      length,
                std::string&       out,
                std::uint64_t&     total,
                int                timeoutMs,
                std::string&       err) {
    std::lock_guard<std::mutex> lk(mbedtls_mutex());
    out.clear();
    total = 0;
    if (length == 0)
        return true;
    const auto deadline = Clock::now() + std::chrono::milliseconds(std::max(timeoutMs, 1));

    // The final URL of a redirect (e.g. a signed download link) is reused for
    // a minute, so that later requests skip the redirect; if it fails, the
    // original URL is tried again within the same deadline.
    struct Redirect {
        std::string       from, to;
        Clock::time_point at;
    };
    static Redirect last;
    const bool      useCached = last.from == url && Clock::now() - last.at < std::chrono::seconds(60);
    if (useCached)
    {
        Url      u;
        Response res;
        if (parse_url(last.to, u) && exchange(u, true, offset, length, out, res, deadline, err)
            && (res.status == 206 || (res.status == 200 && offset == 0)))
        {
            total = res.total;
            return true;
        }
        out.clear();
        last.from.clear();
    }

    std::string current = url;
    for (int redirects = 0; redirects <= 5; ++redirects)
    {
        Url u;
        if (!parse_url(current, u))
        {
            err = "invalid URL";
            return false;
        }
        Response res;
        out.clear();
        if (!exchange(u, true, offset, length, out, res, deadline, err))
            return false;
        if (res.status >= 300 && res.status < 400 && !res.location.empty())
        {
            current = resolve(u, res.location);
            continue;
        }
        if (res.status == 206 || (res.status == 200 && offset == 0))
        {
            total = res.total;
            if (current != url)
                last = {url, current, Clock::now()};
            return true;
        }
        err = res.status == 200 ? "server does not support HTTP Range requests"
                                : "HTTP status " + std::to_string(res.status);
        return false;
    }
    err = "too many redirects";
    return false;
}

bool http_get(const std::string& url,
              std::string&       out,
              int                timeoutMs,
              std::size_t        maxBytes,
              std::string&       err) {
    std::lock_guard<std::mutex> lk(mbedtls_mutex());
    out.clear();
    if (maxBytes == 0)
        return true;
    const auto  deadline = Clock::now() + std::chrono::milliseconds(std::max(timeoutMs, 1));
    std::string current  = url;
    for (int redirects = 0; redirects <= 5; ++redirects)
    {
        Url u;
        if (!parse_url(current, u))
        {
            err = "invalid URL";
            return false;
        }
        Response res;
        out.clear();
        if (!exchange(u, false, 0, maxBytes, out, res, deadline, err))
            return false;
        if (res.status >= 300 && res.status < 400 && !res.location.empty())
        {
            current = resolve(u, res.location);
            continue;
        }
        if (res.status == 200)
            return true;
        err = "HTTP status " + std::to_string(res.status);
        return false;
    }
    err = "too many redirects";
    return false;
}

#elif defined(_WIN32)

namespace {

int remaining_ms(Clock::time_point deadline) {
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now()).count();
    return int(std::max<long long>(ms, 0));
}

struct WinHttp {
    decltype(&WinHttpOpen)              open      = nullptr;
    decltype(&WinHttpCrackUrl)          crack     = nullptr;
    decltype(&WinHttpConnect)           connect   = nullptr;
    decltype(&WinHttpOpenRequest)       request   = nullptr;
    decltype(&WinHttpSetTimeouts)       timeouts  = nullptr;
    decltype(&WinHttpAddRequestHeaders) addHeader = nullptr;
    decltype(&WinHttpSendRequest)       send      = nullptr;
    decltype(&WinHttpReceiveResponse)   receive   = nullptr;
    decltype(&WinHttpQueryHeaders)      query     = nullptr;
    decltype(&WinHttpReadData)          read      = nullptr;
    decltype(&WinHttpCloseHandle)       close     = nullptr;

    HINTERNET session = nullptr;
    bool      loaded = false, tried = false;

    bool load() {
        if (tried)
            return loaded;
        tried = true;
        // System32 only, so that a winhttp.dll next to the exe is never used
        HMODULE m = LoadLibraryExW(L"winhttp.dll", nullptr, 0x00000800 /* LOAD_LIBRARY_SEARCH_SYSTEM32 */);
        if (!m)
            m = LoadLibraryW(L"winhttp.dll");
        if (!m)
            return false;
        auto get = [&](auto& fn, const char* name) {
            fn = reinterpret_cast<std::remove_reference_t<decltype(fn)>>(
              reinterpret_cast<void*>(GetProcAddress(m, name)));
            return fn != nullptr;
        };
        loaded = get(open, "WinHttpOpen") && get(crack, "WinHttpCrackUrl")
              && get(connect, "WinHttpConnect") && get(request, "WinHttpOpenRequest")
              && get(timeouts, "WinHttpSetTimeouts") && get(addHeader, "WinHttpAddRequestHeaders")
              && get(send, "WinHttpSendRequest") && get(receive, "WinHttpReceiveResponse")
              && get(query, "WinHttpQueryHeaders") && get(read, "WinHttpReadData")
              && get(close, "WinHttpCloseHandle");
        if (!loaded)
            return false;
        // Automatic proxy (Windows 8.1+), falling back to the registry proxy
        session = open(L"HuanShen-EngineKnowledge/1.0", 4 /* WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY */,
                       WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
        if (!session)
            session = open(L"HuanShen-EngineKnowledge/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                           WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
        loaded = session != nullptr;
        return loaded;
    }

    std::string header(HINTERNET req, DWORD id, const wchar_t* name = WINHTTP_HEADER_NAME_BY_INDEX) {
        wchar_t buf[256];
        DWORD   size = sizeof(buf);
        if (!query(req, id, name, buf, &size, WINHTTP_NO_HEADER_INDEX))
            return {};
        std::string s;
        for (DWORD i = 0; i < size / sizeof(wchar_t); ++i)
            s += char(buf[i] < 128 ? buf[i] : '?');
        return s;
    }
};

WinHttp& winhttp() {
    static WinHttp w;
    return w;
}

bool winhttp_ready() {
    static std::once_flag once;
    std::call_once(once, [] { winhttp().load(); });
    return winhttp().loaded;
}

std::wstring widen(const std::string& s) {
    if (s.empty())
        return {};
    int          n = MultiByteToWideChar(CP_UTF8, 0, s.data(), int(s.size()), nullptr, 0);
    std::wstring w(std::size_t(std::max(n, 0)), L'\0');
    if (n > 0)
        MultiByteToWideChar(CP_UTF8, 0, s.data(), int(s.size()), w.data(), n);
    return w;
}

std::string last_error(const char* what) {
    return std::string(what) + " failed (error " + std::to_string(GetLastError()) + ")";
}

}  // namespace

static bool request(const std::string& url,
                    bool               useRange,
                    std::uint64_t      offset,
                    std::uint64_t      length,
                    std::string&       out,
                    std::uint64_t&     total,
                    int                timeoutMs,
                    std::string&       err) {
    out.clear();
    total = 0;
    if (length == 0)
        return true;

    WinHttp& w = winhttp();
    const auto deadline = Clock::now() + std::chrono::milliseconds(timeoutMs);

    std::wstring    wurl = widen(url);
    URL_COMPONENTS  uc{};
    uc.dwStructSize      = sizeof(uc);
    uc.dwHostNameLength  = DWORD(-1);
    uc.dwUrlPathLength   = DWORD(-1);
    uc.dwExtraInfoLength = DWORD(-1);
    if (!w.crack(wurl.c_str(), DWORD(wurl.size()), 0, &uc))
    {
        err = "invalid URL";
        return false;
    }
    std::wstring host(uc.lpszHostName, uc.dwHostNameLength);
    std::wstring path(uc.lpszUrlPath ? std::wstring(uc.lpszUrlPath, uc.dwUrlPathLength) : L"/");
    if (uc.lpszExtraInfo)
        path += std::wstring(uc.lpszExtraInfo, uc.dwExtraInfoLength);
    if (path.empty())
        path = L"/";
    const bool secure = uc.nScheme == INTERNET_SCHEME_HTTPS;

    // One connection handle per request (an abandoned worker may still be
    // running); the session still reuses keep-alive connections.
    HINTERNET conn = w.connect(w.session, host.c_str(), uc.nPort, 0);
    if (!conn)
    {
        err = last_error("WinHttpConnect");
        return false;
    }
    struct ConnCloser {
        WinHttp&  w;
        HINTERNET h;
        ~ConnCloser() { w.close(h); }
    } connCloser{w, conn};

    HINTERNET req = w.request(conn, L"GET", path.c_str(), nullptr, WINHTTP_NO_REFERER,
                              WINHTTP_DEFAULT_ACCEPT_TYPES, secure ? WINHTTP_FLAG_SECURE : 0);
    if (!req)
    {
        err = last_error("WinHttpOpenRequest");
        return false;
    }
    struct Closer {
        WinHttp&  w;
        HINTERNET h;
        ~Closer() { w.close(h); }
    } closer{w, req};

    auto set_timeouts = [&] {
        int t = std::max(remaining_ms(deadline), 1);
        return w.timeouts(req, t, t, t, t);
    };

    if (useRange)
    {
        std::wstring hdr = L"Range: " + widen(range_header(offset, length));
        w.addHeader(req, hdr.c_str(), DWORD(-1), WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE);
    }

    if (!set_timeouts() || !w.send(req, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0))
    {
        err = last_error("connect/send");
        return false;
    }
    if (!set_timeouts() || !w.receive(req, nullptr))
    {
        err = last_error("receive");
        return false;
    }

    DWORD status = 0, size = sizeof(status);
    w.query(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX,
            &status, &size, WINHTTP_NO_HEADER_INDEX);

    if (useRange && status == 206)
        total = content_range_total(w.header(req, WINHTTP_QUERY_CUSTOM, L"Content-Range"));
    else if (status == 200 && (!useRange || offset == 0))
        total = std::strtoull(w.header(req, WINHTTP_QUERY_CONTENT_LENGTH).c_str(), nullptr, 10);
    else
    {
        err = (useRange && status == 200) ? "server does not support HTTP Range requests"
                                          : "HTTP status " + std::to_string(status);
        return false;
    }

    char buf[16384];
    while (out.size() < length)
    {
        if (remaining_ms(deadline) <= 0)
        {
            err = "timeout";
            return false;
        }
        DWORD got  = 0;
        DWORD want = DWORD(std::min<std::uint64_t>(sizeof(buf), length - out.size()));
        if (!set_timeouts() || !w.read(req, buf, want, &got))
        {
            err = last_error("WinHttpReadData");
            return false;
        }
        if (got == 0)
            break;
        out.append(buf, got);
    }
    return true;
}

// The request runs on a worker thread and the caller waits at most until the
// deadline (plus a small margin): WinHTTP timeouts are per operation and some
// proxies or network stacks do not honour them, so a stalled request must
// never hold up the engine. An abandoned worker finishes on its own later.
static bool run_job(const std::string& url,
                    bool               useRange,
                    std::uint64_t      offset,
                    std::uint64_t      length,
                    std::string&       out,
                    std::uint64_t&     total,
                    int                timeoutMs,
                    std::string&       err) {
    struct Job {
        std::string             url, out, err;
        bool                    useRange  = true;
        std::uint64_t           offset = 0, length = 0, total = 0;
        int                     timeoutMs = 0;
        bool                    ok = false, done = false;
        std::mutex              m;
        std::condition_variable cv;
    };
    out.clear();
    total = 0;
    if (!winhttp_ready())
    {
        err = "WinHTTP is not available";
        return false;
    }
    auto job       = std::make_shared<Job>();
    job->url       = url;
    job->useRange  = useRange;
    job->offset    = offset;
    job->length    = length;
    job->timeoutMs = timeoutMs;
    std::thread([job] {
        std::string   o, e;
        std::uint64_t t  = 0;
        const bool    ok =
          request(job->url, job->useRange, job->offset, job->length, o, t, job->timeoutMs, e);
        std::lock_guard<std::mutex> lk(job->m);
        job->out   = std::move(o);
        job->err   = std::move(e);
        job->total = t;
        job->ok    = ok;
        job->done  = true;
        job->cv.notify_all();
    }).detach();
    std::unique_lock<std::mutex> lk(job->m);
    if (!job->cv.wait_for(lk, std::chrono::milliseconds(timeoutMs + 50), [&] { return job->done; }))
    {
        err = "timeout";
        return false;
    }
    out   = std::move(job->out);
    err   = job->err;
    total = job->total;
    return job->ok;
}

bool read_range(const std::string& url,
                std::uint64_t      offset,
                std::uint64_t      length,
                std::string&       out,
                std::uint64_t&     total,
                int                timeoutMs,
                std::string&       err) {
    return run_job(url, true, offset, length, out, total, timeoutMs, err);
}

bool http_get(const std::string& url,
              std::string&       out,
              int                timeoutMs,
              std::size_t        maxBytes,
              std::string&       err) {
    std::uint64_t total = 0;
    return run_job(url, false, 0, maxBytes, out, total, timeoutMs, err);
}

#elif defined(NETFETCH_CURL)

namespace {

// The few libcurl symbols and constants used here. They are part of the
// stable libcurl ABI, so no curl headers are needed at build time.
using CURL     = void;
using EasyInit = CURL* (*) ();
using EasySet  = int (*)(CURL*, int, ...);
using EasyRun  = int (*)(CURL*);
using EasyInfo = int (*)(CURL*, int, ...);
using EasyErr  = const char* (*) (int);
using EasyRst  = void (*)(CURL*);

constexpr int OPT_WRITEDATA      = 10001;
constexpr int OPT_URL            = 10002;
constexpr int OPT_RANGE          = 10007;
constexpr int OPT_USERAGENT      = 10018;
constexpr int OPT_HEADERDATA     = 10029;
constexpr int OPT_WRITEFUNCTION  = 20011;
constexpr int OPT_HEADERFUNCTION = 20079;
constexpr int OPT_FOLLOWLOCATION = 52;
constexpr int OPT_MAXREDIRS      = 68;
constexpr int OPT_NOSIGNAL       = 99;
constexpr int OPT_TIMEOUT_MS     = 155;
constexpr int OPT_CONNECTTIMEOUT_MS = 156;
constexpr int INFO_RESPONSE_CODE = 0x200002;
constexpr int CURLE_WRITE_ERROR  = 23;

struct Curl {
    EasyInit init = nullptr;
    EasySet  set  = nullptr;
    EasyRun  run  = nullptr;
    EasyInfo info = nullptr;
    EasyErr  error = nullptr;
    EasyRst  reset = nullptr;
    CURL*    handle = nullptr;
    bool     loaded = false, tried = false;

    bool load() {
        if (tried)
            return loaded;
        tried = true;
        const char* names[] = {"libcurl.so.4", "libcurl.so", "libcurl-gnutls.so.4",
                               "libcurl.4.dylib", "libcurl.dylib", "/usr/lib/libcurl.4.dylib"};
        void* lib = nullptr;
        for (const char* n : names)
            if ((lib = dlopen(n, RTLD_NOW | RTLD_LOCAL)))
                break;
        if (!lib)
            return false;
        init  = reinterpret_cast<EasyInit>(dlsym(lib, "curl_easy_init"));
        set   = reinterpret_cast<EasySet>(dlsym(lib, "curl_easy_setopt"));
        run   = reinterpret_cast<EasyRun>(dlsym(lib, "curl_easy_perform"));
        info  = reinterpret_cast<EasyInfo>(dlsym(lib, "curl_easy_getinfo"));
        error = reinterpret_cast<EasyErr>(dlsym(lib, "curl_easy_strerror"));
        reset = reinterpret_cast<EasyRst>(dlsym(lib, "curl_easy_reset"));
        loaded = init && set && run && info && error && reset && (handle = init());
        return loaded;
    }
};

Curl& curl() {
    static Curl c;
    return c;
}

struct Transfer {
    std::string*  out;
    std::uint64_t length;
    std::uint64_t total = 0;
    long          status = 0;
};

std::size_t on_header(char* p, std::size_t sz, std::size_t n, void* user) {
    auto&       t = *static_cast<Transfer*>(user);
    std::string line(p, sz * n);
    if (line.rfind("HTTP/", 0) == 0)  // new response (e.g. after a redirect)
    {
        t.total = 0;
        t.out->clear();
    }
    std::string lower = line;
    std::transform(lower.begin(), lower.end(), lower.begin(),
                   [](unsigned char c) { return char(std::tolower(c)); });
    if (lower.rfind("content-range:", 0) == 0)
        t.total = content_range_total(line);
    else if (lower.rfind("content-length:", 0) == 0 && t.total == 0)
        t.total = std::strtoull(line.c_str() + 15, nullptr, 10);
    return sz * n;
}

std::size_t on_data(char* p, std::size_t sz, std::size_t n, void* user) {
    auto&       t    = *static_cast<Transfer*>(user);
    std::size_t size = sz * n;
    std::size_t keep = std::size_t(std::min<std::uint64_t>(size, t.length - t.out->size()));
    t.out->append(p, keep);
    // Stop as soon as enough bytes arrived (a server ignoring Range for the
    // header request would otherwise send the whole file)
    return t.out->size() >= t.length ? (keep == size ? size : 0) : size;
}

std::mutex& curl_mutex() {
    static std::mutex m;
    return m;
}

}  // namespace

bool read_range(const std::string& url,
                std::uint64_t      offset,
                std::uint64_t      length,
                std::string&       out,
                std::uint64_t&     total,
                int                timeoutMs,
                std::string&       err) {
    std::lock_guard<std::mutex> lk(curl_mutex());
    out.clear();
    total = 0;
    if (length == 0)
        return true;

    Curl& c = curl();
    if (!c.load())
    {
        err = "libcurl is not available on this system";
        return false;
    }

    Transfer    t{&out, length};
    std::string range = range_header(offset, length).substr(6);  // "a-b"

    c.reset(c.handle);  // keeps the connection cache
    c.set(c.handle, OPT_URL, url.c_str());
    c.set(c.handle, OPT_RANGE, range.c_str());
    c.set(c.handle, OPT_USERAGENT, "HuanShen-EngineKnowledge/1.0");
    c.set(c.handle, OPT_FOLLOWLOCATION, 1L);
    c.set(c.handle, OPT_MAXREDIRS, 5L);
    c.set(c.handle, OPT_NOSIGNAL, 1L);
    c.set(c.handle, OPT_TIMEOUT_MS, long(std::max(timeoutMs, 1)));
    c.set(c.handle, OPT_CONNECTTIMEOUT_MS, long(std::max(timeoutMs, 1)));
    c.set(c.handle, OPT_HEADERFUNCTION, &on_header);
    c.set(c.handle, OPT_HEADERDATA, &t);
    c.set(c.handle, OPT_WRITEFUNCTION, &on_data);
    c.set(c.handle, OPT_WRITEDATA, &t);

    int rc = c.run(c.handle);
    c.info(c.handle, INFO_RESPONSE_CODE, &t.status);

    if (rc != 0 && !(rc == CURLE_WRITE_ERROR && out.size() >= length))
    {
        err = c.error(rc);
        return false;
    }
    if (t.status == 200 && offset != 0)
    {
        err = "server does not support HTTP Range requests";
        return false;
    }
    if (t.status != 206 && t.status != 200)
    {
        err = "HTTP status " + std::to_string(t.status);
        return false;
    }
    total = t.total;
    return true;
}

bool http_get(const std::string& url,
              std::string&       out,
              int                timeoutMs,
              std::size_t        maxBytes,
              std::string&       err) {
    std::lock_guard<std::mutex> lk(curl_mutex());
    out.clear();
    if (maxBytes == 0)
        return true;

    Curl& c = curl();
    if (!c.load())
    {
        err = "libcurl is not available on this system";
        return false;
    }

    Transfer t{&out, maxBytes};

    c.reset(c.handle);  // keeps the Keep-Alive connection cache
    c.set(c.handle, OPT_URL, url.c_str());
    c.set(c.handle, OPT_USERAGENT, "HuanShen-CloudEGTB/1.0");
    c.set(c.handle, OPT_FOLLOWLOCATION, 1L);
    c.set(c.handle, OPT_MAXREDIRS, 5L);
    c.set(c.handle, OPT_NOSIGNAL, 1L);
    c.set(c.handle, OPT_TIMEOUT_MS, long(std::max(timeoutMs, 1)));
    c.set(c.handle, OPT_CONNECTTIMEOUT_MS, long(std::max(timeoutMs, 1)));
    c.set(c.handle, OPT_HEADERFUNCTION, &on_header);
    c.set(c.handle, OPT_HEADERDATA, &t);
    c.set(c.handle, OPT_WRITEFUNCTION, &on_data);
    c.set(c.handle, OPT_WRITEDATA, &t);

    int rc = c.run(c.handle);
    c.info(c.handle, INFO_RESPONSE_CODE, &t.status);

    if (rc != 0 && !(rc == CURLE_WRITE_ERROR && out.size() >= maxBytes))
    {
        err = c.error(rc);
        return false;
    }
    if (t.status != 200)
    {
        err = "HTTP status " + std::to_string(t.status);
        return false;
    }
    return true;
}

#else

bool read_range(const std::string&, std::uint64_t, std::uint64_t, std::string& out,
                std::uint64_t& total, int, std::string& err) {
    out.clear();
    total = 0;
    err   = "remote books are not supported on this platform";
    return false;
}

bool http_get(const std::string&, std::string& out, int, std::size_t, std::string& err) {
    out.clear();
    err = "HTTP requests are not supported on this platform";
    return false;
}

#endif

}  // namespace Stockfish::NetFetch
