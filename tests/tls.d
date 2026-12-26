/// HTTPS tests: a small OpenSSL client for edge cases, and libcurl.
module tests.tls;

import core.atomic : atomicLoad, atomicStore;
import core.stdc.errno : errno, EINTR;
import core.thread : Thread;
import core.time : dur, Duration, MonoTime;
import std.conv : parse, text, to;
import std.socket;
import std.stdio;
import std.string : indexOf, toLower;
import ddhttpd;

int failures;
ushort port;

/// Record a failure unless cond holds.
void check(bool cond, lazy string msg, string file = __FILE__, size_t line = __LINE__)
{
    if (cond == false)
    {
        writefln("  FAIL [%s:%s]: %s", file, line, msg);
        failures++;
    }
}

// Client side of OpenSSL, only what these tests use
extern (C) nothrow @nogc
{
    struct SSL_CTX;
    struct SSL;
    struct SSL_METHOD;
    const(SSL_METHOD)* TLS_client_method();
    SSL_CTX* SSL_CTX_new(const(SSL_METHOD)* method);
    SSL* SSL_new(SSL_CTX* ctx);
    void SSL_free(SSL* ssl);
    int SSL_set_fd(SSL* ssl, int fd);
    int SSL_connect(SSL* ssl);
    int SSL_read(SSL* ssl, void* buf, int num);
    int SSL_write(SSL* ssl, const(void)* buf, int num);
    int SSL_get_error(const(SSL)* ssl, int ret);
    int SSL_key_update(SSL* ssl, int type);
    int SSL_do_handshake(SSL* ssl);
}

enum int SSL_ERROR_WANT_READ  = 2;
enum int SSL_ERROR_WANT_WRITE = 3;
enum int SSL_ERROR_SYSCALL    = 5;
enum int SSL_KEY_UPDATE_REQUESTED = 1;

__gshared SSL_CTX* clientContext;

/// Self-signed EC certificate for localhost and 127.0.0.1, valid until 2126.
immutable string CERT_PEM = `-----BEGIN CERTIFICATE-----
MIIBmjCCAUGgAwIBAgIUHqkUB/7YrcwQzoRgYyB5staJmKwwCgYIKoZIzj0EAwIw
FDESMBAGA1UEAwwJbG9jYWxob3N0MCAXDTI2MTIxMTE4MjIyMFoYDzIxMjYxMTE3
MTgyMjIwWjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjOPQIBBggqhkjO
PQMBBwNCAAQ6V/asZOF95jBGx1mE9WSCdV57Jb44ITV1wpo+S2/67FIUduxIqQtG
zND2RLGBxuRxezrcon2ZGBn7m63AMALWo28wbTAdBgNVHQ4EFgQUkL61Aj7IQVFV
ghXKhfgD8C2f9DkwHwYDVR0jBBgwFoAUkL61Aj7IQVFVghXKhfgD8C2f9DkwDwYD
VR0TAQH/BAUwAwEB/zAaBgNVHREEEzARgglsb2NhbGhvc3SHBH8AAAEwCgYIKoZI
zj0EAwIDRwAwRAIgB2zvbP3RXCMiU9IJYckBX/c+tcOn1U3bs0fpuisl8EQCIGlH
5gAnQnBRWUG9Rj3JYZQtVdgHcavpMPW8DU/CvZFN
-----END CERTIFICATE-----
`;

/// Private key of CERT_PEM. Test only, never trust it.
immutable string KEY_PEM = `-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgFRA8kemfOTLdXlrI
KjDrihi0k89MNiVatIxViQEauNmhRANCAAQ6V/asZOF95jBGx1mE9WSCdV57Jb44
ITV1wpo+S2/67FIUduxIqQtGzND2RLGBxuRxezrcon2ZGBn7m63AMALW
-----END PRIVATE KEY-----
`;

/// Parsed response.
struct Response
{
    int status;
    string[string] headers; /// Lowercased names
    string body_;
    bool eof; /// Connection closed before a full response arrived
}

/// Blocking TLS client connection with a read buffer.
struct Client
{
    Socket sock;
    SSL* ssl;
    ubyte[] buf;

    /// Connect and complete the handshake. ok is false if the handshake failed.
    static Client open(out bool ok)
    {
        Client c;
        c.sock = new TcpSocket(new InternetAddress("127.0.0.1", port));
        c.sock.setOption(SocketOptionLevel.SOCKET, SocketOption.RCVTIMEO, dur!"seconds"(3));
        c.ssl = SSL_new(clientContext);
        SSL_set_fd(c.ssl, cast(int)c.sock.handle);
        MonoTime until = MonoTime.currTime + dur!"seconds"(3);
        int r;
        while ((r = SSL_connect(c.ssl)) != 1 && c.retry(r, until)) {}
        ok = r == 1;
        return c;
    }

    /// Connect, failing the test if the handshake does not complete.
    static Client open()
    {
        bool ok;
        Client c = open(ok);
        check(ok, "TLS handshake failed");
        return c;
    }

    /// Whether a failed call returning r may be retried before until.
    bool retry(int r, MonoTime until)
    {
        // The server's collections signal this thread too, and a receive
        // timeout looks the same as an interrupted call
        int err = SSL_get_error(ssl, r);
        bool again = err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE ||
            (err == SSL_ERROR_SYSCALL && errno == EINTR);
        return again && MonoTime.currTime < until;
    }

    /// Send all of data.
    void send(const(void)[] data)
    {
        MonoTime until = MonoTime.currTime + dur!"seconds"(5);
        while (data.length)
        {
            int len = data.length > 1 << 20 ? 1 << 20 : cast(int)data.length;
            int n = SSL_write(ssl, data.ptr, len);
            if (n > 0)
                data = data[n .. $];
            else if (retry(n, until) == false)
                return;
        }
    }

    /// Read more input. False on end of stream or timeout.
    bool fill()
    {
        ubyte[16384] tmp;
        MonoTime until = MonoTime.currTime + dur!"seconds"(3);
        while (true)
        {
            int n = SSL_read(ssl, tmp.ptr, cast(int)tmp.length);
            if (n > 0)
            {
                buf ~= tmp[0 .. n];
                return true;
            }
            if (retry(n, until) == false)
                return false;
        }
    }

    /// Read one response with a Content-Length or chunked body.
    Response read()
    {
        Response r;
        ptrdiff_t end;
        while ((end = indexOf(cast(char[])buf, "\r\n\r\n")) < 0)
            if (fill() == false)
            {
                r.eof = true;
                return r;
            }

        string[] lines = (cast(char[])buf[0 .. end]).idup.splitLines;
        buf = buf[end + 4 .. $];
        r.status = to!int(lines[0][9 .. 12]);
        foreach (string l; lines[1 .. $])
        {
            ptrdiff_t colon = indexOf(l, ':');
            r.headers[toLower(l[0 .. colon])] = l[colon + 2 .. $];
        }
        if (r.status < 200)
            return r;

        if (r.headers.get("transfer-encoding", "") == "chunked")
        {
            while (true)
            {
                ptrdiff_t eol;
                while ((eol = indexOf(cast(char[])buf, "\r\n")) < 0)
                    if (fill() == false)
                    {
                        r.eof = true;
                        return r;
                    }
                char[] line = cast(char[])buf[0 .. eol];
                size_t size = parse!size_t(line, 16);
                buf = buf[eol + 2 .. $];
                if (need(size + 2) == false)
                {
                    r.eof = true;
                    return r;
                }
                r.body_ ~= cast(char[])buf[0 .. size];
                buf = buf[size + 2 .. $];
                if (size == 0)
                    return r;
            }
        }

        size_t len = to!size_t(r.headers.get("content-length", "0"));
        if (need(len) == false)
        {
            r.eof = true;
            return r;
        }
        r.body_ = (cast(char[])buf[0 .. len]).idup;
        buf = buf[len .. $];
        return r;
    }

    /// Wait until n bytes are buffered. False if the stream ended first.
    bool need(size_t n)
    {
        while (buf.length < n)
            if (fill() == false)
                return false;
        return true;
    }

    void close()
    {
        SSL_free(ssl);
        sock.close();
    }
}

/// Split s on CRLF.
string[] splitLines(string s)
{
    import std.array : split;
    return s.split("\r\n");
}

void testKeepAlive()
{
    writeln("test: keep-alive over TLS");
    Client c = Client.open();
    scope(exit) c.close();
    foreach (i; 0 .. 3)
    {
        c.send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
        Response r = c.read();
        check(r.status == 200 && r.body_ == "hello", text("request ", i, ": ", r));
    }
}

void testPipelineFlood()
{
    // One write bigger than the server's read buffer, so requests stay
    // buffered inside OpenSSL where poll cannot see them
    writeln("test: pipelined flood over TLS");
    enum COUNT = 500;
    Client c = Client.open();
    scope(exit) c.close();
    char[] all;
    foreach (i; 0 .. COUNT)
        all ~= text("GET /n?i=", i, " HTTP/1.1\r\nHost: t\r\n\r\n");
    c.send(all);
    foreach (i; 0 .. COUNT)
    {
        Response r = c.read();
        if (r.status != 200 || r.body_ != text(i))
        {
            check(false, text("response ", i, ": ", r));
            return;
        }
    }
}

void testLargeEcho()
{
    writeln("test: large bodies over TLS");
    Client c = Client.open();
    scope(exit) c.close();
    char[] data = new char[](3 * 1024 * 1024);
    foreach (i, ref char ch; data)
        ch = cast(char)('a' + i % 23);
    c.send(text("POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: ", data.length, "\r\n\r\n"));
    c.send(data);
    Response r = c.read();
    check(r.status == 200 && r.body_ == data, text("echo failed, got ", r.body_.length, " bytes"));
}

void testStreaming()
{
    writeln("test: streaming over TLS");
    Client c = Client.open();
    scope(exit) c.close();
    c.send("GET /stream HTTP/1.1\r\nHost: t\r\n\r\n");
    Response r = c.read();
    check(r.headers.get("transfer-encoding", "") == "chunked", "stream not chunked");
    check(r.eof == false && r.body_.length == 100_000, text("stream body ", r.body_.length, " bytes"));
    c.send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
    r = c.read();
    check(r.status == 200 && r.body_ == "hello", "keep-alive after stream failed");
}

void testStreamBody()
{
    writeln("test: streamed request bodies");
    Client c = Client.open();
    scope(exit) c.close();
    // Sizes around TLS records and the read buffer of the server
    foreach (size_t size; [1, 5001, 12_288, 16_384, 500_000])
    {
        char[] data = new char[](size);
        size_t sum;
        foreach (i, ref char ch; data)
        {
            ch = cast(char)('a' + i * 7 % 26);
            sum = sum * 31 + ch;
        }
        c.send(text("POST /upload HTTP/1.1\r\nHost: t\r\nContent-Length: ", size, "\r\n\r\n", data));
        Response r = c.read();
        check(r.status == 200 && r.body_ == text(size, " ", sum), text(size, " bytes: ", r));
    }
}

void testWebSocket()
{
    writeln("test: websocket over TLS");
    Client c = Client.open();
    scope(exit) c.close();
    c.send("GET /ws HTTP/1.1\r\nHost: t\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" ~
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
    Response r = c.read();
    check(r.status == 101, text("upgrade refused: ", r));

    foreach (string msg; ["hi", "second message"])
    {
        ubyte[4] mask = [1, 2, 3, 4];
        ubyte[] frame = cast(ubyte[])[0x81, 0x80 | msg.length] ~ mask[];
        foreach (i, char ch; msg)
            frame ~= cast(ubyte)(ch ^ mask[i & 3]);
        c.send(frame);
        if (c.need(2 + msg.length) == false)
        {
            check(false, "no echo frame");
            return;
        }
        check(c.buf[0] == 0x81 && cast(char[])c.buf[2 .. 2 + msg.length] == msg,
            text("bad echo ", c.buf));
        c.buf = c.buf[2 + msg.length .. $];
    }
}

void testPlainOnTlsPort()
{
    writeln("test: plain HTTP on the TLS port");
    Socket s = new TcpSocket(new InternetAddress("127.0.0.1", port));
    s.setOption(SocketOptionLevel.SOCKET, SocketOption.RCVTIMEO, dur!"seconds"(3));
    s.send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
    ubyte[512] tmp;
    ptrdiff_t n;
    do
        n = s.receive(tmp[]);
    while (n < 0 && errno == EINTR);
    check(n <= 0 || tmp[0] == 0x15, text("expected a close or TLS alert, got ", tmp[0 .. n]));
    s.close();

    Client c = Client.open();
    scope(exit) c.close();
    c.send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
    check(c.read().status == 200, "server broken after plain request");
}

void testHandshakeTimeout()
{
    writeln("test: idle before handshake");
    Socket s = new TcpSocket(new InternetAddress("127.0.0.1", port));
    s.setOption(SocketOptionLevel.SOCKET, SocketOption.RCVTIMEO, dur!"seconds"(5));
    MonoTime start = MonoTime.currTime;
    ubyte[16] tmp;
    ptrdiff_t n;
    do
        n = s.receive(tmp[]);
    while (n < 0 && errno == EINTR);
    check(n == 0 && MonoTime.currTime - start < dur!"seconds"(4), "silent client not dropped");
    s.close();
}

void testCurl()
{
    import std.net.curl : HTTP;

    writeln("test: libcurl over TLS");
    HTTP http = HTTP(text("https://127.0.0.1:", port, "/"));
    http.verifyPeer = false;
    http.verifyHost = false;
    char[] body_;
    http.onReceive = (ubyte[] data) { body_ ~= cast(char[])data; return data.length; };
    http.perform();
    check(http.statusLine.code == 200 && body_ == "hello", text("curl got ", http.statusLine, " ", body_));
}

void testBadFiles()
{
    writeln("test: unreadable certificate");
    bool threw;
    try
        new HTTPServer().tls("missing-cert.pem", "missing-key.pem");
    catch (Exception)
        threw = true;
    check(threw, "tls() accepted missing files");
}

void testKeyUpdateFlood()
{
    writeln("test: key update flood");
    Client flood = Client.open();
    shared bool stop;
    Thread t = new Thread({
        MonoTime until = MonoTime.currTime + dur!"seconds"(3);
        while (atomicLoad(stop) == false && MonoTime.currTime < until)
        {
            SSL_key_update(flood.ssl, SSL_KEY_UPDATE_REQUESTED);
            int r = SSL_do_handshake(flood.ssl);
            if (r != 1 && flood.retry(r, until) == false)
                return;
        }
    });
    t.start();
    Thread.sleep(dur!"msecs"(200));
    MonoTime begin = MonoTime.currTime;
    Client c = Client.open();
    c.send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
    check(c.read().status == 200, "no answer during the flood");
    Duration took = MonoTime.currTime - begin;
    check(took < dur!"seconds"(1), text("answer took ", took));
    atomicStore(stop, true);
    c.close();
    t.join();
    flood.close();
}

void main()
{
    import std.file : mkdirRecurse, rmdirRecurse, tempDir, write;
    import std.path : buildPath;
    import std.process : thisProcessID;

    version (Posix)
    {
        // The test client writes through OpenSSL's own socket calls
        import core.sys.posix.signal : signal, SIGPIPE, SIG_IGN;
        signal(SIGPIPE, SIG_IGN);
    }

    string dir = buildPath(tempDir, text("ddhttpd-tls-", thisProcessID));
    mkdirRecurse(dir);
    scope(exit) rmdirRecurse(dir);
    string certFile = buildPath(dir, "cert.pem");
    string keyFile = buildPath(dir, "key.pem");
    write(certFile, CERT_PEM);
    write(keyFile, KEY_PEM);

    clientContext = SSL_CTX_new(TLS_client_method());

    HTTPServer server = new HTTPServer()
        .tls(certFile, keyFile)
        .connectionTimeout(2)
        .requestCheck((ref HTTPRequest req)
        {
            if (req.path != "/upload")
                return true;
            size_t sum, size;
            bool waited;
            req.maxUploadSize(0);
            req.streamBody((const(ubyte)[] data)
            {
                waited = waited == false;
                if (waited)
                    return STREAM_WAIT;
                size_t n = data.length < 5001 ? data.length : 5001;
                foreach (ubyte b; data[0 .. n])
                    sum = sum * 31 + b;
                size += n;
                return n;
            },
            (ref HTTPRequest r)
            {
                r.reply(200, HTTPReply.copyBuffer(text(size, " ", sum)), "text/plain");
            });
            return true;
        })
        .get("/", (ref HTTPRequest req)
        {
            req.reply(200, HTTPReply.staticBuffer("hello"), "text/plain");
        })
        .get("/n", (ref HTTPRequest req)
        {
            req.reply(200, HTTPReply.copyBuffer(req.query("i")), "text/plain");
        })
        .post("/echo", (ref HTTPRequest req)
        {
            req.reply(200, HTTPReply.copyBuffer(req.payload), "application/octet-stream");
        })
        .get("/stream", (ref HTTPRequest req)
        {
            size_t sent;
            bool waited;
            req.replyStream(200, (ubyte[] buf)
            {
                waited = waited == false;
                if (waited)
                    return STREAM_WAIT;
                size_t n = 100_000 - sent < 9000 ? 100_000 - sent : 9000;
                buf[0 .. n] = 'q';
                sent += n;
                return cast(ptrdiff_t)n;
            }, "text/plain");
        })
        .websocket("/ws", (WebSocketConnection ws)
        {
            while (true)
            {
                WebSocketMessage msg = ws.receive();
                if (msg.opcode == WebSocketOpcode.close)
                    return;
                ws.sendText(msg.text);
            }
        });

    server.start("127.0.0.1", 0);
    scope(exit) server.stop();
    port = server.port();
    writefln("TLS tests (server on port %d)", port);

    testKeepAlive();
    testPipelineFlood();
    testLargeEcho();
    testStreaming();
    testStreamBody();
    testWebSocket();
    testPlainOnTlsPort();
    testHandshakeTimeout();
    testKeyUpdateFlood();
    testCurl();
    testBadFiles();

    writeln();
    if (failures > 0)
    {
        writefln("%d check(s) FAILED", failures);
        import core.stdc.stdlib : exit;
        exit(1);
    }
    writeln("All tests passed.");
}
