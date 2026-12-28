/// Protocol conformance tests over raw sockets, for what curl will not send.
module tests.protocol;

import core.thread : Thread;
import core.time : Duration, dur, MonoTime;
import std.algorithm.searching : canFind;
import std.conv : text, to;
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

/// Parsed response.
struct Response
{
    int status;
    string[string] headers; /// Lowercased names
    string body_;
    bool eof; /// Connection closed before a full response arrived
}

/// Raw client connection with a read buffer.
struct Client
{
    Socket sock;
    ubyte[] buf;

    /// Connect to the test server on p.
    static Client open(ushort p = port)
    {
        Client c;
        c.sock = new TcpSocket(new InternetAddress("127.0.0.1", p));
        c.sock.setOption(SocketOptionLevel.SOCKET, SocketOption.RCVTIMEO, dur!"seconds"(3));
        return c;
    }

    /// Send all of data.
    void send(const(char)[] data)
    {
        while (data.length)
        {
            ptrdiff_t n = sock.send(data);
            if (n <= 0)
                return;
            data = data[n .. $];
        }
    }

    /// Read more input. False on end of stream or timeout.
    bool fill()
    {
        import core.stdc.errno : errno, EINTR;

        ubyte[4096] tmp;
        ptrdiff_t n;
        // A receive with SO_RCVTIMEO set is not restarted after a signal, and
        // the server's collections signal every thread of this process
        do
            n = sock.receive(tmp[]);
        while (n < 0 && errno == EINTR);
        if (n <= 0)
            return false;
        buf ~= tmp[0 .. n];
        return true;
    }

    /// Read one response. HEAD responses carry no body.
    Response read(bool head = false)
    {
        Response r;
        ptrdiff_t end;
        while ((end = indexOf(cast(char[])buf, "\r\n\r\n")) < 0)
            if (fill() == false)
            {
                r.eof = true;
                return r;
            }

        string[] lines = splitLines((cast(char[])buf[0 .. end]).idup);
        buf = buf[end + 4 .. $];
        r.status = to!int(lines[0][9 .. 12]);
        foreach (string l; lines[1 .. $])
        {
            ptrdiff_t colon = indexOf(l, ':');
            r.headers[toLower(l[0 .. colon])] = l[colon + 1 .. $].stripLeft;
        }

        if (head || r.status < 200 || r.status == 204 || r.status == 304)
            return r;
        if (r.headers.get("transfer-encoding", "") == "chunked")
        {
            readChunked(r);
            return r;
        }
        if ("content-length" !in r.headers)
        {
            // Body runs until the server closes
            while (fill()) {}
            r.body_ = (cast(char[])buf).idup;
            buf = null;
            return r;
        }
        size_t len = to!size_t(r.headers["content-length"]);
        while (buf.length < len)
            if (fill() == false)
            {
                r.eof = true;
                return r;
            }
        r.body_ = (cast(char[])buf[0 .. len]).idup;
        buf = buf[len .. $];
        return r;
    }

    /// Decode a chunked body into r, setting r.eof if it ends early.
    void readChunked(ref Response r)
    {
        import std.conv : parse;

        while (true)
        {
            ptrdiff_t eol;
            while ((eol = indexOf(cast(char[])buf, "\r\n")) < 0)
                if (fill() == false)
                {
                    r.eof = true;
                    return;
                }
            char[] line = cast(char[])buf[0 .. eol];
            size_t size = parse!size_t(line, 16);
            buf = buf[eol + 2 .. $];
            if (size == 0)
            {
                // No trailers expected, just the final CRLF
                while (buf.length < 2)
                    if (fill() == false)
                    {
                        r.eof = true;
                        return;
                    }
                buf = buf[2 .. $];
                return;
            }
            while (buf.length < size + 2)
                if (fill() == false)
                {
                    r.eof = true;
                    return;
                }
            r.body_ ~= cast(char[])buf[0 .. size];
            buf = buf[size + 2 .. $];
        }
    }

    /// Whether the server closed the connection, waiting up to the receive timeout.
    bool closed()
    {
        while (fill()) {}
        return true;
    }

    /// Whether the server closed, given no response was expected.
    bool closedSilently()
    {
        size_t before = buf.length;
        return fill() == false && buf.length == before;
    }

    void close() { sock.close(); }
}

string[] splitLines(string s)
{
    import std.array : split;
    return s.split("\r\n");
}

string stripLeft(string s)
{
    while (s.length && (s[0] == ' ' || s[0] == '\t'))
        s = s[1 .. $];
    return s;
}

/// Send request alone on a fresh connection and read the response.
Response exchange(const(char)[] request)
{
    Client c = Client.open();
    scope(exit) c.close();
    c.send(request);
    return c.read();
}

void testKeepAlive()
{
    writeln("test: keep-alive");
    Client c = Client.open();
    scope(exit) c.close();
    foreach (i; 0 .. 3)
    {
        c.send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
        Response r = c.read();
        check(r.status == 200 && r.body_ == "hello", text("request ", i, ": ", r));
        check("connection" !in r.headers, "unexpected Connection header");
        check("date" in r.headers && r.headers["date"].length == 29, "missing or bad Date");
    }
}

void testPipelining()
{
    writeln("test: pipelining");
    Client c = Client.open();
    scope(exit) c.close();
    c.send("GET / HTTP/1.1\r\nHost: t\r\n\r\n" ~
        "POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 3\r\n\r\nabc" ~
        "GET /query?a=1&b=x+y%21 HTTP/1.1\r\nHost: t\r\n\r\n");
    Response r1 = c.read();
    Response r2 = c.read();
    Response r3 = c.read();
    check(r1.body_ == "hello", text("first: ", r1));
    check(r2.body_ == "abc", text("second: ", r2));
    check(r3.body_ == "1|x y!", text("third: ", r3));
}

void testHTTP10()
{
    writeln("test: HTTP/1.0");
    {
        Client c = Client.open();
        scope(exit) c.close();
        c.send("GET / HTTP/1.0\r\n\r\n");
        Response r = c.read();
        check(r.status == 200 && r.body_ == "hello", text(r));
        check(r.headers.get("connection", "") == "close", "expected Connection: close");
        check(c.closed(), "expected close");
    }
    {
        Client c = Client.open();
        scope(exit) c.close();
        foreach (i; 0 .. 2)
        {
            c.send("GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n");
            Response r = c.read();
            check(r.status == 200, text(r));
            check(r.headers.get("connection", "") == "keep-alive", "expected Connection: keep-alive");
        }
    }
}

void testConnectionClose()
{
    writeln("test: Connection: close");
    Client c = Client.open();
    scope(exit) c.close();
    c.send("GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n");
    Response r = c.read();
    check(r.status == 200, text(r));
    check(r.headers.get("connection", "") == "close", "expected Connection: close");
    check(c.closed(), "expected close");
}

void testHead()
{
    writeln("test: HEAD");
    Client c = Client.open();
    scope(exit) c.close();
    c.send("HEAD /head HTTP/1.1\r\nHost: t\r\n\r\nGET / HTTP/1.1\r\nHost: t\r\n\r\n");
    Response r = c.read(true);
    check(r.status == 200, text(r));
    check(r.headers.get("content-length", "") == "5", "expected Content-Length of the omitted body");
    Response r2 = c.read();
    check(r2.body_ == "hello", text("body leaked into the next response: ", r2));
}

void testChunked()
{
    writeln("test: chunked body");
    Response r = exchange("POST /echo HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n" ~
        "5\r\nhello\r\n7;ext=x\r\n, world\r\n0\r\nTrailer: y\r\n\r\n");
    check(r.status == 200 && r.body_ == "hello, world", text(r));

    // One byte at a time
    Client c = Client.open();
    scope(exit) c.close();
    string req = "POST /echo HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n" ~
        "3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n";
    foreach (char ch; req)
    {
        c.send([ch]);
        Thread.sleep(dur!"msecs"(1));
    }
    r = c.read();
    check(r.status == 200 && r.body_ == "abcde", text("byte by byte: ", r));

    r = exchange("POST /echo HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\nxyz\r\n");
    check(r.status == 400, text("bad chunk size: ", r));
}

void testLargeBody()
{
    writeln("test: large bodies both ways");
    enum SIZE = 3 * 1024 * 1024 + 7;
    char[] big = new char[](SIZE);
    foreach (i, ref char ch; big)
        ch = cast(char)('a' + i % 26);
    Client c = Client.open();
    scope(exit) c.close();
    c.send(text("POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: ", SIZE, "\r\n\r\n"));
    c.send(big);
    Response r = c.read();
    check(r.status == 200 && r.body_ == big, text("status ", r.status, ", length ", r.body_.length));

    c.send("GET /big HTTP/1.1\r\nHost: t\r\n\r\n");
    r = c.read();
    check(r.status == 200 && r.body_.length == 1024 * 1024, text("big reply length ", r.body_.length));
}

void testMalformed()
{
    writeln("test: malformed requests");
    struct Case { string req; int status; }
    Case[] cases = [
        Case("GET / HTTP/1.1\r\n\r\n", 400),                                      // no Host
        Case("GET /  HTTP/1.1\r\nHost: t\r\n\r\n", 400),                         // double space
        Case("GET / HTTP/1.1\nHost: t\r\n\r\n", 400),                             // bare LF
        Case("GET / HTTP/1.1\r\nHost : t\r\n\r\n", 400),                          // space before colon
        Case("GET / HTTP/1.1\r\nHost: t\r\n folded\r\n\r\n", 400),                // obs-fold
        Case("GET / HTTP/2.0\r\nHost: t\r\n\r\n", 505),
        Case("GET nope HTTP/1.1\r\nHost: t\r\n\r\n", 400),
        Case("POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n", 400),
        Case("POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\n", 400),
        Case("POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: -1\r\n\r\n", 400),
        Case("POST /echo HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: gzip\r\n\r\n", 501),
        Case("GET /a%00b HTTP/1.1\r\nHost: t\r\n\r\n", 400),
    ];
    foreach (ref Case cs; cases)
    {
        Client c = Client.open();
        scope(exit) c.close();
        c.send(cs.req);
        Response r = c.read();
        check(r.status == cs.status, text(cs.req.to!string, " -> ", r.status, ", expected ", cs.status));
        if (r.status >= 400)
            check(c.closed(), text("expected close after ", r.status));
    }
}

void testHeaderLimit()
{
    writeln("test: header size limit");
    char[] big = new char[](10_000);
    big[] = 'x';
    Response r = exchange(text("GET / HTTP/1.1\r\nHost: t\r\nX-Big: ", big, "\r\n\r\n"));
    check(r.status == 431, text("expected 431, got ", r.status));

    // Never-ending head
    Client c = Client.open();
    scope(exit) c.close();
    c.send(text("GET / HTTP/1.1\r\nX-Big: ", big));
    r = c.read();
    check(r.status == 431, text("unterminated: expected 431, got ", r.status));
}

void testExpectContinue()
{
    writeln("test: Expect: 100-continue");
    Client c = Client.open();
    scope(exit) c.close();
    c.send("POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 4\r\nExpect: 100-continue\r\n\r\n");
    Response interim = c.read();
    check(interim.status == 100, text("expected 100, got ", interim.status));
    c.send("data");
    Response r = c.read();
    check(r.status == 200 && r.body_ == "data", text(r));
}

void testUploadLimit()
{
    writeln("test: upload limit");
    HTTPServer limited = new HTTPServer()
        .maxUploadSize(8)
        .post("/echo", (ref HTTPRequest req)
        {
            req.reply(200, HTTPReply.copyBuffer(req.payload), "text/plain");
        });
    limited.start("127.0.0.1", 0);
    scope(exit) limited.stop();

    Client c = Client.open(limited.port);
    scope(exit) c.close();
    c.send("POST /echo HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n5\r\nworld\r\n0\r\n\r\n");
    Response r = c.read();
    check(r.status == 413, text("chunked: expected 413, got ", r.status));

    // Refused before the body is sent
    Client c2 = Client.open(limited.port);
    scope(exit) c2.close();
    c2.send("POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 100\r\nExpect: 100-continue\r\n\r\n");
    r = c2.read();
    check(r.status == 413, text("declared: expected 413, got ", r.status));
}

void testRouting()
{
    writeln("test: routing details");
    Response r = exchange("GET /hello%20world HTTP/1.1\r\nHost: t\r\n\r\n");
    check(r.status == 200 && r.body_ == "spaced", text("decoded path: ", r));
    r = exchange("GET http://t/query?a=abs HTTP/1.1\r\nHost: t\r\n\r\n");
    check(r.status == 200 && r.body_ == "abs|", text("absolute-form: ", r));
    r = exchange("\r\n\r\nGET / HTTP/1.1\r\nHost: t\r\n\r\n");
    check(r.status == 200, text("leading empty lines: ", r));
    r = exchange("GET /user/42 HTTP/1.1\r\nHost: t\r\n\r\n");
    check(r.status == 200 && r.body_ == "42", text("pattern route: ", r));
    r = exchange("GET /redirect HTTP/1.1\r\nHost: t\r\n\r\n");
    check(r.status == 302 && r.headers.get("location", "") == "/", text("redirect: ", r));
}

void testHandlerMisbehaviour()
{
    writeln("test: handler misbehaviour");
    Response r = exchange("GET /noreply HTTP/1.1\r\nHost: t\r\n\r\n");
    check(r.status == 500, text("no reply: expected 500, got ", r.status));
    r = exchange("GET /throw HTTP/1.1\r\nHost: t\r\n\r\n");
    check(r.status == 500, text("throw: expected 500, got ", r.status));
    r = exchange("GET /deny HTTP/1.1\r\nHost: t\r\n\r\n");
    check(r.status == 403 && r.body_.canFind("403 - &lt;b&gt;no&lt;/b&gt;"), text("escaped error page: ", r));
    r = exchange("GET /gone HTTP/1.1\r\nHost: t\r\n\r\n");
    check(r.status == 410 && r.body_.canFind("410 - Gone"), text("reason phrase page: ", r));
    r = exchange("GET /split HTTP/1.1\r\nHost: t\r\n\r\n");
    check(r.status == 500 && "x-evil" !in r.headers, text("header injection: ", r));

    Client c = Client.open();
    scope(exit) c.close();
    c.send("GET /refuse HTTP/1.1\r\nHost: t\r\n\r\n");
    check(c.closedSilently(), "refused request should close without a response");

    Client late = Client.open();
    scope(exit) late.close();
    late.send("GET /refuse-late HTTP/1.1\r\nHost: t\r\n\r\n");
    check(late.closedSilently(), "refuse after reply, through a copy, should drop the reply");
}

void testIdleTimeout()
{
    writeln("test: idle timeout");
    HTTPServer quick = new HTTPServer()
        .connectionTimeout(1)
        .get("/", (ref HTTPRequest req) { req.reply(200, HTTPReply.staticBuffer("ok"), "text/plain"); });
    quick.start("127.0.0.1", 0);
    scope(exit) quick.stop();

    Client c = Client.open(quick.port);
    scope(exit) c.close();
    MonoTime start = MonoTime.currTime;
    check(c.closedSilently(), "expected idle connection to be closed");
    Duration took = MonoTime.currTime - start;
    check(took >= dur!"msecs"(900) && took < dur!"msecs"(2500), text("closed after ", took));
}

void testMaxConnections()
{
    writeln("test: connection limit");
    HTTPServer one = new HTTPServer()
        .maxConnections(1)
        .get("/", (ref HTTPRequest req) { req.reply(200, HTTPReply.staticBuffer("ok"), "text/plain"); });
    one.start("127.0.0.1", 0);
    scope(exit) one.stop();

    Client first = Client.open(one.port);
    first.send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
    check(first.read().status == 200, "first connection not served");

    Client second = Client.open(one.port);
    scope(exit) second.close();
    second.sock.setOption(SocketOptionLevel.SOCKET, SocketOption.RCVTIMEO, dur!"msecs"(400));
    second.send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
    check(second.fill() == false, "second connection served past the limit");

    first.close();
    second.sock.setOption(SocketOptionLevel.SOCKET, SocketOption.RCVTIMEO, dur!"seconds"(3));
    check(second.read().status == 200, "second connection not served once a slot freed up");
}

/// Client frame with first header byte first (FIN, RSV, opcode), masked unless told.
ubyte[] wsFrame(ubyte first, const(ubyte)[] payload, bool masked = true)
{
    ubyte bit = masked ? 0x80 : 0;
    ubyte[] f = [first];
    if (payload.length < 126)
        f ~= cast(ubyte)(bit | payload.length);
    else
        f ~= [cast(ubyte)(bit | 126), cast(ubyte)(payload.length >> 8), cast(ubyte)payload.length];
    if (masked == false)
        return f ~ payload;

    ubyte[4] mask = [1, 2, 3, 4];
    f ~= mask[];
    foreach (size_t i, ubyte b; payload)
        f ~= cast(ubyte)(b ^ mask[i & 3]);
    return f;
}

/// Frame sent by the server.
struct Frame
{
    ubyte first;   /// FIN, RSV and opcode
    ubyte[] payload;
    bool eof;      /// Connection closed or quiet before a whole frame arrived
}

/// Read one server frame from c, short lengths only.
Frame readFrame(ref Client c)
{
    Frame f;
    while (c.buf.length < 2)
        if (c.fill() == false)
        {
            f.eof = true;
            return f;
        }
    size_t len = c.buf[1] & 0x7F;
    while (c.buf.length < 2 + len)
        if (c.fill() == false)
        {
            f.eof = true;
            return f;
        }
    f.first = c.buf[0];
    f.payload = c.buf[2 .. 2 + len].dup;
    c.buf = c.buf[2 + len .. $];
    return f;
}

/// Status code of close frame f, or 0 when f is something else.
int closeCode(Frame f)
{
    if (f.first != 0x88 || f.payload.length < 2)
        return 0;
    return f.payload[0] << 8 | f.payload[1];
}

/// Upgrade c to a WebSocket on path. False unless the server switched.
bool wsOpen(ref Client c, string path)
{
    c.send("GET " ~ path ~ " HTTP/1.1\r\nHost: t\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" ~
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
    Response r = c.read();
    return r.status == 101 &&
        r.headers.get("sec-websocket-accept", "") == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";
}

void testWebSocket()
{
    writeln("test: websocket echo");
    Client c = Client.open();
    scope(exit) c.close();
    check(wsOpen(c, "/ws/room1"), "upgrade failed");
    c.send(cast(char[])wsFrame(0x81, cast(const(ubyte)[])"hi"));
    Frame f = readFrame(c);
    check(f.first == 0x81 && f.payload == "room1:hi", text("unexpected echo ", f));
}

/// Send frames on a fresh WebSocket of server p, expect a close with code, then the end.
void expectClose(ushort p, const(ubyte)[] frames, int code, string what)
{
    Client c = Client.open(p);
    scope(exit) c.close();
    check(wsOpen(c, "/echo"), "upgrade failed");
    c.send(cast(const(char)[])frames);
    Frame f = readFrame(c);
    check(closeCode(f) == code, text(what, ": expected close ", code, ", got ", f));
    check(c.closed(), what ~ ": connection left open");
}

void testWebSocketLimits()
{
    writeln("test: websocket limits");
    HTTPServer server = new HTTPServer()
        .maxConnections(1)
        .maxWebSocketMessage(16)
        .webSocketTimeout(2)
        .websocket("/echo", (WebSocketConnection ws)
        {
            while (true)
            {
                WebSocketMessage msg = ws.receive();
                if (msg.opcode == WebSocketOpcode.close)
                    return;
                ws.sendBinary(msg.data);
            }
        });
    server.start("127.0.0.1", 0);
    scope(exit) server.stop();
    ushort p = server.port;
    const(ubyte)[] bytes(string s) { return cast(const(ubyte)[])s; }

    {
        // Fragments with a ping in between, at the size limit
        Client c = Client.open(p);
        scope(exit) c.close();
        check(wsOpen(c, "/echo"), "upgrade failed");
        c.send(cast(char[])(wsFrame(0x01, bytes("0123456")) ~ wsFrame(0x89, bytes("p")) ~
            wsFrame(0x80, bytes("789abcdef"))));
        Frame pong = readFrame(c);
        check(pong.first == 0x8A && pong.payload == "p", text("expected pong, got ", pong));
        Frame echo = readFrame(c);
        check(echo.first == 0x82 && echo.payload == "0123456789abcdef", text("bad echo ", echo));
        c.send(cast(char[])wsFrame(0x88, [0x03, 0xE8]));
        check(closeCode(readFrame(c)) == 1000, "close not echoed");
    }

    expectClose(p, wsFrame(0x82, new ubyte[](17)), 1009, "frame over the limit");
    expectClose(p, wsFrame(0x02, new ubyte[](10)) ~ wsFrame(0x80, new ubyte[](7)), 1009,
        "fragments over the limit");
    // Claims 2^62 bytes, which must not be allocated
    expectClose(p, [0x82, 0xFF, 0x40, 0, 0, 0, 0, 0, 0, 0], 1009, "huge length");
    expectClose(p, wsFrame(0x81, bytes("hi"), false), 1002, "unmasked frame");
    expectClose(p, wsFrame(0xC1, bytes("hi")), 1002, "reserved bit");
    expectClose(p, wsFrame(0x83, bytes("hi")), 1002, "unknown opcode");
    expectClose(p, wsFrame(0x09, bytes("hi")), 1002, "fragmented ping");
    expectClose(p, wsFrame(0x80, bytes("hi")), 1002, "stray continuation");
    expectClose(p, wsFrame(0x01, bytes("a")) ~ wsFrame(0x81, bytes("b")), 1002, "interleaved messages");
    expectClose(p, wsFrame(0x81, [0xC3, 0x28]), 1007, "invalid UTF-8");

    {
        // Silent peer: pinged at half the timeout, dropped at the timeout
        Client c = Client.open(p);
        scope(exit) c.close();
        check(wsOpen(c, "/echo"), "upgrade failed");
        MonoTime start = MonoTime.currTime;
        Frame ping = readFrame(c);
        check(ping.first == 0x89, text("expected ping, got ", ping));
        check(c.closedSilently(), "silent peer not dropped");
        Duration took = MonoTime.currTime - start;
        check(took >= dur!"msecs"(1800) && took < dur!"msecs"(2800), text("dropped after ", took));
    }

    {
        // An open WebSocket holds the only connection slot
        Client ws = Client.open(p);
        scope(exit) ws.close();
        check(wsOpen(ws, "/echo"), "upgrade failed");

        Client other = Client.open(p);
        scope(exit) other.close();
        other.sock.setOption(SocketOptionLevel.SOCKET, SocketOption.RCVTIMEO, dur!"msecs"(400));
        other.send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
        check(other.fill() == false, "served past the limit while a WebSocket is open");

        ws.send(cast(char[])wsFrame(0x88, [0x03, 0xE8]));
        check(closeCode(readFrame(ws)) == 1000, "close not echoed");
        other.sock.setOption(SocketOptionLevel.SOCKET, SocketOption.RCVTIMEO, dur!"seconds"(3));
        check(other.read().status == 404, "slot not released once the WebSocket closed");
    }
}

/// Streams whose done callback ran
shared int streamsDone;

/// Body produced by the /stream route for n bytes.
string streamPattern(size_t n)
{
    char[] s = new char[](n);
    foreach (i, ref char c; s)
        c = cast(char)('a' + i % 26);
    return cast(string)s;
}

/// Wait until streamsDone reaches count, up to a second.
bool streamsDoneReach(int count)
{
    import core.atomic : atomicLoad;

    MonoTime until = MonoTime.currTime + dur!"seconds"(1);
    while (atomicLoad(streamsDone) < count && MonoTime.currTime < until)
        Thread.sleep(dur!"msecs"(5));
    return atomicLoad(streamsDone) == count;
}

/// Stream n bytes of streamPattern, announcing the length when len is set and
/// returning STREAM_WAIT before every piece when wait is set.
/// Refuse through a copy of req, as a helper taking it by value would.
void refuseCopy(HTTPRequest req)
{
    req.refuse();
}

void streamRoute(ref HTTPRequest req)
{
    import core.atomic : atomicOp;
    import std.algorithm : min;

    size_t total = to!size_t(req.query("n"));
    bool announce = req.query("len") !is null;
    bool wait = req.query("wait") !is null;
    size_t sent;
    bool waited;
    req.replyStream(200, (ubyte[] buf)
    {
        if (wait && waited == false)
        {
            waited = true;
            return STREAM_WAIT;
        }
        waited = false;
        // Odd piece size, so pieces straddle the server's buffer
        size_t n = min(buf.length, total - sent, 7001);
        foreach (i; 0 .. n)
            buf[i] = cast(ubyte)('a' + (sent + i) % 26);
        sent += n;
        return cast(ptrdiff_t)n;
    }, "text/plain", announce ? cast(long)total : -1, () { atomicOp!"+="(streamsDone, 1); });
}

void testStreaming()
{
    writeln("test: streaming");
    int done;

    Response r = exchange("GET /stream?n=50000&len HTTP/1.1\r\nHost: t\r\n\r\n");
    check(r.headers.get("content-length", "") == "50000" && "transfer-encoding" !in r.headers,
        text("known length framing: ", r.headers));
    check(r.body_ == streamPattern(50000), "known length body differs");
    check(streamsDoneReach(++done), "done not called after known length stream");

    Client c = Client.open();
    scope(exit) c.close();
    c.send("GET /stream?n=100000&wait HTTP/1.1\r\nHost: t\r\n\r\n");
    r = c.read();
    check(r.headers.get("transfer-encoding", "") == "chunked" && "content-length" !in r.headers,
        text("chunked framing: ", r.headers));
    check(r.eof == false && r.body_ == streamPattern(100000), text("chunked body differs, ", r.body_.length));
    check(streamsDoneReach(++done), "done not called after chunked stream");
    c.send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
    r = c.read();
    check(r.status == 200 && r.body_ == "hello", "keep-alive after chunked stream failed");

    r = exchange("GET /stream?n=3000 HTTP/1.0\r\n\r\n");
    check(r.headers.get("connection", "") == "close" && "content-length" !in r.headers &&
        "transfer-encoding" !in r.headers, text("HTTP/1.0 framing: ", r.headers));
    check(r.body_ == streamPattern(3000), "HTTP/1.0 body differs");
    check(streamsDoneReach(++done), "done not called after HTTP/1.0 stream");

    c = Client.open();
    c.send("HEAD /stream?n=10&len HTTP/1.1\r\nHost: t\r\n\r\n");
    r = c.read(true);
    check(r.headers.get("content-length", "") == "10", "HEAD lost Content-Length");
    check(streamsDoneReach(++done), "done not called after HEAD");
    c.send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
    r = c.read();
    check(r.status == 200 && r.body_ == "hello", "HEAD on stream sent a body");

    foreach (string path; ["/stream/short", "/stream/abort", "/stream/throw"])
    {
        r = exchange("GET " ~ path ~ " HTTP/1.1\r\nHost: t\r\n\r\n");
        check(r.status == 200 && r.eof, text(path, " should cut the body: ", r));
        check(streamsDoneReach(++done), text("done not called after ", path));
    }
}

void testStreamPace()
{
    writeln("test: pace of a stream that waits often");
    MonoTime begin = MonoTime.currTime;
    Response r = exchange(text("GET /stream?n=", 200 * 7001, "&wait HTTP/1.1\r\nHost: t\r\n\r\n"));
    Duration took = MonoTime.currTime - begin;
    check(r.body_.length == 200 * 7001, text(r.body_.length, " bytes"));
    // 2 seconds if each of the 200 waits took the longest retry delay
    check(took < dur!"seconds"(1), text("200 waits took ", took));
}

void testHandlerError()
{
    writeln("test: Error in a handler");
    // Contained by the connection, the only loop must go on
    foreach (i; 0 .. 2)
    {
        Response r = exchange("GET /range HTTP/1.1\r\nHost: t\r\n\r\n");
        check(r.status == 500, text("range violation: ", r));
    }
    check(exchange("GET / HTTP/1.1\r\nHost: t\r\n\r\n").status == 200, "server stopped after an Error");
}

void testDefaults()
{
    writeln("test: default upload limit, dot segments");
    Response r = exchange("POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 8388609\r\n\r\n");
    check(r.status == 413, text("past the default upload limit: ", r));
    foreach (string path; ["/user/..", "/user/%2e%2E", "/user/..%5cx", "/./"])
    {
        r = exchange("GET " ~ path ~ " HTTP/1.1\r\nHost: t\r\n\r\n");
        check(r.status == 400, text(path, ": ", r));
    }
}

/// Send start then piece every 100 ms to server p. Time until it closed, up to 5 seconds.
Duration trickle(ushort p, string start, string piece)
{
    Client c = Client.open(p);
    scope(exit) c.close();
    c.sock.setOption(SocketOptionLevel.SOCKET, SocketOption.RCVTIMEO, dur!"msecs"(100));
    c.send(start);
    MonoTime begin = MonoTime.currTime;
    ubyte[64] tmp;
    while (MonoTime.currTime - begin < dur!"seconds"(5))
    {
        c.send(piece);
        if (c.sock.receive(tmp[]) == 0)
            break;
    }
    return MonoTime.currTime - begin;
}

void testTrickle()
{
    writeln("test: requests sent in a trickle");
    HTTPServer server = new HTTPServer().connectionTimeout(1);
    server.start("127.0.0.1", 0);
    scope(exit) server.stop();
    string head = "POST / HTTP/1.1\r\nHost: t\r\n";
    Duration limit = dur!"seconds"(3);
    check(trickle(server.port, "", "\r\n") < limit, "empty lines kept a connection open");
    check(trickle(server.port, head, "X: y\r\n") < limit, "headers kept a connection open");
    check(trickle(server.port, head ~ "Content-Length: 1000\r\n\r\n", "a") < limit,
        "body kept a connection open");
}

void testLingerFlood()
{
    writeln("test: flood after an error response");
    Client flood = Client.open();
    flood.send("BAD\r\n\r\n");
    Thread t = new Thread({
        ubyte[] junk = new ubyte[](1 << 20);
        while (flood.sock.send(junk) > 0) {}
    });
    t.start();
    Thread.sleep(dur!"msecs"(100));
    MonoTime begin = MonoTime.currTime;
    check(exchange("GET / HTTP/1.1\r\nHost: t\r\n\r\n").status == 200, "no answer during the flood");
    Duration took = MonoTime.currTime - begin;
    check(took < dur!"msecs"(500), text("answer took ", took));
    t.join();
    flood.close();
}

void testStreamClientLeft()
{
    writeln("test: client leaving a waiting stream");
    HTTPServer server = new HTTPServer()
        .maxConnections(1)
        .get("/wait", (ref HTTPRequest req)
        {
            req.replyStream(200, (ubyte[] buf) => STREAM_WAIT, "text/event-stream");
        });
    server.start("127.0.0.1", 0);
    scope(exit) server.stop();

    Client c = Client.open(server.port);
    // Unread input must not hide the close
    c.send("GET /wait HTTP/1.1\r\nHost: t\r\n\r\nGET / HTTP/1.1\r\n");
    check(c.fill(), "no stream head");
    c.close();
    Client other = Client.open(server.port);
    scope(exit) other.close();
    other.send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
    check(other.read().status == 404, "slot not released");
}

void testRemoteAddress()
{
    writeln("test: client address");
    foreach (StartFlags flags; [StartFlags.none, StartFlags.dualStack])
    {
        HTTPServer server = new HTTPServer()
            .get("/ip", (ref HTTPRequest req)
            {
                req.reply(200, HTTPReply.copyBuffer(req.remoteAddress), "text/plain");
            })
            .websocket("/ws", (WebSocketConnection ws) { ws.sendText(ws.remoteAddress); });
        try
            server.start(0, flags);
        catch (SocketException ex)
        {
            writeln("  skipped, no IPv6: ", ex.msg);
            continue;
        }
        scope(exit) server.stop();

        Client c = Client.open(server.port);
        scope(exit) c.close();
        // Twice, the address belongs to the connection
        foreach (i; 0 .. 2)
        {
            c.send("GET /ip HTTP/1.1\r\nHost: t\r\n\r\n");
            Response r = c.read();
            check(r.body_ == "127.0.0.1", text("client address: ", r));
        }
        check(wsOpen(c, "/ws"), "upgrade failed");
        check(readFrame(c).payload == "127.0.0.1", "client address in a WebSocket");

        if (flags == StartFlags.none)
            continue;
        Client c6;
        c6.sock = new TcpSocket(new Internet6Address("::1", server.port));
        scope(exit) c6.close();
        c6.send("GET /ip HTTP/1.1\r\nHost: t\r\n\r\n");
        Response r = c6.read();
        check(r.body_ == "::1", text("IPv6 client address: ", r));
    }
}

void testRequestCheck()
{
    import core.atomic : atomicLoad, atomicOp;

    writeln("test: request check before the body");
    shared int checks;
    shared int handled;
    HTTPServer server = new HTTPServer()
        .maxUploadSize(8)
        .requestCheck((ref HTTPRequest req)
        {
            atomicOp!"+="(checks, 1);
            check(req.payload.length == 0, "payload before the body was read");
            switch (req.path)
            {
            case "/deny":
                return false;
            case "/login":
                req.addHeader("WWW-Authenticate", "Basic");
                req.reply(401, HTTPReply.staticBuffer("login"), "text/plain");
                return false;
            case "/replied": // The reply wins over the result
                req.reply(429, HTTPReply.staticBuffer("slow"), "text/plain");
                return true;
            case "/throw":
                throw new Exception("check failed");
            case "/error":
                throw new Error("check broke");
            case "/drop":
                req.refuse();
                return true;
            case "/large":
                req.maxUploadSize(100);
                break;
            case "/small":
                req.maxUploadSize(2);
                break;
            default:
            }
            req.addHeader("X-Check", req.header("X-Name"));
            return true;
        })
        .get("/", (ref HTTPRequest req)
        {
            req.reply(200, HTTPReply.staticBuffer("hello"), "text/plain");
        })
        .websocket("/ws", (WebSocketConnection ws) { ws.sendText("hi"); })
        .websocket("/deny", (WebSocketConnection ws) { ws.sendText("hi"); });
    foreach (string path; ["/deny", "/login", "/replied", "/throw", "/error", "/drop",
        "/large", "/small", "/echo"])
        server.post(path, (ref HTTPRequest req)
        {
            atomicOp!"+="(handled, 1);
            req.reply(200, HTTPReply.copyBuffer(req.payload), "text/plain");
        });
    server.start("127.0.0.1", 0);
    scope(exit) server.stop();

    // Answered from the headers alone, no 100 Continue and no body sent
    int[string] refusals = ["/deny": 403, "/login": 401, "/replied": 429, "/throw": 500, "/error": 500];
    foreach (string path, int status; refusals)
        foreach (string framing; ["Content-Length: 5", "Transfer-Encoding: chunked",
            "Content-Length: 5\r\nExpect: 100-continue"])
        {
            Client c = Client.open(server.port);
            scope(exit) c.close();
            c.send("POST " ~ path ~ " HTTP/1.1\r\nHost: t\r\n" ~ framing ~ "\r\n\r\n");
            Response r = c.read();
            check(r.status == status, text(path, " ", framing, ": ", r));
            check(r.headers.get("connection", "") == "close", text(path, " stays open: ", r));
        }

    // An unread body never passes for a request
    {
        Client c = Client.open(server.port);
        scope(exit) c.close();
        string inner = "GET / HTTP/1.1\r\nHost: t\r\n\r\n";
        c.send(text("POST /login HTTP/1.1\r\nHost: t\r\nContent-Length: ", inner.length, "\r\n\r\n", inner));
        Response r = c.read();
        check(r.status == 401 && r.body_ == "login", text(r));
        check(r.headers.get("www-authenticate", "") == "Basic", text(r));
        check(c.closedSilently(), "body answered as a request");
    }
    {
        Client c = Client.open(server.port);
        scope(exit) c.close();
        c.send("POST /drop HTTP/1.1\r\nHost: t\r\nContent-Length: 5\r\n\r\n");
        check(c.closedSilently(), "dropped request got an answer");
    }
    check(atomicLoad(handled) == 0, "handler ran for a refused request");

    // Without a body, refusals and accepted requests share a connection. The
    // limit and headers of a request end with it.
    int before = atomicLoad(checks);
    Client c = Client.open(server.port);
    scope(exit) c.close();
    c.send("GET /deny HTTP/1.1\r\nHost: t\r\n\r\n" ~
        "GET / HTTP/1.1\r\nHost: t\r\nX-Name: one\r\n\r\n" ~
        "POST /large HTTP/1.1\r\nHost: t\r\nX-Name: two\r\nContent-Length: 10\r\n\r\n0123456789" ~
        "POST /large HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\na\r\n0123456789\r\n0\r\n\r\n" ~
        "GET /nowhere HTTP/1.1\r\nHost: t\r\n\r\n" ~
        "POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 10\r\n\r\n0123456789");
    Response r = c.read();
    check(r.status == 403 && "connection" !in r.headers, text(r));
    r = c.read();
    check(r.body_ == "hello" && r.headers.get("x-check", "") == "one", text(r));
    r = c.read();
    check(r.body_ == "0123456789" && r.headers.get("x-check", "") == "two", text(r));
    r = c.read();
    check(r.body_ == "0123456789" && r.headers.get("x-check", "none") == "", text(r));
    r = c.read();
    check(r.status == 404, text(r));
    r = c.read();
    check(r.status == 413, text("limit kept from an earlier request: ", r));
    check(atomicLoad(checks) - before == 6, "check did not run once per request");

    foreach (string rest; ["Content-Length: 3\r\n\r\n", "Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"])
    {
        Client small = Client.open(server.port);
        scope(exit) small.close();
        small.send("POST /small HTTP/1.1\r\nHost: t\r\n" ~ rest);
        r = small.read();
        check(r.status == 413, text("lowered limit: ", r));
    }

    Client expect = Client.open(server.port);
    scope(exit) expect.close();
    expect.send("POST /large HTTP/1.1\r\nHost: t\r\nContent-Length: 10\r\nExpect: 100-continue\r\n\r\n");
    check(expect.read().status == 100, "no 100 Continue once accepted");
    expect.send("0123456789");
    check(expect.read().body_ == "0123456789", "body after 100 Continue");

    Client bad = Client.open(server.port);
    scope(exit) bad.close();
    bad.send("GET /a/%2e%2e/login HTTP/1.1\r\nHost: t\r\n\r\n");
    check(bad.read().status == 400, "dot segment reached the check");

    Client ws = Client.open(server.port);
    scope(exit) ws.close();
    check(wsOpen(ws, "/ws") && readFrame(ws).payload == "hi", "accepted WebSocket upgrade");
    check(upgradeStatus(server.port, "/deny", "") == 403, "refused WebSocket upgrade");
}

/// Uploads streamed by uploadCheck: started, whole, and given up
shared int uploads, uploadsWhole, uploadsAborted;
/// Bytes the writer of uploadCheck took
shared size_t uploadBytes;
/// Lets the writer of /upload/hold take data
shared bool uploadGate;

/// Stream the body of /upload requests, the rest of the path picks how.
bool uploadCheck(ref HTTPRequest req)
{
    import core.atomic : atomicLoad, atomicOp;
    import std.algorithm.comparison : min;
    import std.algorithm.searching : startsWith;

    if (req.path.startsWith("/upload") == false)
        return true;

    string how = req.path["/upload".length .. $];
    ubyte[] got;
    bool waited;
    atomicOp!"+="(uploads, 1);
    req.maxUploadSize(how == "/small" ? 8 : 0);
    req.streamBody((const(ubyte)[] data)
    {
        check(data.length > 0, "writer called without data");
        switch (how)
        {
        case "/full":
            throw new HTTPServerException(507);
        case "/throw":
            throw new Exception("writer failed");
        case "/error":
            throw new Error("writer broke");
        case "/abort":
            return STREAM_ABORT;
        case "/toomuch":
            return data.length + 1;
        case "/hold":
            if (atomicLoad(uploadGate) == false)
                return STREAM_WAIT;
            break;
        case "/pieces": // Waits before each odd sized piece, in both ways
            waited = waited == false;
            if (waited)
                return got.length & 1 ? 0 : STREAM_WAIT;
            data = data[0 .. min($, 7001)];
            break;
        default:
        }
        got ~= data;
        atomicOp!"+="(uploadBytes, data.length);
        return data.length;
    },
    (ref HTTPRequest r)
    {
        atomicOp!"+="(uploadsWhole, 1);
        check(r.payload.length == 0, "streamed body also in payload");
        switch (how)
        {
        case "/late":
            throw new HTTPServerException(HTTPStatus.conflict);
        case "/silent":
            return;
        default:
            r.addHeader("X-Name", r.header("X-Name"));
            r.reply(200, HTTPReply.copyBuffer(got), "text/plain");
        }
    },
    () { atomicOp!"+="(uploadsAborted, 1); });

    if (how == "/deny")
        return false;
    if (how == "/checkthrow")
        throw new Exception("check failed");
    if (how == "/twice")
        req.streamBody((const(ubyte)[] data) => data.length, (ref HTTPRequest r) {});
    req.addHeader("X-Check", "yes");
    return true;
}

/// Wait up to msecs for counter to reach count.
bool reaches(T)(ref shared T counter, T count, int msecs = 1000)
{
    import core.atomic : atomicLoad;

    MonoTime until = MonoTime.currTime + dur!"msecs"(msecs);
    while (atomicLoad(counter) < count && MonoTime.currTime < until)
        Thread.sleep(dur!"msecs"(2));
    return atomicLoad(counter) == count;
}

/// Body s in chunks of size bytes.
string chunked(string s, size_t size)
{
    import std.format : format;

    string r;
    while (s.length)
    {
        size_t n = s.length < size ? s.length : size;
        r ~= format("%x\r\n%s\r\n", n, s[0 .. n]);
        s = s[n .. $];
    }
    return r ~ "0\r\n\r\n";
}

void testStreamBody()
{
    import core.atomic : atomicStore;
    import std.functional : toDelegate;

    writeln("test: streamed request bodies");
    HTTPServer server = new HTTPServer()
        .maxUploadSize(100)
        .requestCheck(toDelegate(&uploadCheck))
        .get("/", (ref HTTPRequest req)
        {
            req.reply(200, HTTPReply.staticBuffer("hello"), "text/plain");
        })
        .post("/late", (ref HTTPRequest req)
        {
            req.streamBody((const(ubyte)[] data) => data.length, (ref HTTPRequest r) {});
        });
    server.start("127.0.0.1", 0);
    scope(exit) server.stop();

    int whole, aborted;

    // Both framings, with and without waits, then more requests on the same connection
    Client c = Client.open(server.port);
    scope(exit) c.close();
    foreach (string path; ["/upload", "/upload/pieces"])
        foreach (size_t size; [0, 1, 7001, 200_000])
        {
            string data = streamPattern(size);
            foreach (string rest; [text("Content-Length: ", size, "\r\n\r\n", data),
                "Transfer-Encoding: chunked\r\n\r\n" ~ chunked(data, 5000)])
            {
                Thread t = new Thread({
                    c.send("POST " ~ path ~ " HTTP/1.1\r\nHost: t\r\nX-Name: me\r\n" ~ rest ~
                        "GET / HTTP/1.1\r\nHost: t\r\n\r\n");
                });
                t.start();
                Response r = c.read();
                string what = text(path, " ", size, " ", rest[0 .. 14], ": ");
                check(r.status == 200 && r.body_ == data, text(what, r.status, ", ", r.body_.length, " bytes"));
                check(r.headers.get("x-name", "") == "me" && r.headers.get("x-check", "") == "yes",
                    text(what, r.headers));
                r = c.read();
                check(r.body_ == "hello", text(what, "next request: ", r.status));
                t.join();
                ++whole;
            }
        }
    c.send("GET /upload HTTP/1.1\r\nHost: t\r\n\r\n");
    check(c.read().status == 200, "request without a body");
    ++whole;
    check(reaches(uploadsWhole, whole) && reaches(uploadsAborted, aborted), "ended uploads miscounted");

    Client expect = Client.open(server.port);
    scope(exit) expect.close();
    expect.send("POST /upload HTTP/1.1\r\nHost: t\r\nContent-Length: 4\r\nExpect: 100-continue\r\n\r\n");
    check(expect.read().status == 100, "no 100 Continue before a streamed body");
    expect.send("data");
    check(expect.read().body_ == "data", "body after 100 Continue");
    ++whole;

    // Failures answer once, close, and clean up. 0 for no answer.
    int[string] failed = ["/small": 413, "/full": 507, "/throw": 500, "/error": 500, "/abort": 0,
        "/toomuch": 0, "/deny": 403, "/checkthrow": 500, "/twice": 500];
    foreach (string how, int status; failed)
        foreach (string rest; ["Content-Length: 10\r\n\r\n0123456789",
            "Transfer-Encoding: chunked\r\n\r\na\r\n0123456789\r\n0\r\n\r\n"])
        {
            Client f = Client.open(server.port);
            scope(exit) f.close();
            f.send("POST /upload" ~ how ~ " HTTP/1.1\r\nHost: t\r\n" ~ rest);
            if (status)
            {
                Response r = f.read();
                check(r.status == status && r.headers.get("connection", "") == "close", text(how, ": ", r));
            }
            check(f.closedSilently(), how ~ " stays open");
            check(reaches(uploadsAborted, ++aborted), how ~ " not cleaned up once");
        }
    {
        Client f = Client.open(server.port);
        scope(exit) f.close();
        f.send("POST /upload HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\nzz\r\n");
        check(f.read().status == 400, "bad chunk in a streamed body");
        check(reaches(uploadsAborted, ++aborted), "bad chunk not cleaned up once");
    }
    check(reaches(uploadsWhole, whole), "finished after a failure");

    // Past the last byte, finished cleans up on its own
    foreach (string how, int status; ["/late": 409, "/silent": 500])
    {
        Client f = Client.open(server.port);
        scope(exit) f.close();
        f.send("POST /upload" ~ how ~ " HTTP/1.1\r\nHost: t\r\nContent-Length: 1\r\n\r\nx");
        check(f.read().status == status, how);
        check(reaches(uploadsWhole, ++whole), how ~ " not finished");
    }
    Client late = Client.open(server.port);
    scope(exit) late.close();
    late.send("POST /late HTTP/1.1\r\nHost: t\r\nContent-Length: 1\r\n\r\nx");
    check(late.read().status == 500, "streamBody accepted in a route handler");

    check(reaches(uploadsAborted, aborted), "aborted after finished");
    check(reaches(uploads, whole + aborted), "an upload never ended");
}

void testStreamBodyClient()
{
    import core.atomic : atomicLoad, atomicStore;
    import std.functional : toDelegate;

    writeln("test: streamed request bodies, paused and leaving clients");
    HTTPServer server = new HTTPServer()
        .connectionTimeout(1)
        .requestCheck(toDelegate(&uploadCheck))
        .get("/", (ref HTTPRequest req)
        {
            req.reply(200, HTTPReply.staticBuffer("hello"), "text/plain");
        });
    server.start("127.0.0.1", 0);
    scope(exit) server.stop();

    enum string HOLD = "POST /upload/hold HTTP/1.1\r\nHost: t\r\n";
    int aborted = atomicLoad(uploadsAborted);

    // Leaving, while read and while paused
    foreach (string start; ["POST /upload HTTP/1.1\r\nHost: t\r\nContent-Length: 100\r\n\r\nabc",
        HOLD ~ "Content-Length: 100000\r\n\r\n" ~ streamPattern(50_000),
        HOLD ~ "Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n"])
    {
        Client c = Client.open(server.port);
        c.send(start);
        Thread.sleep(dur!"msecs"(50));
        c.close();
        check(reaches(uploadsAborted, ++aborted, 2500), "client left unnoticed: " ~ start[0 .. 60]);
    }

    // Silent halfway, the timeout still applies
    Client silent = Client.open(server.port);
    scope(exit) silent.close();
    silent.send("POST /upload HTTP/1.1\r\nHost: t\r\nContent-Length: 100\r\n\r\nabc");
    check(reaches(uploadsAborted, ++aborted, 2500), "silent client kept");

    // Paused past the timeout: whole bodies survive, even from clients done
    // sending, and what a fast one sends stays with the system
    int whole = atomicLoad(uploadsWhole);
    size_t before = atomicLoad(uploadBytes);
    string data = streamPattern(60_000);
    Client[] held;
    foreach (string rest; [text("Content-Length: ", data.length, "\r\n\r\n", data),
        "Transfer-Encoding: chunked\r\n\r\n" ~ chunked(data, 5000), "Content-Length: 1\r\n\r\nx"])
        foreach (bool shut; [false, true])
        {
            Client c = Client.open(server.port);
            c.send(HOLD ~ rest);
            if (shut)
                c.sock.shutdown(SocketShutdown.SEND);
            held ~= c;
        }
    scope(exit)
        foreach (ref Client c; held)
            c.close();

    enum size_t FLOOD = 64 << 20;
    Client flood = Client.open(server.port);
    scope(exit) flood.close();
    flood.send(HOLD ~ text("Content-Length: ", FLOOD, "\r\n\r\n"));
    flood.sock.blocking = false;
    ubyte[] junk = new ubyte[](1 << 16);
    size_t sent;
    MonoTime until = MonoTime.currTime + dur!"msecs"(2500);
    while (MonoTime.currTime < until)
    {
        ptrdiff_t n = flood.sock.send(junk);
        if (n > 0)
            sent += n;
        else
            Thread.sleep(dur!"msecs"(20));
    }
    check(sent < FLOOD / 2, text("paused client sent ", sent, " bytes"));
    check(atomicLoad(uploadBytes) == before, "writer took data while paused");
    Client other = Client.open(server.port);
    scope(exit) other.close();
    other.send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
    check(other.read().body_ == "hello", "others not served during a pause");
    check(atomicLoad(uploadsAborted) == aborted, "paused upload dropped");

    atomicStore(uploadGate, true);
    foreach (i, ref Client c; held)
    {
        Response r = c.read();
        check(r.status == 200 && r.body_ == (i < 4 ? data : "x"),
            text("paused upload ", i, ": ", r.status, ", ", r.body_.length, " bytes"));
    }
    check(reaches(uploadsWhole, whole + cast(int)held.length), "paused uploads not finished");
}

/// Status answered by server p to a WebSocket upgrade of path with these header lines.
int upgradeStatus(ushort p, string path, string lines)
{
    Client c = Client.open(p);
    scope(exit) c.close();
    c.send("GET " ~ path ~ " HTTP/1.1\r\nHost: t:1\r\nUpgrade: websocket\r\n" ~ lines ~ "\r\n");
    return c.read().status;
}

void testMultipart()
{
    writeln("test: multipart forms");
    /// Parser that writes down the parts of a form in result.
    MultipartParser parser(ref HTTPRequest req, string *result)
    {
        return new MultipartParser(req.header("Content-Type"))
            .onPart((ref const(MultipartPart) part) { *result ~= text(part.name, "|", part.filename, "="); })
            .onData((const(ubyte)[] data) { *result ~= cast(const(char)[])data; })
            .onEnd(() { *result ~= ";"; });
    }
    HTTPServer forms = new HTTPServer()
        .requestCheck((ref HTTPRequest req)
        {
            if (req.path != "/stream")
                return true;
            string result;
            MultipartParser form = parser(req, &result);
            req.streamBody(&form.write, (ref HTTPRequest r)
            {
                form.finish();
                r.reply(200, HTTPReply.copyBuffer(result), "text/plain");
            });
            return true;
        })
        .post("/memory", (ref HTTPRequest req)
        {
            string result;
            MultipartParser form = parser(req, &result);
            form.write(req.payload);
            form.finish();
            req.reply(200, HTTPReply.copyBuffer(result), "text/plain");
        });
    forms.start("127.0.0.1", 0);
    scope(exit) forms.stop();

    enum FORM = "--b\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nhi\r\n"~
        "--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.bin\"\r\n"~
        "Content-Type: application/octet-stream\r\n\r\n";
    // Longer than what the server reads at once
    string content = streamPattern(200_000) ~ "\r\n--\r\n";
    foreach (string path; ["/memory", "/stream"])
    {
        /// Response to a form, sent with a type.
        Response post(string form, string type = "multipart/form-data; boundary=b")
        {
            Client c = Client.open(forms.port);
            scope(exit) c.close();
            c.send(text("POST ", path, " HTTP/1.1\r\nHost: t\r\nContent-Type: ", type,
                "\r\nTransfer-Encoding: chunked\r\n\r\n", chunked(form, 4099)));
            return c.read();
        }
        Response r = post(FORM ~ content ~ "\r\n--b--\r\n");
        check(r.status == 200 && r.body_ == "note|=hi;f|a.bin=" ~ content ~ ";", text(path, ": ", r.status));
        r = post(FORM ~ "cut short");
        check(r.status == 400, text(path, " cut short: ", r.status));
        r = post("--b\r\n\r\n");
        check(r.status == 400, text(path, " malformed: ", r.status));
        r = post(FORM, "text/plain");
        check(r.status == 415, text(path, " other type: ", r.status));
    }
}

void testWebSocketUpgrade()
{
    writeln("test: websocket upgrade checks");
    enum string CONN = "Connection: keep-alive, Upgrade\r\n";
    enum string KEY = "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n";
    enum string VERSION = "Sec-WebSocket-Version: 13\r\n";
    enum string GOOD = CONN ~ KEY ~ VERSION;

    check(upgradeStatus(port, "/ws/a", GOOD) == 101, "plain client refused");
    check(upgradeStatus(port, "/ws/a", GOOD ~ "Origin: http://t:1\r\n") == 101, "same origin refused");
    check(upgradeStatus(port, "/ws/a", GOOD ~ "Origin: http://evil\r\n") == 403, "foreign origin accepted");
    check(upgradeStatus(port, "/ws/a", GOOD ~ "Origin: null\r\n") == 403, "null origin accepted");
    check(upgradeStatus(port, "/ws/a", CONN ~ KEY) == 426, "missing version accepted");
    check(upgradeStatus(port, "/ws/a", KEY ~ VERSION) == 400, "missing Connection accepted");
    check(upgradeStatus(port, "/ws/a", CONN ~ VERSION ~ "Sec-WebSocket-Key: x\r\n") == 400, "bad key accepted");

    HTTPServer server = new HTTPServer()
        .webSocketCheck((ref HTTPRequest req) => req.header("Cookie") == "id=1")
        .websocket("/who", (WebSocketConnection ws)
        {
            ws.sendText(ws.header("cookie") ~ "|" ~ ws.query("a") ~ "|" ~ text(ws.header("none") is null));
        });
    server.start("127.0.0.1", 0);
    scope(exit) server.stop();
    check(upgradeStatus(server.port, "/who", GOOD) == 403, "check ignored");

    Client c = Client.open(server.port);
    scope(exit) c.close();
    c.send("GET /who?a=b%21 HTTP/1.1\r\nHost: t\r\nUpgrade: websocket\r\nCookie: id=1\r\n" ~
        "Origin: http://other\r\n" ~ GOOD ~ "\r\n");
    check(c.read().status == 101, "accepted by check, still refused");
    check(readFrame(c).payload == "id=1|b!|true", "request not passed to the handler");
}

/// Copy kept by the handler in testWebSocketCopy
__gshared WebSocketConnection keptCopy;

void testWebSocketCopy()
{
    writeln("test: websocket copy kept past the handler");
    HTTPServer server = new HTTPServer()
        .websocket("/echo", (WebSocketConnection ws) { keptCopy = ws; ws.receive(); });
    server.start("127.0.0.1", 0);
    scope(exit) server.stop();

    Client c = Client.open(server.port);
    check(wsOpen(c, "/echo"), "upgrade failed");
    c.send(cast(char[])wsFrame(0x82, [1]));
    check(c.closed(), "not closed");
    c.close();

    // Takes over the socket number
    Client[4] others;
    foreach (ref Client o; others)
        o = Client.open(server.port);
    Thread.sleep(dur!"msecs"(200));
    bool threw;
    try
        keptCopy.sendText("secret");
    catch (Exception)
        threw = true;
    check(threw && keptCopy.isClosed, "sent through a released connection");
    foreach (ref Client o; others)
    {
        o.sock.setOption(SocketOptionLevel.SOCKET, SocketOption.RCVTIMEO, dur!"msecs"(50));
        check(o.closedSilently(), "frame reached another client");
        o.close();
    }
}

void main()
{
    import core.atomic : atomicOp;
    import std.functional : toDelegate;

    HTTPServer server = new HTTPServer()
        .get("/stream", toDelegate(&streamRoute))
        .head("/stream", toDelegate(&streamRoute))
        .get("/stream/short", (ref HTTPRequest req)
        {
            bool once;
            req.replyStream(200, (ubyte[] buf)
            {
                if (once)
                    return 0;
                once = true;
                buf[0 .. 10] = 'x';
                return 10;
            }, "text/plain", 100, () { atomicOp!"+="(streamsDone, 1); });
        })
        .get("/stream/abort", (ref HTTPRequest req)
        {
            bool once;
            req.replyStream(200, (ubyte[] buf)
            {
                if (once)
                    return STREAM_ABORT;
                once = true;
                buf[0 .. 5] = 'x';
                return 5;
            }, "text/plain", -1, () { atomicOp!"+="(streamsDone, 1); });
        })
        .get("/stream/throw", (ref HTTPRequest req)
        {
            req.replyStream(200, (ubyte[] buf)
            {
                throw new Exception("reader failed");
                return 0;
            }, "text/plain", -1, () { atomicOp!"+="(streamsDone, 1); });
        })
        .get("/", (ref HTTPRequest req)
        {
            req.reply(200, HTTPReply.staticBuffer("hello"), "text/plain");
        })
        .head("/head", (ref HTTPRequest req)
        {
            req.reply(200, HTTPReply.staticBuffer("hello"), "text/plain");
        })
        .post("/echo", (ref HTTPRequest req)
        {
            req.reply(200, HTTPReply.copyBuffer(req.payload), "application/octet-stream");
        })
        .get("/big", (ref HTTPRequest req)
        {
            HTTPReply reply = HTTPReply.create(1024 * 1024);
            foreach (i; 0 .. 1024 * 1024)
                reply.put('z');
            req.reply(200, reply, "text/plain");
        })
        .get("/query", (ref HTTPRequest req)
        {
            req.reply(200, HTTPReply.copyBuffer(text(req.query("a"), "|", req.query("b"))), "text/plain");
        })
        .get("/hello world", (ref HTTPRequest req)
        {
            req.reply(200, HTTPReply.staticBuffer("spaced"), "text/plain");
        })
        .get("/user/:id", (ref HTTPRequest req)
        {
            req.reply(200, HTTPReply.copyBuffer(req.params["id"]), "text/plain");
        })
        .get("/redirect", (ref HTTPRequest req)
        {
            req.redirect(302, "/");
        })
        .get("/noreply", (ref HTTPRequest req) { })
        .get("/range", (ref HTTPRequest req)
        {
            ubyte b = req.payload[0];
            req.reply(200, HTTPReply.copyBuffer([b]), "text/plain");
        })
        .get("/throw", (ref HTTPRequest req)
        {
            throw new Exception("boom");
        })
        .get("/deny", (ref HTTPRequest req)
        {
            throw new HTTPServerException(HTTPStatus.forbidden, "<b>no</b>");
        })
        .get("/gone", (ref HTTPRequest req)
        {
            throw new HTTPServerException(HTTPStatus.gone);
        })
        .get("/split", (ref HTTPRequest req)
        {
            req.addHeader("X-Ok", "1\r\nX-Evil: 1");
            req.reply(200, HTTPReply.staticBuffer("nope"), "text/plain");
        })
        .get("/refuse", (ref HTTPRequest req) { req.refuse(); })
        .get("/refuse-late", (ref HTTPRequest req)
        {
            req.reply(200, HTTPReply.staticBuffer("nope"), "text/plain");
            refuseCopy(req);
        })
        .websocket("/ws/:room", (WebSocketConnection ws)
        {
            WebSocketMessage msg = ws.receive();
            ws.sendText(ws.params["room"] ~ ":" ~ msg.text);
            ws.close();
        });

    server.start("127.0.0.1", 0);
    scope(exit) server.stop();
    port = server.port();
    writefln("Protocol tests (server on port %d)", port);

    testKeepAlive();
    testPipelining();
    testHTTP10();
    testConnectionClose();
    testHead();
    testChunked();
    testLargeBody();
    testMalformed();
    testHeaderLimit();
    testExpectContinue();
    testUploadLimit();
    testRouting();
    testHandlerMisbehaviour();
    testIdleTimeout();
    testMaxConnections();
    testStreaming();
    testStreamPace();
    testWebSocket();
    testWebSocketLimits();
    testWebSocketUpgrade();
    testWebSocketCopy();
    testHandlerError();
    testDefaults();
    testTrickle();
    testLingerFlood();
    testStreamClientLeft();
    testRemoteAddress();
    testRequestCheck();
    testStreamBody();
    testStreamBodyClient();
    testMultipart();

    writeln();
    if (failures > 0)
    {
        writefln("%d check(s) FAILED", failures);
        import core.stdc.stdlib : exit;
        exit(1);
    }
    writeln("All tests passed.");
}
