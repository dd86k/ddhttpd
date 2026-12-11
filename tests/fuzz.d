/// Fuzz targets for the request parser and the live server, see tests/fuzz.sh.
///
/// NOTE: Declared in the ddhttpd package to reach the package(ddhttpd) parser.
module ddhttpd.fuzz;

import core.time : dur;
import std.conv : text;
import std.socket;
import std.stdio;
import std.string : indexOf;
import ddhttpd;
import ddhttpd.http;

version (LibFuzzer)
{
    import ldc.libfuzzer;
    mixin DefineTestOneInput!fuzzParser;

    /// Run the parser target on one libFuzzer input.
    int fuzzParser(in ubyte[] data)
    {
        parseTarget(data);
        return 0;
    }
}
else
{
    /// Run a target on stdin ("parse" or "serve"), or write seeds with "seeds DIR".
    int main(string[] args)
    {
        string mode = args.length > 1 ? args[1] : "parse";
        if (mode == "seeds")
        {
            writeSeeds(args.length > 2 ? args[2] : "corpus");
            return 0;
        }

        ubyte[] data;
        foreach (ubyte[] chunk; stdin.byChunk(4096))
            data ~= chunk;

        switch (mode)
        {
        case "parse":
            parseTarget(data);
            return 0;
        case "serve":
            serveTarget(data);
            return 0;
        default:
            stderr.writeln("usage: fuzz [parse|serve|seeds DIR] < input");
            return 2;
        }
    }
}

/// Fail the run unless cond holds.
void check(bool cond, lazy string msg, string file = __FILE__, size_t line = __LINE__)
{
    if (cond == false)
        throw new Error(text("invariant broken: ", msg), file, line);
}

/// Whether slice s lies inside block.
bool within(const(char)[] s, const(char)[] block)
{
    return s.ptr >= block.ptr && s.ptr + s.length <= block.ptr + block.length;
}

/// Feed data through every parser entry point and check what comes out.
void parseTarget(const(ubyte)[] data)
{
    size_t end = findHeadEnd(data, 0);
    check(end <= data.length, "head end past input");
    const(char)[] block = cast(const(char)[])(end ? data[0 .. end] : data);

    HeaderField[] storage;
    RequestHead head;
    int status = parseRequestHead(block, storage, head);
    checkHead(block, status, head);

    if (status == 0 && head.framing == BodyFraming.chunked)
        checkChunked(data[end .. $], data.length ? data[0] : 0);
    checkChunked(data, data.length > 1 ? data[1] : 0);

    const(char)[] text_ = cast(const(char)[])data;
    check(percentDecode(text_, true).length <= text_.length, "decoded text grew");
    check(percentDecode(text_, false).length <= text_.length, "decoded text grew");
    queryArgument(text_, "a");
    queryArgument(text_, "");
}

/// Check a parse outcome: an error status, or a head made of slices of block.
void checkHead(const(char)[] block, int status, ref const(RequestHead) head)
{
    if (status)
    {
        check(status == 400 || status == 431 || status == 501 || status == 505,
            text("unexpected status ", status));
        return;
    }

    check(head.method.length > 0 && within(head.method, block), "bad method slice");
    check(head.path.length > 0, "empty path");
    check(head.path == "/" || within(head.path, block), "bad path slice");
    check(head.query is null || within(head.query, block), "bad query slice");
    check(indexOf(head.path, '#') < 0 && indexOf(head.query, '#') < 0, "fragment kept");
    if (head.method != "CONNECT")
        check(head.path[0] == '/' || head.path == "*", text("odd path ", head.path));
    check(head.headers.length <= MAX_HEADERS, "too many headers");

    foreach (ref const(HeaderField) f; head.headers)
    {
        check(f.name.length > 0 && within(f.name, block), "bad header name slice");
        check(f.value.length == 0 || within(f.value, block), "bad header value slice");
        foreach (char c; f.value)
            check(c != '\r' && c != '\n' && c != 0, "control byte in header value");
        if (f.value.length)
            check(f.value[0] != ' ' && f.value[0] != '\t' &&
                f.value[$ - 1] != ' ' && f.value[$ - 1] != '\t', "untrimmed header value");
    }

    final switch (head.framing)
    {
    case BodyFraming.none:
        break;
    case BodyFraming.length:
        check(head.header("Transfer-Encoding") is null, "length framing with TE");
        break;
    case BodyFraming.chunked:
        check(head.version_ == HTTPVersion.http11, "chunked on 1.0");
        check(head.header("Content-Length") is null, "chunked framing with CL");
        break;
    }
}

/// Decode data whole, byte by byte and in steps from split, then compare results.
void checkChunked(const(ubyte)[] data, ubyte split)
{
    ubyte[] whole;
    size_t used;
    ChunkedDecoder d;
    ChunkedDecoder.Result r = d.feed(data, whole, used);
    check(used <= data.length, "consumed past input");

    foreach (size_t step; [1, split % 13 + 2])
    {
        ubyte[] output;
        size_t total;
        ChunkedDecoder.Result s = feedInSteps(data, step, output, total);
        check(s == r, text("result ", s, " in steps of ", step, ", ", r, " whole"));
        if (r == ChunkedDecoder.Result.invalid)
            continue;
        check(output == whole, text("output differs in steps of ", step));
        if (r == ChunkedDecoder.Result.done)
            check(total == used, text("consumed ", total, " in steps of ", step, ", ", used, " whole"));
    }
}

/// Feed data step bytes at a time the way a connection does, keeping unconsumed
/// bytes. Set total to the bytes consumed. Return the last result.
ChunkedDecoder.Result feedInSteps(const(ubyte)[] data, size_t step,
    ref ubyte[] output, out size_t total)
{
    ChunkedDecoder d;
    ChunkedDecoder.Result r = ChunkedDecoder.Result.more;
    size_t avail;
    while (true)
    {
        avail = avail + step < data.length ? avail + step : data.length;
        size_t used;
        r = d.feed(data[total .. avail], output, used);
        total += used;
        if (r != ChunkedDecoder.Result.more || avail == data.length)
            return r;
    }
}

/// Send data to a live server on one connection, then check the server still
/// answers a plain request on another.
void serveTarget(const(ubyte)[] data)
{
    HTTPServer server = new HTTPServer()
        .maxUploadSize(1 << 20)
        .connectionTimeout(2)
        .get("/", (ref HTTPRequest req) => answer(req, "ok"))
        .post("/echo", (ref HTTPRequest req) => answer(req, cast(const(char)[])req.payload))
        .get("/user/:id", (ref HTTPRequest req) => answer(req, req.params["id"]))
        .get("/q", (ref HTTPRequest req) => answer(req, req.param("a")))
        .get("/s", (ref HTTPRequest req) => streamFive(req));
    server.start("127.0.0.1", 0);
    scope(exit) server.stop();
    ushort port = server.port;

    // Fuzzed exchange, the server may answer anything or close
    {
        Socket s = connect(port);
        scope(exit) s.close();
        sendAll(s, data);
        // End of input lets the server close once done, so drain need not wait
        s.shutdown(SocketShutdown.SEND);
        ubyte[] reply = drain(s);
        if (reply.length >= 12)
            check(reply[0 .. 9] == "HTTP/1.1 ", "reply without status line");
    }

    Socket s = connect(port);
    scope(exit) s.close();
    sendAll(s, cast(const(ubyte)[])"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    ubyte[] reply = drain(s);
    check(reply.length >= 12 && reply[0 .. 12] == "HTTP/1.1 200",
        text("server stopped answering: ", cast(const(char)[])reply));
}

/// Reply 200 with a copy of text.
int answer(ref HTTPRequest req, const(char)[] text_)
{
    req.reply(200, HTTPReply.copyBuffer(text_), "text/plain");
    return REQUEST_OK;
}

/// Stream five pieces of unknown total length, waiting before each.
int streamFive(ref HTTPRequest req)
{
    int left = 5;
    bool waited;
    req.replyStream(200, (ubyte[] buf)
    {
        if (left == 0)
            return 0;
        waited = waited == false;
        if (waited)
            return STREAM_WAIT;
        buf[0 .. 3] = cast(const(ubyte)[])"abc";
        --left;
        return 3;
    }, "text/plain");
    return REQUEST_OK;
}

/// Open a client connection to the local server on port.
Socket connect(ushort port)
{
    Socket s = new TcpSocket(new InternetAddress("127.0.0.1", port));
    s.setOption(SocketOptionLevel.SOCKET, SocketOption.RCVTIMEO, dur!"msecs"(500));
    return s;
}

/// Send all of data, giving up if the server stops reading.
void sendAll(Socket s, const(ubyte)[] data)
{
    while (data.length)
    {
        ptrdiff_t n = s.send(data);
        if (n <= 0)
            return;
        data = data[n .. $];
    }
}

/// Everything the server sends until it closes or goes quiet.
ubyte[] drain(Socket s)
{
    import core.stdc.errno : errno, EINTR;

    ubyte[] all;
    ubyte[4096] tmp;
    while (true)
    {
        ptrdiff_t n = s.receive(tmp[]);
        // The server's collections signal this thread too
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return all;
        all ~= tmp[0 .. n];
    }
}

/// Starting inputs for both targets.
immutable string[] SEEDS = [
    "GET / HTTP/1.1\r\nHost: x\r\n\r\n",
    "GET /q?a=1&b=%41+c HTTP/1.1\r\nHost: x\r\nUser-Agent: fuzz\r\nAccept: */*\r\n\r\n",
    "GET /user/42 HTTP/1.0\r\nConnection: keep-alive\r\n\r\n",
    "HEAD / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
    "OPTIONS * HTTP/1.1\r\nHost: x\r\n\r\n",
    "GET http://example.com/user/7?a=b#frag HTTP/1.1\r\nHost: example.com\r\n\r\n",
    "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
    "POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello",
    "POST /echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n" ~
        "5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\nTrailer: v\r\n\r\n",
    "POST /echo HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nContent-Length: 3\r\n\r\nabc",
    "GET / HTTP/1.1\r\nHost: x\r\n\r\nGET /q?a=2 HTTP/1.1\r\nHost: x\r\n\r\n" ~
        "POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\nhi",
    "\r\n\r\nGET / HTTP/1.1\r\nHost: x\r\nX-A:  padded \t\r\nX-B:\r\n\r\n",
    "GET /s HTTP/1.1\r\nHost: x\r\n\r\nGET /s HTTP/1.0\r\n\r\n",
    "a\r\n0123456789\r\n0\r\n\r\n",
];

/// Write SEEDS into dir, one file each.
void writeSeeds(string dir)
{
    import std.file : mkdirRecurse, write;
    import std.format : format;

    mkdirRecurse(dir);
    foreach (i, string seed; SEEDS)
        write(format("%s/seed%02d.http", dir, i), seed);
}
