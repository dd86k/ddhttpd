/// Fuzz targets for the request parser, the live server and WebSocket frames, see tests/fuzz.sh.
///
/// NOTE: Declared in the ddhttpd package to reach the package(ddhttpd) parser.
module ddhttpd.fuzz;

import core.atomic : atomicLoad, atomicOp;
import core.time : dur;
static import std.file;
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
    /// Run a target ("parse", "serve" or "ws") on a file or stdin, or write
    /// seeds with "seeds DIR".
    int main(string[] args)
    {
        string mode = args.length > 1 ? args[1] : "parse";
        if (mode == "seeds")
        {
            writeSeeds(args.length > 2 ? args[2] : "corpus");
            return 0;
        }

        // zzuf mutates a file anew for each run, stdin only for the first one
        ubyte[] data;
        if (args.length > 2)
            data = cast(ubyte[])std.file.read(args[2]);
        else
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
        case "ws":
            webSocketTarget(data);
            return 0;
        default:
            stderr.writeln("usage: fuzz [parse|serve|ws] [FILE], or fuzz seeds DIR");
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
    checkMultipart(data, data.length ? data[0] : 0);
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

/// Parse data as a form with the boundary "x" whole, byte by byte and in steps from split,
/// then compare what was called.
void checkMultipart(const(ubyte)[] data, ubyte split)
{
    string whole = parseForm(data, data.length + 1);
    foreach (size_t step; [1, split % 13 + 2])
        check(parseForm(data, step) == whole, text("form differs in steps of ", step));

    // Content-Type comes from the client too
    try
        new MultipartParser(cast(const(char)[])data);
    catch (HTTPServerException ex)
        check(ex.status == 400 || ex.status == 415, text("unexpected status ", ex.status));
}

/// Parse data step bytes at a time. Every call that made, and how it ended.
string parseForm(const(ubyte)[] data, size_t step)
{
    string calls;
    bool open;
    MultipartParser form = new MultipartParser("multipart/form-data; boundary=x")
        .maxParts(20)
        .onPart((ref const(MultipartPart) part)
        {
            check(open == false, "part within a part");
            check(part.name !is null, "part without a name");
            open = true;
            calls ~= text("[", part, "]");
        })
        .onData((const(ubyte)[] piece)
        {
            check(open && piece.length > 0, "data without a part, or empty");
            calls ~= cast(const(char)[])piece;
        })
        .onEnd(()
        {
            check(open, "end without a part");
            open = false;
            calls ~= "[end]";
        });
    try
    {
        for (size_t i; i < data.length; i += step)
            form.write(data[i .. i + step < data.length ? i + step : data.length]);
        form.finish();
    }
    catch (HTTPServerException ex)
    {
        check(ex.status == 400 || ex.status == 413, text("unexpected status ", ex.status));
        return text(calls, "[", ex.status, "]");
    }
    check(open == false, "form ended within a part");
    return calls;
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
    // Streamed uploads, and how often one ended
    shared int uploads, ended;
    HTTPServer server = new HTTPServer()
        .maxUploadSize(1 << 20)
        .connectionTimeout(2)
        .requestCheck((ref HTTPRequest req)
        {
            if (req.method == "POST")
                req.maxUploadSize(1 << 16);
            if (req.path == "/upload")
            {
                size_t size;
                bool waited;
                atomicOp!"+="(uploads, 1);
                req.streamBody((const(ubyte)[] data)
                {
                    waited = waited == false;
                    if (waited)
                        return STREAM_WAIT;
                    size_t n = data.length < 3 ? data.length : 3;
                    size += n;
                    return n;
                },
                (ref HTTPRequest r)
                {
                    atomicOp!"+="(ended, 1);
                    answer(r, text(size));
                },
                () { atomicOp!"+="(ended, 1); });
            }
            return req.path != "/user/42";
        })
        .get("/", (ref HTTPRequest req) => answer(req, "ok"))
        .post("/echo", (ref HTTPRequest req) => answer(req, cast(const(char)[])req.payload))
        .get("/user/:id", (ref HTTPRequest req) => answer(req, req.params["id"]))
        .get("/q", (ref HTTPRequest req) => answer(req, req.query("a")))
        .get("/s", (ref HTTPRequest req) => streamFive(req));
    server.start("127.0.0.1", 0);
    scope(success) check(atomicLoad(ended) == atomicLoad(uploads), text(uploads, " uploads, ", ended, " ended"));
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

/// Feed data to a WebSocket as frames from the peer, then check each message received.
void webSocketTarget(const(ubyte)[] data)
{
    import core.sys.posix.fcntl : fcntl, F_GETFL, F_SETFL, O_NONBLOCK;
    import core.sys.posix.sys.socket : AF_UNIX, SHUT_WR, SOCK_STREAM, shutdown, socketpair;
    import core.sys.posix.unistd : close;
    import core.time : seconds;
    import std.utf : validate;
    import ddhttpd.transport : Transport;

    enum size_t LIMIT = 256;

    int[2] pair;
    check(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0, "socketpair failed");
    // The peer sends nothing past data, and its buffer takes all replies
    shutdown(pair[1], SHUT_WR);
    scope(exit) close(pair[1]);
    fcntl(pair[0], F_SETFL, fcntl(pair[0], F_GETFL) | O_NONBLOCK);

    Transport io;
    io.sock = pair[0];
    scope(exit) io.close();
    WebSocketConnection ws = WebSocketConnection(io, data.dup, LIMIT, 1.seconds);

    while (true)
    {
        WebSocketMessage msg;
        try
            msg = ws.receive();
        catch (Exception)
            return;

        switch (msg.opcode)
        {
        case WebSocketOpcode.text:
            validate(msg.text);
            goto case;
        case WebSocketOpcode.binary:
            check(msg.data.length <= LIMIT, text("message of ", msg.data.length, " past the limit"));
            break;
        case WebSocketOpcode.close:
            check(msg.data.length <= 125 && msg.data.length != 1, "bad close payload");
            check(ws.isClosed, "close not answered");
            return;
        default:
            check(false, text("unexpected opcode ", msg.opcode));
        }
    }
}

/// Reply 200 with a copy of text.
void answer(ref HTTPRequest req, const(char)[] text_)
{
    req.reply(200, HTTPReply.copyBuffer(text_), "text/plain");
}

/// Stream five pieces of unknown total length, waiting before each.
void streamFive(ref HTTPRequest req)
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

/// Starting inputs for every target.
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
    "POST /upload HTTP/1.1\r\nHost: x\r\nContent-Length: 11\r\n\r\nhello world" ~
        "POST /upload HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n" ~
        "5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\n\r\n",
    "GET / HTTP/1.1\r\nHost: x\r\n\r\nGET /q?a=2 HTTP/1.1\r\nHost: x\r\n\r\n" ~
        "POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\nhi",
    "\r\n\r\nGET / HTTP/1.1\r\nHost: x\r\nX-A:  padded \t\r\nX-B:\r\n\r\n",
    "GET /s HTTP/1.1\r\nHost: x\r\n\r\nGET /s HTTP/1.0\r\n\r\n",
    "a\r\n0123456789\r\n0\r\n\r\n",
    // Forms
    "--x\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n" ~
        "--x\r\nContent-Disposition: form-data; name=\"f\"; filename=\"%22b\\\"\"\r\n" ~
        "Content-Type: text/plain\r\n\r\nx\r\n--\r\n-x\r\n--x--\r\n",
    "Multipart/Form-Data; charset=utf-8; boundary=\"a b;c\"",
    // WebSocket frames, masked with 01 02 03 04: text, fragments around a ping, close
    "\x81\x82\x01\x02\x03\x04\x69\x6b",
    "\x01\x82\x01\x02\x03\x04\x69\x6b\x89\x81\x01\x02\x03\x04\x71" ~
        "\x80\x81\x01\x02\x03\x04\x22",
    "\x82\xfe\x00\x7c\x01\x02\x03\x04" ~ "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ" ~
        "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ\x88\x82\x01\x02\x03\x04\x02\xea",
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
