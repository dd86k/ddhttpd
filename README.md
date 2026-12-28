# ddhttpd

ddhttpd is a minimalistic, embeddable HTTP/1.1 daemon library written in D,
with no dependencies beyond the D runtime and Phobos.

Why?
- vibe-http is too heavy (compile-time)
- vibe-http does not work with gdc
- Runs in the background on its own threads, lets me do other things

Features:
- Keep-alive, pipelining, chunked request bodies, `Expect: 100-continue`
- Streamed uploads, to a file or another program without holding them in memory
- Forms with files (`multipart/form-data`), parsed as they arrive
- Streamed responses (chunked, or with a known length), server-sent events
- HTTPS and WSS through OpenSSL 3 (optional, the default build has no dependencies)
- Exact and pattern routes (`/user/:id`)
- WebSockets
- Optional thread pool sharing one listening socket
- Limits: upload size (8 MiB by default), header size, idle and slow clients, connection count
- Request check before the body is read, for logins, rate limits and larger uploads

## Example

```d
import ddhttpd;

HTTPServer server = new HTTPServer()
    .get("/", (ref HTTPRequest req)
    {
        req.reply(200, HTTPReply.staticBuffer("hello"), ContentType.textPlain);
    });
server.start(8080);
```

A handler that returns without replying answers 500. Throw
`HTTPServerException` for an error page, like
`throw new HTTPServerException(HTTPStatus.notFound)`, or call `req.refuse()` to
drop the connection without answering.

Streaming: the reader fills a buffer each time the socket can take more, and
returns the byte count, 0 at the end, `STREAM_WAIT` when nothing is ready yet,
or `STREAM_ABORT`. It runs on the server thread, so it must not block.

```d
server.get("/count", (ref HTTPRequest req)
{
    int n;
    req.replyStream(200, (ubyte[] buf)
    {
        if (n == 10)
            return 0;
        return cast(ptrdiff_t)sformat(cast(char[])buf, "%d\n", n++).length;
    }, ContentType.textPlain);
});
```

## Refusing requests early

Request bodies are held in memory by default, so a large `maxUploadSize` lets anyone use
that much per connection. `requestCheck` runs once the headers are in, before
the body is read and before `100 Continue`. Keep the server limit small and
raise it for those who logged in:

```d
server.maxUploadSize(64 * 1024)
    .requestCheck((ref HTTPRequest req)
    {
        if (startsWith(req.path, "/upload/") == false)
            return true;
        if (loggedIn(req) == false)
        {
            req.addHeader("WWW-Authenticate", `Basic realm="uploads"`);
            req.reply(401, HTTPReply.staticBuffer("Login required"), ContentType.textPlain);
            return false;
        }
        req.maxUploadSize(64 * 1024 * 1024);
        return true;
    });
```

Returning false without a reply answers 403. The check runs on the server
thread for every request, so it should be quick. A refused request that has a
body closes the connection.

### Streaming uploads

Bodies of that size are better kept out of memory. From the same `requestCheck`,
`streamBody` passes the body to a writer as it arrives. Then either the second
delegate replies, in place of a route, or the third cleans up after an upload
that failed or was cut short:

```d
if (req.path == "/upload/file")
{
    string temp = text("upload-", randomUUID(), ".tmp");
    File *file = new File(temp, "wb"); // a plain File closes too early
    req.maxUploadSize(1024 * 1024 * 1024);
    req.streamBody((const(ubyte)[] data)
    {
        file.rawWrite(data);
        return data.length;
    },
    (ref HTTPRequest r)
    {
        file.close();
        rename(temp, "upload.bin");
        r.reply(201, HTTPReply.staticBuffer("stored"), ContentType.textPlain);
    },
    ()
    {
        file.close();
        remove(temp);
    });
}
return true;
```

The writer returns how many bytes it took and gets the rest again. For a pipe
to another program, make it non-blocking, return what `write` took, and
`STREAM_WAIT` when it is full. That pauses the client, so memory use stays the
same however slow the program is. `STREAM_ABORT` drops the connection, and an
exception is answered like one from a route handler.

NOTE: D closes a `File` when the function it was declared in returns, even if a
delegate still uses it. Allocate it with `new`, as above.

### Forms with files

`MultipartParser` splits a `multipart/form-data` body into its parts and stores none
of them. `onPart` gets the name, file name and type of each, `onData` its content in
pieces, and `onEnd` runs after. What to keep in memory or write to disk is up to them:

```d
if (req.path == "/upload/form")
{
    string[string] fields;
    string field;
    File *file = new File;
    MultipartParser form = new MultipartParser(req.header("Content-Type"))
        .onPart((ref const(MultipartPart) part)
        {
            field = part.name;
            if (part.filename.length)
                file.open(text("upload-", randomUUID(), ".tmp"), "wb");
        })
        .onData((const(ubyte)[] data)
        {
            if (file.isOpen)
                file.rawWrite(data);
            else
                fields[field] ~= cast(const(char)[])data;
        })
        .onEnd(() { file.close(); });
    req.maxUploadSize(1024 * 1024 * 1024);
    req.streamBody(&form.write, (ref HTTPRequest r)
    {
        form.finish(); // throws if the form was cut short
        r.reply(201, HTTPReply.staticBuffer("stored"), ContentType.textPlain);
    },
    () { file.close(); }); // and remove what was written
}
return true;
```

In a route handler, for forms small enough to be in memory already, call
`form.write(req.payload)` and then `form.finish()`.

The upload limit is for the whole form, so limit the fields kept in memory in
`onData`. `maxParts` limits how many parts there are, 1000 by default.

NOTE: `filename` is whatever the client sent, such as `../../etc/passwd`. Never use
it as a path.

## Client address

`req.remoteAddress` is the IP address of the client, without port, for logs or
rate limits. `ws.remoteAddress` does the same in WebSocket handlers.

Behind a reverse proxy, it is the address of the proxy. Only then read the
client from a header the proxy sets, since anyone else can forge it:

```d
string client = req.remoteAddress;
if (client == "127.0.0.1") // our proxy
    if (string real_ = req.header("X-Real-IP"))
        client = real_;
```

One IPv6 client usually owns a whole /64, so limit by the first 64 bits.

## WebSockets

Browsers may only connect from the same origin. Replace that rule with
`webSocketCheck`, for a list of origins or a session cookie, or when a proxy
rewrites `Host`.

```d
server.webSocketCheck((ref HTTPRequest req) =>
        req.header("Origin") == "https://app.example")
    .websocket("/chat/:room", (WebSocketConnection ws)
    {
        ws.sendText("welcome to " ~ ws.params["room"]);
    });
```

Handlers can read the upgrade request through `ws.header` and `ws.query`.

## HTTPS

Pick the `openssl` configuration, which links OpenSSL 3 (libssl, libcrypto):

```sdl
dependency "ddhttpd" version="~>0.1"
subConfiguration "ddhttpd" "openssl"
```

```d
server.tls("fullchain.pem", "privkey.pem").start(443);
```

TLS 1.2 is the minimum and renegotiation is off. WebSocket routes work over
TLS as well.

## Tests

```bash
dub test                             # unit tests, including the HTTP parser
dub run ddhttpd:test-integration     # end to end through libcurl
dub run ddhttpd:test-protocol        # raw socket protocol and edge cases
dub run ddhttpd:test-tls             # HTTPS and WSS, needs OpenSSL
tests/fuzz.sh zzuf [parse|serve|ws]  # mutation fuzzing with zzuf
tests/fuzz.sh libfuzzer [seconds]    # coverage guided parser fuzzing, ldc2
```

## License

BSL-1.0
