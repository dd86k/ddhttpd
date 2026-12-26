module ddhttpd.server;

import core.atomic : atomicStore;
import core.thread.osthread : Thread;
import std.conv : text;
import std.socket : Address, Socket;
import ddhttpd.daemon;
import ddhttpd.http : equalsIgnoreCase, formatDecimal, hasDotSegment, hasToken,
    HeaderField, HTTPVersion, isWebSocketKey, percentDecode, queryArgument,
    reasonPhrase, sameOrigin;
import ddhttpd.transport : Transport;
import ddhttpd.utils : escapeHtml;
import ddhttpd.websocket : WebSocketConnection, ws_compute_accept, ws_start;

public import ddhttpd.daemon : StreamReader, StreamWriter, STREAM_WAIT, STREAM_ABORT;

/// Printable ddhttpd version
enum DDHTTPD_VERSION = "0.2.0";

/// Route handler. Returning without a reply answers 500.
alias RequestHandler = void delegate(ref HTTPRequest);
/// Handler for exceptions thrown by route handlers, see HTTPServer.onError.
alias ErrorHandler = void delegate(ref HTTPRequest, Exception);

/// Flags for HTTPServer.start.
enum StartFlags : uint
{
    none      = 0,
    /// Print debug messages to stderr.
    debugLog  = 1,
    /// Listen on IPv6 only.
    ipv6      = 2,
    /// Listen on IPv6 and IPv4.
    dualStack = 4 | ipv6,
}

/// Common Content-Type values.
enum ContentType : string
{
    textHtml        = "text/html",
    textPlain       = "text/plain",
    textCss         = "text/css",
    textJavascript  = "text/javascript",
    textEventStream = "text/event-stream",
    applicationJson = "application/json",
    applicationXml  = "application/xml",
    applicationOctetStream = "application/octet-stream",
}

/// HTTP status codes, see RFC 9110.
enum HTTPStatus : int
{
    continue_                   = 100,
    switchingProtocols          = 101,
    ok                          = 200,
    created                     = 201,
    accepted                    = 202,
    nonAuthoritativeInformation = 203,
    noContent                   = 204,
    resetContent                = 205,
    partialContent              = 206,
    multipleChoices             = 300,
    movedPermanently            = 301,
    found                       = 302,
    seeOther                    = 303,
    notModified                 = 304,
    temporaryRedirect           = 307,
    permanentRedirect           = 308,
    badRequest                  = 400,
    unauthorized                = 401,
    paymentRequired             = 402,
    forbidden                   = 403,
    notFound                    = 404,
    methodNotAllowed            = 405,
    notAcceptable               = 406,
    proxyAuthenticationRequired = 407,
    requestTimeout              = 408,
    conflict                    = 409,
    gone                        = 410,
    lengthRequired              = 411,
    preconditionFailed          = 412,
    contentTooLarge             = 413,
    uriTooLong                  = 414,
    unsupportedMediaType        = 415,
    rangeNotSatisfiable         = 416,
    expectationFailed           = 417,
    misdirectedRequest          = 421,
    unprocessableContent        = 422,
    tooEarly                    = 425,
    upgradeRequired             = 426,
    preconditionRequired        = 428,
    tooManyRequests             = 429,
    requestHeaderFieldsTooLarge = 431,
    unavailableForLegalReasons  = 451,
    internalServerError         = 500,
    notImplemented              = 501,
    badGateway                  = 502,
    serviceUnavailable          = 503,
    gatewayTimeout              = 504,
    httpVersionNotSupported     = 505,
}

/// Thrown by a handler to answer with an error page for status.
///
/// Without an onError handler, the page shows msg, HTML-escaped, or the
/// standard reason phrase when msg is null.
class HTTPServerException : Exception
{
    ///
    this(int status, string msg = null,
        string file = __FILE__, size_t line = __LINE__)
    {
        this.status = status;
        super(msg ? msg : reasonPhrase(status), file, line);
    }

    /// HTTP status code to answer with.
    int status;
}

/// Response body for HTTPRequest.reply.
struct HTTPReply
{
    /// Create a malloc'd reply that grows as it is written and gets freed
    /// once sent, starting with size bytes of capacity.
    static HTTPReply create(size_t size = 4096)
    {
        import core.stdc.stdlib : malloc;
        HTTPReply r;
        r.buffer = cast(char*)malloc(size);
        if (r.buffer == null)
            throw new Exception("malloc failed");
        r.capacity = size;
        r.mode = BodyMemory.mustFree;
        return r;
    }

    /// Create a reply referencing data, which must outlive the response.
    static HTTPReply staticBuffer(inout(void)[] data)
    {
        HTTPReply r;
        r.buffer = cast(char*)data.ptr;
        r.length = data.length;
        r.mode = BodyMemory.persistent;
        return r;
    }

    /// Create a reply copied from data when sent, for stack or temporary data.
    static HTTPReply copyBuffer(const(void)[] data)
    {
        HTTPReply r;
        r.buffer = cast(char*)data.ptr;
        r.length = data.length;
        r.mode = BodyMemory.mustCopy;
        return r;
    }

    /// Resize the buffer of a create() reply to newcap bytes.
    void reserve(size_t newcap)
    {
        import core.stdc.stdlib : realloc;
        assert(mode == BodyMemory.mustFree, "reserve only valid on dynamic replies");
        char *p = cast(char*)realloc(buffer, newcap);
        if (p == null)
            throw new Exception("realloc failed");
        buffer = p;
        capacity = newcap;
    }

    /// Append data.
    void put(const(char)[] data)
    {
        ensureCapacity(data.length);
        buffer[length .. length + data.length] = data[];
        length += data.length;
    }

    /// Append c.
    void put(char c)
    {
        ensureCapacity(1);
        buffer[length] = c;
        length += 1;
    }

    /// Append args formatted with fmt, as std.format.
    void writef(Args...)(string fmt, Args args)
    {
        import std.format : formattedWrite;
        formattedWrite(this, fmt, args);
    }

    /// Body written so far.
    const(char)[] opSlice()
    {
        return buffer[0 .. length];
    }

    /// Body length in bytes.
    size_t size()
    {
        return length;
    }

private:
    /// Bytes added on top of 1.5x growth, so small replies do not realloc on every put.
    enum GROWTH_PAD = 4096;

    /// Grow the buffer to fit incoming more bytes.
    void ensureCapacity(size_t incoming)
    {
        if (length + incoming <= capacity)
            return;
        size_t newcap = capacity;
        while (newcap < length + incoming)
            newcap += (newcap >> 1) + GROWTH_PAD;
        reserve(newcap);
    }

    char *buffer;
    size_t capacity;
    size_t length;
    BodyMemory mode;
}
unittest
{
    // Dynamic reply
    HTTPReply reply = HTTPReply.create(128);
    assert(reply.size == 0);
    assert(reply.capacity >= 128);

    reply.put("hello");
    assert(reply.size == 5);
    assert(reply[] == "hello");

    reply.put(" world");
    assert(reply.size == 11);
    assert(reply[] == "hello world");

    reply.put("");
    assert(reply.size == 11);
    assert(reply[] == "hello world");
}
unittest
{
    // Growth beyond initial capacity
    HTTPReply reply = HTTPReply.create(4);
    reply.put("abcdef"); // exceeds initial capacity of 4
    assert(reply.size == 6);
    assert(reply[] == "abcdef");
}
unittest
{
    // Multiple puts triggering multiple growths
    HTTPReply reply = HTTPReply.create(8);
    foreach (i; 0 .. 1000)
        reply.put("x");
    assert(reply.size == 1000);

    const(char)[] data = reply[];
    foreach (c; data)
        assert(c == 'x');
}
unittest
{
    // Reserve explicitly
    HTTPReply reply = HTTPReply.create(16);
    reply.put("abc");
    reply.reserve(4096);
    assert(reply.capacity >= 4096);
    assert(reply.size == 3);
    assert(reply[] == "abc");
}
unittest
{
    // writef
    HTTPReply reply = HTTPReply.create(64);
    reply.writef("Hello, %s! You are %d years old.", "Alice", 30);
    assert(reply[] == "Hello, Alice! You are 30 years old.");

    reply.writef(" Score: %0.1f", 9.5);
    assert(reply[] == "Hello, Alice! You are 30 years old. Score: 9.5");
}
unittest
{
    // Static buffer
    immutable string data = "hello static";
    HTTPReply reply = HTTPReply.staticBuffer(data);
    assert(reply.size == 12);
    assert(reply[] == "hello static");
}
unittest
{
    // Copy buffer from stack data
    char[16] stackbuf = 0;
    stackbuf[0..5] = "stack";
    HTTPReply reply = HTTPReply.copyBuffer(stackbuf[0..5]);
    assert(reply.size == 5);
    assert(reply[] == "stack");
}

/// Request passed to a route handler.
struct HTTPRequest
{
    /// Request method, like "GET".
    string method;
    /// Percent-decoded path, without the query string.
    string path;
    /// Request body.
    ubyte[] payload;
    /// Pattern route captures, like params["id"] for "/user/:id".
    string[string] params;
    
    /// Constructed by this module for each request
    package(ddhttpd) this(Connection conn, string method_, string path_)
    {
        connection = conn;
        method = method_;
        path = path_;
    }
    
    /// Send a response with reply as body. Throws if one was already sent.
    void reply(int http_code, HTTPReply reply, const(char)[] contentType)
    {
        connection.respond(http_code, reply.buffer[0 .. reply.length], reply.mode,
            contentType, response_headers);
    }

    /// Send a response whose body comes from reader, length bytes long, or of
    /// unknown length when negative (chunked, or until close on HTTP/1.0). Call
    /// done once the stream is over, sent or not, to release what reader holds.
    /// Throws if a response was already sent.
    void replyStream(int http_code, StreamReader reader, const(char)[] contentType,
        long length = -1, void delegate() done = null)
    {
        connection.respondStream(http_code, reader, length, contentType, response_headers, done);
    }

    /// Get a request header value by name. Returns null if not found.
    string header(string key)
    {
        const(char)[] value = connection.head.header(key);
        if (value is null)
            return null;
        return value.length ? value.idup : "";
    }

    /// Add a response header to be sent with the reply. Both are referenced
    /// until the reply is sent.
    ref typeof(this) addHeader(const(char)[] key, const(char)[] value) return
    {
        response_headers ~= ResponseHeader(key, value);
        return this;
    }

    /// Send a redirect response.
    void redirect(int http_code, string location)
    {
        connection.respond(http_code, null, BodyMemory.persistent, null,
            response_headers ~ ResponseHeader("Location", location));
    }

    /// Send a JSON response.
    void replyJSON(int http_code, const(char)[] json_body)
    {
        reply(http_code, HTTPReply.copyBuffer(json_body), ContentType.applicationJson);
    }

    /// Query string argument key, "" when given without a value, null when absent.
    string query(string key)
    {
        return queryArgument(connection.head.query, key);
    }

    /// Numeric IP address of the client, without port. Behind a reverse proxy,
    /// this is the proxy.
    string remoteAddress()
    {
        return connection.peer.toString();
    }

    /// Set the largest body accepted for this request in bytes, in place of
    /// the limit of the server. 0 means unlimited. Only of use in a
    /// requestCheck, the body is already there afterwards.
    void maxUploadSize(size_t limit)
    {
        connection.uploadLimit = limit;
    }

    /// Pass the request body to writer as it arrives, in place of payload.
    /// Only from a requestCheck, and the upload limit still applies.
    ///
    /// Then one of two runs, both on the event loop thread. finished replies
    /// in place of a route once writer took the whole body. aborted cleans up
    /// if that never happens: request refused, over the limit, or client gone.
    ///
    /// Exceptions from writer are answered as in a route handler, so throwing
    /// `HTTPServerException(507)` works for a full disk.
    void streamBody(StreamWriter writer, RequestHandler finished, void delegate() aborted = null)
    {
        if (writer is null || finished is null)
            throw new Exception("Need handler function");
        if (connection.admitted)
            throw new Exception("Request body already read");
        if (connection.sink)
            throw new Exception("Request body already streamed");

        HTTPRequest later = this; // the caller's copy is gone by then
        connection.sinkFinished = ()
        {
            later.response_headers = later.connection.headers;
            finished(later);
        };
        connection.sinkAborted = aborted;
        connection.sink = writer;
    }

    /// Drop the connection without answering, discarding any reply already
    /// queued. Takes effect once the handler returns.
    void refuse()
    {
        connection.refused = true;
    }
    
private:
    Connection connection;
    ResponseHeader[] response_headers;
}

/// HTTP server, configured by chaining calls before start().
class HTTPServer
{
    /// Answer exceptions thrown by route handlers with handler, which should
    /// reply or refuse, or the request gets an empty 500. null restores the default error pages.
    typeof(this) onError(ErrorHandler handler)
    {
        state.on_error_exception = handler;
        return this;
    }
    
    /// Set the maximum allowed upload body size in bytes. Bodies are held in
    /// memory unless streamed with HTTPRequest.streamBody. 0 means unlimited.
    /// Default is 8 MiB. A requestCheck can change it for one request.
    typeof(this) maxUploadSize(size_t limit)
    {
        state.config.maxUploadSize = limit;
        return this;
    }

    /// Set the largest request head accepted, request line and headers
    /// together. Requests past it get a 431. Must be called before start().
    /// Default is 8 KiB.
    typeof(this) maxHeaderSize(size_t size)
    {
        if (size < 64)
            throw new Exception("Header size too small");
        if (state.loops.length)
            throw new Exception("Already started");
        state.config.maxHeaderSize = size;
        return this;
    }

    /// Set how long a connection may stay idle before it is dropped, in
    /// seconds. A request head must also arrive whole within that time, and a
    /// body past it at 500 bytes per second or more. 0 means never. Default is 30.
    typeof(this) connectionTimeout(uint seconds)
    {
        import core.time : dur;
        state.config.timeout = dur!"seconds"(seconds);
        return this;
    }

    version (DDHTTPD_OpenSSL)
    {
        /// Serve HTTPS with the PEM certificate chain (leaf first) and private
        /// key from these files. Must be called before start(). Throws if
        /// OpenSSL cannot load them.
        typeof(this) tls(string certChainFile, string keyFile)
        {
            import ddhttpd.transport : TlsContext;

            if (state.loops.length)
                throw new Exception("Already started");
            state.config.tls = new TlsContext(certChainFile, keyFile);
            return this;
        }
    }

    /// Set how many connections may be open at once, over all threads. Further
    /// clients wait in the listen backlog. A WebSocket counts until its handler
    /// returns. Default is 1024.
    typeof(this) maxConnections(uint count)
    {
        if (count == 0)
            throw new Exception("Need at least one connection");
        state.config.maxConnections = count;
        return this;
    }

    /// Set the largest WebSocket message accepted in bytes, fragments added up.
    /// Peers going past it get closed with 1009. 0 means unlimited. Default is 1 MiB.
    typeof(this) maxWebSocketMessage(size_t size)
    {
        state.config.maxWebSocketMessage = size;
        return this;
    }

    /// Set how long a WebSocket peer may stay silent, in seconds. A ping goes
    /// out halfway, and receive() throws if nothing came back. 0 means never.
    /// Default is 60.
    typeof(this) webSocketTimeout(uint seconds)
    {
        import core.time : dur;
        state.config.webSocketTimeout = dur!"seconds"(seconds);
        return this;
    }

    /// Set how many event loop threads serve requests. Must be called before
    /// start(). Default is 1.
    ///
    /// Handlers run on one thread each, so anything above 1 means handlers can
    /// run concurrently and whatever state they share needs its own
    /// synchronization. `std.parallelism.totalCPUs` is a reasonable value, but
    /// note it reports the machine's cores, not a container's CPU quota.
    typeof(this) threadPoolSize(uint size)
    {
        if (size == 0)
            throw new Exception("Need at least one thread");
        if (state.loops.length)
            throw new Exception("Already started");
        state.pool_size = size;
        return this;
    }

    /// Route method requests for path to handler. A path with ":name"
    /// segments is a pattern, its captures go in HTTPRequest.params.
    typeof(this) addRoute(string method, string path, RequestHandler handler)
    {
        if (!method)
            throw new Exception("Method required");
        if (!path)
            throw new Exception("Path required");
        if (path[0] != '/')
            throw new Exception("Path needs to start with '/'");
        if (!handler)
            throw new Exception("Need handler function");
        
        foreach (char c; path)
            if (c == ':')
            {
                state.pattern_routes ~= PathPattern(method, path, handler);
                return this;
            }
        
        state.exact_routes.update(path,
            {
                Route[string] routes;
                routes[method] = Route(method, path, handler);
                return routes;
            },
            (ref Route[string] routes)
            {
                routes[method] = Route(method, path, handler);
            }
        );
        
        return this;
    }

    /// Route GET requests for path to handler.
    typeof(this) get(string path, RequestHandler handler)
    {
        return addRoute("GET", path, handler);
    }

    /// Route HEAD requests for path to handler.
    typeof(this) head(string path, RequestHandler handler)
    {
        return addRoute("HEAD", path, handler);
    }

    /// Route OPTIONS requests for path to handler.
    typeof(this) options(string path, RequestHandler handler)
    {
        return addRoute("OPTIONS", path, handler);
    }

    /// Route TRACE requests for path to handler.
    typeof(this) trace(string path, RequestHandler handler)
    {
        return addRoute("TRACE", path, handler);
    }

    /// Route PUT requests for path to handler.
    typeof(this) put(string path, RequestHandler handler)
    {
        return addRoute("PUT", path, handler);
    }

    /// Route POST requests for path to handler.
    typeof(this) post(string path, RequestHandler handler)
    {
        return addRoute("POST", path, handler);
    }

    /// Route PATCH requests for path to handler.
    typeof(this) patch(string path, RequestHandler handler)
    {
        return addRoute("PATCH", path, handler);
    }

    /// Route DELETE requests for path to handler.
    typeof(this) delete_(string path, RequestHandler handler)
    {
        return addRoute("DELETE", path, handler);
    }

    /// Route CONNECT requests for path to handler.
    typeof(this) connect(string path, RequestHandler handler)
    {
        return addRoute("CONNECT", path, handler);
    }

    /// Register a WebSocket handler for the given path.
    /// The handler receives a WebSocketConnection and runs in its own thread.
    /// Browsers may only connect from the same origin, see webSocketCheck.
    typeof(this) websocket(string path, void delegate(WebSocketConnection) handler)
    {
        if (!path)
            throw new Exception("Path required");
        if (path[0] != '/')
            throw new Exception("Path needs to start with '/'");
        if (!handler)
            throw new Exception("Need handler function");
        state.ws_routes ~= WSRoute(PathPattern(null, path, null), handler);
        return this;
    }
    
    /// Decide which WebSocket upgrades to accept with check, called on the event
    /// loop thread. Returning false answers 403, unless check replied itself.
    /// Replaces the default, which refuses an Origin header that differs from
    /// Host, so check must look at Origin. null restores the default.
    typeof(this) webSocketCheck(bool delegate(ref HTTPRequest) check)
    {
        state.ws_check = check;
        return this;
    }

    /// Decide which requests to accept with check, called on the event loop
    /// thread once the headers are in and before the body is read, so payload
    /// and params are empty. Returning false answers 403, unless check replied
    /// itself. Exceptions are answered as in a route handler. Headers added
    /// with addHeader stay for the handler. Runs for every request, unknown
    /// paths and WebSocket upgrades included. null accepts everything, the default.
    typeof(this) requestCheck(bool delegate(ref HTTPRequest) check)
    {
        state.request_check = check;
        return this;
    }

    /// Get the port the server is listening on (useful when started with port 0).
    ushort port()
    {
        if (state.loops.length == 0)
            throw new Exception("Server not started");
        return state.bound_port;
    }

    /// Stop serving and wait for the event loop threads to finish.
    ///
    /// Worth calling before the program exits: the event loop threads are
    /// daemon threads, so termination does not wait for them and they may
    /// still be serving requests while the runtime shuts down.
    void stop()
    {
        foreach (ref EventLoop el; state.loops)
            if (el.thread && Thread.getThis() is el.thread)
                throw new Exception("Cannot stop the server from a request handler");

        // The loops check this at most POLL_INTERVAL msecs from now
        foreach (ref EventLoop el; state.loops)
            atomicStore(el.running, false);

        // Every thread is joined before rethrowing what a loop threw
        Throwable failure;
        foreach (ref EventLoop el; state.loops)
        {
            if (el.thread is null) // start() failed partway through
                continue;
            try
                el.thread.join();
            catch (Throwable t)
                if (failure is null)
                    failure = t;
            el.thread = null;
        }

        state.loops = null;
        if (state.listener)
        {
            state.listener.close();
            state.listener = null;
        }

        if (failure)
            throw failure;
    }
    
    /// Start serving on port of every local address, 0 to let the system pick one.
    void start(ushort port, StartFlags flags = StartFlags.none)
    {
        startDaemon(null, port, flags);
    }

    /// Start daemon mode, binding the listening socket to a specific address.
    ///
    /// The address can be a numeric IPv4 address ("127.0.0.1"), a numeric IPv6
    /// address ("::1"), or a hostname ("localhost"), which is resolved to its
    /// first matching address.
    /// Params:
    ///   address = Address to bind the listening socket to.
    ///   port = Port to listen on, 0 to let the system pick one.
    ///   flags = Additional start flags.
    void start(string address, ushort port, StartFlags flags = StartFlags.none)
    {
        if (!address)
            throw new Exception("Address required");

        startDaemon(resolveBindAddress(address, port, (flags & StartFlags.ipv6) != 0), port, flags);
    }

    /// Start daemon mode, binding the listening socket to an already resolved
    /// address, like `new InternetAddress("127.0.0.1", 8080)`.
    /// Params:
    ///   address = Address to bind the listening socket to.
    ///   flags = Additional start flags.
    void start(Address address, StartFlags flags = StartFlags.none)
    {
        if (!address)
            throw new Exception("Address required");

        startDaemon(address, 0, flags);
    }

private:

    /// Open the listening socket and start one event loop thread per pool slot.
    void startDaemon(Address address, ushort port, StartFlags flags)
    {
        if (state.loops.length)
            throw new Exception("Already started");

        if (address)
        {
            import std.socket : AddressFamily;

            if (address.addressFamily == AddressFamily.INET6)
                flags |= StartFlags.ipv6;
            else if (flags & StartFlags.ipv6)
                throw new Exception(text("IPv6 requested with non-IPv6 address '",
                    address.toAddrString(), "'"));
        }

        state.listener = createListener(address, port, flags);
        // Undoes whatever got started before something failed
        scope(failure) stop();

        // Loops of a pool all accept from this one socket, so none may block in accept
        state.listener.blocking = false;
        state.bound_port = addressPort(state.listener.localAddress);

        state.config.debugLog = (flags & StartFlags.debugLog) != 0;
        state.config.check = &admit;
        state.config.handler = &serve;

        // Each loop thread keeps this instance reachable through its loop and
        // config pointers, for as long as it runs
        state.loops = new EventLoop[](state.pool_size);
        foreach (ref EventLoop el; state.loops)
        {
            el.config = &state.config;
            el.listener = state.listener.handle;
            atomicStore(el.running, true);

            // The loop delegate points into the array, which is never resized
            Thread t = new Thread(&el.loop);
            // A program that never calls stop() should still be able to exit
            t.isDaemon = true;
            t.start();
            el.thread = t;
        }
    }

    /// Create the socket every event loop accepts from.
    static Socket createListener(Address address, ushort port, StartFlags flags)
    {
        import std.socket : AddressFamily, Internet6Address, InternetAddress,
            ProtocolType, SocketOption, SocketOptionLevel, SocketType;

        // druntime's winsock2 stops at the original Winsock 2 header and has
        // no SOMAXCONN, so take the ws2def.h value: listen() reads it as
        // "pick a sensible maximum" rather than as a literal queue length.
        version (Windows)
            enum SOMAXCONN = 0x7fff_ffff; // WinSock2.h
        else
            import core.sys.posix.sys.socket : SOMAXCONN;

        AddressFamily family = address ? address.addressFamily :
            (flags & StartFlags.ipv6 ? AddressFamily.INET6 : AddressFamily.INET);

        Socket sock = new Socket(family, SocketType.STREAM, ProtocolType.TCP);
        scope(failure) sock.close();

        // SO_REUSEADDR on Windows lets other programs take over the port
        version (Windows)
        {
            enum SO_EXCLUSIVEADDRUSE = cast(SocketOption)~4; // WinSock2.h
            sock.setOption(SocketOptionLevel.SOCKET, SO_EXCLUSIVEADDRUSE, true);
        }
        else
            sock.setOption(SocketOptionLevel.SOCKET, SocketOption.REUSEADDR, true);

        if (family == AddressFamily.INET6)
            sock.setOption(SocketOptionLevel.IPV6, SocketOption.IPV6_V6ONLY,
                (flags & StartFlags.dualStack) == StartFlags.dualStack ? 0 : 1);

        version (linux)
        {
            import core.sys.linux.netinet.tcp : TCP_FASTOPEN;
            // Optional, kernels can have it turned off
            try
                sock.setOption(SocketOptionLevel.TCP,
                    cast(SocketOption)TCP_FASTOPEN, FASTOPEN_QUEUE);
            catch (Exception) {}
        }

        if (address)
            sock.bind(address);
        else if (family == AddressFamily.INET6)
            sock.bind(new Internet6Address(Internet6Address.ADDR_ANY, port));
        else
            sock.bind(new InternetAddress(InternetAddress.ADDR_ANY, port));

        sock.listen(SOMAXCONN);
        return sock;
    }

    /// Decoded path of the request held by conn, or null after answering 400 to a bad one.
    static string decodePath(Connection conn)
    {
        string path = percentDecode(conn.head.path, false);
        // Would climb out of a directory in a handler serving files
        bool bad = hasDotSegment(path);
        // Would cut the path short for anything treating it as a C string
        foreach (char c; path)
            bad |= c == 0;
        if (bad)
        {
            conn.respond(HTTPStatus.badRequest, null, BodyMemory.persistent, null, null);
            return null;
        }
        return path;
    }

    /// Run the request check, if any, on the request held by conn.
    void admit(Connection conn)
    {
        if (state.request_check is null)
        {
            conn.admitted = true;
            return;
        }

        string path = decodePath(conn);
        if (path is null)
            return;

        HTTPRequest req = HTTPRequest(conn, methodString(conn.head.method), path);
        try
        {
            bool allowed = state.request_check(req);
            if (conn.responded || conn.refused)
                return;
            if (allowed == false)
                throw new HTTPServerException(HTTPStatus.forbidden);
            conn.headers = req.response_headers;
            conn.admitted = true;
        }
        catch (Exception ex)
            answerException(req, ex);
    }

    /// Route the request held by conn.
    void serve(Connection conn)
    {
        string path = decodePath(conn);
        if (path is null)
            return;

        HTTPRequest req = HTTPRequest(conn, methodString(conn.head.method), path);
        req.payload = conn.payload;
        req.response_headers = conn.headers;

        if (Exception ex = conn.sinkError)
        {
            conn.sinkError = null;
            return answerException(req, ex);
        }

        try
        {
            if (void delegate() finished = conn.sinkFinished)
            {
                conn.releaseSink();
                return finished();
            }

            if (state.exact_routes)
                if (Route[string] *routes = req.path in state.exact_routes)
                    if (Route *route = req.method in *routes)
                        return route.handler(req);

            foreach (ref PathPattern route; state.pattern_routes)
            {
                if (req.method == route.method && route.match(req.path, req.params))
                    return route.handler(req);
            }
            
            if (state.ws_routes.length && req.method == "GET")
            {
                const(char)[] upgrade = conn.head.header("Upgrade");
                if (upgrade && equalsIgnoreCase(upgrade, "websocket"))
                {
                    foreach (ref WSRoute wsroute; state.ws_routes)
                    {
                        if (wsroute.pattern.match(req.path, req.params))
                            return ws_handle_upgrade(req, state, wsroute.handler);
                    }
                }
            }

            throw new HTTPServerException(HTTPStatus.notFound);
        }
        catch (Exception ex)
            answerException(req, ex);
    }

    /// Answer req after its handler or check threw ex.
    void answerException(ref HTTPRequest req, Exception ex)
    {
        Connection conn = req.connection;

        // Thrown after replying, the reply stands
        if (conn.responded)
        {
            reportThrown(&state.config, "handler threw after replying", ex);
            return;
        }

        // HTTPServerException is a deliberate reply, not a failure
        if (cast(HTTPServerException)ex is null)
            reportThrown(&state.config, "handler threw", ex);

        try
        {
            if (state.on_error_exception)
                return state.on_error_exception(req, ex);

            // The handler's headers may be what failed
            req.response_headers = null;

            if (HTTPServerException hex = cast(HTTPServerException)ex)
            {
                char[20] num = void;
                const(char)[] page = "<!DOCTYPE html><html><body>" ~
                    formatDecimal(hex.status, num) ~ " - " ~ escapeHtml(hex.msg) ~
                    "</body></html>";
                req.reply(hex.status, HTTPReply.copyBuffer(page), ContentType.textHtml);
            }
            else
            {
                req.reply(HTTPStatus.internalServerError,
                    HTTPReply.staticBuffer(
                        `<!DOCTYPE html><html><body>Internal server error</body></html>`),
                    ContentType.textHtml);
            }
        }
        catch (Exception ex2)
        {
            reportThrown(&state.config, "error reply threw, dropping connection", ex2);
            conn.refused = true;
        }
    }

    ServerState state;
}

//
// Private functions
//

private:

/// Resolve a numeric address or hostname into an address usable for binding.
/// Params:
///   address = Numeric address or hostname.
///   port = Port number.
///   prefer_ipv6 = Select the first IPv6 result, if any.
/// Returns: Resolved address.
Address resolveBindAddress(string address, ushort port, bool prefer_ipv6)
{
    import std.socket : AddressFamily, AddressInfo, getAddressInfo, SocketException, SocketType;

    AddressInfo[] infos;
    try
    {
        infos = getAddressInfo(address, text(port), SocketType.STREAM);
    }
    catch (SocketException ex)
    {
        throw new Exception(text("Could not resolve address '", address, "': ", ex.msg));
    }

    if (infos.length == 0)
        throw new Exception(text("No addresses found for '", address, "'"));

    if (prefer_ipv6)
        foreach (ref AddressInfo info; infos)
            if (info.family == AddressFamily.INET6)
                return info.address;

    return infos[0].address;
}

/// A single url path route
struct Route
{
    string method;
    string path;
    RequestHandler handler;
}

struct WSRoute
{
    PathPattern pattern;
    void delegate(WebSocketConnection) handler;
}

struct ServerState
{
    Route[string][string] exact_routes;
    PathPattern[] pattern_routes;
    WSRoute[] ws_routes;
    /// Accepts or refuses requests before their body is read, null for all
    bool delegate(ref HTTPRequest) request_check;
    /// Accepts or refuses WebSocket upgrades, null for same origin only
    bool delegate(ref HTTPRequest) ws_check;
    ErrorHandler on_error_exception;
    /// Limits and dispatch shared with the event loops
    LoopConfig config;
    /// One per pool slot, empty until start()
    EventLoop[] loops;
    /// Listening socket all loops accept from, null until start()
    Socket listener;
    ushort bound_port;
    uint pool_size = 1;
}

/// TCP Fast Open queue length, MHD's default.
enum FASTOPEN_QUEUE = 10;

/// Port an address is bound to.
ushort addressPort(Address address)
{
    import std.conv : to;
    return to!ushort(address.toPortString());
}

/// method as a string, without allocating for the common ones.
string methodString(const(char)[] method)
{
    switch (method)
    {
    case "GET":     return "GET";
    case "HEAD":    return "HEAD";
    case "POST":    return "POST";
    case "PUT":     return "PUT";
    case "DELETE":  return "DELETE";
    case "PATCH":   return "PATCH";
    case "OPTIONS": return "OPTIONS";
    default:        return method.idup;
    }
}

/// Whether check, or the same origin rule without one, accepts the upgrade req.
bool ws_allowed(ref HTTPRequest req, bool delegate(ref HTTPRequest) check)
{
    if (check)
        return check(req);
    // Browsers always send Origin, other clients rarely do
    string origin = req.header("Origin");
    return origin is null || sameOrigin(origin, req.header("Host"));
}

/// Answer a WebSocket upgrade request, handing the connection to handler once
/// switched, with the WebSocket limits and check of state.
void ws_handle_upgrade(ref HTTPRequest req, ref ServerState state,
    void delegate(WebSocketConnection) handler)
{
    Connection conn = req.connection;

    if (conn.head.header("Sec-WebSocket-Version") != "13")
    {
        ResponseHeader[1] supported = [ ResponseHeader("Sec-WebSocket-Version", "13") ];
        conn.respond(HTTPStatus.upgradeRequired, null, BodyMemory.persistent, null, supported[]);
        return;
    }

    HeaderField[] fields; // The request head does not outlive the upgrade
    bool wanted;
    foreach (ref const(HeaderField) f; conn.head.headers)
    {
        fields ~= HeaderField(f.name.idup, f.value.idup);
        wanted |= equalsIgnoreCase(f.name, "Connection") && hasToken(f.value, "upgrade");
    }

    const(char)[] key = conn.head.header("Sec-WebSocket-Key");
    if (wanted == false || conn.head.version_ != HTTPVersion.http11 || isWebSocketKey(key) == false)
    {
        conn.respond(HTTPStatus.badRequest, null, BodyMemory.persistent, null, null);
        return;
    }

    bool allowed = ws_allowed(req, state.ws_check);
    if (conn.responded || conn.refused)
        return;
    if (allowed == false)
        throw new HTTPServerException(HTTPStatus.forbidden);

    LoopConfig *config = &state.config;
    string[string] params = req.params;
    string query = conn.head.query.idup;
    string address = req.remoteAddress;
    ResponseHeader[3] headers = [
        ResponseHeader("Upgrade", "websocket"),
        ResponseHeader("Connection", "Upgrade"),
        ResponseHeader("Sec-WebSocket-Accept", ws_compute_accept(key)),
    ];
    req.connection.upgrade(headers[],
        (Transport io, ubyte[] extra)
        {
            WebSocketConnection ws = WebSocketConnection(io, extra,
                config.maxWebSocketMessage, config.webSocketTimeout);
            ws.params = params;
            ws.setRequest(fields, query, address);
            ws_start(ws, config, handler);
        });
}

struct PathPattern
{
    string[] segments;      // ["user", ":id", "posts"]
    bool[] isParam;         // [false, true, false]
    string[] paramNames;    // ["id"]
    string method;
    RequestHandler handler;
    
    this(string method_, string pattern, RequestHandler handler_)
    {
        method = method_;
        handler = handler_;
        
        if (pattern.length && pattern[0] == '/')
            pattern = pattern[1..$];
        
        import std.algorithm.iteration : splitter;
        import std.array : split;
        
        foreach (part; splitter(pattern, '/'))
        {
            if (part.length && part[0] == ':')
            {
                isParam ~= true;
                paramNames ~= part[1..$];  // Remove ':'
                segments   ~= part[1..$];
            }
            else
            {
                isParam  ~= false;
                segments ~= part;
            }
        }
    }
    
    // Match incoming path and extract parameters
    bool match(string path, out string[string] params)
    {
        if (path.length && path[0] == '/')
            path = path[1..$];
        
        import std.array : split;
        
        string[] parts = path.split('/');
        
        // Segment count must match
        if (parts.length != segments.length)
            return false;
        
        foreach (i, segment; segments)
        {
            if (isParam[i])
            {
                // Capture parameter value
                params[segment] = parts[i];
            }
            else
            {
                // Must match exactly
                if (parts[i] != segment)
                    return false;
            }
        }
        
        return true;
    }
}
unittest
{
    PathPattern pattern = PathPattern(null, "/user/:id/posts/:postId", null);
    
    string[string] params;
    
    // Should match
    assert(pattern.match("/user/123/posts/456", params));
    assert(params["id"] == "123");
    assert(params["postId"] == "456");
    
    // Should not match
    params.clear();
    assert(!pattern.match("/user/123/comments/456", params));
    assert(!pattern.match("/user/123", params));
}