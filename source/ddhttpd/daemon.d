/// Client connections and the event loop threads serving them.
///
/// Each loop owns its connections outright, so nothing here locks. Loops of a
/// pool only share the listening socket and the connection counter.
module ddhttpd.daemon;

import core.atomic : atomicLoad, atomicOp, atomicStore;
import core.stdc.stdlib : free;
import core.stdc.string : memmove;
import core.thread.osthread : Thread;
import core.time : Duration, MonoTime, msecs, seconds;
import ddhttpd.http;
import ddhttpd.net;
import ddhttpd.transport;

/// Fill buffer with the next part of a streamed body and return the byte count,
/// 0 at the end, STREAM_WAIT when nothing is ready yet, or STREAM_ABORT to drop
/// the connection. Runs on the event loop thread, so it must not block. The
/// buffer is only valid during the call.
alias StreamReader = ptrdiff_t delegate(ubyte[] buffer);

/// Take bytes from the start of data, the next part of a request body, and
/// return how many. The rest is passed again. Return STREAM_WAIT when none can
/// be taken yet, which pauses the client, or STREAM_ABORT to drop the
/// connection. Runs on the event loop thread, so it must not block. The data is
/// only valid during the call.
alias StreamWriter = ptrdiff_t delegate(const(ubyte)[] data);

/// StreamReader and StreamWriter result: not ready, call again shortly.
enum ptrdiff_t STREAM_WAIT = -1;
/// StreamReader and StreamWriter result: drop the connection.
enum ptrdiff_t STREAM_ABORT = -2;

package(ddhttpd):

/// How the response body buffer is owned.
enum BodyMemory : ubyte
{
    persistent, /// Outlives the response, sent as-is
    mustFree,   /// From malloc, freed once sent
    mustCopy,   /// Copied before respond returns
}

/// Response header set by a handler.
struct ResponseHeader
{
    const(char)[] name;
    const(char)[] value;
}

/// Settings and counters shared by every loop of a server.
struct LoopConfig
{
    /// Largest request head accepted, request line included
    size_t maxHeaderSize = 8192;
    /// Largest request body accepted, 0 for no limit
    size_t maxUploadSize = 8 << 20;
    /// Idle time before a connection is dropped, and longest wait for a request
    /// head to complete, zero for never
    Duration timeout = 30.seconds;
    /// Most connections open at once across all loops
    uint maxConnections = 1024;
    /// Largest WebSocket message accepted, 0 for no limit
    size_t maxWebSocketMessage = 1 << 20;
    /// WebSocket silence before the peer is dropped, pinged halfway, zero for never
    Duration webSocketTimeout = 60.seconds;
    /// Report failures to stderr
    bool debugLog;
    /// Decide on a request before its body is read, by setting admitted or answering.
    void delegate(Connection) check;
    /// Run the route for a request.
    void delegate(Connection) handler;
    /// Connections currently open across all loops
    shared uint connections;
    version (DDHTTPD_OpenSSL)
    {
        /// Certificate and settings when serving HTTPS, null for plain HTTP
        TlsContext tls;
    }
}

/// One event loop and the thread running it.
struct EventLoop
{
    LoopConfig *config;
    socket_t listener;
    Thread thread;
    /// Cleared by HTTPServer.stop to end the loop
    shared bool running;

    /// Longest a wait may last, so that stop() is noticed reasonably quickly
    enum int POLL_INTERVAL = 100;

    /// Accept and serve connections until running is cleared.
    void loop()
    {
        scope(exit) closeAll();

        while (atomicLoad(running))
        {
            MonoTime now = MonoTime.currTime;
            bool accepting = now >= acceptPause &&
                atomicLoad(config.connections) < config.maxConnections;

            size_t base = accepting ? 1 : 0;
            if (fds.length < base + conns.length)
                fds.length = base + conns.length;
            if (polled.length < conns.length)
                polled.length = conns.length;

            if (accepting)
                fds[0] = pollfd(listener, POLLIN, 0);
            // Streams waiting on their delegate are retried, not polled, as
            // their sockets would report ready all along. Input buffered by TLS
            // is out of sight of poll, so it gets served right away.
            size_t count;
            bool waiting, buffered;
            int timeout = POLL_INTERVAL;
            foreach (Connection c; conns)
            {
                if (c.streamWaiting)
                {
                    waiting = true;
                    if (c.retryDelay < timeout)
                        timeout = c.retryDelay;
                    continue;
                }
                if (c.inputBuffered)
                {
                    buffered = true;
                    continue;
                }
                fds[base + count] = pollfd(c.io.sock, c.pollEvents, 0);
                polled[count++] = c;
            }

            if (buffered)
                timeout = 0;
            if (base + count == 0)
                Thread.sleep(timeout.msecs); // WSAPoll refuses an empty set
            else if (pollSockets(fds[0 .. base + count], timeout) < 0)
            {
                int e = lastError();
                if (interrupted(e))
                    continue;
                throw new Exception("poll failed");
            }

            foreach (i; 0 .. count)
                if (short re = fds[base + i].revents)
                    step(polled[i], re);
            if (waiting || buffered)
                foreach (Connection c; conns)
                    step(c, 0);

            if (accepting && fds[0].revents)
                acceptAll();

            sweep(MonoTime.currTime);
        }
    }

private:
    Connection[] conns;
    pollfd[] fds;
    /// Connection behind each pollfd past the listener
    Connection[] polled;
    /// Accepting resumes at this time, after accept failed for lack of resources
    MonoTime acceptPause;

    /// Let c react to poll events re, or without any, go on with a waiting
    /// stream or buffered input. Drop c if it throws, so the loop survives.
    void step(Connection c, short re)
    {
        try
        {
            if (re)
                c.handle(re);
            else if (c.streamWaiting)
                c.advance();
            else if (c.inputBuffered)
                c.readable();
        }
        catch (Throwable t) // Errors too, like running out of memory
        {
            reportThrown(config, "connection dropped", t);
            c.close();
        }
    }

    /// Accept every pending connection the limit allows.
    void acceptAll()
    {
        while (true)
        {
            // Reserve the slot first, loops of a pool accept concurrently
            if (atomicOp!"+="(config.connections, 1) > config.maxConnections)
            {
                atomicOp!"-="(config.connections, 1);
                return;
            }

            PeerAddress peer;
            socket_t s = acceptSocket(listener, peer);
            if (s == BAD_SOCKET)
            {
                atomicOp!"-="(config.connections, 1);
                int e = lastError();
                if (interrupted(e))
                    continue;
                if (wouldBlock(e) == false)
                {
                    // Likely out of descriptors, which would leave the
                    // listener readable and the loop spinning
                    report(config, "accept failed, error ", e);
                    acceptPause = MonoTime.currTime + POLL_INTERVAL.msecs;
                }
                return;
            }

            if (setupClientSocket(s) == false)
            {
                closeSocket(s);
                atomicOp!"-="(config.connections, 1);
                continue;
            }

            Transport io;
            io.sock = s;
            version (DDHTTPD_OpenSSL)
                if (config.tls)
                {
                    io.tls = TlsSession.create(config.tls);
                    if (io.tls is null)
                    {
                        report(config, "TLS session setup failed");
                        closeSocket(s);
                        atomicOp!"-="(config.connections, 1);
                        continue;
                    }
                }
            try
                conns ~= new Connection(io, peer, config);
            catch (Throwable t)
            {
                reportThrown(config, "connection setup failed", t);
                io.close();
                atomicOp!"-="(config.connections, 1);
                acceptPause = MonoTime.currTime + POLL_INTERVAL.msecs;
                return;
            }
        }
    }

    /// Drop timed out connections, and forget closed or upgraded ones.
    void sweep(MonoTime now)
    {
        size_t kept;
        foreach (Connection c; conns)
        {
            c.checkTimeout(now);
            if (c.phase == Phase.detached)
                continue; // the upgrade handler holds its slot now
            if (c.phase == Phase.closed)
            {
                atomicOp!"-="(config.connections, 1);
                continue;
            }
            conns[kept++] = c;
        }
        conns = conns[0 .. kept];
        conns.assumeSafeAppend();
    }

    /// Close every connection, on the way out of the loop.
    void closeAll()
    {
        foreach (Connection c; conns)
        {
            if (c.phase == Phase.detached)
                continue;
            c.close();
            atomicOp!"-="(config.connections, 1);
        }
        conns = null;
    }
}

/// Where a connection is in its request/response cycle.
enum Phase : ubyte
{
    head,     /// Reading a request head
    body_,    /// Reading a request body
    write,    /// Sending a response
    linger,   /// Write side shut, draining input before closing
    closed,   /// Socket closed
    detached, /// Socket and connection slot handed off after a protocol upgrade
}

/// One client connection.
final class Connection
{
    /// Request being served. Its slices stay valid until the response is sent.
    RequestHead head;
    /// Request body, or with a sink, the part being handed to it
    ubyte[] payload;
    /// Takes the request body as it arrives, null to collect it in payload
    StreamWriter sink;
    /// Answers the request once sink took the whole body
    void delegate() sinkFinished;
    /// Called when sinkFinished never will be, may be null
    void delegate() sinkAborted;
    /// What sink threw, for the handler to answer
    Exception sinkError;
    /// Set once a response is queued for the current request
    bool responded;
    /// Set when the handler wants the connection dropped without an answer
    bool refused;
    /// Set by the check to go on with the request
    bool admitted;
    /// Largest body accepted for the current request, 0 for no limit
    size_t uploadLimit;
    /// Response headers the check left for the handler
    ResponseHeader[] headers;
    /// Address the client connected from
    PeerAddress peer;

    /// Queue the response for the current request.
    void respond(int status, const(void)[] content, BodyMemory memory,
        const(char)[] contentType, const(ResponseHeader)[] headers)
    {
        scope(failure)
            if (memory == BodyMemory.mustFree)
                free(cast(void*)content.ptr);

        startResponse(status, contentType, headers);

        bool bodyless = status < 200 || status == 204 || status == 304;
        if (bodyless == false)
        {
            put("Content-Length: ");
            char[20] num = void;
            put(formatDecimal(content.length, num));
            put("\r\n");
        }
        if (closeAfter)
            put("Connection: close\r\n");
        else if (head.version_ == HTTPVersion.http10)
            put("Connection: keep-alive\r\n");
        put("\r\n");

        if (bodyless || head.method == "HEAD")
        {
            if (memory == BodyMemory.mustFree)
                free(cast(void*)content.ptr);
        }
        else if (memory == BodyMemory.mustCopy || content.length <= INLINE_BODY)
        {
            put(cast(const(char)[])content);
            if (memory == BodyMemory.mustFree)
                free(cast(void*)content.ptr);
        }
        else
        {
            wbody = cast(const(ubyte)[])content;
            if (memory == BodyMemory.mustFree)
                wfree = cast(void*)content.ptr;
        }
        phase = Phase.write;
    }

    /// Queue a response whose body comes from reader, length bytes long or
    /// unknown when negative. Call done once the stream is over, however it ended.
    void respondStream(int status, StreamReader reader, long length, const(char)[] contentType,
        const(ResponseHeader)[] headers, void delegate() done)
    {
        scope(failure)
            if (done)
                done();

        startResponse(status, contentType, headers);

        bool bodyless = status < 200 || status == 204 || status == 304;
        if (bodyless == false)
        {
            if (length >= 0)
            {
                put("Content-Length: ");
                char[20] num = void;
                put(formatDecimal(length, num));
                put("\r\n");
            }
            else if (head.version_ == HTTPVersion.http11)
                put("Transfer-Encoding: chunked\r\n");
            else
                closeAfter = true; // HTTP/1.0 reads the body until the connection closes
        }
        if (closeAfter)
            put("Connection: close\r\n");
        else if (head.version_ == HTTPVersion.http10)
            put("Connection: keep-alive\r\n");
        put("\r\n");

        streamDone = done;
        if (bodyless || head.method == "HEAD" || length == 0)
            endStream();
        else
        {
            stream = reader;
            streamChunked = length < 0 && head.version_ == HTTPVersion.http11;
            streamLeft = length;
        }
        phase = Phase.write;
    }

    /// Forget the sink without calling sinkAborted, for the handler to finish the upload.
    void releaseSink()
    {
        sink = null;
        sinkFinished = null;
        sinkAborted = null;
    }

    /// Queue a "101 Switching Protocols" response, then hand the transport and
    /// any bytes already received past the request to onUpgrade once it is sent.
    /// onUpgrade takes over the connection's count in LoopConfig.connections.
    void upgrade(const(ResponseHeader)[] headers, void delegate(Transport, ubyte[]) onUpgrade_)
    {
        startResponse(101, null, headers);
        put("\r\n");
        onUpgrade = onUpgrade_;
        phase = Phase.write;
    }

private:
    Transport io;
    Phase phase;
    LoopConfig *config;
    /// Last time anything was read or written
    MonoTime lastActive;
    /// Start of the wait for a request, then of its head, then of its body
    MonoTime began;
    /// Set once the first byte of a request head arrived
    bool headStarted;
    /// Next time to check that the client of a waiting stream is still there
    MonoTime peerCheck;

    /// Input buffer. The current request head sits at its start, so body bytes
    /// never get compacted below headEnd.
    ubyte[] rbuf;
    size_t rstart, rend;
    size_t headEnd;
    /// Where the search for the end of the head resumes
    size_t scanned;
    HeaderField[] fields;
    ChunkedDecoder chunks;
    /// Body bytes still expected when framing is length
    ulong remaining;
    /// Body bytes decoded so far
    ulong received;
    /// Set once the whole body is decoded
    bool bodyEnded;
    /// Bytes of payload the sink already took
    size_t delivered;

    /// Response head, and the body too when small or copied
    char[] wbuf;
    size_t wlen;
    /// Bytes of wbuf then wbody already sent
    size_t woff;
    const(ubyte)[] wbody;
    /// Freed once wbody is sent
    void *wfree;
    bool closeAfter;
    void delegate(Transport, ubyte[]) onUpgrade;

    /// Source of a streamed body, null when not streaming
    StreamReader stream;
    /// Called once the stream is over
    void delegate() streamDone;
    /// Body bytes still owed by the stream, negative when the length is unknown
    long streamLeft;
    bool streamChunked;
    /// Stream or sink was not ready, retried by the loop instead of polled
    bool streamWaiting;
    /// Longest wait before that retry in msecs, 0 once data moved
    int retryDelay;
    /// Stream data, with room for a chunk size line before it and CRLF after
    ubyte[] sbuf;

    /// Room for body bytes and chunk lines past the largest head
    enum READ_WINDOW = 4096;
    /// Bodies up to this size are copied after the head to save a send
    enum INLINE_BODY = 1024;
    /// Longest wait for a client to close after the server shut its side
    enum LINGER_TIME = 2.seconds;
    /// Most bytes asked from a stream reader at once
    enum STREAM_CHUNK = 16 * 1024;
    /// Most bytes sent in one go before other connections get their turn
    enum FLUSH_BUDGET = 256 * 1024;
    /// Most reads in one go while draining input before closing
    enum LINGER_READS = 16;
    /// Slowest average upload tolerated past the timeout, in bytes per second
    enum MIN_BODY_RATE = 500;
    /// Wait between checks for a client that left a waiting stream
    enum PEER_CHECK = 1.seconds;
    /// Longest wait between retries of a stream or sink, in msecs. Starts at 1
    /// and doubles, as a pipe that just moved data is soon ready for more.
    enum int STREAM_RETRY = 10;
    /// Room for a chunk size in hex and its CRLF
    enum CHUNK_PREFIX = size_t.sizeof * 2 + 2;

    this(Transport io_, PeerAddress peer_, LoopConfig *config_)
    {
        io = io_;
        peer = peer_;
        config = config_;
        lastActive = began = MonoTime.currTime;
    }

    /// React to poll events re.
    void handle(short re)
    {
        if (re & (POLLERR | POLLNVAL))
        {
            close();
            return;
        }

        if (phase == Phase.write)
        {
            if (re & POLLOUT)
                advance();
            else if (re & POLLHUP)
                close();
            return;
        }

        if ((re & POLLOUT) && io.flushQueued() == IO_FAILED)
        {
            close();
            return;
        }
        if (re & (POLLIN | POLLHUP))
            readable();
    }

    /// Poll events this connection waits for.
    short pollEvents()
    {
        if (phase == Phase.write)
            return POLLOUT;
        if (phase != Phase.linger && io.wantsWrite())
            return POLLIN | POLLOUT;
        return POLLIN;
    }

    /// Whether input sits decrypted or undecrypted in user space while a
    /// request is being read, where poll cannot see it.
    bool inputBuffered()
    {
        return (phase == Phase.head || phase == Phase.body_) && io.hasBuffered();
    }

    /// Read what arrived and act on it.
    void readable()
    {
        if (phase == Phase.linger)
        {
            ubyte[4096] sink = void;
            // Bounded, a fast sender would hold the loop. poll reports the rest.
            foreach (_; 0 .. LINGER_READS)
            {
                ptrdiff_t n = recvSome(io.sock, sink);
                if (n > 0)
                    continue;
                if (n < 0 && wouldBlock(lastError()))
                    return;
                close();
                return;
            }
            return;
        }

        if (rbuf is null)
            rbuf = new ubyte[](config.maxHeaderSize + READ_WINDOW);
        if (rend == rbuf.length)
            compact();
        if (rend == rbuf.length)
        {
            // Unreachable while the step functions keep their limits
            fail(400);
            advance();
            return;
        }

        ptrdiff_t n = io.receive(rbuf[rend .. $]);
        if (n == IO_WAIT)
            return;
        if (n <= 0)
        {
            close();
            return;
        }

        rend += n;
        lastActive = MonoTime.currTime;
        advance();
    }

    /// Run the state machine as far as buffered data allows.
    void advance()
    {
        while (true)
        {
            final switch (phase)
            {
            case Phase.head:
                if (stepHead() == false)
                    return;
                break;
            case Phase.body_:
                if (stepBody() == false)
                    return;
                break;
            case Phase.write:
                if (flush() == false)
                    return;
                finish();
                break;
            case Phase.linger, Phase.closed, Phase.detached:
                return;
            }
        }
    }

    /// Parse a request head if one is complete. False when more input is needed.
    bool stepHead()
    {
        // Empty lines before a request line are to be ignored (RFC 9112 §2.2)
        while (rend - rstart >= 2 && rbuf[rstart] == '\r' && rbuf[rstart + 1] == '\n')
            rstart += 2;
        if (rstart == rend)
        {
            rstart = rend = scanned = 0;
            return false;
        }
        if (rstart > 0)
            compact();
        if (headStarted == false)
        {
            headStarted = true;
            began = lastActive;
        }

        size_t end = findHeadEnd(rbuf[0 .. rend], scanned);
        if (end == 0)
        {
            scanned = rend;
            if (rend < config.maxHeaderSize)
                return false;
            fail(431);
            return true;
        }
        if (end > config.maxHeaderSize)
        {
            fail(431);
            return true;
        }

        scanned = 0;

        if (int status = parseRequestHead(cast(const(char)[])rbuf[0 .. end], fields, head))
        {
            fail(status);
            return true;
        }

        headEnd = rstart = end;

        if (admit() == false)
            return true;

        final switch (head.framing)
        {
        case BodyFraming.none:
            dispatch();
            return true;
        case BodyFraming.length:
            if (uploadLimit && head.contentLength > uploadLimit)
            {
                fail(413);
                return true;
            }
            if (head.contentLength == 0)
            {
                dispatch();
                return true;
            }
            remaining = head.contentLength;
            break;
        case BodyFraming.chunked:
            chunks = ChunkedDecoder.init;
            break;
        }

        if (head.expectContinue && head.version_ == HTTPVersion.http11 && rstart == rend)
        {
            // NOTE: Best effort. If the socket cannot take these few bytes
            //       right away, the client sends the body after its own wait.
            static immutable string CONTINUE = "HTTP/1.1 100 Continue\r\n\r\n";
            io.transmit(CONTINUE);
        }

        phase = Phase.body_;
        began = MonoTime.currTime;
        received = 0;
        bodyEnded = false;
        return true;
    }

    /// Take body bytes from the buffer. False when more input is needed, or
    /// the sink is not ready.
    bool stepBody()
    {
        // The sink takes what it left before anything new gets decoded
        if (sink is null || payload.length == 0)
            if (int status = decodeBody())
            {
                fail(status);
                return true;
            }
        if (sink && deliver() == false)
            return streamWaiting == false;
        if (bodyEnded == false)
            return false;
        dispatch();
        return true;
    }

    /// Append the body bytes in the buffer to payload, and set bodyEnded after
    /// the last. Return 0, or an error status.
    int decodeBody()
    {
        size_t before = payload.length;
        if (head.framing == BodyFraming.length)
        {
            size_t avail = rend - rstart;
            size_t take = remaining < avail ? cast(size_t)remaining : avail;
            payload ~= rbuf[rstart .. rstart + take];
            rstart += take;
            remaining -= take;
            bodyEnded = remaining == 0;
        }
        else
        {
            size_t used;
            ChunkedDecoder.Result r = chunks.feed(rbuf[rstart .. rend], payload, used);
            rstart += used;
            if (uploadLimit && received + (payload.length - before) > uploadLimit)
                return 413;
            if (r == ChunkedDecoder.Result.invalid)
                return 400;
            bodyEnded = r == ChunkedDecoder.Result.done;
        }
        received += payload.length - before;
        if (rstart == rend)
            rstart = rend = headEnd;
        return 0;
    }

    /// Hand payload to the sink, then empty it. False when the sink is not
    /// ready, or the upload failed.
    bool deliver()
    {
        while (delivered < payload.length)
        {
            ptrdiff_t n;
            try
                n = sink(payload[delivered .. $]);
            catch (Exception ex)
            {
                closeAfter = true; // the rest of the body stays unread
                sinkError = ex;
                dispatch();
                abortSink();
                return false;
            }
            catch (Throwable t)
            {
                reportThrown(config, "body writer failed", t);
                fail(500);
                return false;
            }

            if (n == STREAM_WAIT || n == 0)
            {
                pause();
                return false;
            }
            if (n < 0 || n > payload.length - delivered)
            {
                close();
                return false;
            }
            delivered += n;
            retryDelay = 0;
        }

        streamWaiting = false;
        delivered = 0;
        payload.length = 0;
        payload.assumeSafeAppend();
        return true;
    }

    /// Forget the sink, if any, and let its owner clean up.
    void abortSink()
    {
        if (sink is null)
            return;
        void delegate() aborted = sinkAborted;
        releaseSink();
        streamWaiting = false;
        if (aborted is null)
            return;
        try
            aborted();
        catch (Throwable t)
            reportThrown(config, "upload aborted callback threw", t);
    }

    /// Have the loop retry a stream or sink that was not ready, or close if
    /// the client left meanwhile.
    void pause()
    {
        streamWaiting = true;
        retryDelay = retryDelay == 0 ? 1 : retryDelay * 2;
        if (retryDelay > STREAM_RETRY)
            retryDelay = STREAM_RETRY;
        // The server is the one idle here, not the client
        MonoTime now = MonoTime.currTime;
        began += now - lastActive;
        lastActive = now;
        // Not polled meanwhile, so a client that left goes unnoticed
        if (now >= peerCheck)
        {
            peerCheck = now + PEER_CHECK;
            if (clientLeft())
                close();
        }
    }

    /// Whether the client of a waiting stream or sink closed its side too early.
    bool clientLeft()
    {
        if (phase != Phase.body_)
            return peerGone(io.sock);
        // The rest of the body may still wait here, sent before it closed
        if (bodyEnded || io.hasBuffered() || peerGone(io.sock) == false)
            return false;
        size_t unread = unreadBytes(io.sock);
        return head.framing == BodyFraming.length ? unread < remaining : unread == 0;
    }

    /// Run the check on a request whose body is still to be read. False once
    /// it is answered or dropped.
    bool admit()
    {
        uploadLimit = config.maxUploadSize;
        admitted = false;
        // An answer leaves the body unread, it must not pass for the next request
        closeAfter = head.framing == BodyFraming.chunked || head.contentLength > 0;
        bool ran = run(config.check);
        if (ran && admitted && responded == false)
        {
            closeAfter = false;
            return true;
        }
        if (ran && responded == false)
            fail(500);
        abortSink();
        return false;
    }

    /// Hand the complete request to its route.
    void dispatch()
    {
        if (run(config.handler) && responded == false)
            fail(500);
    }

    /// Call callback on the request. False when it failed or dropped the connection.
    bool run(void delegate(Connection) callback)
    {
        refused = false;
        try
            callback(this);
        catch (Throwable t)
        {
            // Every Exception is answered by the handler, so this is an Error
            reportThrown(config, "handler failed", t);
            if (responded == false)
                fail(500);
            else if (phase == Phase.write)
                closeAfter = true;
            else // response left half built
                close();
            return false;
        }
        if (refused)
        {
            close();
            return false;
        }
        return true;
    }

    /// Answer with an empty error response, then close.
    void fail(int status)
    {
        closeAfter = true;
        respond(status, null, BodyMemory.persistent, null, null);
        abortSink();
    }

    /// Send what is pending. True once everything went out, false when the
    /// socket is full, the connection closed, or others should get their turn.
    bool flush()
    {
        size_t sent;
        while (true)
        {
            const(void)[] chunk = woff < wlen
                ? cast(const(void)[])wbuf[woff .. wlen]
                : cast(const(void)[])wbody[woff - wlen .. $];
            if (chunk.length == 0)
            {
                if (stream is null)
                {
                    // TLS may still hold encrypted output
                    ptrdiff_t queued = io.flushQueued();
                    if (queued == IO_FAILED)
                        close();
                    return queued == 0;
                }
                if (pull() == false)
                    return false;
                continue;
            }

            if (sent >= FLUSH_BUDGET)
                return false;
            ptrdiff_t n = io.transmit(chunk);
            if (n < 0)
            {
                if (n == IO_FAILED)
                    close();
                return false;
            }
            woff += n;
            sent += n;
            lastActive = MonoTime.currTime;
        }
    }

    /// Ask the stream reader for more and queue it as wbody. False when it had
    /// nothing ready, or the connection was dropped.
    bool pull()
    {
        if (streamLeft == 0)
        {
            endStream();
            return true;
        }

        if (sbuf is null)
            sbuf = new ubyte[](CHUNK_PREFIX + STREAM_CHUNK + 2);
        ubyte[] room = sbuf[CHUNK_PREFIX .. CHUNK_PREFIX + STREAM_CHUNK];
        if (streamLeft > 0 && streamLeft < room.length)
            room = room[0 .. cast(size_t)streamLeft];

        ptrdiff_t n;
        try
            n = stream(room);
        catch (Throwable t)
        {
            reportThrown(config, "stream reader threw", t);
            n = STREAM_ABORT;
        }

        if (n == STREAM_WAIT)
        {
            pause();
            return false;
        }
        streamWaiting = false;
        retryDelay = 0;
        if (n < 0 || n > room.length || (n == 0 && streamLeft > 0))
        {
            // Aborted, or the body cannot match what the head announced
            close();
            return false;
        }

        woff = wlen;
        if (n == 0)
        {
            endStream();
            static immutable ubyte[] LAST_CHUNK = cast(immutable(ubyte)[])"0\r\n\r\n";
            wbody = streamChunked ? LAST_CHUNK : null;
            return true;
        }

        if (streamChunked == false)
        {
            if (streamLeft > 0)
                streamLeft -= n;
            wbody = room[0 .. n];
            return true;
        }

        size_t start = CHUNK_PREFIX - 2;
        sbuf[start .. CHUNK_PREFIX] = cast(const(ubyte)[])"\r\n";
        for (size_t v = n; v; v >>= 4)
            sbuf[--start] = "0123456789abcdef"[v & 15];
        sbuf[CHUNK_PREFIX + n .. CHUNK_PREFIX + n + 2] = cast(const(ubyte)[])"\r\n";
        wbody = sbuf[start .. CHUNK_PREFIX + n + 2];
        return true;
    }

    /// Forget the stream reader and call its done callback, if any.
    void endStream()
    {
        stream = null;
        streamWaiting = false;
        void delegate() done = streamDone;
        streamDone = null;
        if (done is null)
            return;
        try
            done();
        catch (Throwable t)
            reportThrown(config, "stream done callback threw", t);
    }

    /// Move on once a response is sent: next request, upgrade, or close.
    void finish()
    {
        releaseBody();

        if (onUpgrade)
        {
            void delegate(Transport, ubyte[]) cb = onUpgrade;
            onUpgrade = null;
            ubyte[] extra = rbuf[rstart .. rend].dup;
            try
                cb(io, extra);
            catch (Throwable t)
            {
                reportThrown(config, "upgrade failed", t);
                close();
                return;
            }
            io = Transport.init;
            phase = Phase.detached;
            return;
        }

        if (closeAfter)
        {
            // Closing with unread input makes the kernel send a reset, which
            // can destroy the response before the client reads it
            io.closeWrite();
            phase = Phase.linger;
            lastActive = MonoTime.currTime;
            return;
        }

        head = RequestHead.init;
        payload = null;
        headers = null;
        headEnd = 0;
        headStarted = false;
        began = MonoTime.currTime;
        responded = false;
        closeAfter = false;
        phase = Phase.head;
    }

    /// Close the connection if it stayed idle or took too long, or lingered long enough.
    void checkTimeout(MonoTime now)
    {
        bool late;
        final switch (phase)
        {
        case Phase.linger:
            late = now - lastActive >= LINGER_TIME;
            break;
        case Phase.head:
            // From a fixed point, a trickle of bytes must not extend it
            late = config.timeout > Duration.zero && now - began >= config.timeout;
            break;
        case Phase.body_:
            late = config.timeout > Duration.zero && (now - lastActive >= config.timeout ||
                now - began >= config.timeout + (received / MIN_BODY_RATE).seconds);
            break;
        case Phase.write:
            late = config.timeout > Duration.zero && now - lastActive >= config.timeout;
            break;
        case Phase.closed, Phase.detached:
            break;
        }
        if (late)
            close();
    }

    /// Close the socket and drop buffers.
    void close()
    {
        if (phase == Phase.closed)
            return;
        abortSink();
        releaseBody();
        endStream();
        io.close();
        phase = Phase.closed;
        rbuf = null;
        wbuf = null;
        sbuf = null;
        payload = null;
    }

    /// Free the response body if it was malloc'd.
    void releaseBody()
    {
        if (wfree)
            free(wfree);
        wfree = null;
        wbody = null;
    }

    /// Move unconsumed input down to the start of the buffer, or past the head while reading a body.
    void compact()
    {
        size_t floor = phase == Phase.body_ ? headEnd : 0;
        if (rstart == floor)
            return;
        size_t len = rend - rstart;
        if (len)
            memmove(rbuf.ptr + floor, rbuf.ptr + rstart, len);
        scanned = scanned > rstart ? scanned - (rstart - floor) : floor;
        rstart = floor;
        rend = floor + len;
    }

    /// Write the status line, Date, Content-Type and handler headers into wbuf.
    void startResponse(int status, const(char)[] contentType, const(ResponseHeader)[] headers)
    {
        if (responded)
            throw new Exception("Response already queued");
        if (status < 100 || status > 999)
            throw new Exception("Invalid status code");
        foreach (ref const(ResponseHeader) h; headers)
            if (unsafeHeader(h.name) || unsafeHeader(h.value) || h.name.length == 0)
                throw new Exception("Invalid response header");
        if (unsafeHeader(contentType))
            throw new Exception("Invalid content type");

        responded = true;
        if (head.keepAlive == false)
            closeAfter = true;

        wlen = woff = 0;
        char[20] num = void;
        put("HTTP/1.1 ");
        put(formatDecimal(status, num));
        put(" ");
        put(reasonPhrase(status));
        put("\r\nDate: ");
        put(currentDate());
        put("\r\n");
        if (contentType.length)
        {
            put("Content-Type: ");
            put(contentType);
            put("\r\n");
        }
        foreach (ref const(ResponseHeader) h; headers)
        {
            put(h.name);
            put(": ");
            put(h.value);
            put("\r\n");
        }
    }

    /// Append s to wbuf.
    void put(const(char)[] s)
    {
        if (wlen + s.length > wbuf.length)
        {
            size_t cap = wbuf.length ? wbuf.length : 256;
            while (cap < wlen + s.length)
                cap *= 2;
            wbuf.length = cap;
        }
        wbuf[wlen .. wlen + s.length] = s[];
        wlen += s.length;
    }
}

/// Print a message to stderr when config enables debug output. Never throws,
/// stderr may be closed or on a full disk.
package(ddhttpd)
void report(A...)(const(LoopConfig)* config, A args)
{
    if (config.debugLog)
    {
        import std.stdio : stderr;
        try
            stderr.writeln("ddhttpd: ", args);
        catch (Exception) {}
    }
}

/// Print what, t's message and where it was thrown, when debug output is on.
package(ddhttpd)
void reportThrown(const(LoopConfig)* config, string what, Throwable t)
{
    report(config, what, ": ", t.msg, " (", t.file, ":", t.line, ")");
}

private:

/// Whether s holds a CR, LF or NUL, which would let it end the header early.
bool unsafeHeader(const(char)[] s)
{
    foreach (char c; s)
        if (c == '\r' || c == '\n' || c == 0)
            return true;
    return false;
}

/// Current time as an HTTP date, formatted at most once a second per thread.
const(char)[] currentDate()
{
    import std.datetime.systime : Clock, stdTimeToUnixTime;

    static char[29] cache;  // thread-local
    static long cachedAt = long.min;

    long now = stdTimeToUnixTime(Clock.currStdTime);
    if (now != cachedAt)
    {
        formatHTTPDate(now, cache);
        cachedAt = now;
    }
    return cache[];
}
