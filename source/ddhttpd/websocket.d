module ddhttpd.websocket;

import core.atomic : atomicLoad, atomicOp, cas;
import core.thread.osthread : Thread;
import core.time : Duration;
import core.sync.mutex : Mutex;
import ddhttpd.net : POLLIN, POLLOUT, WaitResult, waitSocket;
import ddhttpd.transport;

/// WebSocket frame opcodes per RFC 6455.
enum WebSocketOpcode : ubyte
{
    continuation = 0x0,
    text         = 0x1,
    binary       = 0x2,
    close        = 0x8,
    ping         = 0x9,
    pong         = 0xA,
}

/// Common close frame status codes per RFC 6455 section 7.4.1.
enum WebSocketCloseCode : ushort
{
    normal          = 1000,
    goingAway       = 1001,
    protocolError   = 1002,
    unsupportedData = 1003,
    invalidPayload  = 1007,
    policyViolation = 1008,
    messageTooBig   = 1009,
    internalError   = 1011,
}

/// A received WebSocket message, assembled from one or more frames.
struct WebSocketMessage
{
    WebSocketOpcode opcode;
    ubyte[]         data;

    /// Payload as a UTF-8 string. Only meaningful when opcode == text.
    string text() const @property { return cast(string)data; }
}

/// A live WebSocket connection passed to a registered handler.
///
/// Pings are answered automatically, pongs are dropped. A peer breaking the
/// protocol or the message size limit gets a close frame, and receive() throws.
struct WebSocketConnection
{
    /// Send a text message.
    void sendText(string payload)
    {
        send_frame(WebSocketOpcode.text, cast(const(ubyte)[])payload);
    }

    /// Send a binary message.
    void sendBinary(const(ubyte)[] payload)
    {
        send_frame(WebSocketOpcode.binary, payload);
    }

    /// Send a ping frame.
    void sendPing(const(ubyte)[] payload = null)
    {
        send_frame(WebSocketOpcode.ping, payload);
    }

    /// Send a close frame and mark the connection closed on this side.
    void close(ushort code = WebSocketCloseCode.normal, string reason = "")
    {
        if (cas(&closed, false, true) == false)
            return;

        ubyte[125] buf = void; // control frames are capped at 125 bytes
        buf[0] = cast(ubyte)(code >> 8);
        buf[1] = cast(ubyte)(code & 0xFF);
        size_t rlen = reason.length > 123 ? 123 : reason.length;
        buf[2 .. 2 + rlen] = cast(const(ubyte)[])reason[0 .. rlen];
        send_frame(WebSocketOpcode.close, buf[0 .. 2 + rlen]);
    }

    /// Block until the next application message arrives.
    /// Returns text, binary, or close frames. Handles pings internally.
    /// Throws once the peer is gone, idle past the timeout, or misbehaving.
    WebSocketMessage receive()
    {
        ubyte[]         fragments;
        WebSocketOpcode fragmentOpcode;
        bool            fragmented;

        while (true)
        {
            WSFrame f = recv_frame(fragments.length);

            switch (f.opcode)
            {
                case WebSocketOpcode.ping:
                    send_frame(WebSocketOpcode.pong, f.payload);
                    continue;

                case WebSocketOpcode.pong:
                    continue;

                case WebSocketOpcode.close:
                    if (f.payload.length == 1)
                        fail(WebSocketCloseCode.protocolError, "close frame with a partial code");
                    // Echo the status code only, the reason is not ours to repeat
                    if (cas(&closed, false, true))
                        send_frame(WebSocketOpcode.close, f.payload[0 .. f.payload.length < 2 ? $ : 2]);
                    return WebSocketMessage(WebSocketOpcode.close, f.payload);

                case WebSocketOpcode.continuation:
                    if (fragmented == false)
                        fail(WebSocketCloseCode.protocolError, "continuation outside a message");
                    fragments ~= f.payload;
                    if (f.fin)
                        return complete(fragmentOpcode, fragments);
                    continue;

                default: // text or binary, recv_frame refuses other opcodes
                    if (fragmented)
                        fail(WebSocketCloseCode.protocolError, "new message inside a fragmented one");
                    if (f.fin)
                        return complete(f.opcode, f.payload);
                    fragmented     = true;
                    fragmentOpcode = f.opcode;
                    fragments      = f.payload;
                    continue;
            }
        }
    }

    /// Whether a close frame was sent or received.
    bool isClosed() const @property { return atomicLoad(closed); }

    /// URL parameters extracted from a pattern route (e.g. /ws/:id → params["id"]).
    string[string] params;

package(ddhttpd):
    /// Wrap io, with extra as input already received, messages capped at
    /// maxMessage bytes (0 for no cap) and idle peers dropped after timeout.
    this(Transport io_, ubyte[] extra, size_t maxMessage_, Duration timeout_)
    {
        io = io_;
        pending = extra;
        maxMessage = maxMessage_;
        timeout = timeout_;
        sendLock = new Mutex;
        version (DDHTTPD_OpenSSL)
            if (io.tls)
                tlsLock = new Mutex;
    }

private:
    Transport   io;
    ubyte[]     pending; // received past the upgrade request
    shared bool closed;
    /// Largest message accepted in bytes, 0 for no limit
    size_t      maxMessage;
    /// Silence before the peer is dropped, pinged halfway, zero for never
    Duration    timeout;
    /// Keeps frames sent from several threads whole
    Mutex       sendLock;
    /// Serializes TLS session calls, null without TLS. Taken after sendLock.
    Mutex       tlsLock;

    private struct WSFrame
    {
        bool            fin;
        WebSocketOpcode opcode;
        ubyte[]         payload;
    }

    /// Send one unfragmented frame.
    void send_frame(WebSocketOpcode opcode, const(ubyte)[] payload)
    {
        ubyte[10] hdr = void;
        size_t hlen;

        hdr[0] = 0x80 | cast(ubyte)opcode; // FIN=1, no RSV bits

        ulong len = payload.length;
        if (len < 126)
        {
            hdr[1] = cast(ubyte)len;
            hlen   = 2;
        }
        else if (len <= 0xFFFF)
        {
            hdr[1] = 126;
            hdr[2] = cast(ubyte)(len >> 8);
            hdr[3] = cast(ubyte)(len & 0xFF);
            hlen   = 4;
        }
        else
        {
            hdr[1] = 127;
            foreach (i; 0 .. 8)
                hdr[2 + i] = cast(ubyte)(len >> (56 - i * 8));
            hlen = 10;
        }

        sendLock.lock();
        scope(exit) sendLock.unlock();
        send_all(hdr[0 .. hlen]);
        if (payload.length)
            send_all(payload);
        flush_all();
    }

    /// Read one frame, buffered being the size of the message so far.
    WSFrame recv_frame(size_t buffered)
    {
        ubyte[2] hdr;
        recv_exact(hdr);

        bool  fin  = (hdr[0] & 0x80) != 0;
        ubyte code = hdr[0] & 0x0F;
        ulong plen = hdr[1] & 0x7F;

        if (hdr[0] & 0x70)
            fail(WebSocketCloseCode.protocolError, "reserved bits set");
        if ((hdr[1] & 0x80) == 0)
            fail(WebSocketCloseCode.protocolError, "unmasked client frame");

        bool control;
        switch (code)
        {
            case WebSocketOpcode.continuation, WebSocketOpcode.text, WebSocketOpcode.binary:
                break;
            case WebSocketOpcode.close, WebSocketOpcode.ping, WebSocketOpcode.pong:
                if (fin == false || plen > 125)
                    fail(WebSocketCloseCode.protocolError, "fragmented or long control frame");
                control = true;
                break;
            default:
                fail(WebSocketCloseCode.protocolError, "unknown opcode");
        }

        if (plen == 126)
        {
            ubyte[2] ext;
            recv_exact(ext);
            plen = (cast(ulong)ext[0] << 8) | ext[1];
        }
        else if (plen == 127)
        {
            ubyte[8] ext;
            recv_exact(ext);
            plen = 0;
            foreach (ubyte b; ext) plen = (plen << 8) | b;
        }

        // Before allocating, the length is the peer's word
        if (plen > size_t.max ||
            (control == false && maxMessage && plen > maxMessage - buffered))
            fail(WebSocketCloseCode.messageTooBig, "message too big");

        ubyte[4] mask;
        recv_exact(mask);

        ubyte[] payload = new ubyte[](cast(size_t)plen);
        recv_exact(payload);
        foreach (size_t i, ref ubyte b; payload) b ^= mask[i & 3];

        return WSFrame(fin, cast(WebSocketOpcode)code, payload);
    }

    /// Message of opcode carrying data, once text is known to be UTF-8.
    WebSocketMessage complete(WebSocketOpcode opcode, ubyte[] data)
    {
        import std.utf : UTFException, validate;

        if (opcode == WebSocketOpcode.text)
        {
            try
                validate(cast(const(char)[])data);
            catch (UTFException)
                fail(WebSocketCloseCode.invalidPayload, "text is not UTF-8");
        }
        return WebSocketMessage(opcode, data);
    }

    /// Close with code, if not closed already, and throw with why.
    void fail(ushort code, string why)
    {
        try
            close(code);
        catch (Exception) {}
        throw new Exception("WebSocket: " ~ why);
    }

    /// Fill buf from pending bytes, then from the socket.
    void recv_exact(ubyte[] buf)
    {
        size_t off;

        if (pending.length)
        {
            size_t take = pending.length < buf.length ? pending.length : buf.length;
            buf[0 .. take] = pending[0 .. take];
            pending        = pending[take .. $];
            off            = take;
        }

        while (off < buf.length)
        {
            ptrdiff_t n = guarded(() => io.receive(buf[off .. $]));
            if (n > 0)
            {
                off += cast(size_t)n;
                continue;
            }
            if (n == IO_WAIT && await(false))
                continue;
            throw new Exception("WebSocket connection lost");
        }
    }

    /// Send all of data, waiting on the socket as needed. Call with sendLock held.
    void send_all(const(ubyte)[] data)
    {
        size_t off;
        while (off < data.length)
        {
            ptrdiff_t n = guarded(() => io.transmit(data[off .. $]));
            if (n > 0)
            {
                off += cast(size_t)n;
                continue;
            }
            if (n == IO_WAIT && await(true))
                continue;
            throw new Exception("WebSocket send failed");
        }
    }

    /// Send what TLS still holds encrypted. Call with sendLock held.
    void flush_all()
    {
        while (true)
        {
            ptrdiff_t n = guarded(() => io.flushQueued());
            if (n == 0)
                return;
            if (n == IO_WAIT && await(true))
                continue;
            throw new Exception("WebSocket send failed");
        }
    }

    /// Run op on the transport, under tlsLock when there is one.
    ptrdiff_t guarded(scope ptrdiff_t delegate() op)
    {
        if (tlsLock is null)
            return op();
        tlsLock.lock();
        scope(exit) tlsLock.unlock();
        return op();
    }

    /// Block until the socket is readable, or writable when write is set, and
    /// push out queued TLS output meanwhile. False on failure or timeout.
    bool await(bool write)
    {
        WaitResult r = wait(write, write ? timeout : timeout / 2);
        if (r == WaitResult.timedOut && write == false && atomicLoad(closed) == false)
        {
            // A live peer answers, which counts as input
            send_frame(WebSocketOpcode.ping, null);
            r = wait(false, timeout - timeout / 2);
        }
        if (r != WaitResult.ready)
            return false;
        return guarded(() => io.flushQueued()) != IO_FAILED;
    }

    /// Wait for the socket to be ready, for at most limit unless zero.
    WaitResult wait(bool write, Duration limit)
    {
        short events = write ? POLLOUT : POLLIN;
        if (guarded(() => io.wantsWrite() ? 1 : 0))
            events |= POLLOUT;
        return waitSocket(io.sock, events, limit);
    }
}

/// Compute the Sec-WebSocket-Accept value from the client's key (RFC 6455 §4.2.2).
package(ddhttpd) string ws_compute_accept(const(char)[] key)
{
    import std.digest.sha : sha1Of;
    import std.base64 : Base64;

    ubyte[20] hash = sha1Of(key ~ "258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    return Base64.encode(hash);
}

/// Run handler on a thread of its own for conn, then close its socket and
/// release slot, a connection count it holds.
package(ddhttpd) void ws_start(WebSocketConnection conn, shared(uint) *slot,
    void delegate(WebSocketConnection) handler)
{
    // Called from the event loop thread, so it must not block
    Thread t = new Thread({
        scope(exit)
        {
            conn.io.close();
            atomicOp!"-="(*slot, 1);
        }

        try
            handler(conn);
        catch (Exception) {}
    });
    t.isDaemon = true;

    try
        t.start();
    catch (Exception)
    {
        conn.io.close();
        atomicOp!"-="(*slot, 1);
    }
}

unittest
{
    // RFC 6455 §1.3 handshake test vector
    assert(ws_compute_accept("dGhlIHNhbXBsZSBub25jZQ==") == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
}
