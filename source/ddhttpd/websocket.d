module ddhttpd.websocket;

import core.atomic : atomicLoad, atomicStore;
import core.thread.osthread : Thread;
import core.sync.mutex : Mutex;
import ddhttpd.net : POLLIN, POLLOUT, waitSocket;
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

/// A received WebSocket message, assembled from one or more frames.
struct WebSocketMessage
{
    WebSocketOpcode opcode;
    ubyte[]         data;

    /// Payload as a UTF-8 string. Only meaningful when opcode == text.
    string text() const @property { return cast(string)data; }
}

/// A live WebSocket connection passed to a registered handler.
/// Pings are answered automatically; pongs are silently dropped.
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
    void close(ushort code = 1000, string reason = "")
    {
        if (atomicLoad(closed)) return;
        atomicStore(closed, true);

        ubyte[125] buf = void; // control frames are capped at 125 bytes
        buf[0] = cast(ubyte)(code >> 8);
        buf[1] = cast(ubyte)(code & 0xFF);
        size_t rlen = reason.length > 123 ? 123 : reason.length;
        buf[2 .. 2 + rlen] = cast(const(ubyte)[])reason[0 .. rlen];
        send_frame(WebSocketOpcode.close, buf[0 .. 2 + rlen]);
    }

    /// Block until the next application message arrives.
    /// Returns text, binary, or close frames. Handles pings internally.
    WebSocketMessage receive()
    {
        ubyte[]         frag_payload;
        WebSocketOpcode frag_opcode;

        while (true)
        {
            WSFrame f = recv_frame();

            switch (f.opcode)
            {
                case WebSocketOpcode.ping:
                    send_frame(WebSocketOpcode.pong, f.payload);
                    continue;

                case WebSocketOpcode.pong:
                    continue;

                case WebSocketOpcode.close:
                    if (!atomicLoad(closed))
                    {
                        atomicStore(closed, true);
                        send_frame(WebSocketOpcode.close, f.payload);
                    }
                    return WebSocketMessage(WebSocketOpcode.close, f.payload);

                case WebSocketOpcode.continuation:
                    frag_payload ~= f.payload;
                    if (f.fin)
                        return WebSocketMessage(frag_opcode, frag_payload);
                    continue;

                default: // text or binary
                    if (f.fin)
                        return WebSocketMessage(f.opcode, f.payload);
                    frag_opcode  = f.opcode;
                    frag_payload = f.payload;
                    continue;
            }
        }
    }

    /// Whether a close frame was sent or received.
    bool isClosed() const @property { return atomicLoad(closed); }

    /// URL parameters extracted from a pattern route (e.g. /ws/:id → params["id"]).
    string[string] params;

package(ddhttpd):
    this(Transport io_, ubyte[] extra)
    {
        io = io_;
        pending = extra;
        sendLock = new Mutex;
        version (DDHTTPD_OpenSSL)
            if (io.tls)
                tlsLock = new Mutex;
    }

private:
    Transport   io;
    ubyte[]     pending; // received past the upgrade request
    shared bool closed;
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

    WSFrame recv_frame()
    {
        ubyte[2] hdr;
        recv_exact(hdr[]);

        bool            fin    = (hdr[0] & 0x80) != 0;
        WebSocketOpcode opcode = cast(WebSocketOpcode)(hdr[0] & 0x0F);
        bool            masked = (hdr[1] & 0x80) != 0;
        ulong           plen   = hdr[1] & 0x7F;

        if (plen == 126)
        {
            ubyte[2] ext;
            recv_exact(ext[]);
            plen = (cast(ulong)ext[0] << 8) | ext[1];
        }
        else if (plen == 127)
        {
            ubyte[8] ext;
            recv_exact(ext[]);
            plen = 0;
            foreach (b; ext) plen = (plen << 8) | b;
        }

        ubyte[4] mask = void;
        if (masked) recv_exact(mask[]);

        ubyte[] payload = new ubyte[](cast(size_t)plen);
        recv_exact(payload);

        if (masked)
            foreach (i, ref b; payload) b ^= mask[i & 3];

        return WSFrame(fin, opcode, payload);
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
    /// push out queued TLS output meanwhile. False on failure.
    bool await(bool write)
    {
        short events = write ? POLLOUT : POLLIN;
        if (guarded(() => io.wantsWrite() ? 1 : 0))
            events |= POLLOUT;
        if (waitSocket(io.sock, events) == false)
            return false;
        return guarded(() => io.flushQueued()) != IO_FAILED;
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

/// Run handler on a thread of its own for the upgraded connection io, which
/// the thread closes when done. extra holds bytes received past the upgrade request.
package(ddhttpd) void ws_start(Transport io, ubyte[] extra,
    void delegate(WebSocketConnection) handler, string[string] params)
{
    // Called from the event loop thread, so it must not block
    Thread t = new Thread({
        scope(exit) io.close();

        try
        {
            WebSocketConnection conn = WebSocketConnection(io, extra);
            conn.params = params;
            handler(conn);
        }
        catch (Exception) {}
    });
    t.isDaemon = true;

    try
        t.start();
    catch (Exception)
        io.close();
}

unittest
{
    // RFC 6455 §1.3 handshake test vector
    assert(ws_compute_accept("dGhlIHNhbXBsZSBub25jZQ==") == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
}
