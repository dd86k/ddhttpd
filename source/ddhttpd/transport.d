/// Socket I/O of one connection, encrypted when TLS is on.
///
/// TLS runs over memory BIOs: OpenSSL only transforms bytes and every socket
/// call stays in ddhttpd.net, which keeps non-blocking semantics and the
/// SIGPIPE guards the same with and without TLS.
module ddhttpd.transport;

import ddhttpd.net;

package(ddhttpd):

/// Transport result: nothing can move until the socket is ready.
enum ptrdiff_t IO_WAIT = -1;
/// Transport result: the connection is unusable.
enum ptrdiff_t IO_FAILED = -2;

/// A client socket, with its TLS session when TLS is on.
struct Transport
{
    socket_t sock = BAD_SOCKET;
    version (DDHTTPD_OpenSSL)
        TlsSession *tls;

    /// Read into buf. Return the byte count, 0 once the peer closed, IO_WAIT or IO_FAILED.
    ptrdiff_t receive(ubyte[] buf)
    {
        version (DDHTTPD_OpenSSL)
            if (tls)
                return tls.receive(sock, buf);
        return socketResult(recvSome(sock, buf));
    }

    /// Send from data. Return the byte count taken, IO_WAIT or IO_FAILED.
    ptrdiff_t transmit(const(void)[] data)
    {
        version (DDHTTPD_OpenSSL)
            if (tls)
                return tls.transmit(sock, data);
        return socketResult(sendSome(sock, data));
    }

    /// Send bytes queued by earlier calls. Return 0 once none remain, IO_WAIT or IO_FAILED.
    ptrdiff_t flushQueued()
    {
        version (DDHTTPD_OpenSSL)
            if (tls)
                return tls.flushOut(sock);
        return 0;
    }

    /// Whether bytes wait to be sent, so the socket must be watched for writing.
    bool wantsWrite()
    {
        version (DDHTTPD_OpenSSL)
            if (tls)
                return tls.wantsWrite();
        return false;
    }

    /// Whether input may already be buffered here, out of sight of poll.
    bool hasBuffered()
    {
        version (DDHTTPD_OpenSSL)
            if (tls)
                return tls.moreInput;
        return false;
    }

    /// Say goodbye at the TLS level when on, then shut the write side.
    void closeWrite()
    {
        version (DDHTTPD_OpenSSL)
            if (tls)
                tls.shutdown(sock);
        shutdownWrite(sock);
    }

    /// Drop the TLS session and close the socket.
    void close()
    {
        version (DDHTTPD_OpenSSL)
            if (tls)
            {
                tls.free();
                tls = null;
            }
        if (sock != BAD_SOCKET)
            closeSocket(sock);
        sock = BAD_SOCKET;
    }
}

/// Translate a raw send or receive result n into a transport result.
ptrdiff_t socketResult(ptrdiff_t n)
{
    if (n >= 0)
        return n;
    int e = lastError();
    return wouldBlock(e) || interrupted(e) ? IO_WAIT : IO_FAILED;
}

version (DDHTTPD_OpenSSL):

import core.stdc.config : c_ulong;
import ddhttpd.openssl;

/// Server certificate and settings, shared by every session of a server.
final class TlsContext
{
    SSL_CTX *ctx;

    /// Load the PEM certificate chain and private key from files. Throws on failure.
    this(string certChainFile, string keyFile)
    {
        import std.string : toStringz;

        ERR_clear_error();
        ctx = SSL_CTX_new(TLS_server_method());
        if (ctx is null)
            throw tlsError("SSL_CTX_new failed");
        scope(failure)
        {
            SSL_CTX_free(ctx);
            ctx = null;
        }

        SSL_CTX_ctrl(ctx, SSL_CTRL_SET_MIN_PROTO_VERSION, TLS1_2_VERSION, null);
        SSL_CTX_ctrl(ctx, SSL_CTRL_MODE, SSL_MODE_RELEASE_BUFFERS, null);
        SSL_CTX_set_options(ctx, SSL_OP_NO_RENEGOTIATION);

        if (SSL_CTX_use_certificate_chain_file(ctx, toStringz(certChainFile)) != 1)
            throw tlsError("Cannot load certificate chain " ~ certChainFile);
        if (SSL_CTX_use_PrivateKey_file(ctx, toStringz(keyFile), SSL_FILETYPE_PEM) != 1)
            throw tlsError("Cannot load private key " ~ keyFile);
        if (SSL_CTX_check_private_key(ctx) != 1)
            throw tlsError("Private key does not match the certificate");
    }

    // NOTE: Sessions hold their own reference on ctx, so freeing it here is
    //       safe even while WebSocket threads still run.
    ~this()
    {
        if (ctx)
            SSL_CTX_free(ctx);
    }
}

/// One TLS session over a non-blocking socket.
struct TlsSession
{
    /// Start a server-side session from context, or null if OpenSSL refuses.
    static TlsSession *create(TlsContext context)
    {
        SSL *ssl = SSL_new(context.ctx);
        if (ssl is null)
            return null;
        BIO *rbio = BIO_new(BIO_s_mem());
        BIO *wbio = BIO_new(BIO_s_mem());
        if (rbio is null || wbio is null)
        {
            if (rbio)
                BIO_free_all(rbio);
            if (wbio)
                BIO_free_all(wbio);
            SSL_free(ssl);
            return null;
        }
        // An empty BIO means "retry later", not end of stream
        BIO_ctrl(rbio, BIO_C_SET_BUF_MEM_EOF_RETURN, -1, null);
        BIO_ctrl(wbio, BIO_C_SET_BUF_MEM_EOF_RETURN, -1, null);
        SSL_set_bio(ssl, rbio, wbio);
        SSL_set_accept_state(ssl);

        TlsSession *t = new TlsSession;
        t.ssl = ssl;
        t.rbio = rbio;
        t.wbio = wbio;
        return t;
    }

    /// Set when the last receive stopped on a full buffer, so more may be ready
    bool moreInput;

    /// Decrypt into buf, reading the socket as needed. Return the byte count,
    /// 0 once the peer closed, IO_WAIT or IO_FAILED.
    ptrdiff_t receive(socket_t s, ubyte[] buf)
    {
        size_t got;
        int reads;
        moreInput = false;
        while (got < buf.length)
        {
            size_t room = buf.length - got;
            ERR_clear_error();
            int n = SSL_read(ssl, buf.ptr + got, room > int.max ? int.max : cast(int)room);
            if (n > 0)
            {
                got += n;
                continue;
            }

            int err = SSL_get_error(ssl, n);
            if (err == SSL_ERROR_ZERO_RETURN)
                return got ? got : 0;
            if (err != SSL_ERROR_WANT_READ)
                return IO_FAILED;

            // Handshake messages and tickets wait in wbio
            if (flushOut(s) == IO_FAILED)
                return IO_FAILED;
            // A peer asking for replies it never reads
            if (BIO_ctrl_pending(wbio) > MAX_QUEUED)
                return IO_FAILED;
            // Records without data, like key updates, could go on forever.
            // rbio is empty here, so poll still reports what is left.
            if (reads++ == MAX_READS)
                return got ? got : IO_WAIT;

            ubyte[RECORD] raw = void;
            ptrdiff_t r = recvSome(s, raw[]);
            if (r == 0)
                return got ? got : 0;
            if (r < 0)
            {
                ptrdiff_t res = socketResult(r);
                return got ? got : res;
            }
            if (BIO_write(rbio, raw.ptr, cast(int)r) != r)
                return IO_FAILED;
        }
        moreInput = true;
        return got;
    }

    /// Encrypt from data and send what the socket takes. Return the plaintext
    /// byte count taken, IO_WAIT or IO_FAILED.
    ptrdiff_t transmit(socket_t s, const(void)[] data)
    {
        // Encrypt no more while earlier output still waits, to bound memory
        ptrdiff_t queued = flushOut(s);
        if (queued != 0)
            return queued;
        if (data.length == 0)
            return 0;

        int len = data.length > RECORD ? RECORD : cast(int)data.length;
        ERR_clear_error();
        int n = SSL_write(ssl, data.ptr, len);
        if (n <= 0)
            return IO_FAILED;
        return flushOut(s) == IO_FAILED ? IO_FAILED : n;
    }

    /// Send encrypted bytes waiting in wbio. Return 0 once none remain, IO_WAIT or IO_FAILED.
    ptrdiff_t flushOut(socket_t s)
    {
        while (true)
        {
            if (outOff == outLen)
            {
                if (BIO_ctrl_pending(wbio) == 0)
                    return 0;
                if (outBuf is null)
                    outBuf = new ubyte[](RECORD + 1024);
                int n = BIO_read(wbio, outBuf.ptr, cast(int)outBuf.length);
                if (n <= 0)
                    return IO_FAILED;
                outOff = 0;
                outLen = n;
            }
            ptrdiff_t sent = sendSome(s, outBuf[outOff .. outLen]);
            if (sent < 0)
                return socketResult(sent);
            outOff += sent;
        }
    }

    /// Whether encrypted bytes still wait to be sent.
    bool wantsWrite()
    {
        return outOff < outLen || BIO_ctrl_pending(wbio) > 0;
    }

    /// Queue a close_notify alert and send what the socket takes.
    void shutdown(socket_t s)
    {
        ERR_clear_error();
        SSL_shutdown(ssl);
        flushOut(s);
    }

    /// Release the OpenSSL session.
    void free()
    {
        if (ssl)
            SSL_free(ssl); // frees both BIOs
        ssl = null;
        rbio = wbio = null;
        outBuf = null;
    }

private:
    /// Largest TLS record payload
    enum RECORD = 16 * 1024;
    /// Most socket reads in one receive
    enum MAX_READS = 2;
    /// Most encrypted output left waiting in wbio while reading
    enum MAX_QUEUED = 64 * 1024;

    SSL *ssl;
    BIO *rbio, wbio;
    /// Encrypted bytes taken from wbio and not sent yet
    ubyte[] outBuf;
    size_t outOff, outLen;
}

/// Exception carrying msg and the oldest queued OpenSSL error.
Exception tlsError(string msg)
{
    import core.stdc.string : strlen;

    c_ulong code = ERR_get_error();
    ERR_clear_error();
    if (code == 0)
        return new Exception(msg);
    char[256] buf = void;
    ERR_error_string_n(code, buf.ptr, buf.length);
    return new Exception(msg ~ ": " ~ buf[0 .. strlen(buf.ptr)].idup);
}
