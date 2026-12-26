/// Portable wrappers over the few socket calls the server makes.
module ddhttpd.net;

import core.time : Duration;

package(ddhttpd):

version (Windows)
{
    import core.sys.windows.winsock2 : SOCKET, INVALID_SOCKET, WSAGetLastError,
        WSAEWOULDBLOCK, WSAEINTR, ioctlsocket, FIONBIO, closesocket, SD_BOTH, SD_SEND,
        IPPROTO_TCP, sockaddr_in, sockaddr_in6, TCP_NODELAY;
    static import core.sys.windows.winsock2;
    alias ws2 = core.sys.windows.winsock2;

    alias socket_t = SOCKET;
    enum socket_t BAD_SOCKET = INVALID_SOCKET;

    /// WSAPoll entry, laid out like POSIX pollfd.
    struct pollfd
    {
        SOCKET fd;
        short events;
        short revents;
    }

    // WSAPoll refuses POLLPRI and the band flags, so read and write map to
    // their "normal data" variants
    enum short POLLIN   = 0x0100; /// POLLRDNORM
    enum short POLLOUT  = 0x0010; /// POLLWRNORM
    enum short POLLERR  = 0x0001;
    enum short POLLHUP  = 0x0002;
    enum short POLLNVAL = 0x0004;

    // NOTE: druntime's winsock2 lacks WSAPoll (Vista+), ws2_32 is already
    //       linked by std.socket.
    extern (Windows) nothrow @nogc int WSAPoll(pollfd *fds, uint count, int timeout);
}
else
{
    import core.stdc.errno : errno, EAGAIN, EWOULDBLOCK, EINTR;
    import core.sys.posix.fcntl : fcntl, F_GETFL, F_SETFL, O_NONBLOCK;
    import core.sys.posix.netinet.in_ : IPPROTO_TCP, sockaddr_in, sockaddr_in6;
    import core.sys.posix.netinet.tcp : TCP_NODELAY;
    public import core.sys.posix.poll : pollfd, POLLIN, POLLOUT, POLLERR, POLLHUP, POLLNVAL;
    static import core.sys.posix.poll;
    static import core.sys.posix.sys.socket;
    static import core.sys.posix.unistd;
    alias ws2 = core.sys.posix.sys.socket;

    alias socket_t = int;
    enum socket_t BAD_SOCKET = -1;
}

// SIGPIPE on a closed peer is avoided per call where the platform has a flag
// for it, otherwise per socket (Darwin)
static if (__traits(compiles, core.sys.posix.sys.socket.MSG_NOSIGNAL))
    enum int SEND_FLAGS = core.sys.posix.sys.socket.MSG_NOSIGNAL;
else
    enum int SEND_FLAGS = 0;

/// Wait up to timeout msecs (-1 for ever) for events on fds. Returns the ready count, or -1.
int pollSockets(pollfd[] fds, int timeout)
{
    version (Windows)
        return WSAPoll(fds.ptr, cast(uint)fds.length, timeout);
    else
        return core.sys.posix.poll.poll(fds.ptr, cast(core.sys.posix.poll.nfds_t)fds.length, timeout);
}

/// Error code of the last failed socket call.
int lastError()
{
    version (Windows)
        return WSAGetLastError();
    else
        return errno;
}

/// Whether error e means the call would have blocked.
bool wouldBlock(int e)
{
    version (Windows)
        return e == WSAEWOULDBLOCK;
    else
        return e == EAGAIN || e == EWOULDBLOCK;
}

/// Whether error e means the call was interrupted by a signal.
bool interrupted(int e)
{
    version (Windows)
        return e == WSAEINTR;
    else
        return e == EINTR;
}

/// Send what fits of data. Returns the bytes sent, or -1.
ptrdiff_t sendSome(socket_t s, const(void)[] data)
{
    version (Windows)
    {
        int len = data.length > int.max ? int.max : cast(int)data.length;
        return ws2.send(s, data.ptr, len, 0);
    }
    else
        return ws2.send(s, data.ptr, data.length, SEND_FLAGS);
}

/// Receive into buf. Returns the bytes read, 0 at end of stream, or -1.
ptrdiff_t recvSome(socket_t s, void[] buf)
{
    version (Windows)
    {
        int len = buf.length > int.max ? int.max : cast(int)buf.length;
        return ws2.recv(s, buf.ptr, len, 0);
    }
    else
        return ws2.recv(s, buf.ptr, buf.length, 0);
}

/// Address of a client, as filled in by accept.
union PeerAddress
{
    ws2.sockaddr any;
    sockaddr_in ip4;
    sockaddr_in6 ip6;

    /// Numeric address without port, or null if neither IPv4 nor IPv6. IPv4
    /// clients of a dual stack socket come out as plain IPv4.
    string toString() const
    {
        import std.conv : text;
        import std.socket : Internet6Address;

        const(ubyte)[] b;
        if (any.sa_family == ws2.AF_INET)
            b = (cast(const(ubyte)*)&ip4.sin_addr)[0 .. 4];
        else if (any.sa_family == ws2.AF_INET6)
        {
            static immutable ubyte[12] MAPPED = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff];
            b = (cast(const(ubyte)*)&ip6.sin6_addr)[0 .. 16];
            if (b[0 .. 12] != MAPPED)
                return new Internet6Address(ip6).toAddrString();
            b = b[12 .. 16];
        }
        else
            return null;
        // NOTE: Not InternetAddress, it uses inet_ntoa which may share one
        //       buffer between threads.
        return text(b[0], ".", b[1], ".", b[2], ".", b[3]);
    }
}
unittest
{
    PeerAddress peer;
    assert(peer.toString() is null);

    peer.ip4.sin_family = ws2.AF_INET;
    (cast(ubyte*)&peer.ip4.sin_addr)[0 .. 4] = [192, 0, 2, 255];
    assert(peer.toString() == "192.0.2.255");

    peer = PeerAddress.init;
    peer.ip6.sin6_family = ws2.AF_INET6;
    ubyte[] b = (cast(ubyte*)&peer.ip6.sin6_addr)[0 .. 16];
    b[15] = 1;
    assert(peer.toString() == "::1");
    b[0 .. 4] = [0x20, 0x01, 0x0d, 0xb8];
    assert(peer.toString() == "2001:db8::1");
    b[] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 1];
    assert(peer.toString() == "192.0.2.1");
}

/// Accept a pending connection from listener and store its address in peer.
/// Returns the socket, or BAD_SOCKET.
socket_t acceptSocket(socket_t listener, out PeerAddress peer)
{
    ws2.socklen_t len = PeerAddress.sizeof;
    return ws2.accept(listener, &peer.any, &len);
}

/// Close s.
void closeSocket(socket_t s)
{
    version (Windows)
        closesocket(s);
    else
        core.sys.posix.unistd.close(s);
}

/// Shut both directions of s, waking up any thread waiting on it.
void shutdownBoth(socket_t s)
{
    version (Windows)
        ws2.shutdown(s, SD_BOTH);
    else
        ws2.shutdown(s, ws2.SHUT_RDWR);
}

/// Whether the peer of s closed the connection, or its sending side.
bool peerGone(socket_t s)
{
    version (linux)
    {
        // Also seen past unread input, unlike a peek
        enum short POLLRDHUP = 0x2000;
        pollfd pfd;
        pfd.fd = s;
        pfd.events = POLLRDHUP;
        return pollSockets((&pfd)[0 .. 1], 0) > 0;
    }
    else
    {
        ubyte[1] b = void;
        ptrdiff_t n = ws2.recv(s, b.ptr, 1, ws2.MSG_PEEK);
        if (n > 0)
            return false;
        if (n == 0)
            return true;
        int e = lastError();
        return wouldBlock(e) == false && interrupted(e) == false;
    }
}

/// Bytes a peer reported by peerGone sent that are still to be read from s.
size_t unreadBytes(socket_t s)
{
    version (linux)
    {
        import core.sys.posix.sys.ioctl : FIONREAD, ioctl;
        int n;
        return ioctl(s, FIONREAD, &n) == 0 && n > 0 ? n : 0;
    }
    else
        return 0; // peerGone only sees the end once there are none
}

/// Stop sending on s, leaving it open for reading.
void shutdownWrite(socket_t s)
{
    version (Windows)
        ws2.shutdown(s, SD_SEND);
    else
        ws2.shutdown(s, ws2.SHUT_WR);
}

/// Prepare a freshly accepted socket: non-blocking, no Nagle delay. False on failure.
bool setupClientSocket(socket_t s)
{
    version (Windows)
    {
        uint on = 1;
        if (ioctlsocket(s, FIONBIO, &on) != 0)
            return false;
    }
    else
    {
        int fl = fcntl(s, F_GETFL);
        if (fl < 0 || fcntl(s, F_SETFL, fl | O_NONBLOCK) < 0)
            return false;
    }

    int one = 1;
    // Responses go out in at most two writes, so Nagle would only add latency
    ws2.setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &one, one.sizeof);

    version (Darwin)
        ws2.setsockopt(s, ws2.SOL_SOCKET, ws2.SO_NOSIGPIPE, &one, one.sizeof);
    return true;
}

/// Outcome of waitSocket.
enum WaitResult : ubyte
{
    ready,
    timedOut,
    failed,
}

/// Block until s reports one of the poll events, for at most timeout when it
/// is above zero.
WaitResult waitSocket(socket_t s, short events, Duration timeout = Duration.zero)
{
    import core.time : MonoTime;

    MonoTime deadline = MonoTime.currTime + timeout;
    pollfd pfd;
    pfd.fd = s;
    pfd.events = events;
    while (true)
    {
        int msecs = -1;
        if (timeout > Duration.zero)
        {
            long left = (deadline - MonoTime.currTime).total!"msecs";
            msecs = left <= 0 ? 0 : left > int.max ? int.max : cast(int)left;
        }
        int r = pollSockets((&pfd)[0 .. 1], msecs);
        if (r > 0)
            return WaitResult.ready;
        if (r == 0)
            return WaitResult.timedOut;
        if (interrupted(lastError()) == false)
            return WaitResult.failed;
    }
}
