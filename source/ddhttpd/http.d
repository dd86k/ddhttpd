/// HTTP/1.1 request parsing and response formatting, free of any I/O.
module ddhttpd.http;

package(ddhttpd):

/// Most header fields accepted in one request head.
enum MAX_HEADERS = 100;
/// Chunk size and trailer lines of a chunked body must be shorter than this.
enum MAX_CHUNK_LINE = 1024;
/// Most trailer bytes accepted after a chunked body.
enum MAX_TRAILER = 8192;

/// Protocol version of a request.
enum HTTPVersion : ubyte { http10, http11 }

/// How a request body is delimited.
enum BodyFraming : ubyte { none, length, chunked }

/// One request header, both slices pointing into the request head.
struct HeaderField
{
    const(char)[] name;  /// Field name, original case
    const(char)[] value; /// Field value, surrounding whitespace removed
}

/// Request line and headers. Slices point into the buffer the head was parsed from.
struct RequestHead
{
    const(char)[] method;  /// Method token, case-sensitive
    const(char)[] path;    /// Path, still percent-encoded
    const(char)[] query;   /// Text after '?', null without one
    HTTPVersion version_;  /// Protocol version
    HeaderField[] headers; /// Every header, in order received
    BodyFraming framing;   /// How the body that follows is delimited
    ulong contentLength;   /// Body length when framing is length
    bool keepAlive;        /// Client allows another request on this connection
    bool expectContinue;   /// Client waits for "100 Continue" before sending the body

    /// Value of the first header named name, compared case-insensitively, or null.
    const(char)[] header(const(char)[] name) const
    {
        foreach (ref const(HeaderField) f; headers)
            if (equalsIgnoreCase(f.name, name))
                return f.value.ptr ? f.value : "";
        return null;
    }
}

/// Offset just past the blank line ending the request head in buf, or 0 if
/// incomplete. Scanning starts at from, so a caller can resume where it left.
size_t findHeadEnd(const(ubyte)[] buf, size_t from)
{
    size_t i = from < 3 ? 3 : from;
    for (; i < buf.length; ++i)
    {
        if (buf[i] == '\n' && buf[i - 1] == '\r' && buf[i - 2] == '\n' && buf[i - 3] == '\r')
            return i + 1;
    }
    return 0;
}
unittest
{
    assert(findHeadEnd(cast(const(ubyte)[])"GET / HTTP/1.1\r\n\r\n", 0) == 18);
    assert(findHeadEnd(cast(const(ubyte)[])"GET / HTTP/1.1\r\n\r", 0) == 0);
    assert(findHeadEnd(cast(const(ubyte)[])"GET / HTTP/1.1\r\n\r\nGET", 10) == 18);
}

/// Parse a request head ending with an empty line into head. Header slots come
/// from storage, grown as needed. Returns 0, or the status code to refuse with.
int parseRequestHead(const(char)[] block, ref HeaderField[] storage, out RequestHead head)
{
    const(char)[] rest = block;
    const(char)[] line;

    if (nextLine(rest, line) == false)
        return 400;
    if (int status = parseRequestLine(line, head))
        return status;

    head.keepAlive = head.version_ == HTTPVersion.http11;

    size_t count;
    uint hosts;
    bool hasLength, hasEncoding, wantsClose, wantsKeepAlive;

    while (true)
    {
        if (nextLine(rest, line) == false)
            return 400;
        if (line.length == 0)
            break;
        // Obsolete line folding
        if (line[0] == ' ' || line[0] == '\t')
            return 400;

        size_t colon;
        while (colon < line.length && isTokenChar(line[colon]))
            ++colon;
        // Also refuses whitespace before the colon, a smuggling vector
        if (colon == 0 || colon >= line.length || line[colon] != ':')
            return 400;

        const(char)[] name  = line[0 .. colon];
        const(char)[] value = trimWhitespace(line[colon + 1 .. $]);
        foreach (char c; value)
            if ((c < 0x20 && c != '\t') || c == 0x7f)
                return 400;

        if (count == MAX_HEADERS)
            return 431;
        if (count == storage.length)
            storage.length = storage.length ? storage.length * 2 : 16;
        storage[count++] = HeaderField(name, value);

        if (equalsIgnoreCase(name, "content-length"))
        {
            ulong length = void;
            if (parseDecimal(value, length) == false)
                return 400;
            if (hasLength && length != head.contentLength)
                return 400;
            hasLength = true;
            head.contentLength = length;
        }
        else if (equalsIgnoreCase(name, "transfer-encoding"))
        {
            // Only "chunked" alone is supported, so a second field would be
            // either chunked twice or another coding
            if (hasEncoding || head.version_ == HTTPVersion.http10)
                return 400;
            if (equalsIgnoreCase(value, "chunked") == false)
                return 501;
            hasEncoding = true;
        }
        else if (equalsIgnoreCase(name, "host"))
            ++hosts;
        else if (equalsIgnoreCase(name, "connection"))
        {
            wantsClose |= hasToken(value, "close");
            wantsKeepAlive |= hasToken(value, "keep-alive");
        }
        else if (equalsIgnoreCase(name, "expect"))
            head.expectContinue = equalsIgnoreCase(value, "100-continue");
    }

    head.headers = storage[0 .. count];

    // Both framings at once is the classic request smuggling setup
    if (hasEncoding && hasLength)
        return 400;
    if (hosts > 1 || (hosts == 0 && head.version_ == HTTPVersion.http11))
        return 400;

    if (hasEncoding)
        head.framing = BodyFraming.chunked;
    else if (hasLength)
        head.framing = BodyFraming.length;

    if (wantsClose)
        head.keepAlive = false;
    else if (wantsKeepAlive)
        head.keepAlive = true;

    return 0;
}
unittest
{
    HeaderField[] storage;
    RequestHead head;

    assert(parseRequestHead("GET /a/b?x=1 HTTP/1.1\r\nHost: h\r\nX-Thing:  v  \r\n\r\n", storage, head) == 0);
    assert(head.method == "GET");
    assert(head.path == "/a/b");
    assert(head.query == "x=1");
    assert(head.version_ == HTTPVersion.http11);
    assert(head.keepAlive);
    assert(head.framing == BodyFraming.none);
    assert(head.header("x-thing") == "v");
    assert(head.header("missing") is null);

    // HTTP/1.0 defaults to closing, unless asked otherwise
    assert(parseRequestHead("GET / HTTP/1.0\r\n\r\n", storage, head) == 0);
    assert(head.keepAlive == false);
    assert(parseRequestHead("GET / HTTP/1.0\r\nConnection: Keep-Alive\r\n\r\n", storage, head) == 0);
    assert(head.keepAlive);
    assert(parseRequestHead("GET / HTTP/1.1\r\nHost: h\r\nConnection: foo, close\r\n\r\n", storage, head) == 0);
    assert(head.keepAlive == false);

    // Framing
    assert(parseRequestHead("POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 12\r\n\r\n", storage, head) == 0);
    assert(head.framing == BodyFraming.length && head.contentLength == 12);
    assert(parseRequestHead("POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n",
        storage, head) == 0);
    assert(parseRequestHead("POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: Chunked\r\n\r\n", storage, head) == 0);
    assert(head.framing == BodyFraming.chunked);
    assert(parseRequestHead("PUT / HTTP/1.1\r\nHost: h\r\nExpect: 100-continue\r\n\r\n", storage, head) == 0);
    assert(head.expectContinue);

    // Absolute and asterisk forms
    assert(parseRequestHead("GET http://h:8/p?q HTTP/1.1\r\nHost: h\r\n\r\n", storage, head) == 0);
    assert(head.path == "/p" && head.query == "q");
    assert(parseRequestHead("GET http://h HTTP/1.1\r\nHost: h\r\n\r\n", storage, head) == 0);
    assert(head.path == "/" && head.query is null);
    assert(parseRequestHead("OPTIONS * HTTP/1.1\r\nHost: h\r\n\r\n", storage, head) == 0);
    assert(head.path == "*");

    // Authority form, CONNECT only
    assert(parseRequestHead("CONNECT h.example:443 HTTP/1.1\r\nHost: h\r\n\r\n", storage, head) == 0);
    assert(head.path == "h.example:443");
    assert(parseRequestHead("CONNECT [::1]:80 HTTP/1.1\r\nHost: h\r\n\r\n", storage, head) == 0);
    assert(parseRequestHead("CONNECT h.#x:443 HTTP/1.1\r\nHost: h\r\n\r\n", storage, head) == 400);
    assert(parseRequestHead("CONNECT h HTTP/1.1\r\nHost: h\r\n\r\n", storage, head) == 400);
    assert(parseRequestHead("CONNECT :443 HTTP/1.1\r\nHost: h\r\n\r\n", storage, head) == 400);
    assert(parseRequestHead("CONNECT h:99999 HTTP/1.1\r\nHost: h\r\n\r\n", storage, head) == 400);
    assert(parseRequestHead("CONNECT u@h:1 HTTP/1.1\r\nHost: h\r\n\r\n", storage, head) == 400);
    assert(parseRequestHead("GET h:443 HTTP/1.1\r\nHost: h\r\n\r\n", storage, head) == 400);

    // Refusals
    assert(parseRequestHead("GET / HTTP/1.1\r\n\r\n", storage, head) == 400); // no Host
    assert(parseRequestHead("GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", storage, head) == 400);
    assert(parseRequestHead("GET /  HTTP/1.1\r\nHost: h\r\n\r\n", storage, head) == 400);
    assert(parseRequestHead("GET / HTTP/1.1\nHost: h\r\n\r\n", storage, head) == 400);
    assert(parseRequestHead("GET / HTTP/1.1\r\nHost : h\r\n\r\n", storage, head) == 400);
    assert(parseRequestHead("GET / HTTP/1.1\r\nHost: h\r\n folded\r\n\r\n", storage, head) == 400);
    assert(parseRequestHead("GET / HTTP/1.1\r\nHost: h\rx\r\n\r\n", storage, head) == 400);
    assert(parseRequestHead("GET / HTTP/1.1\r\nHost: h\r\nX: a\0b\r\n\r\n", storage, head) == 400);
    assert(parseRequestHead("GET / HTTP/2.0\r\nHost: h\r\n\r\n", storage, head) == 505);
    assert(parseRequestHead("GET / HTTX/1.1\r\nHost: h\r\n\r\n", storage, head) == 400);
    assert(parseRequestHead("G@T / HTTP/1.1\r\nHost: h\r\n\r\n", storage, head) == 400);
    assert(parseRequestHead("GET foo HTTP/1.1\r\nHost: h\r\n\r\n", storage, head) == 400);
    assert(parseRequestHead("POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n",
        storage, head) == 400);
    assert(parseRequestHead("POST / HTTP/1.1\r\nHost: h\r\nContent-Length: +5\r\n\r\n", storage, head) == 400);
    assert(parseRequestHead("POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 99999999999999999999\r\n\r\n",
        storage, head) == 400);
    assert(parseRequestHead("POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n",
        storage, head) == 400);
    assert(parseRequestHead("POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
        storage, head) == 501);
    assert(parseRequestHead("POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n", storage, head) == 400);
}

/// Incremental decoder for a chunked request body.
struct ChunkedDecoder
{
    /// Outcome of a feed call.
    enum Result : ubyte { more, done, invalid }

    /// Decode what input holds, appending body bytes to output. Set consumed to
    /// the input bytes used up. An incomplete line is left unconsumed.
    Result feed(const(ubyte)[] input, ref ubyte[] output, out size_t consumed)
    {
        size_t pos;
        scope(exit) consumed = pos;

        while (true)
        {
            final switch (state)
            {
            case State.size:
                ptrdiff_t eol = lineEnd(input[pos .. $]);
                if (eol == -2)
                    return Result.invalid;
                if (eol == -1)
                    return input.length - pos > MAX_CHUNK_LINE ? Result.invalid : Result.more;
                if (eol >= MAX_CHUNK_LINE)
                    return Result.invalid;

                const(char)[] line = cast(const(char)[])input[pos .. pos + eol];
                ulong size;
                size_t i;
                for (; i < line.length; ++i)
                {
                    int digit = hexValue(line[i]);
                    if (digit < 0)
                        break;
                    if (size >> 59)
                        return Result.invalid;
                    size = (size << 4) | digit;
                }
                // Chunk extensions are ignored, but must at least start right
                if (i == 0 || (i < line.length && line[i] != ';' && line[i] != ' ' && line[i] != '\t'))
                    return Result.invalid;

                pos += eol + 2;
                if (size == 0)
                    state = State.trailer;
                else
                {
                    remaining = size;
                    state = State.data;
                }
                break;
            case State.data:
                size_t avail = input.length - pos;
                if (avail == 0)
                    return Result.more;
                size_t take = remaining < avail ? cast(size_t)remaining : avail;
                output ~= input[pos .. pos + take];
                pos += take;
                remaining -= take;
                if (remaining == 0)
                    state = State.dataEnd;
                break;
            case State.dataEnd:
                if (input.length - pos < 2)
                    return Result.more;
                if (input[pos] != '\r' || input[pos + 1] != '\n')
                    return Result.invalid;
                pos += 2;
                state = State.size;
                break;
            case State.trailer:
                ptrdiff_t eol = lineEnd(input[pos .. $]);
                if (eol == -2)
                    return Result.invalid;
                if (eol == -1)
                    return input.length - pos > MAX_CHUNK_LINE ? Result.invalid : Result.more;
                if (eol >= MAX_CHUNK_LINE)
                    return Result.invalid;
                pos += eol + 2;
                if (eol == 0)
                {
                    state = State.done;
                    return Result.done;
                }
                trailerBytes += eol;
                if (trailerBytes > MAX_TRAILER)
                    return Result.invalid;
                break;
            case State.done:
                return Result.done;
            }
        }
    }

private:
    enum State : ubyte { size, data, dataEnd, trailer, done }

    State state;
    ulong remaining;
    size_t trailerBytes;
}
unittest
{
    alias R = ChunkedDecoder.Result;
    ChunkedDecoder dec;
    ubyte[] output;
    size_t used;

    const(ubyte)[] msg = cast(const(ubyte)[])"5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\nX-Trailer: y\r\n\r\nNEXT";
    assert(dec.feed(msg, output, used) == R.done);
    assert(output == "hello world");
    assert(msg[used .. $] == "NEXT");

    // Byte by byte, the way a slow client would send it
    dec = ChunkedDecoder.init;
    output = null;
    size_t start;
    R r;
    foreach (end; 1 .. msg.length + 1)
    {
        r = dec.feed(msg[start .. end], output, used);
        start += used;
        if (r != R.more)
            break;
    }
    assert(r == R.done);
    assert(output == "hello world");

    // Malformed input
    dec = ChunkedDecoder.init;
    assert(dec.feed(cast(const(ubyte)[])"zz\r\n", output, used) == R.invalid);
    dec = ChunkedDecoder.init;
    assert(dec.feed(cast(const(ubyte)[])"3\r\nabcX\r\n", output, used) == R.invalid);
    dec = ChunkedDecoder.init;
    assert(dec.feed(cast(const(ubyte)[])"3\nabc\r\n", output, used) == R.invalid);
    dec = ChunkedDecoder.init;
    assert(dec.feed(cast(const(ubyte)[])"fffffffffffffffff\r\n", output, used) == R.invalid);

    // Long lines are refused whole or in pieces
    import std.array : replicate;
    const(ubyte)[] longExt = cast(const(ubyte)[])("1;" ~ replicate("x", MAX_CHUNK_LINE) ~ "\r\na\r\n0\r\n\r\n");
    dec = ChunkedDecoder.init;
    assert(dec.feed(longExt, output, used) == R.invalid);
    dec = ChunkedDecoder.init;
    assert(dec.feed(longExt[0 .. MAX_CHUNK_LINE + 1], output, used) == R.invalid);
}

/// Decode %XX escapes in s, and '+' as a space when plus is set. Malformed
/// escapes are kept as-is. Returns an empty non-null string for empty input.
string percentDecode(const(char)[] s, bool plus)
{
    char[] result = new char[](s.length);
    size_t n;
    for (size_t i; i < s.length; ++n)
        result[n] = decodeAt(s, i, plus);
    return n ? cast(string)result[0 .. n] : "";
}
unittest
{
    assert(percentDecode("a%20b+c", false) == "a b+c");
    assert(percentDecode("a%20b+c", true) == "a b c");
    assert(percentDecode("%zz%4", false) == "%zz%4");
    assert(percentDecode("%2f%2F", false) == "//");
    assert(percentDecode("", false) !is null);
}

/// Whether decoded path has a "." or ".." segment, split on slashes of either kind.
bool hasDotSegment(const(char)[] path)
{
    size_t start;
    foreach (i; 0 .. path.length + 1)
    {
        if (i < path.length && path[i] != '/' && path[i] != '\\')
            continue;
        const(char)[] segment = path[start .. i];
        if (segment == "." || segment == "..")
            return true;
        start = i + 1;
    }
    return false;
}
unittest
{
    assert(hasDotSegment("/a/../b"));
    assert(hasDotSegment("/a/.."));
    assert(hasDotSegment("/./a"));
    assert(hasDotSegment("/a/..\\b"));
    assert(hasDotSegment("/a/...") == false);
    assert(hasDotSegment("/.well-known/a.b..c") == false);
    assert(hasDotSegment("") == false);
}

/// Whether key is a valid Sec-WebSocket-Key, 16 bytes in base64.
bool isWebSocketKey(const(char)[] key)
{
    if (key.length != 24 || key[22 .. 24] != "==")
        return false;
    foreach (char c; key[0 .. 22])
        if (isAlpha(c) == false && isDigit(c) == false && c != '+' && c != '/')
            return false;
    return true;
}
unittest
{
    assert(isWebSocketKey("dGhlIHNhbXBsZSBub25jZQ=="));
    assert(isWebSocketKey("dGhlIHNhbXBsZSBub25jZQ") == false);
    assert(isWebSocketKey("dGhlIHNhbXBsZSBub25j!Q==") == false);
    assert(isWebSocketKey("") == false);
}

/// Whether origin names the same host and port as a Host header.
bool sameOrigin(const(char)[] origin, const(char)[] host)
{
    const(char)[] authority = afterScheme(origin);
    return authority.length && equalsIgnoreCase(authority, host);
}
unittest
{
    assert(sameOrigin("https://a.example", "A.example"));
    assert(sameOrigin("http://localhost:8080", "localhost:8080"));
    assert(sameOrigin("http://localhost:3000", "localhost:8080") == false);
    assert(sameOrigin("https://a.example.evil", "a.example") == false);
    assert(sameOrigin("null", "null") == false);
    assert(sameOrigin("", "") == false);
}

/// Decoded value of the first query argument named key, "" for an argument
/// without '=', or null if there is no such argument.
string queryArgument(const(char)[] query, const(char)[] key)
{
    while (query.length)
    {
        size_t amp;
        while (amp < query.length && query[amp] != '&')
            ++amp;
        const(char)[] pair = query[0 .. amp];
        query = amp < query.length ? query[amp + 1 .. $] : null;

        size_t eq;
        while (eq < pair.length && pair[eq] != '=')
            ++eq;
        if (decodedEquals(pair[0 .. eq], key))
            return eq < pair.length ? percentDecode(pair[eq + 1 .. $], true) : "";
    }
    return null;
}
unittest
{
    assert(queryArgument("a=1&b=x+y&c&d%20e=%21", "b") == "x y");
    assert(queryArgument("a=1&b=2&a=3", "a") == "1");
    assert(queryArgument("a=1&c", "c") == "");
    assert(queryArgument("a=1&c", "c") !is null);
    assert(queryArgument("d%20e=%21", "d e") == "!");
    assert(queryArgument("a=1", "b") is null);
    assert(queryArgument(null, "b") is null);
}

/// Write an IMF-fixdate (RFC 9110 §5.6.7) for unixTime into buf, return the written slice.
char[] formatHTTPDate(long unixTime, return ref char[29] buf)
{
    static immutable string[7] DAYS = [ "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat" ];
    static immutable string[12] MONTHS = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" ];

    long days = unixTime / 86_400;
    long secs = unixTime % 86_400;
    if (secs < 0)
    {
        secs += 86_400;
        --days;
    }

    // Civil date from days since 1970-01-01, by Howard Hinnant
    long z   = days + 719_468;
    long era = (z >= 0 ? z : z - 146_096) / 146_097;
    long doe = z - era * 146_097;
    long yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    long doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    long mp  = (5 * doy + 2) / 153;
    long day   = doy - (153 * mp + 2) / 5 + 1;
    long month = mp < 10 ? mp + 3 : mp - 9;
    long year  = yoe + era * 400 + (month <= 2);
    long wday  = (days % 7 + 11) % 7; // 1970-01-01 was a Thursday

    void two(size_t at, long v)
    {
        buf[at]     = cast(char)('0' + v / 10);
        buf[at + 1] = cast(char)('0' + v % 10);
    }

    buf[0 .. 3] = DAYS[cast(size_t)wday];
    buf[3 .. 5] = ", ";
    two(5, day);
    buf[7] = ' ';
    buf[8 .. 11] = MONTHS[cast(size_t)month - 1];
    buf[11] = ' ';
    two(12, year / 100 % 100);
    two(14, year % 100);
    buf[16] = ' ';
    two(17, secs / 3600);
    buf[19] = ':';
    two(20, secs / 60 % 60);
    buf[22] = ':';
    two(23, secs % 60);
    buf[25 .. 29] = " GMT";
    return buf[];
}
unittest
{
    char[29] buf;
    assert(formatHTTPDate(784_111_777, buf) == "Sun, 06 Nov 1994 08:49:37 GMT");
    assert(formatHTTPDate(0, buf) == "Thu, 01 Jan 1970 00:00:00 GMT");
    assert(formatHTTPDate(951_782_400, buf) == "Tue, 29 Feb 2000 00:00:00 GMT");
    assert(formatHTTPDate(4_102_444_799, buf) == "Thu, 31 Dec 2099 23:59:59 GMT");
}

/// Standard reason phrase for status, or "" for an unknown code.
string reasonPhrase(int status)
{
    switch (status)
    {
    case 100: return "Continue";
    case 101: return "Switching Protocols";
    case 200: return "OK";
    case 201: return "Created";
    case 202: return "Accepted";
    case 203: return "Non-Authoritative Information";
    case 204: return "No Content";
    case 205: return "Reset Content";
    case 206: return "Partial Content";
    case 300: return "Multiple Choices";
    case 301: return "Moved Permanently";
    case 302: return "Found";
    case 303: return "See Other";
    case 304: return "Not Modified";
    case 307: return "Temporary Redirect";
    case 308: return "Permanent Redirect";
    case 400: return "Bad Request";
    case 401: return "Unauthorized";
    case 402: return "Payment Required";
    case 403: return "Forbidden";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    case 406: return "Not Acceptable";
    case 407: return "Proxy Authentication Required";
    case 408: return "Request Timeout";
    case 409: return "Conflict";
    case 410: return "Gone";
    case 411: return "Length Required";
    case 412: return "Precondition Failed";
    case 413: return "Content Too Large";
    case 414: return "URI Too Long";
    case 415: return "Unsupported Media Type";
    case 416: return "Range Not Satisfiable";
    case 417: return "Expectation Failed";
    case 421: return "Misdirected Request";
    case 422: return "Unprocessable Content";
    case 425: return "Too Early";
    case 426: return "Upgrade Required";
    case 428: return "Precondition Required";
    case 429: return "Too Many Requests";
    case 431: return "Request Header Fields Too Large";
    case 451: return "Unavailable For Legal Reasons";
    case 500: return "Internal Server Error";
    case 501: return "Not Implemented";
    case 502: return "Bad Gateway";
    case 503: return "Service Unavailable";
    case 504: return "Gateway Timeout";
    case 505: return "HTTP Version Not Supported";
    default:  return "";
    }
}

/// Write value in decimal at the end of buf, return the written slice.
char[] formatDecimal(ulong value, return ref char[20] buf)
{
    size_t i = buf.length;
    do
    {
        buf[--i] = cast(char)('0' + value % 10);
        value /= 10;
    } while (value);
    return buf[i .. $];
}
unittest
{
    char[20] buf;
    assert(formatDecimal(0, buf) == "0");
    assert(formatDecimal(1234, buf) == "1234");
    assert(formatDecimal(ulong.max, buf) == "18446744073709551615");
}

/// Compare a to b ignoring ASCII case.
bool equalsIgnoreCase(const(char)[] a, const(char)[] b)
{
    if (a.length != b.length)
        return false;
    foreach (i, char c; a)
        if (toLowerASCII(c) != toLowerASCII(b[i]))
            return false;
    return true;
}

/// Whether the comma separated list holds token, ignoring ASCII case.
bool hasToken(const(char)[] list, const(char)[] token)
{
    while (list.length)
    {
        size_t comma;
        while (comma < list.length && list[comma] != ',')
            ++comma;
        if (equalsIgnoreCase(trimWhitespace(list[0 .. comma]), token))
            return true;
        list = comma < list.length ? list[comma + 1 .. $] : null;
    }
    return false;
}
unittest
{
    assert(hasToken("keep-alive, Upgrade", "upgrade"));
    assert(hasToken("close", "close"));
    assert(hasToken("closed", "close") == false);
    assert(hasToken("", "close") == false);
}

/// Split the line ending at the first CRLF off rest. False on a bare CR or LF,
/// or when no CRLF is left.
bool nextLine(ref const(char)[] rest, out const(char)[] line)
{
    ptrdiff_t eol = lineEnd(cast(const(ubyte)[])rest);
    if (eol < 0)
        return false;
    line = rest[0 .. eol];
    rest = rest[eol + 2 .. $];
    return true;
}

/// s without leading and trailing spaces and tabs.
const(char)[] trimWhitespace(const(char)[] s)
{
    size_t a, b = s.length;
    while (a < b && (s[a] == ' ' || s[a] == '\t'))
        ++a;
    while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t'))
        --b;
    return s[a .. b];
}

private:

/// Index of the CRLF ending the first line of buf, -1 if none yet, or -2 on a
/// bare CR or LF.
ptrdiff_t lineEnd(const(ubyte)[] buf)
{
    foreach (i, ubyte c; buf)
    {
        if (c == '\n')
            return -2;
        if (c == '\r')
        {
            if (i + 1 == buf.length)
                return -1;
            return buf[i + 1] == '\n' ? i : -2;
        }
    }
    return -1;
}

/// Parse "METHOD target HTTP/x.y" into head. Returns 0 or a status code.
int parseRequestLine(const(char)[] line, ref RequestHead head)
{
    size_t sp1;
    while (sp1 < line.length && isTokenChar(line[sp1]))
        ++sp1;
    if (sp1 == 0 || sp1 >= line.length || line[sp1] != ' ')
        return 400;
    head.method = line[0 .. sp1];

    size_t sp2 = sp1 + 1;
    while (sp2 < line.length && line[sp2] > ' ' && line[sp2] != 0x7f)
        ++sp2;
    if (sp2 == sp1 + 1 || sp2 >= line.length || line[sp2] != ' ')
        return 400;
    const(char)[] target  = line[sp1 + 1 .. sp2];
    const(char)[] version_ = line[sp2 + 1 .. $];

    if (version_.length != 8 || version_[0 .. 5] != "HTTP/" || version_[6] != '.' ||
        isDigit(version_[5]) == false || isDigit(version_[7]) == false)
        return 400;
    if (version_[5] != '1')
        return 505;
    // A later 1.x minor version is served as the highest one known
    head.version_ = version_[7] == '0' ? HTTPVersion.http10 : HTTPVersion.http11;

    if (target[0] == '/')
    {
        // origin-form
    }
    else if (target == "*")
    {
        head.path = target;
        return 0;
    }
    else if (afterScheme(target) !is null)
    {
        const(char)[] after = afterScheme(target);
        // absolute-form, the authority is skipped
        size_t i;
        while (i < after.length && after[i] != '/' && after[i] != '?' && after[i] != '#')
            ++i;
        target = after[i .. $];
        if (target.length == 0 || target[0] != '/')
        {
            head.path = "/";
            target = target.length && target[0] == '?' ? target : null;
        }
    }
    else if (head.method == "CONNECT")
    {
        if (isAuthority(target) == false)
            return 400;
        head.path = target;
        return 0;
    }
    else
        return 400;

    size_t end = target.length;
    foreach (i, char c; target)
        if (c == '#')
        {
            end = i;
            break;
        }
    target = target[0 .. end];

    foreach (i, char c; target)
        if (c == '?')
        {
            head.query = target[i + 1 .. $];
            target = target[0 .. i];
            break;
        }
    if (target.length)
        head.path = target;
    return 0;
}

/// Text following "scheme://" in target, or null if target does not start with one.
const(char)[] afterScheme(const(char)[] target)
{
    size_t i;
    while (i < target.length && (isAlpha(target[i]) || isDigit(target[i]) ||
        target[i] == '+' || target[i] == '-' || target[i] == '.'))
        ++i;
    if (i == 0 || isAlpha(target[0]) == false || target.length < i + 3 || target[i .. i + 3] != "://")
        return null;
    return target[i + 3 .. $];
}

/// Whether target is a CONNECT authority, "host:port" with an optional
/// bracketed IPv6 host (RFC 9112 §3.2.3).
bool isAuthority(const(char)[] target)
{
    size_t colon = target.length;
    while (colon > 0 && target[colon - 1] != ':')
        --colon;
    if (colon < 2)
        return false;
    const(char)[] host = target[0 .. colon - 1];
    const(char)[] port = target[colon .. $];

    ulong number;
    if (port.length > 5 || parseDecimal(port, number) == false || number > 65_535)
        return false;

    if (host[0] == '[')
    {
        if (host.length < 3 || host[$ - 1] != ']')
            return false;
        foreach (char c; host[1 .. $ - 1])
            if (hexValue(c) < 0 && c != ':' && c != '.')
                return false;
        return true;
    }

    foreach (char c; host)
        if (isAlpha(c) == false && isDigit(c) == false && c != '-' && c != '.' && c != '_' && c != '~')
            return false;
    return true;
}

/// Parse an all-digit number. False on anything else, or overflow.
bool parseDecimal(const(char)[] s, out ulong value)
{
    if (s.length == 0 || s.length > 19)
        return false;
    foreach (char c; s)
    {
        if (isDigit(c) == false)
            return false;
        value = value * 10 + (c - '0');
    }
    return true;
}

/// Decode the character at s[i], advancing i past it.
char decodeAt(const(char)[] s, ref size_t i, bool plus)
{
    char c = s[i++];
    if (c == '+' && plus)
        return ' ';
    if (c == '%' && i + 1 < s.length)
    {
        int hi = hexValue(s[i]);
        int lo = hexValue(s[i + 1]);
        if (hi >= 0 && lo >= 0)
        {
            i += 2;
            return cast(char)(hi << 4 | lo);
        }
    }
    return c;
}

/// Whether the query-encoded enc decodes to exactly key.
bool decodedEquals(const(char)[] enc, const(char)[] key)
{
    size_t k;
    for (size_t i; i < enc.length; ++k)
    {
        char c = decodeAt(enc, i, true);
        if (k >= key.length || key[k] != c)
            return false;
    }
    return k == key.length;
}

/// Value of hex digit c, or -1.
int hexValue(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool isDigit(char c) { return c >= '0' && c <= '9'; }
bool isAlpha(char c) { return (c | 0x20) >= 'a' && (c | 0x20) <= 'z'; }
char toLowerASCII(char c) { return c >= 'A' && c <= 'Z' ? cast(char)(c | 0x20) : c; }

/// Whether c may appear in a token (RFC 9110 §5.6.2), like a method or header name.
bool isTokenChar(char c)
{
    if (isDigit(c) || isAlpha(c))
        return true;
    switch (c)
    {
    case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
        return true;
    default:
        return false;
    }
}
