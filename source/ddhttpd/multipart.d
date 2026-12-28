/// Parser of multipart/form-data, the forms that can have files.
module ddhttpd.multipart;

import std.string : indexOf;
import ddhttpd.http : equalsIgnoreCase, findHeadEnd, nextLine, trimWhitespace;
import ddhttpd.server : HTTPServerException, HTTPStatus;

/// Field or file of a form.
struct MultipartPart
{
    /// Name of the field.
    string name;
    /// Name of the file as sent, which can be a path or anything else. Null for plain
    /// fields, and empty when the user chose no file.
    string filename;
    /// Content-Type as sent, or null without one.
    string contentType;
}

/// Splits a form into its parts as it arrives, without storing any.
///
/// Give write to HTTPRequest.streamBody, or call it with the payload of a request, then
/// call finish. Exceptions from callbacks go through both.
final class MultipartParser
{
    /// Parse a body of this Content-Type. Throws a 415 if it is not multipart/form-data,
    /// or a 400 if the boundary is missing or malformed.
    this(const(char)[] contentType)
    {
        const(char)[] boundary;
        const(char)[] rest = contentType;
        if (equalsIgnoreCase(cutValue(rest), "multipart/form-data") == false)
            throw new HTTPServerException(HTTPStatus.unsupportedMediaType);
        string name, value;
        while (nextParameter(rest, name, value))
            if (equalsIgnoreCase(name, "boundary"))
                boundary = value;
        // RFC 2046 allows 70 characters
        if (boundary.length == 0 || boundary.length > 70)
            throw malformed();
        foreach (char c; boundary)
            if (c < ' ' || c >= 0x7f)
                throw malformed();
        delimiter = "\r\n--" ~ boundary.idup;
        // The first delimiter can lack a line before it
        held = cast(ubyte[])"\r\n".dup;
    }

    /// Call callback at the start of each part.
    typeof(this) onPart(void delegate(ref const(MultipartPart) part) callback)
    {
        partStarted = callback;
        return this;
    }

    /// Call callback with the content of the current part, in pieces of any size. The
    /// data is only valid during the call. Not called for empty parts.
    typeof(this) onData(void delegate(const(ubyte)[] data) callback)
    {
        dataArrived = callback;
        return this;
    }

    /// Call callback at the end of each part. Not called for one that was cut short.
    typeof(this) onEnd(void delegate() callback)
    {
        partEnded = callback;
        return this;
    }

    /// Set how many parts a form can have. More get a 413. Default is 1000.
    typeof(this) maxParts(size_t count)
    {
        partsLeft = count;
        return this;
    }

    /// Parse the next piece of the body, as a StreamWriter that takes everything.
    /// Throws a 400 if it is malformed.
    ptrdiff_t write(const(ubyte)[] data)
    {
        if (state == State.failed)
            throw malformed();
        scope(failure) state = State.failed;

        held ~= data;
        const(ubyte)[] rest = held;
        while (step(rest)) {}
        if (rest.length < held.length)
        {
            size_t left = rest.length;
            foreach (size_t i; 0 .. left)
                held[i] = rest[i];
            held.length = left;
            held.assumeSafeAppend();
        }
        return data.length;
    }

    /// Throw a 400 if the body ended too early. Call it before trusting the last part.
    void finish()
    {
        if (state != State.done)
            throw malformed();
    }

private:
    enum State
    {
        preamble,  /// Before the first delimiter
        content,   /// In a part
        delimited, /// After a delimiter
        headers,   /// Before the content of a part
        done,      /// After the last delimiter
        failed,    /// Threw before
    }

    /// Longest headers of one part.
    enum size_t MAX_PART_HEAD = 8 * 1024;

    void delegate(ref const(MultipartPart)) partStarted;
    void delegate(const(ubyte)[]) dataArrived;
    void delegate() partEnded;
    size_t partsLeft = 1000;
    string delimiter;
    State state;
    /// Input that needs more to go on, up to a delimiter or the headers of a part
    ubyte[] held;
    /// How much of held was searched for the end of headers
    size_t searched;

    /// Take something off the start of rest. False once that needs more input.
    bool step(ref const(ubyte)[] rest)
    {
        final switch (state)
        {
        case State.preamble:
        case State.content:
            ptrdiff_t at = indexOf(cast(const(char)[])rest, delimiter);
            size_t ready = at;
            if (at < 0) // The end can be the start of a delimiter
                ready = rest.length < delimiter.length ? 0 : rest.length - delimiter.length + 1;
            if (ready && state == State.content && dataArrived)
                dataArrived(rest[0 .. ready]);
            rest = rest[ready .. $];
            if (at < 0)
                return false;
            if (state == State.content && partEnded)
                partEnded();
            rest = rest[delimiter.length .. $];
            state = State.delimited;
            return true;

        case State.delimited:
            if (rest.length < 2)
                return false;
            const(char)[] mark = cast(const(char)[])rest[0 .. 2];
            if (mark != "\r\n" && mark != "--")
                throw malformed();
            // The line break is kept for findHeadEnd
            state = mark == "--" ? State.done : State.headers;
            searched = 0;
            return true;

        case State.headers:
            size_t end = findHeadEnd(rest, searched);
            if ((end ? end : rest.length) > MAX_PART_HEAD)
                throw malformed();
            searched = rest.length;
            if (end == 0)
                return false;
            if (partsLeft == 0)
                throw new HTTPServerException(HTTPStatus.contentTooLarge);
            --partsLeft;
            MultipartPart part = parsePartHead(cast(const(char)[])rest[2 .. end]);
            // Without content, the line break before the next delimiter comes next
            rest = rest[end .. $];
            state = State.content;
            if (partStarted)
                partStarted(part);
            return true;

        case State.done:
        case State.failed:
            rest = null;
            return false;
        }
    }
}
unittest
{
    import std.conv : text;
    import std.exception : collectException;
    import std.range : chunks;

    /// Parse form in pieces of size bytes. What was called, ending with any status thrown.
    string parse(string form, size_t size)
    {
        string calls;
        MultipartParser parser = new MultipartParser("multipart/form-data; boundary=xx")
            .maxParts(9)
            .onPart((ref const(MultipartPart) part)
            {
                calls ~= text("[", part.name, part.filename is null ? "" : "|" ~ part.filename,
                    part.contentType is null ? "" : "|" ~ part.contentType, "=");
            })
            .onData((const(ubyte)[] data)
            {
                assert(data.length);
                calls ~= cast(const(char)[])data;
            })
            .onEnd(() { calls ~= "]"; });
        try
        {
            foreach (const(ubyte)[] piece; (cast(const(ubyte)[])form).chunks(size))
                assert(parser.write(piece) == piece.length);
            parser.finish();
        }
        catch (HTTPServerException ex)
        {
            calls ~= text(" ", ex.status);
            // It stays that way
            assert(collectException!HTTPServerException(parser.finish()));
        }
        return calls;
    }
    string part(string name, string content)
    {
        return "--xx\r\nContent-Disposition: form-data; name=\"" ~ name ~ "\"\r\n\r\n" ~ content ~ "\r\n";
    }
    enum END = "--xx--\r\n";
    enum HEAD = "--xx\r\nContent-Disposition: form-data; name=a";

    string[2][] cases = [
        [END, ""],
        [part("a", "1") ~ part("b", "") ~ END, "[a=1][b=]"],
        ["preamble\r\n" ~ part("a", "1") ~ END ~ "epilogue\r\n--xx\r\n", "[a=1]"],
        ["--xx\r\ncontent-type: image/png\r\nCONTENT-DISPOSITION:Form-Data; filename=\"f\"; name=a\r\nX: y\r\n\r\n"~
            "\r\n" ~ END, "[a|f|image/png=]"],
        [HEAD ~ "; filename=\"\"\r\n\r\n\r\n" ~ END, "[a|=]"],
        // Not quite delimiters
        [part("a", "--xx") ~ END, "[a=--xx]"],
        [part("a", "\r\n--x\r\r\n--\r\n") ~ END, "[a=\r\n--x\r\r\n--\r\n]"],
        [part("a", "\r\n\r\n\0\xff") ~ END, "[a=\r\n\r\n\0\xff]"],
        // Cut short
        ["", " 400"],
        ["--xx", " 400"],
        [part("a", "1"), "[a= 400"], // The end is held, it could start a delimiter
        [part("a", "1") ~ "--xx", "[a=1] 400"],
        [part("a", "1") ~ "--xx-", "[a=1] 400"],
        [HEAD ~ "\r\n", " 400"],
        // Malformed
        [part("a", "1") ~ "--xxx", "[a=1] 400"],
        ["--xx\r\n\r\n1\r\n" ~ END, " 400"],
        ["--xx\r\nContent-Type: text/plain\r\n\r\n1\r\n" ~ END, " 400"],
        ["--xx\r\nContent-Disposition: form-data\r\n\r\n1\r\n" ~ END, " 400"],
        ["--xx\r\nContent-Disposition: attachment; name=a\r\n\r\n1\r\n" ~ END, " 400"],
        ["--xx\r\nno colon\r\n\r\n1\r\n" ~ END, " 400"],
        [HEAD ~ "\r\nContent-Disposition: form-data; name=b\r\n\r\n1\r\n" ~ END, " 400"],
        [HEAD ~ "; name=b\r\n\r\n1\r\n" ~ END, " 400"],
        [HEAD ~ "; filename=\"f\r\n\r\n1\r\n" ~ END, " 400"],
        [HEAD ~ "\nX: y\r\n\r\n1\r\n" ~ END, " 400"],
        [HEAD ~ "\0\r\n\r\n1\r\n" ~ END, " 400"],
        [HEAD ~ "\r\nX: " ~ new string(8192) ~ "\r\n\r\n1\r\n" ~ END, " 400"],
    ];
    string many;
    foreach (size_t i; 0 .. 9)
        many ~= part("", "");
    cases ~= [many ~ END, "[=][=][=][=][=][=][=][=][=]"];
    cases ~= [many ~ part("", "") ~ END, "[=][=][=][=][=][=][=][=][=] 413"];
    foreach (string[2] pair; cases)
        foreach (size_t size; [1, 2, 3, 7, 64, size_t.max])
            assert(parse(pair[0], size) == pair[1], text(pair[0], " in ", size, ": ", parse(pair[0], size)));

    // Without callbacks
    MultipartParser ignored = new MultipartParser("multipart/form-data; boundary=xx");
    ignored.write(cast(const(ubyte)[])(part("a", "1") ~ END));
    ignored.finish();
}
unittest
{
    import std.exception : collectException;

    int status(string contentType)
    {
        HTTPServerException ex = collectException!HTTPServerException(new MultipartParser(contentType));
        return ex ? ex.status : 0;
    }
    foreach (string good; ["multipart/form-data; boundary=a", "Multipart/Form-Data;charset=utf-8;BOUNDARY=\"a b;c\";"])
        assert(status(good) == 0, good);
    foreach (string bad; [null, "", "text/plain; boundary=a", "multipart/mixed; boundary=a", "\xff"])
        assert(status(bad) == 415, bad);
    foreach (string bad; ["multipart/form-data", "multipart/form-data; boundary=", "multipart/form-data; boundary=\"a",
        "multipart/form-data; boundary=\xff", "multipart/form-data; boundary=" ~ new string(71)])
        assert(status(bad) == 400, bad);
}

private:

/// Exception for a body that is not a form.
HTTPServerException malformed(string file = __FILE__, size_t line = __LINE__)
{
    return new HTTPServerException(HTTPStatus.badRequest, "Malformed form", file, line);
}

/// Parse the headers of a part, up to and including their blank line. Throws a 400 if they
/// are malformed or give no name.
MultipartPart parsePartHead(const(char)[] rest)
{
    MultipartPart part;
    const(char)[] line;
    while (nextLine(rest, line) && line.length)
    {
        ptrdiff_t colon = indexOf(line, ':');
        if (colon < 0 || indexOf(line, '\0') >= 0)
            throw malformed();
        const(char)[] value = trimWhitespace(line[colon + 1 .. $]);
        if (equalsIgnoreCase(line[0 .. colon], "Content-Type"))
            part.contentType = value.length ? value.idup : "";
        if (equalsIgnoreCase(line[0 .. colon], "Content-Disposition") == false)
            continue;
        if (part.name !is null || equalsIgnoreCase(cutValue(value), "form-data") == false)
            throw malformed();
        string name, text;
        while (nextParameter(value, name, text))
        {
            string *field;
            if (equalsIgnoreCase(name, "name"))
                field = &part.name;
            else if (equalsIgnoreCase(name, "filename"))
                field = &part.filename;
            else
                continue;
            if (*field !is null)
                throw malformed();
            *field = unescape(text);
        }
    }
    // Lines are left after a bare CR or LF
    if (rest.length || part.name is null)
        throw malformed();
    return part;
}

/// Split the value before any parameters off rest.
const(char)[] cutValue(ref const(char)[] rest)
{
    ptrdiff_t end = indexOf(rest, ';');
    const(char)[] value = end < 0 ? rest : rest[0 .. end];
    rest = rest[value.length .. $];
    return trimWhitespace(value);
}

/// Split a parameter like `; name="value"` off rest. False if none is left. Throws a 400
/// if it is malformed.
bool nextParameter(ref const(char)[] rest, out string name, out string value)
{
    rest = trimWhitespace(rest);
    if (rest.length == 0)
        return false;
    if (rest[0] != ';')
        throw malformed();
    rest = trimWhitespace(rest[1 .. $]);
    if (rest.length == 0)
        return false;
    ptrdiff_t equal = indexOf(rest, '=');
    if (equal < 0)
        throw malformed();
    name = trimWhitespace(rest[0 .. equal]).idup;
    rest = trimWhitespace(rest[equal + 1 .. $]);
    if (rest.length == 0 || rest[0] != '"')
    {
        value = cutValue(rest).idup;
        return true;
    }

    char[] quoted;
    size_t i = 1;
    for (; i < rest.length && rest[i] != '"'; ++i)
    {
        // Browsers send backslashes as they are, other clients escape these two
        if (rest[i] == '\\' && i + 1 < rest.length && (rest[i + 1] == '"' || rest[i + 1] == '\\'))
            ++i;
        quoted ~= rest[i];
    }
    if (i >= rest.length)
        throw malformed();
    rest = rest[i + 1 .. $];
    value = quoted.idup;
    return true;
}
unittest
{
    import std.conv : text;
    import std.exception : assertThrown;

    string parse(string header)
    {
        const(char)[] rest = header;
        string result = cutValue(rest).idup;
        string name, value;
        while (nextParameter(rest, name, value))
            result ~= text("|", name, "=", value);
        return result;
    }
    assert(parse(null) == "");
    assert(parse(" a ") == "a");
    assert(parse(`a; b=c ;d="e;f=g" ; h = i;`) == "a|b=c|d=e;f=g|h=i");
    assert(parse(`a; b=; c=""`) == "a|b=|c=");
    assert(parse(`a; b="C:\dir\file"; c="\"\\"`) == `a|b=C:\dir\file|c="\`);
    foreach (string bad; [`a; b`, `a; b="c`, `a; b="c\"`, `a; b="`, `a; b="c"d=e`])
        assertThrown!HTTPServerException(parse(bad), bad);
}

/// Undo what browsers escape in names, which is only these and never the '%' itself.
/// Never null.
string unescape(string name)
{
    import std.array : replace;
    if (name.length == 0)
        return "";
    return name.replace("%22", `"`).replace("%0D", "\r").replace("%0A", "\n");
}
unittest
{
    assert(unescape("%22a%22 100%25%0D%0A") == "\"a\" 100%25\r\n");
    assert(unescape(null) !is null);
}
