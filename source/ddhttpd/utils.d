/// Helpers for building responses.
module ddhttpd.utils;

/// Escape text for use in HTML content and quoted attribute values.
string escapeHtml(const(char)[] text)
{
    import std.array : Appender;
    Appender!string result;
    result.reserve(text.length);
    foreach (char c; text)
    {
        switch (c)
        {
            case '<':  result.put("&lt;");   break;
            case '>':  result.put("&gt;");   break;
            case '&':  result.put("&amp;");  break;
            case '"':  result.put("&quot;"); break;
            case '\'': result.put("&#39;");  break;
            default:   result.put(c);        break;
        }
    }
    return result.data;
}
unittest
{
    assert(escapeHtml("test<example>") == "test&lt;example&gt;");
    assert(escapeHtml(`a&"b'`) == "a&amp;&quot;b&#39;");
    assert(escapeHtml("") == "");
}
