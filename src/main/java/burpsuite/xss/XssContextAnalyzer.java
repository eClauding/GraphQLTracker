package burpsuite.xss;

import java.util.Locale;

/**
 * Determines the injection context of a reflection inside an HTTP response
 * body and which characters would break out of that context.
 *
 * <p>An improved port of the original Reflector ContextAnalyzer: a single
 * left-to-right pass classifies every index into one context. States mirror
 * how an HTML parser sees the document (text, comment, tag, attribute values,
 * and script code/strings with quote and backslash escaping), so nested
 * quotes, unterminated tags and &lt;script&gt; blocks are handled
 * consistently.</p>
 */
final class XssContextAnalyzer {

    enum Context {
        HTML("HTML body", "<>"),
        COMMENT("HTML comment", "->"),
        IN_TAG("In tag", " >"),
        ATTRIBUTE_SINGLE("Attribute: '", "'>"),
        ATTRIBUTE_DOUBLE("Attribute: \"", "\">"),
        SCRIPT_CODE("Script code", "<\\\"';"),
        SCRIPT_STRING_SINGLE("Script str: '", "'\\"),
        SCRIPT_STRING_DOUBLE("Script str: \"", "\"\\");

        final String label;
        final String breakChars;

        Context(String label, String breakChars) {
            this.label = label;
            this.breakChars = breakChars;
        }
    }

    private static final String SCRIPT = "script";

    private XssContextAnalyzer() { }

    record Analysis(Context context, String breakChars) { }

    /**
     * Classifies the body position {@code index} (0-based, exclusive bound)
     * into an injection context by scanning the body once from the start.
     */
    static Analysis analyze(String body, int index) {
        Context state = Context.HTML;
        String tagName = "";
        boolean script = false;
        int length = Math.min(body.length(), index);
        int i = 0;
        while (i < length) {
            char c = body.charAt(i);
            switch (state) {
                case HTML -> {
                    if (c == '<') {
                        if (startsWithIgnoreCase(body, i + 1, "!--")) {
                            state = Context.COMMENT;
                            i += 3;
                        } else {
                            int nameStart = i + 1;
                            if (nameStart < length && body.charAt(nameStart) == '/') nameStart++;
                            tagName = tagNameAt(body, nameStart);
                            state = Context.IN_TAG;
                            script = SCRIPT.equals(tagName);
                        }
                    }
                    i++;
                }
                case COMMENT -> {
                    if (c == '-' && startsWithIgnoreCase(body, i, "-->")) {
                        state = Context.HTML;
                        i += 3;
                    } else {
                        i++;
                    }
                }
                case IN_TAG -> {
                    if (c == '>') {
                        state = script ? Context.SCRIPT_CODE : Context.HTML;
                    } else if (c == '\'') {
                        state = Context.ATTRIBUTE_SINGLE;
                        i++;
                    } else if (c == '"') {
                        state = Context.ATTRIBUTE_DOUBLE;
                        i++;
                    } else {
                        i++;
                    }
                }
                case ATTRIBUTE_SINGLE -> {
                    if (c == '\\') i++; // Skip escaped character.
                    else if (c == '\'') state = Context.IN_TAG;
                    else if (c == '>') state = Context.HTML; // Malformed, but real-world responses do this.
                    i++;
                }
                case ATTRIBUTE_DOUBLE -> {
                    if (c == '\\') i++;
                    else if (c == '"') state = Context.IN_TAG;
                    else if (c == '>') state = Context.HTML;
                    i++;
                }
                case SCRIPT_CODE -> {
                    if (c == '\'') state = Context.SCRIPT_STRING_SINGLE;
                    else if (c == '"') state = Context.SCRIPT_STRING_DOUBLE;
                    else if (c == '<' && endsScriptIgnoreCase(body, i)) {
                        state = Context.HTML;
                        script = false;
                        i = tagEnd(body, i); // Skip to past '>' of </script>.
                        continue;
                    }
                    i++;
                }
                case SCRIPT_STRING_SINGLE -> {
                    if (c == '\\') i++;
                    else if (c == '\'') state = Context.SCRIPT_CODE;
                    i++;
                }
                case SCRIPT_STRING_DOUBLE -> {
                    if (c == '\\') i++;
                    else if (c == '"') state = Context.SCRIPT_CODE;
                    i++;
                }
            }
        }
        return new Analysis(state, state.breakChars);
    }

    /** Finds the characters of {@code reflectedValue} that would break the given context. */
    static String survivingBreakChars(String reflectedValue, Context context) {
        if (reflectedValue == null || reflectedValue.isEmpty()) return "";
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < context.breakChars.length(); i++) {
            char c = context.breakChars.charAt(i);
            if (reflectedValue.indexOf(c) >= 0) out.append(c);
        }
        return out.toString();
    }

    private static boolean startsWithIgnoreCase(String body, int from, String prefix) {
        if (from < 0 || from + prefix.length() > body.length()) return false;
        return body.regionMatches(true, from, prefix, 0, prefix.length());
    }

    /** True when {@code from} starts a script-closing tag: "&lt;/script" (case-insensitive). */
    private static boolean endsScriptIgnoreCase(String body, int from) {
        return startsWithIgnoreCase(body, from, "</" + SCRIPT);
    }

    /** Index just past the closing '>' of the tag that starts at {@code tagStart ('<')}. */
    private static int tagEnd(String body, int tagStart) {
        int i = tagStart;
        while (i < body.length() && body.charAt(i) != '>') i++;
        return Math.min(i + 1, body.length());
    }

    private static String tagNameAt(String body, int start) {
        int end = start;
        while (end < body.length()) {
            char c = body.charAt(end);
            if (!(Character.isLetterOrDigit(c) || c == '-' || c == '_')) break;
            end++;
        }
        return body.substring(start, end).toLowerCase(Locale.ROOT);
    }
}
