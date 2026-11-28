package com.chatbot.app;

final class JavaMethodBodies {
    private JavaMethodBodies() {}

    /** Brace-matched body (including braces) of the first method whose text starts with {@code signature}. */
    static String find(String src, String signature) {
        int start = src.indexOf(signature);
        if (start < 0) {
            return null;
        }
        int open = src.indexOf('{', start);
        if (open < 0) {
            return null;
        }
        int depth = 0;
        for (int i = open; i < src.length(); i++) {
            char ch = src.charAt(i);
            if (ch == '{') {
                depth++;
            } else if (ch == '}') {
                depth--;
                if (depth == 0) {
                    return src.substring(open, i + 1);
                }
            }
        }
        return null;
    }

    static String require(String src, String signature, String message) {
        String body = find(src, signature);
        if (body == null) {
            throw new AssertionError(message);
        }
        return body;
    }

    static int indexOf(String text, String needle, String message) {
        int index = text.indexOf(needle);
        if (index < 0) {
            throw new AssertionError(message);
        }
        return index;
    }
}
