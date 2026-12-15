package com.chatbot.app;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

final class SourceFiles {
    private SourceFiles() {}

    static String read(String repoRelativePath) {
        File dir = new File(System.getProperty("user.dir")).getAbsoluteFile();
        while (dir != null) {
            if (new File(dir, "android").isDirectory() && new File(dir, "capacitor.config.json").isFile()) {
                try {
                    return new String(
                            Files.readAllBytes(new File(dir, repoRelativePath).toPath()),
                            StandardCharsets.UTF_8);
                } catch (IOException e) {
                    throw new AssertionError("cannot read " + repoRelativePath, e);
                }
            }
            dir = dir.getParentFile();
        }
        throw new AssertionError("repository root not found from " + System.getProperty("user.dir"));
    }

    static String between(String text, String start, String end) {
        int from = text.indexOf(start);
        if (from < 0) {
            throw new AssertionError("missing start marker: " + start);
        }
        from += start.length();
        int to = text.indexOf(end, from);
        if (to < 0) {
            throw new AssertionError("missing end marker: " + end);
        }
        return text.substring(from, to);
    }
}
