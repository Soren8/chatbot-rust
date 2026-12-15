package com.chatbot.app;

import static org.junit.Assert.assertEquals;

import com.chatbot.app.util.IapSignIn;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import org.junit.Test;

/** {@link IapSignInFlow#TRANSPORT} against a loopback HTTP server. */
public class IapSignInTransportTest {
    private final List<String> paths = Collections.synchronizedList(new ArrayList<>());
    private final List<String> cookies = Collections.synchronizedList(new ArrayList<>());

    private void serve(ServerSocket server) {
        while (!server.isClosed()) {
            try (Socket socket = server.accept()) {
                BufferedReader in = new BufferedReader(
                        new InputStreamReader(socket.getInputStream(), StandardCharsets.ISO_8859_1));
                String path = in.readLine().split(" ")[1];
                String cookie = null;
                for (String line = in.readLine(); line != null && !line.isEmpty(); line = in.readLine()) {
                    if (line.regionMatches(true, 0, "Cookie:", 0, 7)) {
                        cookie = line.substring(7).trim();
                    }
                }
                paths.add(path);
                cookies.add(cookie);
                String response = path.equals("/oauth2/google/start")
                        ? "HTTP/1.1 302 Found\r\nLocation: /landing\r\n"
                                + "Set-Cookie: _oauth2_csrf=a; Path=/\r\n"
                                + "Set-Cookie: _oauth2_proxy=b; Path=/\r\n"
                        : "HTTP/1.1 200 OK\r\n";
                OutputStream out = socket.getOutputStream();
                out.write((response + "Content-Length: 0\r\nConnection: close\r\n\r\n")
                        .getBytes(StandardCharsets.ISO_8859_1));
                out.flush();
            } catch (Exception closed) {
                return;
            }
        }
    }

    @Test
    public void redirectIsReturnedNotFollowedWithEverySetCookie() throws Exception {
        try (ServerSocket server = new ServerSocket(0, 10, InetAddress.getLoopbackAddress())) {
            Thread thread = new Thread(() -> serve(server), "iap-test-server");
            thread.setDaemon(true);
            thread.start();
            String base = "http://127.0.0.1:" + server.getLocalPort();

            IapSignIn.Response response =
                    IapSignInFlow.TRANSPORT.get(base + "/oauth2/google/start", "session=s");
            assertEquals(302, response.status);
            assertEquals("/landing", response.location);
            assertEquals(List.of("_oauth2_csrf=a; Path=/", "_oauth2_proxy=b; Path=/"),
                    response.setCookies);
            assertEquals("the redirect is not followed", List.of("/oauth2/google/start"), paths);
            assertEquals(List.of("session=s"), cookies);

            IapSignIn.Response plain = IapSignInFlow.TRANSPORT.get(base + "/other", null);
            assertEquals(200, plain.status);
            assertEquals(List.of(), plain.setCookies);
            assertEquals("no Cookie header without a jar value", null, cookies.get(1));
        }
    }
}
