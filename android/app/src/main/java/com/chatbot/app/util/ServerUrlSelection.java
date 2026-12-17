package com.chatbot.app.util;

import com.chatbot.app.CredentialCookies;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BiConsumer;
import java.util.function.Consumer;
import java.util.function.Supplier;

/**
 * Selection and origin-switch logic behind {@link ServerUrlSettingStore}:
 * the persisted override over a key-value store, the remembered servers, the
 * flavor default from the {@code server_url} resource, and the fail-closed
 * switch-cookie purge over an injected cookie jar and main-thread scheduler.
 *
 * <p>Pure Java (no Android imports); see {@code ServerUrlSelectionTest}.
 */
public final class ServerUrlSelection {
    public static final String PREF_OVERRIDE = "server_url_override";
    /** Newline-separated origins the user has switched between. */
    public static final String PREF_REMEMBERED = "server_urls_remembered";

    /** Minimal key-value persistence (SharedPreferences in the app). */
    public interface Prefs {
        String getString(String key);

        /** One synchronous commit; a null value removes the key. False on failure. */
        boolean commitString(String key, String valueOrNull);
    }

    /** WebView cookie jar operations the purge needs. */
    public interface CookieJar {
        String getCookie(String origin);

        void setCookie(String origin, String value, Consumer<Boolean> acknowledged);

        void removeExpiredCookie();

        void flush();
    }

    /** Main-thread delivery. */
    public interface MainThread {
        void post(Runnable action);

        void postDelayed(Runnable action, long delayMs);
    }

    private ServerUrlSelection() {
    }

    /** Override store over prefs; an unreadable prefs file reads as no override. */
    public static ServerUrlSetting.Store store(final Prefs prefs, final Runnable onSaveFailed) {
        if (prefs == null) {
            return null;
        }
        return new ServerUrlSetting.Store() {
            @Override
            public String saved() {
                try {
                    return prefs.getString(PREF_OVERRIDE);
                } catch (RuntimeException e) {
                    return null;
                }
            }

            @Override
            public void save(String value) {
                if (!saveOverride(prefs, value)) {
                    onSaveFailed.run();
                }
            }
        };
    }

    /** Persist the override; null or empty clears it back to the flavor default. */
    public static boolean saveOverride(Prefs prefs, String value) {
        return prefs.commitString(PREF_OVERRIDE,
                (value == null || value.isEmpty()) ? null : value);
    }

    /**
     * Flavor default from the resource: null without a resource source, the
     * canonical resource value, or {@link ServerUrlResolver#FALLBACK_URL}
     * when reading the resource fails.
     */
    public static String flavorDefault(Supplier<String> resource) {
        if (resource == null) {
            return null;
        }
        try {
            return ServerUrlResolver.resolveCanonical(resource.get());
        } catch (RuntimeException ignored) {
        }
        return ServerUrlResolver.FALLBACK_URL;
    }

    /** Selected origin: valid persisted override, else the flavor default. */
    public static String selected(Prefs prefs, Supplier<String> resource) {
        return ServerUrlSetting.selected(store(prefs, () -> { }), flavorDefault(resource));
    }

    /**
     * Persist a switch and remember both of its ends. False only when the
     * override itself is not saved; nothing is remembered then.
     */
    public static boolean saveSwitch(Prefs prefs, String previous, String value) {
        if (!saveOverride(prefs, value)) {
            return false;
        }
        Set<String> servers = remembered(prefs);
        addValid(servers, previous);
        addValid(servers, value);
        saveRemembered(prefs, servers);
        return true;
    }

    /** Drop a server from the remembered ones. False when that is not saved. */
    public static boolean forget(Prefs prefs, String server) {
        Set<String> servers = remembered(prefs);
        servers.remove(server);
        return saveRemembered(prefs, servers);
    }

    /** The flavor default and the selected server always stay listed. */
    public static boolean removable(Prefs prefs, Supplier<String> resource, String server) {
        return !server.equals(flavorDefault(resource))
                && !server.equals(selected(prefs, resource));
    }

    private static boolean saveRemembered(Prefs prefs, Set<String> servers) {
        return prefs.commitString(PREF_REMEMBERED,
                servers.isEmpty() ? null : String.join("\n", servers));
    }

    /**
     * Servers offered for quick switching: the flavor default, then the
     * remembered ones in the order they were first used. The selected server
     * is always included.
     */
    public static List<String> knownServers(Prefs prefs, Supplier<String> resource) {
        Set<String> servers = new LinkedHashSet<>();
        String flavor = flavorDefault(resource);
        if (flavor != null) {
            servers.add(flavor);
        }
        if (prefs != null) {
            servers.addAll(remembered(prefs));
        }
        servers.add(selected(prefs, resource));
        return new ArrayList<>(servers);
    }

    private static Set<String> remembered(Prefs prefs) {
        Set<String> servers = new LinkedHashSet<>();
        String stored;
        try {
            stored = prefs.getString(PREF_REMEMBERED);
        } catch (RuntimeException e) {
            return servers;
        }
        if (stored != null) {
            for (String server : stored.split("\n")) {
                addValid(servers, server);
            }
        }
        return servers;
    }

    private static void addValid(Set<String> servers, String server) {
        String valid = ServerUrlSetting.validate(server);
        if (valid != null) {
            servers.add(valid);
        }
    }

    /**
     * Distinct switch-cookie names in a cookie header (session bearer plus
     * sealed-credential cookies), in header order. Unrelated cookies are
     * never listed.
     */
    public static List<String> switchCookieNames(String header) {
        List<String> names = new ArrayList<>();
        if (header == null || header.isEmpty()) {
            return names;
        }
        for (String part : header.split(";")) {
            String[] kv = part.trim().split("=", 2);
            if (kv.length >= 1) {
                String name = kv[0].trim();
                if (!name.isEmpty()
                        && ServerUrlSetting.isServerSwitchCookie(name)
                        && !names.contains(name)) {
                    names.add(name);
                }
            }
        }
        return names;
    }

    /**
     * Fail-closed switch-cookie purge for one origin. {@code done} reports
     * false on any failure: scan exception, rejected or thrown expiry, or the
     * fallback delay expiring first. Delivery is always posted to
     * {@code main}; it runs at most once.
     */
    public static void purgeSwitchCookies(final String origin, final CookieJar jar,
            final MainThread main, long fallbackMs, final BiConsumer<String, Throwable> warn,
            final Consumer<Boolean> done) {
        final List<String> names;
        try {
            names = switchCookieNames(jar.getCookie(origin));
        } catch (RuntimeException e) {
            warn.accept("switch cookie scan failed", e);
            main.post(() -> done.accept(false));
            return;
        }
        if (names.isEmpty()) {
            main.post(() -> done.accept(true));
            return;
        }
        final AtomicBoolean settled = new AtomicBoolean(false);
        final AtomicBoolean failed = new AtomicBoolean(false);
        final AtomicInteger pending = new AtomicInteger(names.size());
        final Runnable finish = () -> {
            if (!settled.compareAndSet(false, true)) {
                return;
            }
            jar.removeExpiredCookie();
            jar.flush();
            final boolean ok = !failed.get();
            main.post(() -> done.accept(ok));
        };
        Consumer<Boolean> one = value -> {
            if (value == null || !value) {
                failed.set(true);
            }
            if (pending.decrementAndGet() == 0) {
                finish.run();
            }
        };
        for (String name : names) {
            try {
                jar.setCookie(origin, CredentialCookies.expiredCookieValue(name), one);
            } catch (RuntimeException e) {
                warn.accept("switch cookie expiry failed", e);
                one.accept(false);
            }
        }
        // Unacknowledged expiries fail closed so the caller retries instead of
        // reloading onto a dirty jar.
        main.postDelayed(() -> {
            failed.set(true);
            finish.run();
        }, fallbackMs);
    }
}
