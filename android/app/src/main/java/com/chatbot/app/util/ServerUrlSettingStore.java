package com.chatbot.app.util;

import android.content.Context;
import android.content.SharedPreferences;
import android.os.Handler;
import android.os.Looper;
import android.webkit.CookieManager;
import android.util.Log;

import com.chatbot.app.R;

import java.util.List;
import java.util.function.Consumer;
import java.util.function.Supplier;

/**
 * Android glue for {@link ServerUrlSetting}: resolves the flavor default,
 * binds the persisted override to SharedPreferences, executes an origin
 * change with its scoped-cookie purge and exposes the selected origin for
 * every native consumer.
 */
public final class ServerUrlSettingStore {
    private static final String TAG = "ServerSetting";
    public static final String PREFS_NAME = "chatbot_server_setting";
    public static final String PREF_OVERRIDE = ServerUrlSelection.PREF_OVERRIDE;
    private static final String INVALID_MESSAGE =
            "Enter a valid https:// address (host[:port] only, no path, userinfo, query or fragment)";
    /** Fallback delay bounding the async purge; expiry reports failure. */
    private static final long PURGE_FALLBACK_MS = 2500;

    /** Outcome of an attempted selection change. */
    public static final class Change {
        public final boolean applied;
        public final boolean success;
        public final String error;
        /** Old origin whose switch cookies were purged, or null if none. */
        public final String purgedOrigin;
        /** New origin when applied (else null). */
        public final String value;

        Change(boolean applied, boolean success, String error, String purgedOrigin,
                String value) {
            this.applied = applied;
            this.success = success;
            this.error = error;
            this.purgedOrigin = purgedOrigin;
            this.value = value;
        }
    }

    /** Async selection-change delivery; always invoked on the main thread. */
    public interface ChangeCallback {
        void onChange(Change change);
    }

    private ServerUrlSettingStore() {
    }

    private static SharedPreferences prefs(Context appContext) {
        return appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
    }

    private static ServerUrlSelection.Prefs selectionPrefs(final Context app) {
        return new ServerUrlSelection.Prefs() {
            @Override
            public String getString(String key) {
                return prefs(app).getString(key, null);
            }

            @Override
            public boolean commitString(String key, String valueOrNull) {
                SharedPreferences.Editor editor = prefs(app).edit();
                if (valueOrNull == null) {
                    editor.remove(key);
                } else {
                    editor.putString(key, valueOrNull);
                }
                return editor.commit();
            }
        };
    }

    private static Supplier<String> flavorResource(final Context context) {
        return context == null ? null : () -> context.getString(R.string.server_url);
    }

    /** Persistence handle over the given context's application prefs. */
    public static ServerUrlSetting.Store store(final Context context) {
        if (context == null) {
            return null;
        }
        return ServerUrlSelection.store(selectionPrefs(context.getApplicationContext()),
                () -> Log.w(TAG, "failed to persist server url override"));
    }

    /** Flavor-default origin (resource) with resolver + fallback semantics. */
    public static String flavorDefault(Context context) {
        return ServerUrlSelection.flavorDefault(flavorResource(context));
    }

    /** Currently selected origin for any context (activity, car, plugin). */
    public static String selected(Context context) {
        return ServerUrlSelection.selected(
                context == null ? null : selectionPrefs(context.getApplicationContext()),
                flavorResource(context));
    }

    /** Servers offered in the settings drop-down, the selected one included. */
    public static List<String> knownServers(Context context) {
        return ServerUrlSelection.knownServers(
                context == null ? null : selectionPrefs(context.getApplicationContext()),
                flavorResource(context));
    }

    /** Whether the settings drop-down may offer to remove this server. */
    public static boolean removable(Context context, String server) {
        return ServerUrlSelection.removable(selectionPrefs(context.getApplicationContext()),
                flavorResource(context), server);
    }

    /** Remove a server from the settings drop-down; false when that is not saved. */
    public static boolean forget(Context context, String server) {
        return ServerUrlSelection.forget(selectionPrefs(context.getApplicationContext()), server);
    }

    /** Async purge delivery; always invoked on the main thread. */
    public interface PurgeCallback {
        void onDone(boolean ok);
    }

    /**
     * Validate and persist a raw user entry. Validation errors and no-ops
     * report synchronously on the calling thread; a real change purges first
     * and reports via the callback, persisting only on purge success. Any
     * failure reports {@code success=false} with an inline retry message and
     * the caller must not reload.
     */
    public static void setAsync(final Context context, String raw,
            final ChangeCallback callback) {
        if (context == null || callback == null) {
            return;
        }
        String valid = ServerUrlSetting.validate(raw);
        if (valid == null) {
            callback.onChange(new Change(false, false, INVALID_MESSAGE, null, null));
            return;
        }
        String prev = selected(context);
        if (valid.equals(prev)) {
            callback.onChange(new Change(false, true, null, null, valid));
            return;
        }
        applyValidatedAsync(context, prev, valid, valid, callback);
    }

    /**
     * Reset to the build-flavor default. Already-default reports
     * synchronously as a no-op; otherwise the same purge-then-persist path
     * as {@link #setAsync} applies.
     */
    public static void resetAsync(final Context context, final ChangeCallback callback) {
        if (context == null || callback == null) {
            return;
        }
        String prev = selected(context);
        String defaultValue = flavorDefault(context);
        if (prev != null && prev.equals(defaultValue)) {
            callback.onChange(new Change(false, true, null, null, defaultValue));
            return;
        }
        applyValidatedAsync(context, prev, defaultValue, null, callback);
    }

    /**
     * Shared switch path: purge the old origin, then persist only on purge
     * success. The outcome mapping reuses the pure
     * {@link ServerUrlSetting#executeSwitch} ordering so behavior stays
     * identical to the unit-tested policy.
     */
    private static void applyValidatedAsync(final Context context, final String oldOrigin,
            final String next, final String saveValue, final ChangeCallback callback) {
        final Context app = context.getApplicationContext();
        if (app == null) {
            callback.onChange(new Change(false, false,
                    ServerUrlSetting.SAVE_RETRY_MESSAGE, oldOrigin, null));
            return;
        }
        if (oldOrigin == null) {
            finishPurge(true, app, oldOrigin, next, saveValue, callback);
            return;
        }
        purgeSwitchCookiesAsync(oldOrigin,
                purgeOk -> finishPurge(purgeOk, app, oldOrigin, next, saveValue, callback));
    }

    private static void finishPurge(final boolean purgeOk, final Context app,
            final String oldOrigin, final String next, final String saveValue,
            final ChangeCallback callback) {
        // Same ordering the fixture unit-tests: purge failure never reaches
        // persistence, and any failure reports success=false with no reload.
        ServerUrlSetting.SwitchOutcome outcome = ServerUrlSetting.executeSwitch(
                oldOrigin, next, saveValue,
                new ServerUrlSetting.SwitchBoundary() {
                    @Override
                    public boolean purgeOld(String old) {
                        return purgeOk;
                    }

                    @Override
                    public boolean persistNew(String value) {
                        return commitSave(app, oldOrigin, value);
                    }
                });
        if (!outcome.success) {
            callback.onChange(new Change(false, false, outcome.error, oldOrigin, null));
        } else if (!outcome.applied) {
            callback.onChange(new Change(false, true, null, null, next));
        } else {
            callback.onChange(new Change(true, true, null, oldOrigin, next));
        }
    }

    /** Synchronous persist reporting commit failure (tiny prefs file). */
    private static boolean commitSave(Context appContext, String oldOrigin, String value) {
        return ServerUrlSelection.saveSwitch(selectionPrefs(appContext), oldOrigin, value);
    }

    /**
     * Fail-closed switch-cookie purge for one origin (see
     * {@link ServerUrlSelection#purgeSwitchCookies}) over the WebView cookie
     * jar, delivered on the main thread. Callers persist and reload only on
     * {@code true}.
     */
    public static void purgeSwitchCookiesAsync(String origin, final PurgeCallback done) {
        final Handler main = new Handler(Looper.getMainLooper());
        ServerUrlSelection.purgeSwitchCookies(origin, new ServerUrlSelection.CookieJar() {
            @Override
            public String getCookie(String url) {
                return CookieManager.getInstance().getCookie(url);
            }

            @Override
            public void setCookie(String url, String value, Consumer<Boolean> acknowledged) {
                CookieManager.getInstance().setCookie(url, value, acknowledged::accept);
            }

            @Override
            public void removeExpiredCookie() {
                CookieManager.getInstance().removeExpiredCookie();
            }

            @Override
            public void flush() {
                CookieManager.getInstance().flush();
            }
        }, new ServerUrlSelection.MainThread() {
            @Override
            public void post(Runnable action) {
                main.post(action);
            }

            @Override
            public void postDelayed(Runnable action, long delayMs) {
                main.postDelayed(action, delayMs);
            }
        }, PURGE_FALLBACK_MS, (message, error) -> Log.w(TAG, message, error), done::onDone);
    }
}
