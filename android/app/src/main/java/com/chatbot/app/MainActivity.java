package com.chatbot.app;

import android.app.Activity;
import android.app.KeyguardManager;
import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.graphics.Bitmap;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.LayerDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.util.Log;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.webkit.CookieManager;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.widget.Button;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

import androidx.biometric.BiometricManager;
import androidx.biometric.BiometricPrompt;
import androidx.core.content.ContextCompat;
import androidx.core.graphics.Insets;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowInsetsCompat;

import java.util.Arrays;
import java.util.concurrent.Executor;

import com.chatbot.app.Logger.LoggerPlugin;
import com.chatbot.app.NativeVoiceTtsPlugin;
import com.chatbot.app.audio.VoiceModeForegroundSession;
import com.chatbot.app.util.AppLock;
import com.chatbot.app.util.ChainedCrashHandler;
import com.chatbot.app.util.ClientLogReporter;
import com.chatbot.app.util.FileLogger;
import com.chatbot.app.util.IapSignIn;
import com.chatbot.app.util.NativeUnlockGate;
import com.chatbot.app.util.ServerLoadWatchdog;
import com.chatbot.app.util.ServerUiStyle;
import com.chatbot.app.util.ServerUrlSettingStore;
import com.chatbot.app.util.SignInRouter;
import com.getcapacitor.BridgeActivity;
import com.getcapacitor.BridgeWebViewClient;
import com.getcapacitor.CapConfig;

public class MainActivity extends BridgeActivity {
    private static final String TAG = "MainActivity";
    public static final long RESUME_LOCK_GRACE_MS = 60_000; // 1 minute
    private static final String PREF_NATIVE_BACKGROUND_ELAPSED = "native_backgrounded_elapsed";
    private static final String PREF_NATIVE_UNLOCK_REQUIRED = "native_unlock_required";
    private static boolean processHasStartedActivity = false;
    private static final int SETTINGS_REQUEST = 4071;
    private final AppLock appLock = new AppLock(new LockPrefs(), new LockAuthenticator(), new LockUi());
    private final ServerLoadWatchdog loadWatchdog =
            new ServerLoadWatchdog(new LoadTimer(), new OfflineScreen());
    private boolean entryLocked = false;
    private FrameLayout lockOverlay = null;
    private FrameLayout offlineOverlay = null;
    private Button changeServerButton = null;
    private boolean onProxyPage = false;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        boolean previouslyLocked = getPreferences(MODE_PRIVATE)
                .getBoolean(PREF_NATIVE_UNLOCK_REQUIRED, false);
        boolean hasCredentialState = hasCachedCredentialCookies();
        boolean confirmedBackgroundVoice = VoiceModeForegroundSession.get().isConfirmed();
        long persistedBackgroundAt = getPreferences(MODE_PRIVATE)
                .getLong(PREF_NATIVE_BACKGROUND_ELAPSED, 0);
        entryLocked = AppLock.shouldLockEntry(previouslyLocked, !processHasStartedActivity,
                confirmedBackgroundVoice, hasCredentialState, isUserLoggedIn(),
                persistedBackgroundAt, SystemClock.elapsedRealtime(), RESUME_LOCK_GRACE_MS);
        processHasStartedActivity = true;
        // Restore independently of Bundle presence: an in-process Activity
        // recreation without saved state must not erase the resume age.
        appLock.restoreBackgroundedAt(getPreferences(MODE_PRIVATE)
                .getLong(PREF_NATIVE_BACKGROUND_ELAPSED, 0));
        FileLogger.init(getApplicationContext());
        ClientLogReporter.init(getApplicationContext());
        installCrashReporter();
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            setRecentsScreenshotEnabled(false);
        }
        updateWindowSecurity(false);
        registerPlugin(NativeMicPlugin.class);
        registerPlugin(NativeVoiceTtsPlugin.class);
        registerPlugin(NativeSecureKeyPlugin.class);
        registerPlugin(LoggerPlugin.class);
        registerPlugin(ServerSettingsPlugin.class);
        super.onCreate(savedInstanceState);
        if (entryLocked) {
            hideProtectedWebView();
            lockApp();
        }
        installOfflineErrorHandler();
        loadWatchdog.onLoadRequested();
    }

    @Override
    public void onDestroy() {
        loadWatchdog.dispose();
        super.onDestroy();
    }

    @Override
    public void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        handleSignInCallback(intent);
    }

    /**
     * Offline/error entry point: when the main frame fails (server
     * unreachable, HTTP error) or a native load hangs past the watchdog
     * timeout, a native overlay offers Retry and Change server. Without the
     * server there is no WebView page able to host a settings link, so the
     * entry lives in native UI.
     */
    private void installOfflineErrorHandler() {
        if (getBridge() == null || getBridge().getWebView() == null) {
            return;
        }
        getBridge().setWebViewClient(new BridgeWebViewClient(getBridge()) {
            @Override
            public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                if (request != null && request.getUrl() != null
                        && SignInRouter.interceptStart(request.isForMainFrame(),
                                resolveServerUrl(), request.getUrl().toString())) {
                    startSignIn(request.getUrl().toString());
                    return true;
                }
                return super.shouldOverrideUrlLoading(view, request);
            }

            @Override
            public void onPageStarted(WebView view, String url, Bitmap favicon) {
                super.onPageStarted(view, url, favicon);
                trackMainFrameUrl(url);
            }

            @Override
            public void onPageFinished(WebView view, String url) {
                super.onPageFinished(view, url);
                trackMainFrameUrl(url);
            }

            @Override
            public void doUpdateVisitedHistory(WebView view, String url, boolean isReload) {
                super.doUpdateVisitedHistory(view, url, isReload);
                trackMainFrameUrl(url);
                loadWatchdog.onPageCommitted();
            }

            @Override
            public void onPageCommitVisible(WebView view, String url) {
                super.onPageCommitVisible(view, url);
                loadWatchdog.onPageCommitted();
            }

            @Override
            public void onReceivedError(WebView view, WebResourceRequest request,
                    WebResourceError error) {
                super.onReceivedError(view, request, error);
                if (request != null && request.isForMainFrame()) {
                    loadWatchdog.onLoadFailed();
                }
            }

            @Override
            public void onReceivedHttpError(WebView view, WebResourceRequest request,
                    WebResourceResponse errorResponse) {
                super.onReceivedHttpError(view, request, errorResponse);
                if (request != null && request.isForMainFrame()) {
                    loadWatchdog.onLoadFailed();
                }
            }
        });
    }

    /**
     * Debug builds upload the crash plus recent FileLogger lines to the
     * webserver (POST /client_logs) before chaining to the previous
     * handler. Every step is exception-guarded so a reporter failure can
     * never break normal crash handling.
     */
    private void installCrashReporter() {
        ChainedCrashHandler.installOnce(Arrays.asList(
                (thread, throwable) -> FileLogger.log(TAG, "uncaught exception on thread "
                        + (thread != null ? thread.getName() : "unknown"), throwable),
                ClientLogReporter::reportCrash));
    }

    @Override
    protected void load() {
        // Vanadium/Chromium throttles Capacitor's WebMessage bridge in the
        // background. Keep the legacy bridge for the voice-mode event stream.
        CapConfig base = CapConfig.loadDefault(this);
        // Flavor authority + persisted user override: the WebView origin is
        // the flavor server_url resource unless a valid user-selected
        // override is persisted. capacitor.config.json carries no server.url
        // override, so the Bridge/Config URL is never consulted.
        String serverUrl = ServerUrlSettingStore.selected(this);
        config = new CapConfig.Builder(this)
                .setHTML5mode(base.isHTML5Mode())
                .setServerUrl(serverUrl)
                .setErrorPath(base.getErrorPath())
                .setHostname(base.getHostname())
                .setStartPath(base.getStartPath())
                .setAndroidScheme(base.getAndroidScheme())
                .setAllowNavigation(base.getAllowNavigation())
                .setOverriddenUserAgentString(base.getOverriddenUserAgentString())
                .setAppendedUserAgentString(base.getAppendedUserAgentString())
                .setBackgroundColor(base.getBackgroundColor())
                .setAllowMixedContent(base.isMixedContentAllowed())
                .setCaptureInput(base.isInputCaptured())
                .setUseLegacyBridge(true)
                .setResolveServiceWorkerRequests(base.isResolveServiceWorkerRequests())
                .setWebContentsDebuggingEnabled(base.isWebContentsDebuggingEnabled())
                .setZoomableWebView(base.isZoomableWebView())
                .setLoggingEnabled(base.isLoggingEnabled())
                .setInitialFocus(base.isInitialFocus())
                .setPluginsConfiguration(base.getObject("plugins"))
                .create();
        super.load();
    }

    @Override
    public void onStart() {
        super.onStart();
        WebView webView = getBridge().getWebView();
        if (webView != null) {
            webView.getSettings().setCacheMode(WebSettings.LOAD_DEFAULT);
            Log.i(TAG, "WebView HTTP cache enabled (LOAD_DEFAULT)");
        }
    }

    @Override
    public void onResume() {
        super.onResume();
        checkResumeLock();
        updateWindowSecurity(hasWindowFocus());
    }

    @Override
    public void onPause() {
        super.onPause();
        updateWindowSecurity(false);
        keepVoiceWebViewRunning();
        if (!isFinishing()) {
            appLock.onBackgrounded(SystemClock.elapsedRealtime());
        }
    }

    @Override
    public void onWindowFocusChanged(boolean hasFocus) {
        super.onWindowFocusChanged(hasFocus);
        updateWindowSecurity(hasFocus);
    }


    @Override
    public void onStop() {
        super.onStop();
        keepVoiceWebViewRunning();
    }

    private void checkResumeLock() {
        // Security gate: only a platform-confirmed foreground service
        // bypasses the lock. A merely requested (unconfirmed) session must
        // not skip biometric unlock.
        if (appLock.shouldLockOnResume(SystemClock.elapsedRealtime(), RESUME_LOCK_GRACE_MS,
                this::isUserLoggedIn, () -> VoiceModeForegroundSession.get().isConfirmed())) {
            lockApp();
        }
    }

    // Selected native origin for every consumer: flavor resource through the
    // resolver plus a persisted user override owned by ServerUrlSettingStore.
    private String resolveServerUrl() {
        try {
            return ServerUrlSettingStore.selected(this);
        } catch (Exception e) {
            Log.w(TAG, "server selection resolve failed, using flavor resource", e);
            return ServerUrlSettingStore.flavorDefault(this);
        }
    }

    /**
     * Identity-aware proxy sign-in: providers refuse embedded WebViews, so
     * the start request runs natively and the provider page opens in the
     * system browser. The verified App Link callback returns here.
     */
    private void startSignIn(String startUrl) {
        IapSignInFlow.begin(this, resolveServerUrl(), startUrl,
                providerUrl -> runOnUiThread(() -> openSignInBrowser(providerUrl)));
    }

    private void openSignInBrowser(String providerUrl) {
        if (isFinishing() || isDestroyed()) {
            return;
        }
        if (providerUrl == null) {
            signInStartFailed();
            return;
        }
        Intent browser = new Intent(Intent.ACTION_VIEW, Uri.parse(providerUrl));
        browser.addCategory(Intent.CATEGORY_BROWSABLE);
        try {
            startActivity(browser);
            FileLogger.log(TAG, "sign-in opened in system browser");
        } catch (ActivityNotFoundException e) {
            FileLogger.log(TAG, "sign-in has no browser to open");
            IapSignInFlow.clearPending(this);
            signInStartFailed();
        }
    }

    private void signInStartFailed() {
        Toast.makeText(this, "Sign-in could not be started", Toast.LENGTH_SHORT).show();
    }

    private void handleSignInCallback(Intent intent) {
        if (intent == null || !Intent.ACTION_VIEW.equals(intent.getAction())
                || intent.getData() == null) {
            return;
        }
        String serverUrl = resolveServerUrl();
        String callbackUrl = intent.getData().toString();
        switch (SignInRouter.routeCallback(serverUrl, callbackUrl,
                () -> IapSignInFlow.consumePending(this))) {
            case NO_PENDING:
                FileLogger.log(TAG, "sign-in callback ignored: no fresh pending sign-in");
                return;
            case COMPLETE:
                IapSignInFlow.complete(serverUrl, callbackUrl,
                        next -> runOnUiThread(() -> finishSignIn(next)));
                return;
            default:
                return;
        }
    }

    private void finishSignIn(String next) {
        if (isFinishing() || isDestroyed() || getBridge() == null
                || getBridge().getWebView() == null) {
            return;
        }
        loadWatchdog.onLoadRequested();
        getBridge().getWebView().loadUrl(next != null ? next : resolveServerUrl());
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode != SETTINGS_REQUEST || resultCode != Activity.RESULT_OK) {
            return;
        }
        // Selection changed inside ServerSettingsActivity (validated, cookie
        // purge + persisted there). The CapConfig origin only applies to a
        // newly created Bridge, so recreate the activity: the old Bridge and
        // its injected JS/cookie origin are fully replaced.
        try {
            NativeSecureKeyPlugin.onServerSelectionChanged();
        } catch (Throwable ignored) {}
        onProxyPage = false;
        updateChangeServerButton();
        recreate();
    }

    /** Change-server entry point (web bridge + offline overlay). */
    public void openServerSettings() {
        try {
            startActivityForResult(
                    new Intent(this, ServerSettingsActivity.class), SETTINGS_REQUEST);
        } catch (Exception e) {
            Log.w(TAG, "failed to open server settings", e);
        }
    }

    private FrameLayout ensureOfflineOverlay() {
        if (offlineOverlay != null) {
            return offlineOverlay;
        }
        FrameLayout root = findViewById(android.R.id.content);
        if (root == null) {
            return null;
        }
        float offlineDensity = getResources().getDisplayMetrics().density;
        int offlinePadOuter = (int) (16 * offlineDensity);
        int offlinePadCard = (int) (20 * offlineDensity);
        offlineOverlay = new FrameLayout(this);
        offlineOverlay.setLayoutParams(new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
        ));
        offlineOverlay.setBackgroundColor(ServerUiStyle.BG_DARK);
        offlineOverlay.setClickable(true);
        offlineOverlay.setFocusable(true);

        android.widget.ScrollView scroll = new android.widget.ScrollView(this);
        scroll.setFillViewport(true);
        scroll.setBackgroundColor(ServerUiStyle.BG_DARK);
        scroll.setPadding(offlinePadOuter, offlinePadOuter, offlinePadOuter, offlinePadOuter);
        FrameLayout.LayoutParams scrollParams = new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
        );
        scrollParams.gravity = Gravity.CENTER;
        scroll.setLayoutParams(scrollParams);

        LinearLayout outer = new LinearLayout(this);
        outer.setOrientation(LinearLayout.VERTICAL);
        outer.setGravity(Gravity.CENTER);
        outer.setBackgroundColor(ServerUiStyle.BG_DARK);

        int maxCard = (int) (420 * offlineDensity);
        int avail = getResources().getDisplayMetrics().widthPixels - (int) (32 * offlineDensity);
        int cardWidth = Math.min(avail, maxCard);
        if (cardWidth < (int) (280 * offlineDensity)) {
            cardWidth = ViewGroup.LayoutParams.MATCH_PARENT;
        }

        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setBackground(ServerUiStyle.cardBackground(offlineDensity));
        layout.setPadding(offlinePadCard, offlinePadCard, offlinePadCard, offlinePadCard);
        LinearLayout.LayoutParams layoutParams = new LinearLayout.LayoutParams(
                cardWidth,
                ViewGroup.LayoutParams.WRAP_CONTENT
        );
        layoutParams.gravity = Gravity.CENTER_HORIZONTAL;
        layout.setLayoutParams(layoutParams);

        TextView title = new TextView(this);
        title.setText("Server unreachable");
        title.setTextColor(ServerUiStyle.TEXT_LIGHT);
        title.setTextSize(20f);
        title.setGravity(Gravity.CENTER);
        title.setPadding(0, 0, 0, 16);
        layout.addView(title);

        TextView selected = new TextView(this);
        selected.setText(resolveServerUrl());
        selected.setTextColor(ServerUiStyle.MUTED);
        selected.setTextSize(13f);
        selected.setGravity(Gravity.CENTER);
        selected.setPadding(0, 0, 0, 16);
        layout.addView(selected);

        Button retryBtn = new Button(this);
        retryBtn.setText("Retry");
        ServerUiStyle.stylePrimaryButton(retryBtn, offlineDensity);
        LinearLayout.LayoutParams retryParams = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        retryParams.setMargins(0, (int) (12 * offlineDensity), 0, 0);
        retryBtn.setLayoutParams(retryParams);
        retryBtn.setOnClickListener(v -> {
            if (getBridge() != null && getBridge().getWebView() != null) {
                loadWatchdog.onLoadRequested();
                getBridge().getWebView().loadUrl(resolveServerUrl());
            }
        });
        layout.addView(retryBtn);

        Button settingsBtn = new Button(this);
        settingsBtn.setText("Change server");
        ServerUiStyle.styleOutlineButton(settingsBtn, offlineDensity);
        LinearLayout.LayoutParams settingsParams = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        settingsParams.setMargins(0, (int) (12 * offlineDensity), 0, 0);
        settingsBtn.setLayoutParams(settingsParams);
        settingsBtn.setOnClickListener(v -> openServerSettings());
        layout.addView(settingsBtn);

        outer.addView(layout);
        scroll.addView(outer);
        offlineOverlay.addView(scroll);
        root.addView(offlineOverlay);
        return offlineOverlay;
    }

    /** Main-thread timer behind {@link #loadWatchdog}. */
    private static final class LoadTimer implements ServerLoadWatchdog.Timer {
        private final Handler handler = new Handler(Looper.getMainLooper());

        @Override
        public void schedule(Runnable action, long delayMs) {
            handler.postDelayed(action, delayMs);
        }

        @Override
        public void cancel() {
            handler.removeCallbacksAndMessages(null);
        }
    }

    /** Offline overlay visibility. */
    private final class OfflineScreen implements ServerLoadWatchdog.Screen {
        @Override
        public void showOffline() {
            FrameLayout overlay = ensureOfflineOverlay();
            if (overlay != null) {
                overlay.setVisibility(View.VISIBLE);
            }
            updateChangeServerButton();
        }

        @Override
        public void hideOffline() {
            if (offlineOverlay != null) {
                offlineOverlay.setVisibility(View.GONE);
            }
            updateChangeServerButton();
        }
    }

    /**
     * The proxy's own sign-in pages sit outside the app's pages, so they
     * carry no settings link; a native button offers Change server there
     * and while the server has not answered yet.
     */
    private void trackMainFrameUrl(String url) {
        onProxyPage = IapSignIn.isProxyPageUrl(resolveServerUrl(), url);
        updateChangeServerButton();
    }

    private void updateChangeServerButton() {
        boolean offlineShown = offlineOverlay != null
                && offlineOverlay.getVisibility() == View.VISIBLE;
        if (!SignInRouter.showChangeServerButton(onProxyPage, loadWatchdog.isConnecting(),
                appLock.isLocked(), offlineShown)) {
            if (changeServerButton != null) {
                changeServerButton.setVisibility(View.GONE);
            }
            return;
        }
        Button button = ensureChangeServerButton();
        if (button != null) {
            button.setVisibility(View.VISIBLE);
            button.bringToFront();
        }
    }

    private Button ensureChangeServerButton() {
        if (changeServerButton != null) {
            return changeServerButton;
        }
        FrameLayout root = findViewById(android.R.id.content);
        if (root == null) {
            return null;
        }
        float density = getResources().getDisplayMetrics().density;
        int margin = (int) (16 * density);
        Button button = new Button(this);
        button.setText("Change server");
        ServerUiStyle.styleOutlineButton(button, density);
        button.setBackground(new LayerDrawable(new Drawable[] {
                ServerUiStyle.fieldBackground(density),
                ServerUiStyle.outlineButtonBackground(density)}));
        FrameLayout.LayoutParams params = new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
                Gravity.BOTTOM | Gravity.CENTER_HORIZONTAL);
        params.setMargins(margin, margin, margin, margin);
        button.setLayoutParams(params);
        button.setOnClickListener(v -> openServerSettings());
        ViewCompat.setOnApplyWindowInsetsListener(button, (v, insets) -> {
            Insets bars = insets.getInsets(
                    WindowInsetsCompat.Type.systemBars() | WindowInsetsCompat.Type.displayCutout());
            FrameLayout.LayoutParams lp = (FrameLayout.LayoutParams) v.getLayoutParams();
            lp.setMargins(margin + bars.left, margin, margin + bars.right, margin + bars.bottom);
            v.setLayoutParams(lp);
            return insets;
        });
        root.addView(button);
        ViewCompat.requestApplyInsets(button);
        changeServerButton = button;
        return button;
    }

    private boolean isUserLoggedIn() {
        try {
            String serverUrl = resolveServerUrl();
            return AppLock.isLoggedInCookieHeader(
                    CookieManager.getInstance().getCookie(serverUrl));
        } catch (Exception e) {
            Log.w(TAG, "isUserLoggedIn check failed", e);
        }
        return false;
    }

    private boolean hasCachedCredentialCookies() {
        try {
            String cookieHeader = CookieManager.getInstance().getCookie(resolveServerUrl());
            return CredentialCookies.hasCredentialCookie(cookieHeader)
                    || NativeSecureKeyPlugin.hasSealedCredentials(this);
        } catch (Exception e) {
            // An unreadable cookie jar is not evidence that this is a guest;
            // fail closed so an authenticated page cannot bypass the gate.
            Log.w(TAG, "cached credential check failed; requiring native unlock", e);
            return true;
        }
    }

    private void lockApp() {
        if (!appLock.lock()) {
            return;
        }
        runOnUiThread(() -> {
            hideProtectedWebView();
            updateWindowSecurity(hasWindowFocus());
            updateChangeServerButton();
            ensureLockOverlay();
            if (lockOverlay != null) {
                lockOverlay.setVisibility(View.VISIBLE);
            }
            appLock.requestUnlock();
        });
    }


    private void ensureLockOverlay() {
        if (lockOverlay != null) {
            return;
        }
        FrameLayout root = findViewById(android.R.id.content);
        if (root == null) {
            return;
        }
        lockOverlay = new FrameLayout(this);
        lockOverlay.setLayoutParams(new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
        ));
        lockOverlay.setBackgroundColor(0xFF121212);
        lockOverlay.setClickable(true);
        lockOverlay.setFocusable(true);

        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setGravity(Gravity.CENTER);
        FrameLayout.LayoutParams layoutParams = new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
        );
        layoutParams.gravity = Gravity.CENTER;
        layout.setLayoutParams(layoutParams);

        TextView title = new TextView(this);
        title.setText("Chatbot");
        title.setTextColor(0xFFFFFFFF);
        title.setTextSize(24f);
        title.setGravity(Gravity.CENTER);
        title.setPadding(0, 0, 0, 16);
        layout.addView(title);

        TextView subtitle = new TextView(this);
        subtitle.setText("Session locked for privacy");
        subtitle.setTextColor(0xFFAAAAAA);
        subtitle.setTextSize(14f);
        subtitle.setGravity(Gravity.CENTER);
        subtitle.setPadding(0, 0, 0, 32);
        layout.addView(subtitle);

        Button unlockBtn = new Button(this);
        unlockBtn.setText("Unlock");
        unlockBtn.setOnClickListener(v -> appLock.requestUnlock());
        layout.addView(unlockBtn);

        Button switchBtn = new Button(this);
        switchBtn.setText("Switch Account");
        switchBtn.setOnClickListener(v -> appLock.requestSwitchAccount());
        layout.addView(switchBtn);

        lockOverlay.addView(layout);
        root.addView(lockOverlay);
    }

    /** Persisted lock markers in the Activity preferences. */
    private final class LockPrefs implements AppLock.Store {
        @Override
        public void saveLocked() {
            getPreferences(MODE_PRIVATE).edit().putBoolean(PREF_NATIVE_UNLOCK_REQUIRED, true).apply();
        }

        @Override
        public void saveUnlocked() {
            getPreferences(MODE_PRIVATE).edit()
                    .remove(PREF_NATIVE_BACKGROUND_ELAPSED)
                    .putBoolean(PREF_NATIVE_UNLOCK_REQUIRED, false)
                    .apply();
        }

        @Override
        public void saveBackgroundedAt(long elapsedRealtime) {
            getPreferences(MODE_PRIVATE).edit()
                    .putLong(PREF_NATIVE_BACKGROUND_ELAPSED, elapsedRealtime).apply();
        }

        @Override
        public void clearBackgroundedAt() {
            getPreferences(MODE_PRIVATE).edit().remove(PREF_NATIVE_BACKGROUND_ELAPSED).apply();
        }
    }

    /** Biometric or device-credential prompt for the lock overlay. */
    private final class LockAuthenticator implements AppLock.Authenticator {
        @Override
        public boolean available() {
            int sdk = Build.VERSION.SDK_INT;
            int authenticators = NativeUnlockGate.unlockAuthenticators(sdk,
                    BiometricManager.Authenticators.BIOMETRIC_STRONG,
                    BiometricManager.Authenticators.BIOMETRIC_WEAK,
                    BiometricManager.Authenticators.DEVICE_CREDENTIAL);
            if (!NativeUnlockGate.canUnlock(sdk, BiometricManager.from(MainActivity.this)
                    .canAuthenticate(authenticators), BiometricManager.BIOMETRIC_SUCCESS, () -> {
                        KeyguardManager keyguard = getSystemService(KeyguardManager.class);
                        return keyguard != null && keyguard.isDeviceSecure();
                    })) {
                Log.w(TAG, "resume unlock unavailable; session remains locked (tap Unlock to retry)");
                return false;
            }
            return true;
        }

        @Override
        public void authenticate(AppLock.Outcome outcome) {
            Executor executor = ContextCompat.getMainExecutor(MainActivity.this);
            BiometricPrompt prompt = new BiometricPrompt(
                    MainActivity.this,
                    executor,
                    new BiometricPrompt.AuthenticationCallback() {
                        @Override
                        public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult result) {
                            outcome.onSucceeded();
                        }

                        @Override
                        public void onAuthenticationError(int errorCode, CharSequence errString) {
                            Log.w(TAG, "resume unlock error: " + errString);
                            outcome.onError();
                        }

                        @Override
                        public void onAuthenticationFailed() {
                            outcome.onFailed();
                        }
                    }
            );

            BiometricPrompt.PromptInfo.Builder builder = new BiometricPrompt.PromptInfo.Builder()
                    .setTitle("Unlock Chatbot")
                    .setSubtitle("Confirm with fingerprint or device PIN");
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                builder.setAllowedAuthenticators(
                        BiometricManager.Authenticators.BIOMETRIC_STRONG
                                | BiometricManager.Authenticators.DEVICE_CREDENTIAL
                );
            } else {
                builder.setDeviceCredentialAllowed(true);
            }
            prompt.authenticate(builder.build());
        }
    }

    /** View effects of an authenticated unlock. */
    private final class LockUi implements AppLock.Ui {
        @Override
        public void showUnlocked() {
            if (lockOverlay != null) {
                lockOverlay.setVisibility(View.GONE);
            }
            if (getBridge() != null && getBridge().getWebView() != null) {
                getBridge().getWebView().setVisibility(View.VISIBLE);
            }
            updateChangeServerButton();
            updateWindowSecurity(hasWindowFocus());
        }

        @Override
        public void openLogin() {
            if (getBridge() != null && getBridge().getWebView() != null) {
                loadWatchdog.onLoadRequested();
                getBridge().getWebView().loadUrl(resolveServerUrl() + "/login");
            }
        }
    }

    private void updateWindowSecurity(boolean hasFocus) {
        runOnUiThread(() -> {
            if (appLock.requiresSecureWindow(hasFocus)) {
                getWindow().setFlags(
                    WindowManager.LayoutParams.FLAG_SECURE,
                    WindowManager.LayoutParams.FLAG_SECURE
                );
            } else {
                getWindow().clearFlags(WindowManager.LayoutParams.FLAG_SECURE);
            }
        });
    }

    private void hideProtectedWebView() {
        if (getBridge() != null && getBridge().getWebView() != null) {
            getBridge().getWebView().setVisibility(View.INVISIBLE);
        }
        getWindow().setFlags(
                WindowManager.LayoutParams.FLAG_SECURE,
                WindowManager.LayoutParams.FLAG_SECURE);
    }


    // Liveness only (not a security bypass): keep the JS loop running while a
    // voice-mode foreground request is outstanding. The resume biometric lock
    // above instead requires isConfirmed().
    public void keepVoiceWebViewRunning() {
        if (!VoiceModeForegroundSession.get().isActive()) {
            return;
        }
        runOnUiThread(() -> {
            if (!VoiceModeForegroundSession.get().isActive()
                    || isFinishing()
                    || (Build.VERSION.SDK_INT >= Build.VERSION_CODES.JELLY_BEAN_MR1 && isDestroyed())
                    || getBridge() == null) {
                return;
            }
            WebView webView = getBridge().getWebView();
            if (webView == null) {
                return;
            }
            webView.onResume();
            webView.resumeTimers();
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                webView.setRendererPriorityPolicy(WebView.RENDERER_PRIORITY_IMPORTANT, false);
            }
            // Chromium may mark a hidden WebView as background-optimized even
            // while the app owns a foreground service. Reassert visibility for
            // the active voice session so native mic events reach JavaScript.
            webView.dispatchWindowVisibilityChanged(View.VISIBLE);
            webView.evaluateJavascript("void 0", null);
        });
    }
}
