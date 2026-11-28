package com.chatbot.app;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.util.LinkedHashMap;
import java.util.Map;
import org.junit.Test;

public class NativeSecureKeyUnlockTest {
    private static final String SECURE_KEY_PLUGIN_PATH =
            "android/app/src/main/java/com/chatbot/app/NativeSecureKey/NativeSecureKeyPlugin.java";
    private static final String MAIN_ACTIVITY_PATH =
            "android/app/src/main/java/com/chatbot/app/MainActivity.java";

    private static String unlockSection(String plugin) {
        return SourceFiles.between(plugin,
                "public void unlockCachedLogin(PluginCall call)", "@PluginMethod");
    }

    @Test
    public void nativeCachedKeyIsNotExposedToPageJs() {
        String plugin = SourceFiles.read(SECURE_KEY_PLUGIN_PATH);
        assertFalse("NativeSecureKey must not export getKey through the Capacitor bridge",
                plugin.contains("public void getKey(PluginCall"));
        assertTrue("cached or unwrapped keys must not be returned to page JS",
                !plugin.contains("result.put(\"key\", cached)")
                        && !plugin.contains("result.put(\"key\", key)"));
        String unlock = unlockSection(plugin);
        String injection = SourceFiles.between(plugin,
                "private void setCookieValues(", "private void expireCookies(");
        assertTrue("cached login must acknowledge injection of the selected account's cookies",
                unlock.contains("CredentialCookies.injectCookieValue(name, rememberVal)")
                        && unlock.contains("CredentialCookies.injectCookieValue(name, encKeyVal)")
                        && unlock.contains("setCookieValues(cm, serverUrl, cookieValues")
                        && injection.contains("cm.setCookie(origin, cookie, one)")
                        && injection.contains("cm.flush()"));
        assertFalse("cached login must not return the unwrapped key to page JS",
                unlock.contains("result.put(\"key\""));
    }

    @Test
    public void nativeCachedLoginFailsClosedWithoutAuthenticationGate() {
        String plugin = SourceFiles.read(SECURE_KEY_PLUGIN_PATH);
        String main = SourceFiles.read(MAIN_ACTIVITY_PATH);
        String unlock = unlockSection(plugin);
        assertTrue("cached login must reject rather than decrypt without a prompt",
                unlock.contains("if (!canPromptForBiometric()) {")
                        && unlock.contains("call.reject(\"biometric or device credential unlock unavailable\")"));
        assertFalse("wrapping key creation must not fall back to a non-auth-bound key",
                plugin.contains("generateWrapKey(false)"));
        assertTrue("platform availability result must pass through the executed pure decision",
                plugin.contains("NativeUnlockGate.canPrompt(")
                        && plugin.contains("biometricManager.canAuthenticate(authenticators), BiometricManager.BIOMETRIC_SUCCESS"));
        assertTrue("cold native entry must hide WebView content when jar or sealed credentials exist",
                main.contains("NativeUnlockGate.shouldLockEntry(")
                        && main.contains("setVisibility(View.INVISIBLE)")
                        && main.contains("VoiceModeForegroundSession.get().isConfirmed()"));
        String onCreate = SourceFiles.between(main,
                "protected void onCreate(Bundle savedInstanceState)", "private void installOfflineErrorHandler()");
        int hide = onCreate.indexOf("hideProtectedWebView()");
        assertTrue("cold gate must hide before first Activity draw", hide >= 0);
        int prompt = onCreate.indexOf("lockApp()");
        assertTrue("cold gate must prompt after hiding", prompt >= 0);
        assertTrue("authenticated WebView must be hidden before showing the unlock prompt", hide < prompt);
        assertTrue("lock state and resume age must survive same-process Activity recreation even without a saved Bundle",
                onCreate.contains("PREF_NATIVE_UNLOCK_REQUIRED")
                        && onCreate.contains("getBoolean(PREF_NATIVE_UNLOCK_REQUIRED, false)")
                        && onCreate.contains("getLong(PREF_NATIVE_BACKGROUND_ELAPSED, 0)"));
        assertFalse("resume timestamp restoration must not depend on a non-null Android saved Bundle",
                onCreate.contains("if (savedInstanceState != null)"));
        int restore = onCreate.indexOf("getLong(PREF_NATIVE_BACKGROUND_ELAPSED, 0)");
        int superCreate = onCreate.indexOf("super.onCreate(savedInstanceState)");
        assertTrue("persisted resume age must be evaluated before Capacitor creates the first page",
                restore >= 0 && superCreate >= 0 && restore < superCreate);
        String load = SourceFiles.between(main,
                "protected void load() {", "@Override\n    public void onStart()");
        int invisible = load.indexOf("webView.setVisibility(View.INVISIBLE)");
        int superLoad = load.indexOf("super.load();");
        assertTrue("cold entry must hide the WebView before BridgeActivity starts its navigation",
                invisible >= 0 && superLoad >= 0 && invisible < superLoad);
        assertTrue("cold gate must recognize origin-scoped sealed credentials after cookie purge",
                plugin.contains("public static boolean hasSealedCredentials(Context context)")
                        && main.contains("NativeSecureKeyPlugin.hasSealedCredentials(this)"));
        String seal = SourceFiles.between(plugin,
                "public void sealCachedCredentials(PluginCall call)", "@PluginMethod");
        assertTrue("sealing active credentials must preserve the live request cookies",
                seal.contains("result.put(\"cookiesPurged\", false)")
                        && !seal.contains("purgeCachedCookies") && !seal.contains("setCookie("));
        assertTrue("login-page credential purge must acknowledge CookieManager failures",
                plugin.contains("failed to purge cached credentials")
                        && plugin.contains("accepted == null || !accepted"));
        assertTrue("cached unlock must inject account-scoped values without clobbering generic cookies",
                plugin.contains("injectCookieValue(name, rememberVal)")
                        && plugin.contains("injectCookieValue(name, encKeyVal)")
                        && !plugin.contains("injectCookieValue(\"remember\"")
                        && !plugin.contains("injectCookieValue(\"enc_key\""));
    }

    @Test
    public void nativeUnlockControlFlowRunsOnShippedJava() {
        Map<String, String> sources = new LinkedHashMap<>(UNLOCK_STUBS);
        sources.put("FakeAndroidKeyStore.java", FAKE_ANDROID_KEY_STORE);
        sources.put("NativeUnlockGateTest.java", UNLOCK_HARNESS);
        ForkedJavaHarness.run("NativeUnlockGateTest", java.util.List.of(), sources,
                "android/app/src/main/java/com/chatbot/app/util/ServerUrlResolver.java",
                "android/app/src/main/java/com/chatbot/app/util/ServerUrlSetting.java",
                "android/app/src/main/java/com/chatbot/app/util/ServerUrlSettingStore.java",
                "android/app/src/main/java/com/chatbot/app/util/NativeUnlockGate.java",
                SECURE_KEY_PLUGIN_PATH,
                "android/app/src/main/java/com/chatbot/app/NativeSecureKey/CredentialCookies.java",
                "android/app/src/main/java/com/chatbot/app/NativeSecureKey/SealedCredentialPayload.java");
    }

    private static final Map<String, String> UNLOCK_STUBS = Map.ofEntries(
            Map.entry("Context.java", """
                    package android.content;
                    public abstract class Context {
                     public static final int MODE_PRIVATE=0;
                     public Context getApplicationContext(){return this;}
                     public abstract String getString(int id);
                     public abstract SharedPreferences getSharedPreferences(String name,int mode);
                    }
                    """),
            Map.entry("SharedPreferences.java", """
                    package android.content;
                    import java.util.Map;
                    public interface SharedPreferences {
                     String getString(String key,String fallback); Map<String,?> getAll(); Editor edit();
                     interface Editor { Editor putString(String key,String value); Editor remove(String key); Editor clear(); void apply(); boolean commit(); }
                    }
                    """),
            Map.entry("Handler.java", """
                    package android.os;
                    public class Handler { public Handler(Looper l){} public void post(Runnable r){r.run();} public void postDelayed(Runnable r,long d){} }
                    """),
            Map.entry("Looper.java", """
                    package android.os; public class Looper { public static Looper getMainLooper(){return null;} }
                    """),
            Map.entry("Build.java", """
                    package android.os; public class Build { public static class VERSION {public static int SDK_INT=30;} public static class VERSION_CODES {public static final int Q=29,R=30;} }
                    """),
            Map.entry("Base64.java", """
                    package android.util;
                    public class Base64 {public static final int DEFAULT=0,NO_WRAP=2; public static String encodeToString(byte[] b,int flags){return java.util.Base64.getEncoder().encodeToString(b);} public static byte[] decode(String s,int flags){return java.util.Base64.getDecoder().decode(s);} }
                    """),
            Map.entry("Log.java", """
                    package android.util; public class Log {public static int i(String t,String m){return 0;} public static int w(String t,String m){return 0;} public static int w(String t,String m,Throwable e){return 0;} public static int e(String t,String m,Throwable e){return 0;} }
                    """),
            Map.entry("ValueCallback.java", """
                    package android.webkit; public interface ValueCallback<T>{void onReceiveValue(T value);}
                    """),
            Map.entry("CookieManager.java", """
                    package android.webkit;
                    import java.util.*;
                    public class CookieManager {
                     private static final CookieManager INSTANCE=new CookieManager();
                     public final Map<String,String> jar=new LinkedHashMap<>(); public final List<String> injected=new ArrayList<>(); public int flushes; public boolean acknowledge=true;
                     public static CookieManager getInstance(){return INSTANCE;}
                     public String getCookie(String url){return String.join("; ",jar.entrySet().stream().map(e->e.getKey()+"="+e.getValue()).toList());}
                     public void setCookie(String url,String cookie){setCookie(url,cookie,null);}
                     public void setCookie(String url,String cookie,ValueCallback<Boolean> cb){injected.add(url+" "+cookie);if(acknowledge){String[] pair=cookie.split(";",2)[0].split("=",2); if(cookie.contains("Max-Age=0"))jar.remove(pair[0]);else jar.put(pair[0],pair[1]);}if(cb!=null)cb.onReceiveValue(acknowledge);}
                     public void removeExpiredCookie(){} public void flush(){flushes++;}
                    }
                    """),
            Map.entry("R.java", """
                    package com.chatbot.app; public class R {public static class string {public static final int server_url=1;} }
                    """),
            Map.entry("FragmentActivity.java", """
                    package androidx.fragment.app; public class FragmentActivity {public void runOnUiThread(Runnable r){r.run();}}
                    """),
            Map.entry("BiometricManager.java", """
                    package androidx.biometric;
                    import android.content.Context;
                    public class BiometricManager {public static final int BIOMETRIC_SUCCESS=0; public static int status=0; public static int checks;
                     public static class Authenticators {public static final int BIOMETRIC_STRONG=1,BIOMETRIC_WEAK=2,DEVICE_CREDENTIAL=4;}
                     public static BiometricManager from(Context c){return new BiometricManager();} public int canAuthenticate(int a){checks++;return status;}
                    }
                    """),
            Map.entry("BiometricPrompt.java", """
                    package androidx.biometric;
                    import androidx.fragment.app.FragmentActivity; import java.util.concurrent.Executor;
                    public class BiometricPrompt {public static int mode=0, prompts=0;
                     public static class AuthenticationResult {} public static class AuthenticationCallback {
                      public void onAuthenticationSucceeded(AuthenticationResult r){} public void onAuthenticationError(int code,CharSequence message){} public void onAuthenticationFailed(){}
                     }
                     public static class PromptInfo { public static class Builder {public Builder setTitle(String s){return this;} public Builder setSubtitle(String s){return this;} public Builder setAllowedAuthenticators(int i){return this;} public Builder setDeviceCredentialAllowed(boolean b){return this;} public PromptInfo build(){return new PromptInfo();}} }
                     private final AuthenticationCallback callback;
                     public BiometricPrompt(FragmentActivity a,Executor e,AuthenticationCallback callback){this.callback=callback;}
                     public void authenticate(PromptInfo p){prompts++;if(mode==0)callback.onAuthenticationSucceeded(new AuthenticationResult());else {if(mode==2)callback.onAuthenticationFailed();callback.onAuthenticationError(5,"cancelled");}}
                    }
                    """),
            Map.entry("ContextCompat.java", """
                    package androidx.core.content; import android.content.Context; import java.util.concurrent.Executor; public class ContextCompat {public static Executor getMainExecutor(Context c){return Runnable::run;}}
                    """),
            Map.entry("Plugin.java", """
                    package com.getcapacitor; import android.content.Context; import androidx.fragment.app.FragmentActivity; public class Plugin { public Context context; public FragmentActivity activity; public Context getContext(){return context;} public FragmentActivity getActivity(){return activity;} }
                    """),
            Map.entry("PluginCall.java", """
                    package com.getcapacitor; import java.util.*;
                    public class PluginCall {public final Map<String,String> args=new HashMap<>();public JSObject result;public String error;public int resolutions,rejections;public boolean keepAlive;
                     public String getString(String key){return args.get(key);}public void setKeepAlive(boolean v){keepAlive=v;}
                     public void resolve(JSObject o){resolutions++;result=o;} public void reject(String s){rejections++;error=s;}public void reject(String s,Throwable t){reject(s);}
                    }
                    """),
            Map.entry("JSObject.java", """
                    package com.getcapacitor; public class JSObject extends java.util.LinkedHashMap<String,Object>{}
                    """),
            Map.entry("PluginMethod.java", """
                    package com.getcapacitor; public @interface PluginMethod {}
                    """),
            Map.entry("CapacitorPlugin.java", """
                    package com.getcapacitor.annotation; public @interface CapacitorPlugin {String name();}
                    """),
            Map.entry("KeyProperties.java", """
                    package android.security.keystore; public class KeyProperties {public static final String KEY_ALGORITHM_AES="AES",BLOCK_MODE_GCM="GCM",ENCRYPTION_PADDING_NONE="NoPadding";public static final int PURPOSE_ENCRYPT=1,PURPOSE_DECRYPT=2;}
                    """),
            Map.entry("KeyGenParameterSpec.java", """
                    package android.security.keystore; public class KeyGenParameterSpec implements java.security.spec.AlgorithmParameterSpec {public final String alias;public boolean auth;private KeyGenParameterSpec(String a,boolean b){alias=a;auth=b;}
                     public static class Builder {private final String alias;private boolean auth;public Builder(String a,int p){alias=a;}public Builder setBlockModes(String... s){return this;}public Builder setEncryptionPaddings(String... s){return this;}public Builder setUserAuthenticationRequired(boolean b){auth=b;return this;}public Builder setUserAuthenticationValidityDurationSeconds(int s){return this;}public KeyGenParameterSpec build(){return new KeyGenParameterSpec(alias,auth);}}
                    }
                    """),
            Map.entry("JSONObject.java", """
                    package org.json;
                    import java.util.*;
                    // JVM-only flat string-map stand-in: org.json itself is not exercised by this harness.
                    public class JSONObject {private final Map<String,String> values=new LinkedHashMap<>();public JSONObject(){}
                     public JSONObject(String json){int i=0;String s=json.trim();if(!s.startsWith("{")||!s.endsWith("}"))throw new IllegalArgumentException("JSON object");i=1;while(i<s.length()-1){while(i<s.length()-1&&(Character.isWhitespace(s.charAt(i))||s.charAt(i)==','))i++;if(i>=s.length()-1)break;StringBuilder k=new StringBuilder(),v=new StringBuilder();i=string(s,i,k);while(Character.isWhitespace(s.charAt(i)))i++;if(s.charAt(i++)!=':')throw new IllegalArgumentException();while(Character.isWhitespace(s.charAt(i)))i++;i=string(s,i,v);values.put(k.toString(),v.toString());}}
                     private static int string(String s,int i,StringBuilder out){if(s.charAt(i++)!='\\"')throw new IllegalArgumentException();while(i<s.length()){char c=s.charAt(i++);if(c=='\\"')return i;if(c=='\\\\'){c=s.charAt(i++);if(c=='u'){c=(char)Integer.parseInt(s.substring(i,i+4),16);i+=4;}else if(c=='n')c='\\n';else if(c=='r')c='\\r';else if(c=='t')c='\\t';}out.append(c);}throw new IllegalArgumentException();}
                     public JSONObject put(String k,Object v){values.put(k,v==null?"":v.toString());return this;}public String optString(String k,String fallback){return values.getOrDefault(k,fallback);}
                     private static String quote(String s){StringBuilder b=new StringBuilder("\\"");for(char c:s.toCharArray()){if(c=='\\"'||c=='\\\\')b.append('\\\\');if(c=='\\n'){b.append("\\\\n");continue;}b.append(c);}return b.append('\\"').toString();}
                     public String toString(){StringJoiner j=new StringJoiner(",","{","}");values.forEach((k,v)->j.add(quote(k)+":"+quote(v)));return j.toString();}
                    }
                    """));

    private static final String FAKE_ANDROID_KEY_STORE = """
            import android.security.keystore.KeyGenParameterSpec;
            import java.io.InputStream;
            import java.io.OutputStream;
            import java.security.*;
            import java.security.cert.Certificate;
            import java.util.*;
            import javax.crypto.*;

            // JVM replacement for AndroidKeyStore: uses real JCE AES/GCM but cannot model
            // hardware binding or authentication validity. The prompt is separately faked.
            public final class FakeAndroidKeyStore extends Provider {
                static final Map<String,Key> keys = new HashMap<>();
                public FakeAndroidKeyStore() {
                    super("AndroidKeyStore", "1", "JVM test keystore");
                    put("KeyStore.AndroidKeyStore", Store.class.getName());
                    put("KeyGenerator.AES", Generator.class.getName());
                }
                public static final class Generator extends KeyGeneratorSpi {
                    private String alias;
                    @Override protected void engineInit(java.security.spec.AlgorithmParameterSpec spec, SecureRandom random) {
                        KeyGenParameterSpec params=(KeyGenParameterSpec)spec;
                        if (!params.auth) throw new AssertionError("wrapping key must require authentication");
                        alias=params.alias;
                    }
                    @Override protected void engineInit(int size,SecureRandom random){throw new AssertionError();}
                    @Override protected void engineInit(SecureRandom random){throw new AssertionError();}
                    @Override protected SecretKey engineGenerateKey() {
                        try { KeyGenerator generator=KeyGenerator.getInstance("AES"); generator.init(256); SecretKey key=generator.generateKey();keys.put(alias,key);return key; }
                        catch(Exception e){throw new RuntimeException(e);}
                    }
                }
                public static final class Store extends KeyStoreSpi {
                    @Override public Key engineGetKey(String alias,char[] password){return keys.get(alias);}
                    @Override public Certificate[] engineGetCertificateChain(String a){return null;}
                    @Override public Certificate engineGetCertificate(String a){return null;}
                    @Override public Date engineGetCreationDate(String a){return null;}
                    @Override public void engineSetKeyEntry(String a,Key k,char[] p,Certificate[] c){keys.put(a,k);}
                    @Override public void engineSetKeyEntry(String a,byte[] k,Certificate[] c){throw new UnsupportedOperationException();}
                    @Override public void engineSetCertificateEntry(String a,Certificate c){throw new UnsupportedOperationException();}
                    @Override public void engineDeleteEntry(String a){keys.remove(a);}
                    @Override public Enumeration<String> engineAliases(){return Collections.enumeration(keys.keySet());}
                    @Override public boolean engineContainsAlias(String a){return keys.containsKey(a);}
                    @Override public int engineSize(){return keys.size();}
                    @Override public boolean engineIsKeyEntry(String a){return keys.containsKey(a);}
                    @Override public boolean engineIsCertificateEntry(String a){return false;}
                    @Override public String engineGetCertificateAlias(Certificate c){return null;}
                    @Override public void engineStore(OutputStream s,char[] p){}
                    @Override public void engineLoad(InputStream s,char[] p){}
                }
            }
            """;

    private static final String UNLOCK_HARNESS = """
            import android.content.Context;
            import android.content.SharedPreferences;
            import android.webkit.CookieManager;
            import androidx.biometric.BiometricManager;
            import androidx.biometric.BiometricPrompt;
            import androidx.fragment.app.FragmentActivity;
            import com.chatbot.app.NativeSecureKeyPlugin;
            import com.getcapacitor.PluginCall;
            import java.security.Security;
            import java.util.*;

            public final class NativeUnlockGateTest {
                static final String ACCOUNT="alice", REMEMBER="remember-secret", KEY="encryption-secret";
                static final CookieManager jar=CookieManager.getInstance();
                static final class Memory implements SharedPreferences {
                    final Map<String,String> values=new HashMap<>();
                    public String getString(String k,String fallback){return values.getOrDefault(k,fallback);}
                    public Map<String,?> getAll(){return values;}
                    public Editor edit(){return new Editor(){
                        final Map<String,String> puts=new HashMap<>();final Set<String> removes=new HashSet<>();boolean clear;
                        public Editor putString(String k,String v){puts.put(k,v);return this;}
                        public Editor remove(String k){removes.add(k);return this;}
                        public Editor clear(){clear=true;return this;}
                        public void apply(){if(clear)values.clear();removes.forEach(values::remove);values.putAll(puts);}
                        public boolean commit(){apply();return true;}
                    };}
                }
                static final class TestContext extends Context {
                    final Map<String,Memory> stores=new HashMap<>();
                    final String origin;
                    TestContext(){this("https://fixture.example");}
                    TestContext(String origin){this.origin=origin;}
                    public String getString(int id){return origin;}
                    public SharedPreferences getSharedPreferences(String name,int mode){return stores.computeIfAbsent(name,k->new Memory());}
                }
                static PluginCall call(){PluginCall c=new PluginCall();c.args.put("account",ACCOUNT);return c;}
                static void check(boolean value,String message){if(!value)throw new AssertionError(message);}
                static void rejected(PluginCall call,String reason){check(call.rejections==1&&call.resolutions==0,reason+": expected rejection; got "+call.result+" / "+call.error);check(!call.keepAlive,reason+": keepAlive");}
                static void noInjection(PluginCall c,String reason){rejected(c,reason);check(jar.injected.isEmpty()&&jar.flushes==0&&jar.jar.isEmpty(),reason+": jar changed");check(c.result==null,reason+": bridge data leaked");}
                static void resetJar(){jar.jar.clear();jar.injected.clear();jar.flushes=0;}
                public static void main(String[] args) {
                    Security.addProvider(new FakeAndroidKeyStore());
                    TestContext context=new TestContext();
                    NativeSecureKeyPlugin plugin=new NativeSecureKeyPlugin();plugin.context=context;plugin.activity=new FragmentActivity();

                    PluginCall missingPassword=new PluginCall();missingPassword.args.put("salt","c2FsdA==");plugin.deriveKeyFromPassword(missingPassword);
                    rejected(missingPassword,"password is required");check("password is required".equals(missingPassword.error),"missing password message");
                    PluginCall emptyPassword=new PluginCall();emptyPassword.args.put("password","");emptyPassword.args.put("salt","c2FsdA==");plugin.deriveKeyFromPassword(emptyPassword);
                    rejected(emptyPassword,"password is required");check("password is required".equals(emptyPassword.error),"empty password message");
                    PluginCall missingSalt=new PluginCall();missingSalt.args.put("password","password");plugin.deriveKeyFromPassword(missingSalt);
                    rejected(missingSalt,"salt is required");check("salt is required".equals(missingSalt.error),"missing salt message");
                    PluginCall emptySalt=new PluginCall();emptySalt.args.put("password","password");emptySalt.args.put("salt","");plugin.deriveKeyFromPassword(emptySalt);
                    rejected(emptySalt,"salt is required");check("salt is required".equals(emptySalt.error),"empty salt message");
                    PluginCall derived=new PluginCall();derived.args.put("password","password");derived.args.put("salt","c2FsdA==");plugin.deriveKeyFromPassword(derived);
                    check(derived.resolutions==1&&derived.rejections==0&&derived.result.get("key") instanceof String&&!((String)derived.result.get("key")).isEmpty(),"password derivation did not resolve key");
                    PluginCall missingStoreKey=call();plugin.storeKey(missingStoreKey);
                    rejected(missingStoreKey,"key is required");check("key is required".equals(missingStoreKey.error),"missing store key message");
                    PluginCall emptyStoreKey=call();emptyStoreKey.args.put("key","");plugin.storeKey(emptyStoreKey);
                    rejected(emptyStoreKey,"key is required");check("key is required".equals(emptyStoreKey.error),"empty store key message");
                    PluginCall missingSealAccount=new PluginCall();plugin.sealCachedCredentials(missingSealAccount);
                    rejected(missingSealAccount,"account is required");check("account is required".equals(missingSealAccount.error),"missing seal account message");
                    PluginCall missingUnlockAccount=new PluginCall();plugin.unlockCachedLogin(missingUnlockAccount);
                    rejected(missingUnlockAccount,"account is required");check("account is required".equals(missingUnlockAccount.error),"missing unlock account message");

                    jar.jar.put("remember-"+ACCOUNT,REMEMBER);jar.jar.put("enc_key-"+ACCOUNT,KEY);
                    jar.jar.put("remember",REMEMBER);jar.jar.put("enc_key",KEY);
                    jar.jar.put("session","live-session");
                    PluginCall seal=call();plugin.sealCachedCredentials(seal);
                    check(seal.rejections==0&&Boolean.TRUE.equals(seal.result.get("sealed")),"real seal failed: "+seal.error);
                    check(Boolean.FALSE.equals(seal.result.get("cookiesPurged")),"seal must report that the active jar was preserved");
                    for(String name:new String[]{"remember-alice","enc_key-alice","remember","enc_key","session"})
                        check(jar.jar.containsKey(name),"sealing must preserve active cookie needed for authenticated redirect/request: "+name);
                    check(NativeSecureKeyPlugin.hasSealedCredentials(context),"selected origin's sealed credential slot must gate cold entry");
                    TestContext otherOrigin=new TestContext("https://other.example");
                    check(!NativeSecureKeyPlugin.hasSealedCredentials(otherOrigin),"sealed credential presence must not cross origins");
                    check(com.chatbot.app.CredentialCookies.hasCredentialCookie("enc_key-alice=K")
                            && !com.chatbot.app.CredentialCookies.hasCredentialCookie("session=S; csrf=C"),"cold cookie gate must distinguish credential bearers");
                    plugin.activity=null;
                    PluginCall unavailableActivity=call();plugin.unlockCachedLogin(unavailableActivity);
                    check(unavailableActivity.rejections==1&&unavailableActivity.resolutions==0&&"activity unavailable".equals(unavailableActivity.error),"activity unavailable result: "+unavailableActivity.error);
                    check(!unavailableActivity.keepAlive,"activity unavailable must not keep the rejected call alive");
                    plugin.activity=new FragmentActivity();
                    PluginCall absentSeal=call();absentSeal.args.put("account","bob");plugin.sealCachedCredentials(absentSeal);
                    check(absentSeal.resolutions==1&&absentSeal.rejections==0&&Boolean.FALSE.equals(absentSeal.result.get("sealed")),"missing cached cookies should resolve sealed:false");
                    PluginCall noSlot=call();noSlot.args.put("account","bob");plugin.unlockCachedLogin(noSlot);
                    check(noSlot.resolutions==1&&noSlot.rejections==0&&Boolean.FALSE.equals(noSlot.result.get("unlocked"))&&"no_credentials".equals(noSlot.result.get("reason")),"missing sealed slot result: "+noSlot.result);
                    PluginCall emptySlot=call();emptySlot.args.put("account","");plugin.unlockCachedLogin(emptySlot);
                    rejected(emptySlot,"account is required");check("account is required".equals(emptySlot.error),"empty unlock account message");
                    Memory prefs=context.stores.get("chatbot_secure_key");
                    String dataSlot=prefs.values.keySet().stream().filter(s->s.startsWith("wrapped_creds_data")&&s.endsWith(":"+ACCOUNT)).findFirst().orElseThrow();
                    String original=prefs.values.get(dataSlot);
                    resetJar();
                    // A decrypt before authorization would now fail with the decrypt error.
                    prefs.values.put(dataSlot,"invalid-ciphertext");

                    BiometricManager.status=1;BiometricPrompt.prompts=0;
                    PluginCall unavailable=call();plugin.unlockCachedLogin(unavailable);
                    noInjection(unavailable,"unavailable");check(BiometricPrompt.prompts==0,"unavailable prompted");
                    check(unavailable.error.equals("biometric or device credential unlock unavailable"),"unavailable error: "+unavailable.error);
                    BiometricManager.status=0;BiometricPrompt.mode=1;
                    PluginCall cancelled=call();plugin.unlockCachedLogin(cancelled);
                    noInjection(cancelled,"cancelled");check(cancelled.error.startsWith("authentication cancelled:"),"cancel error: "+cancelled.error);
                    BiometricPrompt.mode=2;
                    PluginCall failed=call();plugin.unlockCachedLogin(failed);
                    noInjection(failed,"failed then cancelled");check(failed.error.startsWith("authentication cancelled:"),"failed prompt error");
                    prefs.values.put(dataSlot,original);

                    BiometricPrompt.mode=0;
                    jar.jar.put("remember","other-account-token");
                    jar.jar.put("enc_key","other-account-key");
                    PluginCall success=call();plugin.unlockCachedLogin(success);
                    check(success.resolutions==1&&success.rejections==0&&Boolean.TRUE.equals(success.result.get("unlocked")),"unlock failed: "+success.error);
                    check(success.result.size()==1&&!success.result.containsKey("key"),"JS bridge leaked key: "+success.result);
                    check(!success.keepAlive&&jar.flushes==1&&jar.injected.size()==2,"successful account-scoped cookie injection count");
                    for(String name:new String[]{"remember-alice","enc_key-alice"}) {
                        String expected=name+"="+(name.startsWith("remember")?REMEMBER:KEY);
                        check(jar.jar.get(name).equals(name.startsWith("remember")?REMEMBER:KEY),"missing jar cookie: "+name);
                        check(jar.injected.stream().anyMatch(s->s.contains(" "+expected+"; Path=/; SameSite=Strict; HttpOnly")),"missing HttpOnly injection: "+name);
                    }
                    check("other-account-token".equals(jar.jar.get("remember"))
                            && "other-account-key".equals(jar.jar.get("enc_key")),"cached unlock must not overwrite generic cookies attributed to another account");
                    jar.jar.put("remember-bob","bob-remember");jar.jar.put("enc_key-bob","bob-key");
                    PluginCall bobSeal=call();bobSeal.args.put("account","bob");plugin.sealCachedCredentials(bobSeal);
                    check(bobSeal.resolutions==1&&Boolean.TRUE.equals(bobSeal.result.get("sealed")),"second account seal failed");
                    jar.jar.put("session","live-session");
                    PluginCall purge=call();plugin.purgeCachedCookies(purge);
                    check(purge.resolutions==1&&purge.rejections==0&&Boolean.TRUE.equals(purge.result.get("purged")),"login-page credential purge failed: "+purge.error);
                    check(jar.jar.containsKey("session")&&jar.jar.keySet().stream().noneMatch(com.chatbot.app.CredentialCookies::isCredentialCookie),"credential purge must retain session and remove all credential cookies");
                    check(NativeSecureKeyPlugin.hasSealedCredentials(context),"cookie purge must retain sealed account slots");
                    jar.jar.put("enc_key-bob","bob-key");jar.acknowledge=false;
                    PluginCall failedPurge=call();plugin.purgeCachedCookies(failedPurge);
                    check(failedPurge.rejections==1&&failedPurge.resolutions==0&&"failed to purge cached credentials".equals(failedPurge.error),"purge acknowledgement failure must reject");
                    jar.acknowledge=true;
                    resetJar();
                    byte[] tamperedBytes=java.util.Base64.getDecoder().decode(original);tamperedBytes[tamperedBytes.length-1]^=1;
                    prefs.values.put(dataSlot,java.util.Base64.getEncoder().encodeToString(tamperedBytes));
                    PluginCall tampered=call();plugin.unlockCachedLogin(tampered);
                    noInjection(tampered,"tampered");check(tampered.error.equals("failed to decrypt cached credentials"),"tamper error: "+tampered.error);
                    PluginCall clearAlice=call();plugin.clearKey(clearAlice);
                    check(clearAlice.resolutions==1&&clearAlice.rejections==0,"account clear failed: "+clearAlice.error);
                    PluginCall clearedUnlock=call();plugin.unlockCachedLogin(clearedUnlock);
                    check(clearedUnlock.resolutions==1&&Boolean.FALSE.equals(clearedUnlock.result.get("unlocked"))&&"no_credentials".equals(clearedUnlock.result.get("reason")),"cleared account still unlockable: "+clearedUnlock.result);
                    check(prefs.values.keySet().stream().anyMatch(k->k.startsWith("wrapped_creds_data")&&k.endsWith(":bob")),"clearKey removed other account slot");
                    check(BiometricManager.checks==5&&BiometricPrompt.prompts==4,"prompt path counts");
                }
            }
            """;
}
