package com.chatbot.app;

import android.content.Context;
import android.media.AudioAttributes;
import android.media.AudioDeviceInfo;
import android.media.AudioFormat;
import android.media.AudioManager;
import android.media.AudioTrack;
import android.os.Build;
import android.util.Log;
import android.webkit.CookieManager;

import com.chatbot.app.audio.OggOpusStreamDecoder;
import com.chatbot.app.audio.AudioFocusCompat;
import com.chatbot.app.audio.TtsDownloadQueue;
import com.chatbot.app.audio.TtsBodyInputStream;
import com.chatbot.app.audio.TtsClipFetcher;
import com.chatbot.app.audio.TtsClipOutcome;
import com.chatbot.app.audio.TtsPlaybackSession;
import com.chatbot.app.audio.TtsTrackController;
import com.chatbot.app.audio.VoiceAudioRoute;
import com.chatbot.app.util.ClientLogReporter;
import com.getcapacitor.JSObject;
import com.getcapacitor.Plugin;
import com.getcapacitor.PluginCall;
import com.getcapacitor.PluginMethod;
import com.getcapacitor.annotation.CapacitorPlugin;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Voice-mode TTS: one {@link AudioTrack} per session, queued URLs.
 * Handheld voice mode plays USAGE_VOICE_COMMUNICATION matching capture,
 * focus and route; standalone TTS keeps USAGE_MEDIA. Capture stays
 * VOICE_COMMUNICATION. Routing is held for the whole voice-mode session by
 * {@code NativeMic.enterVoiceRoute}; this plugin does not change
 * {@link android.media.AudioManager} mode or the communication device.
 * Two downloads overlap synthesis and transfer; complete clips play in sentence order.
 */
@CapacitorPlugin(name = "NativeVoiceTts")
public class NativeVoiceTtsPlugin extends Plugin {
    private static final String TAG = "NativeVoiceTts";
    private static final int DEFAULT_SAMPLE_RATE = 24000;
    private static final int QUEUE_POLL_MS = 100;
    private static final int MAX_WAV_BYTES = 8 * 1024 * 1024;
    private static final int MAX_QUEUED_CLIPS = 4;
    private static final int DOWNLOAD_CONCURRENCY = 2;
    private static final int CLIP_BODY_STALL_MS = 15000;
    /** Identifies the installed APK's TTS build in the uploaded client log. */
    private static final String TTS_BUILD_MARKER = "pause-wait-1";
    private static final String WRITE_FAILED_PREFIX = "AudioTrack write failed: ";

    private static final class AudioClip {
        final int sampleRate;
        final byte[] pcm;

        AudioClip(int sampleRate, byte[] pcm) {
            this.sampleRate = sampleRate;
            this.pcm = pcm;
        }
    }

    private volatile TtsDownloadQueue<AudioClip> audioQueue;
    private final AtomicBoolean endOfQueueMarked = new AtomicBoolean(false);
    private final AtomicBoolean playbackStartedNotified = new AtomicBoolean(false);
    private final AtomicLong bytesWritten = new AtomicLong(0);
    /** Invalidates a worker that outlives a stop/restart or a WebView reload. */
    private final TtsPlaybackSession session = new TtsPlaybackSession();

    private volatile Thread workerThread;
    private final Set<HttpURLConnection> activeConnections = new HashSet<>();
    private final Object connectionLock = new Object();
    private final TtsTrackController<AudioTrack, AudioFocusCompat.Focus> tracks =
            new TtsTrackController<>(new TrackPlatform(), DEFAULT_SAMPLE_RATE);
    private final TtsClipFetcher.Diagnostics diagnostics = new TtsClipFetcher.Diagnostics() {
        @Override
        public void debug(String message) {
            Log.d(TAG, message);
        }

        @Override
        public void error(String message) {
            Log.e(TAG, message);
        }

        @Override
        public void report(String message) {
            ClientLogReporter.report("VOICE-ERROR", message);
        }
    };
    private static volatile NativeVoiceTtsPlugin instance;

    @Override
    public void load() {
        super.load();
        instance = this;
    }

    public static void stopIfPresent() {
        NativeVoiceTtsPlugin plugin = instance;
        if (plugin != null) {
            plugin.stopPlaybackInternal(true);
        }
    }

    public static boolean isSessionActive() {
        NativeVoiceTtsPlugin plugin = instance;
        return plugin != null && plugin.session.isActive();
    }

    @PluginMethod
    public void beginSession(PluginCall call) {
        stopPlaybackInternal(false);
        endOfQueueMarked.set(false);
        playbackStartedNotified.set(false);
        bytesWritten.set(0);
        long gen = session.begin();
        startWorker(gen);
        ClientLogReporter.report("VOICE", "voice: tts session build=" + TTS_BUILD_MARKER);
        JSObject ret = new JSObject();
        ret.put("generation", gen);
        ret.put("maxQueuedClips", MAX_QUEUED_CLIPS);
        call.resolve(ret);
    }

    @PluginMethod
    public void enqueue(PluginCall call) {
        String url = call.getString("url");
        if (url == null || url.trim().isEmpty()) {
            call.reject("url required");
            return;
        }
        TtsDownloadQueue<AudioClip> queue = audioQueue;
        long generation = session.generation();
        if (!isGenerationActive(generation) || queue == null) {
            call.reject("no active session; call beginSession first");
            return;
        }
        if (!queue.offer(url.trim(), () -> playUrlToTrack(url.trim(), generation))) {
            call.reject("TTS queue full or stopped");
            return;
        }
        call.resolve();
    }

    @PluginMethod
    public void markEndOfQueue(PluginCall call) {
        endOfQueueMarked.set(true);
        call.resolve();
    }

    /** Legacy single-URL play — one-item session. */
    @PluginMethod
    public void play(PluginCall call) {
        String url = call.getString("url");
        if (url == null || url.trim().isEmpty()) {
            call.reject("url required");
            return;
        }
        stopPlaybackInternal(false);
        endOfQueueMarked.set(false);
        playbackStartedNotified.set(false);
        bytesWritten.set(0);
        long gen = session.begin();
        startWorker(gen);
        audioQueue.offer(url.trim(), () -> playUrlToTrack(url.trim(), gen));
        endOfQueueMarked.set(true);
        JSObject ret = new JSObject();
        ret.put("generation", gen);
        call.resolve(ret);
    }

    @PluginMethod
    public void stop(PluginCall call) {
        stopPlaybackInternal(true);
        call.resolve();
    }

    /** Barge-in: silences the current session, keeping its queue and position. */
    @PluginMethod
    public void pause(PluginCall call) {
        long generation = session.generation();
        JSObject ret = new JSObject();
        boolean paused = tracks.pause(() -> isGenerationActive(generation));
        ClientLogReporter.report("VOICE", "voice: tts pause paused=" + paused
                + " playState=" + currentPlayState() + " written=" + bytesWritten.get());
        ret.put("paused", paused);
        call.resolve(ret);
    }

    @PluginMethod
    public void resume(PluginCall call) {
        long generation = session.generation();
        JSObject ret = new JSObject();
        boolean resumed = tracks.resume(() -> isGenerationActive(generation));
        ClientLogReporter.report("VOICE", "voice: tts resume resumed=" + resumed
                + " playState=" + currentPlayState() + " written=" + bytesWritten.get());
        ret.put("resumed", resumed);
        call.resolve(ret);
    }

    /** Live track's play state, or -1 without a usable track. */
    private int currentPlayState() {
        AudioTrack track = tracks.current();
        if (track == null) {
            return -1;
        }
        try {
            return track.getPlayState();
        } catch (Exception e) {
            return -1;
        }
    }

    private void startWorker(long generation) {
        TtsDownloadQueue<AudioClip> queue = new TtsDownloadQueue<>(DOWNLOAD_CONCURRENCY, MAX_QUEUED_CLIPS);
        audioQueue = queue;
        workerThread = new Thread(() -> workerLoop(generation, queue), "NativeVoiceTts-worker");
        workerThread.start();
    }

    private boolean isGenerationActive(long generation) {
        return session.isCurrent(generation);
    }

    private void workerLoop(long generation, TtsDownloadQueue<AudioClip> queue) {
        while (isGenerationActive(generation)) {
            try {
                TtsDownloadQueue.Clip<AudioClip> pending = queue.poll(QUEUE_POLL_MS, TimeUnit.MILLISECONDS);
                if (pending != null) {
                    String outcome = TtsClipOutcome.FAILED;
                    try {
                        outcome = TtsClipFetcher.consume(pending::await,
                                () -> isGenerationActive(generation),
                                clip -> writeClipReportingFailure(clip, generation),
                                diagnostics);
                    } finally {
                        queue.complete(pending);
                        if (isGenerationActive(generation)) {
                            JSObject event = new JSObject();
                            event.put("type", "clipConsumed");
                            event.put("generation", generation);
                            event.put("url", pending.id);
                            event.put("outcome", outcome);
                            notifyListeners("playbackState", event);
                        }
                    }
                    if (!TtsClipOutcome.PLAYED.equals(outcome)) {
                        ClientLogReporter.report("VOICE-ERROR", "voice: tts clip outcome=" + outcome
                                + " paused=" + tracks.isPaused() + " active=" + isGenerationActive(generation));
                        // Do not run later sentences ahead of an expired head
                        // or hide a failed clip behind normal queue completion.
                        queue.close();
                        return;
                    }
                    continue;
                }
                if (endOfQueueMarked.get() && queue.isIdle()) {
                    drainPlaybackBuffer();
                    if (isGenerationActive(generation)) stopPlaybackInternal(true);
                    return;
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            } catch (Exception e) {
                Log.e(TAG, "playback loop error; continuing");
                ClientLogReporter.report("VOICE-ERROR", "voice: tts playback loop error, continuing");
                releaseAudioTrack(generation);
            }
        }
    }

    private AudioClip playUrlToTrack(String urlStr, long generation) throws IOException {
        return TtsClipFetcher.fetch(() -> playUrlToTrackOnce(urlStr, generation),
                () -> isGenerationActive(generation), Thread::sleep, diagnostics);
    }

    private AudioClip playUrlToTrackOnce(String urlStr, long generation) throws IOException {
        HttpURLConnection conn = (HttpURLConnection) new URL(urlStr).openConnection();
        synchronized (connectionLock) {
            if (!isGenerationActive(generation)) {
                conn.disconnect();
                return null;
            }
            activeConnections.add(conn);
        }
        conn.setConnectTimeout(15000);
        conn.setReadTimeout(120000);
        conn.setRequestMethod("GET");
        conn.setInstanceFollowRedirects(false);
        try {
            if (!isGenerationActive(generation)) {
                return null;
            }
            String cookie = CookieManager.getInstance().getCookie(urlStr);
            if (cookie != null && !cookie.isEmpty()) {
                conn.setRequestProperty("Cookie", cookie);
            }
            int code = conn.getResponseCode();
            if (!TtsClipFetcher.readBody(code, diagnostics)) {
                return null;
            }
            // Headers wait for synthesis; once audio exists, recover a stalled link sooner.
            conn.setReadTimeout(CLIP_BODY_STALL_MS);
            try (InputStream is = new TtsBodyInputStream(conn.getInputStream(), CLIP_BODY_STALL_MS, conn::disconnect)) {
                String contentType = conn.getContentType();
                if (contentType != null && contentType.contains("opus")) {
                    return streamOpusToClip(is, generation);
                }
                return streamWavToTrack(is, generation);
            }
        } finally {
            synchronized (connectionLock) {
                activeConnections.remove(conn);
            }
            conn.disconnect();
        }
    }

    private AudioClip streamWavToTrack(InputStream is, long generation) throws IOException {
        WavStreamDecoder decoder = new WavStreamDecoder();
        ByteArrayOutputStream preroll = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int total = 0;
        int n;
        try {
            while ((n = is.read(buf)) != -1) {
                if (!isGenerationActive(generation)) {
                    return null;
                }
                total += n;
                if (total > MAX_WAV_BYTES) {
                    throw new IOException("WAV response too large");
                }
                decoder.feed(buf, n);
                byte[] pcm = decoder.takePcm();
                if (pcm.length > 0) {
                    preroll.write(pcm);
                }
            }
        } catch (IOException e) {
            // Do not report a truncated clip as successful. The caller retries
            // the complete URL, ensuring no partial sentence is queued.
            throw e;
        }
        decoder.finish();
        byte[] tail = decoder.takePcm();
        if (tail.length > 0) {
            preroll.write(tail);
        }
        if (decoder.hasIncompleteData()) {
            throw new IOException("WAV stream ended before the data chunk was complete");
        }
        if (!decoder.sawDataChunk() && preroll.size() < 2) {
            throw new IOException("WAV missing data chunk");
        }
        byte[] fullPcm = preroll.toByteArray();
        Log.d(TAG, "queued pcm bytes=" + fullPcm.length + " rate=" + decoder.sampleRate());
        return new AudioClip(decoder.sampleRate(), fullPcm);
    }

    private AudioClip streamOpusToClip(InputStream is, long generation) throws IOException {
        OggOpusStreamDecoder decoder = new OggOpusStreamDecoder();
        ByteArrayOutputStream preroll = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int total = 0;
        int n;
        try {
            while ((n = is.read(buf)) != -1) {
                if (!isGenerationActive(generation)) {
                    return null;
                }
                total += n;
                if (total > MAX_WAV_BYTES) {
                    throw new IOException("Opus response too large");
                }
                decoder.feed(buf, n);
                byte[] pcm = decoder.takePcm();
                if (pcm.length > 0) {
                    preroll.write(pcm);
                    TtsClipFetcher.checkDecodedPcm(preroll.size());
                }
            }
        } catch (IOException e) {
            // Same contract as WAV: a truncated clip is never queued; the
            // caller retries the complete URL.
            throw e;
        }
        decoder.finish();
        byte[] tail = decoder.takePcm();
        if (tail.length > 0) {
            preroll.write(tail);
            TtsClipFetcher.checkDecodedPcm(preroll.size());
        }
        if (!decoder.sawOpusHead()) {
            throw new IOException("Opus stream missing identification header");
        }
        if (decoder.hasIncompleteData()) {
            throw new IOException("Opus stream ended before end-of-stream page");
        }
        byte[] fullPcm = preroll.toByteArray();
        Log.d(TAG, "queued opus pcm bytes=" + fullPcm.length + " rate=" + decoder.sampleRate());
        return new AudioClip(decoder.sampleRate(), fullPcm);
    }

    /** Reports a playback write failure (numeric code only) and rethrows it unchanged. */
    private boolean writeClipReportingFailure(AudioClip clip, long generation) throws IOException {
        try {
            return writePcmToTrack(clip.sampleRate, clip.pcm, generation);
        } catch (IOException e) {
            ClientLogReporter.report("VOICE-ERROR", "voice: tts write failed code=" + writeFailureCode(e)
                    + " paused=" + tracks.isPaused() + " playState=" + currentPlayState()
                    + " pcmBytes=" + (clip.pcm != null ? clip.pcm.length : 0));
            throw e;
        }
    }

    /** The integer from {@link TtsTrackController#writeFully}'s failure, else "unknown". */
    private static String writeFailureCode(IOException e) {
        String message = e.getMessage();
        if (message != null && message.startsWith(WRITE_FAILED_PREFIX)) {
            try {
                return Integer.toString(Integer.parseInt(message.substring(WRITE_FAILED_PREFIX.length())));
            } catch (NumberFormatException ignored) {
            }
        }
        return "unknown";
    }

    private boolean writePcmToTrack(int sampleRate, byte[] pcm, long generation) throws IOException {
        if (pcm == null || pcm.length < 2) {
            return false;
        }
        if (!isGenerationActive(generation)) {
            return false;
        }
        AudioTrack track = ensureTrackPlaying(sampleRate, generation);
        return writePcmBlocking(track, pcm, generation);
    }

    private static final class WavStreamDecoder {
        private final ByteArrayOutputStream header = new ByteArrayOutputStream(64);
        private final ByteArrayOutputStream pcm = new ByteArrayOutputStream(8192);
        private int sampleRate = DEFAULT_SAMPLE_RATE;
        private boolean headerDone;
        private boolean sawData;
        private int dataRemaining = -1;
        private byte odd;
        private boolean hasOdd;
        private int pcmBytes;

        int sampleRate() {
            return sampleRate;
        }

        boolean sawDataChunk() {
            return sawData;
        }

        int pcmBytes() {
            return pcmBytes;
        }

        boolean hasIncompleteData() {
            return dataRemaining > 0;
        }

        void feed(byte[] src, int len) throws IOException {
            if (!headerDone) {
                header.write(src, 0, len);
                byte[] acc = header.toByteArray();
                int dataAt = findDataChunk(acc);
                if (dataAt < 0) {
                    return;
                }
                headerDone = true;
                if (dataAt < acc.length) {
                    acceptPcm(acc, dataAt, acc.length - dataAt);
                }
                return;
            }
            acceptPcm(src, 0, len);
        }

        void finish() {
            // drop a trailing odd byte; 16-bit PCM must be even
        }

        byte[] takePcm() {
            byte[] out = pcm.toByteArray();
            pcm.reset();
            return out;
        }

        private int findDataChunk(byte[] data) throws IOException {
            if (data.length < 12) {
                return -1;
            }
            if (data[0] != 'R' || data[1] != 'I' || data[2] != 'F' || data[3] != 'F'
                    || data[8] != 'W' || data[9] != 'A' || data[10] != 'V' || data[11] != 'E') {
                throw new IOException("not a WAV file");
            }
            int pos = 12;
            while (pos + 8 <= data.length) {
                String chunkId = new String(data, pos, 4, StandardCharsets.US_ASCII);
                int chunkSize = ByteBuffer.wrap(data, pos + 4, 4)
                        .order(ByteOrder.LITTLE_ENDIAN).getInt();
                int chunkDataStart = pos + 8;
                if ("fmt ".equals(chunkId)) {
                    if (chunkSize >= 8 && chunkDataStart + 8 <= data.length) {
                        int rate = ByteBuffer.wrap(data, chunkDataStart + 4, 4)
                                .order(ByteOrder.LITTLE_ENDIAN).getInt();
                        if (rate >= 8000 && rate <= 48000) {
                            sampleRate = rate;
                        }
                    }
                } else if ("data".equals(chunkId)) {
                    sawData = true;
                    if (chunkSize > 0 && chunkSize != Integer.MAX_VALUE) {
                        dataRemaining = chunkSize;
                    }
                    return chunkDataStart;
                }
                if (chunkSize < 0) {
                    throw new IOException("invalid WAV chunk");
                }
                int next = chunkDataStart + chunkSize + (chunkSize & 1);
                if (next > data.length) {
                    return -1;
                }
                pos = next;
            }
            return -1;
        }

        private void acceptPcm(byte[] src, int off, int len) {
            if (len <= 0) {
                return;
            }
            int remain = len;
            int pos = off;
            if (dataRemaining >= 0) {
                remain = Math.min(remain, dataRemaining);
                dataRemaining -= remain;
            }
            if (hasOdd) {
                if (remain <= 0) {
                    return;
                }
                pcm.write(odd);
                pcm.write(src[pos]);
                pcmBytes += 2;
                pos++;
                remain--;
                hasOdd = false;
            }
            int even = remain & ~1;
            if (even > 0) {
                pcm.write(src, pos, even);
                pcmBytes += even;
                pos += even;
                remain -= even;
            }
            if (remain == 1) {
                odd = src[pos];
                hasOdd = true;
            }
        }
    }

    private boolean writePcmBlocking(AudioTrack track, byte[] pcm, long generation) throws IOException {
        return tracks.writeFully(track, pcm, () -> isGenerationActive(generation), (target, data, offset, length) -> {
            int written;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                written = target.write(data, offset, length, AudioTrack.WRITE_BLOCKING);
            } else {
                written = target.write(data, offset, length);
            }
            if (written > 0) {
                bytesWritten.addAndGet(written);
            }
            return written;
        });
    }

    private boolean isVoiceRouteActive() {
        try {
            return NativeMicPlugin.isVoiceRouteActive();
        } catch (Exception ignored) {
            return false;
        }
    }

    private AudioManager audioManager() {
        Context ctx = getContext();
        return ctx != null ? (AudioManager) ctx.getSystemService(Context.AUDIO_SERVICE) : null;
    }

    /** Android leaves of {@link TtsTrackController}; never writes a stream volume. */
    private final class TrackPlatform implements TtsTrackController.Platform<AudioTrack, AudioFocusCompat.Focus> {
        @Override
        public boolean focusAvailable() {
            return audioManager() != null;
        }

        @Override
        public AudioFocusCompat.Focus requestFocus(int usage) {
            // Same attributes for player and focus.
            return AudioFocusCompat.request(audioManager(), change -> {},
                    new AudioAttributes.Builder()
                            .setUsage(usage)
                            .setContentType(AudioAttributes.CONTENT_TYPE_SPEECH)
                            .build(), AudioManager.STREAM_MUSIC);
        }

        @Override
        public void abandonFocus(AudioFocusCompat.Focus focus) {
            AudioManager am = audioManager();
            if (am != null) {
                AudioFocusCompat.abandon(am, focus);
            }
        }

        @Override
        public int minBufferBytes(int sampleRate) {
            return AudioTrack.getMinBufferSize(sampleRate, AudioFormat.CHANNEL_OUT_MONO,
                    AudioFormat.ENCODING_PCM_16BIT);
        }

        @Override
        public AudioTrack create(int usage, boolean legacyMusicStream, int sampleRate, int bufferBytes) {
            AudioAttributes.Builder attrsBuilder = new AudioAttributes.Builder()
                    .setUsage(usage)
                    .setContentType(AudioAttributes.CONTENT_TYPE_SPEECH);
            if (legacyMusicStream) {
                attrsBuilder.setLegacyStreamType(AudioManager.STREAM_MUSIC);
            }
            AudioFormat format = new AudioFormat.Builder()
                    .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                    .setSampleRate(sampleRate)
                    .setChannelMask(AudioFormat.CHANNEL_OUT_MONO)
                    .build();
            return new AudioTrack.Builder()
                    .setAudioAttributes(attrsBuilder.build())
                    .setAudioFormat(format)
                    .setBufferSizeInBytes(bufferBytes)
                    .setTransferMode(AudioTrack.MODE_STREAM)
                    .build();
        }

        @Override
        public boolean hasHeadsetOrBluetooth() {
            return hasHeadsetOrBluetoothConnected(audioManager());
        }

        @Override
        public void preferBuiltInSpeaker(AudioTrack track) {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.M) {
                return;
            }
            AudioDeviceInfo speaker = findBuiltInSpeaker();
            if (speaker != null) {
                try {
                    track.setPreferredDevice(speaker);
                } catch (Exception e) {
                    Log.w(TAG, "setPreferredDevice failed", e);
                }
            }
        }

        @Override
        public boolean isPlaying(AudioTrack track) {
            return track.getPlayState() == AudioTrack.PLAYSTATE_PLAYING;
        }

        @Override
        public void play(AudioTrack track) {
            track.play();
        }

        @Override
        public void pause(AudioTrack track) {
            track.pause();
        }

        @Override
        public void setFullVolume(AudioTrack track) {
            track.setVolume(1.0f);
        }

        @Override
        public void stop(AudioTrack track) {
            track.stop();
        }

        @Override
        public void release(AudioTrack track) {
            track.release();
        }
    }

    private boolean hasHeadsetOrBluetoothConnected(AudioManager am) {
        if (am == null || Build.VERSION.SDK_INT < Build.VERSION_CODES.M) {
            return false;
        }
        if (NativeMicPlugin.hasBluetoothAudioPresent()) {
            return true;
        }
        try {
            for (AudioDeviceInfo device : am.getDevices(AudioManager.GET_DEVICES_OUTPUTS)) {
                int type = device.getType();
                if (VoiceAudioRoute.isBluetoothOutputType(type)
                        || type == AudioDeviceInfo.TYPE_WIRED_HEADSET
                        || type == AudioDeviceInfo.TYPE_WIRED_HEADPHONES
                        || type == AudioDeviceInfo.TYPE_USB_HEADSET) {
                    return true;
                }
            }
        } catch (Exception ignored) {
        }
        return false;
    }

    private AudioDeviceInfo findBuiltInSpeaker() {
        Context ctx = getContext();
        if (ctx == null || Build.VERSION.SDK_INT < Build.VERSION_CODES.M) {
            return null;
        }
        AudioManager am = (AudioManager) ctx.getSystemService(Context.AUDIO_SERVICE);
        if (am == null) {
            return null;
        }
        for (AudioDeviceInfo device : am.getDevices(AudioManager.GET_DEVICES_OUTPUTS)) {
            if (device.getType() == AudioDeviceInfo.TYPE_BUILTIN_SPEAKER) {
                return device;
            }
        }
        return null;
    }

    private AudioTrack ensureTrackPlaying(int sampleRate, long generation) {
        return tracks.ensurePlaying(sampleRate, isVoiceRouteActive(), created -> {
            bytesWritten.set(0);
            if (playbackStartedNotified.compareAndSet(false, true)) {
                notifyStarted(generation);
            }
        });
    }

    private void drainPlaybackBuffer() throws InterruptedException {
        AudioTrack track = tracks.current();
        if (track == null) {
            return;
        }
        long written = bytesWritten.get();
        if (written <= 0) {
            return;
        }
        long durationMs = (written / 2 * 1000L) / tracks.sampleRate();
        long deadline = System.currentTimeMillis() + Math.min(durationMs + 200, 30000);
        long lastPlayedBytes = -1;
        int stalledTicks = 0;
        while (true) {
            if (session.isStopRequested()) {
                return;
            }
            // A paused tail is not finished: no 'ended' until it resumes and plays out.
            long pausedMs = tracks.awaitResumed(() -> !session.isStopRequested());
            if (pausedMs > 0) {
                deadline += pausedMs;
                lastPlayedBytes = -1;
                stalledTicks = 0;
                continue;
            }
            if (System.currentTimeMillis() >= deadline) {
                break;
            }
            int head = track.getPlaybackHeadPosition();
            long playedBytes = (long) head * 2;
            if (playedBytes >= written) {
                break;
            }
            if (playedBytes == lastPlayedBytes) {
                stalledTicks++;
                if (stalledTicks >= 15 && playedBytes >= written - 512) {
                    break;
                }
            } else {
                lastPlayedBytes = playedBytes;
                stalledTicks = 0;
            }
            Thread.sleep(20);
        }
    }

    private void stopPlaybackInternal(boolean notifyStopped) {
        // Capture before teardown: an idle stop must not emit 'ended'.
        boolean wasActive = session.beginStop();
        endOfQueueMarked.set(false);
        TtsDownloadQueue<AudioClip> queue = audioQueue;
        audioQueue = null;
        if (queue != null) queue.close();

        HttpURLConnection[] connections;
        synchronized (connectionLock) {
            connections = activeConnections.toArray(new HttpURLConnection[0]);
            activeConnections.clear();
        }
        for (HttpURLConnection connection : connections) {
            connection.disconnect();
        }

        tracks.releaseTrack();

        Thread t = workerThread;
        if (t != null && t != Thread.currentThread()) {
            t.interrupt();
            try {
                t.join(1500);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            workerThread = null;
        }

        playbackStartedNotified.set(false);
        bytesWritten.set(0);

        if (notifyStopped) {
            tracks.abandonFocus();
            NativeMicPlugin.reclaimAudioFocusIfPresent();
        }

        session.finishStop(notifyStopped, wasActive, this::notifySessionEnded);
    }

    private void releaseAudioTrack(long generation) {
        if (generation != session.generation()) {
            return;
        }
        bytesWritten.set(0);
        tracks.detachTrack();
    }

    private void notifyStarted(long generation) {
        JSObject ret = new JSObject();
        ret.put("type", "started");
        ret.put("generation", generation);
        notifyListeners("playbackState", ret);
    }

    private void notifySessionEnded(long generation) {
        JSObject ret = new JSObject();
        ret.put("type", "ended");
        ret.put("generation", generation);
        notifyListeners("playbackState", ret);
    }

    @Override
    protected void handleOnDestroy() {
        if (instance == this) {
            instance = null;
        }
        stopPlaybackInternal(false);
        super.handleOnDestroy();
    }
}
