package com.chatbot.app;

import android.media.AudioManager;

/** Phone-call yield and communication-focus reclaim decisions for voice mode. */
public final class MicFocusPolicy {
    private MicFocusPolicy() {}

    /** An answered call takes MODE_IN_CALL; voice mode must yield mic, TTS and route. */
    public static boolean inPhoneCall(int audioMode) {
        return audioMode == AudioManager.MODE_IN_CALL;
    }

    /** Whether communication focus is held after a focus change callback. */
    public static boolean focusHeldAfter(int focusChange, boolean held) {
        if (focusChange == AudioManager.AUDIOFOCUS_LOSS
                || focusChange == AudioManager.AUDIOFOCUS_LOSS_TRANSIENT) {
            return false;
        }
        if (focusChange == AudioManager.AUDIOFOCUS_GAIN) {
            return true;
        }
        return held;
    }

    /** Yield once, and only when voice mode holds the route or the mic. */
    public static boolean shouldPauseForCall(boolean pausedForCall, boolean routeActive, boolean recording) {
        return !pausedForCall && (routeActive || recording);
    }

    /**
     * Reclaim focus for an owned route after a call or a lost focus, but
     * never while paused for a call or while native TTS holds its own focus.
     */
    public static boolean shouldReclaimFocus(boolean pausedForCall, boolean routeActive,
            boolean hasFocus, boolean ttsSessionActive) {
        return !pausedForCall && routeActive && !hasFocus && !ttsSessionActive;
    }

    /**
     * A request stays in the system focus stack after a transient loss and
     * would be handed focus back after the call, so any request is abandoned.
     */
    public static boolean shouldAbandonFocus(boolean requestHeld, boolean hasFocus) {
        return requestHeld;
    }

    /**
     * A new request replaces the held one only when focus is not held, and a
     * transiently lost request is still in the focus stack, so it is abandoned
     * first; otherwise it would stay registered with no owner to abandon it.
     */
    public static boolean shouldAbandonBeforeRequest(boolean requestHeld, boolean hasFocus) {
        return requestHeld && !hasFocus;
    }
}
