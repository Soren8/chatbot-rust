package com.chatbot.app;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import android.media.AudioManager;
import org.junit.Test;

public final class MicFocusPolicyTest {
    @Test
    public void onlyAnAnsweredCallCountsAsAPhoneCall() {
        assertTrue(MicFocusPolicy.inPhoneCall(AudioManager.MODE_IN_CALL));
        assertFalse("voice mode's own communication mode is not a call",
                MicFocusPolicy.inPhoneCall(AudioManager.MODE_IN_COMMUNICATION));
        assertFalse(MicFocusPolicy.inPhoneCall(AudioManager.MODE_RINGTONE));
        assertFalse(MicFocusPolicy.inPhoneCall(AudioManager.MODE_NORMAL));
    }

    @Test
    public void focusChangesTrackLossAndGain() {
        assertFalse(MicFocusPolicy.focusHeldAfter(AudioManager.AUDIOFOCUS_LOSS, true));
        assertFalse(MicFocusPolicy.focusHeldAfter(AudioManager.AUDIOFOCUS_LOSS_TRANSIENT, true));
        assertTrue(MicFocusPolicy.focusHeldAfter(AudioManager.AUDIOFOCUS_GAIN, false));
        assertTrue("ducking keeps focus",
                MicFocusPolicy.focusHeldAfter(AudioManager.AUDIOFOCUS_LOSS_TRANSIENT_CAN_DUCK, true));
    }

    @Test
    public void callPausesOnceAndOnlyAnActiveVoiceSession() {
        assertTrue(MicFocusPolicy.shouldPauseForCall(false, true, false));
        assertTrue("an open mic without the route still yields", MicFocusPolicy.shouldPauseForCall(false, false, true));
        assertFalse("already paused", MicFocusPolicy.shouldPauseForCall(true, true, true));
        assertFalse("nothing to yield", MicFocusPolicy.shouldPauseForCall(false, false, false));
    }

    @Test
    public void focusIsReclaimedOnlyForAnOwnedRouteWithoutTts() {
        assertTrue(MicFocusPolicy.shouldReclaimFocus(false, true, false, false));
        assertFalse("never during a call", MicFocusPolicy.shouldReclaimFocus(true, true, false, false));
        assertFalse("no route, no focus", MicFocusPolicy.shouldReclaimFocus(false, false, false, false));
        assertFalse("already held", MicFocusPolicy.shouldReclaimFocus(false, true, true, false));
        assertFalse("must not steal focus from an active TTS session",
                MicFocusPolicy.shouldReclaimFocus(false, true, false, true));
    }

    @Test
    public void anExistingRequestIsAbandonedEvenAfterATransientLoss() {
        assertTrue(MicFocusPolicy.shouldAbandonFocus(true, true));
        boolean afterTransientLoss = MicFocusPolicy.focusHeldAfter(AudioManager.AUDIOFOCUS_LOSS_TRANSIENT, true);
        assertTrue("a transiently lost request stays in the focus stack and must be abandoned",
                MicFocusPolicy.shouldAbandonFocus(true, afterTransientLoss));
        assertFalse("no request, nothing to abandon", MicFocusPolicy.shouldAbandonFocus(false, false));
    }

    @Test
    public void aTransientlyLostRequestIsAbandonedBeforeItIsReplaced() {
        boolean afterTransientLoss = MicFocusPolicy.focusHeldAfter(AudioManager.AUDIOFOCUS_LOSS_TRANSIENT, true);
        assertTrue("reclaim must not leave the lost request ownerless in the focus stack",
                MicFocusPolicy.shouldAbandonBeforeRequest(true, afterTransientLoss));
        assertFalse("first request, nothing to replace", MicFocusPolicy.shouldAbandonBeforeRequest(false, false));
        assertFalse("held focus is not re-requested", MicFocusPolicy.shouldAbandonBeforeRequest(true, true));
    }

    @Test
    public void micPluginAbandonsTheHeldRequestBeforeRequestingAgain() {
        String body = SourceFiles.between(
                SourceFiles.read("android/app/src/main/java/com/chatbot/app/NativeMic/NativeMicPlugin.java"),
                "private void requestAudioFocus() {", "private AudioDeviceInfo findBuiltInSpeaker()");
        int abandon = body.indexOf("MicFocusPolicy.shouldAbandonBeforeRequest(");
        int request = body.indexOf("AudioFocusCompat.request(");
        assertTrue("requestAudioFocus must consult shouldAbandonBeforeRequest", abandon >= 0);
        assertTrue("the stale request is abandoned before the new one is built", abandon < request);
    }
}
