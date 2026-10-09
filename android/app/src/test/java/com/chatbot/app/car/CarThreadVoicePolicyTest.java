package com.chatbot.app.car;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

public class CarThreadVoicePolicyTest {
    @Test
    public void speaksOnlyFinalAgentMessagesFromCompletedItems() throws Exception {
        DurableVoiceProtocol protocol = DurableVoiceProtocol.forThread("thread-1");
        assertEquals("", protocol.applyThreadEvent(event(1, "item_completed", "{\"type\":\"agent_message\",\"id\":\"i1\",\"text\":\"done\",\"phase\":\"commentary\"}")));
        assertEquals("finished", protocol.applyThreadEvent(event(2, "item_completed", "{\"type\":\"agent_message\",\"id\":\"i2\",\"text\":\"finished\",\"phase\":\"final\"}")));
        assertEquals("finished", protocol.threadText());
        assertEquals("", protocol.applyThreadEvent(event(3, "turn_diff", "{\"unified_diff\":\"secret\"}")));
    }

    @Test
    public void summarizesExecPatchAndNetworkWithoutExposingPayloads() throws Exception {
        DurableVoiceProtocol protocol = DurableVoiceProtocol.forThread("thread-1");
        assertEquals("Codex wants to run cargo test in chatbot-rust.", protocol.applyThreadEvent(event(1, "approval_requested", "{\"id\":\"r1\",\"kind\":{\"type\":\"exec\",\"argv\":[\"cargo\",\"test\"],\"cwd\":\"/work/chatbot-rust\"},\"cwd\":\"/work/chatbot-rust\"}")));
        assertTrue(protocol.hasPendingRequest());
        assertEquals("I'll leave that for the phone.", protocol.applyThreadEvent(event(2, "approval_requested", "{\"id\":\"r2\",\"kind\":{\"type\":\"network\",\"host\":\"example.com\",\"port\":443,\"protocol\":\"https\"},\"cwd\":\"/work/chatbot-rust\"}")));
        assertTrue(protocol.isDeferredRequest());
    }

    @Test
    public void parsesOnlySupportedVoiceAnswers() {
        assertEquals(CarVoicePolicy.ApprovalAnswer.APPROVE, CarVoicePolicy.parseApprovalAnswer("approve"));
        assertEquals(CarVoicePolicy.ApprovalAnswer.DENY, CarVoicePolicy.parseApprovalAnswer("deny"));
        assertEquals(CarVoicePolicy.ApprovalAnswer.APPROVE_FOR_SESSION, CarVoicePolicy.parseApprovalAnswer("approve for session"));
        assertEquals(CarVoicePolicy.ApprovalAnswer.NONE, CarVoicePolicy.parseApprovalAnswer("approve the amendment"));
    }

    @Test
    public void encodesApprovalAnswersUsingThreadWireFormat() throws Exception {
        assertEquals("{\"decision\":\"approved\"}", CarVoicePolicy.approvalRequestBody(CarVoicePolicy.ApprovalAnswer.APPROVE));
        assertEquals("{\"decision\":{\"denied\":{}}}", CarVoicePolicy.approvalRequestBody(CarVoicePolicy.ApprovalAnswer.DENY));
        assertEquals("{\"decision\":\"approved_for_session\"}", CarVoicePolicy.approvalRequestBody(CarVoicePolicy.ApprovalAnswer.APPROVE_FOR_SESSION));
    }

    @Test
    public void turnCompletionIsTrackedSeparatelyFromPendingApproval() throws Exception {
        DurableVoiceProtocol protocol = DurableVoiceProtocol.forThread("thread-1");
        protocol.applyThreadEvent(event(1, "approval_requested", "{\"id\":\"r1\",\"kind\":{\"type\":\"exec\",\"argv\":[\"cargo\",\"test\"]}}"));
        assertTrue(protocol.hasPendingRequest());
        assertFalse(protocol.turnCompleted());
        protocol.applyThreadEvent(event(2, "turn_completed", "{}"));
        assertTrue(protocol.turnCompleted());
    }

    @Test
    public void defersOnlyPatchesOverTwentyChangedLines() throws Exception {
        DurableVoiceProtocol protocol = DurableVoiceProtocol.forThread("thread-1");
        String small = "{\"id\":\"r1\",\"kind\":{\"type\":\"patch\",\"changes\":[{\"path\":\"f\",\"unified_diff\":\"@@ -1 +1 @@\\n-old\\n+new\"}]}}";
        assertEquals("Codex wants to apply a change to this project.", protocol.applyThreadEvent(event(1, "approval_requested", small)));
        assertFalse(protocol.isDeferredRequest());
    }

    @Test
    public void defersLargePatchesAndRejectsFullAutoThreads() throws Exception {
        DurableVoiceProtocol protocol = DurableVoiceProtocol.forThread("thread-1");
        StringBuilder changes = new StringBuilder("[");
        for (int i = 0; i < 21; i++) {
            if (i > 0) changes.append(',');
            changes.append("{\"path\":\"f").append(i).append("\",\"unified_diff\":\"+x\"}");
        }
        changes.append(']');
        String body = "{\"id\":\"r1\",\"kind\":{\"type\":\"patch\",\"changes\":" + changes + "},\"cwd\":\"/work/chatbot-rust\"}";
        assertEquals("I'll leave that for the phone.", protocol.applyThreadEvent(event(1, "approval_requested", body)));
        assertFalse(CarVoicePolicy.canStartThreadWithProfile("full-auto"));
        assertTrue(CarVoicePolicy.canStartThreadWithProfile("auto"));
        assertTrue(CarVoicePolicy.canStartThreadWithProfile("read-only"));
    }

    private static org.json.JSONObject event(long seq, String type, String body) throws Exception {
        org.json.JSONObject event = new org.json.JSONObject();
        event.put("seq", seq);
        event.put("body", new org.json.JSONObject().put("type", type).put("item", new org.json.JSONObject(body)));
        if ("approval_requested".equals(type)) event.getJSONObject("body").put("request", new org.json.JSONObject(body));
        return event;
    }
}
