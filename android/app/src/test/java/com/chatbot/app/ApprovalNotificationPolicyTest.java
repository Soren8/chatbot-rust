package com.chatbot.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.Test;

public class ApprovalNotificationPolicyTest {
    @Test public void onlyExecApprovalsAreActionable() throws Exception {
        assertTrue(ApprovalNotificationPolicy.canDecide(new JSONObject("{\"kind\":{\"type\":\"exec\"}}")));
        assertFalse(ApprovalNotificationPolicy.canDecide(new JSONObject("{\"kind\":{\"type\":\"patch\"}}")));
        assertFalse(ApprovalNotificationPolicy.canDecide(new JSONObject("{}")));
    }

    @Test public void acceptsOnlyCompleteApprovalPushData() {
        assertTrue(ApprovalNotificationPolicy.validPushData("approval", "thread", "request"));
        assertFalse(ApprovalNotificationPolicy.validPushData("question", "thread", "request"));
        assertFalse(ApprovalNotificationPolicy.validPushData("approval", "", "request"));
        assertFalse(ApprovalNotificationPolicy.validPushData("approval", "thread", ""));
    }

    @Test public void deduplicatesByThreadAndApprovalUntilResolved() {
        ApprovalNotificationPolicy policy = new ApprovalNotificationPolicy();
        assertTrue(policy.shouldNotify("t1", "r1"));
        assertFalse(policy.shouldNotify("t1", "r1"));
        assertTrue(policy.shouldNotify("t2", "r1"));
        policy.resolved("t1", "r1");
        assertTrue(policy.shouldNotify("t1", "r1"));
        assertFalse(policy.shouldNotify("t1", ""));
    }

    @Test public void tracksOnlyRequestsFromSelectedThread() throws Exception {
        JSONArray requests = new JSONArray()
                .put(new JSONObject("{\"request_id\":\"r1\",\"thread_id\":\"t1\"}"))
                .put(new JSONObject("{\"request_id\":\"r2\",\"thread_id\":\"t2\"}"));
        assertEquals(java.util.Collections.singleton("r1"), ApprovalNotificationPolicy.pendingIds(requests, "t1"));
    }
}
