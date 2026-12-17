package com.chatbot.app;

import android.app.Activity;
import android.os.Bundle;
import android.text.InputType;
import android.text.TextUtils;
import android.util.DisplayMetrics;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.inputmethod.EditorInfo;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ListPopupWindow;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import com.chatbot.app.util.ServerUiStyle;
import com.chatbot.app.util.ServerUrlSettingStore;

import java.util.List;

/**
 * Native server-selection screen. Writes through
 * {@link ServerUrlSettingStore#setAsync} / {@code #resetAsync}: invalid
 * input stays inline and applies nothing, a no-op closes canceled (no
 * reload), and a real change persists only after the old origin's
 * session + credential cookies are purged, then reports OK so MainActivity
 * recreates the Bridge onto a clean jar. Purge or persist failure stays
 * inline with a retry message: nothing is saved and nothing reloads.
 * Servers used before are offered in a drop-down; picking one switches to it
 * through the same path, and its remove button drops it from the list.
 */
public class ServerSettingsActivity extends Activity {
    private EditText input;
    private TextView serverPicker;
    private TextView errorLabel;
    private Button applyButton;
    private Button resetButton;
    private Button cancelButton;
    private boolean pending = false;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        ServerUiStyle.applyDarkChrome(this);
        float density = getResources().getDisplayMetrics().density;
        int padOuter = (int) (16 * density);
        int padCard = (int) (20 * density);

        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        scroll.setBackgroundColor(ServerUiStyle.BG_DARK);
        scroll.setPadding(padOuter, padOuter, padOuter, padOuter);

        LinearLayout outer = new LinearLayout(this);
        outer.setOrientation(LinearLayout.VERTICAL);
        outer.setGravity(Gravity.CENTER);
        outer.setBackgroundColor(ServerUiStyle.BG_DARK);
        ScrollView.LayoutParams outerParams = new ScrollView.LayoutParams(
                ScrollView.LayoutParams.MATCH_PARENT,
                ScrollView.LayoutParams.WRAP_CONTENT);
        outer.setLayoutParams(outerParams);

        DisplayMetrics metrics = getResources().getDisplayMetrics();
        int maxCard = (int) (420 * density);
        int avail = metrics.widthPixels - (int) (32 * density);
        int cardWidth = Math.min(avail, maxCard);
        int minCard = (int) (280 * density);
        if (cardWidth < minCard) {
            cardWidth = LinearLayout.LayoutParams.MATCH_PARENT;
        }

        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setBackground(ServerUiStyle.cardBackground(density));
        card.setPadding(padCard, padCard, padCard, padCard);
        LinearLayout.LayoutParams cardParams = new LinearLayout.LayoutParams(
                cardWidth,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        cardParams.gravity = Gravity.CENTER_HORIZONTAL;
        card.setLayoutParams(cardParams);

        TextView title = new TextView(this);
        title.setText("Server URL");
        title.setTextSize(20f);
        title.setTextColor(ServerUiStyle.TEXT_LIGHT);
        title.setGravity(Gravity.CENTER);
        card.addView(title);

        serverPicker = buildServerPicker(density);
        if (ServerUrlSettingStore.knownServers(this).size() > 1) {
            LinearLayout.LayoutParams pickerParams = new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT);
            pickerParams.setMargins(0, padCard, 0, 0);
            card.addView(serverPicker, pickerParams);
        }

        TextView hint = new TextView(this);
        hint.setText("Enter an https:// address (host[:port] only).\n"
                + "No path, userinfo, query or fragment. Applies to the app,"
                + " cookies, logs and voice screens after reload.");
        hint.setTextSize(13f);
        hint.setTextColor(ServerUiStyle.MUTED);
        hint.setPadding(0, padCard / 2, 0, 0);
        card.addView(hint);

        input = new EditText(this);
        input.setSingleLine(true);
        input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        input.setImeOptions(EditorInfo.IME_ACTION_DONE);
        input.setHint("https://example.com");
        input.setText(ServerUrlSettingStore.selected(this));
        ServerUiStyle.styleField(input, density);
        LinearLayout.LayoutParams inputParams = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        inputParams.setMargins(0, padCard, 0, 0);
        card.addView(input, inputParams);

        TextView flavorLabel = new TextView(this);
        flavorLabel.setTextSize(12f);
        flavorLabel.setTextColor(ServerUiStyle.MUTED);
        flavorLabel.setText("Build default: " + ServerUrlSettingStore.flavorDefault(this));
        flavorLabel.setPadding(0, padCard / 2, 0, 0);
        card.addView(flavorLabel);

        errorLabel = new TextView(this);
        errorLabel.setTextColor(ServerUiStyle.ERROR);
        errorLabel.setTextSize(13f);
        errorLabel.setPadding(0, padCard / 2, 0, 0);
        errorLabel.setVisibility(View.GONE);
        card.addView(errorLabel);

        Button apply = new Button(this);
        apply.setText("Apply");
        ServerUiStyle.stylePrimaryButton(apply, density);
        applyButton = apply;
        apply.setOnClickListener(v -> applyChange(input == null
                ? "" : input.getText().toString()));
        LinearLayout.LayoutParams applyParams = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        applyParams.setMargins(0, padCard, 0, 0);
        card.addView(apply, applyParams);

        Button reset = new Button(this);
        reset.setText("Reset to default");
        ServerUiStyle.styleOutlineButton(reset, density);
        resetButton = reset;
        reset.setOnClickListener(v -> resetToDefault());
        LinearLayout.LayoutParams resetParams = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        resetParams.setMargins(0, (int) (12 * density), 0, 0);
        card.addView(reset, resetParams);

        Button cancel = new Button(this);
        cancel.setText("Cancel");
        ServerUiStyle.styleOutlineButton(cancel, density);
        cancelButton = cancel;
        cancel.setOnClickListener(v -> {
            if (pending) {
                return;
            }
            setResult(RESULT_CANCELED);
            finish();
        });
        LinearLayout.LayoutParams cancelParams = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        cancelParams.setMargins(0, (int) (12 * density), 0, 0);
        card.addView(cancel, cancelParams);

        outer.addView(card);
        scroll.addView(outer);
        setContentView(scroll);
    }

    /** Collapsed drop-down: the server in use, opening the list on tap. */
    private TextView buildServerPicker(float density) {
        TextView picker = new TextView(this);
        picker.setText(ServerUrlSettingStore.selected(this));
        picker.setSingleLine(true);
        picker.setEllipsize(TextUtils.TruncateAt.MIDDLE);
        picker.setGravity(Gravity.CENTER_VERTICAL);
        picker.setCompoundDrawablesRelativeWithIntrinsicBounds(
                0, 0, android.R.drawable.arrow_down_float, 0);
        picker.setBackground(ServerUiStyle.outlineButtonBackground(density));
        ServerUiStyle.styleDropDownText(picker, density);
        picker.setOnClickListener(v -> openServerList(density));
        return picker;
    }

    private void openServerList(float density) {
        List<String> servers = ServerUrlSettingStore.knownServers(this);
        ListPopupWindow popup = new ListPopupWindow(this);
        popup.setAnchorView(serverPicker);
        popup.setModal(true);
        popup.setBackgroundDrawable(ServerUiStyle.fieldBackground(density));
        popup.setAdapter(new ArrayAdapter<String>(this, 0, servers) {
            @Override
            public View getView(int position, View convertView, ViewGroup parent) {
                return buildServerRow(getItem(position), popup, density);
            }
        });
        popup.setOnItemClickListener((parent, view, position, id) -> {
            popup.dismiss();
            switchTo(servers.get(position));
        });
        popup.show();
    }

    private View buildServerRow(String server, ListPopupWindow popup, float density) {
        LinearLayout row = new LinearLayout(this);
        row.setGravity(Gravity.CENTER_VERTICAL);
        // A focusable remove button would swallow the list's row taps.
        row.setDescendantFocusability(ViewGroup.FOCUS_BLOCK_DESCENDANTS);

        TextView label = new TextView(this);
        label.setText(server);
        ServerUiStyle.styleDropDownText(label, density);
        row.addView(label, new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));

        if (ServerUrlSettingStore.removable(this, server)) {
            TextView remove = new TextView(this);
            remove.setText("✕");
            remove.setContentDescription("Remove " + server);
            ServerUiStyle.styleDropDownText(remove, density);
            remove.setGravity(Gravity.CENTER);
            int target = (int) (48 * density);
            remove.setOnClickListener(v -> {
                popup.dismiss();
                removeServer(server);
            });
            row.addView(remove, new LinearLayout.LayoutParams(target, target));
        }
        return row;
    }

    private void removeServer(String server) {
        if (!ServerUrlSettingStore.forget(this, server)) {
            showError("Couldn't remove server. Retry.");
            return;
        }
        Toast.makeText(this, "Removed " + server, Toast.LENGTH_SHORT).show();
        if (ServerUrlSettingStore.knownServers(this).size() < 2) {
            serverPicker.setVisibility(View.GONE);
        }
    }

    private void switchTo(String server) {
        if (server.equals(ServerUrlSettingStore.selected(this))) {
            return;
        }
        if (server.equals(ServerUrlSettingStore.flavorDefault(this))) {
            resetToDefault();
        } else {
            applyChange(server);
        }
    }

    private void showError(String message) {
        errorLabel.setText(message);
        errorLabel.setVisibility(View.VISIBLE);
    }

    private void resetToDefault() {
        if (pending) {
            return;
        }
        setPending(true);
        ServerUrlSettingStore.resetAsync(this, change -> {
            setPending(false);
            if (!change.success) {
                showError(change.error);
                return;
            }
            input.setText(ServerUrlSettingStore.flavorDefault(this));
            if (change.applied) {
                finishWithSuccess();
            } else {
                Toast.makeText(this, "Already the default server", Toast.LENGTH_SHORT).show();
                setResult(RESULT_CANCELED);
                finish();
            }
        });
    }

    /** While the cookie purge is in flight the selection must not move. */
    private void setPending(boolean value) {
        pending = value;
        boolean enabled = !value;
        ServerUiStyle.setEnabledWithDisabledAlpha(serverPicker, enabled);
        ServerUiStyle.setEnabledWithDisabledAlpha(applyButton, enabled);
        ServerUiStyle.setEnabledWithDisabledAlpha(resetButton, enabled);
        ServerUiStyle.setEnabledWithDisabledAlpha(cancelButton, enabled);
    }

    private void applyChange(String raw) {
        if (pending) {
            return;
        }
        setPending(true);
        ServerUrlSettingStore.setAsync(this, raw, change -> {
            setPending(false);
            if (!change.success) {
                showError(change.error);
                return;
            }
            if (!change.applied) {
                Toast.makeText(this, "Server unchanged", Toast.LENGTH_SHORT).show();
                setResult(RESULT_CANCELED);
                finish();
                return;
            }
            Toast.makeText(this, "Server switched to " + change.value, Toast.LENGTH_SHORT).show();
            finishWithSuccess();
        });
    }

    private void finishWithSuccess() {
        setResult(RESULT_OK);
        finish();
    }
}
