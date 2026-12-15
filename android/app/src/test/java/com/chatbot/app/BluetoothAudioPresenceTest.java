package com.chatbot.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import android.media.AudioDeviceInfo;
import java.util.ArrayList;
import java.util.List;
import org.junit.Test;

/** Voice mode leaves a Bluetooth route alone however the platform reports it. */
public final class BluetoothAudioPresenceTest {
    private static final class Devices implements BluetoothAudioPresence.Devices<Integer> {
        List<Integer> outputs = new ArrayList<>();
        Integer communication;
        boolean sco;
        boolean a2dp;

        @Override
        public Iterable<Integer> outputs() {
            return outputs;
        }

        @Override
        public int type(Integer device) {
            return device;
        }

        @Override
        public Integer communicationDevice() {
            return communication;
        }

        @Override
        public boolean scoOn() {
            return sco;
        }

        @Override
        public boolean a2dpOn() {
            return a2dp;
        }
    }

    private final Devices devices = new Devices();
    private final List<String> found = new ArrayList<>();

    private boolean detect() {
        return BluetoothAudioPresence.detect(devices, new BluetoothAudioPresence.Found<Integer>() {
            @Override
            public void output(Integer device) {
                found.add("output:" + device);
            }

            @Override
            public void communicationDevice(Integer device) {
                found.add("communication:" + device);
            }

            @Override
            public void flag() {
                found.add("flag");
            }
        });
    }

    @Test
    public void speakerAndWiredOnlyIsNotBluetooth() {
        devices.outputs = List.of(AudioDeviceInfo.TYPE_BUILTIN_SPEAKER, AudioDeviceInfo.TYPE_WIRED_HEADSET);
        devices.communication = AudioDeviceInfo.TYPE_BUILTIN_EARPIECE;
        assertFalse(detect());
        assertTrue(found.isEmpty());
    }

    @Test
    public void bluetoothOutputDeviceIsFoundFirst() {
        devices.outputs = List.of(AudioDeviceInfo.TYPE_BUILTIN_SPEAKER, AudioDeviceInfo.TYPE_BLUETOOTH_A2DP);
        devices.a2dp = true;
        assertTrue(detect());
        assertEquals(List.of("output:" + AudioDeviceInfo.TYPE_BLUETOOTH_A2DP), found);
    }

    @Test
    public void bluetoothCommunicationDeviceCounts() {
        devices.outputs = List.of(AudioDeviceInfo.TYPE_BUILTIN_SPEAKER);
        devices.communication = AudioDeviceInfo.TYPE_BLE_HEADSET;
        assertTrue(detect());
        assertEquals(List.of("communication:" + AudioDeviceInfo.TYPE_BLE_HEADSET), found);
    }

    @Test
    public void scoOrA2dpFlagAloneCounts() {
        devices.a2dp = true;
        assertTrue("A2DP flag with no listed device", detect());
        devices.a2dp = false;
        devices.sco = true;
        assertTrue("SCO flag with no listed device", detect());
        assertEquals(List.of("flag", "flag"), found);
    }
}
