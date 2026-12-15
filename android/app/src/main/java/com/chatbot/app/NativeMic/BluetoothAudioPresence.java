package com.chatbot.app;

import com.chatbot.app.audio.VoiceAudioRoute;

/**
 * Whether Bluetooth audio is present, so voice mode leaves that route alone:
 * a Bluetooth output device, a Bluetooth communication device, or the SCO /
 * A2DP flags, checked in that order.
 *
 * @param <D> platform audio device
 */
public final class BluetoothAudioPresence {
    private BluetoothAudioPresence() {}

    public interface Devices<D> {
        Iterable<D> outputs();

        int type(D device);

        /** Null when there is none or the platform has no communication-device API. */
        D communicationDevice();

        boolean scoOn();

        boolean a2dpOn();
    }

    public interface Found<D> {
        void output(D device);

        void communicationDevice(D device);

        void flag();
    }

    public static <D> boolean detect(Devices<D> devices, Found<D> found) {
        for (D device : devices.outputs()) {
            if (VoiceAudioRoute.isBluetoothOutputType(devices.type(device))) {
                found.output(device);
                return true;
            }
        }
        D communication = devices.communicationDevice();
        if (communication != null && VoiceAudioRoute.isBluetoothOutputType(devices.type(communication))) {
            found.communicationDevice(communication);
            return true;
        }
        if (devices.scoOn() || devices.a2dpOn()) {
            found.flag();
            return true;
        }
        return false;
    }
}
