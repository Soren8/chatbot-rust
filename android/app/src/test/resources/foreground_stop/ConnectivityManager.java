package android.net;

/** Minimal stub of android.net.ConnectivityManager for off-device harnesses; records held requests. */
public class ConnectivityManager {
    public static class NetworkCallback {
    }

    public final java.util.Map<NetworkCallback, NetworkRequest> held = new java.util.LinkedHashMap<>();
    public int requests;

    public void requestNetwork(NetworkRequest request, NetworkCallback callback) {
        requests++;
        held.put(callback, request);
    }

    public void unregisterNetworkCallback(NetworkCallback callback) {
        held.remove(callback);
    }
}
