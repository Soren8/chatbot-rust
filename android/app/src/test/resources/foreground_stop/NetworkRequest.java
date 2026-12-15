package android.net;

/** Minimal stub of android.net.NetworkRequest for off-device harnesses; keeps its capabilities. */
public class NetworkRequest {
    public final java.util.Set<Integer> capabilities = new java.util.TreeSet<>();

    public static class Builder {
        private final NetworkRequest request = new NetworkRequest();

        public Builder addCapability(int capability) {
            request.capabilities.add(capability);
            return this;
        }

        public NetworkRequest build() {
            return request;
        }
    }
}
