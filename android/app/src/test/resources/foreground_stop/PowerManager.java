package android.os;

/** Minimal stub of android.os.PowerManager for off-device javac harnesses; wake locks keep held state. */
public class PowerManager {
    public static final int PARTIAL_WAKE_LOCK = 1;

    public final java.util.List<WakeLock> created = new java.util.ArrayList<>();

    public WakeLock newWakeLock(int level, String tag) {
        WakeLock lock = new WakeLock(level, tag);
        created.add(lock);
        return lock;
    }

    public static class WakeLock {
        public final int level;
        public final String tag;
        public boolean referenceCounted = true;
        private boolean held;

        WakeLock(int level, String tag) {
            this.level = level;
            this.tag = tag;
        }

        public void setReferenceCounted(boolean value) {
            referenceCounted = value;
        }

        public boolean isHeld() {
            return held;
        }

        public void acquire() {
            held = true;
        }

        public void release() {
            held = false;
        }
    }
}
