package android.os;

/** Minimal stub of android.os.Handler for off-device javac harnesses; records pending posts without running them. */
public class Handler {
    public final java.util.List<Runnable> pending = new java.util.ArrayList<>();
    public final java.util.List<Long> delays = new java.util.ArrayList<>();

    public Handler(Looper looper) {
    }

    public boolean post(Runnable r) {
        pending.add(r);
        delays.add(0L);
        return true;
    }

    public boolean postDelayed(Runnable r, long delayMillis) {
        pending.add(r);
        delays.add(delayMillis);
        return true;
    }

    public void removeCallbacks(Runnable r) {
        for (int i = pending.size() - 1; i >= 0; i--) {
            if (pending.get(i) == r) {
                pending.remove(i);
                delays.remove(i);
            }
        }
    }
}
