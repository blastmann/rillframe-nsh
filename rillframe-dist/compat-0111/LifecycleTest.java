package com.longbridge.nsh;
import java.util.ArrayList;
import java.util.List;

public final class LifecycleTest {
    private static void check(boolean ok, String msg) {
        if (!ok) throw new AssertionError(msg);
    }

    public static void main(String[] args) {
        ViewLifetime a = new ViewLifetime(), b = new ViewLifetime();
        List<String> seen = new ArrayList<>();
        Runnable queuedA = () -> { if (a.accepts(7)) seen.add("old"); };
        Runnable queuedB = () -> { if (b.accepts(7)) seen.add("new"); };
        check(a.accepts(7) && !a.accepts(0), "live handle");
        queuedA.run();
        check(seen.equals(List.of("old")), "valid current delivery");
        check(a.beginClose(), "first close");
        check(!a.beginClose(), "repeated close");
        queuedA.run(); queuedB.run();
        check(seen.equals(List.of("old", "new")), "A queued suppressed, B same numeric handle works");
        check(!a.accepts(7) && b.accepts(7), "independent terminal lifetime");

        List<String> cleanup = new ArrayList<>();
        ViewLifetime.dispose(() -> cleanup.add("video"), () -> cleanup.add("native"),
                () -> cleanup.add("components"), () -> cleanup.add("shaders"));
        check(cleanup.equals(List.of("video", "native", "components", "shaders")), "release order");

        cleanup.clear();
        try {
            ViewLifetime.dispose(() -> { cleanup.add("video"); throw new IllegalStateException(); },
                    () -> cleanup.add("native"), () -> cleanup.add("components"), () -> cleanup.add("shaders"));
            throw new AssertionError("failure swallowed");
        } catch (IllegalStateException expected) {
            check(cleanup.equals(List.of("video", "native", "components", "shaders")), "failure cleanup order");
        }

        cleanup.clear();
        try {
            ViewLifetime.releaseAll(List.of(() -> { cleanup.add("A"); throw new IllegalStateException(); },
                    () -> cleanup.add("B")));
            throw new AssertionError("release failure swallowed");
        } catch (IllegalStateException expected) {
            check(cleanup.equals(List.of("A", "B")), "all ordinary media released");
        }
        System.out.println("PASS: terminal A/B lifetime, queued current/stale delivery, repeat close, ordered media/native cleanup");
    }
}
