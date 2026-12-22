package lfc.presentation;

// Public-only portable view model. Android audience approval and SDK adapter are separate gates.
public final class PublicView {
    public enum Route { HOME, SCHEDULE }
    public enum Lifecycle { ACTIVE, SUSPENDED, CLOSED }
    private Lifecycle lifecycle = Lifecycle.ACTIVE;
    private Route route = Route.HOME;
    private boolean online = false;
    private int widthDp = 360;
    private float fontScale = 1f;

    public Lifecycle lifecycle() { return lifecycle; }
    public Route route() { return lifecycle == Lifecycle.ACTIVE ? route : null; }
    public boolean compact() { return widthDp / fontScale < 600; }
    public void configure(int width, float scale) {
        if (lifecycle == Lifecycle.CLOSED || width < 200 || width > 10000 ||
                !Float.isFinite(scale) || scale < 0.5f || scale > 5f)
            throw new IllegalArgumentException("Invalid configuration");
        widthDp = width; fontScale = scale;
    }
    public void connectivity(boolean value) {
        if (lifecycle == Lifecycle.CLOSED) throw new IllegalStateException("Closed view");
        online = value && lifecycle == Lifecycle.ACTIVE;
    }
    public boolean navigate(Route target) {
        if (lifecycle != Lifecycle.ACTIVE || target == null) return false;
        route = target; return true;
    }
    public String accessibleTitle() {
        if (lifecycle != Lifecycle.ACTIVE) return "View inactive";
        return route == Route.HOME ? "Home" : "Schedule";
    }
    public String status() {
        return lifecycle == Lifecycle.ACTIVE && online ? "Online" : "Data unavailable";
    }
    public void suspend() {
        if (lifecycle != Lifecycle.ACTIVE) throw new IllegalStateException("View not active");
        online = false; lifecycle = Lifecycle.SUSPENDED;
    }
    public void resume() {
        if (lifecycle != Lifecycle.SUSPENDED) throw new IllegalStateException("View not suspended");
        lifecycle = Lifecycle.ACTIVE;
    }
    public void close() { online = false; lifecycle = Lifecycle.CLOSED; route = Route.HOME; }
}
