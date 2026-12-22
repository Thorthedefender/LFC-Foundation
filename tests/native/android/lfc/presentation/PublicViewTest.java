package lfc.presentation;

public final class PublicViewTest {
    private static void check(boolean condition) { if (!condition) throw new AssertionError("Presentation assertion failed"); }
    public static void main(String[] args) {
        PublicView view = new PublicView();
        check(view.status().equals("Data unavailable"));
        check(view.navigate(PublicView.Route.SCHEDULE));
        view.configure(720, 1.0f);
        check(!view.compact() && view.route() == PublicView.Route.SCHEDULE);
        view.configure(720, 2.0f);
        check(view.compact() && view.accessibleTitle().equals("Schedule"));
        view.connectivity(true); check(view.status().equals("Online"));
        view.suspend(); check(view.route() == null && !view.navigate(PublicView.Route.HOME));
        view.connectivity(true); view.resume();
        check(view.route() == PublicView.Route.SCHEDULE && view.status().equals("Data unavailable"));
        check(!view.navigate(null));
        try { view.configure(720, Float.NaN); throw new AssertionError("accepted NaN"); }
        catch (IllegalArgumentException expected) {}
        view.close(); check(view.route() == null && !view.navigate(PublicView.Route.HOME));
        try { view.connectivity(true); throw new AssertionError("accepted closed"); }
        catch (IllegalStateException expected) {}
        System.out.println("Java portable mobile: presentation suite passed");
    }
}
