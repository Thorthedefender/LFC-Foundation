#include "presentation.hpp"
#include <iostream>
#include <stdexcept>
using namespace lfc::presentation;
static void check(bool condition) {
    if (!condition) throw std::runtime_error("Failed presentation assertion");
}
int main() {
    StaffView view;
    check(!view.navigate(Route::operations));
    check(view.accessible_title() == "Workspace unavailable");
    view.availability(true);
    check(view.navigate(Route::operations));
    view.resize(1024, 200);
    check(view.compact() && view.route() == Route::operations);
    check(view.accessible_title() == "Operations");
    view.resize(1440, 100);
    check(!view.compact() && view.route() == Route::operations);
    view.suspend();
    check(view.route() == Route::none && !view.navigate(Route::workspace));
    view.availability(true); view.resume();
    check(!view.navigate(Route::operations));
    view.availability(true); check(view.navigate(Route::operations));
    view.availability(false); check(view.route() == Route::none);
    try { view.resize(100, 100); throw std::runtime_error("accepted bad layout"); }
    catch (const std::invalid_argument&) {}
    view.close(); check(!view.navigate(Route::workspace));
    try { view.availability(true); throw std::runtime_error("accepted closed view"); }
    catch (const std::logic_error&) {}
    std::cout << "C++ portable desktop: presentation suite passed\n";
}
