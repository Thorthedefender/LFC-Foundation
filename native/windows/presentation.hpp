#pragma once
#include <stdexcept>
#include <string_view>

namespace lfc::presentation {
enum class Lifecycle { active, suspended, closed };
enum class Route { none, workspace, operations };

class StaffView final {
    Lifecycle state_ = Lifecycle::active;
    Route route_ = Route::none;
    bool available_ = false;
    unsigned width_ = 1024;
    unsigned scale_ = 100;
public:
    Lifecycle state() const noexcept { return state_; }
    Route route() const noexcept { return state_ == Lifecycle::active ? route_ : Route::none; }
    bool compact() const noexcept { return width_ * 100U / scale_ < 700U; }
    void resize(unsigned width, unsigned scale) {
        if (state_ == Lifecycle::closed || width < 240 || width > 16384 || scale < 100 || scale > 500)
            throw std::invalid_argument("Invalid layout");
        width_ = width; scale_ = scale;
    }
    void availability(bool value) {
        if (state_ == Lifecycle::closed) throw std::logic_error("Closed view");
        available_ = value && state_ == Lifecycle::active;
        if (!available_) route_ = Route::none;
        else if (route_ == Route::none) route_ = Route::workspace;
    }
    bool navigate(Route target) noexcept {
        if (state_ != Lifecycle::active || !available_ ||
            (target != Route::workspace && target != Route::operations)) return false;
        route_ = target; return true;
    }
    void suspend() {
        if (state_ != Lifecycle::active) throw std::logic_error("View not active");
        availability(false); state_ = Lifecycle::suspended;
    }
    void resume() {
        if (state_ != Lifecycle::suspended) throw std::logic_error("View not suspended");
        state_ = Lifecycle::active;
    }
    void close() noexcept { available_ = false; route_ = Route::none; state_ = Lifecycle::closed; }
    std::string_view accessible_title() const noexcept {
        switch (route()) {
            case Route::workspace: return "Staff workspace";
            case Route::operations: return "Operations";
            default: return "Workspace unavailable";
        }
    }
};
} // namespace lfc::presentation
