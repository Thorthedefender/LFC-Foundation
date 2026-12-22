#pragma once
#include "update_stage.hpp"
#include <memory>
namespace lfc::update {
// Windows user-private storage, no administrator privilege, no execution.
std::unique_ptr<StageStore> native_test_stage_store(std::string_view lane);
}
