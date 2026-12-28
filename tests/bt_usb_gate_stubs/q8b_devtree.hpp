#pragma once
#include <stdint.h>
namespace malum::q8b_devtree {
inline bool read_property(const char *, const char *, void *, uint32_t) noexcept {
    return false;
}
} // namespace malum::q8b_devtree
