#include "test_harness.hpp"

#include <cstdio>

int main() {
    int passed = 0;
    int failed = 0;

    for (const auto& tc : zt::test::registry()) {
        try {
            tc.fn();
            std::printf("[PASS] %s\n", tc.name.c_str());
            ++passed;
        } catch (const std::exception& ex) {
            std::printf("[FAIL] %s -> %s\n", tc.name.c_str(), ex.what());
            ++failed;
        } catch (...) {
            std::printf("[FAIL] %s -> unknown exception\n", tc.name.c_str());
            ++failed;
        }
    }

    std::printf("\nZeroTerm tests: %d passed, %d failed\n", passed, failed);
    return failed == 0 ? 0 : 1;
}
