#pragma once

#include <cstdio>
#include <exception>
#include <functional>
#include <string>
#include <vector>

namespace zt::test {

struct TestCase {
    std::string name;
    std::function<void()> fn;
};

inline std::vector<TestCase>& registry() {
    static std::vector<TestCase> cases;
    return cases;
}

struct Registrar {
    Registrar(const char* name, std::function<void()> fn) {
        registry().push_back({name, std::move(fn)});
    }
};

struct Failure : std::exception {
    std::string msg;
    explicit Failure(std::string m) : msg(std::move(m)) {}
    const char* what() const noexcept override { return msg.c_str(); }
};

} // namespace zt::test

#define ZT_TEST(name)                                                              \
    static void zt_test_##name();                                                  \
    static ::zt::test::Registrar zt_reg_##name(#name, zt_test_##name);             \
    static void zt_test_##name()

#define ZT_ASSERT(cond)                                                            \
    do {                                                                           \
        if (!(cond)) {                                                             \
            throw ::zt::test::Failure(                                             \
                std::string(__FILE__) + ":" + std::to_string(__LINE__) +           \
                " assertion failed: " #cond);                                      \
        }                                                                          \
    } while (false)

#define ZT_ASSERT_EQ(a, b)                                                         \
    do {                                                                           \
        if (!((a) == (b))) {                                                       \
            throw ::zt::test::Failure(                                             \
                std::string(__FILE__) + ":" + std::to_string(__LINE__) +           \
                " equality failed: " #a " == " #b);                                \
        }                                                                          \
    } while (false)
