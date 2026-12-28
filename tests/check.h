// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdio>
#include <functional>
#include <string>
#include <vector>

// A test program: TEST(name) { CHECK(...); }  and  int main(...) { return check::run(argc, argv); }
// Arguments name the tests to run; none runs all.
namespace check
{
struct Test {
    const char *name;
    std::function<void()> run;
};
inline std::vector<Test> &tests()
{
    static std::vector<Test> all;
    return all;
}
inline int &failures()
{
    static int count = 0;
    return count;
}
struct Register {
    Register(const char *name, std::function<void()> run) { tests().push_back({name, std::move(run)}); }
};
struct Stop {
};
inline int run(int argc, char **argv)
{
    int ran = 0;
    int failed = 0;
    for (const Test &test : tests()) {
        bool wanted = argc < 2;
        for (int i = 1; i < argc; ++i)
            wanted = wanted || std::string(argv[i]) == test.name;
        if (!wanted)
            continue;
        const int before = failures();
        try {
            test.run();
        } catch (const Stop &) {
        }
        ++ran;
        const bool ok = failures() == before;
        failed += !ok;
        printf("%s %s\n", ok ? "ok    " : "FAILED", test.name);
        fflush(stdout);
    }
    printf("%d tests, %d failed\n", ran, failed);
    return failed || !ran ? 1 : 0;
}
}

#define TEST(name) \
    static void test_##name(); \
    static check::Register register_##name(#name, test_##name); \
    static void test_##name()

#define CHECK(...) \
    do { \
        if (!(__VA_ARGS__)) { \
            printf("%s:%d: %s\n", __FILE__, __LINE__, #__VA_ARGS__); \
            ++check::failures(); \
        } \
    } while (0)

/// Ends the test when it does not hold.
#define REQUIRE(...) \
    do { \
        if (!(__VA_ARGS__)) { \
            printf("%s:%d: %s\n", __FILE__, __LINE__, #__VA_ARGS__); \
            ++check::failures(); \
            throw check::Stop(); \
        } \
    } while (0)
