/**
 * @file client.cpp
 * @brief Exercise the public C++ wrapper against an isolated real KnightBus service.
 */
#include "knightbus.hpp"
#include <cassert>
#include <string>
#include <type_traits>

/** @brief Require a stable SDK error from an operation. */
template<class Function>
void fails(uint16_t expected, Function run) {
    try { run(); assert(false); }
    catch (const knightbus::sdk::error& error) { assert(error.code == expected); }
}

/** @brief Run with the library and isolated service endpoint as arguments. */
int main(int argc, char** argv) {
    assert(argc == 3);
    static_assert(!std::is_copy_constructible_v<knightbus::sdk::client>);
    knightbus::sdk::client client;
    fails(KB_UNAVAILABLE, [&] { client.call("{}", 2000); });
    fails(KB_UNAVAILABLE, [&] { client.activity("{}", 2000); });
    fails(KB_UNAVAILABLE, [&] { client.valid_identity("{}"); });
    fails(KB_INVALID, [&] { client.load("relative-library"); });
    fails(KB_UNAVAILABLE, [&] { client.load(std::filesystem::absolute("missing-library")); });
    client.load(std::filesystem::u8path(argv[1]));
    assert(!client.valid_identity("{}"));
    fails(KB_INVALID, [&] { client.open(std::filesystem::u8path(argv[1]), ""); });
    client.open(std::filesystem::u8path(argv[1]), argv[2]);
    for (int i = 0; i < 40; ++i) {
        assert(client.call(R"({"kind":"control","value":["list"]})", 2000) == R"({"devices":[]})");
    }
    fails(KB_INVALID, [&] { client.call("invalid-json", 2000); });
    fails(KB_INVALID, [&] { client.activity(R"({"operation":"stop","unexpected":true})", 2000); });
    bool probed = false;
    fails(KB_CANCELLED, [&] { client.activity(R"({"operation":"stop"})", 2000, [&] { probed = true; return true; }); });
    assert(probed);
    fails(KB_CANCELLED, [&] { client.activity(R"({"operation":"stop"})", 2000, []() -> bool { throw 1; }); });
    assert(client.activity(R"({"operation":"stop"})", 2000) == R"({"active":false})");
    assert(client.close() == KB_OK);
    assert(client.close() == KB_OK);
    fails(KB_UNAVAILABLE, [&] { client.activity("{}", 2000); });
    client.open(std::filesystem::u8path(argv[1]), argv[2]);
    // Destruction closes the reopened handle, with no library unload before Rust TLS cleanup.
}
