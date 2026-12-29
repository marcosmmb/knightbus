/**
 * @file client.cpp
 * @brief Exercise the public C++ wrapper against an isolated real KnightBus service.
 */
#include "knightbus.hpp"
#include <cassert>
#include <string>
#include <type_traits>
#include <thread>
#include <algorithm>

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
    assert(std::max(1, 2) == 2); // windows.h must not leak min/max macros.
    static_assert(!std::is_copy_constructible_v<knightbus::sdk::session>);
    using knightbus::sdk::selection;
    assert(selection::saved("18446744073709551615", 0, 65535).id == UINT64_MAX);
    for (const auto* text : {"", "001", "42x", "-1", "18446744073709551616"}) {
        fails(KB_INVALID, [&] { selection::saved(text, 1, 1); });
    }
    fails(KB_INVALID, [] { selection::saved("1", -1, 1); });
    fails(KB_INVALID, [] { selection::saved("1", 1, 65536); });
    knightbus::sdk::session session;
    const auto library = std::filesystem::u8path(argv[1]);
    fails(KB_STATE, [&] { session.devices(); });
    fails(KB_INVALID, [&] { session.open(library, KB_INVENTORY, "../relative"); });
    session.open(library, KB_EXPORT, "SdkClient", KB_SERVICE, argv[2]);
    fails(KB_STATE, [&] { session.devices(); });
    fails(KB_INVALID, [&] { session.prepare_export({}); });
    fails(KB_CANCELLED, [&] { session.prepare_export({{1, 2, 3}}, [] { return true; }); });
    fails(KB_INVALID, [&] { session.start_export("{}", 3337, 3338, {}, {}); });
    assert(session.close() == KB_OK);
    assert(session.close() == KB_OK);
    session.open(library, KB_EXPORT, "SdkClient", KB_SERVICE, argv[2]);
    fails(KB_STATE, [&] { session.storage_candidate(1); });
    bool exchanged = false;
    fails(KB_CANCELLED, [&] {
        session.share({{1,2,3}}, 3337, 3338, [&](const auto& json) {
            exchanged = true;
            return json;
        }, [] { return true; }, {});
    });
    assert(!exchanged && !session.exporting());
    fails(KB_STATE, [&] { session.prepare_export({{1,2,3}}); });
    session.open(library, KB_IMPORT, "SdkClient", KB_SERVICE, argv[2]);
    fails(KB_INVALID, [&] {
        session.serve("{}", "127.0.0.1", 3337, 3338, [&](const auto&) {
            exchanged = true;
            return true;
        }, [] { return false; });
    });
    assert(!exchanged && session.close() == KB_OK);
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
    // The C contract permits sequential migration between threads, never overlap.
    std::thread migrated([&] {
        assert(client.call(R"({"kind":"control","value":["list"]})", 2000) == R"({"devices":[]})");
        assert(client.close() == KB_OK);
    });
    migrated.join();
    assert(client.close() == KB_OK);
    fails(KB_UNAVAILABLE, [&] { client.activity("{}", 2000); });
    client.open(std::filesystem::u8path(argv[1]), argv[2]);
    // Destruction closes the reopened handle, with no library unload before Rust TLS cleanup.
}
