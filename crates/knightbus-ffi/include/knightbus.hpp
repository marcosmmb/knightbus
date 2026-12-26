/**
 * @file knightbus.hpp
 * @brief Optional C++17 runtime loader and owning client for the KnightBus C ABI.
 * The application authenticates peers before passing them to the SDK.
 * Copyright (c) 2026 KnightBus contributors. SPDX-License-Identifier: MIT
 */
#pragma once
#include "knightbus.h"

/** Managed one-shot storage approval is available in this header. */
#define KB_MANAGED_STORAGE 1
#include <atomic>
#include <chrono>
#include <charconv>
#include <limits>
#include <thread>
#include <vector>
#include <filesystem>
#include <functional>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <dlfcn.h>
#endif

namespace knightbus::sdk {
/** @brief Stable SDK error, carrying no device data or credentials. */
class error : public std::runtime_error {
public:
    /** @brief Construct from a C ABI return code. */
    explicit error(uint16_t value) : std::runtime_error("KnightBus error " + std::to_string(value)), code(value) {}
    uint16_t code; ///< Stable KnightBus error number.
};

/** @brief Own one serialized management connection; library stays resident for Rust TLS cleanup. */
class client {
public:
    /** @brief Construct without loading the SDK or contacting the service. */
    client() = default;
    client(const client&) = delete;
    client& operator=(const client&) = delete;
    /** @brief Close once; activity leases expire even when best-effort cleanup fails. */
    ~client() { close(); }

    /**
     * @brief Load an absolute SDK path, negotiate all used facades, and open a service.
     * @param path Absolute library path; no working-directory search is performed.
     * @param endpoint UTF-8 service endpoint.
     */
    void open(const std::filesystem::path& path, const std::string& endpoint) {
        close();
        load(path);
        if (endpoint.empty()) { throw error(KB_INVALID); }
        check(open_(KB_ABI_VERSION, bytes(endpoint), endpoint.size(), &handle_));
    }
    /** @brief Start an in-process activity host with private application state. */
    void open_embedded(const std::filesystem::path& path, const std::filesystem::path& state) {
        close();
        load(path);
        if (!embedded_) { throw error(KB_VERSION); }
        if (!state.is_absolute()) { throw error(KB_INVALID); }
        const auto utf8 = state.u8string();
        check(embedded_(KB_ABI_VERSION, reinterpret_cast<const uint8_t*>(utf8.data()), utf8.size(), &handle_));
    }
    /**
     * @brief Load the SDK without opening a service, for public identity validation.
     * @param path Absolute library path.
     */
    void load(const std::filesystem::path& path) {
        if (!path.is_absolute()) { throw error(KB_INVALID); }
        if (path == path_ && ready_) { return; }
        if (handle_) { throw error(KB_STATE); }
        ready_ = false;
#ifdef _WIN32
        auto library = LoadLibraryExW(path.c_str(), nullptr, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
        auto symbol = [library](const char* name) { return library ? GetProcAddress(library, name) : nullptr; };
#else
        auto library = dlopen(path.c_str(), RTLD_NOW | RTLD_LOCAL);
        auto symbol = [library](const char* name) { return library ? dlsym(library, name) : nullptr; };
#endif
        if (!library) { throw error(KB_UNAVAILABLE); }
        auto abi = reinterpret_cast<decltype(&kb_abi_version)>(symbol("kb_abi_version"));
        auto json = reinterpret_cast<decltype(&kb_json_version)>(symbol("kb_json_version"));
        auto activity = reinterpret_cast<decltype(&kb_activity_version)>(symbol("kb_activity_version"));
        inventory_ = reinterpret_cast<decltype(inventory_)>(symbol("kb_application_inventory"));
        poll_ = reinterpret_cast<decltype(poll_)>(symbol("kb_application_poll"));
        application_ = reinterpret_cast<decltype(application_)>(symbol("kb_application_open"));
        execute_ = reinterpret_cast<decltype(execute_)>(symbol("kb_application_json"));
        embedded_ = reinterpret_cast<decltype(embedded_)>(symbol("kb_embedded_host_open"));
        open_ = reinterpret_cast<decltype(open_)>(symbol("kb_service_open"));
        call_ = reinterpret_cast<decltype(call_)>(symbol("kb_call_json"));
        activity_ = reinterpret_cast<decltype(activity_)>(symbol("kb_activity_json"));
        validate_ = reinterpret_cast<decltype(validate_)>(symbol("kb_identity_validate"));
        close_ = reinterpret_cast<decltype(close_)>(symbol("kb_close"));
        data_ = reinterpret_cast<decltype(data_)>(symbol("kb_buffer_data"));
        size_ = reinterpret_cast<decltype(size_)>(symbol("kb_buffer_len"));
        free_ = reinterpret_cast<decltype(free_)>(symbol("kb_buffer_free"));
        if (!abi || !json || !activity || !open_ || !call_ || !activity_ || !validate_ || !close_ || !data_ || !size_ || !free_
            || abi() != KB_ABI_VERSION || json() != KB_JSON_VERSION || activity() != KB_ACTIVITY_VERSION) {
            throw error(KB_VERSION);
        }
        path_ = path;
        ready_ = true;
    }
    /** @brief Close and consume the handle, including when cleanup reports an error. */
    uint16_t close() noexcept {
        auto handle = std::exchange(handle_, nullptr);
        return handle ? close_(handle) : 0;
    }
    /** @brief Validate a public identity with the loaded SDK without enrolling it. */
    bool valid_identity(const std::string& json) const {
        if (!ready_) { throw error(KB_UNAVAILABLE); }
        return validate_(bytes(json), json.size()) == 0;
    }
    /** @brief Execute one raw JSON request; timeout includes SDK request pacing. */
    std::string call(const std::string& json, uint64_t timeout_ms) {
        if (!handle_) { throw error(KB_UNAVAILABLE); }
        KbBuffer* buffer = nullptr;
        auto code = call_(handle_, KB_JSON_VERSION, bytes(json), json.size(), timeout_ms, &buffer);
        return response(code, buffer);
    }
    /**
     * @brief Execute an activity request with synchronous cancellation between operations.
     * @param json Activity request; contains no application authentication credentials.
     * @param timeout_ms Per-operation timeout, including pacing (1..3000 ms).
     * @param cancelled Optional cancellation predicate, never retained.
     * @return Owned UTF-8 JSON reply.
     */
    std::string activity(const std::string& json, uint64_t timeout_ms, const std::function<bool()>& cancelled = {}) {
        if (!handle_) { throw error(KB_UNAVAILABLE); }
        KbBuffer* buffer = nullptr;
        auto code = activity_(handle_, KB_ACTIVITY_VERSION, bytes(json), json.size(), timeout_ms,
            probe, const_cast<std::function<bool()>*>(&cancelled), &buffer);
        return response(code, buffer);
    }
private:
    friend class session;
    decltype(&kb_application_inventory) inventory_ = nullptr;
    decltype(&kb_application_poll) poll_ = nullptr;
    decltype(&kb_application_open) application_ = nullptr;
    decltype(&kb_application_json) execute_ = nullptr;
    static uint8_t probe(void* context) noexcept {
        try {
            const auto& callback = *static_cast<const std::function<bool()>*>(context);
            return callback && callback();
        } catch (...) { return 1; }
    }
    /** @brief Expose a borrowed UTF-8 byte range for the duration of a C call. */
    static const uint8_t* bytes(const std::string& text) { return reinterpret_cast<const uint8_t*>(text.data()); }
    /** @brief Translate stable C errors to an owned C++ exception. */
    static void check(uint16_t code) { if (code) { throw error(code); } }
    /** @brief Consume and free a bounded response, including error paths. */
    std::string response(uint16_t code, KbBuffer* buffer) {
        std::unique_ptr<KbBuffer, decltype(free_)> guard(buffer, free_);
        check(code);
        if (!buffer || size_(buffer) > KB_MAX_JSON || !data_(buffer)) { throw error(KB_INVALID); }
        return std::string(reinterpret_cast<const char*>(data_(buffer)), size_(buffer));
    }
    std::filesystem::path path_; ///< Last successfully loaded SDK path.
    bool ready_ = false; ///< All required symbols and versions were checked.
    KbHandle* handle_ = nullptr; ///< Uniquely owned C handle.
    decltype(&kb_embedded_host_open) embedded_ = nullptr; ///< Optional embedded activity host.
    decltype(&kb_service_open) open_ = nullptr; ///< Service constructor.
    decltype(&kb_call_json) call_ = nullptr; ///< Raw JSON facade.
    decltype(&kb_activity_json) activity_ = nullptr; ///< Activity facade.
    decltype(&kb_identity_validate) validate_ = nullptr; ///< Shared identity validation.
    decltype(&kb_close) close_ = nullptr; ///< Consuming destructor.
    decltype(&kb_buffer_data) data_ = nullptr; ///< Borrowed response bytes.
    decltype(&kb_buffer_len) size_ = nullptr; ///< Response bound.
    decltype(&kb_buffer_free) free_ = nullptr; ///< Response destructor.
};

/** @brief A user choice from devices(). Registry identifiers are never saved as consent. */
struct selection {
    uint64_t id;
    uint16_t vendor;
    uint16_t product;

    /** @brief Decode a saved decimal ID and reject truncated or invalid model fields. */
    static selection saved(const std::string& text, int vendor, int product) {
        constexpr auto limit = (std::numeric_limits<uint16_t>::max)();
        uint64_t id = 0;
        const auto end = text.data() + text.size();
        const auto result = std::from_chars(text.data(), end, id);
        if (result.ec != std::errc{} || result.ptr != end || std::to_string(id) != text ||
            vendor < 0 || vendor > limit || product < 0 || product > limit) {
            throw error(KB_INVALID);
        }
        return {id, static_cast<uint16_t>(vendor), static_cast<uint16_t>(product)};
    }
};

/** @brief Display data for one physical instance. Only the selection is persistent. */
struct device {
    selection model;
    uint64_t registry;
    std::string name;
    bool selectable;
};

/**
 * @brief One managed application session. Serialize calls on the owning thread.
 * Export callbacks run on the SDK worker until close returns. They must be
 * thread-safe and must not reenter the session. Import runs on the caller's
 * worker so that no attachments start before the authenticated reply is sent.
 */
class session {
public:
    using cancellation = std::function<bool()>;
    using failure = std::function<void(uint16_t)>;
    using exchange = std::function<std::string(const std::string&)>;
    using publish = std::function<bool(const std::string&)>;
    using device_event = std::function<void(KbStatus)>;
    using observation = std::function<void(const std::string&)>;

    session() = default;
    session(const session&) = delete;
    session& operator=(const session&) = delete;
    ~session() { close(); }

    /** @brief Open using an absolute SDK path and an application directory or name. */
    void open(const std::filesystem::path& path, KbRole role, const std::filesystem::path& profile,
              KbMode mode = KB_AUTOMATIC, const std::string& endpoint = {}) {
        client::check(close());
        role_ = role;
        loader_.load(path);
        if (!loader_.application_ || !loader_.execute_) { throw error(KB_VERSION); }
        const auto utf8 = profile.u8string();
        client::check(loader_.application_(KB_ABI_VERSION, role, mode,
            reinterpret_cast<const uint8_t*>(utf8.data()), utf8.size(),
            client::bytes(endpoint), endpoint.size(), &loader_.handle_));
    }

    /** @brief Stop renewal and release the session, including after partial setup. */
    uint16_t close() noexcept {
        stopping_ = true;
        if (worker_.joinable()) { worker_.join(); }
        stopping_ = false;
        return loader_.close();
    }

    /** @brief Validate public identity syntax without granting access. */
    bool valid_identity(const std::string& value) const { return loader_.valid_identity(value); }
    /** @brief True until the owner joins the export worker by calling close(). */
    bool exporting() const noexcept { return worker_.joinable(); }
    /** @brief True when the same inventory can be refreshed without reopening. */
    bool discovering() const noexcept { return role_ == KB_INVENTORY && loader_.handle_; }

    /** @brief List inspected devices. Results are cached only for the same live instance. */
    std::vector<device> inventory() {
        require(KB_INVENTORY);
        if (!loader_.inventory_) { throw error(KB_VERSION); }
        std::vector<device> result;
        const auto collect = [](void* context, uint64_t id, uint64_t registry, uint16_t vendor, uint16_t product,
                                const uint8_t* name, size_t length, uint8_t selectable) noexcept -> uint8_t {
            try {
                static_cast<std::vector<device>*>(context)->push_back({
                    {id, vendor, product}, registry,
                    std::string(reinterpret_cast<const char*>(name), length), selectable != 0});
                return 0;
            } catch (...) { return 1; }
        };
        client::check(loader_.inventory_(loader_.handle_, collect, &result));
        return result;
    }

    /**
     * @brief Prepare, exchange public identities over the caller's trusted channel and share.
     * Only the cancellation and failure callbacks are retained after setup.
     */
    void share(const std::vector<selection>& devices, uint16_t usb, uint16_t control,
               const exchange& authenticate, const cancellation& cancelled, failure failed, uint64_t storage_registry = 0) {
        require(KB_EXPORT);
        try {
            if (!authenticate || !cancelled || !usb || !control) { throw error(KB_INVALID); }
            if (cancelled()) { throw error(KB_CANCELLED); }
            const auto local = prepare_export(devices, cancelled, storage_registry);
            if (cancelled()) { throw error(KB_CANCELLED); }
            const auto peer = authenticate(local);
            if (cancelled()) { throw error(KB_CANCELLED); }
            start_export(peer, usb, control, cancelled, std::move(failed));
        } catch (...) {
            close();
            throw;
        }
    }

    /**
     * @brief Serve a paired peer until cancellation. Only start attaching after
     * the caller successfully publishes the local identity. No callback is retained.
     * A device event reports KB_OK for attachment or a nonfatal SDK error.
     */
    void serve(const std::string& peer, const std::string& address, uint16_t usb, uint16_t control,
               const publish& ready, const cancellation& cancelled, const device_event& event = {}) {
        require(KB_IMPORT);
        try {
            if (!loader_.poll_) { throw error(KB_VERSION); }
            if (!ready || !cancelled) { throw error(KB_INVALID); }
            const auto local = begin_import(peer, address, usb, control, cancelled);
            if (cancelled()) { throw error(KB_CANCELLED); }
            if (ready(local)) { maintain(cancelled, {}, event); }
        } catch (...) {
            close();
            throw;
        }
        client::check(close());
    }

    /** @brief Return a JSON array of local devices for display. */
    std::string devices() { require(KB_INVENTORY); return execute(R"({"operation":"devices"})"); }
    /** @brief Check the current device instance against SDK forwarding policy. */
    bool can_forward(uint64_t registry) {
        require(KB_INVENTORY);
        return execute(R"({"operation":"inspect","registry":")" + std::to_string(registry) + R"("})") == "true";
    }

    /** @brief Read-only eligibility for a separate, explicitly approved storage workflow. */
    bool storage_candidate(uint64_t registry) {
        require(KB_INVENTORY);
        return execute(R"({"operation":"inspect_storage","registry":")" + std::to_string(registry) + R"("})") == "true";
    }

    /** @brief Bind an optional one-time approval to the exact live storage registry.
     * Pass zero unless the user has explicitly authorized clean unmount and sharing
     * with this peer. Never save this approval or reuse it for a new session.
     */
    std::string prepare_export(const std::vector<selection>& devices, const cancellation& cancelled = {},
                               uint64_t storage_registry = 0) {
        require(KB_EXPORT);
        if (devices.empty() || devices.size() > KB_MAX_ACTIVITY_DEVICES) { throw error(KB_INVALID); }
        std::string request = R"({"operation":"prepare","devices":[)";
        for (const auto& d : devices) {
            if (request.back() != '[') { request += ','; }
            request += R"({"id":")" + std::to_string(d.id) + R"(","vendor":)" + std::to_string(d.vendor)
                + R"(,"product":)" + std::to_string(d.product) + "}";
        }
        request += ']';
        if (storage_registry) {
            request += R"(,"storage_registry":")" + std::to_string(storage_registry) + '"';
        }
        return execute(request + "}", cancelled);
    }

    /** @brief Grant the authenticated peer access and renew until close or cancellation. */
    void start_export(const std::string& peer, uint16_t usb, uint16_t control,
                      cancellation cancelled, failure failed) {
        require(KB_EXPORT);
        begin(peer, "0.0.0.0", usb, control, cancelled);
        try {
            worker_ = std::thread([this, cancelled = std::move(cancelled), failed = std::move(failed)] {
                uint16_t code = KB_OK;
                try {
                    maintain(cancelled, {});
                } catch (const error& e) { code = e.code; }
                catch (...) { code = KB_INTERNAL; }
                const auto cleanup = loader_.close();
                if (code == KB_OK || code == KB_CANCELLED) { code = cleanup; }
                if (code && failed) {
                    try { failed(code); } catch (...) { /* No exception may escape the worker. */ }
                }
            });
        } catch (...) {
            close();
            throw error(KB_UNAVAILABLE);
        }
    }

    /** @brief Reserve an importer for a numeric, authenticated stream peer. Return our identity. */
    std::string begin_import(const std::string& peer, const std::string& address,
                             uint16_t usb, uint16_t control, const cancellation& cancelled) {
        require(KB_IMPORT);
        return begin(peer, address, usb, control, cancelled);
    }

    /** @brief Discover, attach and renew until revoked. Report only changed, redacted status. */
    void run_import(const cancellation& cancelled, const observation& changed = {}) {
        require(KB_IMPORT);
        if (!cancelled) { throw error(KB_STATE); }
        try {
            maintain(cancelled, changed);
        } catch (const error& e) {
            client::check(close());
            if (e.code != KB_CANCELLED) { throw; }
            return;
        } catch (...) {
            close();
            throw;
        }
        client::check(close());
    }

private:
    static constexpr auto poll_interval = std::chrono::seconds(2);
    static constexpr auto cancellation_interval = std::chrono::milliseconds(100);

    void require(KbRole role) const {
        if (role != role_ || worker_.joinable() || !loader_.handle_) { throw error(KB_STATE); }
    }

    void maintain(const cancellation& cancelled, const observation& changed, const device_event& event = {}) {
        const cancellation done = [&] { return stopping_ || (cancelled && cancelled()); };
        std::string previous = "[]";
        while (!done()) {
            if (event) {
                struct callbacks {
                    const cancellation& done;
                    const device_event& notify;
                    bool failed;
                } state{done, event, false};
                const auto probe = [](void* ptr) noexcept -> uint8_t {
                    try { return static_cast<callbacks*>(ptr)->done(); }
                    catch (...) { return 1; }
                };
                const auto report = [](void* ptr, uint16_t code) noexcept {
                    auto& cb = *static_cast<callbacks*>(ptr);
                    try { cb.notify(static_cast<KbStatus>(code)); }
                    catch (...) { cb.failed = true; }
                };
                const auto code = loader_.poll_(loader_.handle_, probe, report, &state);
                if (state.failed) { throw error(KB_INTERNAL); }
                if (code == KB_CANCELLED) { return; }
                client::check(code);
            } else {
                auto status = execute(R"({"operation":"poll"})", done);
                if (changed && status != previous) {
                    changed(status);
                    previous = std::move(status);
                }
            }
            const auto next = std::chrono::steady_clock::now() + poll_interval;
            while (std::chrono::steady_clock::now() < next) {
                if (done()) { return; }
                std::this_thread::sleep_for(cancellation_interval);
            }
        }
    }

    std::string begin(const std::string& peer, const std::string& address, uint16_t usb,
                      uint16_t control, const cancellation& cancelled) {
        // Only a fully decoded identity and literal IP characters enter the envelope.
        if (!valid_identity(peer) || address.size() > max_address_length ||
            address.find_first_not_of("0123456789abcdefABCDEF:.") != std::string::npos) {
            throw error(KB_INVALID);
        }
        return execute(R"({"operation":"begin","peer":)" + peer + R"(,"address":")" + address
            + R"(","usb":)" + std::to_string(usb) + R"(,"control":)" + std::to_string(control) + "}", cancelled);
    }

    std::string execute(const std::string& input, const cancellation& cancelled = {}) {
        if (!loader_.handle_) { throw error(KB_STATE); }
        KbBuffer* buffer = nullptr;
        auto code = loader_.execute_(loader_.handle_, KB_APPLICATION_VERSION, client::bytes(input), input.size(),
            client::probe, const_cast<cancellation*>(&cancelled), &buffer);
        return loader_.response(code, buffer);
    }

    // Longest IPv6 literal with an embedded dotted IPv4 address.
    static constexpr size_t max_address_length = sizeof("ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255") - 1;
    KbRole role_ = KB_INVENTORY;
    client loader_;
    std::atomic<bool> stopping_{false};
    std::thread worker_;
};
} // namespace knightbus::sdk
