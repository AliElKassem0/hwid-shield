#include "server.h"

#include "collector.h"
#include "types.h"
#include "test_runner.h"
#include "html_report.h"
#include "timing_checks.h"
#include "cross_reference.h"
#include "registry_analyzer.h"
#include "integrity_scanner.h"
#include "module_scanner.h"
#include "scoring.h"
#include "spoof_profiles.h"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <shellapi.h>

#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <fstream>
#include <sstream>
#include <string>
#include <array>

#pragma comment(lib, "ws2_32.lib")

namespace hwid::cli {

namespace {

struct HttpRequest {
    std::string method;
    std::string path;
    std::string body;
};

[[nodiscard]] HttpRequest parse_request(const char* raw, int len) {
    HttpRequest req;
    std::string data(raw, static_cast<size_t>(len));

    auto line_end = data.find("\r\n");
    if (line_end == std::string::npos) return req;

    std::string first_line = data.substr(0, line_end);
    auto sp1 = first_line.find(' ');
    if (sp1 == std::string::npos) return req;
    auto sp2 = first_line.find(' ', sp1 + 1);
    if (sp2 == std::string::npos) return req;

    req.method = first_line.substr(0, sp1);
    req.path = first_line.substr(sp1 + 1, sp2 - sp1 - 1);

    auto body_start = data.find("\r\n\r\n");
    if (body_start != std::string::npos) {
        req.body = data.substr(body_start + 4);
    }

    return req;
}

void send_response(SOCKET sock, int status, const char* content_type,
                   const std::string& body) {
    const char* status_text = "OK";
    if (status == 404) status_text = "Not Found";
    if (status == 500) status_text = "Internal Server Error";

    std::string header;
    header += "HTTP/1.1 ";
    header += std::to_string(status);
    header += ' ';
    header += status_text;
    header += "\r\nContent-Type: ";
    header += content_type;
    header += "\r\nContent-Length: ";
    header += std::to_string(body.size());
    header += "\r\nConnection: close\r\n\r\n";

    send(sock, header.c_str(), static_cast<int>(header.size()), 0);
    send(sock, body.c_str(), static_cast<int>(body.size()), 0);
}

[[nodiscard]] std::string esc_json(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n";  break;
            default:   out += c;
        }
    }
    return out;
}

[[nodiscard]] bool json_bool(const std::string& body, const char* key) {
    auto pos = body.find(key);
    if (pos == std::string::npos) return false;
    auto colon = body.find(':', pos);
    if (colon == std::string::npos) return false;
    auto rest = body.substr(colon + 1, 10);
    return rest.find("true") != std::string::npos;
}

[[nodiscard]] int json_int(const std::string& body, const char* key) {
    auto pos = body.find(key);
    if (pos == std::string::npos) return 0;
    auto colon = body.find(':', pos);
    if (colon == std::string::npos) return 0;
    return std::atoi(body.c_str() + colon + 1);
}

[[nodiscard]] std::string read_dashboard_file() {
    std::array<wchar_t, MAX_PATH> buf{};
    GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size()));
    std::wstring path(buf.data());
    auto pos = path.find_last_of(L"\\/");
    if (pos != std::wstring::npos) path.resize(pos + 1);
    path += L"dashboard\\app.html";

    std::string narrow(path.begin(), path.end());
    std::ifstream f(narrow);
    if (!f.is_open()) return {};
    std::ostringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

// --- API Handlers ---

[[nodiscard]] std::string handle_profiles() {
    std::string js = "[";
    for (size_t i = 0; i < spoof::profiles.size(); ++i) {
        if (i) js += ',';
        const auto& p = spoof::profiles[i];
        js += "{\"index\":";
        js += std::to_string(i);
        js += ",\"name\":\"";
        js += esc_json(std::string(p.name.data(), p.name.size()));
        js += "\",\"disk\":\"";
        js += esc_json(std::string(p.disk_serial.data(), p.disk_serial.size()));
        js += "\",\"uuid\":\"";
        js += esc_json(std::string(p.bios_uuid.data(), p.bios_uuid.size()));
        char mac_buf[32];
        std::snprintf(mac_buf, sizeof(mac_buf), "%02X:%02X:%02X:%02X:%02X:%02X",
            p.mac_address[0], p.mac_address[1], p.mac_address[2],
            p.mac_address[3], p.mac_address[4], p.mac_address[5]);
        js += "\",\"mac\":\"";
        js += mac_buf;
        js += "\",\"gpu\":\"";
        js += esc_json(std::string(p.gpu_device_id.data(), p.gpu_device_id.size()));
        js += "\"}";
    }
    js += "]";
    return js;
}

[[nodiscard]] std::string handle_collect() {
    auto data = collect_all();
    auto hash = composite_hash(data);

    struct F { const char* name; const char* key; const TimedValue* tv; };
    F fields[] = {
        {"Disk Serial","disk_serial",&data.disk_serial},
        {"BIOS UUID","bios_uuid",&data.bios_uuid},
        {"CPU ID","cpu_id",&data.cpu_id},
        {"MAC Addresses","mac_addresses",&data.mac_addresses},
        {"GPU Info","gpu_info",&data.gpu_info},
        {"Monitor EDID","monitor_edid",&data.monitor_edid},
        {"RAM Serials","ram_serials",&data.ram_serials},
        {"NTFS Timestamp","ntfs_timestamp",&data.ntfs_timestamp},
        {"Install Date","install_date",&data.install_date},
        {"Reg History","registry_history",&data.registry_history}
    };

    std::string js = "{\"identifiers\":[";
    for (int i = 0; i < 10; ++i) {
        if (i) js += ',';
        js += "{\"name\":\"";
        js += fields[i].name;
        js += "\",\"key\":\"";
        js += fields[i].key;
        js += "\",\"value\":\"";
        js += esc_json(fields[i].tv->value);
        js += "\",\"timing_us\":";
        js += std::to_string(fields[i].tv->microseconds);
        js += "}";
    }
    js += "],\"hash\":\"";
    js += esc_json(hash);
    js += "\"}";
    return js;
}

[[nodiscard]] std::string handle_test(const std::string& body) {
    TestConfig config;
    config.profile = static_cast<uint32_t>(json_int(body, "\"profile\""));
    config.spoof_disk = json_bool(body, "\"spoof_disk\"");
    config.spoof_bios = json_bool(body, "\"spoof_bios\"");
    config.spoof_mac = json_bool(body, "\"spoof_mac\"");
    config.spoof_gpu = json_bool(body, "\"spoof_gpu\"");
    config.spoof_monitor = json_bool(body, "\"spoof_monitor\"");
    config.spoof_ram = json_bool(body, "\"spoof_ram\"");
    config.spoof_ntfs = json_bool(body, "\"spoof_ntfs\"");
    config.spoof_install = json_bool(body, "\"spoof_install\"");
    config.spoof_registry = json_bool(body, "\"spoof_registry\"");

    auto result = run_test(config);

    if (!result.spoof_succeeded) {
        return "{\"error\":\"Spoof test failed. Ensure hwid-collector.exe and spoof-dll.dll are in the same directory.\"}";
    }

    auto read_json = [](const std::string& path) -> std::string {
        std::ifstream f(path);
        if (!f.is_open()) return {};
        std::ostringstream ss;
        ss << f.rdbuf();
        return ss.str();
    };

    std::string clean_json = read_json(result.baseline_json_path);
    std::string spoof_json = read_json(result.spoofed_json_path);

    auto timing_spoof = detect::analyze_timings(result.spoofed_json_path);
    auto xref_spoof = detect::analyze_cross_references(result.spoofed_json_path);
    auto reg_report = detect::analyze_registry();
    auto integrity_report = detect::scan_code_integrity();
    auto module_report = detect::scan_modules_and_memory();

    auto timing_clean = detect::analyze_timings(result.baseline_json_path);
    auto xref_clean = detect::analyze_cross_references(result.baseline_json_path);
    detect::IntegrityReport empty_integrity{};
    detect::ModuleScanReport empty_modules{};

    auto score_clean = detect::compute_score(timing_clean, xref_clean, reg_report,
                                              empty_integrity, empty_modules);
    auto score_spoof = detect::compute_score(timing_spoof, xref_spoof, reg_report,
                                              integrity_report, module_report);

    const auto& profile = spoof::get_profile(config.profile);

    auto extract_val = [](const std::string& json, const char* field) -> std::string {
        std::string key = "\""; key += field; key += "\"";
        auto pos = json.find(key);
        if (pos == std::string::npos) return {};
        auto vk = json.find("\"value\"", pos);
        if (vk == std::string::npos) return {};
        auto colon = json.find(':', vk + 7);
        if (colon == std::string::npos) return {};
        auto q1 = json.find('"', colon + 1);
        if (q1 == std::string::npos) return {};
        auto q2 = json.find('"', q1 + 1);
        if (q2 == std::string::npos) return {};
        return json.substr(q1 + 1, q2 - q1 - 1);
    };

    auto extract_timing = [](const std::string& json, const char* field) -> double {
        std::string key = "\""; key += field; key += "\"";
        auto pos = json.find(key);
        if (pos == std::string::npos) return 0.0;
        auto tk = json.find("\"timing_us\"", pos);
        if (tk == std::string::npos) return 0.0;
        auto colon = json.find(':', tk + 11);
        if (colon == std::string::npos) return 0.0;
        return std::atof(json.c_str() + colon + 1);
    };

    struct FM { const char* name; const char* key; };
    FM field_map[] = {
        {"Disk Serial","disk_serial"},{"BIOS UUID","bios_uuid"},
        {"CPU ID","cpu_id"},{"MAC Addresses","mac_addresses"},
        {"GPU Info","gpu_info"},{"Monitor EDID","monitor_edid"},
        {"RAM Serials","ram_serials"},{"NTFS Timestamp","ntfs_timestamp"},
        {"Install Date","install_date"},{"Reg History","registry_history"}
    };

    std::time_t now = std::time(nullptr);
    char time_buf[64];
    std::strftime(time_buf, sizeof(time_buf), "%Y-%m-%dT%H:%M:%S", std::localtime(&now));

    // Build response JSON
    std::string js = "{";
    js += "\"profile\":\"";
    js += esc_json(std::string(profile.name.data(), profile.name.size()));
    js += "\",\"spoofed_targets\":[";
    auto append_target = [&js](bool& first, const char* name) {
        if (!first) js += ',';
        js += '"'; js += name; js += '"';
        first = false;
    };
    bool first = true;
    if (config.spoof_disk)     append_target(first, "disk");
    if (config.spoof_bios)     append_target(first, "bios");
    if (config.spoof_mac)      append_target(first, "mac");
    if (config.spoof_gpu)      append_target(first, "gpu");
    if (config.spoof_monitor)  append_target(first, "monitor");
    if (config.spoof_ram)      append_target(first, "ram");
    if (config.spoof_ntfs)     append_target(first, "ntfs");
    if (config.spoof_install)  append_target(first, "install");
    if (config.spoof_registry) append_target(first, "registry");
    js += "],\"timestamp\":\"";
    js += time_buf;
    js += "\",\"identifiers\":[";

    for (int i = 0; i < 10; ++i) {
        if (i) js += ',';
        std::string cv = extract_val(clean_json, field_map[i].key);
        std::string sv = extract_val(spoof_json, field_map[i].key);
        double ct = extract_timing(clean_json, field_map[i].key);
        double st = extract_timing(spoof_json, field_map[i].key);
        js += "{\"name\":\""; js += field_map[i].name;
        js += "\",\"key\":\""; js += field_map[i].key;
        js += "\",\"clean\":\""; js += esc_json(cv);
        js += "\",\"spoofed\":\""; js += esc_json(sv);
        js += "\",\"clean_us\":"; js += std::to_string(ct);
        js += ",\"spoofed_us\":"; js += std::to_string(st);
        js += ",\"changed\":"; js += (cv != sv) ? "true" : "false";
        js += "}";
    }

    js += "],\"detection\":{\"clean\":{\"timing\":";
    js += std::to_string(score_clean.timing_score);
    js += ",\"cross_ref\":"; js += std::to_string(score_clean.cross_ref_score);
    js += ",\"registry\":"; js += std::to_string(score_clean.registry_score);
    js += ",\"integrity\":0,\"modules\":0";
    js += ",\"total\":"; js += std::to_string(score_clean.total_score);
    js += ",\"verdict\":\""; js += detect::verdict_string(score_clean.verdict);
    js += "\"},\"spoofed\":{\"timing\":";
    js += std::to_string(score_spoof.timing_score);
    js += ",\"cross_ref\":"; js += std::to_string(score_spoof.cross_ref_score);
    js += ",\"registry\":"; js += std::to_string(score_spoof.registry_score);
    js += ",\"integrity\":"; js += std::to_string(score_spoof.integrity_score);
    js += ",\"modules\":"; js += std::to_string(score_spoof.module_score);
    js += ",\"total\":"; js += std::to_string(score_spoof.total_score);
    js += ",\"verdict\":\""; js += detect::verdict_string(score_spoof.verdict);
    js += "\"}},\"integrity_findings\":[";

    for (size_t i = 0; i < integrity_report.findings.size(); ++i) {
        if (i) js += ',';
        const auto& f = integrity_report.findings[i];
        js += "{\"dll\":\""; js += esc_json(f.dll_name);
        js += "\",\"func\":\""; js += esc_json(f.function_name);
        js += "\",\"iat_hooked\":"; js += f.iat_modified ? "true" : "false";
        js += ",\"inline_hooked\":"; js += f.prologue_patched ? "true" : "false";
        char addr_buf[32];
        std::snprintf(addr_buf, sizeof(addr_buf), "0x%llX",
            static_cast<unsigned long long>(f.address));
        js += ",\"address\":\""; js += addr_buf;
        js += "\"}";
    }

    js += "],\"module_anomalies\":[";
    for (size_t i = 0; i < module_report.anomalies.size(); ++i) {
        if (i) js += ',';
        const auto& a = module_report.anomalies[i];
        char addr_buf[32];
        std::snprintf(addr_buf, sizeof(addr_buf), "0x%llX",
            static_cast<unsigned long long>(a.address));
        js += "{\"description\":\""; js += esc_json(a.description);
        js += "\",\"address\":\""; js += addr_buf;
        js += "\",\"size\":"; js += std::to_string(a.size);
        js += ",\"hidden_module\":"; js += a.is_hidden_module ? "true" : "false";
        js += ",\"injected_code\":"; js += a.is_injected_code ? "true" : "false";
        js += "}";
    }

    js += "],\"timing_checks\":[";

    for (size_t i = 0; i < timing_spoof.results.size(); ++i) {
        if (i) js += ',';
        const auto& t = timing_spoof.results[i];
        double ratio = t.baseline_us > 0 ? t.measured_us / t.baseline_us : 0.0;
        js += "{\"name\":\""; js += esc_json(t.identifier_name);
        js += "\",\"measured\":"; js += std::to_string(t.measured_us);
        js += ",\"baseline\":"; js += std::to_string(t.baseline_us);
        js += ",\"ratio\":"; js += std::to_string(ratio);
        js += ",\"flagged\":"; js += t.flagged ? "true" : "false";
        js += "}";
    }

    js += "],\"cross_ref_checks\":[";
    for (size_t i = 0; i < xref_spoof.results.size(); ++i) {
        if (i) js += ',';
        const auto& x = xref_spoof.results[i];
        js += "{\"name\":\""; js += esc_json(x.check_name);
        js += "\",\"detail\":\""; js += esc_json(x.detail);
        js += "\",\"flagged\":"; js += x.flagged ? "true" : "false";
        js += ",\"score\":"; js += std::to_string(x.score_contribution);
        js += "}";
    }

    js += "]}";
    return js;
}

} // anonymous namespace

void start_server(uint16_t port) {
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        std::fprintf(stderr, "WSAStartup failed\n");
        return;
    }

    SOCKET listen_sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listen_sock == INVALID_SOCKET) {
        std::fprintf(stderr, "Socket creation failed\n");
        WSACleanup();
        return;
    }

    int opt = 1;
    setsockopt(listen_sock, SOL_SOCKET, SO_REUSEADDR,
               reinterpret_cast<const char*>(&opt), sizeof(opt));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);

    if (bind(listen_sock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == SOCKET_ERROR) {
        std::fprintf(stderr, "Bind failed on port %u\n", port);
        closesocket(listen_sock);
        WSACleanup();
        return;
    }

    if (listen(listen_sock, SOMAXCONN) == SOCKET_ERROR) {
        std::fprintf(stderr, "Listen failed\n");
        closesocket(listen_sock);
        WSACleanup();
        return;
    }

    std::printf("HWID Shield server running on http://127.0.0.1:%u\n", port);
    std::printf("Press Ctrl+C to stop.\n\n");

    std::string dashboard = read_dashboard_file();

    wchar_t url[64];
    _snwprintf_s(url, _countof(url), L"http://127.0.0.1:%u", port);
    ShellExecuteW(nullptr, L"open", url, nullptr, nullptr, SW_SHOWNORMAL);

    while (true) {
        SOCKET client = accept(listen_sock, nullptr, nullptr);
        if (client == INVALID_SOCKET) continue;

        std::array<char, 8192> buf{};
        int received = recv(client, buf.data(), static_cast<int>(buf.size()) - 1, 0);
        if (received <= 0) {
            closesocket(client);
            continue;
        }
        buf[static_cast<size_t>(received)] = '\0';

        auto req = parse_request(buf.data(), received);

        if (req.path == "/" || req.path == "/index.html") {
            if (dashboard.empty()) {
                send_response(client, 404, "text/plain",
                    "Dashboard not found. Place app.html in dashboard/ next to the exe.");
            } else {
                send_response(client, 200, "text/html; charset=utf-8", dashboard);
            }
        } else if (req.path == "/api/profiles" && req.method == "GET") {
            auto json = handle_profiles();
            send_response(client, 200, "application/json", json);
        } else if (req.path == "/api/collect" && req.method == "POST") {
            std::printf("  > Collecting hardware identifiers...\n");
            auto json = handle_collect();
            std::printf("  > Collection complete.\n");
            send_response(client, 200, "application/json", json);
        } else if (req.path == "/api/test" && req.method == "POST") {
            std::printf("  > Running spoof test...\n");
            auto json = handle_test(req.body);
            std::printf("  > Test complete.\n");
            send_response(client, 200, "application/json", json);
        } else if (req.path == "/favicon.ico") {
            send_response(client, 404, "text/plain", "");
        } else {
            send_response(client, 404, "text/plain", "Not found");
        }

        closesocket(client);
    }

    closesocket(listen_sock);
    WSACleanup();
}

} // namespace hwid::cli
