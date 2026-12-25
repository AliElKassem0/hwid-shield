#include "test_runner.h"
#include "report.h"
#include "html_report.h"
#include "server.h"

#include "collector.h"
#include "detector.h"
#include "timing_checks.h"
#include "cross_reference.h"
#include "registry_analyzer.h"
#include "integrity_scanner.h"
#include "module_scanner.h"
#include "scoring.h"
#include "spoof_profiles.h"

#include <cstdio>
#include <cstring>
#include <ctime>
#include <fstream>
#include <sstream>
#include <string>

namespace {

void print_usage() {
    std::printf(
        "hwid-shield - Anti-cheat HWID fingerprinting toolkit\n\n"
        "Usage:\n"
        "  hwid-shield collect [--output <file>]\n"
        "  hwid-shield detect  [<json_file>]\n"
        "  hwid-shield test    [--spoof <targets>] [--profile <n>]\n"
        "  hwid-shield profiles\n\n"
        "Commands:\n"
        "  collect    Collect hardware identifiers and save to JSON\n"
        "  detect     Analyze collector JSON output for spoofing\n"
        "  test       Run before/after spoof comparison\n"
        "  profiles   List available spoof profiles\n\n"
        "Test targets: disk,bios,mac,gpu,monitor,ram,ntfs,install,registry,all\n"
    );
}

int cmd_collect(int argc, char* argv[]) {
    std::string output = "hwid_output.json";

    for (int i = 0; i < argc; ++i) {
        if (std::strcmp(argv[i], "--output") == 0 && i + 1 < argc) {
            output = argv[++i];
        }
    }

    std::printf("=== HWID Shield - Collect ===\n\n");
    auto data = hwid::collect_all();
    auto hash = hwid::composite_hash(data);

    auto json = hwid::serialize_json(data, hash);
    if (hwid::write_json_file(json, output)) {
        std::printf("Written to %s\n", output.c_str());
    } else {
        std::fprintf(stderr, "Failed to write %s\n", output.c_str());
        return 1;
    }

    std::printf("Composite hash: %s\n", hash.c_str());
    return 0;
}

int cmd_detect(int argc, char* argv[]) {
    std::string json_path = "hwid_output.json";
    if (argc > 0) json_path = argv[0];

    std::printf("=== HWID Shield - Detect ===\n\n");
    std::printf("Analyzing: %s\n\n", json_path.c_str());

    auto results = hwid::detect::run_detection(json_path);
    hwid::detect::print_report(results);

    return results.report.verdict == hwid::detect::Verdict::CLEAN ? 0 : 1;
}

int cmd_test(int argc, char* argv[]) {
    hwid::cli::TestConfig config;
    config.spoof_disk = config.spoof_bios = config.spoof_mac = config.spoof_gpu = true;
    config.spoof_monitor = config.spoof_ram = config.spoof_ntfs = true;
    config.spoof_install = config.spoof_registry = true;

    for (int i = 0; i < argc; ++i) {
        if (std::strcmp(argv[i], "--spoof") == 0 && i + 1 < argc) {
            ++i;
            std::string targets = argv[i];
            config.spoof_disk = config.spoof_bios = config.spoof_mac = config.spoof_gpu = false;
            config.spoof_monitor = config.spoof_ram = config.spoof_ntfs = false;
            config.spoof_install = config.spoof_registry = false;
            if (targets.find("all") != std::string::npos) {
                config.spoof_disk = config.spoof_bios = config.spoof_mac = config.spoof_gpu = true;
                config.spoof_monitor = config.spoof_ram = config.spoof_ntfs = true;
                config.spoof_install = config.spoof_registry = true;
            } else {
                if (targets.find("disk")     != std::string::npos) config.spoof_disk = true;
                if (targets.find("bios")     != std::string::npos) config.spoof_bios = true;
                if (targets.find("mac")      != std::string::npos) config.spoof_mac = true;
                if (targets.find("gpu")      != std::string::npos) config.spoof_gpu = true;
                if (targets.find("monitor")  != std::string::npos) config.spoof_monitor = true;
                if (targets.find("ram")      != std::string::npos) config.spoof_ram = true;
                if (targets.find("ntfs")     != std::string::npos) config.spoof_ntfs = true;
                if (targets.find("install")  != std::string::npos) config.spoof_install = true;
                if (targets.find("registry") != std::string::npos) config.spoof_registry = true;
            }
        } else if (std::strcmp(argv[i], "--profile") == 0 && i + 1 < argc) {
            config.profile = static_cast<uint32_t>(std::atoi(argv[++i]));
        }
    }

    const auto& profile = hwid::spoof::get_profile(config.profile);

    std::printf("=== HWID Shield - Red/Blue Test ===\n\n");
    std::printf("  Profile:  %.*s\n",
        static_cast<int>(profile.name.size()), profile.name.data());
    std::printf("  Spoofing:");
    if (config.spoof_disk)     std::printf(" disk");
    if (config.spoof_bios)     std::printf(" bios");
    if (config.spoof_mac)      std::printf(" mac");
    if (config.spoof_gpu)      std::printf(" gpu");
    if (config.spoof_monitor)  std::printf(" monitor");
    if (config.spoof_ram)      std::printf(" ram");
    if (config.spoof_ntfs)     std::printf(" ntfs");
    if (config.spoof_install)  std::printf(" install");
    if (config.spoof_registry) std::printf(" registry");
    std::printf("\n\n");

    auto result = hwid::cli::run_test(config);

    if (!result.spoof_succeeded) {
        std::fprintf(stderr, "\nSpoofed collection failed. Check that hwid-collector.exe\n");
        std::fprintf(stderr, "and spoof-dll.dll are in the same directory as hwid-shield.exe.\n");
        return 1;
    }

    hwid::cli::print_comparison(result.baseline_json_path, result.spoofed_json_path);

    // --- Build HTML report data ---
    auto read_json = [](const std::string& path) -> std::string {
        std::ifstream f(path);
        if (!f.is_open()) return {};
        std::ostringstream ss;
        ss << f.rdbuf();
        return ss.str();
    };

    std::string clean_json = read_json(result.baseline_json_path);
    std::string spoof_json = read_json(result.spoofed_json_path);

    auto timing_clean  = hwid::detect::analyze_timings(result.baseline_json_path);
    auto timing_spoof  = hwid::detect::analyze_timings(result.spoofed_json_path);
    auto xref_clean    = hwid::detect::analyze_cross_references(result.baseline_json_path);
    auto xref_spoof    = hwid::detect::analyze_cross_references(result.spoofed_json_path);
    auto reg_report    = hwid::detect::analyze_registry();
    auto integrity     = hwid::detect::scan_code_integrity();
    auto modules       = hwid::detect::scan_modules_and_memory();
    auto score_clean   = hwid::detect::compute_score(timing_clean, xref_clean, reg_report, integrity, modules);
    auto score_spoof   = hwid::detect::compute_score(timing_spoof, xref_spoof, reg_report, integrity, modules);

    auto baseline_data = hwid::collect_all();

    hwid::cli::ReportData report_data;
    report_data.profile_name = std::string(profile.name.data(), profile.name.size());

    if (config.spoof_disk)     report_data.spoofed_targets.push_back("disk");
    if (config.spoof_bios)     report_data.spoofed_targets.push_back("bios");
    if (config.spoof_mac)      report_data.spoofed_targets.push_back("mac");
    if (config.spoof_gpu)      report_data.spoofed_targets.push_back("gpu");
    if (config.spoof_monitor)  report_data.spoofed_targets.push_back("monitor");
    if (config.spoof_ram)      report_data.spoofed_targets.push_back("ram");
    if (config.spoof_ntfs)     report_data.spoofed_targets.push_back("ntfs");
    if (config.spoof_install)  report_data.spoofed_targets.push_back("install");
    if (config.spoof_registry) report_data.spoofed_targets.push_back("registry");

    std::time_t now = std::time(nullptr);
    char time_buf[64];
    std::strftime(time_buf, sizeof(time_buf), "%Y-%m-%dT%H:%M:%S", std::localtime(&now));
    report_data.timestamp = time_buf;

    auto extract_val = [](const std::string& json, const char* field) -> std::string {
        std::string key = "\"";
        key += field;
        key += "\"";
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
        std::string key = "\"";
        key += field;
        key += "\"";
        auto pos = json.find(key);
        if (pos == std::string::npos) return 0.0;
        auto tk = json.find("\"timing_us\"", pos);
        if (tk == std::string::npos) return 0.0;
        auto colon = json.find(':', tk + 11);
        if (colon == std::string::npos) return 0.0;
        return std::atof(json.c_str() + colon + 1);
    };

    struct FieldMap { const char* name; const char* key; };
    FieldMap field_map[] = {
        {"Disk Serial","disk_serial"}, {"BIOS UUID","bios_uuid"},
        {"CPU ID","cpu_id"}, {"MAC Addresses","mac_addresses"},
        {"GPU Info","gpu_info"}, {"Monitor EDID","monitor_edid"},
        {"RAM Serials","ram_serials"}, {"NTFS Timestamp","ntfs_timestamp"},
        {"Install Date","install_date"}, {"Reg History","registry_history"}
    };

    for (const auto& fm : field_map) {
        hwid::cli::IdentifierEntry entry;
        entry.name = fm.name;
        entry.key = fm.key;
        entry.clean_value = extract_val(clean_json, fm.key);
        entry.spoofed_value = extract_val(spoof_json, fm.key);
        entry.clean_us = extract_timing(clean_json, fm.key);
        entry.spoofed_us = extract_timing(spoof_json, fm.key);
        entry.changed = (entry.clean_value != entry.spoofed_value);
        report_data.identifiers.push_back(entry);
    }

    report_data.clean_score = {
        score_clean.timing_score, score_clean.cross_ref_score,
        score_clean.registry_score, score_clean.integrity_score,
        score_clean.module_score, score_clean.total_score,
        hwid::detect::verdict_string(score_clean.verdict)
    };
    report_data.spoofed_score = {
        score_spoof.timing_score, score_spoof.cross_ref_score,
        score_spoof.registry_score, score_spoof.integrity_score,
        score_spoof.module_score, score_spoof.total_score,
        hwid::detect::verdict_string(score_spoof.verdict)
    };

    for (const auto& t : timing_spoof.results) {
        report_data.timing_checks.push_back({
            t.identifier_name, t.measured_us, t.baseline_us,
            t.baseline_us > 0 ? t.measured_us / t.baseline_us : 0.0,
            t.flagged
        });
    }

    for (const auto& x : xref_spoof.results) {
        report_data.cross_ref_checks.push_back({
            x.check_name, x.detail, x.flagged, x.score_contribution
        });
    }

    for (const auto& h : integrity.findings) {
        report_data.integrity_findings.push_back({
            h.dll_name, h.function_name,
            static_cast<uint64_t>(h.address),
            h.iat_modified, h.prologue_patched
        });
    }

    for (const auto& a : modules.anomalies) {
        report_data.module_anomalies.push_back({
            a.description, static_cast<uint64_t>(a.address),
            a.size, a.is_hidden_module, a.is_injected_code
        });
    }

    auto html = hwid::cli::generate_html_report(report_data);
    std::string report_path = "hwid_shield_report.html";
    if (hwid::cli::write_and_open_report(html, report_path)) {
        std::printf("\n  Dashboard opened: %s\n", report_path.c_str());
    } else {
        std::fprintf(stderr, "\n  Failed to write report HTML\n");
    }

    return 0;
}

int cmd_profiles() {
    std::printf("=== Available Spoof Profiles ===\n\n");
    for (size_t i = 0; i < hwid::spoof::profiles.size(); ++i) {
        const auto& p = hwid::spoof::profiles[i];
        std::printf("Profile %zu: %.*s\n",
            i, static_cast<int>(p.name.size()), p.name.data());
        std::printf("  Disk:  %.*s\n",
            static_cast<int>(p.disk_serial.size()), p.disk_serial.data());
        std::printf("  UUID:  %.*s\n",
            static_cast<int>(p.bios_uuid.size()), p.bios_uuid.data());
        std::printf("  MAC:   %02X:%02X:%02X:%02X:%02X:%02X\n",
            p.mac_address[0], p.mac_address[1], p.mac_address[2],
            p.mac_address[3], p.mac_address[4], p.mac_address[5]);
        std::printf("  GPU:   %.*s\n",
            static_cast<int>(p.gpu_device_id.size()), p.gpu_device_id.data());
        std::printf("  EDID:  %.*s\n",
            static_cast<int>(p.monitor_serial.size()), p.monitor_serial.data());
        std::printf("  RAM:   %.*s\n",
            static_cast<int>(p.ram_serial.size()), p.ram_serial.data());
        std::printf("  NTFS:  0x%016llX\n",
            static_cast<unsigned long long>(p.ntfs_volume_serial));
        std::printf("  Date:  %u\n\n", p.install_date);
    }
    return 0;
}

} // anonymous namespace

int main(int argc, char* argv[]) {
    if (argc < 2) {
        hwid::cli::start_server();
        return 0;
    }

    const char* cmd = argv[1];
    int sub_argc = argc - 2;
    char** sub_argv = argv + 2;

    if (std::strcmp(cmd, "app") == 0) {
        uint16_t port = 8080;
        for (int i = 0; i < sub_argc; ++i) {
            if (std::strcmp(sub_argv[i], "--port") == 0 && i + 1 < sub_argc) {
                port = static_cast<uint16_t>(std::atoi(sub_argv[++i]));
            }
        }
        hwid::cli::start_server(port);
        return 0;
    }

    if (std::strcmp(cmd, "collect") == 0)  return cmd_collect(sub_argc, sub_argv);
    if (std::strcmp(cmd, "detect") == 0)   return cmd_detect(sub_argc, sub_argv);
    if (std::strcmp(cmd, "test") == 0)     return cmd_test(sub_argc, sub_argv);
    if (std::strcmp(cmd, "profiles") == 0) return cmd_profiles();

    std::fprintf(stderr, "Unknown command: %s\n\n", cmd);
    print_usage();
    return 1;
}
