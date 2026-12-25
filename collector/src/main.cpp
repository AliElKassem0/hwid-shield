#include "collector.h"
#include "types.h"

#include <cstdio>
#include <cstring>
#include <string>

namespace {

void print_field(const char* label, const hwid::TimedValue& tv) {
    std::printf("  %-20s: %s\n", label,
        tv.value.empty() ? "(failed)" : tv.value.c_str());
    std::printf("  %-20s  (%.1f us)\n", "", tv.microseconds);
}

} // anonymous namespace

int main(int argc, char* argv[]) {
    std::string output_path = "hwid_output.json";
    bool batch_mode = false;

    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--output") == 0 && i + 1 < argc) {
            output_path = argv[++i];
        } else if (std::strcmp(argv[i], "--batch") == 0) {
            batch_mode = true;
        }
    }

    auto data = hwid::collect_all();
    auto hash = hwid::composite_hash(data);

    std::printf("=== HWID Shield - Collector ===\n\n");

    print_field("Disk Serial",    data.disk_serial);
    print_field("BIOS UUID",      data.bios_uuid);
    print_field("CPU ID",         data.cpu_id);
    print_field("MAC Addresses",  data.mac_addresses);
    print_field("GPU Info",       data.gpu_info);
    print_field("Monitor EDID",   data.monitor_edid);
    print_field("RAM Serials",    data.ram_serials);
    print_field("NTFS Timestamp", data.ntfs_timestamp);
    print_field("Install Date",   data.install_date);
    print_field("Reg History",    data.registry_history);

    std::printf("\n  Composite Hash     : %s\n",
        hash.empty() ? "(hash failed)" : hash.c_str());

    auto json = hwid::serialize_json(data, hash);
    if (hwid::write_json_file(json, output_path)) {
        std::printf("\nJSON written to %s\n", output_path.c_str());
    } else {
        std::fprintf(stderr, "Failed to write %s\n", output_path.c_str());
    }

    if (!batch_mode) {
        std::printf("\nPress Enter to exit...");
        std::getchar();
    }
    return 0;
}
