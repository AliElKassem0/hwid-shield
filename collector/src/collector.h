#pragma once

#include "types.h"
#include <string>

namespace hwid {

[[nodiscard]] std::string collect_disk_serial();
[[nodiscard]] std::string collect_bios_uuid();
[[nodiscard]] std::string collect_cpu_id();
[[nodiscard]] std::string collect_mac_addresses();
[[nodiscard]] std::string collect_gpu_info();
[[nodiscard]] std::string collect_monitor_edid();
[[nodiscard]] std::string collect_ram_serials();
[[nodiscard]] std::string collect_ntfs_timestamp();
[[nodiscard]] std::string collect_install_date();
[[nodiscard]] std::string collect_registry_history();

[[nodiscard]] HwidData collect_all();
[[nodiscard]] std::string composite_hash(const HwidData& data);
[[nodiscard]] std::string serialize_json(const HwidData& data, const std::string& hash);
[[nodiscard]] bool write_json_file(const std::string& json, const std::string& path);

} // namespace hwid
