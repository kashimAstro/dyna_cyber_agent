#include "core/logger.h"

#include <spdlog/sinks/basic_file_sink.h>
#include <spdlog/sinks/stdout_color_sinks.h>
#include <spdlog/spdlog.h>

#include <chrono>
#include <memory>
#include <vector>

namespace agent::logger {

void init(const std::string& level, const std::string& file) {
  std::vector<spdlog::sink_ptr> sinks;
  sinks.push_back(std::make_shared<spdlog::sinks::stderr_color_sink_mt>());
  if (!file.empty()) {
    sinks.push_back(std::make_shared<spdlog::sinks::basic_file_sink_mt>(file));
  }
  auto lg = std::make_shared<spdlog::logger>("agent", sinks.begin(), sinks.end());
  lg->set_pattern("%Y-%m-%dT%H:%M:%S.%e [%^%l%$] %v");
  lg->set_level(spdlog::level::from_str(level));
  // The file sink is buffered: without a flush the last lines sit in memory, and a tail/logrotate/kill shows a half line.
  // Every line from info up is written at once (the agent logs little), the rest at most one second later.
  lg->flush_on(spdlog::level::info);
  spdlog::set_default_logger(std::move(lg));
  spdlog::flush_every(std::chrono::seconds(1));
}

}  // namespace agent::logger
