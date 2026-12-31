#pragma once

#include "kerlico/dns/dns.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>

namespace kerlico::vless_detail {

// Use the landing or REALITY target resolver supplied by the caller.
// A successful call transfers the connected descriptor to the caller.
int dial_tcp_endpoint(const std::string& raw_host, uint16_t port,
                      const std::shared_ptr<DnsResolver>& resolver,
                      int timeout_ms = 10'000);

bool write_all_fd(int fd, const uint8_t* data, size_t length);
void configure_tcp_socket(int fd);
std::string strip_brackets(const std::string& host);
std::string ascii_lower(std::string s);
bool is_vision_flow_name(const std::string& flow);
uint32_t unix_now();

}  // namespace kerlico::vless_detail
