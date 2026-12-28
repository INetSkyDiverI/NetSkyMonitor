#pragma once

#include <stdbool.h>
#include <stddef.h>

// Returns true and writes interface name (e.g., "enp3s0") if a default route exists.
bool get_default_interface(char* ifname_out, size_t ifname_sz);

// Returns true and writes IPv4 address string.
bool get_interface_ipv4(const char* ifname, char* ip_out, size_t ip_sz);

