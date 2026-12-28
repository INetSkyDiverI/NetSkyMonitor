#pragma once

#include <time.h>
#include <stddef.h>

// ISO-like local time with numeric tz offset: YYYY-MM-DD HH:MM:SS +0100
void fmt_local_time(time_t t, char* out, size_t out_sz);

// resolve reverse DNS if possible; returns 0 on success
int reverse_dns(const char* ip, char* out, size_t out_sz);

// Best-effort public IP fetch via plain HTTP (api.ipify.org). Returns 0 on success.
int get_public_ip(char* out, size_t out_sz);

