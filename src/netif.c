#include "netif.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ifaddrs.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <net/route.h>

static bool interface_has_ipv4(const char* ifname) {
    struct ifaddrs* ifaddr = NULL;
    if (getifaddrs(&ifaddr) != 0) return false;

    bool found = false;
    for (struct ifaddrs* ifa = ifaddr; ifa; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr) continue;
        if (ifa->ifa_addr->sa_family != AF_INET) continue;
        if (strcmp(ifa->ifa_name, ifname) != 0) continue;
        if (!(ifa->ifa_flags & IFF_UP)) continue;
        if (ifa->ifa_flags & IFF_LOOPBACK) continue;
        found = true;
        break;
    }

    freeifaddrs(ifaddr);
    return found;
}

static bool interface_has_carrier(const char* ifname) {
    char path[256];
    snprintf(path, sizeof(path), "/sys/class/net/%s/carrier", ifname);

    FILE* f = fopen(path, "r");
    if (!f) {
        // Some virtual / point-to-point interfaces do not expose "carrier".
        return true;
    }

    char buf[16];
    bool ok = fgets(buf, sizeof(buf), f) && atoi(buf) == 1;
    fclose(f);
    return ok;
}

static bool interface_is_usable_default(const char* ifname) {
    if (!ifname || !ifname[0]) return false;
    if (!interface_has_ipv4(ifname)) return false;
    if (!interface_has_carrier(ifname)) return false;
    return true;
}

// Parse /proc/net/route and select the best default route bound to an
// interface that is actually up and has IPv4 connectivity.
bool get_default_interface(char* ifname_out, size_t ifname_sz) {
    FILE* f = fopen("/proc/net/route", "r");
    if (!f) return false;

    char line[256];
    char best_ifname[IFNAMSIZ] = {0};
    unsigned long best_metric = ULONG_MAX;
    bool best_has_gateway = false;

    // skip header
    if (!fgets(line, sizeof(line), f)) { fclose(f); return false; }

    while (fgets(line, sizeof(line), f)) {
        char ifname[IFNAMSIZ];
        unsigned long dest = 0, gateway = 0, metric = 0;
        unsigned int flags = 0;
        int n = sscanf(line, "%15s %lx %lx %x %*d %*d %lu",
                       ifname, &dest, &gateway, &flags, &metric);
        if (n < 5) continue;

        if (dest != 0) continue;
        if (!(flags & RTF_UP)) continue;
        if (!interface_is_usable_default(ifname)) continue;

        bool has_gateway = (flags & RTF_GATEWAY) != 0 && gateway != 0;
        if (!best_ifname[0] ||
            (has_gateway && !best_has_gateway) ||
            (has_gateway == best_has_gateway && metric < best_metric)) {
            snprintf(best_ifname, sizeof(best_ifname), "%s", ifname);
            best_metric = metric;
            best_has_gateway = has_gateway;
        }
    }
    fclose(f);

    if (!best_ifname[0]) return false;
    snprintf(ifname_out, ifname_sz, "%s", best_ifname);
    return true;
}

bool get_interface_ipv4(const char* ifname, char* ip_out, size_t ip_sz) {
    struct ifaddrs* ifaddr = NULL;
    if (getifaddrs(&ifaddr) != 0) return false;

    bool found = false;
    for (struct ifaddrs* ifa = ifaddr; ifa; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr) continue;
        if (ifa->ifa_addr->sa_family != AF_INET) continue;
        if (strcmp(ifa->ifa_name, ifname) != 0) continue;

        char buf[INET_ADDRSTRLEN];
        struct sockaddr_in* sa = (struct sockaddr_in*)ifa->ifa_addr;
        if (!inet_ntop(AF_INET, &sa->sin_addr, buf, sizeof(buf))) continue;

        snprintf(ip_out, ip_sz, "%s", buf);
        found = true;
        break;
    }

    freeifaddrs(ifaddr);
    return found;
}
