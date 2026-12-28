#include "util.h"

#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/types.h>

void fmt_local_time(time_t t, char* out, size_t out_sz) {
    struct tm lt;
    localtime_r(&t, &lt);
    char buf[64];
    // "YYYY-MM-DD HH:MM:SS +0100"
    strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S %z", &lt);
    snprintf(out, out_sz, "%s", buf);
}

int reverse_dns(const char* ip, char* out, size_t out_sz) {
    out[0] = '\0';
    struct sockaddr_storage ss;
    memset(&ss, 0, sizeof(ss));

    struct sockaddr_in* sa = (struct sockaddr_in*)&ss;
    sa->sin_family = AF_INET;
    if (inet_pton(AF_INET, ip, &sa->sin_addr) != 1) return -1;

    char host[NI_MAXHOST];
    int r = getnameinfo((struct sockaddr*)sa, sizeof(*sa), host, sizeof(host), NULL, 0, NI_NAMEREQD);
    if (r != 0) return -1;
    snprintf(out, out_sz, "%s", host);
    return 0;
}

static int set_sock_timeout(int fd, int ms) {
    struct timeval tv;
    tv.tv_sec = ms / 1000;
    tv.tv_usec = (ms % 1000) * 1000;
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) != 0) return -1;
    if (setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) != 0) return -1;
    return 0;
}

int get_public_ip(char* out, size_t out_sz) {
    if (!out || out_sz == 0) return -1;
    out[0] = '\0';

    const char* host = "api.ipify.org";
    const char* port = "80";

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    struct addrinfo* res = NULL;
    if (getaddrinfo(host, port, &hints, &res) != 0) return -1;

    int fd = -1;
    for (struct addrinfo* ai = res; ai; ai = ai->ai_next) {
        fd = (int)socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) continue;
        (void)set_sock_timeout(fd, 1500);
        if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0) return -1;

    const char* req = "GET /?format=text HTTP/1.1\r\nHost: api.ipify.org\r\nConnection: close\r\nUser-Agent: NetSkyMonitor\r\n\r\n";
    ssize_t sent = send(fd, req, (int)strlen(req), 0);
    if (sent <= 0) { close(fd); return -1; }

    char buf[2048];
    ssize_t n = recv(fd, buf, sizeof(buf) - 1, 0);
    close(fd);
    if (n <= 0) return -1;
    buf[n] = '\0';

    // Parse body after header\r\n\r\n
    const char* body = strstr(buf, "\r\n\r\n");
    body = body ? (body + 4) : buf;

    // Trim to first whitespace
    size_t i = 0;
    while (body[i] && body[i] != '\r' && body[i] != '\n' && body[i] != ' ' && body[i] != '\t') i++;
    if (i == 0) return -1;

    if (i >= out_sz) i = out_sz - 1;
    memcpy(out, body, i);
    out[i] = '\0';
    return 0;
}
