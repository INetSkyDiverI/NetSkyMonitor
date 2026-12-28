// Exercise private log parsers without starting any capture or log threads.
#include <assert.h>
#ifdef TEST_SSH
#include "../src/ssh_monitor.c"
#else
#include "../src/apache_monitor.c"
#endif

int main(int argc, char **argv) {
    assert(argc == 2);
    app_options_t options = {.log_level=LOG_MEDIUM, .ssh_bruteforce=true, .apache_http_flood=true};
    mon_state_t *st = calloc(1,sizeof(*st));
    assert(st);
    st->ctx.opts = &options;
    st->ctx.logger = logger_create(argv[1]);
    assert(st->ctx.logger);
#ifdef TEST_SSH
    for (int i=0; i<30; i++) {
        char line[256];
        snprintf(line,sizeof(line),"sshd[42]: Disconnected from 192.0.2.%d port 22 [preauth]",i+1);
        process_line(st,line,1000);
    }
    for (int i=0; i<12; i++) {
        char line[256];
        snprintf(line,sizeof(line),"sshd[42]: Failed password for demo from 192.0.2.%d port 1234 ssh2",i+1);
        process_line(st,line,1100);
    }
#else
    ip_bucket_t *b = get_bucket(st,"192.0.2.1",1000);
    check_sensitive(st,b,"GET","/public/example.env",200,1000);
    check_sensitive(st,b,"GET","/.env",302,1000);
    check_sensitive(st,b,"GET","/.env",404,1000);
    check_sensitive(st,b,"GET","/.env",404,1001);
    check_sensitive(st,b,"GET","/.env",403,1002);
    check_sensitive(st,b,"GET","/backup.sql?secret=x",206,1003);
    check_sensitive(st,b,"GET","/backup.sql",206,1004);
#endif
    logger_destroy(st->ctx.logger);
    free(st);
    return 0;
}
