#include <stdio.h>
#include <seccomp.h>
#include <errno.h>

#include "../runner.h"

/*
 * Java used to run without any seccomp filter (the JVM needs too many syscalls for a
 * whitelist), so a submission could open network connections: reach the local Redis
 * or send its test input to an outside server. This filter allows everything except
 * creating sockets. The filter is inherited by any process the program starts, so a
 * forked shell cannot open sockets either.
 */
int java_seccomp_rules(struct config *_config) {
    scmp_filter_ctx ctx = seccomp_init(SCMP_ACT_ALLOW);
    if (!ctx) {
        return LOAD_SECCOMP_FAILED;
    }
    // EACCES instead of KILL: the JVM reports an exception and the verdict is Runtime Error
    if (seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EACCES), SCMP_SYS(socket), 0) != 0) {
        return LOAD_SECCOMP_FAILED;
    }
    if (seccomp_load(ctx) != 0) {
        return LOAD_SECCOMP_FAILED;
    }
    seccomp_release(ctx);
    return 0;
}
