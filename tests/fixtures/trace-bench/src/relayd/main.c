/* relayd SCENARIO: run one built-in scenario against a fresh store. */
#include <stdio.h>

#include "metrics.h"
#include "relayd.h"
#include "vault.h"

int main(int argc, char **argv)
{
    struct relay_ctx ctx = {0};
    int rc;

    install_crash_reporter();
    if (argc != 2) {
        fprintf(stderr, "usage: relayd SCENARIO\n");
        return 64;
    }
    metrics_init("relayd");
    ctx.vault = vault_open("relay", 6);
    if (ctx.vault == NULL) {
        log_event(LOG_ERROR, "relayd: cannot open the store");
        return 70;
    }
    rc = run_scenario(&ctx, argv[1]);
    log_event(LOG_INFO, "relayd: %u accepted, %u rejected, exit %d", ctx.accepted, ctx.rejected, rc);
    vault_close(ctx.vault);
    metrics_flush();
    return rc;
}
