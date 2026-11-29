/*
 * sc_config.h — load main settings, the proxy chain and direct rules
 * from a simple INI-style file.
 *
 * This replaces the registry/XML backends of the original (abs_config.pas,
 * reg_config.pas, xml_config.pas) with one portable text format. The
 * settings themselves mirror cfg.pas.
 */
#ifndef SC_CONFIG_H
#define SC_CONFIG_H

#include "sc_proxy.h"
#include "sc_direct.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct sc_config {
    /* [main] */
    unsigned log_level;        /* SC_LOG_* bitmask           */
    char     log_file[260];    /* "" => stderr               */
    int      timeout_ms;       /* per-handshake IO timeout   */
    int      resolve_dns;      /* 0 local,1 local+remote,2 remote (informational) */
    int      udp_hack;         /* UDP ASSOCIATE: advertise 0.0.0.0:0 (NAT'd proxies) */

    sc_chain  chain;
    sc_direct direct;
} sc_config;

/* Fill cfg with defaults (empty chain, 10s timeout, warnings only). */
void sc_config_defaults(sc_config *cfg);

/* Load from path. Returns 0 on success, -1 on open/parse error.
 * Unknown keys are ignored with a warning. */
int  sc_config_load(sc_config *cfg, const char *path);

/* Write cfg to path in the same INI format. Returns 0 on success. */
int  sc_config_save(const sc_config *cfg, const char *path);

#ifdef __cplusplus
}
#endif

#endif /* SC_CONFIG_H */
