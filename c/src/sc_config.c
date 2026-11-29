/*
 * sc_config.c — INI-style configuration loader.
 *
 * Format (sections are line-ordered; [proxy] may repeat, each one adds a hop):
 *
 *   [main]
 *   log_level   = 0x4          ; SC_LOG_* bitmask (hex or decimal)
 *   log_file    = sockcap.log  ; empty => stderr
 *   timeout_ms  = 10000
 *   resolve_dns = 2
 *
 *   [proxy]
 *   server   = 127.0.0.1
 *   port     = 1080
 *   version  = 5               ; 1=HTTP 4=SOCKS4 5=SOCKS5
 *   in_use   = 1
 *   auth     = 1
 *   login    = user
 *   password = secret
 *   ident    =                 ; SOCKS4 user id
 *
 *   [direct]
 *   addr = 192.168.0.0/16
 *   addr = 10.0.0.0/8
 *   port = 445
 */
#include "sc_config.h"
#include "sc_log.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <ctype.h>

enum { SEC_NONE, SEC_MAIN, SEC_PROXY, SEC_DIRECT };

static char *trim(char *s)
{
    char *e;
    while (*s && isspace((unsigned char)*s)) s++;
    if (*s == '\0')
        return s;
    e = s + strlen(s) - 1;
    while (e > s && isspace((unsigned char)*e)) *e-- = '\0';
    return s;
}

static long parse_num(const char *v)
{
    /* strtol with base 0 handles 0x.. and decimal. */
    return strtol(v, NULL, 0);
}

void sc_config_defaults(sc_config *cfg)
{
    if (!cfg)
        return;
    memset(cfg, 0, sizeof(*cfg));
    cfg->log_level  = SC_LOG_WARN;
    cfg->log_file[0] = '\0';
    cfg->timeout_ms = 10000;
    cfg->resolve_dns = 2;
    sc_chain_init(&cfg->chain);
    sc_direct_init(&cfg->direct);
}

static void begin_proxy(sc_proxy_item *px)
{
    memset(px, 0, sizeof(*px));
    px->port    = 1080;
    px->version = SC_PROXY_SOCKS5;
    px->in_use  = 1;
}

int sc_config_load(sc_config *cfg, const char *path)
{
    FILE *fp;
    char line[1024];
    int section = SEC_NONE;
    sc_proxy_item cur;
    int have_proxy = 0;

    if (!cfg || !path)
        return -1;

    sc_config_defaults(cfg);
    begin_proxy(&cur);

    fp = fopen(path, "r");
    if (!fp) {
        sc_log(SC_LOG_WARN, "sc_config_load: cannot open '%s'", path);
        return -1;
    }

    while (fgets(line, sizeof(line), fp)) {
        char *s = trim(line);
        char *eq;

        if (*s == '\0' || *s == ';' || *s == '#')
            continue;

        if (*s == '[') {
            char *end = strchr(s, ']');
            if (end) *end = '\0';
            s++;

            /* Starting a new section flushes a pending proxy block. */
            if (section == SEC_PROXY && have_proxy) {
                sc_chain_add(&cfg->chain, &cur);
                have_proxy = 0;
            }

            if      (strcmp(s, "main")   == 0) section = SEC_MAIN;
            else if (strcmp(s, "proxy")  == 0) { section = SEC_PROXY; begin_proxy(&cur); have_proxy = 1; }
            else if (strcmp(s, "direct") == 0) section = SEC_DIRECT;
            else { section = SEC_NONE; sc_log(SC_LOG_WARN, "config: unknown section [%s]", s); }
            continue;
        }

        eq = strchr(s, '=');
        if (!eq) {
            sc_log(SC_LOG_WARN, "config: ignoring line '%s'", s);
            continue;
        }
        *eq = '\0';
        {
            char *key = trim(s);
            char *val = trim(eq + 1);

            switch (section) {
            case SEC_MAIN:
                if      (strcmp(key, "log_level")   == 0) cfg->log_level = (unsigned)parse_num(val);
                else if (strcmp(key, "log_file")    == 0) { strncpy(cfg->log_file, val, sizeof(cfg->log_file) - 1); }
                else if (strcmp(key, "timeout_ms")  == 0) cfg->timeout_ms = (int)parse_num(val);
                else if (strcmp(key, "resolve_dns") == 0) cfg->resolve_dns = (int)parse_num(val);
                else if (strcmp(key, "udp_hack")    == 0) cfg->udp_hack = (int)parse_num(val);
                else sc_log(SC_LOG_WARN, "config[main]: unknown key '%s'", key);
                break;

            case SEC_PROXY:
                have_proxy = 1;
                if      (strcmp(key, "server")   == 0) { strncpy(cur.server, val, sizeof(cur.server) - 1); }
                else if (strcmp(key, "port")     == 0) cur.port    = (int)parse_num(val);
                else if (strcmp(key, "version")  == 0) cur.version = (int)parse_num(val);
                else if (strcmp(key, "in_use")   == 0) cur.in_use  = (int)parse_num(val);
                else if (strcmp(key, "auth")     == 0) cur.auth    = (int)parse_num(val);
                else if (strcmp(key, "login")    == 0) { strncpy(cur.login, val, sizeof(cur.login) - 1); }
                else if (strcmp(key, "password") == 0) { strncpy(cur.password, val, sizeof(cur.password) - 1); }
                else if (strcmp(key, "ident")    == 0) { strncpy(cur.ident, val, sizeof(cur.ident) - 1); }
                else if (strcmp(key, "auth_ntlm") == 0) cur.ntlm = (int)parse_num(val);
                else if (strcmp(key, "domain")   == 0) { strncpy(cur.domain, val, sizeof(cur.domain) - 1); }
                else sc_log(SC_LOG_WARN, "config[proxy]: unknown key '%s'", key);
                break;

            case SEC_DIRECT:
                if      (strcmp(key, "addr") == 0) sc_direct_add_addr(&cfg->direct, val);
                else if (strcmp(key, "port") == 0) sc_direct_add_port(&cfg->direct, (uint16_t)parse_num(val));
                else sc_log(SC_LOG_WARN, "config[direct]: unknown key '%s'", key);
                break;

            default:
                sc_log(SC_LOG_WARN, "config: key '%s' outside any section", key);
                break;
            }
        }
    }

    /* Flush a trailing [proxy] block. */
    if (section == SEC_PROXY && have_proxy)
        sc_chain_add(&cfg->chain, &cur);

    fclose(fp);

    sc_log(SC_LOG_FREECAP, "config loaded: %d proxy hop(s), %d direct addr, %d direct port",
           cfg->chain.count, cfg->direct.addr_count, cfg->direct.port_count);
    return 0;
}

int sc_config_save(const sc_config *cfg, const char *path)
{
    FILE *fp;
    int i;

    if (!cfg || !path)
        return -1;
    fp = fopen(path, "w");
    if (!fp) {
        sc_log(SC_LOG_WARN, "sc_config_save: cannot write '%s'", path);
        return -1;
    }

    fprintf(fp, "# SockCap configuration (written by SockCap)\n\n");
    fprintf(fp, "[main]\n");
    fprintf(fp, "log_level   = 0x%X\n", cfg->log_level);
    fprintf(fp, "log_file    = %s\n", cfg->log_file);
    fprintf(fp, "timeout_ms  = %d\n", cfg->timeout_ms);
    fprintf(fp, "resolve_dns = %d\n", cfg->resolve_dns);
    fprintf(fp, "udp_hack    = %d\n\n", cfg->udp_hack);

    for (i = 0; i < cfg->chain.count; ++i) {
        const sc_proxy_item *p = &cfg->chain.items[i];
        fprintf(fp, "[proxy]\n");
        fprintf(fp, "server    = %s\n", p->server);
        fprintf(fp, "port      = %d\n", p->port);
        fprintf(fp, "version   = %d\n", p->version);
        fprintf(fp, "in_use    = %d\n", p->in_use);
        fprintf(fp, "auth      = %d\n", p->auth);
        fprintf(fp, "login     = %s\n", p->login);
        fprintf(fp, "password  = %s\n", p->password);
        fprintf(fp, "ident     = %s\n", p->ident);
        fprintf(fp, "auth_ntlm = %d\n", p->ntlm);
        fprintf(fp, "domain    = %s\n\n", p->domain);
    }

    if (cfg->direct.addr_count || cfg->direct.port_count) {
        char ipbuf[32];
        fprintf(fp, "[direct]\n");
        for (i = 0; i < cfg->direct.addr_count; ++i) {
            /* Reconstruct a.b.c.d or a.b.c.d/bits from stored base+mask. */
            unsigned mask = ntohl(cfg->direct.addr[i].mask_net);
            int bits = 0;                 /* prefix length = leading one-bits */
            while (mask & 0x80000000u) { bits++; mask <<= 1; }
            sc_ip_str(cfg->direct.addr[i].addr_net, ipbuf, sizeof(ipbuf));
            if (bits == 32)
                fprintf(fp, "addr = %s\n", ipbuf);
            else
                fprintf(fp, "addr = %s/%d\n", ipbuf, bits);
        }
        for (i = 0; i < cfg->direct.port_count; ++i)
            fprintf(fp, "port = %u\n", (unsigned)cfg->direct.port[i]);
    }

    fclose(fp);
    return 0;
}
