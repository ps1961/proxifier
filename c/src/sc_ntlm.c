/*
 * sc_ntlm.c — NTLMv1 messages + MD4/DES crypto.
 * C port of ntlmmsgs.pas and the MD4/DES parts of Encryption.pas.
 *
 * MD4 follows RFC 1320; DES is the standard FIPS-46 block cipher used the NTLM
 * way (7-byte keys expanded to 8 with parity). Both are small, well-known and
 * reimplemented here so the module stays portable (no Windows SSPI/crypto).
 */
#include "sc_ntlm.h"

#include <string.h>

/* ===================== MD4 (RFC 1320) ===================== */

typedef struct { uint32_t a, b, c, d; uint64_t len; unsigned char buf[64]; size_t n; } md4_ctx;

static uint32_t rol32(uint32_t x, int s) { return (x << s) | (x >> (32 - s)); }

static void md4_block(md4_ctx *c, const unsigned char *p)
{
    uint32_t x[16], a = c->a, b = c->b, cc = c->c, d = c->d;
    int i;
    for (i = 0; i < 16; ++i)
        x[i] = (uint32_t)p[i*4] | ((uint32_t)p[i*4+1] << 8) |
               ((uint32_t)p[i*4+2] << 16) | ((uint32_t)p[i*4+3] << 24);
#define F(x,y,z) (((x)&(y))|(~(x)&(z)))
#define G(x,y,z) (((x)&(y))|((x)&(z))|((y)&(z)))
#define H(x,y,z) ((x)^(y)^(z))
#define FF(a,b,c,d,k,s) a = rol32(a + F(b,c,d) + x[k], s)
#define GG(a,b,c,d,k,s) a = rol32(a + G(b,c,d) + x[k] + 0x5a827999u, s)
#define HH(a,b,c,d,k,s) a = rol32(a + H(b,c,d) + x[k] + 0x6ed9eba1u, s)
    FF(a,b,cc,d,0,3); FF(d,a,b,cc,1,7); FF(cc,d,a,b,2,11); FF(b,cc,d,a,3,19);
    FF(a,b,cc,d,4,3); FF(d,a,b,cc,5,7); FF(cc,d,a,b,6,11); FF(b,cc,d,a,7,19);
    FF(a,b,cc,d,8,3); FF(d,a,b,cc,9,7); FF(cc,d,a,b,10,11); FF(b,cc,d,a,11,19);
    FF(a,b,cc,d,12,3); FF(d,a,b,cc,13,7); FF(cc,d,a,b,14,11); FF(b,cc,d,a,15,19);
    GG(a,b,cc,d,0,3); GG(d,a,b,cc,4,5); GG(cc,d,a,b,8,9); GG(b,cc,d,a,12,13);
    GG(a,b,cc,d,1,3); GG(d,a,b,cc,5,5); GG(cc,d,a,b,9,9); GG(b,cc,d,a,13,13);
    GG(a,b,cc,d,2,3); GG(d,a,b,cc,6,5); GG(cc,d,a,b,10,9); GG(b,cc,d,a,14,13);
    GG(a,b,cc,d,3,3); GG(d,a,b,cc,7,5); GG(cc,d,a,b,11,9); GG(b,cc,d,a,15,13);
    HH(a,b,cc,d,0,3); HH(d,a,b,cc,8,9); HH(cc,d,a,b,4,11); HH(b,cc,d,a,12,15);
    HH(a,b,cc,d,2,3); HH(d,a,b,cc,10,9); HH(cc,d,a,b,6,11); HH(b,cc,d,a,14,15);
    HH(a,b,cc,d,1,3); HH(d,a,b,cc,9,9); HH(cc,d,a,b,5,11); HH(b,cc,d,a,13,15);
    HH(a,b,cc,d,3,3); HH(d,a,b,cc,11,9); HH(cc,d,a,b,7,11); HH(b,cc,d,a,15,15);
#undef F
#undef G
#undef H
#undef FF
#undef GG
#undef HH
    c->a += a; c->b += b; c->c += cc; c->d += d;
}

static void md4(const unsigned char *data, size_t len, unsigned char out[16])
{
    md4_ctx c;
    unsigned char pad[72];
    size_t i, padlen;
    uint64_t bits = (uint64_t)len * 8;

    c.a = 0x67452301u; c.b = 0xefcdab89u; c.c = 0x98badcfeu; c.d = 0x10325476u;

    while (len >= 64) { md4_block(&c, data); data += 64; len -= 64; }

    memset(pad, 0, sizeof(pad));
    memcpy(pad, data, len);
    pad[len] = 0x80;
    padlen = (len < 56) ? 56 : 120;
    for (i = 0; i < 8; ++i)
        pad[padlen + i] = (unsigned char)(bits >> (8 * i));

    md4_block(&c, pad);
    if (padlen == 120)
        md4_block(&c, pad + 64);

    for (i = 0; i < 4; ++i) {
        out[i]      = (unsigned char)(c.a >> (8*i));
        out[i + 4]  = (unsigned char)(c.b >> (8*i));
        out[i + 8]  = (unsigned char)(c.c >> (8*i));
        out[i + 12] = (unsigned char)(c.d >> (8*i));
    }
}

/* ===================== DES (FIPS-46), ECB single block ===================== */

static const unsigned char IP[64] = {
 58,50,42,34,26,18,10,2,60,52,44,36,28,20,12,4,62,54,46,38,30,22,14,6,
 64,56,48,40,32,24,16,8,57,49,41,33,25,17,9,1,59,51,43,35,27,19,11,3,
 61,53,45,37,29,21,13,5,63,55,47,39,31,23,15,7 };
static const unsigned char FP[64] = {
 40,8,48,16,56,24,64,32,39,7,47,15,55,23,63,31,38,6,46,14,54,22,62,30,
 37,5,45,13,53,21,61,29,36,4,44,12,52,20,60,28,35,3,43,11,51,19,59,27,
 34,2,42,10,50,18,58,26,33,1,41,9,49,17,57,25 };
static const unsigned char E[48] = {
 32,1,2,3,4,5,4,5,6,7,8,9,8,9,10,11,12,13,12,13,14,15,16,17,
 16,17,18,19,20,21,20,21,22,23,24,25,24,25,26,27,28,29,28,29,30,31,32,1 };
static const unsigned char P[32] = {
 16,7,20,21,29,12,28,17,1,15,23,26,5,18,31,10,2,8,24,14,32,27,3,9,
 19,13,30,6,22,11,4,25 };
static const unsigned char PC1[56] = {
 57,49,41,33,25,17,9,1,58,50,42,34,26,18,10,2,59,51,43,35,27,19,11,3,
 60,52,44,36,63,55,47,39,31,23,15,7,62,54,46,38,30,22,14,6,61,53,45,37,
 29,21,13,5,28,20,12,4 };
static const unsigned char PC2[48] = {
 14,17,11,24,1,5,3,28,15,6,21,10,23,19,12,4,26,8,16,7,27,20,13,2,
 41,52,31,37,47,55,30,40,51,45,33,48,44,49,39,56,34,53,46,42,50,36,29,32 };
static const unsigned char SHIFTS[16] = {1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1};
static const unsigned char SBOX[8][64] = {
 {14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7,0,15,7,4,14,2,13,1,10,6,12,11,9,5,3,8,
  4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0,15,12,8,2,4,9,1,7,5,11,3,14,10,0,6,13},
 {15,1,8,14,6,11,3,4,9,7,2,13,12,0,5,10,3,13,4,7,15,2,8,14,12,0,1,10,6,9,11,5,
  0,14,7,11,10,4,13,1,5,8,12,6,9,3,2,15,13,8,10,1,3,15,4,2,11,6,7,12,0,5,14,9},
 {10,0,9,14,6,3,15,5,1,13,12,7,11,4,2,8,13,7,0,9,3,4,6,10,2,8,5,14,12,11,15,1,
  13,6,4,9,8,15,3,0,11,1,2,12,5,10,14,7,1,10,13,0,6,9,8,7,4,15,14,3,11,5,2,12},
 {7,13,14,3,0,6,9,10,1,2,8,5,11,12,4,15,13,8,11,5,6,15,0,3,4,7,2,12,1,10,14,9,
  10,6,9,0,12,11,7,13,15,1,3,14,5,2,8,4,3,15,0,6,10,1,13,8,9,4,5,11,12,7,2,14},
 {2,12,4,1,7,10,11,6,8,5,3,15,13,0,14,9,14,11,2,12,4,7,13,1,5,0,15,10,3,9,8,6,
  4,2,1,11,10,13,7,8,15,9,12,5,6,3,0,14,11,8,12,7,1,14,2,13,6,15,0,9,10,4,5,3},
 {12,1,10,15,9,2,6,8,0,13,3,4,14,7,5,11,10,15,4,2,7,12,9,5,6,1,13,14,0,11,3,8,
  9,14,15,5,2,8,12,3,7,0,4,10,1,13,11,6,4,3,2,12,9,5,15,10,11,14,1,7,6,0,8,13},
 {4,11,2,14,15,0,8,13,3,12,9,7,5,10,6,1,13,0,11,7,4,9,1,10,14,3,5,12,2,15,8,6,
  1,4,11,13,12,3,7,14,10,15,6,8,0,5,9,2,6,11,13,8,1,4,10,7,9,5,0,15,14,2,3,12},
 {13,2,8,4,6,15,11,1,10,9,3,14,5,0,12,7,1,15,13,8,10,3,7,4,12,5,6,11,0,14,9,2,
  7,11,4,1,9,12,14,2,0,6,10,13,15,3,5,8,2,1,14,7,4,10,8,13,15,12,9,0,3,5,6,11}
};

static int getbit(const unsigned char *d, int i) { return (d[i >> 3] >> (7 - (i & 7))) & 1; }
static void setbit(unsigned char *d, int i, int v)
{ if (v) d[i>>3] |= (unsigned char)(1 << (7-(i&7))); else d[i>>3] &= (unsigned char)~(1 << (7-(i&7))); }

static void permute(const unsigned char *in, unsigned char *out,
                    const unsigned char *tbl, int n)
{
    int i;
    memset(out, 0, (n + 7) / 8);
    for (i = 0; i < n; ++i)
        setbit(out, i, getbit(in, tbl[i] - 1));
}

/* Expand a 7-byte key to 8 bytes with (ignored) parity bits — the NTLM way. */
static void des_key7to8(const unsigned char k7[7], unsigned char k8[8])
{
    k8[0] =  (unsigned char)(k7[0] & 0xFE);
    k8[1] =  (unsigned char)(((k7[0] << 7) | (k7[1] >> 1)) & 0xFE);
    k8[2] =  (unsigned char)(((k7[1] << 6) | (k7[2] >> 2)) & 0xFE);
    k8[3] =  (unsigned char)(((k7[2] << 5) | (k7[3] >> 3)) & 0xFE);
    k8[4] =  (unsigned char)(((k7[3] << 4) | (k7[4] >> 4)) & 0xFE);
    k8[5] =  (unsigned char)(((k7[4] << 3) | (k7[5] >> 5)) & 0xFE);
    k8[6] =  (unsigned char)(((k7[5] << 2) | (k7[6] >> 6)) & 0xFE);
    k8[7] =  (unsigned char)((k7[6] << 1) & 0xFE);
}

static void des_subkeys(const unsigned char key8[8], unsigned char sk[16][6])
{
    unsigned char pc1[7];
    int c[28], d[28], r, i;

    permute(key8, pc1, PC1, 56);
    for (i = 0; i < 28; ++i) c[i] = getbit(pc1, i);
    for (i = 0; i < 28; ++i) d[i] = getbit(pc1, i + 28);

    for (r = 0; r < 16; ++r) {
        int s = SHIFTS[r], j;
        unsigned char cd[7];
        for (j = 0; j < s; ++j) {
            int t = c[0]; memmove(c, c + 1, sizeof(int) * 27); c[27] = t;
            t = d[0]; memmove(d, d + 1, sizeof(int) * 27); d[27] = t;
        }
        memset(cd, 0, sizeof(cd));
        for (i = 0; i < 28; ++i) setbit(cd, i, c[i]);
        for (i = 0; i < 28; ++i) setbit(cd, i + 28, d[i]);
        permute(cd, sk[r], PC2, 48);
    }
}

static void des_encrypt_block(const unsigned char key8[8],
                              const unsigned char in[8], unsigned char out[8])
{
    unsigned char sk[16][6];
    unsigned char ip[8], pre[8];
    int L[32], R[32], i, r;

    des_subkeys(key8, sk);
    permute(in, ip, IP, 64);
    for (i = 0; i < 32; ++i) L[i] = getbit(ip, i);
    for (i = 0; i < 32; ++i) R[i] = getbit(ip, i + 32);

    for (r = 0; r < 16; ++r) {
        unsigned char rb[4], er[6];
        int er_bits, j, nr[32];
        memset(rb, 0, sizeof(rb));
        for (i = 0; i < 32; ++i) setbit(rb, i, R[i]);
        permute(rb, er, E, 48);
        for (j = 0; j < 6; ++j) er[j] ^= sk[r][j];

        er_bits = 0;
        for (j = 0; j < 8; ++j) {
            int b0 = getbit(er, er_bits+0), b1 = getbit(er, er_bits+1),
                b2 = getbit(er, er_bits+2), b3 = getbit(er, er_bits+3),
                b4 = getbit(er, er_bits+4), b5 = getbit(er, er_bits+5);
            int row = (b0 << 1) | b5;
            int col = (b1 << 3) | (b2 << 2) | (b3 << 1) | b4;
            int val = SBOX[j][row * 16 + col];
            nr[j*4+0] = (val >> 3) & 1; nr[j*4+1] = (val >> 2) & 1;
            nr[j*4+2] = (val >> 1) & 1; nr[j*4+3] = val & 1;
            er_bits += 6;
        }
        {
            unsigned char sb[4], fb[4];
            int newR[32];
            memset(sb, 0, sizeof(sb));
            for (i = 0; i < 32; ++i) setbit(sb, i, nr[i]);
            permute(sb, fb, P, 32);
            for (i = 0; i < 32; ++i) newR[i] = L[i] ^ getbit(fb, i);
            for (i = 0; i < 32; ++i) L[i] = R[i];
            for (i = 0; i < 32; ++i) R[i] = newR[i];
        }
    }

    /* Preoutput is R16 L16. */
    for (i = 0; i < 32; ++i) setbit(pre, i, R[i]);
    for (i = 0; i < 32; ++i) setbit(pre, i + 32, L[i]);
    permute(pre, out, FP, 64);
}

/* DES-encrypt the 8-byte `data` with a 7-byte key. */
static void des_ntlm(const unsigned char key7[7], const unsigned char data[8],
                     unsigned char out[8])
{
    unsigned char k8[8];
    des_key7to8(key7, k8);
    des_encrypt_block(k8, data, out);
}

/* ===================== NTLM helpers ===================== */

/* 24-byte response: hash(16) padded to 21, three DES of the challenge. */
static void ntlm_response(const unsigned char hash16[16],
                          const unsigned char challenge[8],
                          unsigned char resp[24])
{
    unsigned char k[21];
    memset(k, 0, sizeof(k));
    memcpy(k, hash16, 16);
    des_ntlm(k + 0,  challenge, resp + 0);
    des_ntlm(k + 7,  challenge, resp + 8);
    des_ntlm(k + 14, challenge, resp + 16);
}

static void nt_hash(const char *password, unsigned char out[16])
{
    unsigned char uni[512];
    size_t i, n = strlen(password);
    if (n > 255) n = 255;
    for (i = 0; i < n; ++i) { uni[i*2] = (unsigned char)password[i]; uni[i*2+1] = 0; }
    md4(uni, n * 2, out);
}

static void lm_hash(const char *password, unsigned char out[16])
{
    static const unsigned char magic[8] = {0x4b,0x47,0x53,0x21,0x40,0x23,0x24,0x25};
    unsigned char pw[14];
    size_t i, n = strlen(password);
    if (n > 14) n = 14;
    memset(pw, 0, sizeof(pw));
    for (i = 0; i < n; ++i) {
        unsigned char c = (unsigned char)password[i];
        if (c >= 'a' && c <= 'z') c = (unsigned char)(c - 'a' + 'A');
        pw[i] = c;
    }
    des_ntlm(pw + 0, magic, out + 0);
    des_ntlm(pw + 7, magic, out + 8);
}

static void put32le(unsigned char *p, uint32_t v)
{ p[0]=(unsigned char)v; p[1]=(unsigned char)(v>>8); p[2]=(unsigned char)(v>>16); p[3]=(unsigned char)(v>>24); }
static void put16le(unsigned char *p, uint16_t v)
{ p[0]=(unsigned char)v; p[1]=(unsigned char)(v>>8); }

static const char NTLMSSP[8] = {'N','T','L','M','S','S','P','\0'};

size_t sc_ntlm_type1(unsigned char *out, size_t out_cap)
{
    if (out_cap < 32)
        return 0;
    memset(out, 0, 32);
    memcpy(out, NTLMSSP, 8);
    put32le(out + 8, 1);                 /* type 1 */
    put32le(out + 12, 0x00000201u);      /* NEGOTIATE_UNICODE | NEGOTIATE_NTLM */
    /* empty domain/workstation security buffers at offset 32 */
    put16le(out + 16, 0); put16le(out + 18, 0); put32le(out + 20, 32);
    put16le(out + 24, 0); put16le(out + 26, 0); put32le(out + 28, 32);
    return 32;
}

int sc_ntlm_parse_type2(const unsigned char *msg, size_t len,
                        unsigned char challenge[8])
{
    if (!msg || len < 32 || memcmp(msg, NTLMSSP, 8) != 0)
        return -1;
    /* type-2 server challenge is 8 bytes at offset 24 */
    memcpy(challenge, msg + 24, 8);
    return 0;
}

static size_t to_unicode(const char *s, unsigned char *out)
{
    size_t i, n = strlen(s);
    for (i = 0; i < n; ++i) { out[i*2] = (unsigned char)s[i]; out[i*2+1] = 0; }
    return n * 2;
}

size_t sc_ntlm_type3(const char *domain, const char *host,
                     const char *user, const char *password,
                     const unsigned char challenge[8],
                     unsigned char *out, size_t out_cap)
{
    unsigned char nth[16], lmh[16], ntr[24], lmr[24];
    unsigned char dom_u[512], usr_u[512], host_u[512];
    size_t dlen, ulen, hlen, base, off;

    if (!domain) domain = "";
    if (!host)   host = "";
    if (!user)   user = "";
    if (!password) password = "";

    nt_hash(password, nth);
    lm_hash(password, lmh);
    ntlm_response(nth, challenge, ntr);
    ntlm_response(lmh, challenge, lmr);

    dlen = to_unicode(domain, dom_u);
    ulen = to_unicode(user, usr_u);
    hlen = to_unicode(host, host_u);

    base = 64;
    if (out_cap < base + dlen + ulen + hlen + 48)
        return 0;

    memset(out, 0, base);
    memcpy(out, NTLMSSP, 8);
    put32le(out + 8, 3);                 /* type 3 */

    off = base;
    /* LM response */
    put16le(out + 12, 24); put16le(out + 14, 24); put32le(out + 16, (uint32_t)(off + dlen + ulen + hlen));
    /* NT response */
    put16le(out + 20, 24); put16le(out + 22, 24); put32le(out + 24, (uint32_t)(off + dlen + ulen + hlen + 24));
    /* domain */
    put16le(out + 28, (uint16_t)dlen); put16le(out + 30, (uint16_t)dlen); put32le(out + 32, (uint32_t)off);
    /* user */
    put16le(out + 36, (uint16_t)ulen); put16le(out + 38, (uint16_t)ulen); put32le(out + 40, (uint32_t)(off + dlen));
    /* workstation/host */
    put16le(out + 44, (uint16_t)hlen); put16le(out + 46, (uint16_t)hlen); put32le(out + 48, (uint32_t)(off + dlen + ulen));
    /* session key (empty) */
    put16le(out + 52, 0); put16le(out + 54, 0); put32le(out + 56, (uint32_t)(off + dlen + ulen + hlen + 48));
    /* flags */
    put32le(out + 60, 0x00000201u);

    memcpy(out + off, dom_u, dlen);                         off += dlen;
    memcpy(out + off, usr_u, ulen);                         off += ulen;
    memcpy(out + off, host_u, hlen);                        off += hlen;
    memcpy(out + off, lmr, 24);                             off += 24;
    memcpy(out + off, ntr, 24);                             off += 24;

    return off;
}
