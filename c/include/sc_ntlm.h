/*
 * sc_ntlm.h — NTLMv1 proxy authentication (type-1/2/3 messages).
 *
 * C port of ntlmmsgs.pas + the MD4/DES crypto of Encryption.pas. Used for
 * HTTP proxies that require NTLM. Portable (no Windows SSPI).
 */
#ifndef SC_NTLM_H
#define SC_NTLM_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Build the NTLM type-1 (negotiate) message into out (raw bytes).
 * Returns its length, or 0 on error. out_cap should be >= 40. */
size_t sc_ntlm_type1(unsigned char *out, size_t out_cap);

/* Extract the 8-byte server challenge from a raw type-2 message.
 * Returns 0 on success. */
int sc_ntlm_parse_type2(const unsigned char *msg, size_t len,
                        unsigned char challenge[8]);

/* Build the NTLM type-3 (authenticate) message for the given credentials and
 * the challenge from type-2. Returns its length, or 0 on error. */
size_t sc_ntlm_type3(const char *domain, const char *host,
                     const char *user, const char *password,
                     const unsigned char challenge[8],
                     unsigned char *out, size_t out_cap);

#ifdef __cplusplus
}
#endif

#endif /* SC_NTLM_H */
