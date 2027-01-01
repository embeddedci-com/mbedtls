/*
 *  TLS 1.3 hybrid key exchange X25519MLKEM768 (RFC 10024, group 0x11EC)
 *
 *  Copyright The Mbed TLS Contributors
 *  SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later
 *
 *  EmbeddedCI addition, not part of upstream Mbed TLS. ML-KEM-768 itself comes from the
 *  application: mbedtls_ssl_mlkem768_keypair(), _encaps() and _decaps() (mbedtls/ssl.h).
 *
 *  Client share:  ML-KEM encapsulation key (1184) || X25519 public key (32)
 *  Server share:  ML-KEM ciphertext (1088)        || X25519 public key (32)
 *  Shared secret: ML-KEM secret (32)              || X25519 secret (32)
 */
#include "ssl_misc.h"

#if defined(MBEDTLS_SSL_TLS1_3_X25519MLKEM768)

#include "mbedtls/platform.h"
#include "mbedtls/platform_util.h"

#include <string.h>

#define X25519_LEN 32u

static void drop(unsigned char **p, size_t len)
{
    if (*p != NULL) {
        mbedtls_zeroize_and_free(*p, len);
        *p = NULL;
    }
}

void mbedtls_ssl_tls13_hybrid_reset(mbedtls_ssl_handshake_params *handshake)
{
    drop(&handshake->mlkem_dk, MBEDTLS_SSL_MLKEM768_DK_LEN);
    drop(&handshake->mlkem_peer_ek, MBEDTLS_SSL_MLKEM768_EK_LEN);
    mbedtls_platform_zeroize(handshake->mlkem_secret, sizeof(handshake->mlkem_secret));
    handshake->mlkem_secret_set = 0;
}

/* The ML-KEM part of our own share. The caller has checked the room in buf. */
static int write_mlkem_part(mbedtls_ssl_context *ssl, unsigned char *buf)
{
    mbedtls_ssl_handshake_params *handshake = ssl->handshake;

    if (ssl->conf->endpoint == MBEDTLS_SSL_IS_CLIENT) {
        mbedtls_ssl_tls13_hybrid_reset(handshake);
        handshake->mlkem_dk = mbedtls_calloc(1, MBEDTLS_SSL_MLKEM768_DK_LEN);
        if (handshake->mlkem_dk == NULL) {
            return MBEDTLS_ERR_SSL_ALLOC_FAILED;
        }
        return mbedtls_ssl_mlkem768_keypair(buf, handshake->mlkem_dk);
    }

    if (handshake->mlkem_peer_ek == NULL) {
        return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
    }
    int ret = mbedtls_ssl_mlkem768_encaps(buf, handshake->mlkem_secret,
                                          handshake->mlkem_peer_ek);
    drop(&handshake->mlkem_peer_ek, MBEDTLS_SSL_MLKEM768_EK_LEN);
    if (ret == MBEDTLS_ERR_SSL_ILLEGAL_PARAMETER) {
        /* RFC 10024: the client's encapsulation key fails the check of FIPS 203, section 7.2 */
        MBEDTLS_SSL_PEND_FATAL_ALERT(MBEDTLS_SSL_ALERT_MSG_ILLEGAL_PARAMETER, ret);
    }
    if (ret == 0) {
        handshake->mlkem_secret_set = 1;
    }
    return ret;
}

int mbedtls_ssl_tls13_hybrid_write_share(mbedtls_ssl_context *ssl, unsigned char *buf,
                                         unsigned char *end, size_t *out_len)
{
    size_t mlkem_len = ssl->conf->endpoint == MBEDTLS_SSL_IS_CLIENT ?
                       MBEDTLS_SSL_MLKEM768_EK_LEN : MBEDTLS_SSL_MLKEM768_CT_LEN;
    size_t x_len = 0;

    *out_len = 0;
    MBEDTLS_SSL_CHK_BUF_PTR(buf, end, mlkem_len + X25519_LEN);

    int ret = write_mlkem_part(ssl, buf);
    if (ret != 0) {
        MBEDTLS_SSL_DEBUG_RET(1, "ML-KEM share", ret);
        return ret;
    }
    ret = mbedtls_ssl_tls13_generate_and_write_xxdh_key_exchange(
        ssl, MBEDTLS_SSL_IANA_TLS_GROUP_X25519, buf + mlkem_len, end, &x_len);
    if (ret != 0) {
        return ret;
    }
    if (x_len != X25519_LEN) {
        return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
    }
    *out_len = mlkem_len + x_len;
    return 0;
}

/* buf: the peer's key_exchange field, without its length */
int mbedtls_ssl_tls13_hybrid_read_share(mbedtls_ssl_context *ssl, const unsigned char *buf, size_t len)
{
    mbedtls_ssl_handshake_params *handshake = ssl->handshake;
    int client = ssl->conf->endpoint == MBEDTLS_SSL_IS_CLIENT;
    size_t mlkem_len = client ? MBEDTLS_SSL_MLKEM768_CT_LEN : MBEDTLS_SSL_MLKEM768_EK_LEN;
    int ret;

    if (len != mlkem_len + X25519_LEN) {
        MBEDTLS_SSL_DEBUG_MSG(1, ("X25519MLKEM768 share of a wrong length"));
        MBEDTLS_SSL_PEND_FATAL_ALERT(MBEDTLS_SSL_ALERT_MSG_ILLEGAL_PARAMETER,
                                     MBEDTLS_ERR_SSL_ILLEGAL_PARAMETER);
        return MBEDTLS_ERR_SSL_ILLEGAL_PARAMETER;
    }

    if (client) {
        if (handshake->mlkem_dk == NULL) {
            return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
        }
        ret = mbedtls_ssl_mlkem768_decaps(handshake->mlkem_secret, buf, handshake->mlkem_dk);
        drop(&handshake->mlkem_dk, MBEDTLS_SSL_MLKEM768_DK_LEN);
        if (ret != 0) {
            /* RFC 10024, section 4.2 (a changed ciphertext does not end up here: FIPS 203 gives
             * another secret for it, and the handshake fails at the first protected record) */
            MBEDTLS_SSL_PEND_FATAL_ALERT(MBEDTLS_SSL_ALERT_MSG_INTERNAL_ERROR, ret);
            return ret;
        }
        handshake->mlkem_secret_set = 1;
    } else {
        /* Kept until the ServerHello, which carries the ciphertext made with it */
        mbedtls_ssl_tls13_hybrid_reset(handshake);
        handshake->mlkem_peer_ek = mbedtls_calloc(1, MBEDTLS_SSL_MLKEM768_EK_LEN);
        if (handshake->mlkem_peer_ek == NULL) {
            return MBEDTLS_ERR_SSL_ALLOC_FAILED;
        }
        memcpy(handshake->mlkem_peer_ek, buf, MBEDTLS_SSL_MLKEM768_EK_LEN);
    }

    memcpy(handshake->xxdh_psa_peerkey, buf + mlkem_len, X25519_LEN);
    handshake->xxdh_psa_peerkey_len = X25519_LEN;
    handshake->tls13_key_exchange_inputs |= MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_INPUT_EPHEMERAL_PEER;
    return 0;
}

int mbedtls_ssl_tls13_hybrid_take_secret(mbedtls_ssl_handshake_params *handshake, unsigned char *out)
{
    if (!handshake->mlkem_secret_set) {
        return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
    }
    memcpy(out, handshake->mlkem_secret, MBEDTLS_SSL_MLKEM768_SECRET_LEN);
    mbedtls_ssl_tls13_hybrid_reset(handshake);
    return 0;
}

#endif /* MBEDTLS_SSL_TLS1_3_X25519MLKEM768 */
