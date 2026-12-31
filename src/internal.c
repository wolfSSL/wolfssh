/* internal.c
 *
 * Copyright (C) 2014-2026 wolfSSL Inc.
 *
 * This file is part of wolfSSH.
 *
 * wolfSSH is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * wolfSSH is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with wolfSSH.  If not, see <http://www.gnu.org/licenses/>.
 */


/*
 * The internal module contains the private data and functions. The public
 * API calls into this module to do the work of processing the connections.
 */


/* SignWithCertStoreKey() uses Vista-only CNG/NCrypt declarations
 * (HCRYPTPROV_OR_NCRYPT_KEY_HANDLE, NCryptSignHash); mingw-w64 has
 * historically defaulted _WIN32_WINNT to pre-Vista, so raise the floor
 * before the first header that pulls in <windows.h> (wolfssh/ssh.h via
 * port.h does). Same rules as the pin in src/ssh.c: the undefined case is
 * raised only under mingw, since MSVC's SDK defaults an undefined
 * _WIN32_WINNT to its newest profile, and WINVER is pinned alongside so
 * the two cannot disagree. */
#if defined(_WIN32) && \
    ((defined(__MINGW32__) && !defined(_WIN32_WINNT)) || \
     (defined(_WIN32_WINNT) && _WIN32_WINNT < 0x0600))
    #undef  _WIN32_WINNT
    #define _WIN32_WINNT 0x0600
    #undef  WINVER
    #define WINVER 0x0600
#endif

#ifdef HAVE_CONFIG_H
    #include <config.h>
#endif

#include <stdio.h>
#include <stdint.h>
#include <wolfssh/ssh.h>
#include <wolfssh/internal.h>
#include <wolfssh/log.h>
#ifdef WOLFSSH_OSSH_CERTS
    #include <wolfssh/ossh.h>
#endif
#include <wolfssl/version.h>
#include <wolfssl/wolfcrypt/asn.h>
#ifndef WOLFSSH_NO_DH
    #include <wolfssl/wolfcrypt/dh.h>
#endif
#include <wolfssl/wolfcrypt/curve25519.h>
#include <wolfssl/wolfcrypt/ed25519.h>
#include <wolfssl/wolfcrypt/error-crypt.h>
#include <wolfssl/wolfcrypt/rsa.h>
#include <wolfssl/wolfcrypt/ecc.h>
#include <wolfssl/wolfcrypt/hmac.h>
#include <wolfssl/wolfcrypt/signature.h>

#if defined(WOLFSSL_WOLFSSH) \
    && (LIBWOLFSSL_VERSION_HEX >= WOLFSSL_V5_0_0) \
    && ((defined(HAVE_FIPS) && FIPS_VERSION_GE(5,2)) \
        || defined(WOLFSSH_NO_NISTP256_MLKEM768_SHA256))
    #include <wolfssl/wolfcrypt/kdf.h>
#endif

#ifdef WOLFSSL_HAVE_MLKEM
    #include <wolfssl/wolfcrypt/wc_mlkem.h>
#endif

#ifndef WOLFSSH_NO_MLDSA
    #include <wolfssl/wolfcrypt/dilithium.h>

    #ifndef WOLFSSH_NO_MLDSA_COMPOSITES
        /* SendKexGetSigningKey() bitwise-copies MlDsaKey, so it must be
         * flat. */
        #if defined(WOLFSSL_MLDSA_DYNAMIC_KEYS) || \
                defined(WOLFSSL_DILITHIUM_DYNAMIC_KEYS) || \
                (!(defined(WC_MLDSA_FIXED_ARRAY) || \
                   defined(WC_DILITHIUM_FIXED_ARRAY)) && \
                 (defined(WC_MLDSA_CACHE_MATRIX_A) || \
                  defined(WC_DILITHIUM_CACHE_MATRIX_A) || \
                  defined(WC_MLDSA_CACHE_PRIV_VECTORS) || \
                  defined(WC_DILITHIUM_CACHE_PRIV_VECTORS) || \
                  defined(WC_MLDSA_CACHE_PUB_VECTORS) || \
                  defined(WC_DILITHIUM_CACHE_PUB_VECTORS)))
            #error "MlDsaKey must be flat for bitwise copy. Disable " \
                "dynamic keys/caching in wolfCrypt, or define " \
                "WOLFSSH_NO_MLDSA_COMPOSITES."
        #endif
    #endif

#endif

#ifdef WOLFSSH_WINDOWS_CERT_STORE
    #include <windows.h>
    #include <wincrypt.h>
    #include <ncrypt.h>
    /* Fallbacks for SDKs that predate these wincrypt.h/ncrypt.h
     * definitions. The values must match the SDK headers exactly. */
    #ifndef CERT_NCRYPT_KEY_SPEC
        #define CERT_NCRYPT_KEY_SPEC 0xFFFFFFFF
    #endif
    #ifndef CRYPT_ACQUIRE_ONLY_NCRYPT_KEY_FLAG
        #define CRYPT_ACQUIRE_ONLY_NCRYPT_KEY_FLAG 0x00040000
    #endif
    #ifndef BCRYPT_PAD_PKCS1
        #define BCRYPT_PAD_PKCS1 0x00000002
    #endif

#if !defined(WOLFSSH_NO_RSA) || !defined(WOLFSSH_NO_ECDSA)
static int ExtractPubKeyDerFromCert(const byte* certDer, word32 certDerSz,
        byte** outDer, word32* outDerSz, void* heap);
#endif
#endif /* WOLFSSH_WINDOWS_CERT_STORE */

#ifdef NO_INLINE
    #include <wolfssh/misc.h>
#else
    #define WOLFSSH_MISC_INCLUDED
    #if defined(WOLFSSL_NUCLEUS)
        #include "src/wolfssh_misc.c"
    #else
        #include "src/misc.c"
    #endif
#endif

#ifdef WOLFSSH_TPM
    #include <wolftpm/tpm2_wrap.h>
    #include <wolftpm/tpm2.h>
#endif

#include <wolfssl/wolfcrypt/coding.h>


/* The #error in internal.h can't compare the two: the expression's terms are
 * enum constants that #if reads as zero. Here both are ordinary constant
 * expressions, so a term added without bumping the literal fails the build. */
typedef char wolfSSH_channel_overhead_check[
        (CHANNEL_PACKET_OVERHEAD_SZ <= CHANNEL_PACKET_OVERHEAD_MAX) ? 1 : -1];


/*
Flags:
  HAVE_WC_ECC_SET_RNG
    Set by configure if wc_ecc_set_rng() discovered in wolfCrypt.  Disables
    use of the function if the flag isn't set. If using wolfCrypt v4.5.0 or
    later, and not building with configure, set this flag.
    default: off
  WOLFSSH_NO_SHA1_SOFT_DISABLE
    SHA-1 is normally soft-disabled. The default configuration will not
    advertise the availability of SHA-1 based algorithms during KEX. SHA-1
    algorithms still work. Setting this flag will advertise SHA-1 based
    algorithms during KEX by default.
  WOLFSSH_NO_SHA1
    Set when SHA1 is disabled. Set to disable use of SHA1 in HMAC and digital
    signature support.
  WOLFSSH_NO_HMAC_SHA1
    Set when HMAC or SHA1 are disabled. Set to disable HMAC-SHA1 support.
  WOLFSSH_NO_HMAC_SHA1_96
    Set when HMAC or SHA1 are disabled. Set to disable HMAC-SHA1-96 support.
  WOLFSSH_NO_HMAC_SHA2_256
    Set when HMAC or SHA2-256 are disabled. Set to disable HMAC-SHA2-256
    support.
  WOLFSSH_NO_HMAC_SHA2_512
    Set when HMAC or SHA2-512 are disabled. Set to disable HMAC-SHA2-512
    support.
  WOLFSSH_NO_DH_GROUP1_SHA1
    Set when DH or SHA1 are disabled. Set to disable use of DH (Oakley 1) and
    SHA1 support.
  WOLFSSH_NO_DH_GROUP14_SHA1
    Set when DH or SHA1 are disabled. Set to disable use of DH (Oakley 14) and
    SHA1 support.
  WOLFSSH_NO_DH_GROUP14_SHA256
    Set when DH or SHA256 are disabled. Set to disable use of DH (Oakley 14)
    and SHA256 support.
  WOLFSSH_NO_DH_GROUP16_SHA512
    Set when DH or SHA512 are disabled. Set to disable use of DH (Oakley 16)
    and SHA512 support.
  WOLFSSH_NO_DH_GEX_SHA256
    Set when DH or SHA2-256 are disabled. Set to disable use of DH group
    exchange and SHA2-256 support.
  WOLFSSH_NO_ECDH_SHA2_NISTP256
    Set when ECC or SHA2-256 are disabled. Set to disable use of ECDHE key
    exchange with prime NISTP256.
  WOLFSSH_NO_ECDH_SHA2_NISTP384
    Set when ECC or SHA2-384 are disabled. Set to disable use of ECDHE key
    exchange with prime NISTP384.
  WOLFSSH_NO_ECDH_SHA2_NISTP521
    Set when ECC or SHA2-512 are disabled. Set to disable use of ECDHE key
    exchange with prime NISTP521.
  WOLFSSH_NO_RSA
    Set when RSA is disabled. Set to disable use of RSA server and user
    authentication.
  WOLFSSH_NO_SSH_RSA_SHA1
    Set when RSA or SHA1 are disabled. Set to disable use of RSA server
    authentication.
  WOLFSSH_NO_ED25519
    Set unless HAVE_ED25519, HAVE_ED25519_SIGN, HAVE_ED25519_VERIFY,
    WOLFSSL_ED25519_STREAMING_VERIFY, HAVE_ED25519_KEY_IMPORT and
    HAVE_ED25519_KEY_EXPORT are all set. Disables ssh-ed25519 server and
    user authentication as well as the ML-DSA+Ed25519 composites.
  WOLFSSH_NO_MLDSA
    Set when MLDSA is disabled and/or not included in wolfssl downloaded,
    or when WOLFSSH_NO_MLDSA44, 65 and 87 are all set.
  WOLFSSH_NO_MLDSA44
    Set for ML-DSA-44.
  WOLFSSH_NO_MLDSA65
    Set for ML-DSA-65.
  WOLFSSH_NO_MLDSA87
    Set for ML-DSA-87.
  WOLFSSH_NO_MLDSA44_ES256, WOLFSSH_NO_MLDSA65_ES256,
  WOLFSSH_NO_MLDSA87_ES384, WOLFSSH_NO_MLDSA44_ED25519,
  WOLFSSH_NO_MLDSA65_ED25519, WOLFSSH_NO_MLDSA87_ED448
    Set when the ML-DSA level or the traditional algorithm it pairs with is
    disabled. Set to disable that one composite. The four prehashing with
    SHA-512 (MLDSA65_ES256, MLDSA87_ES384, MLDSA44_ED25519, MLDSA65_ED25519)
    also need WOLFSSL_SHA512, not merely the absence of NO_SHA512.
  WOLFSSH_NO_MLDSA_COMPOSITES
    Set when every composite above is disabled. Set to disable them all.
  WOLFSSH_HAVE_COMPOSITE_ED448
    Derived, not user-settable. Set when HAVE_ED448, the four Ed448
    sub-feature macros, and WOLFSSL_SHAKE256 (the combo's prehash) are set.
    WOLFSSH_NO_MLDSA87_ED448 follows from it.
  WOLFSSH_NO_ECDSA
    Set when ECC is disabled. Set to disable use of ECDSA server and user
    authentication.
  WOLFSSH_NO_ECDSA_SHA2_NISTP256
    Set when ECC or SHA2-256 are disabled. Set to disable use of ECDSA server
    authentication with prime NISTP256.
  WOLFSSH_NO_ECDSA_SHA2_NISTP384
    Set when ECC or SHA2-384 are disabled. Set to disable use of ECDSA server
    authentication with prime NISTP384.
  WOLFSSH_NO_ECDSA_SHA2_NISTP521
    Set when ECC or SHA2-512 are disabled. Set to disable use of ECDSA server
    authentication with prime NISTP521.
  WOLFSSH_NO_NISTP256_MLKEM768_SHA256
    Set when ML-KEM, ECC, or SHA2-256 are disabled in wolfssl, or wolfssl is a
    FIPS build. Set to disable use of ECDHE with prime NISTP256 hybridized
    with post-quantum ML-KEM 768.
  WOLFSSH_NO_NISTP384_MLKEM1024_SHA384
    Set when ML-KEM, ECC, or SHA2-384 are disabled in wolfssl, or wolfssl is a
    FIPS build. Set to disable use of ECDHE with prime NISTP384 hybridized
    with post-quantum ML-KEM 1024.
  WOLFSSH_NO_CURVE25519_MLKEM768_SHA256
    Set when ML-KEM, Curve25519, or SHA2-256 are disabled in wolfssl, or wolfssl
    is a FIPS build. Set to disable use of Curve25519 hybridized with
    post-quantum ML-KEM 768.
  WOLFSSH_NO_SNTRUP761X25519_SHA512
    Set unless WOLFSSH_SNTRUP761 is defined (--enable-sntrup761), which needs
    Curve25519 and SHA2-512 in wolfssl, and not a FIPS build. Set to disable
    use of Curve25519 hybridized with post-quantum Streamlined NTRU Prime
    sntrup761 (RFC 9941).
  WOLFSSH_NO_AES_CBC_SOFT_DISABLE
    AES-CBC is normally soft-disabled. The default configuration will not
    advertise the availability of AES-CBC algorithms during KEX. AES-CBC
    algorithms still work. Setting this flag will advertise AES-CBC
    algorithms during KEX by default.
  WOLFSSH_NO_AES_CBC
    Set when AES or AES-CBC are disabled. Set to disable use of AES-CBC
    encryption.
  WOLFSSH_NO_AES_CTR
    Set when AES or AES-CTR are disabled. Set to disable use of AES-CTR
    encryption.
  WOLFSSH_NO_AES_GCM
    Set when AES or AES-GCM are disabled. Set to disable use of AES-GCM
    encryption.
  WOLFSSH_NO_CHACHA20_POLY1305
    Set when ChaCha20 or Poly1305 are disabled. Set to disable use of
    chacha20-poly1305 encryption.
  WOLFSSH_NO_AEAD
    Set when AES-GCM and ChaCha20/Poly1305 are disabled. Set to disable use of
    AEAD ciphers for encryption. Setting this will force all AEAD ciphers off.
  WOLFSSH_NO_DH
    Set when all DH algorithms are disabled. Set to disable use of all DH
    algorithms for key agreement. Setting this will force all DH key agreement
    algorithms off.
  WOLFSSH_NO_ECDH
    Set when all ECDH algorithms are disabled. Set to disable use of all ECDH
    algorithms for key agreement. Setting this will force all ECDH key agreement
    algorithms off.
  WOLFSSH_KEY_QUANTITY_REQ
    Number of keys required to be in an OpenSSH-style key wrapper.
  WOLFSSH_NO_CURVE25519_SHA256
    Set when Curve25519 or SHA2-256 are disabled in wolfSSL. Set to disable use
    of Curve25519 key exchange.
  WOLFSSH_MR_ROUNDS
    Set the number of Miller-Rabin rounds used when the client checks the
    server's prime group when using GEX key exchange. The default is 8. More
    rounds are better, but also takes a lot longer.
  WOLFSSH_DEFAULT_MSG_HIGHWATER_MARK
    Set the default value for the number of messages to send or receive before
    calling the highwater callback function. By default this forces a rekey.
*/

static const char sshProtoIdStr[] = "SSH-2.0-wolfSSHv"
                                    LIBWOLFSSH_VERSION_STRING
                                    "\r\n";
static const char sshProtoIdPrefix[] = "SSH-2.0-";
static const char OpenSSH[] = "SSH-2.0-OpenSSH";


const char* GetErrorString(int err)
{
#ifdef NO_WOLFSSH_STRINGS
    WOLFSSH_UNUSED(err);
    return "No wolfSSH strings available";
#else
    switch (err) {
        case WS_SUCCESS:
            return "no error";

        case WS_ERROR:
            return "general function failure";

        case WS_BAD_ARGUMENT:
            return "bad function argument";

        case WS_MEMORY_E:
            return "memory allocation failure";

        case WS_BUFFER_E:
            return "input/output buffer size error";

        case WS_PARSE_E:
            return "general parsing error";

        case WS_NOT_COMPILED:
            return "feature not compiled in";

        case WS_OVERFLOW_E:
            return "would overflow if continued failure";

        case WS_BAD_USAGE:
            return "bad example usage";

        case WS_SOCKET_ERROR_E:
            return "socket error";

        case WS_WANT_READ:
            return "I/O callback would read block error";

        case WS_WANT_WRITE:
            return "I/O callback would write block error";

        case WS_RECV_OVERFLOW_E:
            return "receive buffer overflow";

        case WS_VERSION_E:
            return "peer version unsupported";

        case WS_SEND_OOB_READ_E:
            return "attempted to read buffer out of bounds";

        case WS_INPUT_CASE_E:
            return "bad process input state, programming error";

        case WS_BAD_FILETYPE_E:
            return "bad filetype";

        case WS_UNIMPLEMENTED_E:
            return "feature not implemented";

        case WS_RSA_E:
            return "RSA buffer error";

        case WS_BAD_FILE_E:
            return "bad file";

        case WS_INVALID_ALGO_ID:
            return "invalid algorithm id";

        case WS_DECRYPT_E:
            return "decrypt error";

        case WS_ENCRYPT_E:
            return "encrypt error";

        case WS_VERIFY_MAC_E:
            return "verify mac error";

        case WS_CREATE_MAC_E:
            return "create mac error";

        case WS_RESOURCE_E:
            return "insufficient resources for new channel";

        case WS_INVALID_CHANTYPE:
            return "peer requested invalid channel type";

        case WS_INVALID_CHANID:
            return "peer requested invalid channel id";

        case WS_INVALID_USERNAME:
            return "invalid user name";

        case WS_CRYPTO_FAILED:
            return "crypto action failed";

        case WS_INVALID_STATE_E:
            return "invalid state";

        case WS_EOF:
            return "end of file";

        case WS_REKEYING:
            return "rekeying with peer";

        case WS_INVALID_PRIME_CURVE:
            return "invalid prime curve in ecc";

        case WS_ECC_E:
            return "ECDSA buffer error";

        case WS_CHANOPEN_FAILED:
            return "peer returned channel open failure";

        case WS_CHANNEL_CLOSED:
            return "channel closed";

        case WS_INVALID_PATH_E:
            return "invalid file or directory path";

        case WS_SCP_CMD_E:
            return "invalid scp command";

        case WS_SCP_BAD_MSG_E:
            return "invalid scp message received from peer";

        case WS_SCP_PATH_LEN_E:
            return "scp path length error";

        case WS_SCP_TIMESTAMP_E:
            return "scp timestamp message error";

        case WS_SCP_DIR_STACK_EMPTY_E:
            return "scp directory stack empty";

        case WS_SCP_CONTINUE:
            return "scp continue operation";

        case WS_SCP_ABORT:
            return "scp abort operation";

        case WS_SCP_ENTER_DIR:
            return "scp enter directory operation";

        case WS_SCP_EXIT_DIR:
            return "scp exit directory operation";

        case WS_SCP_EXIT_DIR_FINAL:
            return "scp final exit directory operation";

        case WS_SCP_COMPLETE:
            return "scp operation complete";

        case WS_SCP_INIT:
            return "scp operation verified";

        case WS_MATCH_KEX_ALGO_E:
            return "cannot match KEX algo with peer";

        case WS_MATCH_KEY_ALGO_E:
            return "cannot match key algo with peer";

        case WS_MATCH_ENC_ALGO_E:
            return "cannot match encrypt algo with peer";

        case WS_MATCH_MAC_ALGO_E:
            return "cannot match MAC algo with peer";

        case WS_PERMISSIONS:
            return "file permissions error";

        case WS_SFTP_COMPLETE:
            return "sftp connection established";

        case WS_NEXT_ERROR:
            return "Getting next value/state results in error";

        case WS_CHAN_RXD:
            return "Channel data received";

        case WS_INVALID_EXTDATA:
            return "invalid extended data type";

        case WS_SFTP_BAD_REQ_ID:
            return "sftp bad request id";

        case WS_SFTP_BAD_REQ_TYPE:
            return "sftp bad request response type";

        case WS_SFTP_STATUS_NOT_OK:
            return "sftp status not OK";

        case WS_SFTP_FILE_DNE:
            return "sftp file does not exist";

        case WS_SIZE_ONLY:
            return "Only getting the size of buffer needed";

        case WS_CLOSE_FILE_E:
            return "Unable to close local file";

        case WS_PUBKEY_REJECTED_E:
            return "server's public key is rejected";

        case WS_EXTDATA:
            return "Extended Data available to be read";

        case WS_USER_AUTH_E:
            return "User authentication error";

        case WS_SSH_NULL_E:
            return "ssh pointer was null";

        case WS_SSH_CTX_NULL_E:
            return "ssh ctx pointer was null";

        case WS_CHANNEL_NOT_CONF:
            return "channel open not confirmed";

        case WS_CHANGE_AUTH_E:
            return "changing auth type attempt";

        case WS_WINDOW_FULL:
            return "peer's channel window full";

        case WS_MISSING_CALLBACK:
            return "missing a callback function";

        case WS_DH_SIZE_E:
            return "DH prime group size larger than expected";

        case WS_PUBKEY_SIG_MIN_E:
            return "pubkey signature too small";

        case WS_AGENT_NULL_E:
            return "agent pointer was null";

        case WS_AGENT_NO_KEY_E:
            return "agent doesn't have requested key";

        case WS_AGENT_CXN_FAIL:
            return "agent connection failed";

        case WS_SFTP_BAD_HEADER:
            return "sftp bad header";

        case WS_CERT_NO_SIGNER_E:
            return "no signer certificate";

        case WS_CERT_EXPIRED_E:
            return "certificate expired";

        case WS_CERT_REVOKED_E:
            return "certificate revoked";

        case WS_CERT_SIG_CONFIRM_E:
            return "certificate signature fail";

        case WS_CERT_OTHER_E:
            return "other certificate error";

        case WS_CERT_PROFILE_E:
            return "certificate profile requirements error";

        case WS_CERT_KEY_SIZE_E:
            return "key size too small error";

        case WS_CTX_KEY_COUNT_E:
            return "trying to add too many keys";

        case WS_MATCH_UA_KEY_ID_E:
            return "unable to match user auth key type";

        case WS_KEY_AUTH_MAGIC_E:
            return "key auth magic check error";

        case WS_KEY_CHECK_VAL_E:
            return "key check value error";

        case WS_KEY_FORMAT_E:
            return "key format wrong error";

        case WS_SFTP_NOT_FILE_E:
            return "not a regular file";

        case WS_MSGID_NOT_ALLOWED_E:
            return "message ID not allowed at this point in the connection";

        case WS_ED25519_E:
            return "Ed25519 buffer error";

        case WS_MLDSA_E:
            return "ML-DSA error";

        case WS_ED448_E:
            return "Ed448 failure";

        case WS_CERT_KEY_USAGE_E:
            return "certificate key usage does not permit SSH use";

        case WS_CHANREQ_FAILED:
            return "peer refused channel request";

        case WS_KEY_PASSPHRASE_E:
            return "key passphrase missing or wrong";

        case WS_AUTH_PENDING:
            return "userauth is still pending (callback would block)";

        case WS_KDF_E:
            return "KDF error";

        case WS_DISCONNECT:
            return "peer sent disconnect";

        default:
            return "Unknown error code";
    }
#endif
}

static int wsHighwater(byte dir, void* ctx)
{
    int ret = WS_SUCCESS;

    WOLFSSH_UNUSED(dir);

    if (ctx) {
        WOLFSSH* ssh = (WOLFSSH*)ctx;

        WLOG(WS_LOG_DEBUG, "HIGHWATER MARK: (%u) %s",
             wolfSSH_GetHighwater(ssh),
             (dir == WOLFSSH_HWSIDE_RECEIVE) ? "receive" : "transmit");

        ret = wolfSSH_TriggerKeyExchange(ssh);
    }

    return ret;
}


/* internal abstract function for hash update
 * returns 0 on success */
static int HashUpdate(wc_HashAlg* hash, enum wc_HashType type,
    const byte* data, word32 dataSz)
{
#if 0
    word32 i;
    printf("Hashing In :");
    for (i = 0; i < dataSz; i++)
        printf("%02X", data[i]);
    printf("\n");
#endif
    return wc_HashUpdate(hash, type, data, dataSz);
}


/* Hash an mpint's length and optional 0 pad byte as one update of
 * LENGTH_SZ + pad bytes. For K the pad is secret: this avoids a branch on
 * it and a zero-length update, which some hash ports reject. The hashed
 * length still depends on the pad. */
static INLINE int HashMpintHeader(wc_HashAlg* hash, enum wc_HashType type,
    word32 sz, byte pad)
{
    byte hdr[LENGTH_SZ + 1];

    pad &= 1;
    c32toa(sz + pad, hdr);
    hdr[LENGTH_SZ] = 0;
    return HashUpdate(hash, type, hdr, LENGTH_SZ + pad);
}


/* returns WS_SUCCESS on success */
static INLINE int HighwaterCheck(WOLFSSH* ssh, byte side)
{
    int ret = WS_SUCCESS;
    int fire = 0;

    /* RFC 4253 Sec 9: bound bytes per key (txCount/rxCount reset on rekey)
     * to limit cipher keystream/IV exhaustion under a single key. */
    if (!ssh->highwaterFlag && ssh->highwaterMark &&
        (ssh->txCount >= ssh->highwaterMark ||
         ssh->rxCount >= ssh->highwaterMark)) {

        WLOG(WS_LOG_DEBUG, "%s over high water mark",
             (side == WOLFSSH_HWSIDE_TRANSMIT) ? "Transmit" : "Receive");

        ssh->highwaterFlag = 1;
        fire = 1;
    }

    /* RFC 4344 Sec 3.1: rekey before the 32-bit SSH sequence number wraps
     * to prevent MAC/nonce reuse. Counter is per-key (resets on rekey),
     * not the absolute ssh->seq (which resets only at a strict KEX
     * NEWKEYS); default 2^31 keeps each epoch comfortably under the
     * 2^32 wrap. */
    if (!ssh->msgHighwaterFlag && ssh->msgHighwaterMark &&
        (ssh->txMsgCount >= ssh->msgHighwaterMark ||
         ssh->rxMsgCount >= ssh->msgHighwaterMark)) {

        WLOG(WS_LOG_DEBUG, "%s over msg high water mark",
             (side == WOLFSSH_HWSIDE_TRANSMIT) ? "Transmit" : "Receive");

        ssh->msgHighwaterFlag = 1;
        fire = 1;
    }


    /* A mark firing on a dead session must not fail the send that fired it:
     * this return propagates out of wolfSSH_SendPacket(). Callbacks ask for
     * a rekey, which is gated after a disconnect, so do not fire one at all. */
    if (fire && ssh->disconnected)
        fire = 0;

    if (fire) {
        if (ssh->ctx->highwaterCb != NULL)
            ret = ssh->ctx->highwaterCb(side, ssh->highwaterCtx);
        else
            ret = wsHighwater(side, ssh);
    }

    /* The result travels back through calls that return byte counts, such
     * as wolfSSH_stream_read(), so a positive one would read as data. */
    if (ret > 0)
        ret = WS_SUCCESS;

    return ret;
}


static HandshakeInfo* HandshakeInfoNew(void* heap)
{
    HandshakeInfo* newHs;

    WLOG(WS_LOG_DEBUG, "Entering HandshakeInfoNew()");
    newHs = (HandshakeInfo*)WMALLOC(sizeof(HandshakeInfo),
                                    heap, DYNTYPE_HS);
    if (newHs != NULL) {
        WMEMSET(newHs, 0, sizeof(HandshakeInfo));
        newHs->kexHashId = WC_HASH_TYPE_NONE;
        newHs->blockSz = MIN_BLOCK_SZ;
        newHs->peerBlockSz = MIN_BLOCK_SZ;
        /* peerEncryptId, peerMacId, peerAeadMode, peerMacSz: left at 0
         * (== ID_NONE / no-MAC) by the WMEMSET above. */
        newHs->eSz = (word32)sizeof(newHs->e);
        newHs->xSz = (word32)sizeof(newHs->x);
#ifndef WOLFSSH_NO_DH_GEX_SHA256
        newHs->dhGexMinSz = WOLFSSH_DEFAULT_GEXDH_MIN;
        newHs->dhGexPreferredSz = WOLFSSH_DEFAULT_GEXDH_PREFERRED;
        newHs->dhGexMaxSz = WOLFSSH_DEFAULT_GEXDH_MAX;
#endif
    }

    return newHs;
}


static void HandshakeInfoFree(HandshakeInfo* hs, void* heap)
{
    WOLFSSH_UNUSED(heap);

    WLOG(WS_LOG_DEBUG, "Entering HandshakeInfoFree()");
    if (hs) {
        WFREE(hs->kexInit, heap, DYNTYPE_STRING);
#ifndef WOLFSSH_NO_DH
        WFREE(hs->primeGroup, heap, DYNTYPE_MPINT);
        WFREE(hs->generator, heap, DYNTYPE_MPINT);
        if (hs->useDh) {
            wc_FreeDhKey(&hs->privKey.dh);
        }
#endif
#ifndef WOLFSSH_NO_ECDH
        /* privKey is a union; the Curve25519+ML-KEM hybrid sets both
         * useMlKem and useCurve25519 but generates a curve25519 key, which is
         * freed below. The NIST ECC hybrid sets useEcdh, so useEcdh alone
         * covers every case that generates an ecc key. */
        if (hs->useEcdh) {
            wc_ecc_free(&hs->privKey.ecc);
        }
#endif
#if !defined(WOLFSSH_NO_CURVE25519_SHA256) || \
    !defined(WOLFSSH_NO_CURVE25519_MLKEM768_SHA256) || \
    !defined(WOLFSSH_NO_SNTRUP761X25519_SHA512)
        if (hs->useCurve25519) {
            wc_curve25519_free(&hs->privKey.curve25519);
        }
#endif
        if (hs->kexHashId != WC_HASH_TYPE_NONE)  {
            wc_HashFree(&hs->kexHash, (enum wc_HashType)hs->kexHashId);
        }
        WS_FORCEZERO(hs, sizeof(HandshakeInfo));
        WFREE(hs, heap, DYNTYPE_HS);
    }
}


#ifndef NO_WOLFSSH_SERVER
INLINE static int IsMessageAllowedServer(WOLFSSH *ssh, byte msg)
{
    /* Only the server should send these messages, never receive. */
    if (msg == MSGID_SERVICE_ACCEPT ||
            msg == MSGID_KEXDH_REPLY || /* 31: also ECDH, KEM, GEX_GROUP */
            msg == MSGID_KEXDH_GEX_REPLY) {
        WLOG(WS_LOG_DEBUG, "Message ID %u not allowed by %s %s",
                msg, "server", "ever");
        ssh->error = WS_MSGID_NOT_ALLOWED_E;
        return 0;
    }

    if (msg == MSGID_SERVICE_REQUEST) {
        /* RFC 4253 section 7.1: no service request once the peer's KEXINIT
         * lands. acceptState doesn't track a rekey. */
        if (ssh->isKeying & WOLFSSH_PEER_IS_KEYING) {
            WLOG(WS_LOG_DEBUG, "Message ID %u not allowed by %s %s",
                    msg, "server", "when keying");
            ssh->error = WS_MSGID_NOT_ALLOWED_E;
            return 0;
        }

        if (ssh->acceptState == ACCEPT_KEYED) {
            return 1;
        }
        else {
            WLOG(WS_LOG_DEBUG, "Message ID %u not allowed by %s %s",
                    msg, "server", "after starting user auth");
            return 0;
        }
    }

    /* Transport Layer Generic messages are always allowed. */
    if (MSGIDLIMIT_TRANS_GEN(msg)) {
        return 1;
    }

    /* Is KEX complete? */
    if (MSGIDLIMIT_TRANS(msg)) {
        if (ssh->isKeying & WOLFSSH_PEER_IS_KEYING) {
            /* MSGID_KEXINIT not allowed when keying. */
            if (msg == MSGID_KEXINIT) {
                WLOG(WS_LOG_DEBUG, "Message ID %u not allowed by %s %s",
                        msg, "server", "when keying");
                ssh->error = WS_MSGID_NOT_ALLOWED_E;
                return 0;
            }

            /* Error if expecting a specific message and didn't receive. */
            if (ssh->handshake && ssh->handshake->expectMsgId != MSGID_NONE) {
                /* The explicit expectMsgId check supersedes the old
                 * IsMessageAllowedKeying() stub for rekey filtering. */
                if (msg != ssh->handshake->expectMsgId) {
                    WLOG(WS_LOG_DEBUG,
                            "Message ID %u not the expected message %u",
                            msg, ssh->handshake->expectMsgId);
                    ssh->error = WS_MSGID_NOT_ALLOWED_E;
                    return 0;
                }
                else {
                    /* Got the expected message, clear expectation. */
                    ssh->handshake->expectMsgId = MSGID_NONE;
                    return 1;
                }
            }
        }
        else {
            /* MSGID_KEXINIT only allowed when not keying. */
            if (msg == MSGID_KEXINIT) {
                return 1;
            }

            /* All other transport KEX and ALGO messages are not allowed
             * when not keying. */
            WLOG(WS_LOG_DEBUG, "Message ID %u not allowed by %s %s",
                    msg, "server", "when not keying");
            ssh->error = WS_MSGID_NOT_ALLOWED_E;
            return 0;
        }
    }

    /* No userauth before the service request, RFC 4252 section 1.
     * wolfSSH_accept() advances acceptState before reading again, so a
     * pipelined request still passes. */
    if (MSGIDLIMIT_AUTH(msg)
            && ssh->acceptState < ACCEPT_CLIENT_USERAUTH_REQUEST_DONE) {
        WLOG(WS_LOG_DEBUG, "Message ID %u not allowed by %s %s",
                msg, "server", "before the service request");
        return 0;
    }

    /* Has client userauth started? */
    /* Allows the server to receive up to KEXDH GEX Request during KEX. */
    if (ssh->acceptState < ACCEPT_KEYED) {
        if (msg > MSGID_KEXDH_GEX_REQUEST) {
            return 0;
        }
    }

    /* Is server userauth complete? */
    if (ssh->acceptState < ACCEPT_SERVER_USERAUTH_SENT) {
        /* The server should only receive the user auth request message,
         * it should not accept the other user auth messages, it sends
         * them. (>50) */
        /* Explicitly check for messages not allowed before user
         * authentication has completed. */
        if (MSGIDLIMIT_POST_USERAUTH(msg)) {
            WLOG(WS_LOG_DEBUG, "Message ID %u not allowed by %s %s",
                    msg, "server", "before user authentication is complete");
            return 0;
        }
        /* Explicitly check for the user authentication messages that
         * only the server sends, it shouldn't receive them. */
        if ((msg > MSGID_USERAUTH_REQUEST) &&
            (msg != MSGID_USERAUTH_INFO_RESPONSE)) {
            WLOG(WS_LOG_DEBUG, "Message ID %u not allowed by %s %s",
                    msg, "server", "during user authentication");
            return 0;
        }
    }
    else {
        if (msg >= MSGID_USERAUTH_REQUEST && msg < MSGID_GLOBAL_REQUEST) {
            WLOG(WS_LOG_DEBUG, "Message ID %u not allowed by %s %s",
                    msg, "server", "after user authentication");
            return 0;
        }
    }

    return 1;
}
#endif /* NO_WOLFSSH_SERVER */


#ifndef NO_WOLFSSH_CLIENT
INLINE static int IsMessageAllowedClient(WOLFSSH *ssh, byte msg)
{
    /* Only the client should send these messages, never receive. */
    if (msg == MSGID_SERVICE_REQUEST || msg == MSGID_USERAUTH_REQUEST ||
            msg == MSGID_USERAUTH_INFO_RESPONSE ||
            msg == MSGID_KEXDH_INIT || /* 30: also ECDH, KEM, GEX_REQ_OLD */
            msg == MSGID_KEXDH_GEX_INIT ||
            msg == MSGID_KEXDH_GEX_REQUEST) {
        WLOG(WS_LOG_DEBUG, "Message ID %u not allowed by %s %s",
                msg, "client", "ever");
        ssh->error = WS_MSGID_NOT_ALLOWED_E;
        return 0;
    }

    if (msg == MSGID_SERVICE_ACCEPT) {
        /* RFC 4253 section 7.1: no service accept once the peer's KEXINIT
         * lands. connectState doesn't track a rekey. */
        if (ssh->isKeying & WOLFSSH_PEER_IS_KEYING) {
            WLOG(WS_LOG_DEBUG, "Message ID %u not allowed by %s %s",
                    msg, "client", "when keying");
            ssh->error = WS_MSGID_NOT_ALLOWED_E;
            return 0;
        }

        if (ssh->connectState == CONNECT_CLIENT_USERAUTH_REQUEST_SENT) {
            return 1;
        }
        else {
            WLOG(WS_LOG_DEBUG, "Message ID %u not allowed by %s %s",
                    msg, "client", "after starting user auth");
            return 0;
        }
    }

    /* Transport Layer Generic messages are always allowed. */
    if (MSGIDLIMIT_TRANS_GEN(msg)) {
        return 1;
    }

    /* Is KEX complete? */
    if (MSGIDLIMIT_TRANS(msg)) {
        if (ssh->isKeying & WOLFSSH_PEER_IS_KEYING) {
            /* MSGID_KEXINIT not allowed when keying. */
            if (msg == MSGID_KEXINIT) {
                WLOG(WS_LOG_DEBUG, "Message ID %u not allowed by %s %s",
                        msg, "client", "when keying");
                ssh->error = WS_MSGID_NOT_ALLOWED_E;
                return 0;
            }

            /* Error if expecting a specific message and didn't receive. */
            if (ssh->handshake && ssh->handshake->expectMsgId != MSGID_NONE) {
                /* The explicit expectMsgId check supersedes the old
                 * IsMessageAllowedKeying() stub for rekey filtering. */
                if (msg != ssh->handshake->expectMsgId) {
                    WLOG(WS_LOG_DEBUG,
                            "Message ID %u not the expected message %u",
                            msg, ssh->handshake->expectMsgId);
                    ssh->error = WS_MSGID_NOT_ALLOWED_E;
                    return 0;
                }
                else {
                    /* Got the expected message, clear expectation. */
                    ssh->handshake->expectMsgId = MSGID_NONE;
                    return 1;
                }
            }
        }
        else {
            /* MSGID_KEXINIT only allowed when not keying. */
            if (msg == MSGID_KEXINIT) {
                return 1;
            }

            /* All other transport KEX and ALGO messages are not allowed
             * when not keying. */
            WLOG(WS_LOG_DEBUG, "Message ID %u not allowed by %s %s",
                    msg, "client", "when not keying");
            ssh->error = WS_MSGID_NOT_ALLOWED_E;
            return 0;
        }
    }

    /* Is client userauth complete? */
    if (ssh->connectState < CONNECT_SERVER_USERAUTH_ACCEPT_DONE) {
        /* The endpoints should not allow message IDs greater than or
         * equal to msgid 80 before user authentication is complete.
         * Per RFC 4252 section 6. */
        if (MSGIDLIMIT_POST_USERAUTH(msg)) {
            WLOG(WS_LOG_DEBUG, "Message ID %u not allowed by %s %s",
                    msg, "client", "before user authentication is complete");
            ssh->error = WS_MSGID_NOT_ALLOWED_E;
            return 0;
        }
        else if (MSGIDLIMIT_AUTH(msg)) {
            /* No userauth message, the banner included, before our first
             * request. wolfSSH_connect() sends it before reading past the
             * service accept. */
            if (ssh->connectState < CONNECT_CLIENT_USERAUTH_SENT) {
                WLOG(WS_LOG_DEBUG, "Message ID %u not allowed by %s %s",
                        msg, "client", "before sending userauth request");
                ssh->error = WS_MSGID_NOT_ALLOWED_E;
                return 0;
            }
            return 1;
        }
    }
    else {
        if (MSGIDLIMIT_POST_USERAUTH(msg)) {
            return 1;
        }
        else if (MSGIDLIMIT_AUTH(msg)) {
            WLOG(WS_LOG_DEBUG, "Message ID %u not allowed by %s %s",
                    msg, "client", "after user authentication");
            ssh->error = WS_MSGID_NOT_ALLOWED_E;
            return 0;
        }
    }

    return 0;
}
#endif /* NO_WOLFSSH_CLIENT */


/* 'state' argument is for if trying to send a message or receive one.
 * Returns 1 if allowed 0 if not allowed.
 *
 * The side helpers implement the receive policy only; 'state' is unused,
 * and both WS_MSG_SEND callers ask about channel messages that no role
 * list names. IDs 30 to 49 are per KEX method, so those lists hold for
 * the methods in cannedKexAlgoNames, not the ids; RFC 4432 and RFC 4462
 * send some of those ids the other way. */
INLINE static int IsMessageAllowed(WOLFSSH *ssh, byte msg, byte state)
{
    /* Strict KEX (Terrapin mitigation). Nothing in the initial KEX is
     * authenticated, so any packet spliced into it shifts the receiver's
     * sequence number, and that shift is the attack. Take an allow list
     * rather than name the messages to refuse: until the peer's NEWKEYS
     * lands, the only things it can legitimately send are DISCONNECT and
     * the key exchange itself. IGNORE, DEBUG, UNIMPLEMENTED, EXT_INFO and
     * the unassigned transport IDs are all otherwise accepted here, and
     * every one of them counts against peerSeq. DISCONNECT stays allowed
     * so a peer can still tear the connection down. */
    if (state == WS_MSG_RECV && ssh->useStrictKex &&
            !ssh->initialKexDone) {
        if (msg != MSGID_DISCONNECT && msg != MSGID_KEXINIT &&
                msg != MSGID_NEWKEYS && !MSGIDLIMIT_TRANS_KEX(msg)) {
            WLOG(WS_LOG_DEBUG,
                    "Message ID %u not allowed during the initial strict KEX",
                    msg);
            ssh->error = WS_MSGID_NOT_ALLOWED_E;
            return 0;
        }
    }

    /* RFC 4253 section 7.1: a keying peer sends only transport messages.
     * Our flag proves nothing; its messages may predate our KEXINIT. */
    if (state == WS_MSG_RECV && (ssh->isKeying & WOLFSSH_PEER_IS_KEYING) &&
            msg > MSGIDLIMIT_TRANS_MAX) {
        WLOG(WS_LOG_DEBUG, "Message ID %u not allowed while the peer is keying",
                msg);
        ssh->error = WS_MSGID_NOT_ALLOWED_E;
        return 0;
    }

#ifndef NO_WOLFSSH_SERVER
    if (ssh->ctx->side == WOLFSSH_ENDPOINT_SERVER) {
        return IsMessageAllowedServer(ssh, msg);
    }
#endif /* NO_WOLFSSH_SERVER */
#ifndef NO_WOLFSSH_CLIENT
    if (ssh->ctx->side == WOLFSSH_ENDPOINT_CLIENT) {
        return IsMessageAllowedClient(ssh, msg);
    }
#endif /* NO_WOLFSSH_CLIENT */
    (void)state;
    return 0;
}


static const char cannedKexAlgoNames[] =
#if !defined(WOLFSSH_NO_CURVE25519_MLKEM768_SHA256)
    "mlkem768x25519-sha256,"
#endif
#if !defined(WOLFSSH_NO_NISTP384_MLKEM1024_SHA384)
    "mlkem1024nistp384-sha384,"
#endif
#if !defined(WOLFSSH_NO_NISTP256_MLKEM768_SHA256)
    "mlkem768nistp256-sha256,"
#endif
#ifndef WOLFSSH_NO_SNTRUP761X25519_SHA512
    "sntrup761x25519-sha512,"
    "sntrup761x25519-sha512@openssh.com,"
#endif
#ifndef WOLFSSH_NO_CURVE25519_SHA256
    "curve25519-sha256,"
    "curve25519-sha256@libssh.org,"
#endif
#if !defined(WOLFSSH_NO_ECDH_SHA2_NISTP521)
    "ecdh-sha2-nistp521,"
#endif
#if !defined(WOLFSSH_NO_ECDH_SHA2_NISTP384)
    "ecdh-sha2-nistp384,"
#endif
#if !defined(WOLFSSH_NO_ECDH_SHA2_NISTP256)
    "ecdh-sha2-nistp256,"
#endif
#if !defined(WOLFSSH_NO_DH_GROUP14_SHA256)
    "diffie-hellman-group14-sha256,"
#endif
#if !defined(WOLFSSH_NO_DH_GROUP16_SHA512)
    "diffie-hellman-group16-sha512,"
#endif
#if !defined(WOLFSSH_NO_DH_GEX_SHA256)
    "diffie-hellman-group-exchange-sha256,"
#endif
#ifdef WOLFSSH_NO_SHA1_SOFT_DISABLE
    #if !defined(WOLFSSH_NO_DH_GROUP14_SHA1)
        "diffie-hellman-group14-sha1,"
    #endif
    #if !defined(WOLFSSH_NO_DH_GROUP1_SHA1)
        "diffie-hellman-group1-sha1,"
    #endif
#endif /* WOLFSSH_NO_SHA1_SOFT_DISABLE */
    "";

#ifndef WOLFSSH_NO_SSH_RSA_SHA1
    #ifdef WOLFSSH_CERTS
        static const char cannedKeyAlgoX509RsaNames[] = "x509v3-ssh-rsa";
    #endif
#endif
#ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP256
    static const char cannedKeyAlgoEcc256Names[] = "ecdsa-sha2-nistp256";
    #ifdef WOLFSSH_CERTS
        static const char cannedKeyAlgoX509Ecc256Names[] =
                "x509v3-ecdsa-sha2-nistp256";
    #endif
#endif
#ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP384
    static const char cannedKeyAlgoEcc384Names[] = "ecdsa-sha2-nistp384";
    #ifdef WOLFSSH_CERTS
        static const char cannedKeyAlgoX509Ecc384Names[] =
                "x509v3-ecdsa-sha2-nistp384";
    #endif
#endif
#ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP521
    static const char cannedKeyAlgoEcc521Names[] = "ecdsa-sha2-nistp521";
    #ifdef WOLFSSH_CERTS
        static const char cannedKeyAlgoX509Ecc521Names[] =
                "x509v3-ecdsa-sha2-nistp521";
    #endif
#endif
#ifndef WOLFSSH_NO_SSH_RSA_SHA1
    /* Used for both the signature algorithm and the RSA key format. */
    static const char cannedKeyAlgoSshRsaNames[] = "ssh-rsa";
#endif
#ifndef WOLFSSH_NO_RSA_SHA2_256
    static const char cannedKeyAlgoRsaSha2_256Names[] = "rsa-sha2-256";
#endif
#ifndef WOLFSSH_NO_RSA_SHA2_512
    static const char cannedKeyAlgoRsaSha2_512Names[] = "rsa-sha2-512";
#endif
#ifndef WOLFSSH_NO_ED25519
    static const char cannedKeyAlgoEd25519Name[] = "ssh-ed25519";
#endif
#ifdef WOLFSSH_CERTS
#ifndef WOLFSSH_NO_MLDSA44
    static const char cannedKeyAlgoX509Mldsa44Names[] = "x509v3-ssh-mldsa-44";
#endif
#ifndef WOLFSSH_NO_MLDSA65
    static const char cannedKeyAlgoX509Mldsa65Names[] = "x509v3-ssh-mldsa-65";
#endif
#ifndef WOLFSSH_NO_MLDSA87
    static const char cannedKeyAlgoX509Mldsa87Names[] = "x509v3-ssh-mldsa-87";
#endif
#endif /* WOLFSSH_CERTS */
#ifdef WOLFSSH_OSSH_CERTS
#ifndef WOLFSSH_NO_RSA_SHA2_256
    static const char cannedKeyAlgoOsshRsaSha2_256CertName[] =
        "rsa-sha2-256-cert-v01@openssh.com";
#endif
#ifndef WOLFSSH_NO_RSA_SHA2_512
    static const char cannedKeyAlgoOsshRsaSha2_512CertName[] =
        "rsa-sha2-512-cert-v01@openssh.com";
#endif
#endif /* WOLFSSH_OSSH_CERTS */

/* ML-DSA listed first (post-quantum priority), then ECDSA, ED25519, RSA. */
static const char cannedKeyAlgoNames[] =
#ifndef WOLFSSH_NO_MLDSA87_ED448
    "ssh-mldsa87-ed448@wolfssl.com,"
#endif
#ifndef WOLFSSH_NO_MLDSA87_ES384
    "ssh-mldsa87-es384@wolfssl.com,"
#endif
#ifndef WOLFSSH_NO_MLDSA65_ED25519
    "ssh-mldsa65-ed25519@wolfssl.com,"
#endif
#ifndef WOLFSSH_NO_MLDSA65_ES256
    "ssh-mldsa65-es256@wolfssl.com,"
#endif
#ifndef WOLFSSH_NO_MLDSA44_ED25519
    "ssh-mldsa44-ed25519,"
    "ssh-mldsa44-ed25519@openssh.com,"
#endif
#ifndef WOLFSSH_NO_MLDSA44_ES256
    "ssh-mldsa44-es256@wolfssl.com,"
#endif
#ifndef WOLFSSH_NO_MLDSA87
    "ssh-mldsa-87,"
#endif
#ifndef WOLFSSH_NO_MLDSA65
    "ssh-mldsa-65,"
#endif
#ifndef WOLFSSH_NO_MLDSA44
    "ssh-mldsa-44,"
#endif
#ifdef WOLFSSH_CERTS
    #ifndef WOLFSSH_NO_MLDSA87
        "x509v3-ssh-mldsa-87,"
    #endif
    #ifndef WOLFSSH_NO_MLDSA65
        "x509v3-ssh-mldsa-65,"
    #endif
    #ifndef WOLFSSH_NO_MLDSA44
        "x509v3-ssh-mldsa-44,"
    #endif
#endif /* WOLFSSH_CERTS */
#ifndef WOLFSSH_NO_ED25519
    "ssh-ed25519,"
#endif /* WOLFSSH_NO_ED25519 */
#ifndef WOLFSSH_NO_RSA_SHA2_256
    "rsa-sha2-256,"
#endif /* WOLFSSH_NO_RSA_SHA2_256 */
#ifndef WOLFSSH_NO_RSA_SHA2_512
    "rsa-sha2-512,"
#endif /* WOLFSSH_NO_RSA_SHA2_512 */
#ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP256
    "ecdsa-sha2-nistp256,"
#endif /* WOLFSSH_NO_ECDSA_SHA2_NISTP256 */
#ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP384
    "ecdsa-sha2-nistp384,"
#endif /* WOLFSSH_NO_ECDSA_SHA2_NISTP384 */
#ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP521
    "ecdsa-sha2-nistp521,"
#endif /* WOLFSSH_NO_ECDSA_SHA2_NISTP521 */
#ifdef WOLFSSH_CERTS
    #ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP256
        "x509v3-ecdsa-sha2-nistp256,"
    #endif /* WOLFSSH_NO_ECDSA_SHA2_NISTP256 */
    #ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP384
        "x509v3-ecdsa-sha2-nistp384,"
    #endif /* WOLFSSH_NO_ECDSA_SHA2_NISTP384 */
    #ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP521
        "x509v3-ecdsa-sha2-nistp521,"
    #endif /* WOLFSSH_NO_ECDSA_SHA2_NISTP521 */
    #ifdef WOLFSSH_NO_SHA1_SOFT_DISABLE
        "x509v3-ssh-rsa,"
    #endif /* WOLFSSH_NO_SHA1_SOFT_DISABLE */
#endif /* WOLFSSH_CERTS */
#ifdef WOLFSSH_OSSH_CERTS
    #ifndef WOLFSSH_NO_ED25519
        "ssh-ed25519-cert-v01@openssh.com,"
    #endif
    #ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP256
        "ecdsa-sha2-nistp256-cert-v01@openssh.com,"
    #endif
    #ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP384
        "ecdsa-sha2-nistp384-cert-v01@openssh.com,"
    #endif
    #ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP521
        "ecdsa-sha2-nistp521-cert-v01@openssh.com,"
    #endif
    #ifndef WOLFSSH_NO_OSSH_CERT_RSA
        /* The legacy name, offered only where ssh-rsa is, as OpenSSH
         * dropped it from its defaults with ssh-rsa. */
        #if defined(WOLFSSH_NO_SHA1_SOFT_DISABLE) && \
            !defined(WOLFSSH_NO_SSH_RSA_SHA1)
            "ssh-rsa-cert-v01@openssh.com,"
        #endif
        #ifndef WOLFSSH_NO_RSA_SHA2_256
            "rsa-sha2-256-cert-v01@openssh.com,"
        #endif
        #ifndef WOLFSSH_NO_RSA_SHA2_512
            "rsa-sha2-512-cert-v01@openssh.com,"
        #endif
    #endif
#endif /* WOLFSSH_OSSH_CERTS */
#ifdef WOLFSSH_NO_SHA1_SOFT_DISABLE
    "ssh-rsa,"
#endif /* WOLFSSH_NO_SHA1_SOFT_DISABLE */
    "";

#ifdef WOLFSSH_OSSH_CERTS
/* Like cannedKeyAlgoNames but without the OpenSSH certificate
 * ("*-cert-v01@openssh.com") names: host-cert verification is unimplemented, so
 * a client must not advertise them as host keys. Keep plain/X.509 in sync. */
static const char cannedKeyAlgoNamesHostKey[] =
#ifndef WOLFSSH_NO_MLDSA87_ED448
    "ssh-mldsa87-ed448@wolfssl.com,"
#endif
#ifndef WOLFSSH_NO_MLDSA87_ES384
    "ssh-mldsa87-es384@wolfssl.com,"
#endif
#ifndef WOLFSSH_NO_MLDSA65_ED25519
    "ssh-mldsa65-ed25519@wolfssl.com,"
#endif
#ifndef WOLFSSH_NO_MLDSA65_ES256
    "ssh-mldsa65-es256@wolfssl.com,"
#endif
#ifndef WOLFSSH_NO_MLDSA44_ED25519
    "ssh-mldsa44-ed25519,"
    "ssh-mldsa44-ed25519@openssh.com,"
#endif
#ifndef WOLFSSH_NO_MLDSA44_ES256
    "ssh-mldsa44-es256@wolfssl.com,"
#endif
#ifndef WOLFSSH_NO_MLDSA87
    "ssh-mldsa-87,"
#endif
#ifndef WOLFSSH_NO_MLDSA65
    "ssh-mldsa-65,"
#endif
#ifndef WOLFSSH_NO_MLDSA44
    "ssh-mldsa-44,"
#endif
#ifdef WOLFSSH_CERTS
    #ifndef WOLFSSH_NO_MLDSA87
        "x509v3-ssh-mldsa-87,"
    #endif
    #ifndef WOLFSSH_NO_MLDSA65
        "x509v3-ssh-mldsa-65,"
    #endif
    #ifndef WOLFSSH_NO_MLDSA44
        "x509v3-ssh-mldsa-44,"
    #endif
#endif /* WOLFSSH_CERTS */
#ifndef WOLFSSH_NO_ED25519
    "ssh-ed25519,"
#endif /* WOLFSSH_NO_ED25519 */
#ifndef WOLFSSH_NO_RSA_SHA2_256
    "rsa-sha2-256,"
#endif/* WOLFSSH_NO_RSA_SHA2_256 */
#ifndef WOLFSSH_NO_RSA_SHA2_512
    "rsa-sha2-512,"
#endif /* WOLFSSH_NO_RSA_SHA2_512 */
#ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP256
    "ecdsa-sha2-nistp256,"
#endif /* WOLFSSH_NO_ECDSA_SHA2_NISTP256 */
#ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP384
    "ecdsa-sha2-nistp384,"
#endif /* WOLFSSH_NO_ECDSA_SHA2_NISTP384 */
#ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP521
    "ecdsa-sha2-nistp521,"
#endif /* WOLFSSH_NO_ECDSA_SHA2_NISTP521 */
#ifdef WOLFSSH_CERTS
    #ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP256
        "x509v3-ecdsa-sha2-nistp256,"
    #endif /* WOLFSSH_NO_ECDSA_SHA2_NISTP256 */
    #ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP384
        "x509v3-ecdsa-sha2-nistp384,"
    #endif /* WOLFSSH_NO_ECDSA_SHA2_NISTP384 */
    #ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP521
        "x509v3-ecdsa-sha2-nistp521,"
    #endif /* WOLFSSH_NO_ECDSA_SHA2_NISTP521 */
    #ifdef WOLFSSH_NO_SHA1_SOFT_DISABLE
        "x509v3-ssh-rsa,"
    #endif /* WOLFSSH_NO_SHA1_SOFT_DISABLE */
#endif /* WOLFSSH_CERTS */
#ifdef WOLFSSH_NO_SHA1_SOFT_DISABLE
    "ssh-rsa,"
#endif /* WOLFSSH_NO_SHA1_SOFT_DISABLE */
    "";
#else
/* No OpenSSH certificate names are present, so the host-key list is identical
 * to cannedKeyAlgoNames. */
#define cannedKeyAlgoNamesHostKey cannedKeyAlgoNames
#endif /* WOLFSSH_OSSH_CERTS */

#if !defined(WOLFSSH_NO_CHACHA20_POLY1305)
    #define CANNED_CHACHA_NAMES \
        "chacha20-poly1305," \
        "chacha20-poly1305@openssh.com,"
#else
    #define CANNED_CHACHA_NAMES ""
#endif

/* The chacha20-poly1305 names lead, so the list without them starts at
 * cannedEncAlgoNamesNoChacha. */
static const char cannedEncAlgoNames[] =
    CANNED_CHACHA_NAMES
#if !defined(WOLFSSH_NO_AES_GCM)
    "aes256-gcm@openssh.com,"
    "aes192-gcm@openssh.com,"
    "aes128-gcm@openssh.com,"
#endif
#if !defined(WOLFSSH_NO_AES_CTR)
    "aes256-ctr,"
    "aes192-ctr,"
    "aes128-ctr,"
#endif
#if !defined(WOLFSSH_NO_AES_CBC) && defined(WOLFSSH_NO_AES_CBC_SOFT_DISABLE)
    "aes256-cbc,"
    "aes192-cbc,"
    "aes128-cbc,"
#endif
    "";

#define cannedEncAlgoNamesNoChacha \
    (cannedEncAlgoNames + sizeof(CANNED_CHACHA_NAMES) - 1)

static const char cannedMacAlgoNames[] =
#if !defined(WOLFSSH_NO_HMAC_SHA2_256)
    "hmac-sha2-256,"
#endif
#if !defined(WOLFSSH_NO_HMAC_SHA2_512)
    "hmac-sha2-512,"
#endif
#if defined(WOLFSSH_NO_SHA1_SOFT_DISABLE)
    #if !defined(WOLFSSH_NO_HMAC_SHA1_96)
        "hmac-sha1-96,"
    #endif
    #if !defined(WOLFSSH_NO_HMAC_SHA1)
        "hmac-sha1,"
    #endif
#endif /* WOLFSSH_NO_SHA1_SOFT_DISABLE */
    "";

static const char cannedNoneNames[] = "none";


WOLFSSH_CTX* CtxInit(WOLFSSH_CTX* ctx, byte side, void* heap)
{
    word32 idx, count;

    WLOG(WS_LOG_DEBUG, "Entering CtxInit()");

    if (ctx == NULL)
        return ctx;

    WMEMSET(ctx, 0, sizeof(WOLFSSH_CTX));

    if (heap)
        ctx->heap = heap;

    ctx->side = side;
#ifndef WOLFSSH_USER_IO
    ctx->ioRecvCb = wsEmbedRecv;
    ctx->ioSendCb = wsEmbedSend;
#endif /* WOLFSSH_USER_IO */
    ctx->highwaterMark = DEFAULT_HIGHWATER_MARK;
    ctx->msgHighwaterMark = WOLFSSH_DEFAULT_MSG_HIGHWATER_MARK;
    ctx->highwaterCb = wsHighwater;
#if defined(WOLFSSH_SCP) && !defined(WOLFSSH_SCP_USER_CALLBACKS)
    ctx->scpRecvCb = wsScpRecvCallback;
    ctx->scpSendCb = wsScpSendCallback;
#endif /* WOLFSSH_SCP */
    ctx->banner = NULL;
    ctx->bannerSz = 0;
#ifdef WOLFSSH_CERTS
    ctx->certMan = wolfSSH_CERTMAN_new(ctx->heap);
    if (ctx->certMan == NULL)
        return NULL;
    /* A server verifies user certs and a client host certs; the side picks
     * which RFC 6187 key purpose the leaf must allow. */
    wolfSSH_CERTMAN_SetSide(ctx->certMan, side);
#endif /* WOLFSSH_CERTS */
    ctx->windowSz = DEFAULT_WINDOW_SZ;
    ctx->maxPacketSz = DEFAULT_MAX_PACKET_SZ;
    ctx->maxAuthAttempts = DEFAULT_MAX_AUTH_ATTEMPTS;
    ctx->sendStrictKex = 1; /* default-enabled, callers can opt out */
    ctx->sshProtoIdStr = sshProtoIdStr;
    ctx->sshProtoIdStrSz = (word32)(sizeof(sshProtoIdStr) - 1);
    ctx->algoListKex = cannedKexAlgoNames;
    if (side == WOLFSSH_ENDPOINT_CLIENT) {
        ctx->algoListKey = cannedKeyAlgoNamesHostKey;
    }
    ctx->algoListCipher = cannedEncAlgoNames;
    ctx->algoListMac = cannedMacAlgoNames;
    ctx->algoListKeyAccepted = cannedKeyAlgoNames;

    count = (word32)(sizeof(ctx->privateKey)
            / sizeof(ctx->privateKey[0]));
    for (idx = 0; idx < count; idx++) {
        ctx->privateKey[idx].publicKeyFmt = ID_NONE;
    }
    count = (word32)(sizeof(ctx->publicKeyAlgo)
            / sizeof(ctx->publicKeyAlgo[0]));
    for (idx = 0; idx < count; idx++) {
        ctx->publicKeyAlgo[idx] = ID_NONE;
    }

    return ctx;
}


#ifdef WOLFSSH_WINDOWS_CERT_STORE
/* Returns 1 if the slot is genuinely backed by the MS Certificate Store.
 * Requires a live cert context and no in-memory private key, so a slot that
 * was later overwritten by a file-based key (which clears these) is not
 * mistaken for a cert-store key. */
static INLINE int IsCertStoreKey(const WOLFSSH_PVT_KEY* pvtKey)
{
    return pvtKey != NULL && pvtKey->useCertStore
            && pvtKey->certStoreContext != NULL && pvtKey->key == NULL;
}


/* Release any MS Certificate Store state held by a private key slot and reset
 * the cert-store fields so the slot is no longer treated as cert-store backed.
 * The certificate DER copied out of the store is released as well, so a slot
 * can never pair a store certificate with a key from another source. Only a
 * slot that is cert-store backed is touched, so a file certificate installed
 * on the slot is left alone. */
static void ClearCertStoreKey(WOLFSSH_CTX* ctx, WOLFSSH_PVT_KEY* pvtKey)
{
    if (!pvtKey->useCertStore) {
        return;
    }

    /* Deliberately keyed on useCertStore alone, wider than IsCertStoreKey():
     * a slot in a broken half-store state (flag set, context or key state
     * inconsistent) still gets its store resources released here even though
     * the signing paths would no longer treat it as store backed. */
    if (!IsCertStoreKey(pvtKey)) {
        WLOG(WS_LOG_DEBUG, "ClearCertStoreKey: releasing a slot with "
             "inconsistent cert-store state");
    }

    if (pvtKey->certStoreContext != NULL) {
        CertFreeCertificateContext((PCCERT_CONTEXT)pvtKey->certStoreContext);
        pvtKey->certStoreContext = NULL;
    }
#ifdef WOLFSSH_CERTS
    if (pvtKey->cert != NULL) {
        WFREE(pvtKey->cert, ctx->heap, DYNTYPE_CERT);
        pvtKey->cert = NULL;
        pvtKey->certSz = 0;
    }
#endif
    pvtKey->useCertStore = 0;
}
#endif /* WOLFSSH_WINDOWS_CERT_STORE */


void CtxResourceFree(WOLFSSH_CTX* ctx)
{
    WLOG(WS_LOG_DEBUG, "Entering CtxResourceFree()");

    if (ctx->privateKeyCount > 0) {
        word32 i;

        for (i = 0; i < ctx->privateKeyCount; i++) {
            if (ctx->privateKey[i].key != NULL) {
                WS_FORCEZERO(ctx->privateKey[i].key, ctx->privateKey[i].keySz);
                WFREE(ctx->privateKey[i].key, ctx->heap, DYNTYPE_PRIVKEY);
                ctx->privateKey[i].key = NULL;
                ctx->privateKey[i].keySz = 0;
            }
            #ifndef WOLFSSH_NO_MLDSA
            ClearMlDsaHostPubKey(&ctx->privateKey[i], ctx->heap);
            #endif
            #ifdef WOLFSSH_CERTS
            if (ctx->privateKey[i].cert != NULL) {
                WFREE(ctx->privateKey[i].cert, ctx->heap, DYNTYPE_CERT);
                ctx->privateKey[i].cert = NULL;
                ctx->privateKey[i].certSz = 0;
            }
#ifdef WOLFSSH_WINDOWS_CERT_STORE
            ClearCertStoreKey(ctx, &ctx->privateKey[i]);
#endif /* WOLFSSH_WINDOWS_CERT_STORE */
            #endif
            ctx->privateKey[i].publicKeyFmt = ID_NONE;
        }
        ctx->privateKeyCount = 0;
    }
#ifdef WOLFSSH_CERTS
    if (ctx->certMan) {
        wolfSSH_CERTMAN_free(ctx->certMan);
    }
    ctx->certMan = NULL;
#endif
}


#ifdef WOLFSSH_TERM
/* default terminal resize handling callbacks */

#if defined(WOLFSSH_SSHD) && !defined(WOLFSSH_RESIZE_NO_DEFUALT)
#if defined(USE_WINDOWS_API)
static int WS_TermResize(WOLFSSH* ssh, word32 col, word32 row, word32 colP,
    word32 rowP, void* usrCtx)
{
    HANDLE* term = (HANDLE*)usrCtx;
    int ret = WS_SUCCESS;

    if (term != NULL) {
        char cmd[30]; /* 2 int values (11 chars max) plus \x1b[8 ; t */
        int cmdSz;
        DWORD wrtn = 0;

        cmdSz = (int)sizeof(cmd);
        /* VT control sequence for resizing window */
        cmdSz = snprintf(cmd, cmdSz, "\x1b[8;%d;%dt", row, col);
        if (cmdSz < 0 || cmdSz >= sizeof(cmd)) {
            ret = WS_FATAL_ERROR;
        }
        else {
            if (WriteFile(*term, cmd, cmdSz, &wrtn, 0) != TRUE) {
                WLOG(WS_LOG_ERROR, "Issue with pseudo console resize");
                ret = WS_FATAL_ERROR;
            }
        }
    }

    return ret;
}
#elif defined(HAVE_SYS_IOCTL_H)

#include <sys/ioctl.h>
static int WS_TermResize(WOLFSSH* ssh, word32 col, word32 row, word32 colP,
    word32 rowP, void* usrCtx)
{
    struct winsize s;
    int ret = WS_SUCCESS;
    int* fd = (int*)usrCtx;

    if (fd != NULL) {
        WMEMSET(&s, 0, sizeof s);
        s.ws_row = row;
        s.ws_col = col;
        s.ws_xpixel = colP;
        s.ws_ypixel = rowP;

        ioctl(*fd, TIOCSWINSZ, &s);
    }

    (void)ssh;
    return ret;
}
#else
    #define WOLFSSH_RESIZE_NO_DEFUALT
#endif
#endif /* WOLFSSH_SSHD */

#endif /* WOLFSSH_TERM */


static void CipherClear(Ciphers* cipher)
{
    if (cipher != NULL && cipher->isInit) {
        switch (cipher->cipherType) {
#ifndef WOLFSSH_NO_AES_CBC
            case ID_AES128_CBC:
            case ID_AES192_CBC:
            case ID_AES256_CBC:
                wc_AesFree(&cipher->cipher.aes);
                break;
#endif

#ifndef WOLFSSH_NO_AES_CTR
            case ID_AES128_CTR:
            case ID_AES192_CTR:
            case ID_AES256_CTR:
                wc_AesFree(&cipher->cipher.aes);
                break;
#endif

#ifndef WOLFSSH_NO_AES_GCM
            case ID_AES128_GCM:
            case ID_AES192_GCM:
            case ID_AES256_GCM:
                wc_AesFree(&cipher->cipher.aes);
                break;
#endif

#ifndef WOLFSSH_NO_CHACHA20_POLY1305
            case ID_CHACHA20_POLY1305:
            case ID_CHACHA20_POLY1305_OPENSSH:
                WS_FORCEZERO(&cipher->cipher.chacha,
                        sizeof(cipher->cipher.chacha));
                break;
#endif

            default:
                break;
        }
        cipher->cipherType = ID_NONE;
        cipher->isInit = 0;
    }
}


static int CipherSetKey(Ciphers* cipher, byte cryptId, int isEnc,
        const byte* iv, const byte* key, word32 keySz, void* heap)
{
    int ret = WS_SUCCESS;

    WLOG(WS_LOG_DEBUG, "Entering CipherSetKey()");

    if (cipher == NULL) {
        ret = WS_BAD_ARGUMENT;
    }

    if (ret == WS_SUCCESS) {
        int cryptErr = 0;

        CipherClear(cipher);

        switch (cryptId) {
            case ID_NONE:
                WOLFSSH_UNUSED(iv);
                WOLFSSH_UNUSED(key);
                WOLFSSH_UNUSED(keySz);
                WOLFSSH_UNUSED(heap);
                WOLFSSH_UNUSED(isEnc);
                WLOG(WS_LOG_DEBUG, "CSK:%s using cipher %s",
                        isEnc ? "" : " peer", "none");
                break;

#ifndef WOLFSSH_NO_AES_CBC
            case ID_AES128_CBC:
            case ID_AES192_CBC:
            case ID_AES256_CBC:
                WLOG(WS_LOG_DEBUG, "CSK:%s using cipher %s",
                        isEnc ? "" : " peer", "aes-cbc");
                if (iv != NULL) {
                    cryptErr = wc_AesInit(&cipher->cipher.aes, heap,
                            INVALID_DEVID);
                    if (cryptErr == 0) {
                        cipher->isInit = 1;
                        cipher->cipherType = cryptId;
                        cryptErr = wc_AesSetKey(&cipher->cipher.aes, key,
                                keySz, iv,
                                isEnc ? AES_ENCRYPTION : AES_DECRYPTION);
                    }
                }
                else {
                    ret = WS_BAD_ARGUMENT;
                }
                break;
#endif

#ifndef WOLFSSH_NO_AES_CTR
            case ID_AES128_CTR:
            case ID_AES192_CTR:
            case ID_AES256_CTR:
                WLOG(WS_LOG_DEBUG, "CSK:%s using cipher %s",
                        isEnc ? "" : " peer", "aes-ctr");
                if (iv != NULL) {
                    cryptErr = wc_AesInit(&cipher->cipher.aes, heap,
                            INVALID_DEVID);
                    if (cryptErr == 0) {
                        cipher->isInit = 1;
                        cipher->cipherType = cryptId;
                        cryptErr = wc_AesSetKey(&cipher->cipher.aes, key,
                                keySz, iv, AES_ENCRYPTION);
                    }
                }
                else {
                    ret = WS_BAD_ARGUMENT;
                }
                break;
#endif

#ifndef WOLFSSH_NO_AES_GCM
            case ID_AES128_GCM:
            case ID_AES192_GCM:
            case ID_AES256_GCM:
                WOLFSSH_UNUSED(iv);
                WLOG(WS_LOG_DEBUG, "CSK:%s using cipher %s",
                        isEnc ? "" : " peer", "aes-gcm");
                cryptErr = wc_AesInit(&cipher->cipher.aes, heap, INVALID_DEVID);
                if (cryptErr == 0) {
                    cipher->isInit = 1;
                    cipher->cipherType = cryptId;
                    cryptErr = wc_AesGcmSetKey(&cipher->cipher.aes, key, keySz);
                }
                break;
#endif

#ifndef WOLFSSH_NO_CHACHA20_POLY1305
            case ID_CHACHA20_POLY1305:
            case ID_CHACHA20_POLY1305_OPENSSH:
                WOLFSSH_UNUSED(iv);
                WLOG(WS_LOG_DEBUG, "CSK:%s using cipher %s",
                        isEnc ? "" : " peer", "chacha20-poly1305");
                if (keySz == CHACHA_POLY_KEY_SZ) {
                    cipher->isInit = 1;
                    cipher->cipherType = cryptId;
                    /* The first half keys the payload, the second half keys
                     * the packet length. */
                    cryptErr = wc_Chacha_SetKey(&cipher->cipher.chacha.main,
                            key, CHACHA_MAX_KEY_SZ);
                    if (cryptErr == 0)
                        cryptErr = wc_Chacha_SetKey(&cipher->cipher.chacha.hdr,
                                key + CHACHA_MAX_KEY_SZ, CHACHA_MAX_KEY_SZ);
                }
                else {
                    ret = WS_BAD_ARGUMENT;
                }
                break;
#endif

            default:
                WOLFSSH_UNUSED(iv);
                WOLFSSH_UNUSED(key);
                WOLFSSH_UNUSED(keySz);
                WOLFSSH_UNUSED(heap);
                WOLFSSH_UNUSED(isEnc);
                WLOG(WS_LOG_DEBUG, "CSK:%s using cipher %s",
                        isEnc ? "" : " peer", "invalid");
                ret = WS_INVALID_ALGO_ID;
                break;
        }

        if (ret == WS_SUCCESS && cryptErr != 0) {
            ret = WS_CRYPTO_FAILED;
            CipherClear(cipher);
        }
    }

    WLOG(WS_LOG_DEBUG, "Leaving CipherSetKey(), ret = %d", ret);
    return ret;
}


WOLFSSH* SshInit(WOLFSSH* ssh, WOLFSSH_CTX* ctx)
{
#if defined(STM32F2) || defined(STM32F4) || defined(FREESCALE_MQX)
    /* avoid name conflict in "stm32fnnnxx.h" */
    #undef  RNG
    #define RNG WC_RNG
#endif
    HandshakeInfo* handshake;
    WC_RNG*        rng;
    void*          heap;

    WLOG(WS_LOG_DEBUG, "Entering SshInit()");

    if (ssh == NULL || ctx == NULL)
        return ssh;
    heap = ctx->heap;

#ifdef WOLFSSH_STATIC_MEMORY
    if (heap != NULL) {
        WOLFSSL_HEAP_HINT* hint = (WOLFSSL_HEAP_HINT*)heap;

        if (hint->memory->flag & WOLFMEM_TRACK_STATS) {
            WOLFSSL_MEM_CONN_STATS* stats = NULL;

            stats = (WOLFSSL_MEM_CONN_STATS*)WMALLOC(
                    sizeof(WOLFSSL_MEM_CONN_STATS),
                    heap, DYNTYPE_SSH);
            if (stats == NULL) {
                WLOG(WS_LOG_DEBUG, "SshInit: Cannot track memory stats.\n");
                return NULL;
            }

            XMEMSET(stats, 0, sizeof(WOLFSSL_MEM_CONN_STATS));
            if (hint->stats != NULL) {
                WFREE(hint->stats, heap, DYNTYPE_SSH);
            }
            hint->stats = stats;
        }
    }
#endif /* WOLFSSH_STATIC_MEMORY */

    handshake = HandshakeInfoNew(heap);
    rng = (WC_RNG*)WMALLOC(sizeof(WC_RNG), heap, DYNTYPE_RNG);

    if (handshake == NULL || rng == NULL ||
            wc_InitRng_ex(rng, heap, INVALID_DEVID) != 0) {

        WLOG(WS_LOG_DEBUG, "SshInit: Cannot allocate memory.\n");
        WFREE(handshake, heap, DYNTYPE_HS);
        WFREE(rng, heap, DYNTYPE_RNG);
        WFREE(ssh, heap, DYNTYPE_SSH);
        return NULL;
    }

    WMEMSET(ssh, 0, sizeof(WOLFSSH));  /* default init to zeros */

    ssh->ctx         = ctx;
    ssh->error       = WS_SUCCESS;
#ifdef USE_WINDOWS_API
    ssh->rfd         = INVALID_SOCKET;
    ssh->wfd         = INVALID_SOCKET;
#else
    ssh->rfd         = -1;         /* set to invalid */
    ssh->wfd         = -1;         /* set to invalid */
#endif
    ssh->ioReadCtx   = &ssh->rfd;  /* prevent invalid access if not correctly */
    ssh->ioWriteCtx  = &ssh->wfd;  /* set */
    ssh->highwaterMark = ctx->highwaterMark;
    ssh->msgHighwaterMark = ctx->msgHighwaterMark;
    ssh->maxAuthAttempts = ctx->maxAuthAttempts;
    ssh->appChannels = ctx->appChannels;
    ssh->highwaterCtx  = (void*)ssh;
    ssh->reqSuccessCtx = (void*)ssh;
    ssh->fs            = NULL;
    ssh->acceptState = ACCEPT_BEGIN;
    ssh->clientState = CLIENT_BEGIN;
    ssh->isKeying    = 0; /* initial state of not keying yet */
    ssh->rekeyTrigger = 0; /* no key exchange asked for */
    ssh->rekeyHold = 0;
    ssh->rekeyRearm = 0;
    ssh->sendStrictKex = ctx->sendStrictKex;
    ssh->authId      = ID_USERAUTH_PUBLICKEY;
    ssh->supportedAuth[0] = ID_USERAUTH_PUBLICKEY;
    ssh->supportedAuth[1] = ID_USERAUTH_PASSWORD;
#ifdef WOLFSSH_KEYBOARD_INTERACTIVE
    ssh->supportedAuth[2] = ID_USERAUTH_KEYBOARD;
    ssh->supportedAuth[3] = ID_NONE; /* ID_NONE is treated as empty slot */
#else
    ssh->supportedAuth[2] = ID_NONE; /* ID_NONE is treated as empty slot */
#endif
    ssh->nextChannel = DEFAULT_NEXT_CHANNEL;
    ssh->blockSz     = MIN_BLOCK_SZ;
    ssh->encryptId   = ID_NONE;
    ssh->macId       = ID_NONE;
    ssh->peerBlockSz = MIN_BLOCK_SZ;
    ssh->rng         = rng;
    ssh->kSz         = (word32)sizeof(ssh->k);
    ssh->handshake   = handshake;
    ssh->connectChannelId = WOLFSSH_SESSION_SHELL;
    ssh->algoListKex = ctx->algoListKex;
    ssh->algoListKey = ctx->algoListKey;
    ssh->algoListCipher = ctx->algoListCipher;
    /* Without strict KEX, chacha20-poly1305 is open to Terrapin's
     * truncation, so the default list leaves it out. */
    if (!ssh->sendStrictKex && ssh->algoListCipher == cannedEncAlgoNames
            && cannedEncAlgoNamesNoChacha[0] != '\0') {
        ssh->algoListCipher = cannedEncAlgoNamesNoChacha;
    }
    ssh->algoListMac = ctx->algoListMac;
    ssh->algoListKeyAccepted = ctx->algoListKeyAccepted;
#ifdef WOLFSSH_SCP
    ssh->scpRequestState = SCP_PARSE_COMMAND;
    ssh->scpConfirmMsg   = NULL;
    ssh->scpConfirmMsgSz = 0;
    ssh->scpRecvMsg      = NULL;
    ssh->scpRecvMsgSz    = 0;
    ssh->scpRecvCtx      = NULL;
    #if !defined(WOLFSSH_SCP_USER_CALLBACKS) && !defined(NO_FILESYSTEM)
    ssh->scpSendCtx      = &(ssh->scpSendCbCtx);
    #else
    ssh->scpSendCtx      = NULL;
    #endif
    ssh->scpFileBuffer   = NULL;
    ssh->scpFileBufferSz = 0;
    ssh->scpFileName     = NULL;
    ssh->scpFileNameSz   = 0;
    ssh->scpFileNameCap  = 0;
    ssh->scpTimestamp    = 0;
    ssh->scpATime        = 0;
    ssh->scpMTime        = 0;
    ssh->scpRequestType  = WOLFSSH_SCP_SINGLE_FILE_REQUEST;
    ssh->scpFileHeaderSent = 0;
    ssh->scpNoProgress   = 0;
    ssh->scpIsRecursive  = 0;
    ssh->scpTargetIsDir  = 0;
    ssh->scpRenamedRoot  = 0;
    ssh->scpRecvDepth    = 0;
    ssh->scpDirection    = WOLFSSH_SCP_DIR_NONE;
    ssh->scpDirDepth     = 0;
    #if !defined(WOLFSSH_SCP_USER_CALLBACKS) && !defined(NO_FILESYSTEM)
    ssh->scpRecvPath     = NULL;
    ssh->scpRecvBaseSz   = 0;
    #ifdef WOLFSSH_HAVE_DIRFD
    ssh->scpRecvDirFd    = -1;
    ssh->scpRecvDirs     = NULL;
    #endif
    #endif
#endif

#ifdef WOLFSSH_SFTP
    ssh->sftpState   = SFTP_BEGIN;
#endif

#ifdef WOLFSSH_AGENT
    ssh->agentEnabled = ctx->agentEnabled;
#endif

#if defined(WOLFSSH_TERM) && defined(WOLFSSH_SSHD)
#ifndef WOLFSSH_RESIZE_NO_DEFUALT
    /* The default drives the pty a server set as the context. A client has
     * no pty to resize. */
    if (ctx->side == WOLFSSH_ENDPOINT_SERVER)
        ssh->termResizeCb = WS_TermResize;
#endif
#endif

    ssh->keyingCompletionCtx = (void*)ssh;

    if (BufferInit(&ssh->inputBuffer, 0, ctx->heap) != WS_SUCCESS  ||
        BufferInit(&ssh->outputBuffer, 0, ctx->heap) != WS_SUCCESS ||
        BufferInit(&ssh->keyingHold, 0, ctx->heap) != WS_SUCCESS) {

        wolfSSH_free(ssh);
        ssh = NULL;
    }

    return ssh;
}


void SshResourceFree(WOLFSSH* ssh, void* heap)
{
    /* when ssh holds resources, free here */
    WOLFSSH_UNUSED(heap);

    WLOG(WS_LOG_DEBUG, "Entering sshResourceFree()");

    ShrinkBuffer(&ssh->inputBuffer, 1);
    ShrinkBuffer(&ssh->outputBuffer, 1);
    ShrinkBuffer(&ssh->keyingHold, 1);
    /* Use the sizeof k, as kSz can change. */
    WS_FORCEZERO(ssh->k, sizeof(ssh->k));
    ssh->kSz = 0;
    HandshakeInfoFree(ssh->handshake, heap);
    WS_FORCEZERO(&ssh->keys, sizeof(Keys));
    WS_FORCEZERO(&ssh->peerKeys, sizeof(Keys));
    WS_FORCEZERO(ssh->h, sizeof(ssh->h));
    ssh->hSz = 0;
    WS_FORCEZERO(ssh->sessionId, sizeof(ssh->sessionId));
    ssh->sessionIdSz = 0;
    if (ssh->rng) {
        wc_FreeRng(ssh->rng);
        WFREE(ssh->rng, heap, DYNTYPE_RNG);
    }
    if (ssh->userName) {
        WFREE(ssh->userName, heap, DYNTYPE_STRING);
    }
    FreeChannelName(ssh, heap);
    if (ssh->peerProtoId) {
        WFREE(ssh->peerProtoId, heap, DYNTYPE_STRING);
    }
    if (ssh->channelList) {
        WOLFSSH_CHANNEL* cur = ssh->channelList;
        WOLFSSH_CHANNEL* next;
        while (cur) {
            next = cur->next;
            ChannelDelete(cur, heap);
            cur = next;
        }
    }
    CipherClear(&ssh->encryptCipher);
    CipherClear(&ssh->decryptCipher);
    if (ssh->peerSigId) {
        WFREE(ssh->peerSigId, heap, DYNTYPE_ID);
    }
#ifdef WOLFSSH_AGENT
    if (ssh->agentBindMsg) {
        WS_FORCEZERO(ssh->agentBindMsg, ssh->agentBindMsgSz);
        WFREE(ssh->agentBindMsg, heap, DYNTYPE_STRING);
        ssh->agentBindMsg = NULL;
        ssh->agentBindMsgSz = 0;
    }
#endif

#ifdef WOLFSSH_SCP
    if (ssh->scpConfirmMsg) {
        WFREE(ssh->scpConfirmMsg, heap, DYNTYPE_STRING);
        ssh->scpConfirmMsg = NULL;
        ssh->scpConfirmMsgSz = 0;
    }
    if (ssh->scpFileBuffer) {
        WS_FORCEZERO(ssh->scpFileBuffer, DEFAULT_SCP_BUFFER_SZ);
        WFREE(ssh->scpFileBuffer, heap, DYNTYPE_BUFFER);
        ssh->scpFileBuffer = NULL;
        ssh->scpFileBufferSz = 0;
    }
    if (ssh->scpFileName) {
        WFREE(ssh->scpFileName, heap, DYNTYPE_STRING);
        ssh->scpFileName = NULL;
        ssh->scpFileNameSz = 0;
        ssh->scpFileNameCap = 0;
    }
    if (ssh->scpRecvMsg) {
        WFREE(ssh->scpRecvMsg, heap, DYNTYPE_STRING);
        ssh->scpRecvMsg = NULL;
        ssh->scpRecvMsgSz = 0;
    }
    if (ssh->scpBasePathDynamic) {
        WFREE(ssh->scpBasePathDynamic, heap, DYNTYPE_BUFFER);
        ssh->scpBasePathDynamic = NULL;
        ssh->scpBasePathSz = 0;
    }
    if (ssh->scpRequestName) {
        WFREE(ssh->scpRequestName, heap, DYNTYPE_STRING);
        ssh->scpRequestName = NULL;
    }
    #if !defined(WOLFSSH_SCP_USER_CALLBACKS) && !defined(NO_FILESYSTEM)
    /* free send-side dir stack from any aborted recursive transfer */
    ScpSendCtxFreeDirs(ssh->fs, &ssh->scpSendCbCtx, heap);
    ScpRecvPathFree(ssh, heap);
    #endif
#endif
#ifdef WOLFSSH_SFTP
    if (ssh->sftpDefaultPath) {
        WFREE(ssh->sftpDefaultPath, heap, DYNTYPE_STRING);
        ssh->sftpDefaultPath = NULL;
    }
    if (ssh->sftpConfinePath) {
        WFREE(ssh->sftpConfinePath, heap, DYNTYPE_STRING);
        ssh->sftpConfinePath = NULL;
    }
#endif
#ifdef WOLFSSH_TERM
    if (ssh->modes) {
        WFREE(ssh->modes, heap, DYNTYPE_STRING);
        ssh->modesSz = 0;
    }
#endif
#ifdef WOLFSSH_FWD
    FwdRemoteFreeList(ssh, heap);
#endif
#ifdef WOLFSSH_STATIC_MEMORY
    if (heap) {
        WOLFSSL_HEAP_HINT* hint = (WOLFSSL_HEAP_HINT*)heap;
        if (hint->memory->flag & WOLFMEM_TRACK_STATS
                && hint->stats != NULL) {
            WFREE(hint->stats, heap, DYNTYPE_SSH);
            hint->stats = NULL;
        }
    }
#endif
}


#ifndef WOLFSSH_NO_MLDSA
/* True if id names one of the compiled-in composite ML-DSA/traditional
 * key types. Backed by WS_GetCompositeParams() rather than a raw ID
 * range check: each combo is gated by its own fine-grained #define
 * (see WS_GetCompositeParams()), so an individually-disabled combo is
 * correctly excluded even though its ID constant is still declared. */
static int IsCompositeMlDsaId(byte id)
{
    CompositeParams params;
    return WS_GetCompositeParams(id, &params) == WS_SUCCESS;
}
#endif


/* Free a private-key IdentifyAsn1Key() result. NULL safe. */
static void FreeKeySignature(WS_KeySignature* key, void* heap)
{
    if (key != NULL) {
        wolfSSH_KEY_clean(key);
        WFREE(key, heap, DYNTYPE_PRIVKEY);
    }
}


#ifndef WOLFSSH_NO_MLDSA
/* Nonzero when keyId is an ML-DSA level wolfSSH was built without. */
static int MlDsaIdDisabled(byte keyId)
{
    WOLFSSH_UNUSED(keyId);
    return
    #ifdef WOLFSSH_NO_MLDSA44
        keyId == ID_MLDSA44 ||
    #endif
    #ifdef WOLFSSH_NO_MLDSA65
        keyId == ID_MLDSA65 ||
    #endif
    #ifdef WOLFSSH_NO_MLDSA87
        keyId == ID_MLDSA87 ||
    #endif
        0;
}


/* MlDsaIdDisabled() for a decoded key. */
static int MlDsaLevelDisabled(MlDsaKey* key)
{
    byte level = 0;

    if (wc_MlDsaKey_GetParams(key, &level) != 0)
        return 0;
    if (level == WC_ML_DSA_44)
        return MlDsaIdDisabled(ID_MLDSA44);
    if (level == WC_ML_DSA_65)
        return MlDsaIdDisabled(ID_MLDSA65);
    if (level == WC_ML_DSA_87)
        return MlDsaIdDisabled(ID_MLDSA87);
    return 0;
}
#endif


void wolfSSH_KEY_clean(WS_KeySignature* key)
{
    if (key != NULL) {
        if (key->keyId == ID_SSH_RSA ||
            key->keyId == ID_X509V3_SSH_RSA
#if defined(WOLFSSH_OSSH_CERTS) && !defined(WOLFSSH_NO_OSSH_CERT_RSA)
            || key->keyId == ID_OSSH_CERT_RSA
#endif
            ) {
#ifndef WOLFSSH_NO_RSA
            wc_FreeRsaKey(&key->ks.rsa.key);
#endif
        }
        else if (key->keyId == ID_ED25519
#ifdef WOLFSSH_OSSH_CERTS
                 || key->keyId == ID_OSSH_CERT_ED25519
#endif
                 ) {
#ifndef WOLFSSH_NO_ED25519
            wc_ed25519_free(&key->ks.ed25519.key);
#endif
        }
#ifndef WOLFSSH_NO_MLDSA
        else if (key->keyId == ID_MLDSA44 ||
                 key->keyId == ID_MLDSA65 ||
                 key->keyId == ID_MLDSA87 ||
                 key->keyId == ID_X509V3_MLDSA44 ||
                 key->keyId == ID_X509V3_MLDSA65 ||
                 key->keyId == ID_X509V3_MLDSA87) {
            wc_MlDsaKey_Free(&key->ks.mldsa.key);
        }
        else if (IsCompositeMlDsaId(key->keyId)) {
            CompositeParams params;
            wc_MlDsaKey_Free(&key->ks.mldsa_composite.mldsa);
            if (WS_GetCompositeParams(key->keyId, &params) == WS_SUCCESS) {
                const CompositeTradOps* ops = WS_GetTradOps(params.tradType);
                if (ops != NULL) {
                    ops->free(&key->ks.mldsa_composite.trad);
                }
            }
        }
#endif
        else if (key->keyId == ID_ECDSA_SHA2_NISTP256 ||
                 key->keyId == ID_ECDSA_SHA2_NISTP384 ||
                 key->keyId == ID_ECDSA_SHA2_NISTP521 ||
                 key->keyId == ID_X509V3_ECDSA_SHA2_NISTP256 ||
                 key->keyId == ID_X509V3_ECDSA_SHA2_NISTP384 ||
                 key->keyId == ID_X509V3_ECDSA_SHA2_NISTP521
#ifdef WOLFSSH_OSSH_CERTS
                 || key->keyId == ID_OSSH_CERT_ECDSA_SHA2_NISTP256
                 || key->keyId == ID_OSSH_CERT_ECDSA_SHA2_NISTP384
                 || key->keyId == ID_OSSH_CERT_ECDSA_SHA2_NISTP521
#endif
                 ) {
#ifndef WOLFSSH_NO_ECDSA
            wc_ecc_free(&key->ks.ecc.key);
#endif
        }
    }
}


/*
 * Identifies the flavor of an ASN.1 key, RSA or ECDSA or MLDSA, and returns
 * the key
 * type ID. The process is to decode the key as if it was RSA and if that
 * fails try to load it as if ECDSA. Both public and private keys can be
 * decoded. For RSA keys, the key format is described as "ssh-rsa".
 *
 * Private-only ML-DSA keys have their public key derived here when
 * WOLFSSH_HAVE_MLDSA_DERIVE_PUB is set; otherwise, or when derivation
 * fails, they are rejected (WS_CRYPTO_FAILED, or WS_MEMORY_E if it ran
 * out of memory). A private ML-DSA key of a level disabled in wolfSSH is
 * rejected with WS_UNIMPLEMENTED_E. ECDSA derives and validates the public
 * key here.
 * Ed25519 allows missing public keys if HAVE_ED25519_MAKE_KEY is defined
 * (derived later at KEX); otherwise rejected.
 *
 * @param in        key to identify
 * @param inSz      size of key
 * @param isPrivate indicates private or public key
 * @param heap      heap to use for memory allocation
 * @param pkey      optionally return populated WS_KeySignature
 * @return          keyId as int, WS_MEMORY_E, WS_UNIMPLEMENTED_E,
 *                  WS_CRYPTO_FAILED
 */
int IdentifyAsn1Key(const byte* in, word32 inSz, int isPrivate, void* heap,
    WS_KeySignature **pkey)
{
    WS_KeySignature *key = NULL;
    word32 idx;
    int ret;
    int dynType = isPrivate ? DYNTYPE_PRIVKEY : DYNTYPE_PUBKEY;
    /* Set to the rejection code when a private key lacks a derivable
     * public key or is of a disabled ML-DSA level. Prevents a fallback
     * decode as another key type. */
    int noPubKeyRet = 0;
#ifndef WOLFSSH_NO_MLDSA
    byte mlDsaLevel = 0;
    int mlDsaInit = 0;
#endif
    WOLFSSH_UNUSED(dynType);

    if (pkey != NULL) {
        *pkey = NULL;
    }

    key = (WS_KeySignature*)WMALLOC(sizeof(WS_KeySignature), heap, dynType);
    if (key == NULL) {
        ret = WS_MEMORY_E;
    }
    else {
        WMEMSET(key, 0, sizeof(*key));
        key->keyId = ID_UNKNOWN;

#ifndef WOLFSSH_NO_RSA
        /* Check RSA key */
        if (key->keyId == ID_UNKNOWN) {
            idx = 0;
            ret = wc_InitRsaKey(&key->ks.rsa.key, NULL);

            if (ret == 0) {
                if (isPrivate) {
                    ret = wc_RsaPrivateKeyDecode(in, &idx,
                            &key->ks.rsa.key, inSz);
                }
                else {
                    ret = wc_RsaPublicKeyDecode(in, &idx,
                            &key->ks.rsa.key, inSz);
                }

                /* If decode was successful, this is an RSA key. */
                if (ret == 0) {
                    key->keyId = ID_SSH_RSA;
                } else {
                    wc_FreeRsaKey(&key->ks.rsa.key);
                }
            }
        }
#endif /* WOLFSSH_NO_RSA */
#ifndef WOLFSSH_NO_ECDSA
        /* Check ECDSA key */
        if (key->keyId == ID_UNKNOWN) {
            idx = 0;
            ret = wc_ecc_init_ex(&key->ks.ecc.key, heap, INVALID_DEVID);

            if (ret == 0) {
                if (isPrivate) {
                    ret = wc_EccPrivateKeyDecode(in, &idx,
                            &key->ks.ecc.key, inSz);
                }
                else {
                    ret = wc_EccPublicKeyDecode(in, &idx,
                            &key->ks.ecc.key, inSz);
                }

                /* If decode was successful, this is an ECDSA key. */
                if (ret == 0) {
                    int curveSupported = 1;

                    switch (wc_ecc_get_curve_id(key->ks.ecc.key.idx)) {
                        case ECC_SECP256R1:
                            key->keyId = ID_ECDSA_SHA2_NISTP256;
                            break;
                        case ECC_SECP384R1:
                            key->keyId = ID_ECDSA_SHA2_NISTP384;
                            break;
                        case ECC_SECP521R1:
                            key->keyId = ID_ECDSA_SHA2_NISTP521;
                            break;
                        default:
                            curveSupported = 0;
                            break;
                    }

                    /* SEC1 allows omitted public point; derive it now so
                     * an undecodable key is rejected at load time, not
                     * KEX. */
                    if (curveSupported && isPrivate &&
                            key->ks.ecc.key.type == ECC_PRIVATEKEY_ONLY) {
                        if (wc_ecc_make_pub(&key->ks.ecc.key, NULL) != 0) {
                            WLOG(WS_LOG_ERROR,
                                "ECDSA priv-only key rejected; no "
                                "derivable pubkey");
                            curveSupported = 0;
                            ret = WS_CRYPTO_FAILED;
                            noPubKeyRet = ret;
                            key->keyId = ID_UNKNOWN;
                        }
                    }

                    if (!curveSupported) {
                        /* Not a supported curve, so free the key */
                        wc_ecc_free(&key->ks.ecc.key);
                    }
                } else {
                    wc_ecc_free(&key->ks.ecc.key);
                }
            }
        }
#endif /* WOLFSSH_NO_ECDSA */
#ifndef WOLFSSH_NO_MLDSA
        if (key->keyId == ID_UNKNOWN && noPubKeyRet == 0) {
            idx = 0;
            mlDsaLevel = 0;
            mlDsaInit = 0;
            ret = wc_MlDsaKey_Init(&key->ks.mldsa.key, heap, INVALID_DEVID);
            if (ret == 0) {
                mlDsaInit = 1;
                if (isPrivate) {
                    ret = wc_MlDsaKey_PrivateKeyDecode(&key->ks.mldsa.key,
                                                       in, inSz, &idx);
                    if (ret == 0 && MlDsaLevelDisabled(&key->ks.mldsa.key)) {
                        /* Either DER form; before paying for derivation. */
                        WLOG(WS_LOG_ERROR, "ML-DSA level not enabled in "
                            "this build");
                        ret = WS_UNIMPLEMENTED_E;
                        noPubKeyRet = ret;
                    }
                    else if (ret == 0 && !key->ks.mldsa.key.pubKeySet) {
                        /* Derive the public key now so underivable keys
                         * are rejected at load time instead of handshake. */
                        #ifdef WOLFSSH_HAVE_MLDSA_DERIVE_PUB
                        int makeRet = wc_MlDsaKey_MakePublicKey(
                                &key->ks.mldsa.key);
                        #else
                        int makeRet = WC_NO_ERR_TRACE(NOT_COMPILED_IN);
                        #endif
                        if (makeRet != 0) {
                            WLOG(WS_LOG_ERROR, "ML-DSA priv-only key "
                                "rejected; no derivable pubkey (%d)",
                                makeRet);
                            if (makeRet == WC_NO_ERR_TRACE(MEMORY_E)) {
                                ret = WS_MEMORY_E;
                            }
                            else {
                                ret = WS_CRYPTO_FAILED;
                            }
                            noPubKeyRet = ret;
                        }
                    }
                }
                else {
                    /* PublicKeyDecode auto-detects level from SPKI OID. */
                    ret = wc_MlDsaKey_PublicKeyDecode(&key->ks.mldsa.key,
                                                      in, inSz, &idx);
                    if (ret != 0) {
                        /* Local loading only: size alone tags a raw ML-DSA
                         * blob when SPKI OID decode fails. This does not
                         * validate the key, so keep it off remote auth. */
                        struct { byte level; byte id; } kProbe[3];
                        word32 nProbe = 0, li;
#ifndef WOLFSSH_NO_MLDSA44
                        kProbe[nProbe].level = WC_ML_DSA_44;
                        kProbe[nProbe].id    = ID_MLDSA44;
                        nProbe++;
#endif
#ifndef WOLFSSH_NO_MLDSA65
                        kProbe[nProbe].level = WC_ML_DSA_65;
                        kProbe[nProbe].id    = ID_MLDSA65;
                        nProbe++;
#endif
#ifndef WOLFSSH_NO_MLDSA87
                        kProbe[nProbe].level = WC_ML_DSA_87;
                        kProbe[nProbe].id    = ID_MLDSA87;
                        nProbe++;
#endif
                        for (li = 0; li < nProbe; li++) {
                            wc_MlDsaKey_Free(&key->ks.mldsa.key);
                            mlDsaInit = 0;
                            if (wc_MlDsaKey_Init(&key->ks.mldsa.key, heap,
                                                 INVALID_DEVID) != 0)
                                break;
                            mlDsaInit = 1;
                            if (wc_MlDsaKey_SetParams(&key->ks.mldsa.key,
                                                      kProbe[li].level) == 0 &&
                                    wc_MlDsaKey_ImportPubRaw(
                                        &key->ks.mldsa.key, in, inSz) == 0) {
                                key->keyId = kProbe[li].id;
                                ret = 0;
                                break;
                            }
                        }
                    }
                }
            }
            if (ret == 0 && key->keyId == ID_UNKNOWN &&
                    wc_MlDsaKey_GetParams(&key->ks.mldsa.key,
                                          &mlDsaLevel) == 0) {
                if      (mlDsaLevel == WC_ML_DSA_44) key->keyId = ID_MLDSA44;
                else if (mlDsaLevel == WC_ML_DSA_65) key->keyId = ID_MLDSA65;
                else if (mlDsaLevel == WC_ML_DSA_87) key->keyId = ID_MLDSA87;
            }
            if (mlDsaInit && (key->keyId == ID_UNKNOWN || ret != 0))
                wc_MlDsaKey_Free(&key->ks.mldsa.key);
        }
#endif /* WOLFSSH_NO_MLDSA */
#if !defined(WOLFSSH_NO_ED25519)
        /* noPubKeyRet == 0 check: don't reinterpret rejected ML-DSA bytes
         * as Ed25519. */
        if (key->keyId == ID_UNKNOWN && noPubKeyRet == 0) {
            idx = 0;
            ret = wc_ed25519_init_ex(&key->ks.ed25519.key, heap, INVALID_DEVID);

            if (ret == 0) {
                if (isPrivate) {
                    ret = wc_Ed25519PrivateKeyDecode(in, &idx,
                            &key->ks.ed25519.key, inSz);
                    if (ret == 0) {
                        /* No embedded pubkey. SendKexGetSigningKey derives
                         * it via wc_ed25519_make_public() if available;
                         * otherwise reject now instead of failing at KEX. */
                        if (!key->ks.ed25519.key.pubKeySet) {
#ifdef HAVE_ED25519_MAKE_KEY
                            WLOG(WS_LOG_WARN,
                                "Ed25519 priv-only key; pubkey derives at KEX");
#else
                            WLOG(WS_LOG_ERROR,
                                "Ed25519 priv-only key rejected; no "
                                "derivable pubkey");
                            ret = WS_CRYPTO_FAILED;
                            noPubKeyRet = ret;
#endif /* HAVE_ED25519_MAKE_KEY */
                        }
                    }
                }
                else {
                    ret = wc_Ed25519PublicKeyDecode(in, &idx,
                            &key->ks.ed25519.key, inSz);
                }

                /* If decode was successful, this is a Ed25519 key. */
                if (ret == 0) {
                    key->keyId = ID_ED25519;
                } else {
                    wc_ed25519_free(&key->ks.ed25519.key);
                }
            }
        }
#endif /* WOLFSSH_NO_ED25519 */

        if (key->keyId == ID_UNKNOWN) {
            /* Prefer specific rejection reason over generic fallback. */
            ret = (noPubKeyRet != 0) ? noPubKeyRet : WS_UNIMPLEMENTED_E;
        }
        else {
            if (pkey != NULL)
                *pkey = key;
            ret = key->keyId;
        }

        /* if not returning key then free it */
        if (pkey == NULL || *pkey == NULL) {
            wolfSSH_KEY_clean(key);
            WFREE(key, heap, dynType);
            key = NULL;
        }
    }

    return ret;
}


/* The OpenSSH binary key-format decoders (GetOpenSshKey,
 * IdentifyOpenSshKey, and their helpers) live in src/ossh.c. */

/*
 * Finds the OPENSSH PRIVATE KEY markers and base64-decodes between them.
 * Shared by DoOpenSshKey() and wolfSSH_ProcessBuffer() so the two copies
 * can't drift apart.
 *
 * @param in     PEM buffer starting at the begin marker
 * @param inSz   size of in[]
 * @param out    receives the decoded bytes
 * @param outSz  in: capacity of out[]; out: decoded length
 * @return       WS_SUCCESS, or WS_PARSE_E if the markers or decode fail
 */
int WS_StripOpenSshPem(const byte* in, word32 inSz, byte* out, word32* outSz)
{
    static const char* beginMarker = "-----BEGIN OPENSSH PRIVATE KEY-----";
    static const char* endMarker = "-----END OPENSSH PRIVATE KEY-----";
    word32 beginSz = (word32)WSTRLEN(beginMarker);
    word32 endSz = (word32)WSTRLEN(endMarker);
    const char* footer;
    const byte* b64;
    word32 b64Sz;

    /* Reject buffers too small to hold both markers. Without this guard
     * the subtraction used to locate the base64 region underflows inSz. */
    if (inSz <= beginSz + endSz) {
        return WS_PARSE_E;
    }
    if (WMEMCMP(in, beginMarker, beginSz) != 0) {
        return WS_PARSE_E;
    }
    footer = WSTRNSTR((const char*)in + beginSz, endMarker, inSz - beginSz);
    if (footer == NULL) {
        return WS_PARSE_E;
    }

    b64 = in + beginSz;
    b64Sz = (word32)(footer - (const char*)b64);

    return (Base64_Decode(b64, b64Sz, out, outSz) == 0) ?
            WS_SUCCESS : WS_PARSE_E;
}

#ifndef WOLFSSH_NO_MLDSA
/* Inits both halves of a composite key pair; mldsaInit/tradInit track
 * which succeeded so the caller can clean up correctly on failure. */
int InitCompositeKeyPair(const CompositeParams* params,
        MlDsaKey* mldsa, void* tradKey, const CompositeTradOps* ops,
        void* heap, int* mldsaInit, int* tradInit)
{
    int ret;

    *mldsaInit = 0;
    *tradInit = 0;

    ret = wc_MlDsaKey_Init(mldsa, heap, INVALID_DEVID);
    if (ret == 0) {
        *mldsaInit = 1;
        ret = wc_MlDsaKey_SetParams(mldsa, params->mldsaLevel);
    }
    if (ret == 0) {
        if (ops == NULL) {
            ret = WS_UNIMPLEMENTED_E;
        }
        else {
            ret = ops->init(tradKey, heap);
            if (ret == 0) *tradInit = 1;
        }
    }

    return ret;
}
#endif /* WOLFSSH_NO_MLDSA */


#ifdef WOLFSSH_CERTS
/* Identifies the key held inside an X.509 certificate, returning its plain
   key type ID or a WS_ error. See IdentifyCert() for the x509v3-* algorithm
   ID sent on the wire. */
static int IdentifyCertKey(const byte* in, word32 inSz, void* heap)
{
    struct DecodedCert* cert = NULL;
#ifndef WOLFSSH_SMALL_STACK
    struct DecodedCert cert_s;
#endif
    byte *key = NULL;
    word32 keySz = 0;
    int ret = 0;

#ifndef WOLFSSH_SMALL_STACK
    cert = &cert_s;
#else
    cert = (struct DecodedCert*)WMALLOC(sizeof(struct DecodedCert),
            heap, DYNTYPE_CERT);
    if (cert == NULL) {
        ret = WS_MEMORY_E;
    }
#endif

    /* Each wolfSSL result below is mapped where it is produced, so this
       function returns only a key ID or a WS_ code. */
    if (ret == 0) {
        wc_InitDecodedCert(cert, in, inSz, heap);
        ret = wc_ParseCert(cert, CERT_TYPE, 0, NULL);
        if (ret != 0) {
            ret = WS_PARSE_E;
        }
    }
    if (ret == 0) {
        /* Asking with no buffer answers with the length and LENGTH_ONLY_E. */
        ret = wc_GetPubKeyDerFromCert(cert, NULL, &keySz);
        if (ret != LENGTH_ONLY_E) {
            ret = WS_PARSE_E;
        }
        else {
            ret = 0;
            key = (byte*)WMALLOC(keySz, heap, DYNTYPE_PUBKEY);
            if (key == NULL) {
                ret = WS_MEMORY_E;
            }
        }
    }

    if (ret == 0) {
        ret = wc_GetPubKeyDerFromCert(cert, key, &keySz);
        if (ret != 0) {
            ret = WS_PARSE_E;
        }
    }

    if (ret == 0) {
        ret = IdentifyAsn1Key(key, keySz, 0, heap, NULL);
    }
    if (key != NULL) {
        WFREE(key, heap, DYNTYPE_PUBKEY);
    }
    if (cert != NULL) {
        wc_FreeDecodedCert(cert);
        #ifdef WOLFSSH_SMALL_STACK
            WFREE(cert, heap, DYNTYPE_CERT);
        #endif
    }

    return ret;
}


/* Returns 1 when id names an x509v3 host key algorithm. */
static int IsCertKeyId(byte id)
{
    int ret;

    switch (id) {
        case ID_X509V3_SSH_RSA:
        case ID_X509V3_ECDSA_SHA2_NISTP256:
        case ID_X509V3_ECDSA_SHA2_NISTP384:
        case ID_X509V3_ECDSA_SHA2_NISTP521:
    #ifndef WOLFSSH_NO_MLDSA
        case ID_X509V3_MLDSA44:
        case ID_X509V3_MLDSA65:
        case ID_X509V3_MLDSA87:
    #endif
            ret = 1;
            break;
        default:
            ret = 0;
    }

    return ret;
}
#endif /* WOLFSSH_CERTS */


/* The key type behind a public key algorithm ID, for the one key type
 * known by two names. Otherwise id. */
static INLINE byte KeyAlgoBaseId(byte id)
{
#ifndef WOLFSSH_NO_MLDSA44_ED25519
    if (id == ID_MLDSA44_ED25519_OPENSSH)
        return ID_MLDSA44_ED25519;
#endif
    return id;
}


WOLFSSH_LOCAL void RefreshPublicKeyAlgo(WOLFSSH_CTX* ctx)
{
    WOLFSSH_PVT_KEY* key;
    byte* publicKeyAlgo = ctx->publicKeyAlgo;
    word32 keyCount = ctx->privateKeyCount, publicKeyAlgoCount = 0, idx;

    for (idx = 0, key = ctx->privateKey; idx < keyCount; idx++, key++) {
    #ifdef WOLFSSH_CERTS
        /* An x509v3 slot whose certificate was dropped cannot produce a K_S,
         * so do not advertise it. */
        if (IsCertKeyId(key->publicKeyFmt) && key->cert == NULL) {
            WLOG(WS_LOG_DEBUG, "RefreshPublicKeyAlgo: skipping %s, "
                 "no certificate", IdToName(key->publicKeyFmt));
            continue;
        }
    #endif
        /* A slot with no signing source at all cannot answer a KEXDH_INIT.
         * This happens when a file HostCertificate lands on a slot whose
         * paired key is TPM or cert-store backed, leaving a certificate with
         * no key behind it. Advertising it would abort the handshake instead
         * of falling back to an algorithm that does work. */
        if (key->key == NULL
        #ifdef WOLFSSH_TPM
                && !key->isTpm
        #endif
        #ifdef WOLFSSH_WINDOWS_CERT_STORE
                && !IsCertStoreKey(key)
        #endif
                ) {
            WLOG(WS_LOG_DEBUG, "RefreshPublicKeyAlgo: skipping %s, "
                 "no signing source", IdToName(key->publicKeyFmt));
            continue;
        }
        if (key->publicKeyFmt == ID_SSH_RSA) {
        #ifndef WOLFSSH_NO_RSA_SHA2_512
            if (publicKeyAlgoCount < WOLFSSH_MAX_PUB_KEY_ALGO) {
                *publicKeyAlgo = ID_RSA_SHA2_512;
                publicKeyAlgo++;
                publicKeyAlgoCount++;
            }
        #endif
        #ifndef WOLFSSH_NO_RSA_SHA2_256
            if (publicKeyAlgoCount < WOLFSSH_MAX_PUB_KEY_ALGO) {
                *publicKeyAlgo = ID_RSA_SHA2_256;
                publicKeyAlgo++;
                publicKeyAlgoCount++;
            }
        #endif
        #ifdef WOLFSSH_NO_SHA1_SOFT_DISABLE
            #ifndef WOLFSSH_NO_SSH_RSA_SHA1
                if (publicKeyAlgoCount < WOLFSSH_MAX_PUB_KEY_ALGO) {
                    *publicKeyAlgo = ID_SSH_RSA;
                    publicKeyAlgo++;
                    publicKeyAlgoCount++;
                }
            #endif /* WOLFSSH_NO_SSH_RSA_SHA1 */
        #endif /* WOLFSSH_NO_SHA1_SOFT_DISABLE */
        }
    #ifndef WOLFSSH_NO_MLDSA44_ED25519
        else if (KeyAlgoBaseId(key->publicKeyFmt) == ID_MLDSA44_ED25519) {
            if (publicKeyAlgoCount < WOLFSSH_MAX_PUB_KEY_ALGO) {
                *publicKeyAlgo = ID_MLDSA44_ED25519;
                publicKeyAlgo++;
                publicKeyAlgoCount++;
            }
            if (publicKeyAlgoCount < WOLFSSH_MAX_PUB_KEY_ALGO) {
                *publicKeyAlgo = ID_MLDSA44_ED25519_OPENSSH;
                publicKeyAlgo++;
                publicKeyAlgoCount++;
            }
        }
    #endif
        else {
            if (publicKeyAlgoCount < WOLFSSH_MAX_PUB_KEY_ALGO) {
                *publicKeyAlgo = key->publicKeyFmt;
                publicKeyAlgo++;
                publicKeyAlgoCount++;
            }
        }
    }
    if (publicKeyAlgoCount == 0 && keyCount > 0) {
        /* DEBUG, not ERROR: this state is transient on the documented
         * "certificate first, then private key" load order and only becomes
         * a failure if it persists to SendKexInit, which rejects it there. */
        WLOG(WS_LOG_DEBUG, "RefreshPublicKeyAlgo: No usable host key; every "
             "loaded slot lacks a certificate or signing source");
    }
    ctx->publicKeyAlgoCount = publicKeyAlgoCount;
}


#ifndef WOLFSSH_NO_MLDSA
static INLINE int KeyIdToMlDsaLevel(byte id);

/* Also used by CommitCertStoreSlot() in ssh.c. */
WOLFSSH_LOCAL void ClearMlDsaHostPubKey(WOLFSSH_PVT_KEY* pvtKey, void* heap)
{
    if (pvtKey->mldsaPub != NULL) {
        WFREE(pvtKey->mldsaPub, heap, DYNTYPE_PUBKEY);
        pvtKey->mldsaPub = NULL;
        pvtKey->mldsaPubSz = 0;
    }
}


/* Export the raw public key of the key IdentifyAsn1Key() decoded, for the
 * slot cache. Caller owns *pubOut. No-op for a non-ML-DSA keyId. */
static int ExportMlDsaHostPubKey(byte keyId, WS_KeySignature* keySig,
        void* heap, byte** pubOut, word32* pubOutSz)
{
    MlDsaKey* key;
    int ret;
    int pubLen = 0;
    word32 pubSz;
    byte* pub;

    if (KeyIdToMlDsaLevel(keyId) < 0) {
        return WS_SUCCESS;
    }
    /* KEX needs the cache. Defensive: the public API always passes a
     * matching one. */
    if (keySig == NULL || keySig->keyId != keyId) {
        WLOG(WS_LOG_ERROR, "ExportMlDsaHostPubKey: ML-DSA decoded key "
            "missing or does not match");
        return WS_BAD_ARGUMENT;
    }
    key = &keySig->ks.mldsa.key;

    ret = wc_MlDsaKey_GetPubLen(key, &pubLen);
    if (ret != 0 || pubLen <= 0) {
        WLOG(WS_LOG_ERROR,
            "ExportMlDsaHostPubKey: ML-DSA public key length failed %d",
            ret);
        return WS_CRYPTO_FAILED;
    }
    pubSz = (word32)pubLen;

    pub = (byte*)WMALLOC(pubSz, heap, DYNTYPE_PUBKEY);
    if (pub == NULL) {
        return WS_MEMORY_E;
    }

    ret = wc_MlDsaKey_ExportPubRaw(key, pub, &pubSz);
    if (ret != 0) {
        WLOG(WS_LOG_ERROR,
            "ExportMlDsaHostPubKey: ML-DSA public key export failed %d",
            ret);
        WFREE(pub, heap, DYNTYPE_PUBKEY);
        return WS_CRYPTO_FAILED;
    }

    *pubOut = pub;
    *pubOutSz = pubSz;

    return WS_SUCCESS;
}


#endif /* !WOLFSSH_NO_MLDSA */


#ifdef WOLFSSH_CERTS

WOLFSSH_LOCAL byte CertTypeForId(byte id)
{
    switch (id) {
    #ifndef WOLFSSH_NO_SSH_RSA_SHA1
        case ID_SSH_RSA:
            id = ID_X509V3_SSH_RSA;
            break;
    #endif
    #ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP256
        case ID_ECDSA_SHA2_NISTP256:
            id = ID_X509V3_ECDSA_SHA2_NISTP256;
            break;
    #endif
    #ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP384
        case ID_ECDSA_SHA2_NISTP384:
            id = ID_X509V3_ECDSA_SHA2_NISTP384;
            break;
    #endif
    #ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP521
        case ID_ECDSA_SHA2_NISTP521:
            id = ID_X509V3_ECDSA_SHA2_NISTP521;
            break;
    #endif
    #ifndef WOLFSSH_NO_MLDSA44
        case ID_MLDSA44:
            id = ID_X509V3_MLDSA44;
            break;
    #endif
    #ifndef WOLFSSH_NO_MLDSA65
        case ID_MLDSA65:
            id = ID_X509V3_MLDSA65;
            break;
    #endif
    #ifndef WOLFSSH_NO_MLDSA87
        case ID_MLDSA87:
            id = ID_X509V3_MLDSA87;
            break;
    #endif
    }

    WOLFSSH_UNUSED(id);
    return id;
}


/* Identifies an X.509 certificate, returning the x509v3-* algorithm ID sent
   on the wire. A key type with no x509v3 name in this build is rejected
   rather than reported under its plain key name. */
int IdentifyCert(const byte* in, word32 inSz, void* heap)
{
    byte certId;
    int ret;

    ret = IdentifyCertKey(in, inSz, heap);

    if (ret >= 0) {
        certId = CertTypeForId((byte)ret);
        if (certId == (byte)ret) {
            WLOG(WS_LOG_DEBUG, "No x509v3 algorithm for this certificate");
            ret = WS_INVALID_ALGO_ID;
        }
        else {
            ret = (int)certId;
        }
    }

    return ret;
}

#define HINTISSET(x) ((x) != WOLFSSH_MAX_PVT_KEYS)

static int UpdateHostCertificates(WOLFSSH_CTX* ctx,
        word32 keyHint, word32 certHint)
{
    int ret = WS_SUCCESS;
/*
 * 1. Load a private key.
 *    SetHostPrivateKey()
 *      -> UpdateCertificate() does nothing (keyHint set, certHint clear)
 *
 * 2. Load a private key then load a certificate.
 *    SetHostPrivateKey()
 *      -> UpdateCertificate() does nothing (keyHint set, certHint clear)
 *    SetHostCertificate()
 *      -> UpdateCertificate() updates (keyHint set, certHint set)
 *
 * 3. Load a certificate then load a private key.
 *    SetHostCertificate()
 *      -> UpdateCertificate() does nothing (keyHint clear, certHint set)
 *    SetHostPrivateKey()
 *      -> UpdateCertificate() updates (keyHint set, certHint clear/set)
 */

    /* If keyHint is set and certHint is not, scan list for
     * cert and update certHint. */
    if (HINTISSET(keyHint) && !HINTISSET(certHint)) {
        word32 i;
        byte certId;

        certId = CertTypeForId(ctx->privateKey[keyHint].publicKeyFmt);
        for (i = 0; i < ctx->privateKeyCount; i++) {
            if (certId == ctx->privateKey[i].publicKeyFmt) {
                certHint = i;
                break;
            }
        }
    }

    if (HINTISSET(keyHint) && HINTISSET(certHint)) {
        byte* key = NULL;
        word32 keySz;
        int copyKey;
#ifdef WOLFSSH_TPM
        int keyIsTpm = ctx->privateKey[keyHint].isTpm;
#endif

        /* A cert-store or TPM slot has no software key bytes to copy. */
        copyKey = ctx->privateKey[keyHint].key != NULL
                && ctx->privateKey[keyHint].keySz > 0;

#ifdef WOLFSSH_TPM
        /* A TPM-backed key has no software bytes to copy; clear any stale
         * software key on the certificate slot and mark it TPM-backed. */
        if (keyIsTpm) {
            copyKey = 0;
            if (ctx->privateKey[certHint].key != NULL) {
                WS_FORCEZERO(ctx->privateKey[certHint].key,
                        ctx->privateKey[certHint].keySz);
                WFREE(ctx->privateKey[certHint].key,
                        ctx->heap, DYNTYPE_PRIVKEY);
                ctx->privateKey[certHint].key = NULL;
                ctx->privateKey[certHint].keySz = 0;
            }
        #ifdef WOLFSSH_WINDOWS_CERT_STORE
            /* A slot is never both TPM- and cert-store backed. */
            ClearCertStoreKey(ctx, &ctx->privateKey[certHint]);
        #endif
            ctx->privateKey[certHint].isTpm = 1;
        }
#endif
        if (ret == WS_SUCCESS && copyKey) {
            keySz = ctx->privateKey[keyHint].keySz;
            key = (byte*)WMALLOC(keySz, ctx->heap, DYNTYPE_PRIVKEY);
            if (key == NULL) {
                ret = WS_MEMORY_E;
            }
            else {
                WMEMCPY(key, ctx->privateKey[keyHint].key, keySz);

                if (ctx->privateKey[certHint].key != NULL) {
                    WS_FORCEZERO(ctx->privateKey[certHint].key,
                            ctx->privateKey[certHint].keySz);
                    WFREE(ctx->privateKey[certHint].key,
                            ctx->heap, DYNTYPE_PRIVKEY);
                    ctx->privateKey[certHint].key = NULL;
                    ctx->privateKey[certHint].keySz = 0;
                }
            #ifdef WOLFSSH_WINDOWS_CERT_STORE
                /* Defensive only: SetHostPrivateKey() and
                 * SetHostCertificate() both reject mixing a file credential
                 * with a cert-store slot before reaching here, so this can
                 * only clear a state no writer currently produces. The
                 * slot's key material and its cert-store state change
                 * together, so the store certificate is never sent as K_S
                 * with a signature made by this software key. */
                if (IsCertStoreKey(&ctx->privateKey[certHint])) {
                    WLOG(WS_LOG_DEBUG, "UpdateHostCertificates: Dropping "
                         "the cert-store x509v3 host key; the loaded file "
                         "key replaces it");
                }
                ClearCertStoreKey(ctx, &ctx->privateKey[certHint]);
            #endif
                ctx->privateKey[certHint].key = key;
                ctx->privateKey[certHint].keySz = keySz;
            #ifdef WOLFSSH_TPM
                ctx->privateKey[certHint].isTpm = 0;
            #endif
            }
        }
    }

    return ret;
}

static int SetHostCertificate(WOLFSSH_CTX* ctx,
        byte certId, byte* der, word32 derSz, int dynamicType)
{
    /* The certId is the x509v3-* algorithm the certificate is presented as,
     * identified by wolfSSH_ProcessBuffer before calling here. */

    word32 destIdx,
           certIdx = WOLFSSH_MAX_PVT_KEYS, keyIdx = WOLFSSH_MAX_PVT_KEYS;
    int ret = WS_SUCCESS;

    /* Look for the specified certId. Add it if not present,
     * replace it if present. Call UpdateHostCertificate().
     */

    for (destIdx = 0; destIdx < ctx->privateKeyCount; destIdx++) {
        if (ctx->privateKey[destIdx].publicKeyFmt == certId) {
            certIdx = destIdx;
        }
        /* The key for this certificate sits in the slot whose plain
           algorithm maps onto certId. */
        else if (CertTypeForId(ctx->privateKey[destIdx].publicKeyFmt)
                == certId) {
            keyIdx = destIdx;
        }
    }

    /* Replace the matching slot if the search found one, else append. */
    destIdx = HINTISSET(certIdx) ? certIdx : ctx->privateKeyCount;

    if (destIdx >= WOLFSSH_MAX_PVT_KEYS) {
        /* der not taken on this path; free it to avoid a leak */
        WFREE(der, ctx->heap, dynamicType);
        ret = WS_CTX_KEY_COUNT_E;
    }
    #ifdef WOLFSSH_WINDOWS_CERT_STORE
    /* A file certificate cannot be paired with a cert-store host key: the
     * store slot holds no software key to copy onto the certificate slot,
     * and clearing the store state below would tear down the only signing
     * source this algorithm has. Report the misconfiguration instead. */
    else if (IsCertStoreKey(ctx->privateKey + destIdx)
            || (HINTISSET(keyIdx) && IsCertStoreKey(ctx->privateKey + keyIdx))) {
        WLOG(WS_LOG_ERROR, "SetHostCertificate: The host key for this "
             "algorithm comes from the certificate store, which supplies its "
             "own certificate; do not also load a host certificate file");
        WFREE(der, ctx->heap, dynamicType);
        ret = WS_BAD_ARGUMENT;
    }
    #endif
    else {
        WOLFSSH_PVT_KEY* pvtKey = ctx->privateKey + destIdx;

        /* Copy the paired key into the slot before claiming it, so a
         * failure here leaves the table unchanged. */
        ret = UpdateHostCertificates(ctx, keyIdx, destIdx);
        if (ret != WS_SUCCESS) {
            WFREE(der, ctx->heap, dynamicType);
        }
        else {
        #ifdef WOLFSSH_WINDOWS_CERT_STORE
            /* Defensive only: the else-if above already rejects a cert-store
             * slot, so this can only clear a slot in a state no writer
             * currently produces. */
            ClearCertStoreKey(ctx, pvtKey);
        #endif

            if (pvtKey->publicKeyFmt == certId) {
                if (pvtKey->cert != NULL) {
                    WFREE(pvtKey->cert, ctx->heap, dynamicType);
                }
            }
            else {
                ctx->privateKeyCount++;
                pvtKey->publicKeyFmt = certId;
            }

            pvtKey->cert = der;
            pvtKey->certSz = derSz;
            RefreshPublicKeyAlgo(ctx);
        }
    }

    WOLFSSH_UNUSED(dynamicType);

    return ret;
}

#endif


#if defined(WOLFSSH_WINDOWS_CERT_STORE) && defined(WOLFSSH_CERTS)
/* Index of the claimed slot holding fmt, or WOLFSSH_MAX_PVT_KEYS. Shared
 * with the cert-store slot bookkeeping in src/ssh.c so the two lookups
 * cannot drift. */
WOLFSSH_LOCAL word32 FindPvtKeyIdx(const WOLFSSH_CTX* ctx, byte fmt)
{
    word32 i;

    for (i = 0; i < ctx->privateKeyCount; i++) {
        if (ctx->privateKey[i].publicKeyFmt == fmt) {
            return i;
        }
    }

    return WOLFSSH_MAX_PVT_KEYS;
}
#endif /* WOLFSSH_WINDOWS_CERT_STORE && WOLFSSH_CERTS */


#ifdef WOLFSSH_WINDOWS_CERT_STORE
/* True when loading a key for keyId over the slot at destIdx would clobber
 * a cert-store-backed credential: either the slot itself or the x509v3
 * certificate slot paired with keyId. Shared by SetHostPrivateKey() and
 * wolfSSH_SetHostTpmKey() so the two rejections cannot drift. */
static int CertStoreSlotConflict(const WOLFSSH_CTX* ctx, word32 destIdx,
        byte keyId)
{
    int conflict;

    conflict = IsCertStoreKey(ctx->privateKey + destIdx);
#ifdef WOLFSSH_CERTS
    if (!conflict) {
        word32 certIdx;

        certIdx = FindPvtKeyIdx(ctx, CertTypeForId(keyId));
        if (certIdx < WOLFSSH_MAX_PVT_KEYS) {
            conflict = IsCertStoreKey(ctx->privateKey + certIdx);
        }
    }
#else
    WOLFSSH_UNUSED(keyId);
#endif

    return conflict;
}
#endif /* WOLFSSH_WINDOWS_CERT_STORE */


static int SetHostPrivateKey(WOLFSSH_CTX* ctx,
        byte keyId, byte* der, word32 derSz, int dynamicType,
        WS_KeySignature* keySig)
{
    word32 destIdx = 0;
    int ret = WS_SUCCESS;
#ifndef WOLFSSH_NO_MLDSA
    byte* mldsaPub = NULL;
    word32 mldsaPubSz = 0;
#endif

     /* Look for the specified keyId, under either name of its key type.
     * Add it if not present, replace it if present. Call
     * UpdateHostCertificate().
     */

    while (destIdx < ctx->privateKeyCount
            && KeyAlgoBaseId(ctx->privateKey[destIdx].publicKeyFmt)
                != KeyAlgoBaseId(keyId)) {
        destIdx++;
    }

    if (destIdx >= WOLFSSH_MAX_PVT_KEYS) {
        /* der not taken on this path; free it to avoid a leak */
        WS_FORCEZERO(der, derSz);
        WFREE(der, ctx->heap, dynamicType);
        ret = WS_CTX_KEY_COUNT_E;
    }
#ifdef WOLFSSH_WINDOWS_CERT_STORE
    /* Mirror of SetHostCertificate()'s rejection so the two load orders
     * agree: a file key over a cert-store slot would silently tear down the
     * store's x509v3 slot and its certificate while still reporting
     * WS_SUCCESS. Refuse the mixed configuration instead; clear the store
     * key first if replacing it is intended. */
    else if (CertStoreSlotConflict(ctx, destIdx, keyId)) {
        WLOG(WS_LOG_ERROR, "SetHostPrivateKey: The host key for this "
             "algorithm comes from the certificate store; do not also load "
             "a host key file");
        WS_FORCEZERO(der, derSz);
        WFREE(der, ctx->heap, dynamicType);
        ret = WS_BAD_ARGUMENT;
    }
#endif
#ifndef WOLFSSH_NO_MLDSA
    /* Defensive: IdentifyAsn1Key() already refuses a disabled level. */
    else if (MlDsaIdDisabled(keyId)) {
        WLOG(WS_LOG_ERROR, "SetHostPrivateKey: ML-DSA level not enabled "
             "in this build");
        WS_FORCEZERO(der, derSz);
        WFREE(der, ctx->heap, dynamicType);
        ret = WS_UNIMPLEMENTED_E;
    }
    /* Before the slot is touched, so a failure leaves the CTX as it was. */
    else if ((ret = ExportMlDsaHostPubKey(keyId, keySig, ctx->heap,
                    &mldsaPub, &mldsaPubSz)) != WS_SUCCESS) {
        /* der not taken on this path; free it to avoid a leak */
        WS_FORCEZERO(der, derSz);
        WFREE(der, ctx->heap, dynamicType);
    }
#endif
    else {
        WOLFSSH_PVT_KEY* pvtKey = ctx->privateKey + destIdx;

        if (destIdx < ctx->privateKeyCount) {
            if (pvtKey->key != NULL) {
                WS_FORCEZERO(pvtKey->key, pvtKey->keySz);
                WFREE(pvtKey->key, ctx->heap, dynamicType);
                pvtKey->key = NULL;
                pvtKey->keySz = 0;
            }
        }
        else {
            ctx->privateKeyCount++;
        }
        /* The slot takes the new key's name. */
        pvtKey->publicKeyFmt = keyId;

        pvtKey->key = der;
        pvtKey->keySz = derSz;
        #ifdef WOLFSSH_TPM
        pvtKey->isTpm = 0;
        #endif

        #ifndef WOLFSSH_NO_MLDSA
        ClearMlDsaHostPubKey(pvtKey, ctx->heap);
        pvtKey->mldsaPub = mldsaPub;
        pvtKey->mldsaPubSz = mldsaPubSz;
        #endif

        #ifdef WOLFSSH_CERTS
        if (ret == WS_SUCCESS) {
            ret = UpdateHostCertificates(ctx, destIdx, WOLFSSH_MAX_PVT_KEYS);
        }
        #endif
        if (ret == WS_SUCCESS) {
            RefreshPublicKeyAlgo(ctx);
        }
    }

    WOLFSSH_UNUSED(dynamicType);
    WOLFSSH_UNUSED(keySig);

    return ret;
}


#ifdef WOLFSSH_TPM
/* Register a TPM host key type for KEX; signing uses ctx->tpmKey. */
int wolfSSH_SetHostTpmKey(WOLFSSH_CTX* ctx, byte keyId)
{
    word32 destIdx = 0;
    int ret = WS_SUCCESS;
#ifdef WOLFSSH_CERTS
    word32 certIdx;
    byte certId;
#endif

    while (destIdx < ctx->privateKeyCount
            && ctx->privateKey[destIdx].publicKeyFmt != keyId) {
        destIdx++;
    }

    if (destIdx >= WOLFSSH_MAX_PVT_KEYS) {
        ret = WS_CTX_KEY_COUNT_E;
    }
#ifdef WOLFSSH_WINDOWS_CERT_STORE
    /* Mirror of SetHostPrivateKey()/SetHostCertificate()'s rejection: a TPM
     * key over a cert-store slot would silently tear down the store's
     * x509v3 slot and its certificate while still reporting WS_SUCCESS.
     * Refuse the mixed configuration instead; clear the store key first if
     * replacing it is intended. */
    else if (CertStoreSlotConflict(ctx, destIdx, keyId)) {
        WLOG(WS_LOG_ERROR, "wolfSSH_SetHostTpmKey: The host key for this "
             "algorithm comes from the certificate store; do not also "
             "register a TPM key for it");
        ret = WS_BAD_ARGUMENT;
    }
#endif
    else {
        WOLFSSH_PVT_KEY* pvtKey = ctx->privateKey + destIdx;

        if (pvtKey->publicKeyFmt != keyId) {
            ctx->privateKeyCount++;
            pvtKey->publicKeyFmt = keyId;
        }
        else if (pvtKey->key != NULL) {
            WS_FORCEZERO(pvtKey->key, pvtKey->keySz);
            WFREE(pvtKey->key, ctx->heap, DYNTYPE_PRIVKEY);
        }

        pvtKey->key = NULL;
        pvtKey->keySz = 0;
        pvtKey->isTpm = 1;
        #ifndef WOLFSSH_NO_MLDSA
        ClearMlDsaHostPubKey(pvtKey, ctx->heap);
        #endif
    #ifdef WOLFSSH_WINDOWS_CERT_STORE
        /* Defensive only: the else-if above already rejects a cert-store
         * slot, so this can only clear a slot in a state no writer
         * currently produces. */
        ClearCertStoreKey(ctx, pvtKey);
    #endif

    #ifdef WOLFSSH_CERTS
        /* Mark the matching certificate slot TPM-backed so certificate KEX
         * also signs through the TPM instead of a stale software key. */
        certId = CertTypeForId(keyId);
        for (certIdx = 0; certIdx < ctx->privateKeyCount; certIdx++) {
            if (ctx->privateKey[certIdx].publicKeyFmt == certId) {
                if (ctx->privateKey[certIdx].key != NULL) {
                    WS_FORCEZERO(ctx->privateKey[certIdx].key,
                        ctx->privateKey[certIdx].keySz);
                    WFREE(ctx->privateKey[certIdx].key, ctx->heap,
                        DYNTYPE_PRIVKEY);
                    ctx->privateKey[certIdx].key = NULL;
                    ctx->privateKey[certIdx].keySz = 0;
                }
                ctx->privateKey[certIdx].isTpm = 1;
            #ifdef WOLFSSH_WINDOWS_CERT_STORE
                ClearCertStoreKey(ctx, &ctx->privateKey[certIdx]);
            #endif
                break;
            }
        }
    #endif /* WOLFSSH_CERTS */

        RefreshPublicKeyAlgo(ctx);
    }

    return ret;
}
#endif /* WOLFSSH_TPM */


#ifdef WOLFSSH_CERTS

/* Finds needle in the first inSz bytes of in. Unlike WSTRNSTR() an embedded
   NUL does not end the search, the buffer being length delimited. */
static const byte* FindInBuffer(const byte* in, word32 inSz, const char* needle)
{
    word32 needleSz;
    word32 i;

    needleSz = (word32)WSTRLEN(needle);
    if (needleSz == 0 || inSz < needleSz) {
        return NULL;
    }

    for (i = 0; i <= inSz - needleSz; i++) {
        if (WMEMCMP(in + i, needle, needleSz) == 0) {
            return in + i;
        }
    }

    return NULL;
}


#ifdef WOLFSSH_HAVE_TRUSTED_CERT_PEM
/* Reports whether the buffer holds only trusted-certificate PEM. A plain
   certificate anywhere in it wins, the way wc_PemToDer() finds one first. */
int IsTrustedCertPem(const byte* in, word32 inSz)
{
    const char* certHeader = NULL;
    const char* trustedHeader = NULL;

    if (wc_PemGetHeaderFooter(CA_TYPE, &certHeader, NULL) != 0
            || certHeader == NULL
            || wc_PemGetHeaderFooter(TRUSTED_CERT_TYPE, &trustedHeader,
                NULL) != 0
            || trustedHeader == NULL) {
        return 0;
    }

    return FindInBuffer(in, inSz, certHeader) == NULL
        && FindInBuffer(in, inSz, trustedHeader) != NULL;
}
#endif /* WOLFSSH_HAVE_TRUSTED_CERT_PEM */


/* Loads every PEM certificate block in the buffer as a root CA, skipping the
   ones that fail, the way wolfSSL's own chain loader treats a CA file. */
static int LoadRootCaPemBuffer(WOLFSSH_CTX* ctx, const byte* in, word32 inSz)
{
    DerBuffer* der = NULL;
    const char* certHeader = NULL;
    const char* certFooter = NULL;
    const char* footer;
    const byte* found;
    const byte* foundEnd;
    const byte* nextHeader;
    const byte* nextCert;
    word32 certHeaderSz;
    word32 certFooterSz;
    word32 headerSz;
    word32 footerSz;
    word32 bodyStart;
    word32 searchSz;
    word32 blockSz;
    word32 used = 0;
    word32 loaded = 0;
    word32 failed = 0;
    int wcType = CA_TYPE;
    int ret;
#ifdef WOLFSSH_HAVE_TRUSTED_CERT_PEM
    const char* trustedHeader = NULL;
    const char* trustedFooter = NULL;
    const byte* nextTrusted;
    word32 trustedHeaderSz;
    word32 trustedFooterSz;
#endif

    if (ctx->certMan == NULL) {
        WLOG(WS_LOG_DEBUG, "Error no cert manager set");
        return WS_MEMORY_E;
    }

    if (wc_PemGetHeaderFooter(CA_TYPE, &certHeader, &certFooter) != 0
            || certHeader == NULL || certFooter == NULL) {
        return WS_BAD_FILE_E;
    }
    certHeaderSz = (word32)WSTRLEN(certHeader);
    certFooterSz = (word32)WSTRLEN(certFooter);
#ifdef WOLFSSH_HAVE_TRUSTED_CERT_PEM
    if (wc_PemGetHeaderFooter(TRUSTED_CERT_TYPE, &trustedHeader,
                &trustedFooter) != 0
            || trustedHeader == NULL || trustedFooter == NULL) {
        return WS_BAD_FILE_E;
    }
    trustedHeaderSz = (word32)WSTRLEN(trustedHeader);
    trustedFooterSz = (word32)WSTRLEN(trustedFooter);
#endif

    /* Each form's header is re-sought only from behind the last one found. */
    nextCert = FindInBuffer(in, inSz, certHeader);
#ifdef WOLFSSH_HAVE_TRUSTED_CERT_PEM
    nextTrusted = FindInBuffer(in, inSz, trustedHeader);
#endif

    while (used < inSz) {
        found = nextCert;
        footer = certFooter;
        headerSz = certHeaderSz;
        footerSz = certFooterSz;
        wcType = CA_TYPE;
#ifdef WOLFSSH_HAVE_TRUSTED_CERT_PEM
        /* wc_PemToDer() takes either form, but only finds the one its type
           names first, so whichever header leads picks the type. */
        if (found == NULL || (nextTrusted != NULL && nextTrusted < found)) {
            found = nextTrusted;
            footer = trustedFooter;
            headerSz = trustedHeaderSz;
            footerSz = trustedFooterSz;
            wcType = TRUSTED_CERT_TYPE;
        }
#endif

        if (found == NULL) {
            break;
        }
        used = (word32)(found - in);
        bodyStart = used + headerSz;

        /* Step this form's cursor past the header being read. */
#ifdef WOLFSSH_HAVE_TRUSTED_CERT_PEM
        if (wcType == TRUSTED_CERT_TYPE) {
            nextTrusted = FindInBuffer(in + bodyStart, inSz - bodyStart,
                    trustedHeader);
        }
        else {
            nextCert = FindInBuffer(in + bodyStart, inSz - bodyStart,
                    certHeader);
        }
#else
        nextCert = FindInBuffer(in + bodyStart, inSz - bodyStart, certHeader);
#endif

        nextHeader = (nextCert != NULL && nextCert >= in + bodyStart) ?
            nextCert : NULL;
#ifdef WOLFSSH_HAVE_TRUSTED_CERT_PEM
        if (nextTrusted != NULL && nextTrusted >= in + bodyStart
                && (nextHeader == NULL || nextTrusted < nextHeader)) {
            nextHeader = nextTrusted;
        }
#endif

        /* A block runs to its footer, and the next header caps the search
           for one. Bounding the search keeps the walk linear. */
        searchSz = (nextHeader != NULL) ?
            (word32)(nextHeader - (in + bodyStart)) : inSz - bodyStart;
        foundEnd = FindInBuffer(in + bodyStart, searchSz, footer);

        if (foundEnd == NULL) {
            WLOG(WS_LOG_ERROR, "Skipping CA %u, nothing closes its header",
                    loaded + failed);
            failed++;
            used = bodyStart;
            continue;
        }
        blockSz = (word32)(foundEnd - found) + footerSz;

        if (wc_PemToDer(found, (long)blockSz, wcType, &der, ctx->heap,
                    NULL, NULL) != 0) {
            /* A bad body is reported after the buffer is allocated. */
            wc_FreeDer(&der);
            WLOG(WS_LOG_ERROR, "Skipping CA %u, PEM to DER failed",
                    loaded + failed);
            failed++;
        }
        else {
            ret = wolfSSH_CERTMAN_LoadRootCA_buffer(ctx->certMan,
                    der->buffer, der->length);
            wc_FreeDer(&der);

            if (ret != WS_SUCCESS) {
                WLOG(WS_LOG_ERROR, "Skipping CA %u, error %d loading it",
                        loaded + failed, ret);
                failed++;
            }
            else {
                loaded++;
            }
        }

        used += blockSz;
    }

    if (loaded > 0) {
        ret = WS_SUCCESS;
    }
    else if (failed > 0) {
        ret = WS_PARSE_E;
    }
    else {
        WLOG(WS_LOG_ERROR, "No certificate in the CA buffer");
        ret = WS_BAD_FILE_E;
    }

    return ret;
}

#endif /* WOLFSSH_CERTS */


int wolfSSH_ProcessBuffer(WOLFSSH_CTX* ctx,
                          const byte* in, word32 inSz,
                          int format, int type)
{
    void* heap = NULL;
    byte* der  = NULL;
    word32 derSz;
    int wcType;
    int ret = WS_SUCCESS;
    int dynamicType = 0;
    byte keyId = ID_NONE;

    if (ctx == NULL || in == NULL || inSz == 0)
        return WS_BAD_ARGUMENT;

    if (format != WOLFSSH_FORMAT_ASN1
            && format != WOLFSSH_FORMAT_PEM
            && format != WOLFSSH_FORMAT_RAW
            && format != WOLFSSH_FORMAT_OPENSSH) {
        return WS_BAD_FILETYPE_E;
    }

    if (type == BUFTYPE_PRIVKEY) {
        dynamicType = DYNTYPE_PRIVKEY;
        wcType = PRIVATEKEY_TYPE;
    }
    #ifdef WOLFSSH_CERTS
    else if (type == BUFTYPE_CA) {
        dynamicType = DYNTYPE_CA;
        wcType = CA_TYPE;
    }
    else if (type == BUFTYPE_CERT) {
        dynamicType = DYNTYPE_CERT;
        wcType = CERT_TYPE;
    }
    #endif
    else {
        return WS_BAD_ARGUMENT;
    }

    heap = ctx->heap;

    if (format == WOLFSSH_FORMAT_OPENSSH && type != BUFTYPE_PRIVKEY)
        return WS_UNIMPLEMENTED_E;

    if (format == WOLFSSH_FORMAT_ASN1 || format == WOLFSSH_FORMAT_RAW) {
        if (in[0] != 0x30)
            return WS_BAD_FILETYPE_E;
        der = (byte*)WMALLOC(inSz, heap, dynamicType);
        if (der == NULL)
            return WS_MEMORY_E;
        WMEMCPY(der, in, inSz);
        derSz = inSz;
    }
    else if (format == WOLFSSH_FORMAT_OPENSSH) {
        der = (byte*)WMALLOC(inSz, heap, dynamicType);
        if (der == NULL)
            return WS_MEMORY_E;
        /* Strip the PEM wrapper so IdentifyOpenSshKey sees raw binary;
         * mirrors DoOpenSshKey(), since wc_KeyPemToDer() doesn't know this. */
        if (inSz >= 5 && WMEMCMP(in, "-----", 5) == 0) {
            word32 derOutSz = inSz;

            if (WS_StripOpenSshPem(in, inSz, der, &derOutSz) != WS_SUCCESS) {
                WS_FORCEZERO(der, inSz);
                WFREE(der, heap, dynamicType);
                return WS_BAD_FILE_E;
            }
            derSz = derOutSz;
        }
        else {
            WMEMCPY(der, in, inSz);
            derSz = inSz;
        }
    }
    /* WOLFSSH_FORMAT_PEM; the format check above admits no other value. */
    else {
    #ifdef WOLFSSH_CERTS
        if (type == BUFTYPE_CA) {
            /* A CA buffer may hold a bundle, so every block is loaded. */
            return LoadRootCaPemBuffer(ctx, in, inSz);
        }
        #ifdef WOLFSSH_HAVE_TRUSTED_CERT_PEM
        if (type == BUFTYPE_CERT && IsTrustedCertPem(in, inSz)) {
            /* The trust data behind the certificate means nothing to a peer. */
            WLOG(WS_LOG_DEBUG, "Trusted certificate form is for root CAs");
            return WS_BAD_FILETYPE_E;
        }
        #endif /* WOLFSSH_HAVE_TRUSTED_CERT_PEM */
    #endif /* WOLFSSH_CERTS */

        /* The der size will be smaller than the pem size. */
        der = (byte*)WMALLOC(inSz, heap, dynamicType);
        if (der == NULL)
            return WS_MEMORY_E;

        if (type == BUFTYPE_PRIVKEY) {
            /* Private-key PEM decoding does not depend on WOLFSSH_CERTS;
             * gating it there rejected PEM private keys (e.g. a PKCS#8 ML-DSA
             * host key) unless wolfSSH was built with certificate support. */
            ret = wc_KeyPemToDer(in, inSz, der, inSz, NULL);
        }
    #ifdef WOLFSSH_CERTS
        else {
            ret = wc_CertPemToDer(in, inSz, der, inSz, wcType);
        }
    #else
        else {
            /* Certificate/CA PEM decoding still requires WOLFSSH_CERTS. */
            WFREE(der, heap, dynamicType);
            return WS_UNIMPLEMENTED_E;
        }
    #endif /* WOLFSSH_CERTS */
        if (ret <= 0) {
            if (type == BUFTYPE_PRIVKEY) {
                /* wc_KeyPemToDer may have written partial key material;
                 * zeroize before free on the private-key path. */
                WS_FORCEZERO(der, inSz);
            }
            WFREE(der, heap, dynamicType);
            return WS_PARSE_E;
        }
        derSz = (word32)ret;
    }

    /* Maybe decrypt */

    if (type == BUFTYPE_PRIVKEY) {
        /* Decoded ML-DSA key for SetHostPrivateKey()'s cache; else NULL. */
        WS_KeySignature* keySig = NULL;

        if (format == WOLFSSH_FORMAT_OPENSSH)
            ret = IdentifyOpenSshKey(der, derSz, ctx->heap);
        else
            ret = IdentifyAsn1Key(der, derSz, 1, ctx->heap, &keySig);
        if (ret < 0) {
            if (der != NULL) {
                WS_FORCEZERO(der, derSz);
                WFREE(der, heap, dynamicType);
            }
            return ret;
        }
        keyId = (byte)ret;
#ifndef WOLFSSH_NO_MLDSA
        /* Only the ML-DSA slot cache needs the decoded key. */
        if (KeyIdToMlDsaLevel(keyId) < 0)
#endif
        {
            FreeKeySignature(keySig, ctx->heap);
            keySig = NULL;
        }
        /* Only composite parsers can walk the stored openssh-key-v1
         * envelope; reject other key types now instead of at handshake. */
        if (format == WOLFSSH_FORMAT_OPENSSH
#ifndef WOLFSSH_NO_MLDSA
                && !IsCompositeMlDsaId(keyId)
#endif
                ) {
            WS_FORCEZERO(der, derSz);
            WFREE(der, heap, dynamicType);
            return WS_UNIMPLEMENTED_E;
        }
        ret = SetHostPrivateKey(ctx, keyId, der, derSz, dynamicType, keySig);
        FreeKeySignature(keySig, ctx->heap);
    }
    #ifdef WOLFSSH_CERTS
    else if (type == BUFTYPE_CERT) {
        ret = IdentifyCert(der, derSz, ctx->heap);
        if (ret < 0) {
            WFREE(der, heap, dynamicType);
            return ret;
        }
        ret = SetHostCertificate(ctx, (byte)ret, der, derSz, dynamicType);
    }
    else if (type == BUFTYPE_CA) {
        if (ctx->certMan != NULL) {
            ret = wolfSSH_CERTMAN_LoadRootCA_buffer(ctx->certMan, der, derSz);
            /* That call answers in wolfSSL codes apart from these two, so
               anything else becomes one of ours. */
            if (ret != WS_SUCCESS && ret != WS_BAD_ARGUMENT) {
                ret = WS_PARSE_E;
            }
        }
        else {
            WLOG(WS_LOG_DEBUG, "Error no cert manager set");
            ret = WS_MEMORY_E;
        }
        WFREE(der, heap, dynamicType);
        if (ret < 0) {
            WLOG(WS_LOG_DEBUG, "Error %d loading in CA buffer", ret);
        }
    }
    #endif /* WOLFSSH_CERTS */

    WOLFSSH_UNUSED(dynamicType);
    WOLFSSH_UNUSED(wcType);
    WOLFSSH_UNUSED(heap);

    return ret;
}


int GenerateKey(byte hashId, byte keyId,
                byte* key, word32 keySz,
                const byte* k, word32 kSz,
                const byte* h, word32 hSz,
                const byte* sessionId, word32 sessionIdSz,
                byte doKeyPad)
#if defined(WOLFSSL_WOLFSSH) \
    && (LIBWOLFSSL_VERSION_HEX >= WOLFSSL_V5_0_0) \
    && (defined(HAVE_FIPS) && FIPS_VERSION_GE(5,2))
/* Cannot use the SSH KDF with ML-KEM. With ML-KEM, doKeyPad must be false,
 * and the FIPS SSH KDF doesn't handle no-padding. Also, the ML-KEM algorithm
 * isn't in our FIPS boundary. */
{
    int ret = WS_SUCCESS;

    if (!doKeyPad) {
        WLOG(WS_LOG_ERROR, "cannot use FIPS KDF with ML-KEM");
        ret = WS_INVALID_ALGO_ID;
    }
    else {
        PRIVATE_KEY_UNLOCK();
        ret = wc_SSH_KDF(hashId, keyId, key, keySz,
                k, kSz, h, hSz, sessionId, sessionIdSz);
        PRIVATE_KEY_LOCK();
        if (ret != 0) {
            WLOG(WS_LOG_ERROR, "SSH KDF failed (%d)", ret);
            ret = WS_KDF_E;
        }
    }
    return ret;
}
#else
{
    word32 blocks, remainder;
    wc_HashAlg hash;
    enum wc_HashType enmhashId = (enum wc_HashType)hashId;
    byte kPad = 0;
    int digestSz;
    int ret;

    WLOG(WS_LOG_DEBUG, "Entering GenerateKey()");

    if (key == NULL || keySz == 0 ||
        k == NULL || kSz == 0 ||
        h == NULL || hSz == 0 ||
        sessionId == NULL || sessionIdSz == 0) {

        return WS_BAD_ARGUMENT;
    }

    digestSz = wc_HashGetDigestSize(enmhashId);
    if (digestSz <= 0) {
        WLOG(WS_LOG_DEBUG, "GK: bad hash ID");
        return WS_BAD_ARGUMENT;
    }

    /* Data can be define as string and mpint. (see Section 5 of RFC4251).
     * This padding is required in the case of an mpint, but not in the case of
     * a string. */
    kPad = (byte)((doKeyPad != 0) & (k[0] >> 7));

    blocks = keySz / digestSz;
    remainder = keySz % digestSz;

    ret = wc_HashInit(&hash, enmhashId);
    if (ret == WS_SUCCESS)
        ret = HashMpintHeader(&hash, enmhashId, kSz, kPad);
    if (ret == WS_SUCCESS)
        ret = HashUpdate(&hash, enmhashId, k, kSz);
    if (ret == WS_SUCCESS)
        ret = HashUpdate(&hash, enmhashId, h, hSz);
    if (ret == WS_SUCCESS)
        ret = HashUpdate(&hash, enmhashId, &keyId, sizeof(keyId));
    if (ret == WS_SUCCESS)
        ret = HashUpdate(&hash, enmhashId, sessionId, sessionIdSz);

    if (ret == WS_SUCCESS) {
        if (blocks == 0) {
            if (remainder > 0) {
                byte lastBlock[WC_MAX_DIGEST_SIZE];
                ret = wc_HashFinal(&hash, enmhashId, lastBlock);
                if (ret == WS_SUCCESS)
                    WMEMCPY(key, lastBlock, remainder);
                WS_FORCEZERO(lastBlock, sizeof(lastBlock));
            }
        }
        else {
            word32 runningKeySz, curBlock;

            runningKeySz = digestSz;
            ret = wc_HashFinal(&hash, enmhashId, key);

            for (curBlock = 1; ret == WS_SUCCESS && curBlock < blocks;
                    curBlock++) {
                ret = wc_HashInit(&hash, enmhashId);
                if (ret != WS_SUCCESS) break;
                ret = HashMpintHeader(&hash, enmhashId, kSz, kPad);
                if (ret != WS_SUCCESS) break;
                ret = HashUpdate(&hash, enmhashId, k, kSz);
                if (ret != WS_SUCCESS) break;
                ret = HashUpdate(&hash, enmhashId, h, hSz);
                if (ret != WS_SUCCESS) break;
                ret = HashUpdate(&hash, enmhashId, key, runningKeySz);
                if (ret != WS_SUCCESS) break;
                ret = wc_HashFinal(&hash, enmhashId, key + runningKeySz);
                if (ret != WS_SUCCESS) break;
                runningKeySz += digestSz;
            }

            if (remainder > 0) {
                byte lastBlock[WC_MAX_DIGEST_SIZE];
                if (ret == WS_SUCCESS)
                    ret = wc_HashInit(&hash, enmhashId);
                if (ret == WS_SUCCESS)
                    ret = HashMpintHeader(&hash, enmhashId, kSz, kPad);
                if (ret == WS_SUCCESS)
                    ret = HashUpdate(&hash, enmhashId, k, kSz);
                if (ret == WS_SUCCESS)
                    ret = HashUpdate(&hash, enmhashId, h, hSz);
                if (ret == WS_SUCCESS)
                    ret = HashUpdate(&hash, enmhashId, key, runningKeySz);
                if (ret == WS_SUCCESS)
                    ret = wc_HashFinal(&hash, enmhashId, lastBlock);
                if (ret == WS_SUCCESS)
                    WMEMCPY(key + runningKeySz, lastBlock, remainder);
                WS_FORCEZERO(lastBlock, sizeof(lastBlock));
            }
        }
    }

    if (ret != WS_SUCCESS)
        ret = WS_CRYPTO_FAILED;
    wc_HashFree(&hash, enmhashId);
    WS_FORCEZERO(&hash, sizeof(hash));

    return ret;
}
#endif /* HAVE_FIPS && LIBWOLFSSL_VERSION_HEX >= WOLFSSL_V5_0_0 */


static int GenerateKeys(WOLFSSH* ssh, byte hashId, byte doKeyPad)
{
    Keys* cK = NULL;
    Keys* sK = NULL;
    int ret = WS_SUCCESS;

    if (ssh == NULL || ssh->handshake == NULL)
        ret = WS_BAD_ARGUMENT;
    else {
        if (ssh->ctx->side == WOLFSSH_ENDPOINT_SERVER) {
            cK = &ssh->handshake->peerKeys;
            sK = &ssh->handshake->keys;
        }
        else {
            cK = &ssh->handshake->keys;
            sK = &ssh->handshake->peerKeys;
        }
    }

    /* The "none" cipher has no key or IV; skip zero-length derivations. */
    if (ret == WS_SUCCESS && cK->ivSz > 0)
        ret = GenerateKey(hashId, 'A',
                          cK->iv, cK->ivSz,
                          ssh->k, ssh->kSz, ssh->h, ssh->hSz,
                          ssh->sessionId, ssh->sessionIdSz, doKeyPad);
    if (ret == WS_SUCCESS && sK->ivSz > 0)
        ret = GenerateKey(hashId, 'B',
                          sK->iv, sK->ivSz,
                          ssh->k, ssh->kSz, ssh->h, ssh->hSz,
                          ssh->sessionId, ssh->sessionIdSz, doKeyPad);
    if (ret == WS_SUCCESS && cK->encKeySz > 0)
        ret = GenerateKey(hashId, 'C',
                          cK->encKey, cK->encKeySz,
                          ssh->k, ssh->kSz, ssh->h, ssh->hSz,
                          ssh->sessionId, ssh->sessionIdSz, doKeyPad);
    if (ret == WS_SUCCESS && sK->encKeySz > 0)
        ret = GenerateKey(hashId, 'D',
                          sK->encKey, sK->encKeySz,
                          ssh->k, ssh->kSz, ssh->h, ssh->hSz,
                          ssh->sessionId, ssh->sessionIdSz, doKeyPad);
    if (ret == WS_SUCCESS && cK->macKeySz > 0) {
        ret = GenerateKey(hashId, 'E',
                          cK->macKey, cK->macKeySz,
                          ssh->k, ssh->kSz, ssh->h, ssh->hSz,
                          ssh->sessionId, ssh->sessionIdSz, doKeyPad);
    }
    if (ret == WS_SUCCESS && sK->macKeySz > 0) {
        ret = GenerateKey(hashId, 'F',
                          sK->macKey, sK->macKeySz,
                          ssh->k, ssh->kSz, ssh->h, ssh->hSz,
                          ssh->sessionId, ssh->sessionIdSz, doKeyPad);
    }

#ifdef SHOW_SECRETS
    if (ret == WS_SUCCESS) {
        printf("\n** Showing Secrets **\nK:\n");
        DumpOctetString(ssh->k, ssh->kSz);
        printf("H:\n");
        DumpOctetString(ssh->h, ssh->hSz);
        printf("Session ID:\n");
        DumpOctetString(ssh->sessionId, ssh->sessionIdSz);
        printf("A:\n");
        DumpOctetString(cK->iv, cK->ivSz);
        printf("B:\n");
        DumpOctetString(sK->iv, sK->ivSz);
        printf("C:\n");
        DumpOctetString(cK->encKey, cK->encKeySz);
        printf("D:\n");
        DumpOctetString(sK->encKey, sK->encKeySz);
        printf("E:\n");
        DumpOctetString(cK->macKey, cK->macKeySz);
        printf("F:\n");
        DumpOctetString(sK->macKey, sK->macKeySz);
        printf("\n");
    }
#endif /* SHOW_SECRETS */

    /* Do not keep a partial key set from a failed derivation. Keep the
     * negotiated sizes so a retry cannot succeed with no keys. */
    if (ret != WS_SUCCESS && cK != NULL) {
        WS_FORCEZERO(cK->iv, sizeof(cK->iv));
        WS_FORCEZERO(cK->encKey, sizeof(cK->encKey));
        WS_FORCEZERO(cK->macKey, sizeof(cK->macKey));
        WS_FORCEZERO(sK->iv, sizeof(sK->iv));
        WS_FORCEZERO(sK->encKey, sizeof(sK->encKey));
        WS_FORCEZERO(sK->macKey, sizeof(sK->macKey));
    }

    return ret;
}


typedef struct {
    byte id;
    byte type;
    const char* name;
} NameIdPair;


static const NameIdPair NameIdMap[] = {
    { ID_NONE, TYPE_OTHER, "none" },

    /* Encryption IDs */
#ifndef WOLFSSH_NO_AES_CBC
    { ID_AES128_CBC, TYPE_CIPHER, "aes128-cbc" },
    { ID_AES192_CBC, TYPE_CIPHER, "aes192-cbc" },
    { ID_AES256_CBC, TYPE_CIPHER, "aes256-cbc" },
#endif
#ifndef WOLFSSH_NO_AES_CTR
    { ID_AES128_CTR, TYPE_CIPHER, "aes128-ctr" },
    { ID_AES192_CTR, TYPE_CIPHER, "aes192-ctr" },
    { ID_AES256_CTR, TYPE_CIPHER, "aes256-ctr" },
#endif
#ifndef WOLFSSH_NO_AES_GCM
    { ID_AES128_GCM, TYPE_CIPHER, "aes128-gcm@openssh.com" },
    { ID_AES192_GCM, TYPE_CIPHER, "aes192-gcm@openssh.com" },
    { ID_AES256_GCM, TYPE_CIPHER, "aes256-gcm@openssh.com" },
#endif
#ifndef WOLFSSH_NO_CHACHA20_POLY1305
    { ID_CHACHA20_POLY1305, TYPE_CIPHER, "chacha20-poly1305" },
    { ID_CHACHA20_POLY1305_OPENSSH,
        TYPE_CIPHER, "chacha20-poly1305@openssh.com" },
#endif

    /* Integrity IDs */
#ifndef WOLFSSH_NO_HMAC_SHA1
    { ID_HMAC_SHA1, TYPE_MAC, "hmac-sha1" },
#endif
#ifndef WOLFSSH_NO_HMAC_SHA1_96
    { ID_HMAC_SHA1_96, TYPE_MAC, "hmac-sha1-96" },
#endif
#ifndef WOLFSSH_NO_HMAC_SHA2_256
    { ID_HMAC_SHA2_256, TYPE_MAC, "hmac-sha2-256" },
#endif
#ifndef WOLFSSH_NO_HMAC_SHA2_512
    { ID_HMAC_SHA2_512, TYPE_MAC, "hmac-sha2-512" },
#endif

    /* Key Exchange IDs */
#ifndef WOLFSSH_NO_DH_GROUP1_SHA1
    { ID_DH_GROUP1_SHA1, TYPE_KEX, "diffie-hellman-group1-sha1" },
#endif
#ifndef WOLFSSH_NO_DH_GROUP14_SHA1
    { ID_DH_GROUP14_SHA1, TYPE_KEX, "diffie-hellman-group14-sha1" },
#endif
#ifndef WOLFSSH_NO_DH_GROUP14_SHA256
    { ID_DH_GROUP14_SHA256, TYPE_KEX, "diffie-hellman-group14-sha256" },
#endif
#ifndef WOLFSSH_NO_DH_GROUP16_SHA512
    { ID_DH_GROUP16_SHA512, TYPE_KEX, "diffie-hellman-group16-sha512" },
#endif
#ifndef WOLFSSH_NO_DH_GEX_SHA256
    { ID_DH_GEX_SHA256, TYPE_KEX, "diffie-hellman-group-exchange-sha256" },
#endif
#ifndef WOLFSSH_NO_ECDH_SHA2_NISTP256
    { ID_ECDH_SHA2_NISTP256, TYPE_KEX, "ecdh-sha2-nistp256" },
#endif
#ifndef WOLFSSH_NO_ECDH_SHA2_NISTP384
    { ID_ECDH_SHA2_NISTP384, TYPE_KEX, "ecdh-sha2-nistp384" },
#endif
#ifndef WOLFSSH_NO_ECDH_SHA2_NISTP521
    { ID_ECDH_SHA2_NISTP521, TYPE_KEX, "ecdh-sha2-nistp521" },
#endif
#ifndef WOLFSSH_NO_NISTP256_MLKEM768_SHA256
    { ID_NISTP256_MLKEM768_SHA256, TYPE_KEX,
        "mlkem768nistp256-sha256" },
#endif
#ifndef WOLFSSH_NO_NISTP384_MLKEM1024_SHA384
    { ID_NISTP384_MLKEM1024_SHA384, TYPE_KEX,
        "mlkem1024nistp384-sha384" },
#endif
#ifndef WOLFSSH_NO_CURVE25519_MLKEM768_SHA256
    { ID_CURVE25519_MLKEM768_SHA256, TYPE_KEX,
        "mlkem768x25519-sha256" },
#endif
#ifndef WOLFSSH_NO_SNTRUP761X25519_SHA512
    { ID_SNTRUP761X25519_SHA512, TYPE_KEX, "sntrup761x25519-sha512" },
    { ID_SNTRUP761X25519_SHA512_OPENSSH, TYPE_KEX,
        "sntrup761x25519-sha512@openssh.com" },
#endif
#ifndef WOLFSSH_NO_CURVE25519_SHA256
    /* See RFC 8731 */
    { ID_CURVE25519_SHA256, TYPE_KEX, "curve25519-sha256" },
    { ID_CURVE25519_SHA256_LIBSSH, TYPE_KEX, "curve25519-sha256@libssh.org" },
#endif
    { ID_EXT_INFO_S, TYPE_OTHER, "ext-info-s" },
    { ID_EXT_INFO_C, TYPE_OTHER, "ext-info-c" },
    /* Strict KEX marker. draft-miller-sshm-strict-kex defines the
     * unprefixed names for eventual IETF standardization; deployed
     * OpenSSH only sends the -v00@openssh.com ones. Advertise and accept
     * both spellings. */
    { ID_EXT_STRICT_KEX_S, TYPE_OTHER, "kex-strict-s" },
    { ID_EXT_STRICT_KEX_C, TYPE_OTHER, "kex-strict-c" },
    { ID_EXT_PRE_STRICT_KEX_S, TYPE_OTHER, "kex-strict-s-v00@openssh.com" },
    { ID_EXT_PRE_STRICT_KEX_C, TYPE_OTHER, "kex-strict-c-v00@openssh.com" },

    /* Public Key IDs */
#ifndef WOLFSSH_NO_RSA
    { ID_SSH_RSA, TYPE_KEY, "ssh-rsa" },
#ifndef WOLFSSH_NO_RSA_SHA2_256
    { ID_RSA_SHA2_256, TYPE_KEY, "rsa-sha2-256" },
#endif
#ifndef WOLFSSH_NO_RSA_SHA2_512
    { ID_RSA_SHA2_512, TYPE_KEY, "rsa-sha2-512" },
#endif
#endif /* WOLFSSH_NO_RSA */
#ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP256
    { ID_ECDSA_SHA2_NISTP256, TYPE_KEY, "ecdsa-sha2-nistp256" },
#endif
#ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP384
    { ID_ECDSA_SHA2_NISTP384, TYPE_KEY, "ecdsa-sha2-nistp384" },
#endif
#ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP521
    { ID_ECDSA_SHA2_NISTP521, TYPE_KEY, "ecdsa-sha2-nistp521" },
#endif
#ifndef WOLFSSH_NO_ED25519
    { ID_ED25519, TYPE_KEY, "ssh-ed25519" },
#endif
#ifndef WOLFSSH_NO_MLDSA44
    { ID_MLDSA44, TYPE_KEY, "ssh-mldsa-44" },
#endif
#ifndef WOLFSSH_NO_MLDSA44_ES256
    { ID_MLDSA44_ES256, TYPE_KEY, "ssh-mldsa44-es256@wolfssl.com" },
#endif
#ifndef WOLFSSH_NO_MLDSA65_ES256
    { ID_MLDSA65_ES256, TYPE_KEY, "ssh-mldsa65-es256@wolfssl.com" },
#endif
#ifndef WOLFSSH_NO_MLDSA87_ES384
    { ID_MLDSA87_ES384, TYPE_KEY, "ssh-mldsa87-es384@wolfssl.com" },
#endif
#ifndef WOLFSSH_NO_MLDSA44_ED25519
    /* draft-ietf-sshm-composite-sigs names the key ssh-mldsa44-ed25519;
     * OpenSSH deployed it as the @openssh.com name. Accept both. */
    { ID_MLDSA44_ED25519, TYPE_KEY, "ssh-mldsa44-ed25519" },
    { ID_MLDSA44_ED25519_OPENSSH, TYPE_KEY, "ssh-mldsa44-ed25519@openssh.com" },
#endif
#ifndef WOLFSSH_NO_MLDSA65_ED25519
    { ID_MLDSA65_ED25519, TYPE_KEY, "ssh-mldsa65-ed25519@wolfssl.com" },
#endif
#ifndef WOLFSSH_NO_MLDSA87_ED448
    { ID_MLDSA87_ED448, TYPE_KEY, "ssh-mldsa87-ed448@wolfssl.com" },
#endif
#ifndef WOLFSSH_NO_MLDSA65
    { ID_MLDSA65, TYPE_KEY, "ssh-mldsa-65" },
#endif
#ifndef WOLFSSH_NO_MLDSA87
    { ID_MLDSA87, TYPE_KEY, "ssh-mldsa-87" },
#endif
#ifdef WOLFSSH_CERTS
#ifndef WOLFSSH_NO_MLDSA44
    { ID_X509V3_MLDSA44, TYPE_KEY, "x509v3-ssh-mldsa-44" },
#endif
#ifndef WOLFSSH_NO_MLDSA65
    { ID_X509V3_MLDSA65, TYPE_KEY, "x509v3-ssh-mldsa-65" },
#endif
#ifndef WOLFSSH_NO_MLDSA87
    { ID_X509V3_MLDSA87, TYPE_KEY, "x509v3-ssh-mldsa-87" },
#endif
#ifndef WOLFSSH_NO_SSH_RSA_SHA1
    { ID_X509V3_SSH_RSA, TYPE_KEY, "x509v3-ssh-rsa" },
#endif
#ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP256
    { ID_X509V3_ECDSA_SHA2_NISTP256, TYPE_KEY, "x509v3-ecdsa-sha2-nistp256" },
#endif
#ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP384
    { ID_X509V3_ECDSA_SHA2_NISTP384, TYPE_KEY, "x509v3-ecdsa-sha2-nistp384" },
#endif
#ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP521
    { ID_X509V3_ECDSA_SHA2_NISTP521, TYPE_KEY, "x509v3-ecdsa-sha2-nistp521" },
#endif
#endif /* WOLFSSH_CERTS */
#ifdef WOLFSSH_OSSH_CERTS
#ifndef WOLFSSH_NO_OSSH_CERT_RSA
    { ID_OSSH_CERT_RSA, TYPE_KEY, "ssh-rsa-cert-v01@openssh.com" },
    /* Modern OpenSSH offers an RSA certificate under an rsa-sha2-* algorithm
     * name (RFC 8332). The certificate format is identical to ssh-rsa-cert, so
     * these map to the same id; the signature algorithm name carries the hash. */
    #ifndef WOLFSSH_NO_RSA_SHA2_256
        { ID_OSSH_CERT_RSA, TYPE_KEY, "rsa-sha2-256-cert-v01@openssh.com" },
    #endif
    #ifndef WOLFSSH_NO_RSA_SHA2_512
        { ID_OSSH_CERT_RSA, TYPE_KEY, "rsa-sha2-512-cert-v01@openssh.com" },
    #endif
#endif
#ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP256
    { ID_OSSH_CERT_ECDSA_SHA2_NISTP256, TYPE_KEY,
        "ecdsa-sha2-nistp256-cert-v01@openssh.com" },
#endif
#ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP384
    { ID_OSSH_CERT_ECDSA_SHA2_NISTP384, TYPE_KEY,
        "ecdsa-sha2-nistp384-cert-v01@openssh.com" },
#endif
#ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP521
    { ID_OSSH_CERT_ECDSA_SHA2_NISTP521, TYPE_KEY,
        "ecdsa-sha2-nistp521-cert-v01@openssh.com" },
#endif
#ifndef WOLFSSH_NO_ED25519
    { ID_OSSH_CERT_ED25519, TYPE_KEY, "ssh-ed25519-cert-v01@openssh.com" },
#endif
#endif /* WOLFSSH_OSSH_CERTS */

    /* Service IDs */
    { ID_SERVICE_USERAUTH, TYPE_OTHER, "ssh-userauth" },
    { ID_SERVICE_CONNECTION, TYPE_OTHER, "ssh-connection" },

    /* UserAuth IDs */
    { ID_USERAUTH_PASSWORD, TYPE_OTHER, "password" },
    { ID_USERAUTH_PUBLICKEY, TYPE_OTHER, "publickey" },
#ifdef WOLFSSH_KEYBOARD_INTERACTIVE
    { ID_USERAUTH_KEYBOARD, TYPE_OTHER, "keyboard-interactive" },
#endif

    /* Channel Type IDs */
    { ID_CHANTYPE_SESSION, TYPE_OTHER, "session" },
#ifdef WOLFSSH_FWD
    { ID_CHANTYPE_TCPIP_FORWARD, TYPE_OTHER, "forwarded-tcpip" },
    { ID_CHANTYPE_TCPIP_DIRECT, TYPE_OTHER, "direct-tcpip" },
#endif /* WOLFSSH_FWD */
#ifdef WOLFSSH_AGENT
    { ID_CHANTYPE_AUTH_AGENT, TYPE_OTHER, "auth-agent@openssh.com" },
#endif /* WOLFSSH_AGENT */

    /* Global Request IDs */
#ifdef WOLFSSH_FWD
    { ID_GLOBREQ_TCPIP_FWD, TYPE_OTHER, "tcpip-forward" },
    { ID_GLOBREQ_TCPIP_FWD_CANCEL, TYPE_OTHER, "cancel-tcpip-forward" },
#endif /* WOLFSSH_FWD */

    /* Ext Info IDs */
    { ID_EXTINFO_SERVER_SIG_ALGS, TYPE_OTHER, "server-sig-algs" },

    /* Curve Name IDs */
    { ID_CURVE_NISTP256, TYPE_OTHER, "nistp256" },
    { ID_CURVE_NISTP384, TYPE_OTHER, "nistp384" },
    { ID_CURVE_NISTP521, TYPE_OTHER, "nistp521" },

    /* Key Derivation Function IDs */
    { ID_KDF_BCRYPT, TYPE_OTHER, "bcrypt" },
};


/* Look up a name and, on a match, return its category via 'type'. Returns the
 * ID, or ID_UNKNOWN if the name is not in the table. 'type' may be NULL. */
static byte NameToIdType(const char* name, word32 nameSz, byte* type)
{
    byte id = ID_UNKNOWN;
    word32 i;

    if (name == NULL)
        return id;

    for (i = 0; i < (sizeof(NameIdMap)/sizeof(NameIdPair)); i++) {
        if (nameSz == (word32)WSTRLEN(NameIdMap[i].name) &&
            XMEMCMP(name, NameIdMap[i].name, nameSz) == 0) {

            id = NameIdMap[i].id;
            if (type != NULL)
                *type = NameIdMap[i].type;
            break;
        }
    }

    return id;
}


byte NameToId(const char* name, word32 nameSz)
{
    return NameToIdType(name, nameSz, NULL);
}


const char* IdToName(byte id)
{
    const char* name = "unknown";
    word32 i;

    for (i = 0; i < (sizeof(NameIdMap)/sizeof(NameIdPair)); i++) {
        if (NameIdMap[i].id == id) {
            name = NameIdMap[i].name;
            break;
        }
    }

    return name;
}


const char* NameByIndexType(byte type, word32* idx)
{
    const char* name = NULL;

    if (idx != NULL) {
        word32 i, mapSz;

        mapSz = (word32)(sizeof(NameIdMap)/sizeof(NameIdPair));

        for (i = *idx; i < mapSz; i++) {
            if (NameIdMap[i].type == type) {
                name = NameIdMap[i].name;
                break;
            }
        }

        *idx = i + 1;
    }

    return name;
}


int CheckAlgoList(const char* list, byte type)
{
    const char* name;
    word32 nameSz, listSz, i;
    int usableCount = 0;
    int ret = WS_SUCCESS;

    if (list == NULL)
        return WS_INVALID_ALGO_ID;

    listSz = (word32)WSTRLEN(list);
    name = list;
    nameSz = 0;

    for (i = 0; i <= listSz; i++) {
        if (i == listSz || list[i] == ',') {
            if (nameSz == 0) {
                /* Only the empty element a single trailing comma leaves is
                 * legal; AlgoListSz() strips that one. Others would reach
                 * KEXINIT as a zero-length name, banned by RFC 4251. */
                if (i != listSz || i == 0) {
                    ret = WS_INVALID_ALGO_ID;
                    break;
                }
            }
            else {
                byte tokenType = TYPE_OTHER;
                byte id;
                word32 j;
                word32 atCount = 0;

                /* Skipped names still go out in KEXINIT. RFC 4251 Section 6
                 * and RFC 4250 Section 4.6: at most 64 bytes, printable
                 * US-ASCII with no space, control code or DEL, at most one
                 * '@', with text on both sides of it. */
                if (nameSz > WOLFSSH_MAX_ALGO_NAME_SZ) {
                    ret = WS_INVALID_ALGO_ID;
                    break;
                }
                for (j = 0; j < nameSz; j++) {
                    if ((byte)name[j] <= 0x20 || (byte)name[j] >= 0x7F)
                        break;
                    if (name[j] == '@' && (++atCount > 1 || j == 0
                                || j == nameSz - 1))
                        break;
                }
                if (j < nameSz) {
                    ret = WS_INVALID_ALGO_ID;
                    break;
                }

                id = NameToIdType(name, nameSz, &tokenType);

                if (id == ID_NONE) {
                    /* "none" names the null cipher/MAC, not a host key. It
                     * disables the transport, so it needs the build flag. */
#ifdef WOLFSSH_ALLOW_NONE_CIPHER
                    if (type != TYPE_CIPHER && type != TYPE_MAC) {
                        ret = WS_INVALID_ALGO_ID;
                        break;
                    }
                    usableCount++;
#else
                    ret = WS_INVALID_ALGO_ID;
                    break;
#endif
                }
                else if (id != ID_UNKNOWN) {
                    /* Wrong category is a caller mistake, not a build
                     * difference. */
                    if (tokenType != type) {
                        ret = WS_INVALID_ALGO_ID;
                        break;
                    }
                    usableCount++;
                }
                /* Unknown names are skipped, not rejected: callers pass
                 * portable supersets, and negotiation ignores them too. */
            }
            name = list + i + 1;
            nameSz = 0;
        }
        else {
            nameSz++;
        }
    }

    /* Nothing usable left; fail here, not as a later KEX failure. */
    if (ret == WS_SUCCESS && usableCount == 0)
        ret = WS_INVALID_ALGO_ID;

    return ret;
}


WOLFSSH_CHANNEL* ChannelNew(WOLFSSH* ssh, byte channelType,
                            word32 initialWindowSz, word32 maxPacketSz)
{
    WOLFSSH_CHANNEL* newChannel = NULL;

    WLOG(WS_LOG_DEBUG, "Entering ChannelNew()");
    if (ssh == NULL || ssh->ctx == NULL) {
        WLOG(WS_LOG_DEBUG, "Trying to create new channel without ssh or ctx");
    }
    else {
        void* heap = ssh->ctx->heap;

        newChannel = (WOLFSSH_CHANNEL*)WMALLOC(sizeof(WOLFSSH_CHANNEL),
                                               heap, DYNTYPE_CHANNEL);
        if (newChannel != NULL)
        {
            byte* buffer;

            buffer = (byte*)WMALLOC(initialWindowSz, heap, DYNTYPE_BUFFER);
            if (buffer != NULL) {
                WMEMSET(newChannel, 0, sizeof(WOLFSSH_CHANNEL));
                newChannel->ssh = ssh;
                newChannel->channelType = channelType;
                /* Skip channel ids already in use to avoid collisions when
                 * nextChannel (word32) wraps around. */
                while (ChannelFind(ssh, ssh->nextChannel,
                                   WS_CHANNEL_ID_SELF) != NULL) {
                    ssh->nextChannel++;
                }
                newChannel->channel = ssh->nextChannel++;
                WLOG(WS_LOG_DEBUG, "New channel id = %u", newChannel->channel);
                newChannel->windowSz = initialWindowSz;
                newChannel->maxPacketSz = maxPacketSz;
                /*
                 * In the context of the channel input buffer, the buffer is
                 * a fixed size. The property length will be the insert point
                 * for new received data. The property idx will be the pull
                 * point for the data.
                 */
                newChannel->inputBuffer.heap = heap;
                newChannel->inputBuffer.buffer = buffer;
                newChannel->inputBuffer.bufferSz = initialWindowSz;
                newChannel->inputBuffer.dynamicFlag = 1;
                if (BufferInit(&newChannel->extDataBuffer, 0, heap)
                        != WS_SUCCESS) {
                    WLOG(WS_LOG_DEBUG,
                         "Unable to init new channel's ext data buffer");
                    WFREE(buffer, heap, DYNTYPE_BUFFER);
                    WFREE(newChannel, heap, DYNTYPE_CHANNEL);
                    newChannel = NULL;
                }
            }
            else {
                WLOG(WS_LOG_DEBUG, "Unable to allocate new channel's buffer");
                WFREE(newChannel, heap, DYNTYPE_CHANNEL);
                newChannel = NULL;
            }
        }
        else {
            WLOG(WS_LOG_DEBUG, "Unable to allocate new channel");
        }
    }

    WLOG(WS_LOG_INFO, "Leaving ChannelNew(), ret = %p", newChannel);

    return newChannel;
}


#ifdef WOLFSSH_FWD
/* Counterpart of the WOLFSSH_FWD_LOCAL_SETUP sent when a forwarding channel
 * was opened, so the application can release what it set up there. Gated on
 * that setup having succeeded: a locally opened forward draws no setup, and
 * one that reported failure set nothing up. Cleaning up after either would
 * free what the application does not own. Runs from ChannelDelete() so every
 * way a channel goes, a peer close, a refused open, wolfSSH_ChannelFree(),
 * or the session being freed, reports it once.
 * The channel's id rides in the port parameter, the way CHANNEL_ID passes
 * it. */
static void NotifyFwdLocalCleanup(WOLFSSH_CHANNEL* channel)
{
    WOLFSSH* ssh;
    int ret;

    if (channel == NULL || !channel->fwdSetupTxd)
        return;
    ssh = channel->ssh;
    if (ssh == NULL || ssh->ctx->fwdCb == NULL)
        return;

    channel->fwdSetupTxd = 0;
    ret = ssh->ctx->fwdCb(WOLFSSH_FWD_LOCAL_CLEANUP, ssh->fwdCbCtx,
            NULL, channel->channel);
    if (ret != WS_SUCCESS) {
        WLOG(WS_LOG_WARN, "Forward cleanup failed for channel %u, ret = %d",
                channel->channel, ret);
    }
}
#endif /* WOLFSSH_FWD */


/* Wipe a command line, which can carry credentials, and free it. */
static void FreeChannelCommand(void* heap, char* command, word32 commandSz)
{
    WOLFSSH_UNUSED(heap);

    if (command != NULL) {
        WS_FORCEZERO(command, commandSz);
        WFREE(command, heap, DYNTYPE_STRING);
    }
}


/* Wipe and free the client's stored exec/subsystem name. */
void FreeChannelName(WOLFSSH* ssh, void* heap)
{
    WOLFSSH_UNUSED(heap);

    if (ssh->channelName != NULL) {
        WS_FORCEZERO(ssh->channelName, ssh->channelNameSz);
        WFREE(ssh->channelName, heap, DYNTYPE_STRING);
        ssh->channelName = NULL;
    }
    ssh->channelNameSz = 0;
}


void ChannelDelete(WOLFSSH_CHANNEL* channel, void* heap)
{
    WOLFSSH_UNUSED(heap);

    if (channel) {
    #ifdef WOLFSSH_FWD
        NotifyFwdLocalCleanup(channel);
        if (channel->host)
            WFREE(channel->host, heap, DYNTYPE_STRING);
        if (channel->origin)
            WFREE(channel->origin, heap, DYNTYPE_STRING);
    #endif /* WOLFSSH_FWD */
        /* Scrub decrypted channel data before releasing the buffer. */
        if (channel->inputBuffer.buffer != NULL) {
            WS_FORCEZERO(channel->inputBuffer.buffer,
                         channel->inputBuffer.bufferSz);
        }
        WFREE(channel->inputBuffer.buffer,
              channel->inputBuffer.heap, DYNTYPE_BUFFER);
        if (channel->extDataBuffer.length > channel->extDataBuffer.idx) {
            /* The app never drained it and the channel is going away. */
            WLOG(WS_LOG_INFO,
                 "Discarding %u bytes of unread extended data on channel %u",
                 channel->extDataBuffer.length - channel->extDataBuffer.idx,
                 channel->channel);
        }
        ShrinkBuffer(&channel->extDataBuffer, 1);
        FreeChannelCommand(heap, channel->command, channel->commandSz);
        WFREE(channel, heap, DYNTYPE_CHANNEL);
    }
}


WOLFSSH_CHANNEL* ChannelFind(WOLFSSH* ssh, word32 channel, byte peer)
{
    WOLFSSH_CHANNEL* findChannel = NULL;

    WLOG(WS_LOG_DEBUG, "Entering ChannelFind(): %s %u",
         peer ? "peer" : "self", channel);

    if (ssh == NULL) {
        WLOG(WS_LOG_DEBUG, "Null ssh, not looking for channel");
    }
    else {
        WOLFSSH_CHANNEL* list = ssh->channelList;
        word32 listSz = ssh->channelListSz;

        while (list && listSz) {
            /* A channel the peer closed is kept only for its unread data.
             * Its peer id is released (RFC 4254 section 5.3): the peer may
             * use it again, and nothing may be sent on it. */
            if (channel == ((peer == WS_CHANNEL_ID_PEER) ?
                            list->peerChannel : list->channel)
                    && !(peer == WS_CHANNEL_ID_PEER && list->closeRxd)) {
                findChannel = list;
                break;
            }
            list = list->next;
            listSz--;
        }
    }

    WLOG(WS_LOG_DEBUG, "Leaving ChannelFind(): %p", findChannel);

    return findChannel;
}


/* Counts the channels the peer has not closed. A channel kept only for
 * unread data after the peer's CLOSE is closed for the protocol. */
static word32 ChannelsOpenCount(WOLFSSH* ssh)
{
    WOLFSSH_CHANNEL* list = ssh->channelList;
    word32 listSz = ssh->channelListSz;
    word32 count = 0;

    while (list && listSz) {
        if (!list->closeRxd)
            count++;
        list = list->next;
        listSz--;
    }

    return count;
}


/* Sends that look up by peer channel id take the first match, so a live
 * peer id must name one channel. Unconfirmed channels have no peer id. */
static int PeerChannelInUse(WOLFSSH* ssh, word32 peerChannelId)
{
    WOLFSSH_CHANNEL* list = ssh->channelList;
    word32 listSz = ssh->channelListSz;

    while (list && listSz) {
        /* A channel the peer closed no longer holds its peer id. */
        if (list->openConfirmed && !list->closeRxd
                && list->peerChannel == peerChannelId)
            return 1;
        list = list->next;
        listSz--;
    }

    return 0;
}


int ChannelUpdatePeer(WOLFSSH_CHANNEL* channel, word32 peerChannelId,
                  word32 peerInitialWindowSz, word32 peerMaxPacketSz)
{
    int ret = WS_SUCCESS;

    if (channel == NULL)
        ret = WS_BAD_ARGUMENT;
    else {
        channel->peerChannel = peerChannelId;
        channel->peerWindowSz = peerInitialWindowSz;
        channel->peerMaxPacketSz = peerMaxPacketSz;
        channel->openConfirmed = 1;
    }

    return ret;
}


#ifdef WOLFSSH_FWD
int ChannelUpdateForward(WOLFSSH_CHANNEL* channel,
                                const char* host, word32 hostPort,
                                const char* origin, word32 originPort,
                                int isDirect)
{
    void* heap = NULL;
    int ret = WS_SUCCESS;
    char* hostCopy = NULL;
    char* originCopy = NULL;
    word32 hostSz;
    word32 originSz;

    WOLFSSH_UNUSED(heap);

    if (channel == NULL || host == NULL || origin == NULL)
        ret = WS_BAD_ARGUMENT;
    else {
        heap = channel->ssh->ctx->heap;
        hostSz = (word32)WSTRLEN(host) + 1;
        originSz = (word32)WSTRLEN(origin) + 1;
        hostCopy = (char*)WMALLOC(hostSz, heap, DYNTYPE_STRING);
        originCopy = (char*)WMALLOC(originSz, heap, DYNTYPE_STRING);
        if (hostCopy == NULL || originCopy == NULL) {
            WFREE(hostCopy, heap, DYNTYPE_STRING);
            WFREE(originCopy, heap, DYNTYPE_STRING);
            ret = WS_MEMORY_E;
        }
    }

    if (ret == WS_SUCCESS) {
        WSTRNCPY(hostCopy, host, hostSz);
        WSTRNCPY(originCopy, origin, originSz);

        /* delete any existing host and origin in the channel */
        if (channel->host)
            WFREE(channel->host, heap, DYNTYPE_STRING);
        if (channel->origin)
            WFREE(channel->origin, heap, DYNTYPE_STRING);

        channel->host = hostCopy;
        channel->hostPort = hostPort;
        channel->origin = originCopy;
        channel->originPort = originPort;
        channel->isDirect = isDirect;
    }

    return ret;
}


/* A bind address naming every local address. There is no telling which of
 * these the peer echoes back, so a wildcard registration matches whatever
 * address it reports. */
static int FwdRemoteAddrIsWild(const char* addr)
{
    static const char* wild[] = {
        "*", "0.0.0.0", "::", "::0", "0:0:0:0:0:0:0:0", "::ffff:0.0.0.0"
    };
    word32 i;

    if (addr[0] == '\0')
        return 1;

    for (i = 0; i < (word32)(sizeof(wild) / sizeof(wild[0])); i++) {
        if (WSTRCMP(addr, wild[i]) == 0)
            return 1;
    }

    return 0;
}


/* Detach this forward from every queued reply slot. The slots stay queued to
 * keep the send order; they just no longer name it. */
static void FwdReplyVoid(WOLFSSH* ssh, const WOLFSSH_FWD_REMOTE* entry)
{
    WOLFSSH_FWD_REPLY* reply;

    for (reply = ssh->fwdReplyHead; reply != NULL; reply = reply->next) {
        if (reply->entry == entry)
            reply->entry = NULL;
    }
}


/* Hand every queued slot naming one forward over to another. A slot names the
 * bind it asked about, so when two registrations turn out to be the same bind,
 * the surviving one is what those requests were about. */
static void FwdReplyRebind(WOLFSSH* ssh, const WOLFSSH_FWD_REMOTE* from,
        WOLFSSH_FWD_REMOTE* to)
{
    WOLFSSH_FWD_REPLY* reply;

    for (reply = ssh->fwdReplyHead; reply != NULL; reply = reply->next) {
        if (reply->entry == from)
            reply->entry = to;
    }
}


/* Put a request on the session's list of requests in flight, where anything
 * its own send reaches can see it. */
static void FwdPendingPush(WOLFSSH* ssh, WOLFSSH_FWD_PENDING* pend)
{
    pend->next = ssh->fwdPendingHead;
    ssh->fwdPendingHead = pend;
}


/* Take it back off, its send being over. Requests nest, so this is not always
 * the head: a callback's request commits inside the one that ran it. */
static void FwdPendingPop(WOLFSSH* ssh, WOLFSSH_FWD_PENDING* pend)
{
    WOLFSSH_FWD_PENDING* cur;

    if (ssh->fwdPendingHead == pend) {
        ssh->fwdPendingHead = pend->next;
    }
    else {
        for (cur = ssh->fwdPendingHead; cur != NULL; cur = cur->next) {
            if (cur->next == pend) {
                cur->next = pend->next;
                break;
            }
        }
    }

    pend->next = NULL;
}


/* Forget a forward every request still in its send window held a pointer to.
 * Those requests resolved it before the send; freeing it without this leaves
 * their commits naming memory that is gone. */
static void FwdPendingVoid(WOLFSSH* ssh, const WOLFSSH_FWD_REMOTE* entry)
{
    WOLFSSH_FWD_PENDING* pend;

    for (pend = ssh->fwdPendingHead; pend != NULL; pend = pend->next) {
        if (pend->entry == entry)
            pend->entry = NULL;
        if (pend->found == entry)
            pend->found = NULL;
    }
}


/* Hand every request in flight naming one forward over to another. A request
 * resolves its forward before its send, so when an answer that send pumped in
 * folds two registrations into one, the survivor is what it named. */
static void FwdPendingRebind(WOLFSSH* ssh, const WOLFSSH_FWD_REMOTE* from,
        WOLFSSH_FWD_REMOTE* to)
{
    WOLFSSH_FWD_PENDING* pend;

    for (pend = ssh->fwdPendingHead; pend != NULL; pend = pend->next) {
        if (pend->found == from)
            pend->found = to;
    }
}


/* A forward a request in flight is registering, or NULL. It is not on the
 * session's list until that request commits, but it is what the peer is being
 * asked for, so a request a callback sends meanwhile names the same one. */
static WOLFSSH_FWD_REMOTE* FwdPendingFind(WOLFSSH* ssh, const char* bindAddr,
        word32 bindPort)
{
    WOLFSSH_FWD_PENDING* pend;

    for (pend = ssh->fwdPendingHead; pend != NULL; pend = pend->next) {
        if (pend->entry == NULL || pend->entry->portPending ||
                pend->entry->bindPort != bindPort)
            continue;
        if (WSTRCMP(pend->entry->bindAddr, bindAddr) == 0)
            return pend->entry;
    }

    return NULL;
}


/* Is a cancel for this forward inside its own send window? It is on the wire
 * ahead of anything a callback could send from there, so it is already the
 * last word on the forward. */
static int FwdPendingHasCancel(WOLFSSH* ssh, const WOLFSSH_FWD_REMOTE* entry)
{
    WOLFSSH_FWD_PENDING* pend;

    for (pend = ssh->fwdPendingHead; pend != NULL; pend = pend->next) {
        if (pend->isCancel && pend->found == entry)
            return 1;
    }

    return 0;
}


static void FwdRemoteUnlink(WOLFSSH* ssh, void* heap,
        WOLFSSH_FWD_REMOTE* entry)
{
    WOLFSSH_FWD_REMOTE* cur;

    if (ssh->fwdRemoteList == entry) {
        ssh->fwdRemoteList = entry->next;
    }
    else {
        for (cur = ssh->fwdRemoteList; cur != NULL; cur = cur->next) {
            if (cur->next == entry) {
                cur->next = entry->next;
                break;
            }
        }
    }

    FwdReplyVoid(ssh, entry);
    FwdPendingVoid(ssh, entry);

    WFREE(entry->bindAddr, heap, DYNTYPE_STRING);
    WFREE(entry, heap, DYNTYPE_FWD);
}


/* Does this slot answer for that forward? A slot still in its send window
 * doesn't name the forward yet, but the bind it will name is known, and an
 * answer settling an earlier request turns on whether a later one is already
 * on its way out. */
static int FwdReplyNames(const WOLFSSH_FWD_REPLY* reply,
        const WOLFSSH_FWD_REMOTE* entry)
{
    if (entry == NULL)
        return 0;

    if (reply->entry == entry)
        return 1;

    if (!reply->uncommitted || reply->bindAddr == NULL)
        return 0;

    /* A port-0 forward has no port to be named by until the peer's reply
     * says which one it bound. */
    return !entry->portPending && entry->bindPort == reply->bindPort &&
            WSTRCMP(entry->bindAddr, reply->bindAddr) == 0;
}


/* The last queued request naming this forward, or NULL. The queue is in send
 * order, so this is what the application asked for most recently. */
static WOLFSSH_FWD_REPLY* FwdReplyNewest(WOLFSSH* ssh,
        const WOLFSSH_FWD_REMOTE* entry)
{
    WOLFSSH_FWD_REPLY* cur;
    WOLFSSH_FWD_REPLY* newest = NULL;

    for (cur = ssh->fwdReplyHead; cur != NULL; cur = cur->next) {
        if (FwdReplyNames(cur, entry))
            newest = cur;
    }

    return newest;
}


/* Is a tcpip-forward naming this forward still waiting on the peer? */
static int FwdReplyHasSetup(WOLFSSH* ssh, const WOLFSSH_FWD_REMOTE* entry)
{
    WOLFSSH_FWD_REPLY* cur;

    for (cur = ssh->fwdReplyHead; cur != NULL; cur = cur->next) {
        if (!cur->isCancel && FwdReplyNames(cur, entry))
            return 1;
    }

    return 0;
}


/* The registration for bindAddr:bindPort, or NULL. A port-0 request has no
 * port to be found by until the peer's reply names the one it bound. An entry
 * with a cancel outstanding is still found, since a later request names the
 * same listener. */
static WOLFSSH_FWD_REMOTE* FwdRemoteFind(WOLFSSH* ssh, const char* bindAddr,
        word32 bindPort)
{
    WOLFSSH_FWD_REMOTE* cur;

    for (cur = ssh->fwdRemoteList; cur != NULL; cur = cur->next) {
        if (cur->portPending || cur->bindPort != bindPort)
            continue;
        if (WSTRCMP(cur->bindAddr, bindAddr) == 0)
            return cur;
    }

    return NULL;
}


/* Apply an answer to the forward it names. Only a port-0 request has any use
 * for the port the answer carried. */
static void FwdRemoteSettle(WOLFSSH* ssh, WOLFSSH_FWD_REMOTE* entry,
        int isCancel, int success, word32 port)
{
    /* The application framed this request itself, or the forward it named is
     * already gone. */
    if (entry == NULL)
        return;

    if (isCancel) {
        if (!success) {
            /* The peer kept the listener, so the forward stands and matching
             * resumes unless a later cancel is outstanding. An unconfirmed
             * forward has no listener to keep, though: its setup was refused
             * too, and with none still queued nothing will ever bind it. */
            if (!entry->confirmed && !FwdReplyHasSetup(ssh, entry))
                FwdRemoteUnlink(ssh, ssh->ctx->heap, entry);
            return;
        }

        /* The listener is down. A setup sent after this cancel asks the peer
         * to bind anew, so the forward waits on that answer instead of
         * going. */
        if (FwdReplyHasSetup(ssh, entry))
            entry->confirmed = 0;
        else
            FwdRemoteUnlink(ssh, ssh->ctx->heap, entry);
        return;
    }

    if (!success) {
        /* The peer bound nothing for this request. Repeat setups share one
         * registration and a peer refuses the duplicates it already has a
         * listener for, so only unwind a forward nothing else has established
         * or is still owed an answer on. */
        if (!entry->confirmed && FwdReplyNewest(ssh, entry) == NULL)
            FwdRemoteUnlink(ssh, ssh->ctx->heap, entry);
        return;
    }

    if (entry->portPending) {
        WOLFSSH_FWD_REMOTE* dup;
        WOLFSSH_FWD_REMOTE* next;

        if (port == 0 || port > 65535) {
            WLOG(WS_LOG_WARN, "Remote forward reply named no usable port");
            FwdRemoteUnlink(ssh, ssh->ctx->heap, entry);
            return;
        }
        entry->bindPort = port;
        entry->portPending = 0;

        /* The peer named a port another registration already stands for. It
         * has one listener there, so the older entry is stale. A cancel names
         * a forward by its bind alone, so a bind gets one registration. */
        for (dup = ssh->fwdRemoteList; dup != NULL; dup = next) {
            next = dup->next;
            if (dup == entry || dup->portPending ||
                    dup->bindPort != entry->bindPort ||
                    WSTRCMP(dup->bindAddr, entry->bindAddr) != 0)
                continue;

            WLOG(WS_LOG_INFO, "Remote forward reply named a port already "
                    "registered");
            /* Requests still queued on the stale entry asked about this bind,
             * so they answer for the entry that stands at it now, and so does
             * one still in its send window. Unlinking without this leaves
             * them naming nothing, and a cancel among them would settle no
             * forward. */
            FwdReplyRebind(ssh, dup, entry);
            FwdPendingRebind(ssh, dup, entry);
            FwdRemoteUnlink(ssh, ssh->ctx->heap, dup);
        }
    }

    entry->confirmed = 1;
}


/* Take this request's place in the reply queue before it is sent, so a
 * callback that reenters the library mid-send cannot queue ahead of it. The
 * forward the slot answers for is named by its bind until it commits, since
 * the entry it resolves to can be freed and remade across the send. */
static WOLFSSH_FWD_REPLY* FwdReplyNew(WOLFSSH* ssh, int isCancel,
        const char* bindAddr, word32 bindPort)
{
    WOLFSSH_FWD_REPLY* reply;

    reply = (WOLFSSH_FWD_REPLY*)WMALLOC(sizeof(WOLFSSH_FWD_REPLY),
            ssh->ctx->heap, DYNTYPE_FWD);
    if (reply != NULL) {
        WMEMSET(reply, 0, sizeof(WOLFSSH_FWD_REPLY));
        reply->isCancel = (byte)(isCancel != 0);
        reply->bindAddr = bindAddr;
        reply->bindPort = bindPort;
        /* The sender owns this slot until it commits; an answer arriving
         * meanwhile parks its verdict here. */
        reply->uncommitted = 1;

        if (ssh->fwdReplyTail == NULL)
            ssh->fwdReplyHead = reply;
        else
            ssh->fwdReplyTail->next = reply;
        ssh->fwdReplyTail = reply;
        ssh->fwdReplyCount++;
    }

    return reply;
}


/* Give back a slot the request never went out to claim. An answer that arrived
 * mid-send may have dequeued it already. */
static void FwdReplyUnqueue(WOLFSSH* ssh, WOLFSSH_FWD_REPLY* reply)
{
    WOLFSSH_FWD_REPLY* cur;
    WOLFSSH_FWD_REPLY* prev = NULL;

    for (cur = ssh->fwdReplyHead; cur != NULL; cur = cur->next) {
        if (cur == reply)
            break;
        prev = cur;
    }

    if (cur == NULL)
        return;

    if (prev == NULL)
        ssh->fwdReplyHead = reply->next;
    else
        prev->next = reply->next;

    if (ssh->fwdReplyTail == reply)
        ssh->fwdReplyTail = prev;
    ssh->fwdReplyCount--;

    WFREE(reply, ssh->ctx->heap, DYNTYPE_FWD);
}


/* Build the bookkeeping for a tcpip-forward or cancel-tcpip-forward the client
 * is about to send. Allocating up front keeps every failure ahead of the send.
 * Nothing is registered until the caller commits, but a want-reply request
 * claims its reply-queue slot here, which a discard gives back. */
int FwdRemotePrepare(WOLFSSH* ssh, const char* bindAddr, word32 bindPort,
        int wantReply, int isCancel, WOLFSSH_FWD_PENDING* pend)
{
    WOLFSSH_FWD_REMOTE* found;
    void* heap;
    word32 addrSz;
    int ret = WS_SUCCESS;

    WLOG(WS_LOG_DEBUG, "Entering FwdRemotePrepare()");

    if (pend != NULL)
        WMEMSET(pend, 0, sizeof(*pend));

    if (ssh == NULL || ssh->ctx == NULL || bindAddr == NULL || pend == NULL)
        return WS_BAD_ARGUMENT;

    /* Refusing here keeps the request off the wire. Framing one whose slot was
     * never queued would mispair every later reply for the session. */
    if (wantReply && ssh->fwdReplyCount >= WOLFSSH_MAX_FWD_REPLIES) {
        WLOG(WS_LOG_ERROR, "Too many global requests await a reply");
        return WS_RESOURCE_E;
    }

    heap = ssh->ctx->heap;
    pend->isCancel = (byte)(isCancel != 0);
    found = FwdRemoteFind(ssh, bindAddr, bindPort);

    /* A request a send callback is making names the forward the request that
     * ran it is registering, which is on the wire but not on the list yet. */
    if (found == NULL)
        found = FwdPendingFind(ssh, bindAddr, bindPort);

    if (isCancel) {
        if (found == NULL) {
            WOLFSSH_FWD_REMOTE* cur;
            int pending = 0;

            /* A port-0 forward cannot be cancelled until the peer's reply
             * names the port it bound. Worth telling apart from a bind that
             * was never registered at all. */
            for (cur = ssh->fwdRemoteList; cur != NULL; cur = cur->next) {
                if (cur->portPending &&
                        WSTRCMP(cur->bindAddr, bindAddr) == 0) {
                    pending = 1;
                    break;
                }
            }

            if (pending)
                WLOG(WS_LOG_WARN, "Cancelling a remote forward before the "
                        "peer has named the port it bound");
            else
                WLOG(WS_LOG_WARN,
                        "Cancelling a remote forward that wasn't registered");
        }
    }
    else if (found == NULL) {
        /* A repeat setup of a registered addr:port reuses that entry, so one
         * cancel undoes it. Port 0 always makes a new entry, since the peer
         * picks a different port each time. */
        addrSz = (word32)WSTRLEN(bindAddr);
        pend->entry = (WOLFSSH_FWD_REMOTE*)WMALLOC(sizeof(WOLFSSH_FWD_REMOTE),
                heap, DYNTYPE_FWD);
        if (pend->entry == NULL) {
            ret = WS_MEMORY_E;
        }
        else {
            WMEMSET(pend->entry, 0, sizeof(WOLFSSH_FWD_REMOTE));
            pend->entry->bindAddr = (char*)WMALLOC(addrSz + 1, heap,
                    DYNTYPE_STRING);
            if (pend->entry->bindAddr == NULL) {
                WFREE(pend->entry, heap, DYNTYPE_FWD);
                pend->entry = NULL;
                ret = WS_MEMORY_E;
            }
            else {
                WMEMCPY(pend->entry->bindAddr, bindAddr, addrSz);
                pend->entry->bindAddr[addrSz] = '\0';
                pend->entry->bindPort = bindPort;
                /* Nothing to match on until the peer's reply names the port
                 * it bound. */
                pend->entry->portPending = (byte)(bindPort == 0);
            }
        }
    }

    if (ret == WS_SUCCESS && wantReply) {
        pend->reply = FwdReplyNew(ssh, isCancel, bindAddr, bindPort);
        if (pend->reply == NULL) {
            if (pend->entry != NULL) {
                WFREE(pend->entry->bindAddr, heap, DYNTYPE_STRING);
                WFREE(pend->entry, heap, DYNTYPE_FWD);
            }
            ret = WS_MEMORY_E;
        }
    }

    /* An error leaves nothing to commit and nothing to give back. */
    if (ret != WS_SUCCESS)
        WMEMSET(pend, 0, sizeof(*pend));
    else {
        /* What this request resolved to is settled here rather than looked up
         * again at commit: by then a callback the send ran may have registered
         * the same bind anew, and this request went out ahead of it. */
        pend->found = found;
        FwdPendingPush(ssh, pend);
    }

    WLOG(WS_LOG_DEBUG, "Leaving FwdRemotePrepare(), ret = %d", ret);
    return ret;
}


/* Reserve a reply slot for a want-reply global request the application framed
 * itself. It names no forward, but it consumes a reply, so it holds a place in
 * the queue. */
int FwdReplyPrepare(WOLFSSH* ssh, WOLFSSH_FWD_PENDING* pend)
{
    int ret;

    WLOG(WS_LOG_DEBUG, "Entering FwdReplyPrepare()");

    if (pend != NULL)
        WMEMSET(pend, 0, sizeof(*pend));

    if (ssh == NULL || ssh->ctx == NULL || pend == NULL)
        return WS_BAD_ARGUMENT;

    if (ssh->fwdReplyCount >= WOLFSSH_MAX_FWD_REPLIES) {
        WLOG(WS_LOG_ERROR, "Too many global requests await a reply");
        return WS_RESOURCE_E;
    }

    /* An application's own request names no forward, but it consumes a reply,
     * so it holds a place in the queue. */
    pend->reply = FwdReplyNew(ssh, 0, NULL, 0);
    ret = pend->reply == NULL ? WS_MEMORY_E : WS_SUCCESS;

    /* It names no forward, but every request in flight is on the list. */
    if (ret == WS_SUCCESS)
        FwdPendingPush(ssh, pend);

    WLOG(WS_LOG_DEBUG, "Leaving FwdReplyPrepare(), ret = %d", ret);
    return ret;
}


/* The request reached the wire, so link what was prepared. The forward it names
 * was resolved before the send and held on the pending: the send runs the
 * application's send and highwater callbacks, which can reenter the library,
 * and a lookup from here would find what those did afterwards. */
void FwdPendingCommit(WOLFSSH* ssh, WOLFSSH_FWD_PENDING* pend)
{
    WOLFSSH_FWD_REMOTE* target;
    WOLFSSH_FWD_REMOTE* dup;
    WOLFSSH_FWD_REMOTE* cur;
    void* heap;

    WLOG(WS_LOG_DEBUG, "Entering FwdPendingCommit()");

    if (ssh == NULL || ssh->ctx == NULL || pend == NULL)
        return;

    heap = ssh->ctx->heap;

    /* Its send is over, so nothing a later request sends can name it. */
    FwdPendingPop(ssh, pend);

    target = pend->entry != NULL ? pend->entry : pend->found;

    /* An answer the send pumped in named the port this request asks for, so
     * the bind stands registered already and the entry built for it is one too
     * many. A cancel names a forward by its bind alone, so a bind gets one
     * registration. A port-0 request has no port to be found by, and folds
     * when the answer to it names one. */
    if (pend->entry != NULL && !pend->entry->portPending) {
        dup = FwdRemoteFind(ssh, pend->entry->bindAddr, pend->entry->bindPort);
        if (dup != NULL) {
            /* A request a callback sent named the entry built here, so it
             * answers for the one that stands at the bind now. */
            FwdReplyRebind(ssh, pend->entry, dup);
            FwdRemoteUnlink(ssh, heap, pend->entry);
            pend->entry = NULL;
            target = dup;
        }
    }

    if (pend->entry != NULL) {
        for (cur = ssh->fwdRemoteList; cur != NULL && cur->next != NULL;
                cur = cur->next) {
            /* walk to the tail */
        }
        if (cur == NULL)
            ssh->fwdRemoteList = pend->entry;
        else
            cur->next = pend->entry;
    }

    if (pend->reply != NULL && pend->reply->answered) {
        /* The peer answered mid-send, parking its verdict on the slot. The
         * forward it answers for is known now, so settle it. */
        FwdRemoteSettle(ssh, target, pend->reply->isCancel,
                pend->reply->success, pend->reply->port);
        WFREE(pend->reply, heap, DYNTYPE_FWD);
    }
    else if (pend->reply != NULL) {
        /* The slot is queued already; naming the forward makes it the newest
         * request outstanding on it. The bind gave the scans something to find
         * it by meanwhile, and is the caller's to free from here. */
        pend->reply->entry = target;
        pend->reply->bindAddr = NULL;
        pend->reply->uncommitted = 0;
    }
    else if (target != NULL) {
        /* No reply was asked for, so this request is the last word on the
         * forward. It went out after everything still queued, so those answers
         * no longer speak for it. */
        if (pend->isCancel) {
            FwdRemoteUnlink(ssh, heap, target);
        }
        else {
            FwdReplyVoid(ssh, target);
            target->confirmed = 1;
        }
    }

    WMEMSET(pend, 0, sizeof(*pend));

    WLOG(WS_LOG_DEBUG, "Leaving FwdPendingCommit()");
}


/* The request never went out. Give back the memory and the queue slot, leaving
 * the session as it was. */
void FwdPendingDiscard(WOLFSSH* ssh, WOLFSSH_FWD_PENDING* pend)
{
    void* heap;

    WLOG(WS_LOG_DEBUG, "Entering FwdPendingDiscard()");

    if (ssh == NULL || ssh->ctx == NULL || pend == NULL)
        return;

    heap = ssh->ctx->heap;

    /* Its send is over, so nothing a later request sends can name it. */
    FwdPendingPop(ssh, pend);

    if (pend->entry != NULL) {
        /* Nothing linked it, so there is no list to take it out of, but a
         * request a callback sent may have named it and has to let go. */
        FwdRemoteUnlink(ssh, heap, pend->entry);
    }
    if (pend->reply != NULL) {
        /* An answer that arrived mid-send dequeued the slot already, and
         * settles nothing now that the request isn't going out. */
        if (pend->reply->answered)
            WFREE(pend->reply, heap, DYNTYPE_FWD);
        else
            FwdReplyUnqueue(ssh, pend->reply);
    }

    WMEMSET(pend, 0, sizeof(*pend));

    WLOG(WS_LOG_DEBUG, "Leaving FwdPendingDiscard()");
}


/* Does the bind this open names reach that forward? A peer that rewrites the
 * bind it echoes back can still be held to the port it was asked for. */
static int FwdRemoteAddrMatch(WOLFSSH* ssh, const WOLFSSH_FWD_REMOTE* entry,
        const char* addr, word32 port)
{
    /* No port to match on until the peer's reply names the one it bound. */
    if (entry->portPending || entry->bindPort != port)
        return 0;

    return ssh->fwdRemoteMatch == WOLFSSH_FWD_MATCH_PORT ||
            FwdRemoteAddrIsWild(entry->bindAddr) ||
            WSTRCMP(entry->bindAddr, addr) == 0;
}


/* Does an inbound forwarded-tcpip name a forward this client registered? */
static int FwdRemoteMatch(WOLFSSH* ssh, const char* addr, word32 port)
{
    WOLFSSH_FWD_REMOTE* cur;
    WOLFSSH_FWD_PENDING* pend;

    if (ssh == NULL || addr == NULL)
        return 0;

    /* The application took responsibility for what it accepts. */
    if (ssh->fwdRemoteMatch == WOLFSSH_FWD_MATCH_OFF)
        return 1;

    for (cur = ssh->fwdRemoteList; cur != NULL; cur = cur->next) {
        WOLFSSH_FWD_REPLY* newest;

        if (!FwdRemoteAddrMatch(ssh, cur, addr, port))
            continue;

        /* The newest request governs: a cancel stops matching as it goes out,
         * so revoking never waits on the peer, and the peer refusing it puts
         * the forward back. A cancel still inside its own send counts, since
         * the session can only be pumped from a callback that send ran. */
        newest = FwdReplyNewest(ssh, cur);
        if ((newest != NULL && newest->isCancel) ||
                FwdPendingHasCancel(ssh, cur))
            continue;

        /* A forward stands on the peer having bound it, or on a request still
         * owed an answer. With neither, nothing speaks for it. */
        if (!cur->confirmed && newest == NULL)
            continue;

        return 1;
    }

    /* A setup inside its own send is already on the wire, so the listener it
     * asks for can start feeding channels before the call returns. It is the
     * newest request for its bind by construction, and needs no reply to speak
     * for it. */
    for (pend = ssh->fwdPendingHead; pend != NULL; pend = pend->next) {
        WOLFSSH_FWD_REPLY* newest;

        if (pend->entry == NULL ||
                !FwdRemoteAddrMatch(ssh, pend->entry, addr, port))
            continue;

        /* A cancel a callback sent from this setup's send went out behind it
         * and committed, so the newest request governs here too. */
        newest = FwdReplyNewest(ssh, pend->entry);
        if ((newest != NULL && newest->isCancel) ||
                FwdPendingHasCancel(ssh, pend->entry))
            continue;

        /* An answer that arrived mid-send left the queue for the commit to
         * apply, so no scan of it sees this request. The peer refused the
         * bind, so nothing speaks for the forward and the commit is about to
         * drop it. */
        if (pend->reply != NULL && pend->reply->answered &&
                !pend->reply->success)
            continue;

        return 1;
    }

    return 0;
}


/* Pair a REQUEST_SUCCESS or REQUEST_FAILURE with the request it answers.
 * Replies carry no request id, so the queue answers them in send order. */
static void FwdRemoteReply(WOLFSSH* ssh, int success, const byte* buf,
        word32 len)
{
    WOLFSSH_FWD_REPLY* reply;
    WOLFSSH_FWD_REMOTE* entry;
    word32 port = 0;
    byte isCancel;

    if (ssh == NULL || ssh->ctx == NULL)
        return;

    reply = ssh->fwdReplyHead;
    if (reply == NULL)
        return;

    ssh->fwdReplyHead = reply->next;
    if (ssh->fwdReplyHead == NULL)
        ssh->fwdReplyTail = NULL;
    ssh->fwdReplyCount--;

    if (reply->uncommitted) {
        /* The request this answers is still being sent -- a callback the send
         * ran pumped it in. Which forward it settles isn't known until that
         * send commits, so park the verdict for the commit to apply and leave
         * the slot to the sender that owns it. */
        reply->answered = 1;
        reply->success = (byte)(success != 0);
        if (success && buf != NULL && len >= UINT32_SZ)
            ato32(buf, &reply->port);
        return;
    }

    entry = reply->entry;
    isCancel = reply->isCancel;
    if (success && buf != NULL && len >= UINT32_SZ)
        ato32(buf, &port);
    WFREE(reply, ssh->ctx->heap, DYNTYPE_FWD);

    FwdRemoteSettle(ssh, entry, isCancel, success, port);
}


void FwdRemoteFreeList(WOLFSSH* ssh, void* heap)
{
    WOLFSSH_FWD_REMOTE* cur;
    WOLFSSH_FWD_REMOTE* next;
    WOLFSSH_FWD_REPLY* reply;
    WOLFSSH_FWD_REPLY* replyNext;

    if (ssh == NULL)
        return;

    for (cur = ssh->fwdRemoteList; cur != NULL; cur = next) {
        next = cur->next;
        WFREE(cur->bindAddr, heap, DYNTYPE_STRING);
        WFREE(cur, heap, DYNTYPE_FWD);
    }
    ssh->fwdRemoteList = NULL;

    for (reply = ssh->fwdReplyHead; reply != NULL; reply = replyNext) {
        replyNext = reply->next;
        WFREE(reply, heap, DYNTYPE_FWD);
    }
    ssh->fwdReplyHead = NULL;
    ssh->fwdReplyTail = NULL;
    ssh->fwdReplyCount = 0;
}
#endif /* WOLFSSH_FWD */


int ChannelAppend(WOLFSSH* ssh, WOLFSSH_CHANNEL* channel)
{
    int ret = WS_SUCCESS;

    WLOG(WS_LOG_DEBUG, "Entering ChannelAppend()");

    if (ssh == NULL || channel == NULL) {
        ret = WS_BAD_ARGUMENT;
        WLOG(WS_LOG_DEBUG, "Leaving ChannelAppend(), ret = %d", ret);
        return ret;
    }

    /* wolfSSH_shutdown() dropped a rekey that a highwater mark asked for,
     * and the session goes on with a new channel: re-arm the marks, so the
     * next packet that passes one asks for the key exchange again. Only a
     * completed exchange clears them otherwise. RFC 4253 section 9. */
    if (ssh->rekeyRearm) {
        ssh->rekeyRearm = 0;
        ssh->highwaterFlag = 0;
        ssh->msgHighwaterFlag = 0;
    }

    if (ssh->channelList == NULL) {
        ssh->channelList = channel;
        ssh->channelListSz = 1;
    }
    else {
        /* Open channels go ahead of the closed channels kept for their
         * unread data, so the head of the list, which the stream calls use,
         * is an open channel when there is one. */
        WOLFSSH_CHANNEL** link = &ssh->channelList;

        while (*link != NULL && !(*link)->closeRxd)
            link = &(*link)->next;
        channel->next = *link;
        *link = channel;
        ssh->channelListSz++;
    }

    WLOG(WS_LOG_DEBUG, "Leaving ChannelAppend(), ret = %d", ret);
    return ret;
}


int ChannelRemove(WOLFSSH* ssh, word32 channel, byte peer)
{
    int ret = WS_SUCCESS;
    WOLFSSH_CHANNEL* list = NULL;

    WLOG(WS_LOG_DEBUG, "Entering ChannelRemove()");

    if (ssh == NULL)
        ret = WS_BAD_ARGUMENT;

    if (ret == WS_SUCCESS) {
        list = ssh->channelList;
        if (list == NULL)
            ret = WS_INVALID_CHANID;
    }

    if (ret == WS_SUCCESS) {
        WOLFSSH_CHANNEL* prev = NULL;
        word32 listSz = ssh->channelListSz;

        while (list && listSz) {
            if (channel == ((peer == WS_CHANNEL_ID_PEER) ?
                            list->peerChannel : list->channel)) {
                if (prev == NULL)
                    ssh->channelList = list->next;
                else
                    prev->next = list->next;
                ChannelDelete(list, ssh->ctx->heap);
                ssh->channelListSz--;

                break;
            }
            prev = list;
            list = list->next;
            listSz--;
        }

        if (listSz == 0)
            ret = WS_INVALID_CHANID;
    }

    WLOG(WS_LOG_DEBUG, "Leaving ChannelRemove(), ret = %d", ret);
    return ret;
}


int ChannelPutData(WOLFSSH_CHANNEL* channel, byte* data, word32 dataSz)
{
    WOLFSSH_BUFFER* inBuf;

    WLOG(WS_LOG_DEBUG, "Entering ChannelPutData()");

    if (channel == NULL || data == NULL)
        return WS_BAD_ARGUMENT;

    inBuf = &channel->inputBuffer;

    /* sanity check the current state to see if is too much data */
    if (dataSz > channel->windowSz) {
        WLOG(WS_LOG_ERROR, "Internal state error, too much data");
        return WS_FATAL_ERROR;
    }

    if (inBuf->length < inBuf->bufferSz &&
        inBuf->length + dataSz <= inBuf->bufferSz) {

        WMEMCPY(inBuf->buffer + inBuf->length, data, dataSz);
        inBuf->length += dataSz;

        WLOG(WS_LOG_INFO, "  dataSz = %u", dataSz);
        WLOG(WS_LOG_INFO, "  windowSz = %u", channel->windowSz);
        channel->windowSz -= dataSz;
        WLOG(WS_LOG_INFO, "  update windowSz = %u", channel->windowSz);
    }
    else {
        return WS_RECV_OVERFLOW_E;
    }

    return WS_SUCCESS;
}


int BufferInit(WOLFSSH_BUFFER* buffer, word32 size, void* heap)
{
    if (buffer == NULL)
        return WS_BAD_ARGUMENT;

    if (size <= STATIC_BUFFER_LEN)
        size = STATIC_BUFFER_LEN;

    WMEMSET(buffer, 0, sizeof(WOLFSSH_BUFFER));
    buffer->heap = heap;
    buffer->bufferSz = size;
    if (size > STATIC_BUFFER_LEN) {
        buffer->buffer = (byte*)WMALLOC(size, heap, DYNTYPE_BUFFER);
        if (buffer->buffer == NULL)
            return WS_MEMORY_E;
        buffer->dynamicFlag = 1;
    }
    else
        buffer->buffer = buffer->staticBuffer;

    return WS_SUCCESS;
}

int GrowBuffer(WOLFSSH_BUFFER* buf, word32 sz)
{
#if 0
    WLOG(WS_LOG_DEBUG, "GB: buf = %p", buf);
    WLOG(WS_LOG_DEBUG, "GB: sz = %d", sz);
    WLOG(WS_LOG_DEBUG, "GB: usedSz = %d", buf->length - buf->idx);
#endif
    /* New buffer will end up being sz+ssh->length-ssh->idx long
     * empty space at the head of the buffer will be compressed */
    if (buf != NULL) {
        word32 newSz = sz + buf->length - buf->idx;

        if (newSz > buf->bufferSz) {
            byte* newBuffer = (byte*)WMALLOC(newSz, buf->heap, DYNTYPE_BUFFER);

            if (newBuffer == NULL) {
                WLOG(WS_LOG_ERROR, "Not enough memory left to grow buffer");
                return WS_MEMORY_E;
            }

            if (buf->length > 0) {
                WMEMCPY(newBuffer, buf->buffer + buf->idx, buf->length - buf->idx);
            }

            if (!buf->dynamicFlag) {
                /* Promoting off the static buffer; scrub its plaintext. */
                WS_FORCEZERO(buf->staticBuffer, STATIC_BUFFER_LEN);
                buf->dynamicFlag = 1;
            }
            else {
                /* Scrub decrypted traffic before releasing the old buffer.
                 * Covers bufferSz, not length, so no byte it held survives. */
                WS_FORCEZERO(buf->buffer, buf->bufferSz);
                WFREE(buf->buffer, buf->heap, DYNTYPE_BUFFER);
            }

            buf->buffer = newBuffer;
            buf->bufferSz = newSz;
            buf->length -= buf->idx;
            buf->idx = 0;
        }
        else {
            /* At idx 0 there is nothing to compact. */
            if (buf->length > 0 && buf->idx > 0) {
                word32 usedSz = buf->length - buf->idx;

                WMEMMOVE(buf->buffer, buf->buffer + buf->idx, usedSz);
                /* Scrub the stale copy the move leaves above the new length. */
                WS_FORCEZERO(buf->buffer + usedSz, buf->idx);
                buf->length = usedSz;
                buf->idx = 0;
            }
        }
    }

    return WS_SUCCESS;
}


void ShrinkBuffer(WOLFSSH_BUFFER* buf, int forcedFree)
{
    WLOG(WS_LOG_DEBUG, "Entering ShrinkBuffer()");

    if (buf != NULL) {
        word32 usedSz = buf->length - buf->idx;

        WLOG(WS_LOG_DEBUG, "  buf->bufferSz = %u", buf->bufferSz);
        WLOG(WS_LOG_DEBUG, "  buf->idx = %u", buf->idx);
        WLOG(WS_LOG_DEBUG, "  buf->length = %u", buf->length);
        WLOG(WS_LOG_DEBUG, "SB: usedSz = %u, forcedFree = %u",
             usedSz, forcedFree);

        if (!forcedFree && usedSz > STATIC_BUFFER_LEN)
            return;

        if (!forcedFree && usedSz) {
            WLOG(WS_LOG_DEBUG, "SB: shifting down");
            WMEMCPY(buf->staticBuffer, buf->buffer + buf->idx, usedSz);
        }

        if (buf->dynamicFlag) {
            WLOG(WS_LOG_DEBUG, "SB: releasing dynamic buffer");
            /* Scrub decrypted traffic before releasing the dynamic buffer.
             * Covers bufferSz, not length, so no byte it held survives. */
            WS_FORCEZERO(buf->buffer, buf->bufferSz);
            WFREE(buf->buffer, buf->heap, DYNTYPE_BUFFER);
        }
        if (forcedFree) {
            /* Scrub plaintext a prior shift-down left in the static buffer. */
            WS_FORCEZERO(buf->staticBuffer, STATIC_BUFFER_LEN);
        }
        buf->dynamicFlag = 0;
        buf->buffer = buf->staticBuffer;
        buf->bufferSz = STATIC_BUFFER_LEN;
        buf->length = forcedFree ? 0 : usedSz;
        buf->idx = 0;
    }

    WLOG(WS_LOG_DEBUG, "Leaving ShrinkBuffer()");
}


static int ReceiveData(WOLFSSH* ssh, byte* buf, word32 sz)
{
    int recvd;

    if (ssh->ctx->ioRecvCb == NULL) {
        WLOG(WS_LOG_DEBUG, "Your IO Recv callback is null, please set");
        return -1;
    }

retry:
    recvd = ssh->ctx->ioRecvCb(ssh, buf, sz, ssh->ioReadCtx);
    WLOG(WS_LOG_DEBUG, "Receive: recvd = %d", recvd);
    if (recvd < 0)
        switch (recvd) {
            case WS_CBIO_ERR_GENERAL:        /* general/unknown error */
                return -1;

            case WS_CBIO_ERR_WANT_READ:      /* want read, would block */
                return WS_WANT_READ;

            case WS_CBIO_ERR_CONN_RST:       /* connection reset */
                ssh->connReset = 1;
                return -1;

            case WS_CBIO_ERR_ISR:            /* interrupt */
                goto retry;

            case WS_CBIO_ERR_CONN_CLOSE:     /* peer closed connection */
                ssh->isClosed = 1;
                return -1;

            case WS_CBIO_ERR_TIMEOUT:
                return -1;

            default:
                return recvd;
        }

    return recvd;
}


/* Reads one CRLF- or LF-terminated line into ssh->inputBuffer. On success,
 * *pEol points to the start of the terminator ('\r' for CRLF, '\n' for LF
 * only) so the caller can compute line length and terminator size.
 *
 * Per RFC 4253 Section 4.2, the SSH version line is at most 255 octets
 * including the terminator. The same cap is applied to pre-version banner
 * lines: a line longer than that returns WS_VERSION_E. */
static int GetInputLine(WOLFSSH* ssh, byte** pEol)
{
    int inSz;
    int in;
    char* lf;
    byte* buffer;

    /* Compact so any unconsumed data (e.g., the remainder of a prior
     * banner-line read) starts at buffer[0]. GrowBuffer(0) shifts the
     * data when length > 0, and is preferred over ShrinkBuffer here
     * because ShrinkBuffer skips the shift when data exceeds
     * STATIC_BUFFER_LEN. */
    if (GrowBuffer(&ssh->inputBuffer, 0) < 0)
        return WS_MEMORY_E;

    do {
        buffer = ssh->inputBuffer.buffer;
        lf = WSTRNSTR((const char*)buffer, "\n", ssh->inputBuffer.length);
        if (lf != NULL) {
            /* eol points to the start of the terminator: back up onto a
             * preceding CR if present, otherwise leave it on the LF. Be
             * lenient on the CR per RFC 4253 Section 4.2. */
            if ((byte*)lf > buffer && lf[-1] == '\r')
                lf--;
            if (pEol)
                *pEol = (byte*)lf;
            return WS_SUCCESS;
        }

        /* 255-byte per-line cap: includes the terminator. If the buffer is
         * already at the cap with no LF, the line is too long. */
        if (ssh->inputBuffer.length >= WOLFSSH_PROTOID_LIMIT)
            return WS_VERSION_E;

        inSz = WOLFSSH_PROTOID_LIMIT - (int)ssh->inputBuffer.length;
        if (GrowBuffer(&ssh->inputBuffer, inSz) != WS_SUCCESS)
            return WS_MEMORY_E;

        in = ReceiveData(ssh,
                ssh->inputBuffer.buffer + ssh->inputBuffer.length,
                (word32)inSz);

        if (in == WS_WANT_READ)
            return WS_WANT_READ;
        /* Any other non-positive return is treated as a connection failure:
         * ReceiveData maps WS_CBIO_ERR_CONN_CLOSE to -1, and a clean EOF
         * (in == 0) mid-version-exchange means the peer hung up before
         * sending a complete identification line. */
        if (in <= 0)
            return WS_SOCKET_ERROR_E;
        if (in > inSz)
            return WS_RECV_OVERFLOW_E;

        ssh->inputBuffer.length += (word32)in;
    } while (1);
}


/* Push everything framed at the peer, stopping short of the post-send
 * highwater check. A sender with state to commit runs that check itself, after
 * committing: the callback it fires can reenter the library and send a request
 * of its own, which goes out behind this one and has to commit behind it too.
 *
 * returns WS_SUCCESS on success */
static int SendPacketFlush(WOLFSSH* ssh)
{
    WLOG(WS_LOG_DEBUG, "Entering SendPacketFlush()");

    if (ssh->ctx->ioSendCb == NULL) {
        WLOG(WS_LOG_DEBUG, "Your IO Send callback is null, please set");
        ssh->error = WS_SOCKET_ERROR_E;
        return WS_SOCKET_ERROR_E;
    }

    while (ssh->outputBuffer.length > ssh->outputBuffer.idx) {
        int sent;

        /* sanity check on amount requested to be sent */
        if (ssh->outputBuffer.length > ssh->outputBuffer.bufferSz ||
                ssh->outputBuffer.length < ssh->outputBuffer.idx) {
            WLOG(WS_LOG_ERROR, "Bad buffer state");
            ssh->error = WS_BUFFER_E;
            return WS_BUFFER_E;
        }

        sent = ssh->ctx->ioSendCb(ssh,
                               ssh->outputBuffer.buffer + ssh->outputBuffer.idx,
                               ssh->outputBuffer.length - ssh->outputBuffer.idx,
                               ssh->ioWriteCtx);

        if (sent < 0) {
            switch (sent) {
                case WS_CBIO_ERR_WANT_WRITE:     /* want write, would block */
                    ssh->error = WS_WANT_WRITE;
                    return WS_WANT_WRITE;

                case WS_CBIO_ERR_ISR:
                    /* A signal interrupted the send. Nothing went out and the
                     * session is unharmed, so retry, as ReceiveData() does for
                     * the same condition. Reporting it instead loses framed
                     * output the peer never refused, since callers discard
                     * their packet on an error. */
                    continue;

                case WS_CBIO_ERR_CONN_RST:       /* connection reset */
                    ssh->connReset = 1;
                    break;

                case WS_CBIO_ERR_CONN_CLOSE:     /* peer closed connection */
                    ssh->isClosed = 1;
                    break;

                case WS_CBIO_ERR_GENERAL:
                    ShrinkBuffer(&ssh->outputBuffer, 1);
            }
            ssh->error = WS_SOCKET_ERROR_E;
            return WS_SOCKET_ERROR_E;
        }

        if ((word32)sent > ssh->outputBuffer.length) {
            WLOG(WS_LOG_DEBUG, "wolfSSH_SendPacket() out of bounds read");
            ssh->error = WS_SEND_OOB_READ_E;
            return WS_SEND_OOB_READ_E;
        }

        ssh->outputBuffer.idx += sent;
    }

    /* The buffer is empty, so our disconnect, if one was in it, has gone
     * out and no flush is owed. Leaving this set hands the next teardown
     * call a licence to push whatever gets queued next. */
    ssh->disconnectTxd = 0;

    /* Everything framed is on the wire. What runs below can fail, and the
     * return code alone cannot tell a caller its packet was delivered, so
     * record the flush first. */
    ssh->txFlushCount++;

    /* All output is sent, so any WS_WANT_WRITE left is stale. */
    if (ssh->error == WS_WANT_WRITE)
        ssh->error = WS_SUCCESS;

    WLOG(WS_LOG_DEBUG, "SB: Shrinking output buffer");
    ShrinkBuffer(&ssh->outputBuffer, 0);
    return WS_SUCCESS;
}


/* returns WS_SUCCESS on success. Flush failures record their code in
 * ssh->error, so a later write there on the same pass must wait for this to
 * succeed. HighwaterCheck() writes nothing there, but its callback may. */
int wolfSSH_SendPacket(WOLFSSH* ssh)
{
    int ret;

    ret = SendPacketFlush(ssh);

    /* Only a complete flush reaches the check, as the peer has the whole
     * packet by then. */
    if (ret == WS_SUCCESS)
        ret = HighwaterCheck(ssh, WOLFSSH_HWSIDE_TRANSMIT);

    return ret;
}




static int GetInputData(WOLFSSH* ssh, word32 size)
{
    int in;

    /* Take into account the data already in the buffer. Update size
     * for what is missing in the request. */
    word32 haveDataSz;

    /* reset want read state before attempting to read */
    if (ssh->error == WS_WANT_READ) {
        ssh->error = 0;
    }

    haveDataSz = ssh->inputBuffer.length - ssh->inputBuffer.idx;
    if (haveDataSz >= size) {
        WLOG(WS_LOG_INFO, "GID: have enough already, return early");
        return WS_SUCCESS;
    }
    else {
        WLOG(WS_LOG_INFO, "GID: readjust size");
        size -= haveDataSz;
    }

    if (GrowBuffer(&ssh->inputBuffer, size) < 0) {
        ssh->error = WS_MEMORY_E;
        return WS_FATAL_ERROR;
    }

    /* read data from network */
    do {
        in = ReceiveData(ssh,
                     ssh->inputBuffer.buffer + ssh->inputBuffer.length,
                     size);
        if (in == -1) {
            ssh->error = WS_SOCKET_ERROR_E;
            return WS_FATAL_ERROR;
        }

        if (in == WS_WANT_READ) {
            ssh->error = WS_WANT_READ;
            return WS_FATAL_ERROR;
        }

        /* A recv-style 0 is the peer closing the connection. */
        if (in == 0) {
            ssh->isClosed = 1;
            ssh->error = WS_SOCKET_ERROR_E;
            return WS_FATAL_ERROR;
        }

        if (in > 0) {
            ssh->inputBuffer.length += in;
            size -= in;
        }
        else {
            /* all other unexpected negative values is a failure case */
            ssh->error = WS_SOCKET_ERROR_E;
            return WS_FATAL_ERROR;
        }

    } while (size);

    return WS_SUCCESS;
}


int GetBoolean(byte* v, const byte* buf, word32 len, word32* idx)
{
    int result = WS_BUFFER_E;

    if (*idx < len) {
        *v = (buf[*idx] != 0);
        *idx += BOOLEAN_SZ;
        result = WS_SUCCESS;
    }

    return result;
}


int GetUint32(word32* v, const byte* buf, word32 len, word32* idx)
{
    int result = WS_BUFFER_E;

    /* The *idx < len test keeps len - *idx from wrapping and leaves
     * *idx <= len on success; GetSize()'s bound depends on both. */
    if (*idx < len && UINT32_SZ <= len - *idx) {
        ato32(buf + *idx, v);
        *idx += UINT32_SZ;
        result = WS_SUCCESS;
    }

    return result;
}


#ifdef WOLFSSH_OSSH_CERTS
int GetUint64(word64* v, const byte* buf, word32 len, word32* idx)
{
    int result;
    word32 hi = 0, lo = 0;

    result = GetUint32(&hi, buf, len, idx);
    if (result == WS_SUCCESS)
        result = GetUint32(&lo, buf, len, idx);
    if (result == WS_SUCCESS)
        *v = ((word64)hi << 32) | (word64)lo;

    return result;
}
#endif /* WOLFSSH_OSSH_CERTS */


int GetSize(word32* v, const byte* buf, word32 len, word32* idx)
{
    int result;

    result = GetUint32(v, buf, len, idx);
    if (result == WS_SUCCESS) {
        if (*v > len - *idx) {
            result = WS_BUFFER_E;
        }
    }

    return result;
}


int GetSkip(const byte* buf, word32 len, word32* idx)
{
    int result;
    word32 sz;

    result = GetSize(&sz, buf, len, idx);
    if (result == WS_SUCCESS)
        *idx += sz;

    return result;
}


/* Gets the size of the mpint, and puts the pointer to the start of
 * buf's number into *mpint. This function does not copy. Note that a
 * zero-length mpint sets *mpint to NULL. */
int GetMpint(word32* mpintSz, const byte** mpint,
        const byte* buf, word32 len, word32* idx)
{
    int result;

    result = GetStringRef(mpintSz, mpint, buf, len, idx);

    if (result == WS_SUCCESS) {
        /* All mpints used in SSH are positive. Reject values with
         * the sign bit set as non-canonical. (RFC 4251 Section 5) */
        if (*mpintSz > 0 && (**mpint & 0x80) != 0)
            result = WS_PARSE_E;
    }

    return result;
}


/* Gets the size of a string, copies it as much of it as will fit in
 * the provided buffer, and terminates it with a NULL. */
int GetString(char* s, word32* sSz, const byte* buf, word32 len, word32 *idx)
{
    int result = WS_SUCCESS;
    word32 strSz;
    const byte* str;

    if (s == NULL || sSz == NULL)
        result = WS_BAD_ARGUMENT;

    /* Need room for the null char, and *sSz - 1 must not wrap. */
    if (result == WS_SUCCESS && *sSz == 0)
        result = WS_BUFFER_E;

    if (result == WS_SUCCESS)
        result = GetStringRef(&strSz, &str, buf, len, idx);

    if (result == WS_SUCCESS) {
        *sSz = (strSz >= *sSz) ? *sSz - 1 : strSz; /* -1 for null char */
        if (strSz && str)
            WMEMCPY(s, str, *sSz);
        s[*sSz] = 0;
    }

    return result;
}


/* Gets the size of a string, allocates memory to hold it plus a NULL, then
 * copies it into the allocated buffer, and terminates it with a NULL. */
int GetStringAlloc(void* heap, char** s, word32* sSz,
        const byte* buf, word32 len, word32 *idx)
{
    int result = WS_SUCCESS;
    const byte *str;
    char* newStr;
    word32 strSz;

    if (s == NULL)
        result = WS_BAD_ARGUMENT;

    if (result == WS_SUCCESS)
        result = GetStringRef(&strSz, &str, buf, len, idx);

    if (result == WS_SUCCESS) {
        newStr = (char*)WMALLOC(strSz + 1, heap, DYNTYPE_STRING);
        if (newStr == NULL)
            result = WS_MEMORY_E;
    }

    if (result == WS_SUCCESS) {
        if (strSz > 0 && str)
            WMEMCPY(newStr, str, strSz);
        newStr[strSz] = 0;

        if (*s != NULL)
            WFREE(*s, heap, DYNTYPE_STRING);
        *s = newStr;
        if (sSz != NULL)
            *sSz = strSz;
    }

    return result;
}


/* Gets the size of the string, and puts the pointer to the start of
 * buf's string into *str. This function does not copy. */
int GetStringRef(word32* strSz, const byte** str,
        const byte* buf, word32 len, word32* idx)
{
    int result = WS_SUCCESS;

    if (str == NULL || strSz == NULL)
        result = WS_BAD_ARGUMENT;

    if (result == WS_SUCCESS)
        result = GetUint32(strSz, buf, len, idx);

    if (result == WS_SUCCESS) {
        if (*idx <= len && *strSz <= len - *idx) {
            if (*strSz) {
                *str = buf + *idx;
                *idx += *strSz;
            }
            else
                *str = NULL;
        }
        else
            result = WS_BUFFER_E;
    }

    return result;
}


/* Name-list to IDs. *idListSz is capacity in, count out, and bounds every
 * store. One ID per name at most, and names are capped at
 * WOLFSSH_MAX_NAMELIST_CNT, so an idList that size never trips the bound.
 * An empty element ends the list, silently dropping every name past it, as
 * OpenSSH's match_list() does with a peer proposal. That is safe for the
 * library's own lists on two counts: the canned defaults are built one
 * "name," at a time, so they carry nothing but the trailing comma that
 * AlgoListSz() strips, and a caller's list reaches those fields only
 * through the ssh.c setters, which run CheckAlgoList() and reject every
 * other empty element. A list built at runtime through neither route would
 * lose algorithms; truncation is not an error, only a debug log. */
static int GetNameListRaw(byte* idList, word32* idListSz,
        const byte* nameList, word32 nameListSz)
{
    word32 begin = 0, i, idListIdx = 0, tokenCount = 0;

    /* GetStringRef() hands back a NULL pointer for an empty string, and that
     * is the name-list of zero names, not a bad argument. */
    if (idList == NULL || idListSz == NULL
            || (nameListSz > 0 && nameList == NULL)) {
        return WS_BAD_ARGUMENT;
    }

    /* Reject oversized name-lists to bound the per-token NameToId scan cost.
     * Applies to every list parsed here; the built-in canned lists are far
     * under these caps. */
    if (nameListSz > WOLFSSH_MAX_NAMELIST_SZ) {
        WLOG(WS_LOG_ERROR, "Name list too large");
        return WS_BUFFER_E;
    }

    /*
     * The strings we want are now in the bounds of the message, and the
     * length of the list. Find the commas, or end of list, and then decode
     * the values. A name has a non-zero length, RFC 4251 section 5, so an
     * empty element -- what a leading, doubled, or trailing comma leaves
     * behind -- ends the list, per the contract above.
     */

    for (i = 0; i <= nameListSz; i++) {
        if (i == nameListSz || nameList[i] == ',') {
            word32 nameSz = i - begin;
            const byte* name;
            byte id;

            if (nameSz == 0) {
                WLOG(WS_LOG_DEBUG, "GNL: zero-length name ends the list");
                break;
            }
            name = nameList + begin;

            if (++tokenCount > WOLFSSH_MAX_NAMELIST_CNT) {
                WLOG(WS_LOG_ERROR, "Too many names in list");
                return WS_BUFFER_E;
            }

            id = NameToId((char*)name, nameSz);
            {
                const char* displayName = IdToName(id);
                if (displayName) {
                    WLOG(WS_LOG_DEBUG, "GNL: name ID %.*s matches %s", nameSz,
                            name, displayName);
                }
            }
            if (id != ID_UNKNOWN || idListIdx == 0) {
                /* Intentionally save the first one if unknown. This helps
                 * skipping the KexDhInit if the client sends the wrong one
                 * as a guess. */
                if (idListIdx >= *idListSz) {
                    WLOG(WS_LOG_ERROR, "No more space left for names");
                    return WS_BUFFER_E;
                }
                idList[idListIdx++] = id;
            }

            begin = i + 1;
        }
    }

    *idListSz = idListIdx;

    return WS_SUCCESS;
}


static int GetNameList(byte* idList, word32* idListSz,
                       const byte* buf, word32 len, word32* idx)
{
    const byte* nameList;
    word32 nameListSz;
    int ret = WS_SUCCESS;

    WLOG(WS_LOG_DEBUG, "Entering GetNameList()");

    if (idList == NULL || idListSz == NULL ||
        buf == NULL || len == 0 || idx == NULL) {

        ret = WS_BAD_ARGUMENT;
    }

    /*
     * This iterates across a name list and finds names that end in either the
     * comma delimiter or with the end of the list.
     */

    if (ret == WS_SUCCESS) {
        /* GetStringRef bounds the length prefix and the list. */
        ret = GetStringRef(&nameListSz, &nameList, buf, len, idx);
    }

    if (ret == WS_SUCCESS) {
        ret = GetNameListRaw(idList, idListSz, nameList, nameListSz);
    }

    WLOG(WS_LOG_DEBUG, "Leaving GetNameList(), ret = %d", ret);
    return ret;
}

/* ML-DSA listed first (post-quantum priority), then ECDSA, ED25519, RSA. */
static const byte  cannedKeyAlgoClient[] = {
#ifdef WOLFSSH_CERTS
    #ifndef WOLFSSH_NO_MLDSA87
        ID_X509V3_MLDSA87,
    #endif
    #ifndef WOLFSSH_NO_MLDSA65
        ID_X509V3_MLDSA65,
    #endif
    #ifndef WOLFSSH_NO_MLDSA44
        ID_X509V3_MLDSA44,
    #endif
    #ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP521
        ID_X509V3_ECDSA_SHA2_NISTP521,
    #endif
    #ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP384
        ID_X509V3_ECDSA_SHA2_NISTP384,
    #endif
    #ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP256
        ID_X509V3_ECDSA_SHA2_NISTP256,
    #endif
    #ifdef WOLFSSH_NO_SHA1_SOFT_DISABLE
        #ifndef WOLFSSH_NO_SSH_RSA_SHA1
            ID_X509V3_SSH_RSA,
        #endif /* WOLFSSH_NO_SSH_RSA_SHA1 */
    #endif /* WOLFSSH_NO_SHA1_SOFT_DISABLE */
#endif /* WOLFSSH_CERTS */
#ifndef WOLFSSH_NO_MLDSA87_ED448
    ID_MLDSA87_ED448,
#endif
#ifndef WOLFSSH_NO_MLDSA87_ES384
    ID_MLDSA87_ES384,
#endif
#ifndef WOLFSSH_NO_MLDSA65_ED25519
    ID_MLDSA65_ED25519,
#endif
#ifndef WOLFSSH_NO_MLDSA65_ES256
    ID_MLDSA65_ES256,
#endif
#ifndef WOLFSSH_NO_MLDSA44_ED25519
    ID_MLDSA44_ED25519,
    ID_MLDSA44_ED25519_OPENSSH,
#endif
#ifndef WOLFSSH_NO_MLDSA44_ES256
    ID_MLDSA44_ES256,
#endif
#ifndef WOLFSSH_NO_MLDSA87
    ID_MLDSA87,
#endif
#ifndef WOLFSSH_NO_MLDSA65
    ID_MLDSA65,
#endif
#ifndef WOLFSSH_NO_MLDSA44
    ID_MLDSA44,
#endif
#ifdef WOLFSSH_OSSH_CERTS
    #ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP521
        ID_OSSH_CERT_ECDSA_SHA2_NISTP521,
    #endif
    #ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP384
        ID_OSSH_CERT_ECDSA_SHA2_NISTP384,
    #endif
    #ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP256
        ID_OSSH_CERT_ECDSA_SHA2_NISTP256,
    #endif
    #ifndef WOLFSSH_NO_ED25519
        ID_OSSH_CERT_ED25519,
    #endif
    #ifndef WOLFSSH_NO_OSSH_CERT_RSA
        ID_OSSH_CERT_RSA,
    #endif
#endif /* WOLFSSH_OSSH_CERTS */
#ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP521
    ID_ECDSA_SHA2_NISTP521,
#endif
#ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP384
    ID_ECDSA_SHA2_NISTP384,
#endif
#ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP256
    ID_ECDSA_SHA2_NISTP256,
#endif
#ifndef WOLFSSH_NO_ED25519
    ID_ED25519,
#endif
#ifndef WOLFSSH_NO_RSA_SHA2_512
    ID_RSA_SHA2_512,
#endif
#ifndef WOLFSSH_NO_RSA_SHA2_256
    ID_RSA_SHA2_256,
#endif
#ifdef WOLFSSH_NO_SHA1_SOFT_DISABLE
    #ifndef WOLFSSH_NO_SSH_RSA_SHA1
        ID_SSH_RSA,
    #endif /* WOLFSSH_NO_SSH_RSA_SHA1 */
#endif /* WOLFSSH_NO_SHA1_SOFT_DISABLE */
};

static const word32 cannedKeyAlgoClientSz = (word32)sizeof(cannedKeyAlgoClient);


static byte MatchIdLists(int side, const byte* left, word32 leftSz,
                         const byte* right, word32 rightSz)
{
    word32 i, j;

    /* When matching on the client, swap left and right. Left should be
     * the client's list and right should be the server's list. */
    if (side == WOLFSSH_ENDPOINT_CLIENT) {
        const byte* swap = left;
        word32 swapSz = leftSz;

        left = right;
        right = swap;
        leftSz = rightSz;
        rightSz = swapSz;
    }

    if (left != NULL && leftSz > 0 && right != NULL && rightSz > 0) {
        for (i = 0; i < leftSz; i++) {
            for (j = 0; j < rightSz; j++) {
                if (left[i] == right[j]) {
#if 0
                    WLOG(WS_LOG_DEBUG, "MID: matched %s", IdToName(left[i]));
#endif
                    return left[i];
                }
            }
        }
    }

    return ID_UNKNOWN;
}


static INLINE byte BlockSzForId(byte id)
{
    switch (id) {
        case ID_NONE:
            /* RFC 4253 still pads to 8 under the null cipher, and a 0 here
             * divides by zero in BundlePacket() once NEWKEYS installs it. */
            return MIN_BLOCK_SZ;
#ifndef WOLFSSH_NO_AES_CBC
        case ID_AES128_CBC:
        case ID_AES192_CBC:
        case ID_AES256_CBC:
            return AES_BLOCK_SIZE;
#endif
#ifndef WOLFSSH_NO_AES_CTR
        case ID_AES128_CTR:
        case ID_AES192_CTR:
        case ID_AES256_CTR:
            return AES_BLOCK_SIZE;
#endif
#ifndef WOLFSSH_NO_AES_GCM
        case ID_AES128_GCM:
        case ID_AES192_GCM:
        case ID_AES256_GCM:
            return AES_BLOCK_SIZE;
#endif
#ifndef WOLFSSH_NO_CHACHA20_POLY1305
        case ID_CHACHA20_POLY1305:
        case ID_CHACHA20_POLY1305_OPENSSH:
            return MIN_BLOCK_SZ;
#endif
        default:
            return 0;
    }
}


static INLINE byte MacSzForId(byte id)
{
    switch (id) {
#ifndef WOLFSSH_NO_HMAC_SHA1
        case ID_HMAC_SHA1:
            return WC_SHA_DIGEST_SIZE;
#endif
#ifndef WOLFSSH_NO_HMAC_SHA1_96
        case ID_HMAC_SHA1_96:
            return SHA1_96_SZ;
#endif
#ifndef WOLFSSH_NO_HMAC_SHA2_256
        case ID_HMAC_SHA2_256:
            return WC_SHA256_DIGEST_SIZE;
#endif
#ifndef WOLFSSH_NO_HMAC_SHA2_512
        case ID_HMAC_SHA2_512:
            return WC_SHA512_DIGEST_SIZE;
#endif
#ifndef WOLFSSH_NO_AES_GCM
        case ID_AES128_GCM:
        case ID_AES192_GCM:
        case ID_AES256_GCM:
            return AES_BLOCK_SIZE;
#endif
#ifndef WOLFSSH_NO_CHACHA20_POLY1305
        case ID_CHACHA20_POLY1305:
        case ID_CHACHA20_POLY1305_OPENSSH:
            return POLY1305_DIGEST_SIZE;
#endif
        default:
            return 0;
    }
}


static INLINE byte KeySzForId(byte id)
{
    switch (id) {
#ifndef WOLFSSH_NO_HMAC_SHA1
        case ID_HMAC_SHA1:
            return WC_SHA_DIGEST_SIZE;
#endif
#ifndef WOLFSSH_NO_HMAC_SHA1_96
        case ID_HMAC_SHA1_96:
            return WC_SHA_DIGEST_SIZE;
#endif
#ifndef WOLFSSH_NO_HMAC_SHA2_256
        case ID_HMAC_SHA2_256:
            return WC_SHA256_DIGEST_SIZE;
#endif
#ifndef WOLFSSH_NO_HMAC_SHA2_512
        case ID_HMAC_SHA2_512:
            return WC_SHA512_DIGEST_SIZE;
#endif
#ifndef WOLFSSH_NO_AES_CBC
        case ID_AES128_CBC:
            return AES_128_KEY_SIZE;
        case ID_AES192_CBC:
            return AES_192_KEY_SIZE;
        case ID_AES256_CBC:
            return AES_256_KEY_SIZE;
#endif
#ifndef WOLFSSH_NO_AES_CTR
        case ID_AES128_CTR:
            return AES_128_KEY_SIZE;
        case ID_AES192_CTR:
            return AES_192_KEY_SIZE;
        case ID_AES256_CTR:
            return AES_256_KEY_SIZE;
#endif
#ifndef WOLFSSH_NO_AES_GCM
        case ID_AES128_GCM:
            return AES_128_KEY_SIZE;
        case ID_AES192_GCM:
            return AES_192_KEY_SIZE;
        case ID_AES256_GCM:
            return AES_256_KEY_SIZE;
#endif
#ifndef WOLFSSH_NO_CHACHA20_POLY1305
        case ID_CHACHA20_POLY1305:
        case ID_CHACHA20_POLY1305_OPENSSH:
            return CHACHA_POLY_KEY_SZ;
#endif
        default:
            return 0;
    }
}

enum wc_HashType HashForId(byte id)
{
    switch (id) {

        /* SHA1 */
#ifndef WOLFSSH_NO_DH_GROUP1_SHA1
        case ID_DH_GROUP1_SHA1:
            return WC_HASH_TYPE_SHA;
#endif
#ifndef WOLFSSH_NO_DH_GROUP14_SHA1
        case ID_DH_GROUP14_SHA1:
            return WC_HASH_TYPE_SHA;
#endif
#ifndef WOLFSSH_NO_SSH_RSA_SHA1
        case ID_SSH_RSA:
    #ifdef WOLFSSH_CERTS
        case ID_X509V3_SSH_RSA:
    #endif
            return WC_HASH_TYPE_SHA;
#endif

        /* SHA2-256 */
#ifndef WOLFSSH_NO_DH_GROUP14_SHA256
        case ID_DH_GROUP14_SHA256:
            return WC_HASH_TYPE_SHA256;
#endif
#ifndef WOLFSSH_NO_DH_GEX_SHA256
        case ID_DH_GEX_SHA256:
            return WC_HASH_TYPE_SHA256;
#endif
#ifndef WOLFSSH_NO_ECDH_SHA2_NISTP256
        case ID_ECDH_SHA2_NISTP256:
            return WC_HASH_TYPE_SHA256;
#endif
#ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP256
        case ID_ECDSA_SHA2_NISTP256:
    #ifdef WOLFSSH_CERTS
        case ID_X509V3_ECDSA_SHA2_NISTP256:
    #endif
    #ifdef WOLFSSH_OSSH_CERTS
        case ID_OSSH_CERT_ECDSA_SHA2_NISTP256:
    #endif
            return WC_HASH_TYPE_SHA256;
#endif
#ifndef WOLFSSH_NO_NISTP256_MLKEM768_SHA256
        case ID_NISTP256_MLKEM768_SHA256:
            return WC_HASH_TYPE_SHA256;
#endif
#ifndef WOLFSSH_NO_CURVE25519_MLKEM768_SHA256
        case ID_CURVE25519_MLKEM768_SHA256:
            return WC_HASH_TYPE_SHA256;
#endif
#ifndef WOLFSSH_NO_CURVE25519_SHA256
        case ID_CURVE25519_SHA256:
        case ID_CURVE25519_SHA256_LIBSSH:
            return WC_HASH_TYPE_SHA256;
#endif
#ifndef WOLFSSH_NO_RSA_SHA2_256
        case ID_RSA_SHA2_256:
            return WC_HASH_TYPE_SHA256;
#endif

#ifndef WOLFSSH_NO_ED25519
        case ID_ED25519:
    #ifdef WOLFSSH_OSSH_CERTS
        case ID_OSSH_CERT_ED25519:
    #endif
            return WC_HASH_TYPE_SHA512;
#endif
#ifndef WOLFSSH_NO_MLDSA44
        case ID_MLDSA44:
    #ifdef WOLFSSH_CERTS
        case ID_X509V3_MLDSA44:
    #endif
            return WC_HASH_TYPE_NONE;
#endif
#ifndef WOLFSSH_NO_MLDSA65
        case ID_MLDSA65:
    #ifdef WOLFSSH_CERTS
        case ID_X509V3_MLDSA65:
    #endif
            return WC_HASH_TYPE_NONE;
#endif
#ifndef WOLFSSH_NO_MLDSA87
        case ID_MLDSA87:
    #ifdef WOLFSSH_CERTS
        case ID_X509V3_MLDSA87:
    #endif
            return WC_HASH_TYPE_NONE;
#endif
        /* SHA2-384 */
#ifndef WOLFSSH_NO_ECDH_SHA2_NISTP384
        case ID_ECDH_SHA2_NISTP384:
            return WC_HASH_TYPE_SHA384;
#endif
#ifndef WOLFSSH_NO_NISTP384_MLKEM1024_SHA384
        case ID_NISTP384_MLKEM1024_SHA384:
            return WC_HASH_TYPE_SHA384;
#endif
#ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP384
        case ID_ECDSA_SHA2_NISTP384:
    #ifdef WOLFSSH_CERTS
        case ID_X509V3_ECDSA_SHA2_NISTP384:
    #endif
    #ifdef WOLFSSH_OSSH_CERTS
        case ID_OSSH_CERT_ECDSA_SHA2_NISTP384:
    #endif
            return WC_HASH_TYPE_SHA384;
#endif

        /* SHA2-512 */
#ifndef WOLFSSH_NO_ECDH_SHA2_NISTP521
        case ID_ECDH_SHA2_NISTP521:
            return WC_HASH_TYPE_SHA512;
#endif
#ifndef WOLFSSH_NO_SNTRUP761X25519_SHA512
        case ID_SNTRUP761X25519_SHA512:
        case ID_SNTRUP761X25519_SHA512_OPENSSH:
            return WC_HASH_TYPE_SHA512;
#endif
#ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP521
        case ID_ECDSA_SHA2_NISTP521:
    #ifdef WOLFSSH_CERTS
        case ID_X509V3_ECDSA_SHA2_NISTP521:
    #endif
    #ifdef WOLFSSH_OSSH_CERTS
        case ID_OSSH_CERT_ECDSA_SHA2_NISTP521:
    #endif
            return WC_HASH_TYPE_SHA512;
#endif
#ifndef WOLFSSH_NO_DH_GROUP16_SHA512
        case ID_DH_GROUP16_SHA512:
            return WC_HASH_TYPE_SHA512;
#endif
#ifndef WOLFSSH_NO_RSA_SHA2_512
        case ID_RSA_SHA2_512:
            return WC_HASH_TYPE_SHA512;
#endif

        default:
            return WC_HASH_TYPE_NONE;
    }
}


#if !defined(WOLFSSH_NO_ECDSA) || !defined(WOLFSSH_NO_ECDH)
int wcPrimeForId(byte id)
{
    switch (id) {
#ifndef WOLFSSH_NO_NISTP256_MLKEM768_SHA256
        case ID_NISTP256_MLKEM768_SHA256:
            return ECC_SECP256R1;
#endif
#ifndef WOLFSSH_NO_ECDH_SHA2_NISTP256
        case ID_ECDH_SHA2_NISTP256:
            return ECC_SECP256R1;
#endif
#ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP256
        case ID_ECDSA_SHA2_NISTP256:
            return ECC_SECP256R1;
#endif
#if defined(WOLFSSH_CERTS) && !defined(WOLFSSH_NO_ECDSA_SHA2_NISTP256)
        case ID_X509V3_ECDSA_SHA2_NISTP256:
            return ECC_SECP256R1;
#endif
#ifndef WOLFSSH_NO_ECDH_SHA2_NISTP384
        case ID_ECDH_SHA2_NISTP384:
            return ECC_SECP384R1;
#endif
#ifndef WOLFSSH_NO_NISTP384_MLKEM1024_SHA384
        case ID_NISTP384_MLKEM1024_SHA384:
            return ECC_SECP384R1;
#endif
#ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP384
        case ID_ECDSA_SHA2_NISTP384:
            return ECC_SECP384R1;
#endif
#if defined(WOLFSSH_CERTS) && !defined(WOLFSSH_NO_ECDSA_SHA2_NISTP384)
        case ID_X509V3_ECDSA_SHA2_NISTP384:
            return ECC_SECP384R1;
#endif
#ifndef WOLFSSH_NO_CURVE25519_MLKEM768_SHA256
        case ID_CURVE25519_MLKEM768_SHA256:
            return ECC_X25519;
#endif
#ifndef WOLFSSH_NO_SNTRUP761X25519_SHA512
        case ID_SNTRUP761X25519_SHA512:
        case ID_SNTRUP761X25519_SHA512_OPENSSH:
            return ECC_X25519;
#endif
#ifndef WOLFSSH_NO_CURVE25519_SHA256
        case ID_CURVE25519_SHA256:
        case ID_CURVE25519_SHA256_LIBSSH:
            return ECC_X25519;
#endif
#ifndef WOLFSSH_NO_ECDH_SHA2_NISTP521
        case ID_ECDH_SHA2_NISTP521:
            return ECC_SECP521R1;
#endif
#ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP521
        case ID_ECDSA_SHA2_NISTP521:
            return ECC_SECP521R1;
#endif
#if defined(WOLFSSH_CERTS) && !defined(WOLFSSH_NO_ECDSA_SHA2_NISTP521)
        case ID_X509V3_ECDSA_SHA2_NISTP521:
            return ECC_SECP521R1;
#endif
        default:
            return ECC_CURVE_INVALID;
    }
}
#endif /* !WOLFSSH_NO_ECDSA || !WOLFSSH_NO_ECDH */


#ifndef WOLFSSH_NO_ECDSA
static INLINE const char *PrimeNameForId(byte id)
{
    switch (id) {
#ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP256
        case ID_ECDSA_SHA2_NISTP256:
            return "nistp256";
#endif
#ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP384
        case ID_ECDSA_SHA2_NISTP384:
            return "nistp384";
#endif
#ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP521
        case ID_ECDSA_SHA2_NISTP521:
            return "nistp521";
#endif
#ifndef WOLFSSH_NO_ED25519
        case ID_ED25519:
            return "ed25519";
#endif
        default:
            return "unknown";
    }
}
#endif /* WOLFSSH_NO_ECDSA */


static INLINE byte AeadModeForId(byte id)
{
    switch (id) {
#ifndef WOLFSSH_NO_AES_GCM
        case ID_AES128_GCM:
        case ID_AES192_GCM:
        case ID_AES256_GCM:
            return 1;
#endif
#ifndef WOLFSSH_NO_CHACHA20_POLY1305
        case ID_CHACHA20_POLY1305:
        case ID_CHACHA20_POLY1305_OPENSSH:
            return 1;
#endif
        default:
            return 0;
    }
}


/* chacha20-poly1305 takes its nonce from the sequence number, not the KDF. */
static INLINE byte AeadIvSzForId(byte id)
{
    switch (id) {
#ifndef WOLFSSH_NO_CHACHA20_POLY1305
        case ID_CHACHA20_POLY1305:
        case ID_CHACHA20_POLY1305_OPENSSH:
            return 0;
#endif
        default:
            return AEAD_NONCE_SZ;
    }
}


#ifndef WOLFSSH_NO_MLDSA
static INLINE int KeyIdToMlDsaLevel(byte id)
{
    switch (id) {
    case ID_MLDSA44:
    #ifdef WOLFSSH_CERTS
    case ID_X509V3_MLDSA44:
    #endif
        return WC_ML_DSA_44;
    case ID_MLDSA65:
    #ifdef WOLFSSH_CERTS
    case ID_X509V3_MLDSA65:
    #endif
        return WC_ML_DSA_65;
    case ID_MLDSA87:
    #ifdef WOLFSSH_CERTS
    case ID_X509V3_MLDSA87:
    #endif
        return WC_ML_DSA_87;
    default:
        return -1;
    }
}
#endif


static word32 AlgoListSz(const char* algoList)
{
    word32 algoListSz;

    if (algoList == NULL)
        return 0;

    algoListSz = (word32)WSTRLEN(algoList);
    if (algoListSz > 0 && algoList[algoListSz-1] == ',') {
        --algoListSz;
    }

    return algoListSz;
}


static void SetLocalAlgoIds(HandshakeInfo* hs,
                             byte encId, byte aeadMode, byte macId)
{
    byte blkSz = BlockSzForId(encId);
    hs->encryptId          = encId;
    hs->aeadMode           = aeadMode;
    hs->blockSz            = blkSz;
    hs->keys.encKeySz      = KeySzForId(encId);
    if (!aeadMode) {
        hs->keys.ivSz      = blkSz;
        hs->macId          = macId;
        hs->macSz          = MacSzForId(macId);
        hs->keys.macKeySz  = KeySzForId(macId);
    }
    else {
        hs->keys.ivSz      = AeadIvSzForId(encId);
        hs->macId          = ID_NONE;
        hs->macSz          = MacSzForId(encId);
        hs->keys.macKeySz  = 0;
    }
}


static void SetPeerAlgoIds(HandshakeInfo* hs,
                            byte encId, byte aeadMode, byte macId)
{
    byte blkSz = BlockSzForId(encId);
    hs->peerEncryptId         = encId;
    hs->peerAeadMode          = aeadMode;
    hs->peerBlockSz           = blkSz;
    hs->peerKeys.encKeySz     = KeySzForId(encId);
    if (!aeadMode) {
        hs->peerKeys.ivSz     = blkSz;
        hs->peerMacId         = macId;
        hs->peerMacSz         = MacSzForId(macId);
        hs->peerKeys.macKeySz = KeySzForId(macId);
    }
    else {
        hs->peerKeys.ivSz     = AeadIvSzForId(encId);
        hs->peerMacId         = ID_NONE;
        hs->peerMacSz         = MacSzForId(encId);
        hs->peerKeys.macKeySz = 0;
    }
}


/* The KEXINIT negotiation failures DoKexInit() answers with a disconnect. */
static int IsKexMatchError(int ret)
{
    return ret == WS_MATCH_KEX_ALGO_E || ret == WS_MATCH_KEY_ALGO_E ||
        ret == WS_MATCH_ENC_ALGO_E || ret == WS_MATCH_MAC_ALGO_E;
}

/* Headroom for DoKexInit()'s decoded name-lists. Sized to comfortably
 * exceed cannedKeyAlgoNamesHostKey's entry count; GetNameListRaw()
 * bounds-checks against this and returns WS_BUFFER_E if it's ever
 * exceeded, so growing the canned list past it fails safely. */
#if WOLFSSH_MAX_PUB_KEY_ALGO > 40
    #define WOLFSSH_KEXINIT_ID_LIST_MAX WOLFSSH_MAX_PUB_KEY_ALGO
#else
    #define WOLFSSH_KEXINIT_ID_LIST_MAX 40
#endif

#ifndef NO_WOLFSSH_SERVER
/* Server: after KEXINIT, accept only the message that opens the negotiated
 * KEX (draft-ietf-sshm-strict-kex section 3.2). */
static void ExpectClientKexMsg(WOLFSSH* ssh)
{
    ssh->handshake->expectMsgId =
            (ssh->handshake->kexId == ID_DH_GEX_SHA256) ?
            MSGID_KEXDH_GEX_REQUEST : MSGID_KEXDH_INIT;
    WLOG_EXPECT_MSGID(ssh->handshake->expectMsgId);
}
#endif


static int DoKexInit(WOLFSSH* ssh, byte* buf, word32 len, word32* idx)
{
    int ret = WS_SUCCESS;
    int side = WOLFSSH_ENDPOINT_SERVER;
    byte algoId;
    byte list[WOLFSSH_KEXINIT_ID_LIST_MAX] = {ID_NONE};
    byte cannedList[WOLFSSH_KEXINIT_ID_LIST_MAX] = {ID_NONE};
    byte kexIdGuess = ID_NONE;
    byte pubKeyIdGuess = ID_NONE;
    byte kexIdFirst = ID_NONE;
    byte pubKeyIdFirst = ID_NONE;
    byte kexPacketFollows = 0;
    word32 listSz;
    word32 cannedListSz;
    word32 cannedAlgoNamesSz;
    word32 skipSz = 0;
    word32 begin;
    byte c2sEncryptId = ID_NONE, s2cEncryptId = ID_NONE;
    byte c2sMacId     = ID_NONE, s2cMacId     = ID_NONE;
    byte c2sAeadMode  = 0,       s2cAeadMode  = 0;

    WLOG(WS_LOG_DEBUG, "Entering DoKexInit()");

    if (ssh == NULL || ssh->ctx == NULL ||
            buf == NULL || len == 0 || idx == NULL) {

        ret = WS_BAD_ARGUMENT;
    }

    if (ret == WS_SUCCESS) {
        /* Check if already in process of keying and error out if so. */
        if (ssh->isKeying & WOLFSSH_PEER_IS_KEYING) {
            WLOG(WS_LOG_ERROR,
                "Already in keying process and got KEX init");
            ret = WS_INVALID_STATE_E;
        }
    }

    /*
     * I don't need to save what the client sends here. I should decode
     * each list into a local array of IDs, and pick the one the peer is
     * using that's on my known list, or verify that the one the peer can
     * support the other direction is on my known list. All I need to do
     * is save the actual values.
     */

    if (ret == WS_SUCCESS) {
        /* Set peer is keying flag after receiving SSH_MSG_KEX_INIT */
        ssh->isKeying |= WOLFSSH_PEER_IS_KEYING;
        if (ssh->handshake == NULL) {
            ssh->handshake = HandshakeInfoNew(ssh->ctx->heap);
            if (ssh->handshake == NULL) {
                WLOG(WS_LOG_DEBUG, "Couldn't allocate handshake info");
                ret = WS_MEMORY_E;
            }
        }
    }

    if (ret == WS_SUCCESS) {
        begin = *idx;
        side = ssh->ctx->side;

        /* Check that the cookie exists inside the message */
        if (begin + COOKIE_SZ > len) {
            /* error, out of bounds */
            ret = WS_PARSE_E;
        }
        else {
            /* Move past the cookie. */
            begin += COOKIE_SZ;
        }
    }

    /* KEX Algorithms */
    if (ret == WS_SUCCESS) {
        WLOG(WS_LOG_DEBUG, "DKI: KEX Algorithms");
        listSz = (word32)sizeof(list);
        ret = GetNameList(list, &listSz, buf, len, &begin);
    }
    if (ret == WS_SUCCESS) {
        cannedAlgoNamesSz = AlgoListSz(ssh->algoListKex);
        cannedListSz = (word32)sizeof(cannedList);
        ret = GetNameListRaw(cannedList, &cannedListSz,
                (const byte*)ssh->algoListKex, cannedAlgoNamesSz);
    }
    if (ret == WS_SUCCESS) {
        /* Defensive, not a live fix: an empty list fails to match below, so
         * the guess is never read. list[] is reused across the fields, so
         * take ID_UNKNOWN over a stale ID if that ever changes. */
        kexIdGuess = (listSz > 0) ? list[0] : (byte)ID_UNKNOWN;
        kexIdFirst = (cannedListSz > 0) ? cannedList[0] : (byte)ID_UNKNOWN;
        algoId = MatchIdLists(side, list, listSz,
                cannedList, cannedListSz);
        if (algoId == ID_UNKNOWN) {
            WLOG(WS_LOG_DEBUG, "Unable to negotiate KEX Algo");
            ret = WS_MATCH_KEX_ALGO_E;
        }
    }
    if (ret == WS_SUCCESS) {
        ssh->kexId = ssh->handshake->kexId = algoId;
        ssh->handshake->kexHashId = HashForId(algoId);
    }
    /* Extension Info Flag */
    if (ret == WS_SUCCESS) {
        /* Determine whether we should send EXT_INFO after NEWKEYS based on
         * whether the peer advertised ext-info-c (server) or ext-info-s
         * (client). */
        if (!ssh->extInfoSent) {
            byte extInfo;

            /* Match the peer accepts extInfo. */
            algoId = (side == WOLFSSH_ENDPOINT_SERVER)
                ? ID_EXT_INFO_C : ID_EXT_INFO_S;
            extInfo = MatchIdLists(side, list, listSz, &algoId, 1);
            ssh->sendExtInfo = extInfo == algoId;
        }
    }

    /* Strict KEX marker (Terrapin mitigation). Only valid in the initial
     * KEXINIT (sessionIdSz == 0); if the peer offers it during a rekey,
     * ignore the marker per draft-miller-sshm-strict-kex. */
    if (ret == WS_SUCCESS) {
        if (ssh->sessionIdSz == 0) {
            /* OpenSSH only ever sends the -v00@openssh.com name, so both
             * spellings have to be accepted for the marker to negotiate
             * against a real peer. */
            byte expectedStrict[2];
            byte matched;

            if (side == WOLFSSH_ENDPOINT_SERVER) {
                expectedStrict[0] = ID_EXT_STRICT_KEX_C;
                expectedStrict[1] = ID_EXT_PRE_STRICT_KEX_C;
            }
            else {
                expectedStrict[0] = ID_EXT_STRICT_KEX_S;
                expectedStrict[1] = ID_EXT_PRE_STRICT_KEX_S;
            }
            matched = MatchIdLists(side, list, listSz, expectedStrict, 2);
            ssh->useStrictKex =
                (matched != ID_UNKNOWN) && ssh->sendStrictKex;
            if (ssh->useStrictKex) {
                WLOG(WS_LOG_DEBUG, "DKI: strict KEX negotiated");
            }

            /* Strict KEX requires KEXINIT to be the peer's first packet.
             * The allow list is not armed until now. peerSeq is still
             * this packet's number here. */
            if (ssh->useStrictKex && ssh->peerSeq != 0) {
                WLOG(WS_LOG_DEBUG,
                        "DKI: strict KEX, KEXINIT was not the first packet");
                (void)SendDisconnect(ssh,
                        WOLFSSH_DISCONNECT_KEY_EXCHANGE_FAILED);
                ret = WS_MSGID_NOT_ALLOWED_E;
            }
        }
        else {
            WLOG(WS_LOG_DEBUG,
                    "DKI: rekey, ignoring any peer strict KEX marker");
        }
    }

    /* Server Host Key Algorithms */
    if (ret == WS_SUCCESS) {
        WLOG(WS_LOG_DEBUG, "DKI: Server Host Key Algorithms");
        listSz = (word32)sizeof(list);
        ret = GetNameList(list, &listSz, buf, len, &begin);
    }
    if (ret == WS_SUCCESS) {
        if (side == WOLFSSH_ENDPOINT_SERVER && !ssh->algoListKey) {
            cannedListSz = ssh->ctx->publicKeyAlgoCount;
            WMEMCPY(cannedList, ssh->ctx->publicKeyAlgo, cannedListSz);
        }
        else {
            cannedAlgoNamesSz = AlgoListSz(ssh->algoListKey);
            cannedListSz = (word32)sizeof(cannedList);
            ret = GetNameListRaw(cannedList, &cannedListSz,
                    (const byte*)ssh->algoListKey, cannedAlgoNamesSz);
        }
    }
    if (ret == WS_SUCCESS) {
        pubKeyIdGuess = (listSz > 0) ? list[0] : (byte)ID_UNKNOWN;
        pubKeyIdFirst = (cannedListSz > 0) ? cannedList[0] : (byte)ID_UNKNOWN;
        algoId = MatchIdLists(side, list, listSz, cannedList, cannedListSz);
        if (algoId == ID_UNKNOWN) {
            WLOG(WS_LOG_DEBUG, "Unable to negotiate Server Host Key Algo");
            ret = WS_MATCH_KEY_ALGO_E;
        }
        else {
            ssh->handshake->pubKeyId = algoId;
        }
    }

    /* Enc Algorithms - Client to Server */
    if (ret == WS_SUCCESS) {
        WLOG(WS_LOG_DEBUG, "DKI: Enc Algorithms - Client to Server");
        listSz = (word32)sizeof(list);
        ret = GetNameList(list, &listSz, buf, len, &begin);
    }
    if (ret == WS_SUCCESS) {
        cannedAlgoNamesSz = AlgoListSz(ssh->algoListCipher);
        cannedListSz = (word32)sizeof(cannedList);
        ret = GetNameListRaw(cannedList, &cannedListSz,
                (const byte*)ssh->algoListCipher, cannedAlgoNamesSz);
    }
    if (ret == WS_SUCCESS) {
        algoId = MatchIdLists(side, list, listSz, cannedList, cannedListSz);
        if (algoId == ID_UNKNOWN) {
            WLOG(WS_LOG_DEBUG, "Unable to negotiate Encryption Algo C2S");
            ret = WS_MATCH_ENC_ALGO_E;
        }
    }
    if (ret == WS_SUCCESS) {
        c2sEncryptId = algoId;
        c2sAeadMode  = AeadModeForId(algoId);
    }

    /* Enc Algorithms - Server to Client */
    if (ret == WS_SUCCESS) {
        WLOG(WS_LOG_DEBUG, "DKI: Enc Algorithms - Server to Client");
        listSz = (word32)sizeof(list);
        ret = GetNameList(list, &listSz, buf, len, &begin);
    }
    if (ret == WS_SUCCESS) {
        cannedAlgoNamesSz = AlgoListSz(ssh->algoListCipher);
        cannedListSz = (word32)sizeof(cannedList);
        ret = GetNameListRaw(cannedList, &cannedListSz,
                (const byte*)ssh->algoListCipher, cannedAlgoNamesSz);
    }
    if (ret == WS_SUCCESS) {
        algoId = MatchIdLists(side, list, listSz, cannedList, cannedListSz);
        if (algoId == ID_UNKNOWN) {
            WLOG(WS_LOG_DEBUG, "Unable to negotiate Encryption Algo S2C");
            ret = WS_MATCH_ENC_ALGO_E;
        }
    }
    if (ret == WS_SUCCESS) {
        s2cEncryptId = algoId;
        s2cAeadMode  = AeadModeForId(algoId);
    }

    /* MAC Algorithms - Client to Server */
    if (ret == WS_SUCCESS) {
        WLOG(WS_LOG_DEBUG, "DKI: MAC Algorithms - Client to Server");
        listSz = (word32)sizeof(list);
        ret = GetNameList(list, &listSz, buf, len, &begin);
    }
    if (ret == WS_SUCCESS && !c2sAeadMode) {
        cannedAlgoNamesSz = AlgoListSz(ssh->algoListMac);
        cannedListSz = (word32)sizeof(cannedList);
        ret = GetNameListRaw(cannedList, &cannedListSz,
                (const byte*)ssh->algoListMac, cannedAlgoNamesSz);
        if (ret == WS_SUCCESS) {
            algoId = MatchIdLists(side, list, listSz,
                    cannedList, cannedListSz);
            if (algoId == ID_UNKNOWN) {
                WLOG(WS_LOG_DEBUG, "Unable to negotiate MAC Algo C2S");
                ret = WS_MATCH_MAC_ALGO_E;
            }
            else {
                c2sMacId = algoId;
            }
        }
    }

    /* MAC Algorithms - Server to Client */
    if (ret == WS_SUCCESS) {
        WLOG(WS_LOG_DEBUG, "DKI: MAC Algorithms - Server to Client");
        listSz = (word32)sizeof(list);
        ret = GetNameList(list, &listSz, buf, len, &begin);
    }
    if (ret == WS_SUCCESS && !s2cAeadMode) {
        cannedAlgoNamesSz = AlgoListSz(ssh->algoListMac);
        cannedListSz = (word32)sizeof(cannedList);
        ret = GetNameListRaw(cannedList, &cannedListSz,
                (const byte*)ssh->algoListMac, cannedAlgoNamesSz);
        if (ret == WS_SUCCESS) {
            algoId = MatchIdLists(side, list, listSz, cannedList, cannedListSz);
            if (algoId == ID_UNKNOWN) {
                WLOG(WS_LOG_DEBUG, "Unable to negotiate MAC Algo S2C");
                ret = WS_MATCH_MAC_ALGO_E;
            }
            else {
                s2cMacId = algoId;
            }
        }
    }

    /* Compression Algorithms - Client to Server */
    if (ret == WS_SUCCESS) {
        /* The compression algorithm lists should have none as a value. */
        algoId = ID_NONE;

        WLOG(WS_LOG_DEBUG, "DKI: Compression Algorithms - Client to Server");
        listSz = (word32)sizeof(list);
        ret = GetNameList(list, &listSz, buf, len, &begin);
    }
    if (ret == WS_SUCCESS) {
        algoId = MatchIdLists(side, list, listSz, &algoId, 1);
        if (algoId == ID_UNKNOWN) {
            WLOG(WS_LOG_DEBUG, "Unable to negotiate Compression Algo C2S");
            ret = WS_INVALID_ALGO_ID;
        }
    }

    /* Compression Algorithms - Server to Client */
    if (ret == WS_SUCCESS) {
        WLOG(WS_LOG_DEBUG, "DKI: Compression Algorithms - Server to Client");
        listSz = (word32)sizeof(list);
        ret = GetNameList(list, &listSz, buf, len, &begin);
    }
    if (ret == WS_SUCCESS) {
        algoId = MatchIdLists(side, list, listSz, &algoId, 1);
        if (algoId == ID_UNKNOWN) {
            WLOG(WS_LOG_DEBUG, "Unable to negotiate Compression Algo S2C");
            ret = WS_INVALID_ALGO_ID;
        }
    }

    /* Languages - Client to Server, skip */
    if (ret == WS_SUCCESS) {
        WLOG(WS_LOG_DEBUG, "DKI: Languages - Client to Server");
        ret = GetSkip(buf, len, &begin);
    }

    /* Languages - Server to Client, skip */
    if (ret == WS_SUCCESS) {
        WLOG(WS_LOG_DEBUG, "DKI: Languages - Server to Client");
        ret = GetSkip(buf, len, &begin);
    }

    /* First KEX Packet Follows */
    if (ret == WS_SUCCESS) {
        WLOG(WS_LOG_DEBUG, "DKI: KEX Packet Follows");
        ret = GetBoolean(&kexPacketFollows, buf, len, &begin);
        if (ret == WS_SUCCESS) {
            WLOG(WS_LOG_DEBUG, " packet follows: %s",
                    kexPacketFollows ? "yes" : "no");
            /* Every supported KEX starts with a client message, so only a
             * client can send a guessed packet. Ignore the flag from a
             * server. */
            if (kexPacketFollows && side != WOLFSSH_ENDPOINT_SERVER) {
                WLOG(WS_LOG_DEBUG, " ignoring server's packet follows flag");
            }
            /* RFC 4253 section 7: the guess is right only when both
             * sides list the same algorithm first. The negotiated id
             * check also rejects a first choice neither side knows. */
            else if (kexPacketFollows
                    && (kexIdGuess != kexIdFirst
                        || pubKeyIdGuess != pubKeyIdFirst
                        || kexIdGuess != ssh->handshake->kexId
                        || pubKeyIdGuess != ssh->handshake->pubKeyId)) {
                ssh->handshake->ignoreNextKexMsg = 1;
            }
        }
    }

    /* RFC 4253 7.1 reserved field: fixed uint32 0, not a length prefix. */
    if (ret == WS_SUCCESS) {
        WLOG(WS_LOG_DEBUG, "DKI: Reserved");
        ret = GetUint32(&skipSz, buf, len, &begin);
        if (ret == WS_SUCCESS && skipSz != 0) {
            WLOG(WS_LOG_DEBUG, "DKI: non-zero reserved field");
            ret = WS_PARSE_E;
        }
    }

    if (ret == WS_SUCCESS) {
        if (ssh->ctx->side == WOLFSSH_ENDPOINT_SERVER) {
            /* s2c = local (server outgoing), c2s = peer (client incoming) */
            SetLocalAlgoIds(ssh->handshake, s2cEncryptId, s2cAeadMode, s2cMacId);
            SetPeerAlgoIds (ssh->handshake, c2sEncryptId, c2sAeadMode, c2sMacId);
        }
        else {
            /* c2s = local (client outgoing), s2c = peer (server incoming) */
            SetLocalAlgoIds(ssh->handshake, c2sEncryptId, c2sAeadMode, c2sMacId);
            SetPeerAlgoIds (ssh->handshake, s2cEncryptId, s2cAeadMode, s2cMacId);
        }
    }

    if (ret == WS_SUCCESS) {
        wc_HashAlg* hash = &ssh->handshake->kexHash;
        enum wc_HashType hashId = (enum wc_HashType)ssh->handshake->kexHashId;
        byte scratchLen[LENGTH_SZ];
        word32 strSz = 0;
        int sendRet = WS_SUCCESS;

        /* respond with KEX Init message if not having initiated the keying */
        if ((ssh->isKeying & WOLFSSH_SELF_IS_KEYING) == 0) {
            WLOG(WS_LOG_DEBUG, "Keying initiated");
            sendRet = SendKexInit(ssh);
            ret = sendRet;
        }

        /* account for possible want write case from SendKexInit */
        if (ret == WS_SUCCESS || ret == WS_WANT_WRITE)
            ret = wc_HashInit(hash, hashId);

        if (ret == WS_SUCCESS) {
            if (ssh->ctx->side == WOLFSSH_ENDPOINT_SERVER) {
                ret = HashUpdate(hash, hashId,
                        ssh->peerProtoId, ssh->peerProtoIdSz);
            }
        }

        if (ret == WS_SUCCESS) {
            /* The ID is hashed without its terminator. */
            strSz = ssh->ctx->sshProtoIdStrSz - SSH_PROTO_EOL_SZ;
            c32toa(strSz, scratchLen);
            ret = HashUpdate(hash, hashId, scratchLen, LENGTH_SZ);
        }

        if (ret == WS_SUCCESS) {
            ret = HashUpdate(hash, hashId,
                    (const byte*)ssh->ctx->sshProtoIdStr, strSz);
        }

        if (ret == WS_SUCCESS) {
            if (ssh->ctx->side == WOLFSSH_ENDPOINT_CLIENT) {
                ret = HashUpdate(hash, hashId,
                        ssh->peerProtoId, ssh->peerProtoIdSz);
                if (ret == WS_SUCCESS) {
                    ret = HashUpdate(hash, hashId,
                            ssh->handshake->kexInit, ssh->handshake->kexInitSz);
                }
            }
        }

        if (ret == WS_SUCCESS) {
            c32toa(len + 1, scratchLen);
            ret = HashUpdate(hash, hashId, scratchLen, LENGTH_SZ);
        }

        if (ret == WS_SUCCESS) {
            scratchLen[0] = MSGID_KEXINIT;
            ret = HashUpdate(hash, hashId, scratchLen, MSG_ID_SZ);
        }

        if (ret == WS_SUCCESS)
            ret = HashUpdate(hash, hashId, buf, len);

        if (ret == WS_SUCCESS) {
            if (ssh->ctx->side == WOLFSSH_ENDPOINT_SERVER)
                ret = HashUpdate(hash, hashId,
                        ssh->handshake->kexInit, ssh->handshake->kexInitSz);
        }

        if (ret == WS_SUCCESS) {
            *idx = begin;
            if (ssh->ctx->side == WOLFSSH_ENDPOINT_SERVER) {
                ssh->clientState = CLIENT_KEXINIT_DONE;
#ifndef NO_WOLFSSH_SERVER
                /* A wrong guess sets it once the guess is skipped. */
                if (!ssh->handshake->ignoreNextKexMsg)
                    ExpectClientKexMsg(ssh);
#endif
            }
            else
                ssh->serverState = SERVER_KEXINIT_DONE;

            /* SendKexInit() queued its reply but could not flush it; report
             * that to the caller. Its other failures return before here. */
            if (sendRet == WS_WANT_WRITE)
                ret = WS_WANT_WRITE;
        }
    }
    /* RFC 4253 7.1: no common algorithm means both sides disconnect. */
    if (IsKexMatchError(ret)) {
        (void)SendDisconnect(ssh, WOLFSSH_DISCONNECT_KEY_EXCHANGE_FAILED);
    }
    WLOG(WS_LOG_DEBUG, "Leaving DoKexInit(), ret = %d", ret);
    return ret;
}


/* create mpint type
 *
 * can decrease size of buf by 1 or more if leading bytes are 0's and not needed
 * the input argument "sz" gets reset if that is the case. Buffer size is never
 * increased.
 *
 * An example of this would be a buffer of 0053 changed to 53.
 * If a padding value is needed then "pad" is set to 1
 *
 */
static int CreateMpint(byte* buf, word32* sz, byte* pad)
{
    word32 i, top, back;

    if (buf == NULL || sz == NULL || pad == NULL) {
        WLOG(WS_LOG_ERROR, "Internal argument error with CreateMpint");
        return WS_BAD_ARGUMENT;
    }

    /* check for leading 0's */
    for (i = 0; i < *sz; i++) {
        if (buf[i] != 0x00)
            break;
    }
    /* empty or all-zero buffer encodes as empty mpint per RFC 4251 */
    if (i == *sz) {
        *pad = 0;
        *sz = 0;
        return WS_SUCCESS;
    }

    /* If padding is needed and there is a leading 0 already, keep one 0
     * instead of adding a pad byte. No branch on the MSB, which is secret
     * for K. The leading-zero count still shows in the loop above and the
     * move below; the mpint length depends on it by definition. */
    top = (word32)buf[i] >> 7;
    back = top & (word32)(i > 0);
    i -= back;
    *pad = (byte)(top ^ back);

    /* if i is still greater than 0 then the buffer needs shifted to remove
     * leading 0's */
    if (i > 0) {
        WMEMMOVE(buf, buf + i, *sz - i);
        *sz = *sz - i;
    }

    return WS_SUCCESS;
}


#ifndef WOLFSSH_NO_DH
static const byte dhGenerator[] = { 2 };
static const word32 dhGeneratorSz = (word32)sizeof(dhGenerator);
#endif

#ifndef WOLFSSH_NO_DH_GROUP1_SHA1
static const byte dhPrimeGroup1[] = {
    /* SSH DH Group 1 (Oakley Group 2, 1024-bit MODP Group, RFC 2409) */
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xC9, 0x0F, 0xDA, 0xA2, 0x21, 0x68, 0xC2, 0x34,
    0xC4, 0xC6, 0x62, 0x8B, 0x80, 0xDC, 0x1C, 0xD1,
    0x29, 0x02, 0x4E, 0x08, 0x8A, 0x67, 0xCC, 0x74,
    0x02, 0x0B, 0xBE, 0xA6, 0x3B, 0x13, 0x9B, 0x22,
    0x51, 0x4A, 0x08, 0x79, 0x8E, 0x34, 0x04, 0xDD,
    0xEF, 0x95, 0x19, 0xB3, 0xCD, 0x3A, 0x43, 0x1B,
    0x30, 0x2B, 0x0A, 0x6D, 0xF2, 0x5F, 0x14, 0x37,
    0x4F, 0xE1, 0x35, 0x6D, 0x6D, 0x51, 0xC2, 0x45,
    0xE4, 0x85, 0xB5, 0x76, 0x62, 0x5E, 0x7E, 0xC6,
    0xF4, 0x4C, 0x42, 0xE9, 0xA6, 0x37, 0xED, 0x6B,
    0x0B, 0xFF, 0x5C, 0xB6, 0xF4, 0x06, 0xB7, 0xED,
    0xEE, 0x38, 0x6B, 0xFB, 0x5A, 0x89, 0x9F, 0xA5,
    0xAE, 0x9F, 0x24, 0x11, 0x7C, 0x4B, 0x1F, 0xE6,
    0x49, 0x28, 0x66, 0x51, 0xEC, 0xE6, 0x53, 0x81,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF
};
static const word32 dhPrimeGroup1Sz = (word32)sizeof(dhPrimeGroup1);
#endif

#if !defined(WOLFSSH_NO_DH_GROUP14_SHA1) || \
    !defined(WOLFSSH_NO_DH_GROUP14_SHA256) || \
    !defined(WOLFSSH_NO_DH_GEX_SHA256)
static const byte dhPrimeGroup14[] = {
    /* SSH DH Group 14 (Oakley Group 14, 2048-bit MODP Group, RFC 3526) */
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xC9, 0x0F, 0xDA, 0xA2, 0x21, 0x68, 0xC2, 0x34,
    0xC4, 0xC6, 0x62, 0x8B, 0x80, 0xDC, 0x1C, 0xD1,
    0x29, 0x02, 0x4E, 0x08, 0x8A, 0x67, 0xCC, 0x74,
    0x02, 0x0B, 0xBE, 0xA6, 0x3B, 0x13, 0x9B, 0x22,
    0x51, 0x4A, 0x08, 0x79, 0x8E, 0x34, 0x04, 0xDD,
    0xEF, 0x95, 0x19, 0xB3, 0xCD, 0x3A, 0x43, 0x1B,
    0x30, 0x2B, 0x0A, 0x6D, 0xF2, 0x5F, 0x14, 0x37,
    0x4F, 0xE1, 0x35, 0x6D, 0x6D, 0x51, 0xC2, 0x45,
    0xE4, 0x85, 0xB5, 0x76, 0x62, 0x5E, 0x7E, 0xC6,
    0xF4, 0x4C, 0x42, 0xE9, 0xA6, 0x37, 0xED, 0x6B,
    0x0B, 0xFF, 0x5C, 0xB6, 0xF4, 0x06, 0xB7, 0xED,
    0xEE, 0x38, 0x6B, 0xFB, 0x5A, 0x89, 0x9F, 0xA5,
    0xAE, 0x9F, 0x24, 0x11, 0x7C, 0x4B, 0x1F, 0xE6,
    0x49, 0x28, 0x66, 0x51, 0xEC, 0xE4, 0x5B, 0x3D,
    0xC2, 0x00, 0x7C, 0xB8, 0xA1, 0x63, 0xBF, 0x05,
    0x98, 0xDA, 0x48, 0x36, 0x1C, 0x55, 0xD3, 0x9A,
    0x69, 0x16, 0x3F, 0xA8, 0xFD, 0x24, 0xCF, 0x5F,
    0x83, 0x65, 0x5D, 0x23, 0xDC, 0xA3, 0xAD, 0x96,
    0x1C, 0x62, 0xF3, 0x56, 0x20, 0x85, 0x52, 0xBB,
    0x9E, 0xD5, 0x29, 0x07, 0x70, 0x96, 0x96, 0x6D,
    0x67, 0x0C, 0x35, 0x4E, 0x4A, 0xBC, 0x98, 0x04,
    0xF1, 0x74, 0x6C, 0x08, 0xCA, 0x18, 0x21, 0x7C,
    0x32, 0x90, 0x5E, 0x46, 0x2E, 0x36, 0xCE, 0x3B,
    0xE3, 0x9E, 0x77, 0x2C, 0x18, 0x0E, 0x86, 0x03,
    0x9B, 0x27, 0x83, 0xA2, 0xEC, 0x07, 0xA2, 0x8F,
    0xB5, 0xC5, 0x5D, 0xF0, 0x6F, 0x4C, 0x52, 0xC9,
    0xDE, 0x2B, 0xCB, 0xF6, 0x95, 0x58, 0x17, 0x18,
    0x39, 0x95, 0x49, 0x7C, 0xEA, 0x95, 0x6A, 0xE5,
    0x15, 0xD2, 0x26, 0x18, 0x98, 0xFA, 0x05, 0x10,
    0x15, 0x72, 0x8E, 0x5A, 0x8A, 0xAC, 0xAA, 0x68,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF
};
#if !defined(WOLFSSH_NO_DH_GROUP14_SHA1) || \
    !defined(WOLFSSH_NO_DH_GROUP14_SHA256)
static const word32 dhPrimeGroup14Sz = (word32)sizeof(dhPrimeGroup14);
#endif
#endif

#ifndef WOLFSSH_NO_DH_GROUP16_SHA512
static const byte dhPrimeGroup16[] = {
    /* SSH DH Group 16 (Oakley Group 16, 4096-bit MODP Group, RFC 3526) */
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xC9, 0x0F, 0xDA, 0xA2, 0x21, 0x68, 0xC2, 0x34,
    0xC4, 0xC6, 0x62, 0x8B, 0x80, 0xDC, 0x1C, 0xD1,
    0x29, 0x02, 0x4E, 0x08, 0x8A, 0x67, 0xCC, 0x74,
    0x02, 0x0B, 0xBE, 0xA6, 0x3B, 0x13, 0x9B, 0x22,
    0x51, 0x4A, 0x08, 0x79, 0x8E, 0x34, 0x04, 0xDD,
    0xEF, 0x95, 0x19, 0xB3, 0xCD, 0x3A, 0x43, 0x1B,
    0x30, 0x2B, 0x0A, 0x6D, 0xF2, 0x5F, 0x14, 0x37,
    0x4F, 0xE1, 0x35, 0x6D, 0x6D, 0x51, 0xC2, 0x45,
    0xE4, 0x85, 0xB5, 0x76, 0x62, 0x5E, 0x7E, 0xC6,
    0xF4, 0x4C, 0x42, 0xE9, 0xA6, 0x37, 0xED, 0x6B,
    0x0B, 0xFF, 0x5C, 0xB6, 0xF4, 0x06, 0xB7, 0xED,
    0xEE, 0x38, 0x6B, 0xFB, 0x5A, 0x89, 0x9F, 0xA5,
    0xAE, 0x9F, 0x24, 0x11, 0x7C, 0x4B, 0x1F, 0xE6,
    0x49, 0x28, 0x66, 0x51, 0xEC, 0xE4, 0x5B, 0x3D,
    0xC2, 0x00, 0x7C, 0xB8, 0xA1, 0x63, 0xBF, 0x05,
    0x98, 0xDA, 0x48, 0x36, 0x1C, 0x55, 0xD3, 0x9A,
    0x69, 0x16, 0x3F, 0xA8, 0xFD, 0x24, 0xCF, 0x5F,
    0x83, 0x65, 0x5D, 0x23, 0xDC, 0xA3, 0xAD, 0x96,
    0x1C, 0x62, 0xF3, 0x56, 0x20, 0x85, 0x52, 0xBB,
    0x9E, 0xD5, 0x29, 0x07, 0x70, 0x96, 0x96, 0x6D,
    0x67, 0x0C, 0x35, 0x4E, 0x4A, 0xBC, 0x98, 0x04,
    0xF1, 0x74, 0x6C, 0x08, 0xCA, 0x18, 0x21, 0x7C,
    0x32, 0x90, 0x5E, 0x46, 0x2E, 0x36, 0xCE, 0x3B,
    0xE3, 0x9E, 0x77, 0x2C, 0x18, 0x0E, 0x86, 0x03,
    0x9B, 0x27, 0x83, 0xA2, 0xEC, 0x07, 0xA2, 0x8F,
    0xB5, 0xC5, 0x5D, 0xF0, 0x6F, 0x4C, 0x52, 0xC9,
    0xDE, 0x2B, 0xCB, 0xF6, 0x95, 0x58, 0x17, 0x18,
    0x39, 0x95, 0x49, 0x7C, 0xEA, 0x95, 0x6A, 0xE5,
    0x15, 0xD2, 0x26, 0x18, 0x98, 0xFA, 0x05, 0x10,
    0x15, 0x72, 0x8E, 0x5A, 0x8A, 0xAA, 0xC4, 0x2D,
    0xAD, 0x33, 0x17, 0x0D, 0x04, 0x50, 0x7A, 0x33,
    0xA8, 0x55, 0x21, 0xAB, 0xDF, 0x1C, 0xBA, 0x64,
    0xEC, 0xFB, 0x85, 0x04, 0x58, 0xDB, 0xEF, 0x0A,
    0x8A, 0xEA, 0x71, 0x57, 0x5D, 0x06, 0x0C, 0x7D,
    0xB3, 0x97, 0x0F, 0x85, 0xA6, 0xE1, 0xE4, 0xC7,
    0xAB, 0xF5, 0xAE, 0x8C, 0xDB, 0x09, 0x33, 0xD7,
    0x1E, 0x8C, 0x94, 0xE0, 0x4A, 0x25, 0x61, 0x9D,
    0xCE, 0xE3, 0xD2, 0x26, 0x1A, 0xD2, 0xEE, 0x6B,
    0xF1, 0x2F, 0xFA, 0x06, 0xD9, 0x8A, 0x08, 0x64,
    0xD8, 0x76, 0x02, 0x73, 0x3E, 0xC8, 0x6A, 0x64,
    0x52, 0x1F, 0x2B, 0x18, 0x17, 0x7B, 0x20, 0x0C,
    0xBB, 0xE1, 0x17, 0x57, 0x7A, 0x61, 0x5D, 0x6C,
    0x77, 0x09, 0x88, 0xC0, 0xBA, 0xD9, 0x46, 0xE2,
    0x08, 0xE2, 0x4F, 0xA0, 0x74, 0xE5, 0xAB, 0x31,
    0x43, 0xDB, 0x5B, 0xFC, 0xE0, 0xFD, 0x10, 0x8E,
    0x4B, 0x82, 0xD1, 0x20, 0xA9, 0x21, 0x08, 0x01,
    0x1A, 0x72, 0x3C, 0x12, 0xA7, 0x87, 0xE6, 0xD7,
    0x88, 0x71, 0x9A, 0x10, 0xBD, 0xBA, 0x5B, 0x26,
    0x99, 0xC3, 0x27, 0x18, 0x6A, 0xF4, 0xE2, 0x3C,
    0x1A, 0x94, 0x68, 0x34, 0xB6, 0x15, 0x0B, 0xDA,
    0x25, 0x83, 0xE9, 0xCA, 0x2A, 0xD4, 0x4C, 0xE8,
    0xDB, 0xBB, 0xC2, 0xDB, 0x04, 0xDE, 0x8E, 0xF9,
    0x2E, 0x8E, 0xFC, 0x14, 0x1F, 0xBE, 0xCA, 0xA6,
    0x28, 0x7C, 0x59, 0x47, 0x4E, 0x6B, 0xC0, 0x5D,
    0x99, 0xB2, 0x96, 0x4F, 0xA0, 0x90, 0xC3, 0xA2,
    0x23, 0x3B, 0xA1, 0x86, 0x51, 0x5B, 0xE7, 0xED,
    0x1F, 0x61, 0x29, 0x70, 0xCE, 0xE2, 0xD7, 0xAF,
    0xB8, 0x1B, 0xDD, 0x76, 0x21, 0x70, 0x48, 0x1C,
    0xD0, 0x06, 0x91, 0x27, 0xD5, 0xB0, 0x5A, 0xA9,
    0x93, 0xB4, 0xEA, 0x98, 0x8D, 0x8F, 0xDD, 0xC1,
    0x86, 0xFF, 0xB7, 0xDC, 0x90, 0xA6, 0xC0, 0x8F,
    0x4D, 0xF4, 0x35, 0xC9, 0x34, 0x06, 0x31, 0x99,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF
};
static const word32 dhPrimeGroup16Sz = (word32)sizeof(dhPrimeGroup16);
#endif

/* RFC 4253 sec. 7.1: discard the KEX packet a peer sent after a wrong
 * first_packet_follows guess. expectMsgId stays at MSGID_NONE until then,
 * since the guessed packet's ID may cross the GEX boundary. Returns 1 if
 * consumed, else 0. Caller validates handshake. */
static int SkipGuessedKexMsg(WOLFSSH* ssh, const char* what,
        word32 len, word32* idx)
{
    WOLFSSH_UNUSED(what);
    if (!ssh->handshake->ignoreNextKexMsg)
        return 0;
    WLOG(WS_LOG_DEBUG, "Skipping %s due to first_packet_follows guess mismatch.",
            what);
    ssh->handshake->ignoreNextKexMsg = 0;
    *idx += len;
#ifndef NO_WOLFSSH_SERVER
    if (ssh->ctx->side == WOLFSSH_ENDPOINT_SERVER)
        ExpectClientKexMsg(ssh);
#endif
    return 1;
}

/* Disconnect if a fully parsed message has data past its last field. Call
 * before acting on the message. */
static int CheckMsgEnd(WOLFSSH* ssh, word32 len, word32 idx)
{
    int ret = WS_SUCCESS;

    if (idx != len) {
        WLOG(WS_LOG_DEBUG, "Message has %u bytes past its last field",
                len - idx);
        (void)SendDisconnect(ssh, WOLFSSH_DISCONNECT_PROTOCOL_ERROR);
        ret = WS_PARSE_E;
    }

    return ret;
}


static int DoKexDhInit(WOLFSSH* ssh, byte* buf, word32 len, word32* idx)
{
    /* First get the length of the MP_INT, and then add in the hash of the
     * mp_int value of e as it appears in the packet. After that, decode e
     * into an mp_int struct for the DH calculation by wolfCrypt.
     *
     * This function also works as MSGID_KEXECDH_INIT (30). That message
     * has the same format as MSGID_KEXDH_INIT, except it is the ECDH Q value
     * in the message isn't of the DH e value. Treat the Q as e. */
    /* DYNTYPE_DH */

    const byte* e;
    word32 eSz;
    word32 begin;
    int ret = WS_SUCCESS;

    if (ssh == NULL || ssh->handshake == NULL || buf == NULL || len == 0 ||
            idx == NULL)
        ret = WS_BAD_ARGUMENT;

    if (ret == WS_SUCCESS) {
        if (SkipGuessedKexMsg(ssh, "client's KEXDH_INIT message",
                len, idx))
            return WS_SUCCESS;

        begin = *idx;
        ret = GetStringRef(&eSz, &e, buf, len, &begin);
    }

    if (ret == WS_SUCCESS) {
        /* Validate eSz */
        if (eSz > (word32)sizeof(ssh->handshake->e) || eSz == 0)
            ret = WS_PUBKEY_REJECTED_E;
    }

    if (ret == WS_SUCCESS)
        ret = CheckMsgEnd(ssh, len, begin);

    if (ret == WS_SUCCESS) {
        WMEMCPY(ssh->handshake->e, e, eSz);
        ssh->handshake->eSz = eSz;

        ssh->clientState = CLIENT_KEXDH_INIT_DONE;
        *idx = begin;

        ret = SendKexDhReply(ssh);
    }

    /* RFC 8731 sec. 3: a rejected key exchange input aborts with a
     * disconnect */
    if (ret == WS_CRYPTO_FAILED || ret == WS_PUBKEY_REJECTED_E) {
        (void)SendDisconnect(ssh, WOLFSSH_DISCONNECT_KEY_EXCHANGE_FAILED);
    }

    return ret;
}


struct wolfSSH_sigKeyBlock {
    byte useRsa:1;
    byte useEcc:1;
    byte useMlDsa:1;
    byte useEd25519:1;
    byte useMlDsaComposite:1;
    byte keyAllocated:1;
    byte pubKeyId;
    word32 keySz;
    union {
#ifndef WOLFSSH_NO_RSA
        struct {
            RsaKey   key;
        } rsa;
#endif
#ifndef WOLFSSH_NO_ECDSA
        struct {
            ecc_key key;
        } ecc;
#endif
#ifndef WOLFSSH_NO_MLDSA
        struct {
            MlDsaKey key;
        } mldsa;
#endif
#ifndef WOLFSSH_NO_ED25519
        struct {
            ed25519_key key;
        } ed25519;
#endif
#ifndef WOLFSSH_NO_MLDSA
        struct {
            WS_MlDsaCompositeBody base;
        } mldsa_composite;
#endif
    } sk;
};


/* Defined next to its counterpart FreePubKey() below. */
static int InitPubKey(struct wolfSSH_sigKeyBlock *p, WOLFSSH *ssh);


#ifndef WOLFSSH_NO_RSA
/* Utility for the RSA host key and user auth paths. */
/* returns WS_SUCCESS when the key clears WOLFSSH_RSA_MIN_KEY_BITS. */
static int CheckRsaKeyBits(RsaKey* key)
{
    int ret = WS_SUCCESS;
    int keyBits;

    /* The encrypt size rounds up to a byte; offload builds leave n empty. */
    keyBits = mp_count_bits(&key->n);
    if (keyBits == 0) {
        keyBits = wc_RsaEncryptSize(key) * 8;
    }

    if (keyBits < WOLFSSH_RSA_MIN_KEY_BITS) {
        WLOG(WS_LOG_DEBUG, "RSA key too small (%d bits)", keyBits);
        ret = WS_CERT_KEY_SIZE_E;
    }

    return ret;
}
#endif


#if !defined(WOLFSSH_NO_RSA) || !defined(WOLFSSH_NO_ED25519) \
    || !defined(WOLFSSH_NO_MLDSA) || defined(WOLFSSH_CERTS)
/* Compare the format identifier at the start of a public key blob
 * against the expected name (RFC 4253 section 6.6). */
static int GetPubKeyFormat(const char* expected, const byte* pubKey,
        word32 pubKeySz, word32* pubKeyIdx)
{
    const byte* name = NULL;
    word32 nameSz = 0;
    int ret;

    ret = GetStringRef(&nameSz, &name, pubKey, pubKeySz, pubKeyIdx);
    if (ret == WS_SUCCESS) {
        /* An empty name comes back NULL. */
        if (name == NULL || nameSz != (word32)WSTRLEN(expected)
                || WMEMCMP(name, expected, nameSz) != 0) {
            ret = WS_INVALID_ALGO_ID;
        }
    }

    return ret;
}
#endif


/* Parse out a RAW RSA public key from buffer */
static int ParseRSAPubKey(WOLFSSH *ssh,
    struct wolfSSH_sigKeyBlock *sigKeyBlock_ptr, byte *pubKey, word32 pubKeySz)
{
    int ret;
#ifndef WOLFSSH_NO_RSA
    byte* e = NULL;
    word32 eSz;
    byte* n;
    word32 nSz;
    word32 pubKeyIdx = 0;

    ret = InitPubKey(sigKeyBlock_ptr, ssh);
    /* All three RSA host key algorithms use the "ssh-rsa" format. */
    if (ret == WS_SUCCESS)
        ret = GetPubKeyFormat("ssh-rsa", pubKey, pubKeySz, &pubKeyIdx);
    if (ret == WS_SUCCESS) {
        ret = GetUint32(&eSz, pubKey, pubKeySz, &pubKeyIdx);
        if (ret == WS_SUCCESS && eSz > pubKeySz - pubKeyIdx)
            ret = WS_BUFFER_E;
    }
    if (ret == WS_SUCCESS) {
        e = pubKey + pubKeyIdx;
        pubKeyIdx += eSz;
        ret = GetUint32(&nSz, pubKey, pubKeySz, &pubKeyIdx);
        if (ret == WS_SUCCESS && nSz > pubKeySz - pubKeyIdx)
            ret = WS_BUFFER_E;
    }
    if (ret == WS_SUCCESS) {
        n = pubKey + pubKeyIdx;
        ret = wc_RsaPublicKeyDecodeRaw(n, nSz, e, eSz,
                                       &sigKeyBlock_ptr->sk.rsa.key);
        if (ret != 0)
            ret = WS_RSA_E;
    }
    if (ret == WS_SUCCESS)
        ret = CheckRsaKeyBits(&sigKeyBlock_ptr->sk.rsa.key);

    if (ret == WS_SUCCESS) {
        sigKeyBlock_ptr->keySz = (word32)sizeof(sigKeyBlock_ptr->sk.rsa.key);
    }
#else
    WOLFSSH_UNUSED(ssh);
    WOLFSSH_UNUSED(sigKeyBlock_ptr);
    WOLFSSH_UNUSED(pubKey);
    WOLFSSH_UNUSED(pubKeySz);
    ret = WS_INVALID_ALGO_ID;
#endif
    return ret;
}

/* Parse out a RAW ECC public key from buffer */
static int ParseECCPubKey(WOLFSSH *ssh,
    struct wolfSSH_sigKeyBlock *sigKeyBlock_ptr, byte *pubKey, word32 pubKeySz)
{
    int ret;
#ifndef WOLFSSH_NO_ECDSA
    word32 pubKeyIdx = 0;
    int primeId = 0;

    ret = InitPubKey(sigKeyBlock_ptr, ssh);
#ifdef HAVE_WC_ECC_SET_RNG
    if (ret == WS_SUCCESS
            && wc_ecc_set_rng(&sigKeyBlock_ptr->sk.ecc.key, ssh->rng) != 0)
        ret = WS_ECC_E;
#endif

    /* Get the algorithm name in the key block. It must match the
     * negotiated host key algorithm. Do not trust the key blob to
     * choose the curve. */
    if (ret == WS_SUCCESS) {
        const char* algoName;
        const byte* keyAlgoName;
        word32 keyAlgoNameSz;

        ret = GetStringRef(&keyAlgoNameSz, &keyAlgoName,
                pubKey, pubKeySz, &pubKeyIdx);

        if (ret == WS_SUCCESS) {
            algoName = IdToName(ssh->handshake->pubKeyId);
            if (algoName == NULL || keyAlgoName == NULL
                    || keyAlgoNameSz != (word32)WSTRLEN(algoName)
                    || WMEMCMP(keyAlgoName, algoName, keyAlgoNameSz) != 0) {
                ret = WS_INVALID_ALGO_ID;
            }
        }
    }

    /* Derive the curve from the negotiated algorithm, not from the blob. */
    if (ret == WS_SUCCESS) {
        primeId = wcPrimeForId(ssh->handshake->pubKeyId);
        if (primeId == ECC_CURVE_INVALID) {
            ret = WS_INVALID_PRIME_CURVE;
        }
    }

    /* The curve name (RFC 5656 section 3.1) in the blob must match the
     * curve of the negotiated algorithm. */
    if (ret == WS_SUCCESS) {
        const char* curveName;
        const byte* keyCurveName;
        word32 keyCurveNameSz;

        ret = GetStringRef(&keyCurveNameSz, &keyCurveName,
                pubKey, pubKeySz, &pubKeyIdx);

        if (ret == WS_SUCCESS) {
            curveName = PrimeNameForId(ssh->handshake->pubKeyId);
            if (keyCurveNameSz != (word32)WSTRLEN(curveName)
                    || WMEMCMP(keyCurveName, curveName, keyCurveNameSz) != 0) {
                ret = WS_INVALID_PRIME_CURVE;
            }
        }
    }

    if (ret == WS_SUCCESS) {
        const byte* q;
        word32 qSz;

        ret = GetStringRef(&qSz, &q, pubKey, pubKeySz, &pubKeyIdx);

        if (ret == WS_SUCCESS) {
            ret = wc_ecc_import_x963_ex(q, qSz,
                    &sigKeyBlock_ptr->sk.ecc.key, primeId);
            if (ret == 0) {
                sigKeyBlock_ptr->keySz =
                    (word32)sizeof(sigKeyBlock_ptr->sk.ecc.key);
            }
            else {
                ret = WS_ECC_E;
            }
        }
    }
#else
    WOLFSSH_UNUSED(ssh);
    WOLFSSH_UNUSED(sigKeyBlock_ptr);
    WOLFSSH_UNUSED(pubKey);
    WOLFSSH_UNUSED(pubKeySz);
    ret = WS_INVALID_ALGO_ID;
#endif
    return ret;
}


/* Parse out a RAW Ed25519 public key from buffer */
static int ParseEd25519PubKey(WOLFSSH *ssh,
        struct wolfSSH_sigKeyBlock *sigKeyBlock_ptr,
        byte *pubKey, word32 pubKeySz)
#ifndef WOLFSSH_NO_ED25519
{
    int ret;
    const byte* encA;
    word32 encASz, pubKeyIdx = 0;

    ret = InitPubKey(sigKeyBlock_ptr, ssh);

    if (ret == WS_SUCCESS) {
        ret = GetPubKeyFormat("ssh-ed25519", pubKey, pubKeySz, &pubKeyIdx);
    }

    if (ret == WS_SUCCESS) {
        ret = GetStringRef(&encASz, &encA, pubKey, pubKeySz, &pubKeyIdx);
    }

    if (ret == WS_SUCCESS) {
        ret = wc_ed25519_import_public(encA, encASz,
                &sigKeyBlock_ptr->sk.ed25519.key);
        if (ret != 0) {
            ret = WS_ED25519_E;
        }
    }

    return ret;
}
#else
{
    WOLFSSH_UNUSED(ssh);
    WOLFSSH_UNUSED(sigKeyBlock_ptr);
    WOLFSSH_UNUSED(pubKey);
    WOLFSSH_UNUSED(pubKeySz);
    return WS_INVALID_ALGO_ID;
}
#endif

#ifndef WOLFSSH_NO_MLDSA
struct wolfSSH_sigKeyBlockFull;

static int VerifyMlDsaComposite(byte keyId, void* heap,
        MlDsaKey* mldsa, void* tradKey,
        const byte* sig, word32 sigSz,
        const byte* msg, word32 msgSz);
static int ParseMlDsaCompositePubKey(WOLFSSH* ssh,
        struct wolfSSH_sigKeyBlock* sigKeyBlock_ptr,
        byte* pubKey, word32 pubKeySz, byte keyId);
static int SignHMlDsaComposite(WOLFSSH* ssh, byte* sig, word32* sigSz,
        struct wolfSSH_sigKeyBlockFull *sigKey);
static int PrepareUserAuthRequestMlDsaComposite(WOLFSSH* ssh, word32* payloadSz,
        const WS_UserAuthData* authData, WS_KeySignature* keySig);
static int BuildUserAuthRequestMlDsaComposite(WOLFSSH* ssh,
        byte* output, word32* idx,
        const WS_UserAuthData* authData,
        const byte* sigStart, word32 sigStartIdx,
        WS_KeySignature* keySig);
static int DoUserAuthRequestMlDsaComposite(WOLFSSH* ssh,
        WS_UserAuthData_PublicKey* pk, WS_UserAuthData* authData,
        byte keyId, word32 pubKeyBlobSz);
#endif

#ifndef WOLFSSH_NO_MLDSA
/* Parse out a RAW ML-DSA public key from buffer */
static int ParseMlDsaPubKey(WOLFSSH* ssh,
        struct wolfSSH_sigKeyBlock* sigKeyBlock_ptr,
        byte* pubKey, word32 pubKeySz, byte keyId)
{
    int ret;
    const byte* pub;
    word32 pubSz, pubKeyIdx = 0;
    byte level;

    {
        int mlLevel = KeyIdToMlDsaLevel(keyId);
        if (mlLevel < 0)
            return WS_INVALID_ALGO_ID;
        level = (byte)mlLevel;
    }

    ret = wc_MlDsaKey_Init(&sigKeyBlock_ptr->sk.mldsa.key,
                            ssh->ctx->heap, INVALID_DEVID);
    if (ret == 0) {
        ret = wc_MlDsaKey_SetParams(&sigKeyBlock_ptr->sk.mldsa.key, level);
        if (ret != 0) {
            wc_MlDsaKey_Free(&sigKeyBlock_ptr->sk.mldsa.key);
            return WS_INVALID_ALGO_ID;
        }
    }
    else {
        return WS_INVALID_ALGO_ID;
    }

    ret = GetPubKeyFormat(IdToName(keyId), pubKey, pubKeySz, &pubKeyIdx);
    if (ret == WS_SUCCESS)
        ret = GetStringRef(&pubSz, &pub, pubKey, pubKeySz, &pubKeyIdx);
    if (ret == WS_SUCCESS)
        ret = wc_MlDsaKey_ImportPubRaw(&sigKeyBlock_ptr->sk.mldsa.key,
                                       pub, pubSz);
    if (ret == 0) {
        sigKeyBlock_ptr->keyAllocated = 1;
        /* keySz intentionally not set */
    }
    else {
        wc_MlDsaKey_Free(&sigKeyBlock_ptr->sk.mldsa.key);
        ret = WS_INVALID_ALGO_ID;
    }

    return ret;
}
#endif

#ifdef WOLFSSH_CERTS
/* finds the leaf certificate and optionally the bounds of the cert chain,
 * returns WS_SUCCESS on success */
static int ParseCertChain(byte* in, word32 inSz,
        byte** certChain, word32* certChainSz, word32* certCount,
        byte** leafOut, word32* leafOutSz)
{
    int ret;
    word32 sz = 0, idx = 0;
    word32 ocspCount = 0;
    byte*  chain = NULL;
    word32 chainSz = 0;
    word32 count, countIdx;

    /* Skip the name */
    ret = GetSize(&sz, in, inSz, &idx);

    if (ret == WS_SUCCESS) {
        idx += sz;

        /* Get the cert count */
        ret = GetUint32(&count, in, inSz, &idx);
    }

    if (ret == WS_SUCCESS) {
        WLOG(WS_LOG_INFO, "Peer sent certificate count of %d", count);

        /* RFC 6187 section 2.1, the chain must carry at least the leaf */
        if (count == 0) {
            WLOG(WS_LOG_ERROR, "Peer sent an empty certificate chain");
            ret = WS_FATAL_ERROR;
        }
    }

    if (ret == WS_SUCCESS) {
        chain = in + idx;

        for (countIdx = count; countIdx > 0; countIdx--) {
            ret = GetSize(&sz, in, inSz, &idx);
            if (ret != WS_SUCCESS) {
                break;
            }
            WLOG(WS_LOG_INFO, "Adding certificate size %u", sz);

            /* store leaf cert size to present to user callback */
            if (countIdx == count) {
                if (leafOut != NULL && leafOutSz != NULL) {
                    *leafOutSz = sz;
                    *leafOut = in + idx;
                }
            }
            chainSz += sz + UINT32_SZ;
            idx += sz;
        }

        /* get OCSP count */
        if (ret == WS_SUCCESS) {
            ret = GetUint32(&ocspCount, in, inSz, &idx);
        }

        if (ret == WS_SUCCESS) {
            WLOG(WS_LOG_INFO, "Peer sent OCSP count of %u", ocspCount);

            /* RFC 6187 section 2.1 OCSP count must not exceed cert count */
            if (ocspCount > count) {
                WLOG(WS_LOG_ERROR, "Error more OCSP then Certs");
                ret = WS_FATAL_ERROR;
            }
        }

        if (ret == WS_SUCCESS) {
            /* @TODO handle OCSP's */
            if (ocspCount > 0) {
                WLOG(WS_LOG_INFO, "Peer sent OCSP's, not yet handled");
            }
        }
    }

    if (ret == WS_SUCCESS) {
        if (certChain != NULL && certChainSz != NULL && certCount != NULL) {
            *certChain = chain;
            *certChainSz = chainSz;
            *certCount = count;
        }
    }

    return ret;
}


static int ParseLeafCert(byte* in, word32 inSz,
        byte** leafOut, word32* leafOutSz)
{
    return ParseCertChain(in, inSz, NULL, NULL, NULL, leafOut, leafOutSz);
}


static int ParseCertChainVerify(WOLFSSH* ssh, byte* in, word32 inSz,
        byte** leafOut, word32* leafOutSz)
{
    byte *certChain = NULL;
    word32 certChainSz = 0, certCount = 0;
    int ret;

    ret = ParseCertChain(in, inSz,
            &certChain, &certChainSz, &certCount,
            leafOut, leafOutSz);

    if (ret == WS_SUCCESS) {
        ret = wolfSSH_CERTMAN_VerifyCerts_buffer(ssh->ctx->certMan,
                    certChain, certChainSz, certCount);
    }

    return ret;
}


/* finds the leaf certificate after having been verified, and extracts the
 * public key in DER format from it
 * this function allocates 'out' buffer, it is up to the caller to free it
 * return WS_SUCCESS on success */
static int ParsePubKeyCert(WOLFSSH* ssh, byte* in, word32 inSz, byte** out,
    word32* outSz)
{
    int ret;
    byte*  leaf   = NULL;
    word32 leafSz = 0;
    word32 fmtIdx = 0;
    const char* fmt = IdToName(ssh->handshake->pubKeyId);

    /* The blob's name must be the negotiated algorithm, as for plain keys;
     * the host key callback reads it to tell a certificate. */
    if (fmt == NULL)
        return WS_INVALID_ALGO_ID;
    ret = GetPubKeyFormat(fmt, in, inSz, &fmtIdx);
    if (ret == WS_SUCCESS)
        ret = ParseCertChainVerify(ssh, in, inSz, &leaf, &leafSz);
    if (ret == WS_SUCCESS) {
        int error = 0;
        struct DecodedCert dCert;

        wc_InitDecodedCert(&dCert, leaf, leafSz, ssh->ctx->heap);
        error = wc_ParseCert(&dCert, CERT_TYPE, 0, NULL);
        if (error == 0) {
            error = wc_GetPubKeyDerFromCert(&dCert, *out, outSz);
            if (error == LENGTH_ONLY_E) {
                error = 0;
                *out = (byte*)WMALLOC(*outSz, NULL, 0);
                if (*out == NULL) {
                    error = WS_MEMORY_E;
                }
            }

            if (error == 0) {
                error = wc_GetPubKeyDerFromCert(&dCert, *out, outSz);
                if (error != 0) {
                    WFREE(*out, NULL, 0);
                }
            }
        }
        wc_FreeDecodedCert(&dCert);

        if (error != 0) {
            ret = error;
        }
    }

    return ret;
}


/* return WS_SUCCESS on success */
static int ParseECCPubKeyCert(WOLFSSH *ssh,
    struct wolfSSH_sigKeyBlock *sigKeyBlock_ptr, byte *pubKey, word32 pubKeySz)
{
    int ret;
#ifndef WOLFSSH_NO_ECDSA
    byte* der = NULL;
    word32 derSz, idx = 0;
    int expectedCurve;
    int actualCurve;
    int error;

    /* One id-to-curve map for plain and certificate keys: wcPrimeForId()
     * covers the ID_X509V3_ECDSA_* ids. An unhandled id is rejected before
     * the decode, matching ParseECCPubKey(), so the ECC_CURVE_INVALID
     * sentinel can never compare equal in the binding check below. */
    expectedCurve = wcPrimeForId(ssh->handshake->pubKeyId);
    if (expectedCurve == ECC_CURVE_INVALID) {
        /* Same code ParseECCPubKey() reports for an unmapped id. */
        return WS_INVALID_PRIME_CURVE;
    }

    ret = ParsePubKeyCert(ssh, pubKey, pubKeySz, &der, &derSz);
    if (ret == WS_SUCCESS) {
        error = InitPubKey(sigKeyBlock_ptr, ssh);
    #ifdef HAVE_WC_ECC_SET_RNG
        if (error == 0)
            error = wc_ecc_set_rng(&sigKeyBlock_ptr->sk.ecc.key, ssh->rng);
    #endif
        if (error == 0)
            error = wc_EccPublicKeyDecode(der, &idx,
                &sigKeyBlock_ptr->sk.ecc.key, derSz);
        /* Bind the certificate's key to the negotiated curve, as
         * ParseECCPubKey does for plain keys. Prefer the decoded domain
         * parameters over the ecc_sets table index so a key that did not
         * resolve to a table entry still binds correctly. */
        if (error == 0) {
            if (sigKeyBlock_ptr->sk.ecc.key.dp != NULL) {
                actualCurve = sigKeyBlock_ptr->sk.ecc.key.dp->id;
            }
            else {
                actualCurve =
                    wc_ecc_get_curve_id(sigKeyBlock_ptr->sk.ecc.key.idx);
            }
            if (actualCurve != expectedCurve) {
                WLOG(WS_LOG_DEBUG, "ParseECCPubKeyCert: certificate key "
                     "curve does not match the negotiated algorithm");
                error = WS_INVALID_PRIME_CURVE;
            }
        }
        if (error == 0) {
            sigKeyBlock_ptr->keySz = (word32)sizeof(sigKeyBlock_ptr->sk.ecc.key);
        }
        if (error != 0)
            ret = error;
        WFREE(der, NULL, 0);
    }
#else
    WOLFSSH_UNUSED(ssh);
    WOLFSSH_UNUSED(sigKeyBlock_ptr);
    WOLFSSH_UNUSED(pubKey);
    WOLFSSH_UNUSED(pubKeySz);
    ret = WS_INVALID_ALGO_ID;
#endif

    return ret;
}


/* return WS_SUCCESS on success */
static int ParseRSAPubKeyCert(WOLFSSH *ssh,
    struct wolfSSH_sigKeyBlock *sigKeyBlock_ptr, byte *pubKey, word32 pubKeySz)
{

    int ret;
#ifndef WOLFSSH_NO_RSA
    byte* der = NULL;
    word32 derSz, idx = 0;
    int error;

    ret = ParsePubKeyCert(ssh, pubKey, pubKeySz, &der, &derSz);
    if (ret == WS_SUCCESS) {
        error = InitPubKey(sigKeyBlock_ptr, ssh);
        if (error == 0)
            error = wc_RsaPublicKeyDecode(der, &idx,
                                          &sigKeyBlock_ptr->sk.rsa.key, derSz);
        if (error == 0)
            error = CheckRsaKeyBits(&sigKeyBlock_ptr->sk.rsa.key);
        if (error == 0) {
            sigKeyBlock_ptr->keySz =
                (word32)sizeof(sigKeyBlock_ptr->sk.rsa.key);
        }
        if (error != 0)
            ret = error;
        WFREE(der, NULL, 0);
    }
#else
    WOLFSSH_UNUSED(ssh);
    WOLFSSH_UNUSED(sigKeyBlock_ptr);
    WOLFSSH_UNUSED(pubKey);
    WOLFSSH_UNUSED(pubKeySz);
    ret = WS_INVALID_ALGO_ID;
#endif

    return ret;
}

#ifndef WOLFSSH_NO_MLDSA
/* Parse ML-DSA public key from an X.509 certificate blob. */
static int ParseMlDsaPubKeyCert(WOLFSSH *ssh,
    struct wolfSSH_sigKeyBlock *sigKeyBlock_ptr, byte *pubKey,
    word32 pubKeySz, byte keyId)
{
    int ret;
    byte* der = NULL;
    word32 derSz, idx = 0;
    int error;
    int initDone = 0;
    byte level;

    {
        int mlLevel = KeyIdToMlDsaLevel(keyId);
        if (mlLevel < 0)
            return WS_INVALID_ALGO_ID;
        level = (byte)mlLevel;
    }

    ret = ParsePubKeyCert(ssh, pubKey, pubKeySz, &der, &derSz);
    if (ret == WS_SUCCESS) {
        error = wc_MlDsaKey_Init(&sigKeyBlock_ptr->sk.mldsa.key, ssh->ctx->heap,
                                 INVALID_DEVID);
        if (error == 0) {
            initDone = 1;
            error = wc_MlDsaKey_SetParams(&sigKeyBlock_ptr->sk.mldsa.key,
                                          level);
        }
        if (error == 0)
            error = wc_MlDsaKey_PublicKeyDecode(&sigKeyBlock_ptr->sk.mldsa.key,
                                                der, derSz, &idx);
        if (error == 0) {
            sigKeyBlock_ptr->keyAllocated = 1;
        }
        else {
            if (initDone)
                wc_MlDsaKey_Free(&sigKeyBlock_ptr->sk.mldsa.key);
            ret = WS_INVALID_ALGO_ID;
        }
        WFREE(der, NULL, 0);
    }
    return ret;
}
#endif
#endif /* WOLFSSH_CERTS */


/* Parse out a public key from buffer received
 * return WS_SUCCESS on success */
static int ParsePubKey(WOLFSSH *ssh,
    struct wolfSSH_sigKeyBlock *sigKeyBlock_ptr, byte *pubKey, word32 pubKeySz)
{
    int ret;

    switch (ssh->handshake->pubKeyId) {
        case ID_SSH_RSA:
        case ID_RSA_SHA2_256:
        case ID_RSA_SHA2_512:
            sigKeyBlock_ptr->useRsa = 1;
            ret = ParseRSAPubKey(ssh, sigKeyBlock_ptr, pubKey, pubKeySz);
            break;

    #ifdef WOLFSSH_CERTS
        case ID_X509V3_SSH_RSA:
            sigKeyBlock_ptr->useRsa = 1;
            ret = ParseRSAPubKeyCert(ssh, sigKeyBlock_ptr, pubKey, pubKeySz);
            break;
    #endif

        case ID_ECDSA_SHA2_NISTP256:
        case ID_ECDSA_SHA2_NISTP384:
        case ID_ECDSA_SHA2_NISTP521:
            sigKeyBlock_ptr->useEcc = 1;
            ret = ParseECCPubKey(ssh, sigKeyBlock_ptr, pubKey, pubKeySz);
            break;

    #ifdef WOLFSSH_CERTS
        case ID_X509V3_ECDSA_SHA2_NISTP256:
        case ID_X509V3_ECDSA_SHA2_NISTP384:
        case ID_X509V3_ECDSA_SHA2_NISTP521:
            sigKeyBlock_ptr->useEcc = 1;
            ret = ParseECCPubKeyCert(ssh, sigKeyBlock_ptr, pubKey, pubKeySz);
            break;
    #endif

        case ID_ED25519:
            sigKeyBlock_ptr->useEd25519 = 1;
            ret = ParseEd25519PubKey(ssh, sigKeyBlock_ptr, pubKey, pubKeySz);
            break;

#ifndef WOLFSSH_NO_MLDSA
        case ID_MLDSA44:
        case ID_MLDSA65:
        case ID_MLDSA87:
            sigKeyBlock_ptr->useMlDsa = 1;
            ret = ParseMlDsaPubKey(ssh, sigKeyBlock_ptr, pubKey,
                pubKeySz, ssh->handshake->pubKeyId);
            break;
    #ifdef WOLFSSH_CERTS
        case ID_X509V3_MLDSA44:
        case ID_X509V3_MLDSA65:
        case ID_X509V3_MLDSA87:
            sigKeyBlock_ptr->useMlDsa = 1;
            ret = ParseMlDsaPubKeyCert(ssh, sigKeyBlock_ptr, pubKey,
                pubKeySz, ssh->handshake->pubKeyId);
            break;
    #endif
        case ID_MLDSA44_ES256:
        case ID_MLDSA65_ES256:
        case ID_MLDSA87_ES384:
        case ID_MLDSA44_ED25519:
        case ID_MLDSA44_ED25519_OPENSSH:
        case ID_MLDSA65_ED25519:
        case ID_MLDSA87_ED448:
            sigKeyBlock_ptr->useMlDsaComposite = 1;
            sigKeyBlock_ptr->pubKeyId = ssh->handshake->pubKeyId;
            ret = ParseMlDsaCompositePubKey(ssh, sigKeyBlock_ptr, pubKey,
                pubKeySz, ssh->handshake->pubKeyId);
            break;
#endif

        default:
            ret = WS_INVALID_ALGO_ID;
    }

    return ret;
}


/* Init negotiated key type; sets keyAllocated so FreePubKey() cleans up. */
static int InitPubKey(struct wolfSSH_sigKeyBlock *p, WOLFSSH *ssh)
{
    int ret = WS_INVALID_ALGO_ID;
    WOLFSSH_UNUSED(ssh);

    if (p->useRsa) {
    #ifndef WOLFSSH_NO_RSA
        ret = (wc_InitRsaKey(&p->sk.rsa.key, ssh->ctx->heap) == 0) ?
            WS_SUCCESS : WS_RSA_E;
    #endif
    }
    else if (p->useEcc) {
    #ifndef WOLFSSH_NO_ECDSA
        ret = (wc_ecc_init_ex(&p->sk.ecc.key, ssh->ctx->heap, INVALID_DEVID)
            == 0) ? WS_SUCCESS : WS_ECC_E;
    #endif
    }
    else if (p->useEd25519) {
    #ifndef WOLFSSH_NO_ED25519
        ret = (wc_ed25519_init_ex(&p->sk.ed25519.key, ssh->ctx->heap,
            INVALID_DEVID) == 0) ? WS_SUCCESS : WS_ED25519_E;
    #endif
    }

    /* Mark the key allocated as soon as init succeeds so FreePubKey()
     * frees it even if a later parse step fails. */
    if (ret == WS_SUCCESS)
        p->keyAllocated = 1;

    return ret;
}


static void FreePubKey(struct wolfSSH_sigKeyBlock *p)
{
    if (p && p->keyAllocated) {
        if (p->useRsa) {
        #ifndef WOLFSSH_NO_RSA
            wc_FreeRsaKey(&p->sk.rsa.key);
        #endif
        }
        else if (p->useEcc) {
        #ifndef WOLFSSH_NO_ECDSA
            wc_ecc_free(&p->sk.ecc.key);
        #endif
        }
        else if (p->useEd25519) {
        #ifndef WOLFSSH_NO_ED25519
            wc_ed25519_free(&p->sk.ed25519.key);
        #endif
        }
        else if (p->useMlDsa) {
        #ifndef WOLFSSH_NO_MLDSA
            wc_MlDsaKey_Free(&p->sk.mldsa.key);
        #endif
        }
#ifndef WOLFSSH_NO_MLDSA
        else if (p->useMlDsaComposite) {
            CompositeParams params;
            wc_MlDsaKey_Free(&p->sk.mldsa_composite.base.mldsa);
            if (WS_GetCompositeParams(p->pubKeyId, &params) == WS_SUCCESS) {
                const CompositeTradOps* ops = WS_GetTradOps(params.tradType);
                if (ops != NULL) {
                    ops->free(&p->sk.mldsa_composite.base.trad);
                }
            }
        }
#endif
        p->keyAllocated = 0;
    }
}


/* Returns non-zero when a wolfCrypt error code indicates a local fault
 * (memory, RNG, hardware, initialisation) rather than a peer-driven
 * rejection.  Used by the key-agreement helpers to log local faults at
 * ERROR while keeping peer-driven rejects at DEBUG to prevent a remote
 * peer from flooding the error log. */
static WS_MAYBE_UNUSED int IsLocalCryptoFault(int wcRet)
{
    switch (wcRet) {
        case MEMORY_E:
        case RNG_FAILURE_E:
        case WC_HW_E:
        case WC_INIT_E:
        case BAD_MUTEX_E:
            return 1;
        default:
            return 0;
    }
}


#if !defined(WOLFSSH_NO_CURVE25519_SHA256) || \
    !defined(WOLFSSH_NO_CURVE25519_MLKEM768_SHA256) || \
    !defined(WOLFSSH_NO_SNTRUP761X25519_SHA512)
/* RFC 8731 sec. 3: refuse an all-zero X25519 secret. wolfSSL before 5.9.2
 * does not check by default. */
static WS_MAYBE_UNUSED int CheckCurve25519SharedSecret(const byte* k,
        word32 kSz)
{
    static const byte zero[CURVE25519_KEYSIZE] = { 0 };

    if (kSz != CURVE25519_KEYSIZE
            || WS_CONSTANTCOMPARE(k, zero, CURVE25519_KEYSIZE) == 0) {
        return WS_CRYPTO_FAILED;
    }
    return WS_SUCCESS;
}
#endif


/* KeyAgreeDh_client
 * hashId - wolfCrypt hash type ID used
 * f - peer public key
 * fSz - peer public key size
 */
static int KeyAgreeDh_client(WOLFSSH* ssh, byte hashId,
        const byte* f, word32 fSz)
#ifndef WOLFSSH_NO_DH
{
    int ret;

    WLOG(WS_LOG_DEBUG, "Entering KeyAgreeDh_client()");
    WOLFSSH_UNUSED(hashId);

    /* Reject a peer public value outside the safe range [2, p-2] before key
     * agreement. Keeps wolfSSH independent of whether the linked wolfSSL
     * validates the peer key inside wc_DhAgree. f is an mpint, so a set
     * top bit makes it negative (RFC 4251 section 5). */
    if (fSz > 0 && (f[0] & 0x80) != 0)
        ret = WS_PARSE_E;
    else
        ret = wc_DhCheckPubKey(&ssh->handshake->privKey.dh, f, fSz);
    if (ret != 0) {
        /* Peer-driven reject; log at DEBUG like other peer-input rejections
         * so a remote peer cannot flood the error log. */
        WLOG(WS_LOG_DEBUG,
                "Peer DH public key out of range, %d", ret);
        ret = WS_CRYPTO_FAILED;
    }
    if (ret == 0) {
        PRIVATE_KEY_UNLOCK();
        ret = wc_DhAgree(&ssh->handshake->privKey.dh,
                         ssh->k, &ssh->kSz,
                         ssh->handshake->x, ssh->handshake->xSz,
                         f, fSz);
        PRIVATE_KEY_LOCK();
        if (ret != 0) {
            /* Local faults (RNG, HSM, memory) are logged at ERROR;
             * peer-driven rejects stay at DEBUG so a remote peer
             * cannot flood the error log. */
            WLOG(IsLocalCryptoFault(ret) ? WS_LOG_ERROR : WS_LOG_DEBUG,
                    "Generate DH shared secret failed, %d", ret);
            ret = WS_CRYPTO_FAILED;
        }
    }
    WS_FORCEZERO(ssh->handshake->x, ssh->handshake->xSz);
    wc_FreeDhKey(&ssh->handshake->privKey.dh);

    WLOG(WS_LOG_DEBUG, "Leaving KeyAgreeDh_client(), ret = %d", ret);
    return ret;
}
#else /* WOLFSSH_NO_DH */
{
    WOLFSSH_UNUSED(ssh);
    WOLFSSH_UNUSED(hashId);
    WOLFSSH_UNUSED(f);
    WOLFSSH_UNUSED(fSz);
    return WS_INVALID_ALGO_ID;
}
#endif /* WOLFSSH_NO_DH */


#if !defined(WOLFSSH_NO_ECDH) || \
    !defined(WOLFSSH_NO_NISTP256_MLKEM768_SHA256) || \
    !defined(WOLFSSH_NO_NISTP384_MLKEM1024_SHA384)
/* Import a peer's X9.63 ECC point on the expected curve and validate it before
 * deriving a shared secret. Shared by the plain and ML-KEM-hybrid ECDH paths on
 * client and server so the check cannot diverge; wc_ecc_check_key rejects
 * off-curve/degenerate points. Returns a wolfCrypt status (0 on success). */
static int EccCheckPeerKey(ecc_key* key, const byte* peer, word32 peerSz,
        int primeId, WC_RNG* rng)
{
    int ret;

    ret = wc_ecc_import_x963_ex(peer, peerSz, key, primeId);
#ifdef HAVE_WC_ECC_SET_RNG
    if (ret == 0)
        ret = wc_ecc_set_rng(key, rng);
#endif
    if (ret == 0)
        ret = wc_ecc_check_key(key);

    WOLFSSH_UNUSED(rng);
    return ret;
}
#endif


/* KeyAgreeEcdh_client
 * hashId - wolfCrypt hash type ID used
 * f - peer public key
 * fSz - peer public key size
 */
static int KeyAgreeEcdh_client(WOLFSSH* ssh, byte hashId,
        const byte* f, word32 fSz)
#ifndef WOLFSSH_NO_ECDH
{
    int ret = WS_SUCCESS;
    int primeId = ECC_CURVE_INVALID;
    int keyInited = 0;
    ecc_key *key_ptr = NULL;
    #ifndef WOLFSSH_SMALL_STACK
        ecc_key key_s;
    #endif

    WLOG(WS_LOG_DEBUG, "Entering KeyAgreeEcdh_client()");
    WOLFSSH_UNUSED(hashId);

    #ifdef WOLFSSH_SMALL_STACK
        key_ptr = (ecc_key*)WMALLOC(sizeof(ecc_key),
                ssh->ctx->heap, DYNTYPE_PRIVKEY);
        if (key_ptr == NULL) {
            ret = WS_MEMORY_E;
        }
    #else /* ! WOLFSSH_SMALL_STACK */
        key_ptr = &key_s;
    #endif /* WOLFSSH_SMALL_STACK */
    if (ret == 0) {
        ret = wc_ecc_init(key_ptr);
        if (ret == 0)
            keyInited = 1;
    }
    /* Enforce the negotiated curve on the peer point, matching the server. */
    if (ret == 0) {
        primeId = wcPrimeForId(ssh->handshake->kexId);
        if (primeId == ECC_CURVE_INVALID)
            ret = WS_INVALID_PRIME_CURVE;
    }
    if (ret == 0)
        ret = EccCheckPeerKey(key_ptr, f, fSz, primeId, ssh->rng);
    if (ret == 0) {
        PRIVATE_KEY_UNLOCK();
        ret = wc_ecc_shared_secret(&ssh->handshake->privKey.ecc,
                key_ptr, ssh->k, &ssh->kSz);
        PRIVATE_KEY_LOCK();
        if (ret != 0) {
            /* Local faults (RNG, HSM, memory) are logged at ERROR;
             * peer-driven rejects stay at DEBUG so a remote peer
             * cannot flood the error log. */
            WLOG(IsLocalCryptoFault(ret) ? WS_LOG_ERROR : WS_LOG_DEBUG,
                    "Generate ECC shared secret failed, %d", ret);
            ret = WS_CRYPTO_FAILED;
        }
    }
    if (keyInited)
        wc_ecc_free(key_ptr);
    #ifdef WOLFSSH_SMALL_STACK
    if (key_ptr) {
        WFREE(key_ptr, ssh->ctx->heap, DYNTYPE_PRIVKEY);
    }
    #endif
    wc_ecc_free(&ssh->handshake->privKey.ecc);

    WLOG(WS_LOG_DEBUG, "Leaving KeyAgreeEcdh_client(), ret = %d", ret);
    return ret;
}
#else /* WOLFSSH_NO_ECDH */
{
    WOLFSSH_UNUSED(ssh);
    WOLFSSH_UNUSED(hashId);
    WOLFSSH_UNUSED(f);
    WOLFSSH_UNUSED(fSz);
    return WS_INVALID_ALGO_ID;
}
#endif /* WOLFSSH_NO_ECDH */


/* KeyAgreeCurve25519_client
 * hashId - wolfCrypt hash type ID used
 * f - peer public key
 * fSz - peer public key size
 */
static int KeyAgreeCurve25519_client(WOLFSSH* ssh, byte hashId,
        const byte* f, word32 fSz)
#ifndef WOLFSSH_NO_CURVE25519_SHA256
{
    int ret;
    int pubInited = 0;
    curve25519_key pub;

    WLOG(WS_LOG_DEBUG, "Entering KeyAgreeCurve25519_client()");
    WOLFSSH_UNUSED(hashId);

    ret = wc_curve25519_init(&pub);
    if (ret == 0) {
        pubInited = 1;
        ret = wc_curve25519_check_public(f, fSz,
                EC25519_LITTLE_ENDIAN);
    }

    if (ret == 0) {
        ret = wc_curve25519_import_public_ex(f, fSz, &pub,
                EC25519_LITTLE_ENDIAN);
    }

    if (ret == 0) {
        PRIVATE_KEY_UNLOCK();
        ret = wc_curve25519_shared_secret_ex(
                  &ssh->handshake->privKey.curve25519, &pub,
                  ssh->k, &ssh->kSz, EC25519_LITTLE_ENDIAN);
        PRIVATE_KEY_LOCK();
        if (ret == 0) {
            ret = CheckCurve25519SharedSecret(ssh->k, ssh->kSz);
        }
        if (ret != 0) {
            /* Local faults (RNG, HSM, memory) are logged at ERROR;
             * peer-driven rejects stay at DEBUG so a remote peer
             * cannot flood the error log. */
            WLOG(IsLocalCryptoFault(ret) ? WS_LOG_ERROR : WS_LOG_DEBUG,
                    "Gen curve25519 shared secret failed, %d", ret);
            ret = WS_CRYPTO_FAILED;
        }
    }

    if (pubInited)
        wc_curve25519_free(&pub);
    wc_curve25519_free(&ssh->handshake->privKey.curve25519);

    WLOG(WS_LOG_DEBUG, "Leaving KeyAgreeCurve25519_client(), ret = %d", ret);
    return ret;
}
#else /* WOLFSSH_NO_CURVE25519_SHA256 */
{
    WOLFSSH_UNUSED(ssh);
    WOLFSSH_UNUSED(hashId);
    WOLFSSH_UNUSED(f);
    WOLFSSH_UNUSED(fSz);
    return WS_INVALID_ALGO_ID;
}
#endif /* WOLFSSH_NO_CURVE25519_SHA256 */


/* KeyAgreeEcdhMlKem_client
 * hashId - wolfCrypt hash type ID used
 * f - peer public key
 * fSz - peer public key size
 */
static int KeyAgreeEcdhMlKem_client(WOLFSSH* ssh, byte hashId,
        const byte* f, word32 fSz)
#if !defined(WOLFSSH_NO_NISTP256_MLKEM768_SHA256) || \
    !defined(WOLFSSH_NO_NISTP384_MLKEM1024_SHA384) || \
    !defined(WOLFSSH_NO_CURVE25519_MLKEM768_SHA256)
{
    int ret = WS_SUCCESS;
    byte sharedSecretHashSz = 0;
    byte *sharedSecretHash = NULL;
    MlKemKey kem;
    word32 length_ciphertext = 0;
    word32 length_sharedsecret = 0;
    word32 length_privatekey = 0;
    int mlKemType = WC_ML_KEM_768;
    byte kexId = ssh->handshake->kexId;

    WMEMSET(&kem, 0, sizeof(kem));
#if !defined(WOLFSSH_NO_NISTP256_MLKEM768_SHA256) || \
    !defined(WOLFSSH_NO_NISTP384_MLKEM1024_SHA384)
    ecc_key *key_ptr = NULL;
    int eccKeyInited = 0;
    #ifndef WOLFSSH_SMALL_STACK
        ecc_key key_s;
    #endif
#endif
#ifndef WOLFSSH_NO_CURVE25519_MLKEM768_SHA256
    curve25519_key *x25519_key_ptr = NULL;
    int x25519KeyInited = 0;
    #ifndef WOLFSSH_SMALL_STACK
        curve25519_key x25519_key_s;
    #endif
#endif

    WLOG(WS_LOG_DEBUG, "Entering KeyAgreeEcdhMlKem_client()");

    /* Determine ML-KEM type based on kexId */
#ifndef WOLFSSH_NO_NISTP384_MLKEM1024_SHA384
    if (kexId == ID_NISTP384_MLKEM1024_SHA384) {
        mlKemType = WC_ML_KEM_1024;
    }
#endif

    /* This is a hybrid of ECC (P-256, P-384 or Curve25519, per kexId) and a
     * post-quantum KEM.
     * In this case, it needs to generate the ECC shared secret and
     * decapsulate the ciphertext of the post-quantum KEM. */

    if (ret == 0) {
        ret = wc_MlKemKey_Init(&kem, mlKemType, ssh->ctx->heap, INVALID_DEVID);
    }

    if (ret == 0) {
        ret = wc_MlKemKey_CipherTextSize(&kem, &length_ciphertext);
    }

    if (ret == 0) {
        ret = wc_MlKemKey_SharedSecretSize(&kem, &length_sharedsecret);
    }

    if (ret == 0) {
        ret = wc_MlKemKey_PrivateKeySize(&kem, &length_privatekey);
    }

    if ((ret == 0) && (ssh->handshake->xSz < length_privatekey)) {
        ret = WS_BUFFER_E;
    }

    if ((ret == 0) && (fSz < length_ciphertext)) {
        ret = WS_BUFFER_E;
    }

    /* ssh->k holds the ML-KEM secret first, then the classical secret. */
    if ((ret == 0) && (ssh->kSz <= length_sharedsecret)) {
        ret = WS_BUFFER_E;
    }

#ifndef WOLFSSH_NO_CURVE25519_MLKEM768_SHA256
    if (kexId == ID_CURVE25519_MLKEM768_SHA256) {
        /* Handle Curve25519 variant */
    #ifdef WOLFSSH_SMALL_STACK
        x25519_key_ptr = (curve25519_key*)WMALLOC(sizeof(curve25519_key),
                ssh->ctx->heap, DYNTYPE_PRIVKEY);
        if (x25519_key_ptr == NULL) {
            ret = WS_MEMORY_E;
        }
    #else
        x25519_key_ptr = &x25519_key_s;
    #endif

        if (ret == 0) {
            ret = wc_curve25519_init(x25519_key_ptr);
            if (ret == 0)
                x25519KeyInited = 1;
        }
        if (ret == 0) {
            ret = wc_curve25519_check_public(f + length_ciphertext,
                    fSz - length_ciphertext, EC25519_LITTLE_ENDIAN);
        }
        if (ret == 0) {
            ret = wc_curve25519_import_public_ex(f + length_ciphertext,
                    fSz - length_ciphertext, x25519_key_ptr,
                    EC25519_LITTLE_ENDIAN);
        }
        if (ret == 0) {
            word32 tmp_kSz = ssh->kSz - length_sharedsecret;
            PRIVATE_KEY_UNLOCK();
            ret = wc_curve25519_shared_secret_ex(
                    &ssh->handshake->privKey.curve25519,
                    x25519_key_ptr, ssh->k + length_sharedsecret,
                    &tmp_kSz, EC25519_LITTLE_ENDIAN);
            PRIVATE_KEY_LOCK();
            ssh->kSz = length_sharedsecret + tmp_kSz;
            if (ret == 0) {
                ret = CheckCurve25519SharedSecret(
                        ssh->k + length_sharedsecret, tmp_kSz);
            }
        }
        if (x25519KeyInited)
            wc_curve25519_free(x25519_key_ptr);
    #ifdef WOLFSSH_SMALL_STACK
        if (x25519_key_ptr) {
            WFREE(x25519_key_ptr, ssh->ctx->heap, DYNTYPE_PRIVKEY);
        }
    #endif
        wc_curve25519_free(&ssh->handshake->privKey.curve25519);
    }
    else
#endif /* WOLFSSH_NO_CURVE25519_MLKEM768_SHA256 */
    {
#if !defined(WOLFSSH_NO_NISTP256_MLKEM768_SHA256) || \
    !defined(WOLFSSH_NO_NISTP384_MLKEM1024_SHA384)
        /* Handle ECC variants (P-256 or P-384) */
        int primeId = ECC_CURVE_INVALID;
    #ifdef WOLFSSH_SMALL_STACK
        key_ptr = (ecc_key*)WMALLOC(sizeof(ecc_key),
                ssh->ctx->heap, DYNTYPE_PRIVKEY);
        if (key_ptr == NULL) {
            ret = WS_MEMORY_E;
        }
    #else /* ! WOLFSSH_SMALL_STACK */
        key_ptr = &key_s;
    #endif /* WOLFSSH_SMALL_STACK */

        if (ret == 0) {
            ret = wc_ecc_init(key_ptr);
            if (ret == 0)
                eccKeyInited = 1;
        }
        if (ret == 0) {
            primeId = wcPrimeForId(kexId);
            if (primeId == ECC_CURVE_INVALID)
                ret = WS_INVALID_PRIME_CURVE;
        }
        /* Import and validate the peer ECC point via the shared helper, the
         * same path the plain KeyAgreeEcdh_client uses, so the off-curve
         * rejection cannot diverge between the plain and hybrid code. The ECC
         * point sits after the ML-KEM ciphertext in f. */
        if (ret == 0) {
            ret = EccCheckPeerKey(key_ptr, f + length_ciphertext,
                    fSz - length_ciphertext, primeId, ssh->rng);
        }

        if (ret == 0) {
            word32 tmp_kSz = ssh->kSz - length_sharedsecret;
            PRIVATE_KEY_UNLOCK();
            ret = wc_ecc_shared_secret(&ssh->handshake->privKey.ecc,
                                       key_ptr, ssh->k + length_sharedsecret,
                                       &tmp_kSz);
            PRIVATE_KEY_LOCK();
            ssh->kSz = length_sharedsecret + tmp_kSz;
        }
        if (eccKeyInited)
            wc_ecc_free(key_ptr);
    #ifdef WOLFSSH_SMALL_STACK
        if (key_ptr) {
            WFREE(key_ptr, ssh->ctx->heap, DYNTYPE_PRIVKEY);
        }
    #endif
        wc_ecc_free(&ssh->handshake->privKey.ecc);
#endif /* !WOLFSSH_NO_NISTP256_MLKEM768_SHA256 || !WOLFSSH_NO_NISTP384_MLKEM1024_SHA384 */
    }

    if (ret == 0) {
        ret = wc_MlKemKey_DecodePrivateKey(&kem, ssh->handshake->x,
                                           length_privatekey);
    }

    if (ret == 0) {
        ret = wc_MlKemKey_Decapsulate(&kem, ssh->k, f, length_ciphertext);
    }

    if (ret != 0) {
        ssh->kSz = 0;
        /* Local faults (RNG, HSM, memory) are logged at ERROR;
         * peer-driven rejects stay at DEBUG so a remote peer
         * cannot flood the error log. */
        WLOG(IsLocalCryptoFault(ret) ? WS_LOG_ERROR : WS_LOG_DEBUG,
             "Generate ECC and ML-KEM (decap) shared secret failed, %d",
             ret);
    }

    /* Zero the ML-KEM private key material in handshake->x now that
     * decapsulation is done, matching the DH path's post-use WS_FORCEZERO. */
    WS_FORCEZERO(ssh->handshake->x, ssh->handshake->xSz);
    wc_MlKemKey_Free(&kem);

    WS_FORCEZERO(ssh->handshake->x, ssh->handshake->xSz);

    /* Replace the concatenated shared secrets with the hash. That
     * will become the new shared secret. */
    if (ret == 0) {
        int digestSz;

        digestSz = wc_HashGetDigestSize((enum wc_HashType)hashId);
        if (digestSz <= 0) {
            ret = WS_INVALID_ALGO_ID;
        }
        else {
            sharedSecretHashSz = (byte)digestSz;
            sharedSecretHash = (byte *)WMALLOC(sharedSecretHashSz,
                                               ssh->ctx->heap,
                                               DYNTYPE_PRIVKEY);
            if (sharedSecretHash == NULL) {
                ret = WS_MEMORY_E;
            }
        }
    }

    if (ret == 0) {
        ret = wc_Hash((enum wc_HashType)hashId, ssh->k, ssh->kSz,
                      sharedSecretHash, sharedSecretHashSz);
    }

    if (ret == 0) {
        XMEMCPY(ssh->k, sharedSecretHash, sharedSecretHashSz);
        ssh->kSz = sharedSecretHashSz;
    }

    if (sharedSecretHash) {
        WS_FORCEZERO(sharedSecretHash, sharedSecretHashSz);
        WFREE(sharedSecretHash, ssh->ctx->heap, DYNTYPE_PRIVKEY);
    }

    WLOG(WS_LOG_DEBUG, "Leaving KeyAgreeEcdhMlKem_client(), ret = %d", ret);
    return ret;
}
#else /* All ML-KEM variants disabled */
{
    WOLFSSH_UNUSED(ssh);
    WOLFSSH_UNUSED(hashId);
    WOLFSSH_UNUSED(f);
    WOLFSSH_UNUSED(fSz);
    return WS_INVALID_ALGO_ID;
}
#endif /* ML-KEM variants */


#ifndef WOLFSSH_NO_SNTRUP761X25519_SHA512
/* RFC 9941: Q_C = pk || X25519 pub, Q_S = ct || X25519 pub, and
 * K = SHA-512(KEM secret || X25519 secret), encoded as a string. */
#define SNTRUP761X25519_QC_SZ \
    (WS_SNTRUP761_PUBLIC_KEY_SIZE + CURVE25519_KEYSIZE)
#define SNTRUP761X25519_QS_SZ \
    (WS_SNTRUP761_CIPHERTEXT_SIZE + CURVE25519_KEYSIZE)
#define SNTRUP761X25519_K_SZ \
    (WS_SNTRUP761_SHARED_SECRET_SIZE + CURVE25519_KEYSIZE)

/* Replaces the secrets in ssh->k with their hash. */
static int HashSntrup761X25519Secret(WOLFSSH* ssh, byte hashId)
{
    wc_HashAlg hash;
    enum wc_HashType hashType = (enum wc_HashType)hashId;
    byte digest[WC_MAX_DIGEST_SIZE];
    int digestSz;
    int ret;

    digestSz = wc_HashGetDigestSize(hashType);
    if (digestSz <= 0 || digestSz > (int)sizeof(digest))
        return WS_INVALID_ALGO_ID;

    ret = wc_HashInit(&hash, hashType);
    if (ret == 0) {
        ret = wc_HashUpdate(&hash, hashType, ssh->k, ssh->kSz);
        if (ret == 0)
            ret = wc_HashFinal(&hash, hashType, digest);
        wc_HashFree(&hash, hashType);
    }
    WS_FORCEZERO(&hash, sizeof(hash));
    if (ret == 0) {
        WMEMCPY(ssh->k, digest, (word32)digestSz);
        ssh->kSz = (word32)digestSz;
    }
    else {
        ret = WS_CRYPTO_FAILED;
    }
    WS_FORCEZERO(digest, sizeof(digest));
    return ret;
}
#endif /* !WOLFSSH_NO_SNTRUP761X25519_SHA512 */


/* KeyAgreeSntrup761X25519_client
 * hashId - wolfCrypt hash type ID used
 * f - peer KEX value Q_S
 * fSz - size of f
 */
static int KeyAgreeSntrup761X25519_client(WOLFSSH* ssh, byte hashId,
        const byte* f, word32 fSz)
#ifndef WOLFSSH_NO_SNTRUP761X25519_SHA512
{
    int ret = WS_SUCCESS;
    int pubInited = 0;
    word32 xSz = CURVE25519_KEYSIZE;
    curve25519_key* pub = NULL;
#ifndef WOLFSSH_SMALL_STACK
    curve25519_key pub_s;
#endif

    WLOG(WS_LOG_DEBUG, "Entering KeyAgreeSntrup761X25519_client()");

    /* RFC 9941 sec. 3: abort on a Q_S of any other length. */
    if (fSz != SNTRUP761X25519_QS_SZ) {
        WLOG(WS_LOG_DEBUG, "Bad sntrup761x25519 Q_S size %u", fSz);
        ret = WS_CRYPTO_FAILED;
    }
    if (ret == WS_SUCCESS
            && (ssh->handshake->xSz != WS_SNTRUP761_SECRET_KEY_SIZE
                || ssh->kSz < SNTRUP761X25519_K_SZ)) {
        ret = WS_BUFFER_E;
    }

    if (ret == WS_SUCCESS) {
    #ifdef WOLFSSH_SMALL_STACK
        pub = (curve25519_key*)WMALLOC(sizeof(curve25519_key),
                ssh->ctx->heap, DYNTYPE_PUBKEY);
        if (pub == NULL)
            ret = WS_MEMORY_E;
    #else
        pub = &pub_s;
    #endif
    }
    if (ret == WS_SUCCESS) {
        ret = wc_curve25519_init_ex(pub, ssh->ctx->heap, INVALID_DEVID);
        if (ret == 0)
            pubInited = 1;
    }
    /* k = KEM secret || X25519 secret */
    if (ret == 0) {
        ret = wc_curve25519_check_public(f + WS_SNTRUP761_CIPHERTEXT_SIZE,
                CURVE25519_KEYSIZE, EC25519_LITTLE_ENDIAN);
    }
    if (ret == 0) {
        ret = wc_curve25519_import_public_ex(
                f + WS_SNTRUP761_CIPHERTEXT_SIZE, CURVE25519_KEYSIZE,
                pub, EC25519_LITTLE_ENDIAN);
    }
    if (ret == 0) {
        PRIVATE_KEY_UNLOCK();
        ret = wc_curve25519_shared_secret_ex(
                &ssh->handshake->privKey.curve25519, pub,
                ssh->k + WS_SNTRUP761_SHARED_SECRET_SIZE, &xSz,
                EC25519_LITTLE_ENDIAN);
        PRIVATE_KEY_LOCK();
    }
    if (ret == 0) {
        ret = CheckCurve25519SharedSecret(
                ssh->k + WS_SNTRUP761_SHARED_SECRET_SIZE, xSz);
    }
    if (ret == 0) {
        ret = wsSntrup761_Decapsulate(ssh->k, f, ssh->handshake->x,
                ssh->ctx->heap);
    }
    if (ret == 0) {
        ssh->kSz = SNTRUP761X25519_K_SZ;
        ret = HashSntrup761X25519Secret(ssh, hashId);
    }

    if (ret != WS_SUCCESS) {
        /* Local faults (RNG, HSM, memory) are logged at ERROR;
         * peer-driven rejects stay at DEBUG so a remote peer
         * cannot flood the error log. */
        WLOG(IsLocalCryptoFault(ret) ? WS_LOG_ERROR : WS_LOG_DEBUG,
                "Gen sntrup761x25519 shared secret failed, %d", ret);
        if (ret != WS_MEMORY_E && ret != WS_BUFFER_E)
            ret = WS_CRYPTO_FAILED;
        WS_FORCEZERO(ssh->k, ssh->kSz);
        ssh->kSz = 0;
    }

    if (pubInited)
        wc_curve25519_free(pub);
#ifdef WOLFSSH_SMALL_STACK
    if (pub != NULL)
        WFREE(pub, ssh->ctx->heap, DYNTYPE_PUBKEY);
#endif
    wc_curve25519_free(&ssh->handshake->privKey.curve25519);
    WS_FORCEZERO(ssh->handshake->x, ssh->handshake->xSz);

    WLOG(WS_LOG_DEBUG, "Leaving KeyAgreeSntrup761X25519_client(), ret = %d",
            ret);
    return ret;
}
#else /* WOLFSSH_NO_SNTRUP761X25519_SHA512 */
{
    WOLFSSH_UNUSED(ssh);
    WOLFSSH_UNUSED(hashId);
    WOLFSSH_UNUSED(f);
    WOLFSSH_UNUSED(fSz);
    return WS_INVALID_ALGO_ID;
}
#endif /* WOLFSSH_NO_SNTRUP761X25519_SHA512 */


/* KeyAgree_client
 * hashId - wolfCrypt hash type ID used
 * f - peer public key
 * fSz - peer public key size
 */
static int KeyAgree_client(WOLFSSH* ssh, byte hashId, const byte* f, word32 fSz)
{
    int ret;

    /* reset size here because a previous shared secret could
     * potentially be smaller by a byte than usual and cause buffer
     * issues with re-key */
    ssh->kSz = MAX_KEX_KEY_SZ;

    if (ssh->handshake->useDh) {
        ret = KeyAgreeDh_client(ssh, hashId, f, fSz);
    }
    /* A hybrid also sets its classical flag, so check hybrids first. */
    else if (ssh->handshake->useMlKem) {
        ret = KeyAgreeEcdhMlKem_client(ssh, hashId, f, fSz);
    }
    else if (ssh->handshake->useSntrup) {
        ret = KeyAgreeSntrup761X25519_client(ssh, hashId, f, fSz);
    }
    else if (ssh->handshake->useEcdh) {
        ret = KeyAgreeEcdh_client(ssh, hashId, f, fSz);
    }
    else if (ssh->handshake->useCurve25519) {
        ret = KeyAgreeCurve25519_client(ssh, hashId, f, fSz);
    }
    else {
        ret = WS_INVALID_ALGO_ID;
    }
    return ret;
}


static INLINE byte SigTypeForId(byte id);


static int DoKexDhReply(WOLFSSH* ssh, byte* buf, word32 len, word32* idx)
{
    struct wolfSSH_sigKeyBlock *sigKeyBlock_ptr = NULL;
    wc_HashAlg* hash = NULL;
    byte* pubKey = NULL;
    byte* f = NULL;
    byte* sig;
    word32 pubKeySz;
    word32 fSz;
    word32 sigSz;
    word32 begin;
    int ret = WS_SUCCESS;
    enum wc_HashType hashId;
    byte scratchLen[LENGTH_SZ];
    byte kPad = 0;
#ifdef WOLFSSH_AGENT
    const byte* kexSig = NULL;
    word32 kexSigSz = 0;
    byte firstKex = 0;
#endif

    WLOG(WS_LOG_DEBUG, "Entering DoKexDhReply()");

    if (ssh == NULL || ssh->handshake == NULL || buf == NULL ||
            len == 0 || idx == NULL) {
        ret = WS_BAD_ARGUMENT;
        WLOG(WS_LOG_DEBUG, "Leaving DoKexDhReply(), ret = %d", ret);
        return ret;
    }

    if (ret == WS_SUCCESS && len < LENGTH_SZ*2 + *idx) {
        ret = WS_BUFFER_E;
    }

    if (ret == WS_SUCCESS) {
        /* Walk the host key, f, and signature so the end is checked before
         * the host key callback. The parse below reports a bad length. */
        begin = *idx;
        if (GetSkip(buf, len, &begin) == WS_SUCCESS
                && GetSkip(buf, len, &begin) == WS_SUCCESS
                && GetSkip(buf, len, &begin) == WS_SUCCESS) {
            ret = CheckMsgEnd(ssh, len, begin);
        }
    }

    if (ret == WS_SUCCESS) {
        begin = *idx;
        ret = GetUint32(&pubKeySz, buf, len, &begin);
        if (ret == WS_SUCCESS && (pubKeySz > len - LENGTH_SZ - begin )) {
            ret = WS_BUFFER_E;
        }
    }

    if (ret == WS_SUCCESS) {
        pubKey = buf + begin;
        if (ssh->ctx->publicKeyCheckCb != NULL) {
            WLOG(WS_LOG_DEBUG, "DKDR: Calling the public key check callback");
            ret = ssh->ctx->publicKeyCheckCb(pubKey, pubKeySz,
                    ssh->publicKeyCheckCtx);
            if (ret == 0) {
                WLOG(WS_LOG_DEBUG, "DKDR: public key accepted");
                ret = WS_SUCCESS;
            }
            else {
                WLOG(WS_LOG_DEBUG, "DKDR: public key rejected");
                ret = WS_PUBKEY_REJECTED_E;
            }
        }
        else {
            WLOG(WS_LOG_DEBUG, "DKDR: no public key check callback, rejected");
            ret = WS_PUBKEY_REJECTED_E;
        }
    }

    hash = &ssh->handshake->kexHash;
    hashId = (enum wc_HashType)ssh->handshake->kexHashId;

    if (ret == WS_SUCCESS) {
        /* Hash in the raw public key blob from the server including its
         * length which is at LENGTH_SZ offset ahead of pubKey. */
        ret = HashUpdate(hash, hashId,
                pubKey - LENGTH_SZ, pubKeySz + LENGTH_SZ);
    }

    if (ret == WS_SUCCESS)
        begin += pubKeySz;

#ifndef WOLFSSH_NO_DH_GEX_SHA256
    /* If using DH-GEX include the GEX specific values. */
    if (ret == WS_SUCCESS && ssh->handshake->kexId == ID_DH_GEX_SHA256) {
        byte primeGroupPad = 0, generatorPad = 0;

        if (ssh->handshake->primeGroup == NULL ||
                ssh->handshake->generator == NULL) {
            WLOG(WS_LOG_DEBUG,
                    "DKDR: trying GEX without generator or prime group");
            ret = WS_BAD_ARGUMENT;
        }

        /* Hash in the client's requested minimum key size. */
        if (ret == 0) {
            c32toa(ssh->handshake->dhGexMinSz, scratchLen);
            ret = HashUpdate(hash, hashId, scratchLen, LENGTH_SZ);
        }
        /* Hash in the client's requested preferred key size. */
        if (ret == 0) {
            c32toa(ssh->handshake->dhGexPreferredSz, scratchLen);
            ret = HashUpdate(hash, hashId, scratchLen, LENGTH_SZ);
        }
        /* Hash in the client's requested maximum key size. */
        if (ret == 0) {
            c32toa(ssh->handshake->dhGexMaxSz, scratchLen);
            ret = HashUpdate(hash, hashId, scratchLen, LENGTH_SZ);
        }
        /* Add a pad byte if the mpint has the MSB set. */
        if (ret == 0) {
            if (ssh->handshake->primeGroup != NULL &&
                    ssh->handshake->primeGroup[0] & 0x80)
                primeGroupPad = 1;

            /* Hash in the length of the GEX prime group. */
            c32toa(ssh->handshake->primeGroupSz + primeGroupPad,
                   scratchLen);
            ret = HashUpdate(hash, hashId, scratchLen, LENGTH_SZ);
        }
        /* Hash in the pad byte for the GEX prime group. */
        if (ret == 0) {
            if (primeGroupPad) {
                scratchLen[0] = 0;
                ret = HashUpdate(hash, hashId, scratchLen, 1);
            }
        }
        /* Hash in the GEX prime group. */
        if (ret == 0)
            ret  = HashUpdate(hash, hashId,
                    ssh->handshake->primeGroup, ssh->handshake->primeGroupSz);
        /* Add a pad byte if the mpint has the MSB set. */
        if (ret == 0) {
            if (ssh->handshake->generator[0] & 0x80)
                generatorPad = 1;

            /* Hash in the length of the GEX generator. */
            c32toa(ssh->handshake->generatorSz + generatorPad, scratchLen);
            ret = HashUpdate(hash, hashId, scratchLen, LENGTH_SZ);
        }
        /* Hash in the pad byte for the GEX generator. */
        if (ret == 0) {
            if (generatorPad) {
                scratchLen[0] = 0;
                ret = HashUpdate(hash, hashId, scratchLen, 1);
            }
        }
        /* Hash in the GEX generator. */
        if (ret == 0)
            ret = HashUpdate(hash, hashId,
                    ssh->handshake->generator, ssh->handshake->generatorSz);
    }
#endif

    /* Hash in the size of the client's DH e-value (ECDH Q-value). */
    if (ret == 0) {
        c32toa(ssh->handshake->eSz, scratchLen);
        ret = HashUpdate(hash, hashId, scratchLen, LENGTH_SZ);
    }
    /* Hash in the client's DH e-value (ECDH Q-value). */
    if (ret == 0)
        ret = HashUpdate(hash, hashId,
                ssh->handshake->e, ssh->handshake->eSz);

    /* Get and hash in the server's DH f-value (ECDH Q-value) */
    if (ret == WS_SUCCESS) {
        f = buf + begin;
        ret = GetUint32(&fSz, buf, len, &begin);
    }

    if (ret == WS_SUCCESS) {
        if (fSz > len - begin) {
            WLOG(WS_LOG_DEBUG, "F size would result in error");
            ret = WS_PARSE_E;
        }
    }

    if (ret == WS_SUCCESS) {
        ret = HashUpdate(hash, hashId, f, fSz + LENGTH_SZ);
    }

    if (ret == WS_SUCCESS) {
        f = buf + begin;
        begin += fSz;
        ret = GetUint32(&sigSz, buf, len, &begin);
    }

    if (ret == WS_SUCCESS) {
        if (sigSz > len - begin) {
            WLOG(WS_LOG_DEBUG, "Signature size would result in error 1");
            ret = WS_PARSE_E;
        }
    }

    if (ret == WS_SUCCESS) {
        sigKeyBlock_ptr = (struct wolfSSH_sigKeyBlock*)WMALLOC(
                sizeof(struct wolfSSH_sigKeyBlock), ssh->ctx->heap,
                DYNTYPE_PRIVKEY);
        if (sigKeyBlock_ptr == NULL) {
            ret = WS_MEMORY_E;
        }
    }

    if (ret == WS_SUCCESS) {
        WMEMSET(sigKeyBlock_ptr, 0, sizeof(*sigKeyBlock_ptr));
        sig = buf + begin;
        begin += sigSz;
        *idx = begin;
#ifdef WOLFSSH_AGENT
        /* The verify narrows sig. */
        kexSig = sig;
        kexSigSz = sigSz;
#endif

        ret = ParsePubKey(ssh, sigKeyBlock_ptr, pubKey, pubKeySz);
        /* Generate and hash in the shared secret */
        if (ret == WS_SUCCESS) {
            ret = KeyAgree_client(ssh, hashId, f, fSz);
        }

        /* Hash in the shared secret K. */
        if (ret == WS_SUCCESS) {
            if (!WS_KEX_HYBRID(ssh->handshake)) {
                ret = CreateMpint(ssh->k, &ssh->kSz, &kPad);
            }
        }

        if (ret == 0) {
            ret = HashMpintHeader(hash, hashId, ssh->kSz, kPad);
        }

        if (ret == 0) {
            ret = HashUpdate(hash, hashId, ssh->k, ssh->kSz);
        }

        /* Save the exchange hash value H, and session ID. */
        if (ret == 0) {
            ret = wc_HashFinal(hash, hashId, ssh->h);
            wc_HashFree(hash, hashId);
            WS_FORCEZERO(hash, sizeof(*hash));
            ssh->handshake->kexHashId = WC_HASH_TYPE_NONE;
        }

        if (ret == 0) {
            ssh->hSz = wc_HashGetDigestSize(hashId);
            if (ssh->sessionIdSz == 0) {
                WMEMCPY(ssh->sessionId, ssh->h, ssh->hSz);
                ssh->sessionIdSz = ssh->hSz;
            #ifdef WOLFSSH_AGENT
                firstKex = 1;
            #endif
            }
        }

        if (ret != WS_SUCCESS)
            ret = WS_CRYPTO_FAILED;

        /* Verify h with the server's public key. */
        if (ret == WS_SUCCESS) {
            const char* expectedSigName =
                    IdToName(SigTypeForId(ssh->handshake->pubKeyId));
            word32 expectedSigNameSz = (word32)WSTRLEN(expectedSigName);
            const byte* sigName = NULL;
            word32 sigNameSz = 0;
            word32 sigBlobSz = 0;

            begin = 0;
            ret = GetStringRef(&sigNameSz, &sigName, sig, sigSz, &begin);
            if (ret == WS_SUCCESS) {
                /* expectedSigName is never empty, so a null sigName fails
                 * on size first. */
                if (sigNameSz != expectedSigNameSz ||
                        WMEMCMP(sigName, expectedSigName, sigNameSz) != 0) {
                    WLOG(WS_LOG_DEBUG,
                            "signature name %.*s did not match negotiated %s",
                            (int)sigNameSz,
                            (sigName != NULL) ? (const char*)sigName : "",
                            expectedSigName);
                    ret = WS_PARSE_E;
                }
            }
            if (ret == WS_SUCCESS) {
                /* GetSize leaves begin at the blob, and sig non-null when
                 * the blob is empty. */
                ret = GetSize(&sigBlobSz, sig, sigSz, &begin);
            }
            if (ret == WS_SUCCESS) {
                sig = sig + begin;
                sigSz = sigBlobSz;

                if (sigKeyBlock_ptr->useRsa) {
#ifndef WOLFSSH_NO_RSA
                    enum wc_HashType rsaHashId =
                            HashForId(ssh->handshake->pubKeyId);
                    int encDigestSz = 0;
                    int digestSz = wc_HashGetDigestSize(rsaHashId);
#ifdef WOLFSSH_SMALL_STACK
                    byte* digest = NULL;
                    byte* encDigest = NULL;
#else
                    byte digest[WC_MAX_DIGEST_SIZE];
                    byte encDigest[MAX_ENCODED_SIG_SZ];
#endif

                    if (sigSz < MIN_RSA_SIG_SZ) {
                        WLOG(WS_LOG_DEBUG, "Provided signature is too small.");
                        ret = WS_RSA_E;
                    }

                    if (ret == WS_SUCCESS && (digestSz <= 0
                            || digestSz > WC_MAX_DIGEST_SIZE)) {
                        ret = WS_INVALID_ALGO_ID;
                    }

#ifdef WOLFSSH_SMALL_STACK
                    if (ret == WS_SUCCESS) {
                        digest = (byte*)WMALLOC(WC_MAX_DIGEST_SIZE,
                                ssh->ctx->heap, DYNTYPE_BUFFER);
                        encDigest = (byte*)WMALLOC(MAX_ENCODED_SIG_SZ,
                                ssh->ctx->heap, DYNTYPE_BUFFER);
                        if (digest == NULL || encDigest == NULL)
                            ret = WS_MEMORY_E;
                    }
#endif

                    if (ret == WS_SUCCESS) {
                        ret = wc_Hash(rsaHashId, ssh->h, ssh->hSz,
                                digest, (word32)digestSz);
                        if (ret != 0)
                            ret = WS_CRYPTO_FAILED;
                    }

                    if (ret == WS_SUCCESS) {
                        encDigestSz = wc_EncodeSignature(encDigest, digest,
                                (word32)digestSz, wc_HashGetOID(rsaHashId));
                        if (encDigestSz <= 0)
                            ret = WS_CRYPTO_FAILED;
                    }

                    if (ret == WS_SUCCESS) {
                        ret = wolfSSH_RsaVerify(sig, sigSz, encDigest,
                                (word32)encDigestSz,
                                &sigKeyBlock_ptr->sk.rsa.key,
                                ssh->ctx->heap, "DoKexDhReply");
                    }

#ifdef WOLFSSH_SMALL_STACK
                    if (digest != NULL) {
                        WS_FORCEZERO(digest, WC_MAX_DIGEST_SIZE);
                        WFREE(digest, ssh->ctx->heap, DYNTYPE_BUFFER);
                    }
                    if (encDigest != NULL) {
                        WS_FORCEZERO(encDigest, MAX_ENCODED_SIG_SZ);
                        WFREE(encDigest, ssh->ctx->heap, DYNTYPE_BUFFER);
                    }
#else
                    WS_FORCEZERO(digest, sizeof(digest));
                    WS_FORCEZERO(encDigest, sizeof(encDigest));
#endif
#endif
                }
                else if (sigKeyBlock_ptr->useEcc) {
#ifndef WOLFSSH_NO_ECDSA
                    const byte* r;
                    const byte* s;
                    word32 rSz, sSz, asnSigSz;
                    byte asnSig[256];

                    begin = 0;
                    asnSigSz = (word32)sizeof(asnSig);
                    XMEMSET(asnSig, 0, asnSigSz);

                    ret = GetStringRef(&rSz, &r, sig, sigSz, &begin);
                    if (ret == WS_SUCCESS)
                        ret = GetStringRef(&sSz, &s, sig, sigSz, &begin);

                    if (ret == WS_SUCCESS)
                        ret = wc_ecc_rs_raw_to_sig(r, rSz, s, sSz,
                                asnSig, &asnSigSz);

                    if (ret == WS_SUCCESS) {
                        ret = wc_SignatureVerify(
                                HashForId(ssh->handshake->pubKeyId),
                                WC_SIGNATURE_TYPE_ECC,
                                ssh->h, ssh->hSz, asnSig, asnSigSz,
                                &sigKeyBlock_ptr->sk, sigKeyBlock_ptr->keySz);
                        if (ret != 0) {
                            WLOG(WS_LOG_DEBUG,
                                "DoKexDhReply: Signature Verify fail (%d)",
                                ret);
                            ret = WS_ECC_E;
                        }
                    }
#endif
                }
                else if (sigKeyBlock_ptr->useEd25519) {
#ifndef WOLFSSH_NO_ED25519
                    int res = 0;

                    ret = wc_ed25519_verify_msg(sig, sigSz,
                            ssh->h, ssh->hSz, &res,
                            &sigKeyBlock_ptr->sk.ed25519.key);
                    if (ret != 0 || res != 1) {
                        WLOG(WS_LOG_DEBUG,
                            "DoKexDhReply: Signature Verify fail (%d)",
                            ret);
                        ret = WS_ED25519_E;
                    }
#endif /* WOLFSSH_NO_ED25519 */
                }
                else if (sigKeyBlock_ptr->useMlDsa) {
#ifndef WOLFSSH_NO_MLDSA
                    int res = 0;
                    ret = wc_MlDsaKey_VerifyCtx(&sigKeyBlock_ptr->sk.mldsa.key,
                            sig, sigSz, NULL, 0, ssh->h, ssh->hSz, &res);
                    if (ret != 0 || res != 1) {
                        WLOG(WS_LOG_DEBUG,
                            "DoKexDhReply: ML-DSA Signature Verify fail (%d)",
                            ret);
                        ret = WS_MLDSA_E;
                    }
#endif /* WOLFSSH_NO_MLDSA */
                }
#ifndef WOLFSSH_NO_MLDSA
                else if (sigKeyBlock_ptr->useMlDsaComposite) {
                    ret = VerifyMlDsaComposite(sigKeyBlock_ptr->pubKeyId,
                            ssh->ctx->heap,
                            &sigKeyBlock_ptr->sk.mldsa_composite.base.mldsa,
                            &sigKeyBlock_ptr->sk.mldsa_composite.base.trad,
                            sig, sigSz, ssh->h, ssh->hSz);
                    if (ret != WS_SUCCESS) {
                        WLOG(WS_LOG_DEBUG,
                            "DoKexDhReply: ML-DSA Composite Signature "
                            "Verify fail (%d)", ret);
                    }
                }
#endif
                else {
                    ret = WS_INVALID_ALGO_ID;
                }
            }
        }
        FreePubKey(sigKeyBlock_ptr);
    }

#ifdef WOLFSSH_AGENT
    /* For binding the agent to the session */
    if (ret == WS_SUCCESS && firstKex) {
        ret = wolfSSH_AGENT_SaveSessionBind(ssh, pubKey, pubKeySz,
                kexSig, kexSigSz);
    }
#endif

    if (ret == WS_SUCCESS) {
        /* If we aren't using a hybrid KEM, use padding. */
        ret = GenerateKeys(ssh, hashId, !WS_KEX_HYBRID(ssh->handshake));
    }

    if (ret == WS_SUCCESS) {
        ssh->handshake->expectMsgId = MSGID_NEWKEYS;
        WLOG_EXPECT_MSGID(ssh->handshake->expectMsgId);
        ret = SendNewKeys(ssh);
    }

    /* K is only needed to derive the keys. Wipe all of it, success or not. */
    WS_FORCEZERO(ssh->k, sizeof(ssh->k));
    ssh->kSz = 0;

    if (sigKeyBlock_ptr)
        WFREE(sigKeyBlock_ptr, ssh->ctx->heap, DYNTYPE_PRIVKEY);
    /* RFC 4253 11.1: WS_PUBKEY_REJECTED_E here is only the host key check,
     * which is server authentication, so it gets its own reason. */
    if (ret == WS_CRYPTO_FAILED) {
        (void)SendDisconnect(ssh, WOLFSSH_DISCONNECT_KEY_EXCHANGE_FAILED);
    }
    else if (ret == WS_PUBKEY_REJECTED_E) {
        (void)SendDisconnect(ssh,
                WOLFSSH_DISCONNECT_HOST_KEY_NOT_VERIFIABLE);
    }
    WLOG(WS_LOG_DEBUG, "Leaving DoKexDhReply(), ret = %d", ret);
    return ret;
}


/* Returns amount bytes of receive-window credit to the peer, folding in credit
 * already parked on the channel. Credit that cannot reach the transport is
 * parked, not dropped: no WINDOW_ADJUST may be sent mid-rekey (RFC 4253 section
 * 7.1) or after a disconnect (section 11.1), an unbundled packet queued
 * nothing, and a socket error can discard what was bundled. Credit that reached
 * the output buffer counts as delivered. */
int ChannelCreditWindow(WOLFSSH* ssh, WOLFSSH_CHANNEL* channel, word32 amount)
{
    word32 total;
    int ret;
    byte bundled = 0;

    if (ssh == NULL || channel == NULL)
        return WS_BAD_ARGUMENT;

    if (amount > UINT32_MAX - channel->pendingWindowAdjust) {
        WLOG(WS_LOG_ERROR, "pending window adjust would overflow");
        return WS_OVERFLOW_E;
    }

    total = channel->pendingWindowAdjust + amount;
    if (total == 0)
        return WS_SUCCESS;

    /* A channel the peer closed is only kept for its unread data: no message
     * may follow the close (RFC 4254 section 5.3), and no more data comes, so
     * the credit is dropped. */
    if (channel->closeRxd) {
        channel->pendingWindowAdjust = 0;
        return WS_SUCCESS;
    }

    /* The reads that drain what arrived before a disconnect still credit the
     * window locally, but the session is over and nothing more may go out.
     * Park the credit so the read reports its bytes, not a send failure. */
    if (ssh->isKeying || ssh->disconnected) {
        channel->pendingWindowAdjust = total;
        return WS_SUCCESS;
    }

    channel->pendingWindowAdjust = 0;
    ret = SendChannelWindowAdjust(ssh, channel->channel, total, &bundled);

    /* Keep the credit owed only if it never reached the transport. Once bundled
     * it sits in the output buffer for a later flush, so re-parking after a
     * short write (WS_WANT_WRITE) would send it twice and inflate the peer's
     * window. WS_SOCKET_ERROR_E is the exception: wolfSSH_SendPacket() can
     * discard what it bundled, so it stays owed. */
    if (!bundled || ret == WS_SOCKET_ERROR_E) {
        channel->pendingWindowAdjust = total;
        WLOG(WS_LOG_ERROR,
             "ChannelCreditWindow: window adjust send failed (%d) for "
             "channel %u; %u bytes of credit parked for retry",
             ret, channel->channel, total);
    }

    return ret;
}


/* Flush receive-window credit parked on the channels. Called when keying
 * completes. */
static int SendPendingChannelWindowAdjust(WOLFSSH* ssh)
{
    WOLFSSH_CHANNEL* cur;
    int savedError;
    int ret = WS_SUCCESS;

    if (ssh == NULL)
        return WS_BAD_ARGUMENT;

    /* Still mid-KEX: leave the credit parked until both sides finish. */
    if (ssh->isKeying)
        return WS_SUCCESS;

    /* ssh->error is restored only when every channel flushed cleanly, so a
     * back-pressured or broken transport is not hidden by this incidental
     * flush. Keep going after a failure: the other channels are independent. */
    savedError = ssh->error;

    for (cur = ssh->channelList; cur != NULL; cur = cur->next) {
        if (cur->pendingWindowAdjust != 0) {
            int adjustResult = ChannelCreditWindow(ssh, cur, 0);

            if (adjustResult != WS_SUCCESS && ret == WS_SUCCESS)
                ret = adjustResult;
        }
    }

    if (ret == WS_SUCCESS)
        ssh->error = savedError;
    else
        ssh->error = ret;

    return ret;
}


static int DoNewKeys(WOLFSSH* ssh, byte* buf, word32 len, word32* idx)
{
    int ret = WS_SUCCESS;

    WOLFSSH_UNUSED(buf);
    WOLFSSH_UNUSED(idx);

    /* RFC 4253 7.3: SSH_MSG_NEWKEYS has no payload. */
    if (ssh == NULL || ssh->handshake == NULL || len != 0)
        ret = WS_BAD_ARGUMENT;

    if (ret == WS_SUCCESS) {
        if (ssh->isKeying & WOLFSSH_SELF_IS_KEYING) {
            WLOG(WS_LOG_ERROR, "Keying failed");
            ret = WS_INVALID_STATE_E;
        }
    }

    if (ret == WS_SUCCESS) {
        ssh->peerEncryptId = ssh->handshake->peerEncryptId;
        ssh->peerMacId = ssh->handshake->peerMacId;
        ssh->peerBlockSz = ssh->handshake->peerBlockSz;
        ssh->peerMacSz = ssh->handshake->peerMacSz;
        ssh->peerAeadMode = ssh->handshake->peerAeadMode;
        WMEMCPY(&ssh->peerKeys, &ssh->handshake->peerKeys, sizeof(Keys));
#ifdef WOLFSSH_ALLOW_NONE_CIPHER
        ssh->noneCipherIn = (ssh->peerEncryptId == ID_NONE);
#endif

        ret = CipherSetKey(&ssh->decryptCipher,
                ssh->peerEncryptId, 0, ssh->peerKeys.iv,
                ssh->peerKeys.encKey, ssh->peerKeys.encKeySz,
                ssh->ctx->heap);
    }

    if (ret == WS_SUCCESS) {
        ssh->rxCount = 0;
        ssh->rxMsgCount = 0;
        ssh->highwaterFlag = 0;
        ssh->msgHighwaterFlag = 0;

        /* Clear peer is keying flag */
        ssh->isKeying &= ~WOLFSSH_PEER_IS_KEYING;
        HandshakeInfoFree(ssh->handshake, ssh->ctx->heap);
        ssh->handshake = NULL;
        /* If this was the last keying flag to clear, flush any window credit
         * that was deferred during the rekey (RFC 4253 section 7.1). */
        ret = SendPendingChannelWindowAdjust(ssh);
        WLOG(WS_LOG_DEBUG, "Keying completed");
        if (ssh->ctx->keyingCompletionCb)
            ssh->ctx->keyingCompletionCb(ssh->keyingCompletionCtx);
    }

    return ret;
}


#ifdef WOLFSSH_NO_DH_GEX_SHA256
/* Without GEX, a KEXDH_GEX_REQUEST is only the guessed packet of a client
 * that listed GEX first; skip that one and refuse any other. */
static int DoKexDhGexRequest(WOLFSSH* ssh,
                             byte* buf, word32 len, word32* idx)
{
    if (ssh == NULL || ssh->handshake == NULL || buf == NULL || len == 0 ||
            idx == NULL)
        return WS_BAD_ARGUMENT;

    if (SkipGuessedKexMsg(ssh, "client's KEXDH_GEX_REQUEST message",
            len, idx))
        return WS_SUCCESS;

    WLOG(WS_LOG_DEBUG, "KEXDH_GEX_REQUEST without GEX support");
    return WS_MSGID_NOT_ALLOWED_E;
}
#endif /* WOLFSSH_NO_DH_GEX_SHA256 */


#ifndef WOLFSSH_NO_DH_GEX_SHA256
static int DoKexDhGexRequest(WOLFSSH* ssh,
                             byte* buf, word32 len, word32* idx)
{
    word32 begin;
    int ret = WS_SUCCESS;

    if (ssh == NULL || ssh->handshake == NULL || buf == NULL || len == 0 ||
            idx == NULL)
        ret = WS_BAD_ARGUMENT;

    if (ret == WS_SUCCESS) {
        if (SkipGuessedKexMsg(ssh, "client's KEXDH_GEX_REQUEST message",
                len, idx))
            return WS_SUCCESS;

        begin = *idx;
        ret = GetUint32(&ssh->handshake->dhGexMinSz, buf, len, &begin);
    }

    if (ret == WS_SUCCESS) {
        ret = GetUint32(&ssh->handshake->dhGexPreferredSz, buf, len, &begin);
    }

    if (ret == WS_SUCCESS) {
        ret = GetUint32(&ssh->handshake->dhGexMaxSz, buf, len, &begin);
    }

    if (ret == WS_SUCCESS)
        ret = CheckMsgEnd(ssh, len, begin);

    if (ret == WS_SUCCESS) {
        WLOG(WS_LOG_INFO, "  min = %u, preferred = %u, max = %u",
                ssh->handshake->dhGexMinSz,
                ssh->handshake->dhGexPreferredSz,
                ssh->handshake->dhGexMaxSz);
        *idx = begin;
        ret = SendKexDhGexGroup(ssh);
    }

    return ret;
}


/*
 * Validate a DH GEX group received from the server against RFC 4419 sec. 3
 * requirements, with an additional hardening/policy check:
 *   - p's bit length falls within the client's requested [minBits, maxBits]
 *   - p is odd and probably prime
 *   - (additional hardening requirement) (p-1)/2 is also probably prime,
 *     i.e. p is a safe prime, which bounds the order of g to q or 2q and
 *     closes the small-subgroup attack
 * Returns WS_SUCCESS if the group is acceptable.
 */
static int ValidateKexDhGexGroup(const byte* primeGroup, word32 primeGroupSz,
        const byte* generator, word32 generatorSz,
        word32 minBits, word32 maxBits, WC_RNG* rng)
{
    mp_int p, g, q;
    int pgqInit = 0;
    int bits;
    int isPrime = MP_NO;
    int ret = WS_SUCCESS;

    if (primeGroup == NULL || primeGroupSz == 0
            || generator == NULL || generatorSz == 0
            || rng == NULL)
        ret = WS_BAD_ARGUMENT;

    /*
     * Check the bounds on the size of the flat prime group and generator
     * values. The prime group shall be LE maxBits. The generator size
     * shall be LE prime group size. This is a check on the sizes of values
     * sent by the peer before reading them in and checking them as mp_ints.
     */
    if (ret == WS_SUCCESS) {
        word32 maxBytes = (maxBits / 8) + ((maxBits % 8) ? 1 : 0);
        /* Adjust the sizes for signed padding. */
        word32 adjPrimeGroupSz = primeGroupSz - ((primeGroup[0] == 0) ? 1 : 0);
        word32 adjGeneratorSz = generatorSz - ((generator[0] == 0) ? 1 : 0);

        if (adjPrimeGroupSz > maxBytes || adjGeneratorSz > adjPrimeGroupSz) {
            ret = WS_DH_SIZE_E;
        }
    }

    if (ret == WS_SUCCESS) {
        if (mp_init_multi(&p, &g, &q, NULL, NULL, NULL) != MP_OKAY) {
            ret = WS_CRYPTO_FAILED;
        }
        else {
            pgqInit = 1;
        }
    }

    if (ret == WS_SUCCESS) {
        if (mp_read_unsigned_bin(&p, primeGroup, primeGroupSz) != MP_OKAY)
            ret = WS_CRYPTO_FAILED;
    }
    if (ret == WS_SUCCESS) {
        if (mp_read_unsigned_bin(&g, generator, generatorSz) != MP_OKAY)
            ret = WS_CRYPTO_FAILED;
    }

    if (ret == WS_SUCCESS) {
        bits = mp_count_bits(&p);
        if (bits < (int)minBits || bits > (int)maxBits) {
            WLOG(WS_LOG_DEBUG,
                    "DH GEX: prime size %d outside requested [%u, %u]",
                    bits, minBits, maxBits);
            ret = WS_DH_SIZE_E;
        }
    }

    if (ret == WS_SUCCESS) {
        if (!mp_isodd(&p)) {
            WLOG(WS_LOG_DEBUG, "DH GEX: prime is even");
            ret = WS_CRYPTO_FAILED;
        }
    }

    /* 2 <= g: reject g == 0 and g == 1. */
    if (ret == WS_SUCCESS) {
        if (mp_cmp_d(&g, 1) != MP_GT) {
            WLOG(WS_LOG_DEBUG, "DH GEX: generator < 2");
            ret = WS_CRYPTO_FAILED;
        }
    }

    /* g <= p - 2: reject g == p - 1 (order 2) and anything larger. */
    if (ret == WS_SUCCESS) {
        if (mp_sub_d(&p, 1, &q) != MP_OKAY)
            ret = WS_CRYPTO_FAILED;
        else if (mp_cmp(&g, &q) != MP_LT) {
            WLOG(WS_LOG_DEBUG, "DH GEX: generator >= p - 1");
            ret = WS_CRYPTO_FAILED;
        }
    }

    /* Miller-Rabin: p must be prime. */
    if (ret == WS_SUCCESS) {
        isPrime = MP_NO;
        ret = mp_prime_is_prime_ex(&p, WOLFSSH_MR_ROUNDS, &isPrime, rng);
        if (ret != MP_OKAY || isPrime == MP_NO) {
            WLOG(WS_LOG_DEBUG, "DH GEX: p is not prime");
            ret = WS_CRYPTO_FAILED;
        }
        else {
            ret = WS_SUCCESS;
        }
    }

    /* Safe prime check: q = (p - 1) / 2 must also be prime. mp_rshb() rather
     * than mp_div_2(): the latter is an ECC-only entry point in SP math, and
     * q is positive here, so the shift is the same operation. */
    if (ret == WS_SUCCESS) {
        if (mp_sub_d(&p, 1, &q) != MP_OKAY)
            ret = WS_CRYPTO_FAILED;
        else
            mp_rshb(&q, 1);
    }
    if (ret == WS_SUCCESS) {
        isPrime = MP_NO;
        ret = mp_prime_is_prime_ex(&q, WOLFSSH_MR_ROUNDS, &isPrime, rng);
        if (ret != MP_OKAY || isPrime == MP_NO) {
            WLOG(WS_LOG_DEBUG, "DH GEX: (p-1)/2 is not prime, p is not safe");
            ret = WS_CRYPTO_FAILED;
        }
        else {
            ret = WS_SUCCESS;
        }
    }

    if (pgqInit) {
        mp_clear(&q);
        mp_clear(&g);
        mp_clear(&p);
    }

    return ret;
}


static int DoKexDhGexGroup(WOLFSSH* ssh,
                           byte* buf, word32 len, word32* idx)
{
    const byte* primeGroup = NULL;
    word32 primeGroupSz;
    const byte* generator = NULL;
    word32 generatorSz;
    word32 begin;
    int ret = WS_SUCCESS;

    if (ssh == NULL || ssh->handshake == NULL || buf == NULL || len == 0 ||
            idx == NULL)
        ret = WS_BAD_ARGUMENT;

    if (ret == WS_SUCCESS) {
        begin = *idx;
        ret = GetMpint(&primeGroupSz, &primeGroup, buf, len, &begin);
        if (ret == WS_SUCCESS && primeGroupSz > (MAX_KEX_KEY_SZ + 1)) {
            ret = WS_DH_SIZE_E;
        }
    }

    if (ret == WS_SUCCESS)
        ret = GetMpint(&generatorSz, &generator, buf, len, &begin);

    if (ret == WS_SUCCESS)
        ret = CheckMsgEnd(ssh, len, begin);

    if (ret == WS_SUCCESS) {
        /* Enforce the floor on accept as well as on select, so a server can't
         * hand us a weak group by ignoring the min we asked for (RFC 8270). */
        word32 minBits = ssh->handshake->dhGexMinSz;

        if (minBits < WOLFSSH_DH_GEX_MIN_BITS)
            minBits = WOLFSSH_DH_GEX_MIN_BITS;

        ret = ValidateKexDhGexGroup(primeGroup, primeGroupSz,
                generator, generatorSz,
                minBits,
                ssh->handshake->dhGexMaxSz,
                ssh->rng);
    }

    if (ret == WS_SUCCESS) {
        if (ssh->handshake->primeGroup)
            WFREE(ssh->handshake->primeGroup, ssh->ctx->heap, DYNTYPE_MPINT);
        ssh->handshake->primeGroup =
            (byte*)WMALLOC(primeGroupSz, ssh->ctx->heap, DYNTYPE_MPINT);
        if (ssh->handshake->primeGroup == NULL)
            ret = WS_MEMORY_E;
    }

    if (ret == WS_SUCCESS) {
        if (ssh->handshake->generator)
            WFREE(ssh->handshake->generator, ssh->ctx->heap, DYNTYPE_MPINT);
        ssh->handshake->generator =
            (byte*)WMALLOC(generatorSz, ssh->ctx->heap, DYNTYPE_MPINT);
        if (ssh->handshake->generator == NULL) {
            ret = WS_MEMORY_E;
            WFREE(ssh->handshake->primeGroup, ssh->ctx->heap, DYNTYPE_MPINT);
            ssh->handshake->primeGroup = NULL;
        }
    }

    if (ret == WS_SUCCESS) {
        WMEMCPY(ssh->handshake->primeGroup, primeGroup, primeGroupSz);
        ssh->handshake->primeGroupSz = primeGroupSz;
        WMEMCPY(ssh->handshake->generator, generator, generatorSz);
        ssh->handshake->generatorSz = generatorSz;

        *idx = begin;
        ret = SendKexDhInit(ssh);
    }

    /* A group under the enforced floor (RFC 8270) or a bad generator ends
     * the key exchange, so tell the peer why. */
    if (ret == WS_CRYPTO_FAILED || ret == WS_DH_SIZE_E) {
        (void)SendDisconnect(ssh, WOLFSSH_DISCONNECT_KEY_EXCHANGE_FAILED);
    }

    return ret;
}

#endif /* !WOLFSSH_NO_DH_GEX_SHA256 */


static int DoIgnore(WOLFSSH* ssh, byte* buf, word32 len, word32* idx)
{
    WOLFSSH_UNUSED(ssh);
    return GetSkip(buf, len, idx);
}

static int DoRequestSuccess(WOLFSSH *ssh, byte *buf, word32 len, word32 *idx)
{
    word32 begin = *idx;
    int    ret=WS_SUCCESS;

    WLOG(WS_LOG_DEBUG, "DoRequestSuccess, *idx=%d, len=%d", *idx, len);
    begin += len;

#ifdef WOLFSSH_FWD
    FwdRemoteReply(ssh, 1, &(buf[*idx]), len);
#endif

    if (ssh->ctx->reqSuccessCb != NULL)
        ret = ssh->ctx->reqSuccessCb(ssh, &(buf[*idx]), len, ssh->reqSuccessCtx);

    *idx = begin;

    return ret;
}

static int DoRequestFailure(WOLFSSH *ssh, byte *buf, word32 len, word32 *idx)
{
    word32 begin = *idx;
    int ret = WS_SUCCESS;

    WLOG(WS_LOG_DEBUG, "DoRequestFailure, *idx=%d, len=%d", *idx, len);
    begin += len;

#ifdef WOLFSSH_FWD
    FwdRemoteReply(ssh, 0, NULL, 0);
#endif

    if (ssh->ctx->reqFailureCb != NULL)
        ret = ssh->ctx->reqFailureCb(ssh, &(buf[*idx]), len, ssh->reqFailureCtx);

    *idx = begin;

    return ret;
}

static int DoDebug(WOLFSSH* ssh, byte* buf, word32 len, word32* idx)
{
    byte  alwaysDisplay;
    char*    msg = NULL;
    char*    lang = NULL;
    word32 strSz;
    word32 begin;

    if (ssh == NULL || buf == NULL || idx == NULL ||
            len < (2 * LENGTH_SZ) + 1) {

        return WS_BAD_ARGUMENT;
    }
    begin = *idx;

    alwaysDisplay = buf[begin++];

    ato32(buf + begin, &strSz);
    begin += LENGTH_SZ;
    if (strSz > 0) {
        if (strSz > len - begin) {
            return WS_BUFFER_E;
        }

        msg = (char*)WMALLOC(strSz + 1, ssh->ctx->heap, DYNTYPE_STRING);
        if (msg != NULL) {
            WMEMCPY(msg, buf + begin, strSz);
            msg[strSz] = 0;
        }
        else {
            return WS_MEMORY_E;
        }
        begin += strSz;
    }

    if (LENGTH_SZ > len - begin) {
        WFREE(msg, ssh->ctx->heap, DYNTYPE_STRING);
        return WS_BUFFER_E;
    }

    ato32(buf + begin, &strSz);
    begin += LENGTH_SZ;
    if (strSz > 0) {
        if ((len < begin) || (strSz > len - begin)) {
            WFREE(msg, ssh->ctx->heap, DYNTYPE_STRING);
            return WS_BUFFER_E;
        }

        lang = (char*)WMALLOC(strSz + 1, ssh->ctx->heap, DYNTYPE_STRING);
        if (lang != NULL) {
            WMEMCPY(lang, buf + begin, strSz);
            lang[strSz] = 0;
        }
        else {
            WFREE(msg, ssh->ctx->heap, DYNTYPE_STRING);
            return WS_MEMORY_E;
        }
        begin += strSz;
    }

    if (alwaysDisplay) {
        WLOG(WS_LOG_DEBUG, "DEBUG MSG (%s): %s",
             (lang == NULL) ? "none" : lang,
             (msg == NULL) ? "no message" : msg);
    }

    *idx = begin;

    WFREE(msg, ssh->ctx->heap, DYNTYPE_STRING);
    WFREE(lang, ssh->ctx->heap, DYNTYPE_STRING);

    return WS_SUCCESS;
}


static int DoUnimplemented(WOLFSSH* ssh,
                           byte* buf, word32 len, word32* idx)
{
    word32 seq;
    word32 begin = *idx;
    int ret;

    WOLFSSH_UNUSED(ssh);

    ret = GetUint32(&seq, buf, len, &begin);
    if (ret == WS_SUCCESS) {
        *idx = begin;
        WLOG(WS_LOG_DEBUG, "UNIMPLEMENTED: seq %u", seq);
    }

    return ret;
}


static int DoDisconnect(WOLFSSH* ssh, byte* buf, word32 len, word32* idx)
{
    word32 reason;
    const char* reasonStr = NULL;
    word32 begin = *idx;
    int ret;

    WOLFSSH_UNUSED(reasonStr);

    /* RFC 4253 section 11.1, the peer is gone whether or not the rest of
     * the message decodes. */
    ssh->disconnected = 1;

    ret = GetUint32(&reason, buf, len, &begin);
    if (ret == WS_SUCCESS) {
        /* Skip the description text. */
        ret = GetSkip(buf, len, &begin);
    }
    if (ret == WS_SUCCESS) {
        /* Skip the language identifier. */
        ret = GetSkip(buf, len, &begin);
    }

    if (ret == WS_SUCCESS) {
        *idx = begin;
        ssh->error = WS_DISCONNECT;
        ret = WS_DISCONNECT;

#ifdef NO_WOLFSSH_STRINGS
        WLOG(WS_LOG_DEBUG, "DISCONNECT: (%u)", reason);
#elif defined(DEBUG_WOLFSSH)
        switch (reason) {
            case WOLFSSH_DISCONNECT_HOST_NOT_ALLOWED_TO_CONNECT:
                reasonStr = "host not allowed to connect"; break;
            case WOLFSSH_DISCONNECT_PROTOCOL_ERROR:
                reasonStr = "protocol error"; break;
            case WOLFSSH_DISCONNECT_KEY_EXCHANGE_FAILED:
                reasonStr = "key exchange failed"; break;
            case WOLFSSH_DISCONNECT_RESERVED:
                reasonStr = "reserved"; break;
            case WOLFSSH_DISCONNECT_MAC_ERROR:
                reasonStr = "mac error"; break;
            case WOLFSSH_DISCONNECT_COMPRESSION_ERROR:
                reasonStr = "compression error"; break;
            case WOLFSSH_DISCONNECT_SERVICE_NOT_AVAILABLE:
                reasonStr = "service not available"; break;
            case WOLFSSH_DISCONNECT_PROTOCOL_VERSION_NOT_SUPPORTED:
                reasonStr = "protocol version not supported"; break;
            case WOLFSSH_DISCONNECT_HOST_KEY_NOT_VERIFIABLE:
                reasonStr = "host key not verifiable"; break;
            case WOLFSSH_DISCONNECT_CONNECTION_LOST:
                reasonStr = "connection lost"; break;
            case WOLFSSH_DISCONNECT_BY_APPLICATION:
                reasonStr = "disconnect by application"; break;
            case WOLFSSH_DISCONNECT_TOO_MANY_CONNECTIONS:
                reasonStr = "too many connections"; break;
            case WOLFSSH_DISCONNECT_AUTH_CANCELLED_BY_USER:
                reasonStr = "auth cancelled by user"; break;
            case WOLFSSH_DISCONNECT_NO_MORE_AUTH_METHODS_AVAILABLE:
                reasonStr = "no more auth methods available"; break;
            case WOLFSSH_DISCONNECT_ILLEGAL_USER_NAME:
                reasonStr = "illegal user name"; break;
            default:
                reasonStr = "unknown reason";
        }
        WLOG(WS_LOG_DEBUG, "DISCONNECT: (%u) %s", reason, reasonStr);
#endif
    }

    return ret;
}


static int DoServiceRequest(WOLFSSH* ssh,
                            byte* buf, word32 len, word32* idx)
{
    char name[WOLFSSH_MAX_NAMESZ+1];
    word32 nameSz = sizeof(name);
    int ret;

    ret = GetString(name, &nameSz, buf, len, idx);
    if (ret == WS_SUCCESS)
        ret = CheckMsgEnd(ssh, len, *idx);

    /* Requested service must be 'ssh-userauth' */
    if (ret == WS_SUCCESS) {
        const char* nameUserAuth = IdToName(ID_SERVICE_USERAUTH);
        if (nameUserAuth == NULL
            || nameSz != (word32)XSTRLEN(nameUserAuth)
            || XMEMCMP(name, nameUserAuth, nameSz) != 0) {
            WLOG(WS_LOG_DEBUG, "Requested unsupported service: %s", name);
            /* Terminate session, ignore result of disconnect attempt */
            (void)SendDisconnect(ssh,
                    WOLFSSH_DISCONNECT_SERVICE_NOT_AVAILABLE);
            ret = WS_INVALID_STATE_E;
        }
    }

    if (ret == WS_SUCCESS) {
        WLOG(WS_LOG_DEBUG, "Requesting service: %s", name);
        ssh->clientState = CLIENT_USERAUTH_REQUEST_DONE;
    }

    return ret;
}


static int DoServiceAccept(WOLFSSH* ssh,
                           byte* buf, word32 len, word32* idx)
{
    char name[WOLFSSH_MAX_NAMESZ+1];
    word32 nameSz = sizeof(name);
    int ret;

    ret = GetString(name, &nameSz, buf, len, idx);
    if (ret == WS_SUCCESS)
        ret = CheckMsgEnd(ssh, len, *idx);

    /* Accepted service must be 'ssh-userauth' */
    if (ret == WS_SUCCESS) {
        const char* nameUserAuth = IdToName(ID_SERVICE_USERAUTH);
        if (nameUserAuth == NULL
            || nameSz != (word32)XSTRLEN(nameUserAuth)
            || XMEMCMP(name, nameUserAuth, nameSz) != 0) {
            WLOG(WS_LOG_DEBUG, "Accepted unexpected service: %s", name);
            /* Terminate session, ignore result of disconnect attempt */
            (void)SendDisconnect(ssh,
                    WOLFSSH_DISCONNECT_SERVICE_NOT_AVAILABLE);
            ret = WS_INVALID_STATE_E;
        }
    }

    if (ret == WS_SUCCESS) {
        WLOG(WS_LOG_DEBUG, "Accepted service: %s", name);
        ssh->serverState = SERVER_USERAUTH_REQUEST_DONE;
    }

    return ret;
}


/* RFC 8308 section 2.4 lets a client see a second EXT_INFO. The latest
 * server-sig-algs wins, as in OpenSSH, so one naming nothing usable clears
 * what an earlier one recorded. */
static void ClearPeerSigId(WOLFSSH* ssh)
{
    if (ssh->peerSigId != NULL) {
        WFREE(ssh->peerSigId, ssh->ctx->heap, DYNTYPE_ID);
        ssh->peerSigId = NULL;
    }
    ssh->peerSigIdSz = 0;
}


#if defined(WOLFSSH_OSSH_CERTS) && !defined(WOLFSSH_NO_RSA)
/* The signature algorithm an OpenSSH RSA certificate algorithm name
 * carries (RFC 8332 Section 3), or ID_UNKNOWN. The three names share
 * ID_OSSH_CERT_RSA, so only the name tells them apart. */
static byte OsshRsaCertNameSigId(const byte* name, word32 nameSz)
{
    static const struct {
        const char* name;
        byte sigId;
    } map[] = {
        { "ssh-rsa-cert-v01@openssh.com", ID_SSH_RSA },
        { "rsa-sha2-256-cert-v01@openssh.com", ID_RSA_SHA2_256 },
        { "rsa-sha2-512-cert-v01@openssh.com", ID_RSA_SHA2_512 }
    };
    word32 i;

    for (i = 0; i < (word32)(sizeof(map) / sizeof(map[0])); i++) {
        if (nameSz == (word32)WSTRLEN(map[i].name)
                && WMEMCMP(name, map[i].name, nameSz) == 0) {
            return map[i].sigId;
        }
    }

    return ID_UNKNOWN;
}
#endif

#if defined(WOLFSSH_OSSH_CERTS) && !defined(WOLFSSH_NO_OSSH_CERT_RSA)
/* The strongest built-in hash among the RSA certificate names in a
 * server-sig-algs list, or ID_UNKNOWN. The names share one ID, so the
 * ID list kept in peerSigId cannot tell. */
static byte PeerOsshRsaCertSigId(const byte* names, word32 namesSz)
{
    byte best = ID_UNKNOWN;
    byte id;
    word32 start = 0, i;

    for (i = 0; i <= namesSz; i++) {
        if (i == namesSz || names[i] == ',') {
            /* An empty element ends the list, as in GetNameListRaw(). */
            if (i == start)
                break;
            id = OsshRsaCertNameSigId(names + start, i - start);
        #ifndef WOLFSSH_NO_RSA_SHA2_512
            if (id == ID_RSA_SHA2_512)
                return id;
        #endif
        #ifndef WOLFSSH_NO_RSA_SHA2_256
            if (id == ID_RSA_SHA2_256)
                best = id;
        #endif
            start = i + 1;
        }
    }

    return best;
}
#endif

static int DoExtInfoServerSigAlgs(WOLFSSH* ssh,
        const byte* names, word32 namesSz)
{
    byte ids[WOLFSSH_MAX_NAMELIST_CNT];
    word32 idsSz = (word32)sizeof(ids);
    int ret;
    byte algoId;

    /* Sized to the cap GetNameListRaw() enforces; the copy is cut to size.
     * ids[0] may be ID_UNKNOWN by design, inert downstream. */
    ret = GetNameListRaw(ids, &idsSz, names, namesSz);

    if (ret == WS_SUCCESS) {
        ssh->peerSigAlgsSeen = 1;
    #if defined(WOLFSSH_OSSH_CERTS) && !defined(WOLFSSH_NO_OSSH_CERT_RSA)
        ssh->peerOsshRsaCertSigId = PeerOsshRsaCertSigId(names, namesSz);
    #endif
    }

    if (ret == WS_SUCCESS && idsSz == 0) {
        /* No usable names, either an empty list or one that opens with an
         * empty element. Legal, and it advertises nothing. */
        WLOG(WS_LOG_DEBUG, "DEISSA: peer sent an empty server-sig-algs");
        ClearPeerSigId(ssh);
        return WS_SUCCESS;
    }

    if (ret == WS_SUCCESS) {
        algoId = MatchIdLists(ssh->ctx->side, ids, idsSz,
                cannedKeyAlgoClient, cannedKeyAlgoClientSz);

        if (algoId == ID_UNKNOWN) {
            /* Nothing named here we can sign with. server-sig-algs is
             * advisory, RFC 8308 section 3.1, so don't drop the connection
             * over it. Userauth fails later if pubkey is tried. */
            WLOG(WS_LOG_DEBUG, "DEISSA: no usable peer signature algorithm");
            ClearPeerSigId(ssh);
            return WS_SUCCESS;
        }
    }

    if (ret == WS_SUCCESS) {
        byte* peerSigId = (byte*)WMALLOC(idsSz, ssh->ctx->heap, DYNTYPE_ID);

        if (peerSigId == NULL) {
            ret = WS_MEMORY_E;
        }
        else {
            WMEMCPY(peerSigId, ids, idsSz);
            ClearPeerSigId(ssh);
            ssh->peerSigId = peerSigId;
            ssh->peerSigIdSz = idsSz;
        }
    }

    return ret;
}


static int DoExtInfo(WOLFSSH* ssh, byte* buf, word32 len, word32* idx)
{
    const byte* extName;
    const byte* extValue;
    word32 i, extCount, extNameSz, extValueSz;
    int ret;
    byte matchId;

    ret = GetUint32(&extCount, buf, len, idx);

    for (i = 0; ret == WS_SUCCESS && i < extCount; i++) {
        ret = GetStringRef(&extNameSz, &extName, buf, len, idx);

        if (ret == WS_SUCCESS) {
            ret = GetStringRef(&extValueSz, &extValue, buf, len, idx);
        }

        if (ret == WS_SUCCESS) {
            matchId = NameToId((const char*)extName, extNameSz);
            if (matchId == ID_EXTINFO_SERVER_SIG_ALGS) {
                ret = DoExtInfoServerSigAlgs(ssh, extValue, extValueSz);
            }
        }
    }

    return ret;
}


/* Count a non-authenticating server-side userauth attempt and enforce the
 * per-session limit. On reaching it, disconnect the peer and return a fatal
 * error so the accept loop stops. Not for pending (would-block) or successful
 * attempts; partial success and rejection are both charged. */
static int CountUserAuthFailure(WOLFSSH* ssh)
{
    int ret = WS_SUCCESS;

    ssh->authFailures++;
    if (ssh->authFailures >= ssh->maxAuthAttempts) {
        WLOG(WS_LOG_DEBUG, "Max userauth attempts reached, disconnecting");
        (void)SendDisconnect(ssh,
                WOLFSSH_DISCONNECT_NO_MORE_AUTH_METHODS_AVAILABLE);
        ret = WS_USER_AUTH_E;
    }

    return ret;
}


/* Send a userauth failure, counting the attempt when count is set. Counts
 * even when the send returns WS_WANT_WRITE, which DoReceive() treats as
 * non-fatal; a stalled peer would otherwise pipeline uncounted guesses. */
static int SendUserAuthFailureCount(WOLFSSH* ssh, byte partialSuccess,
        int count)
{
    int ret;

    ret = SendUserAuthFailure(ssh, partialSuccess);
    if (count) {
        int cntRet = CountUserAuthFailure(ssh);

        if (cntRet != WS_SUCCESS)
            ret = cntRet;
    }

    return ret;
}


#ifdef WOLFSSH_ALLOW_USERAUTH_NONE
/* Utility for DoUserAuthRequest() */
static int DoUserAuthRequestNone(WOLFSSH* ssh, WS_UserAuthData* authData,
                                     byte* buf, word32 len, word32* idx)
{
    int ret = WS_SUCCESS;
    WLOG(WS_LOG_DEBUG, "Entering DoUserAuthRequestNone()");

    WOLFSSH_UNUSED(len);

    if (ssh == NULL || authData == NULL ||
        buf == NULL || idx == NULL) {

        ret = WS_BAD_ARGUMENT;
    }

    if (ret == WS_SUCCESS) {
        /* The opening "none" probe every client sends to learn the method list
         * is exempt from the auth-attempt cap, matching the invalid-method
         * else-branch in DoUserAuthRequest() and the documented contract. */
        int countIt = (ssh->authRequests != 1);

        authData->type = WOLFSSH_USERAUTH_NONE;
        if (ssh->ctx->userAuthCb != NULL) {
            WLOG(WS_LOG_DEBUG, "DUARN: Calling the userauth callback");
            ret = ssh->ctx->userAuthCb(WOLFSSH_USERAUTH_NONE,
                                       authData, ssh->userAuthCtx);
            if (ret == WOLFSSH_USERAUTH_SUCCESS) {
                WLOG(WS_LOG_DEBUG, "DUARN: none check successful");
                ssh->clientState = CLIENT_USERAUTH_DONE;
                ret = WS_SUCCESS;
            }
            else if (ret == WOLFSSH_USERAUTH_REJECTED) {
                WLOG(WS_LOG_DEBUG, "DUARN: none rejected");
                /* Count before failing: a send that blocks returns
                 * WS_WANT_WRITE, which isn't fatal on its own. */
                (void)SendUserAuthFailureCount(ssh, 0, countIt);
                ret = WS_USER_AUTH_E;
            }
            else if (ret == WOLFSSH_USERAUTH_WOULD_BLOCK) {
                WLOG(WS_LOG_DEBUG, "DUARN: userauth callback would block");
                ret = WS_AUTH_PENDING;
            }
            else {
                WLOG(WS_LOG_DEBUG, "DUARN: none check failed, retry");
                ret = SendUserAuthFailureCount(ssh, 0, countIt);
            }
        }
        else {
            WLOG(WS_LOG_DEBUG, "DUARN: No user auth callback");
            (void)SendUserAuthFailureCount(ssh, 0, countIt);
            ret = WS_FATAL_ERROR;
        }
    }

    WLOG(WS_LOG_DEBUG, "Leaving DoUserAuthRequestNone(), ret = %d", ret);
    return ret;
}
#endif


#ifdef WOLFSSH_ALLOW_NONE_CIPHER
/* Either direction negotiated the "none" cipher, so a secret sent now is in
 * the clear. */
static int IsTransportCleartext(const WOLFSSH* ssh)
{
    return ssh->noneCipherIn || ssh->noneCipherOut;
}
#endif

#ifdef WOLFSSH_KEYBOARD_INTERACTIVE
static int DoUserAuthInfoResponse(WOLFSSH* ssh,
                             byte* buf, word32 len, word32* idx)
{
    word32 begin;
    WS_UserAuthData authData;
    WS_UserAuthData_Keyboard* kb = NULL;
    int ret = WS_SUCCESS;
    int authFailure = 0, authRejected = 0;
    byte partialSuccess = 0;
    word32 entry;
    word32 allocatedCount = 0;

    WLOG(WS_LOG_DEBUG, "Entering DoUserAuthInfoResponse()");


    if (ssh == NULL || buf == NULL || len == 0 || idx == NULL) {
        ret = WS_BAD_ARGUMENT;
    }

    if ((ret == WS_SUCCESS) && (ssh->ctx->side != WOLFSSH_ENDPOINT_SERVER)) {
        /* The filter refuses this on a client; keep the handler honest too,
         * else a peer's responses reach the callback as if to check. */
        WLOG(WS_LOG_DEBUG, "DoUserAuthInfoResponse on a client");
        ret = WS_FATAL_ERROR;
    }

    if ((ret == WS_SUCCESS) && (ssh->authId != ID_USERAUTH_KEYBOARD)) {
        WLOG(WS_LOG_DEBUG, "DoUserAuthInfoResponse on non-keyboard auth");
        ret = WS_FATAL_ERROR;
    }

    if ((ret == WS_SUCCESS) && !ssh->kbSetupPending) {
        WLOG(WS_LOG_DEBUG, "DoUserAuthInfoResponse with no INFO_REQUEST "
            "outstanding");
        ret = WS_FATAL_ERROR;
    }

#ifdef WOLFSSH_ALLOW_NONE_CIPHER
    if ((ret == WS_SUCCESS) && IsTransportCleartext(ssh)) {
        /* A rekey to the none cipher came with a prompt outstanding. Refused
         * before the callback sees a cleartext answer, and the exchange is
         * over, so a later INFO_RESPONSE is fatal. */
        WLOG(WS_LOG_DEBUG, "DUARKB: response refused over the none cipher");
        ssh->authId = ID_NONE;
        ssh->kbSetupPending = 0;
        authFailure = 1;
        ret = WS_USER_AUTH_E;
    }
#endif

    if (ret == WS_SUCCESS) {
        WMEMSET(&authData, 0, sizeof(authData));
        begin = *idx;
        kb = &authData.sf.keyboard;
        authData.type = WOLFSSH_USERAUTH_KEYBOARD;
        authData.username = (byte*)ssh->userName;
        authData.usernameSz = ssh->userNameSz;
        ret = GetUint32(&kb->responseCount, buf, len, &begin);

    }

    if ((ret == WS_SUCCESS) &&
        (ssh->kbAuth.promptCount != kb->responseCount)) {
        WLOG(WS_LOG_DEBUG, "DUARKB: Invalid number of responses received");
        /* Answer with USERAUTH_FAILURE instead of tearing down the transport.
         * Keeping ret non-success skips the allocation, parse, and callback
         * below; past here responseCount equals the capped promptCount. */
        authFailure = 1;
        ret = WS_USER_AUTH_E;
    }

    if (ret == WS_SUCCESS) {
        allocatedCount = kb->responseCount;
        if (kb->responseCount) {
            kb->responseLengths =
                (word32*)WMALLOC(sizeof(word32) * kb->responseCount, NULL, 0);
            if (!kb->responseLengths) {
                ret = WS_MEMORY_E;
            }
        }
        else {
            kb->responseLengths = NULL;
        }
    }

    if (ret == WS_SUCCESS) {
        if (kb->responseCount) {
            kb->responses = (byte**) WMALLOC(sizeof(byte*) * kb->responseCount,
                                             NULL, 0);
            if (!kb->responses) {
                ret = WS_MEMORY_E;
            }
        }
        else {
            kb->responses = NULL;
        }
    }

    if (ret == WS_SUCCESS) {
        for (entry = 0; entry < kb->responseCount; entry++) {
            if (ret == WS_SUCCESS) {
                ret = GetStringRef(&kb->responseLengths[entry],
                (const byte**)&kb->responses[entry], buf, len, &begin);
            }
        }
    }

    if (ret == WS_SUCCESS)
        ret = CheckMsgEnd(ssh, len, begin);

    if (ret == WS_SUCCESS) {
        if (ssh->ctx->userAuthCb != NULL) {
            WLOG(WS_LOG_DEBUG, "DUARKB: Calling the userauth callback");
            ret = ssh->ctx->userAuthCb(WOLFSSH_USERAUTH_KEYBOARD,
                                        &authData, ssh->userAuthCtx);

            if (ret == WOLFSSH_USERAUTH_SUCCESS) {
                WLOG(WS_LOG_DEBUG, "DUARKB: keyboard check success");
                ret = WS_SUCCESS;
            }
            else if (ret == WOLFSSH_USERAUTH_SUCCESS_ANOTHER) {
                WLOG(WS_LOG_DEBUG, "DUARKB: keyboard check success, another wanted");
            }
            else if (ret == WOLFSSH_USERAUTH_PARTIAL_SUCCESS) {
                WLOG(WS_LOG_DEBUG, "DUARKB: keyboard check partial success");
                partialSuccess = 1;
                ret = WS_SUCCESS;
            }
            else if (ret == WOLFSSH_USERAUTH_REJECTED) {
                WLOG(WS_LOG_DEBUG, "DUARKB: keyboard rejected");
                authFailure = 1;
                authRejected = 1;
                ret = WS_USER_AUTH_E;
            }
            else if (ret == WOLFSSH_USERAUTH_WOULD_BLOCK) {
                WLOG(WS_LOG_DEBUG, "DUARKB: keyboard callback would block");
                ret = WS_AUTH_PENDING;
            }
            else {
                WLOG(WS_LOG_DEBUG, "DUARKB: keyboard check failed, retry");
                authFailure = 1;
                ret = WS_SUCCESS;
            }
        }
        else {
            WLOG(WS_LOG_DEBUG, "DUARKB: No user auth callback");
            authFailure = 1;
        }
    }

    if (allocatedCount) {
        WFREE(kb->responseLengths, NULL, 0);
        WFREE(kb->responses, NULL, 0);
    }
    if (kb != NULL) {
        /* The next round's setup callback gets a clean slate, not the
         * freed arrays and their count. */
        WMEMSET(kb, 0, sizeof(*kb));
    }

    if (ret == WS_SUCCESS || ret == WOLFSSH_USERAUTH_SUCCESS_ANOTHER) {
        *idx = begin;
    }

    if (ssh != NULL && ret != WS_AUTH_PENDING) {
        /* Answered; a pending one is redispatched and must pass the gate. */
        ssh->kbSetupPending = 0;
    }

    if (authFailure || partialSuccess) {
        /* Charge every non-authenticating outcome: an uncounted partial
         * success replays forever, and a rejection isn't fatal on its own if
         * the send blocks. */
        ret = SendUserAuthFailureCount(ssh, partialSuccess, 1);
        if (authRejected) {
            ret = WS_USER_AUTH_E;
        }
    }
    else if (ret == WOLFSSH_USERAUTH_SUCCESS_ANOTHER) {
        ret = SendUserAuthKeyboardRequest(ssh, &authData);
        if (ret == WS_AUTH_PENDING) {
            /* Setup blocked; this response is redispatched. */
            ssh->kbSetupPending = 1;
        }
    }
    else if (ret == WS_SUCCESS) {
        ssh->clientState = CLIENT_USERAUTH_DONE;
    }

    WLOG(WS_LOG_DEBUG, "Leaving DoUserAuthInfoResponse(), ret = %d", ret);

    return ret;
}
#endif

/* Utility for DoUserAuthRequest() */
static int DoUserAuthRequestPassword(WOLFSSH* ssh, WS_UserAuthData* authData,
                                     byte* buf, word32 len, word32* idx)
{
    word32 begin;
    WS_UserAuthData_Password* pw = NULL;
    int ret = WS_SUCCESS;
    int authFailure = 0, authRejected = 0;
    byte partialSuccess = 0;

    WLOG(WS_LOG_DEBUG, "Entering DoUserAuthRequestPassword()");

    if (ssh == NULL || authData == NULL ||
        buf == NULL || len == 0 || idx == NULL) {

        ret = WS_BAD_ARGUMENT;
    }

    if (ret == WS_SUCCESS) {
        begin = *idx;
        pw = &authData->sf.password;
        authData->type = WOLFSSH_USERAUTH_PASSWORD;
        ret = GetBoolean(&pw->hasNewPassword, buf, len, &begin);
    }

    if (ret == WS_SUCCESS)
        ret = GetStringRef(&pw->passwordSz, &pw->password, buf, len, &begin);

    if (ret == WS_SUCCESS && pw->hasNewPassword) {
        ret = GetStringRef(&pw->newPasswordSz, &pw->newPassword,
                buf, len, &begin);
    }

    if (ret == WS_SUCCESS)
        ret = CheckMsgEnd(ssh, len, begin);

    if (ret == WS_SUCCESS) {
        if (pw->hasNewPassword) {
            /* Password changes are not supported. Reject without calling
             * the userauth callback: an expired password MUST NOT be used
             * for authentication, RFC 4252 section 8. */
            WLOG(WS_LOG_DEBUG,
                 "DUARPW: rejecting unsupported password change request");
            authFailure = 1;
        }
        else {
            pw->newPassword = NULL;
            pw->newPasswordSz = 0;

            if (ssh->ctx->userAuthCb != NULL) {
                WLOG(WS_LOG_DEBUG, "DUARPW: Calling the userauth callback");
                ret = ssh->ctx->userAuthCb(WOLFSSH_USERAUTH_PASSWORD,
                                           authData, ssh->userAuthCtx);
                if (ret == WOLFSSH_USERAUTH_SUCCESS) {
                    WLOG(WS_LOG_DEBUG, "DUARPW: password check success");
                    ret = WS_SUCCESS;
                }
                else if (ret == WOLFSSH_USERAUTH_PARTIAL_SUCCESS) {
                    WLOG(WS_LOG_DEBUG, "DUARPW: password check partial success");
                    partialSuccess = 1;
                    ret = WS_SUCCESS;
                }
                else if (ret == WOLFSSH_USERAUTH_REJECTED) {
                    WLOG(WS_LOG_DEBUG, "DUARPW: password rejected");
                    authFailure = 1;
                    authRejected = 1;
                    ret = WS_USER_AUTH_E;
                }
                else if (ret == WOLFSSH_USERAUTH_WOULD_BLOCK) {
                    WLOG(WS_LOG_DEBUG, "DUARPW: userauth callback would block");
                    ret = WS_AUTH_PENDING;
                }
                else {
                    WLOG(WS_LOG_DEBUG, "DUARPW: password check failed, retry");
                    authFailure = 1;
                    ret = WS_SUCCESS;
                }
            }
            else {
                WLOG(WS_LOG_DEBUG, "DUARPW: No user auth callback");
                authFailure = 1;
            }
        }
    }

    if (ret == WS_SUCCESS)
        *idx = begin;

    if (authFailure || partialSuccess) {
        /* Charge every non-authenticating outcome: an uncounted partial
         * success replays forever, and a rejection isn't fatal on its own if
         * the send blocks. */
        ret = SendUserAuthFailureCount(ssh, partialSuccess, 1);
        if (authRejected) {
            ret = WS_USER_AUTH_E;
        }
    }
    else if (ret == WS_SUCCESS) {
        ssh->clientState = CLIENT_USERAUTH_DONE;
    }

    WLOG(WS_LOG_DEBUG, "Leaving DoUserAuthRequestPassword(), ret = %d", ret);
    return ret;
}

#ifndef WOLFSSH_NO_RSA
/* Utility for DoUserAuthRequestPublicKey() */
/* returns WS_SUCCESS if the signature verifies, negative on error */
static int DoUserAuthRequestRsa(WOLFSSH* ssh, WS_UserAuthData_PublicKey* pk,
                                enum wc_HashType hashId, byte* digest,
                                word32 digestSz)
{
    const byte* publicKeyType;
    const byte* sig;
    word32 publicKeyTypeSz = 0;
    word32 sigSz;
    word32 encDigestSz;
    word32 i = 0;
    int ret = WS_SUCCESS;
#ifdef WOLFSSH_SMALL_STACK
    byte* encDigest = NULL;
    RsaKey* key = NULL;
#else
    byte encDigest[MAX_ENCODED_SIG_SZ];
    RsaKey key[1];
#endif

    WLOG(WS_LOG_DEBUG, "Entering DoUserAuthRequestRsa()");

    if (ssh == NULL || ssh->ctx == NULL || pk == NULL || digest == NULL ||
            digestSz == 0) {

        ret = WS_BAD_ARGUMENT;
    }

#ifdef WOLFSSH_SMALL_STACK
    if (ret == WS_SUCCESS) {
        encDigest = (byte*)WMALLOC(MAX_ENCODED_SIG_SZ,
                ssh->ctx->heap, DYNTYPE_BUFFER);
        if (encDigest == NULL)
            ret = WS_MEMORY_E;
    }
    if (ret == WS_SUCCESS) {
        key = (RsaKey*)WMALLOC(sizeof(RsaKey), ssh->ctx->heap, DYNTYPE_PUBKEY);
        if (key == NULL)
            ret = WS_MEMORY_E;
    }
#endif

    if (ret == WS_SUCCESS) {
        ret = wc_InitRsaKey(key, ssh->ctx->heap);
        if (ret == 0) {
            ret = WS_SUCCESS;
        }
    }

    /* Check that the pubkey's type matches the expected one. */
    if (ret == WS_SUCCESS) {
        ret = GetStringRef(&publicKeyTypeSz, &publicKeyType,
                pk->publicKey, pk->publicKeySz, &i);
    }

    if (ret == WS_SUCCESS) {
        if (publicKeyTypeSz != 7 || publicKeyType == NULL
            || WMEMCMP(publicKeyType, "ssh-rsa", 7) != 0) {

            WLOG(WS_LOG_DEBUG,
                "Public Key's type does not match public key type");
            ret = WS_INVALID_ALGO_ID;
        }
    }

    /* Load up the key. */
    if (ret == WS_SUCCESS) {
        const byte* n = NULL;
        word32 nSz = 0;
        const byte* e = NULL;
        word32 eSz = 0;

        ret = GetMpint(&eSz, &e, pk->publicKey, pk->publicKeySz, &i);

        if (ret == WS_SUCCESS) {
            ret = GetMpint(&nSz, &n, pk->publicKey, pk->publicKeySz, &i);
        }

        if (ret == WS_SUCCESS) {
            ret = wc_RsaPublicKeyDecodeRaw(n, nSz, e, eSz, key);
            if (ret != 0) {
                WLOG(WS_LOG_DEBUG, "Could not decode public key");
                ret = WS_CRYPTO_FAILED;
            }
        }
    }

    if (ret == WS_SUCCESS) {
        ret = CheckRsaKeyBits(key);
    }

    if (ret == WS_SUCCESS) {
        i = 0;
        /* Check that the signature's pubkey type matches the expected one. */
        ret = GetStringRef(&publicKeyTypeSz, &publicKeyType,
                pk->signature, pk->signatureSz, &i);
    }

    if (ret == WS_SUCCESS) {
        int sigTypeOk = 0;
        if (publicKeyType != NULL) {
            if (publicKeyTypeSz == pk->publicKeyTypeSz
                    && WMEMCMP(publicKeyType, pk->publicKeyType,
                            publicKeyTypeSz) == 0) {
                sigTypeOk = 1;
            }
        #ifdef WOLFSSH_CERTS
            else if (pk->publicKeyTypeSz == 14
                    && WMEMCMP(pk->publicKeyType,
                            "x509v3-ssh-rsa", 14) == 0) {
                /* RFC 6187 Section 5: the signature uses the underlying
                 * RSA algorithm, not the X.509 key type name. */
                if ((publicKeyTypeSz == 7
                            && WMEMCMP(publicKeyType, "ssh-rsa", 7) == 0)
                        || (publicKeyTypeSz == 12
                            && WMEMCMP(publicKeyType,
                                    "rsa-sha2-256", 12) == 0)
                        || (publicKeyTypeSz == 12
                            && WMEMCMP(publicKeyType,
                                    "rsa-sha2-512", 12) == 0)) {
                    sigTypeOk = 1;
                }
            }
        #endif
        }
        if (!sigTypeOk) {
            WLOG(WS_LOG_DEBUG,
                 "Signature's type does not match public key type");
            ret = WS_INVALID_ALGO_ID;
        }
    }

    if (ret == WS_SUCCESS) {
        /* RFC 4253 Section 6.6: the RSA signature blob is a string of
         * raw signature bytes, not an mpint. */
        ret = GetStringRef(&sigSz, &sig, pk->signature, pk->signatureSz, &i);
    }

    if (ret == WS_SUCCESS) {
        int hashOid = wc_HashGetOID(hashId);

        /* wc_EncodeSignature() encodes a bad OID without complaint. */
        encDigestSz = 0;
        if (hashOid > 0) {
            encDigestSz = wc_EncodeSignature(encDigest,
                    digest, digestSz, hashOid);
        }
        if (encDigestSz == 0) {
            WLOG(WS_LOG_DEBUG, "Could not encode the digest");
            ret = WS_CRYPTO_FAILED;
        }
    }

    if (ret == WS_SUCCESS) {
        ret = wolfSSH_RsaVerify(sig, sigSz, encDigest, encDigestSz,
                key, ssh->ctx->heap, "DoUserAuthRequestRsa");
    }

    wc_FreeRsaKey(key);
#ifdef WOLFSSH_SMALL_STACK
    if (key) {
        WFREE(key, ssh->ctx->heap, DYNTYPE_PUBKEY);
    }
    if (encDigest) {
        WS_FORCEZERO(encDigest, MAX_ENCODED_SIG_SZ);
        WFREE(encDigest, ssh->ctx->heap, DYNTYPE_BUFFER);
    }
#else
    WS_FORCEZERO(encDigest, sizeof(encDigest));
#endif

    WLOG(WS_LOG_DEBUG, "Leaving DoUserAuthRequestRsa(), ret = %d", ret);
    return ret;
}


#ifdef WOLFSSH_CERTS
/* return WS_SUCCESS on success */
static int DoUserAuthRequestRsaCert(WOLFSSH* ssh, WS_UserAuthData_PublicKey* pk,
                                    enum wc_HashType hashId, byte* digest,
                                    word32 digestSz)
{
    const byte* publicKeyType;
    const byte* sig;
    word32 publicKeyTypeSz = 0;
    word32 sigSz;
    word32 encDigestSz;
    word32 i = 0;
    int ret = WS_SUCCESS;
#ifdef WOLFSSH_SMALL_STACK
    byte* encDigest = NULL;
    RsaKey* key = NULL;
#else
    byte encDigest[MAX_ENCODED_SIG_SZ];
    RsaKey key[1];
#endif

    WLOG(WS_LOG_DEBUG, "Entering DoUserAuthRequestRsaCert()");

    if (ssh == NULL || ssh->ctx == NULL || pk == NULL || digest == NULL ||
            digestSz == 0) {

        ret = WS_BAD_ARGUMENT;
    }

#ifdef WOLFSSH_SMALL_STACK
    if (ret == WS_SUCCESS) {
        encDigest = (byte*)WMALLOC(MAX_ENCODED_SIG_SZ,
                ssh->ctx->heap, DYNTYPE_BUFFER);
        if (encDigest == NULL)
            ret = WS_MEMORY_E;
    }
    if (ret == WS_SUCCESS) {
        key = (RsaKey*)WMALLOC(sizeof(RsaKey), ssh->ctx->heap, DYNTYPE_PUBKEY);
        if (key == NULL)
            ret = WS_MEMORY_E;
    }
#endif

    if (ret == WS_SUCCESS) {
        ret = wc_InitRsaKey(key, ssh->ctx->heap);
        if (ret == 0) {
            ret = WS_SUCCESS;
        }
    }

    /* Load up the key. */
    if (ret == WS_SUCCESS) {
        byte*  pub = NULL;
        word32 pubSz;
        DecodedCert cert;

        wc_InitDecodedCert(&cert, pk->publicKey, pk->publicKeySz,
                ssh->ctx->heap);
        ret = wc_ParseCert(&cert, CA_TYPE, 0, NULL);
        if (ret == 0) {
            ret = wc_GetPubKeyDerFromCert(&cert, NULL, &pubSz);
            if (ret == LENGTH_ONLY_E) {
                pub = (byte*)WMALLOC(pubSz, ssh->ctx->heap, DYNTYPE_PUBKEY);
                if (pub == NULL) {
                    ret = WS_MEMORY_E;
                }
                else {
                    ret = wc_GetPubKeyDerFromCert(&cert, pub, &pubSz);
                }
            }
        }

        if (ret == 0) {
            i = 0;
            ret = wc_RsaPublicKeyDecode(pub, &i, key, pubSz);
            if (ret != 0) {
                WLOG(WS_LOG_DEBUG, "Could not decode public key");
                ret = WS_CRYPTO_FAILED;
            }
        }

        if (pub != NULL)
            WFREE(pub, ssh->ctx->heap, DYNTYPE_PUBKEY);
        wc_FreeDecodedCert(&cert);
    }

    if (ret == WS_SUCCESS) {
        ret = CheckRsaKeyBits(key);
    }

    if (ret == WS_SUCCESS) {
        i = 0;
        /* Check that the signature's pubkey type matches the expected one. */
        ret = GetStringRef(&publicKeyTypeSz, &publicKeyType,
                pk->signature, pk->signatureSz, &i);
    }

    if (ret == WS_SUCCESS) {
        int sigTypeOk = 0;
        if (publicKeyType != NULL
                && publicKeyTypeSz == pk->publicKeyTypeSz
                && WMEMCMP(publicKeyType, pk->publicKeyType,
                        publicKeyTypeSz) == 0) {
            sigTypeOk = 1;
        }
        else if (publicKeyType != NULL
                    && pk->publicKeyTypeSz == 14
                    && WMEMCMP(pk->publicKeyType,
                            "x509v3-ssh-rsa", 14) == 0) {
            /* RFC 6187 Section 5: the signature uses the underlying
             * RSA algorithm, not the X.509 key type name. */
            if ((publicKeyTypeSz == 7
                        && WMEMCMP(publicKeyType, "ssh-rsa", 7) == 0)
                    || (publicKeyTypeSz == 12
                        && WMEMCMP(publicKeyType,
                                "rsa-sha2-256", 12) == 0)
                    || (publicKeyTypeSz == 12
                        && WMEMCMP(publicKeyType,
                                "rsa-sha2-512", 12) == 0)) {
                sigTypeOk = 1;
            }
        }
        if (!sigTypeOk) {
            WLOG(WS_LOG_DEBUG,
                 "Signature's type does not match public key type");
            ret = WS_INVALID_ALGO_ID;
        }
    }

    if (ret == WS_SUCCESS) {
        /* RFC 4253 Section 6.6: the RSA signature blob is a string of
         * raw signature bytes, not an mpint. */
        ret = GetStringRef(&sigSz, &sig, pk->signature, pk->signatureSz, &i);
    }

    if (ret == WS_SUCCESS) {
        int hashOid = wc_HashGetOID(hashId);

        /* wc_EncodeSignature() encodes a bad OID without complaint. */
        encDigestSz = 0;
        if (hashOid > 0) {
            encDigestSz = wc_EncodeSignature(encDigest,
                    digest, digestSz, hashOid);
        }
        if (encDigestSz == 0) {
            WLOG(WS_LOG_DEBUG, "Could not encode the digest");
            ret = WS_CRYPTO_FAILED;
        }
    }

    if (ret == WS_SUCCESS) {
        ret = wolfSSH_RsaVerify(sig, sigSz, encDigest, encDigestSz,
                key, ssh->ctx->heap, "DoUserAuthRequestRsaCert");
    }

    wc_FreeRsaKey(key);
#ifdef WOLFSSH_SMALL_STACK
    if (key) {
        WFREE(key, ssh->ctx->heap, DYNTYPE_PUBKEY);
    }
    if (encDigest) {
        WS_FORCEZERO(encDigest, MAX_ENCODED_SIG_SZ);
        WFREE(encDigest, ssh->ctx->heap, DYNTYPE_BUFFER);
    }
#else
    WS_FORCEZERO(encDigest, sizeof(encDigest));
#endif

    WLOG(WS_LOG_DEBUG, "Leaving DoUserAuthRequestRsaCert(), ret = %d", ret);
    return ret;
}
#endif /* WOLFSSH_CERTS */
#endif /* ! WOLFSSH_NO_RSA */


#ifndef WOLFSSH_NO_ECDSA


/* Utility for DoUserAuthRequestPublicKey() */
/* returns WS_SUCCESS if the signature verifies, negative on error */
static int DoUserAuthRequestEcc(WOLFSSH* ssh, WS_UserAuthData_PublicKey* pk,
                                enum wc_HashType hashId, byte* digest,
                                word32 digestSz)
{
    const byte* publicKeyType;
    word32 publicKeyTypeSz = 0;
    const byte* curveName;
    word32 curveNameSz = 0;
    const byte* q = NULL;
    const byte* r;
    const byte* s;
    word32 sz, qSz, rSz, sSz;
    word32 i = 0, asnSigSz = ECDSA_ASN_SIG_SZ;
    int ret = WS_SUCCESS;
    int primeId = ECC_CURVE_INVALID;
    byte keyId = ID_NONE;
    ecc_key *key_ptr = NULL;
    byte* asnSig = NULL;
#ifndef WOLFSSH_SMALL_STACK
    ecc_key s_key;
    byte s_asnSig[ECDSA_ASN_SIG_SZ];
#endif

    WLOG(WS_LOG_DEBUG, "Entering DoUserAuthRequestEcc()");

    if (ssh == NULL || ssh->ctx == NULL || pk == NULL || digest == NULL ||
            digestSz == 0) {

        ret = WS_BAD_ARGUMENT;
    }

    if (ret == WS_SUCCESS) {
    #ifdef WOLFSSH_SMALL_STACK
        key_ptr = (ecc_key*)WMALLOC(sizeof(ecc_key), ssh->ctx->heap,
                DYNTYPE_PUBKEY);
        asnSig = (byte*)WMALLOC(asnSigSz, ssh->ctx->heap, DYNTYPE_STRING);
        if (key_ptr == NULL || asnSig == NULL)
            ret = WS_MEMORY_E;
    #else
        key_ptr = &s_key;
        asnSig = s_asnSig;
    #endif
    }

    if (ret == WS_SUCCESS) {
        if (wc_ecc_init_ex(key_ptr, ssh->ctx->heap, INVALID_DEVID) != 0) {
            ret = WS_MEMORY_E;
        }
    }

    /* First check that the public key's type matches the one we are
     * expecting. */
    if (ret == WS_SUCCESS)
        ret = GetSize(&publicKeyTypeSz, pk->publicKey, pk->publicKeySz, &i);

    if (ret == WS_SUCCESS) {
        publicKeyType = pk->publicKey + i;
        i += publicKeyTypeSz;
        if (publicKeyTypeSz != pk->publicKeyTypeSz
            || WMEMCMP(publicKeyType, pk->publicKeyType,
                    publicKeyTypeSz) != 0) {

            WLOG(WS_LOG_DEBUG,
                "Public Key's type does not match public key type");
            ret = WS_INVALID_ALGO_ID;
        }
    }

    /* Derive the curve from the declared algorithm, not from the blob. */
    if (ret == WS_SUCCESS) {
        keyId = NameToId((const char*)pk->publicKeyType, pk->publicKeyTypeSz);
        primeId = wcPrimeForId(keyId);
        if (primeId == ECC_CURVE_INVALID) {
            ret = WS_INVALID_PRIME_CURVE;
        }
    }

    if (ret == WS_SUCCESS)
        ret = GetSize(&curveNameSz, pk->publicKey, pk->publicKeySz, &i);

    /* The curve name (RFC 5656 section 3.1) in the blob must match the
     * curve of the declared algorithm. */
    if (ret == WS_SUCCESS) {
        const char* primeName = PrimeNameForId(keyId);

        curveName = pk->publicKey + i;
        i += curveNameSz;
        if (curveNameSz != (word32)WSTRLEN(primeName)
                || WMEMCMP(curveName, primeName, curveNameSz) != 0) {
            WLOG(WS_LOG_DEBUG,
                "Public Key's curve name does not match its type");
            ret = WS_INVALID_PRIME_CURVE;
        }
    }

    if (ret == WS_SUCCESS)
        ret = GetSize(&qSz, pk->publicKey, pk->publicKeySz, &i);

    if (ret == WS_SUCCESS) {
        q = pk->publicKey + i;
        i += qSz;
        if (wc_ecc_import_x963_ex(q, qSz, key_ptr, primeId) != 0) {
            WLOG(WS_LOG_DEBUG, "Could not decode public key");
            ret = WS_CRYPTO_FAILED;
        }
    }

    if (ret == WS_SUCCESS) {
        i = 0;
        /* First check that the signature's public key type matches the one
         * we are expecting. */
        ret = GetSize(&publicKeyTypeSz, pk->signature, pk->signatureSz, &i);
    }

    if (ret == WS_SUCCESS) {
        publicKeyType = pk->signature + i;
        i += publicKeyTypeSz;

        if (publicKeyTypeSz != pk->publicKeyTypeSz
            || WMEMCMP(publicKeyType, pk->publicKeyType,
                    publicKeyTypeSz) != 0) {

            WLOG(WS_LOG_DEBUG,
                 "Signature's type does not match public key type");
            ret = WS_INVALID_ALGO_ID;
        }
    }

    if (ret == WS_SUCCESS) {
        /* Get the size of the signature blob. */
        ret = GetSize(&sz, pk->signature, pk->signatureSz, &i);
    }

    if (ret == WS_SUCCESS) {
        ret = GetStringRef(&rSz, &r, pk->signature, pk->signatureSz, &i);
    }

    if (ret == WS_SUCCESS) {
        ret = GetStringRef(&sSz, &s, pk->signature, pk->signatureSz, &i);
    }

    if (ret == WS_SUCCESS) {
        ret = wc_ecc_rs_raw_to_sig(r, rSz, s, sSz,
                asnSig, &asnSigSz);
        if (ret == 0) {
            ret = WS_SUCCESS;
        }
        else {
            WLOG(WS_LOG_DEBUG,
                "DUARE: ECC RS raw to sig fail (%d)",
                ret);
            ret = WS_ECC_E;
        }
    }

    if (ret == WS_SUCCESS) {
        ret = wc_SignatureVerifyHash(
                         hashId,
                         WC_SIGNATURE_TYPE_ECC,
                         digest, digestSz, asnSig, asnSigSz,
                         key_ptr, sizeof *key_ptr);
        if (ret != 0) {
            WLOG(WS_LOG_DEBUG,
                "DUARE: Signature Verify fail (%d)",
                ret);
            ret = WS_ECC_E;
        }
        else {
            ret = WS_SUCCESS;
        }
    }

    if (key_ptr)
        wc_ecc_free(key_ptr);
#ifdef WOLFSSH_SMALL_STACK
    if (asnSig)
        WFREE(asnSig, ssh->ctx->heap, DYNTYPE_STRING);
    if (key_ptr)
        WFREE(key_ptr, ssh->ctx->heap, DYNTYPE_PUBKEY);
#endif
    WLOG(WS_LOG_DEBUG, "Leaving DoUserAuthRequestEcc(), ret = %d", ret);
    return ret;
}


#ifdef WOLFSSH_CERTS
static int DoUserAuthRequestEccCert(WOLFSSH* ssh, WS_UserAuthData_PublicKey* pk,
                                    enum wc_HashType hashId, byte* digest,
                                    word32 digestSz)
{
    const byte* publicKeyType;
    word32 publicKeyTypeSz = 0;
    const byte* r;
    const byte* s;
    word32 sz, rSz, sSz;
    word32 i = 0, asnSigSz = ECDSA_ASN_SIG_SZ;
    int ret = WS_SUCCESS;
    ecc_key *key_ptr = NULL;
    byte* asnSig = NULL;
#ifndef WOLFSSH_SMALL_STACK
    ecc_key s_key;
    byte s_asnSig[ECDSA_ASN_SIG_SZ];
#endif

    WLOG(WS_LOG_DEBUG, "Entering DoUserAuthRequestEccCert()");

    if (ssh == NULL || ssh->ctx == NULL || pk == NULL || digest == NULL ||
            digestSz == 0) {

        ret = WS_BAD_ARGUMENT;
    }

    if (ret == WS_SUCCESS) {
    #ifdef WOLFSSH_SMALL_STACK
        key_ptr = (ecc_key*)WMALLOC(sizeof(ecc_key), ssh->ctx->heap,
                DYNTYPE_PUBKEY);
        asnSigSz = ECDSA_ASN_SIG_SZ;
        asnSig = (byte*)WMALLOC(asnSigSz, ssh->ctx->heap, DYNTYPE_STRING);
        if (key_ptr == NULL || asnSig == NULL)
            ret = WS_MEMORY_E;
    #else
        key_ptr = &s_key;
        asnSig = s_asnSig;
    #endif
    }

    if (ret == WS_SUCCESS) {
        if (wc_ecc_init_ex(key_ptr, ssh->ctx->heap, INVALID_DEVID) != 0) {
            ret = WS_MEMORY_E;
        }
    }

    if (ret == WS_SUCCESS) {
        byte*  pub = NULL;
        word32 pubSz;
        DecodedCert cert;

        wc_InitDecodedCert(&cert, pk->publicKey, pk->publicKeySz,
                ssh->ctx->heap);
        ret = wc_ParseCert(&cert, CA_TYPE, 0, NULL);
        if (ret == 0) {
            ret = wc_GetPubKeyDerFromCert(&cert, NULL, &pubSz);
            if (ret == LENGTH_ONLY_E) {
                pub = (byte*)WMALLOC(pubSz, ssh->ctx->heap, DYNTYPE_PUBKEY);
                if (pub == NULL) {
                    ret = WS_MEMORY_E;
                }
                else {
                    ret = wc_GetPubKeyDerFromCert(&cert, pub, &pubSz);
                }
            }
        }

        if (ret == 0) {
            word32 idx = 0;
            ret = wc_EccPublicKeyDecode(pub, &idx, key_ptr, pubSz);
        }

        if (ret != 0 && ret != WS_MEMORY_E) {
            WLOG(WS_LOG_DEBUG, "Could not decode public key");
            ret = WS_CRYPTO_FAILED;
        }

        if (pub != NULL)
            WFREE(pub, ssh->ctx->heap, DYNTYPE_PUBKEY);
        wc_FreeDecodedCert(&cert);
    }

    /* Bind the certificate's key to the declared algorithm so one credential
     * cannot authenticate under multiple x509v3-ecdsa-* names, matching the
     * ParseECCPubKeyCert() binding on the host-key path. */
    if (ret == WS_SUCCESS) {
        int expectedCurve;
        int actualCurve;

        expectedCurve = wcPrimeForId(NameToId(
                (const char*)pk->publicKeyType, pk->publicKeyTypeSz));
        if (key_ptr->dp != NULL) {
            actualCurve = key_ptr->dp->id;
        }
        else {
            actualCurve = wc_ecc_get_curve_id(key_ptr->idx);
        }
        if (expectedCurve == ECC_CURVE_INVALID ||
                actualCurve != expectedCurve) {
            WLOG(WS_LOG_DEBUG, "DUAREC: certificate key curve does not "
                    "match the declared algorithm");
            ret = WS_INVALID_PRIME_CURVE;
        }
    }

    if (ret == WS_SUCCESS) {
        i = 0;
        /* First check that the signature's public key type matches the one
         * we are expecting. */
        ret = GetSize(&publicKeyTypeSz, pk->signature, pk->signatureSz, &i);
    }

    /* RFC 6187 Section 3.4: the signature is named for the underlying
     * ecdsa-sha2 algorithm; the declared x509v3 name is also accepted. */
    if (ret == WS_SUCCESS) {
        byte declaredId;
        byte sigId;

        publicKeyType = pk->signature + i;
        i += publicKeyTypeSz;

        declaredId = NameToId((const char*)pk->publicKeyType,
                pk->publicKeyTypeSz);
        sigId = NameToId((const char*)publicKeyType, publicKeyTypeSz);
        if (sigId != declaredId
                && !(declaredId == ID_X509V3_ECDSA_SHA2_NISTP256
                    && sigId == ID_ECDSA_SHA2_NISTP256)
                && !(declaredId == ID_X509V3_ECDSA_SHA2_NISTP384
                    && sigId == ID_ECDSA_SHA2_NISTP384)
                && !(declaredId == ID_X509V3_ECDSA_SHA2_NISTP521
                    && sigId == ID_ECDSA_SHA2_NISTP521)) {
            WLOG(WS_LOG_DEBUG,
                 "Signature's type does not match public key type");
            ret = WS_INVALID_ALGO_ID;
        }
    }

    if (ret == WS_SUCCESS) {
        /* Get the size of the signature blob. */
        ret = GetSize(&sz, pk->signature, pk->signatureSz, &i);
    }

    if (ret == WS_SUCCESS) {
        ret = GetStringRef(&rSz, &r, pk->signature, pk->signatureSz, &i);
    }

    if (ret == WS_SUCCESS) {
        ret = GetStringRef(&sSz, &s, pk->signature, pk->signatureSz, &i);
    }

    if (ret == WS_SUCCESS) {
        ret = wc_ecc_rs_raw_to_sig(r, rSz, s, sSz,
                asnSig, &asnSigSz);
        if (ret == 0) {
            ret = WS_SUCCESS;
        }
        else {
            WLOG(WS_LOG_DEBUG,
                "DUAREC: ECC RS raw to sig fail (%d)",
                ret);
            ret = WS_ECC_E;
        }
    }

    if (ret == WS_SUCCESS) {
        ret = wc_SignatureVerifyHash(
                         hashId,
                         WC_SIGNATURE_TYPE_ECC,
                         digest, digestSz, asnSig, asnSigSz,
                         key_ptr, sizeof *key_ptr);
        if (ret != 0) {
            WLOG(WS_LOG_DEBUG,
                "DUAREC: Signature Verify fail (%d)",
                ret);
            ret = WS_ECC_E;
        }
        else {
            ret = WS_SUCCESS;
        }
    }

    if (key_ptr)
        wc_ecc_free(key_ptr);
#ifdef WOLFSSH_SMALL_STACK
    if (asnSig)
        WFREE(asnSig, ssh->ctx->heap, DYNTYPE_STRING);
    if (key_ptr)
        WFREE(key_ptr, ssh->ctx->heap, DYNTYPE_PUBKEY);
#endif
    WLOG(WS_LOG_DEBUG, "Leaving DoUserAuthRequestEccCert(), ret = %d", ret);
    return ret;
}
#endif /* WOLFSSH_CERTS */
#endif /* ! WOLFSSH_NO_ECDSA */


#ifndef WOLFSSH_NO_MLDSA
#ifdef WOLFSSH_CERTS
/* Extract ML-DSA public key from X.509 cert blob and import into key. */
static int DoUserAuthRequestMlDsaImportCertPubKey(WOLFSSH* ssh,
        WS_UserAuthData_PublicKey* pk, MlDsaKey* key)
{
    DecodedCert* cert = NULL;
    byte* pubRaw = NULL;
    word32 pubKeySz = 0;
    word32 idx = 0;
    int ret = WS_SUCCESS;

    cert = (DecodedCert*)WMALLOC(sizeof(DecodedCert), ssh->ctx->heap,
            DYNTYPE_CERT);
    if (cert == NULL)
        return WS_MEMORY_E;

    wc_InitDecodedCert(cert, pk->publicKey, pk->publicKeySz, ssh->ctx->heap);
    ret = wc_ParseCert(cert, CA_TYPE, 0, NULL);
    if (ret == 0) {
        ret = wc_GetPubKeyDerFromCert(cert, NULL, &pubKeySz);
        if (ret == WC_NO_ERR_TRACE(LENGTH_ONLY_E)) {
            pubRaw = (byte*)WMALLOC(pubKeySz, ssh->ctx->heap, DYNTYPE_PUBKEY);
            if (pubRaw == NULL) {
                ret = WS_MEMORY_E;
            }
            else {
                ret = wc_GetPubKeyDerFromCert(cert, pubRaw, &pubKeySz);
                if (ret == 0)
                    ret = wc_MlDsaKey_PublicKeyDecode(key, pubRaw, pubKeySz,
                            &idx);
                WFREE(pubRaw, ssh->ctx->heap, DYNTYPE_PUBKEY);
            }
        }
    }
    wc_FreeDecodedCert(cert);
    WFREE(cert, ssh->ctx->heap, DYNTYPE_CERT);
    return ret;
}
#endif /* WOLFSSH_CERTS */

/* Verify an ML-DSA (or ML-DSA cert) public-key user auth request. */
static int DoUserAuthRequestMlDsa(WOLFSSH* ssh,
        WS_UserAuthData_PublicKey* pk, WS_UserAuthData* authData, byte level,
        byte isCert, word32 pubKeyBlobSz)
{
    const byte* publicKeyType;
    const byte* pubRawRef = NULL;
    word32 publicKeyTypeSz = 0;
    word32 pubRawSz = 0;
    word32 sigSz = 0;
    word32 i = 0;
    int ret = WS_SUCCESS;
    int wcRet = 0;
    int mlDsaInit = 0;
    MlDsaKey *key_ptr = NULL;
    byte* checkData = NULL;
    word32 checkDataSz = 0;

    WLOG(WS_LOG_DEBUG, "Entering DoUserAuthRequestMlDsa()");

    if (ssh == NULL || ssh->ctx == NULL || pk == NULL || authData == NULL) {
        ret = WS_BAD_ARGUMENT;
    }

    if (ret == WS_SUCCESS) {
        key_ptr = (MlDsaKey*)WMALLOC(sizeof(MlDsaKey), ssh->ctx->heap,
                DYNTYPE_PUBKEY);
        if (key_ptr == NULL)
            ret = WS_MEMORY_E;
    }

    if (ret == WS_SUCCESS) {
        wcRet = wc_MlDsaKey_Init(key_ptr, ssh->ctx->heap, INVALID_DEVID);
        if (wcRet == 0) {
            mlDsaInit = 1;
            wcRet = wc_MlDsaKey_SetParams(key_ptr, level);
        }
        if (wcRet != 0) {
            ret = WS_CRYPTO_FAILED;
        }
    }

    if (ret == WS_SUCCESS) {
        if (isCert) {
#ifdef WOLFSSH_CERTS
            ret = DoUserAuthRequestMlDsaImportCertPubKey(ssh, pk, key_ptr);
#else
            ret = WS_INVALID_ALGO_ID;
#endif
        }
        else {
            /* Check that the public key's type matches what we expect. */
            ret = GetSize(&publicKeyTypeSz, pk->publicKey, pk->publicKeySz, &i);

            if (ret == WS_SUCCESS) {
                publicKeyType = pk->publicKey + i;
                i += publicKeyTypeSz;
                if (publicKeyTypeSz != pk->publicKeyTypeSz
                        || WMEMCMP(publicKeyType,
                                pk->publicKeyType, publicKeyTypeSz) != 0) {
                    WLOG(WS_LOG_DEBUG,
                        "Public Key's type does not match public key type");
                    ret = WS_INVALID_ALGO_ID;
                }
            }

            if (ret == WS_SUCCESS) {
                ret = GetStringRef(&pubRawSz, &pubRawRef, pk->publicKey,
                        pk->publicKeySz, &i);
                if (ret == WS_SUCCESS)
                    ret = wc_MlDsaKey_ImportPubRaw(key_ptr, pubRawRef,
                            pubRawSz);
            }
        }
    }

    if (ret != 0) {
        WLOG(WS_LOG_DEBUG, "Could not decode public key (%d)", ret);
        if (ret != WS_MEMORY_E && ret != WS_BAD_ARGUMENT &&
            ret != WS_INVALID_ALGO_ID) {
            ret = WS_CRYPTO_FAILED;
        }
    }

    /* Verify signature */
    if (ret == WS_SUCCESS) {
        i = 0;
        ret = GetSize(&publicKeyTypeSz, pk->signature, pk->signatureSz, &i);
    }

    if (ret == WS_SUCCESS) {
        publicKeyType = pk->signature + i;
        i += publicKeyTypeSz;

        /* Intentionally stricter than DoUserAuthRequestRsaCert (RFC 6187
         * Section 5): X.509 SSH is still draft with no settled "underlying
         * algorithm name" wire convention, so require the inner signature
         * type to match x509v3-ssh-mldsa-XX exactly until the draft settles. */
        if (publicKeyTypeSz != pk->publicKeyTypeSz
            || WMEMCMP(publicKeyType, pk->publicKeyType,
                    publicKeyTypeSz) != 0) {

            WLOG(WS_LOG_DEBUG,
                 "Signature's type does not match public key type");
            ret = WS_INVALID_ALGO_ID;
        }
    }

    if (ret == WS_SUCCESS) {
        ret = GetSize(&sigSz, pk->signature, pk->signatureSz, &i);
    }

    if (ret == WS_SUCCESS) {
        word32 dataToSignSz = authData->usernameSz +
                              authData->serviceNameSz +
                              authData->authNameSz + BOOLEAN_SZ +
                              pk->publicKeyTypeSz + pubKeyBlobSz +
                              (UINT32_SZ * 5);
        checkDataSz = UINT32_SZ + ssh->sessionIdSz + MSG_ID_SZ + dataToSignSz;
        checkData = (byte*)WMALLOC(checkDataSz, ssh->ctx->heap, DYNTYPE_TEMP);
        if (checkData == NULL) {
            ret = WS_MEMORY_E;
        }
        else {
            word32 idx = 0;
            c32toa(ssh->sessionIdSz, checkData + idx);
            idx += UINT32_SZ;
            WMEMCPY(checkData + idx, ssh->sessionId, ssh->sessionIdSz);
            idx += ssh->sessionIdSz;
            checkData[idx++] = MSGID_USERAUTH_REQUEST;
            WMEMCPY(checkData + idx, pk->dataToSign, dataToSignSz);
        }
    }

    if (ret == WS_SUCCESS) {
        int status = 0;
        ret = wc_MlDsaKey_VerifyCtx(key_ptr, pk->signature + i, sigSz,
                                    NULL, 0, checkData, checkDataSz, &status);
        if (ret != 0) {
            WLOG(WS_LOG_DEBUG, "DUARMlDsa: Signature Verify fail (%d)", ret);
            ret = WS_CRYPTO_FAILED;
        }
        else if (status != 1) {
            ret = WS_MLDSA_E;
        }
    }

    if (checkData != NULL) {
        WS_FORCEZERO(checkData, checkDataSz);
        WFREE(checkData, ssh->ctx->heap, DYNTYPE_TEMP);
    }

    if (key_ptr != NULL) {
        if (mlDsaInit)
            wc_MlDsaKey_Free(key_ptr);
        WFREE(key_ptr, ssh->ctx->heap, DYNTYPE_PUBKEY);
    }

    WLOG(WS_LOG_DEBUG, "Leaving DoUserAuthRequestMlDsa(), ret = %d", ret);
    return ret;
}
#endif /* !WOLFSSH_NO_MLDSA */


#ifndef WOLFSSH_NO_ED25519
static int DoUserAuthRequestEd25519(WOLFSSH* ssh,
        WS_UserAuthData_PublicKey* pk, WS_UserAuthData* authData)
{
    const byte* publicKeyType;
    byte temp[32];
    word32 publicKeyTypeSz = 0;
    word32 sz, qSz;
    word32 i = 0;
    int ret = WS_SUCCESS;
    ed25519_key *key_ptr = NULL;
#ifndef WOLFSSH_SMALL_STACK
    ed25519_key s_key;
#endif

    WLOG(WS_LOG_DEBUG, "Entering DoUserAuthRequestEd25519()");

    if (ssh == NULL || ssh->ctx == NULL || pk == NULL || authData == NULL) {
        ret = WS_BAD_ARGUMENT;
    }

    if (ret == WS_SUCCESS) {
#ifdef WOLFSSH_SMALL_STACK
    key_ptr = (ed25519_key*)WMALLOC(sizeof(ed25519_key), ssh->ctx->heap,
            DYNTYPE_PUBKEY);
    if (key_ptr == NULL)
        ret = WS_MEMORY_E;
#else
    key_ptr = &s_key;
#endif
    }

    if (ret == WS_SUCCESS) {
        if (wc_ed25519_init_ex(key_ptr, ssh->ctx->heap, INVALID_DEVID) != 0) {
            ret = WS_CRYPTO_FAILED;
        }
    }

    /* First check that the public key's type matches the one we are
     * expecting. */
    if (ret == WS_SUCCESS)
        ret = GetSize(&publicKeyTypeSz, pk->publicKey, pk->publicKeySz, &i);

    if (ret == WS_SUCCESS) {
        publicKeyType = pk->publicKey + i;
        i += publicKeyTypeSz;
        if (publicKeyTypeSz != pk->publicKeyTypeSz
                || WMEMCMP(publicKeyType,
                        pk->publicKeyType, publicKeyTypeSz) != 0) {
            WLOG(WS_LOG_DEBUG,
                "Public Key's type does not match public key type");
            ret = WS_INVALID_ALGO_ID;
        }
    }
    if (ret == WS_SUCCESS) {
        ret = GetSize(&qSz, pk->publicKey, pk->publicKeySz, &i);
    }

    if (ret == WS_SUCCESS) {
        if (wc_ed25519_import_public(pk->publicKey + i, qSz, key_ptr) != 0) {
            WLOG(WS_LOG_DEBUG, "Could not decode public key");
            ret = WS_CRYPTO_FAILED;
        }
    }

    if (ret == WS_SUCCESS) {
        i = 0;
        /* First check that the signature's public key type matches the one
         * we are expecting. */
        ret = GetSize(&publicKeyTypeSz, pk->signature, pk->signatureSz, &i);
    }

    if (ret == WS_SUCCESS) {
        publicKeyType = pk->signature + i;
        i += publicKeyTypeSz;

        if (publicKeyTypeSz != pk->publicKeyTypeSz
            || WMEMCMP(publicKeyType, pk->publicKeyType,
                    publicKeyTypeSz) != 0) {

            WLOG(WS_LOG_DEBUG,
                 "Signature's type does not match public key type");
            ret = WS_INVALID_ALGO_ID;
        }
    }

    if (ret == WS_SUCCESS) {
        /* Get the size of the signature blob. */
        ret = GetSize(&sz, pk->signature, pk->signatureSz, &i);
    }

    if (ret == WS_SUCCESS) {
        ret = wc_ed25519_verify_msg_init(pk->signature + i, sz,
                key_ptr, (byte)Ed25519, NULL, 0);
    }

    if (ret == WS_SUCCESS) {
        c32toa(ssh->sessionIdSz, temp);
        ret = wc_ed25519_verify_msg_update(temp, UINT32_SZ, key_ptr);
    }

    if (ret == WS_SUCCESS) {
        ret = wc_ed25519_verify_msg_update(ssh->sessionId, ssh->sessionIdSz,
                key_ptr);
    }

    if (ret == WS_SUCCESS) {
        temp[0] = MSGID_USERAUTH_REQUEST;
        ret = wc_ed25519_verify_msg_update(temp, MSG_ID_SZ, key_ptr);
    }

    /* Prefer the on-the-wire signed length, which stays right when the public
     * key field was replaced by a certificate; else sum the field sizes. */
    if (ret == WS_SUCCESS) {
        word32 dataToSignSz = pk->dataToSignSz;
        if (dataToSignSz == 0) {
            dataToSignSz = authData->usernameSz +
                    authData->serviceNameSz +
                    authData->authNameSz + BOOLEAN_SZ +
                    pk->publicKeyTypeSz + pk->publicKeySz +
                    (UINT32_SZ * 5);
        }
        ret = wc_ed25519_verify_msg_update(pk->dataToSign, dataToSignSz,
                key_ptr);
    }

    if (ret == WS_SUCCESS) {
        int status = 0;
        int verifyRet = wc_ed25519_verify_msg_final(pk->signature + i, sz,
                &status, key_ptr);
        if (verifyRet != 0) {
            WLOG(WS_LOG_DEBUG,
                    "DUAREd: Signature Verify fail (%d)", verifyRet);
            ret = WS_CRYPTO_FAILED;
        }
        else if (status == 0)
            ret = WS_ED25519_E;
    }

    if (key_ptr) {
        wc_ed25519_free(key_ptr);
#ifdef WOLFSSH_SMALL_STACK
        WFREE(key_ptr, ssh->ctx->heap, DYNTYPE_PUBKEY);
#endif
    }

    WLOG(WS_LOG_DEBUG, "Leaving DoUserAuthRequestEd25519(), ret = %d", ret);
    return ret;
}
#endif /* !WOLFSSH_NO_ED25519 */

#ifndef WOLFSSH_NO_PUBKEY_AUTH
/* Returns 1 if name is one of the comma-separated names in list, else 0. */
static int NameInList(const char* list, const byte* name, word32 nameSz)
{
    word32 listSz = AlgoListSz(list);
    word32 start = 0, i;

    if (name == NULL || nameSz == 0)
        return 0;

    for (i = 0; i <= listSz; i++) {
        if (i == listSz || list[i] == ',') {
            if (i - start == nameSz
                    && WMEMCMP(list + start, name, nameSz) == 0) {
                return 1;
            }
            start = i + 1;
        }
    }

    return 0;
}

/* Utility for DoUserAuthRequest() */
static int DoUserAuthRequestPublicKey(WOLFSSH* ssh, WS_UserAuthData* authData,
                                      byte* buf, word32 len, word32* idx)
{
    const byte* pubKeyAlgo = NULL;
    const byte* pubKeyBlob = NULL;
    const byte* pubKeyFmt = NULL;
    const byte* sig = NULL;
    const byte* sigAlgo = NULL;
    const byte* sigBlob = NULL;
    word32 pubKeyAlgoSz = 0;
    word32 pubKeyBlobSz = 0;
    word32 pubKeyFmtSz = 0;
    word32 sigSz = 0;
    word32 sigAlgoSz = 0;
    word32 sigBlobSz = 0;
    word32 begin;
    int ret = WS_SUCCESS;
    int authFailure = 0, authRejected = 0;
    int partialSuccess = 0;
    byte hasSig = 0;
    byte pkTypeId = ID_NONE;
#ifdef WOLFSSH_OSSH_CERTS
    byte* osshUserKey = NULL;
    byte sigId;
    int sigOk;
    #ifndef WOLFSSH_NO_RSA
    byte certSigId;
    #endif
#endif

    WLOG(WS_LOG_DEBUG, "Entering DoUserAuthRequestPublicKey()");

    if (ssh == NULL || authData == NULL ||
        buf == NULL || len == 0 || idx == NULL) {

        ret = WS_BAD_ARGUMENT;
    }

    /* Parse the message first. */
    if (ret == WS_SUCCESS) {
        begin = *idx;
        ret = GetBoolean(&hasSig, buf, len, &begin);
    }
    if (ret == WS_SUCCESS) {
        ret = GetStringRef(&pubKeyAlgoSz, &pubKeyAlgo, buf, len, &begin);
    }
    if (ret == WS_SUCCESS) {
        ret = GetStringRef(&pubKeyBlobSz, &pubKeyBlob, buf, len, &begin);
    }
    if (ret == WS_SUCCESS && hasSig) {
        ret = GetStringRef(&sigSz, &sig, buf, len, &begin);
    }
    if (ret == WS_SUCCESS) {
        ret = CheckMsgEnd(ssh, len, begin);
    }
    if (ret == WS_SUCCESS) {
        *idx = begin;
    }

    /* Fill out the authData. */
    if (ret == WS_SUCCESS) {
        authData->type = WOLFSSH_USERAUTH_PUBLICKEY;
        authData->sf.publicKey.hasSignature = hasSig;
        authData->sf.publicKey.publicKeyType = pubKeyAlgo;
        authData->sf.publicKey.publicKeyTypeSz = pubKeyAlgoSz;
        authData->sf.publicKey.publicKey = pubKeyBlob;
        authData->sf.publicKey.publicKeySz = pubKeyBlobSz;
        authData->sf.publicKey.signature = sig;
        authData->sf.publicKey.signatureSz = sigSz;
        /* Signed region length, from the wire so it survives the public key
         * field being a certificate. Left 0 on the no-signature probe. */
        if (hasSig) {
            authData->sf.publicKey.dataToSignSz = len - sigSz - LENGTH_SZ;
        }
    }

    /* Parse the public key format, signature algo, and signature blob. */
    if (ret == WS_SUCCESS) {
        /* Server expects openssh style ssh-rsa base64encoded public key */
        begin = 0;
        ret = GetStringRef(&pubKeyFmtSz, &pubKeyFmt,
                pubKeyBlob, pubKeyBlobSz, &begin);
        if (ret != WS_SUCCESS) {
            WLOG(WS_LOG_DEBUG, "DUARPK: Invalid public key format: "
                               "example: \"ssh-rsa\"");
        }
    }

    if (hasSig) {
        if (ret == WS_SUCCESS) {
            begin = 0;
            ret = GetStringRef(&sigAlgoSz, &sigAlgo, sig, sigSz, &begin);
        }
        if (ret == WS_SUCCESS) {
            ret = GetStringRef(&sigBlobSz, &sigBlob, sig, sigSz, &begin);
        }
    }

    if (ret == WS_SUCCESS) {
        pkTypeId = NameToId((const char*)pubKeyAlgo, pubKeyAlgoSz);
        if (pkTypeId == ID_UNKNOWN) {
            WLOG(WS_LOG_DEBUG, "DUARPK: Unknown / Unsupported key type");
            authFailure = 1;
        }
    }
    if (ret == WS_SUCCESS && !authFailure) {
        byte matchId;

        matchId = MatchIdLists(WOLFSSH_ENDPOINT_SERVER, &pkTypeId, 1,
                cannedKeyAlgoClient, cannedKeyAlgoClientSz);
        if (matchId == ID_UNKNOWN) {
            WLOG(WS_LOG_DEBUG, "DUARPK: Signature type unsupported");
            authFailure = 1;
        }
    }
    /* Only accept what server-sig-algs advertises, RFC 8308 section 3.1.
     * Match the name the client sent, not its ID: the OpenSSH RSA
     * certificate names share one ID but carry different hashes. A NULL
     * list advertises nothing and leaves only the build's own check
     * above. */
    if (ret == WS_SUCCESS && !authFailure
            && ssh->algoListKeyAccepted != NULL
            && !NameInList(ssh->algoListKeyAccepted,
                    pubKeyAlgo, pubKeyAlgoSz)) {
        WLOG(WS_LOG_DEBUG, "DUARPK: Key type not in accepted list");
        authFailure = 1;
    }

    #ifdef WOLFSSH_CERTS
    if (ret == WS_SUCCESS && !authFailure) {
        if (pkTypeId == ID_X509V3_SSH_RSA
                || pkTypeId == ID_X509V3_ECDSA_SHA2_NISTP256
                || pkTypeId == ID_X509V3_ECDSA_SHA2_NISTP384
                || pkTypeId == ID_X509V3_ECDSA_SHA2_NISTP521
    #ifndef WOLFSSH_NO_MLDSA44
                || pkTypeId == ID_X509V3_MLDSA44
    #endif
    #ifndef WOLFSSH_NO_MLDSA65
                || pkTypeId == ID_X509V3_MLDSA65
    #endif
    #ifndef WOLFSSH_NO_MLDSA87
                || pkTypeId == ID_X509V3_MLDSA87
    #endif
                ) {
            byte *cert = NULL;
            word32 certSz = 0;

            if (hasSig) {
                ret = ParseCertChainVerify(ssh,
                        (byte*)pubKeyBlob, pubKeyBlobSz, &cert, &certSz);
            }
            else {
                ret = ParseLeafCert((byte*)pubKeyBlob, pubKeyBlobSz,
                        &cert, &certSz);
            }
            if (ret == WS_SUCCESS && cert != NULL && certSz != 0) {
                authData->sf.publicKey.publicKey = cert;
                authData->sf.publicKey.publicKeySz = certSz;
                authData->sf.publicKey.isCert = 1;
            }
            else {
                WLOG(WS_LOG_DEBUG, "DUARPK: cannot parse client cert chain");
                ret = WS_SUCCESS;
                authFailure = 1;
            }
        }
    }
    #endif /* WOLFSSH_CERTS */

    #ifdef WOLFSSH_OSSH_CERTS
    if (ret == WS_SUCCESS && !authFailure) {
        if (pkTypeId == ID_OSSH_CERT_RSA
                || pkTypeId == ID_OSSH_CERT_ECDSA_SHA2_NISTP256
                || pkTypeId == ID_OSSH_CERT_ECDSA_SHA2_NISTP384
                || pkTypeId == ID_OSSH_CERT_ECDSA_SHA2_NISTP521
                || pkTypeId == ID_OSSH_CERT_ED25519) {
            WS_OsshCert cert;
            int rc;

            rc = OsshCertParse(&cert, pkTypeId, (byte*)pubKeyBlob,
                    pubKeyBlobSz);
            if (rc == WS_SUCCESS) {
                rc = OsshCertCheckType(&cert);
            }
            if (rc == WS_SUCCESS) {
                rc = OsshCertVerifySignature(&cert, ssh->ctx->heap);
            }
            if (rc == WS_SUCCESS) {
                /* Audit trail: record the certificate identity (key id and
                 * serial) whose CA signature just verified. */
                WLOG(WS_LOG_DEBUG,
                    "DUARPK: OpenSSH certificate verified, key ID \"%.*s\", "
                    "serial %llu",
                    (int)cert.keyIdSz, cert.keyId,
                    (unsigned long long)cert.serial);
            }
            /* Reject unknown critical options; extract force-command,
             * source-address and permit-* for the application to enforce. */
            if (rc == WS_SUCCESS) {
                rc = OsshCertCheckOptions(&cert);
            }
            if (rc == WS_SUCCESS) {
                /* Reconstruct the base user public key as [type][params] so
                 * the standard per-algorithm verifier can check the user's
                 * signature against the certified key. */
                const char* baseName = IdToName(cert.baseTypeId);
                word32 baseNameSz = (word32)WSTRLEN(baseName);
                word32 ukSz = LENGTH_SZ + baseNameSz + cert.userKeyParmsSz;

                osshUserKey = (byte*)WMALLOC(ukSz, ssh->ctx->heap,
                        DYNTYPE_PUBKEY);
                if (osshUserKey == NULL) {
                    rc = WS_MEMORY_E;
                }
                else {
                    c32toa(baseNameSz, osshUserKey);
                    WMEMCPY(osshUserKey + LENGTH_SZ, baseName, baseNameSz);
                    WMEMCPY(osshUserKey + LENGTH_SZ + baseNameSz,
                            cert.userKeyParms, cert.userKeyParmsSz);

                    authData->sf.publicKey.publicKey = osshUserKey;
                    authData->sf.publicKey.publicKeySz = ukSz;
                    authData->sf.publicKey.publicKeyType =
                            osshUserKey + LENGTH_SZ;
                    authData->sf.publicKey.publicKeyTypeSz = baseNameSz;
                    authData->sf.publicKey.isOsshCert = 1;
                    authData->sf.publicKey.caKey = cert.caKey;
                    authData->sf.publicKey.caKeySz = cert.caKeySz;
                    authData->sf.publicKey.principals = cert.principals;
                    authData->sf.publicKey.principalsSz = cert.principalsSz;
                    authData->sf.publicKey.validAfter = cert.validAfter;
                    authData->sf.publicKey.validBefore = cert.validBefore;
                    authData->sf.publicKey.forceCommand = cert.forceCommand;
                    authData->sf.publicKey.forceCommandSz = cert.forceCommandSz;
                    authData->sf.publicKey.sourceAddress = cert.sourceAddress;
                    authData->sf.publicKey.sourceAddressSz =
                            cert.sourceAddressSz;
                    authData->sf.publicKey.permits = cert.permits;

                    /* Verify the user signature by its own algorithm (it
                     * carries the negotiated hash); the no-signature probe uses
                     * the base key type, bound to the cert key family. */
                    if (hasSig) {
                        sigId = NameToId((const char*)sigAlgo, sigAlgoSz);

                        switch (cert.baseTypeId) {
                        #ifndef WOLFSSH_NO_RSA
                            case ID_SSH_RSA:
                                sigOk = (sigId == ID_RSA_SHA2_256
                                      || sigId == ID_RSA_SHA2_512);
                            #if defined(WOLFSSH_NO_SHA1_SOFT_DISABLE) && \
                                !defined(WOLFSSH_NO_SSH_RSA_SHA1)
                                sigOk = sigOk || (sigId == ID_SSH_RSA);
                            #endif
                                /* An rsa-sha2-* certificate name binds its
                                 * hash. The legacy ssh-rsa-cert name takes
                                 * any of them, as OpenSSH's sshd allows:
                                 * clients before the rsa-sha2-* names sign
                                 * with SHA-2 under it. */
                                certSigId = OsshRsaCertNameSigId(pubKeyAlgo,
                                        pubKeyAlgoSz);
                                if (certSigId != ID_SSH_RSA)
                                    sigOk = sigOk && (sigId == certSigId);
                                break;
                        #endif
                        #ifndef WOLFSSH_NO_ECDSA
                            case ID_ECDSA_SHA2_NISTP256:
                            case ID_ECDSA_SHA2_NISTP384:
                            case ID_ECDSA_SHA2_NISTP521:
                                sigOk = (sigId == cert.baseTypeId);
                                break;
                        #endif
                        #ifndef WOLFSSH_NO_ED25519
                            case ID_ED25519:
                                sigOk = (sigId == ID_ED25519);
                                break;
                        #endif
                            default:
                                sigOk = 0;
                        }

                        if (sigOk) {
                            pkTypeId = sigId;
                            /* The verifier matches the signature algorithm
                             * against publicKeyType, and for RSA that name
                             * (rsa-sha2-*) is not the base key type. */
                            authData->sf.publicKey.publicKeyType = sigAlgo;
                            authData->sf.publicKey.publicKeyTypeSz = sigAlgoSz;
                        }
                        else {
                            WLOG(WS_LOG_DEBUG, "DUARPK: OSSH cert signature "
                                "algorithm does not match certificate key "
                                "type");
                            rc = WS_INVALID_ALGO_ID;
                        }
                    }
                    else {
                        pkTypeId = cert.baseTypeId;
                    }
                }
            }
            if (rc != WS_SUCCESS) {
                WLOG(WS_LOG_DEBUG, "DUARPK: OSSH cert rejected (%d)", rc);
                authFailure = 1;
                ret = WS_SUCCESS;
            }
        }
    }
    #endif /* WOLFSSH_OSSH_CERTS */

    if (ret == WS_SUCCESS && !authFailure) {
        if (ssh->ctx->userAuthCb != NULL) {
            WLOG(WS_LOG_DEBUG, "DUARPK: Calling the userauth callback");
            ret = ssh->ctx->userAuthCb(WOLFSSH_USERAUTH_PUBLICKEY,
                                       authData, ssh->userAuthCtx);
            WLOG(WS_LOG_DEBUG, "DUARPK: callback result = %d", ret);

        #ifdef DEBUG_WOLFSSH
            switch (ret) {
                case WOLFSSH_USERAUTH_SUCCESS:
                    WLOG(WS_LOG_DEBUG, "DUARPK: user auth success");
                    break;

                case WOLFSSH_USERAUTH_INVALID_PUBLICKEY:
                    WLOG(WS_LOG_DEBUG, "DUARPK: client key invalid");
                    break;

                case WOLFSSH_USERAUTH_INVALID_USER:
                    WLOG(WS_LOG_DEBUG, "DUARPK: public key user rejected");
                    break;

                case WOLFSSH_USERAUTH_FAILURE:
                    WLOG(WS_LOG_DEBUG, "DUARPK: public key general failure");
                    break;

                case WOLFSSH_USERAUTH_INVALID_AUTHTYPE:
                    WLOG(WS_LOG_DEBUG, "DUARPK: public key invalid auth type");
                    break;

                case WOLFSSH_USERAUTH_REJECTED:
                    WLOG(WS_LOG_DEBUG, "DUARPK: public key rejected");
                    break;

                case WOLFSSH_USERAUTH_PARTIAL_SUCCESS:
                    WLOG(WS_LOG_DEBUG, "DUARPK: user auth partial success");
                    break;

                case WOLFSSH_USERAUTH_WOULD_BLOCK:
                    WLOG(WS_LOG_DEBUG, "DUARPK: userauth callback would block");
                    break;

                default:
                    WLOG(WS_LOG_DEBUG,
                        "Unexpected return value from Auth callback");
            }
        #endif

            if (ret == WOLFSSH_USERAUTH_WOULD_BLOCK) {
                ret = WS_AUTH_PENDING;
            }
            else if (ret == WOLFSSH_USERAUTH_REJECTED) {
                authFailure = 1;
                authRejected = 1;
                ret = WS_USER_AUTH_E;
            }
            else {
                if (ret == WOLFSSH_USERAUTH_PARTIAL_SUCCESS) {
                    partialSuccess = 1;
                }
                else if (ret != WOLFSSH_USERAUTH_SUCCESS) {
                    authFailure = 1;
                }
                ret = WS_SUCCESS;
            }
        }
        else {
            WLOG(WS_LOG_DEBUG, "DUARPK: no userauth callback set");
            authFailure = 1;
        }
    }

    if (ret == WS_SUCCESS && !authFailure) {
        if (!hasSig) {
            WLOG(WS_LOG_DEBUG, "DUARPK: Send the PK OK");
            ret = SendUserAuthPkOk(ssh,
                    pubKeyAlgo, pubKeyAlgoSz, pubKeyBlob, pubKeyBlobSz);
        }
        else {
            if (pkTypeId == ID_ED25519) {
#ifndef WOLFSSH_NO_ED25519
                ret = DoUserAuthRequestEd25519(ssh,
                        &authData->sf.publicKey, authData);
#else
                ret = WS_INVALID_ALGO_ID;
#endif
            }
#ifndef WOLFSSH_NO_MLDSA
            else if (pkTypeId == ID_MLDSA44 ||
                     pkTypeId == ID_MLDSA65 ||
                     pkTypeId == ID_MLDSA87) {
                int mlLevel = KeyIdToMlDsaLevel(pkTypeId);
                if (mlLevel < 0)
                    ret = WS_INVALID_ALGO_ID;
                else
                    ret = DoUserAuthRequestMlDsa(ssh, &authData->sf.publicKey,
                              authData, (byte)mlLevel, 0, pubKeyBlobSz);
            }
            else if (pkTypeId == ID_X509V3_MLDSA44 ||
                     pkTypeId == ID_X509V3_MLDSA65 ||
                     pkTypeId == ID_X509V3_MLDSA87) {
                int mlLevel = KeyIdToMlDsaLevel(pkTypeId);
                if (mlLevel < 0)
                    ret = WS_INVALID_ALGO_ID;
                else
                    ret = DoUserAuthRequestMlDsa(ssh, &authData->sf.publicKey,
                              authData, (byte)mlLevel, 1, pubKeyBlobSz);
            }
            else if (IsCompositeMlDsaId(pkTypeId)) {
                ret = DoUserAuthRequestMlDsaComposite(ssh,
                          &authData->sf.publicKey,
                          authData, pkTypeId, pubKeyBlobSz);
            }
#endif
            else {
                wc_HashAlg hash;
                byte digest[WC_MAX_DIGEST_SIZE];
                word32 digestSz = 0;
                enum wc_HashType hashId = WC_HASH_TYPE_SHA;

                if (ret == WS_SUCCESS) {
                    hashId = HashForId(pkTypeId);
                    WMEMSET(digest, 0, sizeof(digest));
                    ret = wc_HashGetDigestSize(hashId);
                    if (ret > 0) {
                        digestSz = ret;
                        ret = 0;
                    }
                }

                if (ret == 0)
                    ret = wc_HashInit(&hash, hashId);

                if (ret == 0) {
                    c32toa(ssh->sessionIdSz, digest);
                    ret = HashUpdate(&hash, hashId, digest, UINT32_SZ);
                }

                if (ret == 0)
                    ret = HashUpdate(&hash, hashId,
                                        ssh->sessionId, ssh->sessionIdSz);

                if (ret == 0) {
                    digest[0] = MSGID_USERAUTH_REQUEST;
                    ret = HashUpdate(&hash, hashId, digest, MSG_ID_SZ);
                }

                /* The remaining signed fields are already in the buffer;
                 * dataToSignSz holds their total. */
                if (ret == 0) {
                    ret = HashUpdate(&hash, hashId,
                            authData->sf.publicKey.dataToSign,
                            authData->sf.publicKey.dataToSignSz);
                }
                if (ret == 0) {
                    ret = wc_HashFinal(&hash, hashId, digest);

                    if (ret != 0)
                        ret = WS_CRYPTO_FAILED;
                    else
                        ret = WS_SUCCESS;
                }
                wc_HashFree(&hash, hashId);

                if (ret == WS_SUCCESS) {
                    WLOG(WS_LOG_DEBUG, "Verify user signature type: %s",
                            IdToName(pkTypeId));

                    switch (pkTypeId) {
                        #ifndef WOLFSSH_NO_RSA
                        case ID_SSH_RSA:
                        case ID_RSA_SHA2_256:
                        case ID_RSA_SHA2_512:
                            ret = DoUserAuthRequestRsa(ssh,
                                    &authData->sf.publicKey,
                                    hashId, digest, digestSz);
                            break;
                        #ifdef WOLFSSH_CERTS
                        case ID_X509V3_SSH_RSA:
                            ret = DoUserAuthRequestRsaCert(ssh,
                                    &authData->sf.publicKey,
                                    hashId, digest, digestSz);
                            break;
                        #endif
                        #endif
                        #ifndef WOLFSSH_NO_ECDSA
                        case ID_ECDSA_SHA2_NISTP256:
                        case ID_ECDSA_SHA2_NISTP384:
                        case ID_ECDSA_SHA2_NISTP521:
                            ret = DoUserAuthRequestEcc(ssh,
                                    &authData->sf.publicKey,
                                    hashId, digest, digestSz);
                            break;
                        #ifdef WOLFSSH_CERTS
                        case ID_X509V3_ECDSA_SHA2_NISTP256:
                        case ID_X509V3_ECDSA_SHA2_NISTP384:
                        case ID_X509V3_ECDSA_SHA2_NISTP521:
                            ret = DoUserAuthRequestEccCert(ssh,
                                    &authData->sf.publicKey,
                                    hashId, digest, digestSz);
                            break;
                        #endif
                        #endif
                        default:
                            ret = WS_INVALID_ALGO_ID;
                    }
                }

                /* Only the RSA and ECDSA arms above read the digest size;
                 * with both compiled out the switch is just the default. */
                WOLFSSH_UNUSED(digestSz);
                WS_FORCEZERO(digest, sizeof(digest));
            }

            if (ret != WS_SUCCESS) {
                if (ssh->ctx->userAuthResultCb) {
                    ssh->ctx->userAuthResultCb(WOLFSSH_USERAUTH_FAILURE,
                            authData, ssh->userAuthResultCtx);
                }
                WLOG(WS_LOG_DEBUG, "DUARPK: signature compare failure : [%d]",
                        ret);
                authFailure = 1;
            }
            else {
                if (ssh->ctx->userAuthResultCb) {
                    if (ssh->ctx->userAuthResultCb(WOLFSSH_USERAUTH_SUCCESS,
                            authData, ssh->userAuthResultCtx) != WS_SUCCESS) {

                        WLOG(WS_LOG_DEBUG, "DUARPK: user overriding success");
                        authFailure = 1;
                    }
                }
                if (!authFailure && !partialSuccess) {
                    ssh->clientState = CLIENT_USERAUTH_DONE;
                }
            }
        }
    }

    if (authFailure) {
        /* Count even with partialSuccess set: the callback can grant partial
         * success and the signature still fail. */
        ret = SendUserAuthFailureCount(ssh, 0, 1);
        if (authRejected) {
            ret = WS_USER_AUTH_E;
        }
    }
    else if (partialSuccess && hasSig) {
        ret = SendUserAuthFailureCount(ssh, 1, 1);
    }

#ifdef WOLFSSH_OSSH_CERTS
    if (osshUserKey != NULL) {
        WFREE(osshUserKey, ssh->ctx->heap, DYNTYPE_PUBKEY);
    }
#endif

    WLOG(WS_LOG_DEBUG, "Leaving DoUserAuthRequestPublicKey(), ret = %d", ret);
    return ret;
}
#endif /* !WOLFSSH_NO_PUBKEY_AUTH */


static int DoUserAuthRequest(WOLFSSH* ssh,
                             byte* buf, word32 len, word32* idx)
{
    word32 begin;
    int ret = WS_SUCCESS;
    byte authNameId = ID_UNKNOWN;
    int serviceValid = 1;
    WS_UserAuthData authData;

    WLOG(WS_LOG_DEBUG, "Entering DoUserAuthRequest()");

    if (ssh == NULL || buf == NULL || len == 0 || idx == NULL)
        ret = WS_BAD_ARGUMENT;

    if (ret == WS_SUCCESS) {
        begin = *idx;
        WMEMSET(&authData, 0, sizeof(authData));
        ret = GetStringRef(&authData.usernameSz, &authData.username,
                buf, len, &begin);
    }

    if (ret == WS_SUCCESS) {
        ret = GetStringRef(&authData.serviceNameSz, &authData.serviceName,
                buf, len, &begin);
    }

    if (ret == WS_SUCCESS) {
        if (NameToId((const char*)authData.serviceName, authData.serviceNameSz)
                != ID_SERVICE_CONNECTION) {
            WLOG(WS_LOG_DEBUG, "DUAR: Invalid service name");
            serviceValid = 0;
            /* Refused before method dispatch, which normally updates this
             * state. Drop it here too, else a later INFO_RESPONSE runs
             * against the outstanding exchange. */
            ssh->authId = ID_NONE;
#ifdef WOLFSSH_KEYBOARD_INTERACTIVE
            /* Charge the exchange this refusal abandons, as the dispatch
             * path does; else a peer stretches the cap by alternating
             * keyboard requests with bad service names. */
            if (ssh->kbSetupPending) {
                ssh->kbSetupPending = 0;
                ret = CountUserAuthFailure(ssh);
            }
#endif
            if (ret == WS_SUCCESS) {
                ret = SendUserAuthFailureCount(ssh, 0, 1);
            }
            /* Consume all remaining data */
            *idx = len;
        }
        else {
            ret = GetStringRef(&authData.authNameSz, &authData.authName,
                    buf, len, &begin);
        }
    }

    if (ret == WS_SUCCESS && serviceValid) {
        /* Bind the username to the first userauth request. A later request
         * that changes it ends the session, so a pipelined request cannot
         * rebind a pending keyboard-interactive exchange to another user. */
        if (!ssh->userAuthSeen) {
            ret = wolfSSH_SetUsernameRaw(ssh,
                    authData.username, authData.usernameSz);
            if (ret == WS_SUCCESS)
                ssh->userAuthSeen = 1;
        }
        else if (authData.usernameSz != ssh->userNameSz
                || WMEMCMP(authData.username, ssh->userName,
                        authData.usernameSz) != 0) {
            WLOG(WS_LOG_DEBUG, "DUAR: username change not allowed");
            (void)SendDisconnect(ssh, WOLFSSH_DISCONNECT_PROTOCOL_ERROR);
            ret = WS_INVALID_STATE_E;
        }
    }

    if (ret == WS_SUCCESS && serviceValid) {
        authNameId = NameToId((const char*)authData.authName, authData.authNameSz);
        ssh->authId = authNameId;
        ssh->authRequests++;

#ifdef WOLFSSH_KEYBOARD_INTERACTIVE
        /* An outstanding INFO_REQUEST the peer abandons is charged as a failed
         * attempt no matter which method it switches to next; charging only
         * inside the keyboard branch below let a peer dodge the cap by
         * interleaving abandoned keyboard exchanges with other requests. The
         * new request dispatched below still counts its own failure. */
        if (ssh->kbSetupPending) {
            ssh->kbSetupPending = 0;
            ret = CountUserAuthFailure(ssh);
        }
#endif

        /* Each method branch counts its own failures; it can't be centralized
         * here since handlers return WS_SUCCESS for both success and
         * failure-sent. */
        if (ret != WS_SUCCESS) {
            /* Charging the abandoned keyboard exchange hit the cap and the
             * disconnect is already sent; don't dispatch this request. */
            begin = len;
        }
#ifdef WOLFSSH_ALLOW_NONE_CIPHER
        else if ((authNameId == ID_USERAUTH_PASSWORD
                    || authNameId == ID_USERAUTH_KEYBOARD)
                && IsTransportCleartext(ssh)) {
            /* Refused before the callback sees a cleartext secret. */
            WLOG(WS_LOG_DEBUG, "DUAR: %s refused over the none cipher",
                 IdToName(authNameId));
            /* No exchange started; a later INFO_RESPONSE must not run. */
            ssh->authId = ID_NONE;
            ret = SendUserAuthFailureCount(ssh, 0, 1);
            begin = len;
        }
#endif
        else if (authNameId == ID_USERAUTH_PASSWORD)
            ret = DoUserAuthRequestPassword(ssh, &authData, buf, len, &begin);
#ifdef WOLFSSH_KEYBOARD_INTERACTIVE
        else if (authNameId == ID_USERAUTH_KEYBOARD) {
            /* Skip the language tag and submethods, RFC 4256 section 3.1. */
            ret = GetSkip(buf, len, &begin);
            if (ret == WS_SUCCESS)
                ret = GetSkip(buf, len, &begin);
            if (ret == WS_SUCCESS)
                ret = CheckMsgEnd(ssh, len, begin);
            if (ret == WS_SUCCESS)
                ret = SendUserAuthKeyboardRequest(ssh, &authData);
        }
#endif
#ifndef WOLFSSH_NO_PUBKEY_AUTH
        else if (authNameId == ID_USERAUTH_PUBLICKEY) {
            authData.sf.publicKey.dataToSign = buf + *idx;
            ret = DoUserAuthRequestPublicKey(ssh, &authData, buf, len, &begin);
        }
#endif
#ifdef WOLFSSH_ALLOW_USERAUTH_NONE
        else if (authNameId == ID_NONE) {
            ret = CheckMsgEnd(ssh, len, begin);
            if (ret == WS_SUCCESS)
                ret = DoUserAuthRequestNone(ssh, &authData, buf, len, &begin);
        }
#endif
        else {
            /* Don't charge the opening "none" probe every client sends to
             * learn the method list; OpenSSH exempts it too. */
            int countIt = !(authNameId == ID_NONE && ssh->authRequests == 1);

            WLOG(WS_LOG_DEBUG,
                 "DUAR: invalid userauth type: %s", IdToName(authNameId));
            ret = SendUserAuthFailureCount(ssh, 0, countIt);
            /* Consume all remaining data */
            begin = len;
        }

        *idx = begin;
    }

    WLOG(WS_LOG_DEBUG, "Leaving DoUserAuthRequest(), ret = %d", ret);
    return ret;
}


static int DoUserAuthFailure(WOLFSSH* ssh,
                             byte* buf, word32 len, word32* idx)
{
#ifdef WOLFSSH_KEYBOARD_INTERACTIVE
    byte authList[4]; /* password, publickey, keyboard, leading unknown */
    word32 authListSz = 4;
#else
    byte authList[3];
    word32 authListSz = 3;
#endif
    byte partialSuccess;
    byte authType = 0;
    int ret = WS_SUCCESS;

    WLOG(WS_LOG_DEBUG, "Entering DoUserAuthFailure()");

    if (ssh == NULL || buf == NULL || len == 0 || idx == NULL)
        ret = WS_BAD_ARGUMENT;

    if (ret == WS_SUCCESS)
        ret = GetNameList(authList, &authListSz, buf, len, idx);

    if (ret == WS_SUCCESS)
        ret = GetBoolean(&partialSuccess, buf, len, idx);

    if (ret == WS_SUCCESS) {
        word32 i;

#ifdef WOLFSSH_KEYBOARD_INTERACTIVE
        /* The verdict ends the exchange; the next request below may open
         * another one. */
        ssh->kbRequestSent = 0;
#endif

        /* check authList to see if authId is there */
        for (i = 0; i < authListSz; i++) {
            word32 j;
            for (j = 0; j < sizeof(ssh->supportedAuth); j++) {
                if (authList[i] == ssh->supportedAuth[j]) {
                    switch(authList[i]) {
                        /* As OpenSSH: the key once, the others thrice. */
                        case ID_USERAUTH_PASSWORD:
                            if (ssh->pwAuthAttempts < 3) {
                                authType |= WOLFSSH_USERAUTH_PASSWORD;
                            }
                            break;
#ifdef WOLFSSH_KEYBOARD_INTERACTIVE
                        case ID_USERAUTH_KEYBOARD:
                            if (ssh->kbAuthAttempts < 3) {
                                authType |= WOLFSSH_USERAUTH_KEYBOARD;
                            }
                            break;
#endif
#ifndef WOLFSSH_NO_PUBKEY_AUTH
                        case ID_USERAUTH_PUBLICKEY:
                            if (!ssh->userAuthPkDone) {
                                authType |= WOLFSSH_USERAUTH_PUBLICKEY;
                            }
                            break;
#endif
                        default:
                            break;
                    }
                }
            }
        }

        /* nothing in the list is supported or left to try */
        if (authType == 0) {
            WLOG(WS_LOG_DEBUG, "No untried auth method in peer's list");
            ret = WS_USER_AUTH_E;
        }
    }

    if (ret == WS_SUCCESS) {
        ret = SendUserAuthRequest(ssh, authType, 0);
    }

    WLOG(WS_LOG_DEBUG, "Leaving DoUserAuthFailure(), ret = %d", ret);
    return ret;
}


static int DoUserAuthSuccess(WOLFSSH* ssh,
                             byte* buf, word32 len, word32* idx)
{
    int ret = WS_SUCCESS;

    WLOG(WS_LOG_DEBUG, "Entering DoUserAuthSuccess()");

    /* This message does not have any payload. len should be 0. */
    if (ssh == NULL || buf == NULL || len != 0 || idx == NULL) {
        ret = WS_BAD_ARGUMENT;
        WLOG(WS_LOG_DEBUG, "Leaving DoUserAuthSuccess(), ret = %d", ret);
        return ret;
    }

    ssh->serverState = SERVER_USERAUTH_ACCEPT_DONE;
#ifdef WOLFSSH_KEYBOARD_INTERACTIVE
    ssh->kbRequestSent = 0;
#endif

    WLOG(WS_LOG_DEBUG, "Leaving DoUserAuthSuccess(), ret = %d", ret);
    return ret;
}


static int DoUserAuthBanner(WOLFSSH* ssh, byte* buf, word32 len, word32* idx)
{
    char banner[80];
    word32 bannerSz = (word32)sizeof(banner);
    int ret = WS_SUCCESS;

    WLOG(WS_LOG_DEBUG, "Entering DoUserAuthBanner()");

    if (ssh == NULL || buf == NULL || len == 0 || idx == NULL)
        ret = WS_BAD_ARGUMENT;

    if (ret == WS_SUCCESS)
        ret = GetString(banner, &bannerSz, buf, len, idx);

    if (ret == WS_SUCCESS)
        ret = GetSkip(buf, len, idx);

    if (ret == WS_SUCCESS) {
        if (ssh->ctx->showBanner) {
            WLOG(WS_LOG_INFO, "%s", banner);
        }
    }

    WLOG(WS_LOG_DEBUG, "Leaving DoUserAuthBanner(), ret = %d", ret);
    return ret;
}

#ifdef WOLFSSH_KEYBOARD_INTERACTIVE
static int DoUserAuthInfoRequest(WOLFSSH* ssh, byte* buf, word32 len,
        word32* idx)
{
    int ret = WS_SUCCESS;
    word32 begin;
    word32 promptSz = 0;
    word32 entry;
    byte *authName = NULL;
    byte *authInstruction = NULL;
    byte *language = NULL;
    byte *echo = NULL;
    byte **prompts = NULL;
    void *heap = NULL;

    WLOG(WS_LOG_DEBUG, "Entering DoUserAuthInfoRequest()");

    if (ssh == NULL || buf == NULL || len == 0 || idx == NULL)
        ret = WS_BAD_ARGUMENT;

    if (ret == WS_SUCCESS && (ssh->ctx->side != WOLFSSH_ENDPOINT_CLIENT ||
                !ssh->kbRequestSent)) {
        /* A prompt the client didn't ask for would still draw a credential
         * out of the callback. The server filter stops this message before
         * dispatch; refuse it here too. */
        WLOG(WS_LOG_DEBUG, "DUAIR: unsolicited keyboard-interactive request");
        (void)SendDisconnect(ssh, WOLFSSH_DISCONNECT_PROTOCOL_ERROR);
        ret = WS_INVALID_STATE_E;
    }

    if (ret == WS_SUCCESS) {
        heap = ssh->ctx->heap;
        begin = *idx;
        ret = GetStringAlloc(heap, (char**)&authName, NULL, buf, len, &begin);
    }

    if (ret == WS_SUCCESS)
        ret = GetStringAlloc(heap, (char**)&authInstruction, NULL,
                buf, len, &begin);

    if (ret == WS_SUCCESS)
        ret = GetStringAlloc(heap, (char**)&language, NULL, buf, len, &begin);

    if (ret == WS_SUCCESS)
        ret = GetUint32(&promptSz, buf, len, &begin);

    if (ret == WS_SUCCESS && promptSz > WOLFSSH_MAX_PROMPTS) {
        WLOG(WS_LOG_DEBUG, "Received too many prompts (%d), max: %d", promptSz,
             WOLFSSH_MAX_PROMPTS);
        ret = WS_USER_AUTH_E;
    }

    if (ret == WS_SUCCESS && promptSz) {
        prompts = (byte**)WMALLOC(sizeof(byte*) * promptSz, heap,
                                  DYNTYPE_BUFFER);
        if (!prompts) {
            ret = WS_MEMORY_E;
        } else {
            WMEMSET(prompts, '\0', sizeof(char*) * promptSz);
            echo = (byte*)WMALLOC(sizeof(byte) * promptSz, heap,
                                  DYNTYPE_BUFFER);
        }

        if (!echo) {
            ret = WS_MEMORY_E;
        } else {
            WMEMSET(echo, 0, sizeof(byte) * promptSz);
            for (entry = 0; entry < promptSz; entry++) {
                ret = GetStringAlloc(heap, (char**)&prompts[entry], NULL,
                                     buf, len, &begin);
                if (ret != WS_SUCCESS)
                    break;
                ret = GetBoolean(&echo[entry], buf, len, &begin);
                if (ret != WS_SUCCESS)
                    break;
            }
        }
    }

    if (ret == WS_SUCCESS) {
        *idx += len;
        ssh->kbAuth.promptCount = promptSz;
        ssh->kbAuth.prompts = (byte**)prompts;
        ssh->kbAuth.promptInstruction = authInstruction;
        ssh->kbAuth.promptName = authName;
        ssh->kbAuth.promptLanguage = language;
        ssh->kbAuth.promptEcho = echo;
        WLOG(WS_LOG_DEBUG, "Got keyboard-interactive prompt '%s'", authName);
    } else {
        if (prompts) {
            for (entry = 0; entry < promptSz; entry++) {
                WFREE((void*)prompts[entry], heap, DYNTYPE_BUFFER);
            }
        }
        WFREE(prompts, heap, DYNTYPE_BUFFER);
        WFREE(echo, heap, DYNTYPE_BUFFER);

        /* free strings in fail case */
        WFREE(authName, heap,  DYNTYPE_STRING);
        WFREE(authInstruction, heap,  DYNTYPE_STRING);
        WFREE(language, heap,  DYNTYPE_STRING);
    }

    if (ret == WS_SUCCESS) {
        ret = SendUserAuthKeyboardResponse(ssh);
    }

    if (ret == WS_SUCCESS) {
        ssh->authId = ID_USERAUTH_KEYBOARD;
    }

    WLOG(WS_LOG_DEBUG, "Leaving DoUserAuthInfoRequest(), ret = %d", ret);

    return ret;
}
#endif

#ifdef WOLFSSH_FWD
static int DoGlobalRequestFwd(WOLFSSH* ssh,
        byte* buf, word32 len, word32* idx, int wantReply, int isCancel)
{
    word32 begin;
    int ret = WS_SUCCESS;
    char* bindAddr = NULL;
    word32 bindPort;
    word32 requestedPort = 0;

    WLOG(WS_LOG_DEBUG, "Entering DoGlobalRequestFwd()");

    if (ssh == NULL || buf == NULL || len == 0 || idx == NULL) {
        ret = WS_BAD_ARGUMENT;
    }

    if (ret == WS_SUCCESS) {
        begin = *idx;
        WLOG(WS_LOG_INFO, "wantReply = %d, isCancel = %d", wantReply, isCancel);
        ret = GetStringAlloc(ssh->ctx->heap, &bindAddr, NULL, buf, len, &begin);
    }

    if (ret == WS_SUCCESS) {
        ret = GetUint32(&bindPort, buf, len, &begin);
    }

    if (ret == WS_SUCCESS) {
        requestedPort = bindPort;
        WLOG(WS_LOG_INFO, "Requesting forwarding%s for address %s on port %u.",
                isCancel ? " cancel" : "", bindAddr, bindPort);
    }

    if (ret == WS_SUCCESS) {
        if (ssh->ctx->fwdCb) {
            int cbRet = ssh->ctx->fwdCb(isCancel ? WOLFSSH_FWD_REMOTE_CLEANUP :
                        WOLFSSH_FWD_REMOTE_SETUP,
                    ssh->fwdCbCtx, bindAddr, bindPort);
            /* A return at or above WS_FWD_PORT_CHECK is the unprivileged port
             * the callback allocated for a remote port-0 request; anything
             * below it is a WS_FwdCbError status, where WS_FWD_SUCCESS is
             * success and any other value is a rejection. An allocated port is
             * only meaningful for a port-0 (dynamic) request and must be a
             * valid port number; for a non-zero request the callback should
             * return WS_FWD_SUCCESS, so a port-like value is ignored and the
             * requested port stands. An out-of-range value for a port-0
             * request leaves bindPort unchanged and is rejected by the
             * port-0 compliance check below. */
            if (!isCancel && cbRet >= WS_FWD_PORT_CHECK) {
                if (requestedPort == 0 && cbRet <= 65535) {
                    bindPort = (word32)cbRet;
                }
            }
            else if (cbRet != WS_FWD_SUCCESS) {
                WLOG(WS_LOG_WARN, "Forward callback rejected the request, "
                        "WS_FwdCbError = %d", cbRet);
                ret = WS_RESOURCE_E;
            }
        }
        else {
            /* States a fixed property of the app's configuration but fires
             * per peer request: WARN once per session so the operator error
             * stays visible in release builds, DEBUG for the repeats so a
             * peer cannot grow the log with every tcpip-forward request. */
            if (!ssh->fwdCbMissingWarned) {
                ssh->fwdCbMissingWarned = 1;
                WLOG(WS_LOG_WARN, "No forwarding callback set, rejecting "
                    "request. Set one with wolfSSH_CTX_SetFwdCb().");
            }
            else {
                WLOG(WS_LOG_DEBUG, "No forwarding callback set, rejecting "
                    "request. Set one with wolfSSH_CTX_SetFwdCb().");
            }
            ret = WS_UNIMPLEMENTED_E;
        }
    }

    if (ret == WS_SUCCESS && !isCancel) {
        /* A remote forward was set up successfully. RFC 4254 7.1 requires a
         * port-0 (dynamic) request to be answered with the actual unprivileged
         * port allocated. A successful callback that did not report one leaves
         * bindPort below WS_FWD_PORT_CHECK, so we cannot comply: undo the setup
         * and reject instead of sending a non-compliant success. */
        if (requestedPort == 0 && bindPort < WS_FWD_PORT_CHECK) {
            WLOG(WS_LOG_WARN, "Forward callback reported no unprivileged port "
                    "for a port-0 request; rejecting.");
            if (ssh->ctx->fwdCb) {
                int cleanupRet = ssh->ctx->fwdCb(WOLFSSH_FWD_REMOTE_CLEANUP,
                        ssh->fwdCbCtx, bindAddr, bindPort);
                if (cleanupRet != WS_SUCCESS) {
                    WLOG(WS_LOG_WARN, "Forward cleanup after rejection failed, "
                            "ret = %d", cleanupRet);
                }
            }
            ret = WS_RESOURCE_E;
        }
    }

    if (wantReply) {
        if (ret == WS_SUCCESS) {
            /* RFC 4254 7.1 gives the success a trailing bound-port field only
             * for a port-0 (dynamic) request. An explicit port, and a cancel,
             * get a bare success with no response-specific data. */
            if (!isCancel && requestedPort == 0) {
                ret = SendGlobalRequestFwdSuccess(ssh, 1, bindPort);
            }
            else {
                ret = SendRequestSuccess(ssh, 1);
            }
        }
        else {
            ret = SendRequestSuccess(ssh, 0);
        }
    }
    else if (ret == WS_UNIMPLEMENTED_E || ret == WS_RESOURCE_E) {
        /* No reply expected; silently reject without terminating connection. */
        ret = WS_SUCCESS;
    }

    if (bindAddr != NULL)
        WFREE(bindAddr, ssh->ctx->heap, DYNTYPE_STRING);

    WLOG(WS_LOG_DEBUG, "Leaving DoGlobalRequestFwd(), ret = %d", ret);
    return ret;
}
#endif

/* Exact match on a global request name, as ChannelRequestIs() does for a
 * channel request type. The name is the one that arrived, so the match is
 * on length and bytes. */
static int GlobalRequestIs(const byte* name, word32 nameSz, const char* want)
{
    word32 wantSz = (word32)WSTRLEN(want);

    return (nameSz == wantSz) && (WMEMCMP(name, want, wantSz) == 0);
}


/* Whether a tcpip-forward is the built-in handling's to answer rather than
 * the generic callback's. RFC 4254 7.1: a port-0 request is answered with
 * the port bound, which only the forward callback can report, and one
 * whose body does not parse has no port to read. Granting either in the
 * callback would mean refusing it afterwards, once the callback may
 * already have bound a listener. */
static int GlobalRequestNeedsFwdCb(const byte* name, word32 nameSz,
        const byte* buf, word32 len, word32 begin)
{
    const byte* bindAddr;
    word32 bindAddrSz, bindPort = 0, peek = begin;

    if (!GlobalRequestIs(name, nameSz, "tcpip-forward")) {
        return 0;
    }
    if (GetStringRef(&bindAddrSz, &bindAddr, buf, len, &peek) != WS_SUCCESS
            || GetUint32(&bindPort, buf, len, &peek) != WS_SUCCESS) {
        return 1;
    }

    return bindPort == 0;
}


/* Puts a global request to the generic callback, which sees the name and
 * the type-specific part to parse itself. Returns 1 when the callback
 * settled the request, with any wanted reply sent and *ret carrying the
 * result, or 0 to leave it to the built-in handling. The name is the one
 * that arrived, nameSz bytes, not the truncated copy the older callback
 * is handed. */
static int DoGlobalRequestAny(WOLFSSH* ssh, const byte* name, word32 nameSz,
        byte* buf, word32 len, word32 begin, byte wantReply, int* ret)
{
    int decision, success;

    if (ssh->ctx->globalReqAnyCb == NULL) {
        return 0;
    }

    if (GlobalRequestNeedsFwdCb(name, nameSz, buf, len, begin)) {
        WLOG(WS_LOG_DEBUG, "DGR: a port-0 forward is left to the handling "
                "that can bind it");
        return 0;
    }

    decision = ssh->ctx->globalReqAnyCb(ssh, name, nameSz, buf + begin,
            len - begin, wantReply, ssh->globalReqCtx);
    if (decision != WOLFSSH_REQ_ACCEPT && decision != WOLFSSH_REQ_REJECT) {
        return 0;
    }
    success = (decision == WOLFSSH_REQ_ACCEPT);

    WLOG(WS_LOG_DEBUG, "DGR: global request callback %s",
            success ? "granted" : "refused");
    if (wantReply) {
        *ret = SendRequestSuccess(ssh, success);
    }

    return 1;
}


static int DoGlobalRequest(WOLFSSH* ssh,
                           byte* buf, word32 len, word32* idx)
{
    word32 begin;
    int ret = WS_SUCCESS;
    char name[80];
    word32 nameSz = (word32)sizeof(name);
    const byte* wireName;
    word32 wireNameSz;
    int globReqId = ID_UNKNOWN;
    byte wantReply = 0;

    WLOG(WS_LOG_DEBUG, "Entering DoGlobalRequest()");

    if (ssh == NULL || buf == NULL || len == 0 || idx == NULL) {
        ret = WS_BAD_ARGUMENT;
        WLOG(WS_LOG_DEBUG, "Leaving DoGlobalRequest(), ret = %d", ret);
        return ret;
    }

    if (ret == WS_SUCCESS) {
        word32 copyBegin;

        /* Read twice: the generic callback answers on the name as it
         * arrived, where the callback below it has always been handed a
         * copy, NUL terminated and truncated to the buffer. */
        begin = *idx;
        copyBegin = begin;
        ret = GetStringRef(&wireNameSz, &wireName, buf, len, &begin);
        if (ret == WS_SUCCESS) {
            if (wireName == NULL)
                wireName = (const byte*)""; /* an empty name parses as NULL */
            ret = GetString(name, &nameSz, buf, len, &copyBegin);
        }
    }

    if (ret == WS_SUCCESS) {
        WLOG(WS_LOG_DEBUG, "DGR: request name = %s", name);
        globReqId = NameToId(name, nameSz);
        ret = GetBoolean(&wantReply, buf, len, &begin);
    }

    if (ret == WS_SUCCESS) {
        /* RFC 4254 section 7.1: a remote forward is the client's to ask for,
         * so a client that receives the request answers a failure rather than
         * registering a forward on the peer's say-so. Answered here and not
         * in DoGlobalRequestFwd(), so the request body is never parsed and no
         * forward state is touched. Matched on the name as it arrived rather
         * than on an ID: the name table carries these two only in a
         * WOLFSSH_FWD build, while a client answers them in any build. */
        if ((GlobalRequestIs(wireName, wireNameSz, "tcpip-forward")
                    || GlobalRequestIs(wireName, wireNameSz,
                        "cancel-tcpip-forward"))
                && ssh->ctx->side == WOLFSSH_ENDPOINT_CLIENT) {
            WLOG(WS_LOG_WARN, "DGR: rejecting %s received by a client", name);
            if (wantReply) {
                ret = SendRequestSuccess(ssh, 0);
            }
        }
        else if (!DoGlobalRequestAny(ssh, wireName, wireNameSz,
                    buf, len, begin, wantReply, &ret)) {
            switch (globReqId) {
#ifdef WOLFSSH_FWD
                case ID_GLOBREQ_TCPIP_FWD:
                    ret = DoGlobalRequestFwd(ssh, buf, len, &begin,
                            wantReply, 0);
                    wantReply = 0;
                    break;
                case ID_GLOBREQ_TCPIP_FWD_CANCEL:
                    ret = DoGlobalRequestFwd(ssh, buf, len, &begin,
                            wantReply, 1);
                    wantReply = 0;
                    break;
#endif
                default:
                    if (ssh->ctx->globalReqCb != NULL) {
                        ret = ssh->ctx->globalReqCb(ssh, name, nameSz,
                                wantReply, (void *)ssh->globalReqCtx);

                        if (wantReply) {
                            ret = SendRequestSuccess(ssh,
                                    (ret == WS_SUCCESS));
                        }
                    }
                    else if (wantReply)
                        ret = SendRequestSuccess(ssh, 0);
                        /* response SSH_MSG_REQUEST_FAILURE to Keep-Alive.
                         * IETF:draft-ssh-global-requests */
                    break;
            }
        }
    }

    if (ret == WS_SUCCESS) {
        *idx += len;
    }

    WLOG(WS_LOG_DEBUG, "Leaving DoGlobalRequest(), ret = %d", ret);
    return ret;
}


#ifdef WOLFSSH_FWD
static int DoChannelOpenForward(WOLFSSH* ssh,
                         char** host, word32* hostPort,
                         char** origin, word32* originPort,
                         byte* buf, word32 len, word32* idx)
{
    word32 begin;
    int ret = WS_SUCCESS;

    WLOG(WS_LOG_DEBUG, "Entering DoChannelOpenForward()");

    if (idx == NULL)
        ret = WS_BAD_ARGUMENT;

    if (ret == WS_SUCCESS) {
        begin = *idx;
        ret = GetStringAlloc(ssh->ctx->heap, host, NULL, buf, len, &begin);
    }

    if (ret == WS_SUCCESS)
        ret = GetUint32(hostPort, buf, len, &begin);

    if (ret == WS_SUCCESS)
        ret = GetStringAlloc(ssh->ctx->heap, origin, NULL, buf, len, &begin);

    if (ret == WS_SUCCESS)
        ret = GetUint32(originPort, buf, len, &begin);

    if (ret == WS_SUCCESS) {
        *idx = begin;
        WLOG(WS_LOG_INFO, "  host = %s:%u", *host, *hostPort);
        WLOG(WS_LOG_INFO, "  origin = %s:%u", *origin, *originPort);
    }
    else {
        WFREE(*host, ssh->ctx->heap, DYNTYPE_STRING);
        WFREE(*origin, ssh->ctx->heap, DYNTYPE_STRING);
        *host = NULL;
        *origin = NULL;
    }

    WLOG(WS_LOG_DEBUG, "Leaving DoChannelOpenForward(), ret = %d", ret);
    return ret;
}
#endif /* WOLFSSH_FWD */


static int DoChannelOpen(WOLFSSH* ssh,
                         byte* buf, word32 len, word32* idx)
{
    word32 begin;
    word32 typeSz;
    char type[32];
    byte typeId = ID_UNKNOWN;
    word32 peerChannelId = 0;
    word32 peerInitialWindowSz;
    word32 peerMaxPacketSz;
#ifdef WOLFSSH_FWD
    char* host = NULL;
    char* origin = NULL;
    word32 hostPort = 0, originPort = 0;
    int isDirect = 0;
#endif /* WOLFSSH_FWD */
    WOLFSSH_CHANNEL* newChannel = NULL;
    byte channelAppended = 0;
    int ret = WS_SUCCESS;
    word32 fail_reason = OPEN_OK;

    WLOG(WS_LOG_DEBUG, "Entering DoChannelOpen()");

    if (idx == NULL)
        ret = WS_BAD_ARGUMENT;

    if (ret == WS_SUCCESS) {
        begin = *idx;
        typeSz = (word32)sizeof(type);
        ret = GetString(type, &typeSz, buf, len, &begin);
    }

    if (ret == WS_SUCCESS)
        ret = GetUint32(&peerChannelId, buf, len, &begin);

    if (ret == WS_SUCCESS)
        ret = GetUint32(&peerInitialWindowSz, buf, len, &begin);

    if (ret == WS_SUCCESS)
        ret = GetUint32(&peerMaxPacketSz, buf, len, &begin);

    /* An OPEN_FAILURE would go to the channel already holding the id. */
    if (ret == WS_SUCCESS && PeerChannelInUse(ssh, peerChannelId)) {
        WLOG(WS_LOG_DEBUG, "DCO: peer channel %u already in use",
                peerChannelId);
        *idx = begin;
        (void)SendDisconnect(ssh, WOLFSSH_DISCONNECT_PROTOCOL_ERROR);
        ret = WS_INVALID_CHANID;
        WLOG(WS_LOG_DEBUG, "Leaving DoChannelOpen(), ret = %d", ret);
        return ret;
    }

    if (ret == WS_SUCCESS && ssh->channelListSz >= WOLFSSH_MAX_CHANNELS) {
        /* Per peer open, so DEBUG. */
        WLOG(WS_LOG_DEBUG, "Rejecting channel open, %u channels open",
                ssh->channelListSz);
        ret = WS_RESOURCE_E;
        fail_reason = OPEN_RESOURCE_SHORTAGE;
    }

    if (ret == WS_SUCCESS) {
        WLOG(WS_LOG_INFO, "  type = %s", type);
        WLOG(WS_LOG_INFO, "  peerChannelId = %u", peerChannelId);
        WLOG(WS_LOG_INFO, "  peerInitialWindowSz = %u", peerInitialWindowSz);
        WLOG(WS_LOG_INFO, "  peerMaxPacketSz = %u", peerMaxPacketSz);

        typeId = NameToId(type, typeSz);
        switch (typeId) {
            case ID_CHANTYPE_SESSION:
                /* RFC 4254 6.1: a session open travels client-to-server, so a
                 * client refuses one ahead of any policy callback. */
                if (ssh->ctx->side == WOLFSSH_ENDPOINT_CLIENT) {
                    WLOG(WS_LOG_WARN, "Rejecting session channel open "
                            "received by a client (wrong direction)");
                    ret = WS_INVALID_CHANTYPE;
                    fail_reason = OPEN_ADMINISTRATIVELY_PROHIBITED;
                }
                else if (ChannelsOpenCount(ssh) >= 1) {
                    ret = WS_INVALID_CHANID;
                    fail_reason = OPEN_ADMINISTRATIVELY_PROHIBITED;
                }
                break;
        #ifdef WOLFSSH_FWD
            case ID_CHANTYPE_TCPIP_DIRECT:
                /* RFC 4254 7.2: a client refuses a direct-tcpip open, which
                 * would have it connect out wherever the server named. Per
                 * peer open, so DEBUG, as for forwarded-tcpip below. */
                if (ssh->ctx->side == WOLFSSH_ENDPOINT_CLIENT) {
                    WLOG(WS_LOG_DEBUG, "Rejecting direct-tcpip channel open "
                            "received by a client (wrong direction)");
                    ret = WS_INVALID_CHANTYPE;
                    fail_reason = OPEN_ADMINISTRATIVELY_PROHIBITED;
                    break;
                }
                isDirect = 1;
                FALL_THROUGH;
            case ID_CHANTYPE_TCPIP_FORWARD:
                ret = DoChannelOpenForward(ssh,
                                &host, &hostPort, &origin, &originPort,
                                buf, len, &begin);
                break;
        #endif /* WOLFSSH_FWD */
        #ifdef WOLFSSH_AGENT
            case ID_CHANTYPE_AUTH_AGENT:
                WLOG(WS_LOG_INFO, "agent = %p", ssh->agent);
                /* An auth-agent open answers a client's auth-agent-req, so
                 * only a client takes one */
                if (ssh->ctx->side == WOLFSSH_ENDPOINT_SERVER) {
                    WLOG(WS_LOG_DEBUG, "Rejecting auth-agent channel open "
                            "received by a server (wrong direction)");
                    ret = WS_INVALID_CHANTYPE;
                    fail_reason = OPEN_ADMINISTRATIVELY_PROHIBITED;
                }
                else if (!ssh->agentEnabled || ssh->connectState
                        < CONNECT_CLIENT_CHANNEL_AGENT_REQUEST_SENT) {
                    WLOG(WS_LOG_DEBUG, "Rejecting auth-agent channel open "
                            "before requesting agent forwarding");
                    ret = WS_ERROR;
                    fail_reason = OPEN_ADMINISTRATIVELY_PROHIBITED;
                }
                else if (ssh->agent != NULL)
                    ssh->agent->channel = peerChannelId;
                else
                    ret = WS_AGENT_NULL_E;
                break;
        #endif
            default:
                ret = WS_INVALID_CHANTYPE;
                fail_reason = OPEN_UNKNOWN_CHANNEL_TYPE;
        }
    }

    if (ret == WS_SUCCESS) {
        *idx = begin;

        newChannel = ChannelNew(ssh, typeId,
                                ssh->ctx->windowSz, ssh->ctx->maxPacketSz);
        if (newChannel == NULL) {
            ret = WS_RESOURCE_E;
            fail_reason = OPEN_RESOURCE_SHORTAGE;
        }
        else {
            ChannelUpdatePeer(newChannel, peerChannelId,
                          peerInitialWindowSz, peerMaxPacketSz);
        #ifdef WOLFSSH_FWD
            /* A forwarded-tcpip open is a server-to-client message sent in
             * response to a tcpip-forward request, so only a client should
             * ever receive one. Reject opens arriving in the wrong direction
             * up front, before any policy callback runs or channel state is
             * updated. */
            if (typeId == ID_CHANTYPE_TCPIP_FORWARD &&
                    ssh->ctx->side == WOLFSSH_ENDPOINT_SERVER) {
                /* Fires per peer open request, so DEBUG: at WARN an app
                 * that logs warnings unconditionally (e.g. wolfsshd) would
                 * let a peer grow the log with every open. */
                WLOG(WS_LOG_DEBUG, "Rejecting forwarded-tcpip channel open "
                        "received by a server (wrong direction)");
                fail_reason = OPEN_ADMINISTRATIVELY_PROHIBITED;
                ret = WS_ERROR;
            }

            /* Per RFC 4254 7.2, a forwarded-tcpip open answers a forward the
             * client registered with tcpip-forward, so refuse one naming
             * anything else before the policy callback sees it. A client that
             * registered nothing has nothing an open can answer for, which is
             * why an empty list refuses rather than admits. An application
             * keeping its own list can say so with
             * wolfSSH_SetFwdRemoteMatch(). */
            if (ret == WS_SUCCESS && typeId == ID_CHANTYPE_TCPIP_FORWARD &&
                    !FwdRemoteMatch(ssh, host, hostPort)) {
                WLOG(WS_LOG_WARN, "Rejecting forwarded-tcpip channel open "
                        "for the unregistered forward %s:%u",
                        host != NULL ? host : "", hostPort);
                fail_reason = OPEN_ADMINISTRATIVELY_PROHIBITED;
                ret = WS_ERROR;
            }
        #endif /* WOLFSSH_FWD */
            if (ret == WS_SUCCESS) {
                if (ssh->ctx->channelOpenCb) {
                    ret = ssh->ctx->channelOpenCb(newChannel,
                            ssh->channelOpenCtx);
                }
                else {
                    /* Fires per channel open and announces a fail-open
                     * policy, so WARN once per session (visible in release
                     * builds) and DEBUG for the repeats, so a peer cannot
                     * grow the log with every open request. The
                     * accept-by-default policy itself is documented at
                     * wolfSSH_CTX_SetChannelOpenCb() in ssh.h. */
                    if (!ssh->chanOpenCbMissingWarned) {
                        ssh->chanOpenCbMissingWarned = 1;
                        WLOG(WS_LOG_WARN, "No channel open callback set "
                                "(call wolfSSH_CTX_SetChannelOpenCb()), "
                                "accepting channel open by default; "
                                "typeId=%u, peerChannelId=%u",
                                (word32)typeId, peerChannelId);
                    }
                    else {
                        WLOG(WS_LOG_DEBUG, "No channel open callback set "
                                "(call wolfSSH_CTX_SetChannelOpenCb()), "
                                "accepting channel open by default; "
                                "typeId=%u, peerChannelId=%u",
                                (word32)typeId, peerChannelId);
                    }
                }
                if (ssh->channelListSz == 0)
                    ssh->defaultPeerChannelId = peerChannelId;
            }
        #ifdef WOLFSSH_FWD
            if (ret == WS_SUCCESS &&
                    (typeId == ID_CHANTYPE_TCPIP_DIRECT ||
                     typeId == ID_CHANTYPE_TCPIP_FORWARD)) {
                if (ssh->ctx->fwdCb) {
                    ChannelUpdateForward(newChannel,
                            host, hostPort, origin, originPort, isDirect);

                    ret = ssh->ctx->fwdCb(WOLFSSH_FWD_LOCAL_SETUP,
                            ssh->fwdCbCtx, host, hostPort);
                    if (ret == WS_SUCCESS) {
                        /* The application now owns whatever the setup made,
                         * so it is owed the matching cleanup. */
                        newChannel->fwdSetupTxd = 1;
                        ret = ssh->ctx->fwdCb(WOLFSSH_FWD_CHANNEL_ID,
                                ssh->fwdCbCtx, NULL, newChannel->channel);
                    }
                    else if (ret == WS_FWD_CONNECT_E) {
                        fail_reason = OPEN_CONNECT_FAILED;
                    }
                }
                else {
                    /* Both forwarding channel types require an explicit policy
                     * callback; without one, fail closed rather than letting
                     * the default-accept channelOpenCb path admit them.
                     * Fires per peer open request: WARN once per session so
                     * the operator error stays visible in release builds,
                     * DEBUG for the repeats so a peer cannot grow the log
                     * with every open request. */
                    if (!ssh->fwdCbMissingWarned) {
                        ssh->fwdCbMissingWarned = 1;
                        WLOG(WS_LOG_WARN, "No forward callback set for "
                                "forwarding channel, failing channel open");
                    }
                    else {
                        WLOG(WS_LOG_DEBUG, "No forward callback set for "
                                "forwarding channel, failing channel open");
                    }
                    fail_reason = OPEN_ADMINISTRATIVELY_PROHIBITED;
                    ret = WS_ERROR;
                }
            }
        #endif /* WOLFSSH_FWD */
            if (ret == WS_SUCCESS) {
                ret = ChannelAppend(ssh, newChannel);
                if (ret == WS_SUCCESS) {
                    channelAppended = 1;
                    ssh->clientState = CLIENT_CHANNEL_OPEN_DONE;
                }
            }
        }
    }

    if (ret == WS_SUCCESS) {
        ret = SendChannelOpenConf(ssh, newChannel);
    }
    else {
        const char *description = NULL;

        if (newChannel != NULL && !channelAppended) {
            ChannelDelete(newChannel, ssh->ctx->heap);
            newChannel = NULL;
        }

        if (fail_reason == OPEN_OK) {
            fail_reason = OPEN_ADMINISTRATIVELY_PROHIBITED;
            description = "Channel open failed.";
        }
        else if (fail_reason == OPEN_ADMINISTRATIVELY_PROHIBITED)
            description = "Administratively prohibited.";
        else if (fail_reason == OPEN_CONNECT_FAILED)
            description = "Connect failed.";
        else if (fail_reason == OPEN_UNKNOWN_CHANNEL_TYPE)
            description = "Channel type not supported.";
        else if (fail_reason == OPEN_RESOURCE_SHORTAGE)
            description = "Not enough resources.";

        ret = SendChannelOpenFail(ssh, peerChannelId,
                fail_reason, description, "en");
    }

#ifdef WOLFSSH_FWD
    /* ChannelUpdateForward makes new host and origin buffer */
    WFREE(host, ssh->ctx->heap, DYNTYPE_STRING);
    WFREE(origin, ssh->ctx->heap, DYNTYPE_STRING);
#endif /* WOLFSSH_FWD */

    WLOG(WS_LOG_DEBUG, "Leaving DoChannelOpen(), ret = %d", ret);
    return ret;
}


static int DoChannelOpenConf(WOLFSSH* ssh,
                             byte* buf, word32 len, word32* idx)
{
    WOLFSSH_CHANNEL* channel = NULL;
    word32 begin, channelId, peerChannelId,
           peerInitialWindowSz, peerMaxPacketSz;
    int ret = WS_SUCCESS;

    WLOG(WS_LOG_DEBUG, "Entering DoChannelOpenConf()");

    if (ssh == NULL || buf == NULL || len == 0 || idx == NULL)
        ret = WS_BAD_ARGUMENT;

    if (ret == WS_SUCCESS) {
        begin = *idx;
        ret = GetUint32(&channelId, buf, len, &begin);
    }

    if (ret == WS_SUCCESS)
        ret = GetUint32(&peerChannelId, buf, len, &begin);

    if (ret == WS_SUCCESS)
        ret = GetUint32(&peerInitialWindowSz, buf, len, &begin);

    if (ret == WS_SUCCESS)
        ret = GetUint32(&peerMaxPacketSz, buf, len, &begin);

    if (ret == WS_SUCCESS) {
        *idx = begin;

        WLOG(WS_LOG_INFO, "  channelId = %u", channelId);
        WLOG(WS_LOG_INFO, "  peerChannelId = %u", peerChannelId);
        WLOG(WS_LOG_INFO, "  peerInitialWindowSz = %u", peerInitialWindowSz);
        WLOG(WS_LOG_INFO, "  peerMaxPacketSz = %u", peerMaxPacketSz);

        channel = ChannelFind(ssh, channelId, WS_CHANNEL_ID_SELF);
        if (channel == NULL)
            ret = WS_INVALID_CHANID;
    }

    /* RFC 4254 5.1: this answers an open of ours that is still
     * outstanding. On any other channel it would rewrite the peer's id and
     * window. */
    if (ret == WS_SUCCESS && channel->openConfirmed) {
        WLOG(WS_LOG_DEBUG, "DCOC: channel %u has no open outstanding",
                channelId);
        (void)SendDisconnect(ssh, WOLFSSH_DISCONNECT_PROTOCOL_ERROR);
        ret = WS_INVALID_STATE_E;
    }

    if (ret == WS_SUCCESS && PeerChannelInUse(ssh, peerChannelId)) {
        WLOG(WS_LOG_DEBUG, "DCOC: peer channel %u already in use",
                peerChannelId);
        (void)SendDisconnect(ssh, WOLFSSH_DISCONNECT_PROTOCOL_ERROR);
        ret = WS_INVALID_CHANID;
    }

    if (ret == WS_SUCCESS)
        ret = ChannelUpdatePeer(channel, peerChannelId,
                            peerInitialWindowSz, peerMaxPacketSz);

    if (ret == WS_SUCCESS) {
        if (ssh->ctx->channelOpenConfCb != NULL) {
            ret = ssh->ctx->channelOpenConfCb(channel, ssh->channelOpenCtx);
        }
    }

    if (ret == WS_SUCCESS) {
        ssh->serverState = SERVER_CHANNEL_OPEN_DONE;
        ssh->defaultPeerChannelId = peerChannelId;
    }

    WLOG(WS_LOG_DEBUG, "Leaving DoChannelOpenConf(), ret = %d", ret);
    return ret;
}


static int DoChannelOpenFail(WOLFSSH* ssh,
                             byte* buf, word32 len, word32* idx)
{
    WOLFSSH_CHANNEL* channel = NULL;
    char desc[80];
    word32 begin, channelId, reasonId, descSz, langSz;
    int ret = WS_SUCCESS;

    WLOG(WS_LOG_DEBUG, "Entering DoChannelOpenFail()");

    if (ssh == NULL || buf == NULL || len == 0 || idx == NULL)
        ret = WS_BAD_ARGUMENT;

    if (ret == WS_SUCCESS) {
        begin = *idx;
        ret = GetUint32(&channelId, buf, len, &begin);
    }

    if (ret == WS_SUCCESS)
        ret = GetUint32(&reasonId, buf, len, &begin);

    if (ret == WS_SUCCESS) {
        descSz = (word32)sizeof(desc);
        ret = GetString(desc, &descSz, buf, len, &begin);
    }

    if (ret == WS_SUCCESS)
        ret = GetSize(&langSz, buf, len, &begin);

    if (ret == WS_SUCCESS) {
        *idx = begin + langSz;

        WLOG(WS_LOG_INFO, "channel open failure reason code: %u", reasonId);
        if (descSz > 0) {
            WLOG(WS_LOG_INFO, "description: %s", desc);
        }

        channel = ChannelFind(ssh, channelId, WS_CHANNEL_ID_SELF);
        if (channel == NULL)
            ret = WS_INVALID_CHANID;
    }

    /* As for the confirmation: on a channel with no open outstanding this
     * would drop it without the close handshake. */
    if (ret == WS_SUCCESS && channel->openConfirmed) {
        WLOG(WS_LOG_DEBUG, "DCOF: channel %u has no open outstanding",
                channelId);
        (void)SendDisconnect(ssh, WOLFSSH_DISCONNECT_PROTOCOL_ERROR);
        ret = WS_INVALID_STATE_E;
    }

    if (ret == WS_SUCCESS && ssh->ctx->channelOpenFailCb != NULL)
        ret = ssh->ctx->channelOpenFailCb(channel, ssh->channelOpenCtx);

    if (ret == WS_SUCCESS) {
        ret = ChannelRemove(ssh, channelId, WS_CHANNEL_ID_SELF);
    }

    if (ret == WS_SUCCESS)
        ret = WS_CHANOPEN_FAILED;

    WLOG(WS_LOG_DEBUG, "Leaving DoChannelOpenFail(), ret = %d", ret);
    return ret;
}


/* Counts the channels the peer closed that are kept for their unread
 * data. */
static word32 ChannelsKeptCount(const WOLFSSH* ssh)
{
    const WOLFSSH_CHANNEL* list;
    word32 count = 0;

    for (list = ssh->channelList; list != NULL; list = list->next) {
        if (list->closeRxd)
            count++;
    }
    return count;
}


/* Inbound channel messages: a channel the peer closed is kept only for the
 * application to read its data. Nothing may follow the peer's CLOSE
 * (RFC 4254 section 5.3), so for a message from the peer it is not found. */
static WOLFSSH_CHANNEL* ChannelFindOpen(WOLFSSH* ssh, word32 channelId)
{
    WOLFSSH_CHANNEL* channel = ChannelFind(ssh, channelId, WS_CHANNEL_ID_SELF);

    if (channel != NULL && channel->closeRxd)
        channel = NULL;
    return channel;
}


static int DoChannelEof(WOLFSSH* ssh,
                        byte* buf, word32 len, word32* idx)
{
    WOLFSSH_CHANNEL* channel = NULL;
    word32 begin = *idx;
    word32 channelId;
    int      ret;

    WLOG(WS_LOG_DEBUG, "Entering DoChannelEof()");

    ret = GetUint32(&channelId, buf, len, &begin);

    if (ret == WS_SUCCESS) {
        *idx = begin;

        channel = ChannelFindOpen(ssh, channelId);
        if (channel == NULL)
            ret = WS_INVALID_CHANID;
    }

    if (ret == WS_SUCCESS) {
        if (ssh->ctx->channelEofCb) {
            ssh->ctx->channelEofCb(channel, ssh->channelEofCtx);
        }
    }

    if (ret == WS_SUCCESS) {
        channel->eofRxd = 1;
        ssh->lastRxId = channelId;
        ret = WS_EOF;
    }

    WLOG(WS_LOG_DEBUG, "Leaving DoChannelEof(), ret = %d", ret);
    return ret;
}


/* Returns 1 when the channel holds received data, or extended data, that
 * the application has not read. */
int ChannelHasUnreadData(const WOLFSSH_CHANNEL* channel)
{
    return channel != NULL
        && (channel->inputBuffer.length > channel->inputBuffer.idx
            || channel->extDataBuffer.length > channel->extDataBuffer.idx);
}


/* Removes a channel the peer closed once the application has read all of
 * its data. Returns 1 when it was removed: channel is then freed. */
int ChannelRetireDrained(WOLFSSH* ssh, WOLFSSH_CHANNEL* channel)
{
    if (ssh == NULL || channel == NULL || !channel->closeRxd
            || ChannelHasUnreadData(channel))
        return 0;

    return ChannelRemove(ssh, channel->channel, WS_CHANNEL_ID_SELF)
            == WS_SUCCESS;
}


/* Marks a channel the peer closed for removal once the application has read
 * all of its data. The reads by channel id use this instead of removing it:
 * the application may still hold a pointer to the channel, so it is removed
 * by the next wolfSSH_worker(), the call that already retires channels. */
void ChannelMarkDrained(WOLFSSH_CHANNEL* channel)
{
    if (channel != NULL && channel->closeRxd
            && !ChannelHasUnreadData(channel))
        channel->retirePending = 1;
}


/* Removes the channels marked by ChannelMarkDrained(). */
void ChannelRetirePending(WOLFSSH* ssh)
{
    WOLFSSH_CHANNEL* list;
    word32 listSz;

    if (ssh == NULL)
        return;

    list = ssh->channelList;
    listSz = ssh->channelListSz;
    while (list != NULL && listSz > 0) {
        WOLFSSH_CHANNEL* next = list->next;

        if (list->retirePending)
            (void)ChannelRemove(ssh, list->channel, WS_CHANNEL_ID_SELF);
        list = next;
        listSz--;
    }
}


static int DoChannelClose(WOLFSSH* ssh,
                          byte* buf, word32 len, word32* idx)
{
    WOLFSSH_CHANNEL* channel = NULL;
    word32 begin = *idx;
    word32 channelId;
    int ret;

    WLOG(WS_LOG_DEBUG, "Entering DoChannelClose()");

    ret = GetUint32(&channelId, buf, len, &begin);

    if (ret == WS_SUCCESS) {
        *idx = begin;

        channel = ChannelFindOpen(ssh, channelId);
        if (channel == NULL)
            ret = WS_INVALID_CHANID;
    }

    if (ret == WS_SUCCESS) {
        if (ssh->ctx->channelCloseCb) {
            ssh->ctx->channelCloseCb(channel, ssh->channelCloseCtx);
        }
    }

    /* An unconfirmed channel has peerChannel 0, so a reply by peer id would
     * land on whichever channel holds 0 -- normally the live session. */
    if (ret == WS_SUCCESS) {
        if (!channel->closeTxd && channel->openConfirmed) {
            /* EOF ahead of the close, RFC 4254 section 5.3. Both go
             * unconditionally: DoPacket() consumes the peer's close whatever
             * this returns, so nothing runs it again. */
            int eofRet = SendChannelEof(ssh, channel->peerChannel);

            ret = SendChannelClose(ssh, channel->peerChannel);
            if (ret == WS_SUCCESS)
                ret = eofRet;
        }
    }

    /* Retire it once the close is bundled: a blocked flush belongs to the
     * output buffer, not the channel. Data the application has not read yet
     * keeps the channel: the close can arrive while the application cannot
     * read, for example during a key exchange, when the reads wait for the
     * new keys. The reads retire it once it is drained. */
    if ((ret == WS_SUCCESS || ret == WS_WANT_WRITE)
            && ChannelHasUnreadData(channel)
            && ChannelsKeptCount(ssh) < WOLFSSH_MAX_KEPT_CHANNELS) {
        WOLFSSH_CHANNEL** link = &ssh->channelList;

        channel->closeRxd = 1;
        /* A closed channel gets no more data. */
        channel->eofRxd = 1;
        ret = WS_CHANNEL_CLOSED;
        ssh->lastRxId = channelId;

        /* Move it to the end of the list, behind the open channels: the
         * stream calls use the head, and a session opened later must not
         * wait for this data to be read. The data stays readable by
         * channel ID, and by the stream calls once no channel is open. */
        while (*link != NULL && *link != channel)
            link = &(*link)->next;
        if (*link == channel && channel->next != NULL) {
            *link = channel->next;
            while (*link != NULL)
                link = &(*link)->next;
            *link = channel;
            channel->next = NULL;
        }
    }
    else if (ret == WS_SUCCESS || ret == WS_WANT_WRITE) {
        int removeRet = ChannelRemove(ssh, channelId, WS_CHANNEL_ID_SELF);

        if (removeRet != WS_SUCCESS)
            ret = removeRet;
        else {
            /* Report the close even on a short flush; the caller needs the
             * graceful-close signal. */
            ret = WS_CHANNEL_CLOSED;
            ssh->lastRxId = channelId;
        }
    }

    WLOG(WS_LOG_DEBUG, "Leaving DoChannelClose(), ret = %d", ret);
    return ret;
}


#if !defined(NO_TERMIOS) && defined(WOLFSSH_TERM)
#if defined(HAVE_SYS_IOCTL_H)

#define TTY_SET_CHAR(x,y,z) (x)[(y)] = (byte)(z)
#define TTY_SET_FLAG(x,y,z) (x) = (z) ? ((x) | (y)) : ((x) & ~(y))

int wolfSSH_DoModes(const byte* modes, word32 modesSz, int fd)
{
    WOLFSSH_TERMIOS term;
    word32 idx = 0, arg;

    if (!modes || !modesSz || (modesSz % TERMINAL_MODE_SZ > 1))
        return -1;
    /*
     * Modes is a list of opcode-argument pairs. The opcodes are
     * bytes and the arguments are uint32s. TTY_OP_END is an opcode
     * that terminates the list. Of course, it isn't clear if
     * TTY_OP_END has an argument or not. The RFC doesn't say,
     * but in operation it usually doesn't. Allow for an odd single
     * byte left over.
     */

    if (tcgetattr(fd, &term) != 0)
        return -1;

    while (idx + TERMINAL_MODE_SZ <= modesSz && modes[idx] != WOLFSSH_TTY_OP_END
            && modes[idx] < WOLFSSH_TTY_INVALID) {

        ato32(modes + idx + 1, &arg);

        switch (modes[idx]) {
            /* Special Control Characters (c_cc) */
            case WOLFSSH_VINTR:
                TTY_SET_CHAR(term.c_cc, VINTR, arg);
                break;
            case WOLFSSH_VQUIT:
                TTY_SET_CHAR(term.c_cc, VQUIT, arg);
                break;
            case WOLFSSH_VERASE:
                TTY_SET_CHAR(term.c_cc, VERASE, arg);
                break;
            case WOLFSSH_VKILL:
                TTY_SET_CHAR(term.c_cc, VKILL, arg);
                break;
            case WOLFSSH_VEOF:
                TTY_SET_CHAR(term.c_cc, VEOF, arg);
                break;
            case WOLFSSH_VEOL:
                TTY_SET_CHAR(term.c_cc, VEOL, arg);
                break;
            case WOLFSSH_VEOL2:
                #ifdef VEOL2
                    TTY_SET_CHAR(term.c_cc, VEOL2, arg);
                #endif
                break;
            case WOLFSSH_VSTART:
                TTY_SET_CHAR(term.c_cc, VSTART, arg);
                break;
            case WOLFSSH_VSTOP:
                TTY_SET_CHAR(term.c_cc, VSTOP, arg);
                break;
            case WOLFSSH_VSUSP:
                TTY_SET_CHAR(term.c_cc, VSUSP, arg);
                break;
            case WOLFSSH_VDSUSP:
                #ifdef VDSUSP
                    TTY_SET_CHAR(term.c_cc, VDSUSP, arg);
                #endif
                break;
            case WOLFSSH_VREPRINT:
                #ifdef VREPRINT
                    TTY_SET_CHAR(term.c_cc, VREPRINT, arg);
                #endif
                break;
            case WOLFSSH_VWERASE:
                #ifdef VWERASE
                    TTY_SET_CHAR(term.c_cc, VWERASE, arg);
                #endif
                break;
            case WOLFSSH_VLNEXT:
                #ifdef VLNEXT
                    TTY_SET_CHAR(term.c_cc, VLNEXT, arg);
                #endif
                break;
            case WOLFSSH_VFLUSH:
                #ifdef VFLUSH
                    TTY_SET_CHAR(term.c_cc, VFLUSH, arg);
                #endif
                break;
            case WOLFSSH_VSWTCH:
                #ifdef VSWTCH
                    TTY_SET_CHAR(term.c_cc, VSWTCH, arg);
                #endif
                break;
            case WOLFSSH_VSTATUS:
                #ifdef VSTATUS
                    TTY_SET_CHAR(term.c_cc, VSTATUS, arg);
                #endif
                break;
            case WOLFSSH_VDISCARD:
                #ifdef VDISCARD
                    TTY_SET_CHAR(term.c_cc, VDISCARD, arg);
                #endif
                break;

            /* Input Modes (c_iflag) */
            case WOLFSSH_IGNPAR:
                TTY_SET_FLAG(term.c_iflag, IGNPAR, arg);
                break;
            case WOLFSSH_PARMRK:
                TTY_SET_FLAG(term.c_iflag, PARMRK, arg);
                break;
            case WOLFSSH_INPCK:
                TTY_SET_FLAG(term.c_iflag, INPCK, arg);
                break;
            case WOLFSSH_ISTRIP:
                TTY_SET_FLAG(term.c_iflag, ISTRIP, arg);
                break;
            case WOLFSSH_INLCR:
                TTY_SET_FLAG(term.c_iflag, INLCR, arg);
                break;
            case WOLFSSH_IGNCR:
                TTY_SET_FLAG(term.c_iflag, IGNCR, arg);
                break;
            case WOLFSSH_ICRNL:
                TTY_SET_FLAG(term.c_iflag, ICRNL, arg);
                break;
            case WOLFSSH_IUCLC:
                #ifdef IUCLC
                    TTY_SET_FLAG(term.c_iflag, IUCLC, arg);
                #endif
                break;
            case WOLFSSH_IXON:
                TTY_SET_FLAG(term.c_iflag, IXON, arg);
                break;
            case WOLFSSH_IXANY:
                #ifdef IXANY
                    TTY_SET_FLAG(term.c_iflag, IXANY, arg);
                #endif
                break;
            case WOLFSSH_IXOFF:
                TTY_SET_FLAG(term.c_iflag, IXOFF, arg);
                break;
            case WOLFSSH_IMAXBEL:
                #ifdef IMAXBEL
                    TTY_SET_FLAG(term.c_iflag, IMAXBEL, arg);
                #endif
                break;
            case WOLFSSH_IUTF8:
                #ifdef IUTF8
                    TTY_SET_FLAG(term.c_iflag, IUTF8, arg);
                #endif
                break;

            /* Local Modes (c_lflag) */
            case WOLFSSH_ISIG:
                TTY_SET_FLAG(term.c_lflag, ISIG, arg);
                break;
            case WOLFSSH_ICANON:
                TTY_SET_FLAG(term.c_lflag, ICANON, arg);
                break;
            case WOLFSSH_XCASE:
                #ifdef XCASE
                    TTY_SET_FLAG(term.c_lflag, XCASE, arg);
                #endif
                break;
            case WOLFSSH_ECHO:
                TTY_SET_FLAG(term.c_lflag, ECHO, arg);
                break;
            case WOLFSSH_ECHOE:
                TTY_SET_FLAG(term.c_lflag, ECHOE, arg);
                break;
            case WOLFSSH_ECHOK:
                TTY_SET_FLAG(term.c_lflag, ECHOK, arg);
                break;
            case WOLFSSH_ECHONL:
                TTY_SET_FLAG(term.c_lflag, ECHONL, arg);
                break;
            case WOLFSSH_NOFLSH:
                TTY_SET_FLAG(term.c_lflag, NOFLSH, arg);
                break;
            case WOLFSSH_TOSTOP:
                TTY_SET_FLAG(term.c_lflag, TOSTOP, arg);
                break;
            case WOLFSSH_IEXTEN:
                TTY_SET_FLAG(term.c_lflag, IEXTEN, arg);
                break;
            case WOLFSSH_ECHOCTL:
                #ifdef ECHOCTL
                    TTY_SET_FLAG(term.c_lflag, ECHOCTL, arg);
                #endif
                break;
            case WOLFSSH_ECHOKE:
                #ifdef ECHOKE
                    TTY_SET_FLAG(term.c_lflag, ECHOKE, arg);
                #endif
                break;
            case WOLFSSH_PENDIN:
                #ifdef PENDIN
                    TTY_SET_FLAG(term.c_lflag, PENDIN, arg);
                #endif
                break;

            /* Output Modes (c_oflag) */
            case WOLFSSH_OPOST:
                TTY_SET_FLAG(term.c_oflag, OPOST, arg);
                break;
            case WOLFSSH_OLCUC:
                #ifdef OLCUC
                    TTY_SET_FLAG(term.c_oflag, OLCUC, arg);
                #endif
                break;
            case WOLFSSH_ONLCR:
                #ifdef ONLCR
                    TTY_SET_FLAG(term.c_oflag, ONLCR, arg);
                #endif
                break;
            case WOLFSSH_OCRNL:
                /* keep as default, adjusting removes echo over shell */
                #ifdef OCRNL
                    /* TTY_SET_FLAG(term.c_oflag, OCRNL, arg); */
                #endif
                break;
            case WOLFSSH_ONOCR:
                #ifdef ONOCR
                    TTY_SET_FLAG(term.c_oflag, ONOCR, arg);
                #endif
                break;
            case WOLFSSH_ONLRET:
                #ifdef ONLRET
                    TTY_SET_FLAG(term.c_oflag, ONLRET, arg);
                #endif
                break;

            /* Control Modes (c_cflag) */
            case WOLFSSH_CS7:
                TTY_SET_FLAG(term.c_cflag, CS7, arg);
                break;
            case WOLFSSH_CS8:
                TTY_SET_FLAG(term.c_cflag, CS8, arg);
                break;
            case WOLFSSH_PARENB:
                TTY_SET_FLAG(term.c_cflag, PARENB, arg);
                break;
            case WOLFSSH_PARODD:
                TTY_SET_FLAG(term.c_cflag, PARODD, arg);
                break;

            /* Baud Rates */
            case WOLFSSH_TTY_OP_ISPEED:
                cfsetispeed(&term, (speed_t)arg);
                break;
            case WOLFSSH_TTY_OP_OSPEED:
                cfsetospeed(&term, (speed_t)arg);
                break;

            default:
                break;
        }
        idx += TERMINAL_MODE_SZ;
    }

    if (tcsetattr(fd, TCSANOW, &term) != 0)
        return -1;

    return 0;
}

#endif /* HAVE_SYS_IOCTL_H */
#endif /* !NO_TERMIOS && WOLFSSH_TERM */


/* Exact match on a channel request type, as NameToIdType() does for names.
 * The type is the name as it arrived, so the match is on length and bytes;
 * a type with an embedded NUL is some other type. */
static int ChannelRequestIs(const byte* type, word32 typeSz, const char* name)
{
    word32 nameSz = (word32)WSTRLEN(name);

    return (typeSz == nameSz) && (WMEMCMP(type, name, nameSz) == 0);
}


#ifdef WOLFSSH_TERM
/* Store the terminal size a pty-req or window-change carried. All four
 * are taken as sent, zero included, as others do; a zero is how a peer
 * reports a dimension it has no value for. The clamp is for the
 * consumers, which copy these into the unsigned short fields of a
 * struct winsize, and for termResizeCb, which sees them first. */
static void SetTerminalSize(WOLFSSH* ssh, word32 widthChar, word32 heightRows,
        word32 widthPixels, word32 heightPixels)
{
    ssh->widthChar = min(widthChar, TERMINAL_DIMENSION_MAX);
    ssh->heightRows = min(heightRows, TERMINAL_DIMENSION_MAX);
    ssh->widthPixels = min(widthPixels, TERMINAL_DIMENSION_MAX);
    ssh->heightPixels = min(heightPixels, TERMINAL_DIMENSION_MAX);
}
#endif /* WOLFSSH_TERM */


/* Answers a shell, exec, or subsystem request. Sets the session type and
 * command for the callback to read, and keeps them only if it accepts.
 * A request the generic callback already granted asks no callback, and
 * one on a channel that already has a session is refused without asking
 * any. Only the first grant sets a command, so a request that gets past
 * that check finds the channel with none. */
static int DoChannelRequestSession(WOLFSSH* ssh, word32 channelId,
        WOLFSSH_CHANNEL* channel, byte sessionType, WS_CallbackChannelReq cb,
        int granted, byte* buf, word32 len, word32* idx, int* rej)
{
    void* heap = ssh->ctx->heap;
    byte prevType = channel->sessionType;
    byte hasCommand = (sessionType != WOLFSSH_SESSION_SHELL);
    char* command = NULL;
    word32 commandSz = 0;
    int ret = WS_SUCCESS;

    /* A shell request carries no command. */
    if (hasCommand) {
        ret = GetStringAlloc(heap, &command, &commandSz, buf, len, idx);
        if (ret == WS_SUCCESS)
            WLOG(WS_LOG_DEBUG, "  %s = %s",
                    sessionType == WOLFSSH_SESSION_SUBSYSTEM
                        ? "subsystem" : "command", command);
        else
            WLOG(WS_LOG_DEBUG, "  %s = %s",
                    sessionType == WOLFSSH_SESSION_SUBSYSTEM
                        ? "subsystem" : "command", "<bad value>");
    }

    /* RFC 4254 sec 6.5: one session request succeeds per channel. Refuse
     * the rest without asking a callback; the grant stands. */
    if (ret == WS_SUCCESS && channel->sessionGranted) {
        WLOG(WS_LOG_DEBUG, "  session already granted, rejecting.");
        FreeChannelCommand(heap, command, commandSz);
        *rej = 1;
        return ret;
    }

    if (ret == WS_SUCCESS) {
        if (hasCommand) {
            channel->command = command;
            channel->commandSz = commandSz;
        }
        channel->sessionType = sessionType;

        if (granted)
            *rej = 0;
        else if (cb != NULL)
            *rej = cb(channel, ssh->channelReqCtx);
        else
            *rej = ssh->appChannels;

        /* A callback may free its own channel, and the command with it,
         * so look it up again. */
        channel = ChannelFind(ssh, channelId, WS_CHANNEL_ID_SELF);
        if (channel == NULL)
            return ret;
    }

    if (ret == WS_SUCCESS && !*rej) {
        channel->sessionGranted = 1;
        ssh->clientState = CLIENT_DONE;
    }
    else if (ret == WS_SUCCESS) {
        /* A refusal leaves the channel as it found it, with no command. */
        if (hasCommand) {
            FreeChannelCommand(heap, command, commandSz);
            channel->command = NULL;
            channel->commandSz = 0;
        }
        channel->sessionType = prevType;
    }
    else {
        /* A bad request never reached the channel, which may hold an
         * earlier grant. */
        FreeChannelCommand(heap, command, commandSz);
    }

    return ret;
}


static int DoChannelRequest(WOLFSSH* ssh,
                            byte* buf, word32 len, word32* idx)
{
    WOLFSSH_CHANNEL* channel = NULL;
    word32 begin = *idx;
    word32 channelId;
    word32 typeSz;
    const byte* type;
    byte wantReply;
    int ret, rej = 0, granted = 0;

    WLOG(WS_LOG_DEBUG, "Entering DoChannelRequest()");

    ret = GetUint32(&channelId, buf, len, &begin);

    /* Taken as it arrived rather than copied into a buffer, which would
     * truncate a long type and end a type at an embedded NUL. The generic
     * callback below answers on what the peer actually sent. */
    if (ret == WS_SUCCESS) {
        ret = GetStringRef(&typeSz, &type, buf, len, &begin);
        if (ret == WS_SUCCESS && type == NULL)
            type = (const byte*)""; /* an empty type parses as NULL */
    }

    if (ret == WS_SUCCESS)
        ret = GetBoolean(&wantReply, buf, len, &begin);

    if (ret != WS_SUCCESS) {
        WLOG(WS_LOG_DEBUG, "Leaving DoChannelRequest(), ret = %d", ret);
        return ret;
    }
    else {
        channel = ChannelFindOpen(ssh, channelId);
        if (channel == NULL)
            ret = WS_INVALID_CHANID;
    }

    if (ret == WS_SUCCESS) {
        WLOG(WS_LOG_DEBUG, "  channelId = %u", channelId);
        WLOG(WS_LOG_DEBUG, "  type = %.*s", (int)typeSz, type);
        WLOG(WS_LOG_DEBUG, "  wantReply = %u", wantReply);

        /* These ask the server to set up the session (RFC 4254 6.2 and
         * 6.5), so a client refuses them before any callback sees one.
         * Matched by name, so the refusal holds in builds where a type has
         * no handling below. */
        if (ssh->ctx->side == WOLFSSH_ENDPOINT_CLIENT
                && (ChannelRequestIs(type, typeSz, "shell")
                    || ChannelRequestIs(type, typeSz, "exec")
                    || ChannelRequestIs(type, typeSz, "subsystem")
                    || ChannelRequestIs(type, typeSz, "pty-req"))) {
            WLOG(WS_LOG_DEBUG, "  session request received by a client, "
                    "rejecting.");
            rej = 1;
        }
        /* The generic callback sees every request first, with the
         * type-specific part to parse itself. A refusal skips the handling
         * below; a grant runs it with the decision already made. */
        else if (ssh->ctx->channelReqAnyCb != NULL) {
            int decision = ssh->ctx->channelReqAnyCb(channel, type, typeSz,
                    buf + begin, len - begin, wantReply,
                    ssh->channelReqCtx);
            if (decision == WOLFSSH_REQ_REJECT) {
                WLOG(WS_LOG_DEBUG, "  channel request callback refused.");
                rej = 1;
            }
            else if (decision == WOLFSSH_REQ_ACCEPT) {
                granted = 1;
            }

            /* A callback may free its own channel, so look it up again
             * before the handling below reads it. Gone, the request ends
             * here, and a wanted reply fails on the missing channel the
             * way one after a typed callback does. */
            channel = ChannelFindOpen(ssh, channelId);
            if (channel == NULL) {
                WLOG(WS_LOG_DEBUG,
                        "  channel request callback freed the channel.");
            }
        }
    }

    /* RFC 4254 sec 6.10: these are never answered, whatever the handling
     * below makes of them. Cleared here rather than in each branch, which
     * a refusal or a freed channel skips. */
    if (ret == WS_SUCCESS
            && (ChannelRequestIs(type, typeSz, "exit-status")
                || ChannelRequestIs(type, typeSz, "exit-signal"))) {
        wantReply = 0;
    }
#if defined(WOLFSSH_SHELL) && defined(WOLFSSH_TERM)
    /* RFC 4254 sec 6.7: the same for window-change. */
    if (ret == WS_SUCCESS
            && ChannelRequestIs(type, typeSz, "window-change")) {
        wantReply = 0;
    }
#endif

    if (ret == WS_SUCCESS && !rej && channel != NULL) {
        if (ChannelRequestIs(type, typeSz, "env")) {
            char name[WOLFSSH_MAX_NAMESZ];
            word32 nameSz;
            char value[32];
            word32 valueSz;

            name[0] = 0;
            value[0] = 0;
            nameSz = (word32)sizeof(name);
            valueSz = (word32)sizeof(value);
            ret = GetString(name, &nameSz, buf, len, &begin);
            if (ret != WS_SUCCESS)
                WLOG(WS_LOG_DEBUG, "  name = %s", "<bad name>");
            else {
                ret = GetString(value, &valueSz, buf, len, &begin);
                if (ret != WS_SUCCESS)
                    WLOG(WS_LOG_DEBUG, "  %s = %s", name, "<bad value>");
                else
                    WLOG(WS_LOG_DEBUG, "  %s = %s", name, value);
            }
            WS_FORCEZERO(value, sizeof(value));
        }
        else if (ChannelRequestIs(type, typeSz, "shell")) {
            ret = DoChannelRequestSession(ssh, channelId, channel,
                    WOLFSSH_SESSION_SHELL, ssh->ctx->channelReqShellCb,
                    granted, buf, len, &begin, &rej);
        }
        else if (ChannelRequestIs(type, typeSz, "exec")) {
            ret = DoChannelRequestSession(ssh, channelId, channel,
                    WOLFSSH_SESSION_EXEC, ssh->ctx->channelReqExecCb,
                    granted, buf, len, &begin, &rej);
        }
        else if (ChannelRequestIs(type, typeSz, "subsystem")) {
            ret = DoChannelRequestSession(ssh, channelId, channel,
                    WOLFSSH_SESSION_SUBSYSTEM, ssh->ctx->channelReqSubsysCb,
                    granted, buf, len, &begin, &rej);
        }
        #ifdef WOLFSSH_TERM
        else if (ChannelRequestIs(type, typeSz, "pty-req")) {
            char term[32];
            word32 termSz;
            word32 widthChar, heightRows, widthPixels, heightPixels;

            termSz = (word32)sizeof(term);
            ret = GetString(term, &termSz, buf, len, &begin);
            if (ret == WS_SUCCESS)
                ret = GetUint32(&widthChar, buf, len, &begin);
            if (ret == WS_SUCCESS)
                ret = GetUint32(&heightRows, buf, len, &begin);
            if (ret == WS_SUCCESS)
                ret = GetUint32(&widthPixels, buf, len, &begin);
            if (ret == WS_SUCCESS)
                ret = GetUint32(&heightPixels, buf, len, &begin);
            if (ret == WS_SUCCESS)
                ret = GetStringAlloc(ssh->ctx->heap,
                        (char**)&ssh->modes, &ssh->modesSz,
                        buf, len, &begin);
            if (ret == WS_SUCCESS) {
                channel->ptyReq = 1; /* only on a fully parsed request */
                SetTerminalSize(ssh, widthChar, heightRows,
                        widthPixels, heightPixels);
                WLOG(WS_LOG_DEBUG, "  term = %s", term);
                WLOG(WS_LOG_DEBUG, "  widthChar = %u", ssh->widthChar);
                WLOG(WS_LOG_DEBUG, "  heightRows = %u", ssh->heightRows);
                WLOG(WS_LOG_DEBUG, "  widthPixels = %u", ssh->widthPixels);
                WLOG(WS_LOG_DEBUG, "  heightPixels = %u", ssh->heightPixels);
                WLOG(WS_LOG_DEBUG, "  modesSz = %u", ssh->modesSz);
                if (ssh->termResizeCb) {
                    if (ssh->termResizeCb(ssh,
                            ssh->widthChar, ssh->heightRows,
                            ssh->widthPixels, ssh->heightPixels,
                            ssh->termCtx) != WS_SUCCESS) {
                        ret = WS_FATAL_ERROR;
                    }
                }
            }
        }
        #endif /* WOLFSSH_TERM */
        #if defined(WOLFSSH_SHELL) && defined(WOLFSSH_TERM)
        else if (ChannelRequestIs(type, typeSz, "window-change")) {
            word32 widthChar, heightRows, widthPixels, heightPixels;

            ret = GetUint32(&widthChar, buf, len, &begin);
            if (ret == WS_SUCCESS)
                ret = GetUint32(&heightRows, buf, len, &begin);
            if (ret == WS_SUCCESS)
                ret = GetUint32(&widthPixels, buf, len, &begin);
            if (ret == WS_SUCCESS)
                ret = GetUint32(&heightPixels, buf, len, &begin);

            if (ret == WS_SUCCESS && !channel->ptyReq) {
                /* Nothing to resize without a pty on this channel. Dropbear
                 * refuses the same request for the same reason. */
                WLOG(WS_LOG_DEBUG, "  no pty on this channel, rejecting.");
                rej = 1;
            }
            else if (ret == WS_SUCCESS) {
                SetTerminalSize(ssh, widthChar, heightRows,
                        widthPixels, heightPixels);
                WLOG(WS_LOG_DEBUG, "  widthChar = %u", ssh->widthChar);
                WLOG(WS_LOG_DEBUG, "  heightRows = %u", ssh->heightRows);
                WLOG(WS_LOG_DEBUG, "  widthPixels = %u", ssh->widthPixels);
                WLOG(WS_LOG_DEBUG, "  heightPixels = %u", ssh->heightPixels);
                if (ssh->termResizeCb) {
                    if (ssh->termResizeCb(ssh,
                            ssh->widthChar, ssh->heightRows,
                            ssh->widthPixels, ssh->heightPixels,
                            ssh->termCtx) != WS_SUCCESS) {
                        ret = WS_FATAL_ERROR;
                    }
                }
            }
        }
        #endif /* WOLFSSH_SHELL && WOLFSSH_TERM */
        else if (ChannelRequestIs(type, typeSz, "exit-status")) {
            word32 exitStatus;

            ret = GetUint32(&exitStatus, buf, len, &begin);
            /* RFC 4254 sec 6.10: the status of the command, which runs on
             * the server. A server keeps the one its application set. */
            if (ret == WS_SUCCESS
                    && ssh->ctx->side == WOLFSSH_ENDPOINT_CLIENT) {
                ssh->exitStatus = exitStatus;
                WLOG(WS_LOG_AGENT, "Got exit status %u.", exitStatus);
            }
            else if (ret == WS_SUCCESS) {
                WLOG(WS_LOG_DEBUG, "  exit-status received by a server, "
                        "ignoring.");
            }
        }
        else if (ChannelRequestIs(type, typeSz, "exit-signal")) {
            char sig[WOLFSSH_MAX_NAMESZ];
            word32 sigSz;
            byte coreDumped;

            WLOG(WS_LOG_AGENT, "Got exit signal, remote command terminated");

            sigSz = WOLFSSH_MAX_NAMESZ;
            ret = GetString(sig, &sigSz, buf, len, &begin);
            if (ret == WS_SUCCESS) {
                WLOG(WS_LOG_AGENT, "SIGNAL      : %s", sig);
                ret = GetBoolean(&coreDumped, buf, len, &begin);
            }

            if (ret == WS_SUCCESS) {
                WLOG(WS_LOG_AGENT, "Core Dumped?: %d", coreDumped);
                sigSz = WOLFSSH_MAX_NAMESZ;
                ret = GetString(sig, &sigSz, buf, len, &begin);
            }

            if (ret == WS_SUCCESS) {
                WLOG(WS_LOG_AGENT, "Error Msg  : %s", sig);
                sigSz = WOLFSSH_MAX_NAMESZ;

                /* getting language tag */
                ret = GetString(sig, &sigSz, buf, len, &begin);
            }
        }
        #ifdef WOLFSSH_AGENT
        else if (ChannelRequestIs(type, typeSz, "auth-agent-req@openssh.com")) {
            WLOG(WS_LOG_AGENT, "  ssh-agent");
            if (ssh->ctx->agentCb != NULL)
                ssh->useAgent = 1;
            else
                WLOG(WS_LOG_AGENT, "Agent callback not set, not using.");
        }
        #endif /* WOLFSSH_AGENT */
        else if (granted) {
            WLOG(WS_LOG_DEBUG, "  unknown channel request type, granted.");
        }
        else {
            WLOG(WS_LOG_DEBUG, "  unknown channel request type, rejecting.");
            rej = 1;
        }
    }

    if (ret == WS_SUCCESS) {
        *idx = len;
    }

    if (wantReply) {
        int replyRet;

        if (rej) {
            WLOG(WS_LOG_DEBUG, "Rejecting channel request.");
        }
        replyRet = SendChannelSuccess(ssh, channelId,
                (ret == WS_SUCCESS && !rej));
        if (replyRet != WS_SUCCESS)
            ret = replyRet;
    }

    WLOG(WS_LOG_DEBUG, "Leaving DoChannelRequest(), ret = %d", ret);
    return ret;
}


static int DoChannelSuccess(WOLFSSH* ssh, byte* buf, word32 len, word32* idx)
{
    WOLFSSH_CHANNEL* channel = NULL;
    word32 begin;
    word32 channelId;
    int ret = WS_SUCCESS;

    WLOG(WS_LOG_DEBUG, "Entering DoChannelSuccess()");

    if (ssh == NULL || buf == NULL || len == 0 || idx == NULL) {
        ret = WS_BAD_ARGUMENT;
        WLOG(WS_LOG_DEBUG, "Leaving DoChannelSuccess(), ret = %d", ret);
        return ret;
    }

    begin = *idx;
    ret = GetUint32(&channelId, buf, len, &begin);

    if (ret == WS_SUCCESS) {
        *idx = begin;
        channel = ChannelFindOpen(ssh, channelId);
        if (channel == NULL)
            ret = WS_INVALID_CHANID;
    }

    if (ret == WS_SUCCESS) {
        WLOG(WS_LOG_DEBUG, "  channelId = %u", channelId);
        ssh->serverState = SERVER_DONE;
    }

    WLOG(WS_LOG_DEBUG, "Leaving DoChannelSuccess(), ret = %d", ret);
    return ret;
}


static int DoChannelFailure(WOLFSSH* ssh, byte* buf, word32 len, word32* idx)
{
    WOLFSSH_CHANNEL* channel = NULL;
    word32 begin;
    word32 channelId;
    int ret = WS_SUCCESS;

    WLOG(WS_LOG_DEBUG, "Entering DoChannelFailure()");

    if (ssh == NULL || buf == NULL || len == 0 || idx == NULL) {
        ret = WS_BAD_ARGUMENT;
        WLOG(WS_LOG_DEBUG, "Leaving DoChannelFailure(), ret = %d", ret);
        return ret;
    }

    begin = *idx;
    ret = GetUint32(&channelId, buf, len, &begin);

    if (ret == WS_SUCCESS) {
        *idx = begin;
        channel = ChannelFindOpen(ssh, channelId);
        if (channel == NULL)
            ret = WS_INVALID_CHANID;
    }

    if (ret == WS_SUCCESS) {
        WLOG(WS_LOG_DEBUG, "  channelId = %u", channelId);
        ret = WS_CHANREQ_FAILED;
    }

    WLOG(WS_LOG_DEBUG, "Leaving DoChannelFailure(), ret = %d", ret);
    return ret;
}


static int DoChannelWindowAdjust(WOLFSSH* ssh,
                                 byte* buf, word32 len, word32* idx)
{
    WOLFSSH_CHANNEL* channel = NULL;
    word32 begin = *idx;
    word32 channelId, bytesToAdd;
    int ret;

    WLOG(WS_LOG_DEBUG, "Entering DoChannelWindowAdjust()");

    ret = GetUint32(&channelId, buf, len, &begin);
    if (ret == WS_SUCCESS)
        ret = GetUint32(&bytesToAdd, buf, len, &begin);

    if (ret == WS_SUCCESS) {
        *idx = begin;

        channel = ChannelFindOpen(ssh, channelId);
        if (channel == NULL)
            ret = WS_INVALID_CHANID;
        else {
            WLOG(WS_LOG_INFO, "  channelId = %u", channelId);
            WLOG(WS_LOG_INFO, "  bytesToAdd = %u", bytesToAdd);
            WLOG(WS_LOG_INFO, "  peerWindowSz = %u",
                 channel->peerWindowSz);

            if (bytesToAdd > UINT32_MAX - channel->peerWindowSz) {
                ret = WS_OVERFLOW_E;
                WLOG(WS_LOG_DEBUG, "peer window adjust would overflow");
            }
            else {
                channel->peerWindowSz += bytesToAdd;
                WLOG(WS_LOG_INFO, "  update peerWindowSz = %u",
                     channel->peerWindowSz);
            }
        }
    }

    WLOG(WS_LOG_DEBUG, "Leaving DoChannelWindowAdjust(), ret = %d", ret);
    return ret;
}


static int DoChannelData(WOLFSSH* ssh,
                         byte* buf, word32 len, word32* idx)
{
    WOLFSSH_CHANNEL* channel = NULL;
    word32 begin = *idx;
    word32 dataSz = 0;
    word32 channelId;
    int ret;

    WLOG(WS_LOG_DEBUG, "Entering DoChannelData()");

    ret = GetUint32(&channelId, buf, len, &begin);
    if (ret == WS_SUCCESS)
        ret = GetSize(&dataSz, buf, len, &begin);
    /* GetSize() already enforced dataSz <= len - begin. */

    if (ret == WS_SUCCESS) {
        *idx = begin + dataSz;

        channel = ChannelFindOpen(ssh, channelId);
        if (channel == NULL) {
            ret = WS_INVALID_CHANID;
        }
        else {
            if (dataSz > channel->maxPacketSz) {
                ret = WS_RECV_OVERFLOW_E;
            }
            else {
                ret = ChannelPutData(channel, buf + begin, dataSz);
            }
        }
    }

    if (ret == WS_SUCCESS) {
        ssh->lastRxId = channelId;
        ret = WS_CHAN_RXD;
    }

    WLOG(WS_LOG_DEBUG, "Leaving DoChannelData(), ret = %d", ret);
    return ret;
}


/* Appends data, preserving unread bytes. Already-read data (below idx) is
 * compacted away and the new data is appended after the unread region. */
static int AppendBuffer(WOLFSSH_BUFFER* buf, byte* data, word32 dataSz)
{
    int ret;
    word32 usedSz, needSz, growSz;

    if (buf == NULL || data == NULL)
        return WS_BAD_ARGUMENT;

    usedSz = buf->length - buf->idx;
    if (dataSz > UINT32_MAX - usedSz)
        return WS_OVERFLOW_E;
    needSz = usedSz + dataSz;

    /* GrowBuffer's size is the room wanted past the unread bytes; it reallocates
     * when sz + usedSz exceeds bufferSz. Over-ask only when the allocation
     * cannot hold the data, targeting double the capacity so trickled blobs cost
     * amortized O(1) per byte instead of reallocating on every append. */
    growSz = dataSz;
    if (needSz > buf->bufferSz) {
        word32 targetSz = needSz;

        if (buf->bufferSz <= (UINT32_MAX / 2) &&
                (buf->bufferSz * 2) > targetSz) {
            targetSz = buf->bufferSz * 2;
        }
        growSz = targetSz - usedSz;
    }

    /* GrowBuffer compacts the consumed prefix (bytes below idx) down to the
     * front. On return idx is 0 and length is the count of unread bytes. */
    ret = GrowBuffer(buf, growSz);
    if (ret == WS_SUCCESS) {
        WMEMCPY(buf->buffer + buf->length, data, dataSz);
        buf->length += dataSz;
    }

    return ret;
}


static int DoChannelExtendedData(WOLFSSH* ssh,
                         byte* buf, word32 len, word32* idx)
{
    WOLFSSH_CHANNEL* channel = NULL;
    word32 begin = *idx;
    word32 dataSz = 0;
    word32 channelId;
    word32 dataTypeCode;
    int ret;

    WLOG(WS_LOG_DEBUG, "Entering DoChannelExtendedData()");

    ret = GetUint32(&channelId, buf, len, &begin);
    if (ret == WS_SUCCESS)
        ret = GetUint32(&dataTypeCode, buf, len, &begin);
    if (ret == WS_SUCCESS)
        ret = GetSize(&dataSz, buf, len, &begin);

    if (ret == WS_SUCCESS) {
        channel = ChannelFindOpen(ssh, channelId);
        if (channel == NULL)
            ret = WS_INVALID_CHANID;
        else if (dataSz > channel->maxPacketSz)
            ret = WS_RECV_OVERFLOW_E;
        else if (dataSz > channel->windowSz)
            /* Peer sent more than the window we advertised. */
            ret = WS_RECV_OVERFLOW_E;
        else if (dataTypeCode == CHANNEL_EXTENDED_DATA_STDERR) {
            ret = AppendBuffer(&channel->extDataBuffer, buf + begin, dataSz);
            #ifdef DEBUG_WOLFSSH
            DumpOctetString(buf + begin, dataSz);
            #endif
            if (ret == WS_SUCCESS) {
                channel->windowSz -= dataSz;
                ssh->lastRxId = channelId;
                ret = WS_EXTDATA;
            }
        }
        else {
            int creditResult;

            WLOG(WS_LOG_INFO, "Ignoring unknown extended data type %u",
                    dataTypeCode);
            creditResult = ChannelCreditWindow(ssh, channel, dataSz);
            ssh->lastRxId = channelId;
            /* WS_OVERFLOW_E means ChannelCreditWindow could not park the
             * credit, so the window would shrink permanently. Do not mask it
             * as success; let it propagate below so the loss is surfaced. */
            if (creditResult == WS_SUCCESS || creditResult == WS_WANT_WRITE) {
                ret = WS_SUCCESS;
            }
            else {
                WLOG(WS_LOG_ERROR,
                     "DoChannelExtendedData: window adjust send failed (%d) "
                     "for channel %u", creditResult, channelId);
                ret = creditResult;
            }
        }
        *idx = begin + dataSz;
    }

    WLOG(WS_LOG_DEBUG, "Leaving DoChannelExtendedData(), ret = %d", ret);
    return ret;
}


/* Has DoPacket()'s dispatch a case for this id? Keep in step with it, guards
 * included: a message compiled out is one this build does not recognize. */
INLINE static int MsgIdKnown(byte msg)
{
    switch (msg) {
        case MSGID_DISCONNECT:
        case MSGID_IGNORE:
        case MSGID_UNIMPLEMENTED:
        case MSGID_REQUEST_SUCCESS:
        case MSGID_REQUEST_FAILURE:
        case MSGID_DEBUG:
        case MSGID_EXT_INFO:
        case MSGID_KEXINIT:
        case MSGID_NEWKEYS:
        case MSGID_KEXDH_INIT:
        case MSGID_KEXDH_REPLY:
        case MSGID_KEXDH_GEX_REQUEST:
        case MSGID_KEXDH_GEX_INIT:
        case MSGID_KEXDH_GEX_REPLY:
        case MSGID_SERVICE_REQUEST:
        case MSGID_SERVICE_ACCEPT:
        case MSGID_USERAUTH_REQUEST:
#ifdef WOLFSSH_KEYBOARD_INTERACTIVE
        case MSGID_USERAUTH_INFO_RESPONSE:
        case MSGID_USERAUTH_INFO_REQUEST:
#endif
        case MSGID_USERAUTH_FAILURE:
        case MSGID_USERAUTH_SUCCESS:
        case MSGID_USERAUTH_BANNER:
        case MSGID_GLOBAL_REQUEST:
        case MSGID_CHANNEL_OPEN:
        case MSGID_CHANNEL_OPEN_CONF:
        case MSGID_CHANNEL_OPEN_FAIL:
        case MSGID_CHANNEL_WINDOW_ADJUST:
        case MSGID_CHANNEL_DATA:
        case MSGID_CHANNEL_EXTENDED_DATA:
        case MSGID_CHANNEL_EOF:
        case MSGID_CHANNEL_CLOSE:
        case MSGID_CHANNEL_REQUEST:
        case MSGID_CHANNEL_SUCCESS:
        case MSGID_CHANNEL_FAILURE:
            return 1;

        default:
            return 0;
    }
}


static int DoPacket(WOLFSSH* ssh, byte* bufferConsumed)
{
    byte* buf = (byte*)ssh->inputBuffer.buffer;
    word32 pktStart = ssh->inputBuffer.idx;
    word32 pktSz = ssh->curSz;
    word32 idx = pktStart;
    word32 len = ssh->inputBuffer.length;
    word32 payloadSz;
    byte padSz;
    byte msg;
    word32 payloadIdx = 0;
    int msgAllowed;
    byte newKeysDone = 0;
    int ret = WS_SUCCESS;

    WLOG(WS_LOG_DEBUG, "DoPacket sequence number: %d", ssh->peerSeq);

    *bufferConsumed = 0;

    idx += UINT32_SZ;
    padSz = buf[idx++];

    /* RFC 4253 section 6 requires at least four bytes of padding. */
    if (padSz < MIN_PAD_LENGTH) {
        WLOG(WS_LOG_DEBUG, "Packet padding length %u below minimum %u",
             (word32)padSz, (word32)MIN_PAD_LENGTH);
        /* Retries fail on this unconsumed packet, so no rekey may start. */
        ssh->highwaterFlag = 1;
        ssh->msgHighwaterFlag = 1;
        return WS_BUFFER_E;
    }

    /* check for underflow */
    if ((word32)(PAD_LENGTH_SZ + padSz + MSG_ID_SZ) > pktSz) {
        ssh->highwaterFlag = 1;
        ssh->msgHighwaterFlag = 1;
        return WS_OVERFLOW_E;
    }

    payloadSz = pktSz - PAD_LENGTH_SZ - padSz - MSG_ID_SZ;

    msg = buf[idx++];
    /* At this point, payload starts at "buf + idx". */

    /* sanity check on payloadSz. Uses "or" condition because of the case when
     * adding idx to payloadSz causes it to overflow.
     */
    if ((ssh->inputBuffer.bufferSz < payloadSz + idx) ||
            (payloadSz + idx < payloadSz)) {
        return WS_OVERFLOW_E;
    }

    msgAllowed = IsMessageAllowed(ssh, msg, WS_MSG_RECV);

    if (!msgAllowed && ssh->useStrictKex && !ssh->initialKexDone) {
        /* Strict KEX calls for terminating the connection, not just
         * dropping the packet, so tell the peer why on the way out. Every
         * refused id ends it here, the unassigned ones an UNIMPLEMENTED
         * would otherwise answer included. The error is relatched because
         * the send path can overwrite it. */
        if (!ssh->disconnected) {
            (void)SendDisconnect(ssh,
                    WOLFSSH_DISCONNECT_KEY_EXCHANGE_FAILED);
            ssh->error = WS_MSGID_NOT_ALLOWED_E;
        }
        return WS_MSGID_NOT_ALLOWED_E;
    }

    if (!msgAllowed && (MsgIdKnown(msg) || MSGIDLIMIT_POST_USERAUTH(msg))) {
        /* RFC 4252 section 6: disconnect on a known id at the wrong time,
         * and on any id of 80 or higher, which IsMessageAllowed() refuses
         * only before auth. Silent once over, RFC 4253 section 11.1. */
        if (!ssh->disconnected) {
            (void)SendDisconnect(ssh, WOLFSSH_DISCONNECT_PROTOCOL_ERROR);
        }
        return WS_MSGID_NOT_ALLOWED_E;
    }

    /* The session is over, RFC 4253 section 11.1, so skip the whole dispatch:
     * the handlers that answer must not, and what the rest would record is of
     * no use to a caller that can no longer send. Inbound data from here on is
     * dropped rather than buffered. The frame advance at the end steps over
     * the packet, so the stream stays in step. A DISCONNECT still dispatches,
     * since DoDisconnect() sends nothing and latches the error. */
    if (ssh->disconnected && msg != MSGID_DISCONNECT) {
        WLOG(WS_LOG_DEBUG, "Ignoring message ID %u after a disconnect",
             (word32)msg);
    }
    else if (!msgAllowed) {
        /* Refused, unimplemented, below 80. Answered off the dispatch so a
         * refused id cannot reach a handler if MsgIdKnown() drifts. */
        WLOG(WS_LOG_DEBUG, "Unimplemented message ID (%d)", msg);
        ret = SendUnimplemented(ssh);
    }
    else switch (msg) {

        case MSGID_DISCONNECT:
            WLOG(WS_LOG_DEBUG, "Decoding MSGID_DISCONNECT");
            ret = DoDisconnect(ssh, buf + idx, payloadSz, &payloadIdx);
            break;

        case MSGID_IGNORE:
            WLOG(WS_LOG_DEBUG, "Decoding MSGID_IGNORE");
            ret = DoIgnore(ssh, buf + idx, payloadSz, &payloadIdx);
            break;

        case MSGID_UNIMPLEMENTED:
            WLOG(WS_LOG_DEBUG, "Decoding MSGID_UNIMPLEMENTED");
            ret = DoUnimplemented(ssh, buf + idx, payloadSz, &payloadIdx);
            break;

        case MSGID_REQUEST_SUCCESS:
            WLOG(WS_LOG_DEBUG, "Decoding MSGID_REQUEST_SUCCESS");
            ret = DoRequestSuccess(ssh, buf + idx, payloadSz, &payloadIdx);
            break;

        case MSGID_REQUEST_FAILURE:
            WLOG(WS_LOG_DEBUG, "Decoding MSGID_REQUEST_FAILURE");
            ret = DoRequestFailure(ssh, buf + idx, payloadSz, &payloadIdx);
            break;

        case MSGID_DEBUG:
            WLOG(WS_LOG_DEBUG, "Decoding MSGID_DEBUG");
            ret = DoDebug(ssh, buf + idx, payloadSz, &payloadIdx);
            break;

        case MSGID_EXT_INFO:
            WLOG(WS_LOG_DEBUG, "Decoding MSGID_EXT_INFO");
            ret = DoExtInfo(ssh, buf + idx, payloadSz, &payloadIdx);
            break;

        case MSGID_KEXINIT:
            WLOG(WS_LOG_DEBUG, "Decoding MSGID_KEXINIT");
            ret = DoKexInit(ssh, buf + idx, payloadSz, &payloadIdx);
            /* Don't answer a KEXINIT that failed to negotiate; DoKexInit()
             * has already disconnected. A healthy rekey lands here as
             * WS_REKEYING, so this cannot test for WS_SUCCESS. */
            if (!IsKexMatchError(ret) && ssh->isKeying &&
                    ssh->connectState == CONNECT_SERVER_CHANNEL_REQUEST_DONE) {
                if (ssh->handshake->kexId == ID_DH_GEX_SHA256) {
#if !defined(WOLFSSH_NO_DH) && !defined(WOLFSSH_NO_DH_GEX_SHA256)
                    ssh->error = SendKexDhGexRequest(ssh);
#endif
                }
                else
                    ssh->error = SendKexDhInit(ssh);
            }
            break;

        case MSGID_NEWKEYS:
        {
            /* DoNewKeys() frees the handshake once the keys are in, even
             * when the window flush after that wants a write. */
            byte hadHandshake = (ssh->handshake != NULL);

            WLOG(WS_LOG_DEBUG, "Decoding MSGID_NEWKEYS");
            ret = DoNewKeys(ssh, buf + idx, payloadSz, &payloadIdx);
            newKeysDone = hadHandshake && ssh->handshake == NULL;
            break;
        }

        case MSGID_KEXDH_INIT:
            WLOG(WS_LOG_DEBUG, "Decoding MSGID_KEXDH_INIT");
            ret = DoKexDhInit(ssh, buf + idx, payloadSz, &payloadIdx);
            break;

        case MSGID_KEXDH_REPLY:
            if (ssh->handshake == NULL) {
                ret = WS_MEMORY_E;
                break;
            }

            if (ssh->handshake->kexId == ID_DH_GEX_SHA256) {
#ifndef WOLFSSH_NO_DH_GEX_SHA256
                WLOG(WS_LOG_DEBUG, "Decoding MSGID_KEXDH_GEX_GROUP");
                ret = DoKexDhGexGroup(ssh, buf + idx, payloadSz, &payloadIdx);
#endif
            }
            else {
                WLOG(WS_LOG_DEBUG, "Decoding MSGID_KEXDH_REPLY");
                ret = DoKexDhReply(ssh, buf + idx, payloadSz, &payloadIdx);
            }
            break;

        case MSGID_KEXDH_GEX_REQUEST:
            WLOG(WS_LOG_DEBUG, "Decoding MSGID_KEXDH_GEX_REQUEST");
            ret = DoKexDhGexRequest(ssh, buf + idx, payloadSz, &payloadIdx);
            break;

        case MSGID_KEXDH_GEX_INIT:
            WLOG(WS_LOG_DEBUG, "Decoding MSGID_KEXDH_GEX_INIT");
            ret = DoKexDhInit(ssh, buf + idx, payloadSz, &payloadIdx);
            break;

        case MSGID_KEXDH_GEX_REPLY:
            WLOG(WS_LOG_DEBUG, "Decoding MSGID_KEXDH_GEX_INIT");
            ret = DoKexDhReply(ssh, buf + idx, payloadSz, &payloadIdx);
            break;

        case MSGID_SERVICE_REQUEST:
            WLOG(WS_LOG_DEBUG, "Decoding MSGID_SERVICE_REQUEST");
            ret = DoServiceRequest(ssh, buf + idx, payloadSz, &payloadIdx);
            break;

        case MSGID_SERVICE_ACCEPT:
            WLOG(WS_LOG_DEBUG, "Decoding MSGID_SERVER_ACCEPT");
            ret = DoServiceAccept(ssh, buf + idx, payloadSz, &payloadIdx);
            break;

        case MSGID_USERAUTH_REQUEST:
            WLOG(WS_LOG_DEBUG, "Decoding MSGID_USERAUTH_REQUEST");
            ret = DoUserAuthRequest(ssh, buf + idx, payloadSz, &payloadIdx);
            break;

#ifdef WOLFSSH_KEYBOARD_INTERACTIVE
        case MSGID_USERAUTH_INFO_RESPONSE:
            WLOG(WS_LOG_DEBUG, "Decoding MSG_USERAUTH_INFO_RESPONSE");
            ret = DoUserAuthInfoResponse(ssh, buf + idx, payloadSz, &payloadIdx);
            break;

        case MSGID_USERAUTH_INFO_REQUEST:
            WLOG(WS_LOG_DEBUG, "Decoding MSGID_USERAUTH_INFO_REQUEST");
            ret = DoUserAuthInfoRequest(ssh, buf + idx, payloadSz, &payloadIdx);
            break;
#endif

        case MSGID_USERAUTH_FAILURE:
            WLOG(WS_LOG_DEBUG, "Decoding MSGID_USERAUTH_FAILURE");
            ret = DoUserAuthFailure(ssh, buf + idx, payloadSz, &payloadIdx);
            break;

        case MSGID_USERAUTH_SUCCESS:
            WLOG(WS_LOG_DEBUG, "Decoding MSGID_USERAUTH_SUCCESS");
            ret = DoUserAuthSuccess(ssh, buf + idx, payloadSz, &payloadIdx);
            break;

        case MSGID_USERAUTH_BANNER:
            WLOG(WS_LOG_DEBUG, "Decoding MSGID_USERAUTH_BANNER");
            ret = DoUserAuthBanner(ssh, buf + idx, payloadSz, &payloadIdx);
            break;

        case MSGID_GLOBAL_REQUEST:
            WLOG(WS_LOG_DEBUG, "Decoding MSGID_GLOBAL_REQUEST");
            ret = DoGlobalRequest(ssh, buf + idx, payloadSz, &payloadIdx);
            break;

        case MSGID_CHANNEL_OPEN:
            WLOG(WS_LOG_DEBUG, "Decoding MSGID_CHANNEL_OPEN");
            ret = DoChannelOpen(ssh, buf + idx, payloadSz, &payloadIdx);
            break;

        case MSGID_CHANNEL_OPEN_CONF:
            WLOG(WS_LOG_DEBUG, "Decoding MSGID_CHANNEL_OPEN_CONF");
            ret = DoChannelOpenConf(ssh, buf + idx, payloadSz, &payloadIdx);
            break;

        case MSGID_CHANNEL_OPEN_FAIL:
            WLOG(WS_LOG_DEBUG, "Decoding MSGID_CHANNEL_OPEN_FAIL");
            ret = DoChannelOpenFail(ssh, buf + idx, payloadSz, &payloadIdx);
            break;

        case MSGID_CHANNEL_WINDOW_ADJUST:
            WLOG(WS_LOG_DEBUG, "Decoding MSGID_CHANNEL_WINDOW_ADJUST");
            ret = DoChannelWindowAdjust(ssh, buf + idx, payloadSz, &payloadIdx);
            break;

        case MSGID_CHANNEL_DATA:
            WLOG(WS_LOG_DEBUG, "Decoding MSGID_CHANNEL_DATA");
            ret = DoChannelData(ssh, buf + idx, payloadSz, &payloadIdx);
            break;

        case MSGID_CHANNEL_EXTENDED_DATA:
            WLOG(WS_LOG_DEBUG, "Decoding MSGID_CHANNEL_EXTENDED_DATA");
            ret = DoChannelExtendedData(ssh, buf + idx, payloadSz, &payloadIdx);
            break;

        case MSGID_CHANNEL_EOF:
            WLOG(WS_LOG_DEBUG, "Decoding MSGID_CHANNEL_EOF");
            ret = DoChannelEof(ssh, buf + idx, payloadSz, &payloadIdx);
            break;

        case MSGID_CHANNEL_CLOSE:
            WLOG(WS_LOG_DEBUG, "Decoding MSGID_CHANNEL_CLOSE");
            ret = DoChannelClose(ssh, buf + idx, payloadSz, &payloadIdx);
            break;

        case MSGID_CHANNEL_REQUEST:
            WLOG(WS_LOG_DEBUG, "Decoding MSGID_CHANNEL_REQUEST");
            ret = DoChannelRequest(ssh, buf + idx, payloadSz, &payloadIdx);
            break;

        case MSGID_CHANNEL_SUCCESS:
            WLOG(WS_LOG_DEBUG, "Decoding MSGID_CHANNEL_SUCCESS");
            ret = DoChannelSuccess(ssh, buf + idx, payloadSz, &payloadIdx);
            break;

        case MSGID_CHANNEL_FAILURE:
            WLOG(WS_LOG_DEBUG, "Decoding MSGID_CHANNEL_FAILURE");
            ret = DoChannelFailure(ssh, buf + idx, payloadSz, &payloadIdx);
            break;

        default:
            /* RFC 4253 section 11.4, reached whatever the state allows. */
            WLOG(WS_LOG_DEBUG, "Unimplemented message ID (%d)", msg);
#ifdef SHOW_UNIMPLEMENTED
            DumpOctetString(buf + idx, payloadSz);
#endif
            ret = SendUnimplemented(ssh);
    }

    /* if the auth is still pending, don't discard the packet data */
    if (ret != WS_AUTH_PENDING) {
        /* Step over the packet using the length DoReceive already validated,
         * not payloadIdx. A handler is free to read less than the payload it
         * was handed -- the default case above reads none of it -- and that
         * must not decide where the next packet begins. pktStart and pktSz
         * are both from entry, so a handler cannot move the frame either. */
        idx = pktStart + UINT32_SZ + pktSz;
        if (idx > len) {
            WLOG(WS_LOG_DEBUG, "Not enough data in buffer for packet.");
            ret = WS_BUFFER_E;
            idx = len;
        }
        ssh->inputBuffer.idx = idx;
        if (newKeysDone) {
            /* Strict KEX (Terrapin mitigation): once negotiated, every
             * SSH_MSG_NEWKEYS resets the incoming sequence number so the
             * next inbound packet starts at zero under the new keys. A
             * NEWKEYS that installed no keys is counted like any other. */
            if (ssh->useStrictKex) {
                ssh->peerSeq = 0;
            }
            else {
                ssh->peerSeq++;
            }
            /* The peer's initial KEX is over, so IGNORE, DEBUG, and
             * UNIMPLEMENTED are legal from it again. */
            ssh->initialKexDone = 1;
        }
        else {
            ssh->peerSeq++;
        }
        ssh->rxMsgCount++;
        *bufferConsumed = 1;

        /* Canonical receive-path highwater check. rxCount was advanced by
         * Decrypt/DecryptAead in DoReceive and rxMsgCount just above, so
         * either threshold can fire here on the crossing packet. Run the
         * check unconditionally so the flag-set side effect and callback
         * fire on data packets (DoChannelData et al. return informational
         * status like WS_CHAN_RXD, not WS_SUCCESS). Only fold the result
         * into ret when ret is currently WS_SUCCESS, so an error that a
         * custom highwater callback returns does not mask a real packet
         * error or informational status already in ret. The default
         * callback only asks for a key exchange and sends nothing here. */
        {
            int hwRet = HighwaterCheck(ssh, WOLFSSH_HWSIDE_RECEIVE);
            if (ret == WS_SUCCESS)
                ret = hwRet;
        }
    }

    return ret;
}


#ifndef WOLFSSH_NO_AES_CTR
#if defined(HAVE_FIPS) && defined(HAVE_FIPS_VERSION) && (HAVE_FIPS_VERSION == 2)
    /*
     * The FIPSv2 version of wc_AesCtrEncrypt() only works if the input and
     * output are different buffers. This helper copies each block into a
     * scratch buffer, then calling the AesCtrEncrypt() function on the
     * single scratch buffer. But, only in FIPS builds.
     */
    static INLINE int AesCtrEncryptHelper(Aes* aes,
        byte* out, const byte* in, word32 sz)
    {
        int ret = 0;
        byte scratch[AES_BLOCK_SIZE];

        if (aes == NULL || in == NULL || out == NULL || sz == 0)
            return WS_BAD_ARGUMENT;

        if (sz % AES_BLOCK_SIZE)
            return WS_ENCRYPT_E;

        while (ret == 0 && sz) {
            XMEMCPY(scratch, in, AES_BLOCK_SIZE);
            ret = wc_AesCtrEncrypt(aes, out, scratch, AES_BLOCK_SIZE);
            out += AES_BLOCK_SIZE;
            in += AES_BLOCK_SIZE;
            sz -= AES_BLOCK_SIZE;
        }
        WS_FORCEZERO(scratch, sizeof(scratch));

        return ret;
    }
    #define AESCTRHELPER(a,b,c,d) AesCtrEncryptHelper((a),(b),(c),(d))
#else
    #define AESCTRHELPER(a,b,c,d) wc_AesCtrEncrypt((a),(b),(c),(d))
#endif
#endif


static INLINE int Encrypt(WOLFSSH* ssh, byte* cipher, const byte* input,
                          word32 sz)
{
    int ret = WS_SUCCESS;

    if (ssh == NULL || cipher == NULL || input == NULL || sz == 0)
        return WS_BAD_ARGUMENT;

    WLOG(WS_LOG_DEBUG, "Encrypt %s", IdToName(ssh->encryptId));

    switch (ssh->encryptId) {
        case ID_NONE:
            break;

#ifndef WOLFSSH_NO_AES_CBC
        case ID_AES128_CBC:
        case ID_AES192_CBC:
        case ID_AES256_CBC:
            if (sz % AES_BLOCK_SIZE ||
                    wc_AesCbcEncrypt(&ssh->encryptCipher.cipher.aes,
                            cipher, input, sz) < 0) {

                ret = WS_ENCRYPT_E;
            }
            break;
#endif

#ifndef WOLFSSH_NO_AES_CTR
        case ID_AES128_CTR:
        case ID_AES192_CTR:
        case ID_AES256_CTR:
            if (sz % AES_BLOCK_SIZE ||
                    AESCTRHELPER(&ssh->encryptCipher.cipher.aes,
                            cipher, input, sz) < 0) {

                ret = WS_ENCRYPT_E;
            }
            break;
#endif

        default:
            ret = WS_INVALID_ALGO_ID;
    }

    ssh->txCount += sz;

    return ret;
}


static INLINE int Decrypt(WOLFSSH* ssh, byte* plain, const byte* input,
                          word32 sz)
{
    int ret = WS_SUCCESS;

    if (ssh == NULL || plain == NULL || input == NULL || sz == 0)
        return WS_BAD_ARGUMENT;

    WLOG(WS_LOG_DEBUG, "Decrypt %s", IdToName(ssh->peerEncryptId));

    switch (ssh->peerEncryptId) {
        case ID_NONE:
            break;

#ifndef WOLFSSH_NO_AES_CBC
        case ID_AES128_CBC:
        case ID_AES192_CBC:
        case ID_AES256_CBC:
            if (sz % AES_BLOCK_SIZE ||
                    wc_AesCbcDecrypt(&ssh->decryptCipher.cipher.aes,
                            plain, input, sz) < 0) {

                ret = WS_DECRYPT_E;
            }
            break;
#endif

#ifndef WOLFSSH_NO_AES_CTR
        case ID_AES128_CTR:
        case ID_AES192_CTR:
        case ID_AES256_CTR:
            if (sz % AES_BLOCK_SIZE ||
                    AESCTRHELPER(&ssh->decryptCipher.cipher.aes,
                            plain, input, sz) < 0) {

                ret = WS_DECRYPT_E;
            }
            break;
#endif

        default:
            ret = WS_INVALID_ALGO_ID;
    }

    ssh->rxCount += sz;

    return ret;
}


static INLINE int CreateMac(WOLFSSH* ssh, const byte* in, word32 inSz,
                            byte* mac)
{
    byte flatSeq[LENGTH_SZ];
    int ret;

    WMEMSET(flatSeq, 0, LENGTH_SZ);
    c32toa(ssh->seq, flatSeq);

    WLOG(WS_LOG_DEBUG, "CreateMac %s", IdToName(ssh->macId));

    /* Need to MAC the sequence number and the unencrypted packet */
    switch (ssh->macId) {
        case ID_NONE:
            ret = WS_SUCCESS;
            break;

#ifndef WOLFSSH_NO_HMAC_SHA1_96
        case ID_HMAC_SHA1_96:
            {
                Hmac hmac;
                byte digest[WC_SHA_DIGEST_SIZE];

                ret = wc_HmacInit(&hmac, ssh->ctx->heap, INVALID_DEVID);
                if (ret == WS_SUCCESS)
                    ret = wc_HmacSetKey(&hmac, WC_SHA,
                                    ssh->keys.macKey, ssh->keys.macKeySz);
                if (ret == WS_SUCCESS)
                    ret = wc_HmacUpdate(&hmac, flatSeq, sizeof(flatSeq));
                if (ret == WS_SUCCESS)
                    ret = wc_HmacUpdate(&hmac, in, inSz);
                if (ret == WS_SUCCESS)
                    ret = wc_HmacFinal(&hmac, digest);
                if (ret == WS_SUCCESS)
                    WMEMCPY(mac, digest, SHA1_96_SZ);
                wc_HmacFree(&hmac);
            }
            break;
#endif

#ifndef WOLFSSH_NO_HMAC_SHA1
        case ID_HMAC_SHA1:
            {
                Hmac hmac;

                ret = wc_HmacInit(&hmac, ssh->ctx->heap, INVALID_DEVID);
                if (ret == WS_SUCCESS)
                    ret = wc_HmacSetKey(&hmac, WC_SHA,
                                    ssh->keys.macKey, ssh->keys.macKeySz);
                if (ret == WS_SUCCESS)
                    ret = wc_HmacUpdate(&hmac, flatSeq, sizeof(flatSeq));
                if (ret == WS_SUCCESS)
                    ret = wc_HmacUpdate(&hmac, in, inSz);
                if (ret == WS_SUCCESS)
                    ret = wc_HmacFinal(&hmac, mac);
                wc_HmacFree(&hmac);
            }
            break;
#endif

#ifndef WOLFSSH_NO_HMAC_SHA2_256
        case ID_HMAC_SHA2_256:
            {
                Hmac hmac;

                ret = wc_HmacInit(&hmac, ssh->ctx->heap, INVALID_DEVID);
                if (ret == WS_SUCCESS)
                    ret = wc_HmacSetKey(&hmac, WC_SHA256,
                                    ssh->keys.macKey,
                                    ssh->keys.macKeySz);
                if (ret == WS_SUCCESS)
                    ret = wc_HmacUpdate(&hmac, flatSeq, sizeof(flatSeq));
                if (ret == WS_SUCCESS)
                    ret = wc_HmacUpdate(&hmac, in, inSz);
                if (ret == WS_SUCCESS)
                    ret = wc_HmacFinal(&hmac, mac);
                wc_HmacFree(&hmac);
            }
            break;
#endif

#ifndef WOLFSSH_NO_HMAC_SHA2_512
        case ID_HMAC_SHA2_512:
            {
                Hmac hmac;

                ret = wc_HmacInit(&hmac, ssh->ctx->heap, INVALID_DEVID);
                if (ret == WS_SUCCESS)
                    ret = wc_HmacSetKey(&hmac, WC_SHA512,
                                    ssh->keys.macKey,
                                    ssh->keys.macKeySz);
                if (ret == WS_SUCCESS)
                    ret = wc_HmacUpdate(&hmac, flatSeq, sizeof(flatSeq));
                if (ret == WS_SUCCESS)
                    ret = wc_HmacUpdate(&hmac, in, inSz);
                if (ret == WS_SUCCESS)
                    ret = wc_HmacFinal(&hmac, mac);
                wc_HmacFree(&hmac);
            }
            break;
#endif

        default:
            WLOG(WS_LOG_DEBUG, "Invalid Mac ID");
            ret = WS_FATAL_ERROR;
    }

    return ret;
}


static INLINE int VerifyMac(WOLFSSH* ssh, const byte* in, word32 inSz,
                            const byte* mac)
{
    int ret;
    byte flatSeq[LENGTH_SZ];
    byte checkMac[MAX_HMAC_SZ];
    Hmac hmac;

    c32toa(ssh->peerSeq, flatSeq);

    WLOG(WS_LOG_DEBUG, "VerifyMac %s", IdToName(ssh->peerMacId));
    WLOG(WS_LOG_DEBUG, "VM: inSz = %u", inSz);
    WLOG(WS_LOG_DEBUG, "VM: seq = %u", ssh->peerSeq);
    WLOG(WS_LOG_DEBUG, "VM: keyLen = %u", ssh->peerKeys.macKeySz);

    WMEMSET(checkMac, 0, sizeof(checkMac));
    ret = wc_HmacInit(&hmac, ssh->ctx->heap, INVALID_DEVID);
    if (ret != WS_SUCCESS) {
        WLOG(WS_LOG_ERROR, "VM: Error initializing hmac structure");
    }
    else {
        switch (ssh->peerMacId) {
            case ID_NONE:
                ret = WS_SUCCESS;
                break;

#ifndef WOLFSSH_NO_HMAC_SHA1
            case ID_HMAC_SHA1:
#endif
#ifndef WOLFSSH_NO_HMAC_SHA1_96
            case ID_HMAC_SHA1_96:
#endif
#if !defined(WOLFSSH_NO_HMAC_SHA1) || !defined(WOLFSSH_NO_HMAC_SHA1_96)
                ret = wc_HmacSetKey(&hmac, WC_SHA, ssh->peerKeys.macKey,
                        ssh->peerKeys.macKeySz);
                if (ret == WS_SUCCESS)
                    ret = wc_HmacUpdate(&hmac, flatSeq, sizeof(flatSeq));
                if (ret == WS_SUCCESS)
                    ret = wc_HmacUpdate(&hmac, in, inSz);
                if (ret == WS_SUCCESS)
                    ret = wc_HmacFinal(&hmac, checkMac);
                if (ret == WS_SUCCESS && WS_CONSTANTCOMPARE(checkMac, mac, ssh->peerMacSz) != 0)
                    ret = WS_VERIFY_MAC_E;
                break;
#endif

#ifndef WOLFSSH_NO_HMAC_SHA2_256
            case ID_HMAC_SHA2_256:
                ret = wc_HmacSetKey(&hmac, WC_SHA256, ssh->peerKeys.macKey,
                        ssh->peerKeys.macKeySz);
                if (ret == WS_SUCCESS)
                    ret = wc_HmacUpdate(&hmac, flatSeq, sizeof(flatSeq));
                if (ret == WS_SUCCESS)
                    ret = wc_HmacUpdate(&hmac, in, inSz);
                if (ret == WS_SUCCESS)
                    ret = wc_HmacFinal(&hmac, checkMac);
                if (ret == WS_SUCCESS && WS_CONSTANTCOMPARE(checkMac, mac, ssh->peerMacSz) != 0)
                    ret = WS_VERIFY_MAC_E;
                break;
#endif

#ifndef WOLFSSH_NO_HMAC_SHA2_512
            case ID_HMAC_SHA2_512:
                ret = wc_HmacSetKey(&hmac, WC_SHA512, ssh->peerKeys.macKey,
                        ssh->peerKeys.macKeySz);
                if (ret == WS_SUCCESS)
                    ret = wc_HmacUpdate(&hmac, flatSeq, sizeof(flatSeq));
                if (ret == WS_SUCCESS)
                    ret = wc_HmacUpdate(&hmac, in, inSz);
                if (ret == WS_SUCCESS)
                    ret = wc_HmacFinal(&hmac, checkMac);
                if (ret == WS_SUCCESS && WS_CONSTANTCOMPARE(checkMac, mac, ssh->peerMacSz) != 0)
                    ret = WS_VERIFY_MAC_E;
                break;
#endif

            default:
                ret = WS_INVALID_ALGO_ID;
        }
        wc_HmacFree(&hmac);
    }

    return ret;
}


#ifndef WOLFSSH_NO_AES_GCM
/* Increment the explicit portion of the AEAD nonce. The carry runs the full
 * width with no early exit, so the timing doesn't depend on the counter,
 * which starts out as KDF output. */
static INLINE void AeadIncrementExpIv(byte* iv)
{
    int i;
    unsigned int carry = 1;

    iv += AEAD_IMP_IV_SZ;

    for (i = AEAD_EXP_IV_SZ-1; i >= 0; i--) {
        unsigned int sum = (unsigned int)iv[i] + carry;
        iv[i] = (byte)sum;
        carry = (sum >> 8) & 1u;
    }
}
#endif /* WOLFSSH_NO_AES_GCM */


#ifndef WOLFSSH_NO_CHACHA20_POLY1305
/* chacha20-poly1305 as in OpenSSH's PROTOCOL.chacha20poly1305. Its 64-bit
 * nonce is the sequence number with a 64-bit block counter. The 96-bit
 * wolfCrypt nonce holds the counter's high word as zero, then the nonce. */
static INLINE void ChachaPolySetNonce(byte* nonce, word32 seq)
{
    WMEMSET(nonce, 0, CHACHA_IV_BYTES);
    c32toa(seq, nonce + CHACHA_IV_BYTES - UINT32_SZ);
}


/* The Poly1305 key is the first 32 bytes of the main keystream's block 0. The
 * tag covers the encrypted length then the encrypted payload. */
static int ChachaPolyTag(ChaCha* mainCtx, const byte* nonce,
        const byte* len, word32 lenSz, const byte* data, word32 dataSz,
        byte* tag)
{
    Poly1305 poly;
    byte polyKey[CHACHA_CHUNK_BYTES];
    int ret;

    WMEMSET(polyKey, 0, sizeof(polyKey));
    ret = wc_Chacha_SetIV(mainCtx, nonce, 0);
    if (ret == 0)
        ret = wc_Chacha_Process(mainCtx, polyKey, polyKey, sizeof(polyKey));
    if (ret == 0)
        ret = wc_Poly1305SetKey(&poly, polyKey, CHACHA_MAX_KEY_SZ);
    if (ret == 0)
        ret = wc_Poly1305Update(&poly, len, lenSz);
    if (ret == 0)
        ret = wc_Poly1305Update(&poly, data, dataSz);
    if (ret == 0)
        ret = wc_Poly1305Final(&poly, tag);

    WS_FORCEZERO(polyKey, sizeof(polyKey));
    WS_FORCEZERO(&poly, sizeof(poly));

    return ret == 0 ? WS_SUCCESS : WS_CRYPTO_FAILED;
}


static int ChachaPolyEncrypt(Ciphers* cipher, word32 seq, byte* out,
        const byte* in, word32 sz, byte* tag, byte* len, word32 lenSz)
{
    byte nonce[CHACHA_IV_BYTES];
    int ret;

    ChachaPolySetNonce(nonce, seq);
    ret = wc_Chacha_SetIV(&cipher->cipher.chacha.hdr, nonce, 0);
    if (ret == 0)
        ret = wc_Chacha_Process(&cipher->cipher.chacha.hdr, len, len, lenSz);
    if (ret == 0)
        ret = wc_Chacha_SetIV(&cipher->cipher.chacha.main, nonce, 1);
    if (ret == 0)
        ret = wc_Chacha_Process(&cipher->cipher.chacha.main, out, in, sz);
    if (ret == 0)
        return ChachaPolyTag(&cipher->cipher.chacha.main, nonce, len, lenSz,
                out, sz, tag);

    return WS_CRYPTO_FAILED;
}


/* Checks the tag before decrypting. The length stays encrypted in len. */
static int ChachaPolyDecrypt(Ciphers* cipher, word32 seq, byte* out,
        const byte* in, word32 sz, const byte* tag,
        const byte* len, word32 lenSz)
{
    byte nonce[CHACHA_IV_BYTES];
    byte expected[POLY1305_DIGEST_SIZE];
    int ret;

    ChachaPolySetNonce(nonce, seq);
    ret = ChachaPolyTag(&cipher->cipher.chacha.main, nonce, len, lenSz,
            in, sz, expected);
    if (ret == WS_SUCCESS &&
            WS_CONSTANTCOMPARE(expected, tag, sizeof(expected)) != 0) {
        ret = WS_VERIFY_MAC_E;
    }
    if (ret == WS_SUCCESS) {
        if (wc_Chacha_SetIV(&cipher->cipher.chacha.main, nonce, 1) != 0 ||
                wc_Chacha_Process(&cipher->cipher.chacha.main, out, in,
                        sz) != 0) {
            ret = WS_CRYPTO_FAILED;
        }
    }
    WS_FORCEZERO(expected, sizeof(expected));

    return ret;
}


/* Decrypts the packet length into lenOut, leaving the input encrypted for
 * the tag. */
static int ChachaPolyGetLength(Ciphers* cipher, word32 seq,
        const byte* in, word32* lenOut)
{
    byte nonce[CHACHA_IV_BYTES];
    byte len[UINT32_SZ];
    int ret = WS_SUCCESS;

    ChachaPolySetNonce(nonce, seq);
    if (wc_Chacha_SetIV(&cipher->cipher.chacha.hdr, nonce, 0) != 0 ||
            wc_Chacha_Process(&cipher->cipher.chacha.hdr, len, in,
                    UINT32_SZ) != 0) {
        ret = WS_CRYPTO_FAILED;
    }
    if (ret == WS_SUCCESS)
        ato32(len, lenOut);
    WS_FORCEZERO(len, sizeof(len));

    return ret;
}
#endif /* WOLFSSH_NO_CHACHA20_POLY1305 */


#ifndef WOLFSSH_NO_AEAD
/* chacha20-poly1305 encrypts auth, the packet length, in place. */
static INLINE int EncryptAead(WOLFSSH* ssh, byte* cipher,
                              const byte* input, word32 sz,
                              byte* authTag, byte* auth,
                              word32 authSz)
{
    int ret = WS_SUCCESS;

    if (ssh == NULL || cipher == NULL || input == NULL || sz == 0 ||
        authTag == NULL || auth == NULL || authSz == 0)
        return WS_BAD_ARGUMENT;

    WLOG(WS_LOG_DEBUG, "EncryptAead %s", IdToName(ssh->encryptId));

    switch (ssh->encryptId) {
#ifndef WOLFSSH_NO_AES_GCM
        case ID_AES128_GCM:
        case ID_AES192_GCM:
        case ID_AES256_GCM:
            ret = wc_AesGcmEncrypt(&ssh->encryptCipher.cipher.aes, cipher,
                    input, sz,
                    ssh->keys.iv, ssh->keys.ivSz,
                    authTag, ssh->macSz, auth, authSz);
            AeadIncrementExpIv(ssh->keys.iv);
            break;
#endif
#ifndef WOLFSSH_NO_CHACHA20_POLY1305
        case ID_CHACHA20_POLY1305:
        case ID_CHACHA20_POLY1305_OPENSSH:
            ret = ChachaPolyEncrypt(&ssh->encryptCipher, ssh->seq, cipher,
                    input, sz, authTag, auth, authSz);
            break;
#endif

        default:
            ret = WS_INVALID_ALGO_ID;
    }

    ssh->txCount += sz;

    return ret;
}


static INLINE int DecryptAead(WOLFSSH* ssh, byte* plain,
                              const byte* input, word32 sz,
                              const byte* authTag, const byte* auth,
                              word32 authSz)
{
    int ret = WS_SUCCESS;

    if (ssh == NULL || plain == NULL || input == NULL || sz == 0 ||
        authTag == NULL || auth == NULL || authSz == 0)
        return WS_BAD_ARGUMENT;

    WLOG(WS_LOG_DEBUG, "DecryptAead %s", IdToName(ssh->peerEncryptId));

    switch (ssh->peerEncryptId) {
#ifndef WOLFSSH_NO_AES_GCM
        case ID_AES128_GCM:
        case ID_AES192_GCM:
        case ID_AES256_GCM:
            ret = wc_AesGcmDecrypt(&ssh->decryptCipher.cipher.aes, plain,
                    input, sz,
                    ssh->peerKeys.iv, ssh->peerKeys.ivSz,
                    authTag, ssh->peerMacSz, auth, authSz);
            AeadIncrementExpIv(ssh->peerKeys.iv);
            break;
#endif
#ifndef WOLFSSH_NO_CHACHA20_POLY1305
        case ID_CHACHA20_POLY1305:
        case ID_CHACHA20_POLY1305_OPENSSH:
            ret = ChachaPolyDecrypt(&ssh->decryptCipher, ssh->peerSeq, plain,
                    input, sz, authTag, auth, authSz);
            break;
#endif

        default:
            ret = WS_INVALID_ALGO_ID;
    }

    ssh->rxCount += sz;

    return ret;
}
#endif /* WOLFSSH_NO_AEAD */


/* Wipes up to sz bytes from the read cursor, where a packet that failed to
 * decrypt or authenticate sits. */
static void WipeInputPacket(WOLFSSH* ssh, word32 sz)
{
    word32 availSz = ssh->inputBuffer.length - ssh->inputBuffer.idx;

    if (sz > availSz)
        sz = availSz;
    WS_FORCEZERO(ssh->inputBuffer.buffer + ssh->inputBuffer.idx, sz);
}


#ifndef WOLFSSH_NO_AES_CBC
/* Reads a rejected packet out to MAX_PACKET_SZ bytes and runs the MAC over
 * the rest before failing. The byte count at failure is fixed, and so is the
 * MAC work for each kind of rejection, whatever the decrypted length. */
static int DiscardPacket(WOLFSSH* ssh)
{
    byte mac[MAX_HMAC_SZ];
    int ret;

    ret = GetInputData(ssh, MAX_PACKET_SZ);
    if (ret < 0) {
        if (ssh->error != WS_WANT_READ)
            WipeInputPacket(ssh, MAX_PACKET_SZ);
        /* A transport failure ends the discard; report the rejection. */
        if (ssh->error == WS_SOCKET_ERROR_E)
            ssh->error = ssh->discardError;
        return ret;
    }

    WMEMSET(mac, 0, sizeof(mac));
    (void)VerifyMac(ssh,
            ssh->inputBuffer.buffer + ssh->inputBuffer.idx + ssh->discardSz,
            MAX_PACKET_SZ - ssh->discardSz, mac);
    /* Wiped only now, and at a fixed size, so the wipe does not time the
     * rejection either. */
    WipeInputPacket(ssh, MAX_PACKET_SZ);

    WLOG(WS_LOG_DEBUG, "Discarded rejected packet");
    ssh->error = ssh->discardError;
    return WS_FATAL_ERROR;
}
#endif /* WOLFSSH_NO_AES_CBC */


/* Fails a packet with error. Under CBC the length check and the MAC are an
 * oracle on the decrypted length (Albrecht, Paterson and Watson, 2009), so
 * the packet is discarded as OpenSSH does. doneSz is how far into the packet
 * the discard's MAC starts: the first block, or the whole packet once its
 * MAC has run. */
static int RejectPacket(WOLFSSH* ssh, word32 doneSz, int error)
{
    /* The input cannot be resynced, so no highwater rekey may start. */
    ssh->highwaterFlag = 1;
    ssh->msgHighwaterFlag = 1;

#ifndef WOLFSSH_NO_AES_CBC
    if (ssh->peerEncryptId == ID_AES128_CBC
            || ssh->peerEncryptId == ID_AES192_CBC
            || ssh->peerEncryptId == ID_AES256_CBC) {
        if (doneSz > (word32)MAX_PACKET_SZ)
            doneSz = (word32)MAX_PACKET_SZ;
        WLOG(WS_LOG_DEBUG, "Discarding rejected packet, error %d", error);
        /* ssh->error carries want-read during the discard. */
        ssh->discardSz = doneSz;
        ssh->discardError = error;
        ssh->processReplyState = PROCESS_DISCARD;
        return DiscardPacket(ssh);
    }
#endif

    WipeInputPacket(ssh, doneSz);
    ssh->error = error;
    return WS_FATAL_ERROR;
}


int DoReceive(WOLFSSH* ssh)
{
    int ret = WS_SUCCESS;
    int verifyResult;
    word32 readSz;
    word32 alignSz;
    byte peerBlockSz = ssh->peerBlockSz;
    byte peerMacSz = ssh->peerMacSz;
    byte aeadMode = ssh->peerAeadMode;
    byte bufferConsumed = 0;
    byte alignBlockSz;

    switch (ssh->processReplyState) {
        case PROCESS_INIT:
            readSz = peerBlockSz;
            WLOG(WS_LOG_DEBUG, "PR1: size = %u", readSz);
            if ((ret = GetInputData(ssh, readSz)) < 0) {
                return ret;
            }
            ssh->processReplyState = PROCESS_PACKET_LENGTH;

            if (!aeadMode) {
                /* Decrypt first block if encrypted */
                ret = Decrypt(ssh,
                        ssh->inputBuffer.buffer + ssh->inputBuffer.idx,
                        ssh->inputBuffer.buffer + ssh->inputBuffer.idx,
                        readSz);
                if (ret != WS_SUCCESS) {
                    WLOG(WS_LOG_DEBUG, "PR: First decrypt fail");
                    WipeInputPacket(ssh, readSz);
                    ssh->error = ret;
                    /* The input cannot be resynced, so no highwater rekey
                     * may start. */
                    ssh->highwaterFlag = 1;
                    ssh->msgHighwaterFlag = 1;
                    return WS_FATAL_ERROR;
                }
            }
            FALL_THROUGH;

        case PROCESS_PACKET_LENGTH:
            if (ssh->inputBuffer.idx + UINT32_SZ > ssh->inputBuffer.bufferSz) {
                ssh->error = WS_OVERFLOW_E;
                return WS_FATAL_ERROR;
            }

            /* Peek at the packet_length field. */
#ifndef WOLFSSH_NO_CHACHA20_POLY1305
            if (ssh->peerEncryptId == ID_CHACHA20_POLY1305
                    || ssh->peerEncryptId == ID_CHACHA20_POLY1305_OPENSSH) {
                ret = ChachaPolyGetLength(&ssh->decryptCipher, ssh->peerSeq,
                        ssh->inputBuffer.buffer + ssh->inputBuffer.idx,
                        &ssh->curSz);
                if (ret != WS_SUCCESS) {
                    WLOG(WS_LOG_DEBUG, "PR: Length decrypt fail");
                    return RejectPacket(ssh, peerBlockSz, ret);
                }
            }
            else
#endif
            {
                ato32(ssh->inputBuffer.buffer + ssh->inputBuffer.idx,
                        &ssh->curSz);
            }
            if (ssh->curSz > MAX_PACKET_SZ - (word32)peerMacSz - UINT32_SZ) {
                WLOG(WS_LOG_DEBUG, "Packet length overflow: size = %u",
                        ssh->curSz);
                return RejectPacket(ssh, peerBlockSz, WS_OVERFLOW_E);
            }

            /* RFC 4253 section 6 aligns packet_length through the padding
             * on the block size, or 8, whichever is larger. Under AES-GCM
             * the length is AAD, so RFC 5647 section 7.2 aligns the body;
             * chacha20-poly1305 does the same. */
            alignBlockSz = peerBlockSz < MIN_BLOCK_SZ ?
                    MIN_BLOCK_SZ : peerBlockSz;
            alignSz = aeadMode ? ssh->curSz : UINT32_SZ + ssh->curSz;
            if (alignSz % alignBlockSz != 0) {
                WLOG(WS_LOG_DEBUG,
                        "Packet not block aligned: aligned size = %u, "
                        "block = %u, aead = %u",
                        alignSz, (word32)alignBlockSz, (word32)aeadMode);
                return RejectPacket(ssh, peerBlockSz, WS_BUFFER_E);
            }
            ssh->processReplyState = PROCESS_PACKET_FINISH;
            FALL_THROUGH;

        case PROCESS_PACKET_FINISH:
            /* readSz is the full packet size */
            readSz = UINT32_SZ + ssh->curSz + peerMacSz;
            WLOG(WS_LOG_DEBUG, "PR2: size = %u", readSz);
            if (readSz > 0) {
                if ((ret = GetInputData(ssh, readSz)) < 0) {
                    return ret;
                }

                if (!aeadMode) {
                    if (ssh->curSz + UINT32_SZ > peerBlockSz) {
                        ret = Decrypt(ssh,
                                ssh->inputBuffer.buffer + ssh->inputBuffer.idx
                                    + peerBlockSz,
                                ssh->inputBuffer.buffer + ssh->inputBuffer.idx
                                    + peerBlockSz,
                                UINT32_SZ + ssh->curSz - peerBlockSz);
                    }
                    else {
                        /* Entire packet fit in one block, don't need
                         * to decrypt any more data this packet. */
                    }

                    /* Verify the buffer is big enough for the data and mac.
                     * Even if the decrypt step fails, verify the MAC anyway.
                     * This keeps consistent timing. */
                    verifyResult = VerifyMac(ssh,
                            ssh->inputBuffer.buffer + ssh->inputBuffer.idx,
                            UINT32_SZ + ssh->curSz,
                            ssh->inputBuffer.buffer + ssh->inputBuffer.idx
                                + UINT32_SZ + ssh->curSz);
                    if (ret != WS_SUCCESS) {
                        WLOG(WS_LOG_DEBUG, "PR: Decrypt fail");
                        WipeInputPacket(ssh, UINT32_SZ + ssh->curSz);
                        ssh->error = ret;
                        ssh->highwaterFlag = 1;
                        ssh->msgHighwaterFlag = 1;
                        return WS_FATAL_ERROR;
                    }
                    if (verifyResult != WS_SUCCESS) {
                        WLOG(WS_LOG_DEBUG, "PR: VerifyMac fail");
                        return RejectPacket(ssh, readSz, verifyResult);
                    }
                }
                else {
#ifndef WOLFSSH_NO_AEAD
                    ret = DecryptAead(ssh,
                            ssh->inputBuffer.buffer + ssh->inputBuffer.idx
                                + UINT32_SZ,
                            ssh->inputBuffer.buffer + ssh->inputBuffer.idx
                                + UINT32_SZ,
                            ssh->curSz,
                            ssh->inputBuffer.buffer + ssh->inputBuffer.idx
                                + UINT32_SZ + ssh->curSz,
                            ssh->inputBuffer.buffer + ssh->inputBuffer.idx,
                            UINT32_SZ);

                    if (ret != WS_SUCCESS) {
                        WLOG(WS_LOG_DEBUG, "PR: DecryptAead fail");
                        WipeInputPacket(ssh, UINT32_SZ + ssh->curSz);
                        ssh->error = ret;
                        ssh->highwaterFlag = 1;
                        ssh->msgHighwaterFlag = 1;
                        return WS_FATAL_ERROR;
                    }
                    /* chacha20-poly1305 left the length encrypted. */
                    c32toa(ssh->curSz,
                            ssh->inputBuffer.buffer + ssh->inputBuffer.idx);
#endif
                }
            }
            ssh->processReplyState = PROCESS_PACKET;
            FALL_THROUGH;

        case PROCESS_PACKET:
            ret = DoPacket(ssh, &bufferConsumed);
            ssh->error = ret;
            if (ret < 0 && !(ret == WS_CHAN_RXD || ret == WS_EXTDATA ||
                    ret == WS_CHANNEL_CLOSED || ret == WS_WANT_WRITE ||
                    ret == WS_REKEYING || ret == WS_WANT_READ ||
                    ret == WS_EOF)) {
                ret = WS_FATAL_ERROR;
            }
            /* Refused before dispatch, so the packet stays unconsumed. Only
             * a pending auth comes back for it. */
            if (!bufferConsumed && ret == WS_FATAL_ERROR
                    && ssh->error != WS_AUTH_PENDING) {
                WipeInputPacket(ssh, UINT32_SZ + ssh->curSz + peerMacSz);
            }
            break;

#ifndef WOLFSSH_NO_AES_CBC
        case PROCESS_DISCARD:
            return DiscardPacket(ssh);
#endif

        default:
            WLOG(WS_LOG_DEBUG, "Bad process input state, program error");
            ssh->error = WS_INPUT_CASE_E;
            return WS_FATAL_ERROR;
    }

    if (bufferConsumed) {
        WLOG(WS_LOG_DEBUG, "PR3: peerMacSz = %u", peerMacSz);
        ssh->inputBuffer.idx += peerMacSz;

        WLOG(WS_LOG_DEBUG, "PR4: Shrinking input buffer");
        /* Keep bytes past this packet; DoProtoId() can leave some. */
        ShrinkBuffer(&ssh->inputBuffer,
                ssh->inputBuffer.idx >= ssh->inputBuffer.length);
        ssh->processReplyState = PROCESS_INIT;
    }

    WLOG(WS_LOG_DEBUG, "PR5: txCount = %u, rxCount = %u",
         ssh->txCount, ssh->rxCount);

    return ret;
}


int DoProtoId(WOLFSSH* ssh)
{
    int ret;
    word32 idSz;
    byte* eol;
    byte  eolSz;
    int   allowBanner;

    /*
     * RFC 4253 Section 4.2: The server MAY send other lines of data before
     * the version string. The client MUST send the version string first
     * with no preceding data. So pre-version banner lines are accepted
     * only when this endpoint is the client reading the server's
     * identification. A wolfSSH server reading a client's identification
     * rejects any non-"SSH-" line. The 255-byte per-line cap is enforced
     * by GetInputLine, which also returns WS_SOCKET_ERROR_E if the peer
     * stops sending before a complete line arrives. The number of banner
     * lines is also bounded by WOLFSSH_MAX_BANNER_LINES so a peer cannot
     * stall the connection by dribbling well-formed banner lines forever
     * even when the embedder has not configured a connect timeout.
     */
    allowBanner = (ssh->ctx->side == WOLFSSH_ENDPOINT_CLIENT);

    do {
        ret = GetInputLine(ssh, &eol);
        if (ret < 0) {
            WLOG(WS_LOG_DEBUG, "get input line failed");
            return ret;
        }

        if (ssh->inputBuffer.length >= 4
            && WSTRNCMP((char*)ssh->inputBuffer.buffer, "SSH-", 4) == 0)
            break;

        if (!allowBanner) {
            WLOG(WS_LOG_DEBUG, "non-SSH line from peer");
            return WS_VERSION_E;
        }
        if (++ssh->handshake->bannerLines > WOLFSSH_MAX_BANNER_LINES) {
            WLOG(WS_LOG_DEBUG, "too many banner lines");
            return WS_VERSION_E;
        }

        /* Banner line: log without the terminator and advance past it.
         * The next GetInputLine compacts so the next line starts at
         * buffer[0]. Logged at debug level since the bytes are
         * peer-controlled and may contain control characters. */
        WLOG(WS_LOG_DEBUG, "peer banner: %.*s",
             (int)(eol - ssh->inputBuffer.buffer),
             ssh->inputBuffer.buffer);
        ssh->inputBuffer.idx +=
            (word32)(eol - ssh->inputBuffer.buffer)
            + ((*eol == '\r') ? 2 : 1);
    } while (1);

    /* eol points at the start of the version line's terminator: '\r' for
     * CRLF or '\n' for LF only. */
    eolSz = (*eol == '\r') ? 2 : 1;

    if (ssh->inputBuffer.length >= SSH_PROTO_SZ
        && WSTRNCMP((char*)ssh->inputBuffer.buffer,
                    sshProtoIdPrefix, SSH_PROTO_SZ) == 0) {

        if (ssh->ctx->side == WOLFSSH_ENDPOINT_SERVER)
            ssh->clientState = CLIENT_VERSION_DONE;
        else
            ssh->serverState = SERVER_VERSION_DONE;
    }
    else {
        WLOG(WS_LOG_DEBUG, "SSH version mismatch");
        return WS_VERSION_E;
    }
    if (WSTRNCMP((char*)ssh->inputBuffer.buffer,
                 OpenSSH, sizeof(OpenSSH)-1) == 0) {
        ssh->clientOpenSSH = 1;
    }

    *eol = 0;

    idSz = (word32)WSTRLEN((char*)ssh->inputBuffer.buffer);

    /* Store the proto ID for later use. It is used in keying and rekeying. */
    ssh->peerProtoId = (byte*)WMALLOC(idSz + LENGTH_SZ,
                                         ssh->ctx->heap, DYNTYPE_STRING);
    if (ssh->peerProtoId == NULL)
        ret = WS_MEMORY_E;
    else {
        c32toa(idSz, ssh->peerProtoId);
        WMEMCPY(ssh->peerProtoId + LENGTH_SZ, ssh->inputBuffer.buffer, idSz);
        ssh->peerProtoIdSz = idSz + LENGTH_SZ;
    }

    ssh->inputBuffer.idx += idSz + eolSz;

    ShrinkBuffer(&ssh->inputBuffer, 0);

    return ret;
}


/* Validates a locally configured proto ID string */
int ValidateProtoId(const char* protoIdStr, word32 len)
{
    word32 i;

    /* The length check must stay first: every check below indexes into
     * protoIdStr or subtracts from the unsigned len. The minimum is the
     * "SSH-2.0-" prefix plus one body byte plus CRLF. */
    if (protoIdStr == NULL ||
            len < SSH_PROTO_MIN ||
            len > WOLFSSH_PROTOID_LIMIT) {
        WLOG(WS_LOG_ERROR, "Proto Id was invalid: it must be between %d and "
                "%d bytes, counting the prefix and the terminator",
                SSH_PROTO_MIN, WOLFSSH_PROTOID_LIMIT);
        return WS_BAD_ARGUMENT;
    }

    if (WSTRNCMP(protoIdStr, sshProtoIdPrefix, SSH_PROTO_SZ) != 0) {
        WLOG(WS_LOG_ERROR, "Proto Id was invalid: it must start with "
                "\"SSH-2.0-\"");
        return WS_BAD_ARGUMENT;
    }

    /* RFC 4253 section 4.2 splits the line as "SSH-2.0-" softwareversion
     * [SP comments] CRLF. A leading space would make softwareversion
     * empty, so reject it. */
    if (protoIdStr[SSH_PROTO_SZ] == ' ') {
        WLOG(WS_LOG_ERROR, "Proto Id was invalid: the body must start with a "
                "non-space character");
        return WS_BAD_ARGUMENT;
    }

    if (protoIdStr[len - 1] != '\n' || protoIdStr[len - 2] != '\r') {
        WLOG(WS_LOG_ERROR, "Proto Id was invalid: it must end in \\r\\n");
        return WS_BAD_ARGUMENT;
    }

    for (i = 0; i < len - SSH_PROTO_EOL_SZ; i++) {
        byte c = (byte)protoIdStr[i];
        /* spaces are intetionally allowed */
        if (c < 0x20 || c > 0x7e) {
            WLOG(WS_LOG_ERROR, "Proto Id was invalid: byte %u is "
                    "not printable US-ASCII", i);
            return WS_BAD_ARGUMENT;
        }
    }

    /* softwareversion runs to the first space and must not contain a '-'
     * (RFC 4253 section 4.2); the comments may. */
    for (i = SSH_PROTO_SZ;
            i < len - SSH_PROTO_EOL_SZ && protoIdStr[i] != ' '; i++) {
        if (protoIdStr[i] == '-') {
            WLOG(WS_LOG_ERROR, "Proto Id was invalid: softwareversion "
                    "must not contain '-'");
            return WS_BAD_ARGUMENT;
        }
    }

    return WS_SUCCESS;
}


int SendProtoId(WOLFSSH* ssh)
{
    int ret = WS_SUCCESS;
    word32 sshProtoIdStrSz;

    if (ssh == NULL)
        ret = WS_BAD_ARGUMENT;

    if (ret == WS_SUCCESS) {
        WLOG(WS_LOG_DEBUG, "%s", ssh->ctx->sshProtoIdStr);
        sshProtoIdStrSz = ssh->ctx->sshProtoIdStrSz;
        ret = GrowBuffer(&ssh->outputBuffer, sshProtoIdStrSz);
    }

    if (ret == WS_SUCCESS) {
        WMEMCPY(ssh->outputBuffer.buffer + ssh->outputBuffer.length,
                ssh->ctx->sshProtoIdStr, sshProtoIdStrSz);
        ssh->outputBuffer.length += sshProtoIdStrSz;
        ret = wolfSSH_SendPacket(ssh);
    }

    return ret;
}


/* payloadSz is an estimate. It should be a worst case. The actual value
 * will be nailed down when the packet is bundled to be sent. */
static int PreparePacket(WOLFSSH* ssh, word32 payloadSz)
{
    int ret = WS_SUCCESS;

    if (ssh == NULL)
        ret = WS_BAD_ARGUMENT;

    if (ret == WS_SUCCESS) {
        if (ssh->outputBuffer.length < ssh->outputBuffer.idx)
            ret = WS_OVERFLOW_E;
    }

    if (ret == WS_SUCCESS) {
        word32 packetSz, outputSz;
        byte paddingSz;

        paddingSz = ssh->blockSz * 2;
        packetSz = PAD_LENGTH_SZ + payloadSz + paddingSz;
        outputSz = LENGTH_SZ + packetSz + ssh->macSz;

        ret = GrowBuffer(&ssh->outputBuffer, outputSz);
    }

    if (ret == WS_SUCCESS) {
        ssh->packetStartIdx = ssh->outputBuffer.length;
        ssh->outputBuffer.length += LENGTH_SZ + PAD_LENGTH_SZ;
    }

    return ret;
}

/* What RFC 4253 section 7.1 bars us from sending while keying. */
static int IsHeldWhileKeying(byte msg)
{
    return msg == MSGID_SERVICE_REQUEST || msg == MSGID_SERVICE_ACCEPT ||
            msg > MSGIDLIMIT_TRANS_MAX;
}


/* A keyingHold entry: the payload's size and its pad bucket, then the
 * payload. */
#define KEYING_HOLD_HDR_SZ (LENGTH_SZ + UINT32_SZ)

/* Move the framed payload to keyingHold with the pad bucket it was framed
 * for. Overflow ends the session. */
static int HoldPacket(WOLFSSH* ssh, word32 padBucket)
{
    WOLFSSH_BUFFER* hold = &ssh->keyingHold;
    word32 payloadIdx = ssh->packetStartIdx + LENGTH_SZ + PAD_LENGTH_SZ;
    word32 payloadSz = ssh->outputBuffer.length - payloadIdx;
    word32 needSz = 0;
    int overflow = 0;
    int ret = WS_SUCCESS;

    if (hold->length > DEFAULT_KEYING_HOLD_SZ ||
            payloadSz > DEFAULT_KEYING_HOLD_SZ - hold->length ||
            KEYING_HOLD_HDR_SZ >
                DEFAULT_KEYING_HOLD_SZ - hold->length - payloadSz) {
        WLOG(WS_LOG_ERROR, "Too much output held back during the rekey");
        overflow = 1;
        ret = WS_BUFFER_E;
    }
    else {
        needSz = KEYING_HOLD_HDR_SZ + payloadSz;
    }

    /* Double, up to the cap. GrowBuffer() copies even when it has room. */
    if (ret == WS_SUCCESS && hold->bufferSz - hold->length < needSz) {
        word32 growSz = needSz;

        if (growSz < hold->length)
            growSz = hold->length;
        if (growSz > DEFAULT_KEYING_HOLD_SZ - hold->length)
            growSz = DEFAULT_KEYING_HOLD_SZ - hold->length;
        ret = GrowBuffer(hold, growSz);
    }

    if (ret == WS_SUCCESS) {
        c32toa(payloadSz, hold->buffer + hold->length);
        hold->length += LENGTH_SZ;
        c32toa(padBucket, hold->buffer + hold->length);
        hold->length += UINT32_SZ;
        WMEMCPY(hold->buffer + hold->length,
                ssh->outputBuffer.buffer + payloadIdx, payloadSz);
        hold->length += payloadSz;
        WLOG(WS_LOG_DEBUG, "Holding message ID %u until our NEWKEYS",
                ssh->outputBuffer.buffer[payloadIdx]);
    }

    WS_FORCEZERO(ssh->outputBuffer.buffer + ssh->packetStartIdx,
            ssh->outputBuffer.length - ssh->packetStartIdx);
    ssh->outputBuffer.length = ssh->packetStartIdx;

    /* DISCONNECT is not held. The send can overwrite the error. */
    if (overflow && !ssh->disconnected) {
        (void)SendDisconnect(ssh, WOLFSSH_DISCONNECT_PROTOCOL_ERROR);
        ssh->error = WS_BUFFER_E;
    }

    return ret;
}


/* Packets carrying a userauth secret pad up to a multiple of this, so their
 * length hides the secret's length. OpenSSH uses 64. */
#ifndef WOLFSSH_USERAUTH_PAD_BUCKET
    #define WOLFSSH_USERAUTH_PAD_BUCKET 64
#endif

/* Pad, MAC and encrypt the packet that starts at packetStartIdx. padBucket:
 * 0 for minimum padding, else pad the packet up to a multiple of it.
 * PreparePacket() must have reserved padBucket extra bytes. */
static int FramePacket(WOLFSSH* ssh, word32 padBucket)
{
    byte* output = NULL;
    word32 idx = 0;
    byte paddingSz = 0;
    int ret = WS_SUCCESS;

    if (ssh == NULL)
        ret = WS_BAD_ARGUMENT;

    if (ret == WS_SUCCESS) {
        word32 payloadSz, packetSz;

        output = ssh->outputBuffer.buffer;
        idx = ssh->outputBuffer.length;

        /* Calculate the actual payload size based on the data
         * written into the buffer. packetStartIdx is before the
         * LENGTH and PAD_LENGTH, subtract those out, as well. */
        payloadSz = idx - ssh->packetStartIdx - LENGTH_SZ - PAD_LENGTH_SZ;

        /* Minimum value for paddingSz is 4. */
        paddingSz = ssh->blockSz -
                    ((ssh->aeadMode ? 0 : LENGTH_SZ) +
                     PAD_LENGTH_SZ + payloadSz) % ssh->blockSz;
        if (paddingSz < MIN_PAD_LENGTH)
            paddingSz += ssh->blockSz;

        if (padBucket > 0) {
            word32 alignSz, extraSz;

            /* Whole blocks, so the extra keeps the block alignment. */
            padBucket = ((padBucket + ssh->blockSz - 1) / ssh->blockSz)
                    * ssh->blockSz;
            alignSz = (ssh->aeadMode ? 0 : LENGTH_SZ) + PAD_LENGTH_SZ
                    + payloadSz + paddingSz;
            extraSz = (padBucket - (alignSz % padBucket)) % padBucket;
            if (paddingSz + extraSz <= 0xFF)
                paddingSz += (byte)extraSz;
        }

        packetSz = PAD_LENGTH_SZ + payloadSz + paddingSz;

        /* fill in the packetSz, paddingSz */
        c32toa(packetSz, output + ssh->packetStartIdx);
        output[ssh->packetStartIdx + LENGTH_SZ] = paddingSz;

        /* Add the padding */
        WLOG(WS_LOG_DEBUG, "BP: paddingSz = %u", paddingSz);
        if (idx + paddingSz > ssh->outputBuffer.bufferSz) {
            ret = WS_BUFFER_E;
            WLOG(WS_LOG_DEBUG, "BP: paddingSz was too large");
        }
        else if (ssh->encryptId == ID_NONE) {
            WMEMSET(output + idx, 0, paddingSz);
        }
        else if (wc_RNG_GenerateBlock(ssh->rng, output + idx, paddingSz) < 0) {
            ret = WS_CRYPTO_FAILED;
            WLOG(WS_LOG_DEBUG, "BP: failed to add padding");
        }
    }

    if (ret == WS_SUCCESS) {
        if (!ssh->aeadMode) {
            byte macSz = MacSzForId(ssh->macId);

            idx += paddingSz;

            if (idx + macSz > ssh->outputBuffer.bufferSz) {
                ret = WS_BUFFER_E;
            }
            else {
                WMEMSET(output + idx, 0, macSz);
                ret = CreateMac(ssh, ssh->outputBuffer.buffer +
                        ssh->packetStartIdx, ssh->outputBuffer.length -
                        ssh->packetStartIdx + paddingSz, output + idx);
            }

            if (ret == WS_SUCCESS) {
                idx += ssh->macSz;
                ret = Encrypt(ssh,
                              ssh->outputBuffer.buffer + ssh->packetStartIdx,
                              ssh->outputBuffer.buffer + ssh->packetStartIdx,
                              ssh->outputBuffer.length -
                                  ssh->packetStartIdx + paddingSz);
            }
            else {
                WLOG(WS_LOG_DEBUG, "BP: failed to generate mac");
            }
        }
        else {
#ifndef WOLFSSH_NO_AEAD
            idx += paddingSz;
            if (idx + ssh->macSz > ssh->outputBuffer.bufferSz)
                ret = WS_BUFFER_E;
            else
                ret = EncryptAead(ssh,
                        output + ssh->packetStartIdx + LENGTH_SZ,
                        output + ssh->packetStartIdx + LENGTH_SZ,
                        ssh->outputBuffer.length - ssh->packetStartIdx
                            + paddingSz - LENGTH_SZ,
                        output + idx,
                        output + ssh->packetStartIdx,
                        LENGTH_SZ);
            idx += ssh->macSz;
#else
            ret = WS_INVALID_ALGO_ID;
#endif
        }
    }

    if (ret == WS_SUCCESS) {
        ssh->seq++;
        ssh->txMsgCount++;
        ssh->outputBuffer.length = idx;
    }
    else {
        WLOG(WS_LOG_DEBUG, "BP: failed to encrypt buffer");
        if (ssh != NULL) {
            /* Drop the aborted packet, wiping it: its payload is still
             * plaintext, or only partly encrypted. */
            WS_FORCEZERO(ssh->outputBuffer.buffer + ssh->packetStartIdx,
                    ssh->outputBuffer.bufferSz - ssh->packetStartIdx);
            ssh->outputBuffer.length = ssh->packetStartIdx;
        }
    }

    return ret;
}

/* As FramePacket(), but while this side is keying, a packet that must wait
 * for the new keys goes to keyingHold instead. A held packet counts as
 * bundled. */
static int BundlePacketPad(WOLFSSH* ssh, word32 padBucket)
{
    if (ssh != NULL && (ssh->isKeying & WOLFSSH_SELF_IS_KEYING) &&
            ssh->outputBuffer.length >
                ssh->packetStartIdx + LENGTH_SZ + PAD_LENGTH_SZ &&
            IsHeldWhileKeying(ssh->outputBuffer.buffer[ssh->packetStartIdx +
                LENGTH_SZ + PAD_LENGTH_SZ])) {
        return HoldPacket(ssh, padBucket);
    }

    return FramePacket(ssh, padBucket);
}

static int BundlePacket(WOLFSSH* ssh)
{
    return BundlePacketPad(ssh, 0);
}


/* Frame the held payloads in order, each padded as when it was held. Call
 * with the self keying flag clear. */
static int ReleaseHeldPackets(WOLFSSH* ssh)
{
    WOLFSSH_BUFFER* hold = &ssh->keyingHold;
    word32 idx = 0;
    word32 reserveSz = 0;
    int ret = WS_SUCCESS;

    /* PreparePacket() grows to the exact size, so reserve for the batch
     * once rather than copying the queue for every packet. */
    while (hold->length - idx >= KEYING_HOLD_HDR_SZ) {
        word32 payloadSz, padBucket;

        ato32(hold->buffer + idx, &payloadSz);
        ato32(hold->buffer + idx + LENGTH_SZ, &padBucket);
        idx += KEYING_HOLD_HDR_SZ;
        if (payloadSz > hold->length - idx)
            break;
        reserveSz += LENGTH_SZ + PAD_LENGTH_SZ + payloadSz + padBucket +
                (byte)(ssh->blockSz * 2) + ssh->macSz;
        idx += payloadSz;
    }
    ret = GrowBuffer(&ssh->outputBuffer, reserveSz);
    idx = 0;

    while (ret == WS_SUCCESS && hold->length - idx >= KEYING_HOLD_HDR_SZ) {
        word32 payloadSz, padBucket;

        ato32(hold->buffer + idx, &payloadSz);
        ato32(hold->buffer + idx + LENGTH_SZ, &padBucket);
        idx += KEYING_HOLD_HDR_SZ;
        if (payloadSz > hold->length - idx) {
            ret = WS_BUFFER_E;
            break;
        }

        ret = PreparePacket(ssh, payloadSz + padBucket);
        if (ret == WS_SUCCESS) {
            WMEMCPY(ssh->outputBuffer.buffer + ssh->outputBuffer.length,
                    hold->buffer + idx, payloadSz);
            ssh->outputBuffer.length += payloadSz;
            ret = BundlePacketPad(ssh, padBucket);
        }
        idx += payloadSz;
    }

    /* A failure drops the rest and, as an overflow does, ends the session.
     * Packets already framed go out ahead of the DISCONNECT. */
    ShrinkBuffer(hold, 1);
    if (ret != WS_SUCCESS) {
        WLOG(WS_LOG_ERROR, "Failed to release output held during the rekey");
        if (!ssh->disconnected)
            (void)SendDisconnect(ssh, WOLFSSH_DISCONNECT_PROTOCOL_ERROR);
        ssh->error = ret;
    }

    return ret;
}


static void PurgePacket(WOLFSSH* ssh)
{
    if (ssh != NULL) {
        ssh->packetStartIdx = 0;
        ssh->outputBuffer.idx = 0;
        ShrinkBuffer(&ssh->outputBuffer, 1);
    }
}


static INLINE void CopyNameList(byte* buf, word32* idx,
                                                const char* src, word32 srcSz)
{
    word32 begin = *idx;

    c32toa(srcSz, buf + begin);
    begin += LENGTH_SZ;
    WMEMCPY(buf + begin, src, srcSz);
    begin += srcSz;

    *idx = begin;
}


static INLINE void CopyNameListPlus(byte* buf, word32* idx,
        const char* src, word32 srcSz, const char* plus, word32 plusSz)
{
    word32 begin = *idx;

    c32toa(srcSz + plusSz, buf + begin);
    begin += LENGTH_SZ;
    WMEMCPY(buf + begin, src, srcSz);
    begin += srcSz;
    if (plusSz) {
        WMEMCPY(buf + begin, plus, plusSz);
    }
    begin += plusSz;

    *idx = begin;
}


/*
 * Iterates over a list of ID values and builds a string of names.
 *
 * @param buf       buffer to write names
 * @param bufSz     size of buffer to write names
 * @param src       source ID list
 * @param srcSz     size of the source ID list
 * @return          string length of buf after writing or WS_BUFFER_E
 */
static int BuildNameList(char* buf, word32 bufSz,
        const byte* src, word32 srcSz)
{
    const char* name;
    int nameSz, idx;

    WLOG(WS_LOG_DEBUG, "Entering BuildNameList()");

    idx = 0;

    if (srcSz == 0) {
        /* Terminate: callers measure buf with WSTRLEN. */
        if (buf != NULL && bufSz > 0) {
            buf[0] = '\0';
        }
        return 0;
    }

    do {
        name = IdToName(*src);
        nameSz = (int)WSTRLEN(name);

        if (buf != NULL) {
            WLOG(WS_LOG_DEBUG, "\tAdding name : %s", name);
            if (nameSz + 1 + idx > (int)bufSz) {
                idx = WS_BUFFER_E;
                break;
            }

            WMEMCPY(buf + idx, name, nameSz);
            idx += nameSz;

            src++;
            srcSz--;
            buf[idx++] = (srcSz > 0) ? ',' : '\0';
        }
        else {
            src++;
            srcSz--;
            idx += nameSz + 1;
        }
    } while (srcSz > 0);

    return idx - 1;
}


int SendKexInit(WOLFSSH* ssh)
{
    byte* output = NULL;
    byte* payload = NULL;
    char* keyAlgoNames = NULL;
    const char* kexAlgoNamesPlus = NULL;
    word32 idx = 0, payloadSz = 0,
            kexAlgoNamesSz = 0, kexAlgoNamesPlusSz = 0,
            keyAlgoNamesSz = 0, encAlgoNamesSz = 0,
            macAlgoNamesSz = 0, noneNamesSz = 0;

    int ret = WS_SUCCESS;
    int delivered = 0;

    WLOG(WS_LOG_DEBUG, "Entering SendKexInit()");

    if (ssh == NULL)
        ret = WS_BAD_ARGUMENT;

    /* RFC 4253 7.1: one KEXINIT per key exchange. Already sent one, so
     * there is nothing to do; replacing the stored copy would corrupt the
     * exchange hash. Not an error: a highwater callback's return reaches
     * the caller's unrelated send. */
    if (ret == WS_SUCCESS && (ssh->isKeying & WOLFSSH_SELF_IS_KEYING)) {
        WLOG(WS_LOG_DEBUG, "KEXINIT already sent, skipping");
        WLOG(WS_LOG_DEBUG, "Leaving SendKexInit(), ret = %d", ret);
        return ret;
    }

    if (ret == WS_SUCCESS && ssh->ctx->side == WOLFSSH_ENDPOINT_SERVER &&
            ssh->ctx->privateKeyCount == 0) {
        WLOG(WS_LOG_DEBUG, "Server needs at least one private key");
        ret = WS_BAD_ARGUMENT;
    }

    /* Loaded slots can all lack a signing source (RefreshPublicKeyAlgo
     * skips them); fail here rather than send an empty, RFC 4253
     * violating, server-host-key-algorithms list. Only applies when the
     * advertised list is derived from ctx->publicKeyAlgo: an application
     * that set its own algoListKey supplies the list directly and never
     * reads these slots. */
    if (ret == WS_SUCCESS && ssh->ctx->side == WOLFSSH_ENDPOINT_SERVER &&
            ssh->algoListKey == NULL && ssh->ctx->publicKeyAlgoCount == 0) {
        WLOG(WS_LOG_ERROR, "No usable host key: every loaded slot lacks a "
             "certificate or signing source");
        ret = WS_BAD_ARGUMENT;
    }

    if (ret == WS_SUCCESS) {
        if (ssh->handshake == NULL) {
            ssh->handshake = HandshakeInfoNew(ssh->ctx->heap);
            if (ssh->handshake == NULL) {
                WLOG(WS_LOG_DEBUG, "Couldn't allocate handshake info");
                ret = WS_MEMORY_E;
            }
        }
    }

    if (ret == WS_SUCCESS) {
        if (!ssh->algoListKey && ssh->ctx->side == WOLFSSH_ENDPOINT_SERVER) {
            keyAlgoNamesSz = BuildNameList(NULL, 0,
                    ssh->ctx->publicKeyAlgo,
                    ssh->ctx->publicKeyAlgoCount)
                + 1;
            keyAlgoNames = (char*)WMALLOC(keyAlgoNamesSz,
                    ssh->ctx->heap, DYNTYPE_STRING);
            if (keyAlgoNames) {
                ret = BuildNameList(keyAlgoNames, keyAlgoNamesSz,
                    ssh->ctx->publicKeyAlgo,
                    ssh->ctx->publicKeyAlgoCount);
                if (ret > 0) {
                    keyAlgoNamesSz = (word32)ret;
                    ret = WS_SUCCESS;
                }
            }
            else {
                ret = WS_MEMORY_E;
            }
        }
    }

    if (ret == WS_SUCCESS) {
        /* Strict KEX markers go only in the initial KEXINIT (empty
         * session id). sendStrictKex is fixed at SshInit(), so DoKexInit()
         * enforces what was sent here. The -v00@openssh.com marker goes
         * last: Paramiko knows only that name and uses the last one. */
        int includeStrictKex =
                (ssh->sessionIdSz == 0) && ssh->sendStrictKex;

        if (ssh->ctx->side == WOLFSSH_ENDPOINT_CLIENT) {
            if (includeStrictKex) {
                kexAlgoNamesPlus =
                    ",ext-info-c"
                    ",kex-strict-c"
                    ",kex-strict-c-v00@openssh.com";
            }
            else {
                kexAlgoNamesPlus = ",ext-info-c";
            }
            kexAlgoNamesPlusSz = (word32)WSTRLEN(kexAlgoNamesPlus);
        }
        else {
            if (includeStrictKex) {
                kexAlgoNamesPlus =
                    ",ext-info-s"
                    ",kex-strict-s"
                    ",kex-strict-s-v00@openssh.com";
            }
            else {
                kexAlgoNamesPlus = ",ext-info-s";
            }
            kexAlgoNamesPlusSz = (word32)WSTRLEN(kexAlgoNamesPlus);
        }

        kexAlgoNamesSz = AlgoListSz(ssh->algoListKex);
        encAlgoNamesSz = AlgoListSz(ssh->algoListCipher);
        if (!keyAlgoNames) {
            keyAlgoNamesSz = AlgoListSz(ssh->algoListKey);
        }
        else {
            keyAlgoNamesSz = AlgoListSz(keyAlgoNames);
        }
        macAlgoNamesSz = AlgoListSz(ssh->algoListMac);
        noneNamesSz = AlgoListSz(cannedNoneNames);
        payloadSz = MSG_ID_SZ + COOKIE_SZ + (LENGTH_SZ * 11) + BOOLEAN_SZ +
            + kexAlgoNamesSz + kexAlgoNamesPlusSz + keyAlgoNamesSz
            + (encAlgoNamesSz * 2) + (macAlgoNamesSz * 2) + (noneNamesSz * 2);
        ret = PreparePacket(ssh, payloadSz);
    }

    if (ret == WS_SUCCESS) {
        output = ssh->outputBuffer.buffer;
        idx = ssh->outputBuffer.length;
        payload = output + idx;

        output[idx++] = MSGID_KEXINIT;

        ret = wc_RNG_GenerateBlock(ssh->rng, output + idx, COOKIE_SZ);
    }

    if (ret == WS_SUCCESS) {
        byte* buf;
        word32 bufSz = payloadSz + LENGTH_SZ;

        idx += COOKIE_SZ;

        CopyNameListPlus(output, &idx,
                ssh->algoListKex, kexAlgoNamesSz,
                kexAlgoNamesPlus, kexAlgoNamesPlusSz);
        if (!keyAlgoNames) {
            CopyNameList(output, &idx, ssh->algoListKey, keyAlgoNamesSz);
        }
        else {
            CopyNameList(output, &idx, keyAlgoNames, keyAlgoNamesSz);
        }
        CopyNameList(output, &idx, ssh->algoListCipher, encAlgoNamesSz);
        CopyNameList(output, &idx, ssh->algoListCipher, encAlgoNamesSz);
        CopyNameList(output, &idx, ssh->algoListMac, macAlgoNamesSz);
        CopyNameList(output, &idx, ssh->algoListMac, macAlgoNamesSz);
        CopyNameList(output, &idx, cannedNoneNames, noneNamesSz);
        CopyNameList(output, &idx, cannedNoneNames, noneNamesSz);
        c32toa(0, output + idx); /* Languages - Client To Server (0) */
        idx += LENGTH_SZ;
        c32toa(0, output + idx); /* Languages - Server To Client (0) */
        idx += LENGTH_SZ;
        output[idx++] = 0;       /* First KEX packet follows (false) */
        c32toa(0, output + idx); /* Reserved (0) */
        idx += LENGTH_SZ;

        if (ssh->handshake->kexInit != NULL) {
            WFREE(ssh->handshake->kexInit, ssh->ctx->heap, DYNTYPE_STRING);
            ssh->handshake->kexInit = NULL;
            ssh->handshake->kexInitSz = 0;
        }

        buf = (byte*)WMALLOC(bufSz, ssh->ctx->heap, DYNTYPE_STRING);
        if (buf == NULL) {
            WLOG(WS_LOG_DEBUG, "Cannot allocate storage for KEX Init msg");
            ret = WS_MEMORY_E;
        }
        else {
            c32toa(payloadSz, buf);
            WMEMCPY(buf + LENGTH_SZ, payload, payloadSz);
            ssh->handshake->kexInit = buf;
            ssh->handshake->kexInitSz = bufSz;
        }
    }

    if (keyAlgoNames) {
        WFREE(keyAlgoNames, ssh->ctx->heap, DYNTYPE_STRING);
    }

    if (ret == WS_SUCCESS) {
        /* increase amount to be sent only if BundlePacket will be called */
        ssh->outputBuffer.length = idx;
        ret = BundlePacket(ssh);
    }

    if (ret == WS_SUCCESS) {
        word32 flushes = ssh->txFlushCount;

        ret = SendPacketFlush(ssh);
        delivered = SendPacketDelivered(ssh, flushes, ret);
    }

    if (delivered) {
        /* Set self is keying flag once the KEX init is sent or queued, before
         * HighwaterCheck() can run a callback that reads it. */
        ssh->isKeying |= WOLFSSH_SELF_IS_KEYING;
        /* This exchange answers any request not yet started, such as when
         * the peer's KEXINIT came first. */
        ssh->rekeyTrigger = 0;
    }
    else {
        PurgePacket(ssh);
    }

    if (ret == WS_SUCCESS)
        ret = HighwaterCheck(ssh, WOLFSSH_HWSIDE_TRANSMIT);

    WLOG(WS_LOG_DEBUG, "Leaving SendKexInit(), ret = %d", ret);
    return ret;
}


/* Sends the KEXINIT that wolfSSH_TriggerKeyExchange() asked for. Call it only
 * from the top of a public call, never under wolfSSH_SendPacket(): that is
 * what keeps a highwater callback that asks for a rekey from reentering the
 * send path. A failure records its code in ssh->error, as a send does.
 * Returns WS_SUCCESS when there is nothing to start. */
int SendTriggeredKexInit(WOLFSSH* ssh)
{
    int ret = WS_SUCCESS;

    /* wolfSSH_shutdown() decides at its end what happens to a request made
     * while it tears a channel down. */
    if (ssh == NULL || !ssh->rekeyTrigger || ssh->rekeyHold)
        return WS_SUCCESS;

    ssh->rekeyTrigger = 0;

    /* A key exchange already running rekeys anyway, such as one the peer
     * started after the request. A dead session cannot rekey. */
    if (ssh->isKeying != 0 || ssh->disconnected)
        return WS_SUCCESS;

    WLOG(WS_LOG_DEBUG, "Starting the requested key exchange");
    ret = SendKexInit(ssh);
    if (ret != WS_SUCCESS)
        ssh->error = ret;

    return ret;
}


struct wolfSSH_sigKeyBlockFull {
        byte pubKeyId; /* handshake->pubKeyId */
        byte pubKeyFmtId;
        byte keyInit; /* sk key initialized, so it needs a free */
        word32 sz;
        const char *pubKeyName; /* IdToName(handshake->pubKeyId) */
        word32 pubKeyNameSz;
        const char *pubKeyFmtName;
        word32 pubKeyFmtNameSz;
#ifdef WOLFSSH_WINDOWS_CERT_STORE
        const WOLFSSH_PVT_KEY* pvtKey; /* Pointer to private key for cert store support */
#endif /* WOLFSSH_WINDOWS_CERT_STORE */
        union {
#ifndef WOLFSSH_NO_RSA
            struct {
                RsaKey key;
                byte e[1025];
                word32 eSz;
                byte ePad;
                byte n[1025];
                word32 nSz;
                byte nPad;
            } rsa;
#endif
#ifndef WOLFSSH_NO_ECDSA
            struct {
                ecc_key key;
                word32 keyBlobSz;
                const char *keyBlobName;
                word32 keyBlobNameSz;
                byte q[257];
                word32 qSz;
                byte qPad;
                const char *primeName;
                word32 primeNameSz;
            } ecc;
#endif
#ifndef WOLFSSH_NO_ED25519
            struct {
                ed25519_key key;
                word32 keyBlobSz;
                const char *keyBlobName;
                word32 keyBlobNameSz;
                byte q[ED25519_PUB_KEY_SIZE+1];
                word32 qSz;
                byte qPad;
            } ed;
#endif
#ifndef WOLFSSH_NO_MLDSA
            struct {
                MlDsaKey key;
                /* Size to highest enabled ML-DSA level; qSz tracks actual. */
                byte q[WOLFSSH_MLDSA_MAX_PUB_KEY_SZ];
                word32 qSz;
            } mldsa;
            struct {
                WS_MlDsaCompositeBody base;
                byte tradInit;
                /* largest mldsaPubSz + tradPubSz across
                 * WS_GetCompositeParams() combos */
                byte q[WOLFSSH_MLDSA_MAX_PUB_KEY_SZ +
                       COMPOSITE_MAX_TRAD_PUB_SZ];
                word32 qSz;
            } mldsa_composite;
#endif
        } sk;
};

#ifdef WOLFSSH_NO_MLDSA
    #define KEX_SIG_SIZE (512)
#else
    /* Covers max trad signature. */
    #define KEX_SIG_SIZE (MLDSA_MAX_SIG_SIZE + COMPOSITE_MAX_TRAD_SIG_SZ)
#endif

#ifdef WOLFSSH_CERTS
/* places RFC6187 style cert + ocsp into output buffer and advances idx
 * [size of string] [string] [cert count] [cert size] [cert] [...]
 *                            [ocsp count] [ocsp size] [ocsp] [...]
 * returns WS_SUCCESS on success
 * returns LENGTH_ONLY_E if output is null, and updates outputSz with required
 *      output buffer size
 */
static int BuildRFC6187Info(WOLFSSH* ssh, int pubKeyID,
            const byte* cert, word32 certSz,
            const byte* ocsp, word32 ocspSz,
            byte* output, word32* outputSz, word32* idx)
{
    int ret = WS_SUCCESS;
    word32 localIdx;
    const byte* publicKeyType;
    word32 publicKeyTypeSz;

    localIdx = *idx;
    switch (pubKeyID) {
        #ifndef WOLFSSH_NO_SSH_RSA_SHA1
        case ID_X509V3_SSH_RSA:
            publicKeyType = (const byte*)cannedKeyAlgoX509RsaNames;
            break;
        #endif

        #ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP256
        case ID_X509V3_ECDSA_SHA2_NISTP256:
            publicKeyType = (const byte*)cannedKeyAlgoX509Ecc256Names;
            break;
        #endif

        #ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP384
        case ID_X509V3_ECDSA_SHA2_NISTP384:
            publicKeyType = (const byte*)cannedKeyAlgoX509Ecc384Names;
            break;
        #endif

        #ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP521
        case ID_X509V3_ECDSA_SHA2_NISTP521:
            publicKeyType = (const byte*)cannedKeyAlgoX509Ecc521Names;
            break;
        #endif

        #ifndef WOLFSSH_NO_MLDSA44
        case ID_X509V3_MLDSA44:
            publicKeyType = (const byte*)cannedKeyAlgoX509Mldsa44Names;
            break;
        #endif
        #ifndef WOLFSSH_NO_MLDSA65
        case ID_X509V3_MLDSA65:
            publicKeyType = (const byte*)cannedKeyAlgoX509Mldsa65Names;
            break;
        #endif
        #ifndef WOLFSSH_NO_MLDSA87
        case ID_X509V3_MLDSA87:
            publicKeyType = (const byte*)cannedKeyAlgoX509Mldsa87Names;
            break;
        #endif

        default:
            return WS_BAD_ARGUMENT;
    }
    publicKeyTypeSz = (word32)WSTRLEN((const char*)publicKeyType);

    /* length of entire bundle of info */
    if (output) {
        c32toa((LENGTH_SZ * 2) + (UINT32_SZ * 2) +
            publicKeyTypeSz + certSz, output + localIdx);
    }
    localIdx += LENGTH_SZ;

    /* add public key type */
    if (output)
        c32toa(publicKeyTypeSz, output + localIdx);
    localIdx += LENGTH_SZ;
    if (output)
        WMEMCPY(output + localIdx, publicKeyType, publicKeyTypeSz);
    localIdx += publicKeyTypeSz;

    /* add cert count (hard set to 1 cert for now @TODO) */
    if (output)
        c32toa(1, output + localIdx);
    localIdx += UINT32_SZ;

    /* add in certificates, note this could later be multiple [certsz][cert] */
    if (output)
        c32toa(certSz, output + localIdx);
    localIdx += LENGTH_SZ;
    if (output)
        WMEMCPY(output + localIdx, cert, certSz);
    localIdx += certSz;

    /* add in ocsp count hard set to 0 */
    if (output)
        c32toa(0, output + localIdx); /* ocsp count */
    localIdx += UINT32_SZ;

    /* here is where OCSP's would be appended [ocsp size][ocsp] */
    WOLFSSH_UNUSED(ocsp);
    WOLFSSH_UNUSED(ocspSz);

    /* update idx on success */
    if (output) {
        *idx = localIdx;
    }
    else {
        *outputSz = localIdx - *idx;
        ret = LENGTH_ONLY_E;
    }

    WOLFSSH_UNUSED(ssh);
    WOLFSSH_UNUSED(outputSz);
    return ret;
}
#endif /* WOLFSSH_CERTS */


#ifndef WOLFSSH_NO_DH_GEX_SHA256

/* Pick the smallest in-window group >= preferredBits, else the largest
 * in-window group (RFC 4419 sec. 3, as OpenSSH's choose_dh() reads it: the
 * comparison is >=, not the RFC's literal >). WS_DH_SIZE_E if none fits.
 * See WOLFSSH_DH_GEX_MIN_BITS. */
static int SelectKexDhGexGroup(word32 minBits, word32 preferredBits,
        word32 maxBits, const byte** primeGroup, word32* primeGroupSz)
{
    /* Ascending by bits; the scan below depends on that order. No entry may
     * exceed (KEX_F_SIZE - 1) * 8 bits, the server's f buffer. */
    static const struct {
        word32 bits;
        const byte* group;
        word32 groupSz;
    } candidates[] = {
        /* Cast sizeof to word32 to match the file's dhPrimeGroupNSz style; the
         * named constants are not constant expressions usable in this static
         * initializer. */
        #ifndef WOLFSSH_NO_DH_GROUP1_SHA1
        /* Only reachable with a lowered WOLFSSH_DH_GEX_MIN_BITS. */
        { 1024, dhPrimeGroup1,  (word32)sizeof(dhPrimeGroup1)  },
        #endif
        { 2048, dhPrimeGroup14, (word32)sizeof(dhPrimeGroup14) },
        #ifndef WOLFSSH_NO_DH_GROUP16_SHA512
        { 4096, dhPrimeGroup16, (word32)sizeof(dhPrimeGroup16) },
        #endif
    };
    word32 i;
    word32 best = 0;
    int haveBest = 0;
    int ret = WS_SUCCESS;

    if (primeGroup == NULL || primeGroupSz == NULL)
        return WS_BAD_ARGUMENT;

    /* Clamp up to the floor; a max below it leaves no candidate, so we reject
     * rather than downgrade. */
    if (minBits < WOLFSSH_DH_GEX_MIN_BITS)
        minBits = WOLFSSH_DH_GEX_MIN_BITS;

    /* Cap to the smaller of the shared secret buffer in KeyAgreeDh_server and
     * the f buffer in SendKexDhReply, less its mpint sign pad. */
    if (maxBits > (word32)(MAX_KEX_KEY_SZ * 8))
        maxBits = (word32)(MAX_KEX_KEY_SZ * 8);
    if (maxBits > (word32)((KEX_F_SIZE - 1) * 8))
        maxBits = (word32)((KEX_F_SIZE - 1) * 8);

    /* Ascending scan: keep the last in-window candidate, and stop at the first
     * one that reaches preferredBits. */
    for (i = 0; i < (word32)(sizeof(candidates) / sizeof(candidates[0])); i++) {
        word32 bits = candidates[i].bits;

        if (bits < minBits || bits > maxBits)
            continue;
        best = i;
        haveBest = 1;
        if (bits >= preferredBits)
            break;
    }

    if (!haveBest) {
        WLOG(WS_LOG_DEBUG,
                "DH GEX: no built-in group within effective window [%u, %u]",
                minBits, maxBits);
        ret = WS_DH_SIZE_E;
    }
    else {
        *primeGroup = candidates[best].group;
        *primeGroupSz = candidates[best].groupSz;
    }

    return ret;
}
#endif /* !WOLFSSH_NO_DH_GEX_SHA256 */


#ifndef WOLFSSH_NO_DH
static int GetDHPrimeGroup(WOLFSSH* ssh, const byte** primeGroup,
    word32* primeGroupSz, const byte** generator, word32* generatorSz)
{
    int ret = WS_SUCCESS;
    int kexId;

    if (ssh == NULL || ssh->handshake == NULL)
        return WS_BAD_ARGUMENT;

    kexId = ssh->handshake->kexId;

    switch (kexId) {
        #ifndef WOLFSSH_NO_DH_GROUP1_SHA1
        case ID_DH_GROUP1_SHA1:
            *primeGroup = dhPrimeGroup1;
            *primeGroupSz = dhPrimeGroup1Sz;
            *generator = dhGenerator;
            *generatorSz = dhGeneratorSz;
            break;
        #endif
        #ifndef WOLFSSH_NO_DH_GROUP14_SHA1
        case ID_DH_GROUP14_SHA1:
            *primeGroup = dhPrimeGroup14;
            *primeGroupSz = dhPrimeGroup14Sz;
            *generator = dhGenerator;
            *generatorSz = dhGeneratorSz;
            break;
        #endif
        #ifndef WOLFSSH_NO_DH_GROUP14_SHA256
        case ID_DH_GROUP14_SHA256:
            *primeGroup = dhPrimeGroup14;
            *primeGroupSz = dhPrimeGroup14Sz;
            *generator = dhGenerator;
            *generatorSz = dhGeneratorSz;
            break;
        #endif
        #ifndef WOLFSSH_NO_DH_GROUP16_SHA512
        case ID_DH_GROUP16_SHA512:
            *primeGroup = dhPrimeGroup16;
            *primeGroupSz = dhPrimeGroup16Sz;
            *generator = dhGenerator;
            *generatorSz = dhGeneratorSz;
            break;
        #endif
        #ifndef WOLFSSH_NO_DH_GEX_SHA256
        case ID_DH_GEX_SHA256:
            /* Reuse the cached wire group so the exchange hash and the shared
             * secret match what was sent. An unset cache means the peer skipped
             * GEX_REQUEST, so re-select from the handshake's window. */
            if (ssh->handshake->primeGroup != NULL) {
                *primeGroup = ssh->handshake->primeGroup;
                *primeGroupSz = ssh->handshake->primeGroupSz;
                if (ssh->handshake->generator != NULL) {
                    *generator = ssh->handshake->generator;
                    *generatorSz = ssh->handshake->generatorSz;
                }
                else {
                    *generator = dhGenerator;
                    *generatorSz = dhGeneratorSz;
                }
            }
            else {
                ret = SelectKexDhGexGroup(ssh->handshake->dhGexMinSz,
                        ssh->handshake->dhGexPreferredSz,
                        ssh->handshake->dhGexMaxSz,
                        primeGroup, primeGroupSz);
                if (ret == WS_SUCCESS) {
                    *generator = dhGenerator;
                    *generatorSz = dhGeneratorSz;
                }
            }
            break;
        #endif
        default:
            ret = WS_INVALID_ALGO_ID;
    }

    return ret;
}
#endif /* !WOLFSSH_NO_DH */


/* Sets the signing key and hashes in the public key
 * returns WS_SUCCESS on success */
static int SendKexGetSigningKey(WOLFSSH* ssh,
        struct wolfSSH_sigKeyBlockFull *sigKeyBlock_ptr,
        enum wc_HashType hashId, wc_HashAlg* hash, word32 keyIdx)
{
    int ret = 0;
    byte isCert = 0;
    void* heap;
    byte scratchLen[LENGTH_SZ];
    word32 scratch = 0;
#ifndef WOLFSSH_NO_DH_GEX_SHA256
    const byte* primeGroup = NULL;
    word32 primeGroupSz = 0;
    const byte* generator = NULL;
    word32 generatorSz = 0;
#endif


    heap = ssh->ctx->heap;
    /* Only the RSA, ECDSA and ML-DSA arms allocate; Ed25519 does not. */
    WOLFSSH_UNUSED(heap);

#ifdef WOLFSSH_TPM
    ssh->handshake->useTpm = ssh->ctx->privateKey[keyIdx].isTpm;
#endif
#ifdef WOLFSSH_WINDOWS_CERT_STORE
    /* Set pointer to private key for cert store support */
    sigKeyBlock_ptr->pvtKey = &ssh->ctx->privateKey[keyIdx];
#endif /* WOLFSSH_WINDOWS_CERT_STORE */

    /* Dispatches on pubKeyFmtId to sync with SendKexDhReply's free chain.
     * ID_RSA_SHA2_256/512 already collapse to ID_SSH_RSA. */
    switch (sigKeyBlock_ptr->pubKeyFmtId) {
        #ifndef WOLFSSH_NO_RSA
        #ifdef WOLFSSH_CERTS
        case ID_X509V3_SSH_RSA:
            isCert = 1;
            FALL_THROUGH;
        #endif
        case ID_SSH_RSA:
#ifdef WOLFSSH_WINDOWS_CERT_STORE
            /* Check if this is a cert store key */
            if (IsCertStoreKey(&ssh->ctx->privateKey[keyIdx])) {
                /* For cert store keys, extract the RSA public key from the
                 * DER certificate so that wc_RsaFlattenPublicKey (below)
                 * can produce the correct e/n for the key-exchange hash,
                 * and so that wolfSSH_RsaVerify can self-check the
                 * signature.  Signing will still use the cert store. */
                const byte* certDer =
                        ssh->ctx->privateKey[keyIdx].cert;
                word32 certDerSz =
                        ssh->ctx->privateKey[keyIdx].certSz;

                sigKeyBlock_ptr->sk.rsa.eSz =
                        (word32)sizeof(sigKeyBlock_ptr->sk.rsa.e);
                sigKeyBlock_ptr->sk.rsa.nSz =
                        (word32)sizeof(sigKeyBlock_ptr->sk.rsa.n);
                ret = wc_InitRsaKey(&sigKeyBlock_ptr->sk.rsa.key, heap);
                if (ret == 0)
                    sigKeyBlock_ptr->keyInit = 1;

                if (ret == 0 && certDer != NULL && certDerSz > 0) {
                    byte*  pubKeyDer = NULL;
                    word32 pubKeyDerSz = 0;

                    ret = ExtractPubKeyDerFromCert(certDer, certDerSz,
                            &pubKeyDer, &pubKeyDerSz, heap);
                    if (ret == 0) {
                        word32 idx2 = 0;
                        ret = wc_RsaPublicKeyDecode(pubKeyDer, &idx2,
                                &sigKeyBlock_ptr->sk.rsa.key, pubKeyDerSz);
                    }
                    if (pubKeyDer != NULL)
                        WFREE(pubKeyDer, heap, DYNTYPE_PUBKEY);

                    if (ret != 0 && ret != WS_MEMORY_E) {
                        WLOG(WS_LOG_DEBUG,
                            "SendKexDhReply: cert store RSA pubkey "
                            "decode failed %d", ret);
                        ret = WS_CRYPTO_FAILED;
                    }
                }
                else if (ret == 0) {
                    WLOG(WS_LOG_DEBUG,
                        "SendKexDhReply: cert store key has no cert DER");
                    ret = WS_BAD_ARGUMENT;
                }
            } else
#endif /* WOLFSSH_WINDOWS_CERT_STORE */
            {
                /* Decode the user-configured RSA private key. */
                sigKeyBlock_ptr->sk.rsa.eSz =
                        (word32)sizeof(sigKeyBlock_ptr->sk.rsa.e);
                sigKeyBlock_ptr->sk.rsa.nSz =
                        (word32)sizeof(sigKeyBlock_ptr->sk.rsa.n);
                ret = wc_InitRsaKey(&sigKeyBlock_ptr->sk.rsa.key, heap);
                if (ret == 0)
                    sigKeyBlock_ptr->keyInit = 1;
            #ifdef WOLFSSH_TPM
                if (ret == 0 && ssh->ctx->privateKey[keyIdx].isTpm) {
                    /* No private key in RAM; take the public key from the TPM. */
                    ret = wolfTPM2_RsaKey_TpmToWolf(ssh->ctx->tpmDev,
                            ssh->ctx->tpmKey, &sigKeyBlock_ptr->sk.rsa.key);
                    if (ret != 0)
                        ret = WS_RSA_E;
                }
                else
            #endif /* WOLFSSH_TPM */
                if (ret == 0)
                    ret = wc_RsaPrivateKeyDecode(ssh->ctx->privateKey[keyIdx].key,
                            &scratch, &sigKeyBlock_ptr->sk.rsa.key,
                            (int)ssh->ctx->privateKey[keyIdx].keySz);
            }

            /* hash in usual public key if not RFC6187 style cert use */
            if (!isCert) {
                /* Flatten the public key into mpint values for the hash. */
                if (ret == 0)
                    ret = wc_RsaFlattenPublicKey(&sigKeyBlock_ptr->sk.rsa.key,
                                                 sigKeyBlock_ptr->sk.rsa.e,
                                                 &sigKeyBlock_ptr->sk.rsa.eSz,
                                                 sigKeyBlock_ptr->sk.rsa.n,
                                                 &sigKeyBlock_ptr->sk.rsa.nSz);
                if (ret == 0) {
                    /* Add a pad byte if the mpint has the MSB set. */
                    ret = CreateMpint(sigKeyBlock_ptr->sk.rsa.e,
                            &sigKeyBlock_ptr->sk.rsa.eSz,
                            &sigKeyBlock_ptr->sk.rsa.ePad);
                }
                if (ret == 0) {
                    /* Add a pad byte if the mpint has the MSB set. */
                    ret = CreateMpint(sigKeyBlock_ptr->sk.rsa.n,
                            &sigKeyBlock_ptr->sk.rsa.nSz,
                            &sigKeyBlock_ptr->sk.rsa.nPad);
                }
                if (ret == 0) {
                    sigKeyBlock_ptr->sz = (LENGTH_SZ * 3) +
                                      sigKeyBlock_ptr->pubKeyFmtNameSz +
                                      sigKeyBlock_ptr->sk.rsa.eSz +
                                      sigKeyBlock_ptr->sk.rsa.ePad +
                                      sigKeyBlock_ptr->sk.rsa.nSz +
                                      sigKeyBlock_ptr->sk.rsa.nPad;
                    c32toa(sigKeyBlock_ptr->sz, scratchLen);
                    /* Hash in the length of the public key block. */
                    ret = HashUpdate(hash, hashId, scratchLen, LENGTH_SZ);
                }
                /* Hash in the length of the key type string. */
                if (ret == 0) {
                    c32toa(sigKeyBlock_ptr->pubKeyFmtNameSz, scratchLen);
                    ret = HashUpdate(hash, hashId, scratchLen, LENGTH_SZ);
                }
                /* Hash in the key type string. */
                if (ret == 0)
                    ret = HashUpdate(hash, hashId,
                            (byte*)sigKeyBlock_ptr->pubKeyFmtName,
                            sigKeyBlock_ptr->pubKeyFmtNameSz);
                /* Hash in the length of the RSA public key E value. */
                if (ret == 0) {
                    c32toa(sigKeyBlock_ptr->sk.rsa.eSz +
                        sigKeyBlock_ptr->sk.rsa.ePad, scratchLen);
                    ret = HashUpdate(hash, hashId, scratchLen, LENGTH_SZ);
                }
                /* Hash in the pad byte for the RSA public key E value. */
                if (ret == 0) {
                    if (sigKeyBlock_ptr->sk.rsa.ePad) {
                        scratchLen[0] = 0;
                        ret = HashUpdate(hash, hashId, scratchLen, 1);
                    }
                }
                /* Hash in the RSA public key E value. */
                if (ret == 0)
                    ret = HashUpdate(hash, hashId,
                            sigKeyBlock_ptr->sk.rsa.e,
                            sigKeyBlock_ptr->sk.rsa.eSz);
                /* Hash in the length of the RSA public key N value. */
                if (ret == 0) {
                    c32toa(sigKeyBlock_ptr->sk.rsa.nSz +
                            sigKeyBlock_ptr->sk.rsa.nPad, scratchLen);
                    ret = HashUpdate(hash, hashId, scratchLen, LENGTH_SZ);
                }
                /* Hash in the pad byte for the RSA public key N value. */
                if (ret == 0) {
                    if (sigKeyBlock_ptr->sk.rsa.nPad) {
                        scratchLen[0] = 0;
                        ret = HashUpdate(hash, hashId, scratchLen, 1);
                    }
                }
                /* Hash in the RSA public key N value. */
                if (ret == 0)
                    ret = HashUpdate(hash, hashId,
                            sigKeyBlock_ptr->sk.rsa.n,
                            sigKeyBlock_ptr->sk.rsa.nSz);
            }
            break;
        #endif /* WOLFSSH_NO_RSA */

        #ifndef WOLFSSH_NO_ECDSA
        #ifdef WOLFSSH_CERTS
        case ID_X509V3_ECDSA_SHA2_NISTP256:
        case ID_X509V3_ECDSA_SHA2_NISTP384:
        case ID_X509V3_ECDSA_SHA2_NISTP521:
            isCert = 1;
            FALL_THROUGH;
        #endif
        case ID_ECDSA_SHA2_NISTP256:
        case ID_ECDSA_SHA2_NISTP384:
        case ID_ECDSA_SHA2_NISTP521:
            sigKeyBlock_ptr->sk.ecc.primeName =
                    PrimeNameForId(ssh->handshake->pubKeyId);
            sigKeyBlock_ptr->sk.ecc.primeNameSz =
                    (word32)WSTRLEN(sigKeyBlock_ptr->sk.ecc.primeName);

            /* Decode the user-configured ECDSA private key. */
            sigKeyBlock_ptr->sk.ecc.qSz =
                    (word32)sizeof(sigKeyBlock_ptr->sk.ecc.q);
            ret = wc_ecc_init_ex(&sigKeyBlock_ptr->sk.ecc.key, heap,
                    INVALID_DEVID);
            if (ret == 0)
                sigKeyBlock_ptr->keyInit = 1;
            scratch = 0;
#ifdef WOLFSSH_WINDOWS_CERT_STORE
            /* A slot is never both cert-store and TPM backed; testing the
             * cert store first matches the RSA case above and both SignH*
             * helpers. */
            if (ret == 0 && IsCertStoreKey(&ssh->ctx->privateKey[keyIdx])) {
                /* For cert store keys, extract the ECC public key from the
                 * DER certificate.  Signing uses the cert store handle via
                 * SignHEcdsa's cert-store branch. */
                const byte* certDer =
                        ssh->ctx->privateKey[keyIdx].cert;
                word32 certDerSz =
                        ssh->ctx->privateKey[keyIdx].certSz;

                if (certDer != NULL && certDerSz > 0) {
                    byte*  pubKeyDer = NULL;
                    word32 pubKeyDerSz = 0;

                    ret = ExtractPubKeyDerFromCert(certDer, certDerSz,
                            &pubKeyDer, &pubKeyDerSz, heap);
                    if (ret == 0) {
                        word32 idx2 = 0;
                        ret = wc_EccPublicKeyDecode(pubKeyDer, &idx2,
                                &sigKeyBlock_ptr->sk.ecc.key, pubKeyDerSz);
                    }
                    if (pubKeyDer != NULL)
                        WFREE(pubKeyDer, heap, DYNTYPE_PUBKEY);

                    if (ret != 0 && ret != WS_MEMORY_E) {
                        WLOG(WS_LOG_DEBUG,
                            "SendKexDhReply: cert store ECC pubkey "
                            "decode failed %d", ret);
                        ret = WS_CRYPTO_FAILED;
                    }
                }
                else {
                    WLOG(WS_LOG_DEBUG,
                        "SendKexDhReply: cert store key has no cert DER");
                    ret = WS_BAD_ARGUMENT;
                }
            }
            else
#endif /* WOLFSSH_WINDOWS_CERT_STORE */
        #ifdef WOLFSSH_TPM
            if (ret == 0 && ssh->ctx->privateKey[keyIdx].isTpm) {
                /* No private key in RAM; take the public point from the TPM. */
                ret = wolfTPM2_EccKey_TpmToWolf(ssh->ctx->tpmDev,
                        ssh->ctx->tpmKey, &sigKeyBlock_ptr->sk.ecc.key);
                if (ret != 0)
                    ret = WS_ECC_E;
            }
            else
        #endif /* WOLFSSH_TPM */
            if (ret == 0)
                ret = wc_EccPrivateKeyDecode(ssh->ctx->privateKey[keyIdx].key,
                        &scratch, &sigKeyBlock_ptr->sk.ecc.key,
                        ssh->ctx->privateKey[keyIdx].keySz);

            /* hash in usual public key if not RFC6187 style cert use */
            if (!isCert) {
                /* Flatten the public key into x963 value for hash. */
                if (ret == 0) {
                    PRIVATE_KEY_UNLOCK();
                    ret = wc_ecc_export_x963(&sigKeyBlock_ptr->sk.ecc.key,
                                             sigKeyBlock_ptr->sk.ecc.q,
                                             &sigKeyBlock_ptr->sk.ecc.qSz);
                    if (ret != 0 && sigKeyBlock_ptr->sk.ecc.key.type ==
                            ECC_PRIVATEKEY_ONLY) {
                        /* Priv-only SEC1 DER: ECDSA public key is derivable
                         * from private scalar. wc_ecc_make_pub() is
                         * unconditional and caches result. Retry export. */
                        sigKeyBlock_ptr->sk.ecc.qSz =
                                (word32)sizeof(sigKeyBlock_ptr->sk.ecc.q);
                        ret = wc_ecc_make_pub(&sigKeyBlock_ptr->sk.ecc.key,
                                NULL);
                        if (ret == 0) {
                            ret = wc_ecc_export_x963(
                                    &sigKeyBlock_ptr->sk.ecc.key,
                                    sigKeyBlock_ptr->sk.ecc.q,
                                    &sigKeyBlock_ptr->sk.ecc.qSz);
                        }
                    }
                    PRIVATE_KEY_LOCK();
                }
                /* Hash in the length of the public key block. */
                if (ret == 0) {
                    sigKeyBlock_ptr->sz = (LENGTH_SZ * 3) +
                                     sigKeyBlock_ptr->pubKeyFmtNameSz +
                                     sigKeyBlock_ptr->sk.ecc.primeNameSz +
                                     sigKeyBlock_ptr->sk.ecc.qSz;
                    c32toa(sigKeyBlock_ptr->sz, scratchLen);
                    ret = HashUpdate(hash, hashId, scratchLen, LENGTH_SZ);
                }
                /* Hash in the length of the key type string. */
                if (ret == 0) {
                    c32toa(sigKeyBlock_ptr->pubKeyFmtNameSz, scratchLen);
                    ret = HashUpdate(hash, hashId, scratchLen, LENGTH_SZ);
                }
                /* Hash in the key type string. */
                if (ret == 0)
                    ret = HashUpdate(hash, hashId,
                            (byte*)sigKeyBlock_ptr->pubKeyFmtName,
                            sigKeyBlock_ptr->pubKeyFmtNameSz);
                /* Hash in the length of the name of the prime. */
                if (ret == 0) {
                    c32toa(sigKeyBlock_ptr->sk.ecc.primeNameSz, scratchLen);
                    ret = HashUpdate(hash, hashId, scratchLen, LENGTH_SZ);
                }
                /* Hash in the name of the prime. */
                if (ret == 0)
                    ret = HashUpdate(hash, hashId,
                            (const byte*)sigKeyBlock_ptr->sk.ecc.primeName,
                            sigKeyBlock_ptr->sk.ecc.primeNameSz);
                /* Hash in the length of the public key. */
                if (ret == 0) {
                    c32toa(sigKeyBlock_ptr->sk.ecc.qSz, scratchLen);
                    ret = HashUpdate(hash, hashId, scratchLen, LENGTH_SZ);
                }
                /* Hash in the public key. */
                if (ret == 0)
                    ret = HashUpdate(hash, hashId,
                            sigKeyBlock_ptr->sk.ecc.q,
                            sigKeyBlock_ptr->sk.ecc.qSz);
            }
            break;
        #endif /* WOLFSSH_NO_ECDSA */

        #ifndef WOLFSSH_NO_ED25519
        case ID_ED25519:
            WLOG(WS_LOG_DEBUG, "Using Ed25519 Host key");

            /* Decode the user-configured ED25519 private key. */
            sigKeyBlock_ptr->sk.ed.qSz = sizeof(sigKeyBlock_ptr->sk.ed.q);

            ret = wc_ed25519_init(&sigKeyBlock_ptr->sk.ed.key);
            if (ret == 0)
                sigKeyBlock_ptr->keyInit = 1;

            scratch = 0;
            if (ret == 0)
                ret = wc_Ed25519PrivateKeyDecode(ssh->ctx->privateKey[keyIdx].key, &scratch, &sigKeyBlock_ptr->sk.ed.key, ssh->ctx->privateKey[keyIdx].keySz);

            if (ret == 0) {
                ret = wc_ed25519_export_public(&sigKeyBlock_ptr->sk.ed.key,
                                                sigKeyBlock_ptr->sk.ed.q,
                                                &sigKeyBlock_ptr->sk.ed.qSz );
#ifdef HAVE_ED25519_MAKE_KEY
                /* wolfSSL before 5.9.0 exports an unset public key without
                 * an error, so check pubKeySet rather than ret. */
                if (!sigKeyBlock_ptr->sk.ed.key.pubKeySet) {
                    /* Priv-only DER: Ed25519 public key is deterministically
                     * derivable from private seed. */
                    sigKeyBlock_ptr->sk.ed.qSz = ED25519_PUB_KEY_SIZE;
                    ret = wc_ed25519_make_public(&sigKeyBlock_ptr->sk.ed.key,
                            sigKeyBlock_ptr->sk.ed.q, ED25519_PUB_KEY_SIZE);
                    if (ret == 0) {
                        /* trusted=1: q derived from same private scalar;
                         * untrusted path re-verification redundant. */
                        ret = wc_ed25519_import_public_ex(
                                sigKeyBlock_ptr->sk.ed.q, ED25519_PUB_KEY_SIZE,
                                &sigKeyBlock_ptr->sk.ed.key, 1);
                    }
                }
#endif /* HAVE_ED25519_MAKE_KEY */
            }

            /* Hash in the length of the public key block. */
            if (ret == 0) {
                sigKeyBlock_ptr->sz = (LENGTH_SZ * 2) +
                                 sigKeyBlock_ptr->pubKeyFmtNameSz +
                                 sigKeyBlock_ptr->sk.ed.qSz;
                c32toa(sigKeyBlock_ptr->sz, scratchLen);
                ret = wc_HashUpdate(hash, hashId,
                                    scratchLen, LENGTH_SZ);
            }
            /* Hash in the length of the key type string. */
            if (ret == 0) {
                c32toa(sigKeyBlock_ptr->pubKeyFmtNameSz, scratchLen);
                ret = wc_HashUpdate(hash, hashId,
                                    scratchLen, LENGTH_SZ);
            }
            /* Hash in the key type string. */
            if (ret == 0)
                ret = wc_HashUpdate(hash, hashId,
                                    (byte*)sigKeyBlock_ptr->pubKeyFmtName,
                                    sigKeyBlock_ptr->pubKeyFmtNameSz);
            /* Hash in the length of the public key. */
            if (ret == 0) {
                c32toa(sigKeyBlock_ptr->sk.ed.qSz, scratchLen);
                ret = wc_HashUpdate(hash, hashId,
                                    scratchLen, LENGTH_SZ);
            }
            /* Hash in the public key. */
            if (ret == 0)
                ret = wc_HashUpdate(hash, hashId,
                                    sigKeyBlock_ptr->sk.ed.q,
                                    sigKeyBlock_ptr->sk.ed.qSz);
            break;
        #endif /* WOLFSSH_NO_ED25519 */

        #ifndef WOLFSSH_NO_MLDSA
        #ifdef WOLFSSH_CERTS
        case ID_X509V3_MLDSA44:
        case ID_X509V3_MLDSA65:
        case ID_X509V3_MLDSA87:
            isCert = 1;
            FALL_THROUGH;
        #endif
        case ID_MLDSA44:
        case ID_MLDSA65:
        case ID_MLDSA87:
        {
            byte level;

            WLOG(WS_LOG_DEBUG, "Using ML-DSA Host key");

            {
                int mlLevel = KeyIdToMlDsaLevel(sigKeyBlock_ptr->pubKeyId);
                if (mlLevel < 0) {
                    ret = WS_INVALID_ALGO_ID;
                    break;
                }
                level = (byte)mlLevel;
            }

            sigKeyBlock_ptr->sk.mldsa.qSz =
                    sizeof(sigKeyBlock_ptr->sk.mldsa.q);

            ret = wc_MlDsaKey_Init(&sigKeyBlock_ptr->sk.mldsa.key,
                                   heap, INVALID_DEVID);
            if (ret == 0)
                sigKeyBlock_ptr->keyInit = 1;
            if (ret == 0)
                ret = wc_MlDsaKey_SetParams(&sigKeyBlock_ptr->sk.mldsa.key,
                                            level);
            scratch = 0;
            if (ret == 0)
                ret = wc_MlDsaKey_PrivateKeyDecode(
                        &sigKeyBlock_ptr->sk.mldsa.key,
                        ssh->ctx->privateKey[keyIdx].key,
                        ssh->ctx->privateKey[keyIdx].keySz, &scratch);
            /* Use the cached public key; deriving it is a keygen per KEX.
             * x509v3 sends the certificate instead. A missing cache is
             * defensive: the load refuses a key it cannot cache. */
            if (ret == 0 && !isCert) {
                const WOLFSSH_PVT_KEY* pvtKey =
                        &ssh->ctx->privateKey[keyIdx];

                if (pvtKey->mldsaPub != NULL &&
                        pvtKey->mldsaPubSz <= sigKeyBlock_ptr->sk.mldsa.qSz) {
                    WMEMCPY(sigKeyBlock_ptr->sk.mldsa.q, pvtKey->mldsaPub,
                            pvtKey->mldsaPubSz);
                    sigKeyBlock_ptr->sk.mldsa.qSz = pvtKey->mldsaPubSz;
                }
                else {
                    WLOG(WS_LOG_ERROR, "SendKexGetSigningKey: ML-DSA host "
                         "key has no cached public key");
                    ret = WS_INVALID_STATE_E;
                }
            }

            /* Hash in raw public key only for non-cert path. */
            if (!isCert) {
                /* Hash in the length of the public key block. */
                if (ret == 0) {
                    sigKeyBlock_ptr->sz = (LENGTH_SZ * 2) +
                                     sigKeyBlock_ptr->pubKeyFmtNameSz +
                                     sigKeyBlock_ptr->sk.mldsa.qSz;
                    c32toa(sigKeyBlock_ptr->sz, scratchLen);
                    ret = wc_HashUpdate(hash, hashId,
                                        scratchLen, LENGTH_SZ);
                }
                /* Hash in the length of the key type string. */
                if (ret == 0) {
                    c32toa(sigKeyBlock_ptr->pubKeyFmtNameSz, scratchLen);
                    ret = wc_HashUpdate(hash, hashId,
                                        scratchLen, LENGTH_SZ);
                }
                /* Hash in the key type string. */
                if (ret == 0)
                    ret = wc_HashUpdate(hash, hashId,
                                        (byte*)sigKeyBlock_ptr->pubKeyFmtName,
                                        sigKeyBlock_ptr->pubKeyFmtNameSz);
                /* Hash in the length of the public key. */
                if (ret == 0) {
                    c32toa(sigKeyBlock_ptr->sk.mldsa.qSz, scratchLen);
                    ret = wc_HashUpdate(hash, hashId,
                                        scratchLen, LENGTH_SZ);
                }
                /* Hash in the public key. */
                if (ret == 0)
                    ret = wc_HashUpdate(hash, hashId,
                                        sigKeyBlock_ptr->sk.mldsa.q,
                                        sigKeyBlock_ptr->sk.mldsa.qSz);
            }
            break;
        }
        #endif /* WOLFSSH_NO_MLDSA */
#ifndef WOLFSSH_NO_MLDSA
        case ID_MLDSA44_ES256:
        case ID_MLDSA65_ES256:
        case ID_MLDSA87_ES384:
        case ID_MLDSA44_ED25519:
        case ID_MLDSA44_ED25519_OPENSSH:
        case ID_MLDSA65_ED25519:
        case ID_MLDSA87_ED448:
        {
            CompositeParams params;
            ret = WS_GetCompositeParams(sigKeyBlock_ptr->pubKeyId, &params);
            if (ret == WS_SUCCESS) {
                WLOG(WS_LOG_DEBUG, "Using Composite Host key");

                sigKeyBlock_ptr->sk.mldsa_composite.qSz =
                        sizeof(sigKeyBlock_ptr->sk.mldsa_composite.q);

                /* privateKey[keyIdx].key is the raw envelope, not just
                 * key data; must go through GetOpenSshKey() to walk it. */
                {
#ifdef WOLFSSH_SMALL_STACK
                    WS_KeySignature* keySig = (WS_KeySignature*)WMALLOC(
                            sizeof(WS_KeySignature), heap, DYNTYPE_SSHD);
                    if (keySig == NULL) {
                        ret = WS_MEMORY_E;
                    }
                    else
#else
                    WS_KeySignature keySigAlloc;
                    WS_KeySignature* keySig = &keySigAlloc;
#endif
                    {
                        word32 idx = 0;

                        XMEMSET(keySig, 0, sizeof(*keySig));
                        keySig->keyId = ID_NONE;
                        keySig->heap = heap;

                        ret = GetOpenSshKey(keySig,
                                ssh->ctx->privateKey[keyIdx].key,
                                ssh->ctx->privateKey[keyIdx].keySz, &idx);
                        if (ret == WS_SUCCESS &&
                                KeyAlgoBaseId(keySig->keyId) !=
                                KeyAlgoBaseId(sigKeyBlock_ptr->pubKeyId)) {
                            wolfSSH_KEY_clean(keySig);
                            ret = WS_KEY_FORMAT_E;
                        }
                        if (ret == WS_SUCCESS) {
                            /* ecc_key is self-referential under ALT_ECC_SIZE, so
                             * rebuild via export/import; others copy flat safely. */
                            sigKeyBlock_ptr->sk.mldsa_composite.base.mldsa =
                                    keySig->ks.mldsa_composite.mldsa;
                            sigKeyBlock_ptr->keyInit = 1;
                            wc_MlDsaKey_Free(&keySig->ks.mldsa_composite.mldsa);
                            {
                                const CompositeTradOps* tradOps =
                                        WS_GetTradOps(params.tradType);
                                byte priv[COMPOSITE_MAX_TRAD_PRIV_SZ];
                                byte pub[COMPOSITE_MAX_TRAD_PUB_SZ];
                                word32 privSz = params.tradPrivSz;
                                word32 pubSz = params.tradPubSz;

                                if (tradOps == NULL || tradOps->exportPrivOnly == NULL) {
                                    if (tradOps != NULL) {
                                        tradOps->free(&keySig->ks.mldsa_composite.trad);
                                    }
                                    ret = WS_UNIMPLEMENTED_E;
                                }
                                else {
                                    ret = tradOps->exportPrivOnly(
                                            &keySig->ks.mldsa_composite.trad,
                                            priv, &privSz);
                                    if (ret == 0) {
                                        ret = tradOps->exportPub(
                                                &keySig->ks.mldsa_composite.trad,
                                                pub, &pubSz);
                                    }
                                    if (ret == 0) {
                                        ret = tradOps->init(&sigKeyBlock_ptr->
                                                sk.mldsa_composite.base.trad,
                                                heap);
                                        if (ret == 0) {
                                            sigKeyBlock_ptr->sk.mldsa_composite.tradInit = 1;
                                        }
                                    }
                                    if (ret == 0) {
                                        ret = tradOps->importPriv(
                                                &sigKeyBlock_ptr->
                                                sk.mldsa_composite.base.trad,
                                                priv, privSz, pub, pubSz);
                                    }
                                    tradOps->free(&keySig->ks.mldsa_composite.trad);
                                    wc_ForceZero(priv, sizeof(priv));
                                    /* caller's cleanup frees base.mldsa/.trad on
                                     * failure too; don't free here. */
                                    if (ret != 0) {
                                        ret = WS_CRYPTO_FAILED;
                                    }
                                }
                            }
                        }
#ifdef WOLFSSH_SMALL_STACK
                        WFREE(keySig, heap, DYNTYPE_SSHD);
#endif
                    }
                }

                if (ret == 0) {
                    word32 mldsaPubSz = params.mldsaPubSz;
                    ret = wc_MlDsaKey_ExportPubRaw(
                            &sigKeyBlock_ptr->sk.mldsa_composite.base.mldsa,
                            sigKeyBlock_ptr->sk.mldsa_composite.q,
                            &mldsaPubSz);
                    if (ret == 0) {
                        const CompositeTradOps* ops = WS_GetTradOps(
                            params.tradType);
                        word32 eccPubSz = params.tradPubSz;
                        if (ops == NULL) {
                            ret = WS_UNIMPLEMENTED_E;
                        }
                        else {
                            ret = ops->exportPub(
                                    &sigKeyBlock_ptr->
                                    sk.mldsa_composite.base.trad,
                                    sigKeyBlock_ptr->sk.mldsa_composite.q +
                                            params.mldsaPubSz,
                                    &eccPubSz);
                        }
                    }
                    if (ret == 0) {
                        sigKeyBlock_ptr->sk.mldsa_composite.qSz =
                                params.mldsaPubSz + params.tradPubSz;
                    }
                }

                if (!isCert) {
                    if (ret == 0) {
                        sigKeyBlock_ptr->sz = (LENGTH_SZ * 2) +
                                sigKeyBlock_ptr->pubKeyFmtNameSz +
                                sigKeyBlock_ptr->sk.mldsa_composite.qSz;
                        c32toa(sigKeyBlock_ptr->sz, scratchLen);
                        ret = wc_HashUpdate(hash, hashId,
                                            scratchLen, LENGTH_SZ);
                    }
                    if (ret == 0) {
                        c32toa(sigKeyBlock_ptr->pubKeyFmtNameSz, scratchLen);
                        ret = wc_HashUpdate(hash, hashId,
                                            scratchLen, LENGTH_SZ);
                    }
                    if (ret == 0)
                        ret = wc_HashUpdate(hash, hashId,
                                (byte*)sigKeyBlock_ptr->pubKeyFmtName,
                                sigKeyBlock_ptr->pubKeyFmtNameSz);
                    if (ret == 0) {
                        c32toa(sigKeyBlock_ptr->sk.mldsa_composite.qSz,
                            scratchLen);
                        ret = wc_HashUpdate(hash, hashId,
                                            scratchLen, LENGTH_SZ);
                    }
                    if (ret == 0)
                        ret = wc_HashUpdate(hash, hashId,
                                sigKeyBlock_ptr->sk.mldsa_composite.q,
                                sigKeyBlock_ptr->sk.mldsa_composite.qSz);
                }
            }
            break;
        }
#endif

            default:
                ret = WS_INVALID_ALGO_ID;
        }


        /* if is RFC6187 then the hash of the public key is changed */
        if (ret == 0 && isCert) {
        #ifdef WOLFSSH_CERTS
            byte* tmp;
            word32 idx = 0;

            BuildRFC6187Info(ssh, sigKeyBlock_ptr->pubKeyId,
                ssh->ctx->privateKey[keyIdx].cert,
                ssh->ctx->privateKey[keyIdx].certSz,
                NULL, 0, NULL, &sigKeyBlock_ptr->sz, &idx);
            tmp = (byte*)WMALLOC(sigKeyBlock_ptr->sz, heap, DYNTYPE_TEMP);
            if (tmp == NULL) {
                ret = WS_MEMORY_E;
            }
            else {
                idx = 0;
                BuildRFC6187Info(ssh, sigKeyBlock_ptr->pubKeyId,
                    ssh->ctx->privateKey[keyIdx].cert,
                    ssh->ctx->privateKey[keyIdx].certSz,
                    NULL, 0, tmp, &sigKeyBlock_ptr->sz, &idx);
                ret = HashUpdate(hash, hashId, tmp, sigKeyBlock_ptr->sz);
                WFREE(tmp, heap, DYNTYPE_TEMP);
            }
        #else
            ret = WS_NOT_COMPILED;
        #endif
        }


#ifndef WOLFSSH_NO_DH_GEX_SHA256
        /* If using DH-GEX include the GEX specific values. */
        if (ssh->handshake->kexId == ID_DH_GEX_SHA256) {
            byte primeGroupPad = 0, generatorPad = 0;

            if (ret == WS_SUCCESS) {
                /* Propagate the real cause (e.g. WS_DH_SIZE_E from the GEX
                 * group fallback) rather than flattening it. */
                ret = GetDHPrimeGroup(ssh, &primeGroup,
                        &primeGroupSz, &generator, &generatorSz);
            }

            /* Hash in the client's requested minimum key size. */
            if (ret == 0) {
                c32toa(ssh->handshake->dhGexMinSz, scratchLen);
                ret = HashUpdate(hash, hashId, scratchLen, LENGTH_SZ);
            }
            /* Hash in the client's requested preferred key size. */
            if (ret == 0) {
                c32toa(ssh->handshake->dhGexPreferredSz, scratchLen);
                ret = HashUpdate(hash, hashId, scratchLen, LENGTH_SZ);
            }
            /* Hash in the client's requested maximum key size. */
            if (ret == 0) {
                c32toa(ssh->handshake->dhGexMaxSz, scratchLen);
                ret = HashUpdate(hash, hashId, scratchLen, LENGTH_SZ);
            }
            /* Add a pad byte if the mpint has the MSB set. */
            if (ret == 0) {
                ret = CreateMpint((byte*)primeGroup,
                        &primeGroupSz, &primeGroupPad);
            }
            if (ret == 0) {
                /* Hash in the length of the GEX prime group. */
                c32toa(primeGroupSz + primeGroupPad, scratchLen);
                ret = HashUpdate(hash, hashId, scratchLen, LENGTH_SZ);
            }
            /* Hash in the pad byte for the GEX prime group. */
            if (ret == 0) {
                if (primeGroupPad) {
                    scratchLen[0] = 0;
                    ret = HashUpdate(hash, hashId, scratchLen, 1);
                }
            }
            /* Hash in the GEX prime group. */
            if (ret == 0)
                ret  = HashUpdate(hash, hashId, primeGroup, primeGroupSz);
            /* Add a pad byte if the mpint has the MSB set. */
            if (ret == 0) {
                ret = CreateMpint((byte*)generator,
                        &generatorSz, &generatorPad);
            }
            if (ret == 0) {
                /* Hash in the length of the GEX generator. */
                c32toa(generatorSz + generatorPad, scratchLen);
                ret = HashUpdate(hash, hashId, scratchLen, LENGTH_SZ);
            }
            /* Hash in the pad byte for the GEX generator. */
            if (ret == 0) {
                if (generatorPad) {
                    scratchLen[0] = 0;
                    ret = HashUpdate(hash, hashId, scratchLen, 1);
                }
            }
            /* Hash in the GEX generator. */
            if (ret == 0)
                ret = HashUpdate(hash, hashId, generator, generatorSz);
        }
#endif

        /* Hash in the size of the client's DH e-value (ECDH Q-value). */
        if (ret == 0) {
            c32toa(ssh->handshake->eSz, scratchLen);
            ret = HashUpdate(hash, hashId, scratchLen, LENGTH_SZ);
        }
        /* Hash in the client's DH e-value (ECDH Q-value). */
        if (ret == 0)
            ret = HashUpdate(hash, hashId,
                    ssh->handshake->e, ssh->handshake->eSz);

    return (ret == 0) ? WS_SUCCESS : ret;
}


/* We have pairs of PubKey types that use the same signature,
 * i.e. ecdsa-sha2-nistp256 and x509v3-ecdsa-sha2-nistp256. */
static INLINE byte SigTypeForId(byte id)
{
    WOLFSSH_UNUSED(id);
#ifdef WOLFSSH_CERTS
    switch (id) {
    #ifndef WOLFSSH_NO_SSH_RSA_SHA1
        case ID_X509V3_SSH_RSA:
            id = ID_SSH_RSA;
            break;
    #endif
    #ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP256
        case ID_X509V3_ECDSA_SHA2_NISTP256:
            id = ID_ECDSA_SHA2_NISTP256;
            break;
    #endif
    #ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP384
        case ID_X509V3_ECDSA_SHA2_NISTP384:
            id = ID_ECDSA_SHA2_NISTP384;
            break;
    #endif
    #ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP521
        case ID_X509V3_ECDSA_SHA2_NISTP521:
            id = ID_ECDSA_SHA2_NISTP521;
            break;
    #endif
    #ifndef WOLFSSH_NO_MLDSA44
        case ID_X509V3_MLDSA44:
            id = ID_MLDSA44;
            break;
    #endif
    #ifndef WOLFSSH_NO_MLDSA65
        case ID_X509V3_MLDSA65:
            id = ID_MLDSA65;
            break;
    #endif
    #ifndef WOLFSSH_NO_MLDSA87
        case ID_X509V3_MLDSA87:
            id = ID_MLDSA87;
            break;
    #endif
    }
#endif

    return id;
}


#ifndef WOLFSSH_NO_RSA
/* Big-endian magnitude compare. Not memcmp(): Zephyr's minimal libc walks it
 * as signed char, which orders a modulus's high byte backwards. */
static int BigEndianCompare(const byte* a, const byte* b, word32 sz)
{
    word32 idx;

    for (idx = 0; idx < sz; idx++) {
        if (a[idx] != b[idx]) {
            return (a[idx] > b[idx]) ? 1 : -1;
        }
    }
    return 0;
}


/*
 * wolfSSH_RsaVerify
 * sig - signature to verify
 * sigSz - signature size
 * encDigest - encoded digest for verification
 * encDigestSz - encoded digest size
 * key - key used to sign and verify signature
 * heap - allocation heap
 * loc - calling function for logging
 *
 * Rebuilds the expected EMSA-PKCS1-v1_5 block from encDigest, applies the
 * public key to the signature, and compares the two blocks whole. Per RFC
 * 8332 section 3, the recovered value is never parsed.
 */
int wolfSSH_RsaVerify(const byte *sig, word32 sigSz,
        const byte* encDigest, word32 encDigestSz,
        RsaKey* key, void* heap, const char* loc)
{
    byte* scratch = NULL;
    byte* checkSig = NULL;
    byte* checkBlock = NULL;
    byte* encBlock = NULL;
    byte* nBlock = NULL;
    word32 keySz;
    int encryptSz;
    int ret = WS_SUCCESS;

    if (sig == NULL) {
        WLOG(WS_LOG_DEBUG, "%s: %s", loc, "Missing RSA signature");
        return WS_RSA_E;
    }

    encryptSz = wc_RsaEncryptSize(key);
    if (encryptSz <= 0) {
        WLOG(WS_LOG_DEBUG, "%s: %s", loc, "Bad RSA key size");
        return WS_RSA_E;
    }
    keySz = (word32)encryptSz;

    /* Room for the header, the trailing zero, and eight pad bytes. */
    if (keySz < encDigestSz + RSA_MIN_PAD_SZ) {
        WLOG(WS_LOG_DEBUG, "%s: %s", loc, "RSA key too small for the digest");
        return WS_RSA_E;
    }

    /* One block each: normalized signature, recovered value, expected
     * encoding, modulus. */
    if (ret == WS_SUCCESS) {
        scratch = (byte*)WMALLOC(keySz * 4, heap, DYNTYPE_TEMP);
        if (scratch == NULL)
            ret = WS_MEMORY_E;
        else {
            checkSig = scratch;
            checkBlock = scratch + keySz;
            encBlock = scratch + (keySz * 2);
            nBlock = scratch + (keySz * 3);
        }
    }

    /* Normalize the peer's signature. Some SSH implementations remove
     * leading zeros on the signatures they encode. We need to pad the
     * front of the signature to the key size. A longer one is refused. */
    if (ret == WS_SUCCESS && sigSz > keySz) {
        WLOG(WS_LOG_DEBUG, "%s: %s", loc, "RSA signature too long");
        ret = WS_RSA_E;
    }
    if (ret == WS_SUCCESS) {
        word32 offset = keySz - sigSz;

        WMEMSET(checkSig, 0, offset);
        WMEMCPY(checkSig + offset, sig, sigSz);
    }

    /* SP 800-56B wants 1 < s < n-1. wc_RsaFunction() only checks that for a
     * decrypt, and the modexp would reduce s mod n, so s + n verifies as a
     * second encoding of the same signature. Offload builds leave n empty and
     * have nothing to compare against. */
    if (ret == WS_SUCCESS && mp_count_bits(&key->n) != 0) {
        word32 eSz = keySz, nSz = keySz;

        /* checkBlock is scratch until the modexp below fills it. */
        if (wc_RsaFlattenPublicKey(key, checkBlock, &eSz, nBlock, &nSz) != 0
                || nSz != keySz) {
            WLOG(WS_LOG_DEBUG, "%s: %s", loc, "Bad RSA public key");
            ret = WS_RSA_E;
        }
        else if (BigEndianCompare(checkSig, nBlock, keySz) >= 0) {
            WLOG(WS_LOG_DEBUG, "%s: %s", loc, "RSA signature out of range");
            ret = WS_RSA_E;
        }
    }

    /* Expected block: 0x00 0x01 || 0xFF pad || 0x00 || DigestInfo. */
    if (ret == WS_SUCCESS) {
        word32 padSz = keySz - encDigestSz - 3;
        word32 idx = 0;

        encBlock[idx++] = 0x00;
        encBlock[idx++] = 0x01;
        WMEMSET(encBlock + idx, 0xFF, padSz);
        idx += padSz;
        encBlock[idx++] = 0x00;
        WMEMCPY(encBlock + idx, encDigest, encDigestSz);
    }

    /* RFC 8332 section 3: compare whole blocks, don't parse. */
    if (ret == WS_SUCCESS) {
        word32 checkBlockSz = keySz;
        int rsaRet;

        rsaRet = wc_RsaFunction(checkSig, keySz, checkBlock, &checkBlockSz,
                RSA_PUBLIC_ENCRYPT, key, NULL);

        if (rsaRet != 0 || checkBlockSz != keySz
                || WS_CONSTANTCOMPARE(checkBlock, encBlock, keySz) != 0) {
            WLOG(WS_LOG_DEBUG, "%s: %s", loc, "Bad RSA Verify");
            ret = WS_RSA_E;
        }
    }

    if (scratch)
        WFREE(scratch, heap, DYNTYPE_TEMP);
    WOLFSSH_UNUSED(loc); /* Unused when WLOG is not defined */
    return ret;
}


#ifndef RSA_LOW_MEM
/*
 * For the given RSA key, calculate d mod(p-1) and d mod(q-1).
 * wolfCrypt's RSA code expects them, but OpenSSH format keys and
 * agent keys don't carry them.
 */
int wolfSSH_CalcRsaDX(RsaKey* key)
{
    mp_int m;
    int ret;

    ret = mp_init(&m);
    if (ret == MP_OKAY) {
        ret = mp_sub_d(&key->p, 1, &m);
        if (ret == MP_OKAY)
            ret = mp_mod(&key->d, &m, &key->dP);
        if (ret == MP_OKAY)
            ret = mp_sub_d(&key->q, 1, &m);
        if (ret == MP_OKAY)
            ret = mp_mod(&key->d, &m, &key->dQ);
        mp_forcezero(&m);
    }

    return ret;
}
#endif

#endif /* WOLFSSH_NO_RSA */


/* KeyAgreeDh_server
 * hashId - wolfCrypt hash type ID used
 * f - out: our KEX value f to send to the peer
 * fSz - in: size of f, out: bytes written to f
 */
static int KeyAgreeDh_server(WOLFSSH* ssh, byte hashId, byte* f, word32* fSz)
#ifndef WOLFSSH_NO_DH
{
    int ret = WS_SUCCESS;
    byte *y_ptr = NULL;
    const byte* primeGroup = NULL;
    const byte* generator = NULL;
    word32 ySz = MAX_KEX_KEY_SZ;
    word32 primeGroupSz = 0;
    word32 generatorSz = 0;
    #ifdef WOLFSSH_SMALL_STACK
    DhKey *privKey = (DhKey*)WMALLOC(sizeof(DhKey), ssh->ctx->heap,
            DYNTYPE_PRIVKEY);
    y_ptr = (byte*)WMALLOC(ySz, ssh->ctx->heap, DYNTYPE_PRIVKEY);
    if (privKey == NULL || y_ptr == NULL)
        ret = WS_MEMORY_E;
    #else
    DhKey privKey[1];
    byte y_s[MAX_KEX_KEY_SZ] = {0};
    y_ptr = y_s;
    #endif

    WLOG(WS_LOG_DEBUG, "Entering KeyAgreeDh_server()");
    WOLFSSH_UNUSED(hashId);

    if (ret == WS_SUCCESS) {
        int keyInited = 0;

        ret = GetDHPrimeGroup(ssh, &primeGroup,
            &primeGroupSz, &generator, &generatorSz);

        if (ret == WS_SUCCESS) {
            ssh->primeGroupSz = primeGroupSz;
            ret = wc_InitDhKey(privKey);
            if (ret == 0)
                keyInited = 1;
        }
        if (ret == 0)
            ret = wc_DhSetKey(privKey, primeGroup, primeGroupSz,
                    generator, generatorSz);
        if (ret == 0) {
            PRIVATE_KEY_UNLOCK();
            ret = wc_DhGenerateKeyPair(privKey, ssh->rng,
                    y_ptr, &ySz, f, fSz);
            PRIVATE_KEY_LOCK();
        }
        /* Reject a peer public value outside the safe range [2, p-2] before
         * key agreement, independent of the linked wolfSSL's own check.
         * e is an mpint, so a set top bit makes it negative (RFC 4251
         * section 5). */
        if (ret == 0) {
            if (ssh->handshake->eSz > 0
                    && (ssh->handshake->e[0] & 0x80) != 0)
                ret = WS_PARSE_E;
            else
                ret = wc_DhCheckPubKey(privKey, ssh->handshake->e,
                        ssh->handshake->eSz);
            if (ret != 0) {
                /* Peer-driven reject; log at DEBUG like other peer-input
                 * rejections so a remote peer cannot flood the error log. */
                WLOG(WS_LOG_DEBUG,
                        "Peer DH public key out of range, %d", ret);
                ret = WS_CRYPTO_FAILED;
            }
        }
        if (ret == 0) {
            PRIVATE_KEY_UNLOCK();
            ret = wc_DhAgree(privKey, ssh->k, &ssh->kSz, y_ptr, ySz,
                    ssh->handshake->e, ssh->handshake->eSz);
            PRIVATE_KEY_LOCK();
        }
        WS_FORCEZERO(y_ptr, ySz);
        if (keyInited)
            wc_FreeDhKey(privKey);
    }
    #ifdef WOLFSSH_SMALL_STACK
    if (y_ptr)
        WFREE(y_ptr, ssh->ctx->heap, DYNTYPE_PRIVKEY);
    if (privKey) {
        WFREE(privKey, ssh->ctx->heap, DYNTYPE_PRIVKEY);
    }
    #endif
    WLOG(WS_LOG_DEBUG, "Leaving KeyAgreeDh_server(), ret = %d", ret);
    return ret;
}
#else /* WOLFSSH_NO_DH */
{
    WOLFSSH_UNUSED(ssh);
    WOLFSSH_UNUSED(hashId);
    WOLFSSH_UNUSED(f);
    WOLFSSH_UNUSED(fSz);
    return WS_INVALID_ALGO_ID;
}
#endif /* WOLFSSH_NO_DH */


/* KeyAgreeEcdh_server
 * hashId - wolfCrypt hash type ID used
 * f - out: our KEX value f to send to the peer
 * fSz - in: size of f, out: bytes written to f
 */
static int KeyAgreeEcdh_server(WOLFSSH* ssh, byte hashId, byte* f, word32* fSz)
#ifndef WOLFSSH_NO_ECDH
{
    int ret = WS_SUCCESS;
    void* heap = ssh->ctx->heap;
#ifdef WOLFSSH_SMALL_STACK
    ecc_key *pubKey = NULL, *privKey = NULL;
    pubKey = (ecc_key*)WMALLOC(sizeof(ecc_key), heap,
            DYNTYPE_PUBKEY);
    privKey = (ecc_key*)WMALLOC(sizeof(ecc_key), heap,
            DYNTYPE_PRIVKEY);
    if (pubKey == NULL || privKey == NULL) {
        ret = WS_MEMORY_E;
    }
#else
    ecc_key pubKey[1];
    ecc_key privKey[1];
#endif
    int primeId;
    int pubKeyInited = 0;
    int privKeyInited = 0;

    WLOG(WS_LOG_DEBUG, "Entering KeyAgreeEcdh_server()");
    WOLFSSH_UNUSED(hashId);

    primeId  = wcPrimeForId(ssh->handshake->kexId);
    if (primeId == ECC_CURVE_INVALID)
        ret = WS_INVALID_PRIME_CURVE;

    if (ret == 0) {
        ret = wc_ecc_init_ex(pubKey, heap, INVALID_DEVID);
        if (ret == 0)
            pubKeyInited = 1;
    }
    if (ret == 0) {
        ret = wc_ecc_init_ex(privKey, heap, INVALID_DEVID);
        if (ret == 0)
            privKeyInited = 1;
    }
#ifdef HAVE_WC_ECC_SET_RNG
    if (ret == 0)
        ret = wc_ecc_set_rng(privKey, ssh->rng);
#endif

    if (ret == 0)
        ret = EccCheckPeerKey(pubKey, ssh->handshake->e,
                              ssh->handshake->eSz, primeId, ssh->rng);

    if (ret == 0)
        ret = wc_ecc_make_key_ex(ssh->rng,
                             wc_ecc_get_curve_size_from_id(primeId),
                             privKey, primeId);
    if (ret == 0) {
        PRIVATE_KEY_UNLOCK();
        ret = wc_ecc_export_x963(privKey, f, fSz);
        PRIVATE_KEY_LOCK();
    }
    if (ret == 0) {
        PRIVATE_KEY_UNLOCK();
        ret = wc_ecc_shared_secret(privKey, pubKey,
                                   ssh->k, &ssh->kSz);
        PRIVATE_KEY_LOCK();
    }
    if (privKeyInited)
        wc_ecc_free(privKey);
    if (pubKeyInited)
        wc_ecc_free(pubKey);
#ifdef WOLFSSH_SMALL_STACK
    WFREE(pubKey, heap, DYNTYPE_PUBKEY);
    WFREE(privKey, heap, DYNTYPE_PRIVKEY);
    pubKey  = NULL;
    privKey = NULL;
#endif
    WLOG(WS_LOG_DEBUG, "Leaving KeyAgreeEcdh_server(), ret = %d", ret);
    return ret;
}
#else /* WOLFSSH_NO_ECDH */
{
    WOLFSSH_UNUSED(ssh);
    WOLFSSH_UNUSED(hashId);
    WOLFSSH_UNUSED(f);
    WOLFSSH_UNUSED(fSz);
    return WS_INVALID_ALGO_ID;
}
#endif /* WOLFSSH_NO_ECDH */


/* KeyAgreeCurve25519_server
 * hashId - wolfCrypt hash type ID used
 * f - out: our KEX value f to send to the peer
 * fSz - in: size of f, out: bytes written to f
 */
static int KeyAgreeCurve25519_server(WOLFSSH* ssh, byte hashId,
        byte* f, word32* fSz)
#ifndef WOLFSSH_NO_CURVE25519_SHA256
{
    int ret = WS_SUCCESS;
    void* heap = ssh->ctx->heap;
#ifdef WOLFSSH_SMALL_STACK
    curve25519_key *pubKey = NULL, *privKey = NULL;
    pubKey = (curve25519_key*)WMALLOC(sizeof(curve25519_key),
            heap, DYNTYPE_PUBKEY);
    privKey = (curve25519_key*)WMALLOC(sizeof(curve25519_key),
            heap, DYNTYPE_PRIVKEY);
    if (pubKey == NULL || privKey == NULL) {
        ret = WS_MEMORY_E;
    }
#else
    curve25519_key pubKey[1], privKey[1];
#endif
    int pubKeyInited = 0;
    int privKeyInited = 0;

    WLOG(WS_LOG_DEBUG, "Entering KeyAgreeCurve25519_server()");
    WOLFSSH_UNUSED(hashId);

    if (ret == 0) {
        ret = wc_curve25519_init_ex(pubKey, heap, INVALID_DEVID);
        if (ret == 0)
            pubKeyInited = 1;
    }
    if (ret == 0) {
        ret = wc_curve25519_init_ex(privKey, heap, INVALID_DEVID);
        if (ret == 0)
            privKeyInited = 1;
    }
    if (ret == 0)
        ret = wc_curve25519_check_public(ssh->handshake->e,
                ssh->handshake->eSz, EC25519_LITTLE_ENDIAN);
    if (ret == 0)
        ret = wc_curve25519_import_public_ex(
                ssh->handshake->e, ssh->handshake->eSz,
                pubKey, EC25519_LITTLE_ENDIAN);

    if (ret == 0)
        ret = wc_curve25519_make_key(ssh->rng, CURVE25519_KEYSIZE, privKey);

    if (ret == 0) {
        PRIVATE_KEY_UNLOCK();
        ret = wc_curve25519_export_public_ex(privKey,
                f, fSz, EC25519_LITTLE_ENDIAN);
        PRIVATE_KEY_LOCK();
    }

    if (ret == 0) {
        PRIVATE_KEY_UNLOCK();
        ret = wc_curve25519_shared_secret_ex(privKey, pubKey,
                  ssh->k, &ssh->kSz, EC25519_LITTLE_ENDIAN);
        PRIVATE_KEY_LOCK();
        if (ret == 0)
            ret = CheckCurve25519SharedSecret(ssh->k, ssh->kSz);
    }
    if (privKeyInited)
        wc_curve25519_free(privKey);
    if (pubKeyInited)
        wc_curve25519_free(pubKey);
#ifdef WOLFSSH_SMALL_STACK
    WFREE(pubKey, heap, DYNTYPE_PUBKEY);
    WFREE(privKey, heap, DYNTYPE_PRIVKEY);
    pubKey  = NULL;
    privKey = NULL;
#endif
    WLOG(WS_LOG_DEBUG, "Leaving KeyAgreeCurve25519_server(), ret = %d", ret);
    return ret;
}
#else /* WOLFSSH_NO_CURVE25519_SHA256 */
{
    WOLFSSH_UNUSED(ssh);
    WOLFSSH_UNUSED(hashId);
    WOLFSSH_UNUSED(f);
    WOLFSSH_UNUSED(fSz);
    return WS_INVALID_ALGO_ID;
}
#endif /* WOLFSSH_NO_CURVE25519_SHA256 */


/* KeyAgreeSntrup761X25519_server
 * hashId - wolfCrypt hash type ID used
 * f - out: our KEX value Q_S to send to the peer
 * fSz - in: size of f, out: bytes written to f
 */
static int KeyAgreeSntrup761X25519_server(WOLFSSH* ssh, byte hashId,
        byte* f, word32* fSz)
#ifndef WOLFSSH_NO_SNTRUP761X25519_SHA512
{
    int ret = WS_SUCCESS;
    int pubInited = 0, privInited = 0;
    word32 sz;
    void* heap = ssh->ctx->heap;
    const byte* peerX25519 = ssh->handshake->e + WS_SNTRUP761_PUBLIC_KEY_SIZE;
    curve25519_key* pub = NULL;
    curve25519_key* priv = NULL;
#ifndef WOLFSSH_SMALL_STACK
    curve25519_key keys[2];
#endif

    WLOG(WS_LOG_DEBUG, "Entering KeyAgreeSntrup761X25519_server()");

    /* RFC 9941 sec. 3: abort on a Q_C of any other length. */
    if (ssh->handshake->eSz != SNTRUP761X25519_QC_SZ) {
        WLOG(WS_LOG_DEBUG, "Bad sntrup761x25519 Q_C size %u",
                ssh->handshake->eSz);
        ret = WS_CRYPTO_FAILED;
    }
    if (ret == WS_SUCCESS
            && (*fSz < SNTRUP761X25519_QS_SZ
                || ssh->kSz < SNTRUP761X25519_K_SZ)) {
        ret = WS_BUFFER_E;
    }

    if (ret == WS_SUCCESS) {
    #ifdef WOLFSSH_SMALL_STACK
        pub = (curve25519_key*)WMALLOC(sizeof(curve25519_key),
                heap, DYNTYPE_PUBKEY);
        priv = (curve25519_key*)WMALLOC(sizeof(curve25519_key),
                heap, DYNTYPE_PRIVKEY);
        if (pub == NULL || priv == NULL)
            ret = WS_MEMORY_E;
    #else
        pub = &keys[0];
        priv = &keys[1];
    #endif
    }
    if (ret == WS_SUCCESS) {
        ret = wc_curve25519_init_ex(pub, heap, INVALID_DEVID);
        if (ret == 0)
            pubInited = 1;
    }
    if (ret == 0) {
        ret = wc_curve25519_init_ex(priv, heap, INVALID_DEVID);
        if (ret == 0)
            privInited = 1;
    }
    if (ret == 0) {
        ret = wc_curve25519_check_public(peerX25519, CURVE25519_KEYSIZE,
                EC25519_LITTLE_ENDIAN);
        if (ret == 0)
            ret = wc_curve25519_import_public_ex(peerX25519,
                    CURVE25519_KEYSIZE, pub, EC25519_LITTLE_ENDIAN);
        if (ret != 0) {
            WLOG(WS_LOG_DEBUG, "Bad sntrup761x25519 X25519 key, %d", ret);
            ret = WS_CRYPTO_FAILED;
        }
    }
    /* k = KEM secret || X25519 secret */
    if (ret == 0) {
        ret = wsSntrup761_Encapsulate(f, ssh->k, ssh->handshake->e,
                ssh->rng, heap);
    }
    if (ret == 0) {
        ret = wc_curve25519_make_key(ssh->rng, CURVE25519_KEYSIZE, priv);
    }
    if (ret == 0) {
        sz = CURVE25519_KEYSIZE;
        PRIVATE_KEY_UNLOCK();
        ret = wc_curve25519_export_public_ex(priv,
                f + WS_SNTRUP761_CIPHERTEXT_SIZE, &sz, EC25519_LITTLE_ENDIAN);
        PRIVATE_KEY_LOCK();
    }
    if (ret == 0) {
        sz = CURVE25519_KEYSIZE;
        PRIVATE_KEY_UNLOCK();
        ret = wc_curve25519_shared_secret_ex(priv, pub,
                ssh->k + WS_SNTRUP761_SHARED_SECRET_SIZE, &sz,
                EC25519_LITTLE_ENDIAN);
        PRIVATE_KEY_LOCK();
        if (ret == 0) {
            ret = CheckCurve25519SharedSecret(
                    ssh->k + WS_SNTRUP761_SHARED_SECRET_SIZE, sz);
        }
    }
    if (ret == 0) {
        ssh->kSz = SNTRUP761X25519_K_SZ;
        ret = HashSntrup761X25519Secret(ssh, hashId);
    }

    if (ret == WS_SUCCESS) {
        *fSz = SNTRUP761X25519_QS_SZ;
    }
    else {
        WLOG(IsLocalCryptoFault(ret) ? WS_LOG_ERROR : WS_LOG_DEBUG,
                "Gen sntrup761x25519 shared secret failed, %d", ret);
        if (ret != WS_MEMORY_E && ret != WS_BUFFER_E)
            ret = WS_CRYPTO_FAILED;
        WS_FORCEZERO(ssh->k, ssh->kSz);
        ssh->kSz = 0;
        *fSz = 0;
    }

    if (privInited)
        wc_curve25519_free(priv);
    if (pubInited)
        wc_curve25519_free(pub);
#ifdef WOLFSSH_SMALL_STACK
    if (pub != NULL)
        WFREE(pub, heap, DYNTYPE_PUBKEY);
    if (priv != NULL)
        WFREE(priv, heap, DYNTYPE_PRIVKEY);
#endif

    WLOG(WS_LOG_DEBUG, "Leaving KeyAgreeSntrup761X25519_server(), ret = %d",
            ret);
    return ret;
}
#else /* WOLFSSH_NO_SNTRUP761X25519_SHA512 */
{
    WOLFSSH_UNUSED(ssh);
    WOLFSSH_UNUSED(hashId);
    WOLFSSH_UNUSED(f);
    WOLFSSH_UNUSED(fSz);
    return WS_INVALID_ALGO_ID;
}
#endif /* WOLFSSH_NO_SNTRUP761X25519_SHA512 */


/* KeyAgreeEcdhMlKem_server
 * hashId - wolfCrypt hash type ID used
 * f - out: our KEX value f to send to the peer
 * fSz - in: size of f, out: bytes written to f
 *
 * This is a hybrid KEM. In this case, I need to generate my ECC
 * keypair, send the public one, use the private one to generate
 * the shared secret, use the post-quantum public key to
 * generate and encapsulate the shared secret and send the
 * ciphertext.
 */
static int KeyAgreeEcdhMlKem_server(WOLFSSH* ssh, byte hashId,
        byte* f, word32* fSz)
#if !defined(WOLFSSH_NO_NISTP256_MLKEM768_SHA256) || \
    !defined(WOLFSSH_NO_NISTP384_MLKEM1024_SHA384) || \
    !defined(WOLFSSH_NO_CURVE25519_MLKEM768_SHA256)
{
    int ret = WS_SUCCESS;
    byte sharedSecretHashSz = 0;
    byte *sharedSecretHash = NULL;
    MlKemKey kem;
    word32 length_publickey = 0;
    word32 length_ciphertext = 0;
    word32 length_sharedsecret = 0;
    int mlKemType = WC_ML_KEM_768;
    byte kexId = ssh->handshake->kexId;

    WMEMSET(&kem, 0, sizeof(kem));
#if !defined(WOLFSSH_NO_NISTP256_MLKEM768_SHA256) || \
    !defined(WOLFSSH_NO_NISTP384_MLKEM1024_SHA384)
    ecc_key* pubKey = NULL;
    ecc_key* privKey = NULL;
    int pubKeyInited = 0;
    int privKeyInited = 0;
    int primeId;
    #ifndef WOLFSSH_SMALL_STACK
        ecc_key eccKeys[2];
    #endif
#endif
#ifndef WOLFSSH_NO_CURVE25519_MLKEM768_SHA256
    curve25519_key* x25519PubKey = NULL;
    curve25519_key* x25519PrivKey = NULL;
    int x25519PubKeyInited = 0;
    int x25519PrivKeyInited = 0;
    #ifndef WOLFSSH_SMALL_STACK
        curve25519_key x25519Keys[2];
    #endif
#endif

    WLOG(WS_LOG_DEBUG, "Entering KeyAgreeEcdhMlKem_server()");

    /* Determine ML-KEM type based on kexId */
#ifndef WOLFSSH_NO_NISTP384_MLKEM1024_SHA384
    if (kexId == ID_NISTP384_MLKEM1024_SHA384) {
        mlKemType = WC_ML_KEM_1024;
    }
#endif

    if (ret == 0) {
        ret = wc_MlKemKey_Init(&kem, mlKemType, ssh->ctx->heap,
                               INVALID_DEVID);
    }

    if (ret == 0) {
        ret = wc_MlKemKey_CipherTextSize(&kem, &length_ciphertext);
    }

    if (ret == 0) {
        ret = wc_MlKemKey_SharedSecretSize(&kem, &length_sharedsecret);
    }

    if (ret == 0) {
        ret = wc_MlKemKey_PublicKeySize(&kem, &length_publickey);
    }

    if ((ret == 0) && (ssh->handshake->eSz <= length_publickey)) {
        ret = WS_BUFFER_E;
    }

    if (ret == 0) {
        ret = wc_MlKemKey_DecodePublicKey(&kem, ssh->handshake->e,
                                          length_publickey);
    }

    if (ret == 0) {
        ret = wc_MlKemKey_Encapsulate(&kem, f, ssh->k, ssh->rng);
    }

    if (ret == 0) {
        *fSz -= length_ciphertext;
        ssh->kSz -= length_sharedsecret;
    }
    else {
        ret = WS_PUBKEY_REJECTED_E;
        WLOG(WS_LOG_ERROR,
             "Generate ECC and ML-KEM (encap) shared secret failed, %d", ret);
        *fSz = 0;
        ssh->kSz = 0;
    }

    wc_MlKemKey_Free(&kem);

#ifndef WOLFSSH_NO_CURVE25519_MLKEM768_SHA256
    if (kexId == ID_CURVE25519_MLKEM768_SHA256) {
        /* Handle Curve25519 variant */
    #ifdef WOLFSSH_SMALL_STACK
        x25519PubKey = (curve25519_key*)WMALLOC(sizeof(curve25519_key),
                ssh->ctx->heap, DYNTYPE_PUBKEY);
        x25519PrivKey = (curve25519_key*)WMALLOC(sizeof(curve25519_key),
                ssh->ctx->heap, DYNTYPE_PRIVKEY);
        if (x25519PubKey == NULL || x25519PrivKey == NULL) {
            ret = WS_MEMORY_E;
        }
    #else
        x25519PubKey = &x25519Keys[0];
        x25519PrivKey = &x25519Keys[1];
    #endif

        if (ret == 0) {
            ret = wc_curve25519_init(x25519PubKey);
            if (ret == 0)
                x25519PubKeyInited = 1;
        }
        if (ret == 0) {
            ret = wc_curve25519_init(x25519PrivKey);
            if (ret == 0)
                x25519PrivKeyInited = 1;
        }
        if (ret == 0) {
            ret = wc_curve25519_check_public(
                ssh->handshake->e + length_publickey,
                ssh->handshake->eSz - length_publickey,
                EC25519_LITTLE_ENDIAN);
        }
        if (ret == 0) {
            ret = wc_curve25519_import_public_ex(
                ssh->handshake->e + length_publickey,
                ssh->handshake->eSz - length_publickey,
                x25519PubKey, EC25519_LITTLE_ENDIAN);
        }
        if (ret == 0) {
            ret = wc_curve25519_make_key(ssh->rng, CURVE25519_KEYSIZE,
                    x25519PrivKey);
        }
        if (ret == 0) {
            word32 pubKeySz = CURVE25519_KEYSIZE;
            PRIVATE_KEY_UNLOCK();
            ret = wc_curve25519_export_public_ex(x25519PrivKey,
                    f + length_ciphertext, &pubKeySz, EC25519_LITTLE_ENDIAN);
            PRIVATE_KEY_LOCK();
            *fSz = length_ciphertext + pubKeySz;
        }
        if (ret == 0) {
            word32 tmp_kSz = ssh->kSz;
            PRIVATE_KEY_UNLOCK();
            ret = wc_curve25519_shared_secret_ex(x25519PrivKey, x25519PubKey,
                    ssh->k + length_sharedsecret, &tmp_kSz,
                    EC25519_LITTLE_ENDIAN);
            PRIVATE_KEY_LOCK();
            ssh->kSz = length_sharedsecret + tmp_kSz;
            if (ret == 0) {
                ret = CheckCurve25519SharedSecret(
                        ssh->k + length_sharedsecret, tmp_kSz);
            }
        }
        if (x25519PrivKeyInited)
            wc_curve25519_free(x25519PrivKey);
        if (x25519PubKeyInited)
            wc_curve25519_free(x25519PubKey);
    #ifdef WOLFSSH_SMALL_STACK
        if (x25519PubKey)
            WFREE(x25519PubKey, ssh->ctx->heap, DYNTYPE_PUBKEY);
        if (x25519PrivKey)
            WFREE(x25519PrivKey, ssh->ctx->heap, DYNTYPE_PRIVKEY);
    #endif
    }
    else
#endif /* WOLFSSH_NO_CURVE25519_MLKEM768_SHA256 */
    {
#if !defined(WOLFSSH_NO_NISTP256_MLKEM768_SHA256) || \
    !defined(WOLFSSH_NO_NISTP384_MLKEM1024_SHA384)
        /* Handle ECC variants (P-256 or P-384) */
    #ifdef WOLFSSH_SMALL_STACK
        pubKey = (ecc_key*)WMALLOC(sizeof(ecc_key),
                ssh->ctx->heap, DYNTYPE_PUBKEY);
        privKey = (ecc_key*)WMALLOC(sizeof(ecc_key),
                ssh->ctx->heap, DYNTYPE_PRIVKEY);
        if (pubKey == NULL || privKey == NULL) {
            ret = WS_MEMORY_E;
        }
    #else
        pubKey = &eccKeys[0];
        privKey = &eccKeys[1];
    #endif

        if (ret == 0) {
            XMEMSET(pubKey, 0, sizeof(*pubKey));
            XMEMSET(privKey, 0, sizeof(*privKey));

            primeId = wcPrimeForId(ssh->handshake->kexId);
            if (primeId == ECC_CURVE_INVALID)
                ret = WS_INVALID_PRIME_CURVE;
        }

        if (ret == 0) {
            ret = wc_ecc_init_ex(pubKey, ssh->ctx->heap, INVALID_DEVID);
            if (ret == 0)
                pubKeyInited = 1;
        }
        if (ret == 0) {
            ret = wc_ecc_init_ex(privKey, ssh->ctx->heap, INVALID_DEVID);
            if (ret == 0)
                privKeyInited = 1;
        }
    #ifdef HAVE_WC_ECC_SET_RNG
        if (ret == 0) {
            ret = wc_ecc_set_rng(privKey, ssh->rng);
        }
    #endif
        /* Import and validate the peer ECC point via the shared helper, the
         * same path the plain KeyAgreeEcdh_server uses, so the off-curve
         * rejection cannot diverge between the plain and hybrid code. The ECC
         * point sits after the ML-KEM public key in e. */
        if (ret == 0) {
            ret = EccCheckPeerKey(pubKey,
                ssh->handshake->e + length_publickey,
                ssh->handshake->eSz - length_publickey,
                primeId, ssh->rng);
        }
        if (ret == 0) {
            ret = wc_ecc_make_key_ex(ssh->rng,
                      wc_ecc_get_curve_size_from_id(primeId),
                      privKey, primeId);
        }
        if (ret == 0) {
            PRIVATE_KEY_UNLOCK();
            ret = wc_ecc_export_x963(privKey, f + length_ciphertext, fSz);
            PRIVATE_KEY_LOCK();
            *fSz += length_ciphertext;
        }
        if (ret == 0) {
            word32 tmp_kSz = ssh->kSz;
            PRIVATE_KEY_UNLOCK();
            ret = wc_ecc_shared_secret(privKey, pubKey,
                      ssh->k + length_sharedsecret, &tmp_kSz);
            PRIVATE_KEY_LOCK();
            ssh->kSz = length_sharedsecret + tmp_kSz;
        }
        if (privKeyInited)
            wc_ecc_free(privKey);
        if (pubKeyInited)
            wc_ecc_free(pubKey);
    #ifdef WOLFSSH_SMALL_STACK
        if (pubKey)
            WFREE(pubKey, ssh->ctx->heap, DYNTYPE_PUBKEY);
        if (privKey)
            WFREE(privKey, ssh->ctx->heap, DYNTYPE_PRIVKEY);
    #endif
#endif /* !WOLFSSH_NO_NISTP256_MLKEM768_SHA256 || !WOLFSSH_NO_NISTP384_MLKEM1024_SHA384 */
    }

    /* Replace the concatenated shared secrets with the hash. That
     * will become the new shared secret.*/
    if (ret == 0) {
        int digestSz;

        digestSz = wc_HashGetDigestSize((enum wc_HashType)hashId);
        if (digestSz <= 0) {
            ret = WS_INVALID_ALGO_ID;
        }
        else {
            sharedSecretHashSz = (byte)digestSz;
            sharedSecretHash = (byte *)WMALLOC(sharedSecretHashSz,
                    ssh->ctx->heap, DYNTYPE_PRIVKEY);
            if (sharedSecretHash == NULL) {
                ret = WS_MEMORY_E;
            }
        }
    }
    if (ret == 0) {
        ret = wc_Hash((enum wc_HashType)hashId, ssh->k, ssh->kSz,
                      sharedSecretHash, sharedSecretHashSz);
    }
    if (ret == 0) {
        XMEMCPY(ssh->k, sharedSecretHash, sharedSecretHashSz);
        ssh->kSz = sharedSecretHashSz;
    }

    if (sharedSecretHash) {
        WS_FORCEZERO(sharedSecretHash, sharedSecretHashSz);
        WFREE(sharedSecretHash, ssh->ctx->heap, DYNTYPE_PRIVKEY);
    }

    WLOG(WS_LOG_DEBUG, "Leaving KeyAgreeEcdhMlKem_server(), ret = %d", ret);
    return ret;
}
#else /* All ML-KEM variants disabled */
{
    WOLFSSH_UNUSED(ssh);
    WOLFSSH_UNUSED(hashId);
    WOLFSSH_UNUSED(f);
    WOLFSSH_UNUSED(fSz);
    return WS_INVALID_ALGO_ID;
}
#endif /* ML-KEM variants */


#ifdef WOLFSSH_WINDOWS_CERT_STORE
/* Every caller of these helpers sits in an RSA- or ECDSA-only region, so
 * guard them the same way to avoid unused-static warnings on a build with
 * both disabled (a degenerate combination the store loader rejects). */
#if !defined(WOLFSSH_NO_RSA) || !defined(WOLFSSH_NO_ECDSA)
/* Extract DER-encoded public key from a DER certificate.
 * Caller must WFREE(*outDer, heap, DYNTYPE_PUBKEY) on success.
 * Returns WS_SUCCESS on success, otherwise a WS_ error code. */
static int ExtractPubKeyDerFromCert(const byte* certDer, word32 certDerSz,
        byte** outDer, word32* outDerSz, void* heap)
{
    struct DecodedCert* dCert = NULL;
    byte* pubKeyDer = NULL;
    word32 pubKeyDerSz = 0;
    int ret = 0;

    if (certDer == NULL || certDerSz == 0 || outDer == NULL ||
            outDerSz == NULL) {
        return WS_BAD_ARGUMENT;
    }

    /* Heap-allocate unconditionally; DecodedCert is several KB and this is
     * called on an already deep KEX path. */
    dCert = (struct DecodedCert*)WMALLOC(sizeof(struct DecodedCert),
            heap, DYNTYPE_CERT);
    if (dCert == NULL) {
        return WS_MEMORY_E;
    }

    wc_InitDecodedCert(dCert, certDer, certDerSz, heap);
    ret = wc_ParseCert(dCert, CERT_TYPE, NO_VERIFY, NULL);
    if (ret == 0) {
        ret = wc_GetPubKeyDerFromCert(dCert, NULL, &pubKeyDerSz);
        if (ret == WC_NO_ERR_TRACE(LENGTH_ONLY_E) && pubKeyDerSz > 0) {
            ret = 0;
            pubKeyDer = (byte*)WMALLOC(pubKeyDerSz, heap, DYNTYPE_PUBKEY);
            if (pubKeyDer == NULL)
                ret = WS_MEMORY_E;
        }
        else {
            /* The sizing call must report LENGTH_ONLY_E and a non-zero
             * size; anything else is an error, so the copy call below can
             * never run with a NULL destination. */
            if (ret >= 0)
                ret = WS_CRYPTO_FAILED;
        }
    }
    if (ret == 0)
        ret = wc_GetPubKeyDerFromCert(dCert, pubKeyDer, &pubKeyDerSz);
    wc_FreeDecodedCert(dCert);
    WFREE(dCert, heap, DYNTYPE_CERT);

    if (ret == 0) {
        *outDer = pubKeyDer;
        *outDerSz = pubKeyDerSz;
        ret = WS_SUCCESS;
    }
    else {
        if (pubKeyDer != NULL)
            WFREE(pubKeyDer, heap, DYNTYPE_PUBKEY);
        /* Keep wolfCrypt codes out of the wolfSSH error space. */
        if (ret != WS_MEMORY_E)
            ret = WS_CRYPTO_FAILED;
    }

    return ret;
}


/* Map a public key algorithm ID to the base key format ID stored in a
 * private key slot's publicKeyFmt. The RSA signature variants and the
 * X509 form collapse to ID_SSH_RSA, and the X509 ECDSA forms collapse to
 * the matching plain curve ID. */
static byte CertStoreBaseKeyId(byte id)
{
    byte baseId;

    baseId = id;
    switch (id) {
        case ID_RSA_SHA2_256:
        case ID_RSA_SHA2_512:
        case ID_X509V3_SSH_RSA:
            baseId = ID_SSH_RSA;
            break;
        case ID_X509V3_ECDSA_SHA2_NISTP256:
            baseId = ID_ECDSA_SHA2_NISTP256;
            break;
        case ID_X509V3_ECDSA_SHA2_NISTP384:
            baseId = ID_ECDSA_SHA2_NISTP384;
            break;
        case ID_X509V3_ECDSA_SHA2_NISTP521:
            baseId = ID_ECDSA_SHA2_NISTP521;
            break;
    }

    return baseId;
}


#ifdef WOLFSSH_CERTS
/* Resolve the cert-store slot to sign a client user-auth request with. The
 * slot must match the key type of the public key algorithm keyId AND hold
 * the exact certificate being offered, so a credential the application
 * supplied itself is never silently signed with a store key, and several
 * slots sharing a base key type do not shadow one another. Returns NULL
 * when the request is not a cert-store request, in which case the caller
 * falls back to the in-memory key. */
static const WOLFSSH_PVT_KEY* FindCertStoreAuthKey(const WOLFSSH_CTX* ctx,
        byte keyId, const byte* cert, word32 certSz)
{
    const WOLFSSH_PVT_KEY* pvtKey;
    byte baseId;
    word32 i;

    if (ctx == NULL || cert == NULL || certSz == 0) {
        return NULL;
    }

    /* Prefer the slot registered under the exact algorithm id: the store
     * loader registers the same certificate under both the plain and x509v3
     * ids, so a base-id match alone cannot tell those two slots apart. */
    for (i = 0; i < ctx->privateKeyCount && i < WOLFSSH_MAX_PVT_KEYS; i++) {
        pvtKey = &ctx->privateKey[i];
        if (IsCertStoreKey(pvtKey) && pvtKey->publicKeyFmt == keyId &&
                pvtKey->cert != NULL && pvtKey->certSz == certSz &&
                WMEMCMP(pvtKey->cert, cert, certSz) == 0) {
            return pvtKey;
        }
    }

    /* Base-id fallback pass. Currently unreachable: every caller passes a
     * keyId from NameToId() of the declared x509v3 name, and the loader
     * registers the certificate under that exact id too, so any slot this
     * pass could match already matched above. Kept as future-proofing for
     * signature-variant ids (e.g. ID_RSA_SHA2_256 resolving to the
     * ID_SSH_RSA slot) if a caller ever passes one. */
    baseId = CertStoreBaseKeyId(keyId);
    for (i = 0; i < ctx->privateKeyCount && i < WOLFSSH_MAX_PVT_KEYS; i++) {
        pvtKey = &ctx->privateKey[i];
        if (IsCertStoreKey(pvtKey) &&
                CertStoreBaseKeyId(pvtKey->publicKeyFmt) == baseId &&
                pvtKey->cert != NULL && pvtKey->certSz == certSz &&
                WMEMCMP(pvtKey->cert, cert, certSz) == 0) {
            return pvtKey;
        }
    }

    return NULL;
}
#endif /* WOLFSSH_CERTS */


#ifndef WOLFSSH_NO_ECDSA
/* Field size in bytes of the curve behind an ECDSA key id, 0 when the id
 * is not an ECDSA type. */
static word32 CertStoreCurveSzForId(byte id)
{
    switch (CertStoreBaseKeyId(id)) {
        case ID_ECDSA_SHA2_NISTP256:
            return 32;
        case ID_ECDSA_SHA2_NISTP384:
            return 48;
        case ID_ECDSA_SHA2_NISTP521:
            return 66;
    }
    return 0;
}


/* Convert an ECDSA signature from NCryptSignHash, which is raw r||s with
 * each component exactly the curve field size (not DER), into separate
 * minimal mpint components with leading zeros trimmed. curveSz is the
 * expected field size; a blob of any other length (e.g. a DER SEQUENCE
 * from a misbehaving KSP) is rejected rather than split blindly. On input
 * rSz and sSz hold the capacities of r and s; on output they hold the
 * trimmed sizes. */
static int CertStoreEccSigToRs(const byte* sig, word32 sigSz, word32 curveSz,
        byte* r, word32* rSz, byte* s, word32* sSz)
{
    word32 halfSz;
    word32 rOff, sOff;
    int ret;

    halfSz = 0;
    rOff = 0;
    sOff = 0;
    ret = WS_SUCCESS;

    if (curveSz == 0 || sigSz != curveSz * 2) {
        WLOG(WS_LOG_DEBUG, "CertStoreEccSigToRs: Signature size does not "
             "match the curve");
        ret = WS_ECC_E;
    }
    if (ret == WS_SUCCESS) {
        halfSz = curveSz;
        if (halfSz > *rSz || halfSz > *sSz) {
            WLOG(WS_LOG_DEBUG, "CertStoreEccSigToRs: Signature too large");
            ret = WS_ECC_E;
        }
    }
    if (ret == WS_SUCCESS) {
        /* Trim leading zeros so r and s are minimal mpints. */
        while (rOff < halfSz - 1 && sig[rOff] == 0)
            rOff++;
        while (sOff < halfSz - 1 && sig[halfSz + sOff] == 0)
            sOff++;
        WMEMCPY(r, sig + rOff, halfSz - rOff);
        *rSz = halfSz - rOff;
        WMEMCPY(s, sig + halfSz + sOff, halfSz - sOff);
        *sSz = halfSz - sOff;
    }

    return ret;
}


/* Self-verify a cert-store ECDSA signature (raw r and s) against the
 * certificate's public key, shared by the KEX (SignHEcdsa) and user-auth
 * (BuildUserAuthRequestEccCert) signing paths. Returns WS_SUCCESS when the
 * signature verifies, WS_ECC_E when it does not, WS_MEMORY_E on allocation
 * failure. */
static int CertStoreEccSelfVerify(const byte* r, word32 rSz,
        const byte* s, word32 sSz, const byte* digest, word32 digestSz,
        ecc_key* key, void* heap)
{
    byte* derSig;
    word32 derSigSz;
    int verified;
    int ret;
#ifndef WOLFSSH_SMALL_STACK
    byte derSig_s[ECC_MAX_SIG_SIZE];
#endif

    ret = WS_SUCCESS;
    verified = 0;
    WOLFSSH_UNUSED(heap);
#ifdef WOLFSSH_SMALL_STACK
    derSig = (byte*)WMALLOC(ECC_MAX_SIG_SIZE, heap, DYNTYPE_TEMP);
    if (derSig == NULL) {
        ret = WS_MEMORY_E;
    }
#else
    derSig = derSig_s;
#endif

    if (ret == WS_SUCCESS) {
        derSigSz = ECC_MAX_SIG_SIZE;
        ret = wc_ecc_rs_raw_to_sig(r, rSz, s, sSz, derSig, &derSigSz);
        if (ret == 0) {
            ret = wc_ecc_verify_hash(derSig, derSigSz, digest, digestSz,
                    &verified, key);
        }
        if (ret != 0 || verified != 1) {
            WLOG(WS_LOG_DEBUG, "CertStoreEccSelfVerify: Cert store "
                 "signature failed self-verify");
            ret = WS_ECC_E;
        }
        else {
            ret = WS_SUCCESS;
        }
    }
#ifdef WOLFSSH_SMALL_STACK
    if (derSig != NULL)
        WFREE(derSig, heap, DYNTYPE_TEMP);
#endif

    return ret;
}
#endif /* !WOLFSSH_NO_ECDSA */


/* Signing abstraction for MS Certificate Store support
 * This function provides a clean abstraction for signing that can use
 * either traditional keys or keys from the MS Certificate Store.
 * For RSA, expects encoded signature (digest + OID) in the data parameter.
 * For ECDSA, expects raw hash in the data parameter.
 * sigSz is in/out: on input the capacity of sig, which NCryptSignHash uses
 * as the output buffer size; on output the produced signature length.
 */
static int SignWithCertStoreKey(WOLFSSH* ssh,
        const WOLFSSH_PVT_KEY* pvtKey,
        const byte* data, word32 dataSz,
        byte* sig, word32* sigSz)
{
    int ret = WS_SUCCESS;
    PCCERT_CONTEXT pCertContext = NULL;
    HCRYPTPROV_OR_NCRYPT_KEY_HANDLE hCryptProv = 0;
    DWORD dwKeySpec = 0;
    BOOL fCallerFreeProv = FALSE;
    DWORD dwSigLen = 0;
    SECURITY_STATUS nCryptRet = 0;

    WLOG(WS_LOG_DEBUG, "Entering SignWithCertStoreKey()");

    WOLFSSH_UNUSED(ssh);

    if (!IsCertStoreKey(pvtKey)) {
        WLOG(WS_LOG_DEBUG, "SignWithCertStoreKey: Not a cert store key");
        return WS_BAD_ARGUMENT;
    }
    if (sig == NULL || sigSz == NULL || *sigSz == 0) {
        WLOG(WS_LOG_DEBUG, "SignWithCertStoreKey: Bad signature buffer");
        return WS_BAD_ARGUMENT;
    }

    pCertContext = (PCCERT_CONTEXT)pvtKey->certStoreContext;

    /* Get the private key handle from the certificate. Only CNG/NCRYPT keys
     * are supported (targets are Windows 10 and newer); legacy CryptoAPI/CSP
     * keys are rejected here. */
    if (!CryptAcquireCertificatePrivateKey(pCertContext,
            CRYPT_ACQUIRE_ONLY_NCRYPT_KEY_FLAG | CRYPT_ACQUIRE_SILENT_FLAG,
            NULL, &hCryptProv, &dwKeySpec, &fCallerFreeProv)) {
        WLOG(WS_LOG_DEBUG, "SignWithCertStoreKey: Failed to acquire NCRYPT "
                "private key, error: %lu", (unsigned long)GetLastError());
        return WS_CRYPTO_FAILED;
    }

    /* The key is acquired again here, long after CertKeyCanSign() classified
     * it at load time, so make the same check it does before handing the
     * union-typed handle to CNG: a certificate re-enrolled to a legacy CSP in
     * between would otherwise reach NCryptSignHash() as an HCRYPTPROV. */
    if (dwKeySpec != CERT_NCRYPT_KEY_SPEC) {
        WLOG(WS_LOG_DEBUG, "SignWithCertStoreKey: Private key is not a CNG "
                "key, it cannot sign");
        if (fCallerFreeProv) {
            CryptReleaseContext(hCryptProv, 0);
        }
        return WS_CRYPTO_FAILED;
    }

    /* Sign using CNG (Next Generation Crypto API). Only NCRYPT keys reach
     * this point, so dwKeySpec is CERT_NCRYPT_KEY_SPEC here. */
    {
        DWORD cbSignature = *sigSz;

        /* Determine padding and algorithm based on key type */
        if (pvtKey->publicKeyFmt == ID_SSH_RSA ||
            pvtKey->publicKeyFmt == ID_RSA_SHA2_256 ||
            pvtKey->publicKeyFmt == ID_RSA_SHA2_512 ||
            pvtKey->publicKeyFmt == ID_X509V3_SSH_RSA) {
            /* RSA PKCS1 padding.
             * The caller (SignHRsa) passes a DER-encoded DigestInfo
             * (OID + hash) via wc_EncodeSignature(). Setting pszAlgId
             * to NULL tells NCryptSignHash that the data is already a
             * complete DigestInfo and should be placed directly into
             * the PKCS#1 v1.5 block without further wrapping.
             * If pszAlgId were non-NULL, NCryptSignHash would expect
             * a raw hash and would construct DigestInfo internally,
             * causing NTE_INVALID_PARAMETER (0x80090027). */
            BCRYPT_PKCS1_PADDING_INFO paddingInfo;

            WMEMSET(&paddingInfo, 0, sizeof(paddingInfo));
            paddingInfo.pszAlgId = NULL;

            nCryptRet = NCryptSignHash(hCryptProv, &paddingInfo,
                    (PBYTE)data, dataSz, sig, cbSignature, &dwSigLen,
                    BCRYPT_PAD_PKCS1);
        } else if (pvtKey->publicKeyFmt == ID_ECDSA_SHA2_NISTP256 ||
                   pvtKey->publicKeyFmt == ID_ECDSA_SHA2_NISTP384 ||
                   pvtKey->publicKeyFmt == ID_ECDSA_SHA2_NISTP521 ||
                   pvtKey->publicKeyFmt == ID_X509V3_ECDSA_SHA2_NISTP256 ||
                   pvtKey->publicKeyFmt == ID_X509V3_ECDSA_SHA2_NISTP384 ||
                   pvtKey->publicKeyFmt == ID_X509V3_ECDSA_SHA2_NISTP521) {
            /* ECDSA - no padding */
            nCryptRet = NCryptSignHash(hCryptProv, NULL,
                    (PBYTE)data, dataSz, sig, cbSignature, &dwSigLen, 0);
        } else {
            WLOG(WS_LOG_DEBUG, "SignWithCertStoreKey: Unsupported key type");
            ret = WS_BAD_ARGUMENT;
        }

        if (ret == WS_SUCCESS) {
            if (nCryptRet != 0) {
                WLOG(WS_LOG_DEBUG, "SignWithCertStoreKey: NCryptSignHash "
                        "failed, error: 0x%08lx", (unsigned long)nCryptRet);
                ret = WS_CRYPTO_FAILED;
            } else if (dwSigLen == 0 || dwSigLen > cbSignature) {
                /* Do not trust a KSP-reported length past the caller's
                 * capacity; downstream copies *sigSz bytes from sig. */
                WLOG(WS_LOG_DEBUG, "SignWithCertStoreKey: Bad signature "
                        "length %lu (capacity %lu)", (unsigned long)dwSigLen,
                        (unsigned long)cbSignature);
                ret = WS_CRYPTO_FAILED;
            } else {
                *sigSz = dwSigLen;
                ret = WS_SUCCESS;
            }
        }
    }

    /* Free the key handle if we acquired it. Only NCRYPT keys are acquired
     * above; the CSP release is kept for the flags changing. */
    if (fCallerFreeProv) {
        if (dwKeySpec == CERT_NCRYPT_KEY_SPEC) {
            NCryptFreeObject(hCryptProv);
        }
        else {
            CryptReleaseContext(hCryptProv, 0);
        }
    }

    WLOG(WS_LOG_DEBUG, "Leaving SignWithCertStoreKey(), ret = %d", ret);
    return ret;
}
#endif /* !WOLFSSH_NO_RSA || !WOLFSSH_NO_ECDSA */
#endif /* WOLFSSH_WINDOWS_CERT_STORE */


static int SignHRsa(WOLFSSH* ssh, byte* sig, word32* sigSz,
        struct wolfSSH_sigKeyBlockFull *sigKey)
#ifndef WOLFSSH_NO_RSA
{
    void* heap;
    byte* encSig = NULL;
    byte digest[WC_MAX_DIGEST_SIZE];
    word32 digestSz = (word32)sizeof(digest);
    word32 encSigSz;
    int ret = WS_SUCCESS;
    enum wc_HashType hashId;
#ifndef WOLFSSH_SMALL_STACK
    byte encSig_s[MAX_ENCODED_SIG_SZ];
#endif

    WLOG(WS_LOG_DEBUG, "Entering SignHRsa()");

    heap = ssh->ctx->heap;
#ifdef WOLFSSH_SMALL_STACK
    encSig = (byte*)WMALLOC(MAX_ENCODED_SIG_SZ, heap, DYNTYPE_TEMP);
    if (encSig == NULL) {
        ret = WS_MEMORY_E;
    }
#else
    encSig = encSig_s;
#endif

    if (ret == WS_SUCCESS) {
        hashId = HashForId(ssh->handshake->pubKeyId);
        digestSz = wc_HashGetDigestSize(hashId);

        ret = wc_Hash(hashId, ssh->h, ssh->hSz, digest, digestSz);
        if (ret != 0) {
            ret = WS_CRYPTO_FAILED;
        }
    }

    if (ret == WS_SUCCESS) {
        ret = wc_EncodeSignature(encSig, digest, digestSz,
                wc_HashGetOID(hashId));
        if (ret <= 0) {
            WLOG(WS_LOG_DEBUG, "SignHRsa: Bad Encode Sig");
            ret = WS_CRYPTO_FAILED;
        }
        else {
            encSigSz = (word32)ret;
            ret = WS_SUCCESS;
        }
    }

    if (ret == WS_SUCCESS) {
    #ifdef WOLFSSH_TPM
        byte signedByTpm = 0;
    #endif

        WLOG(WS_LOG_INFO, "Signing hash with %s.",
            IdToName(ssh->handshake->pubKeyId));
        #ifdef WOLFSSH_WINDOWS_CERT_STORE
        /* A slot is never both cert-store and TPM backed; testing the
         * cert-store first matches SendKexGetSigningKey()'s dispatch. */
        if (IsCertStoreKey(sigKey->pvtKey)) {
            /* Use cert store signing abstraction; *sigSz carries the sig
             * buffer capacity in and the produced length out. */
            ret = SignWithCertStoreKey(ssh, sigKey->pvtKey, encSig, encSigSz,
                    sig, sigSz);
            if (ret == WS_SUCCESS && *sigSz == 0) {
                WLOG(WS_LOG_DEBUG, "SignHRsa: Cert store sign gave no "
                        "signature");
                ret = WS_RSA_E;
            }
            if (ret != WS_SUCCESS) {
                WLOG(WS_LOG_DEBUG, "SignHRsa: Cert store sign failed");
            }
        }
        else
        #endif /* WOLFSSH_WINDOWS_CERT_STORE */
        #ifdef WOLFSSH_TPM
        if (ssh->handshake->useTpm && ssh->ctx->tpmDev != NULL
                && ssh->ctx->tpmKey != NULL) {
            /* Pass the raw digest; the TPM builds the PKCS#1 DigestInfo. */
            ret = wolfTPM2_SignHashScheme(ssh->ctx->tpmDev,
                ssh->ctx->tpmKey, digest, (int)digestSz, sig, (int*)sigSz,
                TPM_ALG_RSASSA, TPM2_GetTpmHashType(hashId));
            /* The self-check below is skipped for the TPM, so a zero-length
             * signature would otherwise be emitted in the KEXDH_REPLY. */
            if (ret == 0 && *sigSz > 0) {
                ret = WS_SUCCESS;
            }
            else {
                WLOG(WS_LOG_DEBUG, "SignHRsa: Bad TPM Sign");
                ret = WS_RSA_E;
            }
            signedByTpm = 1;
        }
        else
        #endif /* WOLFSSH_TPM */
        {
            /* Use traditional key signing; *sigSz holds the capacity the
             * caller gave the sig buffer, same as the cert-store branch. */
            ret = wc_RsaSSL_Sign(encSig, encSigSz, sig,
                    *sigSz, &sigKey->sk.rsa.key,
                    ssh->rng);
            if (ret <= 0) {
                WLOG(WS_LOG_DEBUG, "SignHRsa: Bad RSA Sign");
                ret = WS_RSA_E;
            }
            else {
                *sigSz = (word32)ret;
                ret = WS_SUCCESS;
            }
        }

        /* Self-verify keyed to the branch that actually signed, not to the
         * handshake flag, so a future divergence between the two cannot skip
         * the check. */
        if (ret == WS_SUCCESS
        #ifdef WOLFSSH_TPM
                && !signedByTpm
        #endif
                ) {
            /* For a cert store key the RsaKey holds only the public half
             * decoded from the certificate by SendKexGetSigningKey(), which
             * is all the self-verify needs. */
            ret = wolfSSH_RsaVerify(sig, *sigSz, encSig, encSigSz,
                    &sigKey->sk.rsa.key, heap, "SignHRsa");
        }
    }

    WS_FORCEZERO(digest, sizeof(digest));
    #ifdef WOLFSSH_SMALL_STACK
    if (encSig != NULL) {
        WS_FORCEZERO(encSig, MAX_ENCODED_SIG_SZ);
        WFREE(encSig, heap, DYNTYPE_TEMP);
    }
    #else
    WS_FORCEZERO(encSig, MAX_ENCODED_SIG_SZ);
    #endif
    WLOG(WS_LOG_DEBUG, "Leaving SignHRsa(), ret = %d", ret);
    return ret;
}
#else /* WOLFSSH_NO_RSA */
{
    WOLFSSH_UNUSED(ssh);
    WOLFSSH_UNUSED(sig);
    WOLFSSH_UNUSED(sigSz);
    WOLFSSH_UNUSED(sigKey);
    return WS_INVALID_ALGO_ID;
}
#endif /* WOLFSSH_NO_RSA */


#ifndef WOLFSSH_NO_ECDSA
/* Encode ECDSA r/s mpints to [uint32 len][val] pairs, padding if needed.
 * Returns WS_BUFFER_E when outSz can't hold both. */
static int EncodeEcdsaRsToMpints(byte* out, word32 outSz,
        const byte* r, word32 rSz, byte rPad,
        const byte* s, word32 sSz, byte sPad, word32* written)
{
    word32 idx = 0;

    if (outSz < (2 * LENGTH_SZ) + rSz + rPad + sSz + sPad) {
        return WS_BUFFER_E;
    }

    c32toa(rSz + rPad, out + idx);
    idx += LENGTH_SZ;
    if (rPad)
        out[idx++] = 0;
    WMEMCPY(out + idx, r, rSz);
    idx += rSz;

    c32toa(sSz + sPad, out + idx);
    idx += LENGTH_SZ;
    if (sPad)
        out[idx++] = 0;
    WMEMCPY(out + idx, s, sSz);
    idx += sSz;

    *written = idx;

    return WS_SUCCESS;
}
#endif /* !WOLFSSH_NO_ECDSA */

static int SignHEcdsa(WOLFSSH* ssh, byte* sig, word32* sigSz,
        struct wolfSSH_sigKeyBlockFull *sigKey)
#ifndef WOLFSSH_NO_ECDSA
{
#ifdef WOLFSSH_SMALL_STACK
    void* heap = NULL;
#endif
    byte *r = NULL, *s = NULL;
    byte digest[WC_MAX_DIGEST_SIZE];
    word32 digestSz = (word32)sizeof(digest);
    int ret = WS_SUCCESS;
    enum wc_HashType hashId;
    word32 rSz = MAX_ECC_BYTES + ECC_MAX_PAD_SZ,
           sSz = MAX_ECC_BYTES + ECC_MAX_PAD_SZ;
    /* Save capacity since mpint form can be longer than ASN.1 form. */
    word32 sigCap = *sigSz;
    byte rPad, sPad;
#ifndef WOLFSSH_SMALL_STACK
    byte r_s[MAX_ECC_BYTES + ECC_MAX_PAD_SZ];
    byte s_s[MAX_ECC_BYTES + ECC_MAX_PAD_SZ];
#endif
#ifdef WOLFSSH_TPM
    byte rawSig[2 * MAX_ECC_BYTES];
    word32 rawSigSz = (word32)sizeof(rawSig);
    word32 curveSz = 0;
    word32 rOff = 0, sOff = 0;
    byte useTpm = 0;
#endif

    WLOG(WS_LOG_DEBUG, "Entering SignHEcdsa()");

#ifdef WOLFSSH_TPM
    useTpm = (ssh->handshake->useTpm && ssh->ctx->tpmDev != NULL
            && ssh->ctx->tpmKey != NULL) ? 1 : 0;
#endif

    hashId = HashForId(ssh->handshake->pubKeyId);
    digestSz = wc_HashGetDigestSize(hashId);

    ret = wc_Hash(hashId, ssh->h, ssh->hSz, digest, digestSz);
    if (ret != 0) {
        ret = WS_CRYPTO_FAILED;
    }

    if (ret == WS_SUCCESS) {
        WLOG(WS_LOG_INFO, "Signing hash with %s.",
                IdToName(ssh->handshake->pubKeyId));
    #ifdef WOLFSSH_WINDOWS_CERT_STORE
        /* A slot is never both cert-store and TPM backed; testing the
         * cert-store first matches SignHRsa() and SendKexGetSigningKey(). */
        if (IsCertStoreKey(sigKey->pvtKey)) {
            /* Use cert store signing abstraction - ECDSA uses raw hash.
             * The signature is self-verified after the r/s split below. */
            ret = SignWithCertStoreKey(ssh, sigKey->pvtKey, digest, digestSz,
                    sig, sigSz);
            if (ret != WS_SUCCESS) {
                WLOG(WS_LOG_DEBUG, "SignHEcdsa: Cert store sign failed");
            }
        }
        else
    #endif /* WOLFSSH_WINDOWS_CERT_STORE */
    #ifdef WOLFSSH_TPM
        if (useTpm) {
            ret = wolfTPM2_SignHashScheme(ssh->ctx->tpmDev, ssh->ctx->tpmKey,
                    digest, (int)digestSz, rawSig, (int*)&rawSigSz,
                    TPM_ALG_ECDSA, TPM2_GetTpmHashType(hashId));
            if (ret != 0) {
                WLOG(WS_LOG_DEBUG, "SignHEcdsa: Bad TPM Sign");
                ret = WS_ECC_E;
            }
            else {
                ret = WS_SUCCESS;
            }
        }
        else
    #endif /* WOLFSSH_TPM */
        {
            /* Use traditional key signing */
            ret = wc_ecc_sign_hash(digest, digestSz, sig, sigSz, ssh->rng,
                    &sigKey->sk.ecc.key);
            if (ret != MP_OKAY) {
                WLOG(WS_LOG_DEBUG, "SignHEcdsa: Bad ECDSA Sign");
                ret = WS_ECC_E;
            }
            else {
                ret = WS_SUCCESS;
            }
        }
    }

    if (ret == WS_SUCCESS) {
#ifdef WOLFSSH_SMALL_STACK
        heap = ssh->ctx->heap;
        r = (byte*)WMALLOC(rSz, heap, DYNTYPE_BUFFER);
        s = (byte*)WMALLOC(sSz, heap, DYNTYPE_BUFFER);
        if (r == NULL || s == NULL) {
            ret = WS_MEMORY_E;
        }
#else
        r = r_s;
        s = s_s;
#endif
    }

    if (ret == WS_SUCCESS) {
    #ifdef WOLFSSH_WINDOWS_CERT_STORE
        /* NCryptSignHash for ECDSA returns raw r||s (each half the curve
         * size), NOT DER-encoded.  Split directly. Same branch order as the
         * signing dispatch above. */
        if (IsCertStoreKey(sigKey->pvtKey)) {
            ret = CertStoreEccSigToRs(sig, *sigSz,
                    CertStoreCurveSzForId(sigKey->pvtKey->publicKeyFmt),
                    r, &rSz, s, &sSz);
            if (ret == WS_SUCCESS) {
                /* Self-verify with the certificate public key decoded into
                 * sk.ecc.key by SendKexGetSigningKey(), matching the RSA
                 * path's wolfSSH_RsaVerify() check. */
                ret = CertStoreEccSelfVerify(r, rSz, s, sSz, digest, digestSz,
                        &sigKey->sk.ecc.key, ssh->ctx->heap);
            }
        }
        else
    #endif /* WOLFSSH_WINDOWS_CERT_STORE */
    #ifdef WOLFSSH_TPM
        if (useTpm) {
            /* TPM returns raw R||S, each half left-padded to the curve size. */
            curveSz = (word32)TPM2_GetCurveSize(
                ssh->ctx->tpmKey->pub.publicArea.parameters.eccDetail.curveID);
            if (curveSz == 0 || (curveSz * 2) > rawSigSz) {
                ret = WS_ECC_E;
            }
            else {
                /* Strip leading zeros so R and S are minimal mpints. */
                while (rOff < curveSz - 1 && rawSig[rOff] == 0)
                    rOff++;
                while (sOff < curveSz - 1 && rawSig[curveSz + sOff] == 0)
                    sOff++;
                rSz = curveSz - rOff;
                sSz = curveSz - sOff;
                WMEMCPY(r, rawSig + rOff, rSz);
                WMEMCPY(s, rawSig + curveSz + sOff, sSz);
            }
        }
        else
    #endif /* WOLFSSH_TPM */
        {
            ret = wc_ecc_sig_to_rs(sig, *sigSz, r, &rSz, s, &sSz);
            if (ret != 0) {
                ret = WS_ECC_E;
            }
        }
    }

    if (ret == WS_SUCCESS) {
        word32 written = 0;

        rPad = (r[0] & 0x80) ? 1 : 0;
        sPad = (s[0] & 0x80) ? 1 : 0;
        ret = EncodeEcdsaRsToMpints(sig, sigCap, r, rSz, rPad, s, sSz,
                sPad, &written);
        if (ret != WS_SUCCESS) {
            WLOG(WS_LOG_DEBUG, "SignHEcdsa: sig buffer too small for mpints");
        }
        else {
            *sigSz = written;
        }
    }

    WS_FORCEZERO(digest, sizeof(digest));
#ifdef WOLFSSH_SMALL_STACK
    if (r)
        WFREE(r, heap, DYNTYPE_BUFFER);
    if (s)
        WFREE(s, heap, DYNTYPE_BUFFER);
    WOLFSSH_UNUSED(heap); /* could be unused in error case, resolve warning */
#endif

    WLOG(WS_LOG_DEBUG, "Leaving SignHEcdsa(), ret = %d", ret);
    return ret;
}
#else /* WOLFSSH_NO_ECDSA */
{
    WOLFSSH_UNUSED(ssh);
    WOLFSSH_UNUSED(sig);
    WOLFSSH_UNUSED(sigSz);
    WOLFSSH_UNUSED(sigKey);
    return WS_INVALID_ALGO_ID;
}
#endif /* WOLFSSH_NO_ECDSA */


static int SignHEd25519(WOLFSSH* ssh, byte* sig, word32* sigSz,
        struct wolfSSH_sigKeyBlockFull *sigKey)
#ifndef WOLFSSH_NO_ED25519
{
    int ret;

    WLOG(WS_LOG_DEBUG, "Entering SignHEd25519()");

    ret = wc_ed25519_sign_msg(ssh->h, ssh->hSz, sig, sigSz, &sigKey->sk.ed.key);
    if (ret != 0) {
        WLOG(WS_LOG_DEBUG,
                "SignHEd5519: Bad ED25519 Sign (error: %d)", ret);
        ret = WS_ECC_E;
    }

    WLOG(WS_LOG_DEBUG, "Leaving SignHEd25519(), ret = %d", ret);
    return ret;
}
#else /* WOLFSSH_NO_ED25519 */
{
    WOLFSSH_UNUSED(ssh);
    WOLFSSH_UNUSED(sig);
    WOLFSSH_UNUSED(sigSz);
    WOLFSSH_UNUSED(sigKey);
    return WS_INVALID_ALGO_ID;
}
#endif /* WOLFSSH_NO_ED25519 */


#ifndef WOLFSSH_NO_MLDSA
static int SignHMlDsa(WOLFSSH* ssh, byte* sig, word32* sigSz,
        struct wolfSSH_sigKeyBlockFull *sigKey)
{
    int ret;
    WLOG(WS_LOG_DEBUG, "Entering SignHMlDsa()");
    ret = wc_MlDsaKey_SignCtx(&sigKey->sk.mldsa.key, NULL, 0,
                              sig, sigSz, ssh->h, ssh->hSz, ssh->rng);
    if (ret != 0) {
        WLOG(WS_LOG_DEBUG, "SignHMlDsa: Bad ML-DSA Sign (error: %d)", ret);
        ret = WS_MLDSA_E;
    }
    WLOG(WS_LOG_DEBUG, "Leaving SignHMlDsa(), ret = %d", ret);
    return ret;
}
#endif


/* Sign the session hash with the negotiated host key. sigSz is in/out: on
 * input the capacity of the sig buffer, which the signing backends (e.g.
 * wc_RsaSSL_Sign, NCryptSignHash) trust as the output buffer size; on
 * output the produced signature length. Callers must set *sigSz before
 * every call -- a prior call rewrites it to the produced length, which is
 * smaller than the capacity. */
static int SignH(WOLFSSH* ssh, byte* sig, word32* sigSz,
        struct wolfSSH_sigKeyBlockFull *sigKey)
{
    int ret;

    switch (sigKey->pubKeyId) {
        case ID_SSH_RSA:
        case ID_X509V3_SSH_RSA:
        case ID_RSA_SHA2_256:
        case ID_RSA_SHA2_512:
            ret = SignHRsa(ssh, sig, sigSz, sigKey);
            break;
        case ID_ECDSA_SHA2_NISTP256:
        case ID_ECDSA_SHA2_NISTP384:
        case ID_ECDSA_SHA2_NISTP521:
        case ID_X509V3_ECDSA_SHA2_NISTP256:
        case ID_X509V3_ECDSA_SHA2_NISTP384:
        case ID_X509V3_ECDSA_SHA2_NISTP521:
            ret = SignHEcdsa(ssh, sig, sigSz, sigKey);
            break;
        case ID_ED25519:
            ret = SignHEd25519(ssh, sig, sigSz, sigKey);
            break;
#ifndef WOLFSSH_NO_MLDSA
        case ID_MLDSA44:
        case ID_MLDSA65:
        case ID_MLDSA87:
        case ID_X509V3_MLDSA44:
        case ID_X509V3_MLDSA65:
        case ID_X509V3_MLDSA87:
            ret = SignHMlDsa(ssh, sig, sigSz, sigKey);
            break;
        case ID_MLDSA44_ES256:
        case ID_MLDSA65_ES256:
        case ID_MLDSA87_ES384:
        case ID_MLDSA44_ED25519:
        case ID_MLDSA44_ED25519_OPENSSH:
        case ID_MLDSA65_ED25519:
        case ID_MLDSA87_ED448:
            ret = SignHMlDsaComposite(ssh, sig, sigSz, sigKey);
            break;
#endif
        default:
            ret = WS_INVALID_ALGO_ID;
    }

    return ret;
}


/* SendKexDhReply()
 * It is also the function used for MSGID_KEXECDH_REPLY. The parameters
 * are analogous between the two messages. Where MSGID_KEXDH_REPLY has
 * server's public host key (K_S), f, and the signature of H;
 * MSGID_KEXECDH_REPLY has K_S, the server'e ephemeral public key (Q_S),
 * and the signature of H. This also applies to the GEX version of this.
 * H is calculated the same for KEXDH and KEXECDH, and has some exceptions
 * for GEXDH. */
int SendKexDhReply(WOLFSSH* ssh)
{
    int ret = WS_SUCCESS;
    void *heap  = NULL;
    byte *f_ptr = NULL, *sig_ptr = NULL;
    byte scratchLen[LENGTH_SZ];
    word32 fSz = KEX_F_SIZE;
    word32 sigSz = KEX_SIG_SIZE;
    byte fPad = 0;
    byte kPad = 0;
    word32 sigBlockSz = 0;
    word32 payloadSz = 0;
    byte* output = NULL;
    word32 idx = 0;
    word32 keyIdx = 0;
    enum wc_HashType hashId = WC_HASH_TYPE_NONE;
    wc_HashAlg* hash = NULL;
    struct wolfSSH_sigKeyBlockFull *sigKeyBlock_ptr = NULL;
#ifndef WOLFSSH_SMALL_STACK
    byte f_s[KEX_F_SIZE];
#ifdef WOLFSSH_NO_MLDSA
    byte sig_s[KEX_SIG_SIZE];
#endif
#endif
    byte msgId = 0;
    byte useDh = 0;
    byte useEcdh = 0;
    byte useCurve25519 = 0;
    byte useMlKem = 0;
    byte useSntrup = 0;

    WLOG(WS_LOG_DEBUG, "Entering SendKexDhReply()");

    if (ret == WS_SUCCESS) {
        if (ssh == NULL || ssh->ctx == NULL || ssh->handshake == NULL) {
            ret = WS_BAD_ARGUMENT;
        }
    }

    if (ret == WS_SUCCESS) {
        heap = ssh->ctx->heap;
    }

#ifdef WOLFSSH_SMALL_STACK
    f_ptr = (byte*)WMALLOC(KEX_F_SIZE, heap, DYNTYPE_BUFFER);
    sig_ptr = (byte*)WMALLOC(KEX_SIG_SIZE, heap, DYNTYPE_BUFFER);
    if (f_ptr == NULL || sig_ptr == NULL)
        ret = WS_MEMORY_E;
#else
    f_ptr = f_s;
#ifdef WOLFSSH_NO_MLDSA
    sig_ptr = sig_s;
#else
    sig_ptr = (byte*)WMALLOC(KEX_SIG_SIZE, heap, DYNTYPE_BUFFER);
    if (sig_ptr == NULL)
        ret = WS_MEMORY_E;
#endif
#endif

    sigKeyBlock_ptr = (struct wolfSSH_sigKeyBlockFull*)WMALLOC(
            sizeof(struct wolfSSH_sigKeyBlockFull), heap, DYNTYPE_PRIVKEY);
    if (sigKeyBlock_ptr == NULL)
        ret = WS_MEMORY_E;
    else {
        WMEMSET(sigKeyBlock_ptr, 0, sizeof(struct wolfSSH_sigKeyBlockFull));
        sigKeyBlock_ptr->pubKeyId = ID_NONE;
    }

    if (ret == WS_SUCCESS) {
        sigKeyBlock_ptr->pubKeyId = ssh->handshake->pubKeyId;
        sigKeyBlock_ptr->pubKeyName =
            IdToName(SigTypeForId(sigKeyBlock_ptr->pubKeyId));
        sigKeyBlock_ptr->pubKeyNameSz =
                (word32)WSTRLEN(sigKeyBlock_ptr->pubKeyName);
        sigKeyBlock_ptr->pubKeyFmtId = sigKeyBlock_ptr->pubKeyId;
        if (sigKeyBlock_ptr->pubKeyId == ID_RSA_SHA2_256
                || sigKeyBlock_ptr->pubKeyId == ID_RSA_SHA2_512) {
            sigKeyBlock_ptr->pubKeyFmtId = ID_SSH_RSA;
        }
        sigKeyBlock_ptr->pubKeyFmtName =
                IdToName(sigKeyBlock_ptr->pubKeyFmtId);
        sigKeyBlock_ptr->pubKeyFmtNameSz =
                (word32)WSTRLEN(sigKeyBlock_ptr->pubKeyFmtName);

        switch (ssh->handshake->kexId) {
#ifndef WOLFSSH_NO_DH_GROUP1_SHA1
            case ID_DH_GROUP1_SHA1:
                useDh = 1;
                msgId = MSGID_KEXDH_REPLY;
                break;
#endif
#ifndef WOLFSSH_NO_DH_GROUP14_SHA1
            case ID_DH_GROUP14_SHA1:
                useDh = 1;
                msgId = MSGID_KEXDH_REPLY;
                break;
#endif
#ifndef WOLFSSH_NO_DH_GROUP14_SHA256
            case ID_DH_GROUP14_SHA256:
                useDh = 1;
                msgId = MSGID_KEXDH_REPLY;
                break;
#endif
#ifndef WOLFSSH_NO_DH_GROUP16_SHA512
            case ID_DH_GROUP16_SHA512:
                useDh = 1;
                msgId = MSGID_KEXDH_REPLY;
                break;
#endif
#ifndef WOLFSSH_NO_DH_GEX_SHA256
            case ID_DH_GEX_SHA256:
                useDh = 1;
                msgId = MSGID_KEXDH_GEX_REPLY;
                break;
#endif
#ifndef WOLFSSH_NO_ECDH_SHA2_NISTP256
            case ID_ECDH_SHA2_NISTP256:
                useEcdh = 1;
                msgId = MSGID_KEXDH_REPLY;
                break;
#endif
#ifndef WOLFSSH_NO_ECDH_SHA2_NISTP384
            case ID_ECDH_SHA2_NISTP384:
                useEcdh = 1;
                msgId = MSGID_KEXDH_REPLY;
                break;
#endif
#ifndef WOLFSSH_NO_ECDH_SHA2_NISTP521
            case ID_ECDH_SHA2_NISTP521:
                useEcdh = 1;
                msgId = MSGID_KEXDH_REPLY;
                break;
#endif
#ifndef WOLFSSH_NO_CURVE25519_SHA256
            case ID_CURVE25519_SHA256:
            case ID_CURVE25519_SHA256_LIBSSH:
                useCurve25519 = 1;
                msgId = MSGID_KEXDH_REPLY;
                break;
#endif
#ifndef WOLFSSH_NO_NISTP256_MLKEM768_SHA256
            case ID_NISTP256_MLKEM768_SHA256:
                useEcdh = 1;
                useMlKem = 1;
                msgId = MSGID_KEXKEM_REPLY;
                break;
#endif
#ifndef WOLFSSH_NO_NISTP384_MLKEM1024_SHA384
            case ID_NISTP384_MLKEM1024_SHA384:
                useEcdh = 1;
                useMlKem = 1;
                msgId = MSGID_KEXKEM_REPLY;
                break;
#endif
#ifndef WOLFSSH_NO_CURVE25519_MLKEM768_SHA256
            case ID_CURVE25519_MLKEM768_SHA256:
                useCurve25519 = 1;
                useMlKem = 1;
                msgId = MSGID_KEXKEM_REPLY;
                break;
#endif
#ifndef WOLFSSH_NO_SNTRUP761X25519_SHA512
            case ID_SNTRUP761X25519_SHA512:
            case ID_SNTRUP761X25519_SHA512_OPENSSH:
                useCurve25519 = 1;
                useSntrup = 1;
                msgId = MSGID_KEXECDH_REPLY;
                break;
#endif
            default:
                ret = WS_INVALID_ALGO_ID;
        }
    }

    if (ret == WS_SUCCESS) {
        hash = &ssh->handshake->kexHash;
        hashId = (enum wc_HashType)ssh->handshake->kexHashId;

        for (keyIdx = 0; keyIdx < ssh->ctx->privateKeyCount; keyIdx++) {
            if (KeyAlgoBaseId(ssh->ctx->privateKey[keyIdx].publicKeyFmt)
                    == KeyAlgoBaseId(sigKeyBlock_ptr->pubKeyFmtId)) {
                break;
            }
        }
        if (keyIdx == ssh->ctx->privateKeyCount) {
            ret = WS_INVALID_ALGO_ID;
        }
    }

    /* At this point, the exchange hash, H, includes items V_C, V_S, I_C,
     * and I_S. Next add K_S, the server's public host key. K_S will
     * either be RSA or ECDSA public key blob. */
    if (ret == WS_SUCCESS) {
        ret = SendKexGetSigningKey(ssh, sigKeyBlock_ptr, hashId, hash, keyIdx);
    }

    if (ret == WS_SUCCESS) {
        /* reset size here because a previous shared secret could potentially be
         * smaller by a byte than usual and cause buffer issues with re-key */
        ssh->kSz = MAX_KEX_KEY_SZ;

        /* Make the server's DH f-value and the shared secret K. */
        /* Or make the server's ECDH private value, and the shared secret K. */
        if (ret == 0) {
            if (useDh) {
                ret = KeyAgreeDh_server(ssh, hashId, f_ptr, &fSz);
            }
            /* A hybrid also sets its classical flag, so check hybrids
             * first. */
            else if (useMlKem) {
                ret = KeyAgreeEcdhMlKem_server(ssh, hashId, f_ptr, &fSz);
            }
            else if (useSntrup) {
                ret = KeyAgreeSntrup761X25519_server(ssh, hashId, f_ptr,
                        &fSz);
            }
            else if (useEcdh) {
                ret = KeyAgreeEcdh_server(ssh, hashId, f_ptr, &fSz);
            }
            else if (useCurve25519) {
                ret = KeyAgreeCurve25519_server(ssh, hashId, f_ptr, &fSz);
            }
        }

        /* Hash in the server's DH f-value. Only plain DH and plain ECDH
         * encode f as an mpint. */
        if (ret == 0 && (useDh || (useEcdh && !useMlKem))) {
            ret = CreateMpint(f_ptr, &fSz, &fPad);
        }
        if (ret == 0) {
            c32toa(fSz + fPad, scratchLen);
            ret = HashUpdate(hash, hashId, scratchLen, LENGTH_SZ);
        }
        /* f is public, so branching on its pad is fine. */
        if ((ret == 0) && (fPad)) {
            scratchLen[0] = 0;
            ret = HashUpdate(hash, hashId, scratchLen, 1);
        }
        if (ret == 0) {
            ret = HashUpdate(hash, hashId, f_ptr, fSz);
        }

        /* Hash in the shared secret K. */
        if (ret == 0 && !useMlKem && !useSntrup) {
            ret = CreateMpint(ssh->k, &ssh->kSz, &kPad);
        }
        if (ret == 0) {
            ret = HashMpintHeader(hash, hashId, ssh->kSz, kPad);
        }
        if (ret == 0) {
            ret = HashUpdate(hash, hashId, ssh->k, ssh->kSz);
        }

        /* Save the exchange hash value H, and session ID. */
        if (ret == 0) {
            ret = wc_HashGetDigestSize(hashId);
            if (ret > 0) {
                ssh->hSz = ret;
                ret = 0;
            }
        }
        if (ret == 0) {
            ret = wc_HashFinal(hash, hashId, ssh->h);
            wc_HashFree(hash, hashId);
            WS_FORCEZERO(hash, sizeof(*hash));
            ssh->handshake->kexHashId = WC_HASH_TYPE_NONE;
        }
        if (ret == 0) {
            if (ssh->sessionIdSz == 0) {
                WMEMCPY(ssh->sessionId, ssh->h, ssh->hSz);
                ssh->sessionIdSz = ssh->hSz;
            }
        }
        if (ret != WS_SUCCESS) {
            ret = WS_CRYPTO_FAILED;
        }
    }

    /* Sign h with the server's private key. */
    if (ret == WS_SUCCESS) {
        ret = SignH(ssh, sig_ptr, &sigSz, sigKeyBlock_ptr);
    }

    /* Note: this free chain uses pubKeyFmtId, but it must structurally mirror
     * the initialization switch in SendKexGetSigningKey which dispatches on pubKeyFmtId. */
    if (sigKeyBlock_ptr != NULL && sigKeyBlock_ptr->keyInit) {
        if (sigKeyBlock_ptr->pubKeyFmtId == ID_SSH_RSA
        #ifdef WOLFSSH_CERTS
                || sigKeyBlock_ptr->pubKeyFmtId == ID_X509V3_SSH_RSA
        #endif
                ) {
#ifndef WOLFSSH_NO_RSA
            wc_FreeRsaKey(&sigKeyBlock_ptr->sk.rsa.key);
#endif
        }
        else if (sigKeyBlock_ptr->pubKeyFmtId == ID_ECDSA_SHA2_NISTP256
                || sigKeyBlock_ptr->pubKeyFmtId == ID_ECDSA_SHA2_NISTP384
                || sigKeyBlock_ptr->pubKeyFmtId == ID_ECDSA_SHA2_NISTP521
        #ifdef WOLFSSH_CERTS
                || sigKeyBlock_ptr->pubKeyFmtId == ID_X509V3_ECDSA_SHA2_NISTP256
                || sigKeyBlock_ptr->pubKeyFmtId == ID_X509V3_ECDSA_SHA2_NISTP384
                || sigKeyBlock_ptr->pubKeyFmtId == ID_X509V3_ECDSA_SHA2_NISTP521
        #endif
                ) {
#ifndef WOLFSSH_NO_ECDSA
            wc_ecc_free(&sigKeyBlock_ptr->sk.ecc.key);
#endif
        }
        else if (sigKeyBlock_ptr->pubKeyFmtId == ID_ED25519) {
#if !defined(WOLFSSH_NO_ED25519)
            wc_ed25519_free(&sigKeyBlock_ptr->sk.ed.key);
#endif
        }
#if !defined(WOLFSSH_NO_MLDSA)
        else if (sigKeyBlock_ptr->pubKeyFmtId == ID_MLDSA44 ||
                sigKeyBlock_ptr->pubKeyFmtId == ID_MLDSA65 ||
                sigKeyBlock_ptr->pubKeyFmtId == ID_MLDSA87
        #ifdef WOLFSSH_CERTS
                || sigKeyBlock_ptr->pubKeyFmtId == ID_X509V3_MLDSA44
                || sigKeyBlock_ptr->pubKeyFmtId == ID_X509V3_MLDSA65
                || sigKeyBlock_ptr->pubKeyFmtId == ID_X509V3_MLDSA87
        #endif
                ) {
            wc_MlDsaKey_Free(&sigKeyBlock_ptr->sk.mldsa.key);
        }
        else if (IsCompositeMlDsaId(sigKeyBlock_ptr->pubKeyFmtId)) {
            CompositeParams params;
            wc_MlDsaKey_Free(&sigKeyBlock_ptr->sk.mldsa_composite.base.mldsa);
            if (sigKeyBlock_ptr->sk.mldsa_composite.tradInit &&
                    WS_GetCompositeParams(sigKeyBlock_ptr->pubKeyFmtId, &params)
                    == WS_SUCCESS) {
                const CompositeTradOps* ops = WS_GetTradOps(params.tradType);
                if (ops != NULL) {
                    ops->free(&sigKeyBlock_ptr->sk.mldsa_composite.base.trad);
                }
            }
        }
#endif
    }

    if (ret == WS_SUCCESS) {
        /* If we aren't using a hybrid KEM, use padding. */
        ret = GenerateKeys(ssh, hashId, !useMlKem && !useSntrup);
    }

    /* Get the buffer, copy the packet data, once f is laid into the buffer,
     * add it to the hash and then add K. */
    if (ret == WS_SUCCESS) {
        sigBlockSz = (LENGTH_SZ * 2) + sigKeyBlock_ptr->pubKeyNameSz + sigSz;
    #ifdef WOLFSSH_CERTS
        if (sigKeyBlock_ptr->pubKeyFmtId == ID_X509V3_SSH_RSA
                || sigKeyBlock_ptr->pubKeyFmtId == ID_X509V3_ECDSA_SHA2_NISTP256
                || sigKeyBlock_ptr->pubKeyFmtId == ID_X509V3_ECDSA_SHA2_NISTP384
                || sigKeyBlock_ptr->pubKeyFmtId == ID_X509V3_ECDSA_SHA2_NISTP521
        #ifndef WOLFSSH_NO_MLDSA
                || sigKeyBlock_ptr->pubKeyFmtId == ID_X509V3_MLDSA44
                || sigKeyBlock_ptr->pubKeyFmtId == ID_X509V3_MLDSA65
                || sigKeyBlock_ptr->pubKeyFmtId == ID_X509V3_MLDSA87
        #endif
                ) {
            payloadSz = MSG_ID_SZ + (LENGTH_SZ * 2) +
                        sigKeyBlock_ptr->sz + fSz + fPad + sigBlockSz;
        }
        else
    #endif
        {
            payloadSz = MSG_ID_SZ + (LENGTH_SZ * 3) +
                        sigKeyBlock_ptr->sz + fSz + fPad + sigBlockSz;
        }
        ret = PreparePacket(ssh, payloadSz);
    }

    if (ret == WS_SUCCESS) {
        output = ssh->outputBuffer.buffer;
        idx = ssh->outputBuffer.length;

        output[idx++] = msgId;

    #ifdef WOLFSSH_CERTS
        if (sigKeyBlock_ptr->pubKeyFmtId == ID_X509V3_SSH_RSA
                || sigKeyBlock_ptr->pubKeyFmtId == ID_X509V3_ECDSA_SHA2_NISTP256
                || sigKeyBlock_ptr->pubKeyFmtId == ID_X509V3_ECDSA_SHA2_NISTP384
                || sigKeyBlock_ptr->pubKeyFmtId == ID_X509V3_ECDSA_SHA2_NISTP521
#ifndef WOLFSSH_NO_MLDSA
                || sigKeyBlock_ptr->pubKeyFmtId == ID_X509V3_MLDSA44
                || sigKeyBlock_ptr->pubKeyFmtId == ID_X509V3_MLDSA65
                || sigKeyBlock_ptr->pubKeyFmtId == ID_X509V3_MLDSA87
#endif
                ) {
            /* BuildRFC6187Info writes the complete K_S including
             * the outer length and key type name. Skip common header. */
        }
        else
    #endif
        {
            /* Copy the key block size into the buffer */
            c32toa(sigKeyBlock_ptr->sz, output + idx);
            idx += LENGTH_SZ;

            /* Copy the key name into the buffer */
            c32toa(sigKeyBlock_ptr->pubKeyFmtNameSz, output + idx);
            idx += LENGTH_SZ;
            WMEMCPY(output + idx, sigKeyBlock_ptr->pubKeyFmtName,
                    sigKeyBlock_ptr->pubKeyFmtNameSz);
            idx += sigKeyBlock_ptr->pubKeyFmtNameSz;
        }

        /* add host public key */
        switch (sigKeyBlock_ptr->pubKeyFmtId) {
            case ID_SSH_RSA:
            {
#ifndef WOLFSSH_NO_RSA
            /* Copy the rsaKeyBlock into the buffer. */
            c32toa(sigKeyBlock_ptr->sk.rsa.eSz + sigKeyBlock_ptr->sk.rsa.ePad,
                   output + idx);
            idx += LENGTH_SZ;
            if (sigKeyBlock_ptr->sk.rsa.ePad) output[idx++] = 0;
            WMEMCPY(output + idx,
                    sigKeyBlock_ptr->sk.rsa.e, sigKeyBlock_ptr->sk.rsa.eSz);
            idx += sigKeyBlock_ptr->sk.rsa.eSz;
            c32toa(sigKeyBlock_ptr->sk.rsa.nSz + sigKeyBlock_ptr->sk.rsa.nPad,
                   output + idx);
            idx += LENGTH_SZ;
            if (sigKeyBlock_ptr->sk.rsa.nPad) output[idx++] = 0;
            WMEMCPY(output + idx,
                    sigKeyBlock_ptr->sk.rsa.n, sigKeyBlock_ptr->sk.rsa.nSz);
            idx += sigKeyBlock_ptr->sk.rsa.nSz;
#endif /* WOLFSSH_NO_RSA */
            }
            break;

            case ID_ECDSA_SHA2_NISTP256:
            case ID_ECDSA_SHA2_NISTP384:
            case ID_ECDSA_SHA2_NISTP521:
            {
#ifndef WOLFSSH_NO_ECDSA
            /* Copy the ecdsaKeyBlock into the buffer. */
            c32toa(sigKeyBlock_ptr->sk.ecc.primeNameSz, output + idx);
            idx += LENGTH_SZ;
            WMEMCPY(output + idx, sigKeyBlock_ptr->sk.ecc.primeName,
                    sigKeyBlock_ptr->sk.ecc.primeNameSz);
            idx += sigKeyBlock_ptr->sk.ecc.primeNameSz;
            c32toa(sigKeyBlock_ptr->sk.ecc.qSz, output + idx);
            idx += LENGTH_SZ;
            WMEMCPY(output + idx, sigKeyBlock_ptr->sk.ecc.q,
                    sigKeyBlock_ptr->sk.ecc.qSz);
            idx += sigKeyBlock_ptr->sk.ecc.qSz;
#endif
            }
            break;

            case ID_ED25519:
            {
#if !defined(WOLFSSH_NO_ED25519)
            /* Copy the edKeyBlock into the buffer. */
            c32toa(sigKeyBlock_ptr->sk.ed.qSz, output + idx);
            idx += LENGTH_SZ;
            WMEMCPY(output + idx, sigKeyBlock_ptr->sk.ed.q,
                    sigKeyBlock_ptr->sk.ed.qSz);
            idx += sigKeyBlock_ptr->sk.ed.qSz;
#endif
            }
            break;

#ifndef WOLFSSH_NO_MLDSA
            case ID_MLDSA44:
            case ID_MLDSA65:
            case ID_MLDSA87:
            {
            c32toa(sigKeyBlock_ptr->sk.mldsa.qSz, output + idx);
            idx += LENGTH_SZ;
            WMEMCPY(output + idx, sigKeyBlock_ptr->sk.mldsa.q,
                    sigKeyBlock_ptr->sk.mldsa.qSz);
            idx += sigKeyBlock_ptr->sk.mldsa.qSz;
            }
            break;

            case ID_MLDSA44_ES256:
            case ID_MLDSA65_ES256:
            case ID_MLDSA87_ES384:
            case ID_MLDSA44_ED25519:
            case ID_MLDSA44_ED25519_OPENSSH:
            case ID_MLDSA65_ED25519:
            case ID_MLDSA87_ED448:
            {
            /* ML-DSA pubkey then trad pubkey. */
            c32toa(sigKeyBlock_ptr->sk.mldsa_composite.qSz, output + idx);
            idx += LENGTH_SZ;
            WMEMCPY(output + idx, sigKeyBlock_ptr->sk.mldsa_composite.q,
                    sigKeyBlock_ptr->sk.mldsa_composite.qSz);
            idx += sigKeyBlock_ptr->sk.mldsa_composite.qSz;
            }
            break;
#endif

        #ifdef WOLFSSH_CERTS
            case ID_X509V3_SSH_RSA:
            case ID_X509V3_ECDSA_SHA2_NISTP256:
            case ID_X509V3_ECDSA_SHA2_NISTP384:
            case ID_X509V3_ECDSA_SHA2_NISTP521:
#ifndef WOLFSSH_NO_MLDSA
            case ID_X509V3_MLDSA44:
            case ID_X509V3_MLDSA65:
            case ID_X509V3_MLDSA87:
#endif
            {
                ret = BuildRFC6187Info(ssh, sigKeyBlock_ptr->pubKeyId,
                    ssh->ctx->privateKey[keyIdx].cert,
                    ssh->ctx->privateKey[keyIdx].certSz,
                    NULL, 0, output, &ssh->outputBuffer.bufferSz, &idx);
            }
            break;
        #endif
        }
    }

    if (ret == WS_SUCCESS) {
        /* Copy the server's public key. F for DHE, or Q_S for ECDH. */
        c32toa(fSz + fPad, output + idx);
        idx += LENGTH_SZ;
        if (fPad) output[idx++] = 0;
        WMEMCPY(output + idx, f_ptr, fSz);
        idx += fSz;

        /* Copy the signature of the exchange hash. */
        c32toa(sigBlockSz, output + idx);
        idx += LENGTH_SZ;
        c32toa(sigKeyBlock_ptr->pubKeyNameSz, output + idx);
        idx += LENGTH_SZ;
        WMEMCPY(output + idx,
                sigKeyBlock_ptr->pubKeyName, sigKeyBlock_ptr->pubKeyNameSz);
        idx += sigKeyBlock_ptr->pubKeyNameSz;
        c32toa(sigSz, output + idx);
        idx += LENGTH_SZ;
        WMEMCPY(output + idx, sig_ptr, sigSz);
        idx += sigSz;

        ssh->outputBuffer.length = idx;

        ret = BundlePacket(ssh);
    }

    if (ret == WS_SUCCESS) {
        ssh->handshake->expectMsgId = MSGID_NEWKEYS;
        WLOG_EXPECT_MSGID(ssh->handshake->expectMsgId);
        ret = SendNewKeys(ssh);
    }

    if (ret == WS_SUCCESS && ssh->sendExtInfo) {
        ret = SendExtInfo(ssh);
    }

    if (ret != WS_WANT_WRITE && ret != WS_SUCCESS)
        PurgePacket(ssh);

    /* K is only needed to derive the keys. Wipe all of it, success or not. */
    if (ssh != NULL) {
        WS_FORCEZERO(ssh->k, sizeof(ssh->k));
        ssh->kSz = 0;
    }

    WLOG(WS_LOG_DEBUG, "Leaving SendKexDhReply(), ret = %d", ret);
    if (sigKeyBlock_ptr) {
        WS_FORCEZERO(sigKeyBlock_ptr, sizeof(struct wolfSSH_sigKeyBlockFull));
        WFREE(sigKeyBlock_ptr, heap, DYNTYPE_PRIVKEY);
    }
#ifdef WOLFSSH_SMALL_STACK
    if (f_ptr)
        WFREE(f_ptr, heap, DYNTYPE_BUFFER);
    if (sig_ptr)
        WFREE(sig_ptr, heap, DYNTYPE_BUFFER);
#elif !defined(WOLFSSH_NO_MLDSA)
    if (sig_ptr)
        WFREE(sig_ptr, heap, DYNTYPE_BUFFER);
#endif
    WOLFSSH_UNUSED(heap);
    return ret;
}


int SendNewKeys(WOLFSSH* ssh)
{
    byte* output;
    word32 idx = 0;
    int ret = WS_SUCCESS;
    int adjustResult;

    WLOG(WS_LOG_DEBUG, "Entering SendNewKeys()");
    if (ssh == NULL)
        ret = WS_BAD_ARGUMENT;

    if (ret == WS_SUCCESS)
        ret = PreparePacket(ssh, MSG_ID_SZ);

    if (ret == WS_SUCCESS) {
        output = ssh->outputBuffer.buffer;
        idx = ssh->outputBuffer.length;

        output[idx++] = MSGID_NEWKEYS;

        ssh->outputBuffer.length = idx;

        ret = BundlePacket(ssh);

        /* Strict KEX (Terrapin mitigation): once negotiated, every
         * SSH_MSG_NEWKEYS resets the outgoing sequence number so the next
         * outbound packet starts at zero under the new keys. This has to
         * happen here, before SendPendingChannelWindowAdjust() below can
         * bundle a packet, or that packet goes out at the old sequence
         * number while the peer MACs it at zero. */
        if (ret == WS_SUCCESS && ssh->useStrictKex) {
            ssh->seq = 0;
        }
    }

    if (ret == WS_SUCCESS) {
        ssh->blockSz = ssh->handshake->blockSz;
        ssh->encryptId = ssh->handshake->encryptId;
        ssh->macSz = ssh->handshake->macSz;
        ssh->macId = ssh->handshake->macId;
        ssh->aeadMode = ssh->handshake->aeadMode;
        WMEMCPY(&ssh->keys, &ssh->handshake->keys, sizeof(Keys));
#ifdef WOLFSSH_ALLOW_NONE_CIPHER
        ssh->noneCipherOut = (ssh->encryptId == ID_NONE);
#endif

        ret = CipherSetKey(&ssh->encryptCipher,
                ssh->encryptId, 1, ssh->keys.iv,
                ssh->keys.encKey, ssh->keys.encKeySz,
                ssh->ctx->heap);
    }

    if (ret == WS_SUCCESS) {
        ssh->txCount = 0;
        ssh->txMsgCount = 0;

        /* Clear self is keying flag */
        ssh->isKeying &= ~WOLFSSH_SELF_IS_KEYING;

        /* Held packets follow the NEWKEYS in one flush. The peer is still
         * keying, so the flush's highwater check cannot rekey. */
        if (ssh->keyingHold.length > 0)
            ret = ReleaseHeldPackets(ssh);

        if (ret == WS_SUCCESS)
            ret = wolfSSH_SendPacket(ssh);

        /* If this was the last keying flag to clear, flush any window credit
         * that was deferred during the rekey (RFC 4253 section 7.1). Don't let
         * it mask a send failure from above. */
        if (!ssh->disconnected) {
            adjustResult = SendPendingChannelWindowAdjust(ssh);
            if (ret == WS_SUCCESS)
                ret = adjustResult;
        }
    }

    WLOG(WS_LOG_DEBUG, "Leaving SendNewKeys(), ret = %d", ret);
    return ret;
}


#ifndef WOLFSSH_NO_DH_GEX_SHA256
int SendKexDhGexRequest(WOLFSSH* ssh)
{
    byte* output;
    word32 idx = 0;
    word32 payloadSz;
    int ret = WS_SUCCESS;

    WLOG(WS_LOG_DEBUG, "Entering SendKexDhGexRequest()");
    if (ssh == NULL || ssh->handshake == NULL)
        ret = WS_BAD_ARGUMENT;

    /* Advertise the floor DoKexDhGexGroup enforces on the reply, so a lowered
     * WOLFSSH_DEFAULT_GEXDH_MIN can't ask for a group we would then reject. */
    if (ret == WS_SUCCESS) {
        if (ssh->handshake->dhGexMinSz < WOLFSSH_DH_GEX_MIN_BITS)
            ssh->handshake->dhGexMinSz = WOLFSSH_DH_GEX_MIN_BITS;
        if (ssh->handshake->dhGexMaxSz < ssh->handshake->dhGexMinSz) {
            WLOG(WS_LOG_DEBUG, "DH GEX: max %u below the %u-bit floor",
                    ssh->handshake->dhGexMaxSz,
                    (word32)WOLFSSH_DH_GEX_MIN_BITS);
            ret = WS_DH_SIZE_E;
        }
    }

    /* Keep the advertised triple ordered: clamp preferred into [min, max]
     * in both directions. */
    if (ret == WS_SUCCESS) {
        if (ssh->handshake->dhGexPreferredSz < ssh->handshake->dhGexMinSz)
            ssh->handshake->dhGexPreferredSz = ssh->handshake->dhGexMinSz;
        if (ssh->handshake->dhGexPreferredSz > ssh->handshake->dhGexMaxSz)
            ssh->handshake->dhGexPreferredSz = ssh->handshake->dhGexMaxSz;
    }

    if (ret == WS_SUCCESS) {
        payloadSz = MSG_ID_SZ + (UINT32_SZ * 3);
        ret = PreparePacket(ssh, payloadSz);
    }

    if (ret == WS_SUCCESS) {
        output = ssh->outputBuffer.buffer;
        idx = ssh->outputBuffer.length;

        output[idx++] = MSGID_KEXDH_GEX_REQUEST;

        WLOG(WS_LOG_INFO, "  min = %u, preferred = %u, max = %u",
                ssh->handshake->dhGexMinSz,
                ssh->handshake->dhGexPreferredSz,
                ssh->handshake->dhGexMaxSz);
        c32toa(ssh->handshake->dhGexMinSz, output + idx);
        idx += UINT32_SZ;
        c32toa(ssh->handshake->dhGexPreferredSz, output + idx);
        idx += UINT32_SZ;
        c32toa(ssh->handshake->dhGexMaxSz, output + idx);
        idx += UINT32_SZ;

        ssh->outputBuffer.length = idx;

        ret = BundlePacket(ssh);
    }

    if (ret == WS_SUCCESS) {
        WLOG_EXPECT_MSGID(MSGID_KEXDH_GEX_GROUP);
        ssh->handshake->expectMsgId = MSGID_KEXDH_GEX_GROUP;
        ret = wolfSSH_SendPacket(ssh);
    }

    WLOG(WS_LOG_DEBUG, "Leaving SendKexDhGexRequest(), ret = %d", ret);
    return ret;
}


int SendKexDhGexGroup(WOLFSSH* ssh)
{
    byte* output;
    word32 idx = 0;
    word32 payloadSz;
    const byte* primeGroup = NULL;
    word32 primeGroupSz = 0;
    const byte* generator = dhGenerator;
    word32 generatorSz = dhGeneratorSz;
    byte primePad = 0;
    byte generatorPad = 0;
    int ret = WS_SUCCESS;

    WLOG(WS_LOG_DEBUG, "Entering SendKexDhGexGroup()");
    if (ssh == NULL || ssh->handshake == NULL)
        ret = WS_BAD_ARGUMENT;

    /* Pick a group that satisfies the client's requested min/preferred/max
     * rather than always sending the 2048-bit group 14. */
    if (ret == WS_SUCCESS) {
        ret = SelectKexDhGexGroup(ssh->handshake->dhGexMinSz,
                ssh->handshake->dhGexPreferredSz,
                ssh->handshake->dhGexMaxSz,
                &primeGroup, &primeGroupSz);
    }

    /* Cache the selected group so the exchange hash and shared secret
     * (GetDHPrimeGroup) reuse exactly what goes on the wire here. */
    if (ret == WS_SUCCESS) {
        if (ssh->handshake->primeGroup != NULL) {
            WFREE(ssh->handshake->primeGroup, ssh->ctx->heap, DYNTYPE_MPINT);
        }
        ssh->handshake->primeGroup =
            (byte*)WMALLOC(primeGroupSz, ssh->ctx->heap, DYNTYPE_MPINT);
        if (ssh->handshake->primeGroup == NULL) {
            /* Keep the pointer and size consistent. */
            ssh->handshake->primeGroupSz = 0;
            ret = WS_MEMORY_E;
        }
        else {
            WMEMCPY(ssh->handshake->primeGroup, primeGroup, primeGroupSz);
            ssh->handshake->primeGroupSz = primeGroupSz;
        }
    }

    if (ret == WS_SUCCESS) {
        if (primeGroup[0] & 0x80)
            primePad = 1;

        if (generator[0] & 0x80)
            generatorPad = 1;

        payloadSz = MSG_ID_SZ + (LENGTH_SZ * 2) +
                    primeGroupSz + primePad +
                    generatorSz + generatorPad;
        ret = PreparePacket(ssh, payloadSz);
    }

    if (ret == WS_SUCCESS) {
        output = ssh->outputBuffer.buffer;
        idx = ssh->outputBuffer.length;

        output[idx++] = MSGID_KEXDH_GEX_GROUP;

        c32toa(primeGroupSz + primePad, output + idx);
        idx += LENGTH_SZ;

        if (primePad) {
            output[idx++] = 0;
        }

        WMEMCPY(output + idx, primeGroup, primeGroupSz);
        idx += primeGroupSz;

        c32toa(generatorSz + generatorPad, output + idx);
        idx += LENGTH_SZ;

        if (generatorPad) {
            output[idx++] = 0;
        }

        WMEMCPY(output + idx, generator, generatorSz);
        idx += generatorSz;

        ssh->outputBuffer.length = idx;

        ret = BundlePacket(ssh);
    }

    if (ret == WS_SUCCESS) {
        WLOG_EXPECT_MSGID(MSGID_KEXDH_GEX_INIT);
        ssh->handshake->expectMsgId = MSGID_KEXDH_GEX_INIT;
        ret = wolfSSH_SendPacket(ssh);
    }

    WLOG(WS_LOG_DEBUG, "Leaving SendKexDhGexGroup(), ret = %d", ret);
    return ret;
}
#endif


int SendKexDhInit(WOLFSSH* ssh)
{
    byte* output;
    word32 idx = 0;
    word32 payloadSz;
#ifndef WOLFSSH_NO_DH
    const byte* primeGroup = NULL;
    word32 primeGroupSz = 0;
    const byte* generator = NULL;
    word32 generatorSz = 0;
#endif
    int ret = WS_SUCCESS;
    byte msgId = MSGID_KEXDH_INIT;
    byte expectMsgId = MSGID_KEXDH_REPLY;
    byte e[MAX_KEX_KEY_SZ+1]; /* plus 1 in case of padding. */
    word32 eSz = (word32)sizeof(e);
    byte  ePad = 0;

    WLOG(WS_LOG_DEBUG, "Entering SendKexDhInit()");

    switch (ssh->handshake->kexId) {
#ifndef WOLFSSH_NO_DH_GROUP1_SHA1
        case ID_DH_GROUP1_SHA1:
            ssh->handshake->useDh = 1;
            primeGroup = dhPrimeGroup1;
            primeGroupSz = dhPrimeGroup1Sz;
            generator = dhGenerator;
            generatorSz = dhGeneratorSz;
            break;
#endif
#ifndef WOLFSSH_NO_DH_GROUP14_SHA1
        case ID_DH_GROUP14_SHA1:
            ssh->handshake->useDh = 1;
            primeGroup = dhPrimeGroup14;
            primeGroupSz = dhPrimeGroup14Sz;
            generator = dhGenerator;
            generatorSz = dhGeneratorSz;
            break;
#endif
#ifndef WOLFSSH_NO_DH_GROUP14_SHA256
        case ID_DH_GROUP14_SHA256:
            ssh->handshake->useDh = 1;
            primeGroup = dhPrimeGroup14;
            primeGroupSz = dhPrimeGroup14Sz;
            generator = dhGenerator;
            generatorSz = dhGeneratorSz;
            break;
#endif
#ifndef WOLFSSH_NO_DH_GROUP16_SHA512
        case ID_DH_GROUP16_SHA512:
            ssh->handshake->useDh = 1;
            primeGroup = dhPrimeGroup16;
            primeGroupSz = dhPrimeGroup16Sz;
            generator = dhGenerator;
            generatorSz = dhGeneratorSz;
            break;
#endif
#ifndef WOLFSSH_NO_DH_GEX_SHA256
        case ID_DH_GEX_SHA256:
            ssh->handshake->useDh = 1;
            primeGroup = ssh->handshake->primeGroup;
            primeGroupSz = ssh->handshake->primeGroupSz;
            generator = ssh->handshake->generator;
            generatorSz = ssh->handshake->generatorSz;
            msgId = MSGID_KEXDH_GEX_INIT;
            expectMsgId = MSGID_KEXDH_GEX_REPLY;
            break;
#endif
#ifndef WOLFSSH_NO_ECDH_SHA2_NISTP256
        case ID_ECDH_SHA2_NISTP256:
            ssh->handshake->useEcdh = 1;
            msgId = MSGID_KEXECDH_INIT;
            break;
#endif
#ifndef WOLFSSH_NO_ECDH_SHA2_NISTP384
        case ID_ECDH_SHA2_NISTP384:
            ssh->handshake->useEcdh = 1;
            msgId = MSGID_KEXECDH_INIT;
            break;
#endif
#ifndef WOLFSSH_NO_ECDH_SHA2_NISTP521
        case ID_ECDH_SHA2_NISTP521:
            ssh->handshake->useEcdh = 1;
            msgId = MSGID_KEXECDH_INIT;
            break;
#endif
#ifndef WOLFSSH_NO_CURVE25519_SHA256
        case ID_CURVE25519_SHA256:
        case ID_CURVE25519_SHA256_LIBSSH:
            ssh->handshake->useCurve25519 = 1;
            msgId = MSGID_KEXECDH_INIT;
            break;
#endif
#ifndef WOLFSSH_NO_NISTP256_MLKEM768_SHA256
        case ID_NISTP256_MLKEM768_SHA256:
            ssh->handshake->useEcdh = 1;
            ssh->handshake->useMlKem = 1;
            msgId = MSGID_KEXKEM_INIT;
            break;
#endif
#ifndef WOLFSSH_NO_NISTP384_MLKEM1024_SHA384
        case ID_NISTP384_MLKEM1024_SHA384:
            ssh->handshake->useEcdh = 1;
            ssh->handshake->useMlKem = 1;
            msgId = MSGID_KEXKEM_INIT;
            break;
#endif
#ifndef WOLFSSH_NO_CURVE25519_MLKEM768_SHA256
        case ID_CURVE25519_MLKEM768_SHA256:
            ssh->handshake->useCurve25519 = 1;
            ssh->handshake->useMlKem = 1;
            msgId = MSGID_KEXKEM_INIT;
            break;
#endif
#ifndef WOLFSSH_NO_SNTRUP761X25519_SHA512
        case ID_SNTRUP761X25519_SHA512:
        case ID_SNTRUP761X25519_SHA512_OPENSSH:
            ssh->handshake->useCurve25519 = 1;
            ssh->handshake->useSntrup = 1;
            msgId = MSGID_KEXECDH_INIT;
            break;
#endif
        default:
            WLOG(WS_LOG_DEBUG, "Invalid algo: %u", ssh->handshake->kexId);
            ret = WS_INVALID_ALGO_ID;
    }


    if (ret == WS_SUCCESS) {
        if (ssh->handshake->useDh) {
#ifndef WOLFSSH_NO_DH
            DhKey* privKey = &ssh->handshake->privKey.dh;

            ret = wc_InitDhKey(privKey);
            if (ret == 0)
                ret = wc_DhSetKey(privKey, primeGroup, primeGroupSz,
                                  generator, generatorSz);
            if (ret == 0) {
                PRIVATE_KEY_UNLOCK();
                ret = wc_DhGenerateKeyPair(privKey, ssh->rng,
                                           ssh->handshake->x,
                                           &ssh->handshake->xSz,
                                           e, &eSz);
                PRIVATE_KEY_LOCK();
            }
#endif
        }
#if !defined(WOLFSSH_NO_CURVE25519_SHA256) || \
    !defined(WOLFSSH_NO_CURVE25519_MLKEM768_SHA256) || \
    !defined(WOLFSSH_NO_SNTRUP761X25519_SHA512)
        else if (ssh->handshake->useCurve25519) {
            /* Curve25519 alone or in a hybrid; a KEM part is added below. */
            curve25519_key* privKey = &ssh->handshake->privKey.curve25519;
            if (ret == 0)
                ret = wc_curve25519_init_ex(privKey, ssh->ctx->heap,
                                            INVALID_DEVID);
            if (ret == 0)
                ret = wc_curve25519_make_key(ssh->rng, CURVE25519_KEYSIZE,
                                             privKey);
            if (ret == 0) {
                PRIVATE_KEY_UNLOCK();
                ret = wc_curve25519_export_public_ex(privKey, e, &eSz,
                          EC25519_LITTLE_ENDIAN);
                PRIVATE_KEY_LOCK();
            }
        }
#endif /* Curve25519 or Curve25519+ML-KEM */
        else if (ssh->handshake->useEcdh) {
#if !defined(WOLFSSH_NO_ECDH)
            ecc_key* privKey = &ssh->handshake->privKey.ecc;
            int primeId = wcPrimeForId(ssh->handshake->kexId);

            if (primeId == ECC_CURVE_INVALID)
                ret = WS_INVALID_PRIME_CURVE;

            if (ret == 0)
                ret = wc_ecc_init_ex(privKey, ssh->ctx->heap,
                                     INVALID_DEVID);
#ifdef HAVE_WC_ECC_SET_RNG
            if (ret == 0)
                ret = wc_ecc_set_rng(privKey, ssh->rng);
#endif
            if (ret == 0)
                ret = wc_ecc_make_key_ex(ssh->rng,
                                     wc_ecc_get_curve_size_from_id(primeId),
                                     privKey, primeId);
            if (ret == 0) {
                PRIVATE_KEY_UNLOCK();
                ret = wc_ecc_export_x963(privKey, e, &eSz);
                PRIVATE_KEY_LOCK();
            }
#else
            ret = WS_INVALID_ALGO_ID;
#endif /* !defined(WOLFSSH_NO_ECDH) */
        }
        else {
            ret = WS_INVALID_ALGO_ID;
        }

#if !defined(WOLFSSH_NO_NISTP256_MLKEM768_SHA256) || \
    !defined(WOLFSSH_NO_NISTP384_MLKEM1024_SHA384) || \
    !defined(WOLFSSH_NO_CURVE25519_MLKEM768_SHA256)
        if (ret == WS_SUCCESS && ssh->handshake->useMlKem) {
            MlKemKey kem;
            word32 length_publickey = 0;
            word32 length_privatekey = 0;
            int mlKemType = WC_ML_KEM_768;

            WMEMSET(&kem, 0, sizeof(kem));

#ifndef WOLFSSH_NO_NISTP384_MLKEM1024_SHA384
            if (ssh->handshake->kexId == ID_NISTP384_MLKEM1024_SHA384) {
                mlKemType = WC_ML_KEM_1024;
            }
#endif

            if (ret == 0) {
                ret = wc_MlKemKey_Init(&kem, mlKemType, ssh->ctx->heap,
                                       INVALID_DEVID);
            }

            if (ret == 0) {
                ret = wc_MlKemKey_MakeKey(&kem, ssh->rng);
            }

            if (ret == 0) {
                ret = wc_MlKemKey_PublicKeySize(&kem, &length_publickey);
            }

            if (ret == 0) {
                ret = wc_MlKemKey_PrivateKeySize(&kem, &length_privatekey);
            }

            if (ret == 0) {
                /* Move ecc to the back and put PQ Key in the front. Note that
                 * this assumes the PQ public key is bigger than the ECC public
                 * key. */
                XMEMCPY(e + length_publickey, e, eSz);
                ret = wc_MlKemKey_EncodePublicKey(&kem, e, length_publickey);
                eSz += length_publickey;
            }

            if (ret == 0) {
                ret = wc_MlKemKey_EncodePrivateKey(&kem, ssh->handshake->x,
                                                   length_privatekey);
                ssh->handshake->xSz = length_privatekey;
            }

            wc_MlKemKey_Free(&kem);
        }
#endif /* ML-KEM hybrid algorithms */
#ifndef WOLFSSH_NO_SNTRUP761X25519_SHA512
        if (ret == WS_SUCCESS && ssh->handshake->useSntrup) {
            /* Q_C = sntrup761 pk || the X25519 pub made above */
            if (eSz != CURVE25519_KEYSIZE
                    || sizeof(e) < SNTRUP761X25519_QC_SZ
                    || sizeof(ssh->handshake->x)
                        < WS_SNTRUP761_SECRET_KEY_SIZE) {
                ret = WS_BUFFER_E;
            }
            if (ret == WS_SUCCESS) {
                WMEMMOVE(e + WS_SNTRUP761_PUBLIC_KEY_SIZE, e, eSz);
                ret = wsSntrup761_MakeKey(e, ssh->handshake->x, ssh->rng,
                        ssh->ctx->heap);
            }
            if (ret == WS_SUCCESS) {
                eSz += WS_SNTRUP761_PUBLIC_KEY_SIZE;
                ssh->handshake->xSz = WS_SNTRUP761_SECRET_KEY_SIZE;
            }
        }
#endif
        if (ret == 0) {
            ret = WS_SUCCESS;
        }
    }

    if (ret == WS_SUCCESS
#if !defined(WOLFSSH_NO_NISTP256_MLKEM768_SHA256) || \
    !defined(WOLFSSH_NO_NISTP384_MLKEM1024_SHA384) || \
    !defined(WOLFSSH_NO_CURVE25519_MLKEM768_SHA256)
        && !ssh->handshake->useMlKem
#endif
#ifndef WOLFSSH_NO_SNTRUP761X25519_SHA512
        && !ssh->handshake->useSntrup
#endif
#ifndef WOLFSSH_NO_CURVE25519_SHA256
        && !ssh->handshake->useCurve25519
#endif

       ) {
        ret = CreateMpint(e, &eSz, &ePad);
    }

    if (ret == WS_SUCCESS) {
        if (ePad == 1) {
            ssh->handshake->e[0] = 0;
        }
        WMEMCPY(ssh->handshake->e + ePad, e, eSz);
        ssh->handshake->eSz = eSz + ePad;

        payloadSz = MSG_ID_SZ + LENGTH_SZ + eSz + ePad;
        ret = PreparePacket(ssh, payloadSz);
    }

    if (ret == WS_SUCCESS) {
        output = ssh->outputBuffer.buffer;
        idx = ssh->outputBuffer.length;

        output[idx++] = msgId;

        c32toa(eSz + ePad, output + idx);
        idx += LENGTH_SZ;

        if (ePad) {
            output[idx] = 0;
            idx++;
        }

        WMEMCPY(output + idx, e, eSz);
        idx += eSz;

        ssh->outputBuffer.length = idx;

        ret = BundlePacket(ssh);
    }

    if (ret == WS_SUCCESS) {
        WLOG_EXPECT_MSGID(expectMsgId);
        ssh->handshake->expectMsgId = expectMsgId;
        ret = wolfSSH_SendPacket(ssh);
    }

    WLOG(WS_LOG_DEBUG, "Leaving SendKexDhInit(), ret = %d", ret);
    return ret;
}


int SendUnimplemented(WOLFSSH* ssh)
{
    byte* output;
    word32 idx = 0;
    int ret = WS_SUCCESS;

    if (ssh == NULL) {
        WLOG(WS_LOG_DEBUG, "Entering SendUnimplemented(), no parameter");
        ret = WS_BAD_ARGUMENT;
        WLOG(WS_LOG_DEBUG, "Leaving SendUnimplemented(), ret = %d", ret);
        return ret;
    }

    WLOG(WS_LOG_DEBUG,
         "Entering SendUnimplemented(), peerSeq = %u", ssh->peerSeq);

    if (ret == WS_SUCCESS)
        ret = PreparePacket(ssh, MSG_ID_SZ + LENGTH_SZ);

    if (ret == WS_SUCCESS) {
        output = ssh->outputBuffer.buffer;
        idx = ssh->outputBuffer.length;

        output[idx++] = MSGID_UNIMPLEMENTED;
        c32toa(ssh->peerSeq, output + idx);
        idx += UINT32_SZ;

        ssh->outputBuffer.length = idx;

        ret = BundlePacket(ssh);
    }

    if (ret == WS_SUCCESS)
        ret = wolfSSH_SendPacket(ssh);

    WLOG(WS_LOG_DEBUG, "Leaving SendUnimplemented(), ret = %d", ret);
    return ret;
}


int SendDisconnect(WOLFSSH* ssh, word32 reason)
{
    byte* output;
    word32 idx = 0;
    int ret = WS_SUCCESS;

    if (ssh == NULL)
        ret = WS_BAD_ARGUMENT;

    /* Mark the session over before the send. A partial or failed send
     * still ends it. */
    if (ret == WS_SUCCESS)
        ssh->disconnected = 1;

    if (ret == WS_SUCCESS)
        ret = PreparePacket(ssh, MSG_ID_SZ + UINT32_SZ + (LENGTH_SZ * 2));

    if (ret == WS_SUCCESS) {
        output = ssh->outputBuffer.buffer;
        idx = ssh->outputBuffer.length;

        output[idx++] = MSGID_DISCONNECT;
        c32toa(reason, output + idx);
        idx += UINT32_SZ;
        c32toa(0, output + idx);
        idx += LENGTH_SZ;
        c32toa(0, output + idx);
        idx += LENGTH_SZ;

        ssh->outputBuffer.length = idx;

        /* DISCONNECT is never held (see IsHeldWhileKeying()), so frame it
         * directly. HoldPacket() and ReleaseHeldPackets() send a DISCONNECT
         * on failure: this keeps that path from calling back into them. */
        ret = FramePacket(ssh, 0);
    }

    /* The packet is in the output buffer now, so a short send below leaves
     * something worth flushing. */
    if (ret == WS_SUCCESS)
        ssh->disconnectTxd = 1;

    if (ret == WS_SUCCESS)
        ret = wolfSSH_SendPacket(ssh);

    return ret;
}


int SendIgnore(WOLFSSH* ssh, const unsigned char* data, word32 dataSz)
{
    byte* output;
    word32 idx = 0;
    int ret = WS_SUCCESS;

    if (ssh == NULL || (data == NULL && dataSz > 0))
        ret = WS_BAD_ARGUMENT;

    /* Also keeps the size sums in PreparePacket() from wrapping. */
    if (ret == WS_SUCCESS && dataSz > MAX_IGNORE_DATA_SZ)
        ret = WS_BAD_ARGUMENT;

    if (ret == WS_SUCCESS)
        ret = PreparePacket(ssh, MSG_ID_SZ + LENGTH_SZ + dataSz);

    if (ret == WS_SUCCESS) {
        output = ssh->outputBuffer.buffer;
        idx = ssh->outputBuffer.length;

        output[idx++] = MSGID_IGNORE;
        c32toa(dataSz, output + idx);
        idx += LENGTH_SZ;
        if (dataSz > 0) {
            WMEMCPY(output + idx, data, dataSz);
            idx += dataSz;
        }

        ssh->outputBuffer.length = idx;

        ret = BundlePacket(ssh);
    }

    if (ret == WS_SUCCESS)
        ret = wolfSSH_SendPacket(ssh);

    return ret;
}

/* Contract in internal.h. */
int SendPacketDelivered(WOLFSSH* ssh, word32 flushes, int ret)
{
    return ssh->txFlushCount != flushes || ret == WS_WANT_WRITE;
}


int SendGlobalRequest(WOLFSSH* ssh,
        const unsigned char* data, word32 dataSz, int reply, int* sent)
{
    byte* output;
    word32 idx = 0;
    int ret = WS_SUCCESS;

    if (sent != NULL)
        *sent = 0;

    if (ssh == NULL || (data == NULL && dataSz > 0))
        ret = WS_BAD_ARGUMENT;

    WLOG(WS_LOG_DEBUG, "Enter SendGlobalRequest");

    if (ret == WS_SUCCESS)
        ret = PreparePacket(ssh, MSG_ID_SZ + LENGTH_SZ + dataSz + BOOLEAN_SZ);

    if (ret == WS_SUCCESS) {
        output = ssh->outputBuffer.buffer;
        idx = ssh->outputBuffer.length;

        output[idx++] = MSGID_GLOBAL_REQUEST;
        c32toa(dataSz, output + idx);
        idx += LENGTH_SZ;
        if (dataSz > 0) {
            WMEMCPY(output + idx, data, dataSz);
            idx += dataSz;
        }

        output[idx++] = reply;

        ssh->outputBuffer.length = idx;

        ret = BundlePacket(ssh);
    }

    if (ret == WS_SUCCESS) {
        word32 flushes = ssh->txFlushCount;

        ret = wolfSSH_SendPacket(ssh);

        if (sent != NULL)
            *sent = SendPacketDelivered(ssh, flushes, ret);
    }

    WLOG(WS_LOG_DEBUG, "Leaving SendGlobalRequest(), ret = %d", ret);

    return ret;
}


#ifdef WOLFSSH_FWD
/* Send a "tcpip-forward" or "cancel-tcpip-forward" global request. The bind
 * address and port follow the want-reply boolean, an ordering the generic
 * SendGlobalRequest() framing cannot express. RFC 4254 7.1.
 *
 * What FwdRemotePrepare() built for the request is settled here rather than by
 * the caller, since it has to happen inside the send window. */
int SendGlobalRequestFwd(WOLFSSH* ssh,
        const char* bindAddr, word32 bindPort, int isCancel, int wantReply,
        WOLFSSH_FWD_PENDING* pend)
{
    byte* output;
    word32 idx = 0;
    word32 reqNameSz;
    word32 bindAddrSz;
    const char* reqName;
    int sent = 0;
    int ret = WS_SUCCESS;

    WLOG(WS_LOG_DEBUG, "Entering SendGlobalRequestFwd()");

    if (ssh == NULL || bindAddr == NULL)
        ret = WS_BAD_ARGUMENT;

    if (ret == WS_SUCCESS) {
        reqName = isCancel ? "cancel-tcpip-forward" : "tcpip-forward";
        reqNameSz = (word32)WSTRLEN(reqName);
        bindAddrSz = (word32)WSTRLEN(bindAddr);

        ret = PreparePacket(ssh, MSG_ID_SZ + LENGTH_SZ + reqNameSz + BOOLEAN_SZ
                + LENGTH_SZ + bindAddrSz + UINT32_SZ);
    }

    if (ret == WS_SUCCESS) {
        output = ssh->outputBuffer.buffer;
        idx = ssh->outputBuffer.length;

        output[idx++] = MSGID_GLOBAL_REQUEST;
        c32toa(reqNameSz, output + idx);
        idx += LENGTH_SZ;
        WMEMCPY(output + idx, reqName, reqNameSz);
        idx += reqNameSz;
        output[idx++] = (byte)(wantReply != 0);
        c32toa(bindAddrSz, output + idx);
        idx += LENGTH_SZ;
        WMEMCPY(output + idx, bindAddr, bindAddrSz);
        idx += bindAddrSz;
        c32toa(bindPort, output + idx);
        idx += UINT32_SZ;

        ssh->outputBuffer.length = idx;

        ret = BundlePacket(ssh);
    }

    if (ret == WS_SUCCESS) {
        word32 flushes = ssh->txFlushCount;

        ret = SendPacketFlush(ssh);
        sent = SendPacketDelivered(ssh, flushes, ret);
    }

    /* Whether the peer will bind the listener, not whether this call
     * succeeded: a request still framed and waiting to flush reaches it. Only
     * what never left unwinds. */
    if (sent)
        FwdPendingCommit(ssh, pend);
    else
        FwdPendingDiscard(ssh, pend);

    /* Held back until the commit is done. The callback can reenter and send a
     * request of its own, which goes out behind this one, and the last request
     * sent is the one that governs. */
    if (ret == WS_SUCCESS)
        ret = HighwaterCheck(ssh, WOLFSSH_HWSIDE_TRANSMIT);

    WLOG(WS_LOG_DEBUG, "Leaving SendGlobalRequestFwd(), ret = %d", ret);

    return ret;
}
#endif /* WOLFSSH_FWD */

static const char cannedLangTag[] = "en-us";
static const word32 cannedLangTagSz = (word32)sizeof(cannedLangTag) - 1;


int SendDebug(WOLFSSH* ssh, byte alwaysDisplay, const char* msg)
{
    word32 msgSz;
    byte* output;
    word32 idx = 0;
    int ret = WS_SUCCESS;

    if (ssh == NULL)
        ret = WS_BAD_ARGUMENT;

    if (ret == WS_SUCCESS) {
        msgSz = (msg != NULL) ? (word32)WSTRLEN(msg) : 0;

        ret = PreparePacket(ssh,
                            MSG_ID_SZ + BOOLEAN_SZ + (LENGTH_SZ * 2) +
                            msgSz + cannedLangTagSz);
    }

    if (ret == WS_SUCCESS) {
        output = ssh->outputBuffer.buffer;
        idx = ssh->outputBuffer.length;

        output[idx++] = MSGID_DEBUG;
        output[idx++] = (alwaysDisplay != 0);
        c32toa(msgSz, output + idx);
        idx += LENGTH_SZ;
        if (msgSz > 0) {
            WMEMCPY(output + idx, msg, msgSz);
            idx += msgSz;
        }
        c32toa(cannedLangTagSz, output + idx);
        idx += LENGTH_SZ;
        WMEMCPY(output + idx, cannedLangTag, cannedLangTagSz);
        idx += cannedLangTagSz;

        ssh->outputBuffer.length = idx;

        ret = BundlePacket(ssh);
    }

    if (ret == WS_SUCCESS)
        ret = wolfSSH_SendPacket(ssh);

    return ret;
}


int SendServiceRequest(WOLFSSH* ssh, byte serviceId)
{
    const char* serviceName;
    word32 serviceNameSz;
    byte* output;
    word32 idx;
    int ret = WS_SUCCESS;

    WLOG(WS_LOG_DEBUG, "Entering SendServiceRequest()");

    if (ssh == NULL)
        ret = WS_BAD_ARGUMENT;

    if (ret == WS_SUCCESS) {
        serviceName = IdToName(serviceId);
        serviceNameSz = (word32)WSTRLEN(serviceName);

        ret = PreparePacket(ssh, MSG_ID_SZ + LENGTH_SZ + serviceNameSz);
    }

    if (ret == WS_SUCCESS) {
        output = ssh->outputBuffer.buffer;
        idx = ssh->outputBuffer.length;

        output[idx++] = MSGID_SERVICE_REQUEST;
        c32toa(serviceNameSz, output + idx);
        idx += LENGTH_SZ;
        WMEMCPY(output + idx, serviceName, serviceNameSz);
        idx += serviceNameSz;

        ssh->outputBuffer.length = idx;
        ret = BundlePacket(ssh);
    }

    if (ret == WS_SUCCESS)
        ret = wolfSSH_SendPacket(ssh);

    WLOG(WS_LOG_DEBUG, "Leaving SendServiceRequest(), ret = %d", ret);
    return ret;
}


int SendServiceAccept(WOLFSSH* ssh, byte serviceId)
{
    const char* serviceName;
    word32 serviceNameSz;
    byte* output;
    word32 idx;
    int ret = WS_SUCCESS;

    if (ssh == NULL)
        ret = WS_BAD_ARGUMENT;

    if (ret == WS_SUCCESS) {
        serviceName = IdToName(serviceId);
        serviceNameSz = (word32)WSTRLEN(serviceName);
        ret = PreparePacket(ssh, MSG_ID_SZ + LENGTH_SZ + serviceNameSz);
    }

    if (ret == WS_SUCCESS) {
        output = ssh->outputBuffer.buffer;
        idx = ssh->outputBuffer.length;

        output[idx++] = MSGID_SERVICE_ACCEPT;
        c32toa(serviceNameSz, output + idx);
        idx += LENGTH_SZ;
        WMEMCPY(output + idx, serviceName, serviceNameSz);
        idx += serviceNameSz;

        ssh->outputBuffer.length = idx;

        ret = BundlePacket(ssh);
    }

    if (ret == WS_SUCCESS)
        ret = SendUserAuthBanner(ssh);

    return ret;
}


#ifndef NO_WOLFSSH_SERVER

#define WS_EXTINFO_EXTENSION_COUNT 1
static const char serverSigAlgsName[] = "server-sig-algs";


static int SendExtInfoServer(WOLFSSH* ssh)
{
    byte* output;
    word32 idx;
    word32 keyAlgoNamesSz = 0;
    word32 serverSigAlgsNameSz = 0;
    int ret = WS_SUCCESS;

    WLOG(WS_LOG_DEBUG, "Entering SendExtInfoServer()");

    if (ret == WS_SUCCESS) {
        keyAlgoNamesSz = AlgoListSz(ssh->algoListKeyAccepted);
        serverSigAlgsNameSz = AlgoListSz(serverSigAlgsName);
        ret = PreparePacket(ssh, MSG_ID_SZ + UINT32_SZ + (LENGTH_SZ * 2)
                + serverSigAlgsNameSz + keyAlgoNamesSz);
    }

    if (ret == WS_SUCCESS) {
        output = ssh->outputBuffer.buffer;
        idx = ssh->outputBuffer.length;

        output[idx++] = MSGID_EXT_INFO;
        c32toa(WS_EXTINFO_EXTENSION_COUNT, output + idx);
        idx += UINT32_SZ;

        c32toa(serverSigAlgsNameSz, output + idx);
        idx += LENGTH_SZ;
        WMEMCPY(output + idx, serverSigAlgsName, serverSigAlgsNameSz);
        idx += serverSigAlgsNameSz;

        c32toa(keyAlgoNamesSz, output + idx);
        idx += LENGTH_SZ;
        /* List may be cleared (NULL). */
        if (keyAlgoNamesSz > 0) {
            WMEMCPY(output + idx, ssh->algoListKeyAccepted, keyAlgoNamesSz);
            idx += keyAlgoNamesSz;
        }

        ssh->outputBuffer.length = idx;

        ret = BundlePacket(ssh);
    }

    if (ret == WS_SUCCESS) {
        ssh->sendExtInfo = 0;
        ssh->extInfoSent = 1; /* RFC 8308 section 2.4 ext. info should only be
                               * sent after SSH_MSG_NEWKEYS or after
                               * SSH_MSG_USERAUTH_SUCCESS. Not on re-key */
        ret = wolfSSH_SendPacket(ssh);
    }

    WLOG(WS_LOG_DEBUG, "Leaving SendExtInfoServer(), ret = %d", ret);
    return ret;
}
#endif /* NO_WOLFSSH_SERVER */


#ifndef NO_WOLFSSH_CLIENT
static int SendExtInfoClient(WOLFSSH* ssh)
{
    int ret = WS_SUCCESS;

    WOLFSSH_UNUSED(ssh);
    WLOG(WS_LOG_DEBUG, "Entering SendExtInfoClient()");
    /* This is currently a stub. Our client doesn't have anything to say. */
    WLOG(WS_LOG_DEBUG, "Leaving SendExtInfoClient(), ret = %d", ret);

    return ret;
}
#endif /* NO_WOLFSSH_CLIENT */


int SendExtInfo(WOLFSSH* ssh)
{
    int ret = WS_SUCCESS;

    WLOG(WS_LOG_DEBUG, "Entering SendExtInfo()");

    if (ssh == NULL || ssh->ctx == NULL) {
        ret = WS_BAD_ARGUMENT;
    }

    if (ret == WS_SUCCESS) {
        /* Disabling server and client is checked at compile time. */
    #ifndef NO_WOLFSSH_SERVER
        if (ssh->ctx->side == WOLFSSH_ENDPOINT_SERVER) {
            ret = SendExtInfoServer(ssh);
        }
    #endif
    #ifndef NO_WOLFSSH_CLIENT
        if (ssh->ctx->side == WOLFSSH_ENDPOINT_CLIENT) {
            ret = SendExtInfoClient(ssh);
        }
    #endif
    }

    WLOG(WS_LOG_DEBUG, "Leaving SendExtInfo(), ret = %d", ret);
    return ret;
}


/* Updates the payload size, and maybe loads keys. */
static int PrepareUserAuthRequestPassword(WOLFSSH* ssh, word32* payloadSz,
        const WS_UserAuthData* authData)
{
    int ret = WS_SUCCESS;

    if (ssh == NULL || payloadSz == NULL || authData == NULL)
        ret = WS_BAD_ARGUMENT;

    if (ret == WS_SUCCESS) {
        word32 addSz = BOOLEAN_SZ + LENGTH_SZ;
        if (MAX_PACKET_SZ < *payloadSz ||
            MAX_PACKET_SZ - *payloadSz < addSz ||
            MAX_PACKET_SZ - *payloadSz - addSz <
                authData->sf.password.passwordSz) {
            ret = WS_BUFFER_E;
        }
        else {
            *payloadSz += addSz + authData->sf.password.passwordSz;
        }
    }

    return ret;
}


static int BuildUserAuthRequestPassword(WOLFSSH* ssh,
        byte* output, word32* idx,
        const WS_UserAuthData* authData)
{
    int ret = WS_SUCCESS;
    word32 begin;

    if (ssh == NULL || output == NULL || idx == NULL || authData == NULL)
        ret = WS_BAD_ARGUMENT;

    if (ret == WS_SUCCESS) {
        begin = *idx;
        output[begin++] = 0; /* Boolean "FALSE" for password change */
        c32toa(authData->sf.password.passwordSz, output + begin);
        begin += LENGTH_SZ;
        WMEMCPY(output + begin, authData->sf.password.password,
                authData->sf.password.passwordSz);
        begin += authData->sf.password.passwordSz;
        *idx = begin;
    }

    return ret;
}

#ifdef WOLFSSH_KEYBOARD_INTERACTIVE
static int PrepareUserAuthRequestKeyboard(WOLFSSH* ssh, word32* payloadSz,
        const WS_UserAuthData* authData)
{
    int ret = WS_SUCCESS;
    word32 entry;

    if (ssh == NULL || payloadSz == NULL || authData == NULL)
        ret = WS_BAD_ARGUMENT;

    if (ret == WS_SUCCESS)
    {
        *payloadSz += LENGTH_SZ * 3;
        if (authData->sf.keyboard.promptName) {
            *payloadSz += authData->sf.keyboard.promptNameSz;
        }
        if (authData->sf.keyboard.promptInstruction) {
            *payloadSz += authData->sf.keyboard.promptInstructionSz;
        }
        if (authData->sf.keyboard.promptLanguage) {
            *payloadSz += authData->sf.keyboard.promptLanguageSz;
        }
        *payloadSz += LENGTH_SZ;

        for (entry = 0; entry < authData->sf.keyboard.promptCount; entry++) {
            *payloadSz += LENGTH_SZ +
                authData->sf.keyboard.promptLengths[entry];
            *payloadSz += BOOLEAN_SZ;
        }
    }

    return ret;
}


static int BuildUserAuthRequestKeyboard(WOLFSSH* ssh, byte* output, word32* idx,
        const WS_UserAuthData* authData)
{
    int ret = WS_SUCCESS;
    word32 begin;
    word32 entry;

    if (ssh == NULL || output == NULL || idx == NULL || authData == NULL)
        ret = WS_BAD_ARGUMENT;

    if (ret == WS_SUCCESS) {
        begin = *idx;
        if (authData->sf.keyboard.promptName) {
            word32 slen = authData->sf.keyboard.promptNameSz;
            c32toa(slen, output + begin);
            begin += LENGTH_SZ;
            WMEMCPY(output + begin, authData->sf.keyboard.promptName, slen);
            begin += slen;
        }
        else {
            c32toa(0, output + begin);
            begin += LENGTH_SZ;
        }
        if (authData->sf.keyboard.promptInstruction) {
            word32 slen = authData->sf.keyboard.promptInstructionSz;
            c32toa(slen, output + begin);
            begin += LENGTH_SZ;
            WMEMCPY(output + begin, authData->sf.keyboard.promptInstruction, slen);
            begin += slen;
        }
        else {
            c32toa(0, output + begin);
            begin += LENGTH_SZ;
        }
        if (authData->sf.keyboard.promptLanguage) {
            word32 slen = authData->sf.keyboard.promptLanguageSz;
            c32toa(slen, output + begin);
            begin += LENGTH_SZ;
            WMEMCPY(output + begin, authData->sf.keyboard.promptLanguage, slen);
            begin += slen;
        }
        else {
            c32toa(0, output + begin);
            begin += LENGTH_SZ;
        }
        c32toa(authData->sf.keyboard.promptCount, output + begin);
        begin += LENGTH_SZ;
        for (entry = 0; entry < authData->sf.keyboard.promptCount;
                entry++) {
            c32toa(authData->sf.keyboard.promptLengths[entry], output + begin);
            begin += LENGTH_SZ;
            WMEMCPY(output + begin, authData->sf.keyboard.prompts[entry],
                    authData->sf.keyboard.promptLengths[entry]);
            begin += authData->sf.keyboard.promptLengths[entry];
            /* RFC 4251 booleans are 0 or 1. */
            output[begin] = (authData->sf.keyboard.promptEcho[entry] != 0);
            begin++;
        }
        *idx = begin;
    }

    return ret;
}

int SendUserAuthKeyboardRequest(WOLFSSH* ssh, WS_UserAuthData* authData)
{
    byte* output;
    word32 idx;
    word32 payloadSz = 0;
    int ret = WS_SUCCESS;
    int delivered = 0;

    WLOG(WS_LOG_DEBUG, "Entering SendUserAuthKeyboardRequest()");


    if (ssh == NULL || ssh->ctx == NULL|| authData == NULL) {
        return WS_BAD_ARGUMENT;
    }

    if (ret == WS_SUCCESS && ssh->ctx->userAuthCb == NULL) {
        WLOG(WS_LOG_DEBUG, "SendUserAuthKeyboardRequest called with no Cb set");
        ret = WS_BAD_USAGE;
    }

    if (ret == WS_SUCCESS) {
        authData->type = WOLFSSH_USERAUTH_KEYBOARD;
        ret = ssh->ctx->userAuthCb(WOLFSSH_USERAUTH_KEYBOARD_SETUP, authData,
                               ssh->userAuthCtx);
        if (ret == WOLFSSH_USERAUTH_SUCCESS) {
            ret = WS_SUCCESS;
        }
        else if (ret == WOLFSSH_USERAUTH_WOULD_BLOCK) {
            /* Not a decline; retry on the next pass like the other
             * handlers, uncharged. */
            WLOG(WS_LOG_DEBUG, "SUAKR: keyboard setup callback would block");
            ssh->kbSetupPending = 0;
            return WS_AUTH_PENDING;
        }
        else if (ret == WOLFSSH_USERAUTH_REJECTED) {
            /* A hard rejection ends the session here as it does in the other
             * methods. Count before failing: a send that blocks returns
             * WS_WANT_WRITE, which isn't fatal on its own. */
            WLOG(WS_LOG_DEBUG, "SUAKR: keyboard setup rejected");
            ssh->kbSetupPending = 0;
            (void)SendUserAuthFailureCount(ssh, 0, 1);
            return WS_USER_AUTH_E;
        }
        else {
            WLOG(WS_LOG_DEBUG, "Issue with keyboard auth setup, try another "
                "auth type");
            /* No INFO_REQUEST sent, so charge the setup rejection here; else a
             * peer loops unbounded on rejected setups. */
            ssh->kbSetupPending = 0;
            return SendUserAuthFailureCount(ssh, 0, 1);
        }
    }

    if (ret == WS_SUCCESS) {
        if (authData->sf.keyboard.promptCount > WOLFSSH_MAX_PROMPTS) {
            ret = WS_BAD_USAGE;
        }
    }

    if (ret == WS_SUCCESS && authData->sf.keyboard.promptCount > 0) {
        /* RFC 4256 section 3.3 forbids an empty prompt. Check before
         * sizing, so both passes see the same entries. */
        word32 entry;

        if (authData->sf.keyboard.promptLengths == NULL ||
                authData->sf.keyboard.prompts == NULL ||
                authData->sf.keyboard.promptEcho == NULL) {
            WLOG(WS_LOG_DEBUG, "SUAKR: keyboard setup left a prompt array "
                "unset");
            ret = WS_BAD_USAGE;
        }

        for (entry = 0; ret == WS_SUCCESS &&
                entry < authData->sf.keyboard.promptCount; entry++) {
            if (authData->sf.keyboard.promptLengths[entry] == 0 ||
                    authData->sf.keyboard.prompts[entry] == NULL) {
                WLOG(WS_LOG_DEBUG, "SUAKR: prompt %u is empty", entry);
                ret = WS_BAD_USAGE;
            }
            /* The sizing pass sums these into a word32. */
            else if (authData->sf.keyboard.promptLengths[entry] >
                    WOLFSSH_MAX_PROMPT_SZ) {
                WLOG(WS_LOG_DEBUG, "SUAKR: prompt %u too long", entry);
                ret = WS_BAD_USAGE;
            }
        }
    }

    if (ret == WS_SUCCESS) {
        ssh->kbAuth.promptCount = authData->sf.keyboard.promptCount;
    }

    payloadSz = MSG_ID_SZ;
    if (ret == WS_SUCCESS) {
        ret = PrepareUserAuthRequestKeyboard(ssh, &payloadSz, authData);
    }

    if (ret == WS_SUCCESS) {
        ret = PreparePacket(ssh, payloadSz);
    }

    if (ret == WS_SUCCESS) {
        output = ssh->outputBuffer.buffer;
        idx = ssh->outputBuffer.length;

        output[idx++] = MSGID_USERAUTH_INFO_REQUEST;

        ret = BuildUserAuthRequestKeyboard(ssh, output, &idx, authData);
    }

    if (ret == WS_SUCCESS) {
        ssh->outputBuffer.length = idx;
        ret = BundlePacket(ssh);
    }

    if (ret == WS_SUCCESS) {
        word32 flushes = ssh->txFlushCount;

        ret = wolfSSH_SendPacket(ssh);
        delivered = SendPacketDelivered(ssh, flushes, ret);
    }

    if (delivered) {
        /* INFO_REQUEST sent or buffered, whatever the highwater check made
         * of it; the exchange is now outstanding. */
        ssh->kbSetupPending = 1;
    }
    else {
        PurgePacket(ssh);
    }

    WLOG(WS_LOG_DEBUG, "Leaving SendUserAuthKeyboardRequest(), ret = %d", ret);

    return ret;
}

static int PrepareUserAuthResponseKeyboard(WOLFSSH* ssh, word32* payloadSz,
        const WS_UserAuthData* authData)
{
    int ret = WS_SUCCESS;
    word32 entry;

    if (ssh == NULL || payloadSz == NULL || authData == NULL)
        ret = WS_BAD_ARGUMENT;

    if (ret == WS_SUCCESS)
    {
        *payloadSz += LENGTH_SZ;
        for (entry = 0; entry < authData->sf.keyboard.responseCount; entry++) {
            *payloadSz += LENGTH_SZ +
                authData->sf.keyboard.responseLengths[entry];
        }
    }

    return ret;
}


static int BuildUserAuthResponseKeyboard(WOLFSSH* ssh, byte* output, word32* idx,
        const WS_UserAuthData* authData)
{
    int ret = WS_SUCCESS;
    word32 begin;
    word32 entry;

    if (ssh == NULL || output == NULL || idx == NULL || authData == NULL)
        ret = WS_BAD_ARGUMENT;

    if (ret == WS_SUCCESS &&
        authData->sf.keyboard.promptCount !=
        authData->sf.keyboard.responseCount) {

        ret = WS_USER_AUTH_E;
        WLOG(WS_LOG_DEBUG, "Not enough answers provided for prompts");
    }

    if (ret == WS_SUCCESS) {
        begin = *idx;
        c32toa(authData->sf.keyboard.responseCount, output + begin);
        begin += LENGTH_SZ;
        for (entry = 0; entry < authData->sf.keyboard.responseCount; entry++) {
            c32toa(authData->sf.keyboard.responseLengths[entry], output + begin);
            begin += LENGTH_SZ;
            WMEMCPY(output + begin, authData->sf.keyboard.responses[entry],
                    authData->sf.keyboard.responseLengths[entry]);
            begin += authData->sf.keyboard.responseLengths[entry];
        }
        *idx = begin;
    }

    return ret;
}
#endif

#ifndef WOLFSSH_NO_RSA
#if defined(WOLFSSH_OSSH_CERTS) && !defined(WOLFSSH_NO_OSSH_CERT_RSA)
/* The rsa-sha2-* variant for an OpenSSH RSA certificate's name and hash.
 * A certificate name in server-sig-algs decides first, then the plain
 * rsa-sha2-* names. With no server-sig-algs, the canned order decides, as
 * for ssh-rsa. */
static byte ClientOsshRsaCertSigId(WOLFSSH* ssh)
{
    if (ssh->peerSigAlgsSeen && ssh->peerOsshRsaCertSigId != ID_UNKNOWN)
        return ssh->peerOsshRsaCertSigId;
    if (ssh->peerSigAlgsSeen)
        return OsshRsaCertSigId(ssh->peerSigId, ssh->peerSigIdSz);
    return OsshRsaCertSigId(cannedKeyAlgoClient, cannedKeyAlgoClientSz);
}
#endif

static int PrepareUserAuthRequestRsa(WOLFSSH* ssh, word32* payloadSz,
        const WS_UserAuthData* authData, WS_KeySignature* keySig)
{
    int ret = WS_SUCCESS;

    if (ssh == NULL || payloadSz == NULL || authData == NULL || keySig == NULL)
        ret = WS_BAD_ARGUMENT;

    if (ret == WS_SUCCESS)
        ret = wc_InitRsaKey(&keySig->ks.rsa.key, NULL);

    if (ret == WS_SUCCESS) {
        word32 idx = 0;
        #ifdef WOLFSSH_AGENT
        if (ssh->agentEnabled) {
            const byte* blobType = NULL;
            word32 blobTypeSz = 0;

            /* Decode only a blob of the key type the request names. */
            ret = GetStringRef(&blobTypeSz, &blobType,
                    authData->sf.publicKey.publicKey,
                    authData->sf.publicKey.publicKeySz, &idx);
            if (ret == WS_SUCCESS && NameToId((const char*)blobType,
                    blobTypeSz) != keySig->keyId) {
                WLOG(WS_LOG_DEBUG, "SUAR: agent key blob type mismatch");
                ret = WS_INVALID_ALGO_ID;
            }
            if (ret == WS_SUCCESS) {
                idx = 0;
                ret = GetOpenSshPublicKey(keySig,
                        authData->sf.publicKey.publicKey,
                        authData->sf.publicKey.publicKeySz, &idx);
            }
        }
        else
        #endif /* WOLFSSH_AGENT */
        #ifdef WOLFSSH_TPM
        if (authData->sf.publicKey.privateKey == NULL ||
            authData->sf.publicKey.privateKeySz == 0) {
            ret = GetOpenSshPublicKey(keySig,
                    authData->sf.publicKey.publicKey,
                    authData->sf.publicKey.publicKeySz, &idx);
        }
        else
        #endif
        {
            ret = wc_RsaPrivateKeyDecode(authData->sf.publicKey.privateKey,
                    &idx, &keySig->ks.rsa.key,
                    authData->sf.publicKey.privateKeySz);
            if (ret != 0) {
                idx = 0;
                ret = GetOpenSshKey(keySig,
                        authData->sf.publicKey.privateKey,
                        authData->sf.publicKey.privateKeySz, &idx);
            }
        }
    }

    if (ret == WS_SUCCESS) {
        if (authData->sf.publicKey.hasSignature) {
            int sigSz = wc_RsaEncryptSize(&keySig->ks.rsa.key);

            if (sigSz >= 0) {
                *payloadSz += (LENGTH_SZ * 3) + (word32)sigSz +
                        keySig->sigNameSz;
                keySig->sigSz = sigSz;
            }
            else
                ret = sigSz;
        }
    }

    return ret;
}


static int BuildUserAuthRequestRsa(WOLFSSH* ssh,
        byte* output, word32* idx,
        const WS_UserAuthData* authData,
        const byte* sigStart, word32 sigStartIdx,
        WS_KeySignature* keySig)
{
    wc_HashAlg hash;
    byte digest[WC_MAX_DIGEST_SIZE];
    word32 digestSz = 0;
    word32 begin;
    enum wc_HashType hashId = WC_HASH_TYPE_SHA;
    int ret = WS_SUCCESS;
    byte* checkData = NULL;
    word32 checkDataSz = 0;
    byte effSigId;

    if (ssh == NULL || output == NULL || idx == NULL || authData == NULL ||
            sigStart == NULL || keySig == NULL) {
        ret = WS_BAD_ARGUMENT;
        return ret;
    }

    begin = *idx;
    effSigId = keySig->sigId;

#if defined(WOLFSSH_OSSH_CERTS) && !defined(WOLFSSH_NO_OSSH_CERT_RSA)
    /* An OpenSSH RSA certificate is dispatched by its cert id, but the
     * signature itself is rsa-sha2-*. */
    if (keySig->sigId == ID_OSSH_CERT_RSA) {
        effSigId = ClientOsshRsaCertSigId(ssh);
    }
#endif

    if (ret == WS_SUCCESS) {
        hashId = HashForId(effSigId);
        if (hashId == WC_HASH_TYPE_NONE)
            ret = WS_INVALID_ALGO_ID;
    }
    if (ret == WS_SUCCESS) {
        int checkSz = wc_HashGetDigestSize(hashId);
        if (checkSz > 0)
            digestSz = (word32)checkSz;
        else
            ret = WS_INVALID_ALGO_ID;
    }
    if (ret == WS_SUCCESS) {
        checkDataSz = LENGTH_SZ + ssh->sessionIdSz + (begin - sigStartIdx);
        checkData = (byte*)WMALLOC(checkDataSz, ssh->ctx->heap, DYNTYPE_TEMP);
        if (checkData == NULL)
            ret = WS_MEMORY_E;
    }

    if (ret == WS_SUCCESS) {
        word32 i = 0;

        c32toa(ssh->sessionIdSz, checkData + i);
        i += LENGTH_SZ;
        WMEMCPY(checkData + i, ssh->sessionId, ssh->sessionIdSz);
        i += ssh->sessionIdSz;
        WMEMCPY(checkData + i, sigStart, begin - sigStartIdx);
    }

    #ifdef WOLFSSH_AGENT
    if (ssh->agentEnabled) {
        /* Size the agent's reply room from the requested signature algorithm */
        word32 agentSigSz = (LENGTH_SZ * 2) + keySig->sigSz +
                (word32)WSTRLEN(IdToName(effSigId));
        word32 agentFlags = 0;
        const byte* agentSigName = NULL;
        word32 agentSigNameSz = 0;
        word32 nameIdx = 0;

        /* Ask the agent for the signature algorithm the request names. */
        if (effSigId == ID_RSA_SHA2_256)
            agentFlags = AGENT_SIGN_RSA_SHA2_256;
        else if (effSigId == ID_RSA_SHA2_512)
            agentFlags = AGENT_SIGN_RSA_SHA2_512;

        if (ret == WS_SUCCESS) {
            WLOG(WS_LOG_INFO, "Signing with RSA through the agent.");
            ret = wolfSSH_AGENT_SignRequest(ssh, checkData, checkDataSz,
                    output + begin + LENGTH_SZ, &agentSigSz,
                    authData->sf.publicKey.publicKey,
                    authData->sf.publicKey.publicKeySz, agentFlags);
        }
        /* An agent that ignores the flags signs with another algorithm. */
        if (ret == WS_SUCCESS) {
            ret = GetStringRef(&agentSigNameSz, &agentSigName,
                    output + begin + LENGTH_SZ, agentSigSz, &nameIdx);
        }
        if (ret == WS_SUCCESS && NameToId((const char*)agentSigName,
                agentSigNameSz) != effSigId) {
            WLOG(WS_LOG_DEBUG, "SUAR: agent signed with another algorithm");
            ret = WS_INVALID_ALGO_ID;
        }
        if (ret == WS_SUCCESS) {
            c32toa(agentSigSz, output + begin);
            begin += LENGTH_SZ + agentSigSz;
        }
    }
    else
    #endif /* WOLFSSH_AGENT */
    {
        if (ret == WS_SUCCESS) {
            WMEMSET(digest, 0, sizeof(digest));
            ret = wc_HashInit(&hash, hashId);
            if (ret == WS_SUCCESS) {
                ret = HashUpdate(&hash, hashId, checkData, checkDataSz);
                if (ret == WS_SUCCESS)
                    ret = wc_HashFinal(&hash, hashId, digest);
                wc_HashFree(&hash, hashId);
            }
        }

        if (ret == WS_SUCCESS) {
            const char* names;
            word32 namesSz;
            byte encDigest[MAX_ENCODED_SIG_SZ];
            int encDigestSz;

            switch (effSigId) {
                #ifndef WOLFSSH_NO_SSH_RSA_SHA1
                case ID_SSH_RSA:
                    names = cannedKeyAlgoSshRsaNames;
                    break;
                #endif
                #ifndef WOLFSSH_NO_RSA_SHA2_256
                case ID_RSA_SHA2_256:
                    names = cannedKeyAlgoRsaSha2_256Names;
                    break;
                #endif
                #ifndef WOLFSSH_NO_RSA_SHA2_512
                case ID_RSA_SHA2_512:
                    names = cannedKeyAlgoRsaSha2_512Names;
                    break;
                #endif
                default:
                    WLOG(WS_LOG_DEBUG, "SUAR: RSA invalid algo");
                    ret = WS_INVALID_ALGO_ID;
            }

            if (ret == WS_SUCCESS) {
                namesSz = (word32)WSTRLEN(names);
                c32toa(keySig->sigSz + namesSz + LENGTH_SZ * 2, output + begin);
                begin += LENGTH_SZ;
                c32toa(namesSz, output + begin);
                begin += LENGTH_SZ;

                WMEMCPY(output + begin, names, namesSz);
                begin += namesSz;
                c32toa(keySig->sigSz, output + begin);
                begin += LENGTH_SZ;
                encDigestSz = wc_EncodeSignature(encDigest, digest, digestSz,
                        wc_HashGetOID(hashId));
                if (encDigestSz <= 0) {
                    WLOG(WS_LOG_DEBUG, "SUAR: Bad Encode Sig");
                    ret = WS_CRYPTO_FAILED;
                }
                else {
                    WLOG(WS_LOG_INFO, "Signing hash with RSA.");
                #ifdef WOLFSSH_TPM
                    int sigSz;
                    sigSz = keySig->sigSz;
                    if (ssh->ctx->tpmDev && ssh->ctx->tpmKey) {
                        ret = wc_RsaPad_ex(encDigest, encDigestSz, output+begin,
                            sigSz, RSA_BLOCK_TYPE_1, ssh->rng, WC_RSA_PKCSV15_PAD,
                            WC_HASH_TYPE_NONE, WC_MGF1NONE, NULL, 0, 0, 0,
                            ssh->ctx->heap);
                        if (ret == 0) {
                            /* private RSA operation */
                            ret = wolfTPM2_RsaDecrypt(ssh->ctx->tpmDev,
                                ssh->ctx->tpmKey, TPM_ALG_NULL, /* no padding */
                                output+begin, sigSz, output+begin, (int*)&sigSz);
                            ret = (ret == 0) ? sigSz : WS_RSA_E;
                        }
                    }
                    else {
                        WLOG(WS_LOG_DEBUG, "SendKexDhReply: TPM key or device not set");
                        ret = WS_CRYPTO_FAILED;
                    }
                #else /* !WOLFSSH_TPM */
                    ret = wc_RsaSSL_Sign(encDigest, encDigestSz,
                            output + begin, keySig->sigSz,
                            &keySig->ks.rsa.key, ssh->rng);
                #endif /* WOLFSSH_TPM */
                    if (ret <= 0 || (word32)ret != keySig->sigSz) {
                        WLOG(WS_LOG_DEBUG, "SUAR: Bad RSA Sign");
                        ret = WS_RSA_E;
                    }
                    else {
                    #ifdef WOLFSSH_TPM
                        ret = 0;
                    #else
                        ret = wolfSSH_RsaVerify(output + begin, keySig->sigSz,
                                encDigest, encDigestSz, &keySig->ks.rsa.key,
                                ssh->ctx->heap, "SUAR");
                    #endif
                    }
                }
            }

            if (ret == WS_SUCCESS)
                begin += keySig->sigSz;

            WS_FORCEZERO(encDigest, sizeof(encDigest));
        }
    }

    if (ret == WS_SUCCESS)
        *idx = begin;

    if (checkData != NULL) {
        WS_FORCEZERO(checkData, checkDataSz);
        WFREE(checkData, ssh->ctx->heap, DYNTYPE_TEMP);
    }

    WS_FORCEZERO(digest, sizeof(digest));
    return ret;
} /* END BuildUserAuthRequestRsa */


#ifdef WOLFSSH_CERTS
static int PrepareUserAuthRequestRsaCert(WOLFSSH* ssh, word32* payloadSz,
        const WS_UserAuthData* authData, WS_KeySignature* keySig)
{
    int ret = WS_SUCCESS;

    WLOG(WS_LOG_DEBUG, "Entering PrepareUserAuthRequestRsaCert()");
    if (ssh == NULL || payloadSz == NULL || authData == NULL || keySig == NULL)
        ret = WS_BAD_ARGUMENT;

    if (ret == WS_SUCCESS)
        ret = wc_InitRsaKey(&keySig->ks.rsa.key, NULL);

    if (ret == WS_SUCCESS) {
        word32 idx = 0;
#ifdef WOLFSSH_WINDOWS_CERT_STORE
        /* Note: already inside #ifdef WOLFSSH_CERTS */
        const WOLFSSH_PVT_KEY* pvtKey;

        pvtKey = FindCertStoreAuthKey(ssh->ctx, keySig->keyId,
                authData->sf.publicKey.publicKey,
                authData->sf.publicKey.publicKeySz);
#endif
        #ifdef WOLFSSH_AGENT
        if (ssh->agentEnabled)
            ret = wc_RsaPublicKeyDecode(authData->sf.publicKey.publicKey,
                    &idx, &keySig->ks.rsa.key,
                    authData->sf.publicKey.publicKeySz);
        else
        #endif /* WOLFSSH_AGENT */
#ifdef WOLFSSH_WINDOWS_CERT_STORE
        if (pvtKey != NULL) {
            /* Cert store: decode public key from the stored certificate */
            byte*  pubKeyDer = NULL;
            word32 pubKeyDerSz = 0;

            ret = ExtractPubKeyDerFromCert(pvtKey->cert, pvtKey->certSz,
                    &pubKeyDer, &pubKeyDerSz, ssh->ctx->heap);
            if (ret == WS_SUCCESS) {
                idx = 0;
                ret = wc_RsaPublicKeyDecode(pubKeyDer, &idx,
                        &keySig->ks.rsa.key, pubKeyDerSz);
                /* Keep wolfCrypt codes out of the wolfSSH error space,
                 * matching the KEX cert-store call sites. */
                if (ret != 0 && ret != WS_MEMORY_E) {
                    WLOG(WS_LOG_DEBUG, "PrepareUserAuthRequestRsaCert: "
                         "Bad public key decode from cert");
                    ret = WS_CRYPTO_FAILED;
                }
            }
            if (pubKeyDer != NULL)
                WFREE(pubKeyDer, ssh->ctx->heap, DYNTYPE_PUBKEY);
        }
        else
#endif /* WOLFSSH_WINDOWS_CERT_STORE */
        if (authData->sf.publicKey.privateKey == NULL ||
                authData->sf.publicKey.privateKeySz == 0) {
            /* A cert-store-only client has no in-memory key; a decode of
             * the empty buffer would report a misleading wolfCrypt ASN
             * error. */
            WLOG(WS_LOG_DEBUG, "PrepareUserAuthRequestRsaCert: No private "
                 "key; the offered certificate matched no cert-store slot");
            ret = WS_BAD_ARGUMENT;
        }
        else {
            ret = wc_RsaPrivateKeyDecode(authData->sf.publicKey.privateKey,
                    &idx, &keySig->ks.rsa.key,
                    authData->sf.publicKey.privateKeySz);
        }
    }

    if (ret == WS_SUCCESS) {
        *payloadSz += (LENGTH_SZ + authData->sf.publicKey.publicKeyTypeSz) +
                (UINT32_SZ * 2); /* certificate and ocsp counts */

        if (authData->sf.publicKey.hasSignature) {
            int sigSz = wc_RsaEncryptSize(&keySig->ks.rsa.key);

            if (sigSz >= 0) {
                *payloadSz += (LENGTH_SZ * 3) + (word32)sigSz +
                        authData->sf.publicKey.publicKeyTypeSz;
                keySig->sigSz = sigSz;
            }
            else
                ret = sigSz;
        }
    }

    WLOG(WS_LOG_DEBUG, "Leaving PrepareUserAuthRequestRsaCert(), ret = %d",
            ret);
    return ret;
}


static int BuildUserAuthRequestRsaCert(WOLFSSH* ssh,
        byte* output, word32* idx,
        const WS_UserAuthData* authData,
        const byte* sigStart, word32 sigStartIdx,
        WS_KeySignature* keySig)
{
    wc_HashAlg hash;
    byte digest[WC_MAX_DIGEST_SIZE];
    word32 digestSz = 0;
    word32 begin;
    enum wc_HashType hashId = WC_HASH_TYPE_SHA;
    int ret = WS_SUCCESS;
    byte* checkData = NULL;
    word32 checkDataSz = 0;

    WLOG(WS_LOG_DEBUG, "Entering BuildUserAuthRequestRsaCert()");
    if (ssh == NULL || output == NULL || idx == NULL || authData == NULL ||
            sigStart == NULL || keySig == NULL) {
        ret = WS_BAD_ARGUMENT;
    }

    if (ret == WS_SUCCESS) {
        begin = *idx;
        hashId = HashForId(keySig->sigId);
        if (hashId == WC_HASH_TYPE_NONE)
            ret = WS_INVALID_ALGO_ID;
        WLOG(WS_LOG_DEBUG, "HashForId = %d, ret = %d", hashId, ret);
    }
    if (ret == WS_SUCCESS) {
        int checkSz = wc_HashGetDigestSize(hashId);
        if (checkSz > 0)
            digestSz = (word32)checkSz;
        else
            ret = WS_INVALID_ALGO_ID;
        WLOG(WS_LOG_DEBUG, "HashGetDigestSz = %d, ret = %d", checkSz, ret);
    }
    if (ret == WS_SUCCESS) {
        checkDataSz = LENGTH_SZ + ssh->sessionIdSz + (begin - sigStartIdx);
        checkData = (byte*)WMALLOC(checkDataSz, ssh->ctx->heap, DYNTYPE_TEMP);
        if (checkData == NULL)
            ret = WS_MEMORY_E;
    }

    if (ret == WS_SUCCESS) {
        word32 i = 0;

        c32toa(ssh->sessionIdSz, checkData + i);
        i += LENGTH_SZ;
        WMEMCPY(checkData + i, ssh->sessionId, ssh->sessionIdSz);
        i += ssh->sessionIdSz;
        WMEMCPY(checkData + i, sigStart, begin - sigStartIdx);
    }

    if (ret == WS_SUCCESS) {
        #ifdef WOLFSSH_AGENT
        if (ssh->agentEnabled) {
            if (ret == WS_SUCCESS)
                ret = wolfSSH_AGENT_SignRequest(ssh, checkData, checkDataSz,
                        output + begin + LENGTH_SZ, &keySig->sigSz,
                        authData->sf.publicKey.publicKey,
                        authData->sf.publicKey.publicKeySz, 0);
            if (ret == WS_SUCCESS) {
                c32toa(keySig->sigSz, output + begin);
                begin += LENGTH_SZ + keySig->sigSz;
            }
        }
        else
        #endif /* WOLFSSH_AGENT */
        {
            byte encDigest[MAX_ENCODED_SIG_SZ];
            int encDigestSz;

            WMEMSET(digest, 0, sizeof(digest));
            ret = wc_HashInit(&hash, hashId);
            if (ret == WS_SUCCESS) {
                ret = HashUpdate(&hash, hashId, checkData, checkDataSz);
                if (ret == WS_SUCCESS)
                    ret = wc_HashFinal(&hash, hashId, digest);
                wc_HashFree(&hash, hashId);
            }
            if (ret == WS_SUCCESS) {
                c32toa(keySig->sigSz + 7 + LENGTH_SZ * 2, output + begin);
                begin += LENGTH_SZ;
                c32toa(7, output + begin);
                begin += LENGTH_SZ;
                WMEMCPY(output + begin, "ssh-rsa", 7);
                begin += 7;
                c32toa(keySig->sigSz, output + begin);
                begin += LENGTH_SZ;
                encDigestSz = wc_EncodeSignature(encDigest, digest, digestSz,
                        wc_HashGetOID(hashId));
                if (encDigestSz <= 0) {
                    WLOG(WS_LOG_DEBUG, "SUAR: Bad Encode Sig");
                    ret = WS_CRYPTO_FAILED;
                }
            }
            if (ret == WS_SUCCESS) {
                int sigSz;
#ifdef WOLFSSH_WINDOWS_CERT_STORE
                const WOLFSSH_PVT_KEY* pvtKey;
#endif

                WLOG(WS_LOG_INFO, "Signing hash with RSA.");
#ifdef WOLFSSH_WINDOWS_CERT_STORE
                pvtKey = FindCertStoreAuthKey(ssh->ctx, keySig->keyId,
                        authData->sf.publicKey.publicKey,
                        authData->sf.publicKey.publicKeySz);
                if (pvtKey != NULL) {
                    /* Cert store: sign with NCryptSignHash via
                     * SignWithCertStoreKey (pszAlgId=NULL, data is
                     * the already-encoded DigestInfo). */
                    word32 outSigSz;

                    outSigSz = keySig->sigSz;
                    ret = SignWithCertStoreKey(ssh, pvtKey,
                            encDigest, encDigestSz,
                            output + begin, &outSigSz);
                    if (ret == WS_SUCCESS) {
                        sigSz = (int)outSigSz;
                        if (sigSz <= 0 || (word32)sigSz != keySig->sigSz) {
                            WLOG(WS_LOG_DEBUG,
                                "SUAR: Cert store RSA sig length mismatch");
                            ret = WS_RSA_E;
                        }
                        else {
                            ret = wolfSSH_RsaVerify(output + begin,
                                    outSigSz, encDigest, encDigestSz,
                                    &keySig->ks.rsa.key, ssh->ctx->heap,
                                    "SUAR(certStore)");
                        }
                    }
                    else {
                        WLOG(WS_LOG_DEBUG,
                            "SUAR: Cert store RSA sign failed");
                        ret = WS_RSA_E;
                    }
                }
                else
#endif /* WOLFSSH_WINDOWS_CERT_STORE */
                {
                    sigSz = wc_RsaSSL_Sign(encDigest, encDigestSz,
                            output + begin, keySig->sigSz,
                            &keySig->ks.rsa.key, ssh->rng);
                    if (sigSz <= 0 || (word32)sigSz != keySig->sigSz) {
                        WLOG(WS_LOG_DEBUG, "SUAR: Bad RSA Sign");
                        ret = WS_RSA_E;
                    }
                    else {
                        ret = wolfSSH_RsaVerify(output + begin,
                                keySig->sigSz, encDigest, encDigestSz,
                                &keySig->ks.rsa.key, ssh->ctx->heap,
                                "SUAR");
                    }
                }
            }

            if (ret == WS_SUCCESS)
                begin += keySig->sigSz;

            WS_FORCEZERO(encDigest, sizeof(encDigest));
        }
    }

    if (ret == WS_SUCCESS)
        *idx = begin;

    if (checkData != NULL) {
        WS_FORCEZERO(checkData, checkDataSz);
        WFREE(checkData, ssh->ctx->heap, DYNTYPE_TEMP);
    }

    WS_FORCEZERO(digest, sizeof(digest));
    WLOG(WS_LOG_DEBUG, "Leaving BuildUserAuthRequestRsaCert(), ret = %d",
            ret);
    return ret;
}
#endif /* WOLFSSH_CERTS */
#endif /* ! WOLFSSH_NO_RSA */


#ifndef WOLFSSH_NO_ECDSA
static int PrepareUserAuthRequestEcc(WOLFSSH* ssh, word32* payloadSz,
        const WS_UserAuthData* authData, WS_KeySignature* keySig)
{
    int ret = WS_SUCCESS;

    WLOG(WS_LOG_DEBUG, "Entering PrepareUserAuthRequestEcc()");
    if (ssh == NULL || payloadSz == NULL || authData == NULL || keySig == NULL)
        ret = WS_BAD_ARGUMENT;

    if (ret == WS_SUCCESS)
        ret = wc_ecc_init(&keySig->ks.ecc.key);

    if (ret == 0) {
        word32 idx = 0;
        #ifdef WOLFSSH_AGENT
        if (ssh->agentEnabled) {
            const byte* publicKey = NULL;
            word32 publicKeySz;

            ret = GetSkip((const byte*)authData->sf.publicKey.publicKey,
                    authData->sf.publicKey.publicKeySz, &idx);
            if (ret == WS_SUCCESS) {
                ret = GetSkip((const byte*)authData->sf.publicKey.publicKey,
                        authData->sf.publicKey.publicKeySz, &idx);
            }
            if (ret == WS_SUCCESS) {
                ret = GetStringRef(&publicKeySz, &publicKey,
                        (const byte*)authData->sf.publicKey.publicKey,
                        authData->sf.publicKey.publicKeySz, &idx);
            }
            if (ret == WS_SUCCESS) {
                ret = wc_ecc_import_x963(publicKey, publicKeySz,
                        &keySig->ks.ecc.key);
            }
            if (ret != 0) {
                WLOG(WS_LOG_ERROR,
                        "wc_ecc_import_x963 failed, ret = %d", ret);
                ret = WS_ECC_E;
            }
            else {
                ret = WS_SUCCESS;
            }
        }
        else
        #endif
        {
            ret = wc_EccPrivateKeyDecode(authData->sf.publicKey.privateKey,
                    &idx, &keySig->ks.ecc.key,
                    authData->sf.publicKey.privateKeySz);
            if (ret != 0) {
                idx = 0;
                ret = GetOpenSshKey(keySig,
                        authData->sf.publicKey.privateKey,
                        authData->sf.publicKey.privateKeySz, &idx);
            }
        }
    }

    if (ret == WS_SUCCESS) {
        if (authData->sf.publicKey.hasSignature) {
            int sigSz;

        #ifdef WOLFSSH_AGENT
            if (ssh->agentEnabled) {
                /* The agent answers with r and s as mpints, each at most a
                 * pad byte over the curve size. */
                sigSz = wc_ecc_size(&keySig->ks.ecc.key);
                if (sigSz > 0)
                    sigSz = 2 * (sigSz + 1);
                else
                    sigSz = WS_ECC_E;
            }
            else
        #endif
            sigSz = wc_ecc_sig_size(&keySig->ks.ecc.key);

            if (sigSz >= 0) {
                *payloadSz += (LENGTH_SZ * 5) + (word32)sigSz +
                        authData->sf.publicKey.publicKeyTypeSz;
                keySig->sigSz = sigSz;
            }
            else
                ret = sigSz;
        }
    }

    WLOG(WS_LOG_DEBUG, "Leaving PrepareUserAuthRequestEcc(), ret = %d", ret);
    return ret;
}


/* outputSz bounds the variable-length r/s mpint encoding and the agent's
 * blob; the fixed-size builders (RSA, Ed25519, ML-DSA) fit PreparePacket()'s
 * estimate unbounded. */
static int BuildUserAuthRequestEcc(WOLFSSH* ssh,
        byte* output, word32 outputSz, word32* idx,
        const WS_UserAuthData* authData,
        const byte* sigStart, word32 sigStartIdx,
        WS_KeySignature* keySig)
{
    wc_HashAlg hash;
    byte digest[WC_MAX_DIGEST_SIZE];
    word32 digestSz;
    word32 begin;
    enum wc_HashType hashId = WC_HASH_TYPE_SHA;
    int ret = WS_SUCCESS;
    byte* r_ptr;
    byte* s_ptr;
    byte* sig_ptr;
    word32 rSz = ECC_MAX_SIG_SIZE / 2;
    word32 sSz = ECC_MAX_SIG_SIZE / 2;
    word32 sigSz = ECC_MAX_SIG_SIZE;
    byte* checkData = NULL;
    word32 checkDataSz = 0;

#ifndef WOLFSSH_SMALL_STACK
    byte r_s[ECC_MAX_SIG_SIZE / 2];
    byte s_s[ECC_MAX_SIG_SIZE / 2];
    byte sig_s[ECC_MAX_SIG_SIZE];
    r_ptr = r_s;
    s_ptr = s_s;
    sig_ptr = sig_s;
#endif

    if (ssh == NULL || output == NULL || idx == NULL || authData == NULL ||
            sigStart == NULL || keySig == NULL) {
        ret = WS_BAD_ARGUMENT;
        return ret;
    }

#ifdef WOLFSSH_SMALL_STACK
    r_ptr = (byte*)WMALLOC(rSz, ssh->ctx->heap, DYNTYPE_BUFFER);
    s_ptr = (byte*)WMALLOC(sSz, ssh->ctx->heap, DYNTYPE_BUFFER);
    sig_ptr = (byte*)WMALLOC(sigSz, ssh->ctx->heap, DYNTYPE_BUFFER);
    if (r_ptr == NULL || s_ptr == NULL || sig_ptr == NULL)
        ret = WS_MEMORY_E;
#endif

    begin = *idx;

    if (ret == WS_SUCCESS) {
        hashId = HashForId(keySig->sigId);
        WMEMSET(digest, 0, sizeof(digest));
        digestSz = wc_HashGetDigestSize(hashId);
        checkDataSz = LENGTH_SZ + ssh->sessionIdSz + (begin - sigStartIdx);
        checkData = (byte*)WMALLOC(checkDataSz, ssh->ctx->heap, DYNTYPE_TEMP);
        if (checkData == NULL)
            ret = WS_MEMORY_E;
    }

    if (ret == WS_SUCCESS) {
        word32 i = 0;

        c32toa(ssh->sessionIdSz, checkData + i);
        i += LENGTH_SZ;
        WMEMCPY(checkData + i, ssh->sessionId, ssh->sessionIdSz);
        i += ssh->sessionIdSz;
        WMEMCPY(checkData + i, sigStart, begin - sigStartIdx);
    }

    #ifdef WOLFSSH_AGENT
    if (ssh->agentEnabled) {
        /* The room PrepareUserAuthRequestEcc() reserved for the agent's
         * signature blob: the algorithm name and the r and s mpints. */
        word32 agentSigSz = (LENGTH_SZ * 4) + keySig->sigSz +
                authData->sf.publicKey.publicKeyTypeSz;
        const byte* agentSigName = NULL;
        word32 agentSigNameSz = 0;
        word32 nameIdx = 0;
        byte effSigId = keySig->sigId;

    #ifdef WOLFSSH_OSSH_CERTS
        /* An OpenSSH certificate is dispatched by its cert id, but the
         * agent signs under the curve's own name. */
        switch (keySig->sigId) {
        #ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP256
            case ID_OSSH_CERT_ECDSA_SHA2_NISTP256:
                effSigId = ID_ECDSA_SHA2_NISTP256;
                break;
        #endif
        #ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP384
            case ID_OSSH_CERT_ECDSA_SHA2_NISTP384:
                effSigId = ID_ECDSA_SHA2_NISTP384;
                break;
        #endif
        #ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP521
            case ID_OSSH_CERT_ECDSA_SHA2_NISTP521:
                effSigId = ID_ECDSA_SHA2_NISTP521;
                break;
        #endif
            default:
                break;
        }
    #endif

        if (ret == WS_SUCCESS && (outputSz <= begin ||
                outputSz - begin < LENGTH_SZ + agentSigSz)) {
            WLOG(WS_LOG_DEBUG, "SUAR: ECDSA agent sig doesn't fit output");
            ret = WS_BUFFER_E;
        }
        if (ret == WS_SUCCESS) {
            WLOG(WS_LOG_INFO, "Signing with ECDSA through the agent.");
            ret = wolfSSH_AGENT_SignRequest(ssh, checkData, checkDataSz,
                    output + begin + LENGTH_SZ, &agentSigSz,
                    authData->sf.publicKey.publicKey,
                    authData->sf.publicKey.publicKeySz, 0);
        }
        /* An agent may answer under another algorithm or curve. */
        if (ret == WS_SUCCESS) {
            ret = GetStringRef(&agentSigNameSz, &agentSigName,
                    output + begin + LENGTH_SZ, agentSigSz, &nameIdx);
        }
        if (ret == WS_SUCCESS && NameToId((const char*)agentSigName,
                agentSigNameSz) != effSigId) {
            WLOG(WS_LOG_DEBUG, "SUAR: agent signed with another algorithm");
            ret = WS_INVALID_ALGO_ID;
        }
        if (ret == WS_SUCCESS) {
            c32toa(agentSigSz, output + begin);
            begin += LENGTH_SZ + agentSigSz;
        }
    }
    else
    #endif
    {
        if (ret == WS_SUCCESS) {
            WLOG(WS_LOG_INFO, "Signing hash with ECDSA.");
            ret = wc_HashInit(&hash, hashId);
            if (ret == WS_SUCCESS) {
                ret = HashUpdate(&hash, hashId, checkData, checkDataSz);
                if (ret == WS_SUCCESS)
                    ret = wc_HashFinal(&hash, hashId, digest);
                if (ret == WS_SUCCESS)
                    ret = wc_ecc_sign_hash(digest, digestSz, sig_ptr, &sigSz,
                            ssh->rng, &keySig->ks.ecc.key);
                if (ret != WS_SUCCESS) {
                    WLOG(WS_LOG_DEBUG, "SUAR: Bad ECC Sign");
                    ret = WS_ECC_E;
                }
                wc_HashFree(&hash, hashId);
            }
        }

        if (ret == WS_SUCCESS) {
            ret = wc_ecc_sig_to_rs(sig_ptr, sigSz, r_ptr, &rSz, s_ptr, &sSz);
        }

        if (ret == WS_SUCCESS) {
            const char* names;
            word32 namesSz;
            byte rPad;
            byte sPad;

            /* adds a byte of padding if needed to avoid negative values */
            rPad = (r_ptr[0] & 0x80) ? 1 : 0;
            sPad = (s_ptr[0] & 0x80) ? 1 : 0;

            switch (keySig->sigId) {
                #ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP256
                case ID_ECDSA_SHA2_NISTP256:
                #ifdef WOLFSSH_OSSH_CERTS
                case ID_OSSH_CERT_ECDSA_SHA2_NISTP256:
                #endif
                    names = cannedKeyAlgoEcc256Names;
                    break;
                #endif
                #ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP384
                case ID_ECDSA_SHA2_NISTP384:
                #ifdef WOLFSSH_OSSH_CERTS
                case ID_OSSH_CERT_ECDSA_SHA2_NISTP384:
                #endif
                    names = cannedKeyAlgoEcc384Names;
                    break;
                #endif
                #ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP521
                case ID_ECDSA_SHA2_NISTP521:
                #ifdef WOLFSSH_OSSH_CERTS
                case ID_OSSH_CERT_ECDSA_SHA2_NISTP521:
                #endif
                    names = cannedKeyAlgoEcc521Names;
                    break;
                #endif
                default:
                    WLOG(WS_LOG_DEBUG, "SUAR: ECDSA invalid algo");
                    ret = WS_INVALID_ALGO_ID;
            }

            if (ret == WS_SUCCESS) {
                word32 outRemaining;

                namesSz = (word32)WSTRLEN(names);

                /* Bound the whole block, not just the mpints. */
                outRemaining = (outputSz > begin) ? outputSz - begin : 0;
                if (outRemaining < namesSz + (LENGTH_SZ * 5) +
                        rSz + rPad + sSz + sPad) {
                    WLOG(WS_LOG_DEBUG, "SUAR: ECDSA sig doesn't fit output");
                    ret = WS_BUFFER_E;
                }
            }

            if (ret == WS_SUCCESS) {
                word32 written = 0;

                c32toa(rSz + rPad + sSz + sPad + namesSz + LENGTH_SZ * 4,
                        output + begin);
                begin += LENGTH_SZ;

                c32toa(namesSz, output + begin);
                begin += LENGTH_SZ;

                WMEMCPY(output + begin, names, namesSz);
                begin += namesSz;

                c32toa(rSz + rPad + sSz + sPad + LENGTH_SZ * 2, output + begin);
                begin += LENGTH_SZ;

                ret = EncodeEcdsaRsToMpints(output + begin,
                        outputSz - begin, r_ptr, rSz, rPad, s_ptr, sSz, sPad,
                        &written);
                if (ret == WS_SUCCESS) {
                    begin += written;
                }
            }
        }
    }

    if (ret == WS_SUCCESS)
        *idx = begin;

    if (checkData != NULL) {
        WS_FORCEZERO(checkData, checkDataSz);
        WFREE(checkData, ssh->ctx->heap, DYNTYPE_TEMP);
    }

    WS_FORCEZERO(digest, sizeof(digest));
#ifdef WOLFSSH_SMALL_STACK
    if (r_ptr)
        WFREE(r_ptr, ssh->ctx->heap, DYNTYPE_BUFFER);
    if (s_ptr)
        WFREE(s_ptr, ssh->ctx->heap, DYNTYPE_BUFFER);
    if (sig_ptr)
        WFREE(sig_ptr, ssh->ctx->heap, DYNTYPE_BUFFER);
#endif
    return ret;
}


#ifdef WOLFSSH_CERTS

static int PrepareUserAuthRequestEccCert(WOLFSSH* ssh, word32* payloadSz,
        const WS_UserAuthData* authData, WS_KeySignature* keySig)
{
    int ret = WS_SUCCESS;

    WLOG(WS_LOG_DEBUG, "Entering PrepareUserAuthRequestEccCert()");
    if (ssh == NULL || payloadSz == NULL || authData == NULL || keySig == NULL)
        ret = WS_BAD_ARGUMENT;

    if (ret == WS_SUCCESS)
        ret = wc_ecc_init(&keySig->ks.ecc.key);

    if (ret == WS_SUCCESS) {
        word32 idx = 0;
#ifdef WOLFSSH_WINDOWS_CERT_STORE
        /* Note: already inside #ifdef WOLFSSH_CERTS */
        const WOLFSSH_PVT_KEY* pvtKey;

        pvtKey = FindCertStoreAuthKey(ssh->ctx, keySig->keyId,
                authData->sf.publicKey.publicKey,
                authData->sf.publicKey.publicKeySz);
        /* Cert store: no in-memory private key, decode the public key from
         * the DER certificate that UsePrivateKey_fromStore saved. */
        if (pvtKey != NULL) {
            byte*  pubKeyDer = NULL;
            word32 pubKeyDerSz = 0;

            ret = ExtractPubKeyDerFromCert(pvtKey->cert, pvtKey->certSz,
                    &pubKeyDer, &pubKeyDerSz, ssh->ctx->heap);
            if (ret == WS_SUCCESS) {
                idx = 0;
                ret = wc_EccPublicKeyDecode(pubKeyDer, &idx,
                        &keySig->ks.ecc.key, pubKeyDerSz);
                /* Keep wolfCrypt codes out of the wolfSSH error space,
                 * matching the KEX cert-store call sites. */
                if (ret != 0 && ret != WS_MEMORY_E) {
                    WLOG(WS_LOG_DEBUG, "PrepareUserAuthRequestEccCert: "
                         "Bad public key decode from cert");
                    ret = WS_CRYPTO_FAILED;
                }
            }
            if (pubKeyDer != NULL)
                WFREE(pubKeyDer, ssh->ctx->heap, DYNTYPE_PUBKEY);
        }
        else
#endif /* WOLFSSH_WINDOWS_CERT_STORE */
        /* No WOLFSSH_AGENT branch: among the certificate key types,
         * only RSA implements agent signing. Plain ECDSA keys do use
         * the agent, in the non-certificate ECC path. */
        if (authData->sf.publicKey.privateKey == NULL ||
                authData->sf.publicKey.privateKeySz == 0) {
            /* Avoid misleading ASN error for cert-store-only clients
             * without an in-memory key. */
            WLOG(WS_LOG_DEBUG, "PrepareUserAuthRequestEccCert: No "
                 "private key available for the offered ECC "
                 "certificate");
            ret = WS_BAD_ARGUMENT;
        }
        else {
            ret = wc_EccPrivateKeyDecode(
                    authData->sf.publicKey.privateKey,
                    &idx, &keySig->ks.ecc.key,
                    authData->sf.publicKey.privateKeySz);
        }
    }

    if (ret == WS_SUCCESS) {
        *payloadSz += (LENGTH_SZ + authData->sf.publicKey.publicKeyTypeSz) +
                (UINT32_SZ * 2); /* certificate and ocsp counts */

        if (authData->sf.publicKey.hasSignature) {
            int sigSz = wc_ecc_sig_size(&keySig->ks.ecc.key);

            if (sigSz >= 0) {
                /* 5 lengths: sig(R), sig(S), sig, sig-type, sig-blob */
                *payloadSz += (LENGTH_SZ * 5) + (word32)sigSz +
                        authData->sf.publicKey.publicKeyTypeSz;
                keySig->sigSz = sigSz;
            }
            else
                ret = sigSz;
        }
    }

    WLOG(WS_LOG_DEBUG, "Leaving PrepareUserAuthRequestEccCert(), ret = %d",
            ret);
    return ret;
}


/* outputSz bounds the variable-length r/s mpint encoding; the fixed-size
 * builders (RSA, Ed25519, ML-DSA) fit PreparePacket()'s estimate unbounded. */
static int BuildUserAuthRequestEccCert(WOLFSSH* ssh,
        byte* output, word32 outputSz, word32* idx,
        const WS_UserAuthData* authData,
        const byte* sigStart, word32 sigStartIdx,
        WS_KeySignature* keySig)
{
    wc_HashAlg hash;
    byte digest[WC_MAX_DIGEST_SIZE];
    word32 digestSz;
    word32 begin;
    enum wc_HashType hashId = WC_HASH_TYPE_SHA;
    int ret = WS_SUCCESS;
    byte* r;
    byte* s;
    /* ECC_MAX_SIG_SIZE, as BuildUserAuthRequestEcc() uses: a P-521 DER
     * signature reaches 141 bytes when both r and s need a pad byte, so the
     * old literal 139 made wc_ecc_sign_hash() fail with BUFFER_E for most
     * P-521 signatures. */
    byte sig[ECC_MAX_SIG_SIZE];
    byte rs[ECC_MAX_SIG_SIZE];
    word32 sigSz = (word32)sizeof(sig), rSz, sSz;
    byte* checkData = NULL;
    word32 checkDataSz = 0;

    if (ssh == NULL || output == NULL || idx == NULL || authData == NULL ||
            sigStart == NULL || keySig == NULL) {
        ret = WS_BAD_ARGUMENT;
        return ret;
    }

    begin = *idx;

    if (ret == WS_SUCCESS) {
        hashId = HashForId(keySig->sigId);
        WMEMSET(digest, 0, sizeof(digest));
        digestSz = wc_HashGetDigestSize(hashId);
        checkDataSz = LENGTH_SZ + ssh->sessionIdSz + (begin - sigStartIdx);
        checkData = (byte*)WMALLOC(checkDataSz, ssh->ctx->heap, DYNTYPE_TEMP);
        if (checkData == NULL)
            ret = WS_MEMORY_E;
    }

    if (ret == WS_SUCCESS) {
        word32 i = 0;

        c32toa(ssh->sessionIdSz, checkData + i);
        i += LENGTH_SZ;
        WMEMCPY(checkData + i, ssh->sessionId, ssh->sessionIdSz);
        i += ssh->sessionIdSz;
        WMEMCPY(checkData + i, sigStart, begin - sigStartIdx);
    }

    /* Scope for cert-store pvtKey */
    {
#ifdef WOLFSSH_WINDOWS_CERT_STORE
        const WOLFSSH_PVT_KEY* pvtKey;

        pvtKey = FindCertStoreAuthKey(ssh->ctx, keySig->keyId,
                authData->sf.publicKey.publicKey,
                authData->sf.publicKey.publicKeySz);
#endif
        if (ret == WS_SUCCESS) {
            WLOG(WS_LOG_INFO, "Signing hash with ECDSA cert.");
            ret = wc_HashInit(&hash, hashId);
            if (ret == WS_SUCCESS) {
                ret = HashUpdate(&hash, hashId, checkData, checkDataSz);
                if (ret == WS_SUCCESS)
                    ret = wc_HashFinal(&hash, hashId, digest);
                wc_HashFree(&hash, hashId);
            }
            if (ret != WS_SUCCESS) {
                WLOG(WS_LOG_DEBUG, "SUAR: Bad ECC Cert Hash");
                ret = WS_ECC_E;
            }
        }

#ifdef WOLFSSH_WINDOWS_CERT_STORE
        /* Cert store signing: NCryptSignHash returns raw r||s */
        if (pvtKey != NULL) {
            if (ret == WS_SUCCESS) {
                ret = SignWithCertStoreKey(ssh, pvtKey,
                        digest, digestSz, sig, &sigSz);
                if (ret == WS_SUCCESS) {
                    /* NCryptSignHash ECDSA output is raw r||s, each
                     * component is the curve field size. */
                    rSz = sSz = (word32)sizeof(rs) / 2;
                    r = rs;
                    s = rs + rSz;
                    ret = CertStoreEccSigToRs(sig, sigSz,
                            CertStoreCurveSzForId(pvtKey->publicKeyFmt),
                            r, &rSz, s, &sSz);
                    if (ret != WS_SUCCESS) {
                        WLOG(WS_LOG_DEBUG,
                                "SUAR: Bad cert store ECC signature");
                    }
                }
                else {
                    WLOG(WS_LOG_DEBUG, "SUAR: Cert store ECC sign failed");
                    ret = WS_ECC_E;
                }
            }
            if (ret == WS_SUCCESS) {
                /* Self-verify against the certificate public key decoded by
                 * PrepareUserAuthRequestEccCert(), matching every other
                 * cert-store signing path. */
                ret = CertStoreEccSelfVerify(r, rSz, s, sSz, digest, digestSz,
                        &keySig->ks.ecc.key, ssh->ctx->heap);
            }
        }
        else
#endif /* WOLFSSH_WINDOWS_CERT_STORE */
        /* No WOLFSSH_AGENT branch: among the certificate key types,
         * only RSA implements agent signing. Plain ECDSA keys do use
         * the agent, in the non-certificate ECC path. */
        {
            if (ret == WS_SUCCESS) {
                ret = wc_ecc_sign_hash(digest, digestSz, sig, &sigSz,
                        ssh->rng, &keySig->ks.ecc.key);
                if (ret != WS_SUCCESS) {
                    WLOG(WS_LOG_DEBUG, "SUAR: Bad ECC Cert Sign");
                    ret = WS_ECC_E;
                }
            }

            if (ret == WS_SUCCESS) {
                rSz = sSz = (word32)sizeof(rs) / 2;
                r = rs;
                s = rs + rSz;
                ret = wc_ecc_sig_to_rs(sig, sigSz, r, &rSz, s, &sSz);
            }
        }

        if (ret == WS_SUCCESS) {
            const char* names;
            word32 namesSz;
            byte rPad;
            byte sPad;

            /* adds a byte of padding if needed to avoid negative values */
            rPad = (r[0] & 0x80) ? 1 : 0;
            sPad = (s[0] & 0x80) ? 1 : 0;

            switch (keySig->sigId) {
                #ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP256
                case ID_ECDSA_SHA2_NISTP256:
                    names = cannedKeyAlgoEcc256Names;
                    break;
                #endif
                #ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP384
                case ID_ECDSA_SHA2_NISTP384:
                    names = cannedKeyAlgoEcc384Names;
                    break;
                #endif
                #ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP521
                case ID_ECDSA_SHA2_NISTP521:
                    names = cannedKeyAlgoEcc521Names;
                    break;
                #endif
                #ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP256
                case ID_X509V3_ECDSA_SHA2_NISTP256:
                    names = cannedKeyAlgoX509Ecc256Names;
                    break;
                #endif
                #ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP384
                case ID_X509V3_ECDSA_SHA2_NISTP384:
                    names = cannedKeyAlgoX509Ecc384Names;
                    break;
                #endif
                #ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP521
                case ID_X509V3_ECDSA_SHA2_NISTP521:
                    names = cannedKeyAlgoX509Ecc521Names;
                    break;
                #endif
                default:
                    WLOG(WS_LOG_DEBUG, "SUAR: ECDSA cert invalid algo");
                    ret = WS_INVALID_ALGO_ID;
            }

            if (ret == WS_SUCCESS) {
                word32 outRemaining;

                namesSz = (word32)WSTRLEN(names);

                /* Bound the whole block, not just the mpints. */
                outRemaining = (outputSz > begin) ? outputSz - begin : 0;
                if (outRemaining < namesSz + (LENGTH_SZ * 5) +
                        rSz + rPad + sSz + sPad) {
                    WLOG(WS_LOG_DEBUG,
                            "SUAR: ECDSA cert sig doesn't fit output");
                    ret = WS_BUFFER_E;
                }
            }

            if (ret == WS_SUCCESS) {
                word32 written = 0;

                c32toa(rSz + rPad + sSz + sPad + namesSz+ LENGTH_SZ * 4,
                        output + begin);
                begin += LENGTH_SZ;

                c32toa(namesSz, output + begin);
                begin += LENGTH_SZ;

                WMEMCPY(output + begin, names, namesSz);
                begin += namesSz;

                c32toa(rSz + rPad + sSz + sPad + LENGTH_SZ * 2, output + begin);
                begin += LENGTH_SZ;

                ret = EncodeEcdsaRsToMpints(output + begin,
                        outputSz - begin, r, rSz, rPad, s, sSz, sPad,
                        &written);
                if (ret == WS_SUCCESS) {
                    begin += written;
                }
            }
        }
    }

    if (ret == WS_SUCCESS)
        *idx = begin;

    if (checkData != NULL) {
        WS_FORCEZERO(checkData, checkDataSz);
        WFREE(checkData, ssh->ctx->heap, DYNTYPE_TEMP);
    }

    WS_FORCEZERO(digest, sizeof(digest));
    return ret;
}

#endif /* WOLFSSH_CERTS */

#endif /* WOLFSSH_NO_ECDSA */


#ifndef WOLFSSH_NO_ED25519

static int PrepareUserAuthRequestEd25519(WOLFSSH* ssh, word32* payloadSz,
        const WS_UserAuthData* authData, WS_KeySignature* keySig)
{
    int ret = WS_SUCCESS;

    WLOG(WS_LOG_DEBUG, "Entering PrepareUserAuthRequestEd25519()");
    if (ssh == NULL || payloadSz == NULL || authData == NULL || keySig == NULL)
        ret = WS_BAD_ARGUMENT;

    if (ret == WS_SUCCESS)
        ret = wc_ed25519_init_ex(&keySig->ks.ed25519.key,
                keySig->heap, INVALID_DEVID);

    if (ret == 0) {
        word32 idx = 0;
        #ifdef WOLFSSH_AGENT
        if (ssh->agentEnabled) {
            /* The agent holds the private key, and an Ed25519 signature is
             * a fixed size, so no key is loaded here. */
        }
        else
        #endif
        {
            int derRet;

            /* As in the RSA and ECDSA paths, try DER first and fall back to
             * the OpenSSH container. Only a decode failure falls back; a
             * derive failure keeps its own error. */
            derRet = wc_Ed25519PrivateKeyDecode(
                    authData->sf.publicKey.privateKey, &idx,
                    &keySig->ks.ed25519.key,
                    authData->sf.publicKey.privateKeySz);

            if (derRet != 0) {
                idx = 0;
                ret = GetOpenSshKey(keySig,
                        authData->sf.publicKey.privateKey,
                        authData->sf.publicKey.privateKeySz, &idx);
            }
            else {
                ret = WS_SUCCESS;

                if (!keySig->ks.ed25519.key.pubKeySet) {
        #ifdef HAVE_ED25519_MAKE_KEY
                    /* Priv-only DER: derive the public key from the seed,
                     * the way SendKexGetSigningKey() does for a host key. */
                    byte q[ED25519_PUB_KEY_SIZE];

                    ret = wc_ed25519_make_public(&keySig->ks.ed25519.key,
                            q, (word32)sizeof(q));
                    if (ret == 0) {
                        /* trusted=1: q came from this key's own scalar. */
                        ret = wc_ed25519_import_public_ex(q,
                                ED25519_PUB_KEY_SIZE,
                                &keySig->ks.ed25519.key, 1);
                    }
        #else
                    /* Nothing to derive it with; reject here rather than
                     * failing inside wc_ed25519_sign_msg(). */
                    ret = WS_KEY_FORMAT_E;
        #endif /* HAVE_ED25519_MAKE_KEY */
                }
            }
        }
    }

    if (ret == WS_SUCCESS) {
        if (authData->sf.publicKey.hasSignature) {
            int sigSz = wc_ed25519_sig_size(&keySig->ks.ed25519.key);

            if (sigSz >= 0) {
                *payloadSz += (LENGTH_SZ * 3) + (word32)sigSz +
                        authData->sf.publicKey.publicKeyTypeSz;
                keySig->sigSz = sigSz;
            }
            else
                ret = sigSz;
        }
    }

    WLOG(WS_LOG_DEBUG,
            "Leaving PrepareUserAuthRequestEd25519(), ret = %d", ret);
    return ret;
}


static int BuildUserAuthRequestEd25519(WOLFSSH* ssh,
        byte* output, word32* idx,
        const WS_UserAuthData* authData,
        const byte* sigStart, word32 sigStartIdx,
        WS_KeySignature* keySig)
{
    word32 begin;
    int ret = WS_SUCCESS;
    byte* sig = NULL;
    word32 sigSz = ED25519_SIG_SIZE;
    byte* checkData = NULL;
    word32 checkDataSz = 0;
#ifndef WOLFSSH_SMALL_STACK
    byte sig_s[ED25519_SIG_SIZE];
#endif

    WLOG(WS_LOG_DEBUG, "Entering BuildUserAuthRequestEd25519()");
    if (ssh == NULL || output == NULL || idx == NULL || authData == NULL ||
            sigStart == NULL || keySig == NULL) {
        ret = WS_BAD_ARGUMENT;
        return ret;
    }

    begin = *idx;

    if (ret == WS_SUCCESS) {
        checkDataSz = LENGTH_SZ + ssh->sessionIdSz + (begin - sigStartIdx);
        checkData = (byte*)WMALLOC(checkDataSz, keySig->heap, DYNTYPE_TEMP);
        if (checkData == NULL)
            ret = WS_MEMORY_E;
    }

    if (ret == WS_SUCCESS) {
        word32 i = 0;

        c32toa(ssh->sessionIdSz, checkData + i);
        i += LENGTH_SZ;
        WMEMCPY(checkData + i, ssh->sessionId, ssh->sessionIdSz);
        i += ssh->sessionIdSz;
        WMEMCPY(checkData + i, sigStart, begin - sigStartIdx);
    }

    #ifdef WOLFSSH_AGENT
    if (ssh->agentEnabled) {
        word32 agentSigSz = (LENGTH_SZ * 2) + sigSz +
                authData->sf.publicKey.publicKeyTypeSz;

        if (ret == WS_SUCCESS) {
            WLOG(WS_LOG_INFO, "Signing with Ed25519 through the agent.");
            ret = wolfSSH_AGENT_SignRequest(ssh, checkData, checkDataSz,
                    output + begin + LENGTH_SZ, &agentSigSz,
                    authData->sf.publicKey.publicKey,
                    authData->sf.publicKey.publicKeySz, 0);
        }

        if (ret == WS_SUCCESS) {
            c32toa(agentSigSz, output + begin);
            begin += LENGTH_SZ + agentSigSz;
        }
    }
    else
    #endif
    {
        if (ret == WS_SUCCESS) {
        #ifdef WOLFSSH_SMALL_STACK
            sig = (byte*)WMALLOC(sigSz, keySig->heap, DYNTYPE_BUFFER);
            if (sig == NULL)
                ret = WS_MEMORY_E;
        #else
            sig = sig_s;
        #endif
        }

        if (ret == WS_SUCCESS) {
            WLOG(WS_LOG_INFO, "Signing with Ed25519.");
            ret = wc_ed25519_sign_msg(checkData, checkDataSz,
                    sig, &sigSz, &keySig->ks.ed25519.key);

            if (ret != WS_SUCCESS) {
                WLOG(WS_LOG_DEBUG, "SUAR: Bad ED25519 Sign");
                ret = WS_ED25519_E;
            }
        }

        if (ret == WS_SUCCESS) {
            const char* name = cannedKeyAlgoEd25519Name;
            word32 nameSz = (word32)WSTRLEN(name);

            c32toa(LENGTH_SZ * 2 + nameSz + sigSz, output + begin);
            begin += LENGTH_SZ;

            c32toa(nameSz, output + begin);
            begin += LENGTH_SZ;

            WMEMCPY(output + begin, name, nameSz);
            begin += nameSz;

            c32toa(sigSz, output + begin);
            begin += LENGTH_SZ;

            WMEMCPY(output + begin, sig, sigSz);
            begin += sigSz;
        }
    }

    if (ret == WS_SUCCESS)
        *idx = begin;

    if (checkData != NULL) {
        WS_FORCEZERO(checkData, checkDataSz);
        WFREE(checkData, keySig->heap, DYNTYPE_TEMP);
    }

#ifdef WOLFSSH_SMALL_STACK
    if (sig)
        WFREE(sig, keySig->heap, DYNTYPE_BUFFER);
#endif

    WLOG(WS_LOG_DEBUG,
            "Leaving BuildUserAuthRequestEd25519(), ret = %d", ret);
    return ret;
}

#endif /* WOLFSSH_NO_ED25519 */


#ifndef WOLFSSH_NO_MLDSA
/* Load key to keySig and get signature payload size. */
static int PrepareUserAuthRequestMlDsa(WOLFSSH* ssh, word32* payloadSz,
        const WS_UserAuthData* authData, WS_KeySignature* keySig)
{
    int ret = WS_SUCCESS;

    WLOG(WS_LOG_DEBUG, "Entering PrepareUserAuthRequestMlDsa()");
    if (ssh == NULL || payloadSz == NULL || authData == NULL || keySig == NULL)
        ret = WS_BAD_ARGUMENT;

    if (ret == WS_SUCCESS) {
        word32 idx = 0;
        byte level = 0;
        byte expectedKeyId = keySig->keyId;
        {
            int mlLevel = KeyIdToMlDsaLevel(keySig->keyId);
            if (mlLevel < 0) ret = WS_INVALID_ALGO_ID;
            else             level = (byte)mlLevel;
        }
        if (ret == WS_SUCCESS) {
            int mlDsaInit = 0;
            ret = wc_MlDsaKey_Init(&keySig->ks.mldsa.key, keySig->heap,
                    INVALID_DEVID);
            if (ret == 0) {
                mlDsaInit = 1;
                ret = wc_MlDsaKey_SetParams(&keySig->ks.mldsa.key, level);
            }
            if (ret == 0)
                ret = wc_MlDsaKey_PrivateKeyDecode(&keySig->ks.mldsa.key,
                        authData->sf.publicKey.privateKey,
                        authData->sf.publicKey.privateKeySz, &idx);
            if (ret != 0) {
                if (mlDsaInit) {
                    wc_MlDsaKey_Free(&keySig->ks.mldsa.key);
                    keySig->keyId = ID_NONE;
                }
                idx = 0;
                ret = GetOpenSshKey(keySig,
                        authData->sf.publicKey.privateKey,
                        authData->sf.publicKey.privateKeySz, &idx);
                if (ret == WS_SUCCESS && keySig->keyId != expectedKeyId) {
                    wolfSSH_KEY_clean(keySig);
                    keySig->keyId = ID_NONE;
                    ret = WS_KEY_FORMAT_E;
                }
            }
        }
    }

    if (ret == WS_SUCCESS) {
        if (authData->sf.publicKey.hasSignature) {
            int sigSz = wc_MlDsaKey_SigSize(&keySig->ks.mldsa.key);

            if (sigSz >= 0) {
                *payloadSz += (LENGTH_SZ * 3) + (word32)sigSz +
                        authData->sf.publicKey.publicKeyTypeSz;
                keySig->sigSz = sigSz;
            }
            else {
                wc_MlDsaKey_Free(&keySig->ks.mldsa.key);
                keySig->keyId = ID_NONE;
                ret = WS_CRYPTO_FAILED;
            }
        }
    }

    WLOG(WS_LOG_DEBUG,
            "Leaving PrepareUserAuthRequestMlDsa(), ret = %d", ret);
    return ret;
}

#ifdef WOLFSSH_CERTS
/* Load cert private key to keySig and get signature payload size. */
static int PrepareUserAuthRequestMlDsaCert(WOLFSSH* ssh, word32* payloadSz,
        const WS_UserAuthData* authData, WS_KeySignature* keySig)
{
    int ret = WS_SUCCESS;

    WLOG(WS_LOG_DEBUG, "Entering PrepareUserAuthRequestMlDsaCert()");
    if (ssh == NULL || payloadSz == NULL || authData == NULL || keySig == NULL)
        ret = WS_BAD_ARGUMENT;

    if (ret == WS_SUCCESS) {
        int mlLevel = KeyIdToMlDsaLevel(keySig->keyId);
        if (mlLevel < 0) {
            ret = WS_INVALID_ALGO_ID;
        }
        else {
            byte level = (byte)mlLevel;
            int  wcRet;
            int  mlDsaInit = 0;

            wcRet = wc_MlDsaKey_Init(&keySig->ks.mldsa.key,
                keySig->heap, INVALID_DEVID);
            if (wcRet == 0) {
                mlDsaInit = 1;
                wcRet = wc_MlDsaKey_SetParams(&keySig->ks.mldsa.key, level);
            }
            if (wcRet != 0) {
                if (mlDsaInit) {
                    wc_MlDsaKey_Free(&keySig->ks.mldsa.key);
                    keySig->keyId = ID_NONE;
                }
                ret = WS_CRYPTO_FAILED;
            }
        }
    }

    if (ret == WS_SUCCESS) {
        /* Reaching here guarantees the key is initialized: the preceding
         * Init+SetParams block sets ret to WS_SUCCESS only on success. */
        word32 idx = 0;
        int wcRet = wc_MlDsaKey_PrivateKeyDecode(&keySig->ks.mldsa.key,
                authData->sf.publicKey.privateKey,
                authData->sf.publicKey.privateKeySz, &idx);
        if (wcRet != 0) {
            wc_MlDsaKey_Free(&keySig->ks.mldsa.key);
            keySig->keyId = ID_NONE;
            ret = WS_CRYPTO_FAILED;
        }
    }

    if (ret == WS_SUCCESS) {
        *payloadSz += (LENGTH_SZ + authData->sf.publicKey.publicKeyTypeSz) +
                LENGTH_SZ + /* certificate length */
                (UINT32_SZ * 2); /* certificate and ocsp counts */

        if (authData->sf.publicKey.hasSignature) {
            int sigSz = wc_MlDsaKey_SigSize(&keySig->ks.mldsa.key);

            if (sigSz >= 0) {
                *payloadSz += (LENGTH_SZ * 3) + (word32)sigSz +
                        authData->sf.publicKey.publicKeyTypeSz;
                keySig->sigSz = sigSz;
            }
            else {
                wc_MlDsaKey_Free(&keySig->ks.mldsa.key);
                keySig->keyId = ID_NONE;
                ret = WS_CRYPTO_FAILED;
            }
        }
    }

    WLOG(WS_LOG_DEBUG,
            "Leaving PrepareUserAuthRequestMlDsaCert(), ret = %d", ret);
    return ret;
}
#endif /* WOLFSSH_CERTS */

/* Sign the user auth request with the ML-DSA key from keySig. */
static int BuildUserAuthRequestMlDsa(WOLFSSH* ssh,
        byte* output, word32* idx,
        const WS_UserAuthData* authData,
        const byte* sigStart, word32 sigStartIdx,
        WS_KeySignature* keySig)
{
    word32 begin;
    int ret = WS_SUCCESS;
    byte* sig;
    word32 sigSz;
    byte* checkData = NULL;
    word32 checkDataSz = 0;

    WLOG(WS_LOG_DEBUG, "Entering BuildUserAuthRequestMlDsa()");
    if (ssh == NULL || output == NULL || idx == NULL || authData == NULL ||
            sigStart == NULL || keySig == NULL) {
        ret = WS_BAD_ARGUMENT;
        return ret;
    }

    sigSz = keySig->sigSz;

    sig = (byte*)WMALLOC(sigSz, keySig->heap, DYNTYPE_BUFFER);
    if (sig == NULL)
        ret = WS_MEMORY_E;

    begin = *idx;

    if (ret == WS_SUCCESS) {
        checkDataSz = LENGTH_SZ + ssh->sessionIdSz + (begin - sigStartIdx);
        checkData = (byte*)WMALLOC(checkDataSz, keySig->heap, DYNTYPE_TEMP);
        if (checkData == NULL)
            ret = WS_MEMORY_E;
    }

    if (ret == WS_SUCCESS) {
        word32 i = 0;

        c32toa(ssh->sessionIdSz, checkData + i);
        i += LENGTH_SZ;
        WMEMCPY(checkData + i, ssh->sessionId, ssh->sessionIdSz);
        i += ssh->sessionIdSz;
        WMEMCPY(checkData + i, sigStart, begin - sigStartIdx);
    }

    if (ret == WS_SUCCESS) {
        WLOG(WS_LOG_INFO, "Signing with ML-DSA.");
        ret = wc_MlDsaKey_SignCtx(&keySig->ks.mldsa.key, NULL, 0,
                                  sig, &sigSz, checkData, checkDataSz,
                                  ssh->rng);
        if (ret != 0) {
            WLOG(WS_LOG_DEBUG, "BUAR: Bad ML-DSA Sign");
            ret = WS_MLDSA_E;
        }
    }

    if (ret == WS_SUCCESS) {
        const char* name = IdToName(keySig->keyId);
        word32 nameSz = (word32)WSTRLEN(name);

        c32toa(LENGTH_SZ * 2 + nameSz + sigSz, output + begin);
        begin += LENGTH_SZ;

        c32toa(nameSz, output + begin);
        begin += LENGTH_SZ;

        WMEMCPY(output + begin, name, nameSz);
        begin += nameSz;

        c32toa(sigSz, output + begin);
        begin += LENGTH_SZ;

        WMEMCPY(output + begin, sig, sigSz);
        begin += sigSz;
    }

    if (ret == WS_SUCCESS)
        *idx = begin;

    if (checkData != NULL) {
        WS_FORCEZERO(checkData, checkDataSz);
        WFREE(checkData, keySig->heap, DYNTYPE_TEMP);
    }

    if (sig != NULL) {
        WFREE(sig, keySig->heap, DYNTYPE_BUFFER);
    }

    WLOG(WS_LOG_DEBUG, "Leaving BuildUserAuthRequestMlDsa(), ret = %d", ret);
    return ret;
}
#endif /* !WOLFSSH_NO_MLDSA */


#ifndef WOLFSSH_NO_PUBKEY_AUTH
/* Returns the signature algorithm for keyId, or ID_UNKNOWN if the peer
 * accepts none. */
static byte UserAuthSigId(WOLFSSH* ssh, byte keyId)
{
    byte algoId[4];
    word32 algoIdSz = 0;

    /* Typically a 1:1 match of key type to signature type. RSA uses
     * a key type of ssh-rsa, but different signature types. */
    if (keyId == ID_SSH_RSA) {
    #ifndef WOLFSSH_NO_RSA_SHA2_512
        algoId[algoIdSz++] = ID_RSA_SHA2_512;
    #endif
    #ifndef WOLFSSH_NO_RSA_SHA2_256
        algoId[algoIdSz++] = ID_RSA_SHA2_256;
    #endif
    #if !defined(WOLFSSH_NO_SSH_RSA_SHA1) \
        && defined(WOLFSSH_NO_SHA1_SOFT_DISABLE)
        algoId[algoIdSz++] = ID_SSH_RSA;
    #endif
    }
    else {
        algoId[algoIdSz++] = keyId;
    }

    /* Is that in the peerSigId list? With no server-sig-algs, RFC 8308
     * section 2.2, use the canned order, which prefers rsa-sha2-* to
     * ssh-rsa; RFC 8332 section 3.3 allows either. */
    if (ssh->peerSigAlgsSeen) {
        return MatchIdLists(WOLFSSH_ENDPOINT_CLIENT, algoId, algoIdSz,
                ssh->peerSigId, ssh->peerSigIdSz);
    }
    return MatchIdLists(WOLFSSH_ENDPOINT_CLIENT, algoId, algoIdSz,
            cannedKeyAlgoClient, cannedKeyAlgoClientSz);
}


static int PrepareUserAuthRequestPublicKey(WOLFSSH* ssh, word32* payloadSz,
        WS_UserAuthData* authData, WS_KeySignature* keySig)
{
    int ret = WS_SUCCESS;

    WLOG(WS_LOG_DEBUG, "Entering PrepareUserAuthRequestPublicKey()");

    if (ssh == NULL || payloadSz == NULL || authData == NULL || keySig == NULL) {
        ret = WS_BAD_ARGUMENT;
    }

    if (ret == WS_SUCCESS) {
        byte matchId;

        keySig->keyId = NameToId(
                (const char*)authData->sf.publicKey.publicKeyType,
                authData->sf.publicKey.publicKeyTypeSz);
        keySig->keyName = (const char*)authData->sf.publicKey.publicKeyType;
        keySig->keyNameSz = authData->sf.publicKey.publicKeyTypeSz;
        matchId = UserAuthSigId(ssh, keySig->keyId);
        if (matchId == ID_UNKNOWN) {
            ret = WS_MATCH_KEY_ALGO_E;
        }
        keySig->sigId = matchId;
        keySig->sigName = IdToName(matchId);
        keySig->sigNameSz = (word32)WSTRLEN(keySig->sigName);
    #if defined(WOLFSSH_OSSH_CERTS) && !defined(WOLFSSH_NO_OSSH_CERT_RSA)
        /* Offer an OpenSSH RSA certificate under the rsa-sha2-* certificate
         * algorithm name matching the signature we will produce (RFC 8332),
         * rather than the legacy ssh-rsa-cert name. */
        if (keySig->keyId == ID_OSSH_CERT_RSA) {
        #if !defined(WOLFSSH_NO_RSA_SHA2_256) && \
            !defined(WOLFSSH_NO_RSA_SHA2_512)
            if (ClientOsshRsaCertSigId(ssh) == ID_RSA_SHA2_512) {
                keySig->sigName = cannedKeyAlgoOsshRsaSha2_512CertName;
            }
            else {
                keySig->sigName = cannedKeyAlgoOsshRsaSha2_256CertName;
            }
        #elif !defined(WOLFSSH_NO_RSA_SHA2_512)
            keySig->sigName = cannedKeyAlgoOsshRsaSha2_512CertName;
        #else
            keySig->sigName = cannedKeyAlgoOsshRsaSha2_256CertName;
        #endif
            keySig->sigNameSz = (word32)WSTRLEN(keySig->sigName);
        }
    #endif /* WOLFSSH_OSSH_CERTS && !WOLFSSH_NO_OSSH_CERT_RSA */
    }

    if (ret == WS_SUCCESS) {
        /* Add the boolean size to the payload, and the lengths of
         * the public key algorithm name, and the public key length.
         * For the X509 types, this accounts for ONLY one certificate.*/
        *payloadSz += BOOLEAN_SZ + (LENGTH_SZ * 2) +
            keySig->sigNameSz + authData->sf.publicKey.publicKeySz;

        switch (keySig->keyId) {
            #ifndef WOLFSSH_NO_RSA
            case ID_SSH_RSA:
            #if defined(WOLFSSH_OSSH_CERTS) && \
                !defined(WOLFSSH_NO_OSSH_CERT_RSA)
            case ID_OSSH_CERT_RSA:
            #endif
                ret = PrepareUserAuthRequestRsa(ssh,
                        payloadSz, authData, keySig);
                break;
            #ifdef WOLFSSH_CERTS
            case ID_X509V3_SSH_RSA:
                ret = PrepareUserAuthRequestRsaCert(ssh,
                        payloadSz, authData, keySig);
                break;
            #endif
            #endif
            #ifndef WOLFSSH_NO_ECDSA
            case ID_ECDSA_SHA2_NISTP256:
            case ID_ECDSA_SHA2_NISTP384:
            case ID_ECDSA_SHA2_NISTP521:
            #ifdef WOLFSSH_OSSH_CERTS
            case ID_OSSH_CERT_ECDSA_SHA2_NISTP256:
            case ID_OSSH_CERT_ECDSA_SHA2_NISTP384:
            case ID_OSSH_CERT_ECDSA_SHA2_NISTP521:
            #endif
                ret = PrepareUserAuthRequestEcc(ssh,
                        payloadSz, authData, keySig);
                break;
            #ifdef WOLFSSH_CERTS
            case ID_X509V3_ECDSA_SHA2_NISTP256:
            case ID_X509V3_ECDSA_SHA2_NISTP384:
            case ID_X509V3_ECDSA_SHA2_NISTP521:
                ret = PrepareUserAuthRequestEccCert(ssh,
                        payloadSz, authData, keySig);
                break;
            #endif
            #endif
            #ifndef WOLFSSH_NO_ED25519
            case ID_ED25519:
            #ifdef WOLFSSH_OSSH_CERTS
            case ID_OSSH_CERT_ED25519:
            #endif
                ret = PrepareUserAuthRequestEd25519(ssh,
                        payloadSz, authData, keySig);
                break;
            #endif
            #ifndef WOLFSSH_NO_MLDSA
            case ID_MLDSA44:
            case ID_MLDSA65:
            case ID_MLDSA87:
                ret = PrepareUserAuthRequestMlDsa(ssh,
                        payloadSz, authData, keySig);
                break;
            #ifdef WOLFSSH_CERTS
            case ID_X509V3_MLDSA44:
            case ID_X509V3_MLDSA65:
            case ID_X509V3_MLDSA87:
                ret = PrepareUserAuthRequestMlDsaCert(ssh,
                        payloadSz, authData, keySig);
                break;
            #endif
            #endif
#ifndef WOLFSSH_NO_MLDSA
            case ID_MLDSA44_ES256:
            case ID_MLDSA65_ES256:
            case ID_MLDSA87_ES384:
            case ID_MLDSA44_ED25519:
            case ID_MLDSA44_ED25519_OPENSSH:
            case ID_MLDSA65_ED25519:
            case ID_MLDSA87_ED448:
                ret = PrepareUserAuthRequestMlDsaComposite(ssh,
                        payloadSz, authData, keySig);
                break;
#endif
            default:
                ret = WS_INVALID_ALGO_ID;
        }
    }

    WLOG(WS_LOG_DEBUG, "Leaving PrepareUserAuthRequestPublicKey(), ret = %d",
            ret);
    return ret;
}


static int BuildUserAuthRequestPublicKey(WOLFSSH* ssh,
        byte* output, word32* idx,
        const WS_UserAuthData* authData,
        const byte* sigStart, word32 sigStartIdx,
        WS_KeySignature* keySig)
{
    const WS_UserAuthData_PublicKey* pk;
    word32 begin;
    int ret = WS_SUCCESS;

    WLOG(WS_LOG_DEBUG, "Entering BuildUserAuthRequestPublicKey()");
    if (ssh == NULL || output == NULL || idx == NULL || authData == NULL ||
            sigStart == NULL || keySig == NULL)
        ret = WS_BAD_ARGUMENT;

    if (ret == WS_SUCCESS) {
        begin = *idx;
        pk = &authData->sf.publicKey;
        output[begin++] = pk->hasSignature;

        if (pk->hasSignature) {
            WLOG(WS_LOG_DEBUG, "User signature type: %s",
                    IdToName(keySig->sigId));

            switch (keySig->sigId) {
                #ifndef WOLFSSH_NO_RSA
                case ID_SSH_RSA:
                case ID_RSA_SHA2_256:
                case ID_RSA_SHA2_512:
                #if defined(WOLFSSH_OSSH_CERTS) && \
                    !defined(WOLFSSH_NO_OSSH_CERT_RSA)
                case ID_OSSH_CERT_RSA:
                #endif
                    c32toa(keySig->sigNameSz, output + begin);
                    begin += LENGTH_SZ;
                    WMEMCPY(output + begin, keySig->sigName, keySig->sigNameSz);
                    begin += keySig->sigNameSz;
                    c32toa(pk->publicKeySz, output + begin);
                    begin += LENGTH_SZ;
                    WMEMCPY(output + begin, pk->publicKey, pk->publicKeySz);
                    begin += pk->publicKeySz;
                    ret = BuildUserAuthRequestRsa(ssh, output, &begin,
                            authData, sigStart, sigStartIdx, keySig);
                    break;
                #ifdef WOLFSSH_CERTS
                case ID_X509V3_SSH_RSA:
                    /* public key type name */
                    c32toa(pk->publicKeyTypeSz, output + begin);
                    begin += LENGTH_SZ;
                    WMEMCPY(output + begin,
                            pk->publicKeyType, pk->publicKeyTypeSz);
                    begin += pk->publicKeyTypeSz;

                    ret = BuildRFC6187Info(ssh, keySig->keyId,
                            pk->publicKey, pk->publicKeySz, NULL, 0,
                            output, &ssh->outputBuffer.bufferSz, &begin);
                    if (ret == WS_SUCCESS) {
                        ret = BuildUserAuthRequestRsaCert(ssh, output, &begin,
                            authData, sigStart, sigStartIdx, keySig);
                    }
                    break;
                #endif
                #endif
                #ifndef WOLFSSH_NO_ECDSA
                case ID_ECDSA_SHA2_NISTP256:
                case ID_ECDSA_SHA2_NISTP384:
                case ID_ECDSA_SHA2_NISTP521:
                #ifdef WOLFSSH_OSSH_CERTS
                case ID_OSSH_CERT_ECDSA_SHA2_NISTP256:
                case ID_OSSH_CERT_ECDSA_SHA2_NISTP384:
                case ID_OSSH_CERT_ECDSA_SHA2_NISTP521:
                #endif
                    c32toa(pk->publicKeyTypeSz, output + begin);
                    begin += LENGTH_SZ;
                    WMEMCPY(output + begin,
                            pk->publicKeyType, pk->publicKeyTypeSz);
                    begin += pk->publicKeyTypeSz;
                    c32toa(pk->publicKeySz, output + begin);
                    begin += LENGTH_SZ;
                    WMEMCPY(output + begin, pk->publicKey, pk->publicKeySz);
                    begin += pk->publicKeySz;
                    ret = BuildUserAuthRequestEcc(ssh, output,
                            ssh->outputBuffer.bufferSz, &begin,
                            authData, sigStart, sigStartIdx, keySig);
                    break;
                #ifdef WOLFSSH_CERTS
                case ID_X509V3_ECDSA_SHA2_NISTP256:
                case ID_X509V3_ECDSA_SHA2_NISTP384:
                case ID_X509V3_ECDSA_SHA2_NISTP521:
                    /* public key type name */
                    c32toa(pk->publicKeyTypeSz, output + begin);
                    begin += LENGTH_SZ;
                    WMEMCPY(output + begin,
                            pk->publicKeyType, pk->publicKeyTypeSz);
                    begin += pk->publicKeyTypeSz;

                    /* build RFC6178 public key to send */
                    ret = BuildRFC6187Info(ssh, keySig->keyId,
                            pk->publicKey, pk->publicKeySz, NULL, 0,
                            output, &ssh->outputBuffer.bufferSz, &begin);
                    if (ret == WS_SUCCESS) {
                        ret = BuildUserAuthRequestEccCert(ssh, output,
                            ssh->outputBuffer.bufferSz, &begin,
                            authData, sigStart, sigStartIdx, keySig);
                    }
                    break;
                #endif
                #endif
                #ifndef WOLFSSH_NO_ED25519
                case ID_ED25519:
                #ifdef WOLFSSH_OSSH_CERTS
                case ID_OSSH_CERT_ED25519:
                #endif
                    c32toa(pk->publicKeyTypeSz, output + begin);
                    begin += LENGTH_SZ;
                    WMEMCPY(output + begin,
                            pk->publicKeyType, pk->publicKeyTypeSz);
                    begin += pk->publicKeyTypeSz;
                    c32toa(pk->publicKeySz, output + begin);
                    begin += LENGTH_SZ;
                    WMEMCPY(output + begin, pk->publicKey, pk->publicKeySz);
                    begin += pk->publicKeySz;
                    ret = BuildUserAuthRequestEd25519(ssh, output, &begin,
                        authData, sigStart, sigStartIdx, keySig);
                    break;
                #endif
                #ifndef WOLFSSH_NO_MLDSA
                case ID_MLDSA44:
                case ID_MLDSA65:
                case ID_MLDSA87:
                    c32toa(pk->publicKeyTypeSz, output + begin);
                    begin += LENGTH_SZ;
                    WMEMCPY(output + begin,
                            pk->publicKeyType, pk->publicKeyTypeSz);
                    begin += pk->publicKeyTypeSz;
                    c32toa(pk->publicKeySz, output + begin);
                    begin += LENGTH_SZ;
                    WMEMCPY(output + begin, pk->publicKey, pk->publicKeySz);
                    begin += pk->publicKeySz;
                    ret = BuildUserAuthRequestMlDsa(ssh, output, &begin,
                        authData, sigStart, sigStartIdx, keySig);
                    break;
                #ifdef WOLFSSH_CERTS
                case ID_X509V3_MLDSA44:
                case ID_X509V3_MLDSA65:
                case ID_X509V3_MLDSA87:
                    /* public key type name */
                    c32toa(pk->publicKeyTypeSz, output + begin);
                    begin += LENGTH_SZ;
                    WMEMCPY(output + begin,
                            pk->publicKeyType, pk->publicKeyTypeSz);
                    begin += pk->publicKeyTypeSz;

                    /* build RFC6187 public key to send */
                    ret = BuildRFC6187Info(ssh, keySig->keyId,
                            pk->publicKey, pk->publicKeySz, NULL, 0,
                            output, &ssh->outputBuffer.bufferSz, &begin);
                    if (ret == WS_SUCCESS) {
                        ret = BuildUserAuthRequestMlDsa(ssh, output, &begin,
                            authData, sigStart, sigStartIdx, keySig);
                    }
                    break;
                #endif
                #endif
#ifndef WOLFSSH_NO_MLDSA
                case ID_MLDSA44_ES256:
                case ID_MLDSA65_ES256:
                case ID_MLDSA87_ES384:
                case ID_MLDSA44_ED25519:
                case ID_MLDSA44_ED25519_OPENSSH:
                case ID_MLDSA65_ED25519:
                case ID_MLDSA87_ED448:
                    c32toa(pk->publicKeyTypeSz, output + begin);
                    begin += LENGTH_SZ;
                    WMEMCPY(output + begin,
                            pk->publicKeyType, pk->publicKeyTypeSz);
                    begin += pk->publicKeyTypeSz;
                    c32toa(pk->publicKeySz, output + begin);
                    begin += LENGTH_SZ;
                    WMEMCPY(output + begin, pk->publicKey, pk->publicKeySz);
                    begin += pk->publicKeySz;
                    ret = BuildUserAuthRequestMlDsaComposite(ssh, output,
                            &begin, authData, sigStart, sigStartIdx, keySig);
                    break;
#endif
                default:
                    ret = WS_INVALID_ALGO_ID;
            }
        }
        else {
            ret = WS_INVALID_ALGO_ID;
        }

        if (ret == WS_SUCCESS)
            *idx = begin;
    }

    WLOG(WS_LOG_DEBUG, "Leaving BuildUserAuthRequestPublicKey(), ret = %d",
            ret);
    return ret;
}


#endif /* !WOLFSSH_NO_PUBKEY_AUTH */

#ifdef WOLFSSH_KEYBOARD_INTERACTIVE
int SendUserAuthKeyboardResponse(WOLFSSH* ssh)
{
    byte* output;
    int authRet = WOLFSSH_USERAUTH_FAILURE;
    int ret = WS_SUCCESS;
    word32 idx;
    word32 payloadSz = 0;
    word32 prompt;
    WS_UserAuthData authData;

    WMEMSET(&authData, 0, sizeof(authData));

    WLOG(WS_LOG_DEBUG, "Entering SendUserAuthKeyboardResponse()");

    if (ssh == NULL || ssh->ctx == NULL) {
        ret = WS_BAD_ARGUMENT;
    }
    if (ret == WS_SUCCESS && ssh->ctx->userAuthCb == NULL) {
        ret = WS_INVALID_STATE_E;
    }

    if (ret == WS_SUCCESS) {
        authData.type = WOLFSSH_USERAUTH_KEYBOARD;
        authData.username = (const byte*)ssh->userName;
        authData.usernameSz = ssh->userNameSz;
        authData.sf.keyboard.promptCount = ssh->kbAuth.promptCount;
        authData.sf.keyboard.promptName = ssh->kbAuth.promptName;
        authData.sf.keyboard.promptNameSz = ssh->kbAuth.promptName ?
            (word32)WSTRLEN((char*)ssh->kbAuth.promptName) : 0;
        authData.sf.keyboard.promptInstruction = ssh->kbAuth.promptInstruction;
        authData.sf.keyboard.promptInstructionSz = ssh->kbAuth.promptInstruction ?
            (word32)WSTRLEN((char*)ssh->kbAuth.promptInstruction) : 0;
        authData.sf.keyboard.promptLanguage = ssh->kbAuth.promptLanguage;
        authData.sf.keyboard.promptLanguageSz = ssh->kbAuth.promptLanguage ?
            (word32)WSTRLEN((char*)ssh->kbAuth.promptLanguage) : 0;
        authData.sf.keyboard.prompts = ssh->kbAuth.prompts;
        authData.sf.keyboard.promptEcho = ssh->kbAuth.promptEcho;
        authData.sf.keyboard.responseCount = 0;

        WLOG(WS_LOG_DEBUG, "SUAR: Calling the userauth callback");
        authRet = ssh->ctx->userAuthCb(WOLFSSH_USERAUTH_KEYBOARD, &authData,
                           ssh->userAuthCtx);
    }

    if (ret == WS_SUCCESS) {
        if (authRet != WOLFSSH_USERAUTH_SUCCESS) {
            WLOG(WS_LOG_DEBUG, "SUAR: Couldn't get keyboard auth");
            ret = WS_FATAL_ERROR;
        }
        else if (ssh->kbAuth.promptCount != authData.sf.keyboard.responseCount) {
            WLOG(WS_LOG_DEBUG,
                 "SUAR: Keyboard auth response count does not match request count");
            ret = WS_USER_AUTH_E;
        }
        else {
            WLOG(WS_LOG_DEBUG, "SUAR: Callback successful keyboard");
        }
    }

    if (ssh != NULL && ssh->ctx != NULL) {
        WFREE(ssh->kbAuth.promptName, ssh->ctx->heap, 0);
        WFREE(ssh->kbAuth.promptInstruction, ssh->ctx->heap, 0);
        WFREE(ssh->kbAuth.promptLanguage, ssh->ctx->heap, 0);
        WFREE(ssh->kbAuth.promptEcho, ssh->ctx->heap, 0);
        if (ssh->kbAuth.prompts != NULL) {
            for (prompt = 0; prompt < ssh->kbAuth.promptCount; prompt++) {
                WFREE((void*)ssh->kbAuth.prompts[prompt], ssh->ctx->heap, 0);
            }
        }
        WFREE(ssh->kbAuth.prompts, ssh->ctx->heap, 0);

        ssh->kbAuth.promptName = NULL;
        ssh->kbAuth.promptInstruction = NULL;
        ssh->kbAuth.promptLanguage = NULL;
        ssh->kbAuth.promptEcho = NULL;
        ssh->kbAuth.prompts = NULL;
        ssh->kbAuth.promptCount = 0;
    }

    payloadSz = MSG_ID_SZ;

    if (ret == WS_SUCCESS) {
        ret = PrepareUserAuthResponseKeyboard(ssh, &payloadSz, &authData);
    }
    if (ret == WS_SUCCESS) {
        ret = PreparePacket(ssh, payloadSz + WOLFSSH_USERAUTH_PAD_BUCKET);
    }

    if (ret == WS_SUCCESS) {
        output = ssh->outputBuffer.buffer;
        idx = ssh->outputBuffer.length;

        output[idx++] = MSGID_USERAUTH_INFO_RESPONSE;
        ret = BuildUserAuthResponseKeyboard(ssh, output, &idx, &authData);
    }

    if (ret == WS_SUCCESS) {
        ssh->outputBuffer.length = idx;
        ret = BundlePacketPad(ssh, WOLFSSH_USERAUTH_PAD_BUCKET);
    }

    if (ret == WS_SUCCESS) {
        ret = wolfSSH_SendPacket(ssh);
    }

    if (ret != WS_WANT_WRITE && ret != WS_SUCCESS)
        PurgePacket(ssh);

    WS_FORCEZERO(&authData, sizeof(WS_UserAuthData));

    WLOG(WS_LOG_DEBUG, "Leaving SendUserAuthKeyboardResponse(), ret = %d", ret);

    return ret;
}
#endif

int SendUserAuthRequest(WOLFSSH* ssh, byte authType, int addSig)
{
    byte* output;
    word32 idx;
    const char* authName = NULL;
    word32 authNameSz = 0;
    const char* serviceName = NULL;
    word32 serviceNameSz = 0;
    word32 payloadSz = 0;
    int ret = WS_SUCCESS;
    WS_UserAuthData authData;
    WS_KeySignature *keySig_ptr = NULL;
    byte authId = ID_NONE;
    int delivered = 0;
    word32 padBucket = 0;

    WOLFSSH_UNUSED(addSig);

    WLOG(WS_LOG_DEBUG, "Entering SendUserAuthRequest()");

    if (ssh == NULL)
        ret = WS_BAD_ARGUMENT;

    if (ret == WS_SUCCESS) {
        keySig_ptr = (WS_KeySignature*)WMALLOC(sizeof(WS_KeySignature),
                ssh->ctx->heap, DYNTYPE_BUFFER);
        if (!keySig_ptr)
            ret = WS_MEMORY_E;
    }

    WMEMSET(&authData, 0, sizeof(authData));
    if (ret == WS_SUCCESS) {
        WMEMSET(keySig_ptr, 0, sizeof(WS_KeySignature));
        keySig_ptr->keyId = ID_NONE;
        keySig_ptr->sigId = ID_NONE;
        keySig_ptr->heap = ssh->ctx->heap;

        authData.type = authType;
        authData.username = (const byte*)ssh->userName;
        authData.usernameSz = ssh->userNameSz;

        /* The client's order, as OpenSSH: publickey,
         * keyboard-interactive, then password. */
        if ((authType & WOLFSSH_USERAUTH_PUBLICKEY)
                && ssh->ctx->userAuthCb != NULL) {
            WLOG(WS_LOG_DEBUG, "SUAR: Calling the userauth callback for key");
            /* Success without a key is a decline. */
            if (ssh->ctx->userAuthCb(WOLFSSH_USERAUTH_PUBLICKEY,
                        &authData, ssh->userAuthCtx)
                    == WOLFSSH_USERAUTH_SUCCESS
                    && authData.sf.publicKey.publicKeyType != NULL
                    && authData.sf.publicKey.publicKeyTypeSz != 0
                    && authData.sf.publicKey.publicKey != NULL
                    && authData.sf.publicKey.publicKeySz != 0) {
                WLOG(WS_LOG_DEBUG, "SUAR: Callback successful public key");
                authId = ID_USERAUTH_PUBLICKEY;
            }
            else {
                WLOG(WS_LOG_DEBUG, "SUAR: Couldn't get key");
                ssh->userAuthPkDone = 1; /* a decline is the one key try */
            }
        #ifndef WOLFSSH_NO_PUBKEY_AUTH
            /* Skip a key the peer has no signature algorithm for. */
            if (authId == ID_USERAUTH_PUBLICKEY
                    && UserAuthSigId(ssh, NameToId(
                        (const char*)authData.sf.publicKey.publicKeyType,
                        authData.sf.publicKey.publicKeyTypeSz))
                    == ID_UNKNOWN) {
                WLOG(WS_LOG_DEBUG, "SUAR: No signature algorithm for key");
                authId = ID_NONE;
                ssh->userAuthPkDone = 1;
            }
        #endif
            if (authId == ID_USERAUTH_PUBLICKEY) {
                authData.type = WOLFSSH_USERAUTH_PUBLICKEY;
            }
            else {
                WMEMSET(&authData.sf, 0, sizeof(authData.sf));
                authData.type = (byte)(authType & ~WOLFSSH_USERAUTH_PUBLICKEY);
            }
        }
#ifdef WOLFSSH_KEYBOARD_INTERACTIVE
        /* Callback happens later for keyboard auth */
        if (authId == ID_NONE && (authType & WOLFSSH_USERAUTH_KEYBOARD)) {
            authId = ID_USERAUTH_KEYBOARD;
        }
#endif
        if (authId == ID_NONE && (authType & WOLFSSH_USERAUTH_PASSWORD)
                && ssh->ctx->userAuthCb != NULL) {
            WLOG(WS_LOG_DEBUG, "SUAR: Calling the userauth callback for "
                    "password");
            if (ssh->ctx->userAuthCb(WOLFSSH_USERAUTH_PASSWORD,
                        &authData, ssh->userAuthCtx)
                    == WOLFSSH_USERAUTH_SUCCESS) {
                WLOG(WS_LOG_DEBUG, "SUAR: Callback successful password");
                authId = ID_USERAUTH_PASSWORD;
                authData.type = WOLFSSH_USERAUTH_PASSWORD;
            }
            else {
                WLOG(WS_LOG_DEBUG, "SUAR: Couldn't get password");
            }
        }
        /* authType 0 is the opening "none" probe. */
        if (ssh->ctx->userAuthCb == NULL && authId == ID_NONE) {
            WLOG(WS_LOG_DEBUG, "SUAR: No user auth callback");
            ret = WS_FATAL_ERROR;
        }
        else if (authId == ID_NONE && authType != 0) {
            WLOG(WS_LOG_DEBUG, "SUAR: Callback declined every method");
            ret = WS_USER_AUTH_E;
        }
    }

    if (ret == WS_SUCCESS) {
        serviceName = IdToName(ID_SERVICE_CONNECTION);
        serviceNameSz = (word32)WSTRLEN(serviceName);
        authName = IdToName(authId);
        authNameSz = (word32)WSTRLEN(authName);

        payloadSz = MSG_ID_SZ + (LENGTH_SZ * 3) +
                    ssh->userNameSz + serviceNameSz + authNameSz;
        if (authId == ID_USERAUTH_PASSWORD) {
            padBucket = WOLFSSH_USERAUTH_PAD_BUCKET;
            ret = PrepareUserAuthRequestPassword(ssh, &payloadSz, &authData);
        }
        else if (authId == ID_USERAUTH_PUBLICKEY && !ssh->userAuthPkDone) {
            authData.sf.publicKey.hasSignature = 1;
            ssh->userAuthPkDone = 1;
            ret = PrepareUserAuthRequestPublicKey(ssh, &payloadSz, &authData,
                    keySig_ptr);
        }
#ifdef WOLFSSH_KEYBOARD_INTERACTIVE
        else if (authId == ID_USERAUTH_KEYBOARD) {
            /* language tag and submethods */
            payloadSz += LENGTH_SZ * 2;
        }
#endif
        else if (authId != ID_NONE &&
#ifdef WOLFSSH_KEYBOARD_INTERACTIVE
                 authId != ID_USERAUTH_KEYBOARD &&
#endif
                 !ssh->userAuthPkDone)
            ret = WS_INVALID_ALGO_ID;
    }

    if (ret == WS_SUCCESS)
        ret = PreparePacket(ssh, payloadSz + padBucket);

    if (ret == WS_SUCCESS) {
        byte* sigStart;
        word32 sigStartIdx;

        output = ssh->outputBuffer.buffer;
        idx = ssh->outputBuffer.length;

        sigStart = output + idx;
        sigStartIdx = idx;

        output[idx++] = MSGID_USERAUTH_REQUEST;
        c32toa(ssh->userNameSz, output + idx);
        idx += LENGTH_SZ;
        WMEMCPY(output + idx, ssh->userName, ssh->userNameSz);
        idx += ssh->userNameSz;

        c32toa(serviceNameSz, output + idx);
        idx += LENGTH_SZ;
        WMEMCPY(output + idx, serviceName, serviceNameSz);
        idx += serviceNameSz;

        c32toa(authNameSz, output + idx);
        idx += LENGTH_SZ;
        WMEMCPY(output + idx, authName, authNameSz);
        idx += authNameSz;

        if (authId == ID_USERAUTH_PASSWORD) {
            WOLFSSH_UNUSED(sigStart);
            WOLFSSH_UNUSED(sigStartIdx);

            ret = BuildUserAuthRequestPassword(ssh, output, &idx, &authData);
            ssh->pwAuthAttempts++;
        }
#ifdef WOLFSSH_KEYBOARD_INTERACTIVE
        else if (authId == ID_USERAUTH_KEYBOARD) {
            /* language tag, deprecated, should be empty */
            c32toa(0, output + idx);
            idx += LENGTH_SZ;
            /* submethods */
            c32toa(0, output + idx);
            idx += LENGTH_SZ;
            ssh->kbAuthAttempts++;
        }
#endif
        else if (authId == ID_USERAUTH_PUBLICKEY)
            ret = BuildUserAuthRequestPublicKey(ssh, output, &idx, &authData,
                    sigStart, sigStartIdx, keySig_ptr);

        if (ret == WS_SUCCESS) {
            ssh->outputBuffer.length = idx;
            ret = BundlePacketPad(ssh, padBucket);
        }
    }

    if (authId == ID_USERAUTH_PUBLICKEY)
        wolfSSH_KEY_clean(keySig_ptr);

    if (ret == WS_SUCCESS) {
        word32 flushes = ssh->txFlushCount;

        ret = wolfSSH_SendPacket(ssh);
        delivered = SendPacketDelivered(ssh, flushes, ret);
    }

    if (delivered) {
#ifdef WOLFSSH_KEYBOARD_INTERACTIVE
        /* On the wire or buffered, whatever the highwater check made of
         * it; prompts may follow. */
        if (authId == ID_USERAUTH_KEYBOARD)
            ssh->kbRequestSent = 1;
#endif
    }
    else {
        PurgePacket(ssh);
    }

    WS_FORCEZERO(&authData, sizeof(WS_UserAuthData));
    WLOG(WS_LOG_DEBUG, "Leaving SendUserAuthRequest(), ret = %d", ret);

    if (keySig_ptr) {
        WS_FORCEZERO(keySig_ptr, sizeof(WS_KeySignature));
        WFREE(keySig_ptr, ssh->ctx->heap, DYNTYPE_BUFFER);
    }

    return ret;
}

#ifndef MAX_AUTH_STRING
    #define MAX_AUTH_STRING 80
#endif
static int GetAllowedAuth(WOLFSSH* ssh, char* authStr)
{
    int typeAllowed = 0;
    int authStrSz;

    if (ssh == NULL || authStr == NULL)
        return WS_BAD_ARGUMENT;

    typeAllowed |= WOLFSSH_USERAUTH_PASSWORD;
#ifdef WOLFSSH_KEYBOARD_INTERACTIVE
    typeAllowed |= WOLFSSH_USERAUTH_KEYBOARD;
#endif
#ifndef WOLFSSH_NO_PUBKEY_AUTH
    typeAllowed |= WOLFSSH_USERAUTH_PUBLICKEY;
#endif

    authStr[0] = '\0';
    if (ssh->ctx && ssh->ctx->userAuthTypesCb) {
        typeAllowed = ssh->ctx->userAuthTypesCb(ssh, ssh->userAuthCtx);
    }
#ifdef WOLFSSH_ALLOW_NONE_CIPHER
    if (IsTransportCleartext(ssh)) {
        typeAllowed &= ~(WOLFSSH_USERAUTH_PASSWORD | WOLFSSH_USERAUTH_KEYBOARD);
    }
#endif
    if (typeAllowed & WOLFSSH_USERAUTH_PUBLICKEY) {
        WSTRNCAT(authStr, "publickey,", MAX_AUTH_STRING-1);
    }

    if (typeAllowed & WOLFSSH_USERAUTH_PASSWORD) {
        WSTRNCAT(authStr, "password,", MAX_AUTH_STRING-1);
    }

#ifdef WOLFSSH_KEYBOARD_INTERACTIVE
    if (typeAllowed & WOLFSSH_USERAUTH_KEYBOARD) {
        WSTRNCAT(authStr, "keyboard-interactive,", MAX_AUTH_STRING-1);
    }
#endif

    /* Remove the trailing comma from the list. An empty list (no auth methods
     * allowed, e.g. a server callback that returns 0) has length 0 and must not
     * underflow to a negative size; return 0 so SendUserAuthFailure emits a
     * valid USERAUTH_FAILURE with an empty name-list per RFC 4252. */
    authStrSz = (int)XSTRLEN(authStr);
    if (authStrSz > 0) {
        authStrSz--;
    }

    return authStrSz;
}

int SendUserAuthFailure(WOLFSSH* ssh, byte partialSuccess)
{
    byte* output;
    word32 idx;
    int ret = WS_SUCCESS;
    int   authSz = 0;
    char  authStr[MAX_AUTH_STRING];

    WLOG(WS_LOG_DEBUG, "Entering SendUserAuthFailure()");

    if (ssh == NULL)
        ret = WS_BAD_ARGUMENT;

    if (ret == WS_SUCCESS) {
        authSz = GetAllowedAuth(ssh, authStr);
        if (authSz < 0) {
            ret = authSz; /* propagate error value */
        }
    }

    if (ret == WS_SUCCESS)
        ret = PreparePacket(ssh,
                            MSG_ID_SZ + LENGTH_SZ +
                            authSz + BOOLEAN_SZ);

    if (ret == WS_SUCCESS) {
        output = ssh->outputBuffer.buffer;
        idx = ssh->outputBuffer.length;

        output[idx++] = MSGID_USERAUTH_FAILURE;
        c32toa(authSz, output + idx);
        idx += LENGTH_SZ;
        WMEMCPY(output + idx, authStr, authSz);
        idx += authSz;
        output[idx++] = (partialSuccess != 0);

        ssh->outputBuffer.length = idx;

        ret = BundlePacket(ssh);
    }

    if (ret == WS_SUCCESS)
        ret = wolfSSH_SendPacket(ssh);

    return ret;
}


int SendUserAuthSuccess(WOLFSSH* ssh)
{
    byte* output;
    word32 idx;
    int ret = WS_SUCCESS;

    if (ssh == NULL)
        ret = WS_BAD_ARGUMENT;

    if (ret == WS_SUCCESS)
        ret = PreparePacket(ssh, MSG_ID_SZ);

    if (ret == WS_SUCCESS) {
        output = ssh->outputBuffer.buffer;
        idx = ssh->outputBuffer.length;

        output[idx++] = MSGID_USERAUTH_SUCCESS;

        ssh->outputBuffer.length = idx;

        ret = BundlePacket(ssh);
    }

    if (ret == WS_SUCCESS)
        ret = wolfSSH_SendPacket(ssh);

    return ret;
}


int SendUserAuthPkOk(WOLFSSH* ssh,
                     const byte* algoName, word32 algoNameSz,
                     const byte* publicKey, word32 publicKeySz)
{
    byte* output;
    word32 idx;
    int ret = WS_SUCCESS;

    if (ssh == NULL ||
        algoName == NULL || algoNameSz == 0 ||
        publicKey == NULL || publicKeySz == 0) {

        ret = WS_BAD_ARGUMENT;
    }

    if (ret == WS_SUCCESS)
        ret = PreparePacket(ssh, MSG_ID_SZ + (LENGTH_SZ * 2) +
                                 algoNameSz + publicKeySz);

    if (ret == WS_SUCCESS) {
        output = ssh->outputBuffer.buffer;
        idx = ssh->outputBuffer.length;

        output[idx++] = MSGID_USERAUTH_PK_OK;
        c32toa(algoNameSz, output + idx);
        idx += LENGTH_SZ;
        WMEMCPY(output + idx, algoName, algoNameSz);
        idx += algoNameSz;
        c32toa(publicKeySz, output + idx);
        idx += LENGTH_SZ;
        WMEMCPY(output + idx, publicKey, publicKeySz);
        idx += publicKeySz;

        ssh->outputBuffer.length = idx;

        ret = BundlePacket(ssh);
    }

    if (ret == WS_SUCCESS)
        ret = wolfSSH_SendPacket(ssh);

    return ret;
}


int SendUserAuthBanner(WOLFSSH* ssh)
{
    byte* output;
    word32 idx;
    int ret = WS_SUCCESS;
    const char* banner = NULL;
    word32 bannerSz = 0;

    WLOG(WS_LOG_DEBUG, "Entering SendUserAuthBanner()");
    if (ssh == NULL)
        ret = WS_BAD_ARGUMENT;

    if (ret == WS_SUCCESS) {
        banner = ssh->ctx->banner;
        bannerSz = ssh->ctx->bannerSz;
    }

    if (banner != NULL && bannerSz > 0) {
        if (ret == WS_SUCCESS)
            ret = PreparePacket(ssh, MSG_ID_SZ + (LENGTH_SZ * 2) +
                                bannerSz + cannedLangTagSz);

        if (ret == WS_SUCCESS) {
            output = ssh->outputBuffer.buffer;
            idx = ssh->outputBuffer.length;

            output[idx++] = MSGID_USERAUTH_BANNER;
            c32toa(bannerSz, output + idx);
            idx += LENGTH_SZ;
            if (bannerSz > 0)
                WMEMCPY(output + idx, banner, bannerSz);
            idx += bannerSz;
            c32toa(cannedLangTagSz, output + idx);
            idx += LENGTH_SZ;
            WMEMCPY(output + idx, cannedLangTag, cannedLangTagSz);
            idx += cannedLangTagSz;

            ssh->outputBuffer.length = idx;

            ret = BundlePacket(ssh);
        }
    }

    if (ret == WS_SUCCESS)
        ret = wolfSSH_SendPacket(ssh);

    WLOG(WS_LOG_DEBUG, "Leaving SendUserAuthBanner()");
    return ret;
}


int SendRequestSuccess(WOLFSSH *ssh, int success)
{
    byte *output;
    word32 idx;
    int ret = WS_SUCCESS;

    WLOG(WS_LOG_DEBUG, "Entering SendRequestSuccess(), %s",
         success ? "Success" : "Failure");

    if (ssh == NULL)
        ret = WS_BAD_ARGUMENT;

    if (ret == WS_SUCCESS)
        ret = PreparePacket(ssh, MSG_ID_SZ);

    if (ret == WS_SUCCESS)
    {
        output = ssh->outputBuffer.buffer;
        idx = ssh->outputBuffer.length;

        output[idx++] = success ? MSGID_REQUEST_SUCCESS : MSGID_REQUEST_FAILURE;

        ssh->outputBuffer.length = idx;

        ret = BundlePacket(ssh);
    }

    if (ret == WS_SUCCESS)
        ret = wolfSSH_SendPacket(ssh);

    WLOG(WS_LOG_DEBUG, "Leaving SendRequestSuccess(), ret = %d", ret);
    return ret;
}


int SendGlobalRequestFwdSuccess(WOLFSSH* ssh, int success, word32 port)
{
    byte *output;
    word32 idx;
    int ret = WS_SUCCESS;

    WLOG(WS_LOG_DEBUG, "Entering SendGlobalRequestFwdSuccess(), %s",
         success ? "Success" : "Failure");

    if (ssh == NULL)
        ret = WS_BAD_ARGUMENT;

    if (ret == WS_SUCCESS)
        ret = PreparePacket(ssh, MSG_ID_SZ + (success ? UINT32_SZ : 0));

    if (ret == WS_SUCCESS)
    {
        output = ssh->outputBuffer.buffer;
        idx = ssh->outputBuffer.length;

        if (success) {
            output[idx++] = MSGID_REQUEST_SUCCESS;
            c32toa(port, output + idx);
            idx += UINT32_SZ;
        }
        else {
            output[idx++] = MSGID_REQUEST_FAILURE;
        }

        ssh->outputBuffer.length = idx;

        ret = BundlePacket(ssh);
    }

    if (ret == WS_SUCCESS)
        ret = wolfSSH_SendPacket(ssh);

    WLOG(WS_LOG_DEBUG, "Leaving SendGlobalRequestFwdSuccess(), ret = %d", ret);
    return ret;
}


static int SendChannelOpen(WOLFSSH* ssh, WOLFSSH_CHANNEL* channel,
        byte* channelData, word32 channelDataSz)
{
    byte* output;
    const char* channelType = NULL;
    word32 channelTypeSz = 0, idx;
    int ret = WS_SUCCESS;

    WLOG(WS_LOG_DEBUG, "Entering SendChannelOpen()");

    if (ssh == NULL || channel == NULL)
        ret = WS_BAD_ARGUMENT;
    if (channelDataSz > 0 && channelData == NULL)
        ret = WS_BAD_ARGUMENT;

    if (ret == WS_SUCCESS) {
        channelType = IdToName(channel->channelType);
        channelTypeSz = (word32)WSTRLEN(channelType);

        ret = PreparePacket(ssh, MSG_ID_SZ + LENGTH_SZ + channelTypeSz +
                                 (UINT32_SZ * 3) + channelDataSz);
    }

    if (ret == WS_SUCCESS) {
        output = ssh->outputBuffer.buffer;
        idx = ssh->outputBuffer.length;

        output[idx++] = MSGID_CHANNEL_OPEN;
        c32toa(channelTypeSz, output + idx);
        idx += LENGTH_SZ;
        WMEMCPY(output + idx, channelType, channelTypeSz);
        idx += channelTypeSz;
        c32toa(channel->channel, output + idx);
        idx += UINT32_SZ;
        c32toa(channel->windowSz, output + idx);
        idx += UINT32_SZ;
        c32toa(channel->maxPacketSz, output + idx);
        idx += UINT32_SZ;
        if (channelDataSz > 0)
            WMEMCPY(output + idx, channelData, channelDataSz);
        idx += channelDataSz;

        ssh->outputBuffer.length = idx;

        ret = BundlePacket(ssh);
    }

    if (ret == WS_SUCCESS)
        ret = wolfSSH_SendPacket(ssh);

    WLOG(WS_LOG_DEBUG, "Leaving SendChannelOpen(), ret = %d", ret);
    return ret;
}


int SendChannelOpenSession(WOLFSSH* ssh, WOLFSSH_CHANNEL* channel)
{
    int ret = WS_SUCCESS;

    WLOG(WS_LOG_DEBUG, "Entering SendChannelOpenSession()");

    ret = SendChannelOpen(ssh, channel, NULL, 0);

    WLOG(WS_LOG_DEBUG, "Leaving SendChannelOpenSession(), ret = %d", ret);
    return ret;
}


#ifdef WOLFSSH_FWD
int SendChannelOpenForward(WOLFSSH* ssh, WOLFSSH_CHANNEL* channel)
{
    int ret = WS_SUCCESS;
    byte* forwardData = NULL;
    word32 hostSz, originSz, forwardDataSz, idx;

    WLOG(WS_LOG_DEBUG, "Entering SendChannelOpenForward()");

    if (ssh == NULL || channel == NULL ||
            channel->host == NULL || channel->origin == NULL)
        ret = WS_BAD_ARGUMENT;

    if (ret == WS_SUCCESS) {
        hostSz = (word32)WSTRLEN(channel->host);
        originSz = (word32)WSTRLEN(channel->origin);
        forwardDataSz = UINT32_SZ * 2 + LENGTH_SZ * 2 + hostSz + originSz;
        forwardData = (byte*)WMALLOC(forwardDataSz,
                ssh->ctx->heap, DYNTYPE_TEMP);
        if (forwardData == NULL)
            ret = WS_MEMORY_E;
    }

    if (ret == WS_SUCCESS) {
        c32toa(hostSz, forwardData);
        idx = LENGTH_SZ;
        WMEMCPY(forwardData + idx, channel->host, hostSz);
        idx += hostSz;
        c32toa(channel->hostPort, forwardData + idx);
        idx += UINT32_SZ;
        c32toa(originSz, forwardData + idx);
        idx += LENGTH_SZ;
        WMEMCPY(forwardData + idx, channel->origin, originSz);
        idx += originSz;
        c32toa(channel->originPort, forwardData + idx);

        ret = SendChannelOpen(ssh, channel, forwardData, forwardDataSz);
    }

    if (forwardData)
        WFREE(forwardData, ssh->ctx->heap, DYNTYPE_TEMP);

    WLOG(WS_LOG_DEBUG, "Leaving SendChannelOpenForward(), ret = %d", ret);
    return ret;
}
#endif /* WOLFSSH_FWD */


int SendChannelOpenConf(WOLFSSH* ssh, WOLFSSH_CHANNEL* channel)
{
    byte* output;
    word32 idx;
    int ret = WS_SUCCESS;

    WLOG(WS_LOG_DEBUG, "Entering SendChannelOpenConf()");

    if (ssh == NULL)
        ret = WS_BAD_ARGUMENT;

    if (ret == WS_SUCCESS) {
        WLOG(WS_LOG_INFO, "  channelId = %u", channel->channel);
        WLOG(WS_LOG_INFO, "  peerChannelId = %u", channel->peerChannel);
        WLOG(WS_LOG_INFO, "  peerWindowSz = %u", channel->peerWindowSz);
        WLOG(WS_LOG_INFO, "  peerMaxPacketSz = %u", channel->peerMaxPacketSz);
    }

    if (ret == WS_SUCCESS)
        ret = PreparePacket(ssh, MSG_ID_SZ + (UINT32_SZ * 4));

    if (ret == WS_SUCCESS) {
        output = ssh->outputBuffer.buffer;
        idx = ssh->outputBuffer.length;

        output[idx++] = MSGID_CHANNEL_OPEN_CONF;
        c32toa(channel->peerChannel, output + idx);
        idx += UINT32_SZ;
        c32toa(channel->channel, output + idx);
        idx += UINT32_SZ;
        c32toa(channel->windowSz, output + idx);
        idx += UINT32_SZ;
        c32toa(channel->maxPacketSz, output + idx);
        idx += UINT32_SZ;

        ssh->outputBuffer.length = idx;

        ret = BundlePacket(ssh);
    }

    if (ret == WS_SUCCESS)
        ret = wolfSSH_SendPacket(ssh);

    WLOG(WS_LOG_DEBUG, "Leaving SendChannelOpenConf(), ret = %d", ret);
    return ret;
}

int SendChannelOpenFail(WOLFSSH* ssh, word32 channel, word32 reason,
        const char* description, const char* language)
{
    byte* output;
    word32 idx;
    word32 descriptionSz = (word32)WSTRLEN(description);
    word32 languageSz = (word32)WSTRLEN(language);
    int ret = WS_SUCCESS;

    WLOG(WS_LOG_DEBUG, "Entering SendChannelOpenFail()");

    if (ssh == NULL)
        ret = WS_BAD_ARGUMENT;

    if (ret == WS_SUCCESS) {
        WLOG(WS_LOG_INFO, "  channelId = %u", channel);
        WLOG(WS_LOG_INFO, "  reason = %u", reason);
        WLOG(WS_LOG_INFO, "  description = %s", description);
        WLOG(WS_LOG_INFO, "  language = %s", language);
    }

    if (ret == WS_SUCCESS) {
        ret = PreparePacket(ssh, MSG_ID_SZ + UINT32_SZ + UINT32_SZ
                + LENGTH_SZ + descriptionSz + LENGTH_SZ + languageSz);
    }

    if (ret == WS_SUCCESS) {
        output = ssh->outputBuffer.buffer;
        idx = ssh->outputBuffer.length;

        output[idx++] = MSGID_CHANNEL_OPEN_FAIL;
        c32toa(channel, output + idx);
        idx += UINT32_SZ;
        c32toa(reason, output + idx);
        idx += UINT32_SZ;
        c32toa(descriptionSz, output + idx);
        idx += LENGTH_SZ;
        WMEMCPY(output + idx, description, descriptionSz);
        idx += descriptionSz;
        c32toa(languageSz, output + idx);
        idx += LENGTH_SZ;
        WMEMCPY(output + idx, language, languageSz);
        idx += languageSz;

        ssh->outputBuffer.length = idx;

        ret = BundlePacket(ssh);
    }

    if (ret == WS_SUCCESS)
        ret = wolfSSH_SendPacket(ssh);

    WLOG(WS_LOG_DEBUG, "Leaving SendChannelOpenFail(), ret = %d", ret);
    return ret;
}

int SendChannelEof(WOLFSSH* ssh, word32 peerChannelId)
{
    byte* output;
    word32 idx;
    int ret = WS_SUCCESS;
    WOLFSSH_CHANNEL* channel = NULL;

    WLOG(WS_LOG_DEBUG, "Entering SendChannelEof()");

    if (ssh == NULL)
        ret = WS_BAD_ARGUMENT;

    if (ret == WS_SUCCESS) {
        if (!IsMessageAllowed(ssh, MSGID_CHANNEL_EOF, WS_MSG_SEND)) {
            ret = WS_MSGID_NOT_ALLOWED_E;
        }
    }

    if (ret == WS_SUCCESS) {
        channel = ChannelFind(ssh, peerChannelId, WS_CHANNEL_ID_PEER);
        if (channel == NULL)
            ret = WS_INVALID_CHANID;
    }

    if (ret == WS_SUCCESS) {
        if (channel->eofTxd) {
            WLOG(WS_LOG_DEBUG, "Already sent EOF");
            WLOG(WS_LOG_DEBUG, "Leaving SendChannelEof(), ret = %d", ret);
            return ret;
        }
    }

    if (ret == WS_SUCCESS)
        ret = PreparePacket(ssh, MSG_ID_SZ + UINT32_SZ);

    if (ret == WS_SUCCESS) {
        output = ssh->outputBuffer.buffer;
        idx = ssh->outputBuffer.length;

        output[idx++] = MSGID_CHANNEL_EOF;
        c32toa(channel->peerChannel, output + idx);
        idx += UINT32_SZ;

        ssh->outputBuffer.length = idx;

        ret = BundlePacket(ssh);
    }

    if (ret == WS_SUCCESS) {
        ret = wolfSSH_SendPacket(ssh);
        /* Committed once bundled, so a retry queues no second EOF. Unless
         * the send discarded the buffer and took the EOF with it, which only
         * an emptied buffer tells us apart -- and that reading is knowingly
         * imprecise: a flush that sent the EOF and then failed on a later
         * packet empties the buffer too, and leaves this clear. */
        if (ret != WS_SOCKET_ERROR_E || wolfSSH_OutputPending(ssh))
            channel->eofTxd = 1;
    }

    WLOG(WS_LOG_DEBUG, "Leaving SendChannelEof(), ret = %d", ret);
    return ret;
}


int SendChannelEow(WOLFSSH* ssh, word32 peerChannelId)
{
    byte* output;
    const char* str = "eow@openssh.com";
    word32 idx;
    word32 strSz = 0;
    int      ret = WS_SUCCESS;
    WOLFSSH_CHANNEL* channel = NULL;

    WLOG(WS_LOG_DEBUG, "Entering SendChannelEow()");

    if (ssh == NULL)
        ret = WS_BAD_ARGUMENT;

    if (ret == WS_SUCCESS && !ssh->clientOpenSSH) {
        WLOG(WS_LOG_DEBUG, "Leaving SendChannelEow(), not OpenSSH");
        return ret;
    }

    if (ret == WS_SUCCESS) {
        channel = ChannelFind(ssh, peerChannelId, WS_CHANNEL_ID_PEER);
        if (channel == NULL)
            ret = WS_INVALID_CHANID;
    }

    if (ret == WS_SUCCESS) {
        strSz = (word32)WSTRLEN(str);
        ret = PreparePacket(ssh, MSG_ID_SZ + UINT32_SZ + LENGTH_SZ + strSz +
                            BOOLEAN_SZ);
    }

    if (ret == WS_SUCCESS) {
        output = ssh->outputBuffer.buffer;
        idx = ssh->outputBuffer.length;

        output[idx++] = MSGID_CHANNEL_REQUEST;
        c32toa(channel->peerChannel, output + idx);
        idx += UINT32_SZ;
        c32toa(strSz, output + idx);
        idx += LENGTH_SZ;
        WMEMCPY(output + idx, str, strSz);
        idx += strSz;
        output[idx++] = 0;

        ssh->outputBuffer.length = idx;

        ret = BundlePacket(ssh);
    }

    if (ret == WS_SUCCESS)
        ret = wolfSSH_SendPacket(ssh);

    WLOG(WS_LOG_DEBUG, "Leaving SendChannelEow(), ret = %d", ret);
    return ret;
}


int SendChannelExit(WOLFSSH* ssh, word32 peerChannelId, int status)
{
    byte* output;
    const char* str = "exit-status";
    word32 idx;
    word32 strSz = 0;
    int      ret = WS_SUCCESS;
    WOLFSSH_CHANNEL* channel = NULL;

    WLOG(WS_LOG_DEBUG, "Entering SendChannelExit(), status = %d", status);

    if (ssh == NULL)
        ret = WS_BAD_ARGUMENT;

    if (ret == WS_SUCCESS) {
        channel = ChannelFind(ssh, peerChannelId, WS_CHANNEL_ID_PEER);
        if (channel == NULL)
            ret = WS_INVALID_CHANID;
    }

    /* RFC 4254 sec 6.10: the status of the command, which runs on the
     * server, so a client has none to send. */
    if (ret == WS_SUCCESS && ssh->ctx->side == WOLFSSH_ENDPOINT_CLIENT) {
        WLOG(WS_LOG_DEBUG, "Leaving SendChannelExit(), client sends none");
        return WS_SUCCESS;
    }

    if (ret == WS_SUCCESS) {
        strSz = (word32)WSTRLEN(str);
        ret = PreparePacket(ssh, MSG_ID_SZ + UINT32_SZ + LENGTH_SZ + strSz +
                            BOOLEAN_SZ + UINT32_SZ);
    }

    if (ret == WS_SUCCESS) {
        output = ssh->outputBuffer.buffer;
        idx = ssh->outputBuffer.length;

        output[idx++] = MSGID_CHANNEL_REQUEST;
        c32toa(channel->peerChannel, output + idx);
        idx += UINT32_SZ;
        c32toa(strSz, output + idx);
        idx += LENGTH_SZ;
        WMEMCPY(output + idx, str, strSz);
        idx += strSz;
        output[idx++] = 0;
        c32toa(status, output + idx);
        idx += UINT32_SZ;

        ssh->outputBuffer.length = idx;

        ret = BundlePacket(ssh);
    }

    if (ret == WS_SUCCESS)
        ret = wolfSSH_SendPacket(ssh);

    WLOG(WS_LOG_DEBUG, "Leaving SendChannelExit(), ret = %d", ret);
    return ret;
}


int SendChannelClose(WOLFSSH* ssh, word32 peerChannelId)
{
    byte* output;
    word32 idx;
    int ret = WS_SUCCESS;
    WOLFSSH_CHANNEL* channel = NULL;

    WLOG(WS_LOG_DEBUG, "Entering SendChannelClose()");

    if (ssh == NULL)
        ret = WS_BAD_ARGUMENT;

    if (ret == WS_SUCCESS) {
        channel = ChannelFind(ssh, peerChannelId, WS_CHANNEL_ID_PEER);
        if (channel == NULL)
            ret = WS_INVALID_CHANID;
        else if (channel->closeTxd) {
            WLOG(WS_LOG_DEBUG, "Leaving SendChannelClose(), already sent");
            return ret;
        }
    }

    if (ret == WS_SUCCESS)
        ret = PreparePacket(ssh, MSG_ID_SZ + UINT32_SZ);

    if (ret == WS_SUCCESS) {
        output = ssh->outputBuffer.buffer;
        idx = ssh->outputBuffer.length;

        output[idx++] = MSGID_CHANNEL_CLOSE;
        c32toa(channel->peerChannel, output + idx);
        idx += UINT32_SZ;

        ssh->outputBuffer.length = idx;

        ret = BundlePacket(ssh);
    }

    if (ret == WS_SUCCESS) {
        ret = wolfSSH_SendPacket(ssh);
        /* Same terms as SendChannelEof(). A closeTxd for a close that never
         * left makes wolfSSH_shutdown() skip the teardown. */
        if (ret != WS_SOCKET_ERROR_E || wolfSSH_OutputPending(ssh))
            channel->closeTxd = 1;
    }

    WLOG(WS_LOG_DEBUG, "Leaving SendChannelClose(), ret = %d", ret);
    return ret;
}


int SendChannelData(WOLFSSH* ssh, word32 channelId,
                    byte* data, word32 dataSz)
{
    byte* output;
    word32 idx;
    int ret = WS_SUCCESS;
    WOLFSSH_CHANNEL* channel = NULL;

    WLOG(WS_LOG_DEBUG, "Entering SendChannelData()");

    if (ssh == NULL)
        ret = WS_BAD_ARGUMENT;

    if (ret == WS_SUCCESS) {
        if (ssh->isKeying) {
            ssh->error = WS_REKEYING;
            ret = WS_REKEYING;
        }
    }

    /* Flush earlier output before framing new data */
    if (ret == WS_SUCCESS && wolfSSH_OutputPending(ssh))
        ret = wolfSSH_SendPacket(ssh);

    /* Start a key exchange that was asked for, before the call or by the
     * flush's highwater callback. It holds the data. This is not under
     * wolfSSH_SendPacket(), so it does not reenter the send path. */
    if (ret == WS_SUCCESS)
        ret = SendTriggeredKexInit(ssh);

    if (ret == WS_SUCCESS && ssh->isKeying) {
        ssh->error = WS_REKEYING;
        ret = WS_REKEYING;
    }

    if (ret == WS_SUCCESS) {
        channel = ChannelFind(ssh, channelId, WS_CHANNEL_ID_SELF);
        if (channel == NULL) {
            WLOG(WS_LOG_DEBUG, "Invalid channel");
            ret = WS_INVALID_CHANID;
        }
    }

    if (ret == WS_SUCCESS) {
        if (channel->eofTxd) {
            WLOG(WS_LOG_DEBUG, "Cannot send data after EOF");
            ret = WS_EOF;
        }
    }

    if (ret == WS_SUCCESS) {
        if (channel->peerWindowSz == 0) {
            WLOG(WS_LOG_DEBUG, "channel window is full");
            ssh->error = WS_WINDOW_FULL;
            ret = WS_WINDOW_FULL;
        }
    }

    if (ret == WS_SUCCESS) {
        word32 bound = min(channel->peerWindowSz, channel->peerMaxPacketSz);
        bound = min(bound, channel->maxPacketSz);

        if (bound == 0 && dataSz != 0) {
            WLOG(WS_LOG_DEBUG, "peer max packet size is zero");
            ssh->error = WS_WINDOW_FULL;
            ret = WS_WINDOW_FULL;
        }
        else {
            if (dataSz > bound) {
                WLOG(WS_LOG_DEBUG,
                     "Trying to send %u, client will only accept %u, limiting",
                     dataSz, bound);
                dataSz = bound;
            }

            ret = PreparePacket(ssh,
                    MSG_ID_SZ + UINT32_SZ + LENGTH_SZ + dataSz);
        }
    }

    if (ret == WS_SUCCESS) {
        output = ssh->outputBuffer.buffer;
        idx = ssh->outputBuffer.length;

        output[idx++] = MSGID_CHANNEL_DATA;
        c32toa(channel->peerChannel, output + idx);
        idx += UINT32_SZ;
        c32toa(dataSz, output + idx);
        idx += LENGTH_SZ;
        WMEMCPY(output + idx, data, dataSz);
        idx += dataSz;

        ssh->outputBuffer.length = idx;

        ret = BundlePacket(ssh);
    }

    if (ret == WS_SUCCESS) {
        WLOG(WS_LOG_INFO, "  dataSz = %u", dataSz);
        WLOG(WS_LOG_INFO, "  peerWindowSz = %u", channel->peerWindowSz);
        channel->peerWindowSz -= dataSz;
        WLOG(WS_LOG_INFO, "  update peerWindowSz = %u", channel->peerWindowSz);
    }

    if (ret == WS_SUCCESS) {
        ret = wolfSSH_SendPacket(ssh);
        /* The packet is framed, so a blocked flush still took the data */
        if (ret == WS_SUCCESS || ret == WS_WANT_WRITE)
            ret = dataSz;
    }

    WLOG(WS_LOG_DEBUG, "Leaving SendChannelData(), ret = %d", ret);
    return ret;
}


int SendChannelExtendedData(WOLFSSH* ssh, word32 channelId,
                    byte* data, word32 dataSz)
{
    byte* output;
    word32 idx;
    int ret = WS_SUCCESS;
    WOLFSSH_CHANNEL* channel = NULL;

    WLOG(WS_LOG_DEBUG, "Entering SendChannelData()");

    if (ssh == NULL)
        ret = WS_BAD_ARGUMENT;

    if (ret == WS_SUCCESS) {
        if (ssh->isKeying) {
            ssh->error = WS_REKEYING;
            ret = WS_REKEYING;
        }
    }

    /* Flush earlier output before framing new data */
    if (ret == WS_SUCCESS && wolfSSH_OutputPending(ssh))
        ret = wolfSSH_SendPacket(ssh);

    /* Start a key exchange that was asked for, before the call or by the
     * flush's highwater callback. It holds the data. This is not under
     * wolfSSH_SendPacket(), so it does not reenter the send path. */
    if (ret == WS_SUCCESS)
        ret = SendTriggeredKexInit(ssh);

    if (ret == WS_SUCCESS && ssh->isKeying) {
        ssh->error = WS_REKEYING;
        ret = WS_REKEYING;
    }

    if (ret == WS_SUCCESS) {
        channel = ChannelFind(ssh, channelId, WS_CHANNEL_ID_SELF);
        if (channel == NULL) {
            WLOG(WS_LOG_DEBUG, "Invalid channel");
            ret = WS_INVALID_CHANID;
        }
    }

    if (ret == WS_SUCCESS) {
        if (channel->eofTxd) {
            WLOG(WS_LOG_DEBUG, "Cannot send data after EOF");
            ret = WS_EOF;
        }
    }

    if (ret == WS_SUCCESS) {
        if (channel->peerWindowSz == 0) {
            WLOG(WS_LOG_DEBUG, "channel window is full");
            ssh->error = WS_WINDOW_FULL;
            ret = WS_WINDOW_FULL;
        }
    }

    if (ret == WS_SUCCESS) {
        word32 bound = min(channel->peerWindowSz, channel->peerMaxPacketSz);
        bound = min(bound, channel->maxPacketSz);

        if (bound == 0 && dataSz != 0) {
            WLOG(WS_LOG_DEBUG, "peer max packet size is zero");
            ssh->error = WS_WINDOW_FULL;
            ret = WS_WINDOW_FULL;
        }
        else {
            if (dataSz > bound) {
                WLOG(WS_LOG_DEBUG,
                     "Trying to send %u, client will only accept %u, limiting",
                     dataSz, bound);
                dataSz = bound;
            }

            ret = PreparePacket(ssh,
                    MSG_ID_SZ + UINT32_SZ + UINT32_SZ + LENGTH_SZ + dataSz);
        }
    }

    if (ret == WS_SUCCESS) {
        output = ssh->outputBuffer.buffer;
        idx = ssh->outputBuffer.length;


        output[idx++] = MSGID_CHANNEL_EXTENDED_DATA;
        c32toa(channel->peerChannel, output + idx);
        idx += UINT32_SZ;
        c32toa(CHANNEL_EXTENDED_DATA_STDERR, output + idx);
        idx += UINT32_SZ;
        c32toa(dataSz, output + idx);
        idx += LENGTH_SZ;
        WMEMCPY(output + idx, data, dataSz);
        idx += dataSz;

        ssh->outputBuffer.length = idx;

        ret = BundlePacket(ssh);
    }

    if (ret == WS_SUCCESS) {
        WLOG(WS_LOG_INFO, "  dataSz = %u", dataSz);
        WLOG(WS_LOG_INFO, "  peerWindowSz = %u", channel->peerWindowSz);
        channel->peerWindowSz -= dataSz;
        WLOG(WS_LOG_INFO, "  update peerWindowSz = %u", channel->peerWindowSz);
    }

    if (ret == WS_SUCCESS) {
        ret = wolfSSH_SendPacket(ssh);
        /* The packet is framed, so a blocked flush still took the data */
        if (ret == WS_SUCCESS || ret == WS_WANT_WRITE)
            ret = dataSz;
    }

    WLOG(WS_LOG_DEBUG, "Leaving SendChannelExtendedData(), ret = %d", ret);
    return ret;
}


/* Sends a WINDOW_ADJUST for bytesToAdd. When bundled is not NULL it is set to 1
 * once the packet is in the output buffer, letting a caller tell an adjust that
 * was never queued from one that was queued but whose flush did not finish. */
int SendChannelWindowAdjust(WOLFSSH* ssh, word32 channelId,
                            word32 bytesToAdd, byte* bundled)
{
    byte* output;
    word32 idx;
    int ret = WS_SUCCESS;
    WOLFSSH_CHANNEL* channel;

    WLOG(WS_LOG_DEBUG, "Entering SendChannelWindowAdjust()");

    if (ssh == NULL)
        ret = WS_BAD_ARGUMENT;

    if (ret == WS_SUCCESS) {
        if (!IsMessageAllowed(ssh, MSGID_CHANNEL_WINDOW_ADJUST, WS_MSG_SEND)) {
            ret = WS_MSGID_NOT_ALLOWED_E;
        }
    }

    channel = ChannelFind(ssh, channelId, WS_CHANNEL_ID_SELF);
    if (channel == NULL) {
        WLOG(WS_LOG_DEBUG, "Invalid channel");
        ret = WS_INVALID_CHANID;
    }
    if (ret == WS_SUCCESS)
        ret = PreparePacket(ssh, MSG_ID_SZ + (UINT32_SZ * 2));

    if (ret == WS_SUCCESS) {
        output = ssh->outputBuffer.buffer;
        idx = ssh->outputBuffer.length;

        output[idx++] = MSGID_CHANNEL_WINDOW_ADJUST;
        c32toa(channel->peerChannel, output + idx);
        idx += UINT32_SZ;
        c32toa(bytesToAdd, output + idx);
        idx += UINT32_SZ;

        ssh->outputBuffer.length = idx;

        ret = BundlePacket(ssh);
    }

    if (ret == WS_SUCCESS) {
        /* Queued. From here the send either delivers it or reports the error
         * that discarded it; either way it was not lost before reaching the
         * transport. */
        if (bundled != NULL)
            *bundled = 1;
        ret = wolfSSH_SendPacket(ssh);
    }

    WLOG(WS_LOG_DEBUG, "Leaving SendChannelWindowAdjust(), ret = %d", ret);
    return ret;
}


static const char cannedShellName[] = "shell";
static const word32 cannedShellNameSz = (word32)sizeof(cannedShellName) - 1;

static const char cannedSubName[] = "subsystem";
static const word32 cannedSubNameSz = (word32)sizeof(cannedSubName) - 1;

static const char cannedExecName[] = "exec";
static const word32 cannedExecNameSz = (word32)sizeof(cannedExecName) - 1;


/* name : command for exec and name for subsystem channels */
int SendChannelRequest(WOLFSSH* ssh, byte* name, word32 nameSz)
{
    byte* output;
    word32 idx;
    int ret = WS_SUCCESS;
    WOLFSSH_CHANNEL* channel = NULL;
    const char* cType = NULL;
    word32 typeSz = 0;

    WLOG(WS_LOG_DEBUG, "Entering SendChannelRequest()");

    if (ssh == NULL)
        ret = WS_BAD_ARGUMENT;

    if (ret == WS_SUCCESS && nameSz > 0 && name == NULL)
        ret = WS_BAD_ARGUMENT;

    if (ret == WS_SUCCESS) {
        channel = ChannelFind(ssh,
                ssh->defaultPeerChannelId, WS_CHANNEL_ID_PEER);
        if (channel == NULL)
            ret = WS_INVALID_CHANID;
    }

    if (ret == WS_SUCCESS) {
        switch (ssh->connectChannelId) {
            case WOLFSSH_SESSION_SHELL:
                cType  = cannedShellName;
                typeSz = cannedShellNameSz;
                break;

            case WOLFSSH_SESSION_EXEC:
                cType  = cannedExecName;
                typeSz = cannedExecNameSz;
                break;

            case WOLFSSH_SESSION_SUBSYSTEM:
                cType  = cannedSubName;
                typeSz = cannedSubNameSz;
                break;

            default:
                WLOG(WS_LOG_DEBUG, "Unknown channel type");
                return WS_BAD_ARGUMENT;
        }
    }

    if (ret == WS_SUCCESS)
        ret = PreparePacket(ssh, MSG_ID_SZ + UINT32_SZ + LENGTH_SZ +
                                 typeSz + BOOLEAN_SZ +
                                 ((nameSz > 0)? UINT32_SZ : 0) + nameSz);

    if (ret == WS_SUCCESS) {
        output = ssh->outputBuffer.buffer;
        idx = ssh->outputBuffer.length;

        output[idx++] = MSGID_CHANNEL_REQUEST;
        c32toa(channel->peerChannel, output + idx);
        idx += UINT32_SZ;
        c32toa(typeSz, output + idx);
        idx += LENGTH_SZ;
        WMEMCPY(output + idx, cType, typeSz);
        idx += typeSz;
        output[idx++] = 1;

        if (nameSz > 0) {
            c32toa(nameSz, output + idx);
            idx += UINT32_SZ;
            WMEMCPY(output + idx, name, nameSz);
            idx += nameSz;
        }

        ssh->outputBuffer.length = idx;

        WLOG(WS_LOG_INFO, "Sending Channel Request: ");
        WLOG(WS_LOG_INFO, "  channelId = %u", channel->peerChannel);
        WLOG(WS_LOG_INFO, "  type = %s", cType);
        WLOG(WS_LOG_INFO, "  wantReply = %u", 1);

    #ifdef DEBUG_WOLFSSH
        /* only compile in code for checks on type if in debug mode */
        if (name != NULL) {
            switch (ssh->connectChannelId) {
                case WOLFSSH_SESSION_EXEC:
                    WLOG(WS_LOG_INFO, "  command = %.*s", (int)nameSz, name);
                    break;

                case WOLFSSH_SESSION_SUBSYSTEM:
                    WLOG(WS_LOG_INFO, "  subsystem = %.*s", (int)nameSz, name);
                    break;

                default:
                    break;
            }
        }
    #endif

        ret = BundlePacket(ssh);
    }

    if (ret == WS_SUCCESS)
        ret = wolfSSH_SendPacket(ssh);

    WLOG(WS_LOG_DEBUG, "Leaving SendChannelRequest(), ret = %d", ret);
    return ret;
}


#ifdef WOLFSSH_TERM

/* out is always a TERMINAL_MODES_MAX_SZ buffer, and one byte is held back
 * for the terminator CreateMode() appends */
static void TTYWordSet(word32 flag, int type, byte* out, word32* idx)
{
    if (*idx + TERMINAL_MODE_SZ + 1 > TERMINAL_MODES_MAX_SZ)
        return;
    out[*idx] = type; *idx += 1;
    c32toa(flag, out + *idx); *idx += UINT32_SZ;
}

#if !defined(USE_WINDOWS_API) && !defined(MICROCHIP_PIC32) && \
    !defined(NO_TERMIOS)

    /* sets terminal mode in buffer and advances idx */
    static void TTYSet(word32 isSet, int type, byte* out, word32* idx)
    {
        if (*idx + TERMINAL_MODE_SZ + 1 > TERMINAL_MODES_MAX_SZ)
            return;
        if (isSet) isSet = 1;
        out[*idx] = type; *idx += 1;
        c32toa(isSet, out + *idx); *idx += UINT32_SZ;
    }

    static void TTYCharSet(char flag, int type, byte* out, word32* idx)
    {
        TTYWordSet((flag & 0xFF), type, out, idx);
    }

    /* fills mode with the terminal settings of stdin
     * returns size of buffer, or WS_FATAL_ERROR when there is no terminal */
    static int CreateModeTermios(byte* mode)
    {
        WOLFSSH_TERMIOS term;
        int baud;
        word32 idx = 0;

        if (tcgetattr(STDIN_FILENO, &term) != 0)
            return WS_FATAL_ERROR;

        /* get baud rate */
        baud = (int)cfgetospeed(&term);
        TTYWordSet(baud, WOLFSSH_TTY_OP_ISPEED, mode, &idx);
        TTYWordSet(baud, WOLFSSH_TTY_OP_OSPEED, mode, &idx);

        /* char type */
        TTYCharSet(term.c_cc[VINTR], WOLFSSH_VINTR, mode, &idx);
        TTYCharSet(term.c_cc[VQUIT], WOLFSSH_VQUIT, mode, &idx);
        TTYCharSet(term.c_cc[VERASE], WOLFSSH_VERASE, mode, &idx);
        TTYCharSet(term.c_cc[VKILL], WOLFSSH_VKILL, mode, &idx);
        TTYCharSet(term.c_cc[VEOF], WOLFSSH_VEOF, mode, &idx);
        TTYCharSet(term.c_cc[VEOL], WOLFSSH_VEOL, mode, &idx);
        #ifdef VEOL2
            TTYCharSet(term.c_cc[VEOL2], WOLFSSH_VEOL2, mode, &idx);
        #endif
        TTYCharSet(term.c_cc[VSTART], WOLFSSH_VSTART, mode, &idx);
        TTYCharSet(term.c_cc[VSTOP], WOLFSSH_VSTOP, mode, &idx);
        TTYCharSet(term.c_cc[VSUSP], WOLFSSH_VSUSP, mode, &idx);
        #ifdef VDSUSP
            TTYCharSet(term.c_cc[VDSUSP], WOLFSSH_VDSUSP, mode, &idx);
        #endif
        #ifdef VREPRINT
            TTYCharSet(term.c_cc[VREPRINT], WOLFSSH_VREPRINT, mode, &idx);
        #endif
        #ifdef VWERASE
            TTYCharSet(term.c_cc[VWERASE], WOLFSSH_VWERASE, mode, &idx);
        #endif
        #ifdef VLNEXT
            TTYCharSet(term.c_cc[VLNEXT], WOLFSSH_VLNEXT, mode, &idx);
        #endif
        #ifdef VFLUSH
            TTYCharSet(term.c_cc[VFLUSH], WOLFSSH_VFLUSH, mode, &idx);
        #endif
        #ifdef VSWTCH
            TTYCharSet(term.c_cc[VSWTCH], WOLFSSH_VSWTCH, mode, &idx);
        #endif
        #ifdef VSTATUS
            TTYCharSet(term.c_cc[VSTATUS], WOLFSSH_VSTATUS, mode, &idx);
        #endif
        #ifdef VDISCARD
            TTYCharSet(term.c_cc[VDISCARD], WOLFSSH_VDISCARD, mode, &idx);
        #endif

        /* c_iflag for input modes */
        TTYSet((term.c_iflag & IGNPAR), WOLFSSH_IGNPAR, mode, &idx);
        TTYSet((term.c_iflag & PARMRK), WOLFSSH_PARMRK, mode, &idx);
        TTYSet((term.c_iflag & INPCK), WOLFSSH_INPCK, mode, &idx);
        TTYSet((term.c_iflag & ISTRIP), WOLFSSH_ISTRIP, mode, &idx);
        TTYSet((term.c_iflag & INLCR), WOLFSSH_INLCR, mode, &idx);
        TTYSet((term.c_iflag & IGNCR), WOLFSSH_IGNCR, mode, &idx);
        TTYSet((term.c_iflag & ICRNL), WOLFSSH_ICRNL, mode, &idx);
        #ifdef IUCLC
            TTYSet((term.c_iflag & IUCLC), WOLFSSH_IUCLC, mode, &idx);
        #endif
        TTYSet((term.c_iflag & IXON), WOLFSSH_IXON, mode, &idx);
        #ifdef IXANY
            TTYSet((term.c_iflag & IXANY), WOLFSSH_IXANY, mode, &idx);
        #endif
        TTYSet((term.c_iflag & IXOFF), WOLFSSH_IXOFF, mode, &idx);
        #ifdef IMAXBEL
            TTYSet((term.c_iflag & IMAXBEL), WOLFSSH_IMAXBEL, mode, &idx);
        #endif
        #ifdef IUTF8
            TTYSet((term.c_iflag & IUTF8), WOLFSSH_IUTF8, mode, &idx);
        #endif

        /* c_lflag */
        TTYSet((term.c_lflag & ISIG), WOLFSSH_ISIG, mode, &idx);
        TTYSet((term.c_lflag &  ICANON), WOLFSSH_ICANON, mode, &idx);
        #ifdef XCASE
            TTYSet((term.c_lflag &  XCASE), WOLFSSH_XCASE, mode, &idx);
        #endif
        TTYSet((term.c_lflag &  ECHO), WOLFSSH_ECHO, mode, &idx);
        TTYSet((term.c_lflag &  ECHOE), WOLFSSH_ECHOE, mode, &idx);
        TTYSet((term.c_lflag &  ECHOK), WOLFSSH_ECHOK, mode, &idx);
        TTYSet((term.c_lflag &  ECHONL), WOLFSSH_ECHONL, mode, &idx);
        TTYSet((term.c_lflag &  NOFLSH), WOLFSSH_NOFLSH, mode, &idx);
        TTYSet((term.c_lflag &  TOSTOP), WOLFSSH_TOSTOP, mode, &idx);
        TTYSet((term.c_lflag &  IEXTEN), WOLFSSH_IEXTEN, mode, &idx);
        #ifdef ECHOCTL
            TTYSet((term.c_lflag &  ECHOCTL), WOLFSSH_ECHOCTL, mode, &idx);
        #endif
        #ifdef ECHOKE
            TTYSet((term.c_lflag &  ECHOKE), WOLFSSH_ECHOKE, mode, &idx);
        #endif
        #ifdef PENDIN
            TTYSet((term.c_lflag &  PENDIN), WOLFSSH_PENDIN, mode, &idx);
        #endif

        /* c_oflag */
        TTYSet((term.c_oflag &  OPOST), WOLFSSH_OPOST, mode, &idx);
        #ifdef OLCUC
            TTYSet((term.c_oflag &  OLCUC), WOLFSSH_OLCUC, mode, &idx);
        #endif
        #ifdef ONLCR
            TTYSet((term.c_oflag &  ONLCR), WOLFSSH_ONLCR, mode, &idx);
        #endif
        #ifdef OCRNL
            TTYSet((term.c_oflag &  OCRNL), WOLFSSH_OCRNL, mode, &idx);
        #endif
        #ifdef ONOCR
            TTYSet((term.c_oflag &  ONOCR), WOLFSSH_ONOCR, mode, &idx);
        #endif
        #ifdef ONLRET
            TTYSet((term.c_oflag &  ONLRET), WOLFSSH_ONLRET, mode, &idx);
        #endif

        /* c_cflag */
        TTYSet((term.c_cflag &  CS7), WOLFSSH_CS7, mode, &idx);
        TTYSet((term.c_cflag &  CS8), WOLFSSH_CS8, mode, &idx);
        TTYSet((term.c_cflag &  PARENB), WOLFSSH_PARENB, mode, &idx);
        TTYSet((term.c_cflag &  PARODD), WOLFSSH_PARODD, mode, &idx);

        return (int)idx;
    }
#endif /* !USE_WINDOWS_API && !MICROCHIP_PIC32 && !NO_TERMIOS*/


/* create terminal mode string for pseudo-terminal request
 * mode must be a TERMINAL_MODES_MAX_SZ buffer
 * returns size of buffer, or WS_FATAL_ERROR when it would not fit */
static int CreateMode(WOLFSSH* ssh, byte* mode)
{
    word32 idx = 0;
    int termRet = WS_FATAL_ERROR;
    int ret = WS_FATAL_ERROR;

    #if !defined(USE_WINDOWS_API) && !defined(MICROCHIP_PIC32) && \
        !defined(NO_TERMIOS)
        termRet = CreateModeTermios(mode);
        if (termRet < 0)
            WLOG(WS_LOG_INFO, "No terminal settings, using default modes");
    #endif

    if (termRet < 0) {
        /* No terminal settings. Just set the bitrate to 38400. */
        TTYWordSet(38400, WOLFSSH_TTY_OP_ISPEED, mode, &idx);
        TTYWordSet(38400, WOLFSSH_TTY_OP_OSPEED, mode, &idx);
    }
    else {
        idx = (word32)termRet;
    }

    if (idx + 1 <= TERMINAL_MODES_MAX_SZ) {
        mode[idx++] = WOLFSSH_TTY_OP_END;
        ret = (int)idx;
    }

    WOLFSSH_UNUSED(ssh);
    return ret;
}


int SendChannelTerminalResize(WOLFSSH* ssh, word32 columns, word32 rows,
    word32 widthPixels, word32 heightPixels)
{
    int ret = WS_SUCCESS;
    byte* output;
    word32 idx;
    WOLFSSH_CHANNEL* channel = NULL;
    const char* cType = "window-change";
    word32 typeSz = 0;

    WLOG(WS_LOG_DEBUG, "Entering SendChannelTerminalResize()");

    if (ssh == NULL)
        ret = WS_BAD_ARGUMENT;

    if (ret == WS_SUCCESS) {
        channel = ChannelFind(ssh,
                ssh->defaultPeerChannelId, WS_CHANNEL_ID_PEER);
        if (channel == NULL)
            ret = WS_INVALID_CHANID;
    }

    if (ret == WS_SUCCESS) {
        typeSz = (word32)WSTRLEN(cType);
        ret = PreparePacket(ssh, MSG_ID_SZ + UINT32_SZ + LENGTH_SZ +
                                 typeSz + BOOLEAN_SZ + (4 * UINT32_SZ));
    }

    if (ret == WS_SUCCESS) {
        output = ssh->outputBuffer.buffer;
        idx = ssh->outputBuffer.length;

        output[idx++] = MSGID_CHANNEL_REQUEST;
        c32toa(channel->peerChannel, output + idx);
        idx += UINT32_SZ;
        c32toa(typeSz, output + idx);
        idx += LENGTH_SZ;
        WMEMCPY(output + idx, cType, typeSz);
        idx += typeSz;
        output[idx++] = 0;

        c32toa(columns, output + idx);
        idx += UINT32_SZ;
        c32toa(rows, output + idx);
        idx += UINT32_SZ;
        c32toa(widthPixels, output + idx);
        idx += UINT32_SZ;
        c32toa(heightPixels, output + idx);
        idx += UINT32_SZ;

        ssh->outputBuffer.length = idx;

        WLOG(WS_LOG_INFO, "Sending Channel Request: ");
        WLOG(WS_LOG_INFO, "  channelId = %u", channel->peerChannel);
        WLOG(WS_LOG_INFO, "  type = %s", cType);
        WLOG(WS_LOG_INFO, "  wantReply = %u", 0);

        ret = BundlePacket(ssh);
    }

    if (ret == WS_SUCCESS)
        ret = wolfSSH_SendPacket(ssh);

    WLOG(WS_LOG_DEBUG, "Leaving SendChannelTerminalResize(), ret = %d", ret);
    return ret;
}


#ifdef HAVE_SYS_IOCTL_H
    #include <sys/ioctl.h>
    #include <unistd.h>
#endif

static void GetTerminalInfo(word32* width, word32* height,
        word32* pixWidth, word32* pixHeight, const char** term)
{
#ifdef HAVE_SYS_IOCTL_H
    struct winsize windowSize = { 0,0,0,0 };
#elif defined(_MSC_VER)
    CONSOLE_SCREEN_BUFFER_INFO cs;
#endif

    /* defaults for when there is no terminal to ask, overwritten below by
     * whatever the platform can actually read */
    *width  = TERMINAL_WIDTH_DEFAULT;
    *height = TERMINAL_HEIGHT_DEFAULT;
    *pixWidth = 0;
    *pixHeight = 0;
    *term = NULL;

#ifdef HAVE_SYS_IOCTL_H
    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &windowSize) == 0 &&
            windowSize.ws_col != 0 && windowSize.ws_row != 0) {
        *width  = (word32)windowSize.ws_col;
        *height = (word32)windowSize.ws_row;
        *pixWidth = (word32)windowSize.ws_xpixel;
        *pixHeight = (word32)windowSize.ws_ypixel;
    }
    *term = getenv("TERM");
#elif defined(_MSC_VER)
    if (GetConsoleScreenBufferInfo(GetStdHandle(STD_OUTPUT_HANDLE), &cs) != 0) {
        *width  = cs.srWindow.Right - cs.srWindow.Left + 1;
        *height = cs.srWindow.Bottom - cs.srWindow.Top + 1;
    }
#endif
}


/* sends request for pseudo-terminal (rfc 4254)
 * returns WS_SUCCESS on success */
int SendChannelTerminalRequest(WOLFSSH* ssh)
{
    byte* output;
    word32 idx;
    int ret = WS_SUCCESS;
    WOLFSSH_CHANNEL* channel;
    const char cType[] = "pty-req";
    const char* term = NULL;
    byte mode[TERMINAL_MODES_MAX_SZ];
    word32 termSz = 0, typeSz = 0, modeSz = 0;
    word32 w = 0, h = 0, pxW = 0, pxH = 0;
    int modeRet;

    WLOG(WS_LOG_DEBUG, "Entering SendChannelTerminalRequest()");

    if (ssh == NULL)
        ret = WS_BAD_ARGUMENT;

    if (ret == WS_SUCCESS) {
        GetTerminalInfo(&w, &h, &pxW, &pxH, &term);
        if (term == NULL) {
            term = "xterm";
        }
        termSz = (word32)WSTRLEN(term);
        typeSz = (word32)WSTRLEN(cType);

        /* a negative or oversized result would wrap the packet size */
        modeRet = CreateMode(ssh, mode);
        if (modeRet < 0 || (word32)modeRet > (word32)sizeof(mode))
            ret = WS_FATAL_ERROR;
        else
            modeSz = (word32)modeRet;
    }

    if (ret == WS_SUCCESS) {
        channel = ChannelFind(ssh,
                ssh->defaultPeerChannelId, WS_CHANNEL_ID_PEER);
        if (channel == NULL)
            ret = WS_INVALID_CHANID;
    }

    /*     craft packet with the following structure
     *     byte      MSGID_CHANNEL_REQUEST
     *     word32    channel
     *     string    "pty-req"
     *     boolean   want_reply
     *     string    term environment variable
     *     word32    terminal width
     *     word32    terminal height
     *     word32    terminal width (pixels)
     *     word32    terminal height (pixels)
     *     string    encoded terminal modes
     */

    if (ret == WS_SUCCESS) {
        ret = PreparePacket(ssh, MSG_ID_SZ + UINT32_SZ + LENGTH_SZ + typeSz
                + BOOLEAN_SZ + LENGTH_SZ + termSz + UINT32_SZ * 4
                + LENGTH_SZ + modeSz);
    }

    if (ret == WS_SUCCESS) {
        output = ssh->outputBuffer.buffer;
        idx    = ssh->outputBuffer.length;

        output[idx++] = MSGID_CHANNEL_REQUEST;
        c32toa(channel->peerChannel, output + idx); idx += UINT32_SZ;
        c32toa(typeSz, output + idx);               idx += LENGTH_SZ;
        WMEMCPY(output + idx, cType, typeSz);       idx += typeSz;
        output[idx++] = 1; /* want reply */

        c32toa(termSz, output + idx);
        idx += UINT32_SZ;
        if (termSz > 0) {
            WMEMCPY(output + idx, term, termSz);
            idx += termSz;
        }

        c32toa(w, output + idx);   idx += UINT32_SZ;
        c32toa(h, output + idx);   idx += UINT32_SZ;
        c32toa(pxW, output + idx); idx += UINT32_SZ;
        c32toa(pxH, output + idx); idx += UINT32_SZ;

        if (modeSz > 0) {
            c32toa(modeSz, output + idx);          idx += UINT32_SZ;
            WMEMCPY(output + idx, mode, modeSz);   idx += modeSz;
        }

        ssh->outputBuffer.length = idx;

        WLOG(WS_LOG_INFO, "Sending Pseudo-Terminal Channel Request: ");
        WLOG(WS_LOG_INFO, "  channelId = %u", channel->peerChannel);
        WLOG(WS_LOG_INFO, "  type = %s", cType);
        WLOG(WS_LOG_INFO, "  wantReply = %u", 1);
        WLOG(WS_LOG_INFO, "  (width , height) = (%d , %d)", w, h);
        WLOG(WS_LOG_INFO, "  pixels (width , height) = (%d , %d)", pxW, pxH);
        WLOG(WS_LOG_INFO, "  term mode = %s", mode);


        ret = BundlePacket(ssh);
    }

    if (ret == WS_SUCCESS)
        ret = wolfSSH_SendPacket(ssh);

    WLOG(WS_LOG_DEBUG, "Leaving SendChannelTerminalRequest(), ret = %d", ret);
    return ret;
}
#endif /* WOLFSSH_TERM */


#ifdef WOLFSSH_AGENT

int SendChannelAgentRequest(WOLFSSH* ssh)
{
    byte* output;
    word32 idx;
    int ret = WS_SUCCESS;
    WOLFSSH_CHANNEL* channel;
    const char* cType = "auth-agent-req@openssh.com";
    word32 typeSz;

    WLOG(WS_LOG_DEBUG, "Entering SendChannelRequestAgent()");

    if (ssh == NULL)
        ret = WS_BAD_ARGUMENT;

    if (ret == WS_SUCCESS) {
        channel = ChannelFind(ssh,
                ssh->defaultPeerChannelId, WS_CHANNEL_ID_PEER);
        if (channel == NULL)
            ret = WS_INVALID_CHANID;
    }

    if (ret == WS_SUCCESS) {
        typeSz = (word32)WSTRLEN(cType);
        ret = PreparePacket(ssh, MSG_ID_SZ + UINT32_SZ + LENGTH_SZ +
                                 typeSz + BOOLEAN_SZ);
    }

    if (ret == WS_SUCCESS) {
        output = ssh->outputBuffer.buffer;
        idx = ssh->outputBuffer.length;

        output[idx++] = MSGID_CHANNEL_REQUEST;
        c32toa(channel->peerChannel, output + idx);
        idx += UINT32_SZ;
        c32toa(typeSz, output + idx);
        idx += LENGTH_SZ;
        WMEMCPY(output + idx, cType, typeSz);
        idx += typeSz;
        output[idx++] = 0;

        ssh->outputBuffer.length = idx;

        WLOG(WS_LOG_INFO, "Sending Channel Request: ");
        WLOG(WS_LOG_INFO, "  channelId = %u", channel->peerChannel);
        WLOG(WS_LOG_INFO, "  type = %s", cType);
        WLOG(WS_LOG_INFO, "  wantReply = %u", 0);

        ret = BundlePacket(ssh);
    }

    if (ret == WS_SUCCESS)
        ret = wolfSSH_SendPacket(ssh);

    WLOG(WS_LOG_DEBUG, "Leaving SendChannelRequestAgent(), ret = %d", ret);
    return ret;
}

#endif /* WOLFSSH_AGENT */


int SendChannelSuccess(WOLFSSH* ssh, word32 channelId, int success)
{
    byte* output;
    word32 idx;
    int ret = WS_SUCCESS;
    WOLFSSH_CHANNEL* channel = NULL;

    WLOG(WS_LOG_DEBUG, "Entering SendChannelSuccess(), %s",
         success ? "Success" : "Failure");

    if (ssh == NULL)
        ret = WS_BAD_ARGUMENT;

    if (ret == WS_SUCCESS) {
        channel = ChannelFind(ssh, channelId, WS_CHANNEL_ID_SELF);
        if (channel == NULL) {
            WLOG(WS_LOG_DEBUG, "Invalid channel");
            ret = WS_INVALID_CHANID;
        }
    }

    if (ret == WS_SUCCESS)
        ret = PreparePacket(ssh, MSG_ID_SZ + UINT32_SZ);

    if (ret == WS_SUCCESS) {
        output = ssh->outputBuffer.buffer;
        idx = ssh->outputBuffer.length;

        output[idx++] = success ?
                        MSGID_CHANNEL_SUCCESS : MSGID_CHANNEL_FAILURE;
        c32toa(channel->peerChannel, output + idx);
        idx += UINT32_SZ;

        ssh->outputBuffer.length = idx;

        ret = BundlePacket(ssh);
    }

    if (ret == WS_SUCCESS)
        ret = wolfSSH_SendPacket(ssh);

    WLOG(WS_LOG_DEBUG, "Leaving SendChannelSuccess(), ret = %d", ret);
    return ret;
}


#if defined(WOLFSSH_SFTP) || defined(WOLFSSH_SCP)
/* Cleans up absolute path, OS specific.
 * returns size of new path on success (strlen sz) and negative values on fail*/
int wolfSSH_CleanPath(WOLFSSH* ssh, char* in, int inSz)
{
    int  i;
    long sz;
    byte found;
    char *path;
    void *heap = NULL;
#if defined(WOLFSSL_NUCLEUS) || defined(USE_WINDOWS_API)
    int  j;
#endif

    if (in == NULL || inSz <= 0) {
        return WS_BAD_ARGUMENT;
    }

    if (ssh != NULL) {
        heap = ssh->ctx->heap;
    }

    sz   = (long)WSTRLEN(in);

    /* +2 to handle extra delimiter and null terminator */
    path = (char*)WMALLOC(sz+2, heap, DYNTYPE_PATH);
    if (path == NULL) {
        return WS_MEMORY_E;
    }
    WMEMCPY(path, in, sz);
    path[sz] = '\0';

#if defined(WOLFSSL_NUCLEUS) || defined(USE_WINDOWS_API)
    for (i = 0; i < sz; i++) {
        if (path[i] == '/') path[i] = '\\';
    }
#endif
    sz = (long)WSTRLEN(path);

    /* remove any /./ patterns, directories, exclude cases like ./ok./test */
    for (i = 1; i + 1 < sz; i++) {
        if (path[i] == '.' && path[i - 1] == WS_DELIM && path[i + 1] == WS_DELIM) {
            WMEMMOVE(path + (i-1), path + (i+1), sz - i);
            sz -= 2; /* removed '/.' from string*/
            i--;
        }
    }

    /* remove any double '/' or '\' chars */
    for (i = 0; i < sz; i++) {
        if ((path[i] == WS_DELIM && path[i+1] == WS_DELIM)) {
            WMEMMOVE(path + i, path + i + 1, sz - i);
            sz -= 1;
            i--;
        }
    }

    if (path != NULL) {
        /* go through path until no cases are found */
        do {
            int prIdx = 0; /* begin of cut */
            int enIdx = 0; /* end of cut */
            sz = (long)WSTRLEN(path);

            found = 0;
            for (i = 1; i < sz; i++) {
                if (path[i] == WS_DELIM) {
                    int z;

                    /* delete only a real ".." segment, not "..name" */
                    if (path[i+1] == '.' && path[i+2] == '.' &&
                            (path[i+3] == WS_DELIM || path[i+3] == '\0')) {
                        enIdx = i + 3;

                        /* start at one char before / and retrace path */
                        for (z = i - 1; z > 0; z--) {
                            if (path[z] == WS_DELIM || path[z] == ':') {
                                prIdx = z;
                                break;
                            }
                        }

                        /* cut out .. and previous */
                        WMEMMOVE(path + prIdx, path + enIdx, sz - enIdx);
                        path[sz - (enIdx - prIdx)] = '\0';

                        if (enIdx == sz) {
                            path[prIdx] = '\0';
                        }

                        /* case of at / */
                        if (WSTRLEN(path) == 0) {
                           path[0] = '/';
                           path[1] = '\0';
                        }

                        found = 1;
                        break;
                    }
                }
            }
        } while (found);

#if defined(WOLFSSL_NUCLEUS) || defined(USE_WINDOWS_API)
        sz = (long)WSTRLEN(path);

        if (path[sz - 1] == ':') {
            path[sz] = WS_DELIM;
            path[sz + 1] = '\0';
        }

        /* clean up any multiple drive listed i.e. A:/A: */
        sz = (long)WSTRLEN(path);
        for (i = 0, j = 0; i < sz; i++) {
            if (path[i] == ':') {
                if (j == 0) j = i;
                else {
                    /* @TODO only checking once */
                    WMEMMOVE(path, path + i - WS_DRIVE_SIZE,
                            sz - i + WS_DRIVE_SIZE);
                    path[sz - i + WS_DRIVE_SIZE] = '\0';
                    break;
                }
            }
        }

        /* remove leading '/' for nucleus. Preserve case of single "/" */
        sz = (long)WSTRLEN(path);
        while (sz > 2 && path[0] == WS_DELIM) {
            sz--;
            WMEMMOVE(path, path + 1, sz);
            path[sz] = '\0';
        }
#endif

#ifndef FREESCALE_MQX
        /* remove trailing delimiter */
        if (sz > 3 && path[sz - 1] == WS_DELIM) {
            path[sz - 1] = '\0';
        }
#endif

#ifdef FREESCALE_MQX
        /* remove trailing '.' */
        if (path[sz - 1] == '.') {
            path[sz - 1] = '\0';
        }
#endif
    }

    /* copy result back to 'in' buffer */
    sz = (long)WSTRLEN(path);
    if (sz >= (long)inSz) {
        /* Path would overflow input buffer */
        WLOG(WS_LOG_ERROR, "Fatal error cleaning path: buffer overflow");
        WFREE(path, heap, DYNTYPE_PATH);
        return WS_BUFFER_E;
    }
    WMEMCPY(in, path, sz);
    in[sz] = '\0';
    WFREE(path, heap, DYNTYPE_PATH);
    WOLFSSH_UNUSED(heap);
    return (int)sz;
}
#endif /* WOLFSSH_SFTP || WOLFSSH_SCP */



#define LINE_WIDTH 16
void DumpOctetString(const byte* input, word32 inputSz)
{
    int rows = inputSz / LINE_WIDTH;
    int remainder = inputSz % LINE_WIDTH;
    int i,j;
    char text[17];
    byte c;

    for (i = 0; i < rows; i++) {
        XMEMSET(text, 0, sizeof text);
        printf("%04X: ", i * LINE_WIDTH);
        for (j = 0; j < LINE_WIDTH; j++) {
            c = input[i * LINE_WIDTH + j];
            printf("%02X ", c);
            text[j] = isprint(c) ? (char)c : '.';
        }
        printf(" %s\n", text);
    }
    if (remainder) {
        XMEMSET(text, 0, sizeof text);
        printf("%04X: ", i * LINE_WIDTH);
        for (j = 0; j < remainder; j++) {
            c = input[i * LINE_WIDTH + j];
            printf("%02X ", c);
            text[j] = isprint(c) ? c : '.';
        }
        for (; j < LINE_WIDTH; j++) {
            printf("   ");
        }
        printf(" %s\n", text);
    }
}


#ifdef WOLFSSH_SFTP

/* converts the octal input to decimal. Input is in string format i.e. 0666
 * returns the decimal value on success or negative value on failure */
int wolfSSH_oct2dec(WOLFSSH* ssh, byte* oct, word32 octSz)
{
    int ret;
    word32 i;

    if (octSz > WOLFSSH_MAX_OCTET_LEN || ssh == NULL || oct == NULL) {
        return WS_BAD_ARGUMENT;
    }

    /* convert octal string to int without mp_read_radix() */
    ret = 0;

    for (i = 0; i < octSz; i++)
    {
        if (oct[i] < '0' || oct[i] > '7') {
            ret = WS_BAD_ARGUMENT;
            break;
        }
        ret <<= 3;
        ret |= (oct[i] - '0');
    }

    return ret;
}

/* addend1 += addend2 */
void AddAssign64(word32* addend1, word32 addend2)
{
    word32 lo = addend1[0];

    addend1[0] += addend2;
    if (addend1[0] < lo) {
        addend1[1]++;
    }
}

#endif /* WOLFSSH_SFTP */




#ifndef WOLFSSH_NO_MLDSA

int WS_GetCompositeParams(byte keyId, CompositeParams* params)
{
    XMEMSET(params, 0, sizeof(*params));
    params->keyId = keyId;

#ifdef WOLFSSH_NO_MLDSA_COMPOSITES
    /* Fail unconditionally if composites disabled. */
    return WS_NOT_COMPILED;
#else
    switch (keyId) {
#ifndef WOLFSSH_NO_MLDSA44_ES256
        case ID_MLDSA44_ES256:
            params->mldsaLevel = WC_ML_DSA_44;
            params->mldsaSigSz = WC_MLDSA_44_SIG_SIZE;
            params->mldsaPubSz = WC_MLDSA_44_PUB_KEY_SIZE;
            params->tradType = TRAD_TYPE_ECC;
            params->tradHashId = WC_HASH_TYPE_SHA256;
            params->tradHashSz = WC_SHA256_DIGEST_SIZE;
            params->label = "COMPSIG-MLDSA44-ECDSA-P256-SHA256";
            params->labelSz = (word32)XSTRLEN(params->label);
            /* uncompressed point: 1 (type octet) + 2 * coordinate */
            params->tradPubSz = 1 + (2 * ECC_P256_COORD_SZ);
            /* worst case: 2 * (LENGTH_SZ + P256 coordinate + sign pad) */
            params->tradSigSz = 2 * (LENGTH_SZ + ECC_P256_COORD_SZ + 1);
            params->tradPrivSz = ECC_P256_COORD_SZ;
            params->eccCurveId = ECC_SECP256R1;
            break;
#endif
#ifndef WOLFSSH_NO_MLDSA65_ES256
        case ID_MLDSA65_ES256:
            params->mldsaLevel = WC_ML_DSA_65;
            params->mldsaSigSz = WC_MLDSA_65_SIG_SIZE;
            params->mldsaPubSz = WC_MLDSA_65_PUB_KEY_SIZE;
            params->tradType = TRAD_TYPE_ECC;
            params->tradHashId = WC_HASH_TYPE_SHA512;
            params->tradHashSz = WC_SHA512_DIGEST_SIZE;
            params->label = "COMPSIG-MLDSA65-ECDSA-P256-SHA512";
            params->labelSz = (word32)XSTRLEN(params->label);
            /* uncompressed point: 1 (type octet) + 2 * coordinate */
            params->tradPubSz = 1 + (2 * ECC_P256_COORD_SZ);
            /* worst case: 2 * (LENGTH_SZ + P256 coordinate + sign pad) */
            params->tradSigSz = 2 * (LENGTH_SZ + ECC_P256_COORD_SZ + 1);
            params->tradPrivSz = ECC_P256_COORD_SZ;
            params->eccCurveId = ECC_SECP256R1;
            break;
#endif
#ifndef WOLFSSH_NO_MLDSA87_ES384
        case ID_MLDSA87_ES384:
            params->mldsaLevel = WC_ML_DSA_87;
            params->mldsaSigSz = WC_MLDSA_87_SIG_SIZE;
            params->mldsaPubSz = WC_MLDSA_87_PUB_KEY_SIZE;
            params->tradType = TRAD_TYPE_ECC;
            params->tradHashId = WC_HASH_TYPE_SHA512;
            params->tradHashSz = WC_SHA512_DIGEST_SIZE;
            params->label = "COMPSIG-MLDSA87-ECDSA-P384-SHA512";
            params->labelSz = (word32)XSTRLEN(params->label);
            /* uncompressed point: 1 (type octet) + 2 * coordinate */
            params->tradPubSz = 1 + (2 * ECC_P384_COORD_SZ);
            /* worst case: 2 * (LENGTH_SZ + P384 coordinate + sign pad) */
            params->tradSigSz = 2 * (LENGTH_SZ + ECC_P384_COORD_SZ + 1);
            params->tradPrivSz = ECC_P384_COORD_SZ;
            params->eccCurveId = ECC_SECP384R1;
            break;
#endif
#ifndef WOLFSSH_NO_MLDSA44_ED25519
        case ID_MLDSA44_ED25519:
        case ID_MLDSA44_ED25519_OPENSSH:
            params->mldsaLevel = WC_ML_DSA_44;
            params->mldsaSigSz = WC_MLDSA_44_SIG_SIZE;
            params->mldsaPubSz = WC_MLDSA_44_PUB_KEY_SIZE;
            params->tradType = TRAD_TYPE_ED25519;
            params->tradHashId = WC_HASH_TYPE_SHA512;
            params->tradHashSz = WC_SHA512_DIGEST_SIZE;
            params->label = "COMPSIG-MLDSA44-Ed25519-SHA512";
            params->labelSz = (word32)XSTRLEN(params->label);
            params->tradPubSz = ED25519_PUB_KEY_SIZE;
            params->tradSigSz = ED25519_SIG_SIZE;
            params->tradPrivSz = ED25519_KEY_SIZE;
            break;
#endif
#ifndef WOLFSSH_NO_MLDSA65_ED25519
        case ID_MLDSA65_ED25519:
            params->mldsaLevel = WC_ML_DSA_65;
            params->mldsaSigSz = WC_MLDSA_65_SIG_SIZE;
            params->mldsaPubSz = WC_MLDSA_65_PUB_KEY_SIZE;
            params->tradType = TRAD_TYPE_ED25519;
            params->tradHashId = WC_HASH_TYPE_SHA512;
            params->tradHashSz = WC_SHA512_DIGEST_SIZE;
            params->label = "COMPSIG-MLDSA65-Ed25519-SHA512";
            params->labelSz = (word32)XSTRLEN(params->label);
            params->tradPubSz = ED25519_PUB_KEY_SIZE;
            params->tradSigSz = ED25519_SIG_SIZE;
            params->tradPrivSz = ED25519_KEY_SIZE;
            break;
#endif
#ifndef WOLFSSH_NO_MLDSA87_ED448
        case ID_MLDSA87_ED448:
            params->mldsaLevel = WC_ML_DSA_87;
            params->mldsaSigSz = WC_MLDSA_87_SIG_SIZE;
            params->mldsaPubSz = WC_MLDSA_87_PUB_KEY_SIZE;
            params->tradType = TRAD_TYPE_ED448;
            params->tradHashId = WC_HASH_TYPE_SHAKE256;
            /* SHAKE256 truncated to a fixed 64-byte digest for this combo */
            params->tradHashSz = 64;
            params->label = "COMPSIG-MLDSA87-Ed448-SHAKE256";
            params->labelSz = (word32)XSTRLEN(params->label);
            params->tradPubSz = ED448_PUB_KEY_SIZE;
            params->tradSigSz = ED448_SIG_SIZE;
            params->tradPrivSz = ED448_KEY_SIZE;
            break;
#endif
        default:
            return WS_BAD_ARGUMENT;
    }

    /* guards mPrime buffer sizing in VerifyMlDsaComposite/
     * SignHMlDsaComposite; fail loudly instead of overflowing */
    if (params->labelSz > COMPOSITE_MAX_LABEL_SZ) {
        WLOG(WS_LOG_ERROR, "Composite label size %u exceeds "
                "COMPOSITE_MAX_LABEL_SZ %u", params->labelSz,
                (word32)COMPOSITE_MAX_LABEL_SZ);
        return WS_BUFFER_E;
    }

    return WS_SUCCESS;
#endif /* WOLFSSH_NO_MLDSA_COMPOSITES */
}

int WS_Hash_Helper(enum wc_HashType hashId, const byte* msg, word32 msgSz,
    byte* hash, word32 hashSz)
{
    int ret;
#ifdef WOLFSSL_SHAKE256
    if (hashId == WC_HASH_TYPE_SHAKE256) {
        wc_Shake shake;
        ret = wc_InitShake256(&shake, NULL, INVALID_DEVID);
        if (ret == 0) {
            ret = wc_Shake256_Update(&shake, msg, msgSz);
            if (ret == 0) {
                ret = wc_Shake256_Final(&shake, hash, hashSz);
            }
            wc_Shake256_Free(&shake);
        }
        return ret;
    }
#endif
    return wc_Hash(hashId, msg, msgSz, hash, hashSz);
}

/* one CompositeTradOps instance per trad algorithm; see wolfssh/internal.h */

#ifndef WOLFSSH_NO_ECDSA
/* returns 0 on success, negative on failure (wc_ecc_init_ex() code) */
static int CompositeEccInit(void* key, void* heap)
{
    return wc_ecc_init_ex((ecc_key*)key, heap, INVALID_DEVID);
}

/* no return value */
static void CompositeEccFree(void* key)
{
    wc_ecc_free((ecc_key*)key);
}

/* returns 0 on success, negative on failure (wc_ecc_make_key_ex() code) */
static int CompositeEccMakeKey(void* key, WC_RNG* rng,
        const CompositeParams* params)
{
    return wc_ecc_make_key_ex(rng, (int)params->tradPrivSz, (ecc_key*)key,
            params->eccCurveId);
}

/* returns 0 on success, negative on failure (wc_ecc_import_x963() code) */
static int CompositeEccImportPub(void* key, const byte* pub, word32 pubSz)
{
    return wc_ecc_import_x963(pub, pubSz, (ecc_key*)key);
}

/* returns 0 on success, negative wc_ecc_import_private_key() code on
 * failure */
static int CompositeEccImportPriv(void* key, const byte* priv, word32 privSz,
        const byte* pub, word32 pubSz)
{
    return wc_ecc_import_private_key(priv, privSz, pub, pubSz, (ecc_key*)key);
}

/* returns 0 on success, negative on failure (wc_ecc_export_private_only() code) */
static int CompositeEccExportPrivOnly(void* key, byte* out, word32* outSz)
{
    int ret;

    PRIVATE_KEY_UNLOCK();
    ret = wc_ecc_export_private_only((ecc_key*)key, out, outSz);
    PRIVATE_KEY_LOCK();

    return ret;
}

/* returns 0 on success, negative on failure (wc_ecc_export_x963() code) */
static int CompositeEccExportPub(void* key, byte* out, word32* outSz)
{
    int ret;

    PRIVATE_KEY_UNLOCK();
    ret = wc_ecc_export_x963((ecc_key*)key, out, outSz);
    PRIVATE_KEY_LOCK();

    return ret;
}

/* returns WS_SUCCESS on success, negative WS_* error code on failure */
static int CompositeEccSign(void* key, WC_RNG* rng, void* heap,
        enum wc_HashType tradHashId, word32 tradHashSz,
        const byte* mPrime, word32 mPrimeLen,
        byte* wireSig, word32* wireSigSz)
{
    int ret;
    word32 asnSigSz = ECDSA_ASN_SIG_SZ;
    byte digest[WC_MAX_DIGEST_SIZE];
#ifdef WOLFSSH_SMALL_STACK
    byte* asnSig = NULL;
#else
    byte asnSig[ECDSA_ASN_SIG_SZ];
#endif

    if (tradHashSz > WC_MAX_DIGEST_SIZE)
        return WS_BUFFER_E;

#ifdef WOLFSSH_SMALL_STACK
    asnSig = (byte*)WMALLOC(ECDSA_ASN_SIG_SZ, heap, DYNTYPE_TEMP);
    if (asnSig == NULL)
        return WS_MEMORY_E;
#else
    (void)heap;
#endif

    ret = WS_Hash_Helper(tradHashId, mPrime, mPrimeLen, digest, tradHashSz);
    if (ret == 0) {
        ret = wc_ecc_sign_hash(digest, tradHashSz, asnSig, &asnSigSz,
                rng, (ecc_key*)key);
    }
    if (ret == 0) {
        word32 rSz = MAX_ECC_BYTES + ECC_MAX_PAD_SZ,
               sSz = MAX_ECC_BYTES + ECC_MAX_PAD_SZ;
#ifdef WOLFSSH_SMALL_STACK
        byte* rBuf = (byte*)WMALLOC(MAX_ECC_BYTES + ECC_MAX_PAD_SZ, heap,
                DYNTYPE_TEMP);
        byte* sBuf = (byte*)WMALLOC(MAX_ECC_BYTES + ECC_MAX_PAD_SZ, heap,
                DYNTYPE_TEMP);

        if (rBuf == NULL || sBuf == NULL)
            ret = WS_MEMORY_E;
        else
#else
        byte rBuf[MAX_ECC_BYTES + ECC_MAX_PAD_SZ];
        byte sBuf[MAX_ECC_BYTES + ECC_MAX_PAD_SZ];
#endif
        {
            ret = wc_ecc_sig_to_rs(asnSig, asnSigSz, rBuf, &rSz, sBuf, &sSz);
        }
        if (ret == 0) {
            /* RFC 5656 3.1.2: mpints with the top bit set need a zero pad. */
            byte rPad = (rBuf[0] & 0x80) ? 1 : 0;
            byte sPad = (sBuf[0] & 0x80) ? 1 : 0;
            word32 written = 0;

            if (EncodeEcdsaRsToMpints(wireSig, *wireSigSz, rBuf, rSz, rPad,
                    sBuf, sSz, sPad, &written) != WS_SUCCESS) {
                ret = WS_BAD_ARGUMENT;
            }
            else {
                *wireSigSz = written;
            }
        }
#ifdef WOLFSSH_SMALL_STACK
        if (rBuf != NULL) {
            WFREE(rBuf, heap, DYNTYPE_TEMP);
        }
        if (sBuf != NULL) {
            WFREE(sBuf, heap, DYNTYPE_TEMP);
        }
#endif
    }
    if (ret != 0 && ret != WS_BAD_ARGUMENT && ret != WS_MEMORY_E) {
        ret = WS_ECC_E;
    }

#ifdef WOLFSSH_SMALL_STACK
    if (asnSig != NULL) {
        WFREE(asnSig, heap, DYNTYPE_TEMP);
    }
#endif

    return ret;
}

/* returns WS_SUCCESS on success, negative WS_* error code on failure */
static int CompositeEccVerify(void* key, void* heap,
        enum wc_HashType tradHashId, word32 tradHashSz,
        const byte* wireSig, word32 wireSigSz,
        const byte* mPrime, word32 mPrimeLen)
{
    int ret;
    const byte* r = NULL;
    const byte* s = NULL;
    word32 rSz = 0, sSz = 0;
    word32 i = 0;
    word32 asnSigSz = ECDSA_ASN_SIG_SZ;
#ifdef WOLFSSH_SMALL_STACK
    byte* asnSig = NULL;
#else
    byte asnSig[ECDSA_ASN_SIG_SZ];
#endif

    if (tradHashSz > WC_MAX_DIGEST_SIZE)
        return WS_BUFFER_E;

#ifdef WOLFSSH_SMALL_STACK
    asnSig = (byte*)WMALLOC(ECDSA_ASN_SIG_SZ, heap, DYNTYPE_TEMP);
    if (asnSig == NULL)
        return WS_MEMORY_E;
#else
    (void)heap;
#endif

    ret = GetStringRef(&rSz, &r, wireSig, wireSigSz, &i);
    if (ret == WS_SUCCESS) {
        ret = GetStringRef(&sSz, &s, wireSig, wireSigSz, &i);
    }
    /* GetStringRef() only bounds-checks each string; it doesn't require
     * reaching the end, so reject any trailing bytes after r/s here. */
    if (ret == WS_SUCCESS && i != wireSigSz) {
        ret = WS_KEY_FORMAT_E;
    }
    if (ret == WS_SUCCESS) {
        ret = wc_ecc_rs_raw_to_sig(r, rSz, s, sSz, asnSig, &asnSigSz);
        if (ret != 0) ret = WS_ECC_E;
    }
    if (ret == WS_SUCCESS) {
        byte digest[WC_MAX_DIGEST_SIZE];
        ret = WS_Hash_Helper(tradHashId, mPrime, mPrimeLen, digest, tradHashSz);
        if (ret == 0) {
            ret = wc_SignatureVerifyHash(
                             tradHashId,
                             WC_SIGNATURE_TYPE_ECC,
                             digest, tradHashSz,
                             asnSig, asnSigSz,
                             (ecc_key*)key,
                             sizeof(ecc_key));
        }
        if (ret != 0) {
            ret = WS_ECC_E;
        }
    }

#ifdef WOLFSSH_SMALL_STACK
    if (asnSig != NULL) {
        WFREE(asnSig, heap, DYNTYPE_TEMP);
    }
#endif

    return ret;
}

static const CompositeTradOps compositeEccOps = {
    CompositeEccInit, CompositeEccFree, CompositeEccMakeKey,
    CompositeEccImportPub, CompositeEccImportPriv,
    CompositeEccExportPrivOnly, CompositeEccExportPub,
    CompositeEccSign, CompositeEccVerify,
    TRAD_TYPE_ECC
};
#endif /* !WOLFSSH_NO_ECDSA */

#ifndef WOLFSSH_NO_ED25519
/* returns 0 on success, negative on failure (wc_ed25519_init_ex() code) */
static int CompositeEd25519Init(void* key, void* heap)
{
    return wc_ed25519_init_ex((ed25519_key*)key, heap, INVALID_DEVID);
}

/* no return value */
static void CompositeEd25519Free(void* key)
{
    wc_ed25519_free((ed25519_key*)key);
}

/* returns 0 on success, negative wc_ed25519_make_key() code on failure */
static int CompositeEd25519MakeKey(void* key, WC_RNG* rng,
        const CompositeParams* params)
{
    WOLFSSH_UNUSED(params);
    return wc_ed25519_make_key(rng, ED25519_KEY_SIZE, (ed25519_key*)key);
}

/* returns 0 on success, negative wc_ed25519_import_public() code on
 * failure */
static int CompositeEd25519ImportPub(void* key, const byte* pub, word32 pubSz)
{
    return wc_ed25519_import_public(pub, pubSz, (ed25519_key*)key);
}

/* returns 0 on success, negative wc_ed25519_import_private_key() code on
 * failure */
static int CompositeEd25519ImportPriv(void* key, const byte* priv,
        word32 privSz, const byte* pub, word32 pubSz)
{
    return wc_ed25519_import_private_key(priv, privSz, pub, pubSz,
            (ed25519_key*)key);
}

/* returns 0 on success, negative wc_ed25519_export_private_only() code on
 * failure */
static int CompositeEd25519ExportPrivOnly(void* key, byte* out, word32* outSz)
{
    int ret;

    PRIVATE_KEY_UNLOCK();
    ret = wc_ed25519_export_private_only((ed25519_key*)key, out, outSz);
    PRIVATE_KEY_LOCK();

    return ret;
}

/* returns 0 on success, negative wc_ed25519_export_public() code on
 * failure */
static int CompositeEd25519ExportPub(void* key, byte* out, word32* outSz)
{
    return wc_ed25519_export_public((ed25519_key*)key, out, outSz);
}

/* returns WS_SUCCESS on success, negative WS_* error code on failure */
static int CompositeEd25519Sign(void* key, WC_RNG* rng, void* heap,
        enum wc_HashType tradHashId, word32 tradHashSz,
        const byte* mPrime, word32 mPrimeLen,
        byte* wireSig, word32* wireSigSz)
{
    int ret;
    word32 sigSz = ED25519_SIG_SIZE;

    (void)rng;
    (void)heap;
    (void)tradHashId;
    (void)tradHashSz;

    if (*wireSigSz < ED25519_SIG_SIZE) {
        return WS_BAD_ARGUMENT;
    }

    ret = wc_ed25519_sign_msg(mPrime, mPrimeLen, wireSig, &sigSz,
            (ed25519_key*)key);
    if (ret != 0 || sigSz != ED25519_SIG_SIZE) {
        ret = WS_ED25519_E;
    }
    else {
        *wireSigSz = sigSz;
    }

    return ret;
}

/* returns WS_SUCCESS on success, negative WS_* error code on failure */
static int CompositeEd25519Verify(void* key, void* heap,
        enum wc_HashType tradHashId, word32 tradHashSz,
        const byte* wireSig, word32 wireSigSz,
        const byte* mPrime, word32 mPrimeLen)
{
    int ret;
    int res = 0;

    (void)heap;
    (void)tradHashId;
    (void)tradHashSz;

    ret = wc_ed25519_verify_msg(wireSig, wireSigSz, mPrime, mPrimeLen,
            &res, (ed25519_key*)key);
    if (ret != 0 || res != 1) {
        ret = WS_ED25519_E;
    }

    return ret;
}

static const CompositeTradOps compositeEd25519Ops = {
    CompositeEd25519Init, CompositeEd25519Free, CompositeEd25519MakeKey,
    CompositeEd25519ImportPub, CompositeEd25519ImportPriv,
    CompositeEd25519ExportPrivOnly, CompositeEd25519ExportPub,
    CompositeEd25519Sign, CompositeEd25519Verify,
    TRAD_TYPE_ED25519
};
#endif /* !WOLFSSH_NO_ED25519 */

#ifdef WOLFSSH_HAVE_COMPOSITE_ED448
/* returns 0 on success, negative wc_ed448_init_ex() code on failure */
static int CompositeEd448Init(void* key, void* heap)
{
    return wc_ed448_init_ex((ed448_key*)key, heap, INVALID_DEVID);
}

/* no return value */
static void CompositeEd448Free(void* key)
{
    wc_ed448_free((ed448_key*)key);
}

/* returns 0 on success, negative wc_ed448_make_key() code on failure */
static int CompositeEd448MakeKey(void* key, WC_RNG* rng,
        const CompositeParams* params)
{
    WOLFSSH_UNUSED(params);
    return wc_ed448_make_key(rng, ED448_KEY_SIZE, (ed448_key*)key);
}

/* returns 0 on success, negative wc_ed448_import_public() code on failure */
static int CompositeEd448ImportPub(void* key, const byte* pub, word32 pubSz)
{
    return wc_ed448_import_public(pub, pubSz, (ed448_key*)key);
}

/* returns 0 on success, negative wc_ed448_import_private_key() code on
 * failure */
static int CompositeEd448ImportPriv(void* key, const byte* priv,
        word32 privSz, const byte* pub, word32 pubSz)
{
    return wc_ed448_import_private_key(priv, privSz, pub, pubSz,
            (ed448_key*)key);
}

/* returns 0 on success, negative wc_ed448_export_private_only() code on failure */
static int CompositeEd448ExportPrivOnly(void* key, byte* out, word32* outSz)
{
    int ret;

    PRIVATE_KEY_UNLOCK();
    ret = wc_ed448_export_private_only((ed448_key*)key, out, outSz);
    PRIVATE_KEY_LOCK();

    return ret;
}

/* returns 0 on success, negative wc_ed448_export_public() code on failure */
static int CompositeEd448ExportPub(void* key, byte* out, word32* outSz)
{
    return wc_ed448_export_public((ed448_key*)key, out, outSz);
}

/* returns WS_SUCCESS on success, negative WS_* error code on failure */
static int CompositeEd448Sign(void* key, WC_RNG* rng, void* heap,
        enum wc_HashType tradHashId, word32 tradHashSz,
        const byte* mPrime, word32 mPrimeLen,
        byte* wireSig, word32* wireSigSz)
{
    int ret;
    word32 sigSz = ED448_SIG_SIZE;

    (void)rng;
    (void)heap;
    (void)tradHashId;
    (void)tradHashSz;

    if (*wireSigSz < ED448_SIG_SIZE) {
        return WS_BAD_ARGUMENT;
    }

    ret = wc_ed448_sign_msg(mPrime, mPrimeLen, wireSig, &sigSz,
            (ed448_key*)key, NULL, 0);
    if (ret != 0 || sigSz != ED448_SIG_SIZE) {
        ret = WS_ED448_E;
    }
    else {
        *wireSigSz = sigSz;
    }

    return ret;
}

/* returns WS_SUCCESS on success, negative WS_* error code on failure */
static int CompositeEd448Verify(void* key, void* heap,
        enum wc_HashType tradHashId, word32 tradHashSz,
        const byte* wireSig, word32 wireSigSz,
        const byte* mPrime, word32 mPrimeLen)
{
    int ret;
    int res = 0;

    (void)heap;
    (void)tradHashId;
    (void)tradHashSz;

    ret = wc_ed448_verify_msg(wireSig, wireSigSz, mPrime, mPrimeLen,
            &res, (ed448_key*)key, NULL, 0);
    if (ret != 0 || res != 1) {
        ret = WS_ED448_E;
    }

    return ret;
}

static const CompositeTradOps compositeEd448Ops = {
    CompositeEd448Init, CompositeEd448Free, CompositeEd448MakeKey,
    CompositeEd448ImportPub, CompositeEd448ImportPriv,
    CompositeEd448ExportPrivOnly, CompositeEd448ExportPub,
    CompositeEd448Sign, CompositeEd448Verify,
    TRAD_TYPE_ED448
};
#endif /* WOLFSSH_HAVE_COMPOSITE_ED448 */

/* returns matching CompositeTradOps for tradType, NULL if unsupported */
const CompositeTradOps* WS_GetTradOps(byte tradType)
{
    switch (tradType) {
#ifndef WOLFSSH_NO_ECDSA
        case TRAD_TYPE_ECC:
            return &compositeEccOps;
#endif
#ifndef WOLFSSH_NO_ED25519
        case TRAD_TYPE_ED25519:
            return &compositeEd25519Ops;
#endif
#ifdef WOLFSSH_HAVE_COMPOSITE_ED448
        case TRAD_TYPE_ED448:
            return &compositeEd448Ops;
#endif
        default:
            return NULL;
    }
}

/* mPrime scratch buffer size for VerifyMlDsaComposite/SignHMlDsaComposite */
#define COMPOSITE_M_PRIME_SZ \
        (COMPOSITE_DOMAIN_PREFIX_SZ + COMPOSITE_MAX_LABEL_SZ + 1 + \
         WC_MAX_DIGEST_SIZE)

/* Assemble mPrime. */
static void BuildCompositeMPrime(const CompositeParams* params,
        const byte* hash, byte* mPrime)
{
    XMEMCPY(mPrime, COMPOSITE_DOMAIN_PREFIX, COMPOSITE_DOMAIN_PREFIX_SZ);
    XMEMCPY(mPrime + COMPOSITE_DOMAIN_PREFIX_SZ, params->label,
        params->labelSz);
    mPrime[COMPOSITE_DOMAIN_PREFIX_SZ + params->labelSz] = 0;
    XMEMCPY(mPrime + COMPOSITE_DOMAIN_PREFIX_SZ + params->labelSz + 1, hash,
        params->tradHashSz);
}

/* returns WS_SUCCESS if sig verifies, negative WS_* error code otherwise */
static int VerifyMlDsaComposite(byte keyId, void* heap,
        MlDsaKey* mldsa, void* tradKey,
        const byte* sig, word32 sigSz,
        const byte* msg, word32 msgSz)
{
    int ret = WS_SUCCESS;
    CompositeParams params;
    int status = 0;
    word32 mPrimeLen = 0;
#ifdef WOLFSSH_SMALL_STACK
    byte* hash = NULL;
    byte* mPrime = NULL;
#else
    byte hash[WC_MAX_DIGEST_SIZE];
    byte mPrime[COMPOSITE_M_PRIME_SZ];
#endif

    ret = WS_GetCompositeParams(keyId, &params);
    if (ret != WS_SUCCESS) return ret;

    if (params.tradHashSz > WC_MAX_DIGEST_SIZE) {
        return WS_BUFFER_E;
    }

    /* Prevent underflow. */
    if (sigSz < params.mldsaSigSz) {
        return WS_KEY_FORMAT_E;
    }

    /* Check bounds. */
    if (params.tradType == TRAD_TYPE_ED25519 ||
            params.tradType == TRAD_TYPE_ED448) {
        if (sigSz != (params.mldsaSigSz + params.tradSigSz)) {
            return WS_KEY_FORMAT_E;
        }
    }
    else if (sigSz - params.mldsaSigSz > params.tradSigSz) {
        return WS_KEY_FORMAT_E;
    }

#ifdef WOLFSSH_SMALL_STACK
    hash = (byte*)WMALLOC(WC_MAX_DIGEST_SIZE, heap, DYNTYPE_TEMP);
    if (hash == NULL)
        ret = WS_MEMORY_E;
    if (ret == WS_SUCCESS) {
        mPrime = (byte*)WMALLOC(COMPOSITE_M_PRIME_SZ, heap, DYNTYPE_TEMP);
        if (mPrime == NULL)
            ret = WS_MEMORY_E;
    }
#endif

    mPrimeLen = COMPOSITE_DOMAIN_PREFIX_SZ + params.labelSz + 1 +
            params.tradHashSz;

    if (ret == WS_SUCCESS) {
        ret = WS_Hash_Helper(params.tradHashId, msg, msgSz, hash,
            params.tradHashSz);
        if (ret != 0) ret = WS_CRYPTO_FAILED;
    }

    if (ret == WS_SUCCESS) {
        BuildCompositeMPrime(&params, hash, mPrime);
    }

    /* Cheap trad verify first. */
    if (ret == WS_SUCCESS) {
        const byte* tradSig = sig + params.mldsaSigSz;
        word32 tradSigSz = sigSz - params.mldsaSigSz;
        const CompositeTradOps* ops = WS_GetTradOps(params.tradType);

        if (ops == NULL) {
            ret = WS_UNIMPLEMENTED_E;
        }
        else {
            ret = ops->verify(tradKey, heap,
                    params.tradHashId, params.tradHashSz,
                    tradSig, tradSigSz, mPrime, mPrimeLen);
        }
    }

    if (ret == WS_SUCCESS) {
        ret = wc_MlDsaKey_VerifyCtx(mldsa,
                                    sig, params.mldsaSigSz,
                                    (const byte*)params.label, params.labelSz,
                                    mPrime, mPrimeLen,
                                    &status);
        if (ret != 0 || status != 1) {
            WLOG(WS_LOG_DEBUG,
                "VerifyMlDsaComposite: ML-DSA Verify fail (%d, status=%d)",
                ret, status);
            ret = WS_MLDSA_E;
        }
    }

#ifdef WOLFSSH_SMALL_STACK
    if (hash != NULL) {
        wc_ForceZero(hash, WC_MAX_DIGEST_SIZE);
        WFREE(hash, heap, DYNTYPE_TEMP);
    }
    if (mPrime != NULL) {
        wc_ForceZero(mPrime, COMPOSITE_M_PRIME_SZ);
        WFREE(mPrime, heap, DYNTYPE_TEMP);
    }
#else
    wc_ForceZero(hash, WC_MAX_DIGEST_SIZE);
    wc_ForceZero(mPrime, COMPOSITE_M_PRIME_SZ);
#endif

    return ret;
}

/* returns WS_SUCCESS on success, negative WS_* error code on failure */
static int ParseMlDsaCompositePubKey(WOLFSSH* ssh,
        struct wolfSSH_sigKeyBlock* sigKeyBlock_ptr,
        byte* pubKey, word32 pubKeySz, byte keyId)
{
    int ret;
    int mldsaInit = 0;
    int tradInit = 0;
    const byte* pub;
    word32 pubSz, pubKeyIdx = 0;
    CompositeParams params;
    const CompositeTradOps* ops;

    ret = WS_GetCompositeParams(keyId, &params);
    if (ret != WS_SUCCESS) return ret;

    ops = WS_GetTradOps(params.tradType);

    ret = InitCompositeKeyPair(&params,
            &sigKeyBlock_ptr->sk.mldsa_composite.base.mldsa,
            &sigKeyBlock_ptr->sk.mldsa_composite.base.trad, ops,
            ssh->ctx->heap, &mldsaInit, &tradInit);

    if (ret == WS_SUCCESS) {
        const char* algoName;
        const byte* keyAlgoName;
        word32 keyAlgoNameSz;

        ret = GetStringRef(&keyAlgoNameSz, &keyAlgoName,
                pubKey, pubKeySz, &pubKeyIdx);

        if (ret == WS_SUCCESS) {
            algoName = IdToName(keyId);
            if (algoName == NULL || keyAlgoName == NULL
                    || keyAlgoNameSz != (word32)WSTRLEN(algoName)
                    || WMEMCMP(keyAlgoName, algoName, keyAlgoNameSz) != 0) {
                ret = WS_KEY_FORMAT_E;
            }
        }
    }
    if (ret == WS_SUCCESS)
        ret = GetStringRef(&pubSz, &pub, pubKey, pubKeySz, &pubKeyIdx);
    if (ret == WS_SUCCESS) {
        if (pubSz != (params.mldsaPubSz + params.tradPubSz)) {
            ret = WS_KEY_FORMAT_E;
        }
    }
    if (ret == WS_SUCCESS)
        ret = wc_MlDsaKey_ImportPubRaw(
            &sigKeyBlock_ptr->sk.mldsa_composite.base.mldsa,
                                       pub, params.mldsaPubSz);
    if (ret == WS_SUCCESS) {
        ret = ops->importPub(&sigKeyBlock_ptr->sk.mldsa_composite.base.trad,
                pub + params.mldsaPubSz, params.tradPubSz);
    }

    if (ret == WS_SUCCESS) {
        sigKeyBlock_ptr->keyAllocated = 1;
    }
    else {
        if (mldsaInit) {
            wc_MlDsaKey_Free(&sigKeyBlock_ptr->sk.mldsa_composite.base.mldsa);
        }
        if (tradInit) {
            ops->free(&sigKeyBlock_ptr->sk.mldsa_composite.base.trad);
        }
        /* Collapse raw wolfCrypt codes. */
        if (ret != WS_UNIMPLEMENTED_E && ret != WS_MEMORY_E &&
                ret != WS_KEY_FORMAT_E) {
            ret = WS_INVALID_ALGO_ID;
        }
    }
    return ret;
}

/* returns WS_SUCCESS on success, negative WS_* error code on failure */
static int SignHMlDsaComposite(WOLFSSH* ssh, byte* sig, word32* sigSz,
        struct wolfSSH_sigKeyBlockFull *sigKey)
{
    int ret;
    CompositeParams params;
    word32 mPrimeLen = 0;
    word32 mldsaSigSz;
    byte keyId = sigKey->pubKeyId;
#ifdef WOLFSSH_SMALL_STACK
    byte* hash = NULL;
    byte* mPrime = NULL;
#else
    byte hash[WC_MAX_DIGEST_SIZE];
    byte mPrime[COMPOSITE_M_PRIME_SZ];
#endif

    WLOG(WS_LOG_DEBUG, "Entering SignHMlDsaComposite()");

    ret = WS_GetCompositeParams(keyId, &params);
    if (ret != WS_SUCCESS) return ret;

    if (params.tradHashSz > WC_MAX_DIGEST_SIZE) {
        return WS_BUFFER_E;
    }

    mldsaSigSz = params.mldsaSigSz;

    /* Verify buffer fits worst case. */
    if (*sigSz < (params.mldsaSigSz + params.tradSigSz)) {
        return WS_BAD_ARGUMENT;
    }

#ifdef WOLFSSH_SMALL_STACK
    hash = (byte*)WMALLOC(WC_MAX_DIGEST_SIZE, ssh->ctx->heap, DYNTYPE_TEMP);
    if (hash == NULL)
        ret = WS_MEMORY_E;
    if (ret == WS_SUCCESS) {
        mPrime = (byte*)WMALLOC(COMPOSITE_M_PRIME_SZ, ssh->ctx->heap,
                DYNTYPE_TEMP);
        if (mPrime == NULL)
            ret = WS_MEMORY_E;
    }
#endif

    mPrimeLen = COMPOSITE_DOMAIN_PREFIX_SZ + params.labelSz + 1 +
            params.tradHashSz;

    if (ret == WS_SUCCESS) {
        ret = WS_Hash_Helper(params.tradHashId, ssh->h, ssh->hSz, hash,
            params.tradHashSz);
        if (ret != 0) ret = WS_CRYPTO_FAILED;
    }

    if (ret == WS_SUCCESS) {
        BuildCompositeMPrime(&params, hash, mPrime);
    }

    if (ret == WS_SUCCESS) {
        ret = wc_MlDsaKey_SignCtx(&sigKey->sk.mldsa_composite.base.mldsa,
                                  (const byte*)params.label,
                                  params.labelSz,
                                  sig, &mldsaSigSz, mPrime, mPrimeLen,
                                  ssh->rng);
        if (ret != 0 || mldsaSigSz != params.mldsaSigSz) {
            WLOG(WS_LOG_DEBUG, "SignHMlDsaComposite: ML-DSA sign fail (%d)",
                ret);
            ret = WS_MLDSA_E;
        }
    }

    if (ret == WS_SUCCESS) {
        const CompositeTradOps* ops = WS_GetTradOps(params.tradType);
        if (ops == NULL) {
            ret = WS_UNIMPLEMENTED_E;
        }
        else {
            word32 wireSigSz = params.tradSigSz;
            ret = ops->sign(&sigKey->sk.mldsa_composite.base.trad, ssh->rng,
                    ssh->ctx->heap, params.tradHashId, params.tradHashSz,
                    mPrime, mPrimeLen, sig + params.mldsaSigSz, &wireSigSz);
            if (ret == WS_SUCCESS) {
                *sigSz = params.mldsaSigSz + wireSigSz;
            }
            else {
                WLOG(WS_LOG_DEBUG, "SignHMlDsaComposite: trad sign fail (%d)",
                    ret);
            }
        }
    }

#ifdef WOLFSSH_SMALL_STACK
    if (hash != NULL) {
        wc_ForceZero(hash, WC_MAX_DIGEST_SIZE);
        WFREE(hash, ssh->ctx->heap, DYNTYPE_TEMP);
    }
    if (mPrime != NULL) {
        wc_ForceZero(mPrime, COMPOSITE_M_PRIME_SZ);
        WFREE(mPrime, ssh->ctx->heap, DYNTYPE_TEMP);
    }
#else
    wc_ForceZero(hash, WC_MAX_DIGEST_SIZE);
    wc_ForceZero(mPrime, COMPOSITE_M_PRIME_SZ);
#endif

    WLOG(WS_LOG_DEBUG, "Leaving SignHMlDsaComposite(), ret = %d", ret);
    return ret;
}

static int PrepareUserAuthRequestMlDsaComposite(WOLFSSH* ssh, word32* payloadSz,
        const WS_UserAuthData* authData, WS_KeySignature* keySig)
{
    int ret = WS_SUCCESS;
    CompositeParams params;
    byte keyId = ID_NONE;

    WLOG(WS_LOG_DEBUG, "Entering PrepareUserAuthRequestMlDsaComposite()");
    if (ssh == NULL || payloadSz == NULL || authData == NULL || keySig == NULL)
        ret = WS_BAD_ARGUMENT;

    if (ret == WS_SUCCESS) {
        keyId = keySig->keyId;
        ret = WS_GetCompositeParams(keyId, &params);
    }

    if (ret == WS_SUCCESS) {
        word32 idx = 0;

        /* OpenSSH-format only. GetOpenSshKey() doesn't set keySig->keyId
         * until it reaches the per-key decode, so reset it first in case
         * it fails before then. */
        keySig->keyId = ID_NONE;
        ret = GetOpenSshKey(keySig,
                authData->sf.publicKey.privateKey,
                authData->sf.publicKey.privateKeySz, &idx);
        /* The private key may carry the key type's other name. */
        if (ret == WS_SUCCESS &&
                KeyAlgoBaseId(keySig->keyId) != KeyAlgoBaseId(keyId)) {
            wolfSSH_KEY_clean(keySig);
            keySig->keyId = ID_NONE;
            ret = WS_KEY_FORMAT_E;
        }
        if (ret == WS_SUCCESS)
            keySig->keyId = keyId;
    }

    if (ret == WS_SUCCESS) {
        if (authData->sf.publicKey.hasSignature) {
            word32 sigSz = params.mldsaSigSz + params.tradSigSz;
            *payloadSz += (
                LENGTH_SZ * 3) + sigSz + authData->sf.publicKey.publicKeyTypeSz;
            keySig->sigSz = sigSz;
        }
    }

    WLOG(WS_LOG_DEBUG,
        "Leaving PrepareUserAuthRequestMlDsaComposite(), ret = %d", ret);
    return ret;
}

static int BuildUserAuthRequestMlDsaComposite(WOLFSSH* ssh,
        byte* output, word32* idx,
        const WS_UserAuthData* authData,
        const byte* sigStart, word32 sigStartIdx,
        WS_KeySignature* keySig)
{
    word32 begin;
    int ret = WS_SUCCESS;
    byte* sig = NULL;
    word32 sigSz;
    byte* checkData = NULL;
    word32 checkDataSz = 0;
    byte* hash = NULL;
    byte* mPrime = NULL;
    word32 mldsaSigSz;
    word32 mPrimeLen;
    CompositeParams params;
    byte keyId;

    WLOG(WS_LOG_DEBUG, "Entering BuildUserAuthRequestMlDsaComposite()");
    if (ssh == NULL || output == NULL || idx == NULL || authData == NULL ||
            sigStart == NULL || keySig == NULL) {
        return WS_BAD_ARGUMENT;
    }
    keyId = keySig->keyId;

    ret = WS_GetCompositeParams(keyId, &params);
    if (ret != WS_SUCCESS) return ret;

    mldsaSigSz = params.mldsaSigSz;
    sigSz = keySig->sigSz;

    /* Verify buffer fits worst case. */
    if (sigSz < (params.mldsaSigSz + params.tradSigSz)) {
        return WS_BAD_ARGUMENT;
    }

    /* Slack is not load-bearing. */
    sig = (byte*)WMALLOC(sigSz + COMPOSITE_SIG_ALLOC_SLACK_SZ,
            keySig->heap, DYNTYPE_BUFFER);
    if (sig == NULL)
        ret = WS_MEMORY_E;

    begin = *idx;

    if (ret == WS_SUCCESS) {
        checkDataSz = LENGTH_SZ + ssh->sessionIdSz + (begin - sigStartIdx);
        checkData = (byte*)WMALLOC(checkDataSz, keySig->heap, DYNTYPE_TEMP);
        if (checkData == NULL)
            ret = WS_MEMORY_E;
    }

    if (ret == WS_SUCCESS) {
        word32 i = 0;

        c32toa(ssh->sessionIdSz, checkData + i);
        i += LENGTH_SZ;
        WMEMCPY(checkData + i, ssh->sessionId, ssh->sessionIdSz);
        i += ssh->sessionIdSz;
        WMEMCPY(checkData + i, sigStart, begin - sigStartIdx);
    }

    if (ret == WS_SUCCESS) {
        hash = (byte*)WMALLOC(params.tradHashSz, keySig->heap, DYNTYPE_TEMP);
        mPrimeLen = COMPOSITE_DOMAIN_PREFIX_SZ + params.labelSz +
                1 + params.tradHashSz;
        mPrime = (byte*)WMALLOC(mPrimeLen, keySig->heap, DYNTYPE_TEMP);

        if (hash == NULL || mPrime == NULL) {
            ret = WS_MEMORY_E;
        }
    }

    if (ret == WS_SUCCESS) {
        ret = WS_Hash_Helper(params.tradHashId, checkData, checkDataSz, hash,
            params.tradHashSz);
        if (ret != 0) {
            ret = WS_CRYPTO_FAILED;
        }
    }

    if (ret == WS_SUCCESS) {
        BuildCompositeMPrime(&params, hash, mPrime);
    }

    if (ret == WS_SUCCESS) {
        WLOG(WS_LOG_INFO, "Signing with hybrid composite (ML-DSA component).");
        ret = wc_MlDsaKey_SignCtx(&keySig->ks.mldsa_composite.mldsa,
                                  (const byte*)params.label,
                                  params.labelSz,
                                  sig, &mldsaSigSz, mPrime, mPrimeLen,
                                  ssh->rng);
        if (ret != 0 || mldsaSigSz != params.mldsaSigSz) {
            WLOG(WS_LOG_DEBUG,
                    "BUARMlDsaComposite: ML-DSA sign fail (%d)", ret);
            ret = WS_MLDSA_E;
        }
    }

    if (ret == WS_SUCCESS) {
        const CompositeTradOps* ops = WS_GetTradOps(params.tradType);
        if (ops == NULL) {
            ret = WS_UNIMPLEMENTED_E;
        }
        else {
            word32 wireSigSz = params.tradSigSz;
            WLOG(WS_LOG_INFO,
                    "Signing with hybrid composite (trad component).");
            ret = ops->sign(&keySig->ks.mldsa_composite.trad, ssh->rng,
                    keySig->heap, params.tradHashId, params.tradHashSz,
                    mPrime, mPrimeLen, sig + params.mldsaSigSz, &wireSigSz);
            if (ret == WS_SUCCESS) {
                sigSz = params.mldsaSigSz + wireSigSz;
            }
            else {
                WLOG(WS_LOG_DEBUG, "BUARMlDsaComposite: trad sign fail (%d)",
                    ret);
            }
        }
    }

    if (ret == WS_SUCCESS) {
        c32toa(LENGTH_SZ * 2 + authData->sf.publicKey.publicKeyTypeSz + sigSz,
                output + begin);
        begin += LENGTH_SZ;

        c32toa(authData->sf.publicKey.publicKeyTypeSz, output + begin);
        begin += LENGTH_SZ;
        WMEMCPY(output + begin, authData->sf.publicKey.publicKeyType,
            authData->sf.publicKey.publicKeyTypeSz);
        begin += authData->sf.publicKey.publicKeyTypeSz;

        c32toa(sigSz, output + begin);
        begin += LENGTH_SZ;
        WMEMCPY(output + begin, sig, sigSz);
        begin += sigSz;
    }

    if (ret == WS_SUCCESS)
        *idx = begin;

    if (sig != NULL) {
        WS_FORCEZERO(sig, sigSz);
        WFREE(sig, keySig->heap, DYNTYPE_BUFFER);
    }
    if (checkData != NULL) {
        WS_FORCEZERO(checkData, checkDataSz);
        WFREE(checkData, keySig->heap, DYNTYPE_TEMP);
    }
    if (hash != NULL) {
        WS_FORCEZERO(hash, params.tradHashSz);
        WFREE(hash, keySig->heap, DYNTYPE_TEMP);
    }
    if (mPrime != NULL) {
        WS_FORCEZERO(mPrime, mPrimeLen);
        WFREE(mPrime, keySig->heap, DYNTYPE_TEMP);
    }

    WLOG(WS_LOG_DEBUG,
        "Leaving BuildUserAuthRequestMlDsaComposite(), ret = %d", ret);
    return ret;
}

static int DoUserAuthRequestMlDsaComposite(WOLFSSH* ssh,
        WS_UserAuthData_PublicKey* pk, WS_UserAuthData* authData,
        byte keyId, word32 pubKeyBlobSz)
{
    const byte* publicKeyType = NULL;
    word32 publicKeyTypeSz = 0;
    word32 pubRawSz = 0;
    word32 sigSz = 0;
    word32 i = 0;
    int ret = WS_SUCCESS;
    CompositeParams params;
    WS_KeySignature* keySig = NULL;
    const CompositeTradOps* ops = NULL;

    WLOG(WS_LOG_DEBUG, "Entering DoUserAuthRequestMlDsaComposite()");

    if (ssh == NULL || ssh->ctx == NULL || pk == NULL || authData == NULL) {
        return WS_BAD_ARGUMENT;
    }

    ret = WS_GetCompositeParams(keyId, &params);
    if (ret != WS_SUCCESS) return ret;

    keySig = (WS_KeySignature*)WMALLOC(sizeof(WS_KeySignature), ssh->ctx->heap,
        DYNTYPE_PUBKEY);
    if (keySig == NULL) {
        ret = WS_MEMORY_E;
    }
    else {
        XMEMSET(keySig, 0, sizeof(*keySig));
        keySig->keyId = keyId;
        keySig->heap  = ssh->ctx->heap;
    }

    if (ret == WS_SUCCESS) {
        int mldsaInit = 0;
        int tradInit = 0;

        ops = WS_GetTradOps(params.tradType);
        ret = InitCompositeKeyPair(&params, &keySig->ks.mldsa_composite.mldsa,
                &keySig->ks.mldsa_composite.trad, ops, keySig->heap,
                &mldsaInit, &tradInit);

        if (ret == 0) {
            ret = GetSize(&publicKeyTypeSz, pk->publicKey, pk->publicKeySz, &i);
        }
        if (ret == 0) {
            /* Either name of the key type will do. */
            publicKeyType = pk->publicKey + i;
            i += publicKeyTypeSz;
            if (KeyAlgoBaseId(NameToId((const char*)publicKeyType,
                    publicKeyTypeSz)) != KeyAlgoBaseId(keyId)) {
                ret = WS_INVALID_ALGO_ID;
            }
        }
        if (ret == 0) {
            const byte* pubRawRef = NULL;
            ret = GetStringRef(&pubRawSz, &pubRawRef, pk->publicKey,
                pk->publicKeySz, &i);
            if (ret == 0) {
                if (pubRawSz != (params.mldsaPubSz + params.tradPubSz)) {
                    ret = WS_KEY_FORMAT_E;
                }
            }
            if (ret == 0) {
                ret = wc_MlDsaKey_ImportPubRaw(
                    &keySig->ks.mldsa_composite.mldsa, pubRawRef,
                    params.mldsaPubSz);
            }
            if (ret == 0) {
                ret = ops->importPub(&keySig->ks.mldsa_composite.trad,
                        pubRawRef + params.mldsaPubSz, params.tradPubSz);
            }
        }

        if (ret != 0) {
            if (mldsaInit) {
                wc_MlDsaKey_Free(&keySig->ks.mldsa_composite.mldsa);
            }
            if (tradInit) {
                ops->free(&keySig->ks.mldsa_composite.trad);
            }
            WFREE(keySig, ssh->ctx->heap, DYNTYPE_PUBKEY);
            if (ret != WS_UNIMPLEMENTED_E && ret != WS_MEMORY_E &&
                    ret != WS_KEY_FORMAT_E && ret != WS_INVALID_ALGO_ID) {
                ret = WS_CRYPTO_FAILED;
            }
            return ret;
        }
    }

    if (ret == WS_SUCCESS) {
        i = 0;
        ret = GetSize(&publicKeyTypeSz, pk->signature, pk->signatureSz, &i);
        if (ret == WS_SUCCESS) {
            publicKeyType = pk->signature + i;
            i += publicKeyTypeSz;
            if (publicKeyTypeSz != pk->publicKeyTypeSz
                || WMEMCMP(publicKeyType, pk->publicKeyType,
                        publicKeyTypeSz) != 0) {
                ret = WS_INVALID_ALGO_ID;
            }
        }
        if (ret == WS_SUCCESS) {
            ret = GetSize(&sigSz, pk->signature, pk->signatureSz, &i);
        }
        if (ret == WS_SUCCESS) {
            word32 dataToSignSz = authData->usernameSz +
                                  authData->serviceNameSz +
                                  authData->authNameSz + BOOLEAN_SZ +
                                  pk->publicKeyTypeSz + pubKeyBlobSz +
                                  (UINT32_SZ * 5);
            byte* checkData = (byte*)WMALLOC(
                UINT32_SZ + ssh->sessionIdSz + MSG_ID_SZ + dataToSignSz,
                ssh->ctx->heap, DYNTYPE_TEMP);
            if (checkData == NULL) {
                ret = WS_MEMORY_E;
            }
            else {
                word32 idx = 0;
                c32toa(ssh->sessionIdSz, checkData + idx);
                idx += LENGTH_SZ;
                WMEMCPY(checkData + idx, ssh->sessionId, ssh->sessionIdSz);
                idx += ssh->sessionIdSz;
                checkData[idx++] = MSGID_USERAUTH_REQUEST;
                WMEMCPY(checkData + idx, pk->dataToSign, dataToSignSz);

                ret = VerifyMlDsaComposite(keySig->keyId, keySig->heap,
                        &keySig->ks.mldsa_composite.mldsa,
                        &keySig->ks.mldsa_composite.trad,
                        pk->signature + i, sigSz, checkData,
                        idx + dataToSignSz);

                WS_FORCEZERO(checkData, idx + dataToSignSz);
                WFREE(checkData, ssh->ctx->heap, DYNTYPE_TEMP);
            }
        }

        wc_MlDsaKey_Free(&keySig->ks.mldsa_composite.mldsa);
        if (ops != NULL) {
            ops->free(&keySig->ks.mldsa_composite.trad);
        }
        WFREE(keySig, ssh->ctx->heap, DYNTYPE_PUBKEY);
    }

    return ret;
}
#endif

#ifdef WOLFSSH_TEST_INTERNAL

#ifndef WOLFSSH_NO_MLDSA
int wolfSSH_TestDoUserAuthRequestMlDsaComposite(WOLFSSH* ssh,
        WS_UserAuthData* authData, byte keyId, word32 pubKeyBlobSz)
{
    if (authData == NULL)
        return WS_BAD_ARGUMENT;

    return DoUserAuthRequestMlDsaComposite(ssh, &authData->sf.publicKey,
        authData,
                                          keyId, pubKeyBlobSz);
}

int wolfSSH_TestPrepareUserAuthRequestMlDsaComposite(WOLFSSH* ssh,
        word32* payloadSz, const WS_UserAuthData* authData,
        WS_KeySignature* keySig)
{
    return PrepareUserAuthRequestMlDsaComposite(ssh, payloadSz, authData,
        keySig);
}

/* exercises SignHMlDsaComposite() with a throwaway keypair; returns
 * WS_SUCCESS or negative WS_* error code */
int wolfSSH_TestSignHMlDsaComposite(WOLFSSH* ssh, byte* sig, word32* sigSz,
        byte keyId)
{
    int ret;
    CompositeParams params;
    struct wolfSSH_sigKeyBlockFull sigKey;
    const CompositeTradOps* ops;

    if (ssh == NULL || sig == NULL || sigSz == NULL)
        return WS_BAD_ARGUMENT;

    ret = WS_GetCompositeParams(keyId, &params);
    if (ret != WS_SUCCESS)
        return ret;

    ops = WS_GetTradOps(params.tradType);

    WMEMSET(&sigKey, 0, sizeof(sigKey));
    sigKey.pubKeyId = keyId;

    ret = wc_MlDsaKey_Init(&sigKey.sk.mldsa_composite.base.mldsa,
            ssh->ctx->heap, INVALID_DEVID);
    if (ret == 0)
        ret = wc_MlDsaKey_SetParams(&sigKey.sk.mldsa_composite.base.mldsa,
                params.mldsaLevel);
    if (ret == 0)
        ret = wc_MlDsaKey_MakeKey(&sigKey.sk.mldsa_composite.base.mldsa,
            ssh->rng);
    if (ret != 0) {
        wc_MlDsaKey_Free(&sigKey.sk.mldsa_composite.base.mldsa);
        return WS_CRYPTO_FAILED;
    }

    if (ops == NULL) {
        ret = WS_UNIMPLEMENTED_E;
    }
    else {
        ret = ops->init(&sigKey.sk.mldsa_composite.base.trad, ssh->ctx->heap);
        if (ret == 0) {
            ret = ops->makeKey(&sigKey.sk.mldsa_composite.base.trad, ssh->rng,
                    &params);
        }
    }

    if (ret == 0) {
        ret = SignHMlDsaComposite(ssh, sig, sigSz, &sigKey);
    }

    wc_MlDsaKey_Free(&sigKey.sk.mldsa_composite.base.mldsa);
    if (ops != NULL) {
        ops->free(&sigKey.sk.mldsa_composite.base.trad);
    }

    return ret;
}

int wolfSSH_TestBuildUserAuthRequestMlDsaComposite(WOLFSSH* ssh,
        byte* output, word32* idx, const WS_UserAuthData* authData,
        const byte* sigStart, word32 sigStartIdx, WS_KeySignature* keySig)
{
    return BuildUserAuthRequestMlDsaComposite(ssh, output, idx, authData,
            sigStart, sigStartIdx, keySig);
}
#endif

int wolfSSH_TestDoProtoId(WOLFSSH* ssh)
{
    return DoProtoId(ssh);
}

int wolfSSH_TestSendProtoId(WOLFSSH* ssh)
{
    return SendProtoId(ssh);
}

int wolfSSH_TestIsMessageAllowed(WOLFSSH* ssh, byte msg, byte state)
{
    return IsMessageAllowed(ssh, msg, state);
}

int wolfSSH_TestDoReceive(WOLFSSH* ssh)
{
    return DoReceive(ssh);
}

int wolfSSH_TestReleaseHeldPackets(WOLFSSH* ssh)
{
    return ReleaseHeldPackets(ssh);
}

int wolfSSH_TestDoPacket(WOLFSSH* ssh, byte* bufferConsumed)
{
    return DoPacket(ssh, bufferConsumed);
}

int wolfSSH_TestDoUserAuthBanner(WOLFSSH* ssh, byte* buf, word32 len,
        word32* idx)
{
    return DoUserAuthBanner(ssh, buf, len, idx);
}

int wolfSSH_TestPrepareUserAuthRequestPassword(WOLFSSH* ssh,
        word32* payloadSz, const WS_UserAuthData* authData)
{
    return PrepareUserAuthRequestPassword(ssh, payloadSz, authData);
}

int wolfSSH_TestDoChannelRequest(WOLFSSH* ssh, byte* buf, word32 len,
        word32* idx)
{
    return DoChannelRequest(ssh, buf, len, idx);
}

int wolfSSH_TestDoKexInit(WOLFSSH* ssh, byte* buf, word32 len, word32* idx)
{
    return DoKexInit(ssh, buf, len, idx);
}

int wolfSSH_TestDoNewKeys(WOLFSSH* ssh, byte* buf, word32 len, word32* idx)
{
    return DoNewKeys(ssh, buf, len, idx);
}

int wolfSSH_TestDoExtInfo(WOLFSSH* ssh, byte* buf, word32 len, word32* idx)
{
    return DoExtInfo(ssh, buf, len, idx);
}

void wolfSSH_TestFreeHandshake(WOLFSSH* ssh)
{
    if (ssh != NULL) {
        HandshakeInfoFree(ssh->handshake, ssh->ctx ? ssh->ctx->heap : NULL);
        ssh->handshake = NULL;
    }
}

int wolfSSH_TestGenerateKeys(WOLFSSH* ssh, byte hashId)
{
    return GenerateKeys(ssh, hashId, 1);
}

int wolfSSH_TestDoKexDhInit(WOLFSSH* ssh, byte* buf, word32 len, word32* idx)
{
    return DoKexDhInit(ssh, buf, len, idx);
}

int wolfSSH_TestDoKexDhReply(WOLFSSH* ssh, byte* buf, word32 len, word32* idx)
{
    return DoKexDhReply(ssh, buf, len, idx);
}

int wolfSSH_TestDoKexDhGexRequest(WOLFSSH* ssh, byte* buf, word32 len,
        word32* idx)
{
    return DoKexDhGexRequest(ssh, buf, len, idx);
}

int wolfSSH_TestChannelPutData(WOLFSSH_CHANNEL* channel, byte* data,
        word32 dataSz)
{
    return ChannelPutData(channel, data, dataSz);
}

int wolfSSH_TestCreateMpint(byte* buf, word32* sz, byte* pad)
{
    return CreateMpint(buf, sz, pad);
}

int wolfSSH_TestBuildNameList(char* buf, word32 bufSz,
        const byte* src, word32 srcSz)
{
    return BuildNameList(buf, bufSz, src, srcSz);
}

int wolfSSH_TestDoChannelSuccess(WOLFSSH* ssh, byte* buf, word32 len,
        word32* idx)
{
    return DoChannelSuccess(ssh, buf, len, idx);
}

int wolfSSH_TestDoChannelFailure(WOLFSSH* ssh, byte* buf, word32 len,
        word32* idx)
{
    return DoChannelFailure(ssh, buf, len, idx);
}

int wolfSSH_TestDoChannelData(WOLFSSH* ssh, byte* buf, word32 len,
        word32* idx)
{
    return DoChannelData(ssh, buf, len, idx);
}

int wolfSSH_TestDoChannelExtendedData(WOLFSSH* ssh, byte* buf, word32 len,
        word32* idx)
{
    return DoChannelExtendedData(ssh, buf, len, idx);
}

int wolfSSH_TestDoChannelWindowAdjust(WOLFSSH* ssh, byte* buf, word32 len,
        word32* idx)
{
    return DoChannelWindowAdjust(ssh, buf, len, idx);
}

int wolfSSH_TestSendPendingChannelWindowAdjust(WOLFSSH* ssh)
{
    return SendPendingChannelWindowAdjust(ssh);
}

int wolfSSH_TestDoUserAuthRequest(WOLFSSH* ssh, byte* buf, word32 len,
        word32* idx)
{
    return DoUserAuthRequest(ssh, buf, len, idx);
}

#ifdef WOLFSSH_KEYBOARD_INTERACTIVE
int wolfSSH_TestDoUserAuthInfoResponse(WOLFSSH* ssh, byte* buf, word32 len,
        word32* idx)
{
    return DoUserAuthInfoResponse(ssh, buf, len, idx);
}

int wolfSSH_TestDoUserAuthInfoRequest(WOLFSSH* ssh, byte* buf, word32 len,
        word32* idx)
{
    return DoUserAuthInfoRequest(ssh, buf, len, idx);
}
#endif

int wolfSSH_TestSendUserAuthFailure(WOLFSSH* ssh, byte partialSuccess)
{
    return SendUserAuthFailure(ssh, partialSuccess);
}

int wolfSSH_TestHighwaterCheck(WOLFSSH* ssh, byte side)
{
    return HighwaterCheck(ssh, side);
}

#ifndef WOLFSSH_NO_DH

int wolfSSH_TestKeyAgreeDh_client(WOLFSSH* ssh, byte hashId,
        const byte* f, word32 fSz)
{
    return KeyAgreeDh_client(ssh, hashId, f, fSz);
}

int wolfSSH_TestKeyAgreeDh_server(WOLFSSH* ssh, byte hashId,
        byte* f, word32* fSz)
{
    return KeyAgreeDh_server(ssh, hashId, f, fSz);
}

/* Generate the client's ephemeral DH key for the prime group selected by
 * ssh->handshake->kexId, mirroring the setup SendKexDhInit() performs before
 * KeyAgreeDh_client() runs (group set, key pair generated into
 * handshake->x). Lets unit tests exercise the peer public key range check
 * with a real private exponent in place, so removing the check would let
 * wc_DhAgree proceed rather than failing for lack of a private key. */
int wolfSSH_TestSetDhKexKey(WOLFSSH* ssh)
{
    int ret;
    DhKey* privKey = &ssh->handshake->privKey.dh;
    const byte* primeGroup = NULL;
    const byte* generator = NULL;
    word32 primeGroupSz = 0;
    word32 generatorSz = 0;
    byte e[MAX_KEX_KEY_SZ];
    word32 eSz = (word32)sizeof(e);
    int keyInited = 0;

    ret = GetDHPrimeGroup(ssh, &primeGroup, &primeGroupSz,
            &generator, &generatorSz);
    if (ret == WS_SUCCESS) {
        ret = wc_InitDhKey(privKey);
        if (ret == WS_SUCCESS)
            keyInited = 1;
    }
    if (ret == WS_SUCCESS)
        ret = wc_DhSetKey(privKey, primeGroup, primeGroupSz,
                generator, generatorSz);
    if (ret == WS_SUCCESS) {
        ssh->handshake->xSz = (word32)sizeof(ssh->handshake->x);
        PRIVATE_KEY_UNLOCK();
        ret = wc_DhGenerateKeyPair(privKey, ssh->rng,
                ssh->handshake->x, &ssh->handshake->xSz, e, &eSz);
        PRIVATE_KEY_LOCK();
    }
    if (ret == WS_SUCCESS) {
        /* Mark the DH key live, mirroring the real handshake, so
         * HandshakeInfoFree() reclaims it if the test exits before
         * KeyAgreeDh_client() runs. wc_FreeDhKey() is idempotent, so the
         * later free in KeyAgreeDh_client() and HandshakeInfoFree() is safe. */
        ssh->handshake->useDh = 1;
    }
    else if (keyInited) {
        /* Free the key only when wc_InitDhKey succeeded so wc_DhSetKey's
         * mp_int storage is not leaked. */
        wc_FreeDhKey(privKey);
    }
    return ret;
}

int wolfSSH_TestGetDHPrimeGroup(WOLFSSH* ssh, const byte** primeGroup,
        word32* primeGroupSz, const byte** generator, word32* generatorSz)
{
    return GetDHPrimeGroup(ssh, primeGroup, primeGroupSz,
            generator, generatorSz);
}

#endif /* !WOLFSSH_NO_DH */

#ifndef WOLFSSH_NO_ECDH
int wolfSSH_TestKeyAgreeEcdh_server(WOLFSSH* ssh, byte hashId,
        byte* f, word32* fSz)
{
    return KeyAgreeEcdh_server(ssh, hashId, f, fSz);
}

int wolfSSH_TestKeyAgreeEcdh_client(WOLFSSH* ssh, byte hashId,
        const byte* f, word32 fSz)
{
    return KeyAgreeEcdh_client(ssh, hashId, f, fSz);
}
#endif /* !WOLFSSH_NO_ECDH */

#ifndef WOLFSSH_NO_CURVE25519_SHA256
int wolfSSH_TestKeyAgreeCurve25519_server(WOLFSSH* ssh, byte hashId,
        byte* f, word32* fSz)
{
    return KeyAgreeCurve25519_server(ssh, hashId, f, fSz);
}
#endif /* !WOLFSSH_NO_CURVE25519_SHA256 */

#if !defined(WOLFSSH_NO_NISTP256_MLKEM768_SHA256) || \
    !defined(WOLFSSH_NO_NISTP384_MLKEM1024_SHA384) || \
    !defined(WOLFSSH_NO_CURVE25519_MLKEM768_SHA256)
int wolfSSH_TestKeyAgreeEcdhMlKem_client(WOLFSSH* ssh, byte hashId,
        const byte* f, word32 fSz)
{
    return KeyAgreeEcdhMlKem_client(ssh, hashId, f, fSz);
}
#endif

#ifndef WOLFSSH_NO_SNTRUP761X25519_SHA512
int wolfSSH_TestKeyAgreeSntrup761X25519_client(WOLFSSH* ssh, byte hashId,
        const byte* f, word32 fSz)
{
    return KeyAgreeSntrup761X25519_client(ssh, hashId, f, fSz);
}

int wolfSSH_TestKeyAgreeSntrup761X25519_server(WOLFSSH* ssh, byte hashId,
        byte* f, word32* fSz)
{
    return KeyAgreeSntrup761X25519_server(ssh, hashId, f, fSz);
}

int wolfSSH_TestHashSntrup761X25519Secret(WOLFSSH* ssh, byte hashId)
{
    return HashSntrup761X25519Secret(ssh, hashId);
}
#endif

#ifndef WOLFSSH_NO_DH_GEX_SHA256

int wolfSSH_TestSendKexDhGexRequest(WOLFSSH* ssh)
{
    return SendKexDhGexRequest(ssh);
}

int wolfSSH_TestDoKexDhGexGroup(WOLFSSH* ssh, byte* buf, word32 len,
        word32* idx)
{
    return DoKexDhGexGroup(ssh, buf, len, idx);
}

int wolfSSH_TestValidateKexDhGexGroup(const byte* primeGroup,
        word32 primeGroupSz, const byte* generator, word32 generatorSz,
        word32 minBits, word32 maxBits, WC_RNG* rng)
{
    return ValidateKexDhGexGroup(primeGroup, primeGroupSz,
            generator, generatorSz, minBits, maxBits, rng);
}

int wolfSSH_TestSelectKexDhGexGroup(word32 minBits, word32 preferredBits,
        word32 maxBits, const byte** primeGroup, word32* primeGroupSz)
{
    return SelectKexDhGexGroup(minBits, preferredBits, maxBits,
            primeGroup, primeGroupSz);
}

#endif /* !WOLFSSH_NO_DH_GEX_SHA256 */

#ifndef WOLFSSH_NO_RSA

int wolfSSH_TestRsaVerify(const byte* sig, word32 sigSz,
        const byte* encDigest, word32 encDigestSz,
        RsaKey* key, void* heap)
{
    return wolfSSH_RsaVerify(sig, sigSz, encDigest, encDigestSz,
            key, heap, "wolfSSH_TestRsaVerify");
}

int wolfSSH_TestDoUserAuthRequestRsa(WOLFSSH* ssh,
        WS_UserAuthData_PublicKey* pk, int hashId, byte* digest,
        word32 digestSz)
{
    return DoUserAuthRequestRsa(ssh, pk, (enum wc_HashType)hashId,
            digest, digestSz);
}

#ifdef WOLFSSH_CERTS

int wolfSSH_TestDoUserAuthRequestRsaCert(WOLFSSH* ssh,
        WS_UserAuthData_PublicKey* pk, int hashId, byte* digest,
        word32 digestSz)
{
    return DoUserAuthRequestRsaCert(ssh, pk, (enum wc_HashType)hashId,
            digest, digestSz);
}

#endif /* WOLFSSH_CERTS */

int wolfSSH_TestParseRSAPubKey(WOLFSSH* ssh, byte* pubKey, word32 pubKeySz)
{
    struct wolfSSH_sigKeyBlock sigKeyBlock;
    int ret;

    WMEMSET(&sigKeyBlock, 0, sizeof(sigKeyBlock));
    sigKeyBlock.useRsa = 1;
    ret = ParseRSAPubKey(ssh, &sigKeyBlock, pubKey, pubKeySz);
    FreePubKey(&sigKeyBlock);

    return ret;
}

#endif /* !WOLFSSH_NO_RSA */

#ifdef WOLFSSH_CERTS

int wolfSSH_TestParseLeafCert(byte* in, word32 inSz,
        byte** leafOut, word32* leafOutSz)
{
    return ParseLeafCert(in, inSz, leafOut, leafOutSz);
}

#endif /* WOLFSSH_CERTS */

#ifndef WOLFSSH_NO_ECDSA

int wolfSSH_TestParseECCPubKey(WOLFSSH* ssh, byte* pubKey, word32 pubKeySz)
{
    struct wolfSSH_sigKeyBlock sigKeyBlock;
    int ret;

    WMEMSET(&sigKeyBlock, 0, sizeof(sigKeyBlock));
    sigKeyBlock.useEcc = 1;
    ret = ParseECCPubKey(ssh, &sigKeyBlock, pubKey, pubKeySz);
    FreePubKey(&sigKeyBlock);

    return ret;
}

#ifdef WOLFSSH_CERTS
/* Test hook for the certificate host key parser and its curve binding. The
 * caller sets ssh->handshake->pubKeyId to the negotiated algorithm; pubKey
 * holds an RFC 6187 chain blob whose chain must verify against the CTX's
 * cert manager. */
int wolfSSH_TestParseECCPubKeyCert(WOLFSSH* ssh, byte* pubKey, word32 pubKeySz)
{
    struct wolfSSH_sigKeyBlock sigKeyBlock;
    int ret;

    WMEMSET(&sigKeyBlock, 0, sizeof(sigKeyBlock));
    sigKeyBlock.useEcc = 1;
    ret = ParseECCPubKeyCert(ssh, &sigKeyBlock, pubKey, pubKeySz);
    FreePubKey(&sigKeyBlock);

    return ret;
}

int wolfSSH_TestDoUserAuthRequestEccCert(WOLFSSH* ssh,
        WS_UserAuthData_PublicKey* pk, int hashId, byte* digest,
        word32 digestSz)
{
    return DoUserAuthRequestEccCert(ssh, pk, (enum wc_HashType)hashId,
            digest, digestSz);
}
#endif /* WOLFSSH_CERTS */

#endif /* !WOLFSSH_NO_ECDSA */

#ifndef WOLFSSH_NO_ED25519

int wolfSSH_TestParseEd25519PubKey(WOLFSSH* ssh, byte* pubKey, word32 pubKeySz)
{
    struct wolfSSH_sigKeyBlock sigKeyBlock;
    int ret;

    WMEMSET(&sigKeyBlock, 0, sizeof(sigKeyBlock));
    sigKeyBlock.useEd25519 = 1;
    ret = ParseEd25519PubKey(ssh, &sigKeyBlock, pubKey, pubKeySz);
    FreePubKey(&sigKeyBlock);

    return ret;
}

int wolfSSH_TestDoUserAuthRequestEd25519(WOLFSSH* ssh,
        WS_UserAuthData* authData)
{
    if (authData == NULL) {
        return WS_BAD_ARGUMENT;
    }

    return DoUserAuthRequestEd25519(ssh, &authData->sf.publicKey, authData);
}

#endif /* !WOLFSSH_NO_ED25519 */

#ifndef WOLFSSH_NO_MLDSA

int wolfSSH_TestParseMlDsaPubKey(WOLFSSH* ssh, byte* pubKey, word32 pubKeySz,
        byte keyId)
{
    struct wolfSSH_sigKeyBlock sigKeyBlock;
    int ret;

    WMEMSET(&sigKeyBlock, 0, sizeof(sigKeyBlock));
    sigKeyBlock.useMlDsa = 1;
    ret = ParseMlDsaPubKey(ssh, &sigKeyBlock, pubKey, pubKeySz, keyId);
    FreePubKey(&sigKeyBlock);

    return ret;
}

WOLFSSH_API int wolfSSH_TestDoUserAuthRequestMlDsa(WOLFSSH* ssh,
        WS_UserAuthData* authData, word32 pubKeyBlobSz)
{
    byte keyId;
    int  mlLevel;
    byte isCert = 0;

    if (authData == NULL)
        return WS_BAD_ARGUMENT;

    keyId = NameToId((const char*)authData->sf.publicKey.publicKeyType,
                     authData->sf.publicKey.publicKeyTypeSz);

    mlLevel = KeyIdToMlDsaLevel(keyId);
    if (mlLevel < 0)
        return WS_INVALID_ALGO_ID;

#ifdef WOLFSSH_CERTS
    isCert = (keyId == ID_X509V3_MLDSA44 ||
              keyId == ID_X509V3_MLDSA65 ||
              keyId == ID_X509V3_MLDSA87) ? 1 : 0;
#endif

    return DoUserAuthRequestMlDsa(ssh, &authData->sf.publicKey, authData,
                                  (byte)mlLevel, isCert, pubKeyBlobSz);
}

WOLFSSH_API int wolfSSH_TestPrepareUserAuthRequestMlDsa(WOLFSSH* ssh,
        word32* payloadSz, const WS_UserAuthData* authData,
        WS_KeySignature* keySig)
{
    return PrepareUserAuthRequestMlDsa(ssh, payloadSz, authData, keySig);
}

#ifdef WOLFSSH_CERTS
WOLFSSH_API int wolfSSH_TestPrepareUserAuthRequestMlDsaCert(WOLFSSH* ssh,
        word32* payloadSz, const WS_UserAuthData* authData,
        WS_KeySignature* keySig)
{
    return PrepareUserAuthRequestMlDsaCert(ssh, payloadSz, authData, keySig);
}
#endif /* WOLFSSH_CERTS */

WOLFSSH_API int wolfSSH_TestBuildUserAuthRequestMlDsa(WOLFSSH* ssh,
        byte* output, word32* idx,
        const WS_UserAuthData* authData,
        const byte* sigStart, word32 sigStartIdx,
        WS_KeySignature* keySig)
{
    return BuildUserAuthRequestMlDsa(ssh, output, idx, authData,
                                     sigStart, sigStartIdx, keySig);
}

#endif /* !WOLFSSH_NO_MLDSA */

#ifndef WOLFSSH_NO_AES_GCM
void wolfSSH_TestAeadIncrementExpIv(byte* iv)
{
    AeadIncrementExpIv(iv);
}
#endif /* !WOLFSSH_NO_AES_GCM */

#ifndef WOLFSSH_NO_AEAD

int wolfSSH_TestEncryptAead(WOLFSSH* ssh, byte* cipher,
        const byte* input, word32 sz,
        byte* authTag, byte* auth, word32 authSz)
{
    return EncryptAead(ssh, cipher, input, sz, authTag, auth, authSz);
}

int wolfSSH_TestDecryptAead(WOLFSSH* ssh, byte* plain,
        const byte* input, word32 sz,
        const byte* authTag, const byte* auth, word32 authSz)
{
    return DecryptAead(ssh, plain, input, sz, authTag, auth, authSz);
}

#endif /* !WOLFSSH_NO_AEAD */

#endif /* WOLFSSH_TEST_INTERNAL */
