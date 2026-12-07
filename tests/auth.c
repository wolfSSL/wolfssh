/* auth.c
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

#ifdef HAVE_CONFIG_H
    #include <config.h>
#endif

#ifdef WOLFSSL_USER_SETTINGS
    #include <wolfssl/wolfcrypt/settings.h>
#else
    #include <wolfssl/options.h>
#endif
#include <wolfssl/wolfcrypt/wc_port.h>
#include <wolfssh/port.h>

#include <stdio.h>
#include <wolfssh/ssh.h>
#include <wolfssh/internal.h>
#if !defined(NO_SHA256)
    #include <wolfssl/wolfcrypt/sha256.h>
#endif
#if (!defined(WOLFSSH_NO_ED25519) && defined(HAVE_ED25519) && \
     defined(HAVE_ED25519_MAKE_KEY) && defined(HAVE_ED25519_KEY_EXPORT)) || \
    (!defined(WOLFSSH_NO_ECDSA) && defined(HAVE_ECC_KEY_EXPORT)) || \
    (!defined(WOLFSSH_NO_MLDSA) && defined(WOLFSSH_CERTS) && \
     defined(WOLFSSL_CERT_GEN))
    #include <wolfssl/wolfcrypt/asn_public.h>
#endif
#ifdef NO_FILESYSTEM
    #include <wolfssh/certs_test.h>
#endif
#define WOLFSSH_TEST_CLIENT
#define WOLFSSH_TEST_SERVER
#define WOLFSSH_TEST_LOCKING
#ifndef SINGLE_THREADED
    #define WOLFSSH_TEST_THREADING
#endif
#include <wolfssh/test.h>
#include "tests/auth.h"
#if defined(WOLFSSH_TERM) && defined(WOLFSSH_KEYBOARD_INTERACTIVE)
    #include "examples/client/common.h"
#endif

#ifndef WOLFSSH_NO_ABORT
    #define WABORT() abort()
#else
    #define WABORT()
#endif

#define PrintError(description, result) do {                                   \
    printf("\nERROR - %s line %d failed with:", __FILE__, __LINE__);           \
    printf("\n    expected: "); printf description;                            \
    printf("\n    result:   "); printf result; printf("\n\n");                 \
} while(0)

#ifdef WOLFSSH_ZEPHYR
#define Fail(description, result) do {                                         \
    PrintError(description, result);                                           \
    WABORT();                                                                  \
} while(0)
#else
#define Fail(description, result) do {                                         \
    PrintError(description, result);                                           \
    WFFLUSH(stdout);                                                           \
    WABORT();                                                                  \
} while(0)
#endif

#define Assert(test, description, result) if (!(test)) Fail(description, result)

#define AssertTrue(x)    Assert( (x), ("%s is true",     #x), (#x " => FALSE"))
#define AssertFalse(x)   Assert(!(x), ("%s is false",    #x), (#x " => TRUE"))
#define AssertNotNull(x) Assert( (x), ("%s is not null", #x), (#x " => NULL"))

#define AssertNull(x) do {                                                     \
    PEDANTIC_EXTENSION void* _x = (void*)(x);                                  \
                                                                               \
    Assert(!_x, ("%s is null", #x), (#x " => %p", _x));                        \
} while(0)

#define AssertInt(x, y, op, er) do {                                           \
    int _x = (int)(x);                                                         \
    int _y = (int)(y);                                                         \
    Assert(_x op _y, ("%s " #op " %s", #x, #y), ("%d " #er " %d", _x, _y));    \
} while(0)

#define AssertIntEQ(x, y) AssertInt(x, y, ==, !=)
#define AssertIntNE(x, y) AssertInt(x, y, !=, ==)
#define AssertIntGT(x, y) AssertInt(x, y,  >, <=)
#define AssertIntLT(x, y) AssertInt(x, y,  <, >=)
#define AssertIntGE(x, y) AssertInt(x, y, >=,  <)
#define AssertIntLE(x, y) AssertInt(x, y, <=,  >)

#define AssertStr(x, y, op, er) do {                                           \
    const char* _x = (const char*)(x);                                         \
    const char* _y = (const char*)(y);                                         \
    int         _z = (_x && _y) ? strcmp(_x, _y) : -1;                         \
    Assert(_z op 0, ("%s " #op " %s", #x, #y),                                 \
                                            ("\"%s\" " #er " \"%s\"", _x, _y));\
} while(0)

#define AssertStrEQ(x, y) AssertStr(x, y, ==, !=)
#define AssertStrNE(x, y) AssertStr(x, y, !=, ==)
#define AssertStrGT(x, y) AssertStr(x, y,  >, <=)
#define AssertStrLT(x, y) AssertStr(x, y,  <, >=)
#define AssertStrGE(x, y) AssertStr(x, y, >=,  <)
#define AssertStrLE(x, y) AssertStr(x, y, <=,  >)

#define AssertPtr(x, y, op, er) do {                                           \
    PRAGMA_GCC_DIAG_PUSH                                                       \
      /* remarkably, without this inhibition, */                               \
      /* the _Pragma()s make the declarations warn. */                         \
    PRAGMA_GCC("GCC diagnostic ignored \"-Wdeclaration-after-statement\"")     \
      /* inhibit "ISO C forbids conversion of function pointer */              \
      /* to object pointer type [-Werror=pedantic]" */                         \
    PRAGMA_GCC("GCC diagnostic ignored \"-Wpedantic\"")                        \
    void* _x = (void*)(x);                                                     \
    void* _y = (void*)(y);                                                     \
    Assert(_x op _y, ("%s " #op " %s", #x, #y), ("%p " #er " %p", _x, _y));    \
    PRAGMA_GCC_DIAG_POP;                                                       \
} while(0)

#define AssertPtrEq(x, y) AssertPtr(x, y, ==, !=)
#define AssertPtrNE(x, y) AssertPtr(x, y, !=, ==)
#define AssertPtrGT(x, y) AssertPtr(x, y,  >, <=)
#define AssertPtrLT(x, y) AssertPtr(x, y,  <, >=)
#define AssertPtrGE(x, y) AssertPtr(x, y, >=,  <)
#define AssertPtrLE(x, y) AssertPtr(x, y, <=,  >)

#define ES_ERROR(...) do { \
    fprintf(stderr, __VA_ARGS__); \
    serverArgs->return_code = ret; \
    WOLFSSL_RETURN_FROM_THREAD(0); \
} while(0)

#define EXAMPLE_KEYLOAD_BUFFER_SZ 1200

#ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP256
    #define ECC_PATH "./keys/server-key-ecc.der"
#elif !defined(WOLFSSH_NO_ECDSA_SHA2_NISTP384)
    #define ECC_PATH "./keys/server-key-ecc-384.der"
#else
    #define ECC_PATH "./keys/server-key-ecc-521.der"
#endif

#if !defined(NO_WOLFSSH_SERVER) && !defined(NO_WOLFSSH_CLIENT) && \
    !defined(SINGLE_THREADED) && !defined(WOLFSSH_TEST_BLOCK)

static INLINE void SignalTcpReady(tcp_ready* ready, word16 port)
{
    pthread_mutex_lock(&ready->mutex);
    ready->ready = 1;
    ready->port = port;
    pthread_cond_signal(&ready->cond);
    pthread_mutex_unlock(&ready->mutex);
}

#ifndef NO_FILESYSTEM
static int load_file(const char* fileName, byte* buf, word32* bufSz)
{
    WFILE* file;
    word32 fileSz;
    word32 readSz;
    long tmpSz;

    if (fileName == NULL) return 0;

    if (WFOPEN(NULL, &file, fileName, "rb") != 0)
        return 0;
    if (!WFSEEK_SUCCESS(WFSEEK(NULL, file, 0, WSEEK_END))) {
        WFCLOSE(NULL, file);
        return 0;
    }
    tmpSz = WFTELL(NULL, file);
    if (tmpSz < 0) {
        WFCLOSE(NULL, file);
        return 0;
    }
    fileSz = (word32)tmpSz;
    WREWIND(NULL, file);

    if (buf == NULL || fileSz > *bufSz) {
        *bufSz = fileSz;
        WFCLOSE(NULL, file);
        return 0;
    }

    readSz = (word32)WFREAD(NULL, buf, 1, fileSz, file);
    WFCLOSE(NULL, file);

    if (readSz < fileSz) {
        fileSz = 0;
    }

    return fileSz;
}
#endif /* NO_FILESYSTEM */

static int load_key(byte isEcc, byte* buf, word32 bufSz)
{
    word32 sz = 0;

#if defined(WOLFSSH_NO_RSA) && defined(WOLFSSH_NO_ECDSA) && \
    !defined(WOLFSSH_NO_ED25519)
    /* Neither key this picks between is compiled in; Ed25519 is what is
     * left, and the server threads need some host key to offer. */
    (void)isEcc;
#ifndef NO_FILESYSTEM
    sz = load_file("./keys/server-key-ed25519.der", buf, &bufSz);
#else
    if ((word32)sizeof_ed25519_key_der_ssh > bufSz) {
        return 0;
    }
    WMEMCPY(buf, ed25519_key_der_ssh, sizeof_ed25519_key_der_ssh);
    sz = (word32)sizeof_ed25519_key_der_ssh;
#endif
#elif !defined(NO_FILESYSTEM)
    const char* bufName;
    bufName = isEcc ? ECC_PATH : "./keys/server-key-rsa.der";
    sz = load_file(bufName, buf, &bufSz);
#else
    /* using buffers instead */
    if (isEcc) {
        if ((word32)sizeof_ecc_key_der_256_ssh > bufSz) {
            return 0;
        }
        WMEMCPY(buf, ecc_key_der_256_ssh, sizeof_ecc_key_der_256_ssh);
        sz = sizeof_ecc_key_der_256_ssh;
    }
    else {
        if ((word32)sizeof_rsa_key_der_2048_ssh > bufSz) {
            return 0;
        }
        WMEMCPY(buf, (byte*)rsa_key_der_2048_ssh, sizeof_rsa_key_der_2048_ssh);
        sz = sizeof_rsa_key_der_2048_ssh;
    }
#endif

    return sz;
}
#endif /* !NO_WOLFSSH_SERVER && !NO_WOLFSSH_CLIENT && !SINGLE_THREADED && !WOLFSSH_TEST_BLOCK */

/* =========================================================
 * Public-key auth integration test helpers (issue 2483)
 * ========================================================= */

 #if !defined(NO_WOLFSSH_SERVER) && !defined(NO_WOLFSSH_CLIENT) && \
    !defined(SINGLE_THREADED) && !defined(WOLFSSH_TEST_BLOCK) && \
    !defined(NO_SHA256)
/* Hansel's RSA keypair (ASN.1 DER private key, OpenSSH text public key).
 * Copied from examples/client/common.c so this test file is self-contained. */
#ifndef WOLFSSH_NO_RSA
static const char* hanselPublicRsa =
    "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC9P3ZFowOsONXHD5MwWiCciXytBRZGho"
    "MNiisWSgUs5HdHcACuHYPi2W6Z1PBFmBWT9odOrGRjoZXJfDDoPi+j8SSfDGsc/hsCmc3G"
    "p2yEhUZUEkDhtOXyqjns1ickC9Gh4u80aSVtwHRnJZh9xPhSq5tLOhId4eP61s+a5pwjTj"
    "nEhBaIPUJO2C/M0pFnnbZxKgJlX7t1Doy7h5eXxviymOIvaCZKU+x5OopfzM/wFkey0EPW"
    "NmzI5y/+pzU5afsdeEWdiQDIQc80H6Pz8fsoFPvYSG+s4/wz0duu7yeeV1Ypoho65Zr+pE"
    "nIf7dO0B8EblgWt+ud+JI8wrAhfE4x hansel";
static const byte hanselPrivateRsa[] = {
  0x30, 0x82, 0x04, 0xa3, 0x02, 0x01, 0x00, 0x02, 0x82, 0x01, 0x01, 0x00,
  0xbd, 0x3f, 0x76, 0x45, 0xa3, 0x03, 0xac, 0x38, 0xd5, 0xc7, 0x0f, 0x93,
  0x30, 0x5a, 0x20, 0x9c, 0x89, 0x7c, 0xad, 0x05, 0x16, 0x46, 0x86, 0x83,
  0x0d, 0x8a, 0x2b, 0x16, 0x4a, 0x05, 0x2c, 0xe4, 0x77, 0x47, 0x70, 0x00,
  0xae, 0x1d, 0x83, 0xe2, 0xd9, 0x6e, 0x99, 0xd4, 0xf0, 0x45, 0x98, 0x15,
  0x93, 0xf6, 0x87, 0x4e, 0xac, 0x64, 0x63, 0xa1, 0x95, 0xc9, 0x7c, 0x30,
  0xe8, 0x3e, 0x2f, 0xa3, 0xf1, 0x24, 0x9f, 0x0c, 0x6b, 0x1c, 0xfe, 0x1b,
  0x02, 0x99, 0xcd, 0xc6, 0xa7, 0x6c, 0x84, 0x85, 0x46, 0x54, 0x12, 0x40,
  0xe1, 0xb4, 0xe5, 0xf2, 0xaa, 0x39, 0xec, 0xd6, 0x27, 0x24, 0x0b, 0xd1,
  0xa1, 0xe2, 0xef, 0x34, 0x69, 0x25, 0x6d, 0xc0, 0x74, 0x67, 0x25, 0x98,
  0x7d, 0xc4, 0xf8, 0x52, 0xab, 0x9b, 0x4b, 0x3a, 0x12, 0x1d, 0xe1, 0xe3,
  0xfa, 0xd6, 0xcf, 0x9a, 0xe6, 0x9c, 0x23, 0x4e, 0x39, 0xc4, 0x84, 0x16,
  0x88, 0x3d, 0x42, 0x4e, 0xd8, 0x2f, 0xcc, 0xd2, 0x91, 0x67, 0x9d, 0xb6,
  0x71, 0x2a, 0x02, 0x65, 0x5f, 0xbb, 0x75, 0x0e, 0x8c, 0xbb, 0x87, 0x97,
  0x97, 0xc6, 0xf8, 0xb2, 0x98, 0xe2, 0x2f, 0x68, 0x26, 0x4a, 0x53, 0xec,
  0x79, 0x3a, 0x8a, 0x5f, 0xcc, 0xcf, 0xf0, 0x16, 0x47, 0xb2, 0xd0, 0x43,
  0xd6, 0x36, 0x6c, 0xc8, 0xe7, 0x2f, 0xfe, 0xa7, 0x35, 0x39, 0x69, 0xfb,
  0x1d, 0x78, 0x45, 0x9d, 0x89, 0x00, 0xc8, 0x41, 0xcf, 0x34, 0x1f, 0xa3,
  0xf3, 0xf1, 0xfb, 0x28, 0x14, 0xfb, 0xd8, 0x48, 0x6f, 0xac, 0xe3, 0xfc,
  0x33, 0xd1, 0xdb, 0xae, 0xef, 0x27, 0x9e, 0x57, 0x56, 0x29, 0xa2, 0x1a,
  0x3a, 0xe5, 0x9a, 0xfe, 0xa4, 0x49, 0xc8, 0x7f, 0xb7, 0x4e, 0xd0, 0x1f,
  0x04, 0x6e, 0x58, 0x16, 0xb7, 0xeb, 0x9d, 0xf8, 0x92, 0x3c, 0xc2, 0xb0,
  0x21, 0x7c, 0x4e, 0x31, 0x02, 0x03, 0x01, 0x00, 0x01, 0x02, 0x82, 0x01,
  0x01, 0x00, 0x8d, 0xa4, 0x61, 0x06, 0x2f, 0xc3, 0x40, 0xf4, 0x6c, 0xf4,
  0x87, 0x30, 0xb8, 0x00, 0xcc, 0xe5, 0xbc, 0x75, 0x87, 0x1e, 0x06, 0x95,
  0x14, 0x7a, 0x23, 0xf9, 0x24, 0xd4, 0x92, 0xe4, 0x1a, 0xbc, 0x88, 0x95,
  0xfc, 0x3b, 0x56, 0x16, 0x1b, 0x2e, 0xff, 0x64, 0x2b, 0x58, 0xd7, 0xd8,
  0x8e, 0xc2, 0x9f, 0xb2, 0xe5, 0x84, 0xb9, 0xbc, 0x8d, 0x61, 0x54, 0x35,
  0xb0, 0x70, 0xfe, 0x72, 0x04, 0xc0, 0x24, 0x6d, 0x2f, 0x69, 0x61, 0x06,
  0x1b, 0x1d, 0xe6, 0x2d, 0x6d, 0x79, 0x60, 0xb7, 0xf4, 0xdb, 0xb7, 0x4e,
  0x97, 0x36, 0xde, 0x77, 0xc1, 0x9f, 0x85, 0x4e, 0xc3, 0x77, 0x69, 0x66,
  0x2e, 0x3e, 0x61, 0x76, 0xf3, 0x67, 0xfb, 0xc6, 0x9a, 0xc5, 0x6f, 0x99,
  0xff, 0xe6, 0x89, 0x43, 0x92, 0x44, 0x75, 0xd2, 0x4e, 0x54, 0x91, 0x58,
  0xb2, 0x48, 0x2a, 0xe6, 0xfa, 0x0d, 0x4a, 0xca, 0xd4, 0x14, 0x9e, 0xf6,
  0x27, 0x67, 0xb7, 0x25, 0x7a, 0x43, 0xbb, 0x2b, 0x67, 0xd1, 0xfe, 0xd1,
  0x68, 0x23, 0x06, 0x30, 0x7c, 0xbf, 0x60, 0x49, 0xde, 0xcc, 0x7e, 0x26,
  0x5a, 0x3b, 0xfe, 0xa6, 0xa6, 0xe7, 0xa8, 0xdd, 0xac, 0xb9, 0xaf, 0x82,
  0x9a, 0x3a, 0x41, 0x7e, 0x61, 0x21, 0x37, 0xa3, 0x08, 0xe4, 0xc4, 0xbc,
  0x11, 0xf5, 0x3b, 0x8e, 0x4d, 0x51, 0xf3, 0xbd, 0xda, 0xba, 0xb2, 0xc5,
  0xee, 0xfb, 0xcf, 0xdf, 0x83, 0xa1, 0x82, 0x01, 0xe1, 0x51, 0x9d, 0x07,
  0x5a, 0x5d, 0xd8, 0xc7, 0x5b, 0x3f, 0x97, 0x13, 0x6a, 0x4d, 0x1e, 0x8d,
  0x39, 0xac, 0x40, 0x95, 0x82, 0x6c, 0xa2, 0xa1, 0xcc, 0x8a, 0x9b, 0x21,
  0x32, 0x3a, 0x58, 0xcc, 0xe7, 0x2d, 0x1a, 0x79, 0xa4, 0x31, 0x50, 0xb1,
  0x4b, 0x76, 0x23, 0x1b, 0xb3, 0x40, 0x3d, 0x3d, 0x72, 0x72, 0x32, 0xec,
  0x5f, 0x38, 0xb5, 0x8d, 0xb2, 0x8d, 0x02, 0x81, 0x81, 0x00, 0xed, 0x5a,
  0x7e, 0x8e, 0xa1, 0x62, 0x7d, 0x26, 0x5c, 0x78, 0xc4, 0x87, 0x71, 0xc9,
  0x41, 0x57, 0x77, 0x94, 0x93, 0x93, 0x26, 0x78, 0xc8, 0xa3, 0x15, 0xbd,
  0x59, 0xcb, 0x1b, 0xb4, 0xb2, 0x6b, 0x0f, 0xe7, 0x80, 0xf2, 0xfa, 0xfc,
  0x8e, 0x32, 0xa9, 0x1b, 0x1e, 0x7f, 0xe1, 0x26, 0xef, 0x00, 0x25, 0xd8,
  0xdd, 0xc9, 0x1a, 0x23, 0x00, 0x26, 0x3b, 0x46, 0x23, 0xc0, 0x50, 0xe7,
  0xce, 0x62, 0xb2, 0x36, 0xb2, 0x98, 0x09, 0x16, 0x34, 0x18, 0x9e, 0x46,
  0xbc, 0xaf, 0x2c, 0x28, 0x94, 0x2f, 0xe0, 0x5d, 0xc9, 0xb2, 0xc8, 0xfb,
  0x5d, 0x13, 0xd5, 0x36, 0xaa, 0x15, 0x0f, 0x89, 0xa5, 0x16, 0x59, 0x5d,
  0x22, 0x74, 0xa4, 0x47, 0x5d, 0xfa, 0xfb, 0x0c, 0x5e, 0x80, 0xbf, 0x0f,
  0xc2, 0x9c, 0x95, 0x0f, 0xe7, 0xaa, 0x7f, 0x16, 0x1b, 0xd4, 0xdb, 0x38,
  0x7d, 0x58, 0x2e, 0x57, 0x78, 0x2f, 0x02, 0x81, 0x81, 0x00, 0xcc, 0x1d,
  0x7f, 0x74, 0x36, 0x6d, 0xb4, 0x92, 0x25, 0x62, 0xc5, 0x50, 0xb0, 0x5c,
  0xa1, 0xda, 0xf3, 0xb2, 0xfd, 0x1e, 0x98, 0x0d, 0x8b, 0x05, 0x69, 0x60,
  0x8e, 0x5e, 0xd2, 0x89, 0x90, 0x4a, 0x0d, 0x46, 0x7e, 0xe2, 0x54, 0x69,
  0xae, 0x16, 0xe6, 0xcb, 0xd5, 0xbd, 0x7b, 0x30, 0x2b, 0x7b, 0x5c, 0xee,
  0x93, 0x12, 0xcf, 0x63, 0x89, 0x9c, 0x3d, 0xc8, 0x2d, 0xe4, 0x7a, 0x61,
  0x09, 0x5e, 0x80, 0xfb, 0x3c, 0x03, 0xb3, 0x73, 0xd6, 0x98, 0xd0, 0x84,
  0x0c, 0x59, 0x9f, 0x4e, 0x80, 0xf3, 0x46, 0xed, 0x03, 0x9d, 0xd5, 0xdc,
  0x8b, 0xe7, 0xb1, 0xe8, 0xaa, 0x57, 0xdc, 0xd1, 0x41, 0x55, 0x07, 0xc7,
  0xdf, 0x67, 0x3c, 0x72, 0x78, 0xb0, 0x60, 0x8f, 0x85, 0xa1, 0x90, 0x99,
  0x0c, 0xa5, 0x67, 0xab, 0xf0, 0xb6, 0x74, 0x90, 0x03, 0x55, 0x7b, 0x5e,
  0xcc, 0xc5, 0xbf, 0xde, 0xa7, 0x9f, 0x02, 0x81, 0x80, 0x40, 0x81, 0x6e,
  0x91, 0xae, 0xd4, 0x88, 0x74, 0xab, 0x7e, 0xfa, 0xd2, 0x60, 0x9f, 0x34,
  0x8d, 0xe3, 0xe6, 0xd2, 0x30, 0x94, 0xad, 0x10, 0xc2, 0x19, 0xbf, 0x6b,
  0x2e, 0xe2, 0xe9, 0xb9, 0xef, 0x94, 0xd3, 0xf2, 0xdc, 0x96, 0x4f, 0x9b,
  0x09, 0xb3, 0xa1, 0xb6, 0x29, 0x44, 0xf4, 0x82, 0xd1, 0xc4, 0x77, 0x6a,
  0xd7, 0x23, 0xae, 0x4d, 0x75, 0x16, 0x78, 0xda, 0x70, 0x82, 0xcc, 0x6c,
  0xef, 0xaf, 0xc5, 0x63, 0xc6, 0x23, 0xfa, 0x0f, 0xd0, 0x7c, 0xfb, 0x76,
  0x7e, 0x18, 0xff, 0x32, 0x3e, 0xcc, 0xb8, 0x50, 0x7f, 0xb1, 0x55, 0x77,
  0x17, 0x53, 0xc3, 0xd6, 0x77, 0x80, 0xd0, 0x84, 0xb8, 0x4d, 0x33, 0x1d,
  0x91, 0x1b, 0xb0, 0x75, 0x9f, 0x27, 0x29, 0x56, 0x69, 0xa1, 0x03, 0x54,
  0x7d, 0x9f, 0x99, 0x41, 0xf9, 0xb9, 0x2e, 0x36, 0x04, 0x24, 0x4b, 0xf6,
  0xec, 0xc7, 0x33, 0x68, 0x6b, 0x02, 0x81, 0x80, 0x60, 0x35, 0xcb, 0x3c,
  0xd0, 0xe6, 0xf7, 0x05, 0x28, 0x20, 0x1d, 0x57, 0x82, 0x39, 0xb7, 0x85,
  0x07, 0xf7, 0xa7, 0x3d, 0xc3, 0x78, 0x26, 0xbe, 0x3f, 0x44, 0x66, 0xf7,
  0x25, 0x0f, 0xf8, 0x76, 0x1f, 0x39, 0xca, 0x57, 0x0e, 0x68, 0xdd, 0xc9,
  0x27, 0xb2, 0x8e, 0xa6, 0x08, 0xa9, 0xd4, 0xe5, 0x0a, 0x11, 0xde, 0x3b,
  0x30, 0x8b, 0xff, 0x72, 0x28, 0xe0, 0xf1, 0x58, 0xcf, 0xa2, 0x6b, 0x93,
  0x23, 0x02, 0xc8, 0xf0, 0x09, 0xa7, 0x21, 0x50, 0xd8, 0x80, 0x55, 0x7d,
  0xed, 0x0c, 0x48, 0xd5, 0xe2, 0xe9, 0x97, 0x19, 0xcf, 0x93, 0x6c, 0x52,
  0xa2, 0xd6, 0x43, 0x6c, 0xb4, 0xc5, 0xe1, 0xa0, 0x9d, 0xd1, 0x45, 0x69,
  0x58, 0xe1, 0xb0, 0x27, 0x9a, 0xec, 0x2b, 0x95, 0xd3, 0x1d, 0x81, 0x0b,
  0x7a, 0x09, 0x5e, 0xa5, 0xf1, 0xdd, 0x6b, 0xe4, 0xe0, 0x08, 0xf8, 0x46,
  0x81, 0xc1, 0x06, 0x8b, 0x02, 0x81, 0x80, 0x00, 0xf6, 0xf2, 0xeb, 0x25,
  0xba, 0x78, 0x04, 0xad, 0x0e, 0x0d, 0x2e, 0xa7, 0x69, 0xd6, 0x57, 0xe6,
  0x36, 0x32, 0x50, 0xd2, 0xf2, 0xeb, 0xad, 0x31, 0x46, 0x65, 0xc0, 0x07,
  0x97, 0x83, 0x6c, 0x66, 0x27, 0x3e, 0x94, 0x2c, 0x05, 0x01, 0x5f, 0x5c,
  0xe0, 0x31, 0x30, 0xec, 0x61, 0xd2, 0x74, 0x35, 0xb7, 0x9f, 0x38, 0xe7,
  0x8e, 0x67, 0xb1, 0x50, 0x08, 0x68, 0xce, 0xcf, 0xd8, 0xee, 0x88, 0xfd,
  0x5d, 0xc4, 0xcd, 0xe2, 0x86, 0x3d, 0x4a, 0x0e, 0x04, 0x7f, 0xee, 0x8a,
  0xe8, 0x9b, 0x16, 0xa1, 0xfc, 0x09, 0x82, 0xe2, 0x62, 0x03, 0x3c, 0xe8,
  0x25, 0x7f, 0x3c, 0x9a, 0xaa, 0x83, 0xf8, 0xd8, 0x93, 0xd1, 0x54, 0xf9,
  0xce, 0xb4, 0xfa, 0x35, 0x36, 0xcc, 0x18, 0x54, 0xaa, 0xf2, 0x90, 0xb7,
  0x7c, 0x97, 0x0b, 0x27, 0x2f, 0xae, 0xfc, 0xc3, 0x93, 0xaf, 0x1a, 0x75,
  0xec, 0x18, 0xdb
};
static const unsigned int hanselPrivateRsaSz = (unsigned int)sizeof(hanselPrivateRsa);
#endif /* WOLFSSH_NO_RSA */

/* Hansel's ECC keypair */
#ifndef WOLFSSH_NO_ECDSA
#ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP256
static const char* hanselPublicEcc =
    "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAA"
    "BBBNkI5JTP6D0lF42tbxX19cE87hztUS6FSDoGvPfiU0CgeNSbI+aFdKIzTP5CQEJSvm25"
    "qUzgDtH7oyaQROUnNvk= hansel";
static const byte hanselPrivateEcc[] = {
  0x30, 0x77, 0x02, 0x01, 0x01, 0x04, 0x20, 0x03, 0x6e, 0x17, 0xd3, 0xb9,
  0xb8, 0xab, 0xc8, 0xf9, 0x1f, 0xf1, 0x2d, 0x44, 0x4c, 0x3b, 0x12, 0xb1,
  0xa4, 0x77, 0xd8, 0xed, 0x0e, 0x6a, 0xbe, 0x60, 0xc2, 0xf6, 0x8b, 0xe7,
  0xd3, 0x87, 0x83, 0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d,
  0x03, 0x01, 0x07, 0xa1, 0x44, 0x03, 0x42, 0x00, 0x04, 0xd9, 0x08, 0xe4,
  0x94, 0xcf, 0xe8, 0x3d, 0x25, 0x17, 0x8d, 0xad, 0x6f, 0x15, 0xf5, 0xf5,
  0xc1, 0x3c, 0xee, 0x1c, 0xed, 0x51, 0x2e, 0x85, 0x48, 0x3a, 0x06, 0xbc,
  0xf7, 0xe2, 0x53, 0x40, 0xa0, 0x78, 0xd4, 0x9b, 0x23, 0xe6, 0x85, 0x74,
  0xa2, 0x33, 0x4c, 0xfe, 0x42, 0x40, 0x42, 0x52, 0xbe, 0x6d, 0xb9, 0xa9,
  0x4c, 0xe0, 0x0e, 0xd1, 0xfb, 0xa3, 0x26, 0x90, 0x44, 0xe5, 0x27, 0x36,
  0xf9
};
static const unsigned int hanselPrivateEccSz = (unsigned int)sizeof(hanselPrivateEcc);
#elif !defined(WOLFSSH_NO_ECDSA_SHA2_NISTP384)
static const char* hanselPublicEcc =
    "ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAA"
    "BhBCvZiZ6i2Izx0FW8/Xug7zwsahoEcqMEjlIPFNwRo385HpRw0mxtbV1zZYnhtE63"
    "GvAWGgrhD5WuTRHDB1x0jpIcc3XbaHj4opHhPc4bikpyzL10w0tDo/RMxebqSW5Rwg== hansel";
static const byte hanselPrivateEcc[] = {
  0x30, 0x81, 0xa4, 0x02, 0x01, 0x01, 0x04, 0x30, 0x5a, 0xc6, 0xae, 0x91,
  0x10, 0x20, 0xea, 0x76, 0x7f, 0x84, 0x3f, 0xa1, 0x64, 0xa1, 0xab, 0x0b,
  0xd1, 0xc9, 0xc1, 0xb3, 0x87, 0x3f, 0x7b, 0xe9, 0xde, 0xbe, 0xe5, 0xb3,
  0x21, 0xe9, 0x51, 0xea, 0xd0, 0x06, 0x0c, 0xbd, 0x60, 0x52, 0xdf, 0x53,
  0x62, 0x42, 0xb8, 0x9d, 0x56, 0xb7, 0xc2, 0xb5, 0xa0, 0x07, 0x06, 0x05,
  0x2b, 0x81, 0x04, 0x00, 0x22, 0xa1, 0x64, 0x03, 0x62, 0x00, 0x04, 0x2b,
  0xd9, 0x89, 0x9e, 0xa2, 0xd8, 0x8c, 0xf1, 0xd0, 0x55, 0xbc, 0xfd, 0x7b,
  0xa0, 0xef, 0x3c, 0x2c, 0x6a, 0x1a, 0x04, 0x72, 0xa3, 0x04, 0x8e, 0x52,
  0x0f, 0x14, 0xdc, 0x11, 0xa3, 0x7f, 0x39, 0x1e, 0x94, 0x70, 0xd2, 0x6c,
  0x6d, 0x6d, 0x5d, 0x73, 0x65, 0x89, 0xe1, 0xb4, 0x4e, 0xb7, 0x1a, 0xf0,
  0x16, 0x1a, 0x0a, 0xe1, 0x0f, 0x95, 0xae, 0x4d, 0x11, 0xc3, 0x07, 0x5c,
  0x74, 0x8e, 0x92, 0x1c, 0x73, 0x75, 0xdb, 0x68, 0x78, 0xf8, 0xa2, 0x91,
  0xe1, 0x3d, 0xce, 0x1b, 0x8a, 0x4a, 0x72, 0xcc, 0xbd, 0x74, 0xc3, 0x4b,
  0x43, 0xa3, 0xf4, 0x4c, 0xc5, 0xe6, 0xea, 0x49, 0x6e, 0x51, 0xc2
};
static const unsigned int hanselPrivateEccSz = (unsigned int)sizeof(hanselPrivateEcc);
#elif !defined(WOLFSSH_NO_ECDSA_SHA2_NISTP521)
static const char* hanselPublicEcc =
    "ecdsa-sha2-nistp521 AAAAE2VjZHNhLXNoYTItbmlzdHA1MjEAAAAIbmlzdHA1MjEAAA"
    "CFBAET/BOzBb9Jx9b52VIHFP4g/uk5KceDpz2M+/Ln9WiDjsMfb4NgNCAB+EMNJUX/TNBL"
    "FFmqr7c6+zUH+QAo2qstvQDsReyFkETRB2vZD//nCZfcAe0RMtKZmgtQLKXzSlimUjXBM4"
    "/zE5lwE05aXADp88h8nuaT/X4bll9cWJlH0fUykA== hansel";
static const byte hanselPrivateEcc[] = {
  0x30, 0x81, 0xdc, 0x02, 0x01, 0x01, 0x04, 0x42, 0x01, 0x79, 0x40, 0xb8,
  0x33, 0xe5, 0x53, 0x5b, 0x9e, 0xfd, 0xed, 0xbe, 0x7c, 0x68, 0xe4, 0xb6,
  0xc3, 0x50, 0x00, 0x0d, 0x39, 0x64, 0x05, 0xf6, 0x5a, 0x5d, 0x41, 0xab,
  0xb3, 0xd9, 0xa7, 0xcb, 0x1c, 0x7d, 0x34, 0x46, 0x5c, 0x2d, 0x56, 0x26,
  0xa0, 0x6a, 0xc7, 0x3d, 0x4f, 0x78, 0x58, 0x14, 0x66, 0x6c, 0xfc, 0x86,
  0x3c, 0x8b, 0x5b, 0x54, 0x29, 0x89, 0x93, 0x48, 0xd9, 0x54, 0x8b, 0xbe,
  0x9d, 0x91, 0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23, 0xa1,
  0x81, 0x89, 0x03, 0x81, 0x86, 0x00, 0x04, 0x01, 0x13, 0xfc, 0x13, 0xb3,
  0x05, 0xbf, 0x49, 0xc7, 0xd6, 0xf9, 0xd9, 0x52, 0x07, 0x14, 0xfe, 0x20,
  0xfe, 0xe9, 0x39, 0x29, 0xc7, 0x83, 0xa7, 0x3d, 0x8c, 0xfb, 0xf2, 0xe7,
  0xf5, 0x68, 0x83, 0x8e, 0xc3, 0x1f, 0x6f, 0x83, 0x60, 0x34, 0x20, 0x01,
  0xf8, 0x43, 0x0d, 0x25, 0x45, 0xff, 0x4c, 0xd0, 0x4b, 0x14, 0x59, 0xaa,
  0xaf, 0xb7, 0x3a, 0xfb, 0x35, 0x07, 0xf9, 0x00, 0x28, 0xda, 0xab, 0x2d,
  0xbd, 0x00, 0xec, 0x45, 0xec, 0x85, 0x90, 0x44, 0xd1, 0x07, 0x6b, 0xd9,
  0x0f, 0xff, 0xe7, 0x09, 0x97, 0xdc, 0x01, 0xed, 0x11, 0x32, 0xd2, 0x99,
  0x9a, 0x0b, 0x50, 0x2c, 0xa5, 0xf3, 0x4a, 0x58, 0xa6, 0x52, 0x35, 0xc1,
  0x33, 0x8f, 0xf3, 0x13, 0x99, 0x70, 0x13, 0x4e, 0x5a, 0x5c, 0x00, 0xe9,
  0xf3, 0xc8, 0x7c, 0x9e, 0xe6, 0x93, 0xfd, 0x7e, 0x1b, 0x96, 0x5f, 0x5c,
  0x58, 0x99, 0x47, 0xd1, 0xf5, 0x32, 0x90
};
static const unsigned int hanselPrivateEccSz = (unsigned int)sizeof(hanselPrivateEcc);
#else
    #error "Enable nistp256, nistp384, nistp521, or disable ECC."
#endif
#endif /* WOLFSSH_NO_ECDSA */

#if !defined(WOLFSSH_NO_ED25519) && defined(HAVE_ED25519) && \
    defined(HAVE_ED25519_MAKE_KEY) && defined(HAVE_ED25519_KEY_EXPORT)
static const char* hanselPublicEd25519 =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHTSoBZIJBO2V0Jb2OWyMWNbkD"
    "d6ReDfKxnrAPlbPuCe hansel";
/* PKCS#8 Ed25519 private key with no public key attribute, the pair to
 * hanselPublicEd25519. */
static const byte hanselPrivateEd25519[] = {
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70,
  0x04, 0x22, 0x04, 0x20, 0x28, 0xc6, 0xe9, 0xd8, 0x37, 0x4d, 0x0c, 0x52,
  0x7e, 0x5f, 0xb3, 0x4c, 0x81, 0xe8, 0x68, 0xee, 0xc9, 0x7c, 0xad, 0x00,
  0xad, 0xa0, 0xe3, 0xe2, 0x13, 0x06, 0x55, 0xf1, 0x17, 0xf1, 0x0a, 0xf0
};
static const unsigned int hanselPrivateEd25519Sz =
        (unsigned int)sizeof(hanselPrivateEd25519);
#endif /* !WOLFSSH_NO_ED25519 && HAVE_ED25519_MAKE_KEY */

/* Server context: SHA256 hash of the authorized key/cert, and optional CA
 * cert for cert-based auth (NULL/0 for plain pubkey tests). */
typedef struct PubkeyServerCtx {
    byte        hash[WC_SHA256_DIGEST_SIZE];
    const byte* caCert;
    word32      caCertSz;
} PubkeyServerCtx;

/* Client context: key material to present during authentication */
typedef struct PubkeyClientCtx {
    const byte* publicKeyType;
    word32      publicKeyTypeSz;
    const byte* publicKey;
    word32      publicKeySz;
    const byte* privateKey;
    word32      privateKeySz;
} PubkeyClientCtx;

/* Server userAuth callback for pubkey tests: accept only the pre-authorised key */
static int serverPubkeyUserAuth(byte authType, WS_UserAuthData* authData,
                                void* ctx)
{
    byte hash[WC_SHA256_DIGEST_SIZE];
    PubkeyServerCtx* sCtx = (PubkeyServerCtx*)ctx;

    if (authType != WOLFSSH_USERAUTH_PUBLICKEY || sCtx == NULL)
        return WOLFSSH_USERAUTH_FAILURE;

    if (wc_Sha256Hash(authData->sf.publicKey.publicKey,
                      authData->sf.publicKey.publicKeySz, hash) != 0)
        return WOLFSSH_USERAUTH_FAILURE;

    if (WMEMCMP(hash, sCtx->hash, WC_SHA256_DIGEST_SIZE) == 0)
        return WOLFSSH_USERAUTH_SUCCESS;
    return WOLFSSH_USERAUTH_INVALID_PUBLICKEY;
}

/* Client userAuth callback for pubkey tests: supply key material from context */
static int clientPubkeyUserAuth(byte authType, WS_UserAuthData* authData,
                                void* ctx)
{
    PubkeyClientCtx* cCtx = (PubkeyClientCtx*)ctx;

    if (authType != WOLFSSH_USERAUTH_PUBLICKEY || cCtx == NULL)
        return WOLFSSH_USERAUTH_INVALID_AUTHTYPE;

    authData->sf.publicKey.publicKeyType   = cCtx->publicKeyType;
    authData->sf.publicKey.publicKeyTypeSz = cCtx->publicKeyTypeSz;
    authData->sf.publicKey.publicKey       = cCtx->publicKey;
    authData->sf.publicKey.publicKeySz     = cCtx->publicKeySz;
    authData->sf.publicKey.privateKey      = cCtx->privateKey;
    authData->sf.publicKey.privateKeySz    = cCtx->privateKeySz;
    return WOLFSSH_USERAUTH_SUCCESS;
}


/* Server thread used by pubkey auth tests */
static THREAD_RETURN WOLFSSH_THREAD pubkey_server_thread(void* args)
{
    thread_args* serverArgs = (thread_args*)args;
    int ret = WS_SUCCESS;
    word16 port = 0;
    WOLFSSH_CTX* ctx = NULL;
    WOLFSSH* ssh = NULL;
    byte buf[EXAMPLE_KEYLOAD_BUFFER_SZ];
    word32 bufSz;
    WS_SOCKET_T listenFd = WOLFSSH_SOCKET_INVALID;
    WS_SOCKET_T clientFd = WOLFSSH_SOCKET_INVALID;
    SOCKADDR_IN_T clientAddr;
    socklen_t clientAddrSz = sizeof(clientAddr);

    serverArgs->return_code = EXIT_SUCCESS;

    tcp_listen(&listenFd, &port, 1);
    SignalTcpReady(serverArgs->signal, port);

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    if (ctx == NULL) {
        serverArgs->return_code = WS_MEMORY_E;
        goto cleanup;
    }

    wolfSSH_SetUserAuth(ctx, serverArgs->userAuth);

#ifdef WOLFSSH_CERTS
    if (serverArgs->caCert != NULL) {
        ret = wolfSSH_CTX_AddRootCert_buffer(ctx, serverArgs->caCert,
                                             serverArgs->caCertSz,
                                             WOLFSSH_FORMAT_ASN1);
        if (ret != WS_SUCCESS) {
            serverArgs->return_code = WS_BAD_FILE_E;
            goto cleanup;
        }
    }
#endif /* WOLFSSH_CERTS */

    ssh = wolfSSH_new(ctx);
    if (ssh == NULL) {
        serverArgs->return_code = WS_MEMORY_E;
        goto cleanup;
    }

    wolfSSH_SetUserAuthCtx(ssh, serverArgs->pubkeyServerCtx);

    /* Load host key: caller-supplied key takes priority, else ECDSA, then RSA. */
    if (serverArgs->hostKeyBuf != NULL) {
        if (wolfSSH_CTX_UsePrivateKey_buffer(ctx, serverArgs->hostKeyBuf,
                serverArgs->hostKeyBufSz, WOLFSSH_FORMAT_ASN1) < 0) {
            serverArgs->return_code = WS_BAD_FILE_E;
            goto cleanup;
        }
    }
    else {
#ifndef WOLFSSH_NO_ECDSA
        bufSz = (word32)load_key(1, buf, sizeof(buf));
#else
        bufSz = (word32)load_key(0, buf, sizeof(buf));
#endif
        if (bufSz == 0 || wolfSSH_CTX_UsePrivateKey_buffer(ctx, buf, bufSz,
                                             WOLFSSH_FORMAT_ASN1) < 0) {
            serverArgs->return_code = WS_BAD_FILE_E;
            goto cleanup;
        }
    }

#ifdef WOLFSSH_CERTS
    if (serverArgs->hostCertBuf != NULL &&
            wolfSSH_CTX_UseCert_buffer(ctx, serverArgs->hostCertBuf,
                serverArgs->hostCertBufSz, WOLFSSH_FORMAT_ASN1) < 0) {
        serverArgs->return_code = WS_BAD_FILE_E;
        goto cleanup;
    }
#endif /* WOLFSSH_CERTS */

    clientFd = accept(listenFd, (struct sockaddr*)&clientAddr, &clientAddrSz);
    if (clientFd == WOLFSSH_SOCKET_INVALID) {
        serverArgs->return_code = WS_SOCKET_ERROR_E;
        goto cleanup;
    }
    wolfSSH_set_fd(ssh, (int)clientFd);

    ret = wolfSSH_accept(ssh);
    serverArgs->return_code = ret;

cleanup:
    if (ssh != NULL && clientFd != WOLFSSH_SOCKET_INVALID)
        wolfSSH_shutdown(ssh);
    if (ssh != NULL)
        wolfSSH_free(ssh);
    if (ctx != NULL)
        wolfSSH_CTX_free(ctx);
    if (clientFd != WOLFSSH_SOCKET_INVALID)
        WCLOSESOCKET(clientFd);
    if (listenFd != WOLFSSH_SOCKET_INVALID)
        WCLOSESOCKET(listenFd);

    WOLFSSL_RETURN_FROM_THREAD(0);
}

static int AcceptAnyServerHostKey(const byte* pubKey, word32 pubKeySz,
        void* ctx)
{
    (void)pubKey;
    (void)pubKeySz;
    (void)ctx;
    return 0;
}

/* Run one pubkey auth attempt.
 * sCtx        - server context (authorised key hash)
 * cCtx        - client context (key material to present)
 * expect      - expected return value from both wolfSSH_connect() and
 *               wolfSSH_accept(): WS_SUCCESS for a valid-key test,
 *               WS_FATAL_ERROR for a reject test
 * hostKeyBuf  - server host key DER; NULL uses the default fixture key
 *               via load_key() (what every existing caller wants)
 * hostKeyBufSz - size of hostKeyBuf; ignored when hostKeyBuf is NULL
 * hostCertBuf - server host cert DER; NULL = none
 * rootCertBuf - client root CA for hostCertBuf
 * hostKeyAlgo - client host key algo list; NULL keeps the default */
static int run_pubkey_test_host(PubkeyServerCtx* sCtx, PubkeyClientCtx* cCtx,
                           int expect, const byte* hostKeyBuf,
                           word32 hostKeyBufSz, const byte* hostCertBuf,
                           word32 hostCertBufSz, const byte* rootCertBuf,
                           word32 rootCertBufSz, const char* hostKeyAlgo)
{
    thread_args serverArgs;
    tcp_ready   ready;
    THREAD_TYPE serThread;
    WOLFSSH_CTX* clientCtx = NULL;
    WOLFSSH*     clientSsh = NULL;
    SOCKET_T     sockFd    = WOLFSSH_SOCKET_INVALID;
    SOCKADDR_IN_T clientAddr;
    socklen_t clientAddrSz = sizeof(clientAddr);
    int ret;
    int clientErr = WS_SUCCESS;

    WMEMSET(&serverArgs, 0, sizeof(serverArgs));
    serverArgs.signal          = &ready;
    serverArgs.pubkeyServerCtx = sCtx;
    serverArgs.userAuth        = serverPubkeyUserAuth;
    serverArgs.caCert          = sCtx->caCert;
    serverArgs.caCertSz        = sCtx->caCertSz;
    serverArgs.hostKeyBuf      = hostKeyBuf;
    serverArgs.hostKeyBufSz    = hostKeyBufSz;
    serverArgs.hostCertBuf     = hostCertBuf;
    serverArgs.hostCertBufSz   = hostCertBufSz;
    InitTcpReady(serverArgs.signal);

    ThreadStart(pubkey_server_thread, (void*)&serverArgs, &serThread);
    WaitTcpReady(&ready);

    clientCtx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    AssertNotNull(clientCtx);
    wolfSSH_CTX_SetPublicKeyCheck(clientCtx, AcceptAnyServerHostKey);
    wolfSSH_SetUserAuth(clientCtx, clientPubkeyUserAuth);
#ifdef WOLFSSH_CERTS
    if (rootCertBuf != NULL)
        AssertIntEQ(wolfSSH_CTX_AddRootCert_buffer(clientCtx, rootCertBuf,
                rootCertBufSz, WOLFSSH_FORMAT_ASN1), WS_SUCCESS);
#else
    (void)rootCertBuf;
    (void)rootCertBufSz;
#endif
    if (hostKeyAlgo != NULL)
        AssertIntEQ(wolfSSH_CTX_SetAlgoListKey(clientCtx, hostKeyAlgo),
                WS_SUCCESS);

    clientSsh = wolfSSH_new(clientCtx);
    AssertNotNull(clientSsh);
    wolfSSH_SetUserAuthCtx(clientSsh, cCtx);
    wolfSSH_SetUsername(clientSsh, "hansel");

    build_addr(&clientAddr, (char*)wolfSshIp, ready.port);
    tcp_socket(&sockFd, ((struct sockaddr_in*)&clientAddr)->sin_family);
    AssertIntEQ(connect(sockFd, (const struct sockaddr*)&clientAddr,
                        clientAddrSz), 0);
    wolfSSH_set_fd(clientSsh, (int)sockFd);

    ret = wolfSSH_connect(clientSsh);
    AssertIntEQ(ret, expect);

    if (expect != WS_SUCCESS) {
        /* wolfSSH_connect() wraps the inner error as WS_FATAL_ERROR; verify
         * that the underlying cause is an auth or algorithm failure */
        clientErr = wolfSSH_get_error(clientSsh);
        AssertTrue(clientErr == WS_USER_AUTH_E ||
                   clientErr == WS_INVALID_ALGO_ID);
    }

    wolfSSH_shutdown(clientSsh);
    WCLOSESOCKET(sockFd);
    wolfSSH_free(clientSsh);
    wolfSSH_CTX_free(clientCtx);

    ThreadJoin(serThread);

    /* wolfSSH_accept() wraps errors the same way; assert exact expected code */
    AssertIntEQ(serverArgs.return_code, expect);

    FreeTcpReady(&ready);
    return WS_SUCCESS;
}

static int run_pubkey_test_ex(PubkeyServerCtx* sCtx, PubkeyClientCtx* cCtx,
                           int expect, const byte* hostKeyBuf,
                           word32 hostKeyBufSz)
{
    return run_pubkey_test_host(sCtx, cCtx, expect, hostKeyBuf, hostKeyBufSz,
            NULL, 0, NULL, 0, NULL);
}

/* Existing callers all want the default fixture host key, and every one of
 * them is an RSA or ECDSA test. */
#if !defined(WOLFSSH_NO_RSA) || !defined(WOLFSSH_NO_ECDSA)
static int run_pubkey_test(PubkeyServerCtx* sCtx, PubkeyClientCtx* cCtx,
                           int expect)
{
    return run_pubkey_test_ex(sCtx, cCtx, expect, NULL, 0);
}
#endif

#ifndef WOLFSSH_NO_RSA
static void test_pubkey_auth_rsa(void)
{
    PubkeyServerCtx sCtx;
    PubkeyClientCtx cCtx;
    byte  pubKeyBuf[512];
    byte* p = pubKeyBuf;
    word32 pubKeySz = sizeof(pubKeyBuf);
    const byte* pubKeyType  = NULL;
    word32      pubKeyTypeSz = 0;
    byte  privKeyBuf[1300];
    byte* privKeyPtr = privKeyBuf;
    word32 privKeySz = sizeof(privKeyBuf);
    const byte* privKeyType  = NULL;
    word32      privKeyTypeSz = 0;

    WMEMSET(&sCtx, 0, sizeof(sCtx));
    printf("Testing RSA public key authentication\n");

    /* Parse the public key from its OpenSSH text representation */
    AssertIntEQ(wolfSSH_ReadKey_buffer((const byte*)hanselPublicRsa,
            (word32)WSTRLEN(hanselPublicRsa), WOLFSSH_FORMAT_SSH,
            &p, &pubKeySz, &pubKeyType, &pubKeyTypeSz, NULL), WS_SUCCESS);

    /* Pre-compute the SHA256 hash that the server will compare against */
    AssertIntEQ(wc_Sha256Hash(pubKeyBuf, pubKeySz, sCtx.hash), 0);

    /* Parse the private key */
    AssertIntEQ(wolfSSH_ReadKey_buffer(hanselPrivateRsa, hanselPrivateRsaSz,
            WOLFSSH_FORMAT_ASN1,
            &privKeyPtr, &privKeySz, &privKeyType, &privKeyTypeSz, NULL),
            WS_SUCCESS);

    cCtx.publicKeyType   = pubKeyType;
    cCtx.publicKeyTypeSz = pubKeyTypeSz;
    cCtx.publicKey       = pubKeyBuf;
    cCtx.publicKeySz     = pubKeySz;
    cCtx.privateKey      = privKeyBuf;
    cCtx.privateKeySz    = privKeySz;

    run_pubkey_test(&sCtx, &cCtx, WS_SUCCESS);
}

/* A fresh 2048-bit RSA key whose modulus differs from hanselPublicRsa.
 * wc_RsaPrivateKeyDecode validates CRT consistency, so a byte-flip inside
 * dp/dq/qInv is rejected at parse time.  Using a completely different but
 * structurally valid key is the only reliable way to get a signature that
 * fails DoUserAuthRequestRsa without breaking key parsing.  The public key
 * presented in the auth message is still the genuine hanselPublicRsa, so
 * the server hash check passes; verification then fails because the signing
 * modulus differs from the authorized public key modulus. */
static const byte hanselPrivateRsaAlt[] = {
  0x30, 0x82, 0x04, 0xa3, 0x02, 0x01, 0x00, 0x02, 0x82, 0x01, 0x01, 0x00,
  0xb3, 0x99, 0x38, 0xcb, 0xae, 0x0c, 0x08, 0xfb, 0xc5, 0xdc, 0x0e, 0x57,
  0x59, 0xf4, 0x2c, 0x70, 0x20, 0xb3, 0xe8, 0xaf, 0x5b, 0x2e, 0x0e, 0x7f,
  0xc4, 0x96, 0x3a, 0xe2, 0x63, 0xbc, 0x04, 0x98, 0x0c, 0x03, 0xc6, 0xd3,
  0x39, 0xb4, 0xe7, 0x61, 0x17, 0x25, 0x1e, 0xfb, 0xb7, 0xdb, 0x32, 0xca,
  0x8a, 0x2c, 0xe4, 0x1e, 0x54, 0xd4, 0xf6, 0xbd, 0xd0, 0x46, 0x49, 0x13,
  0x13, 0x1b, 0x9d, 0xe2, 0x46, 0x2f, 0xb2, 0x07, 0xcd, 0x56, 0x39, 0x48,
  0x41, 0xc7, 0x81, 0x8f, 0xa1, 0xbd, 0x9c, 0x00, 0xec, 0xc0, 0xd1, 0x17,
  0xf8, 0xf7, 0x39, 0x10, 0xba, 0x7a, 0x6e, 0xb0, 0x92, 0xe3, 0x8f, 0x31,
  0xd6, 0x1b, 0x9d, 0x22, 0x0d, 0x20, 0xe1, 0x23, 0xcc, 0xdd, 0xa1, 0xd1,
  0x13, 0x55, 0x24, 0xf1, 0x87, 0xbf, 0x36, 0xa1, 0xbc, 0x09, 0x2f, 0x31,
  0x83, 0x6d, 0x9b, 0x78, 0x5c, 0x69, 0x27, 0x8f, 0x42, 0x3f, 0xe7, 0x44,
  0xa4, 0x83, 0xef, 0x5c, 0xaf, 0x59, 0x1a, 0xe5, 0xda, 0x12, 0x7e, 0x15,
  0xa8, 0xad, 0x27, 0x20, 0xc2, 0xfd, 0xd4, 0xb1, 0x53, 0x9f, 0x89, 0x20,
  0x03, 0xa9, 0x1e, 0xba, 0x1e, 0xc6, 0xb0, 0xc2, 0x61, 0x8c, 0x6b, 0x03,
  0xca, 0xfc, 0x4c, 0x41, 0x62, 0x2a, 0x27, 0x68, 0x4e, 0xe1, 0xde, 0xd0,
  0x8f, 0x81, 0xb4, 0xe0, 0xbd, 0xa1, 0x8f, 0xe0, 0x2a, 0xdb, 0xd6, 0x73,
  0x29, 0x8f, 0xe0, 0x6a, 0x59, 0x57, 0x0e, 0x80, 0x34, 0x6e, 0x3b, 0xaf,
  0xf6, 0xc7, 0x5e, 0xb2, 0xcf, 0xbb, 0x32, 0x2a, 0x74, 0x07, 0x2e, 0x27,
  0xe4, 0xf5, 0x6f, 0xdf, 0x68, 0x58, 0x5c, 0xe9, 0xac, 0x1e, 0x6f, 0x7f,
  0x63, 0x39, 0x05, 0x81, 0x81, 0x34, 0xa0, 0xff, 0x58, 0x7e, 0x45, 0x0f,
  0x2c, 0xbf, 0x8f, 0x5f, 0x8c, 0xd4, 0x1b, 0x5e, 0x7d, 0x4f, 0x7a, 0x22,
  0x62, 0x8b, 0x5c, 0xbd, 0x02, 0x03, 0x01, 0x00, 0x01, 0x02, 0x82, 0x01,
  0x00, 0x00, 0xd9, 0x68, 0xbb, 0xa5, 0x07, 0xf2, 0x89, 0xba, 0x3e, 0xb0,
  0xd7, 0xde, 0xb3, 0x1f, 0x95, 0x78, 0x8d, 0x51, 0x3c, 0x75, 0x70, 0xd1,
  0x9c, 0xee, 0xdb, 0x25, 0x01, 0x23, 0x40, 0x32, 0x0d, 0xc4, 0x01, 0x94,
  0x2a, 0x68, 0x88, 0x59, 0x28, 0xf2, 0x78, 0xf8, 0x90, 0x6f, 0x8d, 0x6e,
  0x4c, 0x27, 0x7c, 0x83, 0x74, 0xd5, 0xa9, 0x42, 0x24, 0x3b, 0xd6, 0x31,
  0x3f, 0x44, 0x8b, 0x29, 0xc9, 0xa9, 0xa0, 0xb3, 0x82, 0x83, 0x55, 0xc1,
  0xbe, 0x2f, 0xa0, 0xa4, 0x95, 0x7f, 0x30, 0x65, 0xd7, 0x8d, 0x47, 0x0c,
  0x89, 0x44, 0xc8, 0x9d, 0xb0, 0xf6, 0xdb, 0xf9, 0xf3, 0x6b, 0x33, 0x32,
  0x78, 0xa5, 0x8e, 0xd7, 0x45, 0x13, 0x73, 0x6a, 0xa6, 0xb9, 0xc9, 0x5f,
  0xb5, 0x9c, 0xe2, 0xe3, 0xe2, 0x88, 0x19, 0x4b, 0xdf, 0xbc, 0xe9, 0xc9,
  0xce, 0x0a, 0xa2, 0x28, 0x8d, 0x25, 0x40, 0x52, 0x71, 0x75, 0x73, 0x32,
  0xdf, 0x95, 0x67, 0x9e, 0x81, 0xbe, 0x6b, 0x95, 0x0e, 0xf3, 0x60, 0x2c,
  0xeb, 0x68, 0x3d, 0x68, 0x0e, 0x19, 0x50, 0xd6, 0xaf, 0xe5, 0x03, 0x5c,
  0xb0, 0xf7, 0xa9, 0xe2, 0xf9, 0x16, 0x39, 0x00, 0xee, 0xc9, 0x36, 0xa8,
  0xc3, 0x8e, 0x42, 0x7b, 0xb6, 0x96, 0x51, 0xba, 0x3c, 0xcd, 0x71, 0xab,
  0x62, 0x50, 0x86, 0xab, 0xfb, 0x16, 0x77, 0x28, 0xeb, 0x2f, 0xfd, 0xf5,
  0xb6, 0xdd, 0xa2, 0xeb, 0xe4, 0x2f, 0x18, 0x93, 0x47, 0x19, 0xf8, 0xe8,
  0x78, 0x10, 0x8c, 0xa0, 0x6b, 0x55, 0x85, 0xf2, 0xb6, 0x60, 0x79, 0xf7,
  0x61, 0x12, 0x93, 0x48, 0x29, 0xa1, 0x96, 0x5f, 0x15, 0xad, 0x4e, 0xce,
  0x41, 0xb3, 0x18, 0x9d, 0x71, 0x8a, 0x49, 0xa8, 0xbf, 0x9f, 0x3c, 0xef,
  0x0c, 0xe9, 0xfa, 0x40, 0x95, 0x19, 0x28, 0x56, 0x0f, 0xd5, 0xd2, 0x29,
  0xa0, 0x96, 0x56, 0x76, 0x21, 0x02, 0x81, 0x81, 0x00, 0xda, 0xba, 0x6c,
  0xc9, 0x3e, 0x67, 0x1c, 0x77, 0x31, 0x8b, 0xf8, 0x9c, 0x20, 0xdd, 0x4b,
  0x5b, 0xc1, 0xf0, 0x38, 0xf6, 0xd4, 0xfb, 0xaf, 0x74, 0x0e, 0x57, 0xde,
  0x99, 0x52, 0xf7, 0xf8, 0xb1, 0x98, 0x49, 0xc2, 0x7d, 0xb7, 0x16, 0xd7,
  0x0e, 0xa7, 0x5a, 0xcd, 0x8f, 0xf6, 0xec, 0x4c, 0xd0, 0x40, 0xba, 0x2e,
  0x17, 0x57, 0xf9, 0x8c, 0xd4, 0x7b, 0x0d, 0x76, 0x1a, 0x82, 0x68, 0x71,
  0xc8, 0xdc, 0x64, 0xa7, 0x01, 0x42, 0x7c, 0x5e, 0x1e, 0x8d, 0x27, 0x8b,
  0x28, 0x9d, 0xef, 0xb1, 0xc1, 0x2b, 0x03, 0x9f, 0xbc, 0xc8, 0x52, 0x4c,
  0x48, 0xf0, 0x52, 0x5a, 0xa9, 0x48, 0xe2, 0xdf, 0xf4, 0x0e, 0x07, 0xd2,
  0x83, 0x52, 0x1e, 0xf6, 0x76, 0x41, 0x8a, 0x26, 0x3f, 0x4f, 0xe6, 0x6c,
  0x01, 0x8a, 0x78, 0x32, 0x7c, 0x61, 0x55, 0x4b, 0x74, 0x1d, 0xfd, 0x64,
  0xed, 0x71, 0xe1, 0xce, 0xd1, 0x02, 0x81, 0x81, 0x00, 0xd2, 0x33, 0xd7,
  0xd7, 0xc5, 0x9a, 0xb5, 0x30, 0x3a, 0x89, 0x94, 0x2d, 0x1c, 0xf9, 0xce,
  0xb3, 0xfc, 0xb3, 0x44, 0xfa, 0xc8, 0xf8, 0x25, 0xca, 0x47, 0xf5, 0x8d,
  0x02, 0xcd, 0xb9, 0xa0, 0x7a, 0xb1, 0x34, 0x30, 0xc6, 0x91, 0xa3, 0xc6,
  0x2b, 0xa3, 0xf8, 0x6b, 0x8d, 0x75, 0x39, 0x98, 0x11, 0xff, 0xb8, 0xce,
  0xe3, 0x6b, 0xc0, 0x3d, 0xb9, 0x73, 0x07, 0x99, 0x47, 0x57, 0xb4, 0x51,
  0x3b, 0x3c, 0x3e, 0xb2, 0x57, 0xd5, 0xb5, 0xf3, 0x50, 0x04, 0x48, 0xb8,
  0x7b, 0x45, 0x6f, 0xdd, 0x38, 0x12, 0x84, 0x53, 0x76, 0x05, 0xf5, 0xee,
  0x4f, 0xff, 0xfd, 0xeb, 0x66, 0xbc, 0xbd, 0xb5, 0xc0, 0xd6, 0x70, 0xd9,
  0x88, 0x0a, 0xe4, 0xe8, 0xd5, 0x72, 0x0e, 0x91, 0xd0, 0x27, 0x31, 0xc1,
  0x39, 0x0f, 0xed, 0x30, 0x51, 0xfe, 0xf1, 0x0a, 0xc1, 0x69, 0xd0, 0x44,
  0x55, 0x99, 0x4e, 0x62, 0x2d, 0x02, 0x81, 0x80, 0x07, 0x6b, 0x51, 0x6b,
  0x56, 0x19, 0x8b, 0x46, 0xa3, 0xc0, 0x9a, 0xb3, 0x39, 0x0e, 0x28, 0x93,
  0x39, 0x35, 0xdb, 0xc8, 0xcb, 0x9a, 0xa9, 0xed, 0xe6, 0xda, 0xa6, 0x2b,
  0x4f, 0x3c, 0x28, 0x0c, 0x66, 0x1d, 0x02, 0x62, 0xdf, 0x46, 0x00, 0x0f,
  0x78, 0x2f, 0xc5, 0x4f, 0x3f, 0xd1, 0xee, 0x1d, 0x16, 0x44, 0xfa, 0x71,
  0x42, 0x43, 0xad, 0xba, 0x3b, 0x5e, 0x4e, 0x86, 0x41, 0xac, 0x27, 0x47,
  0xe7, 0xe9, 0xe6, 0x1c, 0x4d, 0xd4, 0x08, 0x21, 0x43, 0x2a, 0x77, 0x36,
  0xee, 0x7c, 0x85, 0xec, 0x06, 0x78, 0x7d, 0xff, 0x9a, 0x4f, 0xe8, 0x54,
  0x85, 0x0a, 0x56, 0x16, 0xed, 0xe8, 0xfc, 0x2d, 0xbc, 0x18, 0x19, 0xd4,
  0xe8, 0x81, 0x32, 0x5c, 0xfa, 0x86, 0x24, 0x1b, 0xfb, 0xaa, 0xd6, 0x39,
  0x0b, 0x28, 0x5e, 0x96, 0x07, 0x7b, 0x2c, 0x2f, 0x09, 0x21, 0x62, 0x3e,
  0x07, 0xa1, 0xe0, 0x31, 0x02, 0x81, 0x80, 0x0a, 0x2e, 0xf6, 0xca, 0xfe,
  0x48, 0xc3, 0x74, 0x65, 0xb1, 0x9a, 0x9b, 0x20, 0xe7, 0x3d, 0x4b, 0x5c,
  0xf7, 0xb6, 0x64, 0xcb, 0xed, 0xb1, 0xae, 0xfe, 0x13, 0x78, 0x54, 0x65,
  0x71, 0x13, 0xc4, 0x3d, 0xe7, 0x80, 0x61, 0x6e, 0x56, 0xd7, 0xd7, 0xef,
  0x66, 0xae, 0x97, 0x38, 0xd1, 0xa4, 0x7b, 0x62, 0xbf, 0x2a, 0x4e, 0xbc,
  0x3e, 0xa0, 0xfe, 0xe6, 0x02, 0xbd, 0x3b, 0x46, 0x95, 0x76, 0xc5, 0xfe,
  0xe2, 0x2e, 0xb3, 0xb0, 0xa7, 0xd2, 0xf4, 0xd2, 0x70, 0x4f, 0x77, 0xb1,
  0x62, 0x7c, 0xfe, 0x25, 0x6f, 0x81, 0xb7, 0x9b, 0x0c, 0x52, 0x12, 0x50,
  0x1d, 0x96, 0x14, 0xf1, 0x19, 0xe3, 0xbf, 0x46, 0xe4, 0x4a, 0xb5, 0x9b,
  0x89, 0x81, 0x7a, 0x2d, 0xbf, 0x64, 0xf3, 0x07, 0xa3, 0x12, 0x70, 0x58,
  0x44, 0x2e, 0x6e, 0x1a, 0x82, 0xc4, 0xf9, 0x9f, 0xcd, 0xb6, 0x31, 0xcb,
  0x6e, 0x8f, 0xb5, 0x02, 0x81, 0x81, 0x00, 0x8f, 0xcb, 0x10, 0xa7, 0x5e,
  0x88, 0x5a, 0x65, 0x28, 0x46, 0xc6, 0xd0, 0x2e, 0x02, 0xf4, 0x1e, 0xe4,
  0xa9, 0x07, 0x4a, 0xc4, 0xc4, 0x42, 0xf9, 0xeb, 0x18, 0xe5, 0xdc, 0xb2,
  0x9b, 0x0f, 0x5c, 0x71, 0x12, 0x3b, 0x1d, 0xfa, 0x0f, 0x38, 0x01, 0x92,
  0x66, 0x80, 0x8e, 0x1c, 0x4d, 0xd1, 0x07, 0xcb, 0x1d, 0x2d, 0xf0, 0x1f,
  0x05, 0x4e, 0x95, 0x8b, 0xe0, 0x3a, 0xf4, 0xc6, 0x14, 0x4c, 0x0d, 0x31,
  0x1a, 0x4b, 0x00, 0x4c, 0x85, 0x09, 0xa0, 0xd7, 0x4b, 0xd0, 0xb6, 0x46,
  0xc9, 0x37, 0xfe, 0x41, 0xab, 0x8d, 0xf8, 0xc7, 0xce, 0x68, 0x6f, 0x98,
  0xcb, 0xf2, 0x29, 0x93, 0x0d, 0xc6, 0xee, 0xea, 0x0f, 0xcb, 0xfb, 0xda,
  0xb5, 0x9b, 0xf9, 0x1d, 0x28, 0xa7, 0xfe, 0xaf, 0xce, 0x7c, 0x49, 0x8f,
  0x21, 0x68, 0xd0, 0xd5, 0x71, 0x47, 0x6c, 0xbc, 0xc9, 0xfc, 0xd3, 0xf4,
  0x60, 0xde, 0x4d
};
static const unsigned int hanselPrivateRsaAltSz =
    (unsigned int)sizeof(hanselPrivateRsaAlt);

/* Negative test: correct RSA public key presented (passes the authorized-key
 * hash check) but the client signs with a different private key whose modulus
 * does not match the authorized public key.  The wrong signature must reach
 * and be rejected by DoUserAuthRequestRsa. */
static void test_pubkey_auth_rsa_bad_sig(void)
{
    PubkeyServerCtx sCtx;
    PubkeyClientCtx cCtx;
    byte  pubKeyBuf[512];
    byte* p = pubKeyBuf;
    word32 pubKeySz = sizeof(pubKeyBuf);
    const byte* pubKeyType  = NULL;
    word32      pubKeyTypeSz = 0;
    byte  altPrivBuf[1300];
    byte* altPrivPtr = altPrivBuf;
    word32 altPrivSz = sizeof(altPrivBuf);
    const byte* altPrivType   = NULL;
    word32      altPrivTypeSz = 0;

    WMEMSET(&sCtx, 0, sizeof(sCtx));
    printf("Testing RSA pubkey auth rejection with wrong signing key\n");

    AssertIntEQ(wolfSSH_ReadKey_buffer((const byte*)hanselPublicRsa,
            (word32)WSTRLEN(hanselPublicRsa), WOLFSSH_FORMAT_SSH,
            &p, &pubKeySz, &pubKeyType, &pubKeyTypeSz, NULL), WS_SUCCESS);
    AssertIntEQ(wc_Sha256Hash(pubKeyBuf, pubKeySz, sCtx.hash), 0);

    AssertIntEQ(wolfSSH_ReadKey_buffer(hanselPrivateRsaAlt, hanselPrivateRsaAltSz,
            WOLFSSH_FORMAT_ASN1,
            &altPrivPtr, &altPrivSz, &altPrivType, &altPrivTypeSz, NULL),
            WS_SUCCESS);

    cCtx.publicKeyType   = pubKeyType;
    cCtx.publicKeyTypeSz = pubKeyTypeSz;
    cCtx.publicKey       = pubKeyBuf;
    cCtx.publicKeySz     = pubKeySz;
    cCtx.privateKey      = altPrivBuf;
    cCtx.privateKeySz    = altPrivSz;

    run_pubkey_test(&sCtx, &cCtx, WS_FATAL_ERROR);
}
#endif /* WOLFSSH_NO_RSA */

/* RSA certificate (x509v3-ssh-rsa) auth tests.
 * Required compile flags: WOLFSSH_CERTS, WOLFSSH_NO_SHA1_SOFT_DISABLE,
 * no WOLFSSH_NO_RSA, no WOLFSSH_NO_SSH_RSA_SHA1. */
#if defined(WOLFSSH_CERTS) && !defined(WOLFSSH_NO_RSA) && \
    defined(WOLFSSH_NO_SHA1_SOFT_DISABLE) && !defined(WOLFSSH_NO_SSH_RSA_SHA1)

/* Auto-generated RSA cert auth test vectors (FPKI profile-compliant). */

static const byte hanselCertRsa[] = {
  0x30, 0x82, 0x03, 0xba, 0x30, 0x82, 0x02, 0xa2, 0xa0, 0x03, 0x02, 0x01,
  0x02, 0x02, 0x14, 0x4f, 0x6e, 0x0f, 0x6a, 0x4b, 0xd0, 0xe9, 0x15, 0x21,
  0xc2, 0x14, 0x14, 0x9d, 0x3f, 0xdd, 0x07, 0x9d, 0xc2, 0x1e, 0x8b, 0x30,
  0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b,
  0x05, 0x00, 0x30, 0x27, 0x31, 0x0b, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04,
  0x06, 0x13, 0x02, 0x55, 0x53, 0x31, 0x18, 0x30, 0x16, 0x06, 0x03, 0x55,
  0x04, 0x03, 0x0c, 0x0f, 0x77, 0x6f, 0x6c, 0x66, 0x73, 0x73, 0x68, 0x2d,
  0x66, 0x70, 0x6b, 0x69, 0x2d, 0x63, 0x61, 0x30, 0x1e, 0x17, 0x0d, 0x32,
  0x36, 0x30, 0x35, 0x32, 0x35, 0x30, 0x38, 0x35, 0x35, 0x35, 0x31, 0x5a,
  0x17, 0x0d, 0x33, 0x36, 0x30, 0x35, 0x32, 0x32, 0x30, 0x38, 0x35, 0x35,
  0x35, 0x31, 0x5a, 0x30, 0x1e, 0x31, 0x0b, 0x30, 0x09, 0x06, 0x03, 0x55,
  0x04, 0x06, 0x13, 0x02, 0x55, 0x53, 0x31, 0x0f, 0x30, 0x0d, 0x06, 0x03,
  0x55, 0x04, 0x03, 0x0c, 0x06, 0x68, 0x61, 0x6e, 0x73, 0x65, 0x6c, 0x30,
  0x82, 0x01, 0x22, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7,
  0x0d, 0x01, 0x01, 0x01, 0x05, 0x00, 0x03, 0x82, 0x01, 0x0f, 0x00, 0x30,
  0x82, 0x01, 0x0a, 0x02, 0x82, 0x01, 0x01, 0x00, 0xb5, 0xf5, 0x72, 0x73,
  0x89, 0xe6, 0x68, 0x9a, 0xc6, 0x1a, 0x93, 0x3d, 0x10, 0xe2, 0xd1, 0x63,
  0x64, 0x55, 0x5f, 0xa2, 0x51, 0x39, 0xfb, 0x65, 0x55, 0x53, 0x82, 0x00,
  0xe8, 0x43, 0x5d, 0xa0, 0x89, 0xb2, 0x62, 0x96, 0x8b, 0xba, 0x2b, 0x48,
  0x82, 0x4d, 0x2b, 0xf6, 0xd3, 0x1c, 0x6d, 0xff, 0x2c, 0x1f, 0x60, 0x52,
  0x33, 0x24, 0x17, 0xc4, 0x2e, 0xb2, 0x0c, 0x48, 0x4e, 0x5b, 0x40, 0xea,
  0xfa, 0xab, 0xc4, 0x41, 0x12, 0x9d, 0xf6, 0x43, 0x07, 0x92, 0xb1, 0x5b,
  0x3a, 0x2b, 0xda, 0x52, 0xdb, 0x27, 0x45, 0x8c, 0xae, 0x39, 0x71, 0x61,
  0x93, 0xa3, 0xb7, 0xbf, 0x0e, 0x32, 0x6d, 0x23, 0xea, 0xe8, 0x1e, 0x9f,
  0xea, 0x57, 0x78, 0x05, 0x3d, 0x27, 0x16, 0x26, 0xfb, 0xfd, 0x25, 0x68,
  0x1b, 0xbc, 0xf0, 0x1a, 0x4e, 0x6b, 0xa3, 0x2f, 0x99, 0x87, 0x1d, 0xbd,
  0xbe, 0xc7, 0x0d, 0x3e, 0x0e, 0x3d, 0x94, 0x92, 0xbe, 0xaa, 0xf0, 0xd5,
  0x60, 0xc2, 0xca, 0x7f, 0x43, 0x94, 0x9f, 0x90, 0x10, 0xb5, 0x49, 0x05,
  0x4c, 0xef, 0x07, 0x02, 0xcb, 0x90, 0x17, 0xc0, 0x00, 0xc9, 0x5b, 0x8f,
  0x76, 0x91, 0x13, 0x20, 0x7e, 0xc8, 0x00, 0xcd, 0x96, 0xca, 0xf1, 0x39,
  0xb1, 0x06, 0x2d, 0xf9, 0x80, 0x49, 0xd4, 0x7f, 0xaf, 0xd5, 0xfd, 0xc3,
  0xc3, 0x96, 0x52, 0x5a, 0xe2, 0xd6, 0x3f, 0x75, 0xf3, 0xd7, 0x93, 0xf3,
  0xa1, 0xe0, 0x4c, 0xf7, 0x14, 0xc7, 0x3f, 0x7a, 0x88, 0x16, 0xf9, 0x95,
  0x47, 0xe4, 0x85, 0xc4, 0xcf, 0x19, 0x65, 0x33, 0xa7, 0x9b, 0x63, 0xa3,
  0x59, 0x44, 0x72, 0x6a, 0x0f, 0xd0, 0x7a, 0xb8, 0x8e, 0x1f, 0x89, 0x0d,
  0x32, 0x2d, 0x96, 0x87, 0x7e, 0x07, 0x5b, 0x4e, 0xd4, 0xab, 0xdd, 0xfa,
  0x69, 0x54, 0xeb, 0x9b, 0xa5, 0xea, 0x32, 0x66, 0xfa, 0xa5, 0x25, 0xe9,
  0x02, 0x03, 0x01, 0x00, 0x01, 0xa3, 0x81, 0xe6, 0x30, 0x81, 0xe3, 0x30,
  0x0c, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x02, 0x30,
  0x00, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04,
  0x04, 0x03, 0x02, 0x07, 0x80, 0x30, 0x13, 0x06, 0x03, 0x55, 0x1d, 0x25,
  0x04, 0x0c, 0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07,
  0x03, 0x02, 0x30, 0x17, 0x06, 0x03, 0x55, 0x1d, 0x20, 0x04, 0x10, 0x30,
  0x0e, 0x30, 0x0c, 0x06, 0x0a, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x02,
  0x01, 0x03, 0x28, 0x30, 0x38, 0x06, 0x03, 0x55, 0x1d, 0x11, 0x04, 0x31,
  0x30, 0x2f, 0x86, 0x2d, 0x75, 0x72, 0x6e, 0x3a, 0x75, 0x75, 0x69, 0x64,
  0x3a, 0x31, 0x32, 0x33, 0x65, 0x34, 0x35, 0x36, 0x37, 0x2d, 0x65, 0x38,
  0x39, 0x62, 0x2d, 0x31, 0x32, 0x64, 0x33, 0x2d, 0x61, 0x34, 0x35, 0x36,
  0x2d, 0x34, 0x32, 0x36, 0x36, 0x31, 0x34, 0x31, 0x37, 0x34, 0x30, 0x30,
  0x30, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14,
  0xe8, 0x9f, 0x3c, 0x84, 0xea, 0xc3, 0x48, 0x19, 0xd3, 0xc1, 0x2d, 0x2b,
  0x6c, 0x78, 0x36, 0x2f, 0x33, 0xf6, 0x12, 0x94, 0x30, 0x1f, 0x06, 0x03,
  0x55, 0x1d, 0x23, 0x04, 0x18, 0x30, 0x16, 0x80, 0x14, 0xcc, 0x0d, 0x62,
  0xbc, 0x78, 0xec, 0x0f, 0x25, 0x9f, 0xcf, 0x7f, 0xb4, 0x07, 0x6b, 0x1e,
  0x64, 0x1b, 0xbc, 0xe3, 0x69, 0x30, 0x1b, 0x06, 0x03, 0x55, 0x1d, 0x09,
  0x04, 0x14, 0x30, 0x12, 0x30, 0x10, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05,
  0x05, 0x07, 0x09, 0x04, 0x31, 0x04, 0x13, 0x02, 0x55, 0x53, 0x30, 0x0d,
  0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05,
  0x00, 0x03, 0x82, 0x01, 0x01, 0x00, 0x92, 0x07, 0xc8, 0x06, 0xda, 0xcd,
  0x56, 0x2c, 0x4e, 0x9a, 0xc8, 0xc0, 0x5a, 0x96, 0xe8, 0x2b, 0x6c, 0xd4,
  0x0d, 0x0f, 0xc4, 0x47, 0x17, 0x06, 0xa0, 0x3e, 0xd4, 0x74, 0x7c, 0x60,
  0x53, 0x0d, 0xe3, 0x0c, 0x67, 0xc7, 0xbc, 0x6d, 0x2e, 0x0e, 0x56, 0x76,
  0x08, 0x92, 0x2f, 0x09, 0xfe, 0xbb, 0x83, 0x50, 0x2e, 0xed, 0x8c, 0xf0,
  0xf7, 0x36, 0x49, 0x6e, 0xb7, 0x00, 0xe0, 0x50, 0x54, 0x4b, 0x3e, 0x4b,
  0x16, 0xd5, 0xea, 0x76, 0xa7, 0x42, 0xfc, 0x28, 0x72, 0x89, 0xa1, 0x0e,
  0xfb, 0x88, 0x59, 0x29, 0x79, 0x46, 0xfd, 0x0d, 0x7b, 0xe0, 0x49, 0xd2,
  0x0c, 0x5b, 0xb7, 0x98, 0xa1, 0xe4, 0xb8, 0x3e, 0x66, 0xd3, 0x09, 0x44,
  0x94, 0x8d, 0x61, 0xd2, 0xdb, 0x65, 0xdc, 0xd9, 0xcd, 0xc1, 0x5e, 0x0b,
  0x58, 0x3a, 0x78, 0x07, 0x99, 0x2e, 0x21, 0x6d, 0xcb, 0xd0, 0xc4, 0x3e,
  0x2c, 0x2c, 0x25, 0xf8, 0xfa, 0x30, 0x46, 0xcf, 0x79, 0xe1, 0xbe, 0x71,
  0x86, 0x84, 0xc3, 0xa6, 0x99, 0x81, 0x7f, 0xa7, 0x3a, 0xea, 0x56, 0x47,
  0xa1, 0xa9, 0xff, 0xd3, 0xfc, 0x24, 0x31, 0xf5, 0x16, 0xf2, 0xcb, 0x93,
  0x8c, 0xfd, 0xfe, 0xcb, 0x60, 0xf0, 0x6e, 0x36, 0x77, 0x2a, 0x37, 0x1d,
  0x23, 0x36, 0x63, 0x51, 0xfc, 0x09, 0x25, 0x01, 0x50, 0xa5, 0xbc, 0xa5,
  0x61, 0x69, 0x13, 0xe8, 0x25, 0x92, 0xf9, 0xfc, 0xcb, 0x4e, 0x94, 0x32,
  0xde, 0xff, 0x0a, 0xb4, 0xdf, 0x22, 0x38, 0x9d, 0x89, 0x0e, 0xf0, 0x8e,
  0x1e, 0xa5, 0xbc, 0x9f, 0x87, 0xb4, 0x64, 0x99, 0x86, 0x12, 0x51, 0x9c,
  0x83, 0x6b, 0x76, 0x90, 0x33, 0x8d, 0x7d, 0x53, 0x92, 0x3b, 0x3e, 0xc2,
  0x0f, 0x89, 0xe9, 0xbb, 0xa2, 0xc5, 0x81, 0xf3, 0xa9, 0x37, 0x85, 0xbe,
  0xca, 0x2e, 0x13, 0xc1, 0xaf, 0x58, 0xe3, 0x66, 0x65, 0x63
};
static const word32 hanselCertRsaSz = (word32)sizeof(hanselCertRsa);

static const byte hanselCaCertRsa[] = {
  0x30, 0x82, 0x03, 0x1e, 0x30, 0x82, 0x02, 0x06, 0xa0, 0x03, 0x02, 0x01,
  0x02, 0x02, 0x14, 0x0a, 0xa3, 0x5e, 0x64, 0x89, 0xb9, 0xbf, 0x94, 0x05,
  0xd8, 0x0d, 0xef, 0x36, 0x76, 0x8c, 0xbe, 0x87, 0x9e, 0xf4, 0x68, 0x30,
  0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b,
  0x05, 0x00, 0x30, 0x27, 0x31, 0x0b, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04,
  0x06, 0x13, 0x02, 0x55, 0x53, 0x31, 0x18, 0x30, 0x16, 0x06, 0x03, 0x55,
  0x04, 0x03, 0x0c, 0x0f, 0x77, 0x6f, 0x6c, 0x66, 0x73, 0x73, 0x68, 0x2d,
  0x66, 0x70, 0x6b, 0x69, 0x2d, 0x63, 0x61, 0x30, 0x1e, 0x17, 0x0d, 0x32,
  0x36, 0x30, 0x35, 0x32, 0x35, 0x30, 0x38, 0x35, 0x35, 0x35, 0x31, 0x5a,
  0x17, 0x0d, 0x33, 0x36, 0x30, 0x35, 0x32, 0x32, 0x30, 0x38, 0x35, 0x35,
  0x35, 0x31, 0x5a, 0x30, 0x27, 0x31, 0x0b, 0x30, 0x09, 0x06, 0x03, 0x55,
  0x04, 0x06, 0x13, 0x02, 0x55, 0x53, 0x31, 0x18, 0x30, 0x16, 0x06, 0x03,
  0x55, 0x04, 0x03, 0x0c, 0x0f, 0x77, 0x6f, 0x6c, 0x66, 0x73, 0x73, 0x68,
  0x2d, 0x66, 0x70, 0x6b, 0x69, 0x2d, 0x63, 0x61, 0x30, 0x82, 0x01, 0x22,
  0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01,
  0x01, 0x05, 0x00, 0x03, 0x82, 0x01, 0x0f, 0x00, 0x30, 0x82, 0x01, 0x0a,
  0x02, 0x82, 0x01, 0x01, 0x00, 0xb1, 0xd8, 0xb5, 0x30, 0x8f, 0x0f, 0x81,
  0x8a, 0x5b, 0xfc, 0x87, 0x26, 0x45, 0xff, 0xe4, 0xcb, 0xfe, 0x36, 0x4a,
  0x08, 0x8f, 0x6c, 0x2c, 0x88, 0x95, 0xc3, 0xee, 0xc3, 0xfb, 0x71, 0xab,
  0xbe, 0xbd, 0x37, 0x6f, 0xe7, 0xf0, 0x20, 0xef, 0xdd, 0xee, 0x7a, 0xe7,
  0xe3, 0x17, 0x2a, 0xe0, 0xe1, 0xa4, 0xd1, 0x60, 0x73, 0x07, 0x03, 0x10,
  0x91, 0x2f, 0x43, 0xa9, 0x16, 0x6f, 0xf5, 0xc6, 0xd0, 0x1e, 0x88, 0x11,
  0x93, 0x93, 0x5d, 0x5f, 0x57, 0xd1, 0x3b, 0xd9, 0x01, 0x1e, 0xae, 0x38,
  0x8e, 0x6f, 0x83, 0xa8, 0x19, 0x84, 0xfc, 0x1a, 0x45, 0xeb, 0x3c, 0x79,
  0x23, 0x24, 0xc5, 0x8c, 0xa3, 0x0a, 0x78, 0xfe, 0xd0, 0xf8, 0xdd, 0x3f,
  0xe7, 0x61, 0xc6, 0x5b, 0x13, 0x65, 0xcc, 0x08, 0x1d, 0xb4, 0xb6, 0x98,
  0x6f, 0x22, 0xe0, 0xb6, 0x5b, 0x8b, 0x50, 0x10, 0xdf, 0x86, 0x3b, 0xab,
  0xb1, 0x9c, 0xcf, 0xbc, 0xce, 0x05, 0xe0, 0x47, 0x09, 0x5f, 0x1b, 0xa3,
  0xca, 0x85, 0x51, 0x9c, 0xa4, 0x7d, 0x04, 0x08, 0x53, 0x43, 0xee, 0xcc,
  0x6b, 0x58, 0x56, 0xb0, 0x43, 0xf5, 0x0b, 0xb1, 0x40, 0x27, 0xed, 0xd3,
  0xae, 0x92, 0x76, 0xa8, 0xb8, 0xb3, 0x7e, 0x3c, 0x79, 0x5c, 0xe7, 0xa9,
  0x2c, 0x2e, 0x99, 0x3a, 0x52, 0xd3, 0x69, 0xf9, 0x93, 0x34, 0xfd, 0xc8,
  0x98, 0x9b, 0x4d, 0x32, 0x81, 0x82, 0xba, 0x0f, 0xae, 0x1d, 0x14, 0x78,
  0x15, 0x60, 0x0b, 0x74, 0x86, 0x5c, 0x76, 0xf9, 0xbf, 0x61, 0x0e, 0xab,
  0x3e, 0x76, 0x32, 0x55, 0x8f, 0x7a, 0xae, 0xeb, 0xbe, 0x41, 0x34, 0x65,
  0x09, 0xc0, 0x0f, 0xb6, 0xf5, 0x9a, 0xd9, 0x24, 0x8d, 0x44, 0x27, 0x6d,
  0x75, 0xd6, 0x8e, 0x6a, 0x19, 0x52, 0x04, 0xf3, 0xbe, 0x6f, 0x31, 0xa4,
  0xfb, 0xec, 0x70, 0x58, 0x1b, 0x66, 0x21, 0xc2, 0x87, 0x02, 0x03, 0x01,
  0x00, 0x01, 0xa3, 0x42, 0x30, 0x40, 0x30, 0x0f, 0x06, 0x03, 0x55, 0x1d,
  0x13, 0x01, 0x01, 0xff, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xff, 0x30,
  0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04, 0x04, 0x03,
  0x02, 0x01, 0x06, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16,
  0x04, 0x14, 0xcc, 0x0d, 0x62, 0xbc, 0x78, 0xec, 0x0f, 0x25, 0x9f, 0xcf,
  0x7f, 0xb4, 0x07, 0x6b, 0x1e, 0x64, 0x1b, 0xbc, 0xe3, 0x69, 0x30, 0x0d,
  0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05,
  0x00, 0x03, 0x82, 0x01, 0x01, 0x00, 0x2f, 0x77, 0x37, 0x6c, 0xb8, 0x1d,
  0x22, 0x13, 0x2e, 0xbe, 0x8e, 0xc0, 0x1a, 0x84, 0xb5, 0xfb, 0x8f, 0xee,
  0x35, 0x32, 0x08, 0x04, 0x10, 0xb9, 0x9b, 0xd6, 0x47, 0x90, 0x38, 0xe7,
  0x38, 0xb3, 0x31, 0xa4, 0x26, 0x9e, 0x32, 0x15, 0x89, 0x29, 0x31, 0xd6,
  0x5d, 0xeb, 0x49, 0xdc, 0x56, 0xe1, 0xa6, 0x51, 0x08, 0xfe, 0x1c, 0x73,
  0x76, 0x9c, 0xfd, 0xb8, 0x8b, 0x62, 0x2f, 0x76, 0xd8, 0x62, 0xcc, 0x67,
  0xa1, 0xb6, 0xd4, 0xe6, 0x82, 0x63, 0x78, 0xf2, 0x07, 0x7c, 0x8c, 0xa4,
  0x8b, 0xd8, 0x97, 0x8d, 0x33, 0x22, 0xd2, 0x5a, 0xb4, 0x15, 0x58, 0xc9,
  0x6f, 0x26, 0xab, 0x60, 0x19, 0xd6, 0x37, 0xd1, 0xa8, 0x9d, 0xa5, 0x4c,
  0xeb, 0x98, 0x8d, 0xcf, 0x33, 0x4e, 0x91, 0x64, 0x08, 0x89, 0x06, 0x2f,
  0x40, 0x0c, 0x08, 0xd6, 0x81, 0x6b, 0x6d, 0x0f, 0xcb, 0x1d, 0x02, 0x33,
  0xb4, 0xcf, 0xb8, 0x9c, 0x6d, 0xc2, 0xa2, 0xa8, 0xf2, 0x4f, 0x6e, 0x32,
  0x4e, 0xe7, 0x80, 0xe8, 0x54, 0x4d, 0xeb, 0x8b, 0x7f, 0x1b, 0x0d, 0x79,
  0xae, 0xd9, 0x2a, 0x82, 0xc3, 0x3d, 0xd4, 0xb2, 0x0d, 0x64, 0xfd, 0x62,
  0x14, 0x7b, 0x26, 0xcb, 0xde, 0xbc, 0x50, 0x9f, 0x03, 0x07, 0xba, 0x45,
  0x97, 0x65, 0x5b, 0x68, 0x4c, 0x22, 0x1d, 0x25, 0xfb, 0xc2, 0x4a, 0x58,
  0x86, 0xf3, 0x02, 0xcb, 0x00, 0xa6, 0x7e, 0x09, 0xa9, 0x9c, 0xdc, 0xa5,
  0xd2, 0x6d, 0xc1, 0x3f, 0x12, 0x50, 0x99, 0x07, 0xb3, 0xc2, 0x77, 0x76,
  0x81, 0x83, 0x78, 0x9e, 0x00, 0xc2, 0xc9, 0xb8, 0x14, 0x86, 0x9e, 0x8b,
  0xf4, 0x81, 0x77, 0xa1, 0x76, 0x8e, 0xad, 0x4c, 0xe5, 0xd1, 0x61, 0x04,
  0xe2, 0x53, 0x87, 0xb9, 0xdc, 0x22, 0x78, 0xa6, 0x91, 0xcd, 0xde, 0xee,
  0xe8, 0x1b, 0x3e, 0xc9, 0xd8, 0x1a, 0x3c, 0xd6, 0xfd, 0x69
};
static const word32 hanselCaCertRsaSz = (word32)sizeof(hanselCaCertRsa);

static const byte hanselPrivateRsaCert[] = {
  0x30, 0x82, 0x04, 0xa2, 0x02, 0x01, 0x00, 0x02, 0x82, 0x01, 0x01, 0x00,
  0xb5, 0xf5, 0x72, 0x73, 0x89, 0xe6, 0x68, 0x9a, 0xc6, 0x1a, 0x93, 0x3d,
  0x10, 0xe2, 0xd1, 0x63, 0x64, 0x55, 0x5f, 0xa2, 0x51, 0x39, 0xfb, 0x65,
  0x55, 0x53, 0x82, 0x00, 0xe8, 0x43, 0x5d, 0xa0, 0x89, 0xb2, 0x62, 0x96,
  0x8b, 0xba, 0x2b, 0x48, 0x82, 0x4d, 0x2b, 0xf6, 0xd3, 0x1c, 0x6d, 0xff,
  0x2c, 0x1f, 0x60, 0x52, 0x33, 0x24, 0x17, 0xc4, 0x2e, 0xb2, 0x0c, 0x48,
  0x4e, 0x5b, 0x40, 0xea, 0xfa, 0xab, 0xc4, 0x41, 0x12, 0x9d, 0xf6, 0x43,
  0x07, 0x92, 0xb1, 0x5b, 0x3a, 0x2b, 0xda, 0x52, 0xdb, 0x27, 0x45, 0x8c,
  0xae, 0x39, 0x71, 0x61, 0x93, 0xa3, 0xb7, 0xbf, 0x0e, 0x32, 0x6d, 0x23,
  0xea, 0xe8, 0x1e, 0x9f, 0xea, 0x57, 0x78, 0x05, 0x3d, 0x27, 0x16, 0x26,
  0xfb, 0xfd, 0x25, 0x68, 0x1b, 0xbc, 0xf0, 0x1a, 0x4e, 0x6b, 0xa3, 0x2f,
  0x99, 0x87, 0x1d, 0xbd, 0xbe, 0xc7, 0x0d, 0x3e, 0x0e, 0x3d, 0x94, 0x92,
  0xbe, 0xaa, 0xf0, 0xd5, 0x60, 0xc2, 0xca, 0x7f, 0x43, 0x94, 0x9f, 0x90,
  0x10, 0xb5, 0x49, 0x05, 0x4c, 0xef, 0x07, 0x02, 0xcb, 0x90, 0x17, 0xc0,
  0x00, 0xc9, 0x5b, 0x8f, 0x76, 0x91, 0x13, 0x20, 0x7e, 0xc8, 0x00, 0xcd,
  0x96, 0xca, 0xf1, 0x39, 0xb1, 0x06, 0x2d, 0xf9, 0x80, 0x49, 0xd4, 0x7f,
  0xaf, 0xd5, 0xfd, 0xc3, 0xc3, 0x96, 0x52, 0x5a, 0xe2, 0xd6, 0x3f, 0x75,
  0xf3, 0xd7, 0x93, 0xf3, 0xa1, 0xe0, 0x4c, 0xf7, 0x14, 0xc7, 0x3f, 0x7a,
  0x88, 0x16, 0xf9, 0x95, 0x47, 0xe4, 0x85, 0xc4, 0xcf, 0x19, 0x65, 0x33,
  0xa7, 0x9b, 0x63, 0xa3, 0x59, 0x44, 0x72, 0x6a, 0x0f, 0xd0, 0x7a, 0xb8,
  0x8e, 0x1f, 0x89, 0x0d, 0x32, 0x2d, 0x96, 0x87, 0x7e, 0x07, 0x5b, 0x4e,
  0xd4, 0xab, 0xdd, 0xfa, 0x69, 0x54, 0xeb, 0x9b, 0xa5, 0xea, 0x32, 0x66,
  0xfa, 0xa5, 0x25, 0xe9, 0x02, 0x03, 0x01, 0x00, 0x01, 0x02, 0x82, 0x01,
  0x00, 0x11, 0xe4, 0x69, 0x1f, 0xb1, 0x5a, 0x05, 0xc3, 0xdf, 0xb7, 0xb1,
  0xee, 0x19, 0xa0, 0xa4, 0x19, 0xa8, 0xe9, 0x0d, 0x8c, 0x06, 0xd4, 0x09,
  0x18, 0xba, 0xc8, 0xde, 0x5f, 0x66, 0x77, 0x66, 0xad, 0x28, 0x3d, 0x1b,
  0xf2, 0xaa, 0x6f, 0x61, 0x08, 0x32, 0x95, 0x3c, 0xbd, 0xd0, 0x49, 0x30,
  0x61, 0x1c, 0xc9, 0x42, 0x63, 0x1d, 0x82, 0x44, 0x10, 0x02, 0x23, 0x77,
  0x3a, 0x63, 0x9c, 0xc2, 0x32, 0x6e, 0x4f, 0x16, 0x44, 0xeb, 0xd1, 0x65,
  0x40, 0xcc, 0x18, 0x2c, 0x4b, 0xc8, 0x84, 0x3d, 0x65, 0xfe, 0x5a, 0x20,
  0x92, 0xfd, 0x22, 0xca, 0xe2, 0x5f, 0x19, 0x2f, 0x32, 0xa0, 0x9b, 0xc1,
  0x72, 0xfc, 0x60, 0xb2, 0x24, 0xe4, 0x19, 0xe6, 0x6f, 0x10, 0x1c, 0xad,
  0x7c, 0xa1, 0xdf, 0x64, 0xf3, 0xea, 0xc9, 0x01, 0x0c, 0x7a, 0x7f, 0x9d,
  0x13, 0xf6, 0x28, 0x7c, 0xcf, 0xdc, 0x02, 0xf3, 0x6b, 0x3c, 0x17, 0xa7,
  0x16, 0x7c, 0x71, 0xcb, 0x7e, 0xbc, 0x08, 0x92, 0x64, 0x1b, 0x2d, 0xe2,
  0xbe, 0xc0, 0xce, 0x3f, 0x96, 0x99, 0x60, 0x29, 0x5b, 0x4b, 0x92, 0x9e,
  0x9d, 0xb4, 0x14, 0x29, 0xae, 0xb8, 0x90, 0x67, 0x5d, 0xa4, 0x42, 0x29,
  0x8c, 0x60, 0x07, 0xba, 0x10, 0xed, 0x42, 0xe3, 0xaa, 0xf2, 0x85, 0xd5,
  0xf6, 0x9e, 0xf4, 0x49, 0x56, 0x02, 0xa1, 0xbe, 0x44, 0x47, 0xf2, 0xc9,
  0xb6, 0x8c, 0x2c, 0x73, 0xff, 0xb3, 0xde, 0x47, 0x37, 0x48, 0xfa, 0x8e,
  0xf1, 0x63, 0x9f, 0x20, 0xce, 0x96, 0xda, 0xb1, 0x01, 0xee, 0xba, 0x24,
  0x28, 0xcb, 0x59, 0x39, 0xa8, 0x35, 0x21, 0x97, 0x63, 0xd4, 0xc6, 0xc9,
  0xcd, 0xb3, 0x40, 0xad, 0x17, 0xa2, 0x34, 0x5f, 0xd8, 0xb6, 0x8d, 0xd6,
  0x29, 0xf0, 0xf7, 0xe3, 0xbc, 0xb3, 0xac, 0xcf, 0x71, 0xb1, 0x21, 0x29,
  0xf5, 0x9e, 0xe2, 0xb3, 0x0d, 0x02, 0x81, 0x81, 0x00, 0xfc, 0x1d, 0x2a,
  0xa8, 0x36, 0x07, 0x59, 0xd9, 0xe6, 0xf3, 0x37, 0xde, 0x41, 0x37, 0xfd,
  0xd5, 0x21, 0xe9, 0xbb, 0xc0, 0xdb, 0x97, 0xa3, 0xbc, 0xc6, 0xf3, 0xe8,
  0x39, 0x4f, 0x9e, 0x78, 0xaf, 0x32, 0xec, 0x1c, 0xf4, 0x5e, 0xbc, 0x42,
  0x92, 0x55, 0xaf, 0x26, 0x84, 0xb4, 0x16, 0x05, 0xd1, 0x85, 0xf8, 0x79,
  0x08, 0x4e, 0x60, 0xb0, 0x00, 0x80, 0x85, 0x90, 0x49, 0x1a, 0xf9, 0xc0,
  0xf6, 0x76, 0xce, 0xec, 0xdd, 0xf2, 0x50, 0x85, 0x97, 0xdb, 0x52, 0xb1,
  0xd9, 0xb5, 0x39, 0xc6, 0x51, 0x46, 0x07, 0xf8, 0x5a, 0x7e, 0x39, 0x25,
  0xa5, 0x75, 0xd4, 0xde, 0xde, 0xb1, 0x84, 0xde, 0x08, 0xa7, 0x61, 0x83,
  0x04, 0x75, 0x32, 0xe2, 0x64, 0x8b, 0x43, 0xbf, 0xe7, 0x1d, 0x2a, 0x19,
  0x15, 0x8d, 0x99, 0x79, 0xb0, 0x31, 0xf1, 0xd3, 0xa9, 0x25, 0x83, 0x76,
  0xdf, 0x52, 0xa3, 0x7f, 0x17, 0x02, 0x81, 0x81, 0x00, 0xb8, 0xc3, 0x73,
  0x53, 0x4e, 0x82, 0xac, 0x6d, 0x0a, 0x95, 0x18, 0x1d, 0xfc, 0xc2, 0xce,
  0x98, 0x08, 0x53, 0x2b, 0x82, 0xb8, 0x2e, 0x23, 0x38, 0x0d, 0x08, 0xff,
  0x68, 0x13, 0x8b, 0x74, 0x19, 0xf2, 0xb8, 0x4f, 0x75, 0x6e, 0xb2, 0x10,
  0xbb, 0x58, 0x09, 0xfa, 0x60, 0x96, 0x15, 0xa8, 0xef, 0xf1, 0xeb, 0x01,
  0xbf, 0xe1, 0xbb, 0xbc, 0xd2, 0x51, 0xa7, 0x7d, 0xc8, 0x11, 0xc2, 0x8d,
  0xd4, 0xea, 0x1e, 0x3e, 0x2d, 0xb2, 0xb6, 0xc2, 0x3d, 0x03, 0x7d, 0x1c,
  0x44, 0xd6, 0x9a, 0xa8, 0x4a, 0xff, 0xc2, 0x19, 0xe5, 0xaf, 0x6e, 0x6d,
  0x8b, 0xcd, 0xd3, 0xb8, 0x64, 0xac, 0xde, 0x1b, 0x77, 0xc4, 0x33, 0x1e,
  0x74, 0x9d, 0x67, 0xad, 0xa6, 0xbb, 0xc1, 0x62, 0x1c, 0x2f, 0x4a, 0xd8,
  0x1d, 0x44, 0x31, 0x1f, 0xbd, 0xb8, 0x42, 0xb3, 0x28, 0x9f, 0xab, 0xa3,
  0x69, 0x89, 0xab, 0xa2, 0xff, 0x02, 0x81, 0x80, 0x57, 0x07, 0x3e, 0x75,
  0x68, 0x89, 0x2b, 0x14, 0x14, 0x2c, 0x3b, 0x49, 0xe6, 0x9b, 0x8c, 0x6c,
  0xe9, 0x53, 0x04, 0xf3, 0xf3, 0x19, 0xaa, 0x74, 0xfc, 0xfc, 0xaf, 0x5a,
  0x31, 0x48, 0xd4, 0x02, 0x2e, 0x82, 0xe1, 0x0f, 0xde, 0x30, 0x00, 0x8f,
  0x01, 0x33, 0x00, 0x09, 0xe9, 0x1c, 0x7d, 0x0f, 0xb1, 0xbe, 0x6f, 0x11,
  0x55, 0xf4, 0xfc, 0x6c, 0x7f, 0xf1, 0x1b, 0x38, 0x91, 0x2e, 0x4b, 0xd5,
  0x08, 0x78, 0x2f, 0xbe, 0x01, 0xea, 0x97, 0xe3, 0x2e, 0xdb, 0xa1, 0xf7,
  0x34, 0x1e, 0xe8, 0x7d, 0x9f, 0xbe, 0x1a, 0x96, 0x2a, 0x62, 0x51, 0xc3,
  0x87, 0x24, 0x5f, 0x76, 0xe2, 0x32, 0xaa, 0x6e, 0xb4, 0x50, 0xed, 0xe8,
  0x39, 0x08, 0xc2, 0xab, 0xd0, 0x83, 0x27, 0x98, 0x81, 0x31, 0xca, 0x0c,
  0xed, 0x9f, 0x60, 0x29, 0x59, 0x64, 0x50, 0x1b, 0x60, 0x8e, 0xbc, 0x17,
  0x25, 0x30, 0xb9, 0x2b, 0x02, 0x81, 0x80, 0x5e, 0x7f, 0x60, 0x89, 0x98,
  0x1b, 0x0f, 0x73, 0x49, 0xb9, 0x4d, 0xb7, 0x70, 0xa2, 0x76, 0x25, 0x9e,
  0x04, 0x63, 0xb9, 0x9c, 0xd7, 0xc4, 0x1d, 0x93, 0xd5, 0x29, 0x44, 0x22,
  0xd2, 0xed, 0x53, 0xa4, 0x27, 0x8e, 0x44, 0x42, 0x94, 0x82, 0x28, 0x3f,
  0x74, 0x03, 0x01, 0xc9, 0x61, 0x54, 0xa1, 0x3c, 0x3a, 0xf5, 0x0f, 0x1d,
  0xb5, 0xf6, 0x72, 0x1f, 0x5f, 0x29, 0xde, 0xdc, 0xee, 0x83, 0xba, 0x04,
  0xef, 0xe8, 0xdf, 0x58, 0x8b, 0x4e, 0xb7, 0x04, 0x04, 0xc6, 0x23, 0x93,
  0x1b, 0x50, 0xbd, 0xe3, 0x27, 0x74, 0x35, 0x5c, 0x4f, 0x7f, 0x69, 0xc4,
  0xa0, 0xe7, 0xab, 0x5e, 0x1a, 0xcf, 0x33, 0xa7, 0x3e, 0x79, 0xf2, 0x2c,
  0xdb, 0x6d, 0x1e, 0x5c, 0xe3, 0x20, 0x79, 0xc7, 0xda, 0x60, 0xc4, 0x3f,
  0x2f, 0x5c, 0xcb, 0x9c, 0xe5, 0x48, 0x5a, 0x9b, 0xa7, 0x9e, 0x91, 0x88,
  0xdf, 0x27, 0x23, 0x02, 0x81, 0x80, 0x41, 0xb0, 0xa9, 0xc5, 0xde, 0xc6,
  0x3b, 0xb4, 0x34, 0x3d, 0xbd, 0xeb, 0xf5, 0xbb, 0xb5, 0x1f, 0xbc, 0x90,
  0xc5, 0x3f, 0x2f, 0xb5, 0x17, 0xcd, 0x3c, 0x80, 0x89, 0xdc, 0x39, 0x8a,
  0x18, 0x98, 0x92, 0xd3, 0x2d, 0xde, 0xa0, 0x2b, 0x02, 0x8f, 0xfd, 0x50,
  0x7e, 0x23, 0xfc, 0xd8, 0xbd, 0x37, 0xc0, 0xaf, 0x72, 0x53, 0x31, 0x6f,
  0x1e, 0xca, 0xd3, 0x8a, 0xa0, 0x00, 0x4f, 0x31, 0x4d, 0x9f, 0x9f, 0x36,
  0x7e, 0x05, 0xc2, 0xaa, 0x43, 0xbb, 0x36, 0xb2, 0x22, 0x72, 0x1c, 0x9b,
  0x5b, 0xc7, 0x9d, 0xf2, 0x25, 0x3b, 0x5f, 0xde, 0x4d, 0x0a, 0xf7, 0xf0,
  0x24, 0xf3, 0xa1, 0x99, 0xa1, 0xd1, 0x86, 0x6b, 0xe1, 0x5a, 0xd7, 0x14,
  0x08, 0xb0, 0x07, 0x00, 0x1f, 0x83, 0x7b, 0x92, 0x99, 0x1e, 0x76, 0x8e,
  0x4a, 0x31, 0x63, 0x73, 0x2d, 0x5b, 0xc4, 0x08, 0xcd, 0x54, 0x41, 0x2c,
  0xdf, 0xd0
};
static const word32 hanselPrivateRsaCertSz = (word32)sizeof(hanselPrivateRsaCert);


static void test_pubkey_auth_rsacert(void)
{
    PubkeyServerCtx sCtx;
    PubkeyClientCtx cCtx;
    byte  privBuf[1300];
    byte* privPtr = privBuf;
    word32 privSz = sizeof(privBuf);
    const byte* privType   = NULL;
    word32      privTypeSz = 0;
    static const byte pubKeyType[] = "x509v3-ssh-rsa";

    WMEMSET(&sCtx, 0, sizeof(sCtx));
    printf("Testing RSA certificate public key authentication\n");

    /* Server authorizes by SHA-256 of the leaf cert DER. ParseCertChain
     * strips the RFC6187 wrapper and returns a pointer into the message
     * buffer whose bytes are identical to hanselCertRsa. */
    AssertIntEQ(wc_Sha256Hash(hanselCertRsa, hanselCertRsaSz, sCtx.hash), 0);
    /* Register the CA cert (issuer of the leaf hanselCertRsa) so
     * ParseCertChainVerify can verify the leaf cert. */
    sCtx.caCert   = hanselCaCertRsa;
    sCtx.caCertSz = hanselCaCertRsaSz;

    AssertIntEQ(wolfSSH_ReadKey_buffer(hanselPrivateRsaCert,
            hanselPrivateRsaCertSz, WOLFSSH_FORMAT_ASN1,
            &privPtr, &privSz, &privType, &privTypeSz, NULL), WS_SUCCESS);

    cCtx.publicKeyType   = pubKeyType;
    cCtx.publicKeyTypeSz = (word32)(sizeof(pubKeyType) - 1);
    cCtx.publicKey       = hanselCertRsa;
    cCtx.publicKeySz     = hanselCertRsaSz;
    cCtx.privateKey      = privBuf;
    cCtx.privateKeySz    = privSz;

    run_pubkey_test(&sCtx, &cCtx, WS_SUCCESS);
}

/* Negative test: cert hash check passes (same cert presented) but the client
 * signs with hanselPrivateRsaAlt whose modulus differs from the cert's public
 * key.  The mismatch must reach and be rejected by DoUserAuthRequestRsaCert. */
static void test_pubkey_auth_rsacert_bad_sig(void)
{
    PubkeyServerCtx sCtx;
    PubkeyClientCtx cCtx;
    byte  privBuf[1300];
    byte* privPtr = privBuf;
    word32 privSz = sizeof(privBuf);
    const byte* privType   = NULL;
    word32      privTypeSz = 0;
    static const byte pubKeyType[] = "x509v3-ssh-rsa";

    WMEMSET(&sCtx, 0, sizeof(sCtx));
    printf("Testing RSA cert pubkey auth rejection with wrong signing key\n");

    AssertIntEQ(wc_Sha256Hash(hanselCertRsa, hanselCertRsaSz, sCtx.hash), 0);
    sCtx.caCert   = hanselCaCertRsa;
    sCtx.caCertSz = hanselCaCertRsaSz;

    AssertIntEQ(wolfSSH_ReadKey_buffer(hanselPrivateRsaAlt,
            hanselPrivateRsaAltSz, WOLFSSH_FORMAT_ASN1,
            &privPtr, &privSz, &privType, &privTypeSz, NULL), WS_SUCCESS);

    cCtx.publicKeyType   = pubKeyType;
    cCtx.publicKeyTypeSz = (word32)(sizeof(pubKeyType) - 1);
    cCtx.publicKey       = hanselCertRsa;
    cCtx.publicKeySz     = hanselCertRsaSz;
    cCtx.privateKey      = privBuf;
    cCtx.privateKeySz    = privSz;

    run_pubkey_test(&sCtx, &cCtx, WS_FATAL_ERROR);
}

#endif /* WOLFSSH_CERTS && !WOLFSSH_NO_RSA && WOLFSSH_NO_SHA1_SOFT_DISABLE &&
          !WOLFSSH_NO_SSH_RSA_SHA1 */

#ifndef WOLFSSH_NO_ECDSA
static void test_pubkey_auth_ecc(void)
{
    PubkeyServerCtx sCtx;
    PubkeyClientCtx cCtx;
    byte  pubKeyBuf[256];
    byte* p = pubKeyBuf;
    word32 pubKeySz = sizeof(pubKeyBuf);
    const byte* pubKeyType   = NULL;
    word32      pubKeyTypeSz = 0;
    byte  privKeyBuf[256];
    byte* privKeyPtr = privKeyBuf;
    word32 privKeySz = sizeof(privKeyBuf);
    const byte* privKeyType   = NULL;
    word32      privKeyTypeSz = 0;

    WMEMSET(&sCtx, 0, sizeof(sCtx));
    printf("Testing ECC public key authentication\n");

    AssertIntEQ(wolfSSH_ReadKey_buffer((const byte*)hanselPublicEcc,
            (word32)WSTRLEN(hanselPublicEcc), WOLFSSH_FORMAT_SSH,
            &p, &pubKeySz, &pubKeyType, &pubKeyTypeSz, NULL), WS_SUCCESS);

    AssertIntEQ(wc_Sha256Hash(pubKeyBuf, pubKeySz, sCtx.hash), 0);

    AssertIntEQ(wolfSSH_ReadKey_buffer(hanselPrivateEcc, hanselPrivateEccSz,
            WOLFSSH_FORMAT_ASN1,
            &privKeyPtr, &privKeySz, &privKeyType, &privKeyTypeSz, NULL),
            WS_SUCCESS);

    cCtx.publicKeyType   = pubKeyType;
    cCtx.publicKeyTypeSz = pubKeyTypeSz;
    cCtx.publicKey       = pubKeyBuf;
    cCtx.publicKeySz     = pubKeySz;
    cCtx.privateKey      = privKeyBuf;
    cCtx.privateKeySz    = privKeySz;

    run_pubkey_test(&sCtx, &cCtx, WS_SUCCESS);
}

#ifdef HAVE_ECC_KEY_EXPORT
/* Negative test: correct ECC public key presented (passes the authorized-key
 * hash check) but the client signs with a different key on the same curve.
 * The wrong signature must reach and be rejected by DoUserAuthRequestEcc
 * rather than failing on the earlier key-type mismatch path.
 */
static void test_pubkey_auth_ecc_bad_sig(void)
{
    PubkeyServerCtx sCtx;
    PubkeyClientCtx cCtx;
    byte  pubKeyBuf[256];
    byte* p = pubKeyBuf;
    word32 pubKeySz = sizeof(pubKeyBuf);
    const byte* pubKeyType   = NULL;
    word32      pubKeyTypeSz = 0;
    byte  badPrivBuf[256];
    byte* badPrivPtr = badPrivBuf;
    word32 badPrivSz = sizeof(badPrivBuf);
    const byte* badPrivType   = NULL;  /* required by API; value not used */
    word32      badPrivTypeSz = 0;
    ecc_key badKey;
    WC_RNG badRng;
    byte* badKeyDer;
    int badKeyDerSz;
#ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP256
    const int badKeySz = 32;
#elif !defined(WOLFSSH_NO_ECDSA_SHA2_NISTP384)
    const int badKeySz = 48;
#else
    const int badKeySz = 66;
#endif

    WMEMSET(&sCtx, 0, sizeof(sCtx));
    printf("Testing ECC pubkey auth rejection with wrong signing key\n");

    AssertIntEQ(wolfSSH_ReadKey_buffer((const byte*)hanselPublicEcc,
            (word32)WSTRLEN(hanselPublicEcc), WOLFSSH_FORMAT_SSH,
            &p, &pubKeySz, &pubKeyType, &pubKeyTypeSz, NULL), WS_SUCCESS);
    AssertIntEQ(wc_Sha256Hash(pubKeyBuf, pubKeySz, sCtx.hash), 0);

    WMEMSET(&badKey, 0, sizeof(badKey));
    AssertIntEQ(wc_ecc_init(&badKey), 0);
    AssertIntEQ(wc_InitRng(&badRng), 0);
    AssertIntEQ(wc_ecc_make_key(&badRng, badKeySz, &badKey), 0);
    wc_FreeRng(&badRng);
    badKeyDerSz = wc_EccKeyDerSize(&badKey, 1);
    AssertIntGT(badKeyDerSz, 0);
    badKeyDer = (byte*)WMALLOC((word32)badKeyDerSz, NULL, 0);
    AssertNotNull(badKeyDer);
    PRIVATE_KEY_UNLOCK();
    badKeyDerSz = wc_EccKeyToDer(&badKey, badKeyDer, (word32)badKeyDerSz);
    PRIVATE_KEY_LOCK();
    wc_ecc_free(&badKey);
    AssertIntGT(badKeyDerSz, 0);

    AssertIntEQ(wolfSSH_ReadKey_buffer(badKeyDer, (word32)badKeyDerSz,
            WOLFSSH_FORMAT_ASN1,
            &badPrivPtr, &badPrivSz, &badPrivType, &badPrivTypeSz, NULL),
            WS_SUCCESS);
    WFREE(badKeyDer, NULL, 0);

    cCtx.publicKeyType   = pubKeyType;
    cCtx.publicKeyTypeSz = pubKeyTypeSz;
    cCtx.publicKey       = pubKeyBuf;
    cCtx.publicKeySz     = pubKeySz;
    cCtx.privateKey      = badPrivBuf;
    cCtx.privateKeySz    = badPrivSz;

    run_pubkey_test(&sCtx, &cCtx, WS_FATAL_ERROR);
}
#endif /* HAVE_ECC_KEY_EXPORT */
#endif /* WOLFSSH_NO_ECDSA */

#if !defined(WOLFSSH_NO_RSA) && !defined(WOLFSSH_NO_ECDSA)
/* Negative test: server authorises the RSA key but client presents the ECC key.
 * The unauthorised key must be rejected.
 */
static void test_pubkey_auth_wrong_key(void)
{
    PubkeyServerCtx sCtx;
    PubkeyClientCtx cCtx;
    /* Server expects RSA */
    byte  rsaPubBuf[512];
    byte* rp = rsaPubBuf;
    word32 rsaPubSz = sizeof(rsaPubBuf);
    const byte* rsaPubType  = NULL;
    word32      rsaPubTypeSz = 0;
    /* Client presents ECC */
    byte  eccPubBuf[256];
    byte* ep = eccPubBuf;
    word32 eccPubSz = sizeof(eccPubBuf);
    const byte* eccPubType   = NULL;
    word32      eccPubTypeSz = 0;
    byte  eccPrivBuf[256];
    byte* epriv = eccPrivBuf;
    word32 eccPrivSz = sizeof(eccPrivBuf);
    const byte* eccPrivType   = NULL;
    word32      eccPrivTypeSz = 0;

    WMEMSET(&sCtx, 0, sizeof(sCtx));
    printf("Testing pubkey auth rejection with wrong key\n");

    /* Server hash is for the RSA key */
    AssertIntEQ(wolfSSH_ReadKey_buffer((const byte*)hanselPublicRsa,
            (word32)WSTRLEN(hanselPublicRsa), WOLFSSH_FORMAT_SSH,
            &rp, &rsaPubSz, &rsaPubType, &rsaPubTypeSz, NULL), WS_SUCCESS);
    AssertIntEQ(wc_Sha256Hash(rsaPubBuf, rsaPubSz, sCtx.hash), 0);

    /* Client uses the ECC key */
    AssertIntEQ(wolfSSH_ReadKey_buffer((const byte*)hanselPublicEcc,
            (word32)WSTRLEN(hanselPublicEcc), WOLFSSH_FORMAT_SSH,
            &ep, &eccPubSz, &eccPubType, &eccPubTypeSz, NULL), WS_SUCCESS);
    AssertIntEQ(wolfSSH_ReadKey_buffer(hanselPrivateEcc, hanselPrivateEccSz,
            WOLFSSH_FORMAT_ASN1,
            &epriv, &eccPrivSz, &eccPrivType, &eccPrivTypeSz, NULL),
            WS_SUCCESS);

    cCtx.publicKeyType   = eccPubType;
    cCtx.publicKeyTypeSz = eccPubTypeSz;
    cCtx.publicKey       = eccPubBuf;
    cCtx.publicKeySz     = eccPubSz;
    cCtx.privateKey      = eccPrivBuf;
    cCtx.privateKeySz    = eccPrivSz;

    /* Connection must fail; both wolfSSH_connect() and wolfSSH_accept()
     * wrap inner errors as WS_FATAL_ERROR at the API boundary */
    run_pubkey_test(&sCtx, &cCtx, WS_FATAL_ERROR);
}
#endif /* !WOLFSSH_NO_RSA && !WOLFSSH_NO_ECDSA */

#if !defined(WOLFSSH_NO_MLDSA) && !defined(WOLFSSH_NO_MLDSA44) && \
    defined(WOLFSSL_MLDSA_PRIVATE_KEY) && !defined(WOLFSSL_MLDSA_NO_ASN1) && \
    !defined(WOLFSSL_MLDSA_NO_MAKE_KEY)
/* Generate a private-only ML-DSA-44 host key in PKCS#8 DER. Caller frees. */
static byte* mldsa_privonly_hostkey_der(int* derSz)
{
    MlDsaKey mlKey;
    WC_RNG mlRng;
    byte* mlDer;
    int mlDerSz;

    WMEMSET(&mlKey, 0, sizeof(mlKey));
    AssertIntEQ(wc_MlDsaKey_Init(&mlKey, NULL, INVALID_DEVID), 0);
    AssertIntEQ(wc_MlDsaKey_SetParams(&mlKey, WC_ML_DSA_44), 0);
    AssertIntEQ(wc_InitRng(&mlRng), 0);
    AssertIntEQ(wc_MlDsaKey_MakeKey(&mlKey, &mlRng), 0);
    wc_FreeRng(&mlRng);

    mlDer = (byte*)WMALLOC(WC_MLDSA_44_PRV_KEY_DER_SIZE, NULL, 0);
    AssertNotNull(mlDer);
    PRIVATE_KEY_UNLOCK();
    mlDerSz = wc_MlDsaKey_PrivateKeyToDer(&mlKey, mlDer,
            WC_MLDSA_44_PRV_KEY_DER_SIZE);
    PRIVATE_KEY_LOCK();
    wc_MlDsaKey_Free(&mlKey);
    AssertIntGT(mlDerSz, 0);

    *derSz = mlDerSz;
    return mlDer;
}

/* Covers the private-only ML-DSA host key through the real load path
 * (wolfSSH_CTX_UsePrivateKey_buffer), not just IdentifyAsn1Key called
 * directly as in the unit test. */
static void test_pubkey_load_mldsa_privonly_hostkey(void)
{
    WOLFSSH_CTX* ctx;
    byte* mlDer;
    int mlDerSz;
#ifdef WOLFSSH_HAVE_MLDSA_DERIVE_PUB
    const int expect = WS_SUCCESS;
#else
    const int expect = WS_CRYPTO_FAILED;
#endif

    printf("Testing ML-DSA private-only host key load\n");

    mlDer = mldsa_privonly_hostkey_der(&mlDerSz);

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    AssertNotNull(ctx);
    AssertIntEQ(wolfSSH_CTX_UsePrivateKey_buffer(ctx, mlDer, (word32)mlDerSz,
            WOLFSSH_FORMAT_ASN1), expect);
    wolfSSH_CTX_free(ctx);

    WMEMSET(mlDer, 0, mlDerSz);
    WFREE(mlDer, NULL, 0);
}

#if defined(WOLFSSH_HAVE_MLDSA_DERIVE_PUB) && !defined(WOLFSSH_NO_ECDSA)
/* Authorize hansel's ECC key on the server and have the client present
 * it. cCtx points into pubBuf and privBuf. */
static void load_hansel_ecc_client(PubkeyServerCtx* sCtx,
        PubkeyClientCtx* cCtx, byte* pubBuf, word32 pubBufSz,
        byte* privBuf, word32 privBufSz)
{
    const byte* pubKeyType   = NULL;
    word32      pubKeyTypeSz = 0;
    const byte* privKeyType   = NULL;
    word32      privKeyTypeSz = 0;

    AssertIntEQ(wolfSSH_ReadKey_buffer((const byte*)hanselPublicEcc,
            (word32)WSTRLEN(hanselPublicEcc), WOLFSSH_FORMAT_SSH,
            &pubBuf, &pubBufSz, &pubKeyType, &pubKeyTypeSz, NULL),
            WS_SUCCESS);

    AssertIntEQ(wc_Sha256Hash(pubBuf, pubBufSz, sCtx->hash), 0);

    AssertIntEQ(wolfSSH_ReadKey_buffer(hanselPrivateEcc, hanselPrivateEccSz,
            WOLFSSH_FORMAT_ASN1,
            &privBuf, &privBufSz, &privKeyType, &privKeyTypeSz, NULL),
            WS_SUCCESS);

    cCtx->publicKeyType   = pubKeyType;
    cCtx->publicKeyTypeSz = pubKeyTypeSz;
    cCtx->publicKey       = pubBuf;
    cCtx->publicKeySz     = pubBufSz;
    cCtx->privateKey      = privBuf;
    cCtx->privateKeySz    = privBufSz;
}

/* ML-DSA counterpart to test_pubkey_auth_ed25519_privonly_hostkey: a real
 * handshake with a private-only host key, exercising the derived public
 * key all the way through SendKexGetSigningKey. */
static void test_pubkey_auth_mldsa_privonly_hostkey(void)
{
    PubkeyServerCtx sCtx = {0};
    PubkeyClientCtx cCtx;
    byte  pubKeyBuf[512];
    byte  privKeyBuf[1300];
    byte* hostKeyDer;
    int hostKeyDerSz;

    printf("Testing ML-DSA private-only host key at KEX (derived pubkey)\n");

    hostKeyDer = mldsa_privonly_hostkey_der(&hostKeyDerSz);

    load_hansel_ecc_client(&sCtx, &cCtx, pubKeyBuf, sizeof(pubKeyBuf),
            privKeyBuf, sizeof(privKeyBuf));

    run_pubkey_test_ex(&sCtx, &cCtx, WS_SUCCESS, hostKeyDer,
            (word32)hostKeyDerSz);

    WMEMSET(privKeyBuf, 0, sizeof(privKeyBuf));
    WMEMSET(hostKeyDer, 0, hostKeyDerSz);
    WFREE(hostKeyDer, NULL, 0);
}
#endif /* WOLFSSH_HAVE_MLDSA_DERIVE_PUB && !WOLFSSH_NO_ECDSA */

/* A generated cert can't meet the FPKI profile the client enforces. */
#if defined(WOLFSSH_HAVE_MLDSA_DERIVE_PUB) && !defined(WOLFSSH_NO_ECDSA) && \
    defined(WOLFSSH_CERTS) && defined(WOLFSSL_CERT_GEN) && \
    defined(WOLFSSH_NO_FPKI)
/* Make an ML-DSA-44 cert for key, signed by signer (self-signed when
 * issuerDer is NULL). Caller frees. */
static byte* mldsa44_cert_der(MlDsaKey* key, MlDsaKey* signer,
        const byte* issuerDer, int issuerDerSz, WC_RNG* rng, int* derSz)
{
    Cert cert;
    byte* der;
    int sz;

    der = (byte*)WMALLOC(16384, NULL, 0);
    AssertNotNull(der);
    wc_InitCert(&cert);
    WSTRNCPY(cert.subject.commonName, issuerDer == NULL ?
            "wolfSSH-mldsa-ca" : "wolfSSH-mldsa-host", CTC_NAME_SIZE - 1);
    WSTRNCPY(cert.subject.country, "US", CTC_NAME_SIZE - 1);
    cert.daysValid = 365;
    cert.sigType   = CTC_ML_DSA_44;
    if (issuerDer == NULL) {
        cert.selfSigned = 1;
        cert.isCA       = 1;
    }
    else {
        AssertIntEQ(wc_SetIssuerBuffer(&cert, issuerDer, issuerDerSz), 0);
    }
    sz = wc_MakeCert_ex(&cert, der, 16384, ML_DSA_44_TYPE, key, rng);
    AssertIntGT(sz, 0);
    sz = wc_SignCert_ex(sz, CTC_ML_DSA_44, der, 16384, ML_DSA_44_TYPE,
            signer, rng);
    AssertIntGT(sz, 0);

    *derSz = sz;
    return der;
}

/* x509v3-ssh-mldsa-44 handshake with a private-only host key: the cert
 * path signs without the cached public key and sends the certificate. */
static void test_pubkey_auth_mldsa_privonly_hostcert(void)
{
    PubkeyServerCtx sCtx = {0};
    PubkeyClientCtx cCtx;
    byte  pubKeyBuf[512];
    byte  privKeyBuf[1300];
    MlDsaKey caKey;
    MlDsaKey hostKey;
    WC_RNG rng;
    byte* caDer;
    int caDerSz;
    byte* certDer;
    int certDerSz;
    byte* hostKeyDer;
    int hostKeyDerSz;

    printf("Testing ML-DSA private-only host key with x509v3 cert\n");

    AssertIntEQ(wc_InitRng(&rng), 0);
    WMEMSET(&caKey, 0, sizeof(caKey));
    WMEMSET(&hostKey, 0, sizeof(hostKey));
    AssertIntEQ(wc_MlDsaKey_Init(&caKey, NULL, INVALID_DEVID), 0);
    AssertIntEQ(wc_MlDsaKey_SetParams(&caKey, WC_ML_DSA_44), 0);
    AssertIntEQ(wc_MlDsaKey_MakeKey(&caKey, &rng), 0);
    AssertIntEQ(wc_MlDsaKey_Init(&hostKey, NULL, INVALID_DEVID), 0);
    AssertIntEQ(wc_MlDsaKey_SetParams(&hostKey, WC_ML_DSA_44), 0);
    AssertIntEQ(wc_MlDsaKey_MakeKey(&hostKey, &rng), 0);

    /* The client refuses a CA as the leaf, so issue the host cert. */
    caDer = mldsa44_cert_der(&caKey, &caKey, NULL, 0, &rng, &caDerSz);
    certDer = mldsa44_cert_der(&hostKey, &caKey, caDer, caDerSz, &rng,
            &certDerSz);
    wc_MlDsaKey_Free(&caKey);
    wc_FreeRng(&rng);

    hostKeyDer = (byte*)WMALLOC(WC_MLDSA_44_PRV_KEY_DER_SIZE, NULL, 0);
    AssertNotNull(hostKeyDer);
    PRIVATE_KEY_UNLOCK();
    hostKeyDerSz = wc_MlDsaKey_PrivateKeyToDer(&hostKey, hostKeyDer,
            WC_MLDSA_44_PRV_KEY_DER_SIZE);
    PRIVATE_KEY_LOCK();
    wc_MlDsaKey_Free(&hostKey);
    AssertIntGT(hostKeyDerSz, 0);

    load_hansel_ecc_client(&sCtx, &cCtx, pubKeyBuf, sizeof(pubKeyBuf),
            privKeyBuf, sizeof(privKeyBuf));

    run_pubkey_test_host(&sCtx, &cCtx, WS_SUCCESS, hostKeyDer,
            (word32)hostKeyDerSz, certDer, (word32)certDerSz,
            caDer, (word32)caDerSz, "x509v3-ssh-mldsa-44");

    WMEMSET(privKeyBuf, 0, sizeof(privKeyBuf));
    WMEMSET(hostKeyDer, 0, hostKeyDerSz);
    WFREE(hostKeyDer, NULL, 0);
    WFREE(certDer, NULL, 0);
    WFREE(caDer, NULL, 0);
}
#endif /* WOLFSSH_HAVE_MLDSA_DERIVE_PUB && !WOLFSSH_NO_ECDSA &&
        * WOLFSSH_CERTS && WOLFSSL_CERT_GEN && WOLFSSH_NO_FPKI */

#if defined(WOLFSSH_HAVE_MLDSA_DERIVE_PUB) && \
    defined(WOLFSSL_MLDSA_PUBLIC_KEY) && \
    (!defined(WOLFSSH_NO_ECDSA) || !defined(WOLFSSH_NO_RSA))
/* User auth with a private-only ML-DSA-44 client key, read the way an
 * application would, through wolfSSH_ReadKey_buffer(). */
static void test_pubkey_auth_mldsa_privonly_userkey(void)
{
    PubkeyServerCtx sCtx = {0};
    PubkeyClientCtx cCtx;
    MlDsaKey mlKey;
    WC_RNG rng;
    byte* pubDer;
    int pubDerSz;
    byte* privDer;
    int privDerSz;
    byte* pubBlob = NULL;
    word32 pubBlobSz = 0;
    const byte* pubType = NULL;
    word32 pubTypeSz = 0;
    byte* privKey = NULL;
    word32 privKeySz = 0;
    const byte* privType = NULL;
    word32 privTypeSz = 0;

    printf("Testing ML-DSA private-only client key for user auth\n");

    WMEMSET(&mlKey, 0, sizeof(mlKey));
    AssertIntEQ(wc_MlDsaKey_Init(&mlKey, NULL, INVALID_DEVID), 0);
    AssertIntEQ(wc_MlDsaKey_SetParams(&mlKey, WC_ML_DSA_44), 0);
    AssertIntEQ(wc_InitRng(&rng), 0);
    AssertIntEQ(wc_MlDsaKey_MakeKey(&mlKey, &rng), 0);
    wc_FreeRng(&rng);

    pubDer = (byte*)WMALLOC(WC_MLDSA_44_PUB_KEY_DER_SIZE, NULL, 0);
    AssertNotNull(pubDer);
    pubDerSz = wc_MlDsaKey_PublicKeyToDer(&mlKey, pubDer,
            WC_MLDSA_44_PUB_KEY_DER_SIZE, 1);
    AssertIntGT(pubDerSz, 0);
    privDer = (byte*)WMALLOC(WC_MLDSA_44_PRV_KEY_DER_SIZE, NULL, 0);
    AssertNotNull(privDer);
    PRIVATE_KEY_UNLOCK();
    privDerSz = wc_MlDsaKey_PrivateKeyToDer(&mlKey, privDer,
            WC_MLDSA_44_PRV_KEY_DER_SIZE);
    PRIVATE_KEY_LOCK();
    wc_MlDsaKey_Free(&mlKey);
    AssertIntGT(privDerSz, 0);

    AssertIntEQ(wolfSSH_ReadKey_buffer_ex(pubDer, (word32)pubDerSz,
            WOLFSSH_FORMAT_ASN1, &pubBlob, &pubBlobSz, &pubType, &pubTypeSz,
            0, NULL), WS_SUCCESS);
    AssertIntEQ(wolfSSH_ReadKey_buffer(privDer, (word32)privDerSz,
            WOLFSSH_FORMAT_ASN1, &privKey, &privKeySz, &privType,
            &privTypeSz, NULL), WS_SUCCESS);
    AssertIntEQ(privTypeSz, pubTypeSz);
    AssertIntEQ(WMEMCMP(privType, pubType, pubTypeSz), 0);

    AssertIntEQ(wc_Sha256Hash(pubBlob, pubBlobSz, sCtx.hash), 0);

    cCtx.publicKeyType   = pubType;
    cCtx.publicKeyTypeSz = pubTypeSz;
    cCtx.publicKey       = pubBlob;
    cCtx.publicKeySz     = pubBlobSz;
    cCtx.privateKey      = privKey;
    cCtx.privateKeySz    = privKeySz;

    run_pubkey_test_ex(&sCtx, &cCtx, WS_SUCCESS, NULL, 0);

    WMEMSET(privKey, 0, privKeySz);
    WFREE(privKey, NULL, DYNTYPE_PRIVKEY);
    WFREE(pubBlob, NULL, DYNTYPE_PRIVKEY);
    WMEMSET(privDer, 0, privDerSz);
    WFREE(privDer, NULL, 0);
    WFREE(pubDer, NULL, 0);
}
#endif /* WOLFSSH_HAVE_MLDSA_DERIVE_PUB && WOLFSSL_MLDSA_PUBLIC_KEY &&
        * (!WOLFSSH_NO_ECDSA || !WOLFSSH_NO_RSA) */
#endif /* !WOLFSSH_NO_MLDSA && !WOLFSSH_NO_MLDSA44
        * && WOLFSSL_MLDSA_PRIVATE_KEY && !WOLFSSL_MLDSA_NO_ASN1
        * && !WOLFSSL_MLDSA_NO_MAKE_KEY */

#if !defined(WOLFSSH_NO_ED25519) && defined(HAVE_ED25519) && \
    defined(HAVE_ED25519_MAKE_KEY) && defined(HAVE_ED25519_KEY_EXPORT)
/* End-to-end regression test for ID_ED25519 derive-fallback in
 * SendKexGetSigningKey. Tests a real handshake using a private-only
 * Ed25519 host key to ensure wolfSSH correctly derives the public key.
 * The user key is Ed25519 as well, so the whole exchange runs on a build
 * with neither RSA nor ECDSA compiled in. */
static void test_pubkey_auth_ed25519_privonly_hostkey(void)
{
    PubkeyServerCtx sCtx;
    PubkeyClientCtx cCtx;
    byte  pubKeyBuf[256];
    byte* p = pubKeyBuf;
    word32 pubKeySz = sizeof(pubKeyBuf);
    const byte* pubKeyType   = NULL;
    word32      pubKeyTypeSz = 0;
    byte  privKeyBuf[256];
    byte* privKeyPtr = privKeyBuf;
    word32 privKeySz = sizeof(privKeyBuf);
    const byte* privKeyType   = NULL;
    word32      privKeyTypeSz = 0;
    ed25519_key edKey;
    WC_RNG edRng;
    byte hostKeyDer[128];
    int hostKeyDerSz;

    WMEMSET(&sCtx, 0, sizeof(sCtx));
    printf("Testing Ed25519 private-only host key at KEX (issue: derive "
           "fallback)\n");

    WMEMSET(&edKey, 0, sizeof(edKey));
    AssertIntEQ(wc_ed25519_init(&edKey), 0);
    AssertIntEQ(wc_InitRng(&edRng), 0);
    AssertIntEQ(wc_ed25519_make_key(&edRng, ED25519_KEY_SIZE, &edKey), 0);
    wc_FreeRng(&edRng);
    hostKeyDerSz = wc_Ed25519PrivateKeyToDer(&edKey, hostKeyDer,
            sizeof(hostKeyDer));
    wc_ed25519_free(&edKey);
    AssertIntGT(hostKeyDerSz, 0);

    AssertIntEQ(wolfSSH_ReadKey_buffer((const byte*)hanselPublicEd25519,
            (word32)WSTRLEN(hanselPublicEd25519), WOLFSSH_FORMAT_SSH,
            &p, &pubKeySz, &pubKeyType, &pubKeyTypeSz, NULL), WS_SUCCESS);

    AssertIntEQ(wc_Sha256Hash(pubKeyBuf, pubKeySz, sCtx.hash), 0);

    AssertIntEQ(wolfSSH_ReadKey_buffer(hanselPrivateEd25519,
            hanselPrivateEd25519Sz, WOLFSSH_FORMAT_ASN1,
            &privKeyPtr, &privKeySz, &privKeyType, &privKeyTypeSz, NULL),
            WS_SUCCESS);

    cCtx.publicKeyType   = pubKeyType;
    cCtx.publicKeyTypeSz = pubKeyTypeSz;
    cCtx.publicKey       = pubKeyBuf;
    cCtx.publicKeySz     = pubKeySz;
    cCtx.privateKey      = privKeyBuf;
    cCtx.privateKeySz    = privKeySz;

    run_pubkey_test_ex(&sCtx, &cCtx, WS_SUCCESS, hostKeyDer,
            (word32)hostKeyDerSz);
}
#endif /* !WOLFSSH_NO_ED25519 && HAVE_ED25519_MAKE_KEY */

#if !defined(WOLFSSH_NO_ECDSA) && !defined(WOLFSSH_NO_RSA) && \
    defined(HAVE_ECC_KEY_EXPORT)
/* ECDSA counterpart to test_pubkey_auth_ed25519_privonly_hostkey: a real
 * handshake with a private-only SEC1 host key, exercising the
 * wc_ecc_make_pub() fallback in SendKexGetSigningKey. */
static void test_pubkey_auth_ecdsa_privonly_hostkey(void)
{
    PubkeyServerCtx sCtx;
    PubkeyClientCtx cCtx;
    byte  pubKeyBuf[512];
    byte* p = pubKeyBuf;
    word32 pubKeySz = sizeof(pubKeyBuf);
    const byte* pubKeyType  = NULL;
    word32      pubKeyTypeSz = 0;
    byte  privKeyBuf[1300];
    byte* privKeyPtr = privKeyBuf;
    word32 privKeySz = sizeof(privKeyBuf);
    const byte* privKeyType  = NULL;
    word32      privKeyTypeSz = 0;
    ecc_key hostKey;
    WC_RNG hostRng;
    byte* hostKeyDer;
    int hostKeyDerSz;
#ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP256
    const int hostKeySz = 32;
#elif !defined(WOLFSSH_NO_ECDSA_SHA2_NISTP384)
    const int hostKeySz = 48;
#elif !defined(WOLFSSH_NO_ECDSA_SHA2_NISTP521)
    const int hostKeySz = 66;
#else
    #error "Enable nistp256, nistp384, nistp521, or disable ECDSA."
#endif

    WMEMSET(&sCtx, 0, sizeof(sCtx));
    printf("Testing ECDSA private-only host key at KEX (wc_ecc_make_pub "
           "fallback)\n");

    WMEMSET(&hostKey, 0, sizeof(hostKey));
    AssertIntEQ(wc_ecc_init(&hostKey), 0);
    AssertIntEQ(wc_InitRng(&hostRng), 0);
    AssertIntEQ(wc_ecc_make_key(&hostRng, hostKeySz, &hostKey), 0);
    wc_FreeRng(&hostRng);
    hostKeyDerSz = wc_EccKeyDerSize(&hostKey, 0);
    AssertIntGT(hostKeyDerSz, 0);
    hostKeyDer = (byte*)WMALLOC((word32)hostKeyDerSz, NULL, 0);
    AssertNotNull(hostKeyDer);
    PRIVATE_KEY_UNLOCK();
    hostKeyDerSz = wc_EccPrivateKeyToDer(&hostKey, hostKeyDer,
            (word32)hostKeyDerSz);
    PRIVATE_KEY_LOCK();
    wc_ecc_free(&hostKey);
    AssertIntGT(hostKeyDerSz, 0);

    AssertIntEQ(wolfSSH_ReadKey_buffer((const byte*)hanselPublicRsa,
            (word32)WSTRLEN(hanselPublicRsa), WOLFSSH_FORMAT_SSH,
            &p, &pubKeySz, &pubKeyType, &pubKeyTypeSz, NULL), WS_SUCCESS);

    AssertIntEQ(wc_Sha256Hash(pubKeyBuf, pubKeySz, sCtx.hash), 0);

    AssertIntEQ(wolfSSH_ReadKey_buffer(hanselPrivateRsa, hanselPrivateRsaSz,
            WOLFSSH_FORMAT_ASN1,
            &privKeyPtr, &privKeySz, &privKeyType, &privKeyTypeSz, NULL),
            WS_SUCCESS);

    cCtx.publicKeyType   = pubKeyType;
    cCtx.publicKeyTypeSz = pubKeyTypeSz;
    cCtx.publicKey       = pubKeyBuf;
    cCtx.publicKeySz     = pubKeySz;
    cCtx.privateKey      = privKeyBuf;
    cCtx.privateKeySz    = privKeySz;

    run_pubkey_test_ex(&sCtx, &cCtx, WS_SUCCESS, hostKeyDer,
            (word32)hostKeyDerSz);

    WMEMSET(privKeyBuf, 0, sizeof(privKeyBuf));
    WMEMSET(hostKeyDer, 0, hostKeyDerSz);
    WFREE(hostKeyDer, NULL, 0);
}
#endif /* !WOLFSSH_NO_ECDSA && !WOLFSSH_NO_RSA */

#endif /* pubkey test guard */

/* -----------------------------------------------------------------------
 * Password auth: unknown callback return value must not grant auth (issue 2486)
 * This block intentionally has no NO_SHA256 guard -- password auth does not
 * use SHA256.  The surrounding utility functions (tcp_listen, load_key, etc.)
 * are available because they share the base server/client/threading guard.
 * ----------------------------------------------------------------------- */
#if !defined(NO_WOLFSSH_SERVER) && !defined(NO_WOLFSSH_CLIENT) && \
    !defined(SINGLE_THREADED) && !defined(WOLFSSH_TEST_BLOCK)

/* Tracks how many times the server password auth callback has been invoked;
 * must be reset to 0 before each test run. */
static int invalidPwAttempts = 0;

/* Server userAuth callback for test_invalid_cb_password.
 * First call returns an out-of-enum value (-999) to exercise the default else
 * branch in DoUserAuthRequestPassword.  Second call returns REJECTED so the
 * connection terminates cleanly and wolfSSH_accept() can return an error. */
static int invalidPasswordServerAuth(byte authType, WS_UserAuthData* authData,
                                     void* ctx)
{
    (void)authData;
    (void)ctx;
    if (authType != WOLFSSH_USERAUTH_PASSWORD)
        return WOLFSSH_USERAUTH_FAILURE;
    if (invalidPwAttempts++ == 0)
        return -999; /* unknown value: exercises default else; authFailure=1 */
    return WOLFSSH_USERAUTH_REJECTED; /* clean termination on retry */
}

/* Client userAuth callback for password tests: supplies a dummy password so
 * the auth request reaches the server-side callback. */
static int clientPasswordUserAuth(byte authType, WS_UserAuthData* authData,
                                  void* ctx)
{
    static const byte pw[] = "dummypass";
    (void)ctx;
    if (authType != WOLFSSH_USERAUTH_PASSWORD)
        return WOLFSSH_USERAUTH_FAILURE;
    authData->sf.password.password   = pw;
    authData->sf.password.passwordSz = (word32)(sizeof(pw) - 1);
    return WOLFSSH_USERAUTH_SUCCESS;
}

/* Server thread for test_invalid_cb_password.  Mirrors pubkey_server_thread
 * but registers invalidPasswordServerAuth and stores the return code cleanly
 * (no ES_ERROR abort) so the test can assert on it. */
static THREAD_RETURN WOLFSSH_THREAD password_server_thread(void* args)
{
    thread_args* serverArgs = (thread_args*)args;
    int ret = WS_SUCCESS;
    word16 port = 0;
    WOLFSSH_CTX* ctx = NULL;
    WOLFSSH* ssh = NULL;
    byte buf[EXAMPLE_KEYLOAD_BUFFER_SZ];
    word32 bufSz;
    WS_SOCKET_T listenFd = WOLFSSH_SOCKET_INVALID;
    WS_SOCKET_T clientFd = WOLFSSH_SOCKET_INVALID;
    SOCKADDR_IN_T clientAddr;
    socklen_t clientAddrSz = sizeof(clientAddr);

    serverArgs->return_code = EXIT_SUCCESS;

    tcp_listen(&listenFd, &port, 1);
    SignalTcpReady(serverArgs->signal, port);

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    if (ctx == NULL) { serverArgs->return_code = WS_MEMORY_E; goto cleanup; }

    wolfSSH_SetUserAuth(ctx, invalidPasswordServerAuth);

    ssh = wolfSSH_new(ctx);
    if (ssh == NULL) { serverArgs->return_code = WS_MEMORY_E; goto cleanup; }

#ifndef WOLFSSH_NO_ECDSA
    bufSz = (word32)load_key(1, buf, sizeof(buf));
#else
    bufSz = (word32)load_key(0, buf, sizeof(buf));
#endif
    if (bufSz == 0 || wolfSSH_CTX_UsePrivateKey_buffer(ctx, buf, bufSz,
                                         WOLFSSH_FORMAT_ASN1) < 0) {
        serverArgs->return_code = WS_BAD_FILE_E; goto cleanup;
    }

    clientFd = accept(listenFd, (struct sockaddr*)&clientAddr, &clientAddrSz);
    if (clientFd == WOLFSSH_SOCKET_INVALID) {
        serverArgs->return_code = WS_SOCKET_ERROR_E; goto cleanup;
    }
    wolfSSH_set_fd(ssh, (int)clientFd);

    ret = wolfSSH_accept(ssh);
    serverArgs->return_code = ret;

cleanup:
    if (ssh != NULL && clientFd != WOLFSSH_SOCKET_INVALID)
        wolfSSH_shutdown(ssh);
    if (ssh != NULL) wolfSSH_free(ssh);
    if (ctx != NULL) wolfSSH_CTX_free(ctx);
    if (clientFd != WOLFSSH_SOCKET_INVALID) WCLOSESOCKET(clientFd);
    if (listenFd != WOLFSSH_SOCKET_INVALID) WCLOSESOCKET(listenFd);

    WOLFSSL_RETURN_FROM_THREAD(0);
}

/* Test: server password-auth callback returning an unknown value must not
 * grant authentication.  Flow:
 *   1. Client sends password -> server callback returns -999 -> authFailure=1
 *      -> SendUserAuthFailure (else branch in DoUserAuthRequestPassword hit).
 *   2. Client retries -> server callback returns WOLFSSH_USERAUTH_REJECTED
 *      -> WS_USER_AUTH_E -> server sends disconnect.
 *   3. wolfSSH_connect() returns WS_FATAL_ERROR; server return_code != WS_SUCCESS. */
static void test_invalid_cb_password(void)
{
    thread_args   serverArgs;
    tcp_ready     ready;
    THREAD_TYPE   serThread;
    WOLFSSH_CTX*  clientCtx = NULL;
    WOLFSSH*      clientSsh = NULL;
    SOCKET_T      sockFd    = WOLFSSH_SOCKET_INVALID;
    SOCKADDR_IN_T clientAddr;
    socklen_t     clientAddrSz = sizeof(clientAddr);
    int ret;

    printf("Testing password auth with unknown callback return value\n");
    invalidPwAttempts = 0;

    serverArgs.signal          = &ready;
    serverArgs.pubkeyServerCtx = NULL;
    serverArgs.userAuth        = NULL;
    serverArgs.caCert          = NULL;
    serverArgs.caCertSz        = 0;
    InitTcpReady(serverArgs.signal);

    ThreadStart(password_server_thread, (void*)&serverArgs, &serThread);
    WaitTcpReady(&ready);

    clientCtx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    AssertNotNull(clientCtx);
    wolfSSH_CTX_SetPublicKeyCheck(clientCtx, AcceptAnyServerHostKey);
    wolfSSH_SetUserAuth(clientCtx, clientPasswordUserAuth);

    clientSsh = wolfSSH_new(clientCtx);
    AssertNotNull(clientSsh);
    wolfSSH_SetUsername(clientSsh, "jill");

    build_addr(&clientAddr, (char*)wolfSshIp, ready.port);
    tcp_socket(&sockFd, ((struct sockaddr_in*)&clientAddr)->sin_family);
    AssertIntEQ(connect(sockFd, (const struct sockaddr*)&clientAddr,
                        clientAddrSz), 0);
    wolfSSH_set_fd(clientSsh, (int)sockFd);

    ret = wolfSSH_connect(clientSsh);
    AssertIntEQ(ret, WS_FATAL_ERROR);

    wolfSSH_shutdown(clientSsh);
    WCLOSESOCKET(sockFd);
    wolfSSH_free(clientSsh);
    wolfSSH_CTX_free(clientCtx);

    ThreadJoin(serThread);
    AssertIntNE(serverArgs.return_code, WS_SUCCESS); /* auth must NOT be granted */

    FreeTcpReady(&ready);
}

#endif /* password invalid-cb test guard */

#if !defined(NO_WOLFSSH_SERVER) && !defined(NO_WOLFSSH_CLIENT) && \
    !defined(SINGLE_THREADED) && !defined(WOLFSSH_TEST_BLOCK) && \
    !defined(NO_FILESYSTEM) && defined(WOLFSSH_KEYBOARD_INTERACTIVE)

const char *testText1 = "test";
const char *testText2 = "password";

byte *kbResponses[4];
word32 kbResponseLengths[4];
word32 kbResponseCount;
byte kbMultiRound = 0;
byte currentRound = 0;
byte unbalanced = 0;
/* What the client must see for each prompt's echo byte. */
byte kbExpectedEcho = 1;

WS_UserAuthData_Keyboard promptData;


static int serverUserAuth(byte authType, WS_UserAuthData* authData, void* ctx)
{
    WS_UserAuthData_Keyboard* prompts = (WS_UserAuthData_Keyboard*)ctx;

    if (ctx == NULL) {
        return WOLFSSH_USERAUTH_FAILURE;
    }

    if (authType != WOLFSSH_USERAUTH_KEYBOARD &&
            authType != WOLFSSH_USERAUTH_KEYBOARD_SETUP) {
        return WOLFSSH_USERAUTH_FAILURE;
    }

    if (authType == WOLFSSH_USERAUTH_KEYBOARD_SETUP) {
        WMEMCPY(&authData->sf.keyboard, prompts,
            sizeof(WS_UserAuthData_Keyboard));
        return WS_SUCCESS;
    }

    if (authData->sf.keyboard.responseCount != kbResponseCount) {
        return WOLFSSH_USERAUTH_FAILURE;
    }

    for (word32 resp = 0; resp < kbResponseCount; resp++) {
        if (authData->sf.keyboard.responseLengths[resp] !=
                kbResponseLengths[resp]) {
            return WOLFSSH_USERAUTH_FAILURE;

        }
        if (WSTRNCMP((const char*)authData->sf.keyboard.responses[resp],
                    (const char*)kbResponses[resp],
                    kbResponseLengths[resp]) != 0) {
            return WOLFSSH_USERAUTH_FAILURE;
        }
    }
    if (kbMultiRound && currentRound == 0) {
        currentRound++;
        kbResponses[0] = (byte*)testText2;
        kbResponseLengths[0] = 8;
        return WOLFSSH_USERAUTH_SUCCESS_ANOTHER;
    }
    return WOLFSSH_USERAUTH_SUCCESS;
}

static THREAD_RETURN WOLFSSH_THREAD server_thread(void* args)
{
    thread_args* serverArgs;
    int ret = WS_SUCCESS;
    word16 port = 0;
    WOLFSSH_CTX* ctx = NULL;
    WOLFSSH* ssh = NULL;
    byte buf[EXAMPLE_KEYLOAD_BUFFER_SZ];
    byte* keyLoadBuf;
    int peerEcc = 1;
    word32 bufSz;
    WS_SOCKET_T listenFd = WOLFSSH_SOCKET_INVALID;
    WS_SOCKET_T clientFd = WOLFSSH_SOCKET_INVALID;
    SOCKADDR_IN_T clientAddr;
    socklen_t     clientAddrSz = sizeof(clientAddr);

    serverArgs = (thread_args*) args;
    serverArgs->return_code = EXIT_SUCCESS;

    promptData.promptCount = kbResponseCount;
    promptData.promptName = NULL;
    promptData.promptNameSz = 0;
    promptData.promptInstruction = NULL;
    promptData.promptInstructionSz = 0;
    promptData.promptLanguage = NULL;
    promptData.promptLanguageSz = 0;
    if (kbResponseCount) {
        promptData.prompts =
            (byte**)WMALLOC(sizeof(byte*) * kbResponseCount, NULL, 0);
        if (promptData.prompts == NULL) {
            ES_ERROR("Could not allocate prompts\n");
        }
        promptData.promptLengths =
            (word32*)WMALLOC(sizeof(word32) * kbResponseCount, NULL, 0);
        if (promptData.promptLengths == NULL) {
            WFREE(promptData.prompts, NULL, 0);
            ES_ERROR("Could not allocate promptLengths\n");
        }
        promptData.promptEcho =
            (byte*)WMALLOC(sizeof(byte) * kbResponseCount, NULL, 0);
        if (promptData.promptEcho == NULL) {
            WFREE(promptData.prompts, NULL, 0);
            WFREE(promptData.promptLengths, NULL, 0);
            ES_ERROR("Could not allocate promptEcho\n");
        }
        for (word32 prompt = 0; prompt < kbResponseCount; prompt++) {
            promptData.prompts[prompt] = (byte*)"Password: ";
            promptData.promptLengths[prompt] = 10;
            /* Not 0 or 1, so the client sees whether the sender canonicalized
             * the boolean. */
            promptData.promptEcho[prompt] = 0x42;
        }
    }
    else {
        promptData.prompts = NULL;
        promptData.promptLengths = NULL;
        promptData.promptEcho = NULL;
    }


    tcp_listen(&listenFd, &port, 1);
    SignalTcpReady(serverArgs->signal, port);

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    if (ctx == NULL) {
        ES_ERROR("Couldn't allocate SSH CTX data.\n");
    }

    wolfSSH_SetUserAuth(ctx, serverUserAuth);
    ssh = wolfSSH_new(ctx);
    if (ssh == NULL) {
        ES_ERROR("Couldn't allocate SSH data.\n");
    }
    keyLoadBuf = buf;
    bufSz = EXAMPLE_KEYLOAD_BUFFER_SZ;
    wolfSSH_SetUserAuthCtx(ssh, &promptData);

    bufSz = load_key(peerEcc, keyLoadBuf, bufSz);
    if (bufSz == 0) {
        ES_ERROR("Couldn't load first key file.\n");
    }
    if (wolfSSH_CTX_UsePrivateKey_buffer(ctx, keyLoadBuf, bufSz,
                                         WOLFSSH_FORMAT_ASN1) < 0) {
        ES_ERROR("Couldn't use first key buffer.\n");
    }

    clientFd = accept(listenFd, (struct sockaddr*)&clientAddr, &clientAddrSz);
    if (clientFd == -1) {
        ES_ERROR("tcp accept failed\n");
    }
    wolfSSH_set_fd(ssh, (int)clientFd);

    ret = wolfSSH_accept(ssh);
    if (ret && !unbalanced) {
        ES_ERROR("wolfSSH Accept Error\n");
    }

    ret = wolfSSH_shutdown(ssh);
    if (ret == WS_SOCKET_ERROR_E) {
        /* fine on shutdown */
        ret = WS_SUCCESS;
#if DEFAULT_HIGHWATER_MARK < 8000
        if (ret == WS_REKEYING) {
            ret = WS_SUCCESS;
        }
#endif
    }
    if (promptData.promptCount > 0) {
        WFREE(promptData.promptLengths, NULL, 0);
        WFREE(promptData.prompts, NULL, 0);
        WFREE(promptData.promptEcho, NULL, 0);
    }


    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);

    if (ret) {
        ES_ERROR("wolfSSH Shutdown Error\n");
    }

    WOLFSSL_RETURN_FROM_THREAD(0);
}

static int keyboardUserAuth(byte authType, WS_UserAuthData* authData, void* ctx)
{
    (void) ctx;
    int ret = WOLFSSH_USERAUTH_INVALID_AUTHTYPE;

    if (authType == WOLFSSH_USERAUTH_KEYBOARD) {
        AssertIntEQ(kbResponseCount, authData->sf.keyboard.promptCount);
        for (word32 prompt = 0; prompt < kbResponseCount; prompt++) {
            AssertStrEQ("Password: ", authData->sf.keyboard.prompts[prompt]);
            /* RFC 4251 section 5: whatever the server stored, the wire
             * carries the canonical 0 or 1. */
            AssertIntEQ(authData->sf.keyboard.promptEcho[prompt],
                    kbExpectedEcho);
        }

        authData->sf.keyboard.responseCount = kbResponseCount;
        if (unbalanced) {
            authData->sf.keyboard.responseCount++;
        }
        authData->sf.keyboard.responseLengths = kbResponseLengths;
        authData->sf.keyboard.responses = (byte**)kbResponses;
        ret = WS_SUCCESS;
    }
    return ret;
}

static int basic_client_connect(WOLFSSH_CTX** ctx, WOLFSSH** ssh, int port)
{
    SOCKET_T sockFd = WOLFSSH_SOCKET_INVALID;
    SOCKADDR_IN_T clientAddr;
    socklen_t clientAddrSz = sizeof(clientAddr);
    int ret = WS_SUCCESS;
    char* host = (char*)wolfSshIp;
    const char* username = "test";

    if (ctx == NULL || ssh == NULL) {
        return WS_BAD_ARGUMENT;
    }

    *ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    if (*ctx == NULL) {
        return WS_BAD_ARGUMENT;
    }

    wolfSSH_CTX_SetPublicKeyCheck(*ctx, AcceptAnyServerHostKey);
    wolfSSH_SetUserAuth(*ctx, keyboardUserAuth);
    *ssh = wolfSSH_new(*ctx);
    if (*ssh == NULL) {
        wolfSSH_CTX_free(*ctx);
        *ctx = NULL;
        return WS_MEMORY_E;
    }

    build_addr(&clientAddr, host, port);
    tcp_socket(&sockFd, ((struct sockaddr_in *)&clientAddr)->sin_family);
    ret = connect(sockFd, (const struct sockaddr *)&clientAddr, clientAddrSz);
    if (ret != 0){
        wolfSSH_free(*ssh);
        wolfSSH_CTX_free(*ctx);
        *ctx = NULL;
        *ssh = NULL;
        WCLOSESOCKET(sockFd);
        return ret;
    }

    ret = wolfSSH_SetUsername(*ssh, username);
    if (ret != WS_SUCCESS) {
        wolfSSH_free(*ssh);
        wolfSSH_CTX_free(*ctx);
        *ctx = NULL;
        *ssh = NULL;
        WCLOSESOCKET(sockFd);
        fprintf(stderr, "line= %d\n", __LINE__);
        return ret;
    }

    ret = wolfSSH_set_fd(*ssh, (int)sockFd);
    if (ret != WS_SUCCESS) {
        fprintf(stderr, "line= %d\n", __LINE__);
        wolfSSH_free(*ssh);
        wolfSSH_CTX_free(*ctx);
        *ctx = NULL;
        *ssh = NULL;
        WCLOSESOCKET(sockFd);
        return ret;
    }

    ret = wolfSSH_connect(*ssh);

    return ret;
}

static void test_client(void)
{
    int ret;
    thread_args serverArgs;
    tcp_ready ready;
    WOLFSSH_CTX* ctx = NULL;
    WOLFSSH*     ssh = NULL;
    THREAD_TYPE serThread;
    WS_SOCKET_T clientFd;

    serverArgs.signal = &ready;
    InitTcpReady(serverArgs.signal);
    ThreadStart(server_thread, (void*)&serverArgs, &serThread);
    WaitTcpReady(&ready);

    ret = basic_client_connect(&ctx, &ssh, ready.port);

    /* for the unbalanced auth test */
    if (unbalanced) {
        AssertIntEQ(ret, WS_FATAL_ERROR);
    }
    else {
        AssertIntEQ(ret, WS_SUCCESS);
    }

    AssertNotNull(ctx);
    AssertNotNull(ssh);
    ret = wolfSSH_shutdown(ssh);
    if (ret == WS_SOCKET_ERROR_E) {
        /* fine on shutdown */
        ret = WS_SUCCESS;
    }
#if DEFAULT_HIGHWATER_MARK < 8000
    if (ret == WS_REKEYING) {
        ret = WS_SUCCESS;
    }
#endif

    if (!unbalanced) {
        AssertIntEQ(ret, WS_SUCCESS);
    }


    /* close client socket down */
    clientFd = wolfSSH_get_fd(ssh);
    WCLOSESOCKET(clientFd);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);

    ThreadJoin(serThread);
#if DEFAULT_HIGHWATER_MARK < 8000
    if (serverArgs.return_code == WS_REKEYING) {
        serverArgs.return_code = WS_SUCCESS;
    }
#endif
    if (!unbalanced) {
        AssertIntEQ(serverArgs.return_code, WS_SUCCESS);
    }
    FreeTcpReady(&ready);
}

static void test_basic_KeyboardInteractive(void)
{
    printf("Testing single prompt / response\n");
    kbResponses[0] = (byte*)testText1;
    kbResponseLengths[0] = 4;
    kbResponseCount = 1;

    test_client();
}

static void test_empty_KeyboardInteractive(void)
{
    printf("Testing empty prompt / no response\n");
    kbResponses[0] = NULL;
    kbResponseLengths[0] = 0;
    kbResponseCount = 0;

    test_client();
}

static void test_multi_prompt_KeyboardInteractive(void)
{
    printf("Testing multiple prompts\n");
    kbResponses[0] = (byte*)testText1;
    kbResponses[1] = (byte*)testText2;
    kbResponseLengths[0] = 4;
    kbResponseLengths[1] = 8;
    kbResponseCount = 2;

    test_client();
}

static void test_multi_round_KeyboardInteractive(void)
{
    printf("Testing multiple prompt rounds\n");
    kbResponses[0] = (byte*)testText1;
    kbResponseLengths[0] = 4;
    kbResponseCount = 1;
    kbMultiRound = 1;

    test_client();
    AssertIntEQ(currentRound, 1);
    currentRound = 0;
    kbMultiRound = 0;
}

static void test_unbalanced_client_KeyboardInteractive(void)
{
    printf("Testing too many responses\n");
    kbResponses[0] = (byte*)testText1;
    kbResponseLengths[0] = 4;
    kbResponseCount = 1;
    unbalanced = 1;

    test_client();
    unbalanced = 0;
}

/* -----------------------------------------------------------------------
 * Keyboard-interactive auth: unknown callback return value must not grant
 * authentication (issue 2486)
 * ----------------------------------------------------------------------- */

/* Server userAuth callback for test_invalid_cb_keyboard.
 * KEYBOARD_SETUP is handled normally so the exchange reaches
 * DoUserAuthInfoResponse.  For the KEYBOARD (response-validation) step the
 * callback returns -999, an out-of-enum value, to exercise the default else
 * branch in DoUserAuthInfoResponse. */
static int invalidKbServerAuth(byte authType, WS_UserAuthData* authData,
                                void* ctx)
{
    WS_UserAuthData_Keyboard* prompts = (WS_UserAuthData_Keyboard*)ctx;

    if (authType == WOLFSSH_USERAUTH_KEYBOARD_SETUP) {
        WMEMCPY(&authData->sf.keyboard, prompts, sizeof(WS_UserAuthData_Keyboard));
        return WS_SUCCESS;
    }
    if (authType == WOLFSSH_USERAUTH_KEYBOARD)
        return -999; /* unknown value: exercises default else; authFailure=1 */
    return WOLFSSH_USERAUTH_FAILURE;
}

/* Server thread for test_invalid_cb_keyboard.  Sets up one keyboard prompt and
 * registers invalidKbServerAuth.  Stores the return code cleanly (no ES_ERROR
 * abort) so the test can assert on it. */
static THREAD_RETURN WOLFSSH_THREAD kb_invalid_server_thread(void* args)
{
    thread_args* serverArgs = (thread_args*)args;
    int ret = WS_SUCCESS;
    word16 port = 0;
    WOLFSSH_CTX* ctx = NULL;
    WOLFSSH* ssh = NULL;
    byte buf[EXAMPLE_KEYLOAD_BUFFER_SZ];
    word32 bufSz;
    WS_SOCKET_T listenFd = WOLFSSH_SOCKET_INVALID;
    WS_SOCKET_T clientFd = WOLFSSH_SOCKET_INVALID;
    SOCKADDR_IN_T clientAddr;
    socklen_t clientAddrSz = sizeof(clientAddr);
    WS_UserAuthData_Keyboard localPrompts;
    byte* kbPrompts[1];
    word32 kbPromptLengths[1];
    byte kbPromptEcho[1];

    serverArgs->return_code = EXIT_SUCCESS;

    kbPrompts[0]       = (byte*)"Password: ";
    kbPromptLengths[0] = 10;
    kbPromptEcho[0]    = 0;
    WMEMSET(&localPrompts, 0, sizeof(localPrompts));
    localPrompts.promptCount   = 1;
    localPrompts.prompts       = kbPrompts;
    localPrompts.promptLengths = kbPromptLengths;
    localPrompts.promptEcho    = kbPromptEcho;

    tcp_listen(&listenFd, &port, 1);
    SignalTcpReady(serverArgs->signal, port);

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    if (ctx == NULL) { serverArgs->return_code = WS_MEMORY_E; goto cleanup; }

    wolfSSH_SetUserAuth(ctx, invalidKbServerAuth);

    ssh = wolfSSH_new(ctx);
    if (ssh == NULL) { serverArgs->return_code = WS_MEMORY_E; goto cleanup; }

    wolfSSH_SetUserAuthCtx(ssh, &localPrompts);

    bufSz = (word32)load_key(1, buf, sizeof(buf));
    if (bufSz == 0) bufSz = (word32)load_key(0, buf, sizeof(buf));
    if (bufSz == 0 || wolfSSH_CTX_UsePrivateKey_buffer(ctx, buf, bufSz,
                                         WOLFSSH_FORMAT_ASN1) < 0) {
        serverArgs->return_code = WS_BAD_FILE_E; goto cleanup;
    }

    clientFd = accept(listenFd, (struct sockaddr*)&clientAddr, &clientAddrSz);
    if (clientFd == WOLFSSH_SOCKET_INVALID) {
        serverArgs->return_code = WS_SOCKET_ERROR_E; goto cleanup;
    }
    wolfSSH_set_fd(ssh, (int)clientFd);

    ret = wolfSSH_accept(ssh);
    serverArgs->return_code = ret;

cleanup:
    if (ssh != NULL && clientFd != WOLFSSH_SOCKET_INVALID)
        wolfSSH_shutdown(ssh);
    if (ssh != NULL) wolfSSH_free(ssh);
    if (ctx != NULL) wolfSSH_CTX_free(ctx);
    if (clientFd != WOLFSSH_SOCKET_INVALID) WCLOSESOCKET(clientFd);
    if (listenFd != WOLFSSH_SOCKET_INVALID) WCLOSESOCKET(listenFd);

    WOLFSSL_RETURN_FROM_THREAD(0);
}

/* Test: server keyboard-interactive callback returning an unknown value must
 * not grant authentication.  Flow:
 *   1. Server provides one prompt; client sends one response.
 *   2. Server callback returns -999 -> authFailure=1 -> SendUserAuthFailure
 *      (else branch in DoUserAuthInfoResponse hit).
 *   3. Client retries keyboard auth; after ssh->kbAuthAttempts reaches 3 the
 *      client stops trying keyboard and DoUserAuthFailure returns WS_USER_AUTH_E.
 *   4. wolfSSH_connect() returns WS_FATAL_ERROR; server return_code != WS_SUCCESS. */
static void test_invalid_cb_keyboard(void)
{
    thread_args   serverArgs;
    tcp_ready     ready;
    THREAD_TYPE   serThread;
    WOLFSSH_CTX*  clientCtx = NULL;
    WOLFSSH*      clientSsh = NULL;
    SOCKET_T      sockFd    = WOLFSSH_SOCKET_INVALID;
    SOCKADDR_IN_T clientAddr;
    socklen_t     clientAddrSz = sizeof(clientAddr);
    int ret;

    printf("Testing keyboard-interactive auth with unknown callback return value\n");

    kbResponses[0]       = (byte*)testText1;
    kbResponseLengths[0] = 4;
    kbResponseCount      = 1;
    /* This server stores 0, which must arrive as 0. */
    kbExpectedEcho       = 0;

    serverArgs.signal          = &ready;
    serverArgs.pubkeyServerCtx = NULL;
    serverArgs.userAuth        = NULL;
    serverArgs.caCert          = NULL;
    serverArgs.caCertSz        = 0;
    InitTcpReady(serverArgs.signal);

    ThreadStart(kb_invalid_server_thread, (void*)&serverArgs, &serThread);
    WaitTcpReady(&ready);

    clientCtx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    AssertNotNull(clientCtx);
    wolfSSH_CTX_SetPublicKeyCheck(clientCtx, AcceptAnyServerHostKey);
    wolfSSH_SetUserAuth(clientCtx, keyboardUserAuth);

    clientSsh = wolfSSH_new(clientCtx);
    AssertNotNull(clientSsh);
    wolfSSH_SetUsername(clientSsh, "test");

    build_addr(&clientAddr, (char*)wolfSshIp, ready.port);
    tcp_socket(&sockFd, ((struct sockaddr_in*)&clientAddr)->sin_family);
    AssertIntEQ(connect(sockFd, (const struct sockaddr*)&clientAddr,
                        clientAddrSz), 0);
    wolfSSH_set_fd(clientSsh, (int)sockFd);

    ret = wolfSSH_connect(clientSsh);
    AssertIntEQ(ret, WS_FATAL_ERROR);

    wolfSSH_shutdown(clientSsh);
    WCLOSESOCKET(sockFd);
    wolfSSH_free(clientSsh);
    wolfSSH_CTX_free(clientCtx);

    ThreadJoin(serThread);
    AssertIntNE(serverArgs.return_code, WS_SUCCESS); /* auth must NOT be granted */

    kbExpectedEcho = 1;
    FreeTcpReady(&ready);
}

#endif /* WOLFSSH_TEST_BLOCK */

/* The last four conditions are not used by these tests directly, but they
 * gate the body of wolfSSH_AuthTest() that calls them. Without them the
 * definitions go unreferenced and -Wunused-function fails the build. */
#if defined(WOLFSSH_TERM) && defined(WOLFSSH_KEYBOARD_INTERACTIVE) && \
    !defined(USE_WINDOWS_API) && !defined(NO_FILESYSTEM) && \
    !defined(NO_WOLFSSH_SERVER) && !defined(NO_WOLFSSH_CLIENT) && \
    !defined(SINGLE_THREADED) && !defined(WOLFSSH_TEST_BLOCK)

/* Fills in an authData for an INFO_REQUEST carrying promptCount prompts. */
static void KbSetupAuthData(WS_UserAuthData* authData, word32 promptCount,
        byte** prompts, byte* promptEcho)
{
    WMEMSET(authData, 0, sizeof(*authData));
    authData->type = WOLFSSH_USERAUTH_KEYBOARD;
    authData->sf.keyboard.promptCount = promptCount;
    authData->sf.keyboard.prompts = prompts;
    authData->sf.keyboard.promptEcho = promptEcho;
}


/* A server offering more prompts than stdin can answer must leave no
 * unpopulated response slot for ClientFreeBuffers() to walk. stdin is
 * redirected here, so ClientSetEcho() logs terminal-settings warnings. */
static void test_ClientUserAuth_keyboardEof(void)
{
    WS_UserAuthData authData;
    byte* prompts[2];
    byte  promptEcho[2];
    int   ret;

    printf("Testing keyboard-interactive with EOF on stdin\n");

    prompts[0] = (byte*)"first: ";
    prompts[1] = (byte*)"second: ";
    promptEcho[0] = 1;
    promptEcho[1] = 1;

    KbSetupAuthData(&authData, 2, prompts, promptEcho);

    AssertNotNull(freopen("/dev/null", "r", stdin));
    ret = ClientUserAuth(WOLFSSH_USERAUTH_KEYBOARD, &authData, NULL);
    AssertIntNE(ret, WOLFSSH_USERAUTH_SUCCESS);
    AssertIntEQ(authData.sf.keyboard.responseCount, 0);

    ClientFreeBuffers(NULL, NULL, NULL);
}


/* An INFO_REQUEST with no prompts allocates nothing, so the response arrays
 * stay NULL and the library must not walk them. */
static void test_ClientUserAuth_keyboardZeroPrompts(void)
{
    WS_UserAuthData authData;
    int ret;

    printf("Testing keyboard-interactive with no prompts\n");

    KbSetupAuthData(&authData, 0, NULL, NULL);
    ret = ClientUserAuth(WOLFSSH_USERAUTH_KEYBOARD, &authData, NULL);
    AssertIntEQ(ret, WOLFSSH_USERAUTH_SUCCESS);
    AssertIntEQ(authData.sf.keyboard.responseCount, 0);
    AssertNull(authData.sf.keyboard.responses);
    AssertNull(authData.sf.keyboard.responseLengths);

    ClientFreeBuffers(NULL, NULL, NULL);
}


/* The server may send an INFO_REQUEST for every round; each one must
 * release the previous round's responses. The leak is only observable
 * under a sanitizer; these asserts cover the per-round responses. */
static void test_ClientUserAuth_keyboardRounds(void)
{
    WS_UserAuthData authData;
    byte* prompts[1];
    byte  promptEcho[1];
    const char* fname = "keyboard_rounds.txt";
    WFILE* f = NULL;
    int   ret;

    printf("Testing keyboard-interactive over multiple rounds\n");

    prompts[0] = (byte*)"password: ";
    promptEcho[0] = 0;

    AssertIntEQ(WFOPEN(NULL, &f, fname, "w"), 0);
    AssertNotNull(f);
    AssertIntGT(fprintf(f, "roundone\nroundtwo\n"), 0);
    WFCLOSE(NULL, f);

    AssertNotNull(freopen(fname, "r", stdin));
    /* Unlink while stdin holds it open. The data stays readable and no file
     * is left in the CWD if an assert below aborts the test. Avoids WREMOVE,
     * which port.h only defines for SFTP, SCP, and SSHD builds. */
    AssertIntEQ(remove(fname), 0);

    KbSetupAuthData(&authData, 1, prompts, promptEcho);
    ret = ClientUserAuth(WOLFSSH_USERAUTH_KEYBOARD, &authData, NULL);
    AssertIntEQ(ret, WOLFSSH_USERAUTH_SUCCESS);
    AssertIntEQ(authData.sf.keyboard.responseCount, 1);
    AssertIntEQ(authData.sf.keyboard.responseLengths[0], 8);
    AssertIntEQ(WSTRCMP((char*)authData.sf.keyboard.responses[0],
                "roundone"), 0);

    KbSetupAuthData(&authData, 1, prompts, promptEcho);
    ret = ClientUserAuth(WOLFSSH_USERAUTH_KEYBOARD, &authData, NULL);
    AssertIntEQ(ret, WOLFSSH_USERAUTH_SUCCESS);
    AssertIntEQ(authData.sf.keyboard.responseCount, 1);
    AssertIntEQ(authData.sf.keyboard.responseLengths[0], 8);
    AssertIntEQ(WSTRCMP((char*)authData.sf.keyboard.responses[0],
                "roundtwo"), 0);

    ClientFreeBuffers(NULL, NULL, NULL);
    /* Leave stdin somewhere harmless for whatever test runs next. */
    AssertNotNull(freopen("/dev/null", "r", stdin));
}


/* A retry with a shorter password leaves nothing of the longer one,
 * ClientClearPassword() wipes the buffer the library was handed, and a
 * failed read leaves nothing of the last password. */
static void test_ClientUserAuth_passwordWiped(void)
{
    WS_UserAuthData authData;
    const char* fname = "password_wiped.txt";
    WFILE* f = NULL;
    const byte* pw;
    word32 i;
    int ret;

    printf("Testing the password buffer is wiped\n");

    AssertIntEQ(WFOPEN(NULL, &f, fname, "w"), 0);
    AssertNotNull(f);
    AssertIntGT(fprintf(f, "longerpassword\nshort\nagain\n"), 0);
    WFCLOSE(NULL, f);
    AssertNotNull(freopen(fname, "r", stdin));
    AssertIntEQ(remove(fname), 0);

    WMEMSET(&authData, 0, sizeof(authData));
    authData.type = WOLFSSH_USERAUTH_PASSWORD;
    ret = ClientUserAuth(WOLFSSH_USERAUTH_PASSWORD, &authData, NULL);
    AssertIntEQ(ret, WOLFSSH_USERAUTH_SUCCESS);
    AssertIntEQ(authData.sf.password.passwordSz, 14);

    WMEMSET(&authData, 0, sizeof(authData));
    authData.type = WOLFSSH_USERAUTH_PASSWORD;
    ret = ClientUserAuth(WOLFSSH_USERAUTH_PASSWORD, &authData, NULL);
    AssertIntEQ(ret, WOLFSSH_USERAUTH_SUCCESS);
    AssertIntEQ(authData.sf.password.passwordSz, 5);
    pw = authData.sf.password.password;
    AssertIntEQ(WMEMCMP(pw, "short", 6), 0);
    for (i = 6; i < 16; i++)
        AssertIntEQ(pw[i], 0);

    ClientClearPassword();
    for (i = 0; i < 16; i++)
        AssertIntEQ(pw[i], 0);

    WMEMSET(&authData, 0, sizeof(authData));
    authData.type = WOLFSSH_USERAUTH_PASSWORD;
    ret = ClientUserAuth(WOLFSSH_USERAUTH_PASSWORD, &authData, NULL);
    AssertIntEQ(ret, WOLFSSH_USERAUTH_SUCCESS);
    AssertIntEQ(WMEMCMP(pw, "again", 6), 0);

    /* stdin is at EOF */
    WMEMSET(&authData, 0, sizeof(authData));
    authData.type = WOLFSSH_USERAUTH_PASSWORD;
    ret = ClientUserAuth(WOLFSSH_USERAUTH_PASSWORD, &authData, NULL);
    AssertIntEQ(ret, WOLFSSH_USERAUTH_FAILURE);
    AssertNull(authData.sf.password.password);
    for (i = 0; i < 16; i++)
        AssertIntEQ(pw[i], 0);

    ClientFreeBuffers(NULL, NULL, NULL);
    AssertNotNull(freopen("/dev/null", "r", stdin));
}

/* Server-supplied keyboard-interactive strings reach the terminal with a
 * '.' for each control byte and each byte 0x80 and up. */
static void test_ClientUserAuth_keyboardFiltered(void)
{
    WS_UserAuthData authData;
    byte* prompts[1];
    byte  promptEcho[1];
    const char* inName = "kb_filter_in.txt";
    const char* outName = "kb_filter_out.txt";
    WFILE* f = NULL;
    WFILE* outFile = NULL;
    char out[512];
    size_t outSz;
    size_t i;
    int savedStdout;
    int ret;

    printf("Testing keyboard-interactive strings are filtered\n");

    prompts[0] = (byte*)"p\rq\x9b\x7f: ";
    promptEcho[0] = 1;

    AssertIntEQ(WFOPEN(NULL, &f, inName, "w"), 0);
    AssertNotNull(f);
    AssertIntGT(fprintf(f, "resp\n"), 0);
    WFCLOSE(NULL, f);
    AssertNotNull(freopen(inName, "r", stdin));
    AssertIntEQ(remove(inName), 0);

    KbSetupAuthData(&authData, 1, prompts, promptEcho);
    authData.sf.keyboard.promptName = (byte*)"a\x1b[2Jb";
    authData.sf.keyboard.promptInstruction =
        (byte*)"\xc2\x9b x \xc3\xa9\t\xa0\xe0\x82\x9b.";

    /* Capture through the descriptor alone, leaving the stdout FILE and its
     * buffering mode as they were. The capture file is unlinked while open
     * so nothing is left behind if an assert aborts. */
    AssertIntEQ(WFOPEN(NULL, &outFile, outName, "w+"), 0);
    AssertNotNull(outFile);
    AssertIntEQ(remove(outName), 0);
    fflush(stdout);
    savedStdout = dup(STDOUT_FILENO);
    AssertTrue(savedStdout >= 0);
    AssertTrue(dup2(fileno(outFile), STDOUT_FILENO) >= 0);
    ret = ClientUserAuth(WOLFSSH_USERAUTH_KEYBOARD, &authData, NULL);
    fflush(stdout);
    AssertTrue(dup2(savedStdout, STDOUT_FILENO) >= 0);
    close(savedStdout);

    AssertIntEQ(ret, WOLFSSH_USERAUTH_SUCCESS);
    AssertIntEQ(authData.sf.keyboard.responseCount, 1);

    rewind(outFile);
    outSz = fread(out, 1, sizeof(out) - 1, outFile);
    WFCLOSE(NULL, outFile);
    out[outSz] = '\0';

    AssertNotNull(WSTRSTR(out, "a.[2Jb\n"));
    AssertNotNull(WSTRSTR(out, ".. x ..\t.....\n"));
    AssertNotNull(WSTRSTR(out, "p.q..: "));
    for (i = 0; i < outSz; i++) {
        AssertTrue((byte)out[i] < 0x7F);
        AssertTrue((byte)out[i] >= 0x20 || out[i] == '\t' ||
                out[i] == '\n');
    }

    ClientFreeBuffers(NULL, NULL, NULL);
    AssertNotNull(freopen("/dev/null", "r", stdin));
}

#endif /* keyboard-interactive ClientUserAuth tests */

int wolfSSH_AuthTest(int argc, char** argv)
{
    (void) argc;
    (void) argv;

#if defined(NO_WOLFSSH_SERVER) || defined(NO_WOLFSSH_CLIENT) || \
    defined(SINGLE_THREADED) || defined(WOLFSSH_TEST_BLOCK) || \
    (defined(NO_SHA256) && \
     (defined(NO_FILESYSTEM) || !defined(WOLFSSH_KEYBOARD_INTERACTIVE)))
    return 77;
#else

#if defined(DEBUG_WOLFSSH)
    wolfSSH_Debugging_ON();
#endif

    AssertIntEQ(wolfSSH_Init(), WS_SUCCESS);

    #if defined(FIPS_VERSION_GE) && FIPS_VERSION_GE(5,2)
    {
        int i;
        for (i = 0; i < FIPS_CAST_COUNT; i++) {
            AssertIntEQ(wc_RunCast_fips(i), WS_SUCCESS);
        }
    }
    #endif /* HAVE_FIPS */

    /* Public-key auth integration tests (issue 2483) */
#if !defined(NO_SHA256)
#ifndef WOLFSSH_NO_RSA
    test_pubkey_auth_rsa();
    test_pubkey_auth_rsa_bad_sig();
#if defined(WOLFSSH_CERTS) && defined(WOLFSSH_NO_SHA1_SOFT_DISABLE) && \
    !defined(WOLFSSH_NO_SSH_RSA_SHA1)
    test_pubkey_auth_rsacert();
    test_pubkey_auth_rsacert_bad_sig();
#endif
#endif
#ifndef WOLFSSH_NO_ECDSA
    test_pubkey_auth_ecc();
#ifdef HAVE_ECC_KEY_EXPORT
    test_pubkey_auth_ecc_bad_sig();
#endif
#endif
#if !defined(WOLFSSH_NO_RSA) && !defined(WOLFSSH_NO_ECDSA)
    test_pubkey_auth_wrong_key();
#endif
#if !defined(WOLFSSH_NO_ED25519) && defined(HAVE_ED25519) && \
    defined(HAVE_ED25519_MAKE_KEY) && defined(HAVE_ED25519_KEY_EXPORT)
    test_pubkey_auth_ed25519_privonly_hostkey();
#endif
#if !defined(WOLFSSH_NO_ECDSA) && !defined(WOLFSSH_NO_RSA) && \
    defined(HAVE_ECC_KEY_EXPORT)
    test_pubkey_auth_ecdsa_privonly_hostkey();
#endif
#if !defined(WOLFSSH_NO_MLDSA) && !defined(WOLFSSH_NO_MLDSA44) && \
    defined(WOLFSSL_MLDSA_PRIVATE_KEY) && !defined(WOLFSSL_MLDSA_NO_ASN1) && \
    !defined(WOLFSSL_MLDSA_NO_MAKE_KEY)
    test_pubkey_load_mldsa_privonly_hostkey();
    #if defined(WOLFSSH_HAVE_MLDSA_DERIVE_PUB) && !defined(WOLFSSH_NO_ECDSA)
    test_pubkey_auth_mldsa_privonly_hostkey();
    #endif
    #if defined(WOLFSSH_HAVE_MLDSA_DERIVE_PUB) && \
        !defined(WOLFSSH_NO_ECDSA) && defined(WOLFSSH_CERTS) && \
        defined(WOLFSSL_CERT_GEN) && defined(WOLFSSH_NO_FPKI)
    test_pubkey_auth_mldsa_privonly_hostcert();
    #endif
    #if defined(WOLFSSH_HAVE_MLDSA_DERIVE_PUB) && \
        defined(WOLFSSL_MLDSA_PUBLIC_KEY) && \
        (!defined(WOLFSSH_NO_ECDSA) || !defined(WOLFSSH_NO_RSA))
    test_pubkey_auth_mldsa_privonly_userkey();
    #endif
#endif
#endif /* !NO_SHA256 */

    /* Keyboard-interactive auth tests */
#if !defined(NO_FILESYSTEM) && defined(WOLFSSH_KEYBOARD_INTERACTIVE)
    test_basic_KeyboardInteractive();
    test_empty_KeyboardInteractive();
    test_multi_prompt_KeyboardInteractive();
    test_multi_round_KeyboardInteractive();
    test_unbalanced_client_KeyboardInteractive();
#endif

#if defined(WOLFSSH_TERM) && defined(WOLFSSH_KEYBOARD_INTERACTIVE) && \
    !defined(USE_WINDOWS_API) && !defined(NO_FILESYSTEM)
    test_ClientUserAuth_keyboardEof();
    test_ClientUserAuth_keyboardZeroPrompts();
    test_ClientUserAuth_keyboardRounds();
    test_ClientUserAuth_passwordWiped();
    test_ClientUserAuth_keyboardFiltered();
#endif

    /* Unknown callback return value must not grant auth (issue 2486) */
    test_invalid_cb_password();
#if !defined(NO_FILESYSTEM) && defined(WOLFSSH_KEYBOARD_INTERACTIVE)
    test_invalid_cb_keyboard();
#endif

    AssertIntEQ(wolfSSH_Cleanup(), WS_SUCCESS);

    return 0;
#endif
}

#ifndef NO_AUTHTEST_MAIN_DRIVER
int main(int argc, char** argv)
{
    return wolfSSH_AuthTest(argc, argv);
}
#endif


