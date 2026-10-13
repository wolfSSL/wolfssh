/* pbkdf-bcrypt.h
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


#ifndef _WOLFSSH_PBKDF_BCRYPT_H_
#define _WOLFSSH_PBKDF_BCRYPT_H_

#ifdef WOLFSSL_USER_SETTINGS
#include <wolfssl/wolfcrypt/settings.h>
#else
#include <wolfssl/options.h>
#endif
#include <wolfssl/wolfcrypt/types.h>
#include <wolfssh/settings.h>

#ifdef __cplusplus
extern "C" {
#endif


WOLFSSH_API int wolfSSH_pbkdf_bcrypt(
        const byte* pw, word32 pwSz,
        const byte* salt, word32 saltSz,
        word32 rounds,
        byte* key, word32 keySz, void* heap);


#ifdef WOLFSSH_TEST_INTERNAL

typedef struct blf_ctx {
    word32 S[4][256], P[18];
} blf_ctx;

WOLFSSH_API void wolfSSH_TestBlfInit(blf_ctx *bc);
WOLFSSH_API void wolfSSH_TestBlfKeyInit(blf_ctx *bc, byte *key, int len);
WOLFSSH_API void wolfSSH_TestBlfKeyCleanup(blf_ctx *bc);
WOLFSSH_API void wolfSSH_TestBlfEnc(blf_ctx *bc, word32 *data, int blocks);
WOLFSSH_API void wolfSSH_TestBlfDec(blf_ctx *bc, word32 *data, int blocks);

#endif /* WOLFSSH_TEST_INTERNAL */


#ifdef __cplusplus
}
#endif

#endif /* _WOLFSSH_PBKDF_BCRYPT_H_ */
