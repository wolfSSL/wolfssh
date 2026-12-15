/* wolfssh-keygen.c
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
 * Key generation helper for the test scripts, so another SSH implementation
 * can be handed a key wolfSSH made. Writes a new private key of the named
 * type to stdout. Not installed; a build tree artifact only.
 *
 *     (umask 077; ./apps/wolfssh-keygen mldsa44-ed25519 > key) || exit 1
 *
 * Type names follow ssh-keygen -t. Exits 1 on a type this build can't make.
 */


#ifdef HAVE_CONFIG_H
    #include <config.h>
#endif
#ifdef WOLFSSL_USER_SETTINGS
    #include <wolfssl/wolfcrypt/settings.h>
#else
    #include <wolfssl/options.h>
#endif
#include <wolfssh/ssh.h>
#include <wolfssh/keygen.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>


int main(int argc, char** argv)
{
    byte* key = NULL;
    int keySz = 0;
    int ret = 1;

    if (argc != 2) {
        fprintf(stderr, "usage: %s mldsa44-ed25519\n", argv[0]);
        return 1;
    }
    if (wolfSSH_Init() != WS_SUCCESS) {
        fprintf(stderr, "couldn't initialize wolfSSH\n");
        return 1;
    }

    if (strcmp(argv[1], "mldsa44-ed25519") == 0) {
        keySz = wolfSSH_MakeMlDsaCompositeKey(NULL, 0,
                WOLFSSH_MLDSAKEY_44, WOLFSSH_COMPOSITE_TRAD_ED25519);
        if (keySz > 0) {
            key = (byte*)malloc(keySz);
        }
        if (key != NULL) {
            keySz = wolfSSH_MakeMlDsaCompositeKey(key, (word32)keySz,
                    WOLFSSH_MLDSAKEY_44, WOLFSSH_COMPOSITE_TRAD_ED25519);
        }
    }
    else {
        fprintf(stderr, "unknown key type %s\n", argv[1]);
    }

    /* The PEM comes back NUL terminated; the file gets the text alone. */
    if (key != NULL && keySz > 0 && key[keySz - 1] == '\0') {
        keySz--;
    }

    if (key != NULL && keySz > 0
            && fwrite(key, 1, (size_t)keySz, stdout) == (size_t)keySz
            && fflush(stdout) == 0) {
        ret = 0;
    }
    else if (key != NULL) {
        fprintf(stderr, "couldn't make a %s key (%d)\n", argv[1], keySz);
    }

    free(key);
    wolfSSH_Cleanup();
    return ret;
}
