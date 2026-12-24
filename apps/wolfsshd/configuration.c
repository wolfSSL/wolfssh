/* configuration.c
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

#ifdef WOLFSSH_SSHD

/* Define POSIX feature-test macros before any system header (as auth.c does) so
 * fdopen/ftruncate/lstat/S_ISLNK are declared under strict -std= builds. */
#ifdef __linux__
    #ifndef _XOPEN_SOURCE
        #define _XOPEN_SOURCE
    #endif
    #ifndef _GNU_SOURCE
        #define _GNU_SOURCE
    #endif
#endif

/* functions for parsing out options from a config file and for handling loading
 * key/certs using the env. filesystem */

/* WOLFSSHD_STATIC is defined in configuration.h so configuration.c and auth.c
 * share the same test-visibility convention. */

#include <wolfssh/ssh.h>
#include <wolfssh/internal.h>
#include <wolfssh/log.h>
#include <wolfssh/port.h>
#include <wolfssl/wolfcrypt/wc_port.h>
#include <wolfssl/wolfcrypt/error-crypt.h>

#ifdef NO_INLINE
    #include <wolfssh/misc.h>
#else
    #define WOLFSSH_MISC_INCLUDED
    #include "src/misc.c"
#endif

#include "configuration.h"

#ifndef _WIN32
#include <dirent.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <errno.h>
#include <sys/socket.h>
#include <netdb.h>
#endif
#ifdef _WIN32
#include <process.h>
#endif
#ifdef HAVE_LIMITS_H
    #include <limits.h>
#endif

struct WOLFSSHD_CONFIG {
    void* heap;
    char* usrAppliesTo;   /* NULL means all users */
    char* groupAppliesTo; /* NULL means all groups */
    char* banner;
    char* chrootDir;
    char* ciphers;
    char* hostKeyFile[WOLFSSHD_MAX_HOST_KEYS];
    char* hostCertFile;
    char* userCAKeysFile;
#ifdef WOLFSSHD_WIN_STORE_CONFIG
    char* hostKeyStore;
    char* hostKeyStoreSubject;
    char* hostKeyStoreFlags;
#endif /* WOLFSSHD_WIN_STORE_CONFIG */
    char* hostKeyAlgos;
    char* kekAlgos;
    char* listenAddress;
    char* authKeysFile;
    char* forceCmd;
    char* pidFile;
    char* authorizedUPNDomains; /* allowlist of UPN realms for cert auth */
#ifdef WOLFSSHD_WIN_STORE_CONFIG
    char* winUserStores;
    char* winUserDwFlags;
    char* winUserPvPara;
#endif /* WOLFSSHD_WIN_STORE_CONFIG */
    WOLFSSHD_CONFIG* next; /* next config in list */
    WOLFSSHD_CONFIG* head; /* global config the Match nodes branch from */
    /* one bit per OPT_ tag, set when this node set that keyword itself rather
     * than inheriting it. Drives the per keyword Match composition done by
     * wolfSSHD_GetUserConf. */
    word32 setMask;
    word32 hostKeyFileSz;
    long  loginTimer;
    word32 startupsBegin; /* MaxStartups begin:rate:full */
    word32 startupsRate;
    word32 startupsFull;
    word16 port;
    byte usePrivilegeSeparation:2;
    byte passwordAuth:1;
    byte pubKeyAuth:1;
    byte permitRootLogin:2;
    byte permitEmptyPasswords:1;
    byte authKeysFileSet:1; /* if not set then no explicit authorized keys */
    byte authKeysFileNone:1; /* AuthorizedKeysFile none: no file is read */
    byte strictModes:1; /* enforce file permission/ownership checks */
    byte useSystemCA:1;
    byte useUserCAStore:1;
};

/* Maximum depth of nested Include directives. Bounds the recursion
 * through ConfigLoad -> ParseConfigLine -> HandleConfigOption
 * -> HandleInclude -> ConfigLoad. */
#ifndef WOLFSSHD_MAX_INCLUDE_DEPTH
#define WOLFSSHD_MAX_INCLUDE_DEPTH 16
#endif
static int ConfigLoad(WOLFSSHD_CONFIG* conf, const char* filename, int depth);

static int CountWhitespace(const char* in, int inSz, byte inv);
static int SetFileString(char** dst, const char* src, void* heap);

/* Largest value GetConfigInt returns, before and after a time multiplier. */
#define CONFIG_INT_MAX 0x7FFFFFFF

/* Convert a decimal string into a number. With isTime, the string is the
 * sshd_config(5) time format: one or more groups of a number and a unit
 * (s, m, h, d or w, either case), summed as seconds, as in "1h30m". The last
 * group may omit its unit and counts as seconds, so "1m1" is 61. The whole
 * string must be consumed: no sign, whitespace or trailing text. Outside a
 * time, a zero must be written as a single '0'.
 * Returns the value on success and negative value on failure */
static long GetConfigInt(const char* in, int inSz, int isTime, void* heap)
{
    int total = 0;
    int i = 0;

    (void)heap;

    if (in == NULL || inSz <= 0) {
        return WS_BAD_ARGUMENT;
    }

    do {
        int val = 0;
        int mult = 1; /* multiplier */
        int start = i;

        for (; i < inSz && in[i] >= '0' && in[i] <= '9'; i++) {
            if (val > (CONFIG_INT_MAX - (in[i] - '0')) / 10) {
                return WS_BAD_ARGUMENT;
            }
            val = val * 10 + (in[i] - '0');
        }

        if (i == start) {
            return WS_BAD_ARGUMENT;
        }
        if (!isTime && val == 0 && i - start != 1) {
            return WS_BAD_ARGUMENT;
        }

        if (isTime && i < inSz) {
            switch (in[i]) {
                case 's': case 'S': mult = 1;           break;
                case 'm': case 'M': mult = 60;          break;
                case 'h': case 'H': mult = 60*60;       break;
                case 'd': case 'D': mult = 60*60*24;    break;
                case 'w': case 'W': mult = 60*60*24*7;  break;
                default: return WS_BAD_ARGUMENT;
            }
            i++;
        }

        if (val > CONFIG_INT_MAX / mult) {
            return WS_BAD_ARGUMENT;
        }
        val *= mult;
        if (total > CONFIG_INT_MAX - val) {
            return WS_BAD_ARGUMENT;
        }
        total += val;
    } while (isTime && i < inSz);

    if (i != inSz) {
        return WS_BAD_ARGUMENT;
    }

    return total;
}

/* returns WS_SUCCESS on success, removes trailng newlines */
static int CreateString(char** out, const char* in, int inSz, void* heap)
{
    int ret = WS_SUCCESS;
    int idx = 0, tail, sz = 0;

    if (in == NULL && inSz != 0) {
        return WS_BAD_ARGUMENT;
    }

    if (in == NULL) {
        /* "created" an empty string */
        return ret;
    }

    /* remove leading white spaces */
    while (idx < inSz && (in[idx] == ' ' || in[idx] == '\t')) idx++;

    if (idx == inSz) {
        ret = WS_BAD_ARGUMENT;
    }

    if (ret == WS_SUCCESS) {
        for (tail = inSz - 1; tail > idx; tail--) {
            if (in[tail] != '\n' && in[tail] != ' ' && in[tail] != '\r' &&
                    in[tail] != '\t') {
                break;
            }
        }

        sz = tail - idx + 1; /* +1 to account for index of 0 */
        if (sz > inSz - idx) {
            ret = WS_BAD_ARGUMENT;
        }
    }

    /* malloc new string and set it */
    if (ret == WS_SUCCESS) {
        *out = (char*)WMALLOC(sz + 1, heap, DYNTYPE_SSHD);
        if (*out == NULL) {
            ret = WS_MEMORY_E;
        }
        else {
            XMEMCPY(*out, in + idx, sz);
            *(*out + sz) = '\0';
        }
    }

    return ret;
}

static void FreeString(char** in, void* heap)
{
    if (*in != NULL) {
        WFREE(*in, heap, DYNTYPE_SSHD);
        *in = NULL;
    }
    (void)heap;
}


/* returns a new WOLFSSHD_CONFIG on success and NULL on failure */
WOLFSSHD_CONFIG* wolfSSHD_ConfigNew(void* heap)
{
    WOLFSSHD_CONFIG* ret;

    ret = (WOLFSSHD_CONFIG*)WMALLOC(sizeof(WOLFSSHD_CONFIG), heap,
                DYNTYPE_SSHD);
    if (ret == NULL) {
        fprintf(stderr, "Issue malloc'ing config structure for sshd\n");
    }
    else {
        WMEMSET(ret, 0, sizeof(WOLFSSHD_CONFIG));

        /* default values */
        ret->heap = heap;
        ret->head = ret;
        ret->port = 22;
        ret->passwordAuth = 1;
        ret->pubKeyAuth = 1;
        ret->loginTimer = 120;
        ret->startupsBegin = 10;
        ret->startupsRate = 30;
        ret->startupsFull = 100;
        ret->strictModes = 1; /* on by default, matching OpenSSH */
    }
    return ret;

}


/* on success return a newly create WOLFSSHD_CONFIG structure that has the
 * same values set as the input 'conf'. User and group match values are not
 * copied, and neither is setMask: the copy inherits values but has set nothing
 * of its own, which is what lets composition tell the two apart. */
static WOLFSSHD_CONFIG* wolfSSHD_ConfigCopy(WOLFSSHD_CONFIG* conf)
{
    int ret = WS_SUCCESS;
    word32 i;
    WOLFSSHD_CONFIG* newConf;

    newConf = wolfSSHD_ConfigNew(conf->heap);
    if (newConf != NULL) {
        if (conf->banner) {
            ret = CreateString(&newConf->banner, conf->banner,
                                        (int)WSTRLEN(conf->banner),
                                        newConf->heap);
        }

        if (ret == WS_SUCCESS && conf->chrootDir) {
            ret = CreateString(&newConf->chrootDir, conf->chrootDir,
                                        (int)WSTRLEN(conf->chrootDir),
                                        newConf->heap);
        }

        if (ret == WS_SUCCESS && conf->ciphers) {
            ret = CreateString(&newConf->ciphers, conf->ciphers,
                                        (int)WSTRLEN(conf->ciphers),
                                        newConf->heap);
        }

        for (i = 0; ret == WS_SUCCESS && i < conf->hostKeyFileSz; i++) {
            ret = CreateString(&newConf->hostKeyFile[i], conf->hostKeyFile[i],
                                        (int)WSTRLEN(conf->hostKeyFile[i]),
                                        newConf->heap);
            if (ret == WS_SUCCESS) {
                newConf->hostKeyFileSz = i + 1;
            }
        }

        if (ret == WS_SUCCESS && conf->hostKeyAlgos) {
            ret = CreateString(&newConf->hostKeyAlgos, conf->hostKeyAlgos,
                                        (int)WSTRLEN(conf->hostKeyAlgos),
                                        newConf->heap);
        }

        if (ret == WS_SUCCESS && conf->kekAlgos) {
            ret = CreateString(&newConf->kekAlgos, conf->kekAlgos,
                                        (int)WSTRLEN(conf->kekAlgos),
                                        newConf->heap);
        }

        if (ret == WS_SUCCESS && conf->listenAddress) {
            ret = CreateString(&newConf->listenAddress, conf->listenAddress,
                                        (int)WSTRLEN(conf->listenAddress),
                                        newConf->heap);
        }

        if (ret == WS_SUCCESS && conf->authKeysFile) {
            ret = CreateString(&newConf->authKeysFile, conf->authKeysFile,
                                        (int)WSTRLEN(conf->authKeysFile),
                                        newConf->heap);
        }

        if (ret == WS_SUCCESS && conf->hostCertFile) {
            ret = CreateString(&newConf->hostCertFile, conf->hostCertFile,
                                        (int)WSTRLEN(conf->hostCertFile),
                                        newConf->heap);
        }

        if (ret == WS_SUCCESS && conf->pidFile) {
            ret = CreateString(&newConf->pidFile, conf->pidFile,
                                        (int)WSTRLEN(conf->pidFile),
                                        newConf->heap);
        }

        if (ret == WS_SUCCESS && conf->userCAKeysFile) {
            ret = CreateString(&newConf->userCAKeysFile, conf->userCAKeysFile,
                                        (int)WSTRLEN(conf->userCAKeysFile),
                                        newConf->heap);
        }

        if (ret == WS_SUCCESS && conf->forceCmd) {
            ret = CreateString(&newConf->forceCmd, conf->forceCmd,
                                        (int)WSTRLEN(conf->forceCmd),
                                        newConf->heap);
        }

        if (ret == WS_SUCCESS && conf->authorizedUPNDomains) {
            ret = CreateString(&newConf->authorizedUPNDomains,
                                        conf->authorizedUPNDomains,
                                        (int)WSTRLEN(conf->authorizedUPNDomains),
                                        newConf->heap);
        }

#ifdef WOLFSSHD_WIN_STORE_CONFIG
        if (ret == WS_SUCCESS && conf->hostKeyStore) {
            ret = CreateString(&newConf->hostKeyStore, conf->hostKeyStore,
                                        (int)WSTRLEN(conf->hostKeyStore),
                                        newConf->heap);
        }

        if (ret == WS_SUCCESS && conf->hostKeyStoreSubject) {
            ret = CreateString(&newConf->hostKeyStoreSubject,
                                    conf->hostKeyStoreSubject,
                                    (int)WSTRLEN(conf->hostKeyStoreSubject),
                                    newConf->heap);
        }

        if (ret == WS_SUCCESS && conf->hostKeyStoreFlags) {
            ret = CreateString(&newConf->hostKeyStoreFlags,
                                        conf->hostKeyStoreFlags,
                                        (int)WSTRLEN(conf->hostKeyStoreFlags),
                                        newConf->heap);
        }

        if (ret == WS_SUCCESS && conf->winUserStores) {
            ret = CreateString(&newConf->winUserStores, conf->winUserStores,
                                        (int)WSTRLEN(conf->winUserStores),
                                        newConf->heap);
        }

        if (ret == WS_SUCCESS && conf->winUserDwFlags) {
            ret = CreateString(&newConf->winUserDwFlags, conf->winUserDwFlags,
                                        (int)WSTRLEN(conf->winUserDwFlags),
                                        newConf->heap);
        }

        if (ret == WS_SUCCESS && conf->winUserPvPara) {
            ret = CreateString(&newConf->winUserPvPara, conf->winUserPvPara,
                                        (int)WSTRLEN(conf->winUserPvPara),
                                        newConf->heap);
        }
#endif /* WOLFSSHD_WIN_STORE_CONFIG */

        if (ret == WS_SUCCESS) {
            newConf->loginTimer   = conf->loginTimer;
            newConf->startupsBegin = conf->startupsBegin;
            newConf->startupsRate  = conf->startupsRate;
            newConf->startupsFull  = conf->startupsFull;
            newConf->port         = conf->port;
            newConf->passwordAuth = conf->passwordAuth;
            newConf->pubKeyAuth   = conf->pubKeyAuth;
            newConf->usePrivilegeSeparation = conf->usePrivilegeSeparation;
            newConf->permitRootLogin        = conf->permitRootLogin;
            newConf->permitEmptyPasswords   = conf->permitEmptyPasswords;
            newConf->authKeysFileSet        = conf->authKeysFileSet;
            newConf->authKeysFileNone       = conf->authKeysFileNone;
            newConf->strictModes            = conf->strictModes;
            newConf->head                   = conf->head;
            newConf->useSystemCA            = conf->useSystemCA;
            newConf->useUserCAStore         = conf->useUserCAStore;
        }
        else {
            wolfSSHD_ConfigFree(newConf);
            newConf = NULL;
        }
    }

    return newConf;
}


void wolfSSHD_ConfigFree(WOLFSSHD_CONFIG* conf)
{
    WOLFSSHD_CONFIG* current;
    void* heap;
    word32 i;

    current = conf;
    while (current != NULL) {
        WOLFSSHD_CONFIG* next = current->next;
        heap = current->heap;

        FreeString(&current->banner,    heap);
        FreeString(&current->chrootDir, heap);
        FreeString(&current->ciphers,   heap);
        FreeString(&current->kekAlgos,  heap);
        FreeString(&current->hostKeyAlgos,  heap);
        FreeString(&current->listenAddress, heap);
        FreeString(&current->authKeysFile,  heap);
        for (i = 0; i < current->hostKeyFileSz; i++) {
            FreeString(&current->hostKeyFile[i], heap);
        }
        FreeString(&current->hostCertFile,   heap);
        FreeString(&current->pidFile,        heap);
        FreeString(&current->userCAKeysFile,  heap);
        FreeString(&current->forceCmd,        heap);
        FreeString(&current->authorizedUPNDomains, heap);
        FreeString(&current->usrAppliesTo,    heap);
        FreeString(&current->groupAppliesTo,  heap);
#ifdef WOLFSSHD_WIN_STORE_CONFIG
        FreeString(&current->hostKeyStore,        heap);
        FreeString(&current->hostKeyStoreSubject, heap);
        FreeString(&current->hostKeyStoreFlags,   heap);
        FreeString(&current->winUserStores,       heap);
        FreeString(&current->winUserDwFlags,      heap);
        FreeString(&current->winUserPvPara,       heap);
#endif /* WOLFSSHD_WIN_STORE_CONFIG */

        WFREE(current, heap, DYNTYPE_SSHD);
        current = next;
    }
}

typedef struct {
    int tag;
    const char* name;
} CONFIG_OPTION;

enum {
    OPT_AUTH_KEYS_FILE          = 0,
    OPT_PRIV_SEP                = 1,
    OPT_PERMIT_EMPTY_PW         = 2,
    OPT_SUBSYSTEM               = 3,
    OPT_CHALLENGE_RESPONSE_AUTH = 4,
    OPT_USE_PAM                 = 5,
    OPT_X11_FORWARDING          = 6,
    OPT_PRINT_MOTD              = 7,
    OPT_ACCEPT_ENV              = 8,
    OPT_PROTOCOL                = 9,
    OPT_LOGIN_GRACE_TIME        = 10,
    OPT_HOST_KEY                = 11,
    OPT_PASSWORD_AUTH           = 12,
    OPT_PORT                    = 13,
    OPT_PERMIT_ROOT             = 14,
    OPT_USE_DNS                 = 15,
    OPT_INCLUDE                 = 16,
    OPT_CHROOT_DIR              = 17,
    OPT_MATCH                   = 18,
    OPT_FORCE_CMD               = 19,
    OPT_HOST_CERT               = 20,
    OPT_TRUSTED_USER_CA_KEYS    = 21,
    OPT_PIDFILE                 = 22,
    OPT_BANNER                  = 23,
    OPT_PUBKEY_AUTH             = 24,
    OPT_STRICT_MODES            = 25,
    OPT_TRUSTED_SYSTEM_CA_KEYS  = 26,
    OPT_TRUSTED_USER_CA_STORE   = 27,
    OPT_WIN_USER_STORES         = 28,
    OPT_WIN_USER_DW_FLAGS       = 29,
    OPT_WIN_USER_PV_PARA        = 30,
    OPT_AUTHORIZED_UPN_DOMAINS  = 31,
    OPT_HOST_KEY_STORE          = 32,
    OPT_HOST_KEY_STORE_SUBJECT  = 33,
    OPT_HOST_KEY_STORE_FLAGS    = 34,
    OPT_LISTEN_ADDRESS          = 35,
    OPT_MAX_STARTUPS            = 36
};

/* bit in WOLFSSHD_CONFIG.setMask recording that option 'o' was set on a node.
 * setMask is a word32, so only tags below OPT_BIT_COUNT carry a bit. A keyword
 * a Match block must be able to override has to stay numbered below it. */
#define OPT_BIT_COUNT 32
#define OPT_HAS_BIT(o) ((o) < OPT_BIT_COUNT)
#define OPT_BIT(o) ((word32)1 << (o))

/* A composed tag past the last bit shifts out of setMask. The shift count wraps
 * on the usual targets rather than trapping, so the bit would quietly alias
 * onto OPT_AUTH_KEYS_FILE and let composition claim a keyword no Match block
 * named. Break the build instead. Kept local rather than using
 * wc_static_assert so this file does not gain a minimum wolfSSL version. */
typedef char wolfsshd_opt_bits_fit[
        (OPT_AUTHORIZED_UPN_DOMAINS < OPT_BIT_COUNT) ? 1 : -1];

static const CONFIG_OPTION options[] = {
    {OPT_AUTH_KEYS_FILE,          "AuthorizedKeysFile"},
    {OPT_PRIV_SEP,                "UsePrivilegeSeparation"},
    {OPT_PERMIT_EMPTY_PW,         "PermitEmptyPasswords"},
    {OPT_SUBSYSTEM,               "Subsystem"},
    {OPT_CHALLENGE_RESPONSE_AUTH, "ChallengeResponseAuthentication"},
    {OPT_USE_PAM,                 "UsePAM"},
    {OPT_X11_FORWARDING,          "X11Forwarding"},
    {OPT_PRINT_MOTD,              "PrintMotd"},
    {OPT_ACCEPT_ENV,              "AcceptEnv"},
    {OPT_PROTOCOL,                "Protocol"},
    {OPT_LOGIN_GRACE_TIME,        "LoginGraceTime"},
    {OPT_MAX_STARTUPS,            "MaxStartups"},
    {OPT_HOST_KEY,                "HostKey"},
    {OPT_PASSWORD_AUTH,           "PasswordAuthentication"},
    {OPT_PUBKEY_AUTH,             "PubkeyAuthentication"},
    {OPT_PORT,                    "Port"},
    {OPT_PERMIT_ROOT,             "PermitRootLogin"},
    {OPT_USE_DNS,                 "UseDNS"},
    {OPT_INCLUDE,                 "Include"},
    {OPT_CHROOT_DIR,              "ChrootDirectory"},
    {OPT_MATCH,                   "Match"},
    {OPT_FORCE_CMD,               "ForceCommand"},
    {OPT_HOST_CERT,               "HostCertificate"},
    {OPT_TRUSTED_USER_CA_KEYS,    "TrustedUserCAKeys"},
    {OPT_PIDFILE,                 "PidFile"},
#ifndef _WIN32
    {OPT_LISTEN_ADDRESS,          "ListenAddress"},
#endif
    {OPT_BANNER,                  "Banner"},
    {OPT_STRICT_MODES,            "StrictModes"},
    {OPT_TRUSTED_SYSTEM_CA_KEYS,  "wolfSSH_TrustedSystemCAKeys"},
    {OPT_TRUSTED_USER_CA_STORE,   "wolfSSH_TrustedUserCAStore"},
    {OPT_WIN_USER_STORES,         "wolfSSH_WinUserStores"},
    {OPT_WIN_USER_DW_FLAGS,       "wolfSSH_WinUserDwFlags"},
    {OPT_WIN_USER_PV_PARA,        "wolfSSH_WinUserPvPara"},
    {OPT_HOST_KEY_STORE_SUBJECT,  "wolfSSH_HostKeyStoreSubject"},
    {OPT_HOST_KEY_STORE_FLAGS,    "wolfSSH_HostKeyStoreFlags"},
    {OPT_HOST_KEY_STORE,          "wolfSSH_HostKeyStore"},
    {OPT_AUTHORIZED_UPN_DOMAINS,  "AuthorizedUPNDomains"},
};
#define NUM_OPTIONS ((int)(sizeof(options) / sizeof(*options)))

#ifdef WOLFSSHD_UNIT_TEST
/* Test hook for the option-table ordering invariant: the parser matches with
 * WSTRNCMP over the table in order, so an earlier name that is a strict
 * prefix of a later one would shadow it. Returns 1 and sets earlier/later on
 * a violation, 0 when the table is well ordered. */
int wolfSSHD_ConfigOptionPrefixShadow(const char** earlier, const char** later)
{
    int i;
    int j;
    int len;

    for (i = 0; i < NUM_OPTIONS; i++) {
        len = (int)WSTRLEN(options[i].name);
        for (j = i + 1; j < NUM_OPTIONS; j++) {
            if ((int)WSTRLEN(options[j].name) >= len &&
                    WSTRNCMP(options[i].name, options[j].name, len) == 0) {
                if (earlier != NULL) {
                    *earlier = options[i].name;
                }
                if (later != NULL) {
                    *later = options[j].name;
                }
                return 1;
            }
        }
    }

    return 0;
}
#endif /* WOLFSSHD_UNIT_TEST */

/* returns WS_SUCCESS on success */
static int HandlePrivSep(WOLFSSHD_CONFIG* conf, const char* value)
{
    int ret = WS_SUCCESS;

    if (conf == NULL || value == NULL) {
        ret = WS_BAD_ARGUMENT;
    }

    if (ret == WS_SUCCESS) {
        if (WSTRCMP(value, "sandbox") == 0) {
            wolfSSH_Log(WS_LOG_INFO, "[SSHD] Sandbox privilege separation");
            conf->usePrivilegeSeparation = WOLFSSHD_PRIV_SANDBOX;
        }
        else if (WSTRCMP(value, "yes") == 0) {
            wolfSSH_Log(WS_LOG_INFO, "[SSHD] Privilege separation enabled");
            conf->usePrivilegeSeparation = WOLFSSHD_PRIV_SEPARAT;
        }
        else if (WSTRCMP(value, "no") == 0) {
            wolfSSH_Log(WS_LOG_INFO,
                        "[SSHD] Turning off privilege separation!");
            conf->usePrivilegeSeparation = WOLFSSHD_PRIV_OFF;
        }
        else {
            wolfSSH_Log(WS_LOG_ERROR,
                        "[SSHD] Unknown/supported privilege separation!");
            ret = WS_BAD_ARGUMENT;
        }
    }

    return ret;
}

/* returns WS_SUCCESS on success */
static int HandleLoginGraceTime(WOLFSSHD_CONFIG* conf, const char* value)
{
    int ret = WS_SUCCESS;
    long num;

    if (conf == NULL || value == NULL) {
        ret = WS_BAD_ARGUMENT;
    }

    if (ret == WS_SUCCESS) {
        num = GetConfigInt(value, (int)XSTRLEN(value), 1, conf->heap);
        if (num < 0) {
            wolfSSH_Log(WS_LOG_ERROR, "[SSHD] Issue getting login grace "
                        "time");
            ret = (int)num;
        }
        else {
            conf->loginTimer = num;
            wolfSSH_Log(WS_LOG_INFO, "[SSHD] Setting login grace time to "
                        "%ld", num);
        }
    }

    return ret;
}

/* Parses "full" or "begin:rate:full". Returns WS_SUCCESS on success. */
static int HandleMaxStartups(WOLFSSHD_CONFIG* conf, const char* value)
{
    int ret = WS_SUCCESS;
    int count = 0;
    int sz;
    long num[3] = {0, 0, 0};

    if (conf == NULL || value == NULL) {
        ret = WS_BAD_ARGUMENT;
    }

    while (ret == WS_SUCCESS) {
        for (sz = 0; value[sz] != '\0' && value[sz] != ':'; sz++);

        num[count] = GetConfigInt(value, sz, 0, conf->heap);
        if (num[count] <= 0) {
            ret = WS_BAD_ARGUMENT;
            break;
        }
        count++;
        if (value[sz] == '\0') {
            break;
        }
        if (count == 3) {
            ret = WS_BAD_ARGUMENT;
            break;
        }
        value += sz + 1;
    }

    if (ret == WS_SUCCESS) {
        if (count == 1) {
            num[1] = 100;
            num[2] = num[0];
        }
        else if (count != 3 || num[1] > 100 || num[0] > num[2]) {
            ret = WS_BAD_ARGUMENT;
        }
    }

    if (ret == WS_SUCCESS) {
        conf->startupsBegin = (word32)num[0];
        conf->startupsRate  = (word32)num[1];
        conf->startupsFull  = (word32)num[2];
        wolfSSH_Log(WS_LOG_INFO, "[SSHD] Setting max startups to %ld:%ld:%ld",
                num[0], num[1], num[2]);
    }
    else {
        wolfSSH_Log(WS_LOG_ERROR, "[SSHD] Invalid MaxStartups");
    }

    return ret;
}

/* returns WS_SUCCESS on success */
static int HandlePermitEmptyPw(WOLFSSHD_CONFIG* conf, const char* value)
{
    int ret = WS_SUCCESS;

    if (conf == NULL || value == NULL) {
        ret = WS_BAD_ARGUMENT;
    }

    if (ret == WS_SUCCESS) {
        if (WSTRCMP(value, "no") == 0) {
            conf->permitEmptyPasswords = 0;
        }
        else if (WSTRCMP(value, "yes") == 0) {
            conf->permitEmptyPasswords = 1;
        }
        else {
            ret = WS_BAD_ARGUMENT;
        }
    }

    return ret;
}

/* returns WS_SUCCESS on success */
static int HandlePermitRoot(WOLFSSHD_CONFIG* conf, const char* value)
{
    int ret = WS_SUCCESS;

    if (conf == NULL || value == NULL) {
        ret = WS_BAD_ARGUMENT;
    }

    if (ret == WS_SUCCESS) {
        if (WSTRCMP(value, "no") == 0) {
            conf->permitRootLogin = WOLFSSHD_PERMIT_ROOT_NO;
        }
        else if (WSTRCMP(value, "yes") == 0) {
            conf->permitRootLogin = WOLFSSHD_PERMIT_ROOT_YES;
        }
        else if (WSTRCMP(value, "prohibit-password") == 0 ||
                 WSTRCMP(value, "without-password") == 0) {
            conf->permitRootLogin = WOLFSSHD_PERMIT_ROOT_PROHIBIT_PW;
        }
        else if (WSTRCMP(value, "forced-commands-only") == 0) {
            wolfSSH_Log(WS_LOG_WARN, "[SSHD] PermitRootLogin "
                        "forced-commands-only: authorized_keys command= "
                        "restrictions not enforced");
            conf->permitRootLogin = WOLFSSHD_PERMIT_ROOT_FORCED_CMD;
        }
        else {
            ret = WS_BAD_ARGUMENT;
        }
    }

    return ret;
}

/* returns WS_SUCCESS on success */
static int HandlePwAuth(WOLFSSHD_CONFIG* conf, const char* value)
{
    int ret = WS_SUCCESS;

    if (conf == NULL || value == NULL) {
        ret = WS_BAD_ARGUMENT;
    }

    if (ret == WS_SUCCESS) {
        if (WSTRCMP(value, "no") == 0) {
            wolfSSH_Log(WS_LOG_INFO, "[SSHD] password authentication disabled");
            conf->passwordAuth = 0;
        }
        else if (WSTRCMP(value, "yes") == 0) {
            conf->passwordAuth = 1;
        }
        else {
            ret = WS_BAD_ARGUMENT;
        }
    }

    return ret;
}

/* returns WS_SUCCESS on success */
static int HandlePubKeyAuth(WOLFSSHD_CONFIG* conf, const char* value)
{
    int ret = WS_SUCCESS;

    if (conf == NULL || value == NULL) {
        ret = WS_BAD_ARGUMENT;
    }

    if (ret == WS_SUCCESS) {
        if (WSTRCMP(value, "no") == 0) {
            wolfSSH_Log(WS_LOG_INFO,
                "[SSHD] public key authentication disabled");
            conf->pubKeyAuth = 0;
        }
        else if (WSTRCMP(value, "yes") == 0) {
            conf->pubKeyAuth = 1;
        }
        else {
            ret = WS_BAD_ARGUMENT;
        }
    }

    return ret;
}

/* returns WS_SUCCESS on success */
static int HandleStrictModes(WOLFSSHD_CONFIG* conf, const char* value)
{
    int ret = WS_SUCCESS;

    if (conf == NULL || value == NULL) {
        ret = WS_BAD_ARGUMENT;
    }

    if (ret == WS_SUCCESS) {
        if (WSTRCMP(value, "no") == 0) {
            wolfSSH_Log(WS_LOG_INFO, "[SSHD] StrictModes disabled");
            conf->strictModes = 0;
        }
        else if (WSTRCMP(value, "yes") == 0) {
            conf->strictModes = 1;
        }
        else {
            ret = WS_BAD_ARGUMENT;
        }
    }

    return ret;
}

#define WOLFSSH_PROTOCOL_VERSION 2

/* returns WS_SUCCESS on success */
static int HandleProtocol(WOLFSSHD_CONFIG* conf, const char* value)
{
    int ret = WS_SUCCESS;
    long portInt;

    if (conf == NULL || value == NULL) {
        ret = WS_BAD_ARGUMENT;
    }

    if (ret == WS_SUCCESS) {
        portInt = GetConfigInt(value, (int)WSTRLEN(value), 0, conf->heap);
        if (portInt <= 0) {
            wolfSSH_Log(WS_LOG_ERROR, "[SSHD] Invalid protocol number: %s.",
                        value);
            ret = WS_BAD_ARGUMENT;
        }
        else {
            if (portInt != WOLFSSH_PROTOCOL_VERSION) {
                wolfSSH_Log(WS_LOG_ERROR, "[SSHD] Protocol number %ld not "
                    "supported.", portInt);
                ret = WS_BAD_ARGUMENT;
            }
        }
    }

    return ret;
}

/* returns WS_SUCCESS on success */
static int HandlePort(WOLFSSHD_CONFIG* conf, const char* value)
{
    int ret = WS_SUCCESS;
    long portInt;

    if (conf == NULL || value == NULL) {
        ret = WS_BAD_ARGUMENT;
    }

    if (ret == WS_SUCCESS) {
        portInt = GetConfigInt(value, (int)WSTRLEN(value), 0, conf->heap);
        if (portInt <= 0) {
            wolfSSH_Log(WS_LOG_ERROR, "[SSHD] Invalid port number: %s.",
                        value);
            ret = WS_BAD_ARGUMENT;
        }
        else {
            if (portInt <= (word16)-1) {
                conf->port = (word16)portInt;
            }
            else {
                wolfSSH_Log(WS_LOG_ERROR, "[SSHD] Port number %ld too big.",
                            portInt);
                ret = WS_BAD_ARGUMENT;
            }
        }
    }

    return ret;
}

/* NOLINTNEXTLINE(misc-no-recursion): bounded by WOLFSSHD_MAX_INCLUDE_DEPTH */
static int HandleInclude(WOLFSSHD_CONFIG *conf, const char *value, int depth)
{
    const char *ptr;
    const char *ptr2;
    const char *postfix = NULL;
    const char *prefix = NULL;
    int prefixLen = 0;
    int found = 0;
    int ret = WS_SUCCESS;

    /* No value, nothing to do */
    if (conf == NULL || value == NULL || value[0] == '\0') {
        ret = WS_BAD_ARGUMENT;
    }

    if (ret == WS_SUCCESS) {
        /* Ignore trailing whitespace */
        ptr = value + WSTRLEN(value) - 1;
        while (ptr != value) {
            if (WISSPACE((unsigned char)*ptr)) {
                ptr--;
            }
            else {
                break;
            }
        }

        /* Find wildcards, value[0] included */
        ptr2 = ptr;
        for (;;) {
            if (*ptr2 == '*') {
                /* Wildcard found */
                found = 1;
                if (ptr != ptr2) {
                    postfix = ptr2 + 1;
                }
                break;
            }
            if (*ptr2 == '/') {
                /* Found slash before wildcard directory-wildcards
                 * not supported */
                break;
            }
            if (ptr2 == value) {
                break;
            }
            ptr2--;
        }
        ptr = ptr2;

        /* Use wildcard */
        if (found) {
#if defined(__unix__) || defined(__unix) || \
        (defined(__APPLE__) && defined(__MACH__))
            struct dirent *dir;
            WDIR d;
            char *path = NULL;
            char *filepath = (char*)WMALLOC(PATH_MAX, conf->heap, DYNTYPE_PATH);

            if (filepath == NULL) {
                ret = WS_MEMORY_E;
            }

            if (ret == WS_SUCCESS) {
                /* Back find the full path */
                while (ptr2 != value) {
                    if (*ptr2 == '/') {
                        break;
                    }
                    ptr2--;
                }

                if (ptr2 != value) {
                    path = (char*)WMALLOC(ptr2 - value + 1,
                            conf->heap, DYNTYPE_PATH);
                    if (path == NULL) {
                        ret = WS_MEMORY_E;
                    }
                    else {
                        WMEMCPY(path, value, ptr2 - value);
                        path[ptr2 - value] = '\0';
                        prefix = ptr2 + 1;
                        prefixLen = (int)(ptr - ptr2 - 1);
                    }
                }
                else {
                    path = (char*)WMALLOC(2, conf->heap, DYNTYPE_PATH);
                    if (path == NULL) {
                        ret = WS_MEMORY_E;
                    }
                    else {
                        WMEMCPY(path, ".", 1);
                        path[1] = '\0';
                        prefix = value;
                        prefixLen = (int)(ptr - value);
                    }
                }
            }

            if (ret == WS_SUCCESS) {
                if (!WOPENDIR(NULL, conf->heap, &d, path)) {
                    word32 fileCount = 0, fileFilled = 0, i, j;
                    char** fileNames = NULL;

                    /* Count up the number of files */
                    while ((dir = WREADDIR(NULL, &d)) != NULL) {
                        /* Skip sub-directories */
                    #if defined(__QNX__) || defined(__QNXNTO__)
                        struct stat s;
                        int pathLen;

                        pathLen = WSNPRINTF(filepath, PATH_MAX, "%s/%s",
                                path, dir->d_name);
                        if (pathLen > 0 && pathLen < PATH_MAX &&
                                lstat(filepath, &s) == 0 &&
                                !S_ISDIR(s.st_mode))
                    #else
                        if (dir->d_type != DT_DIR)
                    #endif
                        {
                            fileCount++;
                        }
                    }
                    WREWINDDIR(NULL, &d);

                    if (fileCount > 0) {
                        fileNames = (char**)WMALLOC(fileCount * sizeof(char*),
                                conf->heap, DYNTYPE_PATH);
                        if (fileNames == NULL) {
                            ret = WS_MEMORY_E;
                        }
                        else {
                            /* Zero so any slot not filled by the second pass
                             * (e.g. files removed from the directory between
                             * the two passes) is NULL rather than garbage. */
                            WMEMSET(fileNames, 0, fileCount * sizeof(char*));
                        }
                    }

                    if (ret == WS_SUCCESS) {
                        i = 0;
                        while (i < fileCount && (dir = WREADDIR(NULL, &d)) != NULL) {
                            /* Skip sub-directories */
                        #if defined(__QNX__) || defined(__QNXNTO__)
                            struct stat s;
                            int pathLen;

                            pathLen = WSNPRINTF(filepath, PATH_MAX, "%s/%s",
                                    path, dir->d_name);
                            if (pathLen > 0 && pathLen < PATH_MAX &&
                                    lstat(filepath, &s) == 0 &&
                                    !S_ISDIR(s.st_mode))
                        #else
                            if (dir->d_type != DT_DIR)
                        #endif
                            {
                                /* Duplicate the name; readdir() may reuse its
                                 * dirent storage on the next call, so the
                                 * pointer cannot be retained across the loop. */
                                char* nameCopy = WSTRDUP(dir->d_name, conf->heap,
                                        DYNTYPE_PATH);
                                if (nameCopy == NULL) {
                                    ret = WS_MEMORY_E;
                                    break;
                                }
                                /* Insert in string order */
                                for (j = 0; j < i; j++) {
                                    if (WSTRCMP(nameCopy, fileNames[j]) < 0) {
                                        WMEMMOVE(fileNames+j+1, fileNames+j,
                                                (i - j)*sizeof(char*));
                                        break;
                                    }
                                }
                                fileNames[j] = nameCopy;
                                i++;
                            }
                        }
                        /* Only process slots actually filled by the second
                         * pass; the directory may have shrunk since the
                         * count pass. */
                        fileFilled = i;

                        for (i = 0; ret == WS_SUCCESS && i < fileFilled; i++) {
                            int nameLen = (int)WSTRLEN(fileNames[i]);
                            int postfixLen = (postfix != NULL) ?
                                    (int)WSTRLEN(postfix) : 0;

                            /* The '*' may match nothing, but the prefix and
                             * postfix must not overlap. */
                            if (nameLen < prefixLen + postfixLen) {
                                continue;
                            }
                            /* as in glob(3), a leading '.' is only
                             * matched by a literal '.', never by the '*' */
                            if (fileNames[i][0] == '.' &&
                                    (prefixLen == 0 || prefix[0] != '.')) {
                                continue;
                            }
                            if (prefixLen > 0 &&
                                    WSTRNCMP(fileNames[i], prefix, prefixLen)
                                        != 0) {
                                continue;
                            }
                            if (postfixLen > 0 &&
                                    WSTRNCMP(fileNames[i] + nameLen -
                                        postfixLen, postfix, postfixLen)
                                        != 0) {
                                continue;
                            }
                            ret = WSNPRINTF(filepath, PATH_MAX, "%s/%s", path,
                                        fileNames[i]);
                            if (ret < 0 || ret >= PATH_MAX) {
                                /* Path is too long for the buffer */
                                ret = WS_INVALID_PATH_E;
                                break;
                            }
                            ret = ConfigLoad(conf, filepath, depth);
                            if (ret != WS_SUCCESS) {
                                break;
                            }
                        }

                        /* Free the duplicated names. fileFilled counts the
                         * slots actually populated, so every entry below it
                         * holds a valid pointer. */
                        for (i = 0; i < fileFilled; i++) {
                            if (fileNames[i] != NULL) {
                                WFREE(fileNames[i], conf->heap, DYNTYPE_PATH);
                            }
                        }
                        if (fileNames != NULL) {
                            WFREE(fileNames, conf->heap, DYNTYPE_PATH);
                        }
                    }
                    WCLOSEDIR(NULL, &d);
                }
                else {
                    /* Bad directory */
                    ret = WS_INVALID_PATH_E;
                }
            }
            if (path != NULL) {
                WFREE(path, conf->heap, DYNTYPE_PATH);
            }
            if (filepath != NULL) {
                WFREE(filepath, conf->heap, DYNTYPE_PATH);
            }
#else
            (void)postfix;
            (void)prefixLen;
            (void)prefix;
            /* Don't support wildcards here */
            ret = WS_BAD_ARGUMENT;
#endif
        }
        else {
            ret = ConfigLoad(conf, value, depth);
        }
    }
    return ret;
}


/* returns WS_SUCCESS on success */
static int HandleChrootDir(WOLFSSHD_CONFIG* conf, const char* value)
{
    int ret = WS_SUCCESS;

    if (conf == NULL || value == NULL) {
        ret = WS_BAD_ARGUMENT;
    }

    if (ret == WS_SUCCESS) {
        if (conf->chrootDir != NULL) {
            FreeString(&conf->chrootDir, conf->heap);
            conf->chrootDir = NULL;
        }
        /* "none" means no chroot, as in OpenSSH. The keyword is still
         * recorded as set, so a Match block clears an inherited path. */
        if (!wolfSSHD_ConfigIsNoneKeyword(value)) {
            ret = CreateString(&conf->chrootDir, value,
                                        (int)WSTRLEN(value), conf->heap);
        }
    }

    return ret;
}


/* Match names are a comma separated list of exact names. OpenSSH pattern
 * syntax ('*', '?', '!') and empty list entries are rejected rather than kept
 * as literals that could never match. Returns WS_SUCCESS when 'list' is
 * usable. */
static int CheckMatchList(const char* list, int listSz)
{
    int ret = WS_SUCCESS;
    int i;
    int entrySz = 0;

    for (i = 0; ret == WS_SUCCESS && i < listSz; i++) {
        if (list[i] == '*' || list[i] == '?' || list[i] == '!') {
            ret = WS_FATAL_ERROR;
        }
        else if (list[i] == ',') {
            if (entrySz == 0) {
                ret = WS_FATAL_ERROR;
            }
            entrySz = 0;
        }
        else {
            entrySz++;
        }
    }
    if (ret == WS_SUCCESS && entrySz == 0) {
        ret = WS_FATAL_ERROR;
    }

    return ret;
}

/* returns 1 when 'name' equals one entry of the comma separated 'list' */
static int MatchList(const char* list, const char* name)
{
    word32 nameSz = (word32)WSTRLEN(name);
    const char* entry = list;
    const char* end;

    for (;;) {
        end = WSTRCHR(entry, ',');
        if (end == NULL) {
            return WSTRCMP(entry, name) == 0;
        }
        if ((word32)(end - entry) == nameSz &&
                WSTRNCMP(entry, name, nameSz) == 0) {
            return 1;
        }
        entry = end + 1;
    }
}

/* Parse the value of a Match directive into the user and group applies-to
 * fields of 'config'. The value is a whitespace separated sequence of
 * keyword/name pairs, e.g. "User alice Group admins". The token immediately
 * following a "User" or "Group" keyword is taken literally as the name and is
 * never re-examined as a keyword, so a principal named like the opposite
 * keyword (e.g. "Match User Group") is handled by position rather than by a
 * substring search. A recognized keyword with no following name (e.g. a bare
 * "Match User") is a configuration error so the admin's intent is not silently
 * dropped. Unrecognized tokens are ignored to stay lenient toward Match
 * criteria that are not yet supported. Returns WS_SUCCESS on success. */
static int ParseMatchCriteria(WOLFSSHD_CONFIG* config, const char* value)
{
    int ret = WS_SUCCESS;
    const char* pt;

    if (config == NULL || value == NULL) {
        ret = WS_BAD_ARGUMENT;
    }

    pt = value;
    while (ret == WS_SUCCESS && pt != NULL && *pt != '\0') {
        const char* tok;
        int tokSz;
        char** out = NULL;

        /* skip separators preceding the keyword token */
        while (WISSPACE((unsigned char)*pt)) {
            pt++;
        }
        if (*pt == '\0') {
            break;
        }

        /* read the keyword token */
        tok = pt;
        while (*pt != '\0' && !WISSPACE((unsigned char)*pt)) {
            pt++;
        }
        tokSz = (int)(pt - tok);

        /* map the keyword to its applies-to field; ignore anything else */
        if (tokSz == (int)XSTRLEN("User") &&
                WSTRNCMP(tok, "User", tokSz) == 0) {
            out = &config->usrAppliesTo;
        }
        else if (tokSz == (int)XSTRLEN("Group") &&
                WSTRNCMP(tok, "Group", tokSz) == 0) {
            out = &config->groupAppliesTo;
        }

        if (out != NULL) {
            /* skip separators between the keyword and its name */
            while (WISSPACE((unsigned char)*pt)) {
                pt++;
            }

            /* the next token is the name, taken literally */
            tok = pt;
            while (*pt != '\0' && !WISSPACE((unsigned char)*pt)) {
                pt++;
            }
            tokSz = (int)(pt - tok);

            if (tokSz == 0) {
                wolfSSH_Log(WS_LOG_ERROR,
                    "[SSHD] Match %s directive is missing a name",
                    (out == &config->usrAppliesTo) ? "User" : "Group");
                ret = WS_FATAL_ERROR;
            }
            else if (CheckMatchList(tok, tokSz) != WS_SUCCESS) {
                wolfSSH_Log(WS_LOG_ERROR,
                    "[SSHD] Match %s supports only a comma separated list of "
                    "exact names",
                    (out == &config->usrAppliesTo) ? "User" : "Group");
                ret = WS_FATAL_ERROR;
            }

            if (ret == WS_SUCCESS) {
                /* a repeated keyword replaces the earlier value */
                if (*out != NULL) {
                    FreeString(out, config->heap);
                }
                ret = CreateString(out, tok, tokSz, config->heap);
            }
        }
    }

    return ret;
}


/* returns WS_SUCCESS when every selector keyword in 'value' is one that is
 * implemented. Only the User and Group selectors are handled. The Match value
 * is a whitespace separated list of "keyword argument" pairs; any keyword that
 * is not User or Group (Address, Host, LocalAddress, LocalPort, RDomain, ...),
 * and a Match with no selector at all (bare "Match", "Match all"), is rejected.
 * This also catches mixed forms such as "User alice Address 10.0.0.0/8" where
 * the unsupported selector would otherwise be silently dropped. Group is
 * rejected too under WOLFSSHD_NO_MATCH_GROUP. */
static int CheckMatchSelectors(const char* value)
{
    int ret = WS_SUCCESS;
    int i   = 0;
    int sz;
    int len;
    int found = 0;

    sz = (value != NULL) ? (int)XSTRLEN(value) : 0;

    while (ret == WS_SUCCESS && i < sz) {
        /* skip whitespace before the keyword */
        i += CountWhitespace(value + i, sz - i, 0);
        if (i >= sz) {
            break;
        }

        /* length of the keyword token */
        len = CountWhitespace(value + i, sz - i, 1);
        if (len == (int)(sizeof("User") - 1) &&
                WSTRNCMP(value + i, "User", sizeof("User") - 1) == 0) {
            found = 1;
        }
        else if (len == (int)(sizeof("Group") - 1) &&
                WSTRNCMP(value + i, "Group", sizeof("Group") - 1) == 0) {
        #ifdef WOLFSSHD_NO_MATCH_GROUP
            ret = WS_FATAL_ERROR;
        #else
            found = 1;
        #endif
        }
        else {
            ret = WS_FATAL_ERROR;
        }
        i += len;

        if (ret == WS_SUCCESS) {
            /* skip whitespace then the argument token for this keyword */
            i += CountWhitespace(value + i, sz - i, 0);
            i += CountWhitespace(value + i, sz - i, 1);
        }
    }

    /* a Match with no implemented selector at all is also rejected */
    if (ret == WS_SUCCESS && !found) {
        ret = WS_FATAL_ERROR;
    }

    return ret;
}


/* returns WS_SUCCESS on success, on success it update the conf pointed to
 * and makes it point to the newly created conf node */
static int HandleMatch(WOLFSSHD_CONFIG** conf, const char* value, int valueSz)
{
    WOLFSSHD_CONFIG* newConf = NULL;
    WOLFSSHD_CONFIG* tail;
    int ret = WS_SUCCESS;

    if (conf == NULL || *conf == NULL || value == NULL) {
        ret = WS_BAD_ARGUMENT;
    }

    /* Only the User and Group selectors are implemented. Reject any Match
     * directive that names an unsupported selector (even when mixed with a
     * supported one) or names no selector at all, rather than accepting it and
     * silently dropping the unsupported part, which would fail open. */
    if (ret == WS_SUCCESS) {
        ret = CheckMatchSelectors(value);
        if (ret != WS_SUCCESS) {
        #ifdef WOLFSSHD_NO_MATCH_GROUP
            wolfSSH_Log(WS_LOG_ERROR,
                "[SSHD] Unsupported Match selector, only User is handled on "
                "this platform");
        #else
            wolfSSH_Log(WS_LOG_ERROR,
                "[SSHD] Unsupported Match selector, only User and Group are "
                "handled");
        #endif
        }
    }

    if (ret == WS_SUCCESS) {
        newConf = wolfSSHD_ConfigCopy((*conf)->head);
        if (newConf == NULL) {
            ret = WS_MEMORY_E;
        }
    }

    /* parse the User/Group criteria the settings apply to */
    if (ret == WS_SUCCESS) {
        ret = ParseMatchCriteria(newConf, value);
    }

    /* on failure free the config that will not be added to the list */
    if (ret != WS_SUCCESS && newConf != NULL) {
        wolfSSHD_ConfigFree(newConf);
        newConf = NULL;
    }

    /* Link the node at the end of the list. An included file leaves its Match
     * nodes on the list but not on the caller's cursor, so the cursor is not
     * always the tail. */
    if (ret == WS_SUCCESS) {
        tail = (*conf)->head;
        while (tail->next != NULL) {
            tail = tail->next;
        }
        tail->next = newConf;
        (*conf)    = newConf;
    }

    (void)valueSz;
    return ret;
}


/* returns WS_SUCCESS on success. Replaces *dst with a length-bounded copy of
 * the full line remainder so a whitespace separated multi value list is kept
 * rather than truncated at the first token. */
static int SetListString(char** dst, const char* value, int valueSz,
    void* heap)
{
    int ret = WS_SUCCESS;

    if (dst == NULL || value == NULL) {
        ret = WS_BAD_ARGUMENT;
    }

    if (ret == WS_SUCCESS) {
        if (*dst != NULL) {
            FreeString(dst, heap);
            *dst = NULL;
        }

        ret = CreateString(dst, value, valueSz, heap);
    }

    return ret;
}

/* CA trust sources are loaded once at startup from the global config; a
 * Match-scoped setting would be silently ignored at authentication time.
 * Reject such options at parse time instead of failing open. Returns
 * WS_SUCCESS when conf is the global config. */
static int CheckNotInMatch(const WOLFSSHD_CONFIG* conf, const char* option)
{
    int ret = WS_SUCCESS;

    if (conf == NULL) {
        ret = WS_BAD_ARGUMENT;
    }
    else if (conf->usrAppliesTo != NULL || conf->groupAppliesTo != NULL) {
        wolfSSH_Log(WS_LOG_ERROR,
            "[SSHD] Option %s is not supported inside a Match block", option);
        ret = WS_BAD_ARGUMENT;
    }

    return ret;
}

#ifndef _WIN32
/* One numeric address, without a port; the port comes from Port. Takes the
 * rest of the line so trailing words are rejected. Returns WS_SUCCESS on
 * success. */
static int HandleListenAddress(WOLFSSHD_CONFIG* conf, const char* line,
    int lineSz)
{
    int ret;
    int rc;
    struct addrinfo hints;
    struct addrinfo* res = NULL;

    ret = CheckNotInMatch(conf, "ListenAddress");
    if (ret == WS_SUCCESS && line == NULL) {
        ret = WS_BAD_ARGUMENT;
    }
    if (ret == WS_SUCCESS && conf->listenAddress != NULL) {
        wolfSSH_Log(WS_LOG_ERROR, "[SSHD] Only one ListenAddress is supported");
        ret = WS_BAD_ARGUMENT;
    }
    if (ret == WS_SUCCESS) {
        ret = CreateString(&conf->listenAddress, line, lineSz, conf->heap);
    }
    if (ret == WS_SUCCESS) {
        WMEMSET(&hints, 0, sizeof(hints));
        hints.ai_flags = AI_NUMERICHOST | AI_PASSIVE;
        hints.ai_socktype = SOCK_STREAM;
        rc = getaddrinfo(conf->listenAddress, NULL, &hints, &res);
        if (rc != 0) {
            wolfSSH_Log(WS_LOG_ERROR, "[SSHD] ListenAddress %s is not a "
                "numeric IPv4 or IPv6 address: %s", conf->listenAddress,
                gai_strerror(rc));
            FreeString(&conf->listenAddress, conf->heap);
            ret = WS_BAD_ARGUMENT;
        }
        else {
            freeaddrinfo(res);
        }
    }

    return ret;
}
#endif

/* Returns the keyword a config option tag came from, for log messages. */
static const char* OptionName(int opt)
{
    int idx;

    for (idx = 0; idx < NUM_OPTIONS; ++idx) {
        if (options[idx].tag == opt) {
            return options[idx].name;
        }
    }

    return "<unknown>";
}


/* returns WS_SUCCESS on success */
/* NOLINTNEXTLINE(misc-no-recursion): bounded by WOLFSSHD_MAX_INCLUDE_DEPTH */
static int HandleConfigOption(WOLFSSHD_CONFIG** conf, int opt,
        const char* value, const char* full, int fullSz, int depth)
{
    int ret = WS_BAD_ARGUMENT;
    int ignored;
    WOLFSSHD_CONFIG* target;

    ignored = 0;

    if (conf == NULL || *conf == NULL) {
        return WS_BAD_ARGUMENT;
    }

    /* the node the setting lands on. Match replaces the caller's cursor, so
     * remember where we started. */
    target = *conf;

    switch (opt) {
        case OPT_AUTH_KEYS_FILE:
            ret = wolfSSHD_ConfigSetAuthKeysFile(*conf, value);
            break;
        case OPT_PRIV_SEP:
            ret = HandlePrivSep(*conf, value);
            break;
        case OPT_PERMIT_EMPTY_PW:
            ret = HandlePermitEmptyPw(*conf, value);
            break;
        /* @TODO Recognized for sshd_config compatibility, but nothing reads
         * them. An unknown keyword is fatal, so accepting these in silence
         * reads as support for a setting that is not enforced. Warn and carry
         * on: rejecting them would turn every config copied from OpenSSH into
         * a startup failure. */
        case OPT_SUBSYSTEM:
        case OPT_CHALLENGE_RESPONSE_AUTH:
        case OPT_USE_PAM:
        case OPT_X11_FORWARDING:
        case OPT_PRINT_MOTD:
        case OPT_ACCEPT_ENV:
        case OPT_USE_DNS:
            wolfSSH_Log(WS_LOG_WARN,
                "[SSHD] %s is recognized but not implemented, it has no "
                "effect", OptionName(opt));
            ret = WS_SUCCESS;
            break;
        case OPT_PROTOCOL:
            /* TODO */
            ret = HandleProtocol(*conf, value);
            break;
        case OPT_LOGIN_GRACE_TIME:
            ret = HandleLoginGraceTime(*conf, value);
            break;
        case OPT_MAX_STARTUPS:
            ret = CheckNotInMatch(*conf, "MaxStartups");
            if (ret == WS_SUCCESS) {
                ret = HandleMaxStartups(*conf, value);
            }
            break;
        case OPT_HOST_KEY:
            /* TODO: Add logic to check if file exists? */
            ret = CheckNotInMatch(*conf, "HostKey");
            if (ret == WS_SUCCESS) {
                ret = wolfSSHD_ConfigAddHostKeyFile(*conf, value);
            }
        #ifdef WOLFSSH_IGNORE_UNKNOWN_CONFIG
            else if (*conf != NULL) {
                /* Earlier releases accepted (and never used) this placement,
                 * so ignore-unknown builds keep a migration path. */
                wolfSSH_Log(WS_LOG_WARN,
                    "[SSHD] Ignoring HostKey inside a Match block");
                ignored = 1;
                ret = WS_SUCCESS;
            }
        #endif
            break;
        case OPT_HOST_CERT:
            /* TODO: Add logic to check if file exists? */
            ret = CheckNotInMatch(*conf, "HostCertificate");
            if (ret == WS_SUCCESS) {
                ret = wolfSSHD_ConfigSetHostCertFile(*conf, value);
            }
        #ifdef WOLFSSH_IGNORE_UNKNOWN_CONFIG
            else if (*conf != NULL) {
                wolfSSH_Log(WS_LOG_WARN,
                    "[SSHD] Ignoring HostCertificate inside a Match block");
                ignored = 1;
                ret = WS_SUCCESS;
            }
        #endif
            break;
        case OPT_PASSWORD_AUTH:
            ret = HandlePwAuth(*conf, value);
            break;
        case OPT_PUBKEY_AUTH:
            ret = HandlePubKeyAuth(*conf, value);
            break;
        case OPT_PORT:
            ret = HandlePort(*conf, value);
            break;
        case OPT_PERMIT_ROOT:
            ret = HandlePermitRoot(*conf, value);
            break;
        case OPT_INCLUDE:
            ret = HandleInclude(*conf, value, depth);
            break;
        case OPT_CHROOT_DIR:
            ret = HandleChrootDir(*conf, value);
            break;
        case OPT_MATCH:
            /* makes new config and appends it to the list */
            ret = HandleMatch(conf, full, fullSz);
            break;
        case OPT_FORCE_CMD:
            ret = SetListString(&(*conf)->forceCmd, full, fullSz,
                    (*conf)->heap);
            break;
        case OPT_TRUSTED_USER_CA_KEYS:
            /* Deliberately allowed inside a Match block: the resolved per-user
             * value is consumed live at authentication time for OpenSSH
             * certificates (CheckPublicKeyUnix/SetupUserTokenWin), so
             * Match-scoped CA scoping works and must keep working. */
            ret = wolfSSHD_ConfigSetUserCAKeysFile(*conf, value);
            break;
        case OPT_TRUSTED_SYSTEM_CA_KEYS:
            ret = CheckNotInMatch(*conf, "wolfSSH_TrustedSystemCAKeys");
            if (ret == WS_SUCCESS)
                ret = wolfSSHD_ConfigSetSystemCA(*conf, value);
            break;
        case OPT_PIDFILE:
            ret = SetFileString(&(*conf)->pidFile, value, (*conf)->heap);
            break;
    #ifndef _WIN32
        case OPT_LISTEN_ADDRESS:
            ret = HandleListenAddress(*conf, full, fullSz);
            break;
    #endif
        case OPT_BANNER:
            ret = SetFileString(&(*conf)->banner, value, (*conf)->heap);
            break;
        case OPT_STRICT_MODES:
            ret = HandleStrictModes(*conf, value);
            break;
        case OPT_TRUSTED_USER_CA_STORE:
            ret = CheckNotInMatch(*conf, "wolfSSH_TrustedUserCAStore");
            if (ret == WS_SUCCESS)
                ret = wolfSSHD_ConfigSetUserCAStore(*conf, value);
            break;
    #ifdef WOLFSSHD_WIN_STORE_CONFIG
        case OPT_WIN_USER_STORES:
            ret = CheckNotInMatch(*conf, "wolfSSH_WinUserStores");
            if (ret == WS_SUCCESS)
                ret = wolfSSHD_ConfigSetWinUserStores(*conf, value);
            break;
        case OPT_WIN_USER_DW_FLAGS:
            ret = CheckNotInMatch(*conf, "wolfSSH_WinUserDwFlags");
            if (ret == WS_SUCCESS)
                ret = wolfSSHD_ConfigSetWinUserDwFlags(*conf, value);
            break;
        case OPT_WIN_USER_PV_PARA:
            ret = CheckNotInMatch(*conf, "wolfSSH_WinUserPvPara");
            if (ret == WS_SUCCESS)
                ret = wolfSSHD_ConfigSetWinUserPvPara(*conf, value);
            break;
    #else
        case OPT_WIN_USER_STORES:
        case OPT_WIN_USER_DW_FLAGS:
        case OPT_WIN_USER_PV_PARA:
        #ifdef WOLFSSH_IGNORE_UNKNOWN_CONFIG
            wolfSSH_Log(WS_LOG_WARN,
                "[SSHD] Ignoring wolfSSH_WinUser* option: requires a "
                "WOLFSSH_WINDOWS_CERT_STORE build");
            ignored = 1;
            ret = WS_SUCCESS;
        #else
            wolfSSH_Log(WS_LOG_ERROR,
                "[SSHD] wolfSSH_WinUser* options require a "
                "WOLFSSH_WINDOWS_CERT_STORE build");
            ret = WS_NOT_COMPILED;
        #endif
            break;
    #endif /* WOLFSSHD_WIN_STORE_CONFIG */
        case OPT_AUTHORIZED_UPN_DOMAINS:
            ret = SetListString(&(*conf)->authorizedUPNDomains, full, fullSz,
                    (*conf)->heap);
            break;
    #ifdef WOLFSSHD_WIN_STORE_CONFIG
        case OPT_HOST_KEY_STORE:
            ret = CheckNotInMatch(*conf, "wolfSSH_HostKeyStore");
            if (ret == WS_SUCCESS)
                ret = SetFileString(&(*conf)->hostKeyStore, value,
                    (*conf)->heap);
            break;
        case OPT_HOST_KEY_STORE_SUBJECT:
            ret = CheckNotInMatch(*conf, "wolfSSH_HostKeyStoreSubject");
            /* use the full line remainder so a CN containing spaces is
             * kept instead of being cut at the first token */
            if (ret == WS_SUCCESS)
                ret = SetListString(&(*conf)->hostKeyStoreSubject, full,
                    fullSz, (*conf)->heap);
            break;
        case OPT_HOST_KEY_STORE_FLAGS:
            ret = CheckNotInMatch(*conf, "wolfSSH_HostKeyStoreFlags");
            if (ret == WS_SUCCESS)
                ret = SetFileString(&(*conf)->hostKeyStoreFlags, value,
                    (*conf)->heap);
            break;
    #else
        case OPT_HOST_KEY_STORE:
        case OPT_HOST_KEY_STORE_SUBJECT:
        case OPT_HOST_KEY_STORE_FLAGS:
        #ifdef WOLFSSH_IGNORE_UNKNOWN_CONFIG
            wolfSSH_Log(WS_LOG_WARN,
                "[SSHD] Ignoring wolfSSH_HostKeyStore* option: requires a "
                "WOLFSSH_WINDOWS_CERT_STORE build");
            ignored = 1;
            ret = WS_SUCCESS;
        #else
            wolfSSH_Log(WS_LOG_ERROR,
                "[SSHD] wolfSSH_HostKeyStore* options require a "
                "WOLFSSH_WINDOWS_CERT_STORE build");
            ret = WS_NOT_COMPILED;
        #endif
            break;
    #endif /* WOLFSSHD_WIN_STORE_CONFIG */
        default:
            break;
    }

    /* Match sets no keyword of its own, and Include's own lines were already
     * recorded on whichever node they landed on. An ignored keyword stored no
     * value, so recording it would let ConfigComposeFrom() compose that NULL
     * over the inherited one. */
    if (ret == WS_SUCCESS && !ignored && opt != OPT_MATCH
            && opt != OPT_INCLUDE && OPT_HAS_BIT(opt)) {
        target->setMask |= OPT_BIT(opt);
    }

    return ret;
}

/* helper function to count white spaces, returns the number of white spaces on
 * success */
static int CountWhitespace(const char* in, int inSz, byte inv)
{
    int i = 0;

    if (in != NULL) {
        for (; i < inSz; ++i) {
            if (inv) {
                if (WISSPACE((unsigned char)in[i])) {
                    break;
                }
            }
            else {
                if (!WISSPACE((unsigned char)in[i])) {
                    break;
                }
            }
        }
    }

    return i;
}

/* returns WS_SUCCESS on success
 * Fails if any option is found that is unknown/unsupported
 * Match command will create new configs for specific matching cases
 */
/* NOLINTNEXTLINE(misc-no-recursion): bounded by WOLFSSHD_MAX_INCLUDE_DEPTH */
WOLFSSHD_STATIC int ParseConfigLine(WOLFSSHD_CONFIG** conf, const char* l,
                                    int lSz, int depth)
{
    int ret = WS_BAD_ARGUMENT;
    int sz  = 0;
    char tmp[MAX_FILENAME_SZ];
    int idx;
    const CONFIG_OPTION* found = NULL;

    /* Match the whole keyword: a prefix match only counts when the name is
     * followed by whitespace or the end of the line. Without that check
     * "HostKeyAlgorithms x" matches "HostKey" and "Algorithms" is taken as
     * the host key file name. */
    for (idx = 0; idx < NUM_OPTIONS; ++idx) {
        sz = (int)WSTRLEN(options[idx].name);
        if (lSz >= sz && WSTRNCMP(l, options[idx].name, sz) == 0 &&
                (lSz == sz || WISSPACE((unsigned char)l[sz]))) {
            found = &options[idx];
            break;
        }
    }

    if (found != NULL) {
        /*
         * Count leading and trailing whitespace. Use that information to cut
         * out just the string itself when creating tmp.
         */
        idx = sz;
        idx += CountWhitespace(l + idx, lSz - sz, 0);
        sz = CountWhitespace(l + idx, lSz - idx, 1);
        if (sz >= MAX_FILENAME_SZ) {
            wolfSSH_Log(WS_LOG_ERROR, "[SSHD] Filename too long.");
            ret = WS_FATAL_ERROR;
        }
        else {
            WMEMCPY(tmp, l + idx, sz);
            tmp[sz] = 0;
            ret = HandleConfigOption(conf,
                    found->tag, tmp, l + idx, lSz - idx, depth);
        }
    }
    else {
        int isEqForm = 0;

        /* A known keyword in the OpenSSH Keyword=value form must stay a
         * fatal error even on builds that ignore unknown lines: dropping a
         * directive such as PasswordAuthentication=no would fail open. */
        for (idx = 0; idx < NUM_OPTIONS; ++idx) {
            sz = (int)WSTRLEN(options[idx].name);
            if (lSz > sz && WSTRNCMP(l, options[idx].name, sz) == 0 &&
                    l[sz] == '=') {
                isEqForm = 1;
                break;
            }
        }
        if (isEqForm) {
            wolfSSH_Log(WS_LOG_ERROR, "[SSHD] Keyword=value form is not "
                "supported, use \"Keyword value\" : %s.", l);
            ret = WS_FATAL_ERROR;
        }
        else {
        #ifdef WOLFSSH_IGNORE_UNKNOWN_CONFIG
            wolfSSH_Log(WS_LOG_WARN, "[SSHD] ignoring config line %s.", l);
            ret = WS_SUCCESS;
        #else
            wolfSSH_Log(WS_LOG_ERROR, "[SSHD] Error parsing config line.");
            ret = WS_FATAL_ERROR;
        #endif
        }
    }

    return ret;
}


/* parses and loads in the given configuration file 'filename'
 * returns WS_SUCCESS on success
 */
int wolfSSHD_ConfigLoad(WOLFSSHD_CONFIG* conf, const char* filename)
{
    return ConfigLoad(conf, filename, 0);
}


/* NOLINTNEXTLINE(misc-no-recursion): bounded by WOLFSSHD_MAX_INCLUDE_DEPTH */
static int ConfigLoad(WOLFSSHD_CONFIG* conf, const char* filename, int depth)
{
    WFILE *f;
    WOLFSSHD_CONFIG* currentConfig;
    int ret = WS_SUCCESS;
    char buf[WOLFSSHD_MAX_LINE_SIZE];
    const char* current;

    if (conf == NULL || filename == NULL)
        return BAD_FUNC_ARG;

    if (depth >= WOLFSSHD_MAX_INCLUDE_DEPTH) {
        wolfSSH_Log(WS_LOG_ERROR,
                "[SSHD] Include depth (%d) exceeded loading %s",
                WOLFSSHD_MAX_INCLUDE_DEPTH, filename);
        return WS_BAD_ARGUMENT;
    }

    if (WFOPEN(NULL, &f, filename, "rb") != 0) {
        wolfSSH_Log(WS_LOG_ERROR, "Unable to open SSHD config file %s",
                filename);
        return BAD_FUNC_ARG;
    }
    wolfSSH_Log(WS_LOG_INFO, "[SSHD] parsing config file %s", filename);
    depth++;

    currentConfig = conf;
    while ((current = XFGETS(buf, WOLFSSHD_MAX_LINE_SIZE, f)) != NULL) {
        int currentSz = (int)XSTRLEN(current);
        int tooLong = 0;

        /* A full buffer without a newline means the line goes on. Drain the
         * rest so it is not parsed as a line of its own. */
        if (currentSz == WOLFSSHD_MAX_LINE_SIZE - 1 &&
                current[currentSz - 1] != '\n') {
            char rest[64];

            while (XFGETS(rest, (int)sizeof(rest), f) != NULL) {
                word32 restSz = (word32)XSTRLEN(rest);
                word32 k;

                /* only text past the buffer makes the line too long,
                 * trailing whitespace and the line ending do not */
                for (k = 0; k < restSz; k++) {
                    if (rest[k] != ' ' && rest[k] != '\t' &&
                            rest[k] != '\r' && rest[k] != '\n') {
                        tooLong = 1;
                    }
                }
                if (restSz > 0 && rest[restSz - 1] == '\n') {
                    break;
                }
            }
        }

        /* remove leading spaces and tabs */
        while (currentSz > 0 &&
                (current[0] == ' ' || current[0] == '\t')) {
            currentSz = currentSz - 1;
            current   = current + 1;
        }

        if (current[0] == '#') {
            continue; /* commented out line */
        }

        /* check before the empty line test, leading whitespace may have
         * pushed the text of the line past the buffer */
        if (tooLong) {
            wolfSSH_Log(WS_LOG_ERROR, "[SSHD] Config line longer than %d "
                    "bytes in %s", WOLFSSHD_MAX_LINE_SIZE - 1, filename);
            ret = WS_FATAL_ERROR;
            break;
        }

        if (currentSz <= 2) { /* \n or \r\n */
            continue; /* empty line */
        }

        ret = ParseConfigLine(&currentConfig, current, currentSz, depth);
        if (ret != WS_SUCCESS) {
            fprintf(stderr, "Unable to parse config line : %s\n", current);
            break;
        }
    }
    WFCLOSE(NULL, f);

    return ret;
}


/* Replaces *dst with a copy of 'src', freeing whatever *dst held. A NULL 'src'
 * just clears *dst. Returns WS_SUCCESS on success. */
static int ComposeString(char** dst, const char* src, void* heap)
{
    int ret = WS_SUCCESS;

    FreeString(dst, heap);
    if (src != NULL) {
        ret = CreateString(dst, src, (int)WSTRLEN(src), heap);
    }

    return ret;
}


/* Applies to 'dst' every keyword that 'src' set itself and that 'dst' has not
 * already taken from an earlier block. Returns WS_SUCCESS on success. */
static int ConfigComposeFrom(WOLFSSHD_CONFIG* dst, const WOLFSSHD_CONFIG* src)
{
    int ret = WS_SUCCESS;
    word32 i;
    word32 take = src->setMask & ~dst->setMask;

    if (take & OPT_BIT(OPT_AUTH_KEYS_FILE)) {
        ret = ComposeString(&dst->authKeysFile, src->authKeysFile, dst->heap);
        dst->authKeysFileSet = src->authKeysFileSet;
        dst->authKeysFileNone = src->authKeysFileNone;
    }
    if (ret == WS_SUCCESS && (take & OPT_BIT(OPT_BANNER))) {
        ret = ComposeString(&dst->banner, src->banner, dst->heap);
    }
    if (ret == WS_SUCCESS && (take & OPT_BIT(OPT_CHROOT_DIR))) {
        ret = ComposeString(&dst->chrootDir, src->chrootDir, dst->heap);
    }
    if (ret == WS_SUCCESS && (take & OPT_BIT(OPT_HOST_KEY))) {
        ret = wolfSSHD_ConfigSetHostKeyFile(dst, NULL);
        for (i = 0; ret == WS_SUCCESS && i < src->hostKeyFileSz; i++) {
            ret = wolfSSHD_ConfigAddHostKeyFile(dst, src->hostKeyFile[i]);
        }
    }
    if (ret == WS_SUCCESS && (take & OPT_BIT(OPT_HOST_CERT))) {
        ret = ComposeString(&dst->hostCertFile, src->hostCertFile, dst->heap);
    }
    if (ret == WS_SUCCESS && (take & OPT_BIT(OPT_TRUSTED_USER_CA_KEYS))) {
        ret = ComposeString(&dst->userCAKeysFile, src->userCAKeysFile,
                dst->heap);
    }
    if (ret == WS_SUCCESS && (take & OPT_BIT(OPT_FORCE_CMD))) {
        ret = ComposeString(&dst->forceCmd, src->forceCmd, dst->heap);
    }
    if (ret == WS_SUCCESS && (take & OPT_BIT(OPT_PIDFILE))) {
        ret = ComposeString(&dst->pidFile, src->pidFile, dst->heap);
    }
    if (ret == WS_SUCCESS && (take & OPT_BIT(OPT_AUTHORIZED_UPN_DOMAINS))) {
        ret = ComposeString(&dst->authorizedUPNDomains,
                src->authorizedUPNDomains, dst->heap);
    }

    if (ret == WS_SUCCESS) {
        if (take & OPT_BIT(OPT_LOGIN_GRACE_TIME)) {
            dst->loginTimer = src->loginTimer;
        }
        if (take & OPT_BIT(OPT_PORT)) {
            dst->port = src->port;
        }
        if (take & OPT_BIT(OPT_PRIV_SEP)) {
            dst->usePrivilegeSeparation = src->usePrivilegeSeparation;
        }
        if (take & OPT_BIT(OPT_PASSWORD_AUTH)) {
            dst->passwordAuth = src->passwordAuth;
        }
        if (take & OPT_BIT(OPT_PUBKEY_AUTH)) {
            dst->pubKeyAuth = src->pubKeyAuth;
        }
        if (take & OPT_BIT(OPT_PERMIT_ROOT)) {
            dst->permitRootLogin = src->permitRootLogin;
        }
        if (take & OPT_BIT(OPT_PERMIT_EMPTY_PW)) {
            dst->permitEmptyPasswords = src->permitEmptyPasswords;
        }
        if (take & OPT_BIT(OPT_STRICT_MODES)) {
            dst->strictModes = src->strictModes;
        }

        dst->setMask |= take;
    }

    return ret;
}


/* returns 1 when the Match block 'node' applies to the connection described by
 * 'usr' and the group list, and 0 otherwise. A node carrying no selector at all
 * is the global config, never a Match candidate. */
static int MatchApplies(const WOLFSSHD_CONFIG* node, const char* usr,
        const char** grps, word32 grpCount)
{
    int matches = 0;
    word32 i;

    /* Every non-NULL selector on the node must match, so a combined
     * 'Match User X Group Y' is a conjunction the same way OpenSSH treats a
     * Match line. A NULL selector acts as a wildcard. */
    if (node->usrAppliesTo != NULL || node->groupAppliesTo != NULL) {
        matches = 1;

        if (node->usrAppliesTo != NULL) {
            if (usr == NULL || !MatchList(node->usrAppliesTo, usr)) {
                matches = 0;
            }
        }

        /* The group selector matches when a list entry equals any group the
         * user belongs to, primary or supplementary, mirroring how OpenSSH
         * evaluates 'Match Group'. An empty group list matches no group
         * selector, so combined blocks fail closed. */
        if (matches && node->groupAppliesTo != NULL) {
            matches = 0;
            if (grps != NULL) {
                for (i = 0; i < grpCount; i++) {
                    if (grps[i] == NULL)
                        continue;
                    if (MatchList(node->groupAppliesTo, grps[i])) {
                        matches = 1;
                        break;
                    }
                }
            }
        }
    }

    return matches;
}


/* returns the config associated with the user, or NULL on failure. The result
 * is a new config the caller frees with wolfSSHD_ConfigFree(). */
WOLFSSHD_CONFIG* wolfSSHD_GetUserConf(const WOLFSSHD_CONFIG* conf,
        const char* usr, const char** grps, word32 grpCount, const char* host,
        const char* localAdr, word16* localPort, const char* RDomain,
        const char* adr)
{
    WOLFSSHD_CONFIG* ret;
    const WOLFSSHD_CONFIG* current;
    int rc = WS_SUCCESS;

    if (conf == NULL) {
        return NULL;
    }

    /* Start from the global values. They carry setMask 0, so any keyword a
     * matching block sets outranks them. */
    ret = wolfSSHD_ConfigCopy((WOLFSSHD_CONFIG*)conf);
    if (ret == NULL) {
        return NULL;
    }

    /* OpenSSH resolves one keyword at a time over every Match block that
     * applies, "the first obtained value will be used". Walking the list in
     * order and only taking keywords not already taken does the same, so a
     * setting made in just one of several matching blocks still applies. */
    for (current = conf; current != NULL; current = current->next) {
        if (MatchApplies(current, usr, grps, grpCount)) {
            rc = ConfigComposeFrom(ret, current);
            if (rc != WS_SUCCESS) {
                break;
            }
        }
    }

    if (rc != WS_SUCCESS) {
        wolfSSHD_ConfigFree(ret);
        ret = NULL;
    }

    /* @TODO */
    (void)host;
    (void)localAdr;
    (void)localPort;
    (void)RDomain;
    (void)adr;

    return ret;
}


char* wolfSSHD_ConfigGetForcedCmd(const WOLFSSHD_CONFIG* conf)
{
    char* ret = NULL;

    if (conf != NULL) {
        ret = conf->forceCmd;
    }

    return ret;
}

char* wolfSSHD_ConfigGetAuthKeysFile(const WOLFSSHD_CONFIG* conf)
{
    char* ret = NULL;

    if (conf != NULL) {
        ret = conf->authKeysFile;
    }

    return ret;
}


/* returns 1 if the authorized keys file was set and 0 if not */
int wolfSSHD_ConfigGetAuthKeysFileSet(const WOLFSSHD_CONFIG* conf)
{
    int ret = 0;

    if (conf != NULL) {
        ret = conf->authKeysFileSet;
    }

    return ret;
}

/* returns 1 if value is the keyword "none", in any case, as OpenSSH accepts
 * for AuthorizedKeysFile and ChrootDirectory, and 0 if not */
int wolfSSHD_ConfigIsNoneKeyword(const char* value)
{
    return (value != NULL && WSTRLEN(value) == 4 &&
            WSTRNCASECMP(value, "none", 4) == 0) ? 1 : 0;
}

/* returns 1 if AuthorizedKeysFile is "none" and 0 if not */
int wolfSSHD_ConfigGetAuthKeysFileNone(const WOLFSSHD_CONFIG* conf)
{
    int ret = 0;

    if (conf != NULL) {
        ret = conf->authKeysFileNone;
    }

    return ret;
}

/* returns 1 if StrictModes is enabled and 0 if not. Defaults to enabled (fail
 * safe) when conf is NULL. */
int wolfSSHD_ConfigGetStrictModes(const WOLFSSHD_CONFIG* conf)
{
    int ret = 1;

    if (conf != NULL) {
        ret = conf->strictModes;
    }

    return ret;
}

int wolfSSHD_ConfigSetAuthKeysFile(WOLFSSHD_CONFIG* conf, const char* file)
{
    int ret = WS_SUCCESS;
    char* newFile = NULL;
    byte none = 0;

    if (conf == NULL) {
        ret = WS_BAD_ARGUMENT;
    }

    /* "none" disables the file, as in OpenSSH, rather than naming ~/none.
     * The value is kept as "none", not NULL, because NULL selects the
     * default ~/.ssh/authorized_keys. */
    if (ret == WS_SUCCESS && wolfSSHD_ConfigIsNoneKeyword(file)) {
        none = 1;
        file = "none";
    }

    /* allocate the replacement string first so a failure leaves the existing
     * authKeysFile and authKeysFileSet untouched rather than half updated */
    if (ret == WS_SUCCESS && file != NULL) {
        ret = CreateString(&newFile, file, (int)WSTRLEN(file), conf->heap);
    }

    if (ret == WS_SUCCESS) {
        if (conf->authKeysFile != NULL) {
            FreeString(&conf->authKeysFile, conf->heap);
            conf->authKeysFile = NULL;
        }

        /* swap in the new file and keep authKeysFileSet consistent with it:
         * set when a file is explicitly configured so certificate public-key
         * logins are still checked against it, cleared when removed */
        conf->authKeysFile = newFile;
        conf->authKeysFileSet = (file != NULL && !none) ? 1 : 0;
        conf->authKeysFileNone = none;
    }

    return ret;
}

char* wolfSSHD_ConfigGetBanner(const WOLFSSHD_CONFIG* conf)
{
    char* ret = NULL;

    if (conf != NULL) {
        ret = conf->banner;
    }

    return ret;
}

char* wolfSSHD_ConfigGetChroot(const WOLFSSHD_CONFIG* conf)
{
    char* ret = NULL;

    if (conf != NULL) {
        ret = conf->chrootDir;
    }

    return ret;
}

char* wolfSSHD_ConfigGetHostKeyFile(const WOLFSSHD_CONFIG* conf)
{
    return wolfSSHD_ConfigGetHostKeyFileAt(conf, 0);
}

/* returns the idx'th HostKey file in config order, NULL past the last one */
char* wolfSSHD_ConfigGetHostKeyFileAt(const WOLFSSHD_CONFIG* conf, word32 idx)
{
    char* ret = NULL;

    if (conf != NULL && idx < conf->hostKeyFileSz) {
        ret = conf->hostKeyFile[idx];
    }

    return ret;
}

char* wolfSSHD_ConfigGetHostCertFile(const WOLFSSHD_CONFIG* conf)
{
    char* ret = NULL;

    if (conf != NULL) {
        ret = conf->hostCertFile;
    }

    return ret;
}


/* getter function for if using system CAs
 * return 1 if true and 0 if false */
int wolfSSHD_ConfigGetSystemCA(const WOLFSSHD_CONFIG* conf)
{
    if (conf != NULL) {
        return conf->useSystemCA;
    }
    return 0;
}


/* setter function for if using system CAs
 * 'yes' if true and 'no' if false
 * returns WS_SUCCESS on success */
int wolfSSHD_ConfigSetSystemCA(WOLFSSHD_CONFIG* conf, const char* value)
{
    int ret = WS_SUCCESS;

    if (conf == NULL || value == NULL) {
        ret = WS_BAD_ARGUMENT;
    }

    if (ret == WS_SUCCESS) {
        if (WSTRCMP(value, "yes") == 0) {
            wolfSSH_Log(WS_LOG_INFO, "[SSHD] System CAs enabled");
            conf->useSystemCA = 1;
        }
        else if (WSTRCMP(value, "no") == 0) {
            wolfSSH_Log(WS_LOG_INFO, "[SSHD] System CAs disabled");
            conf->useSystemCA = 0;
        }
        else {
            wolfSSH_Log(WS_LOG_ERROR,
                "[SSHD] wolfSSH_TrustedSystemCAKeys: expected 'yes' or 'no', "
                "got '%s'", value);
            ret = WS_BAD_ARGUMENT;
        }
    }

    return ret;
}

/* getter function for if using user CA store
 * return 1 if true and 0 if false */
int wolfSSHD_ConfigGetUserCAStore(const WOLFSSHD_CONFIG* conf)
{
    if (conf != NULL) {
        return conf->useUserCAStore;
    }
    return 0;
}


/* setter function for if using user CA store
 * 'yes' if true and 'no' if false
 * returns WS_SUCCESS on success */
int wolfSSHD_ConfigSetUserCAStore(WOLFSSHD_CONFIG* conf, const char* value)
{
    int ret = WS_SUCCESS;

    if (conf == NULL || value == NULL) {
        ret = WS_BAD_ARGUMENT;
    }

    if (ret == WS_SUCCESS) {
        if (WSTRCMP(value, "yes") == 0) {
            wolfSSH_Log(WS_LOG_INFO, "[SSHD] User CA store enabled.  Note this "
                                     "is currently only supported on Windows.");
            conf->useUserCAStore = 1;
        }
        else if (WSTRCMP(value, "no") == 0) {
            wolfSSH_Log(WS_LOG_INFO, "[SSHD] User CA store disabled");
            conf->useUserCAStore = 0;
        }
        else {
            wolfSSH_Log(WS_LOG_ERROR,
                "[SSHD] wolfSSH_TrustedUserCAStore: expected 'yes' or 'no', "
                "got '%s'", value);
            ret = WS_BAD_ARGUMENT;
        }
    }

    return ret;
}

#ifdef WOLFSSHD_WIN_STORE_CONFIG
/* Returns the configured store provider, or NULL when not configured. The
 * caller decides what an unset value means. */
char* wolfSSHD_ConfigGetWinUserStores(const WOLFSSHD_CONFIG* conf)
{
    char* ret = NULL;

    if (conf != NULL) {
        ret = conf->winUserStores;
    }

    return ret;
}

int wolfSSHD_ConfigSetWinUserStores(WOLFSSHD_CONFIG* conf, const char* value)
{
    int ret = WS_SUCCESS;

    if (conf == NULL || value == NULL) {
        ret = WS_BAD_ARGUMENT;
    }

    if (ret == WS_SUCCESS) {
        ret = SetFileString(&conf->winUserStores, value, conf->heap);
    }

    return ret;
}

/* Returns the configured store location, or NULL when not configured. */
char* wolfSSHD_ConfigGetWinUserDwFlags(const WOLFSSHD_CONFIG* conf)
{
    char* ret = NULL;

    if (conf != NULL) {
        ret = conf->winUserDwFlags;
    }

    return ret;
}

int wolfSSHD_ConfigSetWinUserDwFlags(WOLFSSHD_CONFIG* conf, const char* value)
{
    int ret = WS_SUCCESS;

    if (conf == NULL || value == NULL) {
        ret = WS_BAD_ARGUMENT;
    }

    if (ret == WS_SUCCESS) {
        ret = SetFileString(&conf->winUserDwFlags, value, conf->heap);
    }

    return ret;
}

/* Returns the configured store name, or NULL when not configured. There is
 * deliberately no default: this store is a trust anchor source for client
 * certificate auth and must be picked by the administrator. */
char* wolfSSHD_ConfigGetWinUserPvPara(const WOLFSSHD_CONFIG* conf)
{
    char* ret = NULL;

    if (conf != NULL) {
        ret = conf->winUserPvPara;
    }

    return ret;
}

int wolfSSHD_ConfigSetWinUserPvPara(WOLFSSHD_CONFIG* conf, const char* value)
{
    int ret = WS_SUCCESS;

    if (conf == NULL || value == NULL) {
        ret = WS_BAD_ARGUMENT;
    }

    if (ret == WS_SUCCESS) {
        ret = SetFileString(&conf->winUserPvPara, value, conf->heap);
    }

    return ret;
}
#endif /* WOLFSSHD_WIN_STORE_CONFIG */

char* wolfSSHD_ConfigGetUserCAKeysFile(const WOLFSSHD_CONFIG* conf)
{
    char* ret = NULL;

    if (conf != NULL) {
        ret = conf->userCAKeysFile;
    }

    return ret;
}

char* wolfSSHD_ConfigGetAuthorizedUPNDomains(const WOLFSSHD_CONFIG* conf)
{
    char* ret = NULL;

    if (conf != NULL) {
        ret = conf->authorizedUPNDomains;
    }

    return ret;
}

/* returns the next config node in the list (the global config is the head,
 * each Match block adds a node) or NULL at the end of the list */
const WOLFSSHD_CONFIG* wolfSSHD_ConfigGetNext(const WOLFSSHD_CONFIG* conf)
{
    const WOLFSSHD_CONFIG* ret = NULL;

    if (conf != NULL) {
        ret = conf->next;
    }

    return ret;
}

/* Replaces *dst with a copy of src, or clears it when src is NULL. The
 * replacement is built before the old value is released so src may alias
 * *dst, and a failure leaves *dst untouched. */
static int SetFileString(char** dst, const char* src, void* heap)
{
    int ret = WS_SUCCESS;
    char* newValue = NULL;

    if (dst == NULL) {
        ret = WS_BAD_ARGUMENT;
    }

    if (ret == WS_SUCCESS && src != NULL) {
        ret = CreateString(&newValue, src, (int)WSTRLEN(src), heap);
    }

    if (ret == WS_SUCCESS) {
        FreeString(dst, heap);
        *dst = newValue;
    }

    return ret;
}

#ifdef WOLFSSHD_WIN_STORE_CONFIG
char* wolfSSHD_ConfigGetHostKeyStore(const WOLFSSHD_CONFIG* conf)
{
    char* ret = NULL;

    if (conf != NULL) {
        ret = conf->hostKeyStore;
    }

    return ret;
}


char* wolfSSHD_ConfigGetHostKeyStoreSubject(const WOLFSSHD_CONFIG* conf)
{
    char* ret = NULL;

    if (conf != NULL) {
        ret = conf->hostKeyStoreSubject;
    }

    return ret;
}


char* wolfSSHD_ConfigGetHostKeyStoreFlags(const WOLFSSHD_CONFIG* conf)
{
    char* ret = NULL;

    if (conf != NULL) {
        ret = conf->hostKeyStoreFlags;
    }

    return ret;
}
#endif /* WOLFSSHD_WIN_STORE_CONFIG */

/* replaces every HostKey file with file; a NULL file clears them */
int wolfSSHD_ConfigSetHostKeyFile(WOLFSSHD_CONFIG* conf, const char* file)
{
    int ret = WS_SUCCESS;
    word32 i;
    char* newFile = NULL;

    if (conf == NULL) {
        ret = WS_BAD_ARGUMENT;
    }

    /* copy first: file may point into the list being replaced */
    if (ret == WS_SUCCESS) {
        ret = SetFileString(&newFile, file, conf->heap);
    }

    if (ret == WS_SUCCESS) {
        for (i = 0; i < conf->hostKeyFileSz; i++) {
            FreeString(&conf->hostKeyFile[i], conf->heap);
        }
        conf->hostKeyFile[0] = newFile;
        conf->hostKeyFileSz = (newFile != NULL) ? 1 : 0;
    }

    return ret;
}

/* adds a HostKey file after the ones already set */
int wolfSSHD_ConfigAddHostKeyFile(WOLFSSHD_CONFIG* conf, const char* file)
{
    int ret = WS_SUCCESS;

    if (conf == NULL || file == NULL) {
        ret = WS_BAD_ARGUMENT;
    }

    if (ret == WS_SUCCESS && conf->hostKeyFileSz >= WOLFSSHD_MAX_HOST_KEYS) {
        wolfSSH_Log(WS_LOG_ERROR, "[SSHD] More than %d HostKey files",
                WOLFSSHD_MAX_HOST_KEYS);
        ret = WS_BAD_ARGUMENT;
    }

    if (ret == WS_SUCCESS) {
        ret = SetFileString(&conf->hostKeyFile[conf->hostKeyFileSz], file,
                conf->heap);
    }

    if (ret == WS_SUCCESS) {
        conf->hostKeyFileSz++;
    }

    return ret;
}

int wolfSSHD_ConfigSetHostCertFile(WOLFSSHD_CONFIG* conf, const char* file)
{
    int ret = WS_SUCCESS;

    if (conf == NULL) {
        ret = WS_BAD_ARGUMENT;
    }

    if (ret == WS_SUCCESS) {
        ret = SetFileString(&conf->hostCertFile, file, conf->heap);
    }

    return ret;
}

int wolfSSHD_ConfigSetUserCAKeysFile(WOLFSSHD_CONFIG* conf, const char* file)
{
    int ret = WS_SUCCESS;

    if (conf == NULL) {
        ret = WS_BAD_ARGUMENT;
    }

    if (ret == WS_SUCCESS) {
        ret = SetFileString(&conf->userCAKeysFile, file, conf->heap);
    }

    return ret;
}

const char* wolfSSHD_ConfigGetListenAddress(const WOLFSSHD_CONFIG* conf)
{
    const char* ret = NULL;

    if (conf != NULL) {
        ret = conf->listenAddress;
    }

    return ret;
}

word16 wolfSSHD_ConfigGetPort(const WOLFSSHD_CONFIG* conf)
{
    word16 ret = 0;

    if (conf != NULL) {
        ret = conf->port;
    }

    return ret;
}

byte wolfSSHD_ConfigGetPermitEmptyPw(const WOLFSSHD_CONFIG* conf)
{
    byte ret = 0;

    if (conf != NULL) {
        ret = conf->permitEmptyPasswords;
    }

    return ret;
}

byte wolfSSHD_ConfigGetPrivilegeSeparation(const WOLFSSHD_CONFIG* conf)
{
    byte ret = 0;

    if (conf != NULL) {
        ret = conf->usePrivilegeSeparation;
    }

    return ret;
}

byte wolfSSHD_ConfigGetPwAuth(const WOLFSSHD_CONFIG* conf)
{
    byte ret = 0;

    if (conf != NULL) {
        ret = conf->passwordAuth;
    }

    return ret;
}

byte wolfSSHD_ConfigGetPubKeyAuth(const WOLFSSHD_CONFIG* conf)
{
    byte ret = 0;

    if (conf != NULL) {
        ret = conf->pubKeyAuth;
    }

    return ret;
}

byte wolfSSHD_ConfigGetPermitRoot(const WOLFSSHD_CONFIG* conf)
{
    byte ret = 0;

    if (conf != NULL) {
        ret = conf->permitRootLogin;
    }

    return ret;
}

long wolfSSHD_ConfigGetGraceTime(const WOLFSSHD_CONFIG* conf)
{
    long ret = WS_BAD_ARGUMENT;

    if (conf != NULL) {
        ret = conf->loginTimer;
    }

    return ret;
}

/* Returns the percent chance, 0 to 100, that MaxStartups (begin:rate:full)
 * drops a new connection while 'startups' others have yet to authenticate.
 *
 *   below begin       0, never drop
 *   begin up to full  a linear climb from rate toward 100, rounded down
 *   full and above    100, always drop
 *
 * With the default 10:30:100 that is 30 at 10 startups, 65 at 55, and 100 from
 * 100 on. A NULL conf returns 100, so the connection is dropped. */
int wolfSSHD_ConfigGetDropRate(const WOLFSSHD_CONFIG* conf, word32 startups)
{
    int ret = 100;

    if (conf != NULL) {
        if (startups < conf->startupsBegin) {
            ret = 0;
        }
        else if (startups < conf->startupsFull) {
            ret = (int)(conf->startupsRate +
                (word64)(100 - conf->startupsRate) *
                (startups - conf->startupsBegin) /
                (conf->startupsFull - conf->startupsBegin));
        }
    }

    return ret;
}


/* Used to save out the PID of SSHD to a file */
void wolfSSHD_ConfigSavePID(const WOLFSSHD_CONFIG* conf)
{
    FILE* f;
    char buf[12]; /* large enough to hold 'int' type with null terminator */
    word32 pidLen;
    int writeOk;
#ifndef _WIN32
    int fd;
    int ok = 1;
    int created = 1; /* whether this call created the PID file */
    struct stat st;
#endif

    if (conf->pidFile != NULL) {
        WMEMSET(buf, 0, sizeof(buf));
#ifndef _WIN32
        /* raw open, not WFOPEN: the O_NOFOLLOW hardening needs a real fd */
#if defined(WOLFSSH_HAVE_SYMLINK) && WOLFSSH_O_NOFOLLOW == 0
        /* without O_NOFOLLOW the open below follows a link swapped in after
         * any check, and the fstat gate accepts a root-owned target */
        wolfSSH_Log(WS_LOG_ERROR,
            "[SSHD] No O_NOFOLLOW, not writing PID file %s", conf->pidFile);
        ok = 0;
#endif
        if (ok) {
            /* O_EXCL first so 'created' distinguishes creation from reuse; on
             * EEXIST reopen (O_NOFOLLOW still guards a symlink). No O_TRUNC and
             * O_NONBLOCK so a planted FIFO fails fast, nothing clobbered. */
            fd = open(conf->pidFile,
                      O_WRONLY | O_CREAT | O_EXCL | O_NONBLOCK |
                      WOLFSSH_O_NOFOLLOW, 0644);
            if (fd < 0 && errno == EEXIST) {
                created = 0;
                fd = open(conf->pidFile,
                          O_WRONLY | O_NONBLOCK | WOLFSSH_O_NOFOLLOW, 0);
            }
            if (fd < 0) {
                wolfSSH_Log(WS_LOG_ERROR,
                    "[SSHD] Unable to open PID file %s", conf->pidFile);
            }
            /* O_NOFOLLOW stops a symlink but not a hard link; demand a
             * single-link regular file owned by us or by root. */
            else if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
                     st.st_nlink != 1 ||
                     (st.st_uid != geteuid() && st.st_uid != 0)) {
                wolfSSH_Log(WS_LOG_ERROR,
                    "[SSHD] Refusing unsafe PID file %s", conf->pidFile);
                close(fd);
            }
            /* open()'s 0644 applies only on creation, so an existing
             * world-writable PID file needs its mode reset here. */
            else if (fchmod(fd, 0644) != 0) {
                wolfSSH_Log(WS_LOG_ERROR,
                    "[SSHD] Unable to set mode on PID file %s", conf->pidFile);
                close(fd);
                /* remove only a file we just made, never a valid existing one */
                if (created) {
                    unlink(conf->pidFile);
                }
            }
            else if (ftruncate(fd, 0) != 0) {
                wolfSSH_Log(WS_LOG_ERROR,
                    "[SSHD] Unable to truncate PID file %s", conf->pidFile);
                close(fd);
                if (created) {
                    unlink(conf->pidFile);
                }
            }
            else {
                f = fdopen(fd, "wb");
                if (f == NULL) {
                    wolfSSH_Log(WS_LOG_ERROR,
                        "[SSHD] Unable to open PID file stream %s",
                        conf->pidFile);
                    close(fd);
                    /* drop the empty leftover, a reader must not see no PID */
                    unlink(conf->pidFile);
                }
                else {
                    WSNPRINTF(buf, sizeof(buf), "%d", getpid());
                    pidLen = (word32)WSTRLEN(buf);
                    writeOk = ((word32)WFWRITE(NULL, buf, 1, pidLen, f) == pidLen);
                    if (WFCLOSE(NULL, f) != 0) {
                        writeOk = 0;
                    }
                    if (!writeOk) {
                        /* a reader must not parse a truncated PID */
                        wolfSSH_Log(WS_LOG_ERROR,
                            "[SSHD] Failed to write PID file %s", conf->pidFile);
                        unlink(conf->pidFile);
                    }
                }
            }
        }
#else
        if (WFOPEN(NULL, &f, conf->pidFile, "wb") == 0) {
            WSNPRINTF(buf, sizeof(buf), "%d", _getpid());
            pidLen = (word32)WSTRLEN(buf);
            writeOk = ((word32)WFWRITE(NULL, buf, 1, pidLen, f) == pidLen);
            if (WFCLOSE(NULL, f) != 0) {
                writeOk = 0;
            }
            if (!writeOk) {
                /* a reader must not parse a truncated PID */
                wolfSSH_Log(WS_LOG_ERROR,
                    "[SSHD] Failed to write PID file %s", conf->pidFile);
                WREMOVE(NULL, conf->pidFile);
            }
        }
#endif
    }
}

#endif /* WOLFSSH_SSHD */
