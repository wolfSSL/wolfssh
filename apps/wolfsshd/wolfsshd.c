/* wolfsshd.c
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

#ifdef _WIN32
    /* ConPTY (HPCON, CreatePseudoConsole) requires a Windows 10 1809 (RS5)
     * API target; mingw-w64 gates the declarations on NTDDI_VERSION */
    #if !defined(_WIN32_WINNT) || _WIN32_WINNT < 0x0A00
        #undef  _WIN32_WINNT
        #define _WIN32_WINNT 0x0A00
    #endif
    #if !defined(NTDDI_VERSION) || NTDDI_VERSION < 0x0A000006
        #undef  NTDDI_VERSION
        #define NTDDI_VERSION 0x0A000006 /* NTDDI_WIN10_RS5 */
    #endif
#endif

#ifdef WOLFSSL_USER_SETTINGS
    #include <wolfssl/wolfcrypt/settings.h>
#else
    #include <wolfssl/options.h>
#endif

#ifdef WOLFSSH_SSHD

#include <wolfssh/ssh.h>
#include <wolfssh/internal.h>
#include <wolfssh/log.h>
#include <wolfssl/wolfcrypt/wc_port.h>
#include <wolfssl/wolfcrypt/error-crypt.h>
#include <wolfssl/wolfcrypt/logging.h>
#include <wolfssl/wolfcrypt/asn_public.h>
#include <wolfssl/wolfcrypt/random.h>
#ifdef WOLFSSH_CERTS
    #include <wolfssl/ssl.h>
#endif

#ifdef WOLFSSH_WINDOWS_CERT_STORE
    #include <windows.h>
    #include <wincrypt.h>
    #include <ncrypt.h>
    #include <stdlib.h>
    #include <errno.h>
    #include <wolfssl/wolfcrypt/asn.h>
    #ifndef CERT_SYSTEM_STORE_LOCATION_MASK
        #define CERT_SYSTEM_STORE_LOCATION_MASK 0x00FF0000
    #endif
    #ifndef CERT_SYSTEM_STORE_CURRENT_USER
        #define CERT_SYSTEM_STORE_CURRENT_USER 0x00010000
    #endif
    #ifndef CERT_SYSTEM_STORE_LOCAL_MACHINE
        #define CERT_SYSTEM_STORE_LOCAL_MACHINE 0x00020000
    #endif
    #ifndef CERT_SYSTEM_STORE_USERS
        #define CERT_SYSTEM_STORE_USERS 0x00060000
    #endif
    #ifndef CERT_SYSTEM_STORE_CURRENT_SERVICE
        #define CERT_SYSTEM_STORE_CURRENT_SERVICE 0x00040000
    #endif
    #ifndef CERT_SYSTEM_STORE_SERVICES
        #define CERT_SYSTEM_STORE_SERVICES 0x00050000
    #endif
    #ifndef CERT_SYSTEM_STORE_CURRENT_USER_GROUP_POLICY
        #define CERT_SYSTEM_STORE_CURRENT_USER_GROUP_POLICY 0x00070000
    #endif
    #ifndef CERT_SYSTEM_STORE_LOCAL_MACHINE_GROUP_POLICY
        #define CERT_SYSTEM_STORE_LOCAL_MACHINE_GROUP_POLICY 0x00080000
    #endif
    #ifndef CERT_SYSTEM_STORE_LOCAL_MACHINE_ENTERPRISE
        #define CERT_SYSTEM_STORE_LOCAL_MACHINE_ENTERPRISE 0x00090000
    #endif
#endif /* WOLFSSH_WINDOWS_CERT_STORE */

#define WOLFSSH_TEST_SERVER
#include <wolfssh/test.h>

#include "configuration.h"
#include "auth.h"

#include <signal.h>
#ifndef _WIN32
    #include <errno.h>
    #include <fcntl.h>
    #include <poll.h>
    #include <unistd.h>
#endif

#ifdef NO_INLINE
    #include <wolfssh/misc.h>
#else
    #define WOLFSSH_MISC_INCLUDED
    #include "src/misc.c"
#endif

#ifndef WOLFSSHD_TIMEOUT
    #define WOLFSSHD_TIMEOUT 1
#endif

/* The umask the daemon holds, and so the one every session inherits. */
#ifndef WOLFSSHD_DEFAULT_UMASK
    #define WOLFSSHD_DEFAULT_UMASK 022
#endif

#ifdef EXAMPLE_BUFFER_SZ
    #warning use WOLFSSHD_SHELL_BUFFER_SZ instead of EXAMPLE_BUFFER_SZ
    #define WOLFSSHD_SHELL_BUFFER_SZ EXAMPLE_BUFFER_SZ
#endif

#if defined(WOLFSSH_SHELL) && !defined(_WIN32)
    #ifdef HAVE_PTY_H
        #include <pty.h>
    #endif
    #ifdef HAVE_UTIL_H
        #include <util.h>
    #endif
    #ifdef HAVE_TERMIOS_H
        #include <termios.h>
    #endif
    #include <pwd.h>
    #include <signal.h>
    #include <sys/wait.h>
#if defined(__QNX__) || defined(__QNXNTO__)
    #include <errno.h>
    #include <unix.h>
#else
    #include <errno.h>
#endif

    static volatile int ChildRunning = 0;
    static void ChildSig(int sig)
    {
        (void)sig;
        ChildRunning = 0;
    }

    static void ConnClose(int sig)
    {
#ifndef WIN32
        pid_t p;
        int   ret;
        p = wait(&ret);
        if (p == 0 || p == -1)
            return; /* parent or error state*/
        (void)ret;
#endif
        (void)sig;
    }
#endif /* WOLFSSH_SHELL */

static volatile byte debugMode = 0; /* default to off */
static WFILE* logFile = NULL;

/* catch interrupts and close down gracefully */
static volatile byte quit = 0;

/* Initial connection information to pass on to threads/forks */
typedef struct WOLFSSHD_CONNECTION {
    WOLFSSH_CTX*   ctx;
    WOLFSSHD_AUTH* auth;
    int            fd;
    int            listenFd;
    char           ip[INET6_ADDRSTRLEN];
    byte           isThreaded;
#ifdef _WIN32
    /* set when the login grace time expires before authentication completes;
     * POSIX uses the file-scope loginGraceTimedOut flag instead */
    volatile byte  timeOut;
    PTP_TIMER      loginTimer; /* threadpool timer enforcing login grace time */
    byte           inStartup;  /* counted in startupCount */
#else
    int            startupFd;  /* closing it frees the MaxStartups slot */
#endif
} WOLFSSHD_CONNECTION;

/* Connections that have yet to authenticate, for MaxStartups. */
#ifdef _WIN32
static volatile LONG startupCount = 0;
#else
/* Entry 0 is the listening socket. Each one after it is the read end of a pipe
 * whose write end only that connection's child holds, so it hangs up when the
 * child authenticates or exits. */
static struct pollfd* startupFds = NULL;
static word32 startupFdsSz = 0;  /* entries allocated */
static word32 startupCount = 0;  /* pipes in use */
#endif

/* Stops counting the connection against MaxStartups. Safe to repeat. */
static void EndStartup(WOLFSSHD_CONNECTION* conn)
{
#ifdef _WIN32
    if (conn->inStartup) {
        conn->inStartup = 0;
        InterlockedDecrement(&startupCount);
    }
#else
    if (conn->startupFd >= 0) {
        close(conn->startupFd);
        conn->startupFd = -1;
    }
#endif
}

#ifdef __unix__

#include <syslog.h>

static void SyslogCb(enum wolfSSH_LogLevel level, const char *const msgStr)
{
    int priority;

    switch (level) {
        case WS_LOG_WARN:
            priority = LOG_WARNING;
            break;
        case WS_LOG_ERROR:
            priority = LOG_ERR;
            break;
        case WS_LOG_DEBUG:
            priority = LOG_DEBUG;
            break;
        case WS_LOG_INFO:
        case WS_LOG_USER:
        case WS_LOG_SFTP:
        case WS_LOG_SCP:
        case WS_LOG_AGENT:
        case WS_LOG_CERTMAN:
        default:
            priority = LOG_INFO;
            break;
    }
    openlog("sshd", LOG_PID, LOG_DAEMON);
    syslog(priority, "%s", msgStr);
    closelog();
}

#endif

#ifdef _WIN32
static void ServiceDebugCb(enum wolfSSH_LogLevel level, const char* const msgStr)
#ifdef UNICODE
{
    WCHAR* wc;
    size_t szWord = WSTRLEN(msgStr) + 3;  /* + 3 for null terminator and new
                                           * line */
    size_t sz     = szWord *sizeof(wchar_t);
    wc = (WCHAR*)WMALLOC(sz, NULL, DYNAMIC_TYPE_LOG);
    if (wc) {
        size_t con;

        if (mbstowcs_s(&con, wc, szWord, msgStr, szWord-1) == 0) {
            wc[con - 1] = L'\r';
            wc[con] = L'\n';
            wc[con + 1] = L'\0';
            OutputDebugString(wc);
        }
        WFREE(wc, NULL, DYNAMIC_TYPE_LOG);
    }
    WOLFSSH_UNUSED(level);
}
#else
{
    OutputDebugString(msgStr);
    WOLFSSH_UNUSED(level);
}
#endif
#endif /* _WIN32 */

static void ShowUsage(void)
{
    printf("wolfSSHd %s linked with wolfSSL %s\n", LIBWOLFSSH_VERSION_STRING,
        LIBWOLFSSL_VERSION_STRING);
    printf(" -?             display this help and exit\n");
    printf(" -f <file name> Configuration file to use, default is:\n"
           "                /etc/ssh/sshd_config\n");
    printf(" -p <int>       Port number to listen on\n");
    printf(" -d             Turn on debug mode\n");
    printf(" -D             Run in foreground (do not detach)\n");
    printf(" -h <file name> host private key file to use\n");
    printf(" -E <file name> append to log file\n");
}


/* catch if interrupted */
static void interruptCatch(int in)
{
    (void)in;
    quit = 1;
}

#ifdef WIN32
    #include <processthreadsapi.h>
    #define WGETPID GetCurrentProcessId
#else
    #define WGETPID getpid
#endif

/* Syslog-style suppression of consecutively repeated lines, so no single
 * repeating message can grow the log without bound (some library notices
 * fire once per received packet, which a peer controls). A repeat is counted
 * instead of written and the count is emitted when a different message
 * arrives, when a connection ends, or at shutdown. The state is per process:
 * each forked connection child (POSIX) suppresses its own stream; on Windows
 * the connection threads share it under logRepeatLock. */
static char lastLogMsg[256];
static unsigned long logRepeats = 0;
#ifdef _WIN32
static SRWLOCK logRepeatLock = SRWLOCK_INIT;
#endif

/* Emit any pending "last message repeated N times" count. Called when a
 * connection ends and at daemon shutdown so a trailing repeat streak is not
 * lost when the process exits without a further distinct message. */
static void wolfSSHDLoggingFlush(void)
{
#ifdef _WIN32
    AcquireSRWLockExclusive(&logRepeatLock);
#endif
    if (logRepeats > 0 && logFile != NULL) {
        fprintf(logFile, "[PID %lu]: last message repeated %lu times\n",
            (unsigned long)WGETPID(), logRepeats);
        fflush(logFile);
    }
    logRepeats = 0;
    lastLogMsg[0] = '\0';
#ifdef _WIN32
    ReleaseSRWLockExclusive(&logRepeatLock);
#endif
}

/* redirect logging to a specific file and add the PID value */
static void wolfSSHDLoggingCb(enum wolfSSH_LogLevel lvl, const char *const str)
{
    /* Always log errors and warnings, and optionally log other info/debug
     * level messages. Warnings carry the security relevant notices, e.g. that
     * a certificate was bound to an account by subject CN alone, so they must
     * not depend on -d. */
    if (logFile == NULL) {
        return;
    }
    if (lvl == WS_LOG_ERROR || lvl == WS_LOG_WARN || debugMode) {
#ifdef _WIN32
        AcquireSRWLockExclusive(&logRepeatLock);
#endif
        /* The comparison is capped at the buffer size, so lines identical
         * through the cap count as repeats. */
        if (lastLogMsg[0] != '\0' &&
                WSTRNCMP(str, lastLogMsg, sizeof(lastLogMsg) - 1) == 0) {
            logRepeats++;
        }
        else {
            if (logRepeats > 0) {
                fprintf(logFile,
                    "[PID %lu]: last message repeated %lu times\n",
                    (unsigned long)WGETPID(), logRepeats);
                logRepeats = 0;
            }
            WSNPRINTF(lastLogMsg, sizeof(lastLogMsg), "%s", str);
            fprintf(logFile, "[PID %lu]: %s\n", (unsigned long)WGETPID(), str);
            /* flush so each line is visible immediately, e.g. to a consumer
             * reading the log file while the daemon is still running */
            fflush(logFile);
        }
#ifdef _WIN32
        ReleaseSRWLockExclusive(&logRepeatLock);
#endif
    }
}


/* QNX fixes the host key's owner and modes in the system image, so
 * WOLFSSH_NO_HOSTKEY_PERMS hands that policy to the platform. Host key only, and
 * only ownership, modes and directories. Kept outside the NO_FILESYSTEM guard
 * below because SetupCTX() tests it and -Wundef is on. wolfssh-options.c repeats
 * this guard so the tests can skip the negative cases; keep the two in step. */
#if defined(WOLFSSH_NO_HOSTKEY_PERMS) && \
    (defined(__QNX__) || defined(__QNXNTO__))
    #define WOLFSSHD_HOSTKEY_RELAX_PERMS 1
#else
    #define WOLFSSHD_HOSTKEY_RELAX_PERMS 0
#endif

#ifndef NO_FILESYSTEM
static void freeBufferFromFile(byte* buf, void* heap)
{
    if (buf != NULL)
        WFREE(buf, heap, DYNTYPE_SSHD);
    (void)heap;
}


/* Load class for getBufferFromFile(). NORMAL files (e.g. the banner) are opened
 * directly. TRUST and SECRET files are trust anchors loaded through the secure
 * gate (no symlink, owned by root or the daemon, no group/world writable path
 * component); SECRET additionally rejects a group/world readable file, used for
 * the host private key. */
enum {
    WOLFSSHD_LOAD_NORMAL = 0,
    WOLFSSHD_LOAD_TRUST  = 1,
    WOLFSSHD_LOAD_SECRET = 2
};

/* returns a NUL-terminated buffer for freeBufferFromFile(), or NULL;
 * sets bufSz, if non-NULL, to the bytes read */
static byte* getBufferFromFile(const char* fileName, word32* bufSz, void* heap,
        int loadClass)
{
    FILE* file;
    byte* buf = NULL;
    long fileSz;
    word32 readSz;
    int relaxPerms = 0;

    WOLFSSH_UNUSED(heap);

    if (fileName == NULL) return NULL;

#if WOLFSSHD_HOSTKEY_RELAX_PERMS
    if (loadClass == WOLFSSHD_LOAD_SECRET) {
        relaxPerms = 1;
    }
#endif

    if (loadClass == WOLFSSHD_LOAD_NORMAL) {
        if (WFOPEN(NULL, &file, fileName, "rb") != 0)
            return NULL;
    }
    else {
        /* Trust anchors always go through the secure gate, regardless of
         * StrictModes. The owner is the daemon's effective user (or root), and
         * the host private key (SECRET) is also refused if group/world
         * readable, unless WOLFSSHD_HOSTKEY_RELAX_PERMS. */
        int ret;
#ifndef _WIN32
        WUID_T owner = geteuid();
#else
        WUID_T owner = 0;
#endif

        if (loadClass == WOLFSSHD_LOAD_SECRET) {
            ret = wolfSSHD_OpenSecretFile(fileName, owner,
                    1 /* rejectReadable */, relaxPerms, heap, &file);
        }
        else {
            ret = wolfSSHD_OpenSecureFile(fileName, owner,
                    0 /* rejectReadable */, relaxPerms, heap, &file);
        }
        if (ret != WS_SUCCESS) {
            return NULL;
        }
    }

    if (!WFSEEK_SUCCESS(WFSEEK(NULL, file, 0, WSEEK_END))) {
        WFCLOSE(NULL, file);
        return NULL;
    }
    fileSz = WFTELL(NULL, file);
    if (fileSz < 0) {
        WFCLOSE(NULL, file);
        return NULL;
    }
    WREWIND(NULL, file);

    buf = (byte*)WMALLOC(fileSz + 1, heap, DYNTYPE_SSHD);
    if (buf != NULL) {
        readSz = (word32)WFREAD(NULL, buf, 1, fileSz, file);
        if (readSz < (size_t)fileSz) {
            WFCLOSE(NULL, file);
            /* whatever part of a key was read */
            WS_FORCEZERO(buf, (word32)fileSz + 1);
            WFREE(buf, heap, DYNTYPE_SSHD);
            return NULL;
        }
        /* NUL terminate so callers that treat the buffer as a C string (e.g.
         * the banner via wolfSSH_CTX_SetBanner/WSTRLEN) do not read past the
         * allocation. The extra byte was already accounted for above. */
        buf[readSz] = '\0';
        if (bufSz)
            *bufSz = readSz;
    }
    WFCLOSE(NULL, file);

    return buf;
}
#endif /* NO_FILESYSTEM */


static int UserAuthResult(byte result,
        WS_UserAuthData* authData, void* userAuthResultCtx);


/* Frees up the WOLFSSH_CTX struct */
static void CleanupCTX(WOLFSSHD_CONFIG* conf, WOLFSSH_CTX** ctx,
        byte** banner)
{
    if (banner != NULL && *banner != NULL) {
#ifndef NO_FILESYSTEM
        freeBufferFromFile(*banner, NULL);
#endif
        *banner = NULL;
    }
    if (ctx != NULL && *ctx != NULL) {
        wolfSSH_CTX_free(*ctx);
        *ctx = NULL;
    }
    (void)conf;
}

/* Answers a shell, exec or subsystem request as it arrives: a session this
 * build cannot serve is refused with CHANNEL_FAILURE, rather than accepted
 * and then dropped once the session is up. Returns 0 to accept and 1 to
 * refuse. The command is NULL when the request carried none that fit. */
static int SessionRequestCb(WOLFSSH_CHANNEL* channel, void* vCtx)
{
    WOLFSSHD_CONNECTION* conn = (WOLFSSHD_CONNECTION*)vCtx;
    const char* cmd;
    const char* reason = NULL;
    int rej = 1;

    if (conn == NULL || channel == NULL) {
        return 1;
    }

    cmd = wolfSSH_ChannelGetSessionCommand(channel);
    switch (wolfSSH_ChannelGetSessionType(channel)) {
        case WOLFSSH_SESSION_SHELL:
        #ifdef WOLFSSH_SHELL
            rej = 0;
        #else
            reason = "shell support is disabled";
        #endif
            break;

        case WOLFSSH_SESSION_EXEC:
            if (cmd == NULL) {
                reason = "exec request carried no command";
                break;
            }
        #ifdef WOLFSSH_SCP
            /* Shared with the SCP divert in wolfSSH_accept(), so the two
             * cannot disagree about what starts a transfer. */
            if (wolfSSH_ChannelCommandIsScp(channel) == 1) {
                rej = 0;
                break;
            }
        #endif
        #ifdef WOLFSSH_SHELL
            rej = 0;
        #else
            reason = "exec support is disabled";
        #endif
            break;

        case WOLFSSH_SESSION_SUBSYSTEM:
            if (cmd == NULL) {
                reason = "subsystem request carried no name";
            }
        #ifdef WOLFSSH_SFTP
            /* Matched whole, length and bytes, as the sftp divert asks:
             * sftp with an embedded NUL is another subsystem. */
            else if (wolfSSH_ChannelGetSessionCommandSz(channel)
                        == (word32)WSTRLEN("sftp")
                    && WSTRCMP(cmd, "sftp") == 0) {
                rej = 0;
            }
        #endif
            else {
                reason = "unknown or unsupported subsystem";
            }
            break;

        case WOLFSSH_SESSION_UNKNOWN:
        case WOLFSSH_SESSION_TERMINAL:
        default:
            reason = "unsupported session type";
            break;
    }

    /* One program start per channel, as RFC 4254 section 6.5 allows. The
     * library already refuses a second request before calling here, so
     * this is defence in depth. */
    if (!rej && wolfSSH_ChannelGetSessionGranted(channel) == 1) {
        rej = 1;
        reason = "a session is already running on the channel";
    }

    if (rej) {
        wolfSSH_Log(WS_LOG_ERROR,
            "[SSHD] Refusing session request from %s: %s [%s]",
            conn->ip, reason, cmd != NULL ? cmd : "");
    }

    return rej;
}


#if defined(WOLFSSH_OSSH_CERTS) && !defined(_WIN32)
/* Rejects requests the user's OpenSSH cert does not permit. wolfsshd has no
 * port forwarding or ~/.ssh/rc, so those two permits gate nothing. */
static int CertPermitRequestCb(WOLFSSH_CHANNEL* channel, const byte* type,
        word32 typeSz, const byte* data, word32 dataSz, int wantReply,
        void* vCtx)
{
    static const struct {
        const char* name;
        byte permit;
    } gated[] = {
        { "pty-req", WOLFSSH_OSSH_PERMIT_PTY },
        { "x11-req", WOLFSSH_OSSH_PERMIT_X11_FWD },
        { "auth-agent-req@openssh.com", WOLFSSH_OSSH_PERMIT_AGENT_FWD }
    };
    WOLFSSHD_CONNECTION* conn = (WOLFSSHD_CONNECTION*)vCtx;
    word32 i;

    (void)channel;
    (void)data;
    (void)dataSz;
    (void)wantReply;

    for (i = 0; i < (word32)(sizeof(gated) / sizeof(gated[0])); i++) {
        if (typeSz == (word32)WSTRLEN(gated[i].name) &&
                WMEMCMP(type, gated[i].name, typeSz) == 0) {
            if (!wolfSSHD_AuthCertPermits(conn != NULL ? conn->auth : NULL,
                        gated[i].permit)) {
                wolfSSH_Log(WS_LOG_ERROR,
                    "[SSHD] Certificate does not permit %s from %s, "
                    "refusing", gated[i].name,
                    conn != NULL ? conn->ip : "");
                return WOLFSSH_REQ_REJECT;
            }
            break;
        }
    }

    return WOLFSSH_REQ_UNHANDLED;
}
#endif /* WOLFSSH_OSSH_CERTS && !_WIN32 */


#if defined(WOLFSSH_CERTS) && defined(WOLFSSH_WINDOWS_CERT_STORE)
/* Returns 1 only for the store hives that need elevation to write: the three
 * LOCAL_MACHINE locations. Every other hive (per-user, per-service,
 * HKEY_USERS and per-user group policy) can be written without elevation by
 * the account it belongs to, so trust anchors or host keys placed there can
 * be replaced by anything running as that account. Shared by the user CA
 * store and host key store checks so the two cannot diverge. */
static int IsElevationProtectedHive(word32 dwFlags)
{
    return dwFlags == (word32)CERT_SYSTEM_STORE_LOCAL_MACHINE ||
           dwFlags == (word32)CERT_SYSTEM_STORE_LOCAL_MACHINE_GROUP_POLICY ||
           dwFlags == (word32)CERT_SYSTEM_STORE_LOCAL_MACHINE_ENTERPRISE;
}

/* Result of CertIsCA(). Kept distinct so the caller can tell a certificate
 * that is genuinely not a CA from one that could not be examined at all. */
enum {
    CERT_CA_NO      = 0,   /* parsed, basicConstraints CA is not TRUE */
    CERT_CA_YES     = 1,   /* parsed, basicConstraints CA:TRUE */
    CERT_CA_UNKNOWN = -1   /* could not parse or could not allocate */
};

/* Returns CERT_CA_YES when der holds an X.509 certificate with
 * basicConstraints CA:TRUE, CERT_CA_NO when it parses but is not a CA, and
 * CERT_CA_UNKNOWN when it could not be examined. */
static int CertIsCA(const byte* der, word32 derSz, void* heap)
{
    DecodedCert* dCert;
    int isCA = CERT_CA_UNKNOWN;
#ifndef WOLFSSH_SMALL_STACK
    DecodedCert sdCert;
#endif

#ifdef WOLFSSH_SMALL_STACK
    dCert = (DecodedCert*)WMALLOC(sizeof(DecodedCert), heap, DYNTYPE_CERT);
    if (dCert == NULL) {
        return CERT_CA_UNKNOWN;
    }
#else
    dCert = &sdCert;
#endif

    wc_InitDecodedCert(dCert, der, derSz, heap);
    if (wc_ParseCert(dCert, CERT_TYPE, NO_VERIFY, NULL) == 0) {
        isCA = (dCert->isCA != 0) ? CERT_CA_YES : CERT_CA_NO;
    }
    wc_FreeDecodedCert(dCert);
#ifdef WOLFSSH_SMALL_STACK
    WFREE(dCert, heap, DYNTYPE_CERT);
#endif

    return isCA;
}

/* Returns 1 when name refers to a Windows store populated by the OS or the
 * Microsoft Trusted Root Program rather than the administrator. Store names
 * resolve to registry keys, which are case-insensitive, and may carry a
 * '<SID>\' or '<Service>\' prefix, so every backslash-separated component is
 * compared case-insensitively rather than only the final one. Trailing
 * whitespace is ignored and an empty component fails closed: the registry
 * tolerates a redundant trailing backslash, so "Root\" resolves to the same
 * key as "Root" and must be refused the same way. */
static int IsWinPublicTrustStoreName(const char* name)
{
    /* Includes every store Windows itself populates (Trusted Root Program,
     * Windows Update, Group Policy). Revisit for new OS-managed stores when
     * supporting a new Windows release. */
    static const char* const deny[] = {
        "Root", "AuthRoot", "CA", "Disallowed", "TrustedPublisher", "trust",
        "SmartCardRoot", "ClientAuthIssuer", "TrustedPeople", "TrustedDevices",
        "FlightRoot", "TestSignRoot"
    };
    const char* comp;
    const char* sep;
    word32 nameLen;
    word32 len;
    word32 i;

    if (name == NULL) {
        /* fail closed */
        return 1;
    }

    nameLen = (word32)WSTRLEN(name);
    while (nameLen > 0 && (name[nameLen - 1] == ' ' ||
            name[nameLen - 1] == '\t')) {
        nameLen--;
    }
    if (nameLen == 0) {
        /* fail closed on an empty or all-whitespace name */
        return 1;
    }

    comp = name;
    for (;;) {
        sep = WSTRCHR(comp, '\\');
        if (sep != NULL && (word32)(sep - name) >= nameLen) {
            /* the separator sits in the trimmed-off tail; treat it as
             * absent so len below is always bounded by nameLen and cannot
             * underflow */
            sep = NULL;
        }
        if (sep != NULL) {
            len = (word32)(sep - comp);
        }
        else {
            len = nameLen - (word32)(comp - name);
        }
        if (len == 0) {
            /* an empty component ("Root\", "\Root", "a\\b") changes nothing
             * about the key the registry resolves; fail closed */
            return 1;
        }
        for (i = 0; i < (word32)(sizeof(deny) / sizeof(*deny)); i++) {
            if (len == (word32)WSTRLEN(deny[i]) &&
                    WSTRNCASECMP(comp, deny[i], len) == 0) {
                return 1;
            }
        }
        if (sep == NULL) {
            break;
        }
        comp = sep + 1;
    }

    return 0;
}

/* Add every CA certificate in the configured Windows store (winUserPvPara
 * name, winUserDwFlags location) as a trusted root CA. Returns WS_SUCCESS on
 * success. */
static int LoadUserCACertsFromStore(const WOLFSSHD_CONFIG* conf,
        WOLFSSH_CTX* ctx, void* heap)
{
    int    ret = WS_SUCCESS;
    char*  storeNameStr;
    char*  dwFlagsStr;
    char*  providerStr;
    word32 dwFlags = 0;
    wchar_t* wStoreName = NULL;
    int    wStoreNameLen;
    HCERTSTORE     hStore = NULL;
    PCCERT_CONTEXT pCertContext = NULL;
    word32 loaded = 0;
    word32 skipped = 0;
    word32 rejected = 0;
    word32 notX509 = 0;
    int    isCA;
    DWORD  enumErr;

    storeNameStr = wolfSSHD_ConfigGetWinUserPvPara(conf);
    dwFlagsStr   = wolfSSHD_ConfigGetWinUserDwFlags(conf);
    providerStr  = wolfSSHD_ConfigGetWinUserStores(conf);

    /* Every certificate in this store becomes a trust anchor for client
     * authentication, so the administrator must name it. There is no default:
     * guessing one silently would pick a store the administrator never
     * reviewed. Name a store created for this purpose, e.g. 'SSH_UserCA'.
     * The Windows 'Root', 'AuthRoot' and 'CA' stores must not be used: they
     * are populated by the Microsoft Trusted Root Program, so pointing at one
     * makes every public commercial CA an SSH login authority. */
    /* wolfSSH_Log truncates at WOLFSSH_DEFAULT_LOG_WIDTH (120), so every
     * multi-sentence diagnostic here is split into several calls with the
     * actionable text in its own line. */
    if (storeNameStr == NULL) {
        wolfSSH_Log(WS_LOG_ERROR,
            "[SSHD] wolfSSH_TrustedUserCAStore is enabled but no store name "
            "is configured.");
        wolfSSH_Log(WS_LOG_ERROR,
            "[SSHD] Set wolfSSH_WinUserPvPara to a store holding nothing but "
            "the client CA certs to trust, e.g. 'SSH_UserCA'.");
        wolfSSH_Log(WS_LOG_ERROR,
            "[SSHD] Do not use the public 'Root', 'AuthRoot' or 'CA' stores.");
        return WS_BAD_ARGUMENT;
    }

    if (IsWinPublicTrustStoreName(storeNameStr)) {
        wolfSSH_Log(WS_LOG_ERROR,
            "[SSHD] wolfSSH_WinUserPvPara='%.64s' names a Windows system "
            "trust store.", storeNameStr);
        wolfSSH_Log(WS_LOG_ERROR,
            "[SSHD] Every CA it holds would become an SSH login authority. "
            "Use a store created for this purpose instead.");
        return WS_BAD_ARGUMENT;
    }

    /* Only the system-store provider is supported here. NULL means the option
     * was not given, which is that same provider. Fail rather than silently
     * load trust anchors from a different provider than the one configured. */
    if (providerStr != NULL &&
            WSTRCMP(providerStr, "CERT_STORE_PROV_SYSTEM") != 0) {
        wolfSSH_Log(WS_LOG_ERROR,
            "[SSHD] wolfSSH_WinUserStores='%.48s' is not supported; only "
            "CERT_STORE_PROV_SYSTEM is supported", providerStr);
        return WS_BAD_ARGUMENT;
    }

    /* The location is mandatory for the same reason the store name is. The
     * per-user hive is writable by the account the daemon runs as, without
     * elevation, so silently defaulting to CURRENT_USER would let anything
     * running as that account add a trust anchor. */
    if (dwFlagsStr == NULL) {
        wolfSSH_Log(WS_LOG_ERROR,
            "[SSHD] wolfSSH_TrustedUserCAStore is enabled but no store "
            "location is configured.");
        wolfSSH_Log(WS_LOG_ERROR,
            "[SSHD] Set wolfSSH_WinUserDwFlags, normally to LOCAL_MACHINE.");
        return WS_BAD_ARGUMENT;
    }
    if (wolfSSH_CertStoreLocationFromName(dwFlagsStr, &dwFlags)
            != WS_SUCCESS) {
        wolfSSH_Log(WS_LOG_ERROR,
            "[SSHD] Unrecognized user CA store flags '%s'", dwFlagsStr);
        return WS_BAD_ARGUMENT;
    }
    if (!IsElevationProtectedHive(dwFlags)) {
        wolfSSH_Log(WS_LOG_WARN,
            "[SSHD] wolfSSH_WinUserDwFlags selects a store hive that its own "
            "account can write to without elevation.");
        wolfSSH_Log(WS_LOG_WARN,
            "[SSHD] LOCAL_MACHINE is the safer location for trust anchors.");
    }

#ifdef WOLFSSH_NO_FPKI
    wolfSSH_Log(WS_LOG_WARN,
        "[SSHD] WARNING: built without FPKI profile checking; peer certs are "
        "held only to RFC 6187 key usage.");
    wolfSSH_Log(WS_LOG_WARN,
        "[SSHD] A cert with no EKU, or one naming clientAuth or "
        "secureShellClient, whose subject matches is accepted for login.");
#endif

    /* MB_ERR_INVALID_CHARS, as wolfSSH_ParseCertStoreSpec() uses, so a
     * non-UTF-8 config value fails here instead of being silently replaced
     * with U+FFFD and naming a store that does not exist. */
    wStoreNameLen = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
            storeNameStr, -1, NULL, 0);
    if (wStoreNameLen == 0) {
        wolfSSH_Log(WS_LOG_ERROR,
            "[SSHD] Failed to convert user CA store name to wide characters");
        return WS_BAD_ARGUMENT;
    }
    wStoreName = (wchar_t*)WMALLOC(wStoreNameLen * sizeof(wchar_t), heap,
            DYNTYPE_SSHD);
    if (wStoreName == NULL) {
        return WS_MEMORY_E;
    }
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, storeNameStr, -1,
            wStoreName, wStoreNameLen) == 0) {
        wolfSSH_Log(WS_LOG_ERROR,
            "[SSHD] Failed to convert user CA store name to wide characters");
        WFREE(wStoreName, heap, DYNTYPE_SSHD);
        return WS_BAD_ARGUMENT;
    }

    hStore = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, (HCRYPTPROV_LEGACY)0,
            dwFlags | CERT_STORE_OPEN_EXISTING_FLAG | CERT_STORE_READONLY_FLAG,
            wStoreName);
    if (hStore == NULL) {
        wolfSSH_Log(WS_LOG_ERROR,
            "[SSHD] Unable to open user CA cert store '%.48s', error %lu",
            storeNameStr, (unsigned long)GetLastError());
        WFREE(wStoreName, heap, DYNTYPE_SSHD);
        return WS_FATAL_ERROR;
    }

    /* Passing the previous context frees it and advances the enumeration.
     * NULL means either end of store or failure; only the documented end
     * codes count as completion, anything else fails the load so a partial
     * trust anchor set is never reported as complete. */
    for (;;) {
        pCertContext = CertEnumCertificatesInStore(hStore, pCertContext);
        if (pCertContext == NULL) {
            enumErr = GetLastError();
            if (enumErr != CRYPT_E_NOT_FOUND &&
                    enumErr != ERROR_NO_MORE_FILES) {
                wolfSSH_Log(WS_LOG_ERROR,
                    "[SSHD] Enumerating user CA cert store '%.48s' failed, "
                    "error 0x%08lx", storeNameStr, (unsigned long)enumErr);
                ret = WS_FATAL_ERROR;
            }
            break;
        }
        if (pCertContext->pbCertEncoded == NULL ||
                pCertContext->cbCertEncoded == 0) {
            notX509++;
            wolfSSH_Log(WS_LOG_WARN,
                "[SSHD] Skipping an entry in store '%s' with no encoded "
                "certificate", storeNameStr);
            continue;
        }
        if ((pCertContext->dwCertEncodingType & X509_ASN_ENCODING) == 0) {
            notX509++;
            wolfSSH_Log(WS_LOG_WARN,
                "[SSHD] Skipping an entry in store '%s' that is not X.509 "
                "DER encoded", storeNameStr);
            continue;
        }
        /* wolfSSL does not enforce basicConstraints CA:TRUE for user-loaded
         * trust anchors, so an end-entity certificate sitting in the store
         * would become a login authority. Filter it out here. */
        isCA = CertIsCA(pCertContext->pbCertEncoded,
                (word32)pCertContext->cbCertEncoded, heap);
        if (isCA != CERT_CA_YES) {
            skipped++;
            wolfSSH_Log(WS_LOG_WARN,
                "[SSHD] Skipping a cert in store '%s': %s", storeNameStr,
                isCA == CERT_CA_NO ? "not a CA (no basicConstraints CA:TRUE)"
                                   : "could not be parsed");
            continue;
        }
        if (wolfSSH_CTX_AddRootCert_buffer(ctx,
                (const byte*)pCertContext->pbCertEncoded,
                (word32)pCertContext->cbCertEncoded,
                WOLFSSH_FORMAT_ASN1) != WS_SUCCESS) {
            /* Skip certs wolfSSH cannot use as a trust anchor. */
            rejected++;
            wolfSSH_Log(WS_LOG_WARN,
                "[SSHD] Skipping a CA cert in store '%s' that could not be "
                "loaded as a root CA", storeNameStr);
            continue;
        }
        loaded++;
    }

    CertCloseStore(hStore, 0);
    WFREE(wStoreName, heap, DYNTYPE_SSHD);

    /* Counts and location go on their own lines: wolfSSH_Log formats into
     * a 120 byte buffer, and one line carrying the %.48s store name plus
     * the counts would be cut short right where the numbers are. */
    if (ret != WS_SUCCESS) {
        wolfSSH_Log(WS_LOG_ERROR,
            "[SSHD] %u CA certificate(s) loaded before the failure; "
            "refusing to start on a partial trust anchor set", loaded);
    }
    else if (loaded == 0) {
        wolfSSH_Log(WS_LOG_ERROR,
            "[SSHD] No usable CA certificates found in store '%.48s'",
            storeNameStr);
        wolfSSH_Log(WS_LOG_ERROR,
            "[SSHD] Store entries not loaded: %u not a CA, %u rejected, "
            "%u not X.509", skipped, rejected, notX509);
        ret = WS_FATAL_ERROR;
    }
    else {
        wolfSSH_Log(WS_LOG_INFO,
            "[SSHD] Trusting %u CA certificate(s) from store '%.48s'",
            loaded, storeNameStr);
        wolfSSH_Log(WS_LOG_INFO,
            "[SSHD] Store location 0x%08lx used for client authentication",
            (unsigned long)dwFlags);
        if (skipped != 0 || rejected != 0 || notX509 != 0) {
            wolfSSH_Log(WS_LOG_INFO,
                "[SSHD] Store entries not loaded: %u not a CA, %u rejected "
                "as a root CA, %u not X.509", skipped, rejected, notX509);
        }
        if (rejected > 0) {
            wolfSSH_Log(WS_LOG_WARN,
                "[SSHD] %u CA certificate(s) in store '%.48s' could not be "
                "loaded; the trust anchor set is incomplete", rejected,
                storeNameStr);
        }
    }

    return ret;
}
#endif /* WOLFSSH_CERTS && WOLFSSH_WINDOWS_CERT_STORE */

#if defined(WOLFSSH_CERTS) && (defined(_WIN32) || defined(WOLFSSL_FPKI))
/* Returns non-zero when any config node configures a certificate trust
 * anchor. TrustedUserCAKeys may live inside a Match block, so the whole list
 * must be walked; the two store flags are global-only and live on the head
 * node. */
static int AnyNodeHasCertTrustAnchor(const WOLFSSHD_CONFIG* conf)
{
    const WOLFSSHD_CONFIG* cur;
    int found = 0;

    if (wolfSSHD_ConfigGetUserCAStore(conf) ||
            wolfSSHD_ConfigGetSystemCA(conf)) {
        found = 1;
    }
    cur = conf;
    while (!found && cur != NULL) {
        if (wolfSSHD_ConfigGetUserCAKeysFile(cur) != NULL) {
            found = 1;
        }
        cur = wolfSSHD_ConfigGetNext(cur);
    }

    return found;
}
#endif /* WOLFSSH_CERTS && (_WIN32 || WOLFSSL_FPKI) */

/* LoadHostKeyFile() could not use this key and logged why; try the next one. */
#define WOLFSSHD_HOSTKEY_SKIPPED 1

/* Load one decoded host key into ctx unless an earlier HostKey already
 * supplied that key type: the first one wins, as in OpenSSH. */
static int UseHostKey(WOLFSSH_CTX* ctx, const char* hostKey, const byte* key,
        word32 keySz, int keyFormat, void* heap)
{
    int ret = WS_SUCCESS;
    WOLFSSH_CTX* probe;
    word32 i;

    /* Load into a scratch CTX first to learn the key type without touching
     * ctx, where a second key of a type would replace the first. */
    probe = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, heap);
    if (probe == NULL) {
        wolfSSH_Log(WS_LOG_ERROR, "[SSHD] Couldn't allocate SSH CTX data.");
        ret = WS_MEMORY_E;
    }

    if (ret == WS_SUCCESS) {
        ret = wolfSSH_CTX_UsePrivateKey_buffer(probe, key, keySz, keyFormat);
        if (ret == WS_MEMORY_E) {
            wolfSSH_Log(WS_LOG_ERROR,
                "[SSHD] Out of memory reading host private key %s.", hostKey);
        }
        else if (ret >= 0 && probe->privateKeyCount > 0) {
            ret = WS_SUCCESS;
        }
        else {
            ret = WOLFSSHD_HOSTKEY_SKIPPED;
        }
    }
    if (ret == WOLFSSHD_HOSTKEY_SKIPPED) {
        if (keyFormat == WOLFSSH_FORMAT_OPENSSH) {
            /* Only composite ML-DSA keys support this format. */
            wolfSSH_Log(WS_LOG_ERROR,
                "[SSHD] Failed to use host private key %s: "
                "OpenSSH format is only supported for "
                "composite ML-DSA keys; convert with "
                "\"ssh-keygen -p -m PEM\".", hostKey);
        }
        else {
            wolfSSH_Log(WS_LOG_ERROR,
                "[SSHD] Failed to use host private key %s.", hostKey);
        }
    }

    for (i = 0; ret == WS_SUCCESS && i < ctx->privateKeyCount; i++) {
        if (ctx->privateKey[i].publicKeyFmt ==
                probe->privateKey[0].publicKeyFmt) {
            wolfSSH_Log(WS_LOG_WARN, "[SSHD] An earlier HostKey has the "
                "same key type, skipping %s", hostKey);
            ret = WOLFSSHD_HOSTKEY_SKIPPED;
        }
    }

    if (ret == WS_SUCCESS) {
        ret = wolfSSH_CTX_UsePrivateKey_buffer(ctx, key, keySz, keyFormat);
        if (ret < 0) {
            wolfSSH_Log(WS_LOG_ERROR,
                "[SSHD] Failed to use host private key %s.", hostKey);
        }
        else {
            ret = WS_SUCCESS;
        }
    }

    if (probe != NULL) {
        wolfSSH_CTX_free(probe);
    }

    return ret;
}

/* Load one host private key file into ctx. Returns WS_SUCCESS,
 * WOLFSSHD_HOSTKEY_SKIPPED, or a negative error; all already logged. */
static int LoadHostKeyFile(WOLFSSH_CTX* ctx, const char* hostKey, void* heap)
{
    int ret = WS_SUCCESS;
    byte* data = NULL;
    word32 dataSz = 0;
    byte* keyDer = NULL;
    byte* privBuf = NULL;
    word32 privBufSz = 0;

    /* The host private key is a secret trust anchor: refuse a
     * symlink, an unsafe owner or path, or a group/world
     * readable/writable file. WOLFSSHD_HOSTKEY_RELAX_PERMS keeps
     * only the symlink and regular-file checks. */
    if (wolfSSHD_FileMissing(hostKey)) {
        wolfSSH_Log(WS_LOG_ERROR, "[SSHD] Host key file not found, skipping %s",
            hostKey);
        ret = WOLFSSHD_HOSTKEY_SKIPPED;
    }
    else {
        data = getBufferFromFile(hostKey, &dataSz, heap,
            WOLFSSHD_LOAD_SECRET);
        if (data == NULL) {
            /* NULL means the secure gate rejected the file (bad owner,
             * symlink, group/world writable/readable; reason already
             * logged) or the read failed, so report a file error rather
             * than a memory error. */
            wolfSSH_Log(WS_LOG_ERROR,
                "[SSHD] Error reading host key file %s.", hostKey);
            ret = WS_BAD_FILE_E;
        }
    }

    if (ret == WS_SUCCESS) {
        /* Host keys may be OpenSSH, PEM, or DER; detect the format
         * and decode PEM/DER via wc_KeyPemToDer(), which handles
         * PKCS#8 keys with no traditional DER form (e.g. ML-DSA). */
        if (dataSz == 0) {
            /* An empty (0-byte) file passes the NULL check above but
             * carries no key material. Handle it explicitly as a file
             * error instead of falling into the PEM path, where
             * WMALLOC(0) is implementation-defined (may return NULL and
             * be misreported as WS_MEMORY_E). */
            wolfSSH_Log(WS_LOG_ERROR, "[SSHD] Host key file %s is empty.",
                hostKey);
            ret = WOLFSSHD_HOSTKEY_SKIPPED;
        }
        else {
            int keyFormat = wolfSSHD_DetectPrivKeyFormat(data, dataSz,
                    heap, &keyDer, &privBuf, &privBufSz);

            if (keyFormat == WS_MEMORY_E) {
                wolfSSH_Log(WS_LOG_ERROR,
                    "[SSHD] Out of memory reading host private key %s.",
                    hostKey);
                ret = WS_MEMORY_E;
            }
            else if (keyFormat < 0) {
                wolfSSH_Log(WS_LOG_ERROR,
                    "[SSHD] Host private key file %s is invalid.", hostKey);
                ret = WOLFSSHD_HOSTKEY_SKIPPED;
            }
            else if (keyFormat == WOLFSSH_FORMAT_OPENSSH) {
                wolfSSH_Log(WS_LOG_DEBUG, "[SSHD] Loading host private "
                            "key as OpenSSH format.");
            }
            else {
                wolfSSH_Log(WS_LOG_DEBUG, "[SSHD] Loading host private "
                            "key as DER format.");
            }

            if (ret == WS_SUCCESS) {
                ret = UseHostKey(ctx, hostKey, privBuf, privBufSz, keyFormat,
                        heap);
            }
        }

        if (keyDer != NULL) {
            WS_FORCEZERO(keyDer, dataSz);
            WFREE(keyDer, heap, DYNTYPE_SSHD);
        }
        /* data is the key material itself for raw DER/OpenSSH
         * input (privBuf aliases it directly, no copy). */
        WS_FORCEZERO(data, dataSz);
        freeBufferFromFile(data, heap);
    }

    return ret;
}


/* Initializes and sets up the WOLFSSH_CTX struct based on the configure options
 * return WS_SUCCESS on success
 */
static int SetupCTX(WOLFSSHD_CONFIG* conf, WOLFSSH_CTX** ctx,
        byte** banner)
{
    int ret = WS_SUCCESS;
    void* heap = NULL;

    if (ctx == NULL) {
        return WS_BAD_ARGUMENT;
    }

    /* create a new WOLFSSH_CTX */
    *ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    if (*ctx == NULL) {
        wolfSSH_Log(WS_LOG_ERROR, "[SSHD] Couldn't allocate SSH CTX data.");
        ret = WS_MEMORY_E;
    }

    /* setup authority callback for checking peer connections */
    if (ret == WS_SUCCESS) {
        wolfSSH_SetUserAuth(*ctx, DefaultUserAuth);
        wolfSSH_SetUserAuthResult(*ctx, UserAuthResult);
        wolfSSH_CTX_SetChannelReqShellCb(*ctx, SessionRequestCb);
        wolfSSH_CTX_SetChannelReqExecCb(*ctx, SessionRequestCb);
        wolfSSH_CTX_SetChannelReqSubsysCb(*ctx, SessionRequestCb);
    #if defined(WOLFSSH_OSSH_CERTS) && !defined(_WIN32)
        wolfSSH_CTX_SetChannelReqAnyCb(*ctx, CertPermitRequestCb);
    #endif
    }

    /* set banner to display on connection */
    if (ret == WS_SUCCESS) {
#ifndef NO_FILESYSTEM
        *banner = getBufferFromFile(wolfSSHD_ConfigGetBanner(conf),
                NULL, heap, WOLFSSHD_LOAD_NORMAL);
#endif
        if (*banner) {
            wolfSSH_CTX_SetBanner(*ctx, (char*)*banner);
        }
    }

    /* Load in host private key */
    if (ret == WS_SUCCESS) {
#if defined(WOLFSSH_CERTS) && defined(WOLFSSH_WINDOWS_CERT_STORE)
        char* hostKeyStore;
        char* hostKeyStoreSubject;
        char* hostKeyStoreFlags;

        hostKeyStore = wolfSSHD_ConfigGetHostKeyStore(conf);
        hostKeyStoreSubject = wolfSSHD_ConfigGetHostKeyStoreSubject(conf);
        hostKeyStoreFlags = wolfSSHD_ConfigGetHostKeyStoreFlags(conf);

        if (hostKeyStore != NULL && hostKeyStoreSubject == NULL) {
            wolfSSH_Log(WS_LOG_ERROR,
                "[SSHD] wolfSSH_HostKeyStore set but "
                "wolfSSH_HostKeyStoreSubject is missing");
            ret = WS_BAD_ARGUMENT;
        }
        /* The location is mandatory for the same reason wolfSSH_WinUserDwFlags
         * is: the per-user hive is writable by the daemon's own account
         * without elevation, so silently defaulting to CURRENT_USER would let
         * anything running as that account install a host key. */
        else if (hostKeyStore != NULL && hostKeyStoreFlags == NULL) {
            wolfSSH_Log(WS_LOG_ERROR,
                "[SSHD] wolfSSH_HostKeyStore set but "
                "wolfSSH_HostKeyStoreFlags is missing.");
            wolfSSH_Log(WS_LOG_ERROR,
                "[SSHD] Set the store location explicitly, normally "
                "LOCAL_MACHINE.");
            ret = WS_BAD_ARGUMENT;
        }
        else if (hostKeyStore == NULL &&
                (hostKeyStoreSubject != NULL || hostKeyStoreFlags != NULL)) {
            wolfSSH_Log(WS_LOG_ERROR,
                "[SSHD] wolfSSH_HostKeyStoreSubject/wolfSSH_HostKeyStoreFlags "
                "set but wolfSSH_HostKeyStore is missing");
            ret = WS_BAD_ARGUMENT;
        }
        /* The store branch below wins over the file path, so a HostKey line
         * left in place would be silently discarded. StartSSHD() already
         * rejects the same conflict expressed with -h. */
        else if (hostKeyStore != NULL &&
                wolfSSHD_ConfigGetHostKeyFile(conf) != NULL) {
            wolfSSH_Log(WS_LOG_ERROR,
                "[SSHD] HostKey conflicts with the configured "
                "wolfSSH_HostKeyStore. Use one or the other.");
            ret = WS_BAD_ARGUMENT;
        }
        /* A store host key carries its own certificate. A HostCertificate
         * file would land on the same x509v3 slot and leave it advertised
         * with no signing material behind it. */
        else if (hostKeyStore != NULL &&
                wolfSSHD_ConfigGetHostCertFile(conf) != NULL) {
            wolfSSH_Log(WS_LOG_ERROR,
                "[SSHD] HostCertificate conflicts with the configured "
                "wolfSSH_HostKeyStore, which supplies its own certificate.");
            wolfSSH_Log(WS_LOG_ERROR, "[SSHD] Use one or the other.");
            ret = WS_BAD_ARGUMENT;
        }

        if (ret == WS_SUCCESS &&
                hostKeyStore != NULL && hostKeyStoreSubject != NULL) {
            /* Use cert store host key */
            wchar_t* wStoreName = NULL;
            wchar_t* wSubjectName = NULL;
            word32 dwFlags = 0;
            int storeNameLen = 0;
            int subjectNameLen = 0;

            if (wolfSSH_CertStoreLocationFromName(hostKeyStoreFlags, &dwFlags)
                        != WS_SUCCESS) {
                wolfSSH_Log(WS_LOG_ERROR,
                    "[SSHD] Unrecognized host key store flags '%s'",
                    hostKeyStoreFlags);
                ret = WS_BAD_ARGUMENT;
            }
            if (ret == WS_SUCCESS && !IsElevationProtectedHive(dwFlags)) {
                wolfSSH_Log(WS_LOG_WARN,
                    "[SSHD] wolfSSH_HostKeyStoreFlags selects a store hive "
                    "that its own account can write to without elevation.");
                wolfSSH_Log(WS_LOG_WARN,
                    "[SSHD] LOCAL_MACHINE is the safer location for the host "
                    "key.");
            }

            /* Convert to wide strings. MB_ERR_INVALID_CHARS, as
             * wolfSSH_ParseCertStoreSpec() uses, so a non-UTF-8 config value
             * fails here instead of being silently replaced with U+FFFD and
             * then never matching any certificate CN. */
            if (ret == WS_SUCCESS) {
                storeNameLen = MultiByteToWideChar(CP_UTF8,
                    MB_ERR_INVALID_CHARS, hostKeyStore, -1, NULL, 0);
                subjectNameLen = MultiByteToWideChar(CP_UTF8,
                    MB_ERR_INVALID_CHARS, hostKeyStoreSubject, -1, NULL, 0);

                if (storeNameLen == 0 || subjectNameLen == 0) {
                    wolfSSH_Log(WS_LOG_ERROR,
                        "[SSHD] Failed to convert cert store strings to wchar");
                    ret = WS_BAD_ARGUMENT;
                }
            }

            if (ret == WS_SUCCESS) {
                wStoreName = (wchar_t*)WMALLOC(
                    storeNameLen * sizeof(wchar_t), heap, DYNTYPE_SSHD);
                wSubjectName = (wchar_t*)WMALLOC(
                    subjectNameLen * sizeof(wchar_t), heap, DYNTYPE_SSHD);

                if (wStoreName == NULL || wSubjectName == NULL) {
                    wolfSSH_Log(WS_LOG_ERROR,
                      "[SSHD] Memory allocation failed for cert store strings");
                    ret = WS_MEMORY_E;
                }
                else if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
                            hostKeyStore, -1, wStoreName, storeNameLen) == 0 ||
                         MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
                            hostKeyStoreSubject, -1, wSubjectName,
                            subjectNameLen) == 0) {
                    wolfSSH_Log(WS_LOG_ERROR,
                        "[SSHD] Failed to convert cert store strings to wchar");
                    ret = WS_BAD_ARGUMENT;
                }
                else {
                    ret = wolfSSH_CTX_UsePrivateKey_fromStore(*ctx, wStoreName,
                        dwFlags, wSubjectName);
                    if (ret != WS_SUCCESS) {
                        wolfSSH_Log(WS_LOG_ERROR,
                       "[SSHD] Failed to load host key from certificate store");
                    }
                }

                if (wStoreName != NULL) {
                    WFREE(wStoreName, heap, DYNTYPE_SSHD);
                }
                if (wSubjectName != NULL) {
                    WFREE(wSubjectName, heap, DYNTYPE_SSHD);
                }
            }
        }
        else if (ret == WS_SUCCESS)
#endif /* WOLFSSH_CERTS && WOLFSSH_WINDOWS_CERT_STORE */
        {
            char* hostKey;
            word32 i;
            word32 loaded = 0;

            hostKey = wolfSSHD_ConfigGetHostKeyFile(conf);
            if (hostKey == NULL) {
                wolfSSH_Log(WS_LOG_ERROR, "[SSHD] No host private key set");
                ret = WS_BAD_ARGUMENT;
            }
        #if WOLFSSHD_HOSTKEY_RELAX_PERMS
            else {
                wolfSSH_Log(WS_LOG_INFO, "[SSHD] Built with "
                    "WOLFSSH_NO_HOSTKEY_PERMS, host key ownership and "
                    "permissions are left to the platform");
            }
        #endif
            /* As in OpenSSH, a missing or unusable key is skipped, but a file
             * the permission check refuses still stops startup. */
            for (i = 0; ret == WS_SUCCESS && hostKey != NULL; i++) {
                ret = LoadHostKeyFile(*ctx, hostKey, heap);
                if (ret == WS_SUCCESS) {
                    loaded++;
                }
                else if (ret == WOLFSSHD_HOSTKEY_SKIPPED) {
                    ret = WS_SUCCESS;
                }
                hostKey = wolfSSHD_ConfigGetHostKeyFileAt(conf, i + 1);
            }
            if (ret == WS_SUCCESS && loaded == 0) {
                wolfSSH_Log(WS_LOG_ERROR, "[SSHD] No usable host key loaded.");
                ret = WS_BAD_FILE_E;
            }
        }
    }

#if defined(WOLFSSH_OSSH_CERTS) || defined(WOLFSSH_CERTS)
    if (ret == WS_SUCCESS) {
        char* hostCert = wolfSSHD_ConfigGetHostCertFile(conf);

        if (hostCert != NULL) {
            byte*  data;
            word32 dataSz = 0;
        #ifdef WOLFSSH_CERTS
            byte* der = NULL;
            word32 derSz = 0;
            const byte* type = NULL;
            word32 typeSz = 0;
            byte flavor = WOLFSSH_CERT_FLAVOR_UNKNOWN;
        #endif

            data = getBufferFromFile(hostCert, &dataSz, heap,
                WOLFSSHD_LOAD_TRUST);
            if (data == NULL) {
                /* secure-gate rejection or read failure, not memory */
                wolfSSH_Log(WS_LOG_ERROR,
                    "[SSHD] Error reading host certificate file.");
                ret = WS_BAD_FILE_E;

            }

            if (ret == WS_SUCCESS) {
            #ifdef WOLFSSH_CERTS
                if (dataSz == 0) {
                    wolfSSH_Log(WS_LOG_ERROR,
                        "[SSHD] Host certificate file %s is empty.", hostCert);
                    ret = WS_BAD_FILE_E;
                }
                else {
                    /* Already read through the secure gate, so not _file. */
                    ret = wolfSSH_ReadCert_buffer(data, dataSz, &der, &derSz,
                        &type, &typeSz, &flavor, heap);
                    if (ret == WS_SUCCESS
                            && flavor != WOLFSSH_CERT_FLAVOR_X509) {
                        /* Verifying OpenSSH host certs is unimplemented. */
                        ret = WS_UNIMPLEMENTED_E;
                    }
                    if (ret == WS_SUCCESS) {
                        ret = wolfSSH_CTX_UseCert_buffer(*ctx, der, derSz,
                            WOLFSSH_FORMAT_ASN1);
                    }
                    if (ret != WS_SUCCESS) {
                        wolfSSH_Log(WS_LOG_ERROR,
                            "[SSHD] Failed to load in host certificate.");
                    }
                    if (der != NULL) {
                        WFREE(der, heap, DYNTYPE_CERT);
                    }
                }
            #else
                /* Only OpenSSH host certificates could apply here, and they are
                 * not implemented. Fail rather than ignore the directive. */
                wolfSSH_Log(WS_LOG_ERROR,
                    "[SSHD] HostCertificate is set but OpenSSH host "
                    "certificates are not supported in this build.");
                ret = WS_UNIMPLEMENTED_E;
            #endif

                freeBufferFromFile(data, heap);
            }
        }
    }
#endif /* WOLFSSH_OSSH_CERTS || WOLFSSH_CERTS */

#ifdef WOLFSSH_CERTS
    /* Load system CA certs from the OS trust store via wolfSSL into a
     * temporary WOLFSSL_CTX, then import its cert manager. That cert manager
     * verifies *client* certificates during user authentication, so every CA
     * in the OS trust store becomes a login authority for this daemon. On a
     * public trust store that is every commercial root CA, and the only
     * remaining binding to an account is the certificate subject. Intended for
     * a store that holds nothing but the organization's own CA. */
    #ifdef WOLFSSL_SYS_CA_CERTS
    if (ret == WS_SUCCESS && wolfSSHD_ConfigGetSystemCA(conf)) {
        WOLFSSL_CTX* sslCtx;

        wolfSSH_Log(WS_LOG_WARN,
            "[SSHD] WARNING: wolfSSH_TrustedSystemCAKeys makes every CA in "
            "the OS trust store an SSH user auth authority.");
        wolfSSH_Log(WS_LOG_WARN,
            "[SSHD] Any cert issued by any of them whose subject matches a "
            "local account name can log in as that account.");
        wolfSSH_Log(WS_LOG_WARN,
            "[SSHD] Use this only when the OS trust store holds solely your "
            "organization's CA.");
    #ifdef WOLFSSH_NO_FPKI
        wolfSSH_Log(WS_LOG_WARN,
            "[SSHD] WARNING: built without FPKI profile checking; peer certs "
            "are held only to RFC 6187 key usage.");
        wolfSSH_Log(WS_LOG_WARN,
            "[SSHD] A cert with no EKU, or one naming clientAuth or "
            "secureShellClient, whose subject matches is accepted for login.");
    #endif
        sslCtx = wolfSSL_CTX_new(wolfSSLv23_server_method());
        if (sslCtx == NULL) {
            wolfSSH_Log(WS_LOG_ERROR,
                "[SSHD] Unable to create temporary CTX for the system CAs");
            ret = WS_FATAL_ERROR;
        }

        if (ret == WS_SUCCESS) {
            if (wolfSSL_CTX_load_system_CA_certs(sslCtx) != WOLFSSL_SUCCESS) {
                wolfSSH_Log(WS_LOG_ERROR,
                    "[SSHD] Issue loading system CAs");
                ret = WS_FATAL_ERROR;
            }
        }

        if (ret == WS_SUCCESS) {
            if (wolfSSH_SetCertManager(*ctx,
                wolfSSL_CTX_GetCertManager(sslCtx)) != WS_SUCCESS) {
                wolfSSH_Log(WS_LOG_ERROR,
                    "[SSHD] Issue copying over system CAs");
                ret = WS_FATAL_ERROR;
            }
        }

        if (sslCtx != NULL) {
            wolfSSL_CTX_free(sslCtx);
        }
    }
    #else
    /* The system CA directive is parsed unconditionally. Fail startup if it
     * was set but wolfSSL was built without WOLFSSL_SYS_CA_CERTS, rather than
     * silently running without the configured trust anchors. */
    if (ret == WS_SUCCESS && wolfSSHD_ConfigGetSystemCA(conf)) {
        wolfSSH_Log(WS_LOG_ERROR,
            "[SSHD] wolfSSH_TrustedSystemCAKeys set but wolfSSL was built "
            "without WOLFSSL_SYS_CA_CERTS.");
        ret = WS_NOT_COMPILED;
    }
    #endif /* WOLFSSL_SYS_CA_CERTS */

    /* Load user CA certs (trust anchors used to verify client X.509 certs)
     * directly from a Windows certificate store into the cert manager. */
    #if defined(WOLFSSH_CERTS) && defined(WOLFSSH_WINDOWS_CERT_STORE)
    /* Mirror the wolfSSH_HostKeyStore* validation: the wolfSSH_WinUser* group
     * only has an effect through LoadUserCACertsFromStore(), so accepting it
     * without the store enabled would start the daemon with no client CA
     * trust anchors and no indication why logins fail. */
    if (ret == WS_SUCCESS && !wolfSSHD_ConfigGetUserCAStore(conf) &&
            (wolfSSHD_ConfigGetWinUserPvPara(conf) != NULL ||
             wolfSSHD_ConfigGetWinUserDwFlags(conf) != NULL ||
             wolfSSHD_ConfigGetWinUserStores(conf) != NULL)) {
        wolfSSH_Log(WS_LOG_ERROR,
            "[SSHD] A wolfSSH_WinUser* option is set but "
            "wolfSSH_TrustedUserCAStore is not enabled,");
        wolfSSH_Log(WS_LOG_ERROR,
            "[SSHD] so it would have no effect.");
        ret = WS_BAD_ARGUMENT;
    }

    if (ret == WS_SUCCESS && wolfSSHD_ConfigGetUserCAStore(conf)) {
        ret = LoadUserCACertsFromStore(conf, *ctx, heap);
    }
    #else
    if (ret == WS_SUCCESS && wolfSSHD_ConfigGetUserCAStore(conf)) {
        wolfSSH_Log(WS_LOG_ERROR,
            "[SSHD] wolfSSH_TrustedUserCAStore set but "
            "WOLFSSH_WINDOWS_CERT_STORE is not compiled in.");
        ret = WS_NOT_COMPILED;
    }
    #endif /* WOLFSSH_WINDOWS_CERT_STORE */

    /* State the cert-to-user binding once at startup. Which one is in force is
     * fixed by the wolfSSL build, not by configuration, so this cannot be
     * derived from the config file. */
    #if defined(WOLFSSH_CERTS) && !defined(WOLFSSL_FPKI) && defined(_WIN32)
    if (ret == WS_SUCCESS && AnyNodeHasCertTrustAnchor(conf)) {
        wolfSSH_Log(WS_LOG_WARN,
            "[SSHD] WARNING: client certificates are bound to an account by "
            "subject CN only.");
        wolfSSH_Log(WS_LOG_WARN,
            "[SSHD] Any CA in the trusted user CA set may assert any CN, so "
            "keep that set narrow.");
        wolfSSH_Log(WS_LOG_WARN,
            "[SSHD] Build wolfSSL with FPKI for UPN binding and "
            "AuthorizedUPNDomains.");
    }

    /* With CN-only binding, the OS trust store holds every commercial root
     * CA, any of which could mint a certificate whose CN names a local
     * account. Require every account to also have a per-user
     * AuthorizedKeysFile so a subject CN match alone is never sufficient to
     * log in; the exact certificate match in that file is the real binding.
     * The curated wolfSSH_TrustedUserCAStore path is not held to this because
     * its store is admin-created and the public store names are refused. A
     * node with AuthorizedKeysFile none passes: RequestAuthentication sends
     * its certificates to the key check, which refuses them, so no
     * certificate logs in there at all. */
    if (ret == WS_SUCCESS && wolfSSHD_ConfigGetSystemCA(conf)) {
        const WOLFSSHD_CONFIG* cur;
        word32 node = 0;

        cur = conf;
        while (cur != NULL) {
            if (!wolfSSHD_ConfigGetAuthKeysFileNone(cur) &&
                    (!wolfSSHD_ConfigGetAuthKeysFileSet(cur) ||
                     !wolfSSHD_AuthKeysPatternIsPerUser(
                         wolfSSHD_ConfigGetAuthKeysFile(cur)))) {
                wolfSSH_Log(WS_LOG_ERROR,
                    "[SSHD] wolfSSH_TrustedSystemCAKeys with CN-only cert "
                    "binding requires a per-user AuthorizedKeysFile");
                if (node == 0) {
                    wolfSSH_Log(WS_LOG_ERROR,
                        "[SSHD] for every account; the global config has "
                        "none set before the first Match block.");
                }
                else {
                    wolfSSH_Log(WS_LOG_ERROR,
                        "[SSHD] for every account; Match block %u has none "
                        "(directives after a Match block do not apply to "
                        "it).", node);
                }
                wolfSSH_Log(WS_LOG_ERROR,
                    "[SSHD] Set AuthorizedKeysFile, use "
                    "wolfSSH_TrustedUserCAStore with a curated store,");
                wolfSSH_Log(WS_LOG_ERROR,
                    "[SSHD] or build wolfSSL with FPKI.");
                ret = WS_BAD_ARGUMENT;
                break;
            }
            cur = wolfSSHD_ConfigGetNext(cur);
            node++;
        }
    }
    #endif

    #if defined(WOLFSSH_CERTS) && defined(WOLFSSL_FPKI)
    /* The FPKI mirror of the gate above: with UPN binding, the realm
     * allowlist is what constrains which CA-issued identities may log in.
     * When the whole OS trust store is a login authority, require every
     * config node to either set AuthorizedUPNDomains or carry its own
     * per-user AuthorizedKeysFile (a shared file binds the certificate to
     * nothing, so it does not qualify, matching the CN gate above). Note
     * AuthorizedUPNDomains constrains the certificate's own UPN realm, not
     * which trusted CA issued it: any CA in the OS store willing to emit a
     * UPN in an allowed realm still satisfies it. The per-user
     * AuthorizedKeysFile arm is the only one that adds an exact-certificate
     * second factor. A node with AuthorizedKeysFile none passes, as in the
     * gate above: no certificate logs in there. */
    if (ret == WS_SUCCESS && wolfSSHD_ConfigGetSystemCA(conf)) {
        const WOLFSSHD_CONFIG* cur;
        const char* domains;

        cur = conf;
        while (cur != NULL) {
            domains = wolfSSHD_ConfigGetAuthorizedUPNDomains(cur);
            if ((domains == NULL || *domains == '\0') &&
                    !wolfSSHD_ConfigGetAuthKeysFileNone(cur) &&
                    (!wolfSSHD_ConfigGetAuthKeysFileSet(cur) ||
                     !wolfSSHD_AuthKeysPatternIsPerUser(
                         wolfSSHD_ConfigGetAuthKeysFile(cur)))) {
                wolfSSH_Log(WS_LOG_ERROR,
                    "[SSHD] wolfSSH_TrustedSystemCAKeys requires "
                    "AuthorizedUPNDomains or a per-user");
                wolfSSH_Log(WS_LOG_ERROR,
                    "[SSHD] AuthorizedKeysFile on every config node.");
                wolfSSH_Log(WS_LOG_ERROR,
                    "[SSHD] Note AuthorizedUPNDomains constrains the UPN "
                    "realm only, not the issuing CA;");
                wolfSSH_Log(WS_LOG_ERROR,
                    "[SSHD] use it only when the OS trust store holds "
                    "solely your organization's CA.");
                ret = WS_BAD_ARGUMENT;
                break;
            }
            cur = wolfSSHD_ConfigGetNext(cur);
        }
    }

    /* States a fixed configuration property, so notice it once here at
     * startup rather than from the peer-triggered auth path (the log
     * callback writes WARN unconditionally, so a per-attempt WARN would let
     * a peer grow the log). Only emitted when a certificate trust anchor is
     * actually configured; with no CA there is no UPN check to relax. */
    if (ret == WS_SUCCESS && AnyNodeHasCertTrustAnchor(conf)) {
        const WOLFSSHD_CONFIG* cur;
        const char* domains;

        cur = conf;
        while (cur != NULL) {
            domains = wolfSSHD_ConfigGetAuthorizedUPNDomains(cur);
            if (domains == NULL || *domains == '\0') {
                wolfSSH_Log(WS_LOG_WARN,
                    "[SSHD] AuthorizedUPNDomains not set on at least one "
                    "config node;");
                wolfSSH_Log(WS_LOG_WARN,
                    "[SSHD] the certificate UPN domain is not checked "
                    "there.");
                break;
            }
            cur = wolfSSHD_ConfigGetNext(cur);
        }
    }
    #endif /* WOLFSSH_CERTS && WOLFSSL_FPKI */

    /* load in CA certs from file set */
    if (ret == WS_SUCCESS) {
        char* caCert = wolfSSHD_ConfigGetUserCAKeysFile(conf);
        if (caCert != NULL) {
            byte*  data;
            word32 dataSz = 0;

            wolfSSH_Log(WS_LOG_INFO, "[SSHD] Using CA keys file %s", caCert);
            data = getBufferFromFile(caCert, &dataSz, heap,
                WOLFSSHD_LOAD_TRUST);
            if (data == NULL) {
                /* secure-gate rejection or read failure, not memory */
                wolfSSH_Log(WS_LOG_ERROR,
                    "[SSHD] Error reading CA cert file.");
                ret = WS_BAD_FILE_E;

            }

            if (ret == WS_SUCCESS && dataSz == 0) {
                /* Empty means misconfigured, not a CA in another format. */
                wolfSSH_Log(WS_LOG_ERROR, "[SSHD] CA keys file %s is empty.",
                    caCert);
                ret = WS_BAD_FILE_E;
                freeBufferFromFile(data, heap);
            }
            else if (ret == WS_SUCCESS) {
                /* A CA is never named on the wire, so it takes raw bytes. */
                ret = wolfSSH_CTX_AddRootCert_buffer(*ctx, data, dataSz,
                    WOLFSSH_FORMAT_PEM);
                if (ret != WS_SUCCESS) {
                    ret = wolfSSH_CTX_AddRootCert_buffer(*ctx, data, dataSz,
                        WOLFSSH_FORMAT_ASN1);
                }
                if (ret != WS_SUCCESS) {
                #ifdef WOLFSSH_OSSH_CERTS
                    /* The file is not X.509; when OpenSSH certificates are also
                     * built, fall through and let the OpenSSH user-auth path
                     * consume TrustedUserCAKeys instead of failing startup. */
                    wolfSSH_Log(WS_LOG_INFO,
                        "[SSHD] CA keys file is not X.509; using it as an "
                        "OpenSSH-style CA.");
                    ret = WS_SUCCESS;
                #else
                    wolfSSH_Log(WS_LOG_ERROR,
                        "[SSHD] Failed to load in CA certificate.");
                #endif
                }

                freeBufferFromFile(data, heap);
            }
        }
    }
#else
    if (ret == WS_SUCCESS && (wolfSSHD_ConfigGetSystemCA(conf)
                              || wolfSSHD_ConfigGetUserCAStore(conf))) {
        wolfSSH_Log(WS_LOG_ERROR,
            "[SSHD] wolfSSH_TrustedSystemCAKeys/wolfSSH_TrustedUserCAStore set "
            "but wolfSSH was built without WOLFSSH_CERTS.");
        ret = WS_NOT_COMPILED;
    }
#endif

    /* AuthorizedUPNDomains is only enforced by the FPKI UPN check, which
     * also needs certificate support. Fail startup rather than silently
     * ignore a configured realm policy, unless the build opts into
     * WOLFSSH_IGNORE_UNKNOWN_CONFIG, which downgrades not-compiled-in
     * directives to a warning the same way the wolfSSH_HostKeyStore* and
     * wolfSSH_WinUser* handlers do. Check every config node since the
     * directive may sit in a Match block. */
#if !defined(WOLFSSL_FPKI) || !defined(WOLFSSH_CERTS)
    if (ret == WS_SUCCESS) {
        const WOLFSSHD_CONFIG* upnCur;
        word32 upnNode = 0;

        upnCur = conf;
        while (upnCur != NULL) {
            if (wolfSSHD_ConfigGetAuthorizedUPNDomains(upnCur) != NULL) {
            #ifdef WOLFSSH_IGNORE_UNKNOWN_CONFIG
                if (upnNode == 0) {
                    wolfSSH_Log(WS_LOG_WARN,
                        "[SSHD] Ignoring AuthorizedUPNDomains (global "
                        "config): this build cannot enforce it;");
                }
                else {
                    wolfSSH_Log(WS_LOG_WARN,
                        "[SSHD] Ignoring AuthorizedUPNDomains (Match block "
                        "%u): this build cannot enforce it;", upnNode);
                }
                wolfSSH_Log(WS_LOG_WARN,
                    "[SSHD] it requires wolfSSL with WOLFSSL_FPKI and "
                    "wolfSSH with certificate support.");
            #else
                if (upnNode == 0) {
                    wolfSSH_Log(WS_LOG_ERROR,
                        "[SSHD] AuthorizedUPNDomains is set (global config) "
                        "but this build cannot enforce it;");
                }
                else {
                    wolfSSH_Log(WS_LOG_ERROR,
                        "[SSHD] AuthorizedUPNDomains is set (Match block %u) "
                        "but this build cannot enforce it;", upnNode);
                }
                wolfSSH_Log(WS_LOG_ERROR,
                    "[SSHD] it requires wolfSSL with WOLFSSL_FPKI and "
                    "wolfSSH with certificate support.");
                ret = WS_BAD_ARGUMENT;
            #endif
                break;
            }
            upnCur = wolfSSHD_ConfigGetNext(upnCur);
            upnNode++;
        }
    }
#endif /* !WOLFSSL_FPKI || !WOLFSSH_CERTS */

    if (ret == WS_SUCCESS) {
        wolfSSH_SetUserAuthTypes(*ctx, DefaultUserAuthTypes);
    }

    /* @TODO Load in host public key */

    /* Set allowed connection type, i.e. public key / password */

    (void)heap;
    return ret;
}

#ifndef _WIN32
/* return 1 if set, 0 if not set and negative values on error */
static int SetupChroot(WOLFSSHD_CONFIG* usrConf)
{
    int ret = 0;
    char* chrootPath;

    /* check for chroot set */
    chrootPath = wolfSSHD_ConfigGetChroot(usrConf);
    if (chrootPath != NULL) {
        ret = 1;
        wolfSSH_Log(WS_LOG_INFO, "[SSHD] chroot to path  %s", chrootPath);
        if (chdir(chrootPath) != 0) {
            wolfSSH_Log(WS_LOG_ERROR,
                "[SSHD] chdir to chroot path failed, %s", chrootPath);
            ret = WS_FATAL_ERROR;
        }
        /* Only chroot() once the chdir() into the target succeeded, and only
         * chdir("/") once inside the new root. Running a later step after an
         * earlier failure could leave the process chrooted with a working
         * directory outside the new root. */
        if (ret == 1 && chroot(chrootPath) != 0) {
            wolfSSH_Log(WS_LOG_ERROR,
                "[SSHD] chroot failed to path %s", chrootPath);
            ret = WS_FATAL_ERROR;
        }
        if (ret == 1 && chdir("/") != 0) {
            wolfSSH_Log(WS_LOG_ERROR,
                "[SSHD] chdir after chroot failed");
            ret = WS_FATAL_ERROR;
        }
   }
    return ret;
}
#endif

/* Resolve the force-command in effect for this session. A configured
 * ForceCommand takes precedence over a certificate's force-command. Returns
 * NULL when none is set. */
static const char* GetEffectiveForcedCmd(WOLFSSHD_CONNECTION* conn,
    WOLFSSHD_CONFIG* usrConf)
{
    const char* forcedCmd;

    forcedCmd = wolfSSHD_ConfigGetForcedCmd(usrConf);
#ifdef WOLFSSH_OSSH_CERTS
    forcedCmd = wolfSSHD_AuthMergeForcedCmd(forcedCmd,
        wolfSSHD_AuthGetForcedCmd(conn->auth));
#else
    (void)conn;
#endif
    return forcedCmd;
}


/* The force-command carried by an authenticated certificate, or NULL. A
 * configured ForceCommand does not mask it: the certificate restricts what the
 * session may do, while ForceCommand replaces what is run. */
static const char* GetCertForcedCmd(WOLFSSHD_CONNECTION* conn)
{
#ifdef WOLFSSH_OSSH_CERTS
    return wolfSSHD_AuthGetForcedCmd(conn->auth);
#else
    (void)conn;
    return NULL;
#endif
}


static const char internalSftp[] = "internal-sftp";
#define INTERNAL_SFTP_SZ ((word32)(sizeof(internalSftp) - 1))

/* 1 when 'forcedCmd' is "internal-sftp". Only the first token is matched;
 * sshd_config(5) permits options after it. */
static int ForcedCmdIsInternalSftp(const char* forcedCmd)
{
    return forcedCmd != NULL &&
        WSTRNCMP(forcedCmd, internalSftp, INTERNAL_SFTP_SZ) == 0 &&
        (forcedCmd[INTERNAL_SFTP_SZ] == '\0' ||
            WISSPACE((unsigned char)forcedCmd[INTERNAL_SFTP_SZ]));
}


/* 1 when 'forcedCmd' is set to anything but a bare "internal-sftp". No
 * internal-sftp option is applied, so one given denies SFTP rather than
 * being ignored. NULL forbids nothing. */
static int ForcedCmdDeniesSftp(const char* forcedCmd)
{
    const char* opt;

    if (forcedCmd == NULL) {
        return 0;
    }
    if (!ForcedCmdIsInternalSftp(forcedCmd)) {
        return 1;
    }

    for (opt = forcedCmd + INTERNAL_SFTP_SZ; *opt != '\0'; opt++) {
        if (!WISSPACE((unsigned char)*opt)) {
            wolfSSH_Log(WS_LOG_ERROR,
                "[SSHD] internal-sftp options are not supported: %s",
                forcedCmd);
            return 1;
        }
    }

    return 0;
}

#ifdef WOLFSSH_SCP
static int SCP_Subsystem(WOLFSSHD_CONNECTION* conn, WOLFSSH* ssh,
    WPASSWD* pPasswd, WOLFSSHD_CONFIG* usrConf)
{
    int ret   = WS_SUCCESS;
    int error = WS_SUCCESS;
    int select_ret = 0;

#ifndef _WIN32
    /* temporarily elevate permissions to get users information */
    if (wolfSSHD_AuthRaisePermissions(conn->auth) != WS_SUCCESS) {
        wolfSSH_Log(WS_LOG_ERROR,
            "[SSHD] Failure to raise permissions for auth");
        return WS_FATAL_ERROR;
    }

    /* set additional groups if needed */
    if (wolfSSHD_AuthSetGroups(conn->auth, wolfSSH_GetUsername(ssh),
            pPasswd->pw_gid) != WS_SUCCESS) {
        wolfSSH_Log(WS_LOG_ERROR, "[SSHD] Error setting groups");
        ret = WS_FATAL_ERROR;
    }

    if (ret == WS_SUCCESS) {
        error = SetupChroot(usrConf);
        if (error < 0) {
            ret = error; /* error case with setup chroot */
        }
    }

    if (wolfSSHD_AuthReducePermissionsUser(conn->auth, pPasswd->pw_uid,
            pPasswd->pw_gid) != WS_SUCCESS) {
        wolfSSH_Log(WS_LOG_ERROR, "[SSHD] Error setting user ID");
        /* could not drop to the authenticated user; terminate the
         * per-connection process rather than continue at a higher
         * privilege level */
        exit(1);
    }

    /* Relative SCP paths resolve from home, inside a chroot too, as for
     * SFTP and the shell. Like OpenSSH, a chroot without the home dir falls
     * back to "/" quietly. */
    if (ret == WS_SUCCESS && chdir(pPasswd->pw_dir) != 0) {
        if (error != 1) {
            wolfSSH_Log(WS_LOG_ERROR, "[SSHD] Error going to user home dir "
                "%s, using /", pPasswd->pw_dir);
        }
        if (chdir("/") != 0) {
            wolfSSH_Log(WS_LOG_ERROR, "[SSHD] Error going to /");
        }
    }
#else
    /* Impersonate the logged on user for file permissions. Relative SCP
     * paths stay relative to the daemon's directory: connections share one
     * process, and SCP has no per-session default path like SFTP's. */
    if (ImpersonateLoggedOnUser(wolfSSHD_GetAuthToken(conn->auth)) == FALSE) {
        wolfSSH_Log(WS_LOG_ERROR,
            "[SSHD] Error impersonating logged on user");
        ret = WS_FATAL_ERROR;
    }
#endif

    if (ret == WS_SUCCESS) {
        ret = wolfSSH_accept(ssh);
        error = wolfSSH_get_error(ssh);
        while (ret != WS_SUCCESS && ret != WS_SCP_COMPLETE
                && (error == WS_WANT_READ || error == WS_WANT_WRITE)) {

            select_ret = tcp_select(conn->fd, 1);
            if (select_ret == WS_SELECT_RECV_READY  ||
                select_ret == WS_SELECT_ERROR_READY ||
                error      == WS_WANT_WRITE)
            {
                ret = wolfSSH_accept(ssh);
                error = wolfSSH_get_error(ssh);
            }
            else if (select_ret == WS_SELECT_TIMEOUT)
                error = WS_WANT_READ;
            else
                error = WS_FATAL_ERROR;
        }
    }

    if (ret != WS_SUCCESS && ret != WS_SCP_COMPLETE) {
        wolfSSH_Log(WS_LOG_ERROR,
            "[SSHD] Failed to finish SCP operation from IP %s",
            conn->ip);
    }

    (void)conn;
#ifdef _WIN32
    /* stop impersonating the user */
    RevertToSelf();
#endif
    return ret;
}
#endif /* WOLFSSH_SCP */

#ifdef WOLFSSH_SFTP
#define TEST_SFTP_TIMEOUT 1
#define TEST_SFTP_TIMEOUT_NONE 0

/* handle SFTP operations
 * returns WS_SUCCESS on success
 */
static int SFTP_Subsystem(WOLFSSHD_CONNECTION* conn, WOLFSSH* ssh,
    WPASSWD* pPasswd, WOLFSSHD_CONFIG* usrConf)
{
    int ret   = WS_SUCCESS;
    int error = WS_SUCCESS;
    WS_SOCKET_T sockfd;
    int select_ret = 0;
    int timeout = TEST_SFTP_TIMEOUT_NONE;
    byte peek_buf[1];

#ifndef _WIN32
    /* temporarily elevate permissions to get users information */
    if (wolfSSHD_AuthRaisePermissions(conn->auth) != WS_SUCCESS) {
        wolfSSH_Log(WS_LOG_ERROR,
            "[SSHD] Failure to raise permissions for auth");
        return WS_FATAL_ERROR;
    }

    /* set additional groups if needed */
    if (wolfSSHD_AuthSetGroups(conn->auth, wolfSSH_GetUsername(ssh),
            pPasswd->pw_gid) != WS_SUCCESS) {
        wolfSSH_Log(WS_LOG_ERROR, "[SSHD] Error setting groups");
        ret = WS_FATAL_ERROR;
    }

    if (ret == WS_SUCCESS) {
        error = SetupChroot(usrConf);
        if (error == 1) {
            /* chroot was executed */
            if (wolfSSH_SFTP_SetDefaultPath(ssh, "/") != WS_SUCCESS) {
                wolfSSH_Log(WS_LOG_ERROR,
                        "[SSHD] Error setting SFTP default path");
                ret = WS_FATAL_ERROR;
            }
        }
        else if (error < 0) {
            ret = error; /* error case with setup chroot */
        }
    }


    /* set starting SFTP directory */
    if (ret == WS_SUCCESS) {
        WDIR dir;

        /* if home directory exists than set it as the default */
        if (WOPENDIR(NULL, NULL, &dir, pPasswd->pw_dir) == 0) {
            if (wolfSSH_SFTP_SetDefaultPath(ssh, pPasswd->pw_dir)
                    != WS_SUCCESS) {
                wolfSSH_Log(WS_LOG_ERROR,
                    "[SSHD] Error setting SFTP default home path");
                ret = WS_FATAL_ERROR;
            }
            WCLOSEDIR(NULL, &dir);
        }
    }

    if (wolfSSHD_AuthReducePermissionsUser(conn->auth, pPasswd->pw_uid,
            pPasswd->pw_gid) != WS_SUCCESS) {
        wolfSSH_Log(WS_LOG_ERROR, "[SSHD] Error setting user ID");
        /* could not drop to the authenticated user; terminate the
         * per-connection process rather than continue at a higher
         * privilege level */
        exit(1);
    }
#else
    char r[MAX_PATH];
    size_t rSz = 0;
    WCHAR h[MAX_PATH];

    ret = wolfSSHD_GetHomeDirectory(conn->auth, ssh, h, MAX_PATH);

    /* convert home directory from wchar type to char */
    if (ret == WS_SUCCESS) {
        if (wcstombs_s(&rSz, r, MAX_PATH, h, MAX_PATH - 1) != 0) {
            ret = WS_FATAL_ERROR;
        }
    }

    if (ret == WS_SUCCESS) {
        wolfSSH_Log(WS_LOG_INFO,
            "[SSHD] Using directory %s for SFTP connection", r);
        if (wolfSSH_SFTP_SetDefaultPath(ssh, r) != WS_SUCCESS) {
            wolfSSH_Log(WS_LOG_ERROR,
                "[SSHD] Error setting SFTP default home path");
            ret = WS_FATAL_ERROR;
        }
    }

    /* impersonate the logged on user for file permissions */
    if (ImpersonateLoggedOnUser(wolfSSHD_GetAuthToken(conn->auth)) == FALSE) {
        wolfSSH_Log(WS_LOG_ERROR,
            "[SSHD] Error impersonating logged on user");
        ret = WS_FATAL_ERROR;
    }
#endif

    if (ret == WS_SUCCESS) {
        sockfd = (WS_SOCKET_T)wolfSSH_get_fd(ssh);
        do {
            if (wolfSSH_SFTP_PendingSend(ssh)) {
                /* Yes, process the SFTP data. */
                ret = wolfSSH_SFTP_read(ssh);
                error = wolfSSH_get_error(ssh);
                timeout = (ret == WS_REKEYING) ?
                    TEST_SFTP_TIMEOUT : TEST_SFTP_TIMEOUT_NONE;
                if (error == WS_WANT_READ || error == WS_WANT_WRITE ||
                    error == WS_CHAN_RXD || error == WS_REKEYING ||
                    error == WS_WINDOW_FULL)
                    ret = error;
                if (error == WS_WANT_WRITE && wolfSSH_SFTP_PendingSend(ssh)) {
                    continue; /* no need to spend time attempting to pull data
                                * if there is still pending sends */
                }
                if (error == WS_EOF) {
                    /* An ordinary session end, not a failure. */
                    ret = 0;
                    break;
                }
            }

            select_ret = tcp_select(sockfd, timeout);
            if (select_ret == WS_SELECT_ERROR_READY) {
                break;
            }

            if (ret == WS_WANT_READ || ret == WS_WANT_WRITE ||
                    select_ret == WS_SELECT_RECV_READY) {
                ret = wolfSSH_worker(ssh, NULL);
                error = wolfSSH_get_error(ssh);
                if (ret == WS_REKEYING) {
                    /* In a rekey, keeping turning the crank. */
                    timeout = TEST_SFTP_TIMEOUT;
                    continue;
                }

                if (error == WS_WANT_READ || error == WS_WANT_WRITE ||
                    error == WS_WINDOW_FULL) {
                    timeout = TEST_SFTP_TIMEOUT;
                    ret = error;
                    continue;
                }

                /* Drain what is buffered first. A rekey is not a drained
                 * channel: peek reports it without looking. */
                if (error == WS_EOF) {
                    int peekRet = wolfSSH_stream_peek(ssh, NULL, 1);

                    if (peekRet != WS_REKEYING && peekRet <= 0) {
                        /* An ordinary session end, not a failure. */
                        ret = 0;
                        break;
                    }
                }
                if (ret != WS_SUCCESS && ret != WS_CHAN_RXD
                        && ret != WS_EOF) {
                    /* If not successful and no channel data, leave. */
                    break;
                }
            }

            ret = wolfSSH_stream_peek(ssh, peek_buf, sizeof(peek_buf));
            if (ret > 0) {
                /* Yes, process the SFTP data. */
                ret = wolfSSH_SFTP_read(ssh);
                error = wolfSSH_get_error(ssh);
                timeout = (ret == WS_REKEYING) ?
                    TEST_SFTP_TIMEOUT : TEST_SFTP_TIMEOUT_NONE;
                if (error == WS_WANT_READ || error == WS_WANT_WRITE ||
                    error == WS_CHAN_RXD || error == WS_REKEYING ||
                    error == WS_WINDOW_FULL)
                    ret = error;
                if (error == WS_EOF) {
                    /* An ordinary session end, not a failure. */
                    ret = 0;
                    break;
                }
                continue;
            }
            else if (ret == WS_REKEYING) {
                timeout = TEST_SFTP_TIMEOUT;
                continue;
            }
            else if (ret < 0) {
                error = wolfSSH_get_error(ssh);
                if (error == WS_EOF) {
                    /* An ordinary session end, not a failure. */
                    ret = 0;
                    break;
                }
            }
            else {
                /* Channel is live with nothing buffered. Let the next select
                 * block instead of polling at its 100 us floor. */
                timeout = TEST_SFTP_TIMEOUT;
                continue;
            }

            if (ret == WS_FATAL_ERROR && error == 0) {
                WOLFSSH_CHANNEL* channel =
                    wolfSSH_ChannelNext(ssh, NULL);
                if (channel && wolfSSH_ChannelGetEof(channel)) {
                    ret = 0;
                    break;
                }
            }

        } while (ret != WS_FATAL_ERROR);
    }

    (void)conn;
#ifdef _WIN32
    /* stop impersonating the user */
    RevertToSelf();
#endif
    return ret;
}
#endif


#ifdef WOLFSSH_SHELL

#ifndef MAX_COMMAND_SZ
#define MAX_COMMAND_SZ 80
#endif

/* What a send did with the bytes it did not take, which a byte count on its
 * own cannot say. */
typedef enum {
    SHELL_SEND_READY,    /* a packet-size clamp only; send again now        */
    SHELL_SEND_BLOCKED,  /* credit, rekey or the socket; wait on the socket */
    SHELL_SEND_NEVER     /* the channel can never take them; end the session */
} SHELL_SEND_STATE;

typedef struct {
    int              len;    /* bytes still in shellBuffer; 0 means none held */
    SHELL_SEND_STATE state;  /* SHELL_SEND_READY whenever len is 0            */
    int              ext;    /* held bytes belong to the extended data stream */
} SHELL_BACKLOG;

static SHELL_SEND_STATE SHELL_BacklogState(WOLFSSH* ssh, int sendRet,
    word32 channelId)
{
    WOLFSSH_CHANNEL* channel;

    if (sendRet == WS_REKEYING || wolfSSH_OutputPending(ssh))
        return SHELL_SEND_BLOCKED;

    channel = wolfSSH_ChannelFind(ssh, channelId, WS_CHANNEL_ID_SELF);
    if (channel == NULL)
        return SHELL_SEND_NEVER;

    /* a zero packet size is permanent; test it before the window, which
     * would otherwise mask it whenever both are zero */
    if (channel->peerMaxPacketSz == 0 || channel->maxPacketSz == 0)
        return SHELL_SEND_NEVER;

    if (channel->peerWindowSz == 0)
        return SHELL_SEND_BLOCKED;

    return SHELL_SEND_READY;
}

#ifdef WIN32

/* handles creating a new shell env. and maintains SSH connection for incoming
 * user input as well as output of the shell.
 * return WS_SUCCESS on success */
static int SHELL_Subsystem(WOLFSSHD_CONNECTION* conn, WOLFSSH* ssh,
    WPASSWD* pPasswd, WOLFSSHD_CONFIG* usrConf, const char* subCmd)
{
    BOOL ret;
    word32 shellChannelId = 0;
#ifndef WOLFSSHD_SHELL_BUFFER_SZ
    /* default to try and read max packet size */
    #define WOLFSSHD_SHELL_BUFFER_SZ 32768
#endif
#ifndef WOLFSSHD_SHELL_POLL_WAIT_US
    /* the child's console pipe is a handle, not a socket, so select() cannot
     * watch it; wake this often to poll it with PeekNamedPipe() instead */
    #define WOLFSSHD_SHELL_POLL_WAIT_US 800
#endif
#ifndef WOLFSSHD_SHELL_BLOCKED_WAIT_SEC
    /* cap on the wait taken when only the socket can make progress */
    #define WOLFSSHD_SHELL_BLOCKED_WAIT_SEC 1
#endif
    byte shellBuffer[WOLFSSHD_SHELL_BUFFER_SZ];
    byte channelBuffer[WOLFSSHD_SHELL_BUFFER_SZ];
    int cnt_r, cnt_w;
    SHELL_BACKLOG backlog;
    HANDLE ptyIn = NULL, ptyOut = NULL;
    HANDLE cnslIn = NULL, cnslOut = NULL;
    STARTUPINFOEX ext;
    PCWSTR sysCmd = L"c:\\windows\\system32\\cmd.exe";
#if 0
    /* start powershell instead */
    PCWSTR sysCmd = L"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
#endif
    PWSTR cmd = NULL;
    size_t cmdSz = 0;
    PWSTR conCmdPtr = NULL;
    size_t conCmdSz = 0;
    PROCESS_INFORMATION processInfo;
    int processCreated = 0;
    size_t sz = 0;
    WCHAR h[MAX_PATH];
    WCHAR* env = NULL;
    DWORD createFlags = DETACHED_PROCESS;
    char* forcedCmd;
    WOLFSSH_CHANNEL* shellChannel;

    /* Off the channel list, not DEFAULT_NEXT_CHANNEL, which a build can
     * override. Same as the POSIX copy; this loop routes its reads and sends
     * off the same id. */
    shellChannel = wolfSSH_ChannelNext(ssh, NULL);
    if (shellChannel == NULL || wolfSSH_ChannelGetId(shellChannel,
            &shellChannelId, WS_CHANNEL_ID_SELF) != WS_SUCCESS) {
        wolfSSH_Log(WS_LOG_ERROR, "[SSHD] No session channel to service");
        return WS_FATAL_ERROR;
    }

    forcedCmd = wolfSSHD_ConfigGetForcedCmd(usrConf);

    /* @TODO check for conpty support LoadLibrary()and GetProcAddress(). */

    if (ForcedCmdIsInternalSftp(forcedCmd)) {
        wolfSSH_Log(WS_LOG_ERROR,
            "[SSHD] Only SFTP connections allowed for user "
            "%s", wolfSSH_GetUsername(ssh));
        return WS_FATAL_ERROR;
    }

    ret = wolfSSHD_GetHomeDirectory(conn->auth, ssh, h, MAX_PATH);
    if (ret == WS_SUCCESS) {
        ZeroMemory(&ext, sizeof(STARTUPINFOEX));
        ZeroMemory(&processInfo, sizeof(PROCESS_INFORMATION));

        /* use forced command if set over subCmd */
        if (forcedCmd == NULL && subCmd != NULL) {
            forcedCmd = (char*)subCmd;
        }

        if (forcedCmd != NULL) { /* copy over set command if present */
             /* +1 for terminator and +2 for quotes */
            cmdSz = WSTRLEN(forcedCmd) + wcslen(sysCmd) + WSTRLEN(" /C ") + 3;
            cmd = (PWSTR)WMALLOC(sizeof(wchar_t) * cmdSz, NULL, DYNTYPE_SSHD);
            if (cmd == NULL) {
                ret = WS_MEMORY_E;
            }
            else {
                WCHAR* tmp = (WCHAR*)WMALLOC(sizeof(wchar_t) * cmdSz, NULL,
                    DYNTYPE_SSHD);
                if (tmp == NULL) {
                    ret = WS_MEMORY_E;
                }

                if (ret == WS_SUCCESS) {
                    size_t wr = 0;
                    if (mbstowcs_s(&wr, tmp, cmdSz, forcedCmd, cmdSz - 1) != 0) {
                        ret = WS_FATAL_ERROR;
                    }
                }

                if (ret == WS_SUCCESS) {
                    swprintf(cmd, cmdSz, L"%s /C %s", sysCmd, tmp);
                }

                if (tmp != NULL) {
                    WS_FORCEZERO(tmp, (word32)(sizeof(wchar_t) * cmdSz));
                    WFREE(tmp, NULL, DYNTYPE_SSHD);
                }

                /* read in case a window-change packet might be queued */
                {
                    int rc;
                    int selected = WS_SELECT_SEND_READY;
                    WS_SOCKET_T fd = wolfSSH_get_fd(ssh);
                    word32 lastChannel = 0;

                    do {
                        rc = wolfSSH_worker(ssh, &lastChannel);
                        if (rc < 0) {
                            rc = wolfSSH_get_error(ssh);
                        }
                        if (rc == WS_WANT_WRITE) {
                            selected = tcp_select_write(fd, 1);
                        }
                    } while (rc == WS_WANT_WRITE
                            && selected == WS_SELECT_SEND_READY);

                    /* A dead socket ends the session */
                    if (ret == WS_SUCCESS
                            && (selected == WS_SELECT_ERROR_READY
                                || selected == WS_SELECT_FAIL
                                || rc == WS_SOCKET_ERROR_E
                                || rc == WS_DISCONNECT)) {
                        ret = WS_FATAL_ERROR;
                    }
                }
            }
        }
        else { /* when set command is not present start 'cmd.exe' */
            cmdSz = wcslen(sysCmd) + 1; /* +1 for terminator */
            cmd = (PWSTR)WMALLOC(sizeof(wchar_t) * cmdSz, NULL, DYNTYPE_SSHD);
            if (cmd == NULL) {
                ret = WS_MEMORY_E;
            }
            else {
                wcscpy_s(cmd, cmdSz, sysCmd);
            }
        }
    }

    if (ImpersonateLoggedOnUser(wolfSSHD_GetAuthToken(conn->auth)) == FALSE) {
        ret = WS_FATAL_ERROR;
    }

    if (ret == WS_SUCCESS) {
        SECURITY_ATTRIBUTES saAttr;

        ZeroMemory(&saAttr, sizeof(saAttr));
        saAttr.nLength = sizeof(SECURITY_ATTRIBUTES);
        saAttr.bInheritHandle = TRUE;
        saAttr.lpSecurityDescriptor = NULL;

        if (CreatePipe(&cnslIn, &ptyIn, &saAttr, 0) != TRUE) {
            ret = WS_FATAL_ERROR;
        }

        if (CreatePipe(&ptyOut, &cnslOut, &saAttr, 0) != TRUE) {
            ret = WS_FATAL_ERROR;
        }
    }

    if (ret == WS_SUCCESS) {
        STARTUPINFOW si;
        PCWSTR conCmd = L"wolfsshd.exe -r ";

        SetHandleInformation(ptyIn, HANDLE_FLAG_INHERIT, 0);
        SetHandleInformation(ptyOut, HANDLE_FLAG_INHERIT, 0);

        wolfSSH_SetTerminalResizeCtx(ssh, (void*)&ptyIn);

        conCmdSz = wcslen(conCmd) + cmdSz + 3;
            /* +1 for terminator, +2 for quotes */
        conCmdPtr = (PWSTR)WMALLOC(sizeof(wchar_t) * conCmdSz,
                NULL, DYNTYPE_SSHD);
        if (conCmdPtr == NULL) {
            ret = WS_MEMORY_E;
        }
        else {
            _snwprintf_s(conCmdPtr, conCmdSz, conCmdSz,
                L"wolfsshd.exe -r \"%s\"", cmd);
        }

        ZeroMemory(&si, sizeof(si));
        si.cb = sizeof(si);

        si.hStdInput  = cnslIn;
        si.hStdOutput = cnslOut;
        si.hStdError  = cnslOut;
        si.dwFlags    = STARTF_USESTDHANDLES;
        si.lpDesktop  = NULL;

        /* Without a block the session inherits the service's environment.
         * The profile is loaded by now, which the block needs. */
        if (wolfSSHD_GetUserEnvironment(conn->auth, &env) == WS_SUCCESS) {
            createFlags |= CREATE_UNICODE_ENVIRONMENT;
        }
        else {
            wolfSSH_Log(WS_LOG_ERROR, "[SSHD] Session for %s keeps the "
                "service's environment", wolfSSH_GetUsername(ssh));
        }

        if (CreateProcessAsUserW(wolfSSHD_GetAuthToken(conn->auth), NULL, conCmdPtr,
            NULL, NULL, TRUE, createFlags, env, h,
            &si, &processInfo) != TRUE) {
            wolfSSH_Log(WS_LOG_ERROR,
                "[SSHD] Issue creating process, Windows error %d", GetLastError());
            ret = WS_FATAL_ERROR;
            goto cleanup;
        }

        processCreated = 1;

        /* Release the parent's copies of the child's stdio handles now that
         * the child has inherited them. Holding cnslOut (write-end of stdout
         * pipe) open would prevent the OS from signalling EOF when the child
         * exits, making any future blocking ReadFile loop hang indefinitely. */
        CloseHandle(cnslIn);
        cnslIn = NULL;
        CloseHandle(cnslOut);
        cnslOut = NULL;
    }

    if (ret == WS_SUCCESS) {
        /* Worst case "\x1b[8;%u;%ut" with two 10-digit word32 values is 26
         * bytes plus the terminator; size generously. */
        char cmdWSize[32];
        int cmdWSizeSz;
        DWORD wrtn = 0;

        wolfSSH_Log(WS_LOG_INFO, "[SSHD] Successfully created process for "
            "console, waiting for it to start");

        WaitForInputIdle(processInfo.hProcess, 1000);

        /* Send initial terminal size to pseudo console with VT control sequence.
         * heightRows/widthChar are peer-supplied word32 values, so format them
         * with %u and clamp the return value before handing it to WriteFile to
         * avoid over-reading the stack buffer. */
        cmdWSizeSz = WSNPRINTF(cmdWSize, sizeof(cmdWSize), "\x1b[8;%u;%ut",
            ssh->heightRows, ssh->widthChar);
        if (cmdWSizeSz < 0 || cmdWSizeSz >= (int)sizeof(cmdWSize)) {
            cmdWSizeSz = (int)sizeof(cmdWSize) - 1;
        }
        if (WriteFile(ptyIn, cmdWSize, cmdWSizeSz, &wrtn, 0) != TRUE) {
            WLOG(WS_LOG_ERROR, "Issue with pseudo console resize");
            ret = WS_FATAL_ERROR;
        }
    }

    if (ret == WS_SUCCESS) {
        SOCKET sshFd;
        byte tmp[2];
        fd_set readFds;
        fd_set writeFds;
        fd_set* writeFdsPtr;
        WS_SOCKET_T maxFd;
        int pending = 0;
        int readPending = 0;
        int wantWrite = 0;
        int rc = 0;
        DWORD processState = 0;
        DWORD ava;
        struct timeval t;

        sshFd = wolfSSH_get_fd(ssh);
        maxFd = sshFd;

        backlog.len = 0;
        backlog.state = SHELL_SEND_READY;
        backlog.ext = 0;

        /* a send before the loop can leave output queued */
        if (wolfSSH_OutputPending(ssh)) {
            wantWrite = 1;
        }

        do {
            FD_ZERO(&readFds);
            FD_SET(sshFd, &readFds);

            /* Winsock rejects a non-NULL descriptor set holding no socket,
             * so the write set is passed as NULL until a write is owed. */
            FD_ZERO(&writeFds);
            writeFdsPtr = NULL;
            if (wantWrite) {
                FD_SET(sshFd, &writeFds);
                writeFdsPtr = &writeFds;
            }

            pending = 0;

            if (backlog.len && backlog.state == SHELL_SEND_NEVER) {
                wolfSSH_Log(WS_LOG_ERROR,
                    "[SSHD] Channel will not take the shell output");
                TerminateProcess(processInfo.hProcess, 1);
                break;
            }

            /* @TODO currently not blocking till data comes in */
            if (PeekNamedPipe(ptyOut, NULL, 0, NULL, &ava, NULL) == TRUE) {
                if (ava > 0) {
                    readPending = 1;
                }
            }

            if (readPending == 0) {
                /* check if process is still running before waiting to read */
                if (GetExitCodeProcess(processInfo.hProcess, &processState)
                    == TRUE) {
                    if (processState != STILL_ACTIVE) {
                        wolfSSH_Log(WS_LOG_INFO,
                            "[SSHD] Process has exited, exit state = %d, "
                            "close down SSH connection", processState);
                        Sleep(100); /* give the stdout/stderr of process a
                                     * little time to write to pipe */
                        if (PeekNamedPipe(ptyOut, NULL, 0, NULL, &ava, NULL)
                            == TRUE) {
                            if (ava > 0) {
                                /* if data still pending then continue
                                 * sending it over SSH */
                                readPending = 1;
                                continue;
                            }
                        }
                        /* keep looping while buffered data still needs to be
                         * flushed to the SSH channel */
                        if (!backlog.len)
                            break;
                    }
                }
            }

            if (wolfSSH_stream_peek(ssh, tmp, 1) > 0) {
                pending = 1;
            }

            if (backlog.len && backlog.state == SHELL_SEND_READY) {
                t.tv_sec = 0;
                t.tv_usec = 0;
            }
            else if (backlog.len) {
                t.tv_sec = WOLFSSHD_SHELL_BLOCKED_WAIT_SEC;
                t.tv_usec = 0;
            }
            else if (readPending) {
                /* the child's output is in hand, so do not wait */
                t.tv_sec = 0;
                t.tv_usec = 0;
            }
            else {
                /* select() cannot watch the pipe, so wake and poll it */
                t.tv_sec = 0;
                t.tv_usec = WOLFSSHD_SHELL_POLL_WAIT_US;
            }

            rc = select((int)maxFd + 1, &readFds, writeFdsPtr, NULL, &t);
            if (rc == -1) {
                wolfSSH_Log(WS_LOG_INFO,
                    "[SSHD] select call waiting on socket failed");
                break;
            }

            if (FD_ISSET(sshFd, &writeFds) || backlog.len || pending
                    || FD_ISSET(sshFd, &readFds)) {
                word32 lastChannel = 0;

                wantWrite = 0;

                /* The following tries to read from the first channel inside
                   the stream. If the pending data in the socket is for
                   another channel, this will return an error with id
                   WS_CHAN_RXD. That means the agent has pending data in its
                   channel. The additional channel is only used with the
                   agent. */
                cnt_r = wolfSSH_worker(ssh, &lastChannel);
                if (wolfSSH_OutputPending(ssh)) {
                    wantWrite = 1;
                }
                if (cnt_r < 0) {
                    if (cnt_r == WS_CHAN_RXD || cnt_r == WS_REKEYING) {
                        /* WS_REKEYING is returned in place of WS_CHAN_RXD */
                        if (lastChannel == shellChannelId) {
                            cnt_r = wolfSSH_ChannelIdRead(ssh,
                                shellChannelId, channelBuffer,
                                sizeof channelBuffer);
                            if (cnt_r < 0)
                                break;
                            /* the window adjust that read issued may itself
                             * still be queued */
                            if (wolfSSH_OutputPending(ssh)) {
                                wantWrite = 1;
                            }
                            pending = 0;
                            if (cnt_r > 0 && WriteFile(ptyIn, channelBuffer,
                                cnt_r, &cnt_r, NULL) != TRUE) {
                                wolfSSH_Log(WS_LOG_INFO,
                                    "[SSHD] Error writing to pipe for "
                                    "console");
                                break;
                            }
                        }
                    }
                    else if (cnt_r == WS_CHANNEL_CLOSED) {
                        if (backlog.len)
                            backlog.state = SHELL_SEND_NEVER;
                        continue;
                    }
                    else if (cnt_r == WS_EOF) {
                        /* The peer is done sending. No EOF of ours here, or
                         * eofTxd latches and the child's remaining output is
                         * refused. Closing its stdin is still owed here. */
                        continue;
                    }
                    else if (cnt_r == WS_WANT_WRITE) {
                        /* Transient; the queue drives the write side. */
                    }
                    else if (cnt_r != WS_FATAL_ERROR
                            || (wolfSSH_get_error(ssh) != WS_WANT_READ
                                && wolfSSH_get_error(ssh) != WS_WANT_WRITE)) {
                        break;
                    }
                }
            }

            /* if a previous send could not complete, resend the buffered data
             * before reading more so shellBuffer is not overwritten */
            if (backlog.len) {
                cnt_w = wolfSSH_ChannelIdSend(ssh, shellChannelId,
                    shellBuffer, backlog.len);
                if (wolfSSH_OutputPending(ssh)) {
                    wantWrite = 1;
                }
                if (cnt_w == WS_WINDOW_FULL || cnt_w == WS_REKEYING ||
                    cnt_w == WS_WANT_WRITE) {
                    backlog.state = SHELL_BacklogState(ssh, cnt_w, shellChannelId);
                    continue;
                }
                else if (cnt_w < 0) {
                    break;
                }
                else {
                    backlog.len -= cnt_w;
                    if (backlog.len > 0) {
                        WMEMMOVE(shellBuffer, shellBuffer + cnt_w,
                            backlog.len);
                        backlog.state = SHELL_BacklogState(ssh, cnt_w,
                            shellChannelId);
                        continue;
                    }
                    else {
                        backlog.len = 0;
                        backlog.state = SHELL_SEND_READY;
                    }
                }
            }

            if (readPending && !backlog.len) {
                WMEMSET(shellBuffer, 0, WOLFSSHD_SHELL_BUFFER_SZ);

                if (ReadFile(ptyOut, shellBuffer, WOLFSSHD_SHELL_BUFFER_SZ, &cnt_r,
                    NULL) != TRUE) {
                    wolfSSH_Log(WS_LOG_INFO,
                        "[SSHD] Error reading from pipe for console");
                    break;
                }
                else {
                    readPending = 0;
                    if (cnt_r > 0) {
                        cnt_w = wolfSSH_ChannelIdSend(ssh, shellChannelId,
                            shellBuffer, cnt_r);
                        if (wolfSSH_OutputPending(ssh)) {
                            wantWrite = 1;
                        }
                        if (cnt_w > 0 && cnt_w < cnt_r) { /* partial send */
                            backlog.len = cnt_r - cnt_w;
                            backlog.state = SHELL_BacklogState(ssh, cnt_w,
                                shellChannelId);
                            WMEMMOVE(shellBuffer, shellBuffer + cnt_w,
                                backlog.len);
                        }
                        else if (cnt_w == WS_WINDOW_FULL ||
                                 cnt_w == WS_REKEYING ||
                                 cnt_w == WS_WANT_WRITE) {
                            backlog.len = cnt_r;
                            backlog.state = SHELL_BacklogState(ssh, cnt_w,
                                shellChannelId);
                        }
                        else if (cnt_w < 0) {
                            break;
                        }
                    }
                }
            }
        } while (1);

        wolfSSH_Log(WS_LOG_INFO,
            "[SSHD] Closing down process for console");

        if (ext.lpAttributeList != NULL) {
            HeapFree(GetProcessHeap(), 0, ext.lpAttributeList);
        }

        if (wolfSSH_SetExitStatus(ssh, processState) !=
            WS_SUCCESS) {
            wolfSSH_Log(WS_LOG_ERROR, "[SSHD] Issue sending child's exit "
                "status");
        }

    }

cleanup:
    if (conCmdPtr != NULL) {
        WS_FORCEZERO(conCmdPtr, (word32)(sizeof(wchar_t) * conCmdSz));
        WFREE(conCmdPtr, NULL, DYNTYPE_SSHD);
    }
    if (cnslIn != NULL) {
        CloseHandle(cnslIn);
    }
    if (cnslOut != NULL) {
        CloseHandle(cnslOut);
    }
    /* The resize callback must not reach ptyIn once it is closed. */
    wolfSSH_SetTerminalResizeCtx(ssh, NULL);
    if (ptyIn != NULL) {
        CloseHandle(ptyIn);
    }
    if (ptyOut != NULL) {
        CloseHandle(ptyOut);
    }
    /* back to the service account, unloading the profile needs its privileges */
    RevertToSelf();
    if (processCreated) {
        CloseHandle(processInfo.hThread);
        CloseHandle(processInfo.hProcess);
        wolfSSHD_AuthCloseToken(conn->auth);
    }
    if (cmd != NULL) {
        WS_FORCEZERO(cmd, (word32)(sizeof(wchar_t) * cmdSz));
        WFREE(cmd, NULL, DYNTYPE_SSHD);
    }
    if (env != NULL) {
        WFREE(env, NULL, DYNTYPE_SSHD);
    }
    WS_FORCEZERO(channelBuffer, sizeof channelBuffer);
    WS_FORCEZERO(shellBuffer, sizeof shellBuffer);
    return ret;
}
#else
#if defined(HAVE_SYS_IOCTL_H)
    #include <sys/ioctl.h>
#endif

static int SHELL_IsPty(WOLFSSH* ssh)
{
    WOLFSSH_CHANNEL* channel;
    int ret = WS_SUCCESS;
    word32 channelId = 0;

    ret = wolfSSH_GetLastRxId(ssh, &channelId);
    if (ret == WS_SUCCESS) {
        channel = wolfSSH_ChannelFind(ssh, channelId, WS_CHANNEL_ID_SELF);
    }

    if (ret == WS_SUCCESS) {
        ret =  wolfSSH_ChannelIsPty(channel);
    }
    return ret;
}

/* set a descriptor to non blocking, returns 0 on success and -1 on failure */
static int SHELL_SetNonBlocking(int fd)
{
    int flags;

    flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) {
        wolfSSH_Log(WS_LOG_ERROR, "[SSHD] fcntl get failed");
        return -1;
    }

    if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        wolfSSH_Log(WS_LOG_ERROR, "[SSHD] fcntl set failed");
        return -1;
    }

    return 0;
}


#ifndef WOLFSSHD_SHELL_FLUSH_TRIES
    #define WOLFSSHD_SHELL_FLUSH_TRIES 10
#endif
#ifndef WOLFSSHD_SHELL_FLUSH_WAIT_US
    #define WOLFSSHD_SHELL_FLUSH_WAIT_US 50000
#endif
#ifndef WOLFSSHD_CHILD_REAP_TRIES
    #define WOLFSSHD_CHILD_REAP_TRIES 10
#endif
#ifndef WOLFSSHD_CHILD_REAP_WAIT_US
    #define WOLFSSHD_CHILD_REAP_WAIT_US 50000
#endif

/* Close a descriptor that is still open and mark it closed. */
static void SHELL_CloseFd(int* fd)
{
    if (*fd >= 0) {
        close(*fd);
        *fd = -1;
    }
}

/* Take down a shell child that the parent cannot service: kill it, reap it,
 * and close the parent's descriptors to it. */
static void SHELL_AbortChild(pid_t childPid, int* childFd, int* stdoutPipe,
    int* stderrPipe, int* stdinPipe)
{
    int status;
    int i;

    if (kill(childPid, SIGKILL) == 0) {
        while (waitpid(childPid, &status, 0) < 0 && errno == EINTR) {
            /* retry */
        }
    }
    else {
        wolfSSH_Log(WS_LOG_ERROR, "[SSHD] Unable to kill shell child %d, "
            "errno %d", (int)childPid, errno);
    }
    SHELL_CloseFd(childFd);
    for (i = 0; i < 2; i++) {
        SHELL_CloseFd(&stdoutPipe[i]);
        SHELL_CloseFd(&stderrPipe[i]);
        SHELL_CloseFd(&stdinPipe[i]);
    }
}

/* Send out the last of a shell's output once the child has been reaped. The
 * SSH socket is non blocking, so retry a bounded number of times on a full
 * window, a rekey or a would block. 'ext' selects the extended (stderr) data
 * stream. Returns 0 on success and -1 when the data could not all be sent. */
static int SHELL_FlushOut(WOLFSSH* ssh, WS_SOCKET_T sshFd, word32 channelId,
    byte* buf, int sz, int ext)
{
    int tries = 0;

    while (sz > 0 && tries < WOLFSSHD_SHELL_FLUSH_TRIES) {
        int cnt_w;

        if (ext) {
            cnt_w = wolfSSH_extended_data_send(ssh, buf, sz);
        }
        else {
            cnt_w = wolfSSH_ChannelIdSend(ssh, channelId, buf, sz);
        }

        if (cnt_w == WS_WINDOW_FULL || cnt_w == WS_REKEYING ||
                cnt_w == WS_WANT_WRITE) {
            fd_set fds;
            struct timeval to;

            FD_ZERO(&fds);
            FD_SET(sshFd, &fds);
            to.tv_sec  = 0;
            to.tv_usec = WOLFSSHD_SHELL_FLUSH_WAIT_US;
            if (cnt_w == WS_WANT_WRITE) {
                select((int)sshFd + 1, NULL, &fds, NULL, &to);
            }
            else {
                /* waiting on the peer's window adjust or kex packets */
                select((int)sshFd + 1, &fds, NULL, NULL, &to);
            }

            /* process what came in, otherwise the window never opens and
             * the rekey never finishes, and the send can not progress */
            if (wolfSSH_worker(ssh, NULL) < 0) {
                int err = wolfSSH_get_error(ssh);

                /* A peer EOF during the final flush is expected. */
                if (err != WS_WANT_READ && err != WS_WANT_WRITE &&
                        err != WS_CHAN_RXD && err != WS_REKEYING &&
                        err != WS_EOF) {
                    wolfSSH_Log(WS_LOG_ERROR,
                        "[SSHD] Issue draining connection on final flush");
                    return -1;
                }
            }
            tries++;
            continue;
        }

        if (cnt_w < 0) {
            wolfSSH_Log(WS_LOG_ERROR,
                "[SSHD] Issue sending final shell output");
            return -1;
        }

        sz -= cnt_w;
        if (sz > 0) {
            WMEMMOVE(buf, buf + cnt_w, sz);
            tries++;
        }
    }

    if (sz > 0) {
        wolfSSH_Log(WS_LOG_ERROR, "[SSHD] Unable to send all of the final "
            "shell output, %d bytes dropped", sz);
        return -1;
    }

    return 0;
}

/* Set the session variables OpenSSH sets: the client's address and port, the
 * server's, and the terminal when the shell runs on one. Returns WS_SUCCESS on
 * success. */
static int SHELL_SetSessionEnv(WS_SOCKET_T sockFd)
{
    int ret = WS_SUCCESS;
    struct sockaddr_storage peer;
    struct sockaddr_storage local;
    socklen_t peerSz = (socklen_t)sizeof(peer);
    socklen_t localSz = (socklen_t)sizeof(local);
    /* room for an IPv6 scope id */
    char peerHost[INET6_ADDRSTRLEN + 16];
    char localHost[INET6_ADDRSTRLEN + 16];
    char peerPort[6];
    char localPort[6];
    /* each sizeof counts a NUL: room for the three spaces and the last NUL */
    char value[sizeof(peerHost) + sizeof(localHost) + 2 * sizeof(peerPort)];
    const char* tty;

    /* Drop the daemon's own values, which the session would inherit */
    if (unsetenv("SSH_CLIENT") != 0 || unsetenv("SSH_CONNECTION") != 0 ||
            unsetenv("SSH_TTY") != 0) {
        ret = WS_FATAL_ERROR;
    }
    if (ret == WS_SUCCESS &&
            getpeername(sockFd, (struct sockaddr*)&peer, &peerSz) == 0 &&
            getsockname(sockFd, (struct sockaddr*)&local, &localSz) == 0 &&
            getnameinfo((struct sockaddr*)&peer, peerSz, peerHost,
                sizeof(peerHost), peerPort, sizeof(peerPort),
                NI_NUMERICHOST | NI_NUMERICSERV) == 0 &&
            getnameinfo((struct sockaddr*)&local, localSz, localHost,
                sizeof(localHost), localPort, sizeof(localPort),
                NI_NUMERICHOST | NI_NUMERICSERV) == 0) {
        WSNPRINTF(value, sizeof(value), "%s %s %s", peerHost, peerPort,
            localPort);
        if (setenv("SSH_CLIENT", value, 1) != 0) {
            ret = WS_FATAL_ERROR;
        }
        WSNPRINTF(value, sizeof(value), "%s %s %s %s", peerHost, peerPort,
            localHost, localPort);
        if (ret == WS_SUCCESS && setenv("SSH_CONNECTION", value, 1) != 0) {
            ret = WS_FATAL_ERROR;
        }
    }
    else if (ret == WS_SUCCESS) {
        wolfSSH_Log(WS_LOG_WARN,
            "[SSHD] No connection addresses for SSH_CLIENT and SSH_CONNECTION");
    }

    tty = ttyname(STDIN_FILENO);
    if (ret == WS_SUCCESS && tty != NULL && setenv("SSH_TTY", tty, 1) != 0) {
        ret = WS_FATAL_ERROR;
    }

    return ret;
}


/* handles creating a new shell env. and maintains SSH connection for incoming
 * user input as well as output of the shell.
 * return WS_SUCCESS on success */
static int SHELL_Subsystem(WOLFSSHD_CONNECTION* conn, WOLFSSH* ssh,
    WPASSWD* pPasswd, WOLFSSHD_CONFIG* usrConf, const char* subCmd)
{
    WS_SOCKET_T sshFd = 0;
    int rc;
    WS_SOCKET_T childFd = 0;
    int stdoutPipe[2], stderrPipe[2];
    int stdinPipe[2];
    pid_t childPid;

#ifndef WOLFSSHD_SHELL_BUFFER_SZ
    /* default to try and read max packet size */
    #define WOLFSSHD_SHELL_BUFFER_SZ 32768
#endif
#ifndef MAX_IDLE_COUNT
    #define MAX_IDLE_COUNT 2
#endif
    byte shellBuffer[WOLFSSHD_SHELL_BUFFER_SZ];
    byte channelBuffer[WOLFSSHD_SHELL_BUFFER_SZ];
    const char* forcedCmd;
    SHELL_BACKLOG backlog;
    int   wantWrite  = 0;
    int   peerConnected = 1;
    int   stdoutEmpty = 0;
    int   stderrEmpty = 0;
    int   ptyReq = 0;
    int   childInSz = 0;  /* Bytes read off the channel into channelBuffer
                           * that the child has yet to take. The read is
                           * destructive, so what a short write leaves is
                           * carried to the next pass.  */
    int   childInIdx = 0; /* How much of those the child has taken.  */
    int   drainPipes = 1;

    backlog.len = 0;
    backlog.state = SHELL_SEND_READY;
    backlog.ext = 0;

    childFd = -1;
    stdoutPipe[0] = -1;
    stdoutPipe[1] = -1;
    stderrPipe[0] = -1;
    stderrPipe[1] = -1;
    stdinPipe[0] = -1;
    stdinPipe[1] = -1;

    forcedCmd = GetEffectiveForcedCmd(conn, usrConf);

    ptyReq = SHELL_IsPty(ssh);
    if (ptyReq < 0) {
        wolfSSH_Log(WS_LOG_ERROR, "[SSHD] Failure get channel PTY state");
        return WS_FATAL_ERROR;
    }

    /* do not overwrite a forced command with 'exec' sub shell. Only set the
     * 'exec' command when no forced command is set */
    if (forcedCmd == NULL) {
        forcedCmd = subCmd;
    }

    if (ForcedCmdIsInternalSftp(forcedCmd)) {
        wolfSSH_Log(WS_LOG_ERROR,
                                "[SSHD] Only SFTP connections allowed for user "
                                "%s", wolfSSH_GetUsername(ssh));
        return WS_FATAL_ERROR;
    }

    /* temporarily elevate permissions to get users information */
    if (wolfSSHD_AuthRaisePermissions(conn->auth) != WS_SUCCESS) {
        wolfSSH_Log(WS_LOG_ERROR, "[SSHD] Failure to raise permissions for auth");
        return WS_FATAL_ERROR;
    }


    /* create pipes for stdout and stderr */
    if (!ptyReq || forcedCmd) {
        if (pipe(stdoutPipe) != 0) {
            wolfSSH_Log(WS_LOG_ERROR, "[SSHD] Issue creating stdout pipe");
            if (wolfSSHD_AuthReducePermissions(conn->auth) != WS_SUCCESS) {
                wolfSSH_Log(WS_LOG_ERROR,
                        "[SSHD] Error lowering permissions level");
                exit(1);
            }
            return WS_FATAL_ERROR;
        }
        if (pipe(stderrPipe) != 0) {
            close(stdoutPipe[0]);
            close(stdoutPipe[1]);
            wolfSSH_Log(WS_LOG_ERROR, "[SSHD] Issue creating stderr pipe");
            if (wolfSSHD_AuthReducePermissions(conn->auth) != WS_SUCCESS) {
                wolfSSH_Log(WS_LOG_ERROR,
                        "[SSHD] Error lowering permissions level");
                exit(1);
            }
            return WS_FATAL_ERROR;
        }
        if (pipe(stdinPipe) != 0) {
            close(stdoutPipe[0]);
            close(stdoutPipe[1]);
            close(stderrPipe[0]);
            close(stderrPipe[1]);
            wolfSSH_Log(WS_LOG_ERROR, "[SSHD] Issue creating stdin pipe");
            if (wolfSSHD_AuthReducePermissions(conn->auth) != WS_SUCCESS) {
                wolfSSH_Log(WS_LOG_ERROR,
                        "[SSHD] Error lowering permissions level");
                exit(1);
            }
            return WS_FATAL_ERROR;
        }
    }
    else {
        /* A pty session has no stderr pipe for the loop to wait on. */
        stderrEmpty = 1;
    }

    /* Before the fork, so a child that exits at once clears ChildRunning */
    signal(SIGCHLD, ChildSig);
    ChildRunning = 1;
    childPid = forkpty(&childFd, NULL, NULL, NULL);
    if (childPid < 0) {
        /* forkpty failed, so return */
        ChildRunning = 0;
        wolfSSH_Log(WS_LOG_ERROR, "[SSHD] Issue creating new forkpty");
        if (!ptyReq || forcedCmd) {
            close(stdoutPipe[0]);
            close(stdoutPipe[1]);
            close(stderrPipe[0]);
            close(stderrPipe[1]);
            close(stdinPipe[0]);
            close(stdinPipe[1]);
            stdoutPipe[0] = -1;
            stdoutPipe[1] = -1;
            stderrPipe[0] = -1;
            stderrPipe[1] = -1;
            stdinPipe[0]  = -1;
            stdinPipe[1]  = -1;
        }
        if (wolfSSHD_AuthReducePermissions(conn->auth) != WS_SUCCESS) {
            wolfSSH_Log(WS_LOG_ERROR,
                    "[SSHD] Error lowering permissions level");
            exit(1);
        }
        return WS_FATAL_ERROR;
    }
    else if (childPid == 0) {
        /* Child process. Any setup failure below exit(1)s rather than returning
         * into the connection handler while still at a raised privilege level. */
        const char *args[] = {"-sh", NULL, NULL, NULL};
        const char* cmd;
        char shell[MAX_COMMAND_SZ];
        char* userName;
        int ret;
        int chrooted;

        signal(SIGINT,  SIG_DFL);
        signal(SIGCHLD, SIG_DFL);

        /* The shell needs none of the session, so drop the host key and the
         * session keys this image inherited before giving up root. The
         * command can live in the session, so keep a copy of it. */
        userName = WSTRDUP(wolfSSH_GetUsername(ssh), NULL, DYNTYPE_SSHD);
        if (forcedCmd != NULL) {
            forcedCmd = WSTRDUP(forcedCmd, NULL, DYNTYPE_SSHD);
            if (forcedCmd == NULL) {
                wolfSSH_Log(WS_LOG_ERROR,
                    "[SSHD] Error copying forced command");
                exit(1);
            }
        }
        if (userName == NULL) {
            wolfSSH_Log(WS_LOG_ERROR, "[SSHD] Error copying user name");
            exit(1);
        }
        wolfSSH_free(ssh);
        ssh = NULL;
        wolfSSH_CTX_free(conn->ctx);
        conn->ctx = NULL;

        if (!ptyReq || forcedCmd) {
            close(stdoutPipe[0]);
            close(stderrPipe[0]);
            close(stdinPipe[1]);
            stdoutPipe[0] = -1;
            stderrPipe[0] = -1;
            stdinPipe[1]  = -1;

            if (dup2(stdinPipe[0], STDIN_FILENO) == -1) {
                wolfSSH_Log(WS_LOG_ERROR,
                    "[SSHD] Error redirecting stdin pipe");
                exit(1);
            }
            if (dup2(stdoutPipe[1], STDOUT_FILENO) == -1) {
                wolfSSH_Log(WS_LOG_ERROR,
                    "[SSHD] Error redirecting stdout pipe");
                exit(1);
            }
            if (dup2(stderrPipe[1], STDERR_FILENO) == -1) {
                wolfSSH_Log(WS_LOG_ERROR,
                    "[SSHD] Error redirecting stderr pipe");
                exit(1);
            }
        }

        /* Before the chroot, which may hide the terminal's name */
        if (SHELL_SetSessionEnv(conn->fd) != WS_SUCCESS) {
            wolfSSH_Log(WS_LOG_ERROR, "[SSHD] Error setting session variables");
            exit(1);
        }

        /* set additional groups if needed */
        if (wolfSSHD_AuthSetGroups(conn->auth, userName,
                pPasswd->pw_gid) != WS_SUCCESS) {
            wolfSSH_Log(WS_LOG_ERROR, "[SSHD] Error setting groups");
            exit(1);
        }

        rc = SetupChroot(usrConf);
        chrooted = (rc == 1);
        if (rc < 0) {
            wolfSSH_Log(WS_LOG_ERROR, "[SSHD] Error setting chroot");
            exit(1);
        }
        else if (chrooted) {
            rc = chdir("/");
            if (rc != 0) {
                wolfSSH_Log(WS_LOG_ERROR,
                    "[SSHD] Error going to / after chroot");
                exit(1);
            }
        }

        if (wolfSSHD_AuthReducePermissionsUser(conn->auth, pPasswd->pw_uid,
            pPasswd->pw_gid) != WS_SUCCESS) {
            wolfSSH_Log(WS_LOG_ERROR, "[SSHD] Error setting user ID");
            exit(1);
        }

        setenv("HOME", pPasswd->pw_dir, 1);
        setenv("LOGNAME", pPasswd->pw_name, 1);
        setenv("SHELL", pPasswd->pw_shell, 1);

        /* login shell argv[0] is "-" plus the basename, which fits even when
         * the whole path would not */
        {
            const char* base = pPasswd->pw_shell;
            const char* slash;

            while ((slash = WSTRCHR(base, '/')) != NULL) {
                base = slash + 1;
            }
            if (WSTRLEN(base) + 1 < sizeof(shell)) {
                shell[0] = '-';
                WSTRNCPY(shell + 1, base, sizeof(shell) - 2);
                shell[sizeof(shell) - 1] = 0;
                args[0] = shell;
            }
        }

        rc = chdir(pPasswd->pw_dir);
        if (rc != 0) {
            /* not error'ing out if unable to find home directory. Like
             * OpenSSH, a chroot without the home dir falls back to "/"
             * quietly. */
            if (!chrooted) {
                wolfSSH_Log(WS_LOG_ERROR, "[SSHD] Error going to user home "
                    "dir %s, using /", pPasswd->pw_dir);
            }
            if (chdir("/") != 0) {
                wolfSSH_Log(WS_LOG_ERROR, "[SSHD] Error going to /");
            }
        }

        /* default to /bin/sh if user shell is not set; exec pw_shell itself,
         * a copy into a fixed buffer would truncate a long path */
        if (pPasswd->pw_shell && WSTRLEN(pPasswd->pw_shell)) {
            cmd = pPasswd->pw_shell;
        }
        else {
            cmd = "/bin/sh";
        }

        errno = 0;
        if (forcedCmd) {
            args[1] = "-c";
            args[2] = forcedCmd;
            ret = execv(cmd, (char**)args);
            close(stdoutPipe[1]);
            close(stderrPipe[1]);
            close(stdinPipe[1]);
        }
        else if (!ptyReq) {
            ret = execv(cmd, (char**)args);
            close(stdoutPipe[1]);
            close(stderrPipe[1]);
            close(stdinPipe[1]);
        }
        else { /* open interactive shell */
            ret = execv(cmd, (char**)args);
        }
        if (ret) {
            wolfSSH_Log(WS_LOG_ERROR, "[SSHD] Issue opening shell");
            exit(1);
        }
        exit(ret); /* exit child process and close down SSH connection */
    }

    sshFd = wolfSSH_get_fd(ssh);

    struct termios tios;
    word32 shellChannelId = 0;
    WOLFSSH_CHANNEL* shellChannel;

    /* Off the channel list, not DEFAULT_NEXT_CHANNEL, which a build can
     * override. The session channel is the only one open here. lastRxId is
     * no use: no request path sets it. A wrong id drops the peer's input. */
    shellChannel = wolfSSH_ChannelNext(ssh, NULL);
    if (shellChannel == NULL || wolfSSH_ChannelGetId(shellChannel,
            &shellChannelId, WS_CHANNEL_ID_SELF) != WS_SUCCESS) {
        /* The shell child is already forked, and nothing below can reach the
         * peer without an id to address, so take it down with us. */
        wolfSSH_Log(WS_LOG_ERROR, "[SSHD] No session channel to service");
        SHELL_AbortChild(childPid, &childFd, stdoutPipe, stderrPipe,
            stdinPipe);
        if (wolfSSHD_AuthReducePermissions(conn->auth) != WS_SUCCESS) {
            wolfSSH_Log(WS_LOG_ERROR,
                    "[SSHD] Error lowering permissions level");
            exit(1);
        }
        return WS_FATAL_ERROR;
    }

    signal(SIGINT, SIG_DFL);

    rc = tcgetattr(childFd, &tios);
    if (rc == 0) {
        rc = tcsetattr(childFd, TCSAFLUSH, &tios);
    }
    if (rc != 0) {
        wolfSSH_Log(WS_LOG_ERROR, "[SSHD] Error setting up the shell's pty");
        SHELL_AbortChild(childPid, &childFd, stdoutPipe, stderrPipe,
            stdinPipe);
        if (wolfSSHD_AuthReducePermissions(conn->auth) != WS_SUCCESS) {
            wolfSSH_Log(WS_LOG_ERROR,
                    "[SSHD] Error lowering permissions level");
            exit(1);
        }
        return WS_FATAL_ERROR;
    }

    /* Drop privileges only after the checks above, which may have to kill
     * the child while it is still root. */
    if (wolfSSHD_AuthReducePermissionsUser(conn->auth, pPasswd->pw_uid,
        pPasswd->pw_gid) != WS_SUCCESS) {
        wolfSSH_Log(WS_LOG_ERROR, "[SSHD] Error setting user ID");
        /* could not drop to the authenticated user; kill the already
         * forked shell child and terminate the per-connection process
         * rather than continue at a higher privilege level */
        kill(childPid, SIGKILL);
        exit(1);
    }

    /* set initial size of terminal based on saved size */
#if defined(HAVE_SYS_IOCTL_H)
    if (ssh->modesSz > 0 &&
            wolfSSH_DoModes(ssh->modes, ssh->modesSz, childFd) != 0) {
        wolfSSH_Log(WS_LOG_ERROR, "[SSHD] Error applying terminal modes");
    }
    {
        struct winsize s;

        WMEMSET(&s, 0, sizeof(s));
        s.ws_col = ssh->widthChar;
        s.ws_row = ssh->heightRows;
        s.ws_xpixel = ssh->widthPixels;
        s.ws_ypixel = ssh->heightPixels;

        ioctl(childFd, TIOCSWINSZ, &s);
    }
#endif

    wolfSSH_SetTerminalResizeCtx(ssh, (void*)&childFd);
    if (!ptyReq || forcedCmd) {
        close(stdoutPipe[1]);
        close(stderrPipe[1]);
        close(stdinPipe[0]);
    }

    /* The loop below is the only reader of the child's output, so it must
     * never be the thing waiting on the child. A descriptor that cannot be
     * made non-blocking keeps the old behaviour: the write can stall, which
     * is still better than dropping the peer's input on the floor. The read
     * paths already treat EAGAIN as nothing to report. */
    (void)SHELL_SetNonBlocking((!ptyReq || forcedCmd) ?
            stdinPipe[1] : childFd);

    /* The pipes hold the loop through peerConnected, which the foot clears
     * only at EOF on both: a background process holding either write end
     * keeps the session open, as OpenSSH does. A closed channel clears it
     * too, and then nothing read from them can be sent. */
    while (ChildRunning || backlog.len || peerConnected) {
        byte tmp[2];
        fd_set readFds;
        fd_set writeFds;
        WS_SOCKET_T maxFd;
        int cnt_r;
        int cnt_w;
        WOLFSSH_CHANNEL* current;
        int pending = 0;
        int childStalled = 0; /* The child would not take the rest of what it
                               * is owed on this pass.  */

        if (backlog.len && backlog.state == SHELL_SEND_NEVER) {
            wolfSSH_Log(WS_LOG_ERROR,
                "[SSHD] Channel will not take the shell output");
            kill(childPid, SIGINT);
            break;
        }

        FD_ZERO(&readFds);
        FD_SET(sshFd, &readFds);
        maxFd = sshFd;

        FD_ZERO(&writeFds);
        /* Only queued output waits on writability. */
        if (wantWrite) {
            FD_SET(sshFd, &writeFds);
        }

        /* Buffered shell input is a wake condition in its own right.
         * wolfSSH_stream_peek() goes blind once the channel is at EOF, so
         * leaning on it alone would park undrained bytes in a select() that
         * nothing else can wake. */
        current = wolfSSH_ChannelFind(ssh, shellChannelId, WS_CHANNEL_ID_SELF);
        if (current != NULL
                && current->inputBuffer.length > current->inputBuffer.idx) {
            pending = 1;
        }

        if (!pending && wolfSSH_stream_peek(ssh, tmp, 1) > 0) {
            pending = 1; /* found some pending SSH data */
        }

        /* Watch the child's output only on a pass that would read it. A held
         * backlog skips those reads, and an exited child's pipe is always
         * ready, so watching it then spins. A pipe that has reported EOF
         * stays ready for the same reason: drop it once it has. */
        if (!backlog.len) {
            if (!ptyReq || forcedCmd) {
                if (!stdoutEmpty) {
                    FD_SET(stdoutPipe[0], &readFds);
                    if (stdoutPipe[0] > maxFd)
                        maxFd = stdoutPipe[0];
                }

                if (!stderrEmpty) {
                    FD_SET(stderrPipe[0], &readFds);
                    if (stderrPipe[0] > maxFd)
                        maxFd = stderrPipe[0];
                }
            }
            else if (!stdoutEmpty) {
                FD_SET(childFd, &readFds);
                if (childFd > maxFd)
                    maxFd = childFd;
            }
        }

        /* Bytes the child has not taken yet: wait for it to make room. */
        if (childInIdx < childInSz) {
            int childIn = (!ptyReq || forcedCmd) ? stdinPipe[1] : childFd;

            if (childIn != -1) {
                FD_SET(childIn, &writeFds);
                if (childIn > maxFd)
                    maxFd = childIn;
            }
        }

        {
            struct timeval noWait;
            struct timeval* timeout = NULL;

            if (backlog.len && backlog.state == SHELL_SEND_READY) {
                noWait.tv_sec = 0;
                noWait.tv_usec = 0;
                timeout = &noWait;
            }
            else if (pending && childInIdx == childInSz && !backlog.len) {
                /* the drain needs the child caught up and no backlog held */
                noWait.tv_sec = 0;
                noWait.tv_usec = 0;
                timeout = &noWait;
            }
            else if (stdoutEmpty && stderrEmpty && !backlog.len) {
                /* The child's output is drained and nothing is held. With the
                 * child gone the foot of the loop ends the session this pass,
                 * so do not wait on a peer that has nothing left to send.
                 * While it is still running its SIGCHLD is the only wake left,
                 * and one handled between the test here and the call below
                 * would not interrupt it, so bound that wait. */
                noWait.tv_sec = ChildRunning ? 1 : 0;
                noWait.tv_usec = 0;
                timeout = &noWait;
            }

            rc = select((int)maxFd + 1, &readFds, &writeFds, NULL, timeout);
            if (rc == -1) {
                /* Signal (e.g. SIGCHLD from child exit) interrupted select.
                 * Re-evaluate the loop condition so a held backlog and the
                 * remaining pipe contents still get drained. */
                if (errno == EINTR)
                    continue;
                break;
            }
        }

        if (wantWrite || backlog.len || pending || childInIdx < childInSz
                || FD_ISSET(sshFd, &readFds)) {
            word32 avail;

            wantWrite = 0;
            /* The worker services the transport. What lands on the shell
               channel is handed to the child by the drain below, which names
               the channel itself, so the id the worker would report here is
               not needed. */
            cnt_r = wolfSSH_worker(ssh, NULL);
            if (wolfSSH_OutputPending(ssh)) {
                wantWrite = 1;
            }
            if (cnt_r < 0) {
                if (cnt_r == WS_CHAN_RXD) {
                    /* Arrival only; the drain below owns the read. */
                }
                else if (cnt_r == WS_CHANNEL_CLOSED) {
                    /* The peer closed the channel, so nothing more can
                     * reach the child, and the drain below is skipped on
                     * this pass. The library keeps the channel while it
                     * holds unread data: with a pipe that data is dropped,
                     * since stdin is closed here; with a pty, a later pass
                     * can still hand it to the shell. Close the pipe here or
                     * the child blocks forever on input that cannot come. */
                    if (stdinPipe[1] != -1 && (!ptyReq || forcedCmd)) {
                        close(stdinPipe[1]);
                        stdinPipe[1] = -1;
                        /* Nothing left to write it to. */
                        childInIdx = 0;
                        childInSz = 0;
                    }
                    if (backlog.len)
                        backlog.state = SHELL_SEND_NEVER;
                    peerConnected = 0;
                    continue;
                }
                else if (cnt_r == WS_EOF) {
                    /* Half-close, handled below. */
                }
                else if (cnt_r == WS_REKEYING) {
                    continue;
                }
                else if (cnt_r == WS_WANT_WRITE) {
                    /* Transient; the queue drives the write side. */
                }
                else if (cnt_r != WS_FATAL_ERROR
                        || (wolfSSH_get_error(ssh) != WS_WANT_READ
                            && wolfSSH_get_error(ssh) != WS_WANT_WRITE)) {
                    /* unexpected error, kill off child process */
                    kill(childPid, SIGKILL);
                    break;
                }
            }

            /* The shell channel's own buffer, looked up again because the
             * worker above can retire it. */
            current = wolfSSH_ChannelFind(ssh, shellChannelId,
                WS_CHANNEL_ID_SELF);
            avail = (current != NULL) ?
                current->inputBuffer.length - current->inputBuffer.idx : 0;

            /* Hand over what the peer sent, this pass or left buffered
             * while the window was full; this is the only copy. Gated on
             * backlog.len, not because the buffers overlap -- shellBuffer
             * and channelBuffer are disjoint. While the peer will not take
             * the child's output, pulling more off the channel only parks it
             * somewhere the shutdown path cannot see. The backlog clears as
             * soon as the peer reads. One buffer at a time: what the child
             * will not take yet is carried to the next pass. */
            if (childInIdx == childInSz && avail > 0 && !backlog.len) {
                cnt_r = wolfSSH_ChannelIdRead(ssh, shellChannelId,
                    channelBuffer, sizeof channelBuffer);
                if (cnt_r <= 0)
                    break;

                /* The credit that read issued may still be queued. */
                if (wolfSSH_OutputPending(ssh))
                    wantWrite = 1;

                childInIdx = 0;
                childInSz = cnt_r;

                /* Data behind the peer's EOF, RFC 4254 section 5.3. Stdin
                 * is gone, so drop it rather than write to fd -1 and end the
                 * session on an EBADF. */
                if ((!ptyReq || forcedCmd) && stdinPipe[1] == -1)
                    childInIdx = childInSz;

                avail = current->inputBuffer.length - current->inputBuffer.idx;
            }

            /* The read took the bytes off the channel, so this is the only
             * copy: a short write has to be finished, not dropped. The
             * descriptor is non-blocking, so a child that has stopped
             * reading leaves the rest here for the next pass rather than
             * parking this loop inside write() -- which is the deadlock,
             * since the child stops reading exactly when its output has
             * nowhere to go and only this loop can empty it. */
            while (childInIdx < childInSz) {
                if (!ptyReq || forcedCmd) {
                    cnt_w = (int)write(stdinPipe[1], channelBuffer + childInIdx,
                        childInSz - childInIdx);
                }
                else {
                    cnt_w = (int)write(childFd, channelBuffer + childInIdx,
                        childInSz - childInIdx);
                }
                if (cnt_w <= 0) {
                    /* errno only speaks for a -1 return. */
                    if (cnt_w < 0 && errno == EINTR)
                        continue;
                    if (cnt_w < 0
                            && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                        childStalled = 1;
                    }
                    break;
                }
                childInIdx += cnt_w;
            }
            if (childInIdx < childInSz && !childStalled)
                break;
            if (childInIdx == childInSz) {
                childInIdx = 0;
                childInSz = 0;
            }

            /* Peer done sending: close the child's stdin, but only once what
             * it already sent has been handed over. Closing early drops it
             * and the next write lands on fd -1. A channel that is gone is
             * the peer being done too -- DoChannelClose() retires it, or a
             * read retires it once its data is drained -- and the id was
             * validated at entry, so a miss here cannot mean a wrong
             * id. Leaving the pipe open then would block the child forever on
             * a stdin nothing will ever close. */
            if (stdinPipe[1] != -1 && (!ptyReq || forcedCmd)) {
                if (current == NULL
                        || (wolfSSH_ChannelGetEof(current) && avail == 0
                            && childInIdx == childInSz)) {
                    /* SSH is done, close stdin pipe to child process */
                    close(stdinPipe[1]);
                    stdinPipe[1] = -1;
                }
            }
        }

        /* bytes a previous send did not take, retried before reading more */
        if (backlog.len) {
            if (backlog.ext) {
                cnt_w = wolfSSH_extended_data_send(ssh, shellBuffer,
                        backlog.len);
            }
            else {
                cnt_w = wolfSSH_ChannelIdSend(ssh, shellChannelId,
                        shellBuffer, backlog.len);
            }
            if (wolfSSH_OutputPending(ssh)) {
                wantWrite = 1;
            }
            if (cnt_w < 0) {
                if (cnt_w != WS_WINDOW_FULL && cnt_w != WS_REKEYING
                        && cnt_w != WS_WANT_WRITE) {
                    kill(childPid, SIGINT);
                    break;
                }
                backlog.state = SHELL_BacklogState(ssh, cnt_w, shellChannelId);
                continue;
            }
            else {
                backlog.len -= cnt_w;
                if (backlog.len > 0) {
                    WMEMMOVE(shellBuffer, shellBuffer + cnt_w, backlog.len);
                    backlog.state = SHELL_BacklogState(ssh, cnt_w,
                            shellChannelId);
                    continue;
                }
                else {
                    backlog.len = 0;
                    backlog.state = SHELL_SEND_READY;
                    backlog.ext = 0;
                }
            }
        }

        if (!ptyReq || forcedCmd) {
            if (FD_ISSET(stderrPipe[0], &readFds)) {
                cnt_r = (int)read(stderrPipe[0], shellBuffer,
                    sizeof shellBuffer);
                /* errno only speaks for a -1 return. A 0 is EOF and leaves
                 * it alone, so testing it there reads whatever the last
                 * call left -- an EINTR from the child's SIGCHLD ends the
                 * loop with the peer's output still queued. */
                if (cnt_r < 0) {
                    int err = errno;
                    if (err != EINTR && err != EAGAIN
                            && err != EWOULDBLOCK) {
                        break;
                    }
                }
                else if (cnt_r == 0) {
                    stderrEmpty = 1;
                }
                else {
                    if (cnt_r > 0) {
                        cnt_w = wolfSSH_extended_data_send(ssh, shellBuffer,
                            cnt_r);
                        if (wolfSSH_OutputPending(ssh)) {
                            wantWrite = 1;
                        }
                        if (cnt_w > 0 && cnt_w < cnt_r) { /* partial send */
                            backlog.len = cnt_r - cnt_w;
                            backlog.ext = 1;
                            backlog.state = SHELL_BacklogState(ssh, cnt_w,
                                    shellChannelId);
                            WMEMMOVE(shellBuffer, shellBuffer + cnt_w,
                                backlog.len);
                            /* don't let the stdout read below trample the
                             * buffered stderr remainder */
                            continue;
                        }
                        else if (cnt_w == WS_WINDOW_FULL ||
                                 cnt_w == WS_REKEYING
                                 || cnt_w == WS_WANT_WRITE) {
                            backlog.len = cnt_r;
                            backlog.ext = 1;
                            backlog.state = SHELL_BacklogState(ssh, cnt_w,
                                    shellChannelId);
                            if (cnt_w == WS_WANT_WRITE)
                                wantWrite = 1;
                            continue;
                        }
                        else if (cnt_w < 0)
                            break;
                    }
                }
            }

            /* handle stdout */
            if (FD_ISSET(stdoutPipe[0], &readFds)) {
                cnt_r = (int)read(stdoutPipe[0], shellBuffer,
                    sizeof shellBuffer);
                /* This read will return 0 on EOF */
                if (cnt_r < 0) {
                    int err = errno;
                    if (err != EINTR && err != EAGAIN
                            && err != EWOULDBLOCK) {
                        break;
                    }
                }
                else if (cnt_r == 0) {
                    stdoutEmpty = 1;
                }
                else {
                    if (cnt_r > 0) {
                        cnt_w = wolfSSH_ChannelIdSend(ssh, shellChannelId,
                                shellBuffer, cnt_r);
                        if (wolfSSH_OutputPending(ssh)) {
                            wantWrite = 1;
                        }
                        if (cnt_w > 0 && cnt_w < cnt_r) { /* partial send */
                            backlog.len = cnt_r - cnt_w;
                            backlog.ext = 0;
                            backlog.state = SHELL_BacklogState(ssh, cnt_w,
                                    shellChannelId);
                            WMEMMOVE(shellBuffer, shellBuffer + cnt_w,
                                backlog.len);
                        }
                        else if (cnt_w == WS_WINDOW_FULL ||
                                 cnt_w == WS_REKEYING
                                 || cnt_w == WS_WANT_WRITE) {
                            backlog.len = cnt_r;
                            backlog.ext = 0;
                            backlog.state = SHELL_BacklogState(ssh, cnt_w,
                                    shellChannelId);
                            if (cnt_w == WS_WANT_WRITE)
                                wantWrite = 1;
                            continue;
                        }
                        else if (cnt_w < 0) {
                            kill(childPid, SIGINT);
                            break;
                        }
                    }
                }
            }
        }
        else {
            if (FD_ISSET(childFd, &readFds)) {
                cnt_r = (int)read(childFd, shellBuffer, sizeof shellBuffer);
                /* Treat a 0 return as EOF so the loop can shut down. */
                if (cnt_r < 0) {
                    int err = errno;
                    if (err == EIO) {
                        stdoutEmpty = 1;  /* no process has the terminal open */
                    }
                    else if (err != EINTR && err != EAGAIN
                            && err != EWOULDBLOCK) {
                        break;
                    }
                }
                else if (cnt_r == 0) {
                    stdoutEmpty = 1;
                }
                else {
                    if (cnt_r > 0) {
                        cnt_w = wolfSSH_ChannelIdSend(ssh, shellChannelId,
                                shellBuffer, cnt_r);
                        if (wolfSSH_OutputPending(ssh)) {
                            wantWrite = 1;
                        }
                        if (cnt_w > 0 && cnt_w < cnt_r) { /* partial send */
                            backlog.len = cnt_r - cnt_w;
                            backlog.ext = 0;
                            backlog.state = SHELL_BacklogState(ssh, cnt_w,
                                    shellChannelId);
                            WMEMMOVE(shellBuffer, shellBuffer + cnt_w,
                                backlog.len);
                        }
                        else if (cnt_w == WS_WINDOW_FULL ||
                                 cnt_w == WS_REKEYING
                                 || cnt_w == WS_WANT_WRITE) {
                            backlog.len = cnt_r;
                            backlog.ext = 0;
                            backlog.state = SHELL_BacklogState(ssh, cnt_w,
                                    shellChannelId);
                            if (cnt_w == WS_WANT_WRITE)
                                wantWrite = 1;
                            continue;
                        }
                        else if (cnt_w < 0) {
                            kill(childPid, SIGINT);
                            break;
                        }
                    }
                }
            }
        }

        if (!ChildRunning && peerConnected && stdoutEmpty && stderrEmpty
                && !backlog.len) {
            peerConnected = 0;
        }
    }

    /* Nothing more reaches the child's stdin, so let a reader see EOF */
    if (stdinPipe[1] != -1 && (!ptyReq || forcedCmd)) {
        close(stdinPipe[1]);
        stdinPipe[1] = -1;
    }

    /* The resize callback must not reach childFd once it is closed. */
    wolfSSH_SetTerminalResizeCtx(ssh, NULL);

    /* Close the pty master so the shell gets SIGHUP and can exit on its own */
    if (childFd >= 0) {
        close(childFd);
        childFd = -1;
    }

    /* get return value of child process */
    {
        int waitStatus;
        int tries = 0;

        do {
            rc = waitpid(childPid, &waitStatus, WNOHANG);
            if (rc == 0 && tries < WOLFSSHD_CHILD_REAP_TRIES) {
                usleep(WOLFSSHD_CHILD_REAP_WAIT_US);
                tries++;
            }
            else if (rc == 0) {
                /* Child did not exit in time; force it with SIGKILL. */
                if (kill(childPid, SIGKILL) == 0) {
                    rc = waitpid(childPid, &waitStatus, 0);
                }
                else {
                    int err = errno;

                    wolfSSH_Log(WS_LOG_ERROR, "[SSHD] Unable to kill child "
                        "process %d, errno %d", (int)childPid, err);
                    errno = err;
                    rc = -1;
                }
            }
            /* if the waitpid experienced an interrupt then try again */
        } while (rc == 0 || (rc < 0 && errno == EINTR));

        if (rc < 0) {
            wolfSSH_Log(WS_LOG_ERROR, "[SSHD] Issue waiting for child's exit "
                    "status");
        }
        else {
            word32 exitStatus = 1;

            /* A signaled child reports 128 plus the signal, as a shell does */
            if (WIFEXITED(waitStatus)) {
                exitStatus = (word32)WEXITSTATUS(waitStatus);
            }
            else if (WIFSIGNALED(waitStatus)) {
                exitStatus = 128 + (word32)WTERMSIG(waitStatus);
            }
            if (wolfSSH_SetExitStatus(ssh, exitStatus) != WS_SUCCESS) {
                wolfSSH_Log(WS_LOG_ERROR, "[SSHD] Issue setting child's exit "
                    "status");
            }
        }
    }

    /* A break can leave unsent shell output in shellBuffer; send it before
     * the pipe drain reads into shellBuffer. */
    if (backlog.len > 0) {
        if (backlog.state == SHELL_SEND_NEVER
                || SHELL_FlushOut(ssh, sshFd, shellChannelId, shellBuffer,
                    backlog.len, backlog.ext) != 0) {
            /* later pipe output would leave a gap in the stream */
            drainPipes = 0;
        }
        backlog.len = 0;
    }

    /* check for any left over data in pipes then close them */
    if (!ptyReq || forcedCmd) {
        int readSz;

        /* when the pipe can not be made non blocking skip the drain, a
         * blocking read here could hang the connection process */
        if (drainPipes && SHELL_SetNonBlocking(stdoutPipe[0]) == 0) {
            readSz = (int)read(stdoutPipe[0], shellBuffer, sizeof shellBuffer);
            if (readSz > 0) {
                SHELL_FlushOut(ssh, sshFd, shellChannelId, shellBuffer, readSz,
                    0);
            }
        }

        if (drainPipes && SHELL_SetNonBlocking(stderrPipe[0]) == 0) {
            readSz = (int)read(stderrPipe[0], shellBuffer, sizeof shellBuffer);
            if (readSz > 0) {
                SHELL_FlushOut(ssh, sshFd, shellChannelId, shellBuffer, readSz,
                    1);
            }
        }

        close(stdoutPipe[0]);
        close(stderrPipe[0]);
        if (stdinPipe[1] != -1) {
            close(stdinPipe[1]);
        }
    }

    WS_FORCEZERO(channelBuffer, sizeof channelBuffer);
    WS_FORCEZERO(shellBuffer, sizeof shellBuffer);
    (void)conn;
    return WS_SUCCESS;
}
#endif
#endif

#ifdef _WIN32
/* Cancels and frees the login grace time threadpool timer for a connection. */
static void CancelLoginTimer(WOLFSSHD_CONNECTION* conn)
{
    if (conn != NULL && conn->loginTimer != NULL) {
        /* setting the due time to NULL cancels any pending timer */
        SetThreadpoolTimer(conn->loginTimer, NULL, 0, 0);
        WaitForThreadpoolTimerCallbacks(conn->loginTimer, TRUE);
        CloseThreadpoolTimer(conn->loginTimer);
        conn->loginTimer = NULL;
    }
}

/* threadpool callback marking a connection as timed out at the grace deadline */
static VOID CALLBACK GraceTimeoutCb(PTP_CALLBACK_INSTANCE instance, PVOID ctx,
        PTP_TIMER timer)
{
    WOLFSSHD_CONNECTION* conn = (WOLFSSHD_CONNECTION*)ctx;

    if (conn != NULL) {
        /* published with an interlocked write so the connection thread reading
         * the flag in LoginGraceExpired() sees it without a data race; OR is
         * used because mingw-w64 has no InterlockedExchange8, and the flag
         * only ever transitions 0 -> 1 */
        InterlockedOr8((volatile CHAR*)&conn->timeOut, 1);
    }
    (void)instance;
    (void)timer;
}
#else
/* Set by the SIGALRM handler when the login grace time expires. A signal
 * handler may only access a volatile sig_atomic_t object, so the handler sets
 * just this flag and the accept loop observes it. */
static volatile sig_atomic_t loginGraceTimedOut = 0;

static void alarmCatch(int signum)
{
    loginGraceTimedOut = 1;
    (void)signum;
}
#endif

/* Returns non-zero once the login grace time has expired for this connection.
 * On Windows the threadpool callback records it on the connection; on POSIX the
 * SIGALRM handler sets a sig_atomic_t flag that the accept loop reads here. */
static int LoginGraceExpired(WOLFSSHD_CONNECTION* conn)
{
#ifdef _WIN32
    /* interlocked read pairs with the InterlockedOr8 in GraceTimeoutCb;
     * the OR with 0 is a read-modify-write, hence the non-const parameter */
    return InterlockedOr8((volatile CHAR*)&conn->timeOut, 0);
#else
    (void)conn;
    return (int)loginGraceTimedOut;
#endif
}

static int UserAuthResult(byte result,
        WS_UserAuthData* authData, void* userAuthResultCtx)
{
    int ret = WS_SUCCESS;
    WOLFSSHD_CONNECTION* conn = (WOLFSSHD_CONNECTION*)userAuthResultCtx;

    (void)authData;

    if (result == WOLFSSH_USERAUTH_SUCCESS) {
        /* authentication finished in time, cancel the login grace timer */
    #ifdef _WIN32
        CancelLoginTimer(conn);
    #else
        alarm(0);
    #endif
    #if defined(WOLFSSH_OSSH_CERTS) && !defined(_WIN32)
        /* Auth (incl. the user signature) has verified, so stash the cert's
         * permits and force-command now. Fail closed if the copy fails. */
        if (conn != NULL && authData != NULL &&
                authData->type == WOLFSSH_USERAUTH_PUBLICKEY &&
                authData->sf.publicKey.isOsshCert) {
            ret = wolfSSHD_AuthSetCert(conn->auth,
                    authData->sf.publicKey.permits,
                    authData->sf.publicKey.forceCommand,
                    authData->sf.publicKey.forceCommandSz);
        }
    #endif
        if (ret == WS_SUCCESS && conn != NULL) {
            EndStartup(conn);
        }
    }

    return ret;
}

#if defined(WOLFSSH_SFTP) || defined(WOLFSSH_SCP)
/* 1 when root is under forced-commands-only and its ForceCommand isn't a
 * bare "internal-sftp". The dispatch denies SCP under any ForceCommand
 * before this, so root never gets SCP there. No-op on Windows (pPasswd is
 * NULL there). */
static int IsRootTransferBlocked(WPASSWD* pPasswd, WOLFSSHD_CONFIG* usrConf)
{
#ifdef _WIN32
    (void)pPasswd;
    (void)usrConf;
    return 0;
#else
    char* forcedCmd;

    if (pPasswd == NULL || pPasswd->pw_uid != 0) {
        return 0;
    }
    if (wolfSSHD_ConfigGetPermitRoot(usrConf) !=
            WOLFSSHD_PERMIT_ROOT_FORCED_CMD) {
        return 0;
    }

    forcedCmd = wolfSSHD_ConfigGetForcedCmd(usrConf);
    return forcedCmd == NULL || ForcedCmdDeniesSftp(forcedCmd);
#endif
}

/* Logs and returns 1 if 'what' (e.g. "SFTP subsystem", "SCP session") is
 * blocked for root by IsRootTransferBlocked(); 0 otherwise. */
static int RejectRootTransfer(WPASSWD* pPasswd, WOLFSSHD_CONFIG* usrConf,
        const char* what)
{
    if (IsRootTransferBlocked(pPasswd, usrConf)) {
        wolfSSH_Log(WS_LOG_ERROR, "[SSHD] %s for root is not allowed "
            "under forced-commands-only", what);
        return 1;
    }
    return 0;
}
#endif /* WOLFSSH_SFTP || WOLFSSH_SCP */

#ifndef WOLFSSHD_HANGUP_WAITS
    /* idle waits of 50 ms each */
    #define WOLFSSHD_HANGUP_WAITS 10
#endif
#ifndef WOLFSSHD_HANGUP_SECS
    #define WOLFSSHD_HANGUP_SECS 2
#endif
#ifndef WOLFSSHD_HANGUP_BUF_SZ
    #define WOLFSSHD_HANGUP_BUF_SZ 1024
#endif
#ifndef WOLFSSHD_HANGUP_READS
    /* two default windows of queued input at WOLFSSHD_HANGUP_BUF_SZ a read */
    #define WOLFSSHD_HANGUP_READS 256
#endif

/* OpenSSH reports a server that closes ahead of it, so the client gets a
 * moment to hang up first. A peer that already answered the close and then
 * goes quiet is keeping the connection. Returns 1 once the peer is gone. */
static int PeerHungUp(SOCKET_T fd, int closeSeen)
{
    WFD_SET_TYPE recvfds;
    struct timeval timeout;
    time_t deadline;
    char buf[WOLFSSHD_HANGUP_BUF_SZ];
    int waits = 0;
    int reads = 0;
    int sel;
    int rcv;
#ifdef USE_WINDOWS_API
    int err;
#endif
    int quiet = 0;
    int gone = 0;

    deadline = WTIME(NULL) + WOLFSSHD_HANGUP_SECS;

    /* Input the client had queued is read without using up the idle waits. */
    while (!gone && !quiet && waits < WOLFSSHD_HANGUP_WAITS &&
            reads < WOLFSSHD_HANGUP_READS && WTIME(NULL) < deadline) {
        WFD_ZERO(&recvfds);
        WFD_SET(fd, &recvfds);
        timeout.tv_sec = 0;
        timeout.tv_usec = 50000;
        sel = wSelect((int)fd + 1, &recvfds, NULL, NULL, &timeout);
        if (sel > 0) {
            reads++;
            rcv = (int)recv(fd, buf, (int)sizeof(buf), 0);
            if (rcv == 0) {
                gone = 1;
            }
            else if (rcv < 0) {
            #ifdef USE_WINDOWS_API
                err = WSAGetLastError();
                if (err != WSAEWOULDBLOCK && err != WSAEINTR) {
                    gone = 1;
                }
            #else
                if (errno != EAGAIN && errno != EWOULDBLOCK &&
                        errno != EINTR) {
                    gone = 1;
                }
            #endif
            }
        }
        else {
            waits++;
            if (sel == 0) {
                quiet = closeSeen;
            }
        }
    }

    return gone;
}


/* handle wolfSSH accept and directing to correct subsystem */
#ifdef _WIN32
static DWORD HandleConnection(void* arg)
#else
static void* HandleConnection(void* arg)
#endif
{
    int ret = WS_SUCCESS;
    int error;
    int graceExpired = 0;
    int hungUp = 0;
    int sessionRan = 0;
    int closeSeen = 0;
#ifdef _WIN32
    byte threaded = 0;
#endif

    WOLFSSHD_CONNECTION* conn = NULL;
    WOLFSSH* ssh = NULL;

    if (arg == NULL) {
        ret = WS_BAD_ARGUMENT;
    }

    if (ret == WS_SUCCESS) {
        conn = (WOLFSSHD_CONNECTION*)arg;
        ssh = wolfSSH_new(conn->ctx);
        if (ssh == NULL) {
            wolfSSH_Log(WS_LOG_ERROR,
                "[SSHD] Failed to create new WOLFSSH struct");
            ret = -1;
        }
    }

    if (ret == WS_SUCCESS) {
        int select_ret = 0;
        int timedOut = 0;
        long graceTime;

        wolfSSH_set_fd(ssh, conn->fd);
        wolfSSH_SetUserAuthCtx(ssh, conn->auth);
        /* let UserAuthResult reach this connection to cancel the grace timer
         * and to reach conn->auth for the cert force-command */
        wolfSSH_SetUserAuthResultCtx(ssh, conn);
        wolfSSH_SetChannelReqCtx(ssh, conn);
    #if defined(WOLFSSH_OSSH_CERTS) && !defined(_WIN32)
        /* Unix-only: each connection is a forked child with its own copy of the
         * auth struct. Windows does not enforce OpenSSH certs. */
        wolfSSHD_AuthSetPeerIp(conn->auth, conn->ip);
    #endif

        /* arm the login grace timer */
        graceTime = wolfSSHD_AuthGetGraceTime(conn->auth);
        if (graceTime > 0) {
    #ifdef _WIN32
            FILETIME due;
            ULARGE_INTEGER rel;

            /* negative relative time, in 100 ns units */
            rel.QuadPart = (ULONGLONG)(-((LONGLONG)graceTime * 10000000LL));
            due.dwLowDateTime  = rel.LowPart;
            due.dwHighDateTime = rel.HighPart;

            conn->loginTimer = CreateThreadpoolTimer(GraceTimeoutCb, conn, NULL);
            if (conn->loginTimer == NULL) {
                /* fail closed: mark the connection as timed out so the accept
                 * loop exits immediately rather than enforcing no grace time */
                InterlockedOr8((volatile CHAR*)&conn->timeOut, 1);
                wolfSSH_Log(WS_LOG_ERROR, "[SSHD] Unable to create login grace "
                            "timer, closing connection");
            }
            else {
                SetThreadpoolTimer(conn->loginTimer, &due, 0, 0);
            }
    #else
            signal(SIGALRM, alarmCatch);
            loginGraceTimedOut = 0; /* clear any stale state before arming */
            alarm((unsigned int)graceTime);
    #endif
        }

        ret = wolfSSH_accept(ssh);
        error = wolfSSH_get_error(ssh);
        while (LoginGraceExpired(conn) == 0 && (ret != WS_SUCCESS
                && ret != WS_SCP_INIT && ret != WS_SFTP_COMPLETE)
                && (error == WS_WANT_READ || error == WS_WANT_WRITE)) {

            select_ret = tcp_select(conn->fd, 1);
            if (select_ret == WS_SELECT_RECV_READY  ||
                select_ret == WS_SELECT_ERROR_READY ||
                error      == WS_WANT_WRITE)
            {
                ret = wolfSSH_accept(ssh);
                error = wolfSSH_get_error(ssh);
            }
            else if (select_ret == WS_SELECT_TIMEOUT)
                error = WS_WANT_READ;
            else
                error = WS_FATAL_ERROR;
        }

        /* read the flag once through the accessor; on Windows this is an
         * interlocked read of the value the threadpool callback published, on
         * POSIX it is the SIGALRM handler's loginGraceTimedOut flag */
        timedOut = LoginGraceExpired(conn);
        wolfSSH_Log(WS_LOG_INFO,
                    "[SSHD] grace time = %ld timeout = %d", graceTime,
                    timedOut);
        if (graceTime > 0) {
            /* only report a grace failure when authentication did not also
             * complete in the same accept iteration */
            if (timedOut && ret != WS_SUCCESS &&
                ret != WS_SFTP_COMPLETE && ret != WS_SCP_INIT) {
                wolfSSH_Log(WS_LOG_ERROR,
                    "[SSHD] Failed login within grace period");
                graceExpired = 1;
             }

    #ifdef _WIN32
            CancelLoginTimer(conn); /* cancel any pending timer */
    #else
            alarm(0); /* cancel any alarm */
    #endif
        }

        if (ret != WS_SUCCESS && ret != WS_SFTP_COMPLETE &&
            ret != WS_SCP_INIT) {
            wolfSSH_Log(WS_LOG_ERROR,
                "[SSHD] Failed to accept WOLFSSH connection from %s error %d",
                conn->ip, ret);
        }
        else {
            /* UserAuthResult() only hears about public key logins */
            EndStartup(conn);
        }
    }

    if (ret == WS_SUCCESS || ret == WS_SFTP_COMPLETE || ret == WS_SCP_INIT) {
        WPASSWD* pPasswd = NULL;
        WOLFSSHD_CONFIG* usrConf;
        char* usr;
        const char* certCmd = NULL;
        const char* confCmd = NULL;
    #ifndef _WIN32
        WOLFSSHD_PW pwStore;

        WMEMSET(&pwStore, 0, sizeof(pwStore));
    #endif

        /* get configuration for user */
        usr     = wolfSSH_GetUsername(ssh);
        usrConf = wolfSSHD_AuthGetUserConf(conn->auth, usr, NULL, NULL,
            NULL, NULL, NULL);
        if (usrConf == NULL) {
            wolfSSH_Log(WS_LOG_ERROR,
                "[SSHD] Error getting user configuration");
            ret = WS_FATAL_ERROR;
        }

    #ifndef _WIN32
        if (ret == WS_SUCCESS || ret == WS_SFTP_COMPLETE ||
            ret == WS_SCP_INIT) {
            pPasswd = wolfSSHD_GetPwnam(usr, &pwStore);
            if (pPasswd == NULL) {
                wolfSSH_Log(WS_LOG_ERROR, "[SSHD] Error getting user info");
                ret = WS_FATAL_ERROR;
            }
        }
    #else
        WOLFSSH_UNUSED(pPasswd);
    #endif

        if (ret != WS_FATAL_ERROR) {
            switch (wolfSSH_GetSessionType(ssh)) {
                case WOLFSSH_SESSION_SHELL:
                #ifdef WOLFSSH_SHELL
                    if (ret == WS_SUCCESS) {
                        wolfSSH_Log(WS_LOG_INFO, "[SSHD] Entering new shell");
                        sessionRan = 1;
                        ret = SHELL_Subsystem(conn, ssh, pPasswd, usrConf,
                                NULL);
                    }
                #else
                    wolfSSH_Log(WS_LOG_ERROR,
                        "[SSHD] Shell support is disabled");
                    ret = WS_NOT_COMPILED;
                #endif
                    break;

                case WOLFSSH_SESSION_SUBSYSTEM:
                    /* A force-command, configured or from a certificate,
                     * overrides the requested subsystem. Only
                     * "internal-sftp" still permits SFTP. */
                    certCmd = GetCertForcedCmd(conn);
                    confCmd = wolfSSHD_ConfigGetForcedCmd(usrConf);
                    if (ForcedCmdDeniesSftp(certCmd) ||
                            ForcedCmdDeniesSftp(confCmd)) {
                        wolfSSH_Log(WS_LOG_ERROR,
                            "[SSHD] Force-command set for user %s; "
                            "denying subsystem request",
                            wolfSSH_GetUsername(ssh));
                        ret = WS_FATAL_ERROR;
                        break;
                    }

                    /* test for known subsystems */
                    switch (ret) {
                        case WS_SFTP_COMPLETE:
                        #ifdef WOLFSSH_SFTP
                            if (RejectRootTransfer(pPasswd, usrConf,
                                    "SFTP subsystem")) {
                                ret = WS_FATAL_ERROR;
                            }
                            else {
                                sessionRan = 1;
                                ret = SFTP_Subsystem(conn, ssh, pPasswd,
                                        usrConf);
                            }
                        #else
                            err_sys("SFTP not compiled in. Please use "
                                    "--enable-sftp");
                        #endif
                            break;

                        case WS_SCP_INIT:
                        #ifdef WOLFSSH_SCP
                            /* any force-command, including internal-sftp,
                             * denies SCP */
                            if (certCmd != NULL || confCmd != NULL) {
                                wolfSSH_Log(WS_LOG_ERROR,
                                    "[SSHD] Force-command set for user "
                                    "%s; denying SCP",
                                    wolfSSH_GetUsername(ssh));
                                ret = WS_FATAL_ERROR;
                            }
                            else if (RejectRootTransfer(pPasswd, usrConf,
                                    "SCP session")) {
                                ret = WS_FATAL_ERROR;
                            }
                            else {
                                /* Intentional: SCP grants no more than the
                                 * SFTP access already permitted above. */
                                sessionRan = 1;
                                ret = SCP_Subsystem(conn, ssh, pPasswd,
                                        usrConf);
                            }
                        #else
                            err_sys("SCP not compiled in. Please use "
                                    "--enable-scp");
                        #endif
                            break;

                        default:
                            wolfSSH_Log(WS_LOG_ERROR,
                                "[SSHD] Unknown or build not supporting sub"
                                "system found [%s]",
                                wolfSSH_GetSessionCommand(ssh));
                            ret = WS_NOT_COMPILED;
                    }
                    break;

                case WOLFSSH_SESSION_UNKNOWN:
                case WOLFSSH_SESSION_EXEC:
                #if defined(WOLFSSH_SHELL)
                    if (ret == WS_SUCCESS) {
                        wolfSSH_Log(WS_LOG_INFO,
                            "[SSHD] Entering exec session [%s]",
                                wolfSSH_GetSessionCommand(ssh));
                        sessionRan = 1;
                        ret = SHELL_Subsystem(conn, ssh, pPasswd, usrConf,
                                wolfSSH_GetSessionCommand(ssh));
                    }
                #endif /* WOLFSSH_SHELL */

                    /* SCP can be an exec type */
                    if (ret == WS_SCP_INIT) {
                    #ifdef WOLFSSH_SCP
                        /* any force-command denies SCP */
                        certCmd = GetCertForcedCmd(conn);
                        confCmd = wolfSSHD_ConfigGetForcedCmd(usrConf);
                        if (certCmd != NULL || confCmd != NULL) {
                            wolfSSH_Log(WS_LOG_ERROR,
                                "[SSHD] Force-command set for user %s; "
                                "denying SCP", wolfSSH_GetUsername(ssh));
                            ret = WS_FATAL_ERROR;
                        }
                        else if (RejectRootTransfer(pPasswd, usrConf,
                                "SCP session")) {
                            ret = WS_FATAL_ERROR;
                        }
                        else {
                            /* Intentional: SCP grants no more than the
                             * SFTP access already permitted above. */
                            sessionRan = 1;
                            ret = SCP_Subsystem(conn, ssh, pPasswd, usrConf);
                        }
                    #else
                        err_sys("SCP not compiled in. Please use "
                                "--enable-scp");
                    #endif
                    }
                    break;

                case WOLFSSH_SESSION_TERMINAL:
                default:
                    wolfSSH_Log(WS_LOG_ERROR,
                        "[SSHD] Unknown or build not supporting session type "
                        "found");
                    ret = WS_NOT_COMPILED;
            }
        }

        wolfSSHD_ConfigFree(usrConf);
    #ifndef _WIN32
        wolfSSHD_PwFree(&pwStore);
    #endif
    }

    error = wolfSSH_get_error(ssh);
    if (error != WS_SOCKET_ERROR_E && error != WS_FATAL_ERROR) {
        wolfSSH_Log(WS_LOG_INFO, "[SSHD] Attempting to close down connection");
        ret = wolfSSH_shutdown(ssh);
        closeSeen = (ret == WS_CHANNEL_CLOSED);
        error = wolfSSH_get_error(ssh);

        /* peer hung up, stop shutdown */
        if (ret == WS_SOCKET_ERROR_E || error == WS_SOCKET_ERROR_E) {
            ret = 0;
        }
    }

    if (conn != NULL) {
        /* The close exchange ended the session, so the half close alone
         * says the daemon is done: OpenSSH's client exits 255 on a
         * disconnect that lands before it is finished. A peer that let the
         * grace time run out is not waited on a second time. */
        if (error != WS_SOCKET_ERROR_E && !graceExpired) {
            /* Only a finished session has a client about to hang up. The
             * wait reads the socket itself, so not with a send or a rekey
             * still to finish. */
            if (sessionRan && !wolfSSH_OutputPending(ssh) &&
                    !wolfSSH_RekeyPending(ssh)) {
                hungUp = PeerHungUp(conn->fd, closeSeen);
            }
            if (!hungUp && HalfCloseAndDrain(ssh, conn->fd) == WS_WANT_READ) {
                wolfSSH_Log(WS_LOG_INFO,
                    "[SSHD] Gave up waiting for the peer to hang up, "
                    "closing the socket");
            }
        }
    }
    wolfSSH_free(ssh);
    if (conn != NULL) {
        WCLOSESOCKET(conn->fd);
    }
    wolfSSH_Log(WS_LOG_INFO, "[SSHD] Return from closing connection = %d", ret);
#ifdef _WIN32
    if (conn != NULL) {
        threaded = conn->isThreaded;
        EndStartup(conn);
        /* free the per-connection auth allocated in StartSSHD */
        wolfSSHD_AuthFreeUser(conn->auth);
    }
#endif
    WFREE(conn, NULL, DYNTYPE_SSHD);

    /* The repeat state is per connection only when each connection is its own
     * process (POSIX fork) or the lone in-process connection. Windows daemon
     * threads share it, so flushing here would clear a streak another live
     * connection thread still owns; the shutdown flush covers that path. */
#ifdef _WIN32
    if (!threaded) {
        wolfSSHDLoggingFlush();
    }
#else
    wolfSSHDLoggingFlush();
#endif

#ifdef _WIN32
    return 0;
#else
    return NULL;
#endif
}


#ifndef _WIN32
#define WOLFSSHD_STARTUP_GROW 16

/* Makes room in startupFds for one more pipe. Returns WS_SUCCESS on success. */
static int GrowStartupFds(void)
{
    struct pollfd* fds;
    word32 sz = startupFdsSz + WOLFSSHD_STARTUP_GROW;

    if (startupCount + 1 < startupFdsSz) {
        return WS_SUCCESS;
    }

    fds = (struct pollfd*)WMALLOC(sz * sizeof(*fds), NULL, DYNTYPE_SSHD);
    if (fds == NULL) {
        return WS_MEMORY_E;
    }
    WMEMSET(fds, 0, sz * sizeof(*fds));
    if (startupFds != NULL) {
        WMEMCPY(fds, startupFds, startupFdsSz * sizeof(*fds));
        WFREE(startupFds, NULL, DYNTYPE_SSHD);
    }
    startupFds = fds;
    startupFdsSz = sz;

    return WS_SUCCESS;
}

/* Closes the read end of every startup pipe. */
static void FreeStartupFds(void)
{
    word32 i;

    for (i = 1; i <= startupCount; i++) {
        close(startupFds[i].fd);
    }
    WFREE(startupFds, NULL, DYNTYPE_SSHD);
    startupFds = NULL;
    startupFdsSz = 0;
    startupCount = 0;
}
#endif

/* Applies MaxStartups to a connection just accepted. Returns 1 to drop it. */
static int DropStartup(const WOLFSSHD_CONFIG* conf)
{
    WC_RNG rng;
    word32 roll = 0;
    int rate;
    int rc;

    rate = wolfSSHD_ConfigGetDropRate(conf, (word32)startupCount);
    if (rate <= 0) {
        return 0;
    }
    if (rate >= 100) {
        return 1;
    }

    rc = wc_InitRng(&rng);
    if (rc == 0) {
        rc = wc_RNG_GenerateBlock(&rng, (byte*)&roll, sizeof(roll));
        wc_FreeRng(&rng);
    }

    return rc != 0 || (int)(roll % 100) < rate;
}

/* returns WS_SUCCESS on success */
static int NewConnection(WOLFSSHD_CONNECTION* conn)
{

    int ret = WS_SUCCESS;
#ifndef WIN32
    int pd = 0;
    int startup[2] = {-1, -1};

    if (GrowStartupFds() != WS_SUCCESS || pipe(startup) != 0) {
        wolfSSH_Log(WS_LOG_ERROR, "[SSHD] Issue creating startup pipe");
        return WS_FATAL_ERROR;
    }
    (void)fcntl(startup[0], F_SETFD, FD_CLOEXEC);
    (void)fcntl(startup[1], F_SETFD, FD_CLOEXEC);

    pd = fork();
    if (pd < 0) {
        wolfSSH_Log(WS_LOG_ERROR, "[SSHD] Issue spawning new process");
        close(startup[0]);
        close(startup[1]);
        ret = -1;
    }

    if (ret == WS_SUCCESS) {
        if (pd == 0) {
            /* child process */
            WCLOSESOCKET(conn->listenFd);
            close(startup[0]);
            FreeStartupFds();
            conn->startupFd = startup[1];
            signal(SIGINT, SIG_DFL);
            /* fork copies the parent's log suppression state; reset it so the
             * child neither drops its first message nor claims the parent's
             * repeat count. */
            logRepeats = 0;
            lastLogMsg[0] = '\0';
            (void)HandleConnection((void*)conn);
            exit(0);
        }
        else {
            /* do not wait for status of child process, and signal that the
               child can be reaped to avoid zombie processes when running in
               the foreground */
            signal(SIGCHLD, SIG_IGN);

            wolfSSH_Log(WS_LOG_INFO, "[SSHD] Spawned new process %d\n", pd);
            WCLOSESOCKET(conn->fd);

            close(startup[1]);
            startupCount++;
            startupFds[startupCount].fd = startup[0];
            startupFds[startupCount].events = POLLIN;
            startupFds[startupCount].revents = 0;

            /* the child process has its own copy of the connection, free the
               parent's copy here */
            WFREE(conn, NULL, DYNTYPE_SSHD);
        }
    }
#else
    HANDLE t;
    DWORD id;

    if (conn->isThreaded) {
        conn->inStartup = 1;
        InterlockedIncrement(&startupCount);
        t = CreateThread(NULL, 0, HandleConnection, (void*)conn, 0, &id);
        if (t == NULL) {
            EndStartup(conn);
            wolfSSH_Log(WS_LOG_ERROR, "[SSHD] Issue creating new thread");
            ret = WS_FATAL_ERROR;
        }
        else {
            wolfSSH_Log(WS_LOG_INFO, "[SSHD] Spawned new thread %lu\n",
                (unsigned long)id);
            CloseHandle(t);
        }
    }
    else {
        HandleConnection((void*)conn);
    }
#endif

    return ret;
}


/* return positive for a pending connection, 0 for none, negative on a
 * select() or poll() failure the accept loop cannot recover from */
#ifndef _WIN32
static int PendingConnection(WS_SOCKET_T fd)
{
    int ret;
    word32 i;

    if (GrowStartupFds() != WS_SUCCESS) {
        wolfSSH_Log(WS_LOG_ERROR, "[SSHD] Failed to malloc startup list");
        return WS_FATAL_ERROR;
    }
    startupFds[0].fd = fd;
    startupFds[0].events = POLLIN;

    ret = poll(startupFds, (nfds_t)(startupCount + 1),
            WOLFSSHD_TIMEOUT * 1000);
    if (ret < 0) {
        if (errno == EINTR) {
            return 0;
        }
        wolfSSH_Log(WS_LOG_ERROR, "[SSHD] TCP socket error on poll()");
        return WS_FATAL_ERROR;
    }
    if (ret == 0) {
        return 0;
    }

    /* backwards, as the last entry fills the hole a removed one leaves */
    for (i = startupCount; i > 0; i--) {
        if (startupFds[i].revents != 0) {
            close(startupFds[i].fd);
            startupFds[i] = startupFds[startupCount];
            startupCount--;
        }
    }

    if (startupFds[0].revents & POLLNVAL) {
        wolfSSH_Log(WS_LOG_ERROR, "[SSHD] Listening socket is not open");
        return WS_FATAL_ERROR;
    }
    if (startupFds[0].revents != 0) {
        wolfSSH_Log(WS_LOG_INFO, "[SSHD] Incoming TCP data found");
        return 1;
    }

    return 0;
}
#else
static int PendingConnection(WS_SOCKET_T fd)
{
    int ret;
    struct timeval t;
    fd_set r, w, e;
    WS_SOCKET_T nfds = fd + 1;

    t.tv_usec = 0;
    t.tv_sec  = WOLFSSHD_TIMEOUT;

    FD_ZERO(&r);
    FD_ZERO(&w);
    FD_ZERO(&e);

    FD_SET(fd, &r);
    errno = 0;
    ret = select((int)nfds, &r, &w, &e, &t);
    if (ret < 0) {
        /* a socket level issue happened, could just be a system call int. */
        if (errno != EINTR) {
            wolfSSH_Log(WS_LOG_ERROR, "[SSHD] TCP socket error on select()");
            return WS_FATAL_ERROR;
        }
        ret  = 0;
    }
    else if (ret > 0) {
        if (FD_ISSET(fd, &r)) {
            wolfSSH_Log(WS_LOG_INFO, "[SSHD] Incoming TCP data found");
        }
        else {
            wolfSSH_Log(WS_LOG_INFO, "[SSHD] Found TCP write or error data");
            ret = 0; /* nothing to read */
        }
    }
    return ret;
}
#endif

/* Listens on the numeric ListenAddress only. Returns WS_SUCCESS on success. */
static int SSHD_ListenOnAddress(WS_SOCKET_T* listenFd, const char* addr,
    word16 port)
{
    int ret = WS_SUCCESS;
#ifndef _WIN32
    int on = 1;
    char portStr[6];
    struct addrinfo hints;
    struct addrinfo* res = NULL;
    WS_SOCKET_T fd = -1;
#endif

#ifdef _WIN32
    (void)listenFd;
    (void)addr;
    (void)port;
    ret = WS_NOT_COMPILED;
#else
    WMEMSET(&hints, 0, sizeof(hints));
    hints.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV | AI_PASSIVE;
    hints.ai_socktype = SOCK_STREAM;
    WSNPRINTF(portStr, sizeof(portStr), "%u", (unsigned int)port);

    if (getaddrinfo(addr, portStr, &hints, &res) != 0) {
        ret = WS_FATAL_ERROR;
    }
    if (ret == WS_SUCCESS) {
        /* tcp_socket also sets up SIGPIPE handling, as tcp_listen does */
        tcp_socket(&fd, res->ai_family);
        /* As in OpenSSH, an IPv6 address takes no IPv4 connections */
        if ((res->ai_family == AF_INET6 && setsockopt(fd, IPPROTO_IPV6,
                    IPV6_V6ONLY, &on, sizeof(on)) != 0) ||
                setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on,
                    sizeof(on)) != 0 ||
                bind(fd, res->ai_addr, res->ai_addrlen) != 0 ||
                listen(fd, NUM_SOCKETS) != 0) {
            WCLOSESOCKET(fd);
            ret = WS_FATAL_ERROR;
        }
    }
    if (ret == WS_SUCCESS) {
        *listenFd = fd;
    }
    else {
        wolfSSH_Log(WS_LOG_ERROR, "[SSHD] Unable to listen on %s port %u",
            addr, (unsigned int)port);
    }
    if (res != NULL) {
        freeaddrinfo(res);
    }
#endif

    return ret;
}

int   myoptind = 0;
char* myoptarg = NULL;

#ifdef _WIN32
#include <tchar.h>
#include <shellapi.h>

SERVICE_STATUS        serviceStatus = { 0 };
SERVICE_STATUS_HANDLE serviceStatusHandle = NULL;
HANDLE                serviceStop = INVALID_HANDLE_VALUE;

#define WOLFSSHD_SERVICE_NAME  _T("wolfSSHd")


static void wolfSSHD_ServiceCb(DWORD CtrlCode)
{
    switch (CtrlCode) {
        case SERVICE_CONTROL_STOP:
            if (serviceStatus.dwCurrentState != SERVICE_RUNNING)
                break;
            serviceStatus.dwControlsAccepted = 0;
            serviceStatus.dwCurrentState = SERVICE_STOP_PENDING;
            serviceStatus.dwWin32ExitCode = 0;
            serviceStatus.dwCheckPoint = 4;

            if (SetServiceStatus(serviceStatusHandle, &serviceStatus) == FALSE) {
                wolfSSH_Log(WS_LOG_ERROR, "[SSHD] Issue setting service status");
            }

            /* send out signal that the service is stopping */
            SetEvent(serviceStop);
            break;

        default:
            break;
    }
}


/* *err is only meaningful when NULL is returned: WS_MEMORY_E on alloc
 * failure, WS_FATAL_ERROR on conversion failure. */
static char* _convertHelper(WCHAR* in, void* heap, int* err)
{
    char* ret = NULL;
    size_t needed = 0;

    *err = WS_SUCCESS;

    /* Query the exact size, including the null. An empty argument sized
     * the buffer at 0, which made the convert below fail with EINVAL. */
    if (wcstombs_s(&needed, NULL, 0, in, 0) == 0 && needed > 0) {
        ret = (char*)WMALLOC(needed, heap, DYNTYPE_SSHD);
        if (ret == NULL) {
            *err = WS_MEMORY_E;
        }
        else {
            size_t numConv = 0;
            if (wcstombs_s(&numConv, ret, needed, in, needed) != 0) {
                WFREE(ret, heap, DYNTYPE_SSHD);
                ret = NULL;
                *err = WS_FATAL_ERROR;
            }
        }
    }
    else {
        *err = WS_FATAL_ERROR;
    }
    return ret;
}

/* free the argv/cmdArgs buffers built from the wide command line. Safe to
 * call on partially initialized state: NULL argv or cmdArgs is ignored. */
static void _freeWinArgs(char** argv, DWORD argc, LPWSTR* cmdArgs)
{
    DWORD z;

    if (argv != NULL) {
        for (z = 0; z < argc; z++) {
            WFREE(argv[z], NULL, DYNTYPE_SSHD);
        }
        WFREE(argv, NULL, DYNTYPE_SSHD);
    }
    if (cmdArgs != NULL) {
        LocalFree(cmdArgs);
    }
}

static void StartSSHD(DWORD argc, LPTSTR* wargv)
#else
static int StartSSHD(int argc, char** argv)
#endif
{
    int ret = WS_SUCCESS;
    word16 port = 0;
    WS_SOCKET_T listenFd = 0;
    int ch;
    WOLFSSHD_CONFIG* conf = NULL;
    WOLFSSHD_AUTH* auth = NULL;
    WOLFSSH_CTX* ctx = NULL;
    byte isDaemon = 1;
    byte testMode = 0;

    const char* configFile = "/etc/ssh/sshd_config";
    const char* hostKeyFile = NULL;
    byte* banner = NULL;

    logFile = stderr;
    wolfSSH_SetLoggingCb(wolfSSHDLoggingCb);

#ifdef _WIN32
    char** argv = NULL;
    DWORD i;
    LPWSTR* cmdArgs = NULL;
    LPWSTR cmdLn;
    int cmdArgC = 0;

    /* get what the command line was and parse arguments from it */
    cmdLn   = GetCommandLineW();
    cmdArgs = CommandLineToArgvW(cmdLn, &cmdArgC);
    if (cmdArgs == NULL) {
        ret = WS_FATAL_ERROR;
    }

    if (ret == WS_SUCCESS) {
        for (i = 0; i < (DWORD)cmdArgC; i++) {
            /* cmdArgs entries are wide strings (CommandLineToArgvW); compare
             * as such instead of reinterpreting as narrow char data. */
            if (wcscmp(cmdArgs[i], L"-D") == 0) {
                isDaemon = 0;
            }
        }
    }

    if (isDaemon) {
        /* Set the logging to go to OutputDebugString */
        wolfSSH_SetLoggingCb(ServiceDebugCb);
    }

    if (ret == WS_SUCCESS) {
        /* Rebuild argv from cmdArgs, not the caller's wargv: wargv is
         * narrow data when called from main(), so it may not be a real
         * wide string. cmdArgs is always correct either way. */
        argc = (DWORD)cmdArgC;

        /* we want the arguments to be normal char strings not wchar_t */
        argv = (char**)WMALLOC(argc * sizeof(char*), NULL, DYNTYPE_SSHD);
        if (argv == NULL) {
            ret = WS_MEMORY_E;
        }
        else {
            unsigned int z;

            /* Zero first: _freeWinArgs() walks all argc slots. */
            WMEMSET(argv, 0, argc * sizeof(char*));
            for (z = 0; z < argc; z++) {
                int convErr = WS_FATAL_ERROR;

                argv[z] = _convertHelper(cmdArgs[z], NULL, &convErr);
                if (argv[z] == NULL) {
                    /* mygetopt() dereferences every entry it walks. */
                    wolfSSH_Log(WS_LOG_ERROR,
                        "[SSHD] Unable to convert argument %u, ret = %d.",
                        z, convErr);
                    ret = convErr;
                    break;
                }
            }
        }
    }
    (void)wargv;
#endif

    signal(SIGINT, interruptCatch);
    WSTARTTCP();

    if (ret == WS_SUCCESS) {
        wolfSSH_Init();
    }

    if (ret == WS_SUCCESS) {
        conf = wolfSSHD_ConfigNew(NULL);
        if (conf == NULL) {
            ret = WS_MEMORY_E;
        }
    }

    while (ret == WS_SUCCESS &&
            (ch = mygetopt(argc, argv, "?f:p:h:dDE:o:t")) != -1) {
        switch (ch) {
        case 'f':
            configFile = myoptarg;
            break;

        case 'p':
            if (ret == WS_SUCCESS) {
                if (myoptarg == NULL) {
                    ret = WS_BAD_ARGUMENT;
                    break;
                }

                ret = XATOI(myoptarg);
                if (ret < 0) {
                    fprintf(stderr, "Issue parsing port number %s\n",
                        myoptarg);
                    ret = WS_BAD_ARGUMENT;
                }
                else {
                    if (ret <= (word16)-1) {
                        port = (word16)ret;
                        ret = WS_SUCCESS;
                    }
                    else {
                        fprintf(stderr, "Port number %d too big.\n", ret);
                        ret = WS_BAD_ARGUMENT;
                    }
                }
            }
            break;

        case 'h':
            hostKeyFile = myoptarg;
            break;

        case 'd':
            debugMode = 1; /* turn on debug mode */
            wolfSSL_Debugging_ON();
            wolfSSH_Debugging_ON();
            break;

        case 'D':
            isDaemon = 0;
            break;

        case 'E':
            /* guarded like -p so a success here cannot overwrite an error an
             * earlier option recorded */
            if (ret == WS_SUCCESS) {
                ret = WFOPEN(NULL, &logFile, myoptarg, "ab");
                if (ret != 0 || logFile == WBADFILE) {
                    fprintf(stderr, "Unable to open log file %s\n", myoptarg);
                    /* option parsing continues and may log before the error
                     * is acted on, so never leave the stream NULL */
                    logFile = stderr;
                    ret = WS_FATAL_ERROR;
                }
            }
            break;

        case 'o':
        #ifdef WOLFSSH_IGNORE_UNKNOWN_CONFIG
            wolfSSH_Log(WS_LOG_DEBUG, "[SSHD] ignoring -o.");
            break;
        #else
            ShowUsage();
            #ifndef _WIN32
            return WS_FATAL_ERROR;
            #else
            _freeWinArgs(argv, argc, cmdArgs);
            return;
            #endif
        #endif

        case 't':
            testMode = 1;
            break;

        case '?':
            ShowUsage();
        #ifndef _WIN32
            return WS_SUCCESS;
        #else
            _freeWinArgs(argv, argc, cmdArgs);
            return;
        #endif

        default:
            ShowUsage();
        #ifndef _WIN32
            return WS_SUCCESS;
        #else
            _freeWinArgs(argv, argc, cmdArgs);
            return;
        #endif
        }
    }

    if (logFile == NULL) {
        logFile = stderr;
    }
#ifdef _WIN32
    /* The early -D detection (wide-string comparison of cmdArgs before
     * conversion) may have set ServiceDebugCb even when -D was supplied.
     * Now that mygetopt has been processed, restore the file-based
     * callback in any case where output should go to logFile:
     *   - isDaemon==0 running interactively, logs to logFile (stderr)
     *   - isDaemon==1 but -E was used, logs to the specified file
     * This must happen BEFORE config/SetupCTX so their log messages are
     * captured in the file (or stderr) rather than lost to
     * OutputDebugString. */
    if (!isDaemon || logFile != stderr) {
        wolfSSH_SetLoggingCb(wolfSSHDLoggingCb);
    }
#endif

    /* Must run before privilege drop so the shadow file is accessible.
     * Degrades to a fixed-cost fake hash if the shadow read fails. */
    if (ret == WS_SUCCESS && !testMode) {
        wolfSSHD_AuthInit();
    }

    if (ret == WS_SUCCESS) {
        ret = wolfSSHD_ConfigLoad(conf, configFile);
        if (ret != WS_SUCCESS) {
            wolfSSH_Log(WS_LOG_ERROR, "Error reading in configure file %s\n",
                configFile);
        }
    }

    /* port was not overridden with argument, read from config file */
    if (ret == WS_SUCCESS && port == 0) {
        port = wolfSSHD_ConfigGetPort(conf);
    }

    /* check if host key file was passed in */
    if (ret == WS_SUCCESS && hostKeyFile != NULL) {
    #if defined(WOLFSSH_CERTS) && defined(WOLFSSH_WINDOWS_CERT_STORE)
        /* The store branch in SetupCTX() wins over the file path, so an
         * accepted -h here would be silently discarded. */
        if (wolfSSHD_ConfigGetHostKeyStore(conf) != NULL) {
            wolfSSH_Log(WS_LOG_ERROR,
                "[SSHD] -h host key file conflicts with the configured "
                "wolfSSH_HostKeyStore. Use one or the other.");
            ret = WS_BAD_ARGUMENT;
        }
        else
    #endif
        {
            ret = wolfSSHD_ConfigSetHostKeyFile(conf, hostKeyFile);
        }
    }

    if (ret == WS_SUCCESS) {
        wolfSSH_Log(WS_LOG_INFO, "[SSHD] Starting wolfSSH SSHD application");
        ret = SetupCTX(conf, &ctx, &banner);
    }

    if (ret == WS_SUCCESS) {
        auth = wolfSSHD_AuthCreateUser(NULL, conf);
        if (auth == NULL) {
            wolfSSH_Log(WS_LOG_ERROR, "[SSHD] Issue creating auth struct");
            ret = WS_MEMORY_E;
        }
    }

    /* run as a daemon or service */
#ifndef WIN32
    if (ret == WS_SUCCESS && isDaemon) {
        pid_t p;

#ifdef __unix__
        /* Daemonizing in POSIX, so set a syslog based log */
        if (logFile == stderr) {
            wolfSSH_SetLoggingCb(SyslogCb);
        }
#endif
        p = fork();
        if (p < 0) {
            fprintf(stderr, "Failed to fork process\n");
            exit(EXIT_FAILURE);
        }
        if (p > 0) {
            exit(EXIT_SUCCESS); /* stop parent process */
        }

        if (setsid() < 0) {
            fprintf(stderr, "Failed to set a new session");
            ret = WS_FATAL_ERROR;
        }
        else {
            signal(SIGCHLD, ConnClose);
            p = fork();
            if (p < 0) {
                fprintf(stderr, "Failed to fork process\n");
                exit(EXIT_FAILURE);
            }
            if (p > 0) {
                exit(EXIT_SUCCESS);
            }

            /* Not umask(0): every per-connection child inherits this, and
             * nothing sets one later, so a cleared mask reaches the user's
             * shell and the SCP receive path. Files created there came out
             * 0666 and directories 0777. */
            umask(WOLFSSHD_DEFAULT_UMASK);
            if (chdir("/") < 0) {
                ret = WS_FATAL_ERROR;
            }

            if (ret == WS_SUCCESS) {
                int fd;

                fd = open("/dev/null", O_RDWR);
                if (fd < 0) {
                    ret = WS_FATAL_ERROR;
                }
                else {
                    if (dup2(fd, STDIN_FILENO) < 0 ||
                        dup2(fd, STDOUT_FILENO) < 0 ||
                        dup2(fd, STDERR_FILENO) < 0) {
                        ret = WS_FATAL_ERROR;
                    }
                    close(fd);
                }
            }
        }
    }
#else
    if (isDaemon) {
        /* Set function to handle service query and commands */
        serviceStatusHandle = RegisterServiceCtrlHandler(WOLFSSHD_SERVICE_NAME, wolfSSHD_ServiceCb);
        if (serviceStatusHandle == NULL) {
            ret = WS_FATAL_ERROR;
        }
        else {
            /* Update service status as 'start pending' */
            ZeroMemory(&serviceStatus, sizeof(serviceStatus));
            serviceStatus.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
            serviceStatus.dwCurrentState = SERVICE_START_PENDING;
            if (SetServiceStatus(serviceStatusHandle, &serviceStatus) == FALSE) {
                wolfSSH_Log(WS_LOG_ERROR, "[SSHD] Issue updating service status");
            }
        }
        if (ret == WS_SUCCESS) {
            /* Create a stop event to watch on */
            serviceStop = CreateEvent(NULL, TRUE, FALSE, NULL);
            if (serviceStop == NULL) {
                serviceStatus.dwControlsAccepted = 0;
                serviceStatus.dwCurrentState = SERVICE_STOPPED;
                serviceStatus.dwWin32ExitCode = GetLastError();
                serviceStatus.dwCheckPoint = 1;

                if (SetServiceStatus(serviceStatusHandle, &serviceStatus) == FALSE) {
                    wolfSSH_Log(WS_LOG_ERROR, "[SSHD] Issue updating service status");
                }
                _freeWinArgs(argv, argc, cmdArgs);
                return;
            }
        }
    }
#endif

    if (ret == WS_SUCCESS && !testMode) {
        wolfSSHD_ConfigSavePID(conf);
        wolfSSH_Log(WS_LOG_INFO, "[SSHD] Starting to listen on port %d", port);
        if (wolfSSHD_ConfigGetListenAddress(conf) == NULL) {
            tcp_listen(&listenFd, &port, 1);
        }
        else {
            ret = SSHD_ListenOnAddress(&listenFd,
                wolfSSHD_ConfigGetListenAddress(conf), port);
        }
        if (ret == WS_SUCCESS) {
            wolfSSH_Log(WS_LOG_INFO, "[SSHD] Listening on port %d", port);
        }
        if (wolfSSHD_AuthReducePermissions(auth) != WS_SUCCESS) {
            wolfSSH_Log(WS_LOG_INFO, "[SSHD] Error lowering permissions level");
            ret = WS_FATAL_ERROR;
        }

    #ifdef WIN32
        if (ret == WS_SUCCESS && isDaemon) {
            /* update service status as started */
            serviceStatus.dwControlsAccepted = SERVICE_ACCEPT_STOP;
            serviceStatus.dwCurrentState = SERVICE_RUNNING;
            serviceStatus.dwWin32ExitCode = 0;
            serviceStatus.dwCheckPoint = 0;

            if (SetServiceStatus(serviceStatusHandle, &serviceStatus) == FALSE) {
                wolfSSH_Log(WS_LOG_ERROR, "[SSHD] Issue updating service status");
            }
        }
    #endif
        /* wait for incoming connections and fork them off */
        while (ret == WS_SUCCESS && quit == 0) {
            WOLFSSHD_CONNECTION* conn;
            int pending;
            int drop;
#ifdef WOLFSSL_NUCLEUS
            struct addr_struct clientAddr;
#else
            struct sockaddr_in6 clientAddr;
            socklen_t           clientAddrSz = sizeof(clientAddr);
#endif
            conn = (WOLFSSHD_CONNECTION*)WMALLOC(sizeof(WOLFSSHD_CONNECTION),
                NULL, DYNTYPE_SSHD);
            if (conn == NULL) {
                wolfSSH_Log(WS_LOG_ERROR,
                    "[SSHD] Failed to malloc memory for connection");
                ret = WS_MEMORY_E;
                break;
            }
            WMEMSET(conn, 0, sizeof(WOLFSSHD_CONNECTION));

            conn->auth = auth;
            conn->listenFd = (int)listenFd;
            conn->isThreaded = isDaemon;
#ifdef _WIN32
            conn->timeOut = 0;
            conn->loginTimer = NULL;
#else
            conn->startupFd = -1;
#endif

            /* wait for a connection */
            pending = PendingConnection(listenFd);
            if (pending > 0) {
                conn->ctx = ctx;
#ifdef WOLFSSL_NUCLEUS
                conn->fd = NU_Accept(listenFd, &clientAddr, 0);
#else
                conn->fd = (int)accept(listenFd, (struct sockaddr*)&clientAddr,
                    &clientAddrSz);
                if (conn->fd >= 0) {
                    if (clientAddr.sin6_family == AF_INET) {
                        struct sockaddr_in* addr4 =
                            (struct sockaddr_in*)&clientAddr;
                        inet_ntop(AF_INET, &addr4->sin_addr, conn->ip,
                              INET_ADDRSTRLEN);
                    }
                    else if (clientAddr.sin6_family == AF_INET6) {
                        inet_ntop(AF_INET6, &clientAddr.sin6_addr, conn->ip,
                              INET6_ADDRSTRLEN);
                    }
                }
#endif

                {
#ifdef USE_WINDOWS_API
                    unsigned long blocking = 1;
                    if (ioctlsocket(conn->fd, FIONBIO, &blocking)
                        == SOCKET_ERROR) {
                        WLOG(WS_LOG_DEBUG, "wolfSSH non-fatal error: "
                                "ioctlsocket failed");
                        WCLOSESOCKET(conn->fd);
                        WFREE(conn, NULL, DYNTYPE_SSHD);
                        continue;
                    }
#elif defined(WOLFSSL_MDK_ARM) || defined(WOLFSSL_KEIL_TCP_NET) \
                        || defined (WOLFSSL_TIRTOS)|| defined(WOLFSSL_VXWORKS) || \
                        defined(WOLFSSL_NUCLEUS)
                    /* non blocking not supported, for now */
#else
                    int flags = fcntl(conn->fd, F_GETFL, 0);
                    if (flags < 0) {
                        WLOG(WS_LOG_DEBUG, "wolfSSH non-fatal error: "
                                "fcntl get failed");
                        WCLOSESOCKET(conn->fd);
                        WFREE(conn, NULL, DYNTYPE_SSHD);
                        continue;
                    }
                    flags = fcntl(conn->fd, F_SETFL, flags | O_NONBLOCK);
                    if (flags < 0) {
                        WLOG(WS_LOG_DEBUG, "wolfSSH non-fatal error: "
                                "fcntl set failed");
                        WCLOSESOCKET(conn->fd);
                        WFREE(conn, NULL, DYNTYPE_SSHD);
                        continue;
                    }
#endif
                }
#ifdef _WIN32
                {
                    WOLFSSHD_AUTH* connAuth =
                        wolfSSHD_AuthCreateUser(NULL, conf);
                    if (connAuth == NULL) {
                        wolfSSH_Log(WS_LOG_ERROR, "[SSHD] Failed to create "
                            "auth struct for connection");
                        WCLOSESOCKET(conn->fd);
                        WFREE(conn, NULL, DYNTYPE_SSHD);
                        continue;
                    }
                    conn->auth = connAuth;
                }
#endif
                drop = DropStartup(conf);
                if (drop) {
                    wolfSSH_Log(WS_LOG_ERROR, "[SSHD] MaxStartups reached, "
                        "dropping connection from %s", conn->ip);
                }
                /* Not assigned to ret: a failed fork() or CreateThread()
                 * belongs to this connection only, and ret is the loop
                 * condition, so it would stop the daemon accepting. */
                if (drop || NewConnection(conn) != WS_SUCCESS) {
                    /* the connection was not handed off, it is still owned
                       here and needs cleaned up */
                    WCLOSESOCKET(conn->fd);
                #ifdef _WIN32
                    wolfSSHD_AuthFreeUser(conn->auth);
                #endif
                    WFREE(conn, NULL, DYNTYPE_SSHD);
                }
            }
            else {
                if (pending < 0) {
                    ret = WS_FATAL_ERROR;
                }
                WFREE(conn, NULL, DYNTYPE_SSHD);
            }
#ifdef _WIN32
            /* check if service has been shutdown */
            if (isDaemon && WaitForSingleObject(serviceStop, 0) ==
                    WAIT_OBJECT_0) {
                quit = 1;
            }
#endif
        }
        if (logFile) {
            wolfSSHDLoggingFlush();
            fprintf(logFile, "Closing down wolfSSHD\n");
        }
    #ifndef _WIN32
        FreeStartupFds();
    #endif
    }

#ifdef _WIN32
    /* close down windows service */
    if (isDaemon) {
        CloseHandle(serviceStop);

        serviceStatus.dwControlsAccepted = 0;
        serviceStatus.dwCurrentState = SERVICE_STOPPED;
        serviceStatus.dwWin32ExitCode = 0;
        serviceStatus.dwCheckPoint = 3;

        if (serviceStatusHandle != NULL &&
            SetServiceStatus(serviceStatusHandle, &serviceStatus) == FALSE) {
            wolfSSH_Log(WS_LOG_ERROR, "[SSHD] Issue updating service status");
        }
    }
#endif

    CleanupCTX(conf, &ctx, &banner);
    if (banner) {
        WFREE(banner, NULL, DYNTYPE_STRING);
    }
    wolfSSHD_ConfigFree(conf);
    wolfSSHD_AuthFreeUser(auth);
    wolfSSH_Cleanup();

    if (debugMode) {
        wolfSSH_Debugging_OFF();
        wolfSSL_Debugging_OFF();
    }

#ifdef _WIN32
    /* free up temporary memory used for conversion of args from wchar_t.
     * Not gated on isDaemon: argv/cmdArgs are allocated in both daemon and
     * -D modes. _freeWinArgs() tolerates NULL argv/cmdArgs from an early
     * failure, and argc tracks argv's length once it is allocated. */
    _freeWinArgs(argv, argc, cmdArgs);
#else
    /* main() returns this, so a failed startup, config check (-t) or
     * listen loop must not look like a clean exit to the caller. */
    return (ret == WS_SUCCESS) ? EXIT_SUCCESS : EXIT_FAILURE;
#endif
}

#ifdef _WIN32
/* Used to setup a console and run command as a user.
 * returns the process exit value */
static int SetupConsole(char* inCmd)
{
    HANDLE sOut;
    HANDLE sIn;
    HPCON pCon = 0;
    COORD cord = { 80,24 }; /* Default to 80x24. Updated later. */
    STARTUPINFOEXW ext;
    int ret = WS_SUCCESS;
    PWSTR cmd    = NULL;
    size_t cmdSz = 0;
    PROCESS_INFORMATION processInfo;
    size_t sz = 0;
    DWORD processState = 0;
    PCSTR shellCmd = "c:\\windows\\system32\\cmd.exe";

    if (inCmd == NULL) {
        return -1;
    }

    sIn  = GetStdHandle(STD_INPUT_HANDLE);

    if (WSTRCMP(shellCmd, inCmd) != 0) {
        /* if not opening a shell, pipe virtual terminal sequences to 'nul' */
        if (CreatePseudoConsole(cord, sIn, INVALID_HANDLE_VALUE, 0, &pCon) != S_OK) {
            ret = WS_FATAL_ERROR;
        }
        else {
            CloseHandle(sIn);
        }
    }
    else
    {
        /* if opening a shell, pipe virtual terminal sequences back to calling process */
        sOut = GetStdHandle(STD_OUTPUT_HANDLE);
        if (CreatePseudoConsole(cord, sIn, sOut, 0, &pCon) != S_OK) {
            ret = WS_FATAL_ERROR;
        }
        else {
            CloseHandle(sIn);
            CloseHandle(sOut);
        }
    }

    /* setup startup extended info for pseudo terminal */
    ZeroMemory(&ext, sizeof(ext));
    if (ret == WS_SUCCESS) {
        ext.StartupInfo.cb = sizeof(STARTUPINFOEX);
        (void)InitializeProcThreadAttributeList(NULL, 1, 0, &sz);
        if (sz == 0) {
            ret = WS_FATAL_ERROR;
        }

        if (ret == WS_SUCCESS) {
            /* Using HeapAlloc for better support when possibly passing
               memory between Windows Modules */
            ext.lpAttributeList =
                (PPROC_THREAD_ATTRIBUTE_LIST)HeapAlloc(GetProcessHeap(), 0, sz);
            if (ext.lpAttributeList == NULL) {
                ret = WS_FATAL_ERROR;
            }
        }

        if (ret == WS_SUCCESS) {
            if (InitializeProcThreadAttributeList(ext.lpAttributeList, 1, 0,
                &sz) != TRUE) {
                ret = WS_FATAL_ERROR;
            }
        }

        if (ret == WS_SUCCESS) {
            if (UpdateProcThreadAttribute(ext.lpAttributeList, 0,
                PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
                pCon, sizeof(HPCON), NULL, NULL) != TRUE) {
                ret = WS_FATAL_ERROR;
            }
        }
    }

    if (ret == WS_SUCCESS) {
        cmdSz = WSTRLEN(inCmd) + 1; /* +1 for terminator */
        cmd   = (PWSTR)HeapAlloc(GetProcessHeap(), 0, sizeof(wchar_t) * cmdSz);
        if (cmd == NULL) {
            ret = WS_MEMORY_E;
        }
        else {
            size_t numConv = 0;

            WMEMSET(cmd, 0, sizeof(wchar_t) * cmdSz);
            mbstowcs_s(&numConv, cmd, cmdSz, inCmd, strlen(inCmd));
        }
    }

    ZeroMemory(&processInfo, sizeof(processInfo));
    if (ret == WS_SUCCESS) {
        if (CreateProcessW(NULL, cmd,
            NULL, NULL, FALSE, EXTENDED_STARTUPINFO_PRESENT, NULL, NULL,
            &ext.StartupInfo, &processInfo) != TRUE) {
            /* the return value, once cleanup has run */
            processState = (DWORD)WS_FATAL_ERROR;
        }
        else {
            DWORD ava = 0;

            WaitForInputIdle(processInfo.hProcess, 1000);

            do {
                /* wait indefinitely for console process to exit */
                if (ava == 0) {
                    if (WaitForSingleObject(processInfo.hProcess, INFINITE) == WAIT_FAILED) {
                        break;
                    }
                }

                /* check if process is still running and give time to drain pipes */
                if (GetExitCodeProcess(processInfo.hProcess, &processState)
                    == TRUE) {
                    if (processState != STILL_ACTIVE) {
                        Sleep(100); /* give the stdout/stderr of process a
                                     * little time to write to pipe */
                        if (PeekNamedPipe(GetStdHandle(STD_OUTPUT_HANDLE), NULL, 0, NULL, &ava, NULL)
                            == TRUE) {
                            if (ava > 0) {
                                /* if data still pending then continue
                                 * sending it over SSH */
                                continue;
                            }
                        }
                        break;
                    }
                }
            } while (1);
            CloseHandle(processInfo.hThread);
        }
    }

    if (cmd != NULL) {
        WS_FORCEZERO(cmd, sizeof(wchar_t) * cmdSz);
        HeapFree(GetProcessHeap(), 0, cmd);
    }

    if (ext.lpAttributeList != NULL) {
        HeapFree(GetProcessHeap(), 0, ext.lpAttributeList);
    }

    if (pCon != 0) {
        ClosePseudoConsole(pCon);
    }

    return processState;
}
#endif /* _WIN32 */

int main(int argc, char** argv)
{
#ifdef _WIN32
    /* First look if this is a service being started */
    int i, isService = 1;
    for (i = 0; i < argc; i++) {
        if (WSTRCMP(argv[i], "-D") == 0) {
            isService = 0;
        }
        if (WSTRCMP(argv[i], "-r") == 0) {
            if (i + 1 >= argc) {
                /* was expecting command to run after -r argument */
                return -1;
            }
            return SetupConsole(argv[i + 1]);
        }
    }

    if (isService) {
        SERVICE_TABLE_ENTRY ServiceTable[] =
        {
            {_T("wolfSSHd"), (LPSERVICE_MAIN_FUNCTION)StartSSHD},
            {NULL, NULL}
        };

        if (StartServiceCtrlDispatcher(ServiceTable) == FALSE) {
            printf("StartServiceCtrlDispatcher failed\n");
            return GetLastError();
        }
    }
    else {
        StartSSHD(argc, (LPTSTR*)argv);
    }
    return 0;
#else
    return StartSSHD(argc, argv);
#endif
}

#else

#include <stdio.h>

/* helpful print out if compiling without SSHD feature enabled */
int main(int argc, char** argv)
{
    printf("Not compiled in. Please recompile wolfSSH with :\n");
    printf("--enable-sshd (user_settings.h macro define WOLFSSH_SSHD\n");
    return -1;
}
#endif /* WOLFSSH_SSHD */
