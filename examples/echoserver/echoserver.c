/* echoserver.c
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

#define WOLFSSH_TEST_SERVER
#define WOLFSSH_TEST_ECHOSERVER

#ifdef WOLFSSL_USER_SETTINGS
    #include <wolfssl/wolfcrypt/settings.h>
#else
    #include <wolfssl/options.h>
#endif

#include <wolfssl/wolfcrypt/hash.h>
#include <wolfssl/wolfcrypt/coding.h>
#include <wolfssl/wolfcrypt/wc_port.h>
#include <wolfssl/wolfcrypt/asn.h>
#include <wolfssl/wolfcrypt/asn_public.h>
#include <wolfssl/wolfcrypt/error-crypt.h>
#include <wolfssh/ssh.h>
#include <wolfssh/internal.h>
#include <wolfssh/wolfsftp.h>
#include <wolfssh/agent.h>
#ifdef WOLFSSH_WINDOWS_CERT_STORE
    #include <wolfssh/certman.h>
#endif
#include <wolfssh/port.h>
#include <wolfssh/test.h>
#include <wolfssl/wolfcrypt/ecc.h>
#include <wolfssl/wolfcrypt/logging.h>
#ifdef WOLFSSH_TPM
    #include <wolftpm/tpm2_wrap.h>
    #include <hal/tpm_io.h>
#endif

#include "examples/echoserver/echoserver.h"

#if defined(WOLFSSL_PTHREADS) && defined(WOLFSSL_TEST_GLOBAL_REQ)
    #include <pthread.h>
#endif

#if defined(WOLFSSH_SHELL) && defined(USE_WINDOWS_API)
#pragma message ("echoserver with shell on windows is not supported, use wolfSSHd instead")
#undef WOLFSSH_SHELL
#endif

#if defined(WOLFSSL_NUCLEUS) || defined(WOLFSSH_ZEPHYR)
    /* use buffers for keys with server */
    #define NO_FILESYSTEM
    #define WOLFSSH_NO_EXIT
#endif

#ifdef NO_FILESYSTEM
    #include <wolfssh/certs_test.h>
#endif

#ifdef WOLFSSH_SHELL
    #ifdef HAVE_PTY_H
        #include <pty.h>
    #endif
    #ifdef HAVE_UTIL_H
        #include <util.h>
    #endif
    #ifdef HAVE_TERMIOS_H
        #include <termios.h>
    #endif
#ifndef USE_WINDOWS_API
    #include <grp.h>
    #include <pwd.h>
    #include <sys/stat.h>
    #include <sys/wait.h>
    #include <unistd.h>
#endif
    #include <signal.h>
#if defined(__QNX__) || defined(__QNXNTO__)
    #include <errno.h>
    #include <unix.h>
#else
    #include <errno.h>
#endif
#endif /* WOLFSSH_SHELL */

#ifdef WOLFSSH_AGENT
    #include <stddef.h>
    #include <sys/socket.h>
    #include <sys/un.h>
#endif /* WOLFSSH_AGENT */

#if defined(WOLFSSH_FWD) && !defined(USE_WINDOWS_API) && \
    !defined(WOLFSSL_NUCLEUS) && !defined(WOLFSSH_ZEPHYR) && \
    !defined(NO_MAIN_DRIVER)
    /* Gives up root before serving; forwarding opens sockets for the
     * peer with the server's credentials. Standalone only: the tests run
     * echoserver_test() inside their own process. */
    #define ECHOSERVER_DROP_PRIVS
    #include <grp.h>
    #include <pwd.h>
    #include <unistd.h>
#endif

#ifdef HAVE_SYS_SELECT_H
    #include <sys/select.h>
#endif

#ifndef USE_WINDOWS_API
    #include <errno.h>
    #define SOCKET_ERRNO errno
    #define SOCKET_ECONNRESET ECONNRESET
    #define SOCKET_ECONNABORTED ECONNABORTED
    #define SOCKET_EWOULDBLOCK EWOULDBLOCK
    #define SOCKET_EAGAIN EAGAIN
    #define SOCKET_EINTR EINTR
    #define SOCKET_EINPROGRESS EINPROGRESS
#else
    #include <WS2tcpip.h>
    #define SOCKET_ERRNO WSAGetLastError()
    #define SOCKET_ECONNRESET WSAECONNRESET
    #define SOCKET_ECONNABORTED WSAECONNABORTED
    #define SOCKET_EWOULDBLOCK WSAEWOULDBLOCK
    #define SOCKET_EAGAIN WSAEWOULDBLOCK
    #define SOCKET_EINTR WSAEINTR
    #define SOCKET_EINPROGRESS WSAEWOULDBLOCK
#endif

#ifdef WOLFSSH_WINDOWS_CERT_STORE
    #include <windows.h>
    #include <wincrypt.h>
    #ifndef CERT_SYSTEM_STORE_CURRENT_USER
        #define CERT_SYSTEM_STORE_CURRENT_USER 0x00010000
    #endif
    #ifndef CERT_SYSTEM_STORE_LOCAL_MACHINE
        #define CERT_SYSTEM_STORE_LOCAL_MACHINE 0x00020000
    #endif
#endif

#ifndef NO_WOLFSSH_SERVER

static const char echoserverBanner[] = "wolfSSH Example Echo Server\n";

static int quit = 0;
wolfSSL_Mutex doneLock;
#define MAX_PASSWD_RETRY 3
static int passwdRetry = MAX_PASSWD_RETRY;
/* ssh_worker() reads ChildRunning whether or not a shell is compiled in.
 * With a shell, ChildSig() writes it from a SIGCHLD handler, so it has to
 * be sig_atomic_t; without one there is no handler, and no signal.h to
 * declare that type. Zephyr's libc has neither. */
#ifdef WOLFSSH_SHELL
static volatile sig_atomic_t ChildRunning = 0;
#else
static volatile int ChildRunning = 0;
#endif


#ifndef EXAMPLE_HIGHWATER_MARK
    #define EXAMPLE_HIGHWATER_MARK 0x3FFF8000 /* 1GB - 32kB */
#endif

#ifndef EXAMPLE_BUFFER_SZ
    #define EXAMPLE_BUFFER_SZ 4096
#endif

#ifndef EXAMPLE_KEYLOAD_BUFFER_SZ
    #define EXAMPLE_KEYLOAD_BUFFER_SZ 1200
#endif


typedef enum WS_AppState {
    APP_STATE_INIT,
        /* Just started, not doing anything. */
    APP_STATE_LISTEN,
        /* Has listen socket open, waiting for client. */
    APP_STATE_CONNECT,
        /* SSH client peer is listening. */
    APP_STATE_CONNECTED,
        /* Client application connected, processing its data. */
} WS_AppState;


typedef struct WS_AppCtx {
    void *privateData;
    WS_SOCKET_T listenFd;
    WS_SOCKET_T appFd;
    word32 channelId;
    WS_AppState state;
    byte buffer[EXAMPLE_BUFFER_SZ];
    /* Bytes staged in buffer and how many of them the channel has taken,
     * with 0 <= bufferOff <= bufferIdx. Both survive a worker pass. */
    word32 bufferIdx;
    word32 bufferOff;
    /* Channel bytes waiting for appFd, and how many appFd has taken */
    byte fdBuffer[EXAMPLE_BUFFER_SZ];
    word32 fdIdx;
    word32 fdOff;
} WS_AppCtx;


#ifdef WOLFSSH_AGENT
#define ECHOSERVER_AGENT_DIR "/tmp/wolfserver.XXXXXX"

typedef struct WS_AgentCbActionCtx {
    struct sockaddr_un name;
    /* The private directory holding name, empty when there is none. */
    char dirName[sizeof(ECHOSERVER_AGENT_DIR)];
} WS_AgentCbActionCtx;
#endif


#ifdef WOLFSSH_FWD
typedef struct WS_FwdCbActionCtx {
    char* hostName;
    char* originName;
    word16 hostPort;
    word16 originPort;
} WS_FwdCbActionCtx;
#endif


typedef struct {
    WOLFSSH* ssh;
    WS_SOCKET_T fd;
    word32 tid;
    int echo;
    char nonBlock;
#if defined(WOLFSSL_PTHREADS) && defined(WOLFSSL_TEST_GLOBAL_REQ)
    WOLFSSH_CTX *ctx;
#endif
#ifdef WOLFSSH_AGENT
    WS_AppCtx agentCtx;
    WS_AgentCbActionCtx agentCbCtx;
#endif
#ifdef WOLFSSH_FWD
    WS_AppCtx fwdCtx;
    WS_FwdCbActionCtx fwdCbCtx;
#endif
    WS_AppCtx shellCtx;
#ifdef WOLFSSH_SHELL
    /* The forked shell. Held here because the callback that forks is gone
     * by the time the session ends. */
    pid_t shellPid;
#endif
#ifdef WOLFSSH_SFTP
    int doSftp;
#endif
#ifdef WOLFSSH_SCP
    int doScp;
#endif
    char statsBuffer[EXAMPLE_BUFFER_SZ];
} thread_ctx_t;


static byte find_char(const byte* str, const byte* buf, word32 bufSz)
{
    const byte* cur;

    while (bufSz) {
        cur = str;
        while (*cur != '\0') {
            if (*cur == *buf)
                return *cur;
            cur++;
        }
        buf++;
        bufSz--;
    }

    return 0;
}


static int dump_stats(thread_ctx_t* ctx)
{
    int ret;
    int error;
    int savedError;
    word32 statsSz;
    word32 txCount, rxCount, seq, peerSeq;

    wolfSSH_GetStats(ctx->ssh, &txCount, &rxCount, &seq, &peerSeq);

    WSNPRINTF(ctx->statsBuffer, sizeof ctx->statsBuffer,
            "Statistics for Thread #%u:\r\n"
            "  txCount = %u\r\n  rxCount = %u\r\n"
            "  seq = %u\r\n  peerSeq = %u\r\n",
            ctx->tid, txCount, rxCount, seq, peerSeq);
    statsSz = (word32)WSTRLEN(ctx->statsBuffer);

    fprintf(stderr, "%s", ctx->statsBuffer);
    savedError = ctx->ssh->error;
    ret = wolfSSH_stream_send(ctx->ssh, (byte*)ctx->statsBuffer, statsSz);
    if (ret <= 0) {
        error = wolfSSH_get_error(ctx->ssh);
        /* The peer misses this report, which is no reason to disconnect. */
        if (error == WS_REKEYING || error == WS_WINDOW_FULL) {
            ctx->ssh->error = savedError;
            ret = (int)statsSz;
        }
        else if (error == WS_WANT_WRITE) {
            ret = (int)statsSz;
        }
    }

    return ret;
}


static int process_bytes(thread_ctx_t* threadCtx,
        const byte* buffer, word32 bufferSz)
{
    int stop = 0;
    byte c;
    const byte matches[] = { 0x03, 0x05, 0x06, 0x00 };

    c = find_char(matches, buffer, bufferSz);
    switch (c) {
        case 0x03:
            stop = 1;
            break;
        case 0x05:
            if (dump_stats(threadCtx) <= 0)
                stop = 1;
            break;
        case 0x06:
            if (wolfSSH_TriggerKeyExchange(threadCtx->ssh) != WS_SUCCESS)
                stop = 1;
            break;
    }
    return stop;
}


#if defined(WOLFSSL_PTHREADS) && defined(WOLFSSL_TEST_GLOBAL_REQ)

#define SSH_TIMEOUT 10

static int callbackReqSuccess(WOLFSSH *ssh, void *buf, word32 sz, void *ctx)
{
    if ((WOLFSSH *)ssh != *(WOLFSSH **)ctx){
        printf("ssh(%x) != ctx(%x)\n", (unsigned int)ssh,
                (unsigned int)*(WOLFSSH **)ctx);
        return WS_FATAL_ERROR;
    }
    printf("Global Request Success[%d]: %s\n", sz, sz>0?buf:"No payload");
    return WS_SUCCESS;
}

static int callbackReqFailure(WOLFSSH *ssh, void *buf, word32 sz, void *ctx)
{
    if ((WOLFSSH *)ssh != *(WOLFSSH **)ctx)
    {
        printf("ssh(%x) != ctx(%x)\n", (unsigned int)ssh,
                (unsigned int)*(WOLFSSH **)ctx);
        return WS_FATAL_ERROR;
    }
    printf("Global Request Failure[%d]: %s\n", sz, sz > 0 ? buf : "No payload");
    return WS_SUCCESS;
}

static void *global_req(void *ctx)
{
    int ret;
    const char str[] = "SampleRequest";
    thread_ctx_t *threadCtx = (thread_ctx_t *)ctx;

    wolfSSH_SetReqSuccess(threadCtx->ctx, callbackReqSuccess);
    wolfSSH_SetReqSuccessCtx(threadCtx->ssh, &threadCtx->ssh); /* dummy ctx */
    wolfSSH_SetReqFailure(threadCtx->ctx, callbackReqFailure);
    wolfSSH_SetReqFailureCtx(threadCtx->ssh, &threadCtx->ssh); /* dummy ctx */

    while(1){

        sleep(SSH_TIMEOUT);

        ret = wolfSSH_global_request(threadCtx->ssh, (const unsigned char *)str,
                WSTRLEN(str), 1);
        if (ret != WS_SUCCESS)
        {
            printf("Global Request Failed.\n");
            wolfSSH_shutdown(threadCtx->ssh);
            return NULL;
        }
    }
    return NULL;
}

#endif


static void printKeyCompleteText(WOLFSSH* ssh, WS_Text id, const char* tag)
{
    char str[200];
    size_t strSz = sizeof(str);
    size_t ret;

    ret = wolfSSH_GetText(ssh, id, str, strSz);
    if (ret >= strSz) {
        printf("\tString size was not large enough for %s\n", tag);
    }
    printf("\t%-30s : %s\n", tag, str);
}


static void callbackKeyingComplete(void* ctx)
{
    WOLFSSH* ssh = (WOLFSSH*)ctx;

    if (ssh != NULL) {
        printf("Keying Complete:\n");
        printKeyCompleteText(ssh, WOLFSSH_TEXT_KEX_ALGO,
                                    "WOLFSSH_TEXT_KEX_ALGO");

        printKeyCompleteText(ssh, WOLFSSH_TEXT_KEX_CURVE,
                                    "WOLFSSH_TEXT_KEX_CURVE");

        printKeyCompleteText(ssh, WOLFSSH_TEXT_KEX_HASH,
                                    "WOLFSSH_TEXT_KEX_HASH");

        printKeyCompleteText(ssh, WOLFSSH_TEXT_CRYPTO_IN_CIPHER,
                                    "WOLFSSH_TEXT_CRYPTO_IN_CIPHER");

        printKeyCompleteText(ssh, WOLFSSH_TEXT_CRYPTO_IN_MAC,
                                    "WOLFSSH_TEXT_CRYPTO_IN_MAC");

        printKeyCompleteText(ssh, WOLFSSH_TEXT_CRYPTO_OUT_CIPHER,
                                    "WOLFSSH_TEXT_CRYPTO_OUT_CIPHER");

        printKeyCompleteText(ssh, WOLFSSH_TEXT_CRYPTO_OUT_MAC,
                                    "WOLFSSH_TEXT_CRYPTO_OUT_MAC");
    }
}


#ifdef WOLFSSH_AGENT

static const char EnvNameAuthPort[] = "SSH_AUTH_SOCK";

static int wolfSSH_AGENT_DefaultActions(WS_AgentCbAction action, void* vCtx)
{
    WS_AppCtx *ctx = (WS_AppCtx *)vCtx;
    WS_AgentCbActionCtx *agentCtx = (WS_AgentCbActionCtx *)ctx->privateData;
    int ret = 0;

    if (action == WOLFSSH_AGENT_LOCAL_SETUP) {
        struct sockaddr_un* name = &agentCtx->name;
        size_t size = 0;
        int envSet = 0, nameBound = 0;

        WMEMSET(name, 0, sizeof(struct sockaddr_un));
        name->sun_family = AF_LOCAL;

        /* mkdtemp() makes a new 0700 directory under an unpredictable name,
         * so no other user can claim or reach the socket inside it. */
        WMEMCPY(agentCtx->dirName, ECHOSERVER_AGENT_DIR,
                sizeof(ECHOSERVER_AGENT_DIR));
        if (mkdtemp(agentCtx->dirName) == NULL) {
            agentCtx->dirName[0] = '\0';
            ret = -1;
        }

        if (ret == 0) {
            ret = snprintf(name->sun_path, sizeof(name->sun_path),
                    "%s/agent", agentCtx->dirName);
            if (ret > 0 && (size_t)ret < sizeof(name->sun_path)) {
                size = (size_t)ret + offsetof(struct sockaddr_un, sun_path);
                ret = 0;
            }
            else {
                ret = -1;
            }
        }

        if (ret == 0) {
            ctx->listenFd = socket(AF_UNIX, SOCK_STREAM, 0);
            ret = (ctx->listenFd == -1) ? -1 : 0;
        }

        if (ret == 0) {
            ret = bind(ctx->listenFd,
                    (struct sockaddr *)name, (socklen_t)size);
        }

        if (ret == 0) {
            nameBound = 1;
            ret = setenv(EnvNameAuthPort, name->sun_path, 1);
        }

        if (ret == 0) {
            envSet = 1;
            ret = listen(ctx->listenFd, 5);
        }

        if (ret == 0) {
            printf("Agent socket: %s\n", name->sun_path);
            fflush(stdout);
            ctx->state = APP_STATE_LISTEN;
        }
        else {
            if (nameBound) {
                unlink(agentCtx->name.sun_path);
            }
            agentCtx->name.sun_path[0] = '\0';
            if (envSet) {
                unsetenv(EnvNameAuthPort);
            }
            if (ctx->listenFd >= 0) {
                close(ctx->listenFd);
                ctx->listenFd = -1;
            }
            if (agentCtx->dirName[0] != '\0') {
                rmdir(agentCtx->dirName);
                agentCtx->dirName[0] = '\0';
            }
            ret = WS_AGENT_SETUP_E;
        }
    }
    else if (action == WOLFSSH_AGENT_LOCAL_CLEANUP) {
        /* The accepted agent client goes with the listener. */
        if (ctx->appFd >= 0) {
            WCLOSESOCKET(ctx->appFd);
            ctx->appFd = -1;
        }
        if (ctx->listenFd >= 0) {
            WCLOSESOCKET(ctx->listenFd);
            ctx->listenFd = -1;
        }
        if (agentCtx->name.sun_path[0] != '\0') {
            unlink(agentCtx->name.sun_path);
            agentCtx->name.sun_path[0] = '\0';
            unsetenv(EnvNameAuthPort);
        }
        if (agentCtx->dirName[0] != '\0') {
            rmdir(agentCtx->dirName);
            agentCtx->dirName[0] = '\0';
        }
        ctx->state = APP_STATE_INIT;
    }
    else
        ret = WS_AGENT_INVALID_ACTION;

    return ret;
}

#endif


#ifdef WOLFSSH_FWD

#ifndef ECHOSERVER_FWD_CONNECT_TIMEOUT
    /* Seconds a direct-tcpip open waits on each address of its destination.
     * The wait runs on the session's thread, inside the setup callback. */
    #define ECHOSERVER_FWD_CONNECT_TIMEOUT 5
#endif

/* Waits for a non-blocking connect to finish. Returns 0 once connected. */
static int connect_wait(WS_SOCKET_T fd)
{
    fd_set writeFds;
    fd_set errFds;
    struct timeval tv;
    int err = 0;
    WS_SOCKLEN_T errSz = (WS_SOCKLEN_T)sizeof(err);
    int rc;

    do {
        FD_ZERO(&writeFds);
        FD_SET(fd, &writeFds);
        /* Windows reports a failed connect here rather than as writable. */
        FD_ZERO(&errFds);
        FD_SET(fd, &errFds);
        tv.tv_sec = ECHOSERVER_FWD_CONNECT_TIMEOUT;
        tv.tv_usec = 0;
        rc = select((int)fd + 1, NULL, &writeFds, &errFds, &tv);
    } while (rc < 0 && SOCKET_ERRNO == SOCKET_EINTR);

    if (rc <= 0)
        return -1;
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, (char*)&err, &errSz) != 0
            || err != 0)
        return -1;

    return 0;
}

/* Returns a non-blocking socket connected to name:port, or -1. */
static WS_SOCKET_T connect_addr(const char* name, word16 port)
{
    WS_SOCKET_T newSocket = -1;
    int ret;
    struct addrinfo hints, *hint, *hint0 = NULL;
    char portStr[6];

    WMEMSET(&hints, 0, sizeof hints);
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE;

    snprintf(portStr, sizeof portStr, "%u", port);

    ret = getaddrinfo(name, portStr, &hints, &hint0);
    if (ret)
        return -1;

    for (hint = hint0; hint != NULL; hint = hint->ai_next) {
        newSocket = socket(hint->ai_family,
                hint->ai_socktype, hint->ai_protocol);

        if (newSocket < 0)
            continue;

        tcp_set_nonblocking(&newSocket);
        if (connect(newSocket, hint->ai_addr,
                (WS_SOCKLEN_T)hint->ai_addrlen) < 0
                && (SOCKET_ERRNO != SOCKET_EINPROGRESS
                    || connect_wait(newSocket) != 0)) {
            WCLOSESOCKET(newSocket);
            newSocket = -1;
            continue;
        }

        break;
    }

    freeaddrinfo(hint0);

    return newSocket;
}


/* The -L arguments, each a comma separated list of host or host:port. */
#define FWD_ALLOW_ARGS_MAX 8
static const char* fwdAllowArgs[FWD_ALLOW_ARGS_MAX];
static int fwdAllowArgsSz = 0;


static int FwdIsLoopback(const char* host)
{
    static const byte loopback6[16] =
        { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    struct in_addr addr4;
    struct in6_addr addr6;

    if (WSTRLEN(host) == sizeof("localhost") - 1
            && WSTRNCASECMP(host, "localhost", sizeof("localhost") - 1) == 0)
        return 1;
    if (inet_pton(AF_INET, host, &addr4) == 1)
        return (ntohl(addr4.s_addr) >> 24) == 127;
    if (inet_pton(AF_INET6, host, &addr6) == 1)
        return WMEMCMP(&addr6, loopback6, sizeof(loopback6)) == 0;
    return 0;
}


/* Matches one allow-list entry, host or host:port, of entrySz bytes. An
 * entry with more than one colon is an IPv6 address without a port. */
static int FwdEntryMatches(const char* entry, word32 entrySz,
        const char* host, word32 port)
{
    const char* colon = NULL;
    word32 hostSz = entrySz;
    word32 i;

    for (i = 0; i < entrySz; i++) {
        if (entry[i] == ':') {
            if (colon != NULL) {
                colon = NULL;
                break;
            }
            colon = entry + i;
        }
    }

    if (colon != NULL) {
        word32 entryPort = 0;
        const char* c;

        hostSz = (word32)(colon - entry);
        if (colon + 1 == entry + entrySz)
            return 0;
        for (c = colon + 1; c < entry + entrySz; c++) {
            if (*c < '0' || *c > '9' || entryPort > 65535)
                return 0;
            entryPort = entryPort * 10 + (word32)(*c - '0');
        }
        if (entryPort != port)
            return 0;
    }

    return hostSz > 0 && WSTRLEN(host) == hostSz
        && WSTRNCASECMP(host, entry, hostSz) == 0;
}


/* Whether the peer may open a direct-tcpip channel to host:port: a loopback
 * destination by default, or only the -L entries when there are any. */
static int FwdDestAllowed(const char* host, word32 port)
{
    int i;

    if (host == NULL)
        return 0;
    if (fwdAllowArgsSz == 0)
        return FwdIsLoopback(host);

    for (i = 0; i < fwdAllowArgsSz; i++) {
        const char* entry = fwdAllowArgs[i];

        while (*entry != '\0') {
            const char* comma = WSTRCHR(entry, ',');
            word32 entrySz = (comma != NULL) ? (word32)(comma - entry)
                                             : (word32)WSTRLEN(entry);

            if (FwdEntryMatches(entry, entrySz, host, port))
                return 1;
            entry += entrySz;
            if (*entry == ',')
                entry++;
        }
    }

    return 0;
}


static int wolfSSH_FwdDefaultActions(WS_FwdCbAction action, void* vCtx,
        const char* name, word32 port)
{
    WS_AppCtx *appCtx = (WS_AppCtx *)vCtx;
    WS_FwdCbActionCtx* fwdCbCtx = (WS_FwdCbActionCtx *)appCtx->privateData;
    int ret = 0;

    if (action == WOLFSSH_FWD_LOCAL_SETUP
            || action == WOLFSSH_FWD_REMOTE_SETUP) {
        /* One forward at a time. */
        if (appCtx->listenFd != (WS_SOCKET_T)-1
                || appCtx->appFd != (WS_SOCKET_T)-1
                || appCtx->state != APP_STATE_INIT) {
            printf("Refusing a second forward.\n");
            return WS_FWD_SETUP_E;
        }
        /* The port is 32 bits on the wire; do not narrow it. */
        if (port > 65535) {
            printf("Refusing to forward port %u.\n", port);
            return WS_FWD_SETUP_E;
        }
        if (fwdCbCtx->hostName != NULL) {
            WFREE(fwdCbCtx->hostName, NULL, 0);
            fwdCbCtx->hostName = NULL;
        }
        if (fwdCbCtx->originName != NULL) {
            WFREE(fwdCbCtx->originName, NULL, 0);
            fwdCbCtx->originName = NULL;
        }
        /* A channel left over from the last forward no longer owns the
         * slot; CHANNEL_ID names the new one. */
        appCtx->channelId = (word32)-1;
    }

    if (action == WOLFSSH_FWD_LOCAL_SETUP) {
        char shown[65];
        word32 i;

        /* The name is the peer's; log it bounded and printable. */
        for (i = 0; name != NULL && name[i] != '\0'
                && i < sizeof(shown) - 1; i++) {
            shown[i] = (name[i] >= ' ' && name[i] <= '~') ? name[i] : '?';
        }
        shown[i] = '\0';

        if (!FwdDestAllowed(name, port)) {
            /* The library refuses the open as administratively
             * prohibited. */
            printf("Refusing to forward to %s:%u.\n", shown, port);
            ret = WS_FWD_SETUP_E;
        }
        else {
            /* Connect before the library answers the open, so a destination
             * that cannot be reached is refused rather than confirmed. */
            appCtx->appFd = connect_addr(name, (word16)port);
            if (appCtx->appFd == (WS_SOCKET_T)-1) {
                printf("Could not connect to %s:%u.\n", shown, port);
                ret = WS_FWD_CONNECT_E;
            }
            else {
                appCtx->bufferIdx = 0;
                appCtx->bufferOff = 0;
                appCtx->fdIdx = 0;
                appCtx->fdOff = 0;
                appCtx->state = APP_STATE_CONNECTED;
            }
        }
    }
    else if (action == WOLFSSH_FWD_LOCAL_CLEANUP) {
        /* The channel id rides in the port parameter. A channel can outlive
         * its turn in the slot, so only the holder may tear it down. */
        if (port == appCtx->channelId) {
            /* The destination may have closed first and taken the socket
             * with it. */
            if (appCtx->appFd != (WS_SOCKET_T)-1) {
                WCLOSESOCKET(appCtx->appFd);
                appCtx->appFd = -1;
            }
            if (fwdCbCtx->hostName) {
                WFREE(fwdCbCtx->hostName, NULL, 0);
                fwdCbCtx->hostName = NULL;
            }
            if (fwdCbCtx->originName) {
                WFREE(fwdCbCtx->originName, NULL, 0);
                fwdCbCtx->originName = NULL;
            }
            appCtx->state = APP_STATE_INIT;
        }
    }
    else if (action == WOLFSSH_FWD_REMOTE_SETUP) {
        struct sockaddr_in addr;
        socklen_t addrSz = 0;
        socklen_t boundSz = sizeof(addr);
        word32 allocatedPort = 0;

        fwdCbCtx->hostName = WSTRDUP(name, NULL, 0);
        fwdCbCtx->hostPort = port;
        if (fwdCbCtx->hostName == NULL) {
            ret = -1;
        }

        if (ret == 0) {
            appCtx->listenFd = socket(AF_INET, SOCK_STREAM, 0);
            if (appCtx->listenFd == -1) {
                ret = -1;
            }
        }

    #ifndef USE_WINDOWS_API
        if (ret == 0) {
            /* A forward torn down with a connection open leaves this port in
             * TIME_WAIT, which would fail the next bind. tcp_listen() sets
             * this for the other listeners; do the same here. */
            int on = 1;
            if (setsockopt(appCtx->listenFd, SOL_SOCKET, SO_REUSEADDR,
                    &on, (socklen_t)sizeof(on)) < 0) {
                ret = -1;
            }
        }
    #endif

        if (ret == 0) {

            WMEMSET(&addr, 0, sizeof addr);
            addr.sin_family = AF_INET;
            addr.sin_port = htons((word16)port);
            addrSz = sizeof addr;
            if (WSTRCMP(name, "") == 0 ||
                WSTRCMP(name, "0.0.0.0") == 0) {
                addr.sin_addr.s_addr = htonl(INADDR_ANY);
            }
            else if (WSTRCMP(name, "localhost") == 0 ||
                WSTRCMP(name, "127.0.0.1") == 0) {
                addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            }
            else {
                printf("Not using IPv6 yet.\n");
                ret = -1;
            }
        }

        if (ret == 0 && (port > 65535 ||
                    (port != 0 && port < WS_FWD_PORT_CHECK))) {
            /* The peer does not get the server's privileged ports. */
            printf("Refusing to forward port %u.\n", port);
            ret = -1;
        }

        if (ret == 0) {
            ret = bind(appCtx->listenFd,
                    (const struct sockaddr*)&addr, addrSz);
        }

        if (ret == 0) {
            ret = listen(appCtx->listenFd, 5);
        }

        if (ret == 0 && port == 0) {
            /* The peer requested port 0, so the OS picked the port during
             * bind(). Recover it to report back to the caller. */
            WMEMSET(&addr, 0, sizeof addr);
            if (getsockname(appCtx->listenFd,
                    (struct sockaddr*)&addr, &boundSz) == 0) {
                allocatedPort = (word32)ntohs(addr.sin_port);
                /* The library reads a return below WS_FWD_PORT_CHECK as a
                 * status, not a port, so an allocated port must be reportable.
                 * An unprivileged OS-chosen port always is; guard anyway. */
                if (allocatedPort < WS_FWD_PORT_CHECK) {
                    printf("Allocated port %u not reportable.\n", allocatedPort);
                    ret = -1;
                }
                else {
                    fwdCbCtx->hostPort = allocatedPort;
                }
            }
            else {
                printf("getsockname failed for forwarded port.\n");
                ret = -1;
            }
        }

        if (ret == 0) {
            appCtx->state = APP_STATE_LISTEN;
            /* Report any dynamically allocated port to the library through the
             * return value; 0 keeps the port the peer requested. */
            ret = (int)allocatedPort;
        }
        else {
            if (fwdCbCtx->hostName != NULL) {
                WFREE(fwdCbCtx->hostName, NULL, 0);
                fwdCbCtx->hostName = NULL;
            }
            if (appCtx->listenFd != -1) {
                WCLOSESOCKET(appCtx->listenFd);
                appCtx->listenFd = -1;
            }
            ret = WS_FWD_SETUP_E;
        }
    }
    else if (action == WOLFSSH_FWD_REMOTE_CLEANUP) {
        if (fwdCbCtx->hostName) {
            WFREE(fwdCbCtx->hostName, NULL, 0);
            fwdCbCtx->hostName = NULL;
        }
        if (fwdCbCtx->originName) {
            WFREE(fwdCbCtx->originName, NULL, 0);
            fwdCbCtx->originName = NULL;
        }
        if (appCtx->listenFd != -1) {
            WCLOSESOCKET(appCtx->listenFd);
            appCtx->listenFd = -1;
        }
        /* An accepted connection no channel carries yet goes with the
         * forward. One a channel carries outlives it, and the channel's
         * close retires it. */
        if (appCtx->state == APP_STATE_CONNECT
                && appCtx->appFd != (WS_SOCKET_T)-1) {
            WCLOSESOCKET(appCtx->appFd);
            appCtx->appFd = -1;
        }
        if (appCtx->appFd == (WS_SOCKET_T)-1)
            appCtx->state = APP_STATE_INIT;
    }
    else if (action == WOLFSSH_FWD_CHANNEL_ID) {
        appCtx->channelId = port;
    }
    else {
        ret = WS_FWD_INVALID_ACTION;
    }

    return ret;
}

#endif /* WOLFSSH_FWD */


#ifdef WOLFSSH_SHELL
static void ChildSig(int sig)
{
    (void)sig;
    ChildRunning = 0;
}


/* End a forked shell and its pty. A shell left behind runs on behind a pty
 * nothing reads, and its exit clears ChildRunning out from under a worker
 * loop -- this connection's, or another's, since the flag is shared. */
static void ShellChildCleanup(thread_ctx_t* threadCtx)
{
    if (threadCtx->shellCtx.appFd >= 0) {
        WCLOSESOCKET(threadCtx->shellCtx.appFd);
        threadCtx->shellCtx.appFd = -1;
    }

    if (threadCtx->shellPid > 0) {
        void (*prevSig)(int);

        /* This exit is ours, not the session's. */
        prevSig = signal(SIGCHLD, SIG_DFL);
        kill(threadCtx->shellPid, SIGKILL);
        waitpid(threadCtx->shellPid, NULL, 0);
        signal(SIGCHLD, prevSig);
        threadCtx->shellPid = -1;
    }
}


#ifdef SHELL_DEBUG
static int termios_show(int fd)
{
    struct termios tios;
    int i;
    int rc;

    WMEMSET((void *) &tios, 0, sizeof(tios));
    rc = tcgetattr(fd, &tios);
    printf("tcgetattr returns=%x\n", rc);

    printf("iflag/oflag/cflag/lflag = %x/%x/%x/%x\n",
            (unsigned int)tios.c_iflag, (unsigned int)tios.c_oflag,
            (unsigned int)tios.c_cflag, (unsigned int)tios.c_lflag);
    printf("c_ispeed/c_ospeed = %x/%x\n",
            (unsigned int)tios.c_ispeed, (unsigned int)tios.c_ospeed);
    for (i = 0; i < NCCS; i++) {
        printf("c_cc[%d] = %hhx\n", i, tios.c_cc[i]);
    }
    return 0;
}
#endif
#endif /* WOLFSSH_SHELL */


/* One program start per connection, as RFC 4254 section 6.5 allows. A
 * second start would fork a shell over the running one, or hand the
 * session to sftp or scp, whose divert closes the pty. */
static int SessionInUse(const thread_ctx_t* threadCtx)
{
    int inUse;

    /* WS_SOCKET_T is unsigned on Windows, so the unset fd is -1 rather
     * than anything below zero. */
    inUse = threadCtx->shellCtx.state == APP_STATE_CONNECTED
            || threadCtx->shellCtx.appFd != (WS_SOCKET_T)-1;
#ifdef WOLFSSH_SFTP
    inUse = inUse || threadCtx->doSftp;
#endif
#ifdef WOLFSSH_SCP
    inUse = inUse || threadCtx->doScp;
#endif

    return inUse;
}


#if defined(WOLFSSH_SFTP) || defined(WOLFSSH_SCP)
/* wolfSSH_SFTP_accept() and wolfSSH_SCP_accept() work from the head of the
 * channel list, so a transfer granted on any other channel answers the peer
 * success and then runs against the wrong one. The shell has no such limit:
 * its callback keeps the channel id. */
static int TransferChannel(const thread_ctx_t* threadCtx,
        WOLFSSH_CHANNEL* channel)
{
    return channel == wolfSSH_ChannelNext(threadCtx->ssh, NULL);
}
#endif /* WOLFSSH_SFTP || WOLFSSH_SCP */


/* Registered in every build, in both modes: with no shell the echoserver
 * still has to take the channel to mark it connected, so ssh_worker() will
 * echo on it. Returns WS_SUCCESS to accept the request, 1 to reject it. */
static int wsShellStartCb(WOLFSSH_CHANNEL* channel, void* ctx)
{
    thread_ctx_t* threadCtx = (thread_ctx_t*)ctx;
    word32 channelId = 0;

    if (threadCtx == NULL) {
        return 1;
    }

    if (SessionInUse(threadCtx)) {
        return 1;
    }

    /* Our own id: it is what wolfSSH_worker() reports and what the read,
     * send, and find calls below take. */
    if (wolfSSH_ChannelGetId(channel, &channelId, WS_CHANNEL_ID_SELF)
            != WS_SUCCESS) {
        return 1;
    }

#ifdef WOLFSSH_SHELL
    /* Echo mode has no shell to start, ssh_worker() echoes the channel data
     * back through the SSH stream. */
    if (!threadCtx->echo) {
        WOLFSSH* ssh;
        const char *userName;
        struct passwd *p_passwd;
        struct termios tios;
        pid_t childPid;
        int rc;

        ssh = threadCtx->ssh;
        userName = wolfSSH_GetUsername(ssh);
        p_passwd = getpwnam((const char *)userName);
        if (p_passwd == NULL) {
            fprintf(stderr, "Refusing a shell: %s is not a local user; "
                    "-f echoes instead\n", userName);
            return 1;
        }

        childPid = forkpty(&threadCtx->shellCtx.appFd, NULL, NULL, NULL);

        if (childPid < 0) {
            /* Refuse the request; the connection carries on without it. */
            fprintf(stderr, "Refusing a shell: forkpty() failed: %s\n",
                    strerror(errno));
            return 1;
        }
        else if (childPid == 0) {
            /* Child process */
            const char *args[] = {"-sh", NULL};

            signal(SIGINT, SIG_DFL);

            #ifdef SHELL_DEBUG
                printf("userName is %s\n", userName);
                system("env");
            #endif

            /* Started as root, the shell runs as the user who logged in,
             * or not at all. Otherwise the process has no root to give
             * up. */
            if (geteuid() == 0) {
                /* Give the user its terminal, so it can reopen it by
                 * name. */
                if (fchown(STDIN_FILENO, p_passwd->pw_uid, (gid_t)-1) != 0
                        || fchmod(STDIN_FILENO, 0620) != 0) {
                    _exit(EXIT_FAILURE);
                }
                if (initgroups(p_passwd->pw_name, p_passwd->pw_gid) != 0
                        || setgid(p_passwd->pw_gid) != 0
                        || setuid(p_passwd->pw_uid) != 0) {
                    _exit(EXIT_FAILURE);
                }
                if (p_passwd->pw_uid != 0
                        && (setuid(0) == 0 || seteuid(0) == 0)) {
                    _exit(EXIT_FAILURE);
                }
            }

            setenv("HOME", p_passwd->pw_dir, 1);
            setenv("LOGNAME", p_passwd->pw_name, 1);
            rc = chdir(p_passwd->pw_dir);
            if (rc != 0) {
                /* Never return: the child would run on inside the library
                 * and write to the parent's socket. */
                _exit(EXIT_FAILURE);
            }

            /* keep only the pty on 0-2; don't leak the server's sockets */
            #ifdef HAVE_CLOSEFROM
                closefrom(STDERR_FILENO + 1);
            #else
            {
                long fd;
                long maxFd = sysconf(_SC_OPEN_MAX);

                if (maxFd < 0) {
                    maxFd = 1024;
                }
                for (fd = STDERR_FILENO + 1; fd < maxFd; fd++) {
                    (void)close((int)fd);
                }
            }
            #endif

            execv("/bin/sh", (char **)args);
            _exit(EXIT_FAILURE);
        }
        #ifdef SHELL_DEBUG
            printf("In childPid > 0; getpid=%d\n", (int)getpid());
        #endif
        /* The child is the connection's from here, so every exit below can
         * end it. */
        threadCtx->shellPid = childPid;

        rc = tcgetattr(threadCtx->shellCtx.appFd, &tios);
        if (rc != 0) {
            printf("tcgetattr failed: rc =%d,errno=%x\n", rc, errno);
            ShellChildCleanup(threadCtx);
            return 1;
        }
        rc = tcsetattr(threadCtx->shellCtx.appFd, TCSAFLUSH, &tios);
        if (rc != 0) {
            printf("tcsetattr failed: rc =%d,errno=%x\n", rc, errno);
            ShellChildCleanup(threadCtx);
            return 1;
        }
        tcp_set_nonblocking(&threadCtx->shellCtx.appFd);

        /* Installed only now: the refusals above reap their own child. */
        signal(SIGCHLD, ChildSig);

        #ifdef SHELL_DEBUG
            termios_show(threadCtx->shellCtx.appFd);
        #endif

        /* set initial size of terminal based on saved size */
        #if !defined(NO_TERMIOS) && defined(WOLFSSH_TERM)
        #if defined(HAVE_SYS_IOCTL_H)
        wolfSSH_DoModes(ssh->modes, ssh->modesSz, threadCtx->shellCtx.appFd);
        {
            struct winsize s;

            WMEMSET(&s, 0, sizeof(s));
            s.ws_col = ssh->widthChar;
            s.ws_row = ssh->heightRows;
            s.ws_xpixel = ssh->widthPixels;
            s.ws_ypixel = ssh->heightPixels;

            ioctl(threadCtx->shellCtx.appFd, TIOCSWINSZ, &s);
        }
        #endif /* HAVE_SYS_IOCTL_H */

        wolfSSH_SetTerminalResizeCtx(ssh, (void*)&threadCtx->shellCtx.appFd);
        #endif /* !NO_TERMIOS && WOLFSSH_TERM */
    }
#endif /* WOLFSSH_SHELL */

    /* Claim the channel only once it can be served. Claiming it up front
     * would leave the worker driving a connected shell that never started. */
    threadCtx->shellCtx.channelId = channelId;
    threadCtx->shellCtx.state = APP_STATE_CONNECTED;

    return WS_SUCCESS;
}


#ifdef WOLFSSH_SFTP
static int wsSubsysStartCb(WOLFSSH_CHANNEL* channel, void* vCtx)
{
    int rej = 1;

    if (vCtx && channel) {
        thread_ctx_t* threadCtx;
        const char* cmd;
        WS_SessionType type;

        threadCtx = (thread_ctx_t*)vCtx;

        if (SessionInUse(threadCtx)) {
            return 1;
        }

        cmd = wolfSSH_ChannelGetSessionCommand(channel);
        type = wolfSSH_ChannelGetSessionType(channel);

        /* A truncated subsystem string leaves the command NULL, and this
         * runs before anything else has looked at it. The name matches
         * whole, length and bytes, as wolfSSH_SFTP_accept() asks: granting
         * sftp with an embedded NUL answers success on a session it then
         * refuses. */
        if (type == WOLFSSH_SESSION_SUBSYSTEM && cmd != NULL
                && wolfSSH_ChannelGetSessionCommandSz(channel)
                        == (word32)WSTRLEN("sftp")
                && WSTRCMP(cmd, "sftp") == 0
                && TransferChannel(threadCtx, channel)) {
            threadCtx->doSftp = 1;
            rej = WS_SUCCESS;
        }
    }

    return rej;
}
#endif /* WOLFSSH_SFTP */


/* An "scp ..." command starts a transfer, anything else runs as a session,
 * the same as a shell request: the echoserver never runs the command. */
static int wsExecStartCb(WOLFSSH_CHANNEL* channel, void* vCtx)
{
    int rej = 1;

    if (vCtx && channel) {
        if (SessionInUse((thread_ctx_t*)vCtx)) {
            return 1;
        }

#ifdef WOLFSSH_SCP
        /* The test wolfSSH_accept() diverts on, so a command granted here
         * as a transfer is served as one. */
        if (wolfSSH_ChannelCommandIsScp(channel) == 1) {
            /* An scp command the transfer cannot be run for is refused
             * rather than served as a session. */
            if (TransferChannel((thread_ctx_t*)vCtx, channel)) {
                ((thread_ctx_t*)vCtx)->doScp = 1;
                rej = WS_SUCCESS;
            }
        }
        else
#endif /* WOLFSSH_SCP */
        {
            rej = wsShellStartCb(channel, vCtx);
        }
    }

    return rej;
}


#ifdef SHELL_DEBUG

static void display_ascii(char *p_buf,
                          int count)
{
  int i;

  printf("  *");
  for (i = 0; i < count; i++) {
    char      tmp_char    = p_buf[i];

    if ((isalnum(tmp_char) || ispunct(tmp_char)) && (tmp_char > 0))
        printf("%c", tmp_char);
    else
        printf(".");
  }
  printf("*\n");
}


static void buf_dump(unsigned char *buf, int len)
{
    int i;

    printf("\n");
    for (i = 0; i<len; i++) {
        if ((i%16) == 0) {
            printf("%04x :", i);
        }
        printf("%02x ", (unsigned char)buf[i]);

        if (((i + 1)%16) == 0) {
            display_ascii((char*)(buf+i - 15), 16);
        }
    }
    if ((len % 16) != 0) {
        display_ascii((char*)(buf +len -len%16), (len%16));
    }
    return;
}

#endif /* SHELL_DEBUG */


#ifdef WOLFSSH_STATIC_MEMORY
    #ifndef WOLFSSL_STATIC_MEMORY
        #error Requires the static memory functions from wolfSSL
    #endif
    #if defined(WOLFSSH_SCP) || defined(WOLFSSH_SHELL) || defined(WOLFSSH_FWD)
        #warning Static memory configuration for SFTP, results may vary.
    #endif
    typedef WOLFSSL_HEAP_HINT ES_HEAP_HINT;

     /* This static buffer is tuned for building with SFTP only. The static
      * buffer size is calculated by multiplying the pairs of sizeList items
      * and distList items and summing (32*64 + 128*118 + ...) and adding
      * the sum of the distList values times the sizeof wc_Memory (rounded up
      * to a word, 24). This total was 288kb plus change, rounded up to 289. */
    #ifndef ES_STATIC_SIZES
        #define ES_STATIC_SIZES 32,128,384,800,3120,8400,17552,32846,131072
    #endif
    #ifndef ES_STATIC_DISTS
        #define ES_STATIC_DISTS 64,118,3,4,6,2,2,2,1
    #endif
    #ifndef ES_STATIC_LISTSZ
        #define ES_STATIC_LISTSZ 9
    #endif
    #ifndef ES_STATIC_BUFSZ
        #define ES_STATIC_BUFSZ (289*1024)
    #endif
    static const word32 static_sizeList[] = {ES_STATIC_SIZES};
    static const word32 static_distList[] = {ES_STATIC_DISTS};
    static byte static_buffer[ES_STATIC_BUFSZ];

    static void wolfSSH_MemoryPrintStats(ES_HEAP_HINT* hint)
    {
        if (hint != NULL) {
            word16 i;
            WOLFSSL_MEM_STATS stats;

            wolfSSL_GetMemStats(hint->memory, &stats);

            /* print to stderr so is on the same pipe as WOLFSSL_DEBUG */
            fprintf(stderr, "Total mallocs        = %d\n", stats.totalAlloc);
            fprintf(stderr, "Total frees          = %d\n", stats.totalFr);
            fprintf(stderr, "Current mallocs      = %d\n", stats.curAlloc);
            fprintf(stderr, "Available IO         = %d\n", stats.avaIO);
            fprintf(stderr, "Max con. handshakes  = %d\n", stats.maxHa);
            fprintf(stderr, "Max con. IO          = %d\n", stats.maxIO);
            fprintf(stderr, "State of memory blocks: size : available\n");
            for (i = 0; i < WOLFMEM_MAX_BUCKETS; i++) {
                fprintf(stderr, "                    %8d : %d\n",
                        stats.blockSz[i], stats.avaBlock[i]);
            }
        }
    }

    static void wolfSSH_MemoryConnPrintStats(ES_HEAP_HINT* hint)
    {
        if (hint != NULL) {
            WOLFSSL_MEM_CONN_STATS* stats = hint->stats;

            /* fill out statistics if wanted and WOLFMEM_TRACK_STATS flag */
            if (hint->memory->flag & WOLFMEM_TRACK_STATS
                    && hint->stats != NULL) {
                fprintf(stderr, "peak connection memory    = %d\n",
                        stats->peakMem);
                fprintf(stderr, "current memory in use     = %d\n",
                        stats->curMem);
                fprintf(stderr, "peak connection allocs    = %d\n",
                        stats->peakAlloc);
                fprintf(stderr, "current connection allocs = %d\n",
                        stats->curAlloc);
                fprintf(stderr, "total connection allocs   = %d\n",
                        stats->totalAlloc);
                fprintf(stderr, "total connection frees    = %d\n\n",
                        stats->totalFr);
            }
        }
    }
#else
    typedef void ES_HEAP_HINT;
#endif


/* Bytes appCtx still owes the channel. */
static word32 app_staged(const WS_AppCtx* appCtx)
{
    return appCtx->bufferIdx - appCtx->bufferOff;
}


/* Hand the staged bytes to the channel, advancing bufferOff by however many
 * it took. Returns 0 while the send is owed or done, negative to end the
 * session. */
static int app_drain_to_channel(WOLFSSH* ssh, WS_AppCtx* appCtx,
        word32 channelId, int* wantWrite)
{
    int savedError;
    int ret = 0;
    int cnt;

    while (app_staged(appCtx) > 0) {
        savedError = ssh->error;
        cnt = wolfSSH_ChannelIdSend(ssh, channelId,
                appCtx->buffer + appCtx->bufferOff, app_staged(appCtx));
        if (cnt > 0) {
            if ((word32)cnt > app_staged(appCtx)) {
                ret = WS_FATAL_ERROR;
                break;
            }
            appCtx->bufferOff += (word32)cnt;
            continue;
        }

        if (cnt == WS_WANT_WRITE) {
            *wantWrite = 1;
        }
        else if (cnt == WS_WINDOW_FULL || cnt == WS_REKEYING
                || cnt == WS_CHANNEL_NOT_CONF || cnt == WS_CHAN_RXD) {
            /* Owed, not failed: put back the code from before the send, so
             * the worker's later wolfSSH_get_error() does not read it. */
            ssh->error = savedError;
        }
        else {
            ret = (cnt < 0) ? cnt : WS_FATAL_ERROR;
        }
        break;
    }

    if (app_staged(appCtx) == 0) {
        appCtx->bufferIdx = 0;
        appCtx->bufferOff = 0;
    }

    return ret;
}


/* Loop the shell channel's buffered data back to it, staging in
 * shellCtx.buffer, which echo mode leaves free. Sets dry once the channel
 * holds nothing more. Returns 0, or negative to end the session. */
static int app_echo_pump(WOLFSSH* ssh, thread_ctx_t* threadCtx, int* wantWrite,
        int* dry)
{
    WS_AppCtx* appCtx = &threadCtx->shellCtx;
    int cnt;
    int ret;

    *dry = 0;

    for (;;) {
        word32 freshSz = 0;

        if (app_staged(appCtx) == 0) {
            cnt = wolfSSH_ChannelIdRead(ssh, appCtx->channelId,
                    appCtx->buffer, (word32)sizeof appCtx->buffer);
            /* A negative read cannot be retried, so end the session. */
            if (cnt < 0) {
                return cnt;
            }
            if (cnt == 0) {
                *dry = 1;
                break;
            }
            #ifdef SHELL_DEBUG
                buf_dump(appCtx->buffer, cnt);
            #endif
            appCtx->bufferIdx = (word32)cnt;
            appCtx->bufferOff = 0;
            freshSz = (word32)cnt;
        }

        ret = app_drain_to_channel(ssh, appCtx, appCtx->channelId, wantWrite);
        if (ret < 0) {
            return ret;
        }
        /* After the drain, so the echo precedes what the chunk asks for */
        if (freshSz > 0 && process_bytes(threadCtx, appCtx->buffer, freshSz)) {
            ChildRunning = 0;
            break;
        }
        if (app_staged(appCtx) > 0) {
            break;
        }
    }

    return 0;
}


#ifdef WOLFSSH_AGENT

/* Write every byte to a blocking socket, retrying what an interrupted
 * write left behind. Returns bufSz, or -1 */
static int app_write_all(WS_SOCKET_T fd, const byte* buf, word32 bufSz)
{
    word32 off = 0;
    int cnt;

    while (off < bufSz) {
        cnt = (int)send(fd, (const char*)buf + off, (int)(bufSz - off), 0);

        if (cnt > 0) {
            off += (word32)cnt;
        }
        else if (cnt < 0 && SOCKET_ERRNO == SOCKET_EINTR) {
            continue;
        }
        else {
            return -1;
        }
    }

    return (int)bufSz;
}

#endif /* WOLFSSH_AGENT */


#if defined(WOLFSSH_SHELL) || defined(WOLFSSH_FWD)

/* Bytes read from the channel that appFd has not taken yet. */
static word32 app_fd_staged(const WS_AppCtx* appCtx)
{
    return appCtx->fdIdx - appCtx->fdOff;
}


/* Move what the channel holds into appFd, which must be nonblocking, keeping
 * whatever a write would not take. Returns 0, or negative to end the
 * session. */
static int app_pump_to_fd(WOLFSSH* ssh, WS_AppCtx* appCtx, int isSocket)
{
    int cnt;
    int err;

#ifndef WOLFSSH_SHELL
    (void)isSocket;
#endif

    for (;;) {
        if (app_fd_staged(appCtx) == 0) {
            appCtx->fdIdx = 0;
            appCtx->fdOff = 0;
            cnt = wolfSSH_ChannelIdRead(ssh, appCtx->channelId,
                    appCtx->fdBuffer, (word32)sizeof appCtx->fdBuffer);
            if (cnt <= 0) {
                return cnt;
            }
            #ifdef SHELL_DEBUG
                buf_dump(appCtx->fdBuffer, cnt);
            #endif
            appCtx->fdIdx = (word32)cnt;
        }

#ifdef WOLFSSH_SHELL
        if (!isSocket) {
            cnt = (int)write(appCtx->appFd,
                    appCtx->fdBuffer + appCtx->fdOff,
                    app_fd_staged(appCtx));
        }
        else {
            cnt = (int)send(appCtx->appFd,
                    (const char*)appCtx->fdBuffer + appCtx->fdOff,
                    (int)app_fd_staged(appCtx), 0);
        }
#else
        cnt = (int)send(appCtx->appFd,
                (const char*)appCtx->fdBuffer + appCtx->fdOff,
                (int)app_fd_staged(appCtx), 0);
#endif

        if (cnt > 0) {
            appCtx->fdOff += (word32)cnt;
            continue;
        }
        err = SOCKET_ERRNO;
        if (cnt < 0 && err == SOCKET_EINTR) {
            continue;
        }
        /* appFd is full; its entry in the write set wakes the retry. */
        if (cnt < 0 && (err == SOCKET_EWOULDBLOCK || err == SOCKET_EAGAIN)) {
            return 0;
        }
        return WS_FATAL_ERROR;
    }
}

#endif /* WOLFSSH_SHELL || WOLFSSH_FWD */


#ifdef WOLFSSH_FWD

/* Seconds a stalled forward gets, once the session is over, to take what the
 * channel still holds. */
#define APP_FLUSH_SECS 5

/* A peer that ends the session right after its data would otherwise lose
 * what the forward had not written yet. */
static void app_flush_fd(WOLFSSH* ssh, WS_AppCtx* appCtx)
{
    int waited = 0;
    int sel;

    for (;;) {
        if (app_pump_to_fd(ssh, appCtx, 1) < 0
                || app_fd_staged(appCtx) == 0) {
            break;
        }
        sel = tcp_select_write(appCtx->appFd, 1);
        if (sel == WS_SELECT_TIMEOUT) {
            if (++waited >= APP_FLUSH_SECS) {
                break;
            }
        }
        else if (sel != WS_SELECT_SEND_READY) {
            break;
        }
    }
}

#endif /* WOLFSSH_FWD */


static int ssh_worker(thread_ctx_t* threadCtx)
{
    WOLFSSH* ssh;
    WS_SOCKET_T sshFd;
    int rc = 0;
    /* What the loop hands back, so a transfer taking over the session
     * still leaves through the cleanup below it. */
    int workerRet = 0;
    int eofAnswered = 0;
    /* Without a shell there is no child to outlive the peer's EOF, and the
     * read path echoes unconditionally. */
    int echoOnly = 1;
#ifdef WOLFSSH_SHELL
    /* The pty has given up all its output, and it takes no more input. */
    int shellDry = 0;
    int shellInputDone = 0;
#endif
#ifdef WOLFSSH_AGENT
    int agentOpened = 0;
#endif
#if defined(WOLFSSL_PTHREADS) && defined(WOLFSSL_TEST_GLOBAL_REQ)
    pthread_t globalReq_th;
#endif

    if (threadCtx == NULL)
        return 1;

    ssh = threadCtx->ssh;
    if (ssh == NULL)
        return WS_FATAL_ERROR;

#ifdef WOLFSSH_SHELL
    echoOnly = threadCtx->echo;
#endif

    sshFd = wolfSSH_get_fd(ssh);

    if (threadCtx->shellCtx.state != APP_STATE_CONNECTED) {
        /* The legacy path: accept() answered the session request itself,
         * with no callback registered to claim the channel. Take it when
         * it was granted and there is somewhere to put the data: nothing
         * started a shell, so a shell build serves it only in echo mode.
         * The grant is read from internal.h; the library has no public
         * accessor for it yet. */
        WOLFSSH_CHANNEL* sessionChannel;
        int canServe = 1;

#ifdef WOLFSSH_SHELL
        canServe = echoOnly || threadCtx->shellCtx.appFd >= 0;
#endif

        sessionChannel = wolfSSH_ChannelNext(ssh, NULL);
        if (canServe && sessionChannel != NULL
                && sessionChannel->sessionGranted
                && wolfSSH_ChannelGetId(sessionChannel,
                        &threadCtx->shellCtx.channelId,
                        WS_CHANNEL_ID_SELF) == WS_SUCCESS) {
            threadCtx->shellCtx.state = APP_STATE_CONNECTED;
        }
    }

#if defined(WOLFSSL_PTHREADS) && defined(WOLFSSL_TEST_GLOBAL_REQ)
    /* submit Global Request for keep-alive */
    rc = pthread_create(&globalReq_th, NULL, global_req, threadCtx);
    if (rc != 0)
        printf("pthread_create() failed.\n");
#endif

    {
        /* Parent process */
        int wantWrite = 0;
#ifdef WOLFSSH_AGENT
        WS_SOCKET_T agentFd = -1;
        word32 agentChannelId = -1;
#endif
#ifdef WOLFSSH_FWD
        WS_SOCKET_T fwdFd = -1;
#endif

        ChildRunning = 1;

        for (;;) {
            fd_set readFds;
            fd_set writeFds;
            struct timeval* waitTime = NULL;
        #ifdef WOLFSSH_SHELL
            struct timeval noWait;
            int shellExited;
        #endif
            int writable;
            int writeArmed;
            WS_SOCKET_T maxFd;
            int cnt_r;

            #ifdef WOLFSSH_SHELL
            /* A shell's exit is not the end of its output: a rekey or a full
             * window can still be holding it back. Sampled ahead of the
             * select, so an idle pty after it has nothing more to give. */
            shellExited = !ChildRunning;
            if (!echoOnly && threadCtx->shellCtx.appFd >= 0) {
                if (shellDry && app_staged(&threadCtx->shellCtx) == 0
                        && !wolfSSH_OutputPending(ssh)) {
                    break;
                }
            }
            else
            #endif
            if (!ChildRunning) {
                break;
            }

            FD_ZERO(&readFds);
            FD_SET(sshFd, &readFds);
            maxFd = sshFd;

            #ifdef WOLFSSH_AGENT
            /* The peer's auth-agent-req lands after wolfSSH_accept() has
             * already returned in application-driven mode, so the channel
             * answering it is opened here rather than inside accept(). The
             * call reports WS_BAD_ARGUMENT until the request arrives. It
             * runs ahead of the write set: an open the socket would not
             * take has to reach that set this pass, or the wait below is
             * for readability alone and the peer is waiting on the open. */
            if (!agentOpened) {
                int agentRc = wolfSSH_AGENT_ChannelOpen(ssh);

                if (agentRc == WS_SUCCESS) {
                    /* The relay below addresses the agent channel by its
                     * own id, which only internal.h exposes. */
                    agentChannelId = ssh->agent->channel;
                    agentOpened = 1;
                }
                else if (agentRc == WS_WANT_WRITE)
                    wantWrite = 1;
            }
            #endif

            if (wolfSSH_OutputPending(ssh))
                wantWrite = 1;

            FD_ZERO(&writeFds);
            writeArmed = wantWrite;
            if (wantWrite)
                FD_SET(sshFd, &writeFds);

            /* Keep appFd out of the read set while buffer holds bytes for the
             * channel, and in the write set while fdBuffer holds bytes for
             * appFd. */
            #ifdef WOLFSSH_SHELL
            if (threadCtx->shellCtx.state == APP_STATE_CONNECTED
                    && threadCtx->shellCtx.appFd >= 0) {
                if (!shellDry && app_staged(&threadCtx->shellCtx) == 0) {
                    FD_SET(threadCtx->shellCtx.appFd, &readFds);
                    if (shellExited) {
                        WMEMSET(&noWait, 0, sizeof(noWait));
                        waitTime = &noWait;
                    }
                }
                if (!shellInputDone
                        && app_fd_staged(&threadCtx->shellCtx) > 0) {
                    FD_SET(threadCtx->shellCtx.appFd, &writeFds);
                    writeArmed = 1;
                }
                if (threadCtx->shellCtx.appFd > maxFd)
                    maxFd = threadCtx->shellCtx.appFd;
            }
            #endif /* WOLFSSH_SHELL */
            #ifdef WOLFSSH_AGENT
            /* The poll above creates this listener mid-loop; re-read it
             * each pass rather than caching it. */
            if (threadCtx->agentCtx.state == APP_STATE_LISTEN
                    && threadCtx->agentCtx.listenFd >= 0) {
                FD_SET(threadCtx->agentCtx.listenFd, &readFds);
                if (threadCtx->agentCtx.listenFd > maxFd)
                    maxFd = threadCtx->agentCtx.listenFd;
            }
            if (agentFd >= 0
                    && threadCtx->agentCtx.state == APP_STATE_CONNECTED
                    && app_staged(&threadCtx->agentCtx) == 0) {
                FD_SET(agentFd, &readFds);
                if (agentFd > maxFd)
                    maxFd = agentFd;
            }
            #endif /* WOLFSSH_AGENT */
            #ifdef WOLFSSH_FWD
            /* The fwd callback connects a direct forward, and its cleanup
             * closes one, from inside wolfSSH_worker(). */
            fwdFd = threadCtx->fwdCtx.appFd;
            /* The fwd callback creates this listener mid-loop; re-read it
             * each pass rather than caching it. */
            if (threadCtx->fwdCtx.state == APP_STATE_LISTEN
                    && threadCtx->fwdCtx.listenFd >= 0) {
                FD_SET(threadCtx->fwdCtx.listenFd, &readFds);
                if (threadCtx->fwdCtx.listenFd > maxFd)
                    maxFd = threadCtx->fwdCtx.listenFd;
            }
            if (fwdFd >= 0
                    && threadCtx->fwdCtx.state == APP_STATE_CONNECTED) {
                if (app_staged(&threadCtx->fwdCtx) == 0)
                    FD_SET(fwdFd, &readFds);
                if (app_fd_staged(&threadCtx->fwdCtx) > 0) {
                    FD_SET(fwdFd, &writeFds);
                    writeArmed = 1;
                }
                if (fwdFd > maxFd)
                    maxFd = fwdFd;
            }
            #endif /* WOLFSSH_FWD */

            rc = select((int)maxFd + 1, &readFds,
                    writeArmed ? &writeFds : NULL, NULL, waitTime);
            if (rc == -1) {
                if (SOCKET_ERRNO == SOCKET_EINTR) {
                    continue;
                }
                break;
            }
            #ifdef WOLFSSH_SHELL
            if (waitTime != NULL
                    && !FD_ISSET(threadCtx->shellCtx.appFd, &readFds)) {
                shellDry = 1;
            }
            #endif
            writable = wantWrite && FD_ISSET(sshFd, &writeFds);
            wantWrite = 0;

            if (FD_ISSET(sshFd, &readFds) || writable) {
                word32 lastChannel = 0;

                /* The following tries to read from the first channel inside
                   the stream. If the pending data in the socket is for
                   another channel, this will return an error with id
                   WS_CHAN_RXD. That means the agent has pending data in its
                   channel. The additional channel is only used with the
                   agent. */
                cnt_r = wolfSSH_worker(ssh, &lastChannel);
                #ifdef WOLFSSH_SFTP
                if (threadCtx->doSftp) {
                    workerRet = WS_SFTP_COMPLETE;
                    break;
                }
                #endif
                #ifdef WOLFSSH_SCP
                if (threadCtx->doScp) {
                    workerRet = WS_SCP_INIT;
                    break;
                }
                #endif
                /* rc keeps the worker's status: cnt_r and ssh->error are
                 * both reused. */
                rc = cnt_r;
                if (rc == WS_FATAL_ERROR) {
                    int err = wolfSSH_get_error(ssh);

                    if (err == WS_WANT_READ || err == WS_WANT_WRITE)
                        rc = err;
                }

                /* The peer is done sending: hand back the backlog and answer
                 * its EOF, since the library no longer answers for us. Off
                 * the channel's own state, not the once-only WS_EOF status.
                 * Echo mode only; a shell child on a pty still produces.
                 * A claimed session only: unclaimed, shellCtx.channelId is
                 * still 0, which is the first channel the peer is given. */
                if (!eofAnswered && echoOnly
                        && threadCtx->shellCtx.state == APP_STATE_CONNECTED) {
                    WOLFSSH_CHANNEL* eofChannel;

                    eofChannel = wolfSSH_ChannelFind(ssh,
                            threadCtx->shellCtx.channelId, WS_CHANNEL_ID_SELF);
                    if (eofChannel != NULL
                            && wolfSSH_ChannelGetEof(eofChannel)) {
                        int eofDrained = 0;

                        if (app_echo_pump(ssh, threadCtx, &wantWrite,
                                    &eofDrained) < 0) {
                            break;
                        }

                        /* Only an emptied channel earns the EOF; anything
                         * else is retried on a later pass. */
                        if (eofDrained) {
                            int eofRet;

                            eofRet = wolfSSH_ChannelSendEof(eofChannel);
                            /* A rekey queues nothing, so the reply is still
                             * owed and the KEX traffic wakes the next pass.
                             * A short send already bundled it. */
                            if (eofRet != WS_REKEYING) {
                                eofAnswered = 1;
                                ChildRunning = 0;
                            }
                        }
                    }
                }

                if (cnt_r < 0) {
                    /* wolfSSH_worker() reports WS_REKEYING in place of
                     * WS_CHAN_RXD while a rekey is in flight, and the data
                     * report is never raised again, so drain on both or the
                     * buffered bytes sit there and the peer waits forever.
                     * wolfSSH_ChannelIdRead() has no isKeying gate; the window
                     * credit it owes is parked until the rekey finishes. */
                    if (rc == WS_CHAN_RXD || rc == WS_REKEYING) {
                        /* The session and the forward are drained by their
                         * pumps below, on every pass. */
                        #ifdef WOLFSSH_AGENT
                        if (lastChannel == agentChannelId) {
                            int agentRxd = 0;

                            /* One message can carry more than fdBuffer
                             * holds, and no later report asks for the
                             * rest, so drain it all now. */
                            for (;;) {
                                cnt_r = wolfSSH_ChannelIdRead(ssh,
                                        agentChannelId,
                                        threadCtx->agentCtx.fdBuffer,
                                        sizeof threadCtx->agentCtx.fdBuffer);
                                if (cnt_r <= 0)
                                    break;
                                agentRxd = 1;
                                #ifdef SHELL_DEBUG
                                    buf_dump(threadCtx->agentCtx.fdBuffer,
                                            cnt_r);
                                #endif
                                /* A reply for an agent client that has
                                 * hung up has nowhere to go; drop it. */
                                if (agentFd >= 0 && app_write_all(agentFd,
                                            threadCtx->agentCtx.fdBuffer,
                                            (word32)cnt_r) < 0) {
                                    agentRxd = -1;
                                    break;
                                }
                            }
                            if (agentRxd < 0)
                                break;
                            if (agentRxd == 0) {
                                /* Nothing was buffered. Only an actual data
                                 * report makes that a failure. */
                                if (rc == WS_REKEYING && cnt_r == 0)
                                    continue;
                                break;
                            }
                        }
                        #endif
                    }
                    else if (rc == WS_CHANNEL_CLOSED) {
                        /* wolfSSH_worker() names the channel only for the
                         * data and EOF statuses; DoChannelClose() recorded
                         * the id it retired. */
                        wolfSSH_GetLastRxId(ssh, &lastChannel);
                        #ifdef WOLFSSH_SHELL
                        /* Nobody is left to take what the shell is owed, and
                         * waiting on it would outlast the shell. */
                        if (lastChannel == threadCtx->shellCtx.channelId) {
                            threadCtx->shellCtx.bufferIdx = 0;
                            threadCtx->shellCtx.bufferOff = 0;
                        }
                        #endif
                        #ifdef WOLFSSH_FWD
                        if (lastChannel == threadCtx->fwdCtx.channelId) {
                            if (threadCtx->fwdCtx.appFd == -1) {
                                /* The LOCAL_CLEANUP handler ran ahead of
                                 * this and closed the socket; only this
                                 * copy of the descriptor is stale. */
                                fwdFd = -1;
                            }
                            else if (threadCtx->fwdCtx.state
                                    == APP_STATE_CONNECTED) {
                                /* A locally opened forward is armed by no
                                 * LOCAL_SETUP and so draws no cleanup. Its
                                 * teardown is ours, even once the forward
                                 * itself was cancelled. A connection still
                                 * waiting for its channel is not this
                                 * channel's to close. */
                                WCLOSESOCKET(threadCtx->fwdCtx.appFd);
                                threadCtx->fwdCtx.appFd = -1;
                                fwdFd = -1;
                                if (threadCtx->fwdCbCtx.originName != NULL) {
                                    WFREE(threadCtx->fwdCbCtx.originName,
                                            NULL, 0);
                                    threadCtx->fwdCbCtx.originName = NULL;
                                }
                                threadCtx->fwdCtx.state =
                                    threadCtx->fwdCtx.listenFd != -1 ?
                                    APP_STATE_LISTEN : APP_STATE_INIT;
                            }
                        }
                        #endif
                        continue;
                    }
                    else if (rc == WS_EOF) {
                        /* The half-close is answered by the durable check
                         * above, which has already run this pass. */
                        continue;
                    }
                    else if (rc == WS_WANT_WRITE) {
                        /* The send is owed, not lost: wait for the socket to
                         * take it. Application-driven mode answers session
                         * requests here, so a blocked reply would otherwise
                         * end a session accept() used to carry through. */
                        wantWrite = 1;
                        continue;
                    }
                    else if (rc != WS_WANT_READ) {
                        #ifdef SHELL_DEBUG
                            printf("Break:read sshFd returns %d: errno =%x\n",
                                    cnt_r, errno);
                        #endif
                        break;
                    }
                }
            }
            #ifdef WOLFSSH_SHELL
            if (threadCtx->shellCtx.state == APP_STATE_CONNECTED
                    && threadCtx->shellCtx.appFd >= 0) {
                if (FD_ISSET(threadCtx->shellCtx.appFd, &readFds)) {
                    cnt_r = (int)read(threadCtx->shellCtx.appFd,
                            threadCtx->shellCtx.buffer,
                            sizeof threadCtx->shellCtx.buffer);
                    /* This read will return 0 on EOF */
                    if (cnt_r <= 0) {
                        int err = errno;
                        if (cnt_r == 0 || err != EAGAIN) {
                            #ifdef SHELL_DEBUG
                                printf("Break:read childFd returns %d: "
                                        "errno =%x\n",
                                        cnt_r, err);
                            #endif
                            shellDry = 1;
                        }
                    }
                    else {
                        #ifdef SHELL_DEBUG
                            buf_dump(threadCtx->shellCtx.buffer, cnt_r);
                        #endif
                        threadCtx->shellCtx.bufferIdx = (word32)cnt_r;
                        threadCtx->shellCtx.bufferOff = 0;
                    }
                }
            }
            #endif /* WOLFSSH_SHELL */
            /* On every pass, whatever woke it: send buffer to the channel and
             * the channel's data to appFd, or echo it in echo mode. */
            if (threadCtx->shellCtx.state == APP_STATE_CONNECTED) {
                int echoDry;

                if (!echoOnly) {
                    if (app_drain_to_channel(ssh, &threadCtx->shellCtx,
                                threadCtx->shellCtx.channelId,
                                &wantWrite) < 0) {
                        break;
                    }
                    #ifdef WOLFSSH_SHELL
                    if (threadCtx->shellCtx.appFd >= 0 && !shellInputDone) {
                        int pumpRet;

                        pumpRet = app_pump_to_fd(ssh, &threadCtx->shellCtx, 0);
                        /* A pty whose shell is gone refuses the write while
                         * it still holds output, so only the input stops
                         * here. Any other code is the channel's. */
                        if (pumpRet == WS_FATAL_ERROR) {
                            shellInputDone = 1;
                        }
                        else if (pumpRet < 0) {
                            break;
                        }
                    }
                    #endif
                }
                else if (app_echo_pump(ssh, threadCtx, &wantWrite,
                            &echoDry) < 0) {
                    break;
                }
            }
            #ifdef WOLFSSH_AGENT
            if (agentFd >= 0
                    && threadCtx->agentCtx.state == APP_STATE_CONNECTED) {
                if (FD_ISSET(agentFd, &readFds)) {
                    #ifdef SHELL_DEBUG
                        printf("agentFd set in readfd\n");
                    #endif
                    cnt_r = (int)recv(agentFd,
                            threadCtx->agentCtx.buffer,
                            sizeof threadCtx->agentCtx.buffer, 0);
                    if (cnt_r == 0) {
                        /* Read zero-returned. Socket is closed. Go back
                           to listening. */
                        WCLOSESOCKET(agentFd);
                        agentFd = -1;
                        threadCtx->agentCtx.appFd = -1;
                        threadCtx->agentCtx.state = APP_STATE_LISTEN;
                        continue;
                    }
                    else if (cnt_r < 0) {
                        int err = SOCKET_ERRNO;
                        #ifdef SHELL_DEBUG
                            printf("Break:read agentFd returns %d: "
                                   "errno = %d\n", cnt_r, err);
                        #endif
                        if (err == SOCKET_ECONNRESET ||
                                err == SOCKET_ECONNABORTED) {
                            /* Connection reset. Socket is closed.
                             * Go back to listening. */
                            WCLOSESOCKET(agentFd);
                            agentFd = -1;
                            threadCtx->agentCtx.appFd = -1;
                            threadCtx->agentCtx.state = APP_STATE_LISTEN;
                            continue;
                        }
                        break;
                    }
                    else {
                        #ifdef SHELL_DEBUG
                            buf_dump(threadCtx->agentCtx.buffer, cnt_r);
                        #endif
                        threadCtx->agentCtx.bufferIdx = (word32)cnt_r;
                        threadCtx->agentCtx.bufferOff = 0;
                    }
                }
                if (app_drain_to_channel(ssh, &threadCtx->agentCtx,
                            agentChannelId, &wantWrite) < 0) {
                    break;
                }
            }
            if (threadCtx->agentCtx.state == APP_STATE_LISTEN
                    && threadCtx->agentCtx.listenFd >= 0) {
                if (FD_ISSET(threadCtx->agentCtx.listenFd, &readFds)) {
                    #ifdef SHELL_DEBUG
                        printf("accepting agent connection\n");
                    #endif
                    agentFd = accept(threadCtx->agentCtx.listenFd, NULL, NULL);
                    if (agentFd == -1) {
                        rc = errno;
                        if (rc != SOCKET_EWOULDBLOCK) {
                            break;
                        }
                    }
                    else {
                        threadCtx->agentCtx.bufferIdx = 0;
                        threadCtx->agentCtx.bufferOff = 0;
                        threadCtx->agentCtx.state = APP_STATE_CONNECTED;
                        threadCtx->agentCtx.appFd = agentFd;
                    }
                }
            }
            #endif /* WOLFSSH_AGENT */
            #ifdef WOLFSSH_FWD
            fwdFd = threadCtx->fwdCtx.appFd;
            if (fwdFd >= 0
                    && threadCtx->fwdCtx.state == APP_STATE_CONNECTED) {
                if (FD_ISSET(fwdFd, &readFds)) {
                    #ifdef SHELL_DEBUG
                        printf("fwdFd set in readfd\n");
                    #endif
                    cnt_r = (int)recv(fwdFd, threadCtx->fwdCtx.buffer,
                            sizeof threadCtx->fwdCtx.buffer, 0);
                    if (cnt_r == 0) {
                        /* Read zero-returned. Socket is closed. Go back
                           to listening, or to idle with no listener. */
                        WCLOSESOCKET(fwdFd);
                        fwdFd = -1;
                        threadCtx->fwdCtx.appFd = -1;
                        if (threadCtx->fwdCbCtx.originName != NULL) {
                            WFREE(threadCtx->fwdCbCtx.originName, NULL, 0);
                            threadCtx->fwdCbCtx.originName = NULL;
                        }
                        if (threadCtx->fwdCtx.listenFd != -1) {
                            threadCtx->fwdCtx.state = APP_STATE_LISTEN;
                        }
                        else {
                            /* A remote forward's listener names its
                             * channels with hostName; keep it for that. */
                            if (threadCtx->fwdCbCtx.hostName != NULL) {
                                WFREE(threadCtx->fwdCbCtx.hostName, NULL, 0);
                                threadCtx->fwdCbCtx.hostName = NULL;
                            }
                            threadCtx->fwdCtx.state = APP_STATE_INIT;
                        }
                        continue;
                    }
                    else if (cnt_r < 0) {
                        int err = SOCKET_ERRNO;

                        #ifdef SHELL_DEBUG
                            printf("Break:read fwdFd returns %d: "
                                   "errno = %d\n", cnt_r, err);
                        #endif
                        if (err == SOCKET_ECONNRESET ||
                                err == SOCKET_ECONNABORTED) {
                            /* Connection reset. Socket is closed.
                             * Go back to listening, or to idle. */
                            WCLOSESOCKET(fwdFd);
                            fwdFd = -1;
                            threadCtx->fwdCtx.appFd = -1;
                            if (threadCtx->fwdCbCtx.originName != NULL) {
                                WFREE(threadCtx->fwdCbCtx.originName, NULL, 0);
                                threadCtx->fwdCbCtx.originName = NULL;
                            }
                            threadCtx->fwdCtx.state =
                                threadCtx->fwdCtx.listenFd != -1 ?
                                APP_STATE_LISTEN : APP_STATE_INIT;
                            continue;
                        }
                        if (err != SOCKET_EWOULDBLOCK
                                && err != SOCKET_EAGAIN) {
                            break;
                        }
                    }
                    else {
                    #ifdef SHELL_DEBUG
                        buf_dump(threadCtx->fwdCtx.buffer, cnt_r);
                    #endif
                        threadCtx->fwdCtx.bufferIdx = (word32)cnt_r;
                        threadCtx->fwdCtx.bufferOff = 0;
                    }
                }
                if (app_drain_to_channel(ssh, &threadCtx->fwdCtx,
                            threadCtx->fwdCtx.channelId, &wantWrite) < 0) {
                    break;
                }
                if (app_pump_to_fd(ssh, &threadCtx->fwdCtx, 1) < 0) {
                    break;
                }
            }
            if (threadCtx->fwdCtx.state == APP_STATE_LISTEN
                    && threadCtx->fwdCtx.listenFd >= 0) {
                if (FD_ISSET(threadCtx->fwdCtx.listenFd, &readFds)) {
                    #ifdef SHELL_DEBUG
                        printf("accepting fwd connection\n");
                    #endif
                    fwdFd = accept(threadCtx->fwdCtx.listenFd, NULL, NULL);
                    if (fwdFd == -1) {
                        rc = errno;
                        if (rc != SOCKET_EWOULDBLOCK) {
                            break;
                        }
                    }
                    else {
                        struct sockaddr_in6 originAddr;
                        socklen_t originAddrSz;
                        const char* out = NULL;
                        char addr[200];

                        tcp_set_nonblocking(&fwdFd);
                        threadCtx->fwdCtx.state = APP_STATE_CONNECT;
                        threadCtx->fwdCtx.appFd = fwdFd;
                        originAddrSz = sizeof originAddr;
                        WMEMSET(&originAddr, 0, originAddrSz);
                        if (getpeername(fwdFd,
                                (struct sockaddr*)&originAddr,
                                &originAddrSz) == 0) {

                            if (originAddr.sin6_family == AF_INET) {
                                struct sockaddr_in* addr4 =
                                    (struct sockaddr_in*)&originAddr;
                                out = inet_ntop(AF_INET,
                                        &addr4->sin_addr,
                                        addr, sizeof addr);
                            }
                            else if (originAddr.sin6_family == AF_INET6) {
                                out = inet_ntop(AF_INET6,
                                        &originAddr.sin6_addr,
                                        addr, sizeof addr);
                            }
                        }
                        if (out != NULL) {
                            threadCtx->fwdCbCtx.originName =
                                WSTRDUP(addr, NULL, 0);
                            threadCtx->fwdCbCtx.originPort =
                                ntohs(originAddr.sin6_port);
                        }
                        if (threadCtx->fwdCbCtx.originName == NULL) {
                            /* No channel can open without the origin;
                             * drop the connection and keep listening. */
                            WCLOSESOCKET(fwdFd);
                            fwdFd = -1;
                            threadCtx->fwdCtx.appFd = -1;
                            threadCtx->fwdCtx.state = APP_STATE_LISTEN;
                        }
                    }
                }
            }
            if (threadCtx->fwdCtx.state == APP_STATE_CONNECT) {
                WOLFSSH_CHANNEL* newChannel;

                newChannel = wolfSSH_ChannelFwdNewRemote(ssh,
                        threadCtx->fwdCbCtx.hostName,
                        threadCtx->fwdCbCtx.hostPort,
                        threadCtx->fwdCbCtx.originName,
                        threadCtx->fwdCbCtx.originPort);
                if (newChannel != NULL) {
                    threadCtx->fwdCtx.bufferIdx = 0;
                    threadCtx->fwdCtx.bufferOff = 0;
                    threadCtx->fwdCtx.fdIdx = 0;
                    threadCtx->fwdCtx.fdOff = 0;
                    threadCtx->fwdCtx.state = APP_STATE_CONNECTED;
                }
            }
            #endif /* WOLFSSH_FWD */
        }
#ifdef WOLFSSH_FWD
        if (fwdFd >= 0 && threadCtx->fwdCtx.state == APP_STATE_CONNECTED)
            app_flush_fd(ssh, &threadCtx->fwdCtx);
#endif
#ifdef WOLFSSH_SHELL
        ShellChildCleanup(threadCtx);
#endif
    }

#if defined(WOLFSSL_PTHREADS) && defined(WOLFSSL_TEST_GLOBAL_REQ)
    pthread_join(globalReq_th, NULL);
#endif

    return workerRet;
}


/* Seconds to wait on the socket between sftp and scp accept attempts. */
#define ES_ACCEPT_TIMEOUT 1

#ifdef WOLFSSH_SFTP

#define TEST_SFTP_TIMEOUT_SHORT 0
#define TEST_SFTP_TIMEOUT 1
#define TEST_SFTP_TIMEOUT_LONG 60

/* handle SFTP operations
 * returns 0 on success
 */
static int sftp_worker(thread_ctx_t* threadCtx)
{
    WOLFSSH* ssh = threadCtx->ssh;
    WS_SOCKET_T s;
    int ret;
    int error = -1;
    int selected;
    unsigned char peek_buf[1];
    int timeout = TEST_SFTP_TIMEOUT;

    s = (WS_SOCKET_T)wolfSSH_get_fd(ssh);
    ret = error = wolfSSH_get_error(ssh);

    /* there is an edge case where the last SFTP handshake message sent got a
     * WANT_WRITE case, keep trying to send it here. Waits for the socket to
     * take bytes again rather than retrying into a full one. */
    while (error == WS_WANT_WRITE) {
        selected = tcp_select_write(s, TEST_SFTP_TIMEOUT);
        if (selected != WS_SELECT_SEND_READY)
            break;
        ret = wolfSSH_worker(ssh, NULL);
        error = wolfSSH_get_error(ssh);
    }

    do {
        if (ret == WS_WANT_WRITE || ret == WS_CHAN_RXD ||
                wolfSSH_SFTP_PendingSend(ssh)) {
            /* Yes, process the SFTP data. */
            ret = wolfSSH_SFTP_read(ssh);
            error = wolfSSH_get_error(ssh);

            if (ret == WS_REKEYING) {
                timeout = TEST_SFTP_TIMEOUT;
            }
            else if (error == WS_WINDOW_FULL) {
                timeout = TEST_SFTP_TIMEOUT_LONG;
            }
            else {
                timeout = TEST_SFTP_TIMEOUT_SHORT;
            }

            if (error == WS_WANT_READ || error == WS_WANT_WRITE ||
                error == WS_CHAN_RXD || error == WS_REKEYING ||
                error == WS_WINDOW_FULL)
                ret = error;
            if (error == WS_WANT_WRITE || wolfSSH_SFTP_PendingSend(ssh)) {
                /* The tcp_select() this skips watches reads only. */
                if (error == WS_WANT_WRITE) {
                    selected = tcp_select_write(s, TEST_SFTP_TIMEOUT);
                    /* An interrupted select() is not a dead socket. */
                    if (selected == WS_SELECT_ERROR_READY
                            || (selected == WS_SELECT_FAIL
                                && SOCKET_ERRNO != SOCKET_EINTR)) {
                        break;
                    }
                }
                continue; /* no need to spend time attempting to pull data
                            * if there is still pending sends */
            }
            if (error == WS_EOF) {
                /* An ordinary session end, not a failure. */
                ret = 0;
                break;
            }
        }

        selected = tcp_select(s, timeout);
        if (selected == WS_SELECT_ERROR_READY) {
            break;
        }
        else if (selected == WS_SELECT_TIMEOUT) {
            timeout = TEST_SFTP_TIMEOUT_LONG;
        }
        else if (selected == WS_SELECT_RECV_READY) {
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
            }

            /* Drain what is buffered before leaving on the EOF. */
            if (error == WS_EOF) {
                /* A rekey is not a drained channel. */
                int peekRet = wolfSSH_stream_peek(ssh, NULL, 1);

                if (peekRet != WS_REKEYING && peekRet <= 0) {
                    /* An ordinary session end, not a failure. */
                    ret = 0;
                    break;
                }
            }
            if (ret != WS_SUCCESS && ret != WS_CHAN_RXD && ret != WS_EOF) {
            #ifdef WOLFSSH_TEST_BLOCK
                if (error == WS_WANT_READ) {
                    while (error == WS_WANT_READ) {
                        /* The socket had data but our test nonblocking code
                        * returned want read. Loop over wolfSSH_worker here
                        * until we get the data off the socket that select
                        * indicated was available. */
                        ret = wolfSSH_worker(ssh, NULL);
                        error = wolfSSH_get_error(ssh);
                    }
                    continue;
                }
            #endif
                if (ret == WS_WANT_READ) {
                    /* Part of a packet arrived; wait for the rest. */
                    continue;
                }
                if (ret == WS_WANT_WRITE) {
                    /* recall wolfSSH_worker here because is likely our custom
                     * highwater callback that returned up a WS_WANT_WRITE */
                    ret = wolfSSH_worker(ssh, NULL);
                    continue; /* continue on if our send got a want write */
                }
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
                TEST_SFTP_TIMEOUT : TEST_SFTP_TIMEOUT_SHORT;
            if (error == WS_WANT_READ || error == WS_WANT_WRITE ||
                error == WS_CHAN_RXD || error == WS_REKEYING ||
                error == WS_WINDOW_FULL)
                ret = error;
            if (error == WS_EOF) {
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
                /* shutdown is happening, clear peek error */
                ret = 0;
                break;
            }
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

    return ret;
}
#endif

static int NonBlockSSH_accept(WOLFSSH* ssh)
{
    int ret;
    int error;
    WS_SOCKET_T sockfd;
    int select_ret = 0;

    ret = wolfSSH_accept(ssh);
    error = wolfSSH_get_error(ssh);
    sockfd = (WS_SOCKET_T)wolfSSH_get_fd(ssh);

    while ((ret != WS_SUCCESS
                && ret != WS_SCP_COMPLETE && ret != WS_SFTP_COMPLETE)
            && (error == WS_WANT_READ || error == WS_WANT_WRITE ||
                error == WS_AUTH_PENDING)) {

        if (error == WS_WANT_READ)
            printf("... server would read block\n");
        else if (error == WS_WANT_WRITE)
            printf("... server would write block\n");
        else if (error == WS_AUTH_PENDING)
            printf("... server auth pending\n");

        select_ret = tcp_select(sockfd, 1);
        if (select_ret == WS_SELECT_RECV_READY) {
            ret = wolfSSH_accept(ssh);
            error = wolfSSH_get_error(ssh);

        #ifdef WOLFSSH_TEST_BLOCK
            if (error == WS_WANT_READ) {
                /* The socket had data but our test nonblocking code
                 * returned want read. Loop over wolfSSH_accept here until
                 * we get the data off the socket that select indicated was
                 * available. */
                while (error == WS_WANT_READ) {
                    ret = wolfSSH_accept(ssh);
                    error = wolfSSH_get_error(ssh);
                }
            }
        #endif
        }
        else if (select_ret == WS_SELECT_TIMEOUT) {
            if (error == WS_WANT_WRITE || error == WS_AUTH_PENDING
            #ifdef WOLFSSH_TEST_BLOCK
                || error == WS_WANT_READ
            #endif
            ) {
                /* For write or auth pending, we need to try again */
                ret = wolfSSH_accept(ssh);
                error = wolfSSH_get_error(ssh);
            }
            else {
                error = WS_WANT_READ;
            }
        }
        else {
            ret = WS_FATAL_ERROR;
            break;
        }
    }

    return ret;
}


static THREAD_RETURN WOLFSSH_THREAD server_worker(void* vArgs)
{
    int ret = 0, error = 0;
    thread_ctx_t* threadCtx = (thread_ctx_t*)vArgs;

    passwdRetry = MAX_PASSWD_RETRY;

    if (!threadCtx->nonBlock) {
        ret = wolfSSH_accept(threadCtx->ssh);
        if (wolfSSH_get_error(threadCtx->ssh) == WS_AUTH_PENDING) {
            printf("Auth pending error, use -N for non-blocking\n");
            printf("Trying to close down the connection\n");
        }
    }
    else {
        ret = NonBlockSSH_accept(threadCtx->ssh);
    }

#ifdef WOLFSSH_SCP
    /* The legacy path: accept() reports the scp command and does the
     * transfer on re-entry. */
    if (ret == WS_SCP_INIT) {
        if (!threadCtx->nonBlock)
            ret = wolfSSH_accept(threadCtx->ssh);
        else
            ret = NonBlockSSH_accept(threadCtx->ssh);
    }
#endif

    switch (ret) {
        case WS_SCP_COMPLETE:
            printf("scp file transfer completed\n");
            ret = 0;
            break;

        #ifdef WOLFSSH_SFTP
        /* The legacy path: wolfSSH_accept() ran the subsystem request
         * itself and handed back a session ready to serve. */
        case WS_SFTP_COMPLETE:
            ret = sftp_worker(threadCtx);
            break;
        #endif

        case WS_SUCCESS:
            ret = ssh_worker(threadCtx);
            #ifdef WOLFSSH_SCP
            if (ret == WS_SCP_INIT) {
                /* On a non-blocking socket the transfer comes back part
                 * done; resume it rather than tearing the session down
                 * mid-file. */
                do {
                    ret = wolfSSH_SCP_accept(threadCtx->ssh);
                    error = wolfSSH_get_error(threadCtx->ssh);
                    if (ret != WS_SCP_COMPLETE
                            && (error == WS_WANT_READ
                                || error == WS_WANT_WRITE)) {
                        tcp_select(wolfSSH_get_fd(threadCtx->ssh),
                                ES_ACCEPT_TIMEOUT);
                    }
                } while (ret != WS_SCP_COMPLETE
                        && (error == WS_WANT_READ || error == WS_WANT_WRITE));
                if (ret == WS_SCP_COMPLETE) {
                    printf("scp file transfer completed\n");
                    ret = 0;
                }
            }
            #endif
            #ifdef WOLFSSH_SFTP
            if (ret == WS_SFTP_COMPLETE) {
                do {
                    ret = wolfSSH_SFTP_accept(threadCtx->ssh);
                    error = wolfSSH_get_error(threadCtx->ssh);
                    /* Wait on the socket between attempts; without this the
                     * gap before the client's SFTP INIT is a busy spin. */
                    if (ret != WS_SFTP_COMPLETE
                            && (error == WS_WANT_READ
                                || error == WS_WANT_WRITE)) {
                        tcp_select(wolfSSH_get_fd(threadCtx->ssh),
                                ES_ACCEPT_TIMEOUT);
                    }
                } while (ret != WS_SFTP_COMPLETE
                        && (error == WS_WANT_READ || error == WS_WANT_WRITE));
            }
            if (ret == WS_SFTP_COMPLETE) {
                ret = sftp_worker(threadCtx);
            }
            #endif
            break;
    }

#ifdef WOLFSSH_SHELL
    /* The session request is answered inside wolfSSH_accept(), so a reply
     * that fails leaves a forked shell with no ssh_worker() to end it. */
    ShellChildCleanup(threadCtx);
#endif

    if (ret == WS_FATAL_ERROR) {
        const char* errorStr;
        error = wolfSSH_get_error(threadCtx->ssh);

        errorStr = wolfSSH_ErrorToName(error);

        if (error == WS_VERSION_E) {
            ret = 0; /* don't break out of loop with version miss match */
            printf("%s\n", errorStr);
        }
        else if (error == WS_USER_AUTH_E) {
            wolfSSH_SendDisconnect(threadCtx->ssh,
                    WOLFSSH_DISCONNECT_NO_MORE_AUTH_METHODS_AVAILABLE);
            ret = 0; /* don't break out of loop with user auth error */
            printf("%s\n", errorStr);
        }
        else if (error == WS_SOCKET_ERROR_E) {
            ret = 0;
            printf("%s\n", errorStr);
        }
    }

    if (error != WS_SOCKET_ERROR_E && error != WS_FATAL_ERROR) {
        (void)wolfSSH_shutdown(threadCtx->ssh);
        error = wolfSSH_get_error(threadCtx->ssh);

        /* peer hung up, stop shutdown */
        if (error == WS_SOCKET_ERROR_E) {
            ret = 0;
        }
        else {
            /* The close exchange ended the session, and OpenSSH's client
             * exits 255 on a disconnect that lands before it is done, so
             * the half close alone says we are finished. */
            ret = HalfCloseAndDrain(threadCtx->ssh, threadCtx->fd);
            if (ret == WS_WANT_READ)
                printf("Gave up waiting for the peer to hang up, "
                       "closing the socket\n");
            ret = 0;
        }
    }

    if (threadCtx->fd != -1) {
        WCLOSESOCKET(threadCtx->fd);
        threadCtx->fd = -1;
    }
#ifdef WOLFSSH_AGENT
    /* The library never calls the cleanup on a server, so retire the
     * listener, its socket and directory, and any agent client here. */
    (void)wolfSSH_AGENT_DefaultActions(WOLFSSH_AGENT_LOCAL_CLEANUP,
            &threadCtx->agentCtx);
#endif
#ifdef WOLFSSH_FWD
    if (threadCtx->fwdCbCtx.hostName != NULL) {
        WFREE(threadCtx->fwdCbCtx.hostName, NULL, 0);
        threadCtx->fwdCbCtx.hostName = NULL;
    }
    if (threadCtx->fwdCbCtx.originName != NULL) {
        WFREE(threadCtx->fwdCbCtx.originName, NULL, 0);
        threadCtx->fwdCbCtx.originName = NULL;
    }
    /* No cleanup callback retires a remote forward the peer never
     * cancelled, and appFd also holds the worker's fwdFd. */
    if (threadCtx->fwdCtx.listenFd != (WS_SOCKET_T)-1) {
        WCLOSESOCKET(threadCtx->fwdCtx.listenFd);
        threadCtx->fwdCtx.listenFd = -1;
    }
    if (threadCtx->fwdCtx.appFd != (WS_SOCKET_T)-1) {
        WCLOSESOCKET(threadCtx->fwdCtx.appFd);
        threadCtx->fwdCtx.appFd = -1;
    }
#endif

#ifdef WOLFSSH_STATIC_MEMORY
    wolfSSH_MemoryConnPrintStats(threadCtx->ssh->ctx->heap);
#endif

    wolfSSH_free(threadCtx->ssh);

    /* For socket error, it could have been the previous connection just ended
     * early. Not really an error, no need to report error and quit. */
    if (error == WS_SOCKET_ERROR_E) {
        ret = 0;
    }

    if (ret != 0) {
        fprintf(stderr, "Error [%d] \"%s\" with handling connection.\n", ret,
                wolfSSH_ErrorToName(error));
    #ifndef WOLFSSH_NO_EXIT
        wc_LockMutex(&doneLock);
        quit = 1;
        wc_UnLockMutex(&doneLock);
    #endif
    }

    WFREE(threadCtx, NULL, 0);

    WOLFSSL_RETURN_FROM_THREAD(0);
}

#ifndef NO_FILESYSTEM
/* set bufSz to size wanted if too small and buf is null */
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

#if !defined(WOLFSSH_NO_RSA) || !defined(WOLFSSH_NO_ECDSA)
#ifdef WOLFSSH_NO_ECDSA_SHA2_NISTP256
    #define ECC_PATH "./keys/server-key-ecc-521.der"
#else
    #define ECC_PATH "./keys/server-key-ecc.der"
#endif

/* returns buffer size on success */
static int load_key(byte isEcc, byte* buf, word32 bufSz)
{
    word32 sz = 0;

#ifndef NO_FILESYSTEM
    const char* bufName;
    bufName = isEcc ? ECC_PATH : "./keys/server-key-rsa.der" ;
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
#endif /* !WOLFSSH_NO_RSA || !WOLFSSH_NO_ECDSA */

#ifndef WOLFSSH_NO_ED25519
/* returns buffer size on success */
static int load_key_ed25519(byte* buf, word32 bufSz)
{
    word32 sz = 0;

#ifndef NO_FILESYSTEM
    sz = load_file("./keys/server-key-ed25519.der", buf, &bufSz);
#else
    if ((word32)sizeof_ed25519_key_der_ssh > bufSz)
        return 0;
    WMEMCPY(buf, ed25519_key_der_ssh, sizeof_ed25519_key_der_ssh);
    sz = (word32)sizeof_ed25519_key_der_ssh;
#endif

    return sz;
}
#endif /* WOLFSSH_NO_ED25519 */


#ifndef WOLFSSH_NO_MLDSA44
static int load_key_mldsa44(byte* buf, word32 bufSz)
{
    word32 sz = 0;
#ifndef NO_FILESYSTEM
    sz = load_file("./keys/server-key-mldsa44.der", buf, &bufSz);
#else
    (void)buf; (void)bufSz;
#endif
    return sz;
}
#endif /* WOLFSSH_NO_MLDSA44 */

#ifndef WOLFSSH_NO_MLDSA65
static int load_key_mldsa65(byte* buf, word32 bufSz)
{
    word32 sz = 0;
#ifndef NO_FILESYSTEM
    sz = load_file("./keys/server-key-mldsa65.der", buf, &bufSz);
#else
    (void)buf; (void)bufSz;
#endif
    return sz;
}
#endif /* WOLFSSH_NO_MLDSA65 */

#ifndef WOLFSSH_NO_MLDSA87
static int load_key_mldsa87(byte* buf, word32 bufSz)
{
    word32 sz = 0;
#ifndef NO_FILESYSTEM
    sz = load_file("./keys/server-key-mldsa87.der", buf, &bufSz);
#else
    (void)buf; (void)bufSz;
#endif
    return sz;
}
#endif /* WOLFSSH_NO_MLDSA87 */

#ifndef WOLFSSH_NO_MLDSA
/* composite key buffer must be sized from the file, not a fixed constant */
static int LoadMlDsaCompositeHostKey(WOLFSSH_CTX* ctx,
        const char* fileName, const char* label)
{
#ifndef NO_FILESYSTEM
    byte* compBuf = NULL;
    word32 compBufSz = 0;
    word32 allocSz;
    word32 compSz;

    load_file(fileName, NULL, &compBufSz);
    if (compBufSz == 0) {
        fprintf(stderr, "Couldn't find size of %s key file.\n", label);
        return -1;
    }
    allocSz = compBufSz;
    compBuf = (byte*)WMALLOC(allocSz, NULL, 0);
    if (compBuf == NULL) {
        fprintf(stderr, "Couldn't allocate %s key buffer.\n", label);
        return -1;
    }
    compSz = load_file(fileName, compBuf, &compBufSz);
    if (compSz == 0) {
        wc_ForceZero(compBuf, allocSz);
        WFREE(compBuf, NULL, 0);
        fprintf(stderr, "Couldn't load %s key file.\n", label);
        return -1;
    }
    if (wolfSSH_CTX_UsePrivateKey_buffer(ctx, compBuf, compSz,
                WOLFSSH_FORMAT_OPENSSH) < 0) {
        wc_ForceZero(compBuf, allocSz);
        WFREE(compBuf, NULL, 0);
        fprintf(stderr, "Couldn't use %s key buffer.\n", label);
        return -1;
    }
    wc_ForceZero(compBuf, allocSz);
    WFREE(compBuf, NULL, 0);
    return 0;
#else
    (void)ctx; (void)fileName;
    fprintf(stderr, "Couldn't load %s key: no filesystem.\n", label);
    return -1;
#endif /* NO_FILESYSTEM */
}

typedef struct {
    const char* substr;
    const char* fileName;
    const char* label;
} MlDsaCompositeEntry;

/* NULL-terminated so the table is never empty. */
static const MlDsaCompositeEntry mldsaCompositeEntries[] = {
#ifndef WOLFSSH_NO_MLDSA44_ED25519
    { "mldsa44-ed25519", "./keys/server-key-mldsa44ed25519",
        "ML-DSA-44+Ed25519" },
#endif
#ifndef WOLFSSH_NO_MLDSA44_ES256
    { "mldsa44-es256", "./keys/server-key-mldsa44es256",
        "ML-DSA-44+ES256" },
#endif
#ifndef WOLFSSH_NO_MLDSA65_ED25519
    { "mldsa65-ed25519", "./keys/server-key-mldsa65ed25519",
        "ML-DSA-65+Ed25519" },
#endif
#ifndef WOLFSSH_NO_MLDSA65_ES256
    { "mldsa65-es256", "./keys/server-key-mldsa65es256",
        "ML-DSA-65+ES256" },
#endif
#ifndef WOLFSSH_NO_MLDSA87_ED448
    { "mldsa87-ed448", "./keys/server-key-mldsa87ed448",
        "ML-DSA-87+Ed448" },
#endif
#ifndef WOLFSSH_NO_MLDSA87_ES384
    { "mldsa87-es384", "./keys/server-key-mldsa87es384",
        "ML-DSA-87+ES384" },
#endif
    { NULL, NULL, NULL }
};

static int LoadMlDsaHostKeys(WOLFSSH_CTX* ctx, const char* keyList)
{
    byte* mldsaBuf;
    int loaded = 0;
    int ret = 0;

    mldsaBuf = (byte*)WMALLOC(MLDSA_MAX_BOTH_KEY_DER_SIZE, NULL, 0);
    if (mldsaBuf == NULL) {
        fprintf(stderr, "Couldn't allocate ML-DSA key load buffer.\n");
        return -1;
    }

    #ifndef WOLFSSH_NO_MLDSA44
    if (WSTRSTR(keyList, "mldsa-44") != NULL) {
        int mldsaSz = load_key_mldsa44(mldsaBuf, MLDSA_MAX_BOTH_KEY_DER_SIZE);
        if (mldsaSz <= 0) {
            fprintf(stderr, "Couldn't load ML-DSA-44 key file.\n");
            ret = -1;
            goto cleanup;
        }
        if (wolfSSH_CTX_UsePrivateKey_buffer(ctx, mldsaBuf, (word32)mldsaSz,
                                             WOLFSSH_FORMAT_ASN1) < 0) {
            fprintf(stderr, "Couldn't use ML-DSA-44 key buffer.\n");
            ret = -1;
            goto cleanup;
        }
        loaded++;
    }
    #endif /* WOLFSSH_NO_MLDSA44 */

    #ifndef WOLFSSH_NO_MLDSA65
    if (WSTRSTR(keyList, "mldsa-65") != NULL) {
        int mldsaSz = load_key_mldsa65(mldsaBuf, MLDSA_MAX_BOTH_KEY_DER_SIZE);
        if (mldsaSz <= 0) {
            fprintf(stderr, "Couldn't load ML-DSA-65 key file.\n");
            ret = -1;
            goto cleanup;
        }
        if (wolfSSH_CTX_UsePrivateKey_buffer(ctx, mldsaBuf, (word32)mldsaSz,
                                             WOLFSSH_FORMAT_ASN1) < 0) {
            fprintf(stderr, "Couldn't use ML-DSA-65 key buffer.\n");
            ret = -1;
            goto cleanup;
        }
        loaded++;
    }
    #endif /* WOLFSSH_NO_MLDSA65 */

    #ifndef WOLFSSH_NO_MLDSA87
    if (WSTRSTR(keyList, "mldsa-87") != NULL) {
        int mldsaSz = load_key_mldsa87(mldsaBuf, MLDSA_MAX_BOTH_KEY_DER_SIZE);
        if (mldsaSz <= 0) {
            fprintf(stderr, "Couldn't load ML-DSA-87 key file.\n");
            ret = -1;
            goto cleanup;
        }
        if (wolfSSH_CTX_UsePrivateKey_buffer(ctx, mldsaBuf, (word32)mldsaSz,
                                             WOLFSSH_FORMAT_ASN1) < 0) {
            fprintf(stderr, "Couldn't use ML-DSA-87 key buffer.\n");
            ret = -1;
            goto cleanup;
        }
        loaded++;
    }
    #endif /* WOLFSSH_NO_MLDSA87 */

    if (loaded == 0) {
        fprintf(stderr, "ML-DSA key list '%s' matched no supported level.\n",
                keyList);
        ret = -1;
    }

cleanup:
    wc_ForceZero(mldsaBuf, MLDSA_MAX_BOTH_KEY_DER_SIZE);
    WFREE(mldsaBuf, NULL, 0);
    return ret;
}
#endif /* WOLFSSH_NO_MLDSA */

typedef struct StrList {
    const char* str;
    struct StrList* next;
} StrList;


static StrList* StrListAdd(StrList* list, const char* str)
{
    if (str != NULL) {
        StrList* newStr = (StrList*)WMALLOC(sizeof *newStr, NULL, 0);

        if (newStr != NULL) {
            newStr->str = str;
            newStr->next = list;
            list = newStr;
        }
    }

    return list;
}

static void StrListFree(StrList* list)
{
    StrList* curStr;

    while (list != NULL) {
        curStr = list;
        list = list->next;
        WFREE(curStr, NULL, 0);
    }
}


/* Map user names to passwords and keyboard auth prompts */
/* Use arrays for username and p. The password or public key can
 * be hashed and the hash stored here. Then I won't need the type. */
typedef struct PwMap {
    byte type;
    byte username[32];
    word32 usernameSz;
    byte p[WC_SHA256_DIGEST_SIZE];
#ifdef WOLFSSH_KEYBOARD_INTERACTIVE
    WS_UserAuthData_Keyboard* keyboard;
#endif
    struct PwMap* next;
} PwMap;


typedef struct PwMapList {
    PwMap* head;
} PwMapList;


static PwMap* PwMapNew(PwMapList* list, byte type, const byte* username,
                       word32 usernameSz, const byte* p, word32 pSz)
{
    PwMap* map;

    map = (PwMap*)WMALLOC(sizeof(PwMap), NULL, 0);
    if (map != NULL) {
        map->type = type;
        if (usernameSz >= sizeof(map->username))
            usernameSz = sizeof(map->username) - 1;
        WMEMCPY(map->username, username, usernameSz);
        map->username[usernameSz] = 0;
        map->usernameSz = usernameSz;

        if (type != WOLFSSH_USERAUTH_NONE) {
            wc_Sha256Hash(p, pSz, map->p);
        }

        map->next = list->head;
        list->head = map;
    }

    return map;
}


#ifdef WOLFSSH_KEYBOARD_INTERACTIVE
/* Create new node for list of auths, adding keyboard auth prompts */
static PwMap* PwMapKeyboardNew(PwMapList* list, byte type, const byte* username,
                       word32 usernameSz, const byte* p, word32 pSz,
                       WS_UserAuthData_Keyboard* keyboard)
{
    PwMap* map;

    map = PwMapNew(list, type, username, usernameSz, p, pSz);
    if (map) {
        map->keyboard = keyboard;
    }

    return map;
}
#endif


static void PwMapListDelete(PwMapList* list)
{
    if (list != NULL) {
        PwMap* head = list->head;

        while (head != NULL) {
            PwMap* cur = head;
            head = head->next;
            WMEMSET(cur, 0, sizeof(PwMap));
            WFREE(cur, NULL, 0);
        }
    }
}


static const char samplePasswordBuffer[] =
    "jill:upthehill\n"
    "jack:fetchapail\n";


#ifndef WOLFSSH_NO_ECDSA
#ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP256
static const char samplePublicKeyEccBuffer[] =
    "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAA"
    "BBBNkI5JTP6D0lF42tbxX19cE87hztUS6FSDoGvPfiU0CgeNSbI+aFdKIzTP5CQEJSvm25"
    "qUzgDtH7oyaQROUnNvk= hansel\n"
    "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAA"
    "BBBKAtH8cqaDbtJFjtviLobHBmjCtG56DMkP6A4M2H9zX2/YCg1h9bYS7WHd9UQDwXO1Hh"
    "IZzRYecXh7SG9P4GhRY= gretel\n";
#elif !defined(WOLFSSH_NO_ECDSA_SHA2_NISTP521)
static const char samplePublicKeyEccBuffer[] =
    "ecdsa-sha2-nistp521 AAAAE2VjZHNhLXNoYTItbmlzdHA1MjEAAAAIbmlzdHA1MjEAAA"
    "CFBAET/BOzBb9Jx9b52VIHFP4g/uk5KceDpz2M+/Ln9WiDjsMfb4NgNCAB+EMNJUX/TNBL"
    "FFmqr7c6+zUH+QAo2qstvQDsReyFkETRB2vZD//nCZfcAe0RMtKZmgtQLKXzSlimUjXBM4"
    "/zE5lwE05aXADp88h8nuaT/X4bll9cWJlH0fUykA== hansel\n"
    "ecdsa-sha2-nistp521 AAAAE2VjZHNhLXNoYTItbmlzdHA1MjEAAAAIbmlzdHA1MjEAAA"
    "CFBAD3gANmzvkxOBN8MYwRBYO6B//7TTCtA2vwG/W5bqiVVxznXWj0xiFrgayApvH7FDpL"
    "HiJ8+c1vUsRVEa8PY5QPsgFow+xv0P2WSrRkn4/UUquftPs1ZHPhdr06LjS19ObvWM8xFZ"
    "YU6n0i28UWCUR5qE+BCTzZDWYT8V24YD8UhpaYIw== gretel\n";
#else
    #error "Enable an ECC Curve or disable ECC."
#endif
#endif

#ifndef WOLFSSH_NO_RSA
#ifdef WOLFSSH_TPM
    static const char* sampleTpmPublicKeyRsaBuffer = "";
#else
    static const char* samplePublicKeyRsaBuffer =
        "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQCqDwRVTRVk/wjPhoo66+Mztrc31KsxDZ"
        "+kAV0139PHQ+wsueNpba6jNn5o6mUTEOrxrz0LMsDJOBM7CmG0983kF4gRIihECpQ0rcjO"
        "P6BSfbVTE9mfIK5IsUiZGd8SoE9kSV2pJ2FvZeBQENoAxEFk0zZL9tchPS+OCUGbK4SDjz"
        "uNZl/30Mczs73N3MBzi6J1oPo7sFlqzB6ecBjK2Kpjus4Y1rYFphJnUxtKvB0s+hoaadru"
        "biE57dK6BrH5iZwVLTQKux31uCJLPhiktI3iLbdlGZEctJkTasfVSsUizwVIyRjhVKmbdI"
        "RGwkU38D043AR1h0mUoGCPIKuqcFMf gretel\n"
        "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC9P3ZFowOsONXHD5MwWiCciXytBRZGho"
        "MNiisWSgUs5HdHcACuHYPi2W6Z1PBFmBWT9odOrGRjoZXJfDDoPi+j8SSfDGsc/hsCmc3G"
        "p2yEhUZUEkDhtOXyqjns1ickC9Gh4u80aSVtwHRnJZh9xPhSq5tLOhId4eP61s+a5pwjTj"
        "nEhBaIPUJO2C/M0pFnnbZxKgJlX7t1Doy7h5eXxviymOIvaCZKU+x5OopfzM/wFkey0EPW"
        "NmzI5y/+pzU5afsdeEWdiQDIQc80H6Pz8fsoFPvYSG+s4/wz0duu7yeeV1Ypoho65Zr+pE"
        "nIf7dO0B8EblgWt+ud+JI8wrAhfE4x hansel\n";
#endif /* WOLFSSH_TPM */
#endif /* WOLFSSH_NO_RSA */

/* Ed25519 is the only signing algorithm left when neither RSA nor ECDSA
 * is compiled in, so the server needs sample keys of its own. */
#if defined(WOLFSSH_NO_RSA) && defined(WOLFSSH_NO_ECDSA) && \
    !defined(WOLFSSH_NO_ED25519)
static const char samplePublicKeyEd25519Buffer[] =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHTSoBZIJBO2V0Jb2OWyMWNbkD"
    "d6ReDfKxnrAPlbPuCe hansel\n"
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFD8Bwir++gzNJmif9ooAZdaRi"
    "sFZjlp9XU2seaec7/m gretel\n";
#endif

#ifdef WOLFSSH_ALLOW_USERAUTH_NONE

static const char sampleNoneBuffer[] =
    "holmes\n"
    "watson\n";


static int LoadNoneBuffer(byte* buf, word32 bufSz, PwMapList* list)
{
    char* str = (char*)buf;
    char* username;

    /* Each line of none list is in the format
     *     username\n
     * This function modifies the passed-in buffer. */

    if (list == NULL)
        return -1;

    if (buf == NULL || bufSz == 0)
        return 0;

    while (*str != 0) {
        username = str;
        str = WSTRCHR(username, '\n');
        if (str == NULL) {
            return -1;
        }
        *str = 0;
        str++;
        if (PwMapNew(list, WOLFSSH_USERAUTH_NONE,
                     (byte*)username, (word32)WSTRLEN(username),
                     NULL, 0) == NULL ) {

            return -1;
        }
    }

    return 0;
}

#endif /* WOLFSSH_ALLOW_USERAUTH_NONE */

static int LoadPasswordBuffer(byte* buf, word32 bufSz, PwMapList* list)
{
    char* str = (char*)buf;
    char* delimiter;
    char* username;
    char* password;

    /* Each line of passwd.txt is in the format
     *     username:password\n
     * This function modifies the passed-in buffer. */

    if (list == NULL)
        return -1;

    if (buf == NULL || bufSz == 0)
        return 0;

    while (*str != 0) {
        delimiter = WSTRCHR(str, ':');
        if (delimiter == NULL) {
            return -1;
        }
        username = str;
        *delimiter = 0;
        password = delimiter + 1;
        str = WSTRCHR(password, '\n');
        if (str == NULL) {
            return -1;
        }
        *str = 0;
        str++;
        if (PwMapNew(list, WOLFSSH_USERAUTH_PASSWORD,
                     (byte*)username, (word32)WSTRLEN(username),
                     (byte*)password, (word32)WSTRLEN(password)) == NULL ) {

            return -1;
        }
    }

    return 0;
}


/* Finds c in [str, end). Returns NULL when it is not there. */
static char* FindDelimiter(char* str, const char* end, char c)
{
    for (; str < end; str++) {
        if (*str == c)
            return str;
    }
    return NULL;
}


static int LoadPublicKeyBuffer(byte* buf, word32 bufSz, PwMapList* list)
{
    char* str = (char*)buf;
    char* delimiter;
    char* end = (char*)buf + bufSz;
    byte* publicKey64;
    word32 publicKey64Sz;
    byte* username;
    word32 usernameSz;
    byte*  publicKey;
    word32 publicKeySz;

    /* Each line of passwd.txt is in the format
     *     ssh-rsa AAAB3BASE64ENCODEDPUBLICKEYBLOB username\n
     * This function modifies the passed-in buffer, which need not be
     * NUL-terminated. */
    if (list == NULL)
        return -1;

    if (buf == NULL || bufSz == 0)
        return 0;

    while (str < end && *str != 0) {
        /* Skip the OpenSSH public-key type; the decoded blob carries the
         * algorithm. */
        delimiter = FindDelimiter(str, end, ' ');
        if (delimiter == NULL) {
            return -1;
        }
        str = delimiter + 1;
        delimiter = FindDelimiter(str, end, ' ');
        if (delimiter == NULL) {
            return -1;
        }
        publicKey64 = (byte*)str;
        *delimiter = 0;
        publicKey64Sz = (word32)(delimiter - str);
        str = delimiter + 1;
        delimiter = FindDelimiter(str, end, '\n');
        if (delimiter == NULL) {
            return -1;
        }
        username = (byte*)str;
        *delimiter = 0;
        usernameSz = (word32)(delimiter - str);
        str = delimiter + 1;

        /* more than enough space for base64 decode
         * not using WMALLOC because internal.h is not included for DYNTYPE_* */
        publicKey = (byte*)WMALLOC(publicKey64Sz, NULL, 0);
        if (publicKey == NULL) {
            fprintf(stderr, "error with WMALLOC\n");
            return -1;
        }
        publicKeySz = publicKey64Sz;

        if (Base64_Decode(publicKey64, publicKey64Sz,
                          publicKey, &publicKeySz) != 0) {

            WFREE(publicKey, NULL, 0);
            return -1;
        }

    #ifdef DEBUG_WOLFSSH
        printf("Adding public key for user : %s\n", username);
    #endif

        if (PwMapNew(list, WOLFSSH_USERAUTH_PUBLICKEY,
                     username, usernameSz,
                     publicKey, publicKeySz) == NULL ) {

            WFREE(publicKey, NULL, 0);
            return -1;
        }
        WFREE(publicKey, NULL, 0);
    }

    return 0;
}


static int LoadPasswdList(StrList* strList, PwMapList* mapList)
{
    char names[256];
    char* passwd;
    int count = 0;

    while (strList) {
        if (WSTRLEN(strList->str) >= sizeof names - 1) {
            fprintf(stderr, "Ignoring over-long entry: %.32s\n", strList->str);
            strList = strList->next;
            continue;
        }
        WSTRNCPY(names, strList->str, sizeof names - 1);
        passwd = WSTRCHR(names, ':');
        if (passwd != NULL) {
            *passwd = 0;
            passwd++;

            PwMapNew(mapList, WOLFSSH_USERAUTH_PASSWORD,
                    (byte*)names, (word32)WSTRLEN(names),
                    (byte*)passwd, (word32)WSTRLEN(passwd));
        }
        else {
            fprintf(stderr, "Ignoring password: %s\n", names);
        }

        strList = strList->next;
        count++;
    }

    return count;
}
#ifdef WOLFSSH_KEYBOARD_INTERACTIVE
static int LoadKeyboardList(StrList* strList, PwMapList* mapList,
    WS_UserAuthData_Keyboard* kbAuthData)
{
    char names[256];
    char* passwd;
    int count = 0;

    while (strList) {
        if (WSTRLEN(strList->str) >= sizeof names - 1) {
            fprintf(stderr, "Ignoring over-long entry: %.32s\n", strList->str);
            strList = strList->next;
            continue;
        }
        WSTRNCPY(names, strList->str, sizeof names - 1);
        passwd = WSTRCHR(names, ':');
        if (passwd != NULL) {
            *passwd = 0;
            passwd++;

            PwMapKeyboardNew(mapList, WOLFSSH_USERAUTH_KEYBOARD,
                    (byte*)names, (word32)WSTRLEN(names),
                    (byte*)passwd, (word32)WSTRLEN(passwd),
                    kbAuthData);
        }
        else {
            fprintf(stderr, "Ignoring password: %s\n", names);
        }

        strList = strList->next;
        count++;
    }

    return count;
}
#endif

#ifndef NO_FILESYSTEM
static int LoadPubKeyList(StrList* strList, int format, PwMapList* mapList)
{
    char names[256];
    char* fileName;
    byte* buf;
    word32 bufSz;
    int count = 0;

    while (strList) {
        buf = NULL;
        bufSz = 0;

        if (WSTRLEN(strList->str) >= sizeof names - 1) {
            fprintf(stderr, "Ignoring over-long entry: %.32s\n", strList->str);
            strList = strList->next;
            continue;
        }
        WSTRNCPY(names, strList->str, sizeof names - 1);
        fileName = WSTRCHR(names, ':');
        if (fileName != NULL) {
            *fileName = 0;
            fileName++;

            load_file(fileName, NULL, &bufSz);
            if (bufSz == 0) {
                fprintf(stderr, "File error: %s\n", fileName);
            }
            else if ((buf = (byte*)WMALLOC(bufSz, NULL, 0)) == NULL) {
                fprintf(stderr, "Memory error: %s\n", fileName);
            }
            else if ((bufSz = load_file(fileName, buf, &bufSz)) == 0) {
                fprintf(stderr, "File error: %s\n", fileName);
            }
            else {
                byte* out = NULL;
                word32 outSz = 0;
                int ok = 1;

                if (format == WOLFSSH_FORMAT_SSH) {
                    const byte* type = NULL;
                    word32 typeSz = 0;

                    if (wolfSSH_ReadKey_buffer(buf, bufSz, WOLFSSH_FORMAT_SSH,
                                &out, &outSz, &type, &typeSz, NULL)
                            != WS_SUCCESS || out == NULL) {
                        fprintf(stderr, "ReadKey error: %s\n", fileName);
                        ok = 0;
                    }

                    (void)type;
                    (void)typeSz;
                }
                else if (format == WOLFSSH_FORMAT_PEM) {
                #ifdef WOLFSSH_CERTS
                    const byte* type = NULL;
                    word32 typeSz = 0;
                    byte flavor = WOLFSSH_CERT_FLAVOR_UNKNOWN;

                    if (wolfSSH_ReadCert_buffer(buf, bufSz, &out, &outSz,
                                &type, &typeSz, &flavor, NULL) != WS_SUCCESS) {
                        fprintf(stderr, "Cert error: %s\n", fileName);
                        ok = 0;
                    }

                    (void)type;
                    (void)typeSz;
                    (void)flavor;
                #else
                    fprintf(stderr,
                            "Certificate support not compiled in: %s\n",
                            fileName);
                    ok = 0;
                #endif
                }

                if (ok) {
                    /* Converted key replaces the raw file contents. */
                    if (out != NULL) {
                        WFREE(buf, NULL, 0);
                        buf = out;
                        bufSz = outSz;
                        out = NULL;
                    }

                    PwMapNew(mapList, WOLFSSH_USERAUTH_PUBLICKEY,
                            (byte*)names, (word32)WSTRLEN(names), buf, bufSz);
                }

                WFREE(out, NULL, 0);
            }
        }
        else {
            fprintf(stderr, "Ignoring key: %s\n", names);
        }

        WFREE(buf, NULL, 0);
        strList = strList->next;
        count++;
    }

    return count;
}
#endif

#ifdef WOLFSSH_TPM
/* Default key auth produced by 'keygen ... -t -eh'; pass a different value to
 * EchoserverInitTpmHostKey() to override. */
#define ECHOSERVER_TPM_KEY_AUTH_DEFAULT "ThisIsMyKeyAuth"
static WOLFTPM2_DEV tpmHostDev;
static WOLFTPM2_KEY tpmHostKey;
static int tpmHostKeyValid = 0;

/* Loads a TPM host key blob (ECC or RSA) into the TPM and registers it as the
 * server host key so the private key never enters RAM. */
static int EchoserverInitTpmHostKey(WOLFSSH_CTX* ctx, const char* keyFile,
        const char* keyAuth)
{
    int rc;
    TPMI_ALG_PUBLIC alg = TPM_ALG_ECC;
    WOLFTPM2_KEY endorse;
    WOLFTPM2_KEYBLOB keyBlob;
    WOLFTPM2_SESSION tpmSession;
#ifndef NO_FILESYSTEM
    byte fileBuf[sizeof(WOLFTPM2_KEYBLOB)];
    word32 fileSz = (word32)sizeof(fileBuf);
    int readSz = 0;
#endif

    WMEMSET(&endorse, 0, sizeof(endorse));
    WMEMSET(&tpmSession, 0, sizeof(tpmSession));
    WMEMSET(&keyBlob, 0, sizeof(keyBlob));
    WMEMSET(&tpmHostKey, 0, sizeof(tpmHostKey));

    rc = wolfTPM2_Init(&tpmHostDev, TPM2_IoCb, NULL);

    /* Read the key blob and parse it with the shared wolfTPM helper. */
#ifndef NO_FILESYSTEM
    if (rc == 0) {
        readSz = load_file(keyFile, fileBuf, &fileSz);
        if (readSz <= 0)
            rc = WS_BAD_FILE_E;
    }
    if (rc == 0) {
        rc = wolfTPM2_SetKeyBlobFromBuffer(&keyBlob, fileBuf, (word32)readSz);
    }
#else
    (void)keyFile;
    if (rc == 0)
        rc = WS_NOT_COMPILED;
#endif

    /* Match the endorsement key type to the host key (RSA or ECC). */
    if (rc == 0) {
        alg = keyBlob.pub.publicArea.type;
        rc = wolfTPM2_CreateEK(&tpmHostDev, &endorse, alg);
    }

    if (rc == 0) {
        endorse.handle.policyAuth = 1;
        rc = wolfTPM2_CreateAuthSession_EkPolicy(&tpmHostDev, &tpmSession);
    }

    if (rc == 0) {
        rc = wolfTPM2_SetAuthSession(&tpmHostDev, 0, &tpmSession, 0);
    }

    if (rc == 0 && XSTRLEN(keyAuth) > sizeof(keyBlob.handle.auth.buffer)) {
        rc = WS_BAD_ARGUMENT;
    }

    if (rc == 0) {
        keyBlob.handle.auth.size = (word32)XSTRLEN(keyAuth);
        XMEMCPY(keyBlob.handle.auth.buffer, keyAuth,
                keyBlob.handle.auth.size);
        rc = wolfTPM2_LoadKey(&tpmHostDev, &keyBlob, &endorse.handle);
    }

    if (rc == 0) {
        XMEMCPY(&tpmHostKey.handle, &keyBlob.handle, sizeof(tpmHostKey.handle));
        XMEMCPY(&tpmHostKey.pub, &keyBlob.pub, sizeof(tpmHostKey.pub));
        rc = wolfSSH_CTX_UseTpmHostKey(ctx, &tpmHostDev, &tpmHostKey);
    }

    /* The EK and policy session are only needed to load the key. Drop the
     * session so signing uses the key's own auth, then flush both handles. */
    wolfTPM2_UnsetAuth(&tpmHostDev, 0);
    wolfTPM2_UnloadHandle(&tpmHostDev, &endorse.handle);
    wolfTPM2_UnloadHandle(&tpmHostDev, &tpmSession.handle);

    if (rc == 0) {
        tpmHostKeyValid = 1;
    }
    else {
        wolfTPM2_UnloadHandle(&tpmHostDev, &tpmHostKey.handle);
        wolfTPM2_Cleanup(&tpmHostDev);
    }

    /* zeroize key material; session may also hold auth data */
    wc_ForceZero(&keyBlob, sizeof(keyBlob));
    wc_ForceZero(&tpmSession, sizeof(tpmSession));
#ifndef NO_FILESYSTEM
    wc_ForceZero(fileBuf, sizeof(fileBuf));
#endif

    return rc;
}

static void EchoserverCleanupTpmHostKey(void)
{
    if (tpmHostKeyValid) {
        wolfTPM2_UnloadHandle(&tpmHostDev, &tpmHostKey.handle);
        wolfTPM2_Cleanup(&tpmHostDev);
        wc_ForceZero(&tpmHostKey, sizeof(tpmHostKey));
        tpmHostKeyValid = 0;
    }
}

char* LoadTpmSshKey(const char* keyFile, const char* username)
{
    WFILE* file = NULL;
    char* buffer = NULL;
    char* ret = NULL;
    long length;
    size_t usernameLen;

    if (WFOPEN(NULL, &file, keyFile, "rb") != 0) {
        fprintf(stderr,
            "Failed to open TPM key file: %s\n", keyFile);
        return NULL;
    }
    if (!WFSEEK_SUCCESS(WFSEEK(NULL, file, 0, WSEEK_END))) {
        fprintf(stderr, "TPM key file seek failed\n");
        WFCLOSE(NULL, file);
        return NULL;
    }
    length = WFTELL(NULL, file);
    if (length < 0) {
        fprintf(stderr, "TPM key file tell failed\n");
        WFCLOSE(NULL, file);
        return NULL;
    }
    WREWIND(NULL, file);

    usernameLen = WSTRLEN(username);
    buffer = (char*)WMALLOC(length + usernameLen + 3, NULL, DYNTYPE_BUFFER);
    if (buffer) {
        if (WFREAD(NULL, buffer, 1, length, file) == (size_t)length) {
            while (length > 0 && (buffer[length-1] == '\n' ||
                                buffer[length-1] == '\r')) {
                length--;
            }
            buffer[length] = ' ';
            WMEMCPY(buffer + length + 1, username, usernameLen);
            buffer[length + 1 + usernameLen] = '\n';
            buffer[length + 2 + usernameLen] = '\0';
            ret = buffer;
        }
        else {
            WFREE(buffer, NULL, DYNTYPE_BUFFER);
        }
    }

    WFCLOSE(NULL, file);
    return ret;
}
#endif

static int wsUserAuthResult(byte res,
                      WS_UserAuthData* authData,
                      void* ctx)
{
    printf("In auth result callback, auth = %s\n",
        (res == WOLFSSH_USERAUTH_SUCCESS) ? "Success" : "Failure");
    (void)authData;
    (void)ctx;
    return WS_SUCCESS;
}


static int userAuthWouldBlock = 0;
/* authHash is WC_SHA256_DIGEST_SIZE bytes of scratch for the digest of the
 * offered secret; the caller wipes it. */
static int wsUserAuthCheck(byte authType,
                           WS_UserAuthData* authData,
                           void* ctx, byte* authHash)
{
    PwMapList* list;
    PwMap* map;
    int userFound = 0;

    if (ctx == NULL) {
        fprintf(stderr, "wsUserAuth: ctx not set");
        return WOLFSSH_USERAUTH_FAILURE;
    }

    if (userAuthWouldBlock > 0) {
        printf("User Auth would block ....\n");
        userAuthWouldBlock--;
        return WOLFSSH_USERAUTH_WOULD_BLOCK;
    }

    if (authType == WOLFSSH_USERAUTH_PASSWORD) {
        wc_Sha256Hash(authData->sf.password.password,
                authData->sf.password.passwordSz,
                authHash);
    }
#ifdef WOLFSSH_KEYBOARD_INTERACTIVE
    else if (authType == WOLFSSH_USERAUTH_KEYBOARD) {
        if (authData->sf.keyboard.responseCount != 1) {
            return WOLFSSH_USERAUTH_FAILURE;
        }
        wc_Sha256Hash(authData->sf.keyboard.responses[0],
                      authData->sf.keyboard.responseLengths[0],
                      authHash);
    }
    else if (authType == WOLFSSH_USERAUTH_KEYBOARD_SETUP) {
        /* Do nothing. */
    }
#endif
    else if (authType == WOLFSSH_USERAUTH_PUBLICKEY) {
        wc_Sha256Hash(authData->sf.publicKey.publicKey,
                authData->sf.publicKey.publicKeySz,
                authHash);
    #if defined(WOLFSSH_CERTS) && !defined(WOLFSSH_NO_FPKI) && \
        defined(WOLFSSL_FPKI)
        /* Display FPKI info UUID and FASC-N, getter function for FASC-N and
         * UUID are dependent on wolfSSL version newer than 5.3.0 so gatting
         * on the macro WOLFSSL_FPKI here too */
        if (authData->sf.publicKey.isCert) {
            DecodedCert cert;
            byte* uuid = NULL;
            word32 fascnSz;
            word32 uuidSz;
            word32 i;
            int ret;

            printf("Peer connected with FPKI certificate\n");
            wc_InitDecodedCert(&cert, authData->sf.publicKey.publicKey,
                authData->sf.publicKey.publicKeySz, NULL);
            ret = wc_ParseCert(&cert, CERT_TYPE, 0, NULL);

            /* some profiles supported due not require FASC-N */
            if (ret == 0 &&
                wc_GetFASCNFromCert(&cert, NULL, &fascnSz) == LENGTH_ONLY_E) {
                byte* fascn;

                fascn = (byte*)WMALLOC(fascnSz, NULL, 0);
                if (fascn != NULL &&
                        wc_GetFASCNFromCert(&cert, fascn, &fascnSz) == 0) {
                    printf("HEX of FASC-N :");
                    for (i = 0; i < fascnSz; i++)
                        printf("%02X", fascn[i]);
                    printf("\n");
                }
                if (fascn != NULL)
                    WFREE(fascn, NULL, 0);
            }

            /* all profiles supported must have a UUID */
            if (ret == 0) {
                ret = wc_GetUUIDFromCert(&cert, NULL, &uuidSz);
                if (ret == LENGTH_ONLY_E) { /* expected error value */
                    ret = 0;
                }

                if (ret == 0 ) {
                    uuid = (byte*)WMALLOC(uuidSz, NULL, 0);
                    if (uuid == NULL) {
                        ret = WS_MEMORY_E;
                    }
                }

                if (ret == 0) {
                    ret = wc_GetUUIDFromCert(&cert, uuid, &uuidSz);
                    printf("UUID string : ");
                    for (i = 0; i < uuidSz; i++)
                        printf("%c", uuid[i]);
                    printf("\n");
                }

                if (uuid != NULL)
                    WFREE(uuid, NULL, 0);
            }

            wc_FreeDecodedCert(&cert);

            /* failed to at least get UUID string */
            if (ret != 0) {
                return WOLFSSH_USERAUTH_INVALID_PUBLICKEY;
            }
        }
    #endif /* WOLFSSH_CERTS && !WOLFSSH_NO_FPKI */
    }
#ifdef WOLFSSH_ALLOW_USERAUTH_NONE
    else if (authType == WOLFSSH_USERAUTH_NONE) {
        /* Handled in the map loop below. */
    }
#endif
    else {
        return WOLFSSH_USERAUTH_INVALID_AUTHTYPE;
    }

    list = (PwMapList*)ctx;
    map = list->head;

    while (map != NULL) {
        if (authData->usernameSz == map->usernameSz &&
            WMEMCMP(authData->username, map->username, map->usernameSz) == 0 &&
            authData->type == map->type) {

            if (authData->type == WOLFSSH_USERAUTH_PUBLICKEY) {
                userFound = 1;
                if (wolfSSH_ConstantCompare(map->p, authHash,
                        WC_SHA256_DIGEST_SIZE) == 0) {
                    return WOLFSSH_USERAUTH_SUCCESS;
                }
                /* Hash mismatch: continue checking other registered keys
                 * for this user (a user may have multiple public keys). */
            }
            else if (authData->type == WOLFSSH_USERAUTH_PASSWORD) {
                if (wolfSSH_ConstantCompare(map->p, authHash,
                        WC_SHA256_DIGEST_SIZE) == 0) {
                    return WOLFSSH_USERAUTH_SUCCESS;
                }
                else {
                    passwdRetry--;
                    return (passwdRetry > 0) ?
                        WOLFSSH_USERAUTH_INVALID_PASSWORD :
                        WOLFSSH_USERAUTH_REJECTED;
                 }
            }
            #ifdef WOLFSSH_KEYBOARD_INTERACTIVE
            else if (authData->type == WOLFSSH_USERAUTH_KEYBOARD) {
                if (authType == WOLFSSH_USERAUTH_KEYBOARD_SETUP) {
                    /* setup the keyboard auth prompts */
                    WMEMCPY(&authData->sf.keyboard, map->keyboard,
                    sizeof(WS_UserAuthData_Keyboard));
                    return WS_SUCCESS;
                }

                /* do keyboard auth prompts */
                if (wolfSSH_ConstantCompare(map->p, authHash,
                        WC_SHA256_DIGEST_SIZE) == 0) {
                    return WOLFSSH_USERAUTH_SUCCESS;
                }
                else {
                    return WOLFSSH_USERAUTH_INVALID_PASSWORD;
                }
            }
            #endif
            #ifdef WOLFSSH_ALLOW_USERAUTH_NONE
            else if (authData->type == WOLFSSH_USERAUTH_NONE) {
                return WOLFSSH_USERAUTH_SUCCESS;
            }
            #endif /* WOLFSSH_ALLOW_USERAUTH_NONE */
            else {
                 return WOLFSSH_USERAUTH_INVALID_AUTHTYPE;
            }
        }
        map = map->next;
    }

    if (userFound)
        return WOLFSSH_USERAUTH_INVALID_PUBLICKEY;
    return WOLFSSH_USERAUTH_INVALID_USER;
}


static int wsUserAuth(byte authType,
                      WS_UserAuthData* authData,
                      void* ctx)
{
    byte authHash[WC_SHA256_DIGEST_SIZE] = {0};
    int ret;

    ret = wsUserAuthCheck(authType, authData, ctx, authHash);
    wc_ForceZero(authHash, sizeof(authHash));

    return ret;
}


#ifdef WOLFSSH_SFTP
/*
 * Sets the WOLFSSH object's default SFTP path to the value provided by
 * defaultSftpPath, or uses the current working directory from where the
 * echoserver is run. The new default path is cleaned up with the real
 * path function.
 *
 * @param ssh             WOLFSSH object to update
 * @param defaultSftpPath command line provided default SFTP path
 * @param confine         when set, also confine the session to that path,
 *                        rather than only starting it there
 * @return                0 for success or error code
 */
static int SetDefaultSftpPath(WOLFSSH* ssh, const char* defaultSftpPath,
        int confine)
{
    char path[WOLFSSH_MAX_FILENAME];
    char realPath[WOLFSSH_MAX_FILENAME];
    int ret = 0;

    if (defaultSftpPath == NULL) {
    #ifndef NO_FILESYSTEM
    #ifdef USE_WINDOWS_API
        if (GetCurrentDirectoryA(sizeof(path)-1, path) == 0) {
            ret = WS_INVALID_PATH_E;
        }
    #else
        if (getcwd(path, sizeof(path)-1) == NULL) {
            ret = WS_INVALID_PATH_E;
        }
    #endif
    #elif defined(WOLFSSH_ZEPHYR)
        WSTRNCPY(path, CONFIG_WOLFSSH_SFTP_DEFAULT_DIR, WOLFSSH_MAX_FILENAME);
    #else
        ret = WS_INVALID_PATH_E;
    #endif
    }
    else {
        if (WSTRLEN(defaultSftpPath) >= sizeof(path)) {
            ret = WS_INVALID_PATH_E;
        }
        else {
            WSTRNCPY(path, defaultSftpPath, sizeof(path));
        }
    }

    if (ret == 0) {
        path[sizeof(path) - 1] = 0;
        ret = wolfSSH_RealPath(NULL, path, realPath, sizeof(realPath));
    }

    if (ret == WS_SUCCESS) {
        ret = wolfSSH_SFTP_SetDefaultPath(ssh, realPath);
    }

    /* the echoserver does not drop privileges, so -D is the only thing that
     * bounds a session */
    if (ret == WS_SUCCESS && confine) {
        ret = wolfSSH_SFTP_SetConfinePath(ssh, realPath);
    }

    return ret;
}
#endif


#ifdef ECHOSERVER_DROP_PRIVS
/* Runs the process as userName for good. Without root this only checks
 * that userName is the current user. Returns 0, or -1. */
static int DropPrivileges(const char* userName)
{
    struct passwd* pw;
    gid_t gid;
    uid_t uid;

    pw = getpwnam(userName);
    if (pw == NULL)
        return -1;
    gid = pw->pw_gid;
    uid = pw->pw_uid;

    if (geteuid() != 0)
        return (uid == geteuid()) ? 0 : -1;

    if (setgroups(1, &gid) != 0 || setgid(gid) != 0 || setuid(uid) != 0)
        return -1;

    /* Make sure root cannot be taken back. */
    if (uid != 0 && (setuid(0) == 0 || seteuid(0) == 0))
        return -1;

    return 0;
}
#endif


/* Wipes the key load buffer, which held host private keys, and frees it
 * when it came from the heap. */
static void KeyLoadBufFree(byte* buf)
{
    wc_ForceZero(buf, EXAMPLE_KEYLOAD_BUFFER_SZ);
#ifdef WOLFSSH_SMALL_STACK
    WFREE(buf, NULL, 0);
#endif
}


/* Copies str and its terminator into the key load buffer and sets *sz to
 * the length of str. Returns 0, or -1 when it does not fit. */
static int CopyToKeyLoadBuf(byte* buf, const char* str, word32* sz)
{
    word32 len = (word32)WSTRLEN(str);

    if (len >= EXAMPLE_KEYLOAD_BUFFER_SZ)
        return -1;
    WMEMCPY(buf, str, len + 1);
    *sz = len;
    return 0;
}


static void ShowUsage(void)
{
    printf("echoserver %s linked with wolfSSL %s\n", LIBWOLFSSH_VERSION_STRING,
        LIBWOLFSSL_VERSION_STRING);
    printf(" -?            display this help and exit\n");
    printf(" -1            exit after single (one) connection\n");
    printf(" -e            expect ECC public key from client\n");
    printf(" -E            load ECC private key first\n");
#ifdef WOLFSSH_SHELL
    printf(" -f            echo input\n");
#endif
    printf(" -A            drive channels from the application callbacks\n");
    printf(" -p <num>      port to connect on, default %d\n", wolfSshPort);
    printf(" -N            use non-blocking sockets\n");
#ifdef WOLFSSH_FWD
    printf(" -F            allow the peer's port forwarding requests\n");
    printf(" -L <list>     with -F, the comma separated host or host:port\n"
           "               destinations the peer may connect to, in place\n"
           "               of the default of loopback only; repeatable\n");
#endif
#ifdef ECHOSERVER_DROP_PRIVS
    printf(" -u <user>     run as user once listening; started as root with\n"
           "               -F, the default is nobody\n");
#endif
#ifdef WOLFSSH_SFTP
    printf(" -d <string>   set the home directory for SFTP connections\n");
    printf(" -D            confine SFTP connections to the home directory,"
           " rather than only starting them there\n");
#endif
    printf(" -j <file>     load in a SSH public key to accept from peer\n"
           "               (user assumed in comment)\n");
    printf(" -I <name>:<file>\n"
           "               load in a SSH public key to accept from peer\n");
    printf(" -s <file>     load in a TPM public key file to replace default hansel key\n");
#ifdef WOLFSSH_TPM
    printf(" -G <file>     load ECC/RSA host key blob from TPM"
           " (private key stays in TPM)\n");
#endif
    printf(" -J <name>:<file>\n"
           "               load in an X.509 PEM cert to accept from peer\n");
    printf(" -K <name>:<file>\n"
           "               load in an X.509 DER cert to accept from peer\n");
    printf(" -P <name>:<password>\n"
           "               add password to accept from peer\n");
#ifdef WOLFSSH_KEYBOARD_INTERACTIVE
    printf(" -i <name>:<password>\n"
           "               add password to accept via keyboard-interactive "
           "from peer\n");
#endif
#ifdef WOLFSSH_CERTS
    printf(" -a <file>     load in a root CA certificate file\n");
#endif
    printf(" -k <list>     set the comma separated list of key algos to use\n");
    printf(" -x <list>     set the comma separated list of key exchange algos "
           "to use\n");
    printf(" -m <list>     set the comma separated list of mac algos to use\n");
#ifdef WOLFSSH_WINDOWS_CERT_STORE
    printf(" -W <spec>     Windows cert store: \"store:subject[:flags]\" "
           "(e.g. My:CN=Server:CURRENT_USER)\n");
    printf("               flags: CURRENT_USER (default), LOCAL_MACHINE, "
           "USERS,\n");
    printf("               CURRENT_SERVICE, SERVICES, "
           "CURRENT_USER_GROUP_POLICY,\n");
    printf("               LOCAL_MACHINE_GROUP_POLICY, "
           "LOCAL_MACHINE_ENTERPRISE,\n");
    printf("               each also with a CERT_SYSTEM_STORE_ prefix, or a "
           "number\n");
    printf("               with -W set, file names are relative to the "
           "current directory\n");
#endif
    printf(" -b <num>      test user auth would block\n");
    printf(" -H            set test highwater callback\n");
}


#define ECHOSERVER_OPTLIST "?1a:Ad:DefEFL:p:R:Ni:j:i:I:J:K:P:k:b:x:m:c:s:G:HW:u:"

#ifdef WOLFSSH_WINDOWS_CERT_STORE
/* Detects whether argv or the environment requests a host key from the
 * Windows certificate store, before the full option parse that
 * echoserver_test() does later. Used to decide whether the root directory
 * search for PEM key files should be skipped. Parses with the same option
 * list rather than matching on argv: an option value could start with "-W",
 * and "-W" may sit in a cluster such as "-NW". */
static int EchoserverUsingCertStore(int argc, char** argv)
{
    int ch;
    int found = 0;
    const char* spec;

    myoptind = 0;
    while ((ch = mygetopt(argc, argv, ECHOSERVER_OPTLIST)) != -1) {
        if (ch == 'W') {
            found = 1;
            break;
        }
    }
    myoptind = 0;
    if (found) {
        return 1;
    }

    spec = getenv("WOLFSSH_CERT_STORE");
    return (spec != NULL && spec[0] != '\0');
}
#endif /* WOLFSSH_WINDOWS_CERT_STORE */


static INLINE void SignalTcpReady(tcp_ready* ready, word16 port)
{
#if defined(_POSIX_THREADS) && defined(NO_MAIN_DRIVER) && \
    !defined(__MINGW32__) && !defined(SINGLE_THREADED)
    pthread_mutex_lock(&ready->mutex);
    ready->ready = 1;
    ready->port = port;
    pthread_cond_signal(&ready->cond);
    pthread_mutex_unlock(&ready->mutex);
#elif defined(USE_WINDOWS_API) && defined(NO_MAIN_DRIVER) && \
    !defined(SINGLE_THREADED)
    ready->ready = 1;
    ready->port = port;
    /* SetEvent is a full barrier; this one-shot signal needs no lock */
    SetEvent(ready->readyEvent);
#else
    WOLFSSH_UNUSED(ready);
    WOLFSSH_UNUSED(port);
#endif
}

/* Unwinds echoserver_test() through echoserverFail, which frees whatever
 * has been set up so far. */
#define ES_ERROR(...) do { \
    fprintf(stderr, __VA_ARGS__); \
    goto echoserverFail; \
} while(0)


static byte wantwrite = 0; /*flag to return want write on first highwater call*/
static int my_highwaterCb(byte dir, void* ctx)
{
    int ret = WS_SUCCESS;

    WOLFSSH_UNUSED(dir);

    printf("my_highwaterCb called\n");
    if (ctx) {
        WOLFSSH* ssh = (WOLFSSH*)ctx;

        printf("HIGHWATER MARK: (%u) %s", wolfSSH_GetHighwater(ssh),
             (dir == WOLFSSH_HWSIDE_RECEIVE) ? "receive\n" : "transmit\n");
        if (dir == WOLFSSH_HWSIDE_RECEIVE) {
            if (!wantwrite) {
                ret = WS_WANT_WRITE;
                wantwrite = 1;
                printf("Forcing a want write on first highwater callback\n");
            }
            else {
                ret = wolfSSH_TriggerKeyExchange(ssh);
            }
        }

    }

    return ret;
}

THREAD_RETURN WOLFSSH_THREAD echoserver_test(void* args)
{
    func_args* serverArgs = (func_args*)args;
    WOLFSSH_CTX* ctx = NULL;
    PwMapList pwMapList;
    #ifndef NO_FILESYSTEM
        StrList* sshPubKeyList = NULL;
        StrList* pemPubKeyList = NULL;
        StrList* derPubKeyList = NULL;
    #endif
    StrList* passwdList = NULL;
    #ifdef WOLFSSH_KEYBOARD_INTERACTIVE
    StrList* keyboardList = NULL;
    WS_UserAuthData_Keyboard kbAuthData;
    #endif
    WS_SOCKET_T listenFd = WOLFSSH_SOCKET_INVALID;
    int useCustomHighWaterCb = 0;
    word32 defaultHighwater = EXAMPLE_HIGHWATER_MARK;
    word32 threadCount = 0;
    const char* keyList = NULL;
    const char* kexList = NULL;
    const char* macList = NULL;
    const char* cipherList = NULL;
    ES_HEAP_HINT* heap = NULL;
    int doneLockInit = 0;
    int sshInit = 0;
    #ifdef WOLFSSH_TPM
        char* tpmKeyPath = NULL;
        char* tpmHostKeyPath = NULL;
    #endif
    int multipleConnections = 1;
    int userEcc = 0;
    int peerEcc = 0;
    int echo = 0;
    int appChannels = 0;
#ifdef WOLFSSH_FWD
    int allowFwd = 0;
#endif
#ifdef ECHOSERVER_DROP_PRIVS
    const char* dropUser = NULL;
#endif
    int ch;
    word16 port = wolfSshPort;
    char* readyFile = NULL;
    const char* defaultSftpPath = NULL;
    int   confineSftpPath = 0;
    char  nonBlock  = 0;
    #ifndef NO_FILESYSTEM
        char* userPubKey = NULL;
    #endif
    #if defined(WOLFSSH_CERTS) && !defined(NO_FILESYSTEM) && \
            !defined(WOLFSSH_USER_FILESYSTEM)
        char* caCert = NULL;
    #endif
    #ifdef WOLFSSH_WINDOWS_CERT_STORE
        const char* certStoreSpec = NULL;
    #endif

    int     argc = serverArgs->argc;
    char**  argv = serverArgs->argv;
    serverArgs->return_code = EXIT_SUCCESS;
    WMEMSET(&pwMapList, 0, sizeof(pwMapList));
#ifdef WOLFSSH_KEYBOARD_INTERACTIVE
    WMEMSET(&kbAuthData, 0, sizeof(kbAuthData));
#endif

#ifdef WOLFSSH_FWD
    fwdAllowArgsSz = 0;
#endif
    if (argc > 0) {
        myoptind = 0;
        while ((ch = mygetopt(argc, argv, ECHOSERVER_OPTLIST)) != -1) {
            switch (ch) {
                case '?' :
                    ShowUsage();
                    serverArgs->return_code = MY_EX_USAGE;
                    goto echoserverFail;

                case '1':
                    multipleConnections = 0;
                    break;

                case 'a':
                    #if defined(WOLFSSH_CERTS) && !defined(NO_FILESYSTEM) && \
                            !defined(WOLFSSH_USER_FILESYSTEM)
                        caCert = myoptarg;
                    #endif
                    break;
                case 'e' :
                    userEcc = 1;
                    break;

                case 'k' :
                    keyList = myoptarg;
                    break;

                case 'E':
                    peerEcc = 1;
                    break;

                case 'f':
                    #ifdef WOLFSSH_SHELL
                        echo = 1;
                    #endif
                    break;

                case 'A':
                    appChannels = 1;
                    break;

                case 'F':
                    #ifdef WOLFSSH_FWD
                        allowFwd = 1;
                    #endif
                    break;

                case 'u':
                    #ifdef ECHOSERVER_DROP_PRIVS
                        dropUser = myoptarg;
                    #else
                        fprintf(stderr, "Warning: -u is ignored in this "
                                "build\n");
                    #endif
                    break;

                case 'L':
                    #ifdef WOLFSSH_FWD
                    if (fwdAllowArgsSz >= FWD_ALLOW_ARGS_MAX) {
                        ES_ERROR("Too many -L options.\n");
                    }
                    fwdAllowArgs[fwdAllowArgsSz++] = myoptarg;
                    #endif
                    break;

                case 'p':
                    if (myoptarg == NULL) {
                        ES_ERROR("NULL port value\n");
                    }
                    else {
                        /* 0 is allowed here: the test harness asks for an
                         * ephemeral port */
                        char* portEnd = NULL;
                        long portVal = strtol(myoptarg, &portEnd, 10);

                        if (portEnd == myoptarg || *portEnd != '\0'
                                || portVal < 0 || portVal > 65535) {
                            ES_ERROR("port number must be 0 to 65535\n");
                        }
                        port = (word16)portVal;
                        #if !defined(NO_MAIN_DRIVER)
                            if (port == 0) {
                                ES_ERROR("port number cannot be 0\n");
                            }
                        #endif
                    }
                    break;

                case 'R':
                    readyFile = myoptarg;
                    break;

                case 'N':
                    nonBlock = 1;
                    break;

                case 'd':
                    defaultSftpPath = myoptarg;
                    break;

                case 'D':
                    confineSftpPath = 1;
                    break;

#ifndef NO_FILESYSTEM
                case 'j':
                    userPubKey = myoptarg;
                    break;

                case 'I':
                    sshPubKeyList = StrListAdd(sshPubKeyList, myoptarg);
                    break;

                case 'J':
                    pemPubKeyList = StrListAdd(pemPubKeyList, myoptarg);
                    break;

                case 'K':
                    derPubKeyList = StrListAdd(derPubKeyList, myoptarg);
                    break;
#endif

                case 'P':
                    passwdList = StrListAdd(passwdList, myoptarg);
                    break;

#ifdef WOLFSSH_KEYBOARD_INTERACTIVE
                case 'i':
                    keyboardList = StrListAdd(keyboardList, myoptarg);
                    break;
#endif

                case 'b':
                    userAuthWouldBlock = atoi(myoptarg);
                    break;

                case 'x':
                    kexList = myoptarg;
                    break;

                case 'm':
                    macList = myoptarg;
                    break;

                case 'c':
                    cipherList = myoptarg;
                    break;

                case 's':
                    #ifdef WOLFSSH_TPM
                        tpmKeyPath = myoptarg;
                    #endif
                    break;

                case 'G':
                    #ifdef WOLFSSH_TPM
                        tpmHostKeyPath = myoptarg;
                    #else
                        ES_ERROR("-G requires wolfSSH built with "
                                 "WOLFSSH_TPM (--enable-tpm)\n");
                    #endif
                    break;

                case 'H':
                    useCustomHighWaterCb = 1;
                    break;

                case 'W':
                    #ifdef WOLFSSH_WINDOWS_CERT_STORE
                        certStoreSpec = myoptarg;
                    #else
                        ES_ERROR("-W requires wolfSSH built with "
                                 "WOLFSSH_WINDOWS_CERT_STORE "
                                 "(--enable-windows-cert-store)\n");
                    #endif
                    break;

                default:
                    ShowUsage();
                    serverArgs->return_code = MY_EX_USAGE;
                    goto echoserverFail;
            }
        }
    }
    myoptind = 0;      /* reset for test cases */

    #ifdef WOLFSSH_WINDOWS_CERT_STORE
        /* -W takes priority over the environment; empty means unset. */
        if (certStoreSpec == NULL) {
            certStoreSpec = getenv("WOLFSSH_CERT_STORE");
            if (certStoreSpec != NULL && certStoreSpec[0] == '\0') {
                certStoreSpec = NULL;
            }
            if (certStoreSpec != NULL) {
                printf("Taking the host key from the WOLFSSH_CERT_STORE "
                       "environment variable\n");
            }
        }
    #endif

#if defined(WOLFSSH_TPM) && defined(WOLFSSH_WINDOWS_CERT_STORE)
    /* Both register a host key on the same CTX; loading both would leave
     * which key the server presents up to algorithm negotiation. The SFTP
     * client and wolfsshd reject the equivalent mixes the same way. */
    if (tpmHostKeyPath != NULL && certStoreSpec != NULL) {
        ES_ERROR("-W cannot be combined with -G\n");
    }
#endif

    if (wc_InitMutex(&doneLock) != 0) {
        ES_ERROR("Couldn't initialize the done lock.\n");
    }
    doneLockInit = 1;

#ifdef WOLFSSH_TEST_BLOCK
    if (!nonBlock) {
        ES_ERROR("Use -N when testing forced non-blocking\n");
    }
#endif

#ifdef WOLFSSH_NO_RSA
    /* If wolfCrypt isn't built with RSA, force ECC on. */
    userEcc = 1;
    peerEcc = 1;
#endif
#ifdef WOLFSSH_NO_ECDSA
    /* If wolfCrypt isn't built with ECDSA, force ECC off. */
    userEcc = 0;
    peerEcc = 0;
#endif
    (void)userEcc;
    /* Only load_key() reads it, and that is RSA/ECDSA only. */
    (void)peerEcc;

    if (wolfSSH_Init() != WS_SUCCESS) {
        ES_ERROR("Couldn't initialize wolfSSH.\n");
    }
    sshInit = 1;

    /* Load custom TPM key if specified */
    #ifdef WOLFSSH_TPM
    if (tpmKeyPath != NULL) {
        const char* newBuffer = LoadTpmSshKey(tpmKeyPath, "hansel");
        if (newBuffer != NULL) {
            sampleTpmPublicKeyRsaBuffer = newBuffer;
        }
        else {
            ES_ERROR("Failed to load TPM key from %s\n", tpmKeyPath);
        }
        printf("New sampleTpmPublicKeyRsaBuffer:\n%s\n", sampleTpmPublicKeyRsaBuffer);
    }
    else {
        printf("No TPM key loaded\n");
    }
    #endif

    #ifdef WOLFSSH_STATIC_MEMORY
    {
        int ret;

        ret = wc_LoadStaticMemory_ex(&heap,
                ES_STATIC_LISTSZ, static_sizeList, static_distList,
                static_buffer, sizeof(static_buffer),
                WOLFMEM_GENERAL|WOLFMEM_TRACK_STATS, 0);
        if (ret != 0) {
            ES_ERROR("Couldn't set up static memory pool.\n");
        }
    }
    #endif /* WOLFSSH_STATIC_MEMORY */

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, heap);
    if (ctx == NULL) {
        ES_ERROR("Couldn't allocate SSH CTX data.\n");
    }

    wolfSSH_SetKeyingCompletionCb(ctx, callbackKeyingComplete);
    if (keyList) {
        if (wolfSSH_CTX_SetAlgoListKey(ctx, keyList) != WS_SUCCESS) {
            ES_ERROR("Error setting key list.\n");
        }
    }

    if (kexList) {
        if (wolfSSH_CTX_SetAlgoListKex(ctx, kexList) != WS_SUCCESS) {
            ES_ERROR("Error setting kex list.\n");
        }
    }

    if (macList) {
        if (wolfSSH_CTX_SetAlgoListMac(ctx, macList) != WS_SUCCESS) {
            ES_ERROR("Error setting mac list.\n");
        }
    }

    if (cipherList) {
        if (wolfSSH_CTX_SetAlgoListCipher(ctx, cipherList) != WS_SUCCESS) {
            ES_ERROR("Error setting cipher list.\n");
        }
    }

    if (serverArgs->user_auth == NULL)
        wolfSSH_SetUserAuth(ctx, wsUserAuth);
    else
        wolfSSH_SetUserAuth(ctx, ((func_args*)args)->user_auth);

    wolfSSH_SetUserAuthResult(ctx, wsUserAuthResult);
    wolfSSH_CTX_SetBanner(ctx, echoserverBanner);
#ifdef WOLFSSH_SCP
    /* let a test inject a custom scp send callback in place of the default */
    if (serverArgs->scp_send != NULL)
        wolfSSH_SetScpSend(ctx, serverArgs->scp_send);
#endif
#ifdef WOLFSSH_AGENT
    wolfSSH_CTX_set_agent_cb(ctx, wolfSSH_AGENT_DefaultActions, NULL);
#endif
#ifdef WOLFSSH_FWD
    /* The callback opens sockets with the server's own credentials, so
     * forwarding is refused unless asked for. Without a callback the
     * library turns every forwarding request down. */
    if (allowFwd)
        wolfSSH_CTX_SetFwdCb(ctx, wolfSSH_FwdDefaultActions, NULL);
#endif
    /* With -A the echoserver drives its own channels: accept() stops at
     * userauth and these callbacks start the shell, subsystem or transfer.
     * Off by default, so the path this example has always taken keeps an
     * in-tree demo. The two are exclusive: the callbacks answer the session
     * requests the accept state machine would otherwise answer itself. */
    /* The shell callback is the only place the pty is forked, and an exec
     * request that is not a transfer runs as a session, so both are
     * registered in both modes. accept() honours a registered callback with
     * application-driven channels off, so the legacy path keeps the shell it
     * has always started for either request. The subsystem callback is not
     * registered there: accept() serves sftp itself. */
    wolfSSH_CTX_SetChannelReqShellCb(ctx, wsShellStartCb);
    wolfSSH_CTX_SetChannelReqExecCb(ctx, wsExecStartCb);
    if (appChannels) {
        wolfSSH_CTX_SetAppChannels(ctx, 1);
#ifdef WOLFSSH_SFTP
        wolfSSH_CTX_SetChannelReqSubsysCb(ctx, wsSubsysStartCb);
#endif
    }

#ifndef NO_FILESYSTEM
    if (sshPubKeyList) {
        LoadPubKeyList(sshPubKeyList, WOLFSSH_FORMAT_SSH, &pwMapList);
        StrListFree(sshPubKeyList);
        sshPubKeyList = NULL;
    }
    if (pemPubKeyList) {
        LoadPubKeyList(pemPubKeyList, WOLFSSH_FORMAT_PEM, &pwMapList);
        StrListFree(pemPubKeyList);
        pemPubKeyList = NULL;
    }
    if (derPubKeyList) {
        LoadPubKeyList(derPubKeyList, WOLFSSH_FORMAT_ASN1, &pwMapList);
        StrListFree(derPubKeyList);
        derPubKeyList = NULL;
    }
#endif
    if (passwdList) {
        LoadPasswdList(passwdList, &pwMapList);
        StrListFree(passwdList);
        passwdList = NULL;
    }

#ifdef WOLFSSH_KEYBOARD_INTERACTIVE
    if (keyboardList) {
        kbAuthData.promptCount = 1;
        kbAuthData.promptName = NULL;
        kbAuthData.promptNameSz = 0;
        kbAuthData.promptInstruction = NULL;
        kbAuthData.promptInstructionSz = 0;
        kbAuthData.promptLanguage = NULL;
        kbAuthData.promptLanguageSz = 0;
        kbAuthData.prompts = (byte**)WMALLOC(sizeof(byte*), NULL, 0);
        if (kbAuthData.prompts == NULL) {
            ES_ERROR("Error allocating prompts\n");
        }
        kbAuthData.promptLengths = (word32*)WMALLOC(sizeof(word32), NULL, 0);
        if (kbAuthData.promptLengths == NULL) {
            ES_ERROR("Error allocating promptLengths\n");
        }
        kbAuthData.prompts[0] = (byte*)"KB Auth Password: ";
        kbAuthData.promptLengths[0] = 18;
        kbAuthData.promptEcho = (byte*)WMALLOC(sizeof(byte), NULL, 0);
        if (kbAuthData.promptEcho == NULL) {
            ES_ERROR("Error allocating promptEcho\n");
        }
        kbAuthData.promptEcho[0] = 0;
        LoadKeyboardList(keyboardList, &pwMapList, &kbAuthData);
        StrListFree(keyboardList);
        keyboardList = NULL;
    }
#endif

    {
        const char* bufName = NULL;
        int loadDefaultHostKeys = 1;
    #ifndef WOLFSSH_SMALL_STACK
        byte buf[EXAMPLE_KEYLOAD_BUFFER_SZ];
    #endif
        byte* keyLoadBuf;
        word32 bufSz;

        #ifdef WOLFSSH_SMALL_STACK
            keyLoadBuf = (byte*)WMALLOC(EXAMPLE_KEYLOAD_BUFFER_SZ,
                    NULL, 0);
            if (keyLoadBuf == NULL) {
                ES_ERROR("Error allocating keyLoadBuf\n");
            }
        #else
            keyLoadBuf = buf;
        #endif
        bufSz = EXAMPLE_KEYLOAD_BUFFER_SZ;

    #ifdef WOLFSSH_TPM
        if (tpmHostKeyPath != NULL) {
            if (EchoserverInitTpmHostKey(ctx, tpmHostKeyPath,
                    ECHOSERVER_TPM_KEY_AUTH_DEFAULT) != 0) {
                KeyLoadBufFree(keyLoadBuf);
                ES_ERROR("Couldn't load TPM host key from %s.\n",
                         tpmHostKeyPath);
            }
            loadDefaultHostKeys = 0;
        }
    #endif

    #ifdef WOLFSSH_WINDOWS_CERT_STORE
        if (certStoreSpec != NULL) {
            /* Load host key from Windows certificate store */
            wchar_t* wStoreName = NULL;
            wchar_t* wSubjectName = NULL;
            word32 dwFlags = 0;
            const char* storeErr = NULL;
            int ret;

            ret = wolfSSH_ParseCertStoreSpec(certStoreSpec, &wStoreName,
                    &wSubjectName, &dwFlags, heap);
            if (ret != WS_SUCCESS) {
                storeErr =
                    "Invalid cert store spec. Use: store:subject:flags\n";
            }
            else {
                ret = wolfSSH_CTX_UsePrivateKey_fromStore(ctx, wStoreName,
                        dwFlags, wSubjectName);
                wolfSSH_FreeCertStoreSpec(wStoreName, wSubjectName, heap);
                if (ret != WS_SUCCESS) {
                    storeErr =
                        "Couldn't load host key from certificate store.\n";
                }
            }
            if (storeErr != NULL) {
                KeyLoadBufFree(keyLoadBuf);
                ES_ERROR("%s", storeErr);
            }
            loadDefaultHostKeys = 0;
        }
    #endif

        if (loadDefaultHostKeys) {
        #if !defined(WOLFSSH_NO_RSA) || !defined(WOLFSSH_NO_ECDSA)
            bufSz = load_key(peerEcc, keyLoadBuf, bufSz);
            if (bufSz == 0) {
                KeyLoadBufFree(keyLoadBuf);
                ES_ERROR("Couldn't load first key file.\n");
            }
            if (wolfSSH_CTX_UsePrivateKey_buffer(ctx, keyLoadBuf, bufSz,
                                                 WOLFSSH_FORMAT_ASN1) < 0) {
                KeyLoadBufFree(keyLoadBuf);
                ES_ERROR("Couldn't use first key buffer.\n");
            }

        #if !defined(WOLFSSH_NO_RSA) && !defined(WOLFSSH_NO_ECDSA)
            peerEcc = !peerEcc;
            bufSz = EXAMPLE_KEYLOAD_BUFFER_SZ;

            bufSz = load_key(peerEcc, keyLoadBuf, bufSz);
            if (bufSz == 0) {
                KeyLoadBufFree(keyLoadBuf);
                ES_ERROR("Couldn't load second key file.\n");
            }
            if (wolfSSH_CTX_UsePrivateKey_buffer(ctx, keyLoadBuf, bufSz,
                                                 WOLFSSH_FORMAT_ASN1) < 0) {
                KeyLoadBufFree(keyLoadBuf);
                ES_ERROR("Couldn't use second key buffer.\n");
            }
        #endif
        #endif /* !WOLFSSH_NO_RSA || !WOLFSSH_NO_ECDSA */

        #ifndef WOLFSSH_NO_ED25519
            bufSz = EXAMPLE_KEYLOAD_BUFFER_SZ;
            bufSz = load_key_ed25519(keyLoadBuf, bufSz);
            if (bufSz == 0) {
                KeyLoadBufFree(keyLoadBuf);
                ES_ERROR("Couldn't load Ed25519 key file.\n");
            }
            if (wolfSSH_CTX_UsePrivateKey_buffer(ctx, keyLoadBuf, bufSz,
                                                 WOLFSSH_FORMAT_ASN1) < 0) {
                KeyLoadBufFree(keyLoadBuf);
                ES_ERROR("Couldn't use Ed25519 key buffer.\n");
            }
        #endif /* WOLFSSH_NO_ED25519 */
        }

        /* Load only the ML-DSA levels requested in keyList; loading all levels
         * unconditionally would force mldsa negotiation on non-mldsa tests. */
        #ifndef WOLFSSH_NO_MLDSA
        if (keyList != NULL && WSTRSTR(keyList, "mldsa") != NULL) {
            int mldsaErr = 0;
            int mldsaMatched = 0;

            /* skip LoadMlDsaHostKeys() for a purely composite keyList; it
             * only knows plain "mldsa-NN" names and would abort */
            if (WSTRSTR(keyList, "mldsa-44") != NULL ||
                    WSTRSTR(keyList, "mldsa-65") != NULL ||
                    WSTRSTR(keyList, "mldsa-87") != NULL) {
                mldsaMatched = 1;
                if (LoadMlDsaHostKeys(ctx, keyList) != 0) {
                    mldsaErr = 1;
                }
            }

            if (mldsaErr) {
                KeyLoadBufFree(keyLoadBuf);
                ES_ERROR("Error loading ML-DSA host keys.\n");
            }
            else {
                word32 mldsaIdx;

                for (mldsaIdx = 0;
                        mldsaCompositeEntries[mldsaIdx].substr != NULL;
                        mldsaIdx++) {
                    const MlDsaCompositeEntry* entry =
                        &mldsaCompositeEntries[mldsaIdx];

                    if (WSTRSTR(keyList, entry->substr) != NULL) {
                        mldsaMatched = 1;
                        if (LoadMlDsaCompositeHostKey(ctx, entry->fileName,
                                entry->label) != 0) {
                            KeyLoadBufFree(keyLoadBuf);
                            ES_ERROR("Error loading %s host key.\n",
                                     entry->label);
                        }
                    }
                }

                if (!mldsaMatched) {
                    KeyLoadBufFree(keyLoadBuf);
                    ES_ERROR("ML-DSA key list '%s' matched no supported "
                             "level.\n", keyList);
                }
            }
        }
        #endif /* WOLFSSH_NO_MLDSA */

        #ifndef NO_FILESYSTEM
        if (userPubKey) {
            byte* userBuf = NULL;
            word32 userBufSz = 0;

            /* get the files size */
            load_file(userPubKey, NULL, &userBufSz);

            /* create temp buffer and load in file */
            if (userBufSz == 0) {
                KeyLoadBufFree(keyLoadBuf);
                ES_ERROR("Couldn't find size of file %s.\n", userPubKey);
            }

            userBuf = (byte*)WMALLOC(userBufSz, NULL, 0);
            if (userBuf == NULL) {
                KeyLoadBufFree(keyLoadBuf);
                ES_ERROR("WMALLOC failed\n");
            }
            userBufSz = load_file(userPubKey, userBuf, &userBufSz);
            if (userBufSz == 0) {
                WFREE(userBuf, NULL, 0);
                KeyLoadBufFree(keyLoadBuf);
                ES_ERROR("Couldn't read file %s.\n", userPubKey);
            }
            if (LoadPublicKeyBuffer(userBuf, userBufSz, &pwMapList) != 0) {
                fprintf(stderr, "Couldn't load every key in %s.\n",
                        userPubKey);
            }
            WFREE(userBuf, NULL, 0);
        }
        #endif

        #if defined(WOLFSSH_CERTS) && !defined(NO_FILESYSTEM) && \
                !defined(WOLFSSH_USER_FILESYSTEM)
        if (caCert) {
            /* PEM or DER is detected from the file's content. */
            if (wolfSSH_CTX_AddRootCert_file(ctx, caCert) != WS_SUCCESS) {
                KeyLoadBufFree(keyLoadBuf);
                ES_ERROR("Couldn't add root cert\n");
            }
        }
        #endif

        if (CopyToKeyLoadBuf(keyLoadBuf, samplePasswordBuffer, &bufSz) != 0) {
            KeyLoadBufFree(keyLoadBuf);
            ES_ERROR("Sample password list doesn't fit.\n");
        }
        LoadPasswordBuffer(keyLoadBuf, bufSz, &pwMapList);

        #if defined(WOLFSSH_NO_RSA) && defined(WOLFSSH_NO_ECDSA)
        /* Ed25519 is the only sample key left, so -e has nothing to pick
         * between and is ignored. */
        #ifndef WOLFSSH_NO_ED25519
            bufName = samplePublicKeyEd25519Buffer;
        #endif
        #else
        if (userEcc) {
        #ifndef WOLFSSH_NO_ECDSA
            bufName = samplePublicKeyEccBuffer;
        #endif
        }
        else {
        #ifndef WOLFSSH_NO_RSA
            #ifdef WOLFSSH_TPM
                bufName = sampleTpmPublicKeyRsaBuffer;
            #else
                bufName = samplePublicKeyRsaBuffer;
            #endif
        #endif
        }
        #endif
        if (bufName != NULL) {
            if (CopyToKeyLoadBuf(keyLoadBuf, bufName, &bufSz) != 0) {
                KeyLoadBufFree(keyLoadBuf);
                ES_ERROR("Sample public key list doesn't fit.\n");
            }
            LoadPublicKeyBuffer(keyLoadBuf, bufSz, &pwMapList);
        }

        #ifdef WOLFSSH_ALLOW_USERAUTH_NONE
            if (CopyToKeyLoadBuf(keyLoadBuf, sampleNoneBuffer, &bufSz) != 0) {
                KeyLoadBufFree(keyLoadBuf);
                ES_ERROR("Sample none list doesn't fit.\n");
            }
            LoadNoneBuffer(keyLoadBuf, bufSz, &pwMapList);
        #endif /* WOLFSSH_ALLOW_USERAUTH_NONE */

        KeyLoadBufFree(keyLoadBuf);
    }
#ifdef WOLFSSL_NUCLEUS
    {
        int i;
        int ret = !NU_SUCCESS;

        /* wait for network and storage device */
        if (NETBOOT_Wait_For_Network_Up(NU_SUSPEND) != NU_SUCCESS) {
            ES_ERROR("Couldn't find network.\r\n");
        }

        for(i = 0; i < 15 && ret != NU_SUCCESS; i++)
        {
            fprintf(stdout, "Checking for storage device\r\n");

            ret = NU_Storage_Device_Wait(NU_NULL, NU_PLUS_TICKS_PER_SEC);
        }

        if (ret != NU_SUCCESS) {
            ES_ERROR("Couldn't find storage device.\r\n");
        }
    }
#endif

    /* if creating a ready file with port then override port to be 0 */
    if (readyFile != NULL) {
    #ifdef NO_FILESYSTEM
        ES_ERROR("cannot create readyFile with no file system.\r\n");
    #else
        port = 0;
    #endif
    }
    tcp_listen(&listenFd, &port, 1);
    /* write out port number listing to, to user set ready file */
    if (readyFile != NULL) {
    #ifndef NO_FILESYSTEM
        WFILE* f = NULL;
        int    ret;
        ret = WFOPEN(NULL, &f, readyFile, "w");
        if (f != NULL && ret == 0) {
            char portStr[10];
            int l = WSNPRINTF(portStr, sizeof(portStr), "%d\n", (int)port);
            WFWRITE(NULL, portStr, MIN((size_t)l, sizeof(portStr)), 1, f);
            WFCLOSE(NULL, f);
        }
    #endif
    }

#ifdef ECHOSERVER_DROP_PRIVS
    /* After the listener and the keys, before any peer is served. */
    if (dropUser == NULL && allowFwd && geteuid() == 0) {
        dropUser = "nobody";
        fprintf(stderr, "Warning: running as nobody for -F; -u picks the "
                "user.\n");
    #ifdef WOLFSSH_SHELL
        fprintf(stderr, "Warning: shells run as nobody too; a login whose "
                "home has mode 0700 gets no shell.\n");
    #endif
    }
    if (dropUser != NULL && DropPrivileges(dropUser) != 0) {
        WCLOSESOCKET(listenFd);
        ES_ERROR("Couldn't run as user %s.\n", dropUser);
    }
#endif

    SignalTcpReady(serverArgs->signal, port);

    do {
        WS_SOCKET_T      clientFd = WOLFSSH_SOCKET_INVALID;
    #ifdef WOLFSSL_NUCLEUS
        struct addr_struct clientAddr;
    #else
        SOCKADDR_IN_T clientAddr;
        socklen_t     clientAddrSz = sizeof(clientAddr);
    #endif
        WOLFSSH*      ssh;
        thread_ctx_t* threadCtx;

        threadCtx = (thread_ctx_t*)WMALLOC(sizeof(thread_ctx_t),
                NULL, 0);
        if (threadCtx == NULL) {
            ES_ERROR("Couldn't allocate thread context data.\n");
        }
        WMEMSET(threadCtx, 0, sizeof *threadCtx);

        ssh = wolfSSH_new(ctx);
        if (ssh == NULL) {
            WFREE(threadCtx, NULL, 0);
            ES_ERROR("Couldn't allocate SSH data.\n");
        }

    #ifdef WOLFSSH_STATIC_MEMORY
        wolfSSH_MemoryConnPrintStats(heap);
    #endif
        wolfSSH_SetUserAuthCtx(ssh, &pwMapList);
        wolfSSH_SetKeyingCompletionCbCtx(ssh, (void*)ssh);
        wolfSSH_SetChannelReqCtx(ssh, (void*)threadCtx);

        /* Use the session object for its own highwater callback ctx */
        if (defaultHighwater > 0) {
            wolfSSH_SetHighwaterCtx(ssh, (void*)ssh);
            wolfSSH_SetHighwater(ssh, defaultHighwater);
        }

        if (useCustomHighWaterCb) {
            if (defaultHighwater == EXAMPLE_HIGHWATER_MARK) {
                defaultHighwater = 2000; /* lower the highwater mark to hit the
                                          * callback sooner */
            }
            printf("Registering highwater callback that returns want write\n");
            wolfSSH_SetHighwaterCb(ctx, defaultHighwater, my_highwaterCb);
            wolfSSH_SetHighwaterCtx(ssh, (void*)ssh);
            wolfSSH_SetHighwater(ssh, defaultHighwater);
        }

    #ifdef WOLFSSH_SFTP
        if (SetDefaultSftpPath(ssh, defaultSftpPath, confineSftpPath) != 0) {
            wolfSSH_free(ssh);
            WFREE(threadCtx, NULL, 0);
            ES_ERROR("Couldn't store default sftp path.\n");
        }
    #endif

    #ifdef WOLFSSL_NUCLEUS
        {
            byte   ipaddr[MAX_ADDRESS_SIZE];
            char   buf[16];
            short  addrLength;
            struct sockaddr_struct sock;

            addrLength = sizeof(struct sockaddr_struct);

            /* Get the local IP address for the socket.
             * 0.0.0.0 if ip adder any */
            if (NU_Get_Sock_Name(listenFd, &sock, &addrLength) != NU_SUCCESS) {
                wolfSSH_free(ssh);
                WFREE(threadCtx, NULL, 0);
                ES_ERROR("Couldn't find network.\r\n");
            }

            WMEMCPY(ipaddr, &sock.ip_num, MAX_ADDRESS_SIZE);
            NU_Inet_NTOP(NU_FAMILY_IP, &ipaddr[0], buf, 16);
            fprintf(stdout, "Listening on %s:%d\r\n", buf, port);
        }
    #endif

    #ifdef WOLFSSL_NUCLEUS
        clientFd = NU_Accept(listenFd, &clientAddr, 0);
    #else
        clientFd = accept(listenFd, (struct sockaddr*)&clientAddr,
                                                         &clientAddrSz);
    #endif
        if (clientFd == -1) {
            wolfSSH_free(ssh);
            WFREE(threadCtx, NULL, 0);
            ES_ERROR("tcp accept failed\n");
        }

        if (nonBlock)
            tcp_set_nonblocking(&clientFd);

        wolfSSH_set_fd(ssh, (int)clientFd);
        threadCtx->fd = clientFd;

#if defined(WOLFSSL_PTHREADS) && defined(WOLFSSL_TEST_GLOBAL_REQ)
        threadCtx->ctx = ctx;
#endif
        threadCtx->ssh = ssh;
        threadCtx->tid = threadCount++;
        threadCtx->nonBlock = nonBlock;
        threadCtx->echo = echo;
        threadCtx->shellCtx.privateData = NULL;
        threadCtx->shellCtx.listenFd = -1;
        threadCtx->shellCtx.appFd = -1;
        threadCtx->shellCtx.state = APP_STATE_INIT;
#ifdef WOLFSSH_SHELL
        threadCtx->shellPid = -1;
#endif
#ifdef WOLFSSH_AGENT
        threadCtx->agentCtx.privateData = &threadCtx->agentCbCtx;
        threadCtx->agentCtx.listenFd = -1;
        threadCtx->agentCtx.appFd = -1;
        threadCtx->agentCtx.state = APP_STATE_INIT;
        wolfSSH_set_agent_cb_ctx(ssh, &threadCtx->agentCtx);
#endif
#ifdef WOLFSSH_FWD
        threadCtx->fwdCtx.privateData = &threadCtx->fwdCbCtx;
        threadCtx->fwdCtx.listenFd = -1;
        threadCtx->fwdCtx.appFd = -1;
        threadCtx->fwdCtx.state = APP_STATE_INIT;
        wolfSSH_SetFwdCbCtx(ssh, &threadCtx->fwdCtx);
#endif
        server_worker(threadCtx);

    } while (multipleConnections && !quit);

    if (listenFd != WOLFSSH_SOCKET_INVALID) {
        WCLOSESOCKET(listenFd);
    }
#ifdef WOLFSSH_KEYBOARD_INTERACTIVE
    if (kbAuthData.promptCount > 0) {
        WFREE(kbAuthData.promptLengths, NULL, 0);
        WFREE(kbAuthData.prompts, NULL, 0);
        WFREE(kbAuthData.promptEcho, NULL, 0);
    }
#endif
    wc_FreeMutex(&doneLock);
    PwMapListDelete(&pwMapList);
    wolfSSH_CTX_free(ctx);
#ifdef WOLFSSH_TPM
    EchoserverCleanupTpmHostKey();
#endif
#ifdef WOLFSSH_STATIC_MEMORY
    wolfSSH_MemoryPrintStats(heap);
#endif

    if (wolfSSH_Cleanup() != WS_SUCCESS) {
        fprintf(stderr, "Couldn't clean up wolfSSH.\n");
        serverArgs->return_code = EXIT_FAILURE;
    }
#if !defined(WOLFSSH_NO_ECC) && defined(FP_ECC) && defined(HAVE_THREAD_LS)
    wc_ecc_fp_free();  /* free per thread cache */
#endif

    (void)defaultSftpPath;
    (void)confineSftpPath;
    WOLFSSL_RETURN_FROM_THREAD(0);

echoserverFail:
    if (serverArgs->return_code == EXIT_SUCCESS)
        serverArgs->return_code = EXIT_FAILURE;
    /* a harness still waiting on startup gets port 0 instead of hanging */
    if (serverArgs->signal != NULL && !serverArgs->signal->ready) {
        SignalTcpReady(serverArgs->signal, 0);
    }
    if (listenFd != WOLFSSH_SOCKET_INVALID) {
        WCLOSESOCKET(listenFd);
    }
#ifndef NO_FILESYSTEM
    StrListFree(sshPubKeyList);
    StrListFree(pemPubKeyList);
    StrListFree(derPubKeyList);
#endif
    StrListFree(passwdList);
#ifdef WOLFSSH_KEYBOARD_INTERACTIVE
    StrListFree(keyboardList);
    if (kbAuthData.promptLengths != NULL)
        WFREE(kbAuthData.promptLengths, NULL, 0);
    if (kbAuthData.prompts != NULL)
        WFREE(kbAuthData.prompts, NULL, 0);
    if (kbAuthData.promptEcho != NULL)
        WFREE(kbAuthData.promptEcho, NULL, 0);
#endif
    if (doneLockInit)
        wc_FreeMutex(&doneLock);
    PwMapListDelete(&pwMapList);
    wolfSSH_CTX_free(ctx);
#ifdef WOLFSSH_TPM
    EchoserverCleanupTpmHostKey();
#endif
    if (sshInit)
        (void)wolfSSH_Cleanup();
#if !defined(WOLFSSH_NO_ECC) && defined(FP_ECC) && defined(HAVE_THREAD_LS)
    wc_ecc_fp_free();
#endif
    (void)defaultSftpPath;
    (void)confineSftpPath;
    WOLFSSL_RETURN_FROM_THREAD(0);
}

#endif /* NO_WOLFSSH_SERVER */


int wolfSSH_Echoserver(int argc, char** argv)
{
    func_args args;

    WMEMSET(&args, 0, sizeof(args));
    args.argc = argc;
    args.argv = argv;

    WSTARTTCP();


    #ifdef DEBUG_WOLFSSL
        wolfSSL_Debugging_ON();
    #endif
    #ifdef DEBUG_WOLFSSH
        wolfSSH_Debugging_ON();
    #endif

#if !defined(WOLFSSL_NUCLEUS) && !defined(INTEGRITY) && !defined(__INTEGRITY)
    /* EchoserverUsingCertStore() lives in the NO_WOLFSSH_SERVER block above. */
    #if defined(WOLFSSH_WINDOWS_CERT_STORE) && !defined(NO_WOLFSSH_SERVER)
    /* With a Windows cert store host key no file based keys are needed, so
     * skip the root directory search for ./keys/server-key-rsa.pem. */
    if (!EchoserverUsingCertStore(argc, argv))
    #endif
    {
        ChangeToWolfSshRoot();
    }
#endif
#ifndef NO_WOLFSSH_SERVER
    echoserver_test(&args);
#else
    printf("wolfSSH compiled without server support\n");
#endif

    wolfSSH_Cleanup();

    return args.return_code;
}


#ifndef NO_MAIN_DRIVER

    int main(int argc, char** argv)
    {
        return wolfSSH_Echoserver(argc, argv);
    }

    int myoptind = 0;
    char* myoptarg = NULL;

#endif /* NO_MAIN_DRIVER */

#ifdef WOLFSSL_NUCLEUS

    #define WS_TASK_SIZE 200000
    #define WS_TASK_PRIORITY 31
    static  NU_TASK serverTask;

    /* expecting void return on main function */
    static VOID main_nucleus(UNSIGNED argc, VOID* argv)
    {
        main((int)argc, (char**)argv);
    }


    /* using port 8080 because it was an open port on QEMU */
    VOID Application_Initialize (NU_MEMORY_POOL* memPool,
                                 NU_MEMORY_POOL* uncachedPool)
    {
        void* pt;
        int   ret;

        UNUSED_PARAMETER(uncachedPool);

        ret = NU_Allocate_Memory(memPool, &pt, WS_TASK_SIZE, NU_NO_SUSPEND);
        if (ret == NU_SUCCESS) {
            ret = NU_Create_Task(&serverTask, "wolfSSH Server", main_nucleus, 0,
                    NU_NULL, pt, WS_TASK_SIZE, WS_TASK_PRIORITY, 0,
                    NU_PREEMPT, NU_START);
            if (ret != NU_SUCCESS) {
                NU_Deallocate_Memory(pt);
            }
        }
    }
#endif /* WOLFSSL_NUCLEUS */
