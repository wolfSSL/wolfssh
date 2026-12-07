/* client.c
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

#define WOLFSSH_TEST_CLIENT

#ifdef WOLFSSL_USER_SETTINGS
    #include <wolfssl/wolfcrypt/settings.h>
#else
    #include <wolfssl/options.h>
#endif

#include <wolfssh/ssh.h>
#include <wolfssh/internal.h>
#include <wolfssh/test.h>
#ifdef WOLFSSH_AGENT
    #include <wolfssh/agent.h>
#endif
#include <wolfssl/wolfcrypt/ecc.h>
#include <wolfssl/wolfcrypt/memory.h>
#include "examples/client/client.h"
#include "examples/client/common.h"
#if !defined(USE_WINDOWS_API) && !defined(MICROCHIP_PIC32) && \
    defined(WOLFSSH_TERM) && !defined(NO_FILESYSTEM)
    #include <termios.h>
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
        #include <pwd.h>
    #endif
#endif /* WOLFSSH_SHELL */

#ifdef WOLFSSH_AGENT
    #include <errno.h>
    #include <stddef.h>
    #include <sys/socket.h>
    #include <sys/un.h>
#endif /* WOLFSSH_AGENT */

#ifdef HAVE_SYS_SELECT_H
    #include <sys/select.h>
#endif

#ifdef WOLFSSH_CERTS
    #include <wolfssl/wolfcrypt/asn.h>
#endif

#ifdef WOLFSSH_TPM
    #include <wolftpm/tpm2_wrap.h>
    #include <hal/tpm_io.h>
#endif /* WOLFSSH_TPM */

#ifndef NO_WOLFSSH_CLIENT

static const char testString[] = "Hello, wolfSSH!";


static void ShowUsage(void)
{
    printf("client %s linked with wolfSSL %s\n", LIBWOLFSSH_VERSION_STRING,
        LIBWOLFSSL_VERSION_STRING);
    printf(" -?            display this help and exit\n");
    printf(" -h <host>     host to connect to, default %s\n", wolfSshIp);
    printf(" -p <num>      port to connect on, default %d\n", wolfSshPort);
    printf(" -u <username> username to authenticate as (REQUIRED)\n");
    printf(" -P <password> password for username, prompted if omitted\n");
#ifdef WOLFSSH_TPM
    printf(" -K <password> TPM key authentication password\n");
#endif
    printf(" -i <filename> filename for the user's private key\n");
    printf(" -j <filename> filename for the user's public key\n");
    printf(" -x            exit after successful connection without doing\n"
           "               read/write\n");
#ifdef WOLFSSH_TEST_BLOCK
    printf(" -N            non-blocking sockets, required when compiled with\n"
           "               WOLFSSH_TEST_BLOCK\n");
#else
    printf(" -N            use non-blocking sockets\n");
#endif
#ifdef WOLFSSH_TERM
    printf(" -t            use pseudo terminal\n");
#endif
#if !defined(SINGLE_THREADED) && !defined(WOLFSSL_NUCLEUS)
    printf(" -c <command>  executes remote command and pipe stdin/stdout\n");
#ifdef USE_WINDOWS_API
    printf(" -R            raw untranslated output\n");
#endif
#endif
#ifdef WOLFSSH_AGENT
    printf(" -a            Attempt to use SSH-AGENT\n");
#endif
#ifdef WOLFSSH_CERTS
    printf(" -J <filename> filename for DER certificate to use\n");
    printf("               Certificate example : client -u orange \\\n");
    printf("               -J orange-cert.der -i orange-key.der\n");
    printf(" -A <filename> filename for DER CA certificate to verify host\n");
    printf(" -X            accept a host certificate for another host\n");
#endif
    printf(" -Y            accept any host key, insecure; otherwise it must "
           "be in\n"
           "               ~/.ssh/known_hosts\n");
    printf(" -E            List all possible algos\n");
    printf(" -k            set the list of key algos\n");
    printf(" -C            set the list of encrypt algos\n");
    printf(" -q            turn off debugging output\n");
}


static const char* pubKeyName = NULL;
#ifdef WOLFSSH_CERTS
    static const char* certName = NULL;
#endif
static const char* caCert   = NULL;


static int NonBlockSSH_connect(WOLFSSH* ssh)
{
    int ret;
    int error;
    SOCKET_T sockfd;

    ret = wolfSSH_connect(ssh);
    error = wolfSSH_get_error(ssh);
    sockfd = (SOCKET_T)wolfSSH_get_fd(ssh);

    while (ret != WS_SUCCESS &&
            (error == WS_WANT_READ || error == WS_WANT_WRITE))
    {
        if (error == WS_WANT_READ)
            printf("... client would read block\n");
        else if (error == WS_WANT_WRITE)
            printf("... client would write block\n");

        /* tcp_select only throttles the loop, always retry. On want write
         * there may be pending data to send, and on want read a test case
         * may have forced the want read with no more data coming in. */
        (void)tcp_select(sockfd, 1);

        ret = wolfSSH_connect(ssh);
        error = wolfSSH_get_error(ssh);
    }

    return ret;
}

#if !defined(SINGLE_THREADED) && !defined(WOLFSSL_NUCLEUS) && \
    defined(WOLFSSH_TERM) && !defined(NO_FILESYSTEM)

typedef struct thread_args {
    WOLFSSH* ssh;
    wolfSSL_Mutex lock;
    byte rawMode;
    volatile byte quit; /* set by the main thread, read by the workers */
} thread_args;

#ifdef _POSIX_THREADS
    #define THREAD_RET void*
    #define THREAD_RET_SUCCESS NULL
#elif defined(_MSC_VER)
    #define THREAD_RET DWORD WINAPI
    #define THREAD_RET_SUCCESS 0
#else
    #define THREAD_RET int
    #define THREAD_RET_SUCCESS 0
#endif


#ifdef WOLFSSH_TERM
static int sendCurrentWindowSize(thread_args* args)
{
    int ret;
    word32 col = 80, row = 24, xpix = 0, ypix = 0;

    wc_LockMutex(&args->lock);
#if defined(_MSC_VER)
    {
        CONSOLE_SCREEN_BUFFER_INFO cs;

        if (GetConsoleScreenBufferInfo(GetStdHandle(STD_OUTPUT_HANDLE), &cs) != 0) {
            col = cs.srWindow.Right - cs.srWindow.Left + 1;
            row = cs.srWindow.Bottom - cs.srWindow.Top + 1;
        }
    }
#else
    {
        struct winsize windowSize = { 0,0,0,0 };

        ioctl(STDOUT_FILENO, TIOCGWINSZ, &windowSize);
        col = windowSize.ws_col;
        row = windowSize.ws_row;
        xpix = windowSize.ws_xpixel;
        ypix = windowSize.ws_ypixel;
    }
#endif
    ret = wolfSSH_ChangeTerminalSize(args->ssh, col, row, xpix, ypix);
    wc_UnLockMutex(&args->lock);

    return ret;
}
#endif


#ifdef WOLFSSH_TERM
#ifndef _MSC_VER

#include <errno.h>
#include <fcntl.h>
#include <semaphore.h>
#include <stdio.h>
#include <unistd.h>

typedef struct {
    sem_t* s;
    char name[32];
} WOLFSSH_SEMAPHORE;

static inline
int wolfSSH_SEMAPHORE_Init(WOLFSSH_SEMAPHORE* s, unsigned int n)
{
    if (s != NULL) {
        snprintf(s->name, sizeof(s->name), "/wolfssh_winch_%d", (int)getpid());
        s->s = sem_open(s->name, O_CREAT | O_EXCL | O_RDWR, 0600, n);
        if (s->s == SEM_FAILED && errno == EEXIST) {
            /* named semaphore already exists, unlink the name and
             * try to open it one more time. */
            if (sem_unlink(s->name) == 0) {
                s->s = sem_open(s->name, O_CREAT | O_RDWR, 0600, n);
            }
        }
    }
    return (s != NULL && s->s != SEM_FAILED);
}

static inline
void wolfSSH_SEMAPHORE_Release(WOLFSSH_SEMAPHORE* s)
{
    if (s != NULL && s->s != NULL && s->s != SEM_FAILED) {
        sem_close(s->s);
        sem_unlink(s->name);
        s->s = NULL;
    }
}

static inline
int wolfSSH_SEMAPHORE_Wait(WOLFSSH_SEMAPHORE* s)
{
    int ret = -1;
    if (s != NULL && s->s != NULL && s->s != SEM_FAILED) {
        do {
            ret = sem_wait(s->s);
        } while (ret == -1 && errno == EINTR);
    }
    return (ret == 0);
}

static inline
void wolfSSH_SEMAPHORE_Post(WOLFSSH_SEMAPHORE* s)
{
    if (s != NULL && s->s != NULL && s->s != SEM_FAILED) {
        sem_post(s->s);
    }
}

static WOLFSSH_SEMAPHORE windowSem;

/* capture window change signals */
static void WindowChangeSignal(int sig)
{
    wolfSSH_SEMAPHORE_Post(&windowSem);
    (void)sig;
}

/* thread for handling window size adjustments */
static THREAD_RET windowMonitor(void* in)
{
    thread_args* args;
    int ret;

    args = (thread_args*)in;
    do {
        if (!wolfSSH_SEMAPHORE_Wait(&windowSem)) {
            break;
        }
        if (args->quit) {
            break;
        }
        ret = sendCurrentWindowSize(args);
        (void)ret;
    } while (1);

    return THREAD_RET_SUCCESS;
}
#else /* _MSC_VER */
/* no SIGWINCH on Windows, poll current terminal size */
static word32 prevCol, prevRow;

static int windowMonitor(thread_args* args)
{
    word32 row, col;
    int ret = WS_SUCCESS;
    CONSOLE_SCREEN_BUFFER_INFO cs;

    if (GetConsoleScreenBufferInfo(GetStdHandle(STD_OUTPUT_HANDLE), &cs) != 0) {
        col = cs.srWindow.Right - cs.srWindow.Left + 1;
        row = cs.srWindow.Bottom - cs.srWindow.Top + 1;

        if (prevCol != col || prevRow != row) {
            prevCol = col;
            prevRow = row;

            wc_LockMutex(&args->lock);
            ret = wolfSSH_ChangeTerminalSize(args->ssh, col, row, 0, 0);
            wc_UnLockMutex(&args->lock);
        }
    }

    return ret;
}
#endif /* _MSC_VER */
#endif /* WOLFSSH_TERM */


/* Seconds to keep resending stdin the socket was not ready to take. */
#define SEND_RETRY_TIMEOUT 10

#define INPUT_BUF_SZ 256

#ifdef _POSIX_THREADS
/* The main thread cancels readInput() inside its read(). */
static void WipeInput(void* buf)
{
    wc_ForceZero(buf, INPUT_BUF_SZ);
}
#endif


static void readInputLoop(thread_args* args, byte* buf, int bufSz)
{
    int ret = 0;
    int err = 0;
    word32 sz = 0;
    word32 off = 0;
    time_t deadline = 0;
#ifdef USE_WINDOWS_API
    HANDLE stdinHandle = GetStdHandle(STD_INPUT_HANDLE);
#endif

    while (ret >= 0 && !args->quit) {
        WMEMSET(buf, 0, bufSz);
    #ifdef USE_WINDOWS_API
        /* Using A version to avoid potential 2 byte chars */
        ret = ReadConsoleA(stdinHandle, (void*)buf, bufSz - 1, (DWORD*)&sz,
                NULL);
        (void)windowMonitor(args);
    #else
        ret = (int)read(STDIN_FILENO, buf, bufSz -1);
        sz  = (word32)ret;
    #endif
        if (args->quit) {
            /* The session is over and the read was broken to end this
             * thread. */
            break;
        }
        if (ret <= 0) {
            fprintf(stderr, "Error reading stdin\n");
            break;
        }
        /* A send takes only what the peer's window and packet size allow
         * and says how much. Send again from there until all of buf is
         * taken. */
        off = 0;
        deadline = 0;
        do {
            /* lock SSH structure access */
            wc_LockMutex(&args->lock);
            ret = wolfSSH_stream_send(args->ssh, buf + off, sz - off);
            err = (ret == WS_FATAL_ERROR) ?
                wolfSSH_get_error(args->ssh) : ret;
            wc_UnLockMutex(&args->lock);
            if (ret > 0) {
                off += (word32)ret;
                deadline = 0;
            }
            else {
                /* A rekey or a full window restarts the wait on the
                 * socket. */
                if (err == WS_REKEYING || err == WS_WINDOW_FULL) {
                    deadline = 0;
                }
                else if (err == WS_WANT_WRITE && deadline == 0) {
                    deadline = WTIME(NULL) + SEND_RETRY_TIMEOUT;
                }
                else if (err != WS_WANT_WRITE) {
                    break;
                }
                /* give readPeer() the lock to finish the rekey or take the
                 * peer's window adjust, or let the socket drain, then send
                 * again */
            #ifdef USE_WINDOWS_API
                Sleep(1);
            #else
                usleep(1000);
            #endif
            }
        } while (off < sz && !args->quit &&
                (err != WS_WANT_WRITE || WTIME(NULL) < deadline));
        if (ret <= 0) {
            if (!args->quit) {
                fprintf(stderr, "Couldn't send data\n");
            }
            break;
        }
    }
}


/* glibc builds pthread_cleanup_push() on setjmp, so the loop and its locals
 * stay out of this function. */
static THREAD_RET readInput(void* in)
{
    byte buf[INPUT_BUF_SZ];

    /* What was typed into the session, maybe a password, is still in buf. */
#ifdef _POSIX_THREADS
    pthread_cleanup_push(WipeInput, buf);
    readInputLoop((thread_args*)in, buf, sizeof(buf));
    pthread_cleanup_pop(1);
#else
    readInputLoop((thread_args*)in, buf, sizeof(buf));
    wc_ForceZero(buf, sizeof(buf));
#endif
#if !defined(WOLFSSH_NO_ECC) && defined(FP_ECC) && defined(HAVE_THREAD_LS)
    wc_ecc_fp_free();  /* free per thread cache */
#endif
    return THREAD_RET_SUCCESS;
}

#ifdef WOLFSSH_AGENT
/* Statuses that say the relay still owes a reply rather than failing. */
static int AgentRelayHeld(int code, int* wantsWrite)
{
    *wantsWrite = (code == WS_WANT_WRITE);
    return code == WS_WANT_WRITE || code == WS_WINDOW_FULL
        || code == WS_REKEYING;
}


#endif


/* Write all of buf to the output, since one write may take only a prefix
 * of it. Returns 0, or -1 when a write fails or takes nothing. */
#ifdef USE_WINDOWS_API
static int WriteAll(HANDLE out, const byte* buf, DWORD sz)
{
    DWORD off = 0;
    DWORD cnt = 0;

    while (off < sz) {
        if (WriteFile(out, buf + off, sz - off, &cnt, NULL) == FALSE
                || cnt == 0) {
            return -1;
        }
        off += cnt;
    }

    return 0;
}
#else
static int WriteAll(int out, const byte* buf, word32 sz)
{
    word32 off = 0;
    int cnt;

    while (off < sz) {
        cnt = (int)write(out, buf + off, sz - off);
        if (cnt > 0) {
            off += (word32)cnt;
        }
        else if (cnt < 0 && errno == EINTR) {
            continue;
        }
        else {
            return -1;
        }
    }

    return 0;
}
#endif /* USE_WINDOWS_API */


static THREAD_RET readPeer(void* in)
{
    byte buf[256];
    int  bufSz = sizeof(buf);
    thread_args* args = (thread_args*)in;
    int ret = 0;
    int fd = (int)wolfSSH_get_fd(args->ssh);
    int  bytes;
#ifdef USE_WINDOWS_API
    HANDLE stdoutHandle = GetStdHandle(STD_OUTPUT_HANDLE);
    HANDLE stderrHandle = GetStdHandle(STD_ERROR_HANDLE);
#endif
    fd_set readSet;
    fd_set writeSet;
    fd_set errSet;
#ifdef WOLFSSH_AGENT
    struct timeval timeout;
    word32 agentChannel = 0;
    int agentOwed = 0;
    int agentWantsWrite = 0;
#endif

#ifdef USE_WINDOWS_API
    if (args->rawMode == 0) {
        DWORD wrd;

        /* get console mode will fail on handles that are not a console,
         * i.e. if the stdout is being redirected to a file */
        if (GetConsoleMode(stdoutHandle, &wrd) != FALSE) {
            /* depend on the terminal to process VT characters */
            #ifndef _WIN32_WINNT_WIN10
                /* support for virtual terminal processing was introduced in windows 10 */
                #define _WIN32_WINNT_WIN10 0x0A00
            #endif
            #if defined(WINVER) && (WINVER >= _WIN32_WINNT_WIN10)
                wrd |= (ENABLE_VIRTUAL_TERMINAL_PROCESSING | ENABLE_PROCESSED_OUTPUT);
            #endif
            if (SetConsoleMode(stdoutHandle, wrd) == FALSE) {
                err_sys("Unable to set console mode");
            }
        }
    }
#endif

    while (ret >= 0) {
    #ifdef USE_WINDOWS_API
        (void)windowMonitor(args);
    #endif

        /* select() clears the sets, re-arm them every pass. */
        FD_ZERO(&readSet);
        FD_ZERO(&writeSet);
        FD_ZERO(&errSet);
        FD_SET(fd, &readSet);
        FD_SET(fd, &errSet);

#ifdef WOLFSSH_AGENT
        /* Only a reply the transport is holding waits on a writable socket.
         * One held by the peer's window or a rekey waits on the timeout. */
        if (agentWantsWrite)
            FD_SET(fd, &writeSet);

        /* Time out so an owed reply is retried on a silent peer. Without one
         * the wait stays event driven. */
        timeout.tv_sec = 1;
        timeout.tv_usec = 0;
        bytes = select(fd + 1, &readSet, &writeSet, &errSet,
                agentOwed ? &timeout : NULL);
#else
        bytes = select(fd + 1, &readSet, &writeSet, &errSet, NULL);
#endif
        if (bytes < 0) {
        #ifdef USE_WINDOWS_API
            if (WSAGetLastError() == WSAEINTR)
                continue;
            fprintf(stderr, "select on peer socket failed, error %d\n",
                    WSAGetLastError());
        #else
            if (errno == EINTR)
                continue;
            perror("select on peer socket failed ");
        #endif
            break;
        }
        wc_LockMutex(&args->lock);
#ifdef WOLFSSH_AGENT
        /* Retry the owed reply on any wake */
        if (agentOwed) {
            int relayRet = wolfSSH_AGENT_RelayChannel(args->ssh, agentChannel);

            agentOwed = AgentRelayHeld(relayRet, &agentWantsWrite);
            if (relayRet < 0 && !agentOwed) {
                wc_UnLockMutex(&args->lock);
                break;
            }
        }
#endif
        while (bytes > 0 && (FD_ISSET(fd, &readSet) || FD_ISSET(fd, &errSet))) {
            /* there is something to read off the wire */
            WMEMSET(buf, 0, bufSz);
            ret = wolfSSH_stream_read(args->ssh, buf, bufSz - 1);
            if (ret == WS_EXTDATA) { /* handle extended data */
                do {
                    WMEMSET(buf, 0, bufSz);
                    ret = wolfSSH_extended_data_read(args->ssh, buf, bufSz - 1);
                    if (ret < 0)
                        err_sys("Extended data read failed.");
                #ifdef USE_WINDOWS_API
                    if (WriteAll(stderrHandle, buf, (DWORD)ret) < 0) {
                        fprintf(stderr, "Issue with stderr write\n");
                    }
                #else
                    if (WriteAll(STDERR_FILENO, buf, (word32)ret) < 0) {
                        perror("Issue with stderr write ");
                    }
                #endif
                } while (ret > 0);
            }
            else if (ret <= 0) {
                if (ret == WS_FATAL_ERROR) {
                    ret = wolfSSH_get_error(args->ssh);
                    if (ret == WS_WANT_READ) {
                        /* If WANT_READ, not an error. */
                        ret = WS_SUCCESS;
                    }
                    #ifdef WOLFSSH_AGENT
                    else if (ret == WS_CHAN_RXD) {
                        word32 channel = 0;

                        if (wolfSSH_GetLastRxId(args->ssh, &channel)
                                == WS_SUCCESS) {
                            ret = wolfSSH_AGENT_RelayChannel(args->ssh,
                                    channel);
                            agentChannel = channel;
                            agentOwed = AgentRelayHeld(ret, &agentWantsWrite);
                        }
                        else {
                            ret = WS_FATAL_ERROR;
                            agentOwed = 0;
                        }
                        if (ret < 0 && !agentOwed) {
                            /* Leave the read loop; the channel is no
                             * longer safe to send on. */
                            break;
                        }
                        /* Back to select(), which is where the owed reply
                         * is retried. A held status is not an error, so
                         * keep the outer loop alive. */
                        if (agentOwed) {
                            ret = WS_SUCCESS;
                            bytes = 0;
                        }
                        continue;
                    }
                    #endif /* WOLFSSH_AGENT */
                    else if (ret == WS_REKEYING) {
                        /* Drive the key exchange. A read keeps answering
                         * WS_REKEYING while it runs, so a transport failure
                         * shows up only here; end the session on it. */
                        ret = wolfSSH_worker(args->ssh, NULL);
                        if (ret == WS_FATAL_ERROR) {
                            ret = wolfSSH_get_error(args->ssh);
                        }
                        if (ret == WS_SUCCESS || ret == WS_WANT_READ
                                || ret == WS_WANT_WRITE || ret == WS_REKEYING
                                || ret == WS_CHAN_RXD || ret == WS_EXTDATA
                                || ret == WS_EOF || ret == WS_CHANNEL_CLOSED) {
                            ret = 0;
                        }
                    }
                }
                else if (ret != WS_EOF) {
                    if (ret == 0) {
                        bytes = 0;
                        continue;
                    }
                    err_sys("Stream read failed.");
                }
            }
            else {
            #ifdef USE_WINDOWS_API
                if (WriteAll(stdoutHandle, buf, (DWORD)ret) < 0) {
                    err_sys("Failed to write to stdout handle");
                }
            #else
                if (WriteAll(STDOUT_FILENO, buf, (word32)ret) < 0) {
                    perror("write to stdout error ");
                }
            #endif
                WFFLUSH(stdout);
            }
            if (wolfSSH_stream_peek(args->ssh, buf, bufSz) <= 0) {
                bytes = 0; /* read it all */
            }
        }
        wc_UnLockMutex(&args->lock);
    }
    /* The last of the session's output is still in buf. */
    wc_ForceZero(buf, sizeof(buf));
#if !defined(WOLFSSH_NO_ECC) && defined(FP_ECC) && defined(HAVE_THREAD_LS)
    wc_ecc_fp_free();  /* free per thread cache */
#endif

    return THREAD_RET_SUCCESS;
}
#endif /* !SINGLE_THREADED && !WOLFSSL_NUCLEUS */



#if defined(WOLFSSL_PTHREADS) && defined(WOLFSSL_TEST_GLOBAL_REQ)

static int callbackGlobalReq(WOLFSSH *ssh, void *buf, word32 sz, int reply, void *ctx)
{
    char reqStr[] = "SampleRequest";

    if ((WOLFSSH *)ssh != *(WOLFSSH **)ctx)
    {
        printf("ssh(%x) != ctx(%x)\n", (unsigned int)ssh, (unsigned int)*(WOLFSSH **)ctx);
        return WS_FATAL_ERROR;
    }

    if (strlen(reqStr) == sz && (strncmp((char *)buf, reqStr, sz) == 0)
        && reply == 1){
        printf("Global Request\n");
        return WS_SUCCESS;
    } else {
        return WS_FATAL_ERROR;
    }

}
#endif


#ifdef WOLFSSH_AGENT
typedef struct WS_AgentCbActionCtx {
    struct sockaddr_un name;
    int fd;
    int state;
} WS_AgentCbActionCtx;

static const char EnvNameAuthPort[] = "SSH_AUTH_SOCK";

static int wolfSSH_AGENT_DefaultActions(WS_AgentCbAction action, void* vCtx)
{
    WS_AgentCbActionCtx* ctx = (WS_AgentCbActionCtx*)vCtx;
    int ret = WS_AGENT_SUCCESS;

    if (action == WOLFSSH_AGENT_LOCAL_SETUP) {
        const char* sockName;
        struct sockaddr_un* name = &ctx->name;
        size_t size;
        int err;

        sockName = getenv(EnvNameAuthPort);
        if (sockName == NULL)
            ret = WS_AGENT_NOT_AVAILABLE;

        if (ret == WS_AGENT_SUCCESS) {
            WMEMSET(name, 0, sizeof(struct sockaddr_un));
            name->sun_family = AF_LOCAL;
            strncpy(name->sun_path, sockName, sizeof(name->sun_path) - 1);
            name->sun_path[sizeof(name->sun_path) - 1] = '\0';
            size = strlen(sockName) +
                    offsetof(struct sockaddr_un, sun_path);

            ctx->fd = socket(AF_UNIX, SOCK_STREAM, 0);
            if (ctx->fd == -1) {
                ret = WS_AGENT_SETUP_E;
                err = errno;
                fprintf(stderr, "socket() = %d\n", err);
            }
        }

        if (ret == WS_AGENT_SUCCESS) {
            ret = connect(ctx->fd,
                    (struct sockaddr *)name, (socklen_t)size);
            if (ret < 0) {
                ret = WS_AGENT_SETUP_E;
                err = errno;
                fprintf(stderr, "connect() = %d", err);
                close(ctx->fd);
                ctx->fd = -1;
            }
        }

        if (ret == WS_AGENT_SUCCESS)
            ctx->state = AGENT_STATE_CONNECTED;
    }
    else if (action == WOLFSSH_AGENT_LOCAL_CLEANUP) {
        int err;

        if (ctx->fd >= 0) {
            err = close(ctx->fd);
            ctx->fd = -1;
            if (err != 0) {
                err = errno;
                fprintf(stderr, "close() = %d", err);
                if (ret == 0)
                    ret = WS_AGENT_SETUP_E;
            }
        }
    }
    else
        ret = WS_AGENT_INVALID_ACTION;

    return ret;
}


static int wolfSSH_AGENT_IO_Cb(WS_AgentIoCbAction action,
        void* buf, word32 bufSz, void* vCtx)
{
    WS_AgentCbActionCtx* ctx = (WS_AgentCbActionCtx*)vCtx;
    int ret = WS_AGENT_INVALID_ACTION;

    if (action == WOLFSSH_AGENT_IO_WRITE) {
        const byte* wBuf = (const byte*)buf;
        ret = (int)write(ctx->fd, wBuf, bufSz);
        if (ret < 0) {
            ret = WS_CBIO_ERR_GENERAL;
        }
    }
    else if (action == WOLFSSH_AGENT_IO_READ) {
        byte* rBuf = (byte*)buf;
        ret = (int)read(ctx->fd, rBuf, bufSz);
        if (ret < 0) {
            ret = WS_CBIO_ERR_GENERAL;
        }
    }

    return ret;
}


#endif /* WOLFSSH_AGENT */


THREAD_RETURN WOLFSSH_THREAD client_test(void* args)
{
    WOLFSSH_CTX* ctx = NULL;
    WOLFSSH* ssh = NULL;
    SOCKET_T sockFd = WOLFSSH_SOCKET_INVALID;
    SOCKADDR_IN_T clientAddr;
    socklen_t clientAddrSz = sizeof(clientAddr);
    char rxBuf[80];
    int ret = 0;
    int error = 0;
    int waitRet = WS_SUCCESS;
    int ch;
    int userEcc = 0;
    word16 port = wolfSshPort;
    char* host = (char*)wolfSshIp;
    ClientHostCtx hostCtx;
    const char* username = NULL;
    const char* password = NULL;
    const char* tpmKeyAuth = NULL;
    const char* cmd      = NULL;
    const char* privKeyName = NULL;
    const char* keyList = NULL;
    const char* cipherList = NULL;
    byte imExit = 0;
    byte listAlgos = 0;
    byte nonBlock = 0;
    byte keepOpen = 0;
#ifdef USE_WINDOWS_API
    byte rawMode = 0;
#endif
#ifdef WOLFSSH_AGENT
    byte useAgent = 0;
    WS_AgentCbActionCtx agentCbCtx;
#endif

    int     argc = ((func_args*)args)->argc;
    char**  argv = ((func_args*)args)->argv;
    ((func_args*)args)->return_code = 0;

    (void)keepOpen;

    ClientAcceptAnyHostKey(0);
    while ((ch = mygetopt(argc, argv, "?ac:C:h:i:j:p:tu:xzNP:RJ:A:XYeEk:qK:")) != -1) {
        switch (ch) {
            case 'h':
                host = myoptarg;
                break;

            case 'z':
            #ifdef WOLFSSH_SHOW_SIZES
                wolfSSH_ShowSizes();
                exit(EXIT_SUCCESS);
            #endif
                break;

            case 'q':
                wolfSSH_Debugging_OFF();
                break;

            case 'e':
                userEcc = 1;
                break;

            case 'p':
                if (myoptarg == NULL) {
                    err_sys("port number cannot be NULL");
                }
                if (ClientParsePort(myoptarg, &port) != WS_SUCCESS) {
                    err_sys("port number must be 1 to 65535");
                }
                break;

            case 'u':
                username = myoptarg;
                break;

            case 'P':
                password = myoptarg;
                break;

            case 'i':
                privKeyName = myoptarg;
                break;

            case 'j':
                pubKeyName = myoptarg;
                break;

        #ifdef WOLFSSH_CERTS
            case 'J':
                certName = myoptarg;
                break;

            case 'A':
                caCert = myoptarg;
                break;

            case 'X':
                ClientIPOverride(1);
                break;
        #endif

            case 'Y':
                ClientAcceptAnyHostKey(1);
                break;

            case 'E':
                listAlgos = 1;
                break;

            case 'x':
                /* exit after successful connection without read/write */
                imExit = 1;
                break;

            case 'N':
                nonBlock = 1;
                break;

            case 'k':
                keyList = myoptarg;
                break;

            case 'C':
                cipherList = myoptarg;
                break;

        #if !defined(SINGLE_THREADED) && !defined(WOLFSSL_NUCLEUS)
            case 'c':
                cmd = myoptarg;
                break;
        #ifdef USE_WINDOWS_API
           case 'R':
                rawMode = 1;
                break;
        #endif /* USE_WINDOWS_API */
        #endif

        #ifdef WOLFSSH_TERM
            case 't':
                keepOpen = 1;
                break;
        #endif

        #ifdef WOLFSSH_AGENT
            case 'a':
                useAgent = 1;
                break;
        #endif

        #ifdef WOLFSSH_TPM
            case 'K':
                tpmKeyAuth = myoptarg;
                break;
        #endif

            case '?':
                ShowUsage();
                exit(EXIT_SUCCESS);

            default:
                ShowUsage();
                exit(MY_EX_USAGE);
        }
    }
    myoptind = 0;      /* reset for test cases */

#ifdef WOLFSSH_TERM
    ClientUnbufferStdin();
#endif

    if (username == NULL)
        err_sys("client requires a username parameter.");

#ifdef SINGLE_THREADED
    if (keepOpen)
        err_sys("Threading needed for terminal session\n");
#endif
#ifndef WOLFSSH_TPM
    #ifdef WOLFSSH_CERTS
    if ((pubKeyName == NULL && certName == NULL) && privKeyName != NULL) {
        err_sys("If setting priv key, need pub key.");
    }
    #else
    if (pubKeyName == NULL && privKeyName != NULL) {
        err_sys("If setting priv key, need pub key.");
    }
    #endif
#endif
#ifdef WOLFSSH_TPM
    if (tpmKeyAuth == NULL) {
        err_sys("You must specify a password for the TPM key");
    }
#endif
#ifdef WOLFSSH_NO_RSA
    userEcc = 1;
#endif

    ret = ClientSetPrivateKey(privKeyName, userEcc, NULL, tpmKeyAuth);
    if (ret != 0) {
        err_sys("Error setting private key");
    }

#ifdef WOLFSSH_CERTS
    /* passed in certificate to use */
    if (certName) {
        ret = ClientUseCert(certName, NULL);
    }
    else
#endif
    /* Without -i the built-in private key is loaded; a NULL name loads its
     * public half. A TPM key fills in its own public key. */
    if (pubKeyName != NULL || privKeyName == NULL) {
        ret = ClientUsePubKey(pubKeyName, userEcc, NULL);
    }
    if (ret != 0) {
        err_sys("Error setting public key");
    }

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    if (ctx == NULL)
        err_sys("Couldn't create wolfSSH client context.");

    if (keyList) {
        if (wolfSSH_CTX_SetAlgoListKey(ctx, keyList) != WS_SUCCESS) {
            err_sys("Error setting key list.\n");
        }
    }
    if (cipherList) {
        if (wolfSSH_CTX_SetAlgoListCipher(ctx, cipherList) != WS_SUCCESS) {
            err_sys("Error setting cipher list.\n");
        }
    }

    if (((func_args*)args)->user_auth == NULL)
        wolfSSH_SetUserAuth(ctx, ClientUserAuth);
    else
        wolfSSH_SetUserAuth(ctx, ((func_args*)args)->user_auth);

#ifdef WOLFSSH_AGENT
    if (useAgent) {
        wolfSSH_CTX_set_agent_cb(ctx,
                wolfSSH_AGENT_DefaultActions, wolfSSH_AGENT_IO_Cb);
        wolfSSH_CTX_AGENT_enable(ctx, 1);
    }
#endif

#ifdef WOLFSSH_CERTS
    ClientLoadCA(ctx, caCert);
#else
    (void)caCert;
#endif /* WOLFSSH_CERTS */

    wolfSSH_CTX_SetPublicKeyCheck(ctx, ClientPublicKeyCheck);

    ssh = wolfSSH_new(ctx);
    if (ssh == NULL)
        err_sys("Couldn't create wolfSSH session.");

#ifdef WOLFSSH_TPM
    if (tpmKeyAuth != NULL)
        ClientSetTpm(ssh);
#endif
#if defined(WOLFSSL_PTHREADS) && defined(WOLFSSL_TEST_GLOBAL_REQ)
    wolfSSH_SetGlobalReq(ctx, callbackGlobalReq);
    wolfSSH_SetGlobalReqCtx(ssh, &ssh); /* dummy ctx */
#endif

    if (password != NULL)
        wolfSSH_SetUserAuthCtx(ssh, (void*)password);

#ifdef WOLFSSH_AGENT
    if (useAgent) {
        WMEMSET(&agentCbCtx, 0, sizeof(agentCbCtx));
        agentCbCtx.fd = -1;
        agentCbCtx.state = AGENT_STATE_INIT;
        wolfSSH_set_agent_cb_ctx(ssh, &agentCbCtx);
    }
#endif
    hostCtx.host = host;
    hostCtx.port = port;
    wolfSSH_SetPublicKeyCheckCtx(ssh, &hostCtx);

    ret = wolfSSH_SetUsername(ssh, username);
    if (ret != WS_SUCCESS)
        err_sys("Couldn't set the username.");

    if (listAlgos) {
        word32 idx = 0;
        const char* current = NULL;

        printf("KEX:\n");
        do {
            current = wolfSSH_QueryKex(&idx);
            if (current) {
                printf("\t%d: %s\n", idx, current);
            }
        } while (current != NULL);
        printf("Set KEX: %s\n\n", wolfSSH_GetAlgoListKex(ssh));

        idx = 0;
        printf("Key:\n");
        do {
            current = wolfSSH_QueryKey(&idx);
            if (current) {
                printf("\t%d: %s\n", idx, current);
            }
        } while (current != NULL);
        printf("Set Key: %s\n", wolfSSH_GetAlgoListKey(ssh));
        /* Separate table from the host key list; both must gate alike. */
        printf("Set Key Accepted: %s\n\n",
                wolfSSH_GetAlgoListKeyAccepted(ssh));

        idx = 0;
        printf("Cipher:\n");
        do {
            current = wolfSSH_QueryCipher(&idx);
            if (current) {
                printf("\t%d: %s\n", idx, current);
            }
        } while (current != NULL);
        printf("Set Cipher: %s\n\n", wolfSSH_GetAlgoListCipher(ssh));

        idx = 0;
        printf("Mac:\n");
        do {
            current = wolfSSH_QueryMac(&idx);
            if (current) {
                printf("\t%d: %s\n", idx, current);
            }
        } while (current != NULL);
        printf("Set Mac: %s\n", wolfSSH_GetAlgoListMac(ssh));

        wolfSSH_free(ssh);
        wolfSSH_CTX_free(ctx);
        WOLFSSL_RETURN_FROM_THREAD(0);
    }

    build_addr(&clientAddr, host, port);
    tcp_socket(&sockFd, ((struct sockaddr_in *)&clientAddr)->sin_family);

    ret = connect(sockFd, (const struct sockaddr *)&clientAddr, clientAddrSz);
    if (ret != 0) {
        ClientFreeBuffers(pubKeyName, privKeyName, NULL);
        wolfSSH_free(ssh);
        wolfSSH_CTX_free(ctx);
        err_sys("Couldn't connect to server.");
    }

    if (nonBlock)
        tcp_set_nonblocking(&sockFd);

    ret = wolfSSH_set_fd(ssh, (int)sockFd);
    if (ret != WS_SUCCESS) {
        ClientFreeBuffers(pubKeyName, privKeyName, NULL);
        wolfSSH_free(ssh);
        wolfSSH_CTX_free(ctx);
        err_sys("Couldn't set the session's socket.");
    }

    if (cmd != NULL) {
        ret = wolfSSH_SetChannelType(ssh, WOLFSSH_SESSION_EXEC,
                            (byte*)cmd, (word32)WSTRLEN((char*)cmd));
        if (ret != WS_SUCCESS) {
            ClientFreeBuffers(pubKeyName, privKeyName, NULL);
            wolfSSH_free(ssh);
            wolfSSH_CTX_free(ctx);
            err_sys("Couldn't set the channel type.");
        }
    }

#ifdef WOLFSSH_TERM
    if (keepOpen) {
        ret = wolfSSH_SetChannelType(ssh, WOLFSSH_SESSION_TERMINAL, NULL, 0);
        if (ret != WS_SUCCESS) {
            ClientFreeBuffers(pubKeyName, privKeyName, NULL);
            wolfSSH_free(ssh);
            wolfSSH_CTX_free(ctx);
            err_sys("Couldn't set the terminal channel type.");
        }
    }
#endif

    if (!nonBlock)
        ret = wolfSSH_connect(ssh);
    else
        ret = NonBlockSSH_connect(ssh);
    ClientClearPassword();
    if (ret != WS_SUCCESS) {
        char errMsg[128];

        WSNPRINTF(errMsg, sizeof(errMsg), "Couldn't connect SSH stream: %s.",
                wolfSSH_ErrorToName(wolfSSH_get_error(ssh)));
        ClientFreeBuffers(pubKeyName, privKeyName, NULL);
        wolfSSH_free(ssh);
        wolfSSH_CTX_free(ctx);
        err_sys(errMsg);
    }

#if !defined(SINGLE_THREADED) && !defined(WOLFSSL_NUCLEUS) && \
    defined(WOLFSSH_TERM) && !defined(NO_FILESYSTEM)
    if (keepOpen) /* set up for pseudo-terminal */
        ClientSetEcho(2);

    if (cmd != NULL || keepOpen == 1) {
    #if defined(_POSIX_THREADS)
        thread_args arg;
        pthread_t   thread[3];

        arg.ssh = ssh;
        arg.quit = 0;
        wc_InitMutex(&arg.lock);
#ifdef WOLFSSH_TERM
        if (!wolfSSH_SEMAPHORE_Init(&windowSem, 0)) {
            err_sys("Couldn't initialize window semaphore.");
        }

        if (cmd) {
            int err;

            /* exec command does not contain initial terminal size, unlike pty-req.
             * Send an initial terminal size for receiving the results of the command */
            err = sendCurrentWindowSize(&arg);
            if (err != WS_SUCCESS) {
                fprintf(stderr, "Issue sending exec initial terminal size\n\r");
            }
        }
        signal(SIGWINCH, WindowChangeSignal);
        pthread_create(&thread[0], NULL, windowMonitor, (void*)&arg);
#endif /* WOLFSSH_TERM */
        pthread_create(&thread[1], NULL, readInput, (void*)&arg);
        pthread_create(&thread[2], NULL, readPeer, (void*)&arg);
        pthread_join(thread[2], NULL);
        arg.quit = 1;
#ifdef WOLFSSH_TERM
        /* Wake the windowMonitor thread so it can exit. */
        signal(SIGWINCH, SIG_DFL);
        wolfSSH_SEMAPHORE_Post(&windowSem);
        pthread_join(thread[0], NULL);
#endif /* WOLFSSH_TERM */
        pthread_cancel(thread[1]);
        pthread_join(thread[1], NULL);
#ifdef WOLFSSH_TERM
        wolfSSH_SEMAPHORE_Release(&windowSem);
#endif /* WOLFSSH_TERM */
    #elif defined(_MSC_VER)
        thread_args arg;
        HANDLE thread[2];

        arg.ssh     = ssh;
        arg.rawMode = rawMode;
        arg.quit    = 0;
        wc_InitMutex(&arg.lock);

        if (cmd) {
            int err;

            /* exec command does not contain initial terminal size, unlike pty-req.
             * Send an initial terminal size for receiving the results of the command */
            err = sendCurrentWindowSize(&arg);
            if (err != WS_SUCCESS) {
                fprintf(stderr, "Issue sending exec initial terminal size\n\r");
            }
        }

        thread[0] = CreateThread(NULL, 0, readInput, (void*)&arg, 0, 0);
        thread[1] = CreateThread(NULL, 0, readPeer, (void*)&arg, 0, 0);
        WaitForSingleObject(thread[1], INFINITE);
        /* readInput() is blocked in ReadConsoleA() and would use the session
         * after it is freed. Break the read and wait for the thread to see
         * quit. The cancel finds nothing while the read is not yet pending,
         * so repeat it until the thread is gone. */
        InterlockedOr8((volatile CHAR*)&arg.quit, 1);
        do {
            CancelSynchronousIo(thread[0]);
        } while (WaitForSingleObject(thread[0], 100) == WAIT_TIMEOUT);
        CloseHandle(thread[0]);
        CloseHandle(thread[1]);
    #else
        err_sys("No threading to use");
    #endif
        if (keepOpen)
            ClientSetEcho(1);
    }
    else
#endif

#if defined(WOLFSSL_PTHREADS) && defined(WOLFSSL_TEST_GLOBAL_REQ)
    while (!imExit) {
#else
    if (!imExit) {
#endif
        ret = wolfSSH_stream_send(ssh, (byte*)testString,
                                  (word32)strlen(testString));
        if (ret <= 0) {
            ClientFreeBuffers(pubKeyName, privKeyName, NULL);
            wolfSSH_free(ssh);
            wolfSSH_CTX_free(ctx);
            err_sys("Couldn't send test string.");
        }
        do {
            ret = wolfSSH_stream_read(ssh, (byte*)rxBuf, sizeof(rxBuf) - 1);
            if (ret <= 0) {
                ret = wolfSSH_get_error(ssh);
                if (ret != WS_WANT_READ && ret != WS_WANT_WRITE &&
                        ret != WS_CHAN_RXD && ret != WS_EOF) {
                    ClientFreeBuffers(pubKeyName, privKeyName, NULL);
                    wolfSSH_free(ssh);
                    wolfSSH_CTX_free(ctx);
                    err_sys("Stream read failed.");
                }
            }
        } while (ret == WS_WANT_READ || ret == WS_WANT_WRITE);

        if (ret > 0 && ret < (int)sizeof(rxBuf)) {
            rxBuf[ret] = '\0';
            printf("Server said: %s\n", rxBuf);
        }

#if defined(WOLFSSL_PTHREADS) && defined(WOLFSSL_TEST_GLOBAL_REQ)
        sleep(10);
#endif
    }
    ret = wolfSSH_shutdown(ssh);
    error = wolfSSH_get_error(ssh);
    /* WS_FATAL_ERROR only says to go look, the session has the detail. The
     * teardown sends are the point of the call, so an unexpected result is
     * worth a line, but the drain below still runs: the peer's close is
     * still owed. */
    if (ret == WS_FATAL_ERROR)
        ret = error;
    if (ret != WS_SUCCESS && ret != WS_WANT_WRITE && ret != WS_WANT_READ &&
            ret != WS_CHANNEL_CLOSED && ret != WS_EOF &&
            ret != WS_SOCKET_ERROR_E && ret != WS_DISCONNECT)
        printf("Sending the shutdown messages failed, error %d\n", ret);
    /* The exit status read below comes ahead of the peer's close, and the
     * drain would discard it. A peer that disconnected, hung up or never
     * closed still ended the session; any other error broke it. */
    if (ret != WS_CHANNEL_CLOSED && error != WS_SOCKET_ERROR_E) {
        waitRet = WaitForChannelClose(ssh, sockFd);
        if (waitRet == WS_WANT_READ || waitRet == WS_DISCONNECT ||
                waitRet == WS_SOCKET_ERROR_E)
            waitRet = WS_SUCCESS;
    }
    ret = WS_SUCCESS;

    /* peer already hung up, just close. A peer EOF is not a hang up: the
     * channel is still open and its close is still owed, so the drain is
     * exactly what is wanted there. */
    if (error != WS_SOCKET_ERROR_E) {
        ret = SendDisconnectAndDrain(ssh, sockFd);
        if (ret == WS_WANT_READ || ret == WS_WANT_WRITE) {
            printf("Gave up on a graceful shutdown, "
                   "closing the socket\n");
            ret = WS_SUCCESS;
        }
    }
    if (ret == WS_SUCCESS)
        ret = waitRet;
    WCLOSESOCKET(sockFd);

    ((func_args*)args)->return_code = wolfSSH_GetExitStatus(ssh);

    ClientFreeBuffers(pubKeyName, privKeyName, NULL);
    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
    if (ret != WS_SUCCESS && ret != WS_SOCKET_ERROR_E &&
            ret != WS_CHANNEL_CLOSED && ret != WS_EOF) {
        err_sys("Closing client stream failed");
    }

#if !defined(WOLFSSH_NO_ECC) && defined(FP_ECC) && defined(HAVE_THREAD_LS)
    wc_ecc_fp_free();  /* free per thread cache */
#endif

    WOLFSSL_RETURN_FROM_THREAD(0);
}

#endif /* NO_WOLFSSH_CLIENT */


#ifndef NO_MAIN_DRIVER

    int main(int argc, char** argv)
    {
        func_args args;

        args.argc = argc;
        args.argv = argv;
        args.return_code = 0;
        args.user_auth = NULL;

        WSTARTTCP();

        #ifdef DEBUG_WOLFSSH
            wolfSSH_Debugging_ON();
        #endif

        wolfSSH_Init();

        ChangeToWolfSshRoot();
#ifndef NO_WOLFSSH_CLIENT
        client_test(&args);
#endif

        wolfSSH_Cleanup();

        return args.return_code;
    }

    int myoptind = 0;
    char* myoptarg = NULL;

#endif /* NO_MAIN_DRIVER */
