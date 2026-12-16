/* wolfsftp.c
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


#ifdef __linux__
    /* for O_PATH */
    #ifndef _GNU_SOURCE
        #define _GNU_SOURCE
    #endif
#endif

#ifdef HAVE_CONFIG_H
    #include <config.h>
#endif
#define _CRT_SECURE_NO_WARNINGS
#include <wolfssh/wolfsftp.h>

#ifdef WOLFSSH_SFTP

#include <wolfssh/internal.h>
#include <wolfssh/log.h>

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

/* for WLOCALTIME if defined */
#include <wolfssl/wolfcrypt/wc_port.h>


/* enum for bit field with an ID of each of the state structures */
enum WS_SFTP_STATE_ID {
    STATE_ID_ALL        = 0, /* default to select all */
    STATE_ID_LSTAT      = 0x01,
    STATE_ID_OPEN       = 0x02,
    STATE_ID_GET        = 0x04,
    STATE_ID_SEND_READ  = 0x08,
    STATE_ID_CLOSE      = 0x10,
    STATE_ID_GET_HANDLE = 0x20,
    STATE_ID_NAME       = 0x40,
    STATE_ID_SEND       = 0x80,
    STATE_ID_LS         = 0x100,
    STATE_ID_READDIR    = 0x200,
    STATE_ID_PUT        = 0x0400,
    STATE_ID_SEND_WRITE = 0x0800,
    STATE_ID_RM         = 0x1000,
    STATE_ID_MKDIR      = 0x2000,
    STATE_ID_RMDIR      = 0x4000,
    STATE_ID_RENAME     = 0x8000,
    STATE_ID_RECV       = 0x10000,
    STATE_ID_CHMOD      = 0x20000,
    STATE_ID_SETATR     = 0x40000,
    STATE_ID_RECV_INIT  = 0x80000,
};

enum WS_SFTP_CHMOD_STATE_ID {
    STATE_CHMOD_GET,
    STATE_CHMOD_SEND
};

enum WS_SFTP_SETATR_STATE_ID {
    STATE_SET_ATR_INIT,
    STATE_SET_ATR_SEND,
    STATE_SET_ATR_GET,
    STATE_SET_ATR_STATUS
};

enum WS_SFTP_RMDIR_STATE_ID {
    STATE_RMDIR_SEND,
    STATE_RMDIR_GET,
    STATE_RMDIR_STATUS
};

enum WS_SFTP_MKDIR_STATE_ID {
    STATE_MKDIR_SEND,
    STATE_MKDIR_GET,
    STATE_MKDIR_STATUS
};

enum WS_SFTP_RM_STATE_ID {
    STATE_RM_LSTAT,
    STATE_RM_SEND,
    STATE_RM_GET,
    STATE_RM_DOSTATUS
};

enum WS_SFTP_NAME_STATE_ID {
    SFTP_NAME_GETHEADER_PACKET,
    SFTP_NAME_DO_STATUS,
    SFTP_NAME_GET_PACKET
};

enum WS_SFTP_REAL_STATE_ID {
    SFTP_REAL_SEND_PACKET,
    SFTP_REAL_GET_PACKET
};

enum WS_SFTP_RECV_STATE_ID {
    STATE_RECV_READ,
    STATE_RECV_DO,
    STATE_RECV_SEND
};

enum WS_SFTP_READDIR_STATE_ID {
    STATE_READDIR_SEND,
    STATE_READDIR_NAME
};

enum WS_SFTP_SEND_STATE_ID {
    SFTP_BUILD_PACKET,
    SFTP_SEND_PACKET
};

enum WS_SFTP_LS_STATE_ID {
    STATE_LS_REALPATH,
    STATE_LS_OPENDIR,
    STATE_LS_GETHANDLE,
    STATE_LS_READDIR,
    STATE_LS_CLOSE
};

enum WS_SFTP_LSTAT_STATE_ID {
    STATE_LSTAT_INIT,
    STATE_LSTAT_SEND_TYPE_REQ,
    STATE_LSTAT_GET_HEADER,
    STATE_LSTAT_CHECK_REQ_ID,
    STATE_LSTAT_PARSE_REPLY,
    STATE_LSTAT_CLEANUP
};

/* SFTP buffer for nonblocking state tracking.
 * If adding any read/writes use the wolfSSH_SFTP_buffer_read/send functions */
typedef struct WS_SFTP_BUFFER {
    byte*  data;
    word32 sz;
    word32 idx;
} WS_SFTP_BUFFER;

typedef struct WS_SFTP_CHMOD_STATE {
    enum WS_SFTP_CHMOD_STATE_ID state;
    WS_SFTP_FILEATRB atr;
} WS_SFTP_CHMOD_STATE;


typedef struct WS_SFTP_SETATR_STATE {
    enum WS_SFTP_SETATR_STATE_ID state;
    WS_SFTP_BUFFER buffer;
    word32 reqId;
} WS_SFTP_SETATR_STATE;


typedef struct WS_SFTP_LSTAT_STATE {
    enum WS_SFTP_LSTAT_STATE_ID state;
    word32 reqId;
    word32 dirSz;

    WS_SFTP_BUFFER buffer;
    byte   type;
} WS_SFTP_LSTAT_STATE;


enum WS_SFTP_OPEN_STATE_ID {
    STATE_OPEN_INIT,
    STATE_OPEN_SEND,
    STATE_OPEN_GETHANDLE,
    STATE_OPEN_CLEANUP
};

typedef struct WS_SFTP_OPEN_STATE {
    enum WS_SFTP_OPEN_STATE_ID state;
    WS_SFTP_BUFFER buffer;
} WS_SFTP_OPEN_STATE;


/* similar to open state, could refactor */
typedef struct WS_SFTP_NAME_STATE {
    enum WS_SFTP_NAME_STATE_ID state;
    WS_SFTP_BUFFER buffer;
} WS_SFTP_NAME_STATE;

/* similar to open state, could refactor */
typedef struct WS_SFTP_SEND_STATE {
    enum WS_SFTP_SEND_STATE_ID state;
    WS_SFTP_BUFFER buffer;
} WS_SFTP_SEND_STATE;

/* similar to open state, could refactor */
typedef struct WS_SFTP_READDIR_STATE {
    enum WS_SFTP_READDIR_STATE_ID state;
    WS_SFTP_BUFFER buffer;
} WS_SFTP_READDIR_STATE;

/* similar to open state, could refactor */
typedef struct WS_SFTP_RM_STATE {
    enum WS_SFTP_RM_STATE_ID state;
    WS_SFTP_BUFFER buffer;
    word32 reqId;
} WS_SFTP_RM_STATE;

/* similar to open state, could refactor */
typedef struct WS_SFTP_MKDIR_STATE {
    enum WS_SFTP_MKDIR_STATE_ID state;
    WS_SFTP_BUFFER buffer;
    word32 reqId;
} WS_SFTP_MKDIR_STATE;

/* similar to open state, could refactor */
typedef struct WS_SFTP_RMDIR_STATE {
    enum WS_SFTP_RMDIR_STATE_ID state;
    WS_SFTP_BUFFER buffer;
    word32 reqId;
} WS_SFTP_RMDIR_STATE;

typedef struct WS_SFTP_RECV_STATE {
    enum WS_SFTP_RECV_STATE_ID state;
    WS_SFTP_BUFFER buffer;
    byte type;
    byte toSend;
    int reqId;
} WS_SFTP_RECV_STATE;

typedef struct WS_SFTP_LS_STATE {
    enum WS_SFTP_LS_STATE_ID state;
    byte handle[WOLFSSH_MAX_HANDLE];
    int sz;
    int readErr; /* READDIR failure, reported once the handle is closed */
    WS_SFTPNAME* name;
} WS_SFTP_LS_STATE;


typedef struct WS_SFTP_RECV_INIT_STATE {
    WS_SFTP_BUFFER buffer;
    word32 extSz;
} WS_SFTP_RECV_INIT_STATE;

enum WS_SFTP_GET_STATE_ID {
    STATE_GET_INIT,
    STATE_GET_LSTAT,
    STATE_GET_OPEN_REMOTE,
    STATE_GET_LOOKUP_OFFSET,
    STATE_GET_OPEN_LOCAL,
    STATE_GET_READ,
    STATE_GET_CLOSE_LOCAL,
    STATE_GET_CLOSE_REMOTE,
    STATE_GET_CLEANUP
};

typedef struct WS_SFTP_GET_STATE {
    enum WS_SFTP_GET_STATE_ID state;
    int error;
    byte localOpened;
    byte remoteOpened;
    WS_SFTP_FILEATRB attrib;
#ifndef USE_WINDOWS_API
    WFILE* fl;
    #ifdef WOLFSSL_NUCLEUS
    int   fd; /* file descriptor, in the case of Nucleus fp points to fd */
    #endif
#else
    HANDLE fileHandle;
    OVERLAPPED offset;
#endif
    word32 gOfst[2];
    word32 handleSz;
    byte handle[WOLFSSH_MAX_HANDLE];
    byte r[WOLFSSH_MAX_SFTP_RW];
} WS_SFTP_GET_STATE;


enum WS_SFTP_PUT_STATE_ID {
    STATE_PUT_INIT,
    STATE_PUT_LOOKUP_OFFSET,
    STATE_PUT_STAT_REMOTE,
    STATE_PUT_OPEN_REMOTE,
    STATE_PUT_OPEN_LOCAL,
    STATE_PUT_WRITE,
    STATE_PUT_CLOSE_LOCAL,
    STATE_PUT_CLOSE_REMOTE,
    STATE_PUT_CLEANUP
};

typedef struct WS_SFTP_PUT_STATE {
    enum WS_SFTP_PUT_STATE_ID state;
    int error;
    byte localOpened;
#ifndef USE_WINDOWS_API
    WFILE* fl;
    #ifdef WOLFSSL_NUCLEUS
    int   fd; /* file descriptor, in the case of Nucleus fp points to fd */
    #endif
#else
    HANDLE fileHandle;
    OVERLAPPED offset;
#endif
    word32 pOfst[2];
    word32 handleSz;
    int rSz;
    byte handle[WOLFSSH_MAX_HANDLE];
    byte r[WOLFSSH_MAX_SFTP_RW];
    WS_SFTP_FILEATRB attrib;
} WS_SFTP_PUT_STATE;


enum WS_SFTP_SEND_READ_STATE_ID {
    STATE_SEND_READ_INIT,
    STATE_SEND_READ_SEND_REQ,
    STATE_SEND_READ_GET_HEADER,
    STATE_SEND_READ_CHECK_REQ_ID,
    STATE_SEND_READ_FTP_DATA,
    STATE_SEND_READ_REMAINDER,
    STATE_SEND_READ_FTP_STATUS,
    STATE_SEND_READ_CLEANUP
};

typedef struct WS_SFTP_SEND_READ_STATE {
    enum WS_SFTP_SEND_READ_STATE_ID state;
    word32 reqId;
    WS_SFTP_BUFFER buffer;
    word32 recvSz;
    byte type;
} WS_SFTP_SEND_READ_STATE;


enum WS_SFTP_SEND_WRITE_STATE_ID {
    STATE_SEND_WRITE_INIT,
    STATE_SEND_WRITE_SEND_HEADER,
    STATE_SEND_WRITE_SEND_BODY,
    STATE_SEND_WRITE_GET_HEADER,
    STATE_SEND_WRITE_READ_STATUS,
    STATE_SEND_WRITE_DO_STATUS,
    STATE_SEND_WRITE_CLEANUP
};

typedef struct WS_SFTP_SEND_WRITE_STATE {
    enum WS_SFTP_SEND_WRITE_STATE_ID state;
    word32 reqId;
    WS_SFTP_BUFFER buffer;
    int maxSz;
    int sentSz;
    int sentSzSave;
} WS_SFTP_SEND_WRITE_STATE;


enum WS_SFTP_CLOSE_STATE_ID {
    STATE_CLOSE_INIT,
    STATE_CLOSE_SEND,
    STATE_CLOSE_GET_HEADER,
    STATE_CLOSE_DO_STATUS,
    STATE_CLOSE_CLEANUP
};

typedef struct WS_SFTP_CLOSE_STATE {
    enum WS_SFTP_CLOSE_STATE_ID state;
    word32 reqId;
    WS_SFTP_BUFFER buffer;
} WS_SFTP_CLOSE_STATE;


enum WS_SFTP_GET_HANDLE_STATE_ID {
    STATE_GET_HANDLE_INIT,
    STATE_GET_HANDLE_GET_HEADER,
    STATE_GET_HANDLE_DO_STATUS,
    STATE_GET_HANDLE_READ,
    STATE_GET_HANDLE_CLEANUP
};

typedef struct WS_SFTP_GET_HANDLE_STATE {
    enum WS_SFTP_GET_HANDLE_STATE_ID state;
    WS_SFTP_BUFFER buffer;
    word32 reqId;
    word32 bufSz;
    byte buf[WOLFSSH_MAX_HANDLE + UINT32_SZ];
} WS_SFTP_GET_HANDLE_STATE;


enum WS_SFTP_RENAME_STATE_ID {
    STATE_RENAME_INIT,
    STATE_RENAME_GET_STAT,
    STATE_RENAME_SEND,
    STATE_RENAME_GET_HEADER,
    STATE_RENAME_READ_STATUS,
    STATE_RENAME_DO_STATUS,
    STATE_RENAME_CLEANUP
};

typedef struct WS_SFTP_RENAME_STATE {
    enum WS_SFTP_RENAME_STATE_ID state;
    WS_SFTP_FILEATRB atrb;
    WS_SFTP_BUFFER buffer;
    int maxSz;
    word32 reqId;
} WS_SFTP_RENAME_STATE;


static int SendPacketType(WOLFSSH* ssh, byte type, byte* buf, word32 bufSz);
static int SFTP_ParseAttributes_buffer(WOLFSSH* ssh,  WS_SFTP_FILEATRB* atr,
        byte* buf, word32* idx, word32 maxIdx);
static WS_SFTPNAME* wolfSSH_SFTPNAME_new(void* heap);

#ifndef NO_WOLFSSH_SERVER
/* Parse a request's attributes. Flag bits outside the v3 set are a protocol
 * error (filexfer-02 5). Replies are parsed leniently, ignoring them. */
static int SFTP_ParseRequestAttributes(WOLFSSH* ssh, WS_SFTP_FILEATRB* atr,
        byte* buf, word32* idx, word32 maxIdx)
{
    int ret;

    ret = SFTP_ParseAttributes_buffer(ssh, atr, buf, idx, maxIdx);
    if (ret == WS_SUCCESS
            && (atr->flags & ~(word32)(WOLFSSH_FILEATRB_SIZE
                | WOLFSSH_FILEATRB_UIDGID | WOLFSSH_FILEATRB_PERM
                | WOLFSSH_FILEATRB_TIME | WOLFSSH_FILEATRB_EXT)) != 0) {
        WLOG(WS_LOG_SFTP, "Unsupported attribute flags 0x%08X", atr->flags);
        ret = WS_BUFFER_E;
    }

    return ret;
}

static int SFTP_AddFileHandle(WOLFSSH* ssh,
#ifdef USE_WINDOWS_API
    HANDLE fd,
#else
    WFD fd,
#endif
    const char* fileName, word32 id[2], int isAppend);
static int SFTP_RemoveFileHandle(WOLFSSH* ssh, word32 id[2]);
static int SFTP_FileHandleCapped(WOLFSSH* ssh);
static int SFTP_SendStatus(WOLFSSH* ssh, byte type, int reqId,
        const char* msg);
static int SFTP_SendBadMessage(WOLFSSH* ssh, int reqId);
#endif /* !NO_WOLFSSH_SERVER */

/* Returns WS_SUCCESS if a server-side inbound SFTP message body of the given
 * size is acceptable, WS_BUFFER_E otherwise. The largest legitimate request a
 * server receives is a WRITE carrying WOLFSSH_MAX_SFTP_RW bytes of file data
 * plus the handle, offset, and length framing, so the body must be positive
 * and no larger than WOLFSSH_MAX_SFTP_PACKET. Bounding this before allocation
 * stops an authenticated client from declaring an arbitrarily large length.
 * Only defined when it has a caller: the server receive loop or the test hook;
 * a client-only build without WOLFSSH_TEST_INTERNAL leaves it unused. */
#if !defined(NO_WOLFSSH_SERVER) || defined(WOLFSSH_TEST_INTERNAL)
static INLINE int SFTP_CheckRecvSz(int sz)
{
    if (sz <= 0 || sz > WOLFSSH_MAX_SFTP_PACKET) {
        return WS_BUFFER_E;
    }
    return WS_SUCCESS;
}
#endif


/* A few errors are OK to get. They are a notice rather that a fault.
 * return TRUE if ssh->error is one of the following: */
static INLINE int NoticeError(WOLFSSH* ssh)
{
    return (ssh->error == WS_WANT_READ ||
            ssh->error == WS_WANT_WRITE ||
            ssh->error == WS_CHAN_RXD ||
            ssh->error == WS_WINDOW_FULL ||
            ssh->error == WS_REKEYING);
}


static byte* wolfSSH_SFTP_buffer_data(WS_SFTP_BUFFER* buffer)
{
    byte* ret = NULL;
    if (buffer != NULL) {
        ret = buffer->data;
    }
    return ret;
}


/* sets the size of internal buffer, can not set to larger size than internal
 * buffer (the buffer should be recreated in that case)
 * returns a negative value on fail, WS_SUCCESS on success
 */
static int wolfSSH_SFTP_buffer_set_size(WS_SFTP_BUFFER* buffer, word32 sz)
{
    if (buffer == NULL || sz > buffer->sz) {
        WLOG(WS_LOG_SFTP, "Error setting size, buffer null or increase in sz");
        return WS_BAD_ARGUMENT;
    }

#ifndef WOLFSSH_NO_SFTP_BUFFER_ZERO
    /* wipe any payload in the region being trimmed off before shrinking */
    if (buffer->data != NULL && sz < buffer->sz) {
        WS_FORCEZERO(buffer->data + sz, buffer->sz - sz);
    }
#endif
    buffer->sz = sz;
    return WS_SUCCESS;
}


/* returns the size of the buffer */
static word32 wolfSSH_SFTP_buffer_size(WS_SFTP_BUFFER* buffer)
{
    word32 ret = 0;
    if (buffer != NULL) {
        ret = buffer->sz;
    }
    return ret;
}


/* sets the current idx into the buffer */
static void wolfSSH_SFTP_buffer_seek(WS_SFTP_BUFFER* buffer,
        word32 start, word32 ofst)
{
    if (buffer != NULL) {
        buffer->idx = start + ofst;
    }
}


/* c32toa function and advance idx */
static void wolfSSH_SFTP_buffer_c32toa(WS_SFTP_BUFFER* buffer,
        word32 value)
{
    if (buffer != NULL) {
        c32toa(value, buffer->data + buffer->idx);
        buffer->idx += UINT32_SZ;
    }
}


/* returns WS_SUCCESS on success */
static int wolfSSH_SFTP_buffer_ato32(WS_SFTP_BUFFER* buffer, word32* out)
{
    if (buffer == NULL || out == NULL ||
            buffer->idx + UINT32_SZ > buffer->sz) {
        return WS_BAD_ARGUMENT;
    }
    ato32(buffer->data + buffer->idx, out);
    buffer->idx += UINT32_SZ;
    return WS_SUCCESS;
}


/* getter function for current buffer idx */
static word32 wolfSSH_SFTP_buffer_idx(WS_SFTP_BUFFER* buffer)
{
    word32 ret = 0;
    if (buffer != NULL) {
        ret = buffer->idx;
    }
    return ret;
}


/* rewinds reading the buffer, resetting it idx value to 0 */
static void wolfSSH_SFTP_buffer_rewind(WS_SFTP_BUFFER* buffer)
{
    if (buffer != NULL)
        buffer->idx = 0;
}


/* try to send the rest of the buffer (buffer.sz - buffer.idx)
 * increments idx with amount sent */
static int wolfSSH_SFTP_buffer_send(WOLFSSH* ssh, WS_SFTP_BUFFER* buffer)
{
    int ret = WS_SUCCESS;
    int err;
    word32 sendSz;

    if (buffer == NULL || ssh == NULL) {
        return WS_BAD_ARGUMENT;
    }

    if (buffer->idx > buffer->sz) {
        return WS_BUFFER_E;
    }

    /* Flush any pending data in SSH output buffer first.
     * Handles case where previous send returned WS_WANT_WRITE
     * and data is still buffered at the SSH layer. */
    if (wolfSSH_OutputPending(ssh)) {
        ret = wolfSSH_SendPacket(ssh);
        if (ret == WS_WANT_WRITE) {
            return ret;
        }
        if (ret < 0) {
            return ret;
        }
    }

    /* Best-effort: drive the worker while a rekey or full window blocks sending.
     * Also checks ssh->isKeying for a rekey that a receive started (the
     * peer's KEXINIT, or a highwater mark the worker acted on) where
     * ssh->error holds a different code. If the window is
     * still full after this (e.g. worker returned WS_CHAN_RXD), stream_send
     * returns WS_WINDOW_FULL and the caller retries via NoticeError().
     * Termination: in non-blocking mode any status other than
     * WS_REKEYING/WS_WINDOW_FULL/WS_CHAN_RXD returns below; in blocking mode the
     * worker's DoReceive blocks on the socket rather than spinning, so progress
     * depends on the peer (rekey completion / window adjust), the same semantics
     * as any blocking read. */
    err = wolfSSH_get_error(ssh);
    while (ssh->isKeying || err == WS_WINDOW_FULL || err == WS_REKEYING) {
        ret = wolfSSH_worker(ssh, NULL);
        /* Only a rekey/window/channel-data status means "keep driving". Any
         * other negative status (fatal error, or WS_WANT_READ/WS_WANT_WRITE on
         * a non-blocking socket) is returned so a stalled or dead rekey cannot
         * spin forever. A peer EOF ends their direction only, not ours. */
        if (ret < 0 && ret != WS_REKEYING && ret != WS_WINDOW_FULL
                && ret != WS_CHAN_RXD && ret != WS_EOF) {
            return ret;
        }
        err = wolfSSH_get_error(ssh);
    }
    ret = WS_SUCCESS;

    while (buffer->idx < buffer->sz) {
        int sent;

        sendSz = buffer->sz - buffer->idx;
    #ifdef WOLFSSH_TEST_INTERNAL
        /* Test hook: force a partial send to exercise the resume path. */
        if (ssh->testSftpSendCap > 0 && sendSz > ssh->testSftpSendCap) {
            sendSz = ssh->testSftpSendCap;
        }
    #endif
        sent = wolfSSH_stream_send(ssh, buffer->data + buffer->idx, sendSz);
        if (sent <= 0) {
            ret = sent;
            break;
        }
        buffer->idx += sent;
        ret = sent;
        WLOG(WS_LOG_SFTP, "SFTP buffer sent %d / %d bytes", buffer->idx,
            buffer->sz);

        if (wolfSSH_OutputPending(ssh) || ssh->isKeying
                || ssh->channelList == NULL
                || ssh->channelList->peerWindowSz == 0) {
            break;
        }
    #ifdef WOLFSSH_TEST_INTERNAL
        if (ssh->testSftpSendCap > 0) {
            break;
        }
    #endif
    }

    return ret;
}


/* Decide whether an SFTP request buffer has been fully handed to the peer after
 * a wolfSSH_SFTP_buffer_send call. Two conditions must both hold:
 *   1. the buffer is fully consumed (idx == sz), i.e. SendChannelData did not
 *      clamp the send to a partial count, and
 *   2. nothing is still queued in the SSH output buffer; SendChannelData can
 *      report the full dataSz while leaving the bytes buffered and returning
 *      WS_WANT_WRITE under socket back-pressure, so idx == sz alone is not
 *      enough.
 * Returns WS_SUCCESS when the request is fully sent. Otherwise sets ssh->error
 * to the reason and returns it, so the caller can preserve its state/buffer
 * and resume on the next call: WS_REKEYING or WS_WINDOW_FULL when a rekey or
 * the peer's window stopped the send with nothing queued, else
 * WS_WANT_WRITE. */
static int wolfSSH_SFTP_buffer_send_finish(WOLFSSH* ssh,
        WS_SFTP_BUFFER* buffer)
{
    if (buffer == NULL || ssh == NULL) {
        return WS_BAD_ARGUMENT;
    }

    if (wolfSSH_SFTP_buffer_idx(buffer) < wolfSSH_SFTP_buffer_size(buffer)) {
        if (!wolfSSH_OutputPending(ssh)) {
            if (ssh->isKeying) {
                ssh->error = WS_REKEYING;
                return WS_REKEYING;
            }
            if (ssh->channelList != NULL
                    && ssh->channelList->peerWindowSz == 0) {
                ssh->error = WS_WINDOW_FULL;
                return WS_WINDOW_FULL;
            }
        }
        ssh->error = WS_WANT_WRITE;
        return WS_WANT_WRITE;
    }
#ifdef WOLFSSH_TEST_INTERNAL
    /* Test hook: simulate the SSH output buffer still holding queued bytes
     * (socket back-pressure) so the caller takes the flush-only resume path
     * (idx == sz, buffer_send returns WS_SUCCESS) even over loopback, where
     * real writes rarely block. */
    if (ssh->testSftpStallPending > 0) {
        ssh->testSftpStallPending--;
        ssh->error = WS_WANT_WRITE;
        return WS_WANT_WRITE;
    }
#endif
    if (wolfSSH_OutputPending(ssh)) {
        ssh->error = WS_WANT_WRITE;
        return WS_WANT_WRITE;
    }
    return WS_SUCCESS;
}


#ifdef WOLFSSH_TEST_INTERNAL
int wolfSSH_TestSftpBufferSend(WOLFSSH* ssh,
        byte* data, word32 sz, word32 idx)
{
    WS_SFTP_BUFFER buffer;

    buffer.data = data;
    buffer.sz = sz;
    buffer.idx = idx;
    return wolfSSH_SFTP_buffer_send(ssh, &buffer);
}


int wolfSSH_TestSftpBufferSendFinish(WOLFSSH* ssh,
        byte* data, word32 sz, word32* idx)
{
    WS_SFTP_BUFFER buffer;
    int ret;

    if (ssh == NULL || idx == NULL) {
        return WS_BAD_ARGUMENT;
    }
    WMEMSET(&buffer, 0, sizeof(buffer));
    buffer.data = data;
    buffer.sz = sz;
    buffer.idx = *idx;
    ret = wolfSSH_SFTP_buffer_send(ssh, &buffer);
    *idx = buffer.idx;
    if (ret >= 0) {
        ret = wolfSSH_SFTP_buffer_send_finish(ssh, &buffer);
    }
    return ret;
}


/* Test hook: cap the number of bytes wolfSSH_SFTP_buffer_send writes per call
 * so a single send returns a positive-but-partial count. A cap of 0 disables
 * the limit. */
int wolfSSH_TestSftpSendCap(WOLFSSH* ssh, word32 cap)
{
    if (ssh == NULL) {
        return WS_BAD_ARGUMENT;
    }
    ssh->testSftpSendCap = cap;
    return WS_SUCCESS;
}


/* Test hook: make the next `count` fully-sent SFTP buffers report as still
 * pending in wolfSSH_SFTP_buffer_send_finish, simulating socket back-pressure
 * so the flush-only resume path (idx == sz, buffer_send returns WS_SUCCESS)
 * can be exercised deterministically. A count of 0 disables it. */
int wolfSSH_TestSftpStallPending(WOLFSSH* ssh, word32 count)
{
    if (ssh == NULL) {
        return WS_BAD_ARGUMENT;
    }
    ssh->testSftpStallPending = count;
    return WS_SUCCESS;
}


/* Exposes the server-side received-packet size bound applied in
 * wolfSSH_SFTP_read() so the unit tests can exercise the boundary between the
 * largest legal inbound SFTP message and an over-large peer-declared length.
 * Returns WS_SUCCESS when the size is accepted, WS_BUFFER_E otherwise. */
int wolfSSH_TestSftpRecvSizeCheck(int sz)
{
    return SFTP_CheckRecvSz(sz);
}


/* Test hook: exposes the static SendPacketType() so the unit tests can
 * check that no request is sent when SFTP negotiation did not succeed. */
int wolfSSH_TestSftpSendPacketType(WOLFSSH* ssh, byte type, byte* buf,
        word32 bufSz)
{
    return SendPacketType(ssh, type, buf, bufSz);
}
#endif


/* returns the amount read on success */
static int wolfSSH_SFTP_buffer_read(WOLFSSH* ssh, WS_SFTP_BUFFER* buffer,
        word32 readSz)
{
    int ret;
    int polled;
    int peekRet;
    byte peekBuf[1];

    if (buffer == NULL || ssh == NULL) {
        return WS_FATAL_ERROR;
    }

    if (readSz == 0) {
        return 0;
    }

    /* The size is returned as an int. */
    if (readSz > (word32)0x7FFFFFFF || buffer->sz > (word32)0x7FFFFFFF) {
        return WS_BUFFER_E;
    }

    if (buffer->data == NULL) {
        buffer->idx = 0;
        buffer->sz  = readSz;
        buffer->data = (byte*)WMALLOC(buffer->sz, ssh->ctx->heap,
               DYNTYPE_BUFFER);
        if (buffer->data == NULL) {
            return WS_MEMORY_E;
        }
    }

    do {
        polled = 0;

        /* Flush any queued output (e.g. a KEXINIT enqueued by a receive-side
         * highwater rekey) before reading. In the non-blocking worker DoReceive
         * runs ahead of its own flush, so without this the peer can be left
         * waiting for our KEXINIT while we block on a read. Mirrors the pre-send
         * flush in wolfSSH_SFTP_buffer_send; WS_WANT_WRITE is preserved so the
         * caller can wait for writability instead of treating it as fatal. */
        if (wolfSSH_OutputPending(ssh)) {
            ret = wolfSSH_SendPacket(ssh);
            if (ret == WS_WANT_WRITE) {
                return ret;
            }
            if (ret < 0) {
                return WS_FATAL_ERROR;
            }
        }

        peekRet = wolfSSH_stream_peek(ssh, peekBuf, 1);

        /* Every negative peek but a rekey means no more data can arrive:
         * drained and at EOF, session gone, or channel gone. Polling would
         * only overwrite the cause with WS_WANT_READ or block on a dead
         * peer. A rekey is not a drained channel, so it still polls. */
        if (peekRet < 0 && peekRet != WS_REKEYING) {
            return WS_FATAL_ERROR;
        }

        /* Nothing buffered. Poll for the real status. */
        if (peekRet <= 0) {
            /* poll more data off the wire */
            ret = wolfSSH_worker(ssh, NULL);
            polled = 1;
        }
        else {
            ret = WS_CHAN_RXD; /* existing data found with peek */
        }

        if (ret == WS_CHAN_RXD) {
            ret = wolfSSH_stream_read(ssh, buffer->data + buffer->idx,
                buffer->sz - buffer->idx);
        }
        if (ret < 0) {
            if (wolfSSH_get_error(ssh) == WS_REKEYING) {
                /* Drive the rekey forward only if the top of the loop did not
                 * already poll this iteration. Keep looping while it is still
                 * in progress; on a genuine failure ssh->error moves off
                 * WS_REKEYING and we return WS_FATAL_ERROR (the cause is
                 * available via wolfSSH_get_error()). */
                if (!polled) {
                    ret = wolfSSH_worker(ssh, NULL);
                    if (ret < 0 && ret != WS_CHAN_RXD
                            && wolfSSH_get_error(ssh) != WS_REKEYING) {
                        return WS_FATAL_ERROR;
                    }
                }
                continue;
            }
            return WS_FATAL_ERROR;
        }
        buffer->idx += (word32)ret;
        WLOG(WS_LOG_SFTP, "SFTP buffer read %d / %d bytes", buffer->idx,
            buffer->sz);
    } while (buffer->idx < buffer->sz);

    return (int)buffer->sz;
}


static void wolfSSH_SFTP_buffer_free(WOLFSSH* ssh, WS_SFTP_BUFFER* buffer)
{
    if (ssh != NULL && buffer != NULL) {
        if (buffer->data != NULL) {
#ifndef WOLFSSH_NO_SFTP_BUFFER_ZERO
            WS_FORCEZERO(buffer->data, buffer->sz);
#endif
            WFREE(buffer->data, ssh->ctx->heap, DYNTYPE_BUFFER);
            buffer->data = NULL;
        }
        buffer->idx = 0;
        buffer->sz  = 0;
    }
}


/* return WS_SUCCESS on success, creates a new buffer if one does not already
 * exist */
static int wolfSSH_SFTP_buffer_create(WOLFSSH* ssh, WS_SFTP_BUFFER* buffer,
        word32 sz)
{
    if (ssh == NULL || buffer == NULL) {
        return WS_BAD_ARGUMENT;
    }

    if (buffer->data == NULL ||
            (buffer->data != NULL && buffer->sz != sz)) {
        wolfSSH_SFTP_buffer_free(ssh, buffer);
        buffer->data = (byte*)WMALLOC(sz, ssh->ctx->heap, DYNTYPE_BUFFER);
        if (buffer->data == NULL)
            return WS_MEMORY_E;
        buffer->idx = 0;
        buffer->sz  = sz;
    }
    return WS_SUCCESS;
}


/* Used to clear and free all states. Should be when returning errors or
 * success. Must be called when free'ing the SFTP. For now static since only
 * used in wolfsftp.c
 *
 * Note: Most cases an error will free all states and a success will free
 *       specific state ID.
 */
static void wolfSSH_SFTP_ClearState(WOLFSSH* ssh, enum WS_SFTP_STATE_ID state)
{
    if (ssh) {

        if (state == 0)
            state = (enum WS_SFTP_STATE_ID)~state; /* set all bits hot */

        if (state & STATE_ID_GET) {
            if (ssh->getState) {
                if (ssh->getState->localOpened) {
                #ifndef USE_WINDOWS_API
                    WFCLOSE(ssh->fs, ssh->getState->fl);
                #else
                    CloseHandle(ssh->getState->fileHandle);
                #endif
                }
                WS_FORCEZERO(ssh->getState, sizeof(WS_SFTP_GET_STATE));
                WFREE(ssh->getState, ssh->ctx->heap, DYNTYPE_SFTP_STATE);
                ssh->getState = NULL;
            }
        }

        if (state & STATE_ID_LSTAT) {
            if (ssh->lstatState) {
                wolfSSH_SFTP_buffer_free(ssh, &ssh->lstatState->buffer);
                WFREE(ssh->lstatState, ssh->ctx->heap, DYNTYPE_SFTP_STATE);
                ssh->lstatState = NULL;
            }
        }

        if (state & STATE_ID_OPEN) {
            if (ssh->openState) {
                wolfSSH_SFTP_buffer_free(ssh, &ssh->openState->buffer);
                WFREE(ssh->openState, ssh->ctx->heap, DYNTYPE_SFTP_STATE);
                ssh->openState = NULL;
            }
        }

        if (state & STATE_ID_SEND_READ) {
            if (ssh->sendReadState) {
                wolfSSH_SFTP_buffer_free(ssh, &ssh->sendReadState->buffer);
                WFREE(ssh->sendReadState, ssh->ctx->heap, DYNTYPE_SFTP_STATE);
                ssh->sendReadState = NULL;
            }
        }

        if (state & STATE_ID_CLOSE) {
            if (ssh->closeState) {
                wolfSSH_SFTP_buffer_free(ssh, &ssh->closeState->buffer);
                WFREE(ssh->closeState, ssh->ctx->heap, DYNTYPE_SFTP_STATE);
                ssh->closeState  = NULL;
            }
        }

        if (state & STATE_ID_GET_HANDLE) {
            if (ssh->getHandleState) {
                wolfSSH_SFTP_buffer_free(ssh, &ssh->getHandleState->buffer);
                WFREE(ssh->getHandleState, ssh->ctx->heap, DYNTYPE_SFTP_STATE);
                ssh->getHandleState = NULL;
            }
        }

        if (state & STATE_ID_NAME) {
            if (ssh->nameState) {
                wolfSSH_SFTP_buffer_free(ssh, &ssh->nameState->buffer);
                WFREE(ssh->nameState, ssh->ctx->heap, DYNTYPE_SFTP_STATE);
                ssh->nameState = NULL;
            }
        }

        if (state & STATE_ID_SEND) {
            if (ssh->sendState) {
                wolfSSH_SFTP_buffer_free(ssh, &ssh->sendState->buffer);
                WFREE(ssh->sendState, ssh->ctx->heap, DYNTYPE_SFTP_STATE);
                ssh->sendState = NULL;
            }
        }

        if (state & STATE_ID_LS) {
            if (ssh->lsState) {
                wolfSSH_SFTPNAME_list_free(ssh->lsState->name);
                WFREE(ssh->lsState, ssh->ctx->heap, DYNTYPE_SFTP_STATE);
                ssh->lsState = NULL;
            }
        }

        if (state & STATE_ID_READDIR) {
            if (ssh->readDirState) {
                wolfSSH_SFTP_buffer_free(ssh, &ssh->readDirState->buffer);
                WFREE(ssh->readDirState, ssh->ctx->heap, DYNTYPE_SFTP_STATE);
                ssh->readDirState = NULL;
            }
        }

        if (state & STATE_ID_PUT) {
            if (ssh->putState) {
                if (ssh->putState->localOpened) {
                #ifndef USE_WINDOWS_API
                    WFCLOSE(ssh->fs, ssh->putState->fl);
                #else
                    CloseHandle(ssh->putState->fileHandle);
                #endif
                }
                WS_FORCEZERO(ssh->putState, sizeof(WS_SFTP_PUT_STATE));
                WFREE(ssh->putState, ssh->ctx->heap, DYNTYPE_SFTP_STATE);
                ssh->putState = NULL;
            }
        }

        if (state & STATE_ID_SEND_WRITE) {
            if (ssh->sendWriteState) {
                wolfSSH_SFTP_buffer_free(ssh, &ssh->sendWriteState->buffer);
                WFREE(ssh->sendWriteState, ssh->ctx->heap, DYNTYPE_SFTP_STATE);
                ssh->sendWriteState = NULL;
            }
        }

        if (state & STATE_ID_RM) {
            if (ssh->rmState != NULL) {
                wolfSSH_SFTP_buffer_free(ssh, &ssh->rmState->buffer);
                WFREE(ssh->rmState, ssh->ctx->heap, DYNTYPE_SFTP_STATE);
                ssh->rmState = NULL;
            }
        }

        if (state & STATE_ID_MKDIR) {
            if (ssh->mkdirState != NULL) {
                wolfSSH_SFTP_buffer_free(ssh, &ssh->mkdirState->buffer);
                WFREE(ssh->mkdirState, ssh->ctx->heap, DYNTYPE_SFTP_STATE);
                ssh->mkdirState = NULL;
            }
        }

        if (state & STATE_ID_RMDIR) {
            if (ssh->rmdirState != NULL) {
                wolfSSH_SFTP_buffer_free(ssh, &ssh->rmdirState->buffer);
                WFREE(ssh->rmdirState, ssh->ctx->heap, DYNTYPE_SFTP_STATE);
                ssh->rmdirState = NULL;
            }
        }

        if (state & STATE_ID_RENAME) {
            if (ssh->renameState != NULL) {
                wolfSSH_SFTP_buffer_free(ssh, &ssh->renameState->buffer);
                WFREE(ssh->renameState, ssh->ctx->heap, DYNTYPE_SFTP_STATE);
                ssh->renameState = NULL;
            }
        }

        if (state & STATE_ID_RECV) {
            if (ssh->recvState != NULL) {
                wolfSSH_SFTP_buffer_free(ssh, &ssh->recvState->buffer);
                WFREE(ssh->recvState, ssh->ctx->heap, DYNTYPE_SFTP_STATE);
                ssh->recvState = NULL;
            }
        }

        if (state & STATE_ID_CHMOD) {
            if (ssh->chmodState) {
                WFREE(ssh->chmodState, ssh->ctx->heap, DYNTYPE_SFTP_STATE);
                ssh->chmodState = NULL;
            }
        }

        if (state & STATE_ID_SETATR) {
            if (ssh->setatrState) {
                wolfSSH_SFTP_buffer_free(ssh, &ssh->setatrState->buffer);
                WFREE(ssh->setatrState, ssh->ctx->heap, DYNTYPE_SFTP_STATE);
                ssh->setatrState = NULL;
            }
        }

        if (state & STATE_ID_RECV_INIT) {
            if (ssh->recvInitState) {
                wolfSSH_SFTP_buffer_free(ssh, &ssh->recvInitState->buffer);
                WFREE(ssh->recvInitState, ssh->ctx->heap, DYNTYPE_SFTP_STATE);
                ssh->recvInitState = NULL;
            }
        }
    }
}


/* Returns 1 if there is pending data to be sent and 0 if not */
int wolfSSH_SFTP_PendingSend(WOLFSSH* ssh)
{
    int isSet = 0;

    if (ssh) {
        if (ssh->recvState != NULL && ssh->recvState->toSend)
            isSet = 1;
    }
    return isSet;
}


/* Gets packet header information
 * request Id, type, and size of type specific data
 * maxSz bounds the type specific data, not the packet length field
 * return value is length of type specific data still on the wire to be read,
 * or WS_BUFFER_E if the peer declared more than maxSz or more than an int holds
 */
static int SFTP_GetHeader(WOLFSSH* ssh, word32* reqId, byte* type,
        WS_SFTP_BUFFER* buffer, word32 maxSz)
{
    int    ret;
    word32 len;
    WLOG(WS_LOG_SFTP, "Entering SFTP_GetHeader()");

    if (type == NULL || reqId == NULL || ssh == NULL) {
        WLOG(WS_LOG_SFTP, "NULL argument error");
        return WS_BAD_ARGUMENT;
    }

    ret = wolfSSH_SFTP_buffer_read(ssh, buffer, WOLFSSH_SFTP_HEADER);
    if (ret < 0) {
        return WS_FATAL_ERROR;
    }

    if (ret < WOLFSSH_SFTP_HEADER) {
        WLOG(WS_LOG_SFTP, "Unable to read SFTP header");
        return WS_FATAL_ERROR;
    }

    ato32(buffer->data, &len);
    *type = buffer->data[LENGTH_SZ];
    ato32(buffer->data + UINT32_SZ + MSG_ID_SZ, reqId);

    wolfSSH_SFTP_buffer_free(ssh, buffer);

    /* The caller allocates the body at this size, so bound it first. */
    if (len < UINT32_SZ + MSG_ID_SZ) {
        WLOG(WS_LOG_SFTP, "SFTP packet length %u too short", len);
        ssh->error = WS_BUFFER_E;
        return WS_BUFFER_E;
    }
    len -= UINT32_SZ + MSG_ID_SZ;
    if (len > maxSz || len > (word32)0x7FFFFFFF) {
        WLOG(WS_LOG_SFTP, "SFTP packet length %u over limit %u", len, maxSz);
        ssh->error = WS_BUFFER_E;
        return WS_BUFFER_E;
    }

    WLOG(WS_LOG_SFTP, "Leaving SFTP_GetHeader(), packet length = %d id = %d"
           " type = %d", len, *reqId, *type);
    return (int)len;
}


/* Sets the packet header information to the front of buf. It is assumed that
 * buf is at least WOLFSSH_SFTP_HEADER (9).
 *
 * reqId  request ID to place in header of packet
 * type   type of SFTP packet i.e. WOLFSSH_FTP_OPEN
 * len    length of all data in packet
 * buf    buffer to place packet header at front of
 *
 * returns WS_SUCCESS on success
 */
static int SFTP_SetHeader(WOLFSSH* ssh, word32 reqId, byte type, word32 len,
        byte* buf) {
    c32toa(len + LENGTH_SZ + MSG_ID_SZ, buf);
    buf[LENGTH_SZ] = type;
    c32toa(reqId, buf + LENGTH_SZ + MSG_ID_SZ);

    WOLFSSH_UNUSED(ssh);

    return WS_SUCCESS;
}


#if !defined(WOLFSSH_USER_FILESYSTEM)
static int SFTP_GetAttributes(void* fs, const char* fileName,
        WS_SFTP_FILEATRB* atr, byte noFollow, void* heap);
#ifndef NO_WOLFSSH_SERVER
static int SFTP_GetAttributes_Handle(WOLFSSH* ssh,
#ifdef USE_WINDOWS_API
        HANDLE fd,
#else
        WFD fd,
#endif
        char* name, WS_SFTP_FILEATRB* atr);
#endif
#endif /* !WOLFSSH_USER_FILESYSTEM */


/* returns the size of buffer needed to hold attributes */
static int SFTP_AttributesSz(WOLFSSH* ssh, WS_SFTP_FILEATRB* atr)
{
    word32 sz = 0;

    WOLFSSH_UNUSED(ssh);

    sz += UINT32_SZ; /* flag */

    /* check if size attribute present */
    if (atr->flags & WOLFSSH_FILEATRB_SIZE) {
        sz += UINT32_SZ * 2;
    }

    /* check if uid and gid attribute present */
    if (atr->flags & WOLFSSH_FILEATRB_UIDGID) {
        sz += UINT32_SZ * 2;
    }

    /* check if permissions attribute present */
    if (atr->flags & WOLFSSH_FILEATRB_PERM) {
        sz += UINT32_SZ;
    }

    /* check if time attribute present */
    if (atr->flags & WOLFSSH_FILEATRB_TIME) {
        sz += UINT32_SZ * 2;
    }

    /* check if extended attributes are present */
    if (atr->flags & WOLFSSH_FILEATRB_EXT) {
        /* @TODO handle extended attributes. Only the count is sized, and
         * SFTP_SetAttributes writes it as zero to match. */
        sz += UINT32_SZ;
    }

    return sz;
}


/* set attributes in buffer
 *
 * returns WS_SUCCESS on success
 */
static int SFTP_SetAttributes(WOLFSSH* ssh, byte* buf, word32 bufSz,
        WS_SFTP_FILEATRB* atr)
{
    word32 idx = 0;

    WOLFSSH_UNUSED(ssh);
    WOLFSSH_UNUSED(bufSz);

    /* get flags */
    c32toa(atr->flags, buf); idx += UINT32_SZ;

    /* check if size attribute present */
    if (atr->flags & WOLFSSH_FILEATRB_SIZE) {
        c32toa(atr->sz[1], buf + idx); idx += UINT32_SZ;
        c32toa(atr->sz[0], buf + idx); idx += UINT32_SZ;
    }

    /* check if uid and gid attribute present */
    if (atr->flags & WOLFSSH_FILEATRB_UIDGID) {
        c32toa(atr->uid, buf + idx); idx += UINT32_SZ;
        c32toa(atr->gid, buf + idx); idx += UINT32_SZ;
    }

    /* check if permissions attribute present */
    if (atr->flags & WOLFSSH_FILEATRB_PERM) {
        c32toa(atr->per, buf + idx); idx += UINT32_SZ;
    }

    /* check if time attribute present */
    if (atr->flags & WOLFSSH_FILEATRB_TIME) {
        c32toa(atr->atime, buf + idx); idx += UINT32_SZ;
        c32toa(atr->mtime, buf + idx); idx += UINT32_SZ;
    }

    /* check if extended attributes are present */
    if (atr->flags & WOLFSSH_FILEATRB_EXT) {
        /* @TODO handle attribute extensions. Until they are written, the
         * count goes out as zero: atr->extCount would promise records that
         * follow, and the peer's decoder reads past the end looking for
         * them. */
        c32toa(0, buf + idx); idx += UINT32_SZ;
    }

    return WS_SUCCESS;
}


#ifdef WOLFSSH_TEST_INTERNAL
/* Encode atr with the real encoder for unit testing. Returns the number of
 * bytes written, or a negative error. */
int wolfSSH_TestSftpSetAttributes(byte* buf, word32 bufSz,
        WS_SFTP_FILEATRB* atr)
{
    int sz;

    if (buf == NULL || atr == NULL) {
        return WS_BAD_ARGUMENT;
    }

    sz = SFTP_AttributesSz(NULL, atr);
    if (sz < 0 || (word32)sz > bufSz) {
        return WS_BUFFER_E;
    }

    if (SFTP_SetAttributes(NULL, buf, bufSz, atr) != WS_SUCCESS) {
        return WS_FATAL_ERROR;
    }

    return sz;
}
#endif


static INLINE int SFTP_GetSz(byte* buf, word32* sz,
        word32 lowerBound, word32 upperBound)
{
    int ret = WS_SUCCESS;

    if (buf == NULL || sz == NULL) {
        ret = WS_BAD_ARGUMENT;
    }

    if (ret == WS_SUCCESS) {
        word32 val;

        ato32(buf, &val);
        if (val < lowerBound || val > upperBound)
            ret = WS_BUFFER_E;
        else
            *sz = val;
    }

    return ret;
}


#ifndef NO_WOLFSSH_SERVER

/* sets up a general packet
 *
 * returns WS_SUCCESS on success
 */
static int SFTP_CreatePacket(WOLFSSH* ssh, byte type, byte* out, word32 outSz,
        byte* data, word32 dataSz)
{
    if (outSz < WOLFSSH_SFTP_HEADER + UINT32_SZ ||
            (data == NULL && dataSz > 0) ||
            out == NULL || ssh == NULL) {
        return WS_BAD_ARGUMENT;
    }

    if (SFTP_SetHeader(ssh, ssh->reqId, type, outSz - WOLFSSH_SFTP_HEADER, out)
            != WS_SUCCESS) {
        return WS_FATAL_ERROR;
    }
    c32toa(outSz - WOLFSSH_SFTP_HEADER - UINT32_SZ, out + WOLFSSH_SFTP_HEADER);
    if (data) {
        if (dataSz + UINT32_SZ + WOLFSSH_SFTP_HEADER > outSz) {
            WLOG(WS_LOG_SFTP, "Data size was too large for packet buffer");
            return WS_BUFFER_E;
        }
        WMEMCPY(out + UINT32_SZ + WOLFSSH_SFTP_HEADER, data, dataSz);
    }
    return WS_SUCCESS;
}


/* unique from other packets because the request ID is not also sent.
 *
 * returns WS_SUCCESS on success
 */
static int SFTP_ServerRecvInit(WOLFSSH* ssh) {
    enum {
        RECV_INIT_SIZE = LENGTH_SZ + MSG_ID_SZ + UINT32_SZ
    };

    int ret;
    byte id;
    word32 sz = 0;
    word32 version = 0;
    WS_SFTP_RECV_INIT_STATE *state;

    state = ssh->recvInitState;
    if (state == NULL) {
        state = (WS_SFTP_RECV_INIT_STATE*)WMALLOC(
                sizeof(WS_SFTP_RECV_INIT_STATE),
                ssh->ctx->heap, DYNTYPE_SFTP_STATE);
        if (state == NULL) {
            ssh->error = WS_MEMORY_E;
            return WS_FATAL_ERROR;
        }
        WMEMSET(state, 0, sizeof(WS_SFTP_RECV_INIT_STATE));
        ssh->recvInitState = state;
    }

    switch (ssh->sftpState) {
        case SFTP_BEGIN:
            ret = wolfSSH_SFTP_buffer_read(ssh,
                    &state->buffer, RECV_INIT_SIZE);
            if (ret < 0) {
                return WS_FATAL_ERROR;
            }

            if (ret < WOLFSSH_SFTP_HEADER) {
                WLOG(WS_LOG_SFTP, "Unable to read SFTP INIT message");
                return WS_FATAL_ERROR;
            }

            if (SFTP_GetSz(state->buffer.data, &sz, MSG_ID_SZ + UINT32_SZ,
                        WOLFSSH_MAX_SFTP_RECV) != WS_SUCCESS) {
                wolfSSH_SFTP_ClearState(ssh, STATE_ID_ALL);
                return WS_BUFFER_E;
            }

            /* compare versions supported */
            id = state->buffer.data[LENGTH_SZ];
            if (id != WOLFSSH_FTP_INIT) {
                WLOG(WS_LOG_SFTP, "Unexpected SFTP type received");
                wolfSSH_SFTP_ClearState(ssh, STATE_ID_ALL);
                return WS_BUFFER_E;
            }

            ato32(state->buffer.data + LENGTH_SZ + MSG_ID_SZ, &version);
            /* versions greater than WOLFSSH_SFTP_VERSION should fall back to
             * ours versions less than WOLFSSH_SFTP_VERSION we should bail out
             * on or implement a fall back */
            if (version < WOLFSSH_SFTP_VERSION) {
                WLOG(WS_LOG_SFTP,
                        "Unsupported SFTP version, sending version 3");
                wolfSSH_SFTP_ClearState(ssh, STATE_ID_ALL);
                return WS_VERSION_E;
            }

            wolfSSH_SFTP_buffer_free(ssh, &state->buffer);

            state->extSz = sz - MSG_ID_SZ - UINT32_SZ;
            ssh->sftpState = SFTP_EXT;
            FALL_THROUGH;

        case SFTP_EXT:
            /* silently ignore extensions if not supported */
            if (state->extSz > 0) {
                ret = wolfSSH_SFTP_buffer_read(ssh,
                        &state->buffer, state->extSz);
                if (ret < 0) {
                    return WS_FATAL_ERROR;
                }

                if (ret < (int)state->extSz) {
                    WLOG(WS_LOG_SFTP, "Unable to read SFTP INIT extensions");
                    return WS_FATAL_ERROR;
                }

                wolfSSH_SFTP_buffer_free(ssh, &state->buffer);
            }
    }

    ssh->reqId++;
    return WS_SUCCESS;
}


/* unique from SendPacketType because the request ID is not also sent.
 *
 * returns WS_SUCCESS on success
 */
static int SFTP_ServerSendInit(WOLFSSH* ssh) {
    int  ret;
    byte buf[LENGTH_SZ + MSG_ID_SZ + UINT32_SZ];

    c32toa(MSG_ID_SZ + UINT32_SZ, buf);
    buf[LENGTH_SZ] = WOLFSSH_FTP_VERSION;

    /* version */
    c32toa((word32)WOLFSSH_SFTP_VERSION, buf + LENGTH_SZ + MSG_ID_SZ);
    if ((ret = wolfSSH_stream_send(ssh, buf, sizeof(buf))) != sizeof(buf)) {
        return ret;
    }
    return WS_SUCCESS;
}


/* @TODO
 * state machine for SFTP protocol
 * returns WS_SFTP_COMPLETE on success
 */
int wolfSSH_SFTP_accept(WOLFSSH* ssh)
{
    int ret = WS_FATAL_ERROR;

    if (ssh == NULL) {
        return WS_BAD_ARGUMENT;
    }

    if (ssh->error == WS_WANT_READ || ssh->error == WS_WANT_WRITE)
        ssh->error = WS_SUCCESS;

    /* The grant is what says this session may be served, so it is asked
     * for in every accept state. Below the user-auth stop the legacy
     * branch would run the handshake itself, which in this mode returns
     * with no channel open at all; at the stop or past it there is no
     * accept() left that could have checked anything. */
    if (ssh->appChannels) {
        /* Application-driven mode parks accept() here for good, so the
         * sftp grant it would have checked is the application's subsystem
         * callback: serve only a session channel it granted sftp on. The
         * request having named sftp is not enough, so this asks for the
         * grant as well -- unlike wolfSSH_accept()'s divert, which reads
         * only the type and command. The name matches whole, length
         * and bytes: sftpx, or sftp with an embedded NUL, is some
         * other subsystem. */
        const WOLFSSH_CHANNEL* channel = ssh->channelList;

        if (channel == NULL || !channel->sessionGranted
                || channel->sessionType != WOLFSSH_SESSION_SUBSYSTEM
                || channel->command == NULL
                || channel->commandSz != (word32)WSTRLEN("sftp")
                || WSTRCMP(channel->command, "sftp") != 0) {
            WLOG(WS_LOG_SFTP, "No sftp subsystem granted on the session");
            return WS_INVALID_STATE_E;
        }
    }
    /* check accept is done, if not call wolfSSH accept */
    else if (ssh->acceptState < ACCEPT_CLIENT_SESSION_ESTABLISHED) {
        byte name[] = "sftp";

        WLOG(WS_LOG_SFTP, "Trying to do SSH accept first");
        if ((ret = wolfSSH_SetChannelType(ssh, WOLFSSH_SESSION_SUBSYSTEM,
                            name, sizeof(name) - 1)) != WS_SUCCESS) {
            WLOG(WS_LOG_SFTP, "Unable to set subsystem channel type");
            return ret;
        }

        if ((ret = wolfSSH_accept(ssh)) != WS_SUCCESS) {
            return ret;
        }
    }

    switch (ssh->sftpState) {
        case SFTP_BEGIN:
        case SFTP_EXT:
            ret = SFTP_ServerRecvInit(ssh);
            if (ret != WS_SUCCESS) {
                if (!NoticeError(ssh)) {
                    wolfSSH_SFTP_ClearState(ssh, STATE_ID_ALL);
                }
                return ret;
            }
            ssh->sftpState = SFTP_RECV;
            FALL_THROUGH;

        case SFTP_RECV:
            ret = SFTP_ServerSendInit(ssh);
            if (ret != WS_SUCCESS) {
                return ret;
            }
            ssh->sftpState = SFTP_DONE;
            WLOG(WS_LOG_SFTP, "SFTP connection established");
            wolfSSH_SFTP_ClearState(ssh, STATE_ID_RECV_INIT);
            ret = WS_SFTP_COMPLETE;
            break;

        default:
            ret = WS_FATAL_ERROR;
    }

    return ret;
}


/* store a buffer to send from wolfSSH_SFTP_read. Free's previous data in
 * ssh->recvState and takes over control of "buf"
 */
static void wolfSSH_SFTP_RecvSetSend(WOLFSSH* ssh, byte* buf, int sz)
{
    WS_SFTP_RECV_STATE* state = NULL;

    if (ssh == NULL || sz < 0 || buf == NULL) {
        return;
    }

    state = ssh->recvState;
    if (state == NULL) {
        return;
    }
    WLOG(WS_LOG_SFTP, "Loading up send buffer");

    /* free up existing data if needed */
    if (buf != state->buffer.data && state->buffer.data != NULL) {
#ifndef WOLFSSH_NO_SFTP_BUFFER_ZERO
        WS_FORCEZERO(state->buffer.data, state->buffer.sz);
#endif
        WFREE(state->buffer.data, ssh->ctx->heap, DYNTYPE_BUFFER);
        state->buffer.data = NULL;
    }

    /* take over control of buffer */
    state->buffer.data = buf;
    state->buffer.sz   = sz;
    state->toSend = 1;
}


/* Getter function for data pointer */
static byte* wolfSSH_SFTP_RecvGetData(WOLFSSH* ssh)
{
    if (ssh && ssh->recvState)
        return ssh->recvState->buffer.data;
    return NULL;
}


/* Root length without trailing separators, "/" kept; over 1 is confined. */
static word32 SFTP_ConfineLen(const char* root)
{
    word32 len = 0;

    if (root != NULL) {
        len = (word32)WSTRLEN(root);
        while (len > 1 && WOLFSSH_SFTP_IS_DELIM(root[len - 1])) {
            len--;
        }
    }
    return len;
}


/* Returns WS_PERMISSIONS if canonical path s is outside the confine root. */
static int SFTP_CheckConfined(WOLFSSH* ssh, char* s)
{
    int    ret = WS_SUCCESS;
    const char* confinePath = ssh->sftpConfinePath;
    word32 cpLen = SFTP_ConfineLen(confinePath);
    word32 sLen = (word32)WSTRLEN(s);

    if (confinePath == NULL) {
        return WS_SUCCESS;
    }

    if (cpLen > 1) {
        /* Constant time over the whole root. Windows folds ASCII case, as the
         * root keeps GetCurrentDirectoryA()'s case. */
        if (sLen < cpLen) {
            ret = WS_PERMISSIONS;
        }
        else {
            int diff;
#ifdef USE_WINDOWS_API
            word32 i;
            byte   a, b;

            diff = 0;
            for (i = 0; i < cpLen; i++) {
                a = (byte)s[i];
                b = (byte)confinePath[i];
                a = (byte)(a | (((byte)(a - 'A') < 26) << 5));
                b = (byte)(b | (((byte)(b - 'A') < 26) << 5));
                diff |= a ^ b;
            }
#else
            diff = wolfSSH_ConstantCompare((const byte*)s,
                    (const byte*)confinePath, cpLen);
#endif
            diff |= (s[cpLen] != '\0' && !WOLFSSH_SFTP_IS_DELIM(s[cpLen]));
            if (diff != 0) {
                ret = WS_PERMISSIONS;
            }
        }
    }
    else {
        /* root is "/", the whole filesystem: unconfined, but still only
         * absolute paths are accepted */
        if (s[0] == '\0' || !WOLFSSH_SFTP_IS_DELIM(s[0])) {
            ret = WS_PERMISSIONS;
        }
    }

#ifdef WOLFSSH_HAVE_SYMLINK
    if (ret == WS_SUCCESS && cpLen > 1) {
        /* RealPath does not resolve links, so reject any link below the
         * root. A missing leaf is allowed so creates work. */
        word32 i;
        char   saved;

        for (i = cpLen + 1; i <= sLen && ret == WS_SUCCESS; i++) {
            if (i != sLen && !WOLFSSH_SFTP_IS_DELIM(s[i])) {
                continue;
            }
            saved = s[i];
            s[i] = '\0';
            if (wIsSymlink(s)) {
                ret = WS_PERMISSIONS;
            }
            s[i] = saved;
        }
    }
#endif /* WOLFSSH_HAVE_SYMLINK */

    return ret;
}


/* What relative requests resolve against: the start path, or the root when
 * a confined start path is outside it or goes through a link. */
static const char* SFTP_StartPath(WOLFSSH* ssh)
{
    const char* start = ssh->sftpDefaultPath;
    char s[WOLFSSH_MAX_FILENAME];

    if (start != NULL && SFTP_ConfineLen(ssh->sftpConfinePath) > 1) {
        WSTRNCPY(s, start, sizeof(s) - 1);
        s[sizeof(s) - 1] = '\0';
        if (SFTP_CheckConfined(ssh, s) != WS_SUCCESS) {
            start = ssh->sftpConfinePath;
        }
    }

    return start;
}


/* returns WS_SUCCESS on success */
static int wolfSSH_SFTP_RecvRealPath(WOLFSSH* ssh, int reqId, byte* data,
        int maxSz)
{
    WS_SFTP_FILEATRB atr;
    char  r[WOLFSSH_MAX_FILENAME];
    char  s[WOLFSSH_MAX_FILENAME];
    word32 rSz, sSz;
    word32 lidx = 0;
    int    ret = 0;
    byte* out;
    word32 outSz = 0;
    const byte* str;

    WLOG(WS_LOG_SFTP, "Receiving WOLFSSH_FTP_REALPATH");

    if (ssh == NULL) {
        WLOG(WS_LOG_SFTP, "Bad argument passed in");
        return WS_BAD_ARGUMENT;
    }

    if (GetStringRef(&rSz, &str, data, (word32)maxSz, &lidx) != WS_SUCCESS) {
        return SFTP_SendBadMessage(ssh, reqId);
    }
    if (rSz >= WOLFSSH_MAX_FILENAME) {
        WLOG(WS_LOG_SFTP, "Real Path Request too long");
        ret = SFTP_SendStatus(ssh, WOLFSSH_FTP_FAILURE, reqId,
                "Real Path Error");
        return (ret == WS_SUCCESS) ? WS_BUFFER_E : ret;
    }
    if (rSz > 0)
        WMEMCPY(r, str, rSz);
    r[rSz] = '\0';
    WLOG(WS_LOG_SFTP, "Real Path Request = %s", r);

    /* If the start path isn't set, try to get it. Only the start path - a
     * first REALPATH must not confine a session the server left unconfined. */
    if (ssh->sftpDefaultPath == NULL) {
        char wd[WOLFSSH_MAX_FILENAME];

        WMEMSET(wd, 0, WOLFSSH_MAX_FILENAME);
        ret = WS_SUCCESS;

        #ifdef WOLFSSH_ZEPHYR
        WSTRNCPY(wd, CONFIG_WOLFSSH_SFTP_DEFAULT_DIR, WOLFSSH_MAX_FILENAME);
        #elif !defined(USE_WINDOWS_API)
        if (WGETCWD(ssh->fs, wd, sizeof(wd)-1) == NULL) {
            ret = WS_INVALID_PATH_E;
        }
        #else
        if (GetCurrentDirectoryA(sizeof(wd)-1, wd) == 0) {
            ret = WS_INVALID_PATH_E;
        }
        #endif

        if (ret == WS_SUCCESS) {
            wd[sizeof(wd) - 1] = 0;
            ret = wolfSSH_RealPath(NULL, wd, s, sizeof s);
        }
        if (ret == WS_SUCCESS) {
            ret = wolfSSH_SFTP_SetDefaultPath(ssh, s);
        }
    }

    /* If the start path still isn't set, send error to peer. */
    if (ssh->sftpDefaultPath == NULL) {
        WLOG(WS_LOG_SFTP, "Unable to get current working directory");
        if (wolfSSH_SFTP_CreateStatus(ssh, WOLFSSH_FTP_FAILURE, reqId,
                "Directory error", "English", NULL, &outSz)
                != WS_SIZE_ONLY) {
            return WS_FATAL_ERROR;
        }
        out = (byte*) WMALLOC(outSz, ssh->ctx->heap, DYNTYPE_BUFFER);
        if (out == NULL) {
            return WS_MEMORY_E;
        }
        if (wolfSSH_SFTP_CreateStatus(ssh, WOLFSSH_FTP_FAILURE, reqId,
                "Directory error", "English", out, &outSz)
                != WS_SUCCESS) {
            WFREE(out, ssh->ctx->heap, DYNTYPE_BUFFER);
            return WS_FATAL_ERROR;
        }
        /* take over control of buffer */
        wolfSSH_SFTP_RecvSetSend(ssh, out, outSz);
        return ret;
    }

    ret = wolfSSH_RealPath(SFTP_StartPath(ssh), r, s, sizeof s);
    if (ret != WS_SUCCESS) {
        int rc;

        WLOG(WS_LOG_SFTP, "Unable to resolve Real Path");
        rc = SFTP_SendStatus(ssh, WOLFSSH_FTP_FAILURE, reqId,
                "Real Path Error");
        return (rc == WS_SUCCESS) ? ret : rc;
    }
    sSz = (word32)WSTRLEN(s);

    WLOG(WS_LOG_SFTP, "Real Path Directory = %s", s);

    /* name only what the other requests would accept */
    if (SFTP_CheckConfined(ssh, s) != WS_SUCCESS) {
        WLOG(WS_LOG_SFTP, "Real Path outside the confinement root");
        outSz = 0;
        if (wolfSSH_SFTP_CreateStatus(ssh, WOLFSSH_FTP_PERMISSION, reqId,
                "Permission denied", "English", NULL, &outSz)
                != WS_SIZE_ONLY) {
            return WS_FATAL_ERROR;
        }
        out = (byte*)WMALLOC(outSz, ssh->ctx->heap, DYNTYPE_BUFFER);
        if (out == NULL) {
            return WS_MEMORY_E;
        }
        if (wolfSSH_SFTP_CreateStatus(ssh, WOLFSSH_FTP_PERMISSION, reqId,
                "Permission denied", "English", out, &outSz)
                != WS_SUCCESS) {
            WFREE(out, ssh->ctx->heap, DYNTYPE_BUFFER);
            return WS_FATAL_ERROR;
        }
        wolfSSH_SFTP_RecvSetSend(ssh, out, outSz);
        return WS_BAD_FILE_E;
    }

    /* send response */
    outSz = WOLFSSH_SFTP_HEADER + (UINT32_SZ * 3) + (sSz * 2);
    WMEMSET(&atr, 0, sizeof(WS_SFTP_FILEATRB));
    outSz += SFTP_AttributesSz(ssh, &atr);
    lidx = 0;

    /* reuse state buffer if large enough */
    out = (outSz > (word32)maxSz)?
            (byte*)WMALLOC(outSz, ssh->ctx->heap, DYNTYPE_BUFFER) :
            wolfSSH_SFTP_RecvGetData(ssh);
    if (out == NULL) {
        return WS_MEMORY_E;
    }

    if (SFTP_SetHeader(ssh, reqId, WOLFSSH_FTP_NAME,
                outSz - WOLFSSH_SFTP_HEADER, out) != WS_SUCCESS) {
        /* only free "out" when it was allocated here, otherwise it is the
         * state buffer owned by "ssh" */
        if (outSz > (word32)maxSz) {
            WFREE(out, ssh->ctx->heap, DYNTYPE_BUFFER);
        }
        return WS_BUFFER_E;
    }
    lidx += WOLFSSH_SFTP_HEADER;

    /* set number of files */
    c32toa(1, out + lidx); lidx += UINT32_SZ; /* only sending one file name */

    /* set file name size and string */
    c32toa(sSz, out + lidx); lidx += UINT32_SZ;
    WMEMCPY(out + lidx, s, sSz); lidx += sSz;

    /* set long name size and string */
    c32toa(sSz, out + lidx); lidx += UINT32_SZ;
    WMEMCPY(out + lidx, s, sSz); lidx += sSz;

    /* set attributes */
    SFTP_SetAttributes(ssh, out + lidx, outSz - lidx, &atr);

    /* set send out buffer, "out" buffer is taken over by "ssh" */
    wolfSSH_SFTP_RecvSetSend(ssh, out, outSz);
    return WS_SUCCESS;
}


/* Look for incoming packet and handle it
 *
 * returns WS_SUCCESS on success
 */
int wolfSSH_SFTP_read(WOLFSSH* ssh)
{
    int maxSz, ret = WS_SUCCESS;
    WS_SFTP_RECV_STATE* state = NULL;

    WLOG(WS_LOG_SFTP, "Entering wolfSSH_SFTP_read()");

    if (ssh == NULL)
        return WS_BAD_ARGUMENT;

    if (ssh->error == WS_WANT_READ || ssh->error == WS_WANT_WRITE)
        ssh->error = WS_SUCCESS;

    state = ssh->recvState;
    if (state == NULL) {
        state = (WS_SFTP_RECV_STATE*)WMALLOC(sizeof(WS_SFTP_RECV_STATE),
                ssh->ctx->heap, DYNTYPE_SFTP_STATE);
        if (state == NULL) {
            ssh->error = WS_MEMORY_E;
            return WS_FATAL_ERROR;
        }
        WMEMSET(state, 0, sizeof(WS_SFTP_RECV_STATE));
        ssh->recvState = state;
        state->state = STATE_RECV_READ;
    }

    switch (state->state) {
        case STATE_RECV_READ:
            /* Wait for packet to come in then handle it, maxSz is the size of
             * packet expected to come. */
            ret = SFTP_GetHeader(ssh, (word32*)&state->reqId,
                    &state->type, &state->buffer, WOLFSSH_MAX_SFTP_PACKET);
            if (SFTP_CheckRecvSz(ret) != WS_SUCCESS) {
                /* If no lower layer left a reason (ssh->error == 0), the header
                 * parsed but the declared body length is zero, so record
                 * WS_BUFFER_E.
                 * This keeps the caller from seeing ret == WS_FATAL_ERROR with
                 * ssh->error == 0 and misclassifying it as a clean close via the
                 * channel-EOF fallback. Genuine header-read failures set
                 * ssh->error themselves (WS_WANT_READ to retry, WS_EOF on close,
                 * or a transport error) and are left untouched. */
                if (ssh->error == WS_SUCCESS) {
                    ssh->error = WS_BUFFER_E;
                }
                return WS_FATAL_ERROR;
            }
            if (wolfSSH_SFTP_buffer_create(ssh, &state->buffer, ret) !=
                    WS_SUCCESS) {
                return WS_MEMORY_E;
            }
            ssh->reqId  = state->reqId;

            state->state = STATE_RECV_DO;
            FALL_THROUGH;

        case STATE_RECV_DO:
            ret = wolfSSH_SFTP_buffer_read(ssh, &state->buffer,
                    state->buffer.sz);
            if (ret < 0) {
                if (NoticeError(ssh)) {
                    /* keep state for returning to */
                    ret = WS_FATAL_ERROR;
                }
                else {
                    wolfSSH_SFTP_ClearState(ssh, STATE_ID_RECV);
                }
                return ret;
            }

            switch (state->type) {
                case WOLFSSH_FTP_REALPATH:
                    ret = wolfSSH_SFTP_RecvRealPath(ssh, state->reqId,
                            wolfSSH_SFTP_buffer_data(&state->buffer),
                            wolfSSH_SFTP_buffer_size(&state->buffer));
                    break;

                case WOLFSSH_FTP_RMDIR:
                    ret = wolfSSH_SFTP_RecvRMDIR(ssh, state->reqId,
                            wolfSSH_SFTP_buffer_data(&state->buffer),
                            wolfSSH_SFTP_buffer_size(&state->buffer));
                    break;

                case WOLFSSH_FTP_MKDIR:
                    ret = wolfSSH_SFTP_RecvMKDIR(ssh, state->reqId,
                            wolfSSH_SFTP_buffer_data(&state->buffer),
                            wolfSSH_SFTP_buffer_size(&state->buffer));
                    break;

                case WOLFSSH_FTP_STAT:
                    ret = wolfSSH_SFTP_RecvSTAT(ssh, state->reqId,
                            wolfSSH_SFTP_buffer_data(&state->buffer),
                            wolfSSH_SFTP_buffer_size(&state->buffer));
                    break;

                case WOLFSSH_FTP_LSTAT:
                    ret = wolfSSH_SFTP_RecvLSTAT(ssh, state->reqId,
                            wolfSSH_SFTP_buffer_data(&state->buffer),
                            wolfSSH_SFTP_buffer_size(&state->buffer));
                    break;

                case WOLFSSH_FTP_FSTAT:
                    ret = wolfSSH_SFTP_RecvFSTAT(ssh, state->reqId,
                            wolfSSH_SFTP_buffer_data(&state->buffer),
                            wolfSSH_SFTP_buffer_size(&state->buffer));
                    break;

                case WOLFSSH_FTP_OPEN:
                    ret = wolfSSH_SFTP_RecvOpen(ssh, state->reqId,
                            wolfSSH_SFTP_buffer_data(&state->buffer),
                            wolfSSH_SFTP_buffer_size(&state->buffer));
                    break;

                case WOLFSSH_FTP_READ:
                    ret = wolfSSH_SFTP_RecvRead(ssh, state->reqId,
                            wolfSSH_SFTP_buffer_data(&state->buffer),
                            wolfSSH_SFTP_buffer_size(&state->buffer));
                    break;

                case WOLFSSH_FTP_WRITE:
                    ret = wolfSSH_SFTP_RecvWrite(ssh, state->reqId,
                            wolfSSH_SFTP_buffer_data(&state->buffer),
                            wolfSSH_SFTP_buffer_size(&state->buffer));
                    break;

                case WOLFSSH_FTP_CLOSE:
                    ret = wolfSSH_SFTP_RecvClose(ssh, state->reqId,
                            wolfSSH_SFTP_buffer_data(&state->buffer),
                            wolfSSH_SFTP_buffer_size(&state->buffer));
                    break;

                case WOLFSSH_FTP_REMOVE:
                    ret = wolfSSH_SFTP_RecvRemove(ssh, state->reqId,
                            wolfSSH_SFTP_buffer_data(&state->buffer),
                            wolfSSH_SFTP_buffer_size(&state->buffer));
                    break;

                case WOLFSSH_FTP_RENAME:
                    ret = wolfSSH_SFTP_RecvRename(ssh, state->reqId,
                            wolfSSH_SFTP_buffer_data(&state->buffer),
                            wolfSSH_SFTP_buffer_size(&state->buffer));
                    break;
            #if !defined(_WIN32_WCE) && !defined(WOLFSSH_ZEPHYR) && \
                !defined(WOLFSSH_FATFS)
                case WOLFSSH_FTP_SETSTAT:
                    ret = wolfSSH_SFTP_RecvSetSTAT(ssh, state->reqId,
                            wolfSSH_SFTP_buffer_data(&state->buffer),
                            wolfSSH_SFTP_buffer_size(&state->buffer));
                    break;
                case WOLFSSH_FTP_FSETSTAT:
                    ret = wolfSSH_SFTP_RecvFSetSTAT(ssh, state->reqId,
                            wolfSSH_SFTP_buffer_data(&state->buffer),
                            wolfSSH_SFTP_buffer_size(&state->buffer));
                    break;
            #endif

            #ifndef NO_WOLFSSH_DIR
                case WOLFSSH_FTP_OPENDIR:
                    ret = wolfSSH_SFTP_RecvOpenDir(ssh, state->reqId,
                            wolfSSH_SFTP_buffer_data(&state->buffer),
                            wolfSSH_SFTP_buffer_size(&state->buffer));
                    break;

                case WOLFSSH_FTP_READDIR:
                    ret = wolfSSH_SFTP_RecvReadDir(ssh, state->reqId,
                            wolfSSH_SFTP_buffer_data(&state->buffer),
                            wolfSSH_SFTP_buffer_size(&state->buffer));
                    break;
            #endif

                default:
                    WLOG(WS_LOG_SFTP, "Unknown packet type [%d] received",
                            state->type);
                    if (wolfSSH_SFTP_CreateStatus(ssh, WOLFSSH_FTP_UNSUPPORTED,
                                state->reqId,
                                "Unknown/Unsupported packet type",
                                "English", NULL, (word32*)&maxSz)
                            != WS_SIZE_ONLY) {
                        wolfSSH_SFTP_ClearState(ssh, STATE_ID_RECV);
                        return WS_FATAL_ERROR;
                    }


                    if (maxSz > (int)wolfSSH_SFTP_buffer_size(&state->buffer)) {
                        if (wolfSSH_SFTP_buffer_create(ssh, &state->buffer,
                                    maxSz) != WS_SUCCESS) {
                            wolfSSH_SFTP_ClearState(ssh, STATE_ID_RECV);
                            return WS_FATAL_ERROR;
                        }
                    }

                    maxSz = (int)wolfSSH_SFTP_buffer_size(&state->buffer);
                    ret = wolfSSH_SFTP_CreateStatus(ssh, WOLFSSH_FTP_UNSUPPORTED,
                            state->reqId,
                            "Unknown/Unsupported packet type", "English",
                            wolfSSH_SFTP_buffer_data(&state->buffer),
                            (word32*)(&maxSz));

                    if (ret == WS_SUCCESS) {
                        ret = wolfSSH_SFTP_buffer_set_size(&state->buffer,
                                (word32)maxSz);
                    }

                    if (ret == WS_SUCCESS) {
                        /* set send out buffer, state data is taken by ssh */
                        wolfSSH_SFTP_RecvSetSend(ssh,
                            wolfSSH_SFTP_buffer_data(&state->buffer),
                            wolfSSH_SFTP_buffer_size(&state->buffer));
                    }
            }

            /* break out if encountering an error with nothing stored to send */
            if (ret < 0 && !state->toSend) {
                if (!NoticeError(ssh)) {
                    wolfSSH_SFTP_ClearState(ssh, STATE_ID_RECV);
                }
                return ret;
            }
            state->buffer.idx   = 0;
            state->state = STATE_RECV_SEND;
            FALL_THROUGH;

        case STATE_RECV_SEND:
            if (state->toSend) {
                ret = wolfSSH_SFTP_buffer_send(ssh, &state->buffer);
                if (ret < 0) {
                    if (ret == WS_REKEYING || ssh->error == WS_REKEYING) {
                        return WS_REKEYING;
                    }
                    if (ssh->error != WS_WANT_READ &&
                            ssh->error != WS_WANT_WRITE &&
                            ssh->error != WS_WINDOW_FULL) {
                        wolfSSH_SFTP_ClearState(ssh, STATE_ID_RECV);
                    }
                    return WS_FATAL_ERROR;
                }
                /* Resume if the request is only partially sent or is still
                 * queued in the SSH output buffer waiting to be flushed. */
                ret = wolfSSH_SFTP_buffer_send_finish(ssh, &state->buffer);
                if (ret != WS_SUCCESS) {
                    return (ret == WS_REKEYING) ? WS_REKEYING : WS_FATAL_ERROR;
                }
                state->toSend = 0;
            }
            wolfSSH_SFTP_ClearState(ssh, STATE_ID_RECV);
            return ret;

        default:
            WLOG(WS_LOG_SFTP, "Unknown SFTP read state");
            wolfSSH_SFTP_ClearState(ssh, STATE_ID_RECV);
            return WS_FATAL_ERROR;

    }
}


/* Create a status packet
 *
 * structure of status packet is as follows
 * {
 *  uint32 error code
 *  string error msg
 *  string language
 * }
 *
 * If out == NULL then outSz is set to the size of buffer required.
 *  WS_SIZE_ONLY is returned in this case.
 *
 * returns WS_SUCCESS on success
 */
int wolfSSH_SFTP_CreateStatus(WOLFSSH* ssh, word32 status, word32 reqId,
        const char* reason, const char* lang, byte* out, word32* outSz)
{
    word32 sz;
    word32 maxSz;
    word32 idx = 0;

    if (ssh == NULL || outSz == NULL) {
        return WS_BAD_ARGUMENT;
    }

    maxSz = WOLFSSH_SFTP_HEADER + (UINT32_SZ * 3);
    if (reason != NULL) {
        maxSz += (word32)WSTRLEN(reason);
    }
    if (lang != NULL) {
        maxSz += (word32)WSTRLEN(lang);
    }

    if (out == NULL) {
        *outSz = maxSz;
        return WS_SIZE_ONLY;
    }

    if (maxSz > *outSz) {
        WLOG(WS_LOG_SFTP, "Not enough room in buffer for status packet");
        return WS_BUFFER_E;
    }

    idx += WOLFSSH_SFTP_HEADER;
    if (SFTP_SetHeader(ssh, reqId, WOLFSSH_FTP_STATUS, maxSz - idx, out)
            != WS_SUCCESS) {
        return WS_FATAL_ERROR;
    }
    c32toa(status, out + idx); idx += UINT32_SZ;

    sz = (reason != NULL)? (int)WSTRLEN(reason): 0;
    if (sz + idx + UINT32_SZ > maxSz) {
        return WS_BUFFER_E;
    }

    c32toa(sz, out + idx); idx += UINT32_SZ;
    if (reason != NULL) {
        WMEMCPY(out + idx, reason, sz); idx += sz;
    }

    sz = (lang != NULL)? (int)WSTRLEN(lang): 0;
    if (sz + idx + UINT32_SZ > maxSz) {
        return WS_BUFFER_E;
    }

    c32toa(sz, out + idx); idx += UINT32_SZ;
    if (lang != NULL) {
        WMEMCPY(out + idx, lang, sz);
    }
    *outSz = idx + sz;

    return WS_SUCCESS;
}


/*
 * This is a wrapper around the function wolfSSH_RealPath. Since it modifies
 * the source path value, copy the path from the data stream into a local
 * array and use that as the source.
 *
 * A relative request resolves against the session's start path; the result
 * must stay inside the confinement root, when one is set (see wolfsftp.h).
 *
 * @param ssh  session supplying the start path and the confinement root
 * @param data input data stream at the location of the path name
 * @param sz   size of the path name in bytes
 * @param s    destination buffer for the Real Path
 * @param sSz  size of s in bytes
 * @return     0 for success or negative error code
 */
static int GetAndCleanPath(WOLFSSH* ssh,
        const byte* data, word32 sz, char* s, word32 sSz)
{
    int    ret;
    char   r[WOLFSSH_MAX_FILENAME];

    if (sz >= sizeof r)
        return WS_BUFFER_E;
    if (sz > 0)
        WMEMCPY(r, data, sz);
    r[sz] = '\0';

    ret = wolfSSH_RealPath(SFTP_StartPath(ssh), r, s, sSz);
    if (ret == WS_SUCCESS) {
        ret = SFTP_CheckConfined(ssh, s);
    }

    return ret;
}


/* Needs a search-only open: O_RDONLY would demand read permission on each
 * directory. */
#if defined(WOLFSSH_HAVE_DIRFD) && defined(WOLFSSH_HAVE_SYMLINK) && \
    defined(O_NOFOLLOW) && (defined(O_SEARCH) || defined(O_PATH))
#define WOLFSSH_SFTP_OPEN_BENEATH

/* Opens path walking from the confine root with O_NOFOLLOW, refusing a link
 * swapped in after the check. Returns -1 with errno set on failure. */
static WFD SFTP_OpenBeneath(WOLFSSH* ssh, const char* path, int flags,
        int mode)
{
    char   comp[WOLFSSH_MAX_FILENAME];
    const char* p;
    const char* end;
    word32 cpLen = SFTP_ConfineLen(ssh->sftpConfinePath);
    WFD    dfd;
    WFD    nfd;
    WFD    fd = -1;
    int    err;

    if (cpLen <= 1) {
        return WOPEN(ssh->fs, path, flags, mode);
    }
#ifdef WOLFSSH_TEST_INTERNAL
    if (ssh->testSftpPreOpen != NULL) {
        ssh->testSftpPreOpen(ssh->testSftpPreOpenCtx);
    }
#endif

    /* the root is trusted, as in SFTP_CheckConfined */
    dfd = WOPEN(ssh->fs, ssh->sftpConfinePath,
            WOLFSSH_O_SEARCH | WOLFSSH_O_DIRECTORY, 0);
    p = path + cpLen;
    while (dfd >= 0) {
        while (WOLFSSH_SFTP_IS_DELIM(*p)) {
            p++;
        }
        end = p;
        while (*end != '\0' && !WOLFSSH_SFTP_IS_DELIM(*end)) {
            end++;
        }
        if (end == p) {
            /* path is the root itself */
            fd = WOPENAT(ssh->fs, dfd, ".", flags | WOLFSSH_O_NOFOLLOW, mode);
            break;
        }
        WMEMCPY(comp, p, (word32)(end - p));
        comp[end - p] = '\0';
        p = end;
        while (WOLFSSH_SFTP_IS_DELIM(*p)) {
            p++;
        }
        if (*p == '\0') {
            fd = WOPENAT(ssh->fs, dfd, comp, flags | WOLFSSH_O_NOFOLLOW, mode);
            break;
        }
        nfd = WOPENAT(ssh->fs, dfd, comp, WOLFSSH_O_SEARCH |
                WOLFSSH_O_DIRECTORY | WOLFSSH_O_NOFOLLOW, 0);
        err = errno;
        WCLOSE(ssh->fs, dfd);
        errno = err;
        dfd = nfd;
    }
    if (dfd >= 0) {
        err = errno;
        WCLOSE(ssh->fs, dfd);
        errno = err;
    }

    return fd;
}

#ifndef NO_WOLFSSH_DIR
/* SFTP_OpenBeneath for WOPENDIR; returns 0 on success. */
static int SFTP_OpenDirBeneath(WOLFSSH* ssh, WDIR* dir, const char* path)
{
    WFD fd;
    int err;

    if (SFTP_ConfineLen(ssh->sftpConfinePath) <= 1) {
        return WOPENDIR(ssh->fs, ssh->ctx->heap, dir, path);
    }

    fd = SFTP_OpenBeneath(ssh, path, WOLFSSH_O_RDONLY | WOLFSSH_O_DIRECTORY,
            0);
    if (fd < 0) {
        return 1;
    }
    if (WFDOPENDIR(ssh->fs, dir, fd) != 0) {
        err = errno;
        WCLOSE(ssh->fs, fd);
        errno = err;
        return 1;
    }
    return 0;
}
#endif /* !NO_WOLFSSH_DIR */
#endif /* WOLFSSH_SFTP_OPEN_BENEATH */


/* Builds a status packet and queues it for send.
 * Returns WS_SUCCESS on success; ssh takes ownership of the allocated buffer. */
static int SFTP_SendStatus(WOLFSSH* ssh, byte type, int reqId, const char* msg)
{
    byte*  out;
    word32 outSz = 0;
    int    ret;

    ret = wolfSSH_SFTP_CreateStatus(ssh, type, reqId, msg,
            "English", NULL, &outSz);
    if (ret != WS_SIZE_ONLY) {
        return WS_FATAL_ERROR;
    }
    out = (byte*)WMALLOC(outSz, ssh->ctx->heap, DYNTYPE_BUFFER);
    if (out == NULL) {
        return WS_MEMORY_E;
    }
    ret = wolfSSH_SFTP_CreateStatus(ssh, type, reqId, msg,
            "English", out, &outSz);
    if (ret != WS_SUCCESS) {
        WFREE(out, ssh->ctx->heap, DYNTYPE_BUFFER);
        return WS_FATAL_ERROR;
    }
    wolfSSH_SFTP_RecvSetSend(ssh, out, outSz);
    return WS_SUCCESS;
}


/* Answers a request too short to parse with BAD_MESSAGE.
 * Returns WS_BUFFER_E once queued, else the send error. */
static int SFTP_SendBadMessage(WOLFSSH* ssh, int reqId)
{
    int ret;

    ret = SFTP_SendStatus(ssh, WOLFSSH_FTP_BADMSG, reqId, "Malformed Request");
    return (ret == WS_SUCCESS) ? WS_BUFFER_E : ret;
}


/* Status code for a file system call that just failed, from errno where the
 * file system sets it: NO_SUCH_FILE for a missing path, PERMISSION_DENIED for
 * a refused one, FAILURE otherwise. Without errno it is fallback. Call it
 * before anything else, a log line included, can change errno. */
static byte SFTP_FailStatus(byte fallback)
{
    byte type = fallback;

#ifdef WOLFSSH_SFTP_ERRNO
    switch (errno) {
        case ENOENT:
        case ENOTDIR:
            type = WOLFSSH_FTP_NOFILE;
            break;
        case EACCES:
        case EPERM:
            type = WOLFSSH_FTP_PERMISSION;
            break;
        default:
            type = WOLFSSH_FTP_FAILURE;
            break;
    }
#endif
    return type;
}


/* Handles packet to remove a directory
 *
 * returns WS_SUCCESS on success
 */
int wolfSSH_SFTP_RecvRMDIR(WOLFSSH* ssh, int reqId, byte* data, word32 maxSz)
{
    word32 strSz;
    const byte* str;
    int    ret = 0;
    char   dir[WOLFSSH_MAX_FILENAME];
    word32 idx = 0;
    byte   type;
    int    rc;

    char err[] = "Remove Directory Error";
    char suc[] = "Removed Directory";
    char per[] = "Permission denied";
    char* res  = NULL;

    if (ssh == NULL) {
        return WS_BAD_ARGUMENT;
    }

    WLOG(WS_LOG_SFTP, "Receiving WOLFSSH_FTP_RMDIR");

    if (GetStringRef(&strSz, &str, data, maxSz, &idx) != WS_SUCCESS) {
        return SFTP_SendBadMessage(ssh, reqId);
    }

    if (strSz == 0 || str[0] == '\0') {
        rc = SFTP_SendStatus(ssh, WOLFSSH_FTP_NOFILE, reqId, "No such file");
        return (rc == WS_SUCCESS) ? WS_BAD_FILE_E : rc;
    }

    ret = GetAndCleanPath(ssh, str, strSz, dir, sizeof(dir));
    if (ret != WS_SUCCESS && ret != WS_PERMISSIONS) {
        WLOG(WS_LOG_SFTP, "Unable to resolve directory path");
        rc = SFTP_SendStatus(ssh, WOLFSSH_FTP_FAILURE, reqId, err);
        return (rc == WS_SUCCESS) ? WS_BAD_FILE_E : rc;
    }

    if (ret == 0) {
    #ifndef USE_WINDOWS_API
        ret = WRMDIR(ssh->fs, dir);
    #else /* USE_WINDOWS_API */
        ret = WS_RemoveDirectoryA(dir, ssh->ctx->heap) == 0;
    #endif /* USE_WINDOWS_API */
    }

    if (ret == WS_PERMISSIONS) {
        res  = per;
        type = WOLFSSH_FTP_PERMISSION;
        ret  = WS_BAD_FILE_E;
    }
    else {
        res  = (ret != 0)? err : suc;
        type = (ret != 0)? WOLFSSH_FTP_FAILURE : WOLFSSH_FTP_OK;
        if (ret != 0) {
            WLOG(WS_LOG_SFTP, "Error removing directory %s", dir);
            ret  = WS_BAD_FILE_E;
        }
        else {
            ret  = WS_SUCCESS;
        }
    }

    /* keep the operation result on success; on a send failure propagate it so
     * a status-buffer allocation failure surfaces as WS_MEMORY_E */
    rc = SFTP_SendStatus(ssh, type, reqId, res);
    if (rc != WS_SUCCESS) {
        return rc;
    }
    return ret;
}


/* Handles packet to make a directory
 *
 * returns WS_SUCCESS on success
 */
int wolfSSH_SFTP_RecvMKDIR(WOLFSSH* ssh, int reqId, byte* data, word32 maxSz)
{
    WS_SFTP_FILEATRB atr;
    word32 strSz;
    const byte* str;
    int    ret;
    char   dir[WOLFSSH_MAX_FILENAME];
    word32 idx  = 0;
    byte   type;
    int    rc;

    char err[] = "Create Directory Error";
    char suc[] = "Created Directory";
    char per[] = "Permission denied";
    char bad[] = "Bad Attributes";
    char* res  = NULL;

    if (ssh == NULL) {
        return WS_BAD_ARGUMENT;
    }

    WLOG(WS_LOG_SFTP, "Receiving WOLFSSH_FTP_MKDIR");

    if (GetStringRef(&strSz, &str, data, maxSz, &idx) != WS_SUCCESS) {
        return SFTP_SendBadMessage(ssh, reqId);
    }

    ret = GetAndCleanPath(ssh, str, strSz, dir, sizeof(dir));
    if (ret != WS_SUCCESS && ret != WS_PERMISSIONS) {
        WLOG(WS_LOG_SFTP, "Unable to resolve directory path");
        rc = SFTP_SendStatus(ssh, WOLFSSH_FTP_FAILURE, reqId, err);
        return (rc == WS_SUCCESS) ? WS_BAD_FILE_E : rc;
    }

    if (ret == WS_SUCCESS) {
        if (SFTP_ParseRequestAttributes(ssh, &atr, data, &idx, maxSz)
                != WS_SUCCESS) {
            rc = SFTP_SendStatus(ssh, WOLFSSH_FTP_BADMSG, reqId, bad);
            return (rc == WS_SUCCESS) ? WS_BUFFER_E : rc;
        }
#ifndef USE_WINDOWS_API
#ifndef WOLFSSH_FATFS
        {
            word32 mode = 0755;
            if (atr.flags & WOLFSSH_FILEATRB_PERM) {
                mode = WOLFSSH_SFTP_SAFE_MODE(atr.per);
            }
            else {
                WLOG(WS_LOG_SFTP, "No permission attribute, using default");
            }
            ret = WMKDIR(ssh->fs, dir, mode);
        }
#else /* WOLFSSH_FATFS */
        /* WMKDIR for FatFS drops mode argument */
        ret = WMKDIR(ssh->fs, dir, 0);
#endif /* WOLFSSH_FATFS */
#else /* USE_WINDOWS_API */
        ret = WS_CreateDirectoryA(dir, ssh->ctx->heap) == 0;
#endif /* USE_WINDOWS_API */
    }

    if (ret == WS_PERMISSIONS) {
        res  = per;
        type = WOLFSSH_FTP_PERMISSION;
        ret  = WS_BAD_FILE_E;
    }
    else {
        res  = (ret != 0)? err : suc;
        type = (ret != 0)? WOLFSSH_FTP_FAILURE : WOLFSSH_FTP_OK;
        if (ret != 0) {
            WLOG(WS_LOG_SFTP, "Error creating directory %s", dir);
            ret  = WS_BAD_FILE_E;
        }
        else {
            ret  = WS_SUCCESS;
        }
    }

    /* keep the operation result on success; on a send failure propagate it so
     * a status-buffer allocation failure surfaces as WS_MEMORY_E */
    rc = SFTP_SendStatus(ssh, type, reqId, res);
    if (rc != WS_SUCCESS) {
        return rc;
    }
    return ret;
}


#ifdef WOLFSSH_FATFS
#ifndef WOLFSSH_FATFS_MAX_FILES
    #define WOLFSSH_FATFS_MAX_FILES 32
#endif


struct fd_entry {
    FIL f;
    int used;
};

#define O_ACCMODE (WOLFSSH_O_RDONLY | WOLFSSH_O_WRONLY)

static struct fd_entry fd_pool[WOLFSSH_FATFS_MAX_FILES];
int ff_open(const char *fname, int flag, int perm)
{
    int i;
    WOLFSSH_UNUSED(perm);
    PRINTF("\r\nfatFS open: %s", fname);

    /* Make sure the access mode is read or write. */
    if ((flag & O_ACCMODE) == 0) {
        return -1;
    }

    for (i = 0; i < WOLFSSH_FATFS_MAX_FILES; i++) {
        if (fd_pool[i].used == 0) {
            if (f_open(&(fd_pool[i].f), fname, (BYTE)flag) == FR_OK) {
                fd_pool[i].used = 1;
                PRINTF("\r\nfatFS open success: %d", i);
                return i;

            } else {
                return -1;
            }
        }
    }
    return -1;
}

int ff_close(int fd)
{
    if (fd < 0 || fd >= WOLFSSH_FATFS_MAX_FILES)
        return -1;
    f_close(&fd_pool[fd].f);
    if (fd_pool[fd].used)
        fd_pool[fd].used = 0;
    return 0;
}

int ff_pwrite(int fd, const byte *buffer, int sz)
{
    FIL *f;
    FRESULT ret;
    unsigned int rsz;

    if (fd < 0 || fd >= WOLFSSH_FATFS_MAX_FILES)
        return -1;
    f = &fd_pool[fd].f;
    if (fd_pool[fd].used == 0)
        return -1;
    ret = f_write(f, buffer, sz, &rsz);
    if (ret != FR_OK)
        return -1;
    return rsz;
}
int ff_pread(int fd, byte *buffer, int sz)
{
    FIL *f;
    FRESULT ret;
    unsigned int rsz;

    if (fd < 0 || fd >= WOLFSSH_FATFS_MAX_FILES)
        return -1;
    f = &fd_pool[fd].f;
    if (fd_pool[fd].used == 0)
        return -1;
    ret = f_read(f, buffer, sz, &rsz);
    if (ret != FR_OK)
        return -1;
    return rsz;
}


#endif /* WOLFSSH_FATFS */

#ifndef NO_WOLFSSH_SERVER

/* SFTP handle IDs are an opaque WOLFSSH_HANDLE_ID_SZ byte session value made
 * up of two big-endian word32s. */
static void SFTP_HandleIdDecode(const byte* in, word32 id[2])
{
    ato32(in, &id[0]);
    ato32(in + UINT32_SZ, &id[1]);
}


static void SFTP_HandleIdEncode(const word32 id[2], byte* out)
{
    c32toa(id[0], out);
    c32toa(id[1], out + UINT32_SZ);
}


/* Take the next session handle ID and advance the shared counter. */
static void SFTP_HandleIdNext(WOLFSSH* ssh, word32 id[2])
{
    id[0] = ssh->handleIdCount[0];
    id[1] = ssh->handleIdCount[1];
    AddAssign64(ssh->handleIdCount, 1);
}

#endif /* !NO_WOLFSSH_SERVER */

#ifdef USE_WINDOWS_API
/* dwCreationDisposition takes one enumerated value, not a bitmask, so
 * resolve CREAT/EXCL/TRUNC to a single disposition here. */
static DWORD SFTP_WinCreationDisp(word32 reason)
{
    DWORD disp;

    if (reason & WOLFSSH_FXF_CREAT) {
        if (reason & WOLFSSH_FXF_EXCL) {
            disp = CREATE_NEW;
        }
        else if (reason & WOLFSSH_FXF_TRUNC) {
            disp = CREATE_ALWAYS;
        }
        else {
            disp = OPEN_ALWAYS;
        }
    }
    else {
        /* TRUNCATE_EXISTING requires GENERIC_WRITE in dwDesiredAccess or
         * CreateFile() fails with ERROR_INVALID_PARAMETER. TRUNC without
         * WRITE is deliberately ignored and the open succeeds untruncated,
         * as O_RDONLY|O_TRUNC does on most POSIX systems. */
        if ((reason & WOLFSSH_FXF_TRUNC) && (reason & WOLFSSH_FXF_WRITE)) {
            disp = TRUNCATE_EXISTING;
        }
        else {
            disp = OPEN_EXISTING;
        }
    }

    return disp;
}
#endif /* USE_WINDOWS_API */

/* Handles packet to open a file
 *
 * returns WS_SUCCESS on success
 */
int wolfSSH_SFTP_RecvOpen(WOLFSSH* ssh, int reqId, byte* data, word32 maxSz)
#ifndef USE_WINDOWS_API
{
    WS_SFTP_FILEATRB atr;
    WFD    fd;
    char   dir[WOLFSSH_MAX_FILENAME];
    word32 reason;
    word32 idx = 0;
    int m = 0;
    int ret = WS_SUCCESS;
    int rc;
    int fdOpened = 0;
    int outOwnedBySsh = 0;

    word32 outSz = WOLFSSH_HANDLE_ID_SZ + UINT32_SZ + WOLFSSH_SFTP_HEADER;
    byte*  out = NULL;
    word32 strSz;
    const byte* str;
    word32 id[2] = {0, 0};
    byte idFlat[WOLFSSH_HANDLE_ID_SZ];

    char* res   = NULL;
    char  ier[] = "Internal Failure";
    char  oer[] = "Open File Error";
    char  naf[] = "Not A File";
    char  per[] = "Permission denied";
    char  tmf[] = "Too Many Open File Handles";
    char  bad[] = "Bad Attributes";
    byte  type = WOLFSSH_FTP_FAILURE;
    int handleStored = 0;

    if (ssh == NULL) {
        return WS_BAD_ARGUMENT;
    }

    WLOG(WS_LOG_SFTP, "Receiving WOLFSSH_FTP_OPEN");

    #if defined(MICROCHIP_MPLAB_HARMONY) || defined(FREESCALE_MQX)
        fd = WBADFILE;
    #else
        fd = -1;
    #endif

    if (sizeof(WFD) > WOLFSSH_MAX_HANDLE) {
        WLOG(WS_LOG_SFTP, "Handle size is too large");
        return WS_FATAL_ERROR;
    }

    if (GetStringRef(&strSz, &str, data, maxSz, &idx) != WS_SUCCESS) {
        ret = SFTP_SendBadMessage(ssh, reqId);
        goto cleanup;
    }

    ret = GetAndCleanPath(ssh, str, strSz, dir, sizeof(dir));
    if (ret == WS_PERMISSIONS) {
        WLOG(WS_LOG_SFTP, "Creating path for file to open failed");
        rc = SFTP_SendStatus(ssh, WOLFSSH_FTP_PERMISSION, reqId, per);
        ret = (rc == WS_SUCCESS) ? WS_BAD_FILE_E : rc;
        goto cleanup;
    }
    else if (ret != WS_SUCCESS) {
        WLOG(WS_LOG_SFTP, "Creating path for file to open failed");
        rc = SFTP_SendStatus(ssh, WOLFSSH_FTP_FAILURE, reqId, oer);
        ret = (rc == WS_SUCCESS) ? WS_BAD_FILE_E : rc;
        goto cleanup;
    }

    /* Check the cap before opening. The open flags may carry O_CREAT/O_TRUNC,
     * so refusing after the fact would leave the file created or truncated on
     * a request the peer is told failed. */
    if (SFTP_FileHandleCapped(ssh)) {
        WLOG(WS_LOG_SFTP, "Too many open file handles for session");
        rc = SFTP_SendStatus(ssh, WOLFSSH_FTP_FAILURE, reqId, tmf);
        ret = (rc == WS_SUCCESS) ? WS_BAD_FILE_E : rc;
        goto cleanup;
    }

    /* get reason for opening file */
    if (GetUint32(&reason, data, maxSz, &idx) != WS_SUCCESS) {
        ret = SFTP_SendBadMessage(ssh, reqId);
        goto cleanup;
    }

    /* @TODO handle attributes */
    if (SFTP_ParseRequestAttributes(ssh, &atr, data, &idx, maxSz)
            != WS_SUCCESS) {
        rc = SFTP_SendStatus(ssh, WOLFSSH_FTP_BADMSG, reqId, bad);
        ret = (rc == WS_SUCCESS) ? WS_BAD_FILE_E : rc;
        goto cleanup;
    }

    if ((reason & WOLFSSH_FXF_READ) && (reason & WOLFSSH_FXF_WRITE)) {
        WLOG(WS_LOG_SFTP, "Opening file with WOLFSSH_O_RDWR");
        m |= WOLFSSH_O_RDWR;
    }
    else {
        if (reason & WOLFSSH_FXF_READ) {
            WLOG(WS_LOG_SFTP, "Opening file with WOLFSSH_O_RDONLY");
            m |= WOLFSSH_O_RDONLY;
        }
        if (reason & WOLFSSH_FXF_WRITE) {
            WLOG(WS_LOG_SFTP, "Opening file with WOLFSSH_O_WRONLY");
            m |= WOLFSSH_O_WRONLY;
        }
    }

    if (reason & WOLFSSH_FXF_APPEND) {
        WLOG(WS_LOG_SFTP, "Opening file with WOLFSSH_O_APPEND");
        m |= WOLFSSH_O_APPEND;
    }
    if (reason & WOLFSSH_FXF_CREAT) {
        WLOG(WS_LOG_SFTP, "Opening file with WOLFSSH_O_CREAT");
        m |= WOLFSSH_O_CREAT;
    }
    if (reason & WOLFSSH_FXF_TRUNC) {
        WLOG(WS_LOG_SFTP, "Opening file with WOLFSSH_O_TRUNC");
        m |= WOLFSSH_O_TRUNC;
    }
    if (reason & WOLFSSH_FXF_EXCL) {
        WLOG(WS_LOG_SFTP, "Opening file with WOLFSSH_O_EXCL");
        m |= WOLFSSH_O_EXCL;
    }

    {
        WS_SFTP_FILEATRB fileAtr;
        WMEMSET(&fileAtr, 0, sizeof(fileAtr));
        if (SFTP_GetAttributes(ssh->fs,
                        dir, &fileAtr, 0, ssh->ctx->heap) == WS_SUCCESS) {
            if ((fileAtr.per & FILEATRB_PER_MASK_TYPE)
                        != FILEATRB_PER_FILE) {
                ssh->error = WS_SFTP_NOT_FILE_E;

                res = naf;
                if (wolfSSH_SFTP_CreateStatus(ssh, WOLFSSH_FTP_FAILURE, reqId,
                            res, "English", NULL, &outSz) != WS_SIZE_ONLY) {
                    ret = WS_FATAL_ERROR;
                    goto cleanup;
                }
                ret = WS_FATAL_ERROR;
            }
        }
    }

    if (ret == WS_SUCCESS) {
        /* if file permissions not set then use default */
        if (!(atr.flags & WOLFSSH_FILEATRB_PERM)) {
            atr.per = 0644;
        }

    #ifdef MICROCHIP_MPLAB_HARMONY
        {
            WFILE* f = &fd;
            if (WFOPEN(ssh->fs, &f, dir, m) != WS_SUCCESS) {
                fd = -1;
            }
        }
    #elif defined(WOLFSSH_SFTP_OPEN_BENEATH)
        fd = SFTP_OpenBeneath(ssh, dir, m, WOLFSSH_SFTP_SAFE_MODE(atr.per));
    #else
        fd = WOPEN(ssh->fs, dir, m, WOLFSSH_SFTP_SAFE_MODE(atr.per));
    #endif
        if (fd < 0) {
            type = SFTP_FailStatus(WOLFSSH_FTP_FAILURE);
            WLOG(WS_LOG_SFTP, "Error opening file %s", dir);
            res = oer;
            if (wolfSSH_SFTP_CreateStatus(ssh, type, reqId, res,
                    "English", NULL, &outSz) != WS_SIZE_ONLY) {
                ret = WS_FATAL_ERROR;
                goto cleanup;
            }
            ret = WS_BAD_FILE_E;
        }
        else {
            fdOpened = 1;
        }
    }

    if (ret == WS_SUCCESS) {
        /* Generate unique file handle ID and add to tracking list */
        SFTP_HandleIdNext(ssh, id);

        if ((ret = SFTP_AddFileHandle(ssh, fd, dir, id,
                (reason & WOLFSSH_FXF_APPEND) ? 1 : 0)) != WS_SUCCESS) {
            WLOG(WS_LOG_SFTP, "Unable to store handle");
            res = ier;
            if (wolfSSH_SFTP_CreateStatus(ssh, WOLFSSH_FTP_FAILURE, reqId, res,
                    "English", NULL, &outSz) != WS_SIZE_ONLY) {
                ret = WS_FATAL_ERROR;
                goto cleanup;
            }
            ret = WS_FATAL_ERROR;
        }
        else {
            handleStored = 1;
        }
    }

    /* create packet */
    out = (byte*)WMALLOC(outSz, ssh->ctx->heap, DYNTYPE_BUFFER);
    if (out == NULL) {
        ret = WS_MEMORY_E;
        goto cleanup;
    }

    if (ret == WS_SUCCESS) {
        SFTP_HandleIdEncode(id, idFlat);
        if (SFTP_CreatePacket(ssh, WOLFSSH_FTP_HANDLE, out, outSz,
            idFlat, sizeof(idFlat)) != WS_SUCCESS) {
            ret = WS_FATAL_ERROR;
            goto cleanup;
        }
    }
    else {
        if (wolfSSH_SFTP_CreateStatus(ssh, type, reqId, res,
                "English", out, &outSz) != WS_SUCCESS) {
            ret = WS_FATAL_ERROR;
            goto cleanup;
        }
    }

    /* set send out buffer, "out" is taken by ssh  */
    wolfSSH_SFTP_RecvSetSend(ssh, out, outSz);
    outOwnedBySsh = 1;

cleanup:
    if (ret != WS_SUCCESS && handleStored) {
        (void)SFTP_RemoveFileHandle(ssh, id);
    }
    if (!outOwnedBySsh && out != NULL) {
        WFREE(out, ssh->ctx->heap, DYNTYPE_BUFFER);
    }
    if (ret != WS_SUCCESS && fdOpened) {
    #ifdef MICROCHIP_MPLAB_HARMONY
        WFCLOSE(ssh->fs, &fd);
    #else
        WCLOSE(ssh->fs, fd);
    #endif
    }

    WOLFSSH_UNUSED(ier);
    return ret;
}
#else /* USE_WINDOWS_API */
{
/*    WS_SFTP_FILEATRB atr;*/
    HANDLE fileHandle;
    char   dir[WOLFSSH_MAX_FILENAME];
    word32 reason;
    word32 idx = 0;
    DWORD desiredAccess = 0;
    DWORD creationDisp = 0;
    int ret = WS_SUCCESS;
    int rc;
    int fileHandleOpened = 0;
    int outOwnedBySsh = 0;

    word32 outSz = WOLFSSH_HANDLE_ID_SZ + UINT32_SZ + WOLFSSH_SFTP_HEADER;
    byte*  out = NULL;
    word32 strSz;
    const byte* str;
    word32 id[2] = {0, 0};
    byte idFlat[WOLFSSH_HANDLE_ID_SZ];

    char* res   = NULL;
    char  ier[] = "Internal Failure";
    char  oer[] = "Open File Error";
    char  per[] = "Permission denied";
    char  tmf[] = "Too Many Open File Handles";
    int handleStored = 0;

    fileHandle = INVALID_HANDLE_VALUE;

    if (ssh == NULL) {
        return WS_BAD_ARGUMENT;
    }

    WLOG(WS_LOG_SFTP, "Receiving WOLFSSH_FTP_OPEN");

    if (sizeof(HANDLE) > WOLFSSH_MAX_HANDLE) {
        WLOG(WS_LOG_SFTP, "Handle size is too large");
        return WS_FATAL_ERROR;
    }

    if (GetStringRef(&strSz, &str, data, maxSz, &idx) != WS_SUCCESS) {
        ret = SFTP_SendBadMessage(ssh, reqId);
        goto cleanup;
    }

    ret = GetAndCleanPath(ssh, str, strSz, dir, sizeof(dir));
    if (ret == WS_PERMISSIONS) {
        WLOG(WS_LOG_SFTP, "Creating path for file to open failed");
        rc = SFTP_SendStatus(ssh, WOLFSSH_FTP_PERMISSION, reqId, per);
        ret = (rc == WS_SUCCESS) ? WS_BAD_FILE_E : rc;
        goto cleanup;
    }
    else if (ret != WS_SUCCESS) {
        WLOG(WS_LOG_SFTP, "Creating path for file to open failed");
        rc = SFTP_SendStatus(ssh, WOLFSSH_FTP_FAILURE, reqId, oer);
        ret = (rc == WS_SUCCESS) ? WS_BAD_FILE_E : rc;
        goto cleanup;
    }

    /* Check the cap before opening. The open flags may carry O_CREAT/O_TRUNC,
     * so refusing after the fact would leave the file created or truncated on
     * a request the peer is told failed. */
    if (SFTP_FileHandleCapped(ssh)) {
        WLOG(WS_LOG_SFTP, "Too many open file handles for session");
        rc = SFTP_SendStatus(ssh, WOLFSSH_FTP_FAILURE, reqId, tmf);
        ret = (rc == WS_SUCCESS) ? WS_BAD_FILE_E : rc;
        goto cleanup;
    }

    /* get reason for opening file */
    if (GetUint32(&reason, data, maxSz, &idx) != WS_SUCCESS) {
        ret = SFTP_SendBadMessage(ssh, reqId);
        goto cleanup;
    }

#if 0
    /* @TODO handle attributes */
    if (SFTP_ParseRequestAttributes(ssh, &atr, data, &idx, maxSz)
            != WS_SUCCESS) {
        ret  = WS_BAD_FILE_E;
        goto cleanup;
    }
#endif

    if (reason & WOLFSSH_FXF_READ) {
        desiredAccess |= GENERIC_READ;
    }
    if (reason & WOLFSSH_FXF_WRITE) {
        desiredAccess |= GENERIC_WRITE;
    }
    if (reason & WOLFSSH_FXF_APPEND) {
        desiredAccess |= FILE_APPEND_DATA;
    }

    creationDisp = SFTP_WinCreationDisp(reason);

#if 0
    /* if file permissions not set then use default */
    if (!(atr.flags & WOLFSSH_FILEATRB_PERM)) {
        atr.per = 0644;
    }
#endif

    fileHandle = WS_CreateFileA(dir, desiredAccess,
            (FILE_SHARE_DELETE | FILE_SHARE_READ | FILE_SHARE_WRITE),
            creationDisp, FILE_ATTRIBUTE_NORMAL, ssh->ctx->heap);
    if (fileHandle == INVALID_HANDLE_VALUE) {
        WLOG(WS_LOG_SFTP, "Error opening file %s", dir);
        res = oer;
        if (wolfSSH_SFTP_CreateStatus(ssh, WOLFSSH_FTP_FAILURE, reqId, res,
                "English", NULL, &outSz) != WS_SIZE_ONLY) {
            ret = WS_FATAL_ERROR;
            goto cleanup;
        }
        ret = WS_BAD_FILE_E;
    }
    else {
        fileHandleOpened = 1;
    }

    if (ret == WS_SUCCESS) {
        /* Generate unique file handle ID and add to tracking list */
        SFTP_HandleIdNext(ssh, id);

        if (SFTP_AddFileHandle(ssh, fileHandle, dir, id,
                (reason & WOLFSSH_FXF_APPEND) ? 1 : 0) != WS_SUCCESS) {
            WLOG(WS_LOG_SFTP, "Unable to store handle");
            res = ier;
            if (wolfSSH_SFTP_CreateStatus(ssh, WOLFSSH_FTP_FAILURE, reqId, res,
                "English", NULL, &outSz) != WS_SIZE_ONLY) {
                ret = WS_FATAL_ERROR;
                goto cleanup;
            }
            ret = WS_FATAL_ERROR;
        }
        else {
            handleStored = 1;
        }
    }

    /* create packet */
    out = (byte*)WMALLOC(outSz, ssh->ctx->heap, DYNTYPE_BUFFER);
    if (out == NULL) {
        ret = WS_MEMORY_E;
        goto cleanup;
    }

    if (ret == WS_SUCCESS) {
        SFTP_HandleIdEncode(id, idFlat);
        if (SFTP_CreatePacket(ssh, WOLFSSH_FTP_HANDLE, out, outSz,
            idFlat, sizeof(idFlat)) != WS_SUCCESS) {
            ret = WS_FATAL_ERROR;
            goto cleanup;
        }
    }
    else {
        if (wolfSSH_SFTP_CreateStatus(ssh, WOLFSSH_FTP_FAILURE, reqId, res,
                "English", out, &outSz) != WS_SUCCESS) {
            ret = WS_FATAL_ERROR;
            goto cleanup;
        }
    }

    /* set send out buffer, "out" is taken by ssh  */
    wolfSSH_SFTP_RecvSetSend(ssh, out, outSz);
    outOwnedBySsh = 1;

cleanup:
    if (ret != WS_SUCCESS && handleStored) {
        (void)SFTP_RemoveFileHandle(ssh, id);
    }
    if (!outOwnedBySsh && out != NULL) {
        WFREE(out, ssh->ctx->heap, DYNTYPE_BUFFER);
    }
    if (ret != WS_SUCCESS && fileHandleOpened) {
        CloseHandle(fileHandle);
    }

    WOLFSSH_UNUSED(ier);
    return ret;
}
#endif /* USE_WINDOWS_API */


/* hold pointers to file handles */
struct WS_FILE_LIST {
#ifdef USE_WINDOWS_API
    HANDLE fd;    /* file handle on Windows */
#else
    WFD fd;       /* file descriptor */
#endif
    char* fileName; /* cleaned full path of the open file */
    word32 id[2];  /* handle ID */
    struct WS_FILE_LIST* next;
    byte isAppend:1; /* WOLFSSH_FXF_APPEND was requested at open */
};

#ifndef NO_WOLFSSH_DIR

/* hold pointers to directory handles */
struct WS_DIR_LIST {
    WDIR dir;
    char* dirName; /* base name of directory */
    byte isEof;    /* flag for if read everything */
    word32 id[2];  /* handle ID */
    struct WS_DIR_LIST* next;
};


/* returns 1 when the session already holds the maximum directory handles */
static int SFTP_DirHandleCapped(WOLFSSH* ssh)
{
    WS_DIR_LIST* cur;
    word32 count = 0;

    for (cur = ssh->dirList; cur != NULL; cur = cur->next) {
        if (++count >= WOLFSSH_MAX_SFTP_HANDLES) {
            return 1;
        }
    }

    return 0;
}


/* Handles packet to open a directory
 *
 * returns WS_SUCCESS on success
 */
int wolfSSH_SFTP_RecvOpenDir(WOLFSSH* ssh, int reqId, byte* data, word32 maxSz)
#ifndef USE_WINDOWS_API
{
    WDIR  ctx;
    word32 strSz;
    const byte* str;
    char   dir[WOLFSSH_MAX_FILENAME];
    word32 idx = 0;
    int   ret = WS_SUCCESS;
    int   rc;
    WS_DIR_LIST* cur;
    char*  dirName;
    word32 dirNameSz;

    word32 outSz = WOLFSSH_HANDLE_ID_SZ + WOLFSSH_SFTP_HEADER + UINT32_SZ;
    byte*  out;
    byte idFlat[WOLFSSH_HANDLE_ID_SZ];
    char per[] = "Permission denied";
    char tooMany[] = "Too Many Open Directory Handles";

    if (ssh == NULL) {
        return WS_BAD_ARGUMENT;
    }

    WLOG(WS_LOG_SFTP, "Receiving WOLFSSH_FTP_OPENDIR");

    if (sizeof(WFD) > WOLFSSH_MAX_HANDLE) {
        WLOG(WS_LOG_SFTP, "Handle size is too large");
        return WS_FATAL_ERROR;
    }

    /* get directory name */
    if (GetStringRef(&strSz, &str, data, maxSz, &idx) != WS_SUCCESS) {
        return SFTP_SendBadMessage(ssh, reqId);
    }

    ret = GetAndCleanPath(ssh, str, strSz, dir, sizeof(dir));
    if (ret == WS_PERMISSIONS) {
        rc = SFTP_SendStatus(ssh, WOLFSSH_FTP_PERMISSION, reqId, per);
        return (rc == WS_SUCCESS) ? WS_BAD_FILE_E : rc;
    }
    else if (ret != WS_SUCCESS) {
        WLOG(WS_LOG_SFTP, "Unable to resolve directory path");
        rc = SFTP_SendStatus(ssh, WOLFSSH_FTP_FAILURE, reqId,
                "Unable To Open Directory");
        return (rc == WS_SUCCESS) ? WS_BUFFER_E : rc;
    }

    /* check the cap before opening, so there is nothing to unwind */
    if (SFTP_DirHandleCapped(ssh)) {
        WLOG(WS_LOG_SFTP, "Too many open directory handles for session");
        rc = SFTP_SendStatus(ssh, WOLFSSH_FTP_FAILURE, reqId, tooMany);
        return (rc == WS_SUCCESS) ? WS_BAD_FILE_E : rc;
    }

#ifdef WOLFSSH_SFTP_OPEN_BENEATH
    if (SFTP_OpenDirBeneath(ssh, &ctx, dir) != 0) {
#else
    if (WOPENDIR(ssh->fs, ssh->ctx->heap, &ctx, dir) != 0) {
#endif
        byte type = SFTP_FailStatus(WOLFSSH_FTP_NOFILE);

        WLOG(WS_LOG_SFTP, "Error with opening directory: %s", dir);
        rc = SFTP_SendStatus(ssh, type, reqId, "Unable To Open Directory");
        return (rc == WS_SUCCESS) ? WS_BAD_FILE_E : rc;
    }

    /* allocate everything, the reply included, before publishing the handle
     * so a failure leaves no handle the peer was never told about */
    dirNameSz = (word32)WSTRLEN(dir) + 1;
    cur = (WS_DIR_LIST*)WMALLOC(sizeof(WS_DIR_LIST),
            ssh->ctx->heap, DYNTYPE_SFTP);
    dirName = (char*)WMALLOC(dirNameSz, ssh->ctx->heap, DYNTYPE_PATH);
    out = (byte*)WMALLOC(outSz, ssh->ctx->heap, DYNTYPE_BUFFER);
    if (cur == NULL || dirName == NULL || out == NULL) {
        WCLOSEDIR(ssh->fs, &ctx);
        WFREE(cur, ssh->ctx->heap, DYNTYPE_SFTP);
        WFREE(dirName, ssh->ctx->heap, DYNTYPE_PATH);
        WFREE(out, ssh->ctx->heap, DYNTYPE_BUFFER);
        return WS_MEMORY_E;
    }

    WMEMCPY(dirName, dir, dirNameSz);
#ifdef WOLFSSL_NUCLEUS
    WMEMCPY(&cur->dir, &ctx, sizeof(WDIR));
#else
    cur->dir  = ctx;
#endif
    SFTP_HandleIdNext(ssh, cur->id);
    SFTP_HandleIdEncode(cur->id, idFlat);
    cur->isEof = 0;
    cur->dirName = dirName; /* take over ownership of buffer */
    cur->next  = ssh->dirList;
    ssh->dirList = cur;

    SFTP_CreatePacket(ssh, WOLFSSH_FTP_HANDLE, out, outSz,
            idFlat, sizeof(idFlat));

    /* set send out buffer, "out" is taken by ssh  */
    wolfSSH_SFTP_RecvSetSend(ssh, out, outSz);

    return WS_SUCCESS;
}
#else /* USE_WINDOWS_API */
{
    word32 sz;
    char* dirName;
    word32 dirNameSz;
    word32 idx = 0;
    HANDLE findHandle;
    char realName[MAX_PATH];
    int isDir = 0;
    int ret = WS_SUCCESS;
    int rc;
    WS_DIR_LIST* cur;

    word32 outSz = WOLFSSH_HANDLE_ID_SZ + WOLFSSH_SFTP_HEADER + UINT32_SZ;
    byte*  out;
    byte idFlat[WOLFSSH_HANDLE_ID_SZ];
    char name[MAX_PATH];
    char clean[WOLFSSH_MAX_FILENAME];
    char per[] = "Permission denied";
    char tooMany[] = "Too Many Open Directory Handles";

    if (ssh == NULL) {
        return WS_BAD_ARGUMENT;
    }

    WLOG(WS_LOG_SFTP, "Receiving WOLFSSH_FTP_OPENDIR");

    if (sizeof(HANDLE) > WOLFSSH_MAX_HANDLE) {
        WLOG(WS_LOG_SFTP, "Handle size is too large");
        return WS_FATAL_ERROR;
    }

    if (maxSz < UINT32_SZ) {
        /* not enough for an ato32 call */
        return SFTP_SendBadMessage(ssh, reqId);
    }

    /* get directory name */
    ato32(data + idx, &sz);
    idx += UINT32_SZ;
    if (sz > maxSz - idx) {
        return SFTP_SendBadMessage(ssh, reqId);
    }

    /* Resolve and confine the peer supplied path the same way the POSIX branch
     * does, so an absolute or UNC path cannot escape the configured root. When
     * the session is unconfined this only normalizes the path, preserving the
     * "/" drive listing special case below. */
    ret = GetAndCleanPath(ssh, data + idx, sz,
            clean, sizeof(clean));
    if (ret == WS_PERMISSIONS) {
        rc = SFTP_SendStatus(ssh, WOLFSSH_FTP_PERMISSION, reqId, per);
        return (rc == WS_SUCCESS) ? WS_BAD_FILE_E : rc;
    }
    else if (ret != WS_SUCCESS) {
        WLOG(WS_LOG_SFTP, "Unable to resolve directory path");
        rc = SFTP_SendStatus(ssh, WOLFSSH_FTP_FAILURE, reqId,
                "Unable To Open Directory");
        return (rc == WS_SUCCESS) ? WS_BUFFER_E : rc;
    }

    /* check the cap before allocating, so there is nothing to unwind */
    if (SFTP_DirHandleCapped(ssh)) {
        WLOG(WS_LOG_SFTP, "Too many open directory handles for session");
        rc = SFTP_SendStatus(ssh, WOLFSSH_FTP_FAILURE, reqId, tooMany);
        return (rc == WS_SUCCESS) ? WS_BAD_FILE_E : rc;
    }

    /* plus one to make sure is null terminated */
    dirNameSz = (word32)WSTRLEN(clean) + 1;
    dirName = (char*)WMALLOC(dirNameSz, ssh->ctx->heap, DYNTYPE_BUFFER);
    if (dirName == NULL) {
        return WS_MEMORY_E;
    }
    WMEMCPY(dirName, clean, dirNameSz);

    /* Special case in Windows for the root directory above the drives. */
    if (dirName[0] == '/' && dirName[1] == 0) {
        DWORD drives, mask;
        UINT driveType;
        char driveName[] = " :\\";
        word32 i;

        WMEMSET(ssh->driveList, 0, sizeof ssh->driveList);
        ssh->driveListCount = 0;

        drives = GetLogicalDrives();
        for (i = 0, mask = 1; i < (sizeof ssh->driveList); i++, mask <<= 1) {
            if (drives & mask) {
                driveName[0] = 'A' + i;
                driveType = GetDriveTypeA(driveName);
                if (driveType == DRIVE_FIXED || driveType == DRIVE_REMOTE) {
                    ssh->driveList[ssh->driveListCount++] = driveName[0];
                }
            }
        }
        ssh->driveIdx = 0;
    }
    else {
        if (dirNameSz - 1 > MAX_PATH - 2) {
            WLOG(WS_LOG_SFTP, "Path name is too long.");
            WFREE(dirName, ssh->ctx->heap, DYNTYPE_BUFFER);
            return WS_FATAL_ERROR;
        }
        WSTRNCPY(name, dirName, MAX_PATH);
        WSTRNCAT(name, "/*", MAX_PATH);

        /* get directory handle - see if directory exists */
        findHandle = (HANDLE)WS_FindFirstFileA(name,
                realName, sizeof(realName), &isDir, ssh->ctx->heap);
        if (findHandle == INVALID_HANDLE_VALUE || !isDir) {
            WLOG(WS_LOG_SFTP, "Error with opening directory: %s", name);
            ret = WS_BAD_FILE_E;
        }
        if (findHandle != NULL && findHandle != INVALID_HANDLE_VALUE)
            FindClose(findHandle);
        if (ret != WS_SUCCESS) {
            WFREE(dirName, ssh->ctx->heap, DYNTYPE_BUFFER);
            rc = SFTP_SendStatus(ssh, WOLFSSH_FTP_NOFILE, reqId,
                    "Unable To Open Directory");
            return (rc == WS_SUCCESS) ? ret : rc;
        }
    }

    /* allocate the reply before publishing the handle so a failure leaves
     * no handle the peer was never told about */
    cur = (WS_DIR_LIST*)WMALLOC(sizeof(WS_DIR_LIST),
            ssh->ctx->heap, DYNTYPE_SFTP);
    out = (byte*)WMALLOC(outSz, ssh->ctx->heap, DYNTYPE_BUFFER);
    if (cur == NULL || out == NULL) {
        WFREE(cur, ssh->ctx->heap, DYNTYPE_SFTP);
        WFREE(out, ssh->ctx->heap, DYNTYPE_BUFFER);
        WFREE(dirName, ssh->ctx->heap, DYNTYPE_BUFFER);
        return WS_MEMORY_E;
    }
    cur->dir = INVALID_HANDLE_VALUE;
    SFTP_HandleIdNext(ssh, cur->id);
    SFTP_HandleIdEncode(cur->id, idFlat);
    cur->isEof = 0;
    cur->dirName = dirName; /* take over ownership of buffer */
    cur->next    = ssh->dirList;
    ssh->dirList = cur;

    SFTP_CreatePacket(ssh, WOLFSSH_FTP_HANDLE, out, outSz,
            idFlat, sizeof(idFlat));

    /* set send out buffer, "out" is taken by ssh  */
    wolfSSH_SFTP_RecvSetSend(ssh, out, outSz);

    return WS_SUCCESS;
}
#endif /* USE_WINDOWS_API */

#define WS_DATE_SIZE 13
/*
 * Example: "Jan 31 13:31 "
 *   Added a space to the end.
 */

#if defined(WSNPRINTF)
/* converts epoch time to recommended calendar time from
 * draft-ietf-secsh-filexfer-02.txt */
static void getDate(char* buf, int len, struct tm* t)
{
    int idx;

    if (len < WS_DATE_SIZE + 1)
        return;

    /* place month in buffer */
    buf[0] = '\0';
    switch(t->tm_mon) {
        case 0:  WSTRNCAT(buf, "Jan ", 5); break;
        case 1:  WSTRNCAT(buf, "Feb ", 5); break;
        case 2:  WSTRNCAT(buf, "Mar ", 5); break;
        case 3:  WSTRNCAT(buf, "Apr ", 5); break;
        case 4:  WSTRNCAT(buf, "May ", 5); break;
        case 5:  WSTRNCAT(buf, "Jun ", 5); break;
        case 6:  WSTRNCAT(buf, "Jul ", 5); break;
        case 7:  WSTRNCAT(buf, "Aug ", 5); break;
        case 8:  WSTRNCAT(buf, "Sep ", 5); break;
        case 9:  WSTRNCAT(buf, "Oct ", 5); break;
        case 10: WSTRNCAT(buf, "Nov ", 5); break;
        case 11: WSTRNCAT(buf, "Dec ", 5); break;
        default:
            return;

    }
    idx = 4; /* use idx now for char buffer */

    WSNPRINTF(buf + idx, len - idx, "%2d %02d:%02d ",
              t->tm_mday, t->tm_hour, t->tm_min);
    buf[WS_DATE_SIZE] = '\0';
}
#endif

/* used by all ports to create a long name given the file attributes and fname
 * return WS_SUCCESS on success */
static int SFTP_CreateLongName(WS_SFTPNAME* name)
{
#if defined(WSNPRINTF)
    char sizeStr[32];
    char perm[11];
    char date[WS_DATE_SIZE + 1]; /* +1 for null terminator */
    struct tm localTime;
    time_t mtime;
    int i;
    WS_SFTP_FILEATRB* atr;
#endif
    int totalSz = 0;

    if (name == NULL) {
        return WS_BAD_ARGUMENT;
    }

#if defined(WSNPRINTF)
    atr = &name->atrb;
    mtime = (time_t)atr->mtime;

#if defined(WLOCALTIME)
    /* WLOCALTIME is a per-port macro; zero first so nothing reads a stale
     * struct if a port leaves it untouched. */
    WMEMSET(&localTime, 0, sizeof(localTime));
    if (!WLOCALTIME(&mtime, &localTime)) {
        return WS_MEMORY_E;
    }
    getDate(date, sizeof(date), &localTime);
    totalSz += WS_DATE_SIZE;
#else
    date[0] = ' ';
    date[1] = 0;
    totalSz++;
#endif

    /* set permissions */
    for (i = 0; i < 10; i++) {
        perm[i] = '-';
    }

    if (atr->flags & WOLFSSH_FILEATRB_PERM) {
        word32 tmp = atr->per;

        i = 0;
        if ((tmp & FILEATRB_PER_MASK_TYPE) == FILEATRB_PER_DIR) {
            perm[i++] = 'd';
        }
        else if ((tmp & FILEATRB_PER_MASK_TYPE) == FILEATRB_PER_LINK) {
            perm[i++] = 'l';
        }
        else {
            perm[i++] = '-';
        }
        perm[i++] = (tmp & 0400)?'r':'-';
        perm[i++] = (tmp & 0200)?'w':'-';
        perm[i++] = (tmp & 0100)?'x':'-';

        perm[i++] = (tmp & 0040)?'r':'-';
        perm[i++] = (tmp & 0020)?'w':'-';
        perm[i++] = (tmp & 0010)?'x':'-';

        perm[i++] = (tmp & 0004)?'r':'-';
        perm[i++] = (tmp & 0002)?'w':'-';
        perm[i++] = (tmp & 0001)?'x':'-';
    }
    perm[i] = '\0';
    totalSz += i;

    totalSz += name->fSz; /* size of file name */
    totalSz += 7; /* for all ' ' spaces in fmt */
    totalSz += 1 + 10 + 10; /* '?' + uid + gid */
    WSNPRINTF(sizeStr, sizeof(sizeStr) - 1, "%8lld",
            ((long long int)atr->sz[1] << 32) + (long long int)(atr->sz[0]));
    totalSz += (int)WSTRLEN(sizeStr);
#else
    totalSz = name->fSz;
#endif

    name->lName = (char*)WMALLOC(totalSz + 1, name->heap, DYNTYPE_SFTP);
    if (name->lName == NULL) {
        return WS_MEMORY_E;
    }
    name->lSz = totalSz;

#if defined(WSNPRINTF)
    /* Note, in the format, the date handles its trailing space. */
    WSNPRINTF(name->lName, totalSz + 1, "%s   ? %10u %10u %s %s%s",
            perm, atr->uid, atr->gid, sizeStr, date, name->fName);
#else
    WMEMCPY(name->lName, name->fName, totalSz);
#endif

    return WS_SUCCESS;
}

#if defined(WOLFSSH_SFTP_NAME_READDIR)
/* helper function that gets file information from reading directory.
 * Internally uses SFTP_Name_readdir to delegate the work to the User
 * Filesystem.
 *
 * returns WS_SUCCESS on success
 */
static int wolfSSH_SFTPNAME_readdir(WOLFSSH* ssh, WDIR* dir, WS_SFTPNAME* out,
                                    char* dirName)
{
    WOLFSSH_UNUSED(dirName);
    int res;

    if (dir == NULL || ssh == NULL || out == NULL) {
        return WS_BAD_ARGUMENT;
    }

    /* The hook has no end-of-directory code, so any failure but WS_MEMORY_E
     * ends the listing. WS_NEXT_ERROR marks out as the last entry. */
    res = SFTP_Name_readdir(ssh->fs, dir, out);
    if (res != WS_SUCCESS && res != WS_NEXT_ERROR) {
        return (res == WS_MEMORY_E) ? res : WS_EOF;
    }

    if (out->fName == NULL) {
        return WS_MEMORY_E;
    }

    /* Use attributes and fName to create long name */
    if (SFTP_CreateLongName(out) != WS_SUCCESS) {
        WLOG(WS_LOG_DEBUG, "Error creating long name for %s", out->fName);
        WFREE(out->fName, out->heap, DYNTYPE_SFTP);
        out->fName = NULL;
        return WS_FATAL_ERROR;
    }

    return res;
}

#elif defined(WOLFSSL_NUCLEUS)
/* For Nucleus port
 * helper function that gets file information from reading directory
 *
 * returns WS_SUCCESS on success
 */
static int wolfSSH_SFTPNAME_readdir(WOLFSSH* ssh, WDIR* dir, WS_SFTPNAME* out,
        char* dirName)
{
    int sz;
    byte special = 0;
    int ret = WS_SUCCESS;

    if (dir == NULL || ssh == NULL || out == NULL) {
        return WS_BAD_ARGUMENT;
    }

    /* special case of getting drives at "/" */
    if (WSTRLEN(dirName) < 3 && dirName[0] == WS_DELIM) {
        unsigned int idx = dir->fsize; /* index of current drive */
        MNT_LIST_S* list = NU_NULL;

        if (NU_List_Mount(&list) != NU_SUCCESS) {
            return WS_FATAL_ERROR;
        }

        for (; idx > 0 && list != NU_NULL; idx--) list = list->next;
        if (list == NULL) {
            return WS_EOF;
        }

        if (list->next == NULL) {
            ret = WS_NEXT_ERROR;
        }

        dir->lfname[0] =  list->mnt_name[0];
        dir->lfname[1] =  ':';
        dir->lfname[2] =  '/';
        dir->lfname[3] =  '\0';
        dir->fsize++;
        special = 1;
    }

    /* use long name on Nucleus because sfname has only the file name and in
     * all caps */
    sz = (int)WSTRLEN(dir->lfname);
    out->fName = (char*)WMALLOC(sz + 1, out->heap, DYNTYPE_SFTP);
    if (out->fName == NULL) {
        return WS_MEMORY_E;
    }
    WMEMCPY(out->fName, dir->lfname, sz);
    out->fName[sz] = '\0';
    out->fSz = sz;

    {
        char  r[WOLFSSH_MAX_FILENAME];
        char  s[WOLFSSH_MAX_FILENAME];
        int   havePath = 1;

        /* list the entry without attributes rather than fail */
        if (!special) { /* do not add dir name in special case */
            if (WSNPRINTF(r, sizeof(r), "%s/%s", dirName, out->fName)
                    >= (int)sizeof(r)) {
                WLOG(WS_LOG_SFTP, "Path length too large");
                havePath = 0;
            }
        }
        else {
            if (out->fSz + 1 > (sizeof r)) {
                WLOG(WS_LOG_SFTP, "Path length too large");
                havePath = 0;
            }
            else {
                WSTRNCPY(r, out->fName, sizeof(r));
            }
        }

        if (havePath &&
                wolfSSH_RealPath(ssh->sftpDefaultPath, r, s, sizeof(s)) < 0) {
            WLOG(WS_LOG_SFTP, "Error cleaning path to get attributes");
            havePath = 0;
        }

        if (havePath &&
                SFTP_GetAttributes(ssh->fs, s, &out->atrb, 0, ssh->ctx->heap)
                != WS_SUCCESS) {
            WLOG(WS_LOG_SFTP, "Unable to get attribute values for %s", s);
        }
    }

    if (!special && (WREADDIR(ssh->fs, dir)) == NULL) {
        ret = WS_NEXT_ERROR;
    }

    if (special) {
        sz = WSTRLEN(out->fName);

        if ((out->fName[sz - 1] == '/') || (out->fName[sz - 1] == WS_DELIM)) {
            out->fName[sz - 1] = '\0';
            out->fSz--;
        }
    }

    /* Use attributes and fName to create long name */
    if (SFTP_CreateLongName(out) != WS_SUCCESS) {
        WLOG(WS_LOG_DEBUG, "Error creating long name for %s", out->fName);
        WFREE(out->fName, out->heap, DYNTYPE_SFTP);
        out->fName = NULL;
        return WS_FATAL_ERROR;
    }

    return ret;
}
#elif defined(FREESCALE_MQX)
/* Freescale MQX 4.2
  * helper function that gets file information from reading directory
  *
  * returns WS_SUCCESS on success */
static int wolfSSH_SFTPNAME_readdir(WOLFSSH* ssh, WDIR* dir, WS_SFTPNAME* out,
        char* dirName)
{
    int ret, sz;
    char tmpName[MQX_DEFAULT_SFTP_NAME_SZ];
    MQXDIR* mqxdir = NULL;

    if (ssh == NULL || dir == NULL || out == NULL) {
        return WS_BAD_ARGUMENT;
    }
    mqxdir = *dir;

    if (_io_is_fs_valid(ssh->fs) == 0) {
        WLOG(WS_LOG_SFTP, "Invalid file system pointer");
        return WS_FATAL_ERROR;
    }

    ret = _io_mfs_dir_read(mqxdir->dirStruct, tmpName, sizeof(tmpName));
    if (ret < 0) {
        /* also how it reports the end of the directory */
        WLOG(WS_LOG_SFTP, "_io_mfs_dir_read() failed");
        return WS_EOF;
    }
    sz = (int)WSTRLEN(tmpName);

    /* remove /r/n that _io_mfs_dir_read() adds */
    if ((sz >= 2) && (WSTRNCMP(tmpName + sz - 2, "\r\n", 2) == 0)) {
        tmpName[sz - 2] = '\0';
        sz -= 2;
    }

    out->fName = (char*)WMALLOC(sz + 1, out->heap, DYNTYPE_SFTP);
    if (out->fName == NULL) {
        return WS_MEMORY_E;
    }
    WMEMCPY(out->fName, tmpName, sz);
    out->fName[sz] = '\0';
    out->fSz = sz;

    /* attempt to get file attributes. Could be directory or have none */
    {
        char  r[WOLFSSH_MAX_FILENAME];
        char  s[WOLFSSH_MAX_FILENAME];

        if (WSNPRINTF(r, sizeof(r), "%s/%s", dirName, out->fName)
                >= (int)sizeof(r)) {
            /* list the entry without attributes rather than fail */
            WLOG(WS_LOG_SFTP, "Path length too large");
        }
        else if (wolfSSH_RealPath(ssh->sftpDefaultPath, r, s, sizeof(s)) < 0) {
            WLOG(WS_LOG_SFTP, "Error cleaning path to get attributes");
        }
        else if (SFTP_GetAttributes(ssh->fs, s, &out->atrb, 0, ssh->ctx->heap)
                != WS_SUCCESS) {
            WLOG(WS_LOG_SFTP, "Unable to get attribute values for %s",
                    out->fName);
        }
    }

    /* Use attributes and fName to create long name */
    if (SFTP_CreateLongName(out) != WS_SUCCESS) {
        WLOG(WS_LOG_DEBUG, "Error creating long name for %s", out->fName);
        WFREE(out->fName, out->heap, DYNTYPE_SFTP);
        out->fName = NULL;
        return WS_FATAL_ERROR;
    }

    return WS_SUCCESS;
}

#elif defined(USE_WINDOWS_API)

/* helper function that gets file information from reading directory
*
* returns WS_SUCCESS on success
*/
static int wolfSSH_SFTPNAME_readdir(WOLFSSH* ssh, WDIR* dir, WS_SFTPNAME* out,
        char* dirName)
{
    int sz, special = 0;
    HANDLE findHandle;
    char realFileName[MAX_PATH];

    if (dir == NULL || ssh == NULL || out == NULL) {
        return WS_BAD_ARGUMENT;
    }

    /* special case of getting drives at "/" */
    if (dirName[0] == '/' && dirName[1] == 0) {
        if (ssh->driveIdx >= ssh->driveListCount)
            return WS_EOF;
        realFileName[0] = ssh->driveList[ssh->driveIdx++];
        realFileName[1] = ':';
        realFileName[2] = '\0';
        special = 1;
    }
    else if (*dir == INVALID_HANDLE_VALUE) {
        char name[MAX_PATH];
        word32 nameLen = (word32)WSTRLEN(dirName);

        if (nameLen > MAX_PATH - 2) {
            WLOG(WS_LOG_SFTP, "Path name is too long.");
            return WS_FATAL_ERROR;
        }
        WSTRNCPY(name, dirName, MAX_PATH);
        WSTRNCAT(name, "/*", MAX_PATH);

        findHandle = (HANDLE)WS_FindFirstFileA(name,
                realFileName, sizeof(realFileName), NULL, ssh->ctx->heap);

        if (findHandle == INVALID_HANDLE_VALUE)
            return WS_FATAL_ERROR;
        else
            *dir = findHandle;
    }
    else {
        unsigned long lastError = 0;

        findHandle = *dir;
        while (WS_FindNextFileA_ex(findHandle,
                    realFileName, sizeof(realFileName), &lastError) == 0) {
            if (lastError == ERROR_NO_MORE_FILES) {
                return WS_EOF;
            }
            if (lastError != ERROR_NO_UNICODE_TRANSLATION) {
                WLOG(WS_LOG_SFTP, "Error reading directory: %lu", lastError);
                return WS_FATAL_ERROR;
            }
            /* skip a name the locale cannot express; the handle has
             * already moved past it */
            WLOG(WS_LOG_SFTP, "Skipping an entry whose name does not convert");
        }
    }

    sz = (int)WSTRLEN(realFileName);
    out->fName = (char*)WMALLOC(sz + 1, out->heap, DYNTYPE_SFTP);
    if (out->fName == NULL) {
        return WS_MEMORY_E;
    }
    WMEMCPY(out->fName, realFileName, sz);
    out->fName[sz] = '\0';
    out->fSz = sz;

    /* attempt to get file attributes. Could be directory or have none */
    {
        char* buf;
        int   bufSz;

        bufSz = out->fSz + (int)WSTRLEN(dirName) + 2; /* /+nul */
        buf = (char*)WMALLOC(bufSz, out->heap, DYNTYPE_SFTP);
        if (buf == NULL) {
            WFREE(out->fName, out->heap, DYNTYPE_SFTP);
            out->fName = NULL;
            return WS_MEMORY_E;
        }

        if (!special) {
            WSNPRINTF(buf, bufSz, "%s/%s", dirName, out->fName);
        }
        else {
            WSNPRINTF(buf, bufSz, "%s/", realFileName);
        }
        if (SFTP_GetAttributes(ssh->fs, buf, &out->atrb, 0, ssh->ctx->heap)
                != WS_SUCCESS) {
            WLOG(WS_LOG_SFTP, "Unable to get attribute values for %s",
                out->fName);
        }
        WFREE(buf, out->heap, DYNTYPE_SFTP);
    }

    /* Use attributes and fName to create long name */
    if (SFTP_CreateLongName(out) != WS_SUCCESS) {
        WLOG(WS_LOG_DEBUG, "Error creating long name for %s", out->fName);
        WFREE(out->fName, out->heap, DYNTYPE_SFTP);
        out->fName = NULL;
        return WS_FATAL_ERROR;
    }

    return WS_SUCCESS;
}

#elif defined(WOLFSSH_FATFS)

/* helper function that gets file information from reading directory
 *
 * returns WS_SUCCESS on success
 */
static int wolfSSH_SFTPNAME_readdir(WOLFSSH* ssh, WDIR* dir, WS_SFTPNAME* out,
        char* dirName)
{
    FILINFO f;
    FILINFO *dp;
    int sz;

    if (dir == NULL || ssh == NULL || out == NULL) {
        return WS_BAD_ARGUMENT;
    }
    dp = &f;

    if (f_readdir(dir, dp) != FR_OK) {
        return WS_FATAL_ERROR;
    }
    if (dp->fname[0] == 0) {
        return WS_EOF;
    }
    sz = (int)WSTRLEN(dp->fname);
    out->fName = (char*)WMALLOC(sz + 1, out->heap, DYNTYPE_SFTP);
    if (out->fName == NULL) {
        return WS_MEMORY_E;
    }

    WMEMCPY(out->fName, dp->fname, sz);
    out->fName[sz] = '\0';
    out->fSz = sz;

    /* attempt to get file attributes. Could be directory or have none */
    {
        char  r[WOLFSSH_MAX_FILENAME];
        char  s[WOLFSSH_MAX_FILENAME];

        if (WSNPRINTF(r, sizeof(r), "%s/%s", dirName, out->fName)
                >= (int)sizeof(r)) {
            /* list the entry without attributes rather than fail */
            WLOG(WS_LOG_SFTP, "Path length too large");
        }
        else if (wolfSSH_RealPath(ssh->sftpDefaultPath, r, s, sizeof(s)) < 0) {
            WLOG(WS_LOG_SFTP, "Error cleaning path to get attributes");
        }
        else if (SFTP_GetAttributes(ssh->fs, s, &out->atrb, 0, ssh->ctx->heap)
                != WS_SUCCESS) {
            WLOG(WS_LOG_SFTP, "Unable to get attribute values for %s",
                    out->fName);
        }
    }

    /* Use attributes and fName to create long name */
    if (SFTP_CreateLongName(out) != WS_SUCCESS) {
        WLOG(WS_LOG_DEBUG, "Error creating long name for %s", out->fName);
        WFREE(out->fName, out->heap, DYNTYPE_SFTP);
        out->fName = NULL;
        return WS_FATAL_ERROR;
    }
    return WS_SUCCESS;
}

#elif defined(WOLFSSH_ZEPHYR)

/* helper function that gets file information from reading directory
 *
 * returns WS_SUCCESS on success
 */
static int wolfSSH_SFTPNAME_readdir(WOLFSSH* ssh, WDIR* dir, WS_SFTPNAME* out,
        char* dirName)
{
    struct fs_dirent dp;
    int sz;

    if (dir == NULL || ssh == NULL || out == NULL) {
        return WS_BAD_ARGUMENT;
    }

    if (fs_readdir(dir, &dp) != 0) {
        return WS_FATAL_ERROR;
    }
    /* 0 return and dp.name[0] == 0 means end-of-dir */
    if (dp.name[0] == 0) {
        return WS_EOF;
    }

    sz = (int)WSTRLEN(dp.name);
    out->fName = (char*)WMALLOC(sz + 1, out->heap, DYNTYPE_SFTP);
    if (out->fName == NULL) {
        return WS_MEMORY_E;
    }

    WMEMCPY(out->fName, dp.name, sz);
    out->fName[sz] = '\0';
    out->fSz = sz;

    /* attempt to get file attributes. Could be directory or have none */
    {
        char  r[WOLFSSH_MAX_FILENAME];
        char  s[WOLFSSH_MAX_FILENAME];

        if (WSNPRINTF(r, sizeof(r), "%s/%s", dirName, out->fName)
                >= (int)sizeof(r)) {
            /* list the entry without attributes rather than fail */
            WLOG(WS_LOG_SFTP, "Path length too large");
        }
        else if (wolfSSH_RealPath(ssh->sftpDefaultPath, r, s, sizeof(s)) < 0) {
            WLOG(WS_LOG_SFTP, "Error cleaning path to get attributes");
        }
        else if (SFTP_GetAttributes(ssh->fs, s, &out->atrb, 0, ssh->ctx->heap)
                != WS_SUCCESS) {
            WLOG(WS_LOG_SFTP, "Unable to get attribute values for %s",
                    out->fName);
        }
    }

    /* Use attributes and fName to create long name */
    if (SFTP_CreateLongName(out) != WS_SUCCESS) {
        WLOG(WS_LOG_DEBUG, "Error creating long name for %s", out->fName);
        WFREE(out->fName, out->heap, DYNTYPE_SFTP);
        out->fName = NULL;
        return WS_FATAL_ERROR;
    }

    return WS_SUCCESS;
}

#elif defined(MICROCHIP_MPLAB_HARMONY)
#ifndef WOLFSSH_USER_FILESYSTEM
int SFTP_GetAttributesStat(WS_SFTP_FILEATRB* atr, WSTAT_T* stats);
#endif

/* helper function that gets file information from reading directory
 *
 * returns WS_SUCCESS on success
 */
static int wolfSSH_SFTPNAME_readdir(WOLFSSH* ssh, WDIR* dir, WS_SFTPNAME* out,
        char* dirName)
{
    WSTAT_T stat;
    int sz;

    if (dir == NULL || ssh == NULL || out == NULL) {
        return WS_BAD_ARGUMENT;
    }

    if (*dir == SYS_FS_HANDLE_INVALID) {
        WLOG(WS_LOG_SFTP, "READ dir attempted with invalid handle");
        return WS_BAD_ARGUMENT;
    }
    WMEMSET(&stat, 0, sizeof(WSTAT_T));

    if (SYS_FS_DirRead(*dir, &stat) != SYS_FS_RES_SUCCESS) {
        return WS_FATAL_ERROR;
    }
    /* 0 return and stat.fname[0] == 0 means end-of-dir */
    if (stat.fname[0] == '\0') {
        return WS_EOF;
    }
    WLOG(WS_LOG_SFTP, "READ dir got name %s", stat.fname);

    sz = (int)WSTRLEN(stat.fname);
    out->fName = (char*)WMALLOC(sz + 1, out->heap, DYNTYPE_SFTP);
    if (out->fName == NULL) {
        return WS_MEMORY_E;
    }

    WMEMCPY(out->fName, stat.fname, sz);
    out->fName[sz] = '\0';
    out->fSz = sz;

    if (SFTP_GetAttributesStat(&out->atrb, &stat) != WS_SUCCESS) {
        WLOG(WS_LOG_SFTP, "Unable to get attribute values for %s",
                out->fName);
    }

    /* Use attributes and fName to create long name */
    if (SFTP_CreateLongName(out) != WS_SUCCESS) {
        WLOG(WS_LOG_DEBUG, "Error creating long name for %s", out->fName);
        WFREE(out->fName, out->heap, DYNTYPE_SFTP);
        out->fName = NULL;
        return WS_FATAL_ERROR;
    }
    return WS_SUCCESS;
}

#else

/* helper function that gets file information from reading directory
 *
 * returns WS_SUCCESS on success
 */
static int wolfSSH_SFTPNAME_readdir(WOLFSSH* ssh, WDIR* dir, WS_SFTPNAME* out,
        char* dirName)
{
    struct dirent* dp;
    int sz;

    if (dir == NULL || ssh == NULL || out == NULL) {
        return WS_BAD_ARGUMENT;
    }

#ifdef WOLFSSH_SFTP_ERRNO
    /* readdir() leaves errno alone at the end of the directory */
    errno = 0;
#endif
    dp = WREADDIR(ssh->fs, dir);
    if (dp == NULL) {
    #ifdef WOLFSSH_SFTP_ERRNO
        if (errno != 0) {
            return WS_FATAL_ERROR;
        }
    #endif
        return WS_EOF;
    }

    sz = (int)WSTRLEN(dp->d_name);
    out->fName = (char*)WMALLOC(sz + 1, out->heap, DYNTYPE_SFTP);
    if (out->fName == NULL) {
        return WS_MEMORY_E;
    }

    WMEMCPY(out->fName, dp->d_name, sz);
    out->fName[sz] = '\0';
    out->fSz = sz;

    /* attempt to get file attributes. Could be directory or have none */
    {
        char  r[WOLFSSH_MAX_FILENAME];
        char  s[WOLFSSH_MAX_FILENAME];

        if (WSNPRINTF(r, sizeof(r), "%s/%s", dirName, out->fName)
                >= (int)sizeof(r)) {
            /* list the entry without attributes rather than fail */
            WLOG(WS_LOG_SFTP, "Path length too large");
        }
        else if (wolfSSH_RealPath(ssh->sftpDefaultPath, r, s, sizeof(s)) < 0) {
            WLOG(WS_LOG_SFTP, "Error cleaning path to get attributes");
        }
        else if (SFTP_GetAttributes(ssh->fs, s, &out->atrb, 1, ssh->ctx->heap)
                != WS_SUCCESS) {
            WLOG(WS_LOG_SFTP, "Unable to get attribute values for %s",
                    out->fName);
        }
    }

    /* Use attributes and fName to create long name */
    if (SFTP_CreateLongName(out) != WS_SUCCESS) {
        WLOG(WS_LOG_DEBUG, "Error creating long name for %s", out->fName);
        WFREE(out->fName, out->heap, DYNTYPE_SFTP);
        out->fName = NULL;
        out->fSz = 0;
        return WS_FATAL_ERROR;
    }

    return WS_SUCCESS;
}
#endif


/* helper function to create a name packet. out buffer will have the following
 * format on success
 *
 * [ SFTP header ] [ count ] [ file [ name | long name | attribs ] ].
 *
 * outSz gets set to the size of resulting buffer
 * returns WS_SUCCESS on success
 */
static int wolfSSH_SFTP_SendName(WOLFSSH* ssh, WS_SFTPNAME* list, word32 count,
        byte* out, word32* outSz, int reqId)
{
    WS_SFTPNAME* cur = list;
    word32 i, idx = 0;

    if (out == NULL || outSz == NULL || ssh == NULL || list == NULL) {
        return WS_BAD_ARGUMENT;
    }

    if (*outSz < WOLFSSH_SFTP_HEADER + UINT32_SZ) {
        return WS_BUFFER_E;
    }

    if (SFTP_SetHeader(ssh, reqId, WOLFSSH_FTP_NAME,
                *outSz - WOLFSSH_SFTP_HEADER, out) != WS_SUCCESS) {
        return WS_BUFFER_E;
    }
    idx += WOLFSSH_SFTP_HEADER;

    c32toa(count, out + idx); idx += UINT32_SZ;

    for (i = 0; i < count && cur != NULL; i++) {
        if (*outSz - idx < cur->fSz + cur->lSz + UINT32_SZ * 2) {
            /* not enough space for the buffer */
            return WS_FATAL_ERROR;
        }

        c32toa(cur->fSz, out + idx); idx += UINT32_SZ;
        WMEMCPY(out + idx, cur->fName, cur->fSz); idx += cur->fSz;
        c32toa(cur->lSz, out + idx); idx += UINT32_SZ;
        WMEMCPY(out + idx, cur->lName, cur->lSz); idx += cur->lSz;
        if (SFTP_SetAttributes(ssh, out + idx, *outSz - idx, &cur->atrb) !=
                WS_SUCCESS) {
            return WS_FATAL_ERROR;
        }
        idx += SFTP_AttributesSz(ssh, &cur->atrb);
        cur = cur->next;
    }

    *outSz = idx;

    return WS_SUCCESS;
}

/* Handles packet to read a directory
 *
 * returns WS_SUCCESS on success
 */
int wolfSSH_SFTP_RecvReadDir(WOLFSSH* ssh, int reqId, byte* data, word32 maxSz)
{
    WDIR*  dir = NULL;
    word32 handle[2] = {0, 0};
    word32 sz;
    word32 idx = 0;
    int count = 0;
    int ret;
    int rc;
    WS_SFTPNAME* name = NULL;
    WS_SFTPNAME* list = NULL;
    word32 outSz = 0;
    WS_DIR_LIST* cur;
    char* dirName = NULL;
    byte* out = NULL;

    if (ssh == NULL) {
        return WS_BAD_ARGUMENT;
    }

    WLOG(WS_LOG_SFTP, "Receiving WOLFSSH_FTP_READDIR");

    cur = ssh->dirList;
    #ifdef USE_WINDOWS_API
        dir = INVALID_HANDLE_VALUE;
    #endif

    /* get directory handle */
    if (GetSize(&sz, data, maxSz, &idx) != WS_SUCCESS) {
        return SFTP_SendBadMessage(ssh, reqId);
    }

    if (sz != (WOLFSSH_HANDLE_ID_SZ)) {
        WLOG(WS_LOG_SFTP, "Unexpected handle size");
        rc = SFTP_SendStatus(ssh, WOLFSSH_FTP_FAILURE, reqId,
                "Unknown Handle");
        return (rc == WS_SUCCESS) ? WS_BAD_FILE_E : rc;
    }
    if (GetUint32(&handle[0], data, maxSz, &idx) != WS_SUCCESS
            || GetUint32(&handle[1], data, maxSz, &idx) != WS_SUCCESS) {
        return SFTP_SendBadMessage(ssh, reqId);
    }

    /* find DIR given handle */
    while (cur != NULL) {
        if (cur->id[0] == handle[0] && cur->id[1] == handle[1]) {
            dir = &cur->dir;
            dirName = cur->dirName;
            break;
        }
        cur = cur->next;
    }
    if (cur == NULL) {
        /* unable to find handle */
        WLOG(WS_LOG_SFTP, "Unable to find handle");
        rc = SFTP_SendStatus(ssh, WOLFSSH_FTP_FAILURE, reqId,
                "Unknown Handle");
        return (rc == WS_SUCCESS) ? WS_BAD_FILE_E : rc;
    }

    /* Read up to WOLFSSH_MAX_SFTP_READDIR entries. The handle keeps its
     * place, so the next READDIR carries on from here. */
    outSz += UINT32_SZ + WOLFSSH_SFTP_HEADER; /* hold header+number of files */
    ret = WS_SUCCESS;
    while (!cur->isEof && count < WOLFSSH_MAX_SFTP_READDIR) {
        name = wolfSSH_SFTPNAME_new(ssh->ctx->heap);
        if (name == NULL) {
            ret = WS_MEMORY_E;
            break;
        }
        ret = wolfSSH_SFTPNAME_readdir(ssh, dir, name, dirName);
        if (ret == WS_EOF) {
            wolfSSH_SFTPNAME_free(name);
            cur->isEof = 1;
            ret = WS_SUCCESS;
            break;
        }
        if (ret == WS_NEXT_ERROR) {
            /* name is the last entry */
            cur->isEof = 1;
            ret = WS_SUCCESS;
        }
        if (ret != WS_SUCCESS) {
            wolfSSH_SFTPNAME_free(name);
            break;
        }
        count++;
        outSz += name->fSz + name->lSz + (UINT32_SZ * 2);
        outSz += SFTP_AttributesSz(ssh, &name->atrb);
        name->next = list;
        list = name;
    }

    if (ret == WS_SUCCESS && count == 0) {
        wolfSSH_SFTPNAME_list_free(list);
        return SFTP_SendStatus(ssh, WOLFSSH_FTP_EOF, reqId,
                "No More Files In Directory");
    }

    if (ret == WS_SUCCESS) {
        out = (byte*)WMALLOC(outSz, ssh->ctx->heap, DYNTYPE_BUFFER);
        if (out == NULL) {
            ret = WS_MEMORY_E;
        }
    }
    if (ret == WS_SUCCESS) {
        ret = wolfSSH_SFTP_SendName(ssh, list, count, out, &outSz, reqId);
        if (ret == WS_SUCCESS) {
            /* set send out buffer, "out" is taken by ssh  */
            wolfSSH_SFTP_RecvSetSend(ssh, out, outSz);
        }
        else {
            WFREE(out, ssh->ctx->heap, DYNTYPE_BUFFER);
        }
    }
    wolfSSH_SFTPNAME_list_free(list);

    if (ret != WS_SUCCESS) {
        WLOG(WS_LOG_SFTP, "Error reading directory: %d", ret);
        rc = SFTP_SendStatus(ssh, WOLFSSH_FTP_FAILURE, reqId,
                "Unable To Read Directory");
        if (rc != WS_SUCCESS) {
            ret = rc;
        }
    }

    return ret;
}


/* Handles packet to close a directory
 *
 * returns 0 on success
 */
int wolfSSH_SFTP_RecvCloseDir(WOLFSSH* ssh, byte* handle, word32 handleSz)
{
    WS_DIR_LIST* cur;
    word32 h[2] = {0,0};

    if (ssh == NULL || handle == NULL || handleSz != WOLFSSH_HANDLE_ID_SZ) {
        return WS_BAD_ARGUMENT;
    }

    WLOG(WS_LOG_SFTP, "Receiving WOLFSSH_FTP_CLOSE Directory");

    /* find DIR given handle */
    cur = ssh->dirList;
    SFTP_HandleIdDecode(handle, h);
    while (cur != NULL) {
        if (cur->id[0] == h[0] && cur->id[1] == h[1]) {
            break;
        }
        cur = cur->next;
    }
    if (cur == NULL) {
        /* handle is not a directory handle; let the caller fall back to the
         * file-handle close path */
        return WS_BAD_FILE_E;
    }

#ifdef USE_WINDOWS_API
    FindClose(cur->dir);
#else
    WCLOSEDIR(ssh->fs, &cur->dir);
#endif

    /* remove directory from list */
    if (cur != NULL) {
        WS_DIR_LIST* pre = ssh->dirList;

        WLOG(WS_LOG_SFTP, "Free'ing and closing handle %d%d pointer of [%p]",
                cur->id[1], cur->id[0], cur);
        /* case where node is at head of list */
        if (pre == cur) {
            ssh->dirList = cur->next;
            WFREE(cur->dirName, ssh->ctx->heap, DYNTYPE_SFTP);
            WFREE(cur, ssh->ctx->heap, DYNTYPE_SFTP);
        }
        else {
            while (pre->next != NULL && pre->next != cur) pre = pre->next;
            if (pre->next != cur) {
                /* error case where current handle is not in list? */
                return WS_FATAL_ERROR;
            }
            else {
                pre->next = cur->next;
                WFREE(cur->dirName, ssh->ctx->heap, DYNTYPE_SFTP);
                WFREE(cur, ssh->ctx->heap, DYNTYPE_SFTP);
            }
        }
    }

    return WS_SUCCESS;
}

#endif /* NO_WOLFSSH_DIR */

/* returns 1 when the session already holds the maximum file handles */
static int SFTP_FileHandleCapped(WOLFSSH* ssh)
{
    WS_FILE_LIST* cur;
    word32 count = 0;

    for (cur = ssh->fileList; cur != NULL; cur = cur->next) {
        if (++count >= WOLFSSH_MAX_SFTP_HANDLES) {
            return 1;
        }
    }

    return 0;
}


/* Add a file handle to the tracking list keeping track of open files
 * returns WS_SUCCESS on success */
static int SFTP_AddFileHandle(WOLFSSH* ssh,
#ifdef USE_WINDOWS_API
    HANDLE fd,
#else
    WFD fd,
#endif
    const char* fileName, word32 id[2], int isAppend)
{
    WS_FILE_LIST* cur = NULL;
    char* fileNameCopy = NULL;
    word32 fileNameSz;

    if (ssh == NULL || fileName == NULL) {
        return WS_BAD_ARGUMENT;
    }

    /* Backstop only. RecvOpen checks the cap before opening the file, so a
     * refused request leaves no O_CREAT/O_TRUNC side effect behind; reaching
     * the cap here means a caller skipped that check. */
    if (SFTP_FileHandleCapped(ssh)) {
        WLOG(WS_LOG_SFTP, "Too many open file handles for session");
        return WS_MEMORY_E;
    }

    cur = (WS_FILE_LIST*)WMALLOC(sizeof(WS_FILE_LIST), ssh->ctx->heap,
        DYNTYPE_SFTP);
    if (cur == NULL) {
        return WS_MEMORY_E;
    }

    fileNameSz   = (word32)WSTRLEN(fileName) + 1; /* +1 for null terminator */
    if (fileNameSz > WOLFSSH_MAX_FILENAME) {
        WFREE(cur, ssh->ctx->heap, DYNTYPE_SFTP);
        return WS_BUFFER_E;
    }
    fileNameCopy = (char*)WMALLOC(fileNameSz, ssh->ctx->heap, DYNTYPE_PATH);
    if (fileNameCopy == NULL) {
        WFREE(cur, ssh->ctx->heap, DYNTYPE_SFTP);
        return WS_MEMORY_E;
    }

    WMEMCPY(fileNameCopy, fileName, fileNameSz);
    fileNameCopy[fileNameSz-1] = '\0';
    cur->fd = fd;
    cur->fileName = fileNameCopy;
    cur->id[0] = id[0];
    cur->id[1] = id[1];
    cur->isAppend = (isAppend != 0) ? 1 : 0;
    cur->next     = ssh->fileList;
    ssh->fileList = cur;

    return WS_SUCCESS;
}

/* Find a file handle by ID
 * returns WS_FILE_LIST pointer on success and NULL on failure */
static WS_FILE_LIST* SFTP_FindFileHandle(WOLFSSH* ssh, word32 id[2])
{
    WS_FILE_LIST* cur = ssh->fileList;

    while (cur != NULL) {
        if (cur->id[0] == id[0] && cur->id[1] == id[1]) {
            return cur;
        }
        cur = cur->next;
    }

    return NULL;
}

/* Remove and free a file handle from the tracking list
 * returns WS_SUCCESS on success */
static int SFTP_RemoveFileHandle(WOLFSSH* ssh, word32 id[2])
{
    WS_FILE_LIST* cur = ssh->fileList;
    WS_FILE_LIST* prev = NULL;

    while (cur != NULL) {
        if (cur->id[0] == id[0] && cur->id[1] == id[1]) {
            break;
        }
        prev = cur;
        cur = cur->next;
    }

    if (cur == NULL) {
        return WS_BAD_ARGUMENT;
    }

    /* remove from list */
    if (prev == NULL) {
        ssh->fileList = cur->next;
    }
    else {
        prev->next = cur->next;
    }

    /* free resources */
    if (cur->fileName != NULL) {
        WFREE(cur->fileName, ssh->ctx->heap, DYNTYPE_PATH);
    }
    WFREE(cur, ssh->ctx->heap, DYNTYPE_SFTP);

    return WS_SUCCESS;
}

/* Free and close all file handles in the tracking list
 * returns WS_SUCCESS on success */
static int SFTP_FreeAllFileHandles(WOLFSSH* ssh)
{
    WS_FILE_LIST* cur = ssh->fileList;

    while (cur != NULL) {
        WS_FILE_LIST* toFree = cur;
        cur = cur->next;

        /* close the file */
#ifdef MICROCHIP_MPLAB_HARMONY
        WFCLOSE(ssh->fs, &toFree->fd);
#elif defined(USE_WINDOWS_API)
        CloseHandle(toFree->fd);
#else
        WCLOSE(ssh->fs, toFree->fd);
#endif

        /* free resources */
        if (toFree->fileName != NULL) {
            WFREE(toFree->fileName, ssh->ctx->heap, DYNTYPE_PATH);
        }
        WFREE(toFree, ssh->ctx->heap, DYNTYPE_SFTP);
    }

    ssh->fileList = NULL;
    return WS_SUCCESS;
}

/* Handles packet to write a file
 *
 * returns WS_SUCCESS on success
 */
int wolfSSH_SFTP_RecvWrite(WOLFSSH* ssh, int reqId, byte* data, word32 maxSz)
#ifndef USE_WINDOWS_API
{
    WFD    fd = 0;
    int    ret  = WS_SUCCESS;
    int    rc;
    int    isAppend = 0;
    word32 idx  = 0;
    word32 ofst[2] = {0,0};

    const byte* str;
    word32 strSz;

    char  suc[] = "Write File Success";
    char  err[] = "Write File Error";
    char* res  = suc;
    byte  type = WOLFSSH_FTP_OK;

    if (ssh == NULL) {
        return WS_BAD_ARGUMENT;
    }
    WOLFSSH_UNUSED(isAppend); /* only read on ports that define WWRITE */

    WLOG(WS_LOG_SFTP, "Receiving WOLFSSH_FTP_WRITE");

    /* get file handle */
    if (GetStringRef(&strSz, &str, data, maxSz, &idx) != WS_SUCCESS) {
        WLOG(WS_LOG_SFTP, "Error parsing file handle");
        res  = err;
        type = WOLFSSH_FTP_BADMSG;
        ret  = WS_BUFFER_E;
    }

    if (ret == WS_SUCCESS) {
        if (strSz != WOLFSSH_HANDLE_ID_SZ) {
            WLOG(WS_LOG_SFTP, "Invalid file handle size - expected %d bytes",
                (int)WOLFSSH_HANDLE_ID_SZ);
            res  = err;
            type = WOLFSSH_FTP_FAILURE;
            ret  = WS_BAD_FILE_E;
        }
        else {
            word32 handle[2] = {0, 0};
            WS_FILE_LIST* fileEntry = NULL;

            SFTP_HandleIdDecode(str, handle);

            fileEntry = SFTP_FindFileHandle(ssh, handle);
            if (fileEntry == NULL) {
                WLOG(WS_LOG_SFTP, "Invalid file handle - not found in session");
                res  = err;
                type = WOLFSSH_FTP_FAILURE;
                ret  = WS_BAD_FILE_E;
            }
            else {
                fd = fileEntry->fd;
                isAppend = fileEntry->isAppend;
            }
        }
    }

    if (ret == WS_SUCCESS) {
        /* get offset into file */
        if (GetUint32(&ofst[1], data, maxSz, &idx) != WS_SUCCESS
                || GetUint32(&ofst[0], data, maxSz, &idx) != WS_SUCCESS) {
            return SFTP_SendBadMessage(ssh, reqId);
        }

        /* get length to be written */
        if (GetStringRef(&strSz, &str, data, maxSz, &idx) != WS_SUCCESS) {
            return SFTP_SendBadMessage(ssh, reqId);
        }

        {
            word32 written = 0;

            /* Retry while WPWRITE makes forward progress; bail on error
             * or zero return to avoid spinning on a stuck backend. */
            while (written < strSz) {
            #ifdef WWRITE
                if (isAppend) {
                    /* FXF_APPEND: the offset is ignored and the O_APPEND
                     * fd puts the write at EOF. pwrite() would honor the
                     * offset on every POSIX system but Linux. */
                    /* cppcheck-suppress constStatement */
                    ret = WWRITE(ssh->fs, fd, (byte*)str + written,
                            strSz - written);
                }
                else
            #endif
                {
                    ret = WPWRITE(ssh->fs, fd, (byte*)str + written,
                            strSz - written, ofst);
                }
                if (ret <= 0) {
                    break;
                }
                written += (word32)ret;
                /* Advance the split 64-bit offset, propagating carry. */
                ofst[0] += (word32)ret;
                if (ofst[0] < (word32)ret) {
                    ofst[1] += 1;
                }
            }

            if (ret < 0) {
        #if defined(WOLFSSL_NUCLEUS) && defined(DEBUG_WOLFSSH)
                if (ret == NUF_NOSPC) {
                    WLOG(WS_LOG_SFTP, "Ran out of memory");
                }
        #endif
                WLOG(WS_LOG_SFTP, "Error writing to file");
                res  = err;
                type = WOLFSSH_FTP_FAILURE;
                ret  = WS_INVALID_STATE_E;
            }
            else if (written != strSz) {
                WLOG(WS_LOG_SFTP, "Short write: %u of %u bytes",
                        written, strSz);
                res  = err;
                type = WOLFSSH_FTP_FAILURE;
                ret  = WS_INVALID_STATE_E;
            }
            else {
                ret = WS_SUCCESS;
            }
        }
    }

    /* keep the operation result on success; on a send failure propagate it so
     * a status-buffer allocation failure surfaces as WS_MEMORY_E */
    rc = SFTP_SendStatus(ssh, type, reqId, res);
    if (rc != WS_SUCCESS) {
        return rc;
    }
    return ret;
}
#else /* USE_WINDOWS_API */
{
    OVERLAPPED offset;
    HANDLE fd;
    DWORD bytesWritten;
    int ret = WS_SUCCESS;
    int rc;
    int isAppend = 0;
    word32 idx  = 0;

    const byte* str;
    word32 strSz;

    char  suc[] = "Write File Success";
    char  err[] = "Write File Error";
    char* res  = suc;
    byte  type = WOLFSSH_FTP_OK;

    if (ssh == NULL) {
        return WS_BAD_ARGUMENT;
    }

    WLOG(WS_LOG_SFTP, "Receiving WOLFSSH_FTP_WRITE");

    /* get file handle */
    if (GetStringRef(&strSz, &str, data, maxSz, &idx) != WS_SUCCESS) {
        WLOG(WS_LOG_SFTP, "Error parsing file handle");
        res  = err;
        type = WOLFSSH_FTP_BADMSG;
        ret  = WS_BUFFER_E;
    }

    if (ret == WS_SUCCESS) {
        if (strSz != WOLFSSH_HANDLE_ID_SZ) {
            WLOG(WS_LOG_SFTP, "Invalid file handle size - expected %d bytes",
                (int)WOLFSSH_HANDLE_ID_SZ);
            res  = err;
            type = WOLFSSH_FTP_FAILURE;
            ret  = WS_BAD_FILE_E;
        }
        else {
            word32 handle[2] = {0, 0};
            WS_FILE_LIST* fileEntry = NULL;

            SFTP_HandleIdDecode(str, handle);

            fileEntry = SFTP_FindFileHandle(ssh, handle);
            if (fileEntry == NULL) {
                WLOG(WS_LOG_SFTP, "Invalid file handle - not found in session");
                res  = err;
                type = WOLFSSH_FTP_FAILURE;
                ret  = WS_BAD_FILE_E;
            }
            else {
                fd = fileEntry->fd;
                isAppend = fileEntry->isAppend;
            }
        }
    }

    if (ret == WS_SUCCESS) {
        /* get offset into file */
        WMEMSET(&offset, 0, sizeof(OVERLAPPED));
        if (GetUint32(&strSz, data, maxSz, &idx) != WS_SUCCESS) {
            return SFTP_SendBadMessage(ssh, reqId);
        }
        offset.OffsetHigh = (DWORD)strSz;
        if (GetUint32(&strSz, data, maxSz, &idx) != WS_SUCCESS) {
            return SFTP_SendBadMessage(ssh, reqId);
        }
        offset.Offset = (DWORD)strSz;

        /* WOLFSSH_FXF_APPEND was requested at open: FILE_APPEND_DATA alone
         * does not force writes to EOF once the handle also carries
         * FILE_WRITE_DATA (granted implicitly by GENERIC_WRITE). Resolving
         * EOF ourselves with GetFileSizeEx() and writing at that offset is a
         * non-atomic read-modify-write: the file is shared FILE_SHARE_WRITE,
         * so concurrent appenders would resolve the same offset and overwrite
         * each other. Setting both OVERLAPPED offset fields to 0xFFFFFFFF
         * tells WriteFile() to append atomically at end of file, matching
         * the POSIX O_APPEND path. */
        if (isAppend) {
            offset.Offset     = 0xFFFFFFFF;
            offset.OffsetHigh = 0xFFFFFFFF;
        }
    }

    if (ret == WS_SUCCESS) {
        /* get length to be written */
        if (GetStringRef(&strSz, &str, data, maxSz, &idx) != WS_SUCCESS) {
            return SFTP_SendBadMessage(ssh, reqId);
        }

        /* A short write is a failure too, as on the POSIX side. */
        if (WriteFile(fd, str, strSz, &bytesWritten, &offset) == 0 ||
                bytesWritten != strSz) {
            WLOG(WS_LOG_SFTP, "Error writing to file");
            res  = err;
            type = WOLFSSH_FTP_FAILURE;
            ret  = WS_INVALID_STATE_E;
        }
        else {
            ret = WS_SUCCESS;
        }
    }

    /* keep the operation result on success; on a send failure propagate it so
     * a status-buffer allocation failure surfaces as WS_MEMORY_E */
    rc = SFTP_SendStatus(ssh, type, reqId, res);
    if (rc != WS_SUCCESS) {
        return rc;
    }
    return ret;
}

#endif /* USE_WINDOWS_API */


/* Handles packet to read a file
 *
 * returns WS_SUCCESS on success
 */
int wolfSSH_SFTP_RecvRead(WOLFSSH* ssh, int reqId, byte* data, word32 maxSz)
#ifndef USE_WINDOWS_API
{
    WFD    fd = 0;
    int    ret = WS_SUCCESS;
    word32 idx  = 0;
    word32 ofst[2] = {0, 0};

    byte*  out = NULL;
    word32 outSz = 0;
    const byte* str;
    word32 strSz;
    word32 allocSz = 0;

    char* res  = NULL;
    char err[] = "Read File Error";
    char eof[] = "Read EOF";
    byte type = WOLFSSH_FTP_FAILURE;

    if (ssh == NULL) {
        return WS_BAD_ARGUMENT;
    }

    WLOG(WS_LOG_SFTP, "Receiving WOLFSSH_FTP_READ");

    /* get file handle */
    if (GetStringRef(&strSz, &str, data, maxSz, &idx) != WS_SUCCESS) {
        return SFTP_SendBadMessage(ssh, reqId);
    }

    if (strSz != WOLFSSH_HANDLE_ID_SZ) {
        WLOG(WS_LOG_SFTP, "Invalid file handle size - expected %d bytes",
            (int)WOLFSSH_HANDLE_ID_SZ);
        res  = err;
        type = WOLFSSH_FTP_FAILURE;
        ret  = WS_BAD_FILE_E;
    }
    else {
        word32 handle[2] = {0, 0};
        WS_FILE_LIST* fileEntry = NULL;

        SFTP_HandleIdDecode(str, handle);

        /* Find the file handle in our tracking list */
        fileEntry = SFTP_FindFileHandle(ssh, handle);
        if (fileEntry == NULL) {
            WLOG(WS_LOG_SFTP, "Invalid file handle - not found in session");
            res  = err;
            type = WOLFSSH_FTP_FAILURE;
            ret  = WS_BAD_FILE_E;
        }
        else {
            fd = fileEntry->fd;
        }
    }

    if (ret == WS_SUCCESS) {
        /* get offset into file */
        if (GetUint32(&ofst[1], data, maxSz, &idx) != WS_SUCCESS
                || GetUint32(&ofst[0], data, maxSz, &idx) != WS_SUCCESS) {
            return SFTP_SendBadMessage(ssh, reqId);
        }

        /* get length to be read */
        if (GetUint32(&strSz, data, maxSz, &idx) != WS_SUCCESS) {
            return SFTP_SendBadMessage(ssh, reqId);
        }
        /* Clamp to the maximum payload; a short read is a valid reply,
         * and filexfer-02 section 3 only promises reads of 32768 bytes. */
        if (strSz > WOLFSSH_MAX_SFTP_RW) {
            strSz = WOLFSSH_MAX_SFTP_RW;
        }

        /* read from handle and send data back to client */
        allocSz = strSz + WOLFSSH_SFTP_HEADER + UINT32_SZ;
        out = (byte*)WMALLOC(allocSz, ssh->ctx->heap, DYNTYPE_BUFFER);
        if (out == NULL) {
            return WS_MEMORY_E;
        }

        ret = WPREAD(ssh->fs, fd,
                out + UINT32_SZ + WOLFSSH_SFTP_HEADER, strSz, ofst);
        if (ret < 0 || (word32)ret > strSz) {
            WLOG(WS_LOG_SFTP, "Error reading from file");
            res  = err;
            type = WOLFSSH_FTP_FAILURE;
            ret  = WS_BAD_FILE_E;
        }
        else {
            outSz = (word32)ret + WOLFSSH_SFTP_HEADER + UINT32_SZ;
        }

        /* eof */
        if (ret == 0) {
            WLOG(WS_LOG_SFTP, "Error reading from file, EOF");
            res = eof;
            type = WOLFSSH_FTP_EOF;
            ret = WS_SUCCESS; /* end of file is not fatal error */
        }
    }

    if (res != NULL) {
        if (wolfSSH_SFTP_CreateStatus(ssh, type, reqId, res, "English", NULL,
                &outSz) != WS_SIZE_ONLY) {
            WFREE(out, ssh->ctx->heap, DYNTYPE_BUFFER);
            return WS_FATAL_ERROR;
        }
        if (out == NULL || outSz > allocSz) {
            /* need to increase buffer size for holding status packet */
            WFREE(out, ssh->ctx->heap, DYNTYPE_BUFFER);
            out = (byte*)WMALLOC(outSz, ssh->ctx->heap, DYNTYPE_BUFFER);
            if (out == NULL) {
                return WS_MEMORY_E;
            }
        }
        if (wolfSSH_SFTP_CreateStatus(ssh, type, reqId, res, "English", out,
                    &outSz) != WS_SUCCESS) {
            WFREE(out, ssh->ctx->heap, DYNTYPE_BUFFER);
            return WS_FATAL_ERROR;
        }
    }
    else {
        SFTP_CreatePacket(ssh, WOLFSSH_FTP_DATA, out, outSz, NULL, 0);
    }

    /* set send out buffer, "out" is taken by ssh  */
    wolfSSH_SFTP_RecvSetSend(ssh, out, outSz);
    return ret;
}
#else /* USE_WINDOWS_API */
{
    OVERLAPPED offset;
    HANDLE fd;
    DWORD bytesRead;
    int ret = WS_SUCCESS;
    word32 idx  = 0;

    byte*  out = NULL;
    word32 outSz = 0;
    const byte* str;
    word32 strSz;
    word32 allocSz = 0;

    char* res  = NULL;
    char err[] = "Read File Error";
    char eof[] = "Read EOF";
    byte type = WOLFSSH_FTP_FAILURE;

    if (ssh == NULL) {
        return WS_BAD_ARGUMENT;
    }

    WLOG(WS_LOG_SFTP, "Receiving WOLFSSH_FTP_READ");

    /* get file handle */
    if (GetStringRef(&strSz, &str, data, maxSz, &idx) != WS_SUCCESS) {
        return SFTP_SendBadMessage(ssh, reqId);
    }

    if (strSz != WOLFSSH_HANDLE_ID_SZ) {
        WLOG(WS_LOG_SFTP, "Invalid file handle size - expected %d bytes",
            (int)WOLFSSH_HANDLE_ID_SZ);
        res  = err;
        type = WOLFSSH_FTP_FAILURE;
        ret  = WS_BAD_FILE_E;
    }
    else {
        word32 handle[2] = {0, 0};
        WS_FILE_LIST* fileEntry = NULL;

        SFTP_HandleIdDecode(str, handle);

        /* Find the file handle in our tracking list */
        fileEntry = SFTP_FindFileHandle(ssh, handle);
        if (fileEntry == NULL) {
            WLOG(WS_LOG_SFTP, "Invalid file handle - not found in session");
            res  = err;
            type = WOLFSSH_FTP_FAILURE;
            ret  = WS_BAD_FILE_E;
        }
        else {
            fd = fileEntry->fd;
        }
    }

    if (ret == WS_SUCCESS) {
        WMEMSET(&offset, 0, sizeof(OVERLAPPED));

        /* get offset into file */
        if (GetUint32(&strSz, data, maxSz, &idx) != WS_SUCCESS) {
            return SFTP_SendBadMessage(ssh, reqId);
        }
        offset.OffsetHigh = (DWORD)strSz;
        if (GetUint32(&strSz, data, maxSz, &idx) != WS_SUCCESS) {
            return SFTP_SendBadMessage(ssh, reqId);
        }
        offset.Offset = (DWORD)strSz;

        /* get length to be read */
        if (GetUint32(&strSz, data, maxSz, &idx) != WS_SUCCESS) {
            return SFTP_SendBadMessage(ssh, reqId);
        }
        /* Clamp to the maximum payload; a short read is a valid reply,
         * and filexfer-02 section 3 only promises reads of 32768 bytes. */
        if (strSz > WOLFSSH_MAX_SFTP_RW) {
            strSz = WOLFSSH_MAX_SFTP_RW;
        }

        /* read from handle and send data back to client */
        allocSz = strSz + WOLFSSH_SFTP_HEADER + UINT32_SZ;
        out = (byte*)WMALLOC(allocSz, ssh->ctx->heap, DYNTYPE_BUFFER);
        if (out == NULL) {
            return WS_MEMORY_E;
        }

        if (ReadFile(fd, out + UINT32_SZ + WOLFSSH_SFTP_HEADER, strSz,
                    &bytesRead, &offset) == 0) {
            if (GetLastError() == ERROR_HANDLE_EOF) {
                ret = 0; /* return 0 for end of file */
            }
            else {
                ret = -1;
            }
        }
        else {
            ret = (int)bytesRead;
            outSz = (word32)ret + WOLFSSH_SFTP_HEADER + UINT32_SZ;
        }

        if (ret < 0) {
            WLOG(WS_LOG_SFTP, "Error reading from file");
            res  = err;
            type = WOLFSSH_FTP_FAILURE;
            ret  = WS_BAD_FILE_E;
        }

        /* eof */
        if (ret == 0) {
            WLOG(WS_LOG_SFTP, "Error reading from file, EOF");
            res = eof;
            type = WOLFSSH_FTP_EOF;
            ret = WS_SUCCESS; /* end of file is not fatal error */
        }
    }

    if (res != NULL) {
        if (wolfSSH_SFTP_CreateStatus(ssh, type, reqId, res, "English", NULL,
                &outSz) != WS_SIZE_ONLY) {
            WFREE(out, ssh->ctx->heap, DYNTYPE_BUFFER);
            return WS_FATAL_ERROR;
        }
        if (out == NULL || outSz > allocSz) {
            /* need to increase buffer size for holding status packet */
            WFREE(out, ssh->ctx->heap, DYNTYPE_BUFFER);
            out = (byte*)WMALLOC(outSz, ssh->ctx->heap, DYNTYPE_BUFFER);
            if (out == NULL) {
                return WS_MEMORY_E;
            }
        }
        if (wolfSSH_SFTP_CreateStatus(ssh, type, reqId, res, "English", out,
                    &outSz) != WS_SUCCESS) {
            WFREE(out, ssh->ctx->heap, DYNTYPE_BUFFER);
            return WS_FATAL_ERROR;
        }
    }
    else {
        SFTP_CreatePacket(ssh, WOLFSSH_FTP_DATA, out, outSz, NULL, 0);
    }

    /* set send out buffer, "out" is taken by ssh  */
    wolfSSH_SFTP_RecvSetSend(ssh, out, outSz);
    return ret;
}

#endif /* USE_WINDOWS_API */


/* Handles packet to close a file
 *
 * returns WS_SUCCESS on success
 */
int wolfSSH_SFTP_RecvClose(WOLFSSH* ssh, int reqId, byte* data, word32 maxSz)
{
    word32 sz;
    word32 idx = 0;
    int    ret = WS_FATAL_ERROR;
    int    rc;

    char* res = NULL;
    char  suc[] = "Closed File";
    char  err[] = "Close File Error";
    byte  type = WOLFSSH_FTP_FAILURE;

    if (ssh == NULL) {
        return WS_BAD_ARGUMENT;
    }

    WLOG(WS_LOG_SFTP, "Receiving WOLFSSH_FTP_CLOSE");

    /* get file handle */
    if (GetSize(&sz, data, maxSz, &idx) != WS_SUCCESS) {
        return SFTP_SendBadMessage(ssh, reqId);
    }

    /* Validate file handle size - must be 8 bytes for tracked handles */
    if (sz != WOLFSSH_HANDLE_ID_SZ) {
        WLOG(WS_LOG_SFTP, "Invalid handle size - expected %d bytes",
            (int)WOLFSSH_HANDLE_ID_SZ);
        ret = WS_BAD_FILE_E;
    }
    else {
        word32 handle[2] = {0, 0};

        ato32(data + idx, &handle[0]);
        ato32(data + idx + UINT32_SZ, &handle[1]);

        /* First check if it's a directory handle */
#ifndef NO_WOLFSSH_DIR
        ret = wolfSSH_SFTP_RecvCloseDir(ssh, data + idx, sz);
        /* WS_BAD_FILE_E means the handle is not a directory handle, so fall
         * back to the file-handle path below. WS_SUCCESS or any other error
         * skips the file path; a genuine directory-close failure is reported
         * to the client as a status error and surfaces as WS_BAD_FILE_E
         * below, rather than being retried as a file close. */
        if (ret == WS_BAD_FILE_E) {
#endif /* NO_WOLFSSH_DIR */
            WS_FILE_LIST* fileNode = NULL;

            fileNode = SFTP_FindFileHandle(ssh, handle);
            if (fileNode != NULL) {
#ifdef MICROCHIP_MPLAB_HARMONY
                ret = WFCLOSE(ssh->fs, &fileNode->fd);
#elif defined(USE_WINDOWS_API)
                /* Close the file and remove from tracking list */
                ret = (CloseHandle(fileNode->fd) != 0)
                    ? WS_SUCCESS : WS_INVALID_STATE_E;
#else
                ret = WCLOSE(ssh->fs, fileNode->fd);
#endif
                /* Always drop the handle from the tracking list, even when the
                 * close fails, so the stale fd is not closed a second time at
                 * session teardown. The close result is preserved in 'ret'. */
                (void)SFTP_RemoveFileHandle(ssh, handle);
            }
            else {
                WLOG(WS_LOG_SFTP, "Invalid handle - not found in session");
                ret = WS_BAD_FILE_E;
            }
#ifndef NO_WOLFSSH_DIR
        }
#endif /* NO_WOLFSSH_DIR */
    }

    if (ret < 0) {
        WLOG(WS_LOG_SFTP, "Error closing file");
        res = err;
        ret = WS_BAD_FILE_E;
    }
    else {
        res  = suc;
        type = WOLFSSH_FTP_OK;
        ret  = WS_SUCCESS;
    }

    /* keep the operation result on success; on a send failure propagate it so
     * a status-buffer allocation failure surfaces as WS_MEMORY_E */
    rc = SFTP_SendStatus(ssh, type, reqId, res);
    if (rc != WS_SUCCESS) {
        return rc;
    }
    return ret;
}


/* Handles packet to remove a file
 *
 * returns WS_SUCCESS on success
 */
int wolfSSH_SFTP_RecvRemove(WOLFSSH* ssh, int reqId, byte* data, word32 maxSz)
{
    word32 strSz;
    const byte* str;
    char   name[WOLFSSH_MAX_FILENAME];
    word32 idx = 0;
    int    ret = WS_SUCCESS;
#ifndef USE_WINDOWS_API
    WS_SFTP_FILEATRB atr;
#endif

    byte type = WOLFSSH_FTP_OK;
    int  rc;
    char  suc[] = "Removed File";
    char  err[] = "Remove File Error";
    char  per[] = "Permission denied";
    char* res   = suc;

    if (ssh == NULL) {
        return WS_BAD_ARGUMENT;
    }

    WLOG(WS_LOG_SFTP, "Receiving WOLFSSH_FTP_REMOVE");

    /* get file name */
    if (GetStringRef(&strSz, &str, data, maxSz, &idx) != WS_SUCCESS) {
        return SFTP_SendBadMessage(ssh, reqId);
    }

    ret = GetAndCleanPath(ssh, str, strSz,
            name, sizeof(name));

    if (ret == WS_SUCCESS) {
    #ifndef USE_WINDOWS_API
        /* REMOVE never takes a directory (draft-ietf-secsh-filexfer-02 6.5) */
        WMEMSET(&atr, 0, sizeof(atr));
        if (SFTP_GetAttributes(ssh->fs, name, &atr, 1, ssh->ctx->heap)
                    == WS_SUCCESS
                && (atr.per & FILEATRB_PER_MASK_TYPE) == FILEATRB_PER_DIR) {
            WLOG(WS_LOG_SFTP, "Not removing a directory");
            ret = WS_BAD_FILE_E;
        }
    #ifdef WUNLINK
        /* unlink() refuses a directory swapped in after the check */
        else if (WUNLINK(ssh->fs, name) < 0)
    #else
        else if ((rc = WREMOVE(ssh->fs, name)) < 0)
    #endif
    #else /* USE_WINDOWS_API */
        if (WS_DeleteFileA(name, ssh->ctx->heap) == 0)
    #endif /* USE_WINDOWS_API */
        {
            type = SFTP_FailStatus(WOLFSSH_FTP_FAILURE);
            WLOG(WS_LOG_SFTP, "Error removing file");
        #if defined(WOLFSSL_NUCLEUS) && defined(DEBUG_WOLFSSH)
            if (rc == NUF_ACCES)
                WLOG(WS_LOG_SFTP, "access error");
            if (rc == NUF_BAD_USER)
                WLOG(WS_LOG_SFTP, "bad user");
            if (rc == NUF_IO_ERROR)
                WLOG(WS_LOG_SFTP, "io error");
            if (rc == NUF_NOFILE)
                WLOG(WS_LOG_SFTP, "%s file not found", name);
        #endif
            ret = WS_BAD_FILE_E;
        }
        else {
            ret = WS_SUCCESS;
        }
    }

    /* Let the client know the results from trying to remove the file */
    if (ret == WS_PERMISSIONS) {
        res  = per;
        type = WOLFSSH_FTP_PERMISSION;
        ret  = WS_BAD_FILE_E;
    }
    else if (ret != WS_SUCCESS) {
        res  = err;
        if (type == WOLFSSH_FTP_OK) {
            type = WOLFSSH_FTP_FAILURE;
        }
    }

    /* keep the operation result on success; on a send failure propagate it so
     * a status-buffer allocation failure surfaces as WS_MEMORY_E */
    rc = SFTP_SendStatus(ssh, type, reqId, res);
    if (rc != WS_SUCCESS) {
        return rc;
    }
    return ret;
}


#ifndef USE_WINDOWS_API
/* Rename without replacing an existing name (draft-ietf-secsh-filexfer-02
 * 6.5). linkat() refuses one atomically; other types, builds without linkat(),
 * and filesystems without hard links check first and race a concurrent
 * create.
 *
 * returns WS_SUCCESS on success
 */
static int SFTP_RenameNoReplace(WOLFSSH* ssh, char* old, char* name)
{
    WS_SFTP_FILEATRB atr;

    /* a missing or unreachable oldpath is reported first, with its errno */
    WMEMSET(&atr, 0, sizeof(atr));
    if (SFTP_GetAttributes(ssh->fs, old, &atr, 1, ssh->ctx->heap)
            != WS_SUCCESS) {
        return WS_BAD_FILE_E;
    }

#ifdef WLINK
    if ((atr.per & FILEATRB_PER_MASK_TYPE) == FILEATRB_PER_FILE) {
        if (WLINK(ssh->fs, old, name) == 0) {
            int err;

            if (WUNLINK(ssh->fs, old) == 0) {
                return WS_SUCCESS;
            }
            /* undo the link, keeping the unlink errno */
            err = errno;
            (void)WUNLINK(ssh->fs, name);
            errno = err;
            return WS_BAD_FILE_E;
        }
        if (errno == EEXIST) {
            WLOG(WS_LOG_SFTP, "Rename target exists");
            errno = EEXIST;
            return WS_BAD_FILE_E;
        }
    }
#endif

    WMEMSET(&atr, 0, sizeof(atr));
    if (SFTP_GetAttributes(ssh->fs, name, &atr, 1, ssh->ctx->heap)
            == WS_SUCCESS) {
        WLOG(WS_LOG_SFTP, "Rename target exists");
    #ifdef WOLFSSH_SFTP_ERRNO
        /* the reply status comes from errno, which the lstat left stale */
        errno = EEXIST;
    #endif
        return WS_BAD_FILE_E;
    }
    if (WRENAME(ssh->fs, old, name) < 0) {
        return WS_BAD_FILE_E;
    }
    return WS_SUCCESS;
}
#endif /* USE_WINDOWS_API */


/* Handles packet to rename a file
 *
 * returns WS_SUCCESS on success
 */
int wolfSSH_SFTP_RecvRename(WOLFSSH* ssh, int reqId, byte* data, word32 maxSz)
{
    char   old[WOLFSSH_MAX_FILENAME];
    char   name[WOLFSSH_MAX_FILENAME];
    word32 idx = 0;
    int    ret = WS_SUCCESS;

    const byte* str;
    word32 strSz;

    byte type = WOLFSSH_FTP_OK;
    int  rc;
    char  suc[] = "Renamed File";
    char  err[] = "Rename File Error";
    char  per[] = "Permission denied";
    char* res   = suc;

    if (ssh == NULL) {
        return WS_BAD_ARGUMENT;
    }

    WLOG(WS_LOG_SFTP, "Receiving WOLFSSH_FTP_RENAME");

    /* get old file name */
    if (GetStringRef(&strSz, &str, data, maxSz, &idx) != WS_SUCCESS) {
        type = WOLFSSH_FTP_BADMSG;
        ret = WS_BUFFER_E;
    }
    if (ret == WS_SUCCESS) {
        ret = GetAndCleanPath(ssh, str, strSz,
                old, sizeof(old));
    }
    if (ret == WS_SUCCESS) {
        /* get new file name */
        if (GetStringRef(&strSz, &str, data, maxSz, &idx) != WS_SUCCESS) {
            type = WOLFSSH_FTP_BADMSG;
            ret = WS_BUFFER_E;
        }
    }
    if (ret == WS_SUCCESS) {
        ret = GetAndCleanPath(ssh, str, strSz,
                name, sizeof(name));
    }

    if (ret == WS_SUCCESS) {
    #ifndef USE_WINDOWS_API
        if (SFTP_RenameNoReplace(ssh, old, name) != WS_SUCCESS)
    #else /* USE_WINDOWS_API */
        /* MoveFile never replaces */
        if (WS_MoveFileA(old, name, ssh->ctx->heap) == 0)
    #endif /* USE_WINDOWS_API */
        {
            type = SFTP_FailStatus(WOLFSSH_FTP_FAILURE);
            WLOG(WS_LOG_SFTP, "Error renaming file");
            ret = WS_BAD_FILE_E;
        }
    }

    /* Let the client know the results from trying to rename the file */
    if (ret == WS_PERMISSIONS) {
        res  = per;
        type = WOLFSSH_FTP_PERMISSION;
        ret  = WS_BAD_FILE_E;
    }
    else if (ret != WS_SUCCESS) {
        if (type == WOLFSSH_FTP_OK) {
            type = WOLFSSH_FTP_FAILURE;
        }
        res  = err;
    }

    /* keep the operation result on success; on a send failure propagate it so
     * a status-buffer allocation failure surfaces as WS_MEMORY_E */
    rc = SFTP_SendStatus(ssh, type, reqId, res);
    if (rc != WS_SUCCESS) {
        return rc;
    }
    return ret;
}


#endif /* !NO_WOLFSSH_SERVER */


/* Per-OS SFTP_GetAttributes() functions */
#if defined(WOLFSSH_USER_FILESYSTEM)
    /* User-defined I/O support */

#elif defined(WOLFSSL_NUCLEUS)

#ifndef NO_WOLFSSH_MKTIME

#define WS_GETDAY(d) ((d) & 0x001f)
#define _GETMON(d) (((d) >> 5) & 0x000f)
/* number of years since 1900. year + 1980 - 1900 */
#define WS_GETYEAR(d) ((((d) >> 9) & 0x007f) + 80)
#define _GETHOUR(t) (((t) >> 11) & 0x001f)
#define WS_GETMIN(t)  (((t) >> 5 ) & 0x003f)
#define WS_GETSEC(t)  (((t) << 1 ) & 0x003f)
#ifdef WOLFSSL_NUCLEUS
    /* mktime() expects month from 0 to 11. Nucleus months
    * are saved as 1 to 12. Hence 1 is being deducted to
    * make it compatible with Unix time stamp. */
    #define WS_GETMON(d) (_GETMON(d) - 1)
    #define WS_GETHOUR(t) _GETHOUR(t)
#else
    #define WS_GETMON(d) _GETMON(d)
    #define WS_GETHOUR(t) _GETHOUR(t)
#endif

/* convert nucleus date and time shorts to word32
 * returns results in Unix time stamp */
static word32 TimeTo32(word16 d, word16 t)
{
    struct tm tmp = {0};

    tmp.tm_mday = WS_GETDAY(d);
    tmp.tm_mon  = WS_GETMON(d);
    tmp.tm_year = WS_GETYEAR(d);
    tmp.tm_hour = WS_GETHOUR(t);
    tmp.tm_min  = WS_GETMIN(t);
    tmp.tm_sec  = WS_GETSEC(t);

    return mktime(&tmp);
}

#ifdef WOLFSSH_TEST_INTERNAL
int wolfSSH_TestNucleusMonthFromDate(word16 d)
{
    return (int)WS_GETMON(d);
}
#endif
#endif /* NO_WOLFSSH_MKTIME */

/* @TODO can be overridden by user for portability
 * NOTE: if atr->flags is set to a value of 0 then no attributes are set.
 * Fills out a WS_SFTP_FILEATRB structure
 * returns WS_SUCCESS on success
 */
static int SFTP_GetAttributes(void* fs, const char* fileName,
        WS_SFTP_FILEATRB* atr, byte noFollow, void* heap)
{
    DSTAT stats;
    int sz = (int)WSTRLEN(fileName);
    int ret;

    WOLFSSH_UNUSED(heap);
    /* WSTAT/WLSTAT discard the fs handle on Nucleus, so fs stays unused. */
    WOLFSSH_UNUSED(fs);

    if (noFollow) {
        ret = WLSTAT(fs, fileName, &stats);
    }
    else {
        ret = WSTAT(fs, fileName, &stats);
    }

    WMEMSET(atr, 0, sizeof(WS_SFTP_FILEATRB));
    if (sz > 2 && fileName[sz - 2] == ':' && ret == NUF_NOFILE) {
        atr->flags |= WOLFSSH_FILEATRB_PERM;
        atr->per |= 040000;
        return WS_SUCCESS;
    }

    /* handle case of "/" or "/.", not a root-level name such as "/a" */
    if (fileName[0] == WS_DELIM
            && (sz == 1 || (sz == 2 && fileName[1] == '.'))
            && ret == NUF_NOFILE) {
        atr->flags |= WOLFSSH_FILEATRB_PERM;
        atr->per |= 040000;
        return WS_SUCCESS;
    }

    if (ret != NU_SUCCESS) {
        return WS_BAD_FILE_E;
    }

    atr->flags |= WOLFSSH_FILEATRB_SIZE;
    atr->sz[0]  = (word32)(stats.fsize);
    atr->sz[1]  = (word32)(0);

    /* get additional attributes */
    {
        byte atrib = stats.fattribute;
        atr->flags |= WOLFSSH_FILEATRB_PERM;
        if (atrib & ADIRENT) {
            atr->per |= 040755;
        }
        else {
            atr->per |= 0100000;
        }
        if ((atrib & 0x01) == ANORMAL) {
            atr->per |= 0755;
        }
        if (atrib & ARDONLY) {
            atr->per |= 0444;
        }
    }

#ifndef NO_WOLFSSH_MKTIME
    /* get file times */
    atr->flags |= WOLFSSH_FILEATRB_TIME;
    atr->atime = TimeTo32(stats.faccdate, 0); /* only access date */
    atr->mtime = TimeTo32(stats.fupdate, stats.fuptime);
#endif /* NO_WOLFSSH_MKTIME */

    /* @TODO handle attribute extensions */

    NU_Done(&stats);
    return WS_SUCCESS;
}


#ifndef NO_WOLFSSH_SERVER
/* @TODO can be overridden by user for portability
 * Gets attributes based on file descriptor
 * NOTE: if atr->flags is set to a value of 0 then no attributes are set.
 * Fills out a WS_SFTP_FILEATRB structure
 * returns WS_SUCCESS on success
 */
static int SFTP_GetAttributes_Handle(WOLFSSH* ssh, WFD fd,
        char* name, WS_SFTP_FILEATRB* atr)
{
    DSTAT stats;

    WOLFSSH_UNUSED(fd);

    if (name == NULL || atr == NULL) {
        return WS_FATAL_ERROR;
    }

    if (WSTAT(ssh->fs, name, &stats) != NU_SUCCESS) {
        return WS_FATAL_ERROR;
    }

    WMEMSET(atr, 0, sizeof(WS_SFTP_FILEATRB));

    atr->flags |= WOLFSSH_FILEATRB_SIZE;
    atr->sz[0]  = (word32)(stats.fsize);
    atr->sz[1]  = (word32)(0);

    {
        byte atrib = stats.fattribute;
        atr->flags |= WOLFSSH_FILEATRB_PERM;
        if (atrib & ADIRENT) {
            atr->per |= 040755;
        }
        else {
            atr->per |= 0100000;
        }
        if ((atrib & 0x01) == ANORMAL) {
            atr->per |= 0755;
        }
        if (atrib & ARDONLY) {
            atr->per |= 0444;
        }
    }

#ifndef NO_WOLFSSH_MKTIME
    /* get file times */
    atr->flags |= WOLFSSH_FILEATRB_TIME;
    atr->atime = TimeTo32(stats.faccdate, 0); /* only access date */
    atr->mtime = TimeTo32(stats.fupdate, stats.fuptime);
#endif /* NO_WOLFSSH_MKTIME */

    /* @TODO handle attribute extensions */

    NU_Done(&stats);
    return WS_SUCCESS;
}
#endif /* !NO_WOLFSSH_SERVER */

#elif defined(USE_WINDOWS_API)

/* @TODO can be overridden by user for portability
 * NOTE: if atr->flags is set to a value of 0 then no attributes are set.
 * Fills out a WS_SFTP_FILEATRB structure
 * returns WS_SUCCESS on success
 */
static int SFTP_GetAttributes(void* fs, const char* fileName,
        WS_SFTP_FILEATRB* atr, byte noFollow, void* heap)
{
    BOOL error;
    WIN32_FILE_ATTRIBUTE_DATA stats;

    WLOG(WS_LOG_SFTP, "Entering SFTP_GetAttributes()");
    WOLFSSH_UNUSED(noFollow);
    WOLFSSH_UNUSED(fs);

    /* @TODO add proper Windows link support */
    /* Note, for windows, we treat WSTAT and WLSTAT the same. */
    error = !WS_GetFileAttributesExA(fileName, &stats, heap);
    if (error)
        return WS_BAD_FILE_E;

    WMEMSET(atr, 0, sizeof(WS_SFTP_FILEATRB));

    atr->flags |= WOLFSSH_FILEATRB_SIZE;
    atr->sz[1] = stats.nFileSizeHigh;
    atr->sz[0] = stats.nFileSizeLow;

    atr->flags |= WOLFSSH_FILEATRB_PERM;
    atr->per = 0555 |
        ((stats.dwFileAttributes & FILE_ATTRIBUTE_READONLY) ? 0 : 0200);
    atr->per |= ((stats.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
        ? FILEATRB_PER_DIR : FILEATRB_PER_FILE);

#if 0
    /* @TODO handle the constellation of possible Windows FILETIMEs */
    atr->flags |= WOLFSSH_FILEATRB_TIME;
    atr->atime = (word32)stats.ftLastAccessTime;
    atr->mtime = (word32)stats.ftLastWriteTime;
#endif

    /* @TODO handle attribute extensions */

    return WS_SUCCESS;
}

#ifndef NO_WOLFSSH_SERVER
/* @TODO can be overridden by user for portability
 * Gets attributes based on an open file handle
 * NOTE: if atr->flags is set to a value of 0 then no attributes are set.
 * Fills out a WS_SFTP_FILEATRB structure
 * returns WS_SUCCESS on success */
static int SFTP_GetAttributes_Handle(WOLFSSH* ssh, HANDLE fd,
        char* name, WS_SFTP_FILEATRB* atr)
{
    BY_HANDLE_FILE_INFORMATION info;

    WLOG(WS_LOG_SFTP, "Entering SFTP_GetAttributes_Handle()");
    WOLFSSH_UNUSED(ssh);
    WOLFSSH_UNUSED(name);

    if (!GetFileInformationByHandle(fd, &info)) {
        return WS_BAD_FILE_E;
    }

    WMEMSET(atr, 0, sizeof(WS_SFTP_FILEATRB));

    atr->flags |= WOLFSSH_FILEATRB_SIZE;
    atr->sz[1] = info.nFileSizeHigh;
    atr->sz[0] = info.nFileSizeLow;

    atr->flags |= WOLFSSH_FILEATRB_PERM;
    atr->per = 0555 |
        ((info.dwFileAttributes & FILE_ATTRIBUTE_READONLY) ? 0 : 0200);
    atr->per |= ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
        ? FILEATRB_PER_DIR : FILEATRB_PER_FILE);

    /* @TODO handle attribute extensions */

    return WS_SUCCESS;
}
#endif /* !NO_WOLFSSH_SERVER */

#elif defined(FREESCALE_MQX)

/* @TODO can be overridden by user for portability
 * NOTE: if atr->flags is set to a value of 0 then no attributes are set.
 * Fills out a WS_SFTP_FILEATRB structure
 * returns WS_SUCCESS on success */
static int SFTP_GetAttributes(void* fs, const char* fileName,
        WS_SFTP_FILEATRB* atr, byte noFollow, void* heap)
{
    int err, sz;
    MQX_FILE_PTR mfs_ptr;
    MFS_SEARCH_DATA search_data;
    MFS_SEARCH_PARAM search;

    if (fileName == NULL || atr == NULL) {
        return WS_BAD_FILE_E;
    }
    mfs_ptr = (MQX_FILE_PTR)fs;
    sz = (int)WSTRLEN(fileName);

    /* handle case of '<drive>:/.' */
    if ((sz >= 3) && (WSTRNCMP(fileName + sz - 3, ":/.", 3) == 0)) {
        atr->flags |= WOLFSSH_FILEATRB_PERM;
        atr->per |= 040000;
        return WS_SUCCESS;
    }

    search.ATTRIBUTE = MFS_SEARCH_ANY;
    search.WILDCARD = (char*)fileName;
    search.SEARCH_DATA_PTR = &search_data;

    err = ioctl(mfs_ptr, IO_IOCTL_FIND_FIRST_FILE, (uint32_t*)&search);
    if (err != MFS_NO_ERROR) {
        return WS_FATAL_ERROR;
    }

    WMEMSET(atr, 0, sizeof(WS_SFTP_FILEATRB));

    /* file size */
    atr->flags |= WOLFSSH_FILEATRB_SIZE;
    atr->sz[0] = (word32)search_data.FILE_SIZE;
    atr->sz[1] = (word32)(0);

    /* file permissions */
    atr->flags |= WOLFSSH_FILEATRB_PERM;
    if (search_data.ATTRIBUTE & MFS_ATTR_DIR_NAME) {
        atr->per |= 040755;
    } else {
        atr->per |= 0100000;
    }

    /* check for read only */
    if (search_data.ATTRIBUTE & MFS_ATTR_READ_ONLY) {
        atr->per |= 0444;
    } else {
        atr->per |= 0755;
    }

    return WS_SUCCESS;
}

#ifndef NO_WOLFSSH_SERVER
/* @TODO can be overridden by user for portability
 * Gets attributes based on file descriptor
 * NOTE: if atr->flags is set to a value of 0 then no attributes are set.
 * Fills out a WS_SFTP_FILEATRB structure
 * returns WS_SUCCESS on success */
static int SFTP_GetAttributes_Handle(WOLFSSH* ssh, WFD fd,
        char* name, WS_SFTP_FILEATRB* atr)
{
    int err;
    MQX_FILE_PTR mfs_ptr;
    MFS_SEARCH_DATA search_data;
    MFS_SEARCH_PARAM search;

    WOLFSSH_UNUSED(fd);

    if (name == NULL || atr == NULL || ssh == NULL) {
        return WS_FATAL_ERROR;
    }
    mfs_ptr = (MQX_FILE_PTR)ssh->fs;

    search.ATTRIBUTE = MFS_SEARCH_ANY;
    search.WILDCARD = name;
    search.SEARCH_DATA_PTR = &search_data;

    err = ioctl(mfs_ptr, IO_IOCTL_FIND_FIRST_FILE, (uint32_t*)&search);
    if (err != MFS_NO_ERROR) {
        return WS_FATAL_ERROR;
    }

    WMEMSET(atr, 0, sizeof(WS_SFTP_FILEATRB));

    /* file size */
    atr->flags |= WOLFSSH_FILEATRB_SIZE;
    atr->sz[0] = (word32)search_data.FILE_SIZE;
    atr->sz[1] = (word32)(0);

    /* file permissions */
    atr->flags |= WOLFSSH_FILEATRB_PERM;
    if (search_data.ATTRIBUTE & MFS_ATTR_DIR_NAME) {
        atr->per |= 040755;
    } else {
        atr->per |= 0100000;
    }

    /* check for read only */
    if (search_data.ATTRIBUTE & MFS_ATTR_READ_ONLY) {
        atr->per |= 0444;
    } else {
        atr->per |= 0755;
    }

    return WS_SUCCESS;
}
#endif /* !NO_WOLFSSH_SERVER */

#elif defined(WOLFSSH_FATFS)

/*
 * fdate
 * The date when the file was modified or the directory was created.
 *     bit15:9
 *         Year origin from 1980 (0..127)
 *     bit8:5
 *         Month (1..12)
 *     bit4:0
 *         Day (1..31)
 *
 * ftime
 * The time when the file was modified or the directory was created.
 *     bit15:11
 *         Hour (0..23)
 *     bit10:5
 *         Minute (0..59)
 *     bit4:0
 *         Second / 2 (0..29)
 *
 * mktime() expects month from 0 to 11 and years starting at
 * 1900. FatFS months are saved as 1 to 12 and the years
 * start counting at 1980.
 */
#define FATFS_GETDAY(d) ((d) & 0x001f)
#define FATFS_GETMON(d) ((((d) >> 5) & 0x000f) - 1)
#define FATFS_GETYEAR(d) ((((d) >> 9) & 0x007f) + 80)
#define FATFS_GETHOUR(t) (((t) >> 11) & 0x001f)
#define FATFS_GETMIN(t)  (((t) >> 5 ) & 0x003f)
#define FATFS_GETSEC(t)  (((t) << 1 ) & 0x003f)

static void SetAttrTime(const FILINFO* info, WS_SFTP_FILEATRB* atr)
{
#ifndef NO_WOLFSSH_MKTIME
    struct tm tmp = { 0 };
    word32 daytime;

    /* convert fatfs date and time shorts to word32
     * returns results in Unix time stamp */
    tmp.tm_mday = FATFS_GETDAY(info->fdate);
    tmp.tm_mon  = FATFS_GETMON(info->fdate);
    tmp.tm_year = FATFS_GETYEAR(info->fdate);
    tmp.tm_hour = FATFS_GETHOUR(info->ftime);
    tmp.tm_min  = FATFS_GETMIN(info->ftime);
    tmp.tm_sec  = FATFS_GETSEC(info->ftime);
    daytime = mktime(&tmp);

    atr->flags |= WOLFSSH_FILEATRB_TIME;
    atr->atime = daytime;
    atr->mtime = daytime;
#else
    WOLFSSH_UNUSED(info);
    WOLFSSH_UNUSED(atr);
#endif /* NO_WOLFSSH_MKTIME */
}

/* FatFs has its own structure for file attributes */

static int SFTP_GetAttributes(void* fs, const char* fileName,
        WS_SFTP_FILEATRB* atr, byte noFollow, void* heap)
{
    FILINFO info;
    FRESULT ret;
    int sz = (int)WSTRLEN(fileName);

    (void) fs;
    (void) noFollow;
    (void) heap;

    WMEMSET(atr, 0, sizeof(WS_SFTP_FILEATRB));
    if (sz > 2 && fileName[sz - 2] == ':') {
        atr->flags |= WOLFSSH_FILEATRB_PERM;
        atr->per |= 040000;
        return WS_SUCCESS;
    }

    /* handle case of "/" */
    /* Calling f_stat for "/" returns FR_INVALID_NAME. So we simulate the result.
     * Only "/" and "/." though; "/a" is a root-level name for f_stat. */
    if (fileName[0] == WS_DELIM
            && (sz == 1 || (sz == 2 && fileName[1] == '.'))) {
        atr->flags |= WOLFSSH_FILEATRB_PERM;
        atr->per |= 040000;
        return WS_SUCCESS;
    }

    ret = f_stat(fileName, &info);
    if (ret != FR_OK) {
        return WS_BAD_FILE_E;
    }

    atr->flags |= WOLFSSH_FILEATRB_SIZE;
    atr->sz[0]  = (word32)(info.fsize);
    atr->sz[1]  = (word32)(0);

    /* get additional attributes */
    {
        byte atrib = info.fattrib;
        atr->flags |= WOLFSSH_FILEATRB_PERM;
        if (atrib & AM_DIR) {
            atr->per |= 040755;
        }
        else {
            atr->per |= 0100000;
        }
        if ((atrib & AM_ARC) == AM_ARC) {
            atr->per |= 0755;
        }
        if ((atrib & AM_SYS) || (atrib & AM_RDO)) {
            atr->per |= 0444;
        }
    }

    SetAttrTime(&info, atr);

    return WS_SUCCESS;
}

#ifndef NO_WOLFSSH_SERVER
static int SFTP_GetAttributes_Handle(WOLFSSH* ssh, WFD fd,
        char* name, WS_SFTP_FILEATRB* atr)
{
    FILINFO info;

    WOLFSSH_UNUSED(fd);

    if (name == NULL || atr == NULL) {
        return WS_FATAL_ERROR;
    }

    if (f_stat(name, &info) != FR_OK) {
        return WS_FATAL_ERROR;
    }

    WMEMSET(atr, 0, sizeof(WS_SFTP_FILEATRB));

    atr->flags |= WOLFSSH_FILEATRB_SIZE;
    atr->sz[0]  = (word32)(info.fsize);
    atr->sz[1]  = (word32)(0);

    {
        byte atrib = info.fattrib;
        atr->flags |= WOLFSSH_FILEATRB_PERM;
        if (atrib & AM_DIR) {
            atr->per |= 040755;
        }
        else {
            atr->per |= 0100000;
        }
        if ((atrib & AM_ARC) == AM_ARC) {
            atr->per |= 0755;
        }
        if ((atrib & AM_RDO) || (atrib & AM_SYS)) {
            atr->per |= 0444;
        }
    }

    SetAttrTime(&info, atr);

    WOLFSSH_UNUSED(ssh);
    return WS_SUCCESS;
}
#endif /* !NO_WOLFSSH_SERVER */

#elif defined(WOLFSSH_ZEPHYR)

static int PopulateAttributes(WS_SFTP_FILEATRB* atr, WSTAT_T* stats)
{
    WMEMSET(atr, 0, sizeof(WS_SFTP_FILEATRB));

    atr->flags |= WOLFSSH_FILEATRB_SIZE;
    atr->sz[0] = (word32)(stats->size & 0xFFFFFFFF);

    atr->flags |= WOLFSSH_FILEATRB_PERM;
    /* Default perms */
    atr->per = 0755;
    /* Mimic S_IFMT */
    if (stats->type == FS_DIR_ENTRY_FILE)
        atr->per |= FILEATRB_PER_FILE;
    else if (stats->type == FS_DIR_ENTRY_DIR)
        atr->per |= FILEATRB_PER_DIR;
    else
        return WS_BAD_FILE_E;

    return WS_SUCCESS;
}

static int SFTP_GetAttributes(void* fs, const char* fileName,
        WS_SFTP_FILEATRB* atr, byte noFollow, void* heap)
{
    WSTAT_T stats;

    WOLFSSH_UNUSED(heap);
    WOLFSSH_UNUSED(noFollow);

    if (WSTAT(fs, fileName, &stats) != 0) {
        return WS_BAD_FILE_E;
    }

    return PopulateAttributes(atr, &stats);
}

#ifndef NO_WOLFSSH_SERVER
static int SFTP_GetAttributes_Handle(WOLFSSH* ssh, WFD fd,
        char* name, WS_SFTP_FILEATRB* atr)
{
    WOLFSSH_UNUSED(ssh);
    WOLFSSH_UNUSED(fd);
    WOLFSSH_UNUSED(atr);
    WOLFSSH_UNUSED(name);

    WLOG(WS_LOG_SFTP, "SFTP_GetAttributes_Handle() not implemented yet");
    return WS_NOT_COMPILED;
}
#endif /* !NO_WOLFSSH_SERVER */

#elif defined(MICROCHIP_MPLAB_HARMONY)
static int SFTP_GetAttributesStat(WS_SFTP_FILEATRB* atr, WSTAT_T* stats)
{
    /* file size */
    atr->flags |= WOLFSSH_FILEATRB_SIZE;
    atr->sz[0] = (word32)stats->fsize;
    atr->sz[1] = (word32)(0);

    /* file permissions */
    atr->flags |= WOLFSSH_FILEATRB_PERM;
    if ((stats->fattrib & SYS_FS_ATTR_DIR) & SYS_FS_ATTR_MASK) {
        atr->per |= 040755;
    }
    else {
        atr->per |= 0100000;
    }

    /* check for read only */
    if ((stats->fattrib & SYS_FS_ATTR_RDO) & SYS_FS_ATTR_MASK) {
        atr->per |= 0444;
    }
    else {
        atr->per |= 0755;
    }

    /* last modified time */
    atr->mtime = stats->ftime;

    return WS_SUCCESS;
}


static int SFTP_GetAttributesHelper(void* fs, WS_SFTP_FILEATRB* atr,
        const char* fName)
{
    WSTAT_T stats;
    SYS_FS_RESULT res;
    char buffer[255];

    /* WSTAT discards the fs handle on Harmony, so fs stays unused. */
    WOLFSSH_UNUSED(fs);

    WMEMSET(atr, 0, sizeof(WS_SFTP_FILEATRB));
    WMEMSET(buffer, 0, sizeof(buffer));
    res = SYS_FS_CurrentDriveGet(buffer);
    if (res == SYS_FS_RES_SUCCESS) {
        if (WSTRCMP(fName, buffer) == 0) {
            atr->flags |= WOLFSSH_FILEATRB_PERM;
            atr->per |= 040755;

            atr->flags |= WOLFSSH_FILEATRB_SIZE;
            atr->sz[0] = 0;
            atr->sz[1] = 0;

            atr->mtime = 30912;
            WLOG(WS_LOG_SFTP, "Setting mount point as directory");
            return WS_SUCCESS;
        }
    }

    if (WSTAT(fs, fName, &stats) != 0) {
        WLOG(WS_LOG_SFTP, "Issue with WSTAT call");
        return WS_BAD_FILE_E;
    }
    return SFTP_GetAttributesStat(atr, &stats);
}


/* @TODO can be overridden by user for portability
 * NOTE: if atr->flags is set to a value of 0 then no attributes are set.
 * Fills out a WS_SFTP_FILEATRB structure
 * returns WS_SUCCESS on success
 */
static int SFTP_GetAttributes(void* fs, const char* fileName,
        WS_SFTP_FILEATRB* atr, byte noFollow, void* heap)
{
    WOLFSSH_UNUSED(heap);

    return SFTP_GetAttributesHelper(fs, atr, fileName);
}


/* @TODO can be overridden by user for portability
 * Gets attributes based on file descriptor
 * NOTE: if atr->flags is set to a value of 0 then no attributes are set.
 * Fills out a WS_SFTP_FILEATRB structure
 * returns WS_SUCCESS on success
 */
#ifndef NO_WOLFSSH_SERVER
static int SFTP_GetAttributes_Handle(WOLFSSH* ssh, WFD fd,
        char* name, WS_SFTP_FILEATRB* atr)
{
    WOLFSSH_UNUSED(fd);
    return SFTP_GetAttributesHelper(ssh->fs, atr, name);
}
#endif /* !NO_WOLFSSH_SERVER */

#else

static void SFTP_GetAttributesHelper(WS_SFTP_FILEATRB* a, WSTAT_T* s)
{
    WMEMSET(a, 0, sizeof(*a));

    a->flags |= WOLFSSH_FILEATRB_SIZE;
    a->sz[0] = (word32)(s->st_size & 0xFFFFFFFF);
#if SIZEOF_OFF_T == 8
    a->sz[1] = (word32)((s->st_size >> 32) & 0xFFFFFFFF);
#endif

    a->flags |= WOLFSSH_FILEATRB_UIDGID;
    a->uid = (word32)s->st_uid;
    a->gid = (word32)s->st_gid;

    a->flags |= WOLFSSH_FILEATRB_PERM;
    a->per = (word32)s->st_mode;

    a->flags |= WOLFSSH_FILEATRB_TIME;
    a->atime = (word32)s->st_atime;
    a->mtime = (word32)s->st_mtime;

    /* @TODO handle attribute extensions */
}


/* NOTE: if atr->flags is set to a value of 0 then no attributes are set.
 * Fills out a WS_SFTP_FILEATRB structure
 * returns WS_SUCCESS on success
 */
static int SFTP_GetAttributes(void* fs, const char* fileName,
        WS_SFTP_FILEATRB* atr, byte noFollow, void* heap)
{
    WSTAT_T stats;

    WOLFSSH_UNUSED(heap);
    WOLFSSH_UNUSED(fs);

    if (noFollow) {
        /* Note, for windows, we treat WSTAT and WLSTAT the same. */
        if (WLSTAT(fs, fileName, &stats) != 0) {
            return WS_BAD_FILE_E;
        }
    }
    else {
        if (WSTAT(fs, fileName, &stats) != 0) {
            return WS_BAD_FILE_E;
        }
    }

    SFTP_GetAttributesHelper(atr, &stats);

    return WS_SUCCESS;
}


#ifndef NO_WOLFSSH_SERVER
/* @TODO can be overridden by user for portability
 * Gets attributes based on file descriptor
 * NOTE: if atr->flags is set to a value of 0 then no attributes are set.
 * Fills out a WS_SFTP_FILEATRB structure
 * returns WS_SUCCESS on success
 */
static int SFTP_GetAttributes_Handle(WOLFSSH* ssh, WFD fd,
        char* name, WS_SFTP_FILEATRB* atr)
{
    struct stat stats;

    if (WFSTAT(ssh->fs, fd, &stats) != 0) {
            return WS_BAD_FILE_E;
    }

    SFTP_GetAttributesHelper(atr, &stats);

    WOLFSSH_UNUSED(ssh);
    WOLFSSH_UNUSED(name);
    return WS_SUCCESS;
}
#endif /* !NO_WOLFSSH_SERVER */
#endif /* Per-OS SFTP_GetAttributes */


#ifndef NO_WOLFSSH_SERVER

/* Handles receiving fstat packet
 * returns WS_SUCCESS on success
 */
int wolfSSH_SFTP_RecvFSTAT(WOLFSSH* ssh, int reqId, byte* data, word32 maxSz)
{
    WS_SFTP_FILEATRB atr;
    word32 handleSz;
    word32 sz = 0;
    const byte* handle;
    word32 idx = 0;
    int ret = WS_SUCCESS;
    int rc;
    char* name = NULL;
    WS_FILE_LIST* cur = NULL;
#ifdef USE_WINDOWS_API
    HANDLE fd = NULL;
#else
    WFD fd = 0;
#endif

    byte*  out   = NULL;
    word32 outSz = 0;

    if (ssh == NULL) {
        return WS_BAD_ARGUMENT;
    }

    WLOG(WS_LOG_SFTP, "Receiving WOLFSSH_FTP_FSTAT");

    if (GetStringRef(&handleSz, &handle, data, maxSz, &idx) != WS_SUCCESS) {
        return SFTP_SendBadMessage(ssh, reqId);
    }

    if (handleSz == WOLFSSH_HANDLE_ID_SZ) {
        word32 handleId[2] = {0, 0};

        SFTP_HandleIdDecode(handle, handleId);
        cur = SFTP_FindFileHandle(ssh, handleId);
    }
    if (cur == NULL) {
        WLOG(WS_LOG_SFTP, "Unknown handle");
        rc = SFTP_SendStatus(ssh, WOLFSSH_FTP_FAILURE, reqId,
                "Unknown Handle");
        return (rc == WS_SUCCESS) ? WS_BAD_FILE_E : rc;
    }
    name = cur->fileName;
    fd   = cur->fd;

    /* try to get file attributes and send back to client */
    WMEMSET((byte*)&atr, 0, sizeof(WS_SFTP_FILEATRB));
    if (SFTP_GetAttributes_Handle(ssh, fd, name, &atr)
            != WS_SUCCESS) {
        WLOG(WS_LOG_SFTP, "Unable to get fstat of file/directory");
        if (wolfSSH_SFTP_CreateStatus(ssh, WOLFSSH_FTP_FAILURE, reqId,
                "STAT error", "English", NULL, &outSz) != WS_SIZE_ONLY) {
            return WS_FATAL_ERROR;
        }
        ret = WS_BAD_FILE_E;
    }
    else {
        sz = SFTP_AttributesSz(ssh, &atr);
        outSz = sz + WOLFSSH_SFTP_HEADER;
    }

    out = (byte*)WMALLOC(outSz, ssh->ctx->heap, DYNTYPE_BUFFER);
    if (out == NULL) {
        return WS_MEMORY_E;
    }

    if (ret == WS_SUCCESS) {
        if (SFTP_SetHeader(ssh, reqId, WOLFSSH_FTP_ATTRS, sz, out)
                != WS_SUCCESS) {
            WFREE(out, ssh->ctx->heap, DYNTYPE_BUFFER);
            return WS_FATAL_ERROR;
        }
        SFTP_SetAttributes(ssh, out + WOLFSSH_SFTP_HEADER, sz, &atr);
    }
    else {
        if (wolfSSH_SFTP_CreateStatus(ssh, WOLFSSH_FTP_FAILURE, reqId,
                "STAT error", "English", out, &outSz) != WS_SUCCESS) {
            WFREE(out, ssh->ctx->heap, DYNTYPE_BUFFER);
            return WS_FATAL_ERROR;
        }
    }

    /* set send out buffer, "out" is taken by ssh  */
    wolfSSH_SFTP_RecvSetSend(ssh, out, outSz);
    return ret;
}


/* Handles receiving stat packet
 * returns WS_SUCCESS on success
 */
int wolfSSH_SFTP_RecvSTAT(WOLFSSH* ssh, int reqId, byte* data, word32 maxSz)
{
    WS_SFTP_FILEATRB atr;
    char  name[WOLFSSH_MAX_FILENAME];
    int   ret = WS_SUCCESS;

    word32 sz;
    const byte* str;
    word32 idx = 0;

    byte*  out = NULL;
    word32 outSz = 0;

    char  per[] = "Permission denied";
    char  ser[] = "STAT error";
    char* statusMsg  = ser;
    byte  statusType = WOLFSSH_FTP_FAILURE;

    if (ssh == NULL) {
        return WS_BAD_ARGUMENT;
    }

    WLOG(WS_LOG_SFTP, "Receiving WOLFSSH_FTP_STAT");

    if (GetStringRef(&sz, &str, data, maxSz, &idx) != WS_SUCCESS) {
        return SFTP_SendBadMessage(ssh, reqId);
    }

    /* try to get file attributes and send back to client */
    ret = GetAndCleanPath(ssh, str, sz, name, sizeof(name));
    if (ret < 0) {
        if (ret == WS_PERMISSIONS) {
            statusType = WOLFSSH_FTP_PERMISSION;
            statusMsg  = per;
        }
        if (wolfSSH_SFTP_CreateStatus(ssh, statusType, reqId,
                statusMsg, "English", NULL, &outSz) != WS_SIZE_ONLY) {
            return WS_FATAL_ERROR;
        }
        /* status is queued below; use WS_BAD_FILE_E to match the other Recv
         * handlers' permission/path-failure return code */
        ret = WS_BAD_FILE_E;
    }

    if (ret == WS_SUCCESS) {
        WMEMSET((byte*)&atr, 0, sizeof(WS_SFTP_FILEATRB));
        if (SFTP_GetAttributes(ssh->fs, name, &atr, 0, ssh->ctx->heap)
            != WS_SUCCESS) {
            statusType = SFTP_FailStatus(WOLFSSH_FTP_FAILURE);
            WLOG(WS_LOG_SFTP, "Unable to get stat of file/directory");
            if (wolfSSH_SFTP_CreateStatus(ssh, statusType, reqId,
                    ser, "English", NULL, &outSz) != WS_SIZE_ONLY) {
                return WS_FATAL_ERROR;
            }
            ret = WS_BAD_FILE_E;
        }
        else {
            sz = SFTP_AttributesSz(ssh, &atr);
            outSz = sz + WOLFSSH_SFTP_HEADER;
        }
    }

    out = (byte*)WMALLOC(outSz, ssh->ctx->heap, DYNTYPE_BUFFER);
    if (out == NULL) {
        return WS_MEMORY_E;
    }

    if (ret != WS_SUCCESS) {
        if (wolfSSH_SFTP_CreateStatus(ssh, statusType, reqId,
                statusMsg, "English", out, &outSz) != WS_SUCCESS) {
            WFREE(out, ssh->ctx->heap, DYNTYPE_BUFFER);
            return WS_FATAL_ERROR;
        }
    }
    else {
        if (SFTP_SetHeader(ssh, reqId, WOLFSSH_FTP_ATTRS, sz, out)
                != WS_SUCCESS) {
            WFREE(out, ssh->ctx->heap, DYNTYPE_BUFFER);
            return WS_FATAL_ERROR;
        }
        SFTP_SetAttributes(ssh, out + WOLFSSH_SFTP_HEADER, sz, &atr);
    }

    /* set send out buffer, "out" is taken by ssh  */
    wolfSSH_SFTP_RecvSetSend(ssh, out, outSz);
    return ret;
}


/* Handles receiving lstat packet
 * returns WS_SUCCESS on success
 */
int wolfSSH_SFTP_RecvLSTAT(WOLFSSH* ssh, int reqId, byte* data, word32 maxSz)
{
    WS_SFTP_FILEATRB atr;
    char  name[WOLFSSH_MAX_FILENAME];
    int   ret = WS_SUCCESS;

    word32 sz = 0;
    word32 strSz;
    const byte* str;
    word32 idx = 0;

    byte*  out = NULL;
    word32 outSz = 0;

    char  per[] = "Permission denied";
    char  ser[] = "LSTAT error";
    char* statusMsg  = ser;
    byte  statusType = WOLFSSH_FTP_FAILURE;

    if (ssh == NULL) {
        return WS_BAD_ARGUMENT;
    }

    WLOG(WS_LOG_SFTP, "Receiving WOLFSSH_FTP_LSTAT");

    if (GetStringRef(&strSz, &str, data, maxSz, &idx) != WS_SUCCESS) {
        return SFTP_SendBadMessage(ssh, reqId);
    }

    ret = GetAndCleanPath(ssh, str, strSz, name, sizeof(name));
    if (ret < 0) {
        if (ret == WS_PERMISSIONS) {
            statusType = WOLFSSH_FTP_PERMISSION;
            statusMsg  = per;
        }
        WLOG(WS_LOG_SFTP, "Unable to clean path");
        if (wolfSSH_SFTP_CreateStatus(ssh, statusType, reqId,
                statusMsg, "English", NULL, &outSz) != WS_SIZE_ONLY) {
            return WS_FATAL_ERROR;
        }
        /* status is queued below; use WS_BAD_FILE_E to match the other Recv
         * handlers' permission/path-failure return code */
        ret = WS_BAD_FILE_E;
    }

    /* try to get file attributes and send back to client */
    if (ret == WS_SUCCESS) {
        WMEMSET((byte*)&atr, 0, sizeof(WS_SFTP_FILEATRB));
        if ((ret = SFTP_GetAttributes(ssh->fs, name, &atr, 1, ssh->ctx->heap))
                != WS_SUCCESS) {
            /* tell peer that was not ok */
            statusType = SFTP_FailStatus(WOLFSSH_FTP_FAILURE);
            WLOG(WS_LOG_SFTP, "Unable to get lstat of file/directory");
            if (wolfSSH_SFTP_CreateStatus(ssh, statusType, reqId,
                    ser, "English", NULL, &outSz) != WS_SIZE_ONLY) {
                return WS_FATAL_ERROR;
            }
            ret = WS_BAD_FILE_E;
        }
        else {
            sz = SFTP_AttributesSz(ssh, &atr);
            outSz = sz + WOLFSSH_SFTP_HEADER;
        }
    }

    out = (byte*)WMALLOC(outSz, ssh->ctx->heap, DYNTYPE_BUFFER);
    if (out == NULL) {
        return WS_MEMORY_E;
    }

    if (ret != WS_SUCCESS) {
        if (wolfSSH_SFTP_CreateStatus(ssh, statusType, reqId,
                statusMsg, "English", out, &outSz) != WS_SUCCESS) {
            WFREE(out, ssh->ctx->heap, DYNTYPE_BUFFER);
            return WS_FATAL_ERROR;
        }
    }
    else {
        if (SFTP_SetHeader(ssh, reqId, WOLFSSH_FTP_ATTRS, sz, out)
                != WS_SUCCESS) {
            WFREE(out, ssh->ctx->heap, DYNTYPE_BUFFER);
            return WS_FATAL_ERROR;
        }
        SFTP_SetAttributes(ssh, out + WOLFSSH_SFTP_HEADER, sz, &atr);
    }

    /* set send out buffer, "out" is taken by ssh  */
    wolfSSH_SFTP_RecvSetSend(ssh, out, outSz);
    return ret;
}

#if !defined(_WIN32_WCE) && !defined(WOLFSSH_ZEPHYR) \
    && !defined(WOLFSSH_SFTP_SETMODE) && !defined(WOLFSSH_FATFS)
/* Set the files mode
 * return WS_SUCCESS on success */
static int SFTP_SetMode(void* fs, char* name, word32 mode) {
    WOLFSSH_UNUSED(fs);
    if (WCHMOD(fs, name, mode) != 0) {
        return WS_BAD_FILE_E;
    }
    return WS_SUCCESS;
}
#endif

#if !defined(USE_WINDOWS_API) && !defined(WOLFSSH_ZEPHYR) \
    && !defined(WOLFSSH_SFTP_SETMODEHANDLE) && !defined(WOLFSSH_FATFS) \
    && !defined(FREESCALE_MQX)
/* Set the files mode
 * return WS_SUCCESS on success */
static int SFTP_SetModeHandle(void* fs, WFD handle, word32 mode) {
    WOLFSSH_UNUSED(fs);
    if (WFCHMOD(fs, handle, mode) != 0) {
        return WS_BAD_FILE_E;
    }
    return WS_SUCCESS;
}
#endif

#if !defined(_WIN32_WCE) && !defined(WOLFSSH_ZEPHYR) && !defined(WOLFSSH_FATFS) \
    && !defined(FREESCALE_MQX)

/* sets a files attributes
 * returns WS_SUCCESS on success */
static int SFTP_SetFileAttributes(WOLFSSH* ssh,
        char* name, WS_SFTP_FILEATRB* atr)
{
    int ret = WS_SUCCESS;
#ifdef WTRUNCATE
    word64 sz;
#endif

    /* check if size attribute present */
    if (ret == WS_SUCCESS && (atr->flags & WOLFSSH_FILEATRB_SIZE)) {
#ifdef WTRUNCATE
        if (wResolveOffset(atr->sz, WOLFSSH_MAX_FILE_OFFSET, &sz) != 0
                || WTRUNCATE(ssh->fs, name, sz) != 0) {
            ret = WS_BAD_FILE_E;
        }
#else
        ret = WS_UNIMPLEMENTED_E;
#endif
    }

    /* check if uid and gid attribute present */
    if (ret == WS_SUCCESS && (atr->flags & WOLFSSH_FILEATRB_UIDGID)) {
#ifdef WCHOWN
        if (WCHOWN(ssh->fs, name, atr->uid, atr->gid) != 0) {
            ret = WS_BAD_FILE_E;
        }
#else
        ret = WS_UNIMPLEMENTED_E;
#endif
    }

    /* check if permissions attribute present */
    if (ret == WS_SUCCESS && (atr->flags & WOLFSSH_FILEATRB_PERM)) {
        ret = SFTP_SetMode(ssh->fs, name, WOLFSSH_SFTP_SAFE_MODE(atr->per));
    }

    /* check if time attribute present */
    if (ret == WS_SUCCESS && (atr->flags & WOLFSSH_FILEATRB_TIME)) {
#ifdef WSETTIME
        if (WSETTIME(ssh->fs, name, atr->atime, atr->mtime) != 0) {
            ret = WS_BAD_FILE_E;
        }
#else
        ret = WS_UNIMPLEMENTED_E;
#endif
    }

    /* check if extended attributes are present */
    if (atr->flags & WOLFSSH_FILEATRB_EXT) {
        /* @TODO handle extensions */
    }

    WOLFSSH_UNUSED(ssh);
    return ret ;
}


/* sets a files attributes
 * returns WS_SUCCESS on success */
static int SFTP_SetFileAttributesHandle(WOLFSSH* ssh,
#ifdef USE_WINDOWS_API
        HANDLE handle,
#else
        WFD handle,
#endif
        WS_SFTP_FILEATRB* atr)
{
    int ret = WS_SUCCESS;
#ifdef WFTRUNCATE
    word64 sz;
#endif

    /* check if size attribute present */
    if (ret == WS_SUCCESS && (atr->flags & WOLFSSH_FILEATRB_SIZE)) {
#ifdef WFTRUNCATE
        if (wResolveOffset(atr->sz, WOLFSSH_MAX_FILE_OFFSET, &sz) != 0
                || WFTRUNCATE(ssh->fs, handle, sz) != 0) {
            ret = WS_BAD_FILE_E;
        }
#else
        ret = WS_UNIMPLEMENTED_E;
#endif
    }

    /* check if uid and gid attribute present */
    if (ret == WS_SUCCESS && (atr->flags & WOLFSSH_FILEATRB_UIDGID)) {
#ifdef WFCHOWN
        if (WFCHOWN(ssh->fs, handle, atr->uid, atr->gid) != 0) {
            ret = WS_BAD_FILE_E;
        }
#else
        ret = WS_UNIMPLEMENTED_E;
#endif
    }

    /* check if permissions attribute present */
    if (ret == WS_SUCCESS && (atr->flags & WOLFSSH_FILEATRB_PERM)) {
#ifndef USE_WINDOWS_API
        ret = SFTP_SetModeHandle(ssh->fs, handle,
                WOLFSSH_SFTP_SAFE_MODE(atr->per));
#else
        ret = WS_UNIMPLEMENTED_E;
#endif
    }

    /* check if time attribute present */
    if (ret == WS_SUCCESS && (atr->flags & WOLFSSH_FILEATRB_TIME)) {
#ifdef WFSETTIME
        if (WFSETTIME(ssh->fs, handle, atr->atime, atr->mtime) != 0) {
            ret = WS_BAD_FILE_E;
        }
#else
        ret = WS_UNIMPLEMENTED_E;
#endif
    }

    /* check if extended attributes are present */
    if (atr->flags & WOLFSSH_FILEATRB_EXT) {
        /* @TODO handle extensions */
    }

    (void)ssh;
#if defined(USE_WINDOWS_API) && !defined(WFTRUNCATE) && !defined(WFCHOWN) \
    && !defined(WFSETTIME)
    /* no consumer of the handle is compiled in on this port */
    (void)handle;
#endif
    return ret ;
}

/* Handles a packet sent to set attributes of path
 *
 * returns WS_SUCCESS on success
 */
int wolfSSH_SFTP_RecvSetSTAT(WOLFSSH* ssh, int reqId, byte* data, word32 maxSz)
{
    WS_SFTP_FILEATRB atr;
    char  name[WOLFSSH_MAX_FILENAME];
    int   ret = WS_SUCCESS;
    int   rc;

    word32 strSz;
    const byte* str;
    word32 idx = 0;

    char  suc[] = "Set Attributes";
    char  ser[] = "Unable to set attributes error";
    char  per[] = "Unable to parse attributes error";
    char  pdn[] = "Permission denied";
    char  uns[] = "Attribute not supported";
    char* res   = suc;
    byte  type  = WOLFSSH_FTP_OK;

    if (ssh == NULL) {
        return WS_BAD_ARGUMENT;
    }

    WLOG(WS_LOG_SFTP, "Receiving WOLFSSH_FTP_SETSTAT");

    if (GetStringRef(&strSz, &str, data, maxSz, &idx) != WS_SUCCESS) {
        return SFTP_SendBadMessage(ssh, reqId);
    }

    ret = GetAndCleanPath(ssh, str, strSz, name, sizeof(name));
    if (ret != WS_SUCCESS) {
        if (ret == WS_PERMISSIONS) {
            type = WOLFSSH_FTP_PERMISSION;
            res  = pdn;
        }
        else {
            type = WOLFSSH_FTP_FAILURE;
            res  = ser;
        }
        ret  = WS_BAD_FILE_E;
    }

    if (ret == WS_SUCCESS &&
            SFTP_ParseRequestAttributes(ssh, &atr, data, &idx, maxSz) != 0) {
        type = WOLFSSH_FTP_BADMSG;
        res  = per;
        ret  = WS_BAD_FILE_E;
    }

    /* try to set file attributes and send status back to client */
    if (ret == WS_SUCCESS && (ret = SFTP_SetFileAttributes(ssh, name, &atr))
            != WS_SUCCESS) {
        /* tell peer that was not ok */
        WLOG(WS_LOG_SFTP, "Unable to get set attributes of file/directory");
        if (ret == WS_UNIMPLEMENTED_E) {
            type = WOLFSSH_FTP_UNSUPPORTED;
            res  = uns;
        }
        else {
            type = WOLFSSH_FTP_FAILURE;
            res  = ser;
        }
        ret  = WS_BAD_FILE_E;
    }

    /* keep the operation result on success; on a send failure propagate it so
     * a status-buffer allocation failure surfaces as WS_MEMORY_E */
    rc = SFTP_SendStatus(ssh, type, reqId, res);
    if (rc != WS_SUCCESS) {
        return rc;
    }
    return ret;
}


/* Handles a packet sent to set attributes of file handle
 *
 * returns WS_SUCCESS on success
 */
int wolfSSH_SFTP_RecvFSetSTAT(WOLFSSH* ssh, int reqId, byte* data, word32 maxSz)
{
    WS_SFTP_FILEATRB atr;
    int   ret = WS_SUCCESS;
    int   rc;

#ifdef USE_WINDOWS_API
    HANDLE fd = NULL;
#else
    WFD    fd = 0;
#endif
    word32 strSz;
    const byte* str;
    word32 idx = 0;

    char  suc[] = "Set Attributes";
    char  ser[] = "Unable to set attributes error";
    char  per[] = "Unable to parse attributes error";
    char  uns[] = "Attribute not supported";
    char* res   = suc;
    byte  type  = WOLFSSH_FTP_OK;

    if (ssh == NULL) {
        return WS_BAD_ARGUMENT;
    }

    WLOG(WS_LOG_SFTP, "Receiving WOLFSSH_FTP_FSETSTAT");

    /* get file handle */
    if (GetStringRef(&strSz, &str, data, maxSz, &idx) != WS_SUCCESS) {
        return SFTP_SendBadMessage(ssh, reqId);
    }

    if (strSz != WOLFSSH_HANDLE_ID_SZ) {
        WLOG(WS_LOG_SFTP, "Invalid file handle size - expected %d bytes",
            (int)WOLFSSH_HANDLE_ID_SZ);
        type = WOLFSSH_FTP_FAILURE;
        res  = ser;
        ret  = WS_BAD_FILE_E;
    }
    else {
        word32 handle[2] = {0, 0};
        WS_FILE_LIST* fileEntry = NULL;

        SFTP_HandleIdDecode(str, handle);

        /* Find the file handle in our tracking list */
        fileEntry = SFTP_FindFileHandle(ssh, handle);
        if (fileEntry == NULL) {
            WLOG(WS_LOG_SFTP, "Invalid file handle - not found in session");
            type = WOLFSSH_FTP_FAILURE;
            res  = ser;
            ret  = WS_BAD_FILE_E;
        }
        else {
            fd = fileEntry->fd;
        }
    }

    if (ret == WS_SUCCESS &&
            SFTP_ParseRequestAttributes(ssh, &atr, data, &idx, maxSz) != 0) {
        type = WOLFSSH_FTP_BADMSG;
        res  = per;
        ret  = WS_BAD_FILE_E;
    }



    /* try to set file attributes and send status back to client */
    if (ret == WS_SUCCESS && (ret = SFTP_SetFileAttributesHandle(ssh, fd, &atr))
            != WS_SUCCESS) {
        /* tell peer that was not ok */
        WLOG(WS_LOG_SFTP, "Unable to get set attributes of open file");
        if (ret == WS_UNIMPLEMENTED_E) {
            type = WOLFSSH_FTP_UNSUPPORTED;
            res  = uns;
        }
        else {
            type = WOLFSSH_FTP_FAILURE;
            res  = ser;
        }
        ret  = WS_BAD_FILE_E;
    }

    /* keep the operation result on success; on a send failure propagate it so
     * a status-buffer allocation failure surfaces as WS_MEMORY_E */
    rc = SFTP_SendStatus(ssh, type, reqId, res);
    if (rc != WS_SUCCESS) {
        return rc;
    }
    return ret;
}

#endif /* _WIN32_WCE */

#if defined(WOLFSSH_TEST_INTERNAL) && !defined(NO_FILESYSTEM)
/* Test-only plumbing for the forged-handle regression test in tests/regress.c.
 *
 * The SFTP request handlers buffer their status/handle reply into ssh->recvState
 * via wolfSSH_SFTP_RecvSetSend(). When a test drives the handlers directly that
 * state is not otherwise allocated, so these accessors let the test own its
 * lifetime (and inspect the buffered reply) without exposing the private
 * WS_SFTP_RECV_STATE type. */

/* Allocate ssh->recvState so handler replies are captured instead of leaked. */
int wolfSSH_SFTP_TestRecvStateInit(WOLFSSH* ssh)
{
    if (ssh == NULL) {
        return WS_BAD_ARGUMENT;
    }
    if (ssh->recvState == NULL) {
        ssh->recvState = (WS_SFTP_RECV_STATE*)WMALLOC(
                sizeof(WS_SFTP_RECV_STATE), ssh->ctx->heap, DYNTYPE_SFTP_STATE);
        if (ssh->recvState == NULL) {
            return WS_MEMORY_E;
        }
        WMEMSET(ssh->recvState, 0, sizeof(WS_SFTP_RECV_STATE));
    }
    return WS_SUCCESS;
}

/* Return the most recent buffered reply (data + size) produced by a handler. */
const byte* wolfSSH_SFTP_TestRecvReply(WOLFSSH* ssh, word32* sz)
{
    if (ssh == NULL || ssh->recvState == NULL) {
        if (sz != NULL) {
            *sz = 0;
        }
        return NULL;
    }
    if (sz != NULL) {
        *sz = ssh->recvState->buffer.sz;
    }
    return ssh->recvState->buffer.data;
}

/* Free ssh->recvState and any buffered reply. */
void wolfSSH_SFTP_TestRecvStateFree(WOLFSSH* ssh)
{
    if (ssh != NULL) {
        wolfSSH_SFTP_ClearState(ssh, STATE_ID_ALL);
    }
}

/* Run the REALPATH handler on a copy of data held in the receive buffer, where
 * wolfSSH_SFTP_read leaves the request and the handler may build its reply. */
int wolfSSH_SFTP_TestRecvRealPath(WOLFSSH* ssh, int reqId, const byte* data,
        word32 sz)
{
    WS_SFTP_RECV_STATE* state;
    byte* buf;

    if (ssh == NULL || ssh->recvState == NULL || data == NULL || sz == 0) {
        return WS_BAD_ARGUMENT;
    }
    state = ssh->recvState;

    buf = (byte*)WMALLOC(sz, ssh->ctx->heap, DYNTYPE_BUFFER);
    if (buf == NULL) {
        return WS_MEMORY_E;
    }
    WMEMCPY(buf, data, sz);
    if (state->buffer.data != NULL) {
        WFREE(state->buffer.data, ssh->ctx->heap, DYNTYPE_BUFFER);
    }
    state->buffer.data = buf;
    state->buffer.sz = sz;
    state->buffer.idx = 0;

    return wolfSSH_SFTP_RecvRealPath(ssh, reqId, buf, (int)sz);
}

/* Return the number of open file handles tracked for the session. Lets the
 * handle-cap and close-failure regression tests observe the tracking list
 * without exposing the private WS_FILE_LIST type. */
int wolfSSH_SFTP_TestFileHandleCount(WOLFSSH* ssh)
{
    WS_FILE_LIST* cur;
    int count = 0;

    if (ssh == NULL) {
        return 0;
    }
    for (cur = ssh->fileList; cur != NULL; cur = cur->next) {
        count++;
    }
    return count;
}

#ifndef NO_WOLFSSH_DIR
/* Return the number of open directory handles tracked for the session. */
int wolfSSH_SFTP_TestDirHandleCount(WOLFSSH* ssh)
{
    WS_DIR_LIST* cur;
    int count = 0;

    if (ssh == NULL) {
        return 0;
    }
    for (cur = ssh->dirList; cur != NULL; cur = cur->next) {
        count++;
    }
    return count;
}
#endif /* NO_WOLFSSH_DIR */

/* Test hook run between the confinement check and the open walk. Returns
 * WS_NOT_COMPILED on builds without the walk. */
int wolfSSH_SFTP_TestSetPreOpen(WOLFSSH* ssh, void (*cb)(void* ctx),
        void* ctx)
{
    if (ssh == NULL) {
        return WS_BAD_ARGUMENT;
    }
#ifdef WOLFSSH_SFTP_OPEN_BENEATH
    ssh->testSftpPreOpen = cb;
    ssh->testSftpPreOpenCtx = ctx;
    return WS_SUCCESS;
#else
    (void)cb;
    (void)ctx;
    return WS_NOT_COMPILED;
#endif
}

#ifndef USE_WINDOWS_API
/* Close the underlying descriptor of the head tracked file handle out of band,
 * leaving the node in the list with a now-stale fd. The next RecvClose on that
 * handle will see its close() fail, exercising the path that must still drop
 * the handle from the tracking list. Returns WS_SUCCESS if a node was found.
 * Not provided for Windows, where fd is a HANDLE, not a WCLOSE-able fd. */
int wolfSSH_SFTP_TestInvalidateHeadFd(WOLFSSH* ssh)
{
    if (ssh == NULL || ssh->fileList == NULL) {
        return WS_BAD_ARGUMENT;
    }
#ifdef MICROCHIP_MPLAB_HARMONY
    WFCLOSE(ssh->fs, &ssh->fileList->fd);
#else
    WCLOSE(ssh->fs, ssh->fileList->fd);
#endif
    return WS_SUCCESS;
}
#endif /* !USE_WINDOWS_API */
#endif /* WOLFSSH_TEST_INTERNAL && !NO_FILESYSTEM */

#endif /* !NO_WOLFSSH_SERVER */


#ifndef NO_WOLFSSH_CLIENT

/* unique from other packets because the request ID is not also sent.
 *
 * returns WS_SUCCESS on success
 */
static int SFTP_ClientRecvInit(WOLFSSH* ssh) {
    enum {
        RECV_INIT_SIZE = LENGTH_SZ + MSG_ID_SZ + UINT32_SZ
    };

    int  ret;
    byte id;
    word32 sz = 0;
    word32 version = 0;
    WS_SFTP_RECV_INIT_STATE* state;

    /* The VERSION message can arrive split over several reads, so the bytes
     * seen so far are kept here instead of on the stack. */
    state = ssh->recvInitState;
    if (state == NULL) {
        state = (WS_SFTP_RECV_INIT_STATE*)WMALLOC(
                sizeof(WS_SFTP_RECV_INIT_STATE),
                ssh->ctx->heap, DYNTYPE_SFTP_STATE);
        if (state == NULL) {
            ssh->error = WS_MEMORY_E;
            return WS_FATAL_ERROR;
        }
        WMEMSET(state, 0, sizeof(WS_SFTP_RECV_INIT_STATE));
        ssh->recvInitState = state;
    }

    switch (ssh->sftpState) {
        case SFTP_RECV:
            ret = wolfSSH_SFTP_buffer_read(ssh,
                    &state->buffer, RECV_INIT_SIZE);
            if (ret < 0) {
                return WS_FATAL_ERROR;
            }

            if (ret < WOLFSSH_SFTP_HEADER) {
                WLOG(WS_LOG_SFTP, "Unable to read SFTP VERSION message");
                return WS_FATAL_ERROR;
            }

            if (SFTP_GetSz(state->buffer.data, &sz,
                        MSG_ID_SZ + UINT32_SZ,
                        WOLFSSH_MAX_SFTP_RECV) != WS_SUCCESS) {
                wolfSSH_SFTP_ClearState(ssh, STATE_ID_RECV_INIT);
                return WS_BUFFER_E;
            }

            /* expecting */
            id = state->buffer.data[LENGTH_SZ];
            if (id != WOLFSSH_FTP_VERSION) {
                WLOG(WS_LOG_SFTP, "Unexpected SFTP type received");
                wolfSSH_SFTP_ClearState(ssh, STATE_ID_RECV_INIT);
                return WS_BUFFER_E;
            }

            ato32(state->buffer.data + LENGTH_SZ + MSG_ID_SZ, &version);
            /* A version above ours is non-conforming; continue with v3. A
             * version below v3 has SSH_FXP_STATUS incompatibilities, bail. */
            if (version < WOLFSSH_SFTP_VERSION) {
                WLOG(WS_LOG_SFTP, "Unsupported SFTP version from server");
                wolfSSH_SFTP_ClearState(ssh, STATE_ID_RECV_INIT);
                return WS_VERSION_E;
            }

            wolfSSH_SFTP_buffer_free(ssh, &state->buffer);

            state->extSz = sz - MSG_ID_SZ - UINT32_SZ;
            ssh->sftpState = SFTP_EXT;
            FALL_THROUGH;

        case SFTP_EXT:
            /* silently ignore extensions if not supported */
            if (state->extSz > 0) {
                ret = wolfSSH_SFTP_buffer_read(ssh,
                        &state->buffer, state->extSz);
                if (ret < 0) {
                    return WS_FATAL_ERROR;
                }

                if (ret < (int)state->extSz) {
                    WLOG(WS_LOG_SFTP, "Unable to read SFTP VERSION extensions");
                    return WS_FATAL_ERROR;
                }

                wolfSSH_SFTP_buffer_free(ssh, &state->buffer);
            }
            break;

        default:
            WLOG(WS_LOG_SFTP, "Unexpected SFTP connect state");
            return WS_FATAL_ERROR;

    }

    ssh->reqId++;
    return WS_SUCCESS;
}


/* unique from SendPacketType because the request ID is not also sent.
 *
 * returns WS_SUCCESS on success
 */
static int SFTP_ClientSendInit(WOLFSSH* ssh) {
    int  ret;
    byte buf[LENGTH_SZ + MSG_ID_SZ + UINT32_SZ];

    c32toa(MSG_ID_SZ + UINT32_SZ, buf);
    buf[LENGTH_SZ] = WOLFSSH_FTP_INIT;

    /* version */
    c32toa((word32)WOLFSSH_SFTP_VERSION, buf + LENGTH_SZ + MSG_ID_SZ);
    if ((ret = wolfSSH_stream_send(ssh, buf, sizeof(buf))) != sizeof(buf)) {
        return ret;
    }

    return WS_SUCCESS;
}


/* Completes SFTP connection to server
 * returns WS_SUCCESS on success
 */
int wolfSSH_SFTP_connect(WOLFSSH* ssh)
{
    int ret = WS_SUCCESS;

    if (ssh == NULL) {
        return WS_BAD_ARGUMENT;
    }

    if (ssh->error == WS_WANT_READ || ssh->error == WS_WANT_WRITE)
        ssh->error = WS_SUCCESS;

    /* check connect is done, if not call wolfSSH connect */
    if (ssh->connectState < CONNECT_SERVER_CHANNEL_REQUEST_DONE) {
        byte name[] = "sftp";

        WLOG(WS_LOG_SFTP, "Trying to do SSH connect first");
        if ((ret = wolfSSH_SetChannelType(ssh, WOLFSSH_SESSION_SUBSYSTEM,
                            name, sizeof(name) - 1)) != WS_SUCCESS) {
            WLOG(WS_LOG_SFTP, "Unable to set subsystem channel type");
            return ret;
        }

        if ((ret = wolfSSH_connect(ssh)) != WS_SUCCESS) {
            return ret;
        }
    }

    switch (ssh->sftpState) {
        case SFTP_BEGIN:
            /* Finish a running key exchange; a send cannot until it is done */
            while (ssh->isKeying) {
                ret = wolfSSH_worker(ssh, NULL);
                if (ret < 0 && ret != WS_REKEYING && ret != WS_CHAN_RXD
                        && ret != WS_EXTDATA && ret != WS_EOF) {
                    return ret;
                }
            }
            if (SFTP_ClientSendInit(ssh) != WS_SUCCESS) {
                return WS_FATAL_ERROR;
            }
            ssh->sftpState = SFTP_RECV;
            FALL_THROUGH;

        case SFTP_RECV:
        case SFTP_EXT:
            ret = SFTP_ClientRecvInit(ssh);
            if (ret != WS_SUCCESS) {
                /* keep the buffered partial VERSION message when the read can
                 * be retried, free it otherwise */
                if (!NoticeError(ssh)) {
                    wolfSSH_SFTP_ClearState(ssh, STATE_ID_RECV_INIT);
                }
                return WS_FATAL_ERROR;
            }
            ssh->sftpState = SFTP_DONE;
            WLOG(WS_LOG_SFTP, "SFTP connection established");
            wolfSSH_SFTP_ClearState(ssh, STATE_ID_RECV_INIT);
            break;

        default:
            ret = WS_FATAL_ERROR;
    }

    return ret;
}
#endif /* NO_WOLFSSH_CLIENT */


/* Tries to do SFTP accept or connect based on server/client side
 * returns WS_SUCCESS on success
 */
int wolfSSH_SFTP_negotiate(WOLFSSH* ssh)
{
    int ret = WS_FATAL_ERROR;

    if (ssh == NULL) {
        return WS_BAD_ARGUMENT;
    }

#ifndef NO_WOLFSSH_SERVER
    if (ssh->ctx->side == WOLFSSH_ENDPOINT_SERVER) {
        WLOG(WS_LOG_SFTP, "Trying to do SSH accept first");
        ret = wolfSSH_SFTP_accept(ssh);
    }
#endif

#ifndef NO_WOLFSSH_CLIENT
    if (ssh->ctx->side == WOLFSSH_ENDPOINT_CLIENT) {
        ret = wolfSSH_SFTP_connect(ssh);
    }
#endif

    return ret;
}


/* Sends generic packet structure for packets that only have one field in type
 * specific data.
 * [ packet header ] [ size ] [ type specific data (buf) ]
 *
 * type  is the type of packet to send
 * buf   holds the type specific data
 * bufSz is amount of type specific data
 *
 * returns WS_SUCCESS on success
 */
int SendPacketType(WOLFSSH* ssh, byte type, byte* buf, word32 bufSz)
{
    int ret = WS_SUCCESS;
    WS_SFTP_SEND_STATE* state = NULL;

    if (ssh == NULL || buf == NULL) {
        return WS_BAD_ARGUMENT;
    }

    state = ssh->sendState;
    if (state == NULL) {
        state = (WS_SFTP_SEND_STATE*)WMALLOC(sizeof(WS_SFTP_SEND_STATE),
                ssh->ctx->heap, DYNTYPE_SFTP_STATE);
        if (state == NULL) {
            ssh->error = WS_MEMORY_E;
            return WS_FATAL_ERROR;
        }
        WMEMSET(state, 0, sizeof(WS_SFTP_SEND_STATE));
        ssh->sendState = state;
        state->state = SFTP_BUILD_PACKET;
    }

    switch (state->state) {
        case SFTP_BUILD_PACKET:
            if (ssh->sftpState != SFTP_DONE) {
                WLOG(WS_LOG_SFTP, "SFTP connection not complete");
                ret = wolfSSH_SFTP_negotiate(ssh);
            }

            if (ret == WS_SUCCESS) {
                if (wolfSSH_SFTP_buffer_create(ssh, &state->buffer,
                        bufSz + WOLFSSH_SFTP_HEADER + UINT32_SZ) !=
                        WS_SUCCESS) {
                    ssh->error = WS_MEMORY_E;
                    wolfSSH_SFTP_ClearState(ssh, STATE_ID_SEND);
                    return WS_MEMORY_E;
                }

                if (SFTP_SetHeader(ssh, ssh->reqId, type, bufSz + UINT32_SZ,
                            wolfSSH_SFTP_buffer_data(&state->buffer))
                            != WS_SUCCESS) {
                    wolfSSH_SFTP_ClearState(ssh, STATE_ID_SEND);
                    return WS_FATAL_ERROR;
                }

                wolfSSH_SFTP_buffer_seek(&state->buffer, 0,WOLFSSH_SFTP_HEADER);
                wolfSSH_SFTP_buffer_c32toa(&state->buffer, bufSz);
                WMEMCPY(wolfSSH_SFTP_buffer_data(&state->buffer)
                        + wolfSSH_SFTP_buffer_idx(&state->buffer),
                        buf, bufSz);

                /* reset state for sending data */
                wolfSSH_SFTP_buffer_rewind(&state->buffer);
                state->state = SFTP_SEND_PACKET;
            }
            else {
                if (!NoticeError(ssh)) {
                    wolfSSH_SFTP_ClearState(ssh, STATE_ID_SEND);
                }
                return ret;
            }
            FALL_THROUGH;

        case SFTP_SEND_PACKET:
            /* send header and type specific state->data, looping over send
             * because channel could have restrictions on how much
             * state->data can be sent at one time */
            do {
                ret = wolfSSH_SFTP_buffer_send(ssh, &state->buffer);
            } while (ret > 0 &&
                    wolfSSH_SFTP_buffer_idx(&state->buffer) <
                    wolfSSH_SFTP_buffer_size(&state->buffer));

            if (ret > 0) {
                ret = WS_SUCCESS;
                wolfSSH_SFTP_ClearState(ssh, STATE_ID_SEND);
            }
            break;

        default:
            WLOG(WS_LOG_SFTP, "Unknown packet state!");
            break;
    }

    return ret;
}


/* Check that a response answers the outstanding request. A match advances
 * the request ID for the next request; a mismatch sets WS_SFTP_BAD_REQ_ID.
 *
 * returns WS_SUCCESS on a match
 */
static int SFTP_CheckReqId(WOLFSSH* ssh, word32 reqId)
{
    if (reqId != ssh->reqId) {
        WLOG(WS_LOG_SFTP, "Unexpected request ID %u, expected %u",
                reqId, ssh->reqId);
        ssh->error = WS_SFTP_BAD_REQ_ID;
        return WS_FATAL_ERROR;
    }
    ssh->reqId++;
    return WS_SUCCESS;
}


/* process a status packet
 *
 * assuming that request ID has already been read and checked
 *
 * structure of status packet is as follows
 * {
 *  uint32 error code
 *  string error msg
 *  string language
 * }
 *
 * returns error code, i.e. WOLFSSH_FTP_OK, WOLFSSH_FTP_EOF ...
 */
static int wolfSSH_SFTP_DoStatus(WOLFSSH* ssh, word32 reqId,
        WS_SFTP_BUFFER* buffer)
{
    word32 sz;
    const byte* str;
    word32 status = WOLFSSH_FTP_FAILURE;
    word32 localIdx = wolfSSH_SFTP_buffer_idx(buffer);
    word32 maxIdx = wolfSSH_SFTP_buffer_size(buffer);
    byte* buf = wolfSSH_SFTP_buffer_data(buffer);

    WOLFSSH_UNUSED(reqId);
    if (GetUint32(&status, buf, maxIdx, &localIdx) != WS_SUCCESS) {
        return WS_FATAL_ERROR;
    }

    /* status is a small enumerated value (0..WOLFSSH_FTP_UNSUPPORTED). An
     * out-of-range value from a malicious or broken server must not be
     * returned as a negative int, where it would alias an internal WS_*
     * error code and bypass the WOLFSSH_FTP_* classification in callers. */
    if (status > (word32)WOLFSSH_FTP_UNSUPPORTED) {
        status = WOLFSSH_FTP_FAILURE;
    }

    /* read error message */
    if (GetStringRef(&sz, &str, buf, maxIdx, &localIdx) != WS_SUCCESS) {
        return WS_FATAL_ERROR;
    }
    if (sz > 0) {
        byte* s = (byte*)WMALLOC(sz + 1, ssh->ctx->heap, DYNTYPE_BUFFER);
        if (s == NULL) {
            return WS_MEMORY_E;
        }
        WMEMCPY(s, str, sz);
        s[sz] = '\0';
        WLOG(WS_LOG_SFTP, "Status Recv : %s", s);
        WFREE(s, ssh->ctx->heap, DYNTYPE_BUFFER);
    }

    /* read language tag */
    if (GetStringRef(&sz, &str, buf, maxIdx, &localIdx) != WS_SUCCESS) {
        return WS_FATAL_ERROR;
    }
    if (sz > 0) {
        byte* s = (byte*)WMALLOC(sz + 1, ssh->ctx->heap, DYNTYPE_BUFFER);
        if (s == NULL) {
            return WS_MEMORY_E;
        }
        WMEMCPY(s, str, sz);
        s[sz] = '\0';
        WLOG(WS_LOG_SFTP, "Status Language : %s", s);
        WFREE(s, ssh->ctx->heap, DYNTYPE_BUFFER);
    }

    wolfSSH_SFTP_buffer_seek(buffer, 0, localIdx);
    return status;
}


/* create a new initialized sftp name structure
 * returns a new structure on success and null on fail */
WS_SFTPNAME* wolfSSH_SFTPNAME_new(void* heap)
{
    WS_SFTPNAME* n = (WS_SFTPNAME*)WMALLOC(sizeof(WS_SFTPNAME), heap,
            DYNTYPE_SFTP );
    if (n != NULL) {
        WMEMSET(n, 0, sizeof(WS_SFTPNAME));
        n->heap = heap;
    }

    return n;
}


/* free's a single sftp name structure. Note that this could destroy a list if
 * used on a single node in the list.
 */
void wolfSSH_SFTPNAME_free(WS_SFTPNAME* n)
{
    if (n != NULL) {
        WFREE(n->fName, n->heap, DYNTYPE_SFTP);
        WFREE(n->lName, n->heap, DYNTYPE_SFTP);
        WFREE(n, n->heap, DYNTYPE_SFTP);
    }
}


/* takes in the head of the list and free's all nodes in the list of sftp name
 * structures */
void wolfSSH_SFTPNAME_list_free(WS_SFTPNAME* n)
{
    WS_SFTPNAME* tmp = NULL;

    while (n != NULL) {
        tmp = n->next;
        wolfSSH_SFTPNAME_free(n);
        n = tmp;
    }
}


/* parse out file attributes from a buffer
 *
 * returns WS_SUCCESS on success
 */
int SFTP_ParseAttributes_buffer(WOLFSSH* ssh,  WS_SFTP_FILEATRB* atr, byte* buf,
        word32* idx, word32 maxIdx)
{
    word32 localIdx = *idx;

    WMEMSET(atr, 0, sizeof(WS_SFTP_FILEATRB));

    /* get flags */
    if (GetUint32(&atr->flags, buf, maxIdx, &localIdx) != WS_SUCCESS) {
        return WS_BUFFER_E;
    }

    /* check if size attribute present */
    if (atr->flags & WOLFSSH_FILEATRB_SIZE) {
        if (GetUint32(&atr->sz[1], buf, maxIdx, &localIdx) != WS_SUCCESS
                || GetUint32(&atr->sz[0], buf, maxIdx, &localIdx)
                    != WS_SUCCESS) {
            return WS_BUFFER_E;
        }
    }

    /* check if uid and gid attribute present */
    if (atr->flags & WOLFSSH_FILEATRB_UIDGID) {
        if (GetUint32(&atr->uid, buf, maxIdx, &localIdx) != WS_SUCCESS
                || GetUint32(&atr->gid, buf, maxIdx, &localIdx)
                    != WS_SUCCESS) {
            return WS_BUFFER_E;
        }
    }

    /* check if permissions attribute present */
    if (atr->flags & WOLFSSH_FILEATRB_PERM) {
        if (GetUint32(&atr->per, buf, maxIdx, &localIdx) != WS_SUCCESS) {
            return WS_BUFFER_E;
        }
    }

    /* check if time attribute present */
    if (atr->flags & WOLFSSH_FILEATRB_TIME) {
        if (GetUint32(&atr->atime, buf, maxIdx, &localIdx) != WS_SUCCESS
                || GetUint32(&atr->mtime, buf, maxIdx, &localIdx)
                    != WS_SUCCESS) {
            return WS_BUFFER_E;
        }
    }

    /* check if extended attributes are present */
    if (atr->flags & WOLFSSH_FILEATRB_EXT) {
        word32 i;

        if (GetUint32(&atr->extCount, buf, maxIdx, &localIdx) != WS_SUCCESS) {
            return WS_BUFFER_E;
        }

        for (i = 0; i < atr->extCount; i++) {
            /* @TODO extension type, in the process of storing attributes */
            if (GetSkip(buf, maxIdx, &localIdx) != WS_SUCCESS) {
                return WS_BUFFER_E;
            }
            /* @TODO extension data, in the process of storing attributes */
            if (GetSkip(buf, maxIdx, &localIdx) != WS_SUCCESS) {
                return WS_BUFFER_E;
            }
        }
    }

    *idx = localIdx;
    WOLFSSH_UNUSED(ssh);
    return WS_SUCCESS;
}


#ifdef WOLFSSH_TEST_INTERNAL
/* Decode attributes with the real parser for unit testing. */
int wolfSSH_TestSftpParseAttributes(byte* buf, word32 bufSz,
        WS_SFTP_FILEATRB* atr, word32* idx)
{
    if (buf == NULL || atr == NULL || idx == NULL) {
        return WS_BAD_ARGUMENT;
    }

    return SFTP_ParseAttributes_buffer(NULL, atr, buf, idx, bufSz);
}
#endif


#if 0
/* parse out file attributes from I/O stream
 *
 * returns WS_SUCCESS on success
 */
int SFTP_ParseAttributes(WOLFSSH* ssh,  WS_SFTP_FILEATRB* atr)
{
    byte buf[UINT32_SZ * 2];
    int ret;

    WMEMSET(atr, 0, sizeof(WS_SFTP_FILEATRB));
    /* get flags */
    ret = wolfSSH_stream_read(ssh, buf, UINT32_SZ);
    if (ret != UINT32_SZ) {
        return WS_FATAL_ERROR;
    }
    ato32(buf, &atr->flags);

    /* check if size attribute present */
    if (atr->flags & WOLFSSH_FILEATRB_SIZE) {
        word32 tmp;

        ret = wolfSSH_stream_read(ssh, buf, UINT32_SZ * 2);
        if (ret != UINT32_SZ * 2) {
            return WS_FATAL_ERROR;
        }
        ato32(buf, &tmp);
        atr->sz = tmp; atr->sz = atr->sz << 32;
        ato32(buf + UINT32_SZ, &tmp);
        atr->sz |= tmp;
    }

    /* check if uid and gid attribute present */
    if (atr->flags & WOLFSSH_FILEATRB_UIDGID) {
        ret = wolfSSH_stream_read(ssh, buf, UINT32_SZ*2);
        if (ret != UINT32_SZ*2) {
            return WS_FATAL_ERROR;
        }
        ato32(buf, &atr->uid);
        ato32(buf+UINT32_SZ, &atr->gid);
    }

    /* check if permissions attribute present */
    if (atr->flags & WOLFSSH_FILEATRB_PERM) {
        ret = wolfSSH_stream_read(ssh, buf, UINT32_SZ);
        if (ret != UINT32_SZ) {
            return WS_FATAL_ERROR;
        }
        ato32(buf, &atr->per);
    }

    /* check if time attribute present */
    if (atr->flags & WOLFSSH_FILEATRB_TIME) {
        ret = wolfSSH_stream_read(ssh, buf, UINT32_SZ*2);
        if (ret != UINT32_SZ*2) {
            return WS_FATAL_ERROR;
        }
        ato32(buf, &atr->atime);
        ato32(buf+UINT32_SZ, &atr->mtime);
    }

    /* check if extended attributes are present */
    if (atr->flags & WOLFSSH_FILEATRB_EXT) {
        word32 i;
        word32 sz;

        ret = wolfSSH_stream_read(ssh, buf, UINT32_SZ);
        if (ret != UINT32_SZ) {
            return WS_FATAL_ERROR;
        }
        ato32(buf, &atr->extCount);

        for (i = 0; i < atr->extCount; i++) {
            /* read extension [ string ] [ string ] */
            ret = wolfSSH_stream_read(ssh, buf, UINT32_SZ);
            if (ret != UINT32_SZ) {
                return WS_FATAL_ERROR;
            }

            /* @TODO in the process of storing attributes */
            ato32(buf, &sz);

            if (sz > 0) {
                /* extension type */
                byte* tmp = (byte*)WMALLOC(sz, NULL, DYNTYPE_BUFFER);
                ret = wolfSSH_stream_read(ssh, tmp, sz);
                if (ret < 0) {
                    WFREE(tmp, NULL, DYNTYPE_BUFFER);
                    return ret;
                }
                WFREE(tmp, NULL, DYNTYPE_BUFFER);
            }

            ret = wolfSSH_stream_read(ssh, buf, UINT32_SZ);
            if (ret != UINT32_SZ) {
                return WS_FATAL_ERROR;
            }

            /* @TODO in the process of storing attributes */
            ato32(buf, &sz);

            if (sz > 0) {
                /* extension data */
                byte* tmp = (byte*)WMALLOC(sz, NULL, DYNTYPE_BUFFER);
                ret = wolfSSH_stream_read(ssh, tmp, sz);
                WFREE(tmp, NULL, DYNTYPE_BUFFER);
                if (ret < 0) {
                    return ret;
                }
            }
        }
    }

    return WS_SUCCESS;
}
#endif


/* process a name packet. Creates a linked list of WS_SFTPNAME structures
 *
 * Syntax of name packet is as follows
 * {
 *  uint32 id
 *  uint32 count
 *  for count times:
 *      string filename
 *      string longname
 *      ATTRS  attributes
 * }
 *
 * A pointer to a malloc'd WS_SFTPNAME list is returned on success and NULL is
 * returned with failure.
 */
static WS_SFTPNAME* wolfSSH_SFTP_DoName(WOLFSSH* ssh)
{
    /* process name */
    WS_SFTP_NAME_STATE* state = NULL;
    WS_SFTPNAME* n = NULL;
    int maxSz;
    word32 count, localIdx;
    word32 reqId = 0;
    byte   type = WOLFSSH_FTP_STATUS;
    int    ret;

    if (ssh->error == WS_WANT_READ || ssh->error == WS_WANT_WRITE)
        ssh->error = WS_SUCCESS;

    state = ssh->nameState;
    if (state == NULL) {
        state = (WS_SFTP_NAME_STATE*)WMALLOC(sizeof(WS_SFTP_NAME_STATE),
                ssh->ctx->heap, DYNTYPE_SFTP_STATE);
        if (state == NULL) {
            ssh->error = WS_MEMORY_E;
            return NULL;
        }
        WMEMSET(state, 0, sizeof(WS_SFTP_NAME_STATE));
        ssh->nameState = state;
        state->state = SFTP_NAME_GETHEADER_PACKET;
    }

    switch (state->state) {

        case SFTP_NAME_GETHEADER_PACKET:
            /* Bound the NAME size: the buffer is allocated at this size and a
             * WS_SFTPNAME node is made per entry, so an over-large packet
             * would amplify into several times that much live heap. */
            maxSz = SFTP_GetHeader(ssh, &reqId, &type, &state->buffer,
                    WOLFSSH_MAX_SFTP_NAME);
            if (maxSz <= 0) {
                /* Non-positive size: a retryable notice keeps NAME state for
                 * resume; otherwise record a size error if unset and clear
                 * state. */
                if (!NoticeError(ssh)) {
                    if (ssh->error == WS_SUCCESS) {
                        ssh->error = WS_BUFFER_E;
                    }
                    wolfSSH_SFTP_ClearState(ssh, STATE_ID_NAME);
                }
                return NULL;
            }

            if (SFTP_CheckReqId(ssh, reqId) != WS_SUCCESS) {
                wolfSSH_SFTP_ClearState(ssh, STATE_ID_NAME);
                return NULL;
            }

            if (type == WOLFSSH_FTP_NAME) {
                state->state = SFTP_NAME_GET_PACKET;
            }
            else if (type == WOLFSSH_FTP_STATUS) {
                state->state = SFTP_NAME_DO_STATUS;
            }
            else {
                WLOG(WS_LOG_SFTP, "Unexpected packet type %d", type);
                ssh->error = WS_SFTP_BAD_REQ_TYPE;
                wolfSSH_SFTP_ClearState(ssh, STATE_ID_NAME);
                return NULL;
            }

            if (wolfSSH_SFTP_buffer_create(ssh, &state->buffer, maxSz) !=
                    WS_SUCCESS) {
                WLOG(WS_LOG_SFTP, "Could not malloc memory");
                ssh->error = WS_MEMORY_E;
                wolfSSH_SFTP_ClearState(ssh, STATE_ID_NAME);
                return NULL;
            }
            FALL_THROUGH;

        case SFTP_NAME_DO_STATUS:
            if (state->state == SFTP_NAME_DO_STATUS) {
                ret = wolfSSH_SFTP_buffer_read(ssh, &state->buffer,
                        wolfSSH_SFTP_buffer_size(&state->buffer));
                if (ret < 0) {
                    if (!NoticeError(ssh)) {
                        if (ssh->error == WS_SUCCESS) {
                            ssh->error = ret;
                        }
                        wolfSSH_SFTP_ClearState(ssh, STATE_ID_NAME);
                    }
                    return NULL;
                }

                wolfSSH_SFTP_buffer_rewind(&state->buffer);
                ret = wolfSSH_SFTP_DoStatus(ssh, reqId, &state->buffer);
                wolfSSH_SFTP_ClearState(ssh, STATE_ID_NAME);
                if (ret < 0) {
                    ssh->error = ret;
                }
                else {
                    /* even STATUS(OK) carries no names, so it fails */
                    ssh->sftpNameStatus = ret;
                    WLOG(WS_LOG_SFTP, "SFTP server returned status %d", ret);
                    ssh->error = WS_SFTP_STATUS_NOT_OK;
                }
                return NULL;
            }
            FALL_THROUGH;


        case SFTP_NAME_GET_PACKET:
            /* get number of files */
            /* using idx as an offset for partial reads */
            if (wolfSSH_SFTP_buffer_idx(&state->buffer) >
                    wolfSSH_SFTP_buffer_size(&state->buffer)) {
                ssh->error = WS_BUFFER_E;
                wolfSSH_SFTP_ClearState(ssh, STATE_ID_NAME);
                return NULL;
            }
            ret = wolfSSH_SFTP_buffer_read(ssh, &state->buffer,
                    wolfSSH_SFTP_buffer_size(&state->buffer) -
                    wolfSSH_SFTP_buffer_idx(&state->buffer));
            if (ret <= 0) {
                if (!NoticeError(ssh)) {
                    if (ssh->error == WS_SUCCESS) {
                        ssh->error = ret < 0 ? ret : WS_BUFFER_E;
                    }
                    wolfSSH_SFTP_ClearState(ssh, STATE_ID_NAME);
                }
                return NULL;
            }

            /* Reset idx back to 0 for parsing the buffer. */
            wolfSSH_SFTP_buffer_rewind(&state->buffer);
            if (wolfSSH_SFTP_buffer_ato32(&state->buffer, &count) !=
                    WS_SUCCESS) {
                ssh->error = WS_BUFFER_E;
                wolfSSH_SFTP_ClearState(ssh, STATE_ID_NAME);
                return NULL;
            }

            /* ret still holds the read length; clear it so a count of 0
             * doesn't hit the error path below. */
            ret = WS_SUCCESS;

            while (count > 0) {
                word32 sz;
                const byte* str;
                byte* nameBuf = wolfSSH_SFTP_buffer_data(&state->buffer);
                word32 nameMax = wolfSSH_SFTP_buffer_size(&state->buffer);
                WS_SFTPNAME* tmp = wolfSSH_SFTPNAME_new(ssh->ctx->heap);

                count--;
                if (tmp == NULL) {
                    /* error case free list and exit */
                    WLOG(WS_LOG_SFTP,
                            "Memory error when creating new name structure");
                    ret = WS_MEMORY_E;
                    break;
                }

                /* push tmp onto front of name list */
                tmp->next = n;
                n = tmp;

                /* get filename size and name */
                localIdx = wolfSSH_SFTP_buffer_idx(&state->buffer);
                if (GetStringRef(&sz, &str, nameBuf, nameMax, &localIdx)
                        != WS_SUCCESS) {
                    ret = WS_BUFFER_E;
                    break;
                }
                tmp->fSz = sz;
                if (sz > 0) {
                    tmp->fName = (char*)WMALLOC(sz + 1,
                            tmp->heap, DYNTYPE_SFTP);
                    if (tmp->fName == NULL) {
                        ret = WS_MEMORY_E;
                        break;
                    }
                    WMEMCPY(tmp->fName, str, sz);
                    tmp->fName[sz] = '\0';
                }

                /* get longname size and name */
                if (GetStringRef(&sz, &str, nameBuf, nameMax, &localIdx)
                        != WS_SUCCESS) {
                    ret = WS_BUFFER_E;
                    break;
                }
                tmp->lSz   = sz;
                if (sz > 0) {
                    tmp->lName = (char*)WMALLOC(sz + 1,
                            tmp->heap, DYNTYPE_SFTP);
                    if (tmp->lName == NULL) {
                        ret = WS_MEMORY_E;
                        break;
                    }
                    WMEMCPY(tmp->lName, str, sz);
                    tmp->lName[sz] = '\0';
                }

                /* get attributes */
                ret = SFTP_ParseAttributes_buffer(ssh, &tmp->atrb,
                        nameBuf, &localIdx, nameMax);
                wolfSSH_SFTP_buffer_seek(&state->buffer, 0, localIdx);
                if (ret != WS_SUCCESS) {
                    break;
                }

                ret = WS_SUCCESS;
            }

            wolfSSH_SFTP_ClearState(ssh, STATE_ID_NAME);
            if (ret != WS_SUCCESS) {
                WLOG(WS_LOG_SFTP, "Error with reading file names");
                ssh->error = ret;
                wolfSSH_SFTPNAME_list_free(n);
                return NULL;
            }
            if (n == NULL) {
                /* an empty NAME ends a listing as EOF does */
                ssh->sftpNameStatus = WOLFSSH_FTP_EOF;
            }
            break;
    }

    WOLFSSH_UNUSED(maxSz);
    return n;
}


#ifdef WOLFSSH_TEST_INTERNAL
/* Drive wolfSSH_SFTP_DoName for unit testing. Frees any returned name list
 * and reports ssh->error so the caller can check the NAME size bound. */
int wolfSSH_TestSftpDoName(WOLFSSH* ssh)
{
    WS_SFTPNAME* name;

    if (ssh == NULL) {
        return WS_BAD_ARGUMENT;
    }

    name = wolfSSH_SFTP_DoName(ssh);
    if (name != NULL) {
        wolfSSH_SFTPNAME_list_free(name);
    }
    return ssh->error;
}
#endif


/* get the file handle from SSH stream
 *
 * handle   buffer to hold result
 * handleSz gets set to size of resulting handle. Initially this should be
 *          passed in set to the size of "handle" buffer.
 *
 * returns WS_SUCCESS on success
 */
static int wolfSSH_SFTP_GetHandle(WOLFSSH* ssh, byte* handle, word32* handleSz)
{
    WS_SFTP_GET_HANDLE_STATE* handleState = NULL;
    byte* data = NULL;
    int ret = WS_SUCCESS;
    byte type = 0;
    word32 sz;

    WLOG(WS_LOG_SFTP, "Entering wolfSSH_SFTP_GetHandle");

    handleState = ssh->getHandleState;
    if (handleState == NULL) {
        handleState = (WS_SFTP_GET_HANDLE_STATE*)WMALLOC(
                sizeof(WS_SFTP_GET_HANDLE_STATE),
                ssh->ctx->heap, DYNTYPE_SFTP_STATE);
        if (handleState == NULL) {
            ssh->error = WS_MEMORY_E;
            return WS_FATAL_ERROR;
        }
        WMEMSET(handleState, 0, sizeof(WS_SFTP_GET_HANDLE_STATE));
        ssh->getHandleState = handleState;
        handleState->state = STATE_GET_HANDLE_INIT;
    }

    for (;;) {
        switch (handleState->state) {

            case STATE_GET_HANDLE_INIT:
                WLOG(WS_LOG_SFTP, "SFTP GET HANDLE STATE: INIT");
                handleState->state = STATE_GET_HANDLE_GET_HEADER;
                FALL_THROUGH;

            case STATE_GET_HANDLE_GET_HEADER:
                WLOG(WS_LOG_SFTP, "SFTP GET HANDLE STATE: GET_HEADER");
                ret = SFTP_GetHeader(ssh, &handleState->reqId, &type,
                        &handleState->buffer, WOLFSSH_MAX_SFTP_PACKET);
                if (ret <= 0) {
                    if (NoticeError(ssh)) {
                        return WS_FATAL_ERROR;
                    }
                    else {
                        handleState->state = STATE_GET_HANDLE_CLEANUP;
                        ret = WS_FATAL_ERROR;
                        continue;
                    }
                }

                if (SFTP_CheckReqId(ssh, handleState->reqId) != WS_SUCCESS) {
                    handleState->state = STATE_GET_HANDLE_CLEANUP;
                    ret = WS_FATAL_ERROR;
                    continue;
                }

                if (wolfSSH_SFTP_buffer_create(ssh, &handleState->buffer, ret) !=
                        WS_SUCCESS) {
                    handleState->state = STATE_GET_HANDLE_CLEANUP;
                    ret = WS_MEMORY_E;
                    continue;
                }

                if (type == WOLFSSH_FTP_HANDLE)
                    handleState->state = STATE_GET_HANDLE_READ;
                else if (type == WOLFSSH_FTP_STATUS) {
                    handleState->state = STATE_GET_HANDLE_DO_STATUS;
                }
                else {
                    WLOG(WS_LOG_SFTP,
                         "Unexpected packet type with getting handle");
                    ssh->error = WS_SFTP_BAD_REQ_TYPE;
                    handleState->state = STATE_GET_HANDLE_CLEANUP;
                    ret = WS_FATAL_ERROR;
                }
                continue;

            case STATE_GET_HANDLE_DO_STATUS:
                WLOG(WS_LOG_SFTP, "SFTP GET HANDLE STATE: DO_STATUS");

                ret = wolfSSH_SFTP_buffer_read(ssh, &handleState->buffer,
                        wolfSSH_SFTP_buffer_size(&handleState->buffer));
                if (ret < 0) {
                    WFREE(data, ssh->ctx->heap, DYNTYPE_BUFFER);
                    return WS_FATAL_ERROR;
                }

                wolfSSH_SFTP_buffer_rewind(&handleState->buffer);
                ret = wolfSSH_SFTP_DoStatus(ssh, handleState->reqId, &handleState->buffer);
                WFREE(data, ssh->ctx->heap, DYNTYPE_BUFFER);
                if (ret == WOLFSSH_FTP_OK)
                    ret = WS_SUCCESS;
                else {
                    *handleSz = 0; /* error getting handle */
                    ret = WS_SFTP_STATUS_NOT_OK;
                }
                handleState->state = STATE_GET_HANDLE_CLEANUP;
                continue;

            case STATE_GET_HANDLE_READ:
                WLOG(WS_LOG_SFTP, "SFTP GET HANDLE STATE: READ");
                ret = wolfSSH_SFTP_buffer_read(ssh, &handleState->buffer,
                        wolfSSH_SFTP_buffer_size(&handleState->buffer));
                if (ret != (int)wolfSSH_SFTP_buffer_size(&handleState->buffer)) {
                    return WS_FATAL_ERROR;
                }
                ret = WS_SUCCESS;

                /* RFC specifies that handle size should not be larger than
                 * max size */
                wolfSSH_SFTP_buffer_rewind(&handleState->buffer);
                if (wolfSSH_SFTP_buffer_ato32(&handleState->buffer, &sz) != WS_SUCCESS
                       || sz > WOLFSSH_MAX_HANDLE || *handleSz < sz
                       || UINT32_SZ + sz
                              > wolfSSH_SFTP_buffer_size(&handleState->buffer)) {
                    WLOG(WS_LOG_SFTP, "Handle size found was too big");
                    WLOG(WS_LOG_SFTP, "Check size set in input handleSz");
                    ssh->error = WS_BUFFER_E;
                    ret = WS_FATAL_ERROR;
                    handleState->state = STATE_GET_HANDLE_CLEANUP;
                    continue;
                }
                *handleSz = sz;
                WMEMCPY(handle,
                        (wolfSSH_SFTP_buffer_data(&handleState->buffer) + UINT32_SZ),
                        *handleSz);
                handleState->state = STATE_GET_HANDLE_CLEANUP;
                FALL_THROUGH;

            case STATE_GET_HANDLE_CLEANUP:
                WLOG(WS_LOG_SFTP, "SFTP GET HANDLE STATE: CLEANUP");
                wolfSSH_SFTP_buffer_free(ssh, &handleState->buffer);
                if (ssh->getHandleState != NULL) {
                    WFREE(ssh->getHandleState,
                          ssh->ctx->heap, DYNTYPE_SFTP_STATE);
                    ssh->getHandleState = NULL;
                }
                return ret;

            default:
                WLOG(WS_LOG_SFTP, "Bad SFTP GetHandle state, program error");
                return WS_INPUT_CASE_E;
        }
    }
}


#ifdef WOLFSSH_TEST_INTERNAL
/* Drive wolfSSH_SFTP_GetHandle for unit testing so the handle-length bound
 * against the received payload can be exercised. Returns the function result. */
int wolfSSH_TestSftpGetHandle(WOLFSSH* ssh, byte* handle, word32* handleSz)
{
    if (ssh == NULL || handle == NULL || handleSz == NULL) {
        return WS_BAD_ARGUMENT;
    }

    return wolfSSH_SFTP_GetHandle(ssh, handle, handleSz);
}
#endif


/* A failed LS step keeps the error it set, or records err, so the NULL
 * return never reads as an empty directory. */
static void SFTP_LsSetError(WOLFSSH* ssh, int err)
{
    if (ssh->error == WS_SUCCESS) {
        ssh->error = err;
    }
}


/* Used to get a list of all files and their attributes from a directory.
 *
 * dir  NULL terminated string of the directory to list
 */
WS_SFTPNAME* wolfSSH_SFTP_LS(WOLFSSH* ssh, char* dir)
{
    struct WS_SFTP_LS_STATE* state = NULL;
    WS_SFTPNAME* name = NULL;
    WS_SFTPNAME* names = NULL;
    int ret;

    if (ssh == NULL || dir == NULL) {
        WLOG(WS_LOG_SFTP, "Bad argument passed in");
        if (ssh != NULL) {
            ssh->error = WS_BAD_ARGUMENT;
        }
        return NULL;
    }

    state = ssh->lsState;
    if (state == NULL) {
        state = (WS_SFTP_LS_STATE*)WMALLOC(sizeof(WS_SFTP_LS_STATE),
                ssh->ctx->heap, DYNTYPE_SFTP_STATE);
        if (state == NULL) {
            ssh->error = WS_MEMORY_E;
            return NULL;
        }
        WMEMSET(state, 0, sizeof(WS_SFTP_LS_STATE));
        ssh->lsState = state;
        state->state = STATE_LS_REALPATH;
    }

    switch (state->state) {
        case STATE_LS_REALPATH:
            state->name = wolfSSH_SFTP_RealPath(ssh, dir);
            if (state->name == NULL) {
                if (ssh->error != WS_WANT_READ
                        && ssh->error != WS_WANT_WRITE
                        && ssh->error != WS_REKEYING) {
                    SFTP_LsSetError(ssh, WS_FATAL_ERROR);
                    wolfSSH_SFTP_ClearState(ssh, STATE_ID_LS);
                }
                return NULL;
            }
            state->state = STATE_LS_OPENDIR;
            FALL_THROUGH;

        case STATE_LS_OPENDIR:
            ret = wolfSSH_SFTP_OpenDir(ssh, (byte*)state->name->fName,
                    state->name->fSz);
            if (ret != WS_SUCCESS) {
                WLOG(WS_LOG_SFTP, "Unable to open directory");
                if (ssh->error != WS_WANT_READ
                        && ssh->error != WS_WANT_WRITE
                        && ssh->error != WS_REKEYING) {
                    SFTP_LsSetError(ssh, ret);
                    wolfSSH_SFTPNAME_list_free(state->name); state->name = NULL;
                    wolfSSH_SFTP_ClearState(ssh, STATE_ID_LS);
                }
                return NULL;
            }
            wolfSSH_SFTPNAME_list_free(state->name); state->name = NULL;
            state->sz    = WOLFSSH_MAX_HANDLE;
            state->state = STATE_LS_GETHANDLE;
            FALL_THROUGH;

        case STATE_LS_GETHANDLE:
            /* get the handle from opening the directory and read with it */
            ret = wolfSSH_SFTP_GetHandle(ssh, state->handle,
                    (word32*)&state->sz);
            if (ret != WS_SUCCESS) {
                WLOG(WS_LOG_SFTP, "Unable to get handle");
                if (ssh->error != WS_WANT_READ
                        && ssh->error != WS_WANT_WRITE
                        && ssh->error != WS_REKEYING) {
                    SFTP_LsSetError(ssh, ret);
                    wolfSSH_SFTP_ClearState(ssh, STATE_ID_LS);
                }
                return NULL;
            }
            state->state = STATE_LS_READDIR;
            FALL_THROUGH;

        case STATE_LS_READDIR:
            /* Read until the server reports EOF. In non-blocking mode this
             * case is entered again, so entries collect in state->name. */
            for (;;) {
                ssh->sftpNameStatus = WOLFSSH_FTP_OK;
                names = wolfSSH_SFTP_ReadDir(ssh, state->handle, state->sz);
                if (names == NULL) {
                    break;
                }
                if (state->name == NULL) {
                    state->name = names;
                }
                else {
                    WS_SFTPNAME* runner = NULL;
                    /* Got more entries so we append them. */
                    for (runner = state->name;
                         runner->next != NULL;
                         runner = runner->next);
                    runner->next = names;
                }
            }
            if (ssh->error == WS_WANT_READ
                    || ssh->error == WS_WANT_WRITE
                    || ssh->error == WS_REKEYING) {
                return NULL;
            }
            /* only EOF, or a NAME with no entries, ends the listing */
            if (ssh->sftpNameStatus == WOLFSSH_FTP_EOF) {
                ssh->error = WS_SUCCESS;
            }
            else {
                WLOG(WS_LOG_SFTP, "Error reading directory");
                SFTP_LsSetError(ssh, WS_FATAL_ERROR);
                state->readErr = ssh->error;
            }
            /* the handle is closed either way */
            state->state = STATE_LS_CLOSE;
            FALL_THROUGH;

        case STATE_LS_CLOSE:
            /* close dir when finished */
            ret = wolfSSH_SFTP_Close(ssh, state->handle, state->sz);
            if (ret != WS_SUCCESS) {
                WLOG(WS_LOG_SFTP, "Error closing handle");
                if (ssh->error != WS_WANT_READ
                        && ssh->error != WS_WANT_WRITE
                        && ssh->error != WS_REKEYING) {
                    if (state->readErr != WS_SUCCESS) {
                        ssh->error = state->readErr;
                    }
                    else {
                        SFTP_LsSetError(ssh, ret);
                    }
                    wolfSSH_SFTPNAME_list_free(state->name);
                    state->name = NULL;
                    wolfSSH_SFTP_ClearState(ssh, STATE_ID_LS);
                }
                return NULL;
            }
            if (state->readErr != WS_SUCCESS) {
                ssh->error = state->readErr;
                wolfSSH_SFTP_ClearState(ssh, STATE_ID_LS);
                return NULL;
            }
            break;

        default:
            return NULL;
    }

    /* on success free'ing state->name is up to caller */
    name = state->name;
    state->name = NULL;
    wolfSSH_SFTP_ClearState(ssh, STATE_ID_LS);
    return name;
}


/* Takes in an octal file permissions value and sets it to the file/directory
 * returns WS_SUCCESS on success
 */
int wolfSSH_SFTP_CHMOD(WOLFSSH* ssh, char* n, char* oct)
{
    struct WS_SFTP_CHMOD_STATE* state = NULL;
    int ret = WS_FATAL_ERROR;
    int mode;

    if (ssh == NULL || n == NULL || oct == NULL) {
        return WS_BAD_ARGUMENT;
    }

    state = ssh->chmodState;
    if (state == NULL) {
        state = (WS_SFTP_CHMOD_STATE*)WMALLOC(sizeof(WS_SFTP_CHMOD_STATE),
                ssh->ctx->heap, DYNTYPE_SFTP_STATE);
        if (state == NULL) {
            ssh->error = WS_MEMORY_E;
            return WS_FATAL_ERROR;
        }
        WMEMSET(state, 0, sizeof(WS_SFTP_CHMOD_STATE));
        ssh->chmodState = state;
        state->state = STATE_CHMOD_GET;
    }

    switch (state->state) {
        case STATE_CHMOD_GET:
            /* get current attributes of path */
            if ((ret = wolfSSH_SFTP_STAT(ssh, n, &state->atr)) != WS_SUCCESS) {
                if (!NoticeError(ssh)) {
                    break;
                }
                return ret;
            }

            /* convert from octal to decimal */
            mode = wolfSSH_oct2dec(ssh, (byte*)oct, (word32)WSTRLEN(oct));
            if (mode < 0) {
                ret = WS_FATAL_ERROR;
                break;
            }

            /* only the permissions change here */
            state->atr.flags = WOLFSSH_FILEATRB_PERM;
            state->atr.per = mode;
            state->state = STATE_CHMOD_SEND;
            FALL_THROUGH;

        case STATE_CHMOD_SEND:
            ret = wolfSSH_SFTP_SetSTAT(ssh, n, &state->atr);
            if (ret != WS_SUCCESS && NoticeError(ssh)) {
                return ret;
            }
            break;


        default:
            WLOG(WS_LOG_SFTP, "Unknown CHMOD state");
    }
    wolfSSH_SFTP_ClearState(ssh, STATE_ID_CHMOD);
    return ret;
}


/* helper function for common code between LSTAT and STAT
 *
 * returns WS_SUCCESS on success
 */
static int SFTP_STAT(WOLFSSH* ssh, char* dir, WS_SFTP_FILEATRB* atr, byte type)
{
    WS_SFTP_LSTAT_STATE* state = NULL;
    int ret;
    int ret_fatal = 0;
    word32 localIdx;

    WLOG(WS_LOG_SFTP, "Entering SFTP_STAT()");
    if (ssh == NULL || dir == NULL)
        return WS_BAD_ARGUMENT;

    if (ssh->error == WS_WANT_READ || ssh->error == WS_WANT_WRITE)
        ssh->error = WS_SUCCESS;

    state = ssh->lstatState;
    if (state == NULL) {
        state = (WS_SFTP_LSTAT_STATE*)WMALLOC(sizeof(WS_SFTP_LSTAT_STATE),
                ssh->ctx->heap, DYNTYPE_SFTP_STATE);
        if (state == NULL) {
            ssh->error = WS_MEMORY_E;
            return WS_FATAL_ERROR;
        }
        WMEMSET(state, 0, sizeof(WS_SFTP_LSTAT_STATE));
        ssh->lstatState = state;
        state->state = STATE_LSTAT_INIT;
    }

    WLOG(WS_LOG_SFTP, "Sending WOLFSSH_FTP_[L]STAT");

    for (;;) {
        switch (state->state) {

            case STATE_LSTAT_INIT:
                WLOG(WS_LOG_SFTP, "SFTP LSTAT STATE: INIT");
                state->dirSz = (word32)WSTRLEN(dir);
                state->state = STATE_LSTAT_SEND_TYPE_REQ;
                FALL_THROUGH;

            case STATE_LSTAT_SEND_TYPE_REQ:
                WLOG(WS_LOG_SFTP, "SFTP LSTAT STATE: SEND_TYPE_REQ");
                ret = SendPacketType(ssh, type, (byte*)dir, state->dirSz);
                if (ret != WS_SUCCESS) {
                    if (NoticeError(ssh)) {
                        return WS_FATAL_ERROR;
                    }
                    ret_fatal = 1;
                    state->state = STATE_LSTAT_CLEANUP;
                    continue;
                }
                state->state = STATE_LSTAT_GET_HEADER;
                FALL_THROUGH;

            case STATE_LSTAT_GET_HEADER:
                WLOG(WS_LOG_SFTP, "SFTP LSTAT STATE: GET_HEADER");
                /* get attributes response */
                ret = SFTP_GetHeader(ssh, &state->reqId, &state->type,
                        &state->buffer, WOLFSSH_MAX_SFTP_PACKET);
                if (ret <= 0) {
                    if (NoticeError(ssh)) {
                        return WS_FATAL_ERROR;
                    }
                    state->state = STATE_LSTAT_CLEANUP;
                    ret_fatal = 1;
                    continue;
                }

                if (wolfSSH_SFTP_buffer_create(ssh, &state->buffer, ret)
                        != WS_SUCCESS) {
                    ssh->error = WS_MEMORY_E;
                    wolfSSH_SFTP_ClearState(ssh, STATE_ID_LSTAT);
                    return WS_FATAL_ERROR;
                }
                state->state = STATE_LSTAT_CHECK_REQ_ID;
                FALL_THROUGH;

            case STATE_LSTAT_CHECK_REQ_ID:
                if (SFTP_CheckReqId(ssh, state->reqId) != WS_SUCCESS) {
                    wolfSSH_SFTP_ClearState(ssh, STATE_ID_LSTAT);
                    return WS_FATAL_ERROR;
                }
                state->state = STATE_LSTAT_PARSE_REPLY;
                FALL_THROUGH;

            case STATE_LSTAT_PARSE_REPLY:
                ret = wolfSSH_SFTP_buffer_read(ssh, &state->buffer,
                        wolfSSH_SFTP_buffer_size(&state->buffer));
                if (ret < 0) {
                    if (!NoticeError(ssh)) {
                        wolfSSH_SFTP_ClearState(ssh, STATE_ID_LSTAT);
                    }
                    return WS_FATAL_ERROR;
                }
                WLOG(WS_LOG_SFTP, "SFTP LSTAT STATE: PARSE_REPLY");

                /* after doing a 'read' the buffers index is now set to just
                 * after the data that has been read, rewind here to set the
                 * index to the beginning of data read and then process it */
                wolfSSH_SFTP_buffer_rewind(&state->buffer);
                if (state->type == WOLFSSH_FTP_ATTRS) {
                    localIdx = wolfSSH_SFTP_buffer_idx(&state->buffer);
                    ret = SFTP_ParseAttributes_buffer(ssh, atr,
                            wolfSSH_SFTP_buffer_data(&state->buffer),
                            &localIdx,
                            wolfSSH_SFTP_buffer_size(&state->buffer));
                    if (ret != WS_SUCCESS) {
                        WLOG(WS_LOG_SFTP, "Unable to parse SFTP ATTRS reply");
                        ssh->error = WS_BUFFER_E;
                        ret_fatal = 1;
                        state->state = STATE_LSTAT_CLEANUP;
                        continue;
                    }
                }
                else if (state->type == WOLFSSH_FTP_STATUS) {
                    ret = wolfSSH_SFTP_DoStatus(ssh, state->reqId,
                            &state->buffer);
                    if (ret != WOLFSSH_FTP_OK) {
                        wolfSSH_SFTP_ClearState(ssh, STATE_ID_LSTAT);
                        if (ret == WOLFSSH_FTP_PERMISSION) {
                            return WS_PERMISSIONS;
                        }
                        return WS_SFTP_STATUS_NOT_OK;
                    }
                }
                else {
                    WLOG(WS_LOG_SFTP, "Unexpected packet received");
                    wolfSSH_SFTP_ClearState(ssh, STATE_ID_LSTAT);
                    return WS_FATAL_ERROR;
                }
                state->state = STATE_LSTAT_CLEANUP;
                FALL_THROUGH;

            case STATE_LSTAT_CLEANUP:
                WLOG(WS_LOG_SFTP, "SFTP LSTAT STATE: CLEANUP");
                if (ssh->lstatState != NULL) {
                    wolfSSH_SFTP_buffer_free(ssh, &ssh->lstatState->buffer);
                    WFREE(ssh->lstatState, ssh->ctx->heap, DYNTYPE_SFTP_STATE);
                    ssh->lstatState = NULL;
                }
                if(ret_fatal)
                    return WS_FATAL_ERROR;
                else
                    return WS_SUCCESS;

            default:
                WLOG(WS_LOG_SFTP, "Bad SFTP LSTAT state, program error");
                return WS_INPUT_CASE_E;
        }
    }
}


/* follows symbolic links
 *
 * dir NULL terminated string of file name
 * atr structure to hold parsed file attributes
 *
 * returns WS_SUCCESS on success
 */
int wolfSSH_SFTP_STAT(WOLFSSH* ssh, char* dir, WS_SFTP_FILEATRB* atr)
{
    return SFTP_STAT(ssh, dir, atr, WOLFSSH_FTP_STAT);
}


/* does not follow symbolic links
 *
 * dir NULL terminated string of file name
 * atr structure to hold parsed file attributes
 *
 * returns WS_SUCCESS on success
 */
int wolfSSH_SFTP_LSTAT(WOLFSSH* ssh, char* dir, WS_SFTP_FILEATRB* atr)
{
    return SFTP_STAT(ssh, dir, atr, WOLFSSH_FTP_LSTAT);
}


/* Sends packet to set the attributes of path
 *
 * dir NULL terminated string of path
 * atr structure holding file attributes to use
 *
 * returns WS_SUCCESS on success
 */
int wolfSSH_SFTP_SetSTAT(WOLFSSH* ssh, char* dir, WS_SFTP_FILEATRB* atr)
{
    struct WS_SFTP_SETATR_STATE* state = NULL;
    int dirSz, atrSz, status;
    int maxSz, ret = WS_FATAL_ERROR;
    byte type;

    WLOG(WS_LOG_SFTP, "Entering wolfSSH_SFTP_SetSTAT()");
    if (ssh == NULL || dir == NULL || atr == NULL) {
        return WS_BAD_ARGUMENT;
    }

    state = ssh->setatrState;
    if (state == NULL) {
        state = (WS_SFTP_SETATR_STATE*)WMALLOC(sizeof(WS_SFTP_SETATR_STATE),
                ssh->ctx->heap, DYNTYPE_SFTP_STATE);
        if (state == NULL) {
            ssh->error = WS_MEMORY_E;
            return WS_FATAL_ERROR;
        }
        WMEMSET(state, 0, sizeof(WS_SFTP_SETATR_STATE));
        ssh->setatrState = state;
        state->state = STATE_SET_ATR_INIT;
    }


    switch (state->state) {
        case STATE_SET_ATR_INIT:
            dirSz = (int)WSTRLEN(dir);
            atrSz = SFTP_AttributesSz(ssh, atr);
            if (wolfSSH_SFTP_buffer_create(ssh, &state->buffer,
                        dirSz + atrSz + WOLFSSH_SFTP_HEADER + UINT32_SZ) !=
                    WS_SUCCESS) {
                ret = WS_MEMORY_E;
                break;
            }

            if (SFTP_SetHeader(ssh, ssh->reqId, WOLFSSH_FTP_SETSTAT, dirSz +
                        atrSz + UINT32_SZ,
                        wolfSSH_SFTP_buffer_data(&state->buffer)) !=
                    WS_SUCCESS) {
                ret =  WS_FATAL_ERROR;
                break;
            }

            wolfSSH_SFTP_buffer_seek(&state->buffer, 0, WOLFSSH_SFTP_HEADER);
            wolfSSH_SFTP_buffer_c32toa(&state->buffer, dirSz);
            WMEMCPY(wolfSSH_SFTP_buffer_data(&state->buffer) +
                    wolfSSH_SFTP_buffer_idx(&state->buffer),
                    (byte*)dir, dirSz);
            wolfSSH_SFTP_buffer_seek(&state->buffer,
                    wolfSSH_SFTP_buffer_idx(&state->buffer), dirSz);

            SFTP_SetAttributes(ssh,
                    wolfSSH_SFTP_buffer_data(&state->buffer) +
                    wolfSSH_SFTP_buffer_idx(&state->buffer), atrSz, atr);
            ret = wolfSSH_SFTP_buffer_set_size(&state->buffer,
                    wolfSSH_SFTP_buffer_idx(&state->buffer) + atrSz);
            if (ret != WS_SUCCESS) {
                ret = WS_FATAL_ERROR;
                break;
            }

            wolfSSH_SFTP_buffer_rewind(&state->buffer);
            state->state = STATE_SET_ATR_SEND;
            FALL_THROUGH;

        /* send header and type specific data */
        case STATE_SET_ATR_SEND:
            if (wolfSSH_SFTP_buffer_send(ssh, &state->buffer) < 0) {
                if (!NoticeError(ssh)) {
                    ret = WS_FATAL_ERROR;
                    break;
                }
                return WS_FATAL_ERROR;
            }

            /* resume if the request is only partially sent or still queued
             * in the SSH output buffer */
            if (wolfSSH_SFTP_buffer_send_finish(ssh, &state->buffer)
                    != WS_SUCCESS) {
                return WS_FATAL_ERROR;
            }

            /* free up the buffer used to send data so that a new fresh buffer
             * can be created when next reading the attribute packet header */
            wolfSSH_SFTP_buffer_free(ssh, &state->buffer);
            state->state = STATE_SET_ATR_GET;
            FALL_THROUGH;


        case STATE_SET_ATR_GET:
            maxSz = SFTP_GetHeader(ssh, &state->reqId, &type, &state->buffer,
                    WOLFSSH_MAX_SFTP_PACKET);
            if (maxSz <= 0) {
                if (!NoticeError(ssh)) {
                    ret = WS_FATAL_ERROR;
                    break;
                }
                return WS_FATAL_ERROR;
            }

            if (SFTP_CheckReqId(ssh, state->reqId) != WS_SUCCESS) {
                ret = WS_FATAL_ERROR;
                break;
            }

            if (type != WOLFSSH_FTP_STATUS) {
                WLOG(WS_LOG_SFTP, "Unexpected packet type %d", type);
                ret = WS_FATAL_ERROR;
                break;
            }

            if (wolfSSH_SFTP_buffer_create(ssh, &state->buffer, maxSz)
                    != WS_SUCCESS) {
                ret = WS_MEMORY_E;
                break;
            }

            state->state = STATE_SET_ATR_STATUS;
            FALL_THROUGH;


        case STATE_SET_ATR_STATUS:
            ret = wolfSSH_SFTP_buffer_read(ssh, &state->buffer,
                    wolfSSH_SFTP_buffer_size(&state->buffer));
            if (ret < 0) {
                if (!NoticeError(ssh)) {
                    ret = WS_FATAL_ERROR;
                    break;
                }
                return ret;
            }
            wolfSSH_SFTP_buffer_rewind(&state->buffer);
            status = wolfSSH_SFTP_DoStatus(ssh, state->reqId, &state->buffer);
            ret    = WS_SUCCESS;
            if (status != WOLFSSH_FTP_OK) {
                ret = WS_BAD_FILE_E;
            }
            break;

        default:
            WLOG(WS_LOG_SFTP, "Unknown set attribute state");
    }

    wolfSSH_SFTP_ClearState(ssh, STATE_ID_SETATR);
    return ret;
}


/* Open a file for reading/writing
 *
 * dir      NULL terminated string holding file name
 * reason   the reason file is being opened for i.e. WOLFSSH_FXF_READ,
 *          WOLFSSH_FXF_WRITE, ....
 * atr      attributes serialized into the SSH_FXP_OPEN packet; NULL sends an
 *          empty attributes block (flags=0), preserving the prior behavior
 * handle   resulting handle from opening the file
 * handleSz gets set to resulting handle size. Should initially be size of
 *          handle buffer when passed in
 *
 * returns WS_SUCCESS on success
 */
int wolfSSH_SFTP_Open(WOLFSSH* ssh, char* dir, word32 reason,
        WS_SFTP_FILEATRB* atr, byte* handle, word32* handleSz)
{
    WS_SFTP_OPEN_STATE* openState = NULL;
    int ret = WS_SUCCESS;
    int sz;
    int atrSz;

    WLOG(WS_LOG_SFTP, "Entering wolfSSH_SFTP_Open()");
    if (ssh == NULL || dir == NULL) {
        return WS_BAD_ARGUMENT;
    }

    if (ssh->error == WS_WANT_READ || ssh->error == WS_WANT_WRITE)
        ssh->error = WS_SUCCESS;

    openState = ssh->openState;
    if (openState == NULL) {
        openState = (WS_SFTP_OPEN_STATE*)WMALLOC(sizeof(WS_SFTP_OPEN_STATE),
                ssh->ctx->heap, DYNTYPE_SFTP_STATE);
        if (openState == NULL) {
            ssh->error = WS_MEMORY_E;
            return WS_FATAL_ERROR;
        }
        WMEMSET(openState, 0, sizeof(WS_SFTP_OPEN_STATE));
        ssh->openState = openState;
        openState->state = STATE_OPEN_INIT;
    }

    for (;;) {
        switch (openState->state) {
            case STATE_OPEN_INIT:
                WLOG(WS_LOG_SFTP, "SFTP OPEN STATE: INIT");
                sz = (int)WSTRLEN(dir);
                atrSz = (atr != NULL) ? SFTP_AttributesSz(ssh, atr) :
                        UINT32_SZ;
                if (wolfSSH_SFTP_buffer_create(ssh, &openState->buffer, sz +
                            WOLFSSH_SFTP_HEADER + UINT32_SZ * 2 + atrSz) !=
                        WS_SUCCESS) {
                    ssh->error = WS_MEMORY_E;
                    ret = WS_FATAL_ERROR;
                    openState->state = STATE_OPEN_CLEANUP;
                    continue;
                }

                ret = SFTP_SetHeader(ssh, ssh->reqId, WOLFSSH_FTP_OPEN,
                                     sz + UINT32_SZ * 2 + atrSz,
                                     wolfSSH_SFTP_buffer_data(&openState->buffer));
                if (ret != WS_SUCCESS) {
                    openState->state = STATE_OPEN_CLEANUP;
                    continue;
                }

                wolfSSH_SFTP_buffer_seek(&openState->buffer, 0,
                        WOLFSSH_SFTP_HEADER);
                wolfSSH_SFTP_buffer_c32toa(&openState->buffer, sz);
                WMEMCPY(wolfSSH_SFTP_buffer_data(&openState->buffer) +
                    wolfSSH_SFTP_buffer_idx(&openState->buffer),
                    (byte*)dir, sz);
                wolfSSH_SFTP_buffer_seek(&openState->buffer,
                    wolfSSH_SFTP_buffer_idx(&openState->buffer), sz);
                wolfSSH_SFTP_buffer_c32toa(&openState->buffer, reason);

                if (atr != NULL) {
                    ret = SFTP_SetAttributes(ssh,
                        wolfSSH_SFTP_buffer_data(&openState->buffer) +
                        wolfSSH_SFTP_buffer_idx(&openState->buffer), atrSz, atr);
                    if (ret != WS_SUCCESS) {
                        openState->state = STATE_OPEN_CLEANUP;
                        continue;
                    }
                    wolfSSH_SFTP_buffer_seek(&openState->buffer,
                        wolfSSH_SFTP_buffer_idx(&openState->buffer), atrSz);
                }
                else {
                    wolfSSH_SFTP_buffer_c32toa(&openState->buffer, 0x00000000);
                }
                ret = wolfSSH_SFTP_buffer_set_size(&openState->buffer,
                        wolfSSH_SFTP_buffer_idx(&openState->buffer));
                if (ret != WS_SUCCESS) {
                    openState->state = STATE_OPEN_CLEANUP;
                    continue;
                }
                wolfSSH_SFTP_buffer_rewind(&openState->buffer);

                openState->state = STATE_OPEN_SEND;
                FALL_THROUGH;

            case STATE_OPEN_SEND:
                WLOG(WS_LOG_SFTP, "SFTP OPEN STATE: SEND");
                /* send header and type specific data */
                ret = wolfSSH_SFTP_buffer_send(ssh, &openState->buffer);
                if (ret < 0) {
                    if (NoticeError(ssh))
                        return WS_FATAL_ERROR;
                    else {
                        openState->state = STATE_OPEN_CLEANUP;
                        continue;
                    }
                }
                /* resume if the request is only partially sent or still queued
                 * in the SSH output buffer */
                if (wolfSSH_SFTP_buffer_send_finish(ssh, &openState->buffer)
                        != WS_SUCCESS) {
                    return WS_FATAL_ERROR;
                }
                wolfSSH_SFTP_buffer_free(ssh, &openState->buffer);
                openState->state = STATE_OPEN_GETHANDLE;
                FALL_THROUGH;

            case STATE_OPEN_GETHANDLE:
                WLOG(WS_LOG_SFTP, "SFTP OPEN STATE: GETHANDLE");
                ret = wolfSSH_SFTP_GetHandle(ssh, handle, handleSz);
                if (ret != WS_SUCCESS) {
                    if (ssh->error == WS_WANT_READ ||
                            ssh->error == WS_WANT_WRITE)
                        return WS_FATAL_ERROR;
                    else {
                        WLOG(WS_LOG_SFTP, "Error getting handle");
                        /* Fall through to cleanup. */
                    }
                }
                openState->state = STATE_OPEN_CLEANUP;
                FALL_THROUGH;

            case STATE_OPEN_CLEANUP:
                WLOG(WS_LOG_SFTP, "SFTP OPEN STATE: CLEANUP");
                if (ssh->openState != NULL) {
                    wolfSSH_SFTP_buffer_free(ssh, &openState->buffer);
                    WFREE(ssh->openState, ssh->ctx->heap, DYNTYPE_SFTP_STATE);
                    ssh->openState = NULL;
                }
                return ret;

            default:
                WLOG(WS_LOG_SFTP, "Bad SFTP Open state, program error");
                return WS_INPUT_CASE_E;
        }
    }
}


/* Writes data from buffer to the file handle
 *
 * handle   file handle given by sftp server
 * handleSz size of handle
 * ofst     offset to start writing at. 2 word32 array with value at ofst[0]
 *          being the lower and ofst[1] being the upper.
 * in       data to be written
 * inSz     amount of data to be written from "in" buffer
 *
 * returns the amount written on success
 */
int wolfSSH_SFTP_SendWritePacket(WOLFSSH* ssh, byte* handle, word32 handleSz,
        const word32* ofst, byte* in, word32 inSz)
{
    WS_SFTP_SEND_WRITE_STATE* state = NULL;
    int ret = WS_FATAL_ERROR;
    int status;
    byte type;

    WLOG(WS_LOG_SFTP, "Entering wolfSSH_SFTP_SendWritePacket()");
    if (ssh == NULL || handle == NULL || in == NULL) {
        return WS_BAD_ARGUMENT;
    }

    state = ssh->sendWriteState;
    if (state == NULL) {
        state = (WS_SFTP_SEND_WRITE_STATE*)WMALLOC(
                    sizeof(WS_SFTP_SEND_WRITE_STATE),
                    ssh->ctx->heap, DYNTYPE_SFTP_STATE);
        if (state == NULL) {
            ssh->error = WS_MEMORY_E;
            return WS_FATAL_ERROR;
        }
        WMEMSET(state, 0, sizeof(WS_SFTP_SEND_WRITE_STATE));
        ssh->sendWriteState = state;
        state->state = STATE_SEND_WRITE_INIT;
    }

    for (;;) {
        switch (state->state) {

            case STATE_SEND_WRITE_INIT:
                WLOG(WS_LOG_SFTP, "SFTP SEND_WRITE STATE: INIT");
                state->sentSz = 0;
                state->sentSzSave = 0;
                if (wolfSSH_SFTP_buffer_create(ssh, &state->buffer,
                        handleSz + WOLFSSH_SFTP_HEADER + UINT32_SZ * 4) !=
                        WS_SUCCESS) {
                    ssh->error = WS_MEMORY_E;
                    return WS_FATAL_ERROR;
                }

                ret = SFTP_SetHeader(ssh, ssh->reqId, WOLFSSH_FTP_WRITE,
                        handleSz + UINT32_SZ * 4 + inSz, state->buffer.data);
                if (ret != WS_SUCCESS) {
                    state->state = STATE_SEND_WRITE_CLEANUP;
                    continue;
                }

                wolfSSH_SFTP_buffer_seek(&state->buffer, 0,
                        WOLFSSH_SFTP_HEADER);
                wolfSSH_SFTP_buffer_c32toa(&state->buffer, handleSz);
                WMEMCPY(wolfSSH_SFTP_buffer_data(&state->buffer) +
                    wolfSSH_SFTP_buffer_idx(&state->buffer),
                    (byte*)handle, handleSz);
                wolfSSH_SFTP_buffer_seek(&state->buffer,
                    wolfSSH_SFTP_buffer_idx(&state->buffer), handleSz);

                /* offset to start writing at */
                wolfSSH_SFTP_buffer_c32toa(&state->buffer, ofst[1]);
                wolfSSH_SFTP_buffer_c32toa(&state->buffer, ofst[0]);

                /* buffer.data to be written */
                wolfSSH_SFTP_buffer_c32toa(&state->buffer, inSz);
                ret = wolfSSH_SFTP_buffer_set_size(&state->buffer,
                        wolfSSH_SFTP_buffer_idx(&state->buffer));
                if (ret != WS_SUCCESS) {
                    state->state = STATE_SEND_WRITE_CLEANUP;
                    continue;
                }
                wolfSSH_SFTP_buffer_rewind(&state->buffer);

                state->state = STATE_SEND_WRITE_SEND_HEADER;
                FALL_THROUGH;

            case STATE_SEND_WRITE_SEND_HEADER:
                WLOG(WS_LOG_SFTP, "SFTP SEND_WRITE STATE: SEND_HEADER");
                /* send header and type specific data */
                ret = wolfSSH_SFTP_buffer_send(ssh, &state->buffer);
                if (ret < 0) {
                    if (NoticeError(ssh)) {
                        return WS_FATAL_ERROR;
                    }
                    state->state = STATE_SEND_WRITE_CLEANUP;
                    continue;
                }
                /* keep state and buffer until the header is fully flushed so
                 * the body is not interleaved into a half-written header */
                if (wolfSSH_SFTP_buffer_send_finish(ssh, &state->buffer)
                        != WS_SUCCESS) {
                    return WS_FATAL_ERROR;
                }
                state->state = STATE_SEND_WRITE_SEND_BODY;
                FALL_THROUGH;

            case STATE_SEND_WRITE_SEND_BODY:
                WLOG(WS_LOG_SFTP, "SFTP SEND_WRITE STATE: SEND_BODY");
                state->sentSz = wolfSSH_stream_send(ssh, in, inSz);
                if (state->sentSz <= 0) {
                    ret = WS_FATAL_ERROR;
                    if (NoticeError(ssh)) {
                        ret = wolfSSH_worker(ssh,NULL);
                        continue;
                    }

                    /* if it was not a notice error then clean up the state and
                     * exit out */
                    state->state = STATE_SEND_WRITE_CLEANUP;
                    continue;
                }

                state->sentSzSave += state->sentSz;
                if (inSz > (word32)state->sentSz) {
                    in += state->sentSz;
                    inSz -= state->sentSz;
                    continue;
                }

                wolfSSH_SFTP_buffer_free(ssh, &state->buffer);
                state->state = STATE_SEND_WRITE_GET_HEADER;
                FALL_THROUGH;

            case STATE_SEND_WRITE_GET_HEADER:
                WLOG(WS_LOG_SFTP, "SFTP SEND_WRITE STATE: GET_HEADER");
                /* Get response */
                state->maxSz = SFTP_GetHeader(ssh, &state->reqId, &type,
                        &state->buffer, WOLFSSH_MAX_SFTP_PACKET);
                if (state->maxSz <= 0) {
                    if (NoticeError(ssh)) {
                        return WS_FATAL_ERROR;
                    }
                    if (ssh->error == WS_SUCCESS) {
                        ssh->error = WS_SFTP_BAD_HEADER;
                    }
                    ret = WS_FATAL_ERROR;
                    state->state = STATE_SEND_WRITE_CLEANUP;
                    continue;
                }

                if (SFTP_CheckReqId(ssh, state->reqId) != WS_SUCCESS) {
                    ret = WS_FATAL_ERROR;
                    state->state = STATE_SEND_WRITE_CLEANUP;
                    continue;
                }

                if (type != WOLFSSH_FTP_STATUS) {
                    WLOG(WS_LOG_SFTP, "Unexpected packet type");
                    ret = WS_FATAL_ERROR;
                    ssh->error = WS_SFTP_BAD_REQ_TYPE;
                    state->state = STATE_SEND_WRITE_CLEANUP;
                    continue;
                }

                if (wolfSSH_SFTP_buffer_create(ssh, &state->buffer,
                            state->maxSz) != WS_SUCCESS) {
                    ssh->error = WS_MEMORY_E;
                    ret = WS_FATAL_ERROR;
                    state->state = STATE_SEND_WRITE_CLEANUP;
                    continue;
                }
                state->state = STATE_SEND_WRITE_READ_STATUS;
                FALL_THROUGH;

            case STATE_SEND_WRITE_READ_STATUS:
                WLOG(WS_LOG_SFTP, "SFTP SEND_WRITE STATE: READ_STATUS");
                ret = wolfSSH_SFTP_buffer_read(ssh, &state->buffer,
                        state->maxSz);
                if (ret <= 0) {
                    if (ssh->error == WS_WANT_READ ||
                            ssh->error == WS_WANT_WRITE) {
                        return WS_FATAL_ERROR;
                    }
                    state->state = STATE_SEND_WRITE_CLEANUP;
                    continue;
                }
                wolfSSH_SFTP_buffer_rewind(&state->buffer);
                state->state = STATE_SEND_WRITE_DO_STATUS;
                FALL_THROUGH;

            case STATE_SEND_WRITE_DO_STATUS:
                WLOG(WS_LOG_SFTP, "SFTP SEND_WRITE STATE: DO_STATUS");
                status = wolfSSH_SFTP_DoStatus(ssh,
                        state->reqId, &state->buffer);
                if (status < 0) {
                    ret = WS_FATAL_ERROR;
                }
                else if (status != WOLFSSH_FTP_OK) {
                    /* @TODO better error value description i.e permissions */
                    ret = WS_SFTP_STATUS_NOT_OK;
                }
                if (ret >= WS_SUCCESS)
                    ret = state->sentSzSave;
                state->state = STATE_SEND_WRITE_CLEANUP;
                FALL_THROUGH;

            case STATE_SEND_WRITE_CLEANUP:
                WLOG(WS_LOG_SFTP, "SFTP SEND_WRITE STATE: CLEANUP");
                if (ssh->sendWriteState != NULL) {
                    wolfSSH_SFTP_buffer_free(ssh, &state->buffer);
                    WFREE(ssh->sendWriteState,
                          ssh->ctx->heap, DYNTYPE_SFTP_STATE);
                    ssh->sendWriteState = NULL;
                }
                return ret;

            default:
                WLOG(WS_LOG_SFTP, "Bad SFTP Send Write Packet state, "
                                   "program error");
                ssh->error = WS_INPUT_CASE_E;
                return WS_FATAL_ERROR;
        }
    }
}


/* Reads data from file and places it in "out" buffer
 *
 * handle   file handle given by sftp server
 * handleSz size of handle
 * ofst     offset to start reading at. 2 word32 array with value at ofst[0]
 *          being the lower and ofst[1] being the upper.
 * out      buffer to hold resulting data read
 * outSz    size of "out" buffer
 *
 * returns the number of bytes read on success
 */
int wolfSSH_SFTP_SendReadPacket(WOLFSSH* ssh, byte* handle, word32 handleSz,
        const word32* ofst, byte* out, word32 outSz)
{
    WS_SFTP_SEND_READ_STATE* state = NULL;
    int ret = WS_SUCCESS;
    word32 sz;
    word32 maxSz;

    WLOG(WS_LOG_SFTP, "Entering wolfSSH_SFTP_SendReadPacket()");
    if (ssh == NULL || handle == NULL || out == NULL)
        return WS_BAD_ARGUMENT;

    state = ssh->sendReadState;
    if (state == NULL) {
        state = (WS_SFTP_SEND_READ_STATE*)WMALLOC(
                    sizeof(WS_SFTP_SEND_READ_STATE),
                    ssh->ctx->heap, DYNTYPE_SFTP_STATE);
        if (state == NULL) {
            ssh->error = WS_MEMORY_E;
            return WS_FATAL_ERROR;
        }
        WMEMSET(state, 0, sizeof(WS_SFTP_SEND_READ_STATE));
        ssh->sendReadState = state;
        state->state = STATE_SEND_READ_INIT;
    }

    for (;;) {
        switch (state->state) {

            case STATE_SEND_READ_INIT:
                WLOG(WS_LOG_SFTP, "SFTP SEND_READ STATE: INIT");
                if (wolfSSH_SFTP_buffer_create(ssh, &state->buffer,
                    handleSz + WOLFSSH_SFTP_HEADER + UINT32_SZ * 4) !=
                        WS_SUCCESS) {
                    ssh->error = WS_MEMORY_E;
                    return WS_FATAL_ERROR;
                }

                ret = SFTP_SetHeader(ssh, ssh->reqId, WOLFSSH_FTP_READ,
                            handleSz + UINT32_SZ * 4,
                            wolfSSH_SFTP_buffer_data(&state->buffer));
                if (ret != WS_SUCCESS) {
                    state->state = STATE_SEND_READ_CLEANUP;
                    continue;
                }

                wolfSSH_SFTP_buffer_seek(&state->buffer, 0,
                        WOLFSSH_SFTP_HEADER);
                wolfSSH_SFTP_buffer_c32toa(&state->buffer, handleSz);
                WMEMCPY(wolfSSH_SFTP_buffer_data(&state->buffer) +
                    wolfSSH_SFTP_buffer_idx(&state->buffer),
                    (byte*)handle, handleSz);
                wolfSSH_SFTP_buffer_seek(&state->buffer,
                    wolfSSH_SFTP_buffer_idx(&state->buffer), handleSz);

                /* offset to start reading from */
                wolfSSH_SFTP_buffer_c32toa(&state->buffer, ofst[1]);
                wolfSSH_SFTP_buffer_c32toa(&state->buffer, ofst[0]);

                /* max length to read */
                wolfSSH_SFTP_buffer_c32toa(&state->buffer, outSz);
                ret = wolfSSH_SFTP_buffer_set_size(&state->buffer,
                        wolfSSH_SFTP_buffer_idx(&state->buffer));
                if (ret != WS_SUCCESS) {
                    state->state = STATE_SEND_READ_CLEANUP;
                    continue;
                }
                wolfSSH_SFTP_buffer_rewind(&state->buffer);

                state->state = STATE_SEND_READ_SEND_REQ;

                FALL_THROUGH;

            case STATE_SEND_READ_SEND_REQ:
                WLOG(WS_LOG_SFTP, "SFTP SEND_READ STATE: SEND_REQ");
                /* send header and type specific data */
                ret = wolfSSH_SFTP_buffer_send(ssh, &state->buffer);
                if (ret < 0) {
                    if (NoticeError(ssh)) {
                        return WS_FATAL_ERROR;
                    }
                    state->state = STATE_SEND_READ_CLEANUP;
                    continue;
                }
                /* resume if the request is only partially sent or still queued
                 * in the SSH output buffer */
                if (wolfSSH_SFTP_buffer_send_finish(ssh, &state->buffer)
                        != WS_SUCCESS) {
                    return WS_FATAL_ERROR;
                }
                wolfSSH_SFTP_buffer_free(ssh, &state->buffer);
                state->state = STATE_SEND_READ_GET_HEADER;
                FALL_THROUGH;

            case STATE_SEND_READ_GET_HEADER:
                WLOG(WS_LOG_SFTP, "SFTP SEND_READ STATE: GET_HEADER");
                /* A DATA reply holds up to outSz bytes as a string, which can
                 * need more room than WOLFSSH_MAX_SFTP_PACKET. The type is not
                 * known yet, so the bound covers any reply. */
                maxSz = WOLFSSH_MAX_SFTP_PACKET;
                if (outSz > maxSz - UINT32_SZ) {
                    maxSz = outSz + UINT32_SZ;
                    if (maxSz < outSz)
                        maxSz = outSz;
                }
                /* Get response */
                if ((ret = SFTP_GetHeader(ssh, &state->reqId, &state->type,
                                &state->buffer, maxSz)) <= 0) {
                    if (NoticeError(ssh)) {
                        return WS_FATAL_ERROR;
                    }
                    state->state = STATE_SEND_READ_CLEANUP;
                    continue;
                }
                ret = wolfSSH_SFTP_buffer_create(ssh, &state->buffer, ret);
                if (ret != WS_SUCCESS) {
                    state->state = STATE_SEND_READ_CLEANUP;
                    continue;
                }
                state->state = STATE_SEND_READ_CHECK_REQ_ID;
                FALL_THROUGH;

            case STATE_SEND_READ_CHECK_REQ_ID:
                WLOG(WS_LOG_SFTP, "SFTP SEND_READ STATE: CHECK_REQ_ID");
                if (SFTP_CheckReqId(ssh, state->reqId) != WS_SUCCESS) {
                    ret = WS_FATAL_ERROR;
                    state->state = STATE_SEND_READ_CLEANUP;
                    continue;
                }

                if (state->type == WOLFSSH_FTP_DATA)
                    state->state = STATE_SEND_READ_FTP_DATA;
                else if (state->type == WOLFSSH_FTP_STATUS)
                    state->state = STATE_SEND_READ_FTP_STATUS;
                else {
                    WLOG(WS_LOG_SFTP, "Unexpected packet type");
                    ret = WS_FATAL_ERROR;
                    state->state = STATE_SEND_READ_CLEANUP;
                }
                continue;

            case STATE_SEND_READ_FTP_DATA:
                WLOG(WS_LOG_SFTP, "SFTP SEND_READ STATE: FTP_DATA");
                /* Trim the buffer holding the header's payload down to the
                 * string length, which can arrive split over several reads. */
                ret = wolfSSH_SFTP_buffer_set_size(&state->buffer, UINT32_SZ);
                if (ret != WS_SUCCESS) {
                    ssh->error = WS_BUFFER_E;
                    state->state = STATE_SEND_READ_CLEANUP;
                    continue;
                }

                ret = wolfSSH_SFTP_buffer_read(ssh, &state->buffer, UINT32_SZ);
                if (ret < 0) {
                    if (NoticeError(ssh)) {
                        return WS_FATAL_ERROR;
                    }
                    state->state = STATE_SEND_READ_CLEANUP;
                    continue;
                }

                /* get size of the data string */
                wolfSSH_SFTP_buffer_rewind(&state->buffer);
                ret = wolfSSH_SFTP_buffer_ato32(&state->buffer, &sz);
                if (ret != WS_SUCCESS) {
                    ssh->error = WS_BUFFER_E;
                    state->state = STATE_SEND_READ_CLEANUP;
                    continue;
                }
                if (sz > outSz) {
                    WLOG(WS_LOG_SFTP, "Server sent more data then expected");
                    ssh->error = WS_RECV_OVERFLOW_E;
                    ret = WS_FATAL_ERROR;
                    state->state = STATE_SEND_READ_CLEANUP;
                    continue;
                }

                ret = wolfSSH_SFTP_buffer_create(ssh, &state->buffer, sz);
                if (ret != WS_SUCCESS) {
                    ssh->error = WS_MEMORY_E;
                    state->state = STATE_SEND_READ_CLEANUP;
                    continue;
                }

                state->state = STATE_SEND_READ_REMAINDER;
                FALL_THROUGH;

            case STATE_SEND_READ_REMAINDER:
                WLOG(WS_LOG_SFTP, "SFTP SEND_READ STATE: READ_REMAINDER");
                do {
                    ret = wolfSSH_stream_read(ssh,
                            out + state->recvSz,
                            wolfSSH_SFTP_buffer_size(&state->buffer));
                    if (ret < 0) {
                        if (NoticeError(ssh)) {
                            return WS_FATAL_ERROR;
                        }
                        WLOG(WS_LOG_SFTP, "Error reading remainder of data");
                        state->state = STATE_SEND_READ_CLEANUP;
                        break;
                    }

                    /* A count over the request wraps to a growth, which
                     * set_size refuses. */
                    if (wolfSSH_SFTP_buffer_set_size(&state->buffer,
                                wolfSSH_SFTP_buffer_size(&state->buffer)
                                - (word32)ret) != WS_SUCCESS) {
                        WLOG(WS_LOG_SFTP, "Read more data than requested");
                        ssh->error = WS_BUFFER_E;
                        ret = WS_FATAL_ERROR;
                        state->state = STATE_SEND_READ_CLEANUP;
                        break;
                    }
                    state->recvSz += ret;
                } while (wolfSSH_SFTP_buffer_size(&state->buffer) != 0);

                if (ret < 0) {
                    /* error state was hit in earlier loop, continue on to
                     * cleanup */
                    continue;
                }
                ret = state->recvSz;

                state->state = STATE_SEND_READ_CLEANUP;
                continue;

            case STATE_SEND_READ_FTP_STATUS:
                WLOG(WS_LOG_SFTP, "SFTP SEND_READ STATE: READ_FTP_STATUS");
                {
                    if (wolfSSH_SFTP_buffer_create(ssh, &state->buffer,
                                wolfSSH_SFTP_buffer_size(&state->buffer))
                            != 0) {
                        ret = WS_MEMORY_E;
                        state->state = STATE_SEND_READ_CLEANUP;
                        continue;
                    }

                    ret = wolfSSH_SFTP_buffer_read(ssh, &state->buffer,
                            wolfSSH_SFTP_buffer_size(&state->buffer));
                    if (ret < 0) {
                        if (NoticeError(ssh)) {
                            return WS_FATAL_ERROR;
                        }
                        state->state = STATE_SEND_READ_CLEANUP;
                        continue;
                    }
                    wolfSSH_SFTP_buffer_rewind(&state->buffer);
                    ret = wolfSSH_SFTP_DoStatus(ssh,
                            state->reqId, &state->buffer);
                    wolfSSH_SFTP_buffer_free(ssh, &state->buffer);
                    if (ret == WOLFSSH_FTP_OK || ret == WOLFSSH_FTP_EOF) {
                        WLOG(WS_LOG_SFTP, "OK or EOF found");
                        ret = 0; /* nothing was read */
                    }
                    else {
                        ret = WS_FATAL_ERROR;
                    }
                }
                state->state = STATE_SEND_READ_CLEANUP;
                FALL_THROUGH;

            case STATE_SEND_READ_CLEANUP:
                WLOG(WS_LOG_SFTP, "SFTP SEND_READ STATE: CLEANUP");
                if (ssh->sendReadState != NULL) {
                    wolfSSH_SFTP_buffer_free(ssh, &state->buffer);
                    WFREE(ssh->sendReadState,
                          ssh->ctx->heap, DYNTYPE_SFTP_STATE);
                    ssh->sendReadState = NULL;
                }
                return ret;

            default:
                WLOG(WS_LOG_SFTP, "Bad SFTP Send Read Packet state, "
                                   "program error");
                ssh->error = WS_INPUT_CASE_E;
                return WS_FATAL_ERROR;
        }
    }
}


/* Sends packet to make a directory
 *
 * dir NULL terminated string with the name of the new directory to create
 * atr attributes of the new directory
 *
 * returns WS_SUCCESS on success
 */
int wolfSSH_SFTP_MKDIR(WOLFSSH* ssh, char* dir, WS_SFTP_FILEATRB* atr)
{
    struct WS_SFTP_MKDIR_STATE* state;
    WS_SFTP_FILEATRB defAtr;
    int   ret;
    byte type;

    WLOG(WS_LOG_SFTP, "Sending WOLFSSH_FTP_MKDIR");
    if (ssh == NULL || dir == NULL) {
        return WS_BAD_ARGUMENT;
    }

    state = ssh->mkdirState;
    if (state == NULL) {
        state = (WS_SFTP_MKDIR_STATE*)WMALLOC(sizeof(WS_SFTP_MKDIR_STATE),
                    ssh->ctx->heap, DYNTYPE_SFTP_STATE);
        if (state == NULL) {
            ssh->error = WS_MEMORY_E;
            return WS_FATAL_ERROR;
        }
        WMEMSET(state, 0, sizeof(WS_SFTP_MKDIR_STATE));
        ssh->mkdirState = state;
        state->state = STATE_MKDIR_SEND;
    }

    switch (state->state) {
        case STATE_MKDIR_SEND:
            if (wolfSSH_SFTP_buffer_size(&state->buffer) == 0) {
                /* packet not created yet */
                int sz = (int)WSTRLEN(dir);
                int atrSz;

                if (atr == NULL) {
                    WMEMSET(&defAtr, 0, sizeof(defAtr));
                    defAtr.flags = WOLFSSH_FILEATRB_PERM;
                    defAtr.per = 0777;
                    atr = &defAtr;
                }
                atrSz = SFTP_AttributesSz(ssh, atr);

                if (wolfSSH_SFTP_buffer_create(ssh, &state->buffer, sz +
                            WOLFSSH_SFTP_HEADER + UINT32_SZ + atrSz) != 0) {
                    return WS_MEMORY_E;
                }

                if (SFTP_SetHeader(ssh, ssh->reqId, WOLFSSH_FTP_MKDIR,
                    sz + UINT32_SZ + atrSz,
                    wolfSSH_SFTP_buffer_data(&state->buffer)) != WS_SUCCESS) {
                    return WS_FATAL_ERROR;
                }

                wolfSSH_SFTP_buffer_seek(&state->buffer, 0,
                        WOLFSSH_SFTP_HEADER);
                wolfSSH_SFTP_buffer_c32toa(&state->buffer, sz);
                WMEMCPY(wolfSSH_SFTP_buffer_data(&state->buffer) +
                    wolfSSH_SFTP_buffer_idx(&state->buffer),
                    (byte*)dir, sz);
                wolfSSH_SFTP_buffer_seek(&state->buffer,
                    wolfSSH_SFTP_buffer_idx(&state->buffer), sz);

                SFTP_SetAttributes(ssh,
                    wolfSSH_SFTP_buffer_data(&state->buffer) +
                    wolfSSH_SFTP_buffer_idx(&state->buffer), atrSz, atr);
                wolfSSH_SFTP_buffer_seek(&state->buffer,
                    wolfSSH_SFTP_buffer_idx(&state->buffer), atrSz);

                ret = wolfSSH_SFTP_buffer_set_size(&state->buffer,
                        wolfSSH_SFTP_buffer_idx(&state->buffer));
                if (ret != WS_SUCCESS) {
                    wolfSSH_SFTP_ClearState(ssh, STATE_ID_MKDIR);
                    return ret;
                }
                wolfSSH_SFTP_buffer_rewind(&state->buffer);
            }

            /* send header and type specific data */
            ret = wolfSSH_SFTP_buffer_send(ssh, &state->buffer);
            if (ret < 0) {
                if (!NoticeError(ssh)) {
                    wolfSSH_SFTP_ClearState(ssh, STATE_ID_MKDIR);
                }
                return ret;
            }

            /* resume if the request is only partially sent or still queued
             * in the SSH output buffer */
            if (wolfSSH_SFTP_buffer_send_finish(ssh, &state->buffer)
                    != WS_SUCCESS) {
                return WS_FATAL_ERROR;
            }

            /* free data pointer to reuse it later */
            wolfSSH_SFTP_buffer_free(ssh, &state->buffer);
            state->state = STATE_MKDIR_GET;
            FALL_THROUGH;

        case STATE_MKDIR_GET:
            /* Get response */
            if ((ret = SFTP_GetHeader(ssh, &state->reqId, &type,
                            &state->buffer, WOLFSSH_MAX_SFTP_PACKET)) <= 0) {
                if (!NoticeError(ssh)) {
                    wolfSSH_SFTP_ClearState(ssh, STATE_ID_MKDIR);
                }
                return WS_FATAL_ERROR;
            }

            if (type != WOLFSSH_FTP_STATUS) {
                WLOG(WS_LOG_SFTP, "Unexpected packet type received");
                wolfSSH_SFTP_ClearState(ssh, STATE_ID_MKDIR);
                return WS_FATAL_ERROR;
            }

            if (SFTP_CheckReqId(ssh, state->reqId) != WS_SUCCESS) {
                wolfSSH_SFTP_ClearState(ssh, STATE_ID_MKDIR);
                return WS_FATAL_ERROR;
            }

            if (wolfSSH_SFTP_buffer_create(ssh, &state->buffer, ret) != 0) {
                wolfSSH_SFTP_ClearState(ssh, STATE_ID_MKDIR);
                return WS_FATAL_ERROR;
            }
            state->state = STATE_MKDIR_STATUS;
            FALL_THROUGH;

        case STATE_MKDIR_STATUS:
            ret = wolfSSH_SFTP_buffer_read(ssh, &state->buffer,
                    wolfSSH_SFTP_buffer_size(&state->buffer));
            if (ret < 0) {
                if (!NoticeError(ssh)) {
                   wolfSSH_SFTP_ClearState(ssh, STATE_ID_MKDIR);
                }
                return WS_FATAL_ERROR;
            }

            wolfSSH_SFTP_buffer_rewind(&state->buffer);
            ret = wolfSSH_SFTP_DoStatus(ssh, state->reqId, &state->buffer);
            wolfSSH_SFTP_ClearState(ssh, STATE_ID_MKDIR);
            if (ret != WOLFSSH_FTP_OK) {
                if (ret == WOLFSSH_FTP_PERMISSION) {
                    return WS_PERMISSIONS;
                }
                return WS_FATAL_ERROR;
            }
            return WS_SUCCESS;

        default:
            WLOG(WS_LOG_SFTP, "Unkinwon SFTP MKDIR state");
            return WS_FATAL_ERROR;
    }
}


/* Reads an open handle and returns a name list on success
 *
 * handle   the directory handle to read
 * handleSz size of handle passed in
 *
 * returns a pointer to linked name list on success and NULL on failure
 */
WS_SFTPNAME* wolfSSH_SFTP_ReadDir(WOLFSSH* ssh, byte* handle,
        word32 handleSz)
{
    int ret;
    struct WS_SFTP_READDIR_STATE* state = NULL;
    WS_SFTPNAME* name = NULL;

    WLOG(WS_LOG_SFTP, "Sending WOLFSSH_FTP_READDIR");
    if (ssh == NULL || handle == NULL) {
        WLOG(WS_LOG_SFTP, "Bad argument passed in");
        return NULL;
    }

    state = ssh->readDirState;
    if (state == NULL) {
        state = (WS_SFTP_READDIR_STATE*)WMALLOC(sizeof(WS_SFTP_READDIR_STATE),
                ssh->ctx->heap, DYNTYPE_SFTP_STATE);
        if (state == NULL) {
            ssh->error = WS_MEMORY_E;
            return NULL;
        }
        WMEMSET(state, 0, sizeof(WS_SFTP_READDIR_STATE));
        ssh->readDirState = state;
        state->state = STATE_READDIR_SEND;
    }

    switch (state->state) {
        case STATE_READDIR_SEND:
            ret = SendPacketType(ssh, WOLFSSH_FTP_READDIR, handle, handleSz);
            if (ret != WS_SUCCESS) {
                return NULL;
            }
            state->state = STATE_READDIR_NAME;
            FALL_THROUGH;

        case STATE_READDIR_NAME:
            name = wolfSSH_SFTP_DoName(ssh);
            if (name == NULL) {
                if (!NoticeError(ssh)) {
                    wolfSSH_SFTP_ClearState(ssh, STATE_ID_READDIR);
                }
                return NULL;
            }
            wolfSSH_SFTP_ClearState(ssh, STATE_ID_READDIR);
            return name;
    }

    return NULL;
}


/* Sends close dir command on a handle
 *
 * handle   the directory handle to read
 * handleSz size of handle passed in
 *
 * returns WS_SUCCESS on success
 */
int wolfSSH_SFTP_Close(WOLFSSH* ssh, byte* handle, word32 handleSz)
{
    WS_SFTP_CLOSE_STATE* state;
    int    ret = WS_SUCCESS;
    byte   type = 0;

    WLOG(WS_LOG_SFTP, "Sending WOLFSSH_FTP_CLOSE");
    if (ssh == NULL || handle == NULL)
        return WS_BAD_ARGUMENT;

    state = ssh->closeState;
    if (state == NULL) {
        state = (WS_SFTP_CLOSE_STATE*)WMALLOC(sizeof(WS_SFTP_CLOSE_STATE),
                ssh->ctx->heap, DYNTYPE_SFTP_STATE);
        if (state == NULL) {
            ssh->error = WS_MEMORY_E;
            return WS_FATAL_ERROR;
        }
        WMEMSET(state, 0, sizeof(WS_SFTP_CLOSE_STATE));
        ssh->closeState = state;
        state->state = STATE_CLOSE_INIT;
    }

    for (;;) {
        switch (state->state) {
            case STATE_CLOSE_INIT:
                WLOG(WS_LOG_SFTP, "SFTP CLOSE STATE: INIT");
                state->state = STATE_CLOSE_SEND;
                FALL_THROUGH;

            case STATE_CLOSE_SEND:
                WLOG(WS_LOG_SFTP, "SFTP CLOSE STATE: SEND");
                ret = SendPacketType(ssh, WOLFSSH_FTP_CLOSE, handle, handleSz);
                if (ret != WS_SUCCESS && NoticeError(ssh)) {
                    return WS_FATAL_ERROR;
                }

                if (ret != WS_SUCCESS) {
                    state->state = STATE_CLOSE_CLEANUP;
                    continue;
                }
                state->state = STATE_CLOSE_GET_HEADER;
                FALL_THROUGH;

            case STATE_CLOSE_GET_HEADER:
                WLOG(WS_LOG_SFTP, "SFTP CLOSE STATE: GET_HEADER");
                ret = SFTP_GetHeader(ssh, &state->reqId, &type, &state->buffer,
                        WOLFSSH_MAX_SFTP_PACKET);
                if (ret <= 0 && NoticeError(ssh)) {
                    return WS_FATAL_ERROR;
                }

                if (type != WOLFSSH_FTP_STATUS || ret <= 0) {
                    WLOG(WS_LOG_SFTP, "Unexpected packet type");
                    ret = WS_FATAL_ERROR;
                    state->state = STATE_CLOSE_CLEANUP;
                    continue;
                }

                if (SFTP_CheckReqId(ssh, state->reqId) != WS_SUCCESS) {
                    ret = WS_FATAL_ERROR;
                    state->state = STATE_CLOSE_CLEANUP;
                    continue;
                }

                if (wolfSSH_SFTP_buffer_create(ssh, &state->buffer, ret) != 0) {
                    ret = WS_MEMORY_E;
                    state->state = STATE_CLOSE_CLEANUP;
                    continue;
                }
                state->state = STATE_CLOSE_DO_STATUS;
                FALL_THROUGH;

            case STATE_CLOSE_DO_STATUS:
                WLOG(WS_LOG_SFTP, "SFTP CLOSE STATE: DO_STATUS");
                ret = wolfSSH_SFTP_buffer_read(ssh, &state->buffer,
                        wolfSSH_SFTP_buffer_size(&state->buffer));
                if (ret < 0) {
                    if (!NoticeError(ssh)) {
                        wolfSSH_SFTP_buffer_free(ssh, &state->buffer);
                    }
                    return WS_FATAL_ERROR;
                }
                wolfSSH_SFTP_buffer_rewind(&state->buffer);
                ret = wolfSSH_SFTP_DoStatus(ssh, state->reqId, &state->buffer);
                wolfSSH_SFTP_buffer_free(ssh, &state->buffer);
                if (ret == WOLFSSH_FTP_OK)
                    ret = WS_SUCCESS;
                else
                    ret = WS_FATAL_ERROR;
                state->state = STATE_CLOSE_CLEANUP;
                FALL_THROUGH;

            case STATE_CLOSE_CLEANUP:
                WLOG(WS_LOG_SFTP, "SFTP CLOSE STATE: CLEANUP");
                if (ssh->closeState != NULL) {
                    wolfSSH_SFTP_buffer_free(ssh, &state->buffer);
                    WFREE(ssh->closeState, ssh->ctx->heap, DYNTYPE_SFTP_STATE);
                    ssh->closeState = NULL;
                }
                return ret;

            default:
                WLOG(WS_LOG_SFTP, "Bad SFTP Close state, program error");
                return WS_INPUT_CASE_E;
        }
    }
}


/* Canonicalize path into out, which must be at least WOLFSSH_MAX_FILENAME
 * bytes.  Both paths are stored canonical so the confinement check stays a
 * plain prefix compare.  A relative path is resolved against the working
 * directory; canonicalizing e.g. "." lexically would collapse it to "/" and
 * leave confinement effectively disabled.
 *
 * returns WS_SUCCESS on success
 */
static int CanonicalizePath(WOLFSSH* ssh, const char* path,
        char* out, word32 outSz)
{
    int    ret = WS_SUCCESS;
    char   in[WOLFSSH_MAX_FILENAME];
    char   cwd[WOLFSSH_MAX_FILENAME];
#ifdef USE_WINDOWS_API
    DWORD  cwdLen;
#endif

    /* only the WGETCWD ports that take a filesystem handle use ssh */
    WOLFSSH_UNUSED(ssh);

    if (WSTRLEN(path) >= sizeof(in)) {
        return WS_BUFFER_E;
    }
    WSTRNCPY(in, path, sizeof(in));
    in[sizeof(in) - 1] = '\0';

    if (!WOLFSSH_SFTP_IS_DELIM(in[0]) &&
            !WOLFSSH_SFTP_IS_WINPATH((word32)WSTRLEN(in), in)) {
        /* relative: resolve against the canonicalized working directory */
#ifdef WOLFSSH_ZEPHYR
        WSTRNCPY(cwd, CONFIG_WOLFSSH_SFTP_DEFAULT_DIR, sizeof cwd);
#elif !defined(USE_WINDOWS_API)
        if (WGETCWD(ssh->fs, cwd, sizeof(cwd) - 1) == NULL) {
            ret = WS_INVALID_PATH_E;
        }
#else
        /* GetCurrentDirectoryA returns the chars written, or the size
         * needed (with the NUL) when the buffer is too small; treat zero or
         * an over-long result as failure so a truncated cwd is never used */
        cwdLen = GetCurrentDirectoryA(sizeof(cwd) - 1, cwd);
        if (cwdLen == 0 || cwdLen >= (DWORD)(sizeof(cwd) - 1)) {
            ret = WS_INVALID_PATH_E;
        }
#endif
        if (ret == WS_SUCCESS) {
            cwd[sizeof(cwd) - 1] = '\0';
            ret = wolfSSH_RealPath(NULL, cwd, out, outSz);
        }
        if (ret == WS_SUCCESS) {
            /* move the canonical cwd out of out, so out can take the
             * relative path resolved against it */
            if (WSTRLEN(out) >= sizeof(cwd)) {
                ret = WS_BUFFER_E;
            }
            else {
                WSTRNCPY(cwd, out, sizeof(cwd));
                ret = wolfSSH_RealPath(cwd, in, out, outSz);
            }
        }
    }
    else {
        ret = wolfSSH_RealPath(NULL, in, out, outSz);
    }

    return ret;
}


/* Replaces the path at *dst with a copy of canon.
 *
 * Builds the replacement before swapping it in and freeing the old one, so a
 * failed allocation leaves the existing path intact rather than clearing it.
 * Repeated calls, e.g. wolfsshd setting "/" then the user's home dir, do not
 * leak.
 *
 * returns WS_SUCCESS on success
 */
static int StorePath(WOLFSSH* ssh, char** dst, const char* canon)
{
    word32 canonSz;
    char*  newPath;

    canonSz = (word32)WSTRLEN(canon) + 1;
    newPath = (char*)WMALLOC(canonSz, ssh->ctx->heap, DYNTYPE_STRING);
    if (newPath == NULL) {
        ssh->error = WS_MEMORY_E;
        return WS_FATAL_ERROR;
    }
    WSTRNCPY(newPath, canon, canonSz);
    if (*dst != NULL) {
        WFREE(*dst, ssh->ctx->heap, DYNTYPE_STRING);
    }
    *dst = newPath;

    return WS_SUCCESS;
}


/* Confines an SFTP session to a subtree, leaving the start path alone.
 * See wolfssh/wolfsftp.h for the contract. */
int wolfSSH_SFTP_SetConfinePath(WOLFSSH* ssh, const char* path)
{
    int  ret;
    char canon[WOLFSSH_MAX_FILENAME];

    if (ssh == NULL)
        return WS_BAD_ARGUMENT;
    if (path == NULL)
        return WS_SUCCESS;

    ret = CanonicalizePath(ssh, path, canon, sizeof(canon));
    if (ret == WS_SUCCESS) {
        ret = StorePath(ssh, &ssh->sftpConfinePath, canon);
    }
#ifdef WOLFSSH_NO_SFTP_CONFINE
    /* "/" confines nothing, so it is allowed. Any other root is still stored,
     * so a caller ignoring the error keeps the lexical jail. */
    if (ret == WS_SUCCESS && WSTRSPN(canon, "/\\") != WSTRLEN(canon)) {
        WLOG(WS_LOG_SFTP, "SFTP confinement unsupported, links not refused");
        ret = WS_NOT_COMPILED;
    }
#endif

    return ret;
}


/* Sets the directory an SFTP session starts in. Confinement is separate; see
 * wolfssh/wolfsftp.h for the contract. */
int wolfSSH_SFTP_SetDefaultPath(WOLFSSH* ssh, const char* path)
{
    int  ret;
    char canon[WOLFSSH_MAX_FILENAME];

    if (ssh == NULL)
        return WS_BAD_ARGUMENT;
    if (path == NULL)
        return WS_SUCCESS;

    ret = CanonicalizePath(ssh, path, canon, sizeof(canon));
    if (ret == WS_SUCCESS) {
        ret = StorePath(ssh, &ssh->sftpDefaultPath, canon);
    }

    return ret;
}


/* Gets the real path name from a directory
 *
 * dir NULL terminated string with path to get real path of
 *
 * returns a WS_SFTPNAME structure on success and NULL on failure
 */
WS_SFTPNAME* wolfSSH_SFTP_RealPath(WOLFSSH* ssh, char* dir)
{
    int sz;
    WS_SFTPNAME* ret = NULL;

    WLOG(WS_LOG_SFTP, "Sending WOLFSSH_FTP_REALPATH");
    if (ssh == NULL || dir == NULL) {
        WLOG(WS_LOG_SFTP, "Bad argument passed in");
        return NULL;
    }

    switch (ssh->realState) {
        case SFTP_REAL_SEND_PACKET:
            sz = (int)WSTRLEN(dir);
            if (SendPacketType(ssh, WOLFSSH_FTP_REALPATH, (byte*)dir, sz) !=
                WS_SUCCESS) {
                return NULL;
            }
            ssh->realState = SFTP_REAL_GET_PACKET;
            FALL_THROUGH;

        case SFTP_REAL_GET_PACKET:
            /* read name response from Real Path packet */
            ret = wolfSSH_SFTP_DoName(ssh);
            if (ret != NULL || (ret == NULL && !NoticeError(ssh))) {
                wolfSSH_SFTP_ClearState(ssh, STATE_ID_NAME);
                ssh->realState = SFTP_REAL_SEND_PACKET;
            }
            break;
    }

    return ret;
}


/* Send open directory packet, currently this function leaves handling response
 * to the caller
 *
 * dir      name of directory to read
 * dirSz    size of "dir" buffer
 *
 * returns WS_SUCCESS on success
 */
int wolfSSH_SFTP_OpenDir(WOLFSSH* ssh, byte* dir, word32 dirSz)
{
    WLOG(WS_LOG_SFTP, "Entering WOLFSSH_FTP_OPENDIR");
    if (ssh == NULL || dir == NULL) {
        return WS_BAD_ARGUMENT;
    }

    return SendPacketType(ssh, WOLFSSH_FTP_OPENDIR, dir, dirSz);
}


/* rename a file path
 *
 * old  null terminated old name
 * nw   null terminated resulting name after rename
 *
 * returns WS_SUCCESS on success
 */
int wolfSSH_SFTP_Rename(WOLFSSH* ssh, const char* old, const char* nw)
{
    WS_SFTP_RENAME_STATE* state;
    int ret = WS_SUCCESS, sz;
    byte type;

    WLOG(WS_LOG_SFTP, "Entering wolfSSH_SFTP_Rename");
    if (ssh == NULL || old == NULL || nw == NULL) {
        return WS_BAD_ARGUMENT;
    }

    if (ssh->error == WS_WANT_READ || ssh->error == WS_WANT_WRITE)
        ssh->error = WS_SUCCESS;

    state = ssh->renameState;
    if (state == NULL) {
        state = (WS_SFTP_RENAME_STATE*)WMALLOC(sizeof(WS_SFTP_RENAME_STATE),
                ssh->ctx->heap, DYNTYPE_SFTP_STATE);
        if (state == NULL) {
            ssh->error = WS_MEMORY_E;
            return WS_FATAL_ERROR;
        }
        WMEMSET(state, 0, sizeof(WS_SFTP_RENAME_STATE));
        ssh->renameState = state;
        state->state = STATE_RENAME_INIT;
    }

    for (;;) {
        switch (state->state) {

            case STATE_RENAME_INIT:
                WLOG(WS_LOG_SFTP, "SFTP RENAME STATE: INIT");
                FALL_THROUGH;

            case STATE_RENAME_GET_STAT:
                WLOG(WS_LOG_SFTP, "SFTP RENAME STATE: GET_STAT");
                /* check that file exists */
                ret = wolfSSH_SFTP_STAT(ssh, (char*)old, &state->atrb);
                if (ret != WS_SUCCESS) {
                    if (ssh->error == WS_WANT_READ ||
                            ssh->error == WS_WANT_WRITE) {
                        return WS_FATAL_ERROR;
                    }
                    WLOG(WS_LOG_SFTP, "Error finding file to rename");
                    state->state = STATE_RENAME_CLEANUP;
                    continue;
                }

                sz = (int)(WSTRLEN(old) + WSTRLEN(nw));
                if (wolfSSH_SFTP_buffer_create(ssh, &state->buffer,
                        sz + WOLFSSH_SFTP_HEADER + UINT32_SZ * 2) != 0) {
                    ssh->error = WS_MEMORY_E;
                    ret = WS_FATAL_ERROR;
                    state->state = STATE_RENAME_CLEANUP;
                    continue;
                }

                ret = SFTP_SetHeader(ssh, ssh->reqId, WOLFSSH_FTP_RENAME,
                            sz + UINT32_SZ * 2,
                            wolfSSH_SFTP_buffer_data(&state->buffer));
                if (ret != WS_SUCCESS) {
                    state->state = STATE_RENAME_CLEANUP;
                    continue;
                }

                /* add old name to the packet */
                wolfSSH_SFTP_buffer_seek(&state->buffer, 0,
                        WOLFSSH_SFTP_HEADER);
                wolfSSH_SFTP_buffer_c32toa(&state->buffer,
                        (word32)WSTRLEN(old));
                WMEMCPY(wolfSSH_SFTP_buffer_data(&state->buffer) +
                    wolfSSH_SFTP_buffer_idx(&state->buffer),
                    (byte*)old, WSTRLEN(old));
                wolfSSH_SFTP_buffer_seek(&state->buffer,
                    wolfSSH_SFTP_buffer_idx(&state->buffer),
                    (word32)WSTRLEN(old));

                /* add new name to the packet */
                wolfSSH_SFTP_buffer_c32toa(&state->buffer,
                        (word32)WSTRLEN(nw));
                WMEMCPY(wolfSSH_SFTP_buffer_data(&state->buffer) +
                    wolfSSH_SFTP_buffer_idx(&state->buffer),
                    (byte*)nw, WSTRLEN(nw));
                wolfSSH_SFTP_buffer_seek(&state->buffer,
                    wolfSSH_SFTP_buffer_idx(&state->buffer),
                    (word32)WSTRLEN(nw));

                /* reset size and rewind */
                ret = wolfSSH_SFTP_buffer_set_size(&state->buffer,
                        wolfSSH_SFTP_buffer_idx(&state->buffer));
                if (ret != WS_SUCCESS) {
                    state->state = STATE_RENAME_CLEANUP;
                    continue;
                }
                wolfSSH_SFTP_buffer_rewind(&state->buffer);

                state->state = STATE_RENAME_SEND;
                FALL_THROUGH;

            case STATE_RENAME_SEND:
                WLOG(WS_LOG_SFTP, "SFTP RENAME STATE: SEND");
                /* send header and type specific data */
                ret = wolfSSH_SFTP_buffer_send(ssh, &state->buffer);
                if (ret < 0) {
                    if (NoticeError(ssh)) {
                        return WS_FATAL_ERROR;
                    }
                    state->state = STATE_RENAME_CLEANUP;
                    continue;
                }
                /* resume if the request is only partially sent or still queued
                 * in the SSH output buffer */
                if (wolfSSH_SFTP_buffer_send_finish(ssh, &state->buffer)
                        != WS_SUCCESS) {
                    return WS_FATAL_ERROR;
                }
                wolfSSH_SFTP_buffer_free(ssh, &state->buffer);
                state->state = STATE_RENAME_GET_HEADER;
                FALL_THROUGH;

            case STATE_RENAME_GET_HEADER:
                WLOG(WS_LOG_SFTP, "SFTP RENAME STATE: GET_HEADER");
                /* Get response */
                ret = SFTP_GetHeader(ssh, &state->reqId,
                        &type, &state->buffer, WOLFSSH_MAX_SFTP_PACKET);
                if (ret <= 0) {
                    if (ssh->error == WS_WANT_READ ||
                            ssh->error == WS_WANT_WRITE) {
                        return WS_FATAL_ERROR;
                    }
                    state->state = STATE_RENAME_CLEANUP;
                    continue;
                }

                if (SFTP_CheckReqId(ssh, state->reqId) != WS_SUCCESS) {
                    ret = WS_FATAL_ERROR;
                    state->state = STATE_RENAME_CLEANUP;
                    continue;
                }

                if (type != WOLFSSH_FTP_STATUS) {
                    WLOG(WS_LOG_SFTP, "Unexpected packet type");
                    ret = WS_FATAL_ERROR;
                    ssh->error = WS_SFTP_BAD_REQ_TYPE;
                    state->state = STATE_RENAME_CLEANUP;
                    continue;
                }

                if (wolfSSH_SFTP_buffer_create(ssh, &state->buffer, ret) != 0) {
                    ssh->error = WS_MEMORY_E;
                    ret = WS_FATAL_ERROR;
                    state->state = STATE_RENAME_CLEANUP;
                    continue;
                }
                state->state = STATE_RENAME_READ_STATUS;
                FALL_THROUGH;

            case STATE_RENAME_READ_STATUS:
                WLOG(WS_LOG_SFTP, "SFTP RENAME STATE: READ_STATUS");
                ret = wolfSSH_SFTP_buffer_read(ssh, &state->buffer,
                        wolfSSH_SFTP_buffer_size(&state->buffer));
                if (ret <= 0) {
                    if (ssh->error == WS_WANT_READ ||
                            ssh->error == WS_WANT_WRITE) {
                        return WS_FATAL_ERROR;
                    }
                    state->state = STATE_RENAME_CLEANUP;
                    continue;
                }
                wolfSSH_SFTP_buffer_rewind(&state->buffer);
                state->state = STATE_RENAME_DO_STATUS;
                FALL_THROUGH;

            case STATE_RENAME_DO_STATUS:
                WLOG(WS_LOG_SFTP, "SFTP RENAME STATE: DO_STATUS");
                ret = wolfSSH_SFTP_DoStatus(ssh, state->reqId, &state->buffer);
                WLOG(WS_LOG_SFTP, "Status = %d", ret);
                if (ret < 0) {
                    ret = WS_FATAL_ERROR;
                }
                else if (ret == WOLFSSH_FTP_PERMISSION) {
                    ssh->error = WS_PERMISSIONS;
                    ret = WS_FATAL_ERROR;
                }
                else if (ret != WOLFSSH_FTP_OK) {
                    ret = WS_SFTP_STATUS_NOT_OK;
                }
                state->state = STATE_RENAME_CLEANUP;
                FALL_THROUGH;

            case STATE_RENAME_CLEANUP:
                WLOG(WS_LOG_SFTP, "SFTP RENAME STATE: CLEANUP");
                if (ssh->renameState != NULL) {
                    wolfSSH_SFTP_buffer_free(ssh, &state->buffer);
                    WFREE(ssh->renameState, ssh->ctx->heap, DYNTYPE_SFTP_STATE);
                    ssh->renameState = NULL;
                }
                return ret;

            default:
                WLOG(WS_LOG_SFTP, "Bad SFTP Rename state, program error");
                ssh->error = WS_INPUT_CASE_E;
                return WS_FATAL_ERROR;
        }
    }
}


/* removes a file
 *
 * f   file name to be removed
 * fSz size of file name
 *
 * returns WS_SUCCESS on success
 */
int wolfSSH_SFTP_Remove(WOLFSSH* ssh, char* f)
{
    struct WS_SFTP_RM_STATE* state;
    WS_SFTP_FILEATRB atrb;
    int    ret;
    byte   type;

    WLOG(WS_LOG_SFTP, "Sending WOLFSSH_FTP_REMOVE");
    if (ssh == NULL || f == NULL) {
        return WS_BAD_ARGUMENT;
    }

    if (ssh->error == WS_WANT_WRITE || ssh->error == WS_WANT_READ)
        ssh->error = WS_SUCCESS;

    state = ssh->rmState;
    if (state == NULL) {
        state = (WS_SFTP_RM_STATE*)WMALLOC(sizeof(WS_SFTP_RM_STATE),
                ssh->ctx->heap, DYNTYPE_SFTP_STATE);
        if (state == NULL) {
            ssh->error = WS_MEMORY_E;
            return WS_FATAL_ERROR;
        }
        WMEMSET(state, 0, sizeof(WS_SFTP_RM_STATE));
        ssh->rmState = state;
        state->state = STATE_RM_LSTAT;
    }

    switch (state->state) {
        case STATE_RM_LSTAT:
            /* check file is there to be removed */
            if ((ret = wolfSSH_SFTP_LSTAT(ssh, f, &atrb)) != WS_SUCCESS) {
                if (!NoticeError(ssh)) {
                    WLOG(WS_LOG_SFTP, "Error verifying file");
                    wolfSSH_SFTP_ClearState(ssh, STATE_ID_RM);
                }
                return ret;
            }
            state->state = STATE_RM_SEND;
            FALL_THROUGH;

        case STATE_RM_SEND:
            ret = SendPacketType(ssh, WOLFSSH_FTP_REMOVE, (byte*)f,
                    (word32)WSTRLEN(f));
            if (ret != WS_SUCCESS) {
                if (!NoticeError(ssh)) {
                    wolfSSH_SFTP_ClearState(ssh, STATE_ID_RM);
                }
                return ret;
            }
            state->state = STATE_RM_GET;
            FALL_THROUGH;

        case STATE_RM_GET:
            ret = SFTP_GetHeader(ssh, &state->reqId, &type, &state->buffer,
                    WOLFSSH_MAX_SFTP_PACKET);
            if (ret <= 0 || type != WOLFSSH_FTP_STATUS) {
                if (!NoticeError(ssh)) {
                    WLOG(WS_LOG_SFTP, "Unexpected packet type");
                    wolfSSH_SFTP_ClearState(ssh, STATE_ID_RM);
                }
                return WS_FATAL_ERROR;
            }

            if (SFTP_CheckReqId(ssh, state->reqId) != WS_SUCCESS) {
                wolfSSH_SFTP_ClearState(ssh, STATE_ID_RM);
                return WS_FATAL_ERROR;
            }

            if (wolfSSH_SFTP_buffer_create(ssh, &state->buffer, ret) != 0) {
                wolfSSH_SFTP_ClearState(ssh, STATE_ID_RM);
                return WS_FATAL_ERROR;
            }
            state->state = STATE_RM_DOSTATUS;
            FALL_THROUGH;

       case STATE_RM_DOSTATUS:
            ret = wolfSSH_SFTP_buffer_read(ssh, &state->buffer,
                    wolfSSH_SFTP_buffer_size(&state->buffer));
            if (ret < 0) {
                if (!NoticeError(ssh)) {
                    WLOG(WS_LOG_SFTP, "Unexpected packet type");
                    wolfSSH_SFTP_ClearState(ssh, STATE_ID_RM);
                }
                return WS_FATAL_ERROR;
            }

            wolfSSH_SFTP_buffer_rewind(&state->buffer);
            ret = wolfSSH_SFTP_DoStatus(ssh, state->reqId, &state->buffer);
            wolfSSH_SFTP_ClearState(ssh, STATE_ID_RM);
            if (ret == WOLFSSH_FTP_OK) {
                return WS_SUCCESS;
            }
            else {
                /* @TODO can return better error value i.e. permissions */
                return WS_FATAL_ERROR;
            }

        default:
            WLOG(WS_LOG_SFTP, "Unknown SFTP remove state");
    }

    return WS_FATAL_ERROR;
}


/* removes a directory
 *
 * dir   name of directory to remove
 *
 * returns WS_SUCCESS on success
 */
int wolfSSH_SFTP_RMDIR(WOLFSSH* ssh, char* dir)
{
    struct WS_SFTP_RMDIR_STATE* state = NULL;
    int    ret;
    byte   type;

    WLOG(WS_LOG_SFTP, "Sending WOLFSSH_FTP_RMDIR");
    if (ssh == NULL || dir == NULL) {
        return WS_BAD_ARGUMENT;
    }

    state = ssh->rmdirState;
    if (state == NULL) {
        state = (WS_SFTP_RMDIR_STATE*)WMALLOC(sizeof(WS_SFTP_RMDIR_STATE),
                    ssh->ctx->heap, DYNTYPE_SFTP_STATE);
        if (state == NULL) {
            ssh->error = WS_MEMORY_E;
            return WS_FATAL_ERROR;
        }
        WMEMSET(state, 0, sizeof(WS_SFTP_RMDIR_STATE));
        ssh->rmdirState = state;
        state->state = STATE_RMDIR_SEND;
    }

    switch (state->state) {
        case STATE_RMDIR_SEND:
            ret = SendPacketType(ssh, WOLFSSH_FTP_RMDIR, (byte*)dir,
                (word32)WSTRLEN(dir));
            if (ret != WS_SUCCESS) {
                if (!NoticeError(ssh)) {
                    wolfSSH_SFTP_ClearState(ssh, STATE_ID_RMDIR);
                }
                return ret;
            }
            state->state = STATE_RMDIR_GET;
            FALL_THROUGH;

        case STATE_RMDIR_GET:
            ret = SFTP_GetHeader(ssh, &state->reqId, &type, &state->buffer,
                    WOLFSSH_MAX_SFTP_PACKET);
            if (ret <= 0 || type != WOLFSSH_FTP_STATUS) {
                if (!NoticeError(ssh)) {
                    wolfSSH_SFTP_ClearState(ssh, STATE_ID_RMDIR);
                    WLOG(WS_LOG_SFTP, "Unexpected packet type");
                }
                return WS_FATAL_ERROR;
            }

            if (SFTP_CheckReqId(ssh, state->reqId) != WS_SUCCESS) {
                wolfSSH_SFTP_ClearState(ssh, STATE_ID_RMDIR);
                return WS_FATAL_ERROR;
            }
            if (wolfSSH_SFTP_buffer_create(ssh, &state->buffer, ret) != 0) {
                wolfSSH_SFTP_ClearState(ssh, STATE_ID_RMDIR);
                return WS_MEMORY_E;
            }
            state->state = STATE_RMDIR_STATUS;
            FALL_THROUGH;

        case STATE_RMDIR_STATUS:
            ret = wolfSSH_SFTP_buffer_read(ssh, &state->buffer,
                    wolfSSH_SFTP_buffer_size(&state->buffer));
            if (ret < 0) {
                if (!NoticeError(ssh))
                    wolfSSH_SFTP_ClearState(ssh, STATE_ID_RMDIR);
                return WS_FATAL_ERROR;
            }

            wolfSSH_SFTP_buffer_rewind(&state->buffer);
            ret = wolfSSH_SFTP_DoStatus(ssh, state->reqId, &state->buffer);
            wolfSSH_SFTP_ClearState(ssh, STATE_ID_RMDIR);
            if (ret == WOLFSSH_FTP_OK) {
                return WS_SUCCESS;
            }
            if (ret == WOLFSSH_FTP_PERMISSION) {
                ssh->error = WS_PERMISSIONS;
                return WS_PERMISSIONS;
            }
            ssh->error = ret < 0 ? ret : WS_SFTP_STATUS_NOT_OK;
            return WS_FATAL_ERROR;

        default:
            wolfSSH_SFTP_ClearState(ssh, STATE_ID_RMDIR);
            return WS_FATAL_ERROR;
    }
}


/* save an offset for later reget or reput command
 * frm and to should be null terminated strings
 *
 * frm      NULL terminated string holding the from name
 * to       NULL terminated string holding the to name
 * ofst     offset into file that should be saved. 2 word32 array with value at
 *          ofst[0] being the lower and ofst[1] being the upper.
 *
 * return WS_SUCCESS on success
 */
int wolfSSH_SFTP_SaveOfst(WOLFSSH* ssh, char* frm, char* to, const word32* ofst)
{
    int idx;
    SFTP_OFST* current;
    int frmSz, toSz;

    if (ssh == NULL || frm == NULL || to == NULL || ofst == NULL) {
        return WS_BAD_ARGUMENT;
    }

    frmSz = (int)WSTRLEN(frm);
    toSz = (int)WSTRLEN(to);

    /* find if able to save */
    for (idx = 0; idx < WOLFSSH_MAX_SFTPOFST; idx++) {
        if (!ssh->sftpOfst[idx].offset[0] && !ssh->sftpOfst[idx].offset[1]) {
            break;
        }
    }

    if (idx == WOLFSSH_MAX_SFTPOFST) {
        WLOG(WS_LOG_SFTP, "No free save spots found");
        return WS_MEMORY_E;
    }

    /* the stored names are NUL terminated, so they need to be at least one
     * byte shorter than the field they are copied into */
    if (frmSz >= WOLFSSH_MAX_FILENAME || toSz >= WOLFSSH_MAX_FILENAME) {
        WLOG(WS_LOG_SFTP, "File name is too large");
        return WS_BUFFER_E;
    }

    current = &ssh->sftpOfst[idx];
    WMEMCPY(current->from, frm, frmSz);
    current->from[frmSz] = '\0';
    WMEMCPY(current->to, to, toSz);
    current->to[toSz] = '\0';
    current->offset[0] = ofst[0];
    current->offset[1] = ofst[1];

    return WS_SUCCESS;
}


/* Compares the from and to name to stored values and if a match is found the
 * stored offset is returned.
 *
 * frm      NULL terminated string holding the from name
 * to       NULL terminated string holding the to name
 * ofst     put the offset here, set to zero then updated. 2 word32 array with
 *          value at ofst[0] being the lower and ofst[1] being the upper.
 *
 * returns WS_SUCCESS is returned
 */
int wolfSSH_SFTP_GetOfst(WOLFSSH* ssh, char* frm, char* to, word32* ofst)
{
    int    idx;
    int frmSz, toSz;

    if (ssh == NULL || frm == NULL || to == NULL || ofst == NULL) {
        return WS_BAD_ARGUMENT;
    }

    ofst[0] = 0;
    ofst[1] = 0;

    frmSz = (int)WSTRLEN(frm);
    toSz  = (int)WSTRLEN(to);

    /* check if in saved list */
    for (idx = 0; idx < WOLFSSH_MAX_SFTPOFST; idx++) {
        /* check "from" file name is same */
        if ((frmSz == (int)WSTRLEN(ssh->sftpOfst[idx].from)) &&
                (WMEMCMP(frm, ssh->sftpOfst[idx].from, frmSz) == 0)) {
            /* check "to" file name is same */
            if ((toSz == (int)WSTRLEN(ssh->sftpOfst[idx].to)) &&
                (WMEMCMP(to, ssh->sftpOfst[idx].to, toSz) == 0)) {
                WLOG(WS_LOG_SFTP, "Found saved offset");
                ofst[0] = ssh->sftpOfst[idx].offset[0];
                ofst[1] = ssh->sftpOfst[idx].offset[1];
                /* clear offset */
                WMEMSET(&ssh->sftpOfst[idx], 0, sizeof(SFTP_OFST));
                break;
            }
        }
    }

    return WS_SUCCESS;
}


/* clears out all get/put offset status stored
 *
 * returns WS_SUCCESS on success
 */
int wolfSSH_SFTP_ClearOfst(WOLFSSH* ssh)
{
    int i;

    if (ssh == NULL) {
        return WS_BAD_ARGUMENT;
    }

    for (i = 0; i < WOLFSSH_MAX_SFTPOFST; i++) {
        WMEMSET(&ssh->sftpOfst[i], 0, sizeof(SFTP_OFST));
    }

    return WS_SUCCESS;
}


/* set interrupt for get/put. This can be called by the application to break out
 * of and store the current offset of a wolfSSH_SFTP_Get or wolfSSH_SFTP_Put
 * call
 */
void wolfSSH_SFTP_Interrupt(WOLFSSH* ssh)
{
    if (ssh != NULL) {
        ssh->sftpInt = 1;
    }
}


/* Continuously loops over wolfSSH_SFTP_SendReadPacket() getting all data.
 *
 * resume   if set to 1 then stored offsets are searched for from -> to
 * statusCb can be NULL; see WS_STATUS_CB in wolfsftp.h
 *
 * returns WS_SUCCESS on success
 * returns WS_FATAL_ERROR on low level error or SSH level error
 *                        call wolfSSH_get_error(ssh) to try to get SSH error
 * other reuturn values are error states during the SFTP get process
 */
int wolfSSH_SFTP_Get(WOLFSSH* ssh, char* from,
        char* to, byte resume, WS_STATUS_CB* statusCb)
{
    WS_SFTP_GET_STATE* getState = NULL;
    int sz;
    int ret = WS_SUCCESS;
#ifdef USE_WINDOWS_API
    DWORD creationDisp;
#endif

    WLOG(WS_LOG_SFTP, "Entering wolfSSH_SFTP_Get()");
    if (ssh == NULL || from == NULL || to == NULL)
        return WS_BAD_ARGUMENT;

    if (ssh->error == WS_WANT_READ || ssh->error == WS_WANT_WRITE)
        ssh->error = WS_SUCCESS;

    getState = ssh->getState;
    if (getState == NULL) {
        getState = (WS_SFTP_GET_STATE*)WMALLOC(sizeof(WS_SFTP_GET_STATE),
                ssh->ctx->heap, DYNTYPE_SFTP_STATE);
        if (getState == NULL) {
            ssh->error = WS_MEMORY_E;
            return WS_FATAL_ERROR;
        }
        WMEMSET(getState, 0, sizeof(WS_SFTP_GET_STATE));
        ssh->getState = getState;
        getState->state = STATE_GET_INIT;
        #ifdef WOLFSSL_NUCLEUS
        getState->fl = &getState->fd;
        #endif
    }

    for (;;) {
        switch (getState->state) {

            case STATE_GET_INIT:
                WLOG(WS_LOG_SFTP, "SFTP GET STATE: INIT");
                getState->state = STATE_GET_LSTAT;
                FALL_THROUGH;

            case STATE_GET_LSTAT:
                WLOG(WS_LOG_SFTP, "SFTP GET STATE: STAT");
                ret = wolfSSH_SFTP_STAT(ssh, from, &getState->attrib);
                if (ret != WS_SUCCESS) {
                    if (NoticeError(ssh)) {
                        return WS_FATAL_ERROR;
                    }
                    WLOG(WS_LOG_SFTP, "Error verifying file");
                    getState->state = STATE_GET_CLEANUP;
                    continue;
                }
                if ((getState->attrib.per & FILEATRB_PER_MASK_TYPE)
                        != FILEATRB_PER_FILE
                    && (getState->attrib.per & FILEATRB_PER_MASK_TYPE)
                        != FILEATRB_PER_LINK) {
                    WLOG(WS_LOG_SFTP, "Not a file");
                    ssh->error = WS_SFTP_NOT_FILE_E;
                    ret = WS_FATAL_ERROR;
                    getState->state = STATE_GET_CLEANUP;
                    continue;
                }
                getState->handleSz = WOLFSSH_MAX_HANDLE;
                getState->state = STATE_GET_OPEN_REMOTE;
                FALL_THROUGH;

            case STATE_GET_OPEN_REMOTE:
                WLOG(WS_LOG_SFTP, "SFTP GET STATE: OPEN REMOTE");
                /* open file and get handle */
                ret = wolfSSH_SFTP_Open(ssh, from, WOLFSSH_FXF_READ, NULL,
                        getState->handle, &getState->handleSz);
                if (ret != WS_SUCCESS) {
                    if (NoticeError(ssh)) {
                        return WS_FATAL_ERROR;
                    }
                    WLOG(WS_LOG_SFTP, "Error getting handle");
                    getState->state = STATE_GET_CLEANUP;
                    continue;
                }
                getState->remoteOpened = 1;
                getState->state = STATE_GET_LOOKUP_OFFSET;
                FALL_THROUGH;

            case STATE_GET_LOOKUP_OFFSET:
                WLOG(WS_LOG_SFTP, "SFTP GET STATE: LOOKUP OFFSET");
                /* if resuming then check for saved offset */
                if (resume) {
                    wolfSSH_SFTP_GetOfst(ssh, from, to, getState->gOfst);

                    /* A saved offset is only usable while the remote file
                     * still holds bytes past it. */
                    if ((getState->gOfst[0] > 0 || getState->gOfst[1] > 0)
                            && (getState->attrib.flags & WOLFSSH_FILEATRB_SIZE)
                            && (getState->attrib.sz[1] < getState->gOfst[1]
                                || (getState->attrib.sz[1] == getState->gOfst[1]
                                    && getState->attrib.sz[0]
                                        <= getState->gOfst[0]))) {
                        WLOG(WS_LOG_SFTP, "Remote file too short");
                        getState->gOfst[0] = 0;
                        getState->gOfst[1] = 0;
                    }

                    /* a saved offset is only usable if the local file still
                     * holds exactly that many bytes */
                    if (getState->gOfst[0] > 0 || getState->gOfst[1] > 0) {
                        WMEMSET(&getState->attrib, 0, sizeof(getState->attrib));
                        if (SFTP_GetAttributes(ssh->fs, to, &getState->attrib, 1,
                                    ssh->ctx->heap) != WS_SUCCESS
                                || (getState->attrib.flags
                                    & WOLFSSH_FILEATRB_SIZE) == 0
                                || getState->attrib.sz[0] != getState->gOfst[0]
                                || getState->attrib.sz[1] != getState->gOfst[1]) {
                            WLOG(WS_LOG_SFTP,
                                    "Size does not match, starting over");
                            getState->gOfst[0] = 0;
                            getState->gOfst[1] = 0;
                        }
                    }
                }
                getState->state = STATE_GET_OPEN_LOCAL;
                FALL_THROUGH;

            case STATE_GET_OPEN_LOCAL:
                WLOG(WS_LOG_SFTP, "SFTP GET STATE: OPEN LOCAL");
             #ifdef MICROCHIP_MPLAB_HARMONY
                    if (getState->gOfst[0] > 0 || getState->gOfst[1] > 0)
                        ret = WFOPEN(ssh->fs, &getState->fl, to, WOLFSSH_O_APPEND);
                    else
                        ret = WFOPEN(ssh->fs, &getState->fl, to, WOLFSSH_O_WRONLY);
            #elif defined(USE_WINDOWS_API)
                    creationDisp = CREATE_ALWAYS;
                    if (getState->gOfst[0] > 0 || getState->gOfst[1] > 0)
                        creationDisp = OPEN_EXISTING;
                    getState->fileHandle = WS_CreateFileA(to, GENERIC_WRITE,
                        (FILE_SHARE_DELETE | FILE_SHARE_READ |
                         FILE_SHARE_WRITE), creationDisp,
                        FILE_ATTRIBUTE_NORMAL, ssh->ctx->heap);
                    if (getState->fileHandle == INVALID_HANDLE_VALUE) {
                        WLOG(WS_LOG_SFTP, "Unable to open output file");
                        ssh->error = WS_BAD_FILE_E;
                        ret = WS_FATAL_ERROR;
                        getState->state = STATE_GET_CLOSE_REMOTE;
                        continue;
                    }
                    WMEMSET(&getState->offset, 0, sizeof(OVERLAPPED));
                    getState->offset.OffsetHigh = getState->gOfst[1];
                    getState->offset.Offset = getState->gOfst[0];
                #else
                    if (getState->gOfst[0] > 0 || getState->gOfst[1] > 0)
                        ret = WFOPEN(ssh->fs, &getState->fl, to, "ab");
                    else
                        ret = WFOPEN(ssh->fs, &getState->fl, to, "wb");
                #endif /* USE_WINDOWS_API */
                if (ret != 0) {
                    WLOG(WS_LOG_SFTP, "Unable to open output file");
                    ssh->error = WS_BAD_FILE_E;
                    ret = WS_FATAL_ERROR;
                    getState->state = STATE_GET_CLOSE_REMOTE;
                    continue;
                }
                getState->localOpened = 1;
                if (statusCb != NULL) {
                    statusCb(ssh, getState->gOfst, from);
                }
                getState->state = STATE_GET_READ;
                FALL_THROUGH;

            case STATE_GET_READ:
                WLOG(WS_LOG_SFTP, "SFTP GET STATE: GET READ");
                ret = WS_SUCCESS;
                do {
                    sz = wolfSSH_SFTP_SendReadPacket(ssh,
                            getState->handle, getState->handleSz,
                            getState->gOfst, getState->r,
                            WOLFSSH_MAX_SFTP_RW);
                    if (sz < 0) {
                        if (NoticeError(ssh)) {
                            return WS_FATAL_ERROR;
                        }
                        WLOG(WS_LOG_SFTP, "Error reading packet");
                        ret = WS_FATAL_ERROR;
                        getState->state = STATE_GET_CLOSE_REMOTE;
                        break;
                    }
                    else {
                    #ifndef USE_WINDOWS_API
                        if ((long)WFWRITE(ssh->fs, getState->r, 1,
                                          sz, getState->fl) != sz) {
                            WLOG(WS_LOG_SFTP, "Error writing to file");
                            ssh->error = WS_BAD_FILE_E;
                            ret = WS_FATAL_ERROR;
                            getState->state = STATE_GET_CLOSE_REMOTE;
                            break;
                        }
                    #else /* USE_WINDOWS_API */
                        {
                            DWORD bytesWritten = 0;
                            if ((WriteFile(getState->fileHandle, getState->r, sz,
                                         &bytesWritten, &getState->offset) == 0)
                                    || ((DWORD)sz != bytesWritten))
                                {
                                WLOG(WS_LOG_SFTP, "Error writing to file");
                                ssh->error = WS_BAD_FILE_E;
                                ret = WS_FATAL_ERROR;
                                getState->state = STATE_GET_CLOSE_REMOTE;
                                break; /* either at end of file or error */
                            }
                        }
                    #endif /* USE_WINDOWS_API */
                        AddAssign64(getState->gOfst, sz);
                        #ifdef USE_WINDOWS_API
                            getState->offset.OffsetHigh = getState->gOfst[1];
                            getState->offset.Offset = getState->gOfst[0];
                        #endif /* USE_WINDOWS_API */
                        if (statusCb != NULL) {
                            statusCb(ssh, getState->gOfst, from);
                        }
                    }
                } while (sz > 0 && ssh->sftpInt == 0);
                if (ret != WS_SUCCESS)
                    continue;
                if (ssh->sftpInt) {
                    WLOG(WS_LOG_SFTP, "Interrupted, trying to save offset");
                    wolfSSH_SFTP_SaveOfst(ssh, from, to, getState->gOfst);
                }
                ssh->sftpInt = 0;
                getState->state = STATE_GET_CLOSE_REMOTE;
                FALL_THROUGH;

            case STATE_GET_CLOSE_REMOTE:
                /* Keep the transfer error across CLOSE retries. A successful
                 * close must not turn a failed download into a success. */
                if (ret != WS_SUCCESS && getState->error == WS_SUCCESS) {
                    getState->error = ssh->error != WS_SUCCESS ?
                            ssh->error : ret;
                }
                if (getState->remoteOpened) {
                    WLOG(WS_LOG_SFTP, "SFTP GET STATE: CLOSE REMOTE");
                    ret = wolfSSH_SFTP_Close(ssh,
                                         getState->handle, getState->handleSz);
                    if (ret != WS_SUCCESS) {
                        if (NoticeError(ssh)) {
                            return WS_FATAL_ERROR;
                        }
                        WLOG(WS_LOG_SFTP, "Error closing remote handle");
                        if (getState->error == WS_SUCCESS) {
                            getState->error = ssh->error != WS_SUCCESS ?
                                    ssh->error : ret;
                        }
                    }
                    getState->remoteOpened = 0;
                }
                getState->state = STATE_GET_CLOSE_LOCAL;
                FALL_THROUGH;

            case STATE_GET_CLOSE_LOCAL:
                WLOG(WS_LOG_SFTP, "SFTP GET STATE: CLOSE LOCAL");
                if (getState->localOpened) {
                #ifndef USE_WINDOWS_API
                    ret = WFCLOSE(ssh->fs, getState->fl) == 0 ?
                            WS_SUCCESS : WS_CLOSE_FILE_E;
                #else /* USE_WINDOWS_API */
                    ret = CloseHandle(getState->fileHandle) ?
                            WS_SUCCESS : WS_CLOSE_FILE_E;
                #endif /* USE_WINDOWS_API */
                    getState->localOpened = 0;
                    if (ret != WS_SUCCESS) {
                        WLOG(WS_LOG_SFTP, "Error closing local file");
                        if (getState->error == WS_SUCCESS) {
                            getState->error = ret;
                        }
                    }
                }
                getState->state = STATE_GET_CLEANUP;
                FALL_THROUGH;

            case STATE_GET_CLEANUP:
                WLOG(WS_LOG_SFTP, "SFTP GET STATE: CLEANUP");
                if (ssh->getState != NULL) {
                    if (getState->error != WS_SUCCESS) {
                        ssh->error = getState->error;
                        ret = WS_FATAL_ERROR;
                    }
                    WS_FORCEZERO(ssh->getState, sizeof(WS_SFTP_GET_STATE));
                    WFREE(ssh->getState, ssh->ctx->heap, DYNTYPE_SFTP_STATE);
                    ssh->getState = NULL;
                }
                return ret;

            default:
                WLOG(WS_LOG_SFTP, "Bad SFTP Get state, program error");
                return WS_INPUT_CASE_E;
        }
    }
}


/* Higher level command for pushing data to SFTP server. Loops over
 * wolfSSH_SFTP_Write
 *
 * resume   if set to 1 then stored offsets are searched for from -> to
 * statusCb can be NULL; see WS_STATUS_CB in wolfsftp.h
 *
 * returns WS_SUCCESS on success
 */
int wolfSSH_SFTP_Put(WOLFSSH* ssh, char* from, char* to, byte resume,
        WS_STATUS_CB* statusCb)
{
    WS_SFTP_PUT_STATE* state = NULL;
    word32 openFlags;
    int ret = WS_SUCCESS;
    int sz;

    if (ssh == NULL || from == NULL || to == NULL) {
        return WS_BAD_ARGUMENT;
    }

    if (ssh->error == WS_WANT_READ || ssh->error == WS_WANT_WRITE)
        ssh->error = WS_SUCCESS;

    state = ssh->putState;
    if (state == NULL) {
        state = (WS_SFTP_PUT_STATE*)WMALLOC(sizeof(WS_SFTP_PUT_STATE),
                ssh->ctx->heap, DYNTYPE_SFTP_STATE);
        if (state == NULL) {
            ssh->error = WS_MEMORY_E;
            return WS_FATAL_ERROR;
        }
        WMEMSET(state, 0, sizeof(WS_SFTP_PUT_STATE));
        ssh->putState = state;
        state->state = STATE_PUT_INIT;
        #ifdef WOLFSSL_NUCLEUS
        state->fl = &state->fd;
        #endif
    }

    for (;;) {
        switch (state->state) {

            case STATE_PUT_INIT:
                WLOG(WS_LOG_SFTP, "SFTP PUT STATE: INIT");
                state->pOfst[0] = 0;
                state->pOfst[1] = 0;
                state->state = STATE_PUT_LOOKUP_OFFSET;
                FALL_THROUGH;

            case STATE_PUT_LOOKUP_OFFSET:
                WLOG(WS_LOG_SFTP, "SFTP PUT STATE: LOOKUP OFFSET");
                if (resume) {
                    /* check if offset was stored */
                    wolfSSH_SFTP_GetOfst(ssh, from, to, state->pOfst);

                    /* a saved offset is only usable while the local file
                     * still holds bytes past it */
                    if (state->pOfst[0] > 0 || state->pOfst[1] > 0) {
                        WMEMSET(&state->attrib, 0, sizeof(state->attrib));
                        if (SFTP_GetAttributes(ssh->fs, from, &state->attrib,
                                    1, ssh->ctx->heap) == WS_SUCCESS
                                && (state->attrib.flags
                                    & WOLFSSH_FILEATRB_SIZE)) {
                            if (state->attrib.sz[1] < state->pOfst[1]
                                    || (state->attrib.sz[1] == state->pOfst[1]
                                        && state->attrib.sz[0]
                                            <= state->pOfst[0])) {
                                WLOG(WS_LOG_SFTP, "Local file too short");
                                state->pOfst[0] = 0;
                                state->pOfst[1] = 0;
                            }
                        }
                    }
                }
                state->handleSz = WOLFSSH_MAX_HANDLE;
                state->state = STATE_PUT_STAT_REMOTE;
                FALL_THROUGH;

            case STATE_PUT_STAT_REMOTE:
                WLOG(WS_LOG_SFTP, "SFTP PUT STATE: STAT REMOTE");
                /* a saved offset is only usable if the destination still
                 * holds exactly that many bytes */
                if (state->pOfst[0] > 0 || state->pOfst[1] > 0) {
                    ret = wolfSSH_SFTP_STAT(ssh, to, &state->attrib);
                    if (ret != WS_SUCCESS) {
                        if (NoticeError(ssh)) {
                            return WS_FATAL_ERROR;
                        }
                        if (ret != WS_SFTP_STATUS_NOT_OK &&
                                ret != WS_PERMISSIONS) {
                            WLOG(WS_LOG_SFTP, "Error checking remote file");
                            /* put the offset back so a retry can resume */
                            if (wolfSSH_SFTP_SaveOfst(ssh, from, to,
                                        state->pOfst) != WS_SUCCESS) {
                                WLOG(WS_LOG_SFTP, "Unable to store offset");
                            }
                            state->state = STATE_PUT_CLEANUP;
                            continue;
                        }
                        /* NOT_OK collapses every status but a permission
                         * failure, so both mean the destination could not be
                         * verified and is safe to overwrite */
                        WLOG(WS_LOG_SFTP, "Remote file unusable, restarting");
                        state->pOfst[0] = 0;
                        state->pOfst[1] = 0;
                        ssh->error = WS_SUCCESS;
                        ret = WS_SUCCESS;
                    }
                    else if ((state->attrib.flags & WOLFSSH_FILEATRB_SIZE) == 0
                            || state->attrib.sz[0] != state->pOfst[0]
                            || state->attrib.sz[1] != state->pOfst[1]) {
                        WLOG(WS_LOG_SFTP, "Size does not match, starting over");
                        state->pOfst[0] = 0;
                        state->pOfst[1] = 0;
                    }
                }
                state->state = STATE_PUT_OPEN_LOCAL;
                FALL_THROUGH;

            case STATE_PUT_OPEN_LOCAL:
                WLOG(WS_LOG_SFTP, "SFTP PUT STATE: OPEN LOCAL");
            #ifndef USE_WINDOWS_API
                {
                    WS_SFTP_FILEATRB fileAtr;
                    WMEMSET(&fileAtr, 0, sizeof(fileAtr));
                    if (SFTP_GetAttributes(ssh->fs,
                                from, &fileAtr, 1, ssh->ctx->heap)
                            == WS_SUCCESS) {
                        if ((fileAtr.per & FILEATRB_PER_MASK_TYPE)
                                != FILEATRB_PER_FILE) {
                            WLOG(WS_LOG_SFTP, "Not a file");
                            ssh->error = WS_SFTP_NOT_FILE_E;
                            ret = WS_FATAL_ERROR;
                            state->state = STATE_PUT_CLEANUP;
                            continue;
                        }
                    }
                }
            #if defined(MICROCHIP_MPLAB_HARMONY)
                ret = WFOPEN(ssh->fs, &state->fl, from, WOLFSSH_O_RDONLY);
            #else
                ret = WFOPEN(ssh->fs, &state->fl, from, "rb");
            #endif
                if (ret != 0) {
                    WLOG(WS_LOG_SFTP, "Unable to open input file");
                    ssh->error = WS_SFTP_FILE_DNE;
                    ret = WS_FATAL_ERROR;
                    state->state = STATE_PUT_CLEANUP;
                    continue;
                }
                state->localOpened = 1;
                if (resume) {
                    long offset = state->pOfst[0];

                #if SIZEOF_OFF_T == 8
                    offset = (((word64)state->pOfst[1]) << 32) | offset;
                #endif
                    if (!WFSEEK_SUCCESS(WFSEEK(
                                        ssh->fs, state->fl, offset, 0))) {
                        WLOG(WS_LOG_SFTP, "Unable to seek input file");
                        ssh->error = WS_BAD_FILE_E;
                        ret = WS_FATAL_ERROR;
                        /* no remote handle to close yet */
                        state->handleSz = 0;
                        state->state = STATE_PUT_CLOSE_LOCAL;
                        continue;
                    }
                }
            #else /* USE_WINDOWS_API */
                state->fileHandle = WS_CreateFileA(from, GENERIC_READ,
                        FILE_SHARE_READ, OPEN_EXISTING,
                        FILE_ATTRIBUTE_NORMAL, ssh->ctx->heap);
                if (state->fileHandle == INVALID_HANDLE_VALUE) {
                    ssh->error = WS_SFTP_FILE_DNE;
                    ret = WS_FATAL_ERROR;
                    state->state = STATE_PUT_CLEANUP;
                    continue;
                }
                state->localOpened = 1;
                if (resume) {
                    WMEMSET(&state->offset, 0, sizeof(OVERLAPPED));
                    state->offset.OffsetHigh = state->pOfst[1];
                    state->offset.Offset = state->pOfst[0];
                }
            #endif /* USE_WINDOWS_API */
                state->rSz = 0;
                state->state = STATE_PUT_OPEN_REMOTE;
                FALL_THROUGH;

            case STATE_PUT_OPEN_REMOTE:
                WLOG(WS_LOG_SFTP, "SFTP PUT STATE: OPEN REMOTE");
                /* only truncate when starting from the beginning of the file */
                openFlags = WOLFSSH_FXF_WRITE | WOLFSSH_FXF_CREAT;
                if (state->pOfst[0] == 0 && state->pOfst[1] == 0) {
                    openFlags |= WOLFSSH_FXF_TRUNC;
                }

                /* open file and get handle */
                ret = wolfSSH_SFTP_Open(ssh, to, openFlags, NULL,
                            state->handle, &state->handleSz);
                if (ret != WS_SUCCESS) {
                    if (NoticeError(ssh)) {
                        return WS_FATAL_ERROR;
                    }
                    WLOG(WS_LOG_SFTP, "Error getting handle");
                    /* handleSz still holds the request buffer size, the
                     * remote file was never opened */
                    state->handleSz = 0;
                    state->state = STATE_PUT_CLOSE_LOCAL;
                    continue;
                }
                if (statusCb != NULL) {
                    statusCb(ssh, state->pOfst, from);
                }
                state->state = STATE_PUT_WRITE;
                FALL_THROUGH;

            case STATE_PUT_WRITE:
                WLOG(WS_LOG_SFTP, "SFTP PUT STATE: WRITE");
                do {
                    if (state->rSz == 0) {
                    #ifndef USE_WINDOWS_API
                    #if defined(WOLFSSH_FATFS) && \
                            !defined(WOLFSSH_USER_FILESYSTEM)
                        {
                            UINT bytesRead = 0;
                            FRESULT readResult;

                            /* ff_read maps errors to zero, losing the EOF
                             * distinction. Preserve the native result. */
                            readResult = f_read(state->fl, state->r,
                                    WOLFSSH_MAX_SFTP_RW, &bytesRead);
                            if (readResult != FR_OK) {
                                state->error = WS_BAD_FILE_E;
                                ret = WS_FATAL_ERROR;
                                state->state = STATE_PUT_CLOSE_LOCAL;
                                break;
                            }
                            state->rSz = (int)bytesRead;
                        }
                    #elif defined(MICROCHIP_MPLAB_HARMONY) && \
                            !defined(WOLFSSH_USER_FILESYSTEM)
                        {
                            size_t bytesRead = WFREAD(ssh->fs, state->r,
                                    1, WOLFSSH_MAX_SFTP_RW, state->fl);

                            if (bytesRead == (size_t)-1) {
                                state->error = WS_BAD_FILE_E;
                                ret = WS_FATAL_ERROR;
                                state->state = STATE_PUT_CLOSE_LOCAL;
                                break;
                            }
                            state->rSz = (int)bytesRead;
                        }
                    #else
                        state->rSz = (int)WFREAD(ssh->fs, state->r,
                                1, WOLFSSH_MAX_SFTP_RW, state->fl);
                    #endif
                        if (state->rSz < 0
                    #ifdef WFERROR
                                || WFERROR(ssh->fs, state->fl)
                    #endif
                                ) {
                            state->error = WS_BAD_FILE_E;
                            ret = WS_FATAL_ERROR;
                            state->state = STATE_PUT_CLOSE_LOCAL;
                            break;
                        }
                        if (state->rSz == 0) {
                            break; /* EOF */
                        }
                    #else /* USE_WINDOWS_API */
                        /* ReadFile() wants a DWORD* out param; state->rSz is
                         * an int shared with the WFREAD() branch above. */
                        DWORD wRSz = 0;

                        if (ReadFile(state->fileHandle, state->r,
                                     WOLFSSH_MAX_SFTP_RW, &wRSz,
                                     &state->offset) == 0) {
                            if (GetLastError() != ERROR_HANDLE_EOF) {
                                state->error = WS_BAD_FILE_E;
                                ret = WS_FATAL_ERROR;
                                state->state = STATE_PUT_CLOSE_LOCAL;
                            }
                            break;
                        }
                        state->rSz = (int)wRSz;
                        if (state->rSz == 0) {
                            break; /* EOF */
                        }
                    #endif /* USE_WINDOWS_API */
                    }
                    sz = wolfSSH_SFTP_SendWritePacket(ssh,
                            state->handle, state->handleSz, state->pOfst,
                            state->r, state->rSz);
                    if (sz <= 0) {
                        if (NoticeError(ssh)) {
                            return WS_FATAL_ERROR;
                        }
                        WLOG(WS_LOG_SFTP, "Error writing packet");
                        if (ssh->error == WS_SUCCESS) {
                            ssh->error = (sz < 0) ? sz : WS_FATAL_ERROR;
                        }
                        state->error = ssh->error;
                        ret = WS_FATAL_ERROR;
                        state->state = STATE_PUT_CLOSE_LOCAL;
                        break;
                    }
                    else {
                        AddAssign64(state->pOfst, sz);
                        #ifdef USE_WINDOWS_API
                            state->offset.OffsetHigh = state->pOfst[1];
                            state->offset.Offset = state->pOfst[0];
                        #endif /* USE_WINDOWS_API */
                        state->rSz -= sz;
                        if (statusCb != NULL) {
                            statusCb(ssh, state->pOfst, from);
                        }
                    }
                } while (sz > 0 && ssh->sftpInt == 0);

                if (ssh->sftpInt) {
                    wolfSSH_SFTP_SaveOfst(ssh, from, to, state->pOfst);
                    ssh->sftpInt = 0;
                }
                if (ret != WS_SUCCESS) {
                    continue;
                }
                FALL_THROUGH;

            case STATE_PUT_CLOSE_LOCAL:
                WLOG(WS_LOG_SFTP, "SFTP PUT STATE: CLOSE LOCAL");
            #ifndef USE_WINDOWS_API
                WFCLOSE(ssh->fs, state->fl);
            #else /* USE_WINDOWS_API */
                CloseHandle(state->fileHandle);
            #endif /* USE_WINDOWS_API */
                state->localOpened = 0;
                state->state = STATE_PUT_CLOSE_REMOTE;
                FALL_THROUGH;

            case STATE_PUT_CLOSE_REMOTE:
                if (state->handleSz > 0) {
                    WLOG(WS_LOG_SFTP, "SFTP PUT STATE: CLOSE REMOTE");
                    ret = wolfSSH_SFTP_Close(ssh, state->handle,
                        state->handleSz);
                    if (ret != WS_SUCCESS) {
                        if (NoticeError(ssh)) {
                            return WS_FATAL_ERROR;
                        }
                        WLOG(WS_LOG_SFTP, "Error closing handle");
                        /* Fall through to cleanup. */
                    }
                }
                state->state = STATE_PUT_CLEANUP;
                FALL_THROUGH;

            case STATE_PUT_CLEANUP:
                WLOG(WS_LOG_SFTP, "SFTP PUT STATE: CLEANUP");
                if (ssh->putState != NULL) {
                    if (state->error != WS_SUCCESS) {
                        ssh->error = state->error;
                        ret = WS_FATAL_ERROR;
                    }
                    WS_FORCEZERO(ssh->putState, sizeof(WS_SFTP_PUT_STATE));
                    WFREE(ssh->putState, ssh->ctx->heap, DYNTYPE_SFTP_STATE);
                    ssh->putState = NULL;
                }
                return ret;

            default:
                WLOG(WS_LOG_SFTP, "Bad SFTP Put state, program error");
                return WS_INPUT_CASE_E;
        }
    }
}


/* called when wolfSSH_free() is called
 * return WS_SUCCESS on success */
int wolfSSH_SFTP_free(WOLFSSH* ssh)
{
    int ret = WS_SUCCESS;

    WOLFSSH_UNUSED(ssh);

#ifndef NO_WOLFSSH_SERVER
    /* free all file handles if session is closed */
    if (SFTP_FreeAllFileHandles(ssh) != WS_SUCCESS) {
        ret = WS_FATAL_ERROR;
    }
#endif /* !NO_WOLFSSH_SERVER */

#if !(defined(NO_WOLFSSH_DIR) || defined(NO_WOLFSSH_SERVER))
    {
        /* free all dirs if hung up on */
        WS_DIR_LIST* cur = ssh->dirList;

        /* find DIR given handle */
        while (cur != NULL) {
            WS_DIR_LIST* toFree = cur;

            cur = cur->next;
        #ifdef USE_WINDOWS_API
            FindClose(toFree->dir);
        #else
            WCLOSEDIR(ssh->fs, &toFree->dir);
        #endif
            if (toFree->dirName != NULL)
                WFREE(toFree->dirName, ssh->ctx->heap, DYNTYPE_SFTP);
            WFREE(toFree, ssh->ctx->heap, DYNTYPE_SFTP);
        }
        ssh->dirList = NULL;
    }
#endif /* !(NO_WOLFSSH_DIR || NO_WOLFSSH_SERVER) */

    wolfSSH_SFTP_ClearState(ssh, STATE_ID_ALL);
    return ret;
}

#ifdef WOLFSSH_SHOW_SIZES

void wolfSSH_SFTP_ShowSizes(void)
{
    fprintf(stderr, "wolfSFTP struct sizes:\n");
    fprintf(stderr, "  sizeof(struct %s) = %u\n", "WS_SFTP_CHMOD_STATE",
            (word32)sizeof(struct WS_SFTP_CHMOD_STATE));
    fprintf(stderr, "  sizeof(struct %s) = %u\n", "WS_SFTP_SETATR_STATE",
            (word32)sizeof(struct WS_SFTP_SETATR_STATE));
    fprintf(stderr, "  sizeof(struct %s) = %u\n", "WS_SFTP_LSTAT_STATE",
            (word32)sizeof(struct WS_SFTP_LSTAT_STATE));
    fprintf(stderr, "  sizeof(struct %s) = %u\n", "WS_SFTP_OPEN_STATE",
            (word32)sizeof(struct WS_SFTP_OPEN_STATE));
    fprintf(stderr, "  sizeof(struct %s) = %u\n", "WS_SFTP_NAME_STATE",
            (word32)sizeof(struct WS_SFTP_NAME_STATE));
    fprintf(stderr, "  sizeof(struct %s) = %u\n", "WS_SFTP_SEND_STATE",
            (word32)sizeof(struct WS_SFTP_SEND_STATE));
    fprintf(stderr, "  sizeof(struct %s) = %u\n", "WS_SFTP_READDIR_STATE",
            (word32)sizeof(struct WS_SFTP_READDIR_STATE));
    fprintf(stderr, "  sizeof(struct %s) = %u\n", "WS_SFTP_RM_STATE",
            (word32)sizeof(struct WS_SFTP_RM_STATE));
    fprintf(stderr, "  sizeof(struct %s) = %u\n", "WS_SFTP_MKDIR_STATE",
            (word32)sizeof(struct WS_SFTP_MKDIR_STATE));
    fprintf(stderr, "  sizeof(struct %s) = %u\n", "WS_SFTP_RMDIR_STATE",
            (word32)sizeof(struct WS_SFTP_RMDIR_STATE));
    fprintf(stderr, "  sizeof(struct %s) = %u\n", "WS_SFTP_RECV_STATE",
            (word32)sizeof(struct WS_SFTP_RECV_STATE));
    fprintf(stderr, "  sizeof(struct %s) = %u\n", "WS_SFTP_LS_STATE",
            (word32)sizeof(struct WS_SFTP_LS_STATE));
    fprintf(stderr, "  sizeof(struct %s) = %u\n", "WS_SFTP_GET_STATE",
            (word32)sizeof(struct WS_SFTP_GET_STATE));
    fprintf(stderr, "  sizeof(struct %s) = %u\n", "WS_SFTP_PUT_STATE",
            (word32)sizeof(struct WS_SFTP_PUT_STATE));
    fprintf(stderr, "  sizeof(struct %s) = %u\n", "WS_SFTP_SEND_READ_STATE",
            (word32)sizeof(struct WS_SFTP_SEND_READ_STATE));
    fprintf(stderr, "  sizeof(struct %s) = %u\n", "WS_SFTP_SEND_WRITE_STATE",
            (word32)sizeof(struct WS_SFTP_SEND_WRITE_STATE));
    fprintf(stderr, "  sizeof(struct %s) = %u\n", "WS_SFTP_CLOSE_STATE",
            (word32)sizeof(struct WS_SFTP_CLOSE_STATE));
    fprintf(stderr, "  sizeof(struct %s) = %u\n", "WS_SFTP_GET_HANDLE_STATE",
            (word32)sizeof(struct WS_SFTP_GET_HANDLE_STATE));
    fprintf(stderr, "  sizeof(struct %s) = %u\n", "WS_SFTP_RENAME_STATE",
            (word32)sizeof(struct WS_SFTP_RENAME_STATE));
}

#endif /* WOLFSSH_SHOW_SIZES */

#endif /* WOLFSSH_SFTP */
