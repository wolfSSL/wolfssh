/* wolfsftp.h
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


#ifndef _WOLFSSH_WOLFSFTP_H_
#define _WOLFSSH_WOLFSFTP_H_


#ifdef WOLFSSL_USER_SETTINGS
    #include <wolfssl/wolfcrypt/settings.h>
#else
    #include <wolfssl/options.h>
#endif

#include <wolfssh/ssh.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Packet Types */
enum WS_PacketTypes {
    WOLFSSH_FTP_INIT     = 1,
    WOLFSSH_FTP_VERSION  = 2,
    WOLFSSH_FTP_OPEN     = 3,
    WOLFSSH_FTP_CLOSE    = 4,
    WOLFSSH_FTP_READ     = 5,
    WOLFSSH_FTP_WRITE    = 6,
    WOLFSSH_FTP_LSTAT    = 7,
    WOLFSSH_FTP_FSTAT    = 8,
    WOLFSSH_FTP_SETSTAT  = 9,
    WOLFSSH_FTP_FSETSTAT = 10,
    WOLFSSH_FTP_OPENDIR  = 11,
    WOLFSSH_FTP_READDIR  = 12,
    WOLFSSH_FTP_REMOVE   = 13,
    WOLFSSH_FTP_MKDIR    = 14,
    WOLFSSH_FTP_RMDIR    = 15,
    WOLFSSH_FTP_REALPATH = 16,
    WOLFSSH_FTP_STAT     = 17,
    WOLFSSH_FTP_RENAME   = 18,
    WOLFSSH_FTP_READLINK = 19,
    WOLFSSH_FTP_LINK     = 21,
    WOLFSSH_FTP_BLOCK    = 22,
    WOLFSSH_FTP_UNBLOCK  = 23,

    WOLFSSH_FTP_STATUS  = 101,
    WOLFSSH_FTP_HANDLE  = 102,
    WOLFSSH_FTP_DATA    = 103,
    WOLFSSH_FTP_NAME    = 104,
    WOLFSSH_FTP_ATTRS   = 105,

    WOLFSSH_FTP_EXTENDED       = 200,
    WOLFSSH_FTP_EXTENDED_REPLY = 201
};

enum WS_SFTPStatus {
    WOLFSSH_FTP_OK = 0,
    WOLFSSH_FTP_EOF,
    WOLFSSH_FTP_NOFILE,
    WOLFSSH_FTP_PERMISSION,
    WOLFSSH_FTP_FAILURE,
    WOLFSSH_FTP_BADMSG,
    WOLFSSH_FTP_NOCONN,
    WOLFSSH_FTP_CONNLOST,
    WOLFSSH_FTP_UNSUPPORTED
};

enum WS_SFTPConnectStates {
    SFTP_BEGIN = 20,
    SFTP_RECV,
    SFTP_EXT,
    SFTP_DONE
};


/* implementation version */
enum {
    WOLFSSH_SFTP_VERSION = 3,
    WOLFSSH_SFTP_HEADER = 9,
    /* Largest handle either side will hold. A wolfSSH server's handles are
     * WOLFSSH_HANDLE_ID_SZ (8) bytes, so it can be no smaller than 8; other
     * servers may send handles up to the draft's limit of 256. */
    WOLFSSH_MAX_HANDLE = 256
};

/* file attribute flags */
#define WOLFSSH_FILEATRB_SIZE   0x00000001
#define WOLFSSH_FILEATRB_UIDGID 0x00000002
#define WOLFSSH_FILEATRB_PERM   0x00000004
#define WOLFSSH_FILEATRB_TIME   0x00000008
#define WOLFSSH_FILEATRB_EXT    0x80000000


/* open flags */
#define WOLFSSH_FXF_READ    0x00000001
#define WOLFSSH_FXF_WRITE   0x00000002
#define WOLFSSH_FXF_APPEND  0x00000004
#define WOLFSSH_FXF_CREAT   0x00000008
#define WOLFSSH_FXF_TRUNC   0x00000010
#define WOLFSSH_FXF_EXCL    0x00000020

#ifndef WS_DRIVE_SIZE
    #define WS_DRIVE_SIZE 1
#endif

typedef struct WS_SFTP_FILEATRB_EX WS_SFTP_FILEATRB_EX;
struct WS_SFTP_FILEATRB_EX {
    char* type;
    char* data;
    word32 typeSz;
    word32 dataSz;
    WS_SFTP_FILEATRB_EX* next;
};

#define FILEATRB_PER_MASK_TYPE 0770000
#define FILEATRB_PER_FILE      0100000
#define FILEATRB_PER_LINK      0120000
#define FILEATRB_PER_DEV_CHAR  0020000
#define FILEATRB_PER_DIR       0040000
#define FILEATRB_PER_DEV_BLOCK 0060000
#define FILEATRB_PER_MASK_PERM 0000777
/* Strip setuid/setgid/sticky bits from peer-supplied permissions. */
#define WOLFSSH_SFTP_SAFE_MODE(m) ((m) & FILEATRB_PER_MASK_PERM)

typedef struct WS_SFTP_FILEATRB {
    word32 flags;
    word32 sz[2]; /* sz[0] being the lower and sz[1] being the upper */
    word32 uid; /* user ID */
    word32 gid; /* group ID */
    word32 per; /* permissions */
    word32 atime;
    word32 mtime;
    word32 extCount;
    WS_SFTP_FILEATRB_EX* exts; /* extensions */
} WS_SFTP_FILEATRB;

typedef struct WS_SFTPNAME WS_SFTPNAME;
struct WS_SFTPNAME {
    void* heap;
    char* fName; /* file name */
    char* lName; /* long name */
    word32 fSz;
    word32 lSz;
    WS_SFTP_FILEATRB atrb;
    WS_SFTPNAME* next;
};

/*
 * WOLFSSH_MAX_SFTP_RW: Limit on how much file data the client will request
 *     or send in a file transfer message. Also a limit on how much file
 *     data a server will send per request from the client. Most SFTP clients
 *     will allow the peer to send less than requested, but one in particular
 *     expects the amount requested to be sent, and that's 32kiB.
 * WOLFSSH_MAX_SFTP_RECV: Used as a bounds check on a SFTP message's size.
 *     Is not used to allocate any buffers directly.
 * WOLFSSH_MAX_SFTP_NAME: Upper bound on the size of a single SFTP NAME
 *     response (READDIR, REALPATH, LS). The client allocates one buffer of
 *     this size for the message and then one WS_SFTPNAME node per entry, so
 *     an unbounded NAME packet lets a malicious or MITM server amplify a
 *     modest packet into several times that much live heap. The default of
 *     1 MiB leaves room for very large single-packet directory listings from
 *     servers that send a whole directory in one NAME packet while bounding
 *     peak heap to a few MiB.
 * WOLFSSH_MAX_SFTP_READDIR: Most entries the server puts in one READDIR
 *     reply. A larger directory takes several READDIR requests, so one
 *     request cannot make the server read and buffer the whole directory.
 */
#ifndef WOLFSSH_MAX_SFTP_RW
    #define WOLFSSH_MAX_SFTP_RW 32768
#endif
#ifndef WOLFSSH_MAX_SFTP_RECV
    #define WOLFSSH_MAX_SFTP_RECV 32768
#endif
#ifndef WOLFSSH_MAX_SFTP_NAME
    #define WOLFSSH_MAX_SFTP_NAME (1024 * 1024)
#endif
#ifndef WOLFSSH_MAX_SFTP_READDIR
    #define WOLFSSH_MAX_SFTP_READDIR 100
#elif WOLFSSH_MAX_SFTP_READDIR < 1
    #error WOLFSSH_MAX_SFTP_READDIR must be at least 1
#endif

/*
 * WOLFSSH_MAX_SFTP_PACKET: Upper bound on the body size of an inbound SFTP
 *     request the server accepts in its steady-state receive loop
 *     (wolfSSH_SFTP_read). The largest legitimate request is a WRITE carrying
 *     WOLFSSH_MAX_SFTP_RW bytes of file data plus the handle, offset, and
 *     length framing, so the bound is WOLFSSH_MAX_SFTP_RW plus the message
 *     overhead allowance of WOLFSSH_MAX_SFTP_RECV. Used to reject an over-large
 *     peer-declared length before any buffer is allocated. The client applies
 *     it to its replies too, except VERSION (WOLFSSH_MAX_SFTP_RECV), NAME
 *     (WOLFSSH_MAX_SFTP_NAME) and any reply to a READ, which may be as large
 *     as the caller's buffer plus the data string's length prefix.
 */
#ifndef WOLFSSH_MAX_SFTP_PACKET
    #define WOLFSSH_MAX_SFTP_PACKET (WOLFSSH_MAX_SFTP_RW + WOLFSSH_MAX_SFTP_RECV)
#endif

#define WOLFSSH_HANDLE_ID_SZ (sizeof(word32) * 2)
    /* The handle IDs are an array[2] of word32. */

/* functions for establishing a connection */
WOLFSSH_API int wolfSSH_SFTP_accept(WOLFSSH* ssh);
WOLFSSH_API int wolfSSH_SFTP_connect(WOLFSSH* ssh);
WOLFSSH_API int wolfSSH_SFTP_negotiate(WOLFSSH* ssh);

/* protocol level functions */
WOLFSSH_LOCAL WS_SFTPNAME* wolfSSH_SFTP_ReadDir(WOLFSSH* ssh, byte* handle,
        word32 handleSz);
WOLFSSH_LOCAL int wolfSSH_SFTP_OpenDir(WOLFSSH* ssh, byte* buf, word32 bufSz);

/* An SFTP session has two independent path settings:
 *
 *   start path   where the session begins and what relative requests resolve
 *                against. Grants and denies nothing.
 *                Set with wolfSSH_SFTP_SetDefaultPath.
 *   confinement  the root the session is jailed to. Requests resolving
 *                outside it are rejected with WS_PERMISSIONS. No root, or a
 *                root of "/", leaves the session unconfined.
 *                Set with wolfSSH_SFTP_SetConfinePath.
 *
 * Keeping them separate lets a server start a session deep inside a jail
 * (start /srv/data/user7, confine to /srv/data), confine without moving where
 * the session opens, or do neither and let the OS bound access instead, as
 * wolfsshd does by dropping to the authenticated user.
 *
 * For both, path is NULL-terminated, a NULL path leaves the current setting
 * unchanged, and WS_SUCCESS is returned on success.
 *
 * Paths are resolved lexically, which cannot prove a link stays in-jail, so
 * confinement rejects ALL symbolic links below the root - including ones
 * pointing back inside it (e.g. "current -> releases/v3"). Serve trees without
 * symlinks. REALPATH answers are confined the same way. A start path outside
 * the root, or through a link below it, is replaced by the root.
 *
 * The root itself is trusted and never checked, so a root reached through a
 * symbolic link is as wide as that link's target. Give a root the server
 * controls, with no symlink components.
 *
 * Builds that cannot refuse a link (WOLFSSH_NO_SFTP_CONFINE: under
 * WOLFSSH_NO_SYMLINK_CHECK, WOLFSSH_USER_FILESYSTEM, or POSIX without
 * O_NOFOLLOW) return WS_NOT_COMPILED for any root but "/". The root is still
 * stored and checked lexically, so links can escape it.
 *
 * A concurrent writer in the jail can swap in a link after the check. Where
 * openat(), O_NOFOLLOW, and O_SEARCH or O_PATH exist, OPEN and OPENDIR walk
 * from the root refusing links; other requests still act by name. Hostile
 * multi-tenant deployments want an OS-level jail (chroot plus dropped
 * privileges).
 */
WOLFSSH_API int wolfSSH_SFTP_SetDefaultPath(WOLFSSH* ssh, const char* path);
WOLFSSH_API int wolfSSH_SFTP_SetConfinePath(WOLFSSH* ssh, const char* path);
/* The client keeps no working directory. RealPath only resolves a path and
 * STAT only checks one, so an app that implements cd keeps its own directory
 * and replaces it after a successful STAT, as examples/sftpclient does with
 * workingDir. */
WOLFSSH_API WS_SFTPNAME* wolfSSH_SFTP_RealPath(WOLFSSH* ssh, char* dir);
WOLFSSH_API int wolfSSH_SFTP_Close(WOLFSSH* ssh, byte* handle, word32 handleSz);
WOLFSSH_API int wolfSSH_SFTP_Open(WOLFSSH* ssh, char* dir, word32 reason,
        WS_SFTP_FILEATRB* atr, byte* handle, word32* handleSz);
WOLFSSH_API int wolfSSH_SFTP_SendReadPacket(WOLFSSH* ssh, byte* handle,
        word32 handleSz, const word32* ofst, byte* out, word32 outSz);
WOLFSSH_API int wolfSSH_SFTP_SendWritePacket(WOLFSSH* ssh, byte* handle,
        word32 handleSz, const word32* ofst, byte* out, word32 outSz);
WOLFSSH_API int wolfSSH_SFTP_STAT(WOLFSSH* ssh, char* dir,
        WS_SFTP_FILEATRB* atr);
WOLFSSH_API int wolfSSH_SFTP_LSTAT(WOLFSSH* ssh, char* dir,
        WS_SFTP_FILEATRB* atr);
WOLFSSH_API int wolfSSH_SFTP_SetSTAT(WOLFSSH* ssh, char* dir,
        WS_SFTP_FILEATRB* atr);

WOLFSSH_API void wolfSSH_SFTPNAME_free(WS_SFTPNAME* n);
WOLFSSH_API void wolfSSH_SFTPNAME_list_free(WS_SFTPNAME* n);


/* handling reget / reput */
WOLFSSH_API int wolfSSH_SFTP_SaveOfst(WOLFSSH* ssh, char* frm, char* to,
        const word32* ofst);
WOLFSSH_API int wolfSSH_SFTP_GetOfst(WOLFSSH* ssh, char* frm, char* to,
        word32* ofst);
WOLFSSH_API int wolfSSH_SFTP_ClearOfst(WOLFSSH* ssh);
WOLFSSH_API void wolfSSH_SFTP_Interrupt(WOLFSSH* ssh);


/* functions used for commands */
WOLFSSH_API int wolfSSH_SFTP_Remove(WOLFSSH* ssh, char* f);
/* Sends atr with the request; the server picks the mode when atr carries no
 * permissions. A NULL atr requests permissions 0777. */
WOLFSSH_API int wolfSSH_SFTP_MKDIR(WOLFSSH* ssh, char* dir,
        WS_SFTP_FILEATRB* atr);
WOLFSSH_API int wolfSSH_SFTP_RMDIR(WOLFSSH* ssh, char* dir);
WOLFSSH_API int wolfSSH_SFTP_Rename(WOLFSSH* ssh, const char* old,
        const char* nw);
/* Returns the whole listing of dir. NULL with no error is an empty
 * directory; NULL with an error set is a failure, including one partway
 * through the listing, and no partial list is returned. */
WOLFSSH_API WS_SFTPNAME* wolfSSH_SFTP_LS(WOLFSSH* ssh, char* dir);
WOLFSSH_API int wolfSSH_SFTP_CHMOD(WOLFSSH* ssh, char* n, char* oct);

/* Get and Put call this once with the starting offset after the files are
 * open, then with the new offset after each chunk. offset[0] holds the low
 * 32 bits and offset[1] the high. */
typedef void(WS_STATUS_CB)(WOLFSSH* ssh, word32* offset, char* fileName);
WOLFSSH_API int wolfSSH_SFTP_Get(WOLFSSH* ssh, char* from, char* to,
        byte resume, WS_STATUS_CB* statusCb);
WOLFSSH_API int wolfSSH_SFTP_Put(WOLFSSH* ssh, char* from, char* to,
        byte resume, WS_STATUS_CB* statusCb);



/* SFTP server functions */
WOLFSSH_API int wolfSSH_SFTP_read(WOLFSSH* ssh);
WOLFSSH_API int wolfSSH_SFTP_PendingSend(WOLFSSH* ssh);


WOLFSSH_LOCAL int wolfSSH_SFTP_CreateStatus(WOLFSSH* ssh, word32 status,
        word32 reqId, const char* reason, const char* lang, byte* out,
        word32* outSz);
WOLFSSH_LOCAL int wolfSSH_SFTP_RecvRMDIR(WOLFSSH* ssh, int reqId, byte* data,
        word32 maxSz);
WOLFSSH_LOCAL int wolfSSH_SFTP_RecvMKDIR(WOLFSSH* ssh, int reqId, byte* data,
        word32 maxSz);
WOLFSSH_LOCAL int wolfSSH_SFTP_RecvOpen(WOLFSSH* ssh, int reqId, byte* data,
        word32 maxSz);
WOLFSSH_LOCAL int wolfSSH_SFTP_RecvRead(WOLFSSH* ssh, int reqId, byte* data,
        word32 maxSz);
WOLFSSH_LOCAL int wolfSSH_SFTP_RecvWrite(WOLFSSH* ssh, int reqId, byte* data,
        word32 maxSz);
WOLFSSH_LOCAL int wolfSSH_SFTP_RecvClose(WOLFSSH* ssh, int reqId, byte* data,
        word32 maxSz);
WOLFSSH_LOCAL int wolfSSH_SFTP_RecvRemove(WOLFSSH* ssh, int reqId, byte* data,
        word32 maxSz);
WOLFSSH_LOCAL int wolfSSH_SFTP_RecvRename(WOLFSSH* ssh, int reqId, byte* data,
        word32 maxSz);
WOLFSSH_LOCAL int wolfSSH_SFTP_RecvSTAT(WOLFSSH* ssh, int reqId, byte* data,
        word32 maxSz);
WOLFSSH_LOCAL int wolfSSH_SFTP_RecvLSTAT(WOLFSSH* ssh, int reqId, byte* data,
        word32 maxSz);
WOLFSSH_LOCAL int wolfSSH_SFTP_RecvSetSTAT(WOLFSSH* ssh, int reqId, byte* data,
        word32 maxSz);
WOLFSSH_LOCAL int wolfSSH_SFTP_RecvFSTAT(WOLFSSH* ssh, int reqId, byte* data,
        word32 maxSz);
WOLFSSH_LOCAL int wolfSSH_SFTP_RecvFSetSTAT(WOLFSSH* ssh, int reqId, byte* data, 
        word32 maxSz);

#ifndef NO_WOLFSSH_DIR
WOLFSSH_LOCAL int wolfSSH_SFTP_RecvOpenDir(WOLFSSH* ssh, int reqId, byte* data,
        word32 maxSz);
WOLFSSH_LOCAL int wolfSSH_SFTP_RecvReadDir(WOLFSSH* ssh, int reqId, byte* data,
        word32 maxSz);
WOLFSSH_LOCAL int wolfSSH_SFTP_RecvCloseDir(WOLFSSH* ssh, byte* handle,
        word32 handleSz);
#endif /* NO_WOLFSSH_DIR */

WOLFSSL_LOCAL int wolfSSH_SFTP_free(WOLFSSH* ssh);
WOLFSSH_LOCAL void wolfSSH_SFTP_ShowSizes(void);

#ifdef WOLFSSH_TEST_INTERNAL
    WOLFSSH_API int wolfSSH_TestSftpBufferSend(WOLFSSH* ssh,
            byte* data, word32 sz, word32 idx);
    WOLFSSH_API int wolfSSH_TestSftpBufferSendFinish(WOLFSSH* ssh,
            byte* data, word32 sz, word32* idx);
    WOLFSSH_API int wolfSSH_TestSftpRecvSizeCheck(int sz);
    WOLFSSH_API int wolfSSH_TestSftpDoName(WOLFSSH* ssh);
    WOLFSSH_API int wolfSSH_TestSftpGetHandle(WOLFSSH* ssh, byte* handle,
            word32* handleSz);
    WOLFSSH_API int wolfSSH_TestSftpSetAttributes(byte* buf, word32 bufSz,
            WS_SFTP_FILEATRB* atr);
    WOLFSSH_API int wolfSSH_TestSftpParseAttributes(byte* buf, word32 bufSz,
            WS_SFTP_FILEATRB* atr, word32* idx);
    WOLFSSH_API int wolfSSH_TestSftpSendCap(WOLFSSH* ssh, word32 cap);
    WOLFSSH_API int wolfSSH_TestSftpStallPending(WOLFSSH* ssh, word32 count);
    WOLFSSH_API int wolfSSH_TestSftpSendPacketType(WOLFSSH* ssh, byte type,
            byte* buf, word32 bufSz);
    #if !defined(NO_WOLFSSH_SERVER) && !defined(NO_FILESYSTEM)
        WOLFSSH_API int wolfSSH_SFTP_TestRecvStateInit(WOLFSSH* ssh);
        WOLFSSH_API const byte* wolfSSH_SFTP_TestRecvReply(WOLFSSH* ssh,
                word32* sz);
        WOLFSSH_API void wolfSSH_SFTP_TestRecvStateFree(WOLFSSH* ssh);
        WOLFSSH_API int wolfSSH_SFTP_TestRecvRealPath(WOLFSSH* ssh,
                int reqId, const byte* data, word32 sz);
        WOLFSSH_API int wolfSSH_SFTP_TestFileHandleCount(WOLFSSH* ssh);
        WOLFSSH_API int wolfSSH_SFTP_TestSetPreOpen(WOLFSSH* ssh,
                void (*cb)(void* ctx), void* ctx);
        #ifndef NO_WOLFSSH_DIR
            WOLFSSH_API int wolfSSH_SFTP_TestDirHandleCount(WOLFSSH* ssh);
        #endif
        #ifndef USE_WINDOWS_API
            WOLFSSH_API int wolfSSH_SFTP_TestInvalidateHeadFd(WOLFSSH* ssh);
        #endif
    #endif
    #if defined(WOLFSSL_NUCLEUS) && !defined(NO_WOLFSSH_MKTIME)
        WOLFSSH_API int wolfSSH_TestNucleusMonthFromDate(word16 d);
    #endif
#endif

#ifdef __cplusplus
}
#endif

#endif /* _WOLFSSH_WOLFSFTP_H_ */
