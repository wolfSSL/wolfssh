/* ssh.h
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
 * The ssh module contains the public API for wolfSSH.
 */


#ifndef _WOLFSSH_SSH_H_
#define _WOLFSSH_SSH_H_


#ifdef WOLFSSL_USER_SETTINGS
#include <wolfssl/wolfcrypt/settings.h>
#else
#include <wolfssl/options.h>
#endif
#include <wolfssl/wolfcrypt/types.h>
#include <wolfssh/settings.h>
#include <wolfssh/version.h>
#include <wolfssh/port.h>
#include <wolfssh/error.h>

#ifdef WOLFSSH_TPM
#include <wolftpm/tpm2_wrap.h>
#endif

#ifdef WOLFSSH_WINDOWS_CERT_STORE
/* The Windows certificate store API below uses wchar_t strings. */
#include <wchar.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif


typedef struct WOLFSSH_CTX WOLFSSH_CTX;
typedef struct WOLFSSH WOLFSSH;
typedef struct WOLFSSH_CHANNEL WOLFSSH_CHANNEL;


WOLFSSH_API int wolfSSH_Init(void);
WOLFSSH_API int wolfSSH_Cleanup(void);

/* debugging output functions */
WOLFSSH_API void wolfSSH_Debugging_ON(void);
WOLFSSH_API void wolfSSH_Debugging_OFF(void);

/* context functions */
WOLFSSH_API WOLFSSH_CTX* wolfSSH_CTX_new(byte side, void* heap);
WOLFSSH_API void wolfSSH_CTX_free(WOLFSSH_CTX* ctx);

/* ssh session functions */
WOLFSSH_API WOLFSSH* wolfSSH_new(WOLFSSH_CTX* ctx);
WOLFSSH_API void wolfSSH_free(WOLFSSH* ssh);

/* Services the connection: reads what is pending and flushes what is queued.
 * Returns WS_SUCCESS, or one of several non-fatal statuses that callers must
 * not treat as errors:
 *   WS_CHAN_RXD       channel data arrived; read it with wolfSSH_stream_read()
 *                     or wolfSSH_ChannelIdRead()
 *   WS_EXTDATA        extended (stderr) data arrived; drain it with
 *                     wolfSSH_ChannelIdReadExt()
 *   WS_EOF            the peer half-closed a channel; it sends no more data,
 *                     but the channel is still open for sending. Raised once,
 *                     on arrival, so an application that must not miss one
 *                     tests wolfSSH_ChannelGetEof() or takes the channel EOF
 *                     callback. Reply, if the protocol wants one, with
 *                     wolfSSH_ChannelSendEof(); the library does not.
 *   WS_CHANNEL_CLOSED the peer closed a channel, which has been retired
 *   WS_WANT_READ / WS_WANT_WRITE / WS_REKEYING
 *                     transient; call again
 * Take the event from the return, not from wolfSSH_get_error(). The return
 * names what arrived; wolfSSH_get_error() names what the transport did. On
 * any pass the two are independent: the return can carry an event while
 * wolfSSH_get_error() carries an owed or failed write. Read both, and treat
 * neither as a substitute for the other.
 * A want is transient either way: call again. A caller that tolerates only
 * WS_WANT_READ drops live sessions, since a queued write reports
 * WS_WANT_WRITE. A send that fails outright takes the return instead, since
 * the event it arrived with is moot once the transport is gone.
 * WS_CHANNEL_CLOSED and WS_FATAL_ERROR keep the return there.
 * Any other code is an error, either in the return itself or as
 * WS_FATAL_ERROR with the cause in wolfSSH_get_error() -- WS_DISCONNECT for
 * the peer's disconnect, which is how most sessions end.
 * To ask whether a write is still owed, call wolfSSH_OutputPending() rather
 * than reading a status: it answers after any return, including a success.
 * To ask whether a key exchange is in flight, call wolfSSH_RekeyPending()
 * rather than reading a status: it answers after any return.
 *
 * For WS_CHAN_RXD, WS_EXTDATA, WS_EOF, WS_SUCCESS and a WS_REKEYING that
 * displaced WS_SUCCESS or WS_CHAN_RXD, channelId (when not NULL) names the
 * channel the event belongs to. It is left alone for every other status,
 * WS_CHANNEL_CLOSED included; use wolfSSH_GetLastRxId() there.
 *
 * Note that after a peer half-close wolfSSH_stream_send() keeps working: the
 * library latches only the EOF it sends, not the one it receives. */
WOLFSSH_API int wolfSSH_worker(WOLFSSH* ssh, word32* channelId);
WOLFSSH_API int wolfSSH_GetLastRxId(WOLFSSH* ssh, word32* channelId);

/* Returns nonzero if a write is still owed. Session state. Output this side
 * holds back while it is keying does not count: it goes out with this
 * side's NEWKEYS. wolfSSH_shutdown() runs the exchange to deliver it; any
 * other teardown keeps calling wolfSSH_worker() while
 * wolfSSH_RekeyPending() is set. */
WOLFSSH_API int wolfSSH_OutputPending(const WOLFSSH* ssh);

/* Returns nonzero during a key exchange, the first one included, and 0
 * otherwise or when ssh is NULL. Only NEWKEYS from both sides clears it, so
 * it stays set after a failed exchange: end a loop on wolfSSH_worker().
 * A key exchange that wolfSSH_TriggerKeyExchange() asked for counts only
 * once its KEXINIT is sent. */
WOLFSSH_API int wolfSSH_RekeyPending(const WOLFSSH* ssh);

WOLFSSH_API int wolfSSH_set_fd(WOLFSSH* ssh, WS_SOCKET_T fd);
WOLFSSH_API WS_SOCKET_T wolfSSH_get_fd(const WOLFSSH* ssh);

WOLFSSH_API int wolfSSH_SetFilesystemHandle(WOLFSSH* ssh, void* handle);
WOLFSSH_API void* wolfSSH_GetFilesystemHandle(WOLFSSH* ssh);

/* data high water mark functions (RFC 4253 Sec 9). A NULL callback uses
 * the default, which asks for a key exchange with
 * wolfSSH_TriggerKeyExchange(). The callback runs inside a send or a
 * receive. */
typedef int (*WS_CallbackHighwater)(byte side, void* ctx);
WOLFSSH_API void wolfSSH_SetHighwaterCb(WOLFSSH_CTX* ctx, word32 level,
        WS_CallbackHighwater cb);
WOLFSSH_API void wolfSSH_SetHighwaterCtx(WOLFSSH* ssh, void* ctx);
WOLFSSH_API void* wolfSSH_GetHighwaterCtx(WOLFSSH* ssh);
WOLFSSH_API int wolfSSH_SetHighwater(WOLFSSH* ssh, word32 level);
WOLFSSH_API word32 wolfSSH_GetHighwater(WOLFSSH* ssh);
/* packet count high water mark functions (RFC 4344 Sec 3.1) */
WOLFSSH_API void wolfSSH_CTX_SetMsgHighwater(WOLFSSH_CTX* ctx, word32 level);
WOLFSSH_API void wolfSSH_SetMsgHighwater(WOLFSSH* ssh, word32 level);
WOLFSSH_API word32 wolfSSH_GetMsgHighwater(WOLFSSH* ssh);

WOLFSSH_API int wolfSSH_ReadKey_buffer_ex(const byte* in, word32 inSz, int format,
        byte** out, word32* outSz, const byte** outType, word32* outTypeSz,
        int isPrivate, void* heap);

WOLFSSH_API int wolfSSH_ReadKey_buffer(const byte* in, word32 inSz, int format,
        byte** out, word32* outSz, const byte** outType, word32* outTypeSz,
        void* heap);
/* As wolfSSH_ReadKey_buffer_ex(), with a passphrase as for
 * wolfSSH_ReadKey_file_ex(). */
WOLFSSH_API int wolfSSH_ReadKey_buffer_pass(const byte* in, word32 inSz,
        int format, byte** out, word32* outSz,
        const byte** outType, word32* outTypeSz, int isPrivate,
        const byte* passphrase, word32 passphraseSz, void* heap);
WOLFSSH_API int wolfSSH_ReadPublicKey_buffer(const byte* in, word32 inSz, int format,
        byte** out, word32* outSz, const byte** outType, word32* outTypeSz,
        void* heap);
WOLFSSH_API int wolfSSH_ReadKey_file(const char* name,
        byte** out, word32* outSz, const byte** outType, word32* outTypeSz,
        byte* isPrivate, void* heap);
/* As wolfSSH_ReadKey_file(), decrypting an encrypted OpenSSH private key
 * with passphrase (needs WOLFSSH_PBKDF_BCRYPT) into an unencrypted one.
 * Such a key with no passphrase or a wrong one is WS_KEY_PASSPHRASE_E.
 * Other keys ignore the passphrase. */
WOLFSSH_API int wolfSSH_ReadKey_file_ex(const char* name,
        byte** out, word32* outSz, const byte** outType, word32* outTypeSz,
        byte* isPrivate, const byte* passphrase, word32 passphraseSz,
        void* heap);

#if defined(WOLFSSH_CERTS) || defined(WOLFSSH_OSSH_CERTS)
/* Decodes a PEM/DER X.509 cert or OpenSSH cert line, detected from content.
 * Of several PEM certs, only the first is read. Caller frees out via heap; on
 * failure out params are cleared. An undecodable body gives WS_PARSE_E,
 * WS_BAD_FILE_E comes from _file alone. */
WOLFSSH_API int wolfSSH_ReadCert_buffer(const byte* in, word32 inSz,
        byte** out, word32* outSz, const byte** outType, word32* outTypeSz,
        byte* flavor, void* heap);
#if !defined(NO_FILESYSTEM) && !defined(WOLFSSH_USER_FILESYSTEM)
WOLFSSH_API int wolfSSH_ReadCert_file(const char* name,
        byte** out, word32* outSz, const byte** outType, word32* outTypeSz,
        byte* flavor, void* heap);
#endif
#endif /* WOLFSSH_CERTS || WOLFSSH_OSSH_CERTS */

/* SetAlgoList* validate the list, returning WS_SUCCESS, WS_INVALID_ALGO_ID for
 * a bad list, or WS_SSH_CTX_NULL_E / WS_SSH_NULL_E for a NULL ctx / ssh.
 * Unknown names are skipped, but every name must be 1 to 64 printable
 * US-ASCII bytes with no space and at most one '@', not first or last
 * (RFC 4251 Section 6, RFC 4250 Section 4.6).
 * Kex/Cipher/Mac reject NULL. Key accepts NULL only on a server, restoring the
 * default of deriving the host key list from the loaded private keys; a client
 * has no such fallback. KeyAccepted accepts NULL on either side, but that
 * empties the list rather than restoring a default: the server then advertises
 * an empty RFC 8308 "server-sig-algs", telling clients it accepts no signature
 * algorithms, which stops OpenSSH clients offering rsa-sha2-256/512. */
WOLFSSH_API int wolfSSH_CTX_SetAlgoListKex(WOLFSSH_CTX* ctx, const char* list);
WOLFSSH_API const char* wolfSSH_CTX_GetAlgoListKex(WOLFSSH_CTX* ctx);
WOLFSSH_API int wolfSSH_SetAlgoListKex(WOLFSSH* ssh, const char* list);
WOLFSSH_API const char* wolfSSH_GetAlgoListKex(WOLFSSH* ssh);

WOLFSSH_API int wolfSSH_CTX_SetAlgoListKey(WOLFSSH_CTX* ctx, const char* list);
WOLFSSH_API const char* wolfSSH_CTX_GetAlgoListKey(WOLFSSH_CTX* ctx);
WOLFSSH_API int wolfSSH_SetAlgoListKey(WOLFSSH* ssh, const char* list);
WOLFSSH_API const char* wolfSSH_GetAlgoListKey(WOLFSSH* ssh);

WOLFSSH_API int wolfSSH_CTX_SetAlgoListCipher(WOLFSSH_CTX* ctx,
        const char* list);
WOLFSSH_API const char* wolfSSH_CTX_GetAlgoListCipher(WOLFSSH_CTX* ctx);
WOLFSSH_API int wolfSSH_SetAlgoListCipher(WOLFSSH* ssh, const char* list);
WOLFSSH_API const char* wolfSSH_GetAlgoListCipher(WOLFSSH* ssh);

WOLFSSH_API int wolfSSH_CTX_SetAlgoListMac(WOLFSSH_CTX* ctx, const char* list);
WOLFSSH_API const char* wolfSSH_CTX_GetAlgoListMac(WOLFSSH_CTX* ctx);
WOLFSSH_API int wolfSSH_SetAlgoListMac(WOLFSSH* ssh, const char* list);
WOLFSSH_API const char* wolfSSH_GetAlgoListMac(WOLFSSH* ssh);

WOLFSSH_API int wolfSSH_CTX_SetAlgoListKeyAccepted(WOLFSSH_CTX* ctx,
        const char* list);
WOLFSSH_API const char* wolfSSH_CTX_GetAlgoListKeyAccepted(WOLFSSH_CTX* ctx);
WOLFSSH_API int wolfSSH_SetAlgoListKeyAccepted(WOLFSSH* ssh, const char* list);
WOLFSSH_API const char* wolfSSH_GetAlgoListKeyAccepted(WOLFSSH* ssh);

WOLFSSH_API int wolfSSH_CheckAlgoName(const char* name);

/* Strict KEX (Terrapin mitigation, CVE-2023-48795), enabled by default.
 * wolfSSH_new() copies the CTX setting, so a change affects only later
 * sessions. With it off, a session given the default cipher list leaves
 * chacha20-poly1305 out. The CTX calls return WS_BAD_ARGUMENT on NULL,
 * else the getter returns 1 or 0. wolfSSH_GetStrictKexNegotiated() returns
 * 1 if the session negotiated strict KEX, else 0, or WS_SSH_NULL_E on
 * NULL. */
WOLFSSH_API int wolfSSH_CTX_SetStrictKex(WOLFSSH_CTX* ctx, byte enable);
WOLFSSH_API int wolfSSH_CTX_GetStrictKex(WOLFSSH_CTX* ctx);
WOLFSSH_API int wolfSSH_GetStrictKexNegotiated(WOLFSSH* ssh);

WOLFSSH_API const char* wolfSSH_QueryKex(word32* idx);
WOLFSSH_API const char* wolfSSH_QueryKey(word32* idx);
WOLFSSH_API const char* wolfSSH_QueryCipher(word32* idx);
WOLFSSH_API const char* wolfSSH_QueryMac(word32* idx);

typedef enum WS_Text {
    WOLFSSH_TEXT_KEX_ALGO,
    WOLFSSH_TEXT_KEX_CURVE,
    WOLFSSH_TEXT_KEX_HASH,

    WOLFSSH_TEXT_CRYPTO_IN_CIPHER,
    WOLFSSH_TEXT_CRYPTO_IN_MAC,
    WOLFSSH_TEXT_CRYPTO_OUT_CIPHER,
    WOLFSSH_TEXT_CRYPTO_OUT_MAC,
} WS_Text;

/*
 * Outputs the c-string representation of the data entry identified by the id to
 * the character string str, writing no more than strSz bytes, including the
 * terminating null byte ('\0').
 *
 * Returns the number of characters written (excluding the null byte used to end
 * output to strings), unless the output was truncated, in which case the return
 * value is the number of characters (excluding the terminating null byte) which
 * would have been written to the final string if enough space had been
 * available.
 *
 * Thus, a return value of strSz or more means that the output was truncated.
 * This holds on every build. Unless ssh or str is NULL or strSz is 0, str is
 * always terminated; an unknown id, or a value not yet negotiated, gives an
 * empty string and returns 0.
 */

WOLFSSH_API size_t wolfSSH_GetText(WOLFSSH *ssh, WS_Text id, char *str,
        size_t strSz);

typedef void (*WS_CallbackKeyingCompletion)(void* ctx);
WOLFSSH_API void wolfSSH_SetKeyingCompletionCb(WOLFSSH_CTX* ctx,
        WS_CallbackKeyingCompletion cb);
WOLFSSH_API void wolfSSH_SetKeyingCompletionCbCtx(WOLFSSH* ssh,
        void* ctx);

#define WS_CHANNEL_ID_SELF 0
#define WS_CHANNEL_ID_PEER 1


typedef enum {
    WOLFSSH_SESSION_UNKNOWN = 0,
    WOLFSSH_SESSION_SHELL,
    WOLFSSH_SESSION_EXEC,
    WOLFSSH_SESSION_SUBSYSTEM,
    WOLFSSH_SESSION_TERMINAL,
} WS_SessionType;


typedef enum WS_FwdCbAction {
    WOLFSSH_FWD_LOCAL_SETUP,
    WOLFSSH_FWD_LOCAL_CLEANUP,
    WOLFSSH_FWD_REMOTE_SETUP,
    WOLFSSH_FWD_REMOTE_CLEANUP,
    WOLFSSH_FWD_CHANNEL_ID,
} WS_FwdCbAction;

typedef enum WS_FwdIoCbAction {
    WOLFSSH_FWD_IO_WRITE,
    WOLFSSH_FWD_IO_READ,
} WS_FwdIoCbAction;

typedef enum WS_FwdCbError {
    WS_FWD_SUCCESS,
    WS_FWD_SETUP_E,
    WS_FWD_NOT_AVAILABLE,
    WS_FWD_INVALID_ACTION,
    WS_FWD_PEER_E,
    WS_FWD_CONNECT_E, /* LOCAL_SETUP could not reach the destination */
} WS_FwdCbError;

#ifndef WS_FWD_PORT_CHECK
    /* Boundary of the WS_CallbackFwd return convention below; not an error
     * code. The lowest unprivileged port, and must stay above
     * WS_FWD_CONNECT_E. */
    #define WS_FWD_PORT_CHECK 1024
#endif
/* Fails to compile if WS_FWD_PORT_CHECK is in the WS_FwdCbError range. An
 * #if cannot see enum constants. */
typedef char WS_FwdPortCheckAboveErrors[
        (WS_FWD_PORT_CHECK > WS_FWD_CONNECT_E) ? 1 : -1];

/* Return value: below WS_FWD_PORT_CHECK is a WS_FwdCbError status
 * (WS_FWD_SUCCESS is success); at or above it is the unprivileged port a
 * WOLFSSH_FWD_REMOTE_SETUP allocated for a port-0 request, for the server to
 * report to the peer. A rejected port-0 setup gets a WOLFSSH_FWD_REMOTE_CLEANUP
 * even though the setup returned success. A WOLFSSH_FWD_LOCAL_SETUP failure
 * is refused as administratively prohibited, except WS_FWD_CONNECT_E, which
 * is refused as a failed connect (RFC 4254 section 5.1, reason 2). */
typedef int (*WS_CallbackFwd)(WS_FwdCbAction action, void* fwdCbCtx,
        const char* address, word32 port);
/* Reserved. wolfSSH_CTX_SetFwdCb() stores one of these, but nothing in the
 * library calls it: forwarded data moves through the channel API. The
 * parameter is kept so existing calls still compile. */
typedef int (*WS_CallbackFwdIO)(WS_FwdIoCbAction action, void* buf,
        word32 bufSz, void* fwdCbCtx);


WOLFSSH_API WOLFSSH_CHANNEL* wolfSSH_ChannelFwdNewLocal(WOLFSSH* ssh,
        const char* host, word32 hostPort, const char* origin,
        word32 originPort);
WOLFSSH_API WOLFSSH_CHANNEL* wolfSSH_ChannelFwdNewRemote(WOLFSSH* ssh,
        const char* host, word32 hostPort, const char* origin,
        word32 originPort);
WOLFSSH_API int wolfSSH_CTX_SetFwdCb(WOLFSSH_CTX* ctx,
        WS_CallbackFwd fwdCb, WS_CallbackFwdIO fwdIoCb);
WOLFSSH_API int wolfSSH_SetFwdCbCtx(WOLFSSH* ssh, void* ctx);
DEPRECATED WOLFSSH_API WOLFSSH_CHANNEL* wolfSSH_ChannelFwdNew(WOLFSSH* ssh,
        const char* host, word32 hostPort, const char* origin,
        word32 originPort);
DEPRECATED WOLFSSH_API int wolfSSH_ChannelSetFwdFd(WOLFSSH_CHANNEL* channel,
        int fwdFd);
DEPRECATED WOLFSSH_API int wolfSSH_ChannelGetFwdFd(
        const WOLFSSH_CHANNEL* channel);
/* Ask the peer to listen on bindAddr:bindPort and tunnel what arrives back as
 * "forwarded-tcpip" channels. Client-only, per RFC 4254 7.1. bindPort 0 asks
 * the peer to choose, and needs wantReply, since its reply is the only place
 * the bound port is named; without it the call returns WS_BAD_ARGUMENT.
 *
 * A client refuses any "forwarded-tcpip" open naming a bind it has not
 * registered, per RFC 4254 7.2, from the session's start rather than from the
 * first call here, so one that registers nothing refuses them all. A bind of
 * "", "*", "0.0.0.0", or an IPv6 any-address matches on port alone; anything
 * else must equal the address the peer reports. Register the spelling the peer
 * will echo back, or a wildcard: a peer that canonicalises the bind, answering
 * an open for "127.0.0.1" against a registered "localhost", has those opens
 * refused. wolfSSH_SetFwdRemoteMatch() relaxes this for peers that need it.
 *
 * One bindAddr:bindPort is one registration however often it is registered,
 * since it is one listener on the peer, so one cancel undoes it. That covers a
 * port-0 request the peer answers with a port already registered, and a repeat
 * the peer refuses because it already has that listener keeps what the first
 * request registered.
 *
 * Several requests can name one bind at once, and the last one sent governs.
 * Registering again while a cancel is outstanding brings the forward back as
 * the request goes out, and no answer to that older cancel takes it away
 * again, whatever order the peer answers in. A request one of these calls
 * makes from a callback it fires is no different: it goes out behind this
 * one, so it is the one that governs.
 *
 * WS_WANT_WRITE means the request is framed and goes out on the next flush,
 * with the forward registered. So does an error reported after the request
 * reached the peer: the highwater callback a send can fire runs once the last
 * byte is out, and its error is reported here. Retrying then is a repeat
 * setup, which is harmless. Only
 * an error that kept the request off the wire leaves nothing registered.
 *
 * Cancel takes the port the peer bound, which after a port-0 request is the
 * one it reported, not 0; the forward cannot be cancelled before that reply
 * arrives. The forward stops matching as the cancel goes out, so revoking one
 * never waits on the peer and an open racing it is refused. Without wantReply
 * that is the end of it. With it the registration is held until the peer
 * answers: a refusal leaves the listener up and puts the forward back, and a
 * confirmation drops it. With several cancels outstanding, every one of them
 * has to be refused for the forward to come back. */
WOLFSSH_API int wolfSSH_FwdRemoteSetup(WOLFSSH* ssh, const char* bindAddr,
        word32 bindPort, int wantReply);
WOLFSSH_API int wolfSSH_FwdRemoteCancel(WOLFSSH* ssh, const char* bindAddr,
        word32 bindPort, int wantReply);

/* How strictly an inbound "forwarded-tcpip" open must name a registration
 * made with wolfSSH_FwdRemoteSetup(). */
enum WS_FwdRemoteMatch {
    WOLFSSH_FWD_MATCH_STRICT = 0, /* bind and port, the default */
    WOLFSSH_FWD_MATCH_PORT   = 1, /* port alone, the bind is not compared */
    WOLFSSH_FWD_MATCH_OFF    = 2  /* accept any open, matching nothing */
};

/* Relax the match this session holds inbound "forwarded-tcpip" opens to. A
 * client matches them from the start, so a session that registered nothing
 * refuses them all; set this before the peer can send one.
 *
 * STRICT is the default and is what RFC 4254 7.2 asks for. PORT is for a peer
 * that rewrites the bind address it echoes back but keeps the port, which
 * STRICT refuses every open from. OFF accepts any "forwarded-tcpip" open, as
 * wolfSSH did before this check existed, leaving the channel-open policy
 * callback as the only thing standing between the peer and a new channel.
 *
 * Returns WS_BAD_ARGUMENT for a NULL session or an unknown setting. */
WOLFSSH_API int wolfSSH_SetFwdRemoteMatch(WOLFSSH* ssh, byte match);

WOLFSSH_API int wolfSSH_ChannelFree(WOLFSSH_CHANNEL* channel);
WOLFSSH_API int wolfSSH_ChannelGetId(WOLFSSH_CHANNEL* channel, word32* id,
        byte peer);
WOLFSSH_API WOLFSSH_CHANNEL* wolfSSH_ChannelFind(WOLFSSH* ssh, word32 id,
        byte peer);
WOLFSSH_API WOLFSSH_CHANNEL* wolfSSH_ChannelNext(WOLFSSH* ssh,
        WOLFSSH_CHANNEL* channel);
/* Drains buffered data from the named channel: returns 0 when empty, never
 * receives, never reports EOF. Carries wolfSSH_stream_read()'s window-adjust
 * contract but does not clear ssh->error on entry; check it after the call. */
WOLFSSH_API int wolfSSH_ChannelRead(WOLFSSH_CHANNEL* channel, byte* buf,
        word32 bufSz);
WOLFSSH_API int wolfSSH_ChannelSend(WOLFSSH_CHANNEL* channel, const byte* buf,
        word32 bufSz);
/* The Ext variants carry extended data (stderr) rather than normal data. See
 * wolfSSH_extended_data_read() below for the drain contract; these read and
 * write the named channel instead of the first one in the channel list. */
WOLFSSH_API int wolfSSH_ChannelReadExt(WOLFSSH_CHANNEL* channel, byte* buf,
        word32 bufSz);
WOLFSSH_API int wolfSSH_ChannelSendExt(WOLFSSH_CHANNEL* channel,
        const byte* buf, word32 bufSz);
/* Sends EOF then SSH_MSG_CHANNEL_CLOSE. The channel stays on the list, and the
 * pointer stays valid, until the peer's close arrives and wolfSSH_worker()
 * reports WS_CHANNEL_CLOSED. A walk with wolfSSH_ChannelNext() has to step
 * past a channel it has exited rather than re-read the head, which no longer
 * moves.
 *
 * A WS_WANT_WRITE means the teardown is incomplete: the close is only built
 * once the EOF is away, so call again until it reports something else. The
 * retry costs nothing, a bundled EOF is not sent twice. WS_SUCCESS means both
 * messages are bundled, not that they reached the peer. A channel whose open
 * the peer has not confirmed has no peer id to address and reports
 * WS_CHANNEL_NOT_CONF.
 *
 * A peer that never answers leaves the channel on the list for the life of
 * the session; there is no reclaim short of wolfSSH_free(). */
WOLFSSH_API int wolfSSH_ChannelExit(WOLFSSH_CHANNEL* channel);
/* Sends SSH_MSG_CHANNEL_EOF, closing the sending direction and leaving the
 * receiving direction open (the half-close of RFC 4254 section 5.3). Data
 * sends on the channel then fail with WS_EOF -- wolfSSH_ChannelSend(),
 * wolfSSH_stream_send() and the extended-data variants; requests, the exit
 * status and the teardown messages still go out. Reads work until the peer
 * sends its own EOF or closes. Idempotent: a second call puts no second EOF
 * on the wire.
 *
 * The library never answers a received EOF with one of its own. It reports it
 * as WS_EOF and through the channel EOF callback, and the application decides
 * whether to reply, with this call or wolfSSH_stream_send_eof().
 * wolfSSH_ChannelGetEof() is the durable check for a received EOF.
 * wolfSSH_ChannelExit() and wolfSSH_shutdown() send an EOF themselves while
 * tearing the channel down.
 *
 * Returns WS_SUCCESS, WS_BAD_ARGUMENT on a NULL channel,
 * WS_CHANNEL_NOT_CONF if the peer has not confirmed the channel open yet,
 * WS_REKEYING during a key exchange, WS_FATAL_ERROR with WS_DISCONNECT
 * latched once the session is over, or a send-path status such as
 * WS_WANT_WRITE. */
WOLFSSH_API int wolfSSH_ChannelSendEof(WOLFSSH_CHANNEL* channel);
WOLFSSH_API int wolfSSH_ChannelGetEof(WOLFSSH_CHANNEL* channel);
WOLFSSH_API const char* wolfSSH_ChannelGetType(
        const WOLFSSH_CHANNEL* channel);
WOLFSSH_API WS_SessionType wolfSSH_ChannelGetSessionType(
        const WOLFSSH_CHANNEL* channel);
WOLFSSH_API const char* wolfSSH_ChannelGetSessionCommand(
        const WOLFSSH_CHANNEL* channel);
WOLFSSH_API word32 wolfSSH_ChannelGetSessionCommandSz(
        const WOLFSSH_CHANNEL* channel);
WOLFSSH_API int wolfSSH_ChannelIsPty(const WOLFSSH_CHANNEL* channel);
/* Returns 1 once a shell, exec or subsystem request on the channel has been
 * answered CHANNEL_SUCCESS, 0 while none has been, and WS_BAD_ARGUMENT when
 * channel is NULL. Once it is set, a further session request is refused
 * without a shell, exec or subsystem callback being called, so those
 * callbacks always see it clear. */
WOLFSSH_API int wolfSSH_ChannelGetSessionGranted(
        const WOLFSSH_CHANNEL* channel);

/* Channel callbacks */
typedef int (*WS_CallbackChannelOpen)(WOLFSSH_CHANNEL* channel, void* ctx);
/* Policy callback for peer channel open requests. NOTE: with no callback,
 * a peer open that passes the built-in checks is ACCEPTED (forwarding types
 * fail closed without a forward callback). Built-in checks run before any
 * callback; among them, unknown types, a session open while a channel
 * exists, and wrong-direction opens (session and direct-tcpip on a client,
 * forwarded-tcpip and auth-agent on a server) are refused. */
WOLFSSH_API int wolfSSH_CTX_SetChannelOpenCb(WOLFSSH_CTX* ctx,
        WS_CallbackChannelOpen cb);
/* confCb and failCb run when the peer answers an open of ours. An answer for
 * a channel with no open outstanding is a protocol error: the session is
 * disconnected and neither callback runs. */
WOLFSSH_API int wolfSSH_CTX_SetChannelOpenRespCb(WOLFSSH_CTX* ctx,
        WS_CallbackChannelOpen confCb, WS_CallbackChannelOpen failCb);
WOLFSSH_API int wolfSSH_SetChannelOpenCtx(WOLFSSH* ssh, void* ctx);
WOLFSSH_API void* wolfSSH_GetChannelOpenCtx(WOLFSSH* ssh);

typedef int (*WS_CallbackChannelReq)(WOLFSSH_CHANNEL* channel, void* ctx);
WOLFSSH_API int wolfSSH_CTX_SetChannelReqShellCb(WOLFSSH_CTX* ctx,
        WS_CallbackChannelReq cb);
WOLFSSH_API int wolfSSH_CTX_SetChannelReqExecCb(WOLFSSH_CTX* ctx,
        WS_CallbackChannelReq cb);
WOLFSSH_API int wolfSSH_CTX_SetChannelReqSubsysCb(WOLFSSH_CTX* ctx,
        WS_CallbackChannelReq cb);
WOLFSSH_API int wolfSSH_SetChannelReqCtx(WOLFSSH* ssh, void* ctx);
WOLFSSH_API void* wolfSSH_GetChannelReqCtx(WOLFSSH* ssh);

/* What a request callback decides. UNHANDLED is what a missing callback
 * answers, and leaves the request to the built-in handling.
 *
 * Note that 0 is UNHANDLED here, where the older request callbacks above
 * read a 0 return as acceptance. A callback of this family returns one of
 * these three and not WS_SUCCESS: returning 0 out of habit leaves the
 * request to the handling below, which refuses a type the library does
 * not know. */
typedef enum WS_ReqCbResult {
    WOLFSSH_REQ_UNHANDLED = 0,
    WOLFSSH_REQ_ACCEPT,
    WOLFSSH_REQ_REJECT
} WS_ReqCbResult;

/* Consulted first for every channel request, ahead of the three callbacks
 * above and of the built-in handling, so a request with no callback of its
 * own -- env, pty-req, window-change, exit-status, auth-agent-req, or a
 * type the library does not know -- can be granted or refused by policy.
 * type is the request name as it arrived, typeSz bytes, and data is the
 * request's type-specific part, dataSz bytes, for the callback to parse.
 * Neither is NUL terminated, and a name may hold any byte, so a policy
 * matches on typeSz bytes rather than with the string functions.
 * wantReply is what the peer asked for, before the library clears it for
 * the types RFC 4254 never answers.
 *
 * A client refuses shell, exec, subsystem and pty-req before this callback
 * sees them; those ask a server to set up a session.
 *
 * ACCEPT and REJECT settle the request, and the shell, exec and subsystem
 * callbacks are not consulted. The library still parses and records what
 * it needs from a request it knows, so a session request accepted here
 * sets the channel's session type and the modes of an accepted pty-req are
 * kept. A request that does not fit its type, and a shell, exec or
 * subsystem request on a channel that already has one granted, are refused
 * whatever the callback said. A type the library does not know is answered
 * CHANNEL_SUCCESS on ACCEPT, where it is otherwise refused. Shares the
 * channel request context.
 *
 * The callback may free the channel it was handed, with
 * wolfSSH_ChannelFree(). The request ends there whatever the answer: the
 * type is not handled, and a request wanting a reply has nothing left to
 * answer on, so it fails with WS_INVALID_CHANID.
 *
 * type and data point into the session's input buffer and are good only
 * for the length of the call, so a callback keeping either copies it.
 * The packet is still being parsed, so the callback must not re-enter
 * the receive side of the library on this session -- wolfSSH_worker(),
 * wolfSSH_stream_read(), wolfSSH_accept(), the SFTP calls -- which may
 * grow or compact that buffer and leave both pointers behind. */
typedef int (*WS_CallbackChannelReqAny)(WOLFSSH_CHANNEL* channel,
        const byte* type, word32 typeSz, const byte* data, word32 dataSz,
        int wantReply, void* ctx);
WOLFSSH_API int wolfSSH_CTX_SetChannelReqAnyCb(WOLFSSH_CTX* ctx,
        WS_CallbackChannelReqAny cb);

/* Application-driven channel handling, server side, off by default.
 *
 * Off, wolfSSH_accept() runs the session state machine through to an
 * established session with the first channel open, as it always has, and a
 * shell, exec, or subsystem request with no callback registered for it is
 * accepted.
 *
 * On, wolfSSH_accept() returns WS_SUCCESS as soon as the user has
 * authenticated, and the application owns every channel from there, driving
 * the session with wolfSSH_worker() and the callbacks above. A shell, exec,
 * or subsystem request with no callback registered is then rejected: with
 * accept() already returned, nothing is left to service it.
 *
 * Set it on the context before wolfSSH_new(), or on a session before the
 * first wolfSSH_accept() call. Turning it on later still applies to the
 * channel requests that follow, but it cannot move where accept() returns
 * on a session that has already gone past the user-auth stop.
 *
 * accept() never reaches the built-in SCP entry point in this mode, so
 * WS_SCP_INIT is off the table. wolfSSH_SFTP_accept() still serves, but only
 * a session channel the subsystem callback granted sftp on; called ahead of
 * that it returns WS_INVALID_STATE_E without recording an error. A pending
 * want-read or want-write is still cleared, as on any other call. */
WOLFSSH_API int wolfSSH_CTX_SetAppChannels(WOLFSSH_CTX* ctx, byte enable);
WOLFSSH_API int wolfSSH_SetAppChannels(WOLFSSH* ssh, byte enable);

typedef int (*WS_CallbackChannelEof)(WOLFSSH_CHANNEL* channel, void* ctx);
WOLFSSH_API int wolfSSH_CTX_SetChannelEofCb(WOLFSSH_CTX* ctx,
        WS_CallbackChannelEof cb);
WOLFSSH_API int wolfSSH_SetChannelEofCtx(WOLFSSH* ssh, void* ctx);
WOLFSSH_API void* wolfSSH_GetChannelEofCtx(WOLFSSH* ssh);

typedef int (*WS_CallbackChannelClose)(WOLFSSH_CHANNEL* channel, void* ctx);
WOLFSSH_API int wolfSSH_CTX_SetChannelCloseCb(WOLFSSH_CTX* ctx,
        WS_CallbackChannelClose cb);
WOLFSSH_API int wolfSSH_SetChannelCloseCtx(WOLFSSH* ssh, void* ctx);
WOLFSSH_API void* wolfSSH_GetChannelCloseCtx(WOLFSSH* ssh);

WOLFSSH_API int wolfSSH_get_error(const WOLFSSH* ssh);
WOLFSSH_API const char* wolfSSH_get_error_name(const WOLFSSH* ssh);
WOLFSSH_API const char* wolfSSH_ErrorToName(int err);

/* TPM 2.0 integration related functions */
#ifdef WOLFSSH_TPM
WOLFSSH_API void wolfSSH_SetTpmDev(WOLFSSH* ssh, WOLFTPM2_DEV* dev);
WOLFSSH_API void wolfSSH_SetTpmKey(WOLFSSH* ssh, WOLFTPM2_KEY* key);
WOLFSSH_API void* wolfSSH_GetTpmDev(WOLFSSH* ssh);
WOLFSSH_API void* wolfSSH_GetTpmKey(WOLFSSH* ssh);
WOLFSSH_API int wolfSSH_CTX_UseTpmHostKey(WOLFSSH_CTX* ctx,
        WOLFTPM2_DEV* dev, WOLFTPM2_KEY* key);
#endif /* WOLFSSH_TPM */

/* I/O callbacks */
typedef int (*WS_CallbackIORecv)(WOLFSSH* ssh, void* buf, word32 sz,
        void* ctx);
typedef int (*WS_CallbackIOSend)(WOLFSSH* ssh, void* buf, word32 sz,
        void* ctx);
WOLFSSH_API void wolfSSH_SetIORecv(WOLFSSH_CTX* ctx, WS_CallbackIORecv cb);
WOLFSSH_API void wolfSSH_SetIOSend(WOLFSSH_CTX* ctx, WS_CallbackIOSend cb);
WOLFSSH_API void wolfSSH_SetIOReadCtx(WOLFSSH* ssh, void* ctx);
WOLFSSH_API void wolfSSH_SetIOWriteCtx(WOLFSSH* ssh, void* ctx);
WOLFSSH_API void* wolfSSH_GetIOReadCtx(WOLFSSH* ssh);
WOLFSSH_API void* wolfSSH_GetIOWriteCtx(WOLFSSH* ssh);

/* Global Request callbacks */
typedef int (*WS_CallbackGlobalReq)(WOLFSSH* ssh, void* buf, word32 sz,
        int reply, void* ctx);
WOLFSSH_API void wolfSSH_SetGlobalReq(WOLFSSH_CTX* ctx,
        WS_CallbackGlobalReq cb);
WOLFSSH_API void wolfSSH_SetGlobalReqCtx(WOLFSSH* ssh, void* ctx);
WOLFSSH_API void *wolfSSH_GetGlobalReqCtx(WOLFSSH* ssh);
/* Consulted first for a global request, ahead of the forward callback
 * that answers tcpip-forward and cancel-tcpip-forward and of the callback
 * above that answers the rest, but for the two requests named below.
 * name is the request name as it arrived, nameSz bytes, and data is the
 * request's type-specific part, dataSz bytes, for the callback to parse,
 * so a tcpip-forward naming a port can be set up from here without a
 * forward callback. Neither is NUL terminated, and a name may hold any
 * byte, so a policy matches on nameSz bytes rather than with the string
 * functions. UNHANDLED leaves the request to those callbacks. ACCEPT and
 * REJECT settle it, and no other callback is consulted; the reply, when
 * one is wanted, is REQUEST_SUCCESS or REQUEST_FAILURE.
 *
 * Two requests never reach this callback, both per RFC 4254 7.1. A
 * tcpip-forward asking for port 0 is answered with the port bound, which
 * only the forward callback can report, so it is left to the handling
 * that can bind it; so is one whose body does not parse, having no port
 * to read. Were a policy asked about either, a grant would have to be
 * refused once the policy had already bound a listener. And a client
 * answers tcpip-forward and cancel-tcpip-forward with a failure, in any
 * build, whatever a policy would make of them.
 *
 * Shares the global request context.
 *
 * name and data point into the session's input buffer and are good only
 * for the length of the call, so a callback keeping either copies it.
 * The packet is still being parsed, so the callback must not re-enter
 * the receive side of the library on this session -- wolfSSH_worker(),
 * wolfSSH_stream_read(), wolfSSH_accept(), the SFTP calls -- which may
 * grow or compact that buffer and leave both pointers behind. */
typedef int (*WS_CallbackGlobalReqAny)(WOLFSSH* ssh, const byte* name,
        word32 nameSz, const byte* data, word32 dataSz, int wantReply,
        void* ctx);
WOLFSSH_API int wolfSSH_CTX_SetGlobalReqAnyCb(WOLFSSH_CTX* ctx,
        WS_CallbackGlobalReqAny cb);
typedef int (*WS_CallbackReqSuccess)(WOLFSSH* ssh, void* buf, word32 sz,
        void* ctx);
WOLFSSH_API void wolfSSH_SetReqSuccess(WOLFSSH_CTX* ctx,
        WS_CallbackReqSuccess cb);
WOLFSSH_API void wolfSSH_SetReqSuccessCtx(WOLFSSH* ssh, void * ctx);
WOLFSSH_API void* wolfSSH_GetReqSuccessCtx(WOLFSSH* ssh);
typedef int (*WS_CallbackReqFailure)(WOLFSSH* ssh, void* buf, word32 sz,
        void* ctx);
WOLFSSH_API void wolfSSH_SetReqFailure(WOLFSSH_CTX * ctx,
        WS_CallbackReqSuccess cb);
WOLFSSH_API void wolfSSH_SetReqFailureCtx(WOLFSSH * ssh, void * ctx);
WOLFSSH_API void *wolfSSH_GetReqFailureCtx(WOLFSSH * ssh);

/* User Authentication callback */
typedef struct WS_UserAuthData_Password {
    const byte* password;
    word32 passwordSz;
    /* The following are present for future use. */
    byte hasNewPassword;
    const byte* newPassword;
    word32 newPasswordSz;
} WS_UserAuthData_Password;

#ifdef WOLFSSH_KEYBOARD_INTERACTIVE
typedef struct WS_UserAuthData_Keyboard {
    word32 promptCount;
    word32 responseCount;
    word32 promptNameSz;
    word32 promptInstructionSz;
    word32 promptLanguageSz;
    byte* promptName;
    byte* promptInstruction;
    byte* promptLanguage;
    word32* promptLengths;
    word32* responseLengths;
    byte* promptEcho;
    byte** responses;
    byte** prompts;
} WS_UserAuthData_Keyboard;
#endif

#ifdef WOLFSSH_OSSH_CERTS
/* OpenSSH certificate permit-* extensions, as bits of permits below. */
#define WOLFSSH_OSSH_PERMIT_X11_FWD   0x01 /* permit-X11-forwarding */
#define WOLFSSH_OSSH_PERMIT_AGENT_FWD 0x02 /* permit-agent-forwarding */
#define WOLFSSH_OSSH_PERMIT_PORT_FWD  0x04 /* permit-port-forwarding */
#define WOLFSSH_OSSH_PERMIT_PTY       0x08 /* permit-pty */
#define WOLFSSH_OSSH_PERMIT_USER_RC   0x10 /* permit-user-rc */
#endif

typedef struct WS_UserAuthData_PublicKey {
    const byte* dataToSign;
    const byte* publicKeyType;
    word32 publicKeyTypeSz;
    const byte* publicKey;
    word32 publicKeySz;
    const byte* privateKey;
    word32 privateKeySz;
    byte hasSignature;
    const byte* signature;
    word32 signatureSz;
    byte isCert:1;
    word32 dataToSignSz; /* signed request length; 0 = derive from the fields */
#ifdef WOLFSSH_OSSH_CERTS
    /* Set while isOsshCert; the callback must trust-check caKey. Keep last so
     * the members above hold their offsets in both builds. */
    byte isOsshCert:1;
    const byte* caKey;
    word32 caKeySz;
    const byte* principals;
    word32 principalsSz;
    word64 validAfter;  /* epoch seconds */
    word64 validBefore;
    /* NULL when absent; sourceAddress is a comma-separated CIDR list. */
    const byte* forceCommand;
    word32 forceCommandSz;
    const byte* sourceAddress;
    word32 sourceAddressSz;
    /* WOLFSSH_OSSH_PERMIT_* bits; an absent extension denies its feature.
     * The library does not enforce them; the application must. */
    byte permits;
#endif /* WOLFSSH_OSSH_CERTS */
} WS_UserAuthData_PublicKey;

typedef struct WS_UserAuthData {
    byte type;
    const byte* username;
    word32 usernameSz;
    const byte* serviceName;
    word32 serviceNameSz;
    const byte* authName;
    word32 authNameSz;
    union {
        WS_UserAuthData_Password password;
        WS_UserAuthData_PublicKey publicKey;
#ifdef WOLFSSH_KEYBOARD_INTERACTIVE
        WS_UserAuthData_Keyboard keyboard;
#endif
    } sf;
} WS_UserAuthData;

/* User Authentication Callback
 *
 * A server-side callback that decides whether to authenticate a client.
 * Return WOLFSSH_USERAUTH_SUCCESS only on a positive authentication
 * decision. WOLFSSH_USERAUTH_PARTIAL_SUCCESS reports that one factor of
 * a multi-method authentication passed, WOLFSSH_USERAUTH_SUCCESS_ANOTHER
 * reports that a keyboard-interactive round passed and asks for the next
 * round (its WOLFSSH_USERAUTH_KEYBOARD_SETUP call starts from cleared
 * keyboard fields), WOLFSSH_USERAUTH_WOULD_BLOCK asks for the request to be
 * retried, and WOLFSSH_USERAUTH_REJECTED is a hard rejection: the server
 * answers with USERAUTH_FAILURE, then ends the session. Any other value
 * is treated as an ordinary failure.
 *
 * WARNING: WOLFSSH_USERAUTH_SUCCESS has the value 0, the same as
 * WS_SUCCESS and the C "no error" idiom. A bare "return 0;", a forwarded
 * WS_SUCCESS from a helper, or a fall-through default of 0 silently
 * authenticates the client. Return WOLFSSH_USERAUTH_FAILURE for any
 * authType or code path the callback does not explicitly handle.
 *
 * For WOLFSSH_USERAUTH_PUBLICKEY, the callback must check the offered
 * public key against the user's authorized keys; returning success on an
 * unchecked key authorizes an attacker-supplied key. The library verifies
 * the signature, not the key's authorization.
 *
 * On a client it supplies credentials. Of the server's methods, the key is
 * tried once, then keyboard-interactive and password up to three times
 * each; a decline moves on, and authData->type holds the methods left.
 * Keyboard-interactive is requested without asking the callback, and
 * declining its prompts ends authentication.
 *
 * Compare secrets with wolfSSH_ConstantCompare(), not memcmp(). */
typedef int (*WS_CallbackUserAuth)(byte authType, WS_UserAuthData* authData,
        void* ctx);
WOLFSSH_API void wolfSSH_SetUserAuth(WOLFSSH_CTX* ctx, WS_CallbackUserAuth cb);
typedef int (*WS_CallbackUserAuthTypes)(WOLFSSH* ssh, void* ctx);
WOLFSSH_API void wolfSSH_SetUserAuthTypes(WOLFSSH_CTX* ctx,
    WS_CallbackUserAuthTypes cb);
WOLFSSH_API void wolfSSH_SetUserAuthCtx(WOLFSSH* ssh, void* userAuthCtx);
WOLFSSH_API void* wolfSSH_GetUserAuthCtx(WOLFSSH* ssh);

typedef int (*WS_CallbackUserAuthResult)(byte result,
        WS_UserAuthData* authData, void* userAuthResultCtx);
WOLFSSH_API void wolfSSH_SetUserAuthResult(WOLFSSH_CTX* ctx,
        WS_CallbackUserAuthResult cb);
WOLFSSH_API void wolfSSH_SetUserAuthResultCtx(WOLFSSH* ssh,
        void* userAuthResultCtx);
WOLFSSH_API void* wolfSSH_GetUserAuthResultCtx(WOLFSSH* ssh);

/* Compares len bytes of a and b in time that depends only on len, using
 * wolfCrypt's wc_ConstantCompare() where the wolfSSL build provides it.
 * Returns 0 when they match, nonzero when they differ, and WS_BAD_ARGUMENT
 * for a NULL a or b or a len over INT_MAX. Intended for userauth callbacks
 * comparing passwords, responses or digests; check lengths separately, as
 * the compare cannot hide them. */
WOLFSSH_API int wolfSSH_ConstantCompare(const byte* a, const byte* b,
        word32 len);

/* Public Key Check Callback
 *
 * A client-side callback that decides whether to trust the server's host
 * key, the client's only defense against a man-in-the-middle. Return 0 to
 * accept the key; return non-zero to reject it and fail the key exchange.
 *
 * WARNING: 0 accepts, so a stub that defaults to "return 0;" accepts any
 * server host key and defeats MITM protection. The callback must match
 * the key against a trust store, e.g. a known-hosts list; see
 * ClientPublicKeyCheck() in the examples. If no callback is registered,
 * the host key is rejected (WS_PUBKEY_REJECTED_E). */
typedef int (*WS_CallbackPublicKeyCheck)(const byte* publicKey,
        word32 publicKeySz, void* ctx);
WOLFSSH_API void wolfSSH_CTX_SetPublicKeyCheck(WOLFSSH_CTX* ctx,
                                               WS_CallbackPublicKeyCheck cb);
WOLFSSH_API void wolfSSH_SetPublicKeyCheckCtx(WOLFSSH* ssh,
        void* publicKeyCheckCtx);
WOLFSSH_API void* wolfSSH_GetPublicKeyCheckCtx(WOLFSSH* ssh);

WOLFSSH_API int wolfSSH_SetUsernameRaw(WOLFSSH* ssh, const byte* username,
        word32 usernameSz);
WOLFSSH_API int wolfSSH_SetUsername(WOLFSSH* ssh, const char* username);
WOLFSSH_API char* wolfSSH_GetUsername(WOLFSSH* ssh);

WOLFSSH_API int wolfSSH_CTX_SetBanner(WOLFSSH_CTX* ctx, const char* newBanner);
/* ProtoIdStr is checked for validity and will be rejected unless
 * it adheres to these criteria:
 * MUST begin with "SSH-2.0-"
 * MUST be between 11 and 255 bytes in length, counting the "SSH-2.0-"
 *     prefix and the trailing "\r\n"
 * MUST end with '\r\n'
 * MUST carry only printable US-ASCII (0x20 - 0x7e) in the body, which
 *     rules out an embedded '\r' or '\n'
 * MUST NOT begin the body with a space; RFC 4253 section 4.2 reads the
 *     body as softwareversion [SP comments], so a leading space would
 *     make softwareversion empty. A space later in the body is accepted
 *     and starts the optional comments field.
 * MUST NOT carry a '-' in softwareversion, the body up to the first
 *     space (RFC 4253 section 4.2). The comments may carry one.
 * If these are not adhered to the function will return WS_BAD_ARGUMENT
 * and not load the ProtoId into the WOLFSSH_CTX struct.
 * ProtoIdStr is stored by reference and is not copied, so it must remain
 * valid and unmodified for the lifetime of the WOLFSSH_CTX. It is validated
 * once, here; a later in-place rewrite of the buffer is not revalidated. */
WOLFSSH_API int wolfSSH_CTX_SetSshProtoIdStr(WOLFSSH_CTX* ctx,
        const char* protoIdStr);
/* Set the server-side limit on failed userauth attempts per connection. The
 * default is DEFAULT_MAX_AUTH_ATTEMPTS (6), the same value as the OpenSSH
 * MaxAuthTries default. When the limit is reached the server sends an
 * SSH_MSG_DISCONNECT and drops the connection. A value <= 0 restores the
 * built-in default; there is no "unlimited" setting. Every request that does
 * not fully authenticate is charged, including a partial success; only the
 * opening "none" probe clients use to learn the method list is exempt.
 * The WOLFSSH setter overrides the value inherited from the CTX for one
 * session; the getters return the current value or WS_BAD_ARGUMENT. */
WOLFSSH_API int wolfSSH_CTX_SetMaxAuthAttempts(WOLFSSH_CTX* ctx, int value);
WOLFSSH_API int wolfSSH_CTX_GetMaxAuthAttempts(WOLFSSH_CTX* ctx);
WOLFSSH_API int wolfSSH_SetMaxAuthAttempts(WOLFSSH* ssh, int value);
WOLFSSH_API int wolfSSH_GetMaxAuthAttempts(WOLFSSH* ssh);
WOLFSSH_API int wolfSSH_CTX_UsePrivateKey_buffer(WOLFSSH_CTX* ctx,
                                                 const byte* in, word32 inSz,
                                                 int format);
#ifdef WOLFSSH_CERTS
    /* Takes the leaf; of several PEM certs, only the first is read. The
     * trusted form is for root CAs, so it is declined here. */
    WOLFSSH_API int wolfSSH_CTX_UseCert_buffer(WOLFSSH_CTX* ctx,
            const byte* cert, word32 certSz, int format);
    /* Loads every PEM cert, plain or trusted (wolfSSL 5.8.0+), so a bundle
     * installs all its CAs. A failing block is skipped; no CA fails the call. */
    WOLFSSH_API int wolfSSH_CTX_AddRootCert_buffer(WOLFSSH_CTX* ctx,
            const byte* cert, word32 certSz, int format);
    #if !defined(NO_FILESYSTEM) && !defined(WOLFSSH_USER_FILESYSTEM)
    /* PEM or DER is detected from the file's content. */
    WOLFSSH_API int wolfSSH_CTX_UseCert_file(WOLFSSH_CTX* ctx,
            const char* name);
    WOLFSSH_API int wolfSSH_CTX_AddRootCert_file(WOLFSSH_CTX* ctx,
            const char* name);
    #endif
    #ifdef WOLFSSH_WINDOWS_CERT_STORE
    /* Use the certificate with Common Name subjectName, and its private
     * key, from the storeName system certificate store as the host key.
     * subjectName may carry a "CN=" prefix and matches in full, case
     * insensitively. dwFlags selects the store location and must hold
     * only CERT_SYSTEM_STORE_* location bits, e.g.
     * CERT_SYSTEM_STORE_CURRENT_USER; control flags such as
     * CERT_STORE_DELETE_FLAG are rejected with WS_BAD_ARGUMENT. The store
     * is opened read-only. When no time-valid certificate with a usable
     * private key matches, the call fails with WS_CERT_EXPIRED_E; define
     * WOLFSSH_CERT_STORE_ALLOW_EXPIRED to instead select an expired or
     * not-yet-valid certificate with a usable key, preferring expired over
     * not yet valid and then the latest NotAfter (the fallback is logged,
     * but only in builds with logging compiled in, DEBUG_WOLFSSH or
     * WOLFSSH_SSHD). A mixed configuration -- a file- or TPM-based host
     * key or host certificate already loaded for the same algorithm -- is
     * rejected with WS_BAD_ARGUMENT in both load orders; replacing a
     * previously loaded store key is allowed.
     * Returns WS_SUCCESS on success, WS_BAD_ARGUMENT on a NULL argument,
     * bad dwFlags, or an unsupported/mixed key configuration, WS_BAD_FILE_E
     * when the store cannot be opened, WS_CRYPTO_FAILED when certificates
     * match but none has a private key that is both accessible (check key
     * permissions for the service account) and enrolled for signing
     * (the log distinguishes the two), WS_CERT_EXPIRED_E when only certificates
     * outside their validity period match (see above), WS_CTX_KEY_COUNT_E
     * when two key slots are not free, WS_MEMORY_E on an allocation
     * failure, and WS_FATAL_ERROR when no certificate matches; on any
     * failure the context is left unchanged. */
    WOLFSSH_API int wolfSSH_CTX_UsePrivateKey_fromStore(WOLFSSH_CTX* ctx,
            const wchar_t* storeName, word32 dwFlags,
            const wchar_t* subjectName);
    /* Report the certificate a loaded cert-store host key is bound to, so
     * an application can offer it for certificate user auth. cert/certSz
     * point at DER owned by the CTX and algoName at the static x509v3
     * algorithm name; each out pointer may be NULL. When several store
     * credentials are loaded, the first x509v3 slot in load order is
     * returned -- there is no per-algorithm selector, so only one store
     * credential can be offered and the load order decides which. Returns
     * WS_SUCCESS, WS_BAD_ARGUMENT on a NULL ctx, or WS_FATAL_ERROR when no
     * cert-store-backed x509v3 slot exists. */
    WOLFSSH_API int wolfSSH_CTX_GetCertStoreCert(WOLFSSH_CTX* ctx,
            const byte** cert, word32* certSz, const char** algoName);
    #endif
#endif /* WOLFSSH_CERTS */
WOLFSSH_API int wolfSSH_CTX_SetWindowPacketSize(WOLFSSH_CTX* ctx,
        word32 windowSz, word32 maxPacketSz);

WOLFSSH_API int wolfSSH_accept(WOLFSSH* ssh);
WOLFSSH_API int wolfSSH_connect(WOLFSSH* ssh);
/* Tears down the first channel in the list, and flushes whatever a short
 * send left queued, not just a disconnect of ours: a rejected auth's
 * USERAUTH_FAILURE, and a CHANNEL_CLOSE whose channel was retired the
 * moment it was bundled, have nothing else left to carry the retry. That
 * flush can be short too, so a WS_WANT_WRITE from here may be owed to it
 * rather than to the teardown sends; either way the caller retries.
 * The read for the peer's close reply can leave output queued behind it,
 * which reports WS_WANT_WRITE as well; a send that failed outright there
 * takes the return on the next call. During this side's rekey the teardown
 * is held until this side's NEWKEYS, so it runs the exchange until then;
 * a want from there is retried the same way. Once the peer has
 * disconnected, only our own queued disconnect still goes out, per the
 * comment below. */
WOLFSSH_API int wolfSSH_shutdown(WOLFSSH* ssh);
/* A disconnect, sent or received, ends the session. Nothing more goes out:
 * wolfSSH_shutdown() above this comment, and every send call below it,
 * report WS_DISCONNECT from then on, as do wolfSSH_accept(),
 * wolfSSH_connect() and wolfSSH_worker(). None of the three flushes a
 * disconnect of ours left queued by a short send; wolfSSH_shutdown() or
 * another wolfSSH_SendDisconnect() owns that. Inbound traffic is dropped:
 * the receive path skips every message but a DISCONNECT, so late channel
 * data is discarded and the channel callbacks stop firing. Reads are not
 * gated, so channel data that arrived before the disconnect can still be
 * drained; wolfSSH_stream_read() and wolfSSH_stream_peek() report
 * WS_DISCONNECT once their buffer runs dry. A CHANNEL_EOF received on that
 * channel is drained the same way, and is the one reported when both are
 * pending. RFC 4253 section 11.1. */
WOLFSSH_API int wolfSSH_stream_peek(WOLFSSH* ssh, byte* buf, word32 bufSz);
/* Returns the bytes read; the next read clears the status. WS_WANT_WRITE
 * from wolfSSH_get_error() means the adjust is queued; it goes out on the
 * next send or the next wolfSSH_worker(). Others failed. */
WOLFSSH_API int wolfSSH_stream_read(WOLFSSH* ssh, byte* buf, word32 bufSz);
/* Return the bytes framed, which may still be queued. WS_WANT_WRITE or a
 * rekey in progress means none of buf was taken; send it again. */
WOLFSSH_API int wolfSSH_stream_send(WOLFSSH* ssh, byte* buf, word32 bufSz);
WOLFSSH_API int wolfSSH_extended_data_send(WOLFSSH* ssh, byte* buf, word32 bufSz);
/* Half-closes the first channel in the list. Returns WS_REKEYING during a
 * key exchange. */
WOLFSSH_API int wolfSSH_stream_send_eof(WOLFSSH* ssh);
/* Sends exit-status with status, eow@openssh.com, EOF and close on the
 * first channel. A client sends no exit-status, since the command runs on
 * the server (RFC 4254 section 6.10), and ignores status. */
WOLFSSH_API int wolfSSH_stream_exit(WOLFSSH* ssh, int status);
/* Reads the buffered stderr of the first channel in the channel list into out;
 * returns the number of bytes read (>= 0) or a negative WS_ error. outSz of 0
 * is WS_BAD_ARGUMENT. This is the stderr counterpart of wolfSSH_stream_read(),
 * and reads the same channel it does.
 *
 * Apps MUST drain stderr: it shares the channel receive window with stdout
 * (RFC 4254 5.2) and the window is only replenished here, so unread stderr
 * eventually stalls the channel. Call after wolfSSH_stream_read() returns
 * WS_EXTDATA, until this returns 0.
 *
 * A session with more than one open channel cannot be served by this pair:
 * wolfSSH_stream_read() reports data, normal or extended, only for the first
 * channel and fails with WS_ERROR on anything else. Read those channels with
 * wolfSSH_ChannelIdRead() and wolfSSH_ChannelIdReadExt(), which name the
 * channel, and drain each one's stderr for the same reason;
 * wolfSSH_worker() names the channel the extended data arrived on when it
 * returns WS_EXTDATA.
 *
 * Draining sends the peer a window adjust. On a non-blocking socket that send
 * can be short: the byte count is still returned, but wolfSSH_get_error() is
 * left at WS_WANT_WRITE to show a flush is owed. An app that only reads must
 * then flush, with wolfSSH_worker(), or the peer's window is never replenished
 * and the channel stalls. After a disconnect there is nothing to flush: the
 * credit is parked on the channel rather than sent.
 *
 * The buffer lives on the channel: anything unread when the channel is removed
 * (the peer's CHANNEL_CLOSE) is discarded with it. */
WOLFSSH_API int wolfSSH_extended_data_read(WOLFSSH* ssh, byte* out,
        word32 outSz);
/* Asks for a key exchange. It sends nothing, so it is safe to call from a
 * highwater callback. The next wolfSSH_worker(), wolfSSH_stream_read() or
 * channel data send sends the KEXINIT; a failure there is reported by that
 * call. wolfSSH_RekeyPending() is set only once the KEXINIT is sent. To run
 * the exchange now, call wolfSSH_worker() once, which sends the KEXINIT, and
 * then again while wolfSSH_RekeyPending() is set. wolfSSH_shutdown() does
 * not start a request while it tears the channel down. It keeps the request
 * for the next call while another channel is still open, and drops it
 * otherwise.
 * Returns WS_SUCCESS and leaves ssh->error alone, also while a key exchange
 * is already in progress (then it is a no-op). On a disconnected session it
 * returns WS_FATAL_ERROR with WS_DISCONNECT in ssh->error. */
WOLFSSH_API int wolfSSH_TriggerKeyExchange(WOLFSSH* ssh);
/* Sends an SSH_MSG_IGNORE carrying buf. A NULL buf with a zero bufSz sends
 * 128 zero bytes instead. A bufSz whose packet, with worst-case padding and
 * MAC, would exceed MAX_PACKET_SZ is WS_BAD_ARGUMENT; the largest allowed is
 * 34907 with the default MAX_PACKET_SZ and a 64-byte maximum digest. Returns
 * WS_INVALID_STATE_E before the initial KEX completes when strict KEX is
 * offered. */
WOLFSSH_API int wolfSSH_SendIgnore(WOLFSSH* ssh, const byte* buf, word32 bufSz);
/* One disconnect ends the session, so a second call reports WS_DISCONNECT.
 * The exception is a disconnect of this side's own, left short by a
 * non-blocking socket: while it is still queued, calling again retries the
 * flush, since bundled bytes are not new traffic. wolfSSH_shutdown() retries
 * it too, with or without a channel. A disconnect from the peer is not that
 * case: it leaves only unrelated traffic queued, and that stays put. */
WOLFSSH_API int wolfSSH_SendDisconnect(WOLFSSH* ssh, word32 reason);
/* Send a global request under a name the caller supplies. The request-specific
 * data RFC 4254 7.1 puts after the want-reply boolean cannot be carried here,
 * so requests needing it have their own calls. Replies carry no request id, so
 * with reply set this claims a place in the same send-order queue
 * wolfSSH_FwdRemoteSetup() uses. */
WOLFSSH_API int wolfSSH_global_request(WOLFSSH* ssh, const unsigned char* data,
        word32 dataSz, int reply);
/* Reads the channel named by channelId, with wolfSSH_ChannelRead()'s
 * contract, except that wolfSSH_ChannelIdRead() reads during a rekey where
 * wolfSSH_ChannelRead() returns WS_REKEYING. */
WOLFSSH_API int wolfSSH_ChannelIdRead(WOLFSSH* ssh, word32 channelId,
        byte* buf, word32 bufSz);
/* Peeks the channel named by channelId, with wolfSSH_stream_peek()'s
 * contract, except that it peeks during a rekey the way
 * wolfSSH_ChannelIdRead() reads during one. A NULL buf asks only for the
 * count, still capped at bufSz. */
WOLFSSH_API int wolfSSH_ChannelIdPeek(WOLFSSH* ssh, word32 channelId,
        byte* buf, word32 bufSz);
WOLFSSH_API int wolfSSH_ChannelIdSend(WOLFSSH* ssh, word32 channelId,
        byte* buf, word32 bufSz);
WOLFSSH_API int wolfSSH_ChannelIdReadExt(WOLFSSH* ssh, word32 channelId,
        byte* buf, word32 bufSz);
WOLFSSH_API int wolfSSH_ChannelIdSendExt(WOLFSSH* ssh, word32 channelId,
        byte* buf, word32 bufSz);

WOLFSSH_API void wolfSSH_GetStats(WOLFSSH* ssh,
                                  word32* txCount, word32* rxCount,
                                  word32* seq, word32* peerSeq);

WOLFSSH_API int wolfSSH_KDF(byte hashId, byte keyId, byte* key, word32 keySz,
                            const byte* k, word32 kSz,
                            const byte* h, word32 hSz,
                            const byte* sessionId, word32 sessionIdSz);

#ifdef USE_WINDOWS_API
WOLFSSH_API int wolfSSH_ConvertConsole(WOLFSSH* ssh, WOLFSSH_HANDLE handle,
        byte* buf, word32 bufSz);
#endif


/* Applies the peer's pty-req terminal modes to fd. Returns 0, or -1 for a bad
 * mode list or when fd's attributes cannot be read or set. */
WOLFSSH_API int wolfSSH_DoModes(const byte* modes, word32 modesSz, int fd);
WOLFSSH_API WS_SessionType wolfSSH_GetSessionType(const WOLFSSH* ssh);
WOLFSSH_API const char* wolfSSH_GetSessionCommand(const WOLFSSH* ssh);
WOLFSSH_API word32 wolfSSH_GetSessionCommandSz(const WOLFSSH* ssh);
WOLFSSH_API int wolfSSH_SetChannelType(WOLFSSH* ssh, byte type, byte* name,
        word32 nameSz);
WOLFSSH_API int wolfSSH_ChangeTerminalSize(WOLFSSH* ssh, word32 columns,
    word32 rows, word32 widthPixels, word32 heightPixels);
typedef int (*WS_CallbackTerminalSize)(WOLFSSH* ssh, word32 columns,
    word32 rows, word32 widthPixels, word32 heightPixels, void* ctx);
WOLFSSH_API void wolfSSH_SetTerminalResizeCb(WOLFSSH* ssh,
    WS_CallbackTerminalSize cb);
WOLFSSH_API void wolfSSH_SetTerminalResizeCtx(WOLFSSH* ssh, void* usrCtx);
/* On a client, the status the server sent. On a server, the status
 * wolfSSH_shutdown() sends; an exit-status from the client does not change
 * it. */
WOLFSSH_API int wolfSSH_GetExitStatus(WOLFSSH* ssh);
WOLFSSH_API int wolfSSH_SetExitStatus(WOLFSSH* ssh, word32 exitStatus);


enum WS_HighwaterSide {
    WOLFSSH_HWSIDE_TRANSMIT,
    WOLFSSH_HWSIDE_RECEIVE
};


enum WS_EndpointTypes {
    WOLFSSH_ENDPOINT_SERVER,
    WOLFSSH_ENDPOINT_CLIENT
};


enum WS_FormatTypes {
    WOLFSSH_FORMAT_ASN1,
    WOLFSSH_FORMAT_PEM,
    WOLFSSH_FORMAT_RAW,
    WOLFSSH_FORMAT_SSH,
    WOLFSSH_FORMAT_OPENSSH
};


/* X.509 certificates are consumed by UseCert/AddRootCert, OpenSSH ones by
   the trusted user CA machinery. UNKNOWN leads so that a zeroed flavor is
   not a claim about the content. */
enum WS_CertFlavors {
    WOLFSSH_CERT_FLAVOR_UNKNOWN,
    WOLFSSH_CERT_FLAVOR_X509,
    WOLFSSH_CERT_FLAVOR_OSSH
};


/* bit map */
#define WOLFSSH_USERAUTH_PASSWORD  0x01
#define WOLFSSH_USERAUTH_PUBLICKEY 0x02
#define WOLFSSH_USERAUTH_KEYBOARD  0x04
#define WOLFSSH_USERAUTH_NONE      0x08
#define WOLFSSH_USERAUTH_KEYBOARD_SETUP 0x10

enum WS_UserAuthResults
{
    WOLFSSH_USERAUTH_SUCCESS,
    WOLFSSH_USERAUTH_FAILURE,
    WOLFSSH_USERAUTH_INVALID_AUTHTYPE,
    WOLFSSH_USERAUTH_INVALID_USER,
    WOLFSSH_USERAUTH_INVALID_PASSWORD,
    WOLFSSH_USERAUTH_REJECTED,
    WOLFSSH_USERAUTH_INVALID_PUBLICKEY,
    WOLFSSH_USERAUTH_PARTIAL_SUCCESS,
    WOLFSSH_USERAUTH_SUCCESS_ANOTHER,
    WOLFSSH_USERAUTH_WOULD_BLOCK
};

enum WS_DisconnectReasonCodes {
    WOLFSSH_DISCONNECT_HOST_NOT_ALLOWED_TO_CONNECT    = 1,
    WOLFSSH_DISCONNECT_PROTOCOL_ERROR                 = 2,
    WOLFSSH_DISCONNECT_KEY_EXCHANGE_FAILED            = 3,
    WOLFSSH_DISCONNECT_RESERVED                       = 4,
    WOLFSSH_DISCONNECT_MAC_ERROR                      = 5,
    WOLFSSH_DISCONNECT_COMPRESSION_ERROR              = 6,
    WOLFSSH_DISCONNECT_SERVICE_NOT_AVAILABLE          = 7,
    WOLFSSH_DISCONNECT_PROTOCOL_VERSION_NOT_SUPPORTED = 8,
    WOLFSSH_DISCONNECT_HOST_KEY_NOT_VERIFIABLE        = 9,
    WOLFSSH_DISCONNECT_CONNECTION_LOST                = 10,
    WOLFSSH_DISCONNECT_BY_APPLICATION                 = 11,
    WOLFSSH_DISCONNECT_TOO_MANY_CONNECTIONS           = 12,
    WOLFSSH_DISCONNECT_AUTH_CANCELLED_BY_USER         = 13,
    WOLFSSH_DISCONNECT_NO_MORE_AUTH_METHODS_AVAILABLE = 14,
    WOLFSSH_DISCONNECT_ILLEGAL_USER_NAME              = 15
};


WOLFSSH_API int wolfSSH_RealPath(const char* defaultPath, char* in,
        char* out, word32 outSz);


WOLFSSH_API void wolfSSH_ShowSizes(void);


#ifndef WOLFSSH_MAX_FILENAME
    #define WOLFSSH_MAX_FILENAME 256
#endif
#define WOLFSSH_MAX_OCTET_LEN 6
#define WOLFSSH_EXT_DATA_STDERR 1


#ifdef __cplusplus
}
#endif

#endif /* _WOLFSSH_SSH_H_ */

