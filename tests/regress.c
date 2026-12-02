/* regress.c
 *
 * Regression coverage for message ordering / keying state handling.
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

#include <stdio.h>
#include <stdlib.h>
#ifndef _WIN32
    #include <arpa/inet.h>
#else
    #include <direct.h>
#endif
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>

#include <wolfssl/wolfcrypt/coding.h>
#include <wolfssl/wolfcrypt/hmac.h>
#ifdef WOLF_CRYPTO_CB
    #include <wolfssl/wolfcrypt/cryptocb.h>
#endif
#include <wolfssl/wolfcrypt/asn_public.h>
#include <wolfssh/port.h>
#include <wolfssh/ssh.h>
#include <wolfssh/internal.h>
#ifdef WOLFSSH_SFTP
    #include <wolfssh/wolfsftp.h>
#endif
#include "apps/wolfssh/common.h"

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

#define Fail(description, result) do {                                         \
    PrintError(description, result);                                           \
    WABORT();                                                                  \
} while(0)

#define Assert(test, description, result) if (!(test)) Fail(description, result)

#define AssertTrue(x)    Assert((x), ("%s is true",     #x), (#x " => FALSE"))
#define AssertFalse(x)   Assert(!(x), ("%s is false",    #x), (#x " => TRUE"))
#define AssertNotNull(x) Assert((x), ("%s is not null", #x), (#x " => NULL"))
#define AssertNull(x)    Assert(!(x), ("%s is null",    #x), (#x " => NOT NULL"))
#define AssertIntEQ(x, y) do { int _x = (int)(x); int _y = (int)(y);           \
    Assert(_x == _y, ("%s == %s", #x, #y), ("%d != %d", _x, _y)); } while (0)
#define AssertStrEQ(x, y) do { const char* _x = (const char*)(x);              \
    const char* _y = (const char*)(y);                                         \
    Assert(WSTRCMP(_x, _y) == 0, ("%s == %s", #x, #y),                         \
        ("\"%s\" != \"%s\"", _x, _y)); } while (0)


static void ResetSession(WOLFSSH* ssh)
{
    if (ssh->handshake != NULL) {
        WFREE(ssh->handshake, ssh->ctx->heap, DYNTYPE_HS);
        ssh->handshake = NULL;
    }
    ssh->isKeying = 0;
    ssh->connectState = CONNECT_BEGIN;
    ssh->acceptState = ACCEPT_BEGIN;
    ssh->error = 0;
    ssh->disconnected = 0;
    ssh->useStrictKex = 0;
    ssh->initialKexDone = 0;
}


static HandshakeInfo* AllocHandshake(WOLFSSH* ssh)
{
    HandshakeInfo* hs;

    hs = (HandshakeInfo*)WMALLOC(sizeof(HandshakeInfo), ssh->ctx->heap,
            DYNTYPE_HS);
    AssertNotNull(hs);
    WMEMSET(hs, 0, sizeof(HandshakeInfo));
    hs->blockSz = MIN_BLOCK_SZ;
    hs->eSz = (word32)sizeof(hs->e);
    hs->xSz = (word32)sizeof(hs->x);

    return hs;
}

/* Build a minimal SSH binary packet carrying only a message ID.
 * Layout: uint32 packetLen, byte padLen, payload[msgId], pad[padLen]. */
static WS_MAYBE_UNUSED word32 BuildPacket(byte msgId, byte* out,
        word32 outSz)
{
    byte padLen = 10; /* 4 (len) +1 (padLen) +1 (msgId) +10 = 16 */
    word32 packetLen = 1 + 1 + padLen; /* payload + padLen field + pad */
    word32 need = 4 + packetLen;

    AssertTrue(outSz >= need);
    out[0] = (byte)(packetLen >> 24);
    out[1] = (byte)(packetLen >> 16);
    out[2] = (byte)(packetLen >> 8);
    out[3] = (byte)(packetLen);
    out[4] = padLen;
    out[5] = msgId;
    WMEMSET(out + 6, 0, padLen);
    return need;
}

static byte ParseMsgId(const byte* pkt, word32 sz)
{
    AssertTrue(sz >= 6);
    return pkt[5];
}

/* Callers sit in separate conditional blocks; some builds have none. */
static WS_MAYBE_UNUSED word32 ParsePayloadLen(const byte* packet,
        word32 packetSz)
{
    word32 packetLen;
    byte padLen;

    AssertNotNull(packet);
    AssertTrue(packetSz >= 6);

    WMEMCPY(&packetLen, packet, sizeof(packetLen));
    packetLen = ntohl(packetLen);
    padLen = packet[4];

    AssertTrue(packetLen >= (word32)padLen + 1);
    AssertTrue(packetSz >= packetLen + 4);

    return packetLen - padLen - 1;
}

static word32 AppendByte(byte* buf, word32 bufSz, word32 idx, byte value)
{
    AssertTrue(idx < bufSz);
    buf[idx++] = value;
    return idx;
}

static word32 AppendUint32(byte* buf, word32 bufSz, word32 idx, word32 value)
{
    word32 netValue = htonl(value);

    AssertTrue(idx + UINT32_SZ <= bufSz);
    WMEMCPY(buf + idx, &netValue, UINT32_SZ);
    idx += UINT32_SZ;
    return idx;
}

/* Callers sit in separate conditional blocks; some builds have none. */
static WS_MAYBE_UNUSED word32 ReadUint32(const byte* buf)
{
    return ((word32)buf[0] << 24) | ((word32)buf[1] << 16) |
            ((word32)buf[2] << 8) | (word32)buf[3];
}

/* Where the packet after this one starts: a length prefix and the bytes it
 * counts. A packet that ends the output fits exactly, so summing spans can
 * account for every byte written. */
static word32 NextPacketOffset(const byte* out, word32 outSz)
{
    word32 packetLen;

    AssertTrue(outSz >= UINT32_SZ);
    packetLen = ReadUint32(out);

    AssertTrue(outSz - UINT32_SZ >= packetLen);
    return UINT32_SZ + packetLen;
}

static word32 AppendData(byte* buf, word32 bufSz, word32 idx,
        const byte* data, word32 dataSz)
{
    AssertTrue(idx + dataSz <= bufSz);
    if (dataSz > 0) {
        WMEMCPY(buf + idx, data, dataSz);
        idx += dataSz;
    }
    return idx;
}

/* Callers sit in separate conditional blocks; some builds have none. */
static WS_MAYBE_UNUSED word32 AppendBlob(byte* buf, word32 bufSz, word32 idx,
        const byte* data, word32 dataSz)
{
    idx = AppendUint32(buf, bufSz, idx, dataSz);
    return AppendData(buf, bufSz, idx, data, dataSz);
}

/* A string of any bytes, for the names a C string cannot hold. */
static word32 AppendStringSz(byte* buf, word32 bufSz, word32 idx,
        const char* value, word32 valueSz)
{
    idx = AppendUint32(buf, bufSz, idx, valueSz);
    return AppendData(buf, bufSz, idx, (const byte*)value, valueSz);
}

static word32 AppendString(byte* buf, word32 bufSz, word32 idx,
        const char* value)
{
    return AppendStringSz(buf, bufSz, idx, value, (word32)WSTRLEN(value));
}

static word32 WrapPacket(byte msgId, const byte* payload, word32 payloadSz,
        byte* out, word32 outSz)
{
    word32 idx = 0;
    word32 packetLen;
    word32 need;
    byte padLen = MIN_PAD_LENGTH;

    while (((UINT32_SZ + PAD_LENGTH_SZ + MSG_ID_SZ + payloadSz + padLen) %
            MIN_BLOCK_SZ) != 0) {
        padLen++;
    }

    packetLen = PAD_LENGTH_SZ + MSG_ID_SZ + payloadSz + padLen;
    need = UINT32_SZ + packetLen;

    AssertTrue(outSz >= need);

    idx = AppendUint32(out, outSz, idx, packetLen);
    idx = AppendByte(out, outSz, idx, padLen);
    idx = AppendByte(out, outSz, idx, msgId);
    idx = AppendData(out, outSz, idx, payload, payloadSz);
    AssertTrue(idx + padLen <= outSz);
    WMEMSET(out + idx, 0, padLen);
    idx += padLen;

    return idx;
}

static word32 BuildChannelOpenPacket(const char* type, word32 peerChannelId,
        word32 peerInitialWindowSz, word32 peerMaxPacketSz,
        const byte* extra, word32 extraSz, byte* out, word32 outSz)
{
    byte payload[256];
    word32 idx = 0;

    idx = AppendString(payload, sizeof(payload), idx, type);
    idx = AppendUint32(payload, sizeof(payload), idx, peerChannelId);
    idx = AppendUint32(payload, sizeof(payload), idx, peerInitialWindowSz);
    idx = AppendUint32(payload, sizeof(payload), idx, peerMaxPacketSz);
    idx = AppendData(payload, sizeof(payload), idx, extra, extraSz);

    return WrapPacket(MSGID_CHANNEL_OPEN, payload, idx, out, outSz);
}

/* Builds a plaintext SSH_MSG_CHANNEL_REQUEST with a raw type-specific
 * tail, so a test can send any request type. */
static word32 BuildChannelRequestPacketSz(word32 recipientChannelId,
        const char* type, word32 typeSz, byte wantReply, const byte* tail,
        word32 tailSz, byte* out, word32 outSz)
{
    byte payload[128];
    word32 idx = 0;

    idx = AppendUint32(payload, sizeof(payload), idx, recipientChannelId);
    idx = AppendStringSz(payload, sizeof(payload), idx, type, typeSz);
    idx = AppendByte(payload, sizeof(payload), idx, wantReply);
    idx = AppendData(payload, sizeof(payload), idx, tail, tailSz);

    return WrapPacket(MSGID_CHANNEL_REQUEST, payload, idx, out, outSz);
}

static word32 BuildChannelRequestPacket(word32 recipientChannelId,
        const char* type, byte wantReply, const byte* tail, word32 tailSz,
        byte* out, word32 outSz)
{
    return BuildChannelRequestPacketSz(recipientChannelId, type,
            (word32)WSTRLEN(type), wantReply, tail, tailSz, out, outSz);
}

static word32 BuildDisconnectPacket(word32 reason, byte* out, word32 outSz)
{
    byte payload[64];
    word32 idx = 0;

    idx = AppendUint32(payload, sizeof(payload), idx, reason);
    idx = AppendUint32(payload, sizeof(payload), idx, 0);
    idx = AppendUint32(payload, sizeof(payload), idx, 0);

    return WrapPacket(MSGID_DISCONNECT, payload, idx, out, outSz);
}

/* One EXT_INFO carrying a single server-sig-algs extension. Callers sit in
 * separate conditional blocks; some builds have none. */
static WS_MAYBE_UNUSED word32 BuildExtInfoSigAlgs(byte* buf, word32 bufSz,
        const char* sigAlgs)
{
    word32 idx = 0;

    idx = AppendUint32(buf, bufSz, idx, 1);
    idx = AppendString(buf, bufSz, idx, "server-sig-algs");
    return AppendString(buf, bufSz, idx, sigAlgs);
}

static word32 BuildChannelClosePacket(word32 peerChannelId, byte* out,
        word32 outSz)
{
    byte payload[16];
    word32 idx = 0;

    idx = AppendUint32(payload, sizeof(payload), idx, peerChannelId);

    return WrapPacket(MSGID_CHANNEL_CLOSE, payload, idx, out, outSz);
}


static WS_MAYBE_UNUSED word32 BuildChannelDataPacket(word32 peerChannelId,
        const char* data,
        byte* out, word32 outSz)
{
    byte payload[64];
    word32 idx = 0;

    idx = AppendUint32(payload, sizeof(payload), idx, peerChannelId);
    idx = AppendString(payload, sizeof(payload), idx, data);

    return WrapPacket(MSGID_CHANNEL_DATA, payload, idx, out, outSz);
}


#ifdef WOLFSSH_FWD
/* Callers sit in separate conditional blocks; some builds have none. */
static WS_MAYBE_UNUSED word32 BuildDirectTcpipExtra(const char* host,
        word32 hostPort, const char* origin, word32 originPort, byte* out,
        word32 outSz)
{
    word32 idx = 0;

    idx = AppendString(out, outSz, idx, host);
    idx = AppendUint32(out, outSz, idx, hostPort);
    idx = AppendString(out, outSz, idx, origin);
    idx = AppendUint32(out, outSz, idx, originPort);

    return idx;
}

static WS_MAYBE_UNUSED word32 BuildGlobalRequestFwdPacket(const char* bindAddr,
        word32 bindPort, int isCancel, byte wantReply, byte* out, word32 outSz)
{
    byte payload[256];
    word32 idx = 0;
    const char* reqName = isCancel ? "cancel-tcpip-forward" : "tcpip-forward";

    idx = AppendString(payload, sizeof(payload), idx, reqName);
    idx = AppendByte  (payload, sizeof(payload), idx, wantReply);
    idx = AppendString(payload, sizeof(payload), idx, bindAddr);
    idx = AppendUint32(payload, sizeof(payload), idx, bindPort);

    return WrapPacket(MSGID_GLOBAL_REQUEST, payload, idx, out, outSz);
}
#endif

/* Simple in-memory transport harness */
typedef struct {
    byte* in;      /* data to feed into client */
    word32 inSz;
    word32 inOff;
    byte* out;     /* data written by client */
    word32 outSz;
    word32 outCap;
    byte blockNext; /* make the next send report a would-block */
    byte blockAll;  /* make every send report a would-block */
    byte isrNext;   /* make the next send report an interrupted call */
} MemIo;

static int MemRecv(WOLFSSH* ssh, void* buf, word32 sz, void* ctx)
{
    (void)ssh;
    MemIo* io = (MemIo*)ctx;
    word32 remain = io->inSz - io->inOff;
    if (remain == 0)
        return WS_CBIO_ERR_WANT_READ;
    if (sz > remain)
        sz = remain;
    WMEMCPY(buf, io->in + io->inOff, sz);
    io->inOff += sz;
    return (int)sz;
}

static int MemSend(WOLFSSH* ssh, void* buf, word32 sz, void* ctx)
{
    (void)ssh;
    MemIo* io = (MemIo*)ctx;
    if (io->blockAll)
        return WS_CBIO_ERR_WANT_WRITE;
    if (io->blockNext) {
        io->blockNext = 0;
        return WS_CBIO_ERR_WANT_WRITE;
    }
    if (io->isrNext) {
        io->isrNext = 0;
        return WS_CBIO_ERR_ISR;
    }
    if (io->outSz + sz > io->outCap) {
        return WS_CBIO_ERR_GENERAL;
    }
    WMEMCPY(io->out + io->outSz, buf, sz);
    io->outSz += sz;
    return (int)sz;
}

static void MemIoInit(MemIo* io, byte* in, word32 inSz, byte* out, word32 outCap)
{
    io->in = in;
    io->inSz = inSz;
    io->inOff = 0;
    io->out = out;
    io->outSz = 0;
    io->outCap = outCap;
    io->blockNext = 0;
    io->blockAll = 0;
    io->isrNext = 0;
}

/* The in-memory session harness. The struct and its teardown are shared; the
 * client-side setup drives a client session, so the forwarding tests built on
 * it run without a server. */
typedef struct {
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    MemIo io;
    byte out[256];
} ChannelOpenHarness;

static WS_MAYBE_UNUSED void FreeChannelOpenHarness(ChannelOpenHarness* harness)
{
    if (harness->ssh != NULL)
        wolfSSH_free(harness->ssh);
    if (harness->ctx != NULL)
        wolfSSH_CTX_free(harness->ctx);
}

#ifndef NO_WOLFSSH_CLIENT
/* The same harness on the client side, sitting past userauth so an inbound
 * channel open is allowed through. */
static void InitChannelOpenHarnessClient(ChannelOpenHarness* harness,
        byte* in, word32 inSz)
{
    WMEMSET(harness, 0, sizeof(*harness));

    harness->ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    AssertNotNull(harness->ctx);

    wolfSSH_SetIORecv(harness->ctx, MemRecv);
    wolfSSH_SetIOSend(harness->ctx, MemSend);

    harness->ssh = wolfSSH_new(harness->ctx);
    AssertNotNull(harness->ssh);

    MemIoInit(&harness->io, in, inSz, harness->out, sizeof(harness->out));
    wolfSSH_SetIOReadCtx(harness->ssh, &harness->io);
    wolfSSH_SetIOWriteCtx(harness->ssh, &harness->io);
    /* A rekey cannot fit the 256-byte mem buffer, so keep a build-time
     * DEFAULT_HIGHWATER_MARK from firing one mid-test. */
    AssertIntEQ(wolfSSH_SetHighwater(harness->ssh, 0), WS_SUCCESS);
    harness->ssh->connectState = CONNECT_SERVER_USERAUTH_ACCEPT_DONE;
}
#endif /* !NO_WOLFSSH_CLIENT */

static void RepointHarnessInput(ChannelOpenHarness* harness,
        byte* in, word32 inSz)
{
    harness->io.in = in;
    harness->io.inSz = inSz;
    harness->io.inOff = 0;
    harness->io.outSz = 0;
}

static word32 BuildGlobalRequestPacketSz(const char* name, word32 nameSz,
        byte wantReply, const byte* tail, word32 tailSz, byte* out,
        word32 outSz)
{
    byte payload[128];
    word32 idx = 0;

    idx = AppendStringSz(payload, sizeof(payload), idx, name, nameSz);
    idx = AppendByte(payload, sizeof(payload), idx, wantReply);
    idx = AppendData(payload, sizeof(payload), idx, tail, tailSz);

    return WrapPacket(MSGID_GLOBAL_REQUEST, payload, idx, out, outSz);
}

static word32 BuildGlobalRequestPacket(const char* name, byte wantReply,
        const byte* tail, word32 tailSz, byte* out, word32 outSz)
{
    return BuildGlobalRequestPacketSz(name, (word32)WSTRLEN(name), wantReply,
            tail, tailSz, out, outSz);
}

/* Feeds one packet to the harness and returns the id of the reply, or 0
 * when nothing was sent. */
static byte ReplyToPacket(ChannelOpenHarness* harness, byte* in,
        word32 inSz)
{
    RepointHarnessInput(harness, in, inSz);
    AssertIntEQ(DoReceive(harness->ssh), WS_SUCCESS);
    AssertIntEQ(harness->io.inOff, harness->io.inSz);

    return harness->io.outSz == 0 ? 0 : ParseMsgId(harness->io.out,
            harness->io.outSz);
}

/* A reused peer channel id: PROTOCOL_ERROR disconnect, list unchanged. */
static WS_MAYBE_UNUSED void AssertPeerChannelReuseRefused(
        ChannelOpenHarness* harness, byte* in, word32 inSz)
{
    word32 listSz = harness->ssh->channelListSz;

    RepointHarnessInput(harness, in, inSz);
    AssertIntEQ(DoReceive(harness->ssh), WS_FATAL_ERROR);
    AssertIntEQ(wolfSSH_get_error(harness->ssh), WS_INVALID_CHANID);
    AssertIntEQ(harness->io.inOff, harness->io.inSz);
    AssertIntEQ(harness->ssh->channelListSz, listSz);
    AssertTrue(harness->io.outSz >= 10);
    AssertIntEQ(ParseMsgId(harness->io.out, harness->io.outSz),
            MSGID_DISCONNECT);
    AssertIntEQ(ReadUint32(harness->io.out + 6),
            WOLFSSH_DISCONNECT_PROTOCOL_ERROR);
}

/* F-16808 back-pressure, shared by the unknown-id and GLOBAL_REQUEST
 * tests. Once the library
 * stops reading at WOLFSSH_MAX_OUTPUT_BACKLOG queued bytes, the last packet
 * it read can add one more reply on top, and no reply outgrows a packet. */
#define REGRESS_BACKLOG_LIMIT (WOLFSSH_MAX_OUTPUT_BACKLOG + MAX_PACKET_SZ)
#define REGRESS_BACKLOG_PKT_SZ 16U
/* Every reply is at least a 16-byte packet, so if nothing held the input
 * this many replies would take the backlog past the limit. */
#define REGRESS_BACKLOG_PKTS \
        ((REGRESS_BACKLOG_LIMIT / REGRESS_BACKLOG_PKT_SZ) + 1024U)
#define REGRESS_BACKLOG_UNIMPL_MSGID 15 /* unassigned transport id */

/* The tests below drive a server-side session. With NO_WOLFSSH_SERVER the
 * message filter has no server branch, so every message on such a session is
 * refused and those tests cannot run. */
#ifndef NO_WOLFSSH_SERVER

static void InitChannelOpenHarness(ChannelOpenHarness* harness,
        byte* in, word32 inSz)
{
    WMEMSET(harness, 0, sizeof(*harness));

    harness->ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    AssertNotNull(harness->ctx);

    wolfSSH_SetIORecv(harness->ctx, MemRecv);
    wolfSSH_SetIOSend(harness->ctx, MemSend);

    harness->ssh = wolfSSH_new(harness->ctx);
    AssertNotNull(harness->ssh);

    MemIoInit(&harness->io, in, inSz, harness->out, sizeof(harness->out));
    wolfSSH_SetIOReadCtx(harness->ssh, &harness->io);
    wolfSSH_SetIOWriteCtx(harness->ssh, &harness->io);
    /* A rekey cannot fit the 256-byte mem buffer, so keep a build-time
     * DEFAULT_HIGHWATER_MARK from firing one mid-test. */
    AssertIntEQ(wolfSSH_SetHighwater(harness->ssh, 0), WS_SUCCESS);
    harness->ssh->acceptState = ACCEPT_SERVER_USERAUTH_SENT;
}


/* F-16808, the unknown-message-id variant: every unassigned id the server is
 * fed is answered with SSH_MSG_UNIMPLEMENTED (RFC 4253 section 11.4). With
 * the transport reporting would-block on every send and the application
 * calling wolfSSH_worker() again on WS_WANT_WRITE, each pass used to consume
 * one packet and append one more UNIMPLEMENTED to the unsent backlog without
 * bound. Plaintext harness, server side, past userauth. */
static void TestOutputBacklogBoundedUnimplemented(void)
{
    ChannelOpenHarness harness;
    byte* in;
    word32 inSz = 0;
    word32 i;
    word32 pending;
    word32 maxPending = 0;
    int ret;
    int err;

    in = (byte*)WMALLOC(REGRESS_BACKLOG_PKTS * REGRESS_BACKLOG_PKT_SZ, NULL,
            DYNTYPE_BUFFER);
    AssertNotNull(in);
    for (i = 0; i < REGRESS_BACKLOG_PKTS; i++) {
        inSz += BuildPacket(REGRESS_BACKLOG_UNIMPL_MSGID, in + inSz,
                REGRESS_BACKLOG_PKT_SZ);
    }

    InitChannelOpenHarness(&harness, in, inSz);
    harness.io.blockAll = 1;

    for (i = 0; i < REGRESS_BACKLOG_PKTS; i++) {
        ret = wolfSSH_worker(harness.ssh, NULL);
        err = wolfSSH_get_error(harness.ssh);

        pending = harness.ssh->outputBuffer.length
                - harness.ssh->outputBuffer.idx;
        if (pending > maxPending)
            maxPending = pending;

        AssertFalse(harness.ssh->disconnected);
        AssertIntEQ(ret, WS_WANT_WRITE);
        AssertIntEQ(err, WS_WANT_WRITE);
    }

    /* The cap held, and input stopped being taken to hold it. */
    AssertTrue(maxPending > WOLFSSH_MAX_OUTPUT_BACKLOG);
    AssertTrue(maxPending <= REGRESS_BACKLOG_LIMIT);
    AssertTrue(harness.io.inOff < harness.io.inSz);

    FreeChannelOpenHarness(&harness);
    WFREE(in, NULL, DYNTYPE_BUFFER);
}

/* A reply blocked inside DoReceive() and then flushed by the same worker pass
 * leaves nothing to wait on, so the worker reports success. T124. */
static void TestWorkerBlockedReplyFlushed(void)
{
    ChannelOpenHarness harness;
    byte in[REGRESS_BACKLOG_PKT_SZ];
    word32 inSz;

    inSz = BuildPacket(REGRESS_BACKLOG_UNIMPL_MSGID, in, sizeof(in));
    InitChannelOpenHarness(&harness, in, inSz);
    harness.io.blockNext = 1;

    AssertIntEQ(wolfSSH_worker(harness.ssh, NULL), WS_SUCCESS);
    AssertIntEQ(wolfSSH_get_error(harness.ssh), WS_SUCCESS);
    AssertIntEQ(wolfSSH_OutputPending(harness.ssh), 0);
    AssertTrue(harness.io.outSz > 0);

    FreeChannelOpenHarness(&harness);
}

#ifdef WOLFSSH_KEYBOARD_INTERACTIVE
/* Build a plaintext SSH_MSG_USERAUTH_INFO_RESPONSE. The wire response count is
 * "responseCount"; "stringCount" "x" response strings are actually appended.
 * The count-mismatch guard rejects before parsing the body, so a short body is
 * sufficient to drive it. */
static word32 BuildInfoResponsePacket(word32 responseCount, word32 stringCount,
        byte* out, word32 outSz)
{
    byte payload[128];
    word32 idx = 0;
    word32 i;

    idx = AppendUint32(payload, sizeof(payload), idx, responseCount);
    for (i = 0; i < stringCount; i++) {
        idx = AppendString(payload, sizeof(payload), idx, "x");
    }

    return WrapPacket(MSGID_USERAUTH_INFO_RESPONSE, payload, idx, out, outSz);
}

/* Place the server mid keyboard-interactive auth, expecting an INFO_RESPONSE
 * for "promptCount" prompts. */
static void InitKbInfoResponseHarness(ChannelOpenHarness* harness,
        byte* in, word32 inSz, word32 promptCount)
{
    InitChannelOpenHarness(harness, in, inSz);
    harness->ssh->acceptState = ACCEPT_CLIENT_USERAUTH_REQUEST_DONE;
    harness->ssh->authId = ID_USERAUTH_KEYBOARD;
    harness->ssh->kbAuth.promptCount = promptCount;
    harness->ssh->kbSetupPending = 1;
}

/* Post-condition for a rejected INFO_RESPONSE: the transport survives and the
 * server's reply is a USERAUTH_FAILURE rather than a teardown. */
static void AssertKbInfoResponseSentFailure(const ChannelOpenHarness* harness,
        int ret)
{
    AssertIntEQ(ret, WS_SUCCESS);
    AssertIntEQ(harness->io.inOff, harness->io.inSz);
    AssertTrue(harness->io.outSz > 0);
    AssertIntEQ(ParseMsgId(harness->io.out, harness->io.outSz),
            MSGID_USERAUTH_FAILURE);
}

/* A response count that disagrees with the server's prompt count must yield a
 * USERAUTH_FAILURE, not a transport teardown (RFC 4256). */
static void TestKbInfoResponseCountMismatchSendsFailure(void)
{
    ChannelOpenHarness harness;
    byte in[128];
    word32 inSz;
    int ret;

    /* Server expects 1 response; client sends 2. */
    inSz = BuildInfoResponsePacket(2, 2, in, sizeof(in));
    InitKbInfoResponseHarness(&harness, in, inSz, 1);

    ret = DoReceive(harness.ssh);

    AssertKbInfoResponseSentFailure(&harness, ret);

    FreeChannelOpenHarness(&harness);
}

/* A rejected INFO_RESPONSE must leave packet framing intact: the next packet on
 * the surviving connection still parses and draws its own failure. */
static void TestKbInfoResponseMismatchKeepsFraming(void)
{
    ChannelOpenHarness harness;
    byte in[256];
    word32 inSz, nextSz, firstOutSz;
    int ret;

    /* Two back-to-back responses, both disagreeing with a prompt count of 1. */
    inSz = BuildInfoResponsePacket(2, 2, in, sizeof(in));
    nextSz = BuildInfoResponsePacket(3, 3, in + inSz,
            (word32)sizeof(in) - inSz);
    InitKbInfoResponseHarness(&harness, in, inSz + nextSz, 1);

    ret = DoReceive(harness.ssh);
    AssertIntEQ(ret, WS_SUCCESS);
    AssertTrue(harness.io.outSz > 0);
    AssertIntEQ(ParseMsgId(harness.io.out, harness.io.outSz),
            MSGID_USERAUTH_FAILURE);
    firstOutSz = harness.io.outSz;

    /* As if a second INFO_REQUEST went out. */
    harness.ssh->kbSetupPending = 1;
    ret = DoReceive(harness.ssh);
    AssertIntEQ(ret, WS_SUCCESS);
    AssertIntEQ(harness.io.inOff, harness.io.inSz);
    AssertTrue(harness.io.outSz > firstOutSz);
    AssertIntEQ(ParseMsgId(harness.io.out + firstOutSz,
            harness.io.outSz - firstOutSz), MSGID_USERAUTH_FAILURE);

    FreeChannelOpenHarness(&harness);
}

#endif /* WOLFSSH_KEYBOARD_INTERACTIVE */

#endif /* NO_WOLFSSH_SERVER */

/* Needs server, client, key files, and one covered host-key algorithm. */
#if !defined(NO_WOLFSSH_SERVER) && !defined(NO_WOLFSSH_CLIENT) && \
    !defined(NO_FILESYSTEM) && \
    (!defined(WOLFSSH_NO_RSA_SHA2_256) || \
     !defined(WOLFSSH_NO_RSA_SHA2_512) || \
     !defined(WOLFSSH_NO_ECDSA_SHA2_NISTP256) || !defined(WOLFSSH_NO_ED25519))
    #if !defined(WOLFSSH_NO_DH_GROUP14_SHA256)
        #define KEXDH_REPLY_REGRESS_KEX_ALGO "diffie-hellman-group14-sha256"
    #elif !defined(WOLFSSH_NO_DH_GROUP16_SHA512)
        #define KEXDH_REPLY_REGRESS_KEX_ALGO "diffie-hellman-group16-sha512"
    #elif !defined(WOLFSSH_NO_DH_GROUP14_SHA1)
        #define KEXDH_REPLY_REGRESS_KEX_ALGO "diffie-hellman-group14-sha1"
    #elif !defined(WOLFSSH_NO_DH_GROUP1_SHA1)
        #define KEXDH_REPLY_REGRESS_KEX_ALGO "diffie-hellman-group1-sha1"
    #elif !defined(WOLFSSH_NO_CURVE25519_SHA256)
        #define KEXDH_REPLY_REGRESS_KEX_ALGO "curve25519-sha256"
    #elif !defined(WOLFSSH_NO_ECDH_SHA2_NISTP256)
        #define KEXDH_REPLY_REGRESS_KEX_ALGO "ecdh-sha2-nistp256"
    #endif
#endif

/* Read a whole file into buf, returning the byte count (0 on any failure).
 * Used by the DH KEX regression below and by TestAppendKeyToFile, so it is
 * available whenever either of those is compiled. */
#if defined(KEXDH_REPLY_REGRESS_KEX_ALGO) || defined(WOLFSSH_TEST_INTERNAL)
static word32 LoadFileBuffer(const char* path, byte* buf, word32 bufSz)
{
    WFILE* file;
    long fileSz;
    word32 readSz;

    if (path == NULL || buf == NULL || bufSz == 0) {
        return 0;
    }

    if (WFOPEN(NULL, &file, path, "rb") != 0 || file == WBADFILE) {
        return 0;
    }
    if (!WFSEEK_SUCCESS(WFSEEK(NULL, file, 0, WSEEK_END))) {
        WFCLOSE(NULL, file);
        return 0;
    }
    fileSz = WFTELL(NULL, file);
    WREWIND(NULL, file);

    if (fileSz <= 0 || (word32)fileSz > bufSz) {
        WFCLOSE(NULL, file);
        return 0;
    }

    readSz = (word32)WFREAD(NULL, buf, 1, fileSz, file);
    WFCLOSE(NULL, file);

    if (readSz != (word32)fileSz) {
        return 0;
    }

    return readSz;
}
#endif /* KEXDH_REPLY_REGRESS_KEX_ALGO || WOLFSSH_TEST_INTERNAL */

/* A transport-layer message id with no meaning assigned to it. Anything in
 * 8..19 will do; the receiver has no handler for it and answers with
 * UNIMPLEMENTED, having already counted the packet. */
#define REGRESS_UNASSIGNED_TRANS_MSGID 9

#define REGRESS_SERVER_KEY_PATH "keys/server-key-rsa.der"

#ifdef KEXDH_REPLY_REGRESS_KEX_ALGO

/* Holds a handshake flight, or one packet a little over MAX_PACKET_SZ so
 * the peer is what judges its size. */
#if MAX_PACKET_SZ + 256 > 32768
    #define REGRESS_DUPLEX_QUEUE_SZ ((word32)MAX_PACKET_SZ + 256U)
#else
    #define REGRESS_DUPLEX_QUEUE_SZ 32768U
#endif
#define REGRESS_MUTATION_SCRATCH_SZ 4096U
#define REGRESS_SERVER_KEY_ECC_PATH "keys/server-key-ecc.der"
#define REGRESS_SERVER_KEY_ED25519_PATH "keys/server-key-ed25519.der"
#define REGRESS_USERNAME "jill"
#define REGRESS_PASSWORD "upthehill"
#define REGRESS_MAX_HANDSHAKE_STEPS 2048
#define REGRESS_SSH_PROTO_PREFIX "SSH-"
#define REGRESS_SSH_PROTO_PREFIX_SZ 4U

/* Host key used by the tests that are not tied to one key algorithm. */
#if !defined(WOLFSSH_NO_RSA_SHA2_256)
    #define REGRESS_DEFAULT_KEY_ALGO "rsa-sha2-256"
    #define REGRESS_DEFAULT_KEY_PATH REGRESS_SERVER_KEY_PATH
#elif !defined(WOLFSSH_NO_RSA_SHA2_512)
    #define REGRESS_DEFAULT_KEY_ALGO "rsa-sha2-512"
    #define REGRESS_DEFAULT_KEY_PATH REGRESS_SERVER_KEY_PATH
#elif !defined(WOLFSSH_NO_ECDSA_SHA2_NISTP256)
    #define REGRESS_DEFAULT_KEY_ALGO "ecdsa-sha2-nistp256"
    #define REGRESS_DEFAULT_KEY_PATH REGRESS_SERVER_KEY_ECC_PATH
#else
    #define REGRESS_DEFAULT_KEY_ALGO "ssh-ed25519"
    #define REGRESS_DEFAULT_KEY_PATH REGRESS_SERVER_KEY_ED25519_PATH
#endif

/* KEX algorithm for the truncated peer-key tests */
#if !defined(WOLFSSH_NO_CURVE25519_SHA256)
    #define REGRESS_TRUNC_KEX_ALGO "curve25519-sha256"
#elif !defined(WOLFSSH_NO_ECDH_SHA2_NISTP256)
    #define REGRESS_TRUNC_KEX_ALGO "ecdh-sha2-nistp256"
#endif

/* Hybrid KEX algorithm for the truncated hybrid f test */
#if !defined(WOLFSSH_NO_CURVE25519_MLKEM768_SHA256)
    #define REGRESS_HYBRID_KEX_ALGO "mlkem768x25519-sha256"
#elif !defined(WOLFSSH_NO_NISTP256_MLKEM768_SHA256)
    #define REGRESS_HYBRID_KEX_ALGO "mlkem768nistp256-sha256"
#elif !defined(WOLFSSH_NO_NISTP384_MLKEM1024_SHA384)
    #define REGRESS_HYBRID_KEX_ALGO "mlkem1024nistp384-sha384"
#endif

/* KEX algorithm for the GEX group test */
#ifndef WOLFSSH_NO_DH_GEX_SHA256
    #define REGRESS_GEX_KEX_ALGO "diffie-hellman-group-exchange-sha256"
    /* Well under WOLFSSH_DH_GEX_MIN_BITS, so the client's range check
     * rejects the group before any primality work. */
    #define REGRESS_GEX_SHRUNK_PRIME_SZ 128U
#endif

#define REGRESS_MUTATE_SIG_NAME 0
#define REGRESS_MUTATE_SIG_DATA 1
#define REGRESS_MUTATE_SIG_NAME_OVERRUN 2
#define REGRESS_MUTATE_F_TRUNC 3
#define REGRESS_MUTATE_E_TRUNC 4
#define REGRESS_MUTATE_E_EMPTY 5
#define REGRESS_MUTATE_GEX_GROUP_SHRINK 6
#define REGRESS_MUTATE_GEX_GEN_BAD 7
#define REGRESS_MUTATE_TERRAPIN 8
/* The same splice aimed the other way: the packet goes in ahead of the
 * client's NEWKEYS, so the server is the one asked to accept it. */
#define REGRESS_MUTATE_TERRAPIN_C2S 9
/* The splice ahead of the server's KEXINIT, before the allow list arms. */
#define REGRESS_MUTATE_TERRAPIN_PRE_KEXINIT 10
/* The splice ahead of the client's KEXDH_INIT, while the server waits for
 * the message that opens the negotiated KEX. */
#define REGRESS_MUTATE_TERRAPIN_PRE_KEXDH 11
/* A zero byte appended to the host key signature data. */
#define REGRESS_MUTATE_SIG_TRAIL 12
/* Replace the X25519 share in e or f with a small-order point. */
#define REGRESS_MUTATE_E_X25519_LOW_ORDER 13
#define REGRESS_MUTATE_F_X25519_LOW_ORDER 14

#define REGRESS_X25519_SZ 32U

#if !defined(WOLFSSH_NO_CURVE25519_SHA256) || \
    !defined(WOLFSSH_NO_CURVE25519_MLKEM768_SHA256)
#define REGRESS_X25519_LOW_ORDER
/* Order-8 points that pass wc_curve25519_check_public(); each yields an
 * all-zero shared secret. */
static const byte regressX25519LowOrder[2][REGRESS_X25519_SZ] = {
    {
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae,
        0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4, 0x6a,
        0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd,
        0x86, 0x62, 0x05, 0x16, 0x5f, 0x49, 0xb8, 0x00
    },
    {
        0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24,
        0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef, 0x5b,
        0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86,
        0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f, 0x11, 0x57
    }
};
#endif

/* 4 (len) + 1 (padLen) + 1 (msgId) + 4 (empty string payload) + 6 (pad) */
#define REGRESS_INJECT_PACKET_SZ 16U

/* An injected DISCONNECT carries a reason code and two strings, RFC 4253
 * section 11.1, so it decodes and the receiver's answer is the gate's
 * doing rather than a short payload's.
 * 4 (len) + 1 (padLen) + 1 (msgId) + 4 (reason) + 4 + 4 (empty strings)
 * + 6 (pad) */
#define REGRESS_INJECT_DISCONNECT_SZ 24U

/* Every injected packet fits in a buffer of this size. */
#define REGRESS_INJECT_MAX_SZ REGRESS_INJECT_DISCONNECT_SZ

typedef struct {
    byte data[REGRESS_DUPLEX_QUEUE_SZ];
    word32 len;
} DuplexQueue;

typedef struct {
    const char* replaceName;
    byte enabled;
    int parseError;
    word32 matchedPackets;
    word32 mutatedPackets;
    byte scratch[REGRESS_MUTATION_SCRATCH_SZ];
    word32 scratchSz;
    byte mode;
    /* Point for the X25519_LOW_ORDER modes */
    const byte* x25519Point;
    /* Terrapin bookkeeping */
    byte injectMsgId;
    word32 injectedPackets;
} KexReplyMutator;

typedef struct DuplexEndpoint {
    DuplexQueue inbound;
    struct DuplexEndpoint* peer;
    KexReplyMutator* mutator;
    word32 disconnectReason;
    byte isServer;
    byte sawDisconnect;
    /* What this endpoint put in its own plaintext KEXINIT */
    byte sentStrictKexMarker;
    byte sentExtInfoMarker;
    byte failSendMsgId; /* nonzero: fail the send of a packet with this id */
    byte blockSend;     /* nonzero: every send reports a would-block */
    byte shortSend;     /* nonzero: send what fits the peer's queue */
} DuplexEndpoint;

typedef struct {
    WOLFSSH_CTX* clientCtx;
    WOLFSSH_CTX* serverCtx;
    WOLFSSH* client;
    WOLFSSH* server;
    DuplexEndpoint clientIo;
    DuplexEndpoint serverIo;
    KexReplyMutator mutator;
} KexReplyHarness;

typedef struct {
    int clientRet;
    int clientErr;
    int serverRet;
    int serverErr;
    int clientSuccess;
    int serverSuccess;
    word32 steps;
} KexReplyRunResult;

static int ReadStringRef(word32* strSz, const byte** str,
        const byte* buf, word32 len, word32* idx)
{
    if (strSz == NULL || str == NULL || buf == NULL || idx == NULL) {
        return WS_BAD_ARGUMENT;
    }

    if (*idx > len || len - *idx < LENGTH_SZ) {
        return WS_PARSE_E;
    }

    *strSz = ReadUint32(buf + *idx);
    *idx += LENGTH_SZ;
    if (*strSz > len - *idx) {
        return WS_PARSE_E;
    }

    *str = buf + *idx;
    *idx += *strSz;

    return WS_SUCCESS;
}

static int RegressionClientUserAuth(byte authType,
        WS_UserAuthData* authData, void* ctx)
{
    static const char password[] = REGRESS_PASSWORD;

    (void)ctx;

    if (authType != WOLFSSH_USERAUTH_PASSWORD || authData == NULL) {
        return WOLFSSH_USERAUTH_INVALID_AUTHTYPE;
    }

    authData->sf.password.password = (byte*)password;
    authData->sf.password.passwordSz = (word32)WSTRLEN(password);

    return WOLFSSH_USERAUTH_SUCCESS;
}

static int RegressionServerUserAuth(byte authType,
        WS_UserAuthData* authData, void* ctx)
{
    static const char password[] = REGRESS_PASSWORD;
    word32 passwordSz = (word32)WSTRLEN(password);

    (void)ctx;

    if (authType != WOLFSSH_USERAUTH_PASSWORD || authData == NULL) {
        return WOLFSSH_USERAUTH_FAILURE;
    }

    if (authData->sf.password.password == NULL ||
            authData->sf.password.passwordSz != passwordSz) {
        return WOLFSSH_USERAUTH_FAILURE;
    }

    if (WMEMCMP(authData->sf.password.password, password, passwordSz) != 0) {
        return WOLFSSH_USERAUTH_FAILURE;
    }

    return WOLFSSH_USERAUTH_SUCCESS;
}

static int AcceptAnyServerHostKey(const byte* pubKey, word32 pubKeySz,
        void* ctx)
{
    (void)pubKey;
    (void)pubKeySz;
    (void)ctx;

    return 0;
}

static int RejectAnyServerHostKey(const byte* pubKey, word32 pubKeySz,
        void* ctx)
{
    (void)pubKey;
    (void)pubKeySz;
    (void)ctx;

    return 1;
}

static int QueueAppend(DuplexQueue* queue, const byte* data, word32 dataSz)
{
    if (queue == NULL || data == NULL) {
        return WS_BAD_ARGUMENT;
    }

    if (dataSz > sizeof(queue->data) - queue->len) {
        return WS_BUFFER_E;
    }

    WMEMCPY(queue->data + queue->len, data, dataSz);
    queue->len += dataSz;

    return WS_SUCCESS;
}

/* Locate the payload of an unbundled packet carrying msgId. Returns 1 with
 * payload set, 0 when the packet does not match, negative on bad framing. */
static int LocateSinglePacketPayload(const byte* packet, word32 packetSz,
        byte msgId, const byte** payload, word32* payloadSz)
{
    word32 packetLen, padLen;

    if (packetSz < UINT32_SZ + PAD_LENGTH_SZ + MSG_ID_SZ) {
        return 0;
    }

    packetLen = ReadUint32(packet);
    if (packetLen + UINT32_SZ != packetSz) {
        return 0;
    }

    padLen = packet[UINT32_SZ];
    if (packetLen < PAD_LENGTH_SZ + MSG_ID_SZ + padLen) {
        return WS_PARSE_E;
    }

    if (packet[UINT32_SZ + PAD_LENGTH_SZ] != msgId) {
        return 0;
    }

    *payload = packet + UINT32_SZ + PAD_LENGTH_SZ + MSG_ID_SZ;
    *payloadSz = packetSz - UINT32_SZ - PAD_LENGTH_SZ - MSG_ID_SZ - padLen;

    return 1;
}

/* Append key as a string, its trailing X25519 share replaced by point. The
 * share is last in the hybrid too. */
static word32 AppendLowOrderShare(byte* buf, word32 bufSz, word32 idx,
        const byte* key, word32 keySz, const byte* point)
{
    AssertNotNull(point);
    AssertTrue(keySz >= REGRESS_X25519_SZ);
    idx = AppendUint32(buf, bufSz, idx, keySz);
    idx = AppendData(buf, bufSz, idx, key, keySz - REGRESS_X25519_SZ);
    return AppendData(buf, bufSz, idx, point, REGRESS_X25519_SZ);
}

/* SIG_NAME replaces the signature name; SIG_DATA flips a signature byte. */
static int RewriteSingleKexDhReplyPacket(const byte* packet, word32 packetSz,
        byte mode, const char* replacement, const byte* point, byte* out,
        word32 outSz, word32* outLen)
{
    const byte* payload;
    const byte* pubKey;
    const byte* f;
    const byte* sigBlob;
    const byte* sigName;
    const byte* sigData;
    word32 payloadSz;
    word32 pubKeySz, fSz, sigBlobSz;
    word32 sigNameSz, sigDataSz;
    word32 idx = 0;
    word32 innerIdx = 0;
    word32 outerIdx = 0;
    word32 innerSigSz;
    int ret;
    byte payloadBuf[REGRESS_MUTATION_SCRATCH_SZ];
    byte innerSig[REGRESS_MUTATION_SCRATCH_SZ];

    if (out == NULL || outLen == NULL) {
        return WS_BAD_ARGUMENT;
    }
    if (mode == REGRESS_MUTATE_SIG_NAME && replacement == NULL) {
        return WS_BAD_ARGUMENT;
    }

    ret = LocateSinglePacketPayload(packet, packetSz, MSGID_KEXDH_REPLY,
            &payload, &payloadSz);
    if (ret != 1) {
        return ret;
    }

    if (ReadStringRef(&pubKeySz, &pubKey, payload, payloadSz, &idx) !=
            WS_SUCCESS) {
        return WS_PARSE_E;
    }
    if (ReadStringRef(&fSz, &f, payload, payloadSz, &idx) != WS_SUCCESS) {
        return WS_PARSE_E;
    }
    if (ReadStringRef(&sigBlobSz, &sigBlob, payload, payloadSz, &idx) !=
            WS_SUCCESS) {
        return WS_PARSE_E;
    }

    if (ReadStringRef(&sigNameSz, &sigName, sigBlob, sigBlobSz, &innerIdx) !=
            WS_SUCCESS) {
        return WS_PARSE_E;
    }
    if (ReadStringRef(&sigDataSz, &sigData, sigBlob, sigBlobSz, &innerIdx) !=
            WS_SUCCESS) {
        return WS_PARSE_E;
    }

    if (innerIdx != sigBlobSz) {
        return WS_PARSE_E;
    }

    innerSigSz = 0;
    if (mode == REGRESS_MUTATE_SIG_DATA) {
        word32 dataStart;
        word32 flipIdx;

        if (sigDataSz <= LENGTH_SZ) {
            return WS_PARSE_E;
        }
        innerSigSz = AppendBlob(innerSig, sizeof(innerSig), innerSigSz,
                sigName, sigNameSz);
        /* Signature data value bytes start after their length prefix. */
        dataStart = innerSigSz + LENGTH_SZ;
        innerSigSz = AppendBlob(innerSig, sizeof(innerSig), innerSigSz,
                sigData, sigDataSz);

        if (sigNameSz == sizeof("ssh-ed25519") - 1
                && WMEMCMP(sigName, "ssh-ed25519", sigNameSz) == 0) {
            /* Raw R || S: flip a byte of S so the verify rejects it. */
            flipIdx = dataStart + sigDataSz / 2;
        }
        else {
            /* RSA raw signature or ECC mpint r: flip an interior data byte. */
            flipIdx = dataStart + LENGTH_SZ;
        }
        innerSig[flipIdx] ^= 0xFF;
    }
    else if (mode == REGRESS_MUTATE_SIG_TRAIL) {
        innerSigSz = AppendBlob(innerSig, sizeof(innerSig), innerSigSz,
                sigName, sigNameSz);
        innerSigSz = AppendUint32(innerSig, sizeof(innerSig), innerSigSz,
                sigDataSz + 1);
        innerSigSz = AppendData(innerSig, sizeof(innerSig), innerSigSz,
                sigData, sigDataSz);
        innerSigSz = AppendByte(innerSig, sizeof(innerSig), innerSigSz, 0x00);
    }
    else if (mode == REGRESS_MUTATE_SIG_NAME_OVERRUN) {
        /* Nothing but a name length prefix, so the name it claims runs off
         * the end of the blob. */
        innerSigSz = AppendUint32(innerSig, sizeof(innerSig), innerSigSz,
                sigNameSz);
    }
    else if (mode == REGRESS_MUTATE_F_TRUNC ||
            mode == REGRESS_MUTATE_F_X25519_LOW_ORDER) {
        /* Signature blob is copied through untouched; only f changes. */
        if (fSz == 0) {
            return WS_PARSE_E;
        }
        if (mode == REGRESS_MUTATE_F_TRUNC) {
            fSz--;
        }
        innerSigSz = AppendBlob(innerSig, sizeof(innerSig), innerSigSz,
                sigName, sigNameSz);
        innerSigSz = AppendBlob(innerSig, sizeof(innerSig), innerSigSz,
                sigData, sigDataSz);
    }
    else {
        innerSigSz = AppendString(innerSig, sizeof(innerSig), innerSigSz,
                replacement);
        innerSigSz = AppendBlob(innerSig, sizeof(innerSig), innerSigSz,
                sigData, sigDataSz);
    }

    outerIdx = 0;
    outerIdx = AppendBlob(payloadBuf, sizeof(payloadBuf), outerIdx,
            pubKey, pubKeySz);
    if (mode == REGRESS_MUTATE_F_X25519_LOW_ORDER) {
        outerIdx = AppendLowOrderShare(payloadBuf, sizeof(payloadBuf),
                outerIdx, f, fSz, point);
    }
    else {
        outerIdx = AppendBlob(payloadBuf, sizeof(payloadBuf), outerIdx, f,
                fSz);
    }
    outerIdx = AppendBlob(payloadBuf, sizeof(payloadBuf), outerIdx,
            innerSig, innerSigSz);
    *outLen = WrapPacket(MSGID_KEXDH_REPLY, payloadBuf, outerIdx, out, outSz);

    return 1;
}

static int RewriteKexDhReplyPacket(const byte* packet, word32 packetSz,
        byte mode, const char* replacement, const byte* point, byte* out,
        word32 outSz, word32* outLen)
{
    word32 offset = 0;

    if (packet == NULL || out == NULL || outLen == NULL) {
        return WS_BAD_ARGUMENT;
    }

    while (packetSz - offset >= UINT32_SZ + PAD_LENGTH_SZ + MSG_ID_SZ) {
        word32 curPacketSz = ReadUint32(packet + offset) + UINT32_SZ;
        int rewriteRet;

        if (curPacketSz > packetSz - offset) {
            return 0;
        }

        if (packet[offset + UINT32_SZ + PAD_LENGTH_SZ] == MSGID_KEXDH_REPLY) {
            rewriteRet = RewriteSingleKexDhReplyPacket(packet + offset,
                    curPacketSz, mode, replacement, point, out, outSz,
                    outLen);
            if (rewriteRet <= 0) {
                return rewriteRet;
            }

            if (packetSz - offset - curPacketSz > outSz - *outLen) {
                return WS_BUFFER_E;
            }

            WMEMCPY(out + *outLen, packet + offset + curPacketSz,
                    packetSz - offset - curPacketSz);
            *outLen += packetSz - offset - curPacketSz;

            return 1;
        }

        offset += curPacketSz;
    }

    return 0;
}

/* Rewrite the peer public key string e of a KEXDH_INIT. */
static int RewriteSingleKexDhInitPacket(const byte* packet, word32 packetSz,
        byte mode, const byte* point, byte* out, word32 outSz,
        word32* outLen)
{
    const byte* payload;
    const byte* e;
    word32 payloadSz;
    word32 eSz;
    word32 idx = 0;
    word32 outerIdx = 0;
    int ret;
    byte payloadBuf[REGRESS_MUTATION_SCRATCH_SZ];

    if (out == NULL || outLen == NULL) {
        return WS_BAD_ARGUMENT;
    }

    ret = LocateSinglePacketPayload(packet, packetSz, MSGID_KEXDH_INIT,
            &payload, &payloadSz);
    if (ret != 1) {
        return ret;
    }

    if (ReadStringRef(&eSz, &e, payload, payloadSz, &idx) != WS_SUCCESS) {
        return WS_PARSE_E;
    }
    if (eSz == 0) {
        return WS_PARSE_E;
    }

    /* E_EMPTY keeps the framing valid but leaves e zero length, which is what
     * DoKexDhInit's range check rejects. E_TRUNC drops one byte instead. */
    if (mode == REGRESS_MUTATE_E_EMPTY) {
        outerIdx = AppendBlob(payloadBuf, sizeof(payloadBuf), outerIdx, e, 0);
    }
    else if (mode == REGRESS_MUTATE_E_X25519_LOW_ORDER) {
        outerIdx = AppendLowOrderShare(payloadBuf, sizeof(payloadBuf),
                outerIdx, e, eSz, point);
    }
    else {
        outerIdx = AppendBlob(payloadBuf, sizeof(payloadBuf), outerIdx, e,
                eSz - 1);
    }
    *outLen = WrapPacket(MSGID_KEXDH_INIT, payloadBuf, outerIdx, out, outSz);

    return 1;
}

#ifdef REGRESS_GEX_KEX_ALGO
/* Rewrite a KEXDH_GEX_GROUP: SHRINK puts the prime under the client's
 * requested floor, GEN_BAD drops the generator below 2. */
static int RewriteSingleKexDhGexGroupPacket(const byte* packet,
        word32 packetSz, byte mode, byte* out, word32 outSz, word32* outLen)
{
    const byte* payload;
    const byte* primeGroup;
    const byte* generator;
    word32 payloadSz;
    word32 primeGroupSz, generatorSz;
    word32 idx = 0;
    word32 outerIdx = 0;
    int ret;
    byte badGenerator = 1;
    byte payloadBuf[REGRESS_MUTATION_SCRATCH_SZ];

    if (out == NULL || outLen == NULL) {
        return WS_BAD_ARGUMENT;
    }

    ret = LocateSinglePacketPayload(packet, packetSz, MSGID_KEXDH_GEX_GROUP,
            &payload, &payloadSz);
    if (ret != 1) {
        return ret;
    }

    if (ReadStringRef(&primeGroupSz, &primeGroup, payload, payloadSz, &idx)
            != WS_SUCCESS) {
        return WS_PARSE_E;
    }
    if (ReadStringRef(&generatorSz, &generator, payload, payloadSz, &idx)
            != WS_SUCCESS) {
        return WS_PARSE_E;
    }

    if (mode == REGRESS_MUTATE_GEX_GROUP_SHRINK) {
        /* A group already at the target size would leave the test asserting
         * nothing, so fail loudly rather than pass the group through. */
        if (primeGroupSz <= REGRESS_GEX_SHRUNK_PRIME_SZ) {
            return WS_PARSE_E;
        }
        primeGroupSz = REGRESS_GEX_SHRUNK_PRIME_SZ;
    }
    else {
        /* Leave the prime valid so the range check passes and the generator
         * check is what rejects the group. */
        generator = &badGenerator;
        generatorSz = 1;
    }

    outerIdx = AppendBlob(payloadBuf, sizeof(payloadBuf), outerIdx,
            primeGroup, primeGroupSz);
    outerIdx = AppendBlob(payloadBuf, sizeof(payloadBuf), outerIdx,
            generator, generatorSz);
    *outLen = WrapPacket(MSGID_KEXDH_GEX_GROUP, payloadBuf, outerIdx,
            out, outSz);

    return 1;
}
#endif /* REGRESS_GEX_KEX_ALGO */

/* Substring search over a wire buffer, which is not NUL terminated. */
static int BufferContainsString(const byte* buf, word32 bufSz, const char* str)
{
    word32 strSz = (word32)WSTRLEN(str);
    word32 i;

    if (strSz == 0 || bufSz < strSz) {
        return 0;
    }

    for (i = 0; i + strSz <= bufSz; i++) {
        if (WMEMCMP(buf + i, str, strSz) == 0) {
            return 1;
        }
    }

    return 0;
}

/* Note the pseudo-KEX markers this endpoint advertises. Only the initial
 * KEXINIT travels in the clear, which is the one the strict KEX marker is
 * allowed on, so a rekey that wrongly re-advertises it is caught by the
 * marker never appearing rather than by reading the encrypted packet. */
static void NoteOutboundKexInitMarkers(DuplexEndpoint* endpoint,
        const byte* packet, word32 packetSz)
{
    const char* strictName = endpoint->isServer
        ? "kex-strict-s" : "kex-strict-c";
    const char* extInfoName = endpoint->isServer ? "ext-info-s" : "ext-info-c";

    if (BufferContainsString(packet, packetSz, strictName)) {
        endpoint->sentStrictKexMarker = 1;
    }
    if (BufferContainsString(packet, packetSz, extInfoName)) {
        endpoint->sentExtInfoMarker = 1;
    }
}

/* Build the packet a Terrapin attacker splices into the initial KEX. The
 * payload is four zero bytes, which reads as an empty string for IGNORE
 * (RFC 4253 section 11.2, and DoIgnore() only skips it), as a sequence
 * number for UNIMPLEMENTED, and as an empty extension list for EXT_INFO.
 * An unassigned id has no handler to read it at all. Sized to a multiple
 * of MIN_BLOCK_SZ because the packet travels in the clear. */
static void BuildInjectedPacketPlain(byte* out, word32 outSz, byte msgId)
{
    const byte padLen = 6;
    /* padLen field + msg id + empty string + padding */
    const word32 packetLen = PAD_LENGTH_SZ + MSG_ID_SZ + UINT32_SZ + padLen;

    AssertIntEQ(outSz, REGRESS_INJECT_PACKET_SZ);
    AssertIntEQ(UINT32_SZ + packetLen, REGRESS_INJECT_PACKET_SZ);

    (void)AppendUint32(out, outSz, 0, packetLen);
    out[UINT32_SZ] = padLen;
    out[UINT32_SZ + PAD_LENGTH_SZ] = msgId;
    /* empty string payload, then zero padding */
    WMEMSET(out + UINT32_SZ + PAD_LENGTH_SZ + MSG_ID_SZ, 0,
            UINT32_SZ + padLen);
}

/* The DISCONNECT form of the same splice. Strict KEX lets this one through
 * on purpose, so unlike the packets above it has to decode: DoDisconnect()
 * reads the reason code and both strings before it latches WS_DISCONNECT. */
static void BuildInjectedDisconnectPlain(byte* out, word32 outSz)
{
    const byte padLen = 6;
    /* padLen field + msg id + reason + two empty strings + padding */
    const word32 packetLen = PAD_LENGTH_SZ + MSG_ID_SZ + (3 * UINT32_SZ) +
            padLen;
    word32 idx;

    AssertIntEQ(outSz, REGRESS_INJECT_DISCONNECT_SZ);
    AssertIntEQ(UINT32_SZ + packetLen, REGRESS_INJECT_DISCONNECT_SZ);

    idx = AppendUint32(out, outSz, 0, packetLen);
    out[idx++] = padLen;
    out[idx++] = MSGID_DISCONNECT;
    idx = AppendUint32(out, outSz, idx, WOLFSSH_DISCONNECT_BY_APPLICATION);
    /* empty description and language strings, then zero padding */
    WMEMSET(out + idx, 0, outSz - idx);
}

/* Lay down the packet to splice in, reporting how long it came out. */
static word32 BuildInjectedPacket(byte* out, word32 outSz, byte msgId)
{
    AssertIntEQ(outSz, REGRESS_INJECT_MAX_SZ);

    if (msgId == MSGID_DISCONNECT) {
        BuildInjectedDisconnectPlain(out, REGRESS_INJECT_DISCONNECT_SZ);
        return REGRESS_INJECT_DISCONNECT_SZ;
    }

    BuildInjectedPacketPlain(out, REGRESS_INJECT_PACKET_SZ, msgId);
    return REGRESS_INJECT_PACKET_SZ;
}

/* Walk a plaintext write looking for the packet carrying msgId, reporting
 * the offset it starts at. Only sound before NEWKEYS, where the framing is
 * readable; the Terrapin splice point is by definition in that window. */
static int FindPlainPacketOffset(const byte* packet, word32 packetSz,
        byte msgId, word32* offsetOut)
{
    word32 offset = 0;

    while (packetSz - offset >= UINT32_SZ + PAD_LENGTH_SZ + MSG_ID_SZ) {
        word32 curPacketSz = ReadUint32(packet + offset) + UINT32_SZ;

        if (curPacketSz > packetSz - offset ||
                curPacketSz < UINT32_SZ + PAD_LENGTH_SZ + MSG_ID_SZ +
                        MIN_PAD_LENGTH) {
            return 0;
        }

        if (packet[offset + UINT32_SZ + PAD_LENGTH_SZ] == msgId) {
            *offsetOut = offset;
            return 1;
        }

        offset += curPacketSz;
    }

    return 0;
}

/* The Terrapin prefix-truncation attack (CVE-2023-48795). Nothing in the
 * initial KEX is authenticated, so a man in the middle can splice an extra
 * SSH_MSG_IGNORE in ahead of the victim's NEWKEYS. The victim accepts it,
 * and from then on its inbound sequence number runs one ahead of what the
 * peer is MACing against.
 *
 * The published attack pairs that with deleting a packet after NEWKEYS to
 * put the counters back in step, silently truncating the stream. That step
 * only works when the cipher takes its nonce from the sequence number,
 * as chacha20-poly1305@openssh.com does. wolfSSH's AES-GCM, CTR, and CBC
 * modes carry chained cipher state, so a deletion breaks decryption
 * outright. The injection alone is what these tests exercise, and refusing
 * it is what the mitigation has to do. */
static void TerrapinInject(DuplexEndpoint* endpoint,
        const byte** output, word32* outputSz)
{
    KexReplyMutator* mutator = endpoint->mutator;
    byte injectPkt[REGRESS_INJECT_MAX_SZ];
    word32 injectPktSz;
    word32 anchorOffset;
    byte anchorMsgId = MSGID_NEWKEYS;

    if (mutator->mode == REGRESS_MUTATE_TERRAPIN_PRE_KEXINIT) {
        anchorMsgId = MSGID_KEXINIT;
    }
    else if (mutator->mode == REGRESS_MUTATE_TERRAPIN_PRE_KEXDH) {
        anchorMsgId = MSGID_KEXDH_INIT;
    }

    if (mutator->injectedPackets > 0) {
        return;
    }
    if (!FindPlainPacketOffset(*output, *outputSz, anchorMsgId,
            &anchorOffset)) {
        return;
    }

    injectPktSz = BuildInjectedPacket(injectPkt, (word32)sizeof(injectPkt),
            mutator->injectMsgId);

    /* Pass through what precedes the anchor, then the forged packet; the
     * caller forwards the rest. */
    if (anchorOffset > 0) {
        AssertIntEQ(QueueAppend(&endpoint->peer->inbound, *output,
                anchorOffset), WS_SUCCESS);
    }
    AssertIntEQ(QueueAppend(&endpoint->peer->inbound, injectPkt,
            injectPktSz), WS_SUCCESS);

    mutator->injectedPackets++;
    *output += anchorOffset;
    *outputSz -= anchorOffset;
}

/* Each splices a packet into the initial KEX ahead of a different one. */
static int IsTerrapinMode(byte mode)
{
    return mode == REGRESS_MUTATE_TERRAPIN ||
            mode == REGRESS_MUTATE_TERRAPIN_C2S ||
            mode == REGRESS_MUTATE_TERRAPIN_PRE_KEXINIT ||
            mode == REGRESS_MUTATE_TERRAPIN_PRE_KEXDH;
}

/* The E_ modes, TERRAPIN_C2S and TERRAPIN_PRE_KEXDH rewrite the client's
 * messages; the rest rewrite the server's. */
static int MutatorTargetsEndpoint(byte mode, byte isServer)
{
    if (mode == REGRESS_MUTATE_E_TRUNC || mode == REGRESS_MUTATE_E_EMPTY ||
            mode == REGRESS_MUTATE_E_X25519_LOW_ORDER ||
            mode == REGRESS_MUTATE_TERRAPIN_C2S ||
            mode == REGRESS_MUTATE_TERRAPIN_PRE_KEXDH) {
        return !isServer;
    }
    return isServer != 0;
}

/* Record a plaintext DISCONNECT leaving this endpoint. KEX-time traffic is
 * unencrypted, so the reason code is readable straight off the wire. */
static void NoteOutboundDisconnect(DuplexEndpoint* endpoint,
        const byte* packet, word32 packetSz)
{
    word32 offset = 0;
    word32 packetLen;
    word32 padLen;

    while (packetSz - offset >= UINT32_SZ + PAD_LENGTH_SZ + MSG_ID_SZ) {
        word32 curPacketSz = ReadUint32(packet + offset) + UINT32_SZ;

        /* Valid framing carries a pad length, a message id and the minimum
         * padding, so a shorter declared packet cannot hold the id read
         * below. */
        if (curPacketSz > packetSz - offset ||
                curPacketSz < UINT32_SZ + PAD_LENGTH_SZ + MSG_ID_SZ +
                        MIN_PAD_LENGTH) {
            return;
        }

        /* The reason code lives in the payload, so bound it against the
         * payload rather than the buffer: padding is not readable content. */
        packetLen = curPacketSz - UINT32_SZ;
        padLen = packet[offset + UINT32_SZ];
        if (packet[offset + UINT32_SZ + PAD_LENGTH_SZ] == MSGID_DISCONNECT &&
                packetLen >= padLen + PAD_LENGTH_SZ + MSG_ID_SZ + UINT32_SZ) {
            endpoint->sawDisconnect = 1;
            endpoint->disconnectReason = ReadUint32(packet + offset +
                    UINT32_SZ + PAD_LENGTH_SZ + MSG_ID_SZ);
            return;
        }

        offset += curPacketSz;
    }
}

static int DuplexRecv(WOLFSSH* ssh, void* buf, word32 sz, void* ctx)
{
    DuplexEndpoint* endpoint = (DuplexEndpoint*)ctx;
    word32 readSz;

    (void)ssh;

    if (endpoint == NULL || buf == NULL) {
        return WS_CBIO_ERR_GENERAL;
    }

    if (endpoint->inbound.len == 0) {
        return WS_CBIO_ERR_WANT_READ;
    }

    readSz = sz;
    if (readSz > endpoint->inbound.len) {
        readSz = endpoint->inbound.len;
    }

    WMEMCPY(buf, endpoint->inbound.data, readSz);
    endpoint->inbound.len -= readSz;
    if (endpoint->inbound.len > 0) {
        WMEMMOVE(endpoint->inbound.data, endpoint->inbound.data + readSz,
                endpoint->inbound.len);
    }

    return (int)readSz;
}

static int DuplexSend(WOLFSSH* ssh, void* buf, word32 sz, void* ctx)
{
    DuplexEndpoint* endpoint = (DuplexEndpoint*)ctx;
    const byte* output = (const byte*)buf;
    word32 outputSz = sz;
    int ret;

    if (endpoint == NULL || endpoint->peer == NULL || buf == NULL) {
        return WS_CBIO_ERR_GENERAL;
    }

    /* A peer that has stopped reading: nothing this side sends leaves. */
    if (endpoint->blockSend) {
        return WS_CBIO_ERR_WANT_WRITE;
    }

    /* A slow reader: a short send, or a would-block once its queue is full,
     * instead of failing the send. */
    if (endpoint->shortSend) {
        word32 room = REGRESS_DUPLEX_QUEUE_SZ - endpoint->peer->inbound.len;

        if (room == 0) {
            return WS_CBIO_ERR_WANT_WRITE;
        }
        if (outputSz > room) {
            outputSz = room;
            sz = room;
        }
    }

    if (endpoint->failSendMsgId != 0 &&
            outputSz > UINT32_SZ + PAD_LENGTH_SZ &&
            output[UINT32_SZ + PAD_LENGTH_SZ] == endpoint->failSendMsgId) {
        return WS_CBIO_ERR_GENERAL;
    }

    if (endpoint->mutator != NULL &&
            endpoint->mutator->enabled &&
            IsTerrapinMode(endpoint->mutator->mode) &&
            MutatorTargetsEndpoint(endpoint->mutator->mode,
                    endpoint->isServer) &&
            !(outputSz >= REGRESS_SSH_PROTO_PREFIX_SZ &&
              WMEMCMP(output, REGRESS_SSH_PROTO_PREFIX,
                      REGRESS_SSH_PROTO_PREFIX_SZ) == 0)) {
        TerrapinInject(endpoint, &output, &outputSz);
    }

    if (endpoint->mutator != NULL &&
            endpoint->mutator->enabled &&
            !IsTerrapinMode(endpoint->mutator->mode) &&
            MutatorTargetsEndpoint(endpoint->mutator->mode,
                    endpoint->isServer) &&
            endpoint->mutator->mutatedPackets == 0 &&
            outputSz >= UINT32_SZ + PAD_LENGTH_SZ + MSG_ID_SZ &&
            !(outputSz >= REGRESS_SSH_PROTO_PREFIX_SZ &&
              WMEMCMP(output, REGRESS_SSH_PROTO_PREFIX,
                      REGRESS_SSH_PROTO_PREFIX_SZ) == 0)) {
        word32 mutatedSz = 0;
        int mutateRet;

        if (endpoint->mutator->mode == REGRESS_MUTATE_E_TRUNC ||
                endpoint->mutator->mode == REGRESS_MUTATE_E_EMPTY ||
                endpoint->mutator->mode == REGRESS_MUTATE_E_X25519_LOW_ORDER) {
            /* KEXDH_INIT is never bundled, so no packet scan is needed. */
            mutateRet = RewriteSingleKexDhInitPacket(output, outputSz,
                    endpoint->mutator->mode, endpoint->mutator->x25519Point,
                    endpoint->mutator->scratch,
                    (word32)sizeof(endpoint->mutator->scratch), &mutatedSz);
        }
#ifdef REGRESS_GEX_KEX_ALGO
        else if (endpoint->mutator->mode == REGRESS_MUTATE_GEX_GROUP_SHRINK ||
                endpoint->mutator->mode == REGRESS_MUTATE_GEX_GEN_BAD) {
            /* GEX_GROUP answers a request of its own, so it is not bundled. */
            mutateRet = RewriteSingleKexDhGexGroupPacket(output, outputSz,
                    endpoint->mutator->mode, endpoint->mutator->scratch,
                    (word32)sizeof(endpoint->mutator->scratch), &mutatedSz);
        }
#endif
        else {
            mutateRet = RewriteKexDhReplyPacket(output, outputSz,
                    endpoint->mutator->mode, endpoint->mutator->replaceName,
                    endpoint->mutator->x25519Point,
                    endpoint->mutator->scratch,
                    (word32)sizeof(endpoint->mutator->scratch), &mutatedSz);
        }
        if (mutateRet < 0) {
            endpoint->mutator->parseError = mutateRet;
            return WS_CBIO_ERR_GENERAL;
        }
        if (mutateRet > 0) {
            endpoint->mutator->matchedPackets++;
            endpoint->mutator->mutatedPackets++;
            endpoint->mutator->scratchSz = mutatedSz;
            output = endpoint->mutator->scratch;
            outputSz = mutatedSz;
        }
    }

    /* Only scan plaintext records. AEAD modes send the packet length as
     * cleartext AAD, so an encrypted payload byte can look like a message
     * id and trip the sniffer. Every disconnect under test predates NEWKEYS. */
    if (ssh != NULL && ssh->encryptId == ID_NONE &&
            !(outputSz >= REGRESS_SSH_PROTO_PREFIX_SZ &&
              WMEMCMP(output, REGRESS_SSH_PROTO_PREFIX,
                      REGRESS_SSH_PROTO_PREFIX_SZ) == 0)) {
        NoteOutboundDisconnect(endpoint, output, outputSz);
        NoteOutboundKexInitMarkers(endpoint, output, outputSz);
    }

    ret = QueueAppend(&endpoint->peer->inbound, output, outputSz);
    if (ret != WS_SUCCESS) {
        return WS_CBIO_ERR_GENERAL;
    }

    return (int)sz;
}

static void InitDuplexPair(DuplexEndpoint* client, DuplexEndpoint* server,
        KexReplyMutator* mutator)
{
    WMEMSET(client, 0, sizeof(*client));
    WMEMSET(server, 0, sizeof(*server));

    client->peer = server;
    server->peer = client;
    client->mutator = mutator;
    server->mutator = mutator;
    server->isServer = 1;
}

static void FreeKexReplyHarness(KexReplyHarness* harness)
{
    if (harness->client != NULL) {
        wolfSSH_free(harness->client);
    }
    if (harness->server != NULL) {
        wolfSSH_free(harness->server);
    }
    if (harness->clientCtx != NULL) {
        wolfSSH_CTX_free(harness->clientCtx);
    }
    if (harness->serverCtx != NULL) {
        wolfSSH_CTX_free(harness->serverCtx);
    }
}

static void InitKexReplyHarnessKex(KexReplyHarness* harness,
        const char* kexAlgo, const char* keyAlgo, const char* keyPath,
        byte mutateReply, byte mutateMode, const char* replaceName,
        byte skipPublicKeyCheck)
{
    byte keyBuf[2048];
    word32 keySz;

    if (kexAlgo == NULL) {
        kexAlgo = KEXDH_REPLY_REGRESS_KEX_ALGO;
    }

    WMEMSET(harness, 0, sizeof(*harness));

    InitDuplexPair(&harness->clientIo, &harness->serverIo, &harness->mutator);
    harness->mutator.enabled = mutateReply;
    harness->mutator.mode = mutateMode;
    harness->mutator.replaceName = replaceName;

    harness->clientCtx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    AssertNotNull(harness->clientCtx);
    harness->serverCtx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    AssertNotNull(harness->serverCtx);

    AssertIntEQ(wolfSSH_CTX_SetAlgoListKex(harness->clientCtx, kexAlgo),
            WS_SUCCESS);
    AssertIntEQ(wolfSSH_CTX_SetAlgoListKex(harness->serverCtx, kexAlgo),
            WS_SUCCESS);
    AssertIntEQ(wolfSSH_CTX_SetAlgoListKey(harness->clientCtx, keyAlgo),
            WS_SUCCESS);
    AssertIntEQ(wolfSSH_CTX_SetAlgoListKey(harness->serverCtx, keyAlgo),
            WS_SUCCESS);

    wolfSSH_SetIORecv(harness->clientCtx, DuplexRecv);
    wolfSSH_SetIOSend(harness->clientCtx, DuplexSend);
    wolfSSH_SetIORecv(harness->serverCtx, DuplexRecv);
    wolfSSH_SetIOSend(harness->serverCtx, DuplexSend);

    wolfSSH_SetUserAuth(harness->clientCtx, RegressionClientUserAuth);
    wolfSSH_SetUserAuth(harness->serverCtx, RegressionServerUserAuth);
    if (!skipPublicKeyCheck) {
        wolfSSH_CTX_SetPublicKeyCheck(harness->clientCtx, AcceptAnyServerHostKey);
    }

    keySz = LoadFileBuffer(keyPath, keyBuf, sizeof(keyBuf));
    AssertTrue(keySz > 0);
    AssertIntEQ(wolfSSH_CTX_UsePrivateKey_buffer(harness->serverCtx, keyBuf,
            keySz, WOLFSSH_FORMAT_ASN1), WS_SUCCESS);

    harness->client = wolfSSH_new(harness->clientCtx);
    AssertNotNull(harness->client);
    harness->server = wolfSSH_new(harness->serverCtx);
    AssertNotNull(harness->server);

    wolfSSH_SetIOReadCtx(harness->client, &harness->clientIo);
    wolfSSH_SetIOWriteCtx(harness->client, &harness->clientIo);
    wolfSSH_SetIOReadCtx(harness->server, &harness->serverIo);
    wolfSSH_SetIOWriteCtx(harness->server, &harness->serverIo);

    AssertIntEQ(wolfSSH_SetUsername(harness->client, REGRESS_USERNAME),
            WS_SUCCESS);
}

static void InitKexReplyHarnessEx(KexReplyHarness* harness,
        const char* keyAlgo, const char* keyPath, byte mutateReply,
        byte mutateMode, const char* replaceName, byte skipPublicKeyCheck)
{
    InitKexReplyHarnessKex(harness, NULL, keyAlgo, keyPath, mutateReply,
            mutateMode, replaceName, skipPublicKeyCheck);
}

static void InitKexReplyHarness(KexReplyHarness* harness,
        const char* keyAlgo, const char* keyPath, byte mutateReply,
        const char* replaceName)
{
    InitKexReplyHarnessEx(harness, keyAlgo, keyPath,
            mutateReply, REGRESS_MUTATE_SIG_NAME, replaceName, 0);
}

static int IsHandshakeRetryable(int err)
{
    return err == WS_WANT_READ || err == WS_WANT_WRITE ||
            err == WS_AUTH_PENDING;
}

static void RunKexReplyHandshake(KexReplyHarness* harness,
        KexReplyRunResult* result)
{
    word32 step;

    WMEMSET(result, 0, sizeof(*result));
    result->clientRet = WS_FATAL_ERROR;
    result->serverRet = WS_FATAL_ERROR;

    for (step = 0; step < REGRESS_MAX_HANDSHAKE_STEPS; step++) {
        if (!result->clientSuccess) {
            result->clientRet = wolfSSH_connect(harness->client);
            result->clientErr = wolfSSH_get_error(harness->client);
            if (result->clientRet == WS_SUCCESS) {
                result->clientSuccess = 1;
            }
            else if (!IsHandshakeRetryable(result->clientErr)) {
                result->steps = step + 1;
                return;
            }
        }

        if (!result->serverSuccess) {
            result->serverRet = wolfSSH_accept(harness->server);
            result->serverErr = wolfSSH_get_error(harness->server);
            if (result->serverRet == WS_SUCCESS) {
                result->serverSuccess = 1;
            }
            else if (!IsHandshakeRetryable(result->serverErr)) {
                result->steps = step + 1;
                return;
            }
        }

        if (result->clientSuccess && result->serverSuccess) {
            result->steps = step + 1;
            return;
        }
    }

    result->steps = REGRESS_MAX_HANDSHAKE_STEPS;
}

/* The shared secret K does not outlive the key exchange. */
static int KexSecretWiped(const WOLFSSH* ssh)
{
    word32 i;

    if (ssh->kSz != 0)
        return 0;
    for (i = 0; i < (word32)sizeof(ssh->k); i++) {
        if (ssh->k[i] != 0)
            return 0;
    }
    return 1;
}

/* A NULL kexAlgo uses the harness default. */
static void AssertHandshakeSucceedsKex(const char* kexAlgo,
        const char* keyAlgo, const char* keyPath)
{
    KexReplyHarness harness;
    KexReplyRunResult result;

    InitKexReplyHarnessKex(&harness, kexAlgo, keyAlgo, keyPath, 0,
            REGRESS_MUTATE_SIG_NAME, NULL, 0);
    RunKexReplyHandshake(&harness, &result);

    AssertTrue(result.clientSuccess);
    AssertTrue(result.serverSuccess);
    AssertTrue(KexSecretWiped(harness.client));
    AssertTrue(KexSecretWiped(harness.server));
    AssertIntEQ(harness.mutator.mutatedPackets, 0);
    AssertIntEQ(harness.client->connectState, CONNECT_SERVER_CHANNEL_REQUEST_DONE);
    AssertIntEQ(harness.server->acceptState, ACCEPT_CLIENT_SESSION_ESTABLISHED);
    /* A clean handshake sends no disconnect, so the sniffer the rejection
     * tests rely on is proven not to fire on its own. */
    AssertFalse(harness.clientIo.sawDisconnect);
    AssertFalse(harness.serverIo.sawDisconnect);

    FreeKexReplyHarness(&harness);
}

static void AssertHandshakeSucceeds(const char* keyAlgo, const char* keyPath)
{
    AssertHandshakeSucceedsKex(NULL, keyAlgo, keyPath);
}

static void AssertHandshakeRejectsMutatedReply(const char* keyAlgo,
        const char* keyPath, const char* replaceName, int expectedErr)
{
    KexReplyHarness harness;
    KexReplyRunResult result;

    InitKexReplyHarness(&harness, keyAlgo, keyPath, 1, replaceName);
    RunKexReplyHandshake(&harness, &result);

    AssertIntEQ(harness.mutator.parseError, 0);
    AssertIntEQ(harness.mutator.matchedPackets, 1);
    AssertIntEQ(harness.mutator.mutatedPackets, 1);
    AssertFalse(result.clientSuccess);
    AssertFalse(harness.client->connectState >= CONNECT_KEYED);
    AssertTrue(result.clientRet == WS_FATAL_ERROR);
    AssertTrue(result.clientErr != WS_WANT_READ && result.clientErr != WS_WANT_WRITE);
    AssertIntEQ(result.clientErr, expectedErr);

    FreeKexReplyHarness(&harness);
}

#ifndef WOLFSSH_NO_RSA_SHA2_256
/* Counts the shell requests the application-driven server answered. */
static int appChannelsShellReqCount;

static int AppChannelsShellCb(WOLFSSH_CHANNEL* channel, void* ctx)
{
    (void)channel;
    (void)ctx;
    appChannelsShellReqCount++;
    return 0;
}

/* Drive an application-driven server: wolfSSH_accept() is expected to return
 * at userauth, so the channel open and the shell request are answered by
 * wolfSSH_worker() calls the application makes itself. */
static void RunAppChannelsHandshake(KexReplyHarness* harness,
        KexReplyRunResult* result)
{
    word32 step;

    WMEMSET(result, 0, sizeof(*result));
    result->clientRet = WS_FATAL_ERROR;
    result->serverRet = WS_FATAL_ERROR;

    for (step = 0; step < REGRESS_MAX_HANDSHAKE_STEPS; step++) {
        if (!result->clientSuccess) {
            result->clientRet = wolfSSH_connect(harness->client);
            result->clientErr = wolfSSH_get_error(harness->client);
            if (result->clientRet == WS_SUCCESS) {
                result->clientSuccess = 1;
            }
            else if (!IsHandshakeRetryable(result->clientErr)) {
                result->steps = step + 1;
                return;
            }
        }

        if (!result->serverSuccess) {
            result->serverRet = wolfSSH_accept(harness->server);
            result->serverErr = wolfSSH_get_error(harness->server);
            if (result->serverRet == WS_SUCCESS) {
                result->serverSuccess = 1;
            }
            else if (!IsHandshakeRetryable(result->serverErr)) {
                result->steps = step + 1;
                return;
            }
        }
        else if (harness->server->clientState < CLIENT_DONE) {
            result->serverRet = wolfSSH_worker(harness->server, NULL);
            result->serverErr = wolfSSH_get_error(harness->server);
            if (result->serverRet < WS_SUCCESS
                    && result->serverErr != WS_CHAN_RXD
                    && !IsHandshakeRetryable(result->serverErr)) {
                result->steps = step + 1;
                return;
            }
        }

        if (result->clientSuccess && result->serverSuccess
                && harness->server->clientState >= CLIENT_DONE) {
            result->steps = step + 1;
            return;
        }
    }

    result->steps = REGRESS_MAX_HANDSHAKE_STEPS;
}

/* With wolfSSH_SetAppChannels() on, accept() stops once the user is
 * authenticated and the shell request lands on the callback instead. */
static void TestAppChannelsAcceptStopsAtUserAuth(void)
{
    KexReplyHarness harness;
    KexReplyRunResult result;

    appChannelsShellReqCount = 0;

    InitKexReplyHarness(&harness, "rsa-sha2-256", REGRESS_SERVER_KEY_PATH,
            0, NULL);
    AssertIntEQ(wolfSSH_CTX_SetChannelReqShellCb(harness.serverCtx,
            AppChannelsShellCb), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAppChannels(harness.server, 1), WS_SUCCESS);

    RunAppChannelsHandshake(&harness, &result);

    AssertTrue(result.clientSuccess);
    AssertTrue(result.serverSuccess);
    AssertIntEQ(harness.server->acceptState, ACCEPT_SERVER_USERAUTH_SENT);
    AssertIntEQ(harness.server->clientState, CLIENT_DONE);
    AssertIntEQ(appChannelsShellReqCount, 1);
    AssertIntEQ(harness.client->connectState,
            CONNECT_SERVER_CHANNEL_REQUEST_DONE);
    AssertFalse(harness.clientIo.sawDisconnect);
    AssertFalse(harness.serverIo.sawDisconnect);

    FreeKexReplyHarness(&harness);
}

/* Same mode, no callback registered: nothing can start the shell once
 * accept() has returned, so the request is refused. The default mode
 * accepts it, which AssertHandshakeSucceeds() covers. */
static void TestAppChannelsNoShellCbRejects(void)
{
    KexReplyHarness harness;
    KexReplyRunResult result;

    InitKexReplyHarness(&harness, "rsa-sha2-256", REGRESS_SERVER_KEY_PATH,
            0, NULL);
    AssertIntEQ(wolfSSH_SetAppChannels(harness.server, 1), WS_SUCCESS);

    RunAppChannelsHandshake(&harness, &result);

    /* RunAppChannelsHandshake() also leaves clientSuccess clear when it
     * runs out of steps with neither side erroring, so pin the refusal
     * itself: the client stopped early, and for the right reason. */
    AssertFalse(result.clientSuccess);
    AssertTrue(result.steps < REGRESS_MAX_HANDSHAKE_STEPS);
    AssertIntEQ(result.clientErr, WS_CHANOPEN_FAILED);
    AssertTrue(harness.client->connectState <
            CONNECT_SERVER_CHANNEL_REQUEST_DONE);
    AssertIntEQ(harness.server->acceptState, ACCEPT_SERVER_USERAUTH_SENT);

    FreeKexReplyHarness(&harness);
}

/* The flag is documented as a context setting first, so pin the setter
 * returns and the inheritance wolfSSH_new() does. */
static void TestAppChannelsCtxInherits(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;

    AssertIntEQ(wolfSSH_CTX_SetAppChannels(NULL, 1), WS_SSH_CTX_NULL_E);
    AssertIntEQ(wolfSSH_SetAppChannels(NULL, 1), WS_SSH_NULL_E);

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    AssertNotNull(ctx);

    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AssertIntEQ(ssh->appChannels, 0);
    wolfSSH_free(ssh);

    AssertIntEQ(wolfSSH_CTX_SetAppChannels(ctx, 1), WS_SUCCESS);

    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AssertIntEQ(ssh->appChannels, 1);
    AssertIntEQ(wolfSSH_SetAppChannels(ssh, 0), WS_SUCCESS);
    AssertIntEQ(ssh->appChannels, 0);
    wolfSSH_free(ssh);

    wolfSSH_CTX_free(ctx);
}

/* Turning the mode on after accept() established the session must not leave
 * the accept loop hunting for a state it has already stepped past. The flag
 * still reaches DoChannelRequest() from there, which is what ssh.h promises,
 * so pin both halves: accept() stays put, the requests that follow flip. */
static void TestAppChannelsLateEnableReturns(void)
{
    KexReplyHarness harness;
    KexReplyRunResult result;
    /* SSH_MSG_CHANNEL_REQUEST body: channel 0, "shell", wantReply. */
    static byte payShell[] = {
        0x00,0x00,0x00,0x00,                /* channelId = 0  */
        0x00,0x00,0x00,0x05,                /* typeSz = 5     */
        0x73,0x68,0x65,0x6C,0x6C,           /* "shell"        */
        0x01                                /* wantReply = 1  */
    };
    word32 idx;

    InitKexReplyHarness(&harness, "rsa-sha2-256", REGRESS_SERVER_KEY_PATH,
            0, NULL);

    RunKexReplyHandshake(&harness, &result);

    AssertTrue(result.serverSuccess);
    AssertIntEQ(harness.server->acceptState,
            ACCEPT_CLIENT_SESSION_ESTABLISHED);

    /* White box: the handshake's shell holds the session. Clear the grant
     * before each request so only the mode decides. */
    AssertNotNull(harness.server->channelList);
    harness.server->channelList->sessionGranted = 0;

    /* Default mode, no callback registered: the request is granted. */
    idx = 0;
    AssertIntEQ(wolfSSH_TestDoChannelRequest(harness.server, payShell,
            (word32)sizeof(payShell), &idx), WS_SUCCESS);
    AssertIntEQ(wolfSSH_worker(harness.client, NULL), WS_SUCCESS);

    AssertIntEQ(wolfSSH_SetAppChannels(harness.server, 1), WS_SUCCESS);
    AssertIntEQ(wolfSSH_accept(harness.server), WS_SUCCESS);
    AssertIntEQ(harness.server->acceptState,
            ACCEPT_CLIENT_SESSION_ESTABLISHED);

    /* Same request, same session, mode now on: refused instead. */
    harness.server->channelList->sessionGranted = 0;
    idx = 0;
    AssertIntEQ(wolfSSH_TestDoChannelRequest(harness.server, payShell,
            (word32)sizeof(payShell), &idx), WS_SUCCESS);
    AssertTrue(wolfSSH_worker(harness.client, NULL) < WS_SUCCESS);
    AssertIntEQ(wolfSSH_get_error(harness.client), WS_CHANOPEN_FAILED);

    FreeKexReplyHarness(&harness);
}

/* Refuses the session request, and records what the channel showed. */
static int rejectShellReqCalls;
static WS_SessionType rejectShellReqType;

static int RejectShellReqCb(WOLFSSH_CHANNEL* channel, void* ctx)
{
    (void)ctx;
    rejectShellReqCalls++;
    rejectShellReqType = wolfSSH_ChannelGetSessionType(channel);
    return 1;
}

/* A shell request the callback refuses gets CHANNEL_FAILURE and nothing
 * more: the channel keeps no session type, and accept() stays where it was,
 * waiting on a request it can grant, rather than reporting an established
 * session it just refused. */
static void TestSessionReqRejectedKeepsAcceptWaiting(void)
{
    KexReplyHarness harness;
    KexReplyRunResult result;
    WOLFSSH_CHANNEL* channel;
    WS_SessionType sessionType;

    rejectShellReqCalls = 0;
    rejectShellReqType = WOLFSSH_SESSION_UNKNOWN;

    InitKexReplyHarness(&harness, "rsa-sha2-256", REGRESS_SERVER_KEY_PATH,
            0, NULL);
    AssertIntEQ(wolfSSH_CTX_SetChannelReqShellCb(harness.serverCtx,
            RejectShellReqCb), WS_SUCCESS);

    RunKexReplyHandshake(&harness, &result);

    AssertIntEQ(rejectShellReqCalls, 1);
    AssertIntEQ(rejectShellReqType, WOLFSSH_SESSION_SHELL);
    AssertFalse(result.clientSuccess);
    AssertIntEQ(result.clientErr, WS_CHANOPEN_FAILED);
    AssertFalse(result.serverSuccess);
    AssertIntEQ(harness.server->acceptState,
            ACCEPT_SERVER_CHANNEL_ACCEPT_SENT);
    AssertTrue(harness.server->clientState < CLIENT_DONE);
    sessionType = wolfSSH_GetSessionType(harness.server);
    AssertIntEQ(sessionType, WOLFSSH_SESSION_UNKNOWN);
    channel = wolfSSH_ChannelNext(harness.server, NULL);
    AssertNotNull(channel);
    AssertIntEQ(channel->sessionType, WOLFSSH_SESSION_UNKNOWN);
    AssertFalse(harness.clientIo.sawDisconnect);
    AssertFalse(harness.serverIo.sawDisconnect);

    FreeKexReplyHarness(&harness);
}

static void TestKexDhReplyRejectsRsaSha2_256SigNameDowngrade(void)
{
    AssertHandshakeSucceeds("rsa-sha2-256", REGRESS_SERVER_KEY_PATH);
    /* Same-length wrong name reaches the WMEMCMP, not just the length check. */
    AssertHandshakeRejectsMutatedReply("rsa-sha2-256", REGRESS_SERVER_KEY_PATH,
            "rsa-sha2-512", WS_PARSE_E);
}
#endif

#ifndef WOLFSSH_NO_RSA_SHA2_512
static void TestKexDhReplyRejectsRsaSha2_512SigNameDowngrade(void)
{
    AssertHandshakeSucceeds("rsa-sha2-512", REGRESS_SERVER_KEY_PATH);
    AssertHandshakeRejectsMutatedReply("rsa-sha2-512", REGRESS_SERVER_KEY_PATH,
            "rsa-sha2-256", WS_PARSE_E);
}
#endif

#ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP256
static void TestKexDhReplyRejectsEccSigNameDowngrade(void)
{
    AssertHandshakeSucceeds("ecdsa-sha2-nistp256", REGRESS_SERVER_KEY_ECC_PATH);
    AssertHandshakeRejectsMutatedReply("ecdsa-sha2-nistp256",
            REGRESS_SERVER_KEY_ECC_PATH, "ecdsa-sha2-nistp384", WS_PARSE_E);
}
#endif

#if !defined(WOLFSSH_NO_RSA_SHA2_256) && \
    !defined(WOLFSSH_NO_ECDSA_SHA2_NISTP256)
#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_FREE)
/* Device 0 is the devId a zeroed, never-initialized key carries, so a
 * wolfCrypt free of one is dispatched here. */
#define REGRESS_ZERO_DEVID 0
static int noHostKeyRsaFrees;

static int NoHostKeyFreeCb(int devId, wc_CryptoInfo* info, void* ctx)
{
    (void)devId;
    (void)ctx;
    if (info != NULL && info->algo_type == WC_ALGO_TYPE_FREE
            && info->free.algo == WC_ALGO_TYPE_PK
            && info->free.type == WC_PK_TYPE_RSA) {
        noHostKeyRsaFrees++;
    }
    return CRYPTOCB_UNAVAILABLE;
}
#endif

/* The server negotiates rsa-sha2-256 but only has an ECDSA host key, so
 * SendKexDhReply finds no signing key. It must fail without freeing the
 * RSA key it never initialized. */
static void TestKexDhReplyNoMatchingHostKey(void)
{
    KexReplyHarness harness;
    KexReplyRunResult result;

    InitKexReplyHarness(&harness, "rsa-sha2-256", REGRESS_SERVER_KEY_ECC_PATH,
            0, NULL);
#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_FREE)
    noHostKeyRsaFrees = 0;
    AssertIntEQ(wc_CryptoCb_RegisterDevice(REGRESS_ZERO_DEVID,
            NoHostKeyFreeCb, NULL), 0);
#endif
    RunKexReplyHandshake(&harness, &result);
#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_FREE)
    wc_CryptoCb_UnRegisterDevice(REGRESS_ZERO_DEVID);
    AssertIntEQ(noHostKeyRsaFrees, 0);
#endif

    AssertFalse(result.serverSuccess);
    AssertIntEQ(result.serverErr, WS_INVALID_ALGO_ID);
    AssertFalse(result.clientSuccess);

    FreeKexReplyHarness(&harness);
}
#endif

#ifndef WOLFSSH_NO_ED25519
static void TestKexDhReplyRejectsEd25519SigNameDowngrade(void)
{
    AssertHandshakeSucceeds("ssh-ed25519", REGRESS_SERVER_KEY_ED25519_PATH);
    /* No same-length sibling; "ssh-rsa" hits the length-check branch. */
    AssertHandshakeRejectsMutatedReply("ssh-ed25519",
            REGRESS_SERVER_KEY_ED25519_PATH, "ssh-rsa", WS_PARSE_E);
}
#endif

static void AssertHandshakeRejectsWithNoPublicKeyCheck(const char* keyAlgo,
        const char* keyPath)
{
    KexReplyHarness harness;
    KexReplyRunResult result;

    InitKexReplyHarnessEx(&harness, keyAlgo, keyPath, 0,
            REGRESS_MUTATE_SIG_NAME, NULL, 1 /* skipPublicKeyCheck */);
    RunKexReplyHandshake(&harness, &result);

    AssertFalse(result.clientSuccess);
    AssertTrue(result.clientRet == WS_FATAL_ERROR);
    AssertTrue(result.clientErr != WS_WANT_READ && result.clientErr != WS_WANT_WRITE);
    AssertIntEQ(result.clientErr, WS_PUBKEY_REJECTED_E);
    AssertFalse(harness.client->connectState >= CONNECT_KEYED);
    AssertTrue(harness.clientIo.sawDisconnect);
    AssertIntEQ(harness.clientIo.disconnectReason,
            WOLFSSH_DISCONNECT_HOST_KEY_NOT_VERIFIABLE);

    FreeKexReplyHarness(&harness);
}

static void TestKexDhReplyRejectsNoPublicKeyCheck(void)
{
    AssertHandshakeRejectsWithNoPublicKeyCheck(REGRESS_DEFAULT_KEY_ALGO,
            REGRESS_DEFAULT_KEY_PATH);
#if !defined(WOLFSSH_NO_RSA_SHA2_256) && !defined(WOLFSSH_NO_RSA_SHA2_512)
    AssertHandshakeRejectsWithNoPublicKeyCheck("rsa-sha2-512",
            REGRESS_SERVER_KEY_PATH);
#endif
}

static void AssertHandshakeRejectsWhenCallbackRejects(const char* keyAlgo,
        const char* keyPath)
{
    KexReplyHarness harness;
    KexReplyRunResult result;

    InitKexReplyHarness(&harness, keyAlgo, keyPath, 0, NULL);
    wolfSSH_CTX_SetPublicKeyCheck(harness.clientCtx, RejectAnyServerHostKey);
    RunKexReplyHandshake(&harness, &result);

    AssertFalse(result.clientSuccess);
    AssertTrue(result.clientRet == WS_FATAL_ERROR);
    AssertTrue(result.clientErr != WS_WANT_READ && result.clientErr != WS_WANT_WRITE);
    AssertIntEQ(result.clientErr, WS_PUBKEY_REJECTED_E);
    AssertFalse(harness.client->connectState >= CONNECT_KEYED);
    AssertTrue(harness.clientIo.sawDisconnect);
    AssertIntEQ(harness.clientIo.disconnectReason,
            WOLFSSH_DISCONNECT_HOST_KEY_NOT_VERIFIABLE);

    FreeKexReplyHarness(&harness);
}

static void TestKexDhReplyRejectsWhenCallbackRejects(void)
{
    AssertHandshakeRejectsWhenCallbackRejects(REGRESS_DEFAULT_KEY_ALGO,
            REGRESS_DEFAULT_KEY_PATH);
#if !defined(WOLFSSH_NO_RSA_SHA2_256) && !defined(WOLFSSH_NO_RSA_SHA2_512)
    AssertHandshakeRejectsWhenCallbackRejects("rsa-sha2-512",
            REGRESS_SERVER_KEY_PATH);
#endif
}

/* Valid name, altered data: the client reaches the verify and rejects. */
static void AssertHandshakeRejectsSigMutation(const char* keyAlgo,
        const char* keyPath, byte mode, int expectedErr)
{
    KexReplyHarness harness;
    KexReplyRunResult result;

    InitKexReplyHarnessEx(&harness, keyAlgo, keyPath, 1, mode, NULL, 0);
    RunKexReplyHandshake(&harness, &result);

    AssertIntEQ(harness.mutator.parseError, 0);
    AssertIntEQ(harness.mutator.matchedPackets, 1);
    AssertIntEQ(harness.mutator.mutatedPackets, 1);
    AssertFalse(result.clientSuccess);
    AssertFalse(harness.client->connectState >= CONNECT_KEYED);
    AssertTrue(result.clientRet == WS_FATAL_ERROR);
    AssertTrue(result.clientErr != WS_WANT_READ &&
            result.clientErr != WS_WANT_WRITE);
    AssertIntEQ(result.clientErr, expectedErr);
    /* K was agreed before the verify failed. */
    AssertTrue(KexSecretWiped(harness.client));

    FreeKexReplyHarness(&harness);
}

static void AssertHandshakeRejectsCorruptedSig(const char* keyAlgo,
        const char* keyPath, int expectedErr)
{
    AssertHandshakeRejectsSigMutation(keyAlgo, keyPath,
            REGRESS_MUTATE_SIG_DATA, expectedErr);
}

/* Every key agreement, the ML-KEM hybrids included, wipes K on both sides. */
static void TestKexSecretWipedPerKex(void)
{
    static const char* kexAlgos[] = {
#ifndef WOLFSSH_NO_DH_GROUP14_SHA256
        "diffie-hellman-group14-sha256",
#endif
#ifndef WOLFSSH_NO_DH_GEX_SHA256
        "diffie-hellman-group-exchange-sha256",
#endif
#ifndef WOLFSSH_NO_ECDH_SHA2_NISTP256
        "ecdh-sha2-nistp256",
#endif
#ifndef WOLFSSH_NO_CURVE25519_SHA256
        "curve25519-sha256",
#endif
#ifndef WOLFSSH_NO_NISTP256_MLKEM768_SHA256
        "mlkem768nistp256-sha256",
#endif
#ifndef WOLFSSH_NO_NISTP384_MLKEM1024_SHA384
        "mlkem1024nistp384-sha384",
#endif
#ifndef WOLFSSH_NO_CURVE25519_MLKEM768_SHA256
        "mlkem768x25519-sha256",
#endif
        NULL
    };
    word32 i;

    for (i = 0; kexAlgos[i] != NULL; i++) {
        printf("    KEX secret wipe with %s.\n", kexAlgos[i]);
        AssertHandshakeSucceedsKex(kexAlgos[i],
                REGRESS_DEFAULT_KEY_ALGO, REGRESS_DEFAULT_KEY_PATH);
    }
}

/* The server wipes K when sending its KEXDH_REPLY fails after key
 * agreement. */
static void TestKexSecretWipedOnServerSendFail(void)
{
    KexReplyHarness harness;
    KexReplyRunResult result;

    InitKexReplyHarness(&harness, REGRESS_DEFAULT_KEY_ALGO,
            REGRESS_DEFAULT_KEY_PATH, 0, NULL);
    harness.serverIo.failSendMsgId = MSGID_KEXDH_REPLY;
    RunKexReplyHandshake(&harness, &result);

    AssertFalse(result.serverSuccess);
    AssertTrue(result.serverErr != WS_WANT_READ &&
            result.serverErr != WS_WANT_WRITE);
    /* H is hashed over K, so K was agreed. */
    AssertTrue(harness.server->sessionIdSz > 0);
    AssertTrue(KexSecretWiped(harness.server));

    FreeKexReplyHarness(&harness);
}

/* F-16808: an established session must not keep consuming reply-generating
 * input while earlier output is still queued. The client below keeps sending
 * GLOBAL_REQUEST want_reply over the real encrypted, authenticated session
 * while the server's transport reports would-block on every send, and the
 * server application keeps turning wolfSSH_worker() the way a non-blocking
 * event loop does on WS_WANT_WRITE. Each pass used to consume one request
 * and queue its REQUEST_FAILURE behind the ones that never left, so
 * ssh->outputBuffer grew by one reply per request. Once the transport
 * drains, the held requests must still be answered. */
static void TestOutputBacklogBoundedGlobalRequest(void)
{
    static const char reqName[] = "keepalive@openssh.com";
    KexReplyHarness harness;
    KexReplyRunResult result;
    word32 i;
    word32 held = 0;
    word32 pending;
    word32 maxPending = 0;
    int ret;
    int err;

    InitKexReplyHarness(&harness, REGRESS_DEFAULT_KEY_ALGO,
            REGRESS_DEFAULT_KEY_PATH, 0, NULL);
    RunKexReplyHandshake(&harness, &result);
    AssertTrue(result.clientSuccess);
    AssertTrue(result.serverSuccess);
    AssertIntEQ(harness.server->acceptState,
            ACCEPT_CLIENT_SESSION_ESTABLISHED);
    AssertFalse(wolfSSH_OutputPending(harness.server));
    AssertIntEQ(harness.serverIo.inbound.len, 0);
    /* The flood outruns a small build-time DEFAULT_HIGHWATER_MARK, and the
     * client's rekey would hold its requests until its NEWKEYS. */
    AssertIntEQ(wolfSSH_SetHighwater(harness.client, 0), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetHighwater(harness.server, 0), WS_SUCCESS);

    /* The client stops reading. */
    harness.serverIo.blockSend = 1;

    for (i = 0; i < REGRESS_BACKLOG_PKTS; i++) {
        AssertIntEQ(SendGlobalRequest(harness.client,
                (const byte*)reqName, (word32)WSTRLEN(reqName), 1, NULL),
                WS_SUCCESS);

        ret = wolfSSH_worker(harness.server, NULL);
        err = wolfSSH_get_error(harness.server);
        if (harness.serverIo.inbound.len > 0)
            held++;

        pending = harness.server->outputBuffer.length
                - harness.server->outputBuffer.idx;
        if (pending > maxPending)
            maxPending = pending;

        /* The session stays up, the would-block is all the app sees. */
        AssertIntEQ(ret, WS_WANT_WRITE);
        AssertIntEQ(err, WS_WANT_WRITE);
        AssertFalse(harness.server->disconnected);

        /* Stop before the duplex queue to the server fills. */
        if (harness.serverIo.inbound.len > REGRESS_DUPLEX_QUEUE_SZ / 2)
            break;
    }

    /* The cap held, and input stopped being taken to hold it. */
    AssertTrue(maxPending > WOLFSSH_MAX_OUTPUT_BACKLOG);
    AssertTrue(maxPending <= REGRESS_BACKLOG_LIMIT);
    AssertTrue(held > 0);

    /* The client reads again: the backlog drains and the held requests are
     * answered, with no stall. */
    harness.serverIo.blockSend = 0;
    harness.serverIo.shortSend = 1;
    for (i = 0; i < REGRESS_BACKLOG_PKTS * 2U; i++) {
        if (harness.serverIo.inbound.len == 0
                && !wolfSSH_OutputPending(harness.server)
                && harness.clientIo.inbound.len == 0)
            break;
        (void)wolfSSH_worker(harness.server, NULL);
        AssertFalse(harness.server->disconnected);
        (void)wolfSSH_worker(harness.client, NULL);
        AssertFalse(harness.client->disconnected);
    }
    AssertIntEQ(harness.serverIo.inbound.len, 0);
    AssertFalse(wolfSSH_OutputPending(harness.server));

    FreeKexReplyHarness(&harness);
}

#ifndef WOLFSSH_NO_RSA_SHA2_256
static void TestKexDhReplyRejectsRsaSha2_256CorruptSig(void)
{
    AssertHandshakeRejectsCorruptedSig("rsa-sha2-256",
            REGRESS_SERVER_KEY_PATH, WS_RSA_E);
}
#endif

#ifndef WOLFSSH_NO_RSA_SHA2_512
static void TestKexDhReplyRejectsRsaSha2_512CorruptSig(void)
{
    AssertHandshakeRejectsCorruptedSig("rsa-sha2-512",
            REGRESS_SERVER_KEY_PATH, WS_RSA_E);
}
#endif

#ifndef WOLFSSH_NO_RSA_SHA2_256
static void TestKexDhReplyRejectsRsaSigTrailingByte(void)
{
    AssertHandshakeRejectsSigMutation("rsa-sha2-256",
            REGRESS_SERVER_KEY_PATH, REGRESS_MUTATE_SIG_TRAIL, WS_RSA_E);
}
#endif

#ifndef WOLFSSH_NO_SSH_RSA_SHA1
/* ssh-rsa signs H with SHA-1, which wc_SignatureVerify() refuses on newer
 * wolfSSL. */
static void TestKexDhReplyAcceptsSshRsa(void)
{
    AssertHandshakeSucceeds("ssh-rsa", REGRESS_SERVER_KEY_PATH);
    AssertHandshakeRejectsCorruptedSig("ssh-rsa",
            REGRESS_SERVER_KEY_PATH, WS_RSA_E);
}
#endif

#ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP256
/* The flip preserves r's mpint length, so the verify fails with WS_ECC_E. */
static void TestKexDhReplyRejectsEccCorruptSig(void)
{
    AssertHandshakeRejectsCorruptedSig("ecdsa-sha2-nistp256",
            REGRESS_SERVER_KEY_ECC_PATH, WS_ECC_E);
}
#endif

#ifndef WOLFSSH_NO_ED25519
static void TestKexDhReplyRejectsEd25519CorruptSig(void)
{
    AssertHandshakeRejectsCorruptedSig("ssh-ed25519",
            REGRESS_SERVER_KEY_ED25519_PATH, WS_ED25519_E);
}
#endif

/* A signature blob holding only a name length prefix. The bounded read
 * rejects it before the name is compared, whatever the host key type. */
static void TestKexDhReplyRejectsSigNameOverrun(void)
{
    KexReplyHarness harness;
    KexReplyRunResult result;

    InitKexReplyHarnessEx(&harness, REGRESS_DEFAULT_KEY_ALGO,
            REGRESS_DEFAULT_KEY_PATH, 1,
            REGRESS_MUTATE_SIG_NAME_OVERRUN, NULL, 0);
    RunKexReplyHandshake(&harness, &result);

    AssertIntEQ(harness.mutator.parseError, 0);
    AssertIntEQ(harness.mutator.matchedPackets, 1);
    AssertIntEQ(harness.mutator.mutatedPackets, 1);
    AssertFalse(result.clientSuccess);
    AssertFalse(harness.client->connectState >= CONNECT_KEYED);
    AssertTrue(result.clientRet == WS_FATAL_ERROR);
    AssertIntEQ(result.clientErr, WS_BUFFER_E);

    FreeKexReplyHarness(&harness);
}

#ifdef REGRESS_TRUNC_KEX_ALGO
/* RFC 8731 sec. 3: a peer public key of the wrong length aborts with a
 * disconnect. The truncated key is rejected during key agreement, before
 * signature verification. */
static void TestKexDhReplyTruncatedFSendsDisconnect(void)
{
    KexReplyHarness harness;
    KexReplyRunResult result;

    InitKexReplyHarnessKex(&harness, REGRESS_TRUNC_KEX_ALGO,
            REGRESS_DEFAULT_KEY_ALGO, REGRESS_DEFAULT_KEY_PATH, 1,
            REGRESS_MUTATE_F_TRUNC, NULL, 0);
    RunKexReplyHandshake(&harness, &result);

    AssertIntEQ(harness.mutator.parseError, 0);
    AssertIntEQ(harness.mutator.mutatedPackets, 1);
    AssertFalse(result.clientSuccess);
    AssertFalse(harness.client->connectState >= CONNECT_KEYED);
    AssertTrue(result.clientRet == WS_FATAL_ERROR);
    AssertIntEQ(result.clientErr, WS_CRYPTO_FAILED);
    AssertTrue(harness.clientIo.sawDisconnect);
    AssertIntEQ(harness.clientIo.disconnectReason,
            WOLFSSH_DISCONNECT_KEY_EXCHANGE_FAILED);

    FreeKexReplyHarness(&harness);
}

static void TestKexDhInitTruncatedESendsDisconnect(void)
{
    KexReplyHarness harness;
    KexReplyRunResult result;

    InitKexReplyHarnessKex(&harness, REGRESS_TRUNC_KEX_ALGO,
            REGRESS_DEFAULT_KEY_ALGO, REGRESS_DEFAULT_KEY_PATH, 1,
            REGRESS_MUTATE_E_TRUNC, NULL, 0);
    RunKexReplyHandshake(&harness, &result);

    AssertIntEQ(harness.mutator.parseError, 0);
    AssertIntEQ(harness.mutator.mutatedPackets, 1);
    AssertFalse(result.serverSuccess);
    AssertTrue(result.serverRet == WS_FATAL_ERROR);
    AssertIntEQ(result.serverErr, WS_CRYPTO_FAILED);
    AssertTrue(harness.serverIo.sawDisconnect);
    AssertIntEQ(harness.serverIo.disconnectReason,
            WOLFSSH_DISCONNECT_KEY_EXCHANGE_FAILED);

    FreeKexReplyHarness(&harness);
}
/* Covers the WS_PUBKEY_REJECTED_E arm of the server's disconnect guard, which
 * the truncated-e case cannot reach. */
static void TestKexDhInitEmptyESendsDisconnect(void)
{
    KexReplyHarness harness;
    KexReplyRunResult result;

    InitKexReplyHarnessKex(&harness, REGRESS_TRUNC_KEX_ALGO,
            REGRESS_DEFAULT_KEY_ALGO, REGRESS_DEFAULT_KEY_PATH, 1,
            REGRESS_MUTATE_E_EMPTY, NULL, 0);
    RunKexReplyHandshake(&harness, &result);

    AssertIntEQ(harness.mutator.parseError, 0);
    AssertIntEQ(harness.mutator.mutatedPackets, 1);
    AssertFalse(result.serverSuccess);
    AssertIntEQ(result.serverErr, WS_PUBKEY_REJECTED_E);
    AssertTrue(harness.serverIo.sawDisconnect);
    AssertIntEQ(harness.serverIo.disconnectReason,
            WOLFSSH_DISCONNECT_KEY_EXCHANGE_FAILED);

    FreeKexReplyHarness(&harness);
}
#endif /* REGRESS_TRUNC_KEX_ALGO */

#ifdef REGRESS_HYBRID_KEX_ALGO
/* A hybrid KEX failure on the client also ends with KEY_EXCHANGE_FAILED. The
 * short f leaves the classical peer key one byte short. */
static void TestKexHybridReplyTruncatedFSendsDisconnect(void)
{
    KexReplyHarness harness;
    KexReplyRunResult result;

    InitKexReplyHarnessKex(&harness, REGRESS_HYBRID_KEX_ALGO,
            REGRESS_DEFAULT_KEY_ALGO, REGRESS_DEFAULT_KEY_PATH, 1,
            REGRESS_MUTATE_F_TRUNC, NULL, 0);
    RunKexReplyHandshake(&harness, &result);

    AssertIntEQ(harness.mutator.parseError, 0);
    AssertIntEQ(harness.mutator.mutatedPackets, 1);
    AssertFalse(result.clientSuccess);
    AssertFalse(harness.client->connectState >= CONNECT_KEYED);
    AssertTrue(result.clientRet == WS_FATAL_ERROR);
    AssertIntEQ(result.clientErr, WS_CRYPTO_FAILED);
    AssertTrue(harness.clientIo.sawDisconnect);
    AssertIntEQ(harness.clientIo.disconnectReason,
            WOLFSSH_DISCONNECT_KEY_EXCHANGE_FAILED);

    FreeKexReplyHarness(&harness);
}
#endif /* REGRESS_HYBRID_KEX_ALGO */

#ifdef REGRESS_X25519_LOW_ORDER
/* A small-order X25519 share makes the receiver fail the KEX with
 * KEY_EXCHANGE_FAILED, whatever wolfSSL is linked. E_ mutates the client's
 * share, so the server refuses; F_ the reverse. */
static void AssertX25519LowOrderSendsDisconnect(const char* kexAlgo,
        byte mode, const byte* point)
{
    KexReplyHarness harness;
    KexReplyRunResult result;
    byte serverRefuses = (mode == REGRESS_MUTATE_E_X25519_LOW_ORDER);
    WOLFSSH* refuser;
    DuplexEndpoint* refuserIo;
    int refuserErr;

    InitKexReplyHarnessKex(&harness, kexAlgo, REGRESS_DEFAULT_KEY_ALGO,
            REGRESS_DEFAULT_KEY_PATH, 1, mode, NULL, 0);
    harness.mutator.x25519Point = point;
    RunKexReplyHandshake(&harness, &result);

    refuser = serverRefuses ? harness.server : harness.client;
    refuserIo = serverRefuses ? &harness.serverIo : &harness.clientIo;
    refuserErr = serverRefuses ? result.serverErr : result.clientErr;

    AssertIntEQ(harness.mutator.parseError, 0);
    AssertIntEQ(harness.mutator.mutatedPackets, 1);
    AssertFalse(result.clientSuccess);
    AssertFalse(result.serverSuccess);
    AssertIntEQ(refuserErr, WS_CRYPTO_FAILED);
    AssertTrue(refuserIo->sawDisconnect);
    AssertIntEQ(refuserIo->disconnectReason,
            WOLFSSH_DISCONNECT_KEY_EXCHANGE_FAILED);
    AssertTrue(KexSecretWiped(refuser));

    FreeKexReplyHarness(&harness);
}

static void TestKexX25519LowOrderSendsDisconnect(void)
{
    static const char* kexAlgos[] = {
    #ifndef WOLFSSH_NO_CURVE25519_SHA256
        "curve25519-sha256",
    #endif
    #ifndef WOLFSSH_NO_CURVE25519_MLKEM768_SHA256
        "mlkem768x25519-sha256",
    #endif
    };
    word32 i, j;

    for (i = 0; i < (word32)(sizeof(kexAlgos) / sizeof(kexAlgos[0])); i++) {
        for (j = 0; j < (word32)(sizeof(regressX25519LowOrder) /
                sizeof(regressX25519LowOrder[0])); j++) {
            AssertX25519LowOrderSendsDisconnect(kexAlgos[i],
                    REGRESS_MUTATE_E_X25519_LOW_ORDER,
                    regressX25519LowOrder[j]);
            AssertX25519LowOrderSendsDisconnect(kexAlgos[i],
                    REGRESS_MUTATE_F_X25519_LOW_ORDER,
                    regressX25519LowOrder[j]);
        }
    }
}
#endif /* REGRESS_X25519_LOW_ORDER */

#ifdef REGRESS_GEX_KEX_ALGO
/* A GEX group below the floor this client enforces (RFC 8270) ends the key
 * exchange. Covers the WS_DH_SIZE_E arm of the client's guard, which no
 * other mutator reaches. */
static void TestKexDhGexGroupShrunkPrimeSendsDisconnect(void)
{
    KexReplyHarness harness;
    KexReplyRunResult result;

    InitKexReplyHarnessKex(&harness, REGRESS_GEX_KEX_ALGO,
            REGRESS_DEFAULT_KEY_ALGO, REGRESS_DEFAULT_KEY_PATH, 1,
            REGRESS_MUTATE_GEX_GROUP_SHRINK, NULL, 0);
    RunKexReplyHandshake(&harness, &result);

    AssertIntEQ(harness.mutator.parseError, 0);
    AssertIntEQ(harness.mutator.mutatedPackets, 1);
    AssertFalse(result.clientSuccess);
    AssertFalse(harness.client->connectState >= CONNECT_KEYED);
    AssertTrue(result.clientRet == WS_FATAL_ERROR);
    AssertIntEQ(result.clientErr, WS_DH_SIZE_E);
    AssertTrue(harness.clientIo.sawDisconnect);
    AssertIntEQ(harness.clientIo.disconnectReason,
            WOLFSSH_DISCONNECT_KEY_EXCHANGE_FAILED);

    FreeKexReplyHarness(&harness);
}

/* Covers the WS_CRYPTO_FAILED arm of the client's GEX guard, which the
 * shrunk-prime case cannot reach. */
static void TestKexDhGexGroupBadGeneratorSendsDisconnect(void)
{
    KexReplyHarness harness;
    KexReplyRunResult result;

    InitKexReplyHarnessKex(&harness, REGRESS_GEX_KEX_ALGO,
            REGRESS_DEFAULT_KEY_ALGO, REGRESS_DEFAULT_KEY_PATH, 1,
            REGRESS_MUTATE_GEX_GEN_BAD, NULL, 0);
    RunKexReplyHandshake(&harness, &result);

    AssertIntEQ(harness.mutator.parseError, 0);
    AssertIntEQ(harness.mutator.mutatedPackets, 1);
    AssertFalse(result.clientSuccess);
    AssertFalse(harness.client->connectState >= CONNECT_KEYED);
    AssertTrue(result.clientRet == WS_FATAL_ERROR);
    AssertIntEQ(result.clientErr, WS_CRYPTO_FAILED);
    AssertTrue(harness.clientIo.sawDisconnect);
    AssertIntEQ(harness.clientIo.disconnectReason,
            WOLFSSH_DISCONNECT_KEY_EXCHANGE_FAILED);

    FreeKexReplyHarness(&harness);
}
#endif /* REGRESS_GEX_KEX_ALGO */

/* ---- Strict KEX, the Terrapin mitigation (CVE-2023-48795) ---- */

/* KEXINIT, KEXDH_INIT/KEXDH_REPLY, NEWKEYS. Each side sends exactly three
 * packets before its NEWKEYS, so strict KEX zeroing the counters there
 * leaves both of them three short of an unmitigated run. */
#define REGRESS_PRE_NEWKEYS_PACKETS 3

/* injectMsgId is the message a man in the middle splices in ahead of the
 * NEWKEYS the mode names, or MSGID_NONE for a clean run. */
static void InitStrictKexHarnessMode(KexReplyHarness* harness,
        byte injectMsgId, byte clientStrict, byte serverStrict, byte mode)
{
    InitKexReplyHarnessEx(harness, REGRESS_DEFAULT_KEY_ALGO,
            REGRESS_DEFAULT_KEY_PATH, injectMsgId != MSGID_NONE,
            mode, NULL, 0);
    harness->mutator.injectMsgId = injectMsgId;
    /* No session setter; stand in for the CTX copy. */
    harness->client->sendStrictKex = (clientStrict != 0);
    harness->server->sendStrictKex = (serverStrict != 0);
}

/* The injection the client has to answer: spliced in ahead of the server's
 * NEWKEYS. */
static void InitStrictKexHarness(KexReplyHarness* harness, byte injectMsgId,
        byte clientStrict, byte serverStrict)
{
    InitStrictKexHarnessMode(harness, injectMsgId, clientStrict, serverStrict,
            REGRESS_MUTATE_TERRAPIN);
}

/* Two wolfSSH peers with the default settings must come out of the initial
 * KEX with strict KEX on at both ends. */
static void TestStrictKexNegotiatedByDefault(void)
{
    KexReplyHarness harness;
    KexReplyRunResult result;

    InitStrictKexHarness(&harness, MSGID_NONE, 1, 1);
    /* The harness sets the sessions itself; the default is on the CTX. */
    AssertIntEQ(wolfSSH_CTX_GetStrictKex(harness.clientCtx), 1);
    AssertIntEQ(wolfSSH_CTX_GetStrictKex(harness.serverCtx), 1);
    RunKexReplyHandshake(&harness, &result);

    AssertTrue(result.clientSuccess);
    AssertTrue(result.serverSuccess);
    AssertIntEQ(wolfSSH_GetStrictKexNegotiated(harness.client), 1);
    AssertIntEQ(wolfSSH_GetStrictKexNegotiated(harness.server), 1);

    /* Both sides saw the peer's NEWKEYS, so the initial-KEX message
     * restriction has lifted. */
    AssertIntEQ(harness.client->initialKexDone, 1);
    AssertIntEQ(harness.server->initialKexDone, 1);

    /* Both markers really went out on the initial KEXINIT. */
    AssertIntEQ(harness.clientIo.sentStrictKexMarker, 1);
    AssertIntEQ(harness.serverIo.sentStrictKexMarker, 1);

    /* Control for the Terrapin tests below: an unattacked client does
     * receive the server's EXT_INFO. */
    AssertTrue(harness.client->peerSigIdSz > 0);

    FreeKexReplyHarness(&harness);
}

/* The marker rides on the KEXINIT algorithm list, so a peer that opts out
 * never advertises it and neither side turns the mitigation on. The
 * handshake still has to complete -- an old peer must stay interoperable. */
static void AssertStrictKexOptOut(byte clientStrict, byte serverStrict)
{
    KexReplyHarness harness;
    KexReplyRunResult result;

    InitStrictKexHarness(&harness, MSGID_NONE, clientStrict, serverStrict);
    RunKexReplyHandshake(&harness, &result);

    AssertTrue(result.clientSuccess);
    AssertTrue(result.serverSuccess);

    /* The opted-out side left the marker off its KEXINIT. */
    AssertIntEQ(harness.clientIo.sentStrictKexMarker, clientStrict);
    AssertIntEQ(harness.serverIo.sentStrictKexMarker, serverStrict);
    AssertIntEQ(wolfSSH_GetStrictKexNegotiated(harness.client), 0);
    AssertIntEQ(wolfSSH_GetStrictKexNegotiated(harness.server), 0);

    /* Only the strict KEX marker is conditional; ext-info still goes out. */
    AssertIntEQ(harness.clientIo.sentExtInfoMarker, 1);
    AssertIntEQ(harness.serverIo.sentExtInfoMarker, 1);

    FreeKexReplyHarness(&harness);
}

static void TestStrictKexClientOptOut(void)
{
    AssertStrictKexOptOut(0, 1);
}

static void TestStrictKexServerOptOut(void)
{
    AssertStrictKexOptOut(1, 0);
}

/* draft-miller-sshm-strict-kex puts the marker in the first KEXINIT only.
 * A rekey KEXINIT is encrypted, so rather than read it off the wire, force
 * SendKexInit down its rekey path -- a session id is already established --
 * and check the marker never appears in the clear. The handshake itself is
 * expected to fall over on the planted session id; only what went out
 * before that matters. */
static void TestStrictKexMarkerNotSentOnRekey(void)
{
    KexReplyHarness harness;
    KexReplyRunResult result;

    InitStrictKexHarness(&harness, MSGID_NONE, 1, 1);

    /* A non-empty session id is what SendKexInit reads as "this is a
     * rekey", the same test DoKexInit makes on the receiving side. */
    WMEMSET(harness.client->sessionId, 0x5A, WC_SHA256_DIGEST_SIZE);
    harness.client->sessionIdSz = WC_SHA256_DIGEST_SIZE;

    RunKexReplyHandshake(&harness, &result);

    /* The client did send a KEXINIT, and it carried ext-info-c but not the
     * strict KEX marker. */
    AssertIntEQ(harness.clientIo.sentExtInfoMarker, 1);
    AssertIntEQ(harness.clientIo.sentStrictKexMarker, 0);

    /* The server saw no marker either, so it cannot have turned the
     * mitigation on off the back of a rekey. */
    AssertIntEQ(harness.server->useStrictKex, 0);

    FreeKexReplyHarness(&harness);
}

/* NEWKEYS must zero both sequence numbers once strict KEX is negotiated.
 * Run the same handshake with and without it and compare the counters: the
 * mitigated run has to be short by exactly the packets each side sent
 * before its NEWKEYS. */
static void TestStrictKexResetsSequenceNumbers(void)
{
    KexReplyHarness strict;
    KexReplyHarness plain;
    KexReplyRunResult result;

    InitStrictKexHarness(&strict, MSGID_NONE, 1, 1);
    RunKexReplyHandshake(&strict, &result);
    AssertTrue(result.clientSuccess);
    AssertTrue(result.serverSuccess);
    AssertIntEQ(strict.client->useStrictKex, 1);

    InitStrictKexHarness(&plain, MSGID_NONE, 0, 0);
    RunKexReplyHandshake(&plain, &result);
    AssertTrue(result.clientSuccess);
    AssertTrue(result.serverSuccess);
    AssertIntEQ(plain.client->useStrictKex, 0);

    AssertIntEQ(strict.client->seq + REGRESS_PRE_NEWKEYS_PACKETS,
            plain.client->seq);
    AssertIntEQ(strict.client->peerSeq + REGRESS_PRE_NEWKEYS_PACKETS,
            plain.client->peerSeq);
    AssertIntEQ(strict.server->seq + REGRESS_PRE_NEWKEYS_PACKETS,
            plain.server->seq);
    AssertIntEQ(strict.server->peerSeq + REGRESS_PRE_NEWKEYS_PACKETS,
            plain.server->peerSeq);

    FreeKexReplyHarness(&plain);
    FreeKexReplyHarness(&strict);
}

#ifndef WOLFSSH_NO_AES_GCM
/* The injection, with the mitigation off. Nothing rejects the forged
 * SSH_MSG_IGNORE: the client processes it, accepts the server's NEWKEYS,
 * and finishes the handshake with its inbound counter one ahead of what
 * the server is sending against. Nothing notices, now or later -- the
 * harness negotiates aes256-gcm@openssh.com, and CreateMac()/VerifyMac()
 * are reached only on the non-AEAD paths, so under AES-GCM the sequence
 * number is not an authentication input at all. The counters simply stay
 * apart. That undetected shift is what Terrapin is built on.
 * The test requires aes256-gcm@openssh.com: an HMAC or chacha20-poly1305
 * would authenticate the sequence number and fail on the shift. */
static void TestTerrapinInjectionAcceptedWithoutStrictKex(void)
{
    KexReplyHarness harness;
    KexReplyRunResult result;

    InitStrictKexHarness(&harness, MSGID_IGNORE, 0, 0);
    AssertIntEQ(wolfSSH_SetAlgoListCipher(harness.client,
            "aes256-gcm@openssh.com"), WS_SUCCESS);
    RunKexReplyHandshake(&harness, &result);

    AssertIntEQ(harness.mutator.injectedPackets, 1);
    AssertIntEQ(harness.mutator.parseError, 0);
    AssertIntEQ(harness.client->useStrictKex, 0);

    /* The client accepted the injected packet and kept going all the way
     * through the server's NEWKEYS. Nothing in the KEX objected, and the
     * handshake came up. */
    AssertTrue(result.clientSuccess);
    AssertTrue(result.serverSuccess);
    AssertIntEQ(harness.client->initialKexDone, 1);
    AssertTrue(harness.client->error != WS_MSGID_NOT_ALLOWED_E);

    /* The shift: the client has counted one more inbound packet than the
     * server has sent. */
    AssertIntEQ(harness.client->peerSeq, harness.server->seq + 1);

    FreeKexReplyHarness(&harness);
}
#endif /* !WOLFSSH_NO_AES_GCM */

#ifndef WOLFSSH_NO_CHACHA20_POLY1305
/* The same injection under chacha20-poly1305. The sequence number is the
 * nonce, so the shift fails the first record after NEWKEYS. Only a matching
 * deletion would put the counters back in step. The wrong nonce decrypts the
 * length to noise, so the record is usually refused on its length before
 * its tag is checked. */
static void TestTerrapinInjectionBreaksChachaWithoutStrictKex(void)
{
    KexReplyHarness harness;
    KexReplyRunResult result;

    InitStrictKexHarness(&harness, MSGID_IGNORE, 0, 0);
    AssertIntEQ(wolfSSH_SetAlgoListCipher(harness.client,
            "chacha20-poly1305@openssh.com"), WS_SUCCESS);
    RunKexReplyHandshake(&harness, &result);

    AssertIntEQ(harness.mutator.injectedPackets, 1);
    AssertIntEQ(harness.mutator.parseError, 0);
    AssertIntEQ(harness.client->useStrictKex, 0);
    AssertIntEQ(harness.client->encryptId, ID_CHACHA20_POLY1305_OPENSSH);
    AssertIntEQ(harness.client->peerEncryptId, ID_CHACHA20_POLY1305_OPENSSH);
    AssertIntEQ(harness.client->initialKexDone, 1);

    AssertFalse(result.clientSuccess);
    AssertTrue(result.clientErr == WS_OVERFLOW_E ||
            result.clientErr == WS_BUFFER_E ||
            result.clientErr == WS_VERIFY_MAC_E);

    FreeKexReplyHarness(&harness);
}
#endif /* !WOLFSSH_NO_CHACHA20_POLY1305 */

/* The same injection with strict KEX negotiated, for each message a man in
 * the middle could reach for. All of them are refused for as long as the
 * initial KEX is running, so the sequence number is never shifted and the
 * connection dies loudly instead. */
static void AssertTerrapinInjectionRejected(byte injectMsgId)
{
    KexReplyHarness harness;
    KexReplyRunResult result;

    InitStrictKexHarness(&harness, injectMsgId, 1, 1);
    RunKexReplyHandshake(&harness, &result);

    AssertIntEQ(harness.mutator.injectedPackets, 1);
    AssertIntEQ(harness.mutator.parseError, 0);
    AssertIntEQ(harness.client->useStrictKex, 1);

    AssertFalse(result.clientSuccess);
    AssertIntEQ(result.clientErr, WS_MSGID_NOT_ALLOWED_E);

    /* Rejected where it was injected: ahead of the server's NEWKEYS, so
     * the client counted only the server's KEXINIT and KEXDH_REPLY and its
     * sequence number was never shifted. */
    AssertIntEQ(harness.client->initialKexDone, 0);
    AssertIntEQ(harness.client->peerSeq, 2);

    /* Strict KEX calls for ending the connection, not just dropping the
     * packet, so the client tells the server why before it goes. */
    AssertIntEQ(harness.client->disconnected, 1);

    /* The runner stops as soon as the client fails, so give the server one
     * more turn to read what the client sent on its way out. */
    (void)wolfSSH_accept(harness.server);
    AssertIntEQ(harness.server->disconnected, 1);

    /* The server decoded it as a DISCONNECT rather than as a broken
     * packet, which is as far as this can be checked from here: the client
     * sent its own NEWKEYS before it read the forgery, so the message goes
     * out encrypted and the plaintext sniffer never sees the reason code
     * itself. */
    AssertIntEQ(harness.server->error, WS_DISCONNECT);

    FreeKexReplyHarness(&harness);
}

static void TestTerrapinInjectionRejectedWithStrictKex(void)
{
    /* IGNORE, DEBUG and UNIMPLEMENTED are the messages the attack is
     * written up with. EXT_INFO and an unassigned transport id are here
     * because the receiver used to take those during the initial KEX just
     * as readily, and each one buys the attacker the same step of the
     * sequence number. */
    static const byte injectable[] = {
        MSGID_IGNORE, MSGID_DEBUG, MSGID_UNIMPLEMENTED, MSGID_EXT_INFO,
        REGRESS_UNASSIGNED_TRANS_MSGID
    };
    word32 i;

    for (i = 0; i < (word32)(sizeof(injectable) / sizeof(injectable[0])); i++) {
        AssertTerrapinInjectionRejected(injectable[i]);
    }
}

/* The same splice aimed at the server. The attack does not care which end
 * it desynchronizes, and the two sides run the gate off their own state,
 * so the server has to refuse an injected message just as the client does.
 * The client's NEWKEYS is the splice point here, by which time the server
 * has counted the client's KEXINIT and KEXDH_INIT and nothing else. */
static void TestTerrapinInjectionRejectedByServer(void)
{
    KexReplyHarness harness;
    KexReplyRunResult result;

    InitStrictKexHarnessMode(&harness, MSGID_IGNORE, 1, 1,
            REGRESS_MUTATE_TERRAPIN_C2S);
    RunKexReplyHandshake(&harness, &result);

    AssertIntEQ(harness.mutator.injectedPackets, 1);
    AssertIntEQ(harness.mutator.parseError, 0);
    AssertIntEQ(harness.server->useStrictKex, 1);

    AssertFalse(result.serverSuccess);
    AssertIntEQ(result.serverErr, WS_MSGID_NOT_ALLOWED_E);

    AssertIntEQ(harness.server->initialKexDone, 0);
    AssertIntEQ(harness.server->peerSeq, 2);
    AssertIntEQ(harness.server->disconnected, 1);

    FreeKexReplyHarness(&harness);
}

/* DISCONNECT is the one message the gate lets through mid-KEX, so that a
 * peer can still give up on the exchange. The client takes the spliced-in
 * one and ends the session on it: the error is the peer's disconnect, not
 * the gate's refusal, and the packet is counted because it was accepted. */
static void TestStrictKexTakesInjectedDisconnect(void)
{
    KexReplyHarness harness;
    KexReplyRunResult result;

    InitStrictKexHarness(&harness, MSGID_DISCONNECT, 1, 1);
    RunKexReplyHandshake(&harness, &result);

    AssertIntEQ(harness.mutator.injectedPackets, 1);
    AssertIntEQ(harness.mutator.parseError, 0);
    AssertIntEQ(harness.client->useStrictKex, 1);

    AssertFalse(result.clientSuccess);
    AssertIntEQ(result.clientErr, WS_DISCONNECT);
    AssertIntEQ(harness.client->disconnected, 1);

    /* The server's KEXINIT and KEXDH_REPLY, then the forgery. */
    AssertIntEQ(harness.client->peerSeq, 3);

    /* It landed ahead of the server's NEWKEYS, so the initial KEX never
     * finished and the gate was still up when the message went through. */
    AssertIntEQ(harness.client->initialKexDone, 0);

    FreeKexReplyHarness(&harness);
}

/* A packet ahead of the server's KEXINIT passes the unarmed allow list,
 * so the KEXINIT arrives at a nonzero sequence number and the client
 * disconnects. */
static void AssertPreKexInitInjectionRejected(byte injectMsgId)
{
    KexReplyHarness harness;
    KexReplyRunResult result;

    InitStrictKexHarnessMode(&harness, injectMsgId, 1, 1,
            REGRESS_MUTATE_TERRAPIN_PRE_KEXINIT);
    RunKexReplyHandshake(&harness, &result);

    AssertIntEQ(harness.mutator.injectedPackets, 1);
    AssertIntEQ(harness.mutator.parseError, 0);
    AssertIntEQ(harness.client->useStrictKex, 1);

    AssertFalse(result.clientSuccess);
    AssertIntEQ(result.clientErr, WS_MSGID_NOT_ALLOWED_E);
    AssertIntEQ(harness.client->initialKexDone, 0);
    AssertIntEQ(harness.client->disconnected, 1);

    /* Still plaintext, so the reason is readable. */
    AssertIntEQ(harness.clientIo.sawDisconnect, 1);
    AssertIntEQ(harness.clientIo.disconnectReason,
            WOLFSSH_DISCONNECT_KEY_EXCHANGE_FAILED);

    FreeKexReplyHarness(&harness);
}

static void TestPreKexInitInjectionRejectedWithStrictKex(void)
{
    /* EXT_INFO would replace the client's server-sig-algs list. DEBUG is
     * omitted: it gets decoded here, and the payload is too short. */
    static const byte injectable[] = {
        MSGID_IGNORE, MSGID_UNIMPLEMENTED, MSGID_EXT_INFO,
        REGRESS_UNASSIGNED_TRANS_MSGID
    };
    word32 i;

    for (i = 0; i < (word32)(sizeof(injectable) / sizeof(injectable[0])); i++) {
        AssertPreKexInitInjectionRejected(injectable[i]);
    }
}

#ifndef WOLFSSH_NO_AES_GCM
/* Without strict KEX the same splice is accepted. Requires GCM, as
 * TestTerrapinInjectionAcceptedWithoutStrictKex() does. */
static void TestPreKexInitInjectionAcceptedWithoutStrictKex(void)
{
    KexReplyHarness harness;
    KexReplyRunResult result;

    InitStrictKexHarnessMode(&harness, MSGID_IGNORE, 0, 0,
            REGRESS_MUTATE_TERRAPIN_PRE_KEXINIT);
    AssertIntEQ(wolfSSH_SetAlgoListCipher(harness.client,
            "aes256-gcm@openssh.com"), WS_SUCCESS);
    RunKexReplyHandshake(&harness, &result);

    AssertIntEQ(harness.mutator.injectedPackets, 1);
    AssertIntEQ(harness.mutator.parseError, 0);
    AssertIntEQ(harness.client->useStrictKex, 0);
    AssertTrue(result.clientSuccess);
    AssertTrue(result.serverSuccess);

    FreeKexReplyHarness(&harness);
}
#endif /* !WOLFSSH_NO_AES_GCM */

/* Between the client's KEXINIT and its KEXDH_INIT the server accepts only
 * the message that opens the negotiated KEX, so one from another method or
 * an early NEWKEYS ends the connection (draft-ietf-sshm-strict-kex
 * section 3.2). */
static void AssertOutOfTurnKexMsgRejected(byte injectMsgId)
{
    KexReplyHarness harness;
    KexReplyRunResult result;

    InitStrictKexHarnessMode(&harness, injectMsgId, 1, 1,
            REGRESS_MUTATE_TERRAPIN_PRE_KEXDH);
    RunKexReplyHandshake(&harness, &result);

    AssertIntEQ(harness.mutator.injectedPackets, 1);
    AssertIntEQ(harness.server->useStrictKex, 1);

    AssertFalse(result.serverSuccess);
    AssertIntEQ(result.serverErr, WS_MSGID_NOT_ALLOWED_E);
    AssertIntEQ(harness.server->initialKexDone, 0);
    AssertIntEQ(harness.server->disconnected, 1);

    AssertIntEQ(harness.serverIo.sawDisconnect, 1);
    AssertIntEQ(harness.serverIo.disconnectReason,
            WOLFSSH_DISCONNECT_KEY_EXCHANGE_FAILED);

    FreeKexReplyHarness(&harness);
}

static void TestOutOfTurnKexMsgRejectedWithStrictKex(void)
{
    static const byte outOfTurn[] = {
        MSGID_NEWKEYS, MSGID_KEXDH_REPLY, MSGID_KEXDH_GEX_INIT,
        MSGID_KEXDH_GEX_REQUEST
    };
    word32 i;

    for (i = 0; i < (word32)(sizeof(outOfTurn) / sizeof(outOfTurn[0])); i++) {
        AssertOutOfTurnKexMsgRejected(outOfTurn[i]);
    }
}

/* A NEWKEYS that installs no keys (the injected one carries a payload) is
 * counted like any other packet: no counter reset, and the initial KEX is
 * not over. The server has counted KEXINIT, KEXDH_INIT and this one. */
static void TestStrictKexFailedNewKeysNotCounted(void)
{
    KexReplyHarness harness;
    KexReplyRunResult result;

    InitStrictKexHarnessMode(&harness, MSGID_NEWKEYS, 1, 1,
            REGRESS_MUTATE_TERRAPIN_C2S);
    RunKexReplyHandshake(&harness, &result);

    AssertIntEQ(harness.mutator.injectedPackets, 1);
    AssertIntEQ(harness.server->useStrictKex, 1);

    AssertFalse(result.serverSuccess);
    AssertIntEQ(harness.server->initialKexDone, 0);
    AssertIntEQ(harness.server->peerSeq, 3);

    FreeKexReplyHarness(&harness);
}

/* A strict KEX peer ends the connection on an IGNORE during the initial
 * KEX, so wolfSSH_SendIgnore() refuses until that KEX is done. */
static void TestStrictKexHoldsSendIgnore(void)
{
    KexReplyHarness harness;
    KexReplyRunResult result;

    InitStrictKexHarness(&harness, MSGID_NONE, 1, 1);
    AssertIntEQ(wolfSSH_SendIgnore(harness.client, NULL, 0),
            WS_INVALID_STATE_E);
    AssertIntEQ(wolfSSH_SendIgnore(harness.server, NULL, 0),
            WS_INVALID_STATE_E);

    RunKexReplyHandshake(&harness, &result);
    AssertTrue(result.clientSuccess);
    AssertTrue(result.serverSuccess);

    AssertIntEQ(wolfSSH_SendIgnore(harness.client, NULL, 0), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SendIgnore(harness.server, NULL, 0), WS_SUCCESS);

    FreeKexReplyHarness(&harness);
}

/* What a worker call is allowed to come back with while a rekey runs: an
 * empty queue, a packet handed to the application, or the rekey itself
 * still in progress. Anything else is a real failure. */
static int IsPumpRetryable(int err)
{
    return IsHandshakeRetryable(err) || err == WS_CHAN_RXD ||
            err == WS_EXTDATA || err == WS_REKEYING;
}

/* Run both ends until their queues are empty and neither is keying. Only
 * sound once the handshake is done, where the only traffic left is what
 * the test asked for. */
static void PumpDuplexPair(KexReplyHarness* harness)
{
    word32 step;

    for (step = 0; step < REGRESS_MAX_HANDSHAKE_STEPS; step++) {
        int ret;

        ret = wolfSSH_worker(harness->client, NULL);
        if (ret < WS_SUCCESS) {
            int err = wolfSSH_get_error(harness->client);
            AssertTrue(IsPumpRetryable(err));
        }

        ret = wolfSSH_worker(harness->server, NULL);
        if (ret < WS_SUCCESS) {
            int err = wolfSSH_get_error(harness->server);
            AssertTrue(IsPumpRetryable(err));
        }

        if (harness->clientIo.inbound.len == 0 &&
                harness->serverIo.inbound.len == 0 &&
                harness->client->isKeying == 0 &&
                harness->server->isKeying == 0) {
            return;
        }
    }

    Fail(("the rekey to finish"), ("it ran out of steps"));
}

/* The largest IGNORE wolfSSH_SendIgnore() takes reaches a keyed wolfSSH
 * peer intact, under the largest MAC where the build has it. */
static void TestSendIgnoreLargestKeyed(void)
{
    KexReplyHarness harness;
    KexReplyRunResult result;
    byte* data;
    word32 peerSeq;

    InitStrictKexHarness(&harness, MSGID_NONE, 1, 1);
    /* A rekey mid-test would add packets and, under strict KEX, reset
     * peerSeq; keep a build-time DEFAULT_HIGHWATER_MARK from firing one. */
    AssertIntEQ(wolfSSH_SetHighwater(harness.client, 0), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetHighwater(harness.server, 0), WS_SUCCESS);
#if !defined(WOLFSSH_NO_AES_CTR) && !defined(WOLFSSH_NO_HMAC_SHA2_512)
    AssertIntEQ(wolfSSH_SetAlgoListCipher(harness.client, "aes256-ctr"),
            WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListMac(harness.client, "hmac-sha2-512"),
            WS_SUCCESS);
#endif
    RunKexReplyHandshake(&harness, &result);
    AssertTrue(result.clientSuccess);
    AssertTrue(result.serverSuccess);
    PumpDuplexPair(&harness);

    data = (byte*)WMALLOC(MAX_IGNORE_DATA_SZ + 1, NULL, DYNTYPE_BUFFER);
    AssertNotNull(data);
    WMEMSET(data, 0xA5, MAX_IGNORE_DATA_SZ + 1);

    AssertIntEQ(wolfSSH_SendIgnore(harness.client, data,
            MAX_IGNORE_DATA_SZ + 1), WS_BAD_ARGUMENT);
    AssertIntEQ(harness.serverIo.inbound.len, 0);

    peerSeq = harness.server->peerSeq;
    AssertIntEQ(wolfSSH_SendIgnore(harness.client, data, MAX_IGNORE_DATA_SZ),
            WS_SUCCESS);
    AssertTrue(harness.serverIo.inbound.len > MAX_IGNORE_DATA_SZ);
    PumpDuplexPair(&harness);
    AssertIntEQ(harness.server->peerSeq, peerSeq + 1);
    AssertTrue(wolfSSH_get_error(harness.server) != WS_OVERFLOW_E);

    WFREE(data, NULL, DYNTYPE_BUFFER);
    FreeKexReplyHarness(&harness);
}

/* draft-miller-sshm-strict-kex resets the sequence numbers at every
 * NEWKEYS, not just the initial one. Establish a session, note where the
 * counters have got to, then rekey: with the mitigation on they fall back
 * to count only what followed the new NEWKEYS, and with it off they carry
 * on climbing. A counter only ever goes up on its own, so a smaller number
 * after the rekey is the reset and nothing else. */
static void AssertRekeyResetsSequenceNumbers(byte strict)
{
    KexReplyHarness harness;
    KexReplyRunResult result;
    word32 clientSeq, clientPeerSeq, serverSeq, serverPeerSeq;

    InitStrictKexHarness(&harness, MSGID_NONE, strict, strict);
    RunKexReplyHandshake(&harness, &result);

    AssertTrue(result.clientSuccess);
    AssertTrue(result.serverSuccess);
    AssertIntEQ(harness.client->useStrictKex, strict);
    AssertIntEQ(harness.server->useStrictKex, strict);

    clientSeq = harness.client->seq;
    clientPeerSeq = harness.client->peerSeq;
    serverSeq = harness.server->seq;
    serverPeerSeq = harness.server->peerSeq;

    /* Userauth and the session channel put every counter well clear of
     * zero, so a reset is visible as a drop. */
    AssertTrue(clientSeq > REGRESS_PRE_NEWKEYS_PACKETS);
    AssertTrue(clientPeerSeq > REGRESS_PRE_NEWKEYS_PACKETS);
    AssertTrue(serverSeq > REGRESS_PRE_NEWKEYS_PACKETS);
    AssertTrue(serverPeerSeq > REGRESS_PRE_NEWKEYS_PACKETS);

    AssertIntEQ(wolfSSH_TriggerKeyExchange(harness.client), WS_SUCCESS);
    PumpDuplexPair(&harness);

    /* The rekey ran to the end: both sides are done keying and neither
     * fell over on a packet it could not authenticate. */
    AssertIntEQ(harness.client->isKeying, 0);
    AssertIntEQ(harness.server->isKeying, 0);
    AssertIntEQ(harness.client->disconnected, 0);
    AssertIntEQ(harness.server->disconnected, 0);

    if (strict) {
        AssertTrue(harness.client->seq < clientSeq);
        AssertTrue(harness.client->peerSeq < clientPeerSeq);
        AssertTrue(harness.server->seq < serverSeq);
        AssertTrue(harness.server->peerSeq < serverPeerSeq);
    }
    else {
        AssertTrue(harness.client->seq > clientSeq);
        AssertTrue(harness.client->peerSeq > clientPeerSeq);
        AssertTrue(harness.server->seq > serverSeq);
        AssertTrue(harness.server->peerSeq > serverPeerSeq);
    }

    FreeKexReplyHarness(&harness);
}

static void TestStrictKexResetsSequenceNumbersOnRekey(void)
{
    AssertRekeyResetsSequenceNumbers(1);
    /* The control: the same rekey with the mitigation off. */
    AssertRekeyResetsSequenceNumbers(0);
}

/* Run both ends like PumpDuplexPair(), but record the first fatal error on
 * each side instead of asserting, so a test can look at how a broken rekey
 * ended. Stops once both queues are empty and neither side is keying, or
 * once either side has failed. */
static void PumpDuplexPairNoAssert(KexReplyHarness* harness,
        int* clientErr, int* serverErr)
{
    word32 step;

    *clientErr = WS_SUCCESS;
    *serverErr = WS_SUCCESS;

    for (step = 0; step < REGRESS_MAX_HANDSHAKE_STEPS; step++) {
        int ret;

        ret = wolfSSH_worker(harness->client, NULL);
        if (ret < WS_SUCCESS) {
            int err = wolfSSH_get_error(harness->client);
            if (!IsPumpRetryable(err)) {
                *clientErr = err;
            }
        }

        ret = wolfSSH_worker(harness->server, NULL);
        if (ret < WS_SUCCESS) {
            int err = wolfSSH_get_error(harness->server);
            if (!IsPumpRetryable(err)) {
                *serverErr = err;
            }
        }

        if (*clientErr != WS_SUCCESS || *serverErr != WS_SUCCESS) {
            return;
        }

        if (harness->clientIo.inbound.len == 0 &&
                harness->serverIo.inbound.len == 0 &&
                harness->client->isKeying == 0 &&
                harness->server->isKeying == 0) {
            return;
        }
    }
}

/* RFC 4253 7.1: once a side has sent KEXINIT it must not send another until
 * it has sent NEWKEYS. Asking an established session for a rekey twice in a
 * row must put one KEXINIT on the wire, keep the stored copy that feeds the
 * exchange hash, and let the rekey finish on both ends. */
static void AssertSecondTriggerSendsNoKexInit(byte serverTriggers)
{
    KexReplyHarness harness;
    KexReplyRunResult result;
    WOLFSSH* ssh;
    word32 msgCount, extraMsgs;
    byte cookie[COOKIE_SZ];
    int clientErr, serverErr, sameCookie;

    InitKexReplyHarness(&harness, REGRESS_DEFAULT_KEY_ALGO,
            REGRESS_DEFAULT_KEY_PATH, 0, NULL);
    RunKexReplyHandshake(&harness, &result);
    AssertTrue(result.clientSuccess);
    AssertTrue(result.serverSuccess);

    ssh = serverTriggers ? harness.server : harness.client;

    AssertIntEQ(wolfSSH_TriggerKeyExchange(ssh), WS_SUCCESS);
    AssertTrue((ssh->isKeying & WOLFSSH_SELF_IS_KEYING) != 0);
    AssertNotNull(ssh->handshake);
    AssertNotNull(ssh->handshake->kexInit);
    msgCount = ssh->txMsgCount;
    /* The stored copy is length, msg id, then the cookie. */
    WMEMCPY(cookie, ssh->handshake->kexInit + LENGTH_SZ + MSG_ID_SZ,
            COOKIE_SZ);

    AssertIntEQ(wolfSSH_TriggerKeyExchange(ssh), WS_SUCCESS);
    extraMsgs = ssh->txMsgCount - msgCount;
    AssertNotNull(ssh->handshake);
    AssertNotNull(ssh->handshake->kexInit);
    sameCookie = WMEMCMP(cookie,
            ssh->handshake->kexInit + LENGTH_SZ + MSG_ID_SZ, COOKIE_SZ) == 0;

    PumpDuplexPairNoAssert(&harness, &clientErr, &serverErr);

    /* No second packet, and the stored KEXINIT is the one that was sent. */
    AssertIntEQ(extraMsgs, 0);
    AssertTrue(sameCookie);
    AssertIntEQ(clientErr, WS_SUCCESS);
    AssertIntEQ(serverErr, WS_SUCCESS);
    AssertIntEQ(harness.client->isKeying, 0);
    AssertIntEQ(harness.server->isKeying, 0);
    AssertIntEQ(harness.client->disconnected, 0);
    AssertIntEQ(harness.server->disconnected, 0);

    FreeKexReplyHarness(&harness);
}

static void TestSecondTriggerSendsNoKexInit(void)
{
    AssertSecondTriggerSendsNoKexInit(0);
    AssertSecondTriggerSendsNoKexInit(1);
}

/* HighwaterCheck() latches the byte mark and the message mark separately,
 * and both call the default callback, which rekeys. Arm them so the byte
 * mark fires on the next send and the message mark fires on the KEXINIT
 * that rekey sends: the second firing lands while this side is already
 * keying and must not send another KEXINIT. */
static void TestSecondHighwaterSendsNoKexInit(void)
{
    KexReplyHarness harness;
    KexReplyRunResult result;
    WOLFSSH* ssh;
    word32 msgCount, sentMsgs;
    int clientErr, serverErr;

    InitKexReplyHarness(&harness, REGRESS_DEFAULT_KEY_ALGO,
            REGRESS_DEFAULT_KEY_PATH, 0, NULL);
    RunKexReplyHandshake(&harness, &result);
    AssertTrue(result.clientSuccess);
    AssertTrue(result.serverSuccess);

    /* The server: after the handshake it has received no more messages
     * than it has sent, which the message mark below relies on. */
    ssh = harness.server;
    AssertIntEQ(ssh->isKeying, 0);
    AssertIntEQ(ssh->highwaterFlag, 0);
    AssertIntEQ(ssh->msgHighwaterFlag, 0);

    msgCount = ssh->txMsgCount;
    /* The IGNORE crosses the byte mark; the KEXINIT it triggers is the
     * second packet and crosses the message mark. Received messages count
     * toward that mark too, so start it past them; nothing arrives here
     * before the KEXINIT goes out. */
    AssertTrue(ssh->rxMsgCount < msgCount + 2);
    ssh->highwaterMark = ssh->txCount + 1;
    ssh->msgHighwaterMark = msgCount + 2;

    AssertIntEQ(wolfSSH_SendIgnore(ssh, NULL, 0), WS_SUCCESS);
    AssertTrue((ssh->isKeying & WOLFSSH_SELF_IS_KEYING) != 0);
    AssertIntEQ(ssh->highwaterFlag, 1);
    AssertIntEQ(ssh->msgHighwaterFlag, 1);
    sentMsgs = ssh->txMsgCount - msgCount;

    PumpDuplexPairNoAssert(&harness, &clientErr, &serverErr);

    /* The IGNORE and one KEXINIT. */
    AssertIntEQ(sentMsgs, 2);
    AssertIntEQ(clientErr, WS_SUCCESS);
    AssertIntEQ(serverErr, WS_SUCCESS);
    AssertIntEQ(harness.client->isKeying, 0);
    AssertIntEQ(harness.server->isKeying, 0);

    FreeKexReplyHarness(&harness);
}

/* A NULL highwater callback still rekeys: the mark falls back to the
 * default callback rather than firing into nothing. */
static void TestNullHighwaterCbRekeys(void)
{
    KexReplyHarness harness;
    KexReplyRunResult result;
    WOLFSSH* ssh;
    int clientErr, serverErr;

    InitKexReplyHarness(&harness, REGRESS_DEFAULT_KEY_ALGO,
            REGRESS_DEFAULT_KEY_PATH, 0, NULL);
    RunKexReplyHandshake(&harness, &result);
    AssertTrue(result.clientSuccess);
    AssertTrue(result.serverSuccess);

    ssh = harness.server;
    wolfSSH_SetHighwaterCb(ssh->ctx, ssh->ctx->highwaterMark, NULL);
    AssertIntEQ(ssh->isKeying, 0);
    ssh->highwaterMark = ssh->txCount + 1;

    AssertIntEQ(wolfSSH_SendIgnore(ssh, NULL, 0), WS_SUCCESS);
    AssertIntEQ(ssh->highwaterFlag, 1);
    AssertTrue((ssh->isKeying & WOLFSSH_SELF_IS_KEYING) != 0);

    PumpDuplexPairNoAssert(&harness, &clientErr, &serverErr);
    AssertIntEQ(clientErr, WS_SUCCESS);
    AssertIntEQ(serverErr, WS_SUCCESS);
    AssertIntEQ(harness.client->isKeying, 0);
    AssertIntEQ(harness.server->isKeying, 0);
    AssertIntEQ(ssh->highwaterFlag, 0);

    FreeKexReplyHarness(&harness);
}

/* SendNewKeys() clears the self-keying flag as soon as this side's NEWKEYS
 * goes out, while the peer's NEWKEYS is still to come and the handshake is
 * still live. A rekey request in that window must not send a KEXINIT or
 * touch the handshake: the client starts a rekey, the ends are stepped one
 * worker call at a time until the probed side has sent its NEWKEYS but not
 * yet received the peer's, and that side is asked to rekey. */
static void AssertTriggerAfterNewKeysSendsNoKexInit(byte probeServer)
{
    KexReplyHarness harness;
    KexReplyRunResult result;
    WOLFSSH* ssh;
    HandshakeInfo* handshake;
    byte* kexInit;
    word32 step, msgCount;
    int clientErr, serverErr, inWindow = 0;

    InitKexReplyHarness(&harness, REGRESS_DEFAULT_KEY_ALGO,
            REGRESS_DEFAULT_KEY_PATH, 0, NULL);
    RunKexReplyHandshake(&harness, &result);
    AssertTrue(result.clientSuccess);
    AssertTrue(result.serverSuccess);

    ssh = probeServer ? harness.server : harness.client;

    AssertIntEQ(wolfSSH_TriggerKeyExchange(harness.client), WS_SUCCESS);

    for (step = 0; step < REGRESS_MAX_HANDSHAKE_STEPS && !inWindow; step++) {
        WOLFSSH* next = (step & 1) ? harness.client : harness.server;
        int ret;

        ret = wolfSSH_worker(next, NULL);
        if (ret < WS_SUCCESS) {
            AssertTrue(IsPumpRetryable(wolfSSH_get_error(next)));
        }
        inWindow = (ssh->isKeying == WOLFSSH_PEER_IS_KEYING);
    }
    AssertTrue(inWindow);
    AssertNotNull(ssh->handshake);

    handshake = ssh->handshake;
    kexInit = handshake->kexInit;
    msgCount = ssh->txMsgCount;

    AssertIntEQ(wolfSSH_TriggerKeyExchange(ssh), WS_SUCCESS);
    AssertIntEQ(ssh->txMsgCount, msgCount);
    AssertTrue(ssh->handshake == handshake);
    AssertTrue(handshake->kexInit == kexInit);
    AssertIntEQ(ssh->isKeying, WOLFSSH_PEER_IS_KEYING);

    PumpDuplexPairNoAssert(&harness, &clientErr, &serverErr);

    AssertIntEQ(clientErr, WS_SUCCESS);
    AssertIntEQ(serverErr, WS_SUCCESS);
    AssertIntEQ(harness.client->isKeying, 0);
    AssertIntEQ(harness.server->isKeying, 0);
    AssertIntEQ(harness.client->disconnected, 0);
    AssertIntEQ(harness.server->disconnected, 0);

    FreeKexReplyHarness(&harness);
}

static void TestTriggerAfterNewKeysSendsNoKexInit(void)
{
    AssertTriggerAfterNewKeysSendsNoKexInit(1);
    AssertTriggerAfterNewKeysSendsNoKexInit(0);
}

/* GitHub issue 1381: the rekeying side holds its own request and its reply
 * to the peer's in-flight one until NEWKEYS. The peer refuses either inside
 * the rekey, so a clean finish shows the order. */
static void AssertRekeyHoldsNonTransport(byte serverTriggers)
{
    static const byte req[] = "keepalive@openssh.com";
    KexReplyHarness harness;
    KexReplyRunResult result;
    WOLFSSH* ssh;
    WOLFSSH* peer;
    word32 step, msgCount, held, maxHeld = 0;
    int clientErr, serverErr;

    InitKexReplyHarness(&harness, REGRESS_DEFAULT_KEY_ALGO,
            REGRESS_DEFAULT_KEY_PATH, 0, NULL);
    RunKexReplyHandshake(&harness, &result);
    AssertTrue(result.clientSuccess);
    AssertTrue(result.serverSuccess);

    ssh = serverTriggers ? harness.server : harness.client;
    peer = serverTriggers ? harness.client : harness.server;

    AssertIntEQ(wolfSSH_TriggerKeyExchange(ssh), WS_SUCCESS);
    AssertTrue((ssh->isKeying & WOLFSSH_SELF_IS_KEYING) != 0);

    msgCount = ssh->txMsgCount;
    AssertIntEQ(wolfSSH_global_request(ssh, req, (word32)sizeof(req) - 1, 0),
            WS_SUCCESS);
    AssertIntEQ(ssh->txMsgCount, msgCount);
    held = ssh->keyingHold.length;
    AssertTrue(held > 0);

    AssertIntEQ(peer->isKeying, 0);
    AssertIntEQ(wolfSSH_global_request(peer, req, (word32)sizeof(req) - 1, 1),
            WS_SUCCESS);

    clientErr = serverErr = WS_SUCCESS;
    for (step = 0; step < REGRESS_MAX_HANDSHAKE_STEPS; step++) {
        WOLFSSH* next = (step & 1) ? peer : ssh;
        int ret;

        ret = wolfSSH_worker(next, NULL);
        if (ret < WS_SUCCESS) {
            int err = wolfSSH_get_error(next);

            if (!IsPumpRetryable(err)) {
                if (next == harness.client)
                    clientErr = err;
                else
                    serverErr = err;
                break;
            }
        }
        if (ssh->keyingHold.length > maxHeld)
            maxHeld = ssh->keyingHold.length;

        if (harness.clientIo.inbound.len == 0 &&
                harness.serverIo.inbound.len == 0 &&
                harness.client->isKeying == 0 &&
                harness.server->isKeying == 0) {
            break;
        }
    }

    AssertIntEQ(clientErr, WS_SUCCESS);
    AssertIntEQ(serverErr, WS_SUCCESS);
    /* The reply joined the request in the hold. */
    AssertTrue(maxHeld > held);
    AssertIntEQ(ssh->keyingHold.length, 0);
    /* NEWKEYS, then both held packets. */
    AssertIntEQ(peer->rxMsgCount, 3);
    AssertIntEQ(harness.client->isKeying, 0);
    AssertIntEQ(harness.server->isKeying, 0);
    AssertIntEQ(harness.client->disconnected, 0);
    AssertIntEQ(harness.server->disconnected, 0);

    FreeKexReplyHarness(&harness);
}

static void TestRekeyHoldsNonTransport(void)
{
    AssertRekeyHoldsNonTransport(1);
    AssertRekeyHoldsNonTransport(0);
}

/* Overflowing the hold drops the packet and sends a DISCONNECT. The hold
 * grows by doubling. */
static void TestRekeyHoldCapped(void)
{
    static const byte req[] = "keepalive@openssh.com";
    KexReplyHarness harness;
    KexReplyRunResult result;
    WOLFSSH* ssh;
    word32 msgCount, step, grows = 0;
    byte* holdBuf;
    int ret = WS_SUCCESS;

    InitKexReplyHarness(&harness, REGRESS_DEFAULT_KEY_ALGO,
            REGRESS_DEFAULT_KEY_PATH, 0, NULL);
    RunKexReplyHandshake(&harness, &result);
    AssertTrue(result.clientSuccess);
    AssertTrue(result.serverSuccess);

    ssh = harness.server;
    AssertIntEQ(wolfSSH_TriggerKeyExchange(ssh), WS_SUCCESS);
    msgCount = ssh->txMsgCount;

    holdBuf = ssh->keyingHold.buffer;
    while (ret == WS_SUCCESS &&
            ssh->keyingHold.length <= DEFAULT_KEYING_HOLD_SZ) {
        ret = wolfSSH_global_request(ssh, req, (word32)sizeof(req) - 1, 0);
        if (ssh->keyingHold.buffer != holdBuf) {
            holdBuf = ssh->keyingHold.buffer;
            grows++;
        }
    }
    AssertIntEQ(ret, WS_BUFFER_E);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_BUFFER_E);
    AssertTrue(ssh->keyingHold.length <= DEFAULT_KEYING_HOLD_SZ);
    AssertTrue(ssh->keyingHold.bufferSz <= DEFAULT_KEYING_HOLD_SZ);
    /* About 11; exact-size growth takes over a thousand. */
    AssertTrue(grows > 0);
    AssertTrue(grows <= 16);
    /* Only the DISCONNECT went out. */
    AssertIntEQ(ssh->txMsgCount, msgCount + 1);
    AssertTrue(ssh->disconnected);

    /* The client reads the server's KEXINIT, then the DISCONNECT. */
    for (step = 0; step < REGRESS_MAX_HANDSHAKE_STEPS; step++) {
        (void)wolfSSH_worker(harness.client, NULL);
        if (wolfSSH_get_error(harness.client) == WS_DISCONNECT)
            break;
    }
    AssertIntEQ(wolfSSH_get_error(harness.client), WS_DISCONNECT);

    FreeKexReplyHarness(&harness);
}

/* A failed release ends the session: the packets framed before the failure
 * go out, then a DISCONNECT. */
static void TestRekeyReleaseFailDisconnects(void)
{
    static const byte req[] = "keepalive@openssh.com";
    KexReplyHarness harness;
    KexReplyRunResult result;
    WOLFSSH* ssh;
    word32 step, firstSz;
    int clientErr = WS_SUCCESS;

    InitKexReplyHarness(&harness, REGRESS_DEFAULT_KEY_ALGO,
            REGRESS_DEFAULT_KEY_PATH, 0, NULL);
    RunKexReplyHandshake(&harness, &result);
    AssertTrue(result.clientSuccess);
    AssertTrue(result.serverSuccess);

    ssh = harness.server;
    AssertIntEQ(wolfSSH_TriggerKeyExchange(ssh), WS_SUCCESS);
    AssertIntEQ(wolfSSH_global_request(ssh, req, (word32)sizeof(req) - 1, 0),
            WS_SUCCESS);
    firstSz = ssh->keyingHold.length;
    AssertIntEQ(wolfSSH_global_request(ssh, req, (word32)sizeof(req) - 1, 0),
            WS_SUCCESS);
    AssertTrue(ssh->keyingHold.length > firstSz + LENGTH_SZ);
    /* A length past the end of the hold makes the second release fail. */
    WMEMSET(ssh->keyingHold.buffer + firstSz, 0xFF, LENGTH_SZ);

    for (step = 0; step < REGRESS_MAX_HANDSHAKE_STEPS; step++) {
        (void)wolfSSH_worker((step & 1) ? harness.client : harness.server,
                NULL);
        clientErr = wolfSSH_get_error(harness.client);
        if (clientErr == WS_DISCONNECT)
            break;
    }

    AssertTrue(ssh->disconnected);
    AssertIntEQ(ssh->keyingHold.length, 0);
    AssertIntEQ(clientErr, WS_DISCONNECT);
    /* NEWKEYS, the first request, then the DISCONNECT. */
    AssertIntEQ(harness.client->rxMsgCount, 3);

    FreeKexReplyHarness(&harness);
}

/* wolfSSH_shutdown() during our rekey runs the exchange until the held
 * teardown goes out, so freeing the session after it loses nothing. With
 * peerEof the peer's EOF arrives inside the rekey, which once let shutdown
 * report success with the teardown still held. */
static void AssertShutdownDeliversHeldTeardown(byte peerEof)
{
    KexReplyHarness harness;
    KexReplyRunResult result;
    WOLFSSH_CHANNEL* channel;
    word32 step;
    int ret = WS_SUCCESS;

    InitKexReplyHarness(&harness, REGRESS_DEFAULT_KEY_ALGO,
            REGRESS_DEFAULT_KEY_PATH, 0, NULL);
    RunKexReplyHandshake(&harness, &result);
    AssertTrue(result.clientSuccess);
    AssertTrue(result.serverSuccess);
    channel = harness.client->channelList;
    AssertNotNull(channel);

    AssertIntEQ(wolfSSH_TriggerKeyExchange(harness.server), WS_SUCCESS);
    if (peerEof) {
        AssertIntEQ(SendChannelEof(harness.client, channel->peerChannel),
                WS_SUCCESS);
    }

    for (step = 0; step < REGRESS_MAX_HANDSHAKE_STEPS; step++) {
        int err;

        ret = wolfSSH_shutdown(harness.server);
        if (ret == WS_SUCCESS || ret == WS_CHANNEL_CLOSED)
            break;
        err = wolfSSH_get_error(harness.server);
        AssertTrue(err == WS_WANT_READ || err == WS_WANT_WRITE ||
                err == WS_REKEYING);
        (void)wolfSSH_worker(harness.client, NULL);
    }
    AssertTrue(ret == WS_SUCCESS || ret == WS_CHANNEL_CLOSED);
    AssertIntEQ(harness.server->keyingHold.length, 0);

    /* The application frees the session here. */
    wolfSSH_free(harness.server);
    harness.server = NULL;
    for (step = 0; step < REGRESS_MAX_HANDSHAKE_STEPS &&
            harness.clientIo.inbound.len > 0; step++) {
        (void)wolfSSH_worker(harness.client, NULL);
    }
    channel = harness.client->channelList;
    AssertTrue(channel == NULL || channel->closeRxd);

    FreeKexReplyHarness(&harness);
}

static void TestShutdownDeliversHeldTeardown(void)
{
    AssertShutdownDeliversHeldTeardown(0);
    AssertShutdownDeliversHeldTeardown(1);
}

#if !defined(WOLFSSL_STATIC_MEMORY) && !defined(WOLFSSL_DEBUG_MEMORY)
/* Counts the allocations big enough to be the output queue. */
#define REKEY_BIG_ALLOC_SZ 4096
static int rekeyBigAllocs = 0;

static void* RekeyCountMalloc(size_t size)
{
    if (size >= REKEY_BIG_ALLOC_SZ)
        rekeyBigAllocs++;
    return malloc(size);
}

static void RekeyCountFree(void* p)
{
    free(p);
}

static void* RekeyCountRealloc(void* p, size_t size)
{
    if (size >= REKEY_BIG_ALLOC_SZ)
        rekeyBigAllocs++;
    return realloc(p, size);
}

/* Runs both sides until the rekey and its traffic finish, returning the
 * number of big allocations made meanwhile. */
static int RunCountedRekey(KexReplyHarness* harness)
{
    wolfSSL_Malloc_cb prevMf;
    wolfSSL_Free_cb prevFf;
    wolfSSL_Realloc_cb prevRf;
    word32 step;

    rekeyBigAllocs = 0;
    AssertIntEQ(wolfSSL_GetAllocators(&prevMf, &prevFf, &prevRf), 0);
    AssertIntEQ(wolfSSL_SetAllocators(RekeyCountMalloc, RekeyCountFree,
            RekeyCountRealloc), 0);
    for (step = 0; step < REGRESS_MAX_HANDSHAKE_STEPS; step++) {
        (void)wolfSSH_worker((step & 1) ? harness->client : harness->server,
                NULL);
        if (harness->clientIo.inbound.len == 0 &&
                harness->serverIo.inbound.len == 0 &&
                harness->client->isKeying == 0 &&
                harness->server->isKeying == 0) {
            break;
        }
    }
    AssertIntEQ(wolfSSL_SetAllocators(prevMf, prevFf, prevRf), 0);

    AssertIntEQ(harness->client->isKeying, 0);
    AssertIntEQ(harness->server->isKeying, 0);

    return rekeyBigAllocs;
}

/* Releasing many held packets reserves the output queue once instead of
 * regrowing it, and copying it, for each packet. */
static void TestRekeyReleaseReservesOnce(void)
{
    static const byte req[] = "keepalive@openssh.com";
    KexReplyHarness harness;
    KexReplyRunResult result;
    WOLFSSH* ssh;
    word32 held = 0;
    int kexAllocs;
    int bigAllocs;

    InitKexReplyHarness(&harness, REGRESS_DEFAULT_KEY_ALGO,
            REGRESS_DEFAULT_KEY_PATH, 0, NULL);
    RunKexReplyHandshake(&harness, &result);
    AssertTrue(result.clientSuccess);
    AssertTrue(result.serverSuccess);
    /* The release outruns a small build-time DEFAULT_HIGHWATER_MARK, and the
     * rekey that fires resets the count checked below. */
    AssertIntEQ(wolfSSH_SetHighwater(harness.client, 0), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetHighwater(harness.server, 0), WS_SUCCESS);

    ssh = harness.server;
    /* The key exchange's own big allocations depend on wolfCrypt's math, so
     * a rekey with nothing held sets the baseline. */
    AssertIntEQ(wolfSSH_TriggerKeyExchange(ssh), WS_SUCCESS);
    kexAllocs = RunCountedRekey(&harness);

    AssertIntEQ(wolfSSH_TriggerKeyExchange(ssh), WS_SUCCESS);
    /* Framed, this stays inside the duplex queue. */
    while (ssh->keyingHold.length < DEFAULT_KEYING_HOLD_SZ / 4) {
        AssertIntEQ(wolfSSH_global_request(ssh, req,
                (word32)sizeof(req) - 1, 0), WS_SUCCESS);
        held++;
    }
    bigAllocs = RunCountedRekey(&harness);

    AssertIntEQ(ssh->keyingHold.length, 0);
    /* NEWKEYS, then every held request. */
    AssertIntEQ(harness.client->rxMsgCount, held + 1);
    AssertIntEQ(harness.client->disconnected, 0);
    /* Growing per packet takes one per packet past the threshold. */
    AssertTrue(bigAllocs <= kexAllocs + 8);

    FreeKexReplyHarness(&harness);
}
#endif /* !WOLFSSL_STATIC_MEMORY && !WOLFSSL_DEBUG_MEMORY */

#ifdef WOLFSSH_FWD
/* T105: a forwarding open during our rekey is held, reports success, and
 * reaches the peer after NEWKEYS. */
static void TestRekeyHoldsChannelOpen(void)
{
    KexReplyHarness harness;
    KexReplyRunResult result;
    WOLFSSH_CHANNEL* channel;
    word32 msgCount;
    int clientErr, serverErr;

    InitKexReplyHarness(&harness, REGRESS_DEFAULT_KEY_ALGO,
            REGRESS_DEFAULT_KEY_PATH, 0, NULL);
    RunKexReplyHandshake(&harness, &result);
    AssertTrue(result.clientSuccess);
    AssertTrue(result.serverSuccess);

    AssertIntEQ(wolfSSH_TriggerKeyExchange(harness.client), WS_SUCCESS);
    msgCount = harness.client->txMsgCount;

    channel = wolfSSH_ChannelFwdNewLocal(harness.client, "127.0.0.1", 8080,
            "127.0.0.1", 2222);
    AssertNotNull(channel);
    AssertIntEQ(harness.client->txMsgCount, msgCount);
    AssertTrue(harness.client->keyingHold.length > 0);

    PumpDuplexPairNoAssert(&harness, &clientErr, &serverErr);

    AssertIntEQ(serverErr, WS_SUCCESS);
    AssertIntEQ(harness.client->keyingHold.length, 0);
    AssertIntEQ(harness.client->disconnected, 0);
    AssertIntEQ(harness.server->disconnected, 0);
    /* NEWKEYS, then the open. */
    AssertIntEQ(harness.server->rxMsgCount, 2);

    FreeKexReplyHarness(&harness);
}
#endif /* WOLFSSH_FWD */

/* RFC 4253 section 7.1: a CHANNEL_OPEN right behind the client's rekey
 * KEXINIT ends the session. The server's KEXINIT and DISCONNECT are all it
 * sends, with no confirmation inside its own window. */
static void TestPeerRekeyChannelOpenDisconnects(void)
{
    KexReplyHarness harness;
    KexReplyRunResult result;
    WOLFSSH_CHANNEL* channel;
    word32 step, msgCount;
    int ret, err = WS_SUCCESS;

    InitKexReplyHarness(&harness, REGRESS_DEFAULT_KEY_ALGO,
            REGRESS_DEFAULT_KEY_PATH, 0, NULL);
    RunKexReplyHandshake(&harness, &result);
    AssertTrue(result.clientSuccess);
    AssertTrue(result.serverSuccess);

    /* Without its session channel the server would confirm a new one. */
    AssertIntEQ(ChannelRemove(harness.server,
            harness.server->channelList->channel, WS_CHANNEL_ID_SELF),
            WS_SUCCESS);
    AssertIntEQ(harness.server->channelListSz, 0);

    AssertIntEQ(wolfSSH_TriggerKeyExchange(harness.client), WS_SUCCESS);

    /* A client that breaks the rule: the open is not held. */
    channel = ChannelNew(harness.client, ID_CHANTYPE_SESSION, 1024, 1024);
    AssertNotNull(channel);
    AssertIntEQ(ChannelAppend(harness.client, channel), WS_SUCCESS);
    msgCount = harness.client->txMsgCount;
    harness.client->isKeying &= ~WOLFSSH_SELF_IS_KEYING;
    AssertIntEQ(SendChannelOpenSession(harness.client, channel), WS_SUCCESS);
    harness.client->isKeying |= WOLFSSH_SELF_IS_KEYING;
    AssertIntEQ(harness.client->txMsgCount, msgCount + 1);

    for (step = 0; step < REGRESS_MAX_HANDSHAKE_STEPS &&
            harness.serverIo.inbound.len > 0; step++) {
        ret = wolfSSH_worker(harness.server, NULL);
        if (ret < WS_SUCCESS) {
            err = wolfSSH_get_error(harness.server);
            if (!IsPumpRetryable(err))
                break;
            err = WS_SUCCESS;
        }
    }
    AssertIntEQ(err, WS_MSGID_NOT_ALLOWED_E);
    AssertTrue(harness.server->disconnected);
    AssertIntEQ(harness.server->channelListSz, 0);

    msgCount = harness.client->rxMsgCount;
    for (step = 0; step < REGRESS_MAX_HANDSHAKE_STEPS &&
            harness.clientIo.inbound.len > 0; step++) {
        ret = wolfSSH_worker(harness.client, NULL);
        if (ret < WS_SUCCESS &&
                !IsPumpRetryable(wolfSSH_get_error(harness.client)))
            break;
    }
    AssertIntEQ(harness.clientIo.inbound.len, 0);
    AssertIntEQ(wolfSSH_get_error(harness.client), WS_DISCONNECT);
    AssertIntEQ(harness.client->rxMsgCount - msgCount, 2);
    AssertIntEQ(channel->openConfirmed, 0);

    FreeKexReplyHarness(&harness);
}

#endif /* KEXDH_REPLY_REGRESS_KEX_ALGO */

/* Shared with the client-side forwarding tests below. */
static WS_MAYBE_UNUSED word32 ParseChannelOpenFailReason(const byte* pkt,
        word32 sz)
{
    word32 reason;
    /* SSH binary-packet layout: 4 (len) + 1 (pad_len) + 1 (msg_id) + 4 (chan) = 10;
     * + 4 for the reason field itself gives the 14-byte minimum. */
    AssertTrue(sz >= 14);
    AssertIntEQ(pkt[5], MSGID_CHANNEL_OPEN_FAIL);
    WMEMCPY(&reason, pkt + 10, sizeof(reason));
    return ntohl(reason);
}

static WS_MAYBE_UNUSED void AssertChannelOpenFailResponse(
        const ChannelOpenHarness* harness, int ret)
{
    byte msgId;

    AssertIntEQ(ret, WS_SUCCESS);
    AssertIntEQ(harness->io.inOff, harness->io.inSz);
    AssertTrue(harness->io.outSz > 0);
    AssertTrue(harness->io.outSz <= harness->io.outCap);

    msgId = ParseMsgId(harness->io.out, harness->io.outSz);
    AssertIntEQ(msgId, MSGID_CHANNEL_OPEN_FAIL);
    AssertFalse(msgId == MSGID_REQUEST_FAILURE);
    AssertIntEQ(harness->ssh->channelListSz, 0);
    AssertTrue(harness->ssh->channelList == NULL);
}

static WS_MAYBE_UNUSED int AcceptChannelOpenCb(WOLFSSH_CHANNEL* channel,
        void* ctx)
{
    (void)channel;
    (void)ctx;

    return WS_SUCCESS;
}

#ifdef WOLFSSH_FWD
/* The port a peer picks for a port-0 forward in these tests. */
#define REGRESS_FWD_ALLOC_PORT 49152

static WS_MAYBE_UNUSED int AcceptFwdCb(WS_FwdCbAction action, void* ctx,
        const char* host, word32 port)
{
    (void)action;
    (void)ctx;
    (void)host;
    (void)port;

    return WS_SUCCESS;
}
#endif /* WOLFSSH_FWD */

#ifndef NO_WOLFSSH_SERVER

static word32 ParseChannelOpenFailRecipient(const byte* pkt, word32 sz)
{
    word32 chan;
    /* SSH binary-packet layout: 4 (len) + 1 (pad_len) + 1 (msg_id) = 6;
     * + 4 for the recipient_channel field itself gives the 10-byte minimum. */
    AssertTrue(sz >= 10);
    AssertIntEQ(pkt[5], MSGID_CHANNEL_OPEN_FAIL);
    WMEMCPY(&chan, pkt + 6, sizeof(chan));
    return ntohl(chan);
}

#ifdef WOLFSSH_FWD
static const byte* ParseGlobalRequestName(const byte* packet, word32 packetSz,
        word32* nameSz)
{
    word32 packetLen;
    word32 payloadLen;
    word32 strSz;
    const byte* payload;

    AssertNotNull(packet);
    AssertNotNull(nameSz);
    AssertTrue(packetSz >= 10);

    WMEMCPY(&packetLen, packet, sizeof(packetLen));
    packetLen = ntohl(packetLen);
    AssertTrue(packetSz >= packetLen + 4);

    payloadLen = ParsePayloadLen(packet, packetSz);
    payload = packet + 5;

    AssertTrue(payloadLen >= 1 + sizeof(word32));
    AssertIntEQ(payload[0], MSGID_GLOBAL_REQUEST);

    WMEMCPY(&strSz, payload + 1, sizeof(strSz));
    strSz = ntohl(strSz);
    AssertTrue(payloadLen >= 1 + sizeof(word32) + strSz);

    *nameSz = strSz;
    return payload + 1 + sizeof(word32);
}

/* Bind port of a tcpip-forward global request. Past the request name and the
 * want-reply byte come the bind address and then the port. */
static word32 ParseGlobalRequestFwdBindPort(const byte* packet,
        word32 packetSz)
{
    const byte* payload;
    const byte* reqName;
    word32 reqNameSz;
    word32 payloadLen;
    word32 idx;
    word32 strSz;
    word32 port;

    reqName = ParseGlobalRequestName(packet, packetSz, &reqNameSz);
    payload = packet + 5;
    payloadLen = ParsePayloadLen(packet, packetSz);
    idx = (word32)(reqName - payload) + reqNameSz;

    /* ParseGlobalRequestName() bounded the name, so idx is within payloadLen.
     * Bound every step from here with a subtraction: adding a length out of
     * the packet to idx wraps word32 and leaves the guard passing against a
     * wrapped index. */
    AssertTrue(payloadLen - idx >= 1 + sizeof(word32));
    idx += 1;

    WMEMCPY(&strSz, payload + idx, sizeof(strSz));
    strSz = ntohl(strSz);
    idx += (word32)sizeof(word32);

    AssertTrue(payloadLen - idx >= strSz);
    idx += strSz;

    AssertTrue(payloadLen - idx >= sizeof(word32));
    WMEMCPY(&port, payload + idx, sizeof(port));

    return ntohl(port);
}

static void AssertGlobalRequestReply(const ChannelOpenHarness* harness,
        byte expectedMsgId)
{
    byte msgId;
    word32 payloadLen;

    AssertTrue(harness->io.outSz > 0);
    msgId = ParseMsgId(harness->io.out, harness->io.outSz);
    AssertIntEQ(msgId, expectedMsgId);

    payloadLen = ParsePayloadLen(harness->io.out, harness->io.outSz);
    if (expectedMsgId == MSGID_REQUEST_FAILURE) {
        AssertIntEQ(payloadLen, 1);
    }
    else if (expectedMsgId == MSGID_REQUEST_SUCCESS) {
        const byte* reqName;
        word32 reqNameSz;

        reqName = ParseGlobalRequestName(harness->io.in, harness->io.inSz,
                &reqNameSz);

        if (reqNameSz == sizeof("tcpip-forward") - 1 &&
                WMEMCMP(reqName, "tcpip-forward",
                sizeof("tcpip-forward") - 1) == 0) {
            /* The bound port trails the success only for a port-0 request. */
            if (ParseGlobalRequestFwdBindPort(harness->io.in,
                    harness->io.inSz) == 0) {
                AssertIntEQ(payloadLen, 5);
            }
            else {
                AssertIntEQ(payloadLen, 1);
            }
        }
        else if (reqNameSz == sizeof("cancel-tcpip-forward") - 1 &&
                WMEMCMP(reqName, "cancel-tcpip-forward",
                sizeof("cancel-tcpip-forward") - 1) == 0) {
            AssertIntEQ(payloadLen, 1);
        }
        else {
            Fail(("unexpected global request name"),
                    ("%.*s", (int)reqNameSz, reqName));
        }
    }
}

static word32 ParseGlobalRequestSuccessPort(const byte* packet, word32 packetSz)
{
    word32 port;

    AssertNotNull(packet);
    AssertTrue(packetSz >= 10);
    AssertIntEQ(packet[5], MSGID_REQUEST_SUCCESS);
    WMEMCPY(&port, packet + 6, sizeof(port));

    return ntohl(port);
}
#endif

static int RejectChannelOpenCb(WOLFSSH_CHANNEL* channel, void* ctx)
{
    (void)channel;
    (void)ctx;

    return WS_BAD_ARGUMENT;
}

#ifdef WOLFSSH_FWD
static int RejectDirectTcpipSetup(WS_FwdCbAction action, void* ctx,
        const char* host, word32 port)
{
    (void)ctx;
    (void)host;
    (void)port;

    if (action == WOLFSSH_FWD_LOCAL_SETUP)
        return WS_FWD_SETUP_E;

    return WS_SUCCESS;
}

#define REGRESS_FWD_ACTION_MAX 8
static WS_FwdCbAction fwdActions[REGRESS_FWD_ACTION_MAX];
static word32 fwdActionCount;

/* Records the actions the library asked for, so a test can assert the
 * sequence a forwarding channel produces. */
static int RecordingFwdCb(WS_FwdCbAction action, void* ctx,
        const char* host, word32 port)
{
    (void)ctx;
    (void)host;
    (void)port;

    if (fwdActionCount < REGRESS_FWD_ACTION_MAX)
        fwdActions[fwdActionCount] = action;
    fwdActionCount++;

    return WS_SUCCESS;
}

/* As RecordingFwdCb, but refuses the channel-id handoff so the open fails
 * after a successful setup. */
static int RecordingRejectChannelIdFwdCb(WS_FwdCbAction action, void* ctx,
        const char* host, word32 port)
{
    int ret = RecordingFwdCb(action, ctx, host, port);

    if (action == WOLFSSH_FWD_CHANNEL_ID)
        return WS_FWD_NOT_AVAILABLE;

    return ret;
}

/* As RecordingFwdCb, but refuses the setup itself. */
static int RecordingRejectSetupFwdCb(WS_FwdCbAction action, void* ctx,
        const char* host, word32 port)
{
    int ret = RecordingFwdCb(action, ctx, host, port);

    if (action == WOLFSSH_FWD_LOCAL_SETUP)
        return WS_FWD_SETUP_E;

    return ret;
}

/* Counts every action the library asks for. File scope rather than reached
 * through the callback ctx, so a zero reading means the hook did not run and
 * cannot instead mean the ctx stopped being delivered. */
static word32 fwdCbCallCount;

static int CountingFwdCb(WS_FwdCbAction action, void* ctx,
        const char* host, word32 port)
{
    (void)action;
    (void)ctx;
    (void)host;
    (void)port;

    fwdCbCallCount++;

    return WS_SUCCESS;
}

/* Counts, and rejects the channel-id handoff that follows a successful
 * LOCAL_SETUP -- the second of DoChannelOpen()'s two fwdCb consultations. */
static int CountingRejectChannelIdFwdCb(WS_FwdCbAction action, void* ctx,
        const char* host, word32 port)
{
    (void)ctx;
    (void)host;
    (void)port;

    fwdCbCallCount++;

    if (action == WOLFSSH_FWD_CHANNEL_ID)
        return WS_FWD_NOT_AVAILABLE;

    return WS_SUCCESS;
}

static int AllocatePortFwdCb(WS_FwdCbAction action, void* ctx,
        const char* host, word32 port)
{
    (void)ctx;
    (void)host;

    /* A return at or above WS_FWD_PORT_CHECK reports the allocated port for a
     * port-0 request; WS_FWD_SUCCESS (0) otherwise. */
    if (action == WOLFSSH_FWD_REMOTE_SETUP && port == 0)
        return REGRESS_FWD_ALLOC_PORT;

    return WS_SUCCESS;
}

/* Reports an allocated port for every remote setup, including the explicit
 * port request where the value has to be ignored. */
static int AlwaysAllocPortFwdCb(WS_FwdCbAction action, void* ctx,
        const char* host, word32 port)
{
    (void)ctx;
    (void)host;
    (void)port;

    if (action == WOLFSSH_FWD_REMOTE_SETUP)
        return REGRESS_FWD_ALLOC_PORT;

    return WS_SUCCESS;
}

/* Accepts the remote setup but never reports an allocated port. Records
 * whether the server asks it to clean the setup back up. */
static int NoPortFwdCb(WS_FwdCbAction action, void* ctx,
        const char* host, word32 port)
{
    int* cleanupCalled = (int*)ctx;
    (void)host;
    (void)port;

    if (action == WOLFSSH_FWD_REMOTE_CLEANUP && cleanupCalled != NULL)
        *cleanupCalled = 1;

    return WS_SUCCESS;
}

/* Rejects the remote setup with a WS_FwdCbError status. The server must send a
 * failure and must NOT ask for cleanup, since the setup never succeeded. */
static int RejectRemoteSetupFwdCb(WS_FwdCbAction action, void* ctx,
        const char* host, word32 port)
{
    int* cleanupCalled = (int*)ctx;
    (void)host;
    (void)port;

    if (action == WOLFSSH_FWD_REMOTE_SETUP)
        return WS_FWD_SETUP_E;
    if (action == WOLFSSH_FWD_REMOTE_CLEANUP && cleanupCalled != NULL)
        *cleanupCalled = 1;

    return WS_SUCCESS;
}
#endif


#endif /* NO_WOLFSSH_SERVER */

/* The tests below drive a client-side session. With NO_WOLFSSH_CLIENT the
 * message filter has no client branch, so every message on such a session is
 * refused and those tests cannot run. */
#ifndef NO_WOLFSSH_CLIENT
/* Reject auth messages while the peer is still keying and the client
 * expects the KEX reply. */
static void TestAuthMessageBlockedDuringKeying(WOLFSSH* ssh)
{
    int allowed;

    ResetSession(ssh);
    ssh->isKeying = WOLFSSH_PEER_IS_KEYING;
    ssh->connectState = CONNECT_CLIENT_KEXDH_INIT_SENT;
    ssh->handshake = AllocHandshake(ssh);
    ssh->handshake->expectMsgId = MSGID_KEXDH_REPLY;

    allowed = wolfSSH_TestIsMessageAllowed(ssh, MSGID_USERAUTH_FAILURE,
            WS_MSG_RECV);
    AssertFalse(allowed);

    /* The expected message must be allowed and clear the expectation. */
    allowed = wolfSSH_TestIsMessageAllowed(ssh, MSGID_KEXDH_REPLY,
            WS_MSG_RECV);
    AssertTrue(allowed);
    AssertIntEQ(ssh->handshake->expectMsgId, MSGID_NONE);
}

/* Strict KEX gates the messages an attacker can inject for free during the
 * initial KEX. They are otherwise legal at any time, which is exactly what
 * makes them useful for shifting the peer's sequence number
 * (CVE-2023-48795). */
static void TestStrictKexBlocksInjectableMessages(WOLFSSH* ssh)
{
    /* Every message id the receiver would otherwise take during the initial
     * KEX. IGNORE, DEBUG and UNIMPLEMENTED are the ones the attack is
     * usually described with, but EXT_INFO and the unassigned transport ids
     * are just as good: MSGIDLIMIT_TRANS_GEN() covers 1 through 19 and used
     * to wave all of them through, and any one of them steps peerSeq. */
    static const byte injectable[] = {
        MSGID_IGNORE, MSGID_DEBUG, MSGID_UNIMPLEMENTED, MSGID_EXT_INFO,
        REGRESS_UNASSIGNED_TRANS_MSGID, MSGIDLIMIT_TRANS_GEN_MAX
    };
    word32 i;

    for (i = 0; i < (word32)(sizeof(injectable) / sizeof(injectable[0])); i++) {
        byte msg = injectable[i];

        /* Baseline: allowed with the mitigation off, so the rejections
         * below are the strict KEX gate and not some other state check. */
        ResetSession(ssh);
        AssertTrue(wolfSSH_TestIsMessageAllowed(ssh, msg, WS_MSG_RECV));
        AssertIntEQ(ssh->error, 0);

        /* Negotiated, peer's NEWKEYS not yet seen: refused. */
        ResetSession(ssh);
        ssh->useStrictKex = 1;
        ssh->initialKexDone = 0;
        AssertFalse(wolfSSH_TestIsMessageAllowed(ssh, msg, WS_MSG_RECV));
        AssertIntEQ(ssh->error, WS_MSGID_NOT_ALLOWED_E);

        /* The gate is on the receive path only; sending one is our own
         * business and does not desynchronize anything. */
        ResetSession(ssh);
        ssh->useStrictKex = 1;
        ssh->initialKexDone = 0;
        AssertTrue(wolfSSH_TestIsMessageAllowed(ssh, msg, WS_MSG_SEND));

        /* Peer's NEWKEYS arrived, so the restriction lifts. */
        ResetSession(ssh);
        ssh->useStrictKex = 1;
        ssh->initialKexDone = 1;
        AssertTrue(wolfSSH_TestIsMessageAllowed(ssh, msg, WS_MSG_RECV));
        AssertIntEQ(ssh->error, 0);
    }

    ResetSession(ssh);
}

/* A peer has to be able to tear the connection down mid-KEX, so DISCONNECT
 * stays allowed even while the injectable messages are refused. */
static void TestStrictKexAllowsDisconnectDuringInitialKex(WOLFSSH* ssh)
{
    ResetSession(ssh);
    ssh->useStrictKex = 1;
    ssh->initialKexDone = 0;

    AssertTrue(wolfSSH_TestIsMessageAllowed(ssh, MSGID_DISCONNECT,
            WS_MSG_RECV));
    AssertIntEQ(ssh->error, 0);

    /* The KEX itself must still run, too. NEWKEYS is what lifts the gate,
     * and the algorithm-specific exchange in between has to reach its
     * handler or nothing ever completes. */
    AssertTrue(wolfSSH_TestIsMessageAllowed(ssh, MSGID_KEXINIT, WS_MSG_RECV));
    AssertIntEQ(ssh->error, 0);

    {
        static const byte kexMsgs[] = {
            MSGID_KEXDH_REPLY, MSGID_KEXDH_GEX_REPLY, MSGID_NEWKEYS
        };
        word32 i;

        for (i = 0; i < (word32)(sizeof(kexMsgs) / sizeof(kexMsgs[0])); i++) {
            ResetSession(ssh);
            ssh->useStrictKex = 1;
            ssh->initialKexDone = 0;
            ssh->isKeying = WOLFSSH_PEER_IS_KEYING;
            ssh->handshake = AllocHandshake(ssh);
            ssh->handshake->expectMsgId = kexMsgs[i];
            AssertTrue(wolfSSH_TestIsMessageAllowed(ssh, kexMsgs[i],
                    WS_MSG_RECV));
            AssertIntEQ(ssh->error, 0);
        }
    }

    ResetSession(ssh);
}

/* Reject USERAUTH_FAILURE with password list during keying (password-leak PoC). */
static void TestUserauthFailureDuringKeying(WOLFSSH* ssh)
{
    byte buf[32];
    word32 sz;
    int allowed;

    ResetSession(ssh);
    ssh->isKeying = WOLFSSH_PEER_IS_KEYING;
    ssh->connectState = CONNECT_CLIENT_KEXDH_INIT_SENT;
    ssh->handshake = AllocHandshake(ssh);
    ssh->handshake->expectMsgId = MSGID_KEXDH_REPLY;

    sz = BuildPacket(MSGID_USERAUTH_FAILURE, buf, sizeof(buf));
    allowed = wolfSSH_TestIsMessageAllowed(ssh, ParseMsgId(buf, sz),
            WS_MSG_RECV);
    AssertFalse(allowed);
}


/* Expect an abort/error to be set when password-leak sequence hits during keying. */
static void TestPasswordLeakAborts(WOLFSSH* ssh)
{
    byte buf[32];
    word32 sz;
    int allowed;

    ResetSession(ssh);
    ssh->isKeying = WOLFSSH_PEER_IS_KEYING;
    ssh->connectState = CONNECT_CLIENT_KEXDH_INIT_SENT;
    ssh->handshake = AllocHandshake(ssh);
    ssh->handshake->expectMsgId = MSGID_KEXDH_REPLY;

    sz = BuildPacket(MSGID_USERAUTH_FAILURE, buf, sizeof(buf));
    allowed = wolfSSH_TestIsMessageAllowed(ssh, ParseMsgId(buf, sz),
            WS_MSG_RECV);
    AssertFalse(allowed);
    AssertTrue(ssh->error != 0); /* should set an error / abort path */
}


/* Reject USERAUTH_SUCCESS before the client has even sent a userauth request. */
static void TestPrematureUserauthSuccess(WOLFSSH* ssh)
{
    int allowed;

    ResetSession(ssh);
    ssh->connectState = CONNECT_KEYED;

    allowed = wolfSSH_TestIsMessageAllowed(ssh, MSGID_USERAUTH_SUCCESS,
            WS_MSG_RECV);
    AssertFalse(allowed);
}


/* Reject a spoofed sequence: bogus USERAUTH_SUCCESS followed by channel msgs. */
static void TestChannelSpoofSequence(WOLFSSH* ssh)
{
    byte buf[32];
    word32 sz;
    int allowed;

    ResetSession(ssh);
    ssh->connectState = CONNECT_KEYED;

    sz = BuildPacket(MSGID_USERAUTH_SUCCESS, buf, sizeof(buf));
    allowed = wolfSSH_TestIsMessageAllowed(ssh, ParseMsgId(buf, sz),
            WS_MSG_RECV);
    AssertFalse(allowed);

    sz = BuildPacket(MSGID_CHANNEL_OPEN_CONF, buf, sizeof(buf));
    allowed = wolfSSH_TestIsMessageAllowed(ssh, ParseMsgId(buf, sz),
            WS_MSG_RECV);
    AssertFalse(allowed);

    sz = BuildPacket(MSGID_CHANNEL_SUCCESS, buf, sizeof(buf));
    allowed = wolfSSH_TestIsMessageAllowed(ssh, ParseMsgId(buf, sz),
            WS_MSG_RECV);
    AssertFalse(allowed);

    sz = BuildPacket(MSGID_CHANNEL_DATA, buf, sizeof(buf));
    allowed = wolfSSH_TestIsMessageAllowed(ssh, ParseMsgId(buf, sz),
            WS_MSG_RECV);
    AssertFalse(allowed);
}

/* Expect abort/error on spoofed auth+channel sequence. */
static void TestChannelSpoofAborts(WOLFSSH* ssh)
{
    byte buf[32];
    word32 sz;
    int allowed;

    ResetSession(ssh);
    ssh->connectState = CONNECT_KEYED;

    sz = BuildPacket(MSGID_USERAUTH_SUCCESS, buf, sizeof(buf));
    allowed = wolfSSH_TestIsMessageAllowed(ssh, ParseMsgId(buf, sz),
            WS_MSG_RECV);
    AssertFalse(allowed);

    sz = BuildPacket(MSGID_CHANNEL_OPEN_CONF, buf, sizeof(buf));
    allowed = wolfSSH_TestIsMessageAllowed(ssh, ParseMsgId(buf, sz),
            WS_MSG_RECV);
    AssertFalse(allowed);

    AssertTrue(ssh->error != 0);
}


/* Reject USERAUTH_FAILURE(publickey) before any auth request (static-signature PoC). */
static void TestPublicKeyFailureBeforeRequest(WOLFSSH* ssh)
{
    byte buf[32];
    word32 sz;
    int allowed;

    ResetSession(ssh);
    ssh->connectState = CONNECT_KEYED;

    sz = BuildPacket(MSGID_USERAUTH_FAILURE, buf, sizeof(buf));
    allowed = wolfSSH_TestIsMessageAllowed(ssh, ParseMsgId(buf, sz),
            WS_MSG_RECV);
    AssertFalse(allowed);
}

/* Expect abort/error when publickey failure arrives before any request. */
static void TestPublicKeyFailureAborts(WOLFSSH* ssh)
{
    byte buf[32];
    word32 sz;
    int allowed;

    ResetSession(ssh);
    ssh->connectState = CONNECT_KEYED;

    sz = BuildPacket(MSGID_USERAUTH_FAILURE, buf, sizeof(buf));
    allowed = wolfSSH_TestIsMessageAllowed(ssh, ParseMsgId(buf, sz),
            WS_MSG_RECV);
    AssertFalse(allowed);
    AssertTrue(ssh->error != 0);
}


/* Reject channel messages before user authentication completes. */
static void TestChannelBlockedBeforeAuth(WOLFSSH* ssh)
{
    int allowed;

    ResetSession(ssh);
    ssh->connectState = CONNECT_KEYED;

    allowed = wolfSSH_TestIsMessageAllowed(ssh, MSGID_CHANNEL_OPEN,
            WS_MSG_RECV);
    AssertFalse(allowed);
}


/* Reject connection-protocol messages in every state before user
 * authentication completes, keying or not. */
static void TestChannelBlockedEveryPreAuthState(WOLFSSH* ssh)
{
    static const byte connMsgs[] = {
        MSGID_GLOBAL_REQUEST, MSGID_CHANNEL_OPEN, MSGID_CHANNEL_DATA,
        MSGID_CHANNEL_REQUEST, MSGIDLIMIT_CONN_MAX
    };
    int state;
    word32 i;
    byte keying;

    for (keying = 0; keying <= 1; keying++) {
        for (state = CONNECT_BEGIN;
                state < CONNECT_SERVER_USERAUTH_ACCEPT_DONE; state++) {
            for (i = 0; i < sizeof(connMsgs)/sizeof(*connMsgs); i++) {
                int allowed;

                ResetSession(ssh);
                ssh->isKeying = keying ? WOLFSSH_PEER_IS_KEYING : 0;
                ssh->connectState = (byte)state;

                allowed = wolfSSH_TestIsMessageAllowed(ssh, connMsgs[i],
                        WS_MSG_RECV);
                AssertFalse(allowed);
                AssertIntEQ(ssh->error, WS_MSGID_NOT_ALLOWED_E);
            }
        }
    }
}


/* RFC 4253 section 7.1: refused from a keying server, taken otherwise. */
static void TestClientPeerKeyingBlocksNonTransport(WOLFSSH* ssh)
{
    static const byte msgs[] = {
        MSGID_GLOBAL_REQUEST, MSGID_REQUEST_FAILURE, MSGID_CHANNEL_OPEN_CONF,
        MSGID_CHANNEL_DATA, MSGID_CHANNEL_REQUEST, MSGID_CHANNEL_SUCCESS
    };
    word32 i;

    for (i = 0; i < (word32)(sizeof(msgs) / sizeof(msgs[0])); i++) {
        ResetSession(ssh);
        ssh->connectState = CONNECT_SERVER_CHANNEL_REQUEST_DONE;

        ssh->isKeying = WOLFSSH_PEER_IS_KEYING;
        AssertFalse(wolfSSH_TestIsMessageAllowed(ssh, msgs[i], WS_MSG_RECV));
        AssertIntEQ(ssh->error, WS_MSGID_NOT_ALLOWED_E);

        ssh->error = 0;
        ssh->isKeying = WOLFSSH_SELF_IS_KEYING;
        AssertTrue(wolfSSH_TestIsMessageAllowed(ssh, msgs[i], WS_MSG_RECV));
        ssh->isKeying = 0;
        AssertTrue(wolfSSH_TestIsMessageAllowed(ssh, msgs[i], WS_MSG_RECV));
        AssertIntEQ(ssh->error, 0);
    }

    ResetSession(ssh);
}


/* Allow channel messages after user authentication completes. */
static void TestChannelAllowedAfterAuth(WOLFSSH* ssh)
{
    int allowed;

    ResetSession(ssh);
    ssh->connectState = CONNECT_SERVER_USERAUTH_ACCEPT_DONE;

    allowed = wolfSSH_TestIsMessageAllowed(ssh, MSGID_CHANNEL_OPEN,
            WS_MSG_RECV);
    AssertTrue(allowed);
}


/* Reject the key exchange messages that only the client sends. */
static void TestClientOnlyKexMsgsBlocked(WOLFSSH* ssh)
{
    int allowed;

    ResetSession(ssh);
    /* Our KEXINIT is out, the server's group has not arrived. */
    ssh->connectState = CONNECT_CLIENT_KEXINIT_SENT;
    ssh->isKeying = WOLFSSH_PEER_IS_KEYING;
    ssh->handshake = AllocHandshake(ssh);
    ssh->handshake->kexId = ID_DH_GEX_SHA256;
    /* The client expects no particular message yet, so the expectMsgId
     * check cannot catch these, the role check has to. */
    AssertIntEQ(ssh->handshake->expectMsgId, MSGID_NONE);

    allowed = wolfSSH_TestIsMessageAllowed(ssh, MSGID_KEXDH_INIT,
            WS_MSG_RECV);
    AssertFalse(allowed);
    AssertIntEQ(ssh->error, WS_MSGID_NOT_ALLOWED_E);

    ssh->error = 0;
    allowed = wolfSSH_TestIsMessageAllowed(ssh, MSGID_KEXDH_GEX_INIT,
            WS_MSG_RECV);
    AssertFalse(allowed);
    AssertIntEQ(ssh->error, WS_MSGID_NOT_ALLOWED_E);

    ssh->error = 0;
    allowed = wolfSSH_TestIsMessageAllowed(ssh, MSGID_KEXDH_GEX_REQUEST,
            WS_MSG_RECV);
    AssertFalse(allowed);
    AssertIntEQ(ssh->error, WS_MSGID_NOT_ALLOWED_E);

    /* 31 is the server's answer to a group request, so it stays allowed
     * where the client expects it. */
    ssh->error = 0;
    ssh->handshake->expectMsgId = MSGID_KEXDH_GEX_GROUP;
    allowed = wolfSSH_TestIsMessageAllowed(ssh, MSGID_KEXDH_GEX_GROUP,
            WS_MSG_RECV);
    AssertTrue(allowed);
    AssertIntEQ(ssh->handshake->expectMsgId, MSGID_NONE);
    AssertIntEQ(ssh->error, WS_SUCCESS);

    /* 33 sits between the two blocked ids and has to stay allowed. Assert
     * it where the client actually expects it, once it has sent its GEX
     * init. */
    ssh->error = 0;
    ssh->handshake->expectMsgId = MSGID_KEXDH_GEX_REPLY;
    allowed = wolfSSH_TestIsMessageAllowed(ssh, MSGID_KEXDH_GEX_REPLY,
            WS_MSG_RECV);
    AssertTrue(allowed);
    AssertIntEQ(ssh->handshake->expectMsgId, MSGID_NONE);
    AssertIntEQ(ssh->error, WS_SUCCESS);

    /* Same answer during a rekey on an established session. */
    ssh->error = 0;
    ssh->connectState = CONNECT_DONE;

    allowed = wolfSSH_TestIsMessageAllowed(ssh, MSGID_KEXDH_INIT,
            WS_MSG_RECV);
    AssertFalse(allowed);
    AssertIntEQ(ssh->error, WS_MSGID_NOT_ALLOWED_E);

    ssh->error = 0;
    allowed = wolfSSH_TestIsMessageAllowed(ssh, MSGID_KEXDH_GEX_INIT,
            WS_MSG_RECV);
    AssertFalse(allowed);
    AssertIntEQ(ssh->error, WS_MSGID_NOT_ALLOWED_E);

    ssh->error = 0;
    allowed = wolfSSH_TestIsMessageAllowed(ssh, MSGID_KEXDH_GEX_REQUEST,
            WS_MSG_RECV);
    AssertFalse(allowed);
    AssertIntEQ(ssh->error, WS_MSGID_NOT_ALLOWED_E);
}


/* A service accept is allowed only when no key exchange is in flight.
 * connectState does not see a rekey, so isKeying is checked too. */
static void TestClientServiceAcceptBlockedDuringKeying(WOLFSSH* ssh)
{
    int allowed;

    ResetSession(ssh);
    ssh->connectState = CONNECT_CLIENT_USERAUTH_REQUEST_SENT;

    allowed = wolfSSH_TestIsMessageAllowed(ssh, MSGID_SERVICE_ACCEPT,
            WS_MSG_RECV);
    AssertTrue(allowed);

    /* Same connectState, peer's rekey KEXINIT arrived first. */
    ssh->isKeying = WOLFSSH_PEER_IS_KEYING;

    allowed = wolfSSH_TestIsMessageAllowed(ssh, MSGID_SERVICE_ACCEPT,
            WS_MSG_RECV);
    AssertFalse(allowed);
    AssertIntEQ(ssh->error, WS_MSGID_NOT_ALLOWED_E);

    /* Allowed when only this side has started a rekey: RFC 4253 section 7.1
     * requires tolerating what the peer sent before it saw our KEXINIT. */
    ResetSession(ssh);
    ssh->connectState = CONNECT_CLIENT_USERAUTH_REQUEST_SENT;
    ssh->isKeying = WOLFSSH_SELF_IS_KEYING;

    allowed = wolfSSH_TestIsMessageAllowed(ssh, MSGID_SERVICE_ACCEPT,
            WS_MSG_RECV);
    AssertTrue(allowed);
}


/* Until the first userauth request goes out, no userauth message may
 * arrive, the banner included. */
static void TestClientUserauthReplyBeforeRequest(WOLFSSH* ssh)
{
    static const byte msgs[] = {
        MSGID_USERAUTH_FAILURE,
        MSGID_USERAUTH_SUCCESS,
        MSGID_USERAUTH_BANNER,
        MSGID_USERAUTH_PK_OK, /* also INFO_REQUEST and PW_CHRQ */
    };
    static const byte states[] = {
        CONNECT_KEYED,
        CONNECT_CLIENT_USERAUTH_REQUEST_SENT,
        CONNECT_SERVER_USERAUTH_REQUEST_DONE,
    };
    word32 i, j;
    int allowed;

    for (i = 0; i < sizeof(states)/sizeof(*states); i++) {
        for (j = 0; j < sizeof(msgs)/sizeof(*msgs); j++) {
            ResetSession(ssh);
            ssh->connectState = states[i];
            allowed = wolfSSH_TestIsMessageAllowed(ssh, msgs[j],
                    WS_MSG_RECV);
            AssertFalse(allowed);
            AssertIntEQ(ssh->error, WS_MSGID_NOT_ALLOWED_E);
        }
    }

    /* The service accept still answers the service request. */
    ResetSession(ssh);
    ssh->connectState = CONNECT_CLIENT_USERAUTH_REQUEST_SENT;
    allowed = wolfSSH_TestIsMessageAllowed(ssh, MSGID_SERVICE_ACCEPT,
            WS_MSG_RECV);
    AssertTrue(allowed);

    /* Once the first userauth request is out, all of them are allowed. */
    for (j = 0; j < sizeof(msgs)/sizeof(*msgs); j++) {
        ResetSession(ssh);
        ssh->connectState = CONNECT_CLIENT_USERAUTH_SENT;
        allowed = wolfSSH_TestIsMessageAllowed(ssh, msgs[j],
                WS_MSG_RECV);
        AssertTrue(allowed);
    }
}


/* A userauth reply to the service request draws a disconnect and leaves
 * serverState alone. */
static void TestClientUnsolicitedUserauthReplyRejected(byte msgId)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    MemIo io;
    byte pkt[32];
    byte out[256];
    word32 pktSz;

    pktSz = BuildPacket(msgId, pkt, sizeof(pkt));

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    AssertNotNull(ctx);
    wolfSSH_SetIORecv(ctx, MemRecv);
    wolfSSH_SetIOSend(ctx, MemSend);

    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);

    MemIoInit(&io, pkt, pktSz, out, sizeof(out));
    wolfSSH_SetIOReadCtx(ssh, &io);
    wolfSSH_SetIOWriteCtx(ssh, &io);

    ssh->connectState = CONNECT_CLIENT_USERAUTH_REQUEST_SENT;
    ssh->serverState = SERVER_KEXINIT_DONE;

    AssertIntEQ(wolfSSH_TestDoReceive(ssh), WS_FATAL_ERROR);
    AssertIntEQ(ssh->error, WS_MSGID_NOT_ALLOWED_E);
    AssertIntEQ(ssh->serverState, SERVER_KEXINIT_DONE);
    AssertTrue(io.outSz > 0);
    AssertIntEQ(ParseMsgId(io.out, io.outSz), MSGID_DISCONNECT);
    AssertTrue(ssh->disconnected);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}


/* Unused by a "none" request, which still needs a callback. */
static int NoneUserAuthCb(byte authType, WS_UserAuthData* authData,
        void* ctx)
{
    (void)authType;
    (void)authData;
    (void)ctx;
    return WOLFSSH_USERAUTH_INVALID_AUTHTYPE;
}

/* A banner bundled behind the service accept, as wolfSSH's server sends
 * it, is read after wolfSSH_connect() sends the first request. */
static void TestClientBannerBehindServiceAccept(void)
{
    ChannelOpenHarness harness;
    byte in[128];
    byte payload[64];
    word32 inSz;
    word32 payloadSz;

    payloadSz = AppendString(payload, sizeof(payload), 0, "ssh-userauth");
    inSz = WrapPacket(MSGID_SERVICE_ACCEPT, payload, payloadSz,
            in, sizeof(in));
    payloadSz = AppendString(payload, sizeof(payload), 0, "banner");
    payloadSz = AppendString(payload, sizeof(payload), payloadSz, "");
    inSz += WrapPacket(MSGID_USERAUTH_BANNER, payload, payloadSz,
            in + inSz, sizeof(in) - inSz);

    InitChannelOpenHarnessClient(&harness, in, inSz);
    wolfSSH_SetUserAuth(harness.ctx, NoneUserAuthCb);
    AssertIntEQ(wolfSSH_SetUsername(harness.ssh, "user"), WS_SUCCESS);
    harness.ssh->connectState = CONNECT_CLIENT_USERAUTH_REQUEST_SENT;
    harness.ssh->serverState = SERVER_KEXINIT_DONE;

    /* Both packets read, then WANT_READ for the auth answer. */
    AssertIntEQ(wolfSSH_connect(harness.ssh), WS_FATAL_ERROR);
    AssertIntEQ(wolfSSH_get_error(harness.ssh), WS_WANT_READ);
    AssertIntEQ(harness.io.inOff, inSz);
    AssertIntEQ(harness.ssh->connectState, CONNECT_CLIENT_USERAUTH_SENT);
    AssertIntEQ(harness.ssh->serverState, SERVER_USERAUTH_REQUEST_DONE);
    AssertFalse(harness.ssh->disconnected);
    /* Only the userauth request went out. */
    AssertTrue(harness.io.outSz > 0);
    AssertIntEQ(ParseMsgId(harness.io.out, harness.io.outSz),
            MSGID_USERAUTH_REQUEST);
    AssertIntEQ(NextPacketOffset(harness.io.out, harness.io.outSz),
            harness.io.outSz);

    FreeChannelOpenHarness(&harness);
}


/* The keyboard-interactive INFO_RESPONSE only ever goes to a server, so the
 * client refuses it in every state, the auth window included. */
static void TestClientInfoResponseNeverAllowed(WOLFSSH* ssh)
{
    static const byte states[] = {
        CONNECT_KEYED,
        CONNECT_CLIENT_USERAUTH_REQUEST_SENT,
        CONNECT_SERVER_USERAUTH_REQUEST_DONE,
        CONNECT_CLIENT_USERAUTH_SENT,
        CONNECT_SERVER_USERAUTH_ACCEPT_DONE,
    };
    word32 i;
    int allowed;

    for (i = 0; i < sizeof(states)/sizeof(*states); i++) {
        ResetSession(ssh);
        ssh->connectState = states[i];
        allowed = wolfSSH_TestIsMessageAllowed(ssh,
                MSGID_USERAUTH_INFO_RESPONSE, WS_MSG_RECV);
        AssertFalse(allowed);
        AssertIntEQ(ssh->error, WS_MSGID_NOT_ALLOWED_E);
    }
}


#ifdef WOLFSSH_KEYBOARD_INTERACTIVE
/* The auth types the client callback was asked for, ORed. */
static byte clientAuthCbTypes;

/* Answers a password and every keyboard prompt with "secret"; declines a
 * key. */
static int ClientKbUserAuthCb(byte authType, WS_UserAuthData* authData,
        void* ctx)
{
    static byte secret[] = "secret";
    static byte* responses[2];
    static word32 responseLengths[2];
    word32 i;

    (void)ctx;
    clientAuthCbTypes |= authType;

    if (authType == WOLFSSH_USERAUTH_PASSWORD) {
        authData->sf.password.password = secret;
        authData->sf.password.passwordSz = (word32)sizeof(secret) - 1;
        return WOLFSSH_USERAUTH_SUCCESS;
    }
    if (authType == WOLFSSH_USERAUTH_KEYBOARD) {
        if (authData->sf.keyboard.promptCount > 2)
            return WOLFSSH_USERAUTH_FAILURE;
        for (i = 0; i < authData->sf.keyboard.promptCount; i++) {
            responses[i] = secret;
            responseLengths[i] = (word32)sizeof(secret) - 1;
        }
        authData->sf.keyboard.responseCount =
            authData->sf.keyboard.promptCount;
        authData->sf.keyboard.responses = responses;
        authData->sf.keyboard.responseLengths = responseLengths;
        return WOLFSSH_USERAUTH_SUCCESS;
    }
    return WOLFSSH_USERAUTH_INVALID_AUTHTYPE;
}

/* Builds a plaintext SSH_MSG_USERAUTH_INFO_REQUEST with promptCount
 * hidden "Password: " prompts. */
static word32 BuildUserAuthInfoRequest(word32 promptCount,
        byte* out, word32 outSz)
{
    byte payload[128];
    word32 idx = 0;
    word32 i;

    idx = AppendString(payload, sizeof(payload), idx, "name");
    idx = AppendString(payload, sizeof(payload), idx, "instruction");
    idx = AppendString(payload, sizeof(payload), idx, ""); /* language */
    idx = AppendUint32(payload, sizeof(payload), idx, promptCount);
    for (i = 0; i < promptCount; i++) {
        idx = AppendString(payload, sizeof(payload), idx, "Password: ");
        idx = AppendByte(payload, sizeof(payload), idx, 0); /* no echo */
    }

    return WrapPacket(MSGID_USERAUTH_INFO_REQUEST, payload, idx, out, outSz);
}

/* A client past its first userauth request with no keyboard-interactive
 * exchange open. */
static void InitClientUserAuthHarness(ChannelOpenHarness* harness,
        byte* in, word32 inSz)
{
    InitChannelOpenHarnessClient(harness, in, inSz);
    wolfSSH_SetUserAuth(harness->ctx, ClientKbUserAuthCb);
    AssertIntEQ(wolfSSH_SetUsername(harness->ssh, "user"), WS_SUCCESS);
    harness->ssh->connectState = CONNECT_CLIENT_USERAUTH_SENT;
    harness->ssh->serverState = SERVER_USERAUTH_REQUEST_DONE;
    clientAuthCbTypes = 0;
}

/* A server that opened a keyboard-interactive exchange then sends the
 * client an INFO_RESPONSE of its own. The filter refuses the client-only
 * message, and the handler refuses it on its own too, so the callback is
 * never handed a peer's responses to check. */
static void TestClientInfoResponseRejected(void)
{
    ChannelOpenHarness harness;
    byte payload[32];
    byte in[64];
    word32 payloadSz;
    word32 inSz;
    word32 idx = 0;

    payloadSz = AppendUint32(payload, sizeof(payload), 0, 1);
    payloadSz = AppendString(payload, sizeof(payload), payloadSz, "secret");
    inSz = WrapPacket(MSGID_USERAUTH_INFO_RESPONSE, payload, payloadSz,
            in, sizeof(in));

    InitClientUserAuthHarness(&harness, in, inSz);
    /* As left by the legitimate INFO_REQUEST before it. */
    harness.ssh->kbRequestSent = 1;
    harness.ssh->authId = ID_USERAUTH_KEYBOARD;
    harness.ssh->kbAuth.promptCount = 1;

    AssertIntEQ(DoReceive(harness.ssh), WS_FATAL_ERROR);
    AssertIntEQ(harness.ssh->error, WS_MSGID_NOT_ALLOWED_E);
    AssertIntEQ(clientAuthCbTypes, 0);
    AssertIntEQ(harness.ssh->clientState, CLIENT_BEGIN);
    AssertTrue(harness.io.outSz > 0);
    AssertIntEQ(ParseMsgId(harness.io.out, harness.io.outSz),
            MSGID_DISCONNECT);
    AssertTrue(harness.ssh->disconnected);

    /* The handler on its own, as if the filter had let it through. */
    harness.ssh->disconnected = 0;
    AssertIntEQ(wolfSSH_TestDoUserAuthInfoResponse(harness.ssh,
                payload, payloadSz, &idx), WS_FATAL_ERROR);
    AssertIntEQ(clientAuthCbTypes, 0);
    AssertIntEQ(harness.ssh->clientState, CLIENT_BEGIN);

    FreeChannelOpenHarness(&harness);
}

/* An INFO_REQUEST the client never asked for, here after its first request
 * went out for another method, draws a disconnect and never reaches the
 * callback. */
static void TestClientUnsolicitedInfoRequestRefused(void)
{
    ChannelOpenHarness harness;
    byte in[128];
    word32 inSz;

    inSz = BuildUserAuthInfoRequest(1, in, sizeof(in));
    InitClientUserAuthHarness(&harness, in, inSz);

    AssertIntEQ(DoReceive(harness.ssh), WS_FATAL_ERROR);
    AssertIntEQ(harness.ssh->error, WS_INVALID_STATE_E);
    AssertIntEQ(clientAuthCbTypes, 0);
    AssertTrue(harness.ssh->authId != ID_USERAUTH_KEYBOARD);
    AssertTrue(harness.ssh->disconnected);
    /* The disconnect is all that went out; no INFO_RESPONSE. */
    AssertTrue(harness.io.outSz > 0);
    AssertIntEQ(ParseMsgId(harness.io.out, harness.io.outSz),
            MSGID_DISCONNECT);
    AssertIntEQ(NextPacketOffset(harness.io.out, harness.io.outSz),
            harness.io.outSz);

    FreeChannelOpenHarness(&harness);
}

/* The exchange the client opens is answered round after round until the
 * server's verdict closes it. After the client moves on to password, a
 * prompt is unsolicited again. */
static void TestClientSolicitedInfoRequestAnswered(void)
{
    ChannelOpenHarness harness;
    byte inReq[128];
    byte inFail[64];
    byte payload[32];
    word32 inReqSz;
    word32 inFailSz;
    word32 payloadSz;

    inReqSz = BuildUserAuthInfoRequest(1, inReq, sizeof(inReq));
    payloadSz = AppendString(payload, sizeof(payload), 0, "password");
    payloadSz = AppendByte(payload, sizeof(payload), payloadSz, 0);
    inFailSz = WrapPacket(MSGID_USERAUTH_FAILURE, payload, payloadSz,
            inFail, sizeof(inFail));

    InitClientUserAuthHarness(&harness, inReq, inReqSz);

    /* The client asks for keyboard-interactive. */
    AssertIntEQ(SendUserAuthRequest(harness.ssh, WOLFSSH_USERAUTH_KEYBOARD,
                0), WS_SUCCESS);
    AssertTrue(harness.io.outSz > 0);
    AssertIntEQ(ParseMsgId(harness.io.out, harness.io.outSz),
            MSGID_USERAUTH_REQUEST);
    AssertIntEQ(clientAuthCbTypes, 0);

    /* Two rounds of prompts, each answered. */
    RepointHarnessInput(&harness, inReq, inReqSz);
    AssertIntEQ(DoReceive(harness.ssh), WS_SUCCESS);
    AssertIntEQ(clientAuthCbTypes, WOLFSSH_USERAUTH_KEYBOARD);
    AssertIntEQ(ParseMsgId(harness.io.out, harness.io.outSz),
            MSGID_USERAUTH_INFO_RESPONSE);

    clientAuthCbTypes = 0;
    RepointHarnessInput(&harness, inReq, inReqSz);
    AssertIntEQ(DoReceive(harness.ssh), WS_SUCCESS);
    AssertIntEQ(clientAuthCbTypes, WOLFSSH_USERAUTH_KEYBOARD);
    AssertIntEQ(ParseMsgId(harness.io.out, harness.io.outSz),
            MSGID_USERAUTH_INFO_RESPONSE);

    /* The server's failure names password only; the client moves to it. */
    clientAuthCbTypes = 0;
    RepointHarnessInput(&harness, inFail, inFailSz);
    AssertIntEQ(DoReceive(harness.ssh), WS_SUCCESS);
    AssertIntEQ(clientAuthCbTypes, WOLFSSH_USERAUTH_PASSWORD);
    AssertIntEQ(ParseMsgId(harness.io.out, harness.io.outSz),
            MSGID_USERAUTH_REQUEST);

    /* A prompt now is one the client didn't ask for. */
    clientAuthCbTypes = 0;
    RepointHarnessInput(&harness, inReq, inReqSz);
    AssertIntEQ(DoReceive(harness.ssh), WS_FATAL_ERROR);
    AssertIntEQ(harness.ssh->error, WS_INVALID_STATE_E);
    AssertIntEQ(clientAuthCbTypes, 0);
    AssertIntEQ(ParseMsgId(harness.io.out, harness.io.outSz),
            MSGID_DISCONNECT);

    FreeChannelOpenHarness(&harness);
}

/* The server's SUCCESS closes the exchange as well; a prompt after it is
 * unsolicited. */
static void TestClientInfoRequestAfterSuccessRefused(void)
{
    ChannelOpenHarness harness;
    byte inReq[128];
    byte inOk[32];
    word32 inReqSz;
    word32 inOkSz;

    inReqSz = BuildUserAuthInfoRequest(1, inReq, sizeof(inReq));
    inOkSz = BuildPacket(MSGID_USERAUTH_SUCCESS, inOk, sizeof(inOk));

    InitClientUserAuthHarness(&harness, inReq, inReqSz);
    AssertIntEQ(SendUserAuthRequest(harness.ssh, WOLFSSH_USERAUTH_KEYBOARD,
                0), WS_SUCCESS);

    RepointHarnessInput(&harness, inReq, inReqSz);
    AssertIntEQ(DoReceive(harness.ssh), WS_SUCCESS);
    AssertIntEQ(clientAuthCbTypes, WOLFSSH_USERAUTH_KEYBOARD);

    RepointHarnessInput(&harness, inOk, inOkSz);
    AssertIntEQ(DoReceive(harness.ssh), WS_SUCCESS);
    AssertIntEQ(harness.ssh->serverState, SERVER_USERAUTH_ACCEPT_DONE);

    clientAuthCbTypes = 0;
    RepointHarnessInput(&harness, inReq, inReqSz);
    AssertIntEQ(DoReceive(harness.ssh), WS_FATAL_ERROR);
    AssertIntEQ(harness.ssh->error, WS_INVALID_STATE_E);
    AssertIntEQ(clientAuthCbTypes, 0);
    AssertIntEQ(ParseMsgId(harness.io.out, harness.io.outSz),
            MSGID_DISCONNECT);

    FreeChannelOpenHarness(&harness);
}

/* A keyboard-interactive request the socket wouldn't take yet is still
 * the client's own; the prompt it draws is answered and both packets go
 * out together. */
static void TestClientInfoRequestAfterBlockedRequestAnswered(void)
{
    ChannelOpenHarness harness;
    byte inReq[128];
    word32 inReqSz;
    word32 next;

    inReqSz = BuildUserAuthInfoRequest(1, inReq, sizeof(inReq));
    InitClientUserAuthHarness(&harness, inReq, inReqSz);

    harness.io.blockNext = 1;
    AssertIntEQ(SendUserAuthRequest(harness.ssh, WOLFSSH_USERAUTH_KEYBOARD,
                0), WS_WANT_WRITE);
    AssertIntEQ(harness.io.outSz, 0);

    AssertIntEQ(DoReceive(harness.ssh), WS_SUCCESS);
    AssertIntEQ(clientAuthCbTypes, WOLFSSH_USERAUTH_KEYBOARD);
    AssertTrue(harness.io.outSz > 0);
    AssertIntEQ(ParseMsgId(harness.io.out, harness.io.outSz),
            MSGID_USERAUTH_REQUEST);
    next = NextPacketOffset(harness.io.out, harness.io.outSz);
    AssertTrue(next < harness.io.outSz);
    AssertIntEQ(ParseMsgId(harness.io.out + next, harness.io.outSz - next),
            MSGID_USERAUTH_INFO_RESPONSE);

    FreeChannelOpenHarness(&harness);
}

static int KbMemoryErrorHighwaterCb(byte side, void* ctx)
{
    WOLFSSH_UNUSED(side);
    WOLFSSH_UNUSED(ctx);

    /* What a rekey that cannot allocate its handshake state returns. */
    return WS_MEMORY_E;
}

/* A highwater check that fails after the request's last byte is out does
 * not make the server's prompt unsolicited. */
static void TestClientInfoRequestAfterHighwaterErrorAnswered(void)
{
    ChannelOpenHarness harness;
    byte inReq[128];
    word32 inReqSz;

    inReqSz = BuildUserAuthInfoRequest(1, inReq, sizeof(inReq));
    InitClientUserAuthHarness(&harness, inReq, inReqSz);

    wolfSSH_SetHighwaterCb(harness.ctx, 1, KbMemoryErrorHighwaterCb);
    /* Cross the mark on the request's own send. */
    harness.ssh->highwaterMark = 1;
    harness.ssh->txCount = 1;

    AssertIntEQ(SendUserAuthRequest(harness.ssh, WOLFSSH_USERAUTH_KEYBOARD,
                0), WS_MEMORY_E);
    AssertTrue(harness.io.outSz > 0);
    AssertIntEQ(ParseMsgId(harness.io.out, harness.io.outSz),
            MSGID_USERAUTH_REQUEST);

    RepointHarnessInput(&harness, inReq, inReqSz);
    AssertIntEQ(DoReceive(harness.ssh), WS_SUCCESS);
    AssertIntEQ(clientAuthCbTypes, WOLFSSH_USERAUTH_KEYBOARD);
    AssertIntEQ(ParseMsgId(harness.io.out, harness.io.outSz),
            MSGID_USERAUTH_INFO_RESPONSE);

    FreeChannelOpenHarness(&harness);
}
#endif /* WOLFSSH_KEYBOARD_INTERACTIVE */


/* The secret length the padding callback answers with. */
static word32 padSecretSz;

/* Answers a password, or a single keyboard prompt, with padSecretSz bytes. */
static int PadSecretUserAuthCb(byte authType, WS_UserAuthData* authData,
        void* ctx)
{
    static byte secret[64];
#ifdef WOLFSSH_KEYBOARD_INTERACTIVE
    static byte* responses[1];
    static word32 responseLengths[1];
#endif

    (void)ctx;
    WMEMSET(secret, 'p', sizeof(secret));
    if (padSecretSz > sizeof(secret))
        return WOLFSSH_USERAUTH_FAILURE;

    if (authType == WOLFSSH_USERAUTH_PASSWORD) {
        authData->sf.password.password = secret;
        authData->sf.password.passwordSz = padSecretSz;
        return WOLFSSH_USERAUTH_SUCCESS;
    }
#ifdef WOLFSSH_KEYBOARD_INTERACTIVE
    if (authType == WOLFSSH_USERAUTH_KEYBOARD &&
            authData->sf.keyboard.promptCount == 1) {
        responses[0] = secret;
        responseLengths[0] = padSecretSz;
        authData->sf.keyboard.responseCount = 1;
        authData->sf.keyboard.responses = responses;
        authData->sf.keyboard.responseLengths = responseLengths;
        return WOLFSSH_USERAUTH_SUCCESS;
    }
#endif
    return WOLFSSH_USERAUTH_INVALID_AUTHTYPE;
}

/* Transports the padding test sends a secret over. */
enum {
    PAD_XPORT_NONE = 0,     /* null cipher, no MAC: a fresh session */
    PAD_XPORT_CTR,          /* aes256-ctr with hmac-sha2-256 */
    PAD_XPORT_GCM,          /* aes256-gcm, AEAD: length field in clear */
    PAD_XPORT_CHACHA        /* chacha20-poly1305, AEAD, 8-byte block */
};

#if !defined(WOLFSSH_NO_AES_CTR) && !defined(WOLFSSH_NO_HMAC_SHA2_256)
    #define PAD_TEST_CTR
#endif
#if !defined(WOLFSSH_NO_AES_GCM) && !defined(WOLFSSH_NO_AEAD)
    #define PAD_TEST_GCM
#endif
#ifndef WOLFSSH_NO_CHACHA20_POLY1305
    #define PAD_TEST_CHACHA
#endif
#if defined(PAD_TEST_CTR) || defined(PAD_TEST_GCM) || defined(PAD_TEST_CHACHA)
    #define PAD_TEST_KEYED
#endif

#if defined(PAD_TEST_CTR) || defined(PAD_TEST_GCM)
static const byte padTestKey[AES_256_KEY_SIZE] = {
    0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A,
    0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A,
    0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A,
    0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A
};
static const byte padTestIv[AES_BLOCK_SIZE] = {
    0x31, 0x31, 0x31, 0x31, 0x31, 0x31, 0x31, 0x31,
    0x31, 0x31, 0x31, 0x31, 0x31, 0x31, 0x31, 0x31
};
#ifdef PAD_TEST_CTR
static const byte padTestMacKey[WC_SHA256_DIGEST_SIZE] = {
    0x4B, 0x4B, 0x4B, 0x4B, 0x4B, 0x4B, 0x4B, 0x4B,
    0x4B, 0x4B, 0x4B, 0x4B, 0x4B, 0x4B, 0x4B, 0x4B,
    0x4B, 0x4B, 0x4B, 0x4B, 0x4B, 0x4B, 0x4B, 0x4B,
    0x4B, 0x4B, 0x4B, 0x4B, 0x4B, 0x4B, 0x4B, 0x4B
};
#endif
#endif /* PAD_TEST_CTR || PAD_TEST_GCM */

#ifdef PAD_TEST_KEYED
#ifdef PAD_TEST_CHACHA
/* The main key, then the header key. */
static const byte padTestChachaKey[CHACHA_POLY_KEY_SZ] = {
    0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A,
    0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A,
    0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A,
    0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A,
    0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5,
    0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5,
    0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5,
    0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5
};
#endif

/* Sets the session's outbound direction as key exchange would leave it. */
static void SetPadTestTransport(WOLFSSH* ssh, int xport)
{
    ssh->encryptCipher.isInit = 1;
#ifdef PAD_TEST_CHACHA
    if (xport == PAD_XPORT_CHACHA) {
        ssh->encryptCipher.cipherType = ID_CHACHA20_POLY1305_OPENSSH;
        AssertIntEQ(wc_Chacha_SetKey(&ssh->encryptCipher.cipher.chacha.main,
                    padTestChachaKey, CHACHA_MAX_KEY_SZ), 0);
        AssertIntEQ(wc_Chacha_SetKey(&ssh->encryptCipher.cipher.chacha.hdr,
                    padTestChachaKey + CHACHA_MAX_KEY_SZ,
                    CHACHA_MAX_KEY_SZ), 0);
        ssh->blockSz = MIN_BLOCK_SZ;
        ssh->encryptId = ID_CHACHA20_POLY1305_OPENSSH;
        ssh->aeadMode = 1;
        ssh->macId = ID_NONE;
        ssh->macSz = POLY1305_DIGEST_SIZE;
        return;
    }
#endif
    AssertIntEQ(wc_AesInit(&ssh->encryptCipher.cipher.aes, ssh->ctx->heap,
                INVALID_DEVID), 0);
    ssh->blockSz = AES_BLOCK_SIZE;
#ifdef PAD_TEST_CTR
    if (xport == PAD_XPORT_CTR) {
        ssh->encryptCipher.cipherType = ID_AES256_CTR;
        AssertIntEQ(wc_AesSetKey(&ssh->encryptCipher.cipher.aes, padTestKey,
                    sizeof(padTestKey), padTestIv, AES_ENCRYPTION), 0);
        ssh->encryptId = ID_AES256_CTR;
        ssh->aeadMode = 0;
        ssh->macId = ID_HMAC_SHA2_256;
        ssh->macSz = WC_SHA256_DIGEST_SIZE;
        WMEMCPY(ssh->keys.macKey, padTestMacKey, sizeof(padTestMacKey));
        ssh->keys.macKeySz = sizeof(padTestMacKey);
    }
#endif
#ifdef PAD_TEST_GCM
    if (xport == PAD_XPORT_GCM) {
        ssh->encryptCipher.cipherType = ID_AES256_GCM;
        AssertIntEQ(wc_AesGcmSetKey(&ssh->encryptCipher.cipher.aes, padTestKey,
                    sizeof(padTestKey)), 0);
        ssh->encryptId = ID_AES256_GCM;
        ssh->aeadMode = 1;
        ssh->macId = ID_NONE;
        ssh->macSz = AES_BLOCK_SIZE;
        WMEMCPY(ssh->keys.iv, padTestIv, AEAD_NONCE_SZ);
        ssh->keys.ivSz = AEAD_NONCE_SZ;
    }
#endif
}

/* Decrypts and authenticates the one packet in out, sent with sequence
 * number seq, into plain. Returns the size of the span the sender aligns to
 * the cipher block: the whole packet without its MAC, or for AEAD without
 * the clear length field either. */
static word32 OpenPadTestPacket(int xport, word32 seq, const byte* out,
        word32 outSz, byte* plain, word32 plainSz)
{
    word32 packetLen = 0;
    word32 alignSz = 0;
    Aes aes;

    AssertIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);
#ifdef PAD_TEST_CTR
    if (xport == PAD_XPORT_CTR) {
        Hmac hmac;
        byte flatSeq[UINT32_SZ];
        byte mac[WC_SHA256_DIGEST_SIZE];

        AssertTrue(outSz > WC_SHA256_DIGEST_SIZE);
        alignSz = outSz - WC_SHA256_DIGEST_SIZE;
        AssertTrue(alignSz <= plainSz);
        AssertIntEQ(wc_AesSetKey(&aes, padTestKey, sizeof(padTestKey),
                    padTestIv, AES_ENCRYPTION), 0);
        AssertIntEQ(wc_AesCtrEncrypt(&aes, plain, out, alignSz), 0);
        packetLen = ReadUint32(plain);
        AssertIntEQ(UINT32_SZ + packetLen, alignSz);

        flatSeq[0] = (byte)(seq >> 24);
        flatSeq[1] = (byte)(seq >> 16);
        flatSeq[2] = (byte)(seq >> 8);
        flatSeq[3] = (byte)seq;
        AssertIntEQ(wc_HmacInit(&hmac, NULL, INVALID_DEVID), 0);
        AssertIntEQ(wc_HmacSetKey(&hmac, WC_SHA256, padTestMacKey,
                    sizeof(padTestMacKey)), 0);
        AssertIntEQ(wc_HmacUpdate(&hmac, flatSeq, sizeof(flatSeq)), 0);
        AssertIntEQ(wc_HmacUpdate(&hmac, plain, alignSz), 0);
        AssertIntEQ(wc_HmacFinal(&hmac, mac), 0);
        wc_HmacFree(&hmac);
        AssertIntEQ(WMEMCMP(mac, out + alignSz, sizeof(mac)), 0);
    }
#endif
#ifdef PAD_TEST_GCM
    if (xport == PAD_XPORT_GCM) {
        byte iv[AEAD_NONCE_SZ];

        (void)seq;
        packetLen = ReadUint32(out);
        AssertIntEQ(UINT32_SZ + packetLen + AES_BLOCK_SIZE, outSz);
        AssertTrue(UINT32_SZ + packetLen <= plainSz);
        alignSz = packetLen;
        /* The first packet under these keys uses the initial nonce. */
        WMEMCPY(iv, padTestIv, sizeof(iv));
        WMEMCPY(plain, out, UINT32_SZ);
        AssertIntEQ(wc_AesGcmSetKey(&aes, padTestKey, sizeof(padTestKey)), 0);
        AssertIntEQ(wc_AesGcmDecrypt(&aes, plain + UINT32_SZ,
                    out + UINT32_SZ, packetLen, iv, sizeof(iv),
                    out + UINT32_SZ + packetLen, AES_BLOCK_SIZE,
                    out, UINT32_SZ), 0);
    }
#endif
#ifdef PAD_TEST_CHACHA
    if (xport == PAD_XPORT_CHACHA) {
        /* Opened with wolfCrypt directly, per PROTOCOL.chacha20poly1305. */
        ChaCha mainCtx, hdrCtx;
        Poly1305 poly;
        byte nonce[CHACHA_IV_BYTES];
        byte polyKey[CHACHA_CHUNK_BYTES];
        byte tag[POLY1305_DIGEST_SIZE];

        AssertTrue(outSz > UINT32_SZ + POLY1305_DIGEST_SIZE);
        WMEMSET(nonce, 0, sizeof(nonce));
        nonce[8] = (byte)(seq >> 24);
        nonce[9] = (byte)(seq >> 16);
        nonce[10] = (byte)(seq >> 8);
        nonce[11] = (byte)seq;
        AssertIntEQ(wc_Chacha_SetKey(&mainCtx, padTestChachaKey,
                    CHACHA_MAX_KEY_SZ), 0);
        AssertIntEQ(wc_Chacha_SetKey(&hdrCtx,
                    padTestChachaKey + CHACHA_MAX_KEY_SZ,
                    CHACHA_MAX_KEY_SZ), 0);

        AssertIntEQ(wc_Chacha_SetIV(&hdrCtx, nonce, 0), 0);
        AssertIntEQ(wc_Chacha_Process(&hdrCtx, plain, out, UINT32_SZ), 0);
        packetLen = ReadUint32(plain);
        AssertIntEQ(UINT32_SZ + packetLen + POLY1305_DIGEST_SIZE, outSz);
        AssertTrue(UINT32_SZ + packetLen <= plainSz);
        alignSz = packetLen;

        WMEMSET(polyKey, 0, sizeof(polyKey));
        AssertIntEQ(wc_Chacha_SetIV(&mainCtx, nonce, 0), 0);
        AssertIntEQ(wc_Chacha_Process(&mainCtx, polyKey, polyKey,
                    sizeof(polyKey)), 0);
        AssertIntEQ(wc_Poly1305SetKey(&poly, polyKey, CHACHA_MAX_KEY_SZ), 0);
        AssertIntEQ(wc_Poly1305Update(&poly, out, UINT32_SZ + packetLen), 0);
        AssertIntEQ(wc_Poly1305Final(&poly, tag), 0);
        AssertIntEQ(WMEMCMP(tag, out + UINT32_SZ + packetLen, sizeof(tag)),
                0);

        AssertIntEQ(wc_Chacha_SetIV(&mainCtx, nonce, 1), 0);
        AssertIntEQ(wc_Chacha_Process(&mainCtx, plain + UINT32_SZ,
                    out + UINT32_SZ, packetLen), 0);
    }
#endif
    wc_AesFree(&aes);
    (void)packetLen;
    return alignSz;
}
#endif /* PAD_TEST_KEYED */

/* Sends the client's password request, or its keyboard INFO_RESPONSE, with a
 * secret of secretSz bytes over the transport xport. With held, the packet is
 * held during our rekey and released as NEWKEYS releases it. Checks the
 * packet opens to the secret, with padding in bounds, and returns the size of
 * the span the sender aligns: the packet less its MAC, and for AEAD less its
 * length field too. */
static word32 SecretPacketSz(int xport, int keyboard, word32 secretSz,
        int held)
{
    ChannelOpenHarness harness;
    byte plain[512];
    word32 sz, seq, packetLen, payloadEnd, i;
    byte padLen;

    InitChannelOpenHarnessClient(&harness, NULL, 0);
    wolfSSH_SetUserAuth(harness.ctx, PadSecretUserAuthCb);
    AssertIntEQ(wolfSSH_SetUsername(harness.ssh, "user"), WS_SUCCESS);
    padSecretSz = secretSz;
#ifdef PAD_TEST_KEYED
    if (xport != PAD_XPORT_NONE)
        SetPadTestTransport(harness.ssh, xport);
#endif
    seq = harness.ssh->seq;
    if (held)
        harness.ssh->isKeying |= WOLFSSH_SELF_IS_KEYING;

    if (!keyboard) {
        AssertIntEQ(SendUserAuthRequest(harness.ssh,
                    WOLFSSH_USERAUTH_PASSWORD, 0), WS_SUCCESS);
    }
#ifdef WOLFSSH_KEYBOARD_INTERACTIVE
    else {
        void* heap = harness.ctx->heap;
        byte** prompts;

        /* As DoUserAuthInfoRequest() leaves one hidden prompt. */
        prompts = (byte**)WMALLOC(sizeof(byte*), heap, DYNTYPE_STRING);
        AssertNotNull(prompts);
        prompts[0] = (byte*)WMALLOC(sizeof("Password: "), heap,
                DYNTYPE_STRING);
        AssertNotNull(prompts[0]);
        WMEMCPY(prompts[0], "Password: ", sizeof("Password: "));
        harness.ssh->kbAuth.promptEcho = (byte*)WMALLOC(1, heap,
                DYNTYPE_STRING);
        AssertNotNull(harness.ssh->kbAuth.promptEcho);
        harness.ssh->kbAuth.promptEcho[0] = 0;
        harness.ssh->kbAuth.prompts = prompts;
        harness.ssh->kbAuth.promptCount = 1;

        AssertIntEQ(SendUserAuthKeyboardResponse(harness.ssh), WS_SUCCESS);
    }
#endif

    if (held) {
        AssertIntEQ(harness.io.outSz, 0);
        AssertTrue(harness.ssh->keyingHold.length > 0);
        harness.ssh->isKeying &= ~WOLFSSH_SELF_IS_KEYING;
        AssertIntEQ(wolfSSH_TestReleaseHeldPackets(harness.ssh), WS_SUCCESS);
        AssertIntEQ(wolfSSH_SendPacket(harness.ssh), WS_SUCCESS);
        AssertIntEQ(harness.ssh->keyingHold.length, 0);
    }

    if (xport == PAD_XPORT_NONE) {
        /* One packet, no MAC. */
        AssertIntEQ(NextPacketOffset(harness.io.out, harness.io.outSz),
                harness.io.outSz);
        AssertTrue(harness.io.outSz <= sizeof(plain));
        WMEMCPY(plain, harness.io.out, harness.io.outSz);
        sz = harness.io.outSz;
    }
    else {
#ifdef PAD_TEST_KEYED
        sz = OpenPadTestPacket(xport, seq, harness.io.out, harness.io.outSz,
                plain, (word32)sizeof(plain));
#else
        sz = 0;
        AssertTrue(0);
#endif
    }
    (void)seq;

    /* The secret is the payload's last string, right before the padding. */
    packetLen = ReadUint32(plain);
    padLen = plain[UINT32_SZ];
    AssertTrue(padLen >= MIN_PAD_LENGTH);
    AssertTrue(padLen < MIN_PAD_LENGTH + AES_BLOCK_SIZE + 64);
    AssertTrue(packetLen > (word32)PAD_LENGTH_SZ + padLen + UINT32_SZ
            + secretSz);
    AssertIntEQ(plain[UINT32_SZ + PAD_LENGTH_SZ], keyboard ?
            MSGID_USERAUTH_INFO_RESPONSE : MSGID_USERAUTH_REQUEST);
    payloadEnd = UINT32_SZ + packetLen - padLen;
    AssertIntEQ(ReadUint32(plain + payloadEnd - secretSz - UINT32_SZ),
            secretSz);
    for (i = payloadEnd - secretSz; i < payloadEnd; i++)
        AssertIntEQ(plain[i], 'p');

    FreeChannelOpenHarness(&harness);
    return sz;
}

/* The client pads a password request and a keyboard INFO_RESPONSE up to a
 * 64-byte multiple, as OpenSSH does, so secrets of nearby lengths send
 * packets of the same size. Under AEAD the clear length field is outside
 * the alignment, so the bucket covers the rest of the packet. A packet held
 * during our rekey keeps its padding when released. */
static void TestClientUserAuthSecretPadding(void)
{
    int keyboard, xport;
    word32 secretSz;

    for (xport = PAD_XPORT_NONE; xport <= PAD_XPORT_CHACHA; xport++) {
#ifndef PAD_TEST_CTR
        if (xport == PAD_XPORT_CTR)
            continue;
#endif
#ifndef PAD_TEST_GCM
        if (xport == PAD_XPORT_GCM)
            continue;
#endif
#ifndef PAD_TEST_CHACHA
        if (xport == PAD_XPORT_CHACHA)
            continue;
#endif
        for (keyboard = 0; keyboard < 2; keyboard++) {
#ifndef WOLFSSH_KEYBOARD_INTERACTIVE
            if (keyboard)
                break;
#endif
            for (secretSz = 1; secretSz <= 64; secretSz++) {
                word32 sz = SecretPacketSz(xport, keyboard, secretSz, 0);

                AssertIntEQ(sz % 64, 0);
                AssertIntEQ(SecretPacketSz(xport, keyboard, secretSz, 1),
                        sz);
            }
            /* One and eight bytes land in different cipher blocks but the
             * same bucket. */
            AssertIntEQ(SecretPacketSz(xport, keyboard, 1, 0),
                    SecretPacketSz(xport, keyboard, 8, 0));
        }
    }
}

#if defined(WOLFSSH_KEYBOARD_INTERACTIVE) && defined(PAD_TEST_CHACHA)
/* The keyboard-interactive request ends in an empty language tag and
 * submethods. Under chacha20-poly1305's 8-byte block, the padding reserve
 * no longer hides them if they go uncounted, so the request must frame for
 * every username length across a block. */
static void TestClientKbRequestSizing(void)
{
    static const char name[] = "abcdefghijklmnopqrstuvwx";
    ChannelOpenHarness harness;
    byte plain[256];
    word32 nameSz, packetLen, payloadEnd;
    byte padLen;

    for (nameSz = 1; nameSz < sizeof(name); nameSz++) {
        char user[sizeof(name)];

        WMEMCPY(user, name, nameSz);
        user[nameSz] = 0;
        InitChannelOpenHarnessClient(&harness, NULL, 0);
        AssertIntEQ(wolfSSH_SetUsername(harness.ssh, user), WS_SUCCESS);
        SetPadTestTransport(harness.ssh, PAD_XPORT_CHACHA);

        AssertIntEQ(SendUserAuthRequest(harness.ssh,
                    WOLFSSH_USERAUTH_KEYBOARD, 0), WS_SUCCESS);
        OpenPadTestPacket(PAD_XPORT_CHACHA, harness.ssh->seq - 1,
                harness.io.out, harness.io.outSz, plain,
                (word32)sizeof(plain));

        packetLen = ReadUint32(plain);
        padLen = plain[UINT32_SZ];
        AssertIntEQ(plain[UINT32_SZ + PAD_LENGTH_SZ],
                MSGID_USERAUTH_REQUEST);
        payloadEnd = UINT32_SZ + packetLen - padLen;
        AssertIntEQ(ReadUint32(plain + UINT32_SZ + PAD_LENGTH_SZ + MSG_ID_SZ),
                nameSz);
        /* language tag and submethods, both empty */
        AssertIntEQ(ReadUint32(plain + payloadEnd - LENGTH_SZ * 2), 0);
        AssertIntEQ(ReadUint32(plain + payloadEnd - LENGTH_SZ), 0);

        FreeChannelOpenHarness(&harness);
    }
}
#endif


/* Drive the whole receive path with a CHANNEL_OPEN sent from a pre-auth
 * connectState: no channel created, and the only thing sent back is the
 * disconnect RFC 4252 section 6 asks for. The connectState gate does the
 * rejecting; isKeying below is scene-setting only. */
static void TestChannelOpenRejectedBeforeKex(byte connectState)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    MemIo io;
    byte pkt[256];
    byte out[256];
    word32 pktSz;

    pktSz = BuildChannelOpenPacket("session", 0, 131072, 16384, NULL, 0,
            pkt, sizeof(pkt));

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    AssertNotNull(ctx);
    wolfSSH_SetIORecv(ctx, MemRecv);
    wolfSSH_SetIOSend(ctx, MemSend);

    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);

    MemIoInit(&io, pkt, pktSz, out, sizeof(out));
    wolfSSH_SetIOReadCtx(ssh, &io);
    wolfSSH_SetIOWriteCtx(ssh, &io);

    ssh->connectState = connectState;
    ssh->isKeying = WOLFSSH_PEER_IS_KEYING;

    AssertIntEQ(wolfSSH_TestDoReceive(ssh), WS_FATAL_ERROR);
    AssertIntEQ(ssh->error, WS_MSGID_NOT_ALLOWED_E);
    AssertNull(ssh->channelList);
    AssertIntEQ(ssh->channelListSz, 0);
    /* Not silence: the peer is told why the session ended, and the message
     * is a disconnect rather than anything answering the channel open. */
    AssertTrue(io.outSz > 0);
    AssertIntEQ(ParseMsgId(io.out, io.outSz), MSGID_DISCONNECT);
    AssertTrue(ssh->disconnected);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}

/* RFC 4254 section 6.1 has a session open travelling client-to-server, so a
 * client that receives one refuses it. OpenSSH and Dropbear reach the same
 * answer by giving each role its own channel-type list. */
static void TestSessionOnClientSendsOpenFail(void)
{
    ChannelOpenHarness harness;
    byte in[128];
    word32 inSz;
    int ret;

    inSz = BuildChannelOpenPacket("session", 7, 0x4000, 0x8000,
            NULL, 0, in, sizeof(in));

    InitChannelOpenHarnessClient(&harness, in, inSz);

    ret = DoReceive(harness.ssh);
    AssertChannelOpenFailResponse(&harness, ret);
    AssertIntEQ(ParseChannelOpenFailReason(harness.io.out, harness.io.outSz),
            OPEN_ADMINISTRATIVELY_PROHIBITED);

    FreeChannelOpenHarness(&harness);
}

/* The direction check runs ahead of the open policy hook, so a registered
 * channelOpenCb cannot accept a session open on a client. */
static void TestSessionOnClientBeatsOpenCb(void)
{
    ChannelOpenHarness harness;
    byte in[128];
    word32 inSz;
    int ret;

    inSz = BuildChannelOpenPacket("session", 7, 0x4000, 0x8000,
            NULL, 0, in, sizeof(in));

    InitChannelOpenHarnessClient(&harness, in, inSz);
    AssertIntEQ(wolfSSH_CTX_SetChannelOpenCb(harness.ctx, AcceptChannelOpenCb),
            WS_SUCCESS);

    ret = DoReceive(harness.ssh);
    AssertChannelOpenFailResponse(&harness, ret);
    AssertIntEQ(ParseChannelOpenFailReason(harness.io.out, harness.io.outSz),
            OPEN_ADMINISTRATIVELY_PROHIBITED);

    FreeChannelOpenHarness(&harness);
}

#ifdef WOLFSSH_AGENT
/* ssh->agent is allocated during userauth for agent-backed publickey, so its
 * presence alone must not admit the channel. */
static void TestAgentOpenBeforeRequestFails(void)
{
    ChannelOpenHarness harness;
    byte in[128];
    word32 inSz;
    int ret;

    inSz = BuildChannelOpenPacket("auth-agent@openssh.com", 9, 0x4000, 0x8000,
            NULL, 0, in, sizeof(in));

    InitChannelOpenHarnessClient(&harness, in, inSz);
    AssertNotNull(harness.ssh->agent =
            wolfSSH_AGENT_new(harness.ctx->heap));
    AssertIntEQ(wolfSSH_AGENT_enable(harness.ssh, 1), WS_SUCCESS);

    ret = DoReceive(harness.ssh);
    AssertChannelOpenFailResponse(&harness, ret);
    AssertIntEQ(ParseChannelOpenFailReason(harness.io.out, harness.io.outSz),
            OPEN_ADMINISTRATIVELY_PROHIBITED);
    AssertIntEQ(harness.ssh->error, WS_SUCCESS);

    FreeChannelOpenHarness(&harness);
}

/* The request check runs ahead of the open policy hook, so a registered
 * channelOpenCb cannot accept an unrequested agent channel. */
static void TestAgentOpenBeforeRequestBeatsOpenCb(void)
{
    ChannelOpenHarness harness;
    byte in[128];
    word32 inSz;
    int ret;

    inSz = BuildChannelOpenPacket("auth-agent@openssh.com", 9, 0x4000, 0x8000,
            NULL, 0, in, sizeof(in));

    InitChannelOpenHarnessClient(&harness, in, inSz);
    AssertNotNull(harness.ssh->agent =
            wolfSSH_AGENT_new(harness.ctx->heap));
    AssertIntEQ(wolfSSH_AGENT_enable(harness.ssh, 1), WS_SUCCESS);
    AssertIntEQ(wolfSSH_CTX_SetChannelOpenCb(harness.ctx, AcceptChannelOpenCb),
            WS_SUCCESS);

    ret = DoReceive(harness.ssh);
    AssertChannelOpenFailResponse(&harness, ret);
    AssertIntEQ(ParseChannelOpenFailReason(harness.io.out, harness.io.outSz),
            OPEN_ADMINISTRATIVELY_PROHIBITED);
    AssertIntEQ(harness.ssh->error, WS_SUCCESS);

    FreeChannelOpenHarness(&harness);
}

/* A client that never allocated an agent has nothing to hand the channel to,
 * so the open fails on the agent check past the request state. */
static void TestAgentChannelNullAgentSendsOpenFail(void)
{
    ChannelOpenHarness harness;
    byte in[128];
    word32 inSz;
    int ret;

    inSz = BuildChannelOpenPacket("auth-agent@openssh.com", 11, 0x4000,
            0x8000, NULL, 0, in, sizeof(in));

    InitChannelOpenHarnessClient(&harness, in, inSz);
    AssertIntEQ(wolfSSH_AGENT_enable(harness.ssh, 1), WS_SUCCESS);
    harness.ssh->connectState = CONNECT_CLIENT_CHANNEL_AGENT_REQUEST_SENT;
    AssertTrue(harness.ssh->agent == NULL);

    ret = DoReceive(harness.ssh);
    AssertChannelOpenFailResponse(&harness, ret);
    AssertIntEQ(ParseChannelOpenFailReason(harness.io.out, harness.io.outSz),
            OPEN_ADMINISTRATIVELY_PROHIBITED);
    AssertIntEQ(harness.ssh->error, WS_SUCCESS);

    FreeChannelOpenHarness(&harness);
}

/* wolfSSH_AGENT_enable(ssh, 0) clears the flag and leaves ssh->agent
 * allocated, and connectState advances whether or not the request went out. */
static void TestAgentOpenWithAgentDisabledFails(void)
{
    ChannelOpenHarness harness;
    byte in[128];
    word32 inSz;
    int ret;

    inSz = BuildChannelOpenPacket("auth-agent@openssh.com", 9, 0x4000, 0x8000,
            NULL, 0, in, sizeof(in));

    InitChannelOpenHarnessClient(&harness, in, inSz);
    AssertNotNull(harness.ssh->agent =
            wolfSSH_AGENT_new(harness.ctx->heap));
    AssertIntEQ(wolfSSH_AGENT_enable(harness.ssh, 0), WS_SUCCESS);
    harness.ssh->connectState = CONNECT_CLIENT_CHANNEL_AGENT_REQUEST_SENT;

    ret = DoReceive(harness.ssh);
    AssertChannelOpenFailResponse(&harness, ret);
    AssertIntEQ(ParseChannelOpenFailReason(harness.io.out, harness.io.outSz),
            OPEN_ADMINISTRATIVELY_PROHIBITED);
    AssertIntEQ(harness.ssh->error, WS_SUCCESS);

    FreeChannelOpenHarness(&harness);
}

/* Once the request has gone out, the open is confirmed and the agent takes
 * the peer's channel id. */
static void TestAgentOpenAfterRequestSucceeds(void)
{
    ChannelOpenHarness harness;
    byte in[128];
    word32 inSz;
    int ret;

    inSz = BuildChannelOpenPacket("auth-agent@openssh.com", 9, 0x4000, 0x8000,
            NULL, 0, in, sizeof(in));

    InitChannelOpenHarnessClient(&harness, in, inSz);
    AssertNotNull(harness.ssh->agent =
            wolfSSH_AGENT_new(harness.ctx->heap));
    AssertIntEQ(wolfSSH_AGENT_enable(harness.ssh, 1), WS_SUCCESS);
    harness.ssh->connectState = CONNECT_CLIENT_CHANNEL_AGENT_REQUEST_SENT;

    ret = DoReceive(harness.ssh);
    AssertIntEQ(ret, WS_SUCCESS);
    AssertIntEQ(ParseMsgId(harness.io.out, harness.io.outSz),
            MSGID_CHANNEL_OPEN_CONF);
    AssertIntEQ(harness.ssh->channelListSz, 1);
    AssertIntEQ(harness.ssh->agent->channel, 9);

    FreeChannelOpenHarness(&harness);
}

/* Records every byte handed to the agent so a test can check the exact
 * message that was relayed. */
#define AGENT_RELAY_TEST_SZ 8192

typedef struct AgentRelayIo {
    byte written[AGENT_RELAY_TEST_SZ];
    byte response[128];
    word32 writtenSz;
    word32 responseSz;
    word32 readIdx;
    word32 writeCalls;
    byte shortWrite;
    byte failSetup;
    word32 failWriteCall;
    word32 failReadCall;
    word32 readCalls;
    word32 setupCalls;
} AgentRelayIo;

static int AgentRelayCb(WS_AgentCbAction action, void* ctx)
{
    AgentRelayIo* io = (AgentRelayIo*)ctx;

    if (action == WOLFSSH_AGENT_LOCAL_SETUP) {
        if (io != NULL)
            io->setupCalls++;
        if (io != NULL && io->failSetup)
            return WS_AGENT_SETUP_E;
        return WS_AGENT_SUCCESS;
    }
    if (action == WOLFSSH_AGENT_LOCAL_CLEANUP)
        return WS_AGENT_SUCCESS;

    return WS_AGENT_INVALID_ACTION;
}

static int AgentRelayIoCb(WS_AgentIoCbAction action, void* buf, word32 bufSz,
        void* ctx)
{
    AgentRelayIo* io = (AgentRelayIo*)ctx;
    word32 avail;

    if (action == WOLFSSH_AGENT_IO_WRITE) {
        io->writeCalls++;
        if (io->failWriteCall == io->writeCalls)
            return WS_CBIO_ERR_GENERAL;
        if (io->shortWrite && bufSz > 0) {
            io->shortWrite = 0;
            bufSz--;
        }
        AssertTrue(io->writtenSz + bufSz <= sizeof(io->written));
        WMEMCPY(io->written + io->writtenSz, buf, bufSz);
        io->writtenSz += bufSz;
        return (int)bufSz;
    }

    io->readCalls++;
    if (io->failReadCall == io->readCalls)
        return WS_CBIO_ERR_GENERAL;

    avail = io->responseSz - io->readIdx;
    if (avail == 0)
        return 0;
    if (avail > bufSz)
        avail = bufSz;
    WMEMCPY(buf, io->response + io->readIdx, avail);
    io->readIdx += avail;
    /* Replay the canned reply once it drains, so every relayed request gets
     * an answer. */
    if (io->readIdx == io->responseSz)
        io->readIdx = 0;
    return (int)avail;
}

/* Builds on ChannelOpenHarness for the session and transport, and re-points
 * its MemIo at a buffer large enough for several relayed replies. */
typedef struct AgentRelayHarness {
    ChannelOpenHarness base;
    WOLFSSH_CHANNEL* channel;
    AgentRelayIo agentIo;
    byte in[128];
    byte out[AGENT_RELAY_TEST_SZ];
} AgentRelayHarness;

/* An agent message is an SSH blob: a 4-byte length over bodySz filler bytes. */
static word32 BuildAgentMessage(byte* out, word32 outSz, word32 bodySz,
        byte fill)
{
    byte body[AGENT_RELAY_TEST_SZ];

    AssertTrue(bodySz <= sizeof(body));
    WMEMSET(body, fill, bodySz);

    return AppendBlob(out, outSz, 0, body, bodySz);
}

/* Opens an auth-agent channel the way the peer would, then marks it confirmed
 * so the relay can send replies back over it. */
static WOLFSSH_CHANNEL* AgentRelayAddChannel(AgentRelayHarness* harness,
        word32 peerChannelId)
{
    WOLFSSH_CHANNEL* channel;
    word32 inSz;

    inSz = BuildChannelOpenPacket("auth-agent@openssh.com", peerChannelId,
            0x4000, 0x8000, NULL, 0, harness->in, sizeof(harness->in));
    MemIoInit(&harness->base.io, harness->in, inSz,
            harness->out, sizeof(harness->out));
    AssertIntEQ(DoReceive(harness->base.ssh), WS_SUCCESS);

    channel = wolfSSH_ChannelFind(harness->base.ssh,
            peerChannelId, WS_CHANNEL_ID_PEER);
    AssertNotNull(channel);
    channel->openConfirmed = 1;

    return channel;
}

static void InitAgentRelayHarness(AgentRelayHarness* harness)
{
    WMEMSET(harness, 0, sizeof(*harness));

    InitChannelOpenHarnessClient(&harness->base, harness->in, 0);
    MemIoInit(&harness->base.io, harness->in, 0,
            harness->out, sizeof(harness->out));

    /* DoChannelOpen admits an auth-agent channel only on a client that has
     * sent auth-agent-req, so the harness stands in for that request. */
    harness->base.ssh->connectState = CONNECT_CLIENT_CHANNEL_AGENT_REQUEST_SENT;

    AssertIntEQ(wolfSSH_CTX_AGENT_enable(harness->base.ctx, 1), WS_SUCCESS);
    AssertIntEQ(wolfSSH_CTX_set_agent_cb(harness->base.ctx, AgentRelayCb,
                AgentRelayIoCb), WS_SUCCESS);
    harness->base.ssh->agent = wolfSSH_AGENT_new(harness->base.ctx->heap);
    AssertNotNull(harness->base.ssh->agent);
    AssertIntEQ(wolfSSH_set_agent_cb_ctx(harness->base.ssh, &harness->agentIo),
            WS_SUCCESS);
    AssertIntEQ(wolfSSH_AGENT_enable(harness->base.ssh, 1), WS_SUCCESS);

    /* Any well formed reply will do; these tests assert on the request side. */
    harness->agentIo.responseSz = BuildAgentMessage(harness->agentIo.response,
            sizeof(harness->agentIo.response), 8, 0xF0);

    harness->channel = AgentRelayAddChannel(harness, 11);
}

/* A request split over three channel deliveries reaches the agent once, whole
 * and in order. */
static void TestAgentRelayChannelReassemblesFragmentedRequest(void)
{
    AgentRelayHarness harness;
    byte msg[604];
    word32 msgSz;

    InitAgentRelayHarness(&harness);
    msgSz = BuildAgentMessage(msg, sizeof(msg), 600, 0x5a);
    AssertIntEQ(msgSz, sizeof(msg));

    AssertIntEQ(ChannelPutData(harness.channel, msg, 200), WS_SUCCESS);
    AssertIntEQ(wolfSSH_AGENT_RelayChannel(harness.base.ssh,
                harness.channel->channel), WS_SUCCESS);
    AssertIntEQ(harness.agentIo.writtenSz, 0);

    AssertIntEQ(ChannelPutData(harness.channel, msg + 200, 200), WS_SUCCESS);
    AssertIntEQ(wolfSSH_AGENT_RelayChannel(harness.base.ssh,
                harness.channel->channel), WS_SUCCESS);
    AssertIntEQ(harness.agentIo.writtenSz, 0);

    AssertIntEQ(ChannelPutData(harness.channel, msg + 400, 204), WS_SUCCESS);
    AssertIntEQ(wolfSSH_AGENT_RelayChannel(harness.base.ssh,
                harness.channel->channel), WS_SUCCESS);
    AssertIntEQ(harness.agentIo.writtenSz, sizeof(msg));
    AssertIntEQ(WMEMCMP(harness.agentIo.written, msg, sizeof(msg)), 0);

    FreeChannelOpenHarness(&harness.base);
}

/* Two messages arriving together are relayed as two, with the second not
 * folded into the first one's length. */
static void TestAgentRelayChannelKeepsTrailingBytes(void)
{
    AgentRelayHarness harness;
    byte msg[120];
    word32 firstSz;
    word32 secondSz;

    InitAgentRelayHarness(&harness);
    firstSz = BuildAgentMessage(msg, sizeof(msg), 56, 0x11);
    secondSz = BuildAgentMessage(msg + firstSz, sizeof(msg) - firstSz,
            56, 0x22);
    AssertIntEQ(firstSz + secondSz, sizeof(msg));

    AssertIntEQ(ChannelPutData(harness.channel, msg, sizeof(msg)), WS_SUCCESS);
    AssertIntEQ(wolfSSH_AGENT_RelayChannel(harness.base.ssh,
                harness.channel->channel), WS_SUCCESS);

    AssertIntEQ(harness.agentIo.writeCalls, 2);
    AssertIntEQ(harness.agentIo.writtenSz, sizeof(msg));
    AssertIntEQ(WMEMCMP(harness.agentIo.written, msg, sizeof(msg)), 0);

    FreeChannelOpenHarness(&harness.base);
}

/* A backlog larger than one read is drained rather than stranded. */
static void TestAgentRelayChannelDrainsOversizeBacklog(void)
{
    AgentRelayHarness harness;
    byte msg[3000];
    word32 firstSz;
    word32 secondSz;

    InitAgentRelayHarness(&harness);
    firstSz = BuildAgentMessage(msg, sizeof(msg), 1496, 0x99);
    secondSz = BuildAgentMessage(msg + firstSz, sizeof(msg) - firstSz,
            1496, 0xAA);
    AssertIntEQ(firstSz + secondSz, sizeof(msg));

    AssertIntEQ(ChannelPutData(harness.channel, msg, sizeof(msg)), WS_SUCCESS);
    AssertIntEQ(wolfSSH_AGENT_RelayChannel(harness.base.ssh,
                harness.channel->channel), WS_SUCCESS);

    AssertIntEQ(harness.agentIo.writeCalls, 2);
    AssertIntEQ(harness.agentIo.writtenSz, sizeof(msg));
    AssertIntEQ(WMEMCMP(harness.agentIo.written, msg, sizeof(msg)), 0);

    FreeChannelOpenHarness(&harness.base);
}

#if WOLFSSH_MAX_CHANNELS >= 2 /* opens a second channel */
/* A partial request on one channel is dropped rather than prepended to the
 * next channel's data. */
static void TestAgentRelayChannelResetsOnChannelChange(void)
{
    AgentRelayHarness harness;
    WOLFSSH_CHANNEL* other;
    byte partial[8];
    byte whole[36];
    word32 wholeSz;

    InitAgentRelayHarness(&harness);
    WMEMSET(partial, 0x77, sizeof(partial));
    partial[0] = 0;
    partial[1] = 0;
    partial[2] = 0;
    partial[3] = 200;

    AssertIntEQ(ChannelPutData(harness.channel, partial, sizeof(partial)),
            WS_SUCCESS);
    AssertIntEQ(wolfSSH_AGENT_RelayChannel(harness.base.ssh,
                harness.channel->channel), WS_SUCCESS);
    AssertIntEQ(harness.agentIo.writtenSz, 0);

    other = AgentRelayAddChannel(&harness, 12);
    wholeSz = BuildAgentMessage(whole, sizeof(whole), 32, 0x33);
    AssertIntEQ(ChannelPutData(other, whole, wholeSz), WS_SUCCESS);
    AssertIntEQ(wolfSSH_AGENT_RelayChannel(harness.base.ssh, other->channel),
            WS_SUCCESS);

    AssertIntEQ(harness.agentIo.writtenSz, wholeSz);
    AssertIntEQ(WMEMCMP(harness.agentIo.written, whole, wholeSz), 0);

    FreeChannelOpenHarness(&harness.base);
}
#endif

/* A declared length past the build's ceiling is refused and nothing is sent
 * to the agent. */
static void TestAgentRelayChannelRejectsOversizeLength(void)
{
    AgentRelayHarness harness;
    byte msg[16];

    InitAgentRelayHarness(&harness);
    WMEMSET(msg, 0, sizeof(msg));
    msg[0] = 0x00;
    msg[1] = 0x10;
    msg[2] = 0x00;
    msg[3] = 0x00;

    AssertIntEQ(ChannelPutData(harness.channel, msg, sizeof(msg)), WS_SUCCESS);
    AssertIntEQ(wolfSSH_AGENT_RelayChannel(harness.base.ssh,
                harness.channel->channel), WS_BUFFER_E);
    AssertIntEQ(harness.agentIo.writtenSz, 0);

    FreeChannelOpenHarness(&harness.base);
}

/* A zero declared length carries no message id, so it is refused and nothing
 * is sent to the agent. */
static void TestAgentRelayChannelRejectsZeroLength(void)
{
    AgentRelayHarness harness;
    byte msg[16];

    InitAgentRelayHarness(&harness);
    WMEMSET(msg, 0, sizeof(msg));

    AssertIntEQ(ChannelPutData(harness.channel, msg, sizeof(msg)), WS_SUCCESS);
    AssertIntEQ(wolfSSH_AGENT_RelayChannel(harness.base.ssh,
                harness.channel->channel), WS_BUFFER_E);
    AssertIntEQ(harness.agentIo.writtenSz, 0);

    FreeChannelOpenHarness(&harness.base);
}


/* The agent's reply goes back out on the channel as CHANNEL_DATA carrying
 * exactly the reply bytes, in several packets because the test caps the
 * peer's max packet size. */
static void TestAgentRelayChannelReplyReachesChannel(void)
{
    AgentRelayHarness harness;
    byte reply[AGENT_RELAY_TEST_SZ];
    byte msg[36];
    word32 msgSz;
    word32 outBefore;
    word32 idx;
    word32 replySz = 0;
    word32 dataPkts = 0;
    int calls = 1;
    int ret;

    InitAgentRelayHarness(&harness);
    /* Small enough that the canned reply cannot leave in one packet. */
    harness.channel->peerMaxPacketSz = 5;
    msgSz = BuildAgentMessage(msg, sizeof(msg), 32, 0x44);
    outBefore = harness.base.io.outSz;

    AssertIntEQ(ChannelPutData(harness.channel, msg, msgSz), WS_SUCCESS);

    /* One call per packet the cap allows: each holds the rest of the reply
     * and answers WS_WANT_WRITE until the last of it is out. */
    ret = wolfSSH_AGENT_RelayChannel(harness.base.ssh,
            harness.channel->channel);
    while (ret == WS_WANT_WRITE && ++calls < 64) {
        ret = wolfSSH_AGENT_RelayChannel(harness.base.ssh,
                harness.channel->channel);
    }
    AssertIntEQ(ret, WS_SUCCESS);
    AssertTrue(calls > 1);

    /* Unencrypted packets: 4 length, 1 padding, 1 msg id, 4 channel id, then
     * the SSH string holding this piece of the reply. Stitch them back into
     * one buffer and compare that against what the agent handed over. */
    idx = outBefore;
    while (idx + LENGTH_SZ < harness.base.io.outSz) {
        word32 pktSz = ReadUint32(harness.base.io.out + idx);

        if (harness.base.io.out[idx + 5] == MSGID_CHANNEL_DATA) {
            word32 dataSz = ReadUint32(harness.base.io.out + idx + 10);

            AssertTrue(replySz + dataSz <= sizeof(reply));
            WMEMCPY(reply + replySz, harness.base.io.out + idx + 14, dataSz);
            replySz += dataSz;
            dataPkts++;
        }
        idx += LENGTH_SZ + pktSz;
    }

    AssertTrue(dataPkts > 1);
    AssertIntEQ(replySz, harness.agentIo.responseSz);
    AssertIntEQ(WMEMCMP(reply, harness.agentIo.response, replySz), 0);

    FreeChannelOpenHarness(&harness.base);
}


/* An unfinished reply is owed, not dropped: the relay answers WS_WANT_WRITE
 * and leaves a request arriving behind it in the channel, untouched. */
static void TestAgentRelayChannelHoldsReplyTail(void)
{
    AgentRelayHarness harness;
    byte msg[36];
    word32 msgSz;
    word32 writtenAfterFirst;

    InitAgentRelayHarness(&harness);
    /* Small enough that the canned reply cannot leave in one packet. */
    harness.channel->peerMaxPacketSz = 5;
    msgSz = BuildAgentMessage(msg, sizeof(msg), 32, 0x55);

    AssertIntEQ(ChannelPutData(harness.channel, msg, msgSz), WS_SUCCESS);
    AssertIntEQ(wolfSSH_AGENT_RelayChannel(harness.base.ssh,
                harness.channel->channel), WS_WANT_WRITE);
    writtenAfterFirst = harness.agentIo.writtenSz;
    AssertIntEQ(writtenAfterFirst, msgSz);

    /* A second request lands while the tail is still owed. */
    AssertIntEQ(ChannelPutData(harness.channel, msg, msgSz), WS_SUCCESS);
    AssertIntEQ(wolfSSH_AGENT_RelayChannel(harness.base.ssh,
                harness.channel->channel), WS_WANT_WRITE);
    AssertIntEQ(harness.agentIo.writtenSz, writtenAfterFirst);

    FreeChannelOpenHarness(&harness.base);
}


/* A send the socket would not take leaves the reply queued, and the relay
 * still owes it even though the byte count was full. */
static void TestAgentRelayChannelOwesQueuedReply(void)
{
    AgentRelayHarness harness;
    byte msg[36];
    word32 msgSz;

    InitAgentRelayHarness(&harness);
    msgSz = BuildAgentMessage(msg, sizeof(msg), 32, 0x66);

    AssertIntEQ(ChannelPutData(harness.channel, msg, msgSz), WS_SUCCESS);

    /* The whole reply fits in one send, and the socket takes none of it. */
    harness.base.io.blockAll = 1;
    AssertIntEQ(wolfSSH_AGENT_RelayChannel(harness.base.ssh,
                harness.channel->channel), WS_WANT_WRITE);
    AssertTrue(wolfSSH_OutputPending(harness.base.ssh));

    /* The retry must not call it done while the transport still holds it. */
    AssertIntEQ(wolfSSH_AGENT_RelayChannel(harness.base.ssh,
                harness.channel->channel), WS_WANT_WRITE);

    /* Once the socket takes it, the reply is no longer owed. */
    harness.base.io.blockAll = 0;
    AssertIntEQ(wolfSSH_AGENT_RelayChannel(harness.base.ssh,
                harness.channel->channel), WS_SUCCESS);
    AssertIntEQ(wolfSSH_OutputPending(harness.base.ssh), 0);

    FreeChannelOpenHarness(&harness.base);
}


/* The agent socket dropped since the last exchange, so the relay reconnects
 * and sends the request again rather than ending the channel. */
static void TestAgentRelayChannelReconnectsOnDeadSocket(void)
{
    AgentRelayHarness harness;
    byte msg[36];
    word32 msgSz;

    InitAgentRelayHarness(&harness);
    msgSz = BuildAgentMessage(msg, sizeof(msg), 32, 0xAA);
    harness.agentIo.failWriteCall = 1;

    AssertIntEQ(ChannelPutData(harness.channel, msg, msgSz), WS_SUCCESS);
    AssertIntEQ(wolfSSH_AGENT_RelayChannel(harness.base.ssh,
                harness.channel->channel), WS_SUCCESS);
    AssertIntEQ(harness.agentIo.writeCalls, 2);
    AssertIntEQ(harness.agentIo.writtenSz, msgSz);

    FreeChannelOpenHarness(&harness.base);
}


/* A rekey in flight holds the reply rather than failing the channel. */
static void TestAgentRelayChannelHoldsOnRekey(void)
{
    AgentRelayHarness harness;
    byte msg[36];
    word32 msgSz;

    InitAgentRelayHarness(&harness);
    msgSz = BuildAgentMessage(msg, sizeof(msg), 32, 0xBB);

    AssertIntEQ(ChannelPutData(harness.channel, msg, msgSz), WS_SUCCESS);
    harness.base.ssh->isKeying = 1;
    AssertIntEQ(wolfSSH_AGENT_RelayChannel(harness.base.ssh,
                harness.channel->channel), WS_REKEYING);
    AssertIntEQ(harness.base.ssh->agent->error, WS_SUCCESS);

    /* The rekey finished, so the held reply goes out. */
    harness.base.ssh->isKeying = 0;
    AssertIntEQ(wolfSSH_AGENT_RelayChannel(harness.base.ssh,
                harness.channel->channel), WS_SUCCESS);

    FreeChannelOpenHarness(&harness.base);
}


/* The agent socket is gone, so the connect the relay opens with fails and
 * nothing is handed to the agent. */
static void TestAgentRelayChannelSetupFailure(void)
{
    AgentRelayHarness harness;
    byte msg[36];
    word32 msgSz;

    InitAgentRelayHarness(&harness);
    harness.agentIo.failSetup = 1;
    harness.base.ssh->agent->state = AGENT_STATE_INIT;
    msgSz = BuildAgentMessage(msg, sizeof(msg), 32, 0x88);

    AssertIntEQ(ChannelPutData(harness.channel, msg, msgSz), WS_SUCCESS);
    AssertIntEQ(wolfSSH_AGENT_RelayChannel(harness.base.ssh,
                harness.channel->channel), WS_AGENT_CXN_FAIL);
    AssertIntEQ(harness.agentIo.writtenSz, 0);

    FreeChannelOpenHarness(&harness.base);
}


/* A channel that has already sent EOF cannot carry the reply. That is not a
 * status the relay holds on, so it fails and records the error. */
static void TestAgentRelayChannelSendFailureIsFatal(void)
{
    AgentRelayHarness harness;
    byte msg[36];
    word32 msgSz;

    InitAgentRelayHarness(&harness);
    msgSz = BuildAgentMessage(msg, sizeof(msg), 32, 0x99);
    harness.channel->eofTxd = 1;

    AssertIntEQ(ChannelPutData(harness.channel, msg, msgSz), WS_SUCCESS);
    AssertIntEQ(wolfSSH_AGENT_RelayChannel(harness.base.ssh,
                harness.channel->channel), WS_EOF);
    AssertIntEQ(harness.base.ssh->agent->error, WS_EOF);

    FreeChannelOpenHarness(&harness.base);
}


/* A read late in the loop can credit the channel window while no agent
 * message completes, and that write is still owed. */
static void TestAgentRelayChannelOwesAdjustFromRead(void)
{
    AgentRelayHarness harness;
    byte msg[36];
    word32 msgSz;

    InitAgentRelayHarness(&harness);
    msgSz = BuildAgentMessage(msg, sizeof(msg), 32, 0xEE);
    (void)msgSz;

    /* Only the length prefix arrives, so no message can complete. */
    AssertIntEQ(ChannelPutData(harness.channel, msg, LENGTH_SZ), WS_SUCCESS);

    /* An empty window makes the read credit it, and the socket takes none. */
    harness.channel->windowSz = 0;
    harness.base.io.blockAll = 1;

    AssertIntEQ(wolfSSH_AGENT_RelayChannel(harness.base.ssh,
                harness.channel->channel), WS_WANT_WRITE);
    AssertTrue(wolfSSH_OutputPending(harness.base.ssh));
    AssertIntEQ(harness.agentIo.writtenSz, 0);

    FreeChannelOpenHarness(&harness.base);
}


/* A flush inside the reply's own send advances the flush count, and the peer
 * window is empty behind it. That is still a held reply, not a failure. */
static void TestAgentRelayChannelFullWindowAfterFlush(void)
{
    AgentRelayHarness harness;
    byte msg[36];
    word32 msgSz;

    InitAgentRelayHarness(&harness);
    msgSz = BuildAgentMessage(msg, sizeof(msg), 32, 0x6B);

    AssertIntEQ(ChannelPutData(harness.channel, msg, msgSz), WS_SUCCESS);

    /* The read credits the window and that adjust cannot go out yet, so it is
     * still queued when the reply is sent. */
    harness.channel->windowSz = 0;
    harness.base.io.blockNext = 1;

    /* No reply byte can be framed behind it. */
    harness.channel->peerWindowSz = 0;

    AssertIntEQ(wolfSSH_AGENT_RelayChannel(harness.base.ssh,
                harness.channel->channel), WS_WINDOW_FULL);
    AssertIntEQ(harness.base.ssh->agent->error, WS_SUCCESS);

    FreeChannelOpenHarness(&harness.base);
}


/* The agent drops the connection partway through its reply, so the exchange
 * fails and nothing of it reaches the channel. */
static void TestAgentRelayChannelAgentReadFailure(void)
{
    AgentRelayHarness harness;
    byte msg[36];
    word32 msgSz;
    word32 outBefore;

    InitAgentRelayHarness(&harness);
    msgSz = BuildAgentMessage(msg, sizeof(msg), 32, 0x5A);
    outBefore = harness.base.io.outSz;

    /* The length prefix reads, the body does not. */
    harness.agentIo.failReadCall = 2;

    AssertIntEQ(ChannelPutData(harness.channel, msg, msgSz), WS_SUCCESS);
    AssertIntEQ(wolfSSH_AGENT_RelayChannel(harness.base.ssh,
                harness.channel->channel), WS_AGENT_CXN_FAIL);
    AssertIntEQ(harness.base.ssh->agent->error, WS_AGENT_CXN_FAIL);
    AssertIntEQ(harness.base.io.outSz, outBefore);

    FreeChannelOpenHarness(&harness.base);
}


/* The channel is gone by the time the relay reads it, so the read's own error
 * ends the exchange. */
static void TestAgentRelayChannelReadFailure(void)
{
    AgentRelayHarness harness;

    InitAgentRelayHarness(&harness);

    AssertIntEQ(wolfSSH_AGENT_RelayChannel(harness.base.ssh,
                harness.channel->channel + 0x4000), WS_INVALID_CHANID);
    AssertIntEQ(harness.base.ssh->agent->error, WS_INVALID_CHANID);
    AssertIntEQ(harness.agentIo.writtenSz, 0);

    FreeChannelOpenHarness(&harness.base);
}


static int AgentRelayHighwaterCb(byte side, void* ctx)
{
    int* calls = (int*)ctx;

    WOLFSSH_UNUSED(side);

    (*calls)++;
    return WS_FATAL_ERROR;
}


/* The highwater callback fails after the reply is on the wire, so its error
 * arrives as the send's return. Holding the reply for a retry would hand the
 * peer those bytes twice, so the channel fails instead. */
static void TestAgentRelayChannelHighwaterErrorIsFatal(void)
{
    AgentRelayHarness harness;
    byte msg[36];
    word32 msgSz;
    int calls = 0;

    InitAgentRelayHarness(&harness);
    msgSz = BuildAgentMessage(msg, sizeof(msg), 32, 0xDD);

    wolfSSH_SetHighwaterCb(harness.base.ctx, 1, AgentRelayHighwaterCb);
    wolfSSH_SetHighwaterCtx(harness.base.ssh, &calls);
    harness.base.ssh->highwaterMark = 1;
    harness.base.ssh->txCount = 1;

    AssertIntEQ(ChannelPutData(harness.channel, msg, msgSz), WS_SUCCESS);
    AssertIntEQ(wolfSSH_AGENT_RelayChannel(harness.base.ssh,
                harness.channel->channel), WS_AGENT_CXN_FAIL);
    AssertIntEQ(calls, 1);

    FreeChannelOpenHarness(&harness.base);
}


/* A partial request leaves no reply to send, but a window adjust the channel
 * read deferred is still queued, so the relay reports the write as owed. */
static void TestAgentRelayChannelOwesQueuedAdjust(void)
{
    AgentRelayHarness harness;
    byte msg[36];
    byte probe[4];
    word32 msgSz;

    InitAgentRelayHarness(&harness);
    msgSz = BuildAgentMessage(msg, sizeof(msg), 32, 0xCC);
    (void)msgSz;

    /* Only the length prefix arrives, so nothing can go to the agent yet. */
    AssertIntEQ(ChannelPutData(harness.channel, msg, LENGTH_SZ), WS_SUCCESS);

    /* Something the transport would not take is already queued below. */
    harness.base.io.blockAll = 1;
    WMEMSET(probe, 0, sizeof(probe));
    wolfSSH_ChannelIdSend(harness.base.ssh, harness.channel->channel,
            probe, sizeof(probe));
    AssertTrue(wolfSSH_OutputPending(harness.base.ssh));

    AssertIntEQ(wolfSSH_AGENT_RelayChannel(harness.base.ssh,
                harness.channel->channel), WS_WANT_WRITE);
    AssertIntEQ(harness.agentIo.writtenSz, 0);

    FreeChannelOpenHarness(&harness.base);
}


/* A peer window that runs out mid-reply leaves the rest owed rather than
 * ending the session with part of the reply already sent. */
static void TestAgentRelayChannelHoldsOnFullWindow(void)
{
    AgentRelayHarness harness;
    byte msg[36];
    word32 msgSz;

    InitAgentRelayHarness(&harness);
    /* Smaller than the canned reply, so the window empties partway. */
    harness.channel->peerWindowSz = 5;
    msgSz = BuildAgentMessage(msg, sizeof(msg), 32, 0x77);

    AssertIntEQ(ChannelPutData(harness.channel, msg, msgSz), WS_SUCCESS);

    /* The window clamps this send rather than refusing it, so the reply is
     * simply unfinished. */
    AssertIntEQ(wolfSSH_AGENT_RelayChannel(harness.base.ssh,
                harness.channel->channel), WS_WANT_WRITE);
    AssertIntEQ(harness.channel->peerWindowSz, 0);

    /* Now the window is empty, and the relay says so rather than calling it
     * a failure. */
    AssertIntEQ(wolfSSH_AGENT_RelayChannel(harness.base.ssh,
                harness.channel->channel), WS_WINDOW_FULL);

    FreeChannelOpenHarness(&harness.base);
}

/* A rekey stops the send before anything queued below goes out, so the relay
 * drives that itself and names the socket while it still holds bytes. */
static void TestAgentRelayChannelFlushesUnderRekey(void)
{
    AgentRelayHarness harness;
    byte msg[36];
    byte probe[4];
    word32 msgSz;
    int calls = 0;
    int ret;

    InitAgentRelayHarness(&harness);
    /* Small enough that the canned reply cannot leave in one packet. */
    harness.channel->peerMaxPacketSz = 5;
    msgSz = BuildAgentMessage(msg, sizeof(msg), 32, 0xDD);

    AssertIntEQ(ChannelPutData(harness.channel, msg, msgSz), WS_SUCCESS);
    AssertIntEQ(wolfSSH_AGENT_RelayChannel(harness.base.ssh,
                harness.channel->channel), WS_WANT_WRITE);

    /* The rekey starts with part of its own packet left queued below. */
    harness.base.io.blockAll = 1;
    WMEMSET(probe, 0, sizeof(probe));
    wolfSSH_ChannelIdSend(harness.base.ssh, harness.channel->channel,
            probe, sizeof(probe));
    AssertTrue(wolfSSH_OutputPending(harness.base.ssh));
    harness.base.ssh->isKeying = 1;

    /* The socket holds those bytes, so that is what the caller waits on. */
    AssertIntEQ(wolfSSH_AGENT_RelayChannel(harness.base.ssh,
                harness.channel->channel), WS_WANT_WRITE);

    /* It takes them now, so the queue drains and only the rekey is left. */
    harness.base.io.blockAll = 0;
    AssertIntEQ(wolfSSH_AGENT_RelayChannel(harness.base.ssh,
                harness.channel->channel), WS_REKEYING);
    AssertIntEQ(wolfSSH_OutputPending(harness.base.ssh), 0);

    /* The rekey finished, so the rest of the reply goes out. */
    harness.base.ssh->isKeying = 0;
    ret = wolfSSH_AGENT_RelayChannel(harness.base.ssh,
            harness.channel->channel);
    while (ret == WS_WANT_WRITE && ++calls < 64) {
        ret = wolfSSH_AGENT_RelayChannel(harness.base.ssh,
                harness.channel->channel);
    }
    AssertIntEQ(ret, WS_SUCCESS);

    FreeChannelOpenHarness(&harness.base);
}


#if WOLFSSH_MAX_CHANNELS >= 2 /* opens a second channel */
/* Shifting a held request down leaves a copy of it above the buffer's
 * length, and a channel change scrubs that copy too. */
static void TestAgentRelayChannelScrubsShiftedRequest(void)
{
    AgentRelayHarness harness;
    WOLFSSH_CHANNEL* other;
    WOLFSSH_BUFFER* relay;
    byte first[36];
    byte second[36];
    byte third[36];
    word32 firstSz;
    word32 secondSz;
    word32 thirdSz;
    word32 i;

    InitAgentRelayHarness(&harness);
    firstSz = BuildAgentMessage(first, sizeof(first), 32, 0x11);
    secondSz = BuildAgentMessage(second, sizeof(second), 32, 0x22);
    thirdSz = BuildAgentMessage(third, sizeof(third), 32, 0x99);

    /* A whole request and the head of the next, twice over: the first round
     * grows the buffer, so the second round shifts inside it. */
    AssertIntEQ(ChannelPutData(harness.channel, first, firstSz), WS_SUCCESS);
    AssertIntEQ(ChannelPutData(harness.channel, second, secondSz - 12),
            WS_SUCCESS);
    AssertIntEQ(wolfSSH_AGENT_RelayChannel(harness.base.ssh,
                harness.channel->channel), WS_SUCCESS);

    AssertIntEQ(ChannelPutData(harness.channel, second + secondSz - 12, 12),
            WS_SUCCESS);
    AssertIntEQ(ChannelPutData(harness.channel, third, thirdSz - 12),
            WS_SUCCESS);
    AssertIntEQ(wolfSSH_AGENT_RelayChannel(harness.base.ssh,
                harness.channel->channel), WS_SUCCESS);
    AssertIntEQ(harness.agentIo.writtenSz, firstSz + secondSz);

    /* The conversation moves on, dropping the head held for this one. */
    other = AgentRelayAddChannel(&harness, 12);
    AssertIntEQ(ChannelPutData(other, first, firstSz), WS_SUCCESS);
    AssertIntEQ(wolfSSH_AGENT_RelayChannel(harness.base.ssh, other->channel),
            WS_SUCCESS);

    relay = harness.base.ssh->agent->relayBuf;
    AssertNotNull(relay);
    for (i = 0; i < relay->bufferSz; i++)
        AssertTrue(relay->buffer[i] != 0x99);

    FreeChannelOpenHarness(&harness.base);
}
#endif


#endif /* WOLFSSH_AGENT */
#endif /* !NO_WOLFSSH_CLIENT */


#if defined(WOLFSSH_AGENT) && !defined(NO_WOLFSSH_SERVER)
/* A server sets ssh->agent when a client asks for agent forwarding. Setting
 * connectState too leaves the endpoint side as the only reason to refuse. */
static void TestAgentOpenOnServerFails(void)
{
    ChannelOpenHarness harness;
    byte in[128];
    word32 inSz;
    int ret;

    inSz = BuildChannelOpenPacket("auth-agent@openssh.com", 9, 0x4000, 0x8000,
            NULL, 0, in, sizeof(in));

    InitChannelOpenHarness(&harness, in, inSz);
    AssertNotNull(harness.ssh->agent =
            wolfSSH_AGENT_new(harness.ctx->heap));
    AssertIntEQ(wolfSSH_AGENT_enable(harness.ssh, 1), WS_SUCCESS);
    harness.ssh->connectState = CONNECT_CLIENT_CHANNEL_AGENT_REQUEST_SENT;

    ret = DoReceive(harness.ssh);
    AssertChannelOpenFailResponse(&harness, ret);
    AssertIntEQ(ParseChannelOpenFailReason(harness.io.out, harness.io.outSz),
            OPEN_ADMINISTRATIVELY_PROHIBITED);
    AssertIntEQ(harness.ssh->error, WS_SUCCESS);

    FreeChannelOpenHarness(&harness);
}
#endif /* WOLFSSH_AGENT && !NO_WOLFSSH_SERVER */


#ifndef NO_WOLFSSH_SERVER
/* The client gate tests above run against a client endpoint, so the server
 * branch of IsMessageAllowed was never exercised. The tests below drive a
 * server endpoint to cover its pre-authentication message gate. */

/* Reject connection-protocol messages on the server before user
 * authentication completes. */
static void TestServerChannelBlockedBeforeAuth(WOLFSSH* ssh)
{
    int allowed;

    ResetSession(ssh);
    /* The state just below the auth-complete boundary
     * (ACCEPT_SERVER_USERAUTH_SENT). */
    ssh->acceptState = ACCEPT_CLIENT_USERAUTH_DONE;

    allowed = wolfSSH_TestIsMessageAllowed(ssh, MSGID_CHANNEL_OPEN,
            WS_MSG_RECV);
    AssertFalse(allowed);

    allowed = wolfSSH_TestIsMessageAllowed(ssh, MSGID_GLOBAL_REQUEST,
            WS_MSG_RECV);
    AssertFalse(allowed);
}


/* Allow connection-protocol messages on the server once user authentication
 * completes. Pins the acceptState boundary against a relaxed comparison. */
static void TestServerChannelAllowedAfterAuth(WOLFSSH* ssh)
{
    int allowed;

    ResetSession(ssh);
    ssh->acceptState = ACCEPT_SERVER_USERAUTH_SENT;

    allowed = wolfSSH_TestIsMessageAllowed(ssh, MSGID_CHANNEL_OPEN,
            WS_MSG_RECV);
    AssertTrue(allowed);

    allowed = wolfSSH_TestIsMessageAllowed(ssh, MSGID_GLOBAL_REQUEST,
            WS_MSG_RECV);
    AssertTrue(allowed);
}


/* Reject the user auth request while the server is still keying, then accept
 * it once keyed. Pins the pre-keyed message-range bound. */
static void TestServerUserauthBlockedBeforeKeyed(WOLFSSH* ssh)
{
    int allowed;

    ResetSession(ssh);
    ssh->acceptState = ACCEPT_SERVER_KEXINIT_SENT;

    allowed = wolfSSH_TestIsMessageAllowed(ssh, MSGID_USERAUTH_REQUEST,
            WS_MSG_RECV);
    AssertFalse(allowed);

    ssh->acceptState = ACCEPT_CLIENT_USERAUTH_DONE;

    allowed = wolfSSH_TestIsMessageAllowed(ssh, MSGID_USERAUTH_REQUEST,
            WS_MSG_RECV);
    AssertTrue(allowed);
}


/* Keyed is not enough: userauth waits for the service request. */
static void TestServerUserauthBlockedBeforeServiceRequest(WOLFSSH* ssh)
{
    ResetSession(ssh);
    ssh->acceptState = ACCEPT_KEYED;

    AssertFalse(wolfSSH_TestIsMessageAllowed(ssh, MSGID_USERAUTH_REQUEST,
            WS_MSG_RECV));
    AssertFalse(wolfSSH_TestIsMessageAllowed(ssh,
            MSGID_USERAUTH_INFO_RESPONSE, WS_MSG_RECV));

    ssh->acceptState = ACCEPT_CLIENT_USERAUTH_REQUEST_DONE;

    AssertTrue(wolfSSH_TestIsMessageAllowed(ssh, MSGID_USERAUTH_REQUEST,
            WS_MSG_RECV));
    AssertTrue(wolfSSH_TestIsMessageAllowed(ssh,
            MSGID_USERAUTH_INFO_RESPONSE, WS_MSG_RECV));
}


/* One packet fed to a keyed but unauthenticated server. The cases below
 * differ only in the packet and the answer it draws. */
static void RunServerMsgIdAtKeyed(const byte* pkt, word32 pktSz,
        int expectRet, int expectErr, byte expectReplyMsgId,
        int expectDisconnected)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    MemIo io;
    byte out[256];

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    AssertNotNull(ctx);
    wolfSSH_SetIORecv(ctx, MemRecv);
    wolfSSH_SetIOSend(ctx, MemSend);

    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);

    MemIoInit(&io, (byte*)pkt, pktSz, out, sizeof(out));
    wolfSSH_SetIOReadCtx(ssh, &io);
    wolfSSH_SetIOWriteCtx(ssh, &io);

    /* Past the key exchange, short of user auth being answered. */
    ssh->acceptState = ACCEPT_KEYED;

    AssertIntEQ(wolfSSH_TestDoReceive(ssh), expectRet);
    AssertIntEQ(ssh->error, expectErr);
    /* Nothing the filter refuses may leave a channel behind. */
    AssertNull(ssh->channelList);
    AssertIntEQ(ssh->channelListSz, 0);
    AssertTrue(io.outSz > 0);
    AssertIntEQ(ParseMsgId(io.out, io.outSz), expectReplyMsgId);
    AssertIntEQ(ssh->disconnected != 0, expectDisconnected);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}


/* The case RFC 4252 section 6 names: an id of 80 or higher before user auth.
 * Keyed, so the post-userauth limit rejects it, not the pre-keyed range. */
static void TestServerHighMsgIdBeforeAuthDisconnects(void)
{
    byte pkt[256];
    word32 pktSz;

    pktSz = BuildChannelOpenPacket("session", 0, 131072, 16384, NULL, 0,
            pkt, sizeof(pkt));

    RunServerMsgIdAtKeyed(pkt, pktSz, WS_FATAL_ERROR, WS_MSGID_NOT_ALLOWED_E,
            MSGID_DISCONNECT, 1);
}


/* Id 79 is refused too, but it is unimplemented and below 80, so RFC 4253
 * section 11.4 rules: UNIMPLEMENTED, and the session lives. */
static void TestServerUnknownMsgIdBeforeAuthUnimplemented(void)
{
    byte pkt[256];
    word32 pktSz;

    pktSz = WrapPacket(79, NULL, 0, pkt, sizeof(pkt));

    RunServerMsgIdAtKeyed(pkt, pktSz, WS_SUCCESS, WS_SUCCESS,
            MSGID_UNIMPLEMENTED, 0);
}


/* Below 80 the dispatch decides: 53 has a case, so it disconnects where
 * 79 does not. */
static void TestServerKnownAuthMsgIdBeforeAuthDisconnects(void)
{
    byte pkt[256];
    word32 pktSz;

    pktSz = WrapPacket(MSGID_USERAUTH_BANNER, NULL, 0, pkt, sizeof(pkt));

    RunServerMsgIdAtKeyed(pkt, pktSz, WS_FATAL_ERROR, WS_MSGID_NOT_ALLOWED_E,
            MSGID_DISCONNECT, 1);
}


/* At 80 and above the range decides instead: id 200 disconnects though
 * nothing dispatches it. */
static void TestServerUnknownHighMsgIdBeforeAuthDisconnects(void)
{
    byte pkt[256];
    word32 pktSz;

    pktSz = WrapPacket(200, NULL, 0, pkt, sizeof(pkt));

    RunServerMsgIdAtKeyed(pkt, pktSz, WS_FATAL_ERROR, WS_MSGID_NOT_ALLOWED_E,
            MSGID_DISCONNECT, 1);
}


/* Reject the user auth messages that only the server sends, while still
 * accepting the keyboard-interactive info response that it receives. */
static void TestServerOnlyUserauthMsgsBlocked(WOLFSSH* ssh)
{
    int allowed;

    ResetSession(ssh);
    ssh->acceptState = ACCEPT_CLIENT_USERAUTH_DONE;

    allowed = wolfSSH_TestIsMessageAllowed(ssh, MSGID_USERAUTH_FAILURE,
            WS_MSG_RECV);
    AssertFalse(allowed);

    allowed = wolfSSH_TestIsMessageAllowed(ssh, MSGID_USERAUTH_SUCCESS,
            WS_MSG_RECV);
    AssertFalse(allowed);

    allowed = wolfSSH_TestIsMessageAllowed(ssh, MSGID_USERAUTH_INFO_RESPONSE,
            WS_MSG_RECV);
    AssertTrue(allowed);
}


/* Reject the key exchange messages that only the server sends. */
static void TestServerOnlyKexMsgsBlocked(WOLFSSH* ssh)
{
    int allowed;

    ResetSession(ssh);
    /* The peer's KEXINIT has landed, its GEX request has not. */
    ssh->acceptState = ACCEPT_SERVER_KEXINIT_SENT;
    ssh->isKeying = WOLFSSH_PEER_IS_KEYING;
    ssh->handshake = AllocHandshake(ssh);
    ssh->handshake->kexId = ID_DH_GEX_SHA256;
    /* The server expects no particular message yet, so the expectMsgId
     * check cannot catch these, the role check has to. */
    AssertIntEQ(ssh->handshake->expectMsgId, MSGID_NONE);

    allowed = wolfSSH_TestIsMessageAllowed(ssh, MSGID_KEXDH_GEX_GROUP,
            WS_MSG_RECV);
    AssertFalse(allowed);
    AssertIntEQ(ssh->error, WS_MSGID_NOT_ALLOWED_E);

    ssh->error = 0;
    allowed = wolfSSH_TestIsMessageAllowed(ssh, MSGID_KEXDH_GEX_REPLY,
            WS_MSG_RECV);
    AssertFalse(allowed);
    AssertIntEQ(ssh->error, WS_MSGID_NOT_ALLOWED_E);

    /* The message a conformant client sends in this state is unaffected. */
    ssh->error = 0;
    allowed = wolfSSH_TestIsMessageAllowed(ssh, MSGID_KEXDH_GEX_REQUEST,
            WS_MSG_RECV);
    AssertTrue(allowed);
    AssertIntEQ(ssh->error, WS_SUCCESS);

    /* 32 sits between the two blocked ids and has to stay allowed. Assert
     * it where the server actually expects it, once it has sent the
     * group. */
    ssh->error = 0;
    ssh->handshake->expectMsgId = MSGID_KEXDH_GEX_INIT;
    allowed = wolfSSH_TestIsMessageAllowed(ssh, MSGID_KEXDH_GEX_INIT,
            WS_MSG_RECV);
    AssertTrue(allowed);
    AssertIntEQ(ssh->handshake->expectMsgId, MSGID_NONE);

    /* Same answer during a rekey on an established session. The pre-keyed
     * range check does not run this far along, so a check placed there
     * would leave this window open. */
    ssh->error = 0;
    ssh->acceptState = ACCEPT_CLIENT_SESSION_ESTABLISHED;

    allowed = wolfSSH_TestIsMessageAllowed(ssh, MSGID_KEXDH_GEX_GROUP,
            WS_MSG_RECV);
    AssertFalse(allowed);
    AssertIntEQ(ssh->error, WS_MSGID_NOT_ALLOWED_E);

    ssh->error = 0;
    allowed = wolfSSH_TestIsMessageAllowed(ssh, MSGID_KEXDH_GEX_REPLY,
            WS_MSG_RECV);
    AssertFalse(allowed);
    AssertIntEQ(ssh->error, WS_MSGID_NOT_ALLOWED_E);
}


/* The server accepts a service request only once keyed, and never accepts
 * the service accept that only it sends. */
static void TestServerServiceRequestStateGated(WOLFSSH* ssh)
{
    int allowed;

    ResetSession(ssh);
    ssh->acceptState = ACCEPT_KEYED;

    allowed = wolfSSH_TestIsMessageAllowed(ssh, MSGID_SERVICE_REQUEST,
            WS_MSG_RECV);
    AssertTrue(allowed);

    ssh->acceptState = ACCEPT_SERVER_KEXINIT_SENT;

    allowed = wolfSSH_TestIsMessageAllowed(ssh, MSGID_SERVICE_REQUEST,
            WS_MSG_RECV);
    AssertFalse(allowed);

    allowed = wolfSSH_TestIsMessageAllowed(ssh, MSGID_SERVICE_ACCEPT,
            WS_MSG_RECV);
    AssertFalse(allowed);
    /* Of the messages exercised here, only SERVICE_ACCEPT sets an error
     * on reject. */
    AssertIntEQ(ssh->error, WS_MSGID_NOT_ALLOWED_E);
}


/* Drive the receive path with a SERVICE_REQUEST arriving mid-rekey.
 * acceptState sits at ACCEPT_KEYED throughout, so only isKeying catches
 * it. */
static void TestServerServiceRequestRejectedDuringKeying(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    MemIo io;
    byte payload[64];
    byte pkt[128];
    byte out[128];
    word32 pktSz;
    word32 idx = 0;

    idx = AppendString(payload, sizeof(payload), idx, "ssh-userauth");
    pktSz = WrapPacket(MSGID_SERVICE_REQUEST, payload, idx, pkt, sizeof(pkt));

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    AssertNotNull(ctx);
    wolfSSH_SetIORecv(ctx, MemRecv);
    wolfSSH_SetIOSend(ctx, MemSend);

    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);

    MemIoInit(&io, pkt, pktSz, out, sizeof(out));
    wolfSSH_SetIOReadCtx(ssh, &io);
    wolfSSH_SetIOWriteCtx(ssh, &io);

    ssh->acceptState = ACCEPT_KEYED;
    /* The peer's rekey KEXINIT arrived, its NEWKEYS has not. */
    ssh->isKeying = WOLFSSH_PEER_IS_KEYING;

    AssertIntEQ(wolfSSH_TestDoReceive(ssh), WS_FATAL_ERROR);
    AssertIntEQ(ssh->error, WS_MSGID_NOT_ALLOWED_E);
    /* Not dispatched, so acceptState did not advance. */
    AssertIntEQ(ssh->clientState, CLIENT_BEGIN);
    AssertIntEQ(ssh->acceptState, ACCEPT_KEYED);
    /* Not silence: nothing answers the service request, but the peer is told
     * the session ended on a protocol error. */
    AssertTrue(io.outSz > 0);
    AssertIntEQ(ParseMsgId(io.out, io.outSz), MSGID_DISCONNECT);
    AssertTrue(ssh->disconnected);

    /* Allowed when only this side has started a rekey. */
    ssh->error = 0;
    ssh->isKeying = WOLFSSH_SELF_IS_KEYING;
    AssertTrue(wolfSSH_TestIsMessageAllowed(ssh, MSGID_SERVICE_REQUEST,
            WS_MSG_RECV));

    /* Allowed once the key exchange is done. */
    ssh->error = 0;
    ssh->isKeying = 0;
    AssertTrue(wolfSSH_TestIsMessageAllowed(ssh, MSGID_SERVICE_REQUEST,
            WS_MSG_RECV));

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}


/* RFC 4253 section 7.1: refused from a keying client, taken otherwise. The
 * send direction is unaffected. */
static void TestServerPeerKeyingBlocksNonTransport(void)
{
    static const byte connMsgs[] = {
        MSGID_GLOBAL_REQUEST, MSGID_CHANNEL_OPEN, MSGID_CHANNEL_DATA,
        MSGID_CHANNEL_EOF, MSGID_CHANNEL_REQUEST, MSGIDLIMIT_CONN_MAX
    };
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    word32 i;

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    AssertNotNull(ctx);
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);

    for (i = 0; i < (word32)(sizeof(connMsgs) / sizeof(connMsgs[0])); i++) {
        ssh->acceptState = ACCEPT_CLIENT_SESSION_ESTABLISHED;

        ssh->error = 0;
        ssh->isKeying = WOLFSSH_PEER_IS_KEYING;
        AssertFalse(wolfSSH_TestIsMessageAllowed(ssh, connMsgs[i],
                WS_MSG_RECV));
        AssertIntEQ(ssh->error, WS_MSGID_NOT_ALLOWED_E);

        ssh->error = 0;
        ssh->isKeying = WOLFSSH_SELF_IS_KEYING;
        AssertTrue(wolfSSH_TestIsMessageAllowed(ssh, connMsgs[i],
                WS_MSG_RECV));
        ssh->isKeying = 0;
        AssertTrue(wolfSSH_TestIsMessageAllowed(ssh, connMsgs[i],
                WS_MSG_RECV));
        AssertIntEQ(ssh->error, 0);
    }

    /* The user auth request, between the service accept and the reply. */
    ssh->acceptState = ACCEPT_SERVER_USERAUTH_ACCEPT_SENT;
    ssh->error = 0;
    ssh->isKeying = WOLFSSH_PEER_IS_KEYING;
    AssertFalse(wolfSSH_TestIsMessageAllowed(ssh, MSGID_USERAUTH_REQUEST,
            WS_MSG_RECV));
    AssertIntEQ(ssh->error, WS_MSGID_NOT_ALLOWED_E);
    ssh->error = 0;
    ssh->isKeying = WOLFSSH_SELF_IS_KEYING;
    AssertTrue(wolfSSH_TestIsMessageAllowed(ssh, MSGID_USERAUTH_REQUEST,
            WS_MSG_RECV));

    ssh->acceptState = ACCEPT_CLIENT_SESSION_ESTABLISHED;
    ssh->error = 0;
    ssh->isKeying = WOLFSSH_PEER_IS_KEYING;
    AssertTrue(wolfSSH_TestIsMessageAllowed(ssh, MSGID_CHANNEL_EOF,
            WS_MSG_SEND));
    AssertIntEQ(ssh->error, 0);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}


/* GitHub issue 1381, sequence 2: a USERAUTH_REQUEST mid-rekey disconnects. */
static void TestServerUserAuthRequestRejectedDuringKeying(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    MemIo io;
    byte payload[128];
    byte pkt[192];
    byte out[128];
    word32 pktSz;
    word32 idx = 0;

    idx = AppendString(payload, sizeof(payload), idx, "jill");
    idx = AppendString(payload, sizeof(payload), idx, "ssh-connection");
    idx = AppendString(payload, sizeof(payload), idx, "none");
    pktSz = WrapPacket(MSGID_USERAUTH_REQUEST, payload, idx, pkt, sizeof(pkt));

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    AssertNotNull(ctx);
    wolfSSH_SetIORecv(ctx, MemRecv);
    wolfSSH_SetIOSend(ctx, MemSend);

    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);

    MemIoInit(&io, pkt, pktSz, out, sizeof(out));
    wolfSSH_SetIOReadCtx(ssh, &io);
    wolfSSH_SetIOWriteCtx(ssh, &io);

    ssh->acceptState = ACCEPT_SERVER_USERAUTH_ACCEPT_SENT;
    ssh->isKeying = WOLFSSH_SELF_IS_KEYING | WOLFSSH_PEER_IS_KEYING;

    AssertIntEQ(wolfSSH_TestDoReceive(ssh), WS_FATAL_ERROR);
    AssertIntEQ(ssh->error, WS_MSGID_NOT_ALLOWED_E);
    AssertIntEQ(ssh->clientState, CLIENT_BEGIN);
    AssertTrue(io.outSz > 0);
    AssertIntEQ(ParseMsgId(io.out, io.outSz), MSGID_DISCONNECT);
    AssertTrue(ssh->disconnected);
    AssertIntEQ(ssh->keyingHold.length, 0);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}


/* A send the transport refuses discards the packet it had framed, and the
 * next send frames and writes its own data. */
static void TestFailedSendDiscardsQueuedPacket(void)
{
    ChannelOpenHarness harness;
    WOLFSSH_CHANNEL* channel;
    byte payload[16];

    InitChannelOpenHarness(&harness, NULL, 0);
    WMEMSET(payload, 'a', sizeof(payload));

    channel = ChannelNew(harness.ssh, ID_CHANTYPE_SESSION, 1024, 1024);
    AssertNotNull(channel);
    AssertIntEQ(ChannelUpdatePeer(channel, 0, 1024, 1024), WS_SUCCESS);
    AssertIntEQ(ChannelAppend(harness.ssh, channel), WS_SUCCESS);

    /* The transport blocks, so the packet stays framed and the caller is told
     * its data was taken. */
    harness.io.blockNext = 1;
    AssertIntEQ(wolfSSH_stream_send(harness.ssh, payload, sizeof(payload)),
            (int)sizeof(payload));
    AssertIntEQ(wolfSSH_OutputPending(harness.ssh), 1);

    /* The next call flushes that packet first, and this send fails outright,
     * so what it was flushing is thrown away. */
    harness.io.outSz = harness.io.outCap;
    AssertIntEQ(wolfSSH_stream_send(harness.ssh, payload, sizeof(payload)),
            WS_SOCKET_ERROR_E);

    AssertIntEQ(wolfSSH_OutputPending(harness.ssh), 0);

    /* With room again, a send reports its data taken only if it wrote it. */
    harness.io.outSz = 0;
    AssertIntEQ(wolfSSH_stream_send(harness.ssh, payload, sizeof(payload)),
            (int)sizeof(payload));
    AssertTrue(harness.io.outSz > 0);
    AssertIntEQ(wolfSSH_OutputPending(harness.ssh), 0);

    FreeChannelOpenHarness(&harness);
}

static void TestChannelOpenCallbackRejectSendsOpenFail(void)
{
    ChannelOpenHarness harness;
    byte in[128];
    word32 inSz;
    int ret;

    inSz = BuildChannelOpenPacket("session", 7, 0x4000, 0x8000,
            NULL, 0, in, sizeof(in));

    InitChannelOpenHarness(&harness, in, inSz);
    AssertIntEQ(wolfSSH_CTX_SetChannelOpenCb(harness.ctx, RejectChannelOpenCb),
            WS_SUCCESS);

    ret = DoReceive(harness.ssh);
    AssertChannelOpenFailResponse(&harness, ret);

    FreeChannelOpenHarness(&harness);
}

static void TestSecondSessionChannelRejected(void)
{
    ChannelOpenHarness harness;
    byte in1[128];
    byte in2[128];
    word32 in1Sz;
    word32 in2Sz;
    int ret;
#if WOLFSSH_MAX_CHANNELS < 2
    const word32 reason = OPEN_RESOURCE_SHORTAGE;
#else
    const word32 reason = OPEN_ADMINISTRATIVELY_PROHIBITED;
#endif

    in1Sz = BuildChannelOpenPacket("session", 7, 0x4000, 0x8000,
            NULL, 0, in1, sizeof(in1));
    in2Sz = BuildChannelOpenPacket("session", 8, 0x4000, 0x8000,
            NULL, 0, in2, sizeof(in2));

    InitChannelOpenHarness(&harness, in1, in1Sz);

    /* First channel open must succeed */
    ret = DoReceive(harness.ssh);
    AssertIntEQ(ret, WS_SUCCESS);
    AssertIntEQ(harness.io.inOff, harness.io.inSz);
    AssertTrue(harness.io.outSz > 0);
    AssertIntEQ(ParseMsgId(harness.io.out, harness.io.outSz),
            MSGID_CHANNEL_OPEN_CONF);
    AssertIntEQ(harness.ssh->channelListSz, 1);

    /* Repoint input and rewind outSz so the second response writes from offset 0.
     * io.out and outCap need no change - both still refer to harness.out[256]. */
    harness.io.in    = in2;
    harness.io.inSz  = in2Sz;
    harness.io.inOff = 0;
    harness.io.outSz = 0;

    /* Second session channel open must be rejected */
    ret = DoReceive(harness.ssh);
    AssertIntEQ(ret, WS_SUCCESS);
    AssertIntEQ(harness.io.inOff, harness.io.inSz);
    AssertTrue(harness.io.outSz > 0);
    AssertIntEQ(ParseMsgId(harness.io.out, harness.io.outSz),
            MSGID_CHANNEL_OPEN_FAIL);
    AssertIntEQ(ParseChannelOpenFailRecipient(harness.io.out, harness.io.outSz),
            8); /* RFC 4254 5.1: server must echo the peer's channel ID */
    AssertIntEQ(ParseChannelOpenFailReason(harness.io.out, harness.io.outSz),
            reason);
    AssertIntEQ(harness.ssh->channelListSz, 1); /* original channel intact */

    FreeChannelOpenHarness(&harness);
}

/* Records the username the auth callback was invoked with, so a test can prove
 * which identity a userauth request bound to. */
static char authCbUserName[64];
static word32 authCbUserNameSz;
static int authCbInvoked;

static void ResetAuthCbRecord(void)
{
    WMEMSET(authCbUserName, 0, sizeof(authCbUserName));
    authCbUserNameSz = 0;
    authCbInvoked = 0;
}

static int RecordUserAuthCb(byte authType, WS_UserAuthData* authData, void* ctx)
{
    (void)ctx;
#ifndef WOLFSSH_KEYBOARD_INTERACTIVE
    (void)authType;
#endif

#ifdef WOLFSSH_KEYBOARD_INTERACTIVE
    if (authType == WOLFSSH_USERAUTH_KEYBOARD_SETUP) {
        static byte kbPrompt[] = "Password: ";
        static byte* kbPrompts[1];
        static word32 kbPromptLengths[1];
        static byte kbPromptEcho[1];

        kbPrompts[0] = kbPrompt;
        kbPromptLengths[0] = (word32)sizeof(kbPrompt) - 1;
        kbPromptEcho[0] = 0;
        authData->sf.keyboard.promptCount = 1;
        authData->sf.keyboard.prompts = kbPrompts;
        authData->sf.keyboard.promptLengths = kbPromptLengths;
        authData->sf.keyboard.promptEcho = kbPromptEcho;
        authData->sf.keyboard.promptName = NULL;
        authData->sf.keyboard.promptInstruction = NULL;
        authData->sf.keyboard.promptLanguage = NULL;
        return WOLFSSH_USERAUTH_SUCCESS;
    }
#endif

    authCbInvoked = 1;
    authCbUserNameSz = authData->usernameSz;
    if (authCbUserNameSz >= (word32)sizeof(authCbUserName))
        authCbUserNameSz = (word32)sizeof(authCbUserName) - 1;
    if (authData->username != NULL && authCbUserNameSz > 0)
        WMEMCPY(authCbUserName, authData->username, authCbUserNameSz);
    authCbUserName[authCbUserNameSz] = '\0';

#ifdef WOLFSSH_KEYBOARD_INTERACTIVE
    if (authType == WOLFSSH_USERAUTH_KEYBOARD)
        return WOLFSSH_USERAUTH_SUCCESS;
#endif
    /* Reject other methods so the connection stays up for the next request
     * without completing authentication. */
    return WOLFSSH_USERAUTH_INVALID_PASSWORD;
}

static word32 BuildUserAuthPasswordRequest(const char* user, const char* pw,
        byte* out, word32 outSz)
{
    byte payload[256];
    word32 idx = 0;

    idx = AppendString(payload, sizeof(payload), idx, user);
    idx = AppendString(payload, sizeof(payload), idx, "ssh-connection");
    idx = AppendString(payload, sizeof(payload), idx, "password");
    idx = AppendByte(payload, sizeof(payload), idx, 0); /* not changing pw */
    idx = AppendString(payload, sizeof(payload), idx, pw);

    return WrapPacket(MSGID_USERAUTH_REQUEST, payload, idx, out, outSz);
}

/* Drive a userauth request against a fresh in-memory server harness. The accept
 * state is rewound to before userauth completes so USERAUTH_REQUEST and
 * USERAUTH_INFO_RESPONSE are accepted by the message filter. */
static void InitUserAuthHarness(ChannelOpenHarness* harness,
        byte* in, word32 inSz)
{
    InitChannelOpenHarness(harness, in, inSz);
    wolfSSH_SetUserAuth(harness->ctx, RecordUserAuthCb);
    harness->ssh->acceptState = ACCEPT_SERVER_USERAUTH_ACCEPT_SENT;
}

/* Builds a plaintext SSH_MSG_CHANNEL_OPEN_CONFIRMATION. */
static word32 BuildChannelOpenConfPacket(word32 recipientChannelId,
        word32 senderChannelId, word32 initialWindowSz, word32 maxPacketSz,
        byte* out, word32 outSz)
{
    byte payload[32];
    word32 idx = 0;

    idx = AppendUint32(payload, sizeof(payload), idx, recipientChannelId);
    idx = AppendUint32(payload, sizeof(payload), idx, senderChannelId);
    idx = AppendUint32(payload, sizeof(payload), idx, initialWindowSz);
    idx = AppendUint32(payload, sizeof(payload), idx, maxPacketSz);

    return WrapPacket(MSGID_CHANNEL_OPEN_CONF, payload, idx, out, outSz);
}

/* Builds a plaintext SSH_MSG_CHANNEL_OPEN_FAILURE with an empty language
 * tag, which is what every sender in the tree emits. */
static word32 BuildChannelOpenFailPacket(word32 recipientChannelId,
        word32 reasonId, const char* desc, byte* out, word32 outSz)
{
    byte payload[128];
    word32 idx = 0;

    idx = AppendUint32(payload, sizeof(payload), idx, recipientChannelId);
    idx = AppendUint32(payload, sizeof(payload), idx, reasonId);
    idx = AppendString(payload, sizeof(payload), idx, desc);
    idx = AppendString(payload, sizeof(payload), idx, "");

    return WrapPacket(MSGID_CHANNEL_OPEN_FAIL, payload, idx, out, outSz);
}

/* What the open-response callbacks saw. File scope rather than reached
 * through the callback ctx, so a zero reading means the hook did not run and
 * cannot instead mean the ctx stopped being delivered. Each hook has its own
 * count, so a test can tell which one ran. The harness's first channel has
 * id 0, so the recorded id starts at a value no channel can have. */
#define REGRESS_NO_CHANNEL ((word32)-1)
static int openConfCbCalls;
static int openFailCbCalls;
static word32 openRespCbChannel;
static void* openRespCbCtx;
static word32 openConfCbPeerChannel;
static word32 openConfCbPeerWindowSz;
static word32 openConfCbPeerMaxPacketSz;
static word32 openFailCbListSz;
static int openRespCbReturn;

static int RecordingChannelOpenConfCb(WOLFSSH_CHANNEL* channel, void* ctx)
{
    AssertNotNull(channel);
    openConfCbCalls++;
    openRespCbChannel = channel->channel;
    openRespCbCtx = ctx;
    openConfCbPeerChannel = channel->peerChannel;
    openConfCbPeerWindowSz = channel->peerWindowSz;
    openConfCbPeerMaxPacketSz = channel->peerMaxPacketSz;

    return openRespCbReturn;
}

static int RecordingChannelOpenFailCb(WOLFSSH_CHANNEL* channel, void* ctx)
{
    AssertNotNull(channel);
    AssertNotNull(channel->ssh);
    openFailCbCalls++;
    openRespCbChannel = channel->channel;
    openRespCbCtx = ctx;
    openFailCbListSz = channel->ssh->channelListSz;

    return openRespCbReturn;
}

/* Seeds an unconfirmed channel of our own, the state a channel is in while
 * its open is outstanding and the only state the open responses apply to. */
static WOLFSSH_CHANNEL* SeedUnconfirmedChannel(ChannelOpenHarness* harness)
{
    WOLFSSH_CHANNEL* channel;

    channel = ChannelNew(harness->ssh, ID_CHANTYPE_SESSION, 1024, 1024);
    AssertNotNull(channel);
    AssertIntEQ(ChannelAppend(harness->ssh, channel), WS_SUCCESS);

    return channel;
}

/* Registers both open-response hooks, set to return cbReturn, and seeds the
 * outstanding channel. */
static WOLFSSH_CHANNEL* SeedOpenRespHarness(ChannelOpenHarness* harness,
        void* cbCtx, int cbReturn)
{
    openConfCbCalls = 0;
    openFailCbCalls = 0;
    openRespCbChannel = REGRESS_NO_CHANNEL;
    openRespCbCtx = NULL;
    openConfCbPeerChannel = 0;
    openConfCbPeerWindowSz = 0;
    openConfCbPeerMaxPacketSz = 0;
    openFailCbListSz = 0;
    openRespCbReturn = cbReturn;

    InitChannelOpenHarness(harness, NULL, 0);
    AssertIntEQ(wolfSSH_CTX_SetChannelOpenRespCb(harness->ctx,
                RecordingChannelOpenConfCb, RecordingChannelOpenFailCb),
            WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetChannelOpenCtx(harness->ssh, cbCtx), WS_SUCCESS);

    return SeedUnconfirmedChannel(harness);
}

/* The confirmation callback is the application's only notice that a channel
 * it opened is usable, and it runs with the peer's parameters already
 * recorded. */
static void TestChannelOpenConfCallbackRuns(void)
{
    ChannelOpenHarness harness;
    WOLFSSH_CHANNEL* channel;
    byte in[64];
    word32 inSz;
    word32 selfChannelId;
    int cbCtx = 0;
    int ret;

    channel = SeedOpenRespHarness(&harness, &cbCtx, WS_SUCCESS);
    selfChannelId = channel->channel;

    inSz = BuildChannelOpenConfPacket(selfChannelId, 7, 0x4000, 0x8000,
            in, sizeof(in));
    RepointHarnessInput(&harness, in, inSz);

    ret = DoReceive(harness.ssh);
    AssertIntEQ(ret, WS_SUCCESS);
    AssertIntEQ(harness.io.inOff, harness.io.inSz);
    AssertIntEQ(openConfCbCalls, 1);
    AssertIntEQ(openFailCbCalls, 0);
    AssertIntEQ(openRespCbChannel, selfChannelId);
    AssertTrue(openRespCbCtx == &cbCtx);

    /* Read in the callback: the peer's numbers are already in place when it
     * runs, not merely by the time DoReceive() returns. */
    AssertIntEQ(openConfCbPeerChannel, 7);
    AssertIntEQ(openConfCbPeerWindowSz, 0x4000);
    AssertIntEQ(openConfCbPeerMaxPacketSz, 0x8000);

    FreeChannelOpenHarness(&harness);
}

/* The failure callback runs while the channel is still findable, since it is
 * removed immediately afterward and the application would otherwise have no
 * way to tell which open was refused. */
static void TestChannelOpenFailCallbackRuns(void)
{
    ChannelOpenHarness harness;
    WOLFSSH_CHANNEL* channel;
    byte in[128];
    word32 inSz;
    word32 selfChannelId;
    int cbCtx = 0;
    int ret;

    channel = SeedOpenRespHarness(&harness, &cbCtx, WS_SUCCESS);
    selfChannelId = channel->channel;

    inSz = BuildChannelOpenFailPacket(selfChannelId,
            OPEN_ADMINISTRATIVELY_PROHIBITED, "no", in, sizeof(in));
    RepointHarnessInput(&harness, in, inSz);

    /* DoReceive() reports WS_CHANOPEN_FAILED through ssh->error; only the
     * statuses it can resume from come back as themselves. */
    ret = DoReceive(harness.ssh);
    AssertIntEQ(ret, WS_FATAL_ERROR);
    AssertIntEQ(wolfSSH_get_error(harness.ssh), WS_CHANOPEN_FAILED);
    AssertIntEQ(harness.io.inOff, harness.io.inSz);
    AssertIntEQ(openFailCbCalls, 1);
    AssertIntEQ(openConfCbCalls, 0);
    AssertIntEQ(openRespCbChannel, selfChannelId);
    AssertTrue(openRespCbCtx == &cbCtx);
    /* Still on the list when the callback ran, gone by the time the caller
     * is told. */
    AssertIntEQ(openFailCbListSz, 1);
    AssertIntEQ(harness.ssh->channelListSz, 0);

    FreeChannelOpenHarness(&harness);
}

/* A confirm callback that returns an error fails the receive with that
 * error, and the open is not marked done: the session state and default
 * peer channel stay as they were. */
static void TestChannelOpenConfCallbackRejects(void)
{
    ChannelOpenHarness harness;
    WOLFSSH_CHANNEL* channel;
    byte in[64];
    word32 inSz;
    word32 defaultPeerChannelId;
    int serverState;
    int cbCtx = 0;
    int ret;

    channel = SeedOpenRespHarness(&harness, &cbCtx, WS_BAD_ARGUMENT);
    serverState = harness.ssh->serverState;
    defaultPeerChannelId = harness.ssh->defaultPeerChannelId;

    inSz = BuildChannelOpenConfPacket(channel->channel, 7, 0x4000, 0x8000,
            in, sizeof(in));
    RepointHarnessInput(&harness, in, inSz);

    ret = DoReceive(harness.ssh);
    AssertIntEQ(ret, WS_FATAL_ERROR);
    AssertIntEQ(wolfSSH_get_error(harness.ssh), WS_BAD_ARGUMENT);
    AssertIntEQ(harness.io.inOff, harness.io.inSz);
    AssertIntEQ(openConfCbCalls, 1);
    AssertIntEQ(harness.ssh->serverState, serverState);
    AssertIntEQ(harness.ssh->defaultPeerChannelId, defaultPeerChannelId);

    FreeChannelOpenHarness(&harness);
}

/* A failure callback that returns an error is reported in place of
 * WS_CHANOPEN_FAILED, and the refused channel is left on the list for the
 * application to retire. */
static void TestChannelOpenFailCallbackRejects(void)
{
    ChannelOpenHarness harness;
    WOLFSSH_CHANNEL* channel;
    byte in[128];
    word32 inSz;
    int cbCtx = 0;
    int ret;

    channel = SeedOpenRespHarness(&harness, &cbCtx, WS_BAD_ARGUMENT);

    inSz = BuildChannelOpenFailPacket(channel->channel,
            OPEN_ADMINISTRATIVELY_PROHIBITED, "no", in, sizeof(in));
    RepointHarnessInput(&harness, in, inSz);

    ret = DoReceive(harness.ssh);
    AssertIntEQ(ret, WS_FATAL_ERROR);
    AssertIntEQ(wolfSSH_get_error(harness.ssh), WS_BAD_ARGUMENT);
    AssertIntEQ(harness.io.inOff, harness.io.inSz);
    AssertIntEQ(openFailCbCalls, 1);
    AssertIntEQ(harness.ssh->channelListSz, 1);

    FreeChannelOpenHarness(&harness);
}

/* RFC 4254 5.1: the open responses answer an open of ours that is still
 * outstanding. A confirmed channel has none, so a confirmation would rewrite
 * the peer's id and window and a failure would drop the channel without the
 * close handshake. Either one is a protocol error. */
static void TestChannelOpenRespOnConfirmedChannelRefused(void)
{
    ChannelOpenHarness harness;
    WOLFSSH_CHANNEL* channel;
    byte in[128];
    word32 inSz;
    int cbCtx = 0;
    int isFail;

    for (isFail = 0; isFail < 2; isFail++) {
        channel = SeedOpenRespHarness(&harness, &cbCtx, WS_SUCCESS);
        AssertIntEQ(ChannelUpdatePeer(channel, 5, 0x100, 0x200), WS_SUCCESS);

        if (isFail)
            inSz = BuildChannelOpenFailPacket(channel->channel,
                    OPEN_ADMINISTRATIVELY_PROHIBITED, "no", in, sizeof(in));
        else
            inSz = BuildChannelOpenConfPacket(channel->channel, 7, 0x4000,
                    0x8000, in, sizeof(in));
        RepointHarnessInput(&harness, in, inSz);

        AssertIntEQ(DoReceive(harness.ssh), WS_FATAL_ERROR);
        AssertIntEQ(wolfSSH_get_error(harness.ssh), WS_INVALID_STATE_E);
        AssertIntEQ(openConfCbCalls, 0);
        AssertIntEQ(openFailCbCalls, 0);
        AssertIntEQ(harness.ssh->channelListSz, 1);
        AssertIntEQ(channel->peerChannel, 5);
        AssertIntEQ(channel->peerWindowSz, 0x100);
        AssertIntEQ(channel->peerMaxPacketSz, 0x200);
        AssertTrue(harness.io.outSz > 0);
        AssertIntEQ(ParseMsgId(harness.io.out, harness.io.outSz),
                MSGID_DISCONNECT);

        FreeChannelOpenHarness(&harness);
    }
}

/* A confirmation reusing a held peer id is refused. An unconfirmed channel
 * holds no id. */
static void TestChannelOpenConfReusedPeerIdRefused(void)
{
    ChannelOpenHarness harness;
    WOLFSSH_CHANNEL* first;
    WOLFSSH_CHANNEL* second;
    byte in[64];
    word32 inSz;
    int cbCtx = 0;

    first = SeedOpenRespHarness(&harness, &cbCtx, WS_SUCCESS);
    second = SeedUnconfirmedChannel(&harness);
    AssertIntEQ(second->peerChannel, 0);

    inSz = BuildChannelOpenConfPacket(first->channel, 0, 0x4000, 0x8000,
            in, sizeof(in));
    RepointHarnessInput(&harness, in, inSz);
    AssertIntEQ(DoReceive(harness.ssh), WS_SUCCESS);
    AssertIntEQ(openConfCbCalls, 1);

    inSz = BuildChannelOpenConfPacket(second->channel, 0, 0x4000, 0x8000,
            in, sizeof(in));
    AssertPeerChannelReuseRefused(&harness, in, inSz);
    AssertIntEQ(openConfCbCalls, 1);
    AssertFalse(second->openConfirmed);

    FreeChannelOpenHarness(&harness);
}

/* What the close callback saw, including whether the channel was still on
 * the list when it ran. */
static int closeCbCalls;
static word32 closeCbChannel;
static void* closeCbCtx;
static word32 closeCbListSz;
static int closeCbReturn;

static int RecordingChannelCloseCb(WOLFSSH_CHANNEL* channel, void* ctx)
{
    AssertNotNull(channel);
    AssertNotNull(channel->ssh);
    closeCbCalls++;
    closeCbChannel = channel->channel;
    closeCbCtx = ctx;
    closeCbListSz = channel->ssh->channelListSz;

    return closeCbReturn;
}

/* Drives a peer close of a confirmed channel through the recording callback,
 * set to return cbReturn, and returns what DoReceive() reported. */
static int CloseThroughRecordingCb(ChannelOpenHarness* harness, void* cbCtx,
        int cbReturn, word32* selfChannelId)
{
    WOLFSSH_CHANNEL* channel;
    byte in[64];
    word32 inSz;
    int ret;

    closeCbCalls = 0;
    closeCbChannel = REGRESS_NO_CHANNEL;
    closeCbCtx = NULL;
    closeCbListSz = 0;
    closeCbReturn = cbReturn;

    InitChannelOpenHarness(harness, NULL, 0);
    AssertIntEQ(wolfSSH_CTX_SetChannelCloseCb(harness->ctx,
                RecordingChannelCloseCb), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetChannelCloseCtx(harness->ssh, cbCtx), WS_SUCCESS);

    channel = SeedUnconfirmedChannel(harness);
    *selfChannelId = channel->channel;
    AssertIntEQ(ChannelUpdatePeer(channel, 5, 1024, 1024), WS_SUCCESS);
    channel->openConfirmed = 1;

    inSz = BuildChannelClosePacket(*selfChannelId, in, sizeof(in));
    RepointHarnessInput(harness, in, inSz);

    ret = DoReceive(harness->ssh);
    AssertIntEQ(harness->io.inOff, harness->io.inSz);

    return ret;
}

/* The close callback is an application's only notice that a peer closed a
 * channel, and it has to run while the channel is still findable:
 * DoChannelClose() retires it a few lines later, and after that there is
 * nothing left to name. */
static void TestChannelCloseCallbackRuns(void)
{
    ChannelOpenHarness harness;
    word32 selfChannelId;
    int cbCtx = 0;
    int ret;

    ret = CloseThroughRecordingCb(&harness, &cbCtx, WS_SUCCESS,
            &selfChannelId);
    AssertIntEQ(ret, WS_CHANNEL_CLOSED);
    AssertIntEQ(closeCbCalls, 1);
    AssertIntEQ(closeCbChannel, selfChannelId);
    AssertTrue(closeCbCtx == &cbCtx);
    AssertIntEQ(closeCbListSz, 1);

    /* And the channel is gone by the time the caller is told. */
    AssertIntEQ(harness.ssh->channelListSz, 0);

    FreeChannelOpenHarness(&harness);
}

/* The close callback's return is discarded: the peer has closed whatever
 * the application thinks, so the close completes either way. */
static void TestChannelCloseCallbackReturnIgnored(void)
{
    ChannelOpenHarness harness;
    word32 selfChannelId;
    int cbCtx = 0;
    int ret;

    ret = CloseThroughRecordingCb(&harness, &cbCtx, WS_BAD_ARGUMENT,
            &selfChannelId);
    AssertIntEQ(ret, WS_CHANNEL_CLOSED);
    AssertIntEQ(closeCbCalls, 1);
    AssertIntEQ(harness.ssh->channelListSz, 0);

    FreeChannelOpenHarness(&harness);
}

/* Builds a plaintext SSH_MSG_CHANNEL_REQUEST whose type-specific tail is a
 * single string, which is the shape of both "exec" and "subsystem". A NULL
 * "arg" leaves the tail off, which is the shape of "shell". */
static word32 BuildChannelStringRequestPacket(word32 recipientChannelId,
        const char* type, byte wantReply, const char* arg,
        byte* out, word32 outSz)
{
    byte payload[128];
    word32 idx = 0;

    idx = AppendUint32(payload, sizeof(payload), idx, recipientChannelId);
    idx = AppendString(payload, sizeof(payload), idx, type);
    idx = AppendByte(payload, sizeof(payload), idx, wantReply);
    if (arg != NULL) {
        idx = AppendString(payload, sizeof(payload), idx, arg);
    }

    return WrapPacket(MSGID_CHANNEL_REQUEST, payload, idx, out, outSz);
}

/* What a session request callback saw. */
static int sessionReqCbCalls;
static WS_SessionType sessionReqCbType;
static char sessionReqCbCommand[32];
static void* sessionReqCbCtx;
static int sessionReqCbReturn;

static int RecordingSessionReqCb(WOLFSSH_CHANNEL* channel, void* ctx)
{
    const char* command;

    sessionReqCbCalls++;
    sessionReqCbCtx = ctx;
    sessionReqCbCommand[0] = 0;

    if (channel != NULL) {
        sessionReqCbType = wolfSSH_ChannelGetSessionType(channel);
        command = wolfSSH_ChannelGetSessionCommand(channel);
        if (command != NULL) {
            WSTRNCPY(sessionReqCbCommand, command,
                    sizeof(sessionReqCbCommand) - 1);
            sessionReqCbCommand[sizeof(sessionReqCbCommand) - 1] = 0;
        }
    }

    return sessionReqCbReturn;
}

/* Drives one session request through a fresh harness, with the callback
 * returning cbReturn, and returns the message id the server answered with. */
static byte RunSessionRequest(const char* type, const char* arg, int cbReturn,
        WS_SessionType expectType)
{
    ChannelOpenHarness harness;
    WOLFSSH_CHANNEL* channel;
    byte in[128];
    word32 inSz;
    int cbCtx = 0;
    byte replyId;

    sessionReqCbCalls = 0;
    sessionReqCbType = WOLFSSH_SESSION_UNKNOWN;
    sessionReqCbCommand[0] = 0;
    sessionReqCbCtx = NULL;
    sessionReqCbReturn = cbReturn;

    InitChannelOpenHarness(&harness, NULL, 0);
    if (WSTRCMP(type, "exec") == 0) {
        AssertIntEQ(wolfSSH_CTX_SetChannelReqExecCb(harness.ctx,
                    RecordingSessionReqCb), WS_SUCCESS);
    }
    else {
        AssertIntEQ(wolfSSH_CTX_SetChannelReqSubsysCb(harness.ctx,
                    RecordingSessionReqCb), WS_SUCCESS);
    }
    AssertIntEQ(wolfSSH_SetChannelReqCtx(harness.ssh, &cbCtx), WS_SUCCESS);

    channel = SeedUnconfirmedChannel(&harness);
    AssertIntEQ(ChannelUpdatePeer(channel, 5, 1024, 1024), WS_SUCCESS);
    channel->openConfirmed = 1;

    inSz = BuildChannelStringRequestPacket(channel->channel, type, 1, arg,
            in, sizeof(in));
    RepointHarnessInput(&harness, in, inSz);

    AssertIntEQ(DoReceive(harness.ssh), WS_SUCCESS);
    AssertIntEQ(harness.io.inOff, harness.io.inSz);
    AssertIntEQ(sessionReqCbCalls, 1);
    AssertTrue(sessionReqCbCtx == &cbCtx);
    AssertIntEQ(sessionReqCbType, expectType);
    AssertIntEQ(WSTRCMP(sessionReqCbCommand, arg), 0);

    replyId = ParseMsgId(harness.io.out, harness.io.outSz);
    FreeChannelOpenHarness(&harness);

    return replyId;
}

/* The exec callback is the only place an application can vet a remote
 * command, and its return is what decides the reply on the wire.
 * DoChannelRequest() tests only for nonzero, so a bare 1 rejects the same
 * as a WS_ error. */
static void TestChannelReqExecCallbackRuns(void)
{
    AssertIntEQ(RunSessionRequest("exec", "ls", WS_SUCCESS,
                WOLFSSH_SESSION_EXEC), MSGID_CHANNEL_SUCCESS);
    AssertIntEQ(RunSessionRequest("exec", "ls", WS_BAD_ARGUMENT,
                WOLFSSH_SESSION_EXEC), MSGID_CHANNEL_FAILURE);
    AssertIntEQ(RunSessionRequest("exec", "ls", 1,
                WOLFSSH_SESSION_EXEC), MSGID_CHANNEL_FAILURE);
}

/* Same contract for the subsystem callback, which is how a server decides
 * whether to serve SFTP on a channel. */
static void TestChannelReqSubsysCallbackRuns(void)
{
    AssertIntEQ(RunSessionRequest("subsystem", "sftp", WS_SUCCESS,
                WOLFSSH_SESSION_SUBSYSTEM), MSGID_CHANNEL_SUCCESS);
    AssertIntEQ(RunSessionRequest("subsystem", "sftp", WS_BAD_ARGUMENT,
                WOLFSSH_SESSION_SUBSYSTEM), MSGID_CHANNEL_FAILURE);
    AssertIntEQ(RunSessionRequest("subsystem", "sftp", 1,
                WOLFSSH_SESSION_SUBSYSTEM), MSGID_CHANNEL_FAILURE);
}

/* Builds a plaintext SSH_MSG_GLOBAL_REQUEST with a raw type-specific
 * tail. */
/* What the generic request callbacks saw, and what they answer. The name
 * arrives as it was sent, so it is kept with its length and terminated
 * here for the checks that compare it as a string. */
static int anyReqCbCalls;
static char anyReqCbName[128];
static word32 anyReqCbNameSz;
static byte anyReqCbData[64];
static word32 anyReqCbDataSz;
static int anyReqCbWantReply;
static void* anyReqCbCtx;
static int anyReqCbReturn;

static void ResetAnyReqCb(int cbReturn)
{
    anyReqCbCalls = 0;
    anyReqCbName[0] = 0;
    anyReqCbNameSz = 0;
    anyReqCbDataSz = 0;
    anyReqCbWantReply = -1;
    anyReqCbCtx = NULL;
    anyReqCbReturn = cbReturn;
}

static void RecordAnyReq(const byte* name, word32 nameSz, const byte* data,
        word32 dataSz, void* ctx)
{
    anyReqCbCalls++;
    AssertNotNull(name); /* a name of no bytes is still a name */
    AssertTrue(nameSz < sizeof(anyReqCbName));
    anyReqCbNameSz = nameSz;
    if (nameSz > 0) {
        WMEMCPY(anyReqCbName, name, nameSz);
    }
    anyReqCbName[nameSz] = 0;
    anyReqCbDataSz = dataSz;
    if (dataSz > 0) {
        AssertTrue(dataSz <= sizeof(anyReqCbData));
        WMEMCPY(anyReqCbData, data, dataSz);
    }
    anyReqCbCtx = ctx;
}

static int RecordingChannelReqAnyCb(WOLFSSH_CHANNEL* channel,
        const byte* type, word32 typeSz, const byte* data, word32 dataSz,
        int wantReply, void* ctx)
{
    AssertNotNull(channel);
    RecordAnyReq(type, typeSz, data, dataSz, ctx);
    anyReqCbWantReply = wantReply;
    return anyReqCbReturn;
}

static int RecordingGlobalReqAnyCb(WOLFSSH* ssh, const byte* name,
        word32 nameSz, const byte* data, word32 dataSz, int wantReply,
        void* ctx)
{
    AssertNotNull(ssh);
    RecordAnyReq(name, nameSz, data, dataSz, ctx);
    anyReqCbWantReply = wantReply;
    return anyReqCbReturn;
}

/* What the older global request callback saw, and what it answers. Its
 * name buffer is the size of the one the library copies into, so a
 * truncated name fills it exactly. */
static int legacyGlobalReqCbCalls;
static char legacyGlobalReqCbName[80];
static word32 legacyGlobalReqCbNameSz;
static int legacyGlobalReqCbWantReply;
static void* legacyGlobalReqCbCtx;
static int legacyGlobalReqCbReturn;

static int RecordingGlobalReqCb(WOLFSSH* ssh, void* buf, word32 sz,
        int reply, void* ctx)
{
    (void)ssh;
    legacyGlobalReqCbCalls++;
    AssertNotNull(buf);
    legacyGlobalReqCbNameSz = sz;
    if (sz >= (word32)sizeof(legacyGlobalReqCbName))
        sz = (word32)sizeof(legacyGlobalReqCbName) - 1;
    WMEMCPY(legacyGlobalReqCbName, buf, sz);
    legacyGlobalReqCbName[sz] = 0;
    legacyGlobalReqCbWantReply = reply;
    legacyGlobalReqCbCtx = ctx;
    return legacyGlobalReqCbReturn;
}

/* A typed session callback that only counts, to show whether the generic
 * callback left the request to it. */
static int typedReqCbCalls;

static int CountingSessionReqCb(WOLFSSH_CHANNEL* channel, void* ctx)
{
    (void)channel;
    (void)ctx;
    typedReqCbCalls++;
    return 0;
}

/* Seeds a confirmed session channel on the harness, the state a channel is
 * in when requests arrive on it. */
static WOLFSSH_CHANNEL* SeedConfirmedSessionChannel(
        ChannelOpenHarness* harness)
{
    WOLFSSH_CHANNEL* channel;

    channel = ChannelNew(harness->ssh, ID_CHANTYPE_SESSION, 1024, 1024);
    AssertNotNull(channel);
    AssertIntEQ(ChannelAppend(harness->ssh, channel), WS_SUCCESS);
    AssertIntEQ(ChannelUpdatePeer(channel, 5, 1024, 1024), WS_SUCCESS);
    channel->openConfirmed = 1;

    return channel;
}

/* The generic channel request callback sees every request first, with
 * the type-specific part to parse itself, and can refuse a type the
 * library would otherwise take in. */
static void TestChannelReqCallbackSeesRequestAndRefuses(void)
{
    ChannelOpenHarness harness;
    WOLFSSH_CHANNEL* channel;
    byte tail[32];
    word32 tailSz = 0;
    byte in[128];
    word32 inSz;
    int cbCtx = 0;

    ResetAnyReqCb(WOLFSSH_REQ_REJECT);
    InitChannelOpenHarness(&harness, NULL, 0);
    AssertIntEQ(wolfSSH_CTX_SetChannelReqAnyCb(harness.ctx,
                RecordingChannelReqAnyCb), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetChannelReqCtx(harness.ssh, &cbCtx), WS_SUCCESS);
    channel = SeedConfirmedSessionChannel(&harness);

    tailSz = AppendString(tail, sizeof(tail), tailSz, "FOO");
    tailSz = AppendString(tail, sizeof(tail), tailSz, "bar");
    inSz = BuildChannelRequestPacket(channel->channel, "env", 1,
            tail, tailSz, in, sizeof(in));

    AssertIntEQ(ReplyToPacket(&harness, in, inSz), MSGID_CHANNEL_FAILURE);
    AssertIntEQ(anyReqCbCalls, 1);
    AssertIntEQ(WSTRCMP(anyReqCbName, "env"), 0);
    AssertIntEQ(anyReqCbDataSz, tailSz);
    AssertIntEQ(WMEMCMP(anyReqCbData, tail, tailSz), 0);
    AssertTrue(anyReqCbCtx == &cbCtx);

    /* Left to the built-in handling, the same request is taken in. */
    anyReqCbReturn = WOLFSSH_REQ_UNHANDLED;
    AssertIntEQ(ReplyToPacket(&harness, in, inSz), MSGID_CHANNEL_SUCCESS);
    AssertIntEQ(anyReqCbCalls, 2);

    FreeChannelOpenHarness(&harness);
}

/* A type the library does not know is refused unless the callback grants
 * it, which is how an application answers its own request types. */
static void TestChannelReqCallbackGrantsUnknownType(void)
{
    ChannelOpenHarness harness;
    WOLFSSH_CHANNEL* channel;
    static const byte tail[] = { 1, 2, 3 };
    byte in[128];
    word32 inSz;

    ResetAnyReqCb(WOLFSSH_REQ_ACCEPT);
    InitChannelOpenHarness(&harness, NULL, 0);
    AssertIntEQ(wolfSSH_CTX_SetChannelReqAnyCb(harness.ctx,
                RecordingChannelReqAnyCb), WS_SUCCESS);
    channel = SeedConfirmedSessionChannel(&harness);

    inSz = BuildChannelRequestPacket(channel->channel, "x-custom@wolfssh",
            1, tail, sizeof(tail), in, sizeof(in));

    AssertIntEQ(ReplyToPacket(&harness, in, inSz), MSGID_CHANNEL_SUCCESS);
    AssertIntEQ(WSTRCMP(anyReqCbName, "x-custom@wolfssh"), 0);
    AssertIntEQ(anyReqCbDataSz, sizeof(tail));

    anyReqCbReturn = WOLFSSH_REQ_UNHANDLED;
    AssertIntEQ(ReplyToPacket(&harness, in, inSz), MSGID_CHANNEL_FAILURE);

    FreeChannelOpenHarness(&harness);
}

/* The type reaches the callback as it arrived: a type too long to fit a
 * copy, and one carrying an embedded NUL, both arrive whole, so a policy
 * answers on what the peer sent. */
static void TestChannelReqCallbackSeesWholeType(void)
{
    ChannelOpenHarness harness;
    WOLFSSH_CHANNEL* channel;
    static const char longType[] =
        "x-very-long-request-type-name@wolfssh.example.com";
    static const char nulType[] = "env\0trailer";
    word32 longTypeSz = (word32)sizeof(longType) - 1;
    word32 nulTypeSz = (word32)sizeof(nulType) - 1;
    byte in[192];
    word32 inSz;

    ResetAnyReqCb(WOLFSSH_REQ_REJECT);
    InitChannelOpenHarness(&harness, NULL, 0);
    AssertIntEQ(wolfSSH_CTX_SetChannelReqAnyCb(harness.ctx,
                RecordingChannelReqAnyCb), WS_SUCCESS);
    channel = SeedConfirmedSessionChannel(&harness);

    inSz = BuildChannelRequestPacketSz(channel->channel, longType,
            longTypeSz, 1, NULL, 0, in, sizeof(in));
    AssertIntEQ(ReplyToPacket(&harness, in, inSz), MSGID_CHANNEL_FAILURE);
    AssertIntEQ(anyReqCbNameSz, longTypeSz);
    AssertIntEQ(WMEMCMP(anyReqCbName, longType, longTypeSz), 0);

    /* env with a trailer is not env. The callback sees all of it, and left
     * unhandled it is refused as the unknown type it is. */
    anyReqCbReturn = WOLFSSH_REQ_UNHANDLED;
    inSz = BuildChannelRequestPacketSz(channel->channel, nulType,
            nulTypeSz, 1, NULL, 0, in, sizeof(in));
    AssertIntEQ(ReplyToPacket(&harness, in, inSz), MSGID_CHANNEL_FAILURE);
    AssertIntEQ(anyReqCbNameSz, nulTypeSz);
    AssertIntEQ(WMEMCMP(anyReqCbName, nulType, nulTypeSz), 0);

    /* A type of no bytes is refused the same way, and the callback is
     * handed a name it can read rather than a NULL. */
    inSz = BuildChannelRequestPacketSz(channel->channel, "", 0, 1, NULL, 0,
            in, sizeof(in));
    AssertIntEQ(ReplyToPacket(&harness, in, inSz), MSGID_CHANNEL_FAILURE);
    AssertIntEQ(anyReqCbNameSz, 0);

    FreeChannelOpenHarness(&harness);
}

/* Drives one exec request through a fresh harness that registers both the
 * generic and the typed exec callback, the generic one set to answer
 * anyReturn, and returns the reply id. The harness is left for the caller
 * to inspect and free. */
static byte RunExecThroughBothCallbacks(ChannelOpenHarness* harness,
        WOLFSSH_CHANNEL** channel, int anyReturn)
{
    byte tail[32];
    word32 tailSz = 0;
    byte in[128];
    word32 inSz;

    ResetAnyReqCb(anyReturn);
    typedReqCbCalls = 0;
    InitChannelOpenHarness(harness, NULL, 0);
    AssertIntEQ(wolfSSH_CTX_SetChannelReqAnyCb(harness->ctx,
                RecordingChannelReqAnyCb), WS_SUCCESS);
    AssertIntEQ(wolfSSH_CTX_SetChannelReqExecCb(harness->ctx,
                CountingSessionReqCb), WS_SUCCESS);
    *channel = SeedConfirmedSessionChannel(harness);

    tailSz = AppendString(tail, sizeof(tail), tailSz, "ls");
    inSz = BuildChannelRequestPacket((*channel)->channel, "exec", 1,
            tail, tailSz, in, sizeof(in));

    return ReplyToPacket(harness, in, inSz);
}

/* A session request the generic callback settles asks the typed callback
 * nothing. A grant still commits the session, since the library needs the
 * type and command whoever decided; a refusal commits nothing. */
static void TestChannelReqCallbackSettlesSessionRequest(void)
{
    ChannelOpenHarness harness;
    WOLFSSH_CHANNEL* channel;

    AssertIntEQ(RunExecThroughBothCallbacks(&harness, &channel,
                WOLFSSH_REQ_ACCEPT), MSGID_CHANNEL_SUCCESS);
    AssertIntEQ(typedReqCbCalls, 0);
    AssertIntEQ(channel->sessionType, WOLFSSH_SESSION_EXEC);
    AssertNotNull(channel->command);
    AssertIntEQ(WSTRCMP(channel->command, "ls"), 0);
    AssertIntEQ(harness.ssh->clientState, CLIENT_DONE);
    FreeChannelOpenHarness(&harness);

    AssertIntEQ(RunExecThroughBothCallbacks(&harness, &channel,
                WOLFSSH_REQ_REJECT), MSGID_CHANNEL_FAILURE);
    AssertIntEQ(typedReqCbCalls, 0);
    AssertIntEQ(channel->sessionType, WOLFSSH_SESSION_UNKNOWN);
    AssertNull(channel->command);
    AssertTrue(harness.ssh->clientState < CLIENT_DONE);
    FreeChannelOpenHarness(&harness);

    AssertIntEQ(RunExecThroughBothCallbacks(&harness, &channel,
                WOLFSSH_REQ_UNHANDLED), MSGID_CHANNEL_SUCCESS);
    AssertIntEQ(typedReqCbCalls, 1);
    AssertIntEQ(channel->sessionType, WOLFSSH_SESSION_EXEC);
    FreeChannelOpenHarness(&harness);
}

/* With application-driven channels on and no shell callback, a shell
 * request is refused unless the generic callback grants it. */
static void TestChannelReqCallbackGrantOverridesAppChannels(void)
{
    ChannelOpenHarness harness;
    WOLFSSH_CHANNEL* channel;
    byte in[128];
    word32 inSz;

    ResetAnyReqCb(WOLFSSH_REQ_UNHANDLED);
    InitChannelOpenHarness(&harness, NULL, 0);
    AssertIntEQ(wolfSSH_CTX_SetChannelReqAnyCb(harness.ctx,
                RecordingChannelReqAnyCb), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAppChannels(harness.ssh, 1), WS_SUCCESS);
    channel = SeedConfirmedSessionChannel(&harness);

    inSz = BuildChannelRequestPacket(channel->channel, "shell", 1,
            NULL, 0, in, sizeof(in));

    AssertIntEQ(ReplyToPacket(&harness, in, inSz), MSGID_CHANNEL_FAILURE);
    AssertIntEQ(channel->sessionType, WOLFSSH_SESSION_UNKNOWN);

    anyReqCbReturn = WOLFSSH_REQ_ACCEPT;
    AssertIntEQ(ReplyToPacket(&harness, in, inSz), MSGID_CHANNEL_SUCCESS);
    AssertIntEQ(channel->sessionType, WOLFSSH_SESSION_SHELL);
    AssertIntEQ(harness.ssh->clientState, CLIENT_DONE);

    FreeChannelOpenHarness(&harness);
}

/* A generic channel request callback that frees the channel it was handed,
 * the way a policy that tears the channel down in place does, and answers
 * anyReqCbReturn. */
static int FreeingChannelReqAnyCb(WOLFSSH_CHANNEL* channel, const byte* type,
        word32 typeSz, const byte* data, word32 dataSz, int wantReply,
        void* ctx)
{
    RecordAnyReq(type, typeSz, data, dataSz, ctx);
    anyReqCbWantReply = wantReply;
    AssertIntEQ(wolfSSH_ChannelFree(channel), WS_SUCCESS);

    return anyReqCbReturn;
}

/* Runs one request through a fresh harness whose generic callback frees the
 * channel and answers anyReturn, and returns what DoReceive() made of it.
 * The channel id is handed back, since the channel itself is gone. */
static int RunRequestThroughFreeingCb(ChannelOpenHarness* harness,
        word32* channelId, const char* type, byte wantReply,
        const byte* tail, word32 tailSz, int anyReturn)
{
    WOLFSSH_CHANNEL* channel;
    byte in[192];
    word32 inSz;

    ResetAnyReqCb(anyReturn);
    typedReqCbCalls = 0;
    InitChannelOpenHarness(harness, NULL, 0);
    AssertIntEQ(wolfSSH_CTX_SetChannelReqAnyCb(harness->ctx,
                FreeingChannelReqAnyCb), WS_SUCCESS);
    AssertIntEQ(wolfSSH_CTX_SetChannelReqExecCb(harness->ctx,
                CountingSessionReqCb), WS_SUCCESS);
    channel = SeedConfirmedSessionChannel(harness);
    *channelId = channel->channel;

    inSz = BuildChannelRequestPacket(*channelId, type, wantReply,
            tail, tailSz, in, sizeof(in));
    RepointHarnessInput(harness, in, inSz);

    return DoReceive(harness->ssh);
}


/* The generic callback may free the channel it was called on. Nothing below
 * it reads the channel again after that, and the request ends there: the
 * type is not handled, no typed callback runs, and a wanted reply fails on
 * the channel that is gone. */
static void TestChannelReqCallbackMayFreeChannel(void)
{
    ChannelOpenHarness harness;
    word32 channelId;
    byte tail[32];
    word32 tailSz;

    /* Left unhandled, the exec handling would read the channel next. */
    tailSz = AppendString(tail, sizeof(tail), 0, "ls");
    AssertIntEQ(RunRequestThroughFreeingCb(&harness, &channelId, "exec", 1,
                tail, tailSz, WOLFSSH_REQ_UNHANDLED), WS_FATAL_ERROR);
    AssertIntEQ(harness.ssh->error, WS_INVALID_CHANID);
    AssertIntEQ(anyReqCbCalls, 1);
    AssertIntEQ(typedReqCbCalls, 0);
    AssertIntEQ(harness.io.outSz, 0);
    AssertNull(ChannelFind(harness.ssh, channelId, WS_CHANNEL_ID_SELF));
    FreeChannelOpenHarness(&harness);

    /* Granted, the same request would have committed the session on it. */
    AssertIntEQ(RunRequestThroughFreeingCb(&harness, &channelId, "exec", 1,
                tail, tailSz, WOLFSSH_REQ_ACCEPT), WS_FATAL_ERROR);
    AssertIntEQ(harness.ssh->error, WS_INVALID_CHANID);
    AssertIntEQ(typedReqCbCalls, 0);
    AssertTrue(harness.ssh->clientState < CLIENT_DONE);
    AssertNull(ChannelFind(harness.ssh, channelId, WS_CHANNEL_ID_SELF));
    FreeChannelOpenHarness(&harness);

    /* Refused, the handling was skipped whatever the channel did. */
    AssertIntEQ(RunRequestThroughFreeingCb(&harness, &channelId, "exec", 1,
                tail, tailSz, WOLFSSH_REQ_REJECT), WS_FATAL_ERROR);
    AssertIntEQ(harness.ssh->error, WS_INVALID_CHANID);
    AssertIntEQ(typedReqCbCalls, 0);
    FreeChannelOpenHarness(&harness);

#ifdef WOLFSSH_TERM
    /* With no reply wanted there is nothing left to fail, so the packet is
     * taken and the session carries on. A pty-req is the case that wrote to
     * the channel outside a session request. */
    tailSz = AppendString(tail, sizeof(tail), 0, "vt100");
    tailSz = AppendUint32(tail, sizeof(tail), tailSz, 80);
    tailSz = AppendUint32(tail, sizeof(tail), tailSz, 24);
    tailSz = AppendUint32(tail, sizeof(tail), tailSz, 0);
    tailSz = AppendUint32(tail, sizeof(tail), tailSz, 0);
    tailSz = AppendString(tail, sizeof(tail), tailSz, "");
    AssertIntEQ(RunRequestThroughFreeingCb(&harness, &channelId, "pty-req", 0,
                tail, tailSz, WOLFSSH_REQ_UNHANDLED), WS_SUCCESS);
    AssertIntEQ(harness.ssh->error, WS_SUCCESS);
    AssertIntEQ(anyReqCbCalls, 1);
    AssertIntEQ(harness.io.outSz, 0);
    AssertNull(ChannelFind(harness.ssh, channelId, WS_CHANNEL_ID_SELF));
    FreeChannelOpenHarness(&harness);
#endif /* WOLFSSH_TERM */
}

/* Both setters answer a NULL context, the only error either has. */
static void TestReqAnyCallbackSettersRejectNullCtx(void)
{
    WOLFSSH_CTX* ctx;

    AssertIntEQ(wolfSSH_CTX_SetChannelReqAnyCb(NULL,
                RecordingChannelReqAnyCb), WS_SSH_CTX_NULL_E);
    AssertIntEQ(wolfSSH_CTX_SetGlobalReqAnyCb(NULL,
                RecordingGlobalReqAnyCb), WS_SSH_CTX_NULL_E);

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    AssertNotNull(ctx);
    AssertIntEQ(wolfSSH_CTX_SetChannelReqAnyCb(ctx,
                RecordingChannelReqAnyCb), WS_SUCCESS);
    AssertIntEQ(wolfSSH_CTX_SetGlobalReqAnyCb(ctx,
                RecordingGlobalReqAnyCb), WS_SUCCESS);
    wolfSSH_CTX_free(ctx);
}

#ifdef WOLFSSH_TERM
/* A granted request the library knows is still parsed and recorded, and a
 * request that does not fit its type is refused whatever the callback
 * said. pty-req is the case that does both. */
static void TestChannelReqCallbackKeepsTypeChecks(void)
{
    ChannelOpenHarness harness;
    WOLFSSH_CHANNEL* channel;
    byte tail[64];
    word32 tailSz;
    byte in[192];
    word32 inSz;

    ResetAnyReqCb(WOLFSSH_REQ_ACCEPT);
    InitChannelOpenHarness(&harness, NULL, 0);
    AssertIntEQ(wolfSSH_CTX_SetChannelReqAnyCb(harness.ctx,
                RecordingChannelReqAnyCb), WS_SUCCESS);
    channel = SeedConfirmedSessionChannel(&harness);

    tailSz = AppendString(tail, sizeof(tail), 0, "vt100");
    tailSz = AppendUint32(tail, sizeof(tail), tailSz, 80);
    tailSz = AppendUint32(tail, sizeof(tail), tailSz, 24);
    tailSz = AppendUint32(tail, sizeof(tail), tailSz, 640);
    tailSz = AppendUint32(tail, sizeof(tail), tailSz, 480);
    tailSz = AppendString(tail, sizeof(tail), tailSz, "");
    inSz = BuildChannelRequestPacket(channel->channel, "pty-req", 1,
            tail, tailSz, in, sizeof(in));

    AssertIntEQ(ReplyToPacket(&harness, in, inSz), MSGID_CHANNEL_SUCCESS);
    AssertIntEQ(anyReqCbCalls, 1);
    AssertIntEQ(anyReqCbWantReply, 1);
    AssertIntEQ(channel->ptyReq, 1);
    AssertIntEQ(harness.ssh->widthChar, 80);
    AssertIntEQ(harness.ssh->heightRows, 24);
    AssertIntEQ(harness.ssh->widthPixels, 640);
    AssertIntEQ(harness.ssh->heightPixels, 480);

    FreeChannelOpenHarness(&harness);

    /* The same grant on a pty-req that stops after the term name. The
     * grant does not stand in for the parse: the request is refused, and
     * the malformed packet fails the session as one always has. */
    ResetAnyReqCb(WOLFSSH_REQ_ACCEPT);
    InitChannelOpenHarness(&harness, NULL, 0);
    AssertIntEQ(wolfSSH_CTX_SetChannelReqAnyCb(harness.ctx,
                RecordingChannelReqAnyCb), WS_SUCCESS);
    channel = SeedConfirmedSessionChannel(&harness);

    tailSz = AppendString(tail, sizeof(tail), 0, "vt100");
    inSz = BuildChannelRequestPacket(channel->channel, "pty-req", 1,
            tail, tailSz, in, sizeof(in));

    RepointHarnessInput(&harness, in, inSz);
    AssertIntEQ(DoReceive(harness.ssh), WS_FATAL_ERROR);
    AssertIntEQ(anyReqCbCalls, 1);
    AssertIntEQ(channel->ptyReq, 0);
    AssertTrue(harness.io.outSz > 0);
    AssertIntEQ(ParseMsgId(harness.io.out, harness.io.outSz),
            MSGID_CHANNEL_FAILURE);

    FreeChannelOpenHarness(&harness);
}
#endif /* WOLFSSH_TERM */

#if defined(WOLFSSH_TERM) || defined(WOLFSSH_SHELL)
/* RFC 4254 sec 6.7 and 6.10 leave exit-status, exit-signal and
 * window-change unanswered. A peer that asks for a reply anyway still gets
 * none, whatever the generic callback decided. */
static void TestChannelReqCallbackKeepsNoReplyTypes(void)
{
    ChannelOpenHarness harness;
    WOLFSSH_CHANNEL* channel;
    byte tail[32];
    word32 tailSz;
    byte in[128];
    word32 inSz;

    ResetAnyReqCb(WOLFSSH_REQ_REJECT);
    InitChannelOpenHarness(&harness, NULL, 0);
    AssertIntEQ(wolfSSH_CTX_SetChannelReqAnyCb(harness.ctx,
                RecordingChannelReqAnyCb), WS_SUCCESS);
    channel = SeedConfirmedSessionChannel(&harness);

    tailSz = AppendUint32(tail, sizeof(tail), 0, 7);
    inSz = BuildChannelRequestPacket(channel->channel, "exit-status", 1,
            tail, tailSz, in, sizeof(in));

    /* Refused, so the status is not taken, and still nothing is sent. */
    AssertIntEQ(ReplyToPacket(&harness, in, inSz), 0);
    AssertIntEQ(anyReqCbCalls, 1);
    AssertIntEQ(anyReqCbWantReply, 1);
    AssertIntEQ(harness.ssh->exitStatus, 0);

    anyReqCbReturn = WOLFSSH_REQ_ACCEPT;
    AssertIntEQ(ReplyToPacket(&harness, in, inSz), 0);
    AssertIntEQ(harness.ssh->exitStatus, 7);

    FreeChannelOpenHarness(&harness);

#if defined(WOLFSSH_SHELL) && defined(WOLFSSH_TERM)
    /* window-change is refused without a pty on the channel, whatever the
     * callback said, and is unanswered either way. */
    ResetAnyReqCb(WOLFSSH_REQ_ACCEPT);
    InitChannelOpenHarness(&harness, NULL, 0);
    AssertIntEQ(wolfSSH_CTX_SetChannelReqAnyCb(harness.ctx,
                RecordingChannelReqAnyCb), WS_SUCCESS);
    channel = SeedConfirmedSessionChannel(&harness);

    tailSz = AppendUint32(tail, sizeof(tail), 0, 100);
    tailSz = AppendUint32(tail, sizeof(tail), tailSz, 40);
    tailSz = AppendUint32(tail, sizeof(tail), tailSz, 0);
    tailSz = AppendUint32(tail, sizeof(tail), tailSz, 0);
    inSz = BuildChannelRequestPacket(channel->channel, "window-change", 1,
            tail, tailSz, in, sizeof(in));

    AssertIntEQ(ReplyToPacket(&harness, in, inSz), 0);
    AssertIntEQ(anyReqCbCalls, 1);
    AssertIntEQ(harness.ssh->widthChar, 0);

    /* With a pty on it the grant stands, and the resize is taken. */
    channel->ptyReq = 1;
    AssertIntEQ(ReplyToPacket(&harness, in, inSz), 0);
    AssertIntEQ(harness.ssh->widthChar, 100);
    AssertIntEQ(harness.ssh->heightRows, 40);

    FreeChannelOpenHarness(&harness);
#endif /* WOLFSSH_SHELL && WOLFSSH_TERM */
}
#endif /* WOLFSSH_TERM || WOLFSSH_SHELL */

/* The generic global request callback sees the name, the type-specific
 * part and whether a reply is wanted, and its answer is the reply. Left
 * unhandled, a name nothing else answers is refused as before. */
static void TestGlobalReqCallbackSettlesRequest(void)
{
    ChannelOpenHarness harness;
    static const byte tail[] = { 7, 8 };
    byte in[128];
    word32 inSz;
    int cbCtx = 0;

    ResetAnyReqCb(WOLFSSH_REQ_ACCEPT);
    InitChannelOpenHarness(&harness, NULL, 0);
    AssertIntEQ(wolfSSH_CTX_SetGlobalReqAnyCb(harness.ctx,
                RecordingGlobalReqAnyCb), WS_SUCCESS);
    wolfSSH_SetGlobalReqCtx(harness.ssh, &cbCtx);

    inSz = BuildGlobalRequestPacket("keepalive@openssh.com", 1,
            tail, sizeof(tail), in, sizeof(in));

    AssertIntEQ(ReplyToPacket(&harness, in, inSz), MSGID_REQUEST_SUCCESS);
    AssertIntEQ(anyReqCbCalls, 1);
    AssertIntEQ(WSTRCMP(anyReqCbName, "keepalive@openssh.com"), 0);
    AssertIntEQ(anyReqCbDataSz, sizeof(tail));
    AssertIntEQ(WMEMCMP(anyReqCbData, tail, sizeof(tail)), 0);
    AssertIntEQ(anyReqCbWantReply, 1);
    AssertTrue(anyReqCbCtx == &cbCtx);

    anyReqCbReturn = WOLFSSH_REQ_REJECT;
    AssertIntEQ(ReplyToPacket(&harness, in, inSz), MSGID_REQUEST_FAILURE);

    anyReqCbReturn = WOLFSSH_REQ_UNHANDLED;
    AssertIntEQ(ReplyToPacket(&harness, in, inSz), MSGID_REQUEST_FAILURE);

    /* No reply wanted, none sent, whatever the answer. */
    anyReqCbReturn = WOLFSSH_REQ_REJECT;
    inSz = BuildGlobalRequestPacket("keepalive@openssh.com", 0,
            tail, sizeof(tail), in, sizeof(in));
    AssertIntEQ(ReplyToPacket(&harness, in, inSz), 0);
    AssertIntEQ(anyReqCbWantReply, 0);

    FreeChannelOpenHarness(&harness);
}

/* The same for a global request: the name arrives whole, past the length
 * of the copy the callback below it is handed. */
static void TestGlobalReqCallbackSeesWholeName(void)
{
    ChannelOpenHarness harness;
    char longName[100];
    word32 longNameSz = (word32)sizeof(longName);
    byte in[192];
    word32 inSz;

    WMEMSET(longName, 'a', sizeof(longName));
    longName[0] = 'x';

    ResetAnyReqCb(WOLFSSH_REQ_REJECT);
    InitChannelOpenHarness(&harness, NULL, 0);
    AssertIntEQ(wolfSSH_CTX_SetGlobalReqAnyCb(harness.ctx,
                RecordingGlobalReqAnyCb), WS_SUCCESS);

    inSz = BuildGlobalRequestPacketSz(longName, longNameSz, 1, NULL, 0,
            in, sizeof(in));
    AssertIntEQ(ReplyToPacket(&harness, in, inSz), MSGID_REQUEST_FAILURE);
    AssertIntEQ(anyReqCbNameSz, longNameSz);
    AssertIntEQ(WMEMCMP(anyReqCbName, longName, longNameSz), 0);

    inSz = BuildGlobalRequestPacketSz("", 0, 1, NULL, 0, in, sizeof(in));
    AssertIntEQ(ReplyToPacket(&harness, in, inSz), MSGID_REQUEST_FAILURE);
    AssertIntEQ(anyReqCbNameSz, 0);

    FreeChannelOpenHarness(&harness);
}

/* The generic callback sits ahead of the older global request callback,
 * which still answers what it leaves unhandled. The two are handed
 * different names: the older one has always seen a NUL terminated copy,
 * truncated to its buffer, where the generic one sees the name whole. */
static void TestGlobalReqCallbackLeavesLegacyCallback(void)
{
    ChannelOpenHarness harness;
    char longName[100];
    word32 longNameSz = (word32)sizeof(longName);
    word32 copySz = (word32)sizeof(legacyGlobalReqCbName) - 1;
    byte in[192];
    word32 inSz;

    WMEMSET(longName, 'a', sizeof(longName));
    longName[0] = 'x';

    ResetAnyReqCb(WOLFSSH_REQ_UNHANDLED);
    legacyGlobalReqCbCalls = 0;
    legacyGlobalReqCbReturn = WS_SUCCESS;
    InitChannelOpenHarness(&harness, NULL, 0);
    wolfSSH_SetGlobalReq(harness.ctx, RecordingGlobalReqCb);
    AssertIntEQ(wolfSSH_CTX_SetGlobalReqAnyCb(harness.ctx,
                RecordingGlobalReqAnyCb), WS_SUCCESS);
    wolfSSH_SetGlobalReqCtx(harness.ssh, &harness);

    /* Left unhandled, the request carries on to the older callback, which
     * answers it. */
    inSz = BuildGlobalRequestPacketSz(longName, longNameSz, 1, NULL, 0,
            in, sizeof(in));
    AssertIntEQ(ReplyToPacket(&harness, in, inSz), MSGID_REQUEST_SUCCESS);
    AssertIntEQ(anyReqCbCalls, 1);
    AssertIntEQ(legacyGlobalReqCbCalls, 1);
    AssertIntEQ(legacyGlobalReqCbWantReply, 1);

    /* Both read the request context. */
    AssertTrue(anyReqCbCtx == (void*)&harness);
    AssertTrue(legacyGlobalReqCbCtx == (void*)&harness);

    /* The whole name to the generic callback, the truncated copy to the
     * older one. */
    AssertIntEQ(anyReqCbNameSz, longNameSz);
    AssertIntEQ(WMEMCMP(anyReqCbName, longName, longNameSz), 0);
    AssertIntEQ(legacyGlobalReqCbNameSz, copySz);
    AssertIntEQ((word32)WSTRLEN(legacyGlobalReqCbName), copySz);
    AssertIntEQ(WMEMCMP(legacyGlobalReqCbName, longName, copySz), 0);

    /* The older callback's return decides the reply. */
    legacyGlobalReqCbReturn = WS_FATAL_ERROR;
    AssertIntEQ(ReplyToPacket(&harness, in, inSz), MSGID_REQUEST_FAILURE);
    AssertIntEQ(legacyGlobalReqCbCalls, 2);
    legacyGlobalReqCbReturn = WS_SUCCESS;

    /* Settled by the generic callback, the older one hears nothing. */
    anyReqCbReturn = WOLFSSH_REQ_ACCEPT;
    AssertIntEQ(ReplyToPacket(&harness, in, inSz), MSGID_REQUEST_SUCCESS);
    AssertIntEQ(legacyGlobalReqCbCalls, 2);

    anyReqCbReturn = WOLFSSH_REQ_REJECT;
    AssertIntEQ(ReplyToPacket(&harness, in, inSz), MSGID_REQUEST_FAILURE);
    AssertIntEQ(legacyGlobalReqCbCalls, 2);

    FreeChannelOpenHarness(&harness);
}

/* A port-0 tcpip-forward is not the generic callback's to answer, since
 * only the forward callback can report the port bound. It is not asked at
 * all, rather than asked and overruled after it may have bound a
 * listener. None of this is a WOLFSSH_FWD matter: the callback can be set
 * in any build, and a build without forwarding has to refuse the request
 * rather than answer it without a port. */
static void TestGlobalReqCallbackSkipsPortZeroForward(void)
{
    ChannelOpenHarness harness;
    byte tail[32];
    word32 tailSz;
    byte in[128];
    word32 inSz;

    ResetAnyReqCb(WOLFSSH_REQ_ACCEPT);
    InitChannelOpenHarness(&harness, NULL, 0);
    AssertIntEQ(wolfSSH_CTX_SetGlobalReqAnyCb(harness.ctx,
                RecordingGlobalReqAnyCb), WS_SUCCESS);

    /* The callback never sees it, and with no forward callback to bind it
     * the request is refused. */
    tailSz = AppendString(tail, sizeof(tail), 0, "localhost");
    tailSz = AppendUint32(tail, sizeof(tail), tailSz, 0);
    inSz = BuildGlobalRequestPacket("tcpip-forward", 1, tail, tailSz,
            in, sizeof(in));
    AssertIntEQ(ReplyToPacket(&harness, in, inSz), MSGID_REQUEST_FAILURE);
    AssertIntEQ(anyReqCbCalls, 0);

    /* One that ends before the port has no port to read, so it is left
     * alone the same way. */
    tailSz = AppendString(tail, sizeof(tail), 0, "localhost");
    inSz = BuildGlobalRequestPacket("tcpip-forward", 1, tail, tailSz,
            in, sizeof(in));
    AssertIntEQ(ReplyToPacket(&harness, in, inSz), MSGID_REQUEST_FAILURE);
    AssertIntEQ(anyReqCbCalls, 0);

    /* A port the peer picked is the callback's to grant. */
    tailSz = AppendString(tail, sizeof(tail), 0, "localhost");
    tailSz = AppendUint32(tail, sizeof(tail), tailSz, 8080);
    inSz = BuildGlobalRequestPacket("tcpip-forward", 1, tail, tailSz,
            in, sizeof(in));
    AssertIntEQ(ReplyToPacket(&harness, in, inSz), MSGID_REQUEST_SUCCESS);
    AssertIntEQ(anyReqCbCalls, 1);
    AssertIntEQ(WSTRCMP(anyReqCbName, "tcpip-forward"), 0);

    /* The skip is for tcpip-forward alone: a port-0 cancel still reaches
     * the callback. */
    tailSz = AppendString(tail, sizeof(tail), 0, "localhost");
    tailSz = AppendUint32(tail, sizeof(tail), tailSz, 0);
    inSz = BuildGlobalRequestPacket("cancel-tcpip-forward", 1, tail, tailSz,
            in, sizeof(in));
    AssertIntEQ(ReplyToPacket(&harness, in, inSz), MSGID_REQUEST_SUCCESS);
    AssertIntEQ(anyReqCbCalls, 2);

    FreeChannelOpenHarness(&harness);
}

#ifdef WOLFSSH_FWD
/* A tcpip-forward the generic callback grants is answered without the
 * forward callback, so a forward can be set up from either. A port-0
 * request is the exception: only the forward callback can report the
 * port bound, so a grant there is refused. */
static void TestGlobalReqCallbackAnswersTcpipForward(void)
{
    ChannelOpenHarness harness;
    byte tail[32];
    word32 tailSz;
    byte in[128];
    word32 inSz;

    ResetAnyReqCb(WOLFSSH_REQ_ACCEPT);
    fwdCbCallCount = 0;
    InitChannelOpenHarness(&harness, NULL, 0);
    AssertIntEQ(wolfSSH_CTX_SetGlobalReqAnyCb(harness.ctx,
                RecordingGlobalReqAnyCb), WS_SUCCESS);
    AssertIntEQ(wolfSSH_CTX_SetFwdCb(harness.ctx, CountingFwdCb, NULL),
            WS_SUCCESS);

    tailSz = AppendString(tail, sizeof(tail), 0, "localhost");
    tailSz = AppendUint32(tail, sizeof(tail), tailSz, 8080);
    inSz = BuildGlobalRequestPacket("tcpip-forward", 1, tail, tailSz,
            in, sizeof(in));

    AssertIntEQ(ReplyToPacket(&harness, in, inSz), MSGID_REQUEST_SUCCESS);
    AssertIntEQ(anyReqCbCalls, 1);
    AssertIntEQ(WSTRCMP(anyReqCbName, "tcpip-forward"), 0);
    AssertIntEQ(fwdCbCallCount, 0);

    anyReqCbReturn = WOLFSSH_REQ_UNHANDLED;
    AssertIntEQ(ReplyToPacket(&harness, in, inSz), MSGID_REQUEST_SUCCESS);
    AssertIntEQ(fwdCbCallCount, 1);

    /* A port-0 request goes to the forward callback whatever the policy
     * would say, since only that callback can report the port bound. The
     * generic callback is not asked. This one reports no port, so the
     * request is refused and the setup undone, per RFC 4254 7.1. */
    ResetAnyReqCb(WOLFSSH_REQ_ACCEPT);
    tailSz = AppendString(tail, sizeof(tail), 0, "localhost");
    tailSz = AppendUint32(tail, sizeof(tail), tailSz, 0);
    inSz = BuildGlobalRequestPacket("tcpip-forward", 1, tail, tailSz,
            in, sizeof(in));
    AssertIntEQ(ReplyToPacket(&harness, in, inSz), MSGID_REQUEST_FAILURE);
    AssertIntEQ(anyReqCbCalls, 0);
    AssertIntEQ(fwdCbCallCount, 3); /* the setup, then the cleanup */

    /* A tcpip-forward that ends before the port has no port to read, so
     * it is left alone the same way. */
    tailSz = AppendString(tail, sizeof(tail), 0, "localhost");
    inSz = BuildGlobalRequestPacket("tcpip-forward", 1, tail, tailSz,
            in, sizeof(in));
    AssertIntEQ(ReplyToPacket(&harness, in, inSz), MSGID_REQUEST_FAILURE);
    AssertIntEQ(anyReqCbCalls, 0);

    /* The port-0 check is for tcpip-forward alone: a granted cancel is
     * answered as asked, and the forward callback hears nothing. */
    tailSz = AppendString(tail, sizeof(tail), 0, "localhost");
    tailSz = AppendUint32(tail, sizeof(tail), tailSz, 0);
    inSz = BuildGlobalRequestPacket("cancel-tcpip-forward", 1, tail, tailSz,
            in, sizeof(in));
    AssertIntEQ(ReplyToPacket(&harness, in, inSz), MSGID_REQUEST_SUCCESS);
    AssertIntEQ(WSTRCMP(anyReqCbName, "cancel-tcpip-forward"), 0);
    AssertIntEQ(fwdCbCallCount, 3);

    /* Left unhandled, the same cancel reaches the forward callback. */
    anyReqCbReturn = WOLFSSH_REQ_UNHANDLED;
    AssertIntEQ(ReplyToPacket(&harness, in, inSz), MSGID_REQUEST_SUCCESS);
    AssertIntEQ(fwdCbCallCount, 4);

    FreeChannelOpenHarness(&harness);
}
/* A port-0 forward still works with the generic callback registered. The
 * callback is passed over so the forward callback can report the port it
 * bound, and the reply carries that port, per RFC 4254 7.1. Refusing a
 * port-0 request outright rather than passing it over would break this. */
static int portReportingFwdCbPort;

static int PortReportingFwdCb(WS_FwdCbAction action, void* ctx,
        const char* host, word32 port)
{
    (void)ctx;
    (void)host;
    (void)port;

    fwdCbCallCount++;
    if (action == WOLFSSH_FWD_REMOTE_SETUP)
        return portReportingFwdCbPort;

    return WS_SUCCESS;
}

static void TestGlobalReqCallbackKeepsPortZeroForwardWorking(void)
{
    ChannelOpenHarness harness;
    byte tail[32];
    word32 tailSz;
    byte in[128];
    word32 inSz;

    portReportingFwdCbPort = 49152;
    fwdCbCallCount = 0;
    ResetAnyReqCb(WOLFSSH_REQ_ACCEPT);
    InitChannelOpenHarness(&harness, NULL, 0);
    AssertIntEQ(wolfSSH_CTX_SetGlobalReqAnyCb(harness.ctx,
                RecordingGlobalReqAnyCb), WS_SUCCESS);
    AssertIntEQ(wolfSSH_CTX_SetFwdCb(harness.ctx, PortReportingFwdCb, NULL),
            WS_SUCCESS);

    tailSz = AppendString(tail, sizeof(tail), 0, "localhost");
    tailSz = AppendUint32(tail, sizeof(tail), tailSz, 0);
    inSz = BuildGlobalRequestPacket("tcpip-forward", 1, tail, tailSz,
            in, sizeof(in));

    AssertIntEQ(ReplyToPacket(&harness, in, inSz), MSGID_REQUEST_SUCCESS);
    AssertIntEQ(anyReqCbCalls, 0);
    AssertIntEQ(fwdCbCallCount, 1);

    FreeChannelOpenHarness(&harness);
}
#endif /* WOLFSSH_FWD */

/* What a length-aware session request callback saw. */
static word32 sessionReqCbCommandSz;
static word32 sessionReqCbCommandStrLen;

static int LengthRecordingSessionReqCb(WOLFSSH_CHANNEL* channel, void* ctx)
{
    const char* command;

    (void)ctx;

    sessionReqCbCalls++;
    sessionReqCbCommandSz = wolfSSH_ChannelGetSessionCommandSz(channel);
    command = wolfSSH_ChannelGetSessionCommand(channel);
    sessionReqCbCommandStrLen = (command == NULL) ?
            0 : (word32)WSTRLEN(command);

    return 0;
}

/* Drives one session request carrying a command that the C string alone
 * cannot describe, and checks what the callback could see of it. */
static void CheckSessionReqCbSeesCommandSz(const char* type,
        const byte* command, word32 commandSz, word32 expectStrLen)
{
    ChannelOpenHarness harness;
    WOLFSSH_CHANNEL* channel;
    byte payload[128];
    byte in[128];
    word32 idx = 0;
    word32 inSz;

    sessionReqCbCalls = 0;
    sessionReqCbCommandSz = 0;
    sessionReqCbCommandStrLen = 0;

    InitChannelOpenHarness(&harness, NULL, 0);
    if (WSTRCMP(type, "exec") == 0) {
        AssertIntEQ(wolfSSH_CTX_SetChannelReqExecCb(harness.ctx,
                    LengthRecordingSessionReqCb), WS_SUCCESS);
    }
    else {
        AssertIntEQ(wolfSSH_CTX_SetChannelReqSubsysCb(harness.ctx,
                    LengthRecordingSessionReqCb), WS_SUCCESS);
    }

    channel = SeedUnconfirmedChannel(&harness);
    AssertIntEQ(ChannelUpdatePeer(channel, 5, 1024, 1024), WS_SUCCESS);
    channel->openConfirmed = 1;

    /* Built here rather than with BuildChannelStringRequestPacket(): that
     * takes the command as a C string, which cannot carry the NUL. */
    idx = AppendUint32(payload, sizeof(payload), idx, channel->channel);
    idx = AppendString(payload, sizeof(payload), idx, type);
    idx = AppendByte(payload, sizeof(payload), idx, 1);
    idx = AppendUint32(payload, sizeof(payload), idx, commandSz);
    idx = AppendData(payload, sizeof(payload), idx, command, commandSz);
    inSz = WrapPacket(MSGID_CHANNEL_REQUEST, payload, idx, in, sizeof(in));
    RepointHarnessInput(&harness, in, inSz);

    AssertIntEQ(DoReceive(harness.ssh), WS_SUCCESS);
    AssertIntEQ(sessionReqCbCalls, 1);
    AssertIntEQ(sessionReqCbCommandSz, commandSz);
    AssertIntEQ(sessionReqCbCommandStrLen, expectStrLen);

    /* The session-wide accessor reports the same channel's command. */
    AssertIntEQ(wolfSSH_GetSessionCommandSz(harness.ssh), commandSz);

    FreeChannelOpenHarness(&harness);
}

/* An application vetting a command in its callback needs the wire length.
 * The string it is handed stops at an embedded NUL, so "sftp\0evil" reads
 * there as "sftp" and passes a name check the whole name has to fail; the
 * length is what tells the two apart. */
static void TestSessionReqCallbackSeesCommandSz(void)
{
    static const byte nulCommand[] = {
        's', 'f', 't', 'p', 0, 'e', 'v', 'i', 'l'
    };
    static const byte plainCommand[] = { 'l', 's' };

    /* The control: with no NUL in it, length and C string agree, so the
     * cases below are the NUL and not the accessor reporting anything it
     * likes. */
    CheckSessionReqCbSeesCommandSz("exec", plainCommand,
            (word32)sizeof(plainCommand), (word32)sizeof(plainCommand));
    CheckSessionReqCbSeesCommandSz("exec", nulCommand,
            (word32)sizeof(nulCommand), 4);
    CheckSessionReqCbSeesCommandSz("subsystem", nulCommand,
            (word32)sizeof(nulCommand), 4);

    /* Nothing to report is zero, not a read through a NULL. */
    AssertIntEQ(wolfSSH_ChannelGetSessionCommandSz(NULL), 0);
    AssertIntEQ(wolfSSH_GetSessionCommandSz(NULL), 0);
}

/* Drives one session request whose command string runs past the end of the
 * packet, and returns the message id the server answered with. */
static byte RunMalformedSessionRequest(const char* type)
{
    ChannelOpenHarness harness;
    WOLFSSH_CHANNEL* channel;
    byte payload[128];
    byte in[128];
    word32 idx = 0;
    word32 inSz;
    byte replyId;

    sessionReqCbCalls = 0;
    sessionReqCbReturn = 0;

    InitChannelOpenHarness(&harness, NULL, 0);
    if (WSTRCMP(type, "exec") == 0) {
        AssertIntEQ(wolfSSH_CTX_SetChannelReqExecCb(harness.ctx,
                    RecordingSessionReqCb), WS_SUCCESS);
    }
    else {
        AssertIntEQ(wolfSSH_CTX_SetChannelReqSubsysCb(harness.ctx,
                    RecordingSessionReqCb), WS_SUCCESS);
    }

    channel = SeedUnconfirmedChannel(&harness);
    AssertIntEQ(ChannelUpdatePeer(channel, 5, 1024, 1024), WS_SUCCESS);
    channel->openConfirmed = 1;

    /* The command's length header claims more than the packet holds. */
    idx = AppendUint32(payload, sizeof(payload), idx, channel->channel);
    idx = AppendString(payload, sizeof(payload), idx, type);
    idx = AppendByte(payload, sizeof(payload), idx, 1);
    idx = AppendUint32(payload, sizeof(payload), idx, 64);
    idx = AppendData(payload, sizeof(payload), idx, (const byte*)"ls", 2);
    inSz = WrapPacket(MSGID_CHANNEL_REQUEST, payload, idx, in, sizeof(in));
    RepointHarnessInput(&harness, in, inSz);

    /* A malformed packet ends the connection, but the refusal goes out
     * first. */
    AssertIntEQ(DoReceive(harness.ssh), WS_FATAL_ERROR);
    AssertIntEQ(harness.ssh->error, WS_BUFFER_E);
    AssertIntEQ(sessionReqCbCalls, 0);
    AssertIntEQ(channel->sessionGranted, 0);

    replyId = ParseMsgId(harness.io.out, harness.io.outSz);
    FreeChannelOpenHarness(&harness);

    return replyId;
}

/* A command that failed to parse is refused without asking the callback:
 * there is nothing to vet, and channel->command still holds whatever an
 * earlier request on the channel left behind. */
static void TestMalformedSessionRequestSkipsCallback(void)
{
    AssertIntEQ(RunMalformedSessionRequest("exec"), MSGID_CHANNEL_FAILURE);
    AssertIntEQ(RunMalformedSessionRequest("subsystem"),
            MSGID_CHANNEL_FAILURE);
}

/* A request callback owns its channel and may close it. The grant is
 * recorded after the callback returns, so it has to find the channel
 * again: wolfSSH_ChannelFree() frees it, and writing through the old
 * pointer would touch freed memory. */
static int freeChannelCbCalls;

static int FreeingSessionReqCb(WOLFSSH_CHANNEL* channel, void* ctx)
{
    (void)ctx;
    freeChannelCbCalls++;
    AssertIntEQ(wolfSSH_ChannelFree(channel), WS_SUCCESS);
    return 0;
}

static void TestSessionReqCallbackMayFreeChannel(void)
{
    ChannelOpenHarness harness;
    WOLFSSH_CHANNEL* channel;
    byte in[128];
    word32 inSz;

    freeChannelCbCalls = 0;

    InitChannelOpenHarness(&harness, NULL, 0);
    AssertIntEQ(wolfSSH_CTX_SetChannelReqShellCb(harness.ctx,
                FreeingSessionReqCb), WS_SUCCESS);

    channel = SeedUnconfirmedChannel(&harness);
    AssertIntEQ(ChannelUpdatePeer(channel, 5, 1024, 1024), WS_SUCCESS);
    channel->openConfirmed = 1;

    inSz = BuildChannelStringRequestPacket(channel->channel, "shell", 1,
            NULL, in, sizeof(in));
    RepointHarnessInput(&harness, in, inSz);
    AssertIntEQ(DoReceive(harness.ssh), WS_FATAL_ERROR);

    AssertIntEQ(freeChannelCbCalls, 1);
    /* The channel the grant would have been recorded on is gone, so the
     * reply cannot be sent either and the session says why. */
    AssertIntEQ(harness.ssh->channelListSz, 0);
    AssertNull(harness.ssh->channelList);
    AssertIntEQ(wolfSSH_get_error(harness.ssh), WS_INVALID_CHANID);
    AssertIntEQ(harness.io.outSz, 0);

    FreeChannelOpenHarness(&harness);
}

/* RFC 4254 sec 6.5: after a granted exec, a second session request is
 * refused without asking its callback, and the exec stands. */
static void CheckSecondSessionRequestRefused(const char* type,
        const char* arg)
{
    ChannelOpenHarness harness;
    WOLFSSH_CHANNEL* channel;
    WS_SessionType sessionType;
    byte in[128];
    word32 inSz;

    sessionReqCbCalls = 0;
    sessionReqCbReturn = 0;

    InitChannelOpenHarness(&harness, NULL, 0);
    AssertIntEQ(wolfSSH_CTX_SetChannelReqShellCb(harness.ctx,
                RecordingSessionReqCb), WS_SUCCESS);
    AssertIntEQ(wolfSSH_CTX_SetChannelReqExecCb(harness.ctx,
                RecordingSessionReqCb), WS_SUCCESS);
    AssertIntEQ(wolfSSH_CTX_SetChannelReqSubsysCb(harness.ctx,
                RecordingSessionReqCb), WS_SUCCESS);
    channel = SeedConfirmedSessionChannel(&harness);

    inSz = BuildChannelStringRequestPacket(channel->channel, "exec", 1,
            "ls", in, sizeof(in));
    AssertIntEQ(ReplyToPacket(&harness, in, inSz), MSGID_CHANNEL_SUCCESS);
    AssertIntEQ(sessionReqCbCalls, 1);
    AssertIntEQ(channel->sessionGranted, 1);

    inSz = BuildChannelStringRequestPacket(channel->channel, type, 1, arg,
            in, sizeof(in));
    AssertIntEQ(ReplyToPacket(&harness, in, inSz), MSGID_CHANNEL_FAILURE);
    AssertIntEQ(sessionReqCbCalls, 1);
    AssertIntEQ(channel->sessionGranted, 1);
    sessionType = wolfSSH_ChannelGetSessionType(channel);
    AssertIntEQ(sessionType, WOLFSSH_SESSION_EXEC);
    AssertIntEQ(wolfSSH_ChannelGetSessionCommandSz(channel), 2);
    AssertIntEQ(WSTRCMP(wolfSSH_ChannelGetSessionCommand(channel), "ls"), 0);

    FreeChannelOpenHarness(&harness);
}

static void TestSecondSessionRequestRefused(void)
{
    CheckSecondSessionRequestRefused("exec", "whoami");
    CheckSecondSessionRequestRefused("shell", NULL);
    CheckSecondSessionRequestRefused("subsystem", "sftp");
}

/* A grant from the generic callback does not override the rule. */
static void TestSecondSessionRequestRefusedOverGenericGrant(void)
{
    ChannelOpenHarness harness;
    WOLFSSH_CHANNEL* channel;
    byte in[128];
    word32 inSz;

    ResetAnyReqCb(WOLFSSH_REQ_ACCEPT);
    InitChannelOpenHarness(&harness, NULL, 0);
    AssertIntEQ(wolfSSH_CTX_SetChannelReqAnyCb(harness.ctx,
                RecordingChannelReqAnyCb), WS_SUCCESS);
    channel = SeedConfirmedSessionChannel(&harness);

    inSz = BuildChannelStringRequestPacket(channel->channel, "exec", 1,
            "ls", in, sizeof(in));
    AssertIntEQ(ReplyToPacket(&harness, in, inSz), MSGID_CHANNEL_SUCCESS);
    AssertIntEQ(anyReqCbCalls, 1);
    AssertIntEQ(channel->sessionGranted, 1);

    inSz = BuildChannelStringRequestPacket(channel->channel, "exec", 1,
            "whoami", in, sizeof(in));
    AssertIntEQ(ReplyToPacket(&harness, in, inSz), MSGID_CHANNEL_FAILURE);
    AssertIntEQ(anyReqCbCalls, 2);
    AssertIntEQ(WSTRCMP(wolfSSH_ChannelGetSessionCommand(channel), "ls"), 0);

    FreeChannelOpenHarness(&harness);
}

/* accept() re-entered while it is already parked, with a reply still
 * queued, has to flush and stay put. Stepping the state on from here
 * would put the stop behind it, and the loop tests for that state
 * exactly, so the session would run on to established instead. */
static void TestAppChannelsAcceptKeepsStopWithPendingOutput(void)
{
    ChannelOpenHarness harness;
    WOLFSSH_CHANNEL* channel;

    InitChannelOpenHarness(&harness, NULL, 0);
    AssertIntEQ(wolfSSH_SetAppChannels(harness.ssh, 1), WS_SUCCESS);

    channel = SeedUnconfirmedChannel(&harness);
    AssertIntEQ(ChannelUpdatePeer(channel, 5, 1024, 1024), WS_SUCCESS);
    channel->openConfirmed = 1;

    /* A blocked send leaves the channel data queued. Nothing here drives
     * a channel request, so clientState stays short of CLIENT_DONE and a
     * state stepped past the stop fails the accept below rather than
     * spinning in it. */
    harness.io.blockNext = 1;
    AssertIntEQ(wolfSSH_stream_send(harness.ssh, (byte*)"x", 1), 1);
    AssertTrue(harness.ssh->outputBuffer.length > 0);
    AssertTrue(harness.ssh->clientState < CLIENT_DONE);

    AssertIntEQ(harness.ssh->acceptState, ACCEPT_SERVER_USERAUTH_SENT);
    AssertIntEQ(wolfSSH_accept(harness.ssh), WS_SUCCESS);
    AssertIntEQ(harness.ssh->acceptState, ACCEPT_SERVER_USERAUTH_SENT);
    AssertIntEQ(harness.ssh->outputBuffer.length, 0);

    FreeChannelOpenHarness(&harness);
}

#ifdef WOLFSSH_SFTP
/* SSH_MSG_CHANNEL_DATA carrying an SFTP INIT, version 3. */
static word32 BuildSftpInitDataPacket(word32 recipientChannelId, byte* out,
        word32 outSz)
{
    static const byte init[] = {
        0x00,0x00,0x00,0x05,                /* length            */
        WOLFSSH_FTP_INIT,
        0x00,0x00,0x00,0x03                 /* version = 3       */
    };
    byte payload[32];
    word32 idx = 0;

    idx = AppendUint32(payload, sizeof(payload), idx, recipientChannelId);
    idx = AppendUint32(payload, sizeof(payload), idx, (word32)sizeof(init));
    idx = AppendData(payload, sizeof(payload), idx, init, sizeof(init));

    return WrapPacket(MSGID_CHANNEL_DATA, payload, idx, out, outSz);
}

/* An application-driven server with a confirmed session channel, its request
 * callback for type registered to grant, and one request of that type driven
 * through it. Returns the channel; the harness input is left empty. */
static WOLFSSH_CHANNEL* SeedAppChannelsSession(ChannelOpenHarness* harness,
        const char* type, const char* arg)
{
    WOLFSSH_CHANNEL* channel;
    byte in[128];
    word32 inSz;

    sessionReqCbCalls = 0;
    sessionReqCbReturn = 0;

    InitChannelOpenHarness(harness, NULL, 0);
    AssertIntEQ(wolfSSH_SetAppChannels(harness->ssh, 1), WS_SUCCESS);
    if (WSTRCMP(type, "shell") == 0) {
        AssertIntEQ(wolfSSH_CTX_SetChannelReqShellCb(harness->ctx,
                    RecordingSessionReqCb), WS_SUCCESS);
    }
    else {
        AssertIntEQ(wolfSSH_CTX_SetChannelReqSubsysCb(harness->ctx,
                    RecordingSessionReqCb), WS_SUCCESS);
    }

    channel = SeedUnconfirmedChannel(harness);
    AssertIntEQ(ChannelUpdatePeer(channel, 5, 1024, 1024), WS_SUCCESS);
    channel->openConfirmed = 1;

    inSz = BuildChannelStringRequestPacket(channel->channel, type, 1, arg,
            in, sizeof(in));
    RepointHarnessInput(harness, in, inSz);
    AssertIntEQ(DoReceive(harness->ssh), WS_SUCCESS);
    AssertIntEQ(sessionReqCbCalls, 1);
    AssertIntEQ(ParseMsgId(harness->io.out, harness->io.outSz),
            MSGID_CHANNEL_SUCCESS);
    RepointHarnessInput(harness, NULL, 0);

    return channel;
}

/* wolfSSH_SFTP_accept() in application-driven mode. accept() parks short of
 * the session, so the sftp grant it would have checked is the application's
 * subsystem callback: with no session channel there is nothing to serve. */
static void TestSftpAcceptAppChannelsNeedsSession(void)
{
    ChannelOpenHarness harness;

    InitChannelOpenHarness(&harness, NULL, 0);
    AssertIntEQ(wolfSSH_SetAppChannels(harness.ssh, 1), WS_SUCCESS);

    AssertIntEQ(wolfSSH_SFTP_accept(harness.ssh), WS_INVALID_STATE_E);
    AssertIntEQ(harness.io.outSz, 0);
    AssertIntEQ(harness.ssh->error, WS_SUCCESS);
    AssertIntEQ(harness.ssh->acceptState, ACCEPT_SERVER_USERAUTH_SENT);

    FreeChannelOpenHarness(&harness);
}

/* Called ahead of accept(), which is how a server that set the flag on the
 * context reaches this entry point. The refusal has to come from the gate:
 * running the handshake instead returns with no channel open in this mode,
 * and the SFTP exchange then fails on the missing channel. */
static void TestSftpAcceptAppChannelsRefusesPreAccept(void)
{
    ChannelOpenHarness harness;

    InitChannelOpenHarness(&harness, NULL, 0);
    AssertIntEQ(wolfSSH_SetAppChannels(harness.ssh, 1), WS_SUCCESS);
    harness.ssh->acceptState = ACCEPT_BEGIN;

    AssertIntEQ(wolfSSH_SFTP_accept(harness.ssh), WS_INVALID_STATE_E);
    /* Nothing sent, so no handshake was started ... */
    AssertIntEQ(harness.io.outSz, 0);
    AssertIntEQ(harness.ssh->acceptState, ACCEPT_BEGIN);
    /* ... and the subsystem name the legacy branch sets was not set. */
    AssertNull(harness.ssh->channelName);
    AssertIntEQ(harness.ssh->error, WS_SUCCESS);

    FreeChannelOpenHarness(&harness);
}

/* A granted shell is not an sftp grant: the INIT the peer pushes on that
 * channel stays unread. */
static void TestSftpAcceptAppChannelsRefusesShell(void)
{
    ChannelOpenHarness harness;
    WOLFSSH_CHANNEL* channel;
    byte in[64];
    word32 inSz;

    channel = SeedAppChannelsSession(&harness, "shell", NULL);
    inSz = BuildSftpInitDataPacket(channel->channel, in, sizeof(in));
    RepointHarnessInput(&harness, in, inSz);

    AssertIntEQ(wolfSSH_SFTP_accept(harness.ssh), WS_INVALID_STATE_E);
    AssertIntEQ(harness.io.outSz, 0);
    AssertIntEQ(harness.io.inOff, 0);
    AssertIntEQ(harness.ssh->error, WS_SUCCESS);

    FreeChannelOpenHarness(&harness);
}

/* A name that only starts with sftp is not an sftp grant. */
static void TestSftpAcceptAppChannelsRefusesPrefixName(void)
{
    ChannelOpenHarness harness;
    WOLFSSH_CHANNEL* channel;
    byte in[64];
    word32 inSz;

    channel = SeedAppChannelsSession(&harness, "subsystem", "sftpx");
    inSz = BuildSftpInitDataPacket(channel->channel, in, sizeof(in));
    RepointHarnessInput(&harness, in, inSz);

    AssertIntEQ(wolfSSH_SFTP_accept(harness.ssh), WS_INVALID_STATE_E);
    AssertIntEQ(harness.io.outSz, 0);
    AssertIntEQ(harness.io.inOff, 0);
    AssertIntEQ(harness.ssh->error, WS_SUCCESS);

    FreeChannelOpenHarness(&harness);
}

/* A granted name whose wire length runs past an embedded NUL is not an
 * sftp grant: the four bytes ahead of the NUL match, the name does not. */
static void TestSftpAcceptAppChannelsRefusesNulName(void)
{
    ChannelOpenHarness harness;
    WOLFSSH_CHANNEL* channel;
    static const byte nulName[] = {
        's', 'f', 't', 'p', 0, 'e', 'v', 'i', 'l'
    };
    byte payload[128];
    byte in[128];
    word32 idx = 0;
    word32 inSz;

    sessionReqCbCalls = 0;
    sessionReqCbReturn = 0;

    InitChannelOpenHarness(&harness, NULL, 0);
    AssertIntEQ(wolfSSH_SetAppChannels(harness.ssh, 1), WS_SUCCESS);
    AssertIntEQ(wolfSSH_CTX_SetChannelReqSubsysCb(harness.ctx,
                RecordingSessionReqCb), WS_SUCCESS);

    channel = SeedUnconfirmedChannel(&harness);
    AssertIntEQ(ChannelUpdatePeer(channel, 5, 1024, 1024), WS_SUCCESS);
    channel->openConfirmed = 1;

    /* Built here rather than with BuildChannelStringRequestPacket(): that
     * takes the name as a C string, which cannot carry the NUL. */
    idx = AppendUint32(payload, sizeof(payload), idx, channel->channel);
    idx = AppendString(payload, sizeof(payload), idx, "subsystem");
    idx = AppendByte(payload, sizeof(payload), idx, 1);
    idx = AppendUint32(payload, sizeof(payload), idx, (word32)sizeof(nulName));
    idx = AppendData(payload, sizeof(payload), idx, nulName, sizeof(nulName));
    inSz = WrapPacket(MSGID_CHANNEL_REQUEST, payload, idx, in, sizeof(in));
    RepointHarnessInput(&harness, in, inSz);

    /* The callback reads a C string, so it sees sftp and grants it. */
    AssertIntEQ(DoReceive(harness.ssh), WS_SUCCESS);
    AssertIntEQ(sessionReqCbCalls, 1);
    AssertIntEQ(WSTRCMP(sessionReqCbCommand, "sftp"), 0);
    AssertIntEQ(ParseMsgId(harness.io.out, harness.io.outSz),
            MSGID_CHANNEL_SUCCESS);

    inSz = BuildSftpInitDataPacket(channel->channel, in, sizeof(in));
    RepointHarnessInput(&harness, in, inSz);

    AssertIntEQ(wolfSSH_SFTP_accept(harness.ssh), WS_INVALID_STATE_E);
    AssertIntEQ(harness.io.outSz, 0);
    AssertIntEQ(harness.io.inOff, 0);
    AssertIntEQ(harness.ssh->error, WS_SUCCESS);

    FreeChannelOpenHarness(&harness);
}

/* Four bytes that are not sftp are not an sftp grant. */
static void TestSftpAcceptAppChannelsRefusesSameLengthName(void)
{
    ChannelOpenHarness harness;
    WOLFSSH_CHANNEL* channel;
    byte in[64];
    word32 inSz;

    channel = SeedAppChannelsSession(&harness, "subsystem", "sfxp");
    inSz = BuildSftpInitDataPacket(channel->channel, in, sizeof(in));
    RepointHarnessInput(&harness, in, inSz);

    AssertIntEQ(wolfSSH_SFTP_accept(harness.ssh), WS_INVALID_STATE_E);
    AssertIntEQ(harness.io.outSz, 0);
    AssertIntEQ(harness.io.inOff, 0);
    AssertIntEQ(harness.ssh->error, WS_SUCCESS);

    FreeChannelOpenHarness(&harness);
}

/* The grant the mode relies on: the subsystem callback took sftp, so the
 * INIT is answered with a VERSION and accept() stays parked. */
static void TestSftpAcceptAppChannelsServesGrantedSftp(void)
{
    ChannelOpenHarness harness;
    WOLFSSH_CHANNEL* channel;
    byte in[64];
    word32 inSz;
    /* Offset of the SFTP type byte in the packet the server sends: the
     * SSH packet header, then the CHANNEL_DATA payload of recipient
     * channel and data-string length, then the SFTP length field. */
    const word32 sftpIdx = LENGTH_SZ + PAD_LENGTH_SZ + MSG_ID_SZ
            + UINT32_SZ + UINT32_SZ + UINT32_SZ;

    channel = SeedAppChannelsSession(&harness, "subsystem", "sftp");
    inSz = BuildSftpInitDataPacket(channel->channel, in, sizeof(in));
    RepointHarnessInput(&harness, in, inSz);

    AssertIntEQ(wolfSSH_SFTP_accept(harness.ssh), WS_SFTP_COMPLETE);
    AssertIntEQ(ParseMsgId(harness.io.out, harness.io.outSz),
            MSGID_CHANNEL_DATA);
    AssertTrue(harness.io.outSz > sftpIdx);
    AssertIntEQ(harness.io.out[sftpIdx], WOLFSSH_FTP_VERSION);
    AssertIntEQ(harness.ssh->acceptState, ACCEPT_SERVER_USERAUTH_SENT);

    FreeChannelOpenHarness(&harness);
}


/* An established session is gated too. A server that turns the mode on
 * late is past everything accept() would have checked, so the grant is
 * the only thing left saying what the channel is: a granted shell is not
 * an sftp grant, whatever state accept() finished in. */
static void TestSftpAcceptAppChannelsRefusesEstablishedShell(void)
{
    ChannelOpenHarness harness;
    WOLFSSH_CHANNEL* channel;
    byte in[64];
    word32 inSz;

    channel = SeedAppChannelsSession(&harness, "shell", NULL);
    harness.ssh->acceptState = ACCEPT_CLIENT_SESSION_ESTABLISHED;
    inSz = BuildSftpInitDataPacket(channel->channel, in, sizeof(in));
    RepointHarnessInput(&harness, in, inSz);

    AssertIntEQ(wolfSSH_SFTP_accept(harness.ssh), WS_INVALID_STATE_E);
    AssertIntEQ(harness.io.outSz, 0);
    AssertIntEQ(harness.io.inOff, 0);
    AssertIntEQ(harness.ssh->error, WS_SUCCESS);

    FreeChannelOpenHarness(&harness);
}

/* The other half of that: asking in every state must not refuse a session
 * the callback did grant sftp on, wherever accept() left off. */
static void TestSftpAcceptAppChannelsServesEstablishedSftp(void)
{
    ChannelOpenHarness harness;
    WOLFSSH_CHANNEL* channel;
    byte in[64];
    word32 inSz;

    channel = SeedAppChannelsSession(&harness, "subsystem", "sftp");
    harness.ssh->acceptState = ACCEPT_CLIENT_SESSION_ESTABLISHED;
    inSz = BuildSftpInitDataPacket(channel->channel, in, sizeof(in));
    RepointHarnessInput(&harness, in, inSz);

    AssertIntEQ(wolfSSH_SFTP_accept(harness.ssh), WS_SFTP_COMPLETE);
    AssertIntEQ(ParseMsgId(harness.io.out, harness.io.outSz),
            MSGID_CHANNEL_DATA);

    FreeChannelOpenHarness(&harness);
}

/* The grant clause of the gate on its own. Everything else it asks for
 * still matches -- a subsystem channel carrying "sftp" -- so the cleared
 * grant is the only thing left that can refuse. The refusals above all
 * stop on the type or the command, and would pass with the clause gone. */
static void TestSftpAcceptAppChannelsNeedsGrantAlone(void)
{
    ChannelOpenHarness harness;
    WOLFSSH_CHANNEL* channel;
    byte in[64];
    word32 inSz;

    channel = SeedAppChannelsSession(&harness, "subsystem", "sftp");
    AssertIntEQ(channel->sessionType, WOLFSSH_SESSION_SUBSYSTEM);
    AssertIntEQ(channel->commandSz, 4);
    AssertIntEQ(channel->sessionGranted, 1);

    /* White box: the callback's answer taken back, the request that won
     * it left as it was. */
    channel->sessionGranted = 0;

    inSz = BuildSftpInitDataPacket(channel->channel, in, sizeof(in));
    RepointHarnessInput(&harness, in, inSz);

    AssertIntEQ(wolfSSH_SFTP_accept(harness.ssh), WS_INVALID_STATE_E);
    AssertIntEQ(harness.io.outSz, 0);
    AssertIntEQ(harness.io.inOff, 0);
    AssertIntEQ(harness.ssh->error, WS_SUCCESS);

    FreeChannelOpenHarness(&harness);
}

/* A refused "subsystem sftp" leaves the channel as it was: the refusal
 * puts the session type and command back and records no grant, so
 * wolfSSH_SFTP_accept() has nothing to serve. rejectVia 0 registers no
 * callback at all (app channels alone refuse); 1 registers one that
 * rejects. */
static void CheckSftpAcceptRefusesUngranted(int rejectVia)
{
    ChannelOpenHarness harness;
    WOLFSSH_CHANNEL* channel;
    byte in[128];
    word32 inSz;

    sessionReqCbCalls = 0;
    sessionReqCbReturn = (rejectVia == 0) ? 0 : 1;

    InitChannelOpenHarness(&harness, NULL, 0);
    AssertIntEQ(wolfSSH_SetAppChannels(harness.ssh, 1), WS_SUCCESS);
    if (rejectVia != 0) {
        AssertIntEQ(wolfSSH_CTX_SetChannelReqSubsysCb(harness.ctx,
                    RecordingSessionReqCb), WS_SUCCESS);
    }

    channel = SeedUnconfirmedChannel(&harness);
    AssertIntEQ(ChannelUpdatePeer(channel, 5, 1024, 1024), WS_SUCCESS);
    channel->openConfirmed = 1;

    inSz = BuildChannelStringRequestPacket(channel->channel, "subsystem", 1,
            "sftp", in, sizeof(in));
    RepointHarnessInput(&harness, in, inSz);
    AssertIntEQ(DoReceive(harness.ssh), WS_SUCCESS);
    /* With a callback registered, it did the refusing, not app channels
     * standing in for a missing one. */
    AssertIntEQ(sessionReqCbCalls, (rejectVia == 0) ? 0 : 1);
    /* Either way the peer is told the subsystem was refused. */
    AssertIntEQ(ParseMsgId(harness.io.out, harness.io.outSz),
            MSGID_CHANNEL_FAILURE);

    inSz = BuildSftpInitDataPacket(channel->channel, in, sizeof(in));
    RepointHarnessInput(&harness, in, inSz);

    AssertIntEQ(wolfSSH_SFTP_accept(harness.ssh), WS_INVALID_STATE_E);
    AssertIntEQ(harness.io.outSz, 0);

    FreeChannelOpenHarness(&harness);
}


static void TestSftpAcceptAppChannelsRefusesNoCb(void)
{
    CheckSftpAcceptRefusesUngranted(0);
}


static void TestSftpAcceptAppChannelsRefusesRejectedCb(void)
{
    CheckSftpAcceptRefusesUngranted(1);
}


/* wolfSSH_accept()'s divert to the built-in server matches the subsystem
 * name whole, by length as well as bytes. The last case is the control:
 * with no name that does divert, a harness that never reached the check
 * would pass every refusal above it. */
static void TestAcceptDivertMatchesSftpNameWhole(void)
{
    static const struct {
        const char* name;
        word32 nameSz;
        byte divert;
    } cases[] = {
        { "sftpx",     5, 0 },  /* longer than sftp */
        { "sfxp",      4, 0 },  /* the length of sftp, other bytes */
        { "sftp\0evil", 9, 0 }, /* sftp up to an embedded NUL */
        { "sftp",      4, 1 },
    };
    ChannelOpenHarness harness;
    WOLFSSH_CHANNEL* channel;
    byte payload[128];
    byte in[128];
    word32 idx;
    word32 inSz;
    word32 i;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        InitChannelOpenHarness(&harness, NULL, 0);
        channel = SeedUnconfirmedChannel(&harness);
        AssertIntEQ(ChannelUpdatePeer(channel, 5, 1024, 1024), WS_SUCCESS);
        channel->openConfirmed = 1;

        idx = 0;
        idx = AppendUint32(payload, sizeof(payload), idx, channel->channel);
        idx = AppendString(payload, sizeof(payload), idx, "subsystem");
        idx = AppendByte(payload, sizeof(payload), idx, 1);
        idx = AppendUint32(payload, sizeof(payload), idx, cases[i].nameSz);
        idx = AppendData(payload, sizeof(payload), idx,
                (const byte*)cases[i].name, cases[i].nameSz);
        inSz = WrapPacket(MSGID_CHANNEL_REQUEST, payload, idx, in, sizeof(in));
        RepointHarnessInput(&harness, in, inSz);

        /* Neither app-channels nor a callback, so the request is granted
         * and the session is the one wolfSSH_accept() goes on to serve. */
        AssertIntEQ(DoReceive(harness.ssh), WS_SUCCESS);
        AssertIntEQ(channel->commandSz, cases[i].nameSz);
        RepointHarnessInput(&harness, NULL, 0);

        harness.ssh->acceptState = ACCEPT_SERVER_CHANNEL_ACCEPT_SENT;
        if (cases[i].divert) {
            /* The built-in server has the session, and stops on the INIT
             * the empty input cannot supply. */
            wolfSSH_accept(harness.ssh);
            AssertIntEQ(harness.ssh->acceptState, ACCEPT_INIT_SFTP);
        }
        else {
            AssertIntEQ(wolfSSH_accept(harness.ssh), WS_SUCCESS);
            AssertIntEQ(harness.ssh->acceptState,
                    ACCEPT_CLIENT_SESSION_ESTABLISHED);
        }

        FreeChannelOpenHarness(&harness);
    }
}



/* A subsystem callback that refuses sftp answers CHANNEL_FAILURE and
 * leaves the client state short of CLIENT_DONE, so accept() stops there
 * rather than handing the refused session to the built-in server. The
 * same name, granted, does divert. */
static void CheckAcceptDivertNeedsSftpGrant(int reject)
{
    ChannelOpenHarness harness;
    WOLFSSH_CHANNEL* channel;
    byte in[128];
    word32 inSz;

    sessionReqCbCalls = 0;
    sessionReqCbReturn = reject;

    InitChannelOpenHarness(&harness, NULL, 0);
    AssertIntEQ(wolfSSH_CTX_SetChannelReqSubsysCb(harness.ctx,
                RecordingSessionReqCb), WS_SUCCESS);

    channel = SeedUnconfirmedChannel(&harness);
    AssertIntEQ(ChannelUpdatePeer(channel, 5, 1024, 1024), WS_SUCCESS);
    channel->openConfirmed = 1;

    inSz = BuildChannelStringRequestPacket(channel->channel, "subsystem", 1,
            "sftp", in, sizeof(in));
    RepointHarnessInput(&harness, in, inSz);

    AssertIntEQ(DoReceive(harness.ssh), WS_SUCCESS);
    AssertIntEQ(sessionReqCbCalls, 1);
    AssertIntEQ(channel->sessionGranted, reject ? 0 : 1);
    AssertIntEQ(ParseMsgId(harness.io.out, harness.io.outSz),
            reject ? MSGID_CHANNEL_FAILURE : MSGID_CHANNEL_SUCCESS);
    RepointHarnessInput(&harness, NULL, 0);

    harness.ssh->acceptState = ACCEPT_SERVER_CHANNEL_ACCEPT_SENT;
    if (reject) {
        /* Short of CLIENT_DONE, so accept() diverts nowhere. */
        AssertIntEQ(wolfSSH_accept(harness.ssh), WS_FATAL_ERROR);
        AssertIntEQ(harness.ssh->acceptState,
                ACCEPT_SERVER_CHANNEL_ACCEPT_SENT);
    }
    else {
        /* The control: the same name, granted, does reach the built-in
         * server, which stops on the INIT the empty input cannot supply. */
        wolfSSH_accept(harness.ssh);
        AssertIntEQ(harness.ssh->acceptState, ACCEPT_INIT_SFTP);
    }

    FreeChannelOpenHarness(&harness);
}


static void TestAcceptDivertNeedsSftpGrant(void)
{
    CheckAcceptDivertNeedsSftpGrant(1);
    CheckAcceptDivertNeedsSftpGrant(0);
}


/* The divert's grant clause on its own. The request was granted, so the
 * type, the command and the client state are all what the built-in server
 * wants; only the grant is gone. The refusal above stops short of the
 * divert on the client state, so it would pass with the clause gone. */
static void TestAcceptDivertNeedsSftpGrantAlone(void)
{
    ChannelOpenHarness harness;
    WOLFSSH_CHANNEL* channel;
    byte in[128];
    word32 inSz;

    sessionReqCbCalls = 0;
    sessionReqCbReturn = 0;

    InitChannelOpenHarness(&harness, NULL, 0);
    AssertIntEQ(wolfSSH_CTX_SetChannelReqSubsysCb(harness.ctx,
                RecordingSessionReqCb), WS_SUCCESS);

    channel = SeedUnconfirmedChannel(&harness);
    AssertIntEQ(ChannelUpdatePeer(channel, 5, 1024, 1024), WS_SUCCESS);
    channel->openConfirmed = 1;

    inSz = BuildChannelStringRequestPacket(channel->channel, "subsystem", 1,
            "sftp", in, sizeof(in));
    RepointHarnessInput(&harness, in, inSz);
    AssertIntEQ(DoReceive(harness.ssh), WS_SUCCESS);
    AssertIntEQ(sessionReqCbCalls, 1);
    AssertIntEQ(channel->sessionGranted, 1);
    AssertIntEQ(harness.ssh->clientState, CLIENT_DONE);
    RepointHarnessInput(&harness, NULL, 0);

    /* White box: as above, the grant alone taken back. */
    channel->sessionGranted = 0;

    harness.ssh->acceptState = ACCEPT_SERVER_CHANNEL_ACCEPT_SENT;
    AssertIntEQ(wolfSSH_accept(harness.ssh), WS_SUCCESS);
    AssertIntEQ(harness.ssh->acceptState, ACCEPT_CLIENT_SESSION_ESTABLISHED);

    FreeChannelOpenHarness(&harness);
}
#endif /* WOLFSSH_SFTP */

#ifdef WOLFSSH_SCP

/* Same for the SCP divert, which otherwise reads only the command. An
 * exec callback that refuses "scp ..." must not leave the built-in SCP
 * server holding the session it just refused. */
static void CheckAcceptDivertNeedsScpGrant(int reject)
{
    ChannelOpenHarness harness;
    WOLFSSH_CHANNEL* channel;
    byte in[128];
    word32 inSz;

    sessionReqCbCalls = 0;
    sessionReqCbReturn = reject;

    InitChannelOpenHarness(&harness, NULL, 0);
    AssertIntEQ(wolfSSH_CTX_SetChannelReqExecCb(harness.ctx,
                RecordingSessionReqCb), WS_SUCCESS);

    channel = SeedUnconfirmedChannel(&harness);
    AssertIntEQ(ChannelUpdatePeer(channel, 5, 1024, 1024), WS_SUCCESS);
    channel->openConfirmed = 1;

    inSz = BuildChannelStringRequestPacket(channel->channel, "exec", 1,
            "scp -t /tmp/f", in, sizeof(in));
    RepointHarnessInput(&harness, in, inSz);

    AssertIntEQ(DoReceive(harness.ssh), WS_SUCCESS);
    AssertIntEQ(sessionReqCbCalls, 1);
    AssertIntEQ(channel->sessionGranted, reject ? 0 : 1);
    RepointHarnessInput(&harness, NULL, 0);

    harness.ssh->acceptState = ACCEPT_SERVER_CHANNEL_ACCEPT_SENT;
    if (reject) {
        /* Short of CLIENT_DONE, so accept() diverts nowhere. */
        AssertIntEQ(wolfSSH_accept(harness.ssh), WS_FATAL_ERROR);
        AssertIntEQ(harness.ssh->acceptState,
                ACCEPT_SERVER_CHANNEL_ACCEPT_SENT);
    }
    else {
        AssertIntEQ(wolfSSH_accept(harness.ssh), WS_SCP_INIT);
        AssertIntEQ(harness.ssh->acceptState, ACCEPT_INIT_SCP_TRANSFER);
    }

    FreeChannelOpenHarness(&harness);
}


static void TestAcceptDivertNeedsScpGrant(void)
{
    CheckAcceptDivertNeedsScpGrant(1);
    CheckAcceptDivertNeedsScpGrant(0);
}


/* Same for the SCP divert, which reads the command the exec callback
 * granted. */
static void TestAcceptDivertNeedsScpGrantAlone(void)
{
    ChannelOpenHarness harness;
    WOLFSSH_CHANNEL* channel;
    byte in[128];
    word32 inSz;

    sessionReqCbCalls = 0;
    sessionReqCbReturn = 0;

    InitChannelOpenHarness(&harness, NULL, 0);
    AssertIntEQ(wolfSSH_CTX_SetChannelReqExecCb(harness.ctx,
                RecordingSessionReqCb), WS_SUCCESS);

    channel = SeedUnconfirmedChannel(&harness);
    AssertIntEQ(ChannelUpdatePeer(channel, 5, 1024, 1024), WS_SUCCESS);
    channel->openConfirmed = 1;

    inSz = BuildChannelStringRequestPacket(channel->channel, "exec", 1,
            "scp -t /tmp/f", in, sizeof(in));
    RepointHarnessInput(&harness, in, inSz);
    AssertIntEQ(DoReceive(harness.ssh), WS_SUCCESS);
    AssertIntEQ(sessionReqCbCalls, 1);
    AssertIntEQ(channel->sessionGranted, 1);
    AssertIntEQ(harness.ssh->clientState, CLIENT_DONE);
    RepointHarnessInput(&harness, NULL, 0);

    channel->sessionGranted = 0;

    harness.ssh->acceptState = ACCEPT_SERVER_CHANNEL_ACCEPT_SENT;
    AssertIntEQ(wolfSSH_accept(harness.ssh), WS_SUCCESS);
    AssertIntEQ(harness.ssh->acceptState, ACCEPT_CLIENT_SESSION_ESTABLISHED);

    FreeChannelOpenHarness(&harness);
}


/* The SCP divert reads only the command, so "scp" has to stand as its own
 * token: a bare prefix match takes "scpbackup" into the built-in SCP
 * server. A NUL anywhere in the command hides what follows it from the
 * parse that serves the transfer, whether it sits where the space belongs
 * or past a good token boundary. wolfsshd's exec callback asks the same
 * question with the same helper, so the two cannot answer it
 * differently. */
static void TestAcceptDivertMatchesScpCommandToken(void)
{
    static const struct {
        const char* cmd;
        word32 cmdSz;
        int divert;
    } cases[] = {
        { "scp -f /tmp/a",   13, 1 },  /* what the real client sends */
        { "scp",              3, 1 },  /* the token alone */
        { "scpbackup foo",   13, 0 },  /* the token is only a prefix */
        { "scp\0 -f /tmp/a", 14, 0 }, /* a NUL where the space belongs */
        { "scp -t /d\0x",    11, 0 }, /* a NUL hiding a tail past the token */
        { "scp -t /d\0",     10, 0 }, /* a NUL counted at the end */
        { "sc",               2, 0 },  /* shorter than the token */
        { "ls",               2, 0 }
    };
    ChannelOpenHarness harness;
    WOLFSSH_CHANNEL* channel;
    byte payload[128];
    byte in[128];
    word32 idx;
    word32 inSz;
    word32 i;

    AssertIntEQ(wolfSSH_ChannelCommandIsScp(NULL), WS_BAD_ARGUMENT);

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        InitChannelOpenHarness(&harness, NULL, 0);
        channel = SeedUnconfirmedChannel(&harness);
        AssertIntEQ(ChannelUpdatePeer(channel, 5, 1024, 1024), WS_SUCCESS);
        channel->openConfirmed = 1;

        idx = 0;
        idx = AppendUint32(payload, sizeof(payload), idx, channel->channel);
        idx = AppendString(payload, sizeof(payload), idx, "exec");
        idx = AppendByte(payload, sizeof(payload), idx, 1);
        idx = AppendUint32(payload, sizeof(payload), idx, cases[i].cmdSz);
        idx = AppendData(payload, sizeof(payload), idx,
                (const byte*)cases[i].cmd, cases[i].cmdSz);
        inSz = WrapPacket(MSGID_CHANNEL_REQUEST, payload, idx, in, sizeof(in));
        RepointHarnessInput(&harness, in, inSz);

        /* Neither app-channels nor a callback, so the request is granted
         * and the session is the one wolfSSH_accept() goes on to serve. */
        AssertIntEQ(DoReceive(harness.ssh), WS_SUCCESS);
        AssertIntEQ(channel->commandSz, cases[i].cmdSz);
        AssertIntEQ(wolfSSH_ChannelCommandIsScp(channel), cases[i].divert);
        RepointHarnessInput(&harness, NULL, 0);

        harness.ssh->acceptState = ACCEPT_SERVER_CHANNEL_ACCEPT_SENT;
        if (cases[i].divert) {
            AssertIntEQ(wolfSSH_accept(harness.ssh), WS_SCP_INIT);
            AssertIntEQ(harness.ssh->acceptState, ACCEPT_INIT_SCP_TRANSFER);
        }
        else {
            AssertIntEQ(wolfSSH_accept(harness.ssh), WS_SUCCESS);
            AssertIntEQ(harness.ssh->acceptState,
                    ACCEPT_CLIENT_SESSION_ESTABLISHED);
        }

        FreeChannelOpenHarness(&harness);
    }
}


/* Zero-length channel data is well-formed but carries no SCP record. The
 * record read must wait for the newline rather than report the empty read
 * as a record, which the sink would dispatch on a stale or zero (C) type. */
static void TestScpZeroLengthDataIsNoRecord(void)
{
    ChannelOpenHarness harness;
    WOLFSSH_CHANNEL* channel;
    byte in[128];
    word32 inSz;

    InitChannelOpenHarness(&harness, NULL, 0);
    channel = SeedUnconfirmedChannel(&harness);
    AssertIntEQ(ChannelUpdatePeer(channel, 5, 1024, 1024), WS_SUCCESS);
    channel->openConfirmed = 1;

    inSz = BuildChannelDataPacket(channel->channel, "", in, sizeof(in));
    inSz += BuildChannelDataPacket(channel->channel, "D0755 0 sub\n",
            in + inSz, sizeof(in) - inSz);
    RepointHarnessInput(&harness, in, inSz);

    AssertIntEQ(ReceiveScpMessage(harness.ssh), WS_SUCCESS);
    AssertIntEQ(harness.ssh->scpMsgType, WOLFSSH_SCP_MSG_DIR);
    AssertNotNull(harness.ssh->scpFileName);
    AssertStrEQ(harness.ssh->scpFileName, "sub");
    AssertIntEQ(harness.ssh->scpRecvMsgSz, 0);

    FreeChannelOpenHarness(&harness);
}


/* A worker pass that handles no channel data reports the last receive id,
 * which can name a channel already closed. A record read after it must not
 * return that as an error, as E and warning records set no status of their
 * own. */
static void TestScpStaleChannelIdIsNoError(void)
{
    ChannelOpenHarness harness;
    WOLFSSH_CHANNEL* channel;
    byte payload[16];
    byte in[128];
    word32 idx;
    word32 inSz;

    InitChannelOpenHarness(&harness, NULL, 0);
    channel = SeedUnconfirmedChannel(&harness);
    AssertIntEQ(ChannelUpdatePeer(channel, 5, 1024, 1024), WS_SUCCESS);
    channel->openConfirmed = 1;
    harness.ssh->lastRxId = channel->channel + 1;

    idx = AppendString(payload, sizeof(payload), 0, "");
    inSz = WrapPacket(MSGID_IGNORE, payload, idx, in, sizeof(in));
    inSz += BuildChannelDataPacket(channel->channel, "E\n",
            in + inSz, sizeof(in) - inSz);
    RepointHarnessInput(&harness, in, inSz);

    AssertIntEQ(ReceiveScpMessage(harness.ssh), WS_SUCCESS);
    AssertIntEQ(harness.ssh->scpMsgType, WOLFSSH_SCP_MSG_END_DIR);
    AssertIntEQ(harness.ssh->scpRecvMsgSz, 0);

    FreeChannelOpenHarness(&harness);
}


/* Where needle first appears in buf, or NULL. */
static const byte* MemFind(const byte* buf, word32 bufSz, const byte* needle,
        word32 needleSz)
{
    word32 i;

    for (i = 0; needleSz <= bufSz && i <= bufSz - needleSz; i++) {
        if (WMEMCMP(buf + i, needle, needleSz) == 0)
            return buf + i;
    }

    return NULL;
}

/* An application send callback that names a file with a newline. */
static int ScpSendNewlineNameCb(WOLFSSH* ssh, int state, const char* peerRequest,
        char* fileName, word32 fileNameSz, word64* mTime, word64* aTime,
        int* fileMode, word32 fileOffset, word32* totalFileSz, byte* buf,
        word32 bufSz, void* ctx)
{
    (void)ssh; (void)state; (void)peerRequest; (void)mTime; (void)aTime;
    (void)fileOffset; (void)ctx;

    WSTRNCPY(fileName, "a\nC0644 1 x", fileNameSz);
    *fileMode = 0644;
    *totalFileSz = 1;
    if (bufSz < 1)
        return WS_SCP_ABORT;
    buf[0] = 'x';
    return 1;
}

/* Whatever the send callback, a name holding a newline never goes out in a
 * C record: the transfer stops with an error record instead. */
static void TestScpSourceRefusesNewlineName(void)
{
    ChannelOpenHarness harness;
    WOLFSSH_CHANNEL* channel;
    const char* reason = "file name contains a newline";
    byte payload[16];
    byte in[64];
    word32 idx;
    word32 inSz;

    InitChannelOpenHarness(&harness, NULL, 0);
    wolfSSH_SetScpSend(harness.ctx, ScpSendNewlineNameCb);
    channel = SeedUnconfirmedChannel(&harness);
    AssertIntEQ(ChannelUpdatePeer(channel, 5, 1024, 1024), WS_SUCCESS);
    channel->openConfirmed = 1;
    harness.ssh->scpState = SCP_SOURCE_INIT;
    harness.ssh->scpRequestType = WOLFSSH_SCP_SINGLE_FILE_REQUEST;

    /* the sink's ready byte */
    idx = AppendUint32(payload, sizeof(payload), 0, channel->channel);
    idx = AppendStringSz(payload, sizeof(payload), idx, "", 1);
    inSz = WrapPacket(MSGID_CHANNEL_DATA, payload, idx, in, sizeof(in));
    RepointHarnessInput(&harness, in, inSz);

    AssertIntEQ(wolfSSH_TestDoScpSource(harness.ssh), WS_FATAL_ERROR);
    AssertIntEQ(harness.ssh->scpFileHeaderSent, 0);
    AssertNotNull(MemFind(harness.io.out, harness.io.outSz,
            (const byte*)reason, (word32)WSTRLEN(reason)));
    AssertNull(MemFind(harness.io.out, harness.io.outSz,
            (const byte*)"C0644", 5));

    FreeChannelOpenHarness(&harness);
}

#endif /* WOLFSSH_SCP */

/* The grant an application reads through the public accessor is the one the
 * channel records: clear while the request that would set it is still being
 * answered, set once it has been. */
static void TestChannelGetSessionGrantedAccessor(void)
{
    ChannelOpenHarness harness;
    WOLFSSH_CHANNEL* channel;
    byte in[128];
    word32 inSz;

    AssertIntEQ(wolfSSH_ChannelGetSessionGranted(NULL), WS_BAD_ARGUMENT);

    InitChannelOpenHarness(&harness, NULL, 0);
    channel = SeedUnconfirmedChannel(&harness);
    AssertIntEQ(ChannelUpdatePeer(channel, 5, 1024, 1024), WS_SUCCESS);
    channel->openConfirmed = 1;
    AssertIntEQ(wolfSSH_ChannelGetSessionGranted(channel), 0);

    inSz = BuildChannelStringRequestPacket(channel->channel, "exec", 1,
            "ls", in, sizeof(in));
    RepointHarnessInput(&harness, in, inSz);

    AssertIntEQ(DoReceive(harness.ssh), WS_SUCCESS);
    AssertIntEQ(wolfSSH_ChannelGetSessionGranted(channel), 1);
    AssertIntEQ(wolfSSH_ChannelGetSessionGranted(channel),
            channel->sessionGranted);

    FreeChannelOpenHarness(&harness);
}


/* A username change after the first userauth request must end the session. */
static void TestUsernameChangeDisconnects(void)
{
    ChannelOpenHarness harness;
    byte inAlice[128];
    byte inBob[128];
    word32 inAliceSz;
    word32 inBobSz;

    inAliceSz = BuildUserAuthPasswordRequest("alice", "pw",
            inAlice, sizeof(inAlice));
    inBobSz = BuildUserAuthPasswordRequest("bob", "pw", inBob, sizeof(inBob));

    ResetAuthCbRecord();
    InitUserAuthHarness(&harness, inAlice, inAliceSz);

    /* First request binds the username; callback sees alice and rejects. */
    AssertIntEQ(DoReceive(harness.ssh), WS_SUCCESS);
    AssertStrEQ(authCbUserName, "alice");

    /* Second request changes the username: session must be torn down and the
     * callback must not be invoked as bob. */
    ResetAuthCbRecord();
    RepointHarnessInput(&harness, inBob, inBobSz);
    AssertIntEQ(DoReceive(harness.ssh), WS_FATAL_ERROR);
    AssertIntEQ(harness.ssh->error, WS_INVALID_STATE_E);
    AssertTrue(harness.io.outSz > 0);
    AssertIntEQ(ParseMsgId(harness.io.out, harness.io.outSz), MSGID_DISCONNECT);
    AssertIntEQ(authCbInvoked, 0);

    FreeChannelOpenHarness(&harness);
}

/* A second userauth request that keeps the username is the normal retry path
 * (failed password, or publickey probe then password) and must be accepted. */
static void TestSameUserRetryAllowed(void)
{
    ChannelOpenHarness harness;
    byte inFirst[128];
    byte inSecond[128];
    word32 inFirstSz;
    word32 inSecondSz;

    inFirstSz = BuildUserAuthPasswordRequest("alice", "wrong",
            inFirst, sizeof(inFirst));
    inSecondSz = BuildUserAuthPasswordRequest("alice", "pw",
            inSecond, sizeof(inSecond));

    ResetAuthCbRecord();
    InitUserAuthHarness(&harness, inFirst, inFirstSz);

    /* First request binds alice; the callback rejects the password. */
    AssertIntEQ(DoReceive(harness.ssh), WS_SUCCESS);
    AssertIntEQ(authCbInvoked, 1);
    AssertStrEQ(authCbUserName, "alice");
    AssertIntEQ(ParseMsgId(harness.io.out, harness.io.outSz),
            MSGID_USERAUTH_FAILURE);

    /* Retry as the same user: accepted, callback runs again bound to alice. */
    ResetAuthCbRecord();
    RepointHarnessInput(&harness, inSecond, inSecondSz);
    AssertIntEQ(DoReceive(harness.ssh), WS_SUCCESS);
    AssertIntEQ(harness.ssh->error, WS_SUCCESS);
    AssertIntEQ(authCbInvoked, 1);
    AssertStrEQ(authCbUserName, "alice");
    AssertTrue(harness.io.outSz > 0);
    AssertIntEQ(ParseMsgId(harness.io.out, harness.io.outSz),
            MSGID_USERAUTH_FAILURE);

    FreeChannelOpenHarness(&harness);
}

static int AcceptPasswordUserAuthCb(byte authType, WS_UserAuthData* authData,
        void* ctx)
{
    (void)authData;
    (void)ctx;

    authCbInvoked = 1;
    return (authType == WOLFSSH_USERAUTH_PASSWORD) ?
            WOLFSSH_USERAUTH_SUCCESS : WOLFSSH_USERAUTH_FAILURE;
}

/* A userauth request without a service request draws a disconnect, not a
 * SERVICE_ACCEPT, even with a password the callback accepts. */
static void TestUserAuthBeforeServiceRequestDisconnects(void)
{
    ChannelOpenHarness harness;
    byte in[128];
    word32 inSz;

    inSz = BuildUserAuthPasswordRequest("alice", "pw", in, sizeof(in));

    ResetAuthCbRecord();
    InitChannelOpenHarness(&harness, in, inSz);
    wolfSSH_SetUserAuth(harness.ctx, AcceptPasswordUserAuthCb);
    harness.ssh->acceptState = ACCEPT_KEYED;

    AssertIntEQ(wolfSSH_accept(harness.ssh), WS_FATAL_ERROR);
    AssertIntEQ(harness.ssh->error, WS_MSGID_NOT_ALLOWED_E);
    AssertIntEQ(authCbInvoked, 0);
    AssertIntEQ(harness.ssh->acceptState, ACCEPT_KEYED);
    AssertTrue(harness.io.outSz > 0);
    AssertIntEQ(ParseMsgId(harness.io.out, harness.io.outSz),
            MSGID_DISCONNECT);
    AssertTrue(harness.ssh->disconnected);

    FreeChannelOpenHarness(&harness);
}

/* A userauth request queued right behind the service request draws
 * SERVICE_ACCEPT, then its answer. */
static void TestUserAuthPipelinedAfterServiceRequest(void)
{
    ChannelOpenHarness harness;
    byte payload[32];
    byte in[256];
    word32 inSz;
    word32 idx = 0;
    word32 off;

    idx = AppendString(payload, sizeof(payload), idx, "ssh-userauth");
    inSz = WrapPacket(MSGID_SERVICE_REQUEST, payload, idx, in, sizeof(in));
    inSz += BuildUserAuthPasswordRequest("alice", "pw",
            in + inSz, sizeof(in) - inSz);

    ResetAuthCbRecord();
    InitChannelOpenHarness(&harness, in, inSz);
    wolfSSH_SetUserAuth(harness.ctx, AcceptPasswordUserAuthCb);
    harness.ssh->acceptState = ACCEPT_KEYED;

    /* Stops for want of the channel open that would follow. */
    AssertIntEQ(wolfSSH_accept(harness.ssh), WS_FATAL_ERROR);
    AssertIntEQ(harness.ssh->error, WS_WANT_READ);
    AssertIntEQ(authCbInvoked, 1);
    AssertIntEQ(harness.ssh->acceptState, ACCEPT_SERVER_USERAUTH_SENT);
    AssertIntEQ(harness.io.inOff, harness.io.inSz);
    AssertIntEQ(ParseMsgId(harness.io.out, harness.io.outSz),
            MSGID_SERVICE_ACCEPT);
    off = NextPacketOffset(harness.io.out, harness.io.outSz);
    AssertIntEQ(ParseMsgId(harness.io.out + off, harness.io.outSz - off),
            MSGID_USERAUTH_SUCCESS);
    off += NextPacketOffset(harness.io.out + off, harness.io.outSz - off);
    AssertIntEQ(off, harness.io.outSz);

    FreeChannelOpenHarness(&harness);
}

#define REGRESS_WIPE_SECRET "Rejected-Secret-17105"

/* Whether the secret sits anywhere in the input buffer's allocation. */
static int InputBufferHoldsSecret(WOLFSSH* ssh)
{
    word32 secretSz = (word32)WSTRLEN(REGRESS_WIPE_SECRET);
    word32 i;

    for (i = 0; i + secretSz <= ssh->inputBuffer.bufferSz; i++) {
        if (WMEMCMP(ssh->inputBuffer.buffer + i, REGRESS_WIPE_SECRET,
                    secretSz) == 0) {
            return 1;
        }
    }
    return 0;
}

/* fenrir 17105: a password request after auth has succeeded is refused
 * before dispatch, and the refused packet is wiped, not left for
 * wolfSSH_free(). */
static void TestPostAuthUserAuthRequestWiped(void)
{
    ChannelOpenHarness harness;
    byte in[128];
    word32 inSz;

    inSz = BuildUserAuthPasswordRequest("alice", REGRESS_WIPE_SECRET,
            in, sizeof(in));

    ResetAuthCbRecord();
    InitChannelOpenHarness(&harness, in, inSz);
    wolfSSH_SetUserAuth(harness.ctx, AcceptPasswordUserAuthCb);

    AssertIntEQ(DoReceive(harness.ssh), WS_FATAL_ERROR);
    AssertIntEQ(harness.ssh->error, WS_MSGID_NOT_ALLOWED_E);
    AssertIntEQ(authCbInvoked, 0);
    AssertIntEQ(ParseMsgId(harness.io.out, harness.io.outSz),
            MSGID_DISCONNECT);
    AssertFalse(InputBufferHoldsSecret(harness.ssh));

    /* A retry still fails. */
    AssertIntEQ(DoReceive(harness.ssh), WS_FATAL_ERROR);

    FreeChannelOpenHarness(&harness);
}

/* fenrir 17105: padding under the minimum is refused before dispatch too. */
static void TestShortPaddingPacketWiped(void)
{
    ChannelOpenHarness harness;
    byte in[128];
    word32 inSz;

    inSz = BuildUserAuthPasswordRequest("alice", REGRESS_WIPE_SECRET,
            in, sizeof(in));
    in[UINT32_SZ] = MIN_PAD_LENGTH - 1;

    InitChannelOpenHarness(&harness, in, inSz);

    AssertIntEQ(DoReceive(harness.ssh), WS_FATAL_ERROR);
    AssertIntEQ(harness.ssh->error, WS_BUFFER_E);
    AssertFalse(InputBufferHoldsSecret(harness.ssh));

    FreeChannelOpenHarness(&harness);
}

static int pendingAuthCbCalls;

static int PendingThenAcceptUserAuthCb(byte authType,
        WS_UserAuthData* authData, void* ctx)
{
    (void)authData;
    (void)ctx;

    pendingAuthCbCalls++;
    if (authType != WOLFSSH_USERAUTH_PASSWORD)
        return WOLFSSH_USERAUTH_FAILURE;
    return (pendingAuthCbCalls == 1) ?
            WOLFSSH_USERAUTH_WOULD_BLOCK : WOLFSSH_USERAUTH_SUCCESS;
}

/* fenrir 17105: a pending auth keeps its packet, since the next call
 * dispatches the same request again. */
static void TestPendingUserAuthPacketKept(void)
{
    ChannelOpenHarness harness;
    byte in[128];
    word32 inSz;

    inSz = BuildUserAuthPasswordRequest("alice", REGRESS_WIPE_SECRET,
            in, sizeof(in));

    pendingAuthCbCalls = 0;
    InitChannelOpenHarness(&harness, in, inSz);
    wolfSSH_SetUserAuth(harness.ctx, PendingThenAcceptUserAuthCb);
    harness.ssh->acceptState = ACCEPT_CLIENT_USERAUTH_REQUEST_DONE;

    AssertIntEQ(DoReceive(harness.ssh), WS_FATAL_ERROR);
    AssertIntEQ(harness.ssh->error, WS_AUTH_PENDING);
    AssertIntEQ(pendingAuthCbCalls, 1);
    AssertTrue(harness.ssh->clientState != CLIENT_USERAUTH_DONE);
    AssertTrue(InputBufferHoldsSecret(harness.ssh));

    AssertIntEQ(DoReceive(harness.ssh), WS_SUCCESS);
    AssertIntEQ(pendingAuthCbCalls, 2);
    AssertIntEQ(harness.ssh->clientState, CLIENT_USERAUTH_DONE);
    AssertFalse(InputBufferHoldsSecret(harness.ssh));

    FreeChannelOpenHarness(&harness);
}

#ifdef WOLFSSH_KEYBOARD_INTERACTIVE
static word32 BuildUserAuthKeyboardRequest(const char* user,
        byte* out, word32 outSz)
{
    byte payload[256];
    word32 idx = 0;

    idx = AppendString(payload, sizeof(payload), idx, user);
    idx = AppendString(payload, sizeof(payload), idx, "ssh-connection");
    idx = AppendString(payload, sizeof(payload), idx, "keyboard-interactive");
    idx = AppendString(payload, sizeof(payload), idx, ""); /* language tag */
    idx = AppendString(payload, sizeof(payload), idx, ""); /* submethods */

    return WrapPacket(MSGID_USERAUTH_REQUEST, payload, idx, out, outSz);
}

static word32 BuildUserAuthInfoResponse(const char* response,
        byte* out, word32 outSz)
{
    byte payload[128];
    word32 idx = 0;

    idx = AppendUint32(payload, sizeof(payload), idx, 1); /* responseCount */
    idx = AppendString(payload, sizeof(payload), idx, response);

    return WrapPacket(MSGID_USERAUTH_INFO_RESPONSE, payload, idx, out, outSz);
}

/* The reported attack: pipeline a keyboard-interactive request for alice then
 * bob before answering. The bob request must end the session, not rebind the
 * pending challenge. */
static void TestKbUsernameChangeDisconnects(void)
{
    ChannelOpenHarness harness;
    byte inAlice[128];
    byte inBob[128];
    word32 inAliceSz;
    word32 inBobSz;

    inAliceSz = BuildUserAuthKeyboardRequest("alice", inAlice, sizeof(inAlice));
    inBobSz = BuildUserAuthKeyboardRequest("bob", inBob, sizeof(inBob));

    ResetAuthCbRecord();
    InitUserAuthHarness(&harness, inAlice, inAliceSz);

    /* alice's request opens the challenge: server emits an INFO_REQUEST. */
    AssertIntEQ(DoReceive(harness.ssh), WS_SUCCESS);
    AssertTrue(harness.io.outSz > 0);
    AssertIntEQ(ParseMsgId(harness.io.out, harness.io.outSz),
            MSGID_USERAUTH_INFO_REQUEST);
    AssertIntEQ(authCbInvoked, 0); /* setup only, no response yet */

    /* bob's pipelined request must disconnect, never reach the callback. */
    ResetAuthCbRecord();
    RepointHarnessInput(&harness, inBob, inBobSz);
    AssertIntEQ(DoReceive(harness.ssh), WS_FATAL_ERROR);
    AssertIntEQ(harness.ssh->error, WS_INVALID_STATE_E);
    AssertTrue(harness.io.outSz > 0);
    AssertIntEQ(ParseMsgId(harness.io.out, harness.io.outSz), MSGID_DISCONNECT);
    AssertIntEQ(authCbInvoked, 0);

    FreeChannelOpenHarness(&harness);
}

/* A single-user keyboard-interactive exchange still reaches the callback bound
 * to the originating user. */
static void TestKbSameUserResponseSucceeds(void)
{
    ChannelOpenHarness harness;
    byte inReq[128];
    byte inResp[128];
    word32 inReqSz;
    word32 inRespSz;

    inReqSz = BuildUserAuthKeyboardRequest("alice", inReq, sizeof(inReq));
    inRespSz = BuildUserAuthInfoResponse("secret", inResp, sizeof(inResp));

    ResetAuthCbRecord();
    InitUserAuthHarness(&harness, inReq, inReqSz);

    AssertIntEQ(DoReceive(harness.ssh), WS_SUCCESS);
    AssertIntEQ(ParseMsgId(harness.io.out, harness.io.outSz),
            MSGID_USERAUTH_INFO_REQUEST);

    RepointHarnessInput(&harness, inResp, inRespSz);
    AssertIntEQ(DoReceive(harness.ssh), WS_SUCCESS);
    AssertIntEQ(authCbInvoked, 1);
    AssertStrEQ(authCbUserName, "alice");

    FreeChannelOpenHarness(&harness);
}

/* What round two's setup callback was handed. */
static int kbRound;
static word32 kbSetupResponseCount;
static byte** kbSetupResponses;
static word32* kbSetupResponseLengths;

/* Asks for a second round after the first response, then accepts. */
static int MultiRoundKbUserAuthCb(byte authType, WS_UserAuthData* authData,
        void* ctx)
{
    if (authType == WOLFSSH_USERAUTH_KEYBOARD_SETUP) {
        if (kbRound > 0) {
            kbSetupResponseCount = authData->sf.keyboard.responseCount;
            kbSetupResponses = authData->sf.keyboard.responses;
            kbSetupResponseLengths = authData->sf.keyboard.responseLengths;
        }
        return RecordUserAuthCb(authType, authData, ctx);
    }
    if (authType == WOLFSSH_USERAUTH_KEYBOARD) {
        kbRound++;
        return kbRound == 1 ? WOLFSSH_USERAUTH_SUCCESS_ANOTHER
                            : WOLFSSH_USERAUTH_SUCCESS;
    }
    return WOLFSSH_USERAUTH_INVALID_AUTHTYPE;
}

/* A callback that wants another round gets round two's setup call with the
 * response arrays gone, not pointing at freed memory. */
static void TestKbSecondRoundSetupSeesNoResponses(void)
{
    ChannelOpenHarness harness;
    byte inReq[128];
    byte inResp[128];
    word32 inReqSz;
    word32 inRespSz;

    inReqSz = BuildUserAuthKeyboardRequest("alice", inReq, sizeof(inReq));
    inRespSz = BuildUserAuthInfoResponse("secret", inResp, sizeof(inResp));

    kbRound = 0;
    kbSetupResponseCount = 99;
    kbSetupResponses = NULL;
    kbSetupResponseLengths = NULL;
    ResetAuthCbRecord();
    InitUserAuthHarness(&harness, inReq, inReqSz);
    wolfSSH_SetUserAuth(harness.ctx, MultiRoundKbUserAuthCb);

    AssertIntEQ(DoReceive(harness.ssh), WS_SUCCESS);
    AssertIntEQ(ParseMsgId(harness.io.out, harness.io.outSz),
            MSGID_USERAUTH_INFO_REQUEST);

    /* Round one wants another, so a second INFO_REQUEST follows. */
    RepointHarnessInput(&harness, inResp, inRespSz);
    AssertIntEQ(DoReceive(harness.ssh), WS_SUCCESS);
    AssertIntEQ(kbRound, 1);
    AssertIntEQ(ParseMsgId(harness.io.out, harness.io.outSz),
            MSGID_USERAUTH_INFO_REQUEST);
    AssertIntEQ(kbSetupResponseCount, 0);
    AssertNull(kbSetupResponses);
    AssertNull(kbSetupResponseLengths);

    /* Round two completes the authentication. */
    RepointHarnessInput(&harness, inResp, inRespSz);
    AssertIntEQ(DoReceive(harness.ssh), WS_SUCCESS);
    AssertIntEQ(kbRound, 2);
    AssertIntEQ(harness.ssh->clientState, CLIENT_USERAUTH_DONE);

    FreeChannelOpenHarness(&harness);
}

/* The handler refuses a server session on its own, as if the filter had
 * let an INFO_REQUEST through and the client-side flag were somehow set. */
static void TestKbInfoRequestOnServerRefused(void)
{
    ChannelOpenHarness harness;
    byte payload[64];
    byte none[1];
    word32 payloadSz;
    word32 idx = 0;

    payloadSz = AppendString(payload, sizeof(payload), 0, "name");
    payloadSz = AppendString(payload, sizeof(payload), payloadSz, "");
    payloadSz = AppendString(payload, sizeof(payload), payloadSz, "");
    payloadSz = AppendUint32(payload, sizeof(payload), payloadSz, 1);
    payloadSz = AppendString(payload, sizeof(payload), payloadSz, "Password: ");
    payloadSz = AppendByte(payload, sizeof(payload), payloadSz, 0);

    ResetAuthCbRecord();
    InitUserAuthHarness(&harness, none, 0);
    harness.ssh->kbRequestSent = 1;

    AssertIntEQ(wolfSSH_TestDoUserAuthInfoRequest(harness.ssh, payload,
                payloadSz, &idx), WS_INVALID_STATE_E);
    AssertIntEQ(authCbInvoked, 0);
    AssertTrue(harness.ssh->disconnected);
    AssertTrue(harness.io.outSz > 0);
    AssertIntEQ(ParseMsgId(harness.io.out, harness.io.outSz),
            MSGID_DISCONNECT);

    FreeChannelOpenHarness(&harness);
}
#endif /* WOLFSSH_KEYBOARD_INTERACTIVE */

#ifdef WOLFSSH_FWD
static void TestDirectTcpipRejectSendsOpenFail(void)
{
    ChannelOpenHarness harness;
    byte extra[128];
    byte in[192];
    word32 extraSz;
    word32 inSz;
    int ret;

    extraSz = BuildDirectTcpipExtra("127.0.0.1", 8080, "127.0.0.1", 2222,
            extra, sizeof(extra));
    inSz = BuildChannelOpenPacket("direct-tcpip", 9, 0x4000, 0x8000,
            extra, extraSz, in, sizeof(in));

    InitChannelOpenHarness(&harness, in, inSz);
    AssertIntEQ(wolfSSH_CTX_SetFwdCb(harness.ctx, RejectDirectTcpipSetup, NULL),
            WS_SUCCESS);

    ret = DoReceive(harness.ssh);
    AssertChannelOpenFailResponse(&harness, ret);

    FreeChannelOpenHarness(&harness);
}

static void TestDirectTcpipNoFwdCbSendsOpenFail(void)
{
    ChannelOpenHarness harness;
    byte extra[128];
    byte in[192];
    word32 extraSz;
    word32 inSz;
    int ret;

    extraSz = BuildDirectTcpipExtra("127.0.0.1", 8080, "127.0.0.1", 2222,
            extra, sizeof(extra));
    inSz = BuildChannelOpenPacket("direct-tcpip", 9, 0x4000, 0x8000,
            extra, extraSz, in, sizeof(in));

    InitChannelOpenHarness(&harness, in, inSz);
    /* Intentionally do NOT register fwdCb */

    ret = DoReceive(harness.ssh);
    AssertChannelOpenFailResponse(&harness, ret);

    FreeChannelOpenHarness(&harness);
}

/* Peer opens up to WOLFSSH_MAX_CHANNELS are accepted; the next is refused
 * with OPEN_RESOURCE_SHORTAGE, the session stays up, and closing a channel
 * makes room again. */
static void TestChannelOpenPastCapSendsResourceShortage(void)
{
    ChannelOpenHarness harness;
    byte extra[128];
    byte in[192];
    word32 extraSz;
    word32 inSz;
    word32 i;

    extraSz = BuildDirectTcpipExtra("127.0.0.1", 8080, "127.0.0.1", 2222,
            extra, sizeof(extra));

    InitChannelOpenHarness(&harness, NULL, 0);
    AssertIntEQ(wolfSSH_CTX_SetFwdCb(harness.ctx, AcceptFwdCb, NULL),
            WS_SUCCESS);
    /* Keep the test's footprint small; the cap is on count, not size. */
    AssertIntEQ(wolfSSH_CTX_SetWindowPacketSize(harness.ctx, 1024, 1024),
            WS_SUCCESS);

    for (i = 0; i < WOLFSSH_MAX_CHANNELS; i++) {
        inSz = BuildChannelOpenPacket("direct-tcpip", 100 + i, 0x4000, 0x8000,
                extra, extraSz, in, sizeof(in));
        AssertIntEQ(ReplyToPacket(&harness, in, inSz),
                MSGID_CHANNEL_OPEN_CONF);
    }
    AssertIntEQ(harness.ssh->channelListSz, WOLFSSH_MAX_CHANNELS);

    inSz = BuildChannelOpenPacket("direct-tcpip", 9, 0x4000, 0x8000,
            extra, extraSz, in, sizeof(in));
    AssertIntEQ(ReplyToPacket(&harness, in, inSz), MSGID_CHANNEL_OPEN_FAIL);
    AssertIntEQ(ParseChannelOpenFailRecipient(harness.io.out,
            harness.io.outSz), 9);
    AssertIntEQ(ParseChannelOpenFailReason(harness.io.out, harness.io.outSz),
            OPEN_RESOURCE_SHORTAGE);
    AssertIntEQ(harness.ssh->channelListSz, WOLFSSH_MAX_CHANNELS);
    AssertFalse(harness.ssh->disconnected);

    AssertIntEQ(ChannelRemove(harness.ssh, 100, WS_CHANNEL_ID_PEER),
            WS_SUCCESS);
    AssertIntEQ(ReplyToPacket(&harness, in, inSz), MSGID_CHANNEL_OPEN_CONF);
    AssertIntEQ(harness.ssh->channelListSz, WOLFSSH_MAX_CHANNELS);

    FreeChannelOpenHarness(&harness);
}

/* An open reusing a held peer id, a session's included, is refused, even
 * at the channel cap. A second session still answers OPEN_FAIL. */
static void TestChannelOpenReusedPeerIdRefused(void)
{
    ChannelOpenHarness harness;
    byte extra[128];
    byte in[192];
    word32 extraSz;
    word32 inSz;
    word32 listSz;
    int sessionFirst;

    extraSz = BuildDirectTcpipExtra("127.0.0.1", 8080, "127.0.0.1", 2222,
            extra, sizeof(extra));

    for (sessionFirst = 0; sessionFirst < 2; sessionFirst++) {
        InitChannelOpenHarness(&harness, NULL, 0);
        AssertIntEQ(wolfSSH_CTX_SetFwdCb(harness.ctx, AcceptFwdCb, NULL),
                WS_SUCCESS);

        if (sessionFirst)
            inSz = BuildChannelOpenPacket("session", 0, 0x4000, 0x8000,
                    NULL, 0, in, sizeof(in));
        else
            inSz = BuildChannelOpenPacket("direct-tcpip", 0, 0x4000, 0x8000,
                    extra, extraSz, in, sizeof(in));
        AssertIntEQ(ReplyToPacket(&harness, in, inSz),
                MSGID_CHANNEL_OPEN_CONF);
        listSz = 1;

#if WOLFSSH_MAX_CHANNELS >= 2 /* opens a second channel */
        inSz = BuildChannelOpenPacket("direct-tcpip", 1, 0x4000, 0x8000,
                extra, extraSz, in, sizeof(in));
        AssertIntEQ(ReplyToPacket(&harness, in, inSz),
                MSGID_CHANNEL_OPEN_CONF);
        listSz++;
#endif

        if (sessionFirst) {
            inSz = BuildChannelOpenPacket("session", 2, 0x4000, 0x8000,
                    NULL, 0, in, sizeof(in));
            AssertIntEQ(ReplyToPacket(&harness, in, inSz),
                    MSGID_CHANNEL_OPEN_FAIL);
        }
        AssertIntEQ(harness.ssh->channelListSz, listSz);

        inSz = BuildChannelOpenPacket("direct-tcpip", 0, 0x4000, 0x8000,
                extra, extraSz, in, sizeof(in));
        AssertPeerChannelReuseRefused(&harness, in, inSz);

        FreeChannelOpenHarness(&harness);
    }
}

/* A peer id is held until the peer's CLOSE, whichever side closed first. */
static void TestChannelOpenPeerIdReusableAfterClose(void)
{
    ChannelOpenHarness harness;
    WOLFSSH_CHANNEL* channel;
    byte extra[128];
    byte open[192];
    byte in[64];
    word32 extraSz;
    word32 openSz;
    word32 inSz;

    extraSz = BuildDirectTcpipExtra("127.0.0.1", 8080, "127.0.0.1", 2222,
            extra, sizeof(extra));
    openSz = BuildChannelOpenPacket("direct-tcpip", 0, 0x4000, 0x8000,
            extra, extraSz, open, sizeof(open));

    InitChannelOpenHarness(&harness, NULL, 0);
    AssertIntEQ(wolfSSH_CTX_SetFwdCb(harness.ctx, AcceptFwdCb, NULL),
            WS_SUCCESS);
    AssertIntEQ(ReplyToPacket(&harness, open, openSz),
            MSGID_CHANNEL_OPEN_CONF);

    /* The peer closes first. */
    inSz = BuildChannelClosePacket(harness.ssh->channelList->channel,
            in, sizeof(in));
    RepointHarnessInput(&harness, in, inSz);
    AssertIntEQ(DoReceive(harness.ssh), WS_CHANNEL_CLOSED);
    AssertIntEQ(harness.ssh->channelListSz, 0);
    AssertIntEQ(ReplyToPacket(&harness, open, openSz),
            MSGID_CHANNEL_OPEN_CONF);

    /* We close first, and the peer answers. */
    channel = harness.ssh->channelList;
    AssertIntEQ(wolfSSH_ChannelExit(channel), WS_SUCCESS);
    AssertTrue(channel->closeTxd);
    inSz = BuildChannelClosePacket(channel->channel, in, sizeof(in));
    RepointHarnessInput(&harness, in, inSz);
    AssertIntEQ(DoReceive(harness.ssh), WS_CHANNEL_CLOSED);
    AssertIntEQ(harness.ssh->channelListSz, 0);
    AssertIntEQ(ReplyToPacket(&harness, open, openSz),
            MSGID_CHANNEL_OPEN_CONF);

    /* We close first, and the peer reopens before answering. */
    channel = harness.ssh->channelList;
    AssertIntEQ(wolfSSH_ChannelExit(channel), WS_SUCCESS);
    AssertTrue(channel->closeTxd);
    AssertPeerChannelReuseRefused(&harness, open, openSz);

    FreeChannelOpenHarness(&harness);
}

/* Both a channelOpenCb and a fwdCb registered, open callback rejects. The
 * rejection has to stand: the forwarding hook must not run, and must not
 * overwrite the rejection with its own return. That clobber shipped in
 * v1.5.0, where no test registered both callbacks at once. */
static void TestDirectTcpipOpenCbRejectBeatsFwdCb(void)
{
    ChannelOpenHarness harness;
    byte extra[128];
    byte in[192];
    word32 extraSz;
    word32 inSz;
    int ret;

    fwdCbCallCount = 0;

    extraSz = BuildDirectTcpipExtra("127.0.0.1", 8080, "127.0.0.1", 2222,
            extra, sizeof(extra));
    inSz = BuildChannelOpenPacket("direct-tcpip", 9, 0x4000, 0x8000,
            extra, extraSz, in, sizeof(in));

    InitChannelOpenHarness(&harness, in, inSz);
    AssertIntEQ(wolfSSH_CTX_SetChannelOpenCb(harness.ctx, RejectChannelOpenCb),
            WS_SUCCESS);
    AssertIntEQ(wolfSSH_CTX_SetFwdCb(harness.ctx, CountingFwdCb, NULL),
            WS_SUCCESS);

    ret = DoReceive(harness.ssh);
    AssertChannelOpenFailResponse(&harness, ret);
    AssertIntEQ(ParseChannelOpenFailRecipient(harness.io.out, harness.io.outSz),
            9); /* RFC 4254 5.1: the peer's channel ID comes back */
    AssertIntEQ(ParseChannelOpenFailReason(harness.io.out, harness.io.outSz),
            OPEN_ADMINISTRATIVELY_PROHIBITED);
    AssertIntEQ(fwdCbCallCount, 0);

    FreeChannelOpenHarness(&harness);
}

/* The other half of the pair: the open callback accepts, so the fwdCb decides,
 * and its rejection must reach the peer. */
static void TestDirectTcpipFwdCbRejectAfterOpenCbAccept(void)
{
    ChannelOpenHarness harness;
    byte extra[128];
    byte in[192];
    word32 extraSz;
    word32 inSz;
    int ret;

    extraSz = BuildDirectTcpipExtra("127.0.0.1", 8080, "127.0.0.1", 2222,
            extra, sizeof(extra));
    inSz = BuildChannelOpenPacket("direct-tcpip", 9, 0x4000, 0x8000,
            extra, extraSz, in, sizeof(in));

    InitChannelOpenHarness(&harness, in, inSz);
    AssertIntEQ(wolfSSH_CTX_SetChannelOpenCb(harness.ctx, AcceptChannelOpenCb),
            WS_SUCCESS);
    AssertIntEQ(wolfSSH_CTX_SetFwdCb(harness.ctx, RejectDirectTcpipSetup, NULL),
            WS_SUCCESS);

    ret = DoReceive(harness.ssh);
    AssertChannelOpenFailResponse(&harness, ret);
    AssertIntEQ(ParseChannelOpenFailRecipient(harness.io.out, harness.io.outSz),
            9);
    AssertIntEQ(ParseChannelOpenFailReason(harness.io.out, harness.io.outSz),
            OPEN_ADMINISTRATIVELY_PROHIBITED);

    FreeChannelOpenHarness(&harness);
}

/* DoChannelOpen() consults the fwdCb twice. A rejection at the second
 * consultation, the channel-id handoff, must fail the open the same way the
 * setup rejection does. The count doubles as the positive control for the
 * zero asserted above: the same counter reaches 2 here. */
static void TestDirectTcpipFwdCbRejectsChannelId(void)
{
    ChannelOpenHarness harness;
    byte extra[128];
    byte in[192];
    word32 extraSz;
    word32 inSz;
    int ret;

    fwdCbCallCount = 0;

    extraSz = BuildDirectTcpipExtra("127.0.0.1", 8080, "127.0.0.1", 2222,
            extra, sizeof(extra));
    inSz = BuildChannelOpenPacket("direct-tcpip", 9, 0x4000, 0x8000,
            extra, extraSz, in, sizeof(in));

    InitChannelOpenHarness(&harness, in, inSz);
    AssertIntEQ(wolfSSH_CTX_SetFwdCb(harness.ctx,
            CountingRejectChannelIdFwdCb, NULL), WS_SUCCESS);

    ret = DoReceive(harness.ssh);
    AssertChannelOpenFailResponse(&harness, ret);
    AssertIntEQ(ParseChannelOpenFailRecipient(harness.io.out, harness.io.outSz),
            9);
    /* This path leaves fail_reason at OPEN_OK and leans on the default,
     * unlike the rejections that set the reason themselves. */
    AssertIntEQ(ParseChannelOpenFailReason(harness.io.out, harness.io.outSz),
            OPEN_ADMINISTRATIVELY_PROHIBITED);
    /* Three, not two: the setup that succeeded is owed its cleanup even
     * though the open went on to fail. */
    AssertIntEQ(fwdCbCallCount, 3);

    FreeChannelOpenHarness(&harness);
}

/* A forwarding channel that opened with a LOCAL_SETUP has to report a
 * LOCAL_CLEANUP when it closes, or an application has no hook to release what
 * it set up. */
static void TestDirectTcpipCloseSendsLocalCleanup(void)
{
    ChannelOpenHarness harness;
    byte extra[128];
    byte in[192];
    byte in2[64];
    word32 extraSz;
    word32 inSz;
    word32 in2Sz;
    word32 selfChannelId;
    int ret;

    fwdActionCount = 0;

    extraSz = BuildDirectTcpipExtra("127.0.0.1", 8080, "127.0.0.1", 2222,
            extra, sizeof(extra));
    inSz = BuildChannelOpenPacket("direct-tcpip", 9, 0x4000, 0x8000,
            extra, extraSz, in, sizeof(in));

    InitChannelOpenHarness(&harness, in, inSz);
    AssertIntEQ(wolfSSH_CTX_SetFwdCb(harness.ctx, RecordingFwdCb, NULL),
            WS_SUCCESS);

    ret = DoReceive(harness.ssh);
    AssertIntEQ(ret, WS_SUCCESS);
    AssertIntEQ(ParseMsgId(harness.io.out, harness.io.outSz),
            MSGID_CHANNEL_OPEN_CONF);
    AssertIntEQ(harness.ssh->channelListSz, 1);
    AssertIntEQ(fwdActionCount, 2);
    AssertIntEQ(fwdActions[0], WOLFSSH_FWD_LOCAL_SETUP);
    AssertIntEQ(fwdActions[1], WOLFSSH_FWD_CHANNEL_ID);

    selfChannelId = harness.ssh->channelList->channel;
    in2Sz = BuildChannelClosePacket(selfChannelId, in2, sizeof(in2));
    RepointHarnessInput(&harness, in2, in2Sz);

    ret = DoReceive(harness.ssh);
    AssertIntEQ(ret, WS_CHANNEL_CLOSED);
    AssertIntEQ(harness.ssh->channelListSz, 0);
    AssertIntEQ(fwdActionCount, 3);
    AssertIntEQ(fwdActions[2], WOLFSSH_FWD_LOCAL_CLEANUP);

    FreeChannelOpenHarness(&harness);
}

/* Closes a channel this side created itself, which never saw a
 * LOCAL_SETUP, and reports how many forwarding actions that produced. */
static word32 CloseSelfOpenedChannel(byte channelType)
{
    ChannelOpenHarness harness;
    WOLFSSH_CHANNEL* channel;
    byte in[64];
    word32 inSz;
    word32 selfChannelId;

    fwdActionCount = 0;

    InitChannelOpenHarness(&harness, NULL, 0);
    AssertIntEQ(wolfSSH_CTX_SetFwdCb(harness.ctx, RecordingFwdCb, NULL),
            WS_SUCCESS);

    channel = ChannelNew(harness.ssh, channelType, 1024, 1024);
    AssertNotNull(channel);
    AssertIntEQ(ChannelUpdatePeer(channel, 5, 1024, 1024), WS_SUCCESS);
    AssertIntEQ(ChannelAppend(harness.ssh, channel), WS_SUCCESS);
    channel->openConfirmed = 1;
    selfChannelId = channel->channel;

    inSz = BuildChannelClosePacket(selfChannelId, in, sizeof(in));
    RepointHarnessInput(&harness, in, inSz);

    AssertIntEQ(DoReceive(harness.ssh), WS_CHANNEL_CLOSED);
    AssertIntEQ(harness.ssh->channelListSz, 0);

    FreeChannelOpenHarness(&harness);

    return fwdActionCount;
}

/* wolfSSH_ChannelFwdNewLocal() and wolfSSH_ChannelFwdNewRemote() build a
 * forwarding channel without a LOCAL_SETUP, so its close owes no cleanup:
 * the application never armed one and would be freeing what it does not
 * own. This is why the emission is gated on the channel, not its type. */
static void TestLocalForwardCloseSendsNoCleanup(void)
{
    AssertIntEQ(CloseSelfOpenedChannel(ID_CHANTYPE_TCPIP_DIRECT), 0);
}

/* And a session channel produces no forwarding action at all. */
static void TestSessionCloseSendsNoFwdAction(void)
{
    AssertIntEQ(CloseSelfOpenedChannel(ID_CHANTYPE_SESSION), 0);
}

/* A setup that succeeded is owed its cleanup even when the open goes on to
 * fail, or the application keeps a socket for a channel that never existed.
 * The channel-id handoff rejecting is the reachable way in. */
static void TestFailedOpenAfterSetupSendsCleanup(void)
{
    ChannelOpenHarness harness;
    byte extra[128];
    byte in[192];
    word32 extraSz;
    word32 inSz;
    int ret;

    fwdActionCount = 0;

    extraSz = BuildDirectTcpipExtra("127.0.0.1", 8080, "127.0.0.1", 2222,
            extra, sizeof(extra));
    inSz = BuildChannelOpenPacket("direct-tcpip", 9, 0x4000, 0x8000,
            extra, extraSz, in, sizeof(in));

    InitChannelOpenHarness(&harness, in, inSz);
    AssertIntEQ(wolfSSH_CTX_SetFwdCb(harness.ctx,
            RecordingRejectChannelIdFwdCb, NULL), WS_SUCCESS);

    ret = DoReceive(harness.ssh);
    AssertChannelOpenFailResponse(&harness, ret);
    AssertIntEQ(harness.ssh->channelListSz, 0);
    AssertIntEQ(fwdActionCount, 3);
    AssertIntEQ(fwdActions[0], WOLFSSH_FWD_LOCAL_SETUP);
    AssertIntEQ(fwdActions[1], WOLFSSH_FWD_CHANNEL_ID);
    AssertIntEQ(fwdActions[2], WOLFSSH_FWD_LOCAL_CLEANUP);

    FreeChannelOpenHarness(&harness);
}

/* A setup that reported failure set nothing up, so it is owed no cleanup;
 * one would have the application release what it never acquired. */
static void TestRejectedSetupSendsNoCleanup(void)
{
    ChannelOpenHarness harness;
    byte extra[128];
    byte in[192];
    word32 extraSz;
    word32 inSz;
    int ret;

    fwdActionCount = 0;

    extraSz = BuildDirectTcpipExtra("127.0.0.1", 8080, "127.0.0.1", 2222,
            extra, sizeof(extra));
    inSz = BuildChannelOpenPacket("direct-tcpip", 9, 0x4000, 0x8000,
            extra, extraSz, in, sizeof(in));

    InitChannelOpenHarness(&harness, in, inSz);
    AssertIntEQ(wolfSSH_CTX_SetFwdCb(harness.ctx, RecordingRejectSetupFwdCb,
            NULL), WS_SUCCESS);

    ret = DoReceive(harness.ssh);
    AssertChannelOpenFailResponse(&harness, ret);
    AssertIntEQ(harness.ssh->channelListSz, 0);
    AssertIntEQ(fwdActionCount, 1);
    AssertIntEQ(fwdActions[0], WOLFSSH_FWD_LOCAL_SETUP);

    FreeChannelOpenHarness(&harness);
}

/* Opens a direct-tcpip forward through the recording callback and checks
 * the setup and channel-id handoff went out, leaving the channel live. */
static void OpenRecordedDirectTcpip(ChannelOpenHarness* harness,
        byte* in, word32 inSz)
{
    byte extra[128];
    word32 extraSz;

    fwdActionCount = 0;

    extraSz = BuildDirectTcpipExtra("127.0.0.1", 8080, "127.0.0.1", 2222,
            extra, sizeof(extra));
    inSz = BuildChannelOpenPacket("direct-tcpip", 9, 0x4000, 0x8000,
            extra, extraSz, in, inSz);

    InitChannelOpenHarness(harness, in, inSz);
    AssertIntEQ(wolfSSH_CTX_SetFwdCb(harness->ctx, RecordingFwdCb, NULL),
            WS_SUCCESS);

    AssertIntEQ(DoReceive(harness->ssh), WS_SUCCESS);
    AssertIntEQ(harness->ssh->channelListSz, 1);
    AssertIntEQ(fwdActionCount, 2);
    AssertIntEQ(fwdActions[0], WOLFSSH_FWD_LOCAL_SETUP);
    AssertIntEQ(fwdActions[1], WOLFSSH_FWD_CHANNEL_ID);
}

/* A dropped transport never delivers a CHANNEL_CLOSE, so freeing the session
 * is the only chance the application gets to release a forward's socket. */
static void TestSessionFreeSendsLocalCleanup(void)
{
    ChannelOpenHarness harness;
    byte in[192];

    OpenRecordedDirectTcpip(&harness, in, sizeof(in));

    FreeChannelOpenHarness(&harness);
    AssertIntEQ(fwdActionCount, 3);
    AssertIntEQ(fwdActions[2], WOLFSSH_FWD_LOCAL_CLEANUP);
}

/* Same for a channel the application retires itself, and only once: the
 * session free that follows must not report it again. */
static void TestChannelFreeSendsLocalCleanup(void)
{
    ChannelOpenHarness harness;
    byte in[192];

    OpenRecordedDirectTcpip(&harness, in, sizeof(in));

    AssertIntEQ(wolfSSH_ChannelFree(harness.ssh->channelList), WS_SUCCESS);
    AssertIntEQ(harness.ssh->channelListSz, 0);
    AssertIntEQ(fwdActionCount, 3);
    AssertIntEQ(fwdActions[2], WOLFSSH_FWD_LOCAL_CLEANUP);

    FreeChannelOpenHarness(&harness);
    AssertIntEQ(fwdActionCount, 3);
}

static void TestForwardedTcpipOnServerSendsOpenFail(void)
{
    ChannelOpenHarness harness;
    byte extra[128];
    byte in[192];
    word32 extraSz;
    word32 inSz;
    int ret;

    /* forwarded-tcpip is only ever sent server-to-client. A server receiving
     * one is the wrong direction and must be rejected even with a fwdCb set,
     * before the forwarding policy hook runs. */
    extraSz = BuildDirectTcpipExtra("127.0.0.1", 8080, "127.0.0.1", 2222,
            extra, sizeof(extra));
    inSz = BuildChannelOpenPacket("forwarded-tcpip", 9, 0x4000, 0x8000,
            extra, extraSz, in, sizeof(in));

    InitChannelOpenHarness(&harness, in, inSz);
    AssertIntEQ(wolfSSH_CTX_SetFwdCb(harness.ctx, AcceptFwdCb, NULL),
            WS_SUCCESS);

    ret = DoReceive(harness.ssh);
    AssertChannelOpenFailResponse(&harness, ret);

    FreeChannelOpenHarness(&harness);
}

static void TestGlobalRequestFwdNoCbSendsFailure(void)
{
    ChannelOpenHarness harness;
    byte in[256];
    word32 inSz;
    int ret;

    inSz = BuildGlobalRequestFwdPacket("0.0.0.0", 2222, 0, 1, in, sizeof(in));
    InitChannelOpenHarness(&harness, in, inSz);
    /* no fwdCb registered */

    ret = DoReceive(harness.ssh);

    AssertIntEQ(ret, WS_SUCCESS);
    AssertGlobalRequestReply(&harness, MSGID_REQUEST_FAILURE);

    FreeChannelOpenHarness(&harness);
}

#ifndef NO_WOLFSSH_CLIENT
/* A client is the side that asks for a remote forward, so a tcpip-forward it
 * receives is answered with a failure and never registered. RFC 4254 section
 * 7.1. A fwdCb is registered throughout: without the role check that callback
 * is the only gate, and it would answer success. */
static void TestGlobalRequestFwdOnClientSendsFailure(void)
{
    ChannelOpenHarness harness;
    byte in[256];
    word32 inSz;
    int ret;

    inSz = BuildGlobalRequestFwdPacket("0.0.0.0", 2222, 0, 1, in, sizeof(in));
    InitChannelOpenHarnessClient(&harness, in, inSz);
    AssertIntEQ(wolfSSH_CTX_SetFwdCb(harness.ctx, AcceptFwdCb, NULL),
            WS_SUCCESS);

    ret = DoReceive(harness.ssh);

    AssertIntEQ(ret, WS_SUCCESS);
    AssertGlobalRequestReply(&harness, MSGID_REQUEST_FAILURE);

    FreeChannelOpenHarness(&harness);
}

/* cancel-tcpip-forward travels the same direction, so a client refuses it on
 * the same grounds. */
static void TestGlobalRequestFwdCancelOnClientSendsFailure(void)
{
    ChannelOpenHarness harness;
    byte in[256];
    word32 inSz;
    int ret;

    inSz = BuildGlobalRequestFwdPacket("0.0.0.0", 2222, 1, 1, in, sizeof(in));
    InitChannelOpenHarnessClient(&harness, in, inSz);
    AssertIntEQ(wolfSSH_CTX_SetFwdCb(harness.ctx, AcceptFwdCb, NULL),
            WS_SUCCESS);

    ret = DoReceive(harness.ssh);

    AssertIntEQ(ret, WS_SUCCESS);
    AssertGlobalRequestReply(&harness, MSGID_REQUEST_FAILURE);

    FreeChannelOpenHarness(&harness);
}

/* The refusal is silent when the peer did not ask for a reply: nothing goes
 * back, and the session carries on. Silence alone would also be the answer
 * without the role check, since a request the callback accepts and that asks
 * for no reply sends nothing either, so the callback is the discriminator
 * here: the request must be turned away before it reaches one. */
static void TestGlobalRequestFwdOnClientNoReplyStaysQuiet(void)
{
    ChannelOpenHarness harness;
    byte in[256];
    word32 inSz;
    int ret;

    inSz = BuildGlobalRequestFwdPacket("0.0.0.0", 2222, 0, 0, in, sizeof(in));
    InitChannelOpenHarnessClient(&harness, in, inSz);
    AssertIntEQ(wolfSSH_CTX_SetFwdCb(harness.ctx, CountingFwdCb, NULL),
            WS_SUCCESS);
    fwdCbCallCount = 0;

    ret = DoReceive(harness.ssh);

    AssertIntEQ(ret, WS_SUCCESS);
    AssertIntEQ(harness.io.outSz, 0);
    AssertIntEQ(fwdCbCallCount, 0);

    FreeChannelOpenHarness(&harness);
}

#endif /* !NO_WOLFSSH_CLIENT */

/* The role check must not cost the server anything: the same request that a
 * client refuses is still honoured here. */
static void TestGlobalRequestFwdOnServerStillSucceeds(void)
{
    ChannelOpenHarness harness;
    byte in[256];
    word32 inSz;
    int ret;

    inSz = BuildGlobalRequestFwdPacket("0.0.0.0", 2222, 0, 1, in, sizeof(in));
    InitChannelOpenHarness(&harness, in, inSz);
    AssertIntEQ(wolfSSH_CTX_SetFwdCb(harness.ctx, AcceptFwdCb, NULL),
            WS_SUCCESS);

    ret = DoReceive(harness.ssh);

    AssertIntEQ(ret, WS_SUCCESS);
    AssertGlobalRequestReply(&harness, MSGID_REQUEST_SUCCESS);

    FreeChannelOpenHarness(&harness);
}

static void TestGlobalRequestFwdNoCbNoReplyKeepsConnection(void)
{
    ChannelOpenHarness harness;
    byte in[256];
    word32 inSz;
    int ret;

    /* wantReply=0: no reply sent, connection must stay alive */
    inSz = BuildGlobalRequestFwdPacket("0.0.0.0", 2222, 0, 0, in, sizeof(in));
    InitChannelOpenHarness(&harness, in, inSz);
    /* no fwdCb registered */

    ret = DoReceive(harness.ssh);

    AssertIntEQ(ret, WS_SUCCESS);
    AssertIntEQ(harness.io.outSz, 0); /* no reply sent */

    FreeChannelOpenHarness(&harness);
}

static void TestGlobalRequestFwdWithCbSendsSuccess(void)
{
    ChannelOpenHarness harness;
    byte in[256];
    word32 inSz;
    int ret;

    inSz = BuildGlobalRequestFwdPacket("0.0.0.0", 2222, 0, 1, in, sizeof(in));
    InitChannelOpenHarness(&harness, in, inSz);
    AssertIntEQ(wolfSSH_CTX_SetFwdCb(harness.ctx, AcceptFwdCb, NULL), WS_SUCCESS);

    ret = DoReceive(harness.ssh);

    AssertIntEQ(ret, WS_SUCCESS);
    AssertGlobalRequestReply(&harness, MSGID_REQUEST_SUCCESS);

    FreeChannelOpenHarness(&harness);
}

static void TestGlobalRequestFwdPort0ReturnsAllocatedPort(void)
{
    ChannelOpenHarness harness;
    byte in[256];
    word32 inSz;
    int ret;

    /* A bind port of 0 asks the server to allocate a port. The success reply
     * must carry the port the callback allocated, not the requested 0. */
    inSz = BuildGlobalRequestFwdPacket("0.0.0.0", 0, 0, 1, in, sizeof(in));
    InitChannelOpenHarness(&harness, in, inSz);
    AssertIntEQ(wolfSSH_CTX_SetFwdCb(harness.ctx, AllocatePortFwdCb, NULL),
            WS_SUCCESS);

    ret = DoReceive(harness.ssh);

    AssertIntEQ(ret, WS_SUCCESS);
    AssertGlobalRequestReply(&harness, MSGID_REQUEST_SUCCESS);
    AssertIntEQ(ParseGlobalRequestSuccessPort(harness.io.out, harness.io.outSz),
            REGRESS_FWD_ALLOC_PORT);

    FreeChannelOpenHarness(&harness);
}

/* RFC 4254 7.1 defines the trailing bound-port field only for a port-0
 * request. An explicit port must be answered with a bare success. */
static void TestGlobalRequestFwdExplicitPortReplyHasNoPort(void)
{
    ChannelOpenHarness harness;
    byte in[256];
    word32 inSz;
    int ret;

    inSz = BuildGlobalRequestFwdPacket("0.0.0.0", 8022, 0, 1, in, sizeof(in));
    InitChannelOpenHarness(&harness, in, inSz);
    AssertIntEQ(wolfSSH_CTX_SetFwdCb(harness.ctx, AcceptFwdCb, NULL),
            WS_SUCCESS);

    ret = DoReceive(harness.ssh);

    AssertIntEQ(ret, WS_SUCCESS);
    AssertIntEQ(ParseMsgId(harness.io.out, harness.io.outSz),
            MSGID_REQUEST_SUCCESS);
    AssertIntEQ(ParsePayloadLen(harness.io.out, harness.io.outSz), 1);

    FreeChannelOpenHarness(&harness);
}

/* For an explicit port a callback return at or above WS_FWD_PORT_CHECK is
 * ignored and the requested port stands, so the reply still carries none. */
static void TestGlobalRequestFwdExplicitPortIgnoresAllocCb(void)
{
    ChannelOpenHarness harness;
    byte in[256];
    word32 inSz;
    int ret;

    inSz = BuildGlobalRequestFwdPacket("0.0.0.0", 8022, 0, 1, in, sizeof(in));
    InitChannelOpenHarness(&harness, in, inSz);
    AssertIntEQ(wolfSSH_CTX_SetFwdCb(harness.ctx, AlwaysAllocPortFwdCb, NULL),
            WS_SUCCESS);

    ret = DoReceive(harness.ssh);

    AssertIntEQ(ret, WS_SUCCESS);
    AssertIntEQ(ParseMsgId(harness.io.out, harness.io.outSz),
            MSGID_REQUEST_SUCCESS);
    AssertIntEQ(ParsePayloadLen(harness.io.out, harness.io.outSz), 1);

    FreeChannelOpenHarness(&harness);
}

static void TestGlobalRequestFwdPort0NoAllocSendsFailure(void)
{
    ChannelOpenHarness harness;
    byte in[256];
    word32 inSz;
    int ret;
    int cleanupCalled = 0;

    /* The peer asked the server to choose a port (0), but the callback
     * accepts without reporting one. The server must reject and tear the
     * setup back down rather than reply with a non-compliant port 0. */
    inSz = BuildGlobalRequestFwdPacket("0.0.0.0", 0, 0, 1, in, sizeof(in));
    InitChannelOpenHarness(&harness, in, inSz);
    AssertIntEQ(wolfSSH_CTX_SetFwdCb(harness.ctx, NoPortFwdCb, NULL),
            WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetFwdCbCtx(harness.ssh, &cleanupCalled), WS_SUCCESS);

    ret = DoReceive(harness.ssh);

    AssertIntEQ(ret, WS_SUCCESS);
    AssertGlobalRequestReply(&harness, MSGID_REQUEST_FAILURE);
    AssertIntEQ(cleanupCalled, 1);

    FreeChannelOpenHarness(&harness);
}

static void TestGlobalRequestFwdRemoteSetupErrorSendsFailure(void)
{
    ChannelOpenHarness harness;
    byte in[256];
    word32 inSz;
    int ret;
    int cleanupCalled = 0;

    /* The callback rejects the remote setup with a WS_FwdCbError status (below
     * WS_FWD_PORT_CHECK). The server must reply with failure and must not run
     * cleanup, since the setup never succeeded. */
    inSz = BuildGlobalRequestFwdPacket("0.0.0.0", 2222, 0, 1, in, sizeof(in));
    InitChannelOpenHarness(&harness, in, inSz);
    AssertIntEQ(wolfSSH_CTX_SetFwdCb(harness.ctx, RejectRemoteSetupFwdCb, NULL),
            WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetFwdCbCtx(harness.ssh, &cleanupCalled), WS_SUCCESS);

    ret = DoReceive(harness.ssh);

    AssertIntEQ(ret, WS_SUCCESS);
    AssertGlobalRequestReply(&harness, MSGID_REQUEST_FAILURE);
    AssertIntEQ(cleanupCalled, 0);

    FreeChannelOpenHarness(&harness);
}

static void TestGlobalRequestFwdPort0NoAllocNoReplyKeepsConnection(void)
{
    ChannelOpenHarness harness;
    byte in[256];
    word32 inSz;
    int ret;
    int cleanupCalled = 0;

    /* Same port-0 rejection as above, but wantReply=0. The server must still
     * tear the setup back down, send no reply, and keep the connection alive
     * rather than treating the rejection as a fatal error. */
    inSz = BuildGlobalRequestFwdPacket("0.0.0.0", 0, 0, 0, in, sizeof(in));
    InitChannelOpenHarness(&harness, in, inSz);
    AssertIntEQ(wolfSSH_CTX_SetFwdCb(harness.ctx, NoPortFwdCb, NULL),
            WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetFwdCbCtx(harness.ssh, &cleanupCalled), WS_SUCCESS);

    ret = DoReceive(harness.ssh);

    AssertIntEQ(ret, WS_SUCCESS);
    AssertIntEQ(harness.io.outSz, 0); /* no reply sent */
    AssertIntEQ(cleanupCalled, 1);

    FreeChannelOpenHarness(&harness);
}

static void TestGlobalRequestFwdCancelNoCbSendsFailure(void)
{
    ChannelOpenHarness harness;
    byte in[256];
    word32 inSz;
    int ret;

    inSz = BuildGlobalRequestFwdPacket("0.0.0.0", 2222, 1, 1, in, sizeof(in));
    InitChannelOpenHarness(&harness, in, inSz);

    ret = DoReceive(harness.ssh);

    AssertIntEQ(ret, WS_SUCCESS);
    AssertGlobalRequestReply(&harness, MSGID_REQUEST_FAILURE);

    FreeChannelOpenHarness(&harness);
}

static void TestGlobalRequestFwdCancelWithCbSendsSuccess(void)
{
    ChannelOpenHarness harness;
    byte in[256];
    word32 inSz;
    int ret;

    inSz = BuildGlobalRequestFwdPacket("0.0.0.0", 2222, 1, 1, in, sizeof(in));
    InitChannelOpenHarness(&harness, in, inSz);
    AssertIntEQ(wolfSSH_CTX_SetFwdCb(harness.ctx, AcceptFwdCb, NULL), WS_SUCCESS);

    ret = DoReceive(harness.ssh);

    AssertIntEQ(ret, WS_SUCCESS);
    AssertGlobalRequestReply(&harness, MSGID_REQUEST_SUCCESS);

    FreeChannelOpenHarness(&harness);
}

/* A cancel reports no allocated port whatever its bind port, so a port-0
 * cancel is answered bare as well. */
static void TestGlobalRequestFwdCancelPort0ReplyHasNoPort(void)
{
    ChannelOpenHarness harness;
    byte in[256];
    word32 inSz;
    int ret;

    inSz = BuildGlobalRequestFwdPacket("0.0.0.0", 0, 1, 1, in, sizeof(in));
    InitChannelOpenHarness(&harness, in, inSz);
    AssertIntEQ(wolfSSH_CTX_SetFwdCb(harness.ctx, AcceptFwdCb, NULL), WS_SUCCESS);

    ret = DoReceive(harness.ssh);

    AssertIntEQ(ret, WS_SUCCESS);
    AssertIntEQ(ParseMsgId(harness.io.out, harness.io.outSz),
            MSGID_REQUEST_SUCCESS);
    AssertIntEQ(ParsePayloadLen(harness.io.out, harness.io.outSz), 1);

    FreeChannelOpenHarness(&harness);
}

/* Verify DoRequestSuccess correctly consumes a uint32 port payload (RFC 4254
 * sec 4) without treating it as a length prefix, which would overrun the
 * buffer and produce WS_BUFFER_E. */
static void TestRequestSuccessWithPortParsesCorrectly(void)
{
    ChannelOpenHarness harness;
    byte payload[UINT32_SZ];
    byte in[64];
    word32 inSz;
    word32 idx = 0;
    int ret;

    idx = AppendUint32(payload, sizeof(payload), idx, 2222);
    inSz = WrapPacket(MSGID_REQUEST_SUCCESS, payload, idx, in, sizeof(in));

    InitChannelOpenHarness(&harness, in, inSz);

    ret = DoReceive(harness.ssh);

    AssertIntEQ(ret, WS_SUCCESS);

    FreeChannelOpenHarness(&harness);
}
#endif

#ifdef WOLFSSH_AGENT
/* Nothing asked for forwarding, so the open is refused rather than started.
 * The refusal is the documented answer to a poll, so it must not land in
 * ssh->error: wolfSSH_accept() would then abort with WS_INVALID_STATE_E. */
static void TestAgentChannelOpenWithoutRequest(void)
{
    ChannelOpenHarness harness;

    InitChannelOpenHarness(&harness, NULL, 0);

    AssertIntEQ(wolfSSH_AGENT_ChannelOpen(harness.ssh), WS_BAD_ARGUMENT);
    AssertNull(harness.ssh->agent);
    AssertIntEQ(harness.io.outSz, 0);
    AssertIntEQ(harness.ssh->error, WS_SUCCESS);

    /* The handshake survives the poll: no input, so accept only wants read. */
    AssertIntEQ(wolfSSH_accept(harness.ssh), WS_FATAL_ERROR);
    AssertIntEQ(harness.ssh->error, WS_WANT_READ);

    FreeChannelOpenHarness(&harness);
}

/* A poll after the peer disconnects must not open a channel or put anything
 * on the wire. RFC 4253 section 11.1: the session is over. */
static void TestAgentChannelOpenAfterDisconnect(void)
{
    ChannelOpenHarness harness;

    InitChannelOpenHarness(&harness, NULL, 0);
    harness.ssh->useAgent = 1;
    harness.ssh->disconnected = 1;

    AssertIntEQ(wolfSSH_AGENT_ChannelOpen(harness.ssh), WS_FATAL_ERROR);
    AssertNull(harness.ssh->agent);
    AssertIntEQ(harness.ssh->channelListSz, 0);
    AssertIntEQ(harness.io.outSz, 0);
    AssertIntEQ(harness.ssh->error, WS_DISCONNECT);

    FreeChannelOpenHarness(&harness);
}

/* An open queued before the disconnect is not flushed either: those bytes
 * belong to a session that is over, the same rule wolfSSH_shutdown() applies
 * to everything but its own queued disconnect. */
static void TestAgentChannelOpenQueuedThenDisconnect(void)
{
    ChannelOpenHarness harness;

    InitChannelOpenHarness(&harness, NULL, 0);
    harness.ssh->useAgent = 1;
    harness.io.blockNext = 1;

    AssertIntEQ(wolfSSH_AGENT_ChannelOpen(harness.ssh), WS_WANT_WRITE);
    AssertIntEQ(harness.io.outSz, 0);

    harness.ssh->disconnected = 1;

    AssertIntEQ(wolfSSH_AGENT_ChannelOpen(harness.ssh), WS_FATAL_ERROR);
    AssertIntEQ(harness.io.outSz, 0);
    AssertIntEQ(harness.ssh->error, WS_DISCONNECT);

    FreeChannelOpenHarness(&harness);
}

/* A queued open publishes the agent, so the caller's next poll must finish
 * the send rather than report a success the peer never saw, and must not
 * open a second channel. */
static void TestAgentChannelOpenFlushesQueuedOpen(void)
{
    ChannelOpenHarness harness;
    word32 outSz;

    InitChannelOpenHarness(&harness, NULL, 0);
    harness.ssh->useAgent = 1;
    harness.io.blockNext = 1;

    AssertIntEQ(wolfSSH_AGENT_ChannelOpen(harness.ssh), WS_WANT_WRITE);
    AssertNotNull(harness.ssh->agent);
    AssertIntEQ(harness.ssh->channelListSz, 1);
    AssertIntEQ(harness.io.outSz, 0);

    AssertIntEQ(wolfSSH_AGENT_ChannelOpen(harness.ssh), WS_SUCCESS);
    AssertIntEQ(harness.ssh->channelListSz, 1);
    AssertTrue(harness.io.outSz > 0);
    AssertIntEQ(ParseMsgId(harness.io.out, harness.io.outSz),
            MSGID_CHANNEL_OPEN);

    /* The flushed open is the answer wolfSSH_accept() retries on: success,
     * no second channel, no new packet, ssh->error untouched. */
    outSz = harness.io.outSz;
    harness.ssh->error = WS_SUCCESS;

    AssertIntEQ(wolfSSH_AGENT_ChannelOpen(harness.ssh), WS_SUCCESS);
    AssertIntEQ(harness.ssh->channelListSz, 1);
    AssertIntEQ(harness.io.outSz, outSz);
    AssertIntEQ(harness.ssh->error, WS_SUCCESS);

    FreeChannelOpenHarness(&harness);
}

/* A send that fails outright, rather than blocking, leaves nothing behind,
 * so a later poll starts the open over. */
static void TestAgentChannelOpenSendFailureCleansUp(void)
{
    ChannelOpenHarness harness;

    InitChannelOpenHarness(&harness, NULL, 0);
    harness.ssh->useAgent = 1;
    /* No room, so MemSend reports a general error. */
    harness.io.outCap = 0;

    AssertIntEQ(wolfSSH_AGENT_ChannelOpen(harness.ssh), WS_SOCKET_ERROR_E);
    AssertNull(harness.ssh->agent);
    AssertIntEQ(harness.ssh->channelListSz, 0);
    AssertIntEQ(harness.io.outSz, 0);
    AssertIntEQ(harness.ssh->error, WS_SOCKET_ERROR_E);

    FreeChannelOpenHarness(&harness);
}

/* Fails the session's first highwater check, and counts its calls. */
static int AgentOpenHighwaterCb(byte side, void* ctx)
{
    int* calls = (int*)ctx;

    WOLFSSH_UNUSED(side);

    (*calls)++;
    return WS_FATAL_ERROR;
}

/* The highwater callback fails after the open is out, so its error arrives as
 * the send's return. Rolling back on that deletes a channel the peer has, and
 * its confirmation then names nothing. */
static void TestAgentChannelOpenHighwaterErrorKeepsChannel(void)
{
    ChannelOpenHarness harness;
    int calls = 0;
    word32 outSz;

    InitChannelOpenHarness(&harness, NULL, 0);
    harness.ssh->useAgent = 1;

    wolfSSH_SetHighwaterCb(harness.ctx, 1, AgentOpenHighwaterCb);
    wolfSSH_SetHighwaterCtx(harness.ssh, &calls);
    harness.ssh->highwaterMark = 1;
    harness.ssh->txCount = 1;

    AssertIntEQ(wolfSSH_AGENT_ChannelOpen(harness.ssh), WS_FATAL_ERROR);
    AssertIntEQ(calls, 1);
    AssertIntEQ(harness.ssh->error, WS_FATAL_ERROR);

    /* The open went out, so the channel and the agent stand. */
    AssertNotNull(harness.ssh->agent);
    AssertIntEQ(harness.ssh->channelListSz, 1);
    AssertTrue(harness.io.outSz > 0);
    AssertIntEQ(ParseMsgId(harness.io.out, harness.io.outSz),
            MSGID_CHANNEL_OPEN);

    /* The mark has fired, so the next poll is the idempotent one. */
    outSz = harness.io.outSz;

    AssertIntEQ(wolfSSH_AGENT_ChannelOpen(harness.ssh), WS_SUCCESS);
    AssertIntEQ(calls, 1);
    AssertIntEQ(harness.ssh->channelListSz, 1);
    AssertIntEQ(harness.io.outSz, outSz);

    FreeChannelOpenHarness(&harness);
}

#ifndef NO_WOLFSSH_CLIENT
/* Server-side call. A client has an ssh->agent of its own, so answering the
 * poll from it would report a channel that was never opened. */
static void TestAgentChannelOpenOnClientRefused(void)
{
    ChannelOpenHarness harness;

    InitChannelOpenHarnessClient(&harness, NULL, 0);
    harness.ssh->useAgent = 1;

    AssertIntEQ(wolfSSH_AGENT_ChannelOpen(harness.ssh), WS_BAD_ARGUMENT);
    AssertIntEQ(harness.ssh->channelListSz, 0);
    AssertIntEQ(harness.io.outSz, 0);
    AssertIntEQ(harness.ssh->error, WS_SUCCESS);

    FreeChannelOpenHarness(&harness);
}
#endif /* !NO_WOLFSSH_CLIENT */
#endif


#endif /* NO_WOLFSSH_SERVER */

#ifndef NO_WOLFSSH_CLIENT
/* RFC 4254 7.1: a remote forward is the client's to ask for, so a client
 * refuses tcpip-forward and cancel-tcpip-forward rather than register one
 * on the peer's say-so. The refusal comes before any policy callback, and
 * matches the name as it arrived, so it holds in a build without
 * forwarding, where neither name is in the name table. */
static int clientFwdPolicyCalls;

static int AcceptingGlobalReqAnyCb(WOLFSSH* ssh, const byte* name,
        word32 nameSz, const byte* data, word32 dataSz, int wantReply,
        void* ctx)
{
    WOLFSSH_UNUSED(ssh);
    WOLFSSH_UNUSED(name);
    WOLFSSH_UNUSED(nameSz);
    WOLFSSH_UNUSED(data);
    WOLFSSH_UNUSED(dataSz);
    WOLFSSH_UNUSED(wantReply);
    WOLFSSH_UNUSED(ctx);

    clientFwdPolicyCalls++;
    return WOLFSSH_REQ_ACCEPT;
}

static void TestClientRefusesForwardRequestsBeforePolicy(void)
{
    const char* names[2];
    int i;

    names[0] = "tcpip-forward";
    names[1] = "cancel-tcpip-forward";

    for (i = 0; i < 2; i++) {
        ChannelOpenHarness harness;
        byte tail[32];
        word32 tailSz;
        byte in[128];
        word32 inSz;

        clientFwdPolicyCalls = 0;
        InitChannelOpenHarnessClient(&harness, NULL, 0);
        AssertIntEQ(wolfSSH_CTX_SetGlobalReqAnyCb(harness.ctx,
                    AcceptingGlobalReqAnyCb), WS_SUCCESS);

        tailSz = AppendString(tail, sizeof(tail), 0, "localhost");
        tailSz = AppendUint32(tail, sizeof(tail), tailSz, 8080);
        inSz = BuildGlobalRequestPacket(names[i], 1, tail, tailSz,
                in, sizeof(in));

        AssertIntEQ(ReplyToPacket(&harness, in, inSz), MSGID_REQUEST_FAILURE);
        AssertIntEQ(clientFwdPolicyCalls, 0);

        FreeChannelOpenHarness(&harness);
    }
}

/* RFC 4254 6.2, 6.5 and 7.2: pty-req, shell, exec, subsystem and a
 * direct-tcpip open travel client-to-server, so a client refuses each one
 * before any policy callback sees it. Every callback a server would consult
 * is registered to accept and counts into one tally, which a refusal leaves
 * at zero. */
static int clientRoleCbCalls;

static int CountingChannelReqCb(WOLFSSH_CHANNEL* channel, void* ctx)
{
    WOLFSSH_UNUSED(channel);
    WOLFSSH_UNUSED(ctx);

    clientRoleCbCalls++;
    return WS_SUCCESS;
}

static int AcceptingChannelReqAnyCb(WOLFSSH_CHANNEL* channel,
        const byte* type, word32 typeSz, const byte* data, word32 dataSz,
        int wantReply, void* ctx)
{
    WOLFSSH_UNUSED(channel);
    WOLFSSH_UNUSED(type);
    WOLFSSH_UNUSED(typeSz);
    WOLFSSH_UNUSED(data);
    WOLFSSH_UNUSED(dataSz);
    WOLFSSH_UNUSED(wantReply);
    WOLFSSH_UNUSED(ctx);

    clientRoleCbCalls++;
    return WOLFSSH_REQ_ACCEPT;
}

/* A client past userauth holding the confirmed session channel it opened.
 * With useAnyCb the generic request callback is registered, otherwise the
 * typed ones. */
static WOLFSSH_CHANNEL* InitClientSessionHarness(ChannelOpenHarness* harness,
        int useAnyCb)
{
    WOLFSSH_CHANNEL* channel;

    clientRoleCbCalls = 0;
    InitChannelOpenHarnessClient(harness, NULL, 0);
    if (useAnyCb) {
        AssertIntEQ(wolfSSH_CTX_SetChannelReqAnyCb(harness->ctx,
                    AcceptingChannelReqAnyCb), WS_SUCCESS);
    }
    else {
        AssertIntEQ(wolfSSH_CTX_SetChannelReqShellCb(harness->ctx,
                    CountingChannelReqCb), WS_SUCCESS);
        AssertIntEQ(wolfSSH_CTX_SetChannelReqExecCb(harness->ctx,
                    CountingChannelReqCb), WS_SUCCESS);
        AssertIntEQ(wolfSSH_CTX_SetChannelReqSubsysCb(harness->ctx,
                    CountingChannelReqCb), WS_SUCCESS);
    }

    channel = ChannelNew(harness->ssh, ID_CHANTYPE_SESSION, 1024, 1024);
    AssertNotNull(channel);
    AssertIntEQ(ChannelAppend(harness->ssh, channel), WS_SUCCESS);
    AssertIntEQ(ChannelUpdatePeer(channel, 5, 1024, 1024), WS_SUCCESS);

    return channel;
}

static void TestClientRefusesSessionRequests(void)
{
    const char* types[3];
    const char* args[3];
    int useAnyCb;
    int i;

    types[0] = "shell";     args[0] = NULL;
    types[1] = "exec";      args[1] = "ls";
    types[2] = "subsystem"; args[2] = "sftp";

    for (useAnyCb = 0; useAnyCb < 2; useAnyCb++) {
        for (i = 0; i < 3; i++) {
            ChannelOpenHarness harness;
            WOLFSSH_CHANNEL* channel;
            byte tail[32];
            word32 tailSz = 0;
            byte in[128];
            word32 inSz;
            byte clientState;

            channel = InitClientSessionHarness(&harness, useAnyCb);
            clientState = harness.ssh->clientState;

            if (args[i] != NULL)
                tailSz = AppendString(tail, sizeof(tail), 0, args[i]);
            inSz = BuildChannelRequestPacket(channel->channel, types[i], 1,
                    tail, tailSz, in, sizeof(in));

            AssertIntEQ(ReplyToPacket(&harness, in, inSz),
                    MSGID_CHANNEL_FAILURE);
            AssertIntEQ(clientRoleCbCalls, 0);
            AssertIntEQ(channel->sessionType, WOLFSSH_SESSION_UNKNOWN);
            AssertNull(channel->command);
            AssertIntEQ(channel->sessionGranted, 0);
            AssertIntEQ(harness.ssh->clientState, clientState);

            FreeChannelOpenHarness(&harness);
        }
    }
}

#ifdef WOLFSSH_TERM
static int CountingTermResizeCb(WOLFSSH* ssh, word32 col, word32 row,
        word32 colP, word32 rowP, void* ctx)
{
    WOLFSSH_UNUSED(ssh);
    WOLFSSH_UNUSED(col);
    WOLFSSH_UNUSED(row);
    WOLFSSH_UNUSED(colP);
    WOLFSSH_UNUSED(rowP);
    WOLFSSH_UNUSED(ctx);

    clientRoleCbCalls++;
    return WS_SUCCESS;
}

/* A pty-req the client takes would size its terminal on the server's word
 * and hand the resize callback whatever context the client set. */
static void TestClientRefusesPtyRequest(void)
{
    int useAnyCb;

    for (useAnyCb = 0; useAnyCb < 2; useAnyCb++) {
        ChannelOpenHarness harness;
        WOLFSSH_CHANNEL* channel;
        byte tail[64];
        word32 tailSz;
        byte in[128];
        word32 inSz;

        channel = InitClientSessionHarness(&harness, useAnyCb);
        wolfSSH_SetTerminalResizeCb(harness.ssh, CountingTermResizeCb);

        tailSz = AppendString(tail, sizeof(tail), 0, "vt100");
        tailSz = AppendUint32(tail, sizeof(tail), tailSz, 80);
        tailSz = AppendUint32(tail, sizeof(tail), tailSz, 24);
        tailSz = AppendUint32(tail, sizeof(tail), tailSz, 640);
        tailSz = AppendUint32(tail, sizeof(tail), tailSz, 480);
        tailSz = AppendString(tail, sizeof(tail), tailSz, "");
        inSz = BuildChannelRequestPacket(channel->channel, "pty-req", 1,
                tail, tailSz, in, sizeof(in));

        AssertIntEQ(ReplyToPacket(&harness, in, inSz), MSGID_CHANNEL_FAILURE);
        AssertIntEQ(clientRoleCbCalls, 0);
        AssertIntEQ(channel->ptyReq, 0);
        AssertNull(harness.ssh->modes);
        AssertIntEQ(harness.ssh->widthChar, 0);
        AssertIntEQ(harness.ssh->heightRows, 0);

        FreeChannelOpenHarness(&harness);
    }
}
#endif /* WOLFSSH_TERM */

#if defined(WOLFSSH_TERM) && defined(WOLFSSH_SSHD)
/* The built-in resize handler drives the server's pty, and its context is
 * the pty the server set. A client has neither, so it gets no handler. */
static void TestTermResizeDefaultIsServerOnly(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    AssertNotNull(ctx);
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AssertTrue(ssh->termResizeCb == NULL);
    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);

#ifndef NO_WOLFSSH_SERVER
    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    AssertNotNull(ctx);
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
#if !defined(WOLFSSH_RESIZE_NO_DEFUALT) && \
    (defined(USE_WINDOWS_API) || defined(HAVE_SYS_IOCTL_H))
    AssertTrue(ssh->termResizeCb != NULL);
#endif
    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
#endif /* !NO_WOLFSSH_SERVER */
}
#endif /* WOLFSSH_TERM && WOLFSSH_SSHD */

#ifdef WOLFSSH_FWD
static int CountingRoleFwdCb(WS_FwdCbAction action, void* ctx,
        const char* host, word32 port)
{
    WOLFSSH_UNUSED(action);
    WOLFSSH_UNUSED(ctx);
    WOLFSSH_UNUSED(host);
    WOLFSSH_UNUSED(port);

    clientRoleCbCalls++;
    return WS_SUCCESS;
}

static int CountingChannelOpenCb(WOLFSSH_CHANNEL* channel, void* ctx)
{
    WOLFSSH_UNUSED(channel);
    WOLFSSH_UNUSED(ctx);

    clientRoleCbCalls++;
    return WS_SUCCESS;
}

/* Taken, the open would have the client connect out to whatever host and
 * port the server named. */
static void TestClientRefusesDirectTcpipOpen(void)
{
    ChannelOpenHarness harness;
    byte extra[128];
    byte in[192];
    word32 extraSz;
    word32 inSz;

    clientRoleCbCalls = 0;
    InitChannelOpenHarnessClient(&harness, NULL, 0);
    AssertIntEQ(wolfSSH_CTX_SetFwdCb(harness.ctx, CountingRoleFwdCb, NULL),
            WS_SUCCESS);
    AssertIntEQ(wolfSSH_CTX_SetChannelOpenCb(harness.ctx,
                CountingChannelOpenCb), WS_SUCCESS);

    extraSz = BuildDirectTcpipExtra("127.0.0.1", 8080, "127.0.0.1", 2222,
            extra, sizeof(extra));
    inSz = BuildChannelOpenPacket("direct-tcpip", 9, 0x4000, 0x8000,
            extra, extraSz, in, sizeof(in));

    AssertIntEQ(ReplyToPacket(&harness, in, inSz), MSGID_CHANNEL_OPEN_FAIL);
    AssertIntEQ(ParseChannelOpenFailReason(harness.io.out, harness.io.outSz),
            OPEN_ADMINISTRATIVELY_PROHIBITED);
    AssertIntEQ(clientRoleCbCalls, 0);
    AssertIntEQ(harness.ssh->channelListSz, 0);

    FreeChannelOpenHarness(&harness);
}
#endif /* WOLFSSH_FWD */
#endif /* !NO_WOLFSSH_CLIENT */


#if defined(WOLFSSH_AGENT) && !defined(NO_WOLFSSH_CLIENT)

/* Shared by the Ed25519, RSA and ECDSA agent tests; some builds have none
 * of them. Setup fails while agentSignSetupFails is set, and each cleanup
 * counts in agentSignCleanupCalls. */
static WS_MAYBE_UNUSED int agentSignSetupFails;
static WS_MAYBE_UNUSED int agentSignCleanupCalls;

static WS_MAYBE_UNUSED int AgentSignCb(WS_AgentCbAction action,
        void* agentCbCtx)
{
    (void)agentCbCtx;

    if (action == WOLFSSH_AGENT_LOCAL_SETUP)
        return agentSignSetupFails ? WS_AGENT_SETUP_E : WS_AGENT_SUCCESS;
    if (action == WOLFSSH_AGENT_LOCAL_CLEANUP) {
        agentSignCleanupCalls++;
        return WS_AGENT_SUCCESS;
    }

    return WS_AGENT_INVALID_ACTION;
}

/* The canned reply a mock agent hands out as a stream socket would: from
 * where the last read stopped, at most readChunk bytes at a time when
 * readChunk is set. */
typedef struct {
    byte data[512];
    word32 dataSz;
    word32 readIdx;
    word32 readChunk;
} AgentReply;

static WS_MAYBE_UNUSED int AgentReplyRead(AgentReply* reply, void* buf,
        word32 bufSz)
{
    word32 avail = (reply->readIdx < reply->dataSz) ?
            reply->dataSz - reply->readIdx : 0;

    if (avail == 0)
        return 0;
    if (avail > bufSz)
        avail = bufSz;
    if (reply->readChunk > 0 && avail > reply->readChunk)
        avail = reply->readChunk;
    WMEMCPY(buf, reply->data + reply->readIdx, avail);
    reply->readIdx += avail;
    return (int)avail;
}

/* Build a sign response carrying sigBlob. */
static WS_MAYBE_UNUSED void BuildAgentSignResponse(AgentReply* reply,
        const byte* sigBlob, word32 sigBlobSz)
{
    word32 idx;

    idx = AppendUint32(reply->data, sizeof(reply->data), 0,
            MSG_ID_SZ + LENGTH_SZ + sigBlobSz);
    idx = AppendByte(reply->data, sizeof(reply->data), idx,
            MSGID_AGENT_SIGN_RESPONSE);
    idx = AppendUint32(reply->data, sizeof(reply->data), idx,
            sigBlobSz);
    reply->dataSz = AppendData(reply->data, sizeof(reply->data),
            idx, sigBlob, sigBlobSz);
    reply->readIdx = 0;
}

/* Record the peer's signature algorithms the way a server would, through
 * an EXT_INFO carrying server-sig-algs. */
static WS_MAYBE_UNUSED void SetPeerSigAlgs(WOLFSSH* ssh, const char* sigAlgs)
{
    byte payload[512];
    word32 payloadSz;
    word32 idx = 0;

    payloadSz = BuildExtInfoSigAlgs(payload, sizeof(payload), sigAlgs);
    AssertIntEQ(wolfSSH_TestDoExtInfo(ssh, payload, payloadSz, &idx),
            WS_SUCCESS);
    AssertTrue(ssh->peerSigIdSz > 0);
}

/* Walk the fields of the sent USERAUTH_REQUEST and hand back its public key
 * algorithm name, when algo is not NULL, and the trailing signature. */
static WS_MAYBE_UNUSED void ParseUserAuthSignature(const byte* packet,
        word32 packetSz, word32* algoSz, const byte** algo, word32* sigSz,
        const byte** sig)
{
    const byte* payload;
    const byte* field;
    word32 payloadSz;
    word32 fieldSz;
    word32 idx = 0;
    byte hasSignature = 0;
    int i;

    AssertIntEQ(ParseMsgId(packet, packetSz), MSGID_USERAUTH_REQUEST);
    payloadSz = ParsePayloadLen(packet, packetSz);
    payload = packet + UINT32_SZ + PAD_LENGTH_SZ + MSG_ID_SZ;
    payloadSz -= MSG_ID_SZ;

    /* user name, service name, method name */
    for (i = 0; i < 3; i++) {
        AssertIntEQ(GetStringRef(&fieldSz, &field, payload, payloadSz, &idx),
                WS_SUCCESS);
    }

    AssertIntEQ(GetBoolean(&hasSignature, payload, payloadSz, &idx),
            WS_SUCCESS);
    AssertIntEQ(hasSignature, 1);

    /* public key algorithm name and public key blob */
    AssertIntEQ(GetStringRef(&fieldSz, &field, payload, payloadSz, &idx),
            WS_SUCCESS);
    if (algo != NULL) {
        *algoSz = fieldSz;
        *algo = field;
    }
    AssertIntEQ(GetStringRef(&fieldSz, &field, payload, payloadSz, &idx),
            WS_SUCCESS);

    AssertIntEQ(GetStringRef(sigSz, sig, payload, payloadSz, &idx),
            WS_SUCCESS);
    /* The signature ends the payload, which is what proves the room the
     * request reserved and the bytes it wrote agree. */
    AssertIntEQ(idx, payloadSz);
}

/* The public key a mock agent context offers. Each context starts with
 * one, so AgentUserAuth() can read it whatever the key type. */
typedef struct {
    const byte* type;
    word32 typeSz;
    const byte* blob;
    word32 blobSz;
} AgentOfferedKey;

/* Offer the key at the head of the mock agent context with no private key,
 * as an agent-backed client does. */
static WS_MAYBE_UNUSED int AgentUserAuth(byte authType,
        WS_UserAuthData* authData, void* ctx)
{
    const AgentOfferedKey* key = (const AgentOfferedKey*)ctx;

    if (authType != WOLFSSH_USERAUTH_PUBLICKEY || authData == NULL)
        return WOLFSSH_USERAUTH_INVALID_AUTHTYPE;

    authData->sf.publicKey.publicKeyType = key->type;
    authData->sf.publicKey.publicKeyTypeSz = key->typeSz;
    authData->sf.publicKey.publicKey = key->blob;
    authData->sf.publicKey.publicKeySz = key->blobSz;
    authData->sf.publicKey.privateKey = NULL;
    authData->sf.publicKey.privateKeySz = 0;

    return WOLFSSH_USERAUTH_SUCCESS;
}

/* Stand up a client session that signs its user auth through the mock
 * agent answering on ioCb, against a server that sent sigAlgs. */
static WS_MAYBE_UNUSED void InitAgentSession(void* agentCtx,
        WS_CallbackAgentIO ioCb, const char* sigAlgs, WOLFSSH_CTX** ctx,
        WOLFSSH** ssh, MemIo* io, byte* out, word32 outSz)
{
    *ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    AssertNotNull(*ctx);
    wolfSSH_SetIORecv(*ctx, MemRecv);
    wolfSSH_SetIOSend(*ctx, MemSend);
    wolfSSH_SetUserAuth(*ctx, AgentUserAuth);
    AssertIntEQ(wolfSSH_CTX_AGENT_enable(*ctx, 1), WS_SUCCESS);
    AssertIntEQ(wolfSSH_CTX_set_agent_cb(*ctx, AgentSignCb, ioCb),
            WS_SUCCESS);

    *ssh = wolfSSH_new(*ctx);
    AssertNotNull(*ssh);
    AssertNotNull((*ssh)->agent = wolfSSH_AGENT_new((*ctx)->heap));
    AssertIntEQ(wolfSSH_AGENT_enable(*ssh, 1), WS_SUCCESS);
    AssertIntEQ(wolfSSH_set_agent_cb_ctx(*ssh, agentCtx), WS_SUCCESS);
    wolfSSH_SetUserAuthCtx(*ssh, agentCtx);
    AssertIntEQ(wolfSSH_SetUsername(*ssh, "gretel"), WS_SUCCESS);

    MemIoInit(io, NULL, 0, out, outSz);
    wolfSSH_SetIOReadCtx(*ssh, io);
    wolfSSH_SetIOWriteCtx(*ssh, io);

    (*ssh)->sessionIdSz = WC_SHA256_DIGEST_SIZE;
    WMEMSET((*ssh)->sessionId, 0x33, (*ssh)->sessionIdSz);
    SetPeerSigAlgs(*ssh, sigAlgs);
}

#endif /* WOLFSSH_AGENT && !NO_WOLFSSH_CLIENT */


#if defined(WOLFSSH_AGENT) && !defined(WOLFSSH_NO_ED25519) \
    && !defined(NO_WOLFSSH_CLIENT)

#define AGENT_ED25519_NAME "ssh-ed25519"

/* Canned agent state: the key offered, which points into pubKeyBlob, and
 * the sign response handed back on a read. */
typedef struct {
    AgentOfferedKey key;
    AgentReply reply;
    byte pubKeyBlob[64];
    byte sigBlob[128];
    word32 sigBlobSz;
} AgentEd25519Ctx;

static int AgentEd25519IoCb(WS_AgentIoCbAction action, void* buf,
        word32 bufSz, void* agentCbCtx)
{
    AgentEd25519Ctx* agentCtx = (AgentEd25519Ctx*)agentCbCtx;

    if (action == WOLFSSH_AGENT_IO_WRITE)
        return (int)bufSz;

    return AgentReplyRead(&agentCtx->reply, buf, bufSz);
}

static void InitAgentEd25519Ctx(AgentEd25519Ctx* agentCtx, word32 sigSz)
{
    byte pubKey[ED25519_PUB_KEY_SIZE];
    byte sig[ED25519_SIG_SIZE + 1];
    word32 idx;

    AssertTrue(sigSz <= (word32)sizeof(sig));

    WMEMSET(agentCtx, 0, sizeof(*agentCtx));
    WMEMSET(pubKey, 0x5a, sizeof(pubKey));
    WMEMSET(sig, 0xa5, sizeof(sig));

    idx = AppendString(agentCtx->pubKeyBlob, sizeof(agentCtx->pubKeyBlob), 0,
            AGENT_ED25519_NAME);
    idx = AppendUint32(agentCtx->pubKeyBlob, sizeof(agentCtx->pubKeyBlob), idx,
            (word32)sizeof(pubKey));
    agentCtx->key.blobSz = AppendData(agentCtx->pubKeyBlob,
            sizeof(agentCtx->pubKeyBlob), idx, pubKey, (word32)sizeof(pubKey));
    agentCtx->key.blob = agentCtx->pubKeyBlob;
    agentCtx->key.type = (const byte*)AGENT_ED25519_NAME;
    agentCtx->key.typeSz = (word32)WSTRLEN(AGENT_ED25519_NAME);

    /* The blob an agent returns holds the algorithm name and signature. */
    idx = AppendString(agentCtx->sigBlob, sizeof(agentCtx->sigBlob), 0,
            AGENT_ED25519_NAME);
    idx = AppendUint32(agentCtx->sigBlob, sizeof(agentCtx->sigBlob), idx,
            sigSz);
    agentCtx->sigBlobSz = AppendData(agentCtx->sigBlob,
            sizeof(agentCtx->sigBlob), idx, sig, sigSz);

    BuildAgentSignResponse(&agentCtx->reply, agentCtx->sigBlob,
            agentCtx->sigBlobSz);
}

/* Stand up a client session that authenticates with an Ed25519 key held by
 * the mock agent. */
static void InitAgentEd25519Session(AgentEd25519Ctx* agentCtx,
        WOLFSSH_CTX** ctx, WOLFSSH** ssh, MemIo* io, byte* out, word32 outSz)
{
    InitAgentSession(agentCtx, AgentEd25519IoCb, AGENT_ED25519_NAME, ctx, ssh,
            io, out, outSz);
    AssertIntEQ((*ssh)->peerSigIdSz, 1);
    AssertIntEQ((*ssh)->peerSigId[0], ID_ED25519);
}

/* An agent-backed Ed25519 publickey request has to carry the signature the
 * agent produced. Leaving it out makes a request the server cannot parse. */
static void TestAgentEd25519UserAuthEmitsSignature(void)
{
    AgentEd25519Ctx agentCtx;
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    MemIo io;
    byte out[512];
    const byte* sig = NULL;
    word32 sigSz = 0;

    InitAgentEd25519Ctx(&agentCtx, ED25519_SIG_SIZE);
    InitAgentEd25519Session(&agentCtx, &ctx, &ssh, &io, out,
            (word32)sizeof(out));

    AssertIntEQ(SendUserAuthRequest(ssh, WOLFSSH_USERAUTH_PUBLICKEY, 1),
            WS_SUCCESS);

    ParseUserAuthSignature(io.out, io.outSz, NULL, NULL, &sigSz, &sig);
    AssertIntEQ(sigSz, agentCtx.sigBlobSz);
    AssertIntEQ(WMEMCMP(sig, agentCtx.sigBlob, sigSz), 0);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}

/* An agent that hangs up without answering leaves the request unsigned.
 * The error has to reach the caller instead of a half-built request going
 * out. */
static void TestAgentEd25519UserAuthAgentHangsUp(void)
{
    AgentEd25519Ctx agentCtx;
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    MemIo io;
    byte out[512];

    InitAgentEd25519Ctx(&agentCtx, ED25519_SIG_SIZE);
    agentCtx.reply.dataSz = 0;
    InitAgentEd25519Session(&agentCtx, &ctx, &ssh, &io, out,
            (word32)sizeof(out));

    AssertIntEQ(SendUserAuthRequest(ssh, WOLFSSH_USERAUTH_PUBLICKEY, 1),
            WS_AGENT_CXN_FAIL);
    AssertIntEQ(io.outSz, 0);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}

/* A reply that arrives in fragments, as it can from a stream socket, is
 * read whole before it is parsed. */
static void TestAgentEd25519UserAuthReassemblesFragmentedReply(void)
{
    AgentEd25519Ctx agentCtx;
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    MemIo io;
    byte out[512];
    const byte* sig = NULL;
    word32 sigSz = 0;

    InitAgentEd25519Ctx(&agentCtx, ED25519_SIG_SIZE);
    agentCtx.reply.readChunk = 3;
    InitAgentEd25519Session(&agentCtx, &ctx, &ssh, &io, out,
            (word32)sizeof(out));

    AssertIntEQ(SendUserAuthRequest(ssh, WOLFSSH_USERAUTH_PUBLICKEY, 1),
            WS_SUCCESS);

    ParseUserAuthSignature(io.out, io.outSz, NULL, NULL, &sigSz, &sig);
    AssertIntEQ(sigSz, agentCtx.sigBlobSz);
    AssertIntEQ(WMEMCMP(sig, agentCtx.sigBlob, sigSz), 0);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}

/* The setup callback answers in WS_AgentCbError, where failure is positive.
 * Passed up as it is, wolfSSH_connect() would wait for the reply to a
 * request it never sent. It has to come back as a wolfSSH error with
 * nothing sent and no cleanup for a setup that never happened. */
static void TestAgentEd25519UserAuthSetupFailure(void)
{
    AgentEd25519Ctx agentCtx;
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    MemIo io;
    byte out[512];

    InitAgentEd25519Ctx(&agentCtx, ED25519_SIG_SIZE);
    InitAgentEd25519Session(&agentCtx, &ctx, &ssh, &io, out,
            (word32)sizeof(out));

    agentSignSetupFails = 1;
    agentSignCleanupCalls = 0;
    AssertIntEQ(SendUserAuthRequest(ssh, WOLFSSH_USERAUTH_PUBLICKEY, 1),
            WS_AGENT_CXN_FAIL);
    agentSignSetupFails = 0;
    AssertIntEQ(agentSignCleanupCalls, 0);
    AssertIntEQ(io.outSz, 0);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}

/* The capacity the request hands the agent is the room it reserved. A blob
 * a byte past it has to be refused with nothing written. */
static void TestAgentEd25519UserAuthRejectsOversizeSignature(void)
{
    AgentEd25519Ctx agentCtx;
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    MemIo io;
    byte out[512];

    InitAgentEd25519Ctx(&agentCtx, ED25519_SIG_SIZE + 1);
    InitAgentEd25519Session(&agentCtx, &ctx, &ssh, &io, out,
            (word32)sizeof(out));

    AssertIntEQ(SendUserAuthRequest(ssh, WOLFSSH_USERAUTH_PUBLICKEY, 1),
            WS_BUFFER_E);
    AssertIntEQ(io.outSz, 0);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}

#endif /* WOLFSSH_AGENT && !WOLFSSH_NO_ED25519 && !NO_WOLFSSH_CLIENT */


#if defined(WOLFSSH_OSSH_CERTS) && !defined(WOLFSSH_NO_OSSH_CERT_RSA)
/* keys/ossh-user-rsa.pub signed by keys/ossh-ca-rsa, for the agent and
 * accepted-key tests: ssh-keygen -s ossh-ca-rsa -I wolfssh-agent-test
 * -n hansel -V always:forever */
static WS_MAYBE_UNUSED const char osshRsaCert[] =
    "ssh-rsa-cert-v01@openssh.com "
    "AAAAHHNzaC1yc2EtY2VydC12MDFAb3BlbnNzaC5jb20AAAAga1B4hnmhn37kMGWS"
    "R3lji74KzQmOj4ZQri6pxSBB+E8AAAADAQABAAABAQDMhB3Xi7lqn3w7bYorlUAx"
    "BgdjAkmD/j1Sx+nRIqnGqk1YFNFmbl3iQ+JG3S13jwwi/CJyLXrdkVocsBOhHebM"
    "yyPHN0b7Cgl1Dvtxg+2Zh1K+dkzC2BhTmby/hj4NySnP04EgmY0w9f8uPCZHY0s0"
    "fq6nsMCJOo9/53JR38HJFAFabI344vY2kbUPFqBIuG45OfIQrJK3KeqQGTcGRzhO"
    "Ogk5AkkytcIRrLeKbdBCCYYUcCFIEH/RL7fCSkbth54kJ8FWNEdJu5YYbpJY4Yog"
    "ITeFlZi4Z8sMbO2I53MBaWleMjjntuUtac0Yry9CXWz1fgImAYjCDB7h4wHF/nQ5"
    "AAAAAAAAAAAAAAABAAAAEndvbGZzc2gtYWdlbnQtdGVzdAAAAAoAAAAGaGFuc2Vs"
    "AAAAAAAAAAD//////////wAAAAAAAACCAAAAFXBlcm1pdC1YMTEtZm9yd2FyZGlu"
    "ZwAAAAAAAAAXcGVybWl0LWFnZW50LWZvcndhcmRpbmcAAAAAAAAAFnBlcm1pdC1w"
    "b3J0LWZvcndhcmRpbmcAAAAAAAAACnBlcm1pdC1wdHkAAAAAAAAADnBlcm1pdC11"
    "c2VyLXJjAAAAAAAAAAAAAAEXAAAAB3NzaC1yc2EAAAADAQABAAABAQDCSZff5o7U"
    "OUQ9sC4YqX++TYFHRZtrsBWPKKokdo7DPzveiOfHpnMps9/sZB9yiz+A7mGBRPJP"
    "uCep1G95j1CA57/yb5/4jqvoD6ZSFPUKgHeQ21oIraSFneynw76+lrd87OCrWMkx"
    "Dh6ogV2kkbNK3+HgzbnkyUdRo/dq7ZS0/DbA2wMGTzD2j+mMgkk3aazWlBdlnazk"
    "NwjZZdUbyW9CI8tdlnRZ/6j0aH4Te6YkoTTDMN9s0xI5VsJzP8vcVt4RZkMaE6M9"
    "pJyWfhh2HTsUILui3F232RpwdlxksnBbzptNpSBvaPfYlTeaCtzriuf4w0sYINxj"
    "xcaoLMResmLhAAABFAAAAAxyc2Etc2hhMi01MTIAAAEAqyoYPA0HxiSIjEZcFw63"
    "Id1DrawFuPFaLuuoaBu/U/hvpO9T6dmLYYeNSggS4/I3zlQS29dmQWDQDRSikOg4"
    "q4upCl8LCHtZh7q0mAM4Yc8akdeYeXtoxNdSo04Gor+IlyD78WXlwshH7Nm2qtWD"
    "mPrQYeciXPn1IN4cn5KR6DuetU2zf9IihN7Ay9jIzId+JUJykWtzegMKcnGQ0bcS"
    "PeCWclWDyYsZYgrHmDwPxs0gw/+HwEj7ZNHpfj6fyFFnBul8TnX5RlvYdR5dYjCs"
    "LhC4shipEwdr7CFD6dBzSeEQBF06ao7fThpJ9p/eFQCDwyjF3UOqiqAZNLzi4VAm"
    "Pg=="
    " wolfssh-ossh-test-user-rsa";
#endif

#if defined(WOLFSSH_AGENT) && !defined(WOLFSSH_NO_RSA) \
    && !defined(NO_WOLFSSH_CLIENT) \
    && !(defined(WOLFSSH_NO_RSA_SHA2_256) && defined(WOLFSSH_NO_RSA_SHA2_512))

/* keys/hansel-key-rsa.pub */
static const char agentRsaPubKey[] =
    "ssh-rsa "
    "AAAAB3NzaC1yc2EAAAADAQABAAABAQC9P3ZFowOsONXHD5MwWiCciXytBRZGhoMN"
    "iisWSgUs5HdHcACuHYPi2W6Z1PBFmBWT9odOrGRjoZXJfDDoPi+j8SSfDGsc/hsC"
    "mc3Gp2yEhUZUEkDhtOXyqjns1ickC9Gh4u80aSVtwHRnJZh9xPhSq5tLOhId4eP6"
    "1s+a5pwjTjnEhBaIPUJO2C/M0pFnnbZxKgJlX7t1Doy7h5eXxviymOIvaCZKU+x5"
    "OopfzM/wFkey0EPWNmzI5y/+pzU5afsdeEWdiQDIQc80H6Pz8fsoFPvYSG+s4/wz"
    "0duu7yeeV1Ypoho65Zr+pEnIf7dO0B8EblgWt+ud+JI8wrAhfE4x"
    " hansel";
/* Both test keys are 2048-bit. */
#define AGENT_RSA_SIG_SZ 256

/* The server-sig-algs OpenSSH 10.3's sshd sends. */
#define AGENT_RSA_OPENSSH_SIG_ALGS "ssh-ed25519,ecdsa-sha2-nistp256," \
    "ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,sk-ssh-ed25519@openssh.com," \
    "sk-ecdsa-sha2-nistp256@openssh.com,rsa-sha2-512,rsa-sha2-256," \
    "webauthn-sk-ecdsa-sha2-nistp256@openssh.com"
/* The client takes the server's first match. */
#ifndef WOLFSSH_NO_RSA_SHA2_512
    #define AGENT_RSA_OPENSSH_PICK "rsa-sha2-512"
#else
    #define AGENT_RSA_OPENSSH_PICK "rsa-sha2-256"
#endif

/* How the mock agent answers a sign request. */
enum {
    AGENT_RSA_REPLY_BY_FLAGS, /* as OpenSSH's ssh-agent does */
    AGENT_RSA_REPLY_SSH_RSA,  /* as agents before OpenSSH 7.2, which ignore
                               * the flags */
    AGENT_RSA_REPLY_FAILURE,  /* as for a key never added with ssh-add */
    AGENT_RSA_REPLY_OVERSIZE  /* by the flags, one byte past the modulus */
};

/* Mock agent state: the key offered, how to answer, and the sign response
 * built from the last sign request. */
typedef struct {
    AgentOfferedKey key;
    int reply;
    AgentReply response;
    byte sigBlob[300];
    word32 sigBlobSz;
} AgentRsaCtx;

/* A signature is modulus sized, as a real agent's is. */
static int AgentRsaIoCb(WS_AgentIoCbAction action, void* buf,
        word32 bufSz, void* agentCbCtx)
{
    AgentRsaCtx* agentCtx = (AgentRsaCtx*)agentCbCtx;
    const byte* req = (const byte*)buf;
    const byte* reqKey = NULL;
    word32 reqKeySz = 0;
    const char* name = "ssh-rsa";
    byte sig[AGENT_RSA_SIG_SZ + 1];
    word32 sigSz = AGENT_RSA_SIG_SZ;
    word32 flags = 0;
    word32 idx;

    if (action == WOLFSSH_AGENT_IO_WRITE) {
        /* A real agent finds the key by the blob the request names, so it
         * has to be the one the client offered. */
        AssertTrue(bufSz > UINT32_SZ);
        AssertIntEQ(req[UINT32_SZ], MSGID_AGENT_SIGN_REQUEST);
        idx = UINT32_SZ + MSG_ID_SZ;
        AssertIntEQ(GetStringRef(&reqKeySz, &reqKey, req, bufSz, &idx),
                WS_SUCCESS);
        AssertIntEQ(reqKeySz, agentCtx->key.blobSz);
        AssertIntEQ(WMEMCMP(reqKey, agentCtx->key.blob, reqKeySz), 0);
        AssertIntEQ(GetSkip(req, bufSz, &idx), WS_SUCCESS);
        AssertIntEQ(GetUint32(&flags, req, bufSz, &idx), WS_SUCCESS);

        if (agentCtx->reply == AGENT_RSA_REPLY_FAILURE) {
            AgentReply* rsp = &agentCtx->response;

            idx = AppendUint32(rsp->data, sizeof(rsp->data), 0,
                    MSG_ID_SZ);
            rsp->dataSz = AppendByte(rsp->data, sizeof(rsp->data),
                    idx, MSGID_AGENT_FAILURE);
            rsp->readIdx = 0;
            return (int)bufSz;
        }

        if (agentCtx->reply == AGENT_RSA_REPLY_OVERSIZE)
            sigSz++;
        if (agentCtx->reply != AGENT_RSA_REPLY_SSH_RSA) {
            if (flags & AGENT_SIGN_RSA_SHA2_256)
                name = "rsa-sha2-256";
            else if (flags & AGENT_SIGN_RSA_SHA2_512)
                name = "rsa-sha2-512";
        }

        WMEMSET(sig, 0xa5, sizeof(sig));
        idx = AppendString(agentCtx->sigBlob, sizeof(agentCtx->sigBlob), 0,
                name);
        idx = AppendUint32(agentCtx->sigBlob, sizeof(agentCtx->sigBlob), idx,
                sigSz);
        agentCtx->sigBlobSz = AppendData(agentCtx->sigBlob,
                sizeof(agentCtx->sigBlob), idx, sig, sigSz);

        BuildAgentSignResponse(&agentCtx->response, agentCtx->sigBlob,
                agentCtx->sigBlobSz);
        return (int)bufSz;
    }

    return AgentReplyRead(&agentCtx->response, buf, bufSz);
}

/* Send a publickey request for pubKeyLine, a .pub file's contents, signed by
 * the mock agent answering as reply, and check the result against expect*. */
static void RunAgentRsaUserAuth(const char* pubKeyLine, const char* sigAlgs,
        int reply, int expectRet, const char* expectAlgo,
        const char* expectSigName)
{
    AgentRsaCtx agentCtx;
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    MemIo io;
    byte out[4096];
    byte* pubKey = NULL;
    word32 pubKeySz = 0;
    const byte* algo = NULL;
    const byte* sig = NULL;
    const byte* sigName = NULL;
    word32 algoSz = 0;
    word32 sigSz = 0;
    word32 sigNameSz = 0;
    word32 idx = 0;

    WMEMSET(&agentCtx, 0, sizeof(agentCtx));
    agentCtx.reply = reply;
    AssertIntEQ(wolfSSH_ReadKey_buffer((const byte*)pubKeyLine,
            (word32)WSTRLEN(pubKeyLine), WOLFSSH_FORMAT_SSH, &pubKey,
            &pubKeySz, &agentCtx.key.type, &agentCtx.key.typeSz, NULL),
            WS_SUCCESS);
    agentCtx.key.blob = pubKey;
    agentCtx.key.blobSz = pubKeySz;

    InitAgentSession(&agentCtx, AgentRsaIoCb, sigAlgs, &ctx, &ssh, &io, out,
            (word32)sizeof(out));

    AssertIntEQ(SendUserAuthRequest(ssh, WOLFSSH_USERAUTH_PUBLICKEY, 1),
            expectRet);

    if (expectRet == WS_SUCCESS) {
        ParseUserAuthSignature(io.out, io.outSz, &algoSz, &algo, &sigSz,
                &sig);
        AssertIntEQ(algoSz, WSTRLEN(expectAlgo));
        AssertIntEQ(WMEMCMP(algo, expectAlgo, algoSz), 0);
        AssertIntEQ(sigSz, agentCtx.sigBlobSz);
        AssertIntEQ(WMEMCMP(sig, agentCtx.sigBlob, sigSz), 0);

        /* A server rejects a signature that doesn't use the algorithm the
         * request names. */
        AssertIntEQ(GetStringRef(&sigNameSz, &sigName, sig, sigSz, &idx),
                WS_SUCCESS);
        AssertIntEQ(sigNameSz, WSTRLEN(expectSigName));
        AssertIntEQ(WMEMCMP(sigName, expectSigName, sigNameSz), 0);
    }
    else {
        AssertIntEQ(io.outSz, 0);
    }

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
    WFREE(pubKey, NULL, DYNTYPE_PRIVKEY);
}

static void TestAgentRsaUserAuthOpenSshServer(void)
{
    RunAgentRsaUserAuth(agentRsaPubKey, AGENT_RSA_OPENSSH_SIG_ALGS,
            AGENT_RSA_REPLY_BY_FLAGS, WS_SUCCESS, AGENT_RSA_OPENSSH_PICK,
            AGENT_RSA_OPENSSH_PICK);
}

#ifndef WOLFSSH_NO_RSA_SHA2_256
/* A server limited to rsa-sha2-256, as sshd is with
 * PubkeyAcceptedAlgorithms=rsa-sha2-256. */
static void TestAgentRsaUserAuthSha256Server(void)
{
    RunAgentRsaUserAuth(agentRsaPubKey, "rsa-sha2-256",
            AGENT_RSA_REPLY_BY_FLAGS, WS_SUCCESS, "rsa-sha2-256",
            "rsa-sha2-256");
}
#endif

/* An agent without the key refuses to sign. The error has to reach the
 * caller with nothing sent. */
static void TestAgentRsaUserAuthAgentWithoutKey(void)
{
    RunAgentRsaUserAuth(agentRsaPubKey, AGENT_RSA_OPENSSH_SIG_ALGS,
            AGENT_RSA_REPLY_FAILURE, WS_AGENT_NO_KEY_E, NULL, NULL);
}

/* An agent that ignores the flags signs with SHA-1 ssh-rsa, which must not
 * go out under an rsa-sha2-* request. */
static void TestAgentRsaUserAuthRefusesIgnoredFlags(void)
{
    RunAgentRsaUserAuth(agentRsaPubKey, AGENT_RSA_OPENSSH_SIG_ALGS,
            AGENT_RSA_REPLY_SSH_RSA, WS_INVALID_ALGO_ID, NULL, NULL);
}

/* An agent signature one byte longer than the modulus is refused. */
static void TestAgentRsaUserAuthRejectsOversizeSignature(void)
{
    RunAgentRsaUserAuth(agentRsaPubKey, AGENT_RSA_OPENSSH_SIG_ALGS,
            AGENT_RSA_REPLY_OVERSIZE, WS_BUFFER_E, NULL, NULL);
}

/* A .pub line that says ssh-rsa over another key type's blob, here
 * keys/hansel-key-ed25519.pub's, is refused before the blob is decoded. */
static void TestAgentRsaUserAuthRefusesMismatchedBlob(void)
{
    static const char mismatched[] =
        "ssh-rsa "
        "AAAAC3NzaC1lZDI1NTE5AAAAIHTSoBZIJBO2V0Jb2OWyMWNbkDd6ReDfKxnrAPlb"
        "PuCe hansel";

    RunAgentRsaUserAuth(mismatched, AGENT_RSA_OPENSSH_SIG_ALGS,
            AGENT_RSA_REPLY_BY_FLAGS, WS_INVALID_ALGO_ID, NULL, NULL);
}

#if defined(WOLFSSH_OSSH_CERTS) && !defined(WOLFSSH_NO_OSSH_CERT_RSA)
/* The RSA part of a wolfSSH server's server-sig-algs, which also names the
 * certificate algorithms. */
#define AGENT_RSA_WOLFSSH_SIG_ALGS "rsa-sha2-256,rsa-sha2-512," \
    "ssh-rsa-cert-v01@openssh.com,rsa-sha2-256-cert-v01@openssh.com," \
    "rsa-sha2-512-cert-v01@openssh.com"

/* An OpenSSH RSA certificate held by the agent. The request names the
 * certificate algorithm; the signature names the RSA algorithm under it. */
static void TestAgentOsshRsaCertUserAuthWolfSshServer(void)
{
#ifndef WOLFSSH_NO_RSA_SHA2_512
    RunAgentRsaUserAuth(osshRsaCert, AGENT_RSA_WOLFSSH_SIG_ALGS,
            AGENT_RSA_REPLY_BY_FLAGS, WS_SUCCESS,
            "rsa-sha2-512-cert-v01@openssh.com", "rsa-sha2-512");
#else
    RunAgentRsaUserAuth(osshRsaCert, AGENT_RSA_WOLFSSH_SIG_ALGS,
            AGENT_RSA_REPLY_BY_FLAGS, WS_SUCCESS,
            "rsa-sha2-256-cert-v01@openssh.com", "rsa-sha2-256");
#endif
}

/* An agent signature for the certificate one byte longer than the modulus
 * is refused. */
static void TestAgentOsshRsaCertUserAuthRejectsOversizeSignature(void)
{
    RunAgentRsaUserAuth(osshRsaCert, AGENT_RSA_WOLFSSH_SIG_ALGS,
            AGENT_RSA_REPLY_OVERSIZE, WS_BUFFER_E, NULL, NULL);
}

/* Agents before OpenSSH 7.2 hold certificates but ignore the flags. */
static void TestAgentOsshRsaCertUserAuthRefusesIgnoredFlags(void)
{
    RunAgentRsaUserAuth(osshRsaCert, AGENT_RSA_WOLFSSH_SIG_ALGS,
            AGENT_RSA_REPLY_SSH_RSA, WS_INVALID_ALGO_ID, NULL, NULL);
}

#endif /* WOLFSSH_OSSH_CERTS && !WOLFSSH_NO_OSSH_CERT_RSA */

#endif /* WOLFSSH_AGENT && !WOLFSSH_NO_RSA && !NO_WOLFSSH_CLIENT */


#if defined(WOLFSSH_AGENT) && !defined(WOLFSSH_NO_ECDSA) \
    && !defined(NO_WOLFSSH_CLIENT)

#ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP256
/* keys/hansel-key-ecc.pub */
static const char agentEcdsaP256PubKey[] =
    "ecdsa-sha2-nistp256 "
    "AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBNkI5JTP6D0l"
    "F42tbxX19cE87hztUS6FSDoGvPfiU0CgeNSbI+aFdKIzTP5CQEJSvm25qUzgDtH7"
    "oyaQROUnNvk="
    " hansel";
#endif
#ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP384
/* keys/hansel-key-ecc-384.pub */
static const char agentEcdsaP384PubKey[] =
    "ecdsa-sha2-nistp384 "
    "AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBCvZiZ6i2Izx"
    "0FW8/Xug7zwsahoEcqMEjlIPFNwRo385HpRw0mxtbV1zZYnhtE63GvAWGgrhD5Wu"
    "TRHDB1x0jpIcc3XbaHj4opHhPc4bikpyzL10w0tDo/RMxebqSW5Rwg=="
    " hansel";
#endif
#ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP521
/* keys/hansel-key-ecc-521.pub */
static const char agentEcdsaP521PubKey[] =
    "ecdsa-sha2-nistp521 "
    "AAAAE2VjZHNhLXNoYTItbmlzdHA1MjEAAAAIbmlzdHA1MjEAAACFBAET/BOzBb9J"
    "x9b52VIHFP4g/uk5KceDpz2M+/Ln9WiDjsMfb4NgNCAB+EMNJUX/TNBLFFmqr7c6"
    "+zUH+QAo2qstvQDsReyFkETRB2vZD//nCZfcAe0RMtKZmgtQLKXzSlimUjXBM4/z"
    "E5lwE05aXADp88h8nuaT/X4bll9cWJlH0fUykA=="
    " hansel";
#endif

/* Mock agent state: the key offered and the sign response canned from the
 * r and s size the test asks for. */
typedef struct {
    AgentOfferedKey key;
    AgentReply reply;
    byte sigBlob[256];
    word32 sigBlobSz;
} AgentEcdsaCtx;

static int AgentEcdsaIoCb(WS_AgentIoCbAction action, void* buf,
        word32 bufSz, void* agentCbCtx)
{
    AgentEcdsaCtx* agentCtx = (AgentEcdsaCtx*)agentCbCtx;

    if (action == WOLFSSH_AGENT_IO_WRITE)
        return (int)bufSz;

    return AgentReplyRead(&agentCtx->reply, buf, bufSz);
}

/* The blob an agent returns for an ECDSA key is the algorithm name over a
 * string of r and s as mpints, each rsSz bytes here. The client checks the
 * name against the key's algorithm and copies the rest unparsed. */
static void BuildAgentEcdsaSignResponse(AgentEcdsaCtx* agentCtx,
        const char* name, word32 rsSz)
{
    byte rs[80];
    word32 idx;

    AssertTrue(rsSz <= (word32)sizeof(rs));
    WMEMSET(rs, 0xa5, sizeof(rs));

    idx = AppendString(agentCtx->sigBlob, sizeof(agentCtx->sigBlob), 0,
            name);
    idx = AppendUint32(agentCtx->sigBlob, sizeof(agentCtx->sigBlob), idx,
            2 * (LENGTH_SZ + rsSz));
    idx = AppendUint32(agentCtx->sigBlob, sizeof(agentCtx->sigBlob), idx,
            rsSz);
    idx = AppendData(agentCtx->sigBlob, sizeof(agentCtx->sigBlob), idx,
            rs, rsSz);
    idx = AppendUint32(agentCtx->sigBlob, sizeof(agentCtx->sigBlob), idx,
            rsSz);
    agentCtx->sigBlobSz = AppendData(agentCtx->sigBlob,
            sizeof(agentCtx->sigBlob), idx, rs, rsSz);

    BuildAgentSignResponse(&agentCtx->reply, agentCtx->sigBlob,
            agentCtx->sigBlobSz);
}

/* Send a publickey request for pubKeyLine, a .pub file's contents, signed
 * by a mock agent answering with r and s of rsSz bytes each under sigName,
 * the key's name when NULL, and check the result against expectRet. */
static void RunAgentEcdsaUserAuth(const char* pubKeyLine, const char* name,
        const char* sigName, word32 rsSz, int expectRet)
{
    AgentEcdsaCtx agentCtx;
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    MemIo io;
    byte out[1024];
    byte* pubKey = NULL;
    word32 pubKeySz = 0;
    const byte* algo = NULL;
    const byte* sig = NULL;
    word32 algoSz = 0;
    word32 sigSz = 0;

    WMEMSET(&agentCtx, 0, sizeof(agentCtx));
    AssertIntEQ(wolfSSH_ReadKey_buffer((const byte*)pubKeyLine,
            (word32)WSTRLEN(pubKeyLine), WOLFSSH_FORMAT_SSH, &pubKey,
            &pubKeySz, &agentCtx.key.type, &agentCtx.key.typeSz, NULL),
            WS_SUCCESS);
    agentCtx.key.blob = pubKey;
    agentCtx.key.blobSz = pubKeySz;
    BuildAgentEcdsaSignResponse(&agentCtx,
            (sigName != NULL) ? sigName : name, rsSz);

    InitAgentSession(&agentCtx, AgentEcdsaIoCb, name, &ctx, &ssh, &io, out,
            (word32)sizeof(out));

    AssertIntEQ(SendUserAuthRequest(ssh, WOLFSSH_USERAUTH_PUBLICKEY, 1),
            expectRet);

    if (expectRet == WS_SUCCESS) {
        ParseUserAuthSignature(io.out, io.outSz, &algoSz, &algo, &sigSz,
                &sig);
        AssertIntEQ(algoSz, WSTRLEN(name));
        AssertIntEQ(WMEMCMP(algo, name, algoSz), 0);
        AssertIntEQ(sigSz, agentCtx.sigBlobSz);
        AssertIntEQ(WMEMCMP(sig, agentCtx.sigBlob, sigSz), 0);
    }
    else {
        AssertIntEQ(io.outSz, 0);
    }

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
    WFREE(pubKey, NULL, DYNTYPE_PRIVKEY);
}

/* r and s at the curve size is the usual blob an agent returns, and each a
 * pad byte over it the largest, which has to fit the room the request
 * reserved. A byte more has to be refused with nothing sent, as is a blob
 * under another curve's name. */
#ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP256
static void TestAgentEcdsaP256UserAuth(void)
{
    RunAgentEcdsaUserAuth(agentEcdsaP256PubKey, "ecdsa-sha2-nistp256",
            NULL, 32, WS_SUCCESS);
    RunAgentEcdsaUserAuth(agentEcdsaP256PubKey, "ecdsa-sha2-nistp256",
            NULL, 32 + 1, WS_SUCCESS);
    RunAgentEcdsaUserAuth(agentEcdsaP256PubKey, "ecdsa-sha2-nistp256",
            NULL, 32 + 2, WS_BUFFER_E);
    RunAgentEcdsaUserAuth(agentEcdsaP256PubKey, "ecdsa-sha2-nistp256",
            "ecdsa-sha2-nistp384", 32, WS_INVALID_ALGO_ID);
}
#endif

#ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP384
static void TestAgentEcdsaP384UserAuth(void)
{
    RunAgentEcdsaUserAuth(agentEcdsaP384PubKey, "ecdsa-sha2-nistp384",
            NULL, 48, WS_SUCCESS);
    RunAgentEcdsaUserAuth(agentEcdsaP384PubKey, "ecdsa-sha2-nistp384",
            NULL, 48 + 1, WS_SUCCESS);
    RunAgentEcdsaUserAuth(agentEcdsaP384PubKey, "ecdsa-sha2-nistp384",
            NULL, 48 + 2, WS_BUFFER_E);
}
#endif

#ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP521
static void TestAgentEcdsaP521UserAuth(void)
{
    RunAgentEcdsaUserAuth(agentEcdsaP521PubKey, "ecdsa-sha2-nistp521",
            NULL, 66, WS_SUCCESS);
    RunAgentEcdsaUserAuth(agentEcdsaP521PubKey, "ecdsa-sha2-nistp521",
            NULL, 66 + 1, WS_SUCCESS);
    RunAgentEcdsaUserAuth(agentEcdsaP521PubKey, "ecdsa-sha2-nistp521",
            NULL, 66 + 2, WS_BUFFER_E);
}
#endif

#endif /* WOLFSSH_AGENT && !WOLFSSH_NO_ECDSA && !NO_WOLFSSH_CLIENT */



/* The client-side forwarding tests. They drive a client session, so they
 * run whether or not this build has a server. */
#if defined(WOLFSSH_FWD) && !defined(NO_WOLFSSH_CLIENT)

static word32 BuildRequestSuccessPortPacket(word32 port,
        byte* out, word32 outSz)
{
    byte payload[UINT32_SZ];
    word32 idx = 0;

    idx = AppendUint32(payload, sizeof(payload), idx, port);

    return WrapPacket(MSGID_REQUEST_SUCCESS, payload, idx, out, outSz);
}

/* Swap in one packet and run a receive pass, dropping whatever the client
 * wrote earlier so the response starts at offset 0. */
static int FeedOnePacket(ChannelOpenHarness* harness, byte* pkt, word32 pktSz)
{
    harness->io.in    = pkt;
    harness->io.inSz  = pktSz;
    harness->io.inOff = 0;
    harness->io.outSz = 0;

    return DoReceive(harness->ssh);
}

static void FeedRequestSuccess(ChannelOpenHarness* harness)
{
    byte reply[64];
    word32 replySz;

    replySz = WrapPacket(MSGID_REQUEST_SUCCESS, NULL, 0, reply, sizeof(reply));
    AssertIntEQ(FeedOnePacket(harness, reply, replySz), WS_SUCCESS);
}

static void FeedRequestFailure(ChannelOpenHarness* harness)
{
    byte reply[64];
    word32 replySz;

    replySz = WrapPacket(MSGID_REQUEST_FAILURE, NULL, 0, reply, sizeof(reply));
    AssertIntEQ(FeedOnePacket(harness, reply, replySz), WS_SUCCESS);
}

static word32 BuildForwardedTcpipOpenId(const char* openAddr,
        word32 openPort, word32 peerChannelId, byte* out, word32 outSz)
{
    byte extra[128];
    word32 extraSz;

    extraSz = BuildDirectTcpipExtra(openAddr, openPort, "10.0.0.5", 4321,
            extra, sizeof(extra));

    return BuildChannelOpenPacket("forwarded-tcpip", peerChannelId, 0x4000,
            0x8000, extra, extraSz, out, outSz);
}

static word32 BuildForwardedTcpipOpen(const char* openAddr, word32 openPort,
        byte* out, word32 outSz)
{
    return BuildForwardedTcpipOpenId(openAddr, openPort, 9, out, outSz);
}

/* A refused open asserts the channel list is empty, so within one harness
 * every refusal has to be checked before the first accepted open. */
static void AssertForwardedOpenRefused(ChannelOpenHarness* harness,
        const char* openAddr, word32 openPort)
{
    byte in[192];
    word32 inSz;
    int ret;

    inSz = BuildForwardedTcpipOpen(openAddr, openPort, in, sizeof(in));

    ret = FeedOnePacket(harness, in, inSz);
    AssertChannelOpenFailResponse(harness, ret);
    AssertIntEQ(ParseChannelOpenFailReason(harness->io.out, harness->io.outSz),
            OPEN_ADMINISTRATIVELY_PROHIBITED);
}

static void AssertForwardedOpenAccepted(ChannelOpenHarness* harness,
        const char* openAddr, word32 openPort, word32 expectChannels)
{
    byte in[192];
    word32 inSz;
    int ret;

    /* Each live channel needs its own peer id. */
    inSz = BuildForwardedTcpipOpenId(openAddr, openPort,
            9 + harness->ssh->channelListSz, in, sizeof(in));

    ret = FeedOnePacket(harness, in, inSz);
    AssertIntEQ(ret, WS_SUCCESS);
    AssertTrue(harness->io.outSz > 0);
    AssertIntEQ(ParseMsgId(harness->io.out, harness->io.outSz),
            MSGID_CHANNEL_OPEN_CONF);
    AssertIntEQ(harness->ssh->channelListSz, expectChannels);
}

/* A client past userauth with the accepting fwdCb and no pending input. */
static void InitFwdRemoteHarness(ChannelOpenHarness* harness)
{
    InitChannelOpenHarnessClient(harness, NULL, 0);
    AssertIntEQ(wolfSSH_CTX_SetFwdCb(harness->ctx, AcceptFwdCb, NULL),
            WS_SUCCESS);
}

/* Set up a client that asked for one remote forward, then hand it a
 * forwarded-tcpip open naming openAddr:openPort. The request the setup sends
 * is dropped from the output so the open's response starts at offset 0. */
static void RunForwardedTcpipMatchModeTest(byte match, const char* bindAddr,
        word32 bindPort, const char* openAddr, word32 openPort,
        int expectAccept)
{
    ChannelOpenHarness harness;
    byte extra[128];
    byte in[192];
    word32 extraSz;
    word32 inSz;
    int ret;

    extraSz = BuildDirectTcpipExtra(openAddr, openPort, "10.0.0.5", 4321,
            extra, sizeof(extra));
    inSz = BuildChannelOpenPacket("forwarded-tcpip", 9, 0x4000, 0x8000,
            extra, extraSz, in, sizeof(in));

    InitChannelOpenHarnessClient(&harness, in, inSz);
    AssertIntEQ(wolfSSH_CTX_SetFwdCb(harness.ctx, AcceptFwdCb, NULL),
            WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetFwdRemoteMatch(harness.ssh, match), WS_SUCCESS);

    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, bindAddr, bindPort, 1),
            WS_SUCCESS);
    harness.io.outSz = 0;

    ret = DoReceive(harness.ssh);

    if (expectAccept) {
        AssertIntEQ(ret, WS_SUCCESS);
        AssertTrue(harness.io.outSz > 0);
        AssertIntEQ(ParseMsgId(harness.io.out, harness.io.outSz),
                MSGID_CHANNEL_OPEN_CONF);
        AssertIntEQ(harness.ssh->channelListSz, 1);
    }
    else {
        AssertChannelOpenFailResponse(&harness, ret);
        AssertIntEQ(ParseChannelOpenFailReason(harness.io.out,
                    harness.io.outSz), OPEN_ADMINISTRATIVELY_PROHIBITED);
    }

    FreeChannelOpenHarness(&harness);
}

static void RunForwardedTcpipMatchTest(const char* bindAddr, word32 bindPort,
        const char* openAddr, word32 openPort, int expectAccept)
{
    RunForwardedTcpipMatchModeTest(WOLFSSH_FWD_MATCH_STRICT, bindAddr,
            bindPort, openAddr, openPort, expectAccept);
}

static void TestForwardedTcpipRegisteredIsAccepted(void)
{
    /* The open names the forward the client registered, so it goes through. */
    RunForwardedTcpipMatchTest("127.0.0.1", 8080, "127.0.0.1", 8080, 1);
}

static void TestForwardedTcpipUnregisteredSendsOpenFail(void)
{
    /* RFC 4254 7.2: a forwarded-tcpip answers a forward the client asked for.
     * Neither of these was requested, so the peer invented them. */
    RunForwardedTcpipMatchTest("127.0.0.1", 8080, "10.0.0.1", 9999, 0);
    RunForwardedTcpipMatchTest("127.0.0.1", 8080, "127.0.0.1", 9999, 0);
    RunForwardedTcpipMatchTest("127.0.0.1", 8080, "10.0.0.1", 8080, 0);
}

static void TestForwardedTcpipWildcardBindMatchesAnyAddr(void)
{
    /* A wildcard bind doesn't pin down what the peer will echo back, so the
     * port alone decides the match. RFC 4254 7.1 names the empty string and
     * "::"; "*" and "0.0.0.0" are the common spellings. */
    RunForwardedTcpipMatchTest("0.0.0.0", 8080, "192.168.1.7", 8080, 1);
    RunForwardedTcpipMatchTest("0.0.0.0", 8080, "192.168.1.7", 9999, 0);

    RunForwardedTcpipMatchTest("", 8080, "192.168.1.7", 8080, 1);
    RunForwardedTcpipMatchTest("", 8080, "192.168.1.7", 9999, 0);

    RunForwardedTcpipMatchTest("*", 8080, "192.168.1.7", 8080, 1);
    RunForwardedTcpipMatchTest("*", 8080, "192.168.1.7", 9999, 0);

    RunForwardedTcpipMatchTest("::", 8080, "fe80::1", 8080, 1);
    RunForwardedTcpipMatchTest("::", 8080, "fe80::1", 9999, 0);

    /* The other spellings of the IPv6 any-address mean the same thing. */
    RunForwardedTcpipMatchTest("::0", 8080, "fe80::1", 8080, 1);
    RunForwardedTcpipMatchTest("0:0:0:0:0:0:0:0", 8080, "fe80::1", 8080, 1);
    RunForwardedTcpipMatchTest("::ffff:0.0.0.0", 8080, "192.168.1.7", 8080, 1);
}

/* Client role: a reused peer id is refused. */
static void TestForwardedTcpipReusedPeerIdRefused(void)
{
    ChannelOpenHarness harness;
    byte in[192];
    word32 inSz;

    InitFwdRemoteHarness(&harness);
    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 0),
            WS_SUCCESS);

    AssertForwardedOpenAccepted(&harness, "127.0.0.1", 8080, 1);
    inSz = BuildForwardedTcpipOpen("127.0.0.1", 8080, in, sizeof(in));
    AssertPeerChannelReuseRefused(&harness, in, inSz);

    FreeChannelOpenHarness(&harness);
}

static void TestForwardedTcpipCancelledSendsOpenFail(void)
{
    ChannelOpenHarness harness;
    byte extra[128];
    byte in[192];
    word32 extraSz;
    word32 inSz;
    int ret;

    extraSz = BuildDirectTcpipExtra("127.0.0.1", 8080, "10.0.0.5", 4321,
            extra, sizeof(extra));
    inSz = BuildChannelOpenPacket("forwarded-tcpip", 9, 0x4000, 0x8000,
            extra, extraSz, in, sizeof(in));

    InitChannelOpenHarnessClient(&harness, in, inSz);
    AssertIntEQ(wolfSSH_CTX_SetFwdCb(harness.ctx, AcceptFwdCb, NULL),
            WS_SUCCESS);

    /* Without want-reply there is nothing to wait for, so the cancel drops
     * the registration as it goes out. */
    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 0),
            WS_SUCCESS);
    AssertIntEQ(wolfSSH_FwdRemoteCancel(harness.ssh, "127.0.0.1", 8080, 0),
            WS_SUCCESS);
    harness.io.outSz = 0;

    ret = DoReceive(harness.ssh);
    AssertChannelOpenFailResponse(&harness, ret);

    FreeChannelOpenHarness(&harness);
}

static void TestForwardedTcpipPortZeroMatchesBoundPort(void)
{
    ChannelOpenHarness harness;
    byte extra[128];
    byte reply[64];
    byte in[192];
    word32 extraSz;
    word32 replySz;
    word32 inSz;
    int ret;

    replySz = BuildRequestSuccessPortPacket(REGRESS_FWD_ALLOC_PORT,
            reply, sizeof(reply));

    InitChannelOpenHarnessClient(&harness, reply, replySz);
    AssertIntEQ(wolfSSH_CTX_SetFwdCb(harness.ctx, AcceptFwdCb, NULL),
            WS_SUCCESS);

    /* Port 0 asks the peer to allocate. Until its reply names the port, the
     * registration has nothing to match on. */
    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 0, 1),
            WS_SUCCESS);
    harness.io.outSz = 0;

    ret = DoReceive(harness.ssh);
    AssertIntEQ(ret, WS_SUCCESS);

    /* An open on the port the peer reported now matches. */
    extraSz = BuildDirectTcpipExtra("127.0.0.1", REGRESS_FWD_ALLOC_PORT,
            "10.0.0.5", 4321, extra, sizeof(extra));
    inSz = BuildChannelOpenPacket("forwarded-tcpip", 9, 0x4000, 0x8000,
            extra, extraSz, in, sizeof(in));

    harness.io.in    = in;
    harness.io.inSz  = inSz;
    harness.io.inOff = 0;
    harness.io.outSz = 0;

    ret = DoReceive(harness.ssh);
    AssertIntEQ(ret, WS_SUCCESS);
    AssertTrue(harness.io.outSz > 0);
    AssertIntEQ(ParseMsgId(harness.io.out, harness.io.outSz),
            MSGID_CHANNEL_OPEN_CONF);
    AssertIntEQ(harness.ssh->channelListSz, 1);

    FreeChannelOpenHarness(&harness);
}

static void TestForwardedTcpipRefusedForwardSendsOpenFail(void)
{
    ChannelOpenHarness harness;
    byte extra[128];
    byte reply[64];
    byte in[192];
    word32 extraSz;
    word32 replySz;
    word32 inSz;
    int ret;

    replySz = WrapPacket(MSGID_REQUEST_FAILURE, NULL, 0, reply,
            sizeof(reply));

    InitChannelOpenHarnessClient(&harness, reply, replySz);
    AssertIntEQ(wolfSSH_CTX_SetFwdCb(harness.ctx, AcceptFwdCb, NULL),
            WS_SUCCESS);

    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);
    harness.io.outSz = 0;

    /* The peer refused the forward, so it bound no listener and nothing may
     * arrive for it. */
    ret = DoReceive(harness.ssh);
    AssertIntEQ(ret, WS_SUCCESS);

    extraSz = BuildDirectTcpipExtra("127.0.0.1", 8080, "10.0.0.5", 4321,
            extra, sizeof(extra));
    inSz = BuildChannelOpenPacket("forwarded-tcpip", 9, 0x4000, 0x8000,
            extra, extraSz, in, sizeof(in));

    harness.io.in    = in;
    harness.io.inSz  = inSz;
    harness.io.inOff = 0;
    harness.io.outSz = 0;

    ret = DoReceive(harness.ssh);
    AssertChannelOpenFailResponse(&harness, ret);

    FreeChannelOpenHarness(&harness);
}

/* A client that asked for no forwards has nothing an open could answer for, so
 * an empty list refuses every one of them. The fwdCb accepts throughout: it is
 * the library that refuses, not the application. */
static void TestForwardedTcpipNoForwardsRefusesOpen(void)
{
    ChannelOpenHarness harness;
    byte extra[128];
    byte in[192];
    word32 extraSz;
    word32 inSz;
    int ret;

    extraSz = BuildDirectTcpipExtra("10.0.0.1", 9999, "10.0.0.5", 4321,
            extra, sizeof(extra));
    inSz = BuildChannelOpenPacket("forwarded-tcpip", 9, 0x4000, 0x8000,
            extra, extraSz, in, sizeof(in));

    InitChannelOpenHarnessClient(&harness, in, inSz);
    AssertIntEQ(wolfSSH_CTX_SetFwdCb(harness.ctx, AcceptFwdCb, NULL),
            WS_SUCCESS);

    ret = DoReceive(harness.ssh);
    AssertChannelOpenFailResponse(&harness, ret);
    AssertIntEQ(ParseChannelOpenFailReason(harness.io.out, harness.io.outSz),
            OPEN_ADMINISTRATIVELY_PROHIBITED);

    FreeChannelOpenHarness(&harness);
}

/* The opt-out puts it back the way it was: an application keeping its own
 * bind list answers for what it accepts. */
static void TestForwardedTcpipMatchOffNoForwardsAccepts(void)
{
    ChannelOpenHarness harness;
    byte extra[128];
    byte in[192];
    word32 extraSz;
    word32 inSz;
    int ret;

    extraSz = BuildDirectTcpipExtra("10.0.0.1", 9999, "10.0.0.5", 4321,
            extra, sizeof(extra));
    inSz = BuildChannelOpenPacket("forwarded-tcpip", 9, 0x4000, 0x8000,
            extra, extraSz, in, sizeof(in));

    InitChannelOpenHarnessClient(&harness, in, inSz);
    AssertIntEQ(wolfSSH_CTX_SetFwdCb(harness.ctx, AcceptFwdCb, NULL),
            WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetFwdRemoteMatch(harness.ssh, WOLFSSH_FWD_MATCH_OFF),
            WS_SUCCESS);

    ret = DoReceive(harness.ssh);
    AssertIntEQ(ret, WS_SUCCESS);
    AssertTrue(harness.io.outSz > 0);
    AssertIntEQ(ParseMsgId(harness.io.out, harness.io.outSz),
            MSGID_CHANNEL_OPEN_CONF);
    AssertIntEQ(harness.ssh->channelListSz, 1);

    FreeChannelOpenHarness(&harness);
}

static void TestForwardedTcpipCancelConfirmedSendsOpenFail(void)
{
    ChannelOpenHarness harness;

    InitFwdRemoteHarness(&harness);

    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 0),
            WS_SUCCESS);
    /* With want-reply the registration stays until the peer confirms, since
     * until then its listener may still be feeding channels. */
    AssertIntEQ(wolfSSH_FwdRemoteCancel(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);

    FeedRequestSuccess(&harness);

    /* Confirmed, so the listener is down and nothing may arrive for it. */
    AssertForwardedOpenRefused(&harness, "127.0.0.1", 8080);

    FreeChannelOpenHarness(&harness);
}

/* Revoking is not the peer's decision to delay: the forward stops matching as
 * the cancel goes out, so a peer that never answers cannot hold a cancelled
 * forward open. */
static void TestForwardedTcpipCancelPendingStopsMatching(void)
{
    ChannelOpenHarness harness;

    InitFwdRemoteHarness(&harness);

    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);
    FeedRequestSuccess(&harness);

    AssertIntEQ(wolfSSH_FwdRemoteCancel(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);

    /* No reply yet, and none needed. */
    AssertForwardedOpenRefused(&harness, "127.0.0.1", 8080);
    AssertNotNull(harness.ssh->fwdRemoteList);

    FreeChannelOpenHarness(&harness);
}

/* The registration is held while the cancel is unanswered, so a refusal can
 * put the forward back. */
static void TestForwardedTcpipCancelRefusedRestoresMatching(void)
{
    ChannelOpenHarness harness;

    InitFwdRemoteHarness(&harness);

    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);
    FeedRequestSuccess(&harness);

    AssertIntEQ(wolfSSH_FwdRemoteCancel(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);
    AssertForwardedOpenRefused(&harness, "127.0.0.1", 8080);

    /* The peer kept its listener, so what it opens is asked for again. */
    FeedRequestFailure(&harness);
    AssertForwardedOpenAccepted(&harness, "127.0.0.1", 8080, 1);

    FreeChannelOpenHarness(&harness);
}

static void TestForwardedTcpipCancelRefusedKeepsForward(void)
{
    ChannelOpenHarness harness;

    InitFwdRemoteHarness(&harness);

    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 0),
            WS_SUCCESS);
    AssertIntEQ(wolfSSH_FwdRemoteCancel(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);

    FeedRequestFailure(&harness);

    /* The peer refused the cancel, so its listener is still up and the
     * channels it opens are still ones the client asked for. */
    AssertForwardedOpenAccepted(&harness, "127.0.0.1", 8080, 1);

    FreeChannelOpenHarness(&harness);
}

static void TestForwardedTcpipUnmatchedCancelKeepsForward(void)
{
    ChannelOpenHarness harness;

    InitFwdRemoteHarness(&harness);

    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 0),
            WS_SUCCESS);

    /* Neither names the registered forward, so both drop nothing. */
    AssertIntEQ(wolfSSH_FwdRemoteCancel(harness.ssh, "10.0.0.1", 9999, 0),
            WS_SUCCESS);
    AssertIntEQ(wolfSSH_FwdRemoteCancel(harness.ssh, "127.0.0.1", 9999, 0),
            WS_SUCCESS);
    AssertIntEQ(wolfSSH_FwdRemoteCancel(harness.ssh, "10.0.0.1", 8080, 0),
            WS_SUCCESS);

    AssertForwardedOpenAccepted(&harness, "127.0.0.1", 8080, 1);

    FreeChannelOpenHarness(&harness);
}

/* A cancel sent while the setup's reply is still outstanding leaves two
 * replies owed on one forward. They have to be answered in send order, or the
 * setup's reply gets read as the cancel's. */
static void TestForwardedTcpipCancelBeforeSetupReply(void)
{
    ChannelOpenHarness harness;

    InitFwdRemoteHarness(&harness);

    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);
    AssertIntEQ(wolfSSH_FwdRemoteCancel(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);

    /* The first reply answers the setup: the peer refused it and bound
     * nothing, so an open naming it is the peer's invention. */
    FeedRequestFailure(&harness);
    AssertForwardedOpenRefused(&harness, "127.0.0.1", 8080);

    /* The second answers the cancel. The forward it named is already gone,
     * so a confirmed cancel changes nothing. */
    FeedRequestSuccess(&harness);
    AssertForwardedOpenRefused(&harness, "127.0.0.1", 8080);

    FreeChannelOpenHarness(&harness);
}

/* The same overlap with both requests refused. The setup bound no listener,
 * so the cancel's refusal is only the peer saying it has none to drop, and
 * nothing is left to hold the registration open. */
static void TestForwardedTcpipSetupAndCancelBothRefusedDrops(void)
{
    ChannelOpenHarness harness;

    InitFwdRemoteHarness(&harness);

    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);
    AssertIntEQ(wolfSSH_FwdRemoteCancel(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);

    /* The setup is refused, but the queued cancel still names the forward, so
     * it is held for that answer. */
    FeedRequestFailure(&harness);
    AssertNotNull(harness.ssh->fwdRemoteList);

    /* The cancel is refused too. Nothing establishes the forward and nothing
     * is owed an answer on it, so it goes rather than sitting unmatchable
     * until the session ends. */
    FeedRequestFailure(&harness);
    AssertNull(harness.ssh->fwdRemoteList);

    AssertForwardedOpenRefused(&harness, "127.0.0.1", 8080);

    FreeChannelOpenHarness(&harness);
}

/* The same overlap, but with a second forward outstanding behind it. The
 * cancelled forward's reply must not be spent on the one still waiting. */
static void TestForwardedTcpipCancelBeforeSetupReplyKeepsOther(void)
{
    ChannelOpenHarness harness;

    InitFwdRemoteHarness(&harness);

    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);
    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 9090, 1),
            WS_SUCCESS);
    AssertIntEQ(wolfSSH_FwdRemoteCancel(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);

    /* Answers the first setup, which was refused. */
    FeedRequestFailure(&harness);
    AssertForwardedOpenRefused(&harness, "127.0.0.1", 8080);

    /* Answers the second setup, which the peer bound. */
    FeedRequestSuccess(&harness);
    AssertForwardedOpenAccepted(&harness, "127.0.0.1", 9090, 1);

    FreeChannelOpenHarness(&harness);
}

/* Asking for the same bind twice is one listener on the peer, so it is one
 * registration here and one cancel undoes it. */
static void TestForwardedTcpipDuplicateSetupIsOneForward(void)
{
    ChannelOpenHarness harness;

    InitFwdRemoteHarness(&harness);

    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 0),
            WS_SUCCESS);
    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 0),
            WS_SUCCESS);
    AssertIntEQ(wolfSSH_FwdRemoteCancel(harness.ssh, "127.0.0.1", 8080, 0),
            WS_SUCCESS);

    AssertForwardedOpenRefused(&harness, "127.0.0.1", 8080);

    FreeChannelOpenHarness(&harness);
}

/* A peer that already has the listener refuses the repeat bind. That refusal
 * answers only the second request, so the forward the first one established
 * has to survive it. */
static void TestForwardedTcpipDuplicateSetupRefusalKeepsForward(void)
{
    ChannelOpenHarness harness;

    InitFwdRemoteHarness(&harness);

    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);
    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);

    /* The peer bound the listener, then refused the duplicate. */
    FeedRequestSuccess(&harness);
    FeedRequestFailure(&harness);

    AssertForwardedOpenAccepted(&harness, "127.0.0.1", 8080, 1);

    FreeChannelOpenHarness(&harness);
}

/* The same pair answered the other way round: the first request is refused
 * while a second is still outstanding, so the forward waits on that one
 * instead of going on the first refusal. */
static void TestForwardedTcpipDuplicateSetupLaterSuccessBinds(void)
{
    ChannelOpenHarness harness;

    InitFwdRemoteHarness(&harness);

    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);
    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);

    FeedRequestFailure(&harness);
    FeedRequestSuccess(&harness);

    AssertForwardedOpenAccepted(&harness, "127.0.0.1", 8080, 1);

    FreeChannelOpenHarness(&harness);
}

/* Both requests refused leaves nothing bound, so the registration goes. */
static void TestForwardedTcpipDuplicateSetupBothRefusedDrops(void)
{
    ChannelOpenHarness harness;

    InitFwdRemoteHarness(&harness);

    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);
    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);

    FeedRequestFailure(&harness);
    FeedRequestFailure(&harness);

    AssertForwardedOpenRefused(&harness, "127.0.0.1", 8080);

    FreeChannelOpenHarness(&harness);
}

/* Asking for the bind again while its cancel is unanswered overrides that
 * cancel: however the peer answers it, only the new request's own reply says
 * whether the listener is up. */
static void TestForwardedTcpipSetupAfterPendingCancelKeepsForward(void)
{
    ChannelOpenHarness harness;

    InitFwdRemoteHarness(&harness);

    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);
    FeedRequestSuccess(&harness);

    AssertIntEQ(wolfSSH_FwdRemoteCancel(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);
    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);

    /* Answers the overridden cancel, which now decides nothing. */
    FeedRequestSuccess(&harness);
    /* Answers the second setup, which is what binds the listener. */
    FeedRequestSuccess(&harness);

    AssertForwardedOpenAccepted(&harness, "127.0.0.1", 8080, 1);

    FreeChannelOpenHarness(&harness);
}

/* The same overlap where the peer refuses the re-setup. The earlier
 * confirmation cannot stand in for it, so nothing is left registered. */
static void TestForwardedTcpipSetupAfterPendingCancelRefusedDrops(void)
{
    ChannelOpenHarness harness;

    InitFwdRemoteHarness(&harness);

    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);
    FeedRequestSuccess(&harness);

    AssertIntEQ(wolfSSH_FwdRemoteCancel(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);
    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);

    FeedRequestSuccess(&harness);
    FeedRequestFailure(&harness);

    AssertForwardedOpenRefused(&harness, "127.0.0.1", 8080);

    FreeChannelOpenHarness(&harness);
}

/* A refused cancel leaves its listener up, and a setup sent behind it names
 * that same listener rather than a second entry, so one later cancel revokes
 * the bind. */
static void TestForwardedTcpipRefusedCancelThenCancelDrops(void)
{
    ChannelOpenHarness harness;

    InitFwdRemoteHarness(&harness);

    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);
    FeedRequestSuccess(&harness);

    AssertIntEQ(wolfSSH_FwdRemoteCancel(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);
    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);

    /* The refusal answers a cancel the later setup already overrode, and the
     * success answers that setup. */
    FeedRequestFailure(&harness);
    FeedRequestSuccess(&harness);

    AssertIntEQ(wolfSSH_FwdRemoteCancel(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);
    FeedRequestSuccess(&harness);

    AssertForwardedOpenRefused(&harness, "127.0.0.1", 8080);

    FreeChannelOpenHarness(&harness);
}

/* Two cancels in flight on one bind. The first one's answer must not settle
 * the second's: a refusal there cannot bring the forward back while a cancel
 * the peer went on to confirm is still unanswered. */
static void TestForwardedTcpipOverlappingCancelsLastOneSettles(void)
{
    ChannelOpenHarness harness;

    InitFwdRemoteHarness(&harness);

    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);
    FeedRequestSuccess(&harness);

    AssertIntEQ(wolfSSH_FwdRemoteCancel(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);
    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);
    AssertIntEQ(wolfSSH_FwdRemoteCancel(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);

    /* The peer refused the first cancel, bound the setup, then honoured the
     * second cancel. Every answer is one a conforming peer can give. */
    FeedRequestFailure(&harness);
    FeedRequestSuccess(&harness);
    FeedRequestSuccess(&harness);

    /* The peer has no listener there, so nothing may arrive for it. */
    AssertTrue(harness.ssh->fwdRemoteList == NULL);
    AssertForwardedOpenRefused(&harness, "127.0.0.1", 8080);

    FreeChannelOpenHarness(&harness);
}

/* A cancel without want-reply is unconditional even with an earlier cancel
 * still unanswered: the registration goes as the request leaves. */
static void TestForwardedTcpipNoReplyCancelOverridesPending(void)
{
    ChannelOpenHarness harness;

    InitFwdRemoteHarness(&harness);

    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);
    FeedRequestSuccess(&harness);

    AssertIntEQ(wolfSSH_FwdRemoteCancel(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);
    AssertIntEQ(wolfSSH_FwdRemoteCancel(harness.ssh, "127.0.0.1", 8080, 0),
            WS_SUCCESS);

    AssertTrue(harness.ssh->fwdRemoteList == NULL);
    AssertForwardedOpenRefused(&harness, "127.0.0.1", 8080);

    /* The first cancel is still owed an answer, and it now names nothing. */
    FeedRequestFailure(&harness);
    AssertForwardedOpenRefused(&harness, "127.0.0.1", 8080);

    FreeChannelOpenHarness(&harness);
}

static int MemoryErrorHighwaterCb(byte side, void* ctx)
{
    WOLFSSH_UNUSED(side);
    WOLFSSH_UNUSED(ctx);

    /* What a rekey that cannot allocate its handshake state returns. */
    return WS_MEMORY_E;
}

static int SocketErrorHighwaterCb(byte side, void* ctx)
{
    WOLFSSH_UNUSED(side);
    WOLFSSH_UNUSED(ctx);

    /* What a rekey whose own KEXINIT send fails returns, which is also what a
     * send that lost the packet returns. */
    return WS_SOCKET_ERROR_E;
}

static void RunForwardedTcpipPostSendErrorTest(WS_CallbackHighwater cb,
        int expectRet)
{
    ChannelOpenHarness harness;

    InitFwdRemoteHarness(&harness);

    wolfSSH_SetHighwaterCb(harness.ctx, 1, cb);
    /* Cross the mark on the request's own send. */
    harness.ssh->highwaterMark = 1;
    harness.ssh->txCount = 1;

    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 0),
            expectRet);
    AssertNotNull(harness.ssh->fwdRemoteList);

    harness.io.outSz = 0;

    /* Matching has to be live, or an accepted open would only mean the check
     * never ran. Refusals first: an open failure asserts an empty list. */
    AssertForwardedOpenRefused(&harness, "10.0.0.1", 9999);
    AssertForwardedOpenAccepted(&harness, "127.0.0.1", 8080, 1);

    FreeChannelOpenHarness(&harness);
}

/* The highwater callback runs after the last byte of the request is on the
 * wire, so an error it returns arrives with the peer already holding the
 * request. The return code cannot tell that from a send that lost the packet,
 * so what reached the wire has to. */
static void TestForwardedTcpipPostSendErrorStillRegisters(void)
{
    RunForwardedTcpipPostSendErrorTest(MemoryErrorHighwaterCb, WS_MEMORY_E);
    RunForwardedTcpipPostSendErrorTest(SocketErrorHighwaterCb,
            WS_SOCKET_ERROR_E);
}

/* A send that never reached the peer leaves the session exactly as it was:
 * nothing registered, nothing owed, and matching still off. */
static void TestForwardedTcpipFailedSendRegistersNothing(void)
{
    ChannelOpenHarness harness;

    InitFwdRemoteHarness(&harness);

    /* No room left in the transport, so MemSend reports a general error. */
    harness.io.outSz = harness.io.outCap;

    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SOCKET_ERROR_E);

    AssertTrue(harness.ssh->fwdRemoteList == NULL);
    AssertTrue(harness.ssh->fwdReplyHead == NULL);
    AssertTrue(harness.ssh->fwdReplyTail == NULL);

    FreeChannelOpenHarness(&harness);
}

static word32 FwdRemoteCount(WOLFSSH* ssh)
{
    WOLFSSH_FWD_REMOTE* cur;
    word32 count = 0;

    for (cur = ssh->fwdRemoteList; cur != NULL; cur = cur->next)
        count++;

    return count;
}

static int SetupDuringSendHighwaterCb(byte side, void* ctx)
{
    WOLFSSH* ssh = (WOLFSSH*)ctx;

    WOLFSSH_UNUSED(side);

    /* Reentering the library from here is the established pattern: the default
     * callback starts a rekey. */
    if (ssh != NULL)
        wolfSSH_FwdRemoteSetup(ssh, "127.0.0.1", 8080, 0);

    return WS_SUCCESS;
}

/* A callback the send runs can register the very bind the request in flight is
 * registering. One listener on the peer is one registration here, whichever
 * call links it first. */
static void TestForwardedTcpipReentrantSetupDuringSend(void)
{
    ChannelOpenHarness harness;

    InitFwdRemoteHarness(&harness);

    wolfSSH_SetHighwaterCb(harness.ctx, 1, SetupDuringSendHighwaterCb);
    wolfSSH_SetHighwaterCtx(harness.ssh, harness.ssh);
    /* Cross the mark on the request's own send. */
    harness.ssh->highwaterMark = 1;
    harness.ssh->txCount = 1;

    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);

    AssertIntEQ(FwdRemoteCount(harness.ssh), 1);

    harness.io.outSz = 0;
    AssertForwardedOpenAccepted(&harness, "127.0.0.1", 8080, 1);

    FreeChannelOpenHarness(&harness);
}

static int GlobalRequestDuringSendHighwaterCb(byte side, void* ctx)
{
    WOLFSSH* ssh = (WOLFSSH*)ctx;
    const byte req[] = "keepalive@openssh.com";

    WOLFSSH_UNUSED(side);

    /* This goes out behind the request being sent, so it has to be answered
     * behind it too. */
    if (ssh != NULL)
        wolfSSH_global_request(ssh, req, (word32)sizeof(req) - 1, 1);

    return WS_SUCCESS;
}

/* A want-reply request a callback sends from inside another request's send
 * leaves the wire in one order and the queue in another, unless the place in
 * the queue is claimed before the send rather than after it. */
static void TestForwardedTcpipReentrantRequestKeepsSendOrder(void)
{
    ChannelOpenHarness harness;

    InitFwdRemoteHarness(&harness);

    wolfSSH_SetHighwaterCb(harness.ctx, 1,
            GlobalRequestDuringSendHighwaterCb);
    wolfSSH_SetHighwaterCtx(harness.ssh, harness.ssh);
    /* Cross the mark on the forward request's own send. */
    harness.ssh->highwaterMark = 1;
    harness.ssh->txCount = 1;

    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);

    harness.io.outSz = 0;

    /* The forward went out first, so the first reply is its own: refused. */
    FeedRequestFailure(&harness);
    AssertForwardedOpenRefused(&harness, "127.0.0.1", 8080);

    /* The second answers the callback's request and touches no forward. */
    FeedRequestSuccess(&harness);
    AssertForwardedOpenRefused(&harness, "127.0.0.1", 8080);

    FreeChannelOpenHarness(&harness);
}

/* What the callback feeds back during the send, and whether it then sends a
 * request of its own. */
static byte replyDuringSendMsgId = MSGID_REQUEST_SUCCESS;
static const byte* replyDuringSendData;
static word32 replyDuringSendDataSz;
static int replyDuringSendRequests;

static int ReplyDuringSendHighwaterCb(byte side, void* ctx)
{
    ChannelOpenHarness* harness = (ChannelOpenHarness*)ctx;
    const byte req[] = "keepalive@openssh.com";
    byte reply[64];
    word32 replySz;

    WOLFSSH_UNUSED(side);

    if (harness != NULL) {
        /* The request is on the wire and its slot committed before this runs,
         * so a peer answering it at once answers a settled slot. The window
         * where the sender still owns it is the IO send callback's, covered
         * by the FromSend tests below. */
        replySz = WrapPacket(replyDuringSendMsgId, replyDuringSendData,
                replyDuringSendDataSz, reply, sizeof(reply));
        FeedOnePacket(harness, reply, replySz);

        /* A request sent after that answer takes a slot of its own, which the
         * allocator is free to place where the answered one was. */
        if (replyDuringSendRequests) {
            wolfSSH_global_request(harness->ssh, req,
                    (word32)sizeof(req) - 1, 1);
        }
    }

    return WS_SUCCESS;
}

static void InitReplyDuringSendHarness(ChannelOpenHarness* harness, byte msgId,
        const byte* data, word32 dataSz, int alsoRequests)
{
    replyDuringSendMsgId = msgId;
    replyDuringSendData = data;
    replyDuringSendDataSz = dataSz;
    replyDuringSendRequests = alsoRequests;

    InitFwdRemoteHarness(harness);

    wolfSSH_SetHighwaterCb(harness->ctx, 1, ReplyDuringSendHighwaterCb);
    wolfSSH_SetHighwaterCtx(harness->ssh, harness);
    /* Cross the mark on the request's own send. */
    harness->ssh->highwaterMark = 1;
    harness->ssh->txCount = 1;
}

/* A refusal from the post-send callback says the peer bound nothing. The
 * forward is registered by then, so the verdict has to unwind it rather than
 * be dropped, which would leave a refused forward matching. */
static void TestForwardedTcpipRefusalDuringSendDropsForward(void)
{
    ChannelOpenHarness harness;

    InitReplyDuringSendHarness(&harness, MSGID_REQUEST_FAILURE, NULL, 0, 0);

    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);

    AssertIntEQ(FwdRemoteCount(harness.ssh), 0);
    AssertTrue(harness.ssh->fwdReplyHead == NULL);
    AssertTrue(harness.ssh->fwdReplyTail == NULL);

    harness.io.outSz = 0;
    AssertForwardedOpenRefused(&harness, "127.0.0.1", 8080);

    FreeChannelOpenHarness(&harness);
}

/* A port-0 request answered from the post-send callback: the port the answer
 * named has to reach the registration, or it stays unmatchable for the life of
 * the session with nothing left to resolve it. */
static void TestForwardedTcpipPortZeroReplyDuringSendBinds(void)
{
    ChannelOpenHarness harness;
    byte port[UINT32_SZ];
    word32 portSz;

    portSz = AppendUint32(port, sizeof(port), 0, REGRESS_FWD_ALLOC_PORT);
    InitReplyDuringSendHarness(&harness, MSGID_REQUEST_SUCCESS, port, portSz,
            0);

    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 0, 1),
            WS_SUCCESS);

    AssertIntEQ(FwdRemoteCount(harness.ssh), 1);
    AssertIntEQ(harness.ssh->fwdRemoteList->portPending, 0);
    AssertIntEQ(harness.ssh->fwdRemoteList->bindPort, REGRESS_FWD_ALLOC_PORT);

    harness.io.outSz = 0;
    AssertForwardedOpenAccepted(&harness, "127.0.0.1", REGRESS_FWD_ALLOC_PORT,
            1);

    FreeChannelOpenHarness(&harness);
}

/* The answer frees a slot, and the request the callback sends next may be
 * handed the same address. A send that identified its own slot by address
 * alone would apply that request's answer to this forward. */
static void TestForwardedTcpipRequestAfterReplyDuringSend(void)
{
    ChannelOpenHarness harness;

    InitReplyDuringSendHarness(&harness, MSGID_REQUEST_SUCCESS, NULL, 0, 1);

    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);

    /* The peer bound the forward, and the keepalive is the one thing still
     * owed an answer. */
    AssertIntEQ(FwdRemoteCount(harness.ssh), 1);
    AssertNotNull(harness.ssh->fwdReplyHead);
    AssertTrue(harness.ssh->fwdReplyHead->entry == NULL);
    AssertTrue(harness.ssh->fwdReplyHead->next == NULL);

    /* So the keepalive being refused says nothing about the forward. */
    harness.io.outSz = 0;
    FeedRequestFailure(&harness);
    AssertIntEQ(FwdRemoteCount(harness.ssh), 1);

    harness.io.outSz = 0;
    AssertForwardedOpenAccepted(&harness, "127.0.0.1", 8080, 1);

    FreeChannelOpenHarness(&harness);
}

/* The answer pops the slot and frees it. The commit that follows the send has
 * to find the queue empty rather than write through a slot that is gone. */
static void TestForwardedTcpipReplyDuringSendTakesSlot(void)
{
    ChannelOpenHarness harness;

    InitReplyDuringSendHarness(&harness, MSGID_REQUEST_SUCCESS, NULL, 0, 0);

    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);

    /* The answer settled the forward and took its slot with it, so the queue
     * owes nothing further. */
    AssertTrue(harness.ssh->fwdReplyHead == NULL);
    AssertTrue(harness.ssh->fwdReplyTail == NULL);

    /* The peer bound the listener, so the forward stands confirmed. */
    AssertIntEQ(FwdRemoteCount(harness.ssh), 1);
    AssertIntEQ(harness.ssh->fwdRemoteList->confirmed, 1);

    harness.io.outSz = 0;
    AssertForwardedOpenRefused(&harness, "10.0.0.1", 9999);
    AssertForwardedOpenAccepted(&harness, "127.0.0.1", 8080, 1);

    FreeChannelOpenHarness(&harness);
}

/* The highwater callback runs after the request has committed, so the answers
 * it pumps in find a settled slot. The IO send callback is the one place a
 * peer's answer can still land while the sender owns its slot, and no
 * ordering closes that window: the callback reenters from inside the flush.
 * These drive the reply from there. */
typedef struct {
    ChannelOpenHarness* harness;
    byte msgId;
    const byte* data;
    word32 dataSz;
    word32 chunkSz;   /* short-write size, 0 to write the whole buffer */
    byte failNext;    /* fail the send that follows the answer */
    int calls;
} FwdReplyFromSend;

static FwdReplyFromSend fwdReplyFromSend;

static int FwdReplyFromSendCb(WOLFSSH* ssh, void* buf, word32 sz, void* ctx)
{
    FwdReplyFromSend* state = &fwdReplyFromSend;
    byte reply[64];
    word32 replySz;
    int ret;

    state->calls++;

    /* The answer is in, so the rest of the request never makes it out. */
    if (state->calls > 1 && state->failNext)
        return WS_CBIO_ERR_GENERAL;

    if (state->chunkSz != 0 && sz > state->chunkSz)
        sz = state->chunkSz;

    ret = MemSend(ssh, buf, sz, ctx);

    /* Enough of the request is on the wire for the peer to answer it, and the
     * send it answers has yet to commit. */
    if (state->calls == 1 && ret > 0 && state->harness != NULL) {
        replySz = WrapPacket(state->msgId, state->data, state->dataSz, reply,
                sizeof(reply));
        FeedOnePacket(state->harness, reply, replySz);
    }

    return ret;
}

/* Arm the callback on a harness in use, for a test that has to get the session
 * somewhere before the answer lands. */
static void ArmReplyFromSend(ChannelOpenHarness* harness, byte msgId,
        const byte* data, word32 dataSz)
{
    wolfSSH_SetIOSend(harness->ctx, FwdReplyFromSendCb);

    WMEMSET(&fwdReplyFromSend, 0, sizeof(fwdReplyFromSend));
    fwdReplyFromSend.harness = harness;
    fwdReplyFromSend.msgId = msgId;
    fwdReplyFromSend.data = data;
    fwdReplyFromSend.dataSz = dataSz;
}

static void InitReplyFromSendHarness(ChannelOpenHarness* harness, byte msgId,
        const byte* data, word32 dataSz)
{
    InitFwdRemoteHarness(harness);
    ArmReplyFromSend(harness, msgId, data, dataSz);
}

/* The answer arrives with the slot still uncommitted, so its verdict parks
 * there for the commit to apply. The forward stands confirmed all the same. */
static void TestForwardedTcpipReplyFromSendCommits(void)
{
    ChannelOpenHarness harness;

    InitReplyFromSendHarness(&harness, MSGID_REQUEST_SUCCESS, NULL, 0);

    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);

    /* The parked verdict was applied and the slot freed with it. */
    AssertTrue(harness.ssh->fwdReplyHead == NULL);
    AssertTrue(harness.ssh->fwdReplyTail == NULL);
    AssertIntEQ(harness.ssh->fwdReplyCount, 0);

    AssertIntEQ(FwdRemoteCount(harness.ssh), 1);
    AssertIntEQ(harness.ssh->fwdRemoteList->confirmed, 1);

    harness.io.outSz = 0;
    AssertForwardedOpenRefused(&harness, "10.0.0.1", 9999);
    AssertForwardedOpenAccepted(&harness, "127.0.0.1", 8080, 1);

    FreeChannelOpenHarness(&harness);
}

/* A refusal parked the same way. The forward it names is registered by the
 * commit and unwound by the verdict the commit then applies, so nothing is
 * left matching a listener the peer never bound. */
static void TestForwardedTcpipRefusalFromSendDropsForward(void)
{
    ChannelOpenHarness harness;

    InitReplyFromSendHarness(&harness, MSGID_REQUEST_FAILURE, NULL, 0);

    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);

    AssertIntEQ(FwdRemoteCount(harness.ssh), 0);
    AssertTrue(harness.ssh->fwdReplyHead == NULL);

    /* Matching is on from the first registration, so the open is refused. */
    harness.io.outSz = 0;
    AssertForwardedOpenRefused(&harness, "127.0.0.1", 8080);

    FreeChannelOpenHarness(&harness);
}

/* A port-0 request answered in that window. The port the answer named has to
 * survive being parked, or the registration stays unmatchable for the life of
 * the session with nothing left to resolve it. */
static void TestForwardedTcpipPortZeroReplyFromSendBinds(void)
{
    ChannelOpenHarness harness;
    byte port[UINT32_SZ];
    word32 portSz;

    portSz = AppendUint32(port, sizeof(port), 0, REGRESS_FWD_ALLOC_PORT);
    InitReplyFromSendHarness(&harness, MSGID_REQUEST_SUCCESS, port, portSz);

    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 0, 1),
            WS_SUCCESS);

    AssertIntEQ(FwdRemoteCount(harness.ssh), 1);
    AssertIntEQ(harness.ssh->fwdRemoteList->portPending, 0);
    AssertIntEQ(harness.ssh->fwdRemoteList->bindPort, REGRESS_FWD_ALLOC_PORT);

    harness.io.outSz = 0;
    AssertForwardedOpenAccepted(&harness, "127.0.0.1", REGRESS_FWD_ALLOC_PORT,
            1);

    FreeChannelOpenHarness(&harness);
}

/* A port-0 forward the peer resolves to the port a setup in flight is asking
 * for. The fold at settle scans the session's list, which that setup hasn't
 * joined yet, so its commit is the one place the two can be folded. Without
 * that, one bind takes two registrations and a cancel drops only the first. */
static void TestForwardedTcpipCommitFoldsSettledDuplicate(void)
{
    ChannelOpenHarness harness;
    byte port[UINT32_SZ];
    word32 portSz;

    InitFwdRemoteHarness(&harness);

    /* A port-0 setup, still owed the port the peer bound. */
    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 0, 1),
            WS_SUCCESS);
    AssertIntEQ(FwdRemoteCount(harness.ssh), 1);

    /* The next setup's send pumps in that answer, naming the port it is
     * itself registering. */
    portSz = AppendUint32(port, sizeof(port), 0, 8080);
    ArmReplyFromSend(&harness, MSGID_REQUEST_SUCCESS, port, portSz);

    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);
    AssertIntEQ(FwdRemoteCount(harness.ssh), 1);
    AssertIntEQ(harness.ssh->fwdRemoteList->bindPort, 8080);

    /* One registration, so one cancel revokes the bind. */
    AssertIntEQ(wolfSSH_FwdRemoteCancel(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);
    harness.io.outSz = 0;
    AssertForwardedOpenRefused(&harness, "127.0.0.1", 8080);

    FreeChannelOpenHarness(&harness);
}

/* The mirror of that: an answer the cancel's send pumps in folds the very
 * registration the cancel resolved to on the way in, and the unlink has to
 * hand the cancel over rather than void it. Otherwise the cancel commits
 * naming nothing and the registration standing at the bind is never
 * revoked. */
static void TestForwardedTcpipSettleFoldRebindsSendingCancel(void)
{
    ChannelOpenHarness harness;
    byte port[UINT32_SZ];
    word32 portSz;

    InitFwdRemoteHarness(&harness);

    /* A port-0 setup, still owed the port the peer bound. */
    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 0, 1),
            WS_SUCCESS);
    AssertIntEQ(FwdRemoteCount(harness.ssh), 1);

    /* An explicit-port registration for the cancel to resolve to. */
    harness.io.outSz = 0;
    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 0),
            WS_SUCCESS);
    AssertIntEQ(FwdRemoteCount(harness.ssh), 2);

    /* The cancel's send pumps in the port-0 answer, naming the port the
     * cancel is revoking, which folds the entry the cancel resolved to. */
    portSz = AppendUint32(port, sizeof(port), 0, 8080);
    ArmReplyFromSend(&harness, MSGID_REQUEST_SUCCESS, port, portSz);

    harness.io.outSz = 0;
    AssertIntEQ(wolfSSH_FwdRemoteCancel(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);

    /* One registration, and the cancel names it. */
    AssertIntEQ(FwdRemoteCount(harness.ssh), 1);
    AssertIntEQ(harness.ssh->fwdRemoteList->bindPort, 8080);
    AssertNotNull(harness.ssh->fwdReplyHead);
    AssertIntEQ(harness.ssh->fwdReplyHead->isCancel, 1);
    AssertTrue(harness.ssh->fwdReplyHead->entry == harness.ssh->fwdRemoteList);

    /* A cancel stops matching as it goes out. */
    harness.io.outSz = 0;
    AssertForwardedOpenRefused(&harness, "127.0.0.1", 8080);

    /* The peer took the listener down, and nothing is left at the bind. */
    harness.io.outSz = 0;
    FeedRequestSuccess(&harness);
    AssertIntEQ(FwdRemoteCount(harness.ssh), 0);
    AssertTrue(harness.ssh->fwdReplyHead == NULL);

    FreeChannelOpenHarness(&harness);
}


/* The peer answered what it had seen of the request, then the rest of the
 * send failed. The request never reached the peer whole, so the parked
 * verdict settles nothing and goes back with the slot. */
static void TestForwardedTcpipFailedSendDiscardsAnsweredSlot(void)
{
    ChannelOpenHarness harness;

    InitReplyFromSendHarness(&harness, MSGID_REQUEST_SUCCESS, NULL, 0);
    /* Short-write the request so a second send is owed, and lose that one. */
    fwdReplyFromSend.chunkSz = 8;
    fwdReplyFromSend.failNext = 1;

    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SOCKET_ERROR_E);

    /* The session is as it was: nothing registered, nothing owed. */
    AssertTrue(harness.ssh->fwdRemoteList == NULL);
    AssertTrue(harness.ssh->fwdReplyHead == NULL);
    AssertTrue(harness.ssh->fwdReplyTail == NULL);
    AssertIntEQ(harness.ssh->fwdReplyCount, 0);

    FreeChannelOpenHarness(&harness);
}

/* An answer settling an earlier request has to see the one still in its send
 * window, which names its forward by the bind it will register rather than by
 * the entry. Here a setup is refused while the cancel that follows it is on
 * its way out: the cancel is still owed an answer, so the forward it names
 * stays put for that answer to settle. */
static void TestForwardedTcpipRefusalFromSendSeesSendingCancel(void)
{
    ChannelOpenHarness harness;

    InitReplyFromSendHarness(&harness, MSGID_REQUEST_FAILURE, NULL, 0);
    /* The setup goes out on the plain transport; the cancel's send is the one
     * that answers it. */
    fwdReplyFromSend.harness = NULL;

    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);
    AssertIntEQ(FwdRemoteCount(harness.ssh), 1);
    AssertIntEQ(harness.ssh->fwdRemoteList->confirmed, 0);

    fwdReplyFromSend.harness = &harness;
    fwdReplyFromSend.calls = 0;
    harness.io.outSz = 0;

    AssertIntEQ(wolfSSH_FwdRemoteCancel(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);

    /* The setup's refusal found the cancel mid-send naming the same bind, so
     * it left the forward for that cancel to answer for. */
    AssertIntEQ(FwdRemoteCount(harness.ssh), 1);
    AssertNotNull(harness.ssh->fwdReplyHead);
    AssertIntEQ(harness.ssh->fwdReplyHead->isCancel, 1);
    AssertTrue(harness.ssh->fwdReplyHead->entry == harness.ssh->fwdRemoteList);

    /* A cancel stops matching as it goes out, before the peer answers. */
    harness.io.outSz = 0;
    AssertForwardedOpenRefused(&harness, "127.0.0.1", 8080);

    /* The peer took the listener down, and nothing is left to hold the
     * registration. */
    harness.io.outSz = 0;
    FeedRequestSuccess(&harness);
    AssertIntEQ(FwdRemoteCount(harness.ssh), 0);
    AssertTrue(harness.ssh->fwdReplyHead == NULL);

    FreeChannelOpenHarness(&harness);
}

static int CancelAnsweredDuringSendHighwaterCb(byte side, void* ctx)
{
    ChannelOpenHarness* harness = (ChannelOpenHarness*)ctx;
    byte reply[64];
    word32 replySz;

    WOLFSSH_UNUSED(side);

    /* Answers the cancel queued ahead of the setup now going out. */
    if (harness != NULL) {
        replySz = WrapPacket(MSGID_REQUEST_SUCCESS, NULL, 0, reply,
                sizeof(reply));
        FeedOnePacket(harness, reply, replySz);
    }

    return WS_SUCCESS;
}

/* The peer confirming a cancel while a fresh setup for the same bind is still
 * in its send window. That setup's slot does not name the forward until it
 * commits, so a scan that only reads committed slots finds nothing standing
 * for the forward and unlinks it -- leaving a request on the wire the peer
 * will bind and no registration for its opens to match. */
static void TestForwardedTcpipCancelAnsweredDuringResetupKeepsForward(void)
{
    ChannelOpenHarness harness;

    InitFwdRemoteHarness(&harness);

    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);
    harness.io.outSz = 0;
    FeedRequestSuccess(&harness);
    AssertIntEQ(FwdRemoteCount(harness.ssh), 1);
    AssertIntEQ(harness.ssh->fwdRemoteList->confirmed, 1);

    /* The registration is held until the peer answers the cancel. */
    AssertIntEQ(wolfSSH_FwdRemoteCancel(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);
    AssertIntEQ(FwdRemoteCount(harness.ssh), 1);

    /* Cross the mark on the re-setup's own send. */
    wolfSSH_SetHighwaterCb(harness.ctx, 1,
            CancelAnsweredDuringSendHighwaterCb);
    wolfSSH_SetHighwaterCtx(harness.ssh, &harness);
    harness.ssh->highwaterMark = 1;
    harness.ssh->highwaterFlag = 0;
    harness.ssh->txCount = 1;
    harness.io.outSz = 0;

    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);

    /* The cancel took the listener down and the setup asked for it back, so
     * the registration stands and waits on that answer instead of going. */
    AssertIntEQ(FwdRemoteCount(harness.ssh), 1);
    AssertIntEQ(harness.ssh->fwdRemoteList->confirmed, 0);
    AssertNotNull(harness.ssh->fwdReplyHead);
    AssertTrue(harness.ssh->fwdReplyHead->entry == harness.ssh->fwdRemoteList);
    AssertIntEQ(harness.ssh->fwdReplyHead->uncommitted, 0);
    AssertTrue(harness.ssh->fwdReplyHead->next == NULL);

    harness.io.outSz = 0;
    FeedRequestSuccess(&harness);
    AssertIntEQ(FwdRemoteCount(harness.ssh), 1);
    AssertIntEQ(harness.ssh->fwdRemoteList->confirmed, 1);

    harness.io.outSz = 0;
    AssertForwardedOpenAccepted(&harness, "127.0.0.1", 8080, 1);

    FreeChannelOpenHarness(&harness);
}

/* A peer that canonicalises the bind it echoes back has every open refused
 * under the default, so the port it was asked for can be made the whole
 * test. */
static int CancelFirstSetupHighwaterCb(byte side, void* ctx)
{
    WOLFSSH* ssh = (WOLFSSH*)ctx;

    WOLFSSH_UNUSED(side);

    if (ssh != NULL)
        wolfSSH_FwdRemoteCancel(ssh, "127.0.0.1", 8080, 0);

    return WS_SUCCESS;
}

/* The callback cancels the very forward the request in flight is establishing,
 * and with no earlier registration to find it has nothing to work from but
 * what this request left. The cancel went out behind the setup, so the peer
 * holds no listener and neither may this side. */
static void TestForwardedTcpipReentrantCancelOfFirstSetup(void)
{
    ChannelOpenHarness harness;

    InitFwdRemoteHarness(&harness);

    wolfSSH_SetHighwaterCb(harness.ctx, 1, CancelFirstSetupHighwaterCb);
    wolfSSH_SetHighwaterCtx(harness.ssh, harness.ssh);
    /* Cross the mark on the request's own send. */
    harness.ssh->highwaterMark = 1;
    harness.ssh->txCount = 1;

    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 0),
            WS_SUCCESS);

    AssertIntEQ(FwdRemoteCount(harness.ssh), 0);

    harness.io.outSz = 0;
    AssertForwardedOpenRefused(&harness, "127.0.0.1", 8080);

    FreeChannelOpenHarness(&harness);
}

static int SetupDuringCancelHighwaterCb(byte side, void* ctx)
{
    WOLFSSH* ssh = (WOLFSSH*)ctx;

    WOLFSSH_UNUSED(side);

    if (ssh != NULL)
        wolfSSH_FwdRemoteSetup(ssh, "127.0.0.1", 8080, 0);

    return WS_SUCCESS;
}

/* The same window the other way around: the callback re-establishes the
 * forward the cancel in flight is taking down. The setup went out behind the
 * cancel, so the peer binds a listener and this side keeps matching for it. */
static void TestForwardedTcpipReentrantSetupDuringCancel(void)
{
    ChannelOpenHarness harness;

    InitFwdRemoteHarness(&harness);

    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 0),
            WS_SUCCESS);

    wolfSSH_SetHighwaterCb(harness.ctx, 1, SetupDuringCancelHighwaterCb);
    wolfSSH_SetHighwaterCtx(harness.ssh, harness.ssh);
    harness.ssh->highwaterMark = 1;
    harness.ssh->txCount = 1;

    AssertIntEQ(wolfSSH_FwdRemoteCancel(harness.ssh, "127.0.0.1", 8080, 0),
            WS_SUCCESS);

    AssertIntEQ(FwdRemoteCount(harness.ssh), 1);

    harness.io.outSz = 0;
    AssertForwardedOpenRefused(&harness, "10.0.0.1", 9999);
    AssertForwardedOpenAccepted(&harness, "127.0.0.1", 8080, 1);

    FreeChannelOpenHarness(&harness);
}

static int InboundOpenDuringSendHighwaterCb(byte side, void* ctx)
{
    ChannelOpenHarness* harness = (ChannelOpenHarness*)ctx;

    WOLFSSH_UNUSED(side);

    /* The request is on the wire, so matching has to be live already. */
    AssertForwardedOpenRefused(harness, "10.0.0.1", 9999);

    return WS_SUCCESS;
}

/* A callback that pumps the session sees the forwards the request in flight
 * established, not the ones it found on the way in. */
static void TestForwardedTcpipInboundOpenDuringSend(void)
{
    ChannelOpenHarness harness;

    InitFwdRemoteHarness(&harness);

    wolfSSH_SetHighwaterCb(harness.ctx, 1, InboundOpenDuringSendHighwaterCb);
    wolfSSH_SetHighwaterCtx(harness.ssh, &harness);
    harness.ssh->highwaterMark = 1;
    harness.ssh->txCount = 1;

    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 0),
            WS_SUCCESS);

    harness.io.outSz = 0;
    AssertForwardedOpenAccepted(&harness, "127.0.0.1", 8080, 1);

    FreeChannelOpenHarness(&harness);
}

/* The highwater callback runs after the request has committed, so whatever it
 * does lands on settled state. The IO send callback is the one place a
 * forwarding call runs with the request that ran it still framed and
 * uncommitted: the peer has the bytes, and this side has yet to write anything
 * down. The tests below drive one from there.
 *
 * Sending from inside a send flushes the buffer the outer send is partway
 * through, so these report a would-block rather than count the same bytes out
 * twice. The outer request still reached the peer, which is what
 * SendPacketDelivered() reports and what these turn on. */
enum {
    FWD_REENTER_CANCEL = 1,   /* cancel addr:port from the send */
    FWD_REENTER_SETUP,        /* register addr:port from the send */
    FWD_REENTER_OPEN,         /* feed a forwarded-tcpip for addr:port */
    FWD_REENTER_CANCEL_OPEN,  /* cancel addr:port asking for a reply, then
                               * feed a forwarded-tcpip for it */
    FWD_REENTER_FAIL_OPEN     /* answer the request with a REQUEST_FAILURE,
                               * then feed a forwarded-tcpip for it */
};

typedef struct {
    ChannelOpenHarness* harness;
    const char* addr;
    word32 port;
    int action;
    int calls;
    int ret;      /* what the reentrant call returned */
    int openMsgId;      /* how an open fed from the send was answered */
    word32 openChannels;/* channels the session held right after it */
} FwdReentrantFromSend;

static FwdReentrantFromSend fwdReentrantFromSend;

static int FwdReentrantFromSendCb(WOLFSSH* ssh, void* buf, word32 sz, void* ctx)
{
    FwdReentrantFromSend* state = &fwdReentrantFromSend;
    byte in[192];
    word32 inSz;

    state->calls++;

    /* The reentrant call's own sends, this one's bytes among them. */
    if (state->calls > 1)
        return MemSend(ssh, buf, sz, ctx);

    switch (state->action) {
        case FWD_REENTER_CANCEL:
            state->ret = wolfSSH_FwdRemoteCancel(ssh, state->addr, state->port,
                    0);
            break;

        case FWD_REENTER_SETUP:
            state->ret = wolfSSH_FwdRemoteSetup(ssh, state->addr, state->port,
                    0);
            break;

        case FWD_REENTER_OPEN:
            inSz = BuildForwardedTcpipOpen(state->addr, state->port, in,
                    sizeof(in));
            state->ret = FeedOnePacket(state->harness, in, inSz);
            break;

        case FWD_REENTER_FAIL_OPEN:
            FeedRequestFailure(state->harness);
            inSz = BuildForwardedTcpipOpen(state->addr, state->port, in,
                    sizeof(in));
            state->ret = FeedOnePacket(state->harness, in, inSz);
            state->openChannels = state->harness->ssh->channelListSz;
            break;

        case FWD_REENTER_CANCEL_OPEN:
            state->ret = wolfSSH_FwdRemoteCancel(ssh, state->addr,
                    state->port, 1);
            inSz = BuildForwardedTcpipOpen(state->addr, state->port, in,
                    sizeof(in));
            (void)FeedOnePacket(state->harness, in, inSz);
            state->openMsgId = ParseMsgId(state->harness->io.out,
                    state->harness->io.outSz);
            state->openChannels = state->harness->ssh->channelListSz;
            break;
    }

    return WS_CBIO_ERR_WANT_WRITE;
}

static void ArmFwdReentrantFromSend(ChannelOpenHarness* harness, int action,
        const char* addr, word32 port)
{
    wolfSSH_SetIOSend(harness->ctx, FwdReentrantFromSendCb);

    WMEMSET(&fwdReentrantFromSend, 0, sizeof(fwdReentrantFromSend));
    fwdReentrantFromSend.harness = harness;
    fwdReentrantFromSend.action = action;
    fwdReentrantFromSend.addr = addr;
    fwdReentrantFromSend.port = port;
}

/* A cancel sent from inside a first setup's send names a forward that exists
 * only on the request in flight. It went out behind that setup, so the peer
 * holds no listener and neither may this side -- and the setup's commit must
 * not put back what the cancel took. */
static void TestForwardedTcpipCancelFromSendDropsForward(void)
{
    ChannelOpenHarness harness;

    InitFwdRemoteHarness(&harness);
    ArmFwdReentrantFromSend(&harness, FWD_REENTER_CANCEL, "127.0.0.1", 8080);

    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 1),
            WS_WANT_WRITE);
    AssertIntEQ(fwdReentrantFromSend.ret, WS_SUCCESS);

    /* Both requests reached the peer, the cancel second. */
    AssertIntEQ(FwdRemoteCount(harness.ssh), 0);

    /* The setup asked for a reply and the peer owes one, so the slot stays
     * queued. It answers for no forward now. */
    AssertIntEQ(harness.ssh->fwdReplyCount, 1);

    harness.io.outSz = 0;
    FeedRequestSuccess(&harness);
    AssertIntEQ(harness.ssh->fwdReplyCount, 0);
    AssertIntEQ(FwdRemoteCount(harness.ssh), 0);

    harness.io.outSz = 0;
    AssertForwardedOpenRefused(&harness, "127.0.0.1", 8080);

    FreeChannelOpenHarness(&harness);
}

/* The same window the other way: a setup sent from inside an unmatched
 * cancel's send. The setup went out last, so its registration stands, and the
 * answer the cancel is owed speaks for a request that named nothing. */
static void TestForwardedTcpipSetupFromSendSurvivesCancelReply(void)
{
    ChannelOpenHarness harness;

    InitFwdRemoteHarness(&harness);
    ArmFwdReentrantFromSend(&harness, FWD_REENTER_SETUP, "127.0.0.1", 8080);

    AssertIntEQ(wolfSSH_FwdRemoteCancel(harness.ssh, "127.0.0.1", 8080, 1),
            WS_WANT_WRITE);
    AssertIntEQ(fwdReentrantFromSend.ret, WS_SUCCESS);

    AssertIntEQ(FwdRemoteCount(harness.ssh), 1);
    AssertIntEQ(harness.ssh->fwdRemoteList->confirmed, 1);

    /* The cancel's slot answers for nothing, so a success on it takes no
     * listener down. */
    AssertIntEQ(harness.ssh->fwdReplyCount, 1);
    AssertTrue(harness.ssh->fwdReplyHead->entry == NULL);

    harness.io.outSz = 0;
    FeedRequestSuccess(&harness);
    AssertIntEQ(FwdRemoteCount(harness.ssh), 1);

    harness.io.outSz = 0;
    AssertForwardedOpenRefused(&harness, "10.0.0.1", 9999);
    AssertForwardedOpenAccepted(&harness, "127.0.0.1", 8080, 1);

    FreeChannelOpenHarness(&harness);
}

/* Pump an inbound forwarded-tcpip open from inside the send of a request for
 * bindAddr:bindPort. A cancel needs a forward to name, so that case starts
 * from a settled registration. */
static void RunFwdOpenDuringSendTest(int isCancel, const char* bindAddr,
        word32 bindPort, const char* openAddr, word32 openPort,
        int expectAccept)
{
    ChannelOpenHarness harness;
    word32 off;

    InitFwdRemoteHarness(&harness);

    if (isCancel) {
        AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, bindAddr, bindPort, 0),
                WS_SUCCESS);
        AssertIntEQ(FwdRemoteCount(harness.ssh), 1);
    }

    ArmFwdReentrantFromSend(&harness, FWD_REENTER_OPEN, openAddr, openPort);

    if (isCancel)
        AssertIntEQ(wolfSSH_FwdRemoteCancel(harness.ssh, bindAddr, bindPort, 0),
                WS_WANT_WRITE);
    else
        AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, bindAddr, bindPort, 1),
                WS_WANT_WRITE);

    AssertIntEQ(fwdReentrantFromSend.ret, WS_SUCCESS);

    off = NextPacketOffset(harness.io.out, harness.io.outSz);
    AssertIntEQ(ParseMsgId(harness.io.out + off, harness.io.outSz - off),
            expectAccept ? MSGID_CHANNEL_OPEN_CONF : MSGID_CHANNEL_OPEN_FAIL);
    AssertIntEQ(harness.ssh->channelListSz, expectAccept ? 1 : 0);

    FreeChannelOpenHarness(&harness);
}

/* The request is on the wire before the call returns, so the listener it asks
 * for can start feeding channels from there. Nothing on the session's list
 * names that bind yet, and the reply slot does not name it until the commit. */
static void TestForwardedTcpipOpenDuringSetupSendAccepted(void)
{
    RunFwdOpenDuringSendTest(0, "127.0.0.1", 8080, "127.0.0.1", 8080, 1);
}

/* Live matching, not a check that stopped running: a bind this side never
 * asked for is refused in the same window. */
static void TestForwardedTcpipOpenDuringSetupSendRefusesOther(void)
{
    RunFwdOpenDuringSendTest(0, "127.0.0.1", 8080, "10.0.0.1", 9999, 0);
}

/* A cancel with no reply asked for is the last word on its forward as it goes
 * out, so an open naming that bind is refused from inside the cancel's own
 * send. */
static void TestForwardedTcpipOpenDuringCancelSendRefused(void)
{
    RunFwdOpenDuringSendTest(1, "127.0.0.1", 8080, "127.0.0.1", 8080, 0);
}

/* A cancel that asks for a reply commits inside the setup's send and leaves
 * the list of requests in flight, so only its queued slot still names the
 * forward. It went out behind the setup either way, so an open naming that
 * bind is refused from inside the same send. */
static void TestForwardedTcpipOpenAfterCancelWithReplyRefused(void)
{
    ChannelOpenHarness harness;

    InitFwdRemoteHarness(&harness);
    ArmFwdReentrantFromSend(&harness, FWD_REENTER_CANCEL_OPEN,
            "127.0.0.1", 8080);

    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 1),
            WS_WANT_WRITE);
    AssertIntEQ(fwdReentrantFromSend.ret, WS_SUCCESS);

    AssertIntEQ(fwdReentrantFromSend.openMsgId, MSGID_CHANNEL_OPEN_FAIL);
    AssertIntEQ(fwdReentrantFromSend.openChannels, 0);

    FreeChannelOpenHarness(&harness);
}

/* The peer refuses the setup while it is still being sent. That answer leaves
 * the reply queue for the commit to apply, so no scan of the queue sees it,
 * and the request itself is the only thing left saying the bind was ever
 * asked for. An open naming it has to be refused: the commit is about to drop
 * the forward, and a channel admitted here would outlive it. */
static void TestForwardedTcpipOpenAfterMidSendFailureRefused(void)
{
    ChannelOpenHarness harness;

    InitFwdRemoteHarness(&harness);
    ArmFwdReentrantFromSend(&harness, FWD_REENTER_FAIL_OPEN,
            "127.0.0.1", 8080);

    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 1),
            WS_WANT_WRITE);

    AssertIntEQ(fwdReentrantFromSend.ret, WS_SUCCESS);
    AssertIntEQ(fwdReentrantFromSend.openChannels, 0);

    /* The refusal settled at the commit, so the forward is gone and the
     * queue is clear. */
    AssertIntEQ(FwdRemoteCount(harness.ssh), 0);
    AssertIntEQ(harness.ssh->fwdReplyCount, 0);
    AssertIntEQ(harness.ssh->channelListSz, 0);

    FreeChannelOpenHarness(&harness);
}

static void TestFwdRemoteMatchPortIgnoresBindAddr(void)
{
    RunForwardedTcpipMatchModeTest(WOLFSSH_FWD_MATCH_STRICT, "localhost", 8080,
            "127.0.0.1", 8080, 0);
    RunForwardedTcpipMatchModeTest(WOLFSSH_FWD_MATCH_PORT, "localhost", 8080,
            "127.0.0.1", 8080, 1);

    /* Relaxing the address does not relax the port. */
    RunForwardedTcpipMatchModeTest(WOLFSSH_FWD_MATCH_PORT, "localhost", 8080,
            "127.0.0.1", 9999, 0);
}

/* Off is what wolfSSH did before the check existed: the open reaches the
 * channel-open policy callback whatever it names. */
static void TestFwdRemoteMatchOffAcceptsUnregistered(void)
{
    RunForwardedTcpipMatchModeTest(WOLFSSH_FWD_MATCH_OFF, "127.0.0.1", 8080,
            "10.0.0.1", 9999, 1);
}

static void TestFwdRemoteMatchRejectsBadSetting(void)
{
    ChannelOpenHarness harness;

    InitFwdRemoteHarness(&harness);

    AssertIntEQ(wolfSSH_SetFwdRemoteMatch(NULL, WOLFSSH_FWD_MATCH_OFF),
            WS_BAD_ARGUMENT);
    AssertIntEQ(wolfSSH_SetFwdRemoteMatch(harness.ssh,
                WOLFSSH_FWD_MATCH_OFF + 1), WS_BAD_ARGUMENT);

    /* A refused setting leaves the default in place. */
    AssertIntEQ(harness.ssh->fwdRemoteMatch, WOLFSSH_FWD_MATCH_STRICT);

    FreeChannelOpenHarness(&harness);
}

/* Only the peer gives a reply slot back, so a peer that never answers would
 * let the queue grow for the life of the session and lengthen every match.
 * Refusing has to happen before the request is framed: one whose slot was
 * never queued would mispair every later reply. */
static void TestFwdReplyQueueIsCapped(void)
{
    ChannelOpenHarness harness;
    const byte req[] = "keepalive@openssh.com";
    word32 i;

    InitFwdRemoteHarness(&harness);

    for (i = 0; i < WOLFSSH_MAX_FWD_REPLIES; i++) {
        harness.io.outSz = 0;
        AssertIntEQ(wolfSSH_global_request(harness.ssh, req,
                    (word32)sizeof(req) - 1, 1), WS_SUCCESS);
    }
    AssertIntEQ(harness.ssh->fwdReplyCount, WOLFSSH_MAX_FWD_REPLIES);

    harness.io.outSz = 0;
    AssertIntEQ(wolfSSH_global_request(harness.ssh, req,
                (word32)sizeof(req) - 1, 1), WS_RESOURCE_E);
    AssertIntEQ(harness.io.outSz, 0);
    AssertIntEQ(harness.ssh->fwdReplyCount, WOLFSSH_MAX_FWD_REPLIES);

    /* Forward requests share the queue, so they share the cap, and a refused
     * one registers nothing. */
    harness.io.outSz = 0;
    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 1),
            WS_RESOURCE_E);
    AssertIntEQ(harness.io.outSz, 0);
    AssertIntEQ(FwdRemoteCount(harness.ssh), 0);

    /* Without wantReply nothing is queued, so nothing is capped. */
    harness.io.outSz = 0;
    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 0),
            WS_SUCCESS);
    AssertIntEQ(FwdRemoteCount(harness.ssh), 1);

    /* An answer gives a slot back, and the next request fits in it. */
    harness.io.outSz = 0;
    FeedRequestSuccess(&harness);
    AssertIntEQ(harness.ssh->fwdReplyCount, WOLFSSH_MAX_FWD_REPLIES - 1);
    harness.io.outSz = 0;
    AssertIntEQ(wolfSSH_global_request(harness.ssh, req,
                (word32)sizeof(req) - 1, 1), WS_SUCCESS);

    FreeChannelOpenHarness(&harness);
}

static int CancelDuringSendHighwaterCb(byte side, void* ctx)
{
    WOLFSSH* ssh = (WOLFSSH*)ctx;

    WOLFSSH_UNUSED(side);

    if (ssh != NULL)
        wolfSSH_FwdRemoteCancel(ssh, "127.0.0.1", 8080, 0);

    return WS_SUCCESS;
}

/* The same window, with the callback taking the forward instead of adding it.
 * Committing against a registration resolved before the send would write to
 * freed memory and leave the queued slot naming it. */
static void TestForwardedTcpipReentrantCancelDuringSend(void)
{
    ChannelOpenHarness harness;

    InitFwdRemoteHarness(&harness);

    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 0),
            WS_SUCCESS);

    wolfSSH_SetHighwaterCb(harness.ctx, 1, CancelDuringSendHighwaterCb);
    wolfSSH_SetHighwaterCtx(harness.ssh, harness.ssh);
    harness.ssh->highwaterMark = 1;
    harness.ssh->txCount = 1;

    /* This one names the registration the callback cancels. */
    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);

    /* The cancel had no want-reply, so it took the registration as it went
     * out, and this request's own reply answers for nothing. */
    AssertIntEQ(FwdRemoteCount(harness.ssh), 0);

    harness.io.outSz = 0;
    FeedRequestFailure(&harness);
    AssertForwardedOpenRefused(&harness, "127.0.0.1", 8080);

    FreeChannelOpenHarness(&harness);
}

/* A want-reply global request the application framed itself answers nothing
 * of ours, so its reply must not be spent on a forward. */
static void TestForwardedTcpipAppRequestKeepsItsOwnReply(void)
{
    ChannelOpenHarness harness;
    const byte req[] = "keepalive@openssh.com";

    InitFwdRemoteHarness(&harness);

    AssertIntEQ(wolfSSH_global_request(harness.ssh, req,
                (word32)sizeof(req) - 1, 1), WS_SUCCESS);
    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);

    /* This answers the application's request, not the forward. */
    FeedRequestFailure(&harness);

    /* So the forward is still waiting, and its own reply binds it. */
    FeedRequestSuccess(&harness);
    AssertForwardedOpenAccepted(&harness, "127.0.0.1", 8080, 1);

    FreeChannelOpenHarness(&harness);
}

/* A would-block send still leaves the request framed and waiting to flush, so
 * the peer binds the listener and the forward has to be registered. */
static void TestForwardedTcpipWantWriteStillRegisters(void)
{
    ChannelOpenHarness harness;

    InitFwdRemoteHarness(&harness);

    harness.io.blockNext = 1;
    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 0),
            WS_WANT_WRITE);

    /* The request is still framed and waiting; let it out, then drop it so
     * the open's response starts at offset 0. */
    AssertIntEQ(wolfSSH_SendPacket(harness.ssh), WS_SUCCESS);
    AssertTrue(harness.io.outSz > 0);
    harness.io.outSz = 0;

    /* Matching has to be live, or "registered" would just mean the check
     * never ran: a bind nobody asked for is still refused. */
    AssertForwardedOpenRefused(&harness, "10.0.0.1", 9999);
    AssertForwardedOpenAccepted(&harness, "127.0.0.1", 8080, 1);

    FreeChannelOpenHarness(&harness);
}

/* A signal interrupts the send, which retries rather than reporting it, so the
 * request goes out and the forward registers like any other. */
static void TestForwardedTcpipInterruptedSendStillRegisters(void)
{
    ChannelOpenHarness harness;

    InitFwdRemoteHarness(&harness);

    harness.io.isrNext = 1;
    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 0),
            WS_SUCCESS);

    /* Retried and out, with nothing left framed and the session unharmed. */
    AssertTrue(harness.io.outSz > 0);
    AssertIntEQ(wolfSSH_OutputPending(harness.ssh), 0);
    AssertIntEQ(harness.ssh->connReset, 0);
    AssertIntEQ(harness.ssh->isClosed, 0);

    harness.io.outSz = 0;
    AssertForwardedOpenRefused(&harness, "10.0.0.1", 9999);
    AssertForwardedOpenAccepted(&harness, "127.0.0.1", 8080, 1);

    FreeChannelOpenHarness(&harness);
}

/* The same retry on a sender unrelated to forwarding: it is in
 * wolfSSH_SendPacket(), so it governs every send in the library. */
static void TestInterruptedSendRetriesForAnySender(void)
{
    ChannelOpenHarness harness;
    const byte req[] = "keepalive@openssh.com";

    InitFwdRemoteHarness(&harness);

    harness.io.isrNext = 1;
    AssertIntEQ(wolfSSH_global_request(harness.ssh, req,
                (word32)sizeof(req) - 1, 0), WS_SUCCESS);

    AssertTrue(harness.io.outSz > 0);
    AssertIntEQ(wolfSSH_OutputPending(harness.ssh), 0);

    FreeChannelOpenHarness(&harness);
}

/* A request the application sends without want-reply is answered by nothing,
 * so it must not take a place in the reply queue and eat the answer owed to an
 * outstanding tcpip-forward. */
static void TestGlobalRequestNoReplyQueuesNothing(void)
{
    ChannelOpenHarness harness;
    const byte req[] = "keepalive@openssh.com";

    InitFwdRemoteHarness(&harness);

    AssertIntEQ(wolfSSH_global_request(harness.ssh, req,
                (word32)sizeof(req) - 1, 0), WS_SUCCESS);
    AssertTrue(harness.ssh->fwdReplyHead == NULL);
    AssertTrue(harness.ssh->fwdReplyTail == NULL);

    /* So the forward sent behind it still gets its own answer. */
    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);
    FeedRequestFailure(&harness);

    AssertTrue(harness.ssh->fwdRemoteList == NULL);
    AssertForwardedOpenRefused(&harness, "127.0.0.1", 8080);

    FreeChannelOpenHarness(&harness);
}

/* A confirmed cancel tears down the listener a setup sent behind it will
 * rebind. What the old listener settled cannot outlive it: refuse that setup
 * and nothing may arrive for the bind. */
static void TestForwardedTcpipConfirmedCancelDropsEarlierSuccess(void)
{
    ChannelOpenHarness harness;

    InitFwdRemoteHarness(&harness);

    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);
    AssertIntEQ(wolfSSH_FwdRemoteCancel(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);
    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);

    /* The peer bound the first, honoured the cancel, then refused to bind
     * again. Every answer is one a conforming peer can give. */
    FeedRequestSuccess(&harness);
    FeedRequestSuccess(&harness);
    FeedRequestFailure(&harness);

    AssertTrue(harness.ssh->fwdRemoteList == NULL);
    AssertForwardedOpenRefused(&harness, "127.0.0.1", 8080);

    FreeChannelOpenHarness(&harness);
}

/* The same three requests with the peer binding the last one: the forward
 * stands on that answer alone. */
static void TestForwardedTcpipConfirmedCancelThenSetupBinds(void)
{
    ChannelOpenHarness harness;

    InitFwdRemoteHarness(&harness);

    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);
    AssertIntEQ(wolfSSH_FwdRemoteCancel(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);
    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);

    FeedRequestSuccess(&harness);
    FeedRequestSuccess(&harness);
    FeedRequestSuccess(&harness);

    AssertIntEQ(FwdRemoteCount(harness.ssh), 1);
    harness.io.outSz = 0;
    AssertForwardedOpenAccepted(&harness, "127.0.0.1", 8080, 1);

    FreeChannelOpenHarness(&harness);
}

/* A port-0 setup the peer answers with a port another registration already
 * stands for. There is one listener there, so the older registration is stale
 * and the bind is left with one entry. */
static void TestForwardedTcpipPortZeroReplyFoldsDuplicate(void)
{
    ChannelOpenHarness harness;
    byte reply[64];
    word32 replySz;

    InitFwdRemoteHarness(&harness);

    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);
    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 0, 1),
            WS_SUCCESS);

    FeedRequestSuccess(&harness);
    AssertIntEQ(FwdRemoteCount(harness.ssh), 2);

    /* The peer names the port the first registration already stands for. */
    replySz = BuildRequestSuccessPortPacket(8080, reply, sizeof(reply));
    AssertIntEQ(FeedOnePacket(&harness, reply, replySz), WS_SUCCESS);

    AssertIntEQ(FwdRemoteCount(harness.ssh), 1);

    /* One entry, so one cancel revokes the bind. */
    AssertIntEQ(wolfSSH_FwdRemoteCancel(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);
    AssertForwardedOpenRefused(&harness, "127.0.0.1", 8080);

    FreeChannelOpenHarness(&harness);
}

/* A cancel queued against the entry the fold drops still names that bind, so
 * the surviving registration is what it answers for. */
static void TestForwardedTcpipPortZeroFoldSettlesQueuedCancel(void)
{
    ChannelOpenHarness harness;
    byte reply[64];
    word32 replySz;

    InitFwdRemoteHarness(&harness);

    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);
    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 0, 1),
            WS_SUCCESS);
    AssertIntEQ(wolfSSH_FwdRemoteCancel(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);
    AssertIntEQ(FwdRemoteCount(harness.ssh), 2);

    /* The peer refused the explicit setup, but the cancel still names that
     * registration, so it stands for now. */
    FeedRequestFailure(&harness);
    AssertIntEQ(FwdRemoteCount(harness.ssh), 2);

    /* The port-0 request got the port the refused one asked for. One bind,
     * one registration. */
    replySz = BuildRequestSuccessPortPacket(8080, reply, sizeof(reply));
    AssertIntEQ(FeedOnePacket(&harness, reply, replySz), WS_SUCCESS);
    AssertIntEQ(FwdRemoteCount(harness.ssh), 1);

    /* The cancel went out after both setups, so it is the last word on the
     * bind and matching stops on it alone. */
    AssertForwardedOpenRefused(&harness, "127.0.0.1", 8080);

    /* Confirming it takes the merged registration down with it. */
    FeedRequestSuccess(&harness);
    AssertIntEQ(FwdRemoteCount(harness.ssh), 0);
    AssertForwardedOpenRefused(&harness, "127.0.0.1", 8080);

    FreeChannelOpenHarness(&harness);
}

#if WOLFSSH_MAX_CHANNELS >= 2 /* opens a second channel */
static void TestForwardedTcpipRepliesPairInSendOrder(void)
{
    ChannelOpenHarness harness;

    InitFwdRemoteHarness(&harness);

    /* Replies carry no request id, so they pair with the outstanding
     * requests in the order those went out. */
    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8080, 1),
            WS_SUCCESS);
    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8081, 1),
            WS_SUCCESS);
    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 8082, 1),
            WS_SUCCESS);

    FeedRequestSuccess(&harness);
    FeedRequestFailure(&harness);
    FeedRequestSuccess(&harness);

    /* Only the second forward was refused. Refusals first: an open failure
     * asserts the channel list is empty. */
    AssertForwardedOpenRefused(&harness, "127.0.0.1", 8081);
    AssertForwardedOpenAccepted(&harness, "127.0.0.1", 8080, 1);
    AssertForwardedOpenAccepted(&harness, "127.0.0.1", 8082, 2);

    FreeChannelOpenHarness(&harness);
}
#endif

/* A port-0 request whose reply names no usable port leaves nothing to match
 * on, so the registration goes. */
static void RunForwardedTcpipBadPortReplyTest(const byte* reply,
        word32 replySz)
{
    ChannelOpenHarness harness;
    byte replyCopy[64];

    AssertTrue(replySz <= sizeof(replyCopy));
    WMEMCPY(replyCopy, reply, replySz);

    InitFwdRemoteHarness(&harness);

    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 0, 1),
            WS_SUCCESS);

    AssertIntEQ(FeedOnePacket(&harness, replyCopy, replySz), WS_SUCCESS);

    AssertForwardedOpenRefused(&harness, "127.0.0.1", REGRESS_FWD_ALLOC_PORT);

    FreeChannelOpenHarness(&harness);
}

static void TestForwardedTcpipUnusablePortReplySendsOpenFail(void)
{
    byte reply[64];
    word32 replySz;

    /* Port 0 is not a port the peer could have bound. */
    replySz = BuildRequestSuccessPortPacket(0, reply, sizeof(reply));
    RunForwardedTcpipBadPortReplyTest(reply, replySz);

    /* A port is 16 bits on the wire. */
    replySz = BuildRequestSuccessPortPacket(70000, reply, sizeof(reply));
    RunForwardedTcpipBadPortReplyTest(reply, replySz);

    /* Want-reply on a port-0 request means the reply carries the port; a
     * success without one names nothing. */
    replySz = WrapPacket(MSGID_REQUEST_SUCCESS, NULL, 0, reply, sizeof(reply));
    RunForwardedTcpipBadPortReplyTest(reply, replySz);
}

static void TestForwardedTcpipPortZeroOtherPortSendsOpenFail(void)
{
    ChannelOpenHarness harness;
    byte reply[64];
    word32 replySz;

    InitFwdRemoteHarness(&harness);

    AssertIntEQ(wolfSSH_FwdRemoteSetup(harness.ssh, "127.0.0.1", 0, 1),
            WS_SUCCESS);

    replySz = BuildRequestSuccessPortPacket(REGRESS_FWD_ALLOC_PORT,
            reply, sizeof(reply));
    AssertIntEQ(FeedOnePacket(&harness, reply, replySz), WS_SUCCESS);

    /* Once the reply resolves the port, that port is the only match. */
    AssertForwardedOpenRefused(&harness, "127.0.0.1",
            REGRESS_FWD_ALLOC_PORT + 1);
    AssertForwardedOpenAccepted(&harness, "127.0.0.1",
            REGRESS_FWD_ALLOC_PORT, 1);

    FreeChannelOpenHarness(&harness);
}

#endif /* WOLFSSH_FWD && !NO_WOLFSSH_CLIENT */


/* Reject a peer KEXINIT once keying is in progress. */
static void TestKexInitRejectedWhenKeying(WOLFSSH* ssh)
{
    int allowed;

    ResetSession(ssh);
    ssh->isKeying = WOLFSSH_PEER_IS_KEYING;
    ssh->connectState = CONNECT_SERVER_KEXINIT_DONE;

    allowed = wolfSSH_TestIsMessageAllowed(ssh, MSGID_KEXINIT, WS_MSG_RECV);
    AssertFalse(allowed);
}

#ifndef NO_WOLFSSH_CLIENT
static void TestDisconnectSetsDisconnectError(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    MemIo io;
    byte in[128];
    byte out[32];
    byte data[8];
    word32 inSz;
    int ret;

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    AssertNotNull(ctx);

    wolfSSH_SetIORecv(ctx, MemRecv);
    wolfSSH_SetIOSend(ctx, MemSend);

    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);

    inSz = BuildDisconnectPacket(WOLFSSH_DISCONNECT_BY_APPLICATION,
            in, sizeof(in));
    MemIoInit(&io, in, inSz, out, sizeof(out));
    wolfSSH_SetIOReadCtx(ssh, &io);
    wolfSSH_SetIOWriteCtx(ssh, &io);

    ret = DoReceive(ssh);
    AssertIntEQ(ret, WS_FATAL_ERROR);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_DISCONNECT);
    AssertIntEQ(io.inOff, io.inSz);

    /* The disconnect is terminal, not just this call's error. Later stream
     * calls must report it rather than clearing the error and reading or
     * writing more. */
    AssertTrue(ssh->disconnected);

    WMEMSET(data, 0, sizeof(data));
    ret = wolfSSH_stream_read(ssh, data, sizeof(data));
    AssertIntEQ(ret, WS_FATAL_ERROR);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_DISCONNECT);

    ret = wolfSSH_stream_send(ssh, data, sizeof(data));
    AssertIntEQ(ret, WS_FATAL_ERROR);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_DISCONNECT);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}
#endif /* !NO_WOLFSSH_CLIENT */


/* Append a bare session channel so the stream calls have a channel to work
 * on, the state a disconnect actually arrives in. */
static void AddSessionChannel(WOLFSSH* ssh)
{
    WOLFSSH_CHANNEL* ch;

    ch = ChannelNew(ssh, ID_CHANTYPE_SESSION, 1024, 1024);
    AssertNotNull(ch);
    AssertIntEQ(ChannelAppend(ssh, ch), WS_SUCCESS);
    ch->openConfirmed = 1;
    /* Credit the peer's window too. Left at 0, SendChannelData() bails with
     * WS_WINDOW_FULL before the wire, and the "nothing went out" checks
     * would hold with the gates removed. */
    ch->peerWindowSz = 1024;
    ch->peerMaxPacketSz = 1024;
}


#ifndef NO_WOLFSSH_CLIENT
/* The same received disconnect on an established session. Without a channel
 * the stream calls bail out on the NULL channel list before they reach
 * anything, so this is the case that shows the gate doing work. */
static void TestDisconnectTerminalWithChannel(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    MemIo io;
    byte in[128];
    byte out[128];
    byte data[8];
    word32 inSz;
    int ret;

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    AssertNotNull(ctx);

    wolfSSH_SetIORecv(ctx, MemRecv);
    wolfSSH_SetIOSend(ctx, MemSend);

    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AddSessionChannel(ssh);
    /* Past userauth, or the message filter blocks the sends on its own. */
    ssh->connectState = CONNECT_SERVER_USERAUTH_ACCEPT_DONE;

    inSz = BuildDisconnectPacket(WOLFSSH_DISCONNECT_BY_APPLICATION,
            in, sizeof(in));
    MemIoInit(&io, in, inSz, out, sizeof(out));
    wolfSSH_SetIOReadCtx(ssh, &io);
    wolfSSH_SetIOWriteCtx(ssh, &io);

    ret = DoReceive(ssh);
    AssertIntEQ(ret, WS_FATAL_ERROR);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_DISCONNECT);
    AssertTrue(ssh->disconnected);

    WMEMSET(data, 0, sizeof(data));
    ret = wolfSSH_stream_read(ssh, data, sizeof(data));
    AssertIntEQ(ret, WS_FATAL_ERROR);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_DISCONNECT);

    /* Nothing may go out on the channel either. */
    ret = wolfSSH_stream_send(ssh, data, sizeof(data));
    AssertIntEQ(ret, WS_FATAL_ERROR);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_DISCONNECT);
    AssertIntEQ(io.outSz, 0);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}


/* The disconnect stops sends, not reads. Channel data that arrived before
 * it is still the caller's, and only once that runs dry does the read
 * report the disconnect. */
static void TestDisconnectDrainsBufferedData(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    MemIo io;
    byte in[128];
    byte out[128];
    byte data[16];
    byte payload[] = { 'h', 'e', 'l', 'l', 'o' };
    word32 inSz;
    int ret;

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    AssertNotNull(ctx);

    wolfSSH_SetIORecv(ctx, MemRecv);
    wolfSSH_SetIOSend(ctx, MemSend);

    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AddSessionChannel(ssh);

    AssertIntEQ(ChannelPutData(ssh->channelList, payload, sizeof(payload)),
            WS_SUCCESS);

    inSz = BuildDisconnectPacket(WOLFSSH_DISCONNECT_BY_APPLICATION,
            in, sizeof(in));
    MemIoInit(&io, in, inSz, out, sizeof(out));
    wolfSSH_SetIOReadCtx(ssh, &io);
    wolfSSH_SetIOWriteCtx(ssh, &io);

    ret = DoReceive(ssh);
    AssertIntEQ(ret, WS_FATAL_ERROR);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_DISCONNECT);
    AssertTrue(ssh->disconnected);

    /* Peek is the drain gate the shell loops use, so it has to tell a
     * channel with data left from a session that is over. */
    ret = wolfSSH_stream_peek(ssh, NULL, 1);
    AssertIntEQ(ret, 1);

    WMEMSET(data, 0, sizeof(data));
    ret = wolfSSH_stream_read(ssh, data, sizeof(data));
    AssertIntEQ(ret, (int)sizeof(payload));
    AssertIntEQ(WMEMCMP(data, payload, sizeof(payload)), 0);

    /* Buffer is dry now, so the disconnect is what is left to report. */
    ret = wolfSSH_stream_peek(ssh, NULL, 1);
    AssertIntEQ(ret, WS_FATAL_ERROR);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_DISCONNECT);

    ret = wolfSSH_stream_read(ssh, data, sizeof(data));
    AssertIntEQ(ret, WS_FATAL_ERROR);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_DISCONNECT);

    /* With the channel gone there is no buffer left to drain, so both
     * report the disconnect rather than a bad argument. */
    AssertIntEQ(ChannelRemove(ssh, ssh->channelList->channel,
            WS_CHANNEL_ID_SELF), WS_SUCCESS);
    AssertNull(ssh->channelList);

    ret = wolfSSH_stream_peek(ssh, NULL, 1);
    AssertIntEQ(ret, WS_FATAL_ERROR);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_DISCONNECT);

    ret = wolfSSH_stream_read(ssh, data, sizeof(data));
    AssertIntEQ(ret, WS_FATAL_ERROR);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_DISCONNECT);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}


/* Every send entry point refuses after a disconnect, not just the stream
 * calls. wolfsshd and echoserver drive their channels through the
 * channel-id and extended-data calls and never touch wolfSSH_stream_send(). */
static void TestDisconnectBlocksEverySend(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    MemIo io;
    byte out[256];
    byte data[8];
    word32 quietSz;
    word32 channelId;
    int ret;

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    AssertNotNull(ctx);

    wolfSSH_SetIORecv(ctx, MemRecv);
    wolfSSH_SetIOSend(ctx, MemSend);

    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AddSessionChannel(ssh);
    channelId = ssh->channelList->channel;
    /* Past userauth, or the message filter blocks the sends on its own and
     * the wire check below proves nothing. */
    ssh->connectState = CONNECT_SERVER_USERAUTH_ACCEPT_DONE;

    MemIoInit(&io, NULL, 0, out, sizeof(out));
    wolfSSH_SetIOReadCtx(ssh, &io);
    wolfSSH_SetIOWriteCtx(ssh, &io);

    AssertIntEQ(wolfSSH_SendDisconnect(ssh, WOLFSSH_DISCONNECT_BY_APPLICATION),
            WS_SUCCESS);
    AssertTrue(ssh->disconnected);
    quietSz = io.outSz;

    WMEMSET(data, 0, sizeof(data));

    ret = wolfSSH_stream_send(ssh, data, sizeof(data));
    AssertIntEQ(ret, WS_FATAL_ERROR);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_DISCONNECT);

    ret = wolfSSH_ChannelIdSend(ssh, channelId, data, sizeof(data));
    AssertIntEQ(ret, WS_FATAL_ERROR);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_DISCONNECT);

    ret = wolfSSH_ChannelIdSendExt(ssh, channelId, data, sizeof(data));
    AssertIntEQ(ret, WS_FATAL_ERROR);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_DISCONNECT);

    ret = wolfSSH_extended_data_send(ssh, data, sizeof(data));
    AssertIntEQ(ret, WS_FATAL_ERROR);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_DISCONNECT);

    ret = wolfSSH_global_request(ssh, data, sizeof(data), 0);
    AssertIntEQ(ret, WS_FATAL_ERROR);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_DISCONNECT);

    ret = wolfSSH_stream_exit(ssh, 0);
    AssertIntEQ(ret, WS_FATAL_ERROR);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_DISCONNECT);

    ret = wolfSSH_TriggerKeyExchange(ssh);
    AssertIntEQ(ret, WS_FATAL_ERROR);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_DISCONNECT);

    ret = wolfSSH_SendIgnore(ssh, data, sizeof(data));
    AssertIntEQ(ret, WS_FATAL_ERROR);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_DISCONNECT);

    /* Including a second disconnect. */
    ret = wolfSSH_SendDisconnect(ssh, WOLFSSH_DISCONNECT_BY_APPLICATION);
    AssertIntEQ(ret, WS_FATAL_ERROR);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_DISCONNECT);

    /* Not one byte left the session after the disconnect. */
    AssertIntEQ(io.outSz, quietSz);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}


/* Sending SSH_MSG_DISCONNECT ends the session the same way receiving one
 * does: RFC 4253 section 11.1 says the connection is over once the message
 * goes out, so the stream calls must refuse afterwards. */
static void TestSendDisconnectIsTerminal(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    MemIo io;
    byte out[128];
    byte data[8];
    int ret;

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    AssertNotNull(ctx);

    wolfSSH_SetIORecv(ctx, MemRecv);
    wolfSSH_SetIOSend(ctx, MemSend);

    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AddSessionChannel(ssh);
    /* Past userauth, or the message filter blocks the sends on its own. */
    ssh->connectState = CONNECT_SERVER_USERAUTH_ACCEPT_DONE;

    MemIoInit(&io, NULL, 0, out, sizeof(out));
    wolfSSH_SetIOReadCtx(ssh, &io);
    wolfSSH_SetIOWriteCtx(ssh, &io);

    ret = wolfSSH_SendDisconnect(ssh, WOLFSSH_DISCONNECT_BY_APPLICATION);
    AssertIntEQ(ret, WS_SUCCESS);
    AssertTrue(ssh->disconnected);
    AssertTrue(io.outSz > 0);

    WMEMSET(data, 0, sizeof(data));
    ret = wolfSSH_stream_send(ssh, data, sizeof(data));
    AssertIntEQ(ret, WS_FATAL_ERROR);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_DISCONNECT);

    ret = wolfSSH_stream_read(ssh, data, sizeof(data));
    AssertIntEQ(ret, WS_FATAL_ERROR);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_DISCONNECT);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}


/* The reads that drain what arrived before a disconnect must not put a
 * window adjust on the wire. The credit is parked on the channel instead,
 * so the read still reports its bytes rather than a send failure. */
static void TestDisconnectQuietWindowAdjust(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    WOLFSSH_CHANNEL* channel;
    MemIo io;
    byte in[128];
    byte out[256];
    byte payload[600];
    byte extPayload[64];
    byte data[600];
    word32 inSz;
    word32 windowSz;
    word32 pendingSz;
    int ret;

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    AssertNotNull(ctx);

    wolfSSH_SetIORecv(ctx, MemRecv);
    wolfSSH_SetIOSend(ctx, MemSend);

    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AddSessionChannel(ssh);
    channel = ssh->channelList;
    /* Past userauth, or the message filter blocks the adjust on its own and
     * the wire check below proves nothing. */
    ssh->connectState = CONNECT_SERVER_USERAUTH_ACCEPT_DONE;

    /* More than half the channel buffer, so draining it trips the window
     * update in _UpdateChannelWindow(). */
    WMEMSET(payload, 'a', sizeof(payload));
    AssertIntEQ(ChannelPutData(channel, payload, sizeof(payload)), WS_SUCCESS);

    /* Buffered stderr for the extended-data drain. */
    WMEMSET(extPayload, 'e', sizeof(extPayload));
    AssertIntEQ(GrowBuffer(&channel->extDataBuffer, sizeof(extPayload)),
            WS_SUCCESS);
    WMEMCPY(channel->extDataBuffer.buffer, extPayload, sizeof(extPayload));
    channel->extDataBuffer.length = sizeof(extPayload);
    channel->extDataBuffer.idx = 0;

    inSz = BuildDisconnectPacket(WOLFSSH_DISCONNECT_BY_APPLICATION,
            in, sizeof(in));
    MemIoInit(&io, in, inSz, out, sizeof(out));
    wolfSSH_SetIOReadCtx(ssh, &io);
    wolfSSH_SetIOWriteCtx(ssh, &io);

    ret = DoReceive(ssh);
    AssertIntEQ(ret, WS_FATAL_ERROR);
    AssertTrue(ssh->disconnected);
    io.outSz = 0;

    /* Two reads: the first leaves the index non-zero, the second is the one
     * with credit to return. */
    ret = wolfSSH_stream_read(ssh, data, 300);
    AssertIntEQ(ret, 300);
    ret = wolfSSH_stream_read(ssh, data, 300);
    AssertIntEQ(ret, 300);
    AssertIntEQ(io.outSz, 0);

    /* The credit is owed, not lost. The window update runs before the read
     * advances the index, so the second read is the one that credits the
     * first read's 300 bytes. */
    AssertIntEQ(channel->pendingWindowAdjust, 300);
    pendingSz = channel->pendingWindowAdjust;
    windowSz = channel->windowSz;

    ret = wolfSSH_extended_data_read(ssh, data, sizeof(extPayload));
    AssertIntEQ(ret, (int)sizeof(extPayload));
    AssertIntEQ(io.outSz, 0);
    AssertIntEQ(channel->pendingWindowAdjust,
            pendingSz + (word32)sizeof(extPayload));
    AssertIntEQ(channel->windowSz, windowSz + (word32)sizeof(extPayload));

    /* wolfsshd and echoserver read by channel ID, so cover that drain too. */
    AssertIntEQ(ChannelPutData(channel, payload, sizeof(payload)), WS_SUCCESS);
    ret = wolfSSH_ChannelIdRead(ssh, channel->channel, data, sizeof(payload));
    AssertIntEQ(ret, (int)sizeof(payload));
    AssertIntEQ(io.outSz, 0);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}


/* The channel-pointer and forwarding APIs are send calls too. */
static void TestDisconnectBlocksChannelAndFwdSends(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    WOLFSSH_CHANNEL* channel;
    MemIo io;
    byte out[256];
    byte data[8];
    word32 quietSz;

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    AssertNotNull(ctx);

    wolfSSH_SetIORecv(ctx, MemRecv);
    wolfSSH_SetIOSend(ctx, MemSend);

    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AddSessionChannel(ssh);
    channel = ssh->channelList;
    ssh->connectState = CONNECT_SERVER_USERAUTH_ACCEPT_DONE;

    MemIoInit(&io, NULL, 0, out, sizeof(out));
    wolfSSH_SetIOReadCtx(ssh, &io);
    wolfSSH_SetIOWriteCtx(ssh, &io);

    AssertIntEQ(wolfSSH_SendDisconnect(ssh, WOLFSSH_DISCONNECT_BY_APPLICATION),
            WS_SUCCESS);
    quietSz = io.outSz;

    WMEMSET(data, 0, sizeof(data));

    AssertIntEQ(wolfSSH_ChannelSend(channel, data, sizeof(data)),
            WS_FATAL_ERROR);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_DISCONNECT);

    AssertIntEQ(wolfSSH_ChannelSendExt(channel, data, sizeof(data)),
            WS_FATAL_ERROR);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_DISCONNECT);

    AssertIntEQ(wolfSSH_ChannelExit(channel), WS_FATAL_ERROR);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_DISCONNECT);

#ifdef WOLFSSH_FWD
    AssertIntEQ(wolfSSH_FwdRemoteSetup(ssh, "127.0.0.1", 22, 0),
            WS_FATAL_ERROR);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_DISCONNECT);

    AssertIntEQ(wolfSSH_FwdRemoteCancel(ssh, "127.0.0.1", 22, 0),
            WS_FATAL_ERROR);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_DISCONNECT);

    AssertNull(wolfSSH_ChannelFwdNewLocal(ssh, "127.0.0.1", 22,
            "127.0.0.1", 22));
    AssertIntEQ(wolfSSH_get_error(ssh), WS_DISCONNECT);

    AssertNull(wolfSSH_ChannelFwdNewRemote(ssh, "127.0.0.1", 22,
            "127.0.0.1", 22));
    AssertIntEQ(wolfSSH_get_error(ssh), WS_DISCONNECT);
#endif

    /* The channel is still whole: nothing was torn down either. */
    AssertIntEQ(channel->eofTxd, 0);
    AssertIntEQ(channel->closeTxd, 0);
    AssertIntEQ(io.outSz, quietSz);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}


/* wolfSSH_stream_exit() answers like the rest of its family on a session
 * whose channel is already gone: the disconnect, not a bad argument. */
static void TestStreamExitReportsDisconnect(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    MemIo io;
    byte out[256];

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    AssertNotNull(ctx);

    wolfSSH_SetIORecv(ctx, MemRecv);
    wolfSSH_SetIOSend(ctx, MemSend);

    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AddSessionChannel(ssh);
    ssh->connectState = CONNECT_SERVER_USERAUTH_ACCEPT_DONE;

    MemIoInit(&io, NULL, 0, out, sizeof(out));
    wolfSSH_SetIOReadCtx(ssh, &io);
    wolfSSH_SetIOWriteCtx(ssh, &io);

    AssertIntEQ(wolfSSH_SendDisconnect(ssh, WOLFSSH_DISCONNECT_BY_APPLICATION),
            WS_SUCCESS);
    AssertIntEQ(ChannelRemove(ssh, ssh->channelList->channel,
            WS_CHANNEL_ID_SELF), WS_SUCCESS);
    AssertNull(ssh->channelList);

    AssertIntEQ(wolfSSH_stream_exit(ssh, 0), WS_FATAL_ERROR);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_DISCONNECT);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}


/* wolfSSH_shutdown() is a send path too: no teardown on the wire, and no
 * wait for a close that will not come. */
static void TestShutdownQuietAfterDisconnect(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    WOLFSSH_CHANNEL* channel;
    MemIo io;
    byte in[128];
    byte out[256];
    word32 inSz;
    int ret;

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    AssertNotNull(ctx);

    wolfSSH_SetIORecv(ctx, MemRecv);
    wolfSSH_SetIOSend(ctx, MemSend);

    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AddSessionChannel(ssh);
    channel = ssh->channelList;
    /* Past userauth, or the message filter blocks the teardown on its own
     * and the wire check below proves nothing. */
    ssh->connectState = CONNECT_SERVER_USERAUTH_ACCEPT_DONE;

    inSz = BuildDisconnectPacket(WOLFSSH_DISCONNECT_BY_APPLICATION,
            in, sizeof(in));
    MemIoInit(&io, in, inSz, out, sizeof(out));
    wolfSSH_SetIOReadCtx(ssh, &io);
    wolfSSH_SetIOWriteCtx(ssh, &io);

    ret = DoReceive(ssh);
    AssertIntEQ(ret, WS_FATAL_ERROR);
    AssertTrue(ssh->disconnected);
    io.outSz = 0;

    /* Nothing left to tear down. */
    ret = wolfSSH_shutdown(ssh);
    AssertIntEQ(ret, WS_SUCCESS);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_DISCONNECT);
    AssertIntEQ(io.outSz, 0);
    AssertIntEQ(channel->eofTxd, 0);
    AssertIntEQ(channel->closeTxd, 0);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}
#endif /* !NO_WOLFSSH_CLIENT */
/* A send callback that reports "would block" for its first ProbeWantWrite
 * calls, the way a full socket does. */
static int MemSendWantWriteCount;

static int MemSendWantWrite(WOLFSSH* ssh, void* buf, word32 sz, void* ctx)
{
    if (MemSendWantWriteCount > 0) {
        MemSendWantWriteCount--;
        return WS_CBIO_ERR_WANT_WRITE;
    }
    return MemSend(ssh, buf, sz, ctx);
}




#ifndef NO_WOLFSSH_CLIENT
/* The mark firing on the disconnect packet must not fail a send that
 * went out fine. */
static void TestHighwaterQuietAfterDisconnect(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    MemIo io;
    byte out[256];
    int ret;

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    AssertNotNull(ctx);

    wolfSSH_SetIORecv(ctx, MemRecv);
    wolfSSH_SetIOSend(ctx, MemSend);

    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AddSessionChannel(ssh);

    MemIoInit(&io, NULL, 0, out, sizeof(out));
    wolfSSH_SetIOReadCtx(ssh, &io);
    wolfSSH_SetIOWriteCtx(ssh, &io);

    /* Low enough that the disconnect packet trips it. */
    AssertIntEQ(wolfSSH_SetHighwater(ssh, 1), WS_SUCCESS);

    ret = wolfSSH_SendDisconnect(ssh, WOLFSSH_DISCONNECT_BY_APPLICATION);
    AssertIntEQ(ret, WS_SUCCESS);
    AssertTrue(ssh->highwaterFlag);
    AssertTrue(ssh->disconnected);

    /* The mark fired, but no key exchange was started. */
    AssertIntEQ(ssh->isKeying, 0);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}


/* A disconnect from the peer sets the same flag ours does, but leaves only
 * unrelated traffic queued. That traffic belongs to a session that is over,
 * so neither teardown call may push it out. */
static void TestPeerDisconnectKeepsTrafficQueued(int useShutdown)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    MemIo io;
    byte in[128];
    byte out[512];
    byte data[32];
    word32 inSz;
    int ret;

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    AssertNotNull(ctx);

    wolfSSH_SetIORecv(ctx, MemRecv);
    wolfSSH_SetIOSend(ctx, MemSendWantWrite);

    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AddSessionChannel(ssh);
    ssh->connectState = CONNECT_SERVER_USERAUTH_ACCEPT_DONE;

    inSz = BuildDisconnectPacket(WOLFSSH_DISCONNECT_BY_APPLICATION,
            in, sizeof(in));
    MemIoInit(&io, in, inSz, out, sizeof(out));
    wolfSSH_SetIOReadCtx(ssh, &io);
    wolfSSH_SetIOWriteCtx(ssh, &io);

    /* Channel data the socket would not take. */
    WMEMSET(data, 'x', sizeof(data));
    MemSendWantWriteCount = 1;
    AssertIntEQ(wolfSSH_stream_send(ssh, data, sizeof(data)),
            (int)sizeof(data));
    AssertIntEQ(wolfSSH_get_error(ssh), WS_WANT_WRITE);
    AssertTrue(wolfSSH_OutputPending(ssh));
    AssertIntEQ(io.outSz, 0);

    /* The peer disconnects while those bytes are still queued. */
    AssertIntEQ(DoReceive(ssh), WS_FATAL_ERROR);
    AssertTrue(ssh->disconnected);
    AssertFalse(ssh->disconnectTxd);
    AssertTrue(wolfSSH_OutputPending(ssh));

    if (useShutdown) {
        /* The socket takes bytes now, so only the gate keeps them back. */
        ret = wolfSSH_shutdown(ssh);
        AssertIntEQ(wolfSSH_get_error(ssh), WS_DISCONNECT);
    }
    else {
        ret = wolfSSH_SendDisconnect(ssh, WOLFSSH_DISCONNECT_BY_APPLICATION);
        AssertIntEQ(ret, WS_FATAL_ERROR);
        AssertIntEQ(wolfSSH_get_error(ssh), WS_DISCONNECT);
    }

    /* Not one byte of the stale channel data reached the peer. */
    AssertIntEQ(io.outSz, 0);
    AssertTrue(wolfSSH_OutputPending(ssh));

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}


/* The queued-disconnect flush does not need a channel: the peer's close can
 * retire the last one between the short send and the shutdown. */
static void TestShutdownFlushesWithNoChannel(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    MemIo io;
    byte out[256];
    int ret;

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    AssertNotNull(ctx);

    wolfSSH_SetIORecv(ctx, MemRecv);
    wolfSSH_SetIOSend(ctx, MemSendWantWrite);

    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AddSessionChannel(ssh);
    ssh->connectState = CONNECT_SERVER_USERAUTH_ACCEPT_DONE;

    MemIoInit(&io, NULL, 0, out, sizeof(out));
    wolfSSH_SetIOReadCtx(ssh, &io);
    wolfSSH_SetIOWriteCtx(ssh, &io);

    MemSendWantWriteCount = 1;
    AssertIntEQ(wolfSSH_SendDisconnect(ssh, WOLFSSH_DISCONNECT_BY_APPLICATION),
            WS_WANT_WRITE);
    AssertTrue(ssh->disconnectTxd);
    AssertIntEQ(io.outSz, 0);

    AssertIntEQ(ChannelRemove(ssh, ssh->channelList->channel,
            WS_CHANNEL_ID_SELF), WS_SUCCESS);
    AssertNull(ssh->channelList);

    ret = wolfSSH_shutdown(ssh);
    AssertIntEQ(ret, WS_CHANNEL_CLOSED);
    AssertFalse(wolfSSH_OutputPending(ssh));
    AssertIntEQ(out[LENGTH_SZ + 1], MSGID_DISCONNECT);
    /* The flush finished, so the WS_WANT_WRITE that queued it is stale.
     * Leaving it sends the caller back for a write that is already done. */
    AssertIntEQ(wolfSSH_get_error(ssh), WS_DISCONNECT);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}


/* The flush is no longer tied to a disconnect, so it reaches sessions that
 * are still up, where there is no WS_DISCONNECT to displace the WS_WANT_WRITE
 * the short send latched. A completed flush is the write that error was
 * asking for: left standing it sends the caller back for a write that is
 * already done, and the apps answer a want-write with a worker loop. */
static void TestShutdownFlushClearsWantWrite(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    MemIo io;
    byte out[256];
    byte data[8];

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    AssertNotNull(ctx);

    wolfSSH_SetIORecv(ctx, MemRecv);
    wolfSSH_SetIOSend(ctx, MemSendWantWrite);

    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    ssh->connectState = CONNECT_SERVER_USERAUTH_ACCEPT_DONE;

    MemIoInit(&io, NULL, 0, out, sizeof(out));
    wolfSSH_SetIOReadCtx(ssh, &io);
    wolfSSH_SetIOWriteCtx(ssh, &io);

    /* An IGNORE needs no channel, so the short send leaves the want-write
     * with nothing but teardown left to answer it. */
    WMEMSET(data, 0, sizeof(data));
    MemSendWantWriteCount = 1;
    AssertIntEQ(wolfSSH_SendIgnore(ssh, data, sizeof(data)), WS_WANT_WRITE);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_WANT_WRITE);
    AssertTrue(wolfSSH_OutputPending(ssh));
    AssertFalse(ssh->disconnected);
    AssertFalse(ssh->disconnectTxd);
    AssertNull(ssh->channelList);
    AssertIntEQ(io.outSz, 0);

    AssertIntEQ(wolfSSH_shutdown(ssh), WS_CHANNEL_CLOSED);
    AssertFalse(wolfSSH_OutputPending(ssh));
    AssertIntEQ(ParseMsgId(out, io.outSz), MSGID_IGNORE);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_SUCCESS);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}


/* wolfSSH_SendIgnore() sends the caller's payload; a NULL payload sends 128
 * zero bytes. */
static void TestSendIgnorePayload(void)
{
    static const byte payload[] = { 'w', 'o', 'l', 'f', 'S', 'S', 'H' };
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    MemIo io;
    byte out[512];
    word32 dataSz;
    word32 i;

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    AssertNotNull(ctx);

    wolfSSH_SetIORecv(ctx, MemRecv);
    wolfSSH_SetIOSend(ctx, MemSend);
    wolfSSH_CTX_SetStrictKex(ctx, 0);

    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    ssh->connectState = CONNECT_SERVER_USERAUTH_ACCEPT_DONE;

    MemIoInit(&io, NULL, 0, out, sizeof(out));
    wolfSSH_SetIOReadCtx(ssh, &io);
    wolfSSH_SetIOWriteCtx(ssh, &io);

    AssertIntEQ(wolfSSH_SendIgnore(ssh, NULL, 1), WS_BAD_ARGUMENT);
    AssertIntEQ(io.outSz, 0);

    /* A size that would wrap the packet size sums is refused before the
     * payload is read; payload is far shorter than the size claimed. */
    AssertIntEQ(wolfSSH_SendIgnore(ssh, payload, 0xFFFFFFFB),
            WS_BAD_ARGUMENT);
    AssertIntEQ(wolfSSH_SendIgnore(ssh, payload, MAX_IGNORE_DATA_SZ + 1),
            WS_BAD_ARGUMENT);
    AssertIntEQ(io.outSz, 0);
    AssertFalse(wolfSSH_OutputPending(ssh));

    AssertIntEQ(wolfSSH_SendIgnore(ssh, payload, sizeof(payload)),
            WS_SUCCESS);
    AssertTrue(io.outSz >= 10 + sizeof(payload));
    AssertIntEQ(ParseMsgId(out, io.outSz), MSGID_IGNORE);
    dataSz = ((word32)out[6] << 24) | ((word32)out[7] << 16) |
             ((word32)out[8] << 8) | (word32)out[9];
    AssertIntEQ(dataSz, sizeof(payload));
    AssertIntEQ(WMEMCMP(out + 10, payload, sizeof(payload)), 0);

    MemIoInit(&io, NULL, 0, out, sizeof(out));
    AssertIntEQ(wolfSSH_SendIgnore(ssh, NULL, 0), WS_SUCCESS);
    AssertTrue(io.outSz >= 10 + 128);
    AssertIntEQ(ParseMsgId(out, io.outSz), MSGID_IGNORE);
    dataSz = ((word32)out[6] << 24) | ((word32)out[7] << 16) |
             ((word32)out[8] << 8) | (word32)out[9];
    AssertIntEQ(dataSz, 128);
    for (i = 0; i < dataSz; i++) {
        AssertIntEQ(out[10 + i], 0);
    }

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}

/* The largest IGNORE wolfSSH_SendIgnore() takes is accepted by a wolfSSH
 * peer before keys are active. */
static void TestSendIgnoreLargestPlain(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* tx;
    WOLFSSH* rx;
    MemIo txIo, rxIo;
    byte* data;
    byte* wire;
    byte rxOut[64];
    /* Room for an oversized packet, so the peer is what judges it. */
    word32 wireSz = MAX_PACKET_SZ + 256;

    data = (byte*)WMALLOC(MAX_IGNORE_DATA_SZ, NULL, DYNTYPE_BUFFER);
    AssertNotNull(data);
    wire = (byte*)WMALLOC(wireSz, NULL, DYNTYPE_BUFFER);
    AssertNotNull(wire);
    WMEMSET(data, 0x5A, MAX_IGNORE_DATA_SZ);

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    AssertNotNull(ctx);
    wolfSSH_SetIORecv(ctx, MemRecv);
    wolfSSH_SetIOSend(ctx, MemSend);
    wolfSSH_CTX_SetStrictKex(ctx, 0);

    tx = wolfSSH_new(ctx);
    AssertNotNull(tx);
    tx->connectState = CONNECT_SERVER_USERAUTH_ACCEPT_DONE;
    /* A rekey's KEXINIT fits neither buffer, so keep a build-time
     * DEFAULT_HIGHWATER_MARK from firing one on either end. */
    AssertIntEQ(wolfSSH_SetHighwater(tx, 0), WS_SUCCESS);
    MemIoInit(&txIo, NULL, 0, wire, wireSz);
    wolfSSH_SetIOReadCtx(tx, &txIo);
    wolfSSH_SetIOWriteCtx(tx, &txIo);

    AssertIntEQ(wolfSSH_SendIgnore(tx, data, MAX_IGNORE_DATA_SZ),
            WS_SUCCESS);
    AssertTrue(txIo.outSz > MAX_IGNORE_DATA_SZ);

    rx = wolfSSH_new(ctx);
    AssertNotNull(rx);
    rx->connectState = CONNECT_SERVER_USERAUTH_ACCEPT_DONE;
    AssertIntEQ(wolfSSH_SetHighwater(rx, 0), WS_SUCCESS);
    MemIoInit(&rxIo, wire, txIo.outSz, rxOut, sizeof(rxOut));
    wolfSSH_SetIOReadCtx(rx, &rxIo);
    wolfSSH_SetIOWriteCtx(rx, &rxIo);

    AssertIntEQ(DoReceive(rx), WS_SUCCESS);
    AssertIntEQ(rxIo.inOff, rxIo.inSz);
    AssertIntEQ(rx->peerSeq, 1);

    wolfSSH_free(rx);
    wolfSSH_free(tx);
    wolfSSH_CTX_free(ctx);
    WFREE(wire, NULL, DYNTYPE_BUFFER);
    WFREE(data, NULL, DYNTYPE_BUFFER);
}
#endif /* !NO_WOLFSSH_CLIENT */


#ifndef NO_WOLFSSH_SERVER

static int RejectUserAuthCb(byte authType, WS_UserAuthData* authData,
        void* ctx)
{
    WOLFSSH_UNUSED(authType);
    WOLFSSH_UNUSED(authData);
    WOLFSSH_UNUSED(ctx);

    return WOLFSSH_USERAUTH_REJECTED;
}


/* A rejected authentication owes the peer a USERAUTH_FAILURE, RFC 4252
 * section 5.1. Below the auth-failure cap nothing queues a disconnect to
 * drag the buffer out, and authentication never completed so there is no
 * channel: teardown is the only thing left that can push the reply. */
static void TestShutdownFlushesQueuedUserAuthFailure(void)
{
    ChannelOpenHarness harness;
    byte in[128];
    word32 inSz;

    inSz = BuildUserAuthPasswordRequest("alice", "pw", in, sizeof(in));

    InitUserAuthHarness(&harness, in, inSz);
    wolfSSH_SetUserAuth(harness.ctx, RejectUserAuthCb);
    wolfSSH_SetIOSend(harness.ctx, MemSendWantWrite);

    /* The failure is bundled, then the socket refuses it. */
    MemSendWantWriteCount = 1;
    AssertIntEQ(DoReceive(harness.ssh), WS_FATAL_ERROR);
    AssertIntEQ(harness.ssh->error, WS_USER_AUTH_E);
    AssertIntEQ(harness.io.outSz, 0);
    AssertTrue(wolfSSH_OutputPending(harness.ssh));

    /* Neither of the two things that would have flushed it anyway. */
    AssertFalse(harness.ssh->disconnectTxd);
    AssertNull(harness.ssh->channelList);

    /* The socket takes bytes now, so only the gate stands between the
     * queued failure and the peer. */
    AssertIntEQ(wolfSSH_shutdown(harness.ssh), WS_CHANNEL_CLOSED);
    AssertFalse(wolfSSH_OutputPending(harness.ssh));

    /* The failure, and nothing bundled behind it. */
    AssertIntEQ(ParseMsgId(harness.io.out, harness.io.outSz),
            MSGID_USERAUTH_FAILURE);
    AssertIntEQ(harness.io.outSz,
            NextPacketOffset(harness.io.out, harness.io.outSz));

    FreeChannelOpenHarness(&harness);
}

#endif /* !NO_WOLFSSH_SERVER */


#ifndef NO_WOLFSSH_CLIENT
/* DoChannelClose() retires the channel once the close is bundled, so a close
 * the socket refused is left with no channel to carry the retry. Teardown
 * still owes the peer that close, RFC 4254 section 5.3. */
static void TestShutdownFlushesQueuedChannelClose(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    MemIo io;
    byte in[128];
    byte out[512];
    word32 inSz;
    word32 channelId;
    word32 closeOff;

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    AssertNotNull(ctx);

    wolfSSH_SetIORecv(ctx, MemRecv);
    wolfSSH_SetIOSend(ctx, MemSendWantWrite);

    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AddSessionChannel(ssh);
    channelId = ssh->channelList->channel;
    /* Past userauth, or the message filter turns the close away and the
     * wire checks below prove nothing. */
    ssh->connectState = CONNECT_SERVER_USERAUTH_ACCEPT_DONE;

    inSz = BuildChannelClosePacket(channelId, in, sizeof(in));
    MemIoInit(&io, in, inSz, out, sizeof(out));
    wolfSSH_SetIOReadCtx(ssh, &io);
    wolfSSH_SetIOWriteCtx(ssh, &io);

    /* Our EOF and close answer the peer's close. Refuse both sends, or the
     * second one carries the first out with it. */
    MemSendWantWriteCount = 2;
    AssertIntEQ(DoReceive(ssh), WS_CHANNEL_CLOSED);
    AssertIntEQ(io.outSz, 0);
    AssertTrue(wolfSSH_OutputPending(ssh));

    /* The channel that would have retried the send is already gone. */
    AssertNull(ssh->channelList);
    AssertFalse(ssh->disconnectTxd);

    AssertIntEQ(wolfSSH_shutdown(ssh), WS_CHANNEL_CLOSED);
    AssertFalse(wolfSSH_OutputPending(ssh));

    /* Both halves reached the peer, EOF ahead of the close, and nothing
     * else: the two packets account for every byte written. */
    AssertIntEQ(ParseMsgId(out, io.outSz), MSGID_CHANNEL_EOF);
    closeOff = NextPacketOffset(out, io.outSz);
    AssertIntEQ(ParseMsgId(out + closeOff, io.outSz - closeOff),
            MSGID_CHANNEL_CLOSE);
    AssertIntEQ(io.outSz,
            closeOff + NextPacketOffset(out + closeOff, io.outSz - closeOff));

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}
#endif /* !NO_WOLFSSH_CLIENT */


/* One copy each of the channel data and the three teardown messages, in
 * order, accounting for every byte written. */
static WS_MAYBE_UNUSED void AssertDataThenTeardownOnWire(const byte* out,
        word32 outSz)
{
    word32 eofOff;
    word32 reqOff;
    word32 closeOff;

    AssertIntEQ(ParseMsgId(out, outSz), MSGID_CHANNEL_DATA);
    eofOff = NextPacketOffset(out, outSz);
    AssertIntEQ(ParseMsgId(out + eofOff, outSz - eofOff), MSGID_CHANNEL_EOF);
    reqOff = eofOff + NextPacketOffset(out + eofOff, outSz - eofOff);
    AssertIntEQ(ParseMsgId(out + reqOff, outSz - reqOff),
            MSGID_CHANNEL_REQUEST);
    closeOff = reqOff + NextPacketOffset(out + reqOff, outSz - reqOff);
    AssertIntEQ(ParseMsgId(out + closeOff, outSz - closeOff),
            MSGID_CHANNEL_CLOSE);
    AssertIntEQ(outSz,
            closeOff + NextPacketOffset(out + closeOff, outSz - closeOff));
}


#ifndef NO_WOLFSSH_CLIENT
/* The flush is no longer tied to a disconnect, so it can fire on a live
 * session with the channel still listed and then short-send itself. The
 * teardown sends bundle in behind bytes the socket has not taken, and the
 * caller has to come back: the retry owes the peer the rest of the buffer
 * and not a second copy of the EOF and close. */
static void TestShutdownFlushShortSendsWithChannel(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    WOLFSSH_CHANNEL* channel;
    MemIo io;
    byte out[1024];
    byte data[32];

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    AssertNotNull(ctx);

    wolfSSH_SetIORecv(ctx, MemRecv);
    wolfSSH_SetIOSend(ctx, MemSendWantWrite);

    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AddSessionChannel(ssh);
    channel = ssh->channelList;
    ssh->connectState = CONNECT_SERVER_USERAUTH_ACCEPT_DONE;

    MemIoInit(&io, NULL, 0, out, sizeof(out));
    wolfSSH_SetIOReadCtx(ssh, &io);
    wolfSSH_SetIOWriteCtx(ssh, &io);

    /* Channel data the socket will not take, on a session that is neither
     * disconnected nor out of channels. */
    WMEMSET(data, 'x', sizeof(data));
    MemSendWantWriteCount = 5;
    AssertIntEQ(wolfSSH_stream_send(ssh, data, sizeof(data)),
            (int)sizeof(data));
    AssertIntEQ(wolfSSH_get_error(ssh), WS_WANT_WRITE);
    AssertTrue(wolfSSH_OutputPending(ssh));
    AssertFalse(ssh->disconnected);
    AssertNotNull(ssh->channelList);

    /* The flush and all three teardown sends are refused, so the unfinished
     * flush owns the return and the whole teardown is still queued. */
    AssertIntEQ(wolfSSH_shutdown(ssh), WS_WANT_WRITE);
    AssertIntEQ(io.outSz, 0);
    AssertTrue(wolfSSH_OutputPending(ssh));
    AssertIntEQ(MemSendWantWriteCount, 0);

    /* Bundled counts as sent, so the retry must not emit them again. The
     * list comes first: a channel retired here would be freed, and the
     * reads below it would be of freed memory. */
    AssertNotNull(ssh->channelList);
    AssertTrue(channel->eofTxd);
    AssertTrue(channel->closeTxd);

    /* The socket takes bytes now. The retry drains what was queued and
     * lands on the wait for the peer's close, not on a stale want-write
     * for a buffer that is already empty. */
    AssertIntEQ(wolfSSH_shutdown(ssh), WS_FATAL_ERROR);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_WANT_READ);
    AssertFalse(wolfSSH_OutputPending(ssh));

    /* One copy of each, in order, accounting for every byte written. */
    AssertDataThenTeardownOnWire(out, io.outSz);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}


/* The retry's own flush can short-send too, with the teardown already
 * bundled and the channel still listed, waiting on the peer's close. The
 * worker then has nothing to read, and a want-read is the wrong answer: the
 * peer cannot reply to a close it has not finished receiving, so the bytes
 * still queued are what the caller has to come back for. */
static void TestShutdownRetryFlushShortSendsWithChannel(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    WOLFSSH_CHANNEL* channel;
    MemIo io;
    byte out[1024];
    byte data[32];

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    AssertNotNull(ctx);

    wolfSSH_SetIORecv(ctx, MemRecv);
    wolfSSH_SetIOSend(ctx, MemSendWantWrite);

    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AddSessionChannel(ssh);
    channel = ssh->channelList;
    ssh->connectState = CONNECT_SERVER_USERAUTH_ACCEPT_DONE;

    MemIoInit(&io, NULL, 0, out, sizeof(out));
    wolfSSH_SetIOReadCtx(ssh, &io);
    wolfSSH_SetIOWriteCtx(ssh, &io);

    WMEMSET(data, 'x', sizeof(data));
    MemSendWantWriteCount = 5;
    AssertIntEQ(wolfSSH_stream_send(ssh, data, sizeof(data)),
            (int)sizeof(data));
    AssertIntEQ(wolfSSH_shutdown(ssh), WS_WANT_WRITE);
    AssertIntEQ(io.outSz, 0);
    AssertNotNull(ssh->channelList);
    AssertTrue(channel->closeTxd);

    /* The retry's flush is refused as well. Nothing else in the call can
     * carry the bytes: the teardown is skipped as already sent, and the
     * worker has nothing to read. */
    MemSendWantWriteCount = 1;
    AssertIntEQ(wolfSSH_shutdown(ssh), WS_WANT_WRITE);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_WANT_WRITE);
    AssertTrue(wolfSSH_OutputPending(ssh));
    AssertIntEQ(io.outSz, 0);
    AssertNotNull(ssh->channelList);

    /* The socket takes bytes now: the queue drains and the call lands on
     * the wait for the peer's close. */
    AssertIntEQ(wolfSSH_shutdown(ssh), WS_FATAL_ERROR);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_WANT_READ);
    AssertFalse(wolfSSH_OutputPending(ssh));
    AssertDataThenTeardownOnWire(out, io.outSz);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}


/* The flush can also be the only short send: the socket takes the EOF, and
 * the bytes it was queued behind go out with it. That settles the write the
 * flush was owed, so the return belongs to the teardown, not to a stale
 * WS_WANT_WRITE for a buffer that is already empty. */
static void TestShutdownFlushSettledByTeardown(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    WOLFSSH_CHANNEL* channel;
    MemIo io;
    byte out[1024];
    byte data[32];

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    AssertNotNull(ctx);

    wolfSSH_SetIORecv(ctx, MemRecv);
    wolfSSH_SetIOSend(ctx, MemSendWantWrite);

    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AddSessionChannel(ssh);
    channel = ssh->channelList;
    ssh->connectState = CONNECT_SERVER_USERAUTH_ACCEPT_DONE;

    MemIoInit(&io, NULL, 0, out, sizeof(out));
    wolfSSH_SetIOReadCtx(ssh, &io);
    wolfSSH_SetIOWriteCtx(ssh, &io);

    /* The data send and the flush are refused; the EOF behind them is not. */
    WMEMSET(data, 'x', sizeof(data));
    MemSendWantWriteCount = 2;
    AssertIntEQ(wolfSSH_stream_send(ssh, data, sizeof(data)),
            (int)sizeof(data));
    AssertIntEQ(wolfSSH_get_error(ssh), WS_WANT_WRITE);
    AssertTrue(wolfSSH_OutputPending(ssh));

    /* Everything went out on the EOF send, and the call lands on the wait
     * for the peer's close. */
    AssertIntEQ(wolfSSH_shutdown(ssh), WS_FATAL_ERROR);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_WANT_READ);
    AssertIntEQ(MemSendWantWriteCount, 0);
    AssertFalse(wolfSSH_OutputPending(ssh));
    AssertNotNull(ssh->channelList);
    AssertTrue(channel->eofTxd);
    AssertTrue(channel->closeTxd);

    AssertDataThenTeardownOnWire(out, io.outSz);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}
#endif /* !NO_WOLFSSH_CLIENT */


/* A reset leaves the output buffer intact, so a flush that short-sent still
 * reads as owed after the teardown send behind it hit the reset. That send
 * holds the real reason the session is over, and it is what the caller has
 * to see: a stale want-write sends them back to wait on a socket that is
 * never going to take the rest. */
static int MemSendResetAfterCount;

static WS_MAYBE_UNUSED int MemSendWantWriteThenReset(WOLFSSH* ssh, void* buf,
        word32 sz,
        void* ctx)
{
    WOLFSSH_UNUSED(ssh);
    WOLFSSH_UNUSED(buf);
    WOLFSSH_UNUSED(sz);
    WOLFSSH_UNUSED(ctx);

    if (MemSendResetAfterCount > 0) {
        MemSendResetAfterCount--;
        return WS_CBIO_ERR_WANT_WRITE;
    }
    return WS_CBIO_ERR_CONN_RST;
}

#ifndef NO_WOLFSSH_CLIENT
static void TestShutdownResetOutranksFlush(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    MemIo io;
    byte out[1024];
    byte data[32];

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    AssertNotNull(ctx);

    wolfSSH_SetIORecv(ctx, MemRecv);
    wolfSSH_SetIOSend(ctx, MemSendWantWriteThenReset);

    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AddSessionChannel(ssh);
    ssh->connectState = CONNECT_SERVER_USERAUTH_ACCEPT_DONE;

    MemIoInit(&io, NULL, 0, out, sizeof(out));
    wolfSSH_SetIOReadCtx(ssh, &io);
    wolfSSH_SetIOWriteCtx(ssh, &io);

    /* The data send and the flush are refused; the peer resets the
     * connection under the teardown sends that follow. */
    WMEMSET(data, 'x', sizeof(data));
    MemSendResetAfterCount = 2;
    AssertIntEQ(wolfSSH_stream_send(ssh, data, sizeof(data)),
            (int)sizeof(data));
    AssertIntEQ(wolfSSH_get_error(ssh), WS_WANT_WRITE);
    AssertTrue(wolfSSH_OutputPending(ssh));

    /* The reset is the answer, not the write the flush is still owed for. */
    AssertIntEQ(wolfSSH_shutdown(ssh), WS_SOCKET_ERROR_E);
    AssertTrue(ssh->connReset);
    AssertIntEQ(io.outSz, 0);

    /* Nothing left to take those bytes, so a retry says so too rather than
     * handing back another want-write for a buffer that cannot drain. */
    AssertTrue(wolfSSH_OutputPending(ssh));
    AssertIntEQ(wolfSSH_shutdown(ssh), WS_SOCKET_ERROR_E);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}
#endif /* !NO_WOLFSSH_CLIENT */


/* The highwater callback is the application's, and its return propagates out
 * of wolfSSH_SendPacket(). A mark firing on the disconnect packet must not
 * fail a send that went out fine, whoever owns the callback. */
static WS_MAYBE_UNUSED int RekeyingHighwaterCb(byte side, void* ctx)
{
    WOLFSSH* ssh = (WOLFSSH*)ctx;

    WOLFSSH_UNUSED(side);
    return wolfSSH_TriggerKeyExchange(ssh);
}

#ifndef NO_WOLFSSH_CLIENT
static void TestAppHighwaterQuietAfterDisconnect(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    MemIo io;
    byte out[256];

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    AssertNotNull(ctx);

    wolfSSH_SetIORecv(ctx, MemRecv);
    wolfSSH_SetIOSend(ctx, MemSend);
    /* Low enough that the disconnect packet trips it. */
    wolfSSH_SetHighwaterCb(ctx, 1, RekeyingHighwaterCb);

    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AddSessionChannel(ssh);
    wolfSSH_SetHighwaterCtx(ssh, ssh);
    ssh->connectState = CONNECT_SERVER_USERAUTH_ACCEPT_DONE;

    MemIoInit(&io, NULL, 0, out, sizeof(out));
    wolfSSH_SetIOReadCtx(ssh, &io);
    wolfSSH_SetIOWriteCtx(ssh, &io);

    AssertIntEQ(wolfSSH_SendDisconnect(ssh, WOLFSSH_DISCONNECT_BY_APPLICATION),
            WS_SUCCESS);
    AssertTrue(io.outSz > 0);
    AssertIntEQ(ssh->isKeying, 0);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}


/* A disconnect left queued by a short send still has to reach the peer.
 * The gate refuses new traffic, not a flush of what is already bundled. */
static void TestQueuedDisconnectFlushes(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    MemIo io;
    byte out[256];
    word32 sentSz;
    int ret;

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    AssertNotNull(ctx);

    wolfSSH_SetIORecv(ctx, MemRecv);
    wolfSSH_SetIOSend(ctx, MemSendWantWrite);

    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AddSessionChannel(ssh);
    ssh->connectState = CONNECT_SERVER_USERAUTH_ACCEPT_DONE;

    MemIoInit(&io, NULL, 0, out, sizeof(out));
    wolfSSH_SetIOReadCtx(ssh, &io);
    wolfSSH_SetIOWriteCtx(ssh, &io);

    MemSendWantWriteCount = 1;
    ret = wolfSSH_SendDisconnect(ssh, WOLFSSH_DISCONNECT_BY_APPLICATION);
    AssertIntEQ(ret, WS_WANT_WRITE);
    AssertTrue(ssh->disconnected);
    AssertIntEQ(io.outSz, 0);
    AssertTrue(wolfSSH_OutputPending(ssh));

    /* Calling again retries the queued packet rather than refusing it. */
    ret = wolfSSH_SendDisconnect(ssh, WOLFSSH_DISCONNECT_BY_APPLICATION);
    AssertIntEQ(ret, WS_SUCCESS);
    AssertFalse(wolfSSH_OutputPending(ssh));
    AssertTrue(io.outSz > 0);
    /* Unencrypted framing: length, padding length, then the message ID. */
    AssertIntEQ(out[LENGTH_SZ + 1], MSGID_DISCONNECT);
    sentSz = io.outSz;

    /* Nothing queued now, so a second disconnect is refused as before. */
    ret = wolfSSH_SendDisconnect(ssh, WOLFSSH_DISCONNECT_BY_APPLICATION);
    AssertIntEQ(ret, WS_FATAL_ERROR);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_DISCONNECT);
    AssertIntEQ(io.outSz, sentSz);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}


/* wolfSSH_shutdown() after a short disconnect send: no teardown on the wire,
 * but the queued disconnect goes out. */
static void TestShutdownFlushesQueuedDisconnect(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    WOLFSSH_CHANNEL* channel;
    MemIo io;
    byte out[256];
    int ret;

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    AssertNotNull(ctx);

    wolfSSH_SetIORecv(ctx, MemRecv);
    wolfSSH_SetIOSend(ctx, MemSendWantWrite);

    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AddSessionChannel(ssh);
    channel = ssh->channelList;
    ssh->connectState = CONNECT_SERVER_USERAUTH_ACCEPT_DONE;

    MemIoInit(&io, NULL, 0, out, sizeof(out));
    wolfSSH_SetIOReadCtx(ssh, &io);
    wolfSSH_SetIOWriteCtx(ssh, &io);

    MemSendWantWriteCount = 1;
    AssertIntEQ(wolfSSH_SendDisconnect(ssh, WOLFSSH_DISCONNECT_BY_APPLICATION),
            WS_WANT_WRITE);
    AssertIntEQ(io.outSz, 0);

    ret = wolfSSH_shutdown(ssh);
    AssertIntEQ(ret, WS_SUCCESS);
    AssertFalse(wolfSSH_OutputPending(ssh));
    AssertIntEQ(out[LENGTH_SZ + 1], MSGID_DISCONNECT);

    /* The disconnect, and only the disconnect. */
    AssertIntEQ(channel->eofTxd, 0);
    AssertIntEQ(channel->closeTxd, 0);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}


/* A rekey that the peer abandons with a DISCONNECT never completes: only
 * NEWKEYS clears isKeying, and nothing more arrives. The read calls test
 * isKeying first, so they report WS_REKEYING forever and the caller's
 * "keep turning the crank" branch spins for the life of the connection.
 * A dead session outranks a rekey that can no longer finish. */
static void TestDisconnectOutranksRekey(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    WOLFSSH_CHANNEL* channel;
    MemIo io;
    byte in[128];
    byte out[256];
    byte payload[32];
    byte data[64];
    word32 inSz;
    int ret;

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    AssertNotNull(ctx);

    wolfSSH_SetIORecv(ctx, MemRecv);
    wolfSSH_SetIOSend(ctx, MemSend);

    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AddSessionChannel(ssh);
    channel = ssh->channelList;
    ssh->connectState = CONNECT_SERVER_USERAUTH_ACCEPT_DONE;

    /* Channel data that arrived before the rekey started. */
    WMEMSET(payload, 'a', sizeof(payload));
    AssertIntEQ(ChannelPutData(channel, payload, sizeof(payload)), WS_SUCCESS);

    /* The peer's KEXINIT, the way DoKexInit records it. */
    ssh->isKeying |= WOLFSSH_PEER_IS_KEYING;

    /* DISCONNECT is a transport-generic message, so the rekey filter in
     * IsMessageAllowed() lets it through. */
    inSz = BuildDisconnectPacket(WOLFSSH_DISCONNECT_BY_APPLICATION,
            in, sizeof(in));
    MemIoInit(&io, in, inSz, out, sizeof(out));
    wolfSSH_SetIOReadCtx(ssh, &io);
    wolfSSH_SetIOWriteCtx(ssh, &io);

    AssertIntEQ(DoReceive(ssh), WS_FATAL_ERROR);
    AssertTrue(ssh->disconnected);
    /* The rekey is stuck: no NEWKEYS is ever coming. */
    AssertTrue(ssh->isKeying != 0);
    io.outSz = 0;

    /* What arrived before the disconnect is still the caller's. */
    ret = wolfSSH_stream_peek(ssh, data, sizeof(data));
    AssertIntEQ(ret, (int)sizeof(payload));
    ret = wolfSSH_stream_read(ssh, data, sizeof(data));
    AssertIntEQ(ret, (int)sizeof(payload));

    /* Drained, so both report the disconnect instead of a rekey that will
     * never finish. */
    ret = wolfSSH_stream_peek(ssh, data, sizeof(data));
    AssertIntEQ(ret, WS_FATAL_ERROR);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_DISCONNECT);
    ret = wolfSSH_stream_read(ssh, data, sizeof(data));
    AssertIntEQ(ret, WS_FATAL_ERROR);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_DISCONNECT);

    /* The drain stayed quiet, as it does outside a rekey. */
    AssertIntEQ(io.outSz, 0);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}


/* wolfSSH_worker() is the other drive loop, and the one the SFTP and SCP
 * layers turn. Once the session is over it has nothing to drive: the
 * dispatch is skipped, so a post-disconnect message would leave
 * ssh->error at WS_SUCCESS and the worker would keep reporting a healthy
 * session for as long as the peer talks. It also outranks a rekey the peer
 * abandoned, which only NEWKEYS could clear. RFC 4253 section 11.1. */
static void TestWorkerReportsDisconnect(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    MemIo io;
    byte in[256];
    byte out[256];
    word32 inSz;
    word32 idx;

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    AssertNotNull(ctx);

    wolfSSH_SetIORecv(ctx, MemRecv);
    wolfSSH_SetIOSend(ctx, MemSend);

    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AddSessionChannel(ssh);
    ssh->connectState = CONNECT_SERVER_USERAUTH_ACCEPT_DONE;

    /* The peer's KEXINIT, the way DoKexInit records it. Nothing clears it
     * after the disconnect below, so it latches for the session. */
    ssh->isKeying |= WOLFSSH_PEER_IS_KEYING;

    /* The peer's disconnect, then a message behind it. An IGNORE draws no
     * reply of its own, so what goes out can only come from the worker. */
    idx = BuildDisconnectPacket(WOLFSSH_DISCONNECT_BY_APPLICATION,
            in, sizeof(in));
    inSz = idx + BuildPacket(MSGID_IGNORE, in + idx, sizeof(in) - idx);
    MemIoInit(&io, in, inSz, out, sizeof(out));
    wolfSSH_SetIOReadCtx(ssh, &io);
    wolfSSH_SetIOWriteCtx(ssh, &io);

    /* Queued output, so the flush on this pass has something to push. */
    ssh->outputBuffer.length = 1;
    ssh->outputBuffer.idx = 0;
    ssh->outputBuffer.buffer[0] = 0;

    AssertIntEQ(wolfSSH_worker(ssh, NULL), WS_FATAL_ERROR);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_DISCONNECT);
    AssertTrue(ssh->disconnected);
    AssertTrue(ssh->isKeying != 0);

    /* The queued byte stays put: the session ended on this very pass. */
    AssertIntEQ(io.outSz, 0);
    AssertTrue(wolfSSH_OutputPending(ssh));

    /* The message behind it is still queued, and every further pass reports
     * the disconnect rather than the WS_SUCCESS of a skipped dispatch or the
     * WS_REKEYING of a rekey that cannot finish. */
    AssertIntEQ(wolfSSH_worker(ssh, NULL), WS_FATAL_ERROR);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_DISCONNECT);
    AssertIntEQ(wolfSSH_worker(ssh, NULL), WS_FATAL_ERROR);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_DISCONNECT);

    /* Nothing went out on any of them. */
    AssertIntEQ(io.outSz, 0);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}
#endif /* !NO_WOLFSSH_CLIENT */



#ifndef NO_WOLFSSH_SERVER

/* wolfSSH_accept() drives the handshake, so a session that is already over
 * must stop it the way it stops every other sender. The short-send case is
 * the sharp one: the pending-send block at the top would push out a
 * disconnect left queued by a short send and then count it as the handshake
 * message the state machine was waiting for. RFC 4253 section 11.1. */
static void TestDisconnectGatesAccept(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    MemIo io;
    byte in[128];
    byte out[512];
    word32 inSz;
    word32 quietSz;
    byte state;
    int ret;

    /* A local disconnect leaves ssh->error clear, so the "in error state"
     * test in wolfSSH_accept() never sees it. */
    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    AssertNotNull(ctx);
    wolfSSH_SetIORecv(ctx, MemRecv);
    wolfSSH_SetIOSend(ctx, MemSend);

    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AddSessionChannel(ssh);
    /* Not one of the states wolfSSH_accept() holds back, so an unwanted
     * advance shows up in the assertions below. */
    ssh->acceptState = ACCEPT_SERVER_USERAUTH_SENT;

    MemIoInit(&io, NULL, 0, out, sizeof(out));
    wolfSSH_SetIOReadCtx(ssh, &io);
    wolfSSH_SetIOWriteCtx(ssh, &io);

    AssertIntEQ(wolfSSH_SendDisconnect(ssh, WOLFSSH_DISCONNECT_BY_APPLICATION),
            WS_SUCCESS);
    AssertTrue(ssh->disconnected);
    AssertIntEQ(wolfSSH_get_error(ssh), 0);
    quietSz = io.outSz;
    state = ssh->acceptState;

    ret = wolfSSH_accept(ssh);
    AssertIntEQ(ret, WS_FATAL_ERROR);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_DISCONNECT);
    /* No handshake packet, and the state machine did not move. */
    AssertIntEQ(io.outSz, quietSz);
    AssertIntEQ(ssh->acceptState, state);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);

    /* Our disconnect short-sends, so it is sitting in the output buffer
     * with a flush owed. wolfSSH_shutdown() and wolfSSH_SendDisconnect()
     * own that flush; wolfSSH_accept() must leave it alone. */
    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    AssertNotNull(ctx);
    wolfSSH_SetIORecv(ctx, MemRecv);
    wolfSSH_SetIOSend(ctx, MemSendWantWrite);

    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AddSessionChannel(ssh);
    /* Not one of the states wolfSSH_accept() holds back, so an unwanted
     * advance shows up in the assertions below. */
    ssh->acceptState = ACCEPT_SERVER_USERAUTH_SENT;

    MemIoInit(&io, NULL, 0, out, sizeof(out));
    wolfSSH_SetIOReadCtx(ssh, &io);
    wolfSSH_SetIOWriteCtx(ssh, &io);

    MemSendWantWriteCount = 1;
    AssertIntEQ(wolfSSH_SendDisconnect(ssh, WOLFSSH_DISCONNECT_BY_APPLICATION),
            WS_WANT_WRITE);
    AssertTrue(ssh->disconnected);
    AssertTrue(ssh->disconnectTxd);
    AssertTrue(wolfSSH_OutputPending(ssh));
    AssertIntEQ(io.outSz, 0);
    state = ssh->acceptState;

    ret = wolfSSH_accept(ssh);
    AssertIntEQ(ret, WS_FATAL_ERROR);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_DISCONNECT);
    /* Still queued, and not mistaken for the awaited handshake message. */
    AssertIntEQ(io.outSz, 0);
    AssertTrue(wolfSSH_OutputPending(ssh));
    AssertIntEQ(ssh->acceptState, state);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);

    /* The peer's disconnect latches WS_DISCONNECT, which the error-state
     * test below the gate used to answer with WS_INVALID_STATE_E. */
    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    AssertNotNull(ctx);
    wolfSSH_SetIORecv(ctx, MemRecv);
    wolfSSH_SetIOSend(ctx, MemSend);

    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AddSessionChannel(ssh);
    ssh->acceptState = ACCEPT_SERVER_USERAUTH_SENT;

    inSz = BuildDisconnectPacket(WOLFSSH_DISCONNECT_BY_APPLICATION,
            in, sizeof(in));
    MemIoInit(&io, in, inSz, out, sizeof(out));
    wolfSSH_SetIOReadCtx(ssh, &io);
    wolfSSH_SetIOWriteCtx(ssh, &io);

    AssertIntEQ(DoReceive(ssh), WS_FATAL_ERROR);
    AssertTrue(ssh->disconnected);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_DISCONNECT);
    quietSz = io.outSz;
    state = ssh->acceptState;

    ret = wolfSSH_accept(ssh);
    AssertIntEQ(ret, WS_FATAL_ERROR);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_DISCONNECT);
    AssertIntEQ(io.outSz, quietSz);
    AssertIntEQ(ssh->acceptState, state);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}

#endif /* !NO_WOLFSSH_SERVER */


#ifndef NO_WOLFSSH_CLIENT

/* The same gate on the client's driver, which has no error-state test of
 * its own. Split from the accept test so a single-sided build keeps the
 * coverage that applies to it. */
static void TestDisconnectGatesConnect(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    MemIo io;
    byte in[128];
    byte out[512];
    word32 inSz;
    byte state;
    int ret;

    /* wolfSSH_connect() has no error-state test of its own, so it reaches
     * the state machine after a disconnect from either side. */
    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    AssertNotNull(ctx);
    wolfSSH_SetIORecv(ctx, MemRecv);
    wolfSSH_SetIOSend(ctx, MemSendWantWrite);

    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AddSessionChannel(ssh);
    ssh->connectState = CONNECT_SERVER_USERAUTH_ACCEPT_DONE;

    MemIoInit(&io, NULL, 0, out, sizeof(out));
    wolfSSH_SetIOReadCtx(ssh, &io);
    wolfSSH_SetIOWriteCtx(ssh, &io);

    MemSendWantWriteCount = 1;
    AssertIntEQ(wolfSSH_SendDisconnect(ssh, WOLFSSH_DISCONNECT_BY_APPLICATION),
            WS_WANT_WRITE);
    AssertTrue(ssh->disconnected);
    AssertTrue(wolfSSH_OutputPending(ssh));
    AssertIntEQ(io.outSz, 0);
    state = ssh->connectState;

    ret = wolfSSH_connect(ssh);
    AssertIntEQ(ret, WS_FATAL_ERROR);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_DISCONNECT);
    AssertIntEQ(io.outSz, 0);
    AssertTrue(wolfSSH_OutputPending(ssh));
    AssertIntEQ(ssh->connectState, state);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);

    /* The peer's disconnect reaches the same gate. */
    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    AssertNotNull(ctx);
    wolfSSH_SetIORecv(ctx, MemRecv);
    wolfSSH_SetIOSend(ctx, MemSend);

    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AddSessionChannel(ssh);
    ssh->connectState = CONNECT_SERVER_USERAUTH_ACCEPT_DONE;

    inSz = BuildDisconnectPacket(WOLFSSH_DISCONNECT_BY_APPLICATION,
            in, sizeof(in));
    MemIoInit(&io, in, inSz, out, sizeof(out));
    wolfSSH_SetIOReadCtx(ssh, &io);
    wolfSSH_SetIOWriteCtx(ssh, &io);

    AssertIntEQ(DoReceive(ssh), WS_FATAL_ERROR);
    AssertTrue(ssh->disconnected);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_DISCONNECT);
    state = ssh->connectState;

    ret = wolfSSH_connect(ssh);
    AssertIntEQ(ret, WS_FATAL_ERROR);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_DISCONNECT);
    AssertIntEQ(io.outSz, 0);
    AssertIntEQ(ssh->connectState, state);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}

#endif /* !NO_WOLFSSH_CLIENT */


#ifndef NO_WOLFSSH_CLIENT
/* The public senders sit behind the disconnect gate, but the replies the
 * library builds in answer to inbound traffic did not. A channel close
 * draws an EOF and a close of ours out of DoChannelClose(), and a channel
 * open a confirmation or a failure out of DoChannelOpen(); on a session
 * that is already over, none of that may reach the peer. RFC 4253
 * section 11.1. */
static void TestDisconnectSilencesInboundReplies(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    WOLFSSH_CHANNEL* channel;
    MemIo io;
    byte in[256];
    byte out[512];
    word32 inSz;
    word32 quietSz;
    word32 channelId;

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    AssertNotNull(ctx);

    wolfSSH_SetIORecv(ctx, MemRecv);
    wolfSSH_SetIOSend(ctx, MemSend);

    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AddSessionChannel(ssh);
    channel = ssh->channelList;
    channelId = channel->channel;
    /* Past userauth, or the message filter turns the inbound messages away
     * on its own and the wire check below proves nothing. */
    ssh->connectState = CONNECT_SERVER_USERAUTH_ACCEPT_DONE;

    inSz = BuildChannelClosePacket(channelId, in, sizeof(in));
    MemIoInit(&io, in, inSz, out, sizeof(out));
    wolfSSH_SetIOReadCtx(ssh, &io);
    wolfSSH_SetIOWriteCtx(ssh, &io);

    /* Our own disconnect goes out first, and is the last thing that may. */
    AssertIntEQ(wolfSSH_SendDisconnect(ssh, WOLFSSH_DISCONNECT_BY_APPLICATION),
            WS_SUCCESS);
    AssertTrue(ssh->disconnected);
    quietSz = io.outSz;
    AssertTrue(quietSz > 0);

    /* The peer's close arrives anyway: a caller's own wolfSSH_worker() loop
     * still reads after a disconnect, and shutdown's pump can find packets
     * queued behind the peer's DISCONNECT. A skipped packet
     * is not an error; assert that, so the quiet-wire checks below cannot
     * pass on a receive that never reached DoPacket(). */
    AssertIntEQ(DoReceive(ssh), WS_SUCCESS);

    /* No EOF and no close went out, and the handler never ran, so the
     * channel it would have torn down is still on the list. */
    AssertIntEQ(io.outSz, quietSz);
    AssertNotNull(ssh->channelList);
    AssertIntEQ(ssh->channelList->channel, channelId);
    AssertFalse(channel->eofTxd);
    AssertFalse(channel->closeTxd);

    /* A channel open is the other half: it answers with a confirmation or
     * a failure, and neither may go out now. */
    inSz = BuildChannelOpenPacket("session", 99, 1024, 1024, NULL, 0,
            in, sizeof(in));
    MemIoInit(&io, in, inSz, out, sizeof(out));
    io.outSz = quietSz;
    wolfSSH_SetIOReadCtx(ssh, &io);
    wolfSSH_SetIOWriteCtx(ssh, &io);

    AssertIntEQ(DoReceive(ssh), WS_SUCCESS);
    AssertIntEQ(io.outSz, quietSz);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}


/* Skipping the dispatch is all the gate does: the frame advance steps over
 * the whole packet on its own, so a packet behind a skipped one is still
 * found where it should be. And a DISCONNECT is not skipped -- DoDisconnect()
 * sends nothing, and it is what latches WS_DISCONNECT for the caller, so
 * swallowing the peer's would report a live session on a dead one. */
static void TestDisconnectKeepsStreamInStep(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    WOLFSSH_CHANNEL* channel;
    MemIo io;
    byte in[256];
    byte out[512];
    word32 inSz;
    word32 quietSz;
    word32 channelId;

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    AssertNotNull(ctx);

    wolfSSH_SetIORecv(ctx, MemRecv);
    wolfSSH_SetIOSend(ctx, MemSend);

    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AddSessionChannel(ssh);
    channel = ssh->channelList;
    channelId = channel->channel;
    ssh->connectState = CONNECT_SERVER_USERAUTH_ACCEPT_DONE;

    /* A channel close for the gate to skip, with the peer's disconnect behind
     * it in the same read. */
    inSz = BuildChannelClosePacket(channelId, in, sizeof(in));
    inSz += BuildDisconnectPacket(WOLFSSH_DISCONNECT_BY_APPLICATION,
            in + inSz, (word32)sizeof(in) - inSz);
    MemIoInit(&io, in, inSz, out, sizeof(out));
    wolfSSH_SetIOReadCtx(ssh, &io);
    wolfSSH_SetIOWriteCtx(ssh, &io);

    /* Ours goes out first, and is the last thing that may. */
    AssertIntEQ(wolfSSH_SendDisconnect(ssh, WOLFSSH_DISCONNECT_BY_APPLICATION),
            WS_SUCCESS);
    AssertTrue(ssh->disconnected);
    quietSz = io.outSz;
    AssertTrue(quietSz > 0);

    /* The close is skipped, so no reply and the channel stays. */
    AssertIntEQ(DoReceive(ssh), WS_SUCCESS);
    AssertIntEQ(io.outSz, quietSz);
    AssertNotNull(ssh->channelList);
    AssertIntEQ(ssh->channelList->channel, channelId);
    AssertFalse(channel->eofTxd);
    AssertFalse(channel->closeTxd);

    /* The disconnect behind it decodes and latches, and still answers
     * nothing. */
    AssertIntEQ(DoReceive(ssh), WS_FATAL_ERROR);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_DISCONNECT);
    AssertIntEQ(io.outSz, quietSz);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}


/* Skipping the dispatch drops what arrives, it does not queue it: the gate
 * covers inbound data, not only replies. A caller that can no longer send has
 * nothing to do with it. Pinned because the read path still hands back data
 * that arrived before the disconnect, and the two are easy to confuse. */
static void TestDisconnectDropsLateChannelData(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    MemIo io;
    byte in[256];
    byte out[512];
    byte buf[32];
    word32 inSz;
    word32 channelId;

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    AssertNotNull(ctx);

    wolfSSH_SetIORecv(ctx, MemRecv);
    wolfSSH_SetIOSend(ctx, MemSend);

    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AddSessionChannel(ssh);
    channelId = ssh->channelList->channel;
    ssh->connectState = CONNECT_SERVER_USERAUTH_ACCEPT_DONE;

    inSz = BuildChannelDataPacket(channelId, "late", in, sizeof(in));
    MemIoInit(&io, in, inSz, out, sizeof(out));
    wolfSSH_SetIOReadCtx(ssh, &io);
    wolfSSH_SetIOWriteCtx(ssh, &io);

    AssertIntEQ(wolfSSH_SendDisconnect(ssh, WOLFSSH_DISCONNECT_BY_APPLICATION),
            WS_SUCCESS);
    AssertTrue(ssh->disconnected);

    /* Read it, and it is gone: nothing buffered on the channel. */
    AssertIntEQ(DoReceive(ssh), WS_SUCCESS);
    AssertNotNull(ssh->channelList);
    AssertIntEQ(ssh->channelList->inputBuffer.length
            - ssh->channelList->inputBuffer.idx, 0);

    /* So the read reports the dead session rather than the dropped bytes. */
    AssertIntEQ(wolfSSH_stream_read(ssh, buf, sizeof(buf)), WS_FATAL_ERROR);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_DISCONNECT);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}

/* disconnectTxd means "a flush is owed", not "a disconnect was sent". Once
 * ours has gone out, a teardown call must not push whatever the internal
 * senders queued behind it. */
static void TestDisconnectTxdClearsOnFlush(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    WOLFSSH_CHANNEL* channel;
    MemIo io;
    byte out[512];
    int ret;

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    AssertNotNull(ctx);

    wolfSSH_SetIORecv(ctx, MemRecv);
    wolfSSH_SetIOSend(ctx, MemSendWantWrite);

    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AddSessionChannel(ssh);
    channel = ssh->channelList;
    ssh->connectState = CONNECT_SERVER_USERAUTH_ACCEPT_DONE;

    MemIoInit(&io, NULL, 0, out, sizeof(out));
    wolfSSH_SetIOReadCtx(ssh, &io);
    wolfSSH_SetIOWriteCtx(ssh, &io);

    /* Our disconnect short-sends, so a flush is owed. */
    MemSendWantWriteCount = 1;
    AssertIntEQ(wolfSSH_SendDisconnect(ssh, WOLFSSH_DISCONNECT_BY_APPLICATION),
            WS_WANT_WRITE);
    AssertTrue(ssh->disconnectTxd);
    AssertTrue(wolfSSH_OutputPending(ssh));
    AssertIntEQ(io.outSz, 0);

    /* The caller's retry loop pumps it out in full, so nothing is owed. */
    AssertIntEQ(wolfSSH_SendPacket(ssh), WS_SUCCESS);
    AssertFalse(wolfSSH_OutputPending(ssh));
    AssertFalse(ssh->disconnectTxd);
    AssertIntEQ(out[LENGTH_SZ + 1], MSGID_DISCONNECT);
    io.outSz = 0;

    /* An in-flight CHANNEL_EOF draws a reply out of DoChannelEof(); the
     * internal senders are not behind the disconnect gate. It short-sends,
     * so it sits in the output buffer. */
    MemSendWantWriteCount = 1;
    AssertIntEQ(SendChannelEof(ssh, channel->peerChannel), WS_WANT_WRITE);
    AssertTrue(wolfSSH_OutputPending(ssh));
    AssertIntEQ(io.outSz, 0);

    /* Teardown must leave it there: the disconnect is already gone, so this
     * would be traffic after it. RFC 4253 section 11.1. */
    ret = wolfSSH_shutdown(ssh);
    AssertIntEQ(ret, WS_SUCCESS);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_DISCONNECT);
    AssertIntEQ(io.outSz, 0);
    AssertTrue(wolfSSH_OutputPending(ssh));

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}


/* A flush that is itself short owns ssh->error. Callers gate their retry on
 * WS_WANT_WRITE, so the disconnect gate must not overwrite it. */
static void TestShutdownKeepsFlushWantWrite(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    WOLFSSH_CHANNEL* channel;
    MemIo io;
    byte out[256];

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    AssertNotNull(ctx);

    wolfSSH_SetIORecv(ctx, MemRecv);
    wolfSSH_SetIOSend(ctx, MemSendWantWrite);

    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AddSessionChannel(ssh);
    channel = ssh->channelList;
    ssh->connectState = CONNECT_SERVER_USERAUTH_ACCEPT_DONE;

    MemIoInit(&io, NULL, 0, out, sizeof(out));
    wolfSSH_SetIOReadCtx(ssh, &io);
    wolfSSH_SetIOWriteCtx(ssh, &io);

    /* One short send for the disconnect, another for the flush below. */
    MemSendWantWriteCount = 2;
    AssertIntEQ(wolfSSH_SendDisconnect(ssh, WOLFSSH_DISCONNECT_BY_APPLICATION),
            WS_WANT_WRITE);
    AssertIntEQ(io.outSz, 0);

    /* The channel is still listed, so the disconnect gate runs, but the
     * unfinished flush is what the caller has to act on. */
    AssertNotNull(ssh->channelList);
    AssertIntEQ(wolfSSH_shutdown(ssh), WS_WANT_WRITE);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_WANT_WRITE);
    AssertTrue(wolfSSH_OutputPending(ssh));
    AssertIntEQ(io.outSz, 0);

    /* Retrying gets it out, and only it. */
    AssertIntEQ(wolfSSH_shutdown(ssh), WS_SUCCESS);
    AssertFalse(wolfSSH_OutputPending(ssh));
    AssertIntEQ(out[LENGTH_SZ + 1], MSGID_DISCONNECT);
    AssertIntEQ(channel->eofTxd, 0);
    AssertIntEQ(channel->closeTxd, 0);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}


#if defined(WOLFSSH_TERM) && !defined(NO_FILESYSTEM)
/* A window-change request is a send like any other. */
static void TestTerminalResizeBlockedAfterDisconnect(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    MemIo io;
    byte out[256];
    word32 quietSz;
    int ret;

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    AssertNotNull(ctx);

    wolfSSH_SetIORecv(ctx, MemRecv);
    wolfSSH_SetIOSend(ctx, MemSend);

    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AddSessionChannel(ssh);

    MemIoInit(&io, NULL, 0, out, sizeof(out));
    wolfSSH_SetIOReadCtx(ssh, &io);
    wolfSSH_SetIOWriteCtx(ssh, &io);

    AssertIntEQ(wolfSSH_SendDisconnect(ssh, WOLFSSH_DISCONNECT_BY_APPLICATION),
            WS_SUCCESS);
    quietSz = io.outSz;

    ret = wolfSSH_ChangeTerminalSize(ssh, 80, 24, 0, 0);
    AssertIntEQ(ret, WS_FATAL_ERROR);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_DISCONNECT);
    AssertIntEQ(io.outSz, quietSz);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}

static void TestTerminalResizeNullSsh(void)
{
    AssertIntEQ(SendChannelTerminalResize(NULL, 80, 24, 0, 0),
            WS_BAD_ARGUMENT);
}
#endif /* WOLFSSH_TERM && !NO_FILESYSTEM */
#endif /* !NO_WOLFSSH_CLIENT */

#if defined(WOLFSSH_SFTP) && !defined(NO_WOLFSSH_CLIENT)
static void TestOct2DecRejectsInvalidNonLeadingDigit(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    byte invalidOct[] = "0718";
    int ret;

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    AssertNotNull(ctx);

    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);

    ret = wolfSSH_oct2dec(ssh, invalidOct, (word32)WSTRLEN((char*)invalidOct));
    AssertIntEQ(ret, WS_BAD_ARGUMENT);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}


/* SSH_MSG_CHANNEL_DATA carrying the start of an SFTP reply: the header with
 * the given length field, then bodySz bytes of body. */
static word32 BuildSftpReplyPacket(word32 recipientChannelId, word32 wireLen,
        byte type, word32 reqId, const byte* body, word32 bodySz,
        byte* out, word32 outSz)
{
    byte payload[64];
    word32 idx = 0;

    idx = AppendUint32(payload, sizeof(payload), idx, recipientChannelId);
    idx = AppendUint32(payload, sizeof(payload), idx,
            WOLFSSH_SFTP_HEADER + bodySz);
    idx = AppendUint32(payload, sizeof(payload), idx, wireLen);
    idx = AppendByte(payload, sizeof(payload), idx, type);
    idx = AppendUint32(payload, sizeof(payload), idx, reqId);
    idx = AppendData(payload, sizeof(payload), idx, body, bodySz);

    return WrapPacket(MSGID_CHANNEL_DATA, payload, idx, out, outSz);
}

enum {
    SFTP_OP_OPEN,
    SFTP_OP_CLOSE,
    SFTP_OP_READ,
    SFTP_OP_WRITE,
    SFTP_OP_STAT,
    SFTP_OP_LSTAT,
    SFTP_OP_SETSTAT,
    SFTP_OP_MKDIR,
    SFTP_OP_RMDIR,
    SFTP_OP_RENAME,
    SFTP_OP_REMOVE,
    SFTP_OP_COUNT
};

/* Run one client request against a reply of the given type whose header
 * carries wireLen in its length field and no body. Remove asks for an LSTAT
 * first, so it gets a well-formed ATTRS reply ahead of the one under test.
 * readSz is the out buffer size given to the READ. Returns the call's result;
 * the session error goes to outErr. */
static int SftpClientReplyLen(int op, byte replyType, word32 wireLen,
        word32 readSz, int* outErr)
{
    static const byte noAttrs[] = { 0x00, 0x00, 0x00, 0x00 };
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    MemIo io;
    WS_SFTP_FILEATRB atrb;
    byte in[256];
    byte out[1024];
    byte handle[4] = { 0, 0, 0, 1 };
    word32 handleSz = sizeof(handle);
    word32 ofst[2] = { 0, 0 };
    word32 chId;
    word32 reqId;
    word32 inSz = 0;
    byte* data;
    char path[] = "/x";
    int ret = WS_FATAL_ERROR;

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    AssertNotNull(ctx);
    wolfSSH_SetIORecv(ctx, MemRecv);
    wolfSSH_SetIOSend(ctx, MemSend);

    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    ssh->connectState = CONNECT_DONE;
    ssh->sftpState = SFTP_DONE;
    AddSessionChannel(ssh);
    chId = ssh->channelList->channel;
    reqId = ssh->reqId;

    if (op == SFTP_OP_REMOVE) {
        inSz = BuildSftpReplyPacket(chId,
                MSG_ID_SZ + UINT32_SZ + (word32)sizeof(noAttrs),
                WOLFSSH_FTP_ATTRS, reqId++, noAttrs, (word32)sizeof(noAttrs),
                in, sizeof(in));
    }
    inSz += BuildSftpReplyPacket(chId, wireLen, replyType, reqId,
            NULL, 0, in + inSz, sizeof(in) - inSz);

    MemIoInit(&io, in, inSz, out, sizeof(out));
    wolfSSH_SetIOReadCtx(ssh, &io);
    wolfSSH_SetIOWriteCtx(ssh, &io);

    data = (byte*)WMALLOC(readSz, NULL, DYNTYPE_BUFFER);
    AssertNotNull(data);
    WMEMSET(data, 0, readSz);
    WMEMSET(&atrb, 0, sizeof(atrb));

    switch (op) {
        case SFTP_OP_OPEN:
            ret = wolfSSH_SFTP_Open(ssh, path, WOLFSSH_FXF_READ, &atrb,
                    handle, &handleSz);
            break;
        case SFTP_OP_CLOSE:
            ret = wolfSSH_SFTP_Close(ssh, handle, handleSz);
            break;
        case SFTP_OP_READ:
            ret = wolfSSH_SFTP_SendReadPacket(ssh, handle, handleSz, ofst,
                    data, readSz);
            break;
        case SFTP_OP_WRITE:
            ret = wolfSSH_SFTP_SendWritePacket(ssh, handle, handleSz, ofst,
                    data, 16);
            break;
        case SFTP_OP_STAT:
            ret = wolfSSH_SFTP_STAT(ssh, path, &atrb);
            break;
        case SFTP_OP_LSTAT:
            ret = wolfSSH_SFTP_LSTAT(ssh, path, &atrb);
            break;
        case SFTP_OP_SETSTAT:
            ret = wolfSSH_SFTP_SetSTAT(ssh, path, &atrb);
            break;
        case SFTP_OP_MKDIR:
            ret = wolfSSH_SFTP_MKDIR(ssh, path, &atrb);
            break;
        case SFTP_OP_RMDIR:
            ret = wolfSSH_SFTP_RMDIR(ssh, path);
            break;
        case SFTP_OP_RENAME:
            ret = wolfSSH_SFTP_Rename(ssh, path, "/y");
            break;
        case SFTP_OP_REMOVE:
            ret = wolfSSH_SFTP_Remove(ssh, path);
            break;
        default:
            AssertTrue(op < SFTP_OP_COUNT);
    }

    *outErr = wolfSSH_get_error(ssh);
    /* every reply byte reached the SFTP layer */
    AssertIntEQ(io.inOff, io.inSz);

    WFREE(data, NULL, DYNTYPE_BUFFER);
    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);

    return ret;
}

/* fenrir 10598, 13430, 14433: a client reply's declared length is bounded
 * before the client allocates a buffer of that size. A reply at the bound is
 * taken and the call waits for its body; one past the bound fails at once. */
static void TestSftpClientReplyLenBound(void)
{
    const word32 hdrSz = MSG_ID_SZ + UINT32_SZ;
    const word32 bigRead = 2 * WOLFSSH_MAX_SFTP_PACKET;
    int op;
    int ret;
    int err;

    for (op = 0; op < SFTP_OP_COUNT; op++) {
        ret = SftpClientReplyLen(op, WOLFSSH_FTP_STATUS,
                hdrSz + WOLFSSH_MAX_SFTP_PACKET, 16, &err);
        AssertTrue(ret < 0);
        AssertIntEQ(err, WS_WANT_READ);

        ret = SftpClientReplyLen(op, WOLFSSH_FTP_STATUS,
                hdrSz + WOLFSSH_MAX_SFTP_PACKET + 1, 16, &err);
        AssertTrue(ret < 0);
        AssertIntEQ(err, WS_BUFFER_E);

        /* a length field the header itself does not fit in */
        ret = SftpClientReplyLen(op, WOLFSSH_FTP_STATUS, hdrSz - 1, 16, &err);
        AssertTrue(ret < 0);
        AssertIntEQ(err, WS_BUFFER_E);

        ret = SftpClientReplyLen(op, WOLFSSH_FTP_STATUS, 0xFFFFFFFF, 16, &err);
        AssertTrue(ret < 0);
        AssertIntEQ(err, WS_BUFFER_E);
    }

    /* A READ may ask for more than WOLFSSH_MAX_SFTP_PACKET; the DATA reply
     * holding all of it, a string of readSz bytes, is still taken. */
    ret = SftpClientReplyLen(SFTP_OP_READ, WOLFSSH_FTP_DATA,
            hdrSz + UINT32_SZ + bigRead, bigRead, &err);
    AssertTrue(ret < 0);
    AssertIntEQ(err, WS_WANT_READ);

    ret = SftpClientReplyLen(SFTP_OP_READ, WOLFSSH_FTP_DATA,
            hdrSz + UINT32_SZ + bigRead + 1, bigRead, &err);
    AssertTrue(ret < 0);
    AssertIntEQ(err, WS_BUFFER_E);
}
#endif /* WOLFSSH_SFTP && !NO_WOLFSSH_CLIENT */


#ifdef WOLFSSH_SFTP
/* fenrir 2479: the attribute encoder and decoder must agree. Extensions are
 * unimplemented, so an encode of WOLFSSH_FILEATRB_EXT writes a zero count and
 * the peer's decoder consumes the block instead of reading past it looking for
 * records that were never written. */
static void TestSftpAttributesRoundTrip(void)
{
    static const struct {
        word32 flags;
        word32 sz;
    } cases[] = {
        { 0, 4 },
        { WOLFSSH_FILEATRB_PERM, 8 },
        { WOLFSSH_FILEATRB_SIZE | WOLFSSH_FILEATRB_UIDGID
            | WOLFSSH_FILEATRB_PERM | WOLFSSH_FILEATRB_TIME, 32 },
        { WOLFSSH_FILEATRB_EXT, 8 },
        { WOLFSSH_FILEATRB_PERM | WOLFSSH_FILEATRB_EXT, 12 },
        { WOLFSSH_FILEATRB_SIZE | WOLFSSH_FILEATRB_UIDGID
            | WOLFSSH_FILEATRB_PERM | WOLFSSH_FILEATRB_TIME
            | WOLFSSH_FILEATRB_EXT, 36 },
    };
    word32 i;

    for (i = 0; i < (word32)(sizeof(cases) / sizeof(cases[0])); i++) {
        WS_SFTP_FILEATRB in, out;
        byte   buf[64];
        word32 idx = 0;
        int    encSz;

        WMEMSET(&in, 0, sizeof(in));
        WMEMSET(&out, 0, sizeof(out));
        WMEMSET(buf, 0xEE, sizeof(buf));

        in.flags = cases[i].flags;
        in.sz[0] = 0x44332211;
        in.sz[1] = 0x88776655;
        in.uid   = 1000;
        in.gid   = 1001;
        in.per   = 0640;
        in.atime = 0x5A5A5A5A;
        in.mtime = 0x6B6B6B6B;
        /* a caller that set the flag may well have set a count too */
        in.extCount = 3;

        encSz = wolfSSH_TestSftpSetAttributes(buf, (word32)sizeof(buf), &in);
        AssertIntEQ(encSz, (int)cases[i].sz);

        /* the encoder writes exactly the size it advertises */
        AssertTrue(encSz < (int)sizeof(buf));
        AssertIntEQ(buf[encSz], 0xEE);

        /* the decoder consumes exactly that, over a buffer bounded to it */
        AssertIntEQ(wolfSSH_TestSftpParseAttributes(buf, (word32)encSz, &out,
                    &idx), WS_SUCCESS);
        AssertIntEQ((int)idx, encSz);

        AssertIntEQ((int)out.flags, (int)in.flags);
        if (in.flags & WOLFSSH_FILEATRB_SIZE) {
            AssertIntEQ((int)out.sz[0], (int)in.sz[0]);
            AssertIntEQ((int)out.sz[1], (int)in.sz[1]);
        }
        if (in.flags & WOLFSSH_FILEATRB_UIDGID) {
            AssertIntEQ((int)out.uid, (int)in.uid);
            AssertIntEQ((int)out.gid, (int)in.gid);
        }
        if (in.flags & WOLFSSH_FILEATRB_PERM) {
            AssertIntEQ((int)out.per, (int)in.per);
        }
        if (in.flags & WOLFSSH_FILEATRB_TIME) {
            AssertIntEQ((int)out.atime, (int)in.atime);
            AssertIntEQ((int)out.mtime, (int)in.mtime);
        }
        /* no extension records are written, so none come back */
        AssertIntEQ((int)out.extCount, 0);
        AssertNull(out.exts);
    }

    /* A reply's undefined flag bits are ignored, not an error. Only the
     * server's request handlers reject them. */
    {
        WS_SFTP_FILEATRB out;
        /* flags PERM | 0x10, then permissions 0640 */
        byte   buf[] = { 0x00, 0x00, 0x00, 0x14, 0x00, 0x00, 0x01, 0xA0 };
        word32 idx = 0;

        AssertIntEQ(wolfSSH_TestSftpParseAttributes(buf, (word32)sizeof(buf),
                    &out, &idx), WS_SUCCESS);
        AssertIntEQ((int)idx, (int)sizeof(buf));
        AssertIntEQ((int)out.per, 0640);
    }
}

#endif /* WOLFSSH_SFTP */

#if !(defined(WOLFSSH_NO_RSA) && defined(WOLFSSH_NO_ECDSA_SHA2_NISTP256))
/* Ensure client buffer cleanup tolerates multiple invocations after allocs. */
static void TestClientBuffersIdempotent(void)
{
#ifndef WOLFSSH_NO_RSA
    {
        int ret;

        ret = ClientUsePubKey("keys/gretel-key-rsa.pub");
        AssertIntEQ(ret, 0);
        ret = ClientSetPrivateKey("keys/gretel-key-rsa.pem");
        AssertIntEQ(ret, 0);

        ClientFreeBuffers();
        /* Should be safe to call again without double free. */
        ClientFreeBuffers();
    }
#endif

#ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP256
    {
        int ret;

        ret = ClientUsePubKey("keys/gretel-key-ecc.pub");
        AssertIntEQ(ret, 0);
        ret = ClientSetPrivateKey("keys/gretel-key-ecc.pem");
        AssertIntEQ(ret, 0);

        ClientFreeBuffers();
        /* Should be safe to call again without double free. */
        ClientFreeBuffers();
    }
#endif
}
#endif

#if !defined(NO_WOLFSSH_CLIENT) && !defined(WOLFSSH_NO_PUBKEY_AUTH) \
    && ((!defined(WOLFSSH_NO_RSA) && !defined(WOLFSSH_NO_RSA_SHA2_256)) \
        || !defined(WOLFSSH_NO_ECDSA_SHA2_NISTP256))
/* When set, the key type the next publickey request claims for the loaded
 * key. Only the algorithm choice runs before the key is parsed. */
static const char* pkCaseKeyType = NULL;
/* When set, a server-sig-algs EXT_INFO sent ahead of the case's own. */
static const char* pkCasePriorSigAlgs = NULL;

static int PkCaseUserAuth(byte authType, WS_UserAuthData* authData,
        void* ctx)
{
    int ret = ClientUserAuth(authType, authData, ctx);

    if (ret == WOLFSSH_USERAUTH_SUCCESS && pkCaseKeyType != NULL
            && authType == WOLFSSH_USERAUTH_PUBLICKEY) {
        authData->sf.publicKey.publicKeyType = (const byte*)pkCaseKeyType;
        authData->sf.publicKey.publicKeyTypeSz =
            (word32)WSTRLEN(pkCaseKeyType);
    }
    return ret;
}

/* Send one publickey USERAUTH_REQUEST from a fresh client session with the
 * key pair ClientUsePubKey() and ClientSetPrivateKey() loaded. A non-NULL
 * extName arrives first in an EXT_INFO with extValue. On success algName
 * gets the public key algorithm name the request offered. */
static int RunUserAuthPkSigAlgsCase(const char* extName, const char* extValue,
        char* algName, word32 algNameSz)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    MemIo io;
    byte out[2048];
    int ret;

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    AssertNotNull(ctx);
    wolfSSH_SetIORecv(ctx, MemRecv);
    wolfSSH_SetIOSend(ctx, MemSend);
    wolfSSH_SetUserAuth(ctx, PkCaseUserAuth);
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AssertIntEQ(wolfSSH_SetUsername(ssh, "gretel"), WS_SUCCESS);

    MemIoInit(&io, NULL, 0, out, (word32)sizeof(out));
    wolfSSH_SetIOReadCtx(ssh, &io);
    wolfSSH_SetIOWriteCtx(ssh, &io);
    ssh->sessionIdSz = WC_SHA256_DIGEST_SIZE;
    WMEMSET(ssh->sessionId, 0x33, ssh->sessionIdSz);

    if (pkCasePriorSigAlgs != NULL) {
        byte payload[128];
        word32 payloadSz;
        word32 idx = 0;

        payloadSz = BuildExtInfoSigAlgs(payload, (word32)sizeof(payload),
                pkCasePriorSigAlgs);
        AssertIntEQ(wolfSSH_TestDoExtInfo(ssh, payload, payloadSz, &idx),
                WS_SUCCESS);
    }

    if (extName != NULL) {
        byte payload[128];
        word32 payloadSz;
        word32 idx = 0;

        payloadSz = AppendUint32(payload, (word32)sizeof(payload), 0, 1);
        payloadSz = AppendString(payload, (word32)sizeof(payload), payloadSz,
                extName);
        payloadSz = AppendString(payload, (word32)sizeof(payload), payloadSz,
                extValue);
        AssertIntEQ(wolfSSH_TestDoExtInfo(ssh, payload, payloadSz, &idx),
                WS_SUCCESS);
    }

    algName[0] = '\0';
    ret = SendUserAuthRequest(ssh, WOLFSSH_USERAUTH_PUBLICKEY, 1);
    if (ret == WS_SUCCESS) {
        static const char osshCertSuffix[] = "-cert-v01@openssh.com";
        const byte* payload;
        const byte* field;
        const byte* sig;
        word32 payloadSz;
        word32 fieldSz;
        word32 sigSz;
        word32 nameSz;
        word32 idx = 0;
        byte hasSignature = 0;
        int i;

        AssertIntEQ(ParseMsgId(io.out, io.outSz), MSGID_USERAUTH_REQUEST);
        payloadSz = ParsePayloadLen(io.out, io.outSz) - MSG_ID_SZ;
        payload = io.out + UINT32_SZ + PAD_LENGTH_SZ + MSG_ID_SZ;

        /* user name, service name, method name */
        for (i = 0; i < 3; i++) {
            AssertIntEQ(GetStringRef(&fieldSz, &field, payload, payloadSz,
                    &idx), WS_SUCCESS);
        }
        AssertIntEQ(GetBoolean(&hasSignature, payload, payloadSz, &idx),
                WS_SUCCESS);
        AssertIntEQ(hasSignature, 1);
        AssertIntEQ(GetStringRef(&fieldSz, &field, payload, payloadSz, &idx),
                WS_SUCCESS);
        AssertTrue(fieldSz < algNameSz);
        WMEMCPY(algName, field, fieldSz);
        algName[fieldSz] = '\0';

        /* public key blob, then the signature, which ends the payload */
        AssertIntEQ(GetStringRef(&fieldSz, &field, payload, payloadSz, &idx),
                WS_SUCCESS);
        AssertIntEQ(GetStringRef(&sigSz, &sig, payload, payloadSz, &idx),
                WS_SUCCESS);
        AssertIntEQ(idx, payloadSz);

        /* The signature names the offered algorithm, less a cert suffix. */
        idx = 0;
        AssertIntEQ(GetStringRef(&fieldSz, &field, sig, sigSz, &idx),
                WS_SUCCESS);
        nameSz = (word32)WSTRLEN(algName);
        if (nameSz > sizeof(osshCertSuffix) - 1
                && WSTRCMP(algName + nameSz - (sizeof(osshCertSuffix) - 1),
                        osshCertSuffix) == 0) {
            nameSz -= (word32)(sizeof(osshCertSuffix) - 1);
        }
        AssertIntEQ(fieldSz, nameSz);
        AssertIntEQ(WMEMCMP(field, algName, nameSz), 0);
    }
    else {
        AssertIntEQ(io.outSz, 0);
    }

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);

    return ret;
}

/* With no server-sig-algs, RFC 8308 section 2.2, the client uses its own
 * order; with one, only what it lists. */
static void TestUserAuthPkWithoutServerSigAlgs(void)
{
    char algName[64];

#if !defined(WOLFSSH_NO_RSA) && !defined(WOLFSSH_NO_RSA_SHA2_256)
    #ifndef WOLFSSH_NO_RSA_SHA2_512
    const char* rsaFirst = "rsa-sha2-512";
    #else
    const char* rsaFirst = "rsa-sha2-256";
    #endif

    AssertIntEQ(ClientUsePubKey("keys/gretel-key-rsa.pub"), 0);
    AssertIntEQ(ClientSetPrivateKey("keys/gretel-key-rsa.pem"), 0);

    AssertIntEQ(RunUserAuthPkSigAlgsCase(NULL, NULL, algName,
            sizeof(algName)), WS_SUCCESS);
    AssertStrEQ(algName, rsaFirst);

    /* An EXT_INFO without server-sig-algs lists nothing. */
    AssertIntEQ(RunUserAuthPkSigAlgsCase("ping@openssh.com", "0", algName,
            sizeof(algName)), WS_SUCCESS);
    AssertStrEQ(algName, rsaFirst);

    AssertIntEQ(RunUserAuthPkSigAlgsCase("server-sig-algs", "rsa-sha2-256",
            algName, sizeof(algName)), WS_SUCCESS);
    AssertStrEQ(algName, "rsa-sha2-256");

    /* Listed but nothing usable: the key is skipped, nothing is left. */
    AssertIntEQ(RunUserAuthPkSigAlgsCase("server-sig-algs", "bogus",
            algName, sizeof(algName)), WS_USER_AUTH_E);
    AssertIntEQ(RunUserAuthPkSigAlgsCase("server-sig-algs", "",
            algName, sizeof(algName)), WS_USER_AUTH_E);

    /* Nor when it replaces a usable one, RFC 8308 section 2.4. */
    pkCasePriorSigAlgs = "rsa-sha2-256";
    AssertIntEQ(RunUserAuthPkSigAlgsCase("server-sig-algs", "bogus",
            algName, sizeof(algName)), WS_USER_AUTH_E);
    AssertIntEQ(RunUserAuthPkSigAlgsCase("server-sig-algs", "",
            algName, sizeof(algName)), WS_USER_AUTH_E);
    pkCasePriorSigAlgs = NULL;

    #if defined(WOLFSSH_CERTS) && !defined(WOLFSSH_NO_SSH_RSA_SHA1) \
        && !defined(WOLFSSH_NO_SHA1_SOFT_DISABLE)
    /* Our own choice skips soft-disabled SHA-1. */
    pkCaseKeyType = "x509v3-ssh-rsa";
    AssertIntEQ(RunUserAuthPkSigAlgsCase(NULL, NULL, algName,
            sizeof(algName)), WS_USER_AUTH_E);
    pkCaseKeyType = NULL;
    #endif

    #if defined(WOLFSSH_OSSH_CERTS) && !defined(WOLFSSH_NO_OSSH_CERT_RSA)
    /* An OpenSSH RSA certificate falls back the same way. */
    pkCaseKeyType = "ssh-rsa-cert-v01@openssh.com";
    AssertIntEQ(RunUserAuthPkSigAlgsCase(NULL, NULL, algName,
            sizeof(algName)), WS_SUCCESS);
    AssertIntEQ(WSTRNCMP(algName, rsaFirst, WSTRLEN(rsaFirst)), 0);
    AssertStrEQ(algName + WSTRLEN(rsaFirst), "-cert-v01@openssh.com");
    pkCaseKeyType = NULL;
    #endif

    ClientFreeBuffers();
#endif

#ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP256
    AssertIntEQ(ClientUsePubKey("keys/gretel-key-ecc.pub"), 0);
    AssertIntEQ(ClientSetPrivateKey("keys/gretel-key-ecc.pem"), 0);

    AssertIntEQ(RunUserAuthPkSigAlgsCase(NULL, NULL, algName,
            sizeof(algName)), WS_SUCCESS);
    AssertStrEQ(algName, "ecdsa-sha2-nistp256");

    ClientFreeBuffers();
#endif
}

/* A usable key type other than the one under test, so a list without the
 * tested name still passes CheckAlgoList(). */
#ifndef WOLFSSH_NO_ED25519
    #define PK_ACCEPTED_NOT_RSA "ssh-ed25519"
    #define PK_ACCEPTED_NOT_P256 "ssh-ed25519"
#else
    #ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP256
        #define PK_ACCEPTED_NOT_RSA "ecdsa-sha2-nistp256"
    #endif
    #if !defined(WOLFSSH_NO_RSA) && !defined(WOLFSSH_NO_RSA_SHA2_512)
        #define PK_ACCEPTED_NOT_P256 "rsa-sha2-512"
    #endif
#endif

#if !defined(WOLFSSH_NO_RSA) && !defined(WOLFSSH_NO_RSA_SHA2_512) \
    && defined(PK_ACCEPTED_NOT_RSA)
    #define PK_ACCEPTED_TEST_RSA
#endif
#if !defined(WOLFSSH_NO_ECDSA_SHA2_NISTP256) && defined(PK_ACCEPTED_NOT_P256)
    #define PK_ACCEPTED_TEST_P256
#endif

#if defined(PK_ACCEPTED_TEST_RSA) || defined(PK_ACCEPTED_TEST_P256)
#define PK_ACCEPTED_TEST

/* Times the server's userauth callback saw a publickey request. */
static int pkAcceptedCbCount = 0;

/* Server side: approve any publickey request, so only the library's own
 * algorithm policy can turn one away. */
static int PkAcceptedServerUserAuth(byte authType, WS_UserAuthData* authData,
        void* ctx)
{
    (void)authData;
    (void)ctx;

    if (authType != WOLFSSH_USERAUTH_PUBLICKEY)
        return WOLFSSH_USERAUTH_FAILURE;
    pkAcceptedCbCount++;
    return WOLFSSH_USERAUTH_SUCCESS;
}

/* Passed as "accepted" to keep the server's default accepted-key list. */
static const char pkAcceptedDefault[] = "(default)";

/* Hand a USERAUTH_REQUEST payload, signed over session ID 0x33..., to a
 * server whose accepted-key list is set to accepted (NULL clears it,
 * pkAcceptedDefault leaves the default). Returns 1 if the server
 * authenticated the user, 0 if it answered USERAUTH_FAILURE. label names
 * the case in the log. */
static int RunPkAcceptedServer(const char* accepted, byte* payload,
        word32 payloadSz, const char* label)
{
    WOLFSSH_CTX* srvCtx;
    WOLFSSH* srv;
    MemIo srvIo;
    byte srvOut[512];
    word32 idx = 0;
    int authed;

    srvCtx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    AssertNotNull(srvCtx);
    wolfSSH_SetIORecv(srvCtx, MemRecv);
    wolfSSH_SetIOSend(srvCtx, MemSend);
    wolfSSH_SetUserAuth(srvCtx, PkAcceptedServerUserAuth);
    if (accepted != pkAcceptedDefault) {
        AssertIntEQ(wolfSSH_CTX_SetAlgoListKeyAccepted(srvCtx, accepted),
                WS_SUCCESS);
    }
    srv = wolfSSH_new(srvCtx);
    AssertNotNull(srv);
    /* This list is what SendExtInfoServer() advertises in server-sig-algs. */
    if (accepted == NULL) {
        AssertNull(wolfSSH_GetAlgoListKeyAccepted(srv));
    }
    else if (accepted != pkAcceptedDefault) {
        AssertStrEQ(wolfSSH_GetAlgoListKeyAccepted(srv), accepted);
    }
    MemIoInit(&srvIo, NULL, 0, srvOut, (word32)sizeof(srvOut));
    wolfSSH_SetIOReadCtx(srv, &srvIo);
    wolfSSH_SetIOWriteCtx(srv, &srvIo);
    srv->sessionIdSz = WC_SHA256_DIGEST_SIZE;
    WMEMSET(srv->sessionId, 0x33, srv->sessionIdSz);

    pkAcceptedCbCount = 0;
    AssertIntEQ(wolfSSH_TestDoUserAuthRequest(srv, payload, payloadSz,
            &idx), WS_SUCCESS);

    authed = (srv->clientState == CLIENT_USERAUTH_DONE);
    printf("UserAuthPkAccepted: accepted=\"%s\" %s: "
            "server %s, callback calls %d, server sent %s\n",
            accepted != NULL ? accepted : "(null)", label,
            authed ? "AUTHENTICATED" : "refused", pkAcceptedCbCount,
            srvIo.outSz == 0 ? "nothing" :
            ParseMsgId(srvIo.out, srvIo.outSz) == MSGID_USERAUTH_FAILURE ?
                "USERAUTH_FAILURE" : "other");
    if (!authed) {
        AssertIntEQ(ParseMsgId(srvIo.out, srvIo.outSz),
                MSGID_USERAUTH_FAILURE);
    }

    wolfSSH_free(srv);
    wolfSSH_CTX_free(srvCtx);

    return authed;
}

/* Build a signed publickey USERAUTH_REQUEST with a real wolfSSH client
 * whose userauth callback is cliAuth, logging in as user. A non-NULL
 * sigAlgs arrives first as the server's server-sig-algs; with none the
 * client picks from its own list as RFC 8308 section 2.2 allows. Hand the
 * request to a server whose accepted-key list is set to accepted (NULL
 * clears it, pkAcceptedDefault leaves the default). Returns 1 if the
 * server authenticated the user, 0 if it answered USERAUTH_FAILURE.
 * algName gets the algorithm the client used. */
static int RunUserAuthPkClientCase(WS_CallbackUserAuth cliAuth,
        const char* user, const char* sigAlgs, const char* accepted,
        char* algName, word32 algNameSz)
{
    WOLFSSH_CTX* cliCtx;
    WOLFSSH* cli;
    MemIo cliIo;
    byte cliOut[2048];
    char label[96];
    const byte* payload;
    const byte* field;
    word32 payloadSz;
    word32 fieldSz;
    word32 idx = 0;
    int i;
    int authed;

    /* Client: a genuine signed request. */
    cliCtx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    AssertNotNull(cliCtx);
    wolfSSH_SetIORecv(cliCtx, MemRecv);
    wolfSSH_SetIOSend(cliCtx, MemSend);
    wolfSSH_SetUserAuth(cliCtx, cliAuth);
    cli = wolfSSH_new(cliCtx);
    AssertNotNull(cli);
    AssertIntEQ(wolfSSH_SetUsername(cli, user), WS_SUCCESS);
    MemIoInit(&cliIo, NULL, 0, cliOut, (word32)sizeof(cliOut));
    wolfSSH_SetIOReadCtx(cli, &cliIo);
    wolfSSH_SetIOWriteCtx(cli, &cliIo);
    cli->sessionIdSz = WC_SHA256_DIGEST_SIZE;
    WMEMSET(cli->sessionId, 0x33, cli->sessionIdSz);

    if (sigAlgs != NULL) {
        byte ext[512];
        word32 extSz;

        extSz = BuildExtInfoSigAlgs(ext, (word32)sizeof(ext), sigAlgs);
        AssertIntEQ(wolfSSH_TestDoExtInfo(cli, ext, extSz, &idx),
                WS_SUCCESS);
        idx = 0;
    }

    AssertIntEQ(SendUserAuthRequest(cli, WOLFSSH_USERAUTH_PUBLICKEY, 1),
            WS_SUCCESS);
    AssertIntEQ(ParseMsgId(cliIo.out, cliIo.outSz), MSGID_USERAUTH_REQUEST);
    payloadSz = ParsePayloadLen(cliIo.out, cliIo.outSz) - MSG_ID_SZ;
    payload = cliIo.out + UINT32_SZ + PAD_LENGTH_SZ + MSG_ID_SZ;

    /* user name, service name, method name, has-signature, algorithm */
    for (i = 0; i < 3; i++) {
        AssertIntEQ(GetStringRef(&fieldSz, &field, payload, payloadSz,
                &idx), WS_SUCCESS);
    }
    idx += BOOLEAN_SZ;
    AssertIntEQ(GetStringRef(&fieldSz, &field, payload, payloadSz, &idx),
            WS_SUCCESS);
    AssertTrue(fieldSz < algNameSz);
    WMEMCPY(algName, field, fieldSz);
    algName[fieldSz] = '\0';

    /* Server: same session ID, restricted accepted-key list. */
    WSNPRINTF(label, sizeof(label), "client used \"%s\"", algName);
    authed = RunPkAcceptedServer(accepted, (byte*)payload, payloadSz, label);

    wolfSSH_free(cli);
    wolfSSH_CTX_free(cliCtx);

    return authed;
}

/* RunUserAuthPkClientCase() with the example client's key pair, loaded by
 * ClientUsePubKey()/ClientSetPrivateKey(), and no server-sig-algs. */
static int RunUserAuthPkAcceptedCase(const char* accepted, char* algName,
        word32 algNameSz)
{
    return RunUserAuthPkClientCase(ClientUserAuth, "gretel", NULL, accepted,
            algName, algNameSz);
}

/* Fenrir F-16810: the server must not accept a publickey userauth
 * algorithm left out of the accepted-key list it advertises in
 * server-sig-algs, RFC 8308 section 3.1. Algorithms on the list still
 * work, and the default or a cleared (NULL) list accepts what the build
 * supports. */
static void TestUserAuthPkHonorsAcceptedList(void)
{
    char algName[64];

    (void)algName;

#ifdef PK_ACCEPTED_TEST_RSA
    AssertIntEQ(ClientUsePubKey("keys/gretel-key-rsa.pub"), 0);
    AssertIntEQ(ClientSetPrivateKey("keys/gretel-key-rsa.pem"), 0);

    /* Control: the algorithm is on the list. */
    AssertIntEQ(RunUserAuthPkAcceptedCase(
            PK_ACCEPTED_NOT_RSA ",rsa-sha2-512", algName, sizeof(algName)), 1);
    AssertStrEQ(algName, "rsa-sha2-512");

    /* The default list and a cleared one leave only the build's check. */
    AssertIntEQ(RunUserAuthPkAcceptedCase(pkAcceptedDefault,
            algName, sizeof(algName)), 1);
    AssertIntEQ(RunUserAuthPkAcceptedCase(NULL, algName, sizeof(algName)), 1);

    /* A different RSA hash on the list does not admit rsa-sha2-512. */
    AssertIntEQ(RunUserAuthPkAcceptedCase(
            PK_ACCEPTED_NOT_RSA ",rsa-sha2-256", algName, sizeof(algName)), 0);
    AssertIntEQ(pkAcceptedCbCount, 0);

    /* No RSA on the list. */
    AssertIntEQ(RunUserAuthPkAcceptedCase(PK_ACCEPTED_NOT_RSA,
            algName, sizeof(algName)), 0);
    AssertIntEQ(pkAcceptedCbCount, 0);

    ClientFreeBuffers();
#endif

#ifdef PK_ACCEPTED_TEST_P256
    AssertIntEQ(ClientUsePubKey("keys/gretel-key-ecc.pub"), 0);
    AssertIntEQ(ClientSetPrivateKey("keys/gretel-key-ecc.pem"), 0);

    AssertIntEQ(RunUserAuthPkAcceptedCase(
            PK_ACCEPTED_NOT_P256 ",ecdsa-sha2-nistp256", algName,
            sizeof(algName)), 1);
    AssertStrEQ(algName, "ecdsa-sha2-nistp256");

    /* A different ECDSA curve on the list does not admit nistp256. */
    AssertIntEQ(RunUserAuthPkAcceptedCase(
            PK_ACCEPTED_NOT_P256 ",ecdsa-sha2-nistp384", algName,
            sizeof(algName)), 0);
    AssertIntEQ(pkAcceptedCbCount, 0);

    ClientFreeBuffers();
#endif
}

#if defined(PK_ACCEPTED_TEST_RSA) && defined(WOLFSSH_OSSH_CERTS) \
    && !defined(WOLFSSH_NO_OSSH_CERT_RSA) \
    && !defined(WOLFSSH_NO_RSA_SHA2_256) \
    && !defined(NO_FILESYSTEM) && !defined(WOLFSSH_USER_FILESYSTEM)
#define PK_ACCEPTED_TEST_OSSH_RSA

#define OSSH_RSA_CERT_256 "rsa-sha2-256-cert-v01@openssh.com"
#define OSSH_RSA_CERT_512 "rsa-sha2-512-cert-v01@openssh.com"
#define OSSH_RSA_CERT_LEGACY "ssh-rsa-cert-v01@openssh.com"

/* Send osshRsaCert under the algorithm name certAlgo with a signature by
 * keys/ossh-user-rsa under sigAlgo, an RSA signature algorithm. The two
 * are picked independently, which a wolfSSH client never does, so the
 * server alone has to bind them. Returns as RunPkAcceptedServer(). */
static int RunUserAuthOsshRsaCertCase(const char* accepted,
        const char* certAlgo, const char* sigAlgo)
{
    WS_KeySignature keySig;
    WC_RNG rng;
    enum wc_HashType hashType;
    byte* cert = NULL;
    byte* priv = NULL;
    const byte* type = NULL;
    word32 certSz = 0;
    word32 privSz = 0;
    word32 typeSz = 0;
    byte isPrivate = 0;
    byte sessionId[WC_SHA256_DIGEST_SIZE];
    byte payload[2048];
    byte signedData[2048];
    byte digest[WC_MAX_DIGEST_SIZE];
    byte encDigest[128];
    byte sig[512];
    char label[160];
    word32 payloadSz;
    word32 signedSz;
    word32 encDigestSz;
    word32 idx = 0;
    int digestSz;
    int sigSz;
    int authed;

    if (WSTRCMP(sigAlgo, "ssh-rsa") == 0)
        hashType = WC_HASH_TYPE_SHA;
    else if (WSTRCMP(sigAlgo, "rsa-sha2-256") == 0)
        hashType = WC_HASH_TYPE_SHA256;
    else
        hashType = WC_HASH_TYPE_SHA512;

    AssertIntEQ(wolfSSH_ReadKey_buffer((const byte*)osshRsaCert,
            (word32)WSTRLEN(osshRsaCert), WOLFSSH_FORMAT_SSH, &cert, &certSz,
            &type, &typeSz, NULL), WS_SUCCESS);
    AssertIntEQ(wolfSSH_ReadKey_file("keys/ossh-user-rsa", &priv, &privSz,
            &type, &typeSz, &isPrivate, NULL), WS_SUCCESS);
    WMEMSET(&keySig, 0, sizeof(keySig));
    AssertIntEQ(GetOpenSshKey(&keySig, priv, privSz, &idx), WS_SUCCESS);
    AssertIntEQ(keySig.keyId, ID_SSH_RSA);

    payloadSz = AppendString(payload, sizeof(payload), 0, "hansel");
    payloadSz = AppendString(payload, sizeof(payload), payloadSz,
            "ssh-connection");
    payloadSz = AppendString(payload, sizeof(payload), payloadSz,
            "publickey");
    payloadSz = AppendByte(payload, sizeof(payload), payloadSz, 1);
    payloadSz = AppendString(payload, sizeof(payload), payloadSz, certAlgo);
    payloadSz = AppendBlob(payload, sizeof(payload), payloadSz, cert, certSz);

    /* RFC 4252 Section 7: session ID, then the request up to the
     * signature. */
    WMEMSET(sessionId, 0x33, sizeof(sessionId));
    signedSz = AppendBlob(signedData, sizeof(signedData), 0, sessionId,
            (word32)sizeof(sessionId));
    signedSz = AppendByte(signedData, sizeof(signedData), signedSz,
            MSGID_USERAUTH_REQUEST);
    signedSz = AppendData(signedData, sizeof(signedData), signedSz,
            payload, payloadSz);

    digestSz = wc_HashGetDigestSize(hashType);
    AssertTrue(digestSz > 0);
    AssertIntEQ(wc_Hash(hashType, signedData, signedSz, digest,
            (word32)digestSz), 0);
    encDigestSz = wc_EncodeSignature(encDigest, digest, (word32)digestSz,
            wc_HashGetOID(hashType));
    AssertTrue(encDigestSz > 0);
    AssertIntEQ(wc_InitRng(&rng), 0);
    sigSz = wc_RsaSSL_Sign(encDigest, encDigestSz, sig, (word32)sizeof(sig),
            &keySig.ks.rsa.key, &rng);
    AssertTrue(sigSz > 0);
    wc_FreeRng(&rng);

    payloadSz = AppendUint32(payload, sizeof(payload), payloadSz,
            (word32)(UINT32_SZ + WSTRLEN(sigAlgo) + UINT32_SZ + sigSz));
    payloadSz = AppendString(payload, sizeof(payload), payloadSz, sigAlgo);
    payloadSz = AppendBlob(payload, sizeof(payload), payloadSz, sig,
            (word32)sigSz);

    WSNPRINTF(label, sizeof(label), "cert \"%s\" signed \"%s\"",
            certAlgo, sigAlgo);
    authed = RunPkAcceptedServer(accepted, payload, payloadSz, label);

    wc_FreeRsaKey(&keySig.ks.rsa.key);
    WFREE(priv, NULL, DYNTYPE_PRIVKEY);
    WFREE(cert, NULL, DYNTYPE_PRIVKEY);

    return authed;
}

/* Fenrir F-16810: the three OpenSSH RSA certificate names share one ID, so
 * the accepted-key list is matched by name, and the signature has to use
 * the hash its certificate name carries. */
static void TestUserAuthOsshRsaCertHonorsAcceptedList(void)
{
    static const char only512[] = PK_ACCEPTED_NOT_RSA "," OSSH_RSA_CERT_512;

    /* Control: the listed name, signed with its own hash. */
    AssertIntEQ(RunUserAuthOsshRsaCertCase(only512, OSSH_RSA_CERT_512,
            "rsa-sha2-512"), 1);

    /* The 256 certificate name is not on the list. */
    AssertIntEQ(RunUserAuthOsshRsaCertCase(only512, OSSH_RSA_CERT_256,
            "rsa-sha2-256"), 0);
    AssertIntEQ(pkAcceptedCbCount, 0);

    /* Nor does the listed name admit a 256 signature. */
    AssertIntEQ(RunUserAuthOsshRsaCertCase(only512, OSSH_RSA_CERT_512,
            "rsa-sha2-256"), 0);
    AssertIntEQ(pkAcceptedCbCount, 0);

    /* With every name accepted, each still takes only its own hash. */
    AssertIntEQ(RunUserAuthOsshRsaCertCase(pkAcceptedDefault,
            OSSH_RSA_CERT_256, "rsa-sha2-256"), 1);
    AssertIntEQ(RunUserAuthOsshRsaCertCase(pkAcceptedDefault,
            OSSH_RSA_CERT_256, "rsa-sha2-512"), 0);
    AssertIntEQ(pkAcceptedCbCount, 0);

    /* The legacy name takes an rsa-sha2-* signature, as OpenSSH's sshd
     * does for clients that predate the rsa-sha2-* certificate names. */
    AssertIntEQ(RunUserAuthOsshRsaCertCase(NULL,
            OSSH_RSA_CERT_LEGACY, "rsa-sha2-512"), 1);
    AssertIntEQ(RunUserAuthOsshRsaCertCase(
            PK_ACCEPTED_NOT_RSA "," OSSH_RSA_CERT_LEGACY,
            OSSH_RSA_CERT_LEGACY, "rsa-sha2-256"), 1);

#if defined(WOLFSSH_NO_SHA1_SOFT_DISABLE) && !defined(WOLFSSH_NO_SSH_RSA_SHA1)
    /* The legacy name is on the default list where ssh-rsa is, and takes
     * SHA-1 there too. */
    AssertIntEQ(RunUserAuthOsshRsaCertCase(pkAcceptedDefault,
            OSSH_RSA_CERT_LEGACY, "rsa-sha2-512"), 1);
    AssertIntEQ(RunUserAuthOsshRsaCertCase(pkAcceptedDefault,
            OSSH_RSA_CERT_LEGACY, "ssh-rsa"), 1);
#else
    /* Otherwise the default list leaves it out, as OpenSSH's does. */
    AssertIntEQ(RunUserAuthOsshRsaCertCase(pkAcceptedDefault,
            OSSH_RSA_CERT_LEGACY, "rsa-sha2-512"), 0);
    AssertIntEQ(pkAcceptedCbCount, 0);
#endif
}

/* Key material OsshRsaCertClientUserAuth() offers, osshRsaCert and
 * keys/ossh-user-rsa. */
static byte* osshCliCert = NULL;
static word32 osshCliCertSz = 0;
static byte* osshCliPriv = NULL;
static word32 osshCliPrivSz = 0;

/* Client side: offer osshRsaCert. */
static int OsshRsaCertClientUserAuth(byte authType,
        WS_UserAuthData* authData, void* ctx)
{
    (void)ctx;

    if (authType != WOLFSSH_USERAUTH_PUBLICKEY)
        return WOLFSSH_USERAUTH_FAILURE;
    authData->sf.publicKey.publicKeyType = (const byte*)OSSH_RSA_CERT_LEGACY;
    authData->sf.publicKey.publicKeyTypeSz =
            (word32)WSTRLEN(OSSH_RSA_CERT_LEGACY);
    authData->sf.publicKey.publicKey = osshCliCert;
    authData->sf.publicKey.publicKeySz = osshCliCertSz;
    authData->sf.publicKey.privateKey = osshCliPriv;
    authData->sf.publicKey.privateKeySz = osshCliPrivSz;
    return WOLFSSH_USERAUTH_SUCCESS;
}

/* A wolfSSH client with osshRsaCert logs in to a server advertising
 * sigAlgs in server-sig-algs and accepting the same list. Returns as
 * RunPkAcceptedServer(); algName gets the name the client sent. */
static int RunOsshRsaCertClientCase(const char* sigAlgs, char* algName,
        word32 algNameSz)
{
    return RunUserAuthPkClientCase(OsshRsaCertClientUserAuth, "hansel",
            sigAlgs, sigAlgs, algName, algNameSz);
}

/* The client picks its RSA certificate name from the certificate names in
 * server-sig-algs, not only the plain rsa-sha2-* ones, so a server that
 * advertises just one certificate name still lets it in. */
static void TestUserAuthOsshRsaCertClientFollowsSigAlgs(void)
{
    const byte* type = NULL;
    word32 typeSz = 0;
    byte isPrivate = 0;
    char algName[64];

    AssertIntEQ(wolfSSH_ReadKey_buffer((const byte*)osshRsaCert,
            (word32)WSTRLEN(osshRsaCert), WOLFSSH_FORMAT_SSH, &osshCliCert,
            &osshCliCertSz, &type, &typeSz, NULL), WS_SUCCESS);
    AssertIntEQ(wolfSSH_ReadKey_file("keys/ossh-user-rsa", &osshCliPriv,
            &osshCliPrivSz, &type, &typeSz, &isPrivate, NULL), WS_SUCCESS);

    AssertIntEQ(RunOsshRsaCertClientCase(
            PK_ACCEPTED_NOT_RSA "," OSSH_RSA_CERT_256,
            algName, sizeof(algName)), 1);
    AssertStrEQ(algName, OSSH_RSA_CERT_256);

    /* Both names: the client prefers SHA2-512. */
    AssertIntEQ(RunOsshRsaCertClientCase(
            PK_ACCEPTED_NOT_RSA "," OSSH_RSA_CERT_256 "," OSSH_RSA_CERT_512,
            algName, sizeof(algName)), 1);
    AssertStrEQ(algName, OSSH_RSA_CERT_512);

    /* The 512 certificate name alone, with no plain rsa-sha2-512 to hint
     * at it. */
    AssertIntEQ(RunOsshRsaCertClientCase(
            PK_ACCEPTED_NOT_RSA "," OSSH_RSA_CERT_512,
            algName, sizeof(algName)), 1);
    AssertStrEQ(algName, OSSH_RSA_CERT_512);

    WFREE(osshCliPriv, NULL, DYNTYPE_PRIVKEY);
    WFREE(osshCliCert, NULL, DYNTYPE_PRIVKEY);
    osshCliPriv = NULL;
    osshCliCert = NULL;
}
#endif /* PK_ACCEPTED_TEST_OSSH_RSA */
#endif /* PK_ACCEPTED_TEST */
#endif

#if !defined(NO_WOLFSSH_CLIENT) && !defined(WOLFSSH_NO_PUBKEY_AUTH) \
    && ((!defined(WOLFSSH_NO_RSA) && !defined(WOLFSSH_NO_RSA_SHA2_256)) \
        || !defined(WOLFSSH_NO_ECDSA_SHA2_NISTP256))
/* Each callback's authType and the authData->type it saw. */
static byte authOrderCalls[8];
static byte authOrderTypes[8];
static word32 authOrderCount;

/* Like the client apps: key from ClientUserAuth(), password refused
 * while the key is still on offer. */
static int AuthOrderUserAuth(byte authType, WS_UserAuthData* authData,
        void* ctx)
{
    static byte secret[] = "secret";

    if (authOrderCount < (word32)sizeof(authOrderCalls)) {
        authOrderCalls[authOrderCount] = authType;
        authOrderTypes[authOrderCount] = authData->type;
    }
    authOrderCount++;

    if (authType == WOLFSSH_USERAUTH_PUBLICKEY)
        return ClientUserAuth(authType, authData, ctx);
    if (authType == WOLFSSH_USERAUTH_PASSWORD) {
        if (authData->type & WOLFSSH_USERAUTH_PUBLICKEY)
            return WOLFSSH_USERAUTH_FAILURE;
        authData->sf.password.password = secret;
        authData->sf.password.passwordSz = (word32)sizeof(secret) - 1;
        return WOLFSSH_USERAUTH_SUCCESS;
    }
    return WOLFSSH_USERAUTH_FAILURE;
}

typedef struct AuthOrderHarness {
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    MemIo io;
    byte in[128];
    byte out[2048];
} AuthOrderHarness;

/* A client past its "none" probe with the gretel key loaded. */
static void InitAuthOrderHarness(AuthOrderHarness* h)
{
    WMEMSET(h, 0, sizeof(*h));
#ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP256
    AssertIntEQ(ClientUsePubKey("keys/gretel-key-ecc.pub"), 0);
    AssertIntEQ(ClientSetPrivateKey("keys/gretel-key-ecc.pem"), 0);
#else
    AssertIntEQ(ClientUsePubKey("keys/gretel-key-rsa.pub"), 0);
    AssertIntEQ(ClientSetPrivateKey("keys/gretel-key-rsa.pem"), 0);
#endif

    h->ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    AssertNotNull(h->ctx);
    wolfSSH_SetIORecv(h->ctx, MemRecv);
    wolfSSH_SetIOSend(h->ctx, MemSend);
    wolfSSH_SetUserAuth(h->ctx, AuthOrderUserAuth);
    h->ssh = wolfSSH_new(h->ctx);
    AssertNotNull(h->ssh);
    AssertIntEQ(wolfSSH_SetUsername(h->ssh, "gretel"), WS_SUCCESS);

    MemIoInit(&h->io, NULL, 0, h->out, (word32)sizeof(h->out));
    wolfSSH_SetIOReadCtx(h->ssh, &h->io);
    wolfSSH_SetIOWriteCtx(h->ssh, &h->io);
    AssertIntEQ(wolfSSH_SetHighwater(h->ssh, 0), WS_SUCCESS);
    h->ssh->sessionIdSz = WC_SHA256_DIGEST_SIZE;
    WMEMSET(h->ssh->sessionId, 0x33, h->ssh->sessionIdSz);
    h->ssh->connectState = CONNECT_CLIENT_USERAUTH_SENT;
    h->ssh->serverState = SERVER_USERAUTH_REQUEST_DONE;

    WMEMSET(authOrderCalls, 0, sizeof(authOrderCalls));
    WMEMSET(authOrderTypes, 0, sizeof(authOrderTypes));
    authOrderCount = 0;
}

static void FreeAuthOrderHarness(AuthOrderHarness* h)
{
    wolfSSH_free(h->ssh);
    wolfSSH_CTX_free(h->ctx);
    ClientFreeBuffers();
}

/* Feed a USERAUTH_FAILURE listing methods; returns DoReceive(). */
static int AuthOrderFail(AuthOrderHarness* h, const char* methods)
{
    byte payload[96];
    word32 payloadSz;
    word32 inSz;

    payloadSz = AppendString(payload, sizeof(payload), 0, methods);
    payloadSz = AppendByte(payload, sizeof(payload), payloadSz, 0);
    inSz = WrapPacket(MSGID_USERAUTH_FAILURE, payload, payloadSz,
            h->in, sizeof(h->in));

    h->io.in = h->in;
    h->io.inSz = inSz;
    h->io.inOff = 0;
    h->io.outSz = 0;
    authOrderCount = 0;
    return DoReceive(h->ssh);
}

/* 1 if the one USERAUTH_REQUEST the client sent names method. */
static int AuthOrderSent(AuthOrderHarness* h, const char* method)
{
    const byte* payload;
    const byte* field = NULL;
    word32 payloadSz;
    word32 fieldSz = 0;
    word32 idx = 0;
    int i;

    AssertTrue(h->io.outSz > 0);
    AssertIntEQ(ParseMsgId(h->io.out, h->io.outSz), MSGID_USERAUTH_REQUEST);
    AssertIntEQ(NextPacketOffset(h->io.out, h->io.outSz), h->io.outSz);
    payloadSz = ParsePayloadLen(h->io.out, h->io.outSz) - MSG_ID_SZ;
    payload = h->io.out + UINT32_SZ + PAD_LENGTH_SZ + MSG_ID_SZ;

    /* user name, service name, method name */
    for (i = 0; i < 3; i++) {
        AssertIntEQ(GetStringRef(&fieldSz, &field, payload, payloadSz,
                &idx), WS_SUCCESS);
    }
    return fieldSz == (word32)WSTRLEN(method)
        && WMEMCMP(field, method, fieldSz) == 0;
}

/* Key first even when the server lists password first. */
static void TestClientAuthTriesKeyFirst(void)
{
    AuthOrderHarness h;

    InitAuthOrderHarness(&h);

    AssertIntEQ(AuthOrderFail(&h, "password,publickey"), WS_SUCCESS);
    AssertIntEQ(authOrderCount, 1);
    AssertIntEQ(authOrderCalls[0], WOLFSSH_USERAUTH_PUBLICKEY);
    AssertIntEQ(authOrderTypes[0],
            WOLFSSH_USERAUTH_PUBLICKEY | WOLFSSH_USERAUTH_PASSWORD);
    AssertTrue(AuthOrderSent(&h, "publickey"));

    FreeAuthOrderHarness(&h);
}

/* Password-only server, key-loaded client. */
static void TestClientAuthPasswordOnlyServer(void)
{
    AuthOrderHarness h;

    InitAuthOrderHarness(&h);

    AssertIntEQ(AuthOrderFail(&h, "password"), WS_SUCCESS);
    AssertIntEQ(authOrderCount, 1);
    AssertIntEQ(authOrderCalls[0], WOLFSSH_USERAUTH_PASSWORD);
    AssertIntEQ(authOrderTypes[0], WOLFSSH_USERAUTH_PASSWORD);
    AssertTrue(AuthOrderSent(&h, "password"));

    FreeAuthOrderHarness(&h);
}

/* A callback answering every type alike gives no key: password next. */
static int AuthOrderAnyTypeUserAuth(byte authType, WS_UserAuthData* authData,
        void* ctx)
{
    static byte secret[] = "secret";

    (void)ctx;
    if (authOrderCount < (word32)sizeof(authOrderCalls))
        authOrderCalls[authOrderCount] = authType;
    authOrderCount++;
    authData->sf.password.password = secret;
    authData->sf.password.passwordSz = (word32)sizeof(secret) - 1;
    return WOLFSSH_USERAUTH_SUCCESS;
}

static void TestClientAuthKeylessCallback(void)
{
    AuthOrderHarness h;

    InitAuthOrderHarness(&h);
    wolfSSH_SetUserAuth(h.ctx, AuthOrderAnyTypeUserAuth);

    AssertIntEQ(AuthOrderFail(&h, "publickey,password"), WS_SUCCESS);
    AssertIntEQ(authOrderCount, 2);
    AssertIntEQ(authOrderCalls[0], WOLFSSH_USERAUTH_PUBLICKEY);
    AssertIntEQ(authOrderCalls[1], WOLFSSH_USERAUTH_PASSWORD);
    AssertTrue(AuthOrderSent(&h, "password"));

    /* The decline was the key try: not asked for again. */
    AssertIntEQ(AuthOrderFail(&h, "publickey,password"), WS_SUCCESS);
    AssertIntEQ(authOrderCount, 1);
    AssertIntEQ(authOrderCalls[0], WOLFSSH_USERAUTH_PASSWORD);
    AssertTrue(AuthOrderSent(&h, "password"));

    FreeAuthOrderHarness(&h);
}

/* A refused key falls back to password; tries are bounded. */
static void TestClientAuthFallbackAndBound(void)
{
    AuthOrderHarness h;
    int i;

    InitAuthOrderHarness(&h);

    AssertIntEQ(AuthOrderFail(&h, "publickey,password"), WS_SUCCESS);
    AssertTrue(AuthOrderSent(&h, "publickey"));

    AssertIntEQ(AuthOrderFail(&h, "publickey,password"), WS_SUCCESS);
    AssertIntEQ(authOrderCount, 1);
    AssertIntEQ(authOrderCalls[0], WOLFSSH_USERAUTH_PASSWORD);
    AssertIntEQ(authOrderTypes[0], WOLFSSH_USERAUTH_PASSWORD);
    AssertTrue(AuthOrderSent(&h, "password"));

    /* Three passwords in all, then nothing is left. */
    for (i = 0; i < 2; i++) {
        AssertIntEQ(AuthOrderFail(&h, "publickey,password"), WS_SUCCESS);
        AssertTrue(AuthOrderSent(&h, "password"));
    }
    AssertIntEQ(AuthOrderFail(&h, "publickey,password"), WS_FATAL_ERROR);
    AssertIntEQ(h.ssh->error, WS_USER_AUTH_E);
    AssertIntEQ(authOrderCount, 0);
    AssertIntEQ(h.io.outSz, 0);

    FreeAuthOrderHarness(&h);

    /* Publickey-only: a refused key fails, no unsigned retry. */
    InitAuthOrderHarness(&h);
    AssertIntEQ(AuthOrderFail(&h, "publickey"), WS_SUCCESS);
    AssertTrue(AuthOrderSent(&h, "publickey"));
    AssertIntEQ(AuthOrderFail(&h, "publickey"), WS_FATAL_ERROR);
    AssertIntEQ(h.ssh->error, WS_USER_AUTH_E);
    AssertIntEQ(authOrderCount, 0);
    AssertIntEQ(h.io.outSz, 0);
    FreeAuthOrderHarness(&h);
}

/* A key with no usable signature algorithm is skipped. */
static void TestClientAuthKeyNoSigAlgo(void)
{
    AuthOrderHarness h;

    InitAuthOrderHarness(&h);
    /* server-sig-algs naming only an algorithm the key cannot use */
    h.ssh->peerSigId = (byte*)WMALLOC(1, h.ssh->ctx->heap, DYNTYPE_ID);
    AssertNotNull(h.ssh->peerSigId);
#ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP256
    h.ssh->peerSigId[0] = ID_ECDSA_SHA2_NISTP384;
#else
    h.ssh->peerSigId[0] = ID_ECDSA_SHA2_NISTP256;
#endif
    h.ssh->peerSigIdSz = 1;
    h.ssh->peerSigAlgsSeen = 1;

    AssertIntEQ(AuthOrderFail(&h, "publickey,password"), WS_SUCCESS);
    AssertIntEQ(authOrderCount, 2);
    AssertIntEQ(authOrderCalls[0], WOLFSSH_USERAUTH_PUBLICKEY);
    AssertIntEQ(authOrderCalls[1], WOLFSSH_USERAUTH_PASSWORD);
    AssertIntEQ(authOrderTypes[1], WOLFSSH_USERAUTH_PASSWORD);
    AssertTrue(AuthOrderSent(&h, "password"));

    /* Not asked for again. */
    AssertIntEQ(AuthOrderFail(&h, "publickey,password"), WS_SUCCESS);
    AssertIntEQ(authOrderCount, 1);
    AssertIntEQ(authOrderCalls[0], WOLFSSH_USERAUTH_PASSWORD);
    AssertTrue(AuthOrderSent(&h, "password"));

    FreeAuthOrderHarness(&h);
}

#ifdef WOLFSSH_KEYBOARD_INTERACTIVE
/* All three: key, keyboard-interactive three times, then password. */
static void TestClientAuthThreeMethodOrder(void)
{
    const char* all = "password,keyboard-interactive,publickey";
    AuthOrderHarness h;
    int i;

    InitAuthOrderHarness(&h);

    AssertIntEQ(AuthOrderFail(&h, all), WS_SUCCESS);
    AssertIntEQ(authOrderCount, 1);
    AssertIntEQ(authOrderCalls[0], WOLFSSH_USERAUTH_PUBLICKEY);
    AssertTrue(AuthOrderSent(&h, "publickey"));

    for (i = 0; i < 3; i++) {
        AssertIntEQ(AuthOrderFail(&h, all), WS_SUCCESS);
        AssertIntEQ(authOrderCount, 0);
        AssertTrue(AuthOrderSent(&h, "keyboard-interactive"));
    }

    AssertIntEQ(AuthOrderFail(&h, all), WS_SUCCESS);
    AssertIntEQ(authOrderCount, 1);
    AssertIntEQ(authOrderCalls[0], WOLFSSH_USERAUTH_PASSWORD);
    AssertIntEQ(authOrderTypes[0], WOLFSSH_USERAUTH_PASSWORD);
    AssertTrue(AuthOrderSent(&h, "password"));

    FreeAuthOrderHarness(&h);
}
#endif
#endif

/* Windows has no /dev/null; the null device there is "NUL". Keyed on
 * _WIN32, like the arpa/inet.h/direct.h include guard above: this is a
 * libc-availability question, not a wolfSSH API-selection one. */
#ifdef _WIN32
    #define TEST_NULL_DEVICE   "NUL"
#else
    #define TEST_NULL_DEVICE   "/dev/null"
#endif

/* Simulate Ctrl+D (stdin EOF) during password prompt; expect failure but no crash. */
static void TestPasswordEofNoCrash(void)
{
    WS_UserAuthData auth;
    int savedStdin, devNull, ret;

    if (!isatty(STDIN_FILENO)) {
        return; /* headless/CI: skip tty-dependent check */
    }

    WMEMSET(&auth, 0, sizeof(auth));

    savedStdin = dup(STDIN_FILENO);
    AssertTrue(savedStdin >= 0);
    devNull = open(TEST_NULL_DEVICE, O_RDONLY);
    AssertTrue(devNull >= 0);
    AssertTrue(dup2(devNull, STDIN_FILENO) >= 0);

    ret = ClientUserAuth(WOLFSSH_USERAUTH_PASSWORD, &auth, NULL);
    printf("TestPasswordEofNoCrash ret=%d\n", ret);
    AssertIntEQ(ret, WOLFSSH_USERAUTH_FAILURE);

    close(devNull);
    dup2(savedStdin, STDIN_FILENO);
    close(savedStdin);

    ClientFreeBuffers();
}

#define TEST_STDIN_FILE "regress_stdin.txt"

/* Points stdin at a file holding text. The caller removes the file once
 * stdin is reopened elsewhere; Windows cannot remove an open file. */
static void StdinFromText(const char* text)
{
    FILE* f;

    f = fopen(TEST_STDIN_FILE, "w");
    AssertNotNull(f);
    AssertTrue(fputs(text, f) >= 0);
    AssertIntEQ(fclose(f), 0);
    AssertNotNull(freopen(TEST_STDIN_FILE, "r", stdin));
}

/* A retry with a shorter password leaves nothing of the longer one,
 * ClientClearPassword() wipes the buffer the library was handed, and a
 * failed read leaves nothing of the last password. */
static void TestPasswordBufferWiped(void)
{
    WS_UserAuthData auth;
    const byte* pw;
    word32 i;

    StdinFromText("longerpassword\nshort\nagain\n");

    WMEMSET(&auth, 0, sizeof(auth));
    auth.type = WOLFSSH_USERAUTH_PASSWORD;
    AssertIntEQ(ClientUserAuth(WOLFSSH_USERAUTH_PASSWORD, &auth, NULL),
            WOLFSSH_USERAUTH_SUCCESS);
    AssertIntEQ(auth.sf.password.passwordSz, 14);
    AssertIntEQ(WMEMCMP(auth.sf.password.password, "longerpassword", 14), 0);

    WMEMSET(&auth, 0, sizeof(auth));
    auth.type = WOLFSSH_USERAUTH_PASSWORD;
    AssertIntEQ(ClientUserAuth(WOLFSSH_USERAUTH_PASSWORD, &auth, NULL),
            WOLFSSH_USERAUTH_SUCCESS);
    AssertIntEQ(auth.sf.password.passwordSz, 5);
    pw = auth.sf.password.password;
    AssertIntEQ(WMEMCMP(pw, "short", 6), 0);
    for (i = 6; i < 16; i++)
        AssertIntEQ(pw[i], 0);

    ClientClearPassword();
    for (i = 0; i < 16; i++)
        AssertIntEQ(pw[i], 0);

    WMEMSET(&auth, 0, sizeof(auth));
    auth.type = WOLFSSH_USERAUTH_PASSWORD;
    AssertIntEQ(ClientUserAuth(WOLFSSH_USERAUTH_PASSWORD, &auth, NULL),
            WOLFSSH_USERAUTH_SUCCESS);
    AssertIntEQ(WMEMCMP(pw, "again", 6), 0);

    /* stdin is at EOF */
    WMEMSET(&auth, 0, sizeof(auth));
    auth.type = WOLFSSH_USERAUTH_PASSWORD;
    AssertIntEQ(ClientUserAuth(WOLFSSH_USERAUTH_PASSWORD, &auth, NULL),
            WOLFSSH_USERAUTH_FAILURE);
    AssertNull(auth.sf.password.password);
    for (i = 0; i < 16; i++)
        AssertIntEQ(pw[i], 0);

    ClientFreeBuffers();
    AssertNotNull(freopen(TEST_NULL_DEVICE, "r", stdin));
    AssertIntEQ(remove(TEST_STDIN_FILE), 0);
}

/* An idle receive still gets its flush. The receive runs first and reports
 * want-read, and the queued byte is pushed anyway, so ssh->error carries the
 * write the socket would not take. */
static int recvCallCount;

static WS_MAYBE_UNUSED int WantWriteSend(WOLFSSH* ssh, void* buf, word32 sz,
        void* ctx)
{
    (void)ssh; (void)buf; (void)sz; (void)ctx;
    return WS_CBIO_ERR_WANT_WRITE;
}

static WS_MAYBE_UNUSED int WantReadRecv(WOLFSSH* ssh, void* buf, word32 sz,
        void* ctx)
{
    (void)ssh; (void)buf; (void)sz; (void)ctx;
    recvCallCount++;
    return WS_CBIO_ERR_WANT_READ;
}

#ifndef NO_WOLFSSH_CLIENT
static void TestWorkerReadsWhenSendWouldBlock(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    int ret;

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    AssertNotNull(ctx);

    wolfSSH_SetIOSend(ctx, WantWriteSend);
    wolfSSH_SetIORecv(ctx, WantReadRecv);

    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);

    /* prime with pending outbound data so wolfSSH_SendPacket() is hit */
    ssh->outputBuffer.length = 1;
    ssh->outputBuffer.idx = 0;
    ssh->outputBuffer.buffer[0] = 0;

    recvCallCount = 0;

    ret = wolfSSH_worker(ssh, NULL);

    AssertIntEQ(ret, WS_FATAL_ERROR);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_WANT_WRITE);
    AssertIntEQ(recvCallCount, 1);
    AssertTrue(wolfSSH_OutputPending(ssh));

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}
#endif /* !NO_WOLFSSH_CLIENT */


#ifdef KEXDH_REPLY_REGRESS_KEX_ALGO
/* If queued output cannot be sent, a send takes none of the new data. After
 * a retry, the peer gets the data once. */
static void TestChannelSendPreFlushWantWrite(void)
{
    KexReplyHarness harness;
    KexReplyRunResult result;
    WOLFSSH_CHANNEL* channel;
    byte p1[16], p2[16], p3[16], p4[16];
    byte rx[64];
    word32 length;
    word32 window;

    WMEMSET(p1, 'a', sizeof(p1));
    WMEMSET(p2, 'b', sizeof(p2));
    WMEMSET(p3, 'c', sizeof(p3));
    WMEMSET(p4, 'd', sizeof(p4));

    InitKexReplyHarness(&harness, REGRESS_DEFAULT_KEY_ALGO,
            REGRESS_DEFAULT_KEY_PATH, 0, NULL);
    RunKexReplyHandshake(&harness, &result);
    AssertTrue(result.clientSuccess);
    AssertTrue(result.serverSuccess);
    channel = harness.client->channelList;
    AssertNotNull(channel);

    /* An IGNORE queued ahead, so no channel data is waiting */
    wolfSSH_SetIOSend(harness.clientCtx, WantWriteSend);
    AssertIntEQ(wolfSSH_SendIgnore(harness.client, NULL, 0), WS_WANT_WRITE);
    length = harness.client->outputBuffer.length;
    window = channel->peerWindowSz;
    AssertIntEQ(wolfSSH_stream_send(harness.client, p3, sizeof(p3)),
            WS_WANT_WRITE);
    AssertIntEQ(harness.client->outputBuffer.length, length);
    AssertIntEQ(channel->peerWindowSz, window);

    wolfSSH_SetIOSend(harness.clientCtx, DuplexSend);
    AssertIntEQ(wolfSSH_stream_send(harness.client, p3, sizeof(p3)),
            sizeof(p3));
    PumpDuplexPair(&harness);
    AssertIntEQ(wolfSSH_stream_read(harness.server, rx, sizeof(rx)),
            sizeof(p3));
    AssertIntEQ(WMEMCMP(rx, p3, sizeof(p3)), 0);
    AssertTrue(wolfSSH_stream_read(harness.server, rx, sizeof(rx)) <= 0);
    AssertIntEQ(wolfSSH_get_error(harness.server), WS_WANT_READ);

    /* The same for extended data */
    wolfSSH_SetIOSend(harness.clientCtx, WantWriteSend);
    AssertIntEQ(wolfSSH_SendIgnore(harness.client, NULL, 0), WS_WANT_WRITE);
    length = harness.client->outputBuffer.length;
    window = channel->peerWindowSz;
    AssertIntEQ(wolfSSH_extended_data_send(harness.client, p4, sizeof(p4)),
            WS_WANT_WRITE);
    AssertIntEQ(harness.client->outputBuffer.length, length);
    AssertIntEQ(channel->peerWindowSz, window);

    wolfSSH_SetIOSend(harness.clientCtx, DuplexSend);
    AssertIntEQ(wolfSSH_extended_data_send(harness.client, p4, sizeof(p4)),
            sizeof(p4));
    PumpDuplexPair(&harness);
    AssertIntEQ(wolfSSH_extended_data_read(harness.server, rx, sizeof(rx)),
            sizeof(p4));
    AssertIntEQ(WMEMCMP(rx, p4, sizeof(p4)), 0);
    AssertIntEQ(wolfSSH_extended_data_read(harness.server, rx, sizeof(rx)), 0);

    /* Channel data queued ahead */
    wolfSSH_SetIOSend(harness.clientCtx, WantWriteSend);
    AssertIntEQ(wolfSSH_stream_send(harness.client, p1, sizeof(p1)),
            sizeof(p1));
    length = harness.client->outputBuffer.length;
    window = channel->peerWindowSz;
    AssertIntEQ(wolfSSH_stream_send(harness.client, p2, sizeof(p2)),
            WS_WANT_WRITE);
    AssertIntEQ(harness.client->outputBuffer.length, length);
    AssertIntEQ(channel->peerWindowSz, window);

    wolfSSH_SetIOSend(harness.clientCtx, DuplexSend);
    AssertIntEQ(wolfSSH_stream_send(harness.client, p2, sizeof(p2)),
            sizeof(p2));
    PumpDuplexPair(&harness);
    AssertIntEQ(wolfSSH_stream_read(harness.server, rx, sizeof(rx)),
            sizeof(p1) + sizeof(p2));
    AssertIntEQ(WMEMCMP(rx, p1, sizeof(p1)), 0);
    AssertIntEQ(WMEMCMP(rx + sizeof(p1), p2, sizeof(p2)), 0);
    AssertTrue(wolfSSH_stream_read(harness.server, rx, sizeof(rx)) <= 0);
    AssertIntEQ(wolfSSH_get_error(harness.server), WS_WANT_READ);

    FreeKexReplyHarness(&harness);
}

/* A flush of earlier output that crosses the highwater mark starts a key
 * exchange, and the send then frames nothing behind the KEXINIT. */
static void TestChannelSendPreFlushStartsRekey(void)
{
    KexReplyHarness harness;
    KexReplyRunResult result;
    WOLFSSH_CHANNEL* channel;
    byte p[16];
    byte rx[64];
    word32 window;

    WMEMSET(p, 'e', sizeof(p));

    InitKexReplyHarness(&harness, REGRESS_DEFAULT_KEY_ALGO,
            REGRESS_DEFAULT_KEY_PATH, 0, NULL);
    RunKexReplyHandshake(&harness, &result);
    AssertTrue(result.clientSuccess);
    AssertTrue(result.serverSuccess);
    channel = harness.client->channelList;
    AssertNotNull(channel);

    wolfSSH_SetIOSend(harness.clientCtx, WantWriteSend);
    AssertIntEQ(wolfSSH_SendIgnore(harness.client, NULL, 0), WS_WANT_WRITE);
    AssertIntEQ(wolfSSH_SetHighwater(harness.client, 1), WS_SUCCESS);
    wolfSSH_SetIOSend(harness.clientCtx, DuplexSend);
    window = channel->peerWindowSz;
    AssertIntEQ(wolfSSH_stream_send(harness.client, p, sizeof(p)),
            WS_REKEYING);
    AssertIntEQ(wolfSSH_get_error(harness.client), WS_REKEYING);
    AssertTrue(wolfSSH_RekeyPending(harness.client));
    AssertFalse(wolfSSH_OutputPending(harness.client));
    AssertIntEQ(channel->peerWindowSz, window);

    AssertIntEQ(wolfSSH_SetHighwater(harness.client, DEFAULT_HIGHWATER_MARK),
            WS_SUCCESS);
    PumpDuplexPair(&harness);
    AssertIntEQ(wolfSSH_stream_send(harness.client, p, sizeof(p)), sizeof(p));
    PumpDuplexPair(&harness);
    AssertIntEQ(wolfSSH_stream_read(harness.server, rx, sizeof(rx)),
            sizeof(p));
    AssertIntEQ(WMEMCMP(rx, p, sizeof(p)), 0);

    /* The same for extended data */
    wolfSSH_SetIOSend(harness.clientCtx, WantWriteSend);
    AssertIntEQ(wolfSSH_SendIgnore(harness.client, NULL, 0), WS_WANT_WRITE);
    AssertIntEQ(wolfSSH_SetHighwater(harness.client, 1), WS_SUCCESS);
    wolfSSH_SetIOSend(harness.clientCtx, DuplexSend);
    window = channel->peerWindowSz;
    AssertIntEQ(wolfSSH_extended_data_send(harness.client, p, sizeof(p)),
            WS_REKEYING);
    AssertIntEQ(wolfSSH_get_error(harness.client), WS_REKEYING);
    AssertTrue(wolfSSH_RekeyPending(harness.client));
    AssertFalse(wolfSSH_OutputPending(harness.client));
    AssertIntEQ(channel->peerWindowSz, window);

    AssertIntEQ(wolfSSH_SetHighwater(harness.client, DEFAULT_HIGHWATER_MARK),
            WS_SUCCESS);
    PumpDuplexPair(&harness);
    AssertIntEQ(wolfSSH_extended_data_send(harness.client, p, sizeof(p)),
            sizeof(p));
    PumpDuplexPair(&harness);
    AssertIntEQ(wolfSSH_extended_data_read(harness.server, rx, sizeof(rx)),
            sizeof(p));
    AssertIntEQ(WMEMCMP(rx, p, sizeof(p)), 0);

    FreeKexReplyHarness(&harness);
}

static int duplexSendBudget;

/* Passes duplexSendBudget writes to the peer, then reports would-block. */
static int DuplexSendThenBlock(WOLFSSH* ssh, void* buf, word32 sz, void* ctx)
{
    if (duplexSendBudget == 0)
        return WS_CBIO_ERR_WANT_WRITE;
    duplexSendBudget--;
    return DuplexSend(ssh, buf, sz, ctx);
}

/* If the KEXINIT that the queued output starts cannot be sent either, a send
 * takes none of the new data, and the next send waits for the exchange. */
static void TestChannelSendPreFlushRekeyBlocks(void)
{
    KexReplyHarness harness;
    KexReplyRunResult result;
    WOLFSSH_CHANNEL* channel;
    byte p[16];
    byte rx[64];
    word32 window;

    WMEMSET(p, 'f', sizeof(p));

    InitKexReplyHarness(&harness, REGRESS_DEFAULT_KEY_ALGO,
            REGRESS_DEFAULT_KEY_PATH, 0, NULL);
    RunKexReplyHandshake(&harness, &result);
    AssertTrue(result.clientSuccess);
    AssertTrue(result.serverSuccess);
    channel = harness.client->channelList;
    AssertNotNull(channel);

    /* The queued IGNORE goes out, then the KEXINIT it starts is refused */
    wolfSSH_SetIOSend(harness.clientCtx, WantWriteSend);
    AssertIntEQ(wolfSSH_SendIgnore(harness.client, NULL, 0), WS_WANT_WRITE);
    AssertIntEQ(wolfSSH_SetHighwater(harness.client, 1), WS_SUCCESS);
    duplexSendBudget = 1;
    wolfSSH_SetIOSend(harness.clientCtx, DuplexSendThenBlock);
    window = channel->peerWindowSz;
    AssertIntEQ(wolfSSH_stream_send(harness.client, p, sizeof(p)),
            WS_WANT_WRITE);
    AssertTrue(wolfSSH_RekeyPending(harness.client));
    AssertTrue(wolfSSH_OutputPending(harness.client));
    AssertIntEQ(channel->peerWindowSz, window);
    AssertIntEQ(wolfSSH_get_error(harness.client), WS_WANT_WRITE);

    /* Channel sends refuse at entry while the exchange runs */
    AssertIntEQ(wolfSSH_ChannelIdSend(harness.client, channel->channel, p,
            sizeof(p)), WS_REKEYING);
    AssertIntEQ(wolfSSH_get_error(harness.client), WS_REKEYING);
    harness.client->error = WS_WANT_WRITE;
    AssertIntEQ(wolfSSH_ChannelIdSendExt(harness.client, channel->channel, p,
            sizeof(p)), WS_REKEYING);
    AssertIntEQ(wolfSSH_get_error(harness.client), WS_REKEYING);
    AssertIntEQ(channel->peerWindowSz, window);

    AssertIntEQ(wolfSSH_stream_send(harness.client, p, sizeof(p)),
            WS_FATAL_ERROR);
    AssertIntEQ(wolfSSH_get_error(harness.client), WS_REKEYING);
    AssertIntEQ(channel->peerWindowSz, window);

    wolfSSH_SetIOSend(harness.clientCtx, DuplexSend);
    AssertIntEQ(wolfSSH_SetHighwater(harness.client, DEFAULT_HIGHWATER_MARK),
            WS_SUCCESS);
    PumpDuplexPair(&harness);
    AssertIntEQ(wolfSSH_stream_send(harness.client, p, sizeof(p)), sizeof(p));
    PumpDuplexPair(&harness);
    AssertIntEQ(wolfSSH_stream_read(harness.server, rx, sizeof(rx)),
            sizeof(p));
    AssertIntEQ(WMEMCMP(rx, p, sizeof(p)), 0);

    FreeKexReplyHarness(&harness);
}

#ifdef WOLFSSH_SFTP
/* If sending queued output starts a key exchange while SFTP sends its INIT,
 * the caller sees WS_REKEYING, and calling connect again finishes the exchange
 * and sends the INIT once. */
static void TestSftpConnectPreFlushStartsRekey(void)
{
    KexReplyHarness harness;
    KexReplyRunResult result;
    word32 step;
    byte stderrMsg[8];
    byte rx[64];
    const byte init[] = { 0, 0, 0, 5, WOLFSSH_FTP_INIT, 0, 0, 0,
        WOLFSSH_SFTP_VERSION };

    WMEMSET(stderrMsg, 'h', sizeof(stderrMsg));

    InitKexReplyHarness(&harness, REGRESS_DEFAULT_KEY_ALGO,
            REGRESS_DEFAULT_KEY_PATH, 0, NULL);
    RunKexReplyHandshake(&harness, &result);
    AssertTrue(result.clientSuccess);
    AssertTrue(result.serverSuccess);

    wolfSSH_SetIOSend(harness.clientCtx, WantWriteSend);
    AssertIntEQ(wolfSSH_SendIgnore(harness.client, NULL, 0), WS_WANT_WRITE);
    AssertIntEQ(wolfSSH_SetHighwater(harness.client, 1), WS_SUCCESS);
    wolfSSH_SetIOSend(harness.clientCtx, DuplexSend);
    AssertIntEQ(wolfSSH_SFTP_connect(harness.client), WS_FATAL_ERROR);
    AssertIntEQ(wolfSSH_get_error(harness.client), WS_REKEYING);
    AssertTrue(wolfSSH_RekeyPending(harness.client));
    AssertIntEQ(harness.client->sftpState, SFTP_BEGIN);

    /* Stderr arriving during the exchange does not stop it */
    AssertIntEQ(wolfSSH_extended_data_send(harness.server, stderrMsg,
            sizeof(stderrMsg)), sizeof(stderrMsg));

    /* Only connect drives the client, as an application's retry loop does */
    AssertIntEQ(wolfSSH_SetHighwater(harness.client, DEFAULT_HIGHWATER_MARK),
            WS_SUCCESS);
    for (step = 0; step < REGRESS_MAX_HANDSHAKE_STEPS &&
            harness.client->sftpState == SFTP_BEGIN; step++) {
        AssertIntEQ(wolfSSH_SFTP_connect(harness.client), WS_FATAL_ERROR);
        AssertTrue(IsPumpRetryable(wolfSSH_get_error(harness.client)));
        if (wolfSSH_worker(harness.server, NULL) < WS_SUCCESS) {
            AssertTrue(IsPumpRetryable(wolfSSH_get_error(harness.server)));
        }
    }
    AssertIntEQ(harness.client->sftpState, SFTP_RECV);
    AssertFalse(wolfSSH_RekeyPending(harness.client));
    AssertIntEQ(wolfSSH_extended_data_read(harness.client, rx, sizeof(rx)),
            sizeof(stderrMsg));
    AssertIntEQ(WMEMCMP(rx, stderrMsg, sizeof(stderrMsg)), 0);

    PumpDuplexPair(&harness);
    AssertIntEQ(wolfSSH_stream_read(harness.server, rx, sizeof(rx)),
            sizeof(init));
    AssertIntEQ(WMEMCMP(rx, init, sizeof(init)), 0);
    AssertTrue(wolfSSH_stream_read(harness.server, rx, sizeof(rx)) <= 0);
    AssertIntEQ(wolfSSH_get_error(harness.server), WS_WANT_READ);

    FreeKexReplyHarness(&harness);
}
#endif /* WOLFSSH_SFTP */
#endif /* KEXDH_REPLY_REGRESS_KEX_ALGO */


/* A flush that empties the output buffer clears the WS_WANT_WRITE an earlier
 * blocked flush left in ssh->error, so wolfSSH_get_error() does not report a
 * wait on a socket with nothing to send. Issue 1401, T75. */
static void TestSendPacketClearsStaleWantWrite(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    MemIo io;
    byte out[64];

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    AssertNotNull(ctx);
    wolfSSH_SetIORecv(ctx, MemRecv);
    wolfSSH_SetIOSend(ctx, MemSend);
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    MemIoInit(&io, NULL, 0, out, sizeof(out));
    wolfSSH_SetIOReadCtx(ssh, &io);
    wolfSSH_SetIOWriteCtx(ssh, &io);
    AssertIntEQ(wolfSSH_SetHighwater(ssh, 0), WS_SUCCESS);

    /* 8 bytes framed and unsent; outputBuffer holds at least 16 */
    ssh->outputBuffer.length = 8;
    ssh->outputBuffer.idx = 0;

    io.blockNext = 1;
    AssertIntEQ(wolfSSH_SendPacket(ssh), WS_WANT_WRITE);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_WANT_WRITE);
    AssertIntEQ(wolfSSH_OutputPending(ssh), 1);

    AssertIntEQ(wolfSSH_SendPacket(ssh), WS_SUCCESS);
    AssertIntEQ(wolfSSH_OutputPending(ssh), 0);
    AssertIntEQ(io.outSz, 8);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_SUCCESS);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}

#ifdef WOLFSSH_SFTP
/* Test that wolfSSH_SFTP_buffer_send() properly handles WS_WANT_WRITE when
 * SSH output buffer has pending data. This is a regression test for
 * the SFTP hang issue with non-blocking sockets.
 *
 * The fix checks for pending data in ssh->outputBuffer at the start of
 * wolfSSH_SFTP_buffer_send() and returns WS_WANT_WRITE if the flush fails. */
static int sftpWantWriteCallCount = 0;

static int SftpWantWriteSendCb(WOLFSSH* ssh, void* buf, word32 sz, void* ctx)
{
    (void)ssh; (void)buf; (void)ctx;
    sftpWantWriteCallCount++;
    /* First call returns WANT_WRITE, subsequent calls succeed */
    if (sftpWantWriteCallCount == 1) {
        return WS_CBIO_ERR_WANT_WRITE;
    }
    return (int)sz;
}

static int SftpDummyRecv(WOLFSSH* ssh, void* buf, word32 sz, void* ctx)
{
    (void)ssh; (void)buf; (void)sz; (void)ctx;
    return WS_CBIO_ERR_WANT_READ;
}

static void TestSftpBufferSendPendingOutput(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    byte testData[16];
    int ret;

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    AssertNotNull(ctx);

    wolfSSH_SetIOSend(ctx, SftpWantWriteSendCb);
    wolfSSH_SetIORecv(ctx, SftpDummyRecv);

    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);

    WMEMSET(testData, 0x42, sizeof(testData));

    /* Simulate pending data in SSH output buffer (as if previous send
     * returned WS_WANT_WRITE and data was buffered).
     * Note: outputBuffer is initialized by BufferInit() with bufferSz set
     * to at least STATIC_BUFFER_LEN (16 bytes), so we use a smaller value. */
    ssh->outputBuffer.length = 8;   /* 8 bytes pending */
    ssh->outputBuffer.idx = 0;      /* none sent yet */

    sftpWantWriteCallCount = 0;

    /* Call wolfSSH_TestSftpBufferSend - should return WS_WANT_WRITE because
     * the fix detects pending data in outputBuffer and tries to flush it,
     * which fails with WS_WANT_WRITE from our callback.
     *
     * Before the fix, the function would ignore the pending SSH output buffer
     * data and proceed to send new SFTP data, leading to a hang because the
     * pending data was never flushed. */
    ret = wolfSSH_TestSftpBufferSend(ssh, testData, sizeof(testData), 0);
    AssertIntEQ(ret, WS_WANT_WRITE);

    /* Verify the SSH output buffer still has pending data */
    AssertTrue(ssh->outputBuffer.length > ssh->outputBuffer.idx);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}

#if !defined(NO_WOLFSSH_CLIENT) || (!defined(NO_WOLFSSH_SERVER) && \
        !defined(USE_WINDOWS_API) && !defined(NO_FILESYSTEM))
/* Stands in for a rekey starting: the highwater mark fires on a send and the
 * session is keying when the send returns. */
static int SftpRekeyHighwaterCb(byte side, void* ctx)
{
    WOLFSSH* ssh = (WOLFSSH*)ctx;

    WOLFSSH_UNUSED(side);
    ssh->isKeying |= WOLFSSH_SELF_IS_KEYING;
    return WS_SUCCESS;
}
#endif

/* A buffer cut short by the maximum packet size, with the window still open,
 * goes out in full. A blocked socket is still WS_WANT_WRITE. Issue 1401. */
static void TestSftpBufferSendPacketCap(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    WOLFSSH_CHANNEL* channel;
    MemIo io;
    byte out[1024];
    byte data[64];
    word32 idx;

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    AssertNotNull(ctx);
    wolfSSH_SetIORecv(ctx, MemRecv);
    wolfSSH_SetIOSend(ctx, MemSend);
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    MemIoInit(&io, NULL, 0, out, sizeof(out));
    wolfSSH_SetIOReadCtx(ssh, &io);
    wolfSSH_SetIOWriteCtx(ssh, &io);
    AssertIntEQ(wolfSSH_SetHighwater(ssh, 0), WS_SUCCESS);

    channel = ChannelNew(ssh, ID_CHANTYPE_SESSION, 1024, 1024);
    AssertNotNull(channel);
    AssertIntEQ(ChannelAppend(ssh, channel), WS_SUCCESS);
    WMEMSET(data, 0x5A, sizeof(data));

    /* each packet takes 16 bytes, and the window has room for them all */
    channel->peerWindowSz = 1024;
    channel->peerMaxPacketSz = 16;
    idx = 0;
    AssertIntEQ(wolfSSH_TestSftpBufferSendFinish(ssh, data, sizeof(data),
            &idx), WS_SUCCESS);
    AssertIntEQ(idx, sizeof(data));
    AssertIntEQ(wolfSSH_OutputPending(ssh), 0);

    /* a blocked socket holds the first packet */
    io.blockNext = 1;
    idx = 0;
    AssertIntEQ(wolfSSH_TestSftpBufferSendFinish(ssh, data, sizeof(data),
            &idx), WS_WANT_WRITE);
    AssertIntEQ(idx, 16);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_WANT_WRITE);
    AssertIntEQ(wolfSSH_OutputPending(ssh), 1);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}

#if !defined(NO_WOLFSSH_CLIENT) || (!defined(NO_WOLFSSH_SERVER) && \
        !defined(NO_FILESYSTEM))
/* Write a big-endian uint32 (the SFTP wire encoding). */
static void SftpPutU32(word32 val, byte* out)
{
    out[0] = (byte)(val >> 24);
    out[1] = (byte)(val >> 16);
    out[2] = (byte)(val >> 8);
    out[3] = (byte)(val);
}

/* Read a big-endian uint32 (the SFTP wire encoding). */
static word32 SftpGetU32(const byte* in)
{
    return ((word32)in[0] << 24) | ((word32)in[1] << 16) |
           ((word32)in[2] << 8)  | (word32)in[3];
}
#endif

#ifdef USE_WINDOWS_API
    #define SFTP_TEST_PID() ((unsigned long)GetCurrentProcessId())
#else
    #define SFTP_TEST_PID() ((unsigned long)getpid())
#endif

#ifndef NO_WOLFSSH_CLIENT
/* Start one client request that is longer than the peer's window, or that a
 * rekey cuts off after its first packet. Returns the session error. */
static int SftpClientRequestStopped(int op, int rekey)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    MemIo io;
    WS_SFTP_FILEATRB atrb;
    byte out[1024];
    byte data[16];
    byte handle[4] = { 0, 0, 0, 1 };
    word32 handleSz = sizeof(handle);
    word32 ofst[2] = { 0, 0 };
    char path[] = "/x";
    int ret = WS_SUCCESS;
    int err;

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    AssertNotNull(ctx);
    wolfSSH_SetIORecv(ctx, MemRecv);
    wolfSSH_SetIOSend(ctx, MemSend);
    if (rekey) {
        wolfSSH_SetHighwaterCb(ctx, 1, SftpRekeyHighwaterCb);
    }
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    ssh->connectState = CONNECT_DONE;
    ssh->sftpState = SFTP_DONE;
    MemIoInit(&io, NULL, 0, out, sizeof(out));
    wolfSSH_SetIOReadCtx(ssh, &io);
    wolfSSH_SetIOWriteCtx(ssh, &io);
    if (!rekey) {
        AssertIntEQ(wolfSSH_SetHighwater(ssh, 0), WS_SUCCESS);
    }
    AddSessionChannel(ssh);
    /* every request is longer than 8 bytes */
    if (rekey) {
        ssh->channelList->peerMaxPacketSz = 8;
    }
    else {
        ssh->channelList->peerWindowSz = 8;
    }
    WMEMSET(&atrb, 0, sizeof(atrb));
    WMEMSET(data, 0, sizeof(data));

    switch (op) {
        case SFTP_OP_OPEN:
            ret = wolfSSH_SFTP_Open(ssh, path, WOLFSSH_FXF_READ, &atrb,
                    handle, &handleSz);
            break;
        case SFTP_OP_READ:
            ret = wolfSSH_SFTP_SendReadPacket(ssh, handle, handleSz, ofst,
                    data, sizeof(data));
            break;
        case SFTP_OP_WRITE:
            ret = wolfSSH_SFTP_SendWritePacket(ssh, handle, handleSz, ofst,
                    data, sizeof(data));
            break;
        case SFTP_OP_SETSTAT:
            ret = wolfSSH_SFTP_SetSTAT(ssh, path, &atrb);
            break;
        case SFTP_OP_MKDIR:
            ret = wolfSSH_SFTP_MKDIR(ssh, path, &atrb);
            break;
        default:
            AssertTrue(0);
    }

    AssertTrue(ret < 0);
    AssertIntEQ(wolfSSH_OutputPending(ssh), 0);
    AssertTrue(io.outSz > 0);
    err = wolfSSH_get_error(ssh);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);

    return err;
}

/* A client request held by the peer's window or a rekey, with nothing
 * queued, reports WS_WINDOW_FULL or WS_REKEYING, not WS_WANT_WRITE. Rename
 * sends a STAT first, so its own request is not reached here. */
static void TestSftpClientRequestStopped(void)
{
    static const int ops[] = {
        SFTP_OP_OPEN, SFTP_OP_READ, SFTP_OP_WRITE,
        SFTP_OP_SETSTAT, SFTP_OP_MKDIR
    };
    word32 i;

    for (i = 0; i < (word32)(sizeof(ops) / sizeof(ops[0])); i++) {
        AssertIntEQ(SftpClientRequestStopped(ops[i], 0), WS_WINDOW_FULL);
        AssertIntEQ(SftpClientRequestStopped(ops[i], 1), WS_REKEYING);
    }
}

enum {
    HELD_OPEN,
    HELD_READ,
    HELD_WRITE,
    HELD_SETSTAT,
    HELD_MKDIR,
    HELD_RENAME,
    HELD_CHMOD,
#ifndef NO_FILESYSTEM
    HELD_PUT,
#endif
    HELD_COUNT
};

#ifndef NO_FILESYSTEM
static char heldLocal[48];
#endif

/* Concatenates the CHANNEL_DATA the client sent, which must frame as whole
 * SFTP packets, and stores their types. Returns the packet count, or -1. */
static int HeldSentTypes(const byte* out, word32 outSz, byte* types,
        int maxTypes)
{
    byte stream[1024];
    word32 streamSz = 0;
    word32 idx = 0;
    int count = 0;

    while (idx + UINT32_SZ + PAD_LENGTH_SZ + MSG_ID_SZ <= outSz) {
        word32 pktSz = SftpGetU32(out + idx);

        if (out[idx + UINT32_SZ + PAD_LENGTH_SZ] == MSGID_CHANNEL_DATA) {
            word32 dataIdx = idx + UINT32_SZ + PAD_LENGTH_SZ + MSG_ID_SZ
                    + UINT32_SZ;
            word32 dataSz = SftpGetU32(out + dataIdx);

            if (streamSz + dataSz > sizeof(stream))
                return -1;
            WMEMCPY(stream + streamSz, out + dataIdx + UINT32_SZ, dataSz);
            streamSz += dataSz;
        }
        idx += UINT32_SZ + pktSz;
    }
    if (idx != outSz)
        return -1;

    idx = 0;
    while (idx < streamSz) {
        if (idx + LENGTH_SZ + MSG_ID_SZ > streamSz || count >= maxTypes)
            return -1;
        types[count++] = stream[idx + LENGTH_SZ];
        idx += LENGTH_SZ + SftpGetU32(stream + idx);
    }
    return (idx == streamSz) ? count : -1;
}

static void* HeldState(WOLFSSH* ssh, int op)
{
    switch (op) {
        case HELD_OPEN:    return ssh->openState;
        case HELD_READ:    return ssh->sendReadState;
        case HELD_WRITE:   return ssh->sendWriteState;
        case HELD_SETSTAT: return ssh->setatrState;
        case HELD_MKDIR:   return ssh->mkdirState;
        case HELD_RENAME:  return ssh->renameState;
        case HELD_CHMOD:   return ssh->chmodState;
    #ifndef NO_FILESYSTEM
        case HELD_PUT:     return ssh->putState;
    #endif
        default:           return NULL;
    }
}

/* Runs op once. Returns 1 when it is done, 0 when it is waiting. */
static int HeldCall(WOLFSSH* ssh, int op)
{
    WS_SFTP_FILEATRB atrb;
    byte data[16];
    byte handle[32];
    byte fileHandle[4] = { 0, 0, 0, 1 };
    word32 handleSz = sizeof(handle);
    word32 ofst[2] = { 0, 0 };
    char path[] = "/x";
    char newPath[] = "/y";
    char mode[] = "644";
    int ret = WS_FATAL_ERROR;
    int err;

    WMEMSET(&atrb, 0, sizeof(atrb));
    WMEMSET(data, 0x5A, sizeof(data));

    switch (op) {
        case HELD_OPEN:
            ret = wolfSSH_SFTP_Open(ssh, path, WOLFSSH_FXF_READ, &atrb,
                    handle, &handleSz);
            break;
        case HELD_READ:
            ret = wolfSSH_SFTP_SendReadPacket(ssh, fileHandle,
                    sizeof(fileHandle), ofst, data, sizeof(data));
            break;
        case HELD_WRITE:
            ret = wolfSSH_SFTP_SendWritePacket(ssh, fileHandle,
                    sizeof(fileHandle), ofst, data, sizeof(data));
            break;
        case HELD_SETSTAT:
            ret = wolfSSH_SFTP_SetSTAT(ssh, path, &atrb);
            break;
        case HELD_MKDIR:
            ret = wolfSSH_SFTP_MKDIR(ssh, path, &atrb);
            break;
        case HELD_RENAME:
            ret = wolfSSH_SFTP_Rename(ssh, path, newPath);
            break;
        case HELD_CHMOD:
            ret = wolfSSH_SFTP_CHMOD(ssh, path, mode);
            break;
    #ifndef NO_FILESYSTEM
        case HELD_PUT:
            ret = wolfSSH_SFTP_Put(ssh, heldLocal, path, 0, NULL);
            break;
    #endif
        default:
            AssertTrue(0);
    }

    if (ret >= 0)
        return 1;
    err = wolfSSH_get_error(ssh);
    AssertTrue(err == WS_WANT_READ || err == WS_WANT_WRITE ||
            err == WS_WINDOW_FULL || err == WS_REKEYING ||
            err == WS_CHAN_RXD);
    return 0;
}

/* Appends a reply to request reqId to in at *inSz. */
static void HeldReply(WOLFSSH* ssh, byte type, word32 reqId, byte* in,
        word32 inCap, word32* inSz)
{
    static const byte status[] = {
        0, 0, 0, 0,  0, 0, 0, 0,  0, 0, 0, 0
    };
    static const byte handle[] = { 0, 0, 0, 4,  0, 0, 0, 1 };
    static const byte data[] = { 0, 0, 0, 4,  'd', 'a', 't', 'a' };
    static const byte attrs[] = { 0, 0, 0, 0 };
    const byte* body;
    word32 bodySz;

    switch (type) {
        case WOLFSSH_FTP_STATUS: body = status; bodySz = sizeof(status); break;
        case WOLFSSH_FTP_HANDLE: body = handle; bodySz = sizeof(handle); break;
        case WOLFSSH_FTP_DATA:   body = data;   bodySz = sizeof(data);   break;
        default:                 body = attrs;  bodySz = sizeof(attrs);  break;
    }
    *inSz += BuildSftpReplyPacket(ssh->channelList->channel,
            MSG_ID_SZ + UINT32_SZ + bodySz, type, reqId, body, bodySz,
            in + *inSz, inCap - *inSz);
}

/* Holds op's request on a window too small for it, then opens the window and
 * answers it. The request goes out once, whole, and the state is cleared. */
static void SftpClientHeldResume(int op)
{
    static const struct {
        byte stat;      /* a STAT goes out ahead of the held request */
        byte sent[3];   /* request types, in order */
        byte replies[3];
        int count;
    } plan[HELD_COUNT] = {
        { 0, { WOLFSSH_FTP_OPEN }, { WOLFSSH_FTP_HANDLE }, 1 },
        { 0, { WOLFSSH_FTP_READ }, { WOLFSSH_FTP_DATA }, 1 },
        { 0, { WOLFSSH_FTP_WRITE }, { WOLFSSH_FTP_STATUS }, 1 },
        { 0, { WOLFSSH_FTP_SETSTAT }, { WOLFSSH_FTP_STATUS }, 1 },
        { 0, { WOLFSSH_FTP_MKDIR }, { WOLFSSH_FTP_STATUS }, 1 },
        { 1, { WOLFSSH_FTP_STAT, WOLFSSH_FTP_RENAME },
            { WOLFSSH_FTP_ATTRS, WOLFSSH_FTP_STATUS }, 2 },
        { 1, { WOLFSSH_FTP_STAT, WOLFSSH_FTP_SETSTAT },
            { WOLFSSH_FTP_ATTRS, WOLFSSH_FTP_STATUS }, 2 },
    #ifndef NO_FILESYSTEM
        { 0, { WOLFSSH_FTP_OPEN, WOLFSSH_FTP_WRITE, WOLFSSH_FTP_CLOSE },
            { WOLFSSH_FTP_HANDLE, WOLFSSH_FTP_STATUS, WOLFSSH_FTP_STATUS },
            3 },
    #endif
    };
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    MemIo io;
    byte in[512];
    byte out[2048];
    byte adjust[8];
    byte types[4];
    word32 inSz = 0;
    word32 reqId;
    word32 window = 8;
    int i;
    int done = 0;

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    AssertNotNull(ctx);
    wolfSSH_SetIORecv(ctx, MemRecv);
    wolfSSH_SetIOSend(ctx, MemSend);
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    ssh->connectState = CONNECT_DONE;
    ssh->sftpState = SFTP_DONE;
    AssertIntEQ(wolfSSH_SetHighwater(ssh, 0), WS_SUCCESS);
    AddSessionChannel(ssh);
    reqId = ssh->reqId;

    /* the STAT for "/x" fits; 8 bytes are left for the held request */
    if (plan[op].stat) {
        window += WOLFSSH_SFTP_HEADER + UINT32_SZ + 2;
        HeldReply(ssh, WOLFSSH_FTP_ATTRS, reqId, in, sizeof(in), &inSz);
    }
    ssh->channelList->peerWindowSz = window;
    MemIoInit(&io, in, inSz, out, sizeof(out));
    wolfSSH_SetIOReadCtx(ssh, &io);
    wolfSSH_SetIOWriteCtx(ssh, &io);

    /* held by the window, then waiting on the peer */
    AssertIntEQ(HeldCall(ssh, op), 0);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_WINDOW_FULL);
    AssertNotNull(HeldState(ssh, op));
    AssertIntEQ(HeldCall(ssh, op), 0);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_WANT_READ);
    AssertNotNull(HeldState(ssh, op));
    AssertIntEQ(io.inOff, io.inSz);

    /* the peer opens the window and answers */
    SftpPutU32(ssh->channelList->channel, adjust);
    SftpPutU32(4096, adjust + UINT32_SZ);
    inSz = WrapPacket(MSGID_CHANNEL_WINDOW_ADJUST, adjust, sizeof(adjust),
            in, sizeof(in));
    for (i = plan[op].stat; i < plan[op].count; i++) {
        HeldReply(ssh, plan[op].replies[i], reqId + (word32)i, in,
                sizeof(in), &inSz);
    }
    io.in = in;
    io.inSz = inSz;
    io.inOff = 0;

    for (i = 0; i < 32 && !done; i++) {
        done = HeldCall(ssh, op);
    }
    AssertIntEQ(done, 1);
    AssertIntEQ(io.inOff, io.inSz);
    AssertNull(HeldState(ssh, op));
    AssertNull(ssh->openState);

    AssertIntEQ(HeldSentTypes(out, io.outSz, types, (int)sizeof(types)),
            plan[op].count);
    for (i = 0; i < plan[op].count; i++) {
        AssertIntEQ(types[i], plan[op].sent[i]);
    }

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}

/* Each request held by the window keeps its state and resumes. */
static void TestSftpClientHeldResume(void)
{
    int op;

#ifndef NO_FILESYSTEM
    {
        WFILE* file;

        WSNPRINTF(heldLocal, sizeof(heldLocal), "wolfssh_held_%lu.tmp",
                SFTP_TEST_PID());
        AssertIntEQ(WFOPEN(NULL, &file, heldLocal, "wb"), 0);
        AssertTrue(file != WBADFILE);
        AssertIntEQ((int)WFWRITE(NULL, "data", 1, 4, file), 4);
        WFCLOSE(NULL, file);
    }
#endif

    for (op = 0; op < HELD_COUNT; op++) {
        SftpClientHeldResume(op);
    }

#ifndef NO_FILESYSTEM
    (void)WREMOVE(NULL, heldLocal);
#endif
}
#endif /* !NO_WOLFSSH_CLIENT */

#if !defined(NO_WOLFSSH_SERVER) && !defined(NO_FILESYSTEM)
/* Confines a fixture to root; lexical only where links are not refused. */
#ifdef WOLFSSH_NO_SFTP_CONFINE
    #define AssertSftpConfine(ssh, root) \
        AssertIntEQ(wolfSSH_SFTP_SetConfinePath((ssh), (root)), WS_NOT_COMPILED)
#else
    #define AssertSftpConfine(ssh, root) \
        AssertIntEQ(wolfSSH_SFTP_SetConfinePath((ssh), (root)), WS_SUCCESS)
#endif

/* A refused request must still answer the peer with an FXP_STATUS carrying the
 * expected code. Asserting only that the call returned non-success would not
 * catch a refusal that dropped the reply and left the session hung.
 * The request id is checked too: TestRecvReply returns whatever is currently
 * buffered, so a handler that dropped its reply would otherwise pass here by
 * re-presenting the previous request's status. */
static void AssertSftpStatusReply(WOLFSSH* ssh, int reqId, word32 code)
{
    const byte* reply;
    word32 replySz;

    reply = wolfSSH_SFTP_TestRecvReply(ssh, &replySz);
    AssertNotNull(reply);
    AssertTrue(replySz >= WOLFSSH_SFTP_HEADER + UINT32_SZ);
    AssertIntEQ(reply[LENGTH_SZ], WOLFSSH_FTP_STATUS);
    AssertIntEQ((int)SftpGetU32(reply + LENGTH_SZ + MSG_ID_SZ), reqId);
    AssertIntEQ((int)SftpGetU32(reply + WOLFSSH_SFTP_HEADER), (int)code);
}

/* The FXP_HANDLE reply carries the handle after the header and its length. */
#define SFTP_TEST_HANDLE_OFF (WOLFSSH_SFTP_HEADER + UINT32_SZ)

/* FXP_OPEN path with flags and empty attributes. On success the handle from
 * the FXP_HANDLE reply is copied to handle. */
static int SftpOpenPath(WOLFSSH* ssh, int reqId, const char* path,
        word32 flags, byte* handle)
{
    byte   pkt[WOLFSSH_MAX_FILENAME + 3 * UINT32_SZ];
    word32 idx = 0;
    word32 pathSz = (word32)WSTRLEN(path);
    int    ret;

    SftpPutU32(pathSz, pkt + idx); idx += UINT32_SZ;
    WMEMCPY(pkt + idx, path, pathSz); idx += pathSz;
    SftpPutU32(flags, pkt + idx); idx += UINT32_SZ;
    SftpPutU32(0, pkt + idx); idx += UINT32_SZ;

    ret = wolfSSH_SFTP_RecvOpen(ssh, reqId, pkt, idx);
    if (ret == WS_SUCCESS) {
        const byte* reply;
        word32 replySz;

        reply = wolfSSH_SFTP_TestRecvReply(ssh, &replySz);
        AssertNotNull(reply);
        AssertTrue(replySz >= SFTP_TEST_HANDLE_OFF + WOLFSSH_HANDLE_ID_SZ);
        /* no request id check: RecvOpen stamps the reply with ssh->reqId,
         * which the dispatch loop sets and a direct call leaves at 0 */
        AssertIntEQ(reply[LENGTH_SZ], WOLFSSH_FTP_HANDLE);
        WMEMCPY(handle, reply + SFTP_TEST_HANDLE_OFF, WOLFSSH_HANDLE_ID_SZ);
    }

    return ret;
}

/* FXP_WRITE dataSz bytes at the split 64-bit offset through handle. */
static int SftpWriteHandle(WOLFSSH* ssh, int reqId, const byte* handle,
        word32 ofstHi, word32 ofstLo, const void* data, word32 dataSz)
{
    byte   pkt[64 + WOLFSSH_HANDLE_ID_SZ + 4 * UINT32_SZ];
    word32 idx = 0;

    AssertTrue(dataSz <= 64);
    SftpPutU32(WOLFSSH_HANDLE_ID_SZ, pkt + idx); idx += UINT32_SZ;
    WMEMCPY(pkt + idx, handle, WOLFSSH_HANDLE_ID_SZ);
    idx += WOLFSSH_HANDLE_ID_SZ;
    SftpPutU32(ofstHi, pkt + idx); idx += UINT32_SZ;
    SftpPutU32(ofstLo, pkt + idx); idx += UINT32_SZ;
    SftpPutU32(dataSz, pkt + idx); idx += UINT32_SZ;
    WMEMCPY(pkt + idx, data, dataSz); idx += dataSz;

    return wolfSSH_SFTP_RecvWrite(ssh, reqId, pkt, idx);
}

/* FXP_CLOSE handle. */
static int SftpCloseHandle(WOLFSSH* ssh, int reqId, const byte* handle)
{
    byte   pkt[WOLFSSH_HANDLE_ID_SZ + UINT32_SZ];
    word32 idx = 0;

    SftpPutU32(WOLFSSH_HANDLE_ID_SZ, pkt + idx); idx += UINT32_SZ;
    WMEMCPY(pkt + idx, handle, WOLFSSH_HANDLE_ID_SZ);
    idx += WOLFSSH_HANDLE_ID_SZ;

    return wolfSSH_SFTP_RecvClose(ssh, reqId, pkt, idx);
}

/* Assert the file at path holds exactly expSz bytes matching exp. */
static void AssertSftpFileContents(const char* path, const void* exp,
        word32 expSz)
{
    WFILE* file;
    char   readBuf[64];
    word32 readSz;

    AssertTrue(expSz < sizeof(readBuf));
    AssertIntEQ(WFOPEN(NULL, &file, path, "rb"), 0);
    AssertTrue(file != WBADFILE);
    readSz = (word32)WFREAD(NULL, readBuf, 1, sizeof(readBuf), file);
    WFCLOSE(NULL, file);
    AssertIntEQ((int)readSz, (int)expSz);
    AssertIntEQ(WMEMCMP(readBuf, exp, expSz), 0);
}

/* FXF_APPEND puts every write at EOF whatever offset the client sends
 * (draft-ietf-secsh-filexfer-02 6.3). On Windows that is the OVERLAPPED
 * 0xFFFFFFFF encoding; on POSIX it needs write() rather than pwrite(),
 * which ignores O_APPEND everywhere but Linux. */
static void TestSftpAppendWritesAtEof(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    int rid = 600;
    WSTAT_T st;
    byte handle[WOLFSSH_HANDLE_ID_SZ];
    char cwd[WOLFSSH_MAX_FILENAME];
    char path[64];
    const char content[] = "0123456789";
    const char content2[] = "abcde";
    const char expect[] = "0123456789abcde";

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    AssertNotNull(ctx);
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AssertIntEQ(wolfSSH_SFTP_TestRecvStateInit(ssh), WS_SUCCESS);

    WSNPRINTF(path, sizeof(path), "wolfssh_append_%lu.tmp", SFTP_TEST_PID());
    WMEMSET(cwd, 0, sizeof(cwd));
    AssertNotNull(WGETCWD(ssh->fs, cwd, sizeof(cwd) - 1));
    AssertIntEQ(wolfSSH_SFTP_SetDefaultPath(ssh, cwd), WS_SUCCESS);
    (void)WREMOVE(ssh->fs, path);

    AssertIntEQ(SftpOpenPath(ssh, rid++, path,
            WOLFSSH_FXF_WRITE | WOLFSSH_FXF_APPEND | WOLFSSH_FXF_CREAT,
            handle), WS_SUCCESS);
    /* first write at offset 0 lands at EOF 0 */
    AssertIntEQ(SftpWriteHandle(ssh, rid++, handle, 0, 0,
            content, (word32)(sizeof(content) - 1)), WS_SUCCESS);
    /* stale offset 0 again: must append, not overwrite the start */
    AssertIntEQ(SftpWriteHandle(ssh, rid++, handle, 0, 0,
            content2, (word32)(sizeof(content2) - 1)), WS_SUCCESS);
    AssertIntEQ(SftpCloseHandle(ssh, rid++, handle), WS_SUCCESS);

    AssertIntEQ(WSTAT(ssh->fs, path, &st), 0);
    AssertIntEQ((int)st.st_size, (int)(sizeof(expect) - 1));
    AssertSftpFileContents(path, expect, (word32)(sizeof(expect) - 1));

    (void)WREMOVE(ssh->fs, path);
    wolfSSH_SFTP_TestRecvStateFree(ssh);
    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}

/* FXP_REMOVE, FXP_STAT, FXP_LSTAT or FXP_OPENDIR path, by type. */
static int SftpPathRequest(WOLFSSH* ssh, byte type, int reqId,
        const char* path)
{
    byte pkt[WOLFSSH_MAX_FILENAME + UINT32_SZ];
    word32 idx = 0;
    word32 pathSz = (word32)WSTRLEN(path);

    SftpPutU32(pathSz, pkt + idx); idx += UINT32_SZ;
    WMEMCPY(pkt + idx, path, pathSz); idx += pathSz;

    switch (type) {
        case WOLFSSH_FTP_REMOVE:
            return wolfSSH_SFTP_RecvRemove(ssh, reqId, pkt, idx);
        case WOLFSSH_FTP_STAT:
            return wolfSSH_SFTP_RecvSTAT(ssh, reqId, pkt, idx);
        case WOLFSSH_FTP_LSTAT:
            return wolfSSH_SFTP_RecvLSTAT(ssh, reqId, pkt, idx);
    #ifndef NO_WOLFSSH_DIR
        case WOLFSSH_FTP_OPENDIR:
            return wolfSSH_SFTP_RecvOpenDir(ssh, reqId, pkt, idx);
    #endif
        default:
            return WS_BAD_ARGUMENT;
    }
}

/* FXP_RENAME from to. */
static int SftpRenamePath(WOLFSSH* ssh, int reqId, const char* from,
        const char* to)
{
    byte pkt[2 * (WOLFSSH_MAX_FILENAME + UINT32_SZ)];
    word32 idx = 0;
    word32 sz;

    sz = (word32)WSTRLEN(from);
    SftpPutU32(sz, pkt + idx); idx += UINT32_SZ;
    WMEMCPY(pkt + idx, from, sz); idx += sz;
    sz = (word32)WSTRLEN(to);
    SftpPutU32(sz, pkt + idx); idx += UINT32_SZ;
    WMEMCPY(pkt + idx, to, sz); idx += sz;

    return wolfSSH_SFTP_RecvRename(ssh, reqId, pkt, idx);
}

static void SftpWriteTestFile(const char* path, const char* content)
{
    WFILE* file;

    AssertIntEQ(WFOPEN(NULL, &file, path, "wb"), 0);
    AssertTrue(file != WBADFILE);
    AssertIntEQ((int)WFWRITE(NULL, content, 1, WSTRLEN(content), file),
            (int)WSTRLEN(content));
    WFCLOSE(NULL, file);
}

/* REMOVE refuses a directory, RENAME an existing newpath
 * (draft-ietf-secsh-filexfer-02 6.5). */
static void TestSftpRemoveRenameSemantics(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    int rid = 700;
    WSTAT_T st;
    char cwd[WOLFSSH_MAX_FILENAME];
    char fileA[64], fileB[64], fileC[64];
    char dirA[64], dirB[64], dirC[64];
#if defined(WOLFSSH_HAVE_SYMLINK) && !defined(USE_WINDOWS_API)
    char lnk[64];
#endif
#ifndef USE_WINDOWS_API
    char roDir[64], roFile[128], roDest[128];
    /* the refused unlink or rename reports why */
#ifdef WOLFSSH_SFTP_ERRNO
    word32 roStatus = WOLFSSH_FTP_PERMISSION;
#else
    word32 roStatus = WOLFSSH_FTP_FAILURE;
#endif
#endif

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    AssertNotNull(ctx);
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AssertIntEQ(wolfSSH_SFTP_TestRecvStateInit(ssh), WS_SUCCESS);

    WSNPRINTF(fileA, sizeof(fileA), "wolfssh_rm_a_%lu.tmp", SFTP_TEST_PID());
    WSNPRINTF(fileB, sizeof(fileB), "wolfssh_rm_b_%lu.tmp", SFTP_TEST_PID());
    WSNPRINTF(fileC, sizeof(fileC), "wolfssh_rm_c_%lu.tmp", SFTP_TEST_PID());
    WSNPRINTF(dirA, sizeof(dirA), "wolfssh_rm_da_%lu", SFTP_TEST_PID());
    WSNPRINTF(dirB, sizeof(dirB), "wolfssh_rm_db_%lu", SFTP_TEST_PID());
    WSNPRINTF(dirC, sizeof(dirC), "wolfssh_rm_dc_%lu", SFTP_TEST_PID());
    WMEMSET(cwd, 0, sizeof(cwd));
    AssertNotNull(WGETCWD(ssh->fs, cwd, sizeof(cwd) - 1));
    AssertIntEQ(wolfSSH_SFTP_SetDefaultPath(ssh, cwd), WS_SUCCESS);

    SftpWriteTestFile(fileA, "aaaa");
    SftpWriteTestFile(fileB, "bb");
    (void)WREMOVE(ssh->fs, fileC);
    AssertIntEQ(WMKDIR(ssh->fs, dirA, 0755), 0);
    AssertIntEQ(WMKDIR(ssh->fs, dirB, 0755), 0);
    (void)WRMDIR(ssh->fs, dirC);

    /* REMOVE refuses an empty directory */
    AssertIntEQ(SftpPathRequest(ssh, WOLFSSH_FTP_REMOVE, rid, dirA),
            WS_BAD_FILE_E);
    AssertSftpStatusReply(ssh, rid++, WOLFSSH_FTP_FAILURE);
    AssertIntEQ(WSTAT(ssh->fs, dirA, &st), 0);

    /* RENAME refuses an existing file; neither changes */
    AssertIntEQ(SftpRenamePath(ssh, rid, fileA, fileB), WS_BAD_FILE_E);
    AssertSftpStatusReply(ssh, rid++, WOLFSSH_FTP_FAILURE);
    AssertSftpFileContents(fileA, "aaaa", 4);
    AssertSftpFileContents(fileB, "bb", 2);

    /* RENAME refuses an existing empty directory, as FAILURE whatever an
     * earlier call left in errno */
#ifdef WOLFSSH_SFTP_ERRNO
    errno = ENOENT;
#endif
    AssertIntEQ(SftpRenamePath(ssh, rid, dirA, dirB), WS_BAD_FILE_E);
    AssertSftpStatusReply(ssh, rid++, WOLFSSH_FTP_FAILURE);
    AssertIntEQ(WSTAT(ssh->fs, dirA, &st), 0);
    AssertIntEQ(WSTAT(ssh->fs, dirB, &st), 0);

#if defined(WOLFSSH_HAVE_SYMLINK) && !defined(USE_WINDOWS_API)
    /* a dangling symlink is an existing newpath too */
    WSNPRINTF(lnk, sizeof(lnk), "wolfssh_rm_ln_%lu", SFTP_TEST_PID());
    (void)WREMOVE(ssh->fs, lnk);
    AssertIntEQ(symlink(fileC, lnk), 0);
    AssertIntEQ(SftpRenamePath(ssh, rid, fileA, lnk), WS_BAD_FILE_E);
    AssertSftpStatusReply(ssh, rid++, WOLFSSH_FTP_FAILURE);
    AssertIntEQ(WLSTAT(ssh->fs, lnk, &st), 0);
    AssertTrue(S_ISLNK(st.st_mode));
    AssertSftpFileContents(fileA, "aaaa", 4);
    /* REMOVE takes the link, not its target */
    AssertIntEQ(SftpPathRequest(ssh, WOLFSSH_FTP_REMOVE, rid, lnk),
            WS_SUCCESS);
    AssertSftpStatusReply(ssh, rid++, WOLFSSH_FTP_OK);
    AssertTrue(WLSTAT(ssh->fs, lnk, &st) != 0);
    /* a link to a directory is not a directory to REMOVE */
    AssertIntEQ(symlink(dirB, lnk), 0);
    AssertIntEQ(SftpPathRequest(ssh, WOLFSSH_FTP_REMOVE, rid, lnk),
            WS_SUCCESS);
    AssertSftpStatusReply(ssh, rid++, WOLFSSH_FTP_OK);
    AssertTrue(WLSTAT(ssh->fs, lnk, &st) != 0);
    AssertIntEQ(WSTAT(ssh->fs, dirB, &st), 0);
#endif

#ifndef USE_WINDOWS_API
    /* a failed move leaves both names as they were: out of a read-only
     * directory takes the link rollback, into one the link fallback */
    if (geteuid() != 0) {
        WSNPRINTF(roDir, sizeof(roDir), "wolfssh_rm_ro_%lu",
                SFTP_TEST_PID());
        WSNPRINTF(roFile, sizeof(roFile), "%s/%s", roDir, fileC);
        WSNPRINTF(roDest, sizeof(roDest), "%s/%s", roDir, fileB);
        AssertIntEQ(WMKDIR(ssh->fs, roDir, 0755), 0);
        SftpWriteTestFile(roFile, "cc");
        AssertIntEQ(chmod(roDir, 0555), 0);

        AssertIntEQ(SftpRenamePath(ssh, rid, roFile, fileC), WS_BAD_FILE_E);
        AssertSftpStatusReply(ssh, rid++, roStatus);
        AssertSftpFileContents(roFile, "cc", 2);
        AssertTrue(WLSTAT(ssh->fs, fileC, &st) != 0);

        AssertIntEQ(SftpRenamePath(ssh, rid, fileB, roDest), WS_BAD_FILE_E);
        AssertSftpStatusReply(ssh, rid++, roStatus);
        AssertSftpFileContents(fileB, "bb", 2);
        AssertTrue(WLSTAT(ssh->fs, roDest, &st) != 0);

        AssertIntEQ(chmod(roDir, 0755), 0);
        AssertIntEQ(WREMOVE(ssh->fs, roFile), 0);
        AssertIntEQ(WRMDIR(ssh->fs, roDir), 0);
    }
#endif

    /* RENAME to a free name moves a file and a directory */
    AssertIntEQ(SftpRenamePath(ssh, rid, fileA, fileC), WS_SUCCESS);
    AssertSftpStatusReply(ssh, rid++, WOLFSSH_FTP_OK);
    AssertTrue(WSTAT(ssh->fs, fileA, &st) != 0);
    AssertSftpFileContents(fileC, "aaaa", 4);
    AssertIntEQ(SftpRenamePath(ssh, rid, dirA, dirC), WS_SUCCESS);
    AssertSftpStatusReply(ssh, rid++, WOLFSSH_FTP_OK);
    AssertTrue(WSTAT(ssh->fs, dirA, &st) != 0);
    AssertIntEQ(WSTAT(ssh->fs, dirC, &st), 0);

    /* REMOVE still removes a file */
    AssertIntEQ(SftpPathRequest(ssh, WOLFSSH_FTP_REMOVE, rid, fileC),
            WS_SUCCESS);
    AssertSftpStatusReply(ssh, rid++, WOLFSSH_FTP_OK);
    AssertTrue(WSTAT(ssh->fs, fileC, &st) != 0);

    (void)WREMOVE(ssh->fs, fileB);
    (void)WRMDIR(ssh->fs, dirB);
    (void)WRMDIR(ssh->fs, dirC);
    wolfSSH_SFTP_TestRecvStateFree(ssh);
    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}
#endif /* !NO_WOLFSSH_SERVER && !NO_FILESYSTEM */

#if !defined(NO_WOLFSSH_SERVER) && !defined(USE_WINDOWS_API) && \
        !defined(NO_FILESYSTEM)
/* Return 1 if needle occurs in haystack, 0 otherwise. */
static int SftpBufContains(const byte* hay, word32 haySz,
        const byte* needle, word32 needleSz)
{
    word32 i;

    if (hay == NULL || needle == NULL || needleSz == 0 || haySz < needleSz) {
        return 0;
    }
    for (i = 0; i + needleSz <= haySz; i++) {
        if (WMEMCMP(hay + i, needle, needleSz) == 0) {
            return 1;
        }
    }
    return 0;
}

/* Adversarial regression test for the SFTP file-handle IDOR class affecting
 * RecvWrite -> pwrite, RecvRead -> pread, RecvFSetSTAT -> fchmod, and
 * RecvClose -> close.
 *
 * Before the per-session opaque-handle rework these handlers accepted a raw
 * file-descriptor integer from the peer after only a byte-length check and
 * passed it straight to the matching syscall. This test opens a descriptor the
 * server holds but never handed out over SFTP, then forges SFTP handles that
 * encode that descriptor and confirms every handler rejects them and leaves the
 * victim file untouched. A legitimately opened handle is exercised first as a
 * positive control so a blanket-reject regression cannot pass silently.
 *
 * Two forged handle encodings are tried against every handler: the original
 * exploit form (raw sizeof(WFD) bytes), which must now fail the 8-byte size
 * check, and a correctly sized opaque ID whose first word is the victim fd,
 * which must fail the per-session ownership lookup. POSIX only. */
static void TestSftpForgedHandleRejected(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    int f;
    int rid = 100;
    int rc;
    WFD victimFd = -1;
    WFD ownedRead;
    WSTAT_T st;
    word32 victimMode;
    word32 idx;
    word32 replySz;
    word32 ofst[2] = {0, 0};
    const byte* reply;

    char ownedPath[64];
    char victimPath[64];
    const char sentinel[]   = "DAEMON-PRIVATE-SECRET";
    const char positive[]   = "POSITIVE-CONTROL-DATA";
    const char attack[]     = "HANDLE-IDOR-OVERWRITE";

    byte legitHandle[WOLFSSH_HANDLE_ID_SZ]; /* first opened file -> id {0,0} */
    byte forgedId[WOLFSSH_HANDLE_ID_SZ];    /* 8-byte id whose word[0]==fd   */
    byte forgedRaw[sizeof(WFD)];            /* original raw-fd exploit bytes  */
    const byte* fHandle[2];
    word32      fHandleSz[2];
    byte pkt[256];
    byte rbuf[64];
    char cwd[WOLFSSH_MAX_FILENAME];

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    AssertNotNull(ctx);
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);

    /* unique per-process fixture names so parallel runs don't collide and we
     * never clobber a same-named file in the working directory */
    WSNPRINTF(ownedPath, sizeof(ownedPath), "wolfssh_poc_owned_%d.tmp",
            (int)getpid());
    WSNPRINTF(victimPath, sizeof(victimPath), "wolfssh_poc_victim_%d.tmp",
            (int)getpid());

    /* capture the handlers' buffered replies instead of leaking them */
    AssertIntEQ(wolfSSH_SFTP_TestRecvStateInit(ssh), WS_SUCCESS);

    /* confine the server to an absolute working directory */
    WMEMSET(cwd, 0, sizeof(cwd));
    AssertNotNull(WGETCWD(ssh->fs, cwd, sizeof(cwd) - 1));
    AssertIntEQ(wolfSSH_SFTP_SetDefaultPath(ssh, cwd), WS_SUCCESS);
    AssertSftpConfine(ssh, cwd);

    /* ---- positive control: legitimately open a file over SFTP ----
     * RecvOpen assigns the first handle the per-session id {0,0}. */
    WMEMSET(legitHandle, 0, sizeof(legitHandle));

    idx = 0;
    SftpPutU32((word32)WSTRLEN(ownedPath), pkt + idx); idx += UINT32_SZ;
    WMEMCPY(pkt + idx, ownedPath, WSTRLEN(ownedPath));
    idx += (word32)WSTRLEN(ownedPath);
    SftpPutU32(WOLFSSH_FXF_READ | WOLFSSH_FXF_WRITE | WOLFSSH_FXF_CREAT |
            WOLFSSH_FXF_TRUNC, pkt + idx); idx += UINT32_SZ;
    SftpPutU32(0, pkt + idx); idx += UINT32_SZ;          /* no attributes */
    AssertIntEQ(wolfSSH_SFTP_RecvOpen(ssh, rid++, pkt, idx), WS_SUCCESS);

    /* write through the legitimate handle: must succeed */
    idx = 0;
    SftpPutU32(WOLFSSH_HANDLE_ID_SZ, pkt + idx); idx += UINT32_SZ;
    WMEMCPY(pkt + idx, legitHandle, WOLFSSH_HANDLE_ID_SZ);
    idx += WOLFSSH_HANDLE_ID_SZ;
    SftpPutU32(0, pkt + idx); idx += UINT32_SZ;          /* offset hi */
    SftpPutU32(0, pkt + idx); idx += UINT32_SZ;          /* offset lo */
    SftpPutU32((word32)(sizeof(positive) - 1), pkt + idx); idx += UINT32_SZ;
    WMEMCPY(pkt + idx, positive, sizeof(positive) - 1);
    idx += (word32)(sizeof(positive) - 1);
    AssertIntEQ(wolfSSH_SFTP_RecvWrite(ssh, rid++, pkt, idx), WS_SUCCESS);

    /* confirm the bytes really landed in the owned file */
    ownedRead = WOPEN(ssh->fs, ownedPath, WOLFSSH_O_RDONLY, 0);
    AssertTrue(ownedRead >= 0);
    WMEMSET(rbuf, 0, sizeof(rbuf));
    rc = WPREAD(ssh->fs, ownedRead, rbuf, (word32)(sizeof(positive) - 1), ofst);
    AssertIntEQ(rc, (int)(sizeof(positive) - 1));
    AssertIntEQ(WMEMCMP(rbuf, positive, sizeof(positive) - 1), 0);
    WCLOSE(ssh->fs, ownedRead);

    /* positive control: FSTAT on the legitimate handle must report the owned
     * file's real size (the bytes just written). The handle is the opaque id
     * {0,0}; a regression that fstat()s the handle bytes as a raw descriptor
     * would stat fd 0 (stdin) and return the wrong size, which this catches. */
    idx = 0;
    SftpPutU32(WOLFSSH_HANDLE_ID_SZ, pkt + idx); idx += UINT32_SZ;
    WMEMCPY(pkt + idx, legitHandle, WOLFSSH_HANDLE_ID_SZ);
    idx += WOLFSSH_HANDLE_ID_SZ;
    AssertIntEQ(wolfSSH_SFTP_RecvFSTAT(ssh, rid++, pkt, idx), WS_SUCCESS);
    reply = wolfSSH_SFTP_TestRecvReply(ssh, &replySz);
    AssertNotNull(reply);
    /* header(9) = len(4) type(1) reqId(4); ATTRS payload = flags(4) szHi(4) szLo(4) */
    AssertTrue(replySz >= WOLFSSH_SFTP_HEADER + (UINT32_SZ * 3));
    AssertIntEQ(reply[LENGTH_SZ], WOLFSSH_FTP_ATTRS);
    AssertTrue((SftpGetU32(reply + WOLFSSH_SFTP_HEADER) & WOLFSSH_FILEATRB_SIZE)
            != 0);
    AssertIntEQ((int)SftpGetU32(reply + WOLFSSH_SFTP_HEADER + (UINT32_SZ * 2)),
            (int)(sizeof(positive) - 1));

    /* ---- victim: a descriptor the server holds, never opened over SFTP ---- */
    victimFd = WOPEN(ssh->fs, victimPath,
            WOLFSSH_O_RDWR | WOLFSSH_O_CREAT | WOLFSSH_O_TRUNC, 0600);
    AssertTrue(victimFd >= 0);
    AssertIntEQ(WPWRITE(ssh->fs, victimFd, (byte*)sentinel,
            (word32)(sizeof(sentinel) - 1), ofst),
            (int)(sizeof(sentinel) - 1));
    AssertIntEQ(WFCHMOD(ssh->fs, victimFd, 0600), 0);
    AssertIntEQ(WFSTAT(ssh->fs, victimFd, &st), 0);
    victimMode = (word32)(st.st_mode & 0777);

    /* the two forged handle encodings every handler must reject */
    WMEMCPY(forgedRaw, &victimFd, sizeof(WFD));
    SftpPutU32((word32)victimFd, forgedId);
    SftpPutU32(0, forgedId + UINT32_SZ);
    fHandle[0]   = forgedRaw; fHandleSz[0] = (word32)sizeof(WFD);
    fHandle[1]   = forgedId;  fHandleSz[1] = WOLFSSH_HANDLE_ID_SZ;

    for (f = 0; f < 2; f++) {
        /* --- 4232: forged WRITE must not pwrite() the victim fd --- */
        idx = 0;
        SftpPutU32(fHandleSz[f], pkt + idx); idx += UINT32_SZ;
        WMEMCPY(pkt + idx, fHandle[f], fHandleSz[f]); idx += fHandleSz[f];
        SftpPutU32(0, pkt + idx); idx += UINT32_SZ;
        SftpPutU32(0, pkt + idx); idx += UINT32_SZ;
        SftpPutU32((word32)(sizeof(attack) - 1), pkt + idx); idx += UINT32_SZ;
        WMEMCPY(pkt + idx, attack, sizeof(attack) - 1);
        idx += (word32)(sizeof(attack) - 1);
        AssertTrue(wolfSSH_SFTP_RecvWrite(ssh, rid++, pkt, idx) != WS_SUCCESS);

        /* --- 4346: forged READ must not pread() the victim fd --- */
        idx = 0;
        SftpPutU32(fHandleSz[f], pkt + idx); idx += UINT32_SZ;
        WMEMCPY(pkt + idx, fHandle[f], fHandleSz[f]); idx += fHandleSz[f];
        SftpPutU32(0, pkt + idx); idx += UINT32_SZ;
        SftpPutU32(0, pkt + idx); idx += UINT32_SZ;
        SftpPutU32((word32)(sizeof(sentinel) - 1), pkt + idx); idx += UINT32_SZ;
        AssertTrue(wolfSSH_SFTP_RecvRead(ssh, rid++, pkt, idx) != WS_SUCCESS);
        /* the secret must never appear in the buffered reply */
        reply = wolfSSH_SFTP_TestRecvReply(ssh, &replySz);
        AssertIntEQ(SftpBufContains(reply, replySz, (const byte*)sentinel,
                (word32)(sizeof(sentinel) - 1)), 0);

        /* --- 4343: forged FSETSTAT must not fchmod() the victim fd --- */
        idx = 0;
        SftpPutU32(fHandleSz[f], pkt + idx); idx += UINT32_SZ;
        WMEMCPY(pkt + idx, fHandle[f], fHandleSz[f]); idx += fHandleSz[f];
        SftpPutU32(WOLFSSH_FILEATRB_PERM, pkt + idx); idx += UINT32_SZ;
        SftpPutU32(0777, pkt + idx); idx += UINT32_SZ;
        AssertTrue(wolfSSH_SFTP_RecvFSetSTAT(ssh, rid++, pkt, idx) != WS_SUCCESS);

        /* --- forged FSTAT must not fstat() the victim fd --- */
        idx = 0;
        SftpPutU32(fHandleSz[f], pkt + idx); idx += UINT32_SZ;
        WMEMCPY(pkt + idx, fHandle[f], fHandleSz[f]); idx += fHandleSz[f];
        AssertTrue(wolfSSH_SFTP_RecvFSTAT(ssh, rid++, pkt, idx) != WS_SUCCESS);

        /* --- 4349: forged CLOSE must not close() the victim fd --- */
        idx = 0;
        SftpPutU32(fHandleSz[f], pkt + idx); idx += UINT32_SZ;
        WMEMCPY(pkt + idx, fHandle[f], fHandleSz[f]); idx += fHandleSz[f];
        AssertTrue(wolfSSH_SFTP_RecvClose(ssh, rid++, pkt, idx) != WS_SUCCESS);
    }

    /* ---- verify the victim was left completely untouched ---- */
    WMEMSET(rbuf, 0, sizeof(rbuf));
    rc = WPREAD(ssh->fs, victimFd, rbuf, (word32)(sizeof(sentinel) - 1), ofst);
    AssertTrue(rc >= 0);                                  /* 4349: not closed */
    AssertIntEQ(rc, (int)(sizeof(sentinel) - 1));
    AssertIntEQ(WMEMCMP(rbuf, sentinel, sizeof(sentinel) - 1), 0); /* 4232 */
    AssertIntEQ(WFSTAT(ssh->fs, victimFd, &st), 0);
    AssertIntEQ((int)(st.st_mode & 0777), (int)victimMode);       /* 4343 */

    /* the legitimate handle must still be open and owned: a real CLOSE on it
     * succeeds, proving the forged closes did not disturb the session list */
    idx = 0;
    SftpPutU32(WOLFSSH_HANDLE_ID_SZ, pkt + idx); idx += UINT32_SZ;
    WMEMCPY(pkt + idx, legitHandle, WOLFSSH_HANDLE_ID_SZ);
    idx += WOLFSSH_HANDLE_ID_SZ;
    AssertIntEQ(wolfSSH_SFTP_RecvClose(ssh, rid++, pkt, idx), WS_SUCCESS);

    if (victimFd >= 0) {
        WCLOSE(ssh->fs, victimFd);
    }
    (void)WREMOVE(ssh->fs, ownedPath);
    (void)WREMOVE(ssh->fs, victimPath);
    wolfSSH_SFTP_TestRecvStateFree(ssh);
    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}

#ifndef NO_WOLFSSH_DIR
/* File and directory handle IDs are drawn from a single shared counter
 * (ssh->handleIdCount), so a file handle and a directory handle can never
 * collide. This test confirms that property and that each SFTP operation
 * routes only to its own resource type:
 *   - a directory handle is rejected by the file handlers (READ/WRITE/FSETSTAT)
 *   - a file handle is rejected by the directory handler (READDIR)
 *   - closing the file leaves the directory handle valid (no cross-type close)
 * With per-type counters both handles could share id {0,0} and a CLOSE could
 * match the wrong resource. */
static void TestSftpHandleNamespaceIsolation(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    int rid = 200;
    word32 idx;
    word32 replySz;
    const byte* reply;
    const word32 hOff = WOLFSSH_SFTP_HEADER + UINT32_SZ; /* handle in reply */

    char ownedPath[64];
    const char attack[]    = "WRONG-TYPE";
    byte dirHandle[WOLFSSH_HANDLE_ID_SZ];
    byte fileHandle[WOLFSSH_HANDLE_ID_SZ];
    byte pkt[256];
    char cwd[WOLFSSH_MAX_FILENAME];

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    AssertNotNull(ctx);
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AssertIntEQ(wolfSSH_SFTP_TestRecvStateInit(ssh), WS_SUCCESS);

    /* unique per-process fixture name (see TestSftpForgedHandleRejected) */
    WSNPRINTF(ownedPath, sizeof(ownedPath), "wolfssh_poc_ns_%d.tmp",
            (int)getpid());

    WMEMSET(cwd, 0, sizeof(cwd));
    AssertNotNull(WGETCWD(ssh->fs, cwd, sizeof(cwd) - 1));
    AssertIntEQ(wolfSSH_SFTP_SetDefaultPath(ssh, cwd), WS_SUCCESS);
    AssertSftpConfine(ssh, cwd);

    /* open a directory -> first id from the shared counter */
    idx = 0;
    SftpPutU32(1, pkt + idx); idx += UINT32_SZ;      /* path "." */
    pkt[idx++] = '.';
    AssertIntEQ(wolfSSH_SFTP_RecvOpenDir(ssh, rid++, pkt, idx), WS_SUCCESS);
    reply = wolfSSH_SFTP_TestRecvReply(ssh, &replySz);
    AssertNotNull(reply);
    AssertTrue(replySz >= hOff + WOLFSSH_HANDLE_ID_SZ);
    WMEMCPY(dirHandle, reply + hOff, WOLFSSH_HANDLE_ID_SZ);

    /* open a file -> next id from the same counter */
    idx = 0;
    SftpPutU32((word32)WSTRLEN(ownedPath), pkt + idx); idx += UINT32_SZ;
    WMEMCPY(pkt + idx, ownedPath, WSTRLEN(ownedPath));
    idx += (word32)WSTRLEN(ownedPath);
    SftpPutU32(WOLFSSH_FXF_READ | WOLFSSH_FXF_WRITE | WOLFSSH_FXF_CREAT |
            WOLFSSH_FXF_TRUNC, pkt + idx); idx += UINT32_SZ;
    SftpPutU32(0, pkt + idx); idx += UINT32_SZ;
    AssertIntEQ(wolfSSH_SFTP_RecvOpen(ssh, rid++, pkt, idx), WS_SUCCESS);
    reply = wolfSSH_SFTP_TestRecvReply(ssh, &replySz);
    AssertNotNull(reply);
    AssertTrue(replySz >= hOff + WOLFSSH_HANDLE_ID_SZ);
    WMEMCPY(fileHandle, reply + hOff, WOLFSSH_HANDLE_ID_SZ);

    /* shared namespace: the file and directory handles must not collide */
    AssertTrue(WMEMCMP(dirHandle, fileHandle, WOLFSSH_HANDLE_ID_SZ) != 0);

    /* --- file handlers must reject the directory handle --- */
    idx = 0;                                         /* READ */
    SftpPutU32(WOLFSSH_HANDLE_ID_SZ, pkt + idx); idx += UINT32_SZ;
    WMEMCPY(pkt + idx, dirHandle, WOLFSSH_HANDLE_ID_SZ);
    idx += WOLFSSH_HANDLE_ID_SZ;
    SftpPutU32(0, pkt + idx); idx += UINT32_SZ;
    SftpPutU32(0, pkt + idx); idx += UINT32_SZ;
    SftpPutU32(16, pkt + idx); idx += UINT32_SZ;
    AssertTrue(wolfSSH_SFTP_RecvRead(ssh, rid++, pkt, idx) != WS_SUCCESS);

    idx = 0;                                         /* WRITE */
    SftpPutU32(WOLFSSH_HANDLE_ID_SZ, pkt + idx); idx += UINT32_SZ;
    WMEMCPY(pkt + idx, dirHandle, WOLFSSH_HANDLE_ID_SZ);
    idx += WOLFSSH_HANDLE_ID_SZ;
    SftpPutU32(0, pkt + idx); idx += UINT32_SZ;
    SftpPutU32(0, pkt + idx); idx += UINT32_SZ;
    SftpPutU32((word32)(sizeof(attack) - 1), pkt + idx); idx += UINT32_SZ;
    WMEMCPY(pkt + idx, attack, sizeof(attack) - 1);
    idx += (word32)(sizeof(attack) - 1);
    AssertTrue(wolfSSH_SFTP_RecvWrite(ssh, rid++, pkt, idx) != WS_SUCCESS);

    idx = 0;                                         /* FSETSTAT */
    SftpPutU32(WOLFSSH_HANDLE_ID_SZ, pkt + idx); idx += UINT32_SZ;
    WMEMCPY(pkt + idx, dirHandle, WOLFSSH_HANDLE_ID_SZ);
    idx += WOLFSSH_HANDLE_ID_SZ;
    SftpPutU32(WOLFSSH_FILEATRB_PERM, pkt + idx); idx += UINT32_SZ;
    SftpPutU32(0777, pkt + idx); idx += UINT32_SZ;
    AssertTrue(wolfSSH_SFTP_RecvFSetSTAT(ssh, rid++, pkt, idx) != WS_SUCCESS);

    idx = 0;                                         /* FSTAT */
    SftpPutU32(WOLFSSH_HANDLE_ID_SZ, pkt + idx); idx += UINT32_SZ;
    WMEMCPY(pkt + idx, dirHandle, WOLFSSH_HANDLE_ID_SZ);
    idx += WOLFSSH_HANDLE_ID_SZ;
    AssertTrue(wolfSSH_SFTP_RecvFSTAT(ssh, rid++, pkt, idx) != WS_SUCCESS);

    /* --- directory handler must reject the file handle --- */
    idx = 0;                                         /* READDIR */
    SftpPutU32(WOLFSSH_HANDLE_ID_SZ, pkt + idx); idx += UINT32_SZ;
    WMEMCPY(pkt + idx, fileHandle, WOLFSSH_HANDLE_ID_SZ);
    idx += WOLFSSH_HANDLE_ID_SZ;
    AssertTrue(wolfSSH_SFTP_RecvReadDir(ssh, rid++, pkt, idx) != WS_SUCCESS);

    /* closing the file must not disturb the directory handle: close the file,
     * then the directory close still succeeds (it would fail if the ids had
     * collided and the file close had matched the directory). */
    idx = 0;
    SftpPutU32(WOLFSSH_HANDLE_ID_SZ, pkt + idx); idx += UINT32_SZ;
    WMEMCPY(pkt + idx, fileHandle, WOLFSSH_HANDLE_ID_SZ);
    idx += WOLFSSH_HANDLE_ID_SZ;
    AssertIntEQ(wolfSSH_SFTP_RecvClose(ssh, rid++, pkt, idx), WS_SUCCESS);

    idx = 0;
    SftpPutU32(WOLFSSH_HANDLE_ID_SZ, pkt + idx); idx += UINT32_SZ;
    WMEMCPY(pkt + idx, dirHandle, WOLFSSH_HANDLE_ID_SZ);
    idx += WOLFSSH_HANDLE_ID_SZ;
    AssertIntEQ(wolfSSH_SFTP_RecvClose(ssh, rid++, pkt, idx), WS_SUCCESS);

    (void)WREMOVE(ssh->fs, ownedPath);
    wolfSSH_SFTP_TestRecvStateFree(ssh);
    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}
#endif /* NO_WOLFSSH_DIR */

/* The per-session open-file-handle count is capped at WOLFSSH_MAX_SFTP_HANDLES
 * to bound memory and keep the linear handle lookup from becoming a CPU DoS
 * vector. Open exactly the cap's worth of handles (all must succeed), confirm
 * the next open is refused, then close one and confirm a fresh open succeeds
 * again -- proving the cap tracks the live count rather than latching shut. */
static void TestSftpHandleLimit(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    int rid = 300;
    int reqId;
    int i;
    word32 idx;
    word32 replySz;
    const byte* reply;
    const word32 hOff = WOLFSSH_SFTP_HEADER + UINT32_SZ; /* handle in reply */
    byte handles[WOLFSSH_MAX_SFTP_HANDLES][WOLFSSH_HANDLE_ID_SZ];
    byte pkt[256];
    char cwd[WOLFSSH_MAX_FILENAME];
    char path[64];
    char victim[64];
    word32 pathSz;
    FILE* vf;
    long vsz;

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    AssertNotNull(ctx);
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AssertIntEQ(wolfSSH_SFTP_TestRecvStateInit(ssh), WS_SUCCESS);

    /* unique per-process fixture names (see TestSftpForgedHandleRejected) */
    WSNPRINTF(path, sizeof(path), "wolfssh_limit_%d.tmp", (int)getpid());
    WSNPRINTF(victim, sizeof(victim), "wolfssh_limit_victim_%d.tmp",
            (int)getpid());
    pathSz = (word32)WSTRLEN(path);

    WMEMSET(cwd, 0, sizeof(cwd));
    AssertNotNull(WGETCWD(ssh->fs, cwd, sizeof(cwd) - 1));
    AssertIntEQ(wolfSSH_SFTP_SetDefaultPath(ssh, cwd), WS_SUCCESS);
    AssertSftpConfine(ssh, cwd);

    /* open the cap's worth of handles against one file; all must succeed */
    for (i = 0; i < WOLFSSH_MAX_SFTP_HANDLES; i++) {
        idx = 0;
        SftpPutU32(pathSz, pkt + idx); idx += UINT32_SZ;
        WMEMCPY(pkt + idx, path, pathSz);
        idx += pathSz;
        SftpPutU32(WOLFSSH_FXF_READ | WOLFSSH_FXF_WRITE | WOLFSSH_FXF_CREAT,
                pkt + idx); idx += UINT32_SZ;
        SftpPutU32(0, pkt + idx); idx += UINT32_SZ;
        AssertIntEQ(wolfSSH_SFTP_RecvOpen(ssh, rid++, pkt, idx), WS_SUCCESS);
        reply = wolfSSH_SFTP_TestRecvReply(ssh, &replySz);
        AssertNotNull(reply);
        AssertTrue(replySz >= hOff + WOLFSSH_HANDLE_ID_SZ);
        WMEMCPY(handles[i], reply + hOff, WOLFSSH_HANDLE_ID_SZ);
    }
    AssertIntEQ(wolfSSH_SFTP_TestFileHandleCount(ssh),
            WOLFSSH_MAX_SFTP_HANDLES);

    /* one past the cap must be refused, and must not grow the list */
    idx = 0;
    SftpPutU32(pathSz, pkt + idx); idx += UINT32_SZ;
    WMEMCPY(pkt + idx, path, pathSz);
    idx += pathSz;
    SftpPutU32(WOLFSSH_FXF_READ | WOLFSSH_FXF_WRITE | WOLFSSH_FXF_CREAT,
            pkt + idx); idx += UINT32_SZ;
    SftpPutU32(0, pkt + idx); idx += UINT32_SZ;
    reqId = rid++;
    AssertTrue(wolfSSH_SFTP_RecvOpen(ssh, reqId, pkt, idx) != WS_SUCCESS);
    AssertIntEQ(wolfSSH_SFTP_TestFileHandleCount(ssh),
            WOLFSSH_MAX_SFTP_HANDLES);
    /* the peer must be told, and told it was a failure rather than silence */
    AssertSftpStatusReply(ssh, reqId, WOLFSSH_FTP_FAILURE);

    /* A refused open must leave the filesystem alone. The cap is checked
     * before the open, so the O_CREAT|O_TRUNC a "put" carries must not reach
     * the file -- otherwise the peer's data is destroyed by a request the
     * server reported as failed. Seed a victim file, aim a truncating open at
     * it while over the cap, and confirm the contents survive. */
    vf = fopen(victim, "wb");
    AssertNotNull(vf);
    AssertIntEQ((int)fwrite("0123456789", 1, 10, vf), 10);
    fclose(vf);

    idx = 0;
    SftpPutU32((word32)WSTRLEN(victim), pkt + idx); idx += UINT32_SZ;
    WMEMCPY(pkt + idx, victim, WSTRLEN(victim));
    idx += (word32)WSTRLEN(victim);
    SftpPutU32(WOLFSSH_FXF_WRITE | WOLFSSH_FXF_CREAT | WOLFSSH_FXF_TRUNC,
            pkt + idx); idx += UINT32_SZ;
    SftpPutU32(0, pkt + idx); idx += UINT32_SZ;
    reqId = rid++;
    AssertTrue(wolfSSH_SFTP_RecvOpen(ssh, reqId, pkt, idx) != WS_SUCCESS);
    AssertSftpStatusReply(ssh, reqId, WOLFSSH_FTP_FAILURE);

    vf = fopen(victim, "rb");
    AssertNotNull(vf);
    fseek(vf, 0, SEEK_END);
    vsz = ftell(vf);
    fclose(vf);
    AssertIntEQ((int)vsz, 10);
    (void)WREMOVE(ssh->fs, victim);

    /* free one slot; a fresh open must now succeed again */
    idx = 0;
    SftpPutU32(WOLFSSH_HANDLE_ID_SZ, pkt + idx); idx += UINT32_SZ;
    WMEMCPY(pkt + idx, handles[0], WOLFSSH_HANDLE_ID_SZ);
    idx += WOLFSSH_HANDLE_ID_SZ;
    AssertIntEQ(wolfSSH_SFTP_RecvClose(ssh, rid++, pkt, idx), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SFTP_TestFileHandleCount(ssh),
            WOLFSSH_MAX_SFTP_HANDLES - 1);

    idx = 0;
    SftpPutU32(pathSz, pkt + idx); idx += UINT32_SZ;
    WMEMCPY(pkt + idx, path, pathSz);
    idx += pathSz;
    SftpPutU32(WOLFSSH_FXF_READ | WOLFSSH_FXF_WRITE | WOLFSSH_FXF_CREAT,
            pkt + idx); idx += UINT32_SZ;
    SftpPutU32(0, pkt + idx); idx += UINT32_SZ;
    AssertIntEQ(wolfSSH_SFTP_RecvOpen(ssh, rid++, pkt, idx), WS_SUCCESS);
    reply = wolfSSH_SFTP_TestRecvReply(ssh, &replySz);
    AssertNotNull(reply);
    AssertTrue(replySz >= hOff + WOLFSSH_HANDLE_ID_SZ);
    WMEMCPY(handles[0], reply + hOff, WOLFSSH_HANDLE_ID_SZ);
    AssertIntEQ(wolfSSH_SFTP_TestFileHandleCount(ssh),
            WOLFSSH_MAX_SFTP_HANDLES);

    /* close every handle and clean up */
    for (i = 0; i < WOLFSSH_MAX_SFTP_HANDLES; i++) {
        idx = 0;
        SftpPutU32(WOLFSSH_HANDLE_ID_SZ, pkt + idx); idx += UINT32_SZ;
        WMEMCPY(pkt + idx, handles[i], WOLFSSH_HANDLE_ID_SZ);
        idx += WOLFSSH_HANDLE_ID_SZ;
        AssertIntEQ(wolfSSH_SFTP_RecvClose(ssh, rid++, pkt, idx), WS_SUCCESS);
    }
    AssertIntEQ(wolfSSH_SFTP_TestFileHandleCount(ssh), 0);

    (void)WREMOVE(ssh->fs, path);
    wolfSSH_SFTP_TestRecvStateFree(ssh);
    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}

#ifndef NO_WOLFSSH_DIR
/* Directory handles live on ssh->dirList, a separate list from the file
 * handles, so the SFTP_AddFileHandle cap does not apply to them. Without its
 * own limit a peer could loop on OPENDIR and grow that list without bound.
 * Same shape as TestSftpHandleLimit: fill to the cap, confirm the next OPENDIR
 * is refused, close one and confirm a fresh OPENDIR succeeds again. */
static void TestSftpDirHandleLimit(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    int rid = 400;
    int reqId;
    int i;
    word32 idx;
    word32 replySz;
    const byte* reply;
    const word32 hOff = WOLFSSH_SFTP_HEADER + UINT32_SZ; /* handle in reply */
    byte handles[WOLFSSH_MAX_SFTP_HANDLES][WOLFSSH_HANDLE_ID_SZ];
    byte pkt[256];
    char cwd[WOLFSSH_MAX_FILENAME];

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    AssertNotNull(ctx);
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AssertIntEQ(wolfSSH_SFTP_TestRecvStateInit(ssh), WS_SUCCESS);

    WMEMSET(cwd, 0, sizeof(cwd));
    AssertNotNull(WGETCWD(ssh->fs, cwd, sizeof(cwd) - 1));
    AssertIntEQ(wolfSSH_SFTP_SetDefaultPath(ssh, cwd), WS_SUCCESS);
    AssertSftpConfine(ssh, cwd);

    /* open the cap's worth of handles on "."; all must succeed */
    for (i = 0; i < WOLFSSH_MAX_SFTP_HANDLES; i++) {
        idx = 0;
        SftpPutU32(1, pkt + idx); idx += UINT32_SZ;
        pkt[idx++] = '.';
        AssertIntEQ(wolfSSH_SFTP_RecvOpenDir(ssh, rid++, pkt, idx), WS_SUCCESS);
        reply = wolfSSH_SFTP_TestRecvReply(ssh, &replySz);
        AssertNotNull(reply);
        AssertTrue(replySz >= hOff + WOLFSSH_HANDLE_ID_SZ);
        WMEMCPY(handles[i], reply + hOff, WOLFSSH_HANDLE_ID_SZ);
    }
    AssertIntEQ(wolfSSH_SFTP_TestDirHandleCount(ssh),
            WOLFSSH_MAX_SFTP_HANDLES);

    /* one past the cap must be refused, and must not grow the list */
    idx = 0;
    SftpPutU32(1, pkt + idx); idx += UINT32_SZ;
    pkt[idx++] = '.';
    reqId = rid++;
    AssertTrue(wolfSSH_SFTP_RecvOpenDir(ssh, reqId, pkt, idx) != WS_SUCCESS);
    AssertIntEQ(wolfSSH_SFTP_TestDirHandleCount(ssh),
            WOLFSSH_MAX_SFTP_HANDLES);
    /* the peer must be told, and told it was a failure rather than silence */
    AssertSftpStatusReply(ssh, reqId, WOLFSSH_FTP_FAILURE);

    /* free one slot; a fresh OPENDIR must now succeed again */
    idx = 0;
    SftpPutU32(WOLFSSH_HANDLE_ID_SZ, pkt + idx); idx += UINT32_SZ;
    WMEMCPY(pkt + idx, handles[0], WOLFSSH_HANDLE_ID_SZ);
    idx += WOLFSSH_HANDLE_ID_SZ;
    AssertIntEQ(wolfSSH_SFTP_RecvClose(ssh, rid++, pkt, idx), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SFTP_TestDirHandleCount(ssh),
            WOLFSSH_MAX_SFTP_HANDLES - 1);

    idx = 0;
    SftpPutU32(1, pkt + idx); idx += UINT32_SZ;
    pkt[idx++] = '.';
    AssertIntEQ(wolfSSH_SFTP_RecvOpenDir(ssh, rid++, pkt, idx), WS_SUCCESS);
    reply = wolfSSH_SFTP_TestRecvReply(ssh, &replySz);
    AssertNotNull(reply);
    AssertTrue(replySz >= hOff + WOLFSSH_HANDLE_ID_SZ);
    WMEMCPY(handles[0], reply + hOff, WOLFSSH_HANDLE_ID_SZ);
    AssertIntEQ(wolfSSH_SFTP_TestDirHandleCount(ssh),
            WOLFSSH_MAX_SFTP_HANDLES);

    /* close every handle and clean up */
    for (i = 0; i < WOLFSSH_MAX_SFTP_HANDLES; i++) {
        idx = 0;
        SftpPutU32(WOLFSSH_HANDLE_ID_SZ, pkt + idx); idx += UINT32_SZ;
        WMEMCPY(pkt + idx, handles[i], WOLFSSH_HANDLE_ID_SZ);
        idx += WOLFSSH_HANDLE_ID_SZ;
        AssertIntEQ(wolfSSH_SFTP_RecvClose(ssh, rid++, pkt, idx), WS_SUCCESS);
    }
    AssertIntEQ(wolfSSH_SFTP_TestDirHandleCount(ssh), 0);

    wolfSSH_SFTP_TestRecvStateFree(ssh);
    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}

/* Fixture directory for the READDIR tests: fileCount empty files named
 * f000, f001, ... inside a per-process directory under the current one. */
static void SftpMakeDirFixture(char* dir, word32 dirSz, int fileCount)
{
    char path[WOLFSSH_MAX_FILENAME];
    FILE* f;
    int i;

    WSNPRINTF(dir, dirSz, "wolfssh_readdir_%d", (int)getpid());
    AssertIntEQ(mkdir(dir, 0700), 0);
    for (i = 0; i < fileCount; i++) {
        WSNPRINTF(path, sizeof(path), "%s/f%03d", dir, i);
        f = fopen(path, "wb");
        AssertNotNull(f);
        fclose(f);
    }
}

static void SftpRemoveDirFixture(const char* dir, int fileCount)
{
    char path[WOLFSSH_MAX_FILENAME];
    int i;

    for (i = 0; i < fileCount; i++) {
        WSNPRINTF(path, sizeof(path), "%s/f%03d", dir, i);
        (void)remove(path);
    }
    (void)rmdir(dir);
}

/* FXP_OPENDIR path; the handle from the FXP_HANDLE reply goes to handle. */
static void SftpOpenDirPath(WOLFSSH* ssh, int reqId, const char* path,
        byte* handle)
{
    byte pkt[WOLFSSH_MAX_FILENAME + UINT32_SZ];
    word32 idx = 0;
    word32 pathSz = (word32)WSTRLEN(path);
    const byte* reply;
    word32 replySz;

    SftpPutU32(pathSz, pkt + idx); idx += UINT32_SZ;
    WMEMCPY(pkt + idx, path, pathSz); idx += pathSz;
    AssertIntEQ(wolfSSH_SFTP_RecvOpenDir(ssh, reqId, pkt, idx), WS_SUCCESS);
    reply = wolfSSH_SFTP_TestRecvReply(ssh, &replySz);
    AssertNotNull(reply);
    AssertTrue(replySz >= SFTP_TEST_HANDLE_OFF + WOLFSSH_HANDLE_ID_SZ);
    AssertIntEQ(reply[LENGTH_SZ], WOLFSSH_FTP_HANDLE);
    WMEMCPY(handle, reply + SFTP_TEST_HANDLE_OFF, WOLFSSH_HANDLE_ID_SZ);
}

/* FXP_READDIR handle. */
static int SftpReadDirHandle(WOLFSSH* ssh, int reqId, const byte* handle)
{
    byte pkt[WOLFSSH_HANDLE_ID_SZ + UINT32_SZ];
    word32 idx = 0;

    SftpPutU32(WOLFSSH_HANDLE_ID_SZ, pkt + idx); idx += UINT32_SZ;
    WMEMCPY(pkt + idx, handle, WOLFSSH_HANDLE_ID_SZ);
    idx += WOLFSSH_HANDLE_ID_SZ;

    return wolfSSH_SFTP_RecvReadDir(ssh, reqId, pkt, idx);
}

/* Walk the buffered FXP_NAME reply. Each fixture name f<digits> marks
 * seen[digits] (a repeat fails) unless seen is NULL; "." and ".." are counted
 * in dots. Returns the entry count. */
static int SftpParseNameReply(WOLFSSH* ssh, int reqId, byte* seen,
        int seenSz, int* dots)
{
    const byte* reply;
    word32 replySz;
    word32 idx;
    word32 count;
    word32 i;

    reply = wolfSSH_SFTP_TestRecvReply(ssh, &replySz);
    AssertNotNull(reply);
    AssertTrue(replySz >= WOLFSSH_SFTP_HEADER + UINT32_SZ);
    AssertIntEQ(reply[LENGTH_SZ], WOLFSSH_FTP_NAME);
    AssertIntEQ((int)SftpGetU32(reply + LENGTH_SZ + MSG_ID_SZ), reqId);
    AssertIntEQ((int)SftpGetU32(reply), (int)(replySz - LENGTH_SZ));
    idx = WOLFSSH_SFTP_HEADER;
    count = SftpGetU32(reply + idx); idx += UINT32_SZ;

    for (i = 0; i < count; i++) {
        word32 sz;
        word32 flags;
        const char* name;
        word32 k;
        int n;

        AssertTrue(replySz - idx >= UINT32_SZ);
        sz = SftpGetU32(reply + idx); idx += UINT32_SZ;
        AssertTrue(replySz - idx >= sz);
        name = (const char*)reply + idx;
        if ((sz == 1 && name[0] == '.') ||
                (sz == 2 && name[0] == '.' && name[1] == '.')) {
            (*dots)++;
        }
        else if (seen != NULL) {
            AssertTrue(sz >= 2);
            AssertIntEQ(name[0], 'f');
            n = 0;
            for (k = 1; k < sz; k++) {
                AssertTrue(name[k] >= '0' && name[k] <= '9');
                n = n * 10 + (name[k] - '0');
                AssertTrue(n < seenSz);
            }
            AssertIntEQ(seen[n], 0);
            seen[n] = 1;
        }
        idx += sz;

        AssertTrue(replySz - idx >= UINT32_SZ);
        sz = SftpGetU32(reply + idx); idx += UINT32_SZ;   /* long name */
        AssertTrue(replySz - idx >= sz);
        idx += sz;

        AssertTrue(replySz - idx >= UINT32_SZ);
        flags = SftpGetU32(reply + idx); idx += UINT32_SZ;
        AssertIntEQ(flags & WOLFSSH_FILEATRB_EXT, 0);
        sz = 0;
        if (flags & WOLFSSH_FILEATRB_SIZE)   sz += 2 * UINT32_SZ;
        if (flags & WOLFSSH_FILEATRB_UIDGID) sz += 2 * UINT32_SZ;
        if (flags & WOLFSSH_FILEATRB_PERM)   sz += UINT32_SZ;
        if (flags & WOLFSSH_FILEATRB_TIME)   sz += 2 * UINT32_SZ;
        AssertTrue(replySz - idx >= sz);
        idx += sz;
    }
    AssertIntEQ((int)idx, (int)replySz);

    return (int)count;
}

/* READDIR handle until EOF, each reply checked by SftpParseNameReply and
 * holding at most WOLFSSH_MAX_SFTP_READDIR entries. Returns the entry count;
 * the number of NAME replies goes to replies. */
static int SftpReadDirAll(WOLFSSH* ssh, int* rid, const byte* handle,
        byte* seen, int seenSz, int* dots, int* replies)
{
    int reqId;
    int count;
    int total = 0;

    *replies = 0;
    for (;;) {
        reqId = (*rid)++;
        AssertIntEQ(SftpReadDirHandle(ssh, reqId, handle), WS_SUCCESS);
        if (wolfSSH_SFTP_TestRecvReply(ssh, NULL)[LENGTH_SZ]
                == WOLFSSH_FTP_STATUS) {
            AssertSftpStatusReply(ssh, reqId, WOLFSSH_FTP_EOF);
            break;
        }
        count = SftpParseNameReply(ssh, reqId, seen, seenSz, dots);
        AssertTrue(count > 0 && count <= WOLFSSH_MAX_SFTP_READDIR);
        total += count;
        /* one entry per reply at worst, the two dots included */
        AssertTrue(++(*replies) <= seenSz + 2);
    }

    return total;
}

/* A READDIR answers with at most WOLFSSH_MAX_SFTP_READDIR entries and keeps
 * its place in the directory, so a large directory comes back over several
 * requests: every entry exactly once, then EOF, and EOF again after that. */
static void TestSftpReadDirBounded(void)
{
    enum { FILES = 2 * WOLFSSH_MAX_SFTP_READDIR + 7 };
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    int rid = 700;
    int reqId;
    int replies;
    int total;
    int dots = 0;
    int i;
    byte handle[WOLFSSH_HANDLE_ID_SZ];
    byte seen[FILES];
    char cwd[WOLFSSH_MAX_FILENAME];
    char dir[64];

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    AssertNotNull(ctx);
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AssertIntEQ(wolfSSH_SFTP_TestRecvStateInit(ssh), WS_SUCCESS);

    WMEMSET(cwd, 0, sizeof(cwd));
    AssertNotNull(WGETCWD(ssh->fs, cwd, sizeof(cwd) - 1));
    AssertIntEQ(wolfSSH_SFTP_SetDefaultPath(ssh, cwd), WS_SUCCESS);
    AssertSftpConfine(ssh, cwd);
    SftpMakeDirFixture(dir, sizeof(dir), FILES);
    WMEMSET(seen, 0, sizeof(seen));

    SftpOpenDirPath(ssh, rid++, dir, handle);
    total = SftpReadDirAll(ssh, &rid, handle, seen, FILES, &dots, &replies);
    AssertTrue(replies >= 3);
    AssertIntEQ(dots, 2);
    AssertIntEQ(total, FILES + 2);
    for (i = 0; i < FILES; i++) {
        AssertIntEQ(seen[i], 1);
    }

    /* EOF stays EOF */
    reqId = rid++;
    AssertIntEQ(SftpReadDirHandle(ssh, reqId, handle), WS_SUCCESS);
    AssertSftpStatusReply(ssh, reqId, WOLFSSH_FTP_EOF);

    AssertIntEQ(SftpCloseHandle(ssh, rid++, handle), WS_SUCCESS);
    SftpRemoveDirFixture(dir, FILES);
    wolfSSH_SFTP_TestRecvStateFree(ssh);
    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}

/* An entry whose full path is longer than WOLFSSH_MAX_FILENAME is listed
 * without attributes; it does not fail the READDIR or hide other entries.
 * The long fixture name is f<zeros><FILES>, so it parses as entry FILES. */
static void TestSftpReadDirLongName(void)
{
    enum { FILES = 3, LONG_SZ = 250 };
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    int rid = 750;
    int replies;
    int total;
    int dots = 0;
    int i;
    byte handle[WOLFSSH_HANDLE_ID_SZ];
    byte seen[FILES + 1];
    char cwd[WOLFSSH_MAX_FILENAME];
    char dir[64];
    char longName[LONG_SZ + 1];
    char path[sizeof(dir) + sizeof(longName)];
    FILE* f;

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    AssertNotNull(ctx);
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AssertIntEQ(wolfSSH_SFTP_TestRecvStateInit(ssh), WS_SUCCESS);

    WMEMSET(cwd, 0, sizeof(cwd));
    AssertNotNull(WGETCWD(ssh->fs, cwd, sizeof(cwd) - 1));
    AssertIntEQ(wolfSSH_SFTP_SetDefaultPath(ssh, cwd), WS_SUCCESS);
    AssertSftpConfine(ssh, cwd);
    SftpMakeDirFixture(dir, sizeof(dir), FILES);
    WSNPRINTF(longName, sizeof(longName), "f%0*d", LONG_SZ - 1, FILES);
    WSNPRINTF(path, sizeof(path), "%s/%s", dir, longName);
    f = fopen(path, "wb");
    AssertNotNull(f);
    fclose(f);
    WMEMSET(seen, 0, sizeof(seen));

    SftpOpenDirPath(ssh, rid++, dir, handle);
    total = SftpReadDirAll(ssh, &rid, handle, seen, FILES + 1, &dots,
            &replies);
    AssertIntEQ(dots, 2);
    AssertIntEQ(total, FILES + 3);
    for (i = 0; i <= FILES; i++) {
        AssertIntEQ(seen[i], 1);
    }

    AssertIntEQ(SftpCloseHandle(ssh, rid++, handle), WS_SUCCESS);
    (void)remove(path);
    SftpRemoveDirFixture(dir, FILES);
    wolfSSH_SFTP_TestRecvStateFree(ssh);
    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}

#if defined(USE_WOLFSSL_MEMORY) && !defined(WOLFSSL_STATIC_MEMORY) && \
    !defined(WOLFSSL_DEBUG_MEMORY)
/* Allocator that fails the sftpAllocNth allocation (1-based; 0 fails none)
 * and tracks the live count, so a test can see a failed request free what it
 * took. A free of a block from before the window counts down; a request that
 * swaps its buffered reply for a new one nets to zero. */
static int sftpAllocNth = 0;
static int sftpAllocHits = 0;
static int sftpAllocLive = 0;

static void* SftpFailMalloc(size_t size)
{
    void* p;

    if (++sftpAllocHits == sftpAllocNth) {
        return NULL;
    }
    p = malloc(size);
    if (p != NULL) {
        sftpAllocLive++;
    }
    return p;
}

static void SftpCountFree(void* p)
{
    if (p != NULL) {
        sftpAllocLive--;
    }
    free(p);
}

static void* SftpFailRealloc(void* p, size_t size)
{
    void* q;

    if (++sftpAllocHits == sftpAllocNth) {
        return NULL;
    }
    q = realloc(p, size);
    if (p == NULL && q != NULL) {
        sftpAllocLive++;
    }
    return q;
}

static wolfSSL_Malloc_cb sftpPrevMf;
static wolfSSL_Free_cb sftpPrevFf;
static wolfSSL_Realloc_cb sftpPrevRf;

static void SftpFailAllocBegin(int nth)
{
    sftpAllocNth = nth;
    sftpAllocHits = 0;
    sftpAllocLive = 0;
    AssertIntEQ(wolfSSL_GetAllocators(&sftpPrevMf, &sftpPrevFf, &sftpPrevRf),
            0);
    AssertIntEQ(wolfSSL_SetAllocators(SftpFailMalloc, SftpCountFree,
            SftpFailRealloc), 0);
}

static void SftpFailAllocEnd(void)
{
    AssertIntEQ(wolfSSL_SetAllocators(sftpPrevMf, sftpPrevFf, sftpPrevRf), 0);
}

/* An allocation failure while building a READDIR reply is an error, not the
 * end of the directory: the peer gets FAILURE, never EOF or a short listing,
 * and nothing the request allocated is left behind. Fail each allocation of
 * one READDIR in turn. */
static void TestSftpReadDirAllocFailure(void)
{
    enum {
        FILES = 3,
        /* the first reply: every entry, the two dots included, up to the
         * per-reply limit */
        FIRST = (FILES + 2 < WOLFSSH_MAX_SFTP_READDIR) ?
                FILES + 2 : WOLFSSH_MAX_SFTP_READDIR
    };
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    int rid = 800;
    int reqId;
    int allocs;
    int nth;
    int ret;
    int dots = 0;
    byte handle[WOLFSSH_HANDLE_ID_SZ];
    char cwd[WOLFSSH_MAX_FILENAME];
    char dir[64];

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    AssertNotNull(ctx);
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AssertIntEQ(wolfSSH_SFTP_TestRecvStateInit(ssh), WS_SUCCESS);

    WMEMSET(cwd, 0, sizeof(cwd));
    AssertNotNull(WGETCWD(ssh->fs, cwd, sizeof(cwd) - 1));
    AssertIntEQ(wolfSSH_SFTP_SetDefaultPath(ssh, cwd), WS_SUCCESS);
    AssertSftpConfine(ssh, cwd);
    SftpMakeDirFixture(dir, sizeof(dir), FILES);

    /* count the allocations of a clean READDIR */
    SftpOpenDirPath(ssh, rid++, dir, handle);
    reqId = rid++;
    SftpFailAllocBegin(0);
    ret = SftpReadDirHandle(ssh, reqId, handle);
    SftpFailAllocEnd();
    allocs = sftpAllocHits;
    AssertIntEQ(ret, WS_SUCCESS);
    AssertIntEQ(SftpParseNameReply(ssh, reqId, NULL, 0, &dots), FIRST);
    AssertIntEQ(SftpCloseHandle(ssh, rid++, handle), WS_SUCCESS);
    AssertTrue(allocs > 1);

    for (nth = 1; nth <= allocs; nth++) {
        SftpOpenDirPath(ssh, rid++, dir, handle);
        reqId = rid++;
        SftpFailAllocBegin(nth);
        ret = SftpReadDirHandle(ssh, reqId, handle);
        SftpFailAllocEnd();
        AssertTrue(ret != WS_SUCCESS);
        AssertSftpStatusReply(ssh, reqId, WOLFSSH_FTP_FAILURE);
        AssertIntEQ(sftpAllocLive, 0);
        AssertIntEQ(SftpCloseHandle(ssh, rid++, handle), WS_SUCCESS);
    }
    AssertIntEQ(wolfSSH_SFTP_TestDirHandleCount(ssh), 0);

    SftpRemoveDirFixture(dir, FILES);
    wolfSSH_SFTP_TestRecvStateFree(ssh);
    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}

/* An OPENDIR that cannot build its reply must not leave a directory handle
 * the peer was never told about. Fail each allocation of one OPENDIR in turn:
 * no handle is left open and nothing the request allocated is left behind. */
static void TestSftpOpenDirAllocFailure(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    int rid = 900;
    int allocs;
    int nth;
    int ret;
    byte pkt[UINT32_SZ + 1];
    word32 idx = 0;
    byte handle[WOLFSSH_HANDLE_ID_SZ];
    char cwd[WOLFSSH_MAX_FILENAME];

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    AssertNotNull(ctx);
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AssertIntEQ(wolfSSH_SFTP_TestRecvStateInit(ssh), WS_SUCCESS);

    WMEMSET(cwd, 0, sizeof(cwd));
    AssertNotNull(WGETCWD(ssh->fs, cwd, sizeof(cwd) - 1));
    AssertIntEQ(wolfSSH_SFTP_SetDefaultPath(ssh, cwd), WS_SUCCESS);
    AssertSftpConfine(ssh, cwd);

    SftpPutU32(1, pkt + idx); idx += UINT32_SZ;
    pkt[idx++] = '.';

    /* count the allocations of a clean OPENDIR */
    SftpFailAllocBegin(0);
    ret = wolfSSH_SFTP_RecvOpenDir(ssh, rid++, pkt, idx);
    SftpFailAllocEnd();
    allocs = sftpAllocHits;
    AssertIntEQ(ret, WS_SUCCESS);
    WMEMCPY(handle, wolfSSH_SFTP_TestRecvReply(ssh, NULL)
            + SFTP_TEST_HANDLE_OFF, WOLFSSH_HANDLE_ID_SZ);
    AssertIntEQ(SftpCloseHandle(ssh, rid++, handle), WS_SUCCESS);
    AssertTrue(allocs > 1);

    for (nth = 1; nth <= allocs; nth++) {
        SftpFailAllocBegin(nth);
        ret = wolfSSH_SFTP_RecvOpenDir(ssh, rid++, pkt, idx);
        SftpFailAllocEnd();
        AssertTrue(ret != WS_SUCCESS);
        AssertIntEQ(wolfSSH_SFTP_TestDirHandleCount(ssh), 0);
        AssertIntEQ(sftpAllocLive, 0);
    }

    wolfSSH_SFTP_TestRecvStateFree(ssh);
    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}
#endif /* USE_WOLFSSL_MEMORY && !WOLFSSL_STATIC_MEMORY && ... */
#endif /* NO_WOLFSSH_DIR */

#ifdef WOLFSSH_SFTP_ERRNO
/* A request naming a file that does not exist answers NO_SUCH_FILE, one the
 * server may not reach answers PERMISSION_DENIED, and anything else stays
 * FAILURE (draft-ietf-secsh-filexfer-02 Section 7). The cause comes from
 * errno, so this runs on the POSIX file system only. */
static void TestSftpMissingFileStatus(void)
{
    static const byte pathTypes[] = {
        WOLFSSH_FTP_STAT, WOLFSSH_FTP_LSTAT, WOLFSSH_FTP_REMOVE,
    #ifndef NO_WOLFSSH_DIR
        WOLFSSH_FTP_OPENDIR,
    #endif
    };
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    int rid = 1000;
    int reqId;
    word32 i;
    byte handle[WOLFSSH_HANDLE_ID_SZ];
    char cwd[WOLFSSH_MAX_FILENAME];
    char dir[64];
    char missing[96];
    char locked[96];
    char present[96];
    char inLocked[128];
    FILE* f;

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    AssertNotNull(ctx);
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AssertIntEQ(wolfSSH_SFTP_TestRecvStateInit(ssh), WS_SUCCESS);

    WMEMSET(cwd, 0, sizeof(cwd));
    AssertNotNull(WGETCWD(ssh->fs, cwd, sizeof(cwd) - 1));
    AssertIntEQ(wolfSSH_SFTP_SetDefaultPath(ssh, cwd), WS_SUCCESS);
    AssertSftpConfine(ssh, cwd);

    WSNPRINTF(dir, sizeof(dir), "wolfssh_nofile_%d", (int)getpid());
    WSNPRINTF(missing, sizeof(missing), "%s/missing", dir);
    WSNPRINTF(present, sizeof(present), "%s/present", dir);
    WSNPRINTF(locked, sizeof(locked), "%s/locked", dir);
    WSNPRINTF(inLocked, sizeof(inLocked), "%s/locked/x", dir);
    AssertIntEQ(mkdir(dir, 0700), 0);
    AssertIntEQ(mkdir(locked, 0700), 0);
    f = fopen(present, "wb");
    AssertNotNull(f);
    fclose(f);

    /* missing file */
    for (i = 0; i < sizeof(pathTypes); i++) {
        reqId = rid++;
        AssertTrue(SftpPathRequest(ssh, pathTypes[i], reqId, missing)
                != WS_SUCCESS);
        AssertSftpStatusReply(ssh, reqId, WOLFSSH_FTP_NOFILE);
    }
    reqId = rid++;
    AssertTrue(SftpOpenPath(ssh, reqId, missing, WOLFSSH_FXF_READ, handle)
            != WS_SUCCESS);
    AssertSftpStatusReply(ssh, reqId, WOLFSSH_FTP_NOFILE);
    reqId = rid++;
    AssertTrue(SftpRenamePath(ssh, reqId, missing, present) != WS_SUCCESS);
    AssertSftpStatusReply(ssh, reqId, WOLFSSH_FTP_NOFILE);

#ifndef NO_WOLFSSH_DIR
    /* ENOTDIR counts as missing, as in OpenSSH's sftp-server */
    reqId = rid++;
    AssertTrue(SftpPathRequest(ssh, WOLFSSH_FTP_OPENDIR, reqId, present)
            != WS_SUCCESS);
    AssertSftpStatusReply(ssh, reqId, WOLFSSH_FTP_NOFILE);
#endif
    /* present but not removable, a non-empty directory: FAILURE */
    reqId = rid++;
    AssertTrue(SftpPathRequest(ssh, WOLFSSH_FTP_REMOVE, reqId, dir)
            != WS_SUCCESS);
    AssertSftpStatusReply(ssh, reqId, WOLFSSH_FTP_FAILURE);

    /* a search-permission failure on the way: PERMISSION_DENIED. Root
     * passes the permission check, so only an unprivileged run sees it. */
    AssertIntEQ(chmod(locked, 0), 0);
    if (geteuid() != 0) {
        for (i = 0; i < sizeof(pathTypes); i++) {
            reqId = rid++;
            AssertTrue(SftpPathRequest(ssh, pathTypes[i], reqId, inLocked)
                    != WS_SUCCESS);
            AssertSftpStatusReply(ssh, reqId, WOLFSSH_FTP_PERMISSION);
        }
        reqId = rid++;
        AssertTrue(SftpOpenPath(ssh, reqId, inLocked, WOLFSSH_FXF_READ,
                handle) != WS_SUCCESS);
        AssertSftpStatusReply(ssh, reqId, WOLFSSH_FTP_PERMISSION);
        reqId = rid++;
        AssertTrue(SftpRenamePath(ssh, reqId, inLocked, present)
                != WS_SUCCESS);
        AssertSftpStatusReply(ssh, reqId, WOLFSSH_FTP_PERMISSION);
    }
    AssertIntEQ(chmod(locked, 0700), 0);

    (void)remove(present);
    (void)rmdir(locked);
    (void)rmdir(dir);
    wolfSSH_SFTP_TestRecvStateFree(ssh);
    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}
#endif /* WOLFSSH_SFTP_ERRNO */

/* A failed close() must still drop the handle from the session tracking list;
 * otherwise the stale descriptor lingers and is closed a second time when the
 * session is torn down. Open a file, invalidate its descriptor out of band so
 * RecvClose's close() fails, then confirm RecvClose reports the failure yet
 * the handle is gone from the list. */
static void TestSftpCloseFailureRemovesHandle(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    int rid = 400;
    word32 idx;
    word32 replySz;
    const byte* reply;
    const word32 hOff = WOLFSSH_SFTP_HEADER + UINT32_SZ; /* handle in reply */
    byte handle[WOLFSSH_HANDLE_ID_SZ];
    byte pkt[256];
    char cwd[WOLFSSH_MAX_FILENAME];
    char path[64];

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    AssertNotNull(ctx);
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AssertIntEQ(wolfSSH_SFTP_TestRecvStateInit(ssh), WS_SUCCESS);

    /* unique per-process fixture name (see TestSftpForgedHandleRejected) */
    WSNPRINTF(path, sizeof(path), "wolfssh_closefail_%d.tmp", (int)getpid());

    WMEMSET(cwd, 0, sizeof(cwd));
    AssertNotNull(WGETCWD(ssh->fs, cwd, sizeof(cwd) - 1));
    AssertIntEQ(wolfSSH_SFTP_SetDefaultPath(ssh, cwd), WS_SUCCESS);
    AssertSftpConfine(ssh, cwd);

    idx = 0;
    SftpPutU32((word32)WSTRLEN(path), pkt + idx); idx += UINT32_SZ;
    WMEMCPY(pkt + idx, path, WSTRLEN(path));
    idx += (word32)WSTRLEN(path);
    SftpPutU32(WOLFSSH_FXF_READ | WOLFSSH_FXF_WRITE | WOLFSSH_FXF_CREAT |
            WOLFSSH_FXF_TRUNC, pkt + idx); idx += UINT32_SZ;
    SftpPutU32(0, pkt + idx); idx += UINT32_SZ;
    AssertIntEQ(wolfSSH_SFTP_RecvOpen(ssh, rid++, pkt, idx), WS_SUCCESS);
    reply = wolfSSH_SFTP_TestRecvReply(ssh, &replySz);
    AssertNotNull(reply);
    AssertTrue(replySz >= hOff + WOLFSSH_HANDLE_ID_SZ);
    WMEMCPY(handle, reply + hOff, WOLFSSH_HANDLE_ID_SZ);
    AssertIntEQ(wolfSSH_SFTP_TestFileHandleCount(ssh), 1);

    /* close the underlying descriptor behind the server's back */
    AssertIntEQ(wolfSSH_SFTP_TestInvalidateHeadFd(ssh), WS_SUCCESS);

    /* RecvClose now sees close() fail, but must still remove the handle */
    idx = 0;
    SftpPutU32(WOLFSSH_HANDLE_ID_SZ, pkt + idx); idx += UINT32_SZ;
    WMEMCPY(pkt + idx, handle, WOLFSSH_HANDLE_ID_SZ);
    idx += WOLFSSH_HANDLE_ID_SZ;
    AssertTrue(wolfSSH_SFTP_RecvClose(ssh, rid++, pkt, idx) != WS_SUCCESS);
    AssertIntEQ(wolfSSH_SFTP_TestFileHandleCount(ssh), 0);

    /* a second close of the same handle finds nothing and still fails */
    idx = 0;
    SftpPutU32(WOLFSSH_HANDLE_ID_SZ, pkt + idx); idx += UINT32_SZ;
    WMEMCPY(pkt + idx, handle, WOLFSSH_HANDLE_ID_SZ);
    idx += WOLFSSH_HANDLE_ID_SZ;
    AssertTrue(wolfSSH_SFTP_RecvClose(ssh, rid++, pkt, idx) != WS_SUCCESS);

    (void)WREMOVE(ssh->fs, path);
    wolfSSH_SFTP_TestRecvStateFree(ssh);
    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}

/* Build the attribute block of a SETSTAT/FSETSTAT payload. Optional fields go
 * in flag-bit order, matching SFTP_ParseAttributes_buffer. */
static word32 SftpBuildAttrs(byte* out, const WS_SFTP_FILEATRB* atr)
{
    word32 idx = 0;

    SftpPutU32(atr->flags, out + idx); idx += UINT32_SZ;
    if (atr->flags & WOLFSSH_FILEATRB_SIZE) {
        SftpPutU32(atr->sz[1], out + idx); idx += UINT32_SZ;
        SftpPutU32(atr->sz[0], out + idx); idx += UINT32_SZ;
    }
    if (atr->flags & WOLFSSH_FILEATRB_UIDGID) {
        SftpPutU32(atr->uid, out + idx); idx += UINT32_SZ;
        SftpPutU32(atr->gid, out + idx); idx += UINT32_SZ;
    }
    if (atr->flags & WOLFSSH_FILEATRB_PERM) {
        SftpPutU32(atr->per, out + idx); idx += UINT32_SZ;
    }
    if (atr->flags & WOLFSSH_FILEATRB_TIME) {
        SftpPutU32(atr->atime, out + idx); idx += UINT32_SZ;
        SftpPutU32(atr->mtime, out + idx); idx += UINT32_SZ;
    }
    return idx;
}


/* Sends an FXP_SETSTAT for path and returns the handler's return code. */
static int SftpSendSetSTAT(WOLFSSH* ssh, int reqId, const char* path,
        const WS_SFTP_FILEATRB* atr)
{
    byte   pkt[UINT32_SZ + WOLFSSH_MAX_FILENAME + (UINT32_SZ * 8)];
    word32 idx = 0;
    word32 sz  = (word32)WSTRLEN(path);

    SftpPutU32(sz, pkt + idx); idx += UINT32_SZ;
    WMEMCPY(pkt + idx, path, sz); idx += sz;
    idx += SftpBuildAttrs(pkt + idx, atr);

    return wolfSSH_SFTP_RecvSetSTAT(ssh, reqId, pkt, idx);
}


/* Sends an FXP_FSETSTAT for an open handle and returns the handler's code. */
static int SftpSendFSetSTAT(WOLFSSH* ssh, int reqId, const byte* handle,
        const WS_SFTP_FILEATRB* atr)
{
    byte   pkt[UINT32_SZ + WOLFSSH_HANDLE_ID_SZ + (UINT32_SZ * 8)];
    word32 idx = 0;

    SftpPutU32(WOLFSSH_HANDLE_ID_SZ, pkt + idx); idx += UINT32_SZ;
    WMEMCPY(pkt + idx, handle, WOLFSSH_HANDLE_ID_SZ);
    idx += WOLFSSH_HANDLE_ID_SZ;
    idx += SftpBuildAttrs(pkt + idx, atr);

    return wolfSSH_SFTP_RecvFSetSTAT(ssh, reqId, pkt, idx);
}


/* SETSTAT and FSETSTAT must apply every attribute they acknowledge. Answering
 * FTP_OK for a size, ownership or timestamp change that never reached the file
 * leaves the client believing a truncate or a chown happened. */
static void TestSftpSetStatAttributes(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    WS_SFTP_FILEATRB atr;
    WSTAT_T st;
    const byte* reply;
    const word32 hOff = WOLFSSH_SFTP_HEADER + UINT32_SZ; /* handle in reply */
#if defined(WSETTIME) || defined(WFSETTIME)
    const word32 when = 1000000000;
#endif
    const char body[] = "0123456789abcdef";
    word32 ofst[2] = {0, 0};
    word32 idx;
    word32 replySz;
    word32 origUid;
    word32 origGid;
    int rid = 500;
    int fd;
    byte handle[WOLFSSH_HANDLE_ID_SZ];
    byte pkt[256];
    char cwd[WOLFSSH_MAX_FILENAME];
    char path[64];

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    AssertNotNull(ctx);
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AssertIntEQ(wolfSSH_SFTP_TestRecvStateInit(ssh), WS_SUCCESS);

    /* unique per-process fixture name (see TestSftpForgedHandleRejected) */
    WSNPRINTF(path, sizeof(path), "wolfssh_setstat_%d.tmp", (int)getpid());

    WMEMSET(cwd, 0, sizeof(cwd));
    AssertNotNull(WGETCWD(ssh->fs, cwd, sizeof(cwd) - 1));
    AssertIntEQ(wolfSSH_SFTP_SetDefaultPath(ssh, cwd), WS_SUCCESS);
    AssertSftpConfine(ssh, cwd);

    /* fixture: a file of known length owned by this process */
    fd = WOPEN(ssh->fs, path,
            WOLFSSH_O_RDWR | WOLFSSH_O_CREAT | WOLFSSH_O_TRUNC, 0600);
    AssertTrue(fd >= 0);
    AssertIntEQ(WPWRITE(ssh->fs, fd, (byte*)body, (word32)(sizeof(body) - 1),
            ofst), (int)(sizeof(body) - 1));
    AssertIntEQ(WCLOSE(ssh->fs, fd), 0);
    AssertIntEQ(WSTAT(ssh->fs, path, &st), 0);
    AssertIntEQ((int)st.st_size, (int)(sizeof(body) - 1));

    /* a SETSTAT that shrinks the file has to truncate it */
    WMEMSET(&atr, 0, sizeof(atr));
    atr.flags = WOLFSSH_FILEATRB_SIZE;
    atr.sz[0] = 4;
    AssertIntEQ(SftpSendSetSTAT(ssh, rid, path, &atr), WS_SUCCESS);
    AssertSftpStatusReply(ssh, rid++, WOLFSSH_FTP_OK);
    AssertIntEQ(WSTAT(ssh->fs, path, &st), 0);
    AssertIntEQ((int)st.st_size, 4);

    /* and one that grows it has to extend the file */
    atr.sz[0] = 32;
    AssertIntEQ(SftpSendSetSTAT(ssh, rid, path, &atr), WS_SUCCESS);
    AssertSftpStatusReply(ssh, rid++, WOLFSSH_FTP_OK);
    AssertIntEQ(WSTAT(ssh->fs, path, &st), 0);
    AssertIntEQ((int)st.st_size, 32);

    /* a size past the offset ceiling of the port is refused outright rather
     * than wrapped through the cast, and the file is left alone */
    WMEMSET(&atr, 0, sizeof(atr));
    atr.flags = WOLFSSH_FILEATRB_SIZE;
    atr.sz[1] = 0x80000000;
    AssertTrue(SftpSendSetSTAT(ssh, rid, path, &atr) != WS_SUCCESS);
    AssertSftpStatusReply(ssh, rid++, WOLFSSH_FTP_FAILURE);
    AssertIntEQ(WSTAT(ssh->fs, path, &st), 0);
    AssertIntEQ((int)st.st_size, 32);

#ifdef WSETTIME
    /* a requested timestamp has to reach the file */
    WMEMSET(&atr, 0, sizeof(atr));
    atr.flags = WOLFSSH_FILEATRB_TIME;
    atr.atime = when;
    atr.mtime = when;
    AssertIntEQ(SftpSendSetSTAT(ssh, rid, path, &atr), WS_SUCCESS);
    AssertSftpStatusReply(ssh, rid++, WOLFSSH_FTP_OK);
    AssertIntEQ(WSTAT(ssh->fs, path, &st), 0);
    AssertIntEQ((int)st.st_mtime, (int)when);
#endif

    /* a chown to the file's existing owner is a no-op and stays accepted */
    WMEMSET(&atr, 0, sizeof(atr));
    atr.flags = WOLFSSH_FILEATRB_UIDGID;
    atr.uid = (word32)st.st_uid;
    atr.gid = (word32)st.st_gid;
    AssertIntEQ(SftpSendSetSTAT(ssh, rid, path, &atr), WS_SUCCESS);
    AssertSftpStatusReply(ssh, rid++, WOLFSSH_FTP_OK);

    /* giving the file away is refused for an unprivileged server, and that
     * refusal has to reach the client instead of an OK */
    origUid = (word32)st.st_uid;
    origGid = (word32)st.st_gid;
    if (geteuid() != 0) {
        atr.uid = origUid + 1;
        AssertTrue(SftpSendSetSTAT(ssh, rid, path, &atr) != WS_SUCCESS);
        AssertSftpStatusReply(ssh, rid++, WOLFSSH_FTP_FAILURE);
        AssertIntEQ(WSTAT(ssh->fs, path, &st), 0);
        AssertIntEQ((int)st.st_uid, (int)geteuid());
    }
    else {
        /* root may give the file away, so prove the chown reached the file
         * instead of relying on the no-op case above, then put it back */
        atr.uid = origUid + 1;
        AssertIntEQ(SftpSendSetSTAT(ssh, rid, path, &atr), WS_SUCCESS);
        AssertSftpStatusReply(ssh, rid++, WOLFSSH_FTP_OK);
        AssertIntEQ(WSTAT(ssh->fs, path, &st), 0);
        AssertIntEQ((int)st.st_uid, (int)(origUid + 1));

        atr.uid = origUid;
        atr.gid = origGid;
        AssertIntEQ(SftpSendSetSTAT(ssh, rid, path, &atr), WS_SUCCESS);
        AssertSftpStatusReply(ssh, rid++, WOLFSSH_FTP_OK);
        AssertIntEQ(WSTAT(ssh->fs, path, &st), 0);
        AssertIntEQ((int)st.st_uid, (int)origUid);
    }

    /* the same contract holds for FSETSTAT against an open handle */
    idx = 0;
    SftpPutU32((word32)WSTRLEN(path), pkt + idx); idx += UINT32_SZ;
    WMEMCPY(pkt + idx, path, WSTRLEN(path));
    idx += (word32)WSTRLEN(path);
    SftpPutU32(WOLFSSH_FXF_READ | WOLFSSH_FXF_WRITE, pkt + idx);
    idx += UINT32_SZ;
    SftpPutU32(0, pkt + idx); idx += UINT32_SZ;
    AssertIntEQ(wolfSSH_SFTP_RecvOpen(ssh, rid++, pkt, idx), WS_SUCCESS);
    reply = wolfSSH_SFTP_TestRecvReply(ssh, &replySz);
    AssertNotNull(reply);
    AssertTrue(replySz >= hOff + WOLFSSH_HANDLE_ID_SZ);
    WMEMCPY(handle, reply + hOff, WOLFSSH_HANDLE_ID_SZ);

    WMEMSET(&atr, 0, sizeof(atr));
    atr.flags = WOLFSSH_FILEATRB_SIZE;
    atr.sz[0] = 8;
    AssertIntEQ(SftpSendFSetSTAT(ssh, rid, handle, &atr), WS_SUCCESS);
    AssertSftpStatusReply(ssh, rid++, WOLFSSH_FTP_OK);
    AssertIntEQ(WSTAT(ssh->fs, path, &st), 0);
    AssertIntEQ((int)st.st_size, 8);

    WMEMSET(&atr, 0, sizeof(atr));
    atr.flags = WOLFSSH_FILEATRB_SIZE;
    atr.sz[1] = 0x80000000;
    AssertTrue(SftpSendFSetSTAT(ssh, rid, handle, &atr) != WS_SUCCESS);
    AssertSftpStatusReply(ssh, rid++, WOLFSSH_FTP_FAILURE);
    AssertIntEQ(WSTAT(ssh->fs, path, &st), 0);
    AssertIntEQ((int)st.st_size, 8);

    /* ownership over the handle, the same pair of cases as the path form */
    WMEMSET(&atr, 0, sizeof(atr));
    atr.flags = WOLFSSH_FILEATRB_UIDGID;
    atr.uid = (word32)st.st_uid;
    atr.gid = (word32)st.st_gid;
    AssertIntEQ(SftpSendFSetSTAT(ssh, rid, handle, &atr), WS_SUCCESS);
    AssertSftpStatusReply(ssh, rid++, WOLFSSH_FTP_OK);

    origUid = (word32)st.st_uid;
    origGid = (word32)st.st_gid;
    if (geteuid() != 0) {
        atr.uid = origUid + 1;
        AssertTrue(SftpSendFSetSTAT(ssh, rid, handle, &atr) != WS_SUCCESS);
        AssertSftpStatusReply(ssh, rid++, WOLFSSH_FTP_FAILURE);
        AssertIntEQ(WSTAT(ssh->fs, path, &st), 0);
        AssertIntEQ((int)st.st_uid, (int)geteuid());
    }
    else {
        atr.uid = origUid + 1;
        AssertIntEQ(SftpSendFSetSTAT(ssh, rid, handle, &atr), WS_SUCCESS);
        AssertSftpStatusReply(ssh, rid++, WOLFSSH_FTP_OK);
        AssertIntEQ(WSTAT(ssh->fs, path, &st), 0);
        AssertIntEQ((int)st.st_uid, (int)(origUid + 1));

        atr.uid = origUid;
        atr.gid = origGid;
        AssertIntEQ(SftpSendFSetSTAT(ssh, rid, handle, &atr), WS_SUCCESS);
        AssertSftpStatusReply(ssh, rid++, WOLFSSH_FTP_OK);
        AssertIntEQ(WSTAT(ssh->fs, path, &st), 0);
        AssertIntEQ((int)st.st_uid, (int)origUid);
    }

#ifdef WFSETTIME
    WMEMSET(&atr, 0, sizeof(atr));
    atr.flags = WOLFSSH_FILEATRB_TIME;
    atr.atime = when + 100;
    atr.mtime = when + 100;
    AssertIntEQ(SftpSendFSetSTAT(ssh, rid, handle, &atr), WS_SUCCESS);
    AssertSftpStatusReply(ssh, rid++, WOLFSSH_FTP_OK);
    AssertIntEQ(WSTAT(ssh->fs, path, &st), 0);
    AssertIntEQ((int)st.st_mtime, (int)(when + 100));
#endif

    idx = 0;
    SftpPutU32(WOLFSSH_HANDLE_ID_SZ, pkt + idx); idx += UINT32_SZ;
    WMEMCPY(pkt + idx, handle, WOLFSSH_HANDLE_ID_SZ);
    idx += WOLFSSH_HANDLE_ID_SZ;
    AssertIntEQ(wolfSSH_SFTP_RecvClose(ssh, rid++, pkt, idx), WS_SUCCESS);

    (void)WREMOVE(ssh->fs, path);
    wolfSSH_SFTP_TestRecvStateFree(ssh);
    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}

#ifndef WOLFSSH_NO_SFTP_CONFINE
/* Sends an FXP_STAT for path and returns the handler's return code. */
static int SftpStatPath(WOLFSSH* ssh, int reqId, const char* path)
{
    byte   pkt[WOLFSSH_MAX_FILENAME + UINT32_SZ];
    word32 idx = 0;
    word32 sz  = (word32)WSTRLEN(path);

    SftpPutU32(sz, pkt); idx += UINT32_SZ;
    WMEMCPY(pkt + idx, path, sz); idx += sz;

    return wolfSSH_SFTP_RecvSTAT(ssh, reqId, pkt, idx);
}

/* An accepted STAT answers with FXP_ATTRS carrying the same request id. */
static void AssertSftpAttrsReply(WOLFSSH* ssh, int reqId)
{
    const byte* reply;
    word32 replySz;

    reply = wolfSSH_SFTP_TestRecvReply(ssh, &replySz);
    AssertNotNull(reply);
    AssertTrue(replySz >= WOLFSSH_SFTP_HEADER + UINT32_SZ);
    AssertIntEQ(reply[LENGTH_SZ], WOLFSSH_FTP_ATTRS);
    AssertIntEQ((int)SftpGetU32(reply + LENGTH_SZ + MSG_ID_SZ), reqId);
}

/* The start path and the confinement root are separate settings: a relative
 * request resolves against the start path, while the jail boundary is the
 * confinement root.  Start the session in a subdirectory of the root and
 * confirm requests are judged against the root - a sibling of the start
 * directory is reachable, anything above the root is not.  The tests that pass
 * the same directory to both setters cannot tell the two apart, so they would
 * still pass if confinement went back to following the start path. */
static void TestSftpStartPathInsideConfineRoot(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    int rid = 500;
    /* short enough that any fixture suffix below still fits a full path */
    char cwd[WOLFSSH_MAX_FILENAME - 64];
    char root[WOLFSSH_MAX_FILENAME];
    char start[WOLFSSH_MAX_FILENAME];
    char sibling[WOLFSSH_MAX_FILENAME];
    char startFile[WOLFSSH_MAX_FILENAME];
    char sibFile[WOLFSSH_MAX_FILENAME];
    char nearMiss[WOLFSSH_MAX_FILENAME];
    WFILE* fp = NULL;

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    AssertNotNull(ctx);
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AssertIntEQ(wolfSSH_SFTP_TestRecvStateInit(ssh), WS_SUCCESS);

    WMEMSET(cwd, 0, sizeof(cwd));

    /* the fixture paths below hang off the working directory; skip rather
     * than test truncated paths if it is too deep to leave room for them */
    if (WGETCWD(ssh->fs, cwd, sizeof(cwd) - 1) == NULL) {
        wolfSSH_SFTP_TestRecvStateFree(ssh);
        wolfSSH_free(ssh);
        wolfSSH_CTX_free(ctx);
        return;
    }

    /* unique per-process fixture names (see TestSftpForgedHandleRejected),
     * each spelled out from cwd so the lengths stay provably in bounds */
    #define CONFINE_ROOT "%s/wolfssh_confine_%d"
    WSNPRINTF(root, sizeof(root), CONFINE_ROOT, cwd, (int)getpid());
    WSNPRINTF(start, sizeof(start), CONFINE_ROOT "/start", cwd, (int)getpid());
    WSNPRINTF(sibling, sizeof(sibling), CONFINE_ROOT "/sibling",
            cwd, (int)getpid());
    WSNPRINTF(startFile, sizeof(startFile), CONFINE_ROOT "/start/start_file",
            cwd, (int)getpid());
    WSNPRINTF(sibFile, sizeof(sibFile), CONFINE_ROOT "/sibling/sib_file",
            cwd, (int)getpid());
    WSNPRINTF(nearMiss, sizeof(nearMiss), CONFINE_ROOT "_evil",
            cwd, (int)getpid());
    #undef CONFINE_ROOT

    AssertIntEQ(WMKDIR(ssh->fs, root, 0755), 0);
    AssertIntEQ(WMKDIR(ssh->fs, start, 0755), 0);
    AssertIntEQ(WMKDIR(ssh->fs, sibling, 0755), 0);
    AssertIntEQ(WFOPEN(ssh->fs, &fp, startFile, "wb"), 0);
    AssertNotNull(fp);
    WFCLOSE(ssh->fs, fp);
    AssertIntEQ(WFOPEN(ssh->fs, &fp, sibFile, "wb"), 0);
    AssertNotNull(fp);
    WFCLOSE(ssh->fs, fp);

    /* start deeper than the jail: the session opens in start, the boundary
     * stays at root */
    AssertIntEQ(wolfSSH_SFTP_SetDefaultPath(ssh, start), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SFTP_SetConfinePath(ssh, root), WS_SUCCESS);

    /* a relative request resolves against the start path: start_file exists
     * only there, not at the root */
    AssertIntEQ(SftpStatPath(ssh, ++rid, "start_file"), WS_SUCCESS);
    AssertSftpAttrsReply(ssh, rid);

    /* a sibling of the start directory is inside the root, so it is reachable
     * both by absolute path and by climbing out of the start directory */
    AssertIntEQ(SftpStatPath(ssh, ++rid, sibFile), WS_SUCCESS);
    AssertSftpAttrsReply(ssh, rid);
    AssertIntEQ(SftpStatPath(ssh, ++rid, "../sibling/sib_file"), WS_SUCCESS);
    AssertSftpAttrsReply(ssh, rid);

    /* the root itself is in bounds, reached relatively or absolutely */
    AssertIntEQ(SftpStatPath(ssh, ++rid, ".."), WS_SUCCESS);
    AssertSftpAttrsReply(ssh, rid);
    AssertIntEQ(SftpStatPath(ssh, ++rid, root), WS_SUCCESS);
    AssertSftpAttrsReply(ssh, rid);

    /* above the root is out of bounds, however it is spelled */
    AssertIntEQ(SftpStatPath(ssh, ++rid, "../.."), WS_BAD_FILE_E);
    AssertSftpStatusReply(ssh, rid, WOLFSSH_FTP_PERMISSION);
    AssertIntEQ(SftpStatPath(ssh, ++rid, cwd), WS_BAD_FILE_E);
    AssertSftpStatusReply(ssh, rid, WOLFSSH_FTP_PERMISSION);
    AssertIntEQ(SftpStatPath(ssh, ++rid, "/"), WS_BAD_FILE_E);
    AssertSftpStatusReply(ssh, rid, WOLFSSH_FTP_PERMISSION);

    /* a sibling of the root sharing its string prefix is not under it */
    AssertIntEQ(SftpStatPath(ssh, ++rid, nearMiss), WS_BAD_FILE_E);
    AssertSftpStatusReply(ssh, rid, WOLFSSH_FTP_PERMISSION);

    (void)WREMOVE(ssh->fs, startFile);
    (void)WREMOVE(ssh->fs, sibFile);
    (void)WRMDIR(ssh->fs, start);
    (void)WRMDIR(ssh->fs, sibling);
    (void)WRMDIR(ssh->fs, root);
    wolfSSH_SFTP_TestRecvStateFree(ssh);
    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}

/* A start path outside the root is replaced by the root, so relative
 * requests resolve there instead of failing. */
static void TestSftpStartPathOutsideConfineRoot(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    int rid = 550;
    char cwd[WOLFSSH_MAX_FILENAME - 64];
    char root[WOLFSSH_MAX_FILENAME];
    char start[WOLFSSH_MAX_FILENAME];
    char rootFile[WOLFSSH_MAX_FILENAME];
    char startFile[WOLFSSH_MAX_FILENAME];
    WFILE* fp = NULL;

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    AssertNotNull(ctx);
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AssertIntEQ(wolfSSH_SFTP_TestRecvStateInit(ssh), WS_SUCCESS);

    WMEMSET(cwd, 0, sizeof(cwd));
    if (WGETCWD(ssh->fs, cwd, sizeof(cwd) - 1) == NULL) {
        wolfSSH_SFTP_TestRecvStateFree(ssh);
        wolfSSH_free(ssh);
        wolfSSH_CTX_free(ctx);
        return;
    }

    #define CONFINE_OUT "%s/wolfssh_confout_%d"
    WSNPRINTF(root, sizeof(root), CONFINE_OUT "_root", cwd, (int)getpid());
    WSNPRINTF(start, sizeof(start), CONFINE_OUT "_start", cwd, (int)getpid());
    WSNPRINTF(rootFile, sizeof(rootFile), CONFINE_OUT "_root/f",
            cwd, (int)getpid());
    WSNPRINTF(startFile, sizeof(startFile), CONFINE_OUT "_start/f",
            cwd, (int)getpid());
    #undef CONFINE_OUT

    AssertIntEQ(WMKDIR(ssh->fs, root, 0755), 0);
    AssertIntEQ(WMKDIR(ssh->fs, start, 0755), 0);
    AssertIntEQ(WFOPEN(ssh->fs, &fp, rootFile, "wb"), 0);
    AssertNotNull(fp);
    WFCLOSE(ssh->fs, fp);
    AssertIntEQ(WFOPEN(ssh->fs, &fp, startFile, "wb"), 0);
    AssertNotNull(fp);
    WFCLOSE(ssh->fs, fp);

    AssertIntEQ(wolfSSH_SFTP_SetDefaultPath(ssh, start), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SFTP_SetConfinePath(ssh, root), WS_SUCCESS);

    /* relative names resolve under the root */
    AssertIntEQ(SftpStatPath(ssh, ++rid, "."), WS_SUCCESS);
    AssertSftpAttrsReply(ssh, rid);
    AssertIntEQ(SftpStatPath(ssh, ++rid, "f"), WS_SUCCESS);
    AssertSftpAttrsReply(ssh, rid);

    /* the start directory itself stays out of bounds */
    AssertIntEQ(SftpStatPath(ssh, ++rid, startFile), WS_BAD_FILE_E);
    AssertSftpStatusReply(ssh, rid, WOLFSSH_FTP_PERMISSION);

    (void)WREMOVE(ssh->fs, rootFile);
    (void)WREMOVE(ssh->fs, startFile);
    (void)WRMDIR(ssh->fs, root);
    (void)WRMDIR(ssh->fs, start);
    wolfSSH_SFTP_TestRecvStateFree(ssh);
    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}

/* A confined session can create and read through mode 0300 directories.
 * Skipped as root, which passes every permission check. */
static void TestSftpOpenThroughSearchOnlyDir(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    int rid = 600;
    int created;
    int createdDeep;
    int reread;
    byte handle[WOLFSSH_HANDLE_ID_SZ];
    char cwd[WOLFSSH_MAX_FILENAME];
    char dir[64];
    char sub[96];
    char file[96];
    char deep[128];

    if (geteuid() == 0) {
        return;
    }

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    AssertNotNull(ctx);
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AssertIntEQ(wolfSSH_SFTP_TestRecvStateInit(ssh), WS_SUCCESS);

    WMEMSET(cwd, 0, sizeof(cwd));
    AssertNotNull(WGETCWD(ssh->fs, cwd, sizeof(cwd) - 1));
    AssertIntEQ(wolfSSH_SFTP_SetDefaultPath(ssh, cwd), WS_SUCCESS);
    AssertSftpConfine(ssh, cwd);

    WSNPRINTF(dir, sizeof(dir), "wolfssh_search_%d", (int)getpid());
    WSNPRINTF(sub, sizeof(sub), "%s/sub", dir);
    WSNPRINTF(file, sizeof(file), "%s/up", dir);
    WSNPRINTF(deep, sizeof(deep), "%s/sub/up", dir);
    AssertIntEQ(mkdir(dir, 0700), 0);
    AssertIntEQ(mkdir(sub, 0300), 0);
    AssertIntEQ(chmod(dir, 0300), 0);

    /* assert after restoring the modes so cleanup can run */
    created = SftpOpenPath(ssh, ++rid, file,
            WOLFSSH_FXF_WRITE | WOLFSSH_FXF_CREAT, handle);
    if (created == WS_SUCCESS) {
        (void)SftpCloseHandle(ssh, ++rid, handle);
    }
    createdDeep = SftpOpenPath(ssh, ++rid, deep,
            WOLFSSH_FXF_WRITE | WOLFSSH_FXF_CREAT, handle);
    if (createdDeep == WS_SUCCESS) {
        (void)SftpCloseHandle(ssh, ++rid, handle);
    }
    reread = SftpOpenPath(ssh, ++rid, deep, WOLFSSH_FXF_READ, handle);
    if (reread == WS_SUCCESS) {
        (void)SftpCloseHandle(ssh, ++rid, handle);
    }

    (void)chmod(dir, 0700);
    (void)chmod(sub, 0700);
    (void)remove(deep);
    (void)remove(file);
    (void)rmdir(sub);
    (void)rmdir(dir);
    AssertIntEQ(created, WS_SUCCESS);
    AssertIntEQ(createdDeep, WS_SUCCESS);
    AssertIntEQ(reread, WS_SUCCESS);
    AssertIntEQ(wolfSSH_SFTP_TestFileHandleCount(ssh), 0);

    wolfSSH_SFTP_TestRecvStateFree(ssh);
    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}

/* Swaps victim for a link to target between the check and the open. */
typedef struct SftpLinkSwap {
    const char* victim;
    const char* aside;
    const char* target;
    int swapped;
} SftpLinkSwap;

static void SftpLinkSwapCb(void* ctx)
{
    SftpLinkSwap* s = (SftpLinkSwap*)ctx;

    if (s->victim != NULL && rename(s->victim, s->aside) == 0) {
        if (symlink(s->target, s->victim) == 0) {
            s->swapped = 1;
        }
        else {
            (void)rename(s->aside, s->victim);
        }
    }
}

static void SftpLinkSwapUndo(SftpLinkSwap* s)
{
    if (s->swapped) {
        (void)unlink(s->victim);
        (void)rename(s->aside, s->victim);
        s->swapped = 0;
    }
}

/* Returns the lowest free descriptor, for spotting an fd leak. */
static int SftpLowestFreeFd(void)
{
    int fd = dup(0);

    if (fd >= 0) {
        close(fd);
    }
    return fd;
}

/* OPEN and OPENDIR refuse a component swapped for a link after the check,
 * at the leaf and partway down. */
static void TestSftpOpenRefusesSwappedLink(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    SftpLinkSwap swap;
    int rid = 700;
    int ret;
    int refused[3] = { 0, 1, 0 }; /* the OPENDIR case may be compiled out */
    int handles;
    int freeFd;
    int leakedFd;
    byte handle[WOLFSSH_HANDLE_ID_SZ];
    /* leaves room for the fixture suffixes */
    char cwd[WOLFSSH_MAX_FILENAME - 64];
    char base[WOLFSSH_MAX_FILENAME];
    char root[WOLFSSH_MAX_FILENAME];
    char out[WOLFSSH_MAX_FILENAME];
    char outFile[WOLFSSH_MAX_FILENAME];
    char dir[WOLFSSH_MAX_FILENAME];
    char dirAside[WOLFSSH_MAX_FILENAME];
    char dirFile[WOLFSSH_MAX_FILENAME];
    char leaf[WOLFSSH_MAX_FILENAME];
    char leafAside[WOLFSSH_MAX_FILENAME];
    WFILE* fp = NULL;

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    AssertNotNull(ctx);
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AssertIntEQ(wolfSSH_SFTP_TestRecvStateInit(ssh), WS_SUCCESS);
    WMEMSET(&swap, 0, sizeof(swap));

    WMEMSET(cwd, 0, sizeof(cwd));
    if (wolfSSH_SFTP_TestSetPreOpen(ssh, SftpLinkSwapCb, &swap)
                != WS_SUCCESS ||
            WGETCWD(ssh->fs, cwd, sizeof(cwd) - 1) == NULL) {
        /* no walk on this build, or too deep a directory for the fixture */
        wolfSSH_SFTP_TestRecvStateFree(ssh);
        wolfSSH_free(ssh);
        wolfSSH_CTX_free(ctx);
        return;
    }

    #define SWAP_BASE "%s/wolfssh_swap_%d"
    WSNPRINTF(base, sizeof(base), SWAP_BASE, cwd, (int)getpid());
    WSNPRINTF(root, sizeof(root), SWAP_BASE "/jail", cwd, (int)getpid());
    WSNPRINTF(out, sizeof(out), SWAP_BASE "/out", cwd, (int)getpid());
    WSNPRINTF(outFile, sizeof(outFile), SWAP_BASE "/out/f",
            cwd, (int)getpid());
    WSNPRINTF(dir, sizeof(dir), SWAP_BASE "/jail/d", cwd, (int)getpid());
    WSNPRINTF(dirAside, sizeof(dirAside), SWAP_BASE "/jail/d.real",
            cwd, (int)getpid());
    WSNPRINTF(dirFile, sizeof(dirFile), SWAP_BASE "/jail/d/f",
            cwd, (int)getpid());
    WSNPRINTF(leaf, sizeof(leaf), SWAP_BASE "/jail/g", cwd, (int)getpid());
    WSNPRINTF(leafAside, sizeof(leafAside), SWAP_BASE "/jail/g.real",
            cwd, (int)getpid());
    #undef SWAP_BASE

    AssertIntEQ(WMKDIR(ssh->fs, base, 0700), 0);
    AssertIntEQ(WMKDIR(ssh->fs, root, 0700), 0);
    AssertIntEQ(WMKDIR(ssh->fs, out, 0700), 0);
    AssertIntEQ(WMKDIR(ssh->fs, dir, 0700), 0);
    AssertIntEQ(WFOPEN(ssh->fs, &fp, outFile, "wb"), 0);
    WFCLOSE(ssh->fs, fp);
    AssertIntEQ(WFOPEN(ssh->fs, &fp, dirFile, "wb"), 0);
    WFCLOSE(ssh->fs, fp);
    AssertIntEQ(WFOPEN(ssh->fs, &fp, leaf, "wb"), 0);
    WFCLOSE(ssh->fs, fp);

    AssertIntEQ(wolfSSH_SFTP_SetDefaultPath(ssh, root), WS_SUCCESS);
    AssertSftpConfine(ssh, root);
    freeFd = SftpLowestFreeFd();

    /* positive control: no swap */
    AssertIntEQ(SftpOpenPath(ssh, ++rid, "d/f", WOLFSSH_FXF_READ, handle),
            WS_SUCCESS);
    AssertIntEQ(SftpCloseHandle(ssh, ++rid, handle), WS_SUCCESS);
    AssertIntEQ(SftpOpenPath(ssh, ++rid, "g", WOLFSSH_FXF_READ, handle),
            WS_SUCCESS);
    AssertIntEQ(SftpCloseHandle(ssh, ++rid, handle), WS_SUCCESS);
#ifndef NO_WOLFSSH_DIR
    SftpOpenDirPath(ssh, ++rid, "d", handle);
    AssertIntEQ(SftpCloseHandle(ssh, ++rid, handle), WS_SUCCESS);
#endif

    /* asserts wait until the fixture is removed */
    /* a directory partway down swapped for a link to out/ */
    swap.victim = dir;
    swap.aside = dirAside;
    swap.target = out;
    ret = SftpOpenPath(ssh, ++rid, "d/f", WOLFSSH_FXF_READ, handle);
    refused[0] = swap.swapped && ret != WS_SUCCESS;
    SftpLinkSwapUndo(&swap);

#ifndef NO_WOLFSSH_DIR
    /* the directory listed swapped for a link to out/ */
    ret = SftpPathRequest(ssh, WOLFSSH_FTP_OPENDIR, ++rid, "d");
    refused[1] = swap.swapped && ret != WS_SUCCESS;
    SftpLinkSwapUndo(&swap);
#endif

    /* the file opened swapped for a link to out/f */
    swap.victim = leaf;
    swap.aside = leafAside;
    swap.target = outFile;
    ret = SftpOpenPath(ssh, ++rid, "g", WOLFSSH_FXF_READ, handle);
    refused[2] = swap.swapped && ret != WS_SUCCESS;
    SftpLinkSwapUndo(&swap);
    swap.victim = NULL;

    handles = wolfSSH_SFTP_TestFileHandleCount(ssh);
#ifndef NO_WOLFSSH_DIR
    handles += wolfSSH_SFTP_TestDirHandleCount(ssh);
#endif
    leakedFd = SftpLowestFreeFd() != freeFd;

    (void)WREMOVE(ssh->fs, dirFile);
    (void)WREMOVE(ssh->fs, leaf);
    (void)WREMOVE(ssh->fs, outFile);
    (void)WRMDIR(ssh->fs, dir);
    (void)WRMDIR(ssh->fs, out);
    (void)WRMDIR(ssh->fs, root);
    (void)WRMDIR(ssh->fs, base);
    AssertIntEQ(refused[0], 1);
    AssertIntEQ(refused[1], 1);
    AssertIntEQ(refused[2], 1);
    AssertIntEQ(handles, 0);
    AssertIntEQ(leakedFd, 0);
    wolfSSH_SFTP_TestRecvStateFree(ssh);
    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}
#endif /* !WOLFSSH_NO_SFTP_CONFINE */

/* Send one raw request to the server handler for type. */
static int SftpRawRequest(WOLFSSH* ssh, byte type, int reqId, byte* pkt,
        word32 sz)
{
    switch (type) {
        case WOLFSSH_FTP_OPEN:
            return wolfSSH_SFTP_RecvOpen(ssh, reqId, pkt, sz);
        case WOLFSSH_FTP_MKDIR:
            return wolfSSH_SFTP_RecvMKDIR(ssh, reqId, pkt, sz);
        case WOLFSSH_FTP_RMDIR:
            return wolfSSH_SFTP_RecvRMDIR(ssh, reqId, pkt, sz);
        case WOLFSSH_FTP_REMOVE:
            return wolfSSH_SFTP_RecvRemove(ssh, reqId, pkt, sz);
        case WOLFSSH_FTP_RENAME:
            return wolfSSH_SFTP_RecvRename(ssh, reqId, pkt, sz);
        case WOLFSSH_FTP_STAT:
            return wolfSSH_SFTP_RecvSTAT(ssh, reqId, pkt, sz);
        case WOLFSSH_FTP_LSTAT:
            return wolfSSH_SFTP_RecvLSTAT(ssh, reqId, pkt, sz);
        case WOLFSSH_FTP_WRITE:
            return wolfSSH_SFTP_RecvWrite(ssh, reqId, pkt, sz);
        case WOLFSSH_FTP_CLOSE:
            return wolfSSH_SFTP_RecvClose(ssh, reqId, pkt, sz);
        case WOLFSSH_FTP_REALPATH:
            return wolfSSH_SFTP_TestRecvRealPath(ssh, reqId, pkt, sz);
        case WOLFSSH_FTP_READ:
            return wolfSSH_SFTP_RecvRead(ssh, reqId, pkt, sz);
        case WOLFSSH_FTP_FSTAT:
            return wolfSSH_SFTP_RecvFSTAT(ssh, reqId, pkt, sz);
        case WOLFSSH_FTP_SETSTAT:
            return wolfSSH_SFTP_RecvSetSTAT(ssh, reqId, pkt, sz);
        case WOLFSSH_FTP_FSETSTAT:
            return wolfSSH_SFTP_RecvFSetSTAT(ssh, reqId, pkt, sz);
    #ifndef NO_WOLFSSH_DIR
        case WOLFSSH_FTP_OPENDIR:
            return wolfSSH_SFTP_RecvOpenDir(ssh, reqId, pkt, sz);
        case WOLFSSH_FTP_READDIR:
            return wolfSSH_SFTP_RecvReadDir(ssh, reqId, pkt, sz);
    #endif
        default:
            return WS_BAD_ARGUMENT;
    }
}

/* Build a path string, then an OPEN pflags word if withOpenFlags, then an
 * attribute flags word if withAttrs. Returns the packet size. */
static word32 SftpBuildPathPkt(byte* pkt, const char* path, word32 pathSz,
        int withOpenFlags, int withAttrs, word32 attrFlags)
{
    word32 idx = 0;

    SftpPutU32(pathSz, pkt + idx); idx += UINT32_SZ;
    WMEMCPY(pkt + idx, path, pathSz); idx += pathSz;
    if (withOpenFlags) {
        SftpPutU32(WOLFSSH_FXF_WRITE | WOLFSSH_FXF_CREAT, pkt + idx);
        idx += UINT32_SZ;
    }
    if (withAttrs) {
        SftpPutU32(attrFlags, pkt + idx); idx += UINT32_SZ;
    }
    return idx;
}

/* Every request gets exactly one response. A handler refusing a request it
 * cannot resolve, a handle it does not own or attributes with unknown flag
 * bits must still queue a status for that request id, or the client waits
 * forever. A request too short to parse gets BAD_MESSAGE. An oversized READ
 * is clamped to a short read. */
static void TestSftpFailedRequestsAnswered(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    int rid = 900;
    word32 idx;
    WSTAT_T st;
    byte handle[WOLFSSH_HANDLE_ID_SZ];
    byte unknown[WOLFSSH_HANDLE_ID_SZ];
    byte pkt[WOLFSSH_MAX_FILENAME + 3 * UINT32_SZ];
    char longPath[WOLFSSH_MAX_FILENAME]; /* one byte over the path limit */
    char cwd[WOLFSSH_MAX_FILENAME];
    char file[64];
    char badFile[64];
    char badDir[64];
    const byte pathTypes[] = {
        WOLFSSH_FTP_OPEN, WOLFSSH_FTP_MKDIR, WOLFSSH_FTP_RMDIR,
        WOLFSSH_FTP_REMOVE, WOLFSSH_FTP_REALPATH,
    #ifndef NO_WOLFSSH_DIR
        WOLFSSH_FTP_OPENDIR,
    #endif
    };
    const byte allTypes[] = {
        WOLFSSH_FTP_OPEN, WOLFSSH_FTP_MKDIR, WOLFSSH_FTP_RMDIR,
        WOLFSSH_FTP_REMOVE, WOLFSSH_FTP_RENAME, WOLFSSH_FTP_REALPATH,
        WOLFSSH_FTP_STAT, WOLFSSH_FTP_LSTAT, WOLFSSH_FTP_FSTAT,
        WOLFSSH_FTP_SETSTAT, WOLFSSH_FTP_FSETSTAT, WOLFSSH_FTP_READ,
        WOLFSSH_FTP_WRITE, WOLFSSH_FTP_CLOSE,
    #ifndef NO_WOLFSSH_DIR
        WOLFSSH_FTP_OPENDIR, WOLFSSH_FTP_READDIR,
    #endif
    };
    const byte handleTypes[] = {
        WOLFSSH_FTP_FSTAT,
    #ifndef NO_WOLFSSH_DIR
        WOLFSSH_FTP_READDIR,
    #endif
    };
    /* a v3 bit outside SIZE, UIDGID, PERM, ACMODTIME and EXTENDED */
    const word32 badFlags = WOLFSSH_FILEATRB_PERM | 0x00000010;
    word32 i;

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    AssertNotNull(ctx);
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AssertIntEQ(wolfSSH_SFTP_TestRecvStateInit(ssh), WS_SUCCESS);

    WMEMSET(cwd, 0, sizeof(cwd));
    AssertNotNull(WGETCWD(ssh->fs, cwd, sizeof(cwd) - 1));
    AssertIntEQ(wolfSSH_SFTP_SetDefaultPath(ssh, cwd), WS_SUCCESS);

    WSNPRINTF(file, sizeof(file), "wolfssh_reply_%lu.tmp", SFTP_TEST_PID());
    WSNPRINTF(badFile, sizeof(badFile), "wolfssh_reply_bad_%lu.tmp",
            SFTP_TEST_PID());
    WSNPRINTF(badDir, sizeof(badDir), "wolfssh_reply_bad_%lu.dir",
            SFTP_TEST_PID());
    (void)WREMOVE(ssh->fs, file);
    (void)WREMOVE(ssh->fs, badFile);
    (void)WRMDIR(ssh->fs, badDir);

    /* positive control: the REALPATH hook answers "." with a NAME */
    idx = SftpBuildPathPkt(pkt, ".", 1, 0, 0, 0);
    AssertIntEQ(SftpRawRequest(ssh, WOLFSSH_FTP_REALPATH, ++rid, pkt, idx),
            WS_SUCCESS);
    {
        const byte* reply;
        word32 replySz;

        reply = wolfSSH_SFTP_TestRecvReply(ssh, &replySz);
        AssertNotNull(reply);
        AssertTrue(replySz >= WOLFSSH_SFTP_HEADER);
        AssertIntEQ(reply[LENGTH_SZ], WOLFSSH_FTP_NAME);
        AssertIntEQ((int)SftpGetU32(reply + LENGTH_SZ + MSG_ID_SZ), rid);
    }

    /* a path too long to resolve (F-17050) */
    WMEMSET(longPath, 'a', sizeof(longPath));
    for (i = 0; i < (word32)sizeof(pathTypes); i++) {
        idx = SftpBuildPathPkt(pkt, longPath, (word32)sizeof(longPath),
                pathTypes[i] == WOLFSSH_FTP_OPEN,
                pathTypes[i] == WOLFSSH_FTP_OPEN
                    || pathTypes[i] == WOLFSSH_FTP_MKDIR, 0);
        AssertTrue(SftpRawRequest(ssh, pathTypes[i], ++rid, pkt, idx)
                != WS_SUCCESS);
        AssertSftpStatusReply(ssh, rid, WOLFSSH_FTP_FAILURE);
    }

    /* a wrong-size or unknown handle (F-17051) */
    SftpPutU32(0xFFFFFFFF, unknown);
    SftpPutU32(0xFFFFFFFF, unknown + UINT32_SZ);
    for (i = 0; i < (word32)sizeof(handleTypes); i++) {
        idx = 0;
        SftpPutU32(WOLFSSH_HANDLE_ID_SZ - 1, pkt + idx); idx += UINT32_SZ;
        WMEMCPY(pkt + idx, unknown, WOLFSSH_HANDLE_ID_SZ - 1);
        idx += WOLFSSH_HANDLE_ID_SZ - 1;
        AssertTrue(SftpRawRequest(ssh, handleTypes[i], ++rid, pkt, idx)
                != WS_SUCCESS);
        AssertSftpStatusReply(ssh, rid, WOLFSSH_FTP_FAILURE);

        idx = 0;
        SftpPutU32(WOLFSSH_HANDLE_ID_SZ, pkt + idx); idx += UINT32_SZ;
        WMEMCPY(pkt + idx, unknown, WOLFSSH_HANDLE_ID_SZ);
        idx += WOLFSSH_HANDLE_ID_SZ;
        AssertTrue(SftpRawRequest(ssh, handleTypes[i], ++rid, pkt, idx)
                != WS_SUCCESS);
        AssertSftpStatusReply(ssh, rid, WOLFSSH_FTP_FAILURE);
    }

    /* a READ longer than WOLFSSH_MAX_SFTP_RW on an open handle is clamped
     * to a short read of WOLFSSH_MAX_SFTP_RW bytes (F-17076) */
    {
        WFILE* fp = NULL;
        byte fill[256];
        word32 left = WOLFSSH_MAX_SFTP_RW + 16;

        WMEMSET(fill, 'r', sizeof(fill));
        AssertIntEQ(WFOPEN(NULL, &fp, file, "wb"), 0);
        AssertNotNull(fp);
        while (left > 0) {
            word32 n = left < sizeof(fill) ? left : (word32)sizeof(fill);
            AssertIntEQ((int)WFWRITE(NULL, fill, 1, n, fp), (int)n);
            left -= n;
        }
        WFCLOSE(NULL, fp);
    }
    AssertIntEQ(SftpOpenPath(ssh, ++rid, file,
            WOLFSSH_FXF_READ | WOLFSSH_FXF_WRITE | WOLFSSH_FXF_CREAT,
            handle), WS_SUCCESS);
    idx = 0;
    SftpPutU32(WOLFSSH_HANDLE_ID_SZ, pkt + idx); idx += UINT32_SZ;
    WMEMCPY(pkt + idx, handle, WOLFSSH_HANDLE_ID_SZ);
    idx += WOLFSSH_HANDLE_ID_SZ;
    SftpPutU32(0, pkt + idx); idx += UINT32_SZ;
    SftpPutU32(0, pkt + idx); idx += UINT32_SZ;
    SftpPutU32(WOLFSSH_MAX_SFTP_RW + 1, pkt + idx); idx += UINT32_SZ;
    ssh->reqId = ++rid; /* DATA takes its id from here, as dispatch sets */
    AssertIntEQ(SftpRawRequest(ssh, WOLFSSH_FTP_READ, rid, pkt, idx),
            WOLFSSH_MAX_SFTP_RW);
    {
        const byte* reply;
        word32 replySz;

        reply = wolfSSH_SFTP_TestRecvReply(ssh, &replySz);
        AssertNotNull(reply);
        AssertIntEQ((int)replySz,
                WOLFSSH_SFTP_HEADER + UINT32_SZ + WOLFSSH_MAX_SFTP_RW);
        AssertIntEQ(reply[LENGTH_SZ], WOLFSSH_FTP_DATA);
        AssertIntEQ((int)SftpGetU32(reply + LENGTH_SZ + MSG_ID_SZ), rid);
        AssertIntEQ((int)SftpGetU32(reply + WOLFSSH_SFTP_HEADER),
                WOLFSSH_MAX_SFTP_RW);
    }

    /* a request too short to parse is a bad message: first a string field
     * whose length runs past the end of the packet */
    for (i = 0; i < (word32)sizeof(allTypes); i++) {
        idx = 0;
        SftpPutU32(10, pkt + idx); idx += UINT32_SZ;
        pkt[idx++] = 'a';
        pkt[idx++] = 'b';
        AssertTrue(SftpRawRequest(ssh, allTypes[i], ++rid, pkt, idx)
                != WS_SUCCESS);
        AssertSftpStatusReply(ssh, rid, WOLFSSH_FTP_BADMSG);
    }

    /* then a packet that ends after a valid leading field */
    idx = SftpBuildPathPkt(pkt, file, (word32)WSTRLEN(file), 0, 0, 0);
    AssertTrue(SftpRawRequest(ssh, WOLFSSH_FTP_OPEN, ++rid, pkt, idx)
            != WS_SUCCESS);
    AssertSftpStatusReply(ssh, rid, WOLFSSH_FTP_BADMSG);
    AssertTrue(SftpRawRequest(ssh, WOLFSSH_FTP_RENAME, ++rid, pkt, idx)
            != WS_SUCCESS);
    AssertSftpStatusReply(ssh, rid, WOLFSSH_FTP_BADMSG);

    idx = 0;
    SftpPutU32(WOLFSSH_HANDLE_ID_SZ, pkt + idx); idx += UINT32_SZ;
    WMEMCPY(pkt + idx, handle, WOLFSSH_HANDLE_ID_SZ);
    idx += WOLFSSH_HANDLE_ID_SZ;
    SftpPutU32(0, pkt + idx); idx += UINT32_SZ;
    AssertTrue(SftpRawRequest(ssh, WOLFSSH_FTP_READ, ++rid, pkt, idx)
            != WS_SUCCESS);
    AssertSftpStatusReply(ssh, rid, WOLFSSH_FTP_BADMSG);
    AssertTrue(SftpRawRequest(ssh, WOLFSSH_FTP_WRITE, ++rid, pkt, idx)
            != WS_SUCCESS);
    AssertSftpStatusReply(ssh, rid, WOLFSSH_FTP_BADMSG);
    SftpPutU32(0, pkt + idx); idx += UINT32_SZ;
    SftpPutU32(10, pkt + idx); idx += UINT32_SZ;
    AssertTrue(SftpRawRequest(ssh, WOLFSSH_FTP_WRITE, ++rid, pkt, idx)
            != WS_SUCCESS);
    AssertSftpStatusReply(ssh, rid, WOLFSSH_FTP_BADMSG);

    /* unknown attribute flag bits are a bad message (F-17077) */
    idx = 0;
    SftpPutU32(WOLFSSH_HANDLE_ID_SZ, pkt + idx); idx += UINT32_SZ;
    WMEMCPY(pkt + idx, handle, WOLFSSH_HANDLE_ID_SZ);
    idx += WOLFSSH_HANDLE_ID_SZ;
    SftpPutU32(badFlags, pkt + idx); idx += UINT32_SZ;
    SftpPutU32(0600, pkt + idx); idx += UINT32_SZ;
    AssertTrue(SftpRawRequest(ssh, WOLFSSH_FTP_FSETSTAT, ++rid, pkt, idx)
            != WS_SUCCESS);
    AssertSftpStatusReply(ssh, rid, WOLFSSH_FTP_BADMSG);
    AssertIntEQ(SftpCloseHandle(ssh, ++rid, handle), WS_SUCCESS);

    idx = SftpBuildPathPkt(pkt, file, (word32)WSTRLEN(file), 0, 1, badFlags);
    SftpPutU32(0600, pkt + idx); idx += UINT32_SZ;
    AssertTrue(SftpRawRequest(ssh, WOLFSSH_FTP_SETSTAT, ++rid, pkt, idx)
            != WS_SUCCESS);
    AssertSftpStatusReply(ssh, rid, WOLFSSH_FTP_BADMSG);

    idx = SftpBuildPathPkt(pkt, badFile, (word32)WSTRLEN(badFile), 1, 1,
            badFlags);
    SftpPutU32(0600, pkt + idx); idx += UINT32_SZ;
    AssertTrue(SftpRawRequest(ssh, WOLFSSH_FTP_OPEN, ++rid, pkt, idx)
            != WS_SUCCESS);
    AssertSftpStatusReply(ssh, rid, WOLFSSH_FTP_BADMSG);
    AssertTrue(WSTAT(ssh->fs, badFile, &st) != 0);

    idx = SftpBuildPathPkt(pkt, badDir, (word32)WSTRLEN(badDir), 0, 1,
            badFlags);
    SftpPutU32(0700, pkt + idx); idx += UINT32_SZ;
    AssertTrue(SftpRawRequest(ssh, WOLFSSH_FTP_MKDIR, ++rid, pkt, idx)
            != WS_SUCCESS);
    AssertSftpStatusReply(ssh, rid, WOLFSSH_FTP_BADMSG);
    AssertTrue(WSTAT(ssh->fs, badDir, &st) != 0);

    (void)WREMOVE(ssh->fs, file);
    (void)WREMOVE(ssh->fs, badFile);
    (void)WRMDIR(ssh->fs, badDir);
    wolfSSH_SFTP_TestRecvStateFree(ssh);
    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}

/* An empty path arrives from GetStringRef() as a NULL pointer. The handlers
 * must not pass it to memcpy() (UB even for a length of 0), and still resolve
 * it to the start path. RMDIR refuses it with NO_SUCH_FILE, as OpenSSH does,
 * rather than removing the start directory. Issue 1400. */
static void TestSftpEmptyPath(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    int rid = 950;
    word32 idx;
    byte pkt[3 * UINT32_SZ];
    /* short enough that the fixture suffix below still fits a full path */
    char cwd[WOLFSSH_MAX_FILENAME - 64];
    char start[WOLFSSH_MAX_FILENAME];
    WSTAT_T st;

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    AssertNotNull(ctx);
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AssertIntEQ(wolfSSH_SFTP_TestRecvStateInit(ssh), WS_SUCCESS);

    WMEMSET(cwd, 0, sizeof(cwd));
    if (WGETCWD(ssh->fs, cwd, sizeof(cwd) - 1) == NULL) {
        wolfSSH_SFTP_TestRecvStateFree(ssh);
        wolfSSH_free(ssh);
        wolfSSH_CTX_free(ctx);
        return;
    }
    AssertIntEQ(wolfSSH_SFTP_SetDefaultPath(ssh, cwd), WS_SUCCESS);

    /* REALPATH copies the path itself, and names the start path */
    idx = SftpBuildPathPkt(pkt, "", 0, 0, 0, 0);
    AssertIntEQ(SftpRawRequest(ssh, WOLFSSH_FTP_REALPATH, ++rid, pkt, idx),
            WS_SUCCESS);
    {
        const byte* reply;
        word32 replySz;
        word32 nameSz;
        word32 nameIdx = WOLFSSH_SFTP_HEADER + UINT32_SZ;

        reply = wolfSSH_SFTP_TestRecvReply(ssh, &replySz);
        AssertNotNull(reply);
        AssertTrue(replySz >= nameIdx + UINT32_SZ);
        AssertIntEQ(reply[LENGTH_SZ], WOLFSSH_FTP_NAME);
        AssertIntEQ((int)SftpGetU32(reply + LENGTH_SZ + MSG_ID_SZ), rid);
        AssertIntEQ((int)SftpGetU32(reply + WOLFSSH_SFTP_HEADER), 1);
        nameSz = SftpGetU32(reply + nameIdx);
        AssertTrue(replySz >= nameIdx + UINT32_SZ + nameSz);
        AssertIntEQ((int)nameSz, (int)WSTRLEN(cwd));
        AssertIntEQ(WMEMCMP(reply + nameIdx + UINT32_SZ, cwd, nameSz), 0);
    }

    /* STAT and LSTAT go through GetAndCleanPath() */
    AssertIntEQ(SftpRawRequest(ssh, WOLFSSH_FTP_STAT, ++rid, pkt, idx),
            WS_SUCCESS);
    AssertSftpAttrsReply(ssh, rid);
    AssertIntEQ(SftpRawRequest(ssh, WOLFSSH_FTP_LSTAT, ++rid, pkt, idx),
            WS_SUCCESS);
    AssertSftpAttrsReply(ssh, rid);

    /* an empty start directory survives RMDIR "", and RMDIR of a lone NUL */
    WSNPRINTF(start, sizeof(start), "%s/wolfssh_empty_%lu.dir", cwd,
            SFTP_TEST_PID());
    (void)WRMDIR(ssh->fs, start);
    AssertIntEQ(WMKDIR(ssh->fs, start, 0755), 0);
    AssertIntEQ(wolfSSH_SFTP_SetDefaultPath(ssh, start), WS_SUCCESS);
    AssertIntEQ(SftpRawRequest(ssh, WOLFSSH_FTP_RMDIR, ++rid, pkt, idx),
            WS_BAD_FILE_E);
    AssertSftpStatusReply(ssh, rid, WOLFSSH_FTP_NOFILE);
    AssertIntEQ(WSTAT(ssh->fs, start, &st), 0);
    idx = SftpBuildPathPkt(pkt, "", 1, 0, 0, 0);
    AssertIntEQ(SftpRawRequest(ssh, WOLFSSH_FTP_RMDIR, ++rid, pkt, idx),
            WS_BAD_FILE_E);
    AssertSftpStatusReply(ssh, rid, WOLFSSH_FTP_NOFILE);
    AssertIntEQ(WSTAT(ssh->fs, start, &st), 0);
    (void)WRMDIR(ssh->fs, start);

    wolfSSH_SFTP_TestRecvStateFree(ssh);
    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}

/* A REALPATH reply larger than the peer's window leaves nothing queued, so
 * wolfSSH_SFTP_read() reports WS_WINDOW_FULL, not WS_WANT_WRITE. A
 * WINDOW_ADJUST from the peer then lets the next call finish the reply.
 * Issue 1401. */
static void TestSftpServerReplyWindowFull(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    WOLFSSH_CHANNEL* channel;
    MemIo io;
    byte out[2048];
    byte in[64];
    byte req[14];
    byte adjust[8];
    word32 inSz;
    char cwd[WOLFSSH_MAX_FILENAME];

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    AssertNotNull(ctx);
    wolfSSH_SetIORecv(ctx, MemRecv);
    wolfSSH_SetIOSend(ctx, MemSend);
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    MemIoInit(&io, in, 0, out, sizeof(out));
    wolfSSH_SetIOReadCtx(ssh, &io);
    wolfSSH_SetIOWriteCtx(ssh, &io);
    AssertIntEQ(wolfSSH_SetHighwater(ssh, 0), WS_SUCCESS);
    ssh->acceptState = ACCEPT_SERVER_USERAUTH_SENT;

    WMEMSET(cwd, 0, sizeof(cwd));
    AssertNotNull(WGETCWD(ssh->fs, cwd, sizeof(cwd) - 1));
    AssertIntEQ(wolfSSH_SFTP_SetDefaultPath(ssh, cwd), WS_SUCCESS);

    channel = ChannelNew(ssh, ID_CHANTYPE_SESSION, 1024, 1024);
    AssertNotNull(channel);
    AssertIntEQ(ChannelAppend(ssh, channel), WS_SUCCESS);
    channel->peerWindowSz = 20;
    channel->peerMaxPacketSz = 1024;

    /* REALPATH ".", request id 1 */
    SftpPutU32(10, req);
    req[LENGTH_SZ] = WOLFSSH_FTP_REALPATH;
    SftpPutU32(1, req + LENGTH_SZ + MSG_ID_SZ);
    SftpPutU32(1, req + WOLFSSH_SFTP_HEADER);
    req[WOLFSSH_SFTP_HEADER + UINT32_SZ] = '.';
    AssertIntEQ(wolfSSH_TestChannelPutData(channel, req, sizeof(req)),
            WS_SUCCESS);

    AssertIntEQ(wolfSSH_SFTP_read(ssh), WS_FATAL_ERROR);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_WINDOW_FULL);
    AssertIntEQ(wolfSSH_OutputPending(ssh), 0);
    AssertIntEQ(channel->peerWindowSz, 0);

    SftpPutU32(channel->channel, adjust);
    SftpPutU32(4096, adjust + UINT32_SZ);
    inSz = WrapPacket(MSGID_CHANNEL_WINDOW_ADJUST, adjust, sizeof(adjust),
            in, sizeof(in));
    MemIoInit(&io, in, inSz, out, sizeof(out));

    AssertIntEQ(wolfSSH_SFTP_read(ssh), WS_SUCCESS);
    AssertIntEQ(wolfSSH_OutputPending(ssh), 0);
    AssertIntEQ(io.inOff, inSz);
    AssertTrue(io.outSz > 0);

    wolfSSH_SFTP_TestRecvStateFree(ssh);
    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}

/* A rekey that starts partway through a multi-packet REALPATH reply stops the
 * reply with nothing queued, so wolfSSH_SFTP_read() returns WS_REKEYING and
 * frames no more CHANNEL_DATA. Issue 1401. */
static void TestSftpServerReplyRekey(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    WOLFSSH_CHANNEL* channel;
    MemIo io;
    byte out[2048];
    byte req[14];
    char cwd[WOLFSSH_MAX_FILENAME];
    word32 idx = 0;
    int dataPkts = 0;

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    AssertNotNull(ctx);
    wolfSSH_SetIORecv(ctx, MemRecv);
    wolfSSH_SetIOSend(ctx, MemSend);
    wolfSSH_SetHighwaterCb(ctx, 1, SftpRekeyHighwaterCb);
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    MemIoInit(&io, NULL, 0, out, sizeof(out));
    wolfSSH_SetIOReadCtx(ssh, &io);
    wolfSSH_SetIOWriteCtx(ssh, &io);
    ssh->acceptState = ACCEPT_SERVER_USERAUTH_SENT;

    WMEMSET(cwd, 0, sizeof(cwd));
    AssertNotNull(WGETCWD(ssh->fs, cwd, sizeof(cwd) - 1));
    AssertIntEQ(wolfSSH_SFTP_SetDefaultPath(ssh, cwd), WS_SUCCESS);

    channel = ChannelNew(ssh, ID_CHANTYPE_SESSION, 1024, 1024);
    AssertNotNull(channel);
    AssertIntEQ(ChannelAppend(ssh, channel), WS_SUCCESS);
    channel->peerWindowSz = 1024;
    channel->peerMaxPacketSz = 16;

    /* REALPATH ".", request id 1 */
    SftpPutU32(10, req);
    req[LENGTH_SZ] = WOLFSSH_FTP_REALPATH;
    SftpPutU32(1, req + LENGTH_SZ + MSG_ID_SZ);
    SftpPutU32(1, req + WOLFSSH_SFTP_HEADER);
    req[WOLFSSH_SFTP_HEADER + UINT32_SZ] = '.';
    AssertIntEQ(wolfSSH_TestChannelPutData(channel, req, sizeof(req)),
            WS_SUCCESS);

    AssertIntEQ(wolfSSH_SFTP_read(ssh), WS_REKEYING);
    AssertIntEQ(wolfSSH_get_error(ssh), WS_REKEYING);
    AssertIntEQ(wolfSSH_OutputPending(ssh), 0);

    /* the transport is plaintext: count the CHANNEL_DATA packets sent */
    while (idx + UINT32_SZ + PAD_LENGTH_SZ + MSG_ID_SZ <= io.outSz) {
        if (out[idx + UINT32_SZ + PAD_LENGTH_SZ] == MSGID_CHANNEL_DATA)
            dataPkts++;
        idx += UINT32_SZ + SftpGetU32(out + idx);
    }
    AssertIntEQ(idx, io.outSz);
    AssertIntEQ(dataPkts, 1);

    wolfSSH_SFTP_TestRecvStateFree(ssh);
    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}

#endif /* !NO_WOLFSSH_SERVER && !USE_WINDOWS_API && !NO_FILESYSTEM */

#if !defined(NO_WOLFSSH_SERVER) && defined(USE_WINDOWS_API) && \
        !defined(NO_FILESYSTEM)
/* Walks the RecvOpen CREAT/EXCL/TRUNC flag matrix on Windows, checking both
 * the open result and the resulting file state for each case. */
static void TestSftpWindowsOpenFlagMatrix(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    int rid = 500;
    int reqId;
    WSTAT_T st;
    byte handle[WOLFSSH_HANDLE_ID_SZ];
    char cwd[WOLFSSH_MAX_FILENAME];
    char path[64];
    const char content[] = "0123456789";
    const char content2[] = "abcde";
    const word32 contentSz = (word32)(sizeof(content) - 1);
    const word32 content2Sz = (word32)(sizeof(content2) - 1);

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    AssertNotNull(ctx);
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AssertIntEQ(wolfSSH_SFTP_TestRecvStateInit(ssh), WS_SUCCESS);

    /* unique per-process fixture name so parallel runs don't collide */
    WSNPRINTF(path, sizeof(path), "wolfssh_winflags_%lu.tmp",
            SFTP_TEST_PID());

    WMEMSET(cwd, 0, sizeof(cwd));
    AssertNotNull(WGETCWD(ssh->fs, cwd, sizeof(cwd) - 1));
    AssertIntEQ(wolfSSH_SFTP_SetDefaultPath(ssh, cwd), WS_SUCCESS);

    (void)WREMOVE(ssh->fs, path);

    /* WRITE only, no CREAT: must fail against a missing file, untouched. */
    reqId = rid++;
    AssertTrue(SftpOpenPath(ssh, reqId, path, WOLFSSH_FXF_WRITE, handle)
            != WS_SUCCESS);
    AssertSftpStatusReply(ssh, reqId, WOLFSSH_FTP_FAILURE);
    AssertTrue(WSTAT(ssh->fs, path, &st) != 0);

    /* WRITE|CREAT, no TRUNC: must create the missing file (OPEN_ALWAYS).
     * Seed content through the handle just opened. */
    AssertIntEQ(SftpOpenPath(ssh, rid++, path,
            WOLFSSH_FXF_WRITE | WOLFSSH_FXF_CREAT, handle), WS_SUCCESS);
    AssertIntEQ(SftpWriteHandle(ssh, rid++, handle, 0, 0, content,
            contentSz), WS_SUCCESS);
    AssertIntEQ(SftpCloseHandle(ssh, rid++, handle), WS_SUCCESS);
    AssertIntEQ(WSTAT(ssh->fs, path, &st), 0);
    AssertIntEQ((int)st.st_size, (int)contentSz);

    /* WRITE|CREAT, no TRUNC, on the existing file: must not truncate it. */
    AssertIntEQ(SftpOpenPath(ssh, rid++, path,
            WOLFSSH_FXF_WRITE | WOLFSSH_FXF_CREAT, handle), WS_SUCCESS);
    AssertIntEQ(WSTAT(ssh->fs, path, &st), 0);
    AssertIntEQ((int)st.st_size, (int)contentSz);
    AssertIntEQ(SftpCloseHandle(ssh, rid++, handle), WS_SUCCESS);

    /* WRITE|CREAT|TRUNC: must truncate the existing file immediately. */
    AssertIntEQ(SftpOpenPath(ssh, rid++, path,
            WOLFSSH_FXF_WRITE | WOLFSSH_FXF_CREAT | WOLFSSH_FXF_TRUNC,
            handle), WS_SUCCESS);
    AssertIntEQ(WSTAT(ssh->fs, path, &st), 0);
    AssertIntEQ((int)st.st_size, 0);
    AssertIntEQ(SftpCloseHandle(ssh, rid++, handle), WS_SUCCESS);

    /* WRITE|CREAT|EXCL against the existing file: must fail. */
    reqId = rid++;
    AssertTrue(SftpOpenPath(ssh, reqId, path,
            WOLFSSH_FXF_WRITE | WOLFSSH_FXF_CREAT | WOLFSSH_FXF_EXCL,
            handle) != WS_SUCCESS);
    AssertSftpStatusReply(ssh, reqId, WOLFSSH_FTP_FAILURE);

    (void)WREMOVE(ssh->fs, path);

    /* WRITE|CREAT|EXCL against a missing path: must succeed. */
    AssertIntEQ(SftpOpenPath(ssh, rid++, path,
            WOLFSSH_FXF_WRITE | WOLFSSH_FXF_CREAT | WOLFSSH_FXF_EXCL,
            handle), WS_SUCCESS);
    AssertIntEQ(SftpCloseHandle(ssh, rid++, handle), WS_SUCCESS);

    (void)WREMOVE(ssh->fs, path);

    /* READ|WRITE|CREAT, no TRUNC, against a missing path: must create it. */
    AssertIntEQ(SftpOpenPath(ssh, rid++, path,
            WOLFSSH_FXF_READ | WOLFSSH_FXF_WRITE | WOLFSSH_FXF_CREAT,
            handle), WS_SUCCESS);
    AssertIntEQ(WSTAT(ssh->fs, path, &st), 0);
    AssertIntEQ(SftpCloseHandle(ssh, rid++, handle), WS_SUCCESS);

    (void)WREMOVE(ssh->fs, path);

    /* WRITE|TRUNC, no CREAT, against a missing path: must fail
     * (TRUNCATE_EXISTING requires the file to already exist). */
    reqId = rid++;
    AssertTrue(SftpOpenPath(ssh, reqId, path,
            WOLFSSH_FXF_WRITE | WOLFSSH_FXF_TRUNC, handle) != WS_SUCCESS);
    AssertSftpStatusReply(ssh, reqId, WOLFSSH_FTP_FAILURE);

    /* seed an existing file with content, then WRITE|TRUNC, no CREAT: must
     * truncate it immediately (TRUNCATE_EXISTING). */
    AssertIntEQ(SftpOpenPath(ssh, rid++, path,
            WOLFSSH_FXF_WRITE | WOLFSSH_FXF_CREAT, handle), WS_SUCCESS);
    AssertIntEQ(SftpWriteHandle(ssh, rid++, handle, 0, 0, content,
            contentSz), WS_SUCCESS);
    AssertIntEQ(SftpCloseHandle(ssh, rid++, handle), WS_SUCCESS);
    AssertIntEQ(WSTAT(ssh->fs, path, &st), 0);
    AssertIntEQ((int)st.st_size, (int)contentSz);

    AssertIntEQ(SftpOpenPath(ssh, rid++, path,
            WOLFSSH_FXF_WRITE | WOLFSSH_FXF_TRUNC, handle), WS_SUCCESS);
    AssertIntEQ(WSTAT(ssh->fs, path, &st), 0);
    AssertIntEQ((int)st.st_size, 0);
    AssertIntEQ(SftpCloseHandle(ssh, rid++, handle), WS_SUCCESS);

    (void)WREMOVE(ssh->fs, path);

    /* seed an existing file with content for the READ|TRUNC case below. */
    AssertIntEQ(SftpOpenPath(ssh, rid++, path,
            WOLFSSH_FXF_WRITE | WOLFSSH_FXF_CREAT, handle), WS_SUCCESS);
    AssertIntEQ(SftpWriteHandle(ssh, rid++, handle, 0, 0, content,
            contentSz), WS_SUCCESS);
    AssertIntEQ(SftpCloseHandle(ssh, rid++, handle), WS_SUCCESS);
    AssertIntEQ(WSTAT(ssh->fs, path, &st), 0);
    AssertIntEQ((int)st.st_size, (int)contentSz);

    /* READ|TRUNC, no WRITE, no CREAT: TRUNCATE_EXISTING requires
     * GENERIC_WRITE in dwDesiredAccess, so this must still open (falling
     * back to OPEN_EXISTING) rather than fail with ERROR_INVALID_PARAMETER,
     * and must leave the content untouched since it cannot actually
     * truncate. */
    AssertIntEQ(SftpOpenPath(ssh, rid++, path,
            WOLFSSH_FXF_READ | WOLFSSH_FXF_TRUNC, handle), WS_SUCCESS);
    AssertIntEQ(WSTAT(ssh->fs, path, &st), 0);
    AssertIntEQ((int)st.st_size, (int)contentSz);
    AssertIntEQ(SftpCloseHandle(ssh, rid++, handle), WS_SUCCESS);

    (void)WREMOVE(ssh->fs, path);

    /* APPEND|CREAT, no WRITE: FILE_APPEND_DATA alone is enough to create
     * the file and append to it, unlike master, which could not open this
     * combination at all. (WRITE|APPEND|CREAT is covered on every platform
     * by TestSftpAppendWritesAtEof.) */
    AssertIntEQ(SftpOpenPath(ssh, rid++, path,
            WOLFSSH_FXF_APPEND | WOLFSSH_FXF_CREAT, handle), WS_SUCCESS);
    AssertIntEQ(SftpWriteHandle(ssh, rid++, handle, 0, 0, content,
            contentSz), WS_SUCCESS);
    AssertIntEQ(SftpWriteHandle(ssh, rid++, handle, 0, 0, content2,
            content2Sz), WS_SUCCESS);
    AssertIntEQ(SftpCloseHandle(ssh, rid++, handle), WS_SUCCESS);
    AssertIntEQ(WSTAT(ssh->fs, path, &st), 0);
    AssertIntEQ((int)st.st_size, (int)(contentSz + content2Sz));

    (void)WREMOVE(ssh->fs, path);
    wolfSSH_SFTP_TestRecvStateFree(ssh);
    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}
#endif /* !NO_WOLFSSH_SERVER && USE_WINDOWS_API && !NO_FILESYSTEM */

#if defined(WOLFSSL_NUCLEUS) && !defined(NO_WOLFSSH_MKTIME)
static void TestNucleusMonthConversion(void)
{
    AssertIntEQ(wolfSSH_TestNucleusMonthFromDate((word16)(1U << 5)), 0);
    AssertIntEQ(wolfSSH_TestNucleusMonthFromDate((word16)(12U << 5)), 11);
}
#endif
#endif /* WOLFSSH_SFTP */


#ifdef WOLFSSH_KEYBOARD_INTERACTIVE
static int KbPreparePacketFailUserAuth(byte authType, WS_UserAuthData* authData,
        void* ctx)
{
    static byte* responses[1];
    static word32 responseLens[1];
    static byte response[] = "regress";

    (void)ctx;

    if (authType != WOLFSSH_USERAUTH_KEYBOARD || authData == NULL) {
        return WOLFSSH_USERAUTH_INVALID_AUTHTYPE;
    }

    if (authData->sf.keyboard.promptCount != 1 ||
            authData->sf.keyboard.prompts == NULL) {
        return WOLFSSH_USERAUTH_INVALID_PASSWORD;
    }

    responses[0] = response;
    responseLens[0] = (word32)sizeof(response) - 1;
    authData->sf.keyboard.responseCount = 1;
    authData->sf.keyboard.responseLengths = responseLens;
    authData->sf.keyboard.responses = responses;

    return WOLFSSH_USERAUTH_SUCCESS;
}

static void TestKeyboardResponsePreparePacketFailure(WOLFSSH* ssh,
        WOLFSSH_CTX* ctx)
{
    byte* prompt;
    byte** prompts;
    byte* promptEcho;
    int ret;

    AssertNotNull(ssh);
    AssertNotNull(ctx);

    ResetSession(ssh);
    wolfSSH_SetUserAuth(ctx, KbPreparePacketFailUserAuth);

    prompt = (byte*)WMALLOC(9, ctx->heap, DYNTYPE_STRING); /* "Password" */
    prompts = (byte**)WMALLOC(sizeof(byte*), ctx->heap, DYNTYPE_STRING);
    promptEcho = (byte*)WMALLOC(1, ctx->heap, DYNTYPE_STRING);
    AssertNotNull(prompt);
    AssertNotNull(prompts);
    AssertNotNull(promptEcho);

    WMEMCPY(prompt, "Password", 8);
    prompt[8] = '\0';
    prompts[0] = prompt;
    promptEcho[0] = 0;

    ssh->kbAuth.promptCount = 1;
    ssh->kbAuth.prompts = prompts;
    ssh->kbAuth.promptEcho = promptEcho;
    ssh->kbAuth.promptName = NULL;
    ssh->kbAuth.promptInstruction = NULL;
    ssh->kbAuth.promptLanguage = NULL;

    /* Force PreparePacket() to fail with WS_OVERFLOW_E. */
    ssh->outputBuffer.length = 0;
    ssh->outputBuffer.idx = 1;

    ret = SendUserAuthKeyboardResponse(ssh);
    AssertIntEQ(ret, WS_OVERFLOW_E);

    /* Ensure packet purge/reset happened cleanly. */
    AssertIntEQ(ssh->outputBuffer.idx, 0);
    AssertIntEQ(ssh->outputBuffer.length, 0);

    /* Verify SendUserAuthKeyboardResponse() cleaned up kbAuth state. */
    AssertIntEQ(ssh->kbAuth.promptCount, 0);
    AssertTrue(ssh->kbAuth.prompts == NULL);
    AssertTrue(ssh->kbAuth.promptEcho == NULL);
}

static void TestKeyboardResponseNoUserAuthCallback(WOLFSSH* ssh,
        WOLFSSH_CTX* ctx)
{
    int ret;

    AssertNotNull(ssh);
    AssertNotNull(ctx);

    ResetSession(ssh);
    wolfSSH_SetUserAuth(ctx, NULL);

    ret = SendUserAuthKeyboardResponse(ssh);
    AssertIntEQ(ret, WS_INVALID_STATE_E);

    /* No packet should have been started. */
    AssertIntEQ(ssh->outputBuffer.length, 0);
    AssertIntEQ(ssh->outputBuffer.idx, 0);
}

static void TestKeyboardResponseNullSsh(void)
{
    int ret;

    ret = SendUserAuthKeyboardResponse(NULL);
    AssertIntEQ(ret, WS_BAD_ARGUMENT);
}

static void TestKeyboardResponseNullCtx(WOLFSSH* ssh)
{
    WOLFSSH_CTX* savedCtx;
    int ret;

    AssertNotNull(ssh);

    savedCtx = ssh->ctx;
    ssh->ctx = NULL;

    ret = SendUserAuthKeyboardResponse(ssh);
    AssertIntEQ(ret, WS_BAD_ARGUMENT);

    ssh->ctx = savedCtx;
}
#endif /* WOLFSSH_KEYBOARD_INTERACTIVE */


/* KEXINIT payload builders. Used by the first_packet_follows coverage and by
 * the strict KEX marker cases below, so they are guarded by what they need
 * rather than by either caller's narrower conditions. */
#if !defined(WOLFSSH_NO_ECDH_SHA2_NISTP256) && !defined(WOLFSSH_NO_RSA)

#define REGRESS_KEXINIT_KEX_ALGO "ecdh-sha2-nistp256"
#define REGRESS_KEXINIT_KEY_ALGO "ssh-rsa"

/* AppendString for one of the library's own canned algorithm lists. Those are
 * built by concatenating "name," fragments, so they carry a trailing comma
 * that AlgoListSz() trims before the list goes on the wire. Trim it here too,
 * or the payload holds a zero-length name that no peer would send. */
static word32 AppendAlgoList(byte* buf, word32 bufSz, word32 idx,
        const char* value)
{
    word32 valueSz = (word32)WSTRLEN(value);

    if (valueSz > 0 && value[valueSz - 1] == ',') {
        valueSz--;
    }

    idx = AppendUint32(buf, bufSz, idx, valueSz);
    return AppendData(buf, bufSz, idx, (const byte*)value, valueSz);
}

/* Build a KEXINIT payload using the server ssh's own canned cipher/MAC lists
 * so negotiation succeeds whichever AES/HMAC modes are compiled in. */
static word32 BuildKexInitPayload(WOLFSSH* ssh, const char* kexList,
        const char* keyList, byte firstPacketFollows,
        byte* out, word32 outSz)
{
    word32 idx = 0;

    /* cookie */
    AssertTrue(idx + COOKIE_SZ <= outSz);
    WMEMSET(out + idx, 0, COOKIE_SZ);
    idx += COOKIE_SZ;

    idx = AppendString(out, outSz, idx, kexList);
    idx = AppendString(out, outSz, idx, keyList);
    idx = AppendAlgoList(out, outSz, idx, ssh->algoListCipher);
    idx = AppendAlgoList(out, outSz, idx, ssh->algoListCipher);
    idx = AppendAlgoList(out, outSz, idx, ssh->algoListMac);
    idx = AppendAlgoList(out, outSz, idx, ssh->algoListMac);
    idx = AppendString(out, outSz, idx, "none");
    idx = AppendString(out, outSz, idx, "none");
    idx = AppendString(out, outSz, idx, "");
    idx = AppendString(out, outSz, idx, "");

    idx = AppendByte(out, outSz, idx, firstPacketFollows);
    idx = AppendUint32(out, outSz, idx, 0); /* reserved */

    return idx;
}

#endif /* KEXINIT payload builder guard */

#if !defined(WOLFSSH_NO_ECDH_SHA2_NISTP256) \
    && !defined(WOLFSSH_NO_RSA) \
    && !defined(WOLFSSH_NO_CURVE25519_SHA256) \
    && !defined(WOLFSSH_NO_RSA_SHA2_256)

#define FPF_KEX_GOOD "ecdh-sha2-nistp256"
#define FPF_KEX_BAD  "curve25519-sha256"
#define FPF_KEY_GOOD "ssh-rsa"
#define FPF_KEY_BAD  "rsa-sha2-256"

#if !defined(WOLFSSH_NO_AES_CBC) && !defined(WOLFSSH_NO_AES_CTR) \
    && !defined(WOLFSSH_NO_HMAC_SHA1) && !defined(WOLFSSH_NO_HMAC_SHA2_256)
/* Like BuildKexInitPayload but with explicit per-direction cipher/MAC lists. */
static word32 BuildKexInitPayloadFull(const char* kexList,
        const char* keyList, const char* encC2S, const char* encS2C,
        const char* macC2S, const char* macS2C,
        byte firstPacketFollows, byte* out, word32 outSz)
{
    word32 idx = 0;

    AssertTrue(idx + COOKIE_SZ <= outSz);
    WMEMSET(out + idx, 0, COOKIE_SZ);
    idx += COOKIE_SZ;
    idx = AppendString(out, outSz, idx, kexList);
    idx = AppendString(out, outSz, idx, keyList);
    idx = AppendString(out, outSz, idx, encC2S);
    idx = AppendString(out, outSz, idx, encS2C);
    idx = AppendString(out, outSz, idx, macC2S);
    idx = AppendString(out, outSz, idx, macS2C);
    idx = AppendString(out, outSz, idx, "none");
    idx = AppendString(out, outSz, idx, "none");
    idx = AppendString(out, outSz, idx, "");
    idx = AppendString(out, outSz, idx, "");
    idx = AppendByte(out, outSz, idx, firstPacketFollows);
    idx = AppendUint32(out, outSz, idx, 0); /* reserved */

    return idx;
}
#endif /* AES_CBC + AES_CTR + HMAC guards (BuildKexInitPayloadFull) */

typedef struct {
    const char* description;
    const char* kexList;
    const char* keyList;
    byte firstPacketFollows;
    byte expectIgnore;
    byte endpointType;
    /* Our own lists, first choice first; NULL is the good id alone. */
    const char* ourKexList;
    const char* ourKeyList;
} FirstPacketFollowsCase;

static const FirstPacketFollowsCase firstPacketFollowsCases[] = {
    { "follows=0, guesses irrelevant: flag stays off",
      FPF_KEX_BAD "," FPF_KEX_GOOD, FPF_KEY_BAD "," FPF_KEY_GOOD, 0, 0,
      WOLFSSH_ENDPOINT_SERVER, NULL, NULL },
    { "follows=1, both guesses match: do not skip",
      FPF_KEX_GOOD, FPF_KEY_GOOD, 1, 0, WOLFSSH_ENDPOINT_SERVER,
      NULL, NULL },
    { "follows=1, KEX guess wrong: skip",
      FPF_KEX_BAD "," FPF_KEX_GOOD, FPF_KEY_GOOD, 1, 1,
      WOLFSSH_ENDPOINT_SERVER, NULL, NULL },
    { "follows=1, host-key guess wrong: skip", /* regression case */
      FPF_KEX_GOOD, FPF_KEY_BAD "," FPF_KEY_GOOD, 1, 1,
      WOLFSSH_ENDPOINT_SERVER, NULL, NULL },
    { "follows=1, both guesses wrong: skip",
      FPF_KEX_BAD "," FPF_KEX_GOOD, FPF_KEY_BAD "," FPF_KEY_GOOD, 1, 1,
      WOLFSSH_ENDPOINT_SERVER, NULL, NULL },
    /* RFC 4253 section 7: a guess is right only when both sides list the
     * same first choice, even if the client's first choice is negotiated. */
    { "follows=1, same first choices, longer lists: do not skip",
      FPF_KEX_GOOD "," FPF_KEX_BAD, FPF_KEY_GOOD "," FPF_KEY_BAD, 1, 0,
      WOLFSSH_ENDPOINT_SERVER,
      FPF_KEX_GOOD "," FPF_KEX_BAD, FPF_KEY_GOOD "," FPF_KEY_BAD },
    { "follows=1, KEX first choices differ, guess negotiated: skip",
      FPF_KEX_GOOD "," FPF_KEX_BAD, FPF_KEY_GOOD, 1, 1,
      WOLFSSH_ENDPOINT_SERVER, FPF_KEX_BAD "," FPF_KEX_GOOD, NULL },
    { "follows=1, host-key first choices differ, guess negotiated: skip",
      FPF_KEX_GOOD, FPF_KEY_GOOD "," FPF_KEY_BAD, 1, 1,
      WOLFSSH_ENDPOINT_SERVER, NULL, FPF_KEY_BAD "," FPF_KEY_GOOD },
    /* A server never sends a guessed packet; the client ignores the flag. */
    { "client, server follows=1, both guesses wrong: do not skip",
      FPF_KEX_BAD "," FPF_KEX_GOOD, FPF_KEY_BAD "," FPF_KEY_GOOD, 1, 0,
      WOLFSSH_ENDPOINT_CLIENT, NULL, NULL },
};

static void RunFirstPacketFollowsCase(const FirstPacketFollowsCase* tc)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    byte payload[768]; /* KEXINIT with the default cipher and MAC lists */
    word32 payloadSz;
    word32 idx = 0;

    ctx = wolfSSH_CTX_new(tc->endpointType, NULL);
    AssertNotNull(ctx);

    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);

    AssertIntEQ(wolfSSH_SetAlgoListKex(ssh, tc->ourKexList != NULL ?
            tc->ourKexList : FPF_KEX_GOOD), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListKey(ssh, tc->ourKeyList != NULL ?
            tc->ourKeyList : FPF_KEY_GOOD), WS_SUCCESS);

    payloadSz = BuildKexInitPayload(ssh, tc->kexList, tc->keyList,
            tc->firstPacketFollows, payload, sizeof(payload));

    /* DoKexInit's tail hashes and sends a response; on a stripped-down
     * WOLFSSH without a loaded host key or a primed peer proto id, that
     * tail errors. We only care about the parse path up through
     * first_packet_follows, where ignoreNextKexMsg is set. */
    (void)wolfSSH_TestDoKexInit(ssh, payload, payloadSz, &idx);

    AssertNotNull(ssh->handshake);
    /* The algorithm ids are set only after first_packet_follows is read. */
    if (ssh->handshake->peerEncryptId == ID_NONE) {
        Fail(("DoKexInit parses past first_packet_follows (%s)",
                    tc->description), ("peerEncryptId == ID_NONE"));
    }
    if (ssh->handshake->ignoreNextKexMsg != tc->expectIgnore) {
        Fail(("ignoreNextKexMsg == %u (%s)",
                    tc->expectIgnore, tc->description),
             ("%u", ssh->handshake->ignoreNextKexMsg));
    }

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}

typedef int (*FirstPacketFollowsSkipFn)(WOLFSSH* ssh, byte* buf, word32 len,
        word32* idx);

/* With ignoreNextKexMsg set, the server's Do* handler must consume the packet,
 * clear the flag, and not advance the client's state past KEXINIT_DONE. */
static void RunFirstPacketFollowsSkipCase(FirstPacketFollowsSkipFn fn,
        const char* label)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    byte payload[8];
    word32 idx = 0;
    int ret;

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    AssertNotNull(ctx);

    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AssertNotNull(ssh->handshake);

    ssh->handshake->ignoreNextKexMsg = 1;
    ssh->clientState = CLIENT_KEXINIT_DONE;

    /* Garbage payload that must never be parsed when skipped. */
    WMEMSET(payload, 0xAB, sizeof(payload));

    ret = fn(ssh, payload, sizeof(payload), &idx);
    if (ret != WS_SUCCESS) {
        Fail(("%s returns WS_SUCCESS when skipping", label), ("%d", ret));
    }
    AssertIntEQ(idx, sizeof(payload));
    AssertIntEQ(ssh->handshake->ignoreNextKexMsg, 0);
    AssertIntEQ(ssh->clientState, CLIENT_KEXINIT_DONE);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}

/* The client never discards a server KEX message as a guess; even with the
 * flag forced on, the handler must parse the packet and reject the garbage. */
static void RunFirstPacketFollowsClientNoSkipCase(FirstPacketFollowsSkipFn fn,
        const char* label)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    byte payload[8];
    word32 idx = 0;
    int ret;

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    AssertNotNull(ctx);
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AssertNotNull(ssh->handshake);

    ssh->handshake->ignoreNextKexMsg = 1;
    ssh->serverState = SERVER_KEXINIT_DONE;
    WMEMSET(payload, 0xAB, sizeof(payload));

    ret = fn(ssh, payload, sizeof(payload), &idx);
    if (ret == WS_SUCCESS)
        Fail(("%s rejects the packet on a client", label), ("%d", ret));
    AssertIntEQ(idx, 0);
    AssertIntEQ(ssh->handshake->ignoreNextKexMsg, 1);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}

/* Drives a server-side session through the message filter, so it needs the
 * server build. */
#if !defined(WOLFSSH_NO_DH_GEX_SHA256) && !defined(NO_WOLFSSH_SERVER)
/* After skipping a wrong-guess packet, the real first packet of the negotiated
 * KEX must still pass the message gate even when it sits across the GEX
 * boundary from the guess. Drives skip-then-real through IsMessageAllowed and
 * checks the skip set expectMsgId from the negotiated KEX, not the guess. */
static void RunFirstPacketFollowsCrossBoundaryCase(FirstPacketFollowsSkipFn fn,
        const char* label, byte realMsg)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    byte payload[8];
    word32 idx = 0;
    int ret;

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    AssertNotNull(ctx);
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AssertNotNull(ssh->handshake);

    ssh->clientState = CLIENT_KEXINIT_DONE;
    ssh->isKeying |= WOLFSSH_PEER_IS_KEYING;
    ssh->handshake->ignoreNextKexMsg = 1;
    ssh->handshake->expectMsgId = MSGID_NONE;
    ssh->handshake->kexId = (realMsg == MSGID_KEXDH_GEX_REQUEST) ?
            ID_DH_GEX_SHA256 : ID_DH_GROUP14_SHA256;

    WMEMSET(payload, 0xAB, sizeof(payload));

    ret = fn(ssh, payload, sizeof(payload), &idx);
    if (ret != WS_SUCCESS)
        Fail(("%s returns WS_SUCCESS when skipping", label), ("%d", ret));

    /* Gate is set by the negotiated KEX, not the discarded guess. */
    AssertIntEQ(ssh->handshake->expectMsgId, realMsg);
    /* The negotiated first-KEX packet must be accepted. */
    AssertIntEQ(wolfSSH_TestIsMessageAllowed(ssh, realMsg, 0), 1);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}
#endif /* WOLFSSH_NO_DH_GEX_SHA256 && NO_WOLFSSH_SERVER */

#ifndef NO_WOLFSSH_SERVER
/* A client that lists GEX first may guess a KEXDH_GEX_REQUEST. DoReceive must
 * discard it, with GEX compiled out too, rather than answer UNIMPLEMENTED and
 * leave the skip armed for the real KEXDH_INIT. */
static void TestFirstPacketFollowsGexRequestDispatch(void)
{
    ChannelOpenHarness harness;
    byte payload[3 * UINT32_SZ];
    byte in[64];
    word32 payloadSz = 0;
    word32 inSz;

    payloadSz = AppendUint32(payload, sizeof(payload), payloadSz, 2048);
    payloadSz = AppendUint32(payload, sizeof(payload), payloadSz, 3072);
    payloadSz = AppendUint32(payload, sizeof(payload), payloadSz, 8192);
    inSz = WrapPacket(MSGID_KEXDH_GEX_REQUEST, payload, payloadSz,
            in, sizeof(in));

    InitChannelOpenHarness(&harness, in, inSz);
    harness.ssh->acceptState = ACCEPT_SERVER_KEXINIT_SENT;
    harness.ssh->isKeying |= WOLFSSH_PEER_IS_KEYING;
    AssertNotNull(harness.ssh->handshake);
    harness.ssh->handshake->kexId = ID_DH_GROUP14_SHA256;
    harness.ssh->handshake->expectMsgId = MSGID_NONE;
    harness.ssh->handshake->ignoreNextKexMsg = 1;

    AssertIntEQ(ReplyToPacket(&harness, in, inSz), 0);
    AssertIntEQ(harness.ssh->handshake->ignoreNextKexMsg, 0);
    AssertIntEQ(harness.ssh->handshake->expectMsgId, MSGID_KEXDH_INIT);

    FreeChannelOpenHarness(&harness);
}
#endif /* !NO_WOLFSSH_SERVER */

static void TestFirstPacketFollowsSkipped(void)
{
    RunFirstPacketFollowsSkipCase(wolfSSH_TestDoKexDhInit, "DoKexDhInit");
    RunFirstPacketFollowsSkipCase(wolfSSH_TestDoKexDhGexRequest,
            "DoKexDhGexRequest");
#ifndef NO_WOLFSSH_SERVER
    TestFirstPacketFollowsGexRequestDispatch();
#endif
#ifndef WOLFSSH_NO_DH_GEX_SHA256
    /* Guess/negotiation straddling the GEX boundary, both directions. */
#ifndef NO_WOLFSSH_SERVER
    RunFirstPacketFollowsCrossBoundaryCase(wolfSSH_TestDoKexDhInit,
            "DoKexDhInit->GEX_REQUEST", MSGID_KEXDH_GEX_REQUEST);
    RunFirstPacketFollowsCrossBoundaryCase(wolfSSH_TestDoKexDhGexRequest,
            "DoKexDhGexRequest->KEXDH_INIT", MSGID_KEXDH_INIT);
#endif /* NO_WOLFSSH_SERVER */
#endif /* WOLFSSH_NO_DH_GEX_SHA256 */
    RunFirstPacketFollowsClientNoSkipCase(wolfSSH_TestDoKexDhReply,
            "DoKexDhReply");
#ifndef WOLFSSH_NO_DH_GEX_SHA256
    RunFirstPacketFollowsClientNoSkipCase(wolfSSH_TestDoKexDhGexGroup,
            "DoKexDhGexGroup");
#endif
}

static void TestFirstPacketFollows(void)
{
    size_t i;
    size_t n = sizeof(firstPacketFollowsCases)
            / sizeof(firstPacketFollowsCases[0]);

    for (i = 0; i < n; i++) {
        RunFirstPacketFollowsCase(&firstPacketFollowsCases[i]);
    }
    TestFirstPacketFollowsSkipped();
}

/* RFC 4253 7.1: the trailing uint32 in KEXINIT is reserved and must be zero.
 * DoKexInit used to advance begin by that value (treating it as a length);
 * the current code rejects any non-zero value with WS_PARSE_E. Lock the
 * strict-rejection branch in so a regression that re-relaxes the check or
 * reverts to skipping skipSz bytes would fail this test. */
static void TestKexInitReservedNonZeroRejected(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    byte payload[768]; /* KEXINIT with the default cipher and MAC lists */
    word32 payloadSz;
    word32 idx = 0;

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    AssertNotNull(ctx);

    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AssertIntEQ(wolfSSH_SetAlgoListKex(ssh, FPF_KEX_GOOD), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListKey(ssh, FPF_KEY_GOOD), WS_SUCCESS);

    payloadSz = BuildKexInitPayload(ssh, FPF_KEX_GOOD, FPF_KEY_GOOD,
            0, payload, (word32)sizeof(payload));

    /* BuildKexInitPayload puts the reserved uint32 in the final 4 bytes.
     * Overwrite them with a non-zero value to exercise the strict branch. */
    AssertTrue(payloadSz >= UINT32_SZ);
    (void)AppendUint32(payload, (word32)sizeof(payload),
            payloadSz - UINT32_SZ, 0xDEADBEEFu);

    AssertIntEQ(wolfSSH_TestDoKexInit(ssh, payload, payloadSz, &idx),
            WS_PARSE_E);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}

#ifndef NO_WOLFSSH_SERVER
/* What becomes of the server's reply to the peer's KEXINIT. */
enum {
    KEXINIT_REPLY_SENT,     /* goes out */
    KEXINIT_REPLY_BLOCKED,  /* send would block */
    KEXINIT_REPLY_FAILED,   /* send fails outright */
    KEXINIT_REPLY_NONE      /* not owed: the server sent its own first */
};

/* Run the peer's KEXINIT through DoKexInit() on a server, with ssh->error
 * holding staleError and the reply handled as reply says. */
static int RunKexInitWithError(int staleError, int reply)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    MemIo io;
    byte keyBuf[2048];
    byte payload[768]; /* KEXINIT with the default cipher and MAC lists */
    byte out[2048];
    word32 keySz;
    word32 payloadSz;
    word32 idx = 0;
    int ret;

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    AssertNotNull(ctx);
    wolfSSH_SetIORecv(ctx, MemRecv);
    wolfSSH_SetIOSend(ctx, MemSend);
    keySz = LoadFileBuffer(REGRESS_SERVER_KEY_PATH, keyBuf, sizeof(keyBuf));
    AssertTrue(keySz > 0);
    AssertIntEQ(wolfSSH_CTX_UsePrivateKey_buffer(ctx, keyBuf, keySz,
            WOLFSSH_FORMAT_ASN1), WS_SUCCESS);

    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    MemIoInit(&io, NULL, 0, out, sizeof(out));
    wolfSSH_SetIOReadCtx(ssh, &io);
    wolfSSH_SetIOWriteCtx(ssh, &io);
    AssertIntEQ(wolfSSH_SetHighwater(ssh, 0), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListKex(ssh, FPF_KEX_GOOD), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListKey(ssh, FPF_KEY_GOOD), WS_SUCCESS);

    if (reply == KEXINIT_REPLY_NONE) {
        AssertIntEQ(SendKexInit(ssh), WS_SUCCESS);
        io.outSz = 0;
    }
    else if (reply == KEXINIT_REPLY_BLOCKED) {
        io.blockNext = 1;
    }
    else if (reply == KEXINIT_REPLY_FAILED) {
        io.outCap = 0;
    }

    payloadSz = BuildKexInitPayload(ssh, FPF_KEX_GOOD, FPF_KEY_GOOD,
            0, payload, (word32)sizeof(payload));

    ssh->error = staleError;
    ret = wolfSSH_TestDoKexInit(ssh, payload, payloadSz, &idx);

    if (reply == KEXINIT_REPLY_SENT) {
        AssertIntEQ(ParseMsgId(io.out, io.outSz), MSGID_KEXINIT);
    }
    else {
        AssertIntEQ(io.outSz, 0);
    }

    /* Short of a failed send, the KEXINIT is consumed and the handshake
     * moves on, a blocked reply included. */
    if (reply != KEXINIT_REPLY_FAILED) {
        AssertIntEQ(idx, payloadSz);
        AssertIntEQ(ssh->clientState, CLIENT_KEXINIT_DONE);
    }

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);

    return ret;
}

/* DoKexInit() reported any nonzero ssh->error once it had handled the
 * KEXINIT, to pass on a blocked reply. A WS_WINDOW_FULL an earlier
 * SendChannelData() left there failed the peer's rekey. */
static void TestKexInitIgnoresStaleError(void)
{
    AssertIntEQ(RunKexInitWithError(WS_SUCCESS, KEXINIT_REPLY_SENT),
            WS_SUCCESS);
    AssertIntEQ(RunKexInitWithError(WS_WINDOW_FULL, KEXINIT_REPLY_SENT),
            WS_SUCCESS);
    AssertIntEQ(RunKexInitWithError(WS_CHAN_RXD, KEXINIT_REPLY_SENT),
            WS_SUCCESS);
    AssertIntEQ(RunKexInitWithError(WS_WANT_WRITE, KEXINIT_REPLY_SENT),
            WS_SUCCESS);
    /* A blocked reply is still reported. */
    AssertIntEQ(RunKexInitWithError(WS_SUCCESS, KEXINIT_REPLY_BLOCKED),
            WS_WANT_WRITE);
    AssertIntEQ(RunKexInitWithError(WS_WINDOW_FULL, KEXINIT_REPLY_BLOCKED),
            WS_WANT_WRITE);
    AssertIntEQ(RunKexInitWithError(WS_WANT_WRITE, KEXINIT_REPLY_BLOCKED),
            WS_WANT_WRITE);
    /* So is a failed one. */
    AssertIntEQ(RunKexInitWithError(WS_SUCCESS, KEXINIT_REPLY_FAILED),
            WS_SOCKET_ERROR_E);
    /* No reply is owed once the server has sent its own KEXINIT. */
    AssertIntEQ(RunKexInitWithError(WS_WINDOW_FULL, KEXINIT_REPLY_NONE),
            WS_SUCCESS);
    AssertIntEQ(RunKexInitWithError(WS_WANT_WRITE, KEXINIT_REPLY_NONE),
            WS_SUCCESS);
}
#endif /* NO_WOLFSSH_SERVER */

/* Run a KEXINIT whose KEX-algorithms field is kexList through DoKexInit,
 * against a local list of FPF_KEX_GOOD. A list of unknown tokens fails to
 * match (WS_MATCH_KEX_ALGO_E); one rejected by the caps returns WS_BUFFER_E.
 * kexIdOut, when given, reports the algorithm negotiated or ID_UNKNOWN. */
static int RunKexInitKexListCase(const char* kexList, byte* kexIdOut)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    byte* payload;
    word32 payloadSz;
    word32 idx = 0;
    int ret;
    word32 bufSz = WOLFSSH_MAX_NAMELIST_SZ + 2048;

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    AssertNotNull(ctx);
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AssertIntEQ(wolfSSH_SetAlgoListKex(ssh, FPF_KEX_GOOD), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListKey(ssh, FPF_KEY_GOOD), WS_SUCCESS);

    payload = (byte*)WMALLOC(bufSz, NULL, DYNTYPE_BUFFER);
    AssertNotNull(payload);

    payloadSz = BuildKexInitPayload(ssh, kexList, FPF_KEY_GOOD, 0,
            payload, bufSz);
    ret = wolfSSH_TestDoKexInit(ssh, payload, payloadSz, &idx);

    /* The tail (host key/send) errors on this bare ssh, but negotiation runs
     * first and records the result in handshake->kexId. */
    if (kexIdOut != NULL) {
        AssertNotNull(ssh->handshake);
        *kexIdOut = (ret == WS_MATCH_KEX_ALGO_E)
            ? (byte)ID_UNKNOWN : ssh->handshake->kexId;
    }

    WFREE(payload, NULL, DYNTYPE_BUFFER);
    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);

    return ret;
}

/* Build "a,a,...,a" with count unknown tokens into a freshly allocated,
 * NULL-terminated buffer. */
static char* BuildTokenListStr(word32 count)
{
    char* list;
    word32 listSz;
    word32 i;

    AssertTrue(count > 0);
    listSz = (count * 2) - 1;

    list = (char*)WMALLOC(listSz + 1, NULL, DYNTYPE_STRING);
    AssertNotNull(list);
    for (i = 0; i < count; i++) {
        list[i * 2] = 'a';
        if (i + 1 < count)
            list[(i * 2) + 1] = ',';
    }
    list[listSz] = '\0';

    return list;
}

/* Build a single unknown token of byteSz 'a' characters. */
static char* BuildSingleTokenStr(word32 byteSz)
{
    char* list;

    list = (char*)WMALLOC(byteSz + 1, NULL, DYNTYPE_STRING);
    AssertNotNull(list);
    WMEMSET(list, 'a', byteSz);
    list[byteSz] = '\0';

    return list;
}

/* Lock in both KEXINIT name-list boundaries (name count and byte size) so a
 * future retune or refactor that disables the bound or flips the off-by-one
 * fails here. */
static void TestKexInitNameListCaps(void)
{
    char* list;

    /* Exactly the name-count cap parses (then fails to match). */
    list = BuildTokenListStr(WOLFSSH_MAX_NAMELIST_CNT);
    AssertIntEQ(RunKexInitKexListCase(list, NULL), WS_MATCH_KEX_ALGO_E);
    WFREE(list, NULL, DYNTYPE_STRING);

    /* One past the name-count cap is rejected. */
    list = BuildTokenListStr(WOLFSSH_MAX_NAMELIST_CNT + 1);
    AssertIntEQ(RunKexInitKexListCase(list, NULL), WS_BUFFER_E);
    WFREE(list, NULL, DYNTYPE_STRING);

    /* Exactly the byte cap parses (then fails to match). */
    list = BuildSingleTokenStr(WOLFSSH_MAX_NAMELIST_SZ);
    AssertIntEQ(RunKexInitKexListCase(list, NULL), WS_MATCH_KEX_ALGO_E);
    WFREE(list, NULL, DYNTYPE_STRING);

    /* One past the byte cap is rejected. */
    list = BuildSingleTokenStr(WOLFSSH_MAX_NAMELIST_SZ + 1);
    AssertIntEQ(RunKexInitKexListCase(list, NULL), WS_BUFFER_E);
    WFREE(list, NULL, DYNTYPE_STRING);
}

typedef struct {
    const char* kexList;
    byte expectId;
    const char* description;
} EmptyNameCase;

/* RFC 4251 section 5: a name-list holds zero or more names separated by
 * commas, and every name has a non-zero length. So an empty element -- what a
 * leading, doubled, or trailing comma leaves behind -- can't be a name, and
 * the list ends there. Names past it are dropped rather than rejected. See
 * GetNameListRaw() in src/internal.c for the contract and the CheckAlgoList()
 * invariant the library's own lists rely on. */
static const EmptyNameCase emptyNameCases[] = {
    /* Nothing before the empty element, so nothing to negotiate with. */
    { "",                            ID_UNKNOWN, "zero names" },
    { ",",                           ID_UNKNOWN, "one bare comma" },
    { ",,",                          ID_UNKNOWN, "two bare commas" },
    { "," FPF_KEX_GOOD,              ID_UNKNOWN, "leading comma" },
    { ",," FPF_KEX_GOOD,             ID_UNKNOWN, "two leading commas" },

    /* A usable name before the empty element still negotiates. */
    { FPF_KEX_GOOD,                  ID_ECDH_SHA2_NISTP256, "no commas" },
    { FPF_KEX_BAD "," FPF_KEX_GOOD,  ID_ECDH_SHA2_NISTP256, "separators" },
    { FPF_KEX_GOOD ",",              ID_ECDH_SHA2_NISTP256, "trailing" },
    { FPF_KEX_GOOD ",,",             ID_ECDH_SHA2_NISTP256, "trailing pair" },
    { FPF_KEX_GOOD ",," FPF_KEX_BAD, ID_ECDH_SHA2_NISTP256, "doubled" },

    /* The name that would have matched sits past the empty element, so it is
     * never seen. This is the case that pins the truncation down. */
    { FPF_KEX_BAD ",," FPF_KEX_GOOD, ID_UNKNOWN, "match past the gap" },
};

static void TestKexInitEmptyName(void)
{
    word32 i;

    for (i = 0; i < sizeof(emptyNameCases)/sizeof(*emptyNameCases); i++) {
        const EmptyNameCase* tc = &emptyNameCases[i];
        byte kexId = ID_NONE;

        (void)RunKexInitKexListCase(tc->kexList, &kexId);

        Assert(kexId == tc->expectId,
                ("kexId == %d (%s)", tc->expectId, tc->description),
                ("%d != %d", kexId, tc->expectId));
    }
}

/* EXT_INFO is transport-generic, so a server session parses it too, RFC 8308
 * section 2.3. These cases call DoExtInfo() directly and never reach the
 * message filter, so they run in a client-only or a server-only build. The
 * client endpoint is just what records server-sig-algs. */

/* Run one EXT_INFO carrying a single server-sig-algs extension, reporting how
 * many peer signature algorithms it left recorded. When peerSigIdOut is given,
 * the recorded IDs are copied out before the ssh is freed, up to
 * peerSigIdOutSz of them. The payload is heap allocated so a case can hand
 * over a list at the byte cap. */
static int RunExtInfoSigAlgsCase(const char* sigAlgs, word32* peerSigIdSz,
        byte* peerSigIdOut, word32 peerSigIdOutSz)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    byte* payload;
    word32 payloadSz = 0;
    word32 idx = 0;
    int ret;
    word32 bufSz = WOLFSSH_MAX_NAMELIST_SZ + 2048;

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    AssertNotNull(ctx);
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);

    payload = (byte*)WMALLOC(bufSz, NULL, DYNTYPE_BUFFER);
    AssertNotNull(payload);

    payloadSz = BuildExtInfoSigAlgs(payload, bufSz, sigAlgs);

    ret = wolfSSH_TestDoExtInfo(ssh, payload, payloadSz, &idx);
    *peerSigIdSz = ssh->peerSigIdSz;

    if (peerSigIdOut != NULL && ssh->peerSigId != NULL) {
        word32 copySz = (ssh->peerSigIdSz < peerSigIdOutSz)
            ? ssh->peerSigIdSz : peerSigIdOutSz;

        WMEMCPY(peerSigIdOut, ssh->peerSigId, copySz);
    }

    WFREE(payload, NULL, DYNTYPE_BUFFER);
    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);

    return ret;
}

typedef struct {
    const char* sigAlgs;
    int expectRet;
    word32 expectSz;
    const byte* expectIds;
    const char* description;
} ExtInfoEmptyNameCase;

/* Expected ssh->peerSigId contents for the cases that record something. Both
 * names are compiled into the ID map by the guard around this block, so
 * NameToId() resolves them in any build that runs these tests. Recording a
 * name is not the same as accepting it: FPF_KEY_GOOD is in the map either
 * way, while its place in the client's own accepted list depends on the SHA-1
 * build flags, so the match has to come from FPF_KEY_BAD. */
static const byte extInfoIdsOne[] = { ID_RSA_SHA2_256 };
static const byte extInfoIdsTwo[] = { ID_RSA_SHA2_256, ID_SSH_RSA };
static const byte extInfoIdsUnknownFirst[] = {
    ID_UNKNOWN, ID_RSA_SHA2_256, ID_SSH_RSA
};

/* server-sig-algs is a name-list too, and it is the second caller of
 * GetNameListRaw(): it parses into a fixed ids[] array rather than DoKexInit's
 * buffer, and treats an empty result as "no extension" instead of a
 * negotiation failure. The same parser decides where a list ends, so the
 * verdicts have to line up with the KEXINIT table above. FPF_KEY_BAD is only
 * "bad" against the test server list; it is in the client's own accepted
 * set. */
static const ExtInfoEmptyNameCase extInfoEmptyNameCases[] = {
    /* Nothing usable before the empty element. An extension naming no
     * algorithms is not an error, it just advertises nothing. */
    { "",                      WS_SUCCESS, 0, NULL, "zero names" },
    { ",",                     WS_SUCCESS, 0, NULL, "one bare comma" },
    { ",,",                    WS_SUCCESS, 0, NULL, "two bare commas" },
    { "," FPF_KEY_BAD,         WS_SUCCESS, 0, NULL, "leading comma" },

    /* Names this build can't sign with. Advisory too, so nothing is recorded
     * and the connection stays up; userauth fails later if pubkey is tried. */
    { "bogus",                 WS_SUCCESS, 0, NULL, "all names unknown" },
    { "bogus,alsobogus",       WS_SUCCESS, 0, NULL, "several unknown" },

    /* A usable name before the empty element is recorded. */
    { FPF_KEY_BAD,             WS_SUCCESS, 1, extInfoIdsOne, "no commas" },
    { FPF_KEY_BAD ",",         WS_SUCCESS, 1, extInfoIdsOne, "trailing" },
    { FPF_KEY_BAD ",,",        WS_SUCCESS, 1, extInfoIdsOne, "trailing pair" },
    { FPF_KEY_BAD ",,bogus",   WS_SUCCESS, 1, extInfoIdsOne, "doubled" },

    /* More than one name is recorded, in order. These are what cover the copy
     * out of the parse buffer: a fixed-length copy, or one that keeps only
     * the first ID, passes every single-name case above. */
    { FPF_KEY_BAD "," FPF_KEY_GOOD,
      WS_SUCCESS, 2, extInfoIdsTwo, "two names" },

    /* An unknown name is recorded only when it is the first one, so these two
     * differ by one ID even though both name the same three algorithms. */
    { "bogus," FPF_KEY_BAD "," FPF_KEY_GOOD,
      WS_SUCCESS, 3, extInfoIdsUnknownFirst, "unknown first is kept" },
    { FPF_KEY_BAD ",bogus," FPF_KEY_GOOD,
      WS_SUCCESS, 2, extInfoIdsTwo, "unknown in the middle is dropped" },

    /* The name that would have matched sits past the empty element, so it is
     * never seen and nothing is recorded. Not an error: server-sig-algs is
     * advisory, and 0 here against 1 for the trailing cases above is what
     * pins the truncation down. */
    { "bogus,," FPF_KEY_BAD,   WS_SUCCESS, 0, NULL, "match past the gap" },
};

static void TestExtInfoEmptyName(void)
{
    word32 i;

    for (i = 0; i < sizeof(extInfoEmptyNameCases)/sizeof(*extInfoEmptyNameCases);
            i++) {
        const ExtInfoEmptyNameCase* tc = &extInfoEmptyNameCases[i];
        word32 peerSigIdSz = 0;
        byte peerSigId[8];
        int ret;

        WMEMSET(peerSigId, ID_NONE, sizeof(peerSigId));
        ret = RunExtInfoSigAlgsCase(tc->sigAlgs, &peerSigIdSz,
                peerSigId, (word32)sizeof(peerSigId));

        Assert(ret == tc->expectRet,
                ("ret == %d (%s)", tc->expectRet, tc->description),
                ("%d != %d", ret, tc->expectRet));
        Assert(peerSigIdSz == tc->expectSz,
                ("peerSigIdSz == %u (%s)", tc->expectSz, tc->description),
                ("%u != %u", peerSigIdSz, tc->expectSz));

        if (tc->expectIds != NULL) {
            word32 j;

            AssertTrue(tc->expectSz <= (word32)sizeof(peerSigId));
            for (j = 0; j < tc->expectSz; j++) {
                Assert(peerSigId[j] == tc->expectIds[j],
                        ("peerSigId[%u] == %d (%s)", j, tc->expectIds[j],
                         tc->description),
                        ("%d != %d", peerSigId[j], tc->expectIds[j]));
            }
        }
    }
}

/* Lock in the name-list boundaries on the ext-info path too. This caller
 * parses into a fixed ids[WOLFSSH_MAX_NAMELIST_CNT] array, so the name-count
 * cap is what keeps that array in bounds: it holds at most one ID per name,
 * and the parser refuses a list longer than the cap. */
static void TestExtInfoNameListCaps(void)
{
    char* list;
    word32 peerSigIdSz = 0;

    /* Exactly the name-count cap parses. All tokens unknown, so nothing is
     * recorded, and that is not an error. */
    list = BuildTokenListStr(WOLFSSH_MAX_NAMELIST_CNT);
    AssertIntEQ(RunExtInfoSigAlgsCase(list, &peerSigIdSz, NULL, 0), WS_SUCCESS);
    AssertIntEQ(peerSigIdSz, 0);
    WFREE(list, NULL, DYNTYPE_STRING);

    /* One past the name-count cap is rejected before ids[] can fill. */
    list = BuildTokenListStr(WOLFSSH_MAX_NAMELIST_CNT + 1);
    AssertIntEQ(RunExtInfoSigAlgsCase(list, &peerSigIdSz, NULL, 0),
            WS_BUFFER_E);
    AssertIntEQ(peerSigIdSz, 0);
    WFREE(list, NULL, DYNTYPE_STRING);

    /* Exactly the byte cap parses (recording nothing usable). */
    list = BuildSingleTokenStr(WOLFSSH_MAX_NAMELIST_SZ);
    AssertIntEQ(RunExtInfoSigAlgsCase(list, &peerSigIdSz, NULL, 0), WS_SUCCESS);
    AssertIntEQ(peerSigIdSz, 0);
    WFREE(list, NULL, DYNTYPE_STRING);

    /* One past the byte cap is rejected. */
    list = BuildSingleTokenStr(WOLFSSH_MAX_NAMELIST_SZ + 1);
    AssertIntEQ(RunExtInfoSigAlgsCase(list, &peerSigIdSz, NULL, 0),
            WS_BUFFER_E);
    AssertIntEQ(peerSigIdSz, 0);
    WFREE(list, NULL, DYNTYPE_STRING);
}

/* RFC 8308 section 2.4 allows a second EXT_INFO, so server-sig-algs can be
 * recorded twice on one session and the second pass frees the first list.
 * Shrinking catches a size left behind with the freed buffer. */
static void TestExtInfoSigAlgsReplace(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    byte payload[256];
    word32 payloadSz;
    word32 idx;

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    AssertNotNull(ctx);
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);

    idx = 0;
    payloadSz = BuildExtInfoSigAlgs(payload, (word32)sizeof(payload),
            "bogus," FPF_KEY_BAD "," FPF_KEY_GOOD);
    AssertIntEQ(wolfSSH_TestDoExtInfo(ssh, payload, payloadSz, &idx),
            WS_SUCCESS);
    AssertIntEQ(ssh->peerSigIdSz, 3);
    AssertNotNull(ssh->peerSigId);
    AssertIntEQ(ssh->peerSigId[1], ID_RSA_SHA2_256);

    idx = 0;
    payloadSz = BuildExtInfoSigAlgs(payload, (word32)sizeof(payload),
            FPF_KEY_BAD);
    AssertIntEQ(wolfSSH_TestDoExtInfo(ssh, payload, payloadSz, &idx),
            WS_SUCCESS);
    AssertIntEQ(ssh->peerSigIdSz, 1);
    AssertIntEQ(ssh->peerSigId[0], ID_RSA_SHA2_256);

    /* A later list naming nothing usable supersedes rather than leaving the
     * recorded one in place. OpenSSH's kex_ext_info_client_parse() replaces
     * server_sig_algs on every EXT_INFO, empty value included. */
    idx = 0;
    payloadSz = BuildExtInfoSigAlgs(payload, (word32)sizeof(payload), "bogus");
    AssertIntEQ(wolfSSH_TestDoExtInfo(ssh, payload, payloadSz, &idx),
            WS_SUCCESS);
    AssertIntEQ(ssh->peerSigIdSz, 0);
    AssertNull(ssh->peerSigId);
    /* Still seen, so no fallback to the canned list. */
    AssertIntEQ(ssh->peerSigAlgsSeen, 1);

    /* Same for an empty list, from a good one again. */
    idx = 0;
    payloadSz = BuildExtInfoSigAlgs(payload, (word32)sizeof(payload),
            FPF_KEY_BAD);
    AssertIntEQ(wolfSSH_TestDoExtInfo(ssh, payload, payloadSz, &idx),
            WS_SUCCESS);
    AssertIntEQ(ssh->peerSigIdSz, 1);

    idx = 0;
    payloadSz = BuildExtInfoSigAlgs(payload, (word32)sizeof(payload), "");
    AssertIntEQ(wolfSSH_TestDoExtInfo(ssh, payload, payloadSz, &idx),
            WS_SUCCESS);
    AssertIntEQ(ssh->peerSigIdSz, 0);
    AssertNull(ssh->peerSigId);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}

/* The two KEXINIT language name-lists were skipped with an unchecked
 * begin += skipSz, so a bogus length could wrap begin back into the payload
 * and let a malformed packet parse as valid. GetSkip now bounds the declared
 * length against the remaining payload; an overlong language length must be
 * rejected. */
static void TestKexInitLanguageLengthOverflow(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    byte payload[768]; /* KEXINIT with the default cipher and MAC lists */
    word32 payloadSz;
    word32 idx = 0;
    word32 off;
    int i;

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    AssertNotNull(ctx);
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AssertIntEQ(wolfSSH_SetAlgoListKex(ssh, FPF_KEX_GOOD), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListKey(ssh, FPF_KEY_GOOD), WS_SUCCESS);

    payloadSz = BuildKexInitPayload(ssh, FPF_KEX_GOOD, FPF_KEY_GOOD,
            0, payload, (word32)sizeof(payload));

    /* Walk past the cookie and the eight algorithm name-lists to reach the
     * first (client-to-server) language length field. */
    off = COOKIE_SZ;
    for (i = 0; i < 8; i++)
        off += UINT32_SZ + ReadUint32(payload + off);

    /* Overlong length (2^32-4) causes integer wraparound; GetSkip must
     * reject with WS_BUFFER_E instead of failing downstream. */
    (void)AppendUint32(payload, (word32)sizeof(payload), off, 0xFFFFFFFCu);

    AssertIntEQ(wolfSSH_TestDoKexInit(ssh, payload, payloadSz, &idx),
            WS_BUFFER_E);

    wolfSSH_free(ssh);

    /* Sub-test 2: Corrupt the second (server-to-client) language length.
     * Create a fresh ssh context to reset state. */
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AssertIntEQ(wolfSSH_SetAlgoListKex(ssh, FPF_KEX_GOOD), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListKey(ssh, FPF_KEY_GOOD), WS_SUCCESS);

    payloadSz = BuildKexInitPayload(ssh, FPF_KEX_GOOD, FPF_KEY_GOOD,
            0, payload, (word32)sizeof(payload));

    /* Walk past the cookie and the eight algorithm name-lists, then the
     * first (client-to-server) language name-list, to reach the second
     * (server-to-client) language length field. */
    off = COOKIE_SZ;
    for (i = 0; i < 8; i++)
        off += UINT32_SZ + ReadUint32(payload + off);
    off += UINT32_SZ + ReadUint32(payload + off);

    /* Corrupt the S2C language length with the same overflow value to
     * verify GetSkip rejects it with WS_BUFFER_E, confirming the fix is
     * applied to both language name-list skips at internal.c:4730 and 4736. */
    (void)AppendUint32(payload, (word32)sizeof(payload), off, 0xFFFFFFFCu);

    idx = 0;
    AssertIntEQ(wolfSSH_TestDoKexInit(ssh, payload, payloadSz, &idx),
            WS_BUFFER_E);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}

#if !defined(WOLFSSH_NO_AES_CBC) && !defined(WOLFSSH_NO_AES_CTR) \
    && !defined(WOLFSSH_NO_HMAC_SHA1) && !defined(WOLFSSH_NO_HMAC_SHA2_256)
static void TestIndependentAlgoNegotiation(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    byte payload[512];
    word32 payloadSz;
    word32 idx;

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    AssertNotNull(ctx);

    /* Sub-test A: different non-AEAD cipher and MAC per direction */
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AssertIntEQ(wolfSSH_SetAlgoListKex(ssh, FPF_KEX_GOOD), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListKey(ssh, FPF_KEY_GOOD), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListCipher(ssh,
            "aes128-cbc,aes256-ctr"), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListMac(ssh,
            "hmac-sha1,hmac-sha2-256"), WS_SUCCESS);
    idx = 0;
    payloadSz = BuildKexInitPayloadFull(
            FPF_KEX_GOOD, FPF_KEY_GOOD,
            "aes128-cbc",    /* C2S enc */
            "aes256-ctr",    /* S2C enc */
            "hmac-sha1",     /* C2S MAC */
            "hmac-sha2-256", /* S2C MAC */
            0, payload, (word32)sizeof(payload));
    /* DoKexInit's tail calls SendKexInit, which fails without a loaded host
     * key. We only care about the negotiated algorithm IDs set during parse. */
    (void)wolfSSH_TestDoKexInit(ssh, payload, payloadSz, &idx);
    AssertNotNull(ssh->handshake);
    AssertIntEQ(ssh->handshake->peerEncryptId, ID_AES128_CBC);
    AssertIntEQ(ssh->handshake->encryptId,     ID_AES256_CTR);
    AssertIntEQ(ssh->handshake->peerMacId,     ID_HMAC_SHA1);
    AssertIntEQ(ssh->handshake->macId,         ID_HMAC_SHA2_256);
    AssertIntEQ(ssh->handshake->peerAeadMode,  0);
    AssertIntEQ(ssh->handshake->aeadMode,      0);
    /* Key sizes -- server: C2S->peerKeys, S2C->keys. Validates the
     * side-aware DoKexInit fix: wrong mapping would swap these sizes. */
    AssertIntEQ(ssh->handshake->peerKeys.encKeySz, AES_128_KEY_SIZE);
    AssertIntEQ(ssh->handshake->keys.encKeySz,     AES_256_KEY_SIZE);
    AssertIntEQ(ssh->handshake->peerKeys.ivSz,     AES_BLOCK_SIZE);
    AssertIntEQ(ssh->handshake->keys.ivSz,         AES_BLOCK_SIZE);
    AssertIntEQ(ssh->handshake->peerKeys.macKeySz, WC_SHA_DIGEST_SIZE);
    AssertIntEQ(ssh->handshake->keys.macKeySz,     WC_SHA256_DIGEST_SIZE);
    /* Block/mac sizes -- server: C2S->peer*, S2C->local. */
    AssertIntEQ(ssh->handshake->peerBlockSz, AES_BLOCK_SIZE);
    AssertIntEQ(ssh->handshake->blockSz,     AES_BLOCK_SIZE);
    AssertIntEQ(ssh->handshake->peerMacSz,   WC_SHA_DIGEST_SIZE);
    AssertIntEQ(ssh->handshake->macSz,       WC_SHA256_DIGEST_SIZE);
    wolfSSH_free(ssh);

#ifndef WOLFSSH_NO_AES_GCM
    /* Sub-test B: AEAD S2C, non-AEAD C2S -- MAC only negotiated for C2S */
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AssertIntEQ(wolfSSH_SetAlgoListKex(ssh, FPF_KEX_GOOD), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListKey(ssh, FPF_KEY_GOOD), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListCipher(ssh,
            "aes128-cbc,aes256-gcm@openssh.com"), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListMac(ssh,
            "hmac-sha1,hmac-sha2-256"), WS_SUCCESS);
    idx = 0;
    payloadSz = BuildKexInitPayloadFull(
            FPF_KEX_GOOD, FPF_KEY_GOOD,
            "aes128-cbc",             /* C2S enc: non-AEAD */
            "aes256-gcm@openssh.com", /* S2C enc: AEAD */
            "hmac-sha1",              /* C2S MAC: negotiated */
            "hmac-sha2-256",          /* S2C MAC: skipped (aeadMode) */
            0, payload, (word32)sizeof(payload));
    /* DoKexInit's tail calls SendKexInit, which fails without a loaded host
     * key. We only care about the negotiated algorithm IDs set during parse. */
    (void)wolfSSH_TestDoKexInit(ssh, payload, payloadSz, &idx);
    AssertNotNull(ssh->handshake);
    AssertIntEQ(ssh->handshake->peerEncryptId, ID_AES128_CBC);
    AssertIntEQ(ssh->handshake->encryptId,     ID_AES256_GCM);
    AssertIntEQ(ssh->handshake->peerAeadMode,  0);
    AssertIntEQ(ssh->handshake->aeadMode,      1);
    AssertIntEQ(ssh->handshake->peerMacId,     ID_HMAC_SHA1);
    AssertIntEQ(ssh->handshake->macId,         ID_NONE);
    /* Key sizes for split-AEAD case. */
    AssertIntEQ(ssh->handshake->peerKeys.encKeySz, AES_128_KEY_SIZE);
    AssertIntEQ(ssh->handshake->keys.encKeySz,     AES_256_KEY_SIZE);
    AssertIntEQ(ssh->handshake->peerKeys.ivSz,     AES_BLOCK_SIZE);
    AssertIntEQ(ssh->handshake->keys.ivSz,         AEAD_NONCE_SZ);
    AssertIntEQ(ssh->handshake->peerKeys.macKeySz, WC_SHA_DIGEST_SIZE);
    AssertIntEQ(ssh->handshake->keys.macKeySz,     0);
    /* Block/mac sizes: C2S non-AEAD peerMacSz=SHA1, S2C AEAD macSz=blockSz. */
    AssertIntEQ(ssh->handshake->peerBlockSz, AES_BLOCK_SIZE);
    AssertIntEQ(ssh->handshake->blockSz,     AES_BLOCK_SIZE);
    AssertIntEQ(ssh->handshake->peerMacSz,   WC_SHA_DIGEST_SIZE);
    AssertIntEQ(ssh->handshake->macSz,       AES_BLOCK_SIZE);
    wolfSSH_free(ssh);
#endif /* !WOLFSSH_NO_AES_GCM */

    wolfSSH_CTX_free(ctx);
}

#ifndef NO_WOLFSSH_CLIENT
static void TestIndependentAlgoNegotiationClient(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    byte payload[512];
    word32 payloadSz;
    word32 idx;

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    AssertNotNull(ctx);

    /* Sub-test A: different non-AEAD cipher and MAC per direction.
     * Client mapping is the mirror of server: C2S->keys/encryptId,
     * S2C->peerKeys/peerEncryptId.  A swap bug would make these asserts fail. */
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AssertIntEQ(wolfSSH_SetAlgoListKex(ssh, FPF_KEX_GOOD), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListKey(ssh, FPF_KEY_GOOD), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListCipher(ssh,
            "aes128-cbc,aes256-ctr"), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListMac(ssh,
            "hmac-sha1,hmac-sha2-256"), WS_SUCCESS);
    idx = 0;
    payloadSz = BuildKexInitPayloadFull(
            FPF_KEX_GOOD, FPF_KEY_GOOD,
            "aes128-cbc",    /* C2S enc */
            "aes256-ctr",    /* S2C enc */
            "hmac-sha1",     /* C2S MAC */
            "hmac-sha2-256", /* S2C MAC */
            0, payload, (word32)sizeof(payload));
    /* DoKexInit's tail calls wolfSSH_SendPacket, which fails because no IO
     * callback is set up. We only care about the negotiated algorithm IDs. */
    (void)wolfSSH_TestDoKexInit(ssh, payload, payloadSz, &idx);
    AssertNotNull(ssh->handshake);
    /* Client: C2S is local outgoing -> encryptId/keys */
    AssertIntEQ(ssh->handshake->encryptId,     ID_AES128_CBC);
    AssertIntEQ(ssh->handshake->peerEncryptId, ID_AES256_CTR);
    AssertIntEQ(ssh->handshake->macId,         ID_HMAC_SHA1);
    AssertIntEQ(ssh->handshake->peerMacId,     ID_HMAC_SHA2_256);
    AssertIntEQ(ssh->handshake->aeadMode,      0);
    AssertIntEQ(ssh->handshake->peerAeadMode,  0);
    AssertIntEQ(ssh->handshake->keys.encKeySz,     AES_128_KEY_SIZE);
    AssertIntEQ(ssh->handshake->peerKeys.encKeySz, AES_256_KEY_SIZE);
    AssertIntEQ(ssh->handshake->keys.ivSz,         AES_BLOCK_SIZE);
    AssertIntEQ(ssh->handshake->peerKeys.ivSz,     AES_BLOCK_SIZE);
    AssertIntEQ(ssh->handshake->keys.macKeySz,     WC_SHA_DIGEST_SIZE);
    AssertIntEQ(ssh->handshake->peerKeys.macKeySz, WC_SHA256_DIGEST_SIZE);
    /* Block/mac sizes -- client: C2S->local (block/macSz), S2C->peer (peerBlock/MacSz). */
    AssertIntEQ(ssh->handshake->blockSz,     AES_BLOCK_SIZE);
    AssertIntEQ(ssh->handshake->peerBlockSz, AES_BLOCK_SIZE);
    AssertIntEQ(ssh->handshake->macSz,       WC_SHA_DIGEST_SIZE);
    AssertIntEQ(ssh->handshake->peerMacSz,   WC_SHA256_DIGEST_SIZE);
    wolfSSH_free(ssh);

#ifndef WOLFSSH_NO_AES_GCM
    /* Sub-test B: AEAD S2C, non-AEAD C2S -- client perspective. */
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AssertIntEQ(wolfSSH_SetAlgoListKex(ssh, FPF_KEX_GOOD), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListKey(ssh, FPF_KEY_GOOD), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListCipher(ssh,
            "aes128-cbc,aes256-gcm@openssh.com"), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListMac(ssh,
            "hmac-sha1,hmac-sha2-256"), WS_SUCCESS);
    idx = 0;
    payloadSz = BuildKexInitPayloadFull(
            FPF_KEX_GOOD, FPF_KEY_GOOD,
            "aes128-cbc",             /* C2S enc: non-AEAD */
            "aes256-gcm@openssh.com", /* S2C enc: AEAD */
            "hmac-sha1",              /* C2S MAC: negotiated */
            "hmac-sha2-256",          /* S2C MAC: skipped (aeadMode) */
            0, payload, (word32)sizeof(payload));
    /* DoKexInit's tail calls wolfSSH_SendPacket, which fails because no IO
     * callback is set up. We only care about the negotiated algorithm IDs. */
    (void)wolfSSH_TestDoKexInit(ssh, payload, payloadSz, &idx);
    AssertNotNull(ssh->handshake);
    /* Client: C2S->encryptId/keys, S2C->peerEncryptId/peerKeys */
    AssertIntEQ(ssh->handshake->encryptId,     ID_AES128_CBC);
    AssertIntEQ(ssh->handshake->peerEncryptId, ID_AES256_GCM);
    AssertIntEQ(ssh->handshake->aeadMode,      0);
    AssertIntEQ(ssh->handshake->peerAeadMode,  1);
    AssertIntEQ(ssh->handshake->macId,         ID_HMAC_SHA1);
    AssertIntEQ(ssh->handshake->peerMacId,     ID_NONE);
    AssertIntEQ(ssh->handshake->keys.encKeySz,     AES_128_KEY_SIZE);
    AssertIntEQ(ssh->handshake->peerKeys.encKeySz, AES_256_KEY_SIZE);
    AssertIntEQ(ssh->handshake->keys.ivSz,         AES_BLOCK_SIZE);
    AssertIntEQ(ssh->handshake->peerKeys.ivSz,     AEAD_NONCE_SZ);
    AssertIntEQ(ssh->handshake->keys.macKeySz,     WC_SHA_DIGEST_SIZE);
    AssertIntEQ(ssh->handshake->peerKeys.macKeySz, 0);
    /* Block/mac sizes: C2S non-AEAD macSz=SHA1, S2C AEAD peerMacSz=peerBlockSz. */
    AssertIntEQ(ssh->handshake->blockSz,     AES_BLOCK_SIZE);
    AssertIntEQ(ssh->handshake->peerBlockSz, AES_BLOCK_SIZE);
    AssertIntEQ(ssh->handshake->macSz,       WC_SHA_DIGEST_SIZE);
    AssertIntEQ(ssh->handshake->peerMacSz,   AES_BLOCK_SIZE);
    wolfSSH_free(ssh);
#endif /* !WOLFSSH_NO_AES_GCM */

    wolfSSH_CTX_free(ctx);
}
#endif /* !NO_WOLFSSH_CLIENT */

/* Verify WS_MATCH_ENC_ALGO_E when exactly one direction's cipher list has no
 * match in the local algoListCipher -- the new per-direction S2C matching path
 * introduced by the independent-algo-negotiation change. */
static void TestEncMismatch(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    byte payload[512];
    word32 payloadSz;
    word32 idx;

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    AssertNotNull(ctx);

    /* Sub-test A: C2S matches, S2C does not.
     * Local list accepts aes128-cbc and aes256-ctr.
     * Peer offers C2S=aes128-cbc (in list) and S2C=3des-cbc (not in list).
     * Expected: WS_MATCH_ENC_ALGO_E from the S2C block. */
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AssertIntEQ(wolfSSH_SetAlgoListKex(ssh, FPF_KEX_GOOD), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListKey(ssh, FPF_KEY_GOOD), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListCipher(ssh,
            "aes128-cbc,aes256-ctr"), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListMac(ssh,
            "hmac-sha1,hmac-sha2-256"), WS_SUCCESS);
    idx = 0;
    payloadSz = BuildKexInitPayloadFull(
            FPF_KEX_GOOD, FPF_KEY_GOOD,
            "aes128-cbc", /* C2S enc: in local list */
            "3des-cbc",   /* S2C enc: not in local list */
            "hmac-sha1",  /* C2S MAC */
            "hmac-sha1",  /* S2C MAC */
            0, payload, (word32)sizeof(payload));
    AssertIntEQ(wolfSSH_TestDoKexInit(ssh, payload, payloadSz, &idx),
            WS_MATCH_ENC_ALGO_E);
    wolfSSH_free(ssh);

    /* Sub-test B: S2C matches, C2S does not.
     * Peer offers C2S=3des-cbc (not in list) and S2C=aes256-ctr (in list).
     * Expected: WS_MATCH_ENC_ALGO_E from the C2S block. */
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AssertIntEQ(wolfSSH_SetAlgoListKex(ssh, FPF_KEX_GOOD), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListKey(ssh, FPF_KEY_GOOD), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListCipher(ssh,
            "aes128-cbc,aes256-ctr"), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListMac(ssh,
            "hmac-sha1,hmac-sha2-256"), WS_SUCCESS);
    idx = 0;
    payloadSz = BuildKexInitPayloadFull(
            FPF_KEX_GOOD, FPF_KEY_GOOD,
            "3des-cbc",   /* C2S enc: not in local list */
            "aes256-ctr", /* S2C enc: in local list */
            "hmac-sha1",  /* C2S MAC */
            "hmac-sha1",  /* S2C MAC */
            0, payload, (word32)sizeof(payload));
    AssertIntEQ(wolfSSH_TestDoKexInit(ssh, payload, payloadSz, &idx),
            WS_MATCH_ENC_ALGO_E);
    wolfSSH_free(ssh);

    wolfSSH_CTX_free(ctx);
}

/* Verify WS_MATCH_MAC_ALGO_E when exactly one direction's MAC list has no
 * match in the local algoListMac -- the new per-direction S2C MAC matching path.
 * Both cipher directions must succeed so that MAC negotiation is reached. */
static void TestMacMismatch(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    byte payload[512];
    word32 payloadSz;
    word32 idx;

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    AssertNotNull(ctx);

    /* Sub-test A: C2S MAC matches, S2C MAC does not.
     * Local MAC list accepts hmac-sha1 and hmac-sha2-256.
     * Peer offers C2S=hmac-sha1 (in list) and S2C=hmac-md5 (not in list).
     * Expected: WS_MATCH_MAC_ALGO_E from the S2C MAC block. */
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AssertIntEQ(wolfSSH_SetAlgoListKex(ssh, FPF_KEX_GOOD), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListKey(ssh, FPF_KEY_GOOD), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListCipher(ssh,
            "aes128-cbc,aes256-ctr"), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListMac(ssh,
            "hmac-sha1,hmac-sha2-256"), WS_SUCCESS);
    idx = 0;
    payloadSz = BuildKexInitPayloadFull(
            FPF_KEX_GOOD, FPF_KEY_GOOD,
            "aes128-cbc",    /* C2S enc: in local list */
            "aes256-ctr",    /* S2C enc: in local list */
            "hmac-sha1",     /* C2S MAC: in local list */
            "hmac-md5",      /* S2C MAC: not in local list */
            0, payload, (word32)sizeof(payload));
    AssertIntEQ(wolfSSH_TestDoKexInit(ssh, payload, payloadSz, &idx),
            WS_MATCH_MAC_ALGO_E);
    wolfSSH_free(ssh);

    /* Sub-test B: S2C MAC matches, C2S MAC does not.
     * Peer offers C2S=hmac-md5 (not in list) and S2C=hmac-sha2-256 (in list).
     * Expected: WS_MATCH_MAC_ALGO_E from the C2S MAC block. */
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AssertIntEQ(wolfSSH_SetAlgoListKex(ssh, FPF_KEX_GOOD), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListKey(ssh, FPF_KEY_GOOD), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListCipher(ssh,
            "aes128-cbc,aes256-ctr"), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListMac(ssh,
            "hmac-sha1,hmac-sha2-256"), WS_SUCCESS);
    idx = 0;
    payloadSz = BuildKexInitPayloadFull(
            FPF_KEX_GOOD, FPF_KEY_GOOD,
            "aes128-cbc",    /* C2S enc: in local list */
            "aes256-ctr",    /* S2C enc: in local list */
            "hmac-md5",      /* C2S MAC: not in local list */
            "hmac-sha2-256", /* S2C MAC: in local list */
            0, payload, (word32)sizeof(payload));
    AssertIntEQ(wolfSSH_TestDoKexInit(ssh, payload, payloadSz, &idx),
            WS_MATCH_MAC_ALGO_E);
    wolfSSH_free(ssh);

    wolfSSH_CTX_free(ctx);
}

static void TestGenerateKeysSplit(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    byte payload[512];
    word32 payloadSz;
    word32 idx;
    byte zeros[AES_256_KEY_SIZE];
    Keys zeroKeys;

    WMEMSET(zeros, 0, sizeof(zeros));

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    AssertNotNull(ctx);

    /* Sub-test 0 (negative): GenerateKeys returns WS_BAD_ARGUMENT when
     * ssh->handshake is NULL, exercising the guard added in GenerateKeys. */
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    wolfSSH_TestFreeHandshake(ssh);  /* properly frees before NULLing */
    AssertIntEQ(wolfSSH_TestGenerateKeys(ssh, 0), WS_BAD_ARGUMENT);
    wolfSSH_free(ssh);

    /* Sub-test A: aes128-cbc C2S / aes256-ctr S2C, non-AEAD both dirs.
     * Verifies GenerateKeys uses the correct key size for each direction. */
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AssertIntEQ(wolfSSH_SetAlgoListKex(ssh, FPF_KEX_GOOD), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListKey(ssh, FPF_KEY_GOOD), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListCipher(ssh,
            "aes128-cbc,aes256-ctr"), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListMac(ssh,
            "hmac-sha1,hmac-sha2-256"), WS_SUCCESS);
    idx = 0;
    payloadSz = BuildKexInitPayloadFull(
            FPF_KEX_GOOD, FPF_KEY_GOOD,
            "aes128-cbc",    /* C2S enc */
            "aes256-ctr",    /* S2C enc */
            "hmac-sha1",     /* C2S MAC */
            "hmac-sha2-256", /* S2C MAC */
            0, payload, (word32)sizeof(payload));
    /* DoKexInit's tail calls SendKexInit, which fails without a loaded host
     * key. We only care about the handshake state set during parse. */
    (void)wolfSSH_TestDoKexInit(ssh, payload, payloadSz, &idx);
    AssertNotNull(ssh->handshake);

    /* Synthetic K/H/sessionId -- any non-zero values produce valid key material. */
    WMEMSET(ssh->k, 0xAA, WC_SHA256_DIGEST_SIZE);
    ssh->kSz = WC_SHA256_DIGEST_SIZE;
    WMEMSET(ssh->h, 0xBB, WC_SHA256_DIGEST_SIZE);
    ssh->hSz = WC_SHA256_DIGEST_SIZE;
    WMEMCPY(ssh->sessionId, ssh->h, ssh->hSz);
    ssh->sessionIdSz = ssh->hSz;

    AssertIntEQ(wolfSSH_TestGenerateKeys(ssh, ssh->handshake->kexHashId), WS_SUCCESS);

    /* C2S direction (server: peerKeys) -- aes128-cbc + hmac-sha1. */
    AssertIntEQ(ssh->handshake->peerKeys.encKeySz, AES_128_KEY_SIZE);
    AssertTrue(WMEMCMP(ssh->handshake->peerKeys.encKey, zeros,
                       AES_128_KEY_SIZE) != 0);
    AssertIntEQ(ssh->handshake->peerKeys.macKeySz, WC_SHA_DIGEST_SIZE);
    AssertTrue(WMEMCMP(ssh->handshake->peerKeys.macKey, zeros,
                       WC_SHA_DIGEST_SIZE) != 0);

    /* S2C direction (server: keys) -- aes256-ctr + hmac-sha2-256. */
    AssertIntEQ(ssh->handshake->keys.encKeySz, AES_256_KEY_SIZE);
    AssertTrue(WMEMCMP(ssh->handshake->keys.encKey, zeros,
                       AES_256_KEY_SIZE) != 0);
    AssertIntEQ(ssh->handshake->keys.macKeySz, WC_SHA256_DIGEST_SIZE);
    AssertTrue(WMEMCMP(ssh->handshake->keys.macKey, zeros,
                       WC_SHA256_DIGEST_SIZE) != 0);

    /* C2S and S2C enc keys must be independent (different RFC labels C/D). */
    AssertTrue(WMEMCMP(ssh->handshake->peerKeys.encKey,
                       ssh->handshake->keys.encKey, AES_128_KEY_SIZE) != 0);

    /* A failed derivation leaves no key material behind but keeps the
     * negotiated sizes. */
    AssertTrue(wolfSSH_TestGenerateKeys(ssh, WC_HASH_TYPE_NONE) != WS_SUCCESS);
    WMEMSET(&zeroKeys, 0, sizeof(zeroKeys));
    AssertTrue(WMEMCMP(ssh->handshake->keys.iv, zeroKeys.iv,
                       sizeof(zeroKeys.iv)) == 0);
    AssertTrue(WMEMCMP(ssh->handshake->keys.encKey, zeroKeys.encKey,
                       sizeof(zeroKeys.encKey)) == 0);
    AssertTrue(WMEMCMP(ssh->handshake->keys.macKey, zeroKeys.macKey,
                       sizeof(zeroKeys.macKey)) == 0);
    AssertTrue(WMEMCMP(ssh->handshake->peerKeys.iv, zeroKeys.iv,
                       sizeof(zeroKeys.iv)) == 0);
    AssertTrue(WMEMCMP(ssh->handshake->peerKeys.encKey, zeroKeys.encKey,
                       sizeof(zeroKeys.encKey)) == 0);
    AssertTrue(WMEMCMP(ssh->handshake->peerKeys.macKey, zeroKeys.macKey,
                       sizeof(zeroKeys.macKey)) == 0);
    AssertIntEQ(ssh->handshake->peerKeys.encKeySz, AES_128_KEY_SIZE);
    AssertIntEQ(ssh->handshake->peerKeys.macKeySz, WC_SHA_DIGEST_SIZE);
    AssertIntEQ(ssh->handshake->keys.encKeySz, AES_256_KEY_SIZE);
    AssertIntEQ(ssh->handshake->keys.macKeySz, WC_SHA256_DIGEST_SIZE);

    wolfSSH_free(ssh);

#ifndef WOLFSSH_NO_AES_GCM
    /* Sub-test B: aes128-cbc C2S (non-AEAD) / aes256-gcm S2C (AEAD).
     * Verifies that key 'F' is skipped for the AEAD direction (macKeySz==0). */
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AssertIntEQ(wolfSSH_SetAlgoListKex(ssh, FPF_KEX_GOOD), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListKey(ssh, FPF_KEY_GOOD), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListCipher(ssh,
            "aes128-cbc,aes256-gcm@openssh.com"), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListMac(ssh,
            "hmac-sha1,hmac-sha2-256"), WS_SUCCESS);
    idx = 0;
    payloadSz = BuildKexInitPayloadFull(
            FPF_KEX_GOOD, FPF_KEY_GOOD,
            "aes128-cbc",             /* C2S enc: non-AEAD */
            "aes256-gcm@openssh.com", /* S2C enc: AEAD */
            "hmac-sha1",              /* C2S MAC */
            "hmac-sha2-256",          /* S2C MAC: skipped */
            0, payload, (word32)sizeof(payload));
    /* DoKexInit's tail calls SendKexInit, which fails without a loaded host
     * key. We only care about the handshake state set during parse. */
    (void)wolfSSH_TestDoKexInit(ssh, payload, payloadSz, &idx);
    AssertNotNull(ssh->handshake);

    WMEMSET(ssh->k, 0xAA, WC_SHA256_DIGEST_SIZE);
    ssh->kSz = WC_SHA256_DIGEST_SIZE;
    WMEMSET(ssh->h, 0xBB, WC_SHA256_DIGEST_SIZE);
    ssh->hSz = WC_SHA256_DIGEST_SIZE;
    WMEMCPY(ssh->sessionId, ssh->h, ssh->hSz);
    ssh->sessionIdSz = ssh->hSz;

    AssertIntEQ(wolfSSH_TestGenerateKeys(ssh, ssh->handshake->kexHashId), WS_SUCCESS);

    /* C2S hmac-sha1 MAC key must be generated. */
    AssertIntEQ(ssh->handshake->peerKeys.macKeySz, WC_SHA_DIGEST_SIZE);
    AssertTrue(WMEMCMP(ssh->handshake->peerKeys.macKey, zeros,
                       WC_SHA_DIGEST_SIZE) != 0);

    /* S2C AEAD: macKeySz==0 so key 'F' was skipped; macKey stays all-zero. */
    AssertIntEQ(ssh->handshake->keys.macKeySz, 0);
    AssertIntEQ(WMEMCMP(ssh->handshake->keys.macKey, zeros,
                        WC_SHA_DIGEST_SIZE), 0);

    wolfSSH_free(ssh);
#endif /* !WOLFSSH_NO_AES_GCM */

#ifndef WOLFSSH_NO_AES_GCM
    /* Sub-test C: aes256-gcm C2S (AEAD) / aes128-cbc S2C (non-AEAD) -- mirror.
     * Verifies that key 'E' is skipped (peerKeys.macKeySz==0) while key 'F'
     * is generated for the non-AEAD S2C direction. */
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AssertIntEQ(wolfSSH_SetAlgoListKex(ssh, FPF_KEX_GOOD), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListKey(ssh, FPF_KEY_GOOD), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListCipher(ssh,
            "aes256-gcm@openssh.com,aes128-cbc"), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListMac(ssh,
            "hmac-sha1,hmac-sha2-256"), WS_SUCCESS);
    idx = 0;
    payloadSz = BuildKexInitPayloadFull(
            FPF_KEX_GOOD, FPF_KEY_GOOD,
            "aes256-gcm@openssh.com", /* C2S enc: AEAD */
            "aes128-cbc",             /* S2C enc: non-AEAD */
            "hmac-sha1",              /* C2S MAC: skipped (AEAD) */
            "hmac-sha2-256",          /* S2C MAC: negotiated */
            0, payload, (word32)sizeof(payload));
    (void)wolfSSH_TestDoKexInit(ssh, payload, payloadSz, &idx);
    AssertNotNull(ssh->handshake);

    WMEMSET(ssh->k, 0xAA, WC_SHA256_DIGEST_SIZE);
    ssh->kSz = WC_SHA256_DIGEST_SIZE;
    WMEMSET(ssh->h, 0xBB, WC_SHA256_DIGEST_SIZE);
    ssh->hSz = WC_SHA256_DIGEST_SIZE;
    WMEMCPY(ssh->sessionId, ssh->h, ssh->hSz);
    ssh->sessionIdSz = ssh->hSz;

    AssertIntEQ(wolfSSH_TestGenerateKeys(ssh, ssh->handshake->kexHashId), WS_SUCCESS);

    /* C2S AEAD (server: peerKeys): macKeySz==0, key 'E' skipped. */
    AssertIntEQ(ssh->handshake->peerKeys.macKeySz, 0);
    AssertIntEQ(WMEMCMP(ssh->handshake->peerKeys.macKey, zeros,
                        WC_SHA_DIGEST_SIZE), 0);

    /* S2C hmac-sha2-256 MAC key (server: keys) must be generated. */
    AssertIntEQ(ssh->handshake->keys.macKeySz, WC_SHA256_DIGEST_SIZE);
    AssertTrue(WMEMCMP(ssh->handshake->keys.macKey, zeros,
                       WC_SHA256_DIGEST_SIZE) != 0);

    wolfSSH_free(ssh);

    /* Sub-test D: aes256-gcm C2S (AEAD) / aes256-gcm S2C (AEAD) -- symmetric.
     * Both macKeySz==0; both key 'E' and key 'F' generation skipped.
     * Directly validates the per-direction macKeySz>0 guards in GenerateKeys. */
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AssertIntEQ(wolfSSH_SetAlgoListKex(ssh, FPF_KEX_GOOD), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListKey(ssh, FPF_KEY_GOOD), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListCipher(ssh,
            "aes256-gcm@openssh.com"), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListMac(ssh, "hmac-sha1"), WS_SUCCESS);
    idx = 0;
    payloadSz = BuildKexInitPayloadFull(
            FPF_KEX_GOOD, FPF_KEY_GOOD,
            "aes256-gcm@openssh.com", /* C2S enc: AEAD */
            "aes256-gcm@openssh.com", /* S2C enc: AEAD */
            "hmac-sha1",              /* C2S MAC: skipped (AEAD) */
            "hmac-sha1",              /* S2C MAC: skipped (AEAD) */
            0, payload, (word32)sizeof(payload));
    (void)wolfSSH_TestDoKexInit(ssh, payload, payloadSz, &idx);
    AssertNotNull(ssh->handshake);

    WMEMSET(ssh->k, 0xAA, WC_SHA256_DIGEST_SIZE);
    ssh->kSz = WC_SHA256_DIGEST_SIZE;
    WMEMSET(ssh->h, 0xBB, WC_SHA256_DIGEST_SIZE);
    ssh->hSz = WC_SHA256_DIGEST_SIZE;
    WMEMCPY(ssh->sessionId, ssh->h, ssh->hSz);
    ssh->sessionIdSz = ssh->hSz;

    AssertIntEQ(wolfSSH_TestGenerateKeys(ssh, ssh->handshake->kexHashId), WS_SUCCESS);

    /* C2S AEAD (server: peerKeys): macKeySz==0, key 'E' skipped. */
    AssertIntEQ(ssh->handshake->peerKeys.macKeySz, 0);
    AssertIntEQ(WMEMCMP(ssh->handshake->peerKeys.macKey, zeros,
                        WC_SHA_DIGEST_SIZE), 0);

    /* S2C AEAD (server: keys): macKeySz==0, key 'F' skipped. */
    AssertIntEQ(ssh->handshake->keys.macKeySz, 0);
    AssertIntEQ(WMEMCMP(ssh->handshake->keys.macKey, zeros,
                        WC_SHA_DIGEST_SIZE), 0);

    wolfSSH_free(ssh);
#endif /* !WOLFSSH_NO_AES_GCM */

#ifndef WOLFSSH_NO_CHACHA20_POLY1305
    /* Sub-test E: chacha20-poly1305 both ways. It needs 64 bytes of key, more
     * than one SHA-256 output, no IV, and no MAC key. */
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AssertIntEQ(wolfSSH_SetAlgoListKex(ssh, FPF_KEX_GOOD), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListKey(ssh, FPF_KEY_GOOD), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListCipher(ssh,
            "chacha20-poly1305@openssh.com"), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListMac(ssh, "hmac-sha1"), WS_SUCCESS);
    idx = 0;
    payloadSz = BuildKexInitPayloadFull(
            FPF_KEX_GOOD, FPF_KEY_GOOD,
            "chacha20-poly1305@openssh.com",
            "chacha20-poly1305@openssh.com",
            "hmac-sha1",
            "hmac-sha1",
            0, payload, (word32)sizeof(payload));
    (void)wolfSSH_TestDoKexInit(ssh, payload, payloadSz, &idx);
    AssertNotNull(ssh->handshake);
    AssertIntEQ(ssh->handshake->encryptId, ID_CHACHA20_POLY1305_OPENSSH);
    AssertIntEQ(ssh->handshake->peerEncryptId, ID_CHACHA20_POLY1305_OPENSSH);
    AssertIntEQ(ssh->handshake->aeadMode, 1);
    AssertIntEQ(ssh->handshake->peerAeadMode, 1);
    AssertIntEQ(ssh->handshake->blockSz, MIN_BLOCK_SZ);
    AssertIntEQ(ssh->handshake->macSz, POLY1305_DIGEST_SIZE);
    AssertIntEQ(ssh->handshake->peerMacSz, POLY1305_DIGEST_SIZE);

    WMEMSET(ssh->k, 0xAA, WC_SHA256_DIGEST_SIZE);
    ssh->kSz = WC_SHA256_DIGEST_SIZE;
    WMEMSET(ssh->h, 0xBB, WC_SHA256_DIGEST_SIZE);
    ssh->hSz = WC_SHA256_DIGEST_SIZE;
    WMEMCPY(ssh->sessionId, ssh->h, ssh->hSz);
    ssh->sessionIdSz = ssh->hSz;

    AssertIntEQ(wolfSSH_TestGenerateKeys(ssh, ssh->handshake->kexHashId), WS_SUCCESS);

    AssertIntEQ(ssh->handshake->keys.encKeySz, CHACHA_POLY_KEY_SZ);
    AssertIntEQ(ssh->handshake->peerKeys.encKeySz, CHACHA_POLY_KEY_SZ);
    AssertIntEQ(ssh->handshake->keys.ivSz, 0);
    AssertIntEQ(ssh->handshake->peerKeys.ivSz, 0);
    AssertIntEQ(ssh->handshake->keys.macKeySz, 0);
    AssertIntEQ(ssh->handshake->peerKeys.macKeySz, 0);
    /* The header key half was derived too. */
    AssertTrue(WMEMCMP(ssh->handshake->keys.encKey + CHACHA_MAX_KEY_SZ,
                       zeros, CHACHA_MAX_KEY_SZ) != 0);
    AssertTrue(WMEMCMP(ssh->handshake->peerKeys.encKey + CHACHA_MAX_KEY_SZ,
                       zeros, CHACHA_MAX_KEY_SZ) != 0);

    wolfSSH_free(ssh);
#endif /* !WOLFSSH_NO_CHACHA20_POLY1305 */

    wolfSSH_CTX_free(ctx);
}

#ifndef NO_WOLFSSH_CLIENT
static void TestGenerateKeysSplitClient(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    byte payload[512];
    word32 payloadSz;
    word32 idx;
    byte zeros[AES_256_KEY_SIZE];

    WMEMSET(zeros, 0, sizeof(zeros));

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    AssertNotNull(ctx);

    /* Sub-test A: aes128-cbc C2S / aes256-ctr S2C -- client mapping.
     * Client: C2S->keys (local outgoing), S2C->peerKeys (peer outgoing). */
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AssertIntEQ(wolfSSH_SetAlgoListKex(ssh, FPF_KEX_GOOD), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListKey(ssh, FPF_KEY_GOOD), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListCipher(ssh,
            "aes128-cbc,aes256-ctr"), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListMac(ssh,
            "hmac-sha1,hmac-sha2-256"), WS_SUCCESS);
    idx = 0;
    payloadSz = BuildKexInitPayloadFull(
            FPF_KEX_GOOD, FPF_KEY_GOOD,
            "aes128-cbc",    /* C2S enc */
            "aes256-ctr",    /* S2C enc */
            "hmac-sha1",     /* C2S MAC */
            "hmac-sha2-256", /* S2C MAC */
            0, payload, (word32)sizeof(payload));
    /* DoKexInit's tail calls wolfSSH_SendPacket, which fails because no IO
     * callback is set up. We only care about the handshake state set during parse. */
    (void)wolfSSH_TestDoKexInit(ssh, payload, payloadSz, &idx);
    AssertNotNull(ssh->handshake);

    WMEMSET(ssh->k, 0xAA, WC_SHA256_DIGEST_SIZE);
    ssh->kSz = WC_SHA256_DIGEST_SIZE;
    WMEMSET(ssh->h, 0xBB, WC_SHA256_DIGEST_SIZE);
    ssh->hSz = WC_SHA256_DIGEST_SIZE;
    WMEMCPY(ssh->sessionId, ssh->h, ssh->hSz);
    ssh->sessionIdSz = ssh->hSz;

    AssertIntEQ(wolfSSH_TestGenerateKeys(ssh, ssh->handshake->kexHashId), WS_SUCCESS);

    /* C2S direction (client: keys) -- aes128-cbc + hmac-sha1. */
    AssertIntEQ(ssh->handshake->keys.encKeySz, AES_128_KEY_SIZE);
    AssertTrue(WMEMCMP(ssh->handshake->keys.encKey, zeros,
                       AES_128_KEY_SIZE) != 0);
    AssertIntEQ(ssh->handshake->keys.macKeySz, WC_SHA_DIGEST_SIZE);
    AssertTrue(WMEMCMP(ssh->handshake->keys.macKey, zeros,
                       WC_SHA_DIGEST_SIZE) != 0);

    /* S2C direction (client: peerKeys) -- aes256-ctr + hmac-sha2-256. */
    AssertIntEQ(ssh->handshake->peerKeys.encKeySz, AES_256_KEY_SIZE);
    AssertTrue(WMEMCMP(ssh->handshake->peerKeys.encKey, zeros,
                       AES_256_KEY_SIZE) != 0);
    AssertIntEQ(ssh->handshake->peerKeys.macKeySz, WC_SHA256_DIGEST_SIZE);
    AssertTrue(WMEMCMP(ssh->handshake->peerKeys.macKey, zeros,
                       WC_SHA256_DIGEST_SIZE) != 0);

    /* C2S and S2C enc keys must be independent. */
    AssertTrue(WMEMCMP(ssh->handshake->keys.encKey,
                       ssh->handshake->peerKeys.encKey, AES_128_KEY_SIZE) != 0);

    wolfSSH_free(ssh);

#ifndef WOLFSSH_NO_AES_GCM
    /* Sub-test B: aes128-cbc C2S (non-AEAD) / aes256-gcm S2C (AEAD) -- client.
     * keys.macKeySz must be set; peerKeys.macKeySz must be 0 (AEAD, no MAC). */
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AssertIntEQ(wolfSSH_SetAlgoListKex(ssh, FPF_KEX_GOOD), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListKey(ssh, FPF_KEY_GOOD), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListCipher(ssh,
            "aes128-cbc,aes256-gcm@openssh.com"), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListMac(ssh,
            "hmac-sha1,hmac-sha2-256"), WS_SUCCESS);
    idx = 0;
    payloadSz = BuildKexInitPayloadFull(
            FPF_KEX_GOOD, FPF_KEY_GOOD,
            "aes128-cbc",             /* C2S enc: non-AEAD */
            "aes256-gcm@openssh.com", /* S2C enc: AEAD */
            "hmac-sha1",              /* C2S MAC */
            "hmac-sha2-256",          /* S2C MAC: skipped */
            0, payload, (word32)sizeof(payload));
    /* DoKexInit's tail calls wolfSSH_SendPacket, which fails because no IO
     * callback is set up. We only care about the handshake state set during parse. */
    (void)wolfSSH_TestDoKexInit(ssh, payload, payloadSz, &idx);
    AssertNotNull(ssh->handshake);

    WMEMSET(ssh->k, 0xAA, WC_SHA256_DIGEST_SIZE);
    ssh->kSz = WC_SHA256_DIGEST_SIZE;
    WMEMSET(ssh->h, 0xBB, WC_SHA256_DIGEST_SIZE);
    ssh->hSz = WC_SHA256_DIGEST_SIZE;
    WMEMCPY(ssh->sessionId, ssh->h, ssh->hSz);
    ssh->sessionIdSz = ssh->hSz;

    AssertIntEQ(wolfSSH_TestGenerateKeys(ssh, ssh->handshake->kexHashId), WS_SUCCESS);

    /* C2S hmac-sha1 MAC key (client: keys) must be generated. */
    AssertIntEQ(ssh->handshake->keys.macKeySz, WC_SHA_DIGEST_SIZE);
    AssertTrue(WMEMCMP(ssh->handshake->keys.macKey, zeros,
                       WC_SHA_DIGEST_SIZE) != 0);

    /* S2C AEAD (client: peerKeys): macKeySz==0, macKey stays all-zero. */
    AssertIntEQ(ssh->handshake->peerKeys.macKeySz, 0);
    AssertIntEQ(WMEMCMP(ssh->handshake->peerKeys.macKey, zeros,
                        WC_SHA_DIGEST_SIZE), 0);

    wolfSSH_free(ssh);

    /* Sub-test C: aes256-gcm C2S (AEAD) / aes128-cbc S2C (non-AEAD) -- mirror.
     * Client: C2S->keys (local outgoing), S2C->peerKeys (peer outgoing).
     * Verifies key 'E' skipped (keys.macKeySz==0) and key 'F' generated. */
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AssertIntEQ(wolfSSH_SetAlgoListKex(ssh, FPF_KEX_GOOD), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListKey(ssh, FPF_KEY_GOOD), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListCipher(ssh,
            "aes256-gcm@openssh.com,aes128-cbc"), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListMac(ssh,
            "hmac-sha1,hmac-sha2-256"), WS_SUCCESS);
    idx = 0;
    payloadSz = BuildKexInitPayloadFull(
            FPF_KEX_GOOD, FPF_KEY_GOOD,
            "aes256-gcm@openssh.com", /* C2S enc: AEAD */
            "aes128-cbc",             /* S2C enc: non-AEAD */
            "hmac-sha1",              /* C2S MAC: skipped (AEAD) */
            "hmac-sha2-256",          /* S2C MAC: negotiated */
            0, payload, (word32)sizeof(payload));
    (void)wolfSSH_TestDoKexInit(ssh, payload, payloadSz, &idx);
    AssertNotNull(ssh->handshake);

    WMEMSET(ssh->k, 0xAA, WC_SHA256_DIGEST_SIZE);
    ssh->kSz = WC_SHA256_DIGEST_SIZE;
    WMEMSET(ssh->h, 0xBB, WC_SHA256_DIGEST_SIZE);
    ssh->hSz = WC_SHA256_DIGEST_SIZE;
    WMEMCPY(ssh->sessionId, ssh->h, ssh->hSz);
    ssh->sessionIdSz = ssh->hSz;

    AssertIntEQ(wolfSSH_TestGenerateKeys(ssh, ssh->handshake->kexHashId), WS_SUCCESS);

    /* C2S AEAD (client: keys): macKeySz==0, key 'E' skipped. */
    AssertIntEQ(ssh->handshake->keys.macKeySz, 0);
    AssertIntEQ(WMEMCMP(ssh->handshake->keys.macKey, zeros,
                        WC_SHA_DIGEST_SIZE), 0);

    /* S2C hmac-sha2-256 MAC key (client: peerKeys) must be generated. */
    AssertIntEQ(ssh->handshake->peerKeys.macKeySz, WC_SHA256_DIGEST_SIZE);
    AssertTrue(WMEMCMP(ssh->handshake->peerKeys.macKey, zeros,
                       WC_SHA256_DIGEST_SIZE) != 0);

    wolfSSH_free(ssh);

    /* Sub-test D: aes256-gcm C2S (AEAD) / aes256-gcm S2C (AEAD) -- symmetric.
     * Both macKeySz==0; both key 'E' and key 'F' generation skipped. */
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AssertIntEQ(wolfSSH_SetAlgoListKex(ssh, FPF_KEX_GOOD), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListKey(ssh, FPF_KEY_GOOD), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListCipher(ssh,
            "aes256-gcm@openssh.com"), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListMac(ssh, "hmac-sha1"), WS_SUCCESS);
    idx = 0;
    payloadSz = BuildKexInitPayloadFull(
            FPF_KEX_GOOD, FPF_KEY_GOOD,
            "aes256-gcm@openssh.com", /* C2S enc: AEAD */
            "aes256-gcm@openssh.com", /* S2C enc: AEAD */
            "hmac-sha1",              /* C2S MAC: skipped (AEAD) */
            "hmac-sha1",              /* S2C MAC: skipped (AEAD) */
            0, payload, (word32)sizeof(payload));
    (void)wolfSSH_TestDoKexInit(ssh, payload, payloadSz, &idx);
    AssertNotNull(ssh->handshake);

    WMEMSET(ssh->k, 0xAA, WC_SHA256_DIGEST_SIZE);
    ssh->kSz = WC_SHA256_DIGEST_SIZE;
    WMEMSET(ssh->h, 0xBB, WC_SHA256_DIGEST_SIZE);
    ssh->hSz = WC_SHA256_DIGEST_SIZE;
    WMEMCPY(ssh->sessionId, ssh->h, ssh->hSz);
    ssh->sessionIdSz = ssh->hSz;

    AssertIntEQ(wolfSSH_TestGenerateKeys(ssh, ssh->handshake->kexHashId), WS_SUCCESS);

    /* C2S AEAD (client: keys): macKeySz==0, key 'E' skipped. */
    AssertIntEQ(ssh->handshake->keys.macKeySz, 0);
    AssertIntEQ(WMEMCMP(ssh->handshake->keys.macKey, zeros,
                        WC_SHA_DIGEST_SIZE), 0);

    /* S2C AEAD (client: peerKeys): macKeySz==0, key 'F' skipped. */
    AssertIntEQ(ssh->handshake->peerKeys.macKeySz, 0);
    AssertIntEQ(WMEMCMP(ssh->handshake->peerKeys.macKey, zeros,
                        WC_SHA_DIGEST_SIZE), 0);

    wolfSSH_free(ssh);
#endif /* !WOLFSSH_NO_AES_GCM */

    wolfSSH_CTX_free(ctx);
}
#endif /* !NO_WOLFSSH_CLIENT */
static void TestDoNewKeys(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    byte payload[512];
    word32 payloadSz;
    word32 idx;
    byte expectedPeerEncryptId;
    byte expectedPeerMacId;
    byte expectedPeerAeadMode;
    Keys savedPeerKeys;

    /* Sub-test A: aes128-cbc C2S / aes256-ctr S2C -- non-AEAD both dirs.
     * After DoNewKeys on the server, ssh->peer* must reflect the C2S (peer
     * outgoing) direction, not the S2C (local outgoing) direction. */
    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    AssertNotNull(ctx);
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AssertIntEQ(wolfSSH_SetAlgoListKex(ssh, FPF_KEX_GOOD), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListKey(ssh, FPF_KEY_GOOD), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListCipher(ssh,
            "aes128-cbc,aes256-ctr"), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListMac(ssh,
            "hmac-sha1,hmac-sha2-256"), WS_SUCCESS);
    idx = 0;
    payloadSz = BuildKexInitPayloadFull(
            FPF_KEX_GOOD, FPF_KEY_GOOD,
            "aes128-cbc",    /* C2S enc */
            "aes256-ctr",    /* S2C enc */
            "hmac-sha1",     /* C2S MAC */
            "hmac-sha2-256", /* S2C MAC */
            0, payload, (word32)sizeof(payload));
    (void)wolfSSH_TestDoKexInit(ssh, payload, payloadSz, &idx);
    AssertNotNull(ssh->handshake);

    WMEMSET(ssh->k, 0xAA, WC_SHA256_DIGEST_SIZE);
    ssh->kSz = WC_SHA256_DIGEST_SIZE;
    WMEMSET(ssh->h, 0xBB, WC_SHA256_DIGEST_SIZE);
    ssh->hSz = WC_SHA256_DIGEST_SIZE;
    WMEMCPY(ssh->sessionId, ssh->h, ssh->hSz);
    ssh->sessionIdSz = ssh->hSz;

    AssertIntEQ(wolfSSH_TestGenerateKeys(ssh, ssh->handshake->kexHashId), WS_SUCCESS);

    /* Capture expected values before DoNewKeys frees handshake. */
    expectedPeerEncryptId = ssh->handshake->peerEncryptId;
    expectedPeerMacId     = ssh->handshake->peerMacId;
    expectedPeerAeadMode  = ssh->handshake->peerAeadMode;
    AssertIntEQ(expectedPeerAeadMode, 0); /* non-AEAD C2S */
    WMEMCPY(&savedPeerKeys, &ssh->handshake->peerKeys, sizeof(Keys));

    /* Peer has sent NewKeys; self has already sent its own (not keying). */
    ssh->isKeying = WOLFSSH_PEER_IS_KEYING;
    AssertIntEQ(wolfSSH_TestDoNewKeys(ssh, NULL, 0, NULL), WS_SUCCESS);

    /* handshake freed by DoNewKeys. */
    AssertTrue(ssh->handshake == NULL);

    /* ssh->peer* must reflect C2S direction, not S2C. */
    AssertIntEQ(ssh->peerEncryptId, expectedPeerEncryptId);
    AssertIntEQ(ssh->peerMacId,     expectedPeerMacId);
    AssertIntEQ(ssh->peerAeadMode,  0);
    AssertTrue(WMEMCMP(&ssh->peerKeys, &savedPeerKeys, sizeof(Keys)) == 0);

    /* Cipher lifecycle: DoNewKeys must init and key the decrypt cipher and
     * record its type, so wolfSSH_free()'s CipherClear frees exactly one
     * initialized AES context (aes128-cbc, non-AEAD). */
    AssertIntEQ(ssh->decryptCipher.isInit, 1);
    AssertIntEQ(ssh->decryptCipher.cipherType, expectedPeerEncryptId);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);

#ifndef WOLFSSH_NO_AES_GCM
    /* Sub-test B: aes256-gcm C2S (AEAD) / aes128-cbc S2C (non-AEAD).
     * Verifies peerAeadMode==1 (C2S AEAD) rather than 0 (S2C non-AEAD),
     * catching any regression back to handshake->aeadMode (S2C direction). */
    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    AssertNotNull(ctx);
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AssertIntEQ(wolfSSH_SetAlgoListKex(ssh, FPF_KEX_GOOD), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListKey(ssh, FPF_KEY_GOOD), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListCipher(ssh,
            "aes256-gcm@openssh.com,aes128-cbc"), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListMac(ssh,
            "hmac-sha1,hmac-sha2-256"), WS_SUCCESS);
    idx = 0;
    payloadSz = BuildKexInitPayloadFull(
            FPF_KEX_GOOD, FPF_KEY_GOOD,
            "aes256-gcm@openssh.com", /* C2S enc: AEAD */
            "aes128-cbc",             /* S2C enc: non-AEAD */
            "hmac-sha1",              /* C2S MAC: skipped (AEAD) */
            "hmac-sha2-256",          /* S2C MAC: negotiated */
            0, payload, (word32)sizeof(payload));
    (void)wolfSSH_TestDoKexInit(ssh, payload, payloadSz, &idx);
    AssertNotNull(ssh->handshake);

    WMEMSET(ssh->k, 0xAA, WC_SHA256_DIGEST_SIZE);
    ssh->kSz = WC_SHA256_DIGEST_SIZE;
    WMEMSET(ssh->h, 0xBB, WC_SHA256_DIGEST_SIZE);
    ssh->hSz = WC_SHA256_DIGEST_SIZE;
    WMEMCPY(ssh->sessionId, ssh->h, ssh->hSz);
    ssh->sessionIdSz = ssh->hSz;

    AssertIntEQ(wolfSSH_TestGenerateKeys(ssh, ssh->handshake->kexHashId), WS_SUCCESS);

    expectedPeerEncryptId = ssh->handshake->peerEncryptId;
    expectedPeerMacId     = ssh->handshake->peerMacId;
    expectedPeerAeadMode  = ssh->handshake->peerAeadMode;
    AssertIntEQ(expectedPeerAeadMode, 1); /* AEAD C2S */
    WMEMCPY(&savedPeerKeys, &ssh->handshake->peerKeys, sizeof(Keys));

    ssh->isKeying = WOLFSSH_PEER_IS_KEYING;
    AssertIntEQ(wolfSSH_TestDoNewKeys(ssh, NULL, 0, NULL), WS_SUCCESS);

    AssertTrue(ssh->handshake == NULL);

    AssertIntEQ(ssh->peerEncryptId, expectedPeerEncryptId);
    AssertIntEQ(ssh->peerMacId,     expectedPeerMacId);
    AssertIntEQ(ssh->peerAeadMode,  1); /* must be C2S AEAD, not S2C non-AEAD */
    AssertTrue(WMEMCMP(&ssh->peerKeys, &savedPeerKeys, sizeof(Keys)) == 0);

    /* Cipher lifecycle for the AEAD path: aes256-gcm decrypt cipher inited
     * and typed. */
    AssertIntEQ(ssh->decryptCipher.isInit, 1);
    AssertIntEQ(ssh->decryptCipher.cipherType, expectedPeerEncryptId);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
#endif /* !WOLFSSH_NO_AES_GCM */

    /* Sub-test C: client mirror of A -- aes128-cbc C2S / aes256-ctr S2C.
     * Client: C2S->keys (local), S2C->peerKeys (peer).  After DoNewKeys,
     * ssh->peer* must reflect the S2C (server outgoing) direction. */
    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    AssertNotNull(ctx);
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AssertIntEQ(wolfSSH_SetAlgoListKex(ssh, FPF_KEX_GOOD), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListKey(ssh, FPF_KEY_GOOD), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListCipher(ssh,
            "aes128-cbc,aes256-ctr"), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListMac(ssh,
            "hmac-sha1,hmac-sha2-256"), WS_SUCCESS);
    idx = 0;
    payloadSz = BuildKexInitPayloadFull(
            FPF_KEX_GOOD, FPF_KEY_GOOD,
            "aes128-cbc",    /* C2S enc */
            "aes256-ctr",    /* S2C enc */
            "hmac-sha1",     /* C2S MAC */
            "hmac-sha2-256", /* S2C MAC */
            0, payload, (word32)sizeof(payload));
    (void)wolfSSH_TestDoKexInit(ssh, payload, payloadSz, &idx);
    AssertNotNull(ssh->handshake);

    WMEMSET(ssh->k, 0xAA, WC_SHA256_DIGEST_SIZE);
    ssh->kSz = WC_SHA256_DIGEST_SIZE;
    WMEMSET(ssh->h, 0xBB, WC_SHA256_DIGEST_SIZE);
    ssh->hSz = WC_SHA256_DIGEST_SIZE;
    WMEMCPY(ssh->sessionId, ssh->h, ssh->hSz);
    ssh->sessionIdSz = ssh->hSz;

    AssertIntEQ(wolfSSH_TestGenerateKeys(ssh, ssh->handshake->kexHashId), WS_SUCCESS);

    /* Capture expected values before DoNewKeys frees handshake. */
    expectedPeerEncryptId = ssh->handshake->peerEncryptId; /* S2C on client */
    expectedPeerMacId     = ssh->handshake->peerMacId;
    expectedPeerAeadMode  = ssh->handshake->peerAeadMode;
    AssertIntEQ(expectedPeerAeadMode, 0); /* non-AEAD S2C */
    WMEMCPY(&savedPeerKeys, &ssh->handshake->peerKeys, sizeof(Keys));

    ssh->isKeying = WOLFSSH_PEER_IS_KEYING;
    AssertIntEQ(wolfSSH_TestDoNewKeys(ssh, NULL, 0, NULL), WS_SUCCESS);

    AssertTrue(ssh->handshake == NULL);

    /* ssh->peer* must reflect S2C direction, not C2S. */
    AssertIntEQ(ssh->peerEncryptId, expectedPeerEncryptId);
    AssertIntEQ(ssh->peerMacId,     expectedPeerMacId);
    AssertIntEQ(ssh->peerAeadMode,  0);
    AssertTrue(WMEMCMP(&ssh->peerKeys, &savedPeerKeys, sizeof(Keys)) == 0);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);

#ifndef WOLFSSH_NO_AES_GCM
    /* Sub-test D: client mirror of B -- aes128-cbc C2S (non-AEAD) /
     * aes256-gcm S2C (AEAD).  Verifies peerAeadMode==1 (S2C AEAD) rather
     * than 0 (C2S non-AEAD), catching regression to handshake->aeadMode. */
    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    AssertNotNull(ctx);
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AssertIntEQ(wolfSSH_SetAlgoListKex(ssh, FPF_KEX_GOOD), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListKey(ssh, FPF_KEY_GOOD), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListCipher(ssh,
            "aes128-cbc,aes256-gcm@openssh.com"), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListMac(ssh,
            "hmac-sha1,hmac-sha2-256"), WS_SUCCESS);
    idx = 0;
    payloadSz = BuildKexInitPayloadFull(
            FPF_KEX_GOOD, FPF_KEY_GOOD,
            "aes128-cbc",             /* C2S enc: non-AEAD */
            "aes256-gcm@openssh.com", /* S2C enc: AEAD */
            "hmac-sha1",              /* C2S MAC: negotiated */
            "hmac-sha2-256",          /* S2C MAC: skipped (AEAD) */
            0, payload, (word32)sizeof(payload));
    (void)wolfSSH_TestDoKexInit(ssh, payload, payloadSz, &idx);
    AssertNotNull(ssh->handshake);

    WMEMSET(ssh->k, 0xAA, WC_SHA256_DIGEST_SIZE);
    ssh->kSz = WC_SHA256_DIGEST_SIZE;
    WMEMSET(ssh->h, 0xBB, WC_SHA256_DIGEST_SIZE);
    ssh->hSz = WC_SHA256_DIGEST_SIZE;
    WMEMCPY(ssh->sessionId, ssh->h, ssh->hSz);
    ssh->sessionIdSz = ssh->hSz;

    AssertIntEQ(wolfSSH_TestGenerateKeys(ssh, ssh->handshake->kexHashId), WS_SUCCESS);

    expectedPeerEncryptId = ssh->handshake->peerEncryptId;
    expectedPeerMacId     = ssh->handshake->peerMacId;
    expectedPeerAeadMode  = ssh->handshake->peerAeadMode;
    AssertIntEQ(expectedPeerAeadMode, 1); /* AEAD S2C */
    WMEMCPY(&savedPeerKeys, &ssh->handshake->peerKeys, sizeof(Keys));

    ssh->isKeying = WOLFSSH_PEER_IS_KEYING;
    /* Exercise the len != 0 rejection while handshake is still allocated,
     * so the guard is reached and not short-circuited by handshake == NULL. */
    AssertIntEQ(wolfSSH_TestDoNewKeys(ssh, NULL, 1, NULL), WS_BAD_ARGUMENT);
    AssertNotNull(ssh->handshake);
    AssertIntEQ(wolfSSH_TestDoNewKeys(ssh, NULL, 0, NULL), WS_SUCCESS);

    AssertTrue(ssh->handshake == NULL);

    AssertIntEQ(ssh->peerEncryptId, expectedPeerEncryptId);
    AssertIntEQ(ssh->peerMacId,     expectedPeerMacId);
    AssertIntEQ(ssh->peerAeadMode,  1); /* must be S2C AEAD, not C2S non-AEAD */
    AssertTrue(WMEMCMP(&ssh->peerKeys, &savedPeerKeys, sizeof(Keys)) == 0);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
#endif /* !WOLFSSH_NO_AES_GCM */

    /* Sub-test E: SELF_IS_KEYING guard - DoNewKeys must return
     * WS_INVALID_STATE_E when the local side has not yet sent its own
     * NEWKEYS (WOLFSSH_SELF_IS_KEYING still set). */
    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    AssertNotNull(ctx);
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);
    AssertIntEQ(wolfSSH_SetAlgoListKex(ssh, FPF_KEX_GOOD), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListKey(ssh, FPF_KEY_GOOD), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListCipher(ssh,
            "aes128-cbc,aes256-ctr"), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListMac(ssh,
            "hmac-sha1,hmac-sha2-256"), WS_SUCCESS);
    idx = 0;
    payloadSz = BuildKexInitPayloadFull(
            FPF_KEX_GOOD, FPF_KEY_GOOD,
            "aes128-cbc",    /* C2S enc */
            "aes256-ctr",    /* S2C enc */
            "hmac-sha1",     /* C2S MAC */
            "hmac-sha2-256", /* S2C MAC */
            0, payload, (word32)sizeof(payload));
    (void)wolfSSH_TestDoKexInit(ssh, payload, payloadSz, &idx);
    AssertNotNull(ssh->handshake);

    /* peer has sent NEWKEYS but local NEWKEYS not yet sent.
     * Key-material setup (k, h, sessionId, GenerateKeys) is intentionally
     * absent - SELF_IS_KEYING must fire before key derivation reads those fields. */
    ssh->isKeying = WOLFSSH_SELF_IS_KEYING | WOLFSSH_PEER_IS_KEYING;
    AssertIntEQ(wolfSSH_TestDoNewKeys(ssh, NULL, 0, NULL), WS_INVALID_STATE_E);

    /* DoNewKeys bailed before cleanup - handshake must still be allocated. */
    AssertNotNull(ssh->handshake);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);

    /* Sub-test F: never-keyed free. A session that never reached NEWKEYS has
     * uninitialized cipher contexts (isInit == 0); wolfSSH_free() must run
     * clean without calling wc_AesFree() on them. Locks in the uninitialized-
     * free behavior this PR's CipherClear guard fixes (best observed under
     * valgrind/ASan). */
    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    AssertNotNull(ctx);
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);

    AssertIntEQ(ssh->encryptCipher.isInit, 0);
    AssertIntEQ(ssh->decryptCipher.isInit, 0);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}

#endif /* AES_CBC + AES_CTR + HMAC guards */

/* DoKexInit's PEER_IS_KEYING guard must return WS_INVALID_STATE_E when a
 * second SSH_MSG_KEXINIT arrives while a key exchange is already in progress,
 * preventing HandshakeInfo corruption if the outer IsMessageAllowed filter
 * were ever bypassed. */
static void TestDoKexInitRejectsWhenPeerIsKeying(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    byte payload[768]; /* KEXINIT with the default cipher and MAC lists */
    word32 payloadSz;
    word32 idx = 0;

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    AssertNotNull(ctx);

    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);

    AssertIntEQ(wolfSSH_SetAlgoListKex(ssh, FPF_KEX_GOOD), WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListKey(ssh, FPF_KEY_GOOD), WS_SUCCESS);

    payloadSz = BuildKexInitPayload(ssh, FPF_KEX_GOOD, FPF_KEY_GOOD, 0,
            payload, (word32)sizeof(payload));

    ssh->isKeying |= WOLFSSH_PEER_IS_KEYING;

    AssertIntEQ(wolfSSH_TestDoKexInit(ssh, payload, payloadSz, &idx),
            WS_INVALID_STATE_E);
    /* wolfSSH_new pre-allocates handshake; DoKexInit must not free it on
     * early return, so the ongoing key-exchange state is preserved. */
    AssertNotNull(ssh->handshake);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}


#endif /* first_packet_follows coverage guard */

#if !defined(WOLFSSH_NO_ECDH_SHA2_NISTP256) && !defined(WOLFSSH_NO_RSA)

/* ---- Strict KEX marker negotiation (CVE-2023-48795) ---- */

#define SK_OPENSSH_S "kex-strict-s-v00@openssh.com"
#define SK_OPENSSH_C "kex-strict-c-v00@openssh.com"
#define SK_DRAFT_S   "kex-strict-s"
#define SK_DRAFT_C   "kex-strict-c"

typedef struct {
    const char* description;
    const char* peerKexList; /* what the peer put in its KEXINIT */
    byte side;               /* endpoint under test */
    byte sendStrictKex;      /* local opt-in */
    byte rekey;              /* pretend a session id is already established */
    byte expectStrictKexEnabled;
} StrictKexMarkerCase;

static const StrictKexMarkerCase strictKexMarkerCases[] = {
    /* A peer that says nothing leaves the mitigation off. */
    { "no marker",
      REGRESS_KEXINIT_KEX_ALGO, WOLFSSH_ENDPOINT_SERVER, 1, 0, 0 },

    /* Deployed OpenSSH only ever sends the -v00@openssh.com spelling, so
     * accepting it is what makes the mitigation work against a real peer. */
    { "openssh marker only",
      REGRESS_KEXINIT_KEX_ALGO "," SK_OPENSSH_C,
      WOLFSSH_ENDPOINT_SERVER, 1, 0, 1 },

    /* draft-miller-sshm-strict-kex names it without the vendor suffix. */
    { "draft marker only",
      REGRESS_KEXINIT_KEX_ALGO "," SK_DRAFT_C,
      WOLFSSH_ENDPOINT_SERVER, 1, 0, 1 },

    { "both spellings",
      REGRESS_KEXINIT_KEX_ALGO "," SK_OPENSSH_C "," SK_DRAFT_C,
      WOLFSSH_ENDPOINT_SERVER, 1, 0, 1 },

    /* The marker is directional. A server must ignore the server-side
     * names, which are its own to send, not the client's. */
    { "server-side names from a client",
      REGRESS_KEXINIT_KEX_ALGO "," SK_OPENSSH_S "," SK_DRAFT_S,
      WOLFSSH_ENDPOINT_SERVER, 1, 0, 0 },

    /* Both sides have to ask for it. */
    { "peer asks, local opted out",
      REGRESS_KEXINIT_KEX_ALGO "," SK_OPENSSH_C,
      WOLFSSH_ENDPOINT_SERVER, 0, 0, 0 },

    /* draft-miller-sshm-strict-kex: the marker is meaningful only in the
     * first KEXINIT, and a rekey carrying it must not turn anything on. */
    { "marker in a rekey KEXINIT",
      REGRESS_KEXINIT_KEX_ALGO "," SK_OPENSSH_C "," SK_DRAFT_C,
      WOLFSSH_ENDPOINT_SERVER, 1, 1, 0 },

    /* The client side of the same negotiation. */
    { "client sees openssh marker",
      REGRESS_KEXINIT_KEX_ALGO "," SK_OPENSSH_S,
      WOLFSSH_ENDPOINT_CLIENT, 1, 0, 1 },
    { "client sees draft marker",
      REGRESS_KEXINIT_KEX_ALGO "," SK_DRAFT_S,
      WOLFSSH_ENDPOINT_CLIENT, 1, 0, 1 },
    { "client-side names from a server",
      REGRESS_KEXINIT_KEX_ALGO "," SK_OPENSSH_C "," SK_DRAFT_C,
      WOLFSSH_ENDPOINT_CLIENT, 1, 0, 0 },
};

static void RunStrictKexMarkerCase(const StrictKexMarkerCase* tc)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    byte payload[768];
    word32 payloadSz;
    word32 idx = 0;

    ctx = wolfSSH_CTX_new(tc->side, NULL);
    AssertNotNull(ctx);

    AssertIntEQ(wolfSSH_CTX_SetStrictKex(ctx, tc->sendStrictKex),
            WS_SUCCESS);

    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);

    AssertIntEQ(wolfSSH_SetAlgoListKex(ssh, REGRESS_KEXINIT_KEX_ALGO),
            WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListKey(ssh, REGRESS_KEXINIT_KEY_ALGO),
            WS_SUCCESS);

    if (tc->rekey) {
        /* DoKexInit reads a non-empty session id as "this is a rekey". */
        WMEMSET(ssh->sessionId, 0x5A, WC_SHA256_DIGEST_SIZE);
        ssh->sessionIdSz = WC_SHA256_DIGEST_SIZE;
    }

    payloadSz = BuildKexInitPayload(ssh, tc->peerKexList,
            REGRESS_KEXINIT_KEY_ALGO, 0,
            payload, (word32)sizeof(payload));

    /* DoKexInit's tail hashes and answers the KEXINIT, which fails on a
     * stripped-down WOLFSSH with no host key loaded. Only the negotiation
     * this test asserts on happens before that. */
    (void)wolfSSH_TestDoKexInit(ssh, payload, payloadSz, &idx);

    /* kexId is set just ahead of the marker check, so this shows it ran. */
    if (ssh->kexId != ID_ECDH_SHA2_NISTP256) {
        Fail(("kexId == ID_ECDH_SHA2_NISTP256 (%s)", tc->description),
             ("%u", ssh->kexId));
    }
    if (ssh->useStrictKex != tc->expectStrictKexEnabled) {
        Fail(("useStrictKex == %u (%s)",
                    tc->expectStrictKexEnabled, tc->description),
             ("%u", ssh->useStrictKex));
    }

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}

static void TestStrictKexMarkerNegotiation(void)
{
    word32 i;

    for (i = 0; i < (word32)(sizeof(strictKexMarkerCases) /
            sizeof(strictKexMarkerCases[0])); i++) {
        RunStrictKexMarkerCase(&strictKexMarkerCases[i]);
    }
}

/* A rekey must not clear a mitigation the initial KEX turned on, either. */
static void TestStrictKexSurvivesRekeyKexInit(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
    byte payload[768];
    word32 payloadSz;
    word32 idx = 0;

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    AssertNotNull(ctx);

    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);

    AssertIntEQ(wolfSSH_SetAlgoListKex(ssh, REGRESS_KEXINIT_KEX_ALGO),
            WS_SUCCESS);
    AssertIntEQ(wolfSSH_SetAlgoListKey(ssh, REGRESS_KEXINIT_KEY_ALGO),
            WS_SUCCESS);

    /* Established session, strict KEX already negotiated. */
    WMEMSET(ssh->sessionId, 0x5A, WC_SHA256_DIGEST_SIZE);
    ssh->sessionIdSz = WC_SHA256_DIGEST_SIZE;
    ssh->useStrictKex = 1;

    /* A rekey KEXINIT that no longer carries the marker, which is what a
     * conforming peer sends. */
    payloadSz = BuildKexInitPayload(ssh, REGRESS_KEXINIT_KEX_ALGO,
            REGRESS_KEXINIT_KEY_ALGO, 0,
            payload, (word32)sizeof(payload));
    (void)wolfSSH_TestDoKexInit(ssh, payload, payloadSz, &idx);

    AssertIntEQ(ssh->kexId, ID_ECDH_SHA2_NISTP256);
    AssertIntEQ(ssh->useStrictKex, 1);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}

#endif /* strict KEX marker guard */



/* The wolfssh -p option: a port that is not wholly a number in 1..65535 is
 * rejected, not wrapped into a different port, and leaves *port alone. */
static void TestClientParsePort(void)
{
    static const char* bad[] = {
        "70000", "65536", "0", "-1", "abc", "", "22x", "99999999999999999999"
    };
    word16 port;
    word32 i;

    port = 22;
    AssertIntEQ(ClientParsePort("2222", &port), WS_SUCCESS);
    AssertIntEQ(port, 2222);
    AssertIntEQ(ClientParsePort("65535", &port), WS_SUCCESS);
    AssertIntEQ(port, 65535);
    AssertIntEQ(ClientParsePort("1", &port), WS_SUCCESS);
    AssertIntEQ(port, 1);

    for (i = 0; i < (word32)(sizeof(bad) / sizeof(bad[0])); i++) {
        port = 22;
        AssertIntEQ(ClientParsePort(bad[i], &port), WS_BAD_ARGUMENT);
        AssertIntEQ(port, 22);
    }

    AssertIntEQ(ClientParsePort(NULL, &port), WS_BAD_ARGUMENT);
    AssertIntEQ(ClientParsePort("22", NULL), WS_BAD_ARGUMENT);
}

/* Regression coverage for issue 5575: the documented ssh://hostname form must
 * set the hostname even without an explicit port, and a malformed destination
 * with no host text must leave the hostname unset so the client can reject it.
 */
static void TestClientParseDestination(void)
{
    char* user;
    char* hostname;
    word16 port;

    /* ssh:// without an explicit port: hostname set, default port kept. */
    user = NULL; hostname = NULL; port = 22;
    AssertIntEQ(ClientParseDestination("ssh://127.0.0.1",
                &user, &hostname, &port), WS_SUCCESS);
    AssertNotNull(hostname);
    AssertIntEQ(WSTRCMP(hostname, "127.0.0.1"), 0);
    AssertIntEQ(port, 22);
    AssertTrue(user == NULL);
    WFREE(hostname, NULL, 0);

    /* ssh://user@host without a port: user and hostname set, default port. */
    user = NULL; hostname = NULL; port = 22;
    AssertIntEQ(ClientParseDestination("ssh://tester@127.0.0.1",
                &user, &hostname, &port), WS_SUCCESS);
    AssertNotNull(user);
    AssertIntEQ(WSTRCMP(user, "tester"), 0);
    AssertNotNull(hostname);
    AssertIntEQ(WSTRCMP(hostname, "127.0.0.1"), 0);
    AssertIntEQ(port, 22);
    WFREE(user, NULL, 0);
    WFREE(hostname, NULL, 0);

    /* ssh://host:port: explicit port parsed. */
    user = NULL; hostname = NULL; port = 22;
    AssertIntEQ(ClientParseDestination("ssh://127.0.0.1:2222",
                &user, &hostname, &port), WS_SUCCESS);
    AssertNotNull(hostname);
    AssertIntEQ(WSTRCMP(hostname, "127.0.0.1"), 0);
    AssertIntEQ(port, 2222);
    AssertTrue(user == NULL);
    WFREE(hostname, NULL, 0);

    /* ssh://user@host:port: all parts parsed. */
    user = NULL; hostname = NULL; port = 22;
    AssertIntEQ(ClientParseDestination("ssh://tester@127.0.0.1:2222",
                &user, &hostname, &port), WS_SUCCESS);
    AssertNotNull(user);
    AssertIntEQ(WSTRCMP(user, "tester"), 0);
    AssertNotNull(hostname);
    AssertIntEQ(WSTRCMP(hostname, "127.0.0.1"), 0);
    AssertIntEQ(port, 2222);
    WFREE(user, NULL, 0);
    WFREE(hostname, NULL, 0);

    /* Plain (non-URI) hostname. */
    user = NULL; hostname = NULL; port = 22;
    AssertIntEQ(ClientParseDestination("127.0.0.1",
                &user, &hostname, &port), WS_SUCCESS);
    AssertNotNull(hostname);
    AssertIntEQ(WSTRCMP(hostname, "127.0.0.1"), 0);
    AssertIntEQ(port, 22);
    AssertTrue(user == NULL);
    WFREE(hostname, NULL, 0);

    /* Plain (non-URI) user@hostname. */
    user = NULL; hostname = NULL; port = 22;
    AssertIntEQ(ClientParseDestination("tester@127.0.0.1",
                &user, &hostname, &port), WS_SUCCESS);
    AssertNotNull(user);
    AssertIntEQ(WSTRCMP(user, "tester"), 0);
    AssertNotNull(hostname);
    AssertIntEQ(WSTRCMP(hostname, "127.0.0.1"), 0);
    AssertIntEQ(port, 22);
    WFREE(user, NULL, 0);
    WFREE(hostname, NULL, 0);

    /* Malformed URI with no host text: hostname stays unset. */
    user = NULL; hostname = NULL; port = 22;
    AssertIntEQ(ClientParseDestination("ssh://",
                &user, &hostname, &port), WS_SUCCESS);
    AssertTrue(hostname == NULL);
    AssertTrue(user == NULL);

    /* Malformed URI with a user but no host text: user set, hostname unset. */
    user = NULL; hostname = NULL; port = 22;
    AssertIntEQ(ClientParseDestination("ssh://tester@",
                &user, &hostname, &port), WS_SUCCESS);
    AssertNotNull(user);
    AssertIntEQ(WSTRCMP(user, "tester"), 0);
    AssertTrue(hostname == NULL);
    WFREE(user, NULL, 0);

    /* A pre-seeded user (as config_init_default does from $USER) is freed and
     * replaced when the destination carries its own user. */
    hostname = NULL; port = 22;
    user = (char*)WMALLOC(WSTRLEN("seeded") + 1, NULL, 0);
    AssertNotNull(user);
    WMEMCPY(user, "seeded", WSTRLEN("seeded") + 1);
    AssertIntEQ(ClientParseDestination("tester@127.0.0.1",
                &user, &hostname, &port), WS_SUCCESS);
    AssertNotNull(user);
    AssertIntEQ(WSTRCMP(user, "tester"), 0);
    AssertNotNull(hostname);
    AssertIntEQ(WSTRCMP(hostname, "127.0.0.1"), 0);
    WFREE(user, NULL, 0);
    WFREE(hostname, NULL, 0);

    /* A leading '@' (no user text) is accepted with an empty user string. */
    user = NULL; hostname = NULL; port = 22;
    AssertIntEQ(ClientParseDestination("ssh://@127.0.0.1",
                &user, &hostname, &port), WS_SUCCESS);
    AssertNotNull(user);
    AssertIntEQ(WSTRCMP(user, ""), 0);
    AssertNotNull(hostname);
    AssertIntEQ(WSTRCMP(hostname, "127.0.0.1"), 0);
    WFREE(user, NULL, 0);
    WFREE(hostname, NULL, 0);

    /* Non-URI "user@" with no host text: user set, hostname stays unset. */
    user = NULL; hostname = NULL; port = 22;
    AssertIntEQ(ClientParseDestination("tester@",
                &user, &hostname, &port), WS_SUCCESS);
    AssertNotNull(user);
    AssertIntEQ(WSTRCMP(user, "tester"), 0);
    AssertTrue(hostname == NULL);
    WFREE(user, NULL, 0);

    /* Non-URI leading '@': empty user, hostname set (no ssh:// prefix). */
    user = NULL; hostname = NULL; port = 22;
    AssertIntEQ(ClientParseDestination("@127.0.0.1",
                &user, &hostname, &port), WS_SUCCESS);
    AssertNotNull(user);
    AssertIntEQ(WSTRCMP(user, ""), 0);
    AssertNotNull(hostname);
    AssertIntEQ(WSTRCMP(hostname, "127.0.0.1"), 0);
    WFREE(user, NULL, 0);
    WFREE(hostname, NULL, 0);

    /* An out-of-range port is rejected (not silently truncated) and the
     * caller's port and outputs are left untouched. */
    user = NULL; hostname = NULL; port = 22;
    AssertIntEQ(ClientParseDestination("ssh://127.0.0.1:70000",
                &user, &hostname, &port), WS_BAD_ARGUMENT);
    AssertIntEQ(port, 22);
    AssertTrue(user == NULL);
    AssertTrue(hostname == NULL);

    /* An explicit but empty port is malformed, not a request for the
     * default. */
    user = NULL; hostname = NULL; port = 22;
    AssertIntEQ(ClientParseDestination("ssh://127.0.0.1:",
                &user, &hostname, &port), WS_BAD_ARGUMENT);
    AssertIntEQ(port, 22);
    AssertTrue(user == NULL);
    AssertTrue(hostname == NULL);

    /* Non-numeric, trailing-garbage, and zero ports are rejected too. */
    user = NULL; hostname = NULL; port = 22;
    AssertIntEQ(ClientParseDestination("ssh://127.0.0.1:abc",
                &user, &hostname, &port), WS_BAD_ARGUMENT);
    AssertIntEQ(port, 22);
    user = NULL; hostname = NULL; port = 22;
    AssertIntEQ(ClientParseDestination("ssh://127.0.0.1:22x",
                &user, &hostname, &port), WS_BAD_ARGUMENT);
    AssertIntEQ(port, 22);
    user = NULL; hostname = NULL; port = 22;
    AssertIntEQ(ClientParseDestination("ssh://127.0.0.1:0",
                &user, &hostname, &port), WS_BAD_ARGUMENT);
    AssertIntEQ(port, 22);

    /* A valid in-range port is still accepted. */
    user = NULL; hostname = NULL; port = 22;
    AssertIntEQ(ClientParseDestination("ssh://127.0.0.1:65535",
                &user, &hostname, &port), WS_SUCCESS);
    AssertIntEQ(port, 65535);
    WFREE(hostname, NULL, 0);

    /* "ssh://" is only a prefix when it starts the string; a later occurrence
     * is treated as ordinary host text, not a URI. */
    user = NULL; hostname = NULL; port = 22;
    AssertIntEQ(ClientParseDestination("user@ssh://127.0.0.1",
                &user, &hostname, &port), WS_SUCCESS);
    AssertNotNull(user);
    AssertIntEQ(WSTRCMP(user, "user"), 0);
    AssertNotNull(hostname);
    AssertIntEQ(WSTRCMP(hostname, "ssh://127.0.0.1"), 0);
    AssertIntEQ(port, 22);
    WFREE(user, NULL, 0);
    WFREE(hostname, NULL, 0);

    /* Each NULL output pointer (and a NULL input) is rejected. */
    user = NULL; hostname = NULL; port = 22;
    AssertIntEQ(ClientParseDestination(NULL, &user, &hostname, &port),
            WS_BAD_ARGUMENT);
    AssertIntEQ(ClientParseDestination("127.0.0.1", NULL, &hostname, &port),
            WS_BAD_ARGUMENT);
    AssertIntEQ(ClientParseDestination("127.0.0.1", &user, NULL, &port),
            WS_BAD_ARGUMENT);
    AssertIntEQ(ClientParseDestination("127.0.0.1", &user, &hostname, NULL),
            WS_BAD_ARGUMENT);
    /* No output should have been touched by the rejected calls. */
    AssertTrue(user == NULL);
    AssertTrue(hostname == NULL);
}


/* Covers each keying bit alone, both together, and a NULL session. */
static void TestRekeyPendingAccessor(void)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;

    AssertIntEQ(wolfSSH_RekeyPending(NULL), 0);
    AssertIntEQ(wolfSSH_OutputPending(NULL), 0);

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    AssertNotNull(ctx);
    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);

    AssertIntEQ(wolfSSH_RekeyPending(ssh), 0);

    ssh->isKeying = WOLFSSH_PEER_IS_KEYING;
    AssertTrue(wolfSSH_RekeyPending(ssh) != 0);

    ssh->isKeying = WOLFSSH_SELF_IS_KEYING;
    AssertTrue(wolfSSH_RekeyPending(ssh) != 0);

    ssh->isKeying = WOLFSSH_SELF_IS_KEYING | WOLFSSH_PEER_IS_KEYING;
    AssertTrue(wolfSSH_RekeyPending(ssh) != 0);

    ssh->isKeying = 0;
    AssertIntEQ(wolfSSH_RekeyPending(ssh), 0);

    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
}


#if defined(WOLFSSH_TEST_INTERNAL) || defined(WOLFSSL_BASE64_ENCODE)
/* Write contents to path exactly as given, with no terminator added, so a
 * test can seed a file whose last line ends without a newline. */
static void WriteTextFile(const char* path, const char* contents)
{
    WFILE* f = WBADFILE;
    word32 sz = (word32)WSTRLEN(contents);

    AssertIntEQ(WFOPEN(NULL, &f, path, "wb"), 0);
    AssertTrue(f != WBADFILE);
    /* With WOLFSSH_NO_ABORT the asserts above do not stop the run, so return
     * rather than write through a handle the open never produced. */
    if (f == WBADFILE) {
        return;
    }
    AssertIntEQ((word32)WFWRITE(NULL, contents, 1, sz, f), sz);
    AssertIntEQ(WFCLOSE(NULL, f), 0);
}
#endif


#ifdef WOLFSSH_TEST_INTERNAL
/* AppendKeyToFile must refuse a host name or key type that carries whitespace
 * or control bytes, so an attacker-controlled value cannot inject extra fields
 * or a forged entry into the known_hosts file. Exercised through the
 * wolfSSH_TestAppendKeyToFile hook. */
static void TestAppendKeyToFile(void)
{
    const char* path = "regress_known_hosts.tmp";
    char buf[128];
    word32 readSz;

    /* A clean name and type write one well-formed, newline-terminated entry. */
    (void)remove(path);
    AssertIntEQ(wolfSSH_TestAppendKeyToFile(path, "host.example.com",
                "ssh-rsa", "AAAA"), WS_SUCCESS);
    WMEMSET(buf, 0, sizeof(buf));
    readSz = LoadFileBuffer(path, (byte*)buf, sizeof(buf) - 1);
    AssertTrue(readSz > 0);
    AssertIntEQ(WSTRCMP(buf, "host.example.com ssh-rsa AAAA\n"), 0);

    /* A second call appends rather than truncating, preserving the first
     * entry (the file is opened in append mode). */
    AssertIntEQ(wolfSSH_TestAppendKeyToFile(path, "host2.example.com",
                "ssh-ed25519", "BBBB"), WS_SUCCESS);
    WMEMSET(buf, 0, sizeof(buf));
    readSz = LoadFileBuffer(path, (byte*)buf, sizeof(buf) - 1);
    AssertTrue(readSz > 0);
    AssertIntEQ(WSTRCMP(buf,
                "host.example.com ssh-rsa AAAA\n"
                "host2.example.com ssh-ed25519 BBBB\n"), 0);

    /* A newline in the name would forge an extra entry; it is rejected and
     * nothing is written to the file. */
    (void)remove(path);
    AssertIntEQ(wolfSSH_TestAppendKeyToFile(path,
                "127.0.0.1\nevil.example.com ssh-rsa BBBB", "ssh-rsa", "CCCC"),
            WS_BAD_ARGUMENT);
    AssertIntEQ(LoadFileBuffer(path, (byte*)buf, sizeof(buf) - 1), 0);

    /* A space in the name would forge extra fields; it is rejected. */
    (void)remove(path);
    AssertIntEQ(wolfSSH_TestAppendKeyToFile(path, "real.example.com other",
                "ssh-rsa", "CCCC"), WS_BAD_ARGUMENT);
    AssertIntEQ(LoadFileBuffer(path, (byte*)buf, sizeof(buf) - 1), 0);

    /* The key type is peer-supplied and is checked the same way: a newline in
     * it is rejected and nothing is written. */
    (void)remove(path);
    AssertIntEQ(wolfSSH_TestAppendKeyToFile(path, "host.example.com",
                "ssh-rsa\nevil.example.com ssh-rsa DDDD", "EEEE"),
            WS_BAD_ARGUMENT);
    AssertIntEQ(LoadFileBuffer(path, (byte*)buf, sizeof(buf) - 1), 0);

    /* Tab, carriage return, and DEL (0x7f) are rejected too, and each leaves
     * the file unwritten. */
    (void)remove(path);
    AssertIntEQ(wolfSSH_TestAppendKeyToFile(path, "host\tname", "ssh-rsa",
                "CCCC"), WS_BAD_ARGUMENT);
    AssertIntEQ(LoadFileBuffer(path, (byte*)buf, sizeof(buf) - 1), 0);
    AssertIntEQ(wolfSSH_TestAppendKeyToFile(path, "host\rname", "ssh-rsa",
                "CCCC"), WS_BAD_ARGUMENT);
    AssertIntEQ(LoadFileBuffer(path, (byte*)buf, sizeof(buf) - 1), 0);
    AssertIntEQ(wolfSSH_TestAppendKeyToFile(path, "host\x7fname", "ssh-rsa",
                "CCCC"), WS_BAD_ARGUMENT);
    AssertIntEQ(LoadFileBuffer(path, (byte*)buf, sizeof(buf) - 1), 0);

    /* A NULL or empty name, type, or key is rejected and nothing is written.
     * The key check guards fprintf against a NULL or empty value. */
    AssertIntEQ(wolfSSH_TestAppendKeyToFile(path, NULL, "ssh-rsa", "CCCC"),
            WS_BAD_ARGUMENT);
    AssertIntEQ(wolfSSH_TestAppendKeyToFile(path, "", "ssh-rsa", "CCCC"),
            WS_BAD_ARGUMENT);
    AssertIntEQ(wolfSSH_TestAppendKeyToFile(path, "host.example.com", "",
                "CCCC"), WS_BAD_ARGUMENT);
    AssertIntEQ(wolfSSH_TestAppendKeyToFile(path, "host.example.com", "ssh-rsa",
                NULL), WS_BAD_ARGUMENT);
    AssertIntEQ(wolfSSH_TestAppendKeyToFile(path, "host.example.com", "ssh-rsa",
                ""), WS_BAD_ARGUMENT);
    AssertIntEQ(LoadFileBuffer(path, (byte*)buf, sizeof(buf) - 1), 0);

    /* High-bit (non-ASCII) bytes are only above the control range, so an
     * internationalized host name is stored intact rather than rejected. This
     * pins the unsigned-char handling: a signed-char compare would wrongly
     * reject 0x80-0xff. */
    (void)remove(path);
    AssertIntEQ(wolfSSH_TestAppendKeyToFile(path, "h\xC3\xA9st", "ssh-rsa",
                "AAAA"), WS_SUCCESS);
    WMEMSET(buf, 0, sizeof(buf));
    readSz = LoadFileBuffer(path, (byte*)buf, sizeof(buf) - 1);
    AssertTrue(readSz > 0);
    AssertIntEQ(WSTRCMP(buf, "h\xC3\xA9st ssh-rsa AAAA\n"), 0);

    /* Two missing directories: only the last is created, so it fails. */
    AssertTrue(wolfSSH_TestAppendKeyToFile(
                "regress_no_such_dir/sub/known_hosts",
                "host.example.com", "ssh-rsa", "AAAA") != WS_SUCCESS);

    (void)remove(path);
}


/* POSIX lets the last line of a text file end without a newline. An appended
 * entry has to start on its own line, otherwise it runs onto the last stored
 * entry and both are corrupted: the old host ends up pinned to a key it never
 * had, and the new host is never stored at all. */
static void TestAppendNoTrailingNewline(void)
{
    const char* path = "regress_known_hosts_nl.tmp";
    static const struct {
        const char* seed;
        const char* expected;
    } cases[] = {
        /* Unterminated last line: the entry gets a separator of its own. */
        { "a.example.com ssh-rsa AAAA",
          "a.example.com ssh-rsa AAAA\nb.example.com ssh-rsa BBBB\n" },
        /* Already terminated: no separator, so no blank line. */
        { "a.example.com ssh-rsa AAAA\n",
          "a.example.com ssh-rsa AAAA\nb.example.com ssh-rsa BBBB\n" },
        /* CRLF ends in a newline too, and the seed is kept byte for byte. */
        { "a.example.com ssh-rsa AAAA\r\n",
          "a.example.com ssh-rsa AAAA\r\nb.example.com ssh-rsa BBBB\n" },
        /* An empty file has no last line to run onto. */
        { "", "b.example.com ssh-rsa BBBB\n" }
    };
    char buf[128];
    word32 readSz;
    unsigned int i;

    for (i = 0; i < sizeof(cases)/sizeof(cases[0]); i++) {
        (void)remove(path);
        WriteTextFile(path, cases[i].seed);
        AssertIntEQ(wolfSSH_TestAppendKeyToFile(path, "b.example.com",
                    "ssh-rsa", "BBBB"), WS_SUCCESS);
        WMEMSET(buf, 0, sizeof(buf));
        readSz = LoadFileBuffer(path, (byte*)buf, sizeof(buf) - 1);
        AssertTrue(readSz > 0);
        AssertStrEQ(buf, cases[i].expected);
    }

    /* An absent file is created, and needs no separator either. */
    (void)remove(path);
    AssertIntEQ(wolfSSH_TestAppendKeyToFile(path, "b.example.com",
                "ssh-rsa", "BBBB"), WS_SUCCESS);
    WMEMSET(buf, 0, sizeof(buf));
    readSz = LoadFileBuffer(path, (byte*)buf, sizeof(buf) - 1);
    AssertTrue(readSz > 0);
    AssertStrEQ(buf, "b.example.com ssh-rsa BBBB\n");

    (void)remove(path);
}
#endif /* WOLFSSH_TEST_INTERNAL */


#ifdef WOLFSSL_BASE64_ENCODE

/* Every known_hosts rejection returns -1: a known host with the wrong key, and
 * an unrecognized host whose "add it?" prompt reads EOF. Only the message
 * tells them apart, so run the check with stdout captured and let the caller
 * assert on what was printed. Returns the check's own return value. */
static int KnownHostsCheckCapture(const byte* pubKey, word32 pubKeySz,
        char* targetName, char* out, word32 outSz)
{
    char capPath[64];
    int savedStdout, capFd, ret;
    long readSz = 0;
    WFILE* f = WBADFILE;

    WSNPRINTF(capPath, sizeof(capPath), "wolfssh_kh_out_%d.tmp", (int)getpid());
    out[0] = 0;

    capFd = open(capPath, O_RDWR | O_CREAT | O_TRUNC, 0600);
    AssertTrue(capFd >= 0);
    savedStdout = dup(STDOUT_FILENO);
    AssertTrue(savedStdout >= 0);
    fflush(stdout);
    AssertTrue(dup2(capFd, STDOUT_FILENO) >= 0);

    ret = ClientPublicKeyCheck(pubKey, pubKeySz, targetName);

    /* stdout is a file here, so it is fully buffered; flush before restoring */
    fflush(stdout);
    AssertTrue(dup2(savedStdout, STDOUT_FILENO) >= 0);
    close(savedStdout);
    close(capFd);

    if (WFOPEN(NULL, &f, capPath, "rb") == 0 && f != WBADFILE) {
        readSz = (long)WFREAD(NULL, out, 1, outSz - 1, f);
        WFCLOSE(NULL, f);
    }
    if (readSz < 0) {
        readSz = 0;
    }
    out[readSz] = 0;
    (void)remove(capPath);

    return ret;
}


/* setenv()/unsetenv() are POSIX and have no MSVCRT equivalent; _putenv_s()
 * matches their (name, value) shape and success/failure return closely
 * enough for this test's own HOME juggling. WMKDIR is not an option here:
 * it is only defined when wolfssh/port.h is built with SFTP, SCP, or sshd
 * support, and this test compiles whenever WOLFSSL_BASE64_ENCODE is set,
 * independent of those. Keyed on _WIN32 rather than USE_WINDOWS_API for
 * the same reason as TEST_NULL_DEVICE above: mkdir()/setenv() availability
 * is a libc question. */
#ifdef _WIN32
    #define TEST_SETENV(n,v)   _putenv_s((n), (v))
    #define TEST_UNSETENV(n)   _putenv_s((n), "")
    #define TEST_MKDIR(p,m)    _mkdir((p))
#else
    #define TEST_SETENV(n,v)   setenv((n), (v), 1)
    #define TEST_UNSETENV(n)   unsetenv((n))
    #define TEST_MKDIR(p,m)    mkdir((p), (m))
#endif

/* known_hosts is a text file and POSIX lets its last line end without a
 * newline, and a file written on Windows ends its lines with CRLF. Match the
 * last entry with a trailing newline, without one, and with CRLF line
 * endings, then check that a wrong key on that same last entry is still
 * rejected. */
static void TestKnownHostsLastEntry(void)
{
    /* string("ssh-rsa"), then a zero certificate count so the RFC 6187 parse
     * declines this blob, then filler. Only the name and the base64 of the
     * whole blob matter to the known_hosts search. */
    static const byte pubKey[] = {
        0x00, 0x00, 0x00, 0x07, 's', 's', 'h', '-', 'r', 's', 'a',
        0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04
    };
    static const struct {
        const char* sep;
        const char* tail;
        const char* label;
    } cases[] = {
        { "\n",   "\n",   "trailing newline" },
        { "\n",   "",     "no trailing newline" },
        { "\r\n", "\r\n", "CRLF endings" },
    };
    char targetName[] = "last.example.com";
    char homeDir[64];
    char sshDir[80];
    char hostsPath[112];
    char encoded[64];
    char wrongKey[64];
    char contents[256];
    char captured[512];
    char* savedHome = NULL;
    const char* home;
    word32 encodedSz = (word32)sizeof(encoded);
    int savedStdin, devNull, ready;
    unsigned int i;

    WSNPRINTF(homeDir, sizeof(homeDir), "wolfssh_kh_%d.tmp", (int)getpid());
    WSNPRINTF(sshDir, sizeof(sshDir), "%s/.ssh", homeDir);
    WSNPRINTF(hostsPath, sizeof(hostsPath), "%s/known_hosts", sshDir);

    AssertIntEQ(Base64_Encode_NoNl(pubKey, (word32)sizeof(pubKey),
                (byte*)encoded, &encodedSz), 0);
    AssertTrue(encodedSz < sizeof(encoded));
    encoded[encodedSz] = 0;

    /* Same length and alphabet, different key, for the rejection case. */
    WMEMCPY(wrongKey, encoded, encodedSz + 1);
    wrongKey[0] = (encoded[0] == 'A') ? 'B' : 'A';

    home = getenv("HOME");
    if (home != NULL) {
        savedHome = (char*)WMALLOC(WSTRLEN(home) + 1, NULL, 0);
        AssertNotNull(savedHome);
        WSTRCPY(savedHome, home);
    }

    /* The name only varies by pid, so an aborted run can leave the tree
     * behind and make the mkdir below fail. Clear it first. */
    (void)remove(hostsPath);
    (void)rmdir(sshDir);
    (void)rmdir(homeDir);

    /* Use a single flag to avoid duplicate errors below. */
    ready = (TEST_MKDIR(homeDir, 0700) == 0)
            && (TEST_MKDIR(sshDir, 0700) == 0)
            && (TEST_SETENV("HOME", homeDir) == 0);
    AssertTrue(ready);

    /* A regression falls through to the "add it to known hosts?" prompt, so
     * point stdin at EOF: the test then fails rather than waiting forever.
     * Check each step, otherwise a failure here leaves the prompt reading
     * the real stdin. */
    savedStdin = dup(STDIN_FILENO);
    devNull = open(TEST_NULL_DEVICE, O_RDONLY);
    ready = ready && (savedStdin >= 0) && (devNull >= 0)
            && (dup2(devNull, STDIN_FILENO) >= 0);
    AssertTrue(ready);

    for (i = 0; ready && i < sizeof(cases)/sizeof(cases[0]); i++) {
        printf("    known_hosts with %s.\n", cases[i].label);

        /* An entry for a different host goes first, so the match lands on the
         * last line, the one the terminator used to overwrite. */
        WSNPRINTF(contents, sizeof(contents),
                "other.example.com ssh-rsa AAAA%s%s ssh-rsa %s%s",
                cases[i].sep, targetName, encoded, cases[i].tail);
        WriteTextFile(hostsPath, contents);
        AssertIntEQ(ClientPublicKeyCheck(pubKey, (word32)sizeof(pubKey),
                    targetName), 0);

        /* The same host listed with a different key is a known host with an
         * unknown key, which must be rejected rather than prompted for. A
         * regression that never parses the last entry also returns non-zero,
         * by prompting and reading EOF, so require the message that only the
         * known-host-wrong-key path prints and reject the prompt text. */
        WSNPRINTF(contents, sizeof(contents),
                "other.example.com ssh-rsa AAAA%s%s ssh-rsa %s%s",
                cases[i].sep, targetName, wrongKey, cases[i].tail);
        WriteTextFile(hostsPath, contents);
        AssertTrue(KnownHostsCheckCapture(pubKey, (word32)sizeof(pubKey),
                    targetName, captured, (word32)sizeof(captured)) != 0);
        AssertNotNull(WSTRSTR(captured,
                    "That server is known, but that key is not."));
        AssertNull(WSTRSTR(captured, "Shall I add it to the known hosts?"));

        /* The CR strip makes a non-matching host's key compare equal under
         * CRLF, which is the only way the "matches other servers" branch is
         * reached with those endings. Same key on both lines: the first
         * reports the other server, the last one still matches the target. */
        WSNPRINTF(contents, sizeof(contents),
                "other.example.com ssh-rsa %s%s%s ssh-rsa %s%s",
                encoded, cases[i].sep, targetName, encoded, cases[i].tail);
        WriteTextFile(hostsPath, contents);
        AssertIntEQ(KnownHostsCheckCapture(pubKey, (word32)sizeof(pubKey),
                    targetName, captured, (word32)sizeof(captured)), 0);
        AssertNotNull(WSTRSTR(captured, "This key matches other servers:"));
        AssertNotNull(WSTRSTR(captured, "other.example.com"));
    }

    if (savedStdin >= 0) {
        AssertTrue(dup2(savedStdin, STDIN_FILENO) >= 0);
        close(savedStdin);
    }
    if (devNull >= 0) {
        close(devNull);
    }

    if (savedHome != NULL) {
        AssertIntEQ(TEST_SETENV("HOME", savedHome), 0);
        WFREE(savedHome, NULL, 0);
    }
    else {
        TEST_UNSETENV("HOME");
    }

    (void)remove(hostsPath);
    (void)rmdir(sshDir);
    (void)rmdir(homeDir);
}


/* A host pinned with one key type that presents another is not an unknown
 * host: the check must say the host is known with a different type before
 * it prompts, must still find a later entry of the presented type, and must
 * still reject a later entry of the presented type with a different key. */
static void TestKnownHostsOtherType(void)
{
    /* string("ssh-rsa") and string("ecdsa-sha2-nistp256"), each followed by
     * a zero certificate count and filler, as in TestKnownHostsLastEntry. */
    static const byte rsaKey[] = {
        0x00, 0x00, 0x00, 0x07, 's', 's', 'h', '-', 'r', 's', 'a',
        0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04
    };
    static const byte ecdsaKey[] = {
        0x00, 0x00, 0x00, 0x13, 'e', 'c', 'd', 's', 'a', '-', 's', 'h', 'a',
        '2', '-', 'n', 'i', 's', 't', 'p', '2', '5', '6',
        0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04
    };
    /* A type name carrying a terminal escape sequence. */
    static const byte escKey[] = {
        0x00, 0x00, 0x00, 0x08, 's', 's', 'h', '-', 0x1b, '[', '2', 'J',
        0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04
    };
    char targetName[] = "pinned.example.com";
    char homeDir[64];
    char sshDir[80];
    char hostsPath[112];
    char replyPath[80];
    char expected[512];
    int replyFd;
    char rsaEncoded[64];
    char ecdsaEncoded[64];
    char wrongKey[64];
    char contents[256];
    char after[256];
    char captured[1024];
    char* savedHome = NULL;
    const char* home;
    word32 rsaSz = (word32)sizeof(rsaEncoded);
    word32 ecdsaSz = (word32)sizeof(ecdsaEncoded);
    word32 readSz;
    int savedStdin, devNull, ready;

    WSNPRINTF(homeDir, sizeof(homeDir), "wolfssh_kh_%d.tmp", (int)getpid());
    WSNPRINTF(sshDir, sizeof(sshDir), "%s/.ssh", homeDir);
    WSNPRINTF(hostsPath, sizeof(hostsPath), "%s/known_hosts", sshDir);
    WSNPRINTF(replyPath, sizeof(replyPath), "%s/reply", homeDir);

    AssertIntEQ(Base64_Encode_NoNl(rsaKey, (word32)sizeof(rsaKey),
                (byte*)rsaEncoded, &rsaSz), 0);
    AssertTrue(rsaSz < sizeof(rsaEncoded));
    rsaEncoded[rsaSz] = 0;
    AssertIntEQ(Base64_Encode_NoNl(ecdsaKey, (word32)sizeof(ecdsaKey),
                (byte*)ecdsaEncoded, &ecdsaSz), 0);
    AssertTrue(ecdsaSz < sizeof(ecdsaEncoded));
    ecdsaEncoded[ecdsaSz] = 0;
    WMEMCPY(wrongKey, ecdsaEncoded, ecdsaSz + 1);
    wrongKey[0] = (ecdsaEncoded[0] == 'A') ? 'B' : 'A';

    home = getenv("HOME");
    if (home != NULL) {
        savedHome = (char*)WMALLOC(WSTRLEN(home) + 1, NULL, 0);
        AssertNotNull(savedHome);
        WSTRCPY(savedHome, home);
    }

    (void)remove(hostsPath);
    (void)remove(replyPath);
    (void)rmdir(sshDir);
    (void)rmdir(homeDir);

    ready = (TEST_MKDIR(homeDir, 0700) == 0)
            && (TEST_MKDIR(sshDir, 0700) == 0)
            && (TEST_SETENV("HOME", homeDir) == 0);
    AssertTrue(ready);

    /* The prompt reads EOF and declines, so the entry is never added. */
    savedStdin = dup(STDIN_FILENO);
    devNull = open(TEST_NULL_DEVICE, O_RDONLY);
    ready = ready && (savedStdin >= 0) && (devNull >= 0)
            && (dup2(devNull, STDIN_FILENO) >= 0);
    AssertTrue(ready);

    if (ready) {
        /* Pinned with ssh-rsa only, offered ecdsa: warn, prompt, decline. */
        WSNPRINTF(contents, sizeof(contents),
                "other.example.com ssh-rsa AAAA\n%s ssh-rsa %s\n",
                targetName, rsaEncoded);
        WriteTextFile(hostsPath, contents);
        AssertTrue(KnownHostsCheckCapture(ecdsaKey, (word32)sizeof(ecdsaKey),
                    targetName, captured, (word32)sizeof(captured)) != 0);
        AssertNotNull(WSTRSTR(captured,
                    "Known host with a different key type."));
        AssertNotNull(WSTRSTR(captured, "known_hosts:2 has key type ssh-rsa "
                    "for pinned.example.com."));
        AssertNotNull(WSTRSTR(captured,
                    "offered key type ecdsa-sha2-nistp256 instead."));
        AssertNotNull(WSTRSTR(captured, "Fingerprint: "));
        AssertNotNull(WSTRSTR(captured, "Shall I add it to the known hosts?"));
        AssertNull(WSTRSTR(captured, "The server is unknown"));
        AssertNull(WSTRSTR(captured, "That server is known, but"));
        WMEMSET(after, 0, sizeof(after));
        readSz = LoadFileBuffer(hostsPath, (byte*)after, sizeof(after) - 1);
        AssertTrue(readSz > 0);
        AssertStrEQ(after, contents);

        /* A type that is not printable ASCII is rejected before anything
         * about it is printed. */
        AssertTrue(KnownHostsCheckCapture(escKey, (word32)sizeof(escKey),
                    targetName, captured, (word32)sizeof(captured)) != 0);
        AssertNull(WSTRSTR(captured, "\x1b"));
        AssertNull(WSTRSTR(captured, "different key type"));
        AssertNull(WSTRSTR(captured, "Shall I add it to the known hosts?"));

        /* A later line of the presented type still matches: no warning. */
        WSNPRINTF(contents, sizeof(contents),
                "%s ssh-rsa %s\n%s ecdsa-sha2-nistp256 %s\n",
                targetName, rsaEncoded, targetName, ecdsaEncoded);
        WriteTextFile(hostsPath, contents);
        AssertIntEQ(KnownHostsCheckCapture(ecdsaKey, (word32)sizeof(ecdsaKey),
                    targetName, captured, (word32)sizeof(captured)), 0);
        AssertNull(WSTRSTR(captured, "different key type"));
        AssertNull(WSTRSTR(captured, "Shall I add it to the known hosts?"));

        /* A later line of the presented type with another key is still a
         * known host with the wrong key, not a new type. */
        WSNPRINTF(contents, sizeof(contents),
                "%s ssh-rsa %s\n%s ecdsa-sha2-nistp256 %s\n",
                targetName, rsaEncoded, targetName, wrongKey);
        WriteTextFile(hostsPath, contents);
        AssertTrue(KnownHostsCheckCapture(ecdsaKey, (word32)sizeof(ecdsaKey),
                    targetName, captured, (word32)sizeof(captured)) != 0);
        AssertNotNull(WSTRSTR(captured,
                    "That server is known, but that key is not."));
        AssertNull(WSTRSTR(captured, "different key type"));
        AssertNull(WSTRSTR(captured, "Shall I add it to the known hosts?"));

        /* The offered key also belongs to another host: the other host is
         * listed and the different-type warning still leads the prompt. */
        WSNPRINTF(contents, sizeof(contents),
                "other.example.com ecdsa-sha2-nistp256 %s\n%s ssh-rsa %s\n",
                ecdsaEncoded, targetName, rsaEncoded);
        WriteTextFile(hostsPath, contents);
        AssertTrue(KnownHostsCheckCapture(ecdsaKey, (word32)sizeof(ecdsaKey),
                    targetName, captured, (word32)sizeof(captured)) != 0);
        AssertNotNull(WSTRSTR(captured, "This key matches other servers:"));
        AssertNotNull(WSTRSTR(captured, "has key type ssh-rsa"));
        AssertNull(WSTRSTR(captured, "Does this key look familiar to you?"));
        AssertNotNull(WSTRSTR(captured, "Shall I add it to the known hosts?"));

        /* Accept the new type: it is appended once beside the pinned one.
         * The reply has no newline so nothing is left buffered in stdin, and
         * the EOF the earlier prompts hit has to be cleared. */
        WriteTextFile(replyPath, "Y");
        replyFd = open(replyPath, O_RDONLY);
        AssertTrue(replyFd >= 0);
        AssertTrue(dup2(replyFd, STDIN_FILENO) >= 0);
        close(replyFd);
        clearerr(stdin);
        WSNPRINTF(contents, sizeof(contents), "%s ssh-rsa %s\n",
                targetName, rsaEncoded);
        WriteTextFile(hostsPath, contents);
        AssertIntEQ(KnownHostsCheckCapture(ecdsaKey, (word32)sizeof(ecdsaKey),
                    targetName, captured, (word32)sizeof(captured)), 0);
        AssertNotNull(WSTRSTR(captured,
                    "Known host with a different key type."));
        WSNPRINTF(expected, sizeof(expected),
                "%s%s ecdsa-sha2-nistp256 %s\n",
                contents, targetName, ecdsaEncoded);
        WMEMSET(after, 0, sizeof(after));
        readSz = LoadFileBuffer(hostsPath, (byte*)after, sizeof(after) - 1);
        AssertTrue(readSz > 0);
        AssertStrEQ(after, expected);

        /* The added entry now matches without a prompt. */
        AssertIntEQ(KnownHostsCheckCapture(ecdsaKey, (word32)sizeof(ecdsaKey),
                    targetName, captured, (word32)sizeof(captured)), 0);
        AssertNull(WSTRSTR(captured, "different key type"));
        AssertNull(WSTRSTR(captured, "Shall I add it to the known hosts?"));
        WMEMSET(after, 0, sizeof(after));
        readSz = LoadFileBuffer(hostsPath, (byte*)after, sizeof(after) - 1);
        AssertTrue(readSz > 0);
        AssertStrEQ(after, expected);
    }

    if (savedStdin >= 0) {
        AssertTrue(dup2(savedStdin, STDIN_FILENO) >= 0);
        close(savedStdin);
        clearerr(stdin);
    }
    if (devNull >= 0) {
        close(devNull);
    }

    if (savedHome != NULL) {
        AssertIntEQ(TEST_SETENV("HOME", savedHome), 0);
        WFREE(savedHome, NULL, 0);
    }
    else {
        TEST_UNSETENV("HOME");
    }

    (void)remove(hostsPath);
    (void)remove(replyPath);
    (void)rmdir(sshDir);
    (void)rmdir(homeDir);
}

/* Points stdin at path and clears its EOF. Returns 1 on success. */
static int KnownHostsStdinFrom(const char* path)
{
    int fd, ok;

    fd = open(path, O_RDONLY);
    ok = (fd >= 0) && (dup2(fd, STDIN_FILENO) >= 0);
    if (fd >= 0) {
        close(fd);
    }
    clearerr(stdin);

    return ok;
}


/* Fill blob with string(type) followed by filler up to blobSz bytes. */
static void KnownHostsMakeBlob(byte* blob, word32 blobSz, const char* type)
{
    word32 typeSz = (word32)WSTRLEN(type);
    word32 i;

    blob[0] = 0;
    blob[1] = 0;
    blob[2] = 0;
    blob[3] = (byte)typeSz;
    WMEMCPY(blob + 4, type, typeSz);
    for (i = 4 + typeSz; i < blobSz; i++) {
        blob[i] = (byte)(i * 7 + 1);
    }
}


/* Base64 of blob into a new nul terminated buffer the caller frees. */
static char* KnownHostsEncode(const byte* blob, word32 blobSz)
{
    word32 encSz = (blobSz + 2) / 3 * 4 + 1;
    char* enc = (char*)WMALLOC(encSz, NULL, 0);

    AssertNotNull(enc);
    if (enc != NULL) {
        AssertIntEQ(Base64_Encode_NoNl(blob, blobSz, (byte*)enc, &encSz), 0);
        enc[encSz] = 0;
    }

    return enc;
}


/* known_hosts decisions match OpenSSH's StrictHostKeyChecking=ask. */
static void TestKnownHostsAsk(void)
{
    char targetName[] = "ask.example.com";
    char homeDir[64];
    char sshDir[80];
    char hostsPath[112];
    char replyPath[80];
    char captured[1024];
    char* contents = NULL;
    char* expected = NULL;
    char* readBack = NULL;
    char* goodKey = NULL;
    char* bigKey = NULL;
    char* staleKey;
    char* savedHome = NULL;
    const char* home;
    byte blob[32];
    byte bigBlob[2000];
    word32 bigSz, readSz;
    int savedStdin, ready;
#ifndef _WIN32
    struct stat st;
#endif

    WSNPRINTF(homeDir, sizeof(homeDir), "wolfssh_kha_%d.tmp", (int)getpid());
    WSNPRINTF(sshDir, sizeof(sshDir), "%s/.ssh", homeDir);
    WSNPRINTF(hostsPath, sizeof(hostsPath), "%s/known_hosts", sshDir);
    WSNPRINTF(replyPath, sizeof(replyPath), "%s/reply", homeDir);

    KnownHostsMakeBlob(blob, (word32)sizeof(blob), "ssh-ed25519");
    /* Over 1200 bytes once base64 encoded */
    KnownHostsMakeBlob(bigBlob, (word32)sizeof(bigBlob), "ssh-mldsa-87");
    goodKey = KnownHostsEncode(blob, (word32)sizeof(blob));
    bigKey = KnownHostsEncode(bigBlob, (word32)sizeof(bigBlob));
    bigSz = (word32)WSTRLEN(bigKey) + 64;
    contents = (char*)WMALLOC(bigSz * 2, NULL, 0);
    expected = (char*)WMALLOC(bigSz * 2, NULL, 0);
    readBack = (char*)WMALLOC(bigSz * 2, NULL, 0);
    AssertNotNull(contents);
    AssertNotNull(expected);
    AssertNotNull(readBack);

    home = getenv("HOME");
    if (home != NULL) {
        savedHome = (char*)WMALLOC(WSTRLEN(home) + 1, NULL, 0);
        AssertNotNull(savedHome);
        WSTRCPY(savedHome, home);
    }

    (void)remove(hostsPath);
    (void)remove(replyPath);
    (void)rmdir(sshDir);
    (void)rmdir(homeDir);

    /* No ~/.ssh at all to start with. */
    ready = (goodKey != NULL) && (bigKey != NULL) && (contents != NULL)
            && (expected != NULL) && (readBack != NULL)
            && (TEST_MKDIR(homeDir, 0700) == 0)
            && (TEST_SETENV("HOME", homeDir) == 0);
    AssertTrue(ready);

    savedStdin = dup(STDIN_FILENO);
    ready = ready && (savedStdin >= 0);
    AssertTrue(ready);
    WriteTextFile(replyPath, "Y");

    if (ready) {
        /* Missing file, the prompt reads EOF: refused, nothing created. */
        AssertTrue(KnownHostsStdinFrom(TEST_NULL_DEVICE));
        AssertTrue(KnownHostsCheckCapture(blob, (word32)sizeof(blob),
                    targetName, captured, (word32)sizeof(captured)) != 0);
        AssertNotNull(WSTRSTR(captured, "The server is unknown"));
        AssertNotNull(WSTRSTR(captured, "Shall I add it to the known hosts?"));
        AssertIntEQ(LoadFileBuffer(hostsPath, (byte*)readBack, bigSz), 0);
    #ifndef _WIN32
        AssertTrue(stat(sshDir, &st) != 0);
    #endif

        /* Missing file, answered yes: ~/.ssh and the file are created. */
        AssertTrue(KnownHostsStdinFrom(replyPath));
        AssertIntEQ(KnownHostsCheckCapture(blob, (word32)sizeof(blob),
                    targetName, captured, (word32)sizeof(captured)), 0);
        AssertNotNull(WSTRSTR(captured, "Shall I add it to the known hosts?"));
        WSNPRINTF(expected, bigSz * 2, "%s ssh-ed25519 %s\n",
                targetName, goodKey);
        WMEMSET(readBack, 0, bigSz * 2);
        readSz = LoadFileBuffer(hostsPath, (byte*)readBack, bigSz * 2 - 1);
        AssertTrue(readSz > 0);
        AssertStrEQ(readBack, expected);
    #ifndef _WIN32
        AssertIntEQ(stat(sshDir, &st), 0);
        AssertIntEQ((int)(st.st_mode & 0777), 0700);

        /* Empty HOME: refused before the prompt, nothing written under /. */
        AssertIntEQ(TEST_SETENV("HOME", ""), 0);
        AssertTrue(KnownHostsStdinFrom(replyPath));
        AssertTrue(KnownHostsCheckCapture(blob, (word32)sizeof(blob),
                    targetName, captured, (word32)sizeof(captured)) != 0);
        AssertNull(WSTRSTR(captured, "Shall I add it to the known hosts?"));
        AssertIntEQ(TEST_SETENV("HOME", homeDir), 0);
    #endif

        /* Empty file, the prompt reads EOF: asked, then refused. */
        WriteTextFile(hostsPath, "");
        AssertTrue(KnownHostsStdinFrom(TEST_NULL_DEVICE));
        AssertTrue(KnownHostsCheckCapture(blob, (word32)sizeof(blob),
                    targetName, captured, (word32)sizeof(captured)) != 0);
        AssertNotNull(WSTRSTR(captured, "Shall I add it to the known hosts?"));

        /* A stale key for the host, then the right one: accepted. */
        staleKey = expected;
        WSTRCPY(staleKey, goodKey);
        staleKey[0] = (goodKey[0] == 'A') ? 'B' : 'A';
        WSNPRINTF(contents, bigSz * 2, "%s ssh-ed25519 %s\n%s ssh-ed25519 %s\n",
                targetName, staleKey, targetName, goodKey);
        WriteTextFile(hostsPath, contents);
        AssertIntEQ(KnownHostsCheckCapture(blob, (word32)sizeof(blob),
                    targetName, captured, (word32)sizeof(captured)), 0);
        AssertNull(WSTRSTR(captured, "That server is known, but"));
        AssertNull(WSTRSTR(captured, "Shall I add it to the known hosts?"));

        /* The right key, then a stale one: still accepted. */
        WSNPRINTF(contents, bigSz * 2, "%s ssh-ed25519 %s\n%s ssh-ed25519 %s\n",
                targetName, goodKey, targetName, staleKey);
        WriteTextFile(hostsPath, contents);
        AssertIntEQ(KnownHostsCheckCapture(blob, (word32)sizeof(blob),
                    targetName, captured, (word32)sizeof(captured)), 0);

        /* Only stale keys: rejected without a prompt. */
        WSNPRINTF(contents, bigSz * 2, "%s ssh-ed25519 %s\n%s ssh-ed25519 %s\n",
                targetName, staleKey, targetName, staleKey);
        WriteTextFile(hostsPath, contents);
        AssertTrue(KnownHostsCheckCapture(blob, (word32)sizeof(blob),
                    targetName, captured, (word32)sizeof(captured)) != 0);
        AssertNotNull(WSTRSTR(captured,
                    "That server is known, but that key is not."));
        AssertNull(WSTRSTR(captured, "Shall I add it to the known hosts?"));

    #ifndef _WIN32
        /* Unreadable: rejected, not learned over. Root can read it. */
        if (geteuid() != 0) {
            AssertIntEQ(chmod(hostsPath, 0), 0);
            AssertTrue(KnownHostsStdinFrom(replyPath));
            AssertTrue(KnownHostsCheckCapture(blob, (word32)sizeof(blob),
                        targetName, captured, (word32)sizeof(captured)) != 0);
            AssertNotNull(WSTRSTR(captured, "Unable to read"));
            AssertNull(WSTRSTR(captured,
                        "Shall I add it to the known hosts?"));
            AssertIntEQ(chmod(hostsPath, 0600), 0);
            WMEMSET(readBack, 0, bigSz * 2);
            readSz = LoadFileBuffer(hostsPath, (byte*)readBack,
                    bigSz * 2 - 1);
            AssertTrue(readSz > 0);
            AssertStrEQ(readBack, contents);
        }
    #endif

        /* A large host key blob is learned, then matched. */
        (void)remove(hostsPath);
        AssertTrue(KnownHostsStdinFrom(replyPath));
        AssertIntEQ(KnownHostsCheckCapture(bigBlob, (word32)sizeof(bigBlob),
                    targetName, captured, (word32)sizeof(captured)), 0);
        WSNPRINTF(expected, bigSz * 2, "%s ssh-mldsa-87 %s\n",
                targetName, bigKey);
        WMEMSET(readBack, 0, bigSz * 2);
        readSz = LoadFileBuffer(hostsPath, (byte*)readBack, bigSz * 2 - 1);
        AssertTrue(readSz > 0);
        AssertStrEQ(readBack, expected);
        AssertTrue(KnownHostsStdinFrom(TEST_NULL_DEVICE));
        AssertIntEQ(KnownHostsCheckCapture(bigBlob, (word32)sizeof(bigBlob),
                    targetName, captured, (word32)sizeof(captured)), 0);
        AssertNull(WSTRSTR(captured, "Shall I add it to the known hosts?"));
    }

#if defined(WOLFSSH_CERTS) && !defined(WOLFSSH_NO_ECDSA_SHA2_NISTP256) && \
    (defined(OPENSSL_ALL) || defined(WOLFSSL_IP_ALT_NAME))
    if (ready) {
        /* Cert with IP SAN 127.0.0.1, checked against another address
         * with the IP override on. */
        const char* certType = "x509v3-ecdsa-sha2-nistp256";
        char certTarget[] = "192.0.2.1";
        byte* certBlob;
        char* certKey;
        word32 certSz, typeSz, certBlobSz, i;

        typeSz = (word32)WSTRLEN(certType);
        certBlob = (byte*)WMALLOC(4096, NULL, 0);
        AssertNotNull(certBlob);
        certSz = LoadFileBuffer("keys/server-cert.der", certBlob + 12 + typeSz,
                4096 - 16 - typeSz);
        AssertTrue(certSz > 0);
        /* string(type), cert count 1, string(cert), OCSP count 0 */
        WMEMSET(certBlob, 0, 12 + typeSz);
        certBlob[3] = (byte)typeSz;
        WMEMCPY(certBlob + 4, certType, typeSz);
        certBlob[7 + typeSz] = 1;
        certBlob[10 + typeSz] = (byte)(certSz >> 8);
        certBlob[11 + typeSz] = (byte)certSz;
        i = 12 + typeSz + certSz;
        WMEMSET(certBlob + i, 0, 4);
        certBlobSz = i + 4;
        certKey = KnownHostsEncode(certBlob, certBlobSz);
        AssertNotNull(certKey);

        ClientIPOverride(1);

        /* Known host, wrong key: the override does not accept it. */
        WSNPRINTF(contents, bigSz * 2, "%s %s AAAA\n", certTarget, certType);
        WriteTextFile(hostsPath, contents);
        AssertTrue(KnownHostsCheckCapture(certBlob, certBlobSz, certTarget,
                    captured, (word32)sizeof(captured)) != 0);
        AssertNotNull(WSTRSTR(captured,
                    "That server is known, but that key is not."));

        /* Unknown host, prompt declined: the override does not accept it. */
        (void)remove(hostsPath);
        AssertTrue(KnownHostsStdinFrom(TEST_NULL_DEVICE));
        AssertTrue(KnownHostsCheckCapture(certBlob, certBlobSz, certTarget,
                    captured, (word32)sizeof(captured)) != 0);

        /* Known host and key: the override waives only the IP mismatch. */
        WSNPRINTF(contents, bigSz * 2, "%s %s %s\n",
                certTarget, certType, certKey);
        WriteTextFile(hostsPath, contents);
        AssertIntEQ(KnownHostsCheckCapture(certBlob, certBlobSz, certTarget,
                    captured, (word32)sizeof(captured)), 0);
        AssertNotNull(WSTRSTR(captured, "..overriding"));

        ClientIPOverride(0);
        AssertTrue(KnownHostsCheckCapture(certBlob, certBlobSz, certTarget,
                    captured, (word32)sizeof(captured)) != 0);
        AssertNotNull(WSTRSTR(captured, "IP did not match expected IP"));

        WFREE(certKey, NULL, 0);
        WFREE(certBlob, NULL, 0);
    }
#endif

    if (savedStdin >= 0) {
        AssertTrue(dup2(savedStdin, STDIN_FILENO) >= 0);
        close(savedStdin);
        clearerr(stdin);
    }

    if (savedHome != NULL) {
        AssertIntEQ(TEST_SETENV("HOME", savedHome), 0);
        WFREE(savedHome, NULL, 0);
    }
    else {
        TEST_UNSETENV("HOME");
    }

    (void)remove(hostsPath);
    (void)remove(replyPath);
    (void)rmdir(sshDir);
    (void)rmdir(homeDir);

    if (readBack != NULL)
        WFREE(readBack, NULL, 0);
    if (expected != NULL)
        WFREE(expected, NULL, 0);
    if (contents != NULL)
        WFREE(contents, NULL, 0);
    if (bigKey != NULL)
        WFREE(bigKey, NULL, 0);
    if (goodKey != NULL)
        WFREE(goodKey, NULL, 0);
}
#endif /* WOLFSSL_BASE64_ENCODE */


int main(int argc, char** argv)
{
    WOLFSSH_CTX* ctx;
    WOLFSSH* ssh;
#ifndef NO_WOLFSSH_SERVER
    WOLFSSH_CTX* serverCtx;
    WOLFSSH* serverSsh;
#endif

    (void)argc;
    (void)argv;

    wolfSSH_Init();

    ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_CLIENT, NULL);
    AssertNotNull(ctx);

    ssh = wolfSSH_new(ctx);
    AssertNotNull(ssh);

#ifndef NO_WOLFSSH_SERVER
    serverCtx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    AssertNotNull(serverCtx);

    serverSsh = wolfSSH_new(serverCtx);
    AssertNotNull(serverSsh);
#endif

    TestClientParsePort();
    TestClientParseDestination();
    TestRekeyPendingAccessor();
#ifdef WOLFSSH_TEST_INTERNAL
    TestAppendKeyToFile();
    TestAppendNoTrailingNewline();
#endif
#ifdef WOLFSSL_BASE64_ENCODE
    TestKnownHostsLastEntry();
    TestKnownHostsOtherType();
    TestKnownHostsAsk();
#endif
#ifndef NO_WOLFSSH_CLIENT
    TestAuthMessageBlockedDuringKeying(ssh);
    TestStrictKexBlocksInjectableMessages(ssh);
    TestStrictKexAllowsDisconnectDuringInitialKex(ssh);
    TestUserauthFailureDuringKeying(ssh);
    TestPasswordLeakAborts(ssh);
    TestPrematureUserauthSuccess(ssh);
    TestChannelSpoofSequence(ssh);
    TestChannelSpoofAborts(ssh);
    TestPublicKeyFailureBeforeRequest(ssh);
    TestPublicKeyFailureAborts(ssh);
    TestChannelBlockedBeforeAuth(ssh);
    TestChannelBlockedEveryPreAuthState(ssh);
    TestChannelAllowedAfterAuth(ssh);
    TestClientPeerKeyingBlocksNonTransport(ssh);
    TestClientOnlyKexMsgsBlocked(ssh);
    TestClientServiceAcceptBlockedDuringKeying(ssh);
    TestClientUserauthReplyBeforeRequest(ssh);
    TestClientInfoResponseNeverAllowed(ssh);
    TestClientUnsolicitedUserauthReplyRejected(MSGID_USERAUTH_SUCCESS);
    TestClientUnsolicitedUserauthReplyRejected(MSGID_USERAUTH_FAILURE);
#ifdef WOLFSSH_KEYBOARD_INTERACTIVE
    /* Id 60 is only a known id as INFO_REQUEST. */
    TestClientUnsolicitedUserauthReplyRejected(MSGID_USERAUTH_PK_OK);
    TestClientInfoResponseRejected();
    TestClientUnsolicitedInfoRequestRefused();
    TestClientSolicitedInfoRequestAnswered();
    TestClientInfoRequestAfterSuccessRefused();
    TestClientInfoRequestAfterBlockedRequestAnswered();
    TestClientInfoRequestAfterHighwaterErrorAnswered();
#endif
    TestClientUserAuthSecretPadding();
#if defined(WOLFSSH_KEYBOARD_INTERACTIVE) && defined(PAD_TEST_CHACHA)
    TestClientKbRequestSizing();
#endif
    TestClientBannerBehindServiceAccept();
    TestChannelOpenRejectedBeforeKex(CONNECT_CLIENT_KEXINIT_SENT);
    TestChannelOpenRejectedBeforeKex(CONNECT_CLIENT_KEXDH_INIT_SENT);
    TestSessionOnClientSendsOpenFail();
    TestSessionOnClientBeatsOpenCb();
#ifdef WOLFSSH_AGENT
    TestAgentOpenBeforeRequestFails();
    TestAgentOpenBeforeRequestBeatsOpenCb();
    TestAgentChannelNullAgentSendsOpenFail();
    TestAgentOpenWithAgentDisabledFails();
    TestAgentOpenAfterRequestSucceeds();
    TestAgentRelayChannelReassemblesFragmentedRequest();
    TestAgentRelayChannelKeepsTrailingBytes();
    TestAgentRelayChannelDrainsOversizeBacklog();
#if WOLFSSH_MAX_CHANNELS >= 2
    TestAgentRelayChannelResetsOnChannelChange();
#endif
    TestAgentRelayChannelRejectsOversizeLength();
    TestAgentRelayChannelRejectsZeroLength();
    TestAgentRelayChannelReplyReachesChannel();
    TestAgentRelayChannelHoldsReplyTail();
    TestAgentRelayChannelOwesQueuedReply();
    TestAgentRelayChannelOwesQueuedAdjust();
    TestAgentRelayChannelOwesAdjustFromRead();
    TestAgentRelayChannelHighwaterErrorIsFatal();
    TestAgentRelayChannelFullWindowAfterFlush();
    TestAgentRelayChannelAgentReadFailure();
    TestAgentRelayChannelReadFailure();
    TestAgentRelayChannelHoldsOnFullWindow();
    TestAgentRelayChannelSetupFailure();
    TestAgentRelayChannelSendFailureIsFatal();
    TestAgentRelayChannelReconnectsOnDeadSocket();
    TestAgentRelayChannelHoldsOnRekey();
    TestAgentRelayChannelFlushesUnderRekey();
#if WOLFSSH_MAX_CHANNELS >= 2
    TestAgentRelayChannelScrubsShiftedRequest();
#endif
#endif
#endif
#if defined(WOLFSSH_AGENT) && !defined(NO_WOLFSSH_SERVER)
    TestAgentOpenOnServerFails();
#endif
#ifndef NO_WOLFSSH_SERVER
    TestServerChannelBlockedBeforeAuth(serverSsh);
    TestServerChannelAllowedAfterAuth(serverSsh);
    TestServerUserauthBlockedBeforeKeyed(serverSsh);
    TestServerUserauthBlockedBeforeServiceRequest(serverSsh);
    TestServerHighMsgIdBeforeAuthDisconnects();
    TestServerUnknownMsgIdBeforeAuthUnimplemented();
    TestServerKnownAuthMsgIdBeforeAuthDisconnects();
    TestServerUnknownHighMsgIdBeforeAuthDisconnects();
    TestServerOnlyUserauthMsgsBlocked(serverSsh);
    TestServerOnlyKexMsgsBlocked(serverSsh);
    TestServerServiceRequestStateGated(serverSsh);
    TestServerServiceRequestRejectedDuringKeying();
    TestServerPeerKeyingBlocksNonTransport();
    TestServerUserAuthRequestRejectedDuringKeying();
    TestFailedSendDiscardsQueuedPacket();
    TestChannelOpenCallbackRejectSendsOpenFail();
    TestChannelReqCallbackSeesRequestAndRefuses();
    TestChannelReqCallbackGrantsUnknownType();
    TestChannelReqCallbackSeesWholeType();
    TestChannelReqCallbackSettlesSessionRequest();
    TestChannelReqCallbackGrantOverridesAppChannels();
    TestChannelReqCallbackMayFreeChannel();
    TestReqAnyCallbackSettersRejectNullCtx();
#ifdef WOLFSSH_TERM
    TestChannelReqCallbackKeepsTypeChecks();
#endif
#if defined(WOLFSSH_TERM) || defined(WOLFSSH_SHELL)
    TestChannelReqCallbackKeepsNoReplyTypes();
#endif
    TestGlobalReqCallbackSettlesRequest();
    TestGlobalReqCallbackSeesWholeName();
    TestGlobalReqCallbackLeavesLegacyCallback();
    TestGlobalReqCallbackSkipsPortZeroForward();
#ifdef WOLFSSH_FWD
    TestGlobalReqCallbackAnswersTcpipForward();
    TestGlobalReqCallbackKeepsPortZeroForwardWorking();
#endif
    TestChannelOpenConfCallbackRuns();
    TestChannelOpenFailCallbackRuns();
    TestChannelOpenConfCallbackRejects();
    TestChannelOpenFailCallbackRejects();
    TestChannelOpenRespOnConfirmedChannelRefused();
    TestChannelOpenConfReusedPeerIdRefused();
    TestChannelCloseCallbackRuns();
    TestChannelCloseCallbackReturnIgnored();
    TestChannelReqExecCallbackRuns();
    TestChannelReqSubsysCallbackRuns();
    TestSessionReqCallbackSeesCommandSz();
    TestChannelGetSessionGrantedAccessor();
    TestMalformedSessionRequestSkipsCallback();
    TestSessionReqCallbackMayFreeChannel();
    TestSecondSessionRequestRefused();
    TestSecondSessionRequestRefusedOverGenericGrant();
    TestAppChannelsAcceptKeepsStopWithPendingOutput();
#ifdef WOLFSSH_SFTP
    TestSftpAcceptAppChannelsNeedsSession();
    TestSftpAcceptAppChannelsRefusesPreAccept();
    TestSftpAcceptAppChannelsRefusesShell();
    TestSftpAcceptAppChannelsRefusesPrefixName();
    TestSftpAcceptAppChannelsRefusesNulName();
    TestSftpAcceptAppChannelsRefusesSameLengthName();
    TestSftpAcceptAppChannelsServesGrantedSftp();
    TestSftpAcceptAppChannelsRefusesEstablishedShell();
    TestSftpAcceptAppChannelsServesEstablishedSftp();
    TestSftpAcceptAppChannelsNeedsGrantAlone();
    TestSftpAcceptAppChannelsRefusesNoCb();
    TestSftpAcceptAppChannelsRefusesRejectedCb();
    TestAcceptDivertMatchesSftpNameWhole();
    TestAcceptDivertNeedsSftpGrant();
    TestAcceptDivertNeedsSftpGrantAlone();
#endif
#ifdef WOLFSSH_SCP
    TestAcceptDivertMatchesScpCommandToken();
    TestAcceptDivertNeedsScpGrant();
    TestAcceptDivertNeedsScpGrantAlone();
    TestScpZeroLengthDataIsNoRecord();
    TestScpStaleChannelIdIsNoError();
    TestScpSourceRefusesNewlineName();
#endif
    TestSecondSessionChannelRejected();
    TestUsernameChangeDisconnects();
    TestSameUserRetryAllowed();
    TestUserAuthBeforeServiceRequestDisconnects();
    TestUserAuthPipelinedAfterServiceRequest();
    TestPostAuthUserAuthRequestWiped();
    TestShortPaddingPacketWiped();
    TestPendingUserAuthPacketKept();
    TestOutputBacklogBoundedUnimplemented();
    TestWorkerBlockedReplyFlushed();
#ifdef WOLFSSH_KEYBOARD_INTERACTIVE
    TestKbInfoResponseCountMismatchSendsFailure();
    TestKbInfoResponseMismatchKeepsFraming();
#endif
#ifdef WOLFSSH_FWD
    TestDirectTcpipRejectSendsOpenFail();
    TestDirectTcpipNoFwdCbSendsOpenFail();
    TestChannelOpenPastCapSendsResourceShortage();
    TestChannelOpenReusedPeerIdRefused();
    TestChannelOpenPeerIdReusableAfterClose();
    TestDirectTcpipOpenCbRejectBeatsFwdCb();
    TestDirectTcpipFwdCbRejectAfterOpenCbAccept();
    TestDirectTcpipFwdCbRejectsChannelId();
    TestDirectTcpipCloseSendsLocalCleanup();
    TestLocalForwardCloseSendsNoCleanup();
    TestSessionCloseSendsNoFwdAction();
    TestFailedOpenAfterSetupSendsCleanup();
    TestRejectedSetupSendsNoCleanup();
    TestSessionFreeSendsLocalCleanup();
    TestChannelFreeSendsLocalCleanup();
    TestForwardedTcpipOnServerSendsOpenFail();
    TestGlobalRequestFwdNoCbSendsFailure();
#ifndef NO_WOLFSSH_CLIENT
    TestGlobalRequestFwdOnClientSendsFailure();
    TestGlobalRequestFwdCancelOnClientSendsFailure();
    TestGlobalRequestFwdOnClientNoReplyStaysQuiet();
#endif
    TestGlobalRequestFwdOnServerStillSucceeds();
    TestGlobalRequestFwdNoCbNoReplyKeepsConnection();
    TestGlobalRequestFwdWithCbSendsSuccess();
    TestGlobalRequestFwdPort0ReturnsAllocatedPort();
    TestGlobalRequestFwdExplicitPortReplyHasNoPort();
    TestGlobalRequestFwdExplicitPortIgnoresAllocCb();
    TestGlobalRequestFwdPort0NoAllocSendsFailure();
    TestGlobalRequestFwdRemoteSetupErrorSendsFailure();
    TestGlobalRequestFwdPort0NoAllocNoReplyKeepsConnection();
    TestGlobalRequestFwdCancelNoCbSendsFailure();
    TestGlobalRequestFwdCancelWithCbSendsSuccess();
    TestGlobalRequestFwdCancelPort0ReplyHasNoPort();
    TestRequestSuccessWithPortParsesCorrectly();
#endif
#ifdef WOLFSSH_AGENT
    TestAgentChannelOpenWithoutRequest();
    TestAgentChannelOpenFlushesQueuedOpen();
    TestAgentChannelOpenAfterDisconnect();
    TestAgentChannelOpenQueuedThenDisconnect();
    TestAgentChannelOpenSendFailureCleansUp();
    TestAgentChannelOpenHighwaterErrorKeepsChannel();
#ifndef NO_WOLFSSH_CLIENT
    TestAgentChannelOpenOnClientRefused();
#endif
#endif
#endif /* NO_WOLFSSH_SERVER */
#ifndef NO_WOLFSSH_CLIENT
    TestClientRefusesForwardRequestsBeforePolicy();
    TestClientRefusesSessionRequests();
#ifdef WOLFSSH_TERM
    TestClientRefusesPtyRequest();
#endif
#if defined(WOLFSSH_TERM) && defined(WOLFSSH_SSHD)
    TestTermResizeDefaultIsServerOnly();
#endif
#ifdef WOLFSSH_FWD
    TestClientRefusesDirectTcpipOpen();
#endif
#endif
#if defined(WOLFSSH_AGENT) && !defined(WOLFSSH_NO_ED25519) \
    && !defined(NO_WOLFSSH_CLIENT)
    TestAgentEd25519UserAuthEmitsSignature();
    TestAgentEd25519UserAuthAgentHangsUp();
    TestAgentEd25519UserAuthReassemblesFragmentedReply();
    TestAgentEd25519UserAuthSetupFailure();
    TestAgentEd25519UserAuthRejectsOversizeSignature();
#endif
#if defined(WOLFSSH_AGENT) && !defined(WOLFSSH_NO_RSA) \
    && !defined(NO_WOLFSSH_CLIENT) \
    && !(defined(WOLFSSH_NO_RSA_SHA2_256) && defined(WOLFSSH_NO_RSA_SHA2_512))
    TestAgentRsaUserAuthOpenSshServer();
#ifndef WOLFSSH_NO_RSA_SHA2_256
    TestAgentRsaUserAuthSha256Server();
#endif
    TestAgentRsaUserAuthAgentWithoutKey();
    TestAgentRsaUserAuthRefusesIgnoredFlags();
    TestAgentRsaUserAuthRefusesMismatchedBlob();
    TestAgentRsaUserAuthRejectsOversizeSignature();
#if defined(WOLFSSH_OSSH_CERTS) && !defined(WOLFSSH_NO_OSSH_CERT_RSA)
    TestAgentOsshRsaCertUserAuthWolfSshServer();
    TestAgentOsshRsaCertUserAuthRejectsOversizeSignature();
    TestAgentOsshRsaCertUserAuthRefusesIgnoredFlags();
#endif
#endif
#if defined(WOLFSSH_AGENT) && !defined(WOLFSSH_NO_ECDSA) \
    && !defined(NO_WOLFSSH_CLIENT)
#ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP256
    TestAgentEcdsaP256UserAuth();
#endif
#ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP384
    TestAgentEcdsaP384UserAuth();
#endif
#ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP521
    TestAgentEcdsaP521UserAuth();
#endif
#endif
#if defined(WOLFSSH_FWD) && !defined(NO_WOLFSSH_CLIENT)
    TestForwardedTcpipRegisteredIsAccepted();
    TestForwardedTcpipUnregisteredSendsOpenFail();
    TestForwardedTcpipWildcardBindMatchesAnyAddr();
    TestForwardedTcpipCancelledSendsOpenFail();
    TestForwardedTcpipReusedPeerIdRefused();
    TestForwardedTcpipPortZeroMatchesBoundPort();
    TestForwardedTcpipRefusedForwardSendsOpenFail();
    TestForwardedTcpipNoForwardsRefusesOpen();
    TestForwardedTcpipMatchOffNoForwardsAccepts();
    TestForwardedTcpipCancelConfirmedSendsOpenFail();
    TestForwardedTcpipCancelPendingStopsMatching();
    TestForwardedTcpipCancelRefusedRestoresMatching();
    TestForwardedTcpipCancelRefusedKeepsForward();
    TestForwardedTcpipUnmatchedCancelKeepsForward();
    TestForwardedTcpipCancelBeforeSetupReply();
    TestForwardedTcpipCancelBeforeSetupReplyKeepsOther();
    TestForwardedTcpipSetupAndCancelBothRefusedDrops();
    TestForwardedTcpipDuplicateSetupIsOneForward();
    TestForwardedTcpipDuplicateSetupRefusalKeepsForward();
    TestForwardedTcpipDuplicateSetupLaterSuccessBinds();
    TestForwardedTcpipDuplicateSetupBothRefusedDrops();
    TestForwardedTcpipSetupAfterPendingCancelKeepsForward();
    TestForwardedTcpipSetupAfterPendingCancelRefusedDrops();
    TestForwardedTcpipRefusedCancelThenCancelDrops();
    TestForwardedTcpipOverlappingCancelsLastOneSettles();
    TestForwardedTcpipNoReplyCancelOverridesPending();
    TestForwardedTcpipConfirmedCancelDropsEarlierSuccess();
    TestForwardedTcpipConfirmedCancelThenSetupBinds();
    TestForwardedTcpipPortZeroReplyFoldsDuplicate();
    TestForwardedTcpipPortZeroFoldSettlesQueuedCancel();
    TestForwardedTcpipPostSendErrorStillRegisters();
    TestForwardedTcpipFailedSendRegistersNothing();
    TestForwardedTcpipReentrantSetupDuringSend();
    TestForwardedTcpipReentrantRequestKeepsSendOrder();
    TestForwardedTcpipReplyDuringSendTakesSlot();
    TestForwardedTcpipReplyFromSendCommits();
    TestForwardedTcpipRefusalFromSendDropsForward();
    TestForwardedTcpipPortZeroReplyFromSendBinds();
    TestForwardedTcpipCommitFoldsSettledDuplicate();
    TestForwardedTcpipSettleFoldRebindsSendingCancel();
    TestForwardedTcpipFailedSendDiscardsAnsweredSlot();
    TestForwardedTcpipRefusalFromSendSeesSendingCancel();
    TestForwardedTcpipRefusalDuringSendDropsForward();
    TestForwardedTcpipPortZeroReplyDuringSendBinds();
    TestForwardedTcpipRequestAfterReplyDuringSend();
    TestForwardedTcpipCancelAnsweredDuringResetupKeepsForward();
    TestForwardedTcpipReentrantCancelDuringSend();
    TestForwardedTcpipReentrantCancelOfFirstSetup();
    TestForwardedTcpipReentrantSetupDuringCancel();
    TestForwardedTcpipInboundOpenDuringSend();
    TestForwardedTcpipCancelFromSendDropsForward();
    TestForwardedTcpipSetupFromSendSurvivesCancelReply();
    TestForwardedTcpipOpenDuringSetupSendAccepted();
    TestForwardedTcpipOpenDuringSetupSendRefusesOther();
    TestForwardedTcpipOpenDuringCancelSendRefused();
    TestForwardedTcpipOpenAfterCancelWithReplyRefused();
    TestForwardedTcpipOpenAfterMidSendFailureRefused();
    TestFwdRemoteMatchPortIgnoresBindAddr();
    TestFwdRemoteMatchOffAcceptsUnregistered();
    TestFwdRemoteMatchRejectsBadSetting();
    TestFwdReplyQueueIsCapped();
    TestForwardedTcpipAppRequestKeepsItsOwnReply();
    TestForwardedTcpipWantWriteStillRegisters();
    TestForwardedTcpipInterruptedSendStillRegisters();
    TestInterruptedSendRetriesForAnySender();
    TestGlobalRequestNoReplyQueuesNothing();
#if WOLFSSH_MAX_CHANNELS >= 2
    TestForwardedTcpipRepliesPairInSendOrder();
#endif
    TestForwardedTcpipUnusablePortReplySendsOpenFail();
    TestForwardedTcpipPortZeroOtherPortSendsOpenFail();
#endif /* WOLFSSH_FWD && !NO_WOLFSSH_CLIENT */
    TestKexInitRejectedWhenKeying(ssh);
#if !defined(WOLFSSH_NO_ECDH_SHA2_NISTP256) && !defined(WOLFSSH_NO_RSA) \
    && !defined(WOLFSSH_NO_CURVE25519_SHA256) \
    && !defined(WOLFSSH_NO_RSA_SHA2_256)
    TestFirstPacketFollows();
    TestKexInitReservedNonZeroRejected();
#ifndef NO_WOLFSSH_SERVER
    TestKexInitIgnoresStaleError();
#endif
    TestKexInitNameListCaps();
    TestKexInitEmptyName();
    TestExtInfoEmptyName();
    TestExtInfoNameListCaps();
    TestExtInfoSigAlgsReplace();
    TestKexInitLanguageLengthOverflow();
    TestDoKexInitRejectsWhenPeerIsKeying();
#endif
#if !defined(WOLFSSH_NO_ECDH_SHA2_NISTP256) && !defined(WOLFSSH_NO_RSA)
    TestStrictKexMarkerNegotiation();
    TestStrictKexSurvivesRekeyKexInit();
#endif
#if !defined(WOLFSSH_NO_ECDH_SHA2_NISTP256) && !defined(WOLFSSH_NO_RSA) \
    && !defined(WOLFSSH_NO_CURVE25519_SHA256) \
    && !defined(WOLFSSH_NO_RSA_SHA2_256) \
    && !defined(WOLFSSH_NO_AES_CBC) && !defined(WOLFSSH_NO_AES_CTR) \
    && !defined(WOLFSSH_NO_HMAC_SHA1) && !defined(WOLFSSH_NO_HMAC_SHA2_256)
    TestIndependentAlgoNegotiation();
#ifndef NO_WOLFSSH_CLIENT
    TestIndependentAlgoNegotiationClient();
#endif
    TestEncMismatch();
    TestMacMismatch();
    TestGenerateKeysSplit();
#ifndef NO_WOLFSSH_CLIENT
    TestGenerateKeysSplitClient();
#endif
    TestDoNewKeys();
#endif
#ifndef NO_WOLFSSH_CLIENT
    TestDisconnectSetsDisconnectError();
    TestDisconnectTerminalWithChannel();
    TestDisconnectDrainsBufferedData();
    TestDisconnectBlocksEverySend();
    TestSendDisconnectIsTerminal();
#endif
#ifndef NO_WOLFSSH_SERVER
    TestDisconnectGatesAccept();
#endif
#ifndef NO_WOLFSSH_CLIENT
    TestDisconnectGatesConnect();
    TestDisconnectSilencesInboundReplies();
    TestDisconnectKeepsStreamInStep();
    TestDisconnectDropsLateChannelData();
    TestDisconnectQuietWindowAdjust();
    TestDisconnectBlocksChannelAndFwdSends();
    TestStreamExitReportsDisconnect();
    TestShutdownQuietAfterDisconnect();
    TestHighwaterQuietAfterDisconnect();
    TestAppHighwaterQuietAfterDisconnect();
    TestPeerDisconnectKeepsTrafficQueued(0);
    TestPeerDisconnectKeepsTrafficQueued(1);
    TestShutdownFlushesWithNoChannel();
    TestShutdownFlushClearsWantWrite();
    TestSendIgnorePayload();
    TestSendIgnoreLargestPlain();
#endif
#ifndef NO_WOLFSSH_SERVER
    TestShutdownFlushesQueuedUserAuthFailure();
#endif
#ifndef NO_WOLFSSH_CLIENT
    TestShutdownFlushesQueuedChannelClose();
    TestShutdownFlushShortSendsWithChannel();
    TestShutdownRetryFlushShortSendsWithChannel();
    TestShutdownFlushSettledByTeardown();
    TestShutdownResetOutranksFlush();
    TestQueuedDisconnectFlushes();
    TestShutdownFlushesQueuedDisconnect();
    TestShutdownKeepsFlushWantWrite();
    TestDisconnectTxdClearsOnFlush();
    TestDisconnectOutranksRekey();
    TestWorkerReportsDisconnect();
#endif
#if defined(WOLFSSH_TERM) && !defined(NO_FILESYSTEM) \
    && !defined(NO_WOLFSSH_CLIENT)
    TestTerminalResizeBlockedAfterDisconnect();
    TestTerminalResizeNullSsh();
#endif
#if !(defined(WOLFSSH_NO_RSA) && defined(WOLFSSH_NO_ECDSA_SHA2_NISTP256))
    TestClientBuffersIdempotent();
#endif
#if !defined(NO_WOLFSSH_CLIENT) && !defined(WOLFSSH_NO_PUBKEY_AUTH) \
    && ((!defined(WOLFSSH_NO_RSA) && !defined(WOLFSSH_NO_RSA_SHA2_256)) \
        || !defined(WOLFSSH_NO_ECDSA_SHA2_NISTP256))
    TestUserAuthPkWithoutServerSigAlgs();
    TestClientAuthTriesKeyFirst();
    TestClientAuthPasswordOnlyServer();
    TestClientAuthKeylessCallback();
    TestClientAuthFallbackAndBound();
    TestClientAuthKeyNoSigAlgo();
#ifdef WOLFSSH_KEYBOARD_INTERACTIVE
    TestClientAuthThreeMethodOrder();
#endif
#ifdef PK_ACCEPTED_TEST
    TestUserAuthPkHonorsAcceptedList();
#endif
#ifdef PK_ACCEPTED_TEST_OSSH_RSA
    TestUserAuthOsshRsaCertHonorsAcceptedList();
    TestUserAuthOsshRsaCertClientFollowsSigAlgs();
#endif
#endif
    TestPasswordEofNoCrash();
    TestPasswordBufferWiped();
#ifndef NO_WOLFSSH_CLIENT
    TestWorkerReadsWhenSendWouldBlock();
#endif

#ifdef KEXDH_REPLY_REGRESS_KEX_ALGO
    #ifndef WOLFSSH_NO_RSA_SHA2_256
    TestAppChannelsCtxInherits();
    TestAppChannelsAcceptStopsAtUserAuth();
    TestAppChannelsNoShellCbRejects();
    TestAppChannelsLateEnableReturns();
    TestSessionReqRejectedKeepsAcceptWaiting();
    TestKexDhReplyRejectsRsaSha2_256SigNameDowngrade();
    #endif
    #ifndef WOLFSSH_NO_RSA_SHA2_512
    TestKexDhReplyRejectsRsaSha2_512SigNameDowngrade();
    #endif
    #ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP256
    TestKexDhReplyRejectsEccSigNameDowngrade();
    #endif
    #if !defined(WOLFSSH_NO_RSA_SHA2_256) && \
        !defined(WOLFSSH_NO_ECDSA_SHA2_NISTP256)
    TestKexDhReplyNoMatchingHostKey();
    #endif
    #ifndef WOLFSSH_NO_ED25519
    TestKexDhReplyRejectsEd25519SigNameDowngrade();
    #endif
    TestKexDhReplyRejectsNoPublicKeyCheck();
    TestKexDhReplyRejectsWhenCallbackRejects();
    #ifndef WOLFSSH_NO_RSA_SHA2_256
    TestKexDhReplyRejectsRsaSha2_256CorruptSig();
    #endif
    #ifndef WOLFSSH_NO_RSA_SHA2_512
    TestKexDhReplyRejectsRsaSha2_512CorruptSig();
    #endif
    #ifndef WOLFSSH_NO_RSA_SHA2_256
    TestKexDhReplyRejectsRsaSigTrailingByte();
    #endif
    #ifndef WOLFSSH_NO_SSH_RSA_SHA1
    TestKexDhReplyAcceptsSshRsa();
    #endif
    #ifndef WOLFSSH_NO_ECDSA_SHA2_NISTP256
    TestKexDhReplyRejectsEccCorruptSig();
    #endif
    #ifndef WOLFSSH_NO_ED25519
    TestKexDhReplyRejectsEd25519CorruptSig();
    #endif
    TestKexDhReplyRejectsSigNameOverrun();
    TestKexSecretWipedPerKex();
    TestKexSecretWipedOnServerSendFail();
    TestOutputBacklogBoundedGlobalRequest();
    #ifdef REGRESS_TRUNC_KEX_ALGO
    TestKexDhReplyTruncatedFSendsDisconnect();
    TestKexDhInitTruncatedESendsDisconnect();
    TestKexDhInitEmptyESendsDisconnect();
    #endif
    #ifdef REGRESS_HYBRID_KEX_ALGO
    TestKexHybridReplyTruncatedFSendsDisconnect();
    #endif
    #ifdef REGRESS_X25519_LOW_ORDER
    TestKexX25519LowOrderSendsDisconnect();
    #endif
    #ifdef REGRESS_GEX_KEX_ALGO
    TestKexDhGexGroupShrunkPrimeSendsDisconnect();
    TestKexDhGexGroupBadGeneratorSendsDisconnect();
    #endif
    /* Strict KEX, the Terrapin mitigation (CVE-2023-48795) */
    TestStrictKexNegotiatedByDefault();
    TestStrictKexClientOptOut();
    TestStrictKexServerOptOut();
    TestStrictKexMarkerNotSentOnRekey();
    TestStrictKexResetsSequenceNumbers();
    TestStrictKexResetsSequenceNumbersOnRekey();
    TestSecondTriggerSendsNoKexInit();
    TestSecondHighwaterSendsNoKexInit();
    TestNullHighwaterCbRekeys();
    TestTriggerAfterNewKeysSendsNoKexInit();
    TestRekeyHoldsNonTransport();
    TestRekeyHoldCapped();
    TestRekeyReleaseFailDisconnects();
    TestShutdownDeliversHeldTeardown();
#if !defined(WOLFSSL_STATIC_MEMORY) && !defined(WOLFSSL_DEBUG_MEMORY)
    TestRekeyReleaseReservesOnce();
#endif
    #ifdef WOLFSSH_FWD
    TestRekeyHoldsChannelOpen();
    #endif
    TestPeerRekeyChannelOpenDisconnects();
    #ifndef WOLFSSH_NO_AES_GCM
    TestTerrapinInjectionAcceptedWithoutStrictKex();
    #endif
    #ifndef WOLFSSH_NO_CHACHA20_POLY1305
    TestTerrapinInjectionBreaksChachaWithoutStrictKex();
    #endif
    TestTerrapinInjectionRejectedWithStrictKex();
    TestTerrapinInjectionRejectedByServer();
    TestStrictKexTakesInjectedDisconnect();
    TestPreKexInitInjectionRejectedWithStrictKex();
    TestOutOfTurnKexMsgRejectedWithStrictKex();
    TestStrictKexFailedNewKeysNotCounted();
    TestStrictKexHoldsSendIgnore();
    TestSendIgnoreLargestKeyed();
    #ifndef WOLFSSH_NO_AES_GCM
    TestPreKexInitInjectionAcceptedWithoutStrictKex();
    #endif
    TestChannelSendPreFlushWantWrite();
    TestChannelSendPreFlushStartsRekey();
    TestChannelSendPreFlushRekeyBlocks();
    #ifdef WOLFSSH_SFTP
    TestSftpConnectPreFlushStartsRekey();
    #endif
#endif

    /* a completed flush clears a stale WS_WANT_WRITE */
    TestSendPacketClearsStaleWantWrite();
#ifdef WOLFSSH_SFTP
#ifndef NO_WOLFSSH_CLIENT
    TestOct2DecRejectsInvalidNonLeadingDigit();
    TestSftpClientReplyLenBound();
#endif
    TestSftpBufferSendPendingOutput();
    /* a packet-size cut is not reported as WS_WANT_WRITE */
    TestSftpBufferSendPacketCap();
#ifndef NO_WOLFSSH_CLIENT
    /* a client request held by the window or a rekey says which */
    TestSftpClientRequestStopped();
    /* a held request resumes, goes out once and clears its state */
    TestSftpClientHeldResume();
#endif
    /* the attribute encoder and decoder agree, extensions included */
    TestSftpAttributesRoundTrip();
    #if !defined(NO_WOLFSSH_SERVER) && !defined(USE_WINDOWS_API) && \
            !defined(NO_FILESYSTEM)
    /* fenrir 4232/4343/4346/4349: forged SFTP file handles must be rejected */
    TestSftpForgedHandleRejected();
    #ifndef NO_WOLFSSH_DIR
    /* file and directory handle IDs share one namespace and never cross-close */
    TestSftpHandleNamespaceIsolation();
    #endif
    /* open file handles are capped per session */
    TestSftpHandleLimit();
    #ifndef NO_WOLFSSH_DIR
    /* open directory handles are capped per session */
    TestSftpDirHandleLimit();
    /* READDIR replies are bounded and resume where the last one stopped */
    TestSftpReadDirBounded();
    /* an entry too long to stat is listed, not an error */
    TestSftpReadDirLongName();
    #if defined(USE_WOLFSSL_MEMORY) && !defined(WOLFSSL_STATIC_MEMORY) && \
        !defined(WOLFSSL_DEBUG_MEMORY)
    /* allocation failures in READDIR/OPENDIR are errors, not EOF or leaks */
    TestSftpReadDirAllocFailure();
    TestSftpOpenDirAllocFailure();
    #endif
    #endif
    #ifdef WOLFSSH_SFTP_ERRNO
    /* a missing file answers NO_SUCH_FILE, a blocked one PERMISSION_DENIED */
    TestSftpMissingFileStatus();
    #endif
    /* a failed close still drops the handle from the tracking list */
    TestSftpCloseFailureRemovesHandle();
    #ifndef WOLFSSH_NO_SFTP_CONFINE
    /* confinement follows the confine root, not the start path */
    TestSftpStartPathInsideConfineRoot();
    TestSftpStartPathOutsideConfineRoot();
    /* a directory that may be searched but not read can be passed through */
    TestSftpOpenThroughSearchOnlyDir();
    /* a link swapped in after the check is refused by the open walk */
    TestSftpOpenRefusesSwappedLink();
    #endif
    /* SETSTAT/FSETSTAT apply the attributes they acknowledge */
    TestSftpSetStatAttributes();
    /* a refused request still gets its status reply */
    TestSftpFailedRequestsAnswered();
    /* an empty path is not copied from NULL */
    TestSftpEmptyPath();
    /* a reply held by the peer's window reports WS_WINDOW_FULL */
    TestSftpServerReplyWindowFull();
    /* a reply stopped by a rekey reports WS_REKEYING */
    TestSftpServerReplyRekey();
    #endif
    #if !defined(NO_WOLFSSH_SERVER) && !defined(NO_FILESYSTEM)
    /* FXF_APPEND writes land at EOF regardless of the request offset */
    TestSftpAppendWritesAtEof();
    /* REMOVE refuses directories, RENAME refuses an existing newpath */
    TestSftpRemoveRenameSemantics();
    #endif
    #if !defined(NO_WOLFSSH_SERVER) && defined(USE_WINDOWS_API) && \
            !defined(NO_FILESYSTEM)
    /* RecvOpen's Windows open-flag matrix */
    TestSftpWindowsOpenFlagMatrix();
    #endif
    #if defined(WOLFSSL_NUCLEUS) && !defined(NO_WOLFSSH_MKTIME)
    TestNucleusMonthConversion();
    #endif
#endif

#ifdef WOLFSSH_KEYBOARD_INTERACTIVE
    TestKeyboardResponsePreparePacketFailure(ssh, ctx);
    TestKeyboardResponseNoUserAuthCallback(ssh, ctx);
    TestKeyboardResponseNullSsh();
    TestKeyboardResponseNullCtx(ssh);
    #ifndef NO_WOLFSSH_SERVER
    TestKbUsernameChangeDisconnects();
    TestKbSameUserResponseSucceeds();
    TestKbSecondRoundSetupSeesNoResponses();
    TestKbInfoRequestOnServerRefused();
    #endif
#endif

    /* TODO: add app-level regressions that simulate stdin EOF/password
     * prompts and mid-session socket closes once the test harness can
     * drive the wolfssh client without real sockets/tty. */

    ResetSession(ssh);
    wolfSSH_free(ssh);
    wolfSSH_CTX_free(ctx);
#ifndef NO_WOLFSSH_SERVER
    ResetSession(serverSsh);
    wolfSSH_free(serverSsh);
    wolfSSH_CTX_free(serverCtx);
#endif
    wolfSSH_Cleanup();

    printf("regress: PASS\n");
    return 0;
}
