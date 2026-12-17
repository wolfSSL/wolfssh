/* sntrup761.c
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
 * Streamlined NTRU Prime sntrup761 KEM, used by the sntrup761x25519-sha512
 * key exchange (RFC 9941).
 *
 * Derived from public domain code in SUPERCOP 20261216
 * (https://bench.cr.yp.to/supercop.html, supercop-20261216.tar.xz SHA-256
 *   8584089a94bae23ff8701c4703f8f38762288048e0536ee2a9244f2b45a120cc):
 *  - crypto_kem/sntrup761/compact/kem.c, by Daniel J. Bernstein, Chitchanok
 *    Chuengsatiansup, Tanja Lange and Christine van Vredendaal;
 *  - cryptoint/crypto_int{16,32,64}.h, cryptoint 20250414, by Daniel J.
 *    Bernstein;
 *  - crypto_sort/int32/portable4/sort.c and crypto_sort/uint32/useint32/
 *    sort.c, from djbsort.
 * Changes from that code:
 *  - only the portable C paths of the cryptoint helpers are kept;
 *  - int32_minmax() works in 64 bits, as the 32-bit form overflows a
 *    signed int unless built with -fwrapv;
 *  - Encode() and Decode() are iterative instead of recursive with VLAs,
 *    and the working arrays live in one SntrupWork instead of the stack;
 *  - SHA-512 and randomness come from wolfCrypt, and their errors return;
 *  - each list of random words is drawn in one call instead of a call per
 *    word, and read little-endian as urandom32() does.
 */


#ifdef HAVE_CONFIG_H
    #include <config.h>
#endif

#ifdef WOLFSSL_USER_SETTINGS
#include <wolfssl/wolfcrypt/settings.h>
#else
#include <wolfssl/options.h>
#endif

#include <wolfssh/internal.h>
#include <wolfssh/log.h>

#ifndef WOLFSSH_NO_SNTRUP761X25519_SHA512

#include <wolfssl/wolfcrypt/sha512.h>
#include <wolfssl/wolfcrypt/random.h>

#ifdef NO_INLINE
    #include <wolfssh/misc.h>
#else
    #define WOLFSSH_MISC_INCLUDED
    #include "src/misc.c"
#endif


#define SNTRUP_P 761
#define SNTRUP_Q 4591
#define SNTRUP_W 286
#define SNTRUP_Q12 ((SNTRUP_Q - 1) / 2)
#define Hash_bytes 32
#define Small_bytes ((SNTRUP_P + 3) / 4)
#define SecretKeys_bytes (2 * Small_bytes)
#define Confirm_bytes 32

typedef signed char small;
typedef sword16 Fq;
typedef small Inputs[SNTRUP_P];

typedef int (*SntrupRandFn)(void* ctx, byte* out, word32 sz);


/* Value barriers, from the portable cryptoint fallbacks. Reading a volatile
 * zero keeps the compiler from turning the masks back into branches. */
static volatile sword16 sntrup_int16_optblocker = 0;
static volatile sword32 sntrup_int32_optblocker = 0;
static volatile sword64 sntrup_int64_optblocker = 0;

static sword16 int16_negative_mask(sword16 x)
{
    x = (sword16)(x >> (16 - 6));
    x = (sword16)(x + sntrup_int16_optblocker);
    x = (sword16)(x >> 5);
    return x;
}

static sword16 int16_nonzero_mask(sword16 x)
{
    x = (sword16)(x | -x);
    return int16_negative_mask(x);
}

static sword32 int32_negative_mask(sword32 x)
{
    x >>= 32 - 6;
    x += sntrup_int32_optblocker;
    x >>= 5;
    return x;
}

/* The low 32 bits of the 64-bit r and z match SUPERCOP's wrapping 32-bit
 * ones, without the signed overflow. */
static void int32_minmax(sword32* p, sword32* q)
{
    sword32 x = *p;
    sword32 y = *q;
    sword64 r = (sword64)y ^ (sword64)x;
    sword64 z = (sword64)y - (sword64)x;

    z ^= r & (z ^ y);
    z = int32_negative_mask((sword32)z);
    z &= r;
    x ^= (sword32)z;
    y ^= (sword32)z;
    *p = x;
    *q = y;
}

static sword64 int64_bottombit_01(sword64 x)
{
    x &= 1 + sntrup_int64_optblocker;
    return x;
}

/* Bit s of x. cryptoint shifts in constant time for a secret s; the only
 * caller passes a constant. */
static sword64 int64_bitmod_01(sword64 x, int s)
{
    return int64_bottombit_01(x >> s);
}


/* Constant-time sort, supercop crypto_sort/int32/portable4. */
static void sort_int32(sword32* x, long n)
{
    long top, p, q, r, i, j;
    sword32 a;

    if (n < 2)
        return;
    top = 1;
    while (top < n - top)
        top += top;

    for (p = top; p >= 1; p >>= 1) {
        i = 0;
        while (i + 2 * p <= n) {
            for (j = i; j < i + p; ++j)
                int32_minmax(&x[j], &x[j + p]);
            i += 2 * p;
        }
        for (j = i; j < n - p; ++j)
            int32_minmax(&x[j], &x[j + p]);

        i = 0;
        j = 0;
        for (q = top; q > p; q >>= 1) {
            if (j != i) {
                for (;;) {
                    if (j == n - q)
                        goto done;
                    a = x[j + p];
                    for (r = q; r > p; r >>= 1)
                        int32_minmax(&a, &x[j + r]);
                    x[j + p] = a;
                    ++j;
                    if (j == i + p) {
                        i += 2 * p;
                        break;
                    }
                }
            }
            while (i + p <= n - q) {
                for (j = i; j < i + p; ++j) {
                    a = x[j + p];
                    for (r = q; r > p; r >>= 1)
                        int32_minmax(&a, &x[j + r]);
                    x[j + p] = a;
                }
                i += 2 * p;
            }
            /* now i + p > n - q */
            j = i;
            while (j < n - q) {
                a = x[j + p];
                for (r = q; r > p; r >>= 1)
                    int32_minmax(&a, &x[j + r]);
                x[j + p] = a;
                ++j;
            }
        done: ;
        }
    }
}

/* supercop crypto_sort/uint32/useint32 */
static void sort_uint32(word32* x, long n)
{
    long j;

    for (j = 0; j < n; ++j)
        x[j] ^= 0x80000000;
    sort_int32((sword32*)x, n);
    for (j = 0; j < n; ++j)
        x[j] ^= 0x80000000;
}


static small F3_freeze(sword16 x)
{
    return (small)(x - 3 * ((10923 * x + 16384) >> 15));
}

static Fq Fq_freeze(sword32 x)
{
    const sword32 q16 = (0x10000 + SNTRUP_Q / 2) / SNTRUP_Q;
    const sword32 q20 = (0x100000 + SNTRUP_Q / 2) / SNTRUP_Q;
    const sword32 q28 = (0x10000000 + SNTRUP_Q / 2) / SNTRUP_Q;

    x -= SNTRUP_Q * ((q16 * x) >> 16);
    x -= SNTRUP_Q * ((q20 * x) >> 20);
    return (Fq)(x - SNTRUP_Q * ((q28 * x + 0x8000000) >> 28));
}

static int Weightw_mask(const small* r)
{
    int i, weight = 0;

    for (i = 0; i < SNTRUP_P; ++i)
        weight += (int)int64_bottombit_01(r[i]);
    return int16_nonzero_mask((sword16)(weight - SNTRUP_W));
}

static void uint32_divmod_uint14(word32* Q, word16* r, word32 x, word16 m)
{
    word32 qpart, mask, v = 0x80000000 / m;

    qpart = (word32)((x * (word64)v) >> 31);
    x -= qpart * m;
    *Q = qpart;
    qpart = (word32)((x * (word64)v) >> 31);
    x -= qpart * m;
    *Q += qpart;
    x -= m;
    *Q += 1;
    mask = (word32)int32_negative_mask((sword32)x);
    x += mask & (word32)m;
    *Q += mask;
    *r = (word16)x;
}

static word16 uint32_mod_uint14(word32 x, word16 m)
{
    word32 Q;
    word16 r;

    uint32_divmod_uint14(&Q, &r, x, m);
    return r;
}

/* Encodes R[0..len) with moduli M[0..len). R and M are used as scratch and
 * overwritten. SUPERCOP's code recurses on a half-length list; each pass of
 * the loop here is one level of that recursion, kept in place. Only public
 * values (public keys, ciphertexts) are encoded. */
static void Encode(byte* out, word16* R, word16* M, long len)
{
    long i;
    word32 r, m, m0;

    while (len > 1) {
        for (i = 0; i < len - 1; i += 2) {
            m0 = M[i];
            r = R[i] + R[i + 1] * m0;
            m = M[i + 1] * m0;
            while (m >= 16384) {
                *out++ = (byte)r;
                r >>= 8;
                m = (m + 255) >> 8;
            }
            R[i / 2] = (word16)r;
            M[i / 2] = (word16)m;
        }
        if (i < len) {
            R[i / 2] = R[i];
            M[i / 2] = M[i];
        }
        len = (len + 1) / 2;
    }
    if (len == 1) {
        r = R[0];
        m = M[0];
        while (m > 1) {
            *out++ = (byte)r;
            r >>= 8;
            m = (m + 255) >> 8;
        }
    }
}

/* Levels of Decode() for SNTRUP_P entries: 761, 381, 191, ..., 2, 1. */
#define DECODE_LEVELS 16
#define DECODE_M_SZ (2 * SNTRUP_P + DECODE_LEVELS)

/* Scratch for encoding and decoding SNTRUP_P values. */
typedef struct {
    word16 R[SNTRUP_P];
    word16 M[SNTRUP_P];
    word16 levelM[DECODE_M_SZ];   /* the moduli of every level, in order */
    word16 bottomr[SNTRUP_P];     /* the low bytes taken at every level */
    byte bottomShift[SNTRUP_P];   /* 0, 8 or 16: log2 of bottomt */
} SntrupCodec;

/* All the working memory of one KEM operation. SUPERCOP keeps these arrays on
 * the stack, about 25 KB at the deepest point; here the entry points allocate
 * one of these, on the heap for WOLFSSH_SMALL_STACK, and wipe it once. */
typedef struct {
    /* For the leaf routines, which never run at the same time. */
    union {
        sword32 multFq[SNTRUP_P + SNTRUP_P - 1];    /* Rq_mult_small */
        sword16 mult3[SNTRUP_P + SNTRUP_P - 1];     /* R3_mult */
        struct {
            Fq f[SNTRUP_P + 1], g[SNTRUP_P + 1];
            Fq v[SNTRUP_P + 1], r[SNTRUP_P + 1];
        } rq;                                       /* Rq_recip3 */
        struct {
            small f[SNTRUP_P + 1], g[SNTRUP_P + 1];
            small v[SNTRUP_P + 1], r[SNTRUP_P + 1];
        } r3;                                       /* R3_recip */
        SntrupCodec codec;                          /* encode, decode */
        word32 L[SNTRUP_P];                         /* random words */
    } leaf;
    /* For the core of each operation. Decapsulation runs ZDecrypt then
     * ZEncrypt, one after the other, so they can share. */
    union {
        struct {
            Fq h[SNTRUP_P], finv[SNTRUP_P];
            small f[SNTRUP_P], v[SNTRUP_P], g[SNTRUP_P];
        } kg;                                       /* ZKeyGen, KeyGen */
        struct {
            Fq h[SNTRUP_P], c[SNTRUP_P], hr[SNTRUP_P];
        } enc;                                      /* ZEncrypt, Encrypt */
        struct {
            Fq c[SNTRUP_P], cf[SNTRUP_P], cf3[SNTRUP_P];
            small f[SNTRUP_P], v[SNTRUP_P], e[SNTRUP_P], ev[SNTRUP_P];
        } dec;                                      /* ZDecrypt, Decrypt */
    } u;
    Inputs r;
    byte r_enc[Small_bytes];
    byte cnew[WS_SNTRUP761_CIPHERTEXT_SIZE];
    byte cache[Hash_bytes];
    byte hashInput[Hash_bytes + WS_SNTRUP761_CIPHERTEXT_SIZE];
} SntrupWork;

/* Inverse of Encode(): decodes len values with moduli M from S into out. The
 * downward pass walks the levels SUPERCOP's recursion would, recording
 * each level's moduli and low bytes; the upward pass rebuilds the values in
 * out, in place. Only public values are decoded. */
static void Decode(word16* out, const byte* S, const word16* M, long len,
        SntrupCodec* sc)
{
    long lens[DECODE_LEVELS], mOff[DECODE_LEVELS], bOff[DECODE_LEVELS];
    long i, j, n;
    int k, level;
    word32 m, r, r1;
    word16 r0;
    word16* Mk;
    word16* Mn;

    for (i = 0; i < len; ++i)
        sc->levelM[i] = M[i];
    lens[0] = len;
    mOff[0] = 0;
    bOff[0] = 0;
    k = 0;

    while (lens[k] > 1) {
        n = lens[k];
        Mk = sc->levelM + mOff[k];
        Mn = Mk + n;
        for (i = 0; i < n - 1; i += 2) {
            j = bOff[k] + i / 2;
            m = Mk[i] * (word32)Mk[i + 1];
            if (m > 256 * 16383) {
                sc->bottomShift[j] = 16;
                sc->bottomr[j] = (word16)(S[0] + 256 * S[1]);
                S += 2;
                Mn[i / 2] = (word16)((((m + 255) >> 8) + 255) >> 8);
            }
            else if (m >= 16384) {
                sc->bottomShift[j] = 8;
                sc->bottomr[j] = S[0];
                S += 1;
                Mn[i / 2] = (word16)((m + 255) >> 8);
            }
            else {
                sc->bottomShift[j] = 0;
                sc->bottomr[j] = 0;
                Mn[i / 2] = (word16)m;
            }
        }
        if (i < n)
            Mn[i / 2] = Mk[i];
        lens[k + 1] = (n + 1) / 2;
        mOff[k + 1] = mOff[k] + n;
        bOff[k + 1] = bOff[k] + n / 2;
        k++;
    }

    Mk = sc->levelM + mOff[k];
    if (Mk[0] == 1)
        out[0] = 0;
    else if (Mk[0] <= 256)
        out[0] = uint32_mod_uint14(S[0], Mk[0]);
    else
        out[0] = uint32_mod_uint14(S[0] + (((word16)S[1]) << 8), Mk[0]);

    /* out[0..lens[level + 1]) holds the next level's values. Expand them to
     * lens[level] values, from the top down so nothing is overwritten
     * before it is read. */
    for (level = k - 1; level >= 0; level--) {
        n = lens[level];
        Mk = sc->levelM + mOff[level];
        if (n & 1)
            out[n - 1] = out[(n - 1) / 2];
        for (i = n / 2 - 1; i >= 0; i--) {
            j = bOff[level] + i;
            r = sc->bottomr[j] + ((word32)out[i] << sc->bottomShift[j]);
            uint32_divmod_uint14(&r1, &r0, r, Mk[2 * i]);
            r1 = uint32_mod_uint14(r1, Mk[2 * i + 1]);
            out[2 * i] = r0;
            out[2 * i + 1] = (word16)r1;
        }
    }
}

static void R3_fromRq(small* out, const Fq* r)
{
    int i;

    for (i = 0; i < SNTRUP_P; ++i)
        out[i] = F3_freeze(r[i]);
}

static void R3_mult(small* h, const small* f, const small* g, sword16* fg)
{
    int i, j;

    for (i = 0; i < SNTRUP_P + SNTRUP_P - 1; ++i)
        fg[i] = 0;
    for (i = 0; i < SNTRUP_P; ++i)
        for (j = 0; j < SNTRUP_P; ++j)
            fg[i + j] = (sword16)(fg[i + j] + f[i] * (sword16)g[j]);
    for (i = SNTRUP_P; i < SNTRUP_P + SNTRUP_P - 1; ++i)
        fg[i - SNTRUP_P] = (sword16)(fg[i - SNTRUP_P] + fg[i]);
    for (i = SNTRUP_P; i < SNTRUP_P + SNTRUP_P - 1; ++i)
        fg[i - SNTRUP_P + 1] = (sword16)(fg[i - SNTRUP_P + 1] + fg[i]);
    for (i = 0; i < SNTRUP_P; ++i)
        h[i] = F3_freeze(fg[i]);
}

static int R3_recip(small* out, const small* in, SntrupWork* w)
{
    small* f = w->leaf.r3.f;
    small* g = w->leaf.r3.g;
    small* v = w->leaf.r3.v;
    small* r = w->leaf.r3.r;
    int sign, swap, t, i, loop, delta = 1;

    for (i = 0; i < SNTRUP_P + 1; ++i)
        v[i] = 0;
    for (i = 0; i < SNTRUP_P + 1; ++i)
        r[i] = 0;
    r[0] = 1;
    for (i = 0; i < SNTRUP_P; ++i)
        f[i] = 0;
    f[0] = 1;
    f[SNTRUP_P - 1] = f[SNTRUP_P] = -1;
    for (i = 0; i < SNTRUP_P; ++i)
        g[SNTRUP_P - 1 - i] = in[i];
    g[SNTRUP_P] = 0;
    for (loop = 0; loop < 2 * SNTRUP_P - 1; ++loop) {
        for (i = SNTRUP_P; i > 0; --i)
            v[i] = v[i - 1];
        v[0] = 0;
        sign = -g[0] * f[0];
        swap = int16_negative_mask((sword16)-delta)
            & int16_nonzero_mask(g[0]);
        delta ^= swap & (delta ^ -delta);
        delta += 1;
        for (i = 0; i < SNTRUP_P + 1; ++i) {
            t = swap & (f[i] ^ g[i]);
            f[i] = (small)(f[i] ^ t);
            g[i] = (small)(g[i] ^ t);
            t = swap & (v[i] ^ r[i]);
            v[i] = (small)(v[i] ^ t);
            r[i] = (small)(r[i] ^ t);
        }
        for (i = 0; i < SNTRUP_P + 1; ++i)
            g[i] = F3_freeze((sword16)(g[i] + sign * f[i]));
        for (i = 0; i < SNTRUP_P + 1; ++i)
            r[i] = F3_freeze((sword16)(r[i] + sign * v[i]));
        for (i = 0; i < SNTRUP_P; ++i)
            g[i] = g[i + 1];
        g[SNTRUP_P] = 0;
    }
    sign = f[0];
    for (i = 0; i < SNTRUP_P; ++i)
        out[i] = (small)(sign * v[SNTRUP_P - 1 - i]);
    return int16_nonzero_mask((sword16)delta);
}

static void Rq_mult_small(Fq* h, const Fq* f, const small* g, sword32* fg)
{
    int i, j;

    for (i = 0; i < SNTRUP_P + SNTRUP_P - 1; ++i)
        fg[i] = 0;
    for (i = 0; i < SNTRUP_P; ++i)
        for (j = 0; j < SNTRUP_P; ++j)
            fg[i + j] += f[i] * (sword32)g[j];
    for (i = SNTRUP_P; i < SNTRUP_P + SNTRUP_P - 1; ++i)
        fg[i - SNTRUP_P] += fg[i];
    for (i = SNTRUP_P; i < SNTRUP_P + SNTRUP_P - 1; ++i)
        fg[i - SNTRUP_P + 1] += fg[i];
    for (i = 0; i < SNTRUP_P; ++i)
        h[i] = Fq_freeze(fg[i]);
}

static void Rq_mult3(Fq* h, const Fq* f)
{
    int i;

    for (i = 0; i < SNTRUP_P; ++i)
        h[i] = Fq_freeze(3 * f[i]);
}

static Fq Fq_recip(Fq a1)
{
    int i = 1;
    Fq ai = a1;

    while (i < SNTRUP_Q - 2) {
        ai = Fq_freeze(a1 * (sword32)ai);
        i += 1;
    }
    return ai;
}

/* SUPERCOP returns a mask from delta, but the reciprocal of a short
 * polynomial always exists, and SUPERCOP never reads the mask. */
static void Rq_recip3(Fq* out, const small* in, SntrupWork* w)
{
    Fq* f = w->leaf.rq.f;
    Fq* g = w->leaf.rq.g;
    Fq* v = w->leaf.rq.v;
    Fq* r = w->leaf.rq.r;
    Fq scale;
    int swap, t, i, loop, delta = 1;
    sword32 f0, g0;

    for (i = 0; i < SNTRUP_P + 1; ++i)
        v[i] = 0;
    for (i = 0; i < SNTRUP_P + 1; ++i)
        r[i] = 0;
    r[0] = Fq_recip(3);
    for (i = 0; i < SNTRUP_P; ++i)
        f[i] = 0;
    f[0] = 1;
    f[SNTRUP_P - 1] = f[SNTRUP_P] = -1;
    for (i = 0; i < SNTRUP_P; ++i)
        g[SNTRUP_P - 1 - i] = in[i];
    g[SNTRUP_P] = 0;
    for (loop = 0; loop < 2 * SNTRUP_P - 1; ++loop) {
        for (i = SNTRUP_P; i > 0; --i)
            v[i] = v[i - 1];
        v[0] = 0;
        swap = int16_negative_mask((sword16)-delta)
            & int16_nonzero_mask(g[0]);
        delta ^= swap & (delta ^ -delta);
        delta += 1;
        for (i = 0; i < SNTRUP_P + 1; ++i) {
            t = swap & (f[i] ^ g[i]);
            f[i] = (Fq)(f[i] ^ t);
            g[i] = (Fq)(g[i] ^ t);
            t = swap & (v[i] ^ r[i]);
            v[i] = (Fq)(v[i] ^ t);
            r[i] = (Fq)(r[i] ^ t);
        }
        f0 = f[0];
        g0 = g[0];
        for (i = 0; i < SNTRUP_P + 1; ++i)
            g[i] = Fq_freeze(f0 * g[i] - g0 * f[i]);
        for (i = 0; i < SNTRUP_P + 1; ++i)
            r[i] = Fq_freeze(f0 * r[i] - g0 * v[i]);
        for (i = 0; i < SNTRUP_P; ++i)
            g[i] = g[i + 1];
        g[SNTRUP_P] = 0;
    }
    scale = Fq_recip(f[0]);
    for (i = 0; i < SNTRUP_P; ++i)
        out[i] = Fq_freeze(scale * (sword32)v[SNTRUP_P - 1 - i]);
}

static void Round(Fq* out, const Fq* a)
{
    int i;

    for (i = 0; i < SNTRUP_P; ++i)
        out[i] = (Fq)(a[i] - F3_freeze(a[i]));
}

static void Short_fromlist(small* out, word32* L)
{
    int i;

    for (i = 0; i < SNTRUP_W; ++i)
        L[i] = L[i] & (word32)-2;
    for (i = SNTRUP_W; i < SNTRUP_P; ++i)
        L[i] = (L[i] & (word32)-3) | 1;
    sort_uint32(L, SNTRUP_P);
    for (i = 0; i < SNTRUP_P; ++i)
        out[i] = (small)((L[i] & 3) - 1);
}

/* out = first 32 bytes of SHA-512(b || in) */
static int Hash_prefix(byte* out, byte b, const byte* in, word32 inlen)
{
    wc_Sha512 sha;
    byte h[WC_SHA512_DIGEST_SIZE];
    int ret;

    ret = wc_InitSha512(&sha);
    if (ret == 0) {
        ret = wc_Sha512Update(&sha, &b, 1);
        if (ret == 0)
            ret = wc_Sha512Update(&sha, in, inlen);
        if (ret == 0)
            ret = wc_Sha512Final(&sha, h);
        wc_Sha512Free(&sha);
    }
    if (ret == 0)
        WMEMCPY(out, h, Hash_bytes);
    WS_FORCEZERO(&sha, sizeof(sha));
    WS_FORCEZERO(h, sizeof(h));
    return ret;
}

/* Fills L with SNTRUP_P random 32-bit words, read little-endian. */
static int Random_words(word32* L, SntrupRandFn rand, void* randCtx)
{
    byte* b = (byte*)L;
    int ret, i;

    ret = rand(randCtx, b, (word32)(SNTRUP_P * sizeof(word32)));
    if (ret == 0) {
        for (i = 0; i < SNTRUP_P; ++i) {
            L[i] = (word32)b[4 * i]
                | ((word32)b[4 * i + 1] << 8)
                | ((word32)b[4 * i + 2] << 16)
                | ((word32)b[4 * i + 3] << 24);
        }
    }
    return ret;
}

static int Short_random(small* out, SntrupWork* w, SntrupRandFn rand,
        void* randCtx)
{
    int ret;

    ret = Random_words(w->leaf.L, rand, randCtx);
    if (ret == 0)
        Short_fromlist(out, w->leaf.L);
    return ret;
}

static int Small_random(small* out, SntrupWork* w, SntrupRandFn rand,
        void* randCtx)
{
    word32* L = w->leaf.L;
    int ret, i;

    ret = Random_words(L, rand, randCtx);
    if (ret == 0) {
        for (i = 0; i < SNTRUP_P; ++i)
            out[i] = (small)((((L[i] & 0x3fffffff) * 3) >> 30) - 1);
    }
    return ret;
}

static int KeyGen(Fq* h, small* f, small* ginv, SntrupWork* w,
        SntrupRandFn rand, void* randCtx)
{
    small* g = w->u.kg.g;
    Fq* finv = w->u.kg.finv;
    int ret;

    for (;;) {
        ret = Small_random(g, w, rand, randCtx);
        if (ret != 0 || R3_recip(ginv, g, w) == 0)
            break;
    }
    if (ret == 0)
        ret = Short_random(f, w, rand, randCtx);
    if (ret == 0) {
        Rq_recip3(finv, f, w);
        Rq_mult_small(h, finv, g, w->leaf.multFq);
    }
    return ret;
}

static void Encrypt(Fq* c, const small* r, const Fq* h, SntrupWork* w)
{
    Fq* hr = w->u.enc.hr;

    Rq_mult_small(hr, h, r, w->leaf.multFq);
    Round(c, hr);
}

static void Decrypt(small* r, const Fq* c, const small* f, const small* ginv,
        SntrupWork* w)
{
    Fq* cf = w->u.dec.cf;
    Fq* cf3 = w->u.dec.cf3;
    small* e = w->u.dec.e;
    small* ev = w->u.dec.ev;
    int mask, i;

    Rq_mult_small(cf, c, f, w->leaf.multFq);
    Rq_mult3(cf3, cf);
    R3_fromRq(e, cf3);
    R3_mult(ev, e, ginv, w->leaf.mult3);
    mask = Weightw_mask(ev);
    for (i = 0; i < SNTRUP_W; ++i)
        r[i] = (small)(((ev[i] ^ 1) & ~mask) ^ 1);
    for (i = SNTRUP_W; i < SNTRUP_P; ++i)
        r[i] = (small)(ev[i] & ~mask);
}

static void Small_encode(byte* s, const small* f)
{
    int i, j;
    byte x;

    for (i = 0; i < SNTRUP_P / 4; ++i) {
        x = 0;
        for (j = 0; j < 4; ++j)
            x = (byte)(x + ((*f++ + 1) << (2 * j)));
        *s++ = x;
    }
    *s = (byte)(*f + 1);
}

static void Small_decode(small* f, const byte* s)
{
    int i, j;
    byte x;

    for (i = 0; i < SNTRUP_P / 4; ++i) {
        x = *s++;
        for (j = 0; j < 4; ++j)
            *f++ = (small)(((small)((x >> (2 * j)) & 3)) - 1);
    }
    *f = (small)(((small)(*s & 3)) - 1);
}

static void Rq_encode(byte* s, const Fq* r, SntrupCodec* sc)
{
    int i;

    for (i = 0; i < SNTRUP_P; ++i)
        sc->R[i] = (word16)(r[i] + SNTRUP_Q12);
    for (i = 0; i < SNTRUP_P; ++i)
        sc->M[i] = SNTRUP_Q;
    Encode(s, sc->R, sc->M, SNTRUP_P);
}

static void Rq_decode(Fq* r, const byte* s, SntrupCodec* sc)
{
    int i;

    for (i = 0; i < SNTRUP_P; ++i)
        sc->M[i] = SNTRUP_Q;
    Decode(sc->R, s, sc->M, SNTRUP_P, sc);
    for (i = 0; i < SNTRUP_P; ++i)
        r[i] = (Fq)(((Fq)sc->R[i]) - SNTRUP_Q12);
}

static void Rounded_encode(byte* s, const Fq* r, SntrupCodec* sc)
{
    int i;

    for (i = 0; i < SNTRUP_P; ++i)
        sc->R[i] = (word16)(((r[i] + SNTRUP_Q12) * 10923) >> 15);
    for (i = 0; i < SNTRUP_P; ++i)
        sc->M[i] = (SNTRUP_Q + 2) / 3;
    Encode(s, sc->R, sc->M, SNTRUP_P);
}

static void Rounded_decode(Fq* r, const byte* s, SntrupCodec* sc)
{
    int i;

    for (i = 0; i < SNTRUP_P; ++i)
        sc->M[i] = (SNTRUP_Q + 2) / 3;
    Decode(sc->R, s, sc->M, SNTRUP_P, sc);
    for (i = 0; i < SNTRUP_P; ++i)
        r[i] = (Fq)(sc->R[i] * 3 - SNTRUP_Q12);
}

static int ZKeyGen(byte* pk, byte* sk, SntrupWork* w, SntrupRandFn rand,
        void* randCtx)
{
    int ret;

    ret = KeyGen(w->u.kg.h, w->u.kg.f, w->u.kg.v, w, rand, randCtx);
    if (ret == 0) {
        Rq_encode(pk, w->u.kg.h, &w->leaf.codec);
        Small_encode(sk, w->u.kg.f);
        Small_encode(sk + Small_bytes, w->u.kg.v);
    }
    return ret;
}

static void ZEncrypt(byte* C, const Inputs r, const byte* pk, SntrupWork* w)
{
    Rq_decode(w->u.enc.h, pk, &w->leaf.codec);
    Encrypt(w->u.enc.c, r, w->u.enc.h, w);
    Rounded_encode(C, w->u.enc.c, &w->leaf.codec);
}

static void ZDecrypt(Inputs r, const byte* C, const byte* sk, SntrupWork* w)
{
    Small_decode(w->u.dec.f, sk);
    Small_decode(w->u.dec.v, sk + Small_bytes);
    Rounded_decode(w->u.dec.c, C, &w->leaf.codec);
    Decrypt(r, w->u.dec.c, w->u.dec.f, w->u.dec.v, w);
}

static int HashConfirm(byte* h, const byte* r, const byte* cache)
{
    byte x[Hash_bytes * 2];
    int ret;

    ret = Hash_prefix(x, 3, r, Small_bytes);
    if (ret == 0) {
        WMEMCPY(x + Hash_bytes, cache, Hash_bytes);
        ret = Hash_prefix(h, 2, x, sizeof(x));
    }
    WS_FORCEZERO(x, sizeof(x));
    return ret;
}

static int HashSession(byte* k, byte b, const byte* y, const byte* z,
        SntrupWork* w)
{
    byte* x = w->hashInput;
    int ret;

    ret = Hash_prefix(x, 3, y, Small_bytes);
    if (ret == 0) {
        WMEMCPY(x + Hash_bytes, z, WS_SNTRUP761_CIPHERTEXT_SIZE);
        ret = Hash_prefix(k, b, x, sizeof(w->hashInput));
    }
    return ret;
}

static int Hide(byte* c, byte* r_enc, const Inputs r, const byte* pk,
        const byte* cache, SntrupWork* w)
{
    Small_encode(r_enc, r);
    ZEncrypt(c, r, pk, w);
    return HashConfirm(c + WS_SNTRUP761_CIPHERTEXT_SIZE - Confirm_bytes,
            r_enc, cache);
}

static int Ciphertexts_diff_mask(const byte* c, const byte* c2)
{
    word16 differentbits = 0;
    int len = WS_SNTRUP761_CIPHERTEXT_SIZE;

    while (len-- > 0)
        differentbits |= (word16)((*c++) ^ (*c2++));
    return (int)(int64_bitmod_01((sword64)differentbits - 1, 8) - 1);
}


static int Sntrup761_MakeKey(byte* pk, byte* sk, SntrupWork* w,
        SntrupRandFn rand, void* randCtx)
{
    int ret;

    ret = ZKeyGen(pk, sk, w, rand, randCtx);
    if (ret == 0) {
        sk += SecretKeys_bytes;
        WMEMCPY(sk, pk, WS_SNTRUP761_PUBLIC_KEY_SIZE);
        sk += WS_SNTRUP761_PUBLIC_KEY_SIZE;
        ret = rand(randCtx, sk, Small_bytes);
        if (ret == 0)
            ret = Hash_prefix(sk + Small_bytes, 4, pk,
                    WS_SNTRUP761_PUBLIC_KEY_SIZE);
    }
    return ret;
}

static int Sntrup761_Encapsulate(byte* c, byte* k, const byte* pk,
        SntrupWork* w, SntrupRandFn rand, void* randCtx)
{
    int ret;

    ret = Hash_prefix(w->cache, 4, pk, WS_SNTRUP761_PUBLIC_KEY_SIZE);
    if (ret == 0)
        ret = Short_random(w->r, w, rand, randCtx);
    if (ret == 0)
        ret = Hide(c, w->r_enc, w->r, pk, w->cache, w);
    if (ret == 0)
        ret = HashSession(k, 1, w->r_enc, c, w);
    return ret;
}

static int Sntrup761_Decapsulate(byte* k, const byte* c, const byte* sk,
        SntrupWork* w)
{
    const byte* pk = sk + SecretKeys_bytes;
    const byte* rho = pk + WS_SNTRUP761_PUBLIC_KEY_SIZE;
    const byte* cache = rho + Small_bytes;
    int mask, i, ret;

    ZDecrypt(w->r, c, sk, w);
    ret = Hide(w->cnew, w->r_enc, w->r, pk, cache, w);
    if (ret == 0) {
        /* Implicit rejection: on a mismatch, hash rho in place of r. */
        mask = Ciphertexts_diff_mask(c, w->cnew);
        for (i = 0; i < Small_bytes; ++i) {
            w->r_enc[i] = (byte)(w->r_enc[i]
                    ^ (mask & (w->r_enc[i] ^ rho[i])));
        }
        ret = HashSession(k, (byte)(1 + mask), w->r_enc, c, w);
    }
    return ret;
}


static int RngRand(void* ctx, byte* out, word32 sz)
{
    return wc_RNG_GenerateBlock((WC_RNG*)ctx, out, sz);
}

enum {
    SNTRUP_OP_MAKEKEY,
    SNTRUP_OP_ENCAP,
    SNTRUP_OP_DECAP
};

/* Runs one operation with its working memory, then wipes that memory.
 * MAKEKEY: out1 = pk, out2 = sk
 * ENCAP:   out1 = ct, out2 = ss, in1 = pk
 * DECAP:   out1 = ss, in1 = ct, in2 = sk */
static int SntrupRun(int op, byte* out1, byte* out2, const byte* in1,
        const byte* in2, SntrupRandFn rand, void* randCtx, void* heap)
{
    int ret;
#ifdef WOLFSSH_SMALL_STACK
    SntrupWork* w;

    w = (SntrupWork*)WMALLOC(sizeof(SntrupWork), heap, DYNTYPE_PRIVKEY);
    if (w == NULL) {
        WLOG(WS_LOG_ERROR, "sntrup761 op %d out of memory", op);
        return WS_MEMORY_E;
    }
#else
    SntrupWork wStack;
    SntrupWork* w = &wStack;

    WOLFSSH_UNUSED(heap);
#endif

    switch (op) {
        case SNTRUP_OP_MAKEKEY:
            ret = Sntrup761_MakeKey(out1, out2, w, rand, randCtx);
            break;
        case SNTRUP_OP_ENCAP:
            ret = Sntrup761_Encapsulate(out1, out2, in1, w, rand, randCtx);
            break;
        default:
            ret = Sntrup761_Decapsulate(out1, in1, in2, w);
            break;
    }

    WS_FORCEZERO(w, sizeof(SntrupWork));
#ifdef WOLFSSH_SMALL_STACK
    WFREE(w, heap, DYNTYPE_PRIVKEY);
#endif
    if (ret != 0) {
        /* Only MAKEKEY can leave a partial secret. */
        if (op == SNTRUP_OP_MAKEKEY)
            WS_FORCEZERO(out2, WS_SNTRUP761_SECRET_KEY_SIZE);
        /* Only RNG or hash faults land here: a bad ciphertext is rejected
         * implicitly, not with an error. */
        WLOG(WS_LOG_ERROR, "sntrup761 op %d failed, %d", op, ret);
        return WS_CRYPTO_FAILED;
    }
    return WS_SUCCESS;
}

int wsSntrup761_MakeKey(byte* pk, byte* sk, WC_RNG* rng, void* heap)
{
    if (pk == NULL || sk == NULL || rng == NULL)
        return WS_BAD_ARGUMENT;
    return SntrupRun(SNTRUP_OP_MAKEKEY, pk, sk, NULL, NULL,
            RngRand, rng, heap);
}

int wsSntrup761_Encapsulate(byte* ct, byte* ss, const byte* pk, WC_RNG* rng,
        void* heap)
{
    if (ct == NULL || ss == NULL || pk == NULL || rng == NULL)
        return WS_BAD_ARGUMENT;
    return SntrupRun(SNTRUP_OP_ENCAP, ct, ss, pk, NULL, RngRand, rng, heap);
}

int wsSntrup761_Decapsulate(byte* ss, const byte* ct, const byte* sk,
        void* heap)
{
    if (ss == NULL || ct == NULL || sk == NULL)
        return WS_BAD_ARGUMENT;
    return SntrupRun(SNTRUP_OP_DECAP, ss, NULL, ct, sk, NULL, NULL, heap);
}

#ifdef WOLFSSH_TEST_INTERNAL
int wolfSSH_TestSntrup761MakeKey(byte* pk, byte* sk,
        int (*rand)(void* ctx, byte* out, word32 sz), void* randCtx)
{
    if (pk == NULL || sk == NULL || rand == NULL)
        return WS_BAD_ARGUMENT;
    return SntrupRun(SNTRUP_OP_MAKEKEY, pk, sk, NULL, NULL,
            rand, randCtx, NULL);
}

int wolfSSH_TestSntrup761Encapsulate(byte* ct, byte* ss, const byte* pk,
        int (*rand)(void* ctx, byte* out, word32 sz), void* randCtx)
{
    if (ct == NULL || ss == NULL || pk == NULL || rand == NULL)
        return WS_BAD_ARGUMENT;
    return SntrupRun(SNTRUP_OP_ENCAP, ct, ss, pk, NULL, rand, randCtx, NULL);
}
#endif /* WOLFSSH_TEST_INTERNAL */

#endif /* !WOLFSSH_NO_SNTRUP761X25519_SHA512 */
