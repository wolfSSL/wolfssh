/* certman.c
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
 * The certman module contains utility functions wrapping the wolfSSL
 * certificate manager functions to validate user certificates.
 */


#ifdef HAVE_CONFIG_H
    #include <config.h>
#endif

#ifdef WOLFSSL_USER_SETTINGS
    #include <wolfssl/wolfcrypt/settings.h>
#else
    #include <wolfssl/options.h>
#endif


#include <wolfssl/ssl.h>
#include <wolfssl/ocsp.h>
#include <wolfssl/wolfcrypt/asn.h>
#include <wolfssl/wolfcrypt/error-crypt.h>
#include <wolfssl/error-ssl.h>

#include <wolfssh/internal.h>
#include <wolfssh/certman.h>

#ifdef WOLFSSH_WINDOWS_CERT_STORE
    #include <stdlib.h>
    #include <errno.h>
    #include <windows.h>
    #include <wincrypt.h>
    #ifndef CERT_SYSTEM_STORE_LOCATION_MASK
        #define CERT_SYSTEM_STORE_LOCATION_MASK 0x00FF0000
    #endif
    #ifndef CERT_SYSTEM_STORE_LOCATION_SHIFT
        #define CERT_SYSTEM_STORE_LOCATION_SHIFT 16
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
#endif

#ifdef WOLFSSH_CERTS

#ifdef WOLFCRYPT_ONLY
    #error "WOLFSSH_CERTS needs the wolfSSL certificate manager, which WOLFCRYPT_ONLY (--enable-cryptonly) leaves out"
#endif

/* configure warns on its own and builds with -Werror */
#if defined(WOLFSSH_CERTS_OLD_NAME_CONSTRAINTS) && !defined(HAVE_CONFIG_H)
    #ifdef _MSC_VER
        #pragma message("warning: wolfSSL older than 5.9.4 does not apply " \
            "ancestor CA name constraints (CVE-2026-89133); upgrade wolfSSL")
    #else
        #warning "wolfSSL older than 5.9.4 does not apply ancestor CA name constraints (CVE-2026-89133); upgrade wolfSSL"
    #endif
#endif

#ifdef NO_INLINE
    #include <wolfssh/misc.h>
#else
    #define WOLFSSH_MISC_INCLUDED
    #include "src/misc.c"
#endif


#define WLOG_ENTER() do { \
    WLOG(WS_LOG_CERTMAN, "Entering %s()", __func__); \
} while (0)

#define WLOG_LEAVE(x) do { \
    WLOG(WS_LOG_CERTMAN, "Leaving %s(), ret = %d", __func__, (x)); \
} while (0)

#define WLOG_LEAVE_VOID() do { \
    WLOG(WS_LOG_CERTMAN, "Leaving %s()", __func__); \
} while (0)

#define WLOG_LEAVE_PTR(x) do { \
    WLOG(WS_LOG_CERTMAN, "Leaving %s(), ret = %p", __func__, (x)); \
} while (0)

#ifdef DEBUG_WOLFSSH
    #define DUMP(x,y) do { DumpOctetString((x),(y)); } while (0)
#else
    #define DUMP(x,y)
#endif


/* side is CERTMAN_SIDE_ANY until wolfSSH_CERTMAN_SetSide() names the local
 * endpoint; a standalone manager then accepts either SSH key purpose. */
#define CERTMAN_SIDE_ANY (-1)

struct WOLFSSH_CERTMAN {
    void* heap;
    WOLFSSL_CERT_MANAGER* cm;
    int side;
};


/* used to import an external cert manager, frees and replaces existing manager
 * returns WS_SUCCESS on success
 */
int wolfSSH_SetCertManager(WOLFSSH_CTX* ctx, WOLFSSL_CERT_MANAGER* cm)
{
#if LIBWOLFSSL_VERSION_HEX < WOLFSSL_V4_6_0
    WOLFSSH_UNUSED(ctx);
    WOLFSSH_UNUSED(cm);

    WLOG(WS_LOG_CERTMAN, "Importing a cert manager needs wolfSSL 4.6.0");
    return WS_NOT_COMPILED;
#else
    if (ctx == NULL || cm == NULL || ctx->certMan == NULL) {
        return WS_BAD_ARGUMENT;
    }

    /* importing the manager already in use is a no-op beyond the policy;
     * the OCSP policy below is still (re)applied so the documented side
     * effect holds even when the same manager is imported twice */
    if (ctx->certMan->cm != cm) {
        /* Take the reference before mutating the caller's manager so a
         * WS_FATAL_ERROR return always means nothing changed: on an OCSP
         * policy failure below the reference is released again and the
         * caller's manager keeps its previous policy. */
        if (wolfSSL_CertManager_up_ref(cm) != WOLFSSL_SUCCESS) {
            WLOG(WS_LOG_CERTMAN, "Failed to increment cert manager reference");
            return WS_FATAL_ERROR;
        }
    }

#ifdef HAVE_OCSP
    /* an imported manager gets the same policy _CertMan_init() applies, and
     * is rejected if it can't, rather than silently skipping revocation */
    if (wolfSSL_CertManagerEnableOCSP(cm, WOLFSSL_OCSP_CHECKALL)
            != WOLFSSL_SUCCESS) {
        WLOG(WS_LOG_CERTMAN, "Couldn't enable OCSP on imported cert manager");
        if (ctx->certMan->cm != cm) {
            /* drop the reference taken above */
            wolfSSL_CertManagerFree(cm);
        }
        return WS_FATAL_ERROR;
    }
#endif

    if (ctx->certMan->cm != cm) {
        /* free up existing cm if present */
        if (ctx->certMan->cm != NULL) {
            wolfSSL_CertManagerFree(ctx->certMan->cm);
        }
        ctx->certMan->cm = cm;
    }

    return WS_SUCCESS;
#endif
}


static WOLFSSH_CERTMAN* _CertMan_init(WOLFSSH_CERTMAN* cm, void* heap)
{
    WOLFSSH_CERTMAN* ret = NULL;
    WLOG_ENTER();

    ret = cm;
    if (ret != NULL) {
        WMEMSET(ret, 0, sizeof(WOLFSSH_CERTMAN));
        ret->heap = heap;
        ret->side = CERTMAN_SIDE_ANY;
        ret->cm = wolfSSL_CertManagerNew_ex(heap);
        if (ret->cm == NULL) {
            ret = NULL;
        }
    #ifdef HAVE_OCSP
        else {
            int err;

            err = wolfSSL_CertManagerEnableOCSP(ret->cm,
                    WOLFSSL_OCSP_CHECKALL);
            if (err == WOLFSSL_SUCCESS) {
                WLOG(WS_LOG_CERTMAN, "Enabled OCSP");
            }
            else {
                WLOG(WS_LOG_CERTMAN, "Couldn't enable OCSP");
                wolfSSL_CertManagerFree(ret->cm);
                ret = NULL;
            }
        }
    #endif
    }

    WLOG_LEAVE_PTR(ret);
    return ret;
}


static void _CertMan_ResourceFree(WOLFSSH_CERTMAN* cm, void* heap)
{
    WOLFSSH_UNUSED(heap);
    WLOG_ENTER();

    if (cm != NULL) {
        if (cm->cm != NULL) {
            wolfSSL_CertManagerFree(cm->cm);
        }
        WMEMSET(cm, 0, sizeof *cm);
    }

    WLOG_LEAVE_VOID();
}


WOLFSSH_CERTMAN* wolfSSH_CERTMAN_new(void* heap)
{
    WOLFSSH_CERTMAN* cm = NULL;

    WLOG_ENTER();

    cm = (WOLFSSH_CERTMAN*)WMALLOC(sizeof *cm, heap, DYNTYPE_CERTMAN);
    if (cm != NULL) {
        if (_CertMan_init(cm, heap) == NULL) {
            WFREE(cm, heap, DYNTYPE_CERTMAN);
            cm = NULL;
        }
    }

    WLOG_LEAVE_PTR(cm);
    return cm;
}


void wolfSSH_CERTMAN_SetSide(WOLFSSH_CERTMAN* cm, int side)
{
    if (cm != NULL) {
        cm->side = side;
    }
}


void wolfSSH_CERTMAN_free(WOLFSSH_CERTMAN* cm)
{
    WLOG_ENTER();

    if (cm) {
        void* heap = cm->heap;

        _CertMan_ResourceFree(cm, heap);
        WFREE(cm, heap, DYNTYPE_CERTMAN);
    }

    WLOG_LEAVE_VOID();
}


/* return WS_SUCCESS on success */
int wolfSSH_CERTMAN_LoadRootCA_buffer(WOLFSSH_CERTMAN* cm,
        const unsigned char* rootCa, word32 rootCaSz)
{
    int ret = WS_BAD_ARGUMENT;

    WLOG_ENTER();

    if (cm != NULL && rootCa != NULL && rootCaSz > 0) {
        ret = wolfSSL_CertManagerLoadCABuffer(cm->cm, rootCa, rootCaSz,
                WOLFSSL_FILETYPE_ASN1);
        if (ret == WOLFSSL_SUCCESS) {
            ret = WS_SUCCESS;
        }
    }

    WLOG_LEAVE(ret);
    return ret;
}


#ifndef WOLFSSH_NO_FPKI
static int CheckProfile(DecodedCert* cert, int profile);
enum {
    PROFILE_FPKI_WORKSHEET_6 = 6,
    PROFILE_FPKI_WORKSHEET_10 = 10,
    PROFILE_FPKI_WORKSHEET_16 = 16
};
#endif /* WOLFSSH_NO_FPKI */

/* if max chain depth not set in wolfSSL then default to 9 */
#ifndef MAX_CHAIN_DEPTH
    #define MAX_CHAIN_DEPTH 9
#endif

/* Returns 1 if der is a CA: isCA set and, when a KeyUsage extension is
 * present, keyCertSign set. Already signature-verified by the caller, so
 * parse NO_VERIFY. */
static int CertManIntermediateIsCA(WOLFSSH_CERTMAN* cm,
        const unsigned char* der, word32 derSz)
{
    DecodedCert* decoded = NULL;
#ifndef WOLFSSH_SMALL_STACK
    DecodedCert decoded_s;
#endif
    int isCA = 0;

#ifndef WOLFSSH_SMALL_STACK
    decoded = &decoded_s;
#else
    decoded = (DecodedCert*)WMALLOC(sizeof(DecodedCert), cm->heap,
        DYNTYPE_CERT);
#endif

    if (decoded != NULL) {
        wc_InitDecodedCert(decoded, der, derSz, cm->heap);
        if (wc_ParseCert(decoded, CERT_TYPE, NO_VERIFY, NULL) == 0) {
            isCA = decoded->isCA;
        #ifndef ALLOW_INVALID_CERTSIGN
            if (isCA && decoded->extKeyUsageSet &&
                    (decoded->extKeyUsage & KEYUSE_KEY_CERT_SIGN) == 0) {
                /* A KeyUsage extension must assert keyCertSign. This also
                 * rejects a trusted root the peer appends without the bit.
                 * TODO: rework after wolfSSL selfSigned handling is improved. */
                isCA = 0;
            }
        #endif
        }
        wc_FreeDecodedCert(decoded);
    #ifdef WOLFSSH_SMALL_STACK
        WFREE(decoded, cm->heap, DYNTYPE_CERT);
    #endif
    }
    else {
        /* allocation failed; fail closed (not a CA) but log the real cause so
         * it is not mistaken for a genuine non-CA intermediate */
        WLOG(WS_LOG_CERTMAN, "could not allocate cert to check intermediate CA");
    }

    return isCA;
}

/* Verifies one cert against cm->cm, mapping the result to a WS_ code.
 * raw, when not NULL, gets wolfSSL's result. */
static int CertManVerifyOne(WOLFSSH_CERTMAN* cm, const unsigned char* der,
        word32 derSz, int* raw)
{
    int ret;

    ret = wolfSSL_CertManagerVerifyBuffer(cm->cm, der, derSz,
            WOLFSSL_FILETYPE_ASN1);
    if (raw != NULL)
        *raw = ret;
    if (ret == WOLFSSL_SUCCESS) {
        ret = WS_SUCCESS;
    }
    else if (ret == ASN_NO_SIGNER_E) {
        WLOG(WS_LOG_CERTMAN, "cert verify: no signer");
        ret = WS_CERT_NO_SIGNER_E;
    }
    else if (ret == ASN_AFTER_DATE_E) {
        WLOG(WS_LOG_CERTMAN, "cert verify: expired");
        ret = WS_CERT_EXPIRED_E;
    }
    else if (ret == ASN_SIG_CONFIRM_E) {
        WLOG(WS_LOG_CERTMAN, "cert verify: bad sig");
        ret = WS_CERT_SIG_CONFIRM_E;
    }
    else {
        WLOG(WS_LOG_CERTMAN, "cert verify: other error (%d)", ret);
        ret = WS_CERT_OTHER_E;
    }

    return ret;
}

/* Returns 1 when issuer is the signer wolfSSL looks up for child: its
 * subject is child's issuer name and, when child carries an authority key
 * ID, its subject key ID, which wolfSSL derives for a cert without one,
 * matches it. */
static int CertManIsIssuer(WOLFSSH_CERTMAN* cm,
        const unsigned char* issuer, word32 issuerSz,
        const unsigned char* child, word32 childSz)
{
#ifndef WOLFSSH_SMALL_STACK
    DecodedCert decoded[2];
#else
    DecodedCert* decoded;
#endif
    int match = 0;

#ifdef WOLFSSH_SMALL_STACK
    decoded = (DecodedCert*)WMALLOC(2 * sizeof(DecodedCert), cm->heap,
        DYNTYPE_CERT);
    if (decoded == NULL) {
        WLOG(WS_LOG_CERTMAN, "could not allocate certs to match issuer");
        return 0;
    }
#endif

    wc_InitDecodedCert(&decoded[0], issuer, issuerSz, cm->heap);
    wc_InitDecodedCert(&decoded[1], child, childSz, cm->heap);
    if (wc_ParseCert(&decoded[0], CERT_TYPE, NO_VERIFY, NULL) == 0 &&
            wc_ParseCert(&decoded[1], CERT_TYPE, NO_VERIFY, NULL) == 0) {
        match = WMEMCMP(decoded[0].subjectHash, decoded[1].issuerHash,
                sizeof(decoded[0].subjectHash)) == 0;
    #ifndef NO_SKID
        if (match && decoded[1].extAuthKeyIdSet) {
            match = WMEMCMP(decoded[0].extSubjKeyId,
                    decoded[1].extAuthKeyId,
                    sizeof(decoded[0].extSubjKeyId)) == 0;
        }
    #endif
    }
    wc_FreeDecodedCert(&decoded[1]);
    wc_FreeDecodedCert(&decoded[0]);
#ifdef WOLFSSH_SMALL_STACK
    WFREE(decoded, cm->heap, DYNTYPE_CERT);
#endif

    return match;
}

/* Loads the verified CA cert above child into cm->cm as child's signer and
 * returns child's verification result. The typed load retags whichever
 * signer has the cert's key ID, so the cert is first loaded untyped and
 * tagged WOLFSSL_CHAIN_CA, as TLS adds chain CAs, only once child finds a
 * signer: child had none before, so only that shows the load added one.
 * Success or a bad signature shows it, as wolfSSL checks the signature
 * only against a signer it found. Any other result, even a failed
 * allocation, which can surface as a parse error, leaves the cert a
 * trusted root, as do older wolfSSL and NO_SKID builds. */
static int CertManPromote(WOLFSSH_CERTMAN* cm,
        const unsigned char* der, word32 derSz,
        const unsigned char* child, word32 childSz)
{
    int ret;
    int raw = 0;

    if (!CertManIsIssuer(cm, der, derSz, child, childSz)) {
        WLOG(WS_LOG_CERTMAN, "cert above is not the issuer; not promoting");
        return WS_CERT_NO_SIGNER_E;
    }

    ret = wolfSSH_CERTMAN_LoadRootCA_buffer(cm, der, derSz);
    if (ret != WS_SUCCESS) {
        WLOG(WS_LOG_CERTMAN, "couldn't add intermediate cert (%d)", ret);
        return WS_CERT_OTHER_E;
    }

    ret = CertManVerifyOne(cm, child, childSz, &raw);
#ifdef WOLFSSH_CERTMAN_CHAIN_CA
    if ((raw == WOLFSSL_SUCCESS || raw == ASN_SIG_CONFIRM_E) &&
            wolfSSL_CertManagerLoadCABufferType(cm->cm, der, (long)derSz,
                WOLFSSL_FILETYPE_ASN1, 0, WOLFSSL_LOAD_VERIFY_DEFAULT_FLAGS,
                WOLFSSL_CHAIN_CA) != WOLFSSL_SUCCESS) {
        WLOG(WS_LOG_ERROR, "couldn't mark intermediate cert as chain CA; "
                "it is left as a trusted root");
        ret = WS_CERT_OTHER_E;
    }
#endif

    return ret;
}

/* Reads a DER tag and definite length at *idx. On success *idx is advanced
 * to the content, which is *len bytes and lies within sz. */
static int DerGetHeader(const byte* in, word32 sz, word32* idx, byte* tag,
        word32* len)
{
    word32 i = *idx;
    word32 l;
    byte b;
    int n;

    if (i >= sz || sz - i < 2) {
        return -1;
    }
    *tag = in[i++];
    b = in[i++];
    if (b < 0x80) {
        l = b;
    }
    else {
        n = b & 0x7F;
        if (n == 0 || n > 4 || sz - i < (word32)n) {
            return -1;
        }
        l = 0;
        while (n-- > 0) {
            l = (l << 8) | in[i++];
        }
    }
    if (l > sz - i) {
        return -1;
    }
    *idx = i;
    *len = l;
    return 0;
}


/* id-kp-secureShellClient 1.3.6.1.5.5.7.3.21 and id-kp-secureShellServer
 * 1.3.6.1.5.5.7.3.22 (RFC 6187 section 2.2.2). wolfSSL 5.9.2 and earlier do
 * not set DecodedCert.extExtKeyUsageSsh bits for these in the default ASN
 * template build, so the EKU extension is walked here. Later wolfSSL versions
 * can replace this with an extExtKeyUsageSsh bit comparison. */
static const byte kpSecureShellClientOid[] =
        { 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x15 };
static const byte kpSecureShellServerOid[] =
        { 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x16 };
static const byte extKeyUsageExtOid[] = { 0x55, 0x1D, 0x25 };

/* Returns 1 when the cert's ExtendedKeyUsage names oid, 0 when it does not
 * (or there is no such extension), negative when the extensions do not
 * parse. cert->extensions spans the raw Extensions SEQUENCE, in some wolfSSL
 * versions still inside its [3] wrapper. */
static int CertManExtKeyUsageHasOid(const DecodedCert* cert, const byte* oid,
        word32 oidSz)
{
    const byte* in = cert->extensions;
    word32 sz, idx = 0, len, end, extEnd;
    byte tag;

    if (in == NULL || cert->extensionsSz <= 0) {
        return 0;
    }
    sz = (word32)cert->extensionsSz;

    if (DerGetHeader(in, sz, &idx, &tag, &len) != 0) {
        return -1;
    }
    if (tag == (ASN_CONTEXT_SPECIFIC | ASN_CONSTRUCTED | 3)) {
        if (DerGetHeader(in, sz, &idx, &tag, &len) != 0) {
            return -1;
        }
    }
    if (tag != (ASN_SEQUENCE | ASN_CONSTRUCTED)) {
        return -1;
    }
    end = idx + len;

    /* Extension ::= SEQUENCE { extnID OID, critical BOOLEAN DEFAULT FALSE,
     *                          extnValue OCTET STRING } */
    while (idx < end) {
        if (DerGetHeader(in, end, &idx, &tag, &len) != 0 ||
                tag != (ASN_SEQUENCE | ASN_CONSTRUCTED)) {
            return -1;
        }
        extEnd = idx + len;
        if (DerGetHeader(in, extEnd, &idx, &tag, &len) != 0 ||
                tag != ASN_OBJECT_ID) {
            return -1;
        }
        if (len == sizeof(extKeyUsageExtOid) &&
                WMEMCMP(in + idx, extKeyUsageExtOid, len) == 0) {
            idx += len;
            if (DerGetHeader(in, extEnd, &idx, &tag, &len) != 0) {
                return -1;
            }
            if (tag == ASN_BOOLEAN) {
                idx += len;
                if (DerGetHeader(in, extEnd, &idx, &tag, &len) != 0) {
                    return -1;
                }
            }
            if (tag != ASN_OCTET_STRING) {
                return -1;
            }
            /* ExtKeyUsageSyntax ::= SEQUENCE SIZE (1..MAX) OF KeyPurposeId */
            extEnd = idx + len;
            if (DerGetHeader(in, extEnd, &idx, &tag, &len) != 0 ||
                    tag != (ASN_SEQUENCE | ASN_CONSTRUCTED)) {
                return -1;
            }
            extEnd = idx + len;
            while (idx < extEnd) {
                if (DerGetHeader(in, extEnd, &idx, &tag, &len) != 0 ||
                        tag != ASN_OBJECT_ID) {
                    return -1;
                }
                if (len == oidSz && WMEMCMP(in + idx, oid, oidSz) == 0) {
                    return 1;
                }
                idx += len;
            }
            return 0;
        }
        idx = extEnd;
    }

    return 0;
}


/* RFC 6187 section 2.2 leaf checks, applied in every build. A KeyUsage
 * extension must assert digitalSignature. An ExtendedKeyUsage extension must
 * name anyExtendedKeyUsage or a purpose for the role being verified:
 * id-kp-secureShellClient or TLS clientAuth for a user cert (verified by a
 * server), id-kp-secureShellServer or TLS serverAuth for a host cert
 * (verified by a client). The TLS purposes are what the FPKI profiles
 * already require, so both build flavors accept the same certificates. */
static int CertManHasUserAuthEku(const DecodedCert* cert)
{
    if ((cert->extExtKeyUsage & EXTKEYUSE_CLIENT_AUTH) != 0) {
        return 1;
    }
    return CertManExtKeyUsageHasOid(cert, kpSecureShellClientOid,
            sizeof(kpSecureShellClientOid));
}


static int CertManHasHostAuthEku(const DecodedCert* cert)
{
    if ((cert->extExtKeyUsage & EXTKEYUSE_SERVER_AUTH) != 0) {
        return 1;
    }
    return CertManExtKeyUsageHasOid(cert, kpSecureShellServerOid,
            sizeof(kpSecureShellServerOid));
}


static int CertManCheckLeafUsage(const DecodedCert* cert, int side)
{
    if (cert->extKeyUsageSet &&
            (cert->extKeyUsage & KEYUSE_DIGITAL_SIG) == 0) {
        WLOG(WS_LOG_CERTMAN, "leaf KeyUsage lacks digitalSignature");
        return WS_CERT_KEY_USAGE_E;
    }

    if (!cert->extExtKeyUsageSet) {
        return WS_SUCCESS;
    }

    if ((cert->extExtKeyUsage & EXTKEYUSE_ANY) != 0) {
        return WS_SUCCESS;
    }

    /* A server verifies user certs, a client verifies host certs. A
     * standalone manager has no side and accepts either. */
    if (side == WOLFSSH_ENDPOINT_SERVER) {
        if (CertManHasUserAuthEku(cert) == 1) {
            return WS_SUCCESS;
        }
        WLOG(WS_LOG_CERTMAN, "leaf ExtendedKeyUsage has no purpose usable "
             "for SSH user authentication");
        return WS_CERT_KEY_USAGE_E;
    }

    if (side == WOLFSSH_ENDPOINT_CLIENT) {
        if (CertManHasHostAuthEku(cert) == 1) {
            return WS_SUCCESS;
        }
        WLOG(WS_LOG_CERTMAN, "leaf ExtendedKeyUsage has no purpose usable "
             "for SSH host authentication");
        return WS_CERT_KEY_USAGE_E;
    }

    if (CertManHasUserAuthEku(cert) == 1 || CertManHasHostAuthEku(cert) == 1) {
        return WS_SUCCESS;
    }
    WLOG(WS_LOG_CERTMAN, "leaf ExtendedKeyUsage has no purpose usable "
         "for SSH authentication");
    return WS_CERT_KEY_USAGE_E;
}


/* if handling a chain it is expected to be the leaf cert first followed by
 * intermediates and CA last (CA may be omitted) */
int wolfSSH_CERTMAN_VerifyCerts_buffer(WOLFSSH_CERTMAN* cm,
        const unsigned char* certs, word32 certSz, word32 certsCount)
{
    int ret = WS_SUCCESS;

    word32 idx = 0;
    int certIdx = 0;
    unsigned char **certLoc; /* locations of certificate start */
    word32        *certLen;  /* size of certificate, in sync with certLoc */

    WLOG_ENTER();

    if (cm == NULL || certs == NULL || certsCount == 0) {
        return WS_BAD_ARGUMENT;
    }

    if (certsCount > MAX_CHAIN_DEPTH) {
        WLOG(WS_LOG_CERTMAN, "cert count is larger than MAX_CHAIN_DEPTH");
        return WS_BAD_ARGUMENT;
    }

    certLoc = (unsigned char**)WMALLOC(certsCount * sizeof(unsigned char*),
        cm->heap, DYNTYPE_CERT);
    certLen = (word32*)WMALLOC(certsCount * sizeof(word32), cm->heap,
        DYNTYPE_CERT);
    if (certLoc == NULL || certLen == NULL) {
        ret = WS_MEMORY_E;
    }

    if (ret == WS_SUCCESS) {
        for (certIdx = 0; certIdx < (int)certsCount; certIdx++) {
            word32 sz = 0;

            if ((idx + UINT32_SZ) > certSz) {
                WLOG(WS_LOG_CERTMAN, "cert count is past end of buffer");
                ret = ASN_PARSE_E;
                break;
            }

            certLoc[certIdx] = (byte*)certs + idx + UINT32_SZ;

            /* get the size of the certificate */
            ret = GetSize(&sz, certs, certSz, &idx);

            /* advance current pointer and update current total size */
            if (ret == WS_SUCCESS) {
                certLen[certIdx] = sz;
                if (idx + sz > certSz) {
                    WLOG(WS_LOG_CERTMAN, "cert found is too large!");
                    ret = ASN_PARSE_E;
                    break;
                }
                idx += sz;
            }
            else {
                break;
            }
        }
    }

    if (ret == WS_SUCCESS) {
        for (certIdx = certsCount - 1; certIdx >= 0; certIdx--) {
            WLOG(WS_LOG_CERTMAN, "verifying cert at index %d", certIdx);
            ret = CertManVerifyOne(cm, certLoc[certIdx], certLen[certIdx],
                    NULL);

            /* Load the cert above as a signer only when this one has none
             * without it. */
            if (ret == WS_CERT_NO_SIGNER_E &&
                    certIdx + 1 < (int)certsCount) {
                WLOG(WS_LOG_CERTMAN, "adding intermediate cert as signer");
                ret = CertManPromote(cm, certLoc[certIdx + 1],
                        certLen[certIdx + 1], certLoc[certIdx],
                        certLen[certIdx]);
            }

        #ifdef HAVE_OCSP
            if (ret == WS_SUCCESS) {
                ret = wolfSSL_CertManagerCheckOCSP(cm->cm, (byte*)certLoc[certIdx],
                    certLen[certIdx]);

                if (ret == WOLFSSL_SUCCESS) {
                    ret = WS_SUCCESS;
                }
                else if (ret == OCSP_CERT_REVOKED) {
                    WLOG(WS_LOG_CERTMAN, "ocsp lookup: ocsp revoked");
                    ret = WS_CERT_REVOKED_E;
                }
                else if (ret == OCSP_NEED_URL) {
                    /* The cert carries no OCSP responder URL and certman has
                     * no default responder configured, so OCSP cannot be
                     * performed. Treat as not revoked rather than failing the
                     * whole verification. */
                    WLOG(WS_LOG_CERTMAN, "ocsp lookup: no responder url, skipping");
                    ret = WS_SUCCESS;
                }
                else {
                    WLOG(WS_LOG_CERTMAN, "ocsp lookup: other error (%d)", ret);
                    ret = WS_CERT_OTHER_E;
                }
            }
        #endif /* HAVE_OCSP */

            /* every cert above the leaf must be a CA, before the next
             * pass can load it as a signer */
            if (ret == WS_SUCCESS && certIdx > 0 &&
                    !CertManIntermediateIsCA(cm, certLoc[certIdx],
                        certLen[certIdx])) {
                WLOG(WS_LOG_CERTMAN,
                    "peer intermediate is not a CA; not promoting");
                ret = WS_CERT_NO_SIGNER_E;
            }

            if (ret != WS_SUCCESS) {
                break;
            }
        }
    }

    /* Leaf (index 0) must be an end-entity cert whose key usage permits SSH
     * for the role being verified; reject a CA leaf even without FPKI, and
     * match a profile when FPKI is on. cm->cm resolves the signer (ca) that
     * CheckProfile needs for the issuer-DN match. */
    if (ret == WS_SUCCESS) {
        DecodedCert* decoded = NULL;
#ifndef WOLFSSH_SMALL_STACK
        DecodedCert decoded_s;

        decoded = &decoded_s;
#else
        decoded = (DecodedCert*)WMALLOC(sizeof(DecodedCert), cm->heap,
            DYNTYPE_CERT);
        if (decoded == NULL) {
            ret = WS_MEMORY_E;
        }
#endif

        /* NULL only when the small-stack allocation above failed */
        if (decoded != NULL) {
            wc_InitDecodedCert(decoded, certLoc[0], certLen[0], cm->heap);
            if (wc_ParseCert(decoded, CERT_TYPE, NO_VERIFY, cm->cm)
                    != 0) {
                WLOG(WS_LOG_CERTMAN, "unable to parse leaf certificate");
                ret = WS_CERT_OTHER_E;
            }
            else if (decoded->isCA) {
                WLOG(WS_LOG_CERTMAN, "leaf certificate is a CA; rejecting");
                ret = WS_CERT_PROFILE_E;
            }
            else {
                ret = CertManCheckLeafUsage(decoded, cm->side);
#ifndef WOLFSSH_NO_FPKI
                if (ret == WS_SUCCESS &&
                        !(CheckProfile(decoded, PROFILE_FPKI_WORKSHEET_6) ||
                          CheckProfile(decoded, PROFILE_FPKI_WORKSHEET_10) ||
                          CheckProfile(decoded, PROFILE_FPKI_WORKSHEET_16))) {
                    WLOG(WS_LOG_CERTMAN, "certificate didn't match profile");
                    ret = WS_CERT_PROFILE_E;
                }
#endif /* WOLFSSH_NO_FPKI */
            }
            wc_FreeDecodedCert(decoded);
        }

#ifdef WOLFSSH_SMALL_STACK
        if (decoded != NULL) {
            WFREE(decoded, cm->heap, DYNTYPE_CERT);
        }
#endif
    }

    if (certLoc != NULL)
        WFREE(certLoc, cm->heap, DYNTYPE_CERT);
    if (certLen != NULL)
        WFREE(certLen, cm->heap, DYNTYPE_CERT);
    WLOG_LEAVE(ret);
    return ret;
}


#ifndef WOLFSSH_NO_FPKI
static int CheckProfile(DecodedCert* cert, int profile)
{
    int valid = (cert != NULL);
    const char* certPolicies[2] = {NULL, NULL};
    byte extKeyUsage = 0, extKeyUsageSsh = 0;

    if (profile == PROFILE_FPKI_WORKSHEET_6) {
        certPolicies[0] = "2.16.840.1.101.3.2.1.3.13";
        extKeyUsage = EXTKEYUSE_CLIENT_AUTH;
        extKeyUsageSsh = EXTKEYUSE_SSH_MSCL;
    }
    else if (profile == PROFILE_FPKI_WORKSHEET_10) {
        certPolicies[0] = "2.16.840.1.101.3.2.1.3.40";
        certPolicies[1] = "2.16.840.1.101.3.2.1.3.41";
        extKeyUsage = EXTKEYUSE_CLIENT_AUTH;
    }
    else if (profile == PROFILE_FPKI_WORKSHEET_16) {
        certPolicies[0] = "2.16.840.1.101.3.2.1.3.45";
        extKeyUsage = EXTKEYUSE_CLIENT_AUTH;
        extKeyUsageSsh = EXTKEYUSE_SSH_MSCL;
    }
    else {
        valid = 0;
    }

    if (valid) {
        valid = cert->extKeyUsageSet &&
            cert->extKeyUsage == KEYUSE_DIGITAL_SIG &&
            /*cert->extBasicConstCrit;*/ 1;
    }

    if (valid) {
        valid = WSTRCMP(cert->countryOfCitizenship, "US") == 0;
        if (valid != 1)
            WLOG(WS_LOG_CERTMAN, "cert country of citizenship invalid");
    }

    /* leaf isCA (basic constraint) is enforced unconditionally by the caller
     * before CheckProfile runs, so it is not re-checked here */

    if (valid) {
        valid =
            WMEMCMP(cert->extAuthKeyId, cert->extSubjKeyId, KEYID_SIZE) != 0;
        if (valid != 1)
            WLOG(WS_LOG_CERTMAN, "cert auth key and subject key mismatch");
    }

    if (valid) {
        valid =
            ((certPolicies[1] != NULL) &&
             (WSTRCMP(certPolicies[1], cert->extCertPolicies[0]) == 0 ||
              WSTRCMP(certPolicies[1], cert->extCertPolicies[1]) == 0)) ||
            ((certPolicies[0] != NULL) &&
             (WSTRCMP(certPolicies[0], cert->extCertPolicies[0]) == 0 ||
              WSTRCMP(certPolicies[0], cert->extCertPolicies[1]) == 0));
        if (valid != 1)
            WLOG(WS_LOG_CERTMAN, "cert policy invalid");
    }

    /* validity period must be utc up to and including 2049, general time
     * after 2049 */
    if (valid) {
        const byte* date;
        int         dateSz;
        byte        dateFormat;
        struct tm t;

        WMEMSET(&t, 0, sizeof(t));
        dateFormat = cert->afterDate[0]; /* i.e ASN_UTC_TIME */
        dateSz     = cert->afterDate[1];
        date       = &cert->afterDate[2];

        if (wc_GetDateAsCalendarTime(date, dateSz, dateFormat, &t) != 0) {
            WLOG(WS_LOG_CERTMAN, "unable to get date");
            valid = 0;
        }

        if (valid && t.tm_year <= 149 && dateFormat != ASN_UTC_TIME) {
            WLOG(WS_LOG_CERTMAN, "date format was not utc for year %d",
            t.tm_year);
            valid = 0;
        }

        if (valid && t.tm_year > 149 && dateFormat != ASN_GENERALIZED_TIME) {
            WLOG(WS_LOG_CERTMAN, "date format was not general for year %d",
            t.tm_year);
            valid = 0;
        }
    }

    /* encoding of issuer DN must be exact match to CA subject DN */
    if (valid && cert->ca == NULL) {
        /* a self-issued leaf parsed NO_VERIFY has no signer looked up */
        WLOG(WS_LOG_CERTMAN, "CA for issuer DN match not found");
        valid = 0;
    }
    if (valid) {
        int sz = min(SIGNER_DIGEST_SIZE, KEYID_SIZE);
        if (XMEMCMP(cert->ca->subjectNameHash, cert->issuerHash, sz) != 0) {
            WLOG(WS_LOG_CERTMAN, "CA subject name hash did not match issuer");
            valid = 0;
        }
    }

    /* path length must be absent (i.e. 0) */
    if (valid) {
        if (cert->pathLength != 0) {
            WLOG(WS_LOG_CERTMAN, "non-conforming pathlength of %d was larger "
                "than 0", cert->pathLength);
            valid = 0;
        }
    }

    /* check on FASC-N and UUID */
    if (valid) {
        DNS_entry* current;
        byte hasFascN = 0;
        byte hasUUID  = 0;
        byte uuid[DEFAULT_UUID_SZ];
        word32 uuidSz = DEFAULT_UUID_SZ;

        /* cycle through alt names to check for needed types */
        current = cert->altNames;
        while (current != NULL) {
        #ifdef WOLFSSL_FPKI
            if (current->oidSum == FASCN_OID) {
                hasFascN = 1;
            }
        #endif /* WOLFSSL_FPKI */

            current = current->next;
        }

    #ifdef WOLFSSL_FPKI
        if (wc_GetUUIDFromCert(cert, uuid, &uuidSz) == 0) {
            hasUUID = 1;
        }
    #endif /* WOLFSSL_FPKI */

        /* all must have UUID and worksheet 6 must have FASC-N in addition to
         * UUID */
        if (profile == PROFILE_FPKI_WORKSHEET_6 && hasFascN == 0) {
            WLOG(WS_LOG_CERTMAN, "cert did not include a FASC-N");
            valid = 0;
        }

        if (valid && hasUUID == 0) {
            WLOG(WS_LOG_CERTMAN, "cert did not include a UUID");
            valid = 0;
        }
    }

    if (valid) {
        valid =
            /* Must include all in extKeyUsage */
            ((extKeyUsage == 0) ||
                ((cert->extExtKeyUsage & extKeyUsage) == extKeyUsage)) &&
            /* Must include all in extKeyUsageSsh */
            ((extKeyUsageSsh == 0) ||
                ((cert->extExtKeyUsageSsh & extKeyUsageSsh)
                    == extKeyUsageSsh));
        if (valid != 1) {
            WLOG(WS_LOG_CERTMAN, "cert did not include all ext. key usage");
        }
    }

    if (valid) {
        valid =
            cert->signatureOID == CTC_SHA256wRSA ||
            cert->signatureOID == CTC_SHA384wRSA ||
            cert->signatureOID == CTC_SHA512wRSA ||
            cert->signatureOID == CTC_SHA256wECDSA ||
            cert->signatureOID == CTC_SHA384wECDSA ||
            cert->signatureOID == CTC_SHA512wECDSA;
        if (valid != 1)
            WLOG(WS_LOG_CERTMAN, "cert signature algorithm not FPKI approved");
    }

#ifdef DEBUG_WOLFSSH
    switch (profile) {
        case PROFILE_FPKI_WORKSHEET_6:
            if (valid)
                WLOG(WS_LOG_INFO, "Cert matched FPKI profile 6");
            else
                WLOG(WS_LOG_INFO, "Cert did not match FPKI profile 6");
            break;

        case PROFILE_FPKI_WORKSHEET_10:
            if (valid)
                WLOG(WS_LOG_INFO, "Cert matched FPKI profile 10");
            else
                WLOG(WS_LOG_INFO, "Cert did not match FPKI profile 10");
            break;

        case PROFILE_FPKI_WORKSHEET_16:
            if (valid)
                WLOG(WS_LOG_INFO, "Cert matched FPKI profile 16");
            else
                WLOG(WS_LOG_INFO, "Cert did not match FPKI profile 16");
            break;
    }
#endif /* DEBUG_WOLFSSH */

    return valid;
}
#endif /* WOLFSSH_NO_FPKI */


#ifdef WOLFSSH_WINDOWS_CERT_STORE
/* Returns 1 when dwFlags is exactly one assigned CERT_SYSTEM_STORE_*
 * location with no control flags set, 0 otherwise. Location ids 1, 2 and
 * 4..9 are assigned in wincrypt.h; 3 and 10..255 are not, and CertOpenStore
 * fails opaquely on them. */
int wolfSSH_CertStoreLocationValid(word32 dwFlags)
{
    word32 id;

    if ((dwFlags & ~(word32)CERT_SYSTEM_STORE_LOCATION_MASK) != 0) {
        return 0;
    }
    id = dwFlags >> CERT_SYSTEM_STORE_LOCATION_SHIFT;
    return id == 1 || id == 2 || (id >= 4 && id <= 9);
}


/* The one name-to-value table for CERT_SYSTEM_STORE_* locations, shared by
 * wolfSSH_ParseCertStoreSpec() and wolfsshd's wolfSSH_HostKeyStoreFlags and
 * wolfSSH_WinUserDwFlags parsing so the accepted spellings cannot drift. */
static const struct {
    const char* shortName;
    const char* longName;
    word32 value;
} certStoreLocations[] = {
    { "CURRENT_USER", "CERT_SYSTEM_STORE_CURRENT_USER",
      (word32)CERT_SYSTEM_STORE_CURRENT_USER },
    { "LOCAL_MACHINE", "CERT_SYSTEM_STORE_LOCAL_MACHINE",
      (word32)CERT_SYSTEM_STORE_LOCAL_MACHINE },
    { "USERS", "CERT_SYSTEM_STORE_USERS",
      (word32)CERT_SYSTEM_STORE_USERS },
    { "CURRENT_SERVICE", "CERT_SYSTEM_STORE_CURRENT_SERVICE",
      (word32)CERT_SYSTEM_STORE_CURRENT_SERVICE },
    { "SERVICES", "CERT_SYSTEM_STORE_SERVICES",
      (word32)CERT_SYSTEM_STORE_SERVICES },
    { "CURRENT_USER_GROUP_POLICY",
      "CERT_SYSTEM_STORE_CURRENT_USER_GROUP_POLICY",
      (word32)CERT_SYSTEM_STORE_CURRENT_USER_GROUP_POLICY },
    { "LOCAL_MACHINE_GROUP_POLICY",
      "CERT_SYSTEM_STORE_LOCAL_MACHINE_GROUP_POLICY",
      (word32)CERT_SYSTEM_STORE_LOCAL_MACHINE_GROUP_POLICY },
    { "LOCAL_MACHINE_ENTERPRISE",
      "CERT_SYSTEM_STORE_LOCAL_MACHINE_ENTERPRISE",
      (word32)CERT_SYSTEM_STORE_LOCAL_MACHINE_ENTERPRISE },
};


/* Parse a Windows system-store location, given as a CERT_SYSTEM_STORE_* name
 * (long or short form) or as a decimal or 0x-prefixed hex number, so both
 * 65536 and 0x00010000 work; a leading zero is not reinterpreted as octal,
 * so "0262144" parses as decimal 262144. The number must be consumed whole
 * and start with a digit: strtoul()'s leading whitespace and sign handling
 * is rejected so a config typo such as "-0xFFFF0000" cannot wrap to a valid
 * location. Only location bits are accepted; anything else is either not a
 * location or a control flag (e.g. CERT_STORE_DELETE_FLAG) that would make
 * CertOpenStore destructive. Returns WS_SUCCESS on success. */
int wolfSSH_CertStoreLocationFromName(const char* in, word32* out)
{
    int ret = WS_BAD_ARGUMENT;
    word32 i;
    unsigned long val;
    char* end;

    if (in == NULL || out == NULL || *in == '\0') {
        return WS_BAD_ARGUMENT;
    }

    for (i = 0; i < (word32)(sizeof(certStoreLocations) /
            sizeof(*certStoreLocations)); i++) {
        if (WSTRCMP(in, certStoreLocations[i].shortName) == 0 ||
                WSTRCMP(in, certStoreLocations[i].longName) == 0) {
            *out = certStoreLocations[i].value;
            ret = WS_SUCCESS;
            break;
        }
    }

    if (ret != WS_SUCCESS && *in >= '0' && *in <= '9') {
        int base = 10;

        if (in[0] == '0' && (in[1] == 'x' || in[1] == 'X')) {
            base = 16;
        }

        end = NULL;
        errno = 0;
        val = strtoul(in, &end, base);
        if (end != in && *end == '\0' && errno != ERANGE &&
                wolfSSH_CertStoreLocationValid((word32)val) &&
                val == (unsigned long)(word32)val) {
            *out = (word32)val;
            ret = WS_SUCCESS;
        }
    }

    return ret;
}


/* Parse a cert store spec string "store:subject[:flags]" into wide-string
 * components.  The spec is split at the first ':' for the store name and at
 * the next one for the flags, so neither the store name nor the subject may
 * contain a ':'; a spec with a third ':' is rejected.  "My:CN=host:65536" is
 * therefore store "My", subject "CN=host", flags 65536, never a two-field
 * spec with a ':' in the subject.  Allocates wStoreName and wSubjectName;
 * caller releases them with wolfSSH_FreeCertStoreSpec().  On success dwFlags
 * is set to the parsed flags value, on failure it is left alone.
 * Returns WS_SUCCESS on success. */
int wolfSSH_ParseCertStoreSpec(const char* spec,
        wchar_t** wStoreName, wchar_t** wSubjectName,
        word32* dwFlags, void* heap)
{
    char* specCopy = NULL;
    char* storeName = NULL;
    char* subjectName = NULL;
    char* flagsStr = NULL;
    word32 flags;
    int wStoreNameLen, wSubjectNameLen;
    size_t specLen;

    /* NULL every supplied out-pointer before any failure return, including
     * the argument rejections below, so the documented "out-pointers are
     * NULL on failure" contract holds even when only one argument is bad. */
    if (wStoreName != NULL) {
        *wStoreName = NULL;
    }
    if (wSubjectName != NULL) {
        *wSubjectName = NULL;
    }
    if (wStoreName == NULL || wSubjectName == NULL || dwFlags == NULL) {
        return WS_BAD_ARGUMENT;
    }
    if (spec == NULL) {
        return WS_BAD_ARGUMENT;
    }

    flags = CERT_SYSTEM_STORE_CURRENT_USER;

    specLen = WSTRLEN(spec) + 1;
    specCopy = (char*)WMALLOC(specLen, heap, DYNTYPE_TEMP);
    if (specCopy == NULL)
        return WS_MEMORY_E;
    WSTRNCPY(specCopy, spec, specLen);

    /* Parse "store:subject:flags" */
    storeName = specCopy;
    subjectName = WSTRCHR(storeName, ':');
    if (subjectName != NULL) {
        *subjectName++ = '\0';
        flagsStr = WSTRCHR(subjectName, ':');
        if (flagsStr != NULL) {
            *flagsStr++ = '\0';
            if (*flagsStr == '\0') {
                WLOG(WS_LOG_CERTMAN,
                        "Cert store spec has an empty flags field; expected "
                        "store:subject[:flags]");
                WFREE(specCopy, heap, DYNTYPE_TEMP);
                return WS_BAD_ARGUMENT;
            }
            if (WSTRCHR(flagsStr, ':') != NULL) {
                WLOG(WS_LOG_CERTMAN,
                        "Cert store spec has too many ':'-separated fields; "
                        "expected store:subject[:flags]");
                WFREE(specCopy, heap, DYNTYPE_TEMP);
                return WS_BAD_ARGUMENT;
            }
            /* Accept the same spellings as wolfsshd's
             * wolfSSH_HostKeyStoreFlags and wolfSSH_WinUserDwFlags so one
             * name works everywhere; the shared parser also handles the
             * numeric location forms and rejects control flags. */
            if (wolfSSH_CertStoreLocationFromName(flagsStr, &flags)
                    != WS_SUCCESS) {
                WLOG(WS_LOG_CERTMAN, "Malformed cert store flags value "
                        "'%s'; expected store:subject[:flags] with a "
                        "CERT_SYSTEM_STORE_* name or store location number",
                        flagsStr);
                WFREE(specCopy, heap, DYNTYPE_TEMP);
                return WS_BAD_ARGUMENT;
            }
        }
    }

    if (subjectName == NULL || *storeName == '\0' ||
            *subjectName == '\0') {
        WFREE(specCopy, heap, DYNTYPE_TEMP);
        return WS_BAD_ARGUMENT;
    }

    /* Convert to wide strings. MB_ERR_INVALID_CHARS makes a non-UTF-8 byte
     * sequence fail here instead of being silently replaced with U+FFFD and
     * then never matching any certificate CN. */
    wStoreNameLen = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
            storeName, -1, NULL, 0);
    wSubjectNameLen = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
            subjectName, -1, NULL, 0);

    if (wStoreNameLen == 0 || wSubjectNameLen == 0) {
        WLOG(WS_LOG_CERTMAN,
                "Cert store spec is not valid UTF-8");
        WFREE(specCopy, heap, DYNTYPE_TEMP);
        return WS_FATAL_ERROR;
    }

    *wStoreName = (wchar_t*)WMALLOC(wStoreNameLen * sizeof(wchar_t),
            heap, DYNTYPE_TEMP);
    *wSubjectName = (wchar_t*)WMALLOC(wSubjectNameLen * sizeof(wchar_t),
            heap, DYNTYPE_TEMP);

    if (*wStoreName == NULL || *wSubjectName == NULL) {
        if (*wStoreName != NULL) {
            WFREE(*wStoreName, heap, DYNTYPE_TEMP);
            *wStoreName = NULL;
        }
        if (*wSubjectName != NULL) {
            WFREE(*wSubjectName, heap, DYNTYPE_TEMP);
            *wSubjectName = NULL;
        }
        WFREE(specCopy, heap, DYNTYPE_TEMP);
        return WS_MEMORY_E;
    }

    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, storeName, -1,
                *wStoreName, wStoreNameLen) == 0 ||
            MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, subjectName, -1,
                *wSubjectName, wSubjectNameLen) == 0) {
        WLOG(WS_LOG_CERTMAN, "Cert store spec wide-string conversion failed");
        WFREE(*wStoreName, heap, DYNTYPE_TEMP);
        WFREE(*wSubjectName, heap, DYNTYPE_TEMP);
        *wStoreName = NULL;
        *wSubjectName = NULL;
        WFREE(specCopy, heap, DYNTYPE_TEMP);
        return WS_FATAL_ERROR;
    }

    *dwFlags = flags;

    WFREE(specCopy, heap, DYNTYPE_TEMP);
    return WS_SUCCESS;
}


/* Releases the wide strings allocated by wolfSSH_ParseCertStoreSpec().
 * Either pointer may be NULL. The heap must match the parse call. */
void wolfSSH_FreeCertStoreSpec(wchar_t* wStoreName, wchar_t* wSubjectName,
        void* heap)
{
    if (wStoreName != NULL) {
        WFREE(wStoreName, heap, DYNTYPE_TEMP);
    }
    if (wSubjectName != NULL) {
        WFREE(wSubjectName, heap, DYNTYPE_TEMP);
    }
    WOLFSSH_UNUSED(heap);
}
#endif /* WOLFSSH_WINDOWS_CERT_STORE */


#endif /* WOLFSSH_CERTS */
