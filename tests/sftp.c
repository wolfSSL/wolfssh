/* sftp.c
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

#include <stdio.h>
#ifdef WOLFSSL_USER_SETTINGS
    #include <wolfssl/wolfcrypt/settings.h>
#else
    #include <wolfssl/options.h>
#endif
#include <wolfssh/settings.h>

#if defined(WOLFSSH_SFTP) && !defined(SINGLE_THREADED)

#include <wolfssh/ssh.h>
#include <wolfssh/wolfsftp.h>

#define WOLFSSH_TEST_LOCKING
#define WOLFSSH_TEST_THREADING
#include <wolfssh/test.h>

#include "tests/sftp.h"
#include "examples/echoserver/echoserver.h"
#include "examples/sftpclient/sftpclient.h"

/*
 * Each test command is paired with an optional check function that
 * validates the output it produces. This eliminates the fragile
 * index-based coupling between the command array and the validator.
 */
typedef int (*SftpTestCheck)(void);

typedef struct {
    const char* cmd;
    SftpTestCheck check; /* validates output from THIS cmd, or NULL */
} SftpTestCmd;

/* Output of the last command. lls in keys/ lists about 1.9 KB. */
static char inBuf[4096] = {0};

/* The regular file the commands put and get. The Zephyr harness writes
 * its own into the default directory; elsewhere wolfSSH_SftpTest() writes
 * one into the working directory, which need not be the source tree. */
#ifdef WOLFSSH_ZEPHYR
    #define SFTP_TEST_FILE "configure.ac"
#else
    #define SFTP_TEST_FILE "sftp-test-src.txt"
#endif

/* check that pwd output ends in /a */
static int checkPwdInA(void)
{
    int i;
    int len;

    for (i = 0; i < (int)sizeof(inBuf); i++) {
        if (inBuf[i] == '\n') {
            inBuf[i] = '\0';
            break;
        }
    }

    len = (int)WSTRLEN(inBuf);
    if (len < 2) {
        printf("pwd output too short: %s\n", inBuf);
        return -1;
    }
    if (inBuf[len - 2] != '/') {
        printf("unexpected pwd of %s, looking for '/'\n", inBuf);
        return -1;
    }
    if (inBuf[len - 1] != 'a') {
        printf("unexpected pwd of %s, looking for 'a'\n", inBuf);
        return -1;
    }
    return 0;
}

/* check that pwd output ends in /..dots: a name that only starts with two
 * dots is a directory of its own, not a step up to the parent */
static int checkPwdInDots(void)
{
    int i;
    int len;

    for (i = 0; i < (int)sizeof(inBuf); i++) {
        if (inBuf[i] == '\n') {
            inBuf[i] = '\0';
            break;
        }
    }

    len = (int)WSTRLEN(inBuf);
    if (len < 7 || WSTRNCMP(inBuf + len - 7, "/..dots", 7) != 0) {
        printf("unexpected pwd of %s, looking for /..dots\n", inBuf);
        return -1;
    }
    return 0;
}

/* check that ls of empty dir shows only . and .. */
static int checkLsEmpty(void)
{
#ifdef WOLFSSH_ZEPHYR
    /* No . and .. in zephyr fs API */
    char expt1[] = "wolfSSH sftp> ";
    char expt2[] = "wolfSSH sftp> ";
#else
    char expt1[] = ".\n..\nwolfSSH sftp> ";
    char expt2[] = "..\n.\nwolfSSH sftp> ";
#endif
    if (WMEMCMP(expt1, inBuf, sizeof(expt1)) != 0 &&
            WMEMCMP(expt2, inBuf, sizeof(expt2)) != 0) {
        printf("unexpected ls\n");
        printf("\texpected \n%s\n\tor\n%s\n\tbut got\n%s\n",
            expt1, expt2, inBuf);
        return -1;
    }
    return 0;
}

/* check that ls output contains a specific file */
static int checkLsHasTestFile(void)
{
    if (WSTRNSTR(inBuf, SFTP_TEST_FILE, sizeof(inBuf)) == NULL) {
        fprintf(stderr, SFTP_TEST_FILE " not found in %s\n", inBuf);
        return 1;
    }
    return 0;
}

static int checkLsHasTestGet(void)
{
    return (WSTRNSTR(inBuf, "test-get",
                sizeof(inBuf)) == NULL) ? 1 : 0;
}

static int checkLsHasTestGet2(void)
{
    return (WSTRNSTR(inBuf, "test-get-2",
                sizeof(inBuf)) == NULL) ? 1 : 0;
}

static int checkLsSize(void)
{
    return (WSTRNSTR(inBuf, "size in bytes",
                sizeof(inBuf)) == NULL) ? 1 : 0;
}

/* a creat parse failure prints an error and creates nothing, so verify the
 * tab-separated form actually created the file */
static int checkLsHasCreatMtab(void)
{
    return (WSTRNSTR(inBuf, "test-creat-mtab",
                sizeof(inBuf)) == NULL) ? 1 : 0;
}

/* same for the leading-whitespace form */
static int checkLsHasCreatWs(void)
{
    return (WSTRNSTR(inBuf, "test-creat-ws",
                sizeof(inBuf)) == NULL) ? 1 : 0;
}

/* same for the tab-separator form */
static int checkLsHasCreatTab(void)
{
    return (WSTRNSTR(inBuf, "test-creat-tab",
                sizeof(inBuf)) == NULL) ? 1 : 0;
}

/* guards the anchored creat matcher: if "rm mycreat" were mis-dispatched to
 * creat, its argument parse would fail and the rm would silently never run,
 * leaving mycreat behind for this check to find */
static int checkLsHasNoMycreat(void)
{
    return (WSTRNSTR(inBuf, "mycreat", sizeof(inBuf)) != NULL) ? 1 : 0;
}

/* each of these names holds another command's keyword; a dispatcher that
 * matched the keyword inside the file name would run that command instead
 * of the rm (getlog ran get, cdrom ran cd, tmkdir ran mkdir), leaving the
 * file behind for this check to find */
static int checkLsHasNoKeywordNames(void)
{
    static const char* names[] = { "getlog", "cdrom", "tmkdir" };
    int i;

    for (i = 0; i < (int)(sizeof(names) / sizeof(names[0])); i++) {
        if (WSTRNSTR(inBuf, names[i], sizeof(inBuf)) != NULL) {
            fprintf(stderr, "rm %s did not run: %s\n", names[i], inBuf);
            return 1;
        }
    }
    return 0;
}

/* a failed listing must say so, not look like an empty directory */
static int checkLsError(void)
{
    if (WSTRNSTR(inBuf, "Error listing directory", sizeof(inBuf)) == NULL) {
        fprintf(stderr, "ls: expected error not found in %s\n", inBuf);
        return 1;
    }
    return 0;
}

static int checkCdNonexistent(void)
{
    if (WSTRNSTR(inBuf, "Error changing directory",
            sizeof(inBuf)) == NULL) {
        fprintf(stderr,
            "cd: expected error not found in %s\n", inBuf);
        return 1;
    }
    return 0;
}

#if !defined(USE_WINDOWS_API) && !defined(WOLFSSH_FATFS) && \
    !defined(WOLFSSH_ZEPHYR)
/* The umask wolfSSH_SftpTest() installs before any threads start, so the
 * modes the server creates files and directories with are known. */
#define SFTP_TEST_UMASK 0022

/* Verify SFTP_SetFileAttributes stripped setuid/setgid/sticky bits when
 * the client sent chmod 4777 (setuid + rwxrwxrwx). */
static int checkChmodStripsSpecialBits(void)
{
    WSTAT_T st;

    WMEMSET(&st, 0, sizeof(WSTAT_T));
    if (WSTAT(NULL, "test-get-2", &st) != 0) {
        fprintf(stderr, "stat test-get-2 failed\n");
        return 1;
    }
    if (st.st_mode & 07000) {
        fprintf(stderr,
            "WOLFSSH_SFTP_SAFE_MODE: special bits not stripped: mode=%06o\n",
            (unsigned)(st.st_mode & 07777));
        return 1;
    }
    if ((st.st_mode & 0777) != 0777) {
        fprintf(stderr,
            "WOLFSSH_SFTP_SAFE_MODE: unexpected base mode=%06o, want 0777\n",
            (unsigned)(st.st_mode & 07777));
        return 1;
    }
    return 0;
}

/* Verify wolfSSH_SFTP_RecvOpen stripped setuid/setgid/sticky bits when the
 * client sent creat 04755 (setuid + rwxr-xr-x).  The expected base mode is
 * 0755 with SFTP_TEST_UMASK applied. */
static int checkCreatStripsSpecialBits(void)
{
    WSTAT_T st;
    unsigned int expectedMode;

    expectedMode = (unsigned int)(0755 & ~SFTP_TEST_UMASK);
    WMEMSET(&st, 0, sizeof(WSTAT_T));
    if (WSTAT(NULL, "test-creat-special", &st) != 0) {
        fprintf(stderr, "stat test-creat-special failed\n");
        return 1;
    }
    if (st.st_mode & 07000) {
        fprintf(stderr,
            "WOLFSSH_SFTP_SAFE_MODE (RecvOpen): special bits not stripped: "
            "mode=%06o\n", (unsigned)(st.st_mode & 07777));
        return 1;
    }
    if ((st.st_mode & 0777) != expectedMode) {
        fprintf(stderr,
            "WOLFSSH_SFTP_SAFE_MODE (RecvOpen): unexpected base mode=%06o, "
            "want %04o\n", (unsigned)(st.st_mode & 07777), expectedMode);
        return 1;
    }
    return 0;
}

/* Verify the chmod of a directory landed: mkdir asks for 0777, which
 * SFTP_TEST_UMASK leaves at 0755, so only the chmod can make it 0700. */
static int checkChmodDirectory(void)
{
    WSTAT_T st;

    WMEMSET(&st, 0, sizeof(WSTAT_T));
    if (WSTAT(NULL, "test-chmod-dir", &st) != 0) {
        fprintf(stderr, "stat test-chmod-dir failed\n");
        return 1;
    }
    if ((st.st_mode & 0777) != 0700) {
        fprintf(stderr, "chmod on directory: mode=%06o, want 0700\n",
            (unsigned)(st.st_mode & 07777));
        return 1;
    }
    return 0;
}
#endif /* !USE_WINDOWS_API && !WOLFSSH_FATFS && !WOLFSSH_ZEPHYR */

#if defined(NO_WOLFSSH_DIR) || defined(WOLFSSH_FATFS)
/* a command compiled out of this build must say so rather than fall through
 * to another command; lcd used to reach the remote cd and lls the remote ls */
static int checkNotSupported(void)
{
    if (WSTRNSTR(inBuf, "is not supported", sizeof(inBuf)) == NULL) {
        fprintf(stderr, "expected not-supported message in %s\n", inBuf);
        return 1;
    }
    return 0;
}
#endif /* NO_WOLFSSH_DIR || WOLFSSH_FATFS */

#if !defined(NO_WOLFSSH_DIR) && !defined(WOLFSSH_FATFS)
static int checkLlsHasTestFile(void)
{
    if (WSTRNSTR(inBuf, SFTP_TEST_FILE,
            sizeof(inBuf)) == NULL) {
        fprintf(stderr,
            "lls: " SFTP_TEST_FILE " not found in %s\n", inBuf);
        return 1;
    }
    return 0;
}
#endif /* !NO_WOLFSSH_DIR && !WOLFSSH_FATFS */

#ifndef WOLFSSH_FATFS
static int checkLcdNonexistent(void)
{
    if (WSTRNSTR(inBuf, "Error changing local directory",
            sizeof(inBuf)) == NULL) {
        fprintf(stderr,
            "lcd: expected error not found in %s\n", inBuf);
        return 1;
    }
    return 0;
}
#endif /* !WOLFSSH_FATFS */

#if !defined(NO_WOLFSSH_DIR) && !defined(WOLFSSH_FATFS) \
    && !defined(WOLFSSH_ZEPHYR)
/* after lcd into keys/, lls should show key files */
static int checkLlsInKeys(void)
{
    if (WSTRNSTR(inBuf, ".pem", sizeof(inBuf)) == NULL &&
            WSTRNSTR(inBuf, ".der", sizeof(inBuf)) == NULL) {
        fprintf(stderr,
            "lls: expected key files not found in %s\n", inBuf);
        return 1;
    }
    return 0;
}

/* after lcd back to .., lls should show the test file again */
static int checkLlsBackToRoot(void)
{
    if (WSTRNSTR(inBuf, SFTP_TEST_FILE,
            sizeof(inBuf)) == NULL) {
        fprintf(stderr,
            "lls: " SFTP_TEST_FILE " not found after lcd ..\n");
        return 1;
    }
    return 0;
}
#endif /* !NO_WOLFSSH_DIR && !WOLFSSH_FATFS && !WOLFSSH_ZEPHYR */

static const SftpTestCmd cmds[] = {
    /* If a prior run was interrupted, files and directories
     * created during the test may still exist in the working
     * directory, causing mkdir to fail and ls checks to see
     * unexpected entries. Remove them here before starting.
     * These run as SFTP commands rather than local syscalls
     * so they are portable across all platforms (Windows,
     * Zephyr, POSIX). Failures are silently ignored since
     * the files may not exist. */
    { "rm a/" SFTP_TEST_FILE, NULL },
    { "rmdir a/crlf",   NULL },
    { "rmdir a",        NULL },
    { "rm test-get",           NULL },
    { "rm test-get-2",         NULL },
    { "rm test-creat-special", NULL },
    { "rmdir test-chmod-dir",  NULL },
    { "rm test-creat-ws",      NULL },
    { "rm test-creat-tab",     NULL },
    { "rm test-creat-mtab",    NULL },
    { "rm mycreat",            NULL },
    { "rm getlog",             NULL },
    { "rm cdrom",              NULL },
    { "rm tmkdir",             NULL },
    { "rmdir ..dots",          NULL },
    { "rmdir lsgone",          NULL },
    { "rm test-outfail",       NULL },

    /* --- test sequence starts here --- */
    { "mkdir a",        NULL },
    { "cd a",           NULL },
    { "pwd",            checkPwdInA },
    { "ls",             checkLsEmpty },
    /* a CR ending a bare keyword, as from a CRLF script */
    { "pwd\r",          checkPwdInA },
    { "ls\r",           checkLsEmpty },
    /* a CR ending an argument is not part of the path: each name made or
     * removed with a CR must match the same name given without one */
    { "mkdir crlf\r",   NULL },
    { "rmdir crlf",     NULL },
    { "ls",             checkLsEmpty },
    { "mkdir crlf",     NULL },
    { "rmdir crlf\r",   NULL },
    { "ls",             checkLsEmpty },
#ifdef WOLFSSH_ZEPHYR
    { "put " CONFIG_WOLFSSH_SFTP_DEFAULT_DIR "/" SFTP_TEST_FILE, NULL },
#else
    { "put " SFTP_TEST_FILE, NULL },
#endif
    { "ls",             checkLsHasTestFile },
#ifdef WOLFSSH_ZEPHYR
    { "get " SFTP_TEST_FILE " "
      CONFIG_WOLFSSH_SFTP_DEFAULT_DIR "/test-get", NULL },
#else
    { "get " SFTP_TEST_FILE " test-get", NULL },
#endif
    { "rm " SFTP_TEST_FILE, NULL },
    { "cd ../",         NULL },
    { "ls",             checkLsHasTestGet },
    { "rename test-get test-get-2", NULL },
    { "rmdir a",        NULL },
    { "ls",             checkLsHasTestGet2 },
#if !defined(USE_WINDOWS_API) && !defined(WOLFSSH_FATFS) && \
    !defined(WOLFSSH_ZEPHYR)
    /* chmod with setuid bit set; checkChmodStripsSpecialBits verifies
     * SFTP_SetFileAttributes applied WOLFSSH_SFTP_SAFE_MODE. */
    { "chmod 4777 test-get-2", checkChmodStripsSpecialBits },
    /* creat with setuid bit; checkCreatStripsSpecialBits verifies
     * wolfSSH_SFTP_RecvOpen applied WOLFSSH_SFTP_SAFE_MODE. */
    { "creat 04755 test-creat-special", checkCreatStripsSpecialBits },
    { "rm test-creat-special",          NULL },
    /* chmod of a directory; checkChmodDirectory verifies the mode landed
     * and the directory survived. */
    { "mkdir test-chmod-dir",           NULL },
    { "chmod 700 test-chmod-dir",       checkChmodDirectory },
    { "rmdir test-chmod-dir",           NULL },
#endif
    { "chmod 600 test-get-2", NULL },
    { "rm test-get-2",  NULL },
    /* the creat matcher is anchored to the line start: an argument
     * containing the substring must stay with its own command. A
     * mis-dispatched "rm mycreat" would fail creat's argument parse and
     * silently skip the rm, so the ls check would still find mycreat. */
    { "creat 0644 mycreat", NULL },
    { "rm mycreat",     NULL },
    { "ls",             checkLsHasNoMycreat },
    /* every other keyword is anchored the same way */
    { "creat 0644 getlog", NULL },
    { "creat 0644 cdrom",  NULL },
    { "creat 0644 tmkdir", NULL },
    { "rm getlog",      NULL },
    { "rm cdrom",       NULL },
    { "rm tmkdir",      NULL },
    { "ls",             checkLsHasNoKeywordNames },
    { "mkdir ..dots",   NULL },
    { "cd ..dots",      NULL },
    { "pwd",            checkPwdInDots },
    { "ls",             checkLsEmpty },
    { "cd ..",          NULL },
    { "rmdir ..dots",   NULL },
    /* listing a working directory removed from under the client fails */
    { "mkdir lsgone",   NULL },
    { "cd lsgone",      NULL },
    { "rmdir ../lsgone", NULL },
    { "ls",             checkLsError },
    { "cd ..",          NULL },
    /* leading whitespace and a tab separator both reach the creat handler;
     * a parse failure would skip creation silently (rm ignores a missing
     * file), so check each with ls before removing */
    { "  creat 0644 test-creat-ws",  NULL },
    { "ls",                          checkLsHasCreatWs },
    { "rm test-creat-ws",            NULL },
    { "creat\t0644 test-creat-tab",  NULL },
    { "ls",                          checkLsHasCreatTab },
    { "rm test-creat-tab",           NULL },
    /* tab between mode and path must also parse; a parse failure would skip
     * creation silently (rm ignores a missing file), so check with ls */
    { "creat 0644\ttest-creat-mtab", NULL },
    { "ls",                          checkLsHasCreatMtab },
    { "rm test-creat-mtab",          NULL },
    { "ls -s",          checkLsSize },
    { "cd /nonexistent_path_xyz", checkCdNonexistent },
#if !defined(NO_WOLFSSH_DIR) && !defined(WOLFSSH_FATFS)
    { "lls",            checkLlsHasTestFile },
#else
    { "lls",            checkNotSupported },
#endif
#ifndef WOLFSSH_FATFS
    { "lcd /nonexistent_path_xyz", checkLcdNonexistent },
#else
    { "lcd /nonexistent_path_xyz", checkNotSupported },
#endif
#if !defined(NO_WOLFSSH_DIR) && !defined(WOLFSSH_FATFS) \
    && !defined(WOLFSSH_ZEPHYR)
    /* lcd into a subdirectory, verify with lls, then return.
     * Skipped on Zephyr: lls always lists the default dir
     * (no WGETCWD) and the keys/ tree is not on the RAM fs. */
    { "lcd keys",       NULL },
    { "lls",            checkLlsInKeys },
    { "lcd ..",         NULL },
    { "lls",            checkLlsBackToRoot },
#endif
    /* empty arg tests: must not underflow on pt[sz-1] */
    { "mkdir",          NULL },
    { "cd",             NULL },
    { "ls",             NULL },
    { "chmod",          NULL },
    { "creat",          NULL },
    { "rmdir",          NULL },
    { "rm",             NULL },
    { "rename",         NULL },
    { "get",            NULL },
    { "put",            NULL },
    { "exit",           NULL },
};
static int commandIdx = 0;


static int commandCb(const char* in, char* out, int outSz)
{
    int ret = 0;

    if (in) {
        /* a dropped tail would let the negative ls checks pass */
        if (WSTRNCAT(inBuf, in, sizeof(inBuf)) == NULL) {
            fprintf(stderr, "Output of \"%s\" (index %d) overflows the "
                "%d-byte capture buffer\n",
                (commandIdx > 0) ? cmds[commandIdx - 1].cmd : "",
                commandIdx - 1, (int)sizeof(inBuf));
            exit(1);
        }
    }

    /* get command input */
    if (out) {
        int sz = (int)WSTRLEN(cmds[commandIdx].cmd);
        if (outSz < sz) {
            ret = -1;
        }
        else {
            WMEMCPY(out, cmds[commandIdx].cmd, sz);
        }

        /* validate output from the previous command */
        if (commandIdx > 0 &&
                cmds[commandIdx - 1].check != NULL) {
            if (cmds[commandIdx - 1].check() != 0) {
                fprintf(stderr,
                    "Check failed for \"%s\" (index %d)\n",
                    cmds[commandIdx - 1].cmd,
                    commandIdx - 1);
                exit(1);
            }
        }
        WMEMSET(inBuf, 0, sizeof(inBuf));
        commandIdx++;
    }
    return ret;
}


/* run one client session against a fresh server; returns the client's
 * return code */
static int sftpRunSession(int flag, WS_CallbackSftpCommand cb)
{
    func_args ser;
    func_args cli;
    tcp_ready ready;
    int argsCount;

    /* The server thread holds ser.argv, so the client cannot share it. */
    const char* argsServer[10];
    const char* argsClient[10];
#ifndef USE_WINDOWS_API
    char  portNumber[8];
#endif

    THREAD_TYPE serThread;

    WMEMSET(&ser, 0, sizeof(func_args));
    WMEMSET(&cli, 0, sizeof(func_args));

    argsCount = 0;
    argsServer[argsCount++] = ".";
    argsServer[argsCount++] = "-1";
#ifndef USE_WINDOWS_API
    argsServer[argsCount++] = "-p";
    argsServer[argsCount++] = "0";
#endif
    if (flag)
        argsServer[argsCount++] = "-N";

    ser.argv   = (char**)argsServer;
    ser.argc    = argsCount;
    ser.signal = &ready;
    InitTcpReady(ser.signal);
    ThreadStart(echoserver_test, (void*)&ser, &serThread);
    WaitTcpReady(&ready);

    argsCount = 0;
    argsClient[argsCount++] = ".";
    argsClient[argsCount++] = "-Y";
    argsClient[argsCount++] = "-u";
    argsClient[argsCount++] = "jill";
    argsClient[argsCount++] = "-P";
    argsClient[argsCount++] = "upthehill";

#ifndef USE_WINDOWS_API
    /* use port that server has found */
    argsClient[argsCount++] = "-p";
    snprintf(portNumber, sizeof(portNumber), "%d", ready.port);
    argsClient[argsCount++] = portNumber;
#endif

    if (flag)
        argsClient[argsCount++] = "-N";

    cli.argv    = (char**)argsClient;
    cli.argc    = argsCount;
    cli.signal  = &ready;
    cli.sftp_cb = cb;
    sftpclient_test(&cli);

#ifdef WOLFSSH_ZEPHYR
    /* Weird deadlock without this sleep */
    k_sleep(Z_TIMEOUT_TICKS(100));
#endif

    ThreadJoin(serThread);
    FreeTcpReady(&ready);

    return cli.return_code;
}


#ifndef WOLFSSH_ZEPHYR
/* Each client command whose output can fail on an allocated path, with one
 * of those outputs made to fail, as when stdout is closed or full. The
 * client must return an error and free what it allocated; a leak shows
 * under LeakSanitizer. Relative paths make the client allocate a full one.
 * Skipped on Zephyr, whose local files live under the default directory;
 * the client's error paths are the same code everywhere. */
typedef struct {
    const char* cmd;
    int idx;            /* which output of cmd fails, from 0; -1 for none */
    const char* expect; /* text the failed output contains */
} SftpOutFail;

#define OUTFAIL_FILE    "test-outfail"
#define OUTFAIL_MISSING "test-outfail-missing"

static const SftpOutFail outFails[] = {
    { "creat 0644 " OUTFAIL_MISSING "/f", 0, "Unable to create file" },
    { "mkdir " OUTFAIL_MISSING "/d",      0, "Error writing directory" },
    { "get " SFTP_TEST_FILE " " OUTFAIL_FILE,   0, "fetching" },
    { "get " SFTP_TEST_FILE " " OUTFAIL_FILE,   1, "\n" },
    { "get keys " OUTFAIL_FILE,           1, "Not a regular file" },
    { "get keys " OUTFAIL_FILE,           2, "Error getting file" },
    { "put " SFTP_TEST_FILE " " OUTFAIL_FILE,   0, "pushing" },
    { "put " SFTP_TEST_FILE " " OUTFAIL_FILE,   1, "\n" },
#ifndef USE_WINDOWS_API
    /* a Windows PUT does not check the local file type */
    { "put keys " OUTFAIL_FILE,           1, "Not a regular file" },
#endif
    { "put " OUTFAIL_MISSING " " OUTFAIL_FILE, 1, "Error pushing file" },
    { "cd " OUTFAIL_MISSING,              0, "Error changing directory" },
    { "chmod 600 " OUTFAIL_MISSING,       0, "Unable to change permissions" },
    { "chmod 600 " OUTFAIL_MISSING,       1, OUTFAIL_MISSING },
    { "chmod 600 " OUTFAIL_MISSING,       2, "\n" },
    { "rmdir " OUTFAIL_MISSING,           0, "Error writing directory" },
    { "rm " OUTFAIL_MISSING,              0, "Error writing directory" },
    { "rename " OUTFAIL_MISSING " " OUTFAIL_FILE, 0, "Error with rename" },
    { "ls -s",                            0, "size in bytes" },
    { "ls -s",                            1, ", " },
    { "ls -s",                            2, "" }, /* any file name */
    { "ls -s",                            3, "\n" },
    { "rm " OUTFAIL_FILE,                 -1, NULL },
};
static const SftpOutFail* outFail = NULL;
static int outFailSeen; /* outputs since cmd was sent, -1 before */
static int outFailHit;


static int outFailCb(const char* in, char* out, int outSz)
{
    if (in != NULL) {
        if (outFailSeen >= 0 && outFailSeen++ == outFail->idx) {
            if (WSTRSTR(in, outFail->expect) == NULL) {
                fprintf(stderr, "\"%s\": output %d is \"%s\", expected "
                    "\"%s\"\n", outFail->cmd, outFail->idx, in,
                    outFail->expect);
                exit(1);
            }
            outFailHit = 1;
            return -1;
        }
    }

    if (out != NULL) {
        const char* cmd = (outFailSeen < 0) ? outFail->cmd : "exit";
        int sz = (int)WSTRLEN(cmd);

        if (outSz < sz) {
            return -1;
        }
        WMEMCPY(out, cmd, sz);
        if (outFailSeen < 0) {
            outFailSeen = 0;
        }
    }
    return 0;
}


static void sftpOutFailTest(void)
{
    word32 i;
    int rc;

    for (i = 0; i < sizeof(outFails) / sizeof(outFails[0]); i++) {
        outFail = &outFails[i];
        outFailSeen = -1;
        outFailHit = 0;

        rc = sftpRunSession(0, outFailCb);
        if (outFail->idx >= 0 && (!outFailHit || rc == 0)) {
            fprintf(stderr, "\"%s\": output %d %s\n", outFail->cmd,
                outFail->idx, outFailHit ? "failed but the client returned "
                "success" : "never came");
            exit(1);
        }
    }
    outFail = NULL;
}
#endif /* !WOLFSSH_ZEPHYR */


#ifndef WOLFSSH_ZEPHYR
/* write SFTP_TEST_FILE into the working directory for the commands */
static void sftpWriteTestFile(void)
{
    static const char text[] = "wolfSSH SFTP test file\n";
    WFILE* fp = NULL;
    word32 sz = (word32)WSTRLEN(text);

    if (WFOPEN(NULL, &fp, SFTP_TEST_FILE, "wb") != 0 || fp == NULL) {
        fprintf(stderr, "unable to create %s\n", SFTP_TEST_FILE);
        exit(1);
    }
    if (WFWRITE(NULL, text, 1, sz, fp) != sz) {
        fprintf(stderr, "unable to write %s\n", SFTP_TEST_FILE);
        WFCLOSE(NULL, fp);
        exit(1);
    }
    WFCLOSE(NULL, fp);
}
#endif /* !WOLFSSH_ZEPHYR */


/* test SFTP commands, if flag is set to 1 then use non blocking
 * return 0 on success */
int wolfSSH_SftpTest(int flag)
{
#if !defined(USE_WINDOWS_API) && !defined(WOLFSSH_FATFS) && \
    !defined(WOLFSSH_ZEPHYR)
    mode_t callerUmask;
#endif

    wolfSSH_Init();

    commandIdx = 0;

    wolfSSH_Debugging_ON();

#if !defined(USE_WINDOWS_API) && !defined(WOLFSSH_FATFS) && \
    !defined(WOLFSSH_ZEPHYR)
    /* Fix the umask before spawning threads so the file and directory
     * modes the checks expect do not depend on the caller's umask. */
    callerUmask = umask(SFTP_TEST_UMASK);
#endif

#ifndef WOLFSSH_ZEPHYR
    sftpWriteTestFile();
#endif

    (void)sftpRunSession(flag, commandCb);

#ifndef WOLFSSH_ZEPHYR
    /* output handling does not depend on the I/O mode; run it once */
    if (!flag) {
        sftpOutFailTest();
    }
    (void)WREMOVE(NULL, SFTP_TEST_FILE);
#endif

    wolfSSH_Cleanup();

#if !defined(USE_WINDOWS_API) && !defined(WOLFSSH_FATFS) && \
    !defined(WOLFSSH_ZEPHYR)
    umask(callerUmask);
#endif

    return 0;
}
#endif /* WOLFSSH_SFTP */


