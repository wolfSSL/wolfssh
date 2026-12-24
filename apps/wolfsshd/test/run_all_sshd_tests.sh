#!/bin/bash

echo "Running all wolfSSHd tests"

# Tests that run against the shared wolfSSHd started from sshd_config_test.
# Driven by the loop in the run section below.
test_cases=(
 "sshd_port_lease_test.sh"
 "sshd_exec_test.sh"
 "sshd_session_env_test.sh"
 "sshd_term_size_test.sh"
 "sshd_large_sftp_test.sh"
 "sshd_bad_sftp_test.sh"
 "sshd_sftp_idle_cpu_test.sh"
 "sshd_bad_subsystem_test.sh"
 "sshd_scp_fail.sh"
 "sshd_scp_home_test.sh"
 "sshd_term_close_test.sh"
 "sshd_stdin_eof_test.sh"
 "sshd_exit_signal_test.sh"
 "sshd_client_hangup_test.sh"
 "sshd_stdin_stall_test.sh"
 "sshd_channel_close_test.sh"
 "ssh_kex_algos.sh"
)

# Tests the runner drives outside that loop. Each needs setup of its own -- a
# different daemon config, its own daemon, or the shared daemon stopped first --
# so the calls stay in place in the run section rather than moving into the
# array. They are named here so --match and --exclude reach them too; before
# this list existed, --match rejected them as unknown and --exclude silently did
# nothing. Entries without a ".sh" suffix are check functions defined in this
# file. Order matches the run section. Anything run_test() is handed that is not
# listed in one of these two arrays is a hard error, so a new test cannot go
# back to being unreachable by accident.
extra_test_cases=(
 "hostkey_perm_check"
 "sshd_pubkey_reject_test.sh"
 "strictmodes_authkeys_negative"
 "sshd_forcedcmd_test.sh"
 "sshd_match_overlap_test.sh"
 "sshd_authkeys_none_test.sh"
 "sshd_window_full_test.sh"
 "sshd_stderr_eof_test.sh"
 "sshd_stderr_drain_test.sh"
 "sshd_empty_password_test.sh"
 "sshd_permitroot_test.sh"
 "sshd_permitroot_prohibit_password.sh"
 "sshd_permitroot_forced_cmd.sh"
 "sshd_long_shell_test.sh"
 "strictmodes_hostkey_negative"
 "no_usable_hostkey_negative"
 "upn_unenforceable_negative"
 "listen_address_negative"
 "sshd_login_grace_test.sh"
 "sshd_max_startups_test.sh"
 "sshd_privdrop_fail_test.sh"
 "sshd_chroot_fail_test.sh"
 "sshd_chroot_none_test.sh"
 "sshd_fork_fail_test.sh"
 "sshd_exit_status_test.sh"
 "sshd_x509_test.sh"
 "sshd_x509_upn_fail.sh"
 "sshd_mldsa_composite_test.sh"
 "sshd_multi_hostkey_test.sh"
 "sshd_listen_address_test.sh"
 "sshd_listen_address6_test.sh"
 "sshd_ossh_cert_test.sh"
)

# 0 when $1 names a test this runner knows how to run.
is_known_test() {
    local test
    for test in "${test_cases[@]}" "${extra_test_cases[@]}"; do
        if [ "$test" == "$1" ]; then
            return 0
        fi
    done
    return 1
}

list_test_cases() {
    local test
    echo "All test cases:"
    for test in "${test_cases[@]}" "${extra_test_cases[@]}"; do
        echo "    $test"
    done
}

# Set defaults
USER=$USER

# Build options for this tree; defines WOLFSSH_OPTIONS and wolfssh_has.
. ./wolfssh_options.sh

# Parse arguments
MATCH=""
EXCLUDE=""
while [[ "$#" -gt 0 ]]; do
    case "$1" in
        --match)
            MATCH="$2"
            shift 2
            ;;

        --exclude)
            EXCLUDE="$2"
            shift 2
            ;;

        --user)
            USER="$2"
            shift 2
            ;;

        --host)
            TEST_HOST="$2"
            shift 2
            ;;

        --port)
            TEST_PORT="$2"
            shift 2
            ;;

        *)
            echo "Unknown option: $1"
            echo "Expecting --host <host> | --port <port> | --user <user> | --match <test case> | --exclude <test case>"
            list_test_cases
            exit 1
            ;;
    esac
done

# Ports for this run, not for this host. Every listener the suite starts used
# to be on a fixed port -- 22222 for the shared daemon and one constant apiece
# for the private daemons -- so two runs on one machine collided on the bind
# and each failed somewhere unrelated to its own change. Take a block of
# consecutive ports instead, starting at a pid-derived offset so two runs
# rarely probe the same candidate, and step past a block already in use:
#
#   +0  shared wolfSSHd (TEST_PORT)    +3  host key ownership/symlink gate
#   +1  StrictModes negative test      +4  OpenSSH certificate test
#   +2  AuthorizedUPNDomains negative  +5  privilege-drop test
#   +6  chroot skip-after-failure test +7  fork failure test
#
# That fills the PORT_BLOCK_SIZE (8) ports of a block; another private-daemon
# port needs a larger PORT_BLOCK_SIZE in port_lease.sh.
#
# The range deliberately starts above everything else in the repo that binds
# a port: CI steps bind 22222, 22225 and 22226, and scripts/fwd-bulk.test
# takes 22000 + attempt * 1000 + (pid % 1000) over six attempts, so it can
# land anywhere in 22000-27999 and hard-fails if the port is taken. It picks
# blindly, so only this side can stay out of the way.
#
# Not yet per run: sshd_term_close_test.sh counts "pgrep wolfsshd" before and
# after its connection, sshd_sftp_idle_cpu_test.sh picks the first wolfsshd
# that is new since its connection, and sshd_stdin_stall_test.sh sums CPU
# ticks over every wolfsshd on the machine. All three read the whole process
# table, so a second run's connection children can perturb them. Two runs at
# once otherwise pass; these are the remaining single-run-per-host tests.
. ./port_lease.sh
port_lease_init || exit 1

PORT_BASE=`find_port_block`
if [ -z "$PORT_BASE" ]; then
    echo "Error: no free block of $PORT_BLOCK_SIZE ports found starting at" \
        "$PORT_BLOCK_FIRST."
    exit 1
fi

# The port the local daemon binds and the generated configs carry. A caller
# who passed --port gets that port: the local branch below used to overwrite
# it with the constant, so the only option that looked like a way out of a
# collision was silently discarded.
LOCAL_PORT="${TEST_PORT:-$PORT_BASE}"
STRICTMODES_PORT=$((PORT_BASE + 1))
UPN_PORT=$((PORT_BASE + 2))
HOSTKEY_PERM_PORT=$((PORT_BASE + 3))
# Read by the two tests that start a daemon of their own. They are exported
# rather than derived from the port passed to the test, so they stay inside the
# probed block even when --port moves the shared daemon off it.
export WOLFSSHD_TEST_PORT=$((PORT_BASE + 4))
export WOLFSSHD_PRIVDROP_PORT=$((PORT_BASE + 5))
export WOLFSSHD_CHROOT_PORT=$((PORT_BASE + 6))
export WOLFSSHD_FORK_PORT=$((PORT_BASE + 7))

# Registry of the daemons started during this run, appended to by
# start_wolfsshd in every test script that sources start_sshd.sh. The exit
# teardown at the bottom kills what is left in it, which is what makes the
# teardown specific to this run.
WOLFSSHD_TEST_PIDFILE=`mktemp 2>/dev/null` \
    || WOLFSSHD_TEST_PIDFILE=`mktemp -t sshdpids`
export WOLFSSHD_TEST_PIDFILE

# Teardown safety net: the start/stop pairs below stop each daemon they start,
# but background test daemons survive across CI steps that share this runner,
# and a later step (the valgrind "memory after close down" check) binds a port
# of its own. Make sure no daemon this run started lingers when the script
# exits, and that the registry does not outlive it either.
#
# It is a trap, not a block at the bottom of the file, because the script exits
# early on a bad --match, a setup failure, a daemon that will not start and
# every test failure -- none of which would reach the bottom.
#
# Scoped to the pids in the registry, not to the wolfsshd name: "pkill -x
# wolfsshd" here matched every other run's daemon too, so on a shared runner
# whichever job finished first took down the other's. A port-matched pkill is
# not an option for the shared daemon -- its port comes from its config file,
# so it never appears on the command line to match against.
#
# USING_LOCAL_HOST is unset on the early exits that precede "source
# ./start_sshd.sh", so stop_all_wolfsshd is never called before it is defined.
# Every step ends in "|| true": a failing command in an EXIT trap becomes the
# script's exit status, which would turn a passing run red.
run_teardown() {
    if [ "$USING_LOCAL_HOST" == 1 ]; then
        # Before the sweep, and idempotent: this is what removes $SSHD_KEYDIR,
        # the temp dir holding the rewritten config and the root-owned copies
        # of the trust anchors. The early exits -- a daemon that will not
        # start, a failed test -- never reach a stop of their own.
        stop_wolfsshd || true
        stop_all_wolfsshd || true
    fi
    rm -f "$WOLFSSHD_TEST_PIDFILE" || true
    release_port_block "$PORT_BASE" || true
}
trap run_teardown EXIT

TOTAL=0
PASSED=0
SKIPPED=0
# Set as the last statement of each branch that runs tests, and checked before
# the summary. A shell expansion error (a bad arithmetic expansion, say) unwinds
# bash out of the whole enclosing compound command, skipping every remaining
# test but still running the trailing summary -- which then reports a pass. This
# flag makes that abort exit non-zero instead of going green.
RUN_COMPLETE=0

# validate the requested tests before any setup so a bad name does not leave
# a wolfSSHd running. --exclude is checked too: an unrecognized name there used
# to be accepted and then quietly exclude nothing, so a typo looked like a pass.
if [[ -n "$MATCH" ]] && ! is_known_test "$MATCH"; then
    echo "Error: Test '$MATCH' not found."
    list_test_cases
    exit 1
fi
if [[ -n "$EXCLUDE" ]] && ! is_known_test "$EXCLUDE"; then
    echo "Error: Test '$EXCLUDE' not found."
    list_test_cases
    exit 1
fi

# --match narrows the run to a single test, --exclude drops one from it. Every
# test goes through here, the ones called in place as well as the array, so both
# options reach all of them. Returns 0 when the caller must not run the test.
should_skip() {
    if ! is_known_test "$1"; then
        printf "ERROR: '%s' is in neither test_cases nor extra_test_cases;\n" "$1"
        printf "add it so that --match and --exclude can reach it.\n"
        if [ "$USING_LOCAL_HOST" == 1 ]; then
            stop_wolfsshd
        fi
        exit 1
    fi
    if [ -n "$MATCH" ] && [ "$1" != "$MATCH" ]; then
        return 0
    fi
    if [ "$1" == "$EXCLUDE" ]; then
        echo "Test '$1' is excluded. Skipping."
        TOTAL=$((TOTAL+1))
        SKIPPED=$((SKIPPED+1))
        return 0
    fi
    return 1
}

# 0 when --match was not given or names this test. Gates the daemon setup that
# only one test needs, so --match does not start daemons for tests it will not
# run. Deliberately does not consult --exclude: the test's own call still has to
# be reached for the exclusion to be reported and counted.
matches() {
    [ -z "$MATCH" ] || [ "$1" == "$MATCH" ]
}

# Counts each named test as skipped, for tests that need a local daemon on a run
# against an external host. Takes the names rather than a number so the count
# cannot drift from the tests it stands in for.
skip_local_only() {
    local test
    for test in "$@"; do
        if matches "$test"; then
            TOTAL=$((TOTAL+1))
            SKIPPED=$((SKIPPED+1))
        fi
    done
}

# Collect the directories above $1 that wolfSSHd's StrictModes check will
# reject: a group or world writable directory anywhere above authorized_keys
# makes the daemon refuse to read it, unless the directory is sticky. This
# mirrors the parent walk in wolfSSHD_OpenSecureFile() (apps/wolfsshd/auth.c).
# A tree unpacked or cloned under a non-022 umask -- 002 is the default where
# each user has their own group -- has 0775 directories, which fails the whole
# suite from the first test with nothing but "Couldn't connect SSH stream." on
# the client side. Only the daemon log names the cause, so report it here.
STRICTMODES_BAD_DIRS=()
find_writable_path_dirs() {
    local dir mode

    STRICTMODES_BAD_DIRS=()
    # canonical path, the same form realpath() hands the daemon's walk
    dir=$(cd "$1" 2>/dev/null && pwd -P)
    if [ -z "$dir" ]; then
        return
    fi
    while : ; do
        # "ls -ld" mode string: 0 type, 1-3 owner, 4-6 group, 7-9 other, so
        # group write is index 5 and other write index 8. A sticky directory
        # shows 't' or 'T' at index 9 and is allowed, as it is in the daemon.
        mode=$(ls -ld "$dir" 2>/dev/null | awk '{print $1}')
        if [ -n "$mode" ] && \
                { [ "${mode:5:1}" == "w" ] || [ "${mode:8:1}" == "w" ]; }; then
            case "${mode:9:1}" in
                t|T) ;;
                *) STRICTMODES_BAD_DIRS+=("$dir") ;;
            esac
        fi
        if [ "$dir" == "/" ]; then
            break
        fi
        dir=$(dirname "$dir")
    done
}

# setup
set -e
./create_authorized_test_file.sh
./create_sshd_config.sh "$USER" "$LOCAL_PORT"
set +e

if [ ! -z "$TEST_HOST" ] && [ ! -z "$TEST_PORT" ]; then
    USING_LOCAL_HOST=0
    echo "Connecting to external host $TEST_HOST:$TEST_PORT"
else
    USING_LOCAL_HOST=1
    # Only meaningful for a local daemon; with an external host the
    # authorized_keys file it reads is not this tree.
    find_writable_path_dirs .
    if [ "${#STRICTMODES_BAD_DIRS[@]}" -ne 0 ]; then
        echo "Error: these directories above $PWD are group or world writable:"
        for dir in "${STRICTMODES_BAD_DIRS[@]}"; do
            echo "    $dir"
        done
        echo "wolfSSHd's StrictModes check refuses to read authorized_keys"
        echo "through a writable directory, so the tests could not authenticate."
        echo "Fix with 'chmod g-w,o-w <directory>' on each, or re-create the"
        echo "tree under umask 022."
        # start_sshd.sh has not been sourced yet, so the EXIT trap must not
        # take its local-host branch and call teardown functions that do not
        # exist. Same reason the earlier exits leave USING_LOCAL_HOST unset.
        USING_LOCAL_HOST=
        exit 1
    fi
    source ./start_sshd.sh
    TEST_HOST="127.0.0.1"
    TEST_PORT="$LOCAL_PORT"
    echo "Starting up local wolfSSHd for tests on $TEST_HOST:$TEST_PORT"
    start_wolfsshd "sshd_config_test"
    if [ -z "$PID" ]; then
        echo "Issue starting up wolfSSHd"
        exit 1
    fi
fi

run_test() {
    if should_skip "$1"; then
        return
    fi
    printf "$1 ... "
    ./"$1" "$TEST_HOST" "$TEST_PORT" "$USER" &> stdout.txt
    RESULT=$?
    TOTAL=$((TOTAL+1))
    if [ "$RESULT" == 77 ]; then
        printf "SKIPPED\n"
        SKIPPED=$((SKIPPED+1))
    elif [ "$RESULT" == 0 ]; then
        printf "PASSED\n"
        PASSED=$((PASSED+1))
    else
        printf "FAILED!\n"
        cat stdout.txt
        if [ "$USING_LOCAL_HOST" == 1 ]; then
            printf "Shutting down test wolfSSHd\n"
            stop_wolfsshd
        fi
        exit 1
    fi
}

# Negative trust-anchor check: a group/world readable host private key must make
# wolfSSHd refuse to start. The host private key is a secret loaded through the
# secure gate (getBufferFromFile/wolfSSHD_OpenSecureFile in SetupCTX), which is
# always enforced and independent of StrictModes, so this config sets
# "StrictModes no" to prove the gate still rejects. A valid key listed first
# must not save it. Runs without sudo: privilege separation is off and a high
# port is used, so no root is needed.
run_strictmodes_negative_test() {
    if should_skip "strictmodes_hostkey_negative"; then
        return
    fi
    printf "Host key trust-anchor negative test ... "
    # WOLFSSH_NO_HOSTKEY_PERMS hands the mode to the platform, so the readable
    # key loads and there is nothing to assert.
    if wolfssh_has HOSTKEY_RELAX_PERMS; then
        TOTAL=$((TOTAL+1))
        SKIPPED=$((SKIPPED+1))
        printf "SKIPPED (built with WOLFSSH_NO_HOSTKEY_PERMS)\n"
        return
    fi
    # A local copy of the host key, made group/world readable.
    cp ../../../keys/server-key.pem strictmodes_hostkey.pem
    chmod 644 strictmodes_hostkey.pem
    cp ../../../keys/server-key.pem strictmodes_goodkey.pem
    chmod 600 strictmodes_goodkey.pem
    cat <<EOF > sshd_config_test_strictmodes
Port $STRICTMODES_PORT
StrictModes no
UsePrivilegeSeparation no
HostKey strictmodes_goodkey.pem
HostKey strictmodes_hostkey.pem
EOF
    rm -f strictmodes_log.txt
    # -D keeps wolfSSHd in the foreground; a StrictModes failure makes it exit
    # rather than serve, so this returns on its own. Wrap in 'timeout' when
    # available so a regression fails the test instead of hanging the runner.
    TIMEOUT=""
    if command -v timeout >/dev/null 2>&1; then
        TIMEOUT="timeout 30"
    fi
    $TIMEOUT ../wolfsshd -D -d -f sshd_config_test_strictmodes -E strictmodes_log.txt
    STRICTMODES_STATUS=$?
    TOTAL=$((TOTAL+1))
    # It must exit on its own with an error; 124 is timeout killing a server.
    if [ "$STRICTMODES_STATUS" -ne 0 ] && [ "$STRICTMODES_STATUS" -ne 124 ] && \
            grep -q "group or world readable" strictmodes_log.txt; then
        printf "PASSED\n"
        PASSED=$((PASSED+1))
    else
        printf "FAILED!\n"
        cat strictmodes_log.txt
        rm -f strictmodes_hostkey.pem strictmodes_goodkey.pem \
            sshd_config_test_strictmodes strictmodes_log.txt
        stop_wolfsshd
        exit 1
    fi
    rm -f strictmodes_hostkey.pem strictmodes_goodkey.pem \
        sshd_config_test_strictmodes strictmodes_log.txt
}

# Negative test: when every HostKey is skipped, here a missing file and an
# OpenSSH-format RSA key, wolfSSHd must exit instead of serving with no host key.
# It exits before listening, so it can share the StrictModes port.
run_no_usable_hostkey_negative_test() {
    if should_skip "no_usable_hostkey_negative"; then
        return
    fi
    printf "No usable host key negative test ... "
    cp ../../../keys/id_rsa nousable_hostkey
    chmod 600 nousable_hostkey
    cat <<EOF > sshd_config_test_nousable
Port $STRICTMODES_PORT
StrictModes no
UsePrivilegeSeparation no
HostKey nousable_missing.pem
HostKey nousable_hostkey
EOF
    rm -f nousable_log.txt
    TIMEOUT=""
    if command -v timeout >/dev/null 2>&1; then
        TIMEOUT="timeout 30"
    fi
    $TIMEOUT ../wolfsshd -D -d -f sshd_config_test_nousable -E nousable_log.txt
    NOUSABLE_STATUS=$?
    TOTAL=$((TOTAL+1))
    if [ "$NOUSABLE_STATUS" -ne 0 ] && [ "$NOUSABLE_STATUS" -ne 124 ] && \
            grep -q "No usable host key loaded" nousable_log.txt; then
        printf "PASSED\n"
        PASSED=$((PASSED+1))
    else
        printf "FAILED!\n"
        cat nousable_log.txt
        rm -f nousable_hostkey sshd_config_test_nousable nousable_log.txt
        stop_wolfsshd
        exit 1
    fi
    rm -f nousable_hostkey sshd_config_test_nousable nousable_log.txt
}

# Negative test: a ListenAddress the host does not have must stop startup.
# 192.0.2.1 is reserved for documentation (RFC 5737), so the bind fails.
run_listen_address_negative_test() {
    if should_skip "listen_address_negative"; then
        return
    fi
    printf "ListenAddress bind failure negative test ... "
    cp ../../../keys/server-key.pem listen_bad_hostkey.pem
    chmod 600 listen_bad_hostkey.pem
    cat <<EOF > sshd_config_test_listen_bad
Port $STRICTMODES_PORT
StrictModes no
UsePrivilegeSeparation no
HostKey listen_bad_hostkey.pem
ListenAddress 192.0.2.1
EOF
    rm -f listen_bad_log.txt
    TIMEOUT=""
    if command -v timeout >/dev/null 2>&1; then
        TIMEOUT="timeout 30"
    fi
    $TIMEOUT ../wolfsshd -D -d -f sshd_config_test_listen_bad \
        -E listen_bad_log.txt
    LISTEN_BAD_STATUS=$?
    TOTAL=$((TOTAL+1))
    if [ "$LISTEN_BAD_STATUS" -ne 0 ] && [ "$LISTEN_BAD_STATUS" -ne 124 ] && \
            grep -q "Unable to listen on 192.0.2.1" listen_bad_log.txt; then
        printf "PASSED\n"
        PASSED=$((PASSED+1))
    else
        printf "FAILED!\n"
        cat listen_bad_log.txt
        rm -f listen_bad_hostkey.pem sshd_config_test_listen_bad \
            listen_bad_log.txt
        stop_wolfsshd
        exit 1
    fi
    rm -f listen_bad_hostkey.pem sshd_config_test_listen_bad listen_bad_log.txt
}

# Negative test: on a build that cannot enforce AuthorizedUPNDomains (wolfSSL
# without FPKI), wolfSSHd must refuse to start rather than silently ignore the
# configured realm policy. The directive is placed inside a Match block so the
# config-node traversal in SetupCTX is exercised, not just the head node. On
# an FPKI build the directive is enforced instead of rejected, so skip.
run_upn_unenforceable_negative_test() {
    if should_skip "upn_unenforceable_negative"; then
        return
    fi
    printf "AuthorizedUPNDomains unenforceable-build negative test ... "
    TOTAL=$((TOTAL+1))
    if wolfssh_has FPKI; then
        printf "SKIPPED (FPKI build enforces the directive)\n"
        SKIPPED=$((SKIPPED+1))
        return
    fi
    # The host key must clear the secure-file gate (owner-only perms), which
    # runs before the UPN gate in SetupCTX; the checked-in key is 0644, so use
    # a local mode-600 copy like run_strictmodes_negative_test does.
    cp ../../../keys/server-key.pem upn_hostkey.pem
    chmod 600 upn_hostkey.pem
    cat <<EOF > sshd_config_test_upn_nofpki
Port $UPN_PORT
UsePrivilegeSeparation no
HostKey upn_hostkey.pem
Match User $USER
AuthorizedUPNDomains example
EOF
    rm -f upn_nofpki_log.txt
    # Without a timeout wrapper a regression that lets the daemon start would
    # hang the suite indefinitely, so skip rather than run unbounded.
    if ! command -v timeout >/dev/null 2>&1; then
        printf "SKIPPED (no timeout command)\n"
        SKIPPED=$((SKIPPED+1))
        rm -f upn_hostkey.pem sshd_config_test_upn_nofpki
        return
    fi
    timeout 30 ../wolfsshd -D -d -f sshd_config_test_upn_nofpki \
        -E upn_nofpki_log.txt
    # Match the fail-closed wording only: the WOLFSSH_IGNORE_UNKNOWN_CONFIG
    # branch logs "Ignoring AuthorizedUPNDomains ... cannot enforce it" and
    # keeps running, which must not pass as the startup refusal. Also require
    # that the host key loaded: a "Refusing to load" failure would exit before
    # the UPN gate.
    if grep -q "AuthorizedUPNDomains is set" upn_nofpki_log.txt &&
            grep -q "but this build cannot enforce it" upn_nofpki_log.txt &&
            ! grep -q "Refusing to load" upn_nofpki_log.txt; then
        printf "PASSED\n"
        PASSED=$((PASSED+1))
    else
        printf "FAILED!\n"
        cat upn_nofpki_log.txt
        rm -f upn_hostkey.pem sshd_config_test_upn_nofpki upn_nofpki_log.txt
        stop_wolfsshd
        exit 1
    fi
    rm -f upn_hostkey.pem sshd_config_test_upn_nofpki upn_nofpki_log.txt
}

# Negative authorized_keys StrictModes test: a group/world writable
# authorized_keys file must make public-key authentication fail (exercises the
# StrictModes branch in SearchForPubKey). Uses the already-running local sshd,
# whose AuthorizedKeysFile is ./authorized_keys_test and whose log is ./log.txt.
run_strictmodes_authkeys_negative_test() {
    if should_skip "strictmodes_authkeys_negative"; then
        return
    fi
    printf "StrictModes negative authorized_keys test ... "
    local tmo=""
    if command -v timeout >/dev/null 2>&1; then
        tmo="timeout 30"
    fi
    TOTAL=$((TOTAL+1))

    # Positive control: with safe 0644 perms the same client must succeed, so a
    # non-zero exit below can be attributed to the permission change rather than
    # an unrelated client/connection failure.
    chmod 0644 authorized_keys_test
    ( cd ../../.. && $tmo ./examples/client/client -Y -c 'exit' -u "$USER" \
        -i ./keys/hansel-key-ecc.der -j ./keys/hansel-key-ecc.pub \
        -h "$TEST_HOST" -p "$TEST_PORT" ) > /dev/null 2>&1
    if [ "$?" != 0 ]; then
        printf "FAILED! (public-key auth failed with safe 0644 authorized_keys; setup issue)\n"
        stop_wolfsshd
        exit 1
    fi

    # Negative: a world-writable authorized_keys must make public-key auth fail
    # AND make the daemon log the StrictModes rejection, so the failure is for
    # the right reason and not an unrelated client error. Count existing
    # rejection lines first so a re-run is not confused by stale matches.
    # Do not add "|| echo 0" here: grep -c prints 0 AND exits 1 when there is no
    # match, so the fallback appends a second 0 and every later use of the count
    # is a syntax error. Default the empty (missing/unreadable log) case instead.
    local before
    before=$(grep -c "failed StrictModes check" log.txt 2>/dev/null)
    before=${before:-0}
    chmod 0666 authorized_keys_test
    ( cd ../../.. && $tmo ./examples/client/client -Y -c 'exit' -u "$USER" \
        -i ./keys/hansel-key-ecc.der -j ./keys/hansel-key-ecc.pub \
        -h "$TEST_HOST" -p "$TEST_PORT" ) > /dev/null 2>&1
    local result=$?
    chmod 0644 authorized_keys_test
    local after
    after=$(grep -c "failed StrictModes check" log.txt 2>/dev/null)
    after=${after:-0}
    if [ "$result" != 0 ] && [ "$after" -gt "$before" ]; then
        printf "PASSED\n"
        PASSED=$((PASSED+1))
    else
        printf "FAILED! (expected StrictModes rejection: client exit=%s, new log matches=%s)\n" \
            "$result" "$((after - before))"
        stop_wolfsshd
        exit 1
    fi
}

# Self-contained check for the ownership and symlink gate in getBufferFromFile().
# The host key, host certificate, and user CA all load through the same
# getBufferFromFile(..., WOLFSSHD_LOAD_SECRET/WOLFSSHD_LOAD_TRUST) call, which
# delegates to wolfSSHD_OpenSecureFile(), so exercising the gate via the host
# key covers the identical code for the other two trust anchors. Starts a
# private wolfSSHd with substituted host keys and asserts startup is refused for
# a symlink, a group/world-writable file, and (when run as a non-root user with
# sudo) a file owned by another user, and accepted for a proper mode-600 regular
# file. Does not use the shared daemon, so it runs the same whether or not one
# was started.
run_hostkey_perm_check() {
    if should_skip "hostkey_perm_check"; then
        return
    fi
    printf "host key ownership/symlink gate ... "
    TOTAL=$((TOTAL+1))

    HK_SSHD=../wolfsshd
    HK_KEY=../../../keys/server-key.pem
    HK_PORT=$HOSTKEY_PERM_PORT
    if [ ! -x "$HK_SSHD" ] || [ ! -f "$HK_KEY" ]; then
        printf "SKIPPED\n"
        SKIPPED=$((SKIPPED+1))
        return
    fi

    HK_WORK=$(mktemp -d 2>/dev/null) || HK_WORK=$(mktemp -d -t sshdperm)
    if [ -z "$HK_WORK" ] || [ ! -d "$HK_WORK" ]; then
        printf "SKIPPED (mktemp failed)\n"
        SKIPPED=$((SKIPPED+1))
        return
    fi

    cp "$HK_KEY" "$HK_WORK/hostkey.pem" || {
        printf "SKIPPED (could not prepare hostkey)\n"
        SKIPPED=$((SKIPPED+1))
        rm -rf "$HK_WORK"
        return
    }
    chmod 600 "$HK_WORK/hostkey.pem"
    touch "$HK_WORK/authorized_keys"
    hk_cfg() {
        cat > "$HK_WORK/cfg" <<EOF
Port $HK_PORT
Protocol 2
PermitRootLogin yes
PasswordAuthentication yes
UsePrivilegeSeparation no
UseDNS no
HostKey $1
AuthorizedKeysFile $HK_WORK/authorized_keys
EOF
    }

    # Load happens during startup before the listener; start, poll the log
    # rather than sleeping a fixed time, then stop. Both the host key load and
    # the listener emit a line, so stop as soon as either appears (max ~15s).
    # $1 (optional): "sudo" to launch the daemon as root for the owner branch.
    hk_run() {
        HK_PRE="$1"
        $HK_PRE "$HK_SSHD" -D -d -f "$HK_WORK/cfg" -p $HK_PORT > "$HK_WORK/log.txt" 2>&1 &
        HK_PID=$!
        i=0
        while [ $i -lt 15 ]; do
            if grep -qE "Listening on port|Refusing to load" "$HK_WORK/log.txt" 2>/dev/null; then
                break
            fi
            sleep 1
            i=$((i+1))
        done
        # When launched via sudo, $HK_PID is the sudo pid, not the daemon, and
        # sudo does not reliably forward the signal, so match the daemon by port.
        # This guarantees a regression cannot leave a root daemon bound to it.
        # The command line has to be matched here (the shared daemon shares the
        # process name), so anchor on "/wolfsshd " plus this test's own port and
        # nothing else can be caught by it.
        if [ -n "$HK_PRE" ]; then
            $HK_PRE pkill -f "/wolfsshd .*-p $HK_PORT" 2>/dev/null
        else
            kill $HK_PID 2>/dev/null
        fi
        wait $HK_PID 2>/dev/null
    }

    hk_fail() {
        printf "FAILED!\n%s\n" "$1"
        cat "$HK_WORK/log.txt"
        rm -rf "$HK_WORK"
        if [ "$USING_LOCAL_HOST" == 1 ]; then
            printf "Shutting down test wolfSSHd\n"
            stop_wolfsshd
        fi
        exit 1
    }

    # proper mode-600 regular file must load. The only gate failure here is the
    # daemon refusing a properly-owned key; any other reason the daemon does not
    # reach the listener (port in use, environment cannot run the daemon) is
    # unrelated to the gate, so skip rather than fail the whole suite.
    hk_cfg "$HK_WORK/hostkey.pem"; hk_run
    if grep -q "Refusing to load" "$HK_WORK/log.txt"; then
        hk_fail "valid host key was refused"
    fi
    if ! grep -q "Listening on port" "$HK_WORK/log.txt"; then
        printf "SKIPPED (daemon could not listen)\n"
        SKIPPED=$((SKIPPED+1))
        rm -rf "$HK_WORK"
        return
    fi

    # symlink must be refused
    ln -s "$HK_WORK/hostkey.pem" "$HK_WORK/link.pem"
    hk_cfg "$HK_WORK/link.pem"; hk_run
    grep -q "Refusing to load" "$HK_WORK/log.txt" || hk_fail "symlinked host key was not refused"

    # non-regular file (FIFO) must be refused. Skip where mkfifo is unavailable.
    if mkfifo "$HK_WORK/fifo.pem" 2>/dev/null; then
        hk_cfg "$HK_WORK/fifo.pem"; hk_run
        grep -q "Refusing to load" "$HK_WORK/log.txt" || hk_fail "FIFO host key was not refused"
    fi

    # The mode and owner cases below are the ones WOLFSSH_NO_HOSTKEY_PERMS hands
    # to the platform, so on such a build the key loads and the assertions would
    # invert. Skip them there; the symlink and FIFO cases above still hold.
    if wolfssh_has HOSTKEY_RELAX_PERMS; then
        rm -rf "$HK_WORK"
        printf "PASSED (mode and owner cases skipped, built with "
        printf "WOLFSSH_NO_HOSTKEY_PERMS)\n"
        PASSED=$((PASSED+1))
        return
    fi

    # group/world-writable file must be refused
    cp "$HK_KEY" "$HK_WORK/ww.pem"; chmod 666 "$HK_WORK/ww.pem"
    hk_cfg "$HK_WORK/ww.pem"; hk_run
    grep -q "Refusing to load" "$HK_WORK/log.txt" || hk_fail "world-writable host key was not refused"

    # Owner-rejection branch (st_uid != 0 && st_uid != geteuid()): the primary
    # substitution vector. The mode-600 host key is owned by the invoking user,
    # so launching the daemon as root (euid 0) must refuse it. Needs a non-root
    # invoker and non-interactive sudo; skip the sub-case otherwise.
    if [ "`id -u`" -ne 0 ] && sudo -n true 2>/dev/null; then
        hk_cfg "$HK_WORK/hostkey.pem"; hk_run sudo
        grep -q "Refusing to load" "$HK_WORK/log.txt" || hk_fail "non-root-owned host key was not refused under root daemon"
    fi

    rm -rf "$HK_WORK"
    printf "PASSED\n"
    PASSED=$((PASSED+1))
}

# Run the tests. There is one path whether or not --match was given: every test
# call below is filtered by should_skip(), so a match runs the test in the same
# place, with the same daemon set up around it, as a full run would. A separate
# --match branch could only reach the tests whose setup it duplicated, which is
# how the tests called in place came to be unselectable in the first place.
if [[ -n "$MATCH" ]]; then
    echo "Running only test: $MATCH"
else
    echo "Running all tests..."
fi

# Every test call runs inside this group, so RUN_COMPLETE is set only by
# reaching its end. A shell expansion error unwinds bash out of the whole
# enclosing compound command; with the assignment at top level the unwind
# would land on it anyway and a run cut short would still report a pass.
# The body is left unindented: the group is a guard, not a block.
{
for test in "${test_cases[@]}"; do
    run_test "$test"
done

#Github actions needs resolved for these test cases
#run_test "error_return.sh"

# Add additional tests here, check on var USING_LOCAL_HOST if can make sshd
# server start/restart with changes. Add the name to extra_test_cases too, or
# the run aborts: --match and --exclude are driven off that list.

# trust-anchor ownership/symlink gate (host key, host cert, user CA). Runs a
# private daemon, so it does not depend on the shared local sshd.
run_hostkey_perm_check

# a valid keypair whose public key is absent from authorized_keys must be
# rejected. Reads the local ./log.txt, so only when we own the daemon.
if [ "$USING_LOCAL_HOST" == 1 ]; then
    run_test "sshd_pubkey_reject_test.sh"
else
    skip_local_only "sshd_pubkey_reject_test.sh"
fi

# exercise the authorized_keys StrictModes path against the running sshd
if [ "$USING_LOCAL_HOST" == 1 ]; then
    run_strictmodes_authkeys_negative_test
else
    skip_local_only "strictmodes_authkeys_negative"
fi

if [ "$USING_LOCAL_HOST" == 1 ]; then
    printf "Shutting down test wolfSSHd\n"
    stop_wolfsshd
fi

# these tests require setting up an sshd
local_sshd_tests=(
 "sshd_forcedcmd_test.sh"
 "sshd_match_overlap_test.sh"
 "sshd_authkeys_none_test.sh"
 "sshd_window_full_test.sh"
 "sshd_stderr_eof_test.sh"
 "sshd_stderr_drain_test.sh"
 "sshd_empty_password_test.sh"
 "sshd_permitroot_test.sh"
 "sshd_permitroot_prohibit_password.sh"
 "sshd_permitroot_forced_cmd.sh"
 "sshd_long_shell_test.sh"
 "strictmodes_hostkey_negative"
 "no_usable_hostkey_negative"
 "upn_unenforceable_negative"
 "listen_address_negative"
 "sshd_login_grace_test.sh"
 "sshd_max_startups_test.sh"
 "sshd_privdrop_fail_test.sh"
 "sshd_chroot_fail_test.sh"
 "sshd_chroot_none_test.sh"
 "sshd_fork_fail_test.sh"
 "sshd_exit_status_test.sh"
)
if [ "$USING_LOCAL_HOST" == 1 ]; then
    for test in "${local_sshd_tests[@]}"; do
        case "$test" in
            strictmodes_hostkey_negative) run_strictmodes_negative_test ;;
            no_usable_hostkey_negative) run_no_usable_hostkey_negative_test ;;
            upn_unenforceable_negative) run_upn_unenforceable_negative_test ;;
            listen_address_negative) run_listen_address_negative_test ;;
            *) run_test "$test" ;;
        esac
    done
else
    printf "Skipping tests that need to setup local SSHD\n"
    skip_local_only "${local_sshd_tests[@]}"
fi

# these tests run with X509 sshd-config loaded. The matches() guard keeps a
# --match for some other test from starting a daemon this one alone needs.
if matches "sshd_x509_test.sh"; then
    if [ "$USING_LOCAL_HOST" == 1 ]; then
        start_wolfsshd "sshd_config_test_x509"
    fi
    run_test "sshd_x509_test.sh"
    if [ "$USING_LOCAL_HOST" == 1 ]; then
        printf "Shutting down test wolfSSHd\n"
        stop_wolfsshd
    fi
fi

# negative test: a certificate UPN realm outside AuthorizedUPNDomains must
# be rejected. Needs the dedicated bad-domain config, so only runs when we
# control the local daemon.
if [ "$USING_LOCAL_HOST" != 1 ]; then
    skip_local_only "sshd_x509_upn_fail.sh"
elif matches "sshd_x509_upn_fail.sh"; then
    start_wolfsshd "sshd_config_test_x509_upn_bad"
    run_test "sshd_x509_upn_fail.sh"
    printf "Shutting down test wolfSSHd\n"
    stop_wolfsshd
fi

# ML-DSA composite host key test. Runs when we control the local daemon.
# The client side uses an ECC key since we only test the host key here.
# sshd_config_test_mldsa has no other host key, so an ML-DSA-less build
# cannot start the daemon; check out here, not in the test script. The check
# is the composite, not the umbrella: the ECDSA half can be missing on its own.
if [ "$USING_LOCAL_HOST" != 1 ]; then
    skip_local_only "sshd_mldsa_composite_test.sh"
elif matches "sshd_mldsa_composite_test.sh"; then
    if wolfssh_has MLDSA87_ES384; then
        start_wolfsshd "sshd_config_test_mldsa"
        run_test "sshd_mldsa_composite_test.sh"
        printf "Shutting down test wolfSSHd\n"
        stop_wolfsshd
    else
        printf "sshd_mldsa_composite_test.sh ... SKIPPED\n"
        TOTAL=$((TOTAL+1))
        SKIPPED=$((SKIPPED+1))
    fi
fi

# Several HostKey lines; the test expects both an RSA and a P-256 key served.
if [ "$USING_LOCAL_HOST" != 1 ]; then
    skip_local_only "sshd_multi_hostkey_test.sh"
elif matches "sshd_multi_hostkey_test.sh"; then
    if wolfssh_has RSA && wolfssh_has ECDSA_NISTP256; then
        start_wolfsshd "sshd_config_test_multi_hostkey"
        run_test "sshd_multi_hostkey_test.sh"
        printf "Shutting down test wolfSSHd\n"
        stop_wolfsshd
    else
        printf "sshd_multi_hostkey_test.sh ... SKIPPED\n"
        TOTAL=$((TOTAL+1))
        SKIPPED=$((SKIPPED+1))
    fi
fi

# ListenAddress 127.0.0.1; the test expects no answer on another address.
if [ "$USING_LOCAL_HOST" != 1 ]; then
    skip_local_only "sshd_listen_address_test.sh"
elif matches "sshd_listen_address_test.sh"; then
    start_wolfsshd "sshd_config_test_listen"
    run_test "sshd_listen_address_test.sh"
    printf "Shutting down test wolfSSHd\n"
    stop_wolfsshd
fi

# ListenAddress ::; the test expects ::1 to answer and IPv4 not to.
if [ "$USING_LOCAL_HOST" != 1 ]; then
    skip_local_only "sshd_listen_address6_test.sh"
elif matches "sshd_listen_address6_test.sh"; then
    if grep -q '^00000000000000000000000000000001 ' /proc/net/if_inet6 \
            2>/dev/null; then
        start_wolfsshd "sshd_config_test_listen6"
        run_test "sshd_listen_address6_test.sh"
        printf "Shutting down test wolfSSHd\n"
        stop_wolfsshd
    else
        printf "sshd_listen_address6_test.sh ... SKIPPED\n"
        TOTAL=$((TOTAL+1))
        SKIPPED=$((SKIPPED+1))
    fi
fi

# OpenSSH certificate user-auth test (self-contained: starts its own
# wolfSSHd; skips when not built with --enable-ossh-certs). Runs the suite
# against the wolfSSH example client and, for interop, the system OpenSSH
# client when present.
if [ "$USING_LOCAL_HOST" == 1 ]; then
    run_test "sshd_ossh_cert_test.sh"
else
    skip_local_only "sshd_ossh_cert_test.sh"
fi
RUN_COMPLETE=1
}

if [ "$RUN_COMPLETE" != 1 ]; then
    printf "ERROR: test run aborted before all tests ran\n"
    exit 1
fi

# A --match that reached no call site ran nothing and skipped nothing, which
# would otherwise add up and report a clean "0 run". Every name is counted
# somewhere -- the local-only ones as skipped against an external host -- so
# this catches a call site that stopped counting; say so rather than exit 0 on
# an empty run.
if [ -n "$MATCH" ] && [ "$TOTAL" -eq 0 ]; then
    printf "ERROR: --match %s selected no test that could run here\n" "$MATCH"
    exit 1
fi

# TOTAL counts every test that was reached, skips included, so it is a "ran"
# count and not a pass count. Print the three separately, and assert they add
# up: a skip site that bumps one counter and not the other then fails the run
# instead of quietly printing a wrong number.
printf "All tests ran, %d run, %d passed, %d skipped\n" \
    "$TOTAL" "$PASSED" "$SKIPPED"

if [ "$((PASSED + SKIPPED))" -ne "$TOTAL" ]; then
    printf "ERROR: counter mismatch (ran %d, passed %d, skipped %d)\n" \
        "$TOTAL" "$PASSED" "$SKIPPED"
    exit 1
fi

# Without --match every known test is reached once, run or skipped, so a
# name no call site reaches -- one dropped from local_sshd_tests, say --
# shows up here as a short count.
KNOWN=$(( ${#test_cases[@]} + ${#extra_test_cases[@]} ))
if [ -z "$MATCH" ] && [ "$TOTAL" -ne "$KNOWN" ]; then
    printf "ERROR: %d tests known but %d reached\n" "$KNOWN" "$TOTAL"
    exit 1
fi

exit 0
