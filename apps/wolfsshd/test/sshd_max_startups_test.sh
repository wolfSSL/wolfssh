#!/bin/bash

# MaxStartups caps the connections that have yet to authenticate. Holds the cap
# with raw connections that never log in, then checks that the next one is
# dropped, that a slot comes back when its connection ends, and that sessions
# that have logged in are not counted.

if [ -z "$1" ] || [ -z "$2" ]; then
    echo "expecting host and port as arguments"
    echo "./sshd_max_startups_test.sh 127.0.0.1 22222"
    exit 1
fi

TESTDIR=`pwd`
USER=`whoami`
TEST_HOST="$1"
TEST_PORT="$2"
ROOT="$TESTDIR/../../.."
TEST_CLIENT="$ROOT/examples/client/client"
CAP=3
TOKEN="wolfsshd_startups_ok_$$"
CLIENTS=""

source ./start_sshd.sh

cleanup() {
    [ -n "$CLIENTS" ] && kill $CLIENTS 2>/dev/null
    stop_wolfsshd
    rm -f sshd_config_test_startups startups_client_*.log
    return 0
}
trap cleanup EXIT

if [ ! -f authorized_keys_test ]; then
    ./create_authorized_test_file.sh || exit 1
fi
touch log.txt 2>/dev/null

cat <<EOC > sshd_config_test_startups
Port $TEST_PORT
Protocol 2
LoginGraceTime 600
MaxStartups $CAP
PermitRootLogin yes
PasswordAuthentication yes
PermitEmptyPasswords no
UsePrivilegeSeparation no
UseDNS no
HostKey $ROOT/keys/server-key.pem
AuthorizedKeysFile $TESTDIR/authorized_keys_test
EOC

start_wolfsshd "sshd_config_test_startups"
if [ -z "$PID" ]; then
    echo "FAIL: daemon did not start"
    exit 1
fi

# Opens a connection on descriptor $1 and waits for the server's banner. A
# dropped connection reaches end of file, or a reset, without one.
open_raw() {
    local line=""
    eval "exec $1<>/dev/tcp/$TEST_HOST/$TEST_PORT" 2>/dev/null || return 1
    IFS= read -r -t 10 -u "$1" line 2>/dev/null
    case "$line" in
        SSH-2.0-*) return 0 ;;
    esac
    eval "exec $1>&-"
    return 1
}

close_raw() {
    eval "exec $1>&-"
}

# The server needs a moment to notice that a connection has ended.
open_raw_retry() {
    local i
    for i in $(seq 1 50); do
        open_raw "$1" && return 0
        sleep 0.1
    done
    return 1
}

fill() {
    local fd
    for fd in 11 12 13; do
        if ! open_raw_retry $fd; then
            echo "FAIL: $1: connection under the cap was dropped"
            exit 1
        fi
    done
    if open_raw 14; then
        echo "FAIL: $1: connection over the cap of $CAP was served"
        exit 1
    fi
}

fill "first fill"

# A client that hangs up gives its slot back, and only its own.
close_raw 12
if ! open_raw_retry 12; then
    echo "FAIL: slot not freed when the client hung up"
    exit 1
fi
if open_raw 14; then
    echo "FAIL: one hang up freed more than one slot"
    exit 1
fi

# So does a worker that dies without cleaning up.
sudo pkill -9 -x -P "$PID" wolfsshd
close_raw 11; close_raw 12; close_raw 13
fill "after killed workers"
close_raw 11; close_raw 12; close_raw 13

# More sessions than the cap, one at a time so that only one is ever logging in.
for i in $(seq 1 $((CAP + 1))); do
    LOG="$TESTDIR/startups_client_$i.log"
    # The closed raw connections may still be counted for the first of these.
    for try in $(seq 1 20); do
        # Absolute paths: the client changes directory to the wolfSSH root.
        "$TEST_CLIENT" -Y -q -c "echo $TOKEN; sleep 30" -u "$USER" \
            -i "$ROOT/keys/hansel-key-ecc.der" \
            -j "$ROOT/keys/hansel-key-ecc.pub" \
            -h "$TEST_HOST" -p "$TEST_PORT" > "$LOG" 2>&1 &
        CLIENT=$!
        CLIENTS="$CLIENTS $CLIENT"
        for w in $(seq 1 100); do
            grep -q "$TOKEN" "$LOG" && break 2
            kill -0 $CLIENT 2>/dev/null || break
            sleep 0.1
        done
        [ "$i" -eq 1 ] || break
        sleep 0.1
    done
    if ! grep -q "$TOKEN" "$LOG"; then
        echo "FAIL: session $i did not run with a cap of $CAP"
        tail -n 3 "$LOG"
        exit 1
    fi
done

# With those sessions still open, the whole cap is available.
for c in $CLIENTS; do
    kill -0 $c 2>/dev/null && ALIVE=$((ALIVE + 1))
done
if [ "${ALIVE:-0}" -le "$CAP" ]; then
    echo "FAIL: only ${ALIVE:-0} sessions still open"
    exit 1
fi
fill "with sessions open"

echo "PASS: MaxStartups limits only connections that have yet to log in"
exit 0
