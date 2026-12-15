#!/bin/sh

# sshd local test: the session variables OpenSSH sets reach the command and the
# shell

TESTDIR=`pwd`
cd ../../..

TEST_CLIENT="./examples/client/client"
USER=`whoami`
PRIVATE_KEY="./keys/hansel-key-ecc.der"
PUBLIC_KEY="./keys/hansel-key-ecc.pub"

if [ -z "$1" ] || [ -z "$2" ]; then
    echo "expecting host and port as arguments"
    echo "./sshd_session_env_test.sh 127.0.0.1 22222"
    exit 1
fi

fail() {
    echo "$1"
    cd "$TESTDIR"
    exit 1
}

# A command without a terminal: both variables carry the same client address
# and port and the server port, and SSH_TTY is unset. The client address is
# whatever the server sees, so it is not compared with $1.
OUT=`$TEST_CLIENT -Y -q -c 'echo "env:$SSH_CLIENT|$SSH_CONNECTION|${SSH_TTY:-none}"' \
    -u $USER -i $PRIVATE_KEY -j $PUBLIC_KEY -h "$1" -p "$2" | tr -d '\r'`
printf '%s\n' "$OUT"
printf '%s\n' "$OUT" | awk -F'|' -v port="$2" '
    /^env:/ {
        sub(/^env:/, "")
        n = split($1, c, " ")
        m = split($2, s, " ")
        ok = (n == 3 && m == 4 && c[1] == s[1] && c[2] == s[2] &&
            c[2] ~ /^[0-9]+$/ && c[3] == port && s[4] == port && $3 == "none")
    }
    END { exit !ok }' ||
    fail "SSH_CLIENT, SSH_CONNECTION or SSH_TTY is wrong for a command"

# A shell on a terminal: SSH_TTY names that terminal.
OUT=`printf 'echo "tty:$SSH_TTY:"; exit\n' | timeout 30 $TEST_CLIENT -Y -q -t \
    -u $USER -i $PRIVATE_KEY -j $PUBLIC_KEY -h "$1" -p "$2" | tr -d '\r'`
printf '%s\n' "$OUT"
# Unanchored: the shell may write terminal escapes before the line.
printf '%s\n' "$OUT" | grep -a -q -E "tty:/dev/[^:]+:" ||
    fail "SSH_TTY is wrong for a shell on a terminal"

cd "$TESTDIR"
exit 0
