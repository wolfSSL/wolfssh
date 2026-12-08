#!/bin/bash
# bash, unlike most of this directory: the option array below needs it.

# wolfSSHd must let the client hang up first when a command ends. A server
# that closes ahead of it makes the OpenSSH client print "Connection to <host>
# closed by remote host." on stderr after every command.
#
# Needs the OpenSSH client, which is the one that reports it.

if [ -z "$1" ] || [ -z "$2" ]; then
    echo "expecting host and port as arguments"
    echo "./sshd_client_hangup_test.sh 127.0.0.1 22222"
    exit 1
fi

HOST="$1"
PORT="$2"
USER_NAME="${3:-`whoami`}"

command -v ssh >/dev/null 2>&1 || {
    echo "ssh not found, skipping"
    exit 77
}

command -v timeout >/dev/null 2>&1 || {
    echo "timeout not found, skipping"
    exit 77
}

# ssh refuses a group/world readable identity file.
KEYDIR=`mktemp -d 2>/dev/null` || KEYDIR=`mktemp -d -t sshdhup`
if [ -z "$KEYDIR" ] || [ ! -d "$KEYDIR" ]; then
    echo "could not create temp dir"
    exit 1
fi
CM="$KEYDIR/cm"

cleanup() {
    ssh -o ControlPath="$CM" -O exit "$USER_NAME@$HOST" > /dev/null 2>&1
    rm -rf "$KEYDIR"
}
trap cleanup EXIT

cp ../../../keys/hansel-key-ecc.pem "$KEYDIR/id_ecdsa" || exit 1
chmod 600 "$KEYDIR/id_ecdsa"

SSH_OPTS=(-i "$KEYDIR/id_ecdsa" -p "$PORT"
    -o IdentitiesOnly=yes
    -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
    -o PreferredAuthentications=publickey -o PasswordAuthentication=no
    -o BatchMode=yes -o ConnectTimeout=5)
NOMUX=(-o ControlPath=none)

if ! timeout 20 ssh "${SSH_OPTS[@]}" "${NOMUX[@]}" "$USER_NAME@$HOST" true \
    >/dev/null 2>&1
then
    echo "no session with these options, skipping"
    exit 77
fi

# The race is close to certain on loopback, and a few runs settle it.
for i in 1 2 3 4 5; do
    OUT=`timeout 20 ssh "${SSH_OPTS[@]}" "${NOMUX[@]}" "$USER_NAME@$HOST" \
        'echo done; exit 3' 2>> "$KEYDIR/ssh.err"`
    RESULT=$?
    if [ "$RESULT" != 3 ] || [ "$OUT" != "done" ]; then
        echo "run $i: expected 'done' and exit status 3, got '$OUT' and $RESULT"
        cat "$KEYDIR/ssh.err"
        exit 1
    fi
done

# Input the command never read is still queued when it ends, and must not
# use up the wait.
for i in 1 2 3; do
    OUT=`head -c 65536 /dev/zero | timeout 20 ssh "${SSH_OPTS[@]}" \
        "${NOMUX[@]}" "$USER_NAME@$HOST" 'echo done; exit 3' \
        2>> "$KEYDIR/ssh.err"`
    RESULT=$?
    if [ "$RESULT" != 3 ] || [ "$OUT" != "done" ]; then
        echo "queued input, run $i: got '$OUT' and exit status $RESULT"
        cat "$KEYDIR/ssh.err"
        exit 1
    fi
done

if grep -q "closed by remote host" "$KEYDIR/ssh.err"; then
    echo "wolfSSHd closed the connection ahead of the client:"
    cat "$KEYDIR/ssh.err"
    exit 1
fi

# A client that answers the close and stays connected is not waited on for
# long: the daemon closes its side and a shared connection ends with it.
timeout 20 ssh "${SSH_OPTS[@]}" -o ControlMaster=yes -o ControlPath="$CM" \
    -o ControlPersist=60 "$USER_NAME@$HOST" true > /dev/null 2>&1
RESULT=$?
if [ "$RESULT" != 0 ]; then
    echo "command over a connection the client keeps open exited $RESULT"
    exit 1
fi
for i in 1 2 3 4 5 6 7 8 9 10; do
    ssh -o ControlPath="$CM" -O check "$USER_NAME@$HOST" > /dev/null 2>&1 ||
        break
    sleep 1
done
if ssh -o ControlPath="$CM" -O check "$USER_NAME@$HOST" > /dev/null 2>&1; then
    echo "wolfSSHd never closed a connection the client kept open"
    exit 1
fi

exit 0
