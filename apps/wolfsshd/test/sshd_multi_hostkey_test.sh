#!/bin/sh

# The daemon runs sshd_config_test_multi_hostkey: a missing file, an
# OpenSSH-format RSA key it can't use, an RSA PEM key, an ECDSA P-256 key, then
# a second P-256 key. The first two are skipped, both usable types are served,
# and the first P-256 key wins. Ed25519 is not listed.

if [ -z "$1" ] || [ -z "$2" ]; then
    echo "expecting host and port as arguments"
    echo "./sshd_multi_hostkey_test.sh 127.0.0.1 22222"
    exit 1
fi

command -v ssh-keyscan >/dev/null 2>&1 || {
    echo "ssh-keyscan not found, skipping"
    exit 77
}

scan() {
    ssh-keyscan -T 5 -t "$1" -p "$2" "$3" 2>/dev/null | awk '!/^#/ {print $2}'
}

RESULT=0
for pair in rsa:ssh-rsa ecdsa:ecdsa-sha2-nistp256 ed25519:; do
    type=${pair%%:*}
    want=${pair#*:}
    got=`scan "$type" "$2" "$1"`
    echo "ssh-keyscan -t $type: '${got}', expected '${want}'"
    if [ "$got" != "$want" ]; then
        RESULT=1
    fi
done

second=`awk '{print $2}' ../../../keys/gretel-key-ecc.pub`
got=`ssh-keyscan -T 5 -t ecdsa -p "$2" "$1" 2>/dev/null | awk '!/^#/ {print $3}'`
if [ -z "$got" ] || [ "$got" = "$second" ]; then
    echo "ECDSA host key is not the first P-256 HostKey"
    RESULT=1
fi

exit $RESULT
