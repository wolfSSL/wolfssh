#!/bin/bash

# The daemon runs sshd_config_test_listen6, bound to the IPv6 wildcard only.

if [ -z "$1" ] || [ -z "$2" ]; then
    echo "expecting host and port as arguments"
    echo "./sshd_listen_address6_test.sh 127.0.0.1 22222"
    exit 1
fi

banner() {
    timeout 5 bash -c "exec 3<>/dev/tcp/$1/$2 && head -c 7 <&3" 2>/dev/null
}

got=`banner ::1 "$2"`
if [ "$got" != "SSH-2.0" ]; then
    echo "no SSH server on [::1]:$2"
    exit 1
fi

got=`banner 127.0.0.1 "$2"`
if [ -n "$got" ]; then
    echo "127.0.0.1:$2 answered; the IPv6 listener took IPv4"
    exit 1
fi

exit 0
