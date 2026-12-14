#!/bin/bash

# The daemon runs sshd_config_test_listen, bound to 127.0.0.1 only.

if [ -z "$1" ] || [ -z "$2" ]; then
    echo "expecting host and port as arguments"
    echo "./sshd_listen_address_test.sh 127.0.0.1 22222"
    exit 1
fi

banner() {
    timeout 5 bash -c "exec 3<>/dev/tcp/$1/$2 && head -c 7 <&3" 2>/dev/null
}

got=`banner 127.0.0.1 "$2"`
if [ "$got" != "SSH-2.0" ]; then
    echo "no SSH server on 127.0.0.1:$2"
    exit 1
fi

# Any 127.0.0.0/8 address reaches the loopback on Linux, so 127.0.0.2 answers
# only when the daemon is bound to every address.
if [ "`uname -s`" = "Linux" ]; then
    got=`banner 127.0.0.2 "$2"`
    if [ -n "$got" ]; then
        echo "127.0.0.2:$2 answered; ListenAddress was not applied"
        exit 1
    fi
fi

exit 0
