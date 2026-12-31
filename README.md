WOLFSSH
=======

wolfSSL's Embeddable SSH Server
[wolfSSH Manual](https://www.wolfssl.com/docs/wolfssh-manual/)

dependencies
------------

[wolfSSH](https://www.wolfssl.com/wolfssh/) is dependent on
[wolfCrypt](https://www.wolfssl.com/download/), found as a part of
wolfSSL. The following is the simplest configuration of wolfSSL to
enable wolfSSH.

    $ cd wolfssl
    $ ./configure [OPTIONS] --enable-ssh
    $ make check
    $ sudo make install

On some systems the optional ldconfig command is needed after installing.

To use the key generation function in wolfSSH, wolfSSL will need to be
configured with keygen: `--enable-keygen`.

When using X.509 certificates for user authentication, wolfSSL must be
built with TLS enabled. wolfSSH uses wolfSSL's certificate manager system
for X.509, including OCSP lookups. To allow OCSP, add `--enable-ocsp` to the
wolfSSL configure.

If the bulk of wolfSSL code isn't desired, wolfSSL can be configured with
the crypto only option: `--enable-cryptonly`.

Additional build options for wolfSSL are located in
[chapter two](https://www.wolfssl.com/docs/wolfssl-manual/ch2/).
of the wolfSSH manual.


building
--------

From the wolfSSH source directory run:

    $ ./autogen.sh (if cloned from GitHub)
    $ ./configure --with-wolfssl=[/usr/local]
    $ make
    $ make check

The `autogen.sh` script only has to be run the first time after cloning
the repository. If you have already run it or are using code from a
source archive, you should skip it.

For building under Windows with Visual Studio, see the file
"ide/winvs/README.md".

NOTE: On resource constrained devices the `DEFAULT_WINDOW_SZ` may need
to be set to a lower size. It can also be increased in desktop use cases
to help with large file transfers. By default channels are set to receive
up to 128kB of data before sending a channel window adjust message. An
example of setting a window size for new channels would be as follows
`./configure CPPFLAGS="-DDEFAULT_WINDOW_SZ=16384"`

`DEFAULT_MAX_PACKET_SZ` (32kB) is the largest channel data packet a new
channel accepts, unless `wolfSSH_CTX_SetWindowPacketSize()` sets another.
It is enforced, not only advertised: a received packet larger than it
fails with `WS_RECV_OVERFLOW_E`, and one send call takes no more than it.
A short send returns the count it took; send the rest with another call.

For 32bit Linux platforms you can add support for files > 2GB by compiling
with `CFLAGS=-D_FILE_OFFSET_BITS=64`.

examples
--------

The directory `examples` contains an echoserver that any client should
be able to connect to. From the terminal run:

    $ ./examples/echoserver/echoserver -f

The option `-f` enables echo-only mode. From another terminal run:

    $ ssh jill@localhost -p 22222

When prompted for a password, enter "upthehill". The server will send a
canned banner to the client:

    wolfSSH Example Echo Server

Characters typed into the client will be echoed to the screen by the
server. If the characters are echoed twice, the client has local echo
enabled. The echoserver isn't being a proper terminal so the CR/LF
translation will not work as expected.

The following control characters will trigger special actions in the
echoserver:

- CTRL-C: Terminate the connection.
- CTRL-E: Print out some session statistics.
- CTRL-F: Trigger a new key exchange.


testing notes
-------------

After cloning the repository, be sure to make the testing private keys
read-only for the user, otherwise `ssh` will tell you to do it.

    $ chmod 0600 ./keys/gretel-key-rsa.pem ./keys/hansel-key-rsa.pem \
                 ./keys/gretel-key-ecc.pem ./keys/hansel-key-ecc.pem

Authentication against the example echoserver can be done with a
password or public key. To use a password the command line:

    $ ssh -p 22222 USER@localhost

Where the *USER* and password pairs are:

    jill:upthehill
    jack:fetchapail

To use public key authentication use the command line:

    $ ssh -i ./keys/USER-key-TYPE.pem -p 22222 USER@localhost

Where the *USER* can be `gretel` or `hansel`, and *TYPE* is `rsa` or
`ecc`.

Keep in mind, the echoserver has several fake accounts in its
`wsUserAuth()` callback function. (jack, jill, hansel, and gretel) When
the shell support is enabled, those fake accounts will not work. They
don't exist in the system's _passwd_ file. The users will authenticate,
but the server will err out because they don't exist in the system. You
can add your own username to the password or public key list in the
echoserver. That account will be logged into a shell started by the
echoserver with the privileges of the user running echoserver.


EXAMPLE TOOLS
=============

wolfSSH comes packaged with a few example tools for testing purposes
and to demonstrate interoperability with other SSH implementations.


echoserver
----------

The echoserver is the workhorse of wolfSSH. It originally only allowed one
to authenticate one of the canned account and would repeat the characters
typed into it. When enabling [shell support](#shell-support), it can
spawn a user shell. It will need an actual user name on the machine and an
updated user authentication callback function to validate the credentials.
The echoserver can also handle SCP and SFTP connections.

The echoserver tool accepts the following command line options:

    -1             exit after a single (one) connection
    -e             expect ECC public key from client
    -E             use ECC private key
    -f             echo input
    -p <num>       port to accept on, default 22222
    -N             use non-blocking sockets
    -d <string>    set the home directory for SFTP connections
    -j <file>      load in a public key to accept from peer


client
------

The client establishes a connection to an SSH server. In its simplest mode,
it sends the string "Hello, wolfSSH!" to the server, prints the response,
and then exits. With the pseudo terminal option, the client will be a real
client.

The client tool accepts the following command line options:

    -h <host>      host to connect to, default 127.0.0.1
    -p <num>       port to connect on, default 22222
    -u <username>  username to authenticate as (REQUIRED)
    -P <password>  password for username, prompted if omitted
    -e             use sample ecc key for user
    -i <filename>  filename for the user's private key
    -j <filename>  filename for the user's public key
    -x             exit after successful connection without doing
                   read/write
    -N             use non-blocking sockets
    -t             use pseudo terminal
    -c <command>   executes remote command and pipe stdin/stdout
    -a             Attempt to use SSH-AGENT
    -Y             accept any host key, insecure

The client, scpclient and sftpclient refuse a server whose host key is not
on a `host type key` line of `~/.ssh/known_hosts`, and print the line to
add. As with OpenSSH, a server on a port other than 22 is named
`[host]:port`, with the bare host as a fallback when no `[host]:port` line
has a key of that type; a line may list several names separated by commas,
and hashed `|1|` names match. `-Y` skips that check, with a warning. A server's X.509 host
certificate must chain to the CA given with `-A` and name the host in a
subjectAltName, or its common name when it has none; `-X` accepts one
that names another host.


portfwd
-------

The portfwd tool establishes a connection to an SSH server and sets up a
listener for local port forwarding or requests a listener for remote port
forwarding. After a connection, the tool terminates.

The portfwd tool accepts the following command line options:

    -h <host>      host to connect to, default 127.0.0.1
    -p <num>       port to connect on, default 22222
    -u <username>  username to authenticate as (REQUIRED)
    -P <password>  password for username, prompted if omitted
    -F <host>      host to forward from, default 0.0.0.0
    -f <num>       host port to forward from (REQUIRED)
    -T <host>      host to forward to, default to host
    -t <num>       port to forward to (REQUIRED)
    -Y             accept any host key, insecure; otherwise it must be in
                   ~/.ssh/known_hosts


scpclient
---------

The scpclient, wolfscp, establishes a connection to an SSH server and copies
the specified files from or to the local machine.

The scpclient tool accepts the following command line options:

    -H <host>      host to connect to, default 127.0.0.1
    -p <num>       port to connect on, default 22222
    -u <username>  username to authenticate as (REQUIRED)
    -P <password>  password for username, prompted if omitted
    -L <from>:<to> copy from local to server
    -S <from>:<to> copy from server to local
    -Y             accept any host key, insecure


sftpclient
----------

The sftpclient, wolfsftp, establishes a connection to an SSH server and
allows directory navigation, getting and putting files, making and removing
directories, etc.

The sftpclient tool accepts the following command line options:

    -h <host>      host to connect to, default 127.0.0.1
    -p <num>       port to connect on, default 22222
    -u <username>  username to authenticate as (REQUIRED)
    -P <password>  password for username, prompted if omitted
    -d <path>      set the default local path
    -N             use non blocking sockets
    -e             use ECC user authentication
    -l <filename>  local filename
    -r <filename>  remote filename
    -g             put local filename as remote filename
    -G             get remote filename as local filename
    -Y             accept any host key, insecure


SCP
===

wolfSSH includes server-side support for scp, which includes support for both
copying files 'to' the server, and copying files 'from' the server. Both
single file and recursive directory copy are supported with the default
send and receive callbacks.

To compile wolfSSH with scp support, use the `--enable-scp` build option
or define `WOLFSSH_SCP`:

    $ ./configure --enable-scp
    $ make

For full API usage and implementation details, please see the wolfSSH User
Manual.

The wolfSSH example server has been set up to accept a single scp request,
and is compiled by default when compiling the wolfSSH library. To start the
example server, run:

    $ ./examples/server/server

Standard scp commands can be used on the client side. The following are a
few examples, where `scp` represents the ssh client you are using.

To copy a single file TO the server, using the default example user "jill":

    $ scp -P 22222 <local_file> jill@127.0.0.1:<remote_path>

To copy the same single file TO the server, but with timestamp and in
verbose mode:

    $ scp -v -p -P 22222 <local_file> jill@127.0.0.1:<remote_path>

To recursively copy a directory TO the server:

    $ scp -P 22222 -r <local_dir> jill@127.0.0.1:<remote_dir>

To copy a single file FROM the server to the local client:

    $ scp -P 22222 jill@127.0.0.1:<remote_file> <local_path>

To recursively copy a directory FROM the server to the local client:

    $ scp -P 22222 -r jill@127.0.0.1:<remote_dir> <local_path>


PORT FORWARDING
===============

wolfSSH provides support for port forwarding. This allows the user
to set up an encrypted tunnel to another server, where the SSH client listens
on a socket and forwards connections on that socket to another socket on
the server.

To compile wolfSSH with port forwarding support, use the `--enable-fwd` build
option or define `WOLFSSH_FWD`:

    $ ./configure --enable-fwd
    $ make

For full API usage and implementation details, please see the wolfSSH User
Manual.

The portfwd example tool will create a "direct-tcpip" style channel. These
directions assume you have OpenSSH's server running in the background with
port forwarding enabled. This example forwards the port for the wolfSSL
client to the server as the application. It assumes that all programs are run
on the same machine in different terminals.

    src/wolfssl$ ./examples/server/server
    src/wolfssh$ ./examples/portfwd/portfwd -p 22 -u <username> \
                 -f 12345 -t 11111
    src/wolfssl$ ./examples/client/client -p 12345

By default, the wolfSSL server listens on port 11111. The client is set to
try to connect to port 12345. The portfwd logs in as user "username", opens
a listener on port 12345 and connects to the server on port 11111. Packets
are routed back and forth between the client and server. "Hello, wolfSSL!"

The source for portfwd provides an example on how to set up and use the
port forwarding support in wolfSSH.

The echoserver will handle local and remote port forwarding when started
with `-F`; without it every forwarding request is refused. Local forwards
may connect only to loopback destinations unless `-L` names the allowed
`host` or `host:port` entries, comma separated. Started as root with
`-F`, the echoserver runs as `nobody` once it is listening; `-u` names
another user. Shells run as that user too, so a login whose home
directory has mode 0700 gets no shell. To connect with the ssh tool, use
one of the following command lines. You can run either of the ssh command
lines from anywhere:

    src/wolfssl$ ./examples/server/server
    src/wolfssh$ ./examples/echoserver/echoserver -F
    anywhere 1$ ssh -p 22222 -L 12345:localhost:11111 jill@localhost
    anywhere 2$ ssh -p 22222 -R 12345:localhost:11111 jill@localhost
    src/wolfssl$ ./examples/client/client -p 12345

This will allow port forwarding between the wolfSSL client and server like in
the previous example.

A remote forward for `localhost` or `127.0.0.1` listens on the loopback
address only, so with `-R` the wolfSSL client runs on the echoserver's
machine. The echoserver refuses a remote forward of a port below 1024.


SFTP
====

wolfSSH provides server and client side support for SFTP version 3. This
allows the user to set up an encrypted connection for managing file systems.

To compile wolfSSH with SFTP support, use the `--enable-sftp` build option or
define `WOLFSSH_SFTP`:

    $ ./configure --enable-sftp
    $ make

For full API usage and implementation details, please see the wolfSSH User
Manual.

The SFTP client created is located in the directory examples/sftpclient/ and
the example echoserver acts as a SFTP server.

    src/wolfssh$ ./examples/sftpclient/wolfsftp

A full list of supported commands can be seen with typing "help" after a
connection.


    wolfSSH sftp> help

    Commands :
        cd  <string>                      change directory
        chmod <mode> <path>               change mode
        get <remote file> <local file>    pulls file(s) from server
        ls                                list current directory
        mkdir <dir name>                  creates new directory on server
        put <local file> <remote file>    push file(s) to server
        pwd                               list current path
        quit                              exit
        rename <old> <new>                renames remote file
        reget <remote file> <local file>  resume pulling file
        reput <remote file> <local file>  resume pushing file
        <crtl + c>                        interrupt get/put cmd

An example of connecting to another system would be

    src/wolfssh$ ./examples/sftpclient/wolfsftp -p 22 -u user -h 192.168.1.111


SHELL SUPPORT
=============

wolfSSH's example echoserver can now fork a shell for the user trying to log
in. This currently has only been tested on Linux and macOS. The file
echoserver.c must be modified to have the user's credentials in the user
authentication callback, or the user authentication callback needs to be
changed to verify the provided password.

To compile wolfSSH with shell support, use the `--enable-shell` build option
or define `WOLFSSH_SHELL`:

    $ ./configure --enable-shell
    $ make

To try out this functionality, you can use the example echoserver and client.
In a terminal do the following to launch the server:

    $ ./examples/echoserver/echoserver -P <user>:junk

And in another terminal do the following to launch the example client:

    $ ./examples/client/client -t -u <user> -P junk

Note that `<user>` must be the user name of the current user that is logged in.

By default, the echoserver will try to start a shell. To use the echo testing
behavior, give the echoserver the command line option `-f`.

    $ ./examples/echoserver/echoserver -f

To use the shell feature with wolfsshd add `--enable-sshd` to your configure
command and use the following command:

    $ sudo ./apps/wolfsshd/wolfsshd -D -h keys/gretel-key-ecc.pem -p 11111

If it complains about a bad `sshd_config` file, simply copy it to another file
and remove the offending line that it complains about and use the `-f` command
line parameter to point to the new file.

You can then connect to the `wolfsshd` server with ssh:

    $ ssh <user>@localhost -p 11111

Note that `<user>` must be the user name of the current user that is logged in.

CURVE25519
==========

wolfSSH now supports Curve25519 for key exchange. To enable this support simply
compile wolfSSL with support for wolfssh and Curve25519.

    $ cd wolfssl
    $ ./configure --enable-wolfssh --enable-curve25519

After building and installing wolfSSL, you can simply configure with no options.

    $ cd wolfssh
    $ ./configure

The wolfSSH client and server will automatically negotiate using Curve25519.

    $ ./examples/echoserver/echoserver -f

    $ ./examples/client/client -u jill -P upthehill

POST-QUANTUM
============

wolfSSH supports both post-quantum key exchange via ML-KEM (formerly known as
Kyber) and post-quantum signature verification via ML-DSA (formerly known as
Dilithium).

* **ML-KEM**: Uses the ML-KEM-768 parameter set hybridized with ECDHE over the
  P-256 ECC curve.
* **ML-DSA**: Supports ML-DSA-44, ML-DSA-65, and ML-DSA-87 parameter sets for
  both server host keys and client public key authentication. When built with
  certificate support, ML-DSA X.509 certificates (`x509v3-ssh-mldsa-44`,
  `x509v3-ssh-mldsa-65`, and `x509v3-ssh-mldsa-87`) are also supported.

In order to use these algorithms you must build and install wolfSSL with
support for them. Here is an example of an effective configuration:

    $ ./configure --enable-wolfssh --enable-mlkem --enable-mldsa

After that, configure and build wolfSSH as usual:

    $ ./configure
    $ make all

A private-only ML-DSA key, used as a host key or read as a client key with
`wolfSSH_ReadKey_buffer()`/`wolfSSH_ReadKey_file()`, loads when wolfSSL
provides `wc_MlDsaKey_MakePublicKey()`; wolfSSH derives the public key. This
is on when `./configure` detects the function, or in any build when wolfSSL
defines `WC_MLDSA_HAVE_MAKE_PUBLIC_KEY` alongside it. A build without
`./configure` against a wolfSSL that has the function but not that macro
must define `WOLFSSH_HAVE_MLDSA_DERIVE_PUB`. Without it, such keys are
rejected with `WS_CRYPTO_FAILED`.
An ML-DSA private key of a level disabled in wolfSSH
(`WOLFSSH_NO_MLDSA44/65/87`) is rejected at load with `WS_UNIMPLEMENTED_E`.

The wolfSSH client and server will automatically negotiate using ML-KEM-768
hybridized with ECDHE over the P-256 ECC curve and ML-DSA for host keys/client
public key authentication.

    $ ./examples/echoserver/echoserver -f

    $ ./examples/client/client -u jill -P upthehill

On the client side, you will see the following output:

Server said: Hello, wolfSSH!

If you want to see interoperability with OpenQuantumSafe's fork of OpenSSH, you
can build and execute the fork while the echoserver is running. Download the
release from here:

    https://github.com/open-quantum-safe/openssh/archive/refs/tags/OQS-OpenSSH-snapshot-2021-08.tar.gz

The following is sufficient for build and execution:

    $ tar xmvf openssh-OQS-OpenSSH-snapshot-2021-08.tar.gz
    $ cd openssh-OQS-OpenSSH-snapshot-2021-08/
    $ ./configure --with-liboqs-dir=/usr/local
    $ make all
    $ ./ssh -o"KexAlgorithms=mlkem768nistp256-sha256" \
      -o"PubkeyAcceptedAlgorithms +ssh-rsa" \
      -o"HostkeyAlgorithms +ssh-rsa" \
      jill@localhost -p 22222

NOTE: when prompted, enter the password which is "upthehill".

You can type a line of text and when you press enter, the line will be echoed
back. Use CTRL-C to terminate the connection.

Streamlined NTRU Prime
----------------------

wolfSSH also supports the `sntrup761x25519-sha512` key exchange (RFC 9941),
Streamlined NTRU Prime sntrup761 hybridized with X25519, under that name and
its OpenSSH alias `sntrup761x25519-sha512@openssh.com`. wolfSSL does not
provide sntrup761, so wolfSSH carries its own copy of the public domain
SUPERCOP code. It is off by default; turn it on with:

    $ ./configure --enable-sntrup761

or, when not building with configure, by defining `WOLFSSH_SNTRUP761`. wolfSSL
needs Curve25519 and SHA2-512, and the key exchange is not available in FIPS
builds; turning it on without them stops the build with an error. When
enabled, it is offered after the ML-KEM hybrids and before
`curve25519-sha256`. To try it against OpenSSH, run the echoserver and connect
with:

    $ ssh -o"KexAlgorithms=sntrup761x25519-sha512" jill@localhost -p 22222


CERTIFICATE SUPPORT
===================

wolfSSH can accept X.509 certificates in place of just public keys when
authenticating a user.

To compile wolfSSH with X.509 support, use the `--enable-certs` build option
or define `WOLFSSH_CERTS`:

    $ ./configure --enable-certs CPPFLAGS=-DWOLFSSH_NO_FPKI
    $ make

For this example, we are disabling the FPKI checking as the included
certificate for "fred" does not have the required FPKI extensions. If the
flag WOLFSSH_NO_FPKI is removed, you can see the certificate get rejected.

With or without FPKI, a peer certificate is held to RFC 6187 section 2.2: a
KeyUsage extension must assert digitalSignature, and an ExtendedKeyUsage
extension must name anyExtendedKeyUsage or a purpose for the role being
verified (id-kp-secureShellClient or clientAuth for a user certificate,
id-kp-secureShellServer or serverAuth for a host certificate). A certificate
without those extensions is accepted. A mismatch fails with
`WS_CERT_KEY_USAGE_E`.

To provide a CA root certificate to validate a user's certificate, give the
echoserver the command line option `-a`.

    $ ./examples/echoserver/echoserver -a ./keys/ca-cert-ecc.pem

The echoserver and client have a fake user named "fred" whose certificate
will be used for authentication.

An example echoserver / client connection using the example certificate
fred-cert.der would be:

    $ ./examples/echoserver/echoserver -a ./keys/ca-cert-ecc.pem -K fred:./keys/fred-cert.der

    $ ./examples/client/client -u fred -J ./keys/fred-cert.der -i ./keys/fred-key.der

WINDOWS CERTIFICATE STORE
=========================

On Windows, host and user keys can come from the MS Certificate Store instead
of files. Requires certificate support (`--enable-certs` or `WOLFSSH_CERTS`);
enable it with the `--enable-windows-cert-store` build option (mingw hosts
only) or by defining `WOLFSSH_WINDOWS_CERT_STORE`. The build links against
`crypt32` and `ncrypt`. For the Visual Studio build see the comment block in
`ide/winvs/user_settings.h`, including the `WOLFSSH_NO_SHA1_SOFT_DISABLE` and
`WC_SIG_MIN_HASH_TYPE` caveats an RSA store certificate needs (RFC 6187's only
RSA algorithm, `x509v3-ssh-rsa`, signs with SHA-1); ECDSA store keys need
neither.

The echoserver and the SFTP client take a `-W store:subject[:flags]` option
naming the store, the certificate's subject CN, and optionally the store
location. Accepted location names are CURRENT_USER (the default),
LOCAL_MACHINE, USERS, CURRENT_SERVICE, SERVICES, CURRENT_USER_GROUP_POLICY,
LOCAL_MACHINE_GROUP_POLICY and LOCAL_MACHINE_ENTERPRISE, each also accepted
with a `CERT_SYSTEM_STORE_` prefix or as a number. `-W` supplies both the
certificate and its private key; in the SFTP client it therefore cannot be
combined with `-i`, `-j`, or `-J` (the echoserver's options of those names are
unrelated and remain usable). `-W` also skips the wolfssh home directory
search so file arguments resolve against the current directory.

    $ ./examples/echoserver/echoserver -W "My:wolfSSH-Server:LOCAL_MACHINE" -a ./keys/ca-cert-ecc.pem

    $ ./examples/sftpclient/wolfsftp -u testuser -W "My:testuser:CURRENT_USER" -A ./keys/ca-cert-ecc.der -X

wolfSSHd gains these configuration directives, all global only (they are
rejected inside a `Match` block):

* `wolfSSH_HostKeyStore <store>`, `wolfSSH_HostKeyStoreSubject <CN>`, and
  `wolfSSH_HostKeyStoreFlags <location>` select the host key from a certificate
  store. All three must be set together, and they conflict with `HostKey`,
  `HostCertificate`, and the `-h` command line option.
* `wolfSSH_TrustedUserCAStore yes|no` loads the client-certificate trust
  anchors from a Windows store named by `wolfSSH_WinUserPvPara <store>` at
  the mandatory location `wolfSSH_WinUserDwFlags <location>`
  (`wolfSSH_WinUserStores` optionally names the provider; only
  `CERT_STORE_PROV_SYSTEM` is supported). Only certificates with
  basicConstraints CA:TRUE are loaded, and the OS-managed public trust
  stores (`Root`, `AuthRoot`, `CA`, ...) are refused: every CA in the named
  store becomes an SSH login authority, so point it at a store created for
  this purpose that holds nothing but your own CA.
* `wolfSSH_TrustedSystemCAKeys yes|no` imports the OS trust store via
  wolfSSL (`WOLFSSL_SYS_CA_CERTS`) as the client-certificate trust anchors.
  On CN-binding builds (no FPKI) this additionally requires a per-user
  `AuthorizedKeysFile` on every config node, so a subject CN match alone can
  never log in. On FPKI builds every config node must set
  `AuthorizedUPNDomains` or a per-user `AuthorizedKeysFile`; note
  `AuthorizedUPNDomains` constrains only the certificate's UPN realm, not
  which trusted CA issued it, so use it only when the OS trust store holds
  solely your organization's CA. A config node with `AuthorizedKeysFile none`
  also satisfies either check, since X.509 certificate login is refused
  outright for the accounts it covers.

Note that the pre-existing `HostKey` and `HostCertificate` directives are now
also rejected when they appear after a `Match` block (matching OpenSSH); they
were previously accepted there and silently ignored, so a config that relied
on that will now stop the daemon at startup with a parse error. Builds made
with `WOLFSSH_IGNORE_UNKNOWN_CONFIG` instead log a warning and ignore the
directive, preserving the old behavior as a migration path.

Without FPKI, a client certificate is bound to the requested account by a
case-insensitive subject CN match only, after the RFC 6187 key usage check
described under CERTIFICATE SUPPORT; keep the trusted CA set narrow. Note
also that the config parser requires whitespace between an option name and
its value; the OpenSSH `Keyword=value` form is rejected.

TPM PUBLIC KEY AUTHENTICATION
=============================

When using TPM for client side public key authentication wolfSSH has dependencies
on wolfCrypt and wolfTPM. Youll also need to have a tpm simulator
[wolfTPM](https://www.wolfssl.com/products/wolftpm/)
[wolfSSL](https://www.wolfssl.com/products/wolfssl/)
You'll need to build and configure wolfTPM, wolfSSL, and wolfSSH like so:

    $ cd <wolfSSL, wolfTPM, wolfSSH>
    $ ./autogen.sh (if cloned from GitHub)
    $ <Configuration>
    $ make
    $ make check

    <Configuration>
    wolfSSL
        $ ./configure --enable-wolftpm --enable-wolfssh
    wolfTPM
        $ ./configure --enable-swtpm
    wolfSSH
        $ ./configure --enable-tpm

For testing TPM with private rsa key you'll need to run the server from a TPM
simulator like `ibmswtpm2`. This can be done as followed:

    $ cd src
    $ ./tpm_server

Before starting the echoserver you need to run the keygen for keyblob
using the endorsment key in wolfTPM with the following commands:
Default password to `ThisIsMyKeyAuth`:

    $ ./examples/keygen/keygen keyblob.bin -rsa -t -pem -eh

Custom password:

    $ ./examples/keygen/keygen keyblob.bin -rsa -t -pem -eh -auth=<custompassword>

This will produce a key.pem TPM public key which needs to be converted the to
the ssh-rsa BASE64 username format using this command:

    $ ssh-keygen -f key.pem -i -m PKCS8 > ../wolfssh/key.ssh

The directory `examples` contains an echoserver that any client should
be able to connect to. From wolfSSH open two terminal instances and run the
server with the key.ssh file you created in the previous step:

    $ ./examples/echoserver/echoserver -s key.ssh

From another terminal run the client with the keyblob. Using primary endorsement key
If you used the default password for keygen you must specify the password:

    $ ./examples/client/client -i ../wolfTPM/keyblob.bin -u hansel -K ThisIsMyKeyAuth

If you used a custom password for keygen you must specify the password you used:

    $ ./examples/client/client -i ../wolfTPM/keyblob.bin -u hansel -K <custompassword>

with an OpenSSH user certificate
--------------------------------

The TPM key can also be offered as an OpenSSH user certificate
(`ssh-rsa-cert-v01@openssh.com`). The certificate is a file carrying the TPM
key's public half; the private key stays in the TPM, which makes the
signature. Build wolfSSH with OpenSSH certificate support as well:

    wolfSSH
        $ ./configure --enable-tpm --enable-ossh-certs

Create the key and `key.ssh` as above, then have your CA sign the public key.
`ssh-keygen` names the certificate after its input, so this writes
`tpmkey-cert.pub`:

    $ cp key.ssh tpmkey.pub
    $ ssh-keygen -s <CA private key> -I <key id> -n hansel tpmkey.pub

Run the echoserver with `key.ssh` as above, and pass the certificate to the
client with `-j`:

    $ ./examples/client/client -i ../wolfTPM/keyblob.bin -u hansel \
        -K ThisIsMyKeyAuth -j tpmkey-cert.pub

Notes:

- RSA keys only, as for the plain TPM key.
- The certificate must be issued for the key in the TPM, or the server
  rejects the signature.

TPM SERVER HOST KEY (ECDSA / RSA)
=================================

The server can also keep its own host key inside the TPM so the host private
key is never present in RAM. Build wolfSSL, wolfTPM, and wolfSSH the same way
as above (`--enable-tpm`). Both ECDSA and RSA host keys are supported.

Generate a host key blob under the endorsement hierarchy (ECC or RSA):

    $ ./examples/keygen/keygen hostkey.bin -ecc -t -eh
    $ ./examples/keygen/keygen hostkey.bin -rsa -t -eh

Start the echoserver with the TPM-resident host key using `-G`:

    $ ./examples/echoserver/echoserver -G ../wolfTPM/hostkey.bin

The server loads the key blob into the TPM, registers it with
`wolfSSH_CTX_UseTpmHostKey()`, and advertises the matching host key algorithm
(`ecdsa-sha2-nistp256` or `rsa-sha2-256`). The exchange hash is signed by the
TPM; the host private key never leaves it. Any client that accepts the host
key can connect:

    $ ssh -o HostKeyAlgorithms=ecdsa-sha2-nistp256 user@host
    $ ssh -o HostKeyAlgorithms=rsa-sha2-256 user@host

To integrate this into your own server, provision the key once into the TPM,
load its handle at boot into a `WOLFTPM2_KEY`, and register it:

    wolfSSH_CTX_UseTpmHostKey(ctx, &tpmDev, &tpmKey);

Note: RSA host keys are signed with `rsa-sha2-256`. The default echoserver key
auth produced by keygen is `ThisIsMyKeyAuth` (override with the `-G` example's
`ECHOSERVER_TPM_KEY_AUTH`).

TPM SERVER HOST KEY WITH X.509 CERTIFICATE (ECDSA / RSA)
=======================================================

The server can present an X.509 certificate as its host key while the matching
private key stays non-exportable inside the TPM. The client verifies the
certificate against a trusted CA, so the server's identity is authenticated and
a man-in-the-middle cannot impersonate it. The exchange hash is signed inside
the TPM; the private key never enters RAM.

This requires wolfSSH built with certificate support in addition to TPM support,
and wolfSSL/wolfTPM built with certificate generation:

    wolfSSL
        $ ./configure --enable-wolfssh --enable-wolftpm --enable-keygen \
              --enable-certgen --enable-certreq --enable-certext \
              --enable-cryptocb \
              CFLAGS="-DWC_RSA_NO_PADDING"
    wolfTPM
        $ ./configure --enable-fwtpm --enable-swtpm
    wolfSSH
        $ ./configure --enable-tpm --enable-certs

The example under `examples/tpmcertserver` creates a signing key inside the TPM,
generates a self-signed X.509 certificate from it with
`wolfTPM2_CSR_Generate_ex()`, then serves with `wolfSSH_CTX_UseTpmHostKey()` and
`wolfSSH_CTX_UseCert_buffer()`. Run a TPM simulator first (`fwtpm_server` or
`ibmswtpm2`), then:

    ECDSA:  $ ./examples/tpmcertserver/tpmcertserver -k ecc
    RSA:    $ ./examples/tpmcertserver/tpmcertserver -k rsa

The server writes its certificate to `tpm-server-cert.der`. The companion
client verifies the server against that certificate used as the trusted root:

    $ ./examples/tpmcertserver/tpmcertclient -A tpm-server-cert.der

To integrate this into your own server, load the certificate and bind the TPM
key. Call `wolfSSH_CTX_UseTpmHostKey()` before `wolfSSH_CTX_UseCert_buffer()` so
the certificate is linked to the TPM key slot:

    wolfSSH_CTX_UseTpmHostKey(ctx, &tpmDev, &tpmKey);
    wolfSSH_CTX_UseCert_buffer(ctx, certDer, certDerSz, WOLFSSH_FORMAT_ASN1);

On the client, restrict the accepted host key algorithms to the certificate
algorithms so the connection cannot silently fall back to a plain host key and
skip certificate (CA) verification:

    wolfSSH_CTX_SetAlgoListKey(ctx,
        "x509v3-ecdsa-sha2-nistp256,x509v3-ssh-rsa");
    wolfSSH_CTX_AddRootCert_buffer(ctx, caDer, caDerSz, WOLFSSH_FORMAT_ASN1);

Notes:

- ECDSA is recommended. It uses SHA-256 and needs no extra build options.
- RSA certificate host keys use the `x509v3-ssh-rsa` algorithm, which is defined
  with SHA-1. Modern wolfSSL rejects SHA-1 RSA signatures by default, so RSA
  additionally requires wolfSSL built with
  `-DWC_SIG_MIN_HASH_TYPE=WC_HASH_TYPE_SHA`. This re-enables a deprecated hash;
  prefer ECDSA unless RSA is mandated.

SUPPORTED CIPHERS
=================

The default cipher list offers the ciphers in the order below, leaving out
any the build lacks.

| Cipher | Specification | wolfSSL option | wolfSSH macro to disable |
|--------|---------------|----------------|--------------------------|
| `chacha20-poly1305`, `chacha20-poly1305@openssh.com` | OpenSSH PROTOCOL.chacha20poly1305 | `--enable-chacha --enable-poly1305` (default on) | `WOLFSSH_NO_CHACHA20_POLY1305` |
| `aes256-gcm@openssh.com`, `aes192-gcm@openssh.com`, `aes128-gcm@openssh.com` | OpenSSH PROTOCOL, from RFC 5647 | `--enable-aesgcm` (default on) | `WOLFSSH_NO_AES_GCM` |
| `aes256-ctr`, `aes192-ctr`, `aes128-ctr` | RFC 4344 | `--enable-aesctr` (default off) | `WOLFSSH_NO_AES_CTR` |
| `aes256-cbc`, `aes192-cbc`, `aes128-cbc` | RFC 4253 | `--enable-aescbc` (default on) | `WOLFSSH_NO_AES_CBC` |

- AES-CBC is soft-disabled: it is left out of the default list but works when
  the caller sets a cipher list naming it. Define
  `WOLFSSH_NO_AES_CBC_SOFT_DISABLE` to offer it by default.
- `WOLFSSH_NO_AEAD` disables both AES-GCM and chacha20-poly1305.
- With strict KEX turned off on the context, the default list leaves
  chacha20-poly1305 out, unless it is the only cipher in the default list.
  See STRICT KEY EXCHANGE below.
- wolfSSL's `--enable-ssh` does not turn on AES-CTR; add `--enable-aesctr`.
- wolfSSH needs AES in wolfSSL even when chacha20-poly1305 is the only
  cipher, and refuses to build against a wolfSSL built with `NO_AES`.

STRICT KEY EXCHANGE
===================

wolfSSH implements strict key exchange, the mitigation for the Terrapin attack
(CVE-2023-48795) described in `draft-miller-sshm-strict-kex`. It is negotiated
in the initial KEXINIT and enabled whenever the peer asks for it too, so no
configuration is needed for the usual case.

With strict KEX in force, wolfSSH accepts nothing but the key exchange itself
and SSH_MSG_DISCONNECT until the peer's SSH_MSG_NEWKEYS arrives, and it zeroes
the packet sequence numbers at every SSH_MSG_NEWKEYS. Together those stop an
attacker splicing packets into the unauthenticated initial exchange to shift
the sequence numbers. A message that arrives out of turn ends the connection
with SSH_MSG_DISCONNECT rather than being ignored.

The full silent-truncation form of Terrapin needs a mode whose nonce comes
from the sequence number, such as chacha20-poly1305, which wolfSSH offers
first by default as both `chacha20-poly1305` and
`chacha20-poly1305@openssh.com`. Strict KEX is what stops it: it closes the
sequence-number shift the attack is built on. The AES modes carry chained
cipher state, so a deletion there breaks decryption instead.

Strict KEX is only in force when both sides offer it. A chacha20-poly1305
session without it can have the first packet after SSH_MSG_NEWKEYS deleted
unnoticed. That happens with a peer that never sends the marker, such as
OpenSSH before 9.6, and when the caller turns strict KEX off. An application
that has to talk to such peers can take chacha20-poly1305 out of the cipher
list:

    wolfSSH_CTX_SetAlgoListCipher(ctx, "aes256-gcm@openssh.com,aes256-ctr");

A caller that has to interoperate with a peer that mishandles the marker can
turn it off on the context:

    wolfSSH_CTX_SetStrictKex(ctx, 0);

Sessions made from that context leave chacha20-poly1305 out of the default
cipher list. A cipher list the caller set is used as given.

Each session copies the setting when it is made, so the change affects only
later sessions; to opt out one connection, turn it off, make that session,
and turn it back on. Only the initial KEXINIT decides whether the mitigation
is on; a rekey does not revisit it. While strict KEX is offered,
wolfSSH_SendIgnore() refuses to send until the initial KEX completes. To
check a session:

    wolfSSH_GetStrictKexNegotiated(ssh);   /* 1 if on, 0 if not */

WOLFSSH APPLICATIONS
====================

wolfSSH comes with a server daemon and a command line shell tool. Check out
the apps directory for more information.

## SBOM / EU CRA Compliance

wolfSSH generates a Software Bill of Materials (SBOM) in CycloneDX 1.6 and
SPDX 2.3 formats to support compliance with the EU Cyber Resilience Act (CRA).
The SBOM records the configured build options, hashes the built library
artifact (shared or static; ELF, Mach-O, or PE), and (with a sufficiently new
`gen-sbom`) lists wolfSSL as a dependency so vulnerability scanners can
associate wolfSSL advisories with a wolfSSH deployment. Output is reproducible:
set `SOURCE_DATE_EPOCH` (or build
from a git checkout, which uses the last commit time) and repeated runs are
byte-identical.

```sh
make sbom WOLFSSL_DIR=/path/to/wolfssl
```

Requires `python3` and `pyspdxtools` (`pip install spdx-tools`). `WOLFSSL_DIR`
must point to a wolfssl source tree containing `scripts/gen-sbom` (on `master`
since wolfSSL/wolfssl#10343). This is a source checkout, not an install prefix.

Output: `wolfssh-<version>.cdx.json`, `wolfssh-<version>.spdx.json`, `wolfssh-<version>.spdx`

Optional overrides:

- `SBOM_LICENSE_OVERRIDE` - SPDX expression to use instead of the licence
  parsed from `LICENSING` (e.g. `LicenseRef-wolfSSL-Commercial` for commercial
  licensees).
- `SBOM_LICENSE_TEXT` - path to the licence text for any `LicenseRef-*` used in
  `SBOM_LICENSE_OVERRIDE` (required by SPDX 2.3).
- `SBOM_WOLFSSL_VERSION` - version recorded for the wolfSSL dependency. When
  unset it is read from `WOLFSSL_DIR/wolfssl/version.h`, falling back to
  `AC_INIT` in `WOLFSSL_DIR/configure.ac`. Note `wolfssl/version.h` is generated
  by configure, so `make distclean` in the wolfSSL tree removes it until you
  re-run configure; the `configure.ac` fallback covers that case. If neither is
  readable, `make sbom` fails rather than falling back to `pkg-config`, which
  reports the *installed* wolfSSL and may describe a different build than
  `WOLFSSL_DIR`.

```sh
make install-sbom    # installs to $(datadir)/doc/wolfssh/
make uninstall-sbom
```

Note: recording wolfSSL as a dependency and emitting wolfSSH-specific project
URLs require the `gen-sbom` added in wolfSSL/wolfssl#10343 and present on
wolfssl master. Against an older `gen-sbom`, `make sbom` still succeeds and
produces a valid SBOM, but omits the wolfSSL dependency entry and inherits
wolfSSL's project URLs.

For further CRA guidance see [wolfssl/doc/CRA.md](https://github.com/wolfSSL/wolfssl/blob/master/doc/CRA.md).
