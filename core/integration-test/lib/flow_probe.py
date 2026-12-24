#!/usr/bin/env python3
"""TCP and UDP flows with chosen source ports, for the Zode netns tests.

    flow_probe.py serve tcp:PORT|udp:PORT ...
        Answer each message on every named port with "reply:" and the
        message. A TCP client that sends "push:N" also gets "pushed" N
        seconds later, without sending anything more. Prints "serving" once
        every port is open.

    flow_probe.py watch
        Print one line for each TCP or UDP packet that tun0 passes up to
        this host (`in`) or that this host sends into it (`out`):
        "in tcp [SRC]:PORT > [DST]:PORT syn". The last word is `syn` for a
        TCP packet with SYN and without ACK, else `-`. Prints "watching"
        first, once it sees every packet.

    flow_probe.py tcp DST PORT [SRC_PORT]
        Connect, send one message and wait for the reply.

    flow_probe.py udp DST PORT [SRC_PORT]
        Send one message a second until a reply to this socket comes.

    flow_probe.py syn DST PORT SRC_PORT
        Send TCP SYNs, one a second, from a raw socket: SRC_PORT may be in
        use by another program.

    flow_probe.py idle DST PORT SECONDS
        Connect to a `serve` port, exchange one message, then send nothing
        and wait for what the server sends SECONDS later.

SRC_PORT may be a port that `serve` listens on in the same namespace. The
clients give up after WAIT_SECONDS and exit 0 only if the reply came (`syn`
always does). A sender's failure does not show that nothing was delivered:
judge that by `watch` at the receiver.
"""

import socket
import struct
import sys
import threading
import time

WAIT_SECONDS = 6
# A message ends with a newline: TCP may deliver it in pieces.
MESSAGE = b"hello\n"
REPLY = b"reply:"
PUSH = b"push:"
PUSHED = b"pushed\n"

# TCP flag bits, and the packet type AF_PACKET gives a packet the host sends.
TCP_SYN, TCP_ACK = 0x02, 0x10
PACKET_OUTGOING = 4
ETH_P_ALL = 3


def open_socket(kind, port=0):
    """An IPv6 socket of type kind bound to port, which it may share."""
    sock = socket.socket(socket.AF_INET6, kind)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    sock.bind(("::", port))
    return sock


def serve_connection(conn):
    """Answer the messages of one TCP connection until it closes."""
    try:
        with conn, conn.makefile("rb") as messages:
            for message in messages:
                conn.sendall(REPLY + message)
                if message.startswith(PUSH):
                    time.sleep(int(message[len(PUSH):]))
                    conn.sendall(PUSHED)
    except OSError:
        pass  # The client reset the connection, as every client here does.


def serve_tcp(sock):
    """Serve every connection to the listening socket, each in a thread."""
    while True:
        conn, _ = sock.accept()
        threading.Thread(target=serve_connection, args=(conn,), daemon=True).start()


def serve_udp(sock):
    """Answer every datagram, except replies: two servers never loop."""
    while True:
        data, addr = sock.recvfrom(2048)
        if not data.startswith(REPLY):
            sock.sendto(REPLY + data, addr)


def serve(specs):
    """Serve every `tcp:PORT` and `udp:PORT` in specs, forever."""
    threads = []
    for spec in specs:
        proto, port = spec.split(":")
        if proto == "tcp":
            sock = open_socket(socket.SOCK_STREAM, int(port))
            sock.listen()
            target = serve_tcp
        else:
            sock = open_socket(socket.SOCK_DGRAM, int(port))
            target = serve_udp
        threads.append(threading.Thread(target=target, args=(sock,)))
    for thread in threads:
        thread.start()
    print("serving", flush=True)


def describe(packet):
    """The `watch` text for an IPv6 TCP or UDP packet, else None.

    Extension headers are not followed: the probes send none.
    """
    if len(packet) < 48 or packet[0] >> 4 != 6:
        return None
    proto = {socket.IPPROTO_TCP: "tcp", socket.IPPROTO_UDP: "udp"}.get(packet[6])
    if proto is None:
        return None
    src = socket.inet_ntop(socket.AF_INET6, packet[8:24])
    dst = socket.inet_ntop(socket.AF_INET6, packet[24:40])
    sport, dport = struct.unpack("!HH", packet[40:44])
    opening = proto == "tcp" and len(packet) > 53 and packet[53] & (TCP_SYN | TCP_ACK) == TCP_SYN
    return f"{proto} [{src}]:{sport} > [{dst}]:{dport} {'syn' if opening else '-'}"


def watch():
    """Print a line for every TCP and UDP packet on tun0, forever."""
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(ETH_P_ALL))
    sock.bind(("tun0", ETH_P_ALL))
    print("watching", flush=True)
    while True:
        packet, addr = sock.recvfrom(65535)
        text = describe(packet)
        if text:
            print("out" if addr[2] == PACKET_OUTGOING else "in", text, flush=True)


def connect_tcp(dst, port, src_port=0):
    """A TCP connection that closes with a reset, so its ports are free at
    once for the next probe (no TIME_WAIT)."""
    sock = open_socket(socket.SOCK_STREAM, src_port)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    sock.settimeout(WAIT_SECONDS)
    sock.connect((dst, port))
    return sock


def query_tcp(dst, port, src_port=0):
    """True if a new connection to dst:port answers a message."""
    sock = connect_tcp(dst, port, src_port)
    sock.sendall(MESSAGE)
    return sock.makefile("rb").readline() == REPLY + MESSAGE


def query_udp(dst, port, src_port=0):
    """True if dst:port answers a message, on the port that asked."""
    sock = open_socket(socket.SOCK_DGRAM, src_port)
    # Connected: the kernel prefers this socket to a server on the same port.
    sock.connect((dst, port))
    sock.settimeout(1)
    for _ in range(WAIT_SECONDS):
        try:
            sock.send(MESSAGE)
            if sock.recv(2048) == REPLY + MESSAGE:
                return True
        except ConnectionRefusedError:
            time.sleep(1)
        except socket.timeout:
            pass
    return False


def send_syns(dst, port, src_port):
    """Send WAIT_SECONDS TCP SYNs, one a second."""
    sock = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_TCP)
    # The kernel fills in the checksum, 16 bytes into the TCP header.
    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_CHECKSUM, 16)
    header_words = 5
    segment = struct.pack(
        "!HHIIBBHHH", src_port, port, 1, 0, header_words << 4, TCP_SYN, 65535, 0, 0
    )
    for _ in range(WAIT_SECONDS):
        sock.sendto(segment, (dst, 0))
        time.sleep(1)
    return True


def query_idle(dst, port, seconds):
    """True if data the server sends after an idle time arrives."""
    sock = connect_tcp(dst, port)
    answers = sock.makefile("rb")
    request = PUSH + b"%d\n" % seconds
    sock.sendall(request)
    if answers.readline() != REPLY + request:
        return False
    sock.settimeout(seconds + WAIT_SECONDS)
    return answers.readline() == PUSHED


def main():
    """Run the subcommand; exit non-zero if it fails."""
    command, args = sys.argv[1], sys.argv[2:]
    if command == "serve":
        serve(args)
        return
    if command == "watch":
        watch()
        return
    client = {"tcp": query_tcp, "udp": query_udp, "syn": send_syns, "idle": query_idle}[command]
    try:
        ok = client(args[0], *map(int, args[1:]))
    except OSError as e:
        print(f"{command} {' '.join(args)}: {e}")
        ok = False
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
