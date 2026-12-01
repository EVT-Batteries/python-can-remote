import base64
import hashlib
import logging
import random
import select
import socket
import struct
import sys
import threading
import time
try:
    from http.client import HTTPConnection, HTTPSConnection
    from urllib.parse import urlparse
except ImportError:
    from httplib import HTTPConnection, HTTPSConnection
    from urlparse import urlparse

import can


LOGGER = logging.getLogger(__name__)

STREAM = 0x0
TEXT = 0x1
BINARY = 0x2
CLOSE = 0x8
PING = 0x9
PONG = 0xA


def get_accept_key(key):
    k = key.encode('ascii') + b'258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
    return base64.b64encode(hashlib.sha1(k).digest()).decode()


class WebSocket(object):
    """A WebSocket connection.

    Only for internal use!
    """

    def __init__(self, url, protocols=None, headers=None, ssl_context=None,
                 sock=None, connect_timeout=None):
        """
        :param str url:
            URL to server
        :param list protocols:
            List of requested protocols from client
        :param dict headers:
            Additional headers to send to server
        :param ssl.SSLContext ssl_context:
            SSL context to use for secure connections
        :param socket.socket sock:
            An already established socket by a server
        :param float connect_timeout:
            Seconds to wait for the TCP connection and the handshake
            (client only; None waits as long as the OS does)
        """
        self.url = url
        self.protocol = None
        self.socket = sock
        # Use masking if we are a WebSocket client
        self.mask = sock is None
        self.closed = False
        self._ssl = False
        self._send_lock = threading.Lock()
        #: time.monotonic() of the last frame read from the peer, of any kind
        #: (data, ping or pong); used for keepalive timeouts.
        self.last_rx = time.monotonic()
        if sock is None:
            self.connect(protocols, headers, ssl_context, connect_timeout)
        else:
            self.protocol = protocols

    def connect(self, protocols, headers=None, ssl_context=None, timeout=None):
        o = urlparse(self.url, scheme="ws")
        if o.scheme == "wss":
            conn = HTTPSConnection(o.netloc, timeout=timeout, context=ssl_context)
            self._ssl = True
        else:
            conn = HTTPConnection(o.netloc, timeout=timeout)
        if headers is None:
            headers = {}
        rand = bytes(random.getrandbits(8) for _ in range(16))
        key = base64.b64encode(rand).decode()
        headers["User-Agent"] = "python-can/%s (%s)" % (
            can.__version__, sys.platform)
        headers["Upgrade"] = "WebSocket"
        headers["Connection"] = "Upgrade"
        headers["Sec-WebSocket-Key"] = key
        headers["Sec-WebSocket-Version"] = "13"
        if protocols:
            headers["Sec-WebSocket-Protocol"] = ",".join(protocols)
        # A query string (?...) is part of the request target too.
        target = o.path or "/"
        if o.query:
            target += "?" + o.query
        conn.request("GET", target, headers=headers)
        res = conn.getresponse()
        LOGGER.debug("Server response headers:\n%s", res.msg)
        if res.status != 101:
            conn.close()
            raise WebsocketHandshakeError(
                "server answered %d %s" % (res.status, res.reason))
        if (res.getheader("Upgrade", "").lower() != "websocket" or
                res.getheader("Sec-WebSocket-Accept") != get_accept_key(key)):
            conn.close()
            raise WebsocketHandshakeError("invalid WebSocket upgrade response")
        self.protocol = res.getheader("Sec-WebSocket-Protocol")
        if protocols and self.protocol not in protocols:
            conn.close()
            raise WebsocketHandshakeError(
                "unsupported protocol %r" % self.protocol)
        self.socket = conn.sock
        # Reads are preceded by select() in wait(); the socket itself blocks.
        self.socket.settimeout(None)

    def _read_exactly(self, n):
        buf = bytearray(n)
        view = memoryview(buf)
        nread = 0
        while nread < n:
            received = self.socket.recv_into(view[nread:])
            if received == 0:
                raise WebsocketClosed(1006, "Socket closed unexpectedly")
            nread += received
        return buf

    def wait(self, timeout=None):
        """Wait for data to be available on the socket.

        :raises WebsocketClosed: when the connection was aborted (the socket
            is closed, and select() would raise ValueError on it)
        """
        if self.socket.fileno() < 0:
            raise WebsocketClosed(1006, "Connection aborted")
        return len(select.select([self.socket], [], [], timeout)[0]) > 0

    def read_frame(self):
        b1, b2 = self._read_exactly(2)
        opcode = b1 & 0xF
        mask_used = b2 & 0x80
        length = b2 & 0x7F
        if length == 126:
            length, = struct.unpack(">H", self._read_exactly(2))
        elif length == 127:
            length, = struct.unpack(">Q", self._read_exactly(8))
        if mask_used:
            mask = self._read_exactly(4)
        data = self._read_exactly(length)
        if mask_used:
            for i, b in enumerate(data):
                data[i] = b ^ mask[i % 4]
        self.last_rx = time.monotonic()
        return opcode, data

    def send_frame(self, opcode, data=b""):
        length = len(data)
        payload = bytearray(2)
        payload[0] = opcode | 0x80
        if length <= 125:
            payload[1] = length
        elif length <= 65535:
            payload[1] = 126
            payload.extend(struct.pack(">H", length))
        else:
            payload[1] = 127
            payload.extend(struct.pack(">Q", length))
        if self.mask:
            mask = [random.getrandbits(8) for _ in range(4)]
            payload[1] |= 0x80
            payload.extend(mask)
            for i, b in enumerate(data):
                if not isinstance(b, int):
                    # If Python 2.7
                    b = ord(b)
                payload.append(b ^ mask[i % 4])
        else:
            payload.extend(data)
        with self._send_lock:
            if not self.closed:
                self.socket.sendall(payload)

    def read(self):
        """Read the next frame.

        Reads exactly one frame, so it never blocks past the frame that
        wait() reported. A control frame (ping, pong) is handled here and
        returns None.

        :return:
            A string or bytearray depending on if it is a binary or text
            message, or None for a control frame
        """
        while True:
            opcode, data = self.read_frame()
            if opcode == TEXT:
                return data.decode("utf-8")
            elif opcode == BINARY:
                return data
            elif opcode == PING:
                self.send_frame(PONG, data)
                return None
            elif opcode == PONG:
                return None
            elif opcode == CLOSE:
                if not data:
                    status = 1000
                    reason = ""
                else:
                    status, = struct.unpack_from(">H", data)
                    reason = data[2:].decode("utf-8")
                self.close(status, reason)
                self.socket.close()
                raise WebsocketClosed(status, reason)

    def ping(self):
        """Send a ping; the peer answers with a pong (browsers do too)."""
        self.send_frame(PING)

    def send(self, obj):
        """Send a message.

        :param obj:
            A binary or text object to send
        :type obj: str, bytearray
        """
        if isinstance(obj, bytearray):
            self.send_frame(BINARY, obj)
        else:
            self.send_frame(TEXT, obj.encode("utf-8"))

    def close(self, status=None, reason=""):
        """Close connection."""
        if not self.closed:
            if status:
                payload = struct.pack(">H", status) + reason.encode("utf-8")
            else:
                payload = b""
            try:
                self.send_frame(CLOSE, payload)
            finally:
                with self._send_lock:
                    # SSL does not support half-close connections
                    if not self._ssl:
                        try:
                            self.socket.shutdown(socket.SHUT_WR)
                        except OSError:
                            pass  # the peer is already gone
                    self.closed = True

    def abort(self):
        """Drop the connection without a closing handshake.

        Unblocks a thread waiting in read(), which then raises
        WebsocketClosed, and one blocked in send_frame(). Used when the peer
        has stopped answering. Deliberately takes no lock: the sender may be
        stuck in sendall() holding it, which is exactly when this is needed.

        The socket is closed with a zero linger time, so the operating system
        resets the connection and throws away whatever it still holds unsent.
        A plain shutdown() kept retransmitting it: frames sent while a cable
        was out reached the bus after the cable came back, even after the
        client had given up and reconnected.

        On Windows there is no shutdown() first: after one, even a zero-linger
        close is graceful and delivers everything (measured 2026-11-30), and
        closesocket() itself cancels other threads' blocking calls. Elsewhere
        shutdown() is what wakes a thread blocked in recv() or sendall(); the
        socket is released, with a reset, once they return.
        """
        self.closed = True
        sock = self.socket
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                            struct.pack("ii", 1, 0))
        except OSError:
            pass  # already closed
        if sys.platform != "win32":
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        try:
            sock.close()
        except OSError:
            pass


class WebsocketHandshakeError(Exception):
    """The server refused or broke the WebSocket upgrade (e.g. 401)."""


class WebsocketClosed(Exception):
    """Websocket was closed either gracefully or unexpectedly."""

    def __init__(self, code, reason):
        self.code = code
        self.reason = reason

    def __str__(self):
        return "Status: %d, reason: %s" % (self.code, self.reason)
