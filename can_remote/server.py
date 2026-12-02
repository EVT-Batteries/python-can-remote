"""The CAN server: serves one CAN bus to any number of network clients.

The bus is opened once, when the server starts, and shared:

* every frame the adapter receives goes to every connected client;
* a frame a client sends goes onto the bus and, as on a real bus, to every
  *other* client (never back to the sender);
* each client gets its own queue, so a slow client cannot delay the others;
  a client that falls too far behind is disconnected rather than silently
  losing frames.

What a client may transmit is decided here, not by the client: see
``allowed_ids`` (:class:`can_remote.idfilter.IdFilter`). With ``token`` set, a
client must send ``Authorization: Bearer <token>`` to connect at all.

Both ends ping each other; a client that has not been heard from for
``client_timeout`` seconds is dropped, and the periodic tasks it started are
stopped with it, so a pulled network cable stops its traffic on the bus.

Two optional limits keep old frames off the bus and away from clients:

* ``max_tx_age``: a client's frame (or periodic task) that reaches the server
  more than this many seconds after the client sent it is refused, like one
  outside the allowlist. TCP delivers what was sent during a short outage
  once the link is back, in a burst; without this, those commands would reach
  the bus late. The client's send time is on its own monotonic clock: the
  server compares its delay with the shortest delay seen on that connection
  (see :class:`SendTimeCheck`), so the two PCs' clocks need not agree.
* ``max_lag``: a client whose queue holds a frame older than this many
  seconds is disconnected: its link is too slow for the bus, and it would
  otherwise go on receiving older and older frames as if they were new.

A client may also arm *safety callbacks* (EVT, :mod:`can_remote.safety`):
watchdogs on its link and on the CAN adapter, each with a frame sequence the
server sends itself when it fires. With ``require_safety``, a client may not
transmit until it has armed them.
"""

import hmac
import logging
import mimetypes
import queue
import shutil
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from socketserver import ThreadingMixIn

import can

from . import DEFAULT_PORT
from .protocol import (LATE_TEXT, LATE_UNKNOWN_TEXT, REFUSED_TEXT,
                       RemoteProtocolBase)
from .safety import UNARMED_TEXT, SafetyWatch
from .websocket import WebSocket, WebsocketClosed, get_accept_key


logger = logging.getLogger(__name__)

PROTOCOLS = ["can.binary+json.v1", "can.json.v1"]
#: Seconds between pings to each client.
DEFAULT_KEEPALIVE = 1.0
#: Seconds without any frame from a client (data, ping or pong) before it is
#: considered gone and dropped.
DEFAULT_CLIENT_TIMEOUT = 5.0
#: Frames buffered per client before it is disconnected as too slow.
DEFAULT_CLIENT_QUEUE = 100000
#: Seconds a new connection has to send its bus request.
HANDSHAKE_TIMEOUT = 10.0
#: How fast the delay baseline of :class:`SendTimeCheck` may rise, in seconds
#: per second (1000 ppm), so the drift between two PCs' clocks, typically
#: tens of ppm, is never taken for a late frame.
CLOCK_CREEP = 1e-3
WEB_ROOT = Path(__file__).resolve().parent / "web"


def bus_config(config):
    """Copy a python-can config, renaming the deprecated ``bustype`` key.

    python-can 4.x deprecates ``bustype`` in favour of ``interface`` and 5.0
    removes it; old callers and config files may still use it.
    """
    config = dict(config)
    if "bustype" in config:
        config.setdefault("interface", config["bustype"])
        del config["bustype"]
    return config


def _tx_copy(msg):
    """A copy of a transmitted frame, stamped now, for the other clients."""
    return can.Message(
        timestamp=time.time(),
        arbitration_id=msg.arbitration_id,
        is_extended_id=msg.is_extended_id,
        is_remote_frame=msg.is_remote_frame,
        is_error_frame=msg.is_error_frame,
        is_fd=msg.is_fd,
        bitrate_switch=msg.bitrate_switch,
        error_state_indicator=msg.error_state_indicator,
        dlc=msg.dlc,
        data=bytes(msg.data),
        is_rx=False,
        check=False,
    )


class SendTimeCheck(object):
    """How late a client's frames arrive, from send times on the client's clock.

    The client stamps each frame with its own ``time.monotonic()``; the server
    sees ``now - stamp`` = clock offset + network delay. The smallest value
    seen on the connection (starting with the bus request) stands for the
    offset; a frame's lateness is how far its value is above it. The baseline
    may rise by ``CLOCK_CREEP`` per second, to follow clock drift.
    """

    def __init__(self, client_clock, clock=time.monotonic):
        self._clock = clock
        now = clock()
        self._base = now - client_clock
        self._base_at = now

    def lateness(self, client_time):
        """Seconds the frame sent at ``client_time`` arrived late (0 or more)."""
        now = self._clock()
        delay = now - client_time
        base = self._base + CLOCK_CREEP * (now - self._base_at)
        if delay < base:
            base = delay
        self._base, self._base_at = base, now
        return delay - base


def _number(value):
    """value when it is a real number (not a bool), else None."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    return None


class SharedBus(object):
    """The one CAN bus a server serves, read in one thread for all clients."""

    def __init__(self, bus, owns_bus=True, listeners=()):
        """
        :param can.BusABC bus: The open bus to serve.
        :param bool owns_bus: Shut the bus down in :meth:`close`.
        :param listeners:
            Callables given every frame: each one the adapter receives, and
            each one a client transmits (``is_rx`` False, including every
            periodic copy). A :class:`can.Listener` works (e.g. a BLF writer),
            but it is called from the bus thread, so a slow one delays every
            client; queue to disk instead (as ``evt-can-server`` does).
        """
        self.bus = bus
        self.owns_bus = owns_bus
        self.listeners = list(listeners)
        self.channel_info = bus.channel_info
        #: time.monotonic() of the last frame the adapter received (the CAN
        #: watchdog of the safety callbacks); the start counts as one.
        self.last_rx = time.monotonic()
        self._sessions = []
        self._sessions_lock = threading.Lock()
        self._send_lock = threading.Lock()
        self._running = True
        self._thread = threading.Thread(
            target=self._read_bus, name="can-remote-bus", daemon=True)
        self._thread.start()

    def attach(self, session):
        with self._sessions_lock:
            self._sessions.append(session)

    def detach(self, session):
        with self._sessions_lock:
            if session in self._sessions:
                self._sessions.remove(session)

    def _notify(self, msg):
        for listener in self.listeners:
            try:
                listener(msg)
            except Exception:
                logger.exception("Frame listener %r failed", listener)

    def _fan_out(self, msg, exclude=None):
        self._notify(msg)
        with self._sessions_lock:
            sessions = list(self._sessions)
        for session in sessions:
            if session is not exclude:
                session.deliver(msg)

    def send(self, msg, origin=None):
        """Transmit a client's frame and show it to the other clients.

        :raises can.CanError: when the adapter refuses the frame
        """
        with self._send_lock:
            self.bus.send(msg)
        self._fan_out(_tx_copy(msg), exclude=origin)

    def send_periodic(self, msg, period, duration=None, origin=None):
        """Start a periodic transmission for a client.

        Each copy sent is also shown to the other clients. The caller owns the
        returned task and must stop it.
        """
        def mirror(sent):
            self._fan_out(_tx_copy(sent), exclude=origin)

        return self.bus.send_periodic(
            msg, period, duration, store_task=False, modifier_callback=mirror)

    def _read_bus(self):
        while self._running:
            try:
                msg = self.bus.recv(0.5)
            except Exception as exc:  # any driver failure must reach clients
                if not self._running:
                    break
                logger.error("CAN bus read failed: %s", exc)
                with self._sessions_lock:
                    sessions = list(self._sessions)
                for session in sessions:
                    session.deliver_error("CAN bus read failed: %s" % exc)
                time.sleep(0.5)  # do not spin on a dead adapter
                continue
            if msg is None:
                continue
            if msg.is_rx is False:
                # (Not a received frame either: last_rx stays.)
                # The adapter's echo of a frame this server sent for a client
                # (gs_usb echoes every frame; virtual and PCAN only when asked
                # to). send() has already shown it to the other clients and the
                # listeners; the protocol does not carry is_rx, so forwarding
                # the echo would hand the sender its own frame as received.
                continue
            if not msg.is_error_frame:
                self.last_rx = time.monotonic()
            self._fan_out(msg)

    def deliver_error(self, text):
        """Send an error text to every client."""
        with self._sessions_lock:
            sessions = list(self._sessions)
        for session in sessions:
            session.deliver_error(text)

    def close(self):
        self._running = False
        self._thread.join(2.0)
        if self.owns_bus:
            logger.info("Disconnecting from CAN bus")
            self.bus.shutdown()


class RemoteServer(ThreadingMixIn, HTTPServer):
    """Server for CAN communication."""

    daemon_threads = True

    def __init__(self, host="127.0.0.1", port=DEFAULT_PORT, ssl_context=None,
                 bus=None, allowed_ids=None, token=None,
                 keepalive=DEFAULT_KEEPALIVE,
                 client_timeout=DEFAULT_CLIENT_TIMEOUT,
                 client_queue_size=DEFAULT_CLIENT_QUEUE, listeners=(),
                 max_tx_age=None, max_lag=None, require_safety=False,
                 **config):
        """
        :param str host:
            Address to listen to. The default only accepts connections from
            this PC; give the address of one network interface to serve a
            network ("0.0.0.0" listens on all of them).
        :param int port:
            Network port to listen to (0 picks a free one, see server_port).
        :param ssl.SSLContext ssl_context:
            An SSL context to use for creating a secure WSS server.
        :param can.BusABC bus:
            An already open bus to serve; it is not shut down by the server.
            Without it, the server opens one from ``config``.
        :param can_remote.idfilter.IdFilter allowed_ids:
            IDs clients may transmit; None allows every ID, an empty filter
            none (read-only).
        :param str token:
            Shared secret clients must present; None accepts any client.
        :param float keepalive:
            Seconds between pings to each client.
        :param float client_timeout:
            Seconds of silence after which a client is dropped.
        :param int client_queue_size:
            Frames buffered per client before it is dropped as too slow.
        :param listeners:
            Callables given every frame on the bus, see :class:`SharedBus`.
        :param float max_tx_age:
            Seconds; refuse a client's frame or periodic task that arrives
            later than this after it was sent (see the module doc). None
            (default) accepts any. A client without send times (upstream
            python-can-remote, the web page) cannot transmit when it is set.
        :param float max_lag:
            Seconds; disconnect a client whose oldest queued frame is older.
            None (default) disconnects only on ``client_queue_size``.
        :param bool require_safety:
            Refuse every frame and periodic task from a client that has not
            armed safety callbacks (:mod:`can_remote.safety`).
        :param config:
            The python-can bus config, e.g. ``interface``, ``channel``,
            ``bitrate``. What a client asks for is logged and ignored: all
            clients share this one bus.
        """
        address = (host, port)
        self.config = bus_config(config)
        self.allowed_ids = allowed_ids
        self.token = token
        self.keepalive = keepalive
        self.client_timeout = client_timeout
        self.client_queue_size = client_queue_size
        self.max_tx_age = max_tx_age
        self.max_lag = max_lag
        self.require_safety = require_safety
        #: The connected :class:`ClientSession` instances.
        self.clients = []
        HTTPServer.__init__(self, address, ClientRequestHandler)
        try:
            owns_bus = bus is None
            if owns_bus:
                bus = can.Bus(**self.config)
            self.shared_bus = SharedBus(bus, owns_bus=owns_bus,
                                        listeners=listeners)
        except Exception:
            HTTPServer.server_close(self)
            raise
        self.bus = bus
        #: The safety callbacks a client armed (:class:`SafetyWatch`).
        self.safety = SafetyWatch(self.shared_bus, allowed_ids=allowed_ids,
                                  keepalive=keepalive)
        logger.info("Serving CAN bus '%s'", bus.channel_info)
        logger.info("Server listening on %s:%d", address[0], self.server_port)
        if ssl_context:
            self.socket = ssl_context.wrap_socket(self.socket, server_side=True)
            scheme_suffix = "s"
        else:
            scheme_suffix = ""
        if allowed_ids is None:
            logger.warning("Clients may transmit any CAN ID (no allowlist)")
        elif len(allowed_ids) == 0:
            logger.info("Read-only: clients may not transmit")
        else:
            logger.info("Clients may transmit: %s", allowed_ids)
        if not token:
            logger.warning("No token: any client that reaches the port connects")
        if max_tx_age is not None:
            logger.info("Frames arriving over %.3f s late are refused", max_tx_age)
        if max_lag is not None:
            logger.info("Clients falling %.3f s behind are disconnected", max_lag)
        if require_safety:
            logger.info("Clients must arm safety callbacks before transmitting")
        logger.info("Connect using channel 'ws%s://%s:%d/'",
                    scheme_suffix, host, self.server_port)

    def server_close(self):
        """Stop listening, drop every client (and its tasks), stop the safety
        callbacks (and a running sequence), release the bus."""
        HTTPServer.server_close(self)
        for session in list(self.clients):
            session.stop()
        self.safety.close()
        self.shared_bus.close()


class ClientRequestHandler(BaseHTTPRequestHandler):
    """A client connection on the server."""

    server_version = ("python-can/" + can.__version__ + " " +
                      BaseHTTPRequestHandler.server_version)

    protocol_version = "HTTP/1.1"

    disable_nagle_algorithm = True

    log_message = logger.debug

    def do_GET(self):
        # One request per connection: a WebSocket takes the socket over, and
        # nothing else needs keep-alive.
        self.close_connection = True
        if not self._authorised():
            logger.warning("Refused %s: missing or wrong token",
                           self.address_string())
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Bearer realm="can-remote"')
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self.headers.get("Upgrade", "").lower() == "websocket":
            self.start_websocket()
        else:
            self.send_trace_webpage()

    def _authorised(self):
        token = self.server.token
        if not token:
            return True
        given = self.headers.get("Authorization", "")
        return hmac.compare_digest(given.encode("utf-8"),
                                   ("Bearer " + token).encode("utf-8"))

    def start_websocket(self):
        key = self.headers.get("Sec-WebSocket-Key")
        if not key:
            self.send_error(400, "Missing Sec-WebSocket-Key")
            return
        logger.info("Got connection from %s", self.address_string())
        self.send_response(101)
        self.send_header("Upgrade", "WebSocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", get_accept_key(key))
        protocols = self.headers.get("Sec-WebSocket-Protocol", "can.json.v1")
        protocols = [p.strip() for p in protocols.split(",")]
        protocol = "can.binary+json.v1" if "can.binary+json.v1" in protocols else "can.json.v1"
        self.send_header("Sec-WebSocket-Protocol", protocol)
        self.end_headers()

        websocket = WebSocket(None, protocol, sock=self.request)
        server = self.server
        try:
            session = ClientSession(
                server.shared_bus, websocket, name=self.address_string(),
                allowed_ids=server.allowed_ids, keepalive=server.keepalive,
                client_timeout=server.client_timeout,
                queue_size=server.client_queue_size,
                max_tx_age=server.max_tx_age, max_lag=server.max_lag,
                safety=server.safety, require_safety=server.require_safety)
        except Exception as exc:
            logger.warning("%s: %s", self.address_string(), exc)
            return
        server.clients.append(session)
        try:
            session.run()
        finally:
            server.clients.remove(session)
        logger.info("Closed connection to %s", self.address_string())

    def send_trace_webpage(self):
        # Serve only files inside web/: the request path is untrusted.
        relative = self.path.split("?", 1)[0].split("#", 1)[0].lstrip("/")
        path = (WEB_ROOT / relative).resolve()
        if path == WEB_ROOT or self.path.endswith("/"):
            path = path / "index.html"
        if WEB_ROOT not in path.parents:
            self.send_error(404)
            return
        # Prefer compressed files
        gz = path.with_name(path.name + ".gz")
        if gz.is_file():
            path = gz
        if not path.is_file():
            self.send_error(404)
            return
        self.send_response(200)
        type, encoding = mimetypes.guess_type(str(path), strict=False)
        if type:
            self.send_header("Content-Type", type)
        if encoding:
            self.send_header("Content-Encoding", encoding)
        self.send_header("Content-Length", str(path.stat().st_size))
        self.end_headers()
        with path.open("rb") as infile:
            shutil.copyfileobj(infile, self.wfile)


class ClientSession(RemoteProtocolBase):
    """One connected client of a :class:`SharedBus`.

    Two threads: :meth:`run` reads the client's events (frames to transmit,
    periodic tasks) and watches for silence; a sender thread writes the
    client's queue (received frames, errors) and the keepalive pings.
    """

    def __init__(self, shared_bus, websocket, name="client", allowed_ids=None,
                 keepalive=DEFAULT_KEEPALIVE,
                 client_timeout=DEFAULT_CLIENT_TIMEOUT,
                 queue_size=DEFAULT_CLIENT_QUEUE, max_tx_age=None,
                 max_lag=None, safety=None, require_safety=False):
        super(ClientSession, self).__init__(websocket)
        self.shared_bus = shared_bus
        self.name = name
        self.allowed_ids = allowed_ids
        self.keepalive = keepalive
        self.client_timeout = client_timeout
        self.max_tx_age = max_tx_age
        self.max_lag = max_lag
        #: The server's SafetyWatch (None: no safety callbacks, e.g. reverse
        #: mode), and whether a frame needs them armed by this client.
        self.safety = safety
        self.require_safety = require_safety
        #: Frames refused (allowlist or late), for diagnostics.
        self.refused_count = 0
        event = self.recv(HANDSHAKE_TIMEOUT)
        if not isinstance(event, dict) or event.get("type") != "bus_request":
            self.terminate("expected a bus_request")
            raise RemoteServerError("Client did not send a bus request")
        payload = event.get("payload")
        payload = payload if isinstance(payload, dict) else {}
        requested = payload.get("config") or {}
        if requested:
            logger.info("%s asked for %r; all clients share the server's bus",
                        name, requested)
        client_clock = _number(payload.get("clock"))
        #: None for a client that sends no send times (see max_tx_age).
        self._send_times = (None if client_clock is None
                            else SendTimeCheck(client_clock))
        if max_tx_age is not None and self._send_times is None:
            logger.warning("%s sends no send times: it may not transmit "
                           "(max_tx_age is set)", name)
        self.send_bus_response(shared_bus.channel_info)
        self.running = True
        self._queue = queue.Queue(maxsize=queue_size)
        self._overflowed = False
        # Guards _send_tasks and running against stop() from another thread
        # (RemoteServer.server_close), so no task starts after stop().
        self._tasks_lock = threading.Lock()
        self._send_tasks = {}
        self._send_thread = threading.Thread(
            target=self._send_to_client, name="can-remote-send", daemon=True)

    def send_bus_response(self, channel_info):
        self.send("bus_response", {"channel_info": channel_info})

    # ------------------------------------------------- from the bus to client

    def deliver(self, item):
        """Queue a frame (or an error text) for this client; never blocks."""
        if not self.running:
            return
        try:
            self._queue.put_nowait((time.monotonic(), item))
        except queue.Full:
            if not self._overflowed:
                self._overflowed = True
                logger.error("%s fell %d frames behind; disconnecting it",
                             self.name, self._queue.maxsize)
                self._ws.abort()

    def deliver_error(self, text):
        self.deliver(_ErrorEvent(text))

    def _send_to_client(self):
        """Write queued frames to the client, pinging it every keepalive."""
        next_ping = time.monotonic() + self.keepalive
        while self.running:
            try:
                queued_at, item = self._queue.get(
                    timeout=max(0.0, next_ping - time.monotonic()))
            except queue.Empty:
                item = None
            else:
                lag = time.monotonic() - queued_at
                if self.max_lag is not None and lag > self.max_lag:
                    logger.error("%s fell %.3f s behind; disconnecting it",
                                 self.name, lag)
                    self._ws.abort()
                    break
            try:
                if time.monotonic() >= next_ping:
                    self._ws.ping()
                    next_ping = time.monotonic() + self.keepalive
                if isinstance(item, _ErrorEvent):
                    self.send("error", item.text)
                elif item is not None:
                    self.send_msg(item)
            except OSError:
                break  # the receiving side sees the closed socket

    # ------------------------------------------------- from the client to bus

    def run(self):
        self.shared_bus.attach(self)
        self._send_thread.start()
        try:
            self._receive_from_client()
        except Exception as exc:
            logger.exception("%s: closing after an error", self.name)
            try:
                self.terminate(exc)
            except OSError:
                pass
        finally:
            self.stop()
            if self._send_thread.is_alive():
                self._send_thread.join(3)

    def stop(self):
        """Disconnect and stop every periodic task this client started."""
        with self._tasks_lock:
            self.running = False
        self.shared_bus.detach(self)
        self.stop_tasks()
        self._ws.abort()

    def stop_tasks(self):
        """Stop every periodic task this client started (the safety callbacks
        do when a watchdog fires, so nothing fights the sequence)."""
        with self._tasks_lock:
            tasks, self._send_tasks = self._send_tasks, {}
        for task in tasks.values():
            try:
                task.stop()
            except Exception as exc:
                logger.warning("%s: stopping a periodic task: %s", self.name, exc)
        if tasks:
            logger.info("%s: stopped %d periodic task(s) it left running",
                        self.name, len(tasks))

    def abort(self):
        """Drop the connection at once (a reset); run() then stops the rest."""
        self._ws.abort()

    def _receive_from_client(self):
        """Read events from the client until it closes or falls silent."""
        while self.running:
            try:
                # Wake often enough to notice silence soon after the timeout.
                event = self.recv(min(1.0, self.client_timeout / 4))
            except (WebsocketClosed, OSError) as exc:
                logger.info("%s: connection closed: %s", self.name, exc)
                break
            if event is None:
                silent = time.monotonic() - self._ws.last_rx
                if silent > self.client_timeout:
                    logger.warning("%s: nothing heard for %.1f s; dropping it",
                                   self.name, silent)
                    break
                continue
            if isinstance(event, can.Message):
                self._transmit(event)
            elif event.get("type") == "periodic_start":
                self._start_periodic(event.get("payload"))
            elif event.get("type") == "periodic_stop":
                # Never refused, late or not.
                with self._tasks_lock:
                    task = self._send_tasks.pop(event.get("payload"), None)
                if task is not None:
                    task.stop()
            elif event.get("type") == "safety_arm":
                self._safety_reply(lambda: self.safety.arm(
                    self, event.get("payload")))
            elif event.get("type") == "safety_disarm":
                self._safety_reply(lambda: self.safety.disarm(self))

    def _safety_reply(self, action):
        """Run a safety request and answer with the status (safety_status)."""
        if self.safety is None:
            status = {"armed": False, "fired": None, "watchdogs": {},
                      "reason": "refused: this server has no safety callbacks"}
        else:
            status = action()
        self.send("safety_status", status)

    def _refuse(self, text):
        self.refused_count += 1
        logger.warning("%s: %s", self.name, text)
        self.deliver_error(text)
        return False

    def _may_send(self, msg, client_time=None):
        """Whether the client's frame may go on the bus: the allowlist, then,
        with max_tx_age, its lateness (client_time: its send time)."""
        kind = "extended" if msg.is_extended_id else "standard"
        if (self.allowed_ids is not None and
                not self.allowed_ids.allows(msg.arbitration_id,
                                            msg.is_extended_id)):
            return self._refuse(REFUSED_TEXT % (kind, msg.arbitration_id))
        if self.safety is not None:
            if self.require_safety and not self.safety.owns(self):
                return self._refuse(UNARMED_TEXT % (kind, msg.arbitration_id))
            blocked = self.safety.blocks(msg)
            if blocked is not None:
                return self._refuse(blocked)
        if self.max_tx_age is None:
            return True
        if self._send_times is None or client_time is None:
            return self._refuse(LATE_UNKNOWN_TEXT % (kind, msg.arbitration_id))
        late = self._send_times.lateness(client_time)
        if late > self.max_tx_age:
            return self._refuse(LATE_TEXT % (
                kind, msg.arbitration_id, late, self.max_tx_age))
        return True

    def _transmit(self, msg):
        # The client's send time travels in the frame's timestamp field;
        # bus.send() ignores it and the copies for others are stamped anew.
        if not self._may_send(msg, _number(msg.timestamp)):
            return
        try:
            self.shared_bus.send(msg, origin=self)
        except can.CanError as exc:
            logger.warning("%s: transmit failed: %s", self.name, exc)
            self.deliver_error("transmit failed: %s" % exc)

    def _start_periodic(self, payload):
        try:
            msg = can.Message(**payload["msg"])
            period = float(payload["period"])
            duration = payload.get("duration")
        except (KeyError, TypeError, ValueError) as exc:
            self.deliver_error("invalid periodic_start: %s" % exc)
            return
        if not self._may_send(msg, _number(payload.get("clock"))):
            return
        arb_id = msg.arbitration_id
        with self._tasks_lock:
            if not self.running:
                return  # stop() has run: start nothing it cannot stop
            try:
                if arb_id in self._send_tasks:
                    # Modify already existing task
                    self._send_tasks[arb_id].modify_data(msg)
                else:
                    self._send_tasks[arb_id] = self.shared_bus.send_periodic(
                        msg, period, duration, origin=self)
            except (can.CanError, ValueError) as exc:
                logger.warning("%s: periodic task failed: %s", self.name, exc)
                self.deliver_error("periodic task failed: %s" % exc)


#: Kept for code written against upstream python-can-remote.
RemoteServerProtocol = ClientSession


class _ErrorEvent(object):
    __slots__ = ("text",)

    def __init__(self, text):
        self.text = text


def create_connection(url, config=None, **session_options):
    """Connect out to a listening client and serve it a bus (reverse mode)."""
    shared_bus = SharedBus(can.Bus(**bus_config(config or {})))
    try:
        headers = {"X-Can-Role": "server"}
        websocket = WebSocket(url, PROTOCOLS, headers=headers)
        ClientSession(shared_bus, websocket, name=url, **session_options).run()
    finally:
        shared_bus.close()


class RemoteServerError(Exception):
    pass


if __name__ == "__main__":
    RemoteServer(channel=0, interface="virtual").serve_forever()
