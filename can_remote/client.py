"""The python-can ``remote`` interface: a CAN bus served by a can_remote server.

    bus = can.Bus(interface="remote", channel="ws://bench-pc:54701/")

Connection loss is reported, then repaired:

* the first ``recv()`` after the connection drops (or the server falls silent
  for ``timeout`` seconds) raises :class:`can.CanOperationError`, and ``state``
  is :attr:`can.BusState.ERROR` until the connection is back;
* later ``recv()`` calls reconnect, waiting 0.5 s, then 1, 2, 4 and at most
  ``RECONNECT_MAX_DELAY`` seconds between tries; each failed try raises
  :class:`can.CanOperationError` again;
* ``send()`` raises :class:`can.CanOperationError` while disconnected.

Nothing sent is kept for later: ``send()`` raises while disconnected, and a
lost connection is reset, so the operating system throws away what it had not
delivered yet. Each frame and periodic task carries its send time on this
client's ``time.monotonic()`` clock (the bus request carries the clock's value
at connection), so a server started with ``max_tx_age`` refuses one that
arrives late, e.g. after a short network outage.

Periodic tasks run on the server and end when the connection drops (the server
stops a vanished client's tasks); they are not restarted on reconnect, so
whoever started them decides whether to do it again.

``can_filters`` are applied here, to what the server sends; the server sends
every frame on its bus.

The token for a server started with one comes from the ``token`` argument or
the ``CAN_REMOTE_TOKEN`` environment variable.

``safety`` (a :class:`can_remote.safety.SafetyConfig`, EVT) arms safety
callbacks on the server at every connection, before the bus is used: watchdogs
on this link and on the server's adapter, each with a frame sequence the server
sends itself when it fires. A refused arming fails the connection, so the bus
never runs without them; a reconnect arms them again, which stops a sequence
the server is sending (this client takes over). ``shutdown()`` disarms them
first: a deliberate close is not a lost link.
"""

import copy
import logging
import os
import threading
import time
try:
    import ssl
    # Create SSL context which allows self-signed cerificates
    DEFAULT_SSL_CONTEXT = ssl.create_default_context()
    DEFAULT_SSL_CONTEXT.check_hostname = False
    DEFAULT_SSL_CONTEXT.verify_mode = ssl.CERT_NONE
except ImportError:
    ssl = None
    DEFAULT_SSL_CONTEXT = None
import can
from .protocol import RemoteProtocolBase, RemoteError
from .websocket import WebSocket, WebsocketClosed, WebsocketHandshakeError


logger = logging.getLogger(__name__)

PROTOCOLS = ["can.binary+json.v1", "can.json.v1"]
#: Environment variable holding the server's token.
TOKEN_ENV = "CAN_REMOTE_TOKEN"
#: Seconds between pings to the server.
DEFAULT_KEEPALIVE = 1.0
#: Seconds without any frame from the server before the connection is
#: considered lost (the server pings every second).
DEFAULT_TIMEOUT = 5.0
DEFAULT_CONNECT_TIMEOUT = 5.0
RECONNECT_MIN_DELAY = 0.5
RECONNECT_MAX_DELAY = 5.0

#: What can go wrong while connecting.
_CONNECT_ERRORS = (OSError, WebsocketHandshakeError, WebsocketClosed, RemoteError)


class RemoteBus(can.bus.BusABC):
    """CAN bus over a network connection bridge."""

    def __init__(self, channel, ssl_context=None, token=None, reconnect=True,
                 keepalive=DEFAULT_KEEPALIVE, timeout=DEFAULT_TIMEOUT,
                 connect_timeout=DEFAULT_CONNECT_TIMEOUT, safety=None,
                 **config):
        """
        :param str channel:
            Address of server as ws://host:port/path.
        :param ssl.SSLContext ssl_context:
            SSL context to use for secure connections.
            The default will allow self-signed cerificates.
        :param str token:
            The server's token; defaults to $CAN_REMOTE_TOKEN.
        :param bool reconnect:
            Reconnect after the connection drops (else stay disconnected).
        :param float keepalive:
            Seconds between pings to the server.
        :param float timeout:
            Seconds of silence from the server before the connection is
            considered lost.
        :param float connect_timeout:
            Seconds to wait for the server when (re)connecting.
        :param can_remote.safety.SafetyConfig safety:
            Safety callbacks to arm at every connection (see the module doc);
            None arms none.
        :param config:
            Sent to the server as the requested bus config. The server serves
            its own bus whatever is asked, and logs the request. Except
            ``can_filters``, which this client applies to what it receives.
        :raises can.CanInitializationError: when the first connection fails
        """
        self._url = channel if "://" in channel else "ws://" + channel
        self._ssl_context = DEFAULT_SSL_CONTEXT if ssl_context is None else ssl_context
        self._token = token if token is not None else os.environ.get(TOKEN_ENV)
        self._reconnect = reconnect
        self._keepalive = keepalive
        self._timeout = timeout
        self._connect_timeout = connect_timeout
        can_filters = config.pop("can_filters", None)
        self._config = config
        self._safety = safety
        #: The server's last answer about the safety callbacks (``armed``,
        #: ``fired``, ``watchdogs``, ``reason``), or None without them.
        self.safety_status = None
        self._connected = False
        self._retry_at = 0.0
        self._retry_delay = RECONNECT_MIN_DELAY
        self._stop = threading.Event()
        # Guards the connection state (_connected, remote_protocol): recv()
        # reconnects in one thread while send() may fail in another.
        self._state_lock = threading.RLock()
        try:
            self._connect()
        except _CONNECT_ERRORS as exc:
            raise can.CanInitializationError(
                "cannot connect to %s: %s" % (self._url, exc)) from exc
        self.channel_info = self.remote_protocol.channel_info
        self.channel = channel
        super().__init__(channel, can_filters=can_filters)
        self._keepalive_thread = threading.Thread(
            target=self._keepalive_loop, name="can-remote-keepalive", daemon=True)
        self._keepalive_thread.start()

    # -------------------------------------------------------------- connection

    def _connect(self):
        headers = {}
        if self._token:
            headers["Authorization"] = "Bearer " + self._token
        websocket = WebSocket(self._url, PROTOCOLS, headers=headers,
                              ssl_context=self._ssl_context,
                              connect_timeout=self._connect_timeout)
        try:
            protocol = RemoteClientProtocol(self._config, websocket)
            if self._safety is not None:
                self.safety_status = protocol.arm_safety(
                    self._safety, self._connect_timeout)
        except Exception:
            websocket.abort()
            raise
        with self._state_lock:
            if self._stop.is_set():
                # shutdown() ran while this connection was being made (a
                # reconnect from recv() can take connect_timeout): drop it.
                websocket.abort()
                return
            self.remote_protocol = protocol
            self.socket = websocket.socket
            self._connected = True
            self._retry_delay = RECONNECT_MIN_DELAY

    def _lost(self, reason, protocol=None):
        """Mark the connection lost and return the error to raise.

        :param protocol: the connection the failure happened on. When it is
            no longer the current one (another thread has reconnected since),
            the current connection is left alone.
        """
        with self._state_lock:
            current = protocol is None or protocol is self.remote_protocol
            if current and self._connected:
                self._connected = False
                self.remote_protocol._ws.abort()
                self._retry_at = time.monotonic() + RECONNECT_MIN_DELAY
                logger.warning("Connection to %s lost: %s", self._url, reason)
        return can.CanOperationError(
            "connection to %s lost: %s" % (self._url, reason))

    def _try_reconnect(self, deadline):
        """One reconnect attempt once it is due, waiting at most to deadline.

        Returns without connecting when the attempt is not due by the deadline.

        :raises can.CanOperationError: when the attempt fails, or reconnect is off
        """
        if not self._reconnect:
            # Wait out the timeout first, so a caller polling recv() in a
            # loop (BusService) does not spin.
            if deadline is not None:
                self._stop.wait(max(0.0, deadline - time.monotonic()))
            raise can.CanOperationError("not connected to %s" % self._url)
        wait = self._retry_at - time.monotonic()
        if deadline is not None:
            wait = min(wait, deadline - time.monotonic())
        if wait > 0:
            self._stop.wait(wait)
        if time.monotonic() < self._retry_at or self._stop.is_set():
            return
        try:
            self._connect()
        except _CONNECT_ERRORS as exc:
            self._retry_at = time.monotonic() + self._retry_delay
            self._retry_delay = min(self._retry_delay * 2, RECONNECT_MAX_DELAY)
            raise can.CanOperationError(
                "reconnect to %s failed: %s" % (self._url, exc)) from exc
        if self._connected:
            logger.info("Reconnected to %s", self._url)

    def _keepalive_loop(self):
        """Ping the server, which drops a client it does not hear from."""
        while not self._stop.wait(self._keepalive):
            if self._connected:
                try:
                    self.remote_protocol._ws.ping()
                except OSError:
                    pass  # recv() notices the broken connection

    @property
    def is_connected(self):
        """True while connected to the server."""
        return self._connected

    @property
    def state(self):
        """ERROR while the connection to the server is down, else ACTIVE."""
        return can.BusState.ACTIVE if self._connected else can.BusState.ERROR

    @state.setter
    def state(self, new_state):
        # The adapter belongs to the server; there is nothing to set here.
        pass

    # ----------------------------------------------------------------- bus API

    def fileno(self):
        return self.socket.fileno()

    def recv(self, timeout=None):
        """Block waiting for a message from the Bus.

        :param float timeout: Seconds to wait for a message.

        :return:
            None on timeout or a Message object.
        :rtype: can.Message
        :raises can.interfaces.remote.protocol.RemoteError:
            the server reported an error (a refused frame, a bus failure)
        :raises can.CanOperationError:
            the connection was lost, or a reconnect attempt failed
        """
        deadline = None if timeout is None else time.monotonic() + timeout
        while True:
            if not self._connected:
                self._try_reconnect(deadline)
            if self._connected:
                protocol = self.remote_protocol
                # Wake at least every keepalive to check the server is alive.
                wait = self._keepalive
                if deadline is not None:
                    wait = max(0.0, min(wait, deadline - time.monotonic()))
                try:
                    event = protocol.recv(wait)
                except (WebsocketClosed, OSError) as exc:
                    raise self._lost(exc, protocol) from exc
                if isinstance(event, can.Message):
                    if self._matches_filters(event):
                        return event
                    continue
                if isinstance(event, dict) and event.get("type") == "safety_status":
                    self.safety_status = event.get("payload")
                    continue
                silent = time.monotonic() - protocol._ws.last_rx
                if silent > self._timeout:
                    raise self._lost("nothing heard for %.1f s" % silent, protocol)
            if deadline is not None and time.monotonic() >= deadline:
                return None

    def _protocol(self):
        """The live connection's protocol, or CanOperationError."""
        protocol = self.remote_protocol
        if not self._connected or protocol._ws.closed:
            raise can.CanOperationError("not connected to %s" % self._url)
        return protocol

    def send(self, msg, timeout=None):
        """Transmit a message to CAN bus.

        The server may still refuse it (allowlist, or it arrived later than
        the server's ``max_tx_age``); that comes back as a
        TransmitRefusedError from recv().

        What goes over the network is a copy stamped with this client's
        ``time.monotonic()``: the server uses it to tell a late frame; the
        caller's ``msg`` is not changed.

        :param can.Message msg: A Message object.
        :raises can.CanOperationError: while disconnected
        """
        protocol = self._protocol()
        stamped = copy.copy(msg)
        stamped.timestamp = time.monotonic()
        try:
            protocol.send_msg(stamped)
        except OSError as exc:
            raise self._lost(exc, protocol) from exc

    def _send_periodic_internal(
        self,
        msgs,
        period,
        duration = None,
        autostart = True,
        modifier_callback = None,
    ):
        """Start sending a message at a given period on the remote bus."""
        if modifier_callback is not None:
            raise NotImplementedError(
                "modifier_callback cannot run on the server; use modify_data()")
        task = CyclicSendTask(self, msgs, period, duration)
        if autostart:
            task.start()
        return task

    def safety_disarm(self):
        """Disarm the safety callbacks: this client stops being watched, and a
        sequence the server is sending stops. Answered by a ``safety_status``
        that a later recv() stores in ``safety_status``.

        :raises can.CanOperationError: while disconnected
        """
        protocol = self._protocol()
        try:
            protocol.send("safety_disarm", None)
        except OSError as exc:
            raise self._lost(exc, protocol) from exc

    def shutdown(self):
        """Close socket connection (disarming the safety callbacks first)."""

        if self._is_shutdown:
            logger.debug("%s is already shut down", self.__class__)
            return

        # Stop periodic tasks while the server can still be told.
        self.stop_all_periodic_tasks()
        if self._safety is not None and self._connected:
            try:
                self.safety_disarm()
            except can.CanOperationError:
                pass  # the link is gone: the server's watchdog decides
        with self._state_lock:
            self._stop.set()
            was_connected, self._connected = self._connected, False
        if was_connected:
            logger.debug('Closing connection to server')
            try:
                self.remote_protocol.close()
                # Wait (briefly) for the server's close frame.
                deadline = time.monotonic() + 2.0
                while time.monotonic() < deadline:
                    try:
                        self.remote_protocol.recv(0.2)
                    except (WebsocketClosed, OSError):
                        break
                    except RemoteError:
                        pass
            except OSError:
                pass
            finally:
                self.remote_protocol._ws.abort()
        # Shutdown on parent side for proper state
        # (like _is_shutdown flag must be False when shutdown is finished)
        super().shutdown()
        logger.debug('Network connection closed')


class RemoteClientProtocol(RemoteProtocolBase):

    def __init__(self, config, websocket):
        super(RemoteClientProtocol, self).__init__(websocket)
        self.send_bus_request(config)
        event = self.recv(5)
        if event is None:
            raise RemoteError("No response from server")
        if not isinstance(event, dict) or event.get("type") != "bus_response":
            raise RemoteError("Invalid response from server")
        self.channel_info = '%s on %s' % (
            event["payload"]["channel_info"], websocket.url)

    def send_bus_request(self, config):
        # "clock": this client's time.monotonic(), against which the server
        # judges the send times of the frames that follow (max_tx_age).
        self.send("bus_request", {"config": config, "clock": time.monotonic()})

    def send_periodic_start(self, msg: can.Message, period: float, duration: float):
        msg_payload = {
            "arbitration_id": msg.arbitration_id,
            "is_extended_id": msg.is_extended_id,
            "is_remote_frame": msg.is_remote_frame,
            "is_error_frame": msg.is_error_frame,
            "is_fd": msg.is_fd,
            "bitrate_switch": msg.bitrate_switch,
            "dlc": msg.dlc,
            "data": list(msg.data),
        }
        payload = {
            "period": period,
            "duration": duration,
            "msg": msg_payload,
            "clock": time.monotonic(),  # send time, see send_bus_request
        }
        self.send("periodic_start", payload)

    def send_periodic_stop(self, arbitration_id):
        self.send("periodic_stop", arbitration_id)

    def arm_safety(self, config, timeout):
        """Arm safety callbacks and wait for the server's answer.

        Frames the server forwards meanwhile are dropped: the bus is not in
        use until this returns.

        :return: the server's ``safety_status`` payload
        :raises RemoteError: when the server refuses them or does not answer
        """
        self.send("safety_arm", config.to_payload())
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise RemoteError("no answer to safety_arm from the server")
            event = self.recv(remaining)
            if isinstance(event, dict) and event.get("type") == "safety_status":
                status = event.get("payload") or {}
                if not status.get("armed"):
                    raise RemoteError("safety callbacks %s" % (
                        status.get("reason") or "refused"))
                return status


class CyclicSendTask(can.broadcastmanager.LimitedDurationCyclicSendTaskABC,
                     can.broadcastmanager.RestartableCyclicTaskABC,
                     can.broadcastmanager.ModifiableCyclicTaskABC):
    """A periodic transmission run by the server's bus."""

    def __init__(self, bus, messages, period, duration=None):
        """
        :param bus: The remote connection to use.
        :param message: The message to be sent periodically.
        :param period: The rate in seconds at which to send the message.
        """
        assert isinstance(bus, RemoteBus)
        self.bus = bus
        super(CyclicSendTask, self).__init__(messages, period, duration)

    def start(self):
        """Start (or restart) the task on the server.

        :raises can.CanOperationError: while disconnected
        """
        protocol = self.bus._protocol()
        for msg in self.messages:
            protocol.send_periodic_start(msg, self.period, self.duration)

    def stop(self):
        """Stop the task; a no-op while disconnected (the server has already)."""
        if not self.bus.is_connected:
            return
        for msg in self.messages:
            try:
                self.bus.remote_protocol.send_periodic_stop(msg.arbitration_id)
            except OSError:
                pass  # the connection dropped: the server stops it anyway

    def modify_data(self, messages):
        """Change the data sent, without restarting the period."""
        super().modify_data(messages)
        # The server modifies its existing task when the ID is already running.
        self.start()
