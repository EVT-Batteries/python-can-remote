"""Safety callbacks: watchdogs a client arms on the server (EVT).

A client that drives equipment through the server (a battery test bench
holding a BMS's contactors closed) can give the server, when it connects, what
to do if it is lost: one watchdog per interface of the server, each with a
timeout and a *safe shutdown sequence* of frames the server then sends itself.

* ``link``: nothing heard from the client that armed the callbacks (no frame,
  ping or pong) for ``timeout`` seconds, its connection open or not. A
  ``timeout`` must be at least two of the server's keepalive periods, since a
  live client answers each ping.
* ``can``: nothing received from the CAN adapter for ``timeout`` seconds (a
  pulled CAN cable, a dead adapter, a node that went silent).

When a watchdog fires, the server stops the periodic tasks of the client that
armed it, sends the sequence, tells every client (an error event starting
``safety:``), and refuses the sequence's IDs from every client, so nothing
fights it on the bus. The sequence runs until a client arms the callbacks again
(it takes over) or the one that armed them disarms them; a step with a
``duration`` ends by itself.

Limits: one client owns the callbacks at a time; every frame of a sequence must
be allowed by the server's allowlist when it is armed (a read-only server
refuses every arming); a watchdog fires once per arming.

Protocol (JSON events, after the bus request)::

    client -> {"type": "safety_arm", "payload": {"watchdogs": {
                  "link": {"timeout": 2.0, "sequence": [
                      {"msg": {...as periodic_start...}, "period": 0.1}]},
                  "can": {...}}}}
    server -> {"type": "safety_status", "payload": {"armed": true, ...}}
    client -> {"type": "safety_disarm", "payload": null}
    server -> {"type": "safety_status", "payload": {"armed": false, ...}}

A step is ``{"msg", "period", "delay", "duration"}``: ``period`` in seconds
(absent or null: sent once), ``delay`` after the watchdog fires (default 0),
``duration`` after its start (absent or null: until stopped).
"""

import logging
import math
import threading
import time

import can

logger = logging.getLogger(__name__)

LINK = "link"
CAN = "can"
WATCHDOGS = (LINK, CAN)
#: Steps a sequence may have; periods and delays below these are refused.
MAX_STEPS = 16
MIN_PERIOD = 0.01
#: Seconds between the watch thread's checks.
POLL = 0.02
#: Seconds between repeated warnings about a sequence frame the bus refuses.
SEND_WARN_EVERY = 5.0
FIRED_TEXT = ("safety: %s watchdog fired (%.2f s without %s); the server sends "
              "its safe shutdown sequence until a client arms the callbacks "
              "again")
BLOCKED_TEXT = ("refused: %s ID 0x%X: the server's safe shutdown sequence "
                "sends it (%s watchdog fired); arm the callbacks again to "
                "take over")
UNARMED_TEXT = ("refused: %s ID 0x%X: this server needs safety callbacks "
                "armed before a client transmits")


class SafetyConfigError(ValueError):
    """A safety configuration the server refuses (the text says why)."""


def _real(value, what, minimum=None):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise SafetyConfigError("%s must be a number" % what)
    value = float(value)
    if not math.isfinite(value):
        raise SafetyConfigError("%s must be finite" % what)
    if minimum is not None and value < minimum:
        raise SafetyConfigError("%s must be at least %g" % (what, minimum))
    return value


def _optional(value, what, minimum):
    return None if value is None else _real(value, what, minimum)


def message_payload(msg):
    """A frame as the protocol carries it (as in periodic_start)."""
    return {
        "arbitration_id": msg.arbitration_id,
        "is_extended_id": msg.is_extended_id,
        "is_remote_frame": msg.is_remote_frame,
        "is_fd": msg.is_fd,
        "bitrate_switch": msg.bitrate_switch,
        "dlc": msg.dlc,
        "data": list(msg.data),
    }


def _message(payload, what):
    if not isinstance(payload, dict):
        raise SafetyConfigError("%s: msg must be an object" % what)
    known = {"arbitration_id", "is_extended_id", "is_remote_frame", "is_fd",
             "bitrate_switch", "dlc", "data"}
    unknown = set(payload) - known
    if unknown:
        raise SafetyConfigError("%s: msg has unknown keys %s"
                                % (what, sorted(unknown)))
    data = payload.get("data", [])
    if (not isinstance(data, list) or
            not all(isinstance(b, int) and not isinstance(b, bool) and
                    0 <= b <= 255 for b in data)):
        raise SafetyConfigError("%s: msg data must be a list of bytes" % what)
    arb = payload.get("arbitration_id")
    if isinstance(arb, bool) or not isinstance(arb, int):
        raise SafetyConfigError("%s: msg arbitration_id must be an integer"
                                % what)
    try:
        return can.Message(
            arbitration_id=arb,
            is_extended_id=bool(payload.get("is_extended_id", True)),
            is_remote_frame=bool(payload.get("is_remote_frame", False)),
            is_fd=bool(payload.get("is_fd", False)),
            bitrate_switch=bool(payload.get("bitrate_switch", False)),
            dlc=payload.get("dlc"),
            data=bytes(data),
            check=True,
        )
    except (TypeError, ValueError) as exc:
        raise SafetyConfigError("%s: msg is not a valid frame: %s"
                                % (what, exc)) from None


class SafetyStep(object):
    """One frame of a safe shutdown sequence."""

    def __init__(self, msg, period=None, delay=0.0, duration=None):
        """
        :param can.Message msg: The frame.
        :param float period: Seconds between copies; None sends it once.
        :param float delay: Seconds after the watchdog fires to start.
        :param float duration: Seconds to keep sending; None until stopped.
        """
        self.msg = msg
        self.period = period
        self.delay = delay
        self.duration = duration

    @classmethod
    def from_payload(cls, payload, what="step"):
        if not isinstance(payload, dict):
            raise SafetyConfigError("%s must be an object" % what)
        unknown = set(payload) - {"msg", "period", "delay", "duration"}
        if unknown:
            raise SafetyConfigError("%s has unknown keys %s"
                                    % (what, sorted(unknown)))
        return cls(
            _message(payload.get("msg"), what),
            period=_optional(payload.get("period"), what + " period",
                             MIN_PERIOD),
            delay=_real(payload.get("delay", 0.0), what + " delay", 0.0),
            duration=_optional(payload.get("duration"), what + " duration",
                               0.0),
        )

    def to_payload(self):
        return {"msg": message_payload(self.msg), "period": self.period,
                "delay": self.delay, "duration": self.duration}

    def __repr__(self):
        return ("SafetyStep(0x%X %s, period=%r, delay=%r, duration=%r)"
                % (self.msg.arbitration_id, bytes(self.msg.data).hex(),
                   self.period, self.delay, self.duration))


class Watchdog(object):
    """A timeout on one of the server's interfaces and what it then sends."""

    def __init__(self, timeout, sequence):
        self.timeout = timeout
        self.sequence = list(sequence)

    @classmethod
    def from_payload(cls, name, payload):
        if not isinstance(payload, dict):
            raise SafetyConfigError("%s watchdog must be an object" % name)
        unknown = set(payload) - {"timeout", "sequence"}
        if unknown:
            raise SafetyConfigError("%s watchdog has unknown keys %s"
                                    % (name, sorted(unknown)))
        timeout = _real(payload.get("timeout"), name + " timeout")
        if timeout <= 0:
            raise SafetyConfigError("%s timeout must be positive" % name)
        steps = payload.get("sequence")
        if not isinstance(steps, list) or not steps:
            raise SafetyConfigError("%s sequence must be a non-empty list"
                                    % name)
        if len(steps) > MAX_STEPS:
            raise SafetyConfigError("%s sequence has %d steps (at most %d)"
                                    % (name, len(steps), MAX_STEPS))
        return cls(timeout, [
            SafetyStep.from_payload(step, "%s step %d" % (name, i + 1))
            for i, step in enumerate(steps)])

    def to_payload(self):
        return {"timeout": self.timeout,
                "sequence": [step.to_payload() for step in self.sequence]}


class SafetyConfig(object):
    """The watchdogs a client arms: ``link``, ``can`` or both."""

    def __init__(self, link=None, can=None):
        """
        :param Watchdog link: On the network link to this client.
        :param Watchdog can: On the server's CAN adapter.
        """
        if link is None and can is None:
            raise SafetyConfigError("give at least one watchdog")
        self.watchdogs = {}
        if link is not None:
            self.watchdogs[LINK] = link
        if can is not None:
            self.watchdogs[CAN] = can

    @classmethod
    def from_payload(cls, payload):
        if not isinstance(payload, dict):
            raise SafetyConfigError("safety_arm payload must be an object")
        watchdogs = payload.get("watchdogs")
        if not isinstance(watchdogs, dict) or not watchdogs:
            raise SafetyConfigError("give at least one watchdog")
        unknown = set(watchdogs) - set(WATCHDOGS)
        if unknown:
            raise SafetyConfigError("unknown watchdogs %s (known: %s)"
                                    % (sorted(unknown), ", ".join(WATCHDOGS)))
        return cls(**{name: Watchdog.from_payload(name, value)
                      for name, value in watchdogs.items()})

    def to_payload(self):
        return {"watchdogs": {name: dog.to_payload()
                              for name, dog in self.watchdogs.items()}}

    def ids(self):
        """(arbitration_id, is_extended_id) of every frame in a sequence."""
        return {(step.msg.arbitration_id, step.msg.is_extended_id)
                for dog in self.watchdogs.values() for step in dog.sequence}

    def check(self, allowed_ids, keepalive):
        """Raise SafetyConfigError unless the server may run this config.

        :param allowed_ids: The server's allowlist (None: any ID).
        :param float keepalive: The server's ping period, in seconds.
        """
        link = self.watchdogs.get(LINK)
        if link is not None and link.timeout < 2 * keepalive:
            raise SafetyConfigError(
                "link timeout %.3f s is under two keepalive periods (%.3f s)"
                % (link.timeout, 2 * keepalive))
        for name, dog in self.watchdogs.items():
            for step in dog.sequence:
                msg = step.msg
                if (allowed_ids is not None and
                        not allowed_ids.allows(msg.arbitration_id,
                                               msg.is_extended_id)):
                    raise SafetyConfigError(
                        "%s sequence: ID 0x%X is not in the server's allowlist"
                        % (name, msg.arbitration_id))


class SafetySequence(object):
    """Sends a watchdog's steps from a thread until stopped or done."""

    def __init__(self, steps, send, name="sequence", clock=time.monotonic):
        """
        :param steps: The :class:`SafetyStep` list.
        :param send: Called with each frame; may raise can.CanError.
        """
        self.steps = list(steps)
        self._send = send
        self._clock = clock
        self.name = name
        #: Frames sent, and sends the bus refused.
        self.sent = 0
        self.failed = 0
        self._stop = threading.Event()
        self._thread = threading.Thread(
            target=self._run, name="can-remote-safety-" + name, daemon=True)

    def start(self):
        self._thread.start()

    def stop(self, timeout=2.0):
        self._stop.set()
        if self._thread.is_alive() and \
                self._thread is not threading.current_thread():
            self._thread.join(timeout)

    @property
    def running(self):
        return self._thread.is_alive()

    def _run(self):
        t0 = self._clock()
        # Per step: next send time, and the end (None: until stopped).
        due = [t0 + step.delay for step in self.steps]
        ends = [None if step.duration is None else t0 + step.delay + step.duration
                for step in self.steps]
        warned_at = None
        while not self._stop.is_set():
            now = self._clock()
            pending = [i for i, at in enumerate(due) if at is not None]
            if not pending:
                return
            for i in pending:
                step = self.steps[i]
                if ends[i] is not None and now >= ends[i]:
                    due[i] = None
                    continue
                if now < due[i]:
                    continue
                try:
                    self._send(_fresh(step.msg))
                    self.sent += 1
                except can.CanError as exc:
                    self.failed += 1
                    if warned_at is None or now - warned_at >= SEND_WARN_EVERY:
                        warned_at = now
                        logger.warning("Safety %s: the bus refused 0x%X: %s",
                                       self.name, step.msg.arbitration_id, exc)
                if step.period is None:
                    due[i] = None
                else:
                    # Keep the period: count from the deadline, not from now,
                    # unless the sender fell a whole period behind.
                    due[i] += step.period
                    if due[i] <= now:
                        due[i] = now + step.period
            waits = [at for at in due if at is not None]
            if not waits:
                return
            self._stop.wait(max(0.0, min(waits) - self._clock()))


def _fresh(msg):
    """A new copy of a sequence frame, stamped now."""
    return can.Message(
        timestamp=time.time(),
        arbitration_id=msg.arbitration_id,
        is_extended_id=msg.is_extended_id,
        is_remote_frame=msg.is_remote_frame,
        is_fd=msg.is_fd,
        bitrate_switch=msg.bitrate_switch,
        dlc=msg.dlc,
        data=bytes(msg.data),
        check=False,
    )


class SafetyWatch(object):
    """The server's side: who armed the callbacks, the watchdogs, the sequence.

    Sessions call :meth:`arm`, :meth:`disarm` and :meth:`blocks`; a thread
    checks the watchdogs every ``POLL`` seconds.
    """

    def __init__(self, shared_bus, allowed_ids=None, keepalive=1.0,
                 clock=time.monotonic, poll=POLL):
        self.shared_bus = shared_bus
        self.allowed_ids = allowed_ids
        self.keepalive = keepalive
        self._clock = clock
        self._poll = poll
        self._lock = threading.RLock()
        self.owner = None
        self.config = None
        #: The watchdog that fired since the last arming, or None.
        self.fired = None
        self.sequence = None
        self._blocked = set()
        # When the callbacks were armed: a watchdog counts from then at the
        # earliest, so arming never fires one at once.
        self._armed_at = 0.0
        self._running = True
        self._thread = threading.Thread(
            target=self._watch, name="can-remote-safety-watch", daemon=True)
        self._thread.start()

    # ------------------------------------------------------- from a session

    def arm(self, session, payload):
        """Arm ``session``'s callbacks; returns the status to send it.

        A running sequence stops: the client takes over.
        """
        try:
            config = SafetyConfig.from_payload(payload)
            config.check(self.allowed_ids, self.keepalive)
        except SafetyConfigError as exc:
            logger.warning("%s: safety callbacks refused: %s", session.name, exc)
            return self._status(False, "refused: %s" % exc)
        with self._lock:
            owner = self.owner
            if (owner is not None and owner is not session and
                    owner.running and self.fired is None):
                text = ("refused: %s owns the safety callbacks"
                        % getattr(owner, "name", "another client"))
                logger.warning("%s: safety callbacks %s", session.name, text)
                return self._status(False, text)
            self._stop_sequence("%s armed the callbacks" % session.name)
            self.owner = session
            self.config = config
            self.fired = None
            self._armed_at = self._clock()
        logger.info("%s armed safety callbacks: %s", session.name,
                    _describe(config))
        return self.status()

    def disarm(self, session):
        """Disarm, when ``session`` owns the callbacks; returns its status."""
        with self._lock:
            if self.owner is not session:
                return self._status(False, "not armed by this client")
            self._stop_sequence("%s disarmed the callbacks" % session.name)
            self.owner = None
            self.config = None
            self.fired = None
        logger.info("%s disarmed its safety callbacks", session.name)
        return self.status()

    def owns(self, session):
        with self._lock:
            return self.owner is session and self.config is not None

    def blocks(self, msg):
        """The text to refuse ``msg`` with while a sequence sends its ID."""
        with self._lock:
            if (msg.arbitration_id, msg.is_extended_id) in self._blocked:
                kind = "extended" if msg.is_extended_id else "standard"
                return BLOCKED_TEXT % (kind, msg.arbitration_id, self.fired)
        return None

    def status(self):
        with self._lock:
            armed = self.config is not None
            return {
                "armed": armed,
                "fired": self.fired,
                "watchdogs": ({name: dog.timeout for name, dog in
                               self.config.watchdogs.items()} if armed else {}),
                "reason": "",
            }

    def _status(self, armed, reason):
        status = self.status()
        status["armed"] = armed and status["armed"]
        status["reason"] = reason
        return status

    # -------------------------------------------------------------- watching

    def silence(self, name, now):
        """Seconds the watchdog ``name`` has been without its input."""
        if name == LINK:
            last = self.owner._ws.last_rx
        else:
            last = self.shared_bus.last_rx
        return now - max(last, self._armed_at)

    def _watch(self):
        while self._running:
            time.sleep(self._poll)
            with self._lock:
                if self.config is None or self.fired is not None:
                    continue
                now = self._clock()
                for name, dog in self.config.watchdogs.items():
                    silent = self.silence(name, now)
                    if silent >= dog.timeout:
                        self._fire(name, dog, silent)
                        break

    def _fire(self, name, dog, silent):
        """Under the lock: stop the owner's tasks, start the sequence, tell
        every client."""
        self.fired = name
        owner = self.owner
        what = "the client" if name == LINK else "a frame from the adapter"
        text = FIRED_TEXT % (name, silent, what)
        logger.error("Safety: %s (armed by %s)", text,
                     getattr(owner, "name", "?"))
        if owner is not None:
            try:
                owner.stop_tasks()
            except Exception:
                logger.exception("Safety: stopping the owner's tasks failed")
        self._blocked = {(s.msg.arbitration_id, s.msg.is_extended_id)
                         for s in dog.sequence}
        self.sequence = SafetySequence(
            dog.sequence, lambda msg: self.shared_bus.send(msg, origin=None),
            name=name, clock=self._clock)
        self.sequence.start()
        self.shared_bus.deliver_error(text)
        if name == LINK and owner is not None:
            # The link is gone or too slow: drop the connection, so nothing it
            # still holds reaches the bus; the client reconnects to take over.
            owner.abort()

    def _stop_sequence(self, why):
        """Under the lock: stop a running sequence and its blocked IDs."""
        sequence, self.sequence = self.sequence, None
        self._blocked = set()
        if sequence is not None:
            sequence.stop()
            logger.info("Safety: sequence stopped after %d frame(s): %s",
                        sequence.sent, why)

    def close(self):
        """Stop watching and any running sequence."""
        self._running = False
        with self._lock:
            self._stop_sequence("the server closed")
        if self._thread is not threading.current_thread():
            self._thread.join(2.0)


def _describe(config):
    parts = []
    for name, dog in config.watchdogs.items():
        ids = ", ".join("0x%X" % s.msg.arbitration_id for s in dog.sequence)
        parts.append("%s %.2f s -> %s" % (name, dog.timeout, ids))
    return "; ".join(parts)
