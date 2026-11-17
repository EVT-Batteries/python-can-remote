"""Which CAN IDs a network client may transmit through the server.

The server checks every frame a client sends (one-shot or periodic) against an
:class:`IdFilter` before it reaches the bus. A client-side guard is not enough:
anyone who can reach the port can speak the protocol, so the server is the gate.

Entry syntax, one entry per line in a file or comma-separated on the command
line (``#`` starts a comment)::

    0x200                 one ID
    0x18EF00F9            one ID (above 0x7FF, so extended)
    0x700-0x7FF           an inclusive range
    ext:0x100             an extended ID that is numerically below 0x800
    std:0x100-0x1FF       explicit standard range

IDs must be written in hexadecimal with a ``0x`` prefix, so ``100`` cannot be
misread as decimal 100 or hex 0x100. Without a ``std:``/``ext:`` prefix an entry
is standard (11-bit) when all its IDs fit in 11 bits, otherwise extended (29-bit).
A standard entry never allows an extended frame with the same number, and the
other way round: they are different frames on the wire.
"""

from pathlib import Path

STD_MAX = 0x7FF
EXT_MAX = 0x1FFFFFFF


class IdFilterError(ValueError):
    """An allowlist entry could not be parsed."""


def _parse_id(text, entry):
    text = text.strip()
    if not text.lower().startswith("0x"):
        raise IdFilterError(
            "%r: write CAN IDs in hex with a 0x prefix (e.g. 0x%s)" % (entry, text))
    try:
        return int(text, 16)
    except ValueError:
        raise IdFilterError("%r: %r is not a hex number" % (entry, text)) from None


class IdRange(object):
    """An inclusive range of IDs of one kind (standard or extended)."""

    __slots__ = ("start", "end", "extended")

    def __init__(self, start, end, extended):
        self.start = start
        self.end = end
        self.extended = extended

    @classmethod
    def parse(cls, entry):
        text = entry.strip()
        kind = None
        if ":" in text:
            kind, text = (part.strip() for part in text.split(":", 1))
            kind = kind.lower()
            if kind not in ("std", "ext"):
                raise IdFilterError("%r: prefix must be std: or ext:" % entry)
        if "-" in text:
            first, last = text.split("-", 1)
            start, end = _parse_id(first, entry), _parse_id(last, entry)
        else:
            start = end = _parse_id(text, entry)
        if start > end:
            raise IdFilterError("%r: range start is above its end" % entry)
        extended = (end > STD_MAX) if kind is None else (kind == "ext")
        limit = EXT_MAX if extended else STD_MAX
        if end > limit:
            raise IdFilterError(
                "%r: 0x%X is above the %s limit 0x%X" % (
                    entry, end, "extended" if extended else "standard", limit))
        return cls(start, end, extended)

    def contains(self, arbitration_id, is_extended):
        return (bool(is_extended) == self.extended and
                self.start <= arbitration_id <= self.end)

    def __str__(self):
        kind = "ext" if self.extended else "std"
        if self.start == self.end:
            return "%s:0x%X" % (kind, self.start)
        return "%s:0x%X-0x%X" % (kind, self.start, self.end)

    def __eq__(self, other):
        return (isinstance(other, IdRange) and
                (self.start, self.end, self.extended) ==
                (other.start, other.end, other.extended))

    def __repr__(self):
        return "IdRange(%s)" % self


class IdFilter(object):
    """A set of allowed IDs; an empty filter allows nothing (read-only)."""

    def __init__(self, ranges=()):
        self.ranges = list(ranges)

    @classmethod
    def parse(cls, entries):
        """Build a filter from entries; each may hold several, comma-separated.

        :param entries: iterable of strings, e.g. ``["0x200,0x201", "0x18EF00F9"]``
        :raises IdFilterError: on the first entry that does not parse
        """
        ranges = []
        for line in entries:
            line = line.split("#", 1)[0]
            for entry in line.split(","):
                if entry.strip():
                    ranges.append(IdRange.parse(entry))
        return cls(ranges)

    @classmethod
    def from_file(cls, path):
        """Read a filter from a text file (one or more entries per line)."""
        text = Path(path).read_text(encoding="utf-8")
        return cls.parse(text.splitlines())

    def __add__(self, other):
        return IdFilter(self.ranges + other.ranges)

    def allows(self, arbitration_id, is_extended):
        """True when a frame with this ID and kind may be transmitted."""
        return any(r.contains(arbitration_id, is_extended) for r in self.ranges)

    def __len__(self):
        return len(self.ranges)

    def __str__(self):
        return ", ".join(str(r) for r in self.ranges) or "(nothing)"

    def __repr__(self):
        return "IdFilter([%s])" % self
