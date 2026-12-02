#!/usr/bin/env python
"""python -m can_remote: serve one CAN adapter on the network.

    python -m can_remote -i pcan -c PCAN_USBBUS1 -b 500000 --allow 0x200,0x201
"""
import argparse
import ipaddress
import logging
import os
import sys
try:
    import ssl
except ImportError:
    ssl = None
import can
from .server import RemoteServer, DEFAULT_CLIENT_TIMEOUT
from .idfilter import IdFilter, IdFilterError
from . import DEFAULT_PORT

TOKEN_ENV = "CAN_REMOTE_TOKEN"


def is_loopback(host):
    """True when host only accepts connections from this PC."""
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False  # a host name: assume it is reachable from elsewhere


def build_parser():
    parser = argparse.ArgumentParser("python -m can_remote",
                                     description="Remote CAN server")

    parser.add_argument('-v', action='count', dest="verbosity",
                        help='''How much information do you want to see at the command line?
                        You can add several of these e.g., -vv is DEBUG''', default=3)

    parser.add_argument('-c', '--channel', help='''Most backend interfaces require some sort of channel.
    For example with the serial interface the channel might be a rfcomm device: "/dev/rfcomm0"
    With the socketcan interfaces valid channel examples include: "can0", "vcan0".
    The server will only serve this channel. Start additional servers at different
    ports to share more channels.''')

    parser.add_argument('-i', '--interface',
                        help='''Specify the backend CAN interface to use. If left blank,
                        fall back to reading from configuration files.''',
                        choices=sorted(can.VALID_INTERFACES))

    parser.add_argument('-b', '--bitrate', type=int,
                        help='''Force to use a specific bitrate.
                        This will override any requested bitrate by the clients.''')

    parser.add_argument('--data-bitrate', type=int,
                        help='''Force to use a specific bitrate for data segment.
                        This will override any requested data bitrate by the clients.''')

    parser.add_argument('--fd', action=argparse.BooleanOptionalAction,
                        help='''Force setting of CAN-FD enablement.
                        This will override any requested FD setting by the clients.''')

    parser.add_argument('-H', '--host',
                        help='''Address to listen on (default 127.0.0.1: this PC
                        only). Give one interface's address to serve that
                        network; 0.0.0.0 listens on all of them. A non-local
                        address needs --token (or $%s) or --no-auth.''' % TOKEN_ENV,
                        default='127.0.0.1')

    parser.add_argument('-p', '--port', type=int,
                        help='''TCP port to listen on (default %d).''' % DEFAULT_PORT,
                        default=DEFAULT_PORT)

    auth = parser.add_argument_group("who may connect")
    auth.add_argument('--token', help='''Shared secret clients must present
                      (Authorization: Bearer). Prefer $%s or --token-file:
                      a command line is visible to other users.''' % TOKEN_ENV)
    auth.add_argument('--token-file', help='File holding the token (first line)')
    auth.add_argument('--no-auth', action='store_true',
                      help='Accept any client on a non-local address (not advised)')

    tx = parser.add_argument_group(
        "what clients may transmit (default: any ID)",
        "IDs are hex with 0x: 0x200, 0x18EF00F9, 0x700-0x7FF, ext:0x100. "
        "--allow and --allow-file combine.")
    tx.add_argument('--allow', action='append', default=[], metavar='IDS',
                    help='Comma-separated IDs or ranges clients may transmit')
    tx.add_argument('--allow-file', action='append', default=[], metavar='FILE',
                    help='File of allowed IDs, one or more per line, # comments')
    tx.add_argument('--read-only', action='store_true',
                    help='Clients may not transmit at all')

    parser.add_argument('--client-timeout', type=float,
                        default=DEFAULT_CLIENT_TIMEOUT,
                        help='''Seconds without hearing from a client before it
                        is dropped and its periodic tasks stopped (default %(default)s)''')
    parser.add_argument('--max-tx-age', type=float,
                        help='''Refuse a client's frame that arrives more than
                        this many seconds after the client sent it, e.g. one
                        held back by a network outage (default: accept any).
                        Clients without send times (upstream, the web page)
                        cannot transmit when set.''')
    parser.add_argument('--max-lag', type=float,
                        help='''Disconnect a client whose oldest queued frame is
                        older than this many seconds (default: only when its
                        queue is full).''')
    parser.add_argument('--require-safety', action='store_true',
                        help='''Refuse frames from a client that has not armed
                        safety callbacks (can_remote.safety).''')

    if ssl is not None:
        parser.add_argument('-C', '--cert',
                            help='SSL certificate in PEM format')

        parser.add_argument('-K', '--key',
                            help='''SSL private key in PEM format
                            (optional if provided in cert file)''')
    return parser


def resolve_token(results, parser):
    if results.token and results.token_file:
        parser.error("give --token or --token-file, not both")
    if results.token_file:
        with open(results.token_file, encoding="utf-8") as f:
            token = f.readline().strip()
        if not token:
            parser.error("%s is empty" % results.token_file)
        return token
    return results.token or os.environ.get(TOKEN_ENV) or None


def resolve_allowlist(results, parser):
    """None (any ID), an empty filter (read-only) or the given IDs."""
    if results.read_only:
        if results.allow or results.allow_file:
            parser.error("--read-only cannot be combined with --allow/--allow-file")
        return IdFilter()
    if not (results.allow or results.allow_file):
        return None
    try:
        allowed = IdFilter.parse(results.allow)
        for path in results.allow_file:
            allowed = allowed + IdFilter.from_file(path)
    except (IdFilterError, OSError) as exc:
        parser.error(str(exc))
    return allowed


def main(argv=None):
    parser = build_parser()
    results = parser.parse_args(argv)

    logging.basicConfig(format='%(asctime)-15s %(levelname)-7s %(message)s',
                        level=logging.DEBUG)
    verbosity = results.verbosity
    logging_level_name = ['critical', 'error', 'warning', 'info', 'debug', 'subdebug'][min(5, verbosity)]
    can.set_logging_level(logging_level_name)

    token = resolve_token(results, parser)
    if not token and not results.no_auth and not is_loopback(results.host):
        parser.error("listening on %s without a token: set $%s, --token-file "
                     "or --token, or pass --no-auth" % (results.host, TOKEN_ENV))
    allowed_ids = resolve_allowlist(results, parser)

    config = {}
    if results.channel:
        config["channel"] = results.channel
    if results.interface:
        config["interface"] = results.interface
    if results.bitrate:
        config["bitrate"] = results.bitrate
    if results.data_bitrate:
        config["data_bitrate"] = results.data_bitrate
    if results.fd:
        config["fd"] = results.fd

    if ssl is not None and results.cert:
        context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        context.load_cert_chain(certfile=results.cert, keyfile=results.key)
    else:
        context = None

    try:
        server = RemoteServer(results.host, results.port, ssl_context=context,
                              allowed_ids=allowed_ids, token=token,
                              client_timeout=results.client_timeout,
                              max_tx_age=results.max_tx_age,
                              max_lag=results.max_lag,
                              require_safety=results.require_safety, **config)
    except (OSError, can.CanError) as exc:
        logging.error("Cannot start: %s", exc)
        return 1
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    logging.info("Closing server")
    server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
