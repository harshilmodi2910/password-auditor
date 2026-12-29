"""Command line entry point.

Run with:  python -m auditor [options]
"""

import argparse
import errno
import getpass
import sys
import threading
import webbrowser

from . import __version__
from .hash_check import ALGORITHMS, check_hash
from .report import format_hash_report, format_json, format_password_report
from .server import LOCAL_ADDRESS, make_server
from .strength import check_password, load_wordlist

PASSWORD_ARG_WARNING = (
    "warning: a password given with --password can end up in your shell history "
    "and in the process list. Use --prompt or --stdin if that matters."
)

DEFAULT_PORT = 8765


def _port(text):
    port = int(text)
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("must be from 1 to 65535")
    return port


def build_parser():
    parser = argparse.ArgumentParser(
        prog="auditor",
        description=(
            "Estimate password strength and flag weak hash algorithms. "
            "This is an estimator, not a cracking tool."
        ),
        epilog=(
            "With no options at all the tool asks for a password at a hidden prompt. "
            "With only --hash it checks the hash and does not ask for a password."
        ),
    )
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--password", metavar="PW",
                        help="check this password (visible in shell history, see warning)")
    source.add_argument("--prompt", action="store_true",
                        help="read the password from a hidden prompt")
    source.add_argument("--stdin", action="store_true",
                        help="read the password from the first line of standard input")

    parser.add_argument("--hash", dest="hash_value", metavar="HASH",
                        help="check whether this hash's algorithm is weak")
    parser.add_argument("--algorithm", metavar="NAME",
                        help="algorithm of --hash, instead of detecting it. "
                             "One of: " + ", ".join(sorted(ALGORITHMS)))
    parser.add_argument("--wordlist", metavar="FILE",
                        help="common password list to use instead of the bundled one "
                             "(one password per line)")
    parser.add_argument("--json", action="store_true", help="print JSON instead of text")
    parser.add_argument("--serve", action="store_true",
                        help="start a local web page with the same checks")
    # no default here, so that main() can tell when it was given without --serve
    parser.add_argument("--port", type=_port, metavar="N",
                        help=f"port for --serve (default {DEFAULT_PORT})")
    parser.add_argument("--no-browser", action="store_true",
                        help="with --serve, don't open the page in a browser")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def _get_password(args):
    """Return the password to check, or None if only a hash was asked for."""
    if args.password is not None:
        print(PASSWORD_ARG_WARNING, file=sys.stderr)
        return args.password
    if args.stdin:
        line = sys.stdin.readline()
        return line.rstrip("\r\n")
    if args.prompt or args.hash_value is None:
        return getpass.getpass("Password: ")
    return None


def _check_serve_options(parser, args):
    if not args.serve:
        if args.port is not None or args.no_browser:
            parser.error("--port and --no-browser only make sense together with --serve")
        return
    clashes = {
        "--password": args.password is not None,
        "--prompt": args.prompt,
        "--stdin": args.stdin,
        "--hash": args.hash_value is not None,
        "--algorithm": args.algorithm is not None,
        "--json": args.json,
    }
    for option, given in clashes.items():
        if given:
            parser.error(f"--serve cannot be combined with {option}")


def _serve(args):
    port = DEFAULT_PORT if args.port is None else args.port
    try:
        server = make_server(LOCAL_ADDRESS, port, args.wordlist)
    except OSError as err:
        if err.errno == errno.EADDRINUSE:
            print(f"error: port {port} is already in use, "
                  "try --port with a different number", file=sys.stderr)
        else:
            print(f"error: {err}", file=sys.stderr)
        return 2

    url = f"http://{LOCAL_ADDRESS}:{port}"
    try:
        print(f"Web UI running at {url} (Ctrl+C to stop)", flush=True)
        if not args.no_browser:
            # in a thread because a text browser would block here, waiting for
            # a page that is not being served yet
            threading.Thread(target=webbrowser.open, args=(url,), daemon=True).start()
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)

    _check_serve_options(parser, args)
    if args.serve:
        return _serve(args)

    if args.algorithm and not args.hash_value:
        parser.error("--algorithm only makes sense together with --hash")

    password_result = None
    hash_result = None

    try:
        password = _get_password(args)
        if password is not None:
            words = load_wordlist(args.wordlist)
            password_result = check_password(password, words)
        if args.hash_value is not None:
            hash_result = check_hash(args.hash_value, args.algorithm)
    except (OSError, ValueError) as err:
        print(f"error: {err}", file=sys.stderr)
        return 2
    except (EOFError, KeyboardInterrupt):
        print("error: no input", file=sys.stderr)
        return 2

    if args.json:
        print(format_json(password_result, hash_result))
    else:
        parts = []
        if password_result is not None:
            parts.append(format_password_report(password_result))
        if hash_result is not None:
            parts.append(format_hash_report(hash_result))
        print("\n\n".join(parts))
    return 0


if __name__ == "__main__":
    sys.exit(main())
