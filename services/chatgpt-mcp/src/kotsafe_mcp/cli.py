"""Local operator administration only. Never expose these commands as HTTP endpoints."""
import argparse
import json

from .config import Config
from .contracts import CAPABILITIES
from .store import Store


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("enable-owner", "disable-owner"):
        p = sub.add_parser(name)
        p.add_argument("subject", help="Exact immutable OAuth sub; never an unverified email")
        if name == "enable-owner": p.add_argument("--firebase-uid", required=True, help="Verified existing KotSafe account UID")
    p = sub.add_parser("pair-device")
    p.add_argument("subject")
    p.add_argument("name")
    p.add_argument("--capabilities", required=True, help="Comma-separated explicit grant categories")
    p = sub.add_parser("set-grant")
    p.add_argument("subject")
    p.add_argument("device")
    p.add_argument("--capabilities", required=True)
    p = sub.add_parser("revoke-device")
    p.add_argument("device")
    p = sub.add_parser("revoke-token")
    p.add_argument("jti")
    p.add_argument("expires", type=int)
    sub.add_parser("prune")
    p = sub.add_parser("set-admin")
    p.add_argument("subject", help="Verified Firebase/OAuth subject UID")
    p.add_argument("--revoke", action="store_true", help="Revoke admin access instead of granting")
    args = parser.parse_args()
    store = Store(Config.from_env().database)
    try:
        if args.command.endswith("owner"):
            store.set_owner(args.subject, args.command == "enable-owner", getattr(args, "firebase_uid", None))
        elif args.command in ("pair-device", "set-grant"):
            caps = {x.strip() for x in args.capabilities.split(",") if x.strip()}
            if not caps <= CAPABILITIES:
                parser.error("Unknown capability; see README")
            if args.command == "pair-device":
                # Intentional one-time operator output; do not retain in shared logs.
                print(json.dumps(store.pair(args.subject, args.name, caps)))
            else:
                store.set_grant(args.subject, args.device, caps)
        elif args.command == "revoke-device":
            store.disconnect(args.device)
        elif args.command == "revoke-token":
            store.revoke_token(args.jti, args.expires)
        elif args.command == "set-admin":
            store.set_admin(args.subject, not args.revoke)
        else:
            store.prune()
    finally:
        store.close()
