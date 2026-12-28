"""Contributor roles, for the server operator only: no HTTP route sets one.

    python -m app.contributor_admin find <code>
    python -m app.contributor_admin set-role <username or code> contributor|moderator|blocked

`find` names the account behind the code stored with a report. A blocked account can no longer send reports
or votes; its journal is untouched.
"""

import argparse
import re
import sys

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.config import Settings
from app.contributors import contributor_code
from app.db import make_engine
from app.models import CONTRIBUTOR_ROLES, Account

_CODE = re.compile(r"[0-9a-f]{32}")


def _find(db: Session, who: str, secret: str) -> Account | None:
    # Codes first: someone could register another person's code as a username, to be found in their place.
    if _CODE.fullmatch(who):
        match = next((i for i in db.scalars(select(Account.id)) if contributor_code(secret, i) == who), None)
        if match:
            return db.get(Account, match)
    return db.scalar(select(Account).where(Account.username == who.strip().lower()))


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m app.contributor_admin", description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("find", help="name the account behind a code").add_argument("who")
    set_role = commands.add_parser("set-role", help="change an account's role")
    set_role.add_argument("who", help="username or contributor code")
    set_role.add_argument("role", choices=CONTRIBUTOR_ROLES)
    return parser


def run(argv: list[str], db: Session, secret: str) -> int:
    args = _parser().parse_args(argv)
    account = _find(db, args.who, secret)
    if account is None:
        print("no such account", file=sys.stderr)
        return 1
    if args.command == "set-role":
        account.contributor_role = args.role
        db.commit()
    print(f"{account.username or '(account without a username)'}: {account.contributor_role}")
    return 0


def main() -> int:
    settings = Settings()
    if not settings.contributor_secret:
        print("VAULT_CONTRIBUTOR_SECRET is not set: contributor tokens are off", file=sys.stderr)
        return 1
    with sessionmaker(make_engine(settings.database_url))() as db:
        return run(sys.argv[1:], db, settings.contributor_secret)


if __name__ == "__main__":
    sys.exit(main())
