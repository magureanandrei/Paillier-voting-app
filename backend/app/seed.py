"""Creates demo accounts: one clerk and a number of members.

Run from the backend folder:   python -m app.seed
Safe to run more than once (existing emails are skipped).

These are DEMO credentials. Override them with SEED_CLERK_PASSWORD / SEED_MEMBER_PASSWORD.
"""

import os
import sys

from sqlalchemy import select

from .db import init_db, make_engine, make_session_factory
from .members import create_member
from .models import ROLE_CLERK, ROLE_MEMBER, Member

NAMES = [
    "Ana Popescu", "Mihai Ionescu", "Elena Dumitru", "Andrei Stan", "Maria Georgescu",
    "Radu Constantin", "Ioana Marin", "Vlad Toma", "Cristina Neagu", "Dan Rusu",
    "Laura Barbu", "Sorin Matei",
]


def seed(db, member_count: int = 10, clerk_password: str | None = None, member_password: str | None = None):
    clerk_password = clerk_password or os.environ.get("SEED_CLERK_PASSWORD", "clerk-demo-pw")
    member_password = member_password or os.environ.get("SEED_MEMBER_PASSWORD", "member-demo-pw")
    created = []

    def ensure(name, email, password, role):
        if db.scalar(select(Member).where(Member.email == email)) is None:
            create_member(db, name=name, email=email, password=password, role=role)
            created.append(email)

    ensure("Clerk of the House", "clerk@demo.ro", clerk_password, ROLE_CLERK)
    for i in range(member_count):
        ensure(NAMES[i % len(NAMES)], f"member{i + 1}@demo.ro", member_password, ROLE_MEMBER)
    return created


def main() -> None:
    engine = make_engine(os.environ.get("DATABASE_URL", "sqlite:///./voting.db"))
    init_db(engine)
    with make_session_factory(engine)() as db:
        created = seed(db)
    print(f"Created {len(created)} accounts.")
    print("Clerk:   clerk@demo.ro   (password: SEED_CLERK_PASSWORD or 'clerk-demo-pw')")
    print("Members: member1@demo.ro ... member10@demo.ro   (password: SEED_MEMBER_PASSWORD or 'member-demo-pw')")


if __name__ == "__main__":
    sys.exit(main())