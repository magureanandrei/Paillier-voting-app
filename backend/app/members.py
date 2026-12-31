"""Creating member accounts."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import ROLE_CLERK, ROLE_MEMBER, Member
from .security import hash_password
from .voting import VoteError


def create_member(db: Session, *, name: str, email: str, password: str, role: str = ROLE_MEMBER) -> Member:
    email = email.strip().lower()
    if role not in (ROLE_MEMBER, ROLE_CLERK):
        raise VoteError("bad_role", "role must be 'member' or 'clerk'")
    if len(password) < 8:
        raise VoteError("weak_password", "password must have at least 8 characters")
    if db.scalar(select(Member).where(Member.email == email)) is not None:
        raise VoteError("email_taken", "a member with this email already exists")
    member = Member(name=name.strip(), email=email, password_hash=hash_password(password), role=role)
    db.add(member)
    db.commit()
    return member