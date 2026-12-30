"""Database tables.

The anonymity rule lives in the schema:

  vote_records  (motion_id, member_id)   WHO has voted      - no ballot reference
  ballots       (id, motion_id, ...)     WHAT was submitted - no member reference

Neither table has a timestamp or an auto-increment id, so nothing in the database
links a person to a ballot. Ballots get a random id and are always read in shuffled
order (see voting.py).
"""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import JSON, Boolean, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from .db import Base

ROLE_MEMBER = "member"
ROLE_CLERK = "clerk"

STATUS_DRAFT = "draft"
STATUS_OPEN = "open"
STATUS_CLOSED = "closed"
STATUS_TALLIED = "tallied"


def _now() -> datetime:
    return datetime.now(timezone.utc)


class Member(Base):
    __tablename__ = "members"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(120))
    email: Mapped[str] = mapped_column(String(255), unique=True)
    password_hash: Mapped[str] = mapped_column(String(255), default="")
    role: Mapped[str] = mapped_column(String(20), default=ROLE_MEMBER)
    active: Mapped[bool] = mapped_column(Boolean, default=True)


class Sitting(Base):
    """One parliamentary session (a day of votes)."""

    __tablename__ = "sittings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    title: Mapped[str] = mapped_column(String(200))
    require_presence: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class Presence(Base):
    """Members who checked in to a sitting (used for quorum and voting rights)."""

    __tablename__ = "presence"

    sitting_id: Mapped[int] = mapped_column(ForeignKey("sittings.id"), primary_key=True)
    member_id: Mapped[int] = mapped_column(ForeignKey("members.id"), primary_key=True)


class Motion(Base):
    """One agenda item that members vote on."""

    __tablename__ = "motions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    sitting_id: Mapped[int] = mapped_column(ForeignKey("sittings.id"))
    position: Mapped[int] = mapped_column(Integer, default=0)
    title: Mapped[str] = mapped_column(String(200))
    description: Mapped[str] = mapped_column(Text, default="")
    options: Mapped[list] = mapped_column(JSON)  # e.g. ["For", "Against", "Abstain"]
    rule: Mapped[str] = mapped_column(String(30), default="simple_majority")
    status: Mapped[str] = mapped_column(String(20), default=STATUS_DRAFT)
    public_key_n: Mapped[str] = mapped_column(Text)  # hex; the private key is NOT stored
    results: Mapped[dict | None] = mapped_column(JSON, nullable=True)


class VoteRecord(Base):
    """Says that a member has voted on a motion. Deliberately holds no ballot data."""

    __tablename__ = "vote_records"

    motion_id: Mapped[int] = mapped_column(ForeignKey("motions.id"), primary_key=True)
    member_id: Mapped[int] = mapped_column(ForeignKey("members.id"), primary_key=True)


class Ballot(Base):
    """An encrypted ballot. Deliberately holds no member id and no timestamp."""

    __tablename__ = "ballots"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)  # random uuid4
    motion_id: Mapped[int] = mapped_column(ForeignKey("motions.id"))
    ciphertexts: Mapped[list] = mapped_column(JSON)  # one hex string per option
    receipt: Mapped[str] = mapped_column(String(64))  # sha256 of the ciphertexts