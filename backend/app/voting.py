"""Voting logic: motion lifecycle, ballot submission and tally.

The server only ever multiplies ciphertexts. The private key is handed to the clerk
when a motion is created and is never stored; it is needed again only at tally time.
"""

from __future__ import annotations

import hashlib
import random
import uuid
from math import gcd

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .models import (
    ROLE_MEMBER,
    STATUS_CLOSED,
    STATUS_DRAFT,
    STATUS_OPEN,
    STATUS_TALLIED,
    Ballot,
    Member,
    Motion,
    Presence,
    Sitting,
    VoteRecord,
)
from .paillier import PrivateKey, PublicKey, generate_keypair

KEY_BITS = 2048


class VoteError(Exception):
    """A rule was broken. `code` is a short machine-readable reason."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


# ---------------------------------------------------------------------------
# Motion lifecycle
# ---------------------------------------------------------------------------


def create_motion(
    db: Session,
    *,
    sitting_id: int,
    title: str,
    options: list[str],
    description: str = "",
    rule: str = "simple_majority",
    position: int = 0,
    key_bits: int = KEY_BITS,
) -> tuple[Motion, PrivateKey]:
    """Create a draft motion with a fresh key pair. The private key is returned, not stored."""
    if len(options) < 2:
        raise VoteError("bad_options", "a motion needs at least two options")
    if db.get(Sitting, sitting_id) is None:
        raise VoteError("no_sitting", "sitting not found")
    public, private = generate_keypair(key_bits)
    motion = Motion(
        sitting_id=sitting_id,
        position=position,
        title=title,
        description=description,
        options=list(options),
        rule=rule,
        status=STATUS_DRAFT,
        public_key_n=format(public.n, "x"),
    )
    db.add(motion)
    db.commit()
    return motion, private


def _get_motion(db: Session, motion_id: int) -> Motion:
    motion = db.get(Motion, motion_id)
    if motion is None:
        raise VoteError("no_motion", "motion not found")
    return motion


def open_motion(db: Session, motion_id: int) -> Motion:
    motion = _get_motion(db, motion_id)
    if motion.status != STATUS_DRAFT:
        raise VoteError("bad_state", f"cannot open a motion that is {motion.status}")
    motion.status = STATUS_OPEN
    db.commit()
    return motion


def close_motion(db: Session, motion_id: int) -> Motion:
    motion = _get_motion(db, motion_id)
    if motion.status != STATUS_OPEN:
        raise VoteError("bad_state", f"cannot close a motion that is {motion.status}")
    motion.status = STATUS_CLOSED
    db.commit()
    return motion


# ---------------------------------------------------------------------------
# Presence
# ---------------------------------------------------------------------------


def check_in(db: Session, *, sitting_id: int, member_id: int) -> None:
    member = db.get(Member, member_id)
    if member is None or not member.active:
        raise VoteError("no_member", "member not found or inactive")
    if member.role != ROLE_MEMBER:
        raise VoteError("not_eligible", "only members check in to a sitting")
    if db.get(Sitting, sitting_id) is None:
        raise VoteError("no_sitting", "sitting not found")
    if db.get(Presence, (sitting_id, member_id)) is None:
        db.add(Presence(sitting_id=sitting_id, member_id=member_id))
        db.commit()


def present_count(db: Session, sitting_id: int) -> int:
    return len(db.scalars(select(Presence).where(Presence.sitting_id == sitting_id)).all())


# ---------------------------------------------------------------------------
# Casting a ballot
# ---------------------------------------------------------------------------


def _parse_ciphertext(value: str, public: PublicKey) -> int:
    try:
        c = int(value, 16)
    except (TypeError, ValueError):
        raise VoteError("bad_ballot", "ciphertexts must be hex strings") from None
    if not 0 < c < public.n_sq or gcd(c, public.n) != 1:
        raise VoteError("bad_ballot", "ciphertext is not a valid Paillier ciphertext")
    return c


def cast_ballot(db: Session, *, member_id: int, motion_id: int, ciphertexts: list[str]) -> str:
    """Record an encrypted ballot. Returns the receipt (a hash of the ciphertexts).

    Two writes happen in ONE transaction, into two tables that are not linked:
    the "has voted" mark and the ballot itself.
    """
    member = db.get(Member, member_id)
    if member is None or not member.active or member.role != ROLE_MEMBER:
        raise VoteError("not_eligible", "only active members can vote")

    motion = _get_motion(db, motion_id)
    if motion.status != STATUS_OPEN:
        raise VoteError("not_open", "this motion is not open for voting")

    sitting = db.get(Sitting, motion.sitting_id)
    if sitting is not None and sitting.require_presence:
        if db.get(Presence, (motion.sitting_id, member_id)) is None:
            raise VoteError("not_present", "check in to the sitting before voting")

    if not isinstance(ciphertexts, list) or len(ciphertexts) != len(motion.options):
        raise VoteError("bad_ballot", "need exactly one ciphertext per option")
    public = PublicKey(n=int(motion.public_key_n, 16))
    normalized = [format(_parse_ciphertext(c, public), "x") for c in ciphertexts]

    receipt = hashlib.sha256("|".join(normalized).encode()).hexdigest()
    try:
        db.add(VoteRecord(motion_id=motion_id, member_id=member_id))
        db.add(
            Ballot(
                id=str(uuid.uuid4()),
                motion_id=motion_id,
                ciphertexts=normalized,
                receipt=receipt,
            )
        )
        db.commit()
    except IntegrityError:
        db.rollback()
        raise VoteError("already_voted", "this member has already voted on this motion") from None
    return receipt


def has_voted(db: Session, *, member_id: int, motion_id: int) -> bool:
    return db.get(VoteRecord, (motion_id, member_id)) is not None


def list_ballots(db: Session, motion_id: int) -> list[Ballot]:
    """All ballots of a motion, in random order (so storage order reveals nothing)."""
    ballots = list(db.scalars(select(Ballot).where(Ballot.motion_id == motion_id)).all())
    random.SystemRandom().shuffle(ballots)
    return ballots


# ---------------------------------------------------------------------------
# Tally
# ---------------------------------------------------------------------------


def tally(db: Session, motion_id: int, private_key: PrivateKey) -> dict:
    """Multiply the ciphertexts per option, then decrypt ONLY the totals.

    No individual ballot is ever decrypted.
    """
    motion = _get_motion(db, motion_id)
    if motion.status != STATUS_CLOSED:
        raise VoteError("bad_state", "close the motion before tallying it")
    public = PublicKey(n=int(motion.public_key_n, 16))
    if private_key.public_key.n != public.n:
        raise VoteError("wrong_key", "this private key does not belong to this motion")
    # A key with the right modulus but wrong lambda/mu would silently produce garbage totals.
    if private_key.decrypt(public.encrypt(7)) != 7:
        raise VoteError("wrong_key", "this private key is invalid and cannot decrypt")

    ballots = list_ballots(db, motion_id)
    totals = []
    for i in range(len(motion.options)):
        combined = public.add_many(int(b.ciphertexts[i], 16) for b in ballots)
        totals.append(private_key.decrypt(combined))

    # Every honest ballot adds exactly 1 across its options. A different sum means someone
    # encrypted something other than a 0/1 vector. Without zero-knowledge proofs we can
    # detect that, but not tell who did it.
    results = {
        "totals": totals,
        "ballot_count": len(ballots),
        "consistent": sum(totals) == len(ballots),
    }
    motion.results = results
    motion.status = STATUS_TALLIED
    db.commit()
    return results
