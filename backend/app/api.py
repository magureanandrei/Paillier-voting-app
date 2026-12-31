"""HTTP API (FastAPI).

Roles:  member = votes,  clerk = runs the sitting (creates motions, opens, closes, tallies).
Errors always look like {"detail": {"code": "...", "message": "..."}}.
"""

import os
import secrets as _secrets
from contextlib import asynccontextmanager
from typing import Literal

from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .db import init_db, make_engine, make_session_factory
from .members import create_member
from .models import (
    ROLE_CLERK,
    ROLE_MEMBER,
    STATUS_CLOSED,
    STATUS_TALLIED,
    Member,
    Motion,
    Presence,
    Sitting,
    VoteRecord,
)
from .paillier import PrivateKey, PublicKey
from .security import DUMMY_HASH, make_token, verify_password, verify_token
from .voting import (
    KEY_BITS,
    VoteError,
    cast_ballot,
    check_in,
    close_motion,
    create_motion,
    has_voted,
    list_ballots,
    open_motion,
    present_count,
    tally,
)

HTTP_STATUS_FOR_CODE = {
    "no_motion": 404,
    "no_sitting": 404,
    "no_member": 404,
    "not_eligible": 403,
    "not_present": 403,
    "not_open": 409,
    "bad_state": 409,
    "already_voted": 409,
    "email_taken": 409,
    "bad_ballot": 422,
    "bad_options": 422,
    "bad_role": 422,
    "weak_password": 422,
    "wrong_key": 400,
}


# ---------------------------------------------------------------------------
# Request bodies
# ---------------------------------------------------------------------------


class LoginIn(BaseModel):
    email: str = Field(min_length=3, max_length=255)
    password: str = Field(min_length=1, max_length=200)


class MemberIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    email: str = Field(min_length=3, max_length=255)
    password: str = Field(min_length=1, max_length=200)
    role: Literal["member", "clerk"] = "member"


class SittingIn(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    require_presence: bool = True


class MotionIn(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=5000)
    options: list[str] = Field(min_length=2, max_length=10)
    rule: Literal["simple_majority", "absolute_majority", "two_thirds"] = "simple_majority"
    position: int | None = None


class BallotIn(BaseModel):
    ciphertexts: list[str] = Field(min_length=2, max_length=10)


class TallyIn(BaseModel):
    private_key: dict


# ---------------------------------------------------------------------------
# Dependencies
# ---------------------------------------------------------------------------


def get_db(request: Request):
    with request.app.state.session_factory() as db:
        yield db


def _unauthenticated() -> HTTPException:
    return HTTPException(401, {"code": "unauthenticated", "message": "log in first"})


def current_member(
    request: Request,
    authorization: str | None = Header(default=None),
    db: Session = Depends(get_db),
) -> Member:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise _unauthenticated()
    member_id = verify_token(authorization[7:].strip(), request.app.state.secret)
    member = db.get(Member, member_id) if member_id is not None else None
    if member is None or not member.active:
        raise _unauthenticated()
    return member


def require_clerk(member: Member = Depends(current_member)) -> Member:
    if member.role != ROLE_CLERK:
        raise HTTPException(403, {"code": "clerk_only", "message": "this action is for the clerk"})
    return member


# ---------------------------------------------------------------------------
# Views (what leaves the server)
# ---------------------------------------------------------------------------


def _get_motion(db: Session, motion_id: int) -> Motion:
    motion = db.get(Motion, motion_id)
    if motion is None:
        raise VoteError("no_motion", "motion not found")
    return motion


def member_view(m: Member) -> dict:
    return {"id": m.id, "name": m.name, "email": m.email, "role": m.role, "active": m.active}


def motion_view(db: Session, motion: Motion, member: Member, *, with_key: bool = False) -> dict:
    votes_cast = db.scalar(
        select(func.count()).select_from(VoteRecord).where(VoteRecord.motion_id == motion.id)
    )
    view = {
        "id": motion.id,
        "sitting_id": motion.sitting_id,
        "position": motion.position,
        "title": motion.title,
        "description": motion.description,
        "options": motion.options,
        "rule": motion.rule,
        "status": motion.status,
        "votes_cast": votes_cast,  # turnout only, never choices
        "has_voted": has_voted(db, member_id=member.id, motion_id=motion.id),  # your own status
        "results": motion.results if motion.status == STATUS_TALLIED else None,
    }
    if with_key:
        view["public_key"] = {"n": motion.public_key_n}
    return view


def sitting_view(db: Session, sitting: Sitting, member: Member, *, with_motions: bool = True) -> dict:
    members_total = db.scalar(
        select(func.count())
        .select_from(Member)
        .where(Member.role == ROLE_MEMBER, Member.active.is_(True))
    )
    view = {
        "id": sitting.id,
        "title": sitting.title,
        "require_presence": sitting.require_presence,
        "present_count": present_count(db, sitting.id),
        "members_total": members_total,
        "checked_in": db.get(Presence, (sitting.id, member.id)) is not None,
    }
    if with_motions:
        motions = db.scalars(
            select(Motion).where(Motion.sitting_id == sitting.id).order_by(Motion.position, Motion.id)
        ).all()
        view["motions"] = [motion_view(db, m, member) for m in motions]
    return view


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

router = APIRouter(prefix="/api")


@router.get("/health")
def health():
    return {"status": "ok"}


# -- auth --------------------------------------------------------------------


@router.post("/auth/login")
def login(body: LoginIn, request: Request, db: Session = Depends(get_db)):
    member = db.scalar(select(Member).where(Member.email == body.email.strip().lower()))
    password_ok = verify_password(body.password, member.password_hash if member else DUMMY_HASH)
    if member is None or not member.active or not password_ok:
        raise HTTPException(401, {"code": "bad_credentials", "message": "wrong email or password"})
    return {"token": make_token(member.id, request.app.state.secret), "member": member_view(member)}


@router.get("/auth/me")
def me(member: Member = Depends(current_member)):
    return member_view(member)


# -- sittings, presence, motions (any logged-in member) ---------------------------


@router.get("/sittings")
def list_sittings(member: Member = Depends(current_member), db: Session = Depends(get_db)):
    sittings = db.scalars(select(Sitting).order_by(Sitting.id.desc())).all()
    return [sitting_view(db, s, member, with_motions=False) for s in sittings]


@router.get("/sittings/{sitting_id}")
def get_sitting(sitting_id: int, member: Member = Depends(current_member), db: Session = Depends(get_db)):
    sitting = db.get(Sitting, sitting_id)
    if sitting is None:
        raise VoteError("no_sitting", "sitting not found")
    return sitting_view(db, sitting, member)


@router.post("/sittings/{sitting_id}/check-in")
def check_in_route(sitting_id: int, member: Member = Depends(current_member), db: Session = Depends(get_db)):
    check_in(db, sitting_id=sitting_id, member_id=member.id)
    return sitting_view(db, db.get(Sitting, sitting_id), member, with_motions=False)


@router.get("/motions/{motion_id}")
def get_motion(motion_id: int, member: Member = Depends(current_member), db: Session = Depends(get_db)):
    return motion_view(db, _get_motion(db, motion_id), member, with_key=True)


@router.post("/motions/{motion_id}/ballot")
def submit_ballot(
    motion_id: int,
    body: BallotIn,
    member: Member = Depends(current_member),
    db: Session = Depends(get_db),
):
    receipt = cast_ballot(db, member_id=member.id, motion_id=motion_id, ciphertexts=body.ciphertexts)
    return {"receipt": receipt}


@router.get("/motions/{motion_id}/audit")
def audit(motion_id: int, member: Member = Depends(current_member), db: Session = Depends(get_db)):
    """Public bulletin board: every ciphertext plus the encrypted totals, so anyone can recompute."""
    motion = _get_motion(db, motion_id)
    if motion.status not in (STATUS_CLOSED, STATUS_TALLIED):
        raise VoteError("bad_state", "the bulletin board opens when voting closes")
    public = PublicKey(n=int(motion.public_key_n, 16))
    ballots = list_ballots(db, motion_id)
    encrypted_totals = [
        format(public.add_many(int(b.ciphertexts[i], 16) for b in ballots), "x")
        for i in range(len(motion.options))
    ]
    return {
        "public_key": {"n": motion.public_key_n},
        "options": motion.options,
        "ballots": [{"receipt": b.receipt, "ciphertexts": b.ciphertexts} for b in ballots],
        "encrypted_totals": encrypted_totals,
    }


# -- clerk -----------------------------------------------------------------------


@router.get("/clerk/members")
def clerk_list_members(_: Member = Depends(require_clerk), db: Session = Depends(get_db)):
    return [member_view(m) for m in db.scalars(select(Member).order_by(Member.id)).all()]


@router.post("/clerk/members", status_code=201)
def clerk_create_member(body: MemberIn, _: Member = Depends(require_clerk), db: Session = Depends(get_db)):
    return member_view(
        create_member(db, name=body.name, email=body.email, password=body.password, role=body.role)
    )


@router.post("/clerk/sittings", status_code=201)
def clerk_create_sitting(
    body: SittingIn, clerk: Member = Depends(require_clerk), db: Session = Depends(get_db)
):
    sitting = Sitting(title=body.title, require_presence=body.require_presence)
    db.add(sitting)
    db.commit()
    return sitting_view(db, sitting, clerk)


@router.post("/clerk/sittings/{sitting_id}/motions", status_code=201)
def clerk_create_motion(
    sitting_id: int,
    body: MotionIn,
    request: Request,
    clerk: Member = Depends(require_clerk),
    db: Session = Depends(get_db),
):
    options = [o.strip() for o in body.options]
    if any(not o for o in options) or len(set(options)) != len(options):
        raise VoteError("bad_options", "options must be non-empty and different from each other")
    position = body.position
    if position is None:
        top = db.scalar(select(func.max(Motion.position)).where(Motion.sitting_id == sitting_id))
        position = 0 if top is None else top + 1
    motion, private_key = create_motion(
        db,
        sitting_id=sitting_id,
        title=body.title,
        description=body.description,
        options=options,
        rule=body.rule,
        position=position,
        key_bits=request.app.state.key_bits,
    )
    # The private key is returned ONCE and never stored by the server.
    return {
        "motion": motion_view(db, motion, clerk, with_key=True),
        "private_key": private_key.to_dict(),
    }


@router.post("/clerk/motions/{motion_id}/open")
def clerk_open(motion_id: int, clerk: Member = Depends(require_clerk), db: Session = Depends(get_db)):
    return motion_view(db, open_motion(db, motion_id), clerk)


@router.post("/clerk/motions/{motion_id}/close")
def clerk_close(motion_id: int, clerk: Member = Depends(require_clerk), db: Session = Depends(get_db)):
    return motion_view(db, close_motion(db, motion_id), clerk)


@router.post("/clerk/motions/{motion_id}/tally")
def clerk_tally(
    motion_id: int,
    body: TallyIn,
    clerk: Member = Depends(require_clerk),
    db: Session = Depends(get_db),
):
    try:
        private_key = PrivateKey.from_dict(body.private_key)
    except (KeyError, ValueError, TypeError):
        raise VoteError("wrong_key", "private key must contain hex values n, lambda and mu") from None
    tally(db, motion_id, private_key)
    return motion_view(db, _get_motion(db, motion_id), clerk)


# ---------------------------------------------------------------------------
# App factory
# ---------------------------------------------------------------------------


def create_app(
    database_url: str | None = None,
    secret: bytes | None = None,
    key_bits: int = KEY_BITS,
) -> FastAPI:
    engine = make_engine(database_url or os.environ.get("DATABASE_URL", "sqlite:///./voting.db"))
    env_secret = os.environ.get("VOTING_SECRET")

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        init_db(engine)
        yield

    app = FastAPI(title="Paillier Voting API", lifespan=lifespan)
    app.state.session_factory = make_session_factory(engine)
    # Without VOTING_SECRET a random secret is used: logins then stop working after a restart.
    app.state.secret = secret or (env_secret.encode() if env_secret else _secrets.token_bytes(32))
    app.state.key_bits = key_bits

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://localhost:5173"],
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.exception_handler(VoteError)
    async def vote_error_handler(_request: Request, exc: VoteError):
        status = HTTP_STATUS_FOR_CODE.get(exc.code, 400)
        return JSONResponse(status_code=status, content={"detail": {"code": exc.code, "message": exc.message}})

    app.include_router(router)
    return app