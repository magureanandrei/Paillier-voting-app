import pytest
from sqlalchemy import inspect

from app.db import init_db, make_engine, make_session_factory
from app.models import (
    ROLE_CLERK,
    ROLE_MEMBER,
    STATUS_TALLIED,
    Ballot,
    Member,
    Sitting,
    VoteRecord,
)
from app.paillier import PublicKey, generate_keypair
from app.voting import (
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

OPTIONS = ["For", "Against", "Abstain"]


@pytest.fixture
def db():
    engine = make_engine("sqlite://")
    init_db(engine)
    with make_session_factory(engine)() as session:
        yield session


@pytest.fixture
def setup(db):
    """A sitting with 6 members and a clerk. Everyone present, one open motion."""
    sitting = Sitting(title="Plenary")
    clerk = Member(name="Clerk", email="clerk@x.ro", role=ROLE_CLERK)
    members = [Member(name=f"M{i}", email=f"m{i}@x.ro", role=ROLE_MEMBER) for i in range(6)]
    db.add_all([sitting, clerk, *members])
    db.commit()
    for m in members:
        check_in(db, sitting_id=sitting.id, member_id=m.id)
    motion, private = create_motion(
        db, sitting_id=sitting.id, title="Budget", options=OPTIONS, key_bits=512
    )
    open_motion(db, motion.id)
    return {"sitting": sitting, "clerk": clerk, "members": members, "motion": motion, "private": private}


def encrypt_vote(motion, choice: int) -> list[str]:
    public = PublicKey(n=int(motion.public_key_n, 16))
    return [format(public.encrypt(1 if i == choice else 0), "x") for i in range(len(motion.options))]


def vote(db, s, member_index: int, choice: int) -> str:
    return cast_ballot(
        db,
        member_id=s["members"][member_index].id,
        motion_id=s["motion"].id,
        ciphertexts=encrypt_vote(s["motion"], choice),
    )


def code_of(exc_info) -> str:
    return exc_info.value.code


# ---- Happy path ---------------------------------------------------------------


def test_full_flow_tally_without_decrypting_ballots(db, setup):
    choices = [0, 0, 0, 1, 1, 2]
    for i, choice in enumerate(choices):
        vote(db, setup, i, choice)
    close_motion(db, setup["motion"].id)
    results = tally(db, setup["motion"].id, setup["private"])
    assert results == {"totals": [3, 2, 1], "ballot_count": 6, "consistent": True}
    assert setup["motion"].status == STATUS_TALLIED
    assert setup["motion"].results == results


def test_receipt_matches_stored_ballot(db, setup):
    receipt = vote(db, setup, 0, 1)
    assert [b.receipt for b in list_ballots(db, setup["motion"].id)] == [receipt]


def test_presence_counts(db, setup):
    assert present_count(db, setup["sitting"].id) == 6
    check_in(db, sitting_id=setup["sitting"].id, member_id=setup["members"][0].id)  # again
    assert present_count(db, setup["sitting"].id) == 6


# ---- Rules --------------------------------------------------------------------


def test_cannot_vote_twice(db, setup):
    vote(db, setup, 0, 0)
    with pytest.raises(VoteError) as e:
        vote(db, setup, 0, 1)
    assert code_of(e) == "already_voted"
    assert len(list_ballots(db, setup["motion"].id)) == 1


def test_cannot_vote_when_not_open(db, setup):
    close_motion(db, setup["motion"].id)
    with pytest.raises(VoteError) as e:
        vote(db, setup, 0, 0)
    assert code_of(e) == "not_open"


def test_cannot_vote_on_draft(db, setup):
    draft, _ = create_motion(
        db, sitting_id=setup["sitting"].id, title="Draft", options=OPTIONS, key_bits=512
    )
    with pytest.raises(VoteError) as e:
        cast_ballot(
            db, member_id=setup["members"][0].id, motion_id=draft.id,
            ciphertexts=encrypt_vote(draft, 0),
        )
    assert code_of(e) == "not_open"


def test_must_be_present(db, setup):
    absent = Member(name="Late", email="late@x.ro", role=ROLE_MEMBER)
    db.add(absent)
    db.commit()
    with pytest.raises(VoteError) as e:
        cast_ballot(
            db, member_id=absent.id, motion_id=setup["motion"].id,
            ciphertexts=encrypt_vote(setup["motion"], 0),
        )
    assert code_of(e) == "not_present"


def test_clerk_and_inactive_members_cannot_vote(db, setup):
    with pytest.raises(VoteError) as e:
        cast_ballot(
            db, member_id=setup["clerk"].id, motion_id=setup["motion"].id,
            ciphertexts=encrypt_vote(setup["motion"], 0),
        )
    assert code_of(e) == "not_eligible"

    setup["members"][0].active = False
    db.commit()
    with pytest.raises(VoteError) as e:
        vote(db, setup, 0, 0)
    assert code_of(e) == "not_eligible"


def test_ballot_shape_is_validated(db, setup):
    good = encrypt_vote(setup["motion"], 0)
    bad_inputs = [
        good[:2],                      # too few
        good + good[:1],               # too many
        ["zz", good[1], good[2]],      # not hex
        ["0", good[1], good[2]],       # zero is not a ciphertext
        [format(PublicKey(n=int(setup["motion"].public_key_n, 16)).n_sq, "x"), good[1], good[2]],
    ]
    for bad in bad_inputs:
        with pytest.raises(VoteError) as e:
            cast_ballot(
                db, member_id=setup["members"][0].id, motion_id=setup["motion"].id,
                ciphertexts=bad,
            )
        assert code_of(e) == "bad_ballot"
    # None of the failed attempts used up the member's vote.
    assert not has_voted(db, member_id=setup["members"][0].id, motion_id=setup["motion"].id)


def test_motion_state_machine(db, setup):
    with pytest.raises(VoteError):
        open_motion(db, setup["motion"].id)  # already open
    with pytest.raises(VoteError):
        tally(db, setup["motion"].id, setup["private"])  # not closed yet
    close_motion(db, setup["motion"].id)
    with pytest.raises(VoteError):
        close_motion(db, setup["motion"].id)  # already closed


def test_tally_rejects_wrong_private_key(db, setup):
    vote(db, setup, 0, 0)
    close_motion(db, setup["motion"].id)
    _, other_private = generate_keypair(512)
    with pytest.raises(VoteError) as e:
        tally(db, setup["motion"].id, other_private)
    assert code_of(e) == "wrong_key"


def test_motion_needs_two_options(db, setup):
    with pytest.raises(VoteError):
        create_motion(db, sitting_id=setup["sitting"].id, title="x", options=["Only"], key_bits=512)


# ---- Cheating is detected (not prevented) ------------------------------------------


def test_inflated_ballot_is_flagged_as_inconsistent(db, setup):
    public = PublicKey(n=int(setup["motion"].public_key_n, 16))
    cheat = [format(public.encrypt(50), "x"), format(public.encrypt(0), "x"), format(public.encrypt(0), "x")]
    cast_ballot(db, member_id=setup["members"][0].id, motion_id=setup["motion"].id, ciphertexts=cheat)
    vote(db, setup, 1, 1)
    close_motion(db, setup["motion"].id)
    results = tally(db, setup["motion"].id, setup["private"])
    assert results["totals"] == [50, 1, 0]
    assert results["ballot_count"] == 2
    assert results["consistent"] is False  # a zero-knowledge proof would prevent this


# ---- Anonymity is built into the schema ---------------------------------------------


def test_ballots_table_has_nothing_that_identifies_a_voter(db):
    columns = {c["name"] for c in inspect(db.get_bind()).get_columns("ballots")}
    assert columns == {"id", "motion_id", "ciphertexts", "receipt"}
    fks = inspect(db.get_bind()).get_foreign_keys("ballots")
    assert {fk["referred_table"] for fk in fks} == {"motions"}  # never members


def test_vote_records_table_has_no_ballot_reference(db):
    columns = {c["name"] for c in inspect(db.get_bind()).get_columns("vote_records")}
    assert columns == {"motion_id", "member_id"}  # no ballot id, no timestamp


def test_no_row_links_a_member_to_a_ballot(db, setup):
    vote(db, setup, 0, 0)
    record = db.query(VoteRecord).one()
    ballot = db.query(Ballot).one()
    # The only shared value is the motion. Nothing connects this member to this ballot.
    assert set(record.__table__.c.keys()) & set(ballot.__table__.c.keys()) == {"motion_id"}


def test_ballots_are_returned_in_shuffled_order(db, setup):
    for i in range(6):
        vote(db, setup, i, i % 3)
    orders = {tuple(b.id for b in list_ballots(db, setup["motion"].id)) for _ in range(20)}
    assert len(orders) > 1


# ---- Added with the API layer ----------------------------------------------------


def test_clerk_cannot_check_in(db, setup):
    with pytest.raises(VoteError) as e:
        check_in(db, sitting_id=setup["sitting"].id, member_id=setup["clerk"].id)
    assert code_of(e) == "not_eligible"


def test_tally_rejects_key_with_right_modulus_but_wrong_lambda(db, setup):
    from dataclasses import replace

    vote(db, setup, 0, 0)
    close_motion(db, setup["motion"].id)
    broken = replace(setup["private"], lam=setup["private"].lam + 2)
    with pytest.raises(VoteError) as e:
        tally(db, setup["motion"].id, broken)
    assert code_of(e) == "wrong_key"
    assert tally(db, setup["motion"].id, setup["private"])["totals"] == [1, 0, 0]