import time

import pytest
from fastapi.testclient import TestClient

from app.api import create_app
from app.members import create_member
from app.models import ROLE_CLERK
from app.paillier import PrivateKey, PublicKey
from app.security import make_token, verify_password, verify_token, hash_password
from app.seed import seed

PASSWORD = "correct-horse-1"
OPTIONS = ["For", "Against", "Abstain"]


@pytest.fixture
def app():
    return create_app(database_url="sqlite://", secret=b"test-secret", key_bits=512)


@pytest.fixture
def client(app):
    with TestClient(app) as c:
        yield c


@pytest.fixture
def world(app, client):
    """A clerk and five members already exist in the database."""
    with app.state.session_factory() as db:
        create_member(db, name="Clerk", email="clerk@x.ro", password=PASSWORD, role=ROLE_CLERK)
        for i in range(5):
            create_member(db, name=f"Member {i}", email=f"m{i}@x.ro", password=PASSWORD)
    return {
        "clerk": login(client, "clerk@x.ro"),
        "members": [login(client, f"m{i}@x.ro") for i in range(5)],
    }


def login(client, email, password=PASSWORD):
    r = client.post("/api/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}


def error_code(response) -> str:
    return response.json()["detail"]["code"]


def encrypted_ballot(public_key_n_hex: str, n_options: int, choice: int) -> list[str]:
    """What the browser does: encrypt a one-hot vector with the public key."""
    public = PublicKey(n=int(public_key_n_hex, 16))
    return [format(public.encrypt(1 if i == choice else 0), "x") for i in range(n_options)]


def new_open_motion(client, world, options=OPTIONS):
    """Clerk creates a sitting and a motion, opens it. Returns (sitting_id, motion, private_key)."""
    sitting = client.post("/api/clerk/sittings", json={"title": "Plenary"}, headers=world["clerk"]).json()
    r = client.post(
        f"/api/clerk/sittings/{sitting['id']}/motions",
        json={"title": "Budget 2027", "options": options},
        headers=world["clerk"],
    )
    assert r.status_code == 201, r.text
    body = r.json()
    motion = body["motion"]
    assert client.post(f"/api/clerk/motions/{motion['id']}/open", headers=world["clerk"]).status_code == 200
    return sitting["id"], motion, body["private_key"]


def check_in_all(client, world, sitting_id):
    for h in world["members"]:
        assert client.post(f"/api/sittings/{sitting_id}/check-in", headers=h).status_code == 200


# ---- health, login, tokens ------------------------------------------------------


def test_health(client):
    assert client.get("/api/health").json() == {"status": "ok"}


def test_login_success_and_me(client, world):
    r = client.post("/api/auth/login", json={"email": "M0@X.ro", "password": PASSWORD})  # case-insensitive
    assert r.status_code == 200
    assert r.json()["member"]["role"] == "member"
    assert "password" not in r.text
    me = client.get("/api/auth/me", headers=world["members"][0])
    assert me.json()["email"] == "m0@x.ro"


def test_login_failures_look_identical(client, world):
    wrong_pw = client.post("/api/auth/login", json={"email": "m0@x.ro", "password": "nope"})
    no_user = client.post("/api/auth/login", json={"email": "ghost@x.ro", "password": "nope"})
    assert wrong_pw.status_code == no_user.status_code == 401
    assert wrong_pw.json() == no_user.json()


def test_protected_routes_need_a_valid_token(client, world):
    assert client.get("/api/sittings").status_code == 401
    assert client.get("/api/sittings", headers={"Authorization": "Bearer garbage"}).status_code == 401
    tampered = world["members"][0]["Authorization"][:-3] + "abc"
    assert client.get("/api/sittings", headers={"Authorization": tampered}).status_code == 401


def test_token_expiry_and_wrong_secret():
    token = make_token(7, b"s", ttl=60)
    assert verify_token(token, b"s") == 7
    assert verify_token(token, b"other") is None
    assert verify_token(make_token(7, b"s", ttl=-1), b"s") is None


def test_password_hashing():
    h = hash_password("hunter2hunter2")
    assert "hunter2" not in h
    assert verify_password("hunter2hunter2", h)
    assert not verify_password("wrong", h)
    assert not verify_password("anything", "")
    assert hash_password("same") != hash_password("same")  # random salt


def test_deactivated_member_loses_access(app, client, world):
    with app.state.session_factory() as db:
        from app.models import Member
        db.query(Member).filter_by(email="m0@x.ro").one().active = False
        db.commit()
    assert client.get("/api/auth/me", headers=world["members"][0]).status_code == 401


# ---- roles ------------------------------------------------------------------


def test_members_cannot_use_clerk_endpoints(client, world):
    h = world["members"][0]
    assert client.get("/api/clerk/members", headers=h).status_code == 403
    assert client.post("/api/clerk/sittings", json={"title": "x"}, headers=h).status_code == 403
    assert client.post("/api/clerk/motions/1/open", headers=h).status_code == 403
    assert client.post("/api/clerk/motions/1/tally", json={"private_key": {}}, headers=h).status_code == 403


def test_clerk_can_create_members_and_duplicates_are_rejected(client, world):
    body = {"name": "New", "email": "new@x.ro", "password": PASSWORD}
    assert client.post("/api/clerk/members", json=body, headers=world["clerk"]).status_code == 201
    dup = client.post("/api/clerk/members", json=body, headers=world["clerk"])
    assert dup.status_code == 409 and error_code(dup) == "email_taken"
    weak = client.post("/api/clerk/members", json={**body, "email": "w@x.ro", "password": "short"}, headers=world["clerk"])
    assert weak.status_code == 422


def test_clerk_cannot_vote_or_check_in(client, world):
    sitting_id, motion, _ = new_open_motion(client, world)
    r = client.post(f"/api/sittings/{sitting_id}/check-in", headers=world["clerk"])
    assert r.status_code == 403
    ballot = encrypted_ballot(motion["public_key"]["n"], 3, 0)
    r = client.post(f"/api/motions/{motion['id']}/ballot", json={"ciphertexts": ballot}, headers=world["clerk"])
    assert r.status_code == 403


# ---- the whole sitting, over HTTP ------------------------------------------------


def test_full_sitting_over_http(client, world):
    sitting_id, motion, private_key = new_open_motion(client, world)
    check_in_all(client, world, sitting_id)
    n = motion["public_key"]["n"]

    # Five members vote: 3 For, 1 Against, 1 Abstain.
    receipts = []
    for h, choice in zip(world["members"], [0, 0, 0, 1, 2]):
        r = client.post(
            f"/api/motions/{motion['id']}/ballot",
            json={"ciphertexts": encrypted_ballot(n, 3, choice)},
            headers=h,
        )
        assert r.status_code == 200, r.text
        assert list(r.json()) == ["receipt"]  # nothing else comes back
        receipts.append(r.json()["receipt"])

    # While open: turnout is visible, results are not.
    view = client.get(f"/api/motions/{motion['id']}", headers=world["members"][0]).json()
    assert view["votes_cast"] == 5 and view["has_voted"] is True and view["results"] is None
    assert client.get(f"/api/motions/{motion['id']}/audit", headers=world["members"][0]).status_code == 409

    # Clerk closes and tallies with the private key they downloaded earlier.
    assert client.post(f"/api/clerk/motions/{motion['id']}/close", headers=world["clerk"]).status_code == 200
    r = client.post(
        f"/api/clerk/motions/{motion['id']}/tally",
        json={"private_key": private_key},
        headers=world["clerk"],
    )
    assert r.status_code == 200, r.text
    assert r.json()["results"] == {"totals": [3, 1, 1], "ballot_count": 5, "consistent": True}

    # Everyone can now see the results.
    seen = client.get(f"/api/sittings/{sitting_id}", headers=world["members"][4]).json()
    assert seen["motions"][0]["results"]["totals"] == [3, 1, 1]
    assert seen["present_count"] == 5 and seen["members_total"] == 5

    # The public bulletin board lets anyone verify the tally independently.
    audit = client.get(f"/api/motions/{motion['id']}/audit", headers=world["members"][2]).json()
    assert sorted(b["receipt"] for b in audit["ballots"]) == sorted(receipts)
    key = PrivateKey.from_dict(private_key)
    public = key.public_key
    for i, expected in enumerate([3, 1, 1]):
        recomputed = public.add_many(int(b["ciphertexts"][i], 16) for b in audit["ballots"])
        assert format(recomputed, "x") == audit["encrypted_totals"][i]
        assert key.decrypt(recomputed) == expected


def test_server_never_returns_the_private_key_again(client, world):
    sitting_id, motion, private_key = new_open_motion(client, world)
    for path in (f"/api/motions/{motion['id']}", f"/api/sittings/{sitting_id}"):
        text = client.get(path, headers=world["members"][0]).text
        assert private_key["lambda"] not in text and private_key["mu"] not in text


def test_ballots_in_audit_carry_no_member_information(client, world):
    sitting_id, motion, _ = new_open_motion(client, world)
    check_in_all(client, world, sitting_id)
    client.post(
        f"/api/motions/{motion['id']}/ballot",
        json={"ciphertexts": encrypted_ballot(motion["public_key"]["n"], 3, 1)},
        headers=world["members"][0],
    )
    client.post(f"/api/clerk/motions/{motion['id']}/close", headers=world["clerk"])
    audit = client.get(f"/api/motions/{motion['id']}/audit", headers=world["members"][1]).json()
    assert set(audit["ballots"][0]) == {"receipt", "ciphertexts"}


# ---- rules enforced through the API -------------------------------------------------


def test_cannot_vote_twice(client, world):
    sitting_id, motion, _ = new_open_motion(client, world)
    check_in_all(client, world, sitting_id)
    n = motion["public_key"]["n"]
    h = world["members"][0]
    url = f"/api/motions/{motion['id']}/ballot"
    assert client.post(url, json={"ciphertexts": encrypted_ballot(n, 3, 0)}, headers=h).status_code == 200
    again = client.post(url, json={"ciphertexts": encrypted_ballot(n, 3, 1)}, headers=h)
    assert again.status_code == 409 and error_code(again) == "already_voted"


def test_must_check_in_first(client, world):
    _, motion, _ = new_open_motion(client, world)
    r = client.post(
        f"/api/motions/{motion['id']}/ballot",
        json={"ciphertexts": encrypted_ballot(motion["public_key"]["n"], 3, 0)},
        headers=world["members"][0],
    )
    assert r.status_code == 403 and error_code(r) == "not_present"


def test_cannot_vote_on_draft_or_closed_motion(client, world):
    sitting = client.post("/api/clerk/sittings", json={"title": "S"}, headers=world["clerk"]).json()
    draft = client.post(
        f"/api/clerk/sittings/{sitting['id']}/motions",
        json={"title": "Draft", "options": ["Yes", "No"]},
        headers=world["clerk"],
    ).json()["motion"]
    client.post(f"/api/sittings/{sitting['id']}/check-in", headers=world["members"][0])
    url = f"/api/motions/{draft['id']}/ballot"
    body = {"ciphertexts": encrypted_ballot(draft["public_key"]["n"], 2, 0)}
    assert error_code(client.post(url, json=body, headers=world["members"][0])) == "not_open"
    client.post(f"/api/clerk/motions/{draft['id']}/open", headers=world["clerk"])
    client.post(f"/api/clerk/motions/{draft['id']}/close", headers=world["clerk"])
    assert error_code(client.post(url, json=body, headers=world["members"][0])) == "not_open"


def test_malformed_ballots_are_rejected(client, world):
    sitting_id, motion, _ = new_open_motion(client, world)
    check_in_all(client, world, sitting_id)
    url = f"/api/motions/{motion['id']}/ballot"
    h = world["members"][0]
    good = encrypted_ballot(motion["public_key"]["n"], 3, 0)
    assert client.post(url, json={"ciphertexts": good[:2]}, headers=h).status_code == 422
    assert client.post(url, json={"ciphertexts": ["xyz", good[1], good[2]]}, headers=h).status_code == 422
    assert client.post(url, json={"ciphertexts": "nope"}, headers=h).status_code == 422
    # Failed attempts did not use up the vote.
    assert client.post(url, json={"ciphertexts": good}, headers=h).status_code == 200


def test_tally_requires_closed_motion_and_the_right_key(client, world):
    sitting_id, motion, private_key = new_open_motion(client, world)
    url = f"/api/clerk/motions/{motion['id']}/tally"
    assert error_code(client.post(url, json={"private_key": private_key}, headers=world["clerk"])) == "bad_state"
    client.post(f"/api/clerk/motions/{motion['id']}/close", headers=world["clerk"])

    other = client.post(
        f"/api/clerk/sittings/{sitting_id}/motions",
        json={"title": "Other", "options": ["A", "B"]},
        headers=world["clerk"],
    ).json()["private_key"]
    wrong = client.post(url, json={"private_key": other}, headers=world["clerk"])
    assert wrong.status_code == 400 and error_code(wrong) == "wrong_key"

    broken = {**private_key, "lambda": "1"}  # right modulus, useless key
    assert error_code(client.post(url, json={"private_key": broken}, headers=world["clerk"])) == "wrong_key"
    assert client.post(url, json={"private_key": {"n": "zz"}}, headers=world["clerk"]).status_code == 400
    # After all those failures the motion can still be tallied properly.
    assert client.post(url, json={"private_key": private_key}, headers=world["clerk"]).status_code == 200


def test_motion_option_validation(client, world):
    sitting = client.post("/api/clerk/sittings", json={"title": "S"}, headers=world["clerk"]).json()
    url = f"/api/clerk/sittings/{sitting['id']}/motions"
    for options in (["Only"], ["A", "A"], ["A", "  "]):
        r = client.post(url, json={"title": "T", "options": options}, headers=world["clerk"])
        assert r.status_code == 422
    assert client.post("/api/clerk/sittings/999/motions", json={"title": "T", "options": ["A", "B"]}, headers=world["clerk"]).status_code == 404


def test_unknown_ids_give_404(client, world):
    h = world["members"][0]
    assert client.get("/api/motions/999", headers=h).status_code == 404
    assert client.get("/api/sittings/999", headers=h).status_code == 404
    assert client.post("/api/sittings/999/check-in", headers=h).status_code == 404


def test_motions_are_ordered_by_position(client, world):
    sitting = client.post("/api/clerk/sittings", json={"title": "S"}, headers=world["clerk"]).json()
    for title in ("First", "Second", "Third"):
        client.post(
            f"/api/clerk/sittings/{sitting['id']}/motions",
            json={"title": title, "options": ["Yes", "No"]},
            headers=world["clerk"],
        )
    motions = client.get(f"/api/sittings/{sitting['id']}", headers=world["members"][0]).json()["motions"]
    assert [m["title"] for m in motions] == ["First", "Second", "Third"]


def test_has_voted_is_per_member(client, world):
    sitting_id, motion, _ = new_open_motion(client, world)
    check_in_all(client, world, sitting_id)
    client.post(
        f"/api/motions/{motion['id']}/ballot",
        json={"ciphertexts": encrypted_ballot(motion["public_key"]["n"], 3, 0)},
        headers=world["members"][0],
    )
    assert client.get(f"/api/motions/{motion['id']}", headers=world["members"][0]).json()["has_voted"] is True
    assert client.get(f"/api/motions/{motion['id']}", headers=world["members"][1]).json()["has_voted"] is False


# ---- seed ---------------------------------------------------------------------------


def test_seed_is_idempotent_and_accounts_can_log_in(app, client):
    with app.state.session_factory() as db:
        assert len(seed(db, member_count=3)) == 4  # clerk + 3
        assert seed(db, member_count=3) == []
    assert client.post("/api/auth/login", json={"email": "clerk@demo.ro", "password": "clerk-demo-pw"}).status_code == 200
    assert client.post("/api/auth/login", json={"email": "member2@demo.ro", "password": "member-demo-pw"}).status_code == 200
