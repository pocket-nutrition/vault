"""Contributor tokens: how a person proves, to a service that is not the vault, that they have an account.

The Nutrition API and the Food Dataset site must know that a report comes from an account, always the same
one, and whether that account may read reports. They must never hold an owner key (it can delete the whole
journal), nor learn the username or the account id. So the owner key mints a short-lived token that lives in
its own table: no other route accepts it, and all it answers is a code, a role, whether the account is new and
the server it was made for. That server refuses the others' tokens, so receiving one gives no way to replay it.
"""

import hashlib
import hmac
import secrets
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.models import Account, ContributorToken, utcnow
from app.schemas import ContributorOut, ContributorTokenCreated, ContributorTokenIn
from app.security import Principal, bearer, get_db, hash_api_key, is_past, require_owner

TOKEN_PREFIX = "pnc_"
_CODE_HEX_CHARS = 32

router = APIRouter(prefix="/v1", tags=["contributors"])


def contributor_code(secret: str, account_id: str) -> str:
    """The code stored with a report. Keyed, so only this server can go from an account to its code, and
    specific to this use: it is not the fingerprint phrase and is derived from no encryption key."""
    message = f"pnv1|contributor|{account_id}".encode()
    return hmac.new(secret.encode(), message, hashlib.sha256).hexdigest()[:_CODE_HEX_CHARS]


def _secret(request: Request) -> str:
    # No fallback on another secret: codes that change when that one is rotated would unlink old reports.
    secret = request.app.state.settings.contributor_secret
    if not secret:
        raise HTTPException(503, {"error": "contributor_tokens_disabled"})
    return secret


@router.post("/contributor-tokens", status_code=201, response_model=ContributorTokenCreated)
def create_contributor_token(
    request: Request,
    body: ContributorTokenIn | None = None,
    principal: Principal = Depends(require_owner),
    db: Session = Depends(get_db),
) -> ContributorTokenCreated:
    _secret(request)
    settings = request.app.state.settings
    db.get(Account, principal.account_id, with_for_update=True)
    _make_room(db, principal.account_id, settings.max_contributor_tokens)

    now = utcnow()
    plaintext = TOKEN_PREFIX + secrets.token_urlsafe(32)
    token = ContributorToken(
        token_hash=hash_api_key(plaintext),
        account_id=principal.account_id,
        created_at=now,
        expires_at=now + timedelta(seconds=settings.contributor_token_ttl_s),
        audience=body.audience if body else None,
    )
    db.add(token)
    db.commit()
    return ContributorTokenCreated(token=plaintext, expires_at=token.expires_at)


def _make_room(db: Session, account_id: str, limit: int) -> None:
    """Drop expired tokens, then the oldest ones, so that the new one fits under the cap."""
    db.execute(
        delete(ContributorToken).where(
            ContributorToken.account_id == account_id, ContributorToken.expires_at <= utcnow()
        )
    )
    newest_first = db.scalars(
        select(ContributorToken.token_hash)
        .where(ContributorToken.account_id == account_id)
        .order_by(ContributorToken.created_at.desc())
    ).all()
    extra = newest_first[limit - 1 :]
    if extra:
        db.execute(delete(ContributorToken).where(ContributorToken.token_hash.in_(extra)))


def _live_token(
    request: Request,
    creds: HTTPAuthorizationCredentials | None = Depends(bearer),
    db: Session = Depends(get_db),
) -> ContributorToken:
    _secret(request)
    token = db.get(ContributorToken, hash_api_key(creds.credentials)) if creds else None
    if token is None or is_past(token.expires_at):
        raise HTTPException(401, "Invalid or missing contributor token", {"WWW-Authenticate": "Bearer"})
    return token


@router.get("/contributor", response_model=ContributorOut)
def contributor(
    request: Request, token: ContributorToken = Depends(_live_token), db: Session = Depends(get_db)
) -> ContributorOut:
    """Read on every call, so a role set by the operator applies at once to tokens already given out."""
    account = db.get(Account, token.account_id)
    week_end = account.created_at + timedelta(days=request.app.state.settings.new_account_days)
    return ContributorOut(
        code=contributor_code(_secret(request), account.id),
        role=account.contributor_role,
        is_new=not is_past(week_end),
        audience=token.audience,
    )


@router.delete("/contributor", status_code=204)
def revoke_contributor_token(token: ContributorToken = Depends(_live_token), db: Session = Depends(get_db)) -> None:
    """Sign out of the service that holds this token."""
    db.execute(delete(ContributorToken).where(ContributorToken.token_hash == token.token_hash))
    db.commit()
