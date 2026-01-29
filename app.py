from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import uuid
import re
from datetime import datetime, timedelta, timezone
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, Security, status
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm, SecurityScopes
from jose import JWTError, jwt
from pydantic import BaseModel, Field
from sqlalchemy import DateTime, String, create_engine, select, func, delete, ForeignKey
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, relationship
from sqlalchemy.pool import StaticPool

# Uppercase alphanumeric alphabet (A-Z, 0-9)
ALPHANUM_UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

SESSION_ID_LEN = 32
PASSPHRASE_LEN = 32

# --- OAuth2 / JWT config ---
JWT_SECRET_KEY = os.getenv("JWT_SECRET_KEY", "Ges4eLvf1QvlkHnyoebITHajUIIYy0mL_Jui6LOT854cl4aiC8SyK29zfFJNA_HyMqIPBlEj8lw0rnvf6DsjuQ")
JWT_ALGORITHM = os.getenv("JWT_ALGORITHM", "HS256")
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "15"))

SCOPE_CREATE = "passphrase:create"
SCOPE_RETRIEVE = "passphrase:retrieve"
SCOPE_ADMIN = "admin"  # Future-proof "super-scope": implies all scopes

oauth2_scheme = OAuth2PasswordBearer(
    tokenUrl="/token",
    scopes={
        SCOPE_CREATE: "Create a passphrase/sessionId",
        SCOPE_RETRIEVE: "Retrieve a passphrase by sessionId (one-time read)",
        SCOPE_ADMIN: "All permissions (implies any future scopes)",
    },
)

# Password hashing (stdlib PBKDF2)
_PBKDF2_ITERATIONS = int(os.getenv("PBKDF2_ITERATIONS", "210000"))  # reasonable default
_PBKDF2_SALT_BYTES = 16
_PBKDF2_KEY_BYTES = 32


def _hash_password(password: str) -> str:
    salt = secrets.token_bytes(_PBKDF2_SALT_BYTES)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, _PBKDF2_ITERATIONS, dklen=_PBKDF2_KEY_BYTES)
    return f"pbkdf2_sha256${_PBKDF2_ITERATIONS}${base64.b64encode(salt).decode()}${base64.b64encode(dk).decode()}"


def _verify_password(password: str, stored: str) -> bool:
    try:
        scheme, iters_s, salt_b64, dk_b64 = stored.split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        iters = int(iters_s)
        salt = base64.b64decode(salt_b64.encode())
        expected = base64.b64decode(dk_b64.encode())
    except Exception:
        return False

    actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iters, dklen=len(expected))
    return hmac.compare_digest(actual, expected)


# --- SQLAlchemy setup (SQLite in-memory, shared across requests) ---
DATABASE_URL = "sqlite+pysqlite:///:memory:"

engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"

    username: Mapped[str] = mapped_column(String(64), primary_key=True)
    password_hash: Mapped[str] = mapped_column(String(512), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=False),
        nullable=False,
        server_default=func.current_timestamp(),
    )

    sessions: Mapped[list["SessionRecord"]] = relationship(back_populates="user")


class SessionRecord(Base):
    __tablename__ = "passphrase"

    session_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_username: Mapped[str] = mapped_column(String(64), ForeignKey("users.username"), nullable=False, index=True)
    passphrase: Mapped[str] = mapped_column(String(512), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=False),
        nullable=False,
        server_default=func.current_timestamp(),
    )

    user: Mapped[User] = relationship(back_populates="sessions")


def init_db() -> None:
    Base.metadata.create_all(bind=engine)


# --- FastAPI ---
app = FastAPI(title="Passphrase Service", version="1.0.0")


class SessionCreateResponse(BaseModel):
    sessionId: str
    passphrase: str


class SessionGetRequest(BaseModel):
    sessionId: str = Field(
        min_length=1,
        max_length=64,
        pattern=r"^[A-Z0-9]+$",
        description="Uppercase alphanumeric sessionId",
    )


class SignupRequest(BaseModel):
    username: str = Field(
        min_length=3,
        max_length=254,
        pattern=r"^[A-Za-z0-9_]+$|^[^@\s]+@[^@\s]+\.[^@\s]+$",
        description="Either a username (letters/digits/_) or an email address"
    )
    password: str = Field(min_length=8, max_length=256)


class SignupResponse(BaseModel):
    username: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int


class TokenPayload(BaseModel):
    sub: str
    scopes: list[str] = []
    exp: int


def _create_access_token(*, subject: str, scopes: list[str], expires_minutes: int) -> TokenResponse:
    now = datetime.now(timezone.utc)
    exp = now + timedelta(minutes=expires_minutes)

    payload = {
        "sub": subject,
        "scopes": scopes,
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
    }
    token = jwt.encode(payload, JWT_SECRET_KEY, algorithm=JWT_ALGORITHM)
    return TokenResponse(access_token=token, expires_in=expires_minutes * 60)


def _authenticate_user(username: str, password: str) -> bool:
    with Session(engine) as db:
        user = db.get(User, username)
        if user is None:
            return False
        return _verify_password(password, user.password_hash)


def require_scoped_jwt(
    security_scopes: SecurityScopes,
    token: Annotated[str, Depends(oauth2_scheme)],
) -> TokenPayload:
    authenticate_value = "Bearer"
    if security_scopes.scopes:
        authenticate_value = f'Bearer scope="{ " ".join(security_scopes.scopes) }"'

    try:
        decoded = jwt.decode(token, JWT_SECRET_KEY, algorithms=[JWT_ALGORITHM])
        payload = TokenPayload(**decoded)
    except (JWTError, ValueError):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token",
            headers={"WWW-Authenticate": authenticate_value},
        )

    token_scopes = set(payload.scopes or [])
    required_scopes = set(security_scopes.scopes or [])

    # "admin" implies all current and future scopes
    if SCOPE_ADMIN in token_scopes:
        return payload

    if not required_scopes.issubset(token_scopes):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Not enough permissions",
            headers={"WWW-Authenticate": authenticate_value},
        )

    return payload


@app.on_event("startup")
def on_startup() -> None:
    init_db()


@app.post("/signup", response_model=SignupResponse, status_code=201)
def signup(body: SignupRequest) -> SignupResponse:
    with Session(engine) as db:
        existing = db.get(User, body.username)
        if existing is not None:
            raise HTTPException(status_code=409, detail="Username already exists")

        user = User(username=body.username, password_hash=_hash_password(body.password))
        db.add(user)
        db.commit()

    return SignupResponse(username=body.username)


@app.post("/token", response_model=TokenResponse)
def issue_token(form: OAuth2PasswordRequestForm = Depends()) -> TokenResponse:
    if not _authenticate_user(form.username, form.password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    requested_scopes = form.scopes or []

    # Allow issuing these scopes (you can later restrict by user/role)
    allowed_scopes = {SCOPE_CREATE, SCOPE_RETRIEVE, SCOPE_ADMIN}

    scopes = [s for s in requested_scopes if s in allowed_scopes]
    if not scopes:
        # Default: allow user to create + retrieve their own passphrases
        scopes = [SCOPE_CREATE, SCOPE_RETRIEVE]

    return _create_access_token(
        subject=form.username,
        scopes=scopes,
        expires_minutes=ACCESS_TOKEN_EXPIRE_MINUTES,
    )


@app.get("/passphrase/create", response_model=SessionCreateResponse)
def create_passphrase(
    _: TokenPayload = Security(require_scoped_jwt, scopes=[SCOPE_CREATE]),
) -> SessionCreateResponse:
    session_id = "".join(secrets.choice(ALPHANUM_UPPER) for _ in range(SESSION_ID_LEN))
    passphrase = "".join(secrets.choice(ALPHANUM_UPPER) for _ in range(PASSPHRASE_LEN))

    with Session(engine) as db:
        db.add(SessionRecord(session_id=session_id, user_username=_.sub, passphrase=passphrase))
        db.commit()

    return SessionCreateResponse(sessionId=session_id, passphrase=passphrase)


@app.post("/passphrase/retrieve", response_model=SessionCreateResponse)
def retrieve_passphrase(
    body: SessionGetRequest,
    token_payload: TokenPayload = Security(require_scoped_jwt, scopes=[SCOPE_RETRIEVE]),
) -> SessionCreateResponse:
    session_id = body.sessionId
    cutoff = datetime.utcnow() - timedelta(minutes=5)

    with Session(engine) as db:
        # Retrieve first so we can return 410 (expired) rather than 404.
        stmt = select(SessionRecord).where(SessionRecord.session_id == session_id)
        record = db.scalar(stmt)

        if record is None:
            db.execute(delete(SessionRecord).where(SessionRecord.created_at <= cutoff))
            db.commit()
            raise HTTPException(status_code=404, detail="Session not found")

        # Enforce ownership (admin bypasses via scope check earlier)
        if token_payload.sub != record.user_username and SCOPE_ADMIN not in set(token_payload.scopes or []):
            db.execute(delete(SessionRecord).where(SessionRecord.created_at <= cutoff))
            db.commit()
            raise HTTPException(status_code=403, detail="Not allowed")

        if record.created_at <= cutoff:
            db.execute(delete(SessionRecord).where(SessionRecord.session_id == session_id))
            db.execute(delete(SessionRecord).where(SessionRecord.created_at <= cutoff))
            db.commit()
            raise HTTPException(status_code=410, detail="Session expired")

        result = SessionCreateResponse(sessionId=record.session_id, passphrase=record.passphrase)
        db.execute(delete(SessionRecord).where(SessionRecord.session_id == session_id))

        # Cleanup expired rows
        db.execute(delete(SessionRecord).where(SessionRecord.created_at <= cutoff))

        db.commit()
        return result