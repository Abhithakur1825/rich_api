from sqlalchemy.orm import Session
from datetime import datetime, timedelta
import uuid

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

from . import models

# Argon2 hasher (no 72-byte limit)
pwd_hasher = PasswordHasher()

SESSION_DURATION_MINUTES = 60 * 24  # 24 hours


# ---------- USER HELPERS ----------
def get_user_by_username(db: Session, username: str):
    return db.query(models.User).filter(models.User.username == username).first()


def get_user_by_email(db: Session, email: str):
    return db.query(models.User).filter(models.User.email == email).first()


def create_user(db: Session, username: str, email: str, password: str):
    hashed_password = pwd_hasher.hash(password)
    user = models.User(
        username=username,
        email=email,
        hashed_password=hashed_password
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


def verify_password(plain_password: str, hashed_password: str):
    try:
        pwd_hasher.verify(hashed_password, plain_password)
        return True
    except VerifyMismatchError:
        return False
    except Exception:
        return False


def authenticate_user(db: Session, username: str, password: str):
    user = get_user_by_username(db, username)
    if not user:
        return None
    if not verify_password(password, user.hashed_password):
        return None
    return user


# ---------- SESSION HELPERS ----------
def create_session(db: Session, user_id: int):
    token = str(uuid.uuid4())
    expires_at = datetime.utcnow() + timedelta(minutes=SESSION_DURATION_MINUTES)
    session = models.Session(token=token, user_id=user_id, expires_at=expires_at)
    db.add(session)
    db.commit()
    db.refresh(session)
    return session


def get_session(db: Session, token: str):
    if not token:
        return None
    return db.query(models.Session).filter(models.Session.token == token).first()


def delete_session(db: Session, token: str):
    s = db.query(models.Session).filter(models.Session.token == token).first()
    if s:
        db.delete(s)
        db.commit()
        return True
    return False
