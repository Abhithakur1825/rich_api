import utils.http_session
import utils.transport
import utils.session
from fastapi import FastAPI, Depends, HTTPException, Response, Request
from sqlalchemy.orm import Session
from . import models, schemas, crud
from .database import engine
from .auth import get_db, get_current_user, COOKIE_NAME

models.Base.metadata.create_all(bind=engine)

app = FastAPI(title="FastAPI Session Auth (Minimal)")

@app.post("/register", response_model=schemas.UserOut)
def register(user_in: schemas.UserCreate, response: Response, db: Session = Depends(get_db)):
    # basic checks
    if crud.get_user_by_username(db, user_in.username):
        raise HTTPException(status_code=400, detail="Username already taken")
    if crud.get_user_by_email(db, user_in.email):
        raise HTTPException(status_code=400, detail="Email already registered")

    # create user
    user = crud.create_user(db, user_in.username, user_in.email, user_in.password)

    # create session immediately (user is logged in right after register)
    session = crud.create_session(db, user.id)
    # set httpOnly cookie
    response.set_cookie(key=COOKIE_NAME, value=session.token, httponly=True, samesite="lax")
    return user

@app.post("/login")
def login(body: schemas.LoginRequest, response: Response, db: Session = Depends(get_db)):
    user = crud.get_user_by_username(db, body.username)
    if not user or not crud.verify_password(body.password, user.hashed_password):
        raise HTTPException(status_code=401, detail="Invalid credentials")
    session = crud.create_session(db, user.id)
    response.set_cookie(key=COOKIE_NAME, value=session.token, httponly=True, samesite="lax")
    return {"message": "Login Sucessfull"}

@app.post("/logout")
def logout(request: Request, response: Response, db: Session = Depends(get_db)):
    token = request.cookies.get(COOKIE_NAME)
    if token:
        crud.delete_session(db, token)
        response.delete_cookie(COOKIE_NAME)
    return {"message": "Logged out"}

@app.get("/me", response_model=schemas.UserOut)
def me(user = Depends(get_current_user)):
    return user
