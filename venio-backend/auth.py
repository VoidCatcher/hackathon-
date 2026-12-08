import os
from datetime import datetime, timedelta, timezone



import jwt
from dotenv import load_dotenv
from pwdlib import PasswordHash



from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Request,
    Response,
    status
)



from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import select
from sqlalchemy.orm import Session



from database import get_db
from models import User



load_dotenv()



router = APIRouter(prefix="/api/auth", tags=["Авторизация"])



password_hasher = PasswordHash.recommended()



JWT_SECRET = os.getenv("JWT_SECRET")



if not JWT_SECRET or len(JWT_SECRET) < 32:
    raise RuntimeError(
        "Укажи длинный JWT_SECRET в файле .env"
    )



COOKIE_SECURE = os.getenv("COOKIE_SECURE", "false").lower() == "true"
COOKIE_SAMESITE = os.getenv("COOKIE_SAMESITE", "lax").lower()



ALLOWED_ORIGINS = {
    origin.strip()
    for origin in os.getenv(
        "ALLOWED_ORIGINS",
        "http://localhost:5173"
    ).split(",")
    if origin.strip()
}



class RegisterRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=10, max_length=128)



class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)



def check_origin(request: Request):
    origin = request.headers.get("origin")



    if origin not in ALLOWED_ORIGINS:
        raise HTTPException(
            status_code=403,
            detail="Недопустимый источник запроса"
        )



def create_token(user_id: int):
    expiration = datetime.now(timezone.utc) + timedelta(hours=12)



    payload = {
        "sub": str(user_id),
        "exp": expiration
    }



    return jwt.encode(
        payload,
        JWT_SECRET,
        algorithm="HS256"
    )



def set_auth_cookie(response: Response, token: str):
    response.set_cookie(
        key="venio_session",
        value=token,
        httponly=True,
        secure=COOKIE_SECURE,
        samesite=COOKIE_SAMESITE,
        max_age=12 * 60 * 60,
        path="/"
    )



def get_current_user(
    request: Request,
    db: Session = Depends(get_db)
):
    token = request.cookies.get("venio_session")



    if not token:
        raise HTTPException(
            status_code=401,
            detail="Необходимо войти в аккаунт"
        )



    try:
        payload = jwt.decode(
            token,
            JWT_SECRET,
            algorithms=["HS256"]
        )



        user_id = int(payload["sub"])



    except (jwt.InvalidTokenError, KeyError, TypeError, ValueError):
        raise HTTPException(
            status_code=401,
            detail="Сессия недействительна"
        )



    user = db.get(User, user_id)



    if user is None:
        raise HTTPException(
            status_code=401,
            detail="Пользователь не найден"
        )



    return user



def user_data(user: User):
    return {
        "id": user.id,
        "email": user.email,
        "created_at": user.created_at
    }



@router.post("/register", status_code=201)
def register(
    data: RegisterRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db)
):
    check_origin(request)



    email = str(data.email).strip().lower()



    existing_user = db.scalar(
        select(User).where(User.email == email)
    )



    if existing_user:
        raise HTTPException(
            status_code=409,
            detail="Аккаунт с таким email уже существует"
        )



    password_hash = password_hasher.hash(data.password)



    user = User(
        email=email,
        password_hash=password_hash
    )



    db.add(user)
    db.commit()
    db.refresh(user)



    token = create_token(user.id)
    set_auth_cookie(response, token)



    return {
        "message": "Регистрация прошла успешно",
        "user": user_data(user)
    }



@router.post("/login")
def login(
    data: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db)
):
    check_origin(request)



    email = str(data.email).strip().lower()



    user = db.scalar(
        select(User).where(User.email == email)
    )



    if user is None or not password_hasher.verify(
        data.password,
        user.password_hash
    ):
        raise HTTPException(
            status_code=401,
            detail="Неверный email или пароль"
        )



    token = create_token(user.id)
    set_auth_cookie(response, token)



    return {
        "message": "Вход выполнен успешно",
        "user": user_data(user)
    }



@router.get("/me")
def get_me(
    user: User = Depends(get_current_user)
):
    return {
        "user": user_data(user)
    }



@router.post("/logout")
def logout(
    request: Request,
    response: Response
):
    check_origin(request)



    response.delete_cookie(
        key="venio_session",
        path="/",
        httponly=True,
        secure=COOKIE_SECURE,
        samesite=COOKIE_SAMESITE
    )



    return {
        "message": "Вы вышли из аккаунта"
    }