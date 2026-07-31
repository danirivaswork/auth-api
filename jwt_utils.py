import os
from datetime import datetime, timedelta, timezone
from jose import jwt
from dotenv import load_dotenv

load_dotenv()

SECRET_KEY = os.getenv("SECRET_KEY")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

def crear_access_token(data: dict) -> str:
    to_encode = data.copy()
    expira = datetime.now(timezone.utc) + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expira})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

import secrets
from redis_client import redis_client

REFRESH_TOKEN_EXPIRE_DAYS = 7

def crear_refresh_token(email: str) -> str:
    refresh_token = secrets.token_urlsafe(32)
    redis_client.setex(
        f"refresh_token:{refresh_token}",
        timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS),
        email
    )
    return refresh_token

def validar_refresh_token(refresh_token: str) -> str | None:
    email = redis_client.get(f"refresh_token:{refresh_token}")
    return email

def revocar_refresh_token(refresh_token: str):
    redis_client.delete(f"refresh_token:{refresh_token}")

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy.orm import Session
from jose import JWTError

from database import SessionLocal
import models

bearer_scheme = HTTPBearer()

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

def obtener_usuario_actual(credenciales: HTTPAuthorizationCredentials = Depends(bearer_scheme), db: Session = Depends(get_db)):
    token = credenciales.credentials
    credenciales_invalidas = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="No se pudo validar el token",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        email = payload.get("sub")
        if email is None:
            raise credenciales_invalidas
    except JWTError:
        raise credenciales_invalidas

    usuario = db.query(models.Usuario).filter(models.Usuario.email == email).first()
    if usuario is None:
        raise credenciales_invalidas

    return usuario

def requerir_rol(rol_requerido: str):
    def verificar_rol(usuario_actual: models.Usuario = Depends(obtener_usuario_actual)):
        if usuario_actual.rol != rol_requerido:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="No tenés permisos para acceder a este recurso"
            )
        return usuario_actual
    return verificar_rol