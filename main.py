
from fastapi import FastAPI, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from database import engine, SessionLocal, Base
import models
import schemas
from auth_utils import hashear_password, verificar_password

from jwt_utils import crear_access_token, crear_refresh_token, validar_refresh_token, revocar_refresh_token, obtener_usuario_actual, requerir_rol

from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded

Base.metadata.create_all(bind=engine)

app = FastAPI()

limiter = Limiter(key_func=get_remote_address, storage_uri="redis://localhost:6379")
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

@app.get("/")
def read_root():
    return {"mensaje": "Hola, la API está funcionando"}

@app.post("/registro", response_model=schemas.UsuarioRespuesta)
def registrar_usuario(usuario: schemas.UsuarioCrear, db: Session = Depends(get_db)):
    usuario_existente = db.query(models.Usuario).filter(models.Usuario.email == usuario.email).first()
    if usuario_existente:
        raise HTTPException(status_code=400, detail="Ese email ya está registrado")

    nuevo_usuario = models.Usuario(
        email=usuario.email,
        password_hash=hashear_password(usuario.password)
    )
    db.add(nuevo_usuario)
    db.commit()
    db.refresh(nuevo_usuario)

    return nuevo_usuario

@app.post("/login")
@limiter.limit("5/minute")
def login(request: Request, credenciales: schemas.UsuarioLogin, db: Session = Depends(get_db)):
    usuario = db.query(models.Usuario).filter(models.Usuario.email == credenciales.email).first()

    if not usuario or not verificar_password(credenciales.password, usuario.password_hash):
        raise HTTPException(status_code=401, detail="Email o contraseña incorrectos")

    access_token = crear_access_token(data={"sub": usuario.email})
    refresh_token = crear_refresh_token(usuario.email)

    return {
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "bearer"
    }

@app.get("/perfil", response_model=schemas.UsuarioRespuesta)
def leer_perfil(usuario_actual: models.Usuario = Depends(obtener_usuario_actual)):
    return usuario_actual

@app.post("/refresh")
def refrescar_token(datos: schemas.RefreshTokenRequest, db: Session = Depends(get_db)):
    email = validar_refresh_token(datos.refresh_token)

    if email is None:
        raise HTTPException(status_code=401, detail="Refresh token inválido o expirado")

    usuario = db.query(models.Usuario).filter(models.Usuario.email == email).first()
    if usuario is None:
        raise HTTPException(status_code=401, detail="Refresh token inválido o expirado")

    revocar_refresh_token(datos.refresh_token)

    nuevo_access_token = crear_access_token(data={"sub": usuario.email})
    nuevo_refresh_token = crear_refresh_token(usuario.email)

    return {
        "access_token": nuevo_access_token,
        "refresh_token": nuevo_refresh_token,
        "token_type": "bearer"
    }

@app.post("/logout")
def logout(datos: schemas.RefreshTokenRequest):
    revocar_refresh_token(datos.refresh_token)
    return {"mensaje": "Sesión cerrada correctamente"}

@app.get("/admin/usuarios", response_model=list[schemas.UsuarioRespuesta])
def listar_usuarios(db: Session = Depends(get_db), _: models.Usuario = Depends(requerir_rol("admin"))):
    return db.query(models.Usuario).all()

@app.patch("/admin/usuarios/{usuario_id}/rol", response_model=schemas.UsuarioRespuesta)
def cambiar_rol(usuario_id: int, datos: schemas.CambiarRol, db: Session = Depends(get_db), _: models.Usuario = Depends(requerir_rol("admin"))):
    usuario = db.query(models.Usuario).filter(models.Usuario.id == usuario_id).first()

    if usuario is None:
        raise HTTPException(status_code=404, detail="Usuario no encontrado")

    usuario.rol = datos.nuevo_rol
    db.commit()
    db.refresh(usuario)

    return usuario