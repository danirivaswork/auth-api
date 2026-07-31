from pydantic import BaseModel, EmailStr

class UsuarioCrear(BaseModel):
    email: EmailStr
    password: str

class UsuarioRespuesta(BaseModel):
    id: int
    email: str
    rol: str

    class Config:
        from_attributes = True

class UsuarioLogin(BaseModel):
    email: EmailStr
    password: str

class RefreshTokenRequest(BaseModel):
    refresh_token: str

class CambiarRol(BaseModel):
    nuevo_rol: str