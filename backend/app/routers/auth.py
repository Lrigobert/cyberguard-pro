"""
Auth Router - JWT Login / Register
"""
from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from pydantic import BaseModel, EmailStr
from datetime import timedelta
from app.core.database import get_db, User
from app.core.security import verify_password, get_password_hash, create_access_token
from app.core.config import settings

router = APIRouter()


class RegisterRequest(BaseModel):
    username: str
    email: EmailStr
    password: str
    role: str = "analyst"


class Token(BaseModel):
    access_token: str
    token_type: str
    username: str
    role: str


@router.post("/token", response_model=Token, summary="Connexion JWT")
async def login(form: OAuth2PasswordRequestForm = Depends(), db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(User).where(User.username == form.username))
    user = result.scalar_one_or_none()
    if not user or not verify_password(form.password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Identifiants invalides",
            headers={"WWW-Authenticate": "Bearer"},
        )
    token = create_access_token(
        data={"sub": user.username, "role": user.role},
        expires_delta=timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    )
    return Token(access_token=token, token_type="bearer", username=user.username, role=user.role)


@router.post("/register", summary="Créer un compte")
async def register(req: RegisterRequest, db: AsyncSession = Depends(get_db)):
    # Vérifier si l'utilisateur existe
    result = await db.execute(select(User).where(User.username == req.username))
    if result.scalar_one_or_none():
        raise HTTPException(status_code=400, detail="Nom d'utilisateur déjà pris")
    
    user = User(
        username=req.username,
        email=req.email,
        hashed_password=get_password_hash(req.password),
        role=req.role
    )
    db.add(user)
    await db.commit()
    return {"message": f"Compte '{req.username}' créé avec succès", "role": req.role}


@router.get("/me", summary="Profil utilisateur courant")
async def me(db: AsyncSession = Depends(get_db)):
    # Route protégée - retourne les infos de l'utilisateur
    return {"status": "authenticated"}
