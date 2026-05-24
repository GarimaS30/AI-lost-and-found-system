from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from datetime import datetime, timedelta

from app.database import get_db
from app.models.user import User
from app.schemas.auth import SignupSchema, LoginSchema, OTPVerifySchema
from app.utils.security import hash_password, verify_password
from app.utils.otp import generate_otp
from app.utils.email import send_email
from app.utils.dependencies import get_current_user

router = APIRouter()


# ---------------- SIGNUP ----------------
@router.post("/signup")
def signup(user: SignupSchema, db: Session = Depends(get_db)):

    existing_user = db.query(User).filter(User.email == user.email).first()
    if existing_user:
        raise HTTPException(status_code=400, detail="User already exists")

    if user.role not in ["admin", "student", "faculty"]:
        raise HTTPException(status_code=400, detail="Invalid role")

    if user.role in ["student", "faculty"]:
        if not user.email.endswith("@chitkara.edu.in"):
            raise HTTPException(status_code=400, detail="Use college email only")

    new_user = User(
        name=user.name,
        email=user.email,
        password=hash_password(user.password),
        role=user.role
    )

    db.add(new_user)
    db.commit()
    db.refresh(new_user)

    return {"message": "User created successfully"}


# ---------------- LOGIN ----------------
@router.post("/login")
def login(user: LoginSchema, db: Session = Depends(get_db)):

    db_user = db.query(User).filter(User.email == user.email).first()

    if not db_user:
        raise HTTPException(status_code=404, detail="User not found")

    if db_user.role != user.role:
        raise HTTPException(status_code=400, detail="Role mismatch")

    if not verify_password(user.password, db_user.password):
        raise HTTPException(status_code=400, detail="Invalid password")

    otp = generate_otp()

    db_user.otp = otp
    db_user.otp_expiry = datetime.utcnow() + timedelta(minutes=5)

    db.commit()

    send_email(db_user.email, otp)

    return {"message": "OTP sent to email. Verify to complete login"}


# ---------------- VERIFY OTP ----------------
@router.post("/verify-otp")
def verify_otp(data: OTPVerifySchema, db: Session = Depends(get_db)):

    db_user = db.query(User).filter(User.email == data.email).first()

    if not db_user:
        raise HTTPException(status_code=404, detail="User not found")

    if db_user.otp != data.otp:
        raise HTTPException(status_code=400, detail="Invalid OTP")

    if not db_user.otp_expiry or db_user.otp_expiry < datetime.utcnow():
        raise HTTPException(status_code=400, detail="OTP expired")

    db_user.is_verified = True
    db_user.otp = None
    db_user.otp_expiry = None

    db.commit()

    return {"message": "Login successful. User verified."}


# ---------------- PROTECTED ROUTE ----------------
@router.get("/protected")
def protected_route(current_user: dict = Depends(get_current_user)):
    return {
        "message": "You are authenticated!",
        "user": current_user
    }
    