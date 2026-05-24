from sqlalchemy import Column, Integer, String, Boolean, DateTime
from app.database import Base
import datetime


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)

    name = Column(String, nullable=False)
    email = Column(String, unique=True, index=True, nullable=False)
    password = Column(String, nullable=False)

    role = Column(String, nullable=False)  # admin / student / faculty

    otp = Column(String, nullable=True)
    otp_expiry = Column(DateTime, nullable=True)

    is_verified = Column(Boolean, default=False)
    login_attempts = Column(Integer, default=0)

    created_at = Column(DateTime, default=datetime.datetime.utcnow)