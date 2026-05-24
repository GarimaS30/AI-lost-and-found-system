from pydantic import BaseModel, EmailStr

class SignupSchema(BaseModel):
    name: str
    email: EmailStr
    password: str
    role: str   # admin / student / faculty

class LoginSchema(BaseModel):
    email: EmailStr
    password: str
    role: str

class OTPVerifySchema(BaseModel):
    email: EmailStr
    otp: str