from passlib.context import CryptContext

pwd_context = CryptContext(
    schemes=["bcrypt"],
    deprecated="auto",
    bcrypt__default_rounds=12
)

def hash_password(password: str):
    if not password:
        raise ValueError("Password cannot be empty")

    # IMPORTANT: DO NOT MANUALLY TRUNCATE ANYMORE
    return pwd_context.hash(str(password))


def verify_password(plain_password, hashed_password):
    return pwd_context.verify(str(plain_password), hashed_password)