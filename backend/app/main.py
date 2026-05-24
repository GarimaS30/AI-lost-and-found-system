from fastapi import FastAPI
from app.routes import auth
from app.database import Base, engine
from app.models.user import User  # register model
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI()
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # allow all (dev mode)
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.include_router(auth.router, prefix="/auth", tags=["Auth"])


# ⚠️ DEV ONLY: reset DB every startup
Base.metadata.drop_all(bind=engine)
Base.metadata.create_all(bind=engine)


@app.get("/")
def home():
    return {"message": "AI Lost and Found Backend Running"}
