from fastapi import FastAPI

app = FastAPI()

@app.get("/") 
def home():
    return {"message": "AI Lost and Found Backend Running"}