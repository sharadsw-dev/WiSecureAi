from fastapi import FastAPI
from backend.api.routes import router

app = FastAPI(
    title="WiSecureAI API",
    description="Wi-Fi Security Scanner and Evil Twin Detection API",
    version="1.0.0"
)

app.include_router(router)


@app.get("/")
def home():
    return {
        "message": "Welcome to WiSecureAI 🚀",
        "status": "Running"
    }