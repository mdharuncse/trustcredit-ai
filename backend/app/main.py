
from fastapi import FastAPI

from app.database import Base, engine
from app.models.customer import Customer
from app.auth import router as auth_router

app = FastAPI(
    title="TrustCredit AI",
    description="Agentic AI-Based Credit Risk Assessment System",
    version="1.0.0"
)

Base.metadata.create_all(bind=engine)

app.include_router(auth_router)


@app.get("/")
def home():
    return {
        "message": "Welcome to TrustCredit AI!",
        "status": "Backend is running successfully"
    }


@app.get("/health")
def health_check():
    return {"status": "healthy"}
