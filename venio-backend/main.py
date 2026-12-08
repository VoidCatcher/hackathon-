import os

from dotenv import load_dotenv

load_dotenv()

from fastapi import FastAPI

from fastapi.middleware.cors import CORSMiddleware

from database import Base, engine

from models import User

from auth import router as auth_router, ALLOWED_ORIGINS

app = FastAPI(

    title="VENIO SYSTEMS API",

    description="Backend для сайта VENIO SYSTEMS",

    version="1.0.0"

)

app.add_middleware(

    CORSMiddleware,

    allow_origins=list(ALLOWED_ORIGINS),

    allow_credentials=True,

    allow_methods=["GET", "POST"],

    allow_headers=["Content-Type"]

)

Base.metadata.create_all(bind=engine)

app.include_router(auth_router)

@app.get("/")

def home():

    return {

        "message": "VENIO SYSTEMS API работает"

    }

@app.get("/api/health")

def health():

    return {

        "status": "ok"

    }

@app.post("/api/chat")

def chat(data: dict):

    message = str(data.get("message", "")).lower()

    if "привет" in message:

        answer = "Здравствуйте! Я помощник VENIO SYSTEMS. Чем могу помочь?"

    elif "производство" in message:

        answer = (

            "VENIO SYSTEMS занимается производством "

            "пультов управления VENIO-C."

        )

    else:

        answer = (

            "Спасибо за вопрос! Для получения подробной информации "

            "вы можете оставить заявку на сайте VENIO SYSTEMS."

        )

    return {

        "answer": answer

    }