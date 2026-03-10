from fastapi import FastAPI, UploadFile, File
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from agents import (
    run_all_agents,
    security_chatbot,
    two_agent_scan,
    scan_from_image,
    fix_it_recommendations,
    explain_by_mode
)
import shutil
import os

app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

class URLRequest(BaseModel):
    url: str

class ChatRequest(BaseModel):
    question: str
    scan_result: dict

class WhatsAppRequest(BaseModel):
    message: str

class ModeRequest(BaseModel):
    scan_result: dict
    mode: str

@app.get("/")
def home():
    return {"status": "Testify AI Running!", "agents": 8}

@app.post("/scan")
def scan(req: URLRequest):
    return run_all_agents(req.url)

@app.post("/chat")
def chat(req: ChatRequest):
    answer = security_chatbot(req.question, req.scan_result)
    return {"answer": answer}

@app.post("/scan-whatsapp")
def scan_whatsapp(req: WhatsAppRequest):
    return two_agent_scan(req.message)

@app.post("/scan-image")
async def scan_image(file: UploadFile = File(...)):
    temp_path = f"temp_{file.filename}"
    with open(temp_path, "wb") as buffer:
        shutil.copyfileobj(file.file, buffer)
    result = scan_from_image(temp_path)
    os.remove(temp_path)
    return result

@app.post("/fixit")
def fixit(req: URLRequest):
    result = run_all_agents(req.url)
    fixes = fix_it_recommendations(result)
    return {"fixes": fixes}

@app.post("/mode")
def mode(req: ModeRequest):
    explanation = explain_by_mode(req.scan_result, req.mode)
    return {"explanation": explanation}