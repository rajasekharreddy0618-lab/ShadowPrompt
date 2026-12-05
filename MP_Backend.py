from fastapi import FastAPI, Depends, Cookie, Response, Request, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import create_engine, Column, String, Integer
from sqlalchemy.orm import sessionmaker, declarative_base, Session
from uuid import uuid4
from cryptography.fernet import Fernet
from google import genai
from google.genai import types
from dotenv import load_dotenv
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
import os
import re

# ====================================================
#  1. Database and Environment Setup
# ====================================================
load_dotenv()

url = os.getenv("DATABASE_URL", "postgresql+psycopg2://postgres:raju0618@localhost:5432/SP")
url = url.strip().strip("'\"")
if url.startswith("postgres://"):
    url = url.replace("postgres://", "postgresql+psycopg2://", 1)
elif url.startswith("postgresql://"):
    url = url.replace("postgresql://", "postgresql+psycopg2://", 1)

engine = create_engine(url, pool_pre_ping=True)
sessionlocal = sessionmaker(autoflush=False, autocommit=False, bind=engine)
Base = declarative_base()

class details_model(Base):
    __tablename__ = "Credentials"
    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    tag = Column(String)
    orginal_value = Column(String)
    secret_type = Column(String)
    session_id = Column(String, index=True)

Base.metadata.create_all(bind=engine)

def get_db():
    db = sessionlocal()
    try:
        yield db
    finally:
        db.close()

app = FastAPI(title="ShadowPrompt")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ====================================================
#  2. Regex Patterns (DPDPA Indian PII) & Schemas
# ====================================================
combined_pattern = re.compile(
    r"(?P<EMAIL>[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+)|"
    r"(?P<PHONE>(?:\+91[\-\s]?)?[6-9]\d{9}\b)|"
    r"(?P<PAN>\b[A-Z]{5}[0-9]{4}[A-Z]\b)|"
    r"(?P<AADHAAR>\b\d{4}\s?\d{4}\s?\d{4}\b)|"
    r"(?P<NAME>\b[A-Z][a-z]+(?:\s+[A-Z][a-z]+)+\b)"
)

class prompt(BaseModel):
    prompt: str = Field(max_length=2000)

class RestoreRequest(BaseModel):
    text: str = Field(max_length=4000)

# ====================================================
#  3. Security Credentials & Gemini Client Setup
# ====================================================
FERNET_KEY = os.getenv("FERNET_KEY")
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY")

if not GEMINI_API_KEY or not FERNET_KEY:
    raise ValueError("CRITICAL: Missing GEMINI_API_KEY or FERNET_KEY in Environment")

cipher = Fernet(FERNET_KEY.encode("utf-8"))
client = genai.Client(api_key=GEMINI_API_KEY)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
app.mount("/static", StaticFiles(directory=os.path.join(BASE_DIR, "static")), name="static")

@app.get("/")
async def serve_frontend():
    return FileResponse(os.path.join(BASE_DIR, "MP_Frontend.html"))

# ====================================================
#  4. ENDPOINT 1: Sanitize, Encrypt, Save & Forward to AI
# ====================================================
@app.post("/SanitizedData")
def details(
    data: prompt,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
):
    session_id = request.cookies.get("session_id")
    if not session_id:
        session_id = str(uuid4())
        response.set_cookie(key="session_id", value=session_id)

    count = {"EMAIL": 0, "PHONE": 0, "PAN": 0, "AADHAAR": 0, "NAME": 0}
    found_secrets = []

    def replace_secrets(match):
        secret_type = match.lastgroup
        secret_value = match.group()
        count[secret_type] += 1
        tag = f"[{secret_type}_{count[secret_type]}]"

        encrypted_string = cipher.encrypt(secret_value.encode("utf-8")).decode("utf-8")
        found_secrets.append({
            "tag": tag,
            "orginal_value": encrypted_string,
            "secret_type": secret_type,
        })
        return tag

    try:
        # 1. Sanitize prompt
        sanitized_prompt = combined_pattern.sub(replace_secrets, data.prompt)

        # 2. Save encrypted mappings to Neon PostgreSQL
        for items in found_secrets:
            db.add(details_model(
                tag=items["tag"],
                orginal_value=items["orginal_value"],
                secret_type=items["secret_type"],
                session_id=session_id,
            ))
        db.commit()

        # 3. Forward sanitized prompt to Gemini 2.5 Flash
        ai_response = client.models.generate_content(
            model="gemini-2.5-flash",
            contents=sanitized_prompt,
            config=types.GenerateContentConfig(
                system_instruction=(
                    "You are a helpful AI assistant. The user prompt contains privacy "
                    "tokens like [NAME_1], [EMAIL_1], [PHONE_1], [PAN_1], or [AADHAAR_1]. "
                    "Preserve these exact bracketed tags verbatim in your response wherever "
                    "those details should appear so the client can restore them."
                )
            ),
        )
        raw_ai_text = ai_response.text

        # 4. Restore original values locally from vault
        restored_ai_text = raw_ai_text
        for item in found_secrets:
            original_value = cipher.decrypt(item["orginal_value"].encode("utf-8")).decode("utf-8")
            restored_ai_text = restored_ai_text.replace(item["tag"], original_value)

        return {
            "--- 1. ORIGINAL PROMPT ---": f"\n{data.prompt}\n",
            "--- 2. SENT TO GOOGLE (SANITIZED) ---": f"\n{sanitized_prompt}\n",
            "--- 3. RAW AI RESPONSE (WITH TAGS) ---": f"\n{raw_ai_text}\n",
            "--- 4. FINAL RESTORED RESPONSE ---": f"\n{restored_ai_text}\n",
        }

    except Exception as e:
        db.rollback()
        raise HTTPException(status_code=500, detail=f"Proxy processing error: {str(e)}")