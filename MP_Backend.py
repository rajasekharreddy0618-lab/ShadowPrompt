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

# Load environment variables from .env file
load_dotenv()

# Get database URL from environment, fallback to local PostgreSQL
url = os.getenv("DATABASE_URL", "postgresql+psycopg2://postgres:raju0618@localhost:5432/SP")

# Remove extra spaces or quotes from URL
url = url.strip().strip("'\"")

# Ensure SQLAlchemy uses the psycopg2 driver for PostgreSQL
if url.startswith("postgres://"):
    url = url.replace("postgres://", "postgresql+psycopg2://", 1)
elif url.startswith("postgresql://"):
    url = url.replace("postgresql://", "postgresql+psycopg2://", 1)

# Create database engine with pool_pre_ping to prevent dropped cloud connections
engine = create_engine(url, pool_pre_ping=True)

# Create session factory and base class for models
sessionlocal = sessionmaker(autoflush=False, autocommit=False, bind=engine)
Base = declarative_base()

# Define database table for storing encrypted PII tokens
class details_model(Base):
    __tablename__ = "Credentials"
    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    tag = Column(String)
    orginal_value = Column(String)
    secret_type = Column(String)
    session_id = Column(String, index=True)

# Create tables in the database if they do not exist yet
Base.metadata.create_all(bind=engine)

# Dependency to open and safely close a database session per request
def get_db():
    db = sessionlocal()
    try:
        yield db
    finally:
        db.close()

# Initialize FastAPI application
app = FastAPI(title="ShadowPrompt")

# Enable CORS so the frontend can communicate with the backend
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ====================================================
#  2. Regex Pattern and Pydantic Validation Schemas
# ====================================================

# Regex pattern to detect Email, Indian Phone, PAN, Aadhaar, and Names
combined_pattern = re.compile(
    r"(?P<EMAIL>[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+)|"
    r"(?P<PHONE>(?:\+91[\-\s]?)?[6-9]\d{9}\b)|"
    r"(?P<PAN>\b[A-Z]{5}[0-9]{4}[A-Z]\b)|"
    r"(?P<AADHAAR>\b\d{4}\s?\d{4}\s?\d{4}\b)|"
    r"(?P<NAME>(?:(?<=name is )|(?<=I am )|(?<=I'm ))[A-Za-z]+(?:\s+[A-Za-z]+)?|\b[A-Z][a-z]+(?:\s+[A-Z][a-z]+)+\b)"
)

# Request schema for incoming user prompts
class prompt(BaseModel):
    prompt: str = Field(max_length=2000)

# Request schema for manual text restoration
class RestoreRequest(BaseModel):
    text: str = Field(max_length=4000)

# ====================================================
#  3. Security Credentials and Gemini Client Setup
# ====================================================

# Load encryption key and Gemini API key from environment
FERNET_KEY = os.getenv("FERNET_KEY")
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY")

# Stop startup if required security keys are missing
if not GEMINI_API_KEY or not FERNET_KEY:
    raise ValueError(
        "CRITICAL: Missing GEMINI_API_KEY or FERNET_KEY in Environment"
    )

# Initialize Fernet encryption cipher and Google Gemini client
cipher = Fernet(FERNET_KEY.encode("utf-8"))
client = genai.Client(api_key=GEMINI_API_KEY)

# Resolve base directory path for serving static assets and HTML
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# Mount the static folder for images (like SP.png)
app.mount("/static", StaticFiles(directory=os.path.join(BASE_DIR, "static")), name="static")

# Serve the frontend HTML page at the root URL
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
    # Get existing session cookie or generate a new session ID
    session_id = request.cookies.get("session_id")
    if not session_id:
        session_id = str(uuid4())
        response.set_cookie(key="session_id", value=session_id)

    # Track counts of each PII type found in the prompt
    count = {"EMAIL": 0, "PHONE": 0, "PAN": 0, "AADHAAR": 0, "NAME": 0}
    found_secrets = []

    # Callback function to replace each matched secret with a placeholder tag
    def replace_secrets(match):
        secret_type = match.lastgroup
        secret_value = match.group()
        count[secret_type] += 1
        tag = f"[{secret_type}_{count[secret_type]}]"

        # Encrypt the original PII value using Fernet
        encrypted_bytes = cipher.encrypt(secret_value.encode("utf-8"))
        encrypted_string = encrypted_bytes.decode("utf-8")

        # Store tag and encrypted value in memory for DB saving and restoration
        found_secrets.append({
            "tag": tag,
            "orginal_value": encrypted_string,
            "secret_type": secret_type,
        })

        return tag

    try:
        # Step 1: Replace sensitive values in the prompt with tags
        sanitized_prompt = combined_pattern.sub(replace_secrets, data.prompt)

        # Step 2: Save encrypted PII mappings into PostgreSQL
        for items in found_secrets:
            new_user = details_model(
                tag=items["tag"],
                orginal_value=items["orginal_value"],
                secret_type=items["secret_type"],
                session_id=session_id,
            )
            db.add(new_user)

        db.commit()

        # Step 3: Send only the sanitized prompt to Gemini 3.5 Flash-Lite
        ai_response = client.models.generate_content(
            model="gemini-3.5-flash-lite",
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

        # Step 4: Decrypt stored values and restore them into the AI response
        restored_ai_text = raw_ai_text
        for item in found_secrets:
            decrypted_bytes = cipher.decrypt(item["orginal_value"].encode("utf-8"))
            orginal_value = decrypted_bytes.decode("utf-8")
            restored_ai_text = restored_ai_text.replace(item["tag"], orginal_value)

        # Return all four stages to the frontend
        return {
            "--- 1. ORIGINAL PROMPT ---": f"\n{data.prompt}\n",
            "--- 2. SENT TO GOOGLE (SANITIZED) ---": f"\n{sanitized_prompt}\n",
            "--- 3. RAW AI RESPONSE (WITH TAGS) ---": f"\n{raw_ai_text}\n",
            "--- 4. FINAL RESTORED RESPONSE ---": f"\n{restored_ai_text}\n",
        }

    except Exception as e:
        # Roll back database changes if any error occurs
        db.rollback()
        raise HTTPException(
            status_code=500, detail=f"Proxy processing error:{str(e)}"
        )