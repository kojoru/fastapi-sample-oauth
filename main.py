from fastapi import FastAPI, Request, Form, Depends, HTTPException, status
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.base import BaseHTTPMiddleware
from typing import Optional
import os
import secrets
import urllib.parse
import httpx
import logging
from dotenv import load_dotenv

from auth import create_session_cookie, verify_session_cookie

# Load environment variables from .env file
load_dotenv()

app = FastAPI(title="FastAPI Cookie Auth Demo")

# Configure logging to see backchannel OAuth requests
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# GitHub OAuth Configuration
# For demo purposes, these are environment variables or defaults
# In production, always use environment variables and keep secrets secure
GITHUB_CLIENT_ID = os.getenv("GITHUB_CLIENT_ID", "your-github-client-id")
GITHUB_CLIENT_SECRET = os.getenv("GITHUB_CLIENT_SECRET", "your-github-client-secret")
REDIRECT_URI = os.getenv("REDIRECT_URI", "http://localhost:8000/auth/github/callback")

# In-memory state store for OAuth (use Redis/database in production)
oauth_states = {}

# Simple in-memory user "database"
# WARNING: For demo only. Do NOT store plaintext passwords in real apps.
USERS = {
    "alice": "wonderland",
    "bob": "builder",
}

# Templates
templates = Jinja2Templates(directory="templates")

# Mount a static directory (optional)
if os.path.isdir("static"):
    app.mount("/static", StaticFiles(directory="static"), name="static")

# Middleware that checks the session cookie on every request and sets request.state.user
class SessionMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        request.state.user = None
        cookie = request.cookies.get("session")
        if cookie:
            payload = verify_session_cookie(cookie)
            if payload:
                request.state.user = payload.get("sub")
        response = await call_next(request)
        return response

app.add_middleware(SessionMiddleware)

# Dependency to require authentication
def require_user(request: Request) -> str:
    user = getattr(request.state, "user", None)
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Not authenticated")
    return user

@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    return templates.TemplateResponse("index.html", {"request": request, "user": request.state.user})

@app.get("/login", response_class=HTMLResponse)
async def login_form(request: Request):
    return templates.TemplateResponse("login.html", {"request": request, "error": None})

@app.post("/login")
async def login(request: Request, username: str = Form(...), password: str = Form(...)):
    # Simple credential check
    real_pw = USERS.get(username)
    if not real_pw or password != real_pw:
        return templates.TemplateResponse("login.html", {"request": request, "error": "Invalid credentials"}, status_code=401)

    # Create signed cookie
    cookie_value = create_session_cookie(username, max_age_seconds=3600)  # 1 hour
    response = RedirectResponse(url="/protected", status_code=302)

    # Set cookie attributes:
    # - HttpOnly: True prevents JS access
    # - Secure: True in production (requires HTTPS). Set to False for local testing without HTTPS.
    # - samesite: "lax" is a reasonable default for many apps
    response.set_cookie(
        key="session",
        value=cookie_value,
        max_age=3600,
        httponly=True,
        secure=False,  # change to True when serving over HTTPS in production
        samesite="lax",
        path="/",
    )
    return response

@app.post("/logout")
async def logout():
    response = RedirectResponse(url="/", status_code=302)
    response.delete_cookie("session", path="/")
    return response

@app.get("/auth/github")
async def github_login():
    """Initiate GitHub OAuth flow"""
    # Generate a random state parameter to prevent CSRF attacks
    state = secrets.token_urlsafe(32)
    oauth_states[state] = True  # Store state (use expiration in production)
    
    # GitHub OAuth authorization URL
    github_auth_url = "https://github.com/login/oauth/authorize"
    params = {
        "client_id": GITHUB_CLIENT_ID,
        "redirect_uri": REDIRECT_URI,
        "scope": "user:email",  # Request basic user info and email
        "state": state,
    }
    
    auth_url = f"{github_auth_url}?{urllib.parse.urlencode(params)}"
    
    logger.info(f"🔄 OAUTH STEP 1: Redirecting user to GitHub authorization URL")
    logger.info(f"   URL: {auth_url}")
    logger.info(f"   State parameter: {state}")
    
    return RedirectResponse(url=auth_url, status_code=302)

@app.get("/auth/github/callback")
async def github_callback(request: Request, code: Optional[str] = None, state: Optional[str] = None, error: Optional[str] = None):
    """Handle GitHub OAuth callback"""
    
    if error:
        logger.error(f"❌ OAUTH ERROR: GitHub returned error: {error}")
        return templates.TemplateResponse("login.html", {
            "request": request, 
            "error": f"GitHub OAuth error: {error}"
        }, status_code=400)
    
    if not code or not state:
        logger.error(f"❌ OAUTH ERROR: Missing code or state parameter")
        return templates.TemplateResponse("login.html", {
            "request": request, 
            "error": "Missing authorization code or state parameter"
        }, status_code=400)
    
    # Verify state parameter to prevent CSRF attacks
    if state not in oauth_states:
        logger.error(f"❌ OAUTH ERROR: Invalid or expired state parameter: {state}")
        return templates.TemplateResponse("login.html", {
            "request": request, 
            "error": "Invalid or expired OAuth state"
        }, status_code=400)
    
    # Remove used state
    del oauth_states[state]
    
    logger.info(f"🔄 OAUTH STEP 2: Received authorization code from GitHub")
    logger.info(f"   Authorization code: {code[:20]}...")
    logger.info(f"   State verified: {state}")
    
    # Exchange authorization code for access token
    token_url = "https://github.com/login/oauth/access_token"
    token_data = {
        "client_id": GITHUB_CLIENT_ID,
        "client_secret": GITHUB_CLIENT_SECRET,
        "code": code,
        "redirect_uri": REDIRECT_URI,
    }
    
    logger.info(f"🔄 OAUTH STEP 3: Exchanging authorization code for access token")
    logger.info(f"   Making POST request to: {token_url}")
    logger.info(f"   Request data: {dict(token_data, client_secret='[HIDDEN]')}")
    
    async with httpx.AsyncClient() as client:
        try:
            token_response = await client.post(
                token_url,
                data=token_data,
                headers={"Accept": "application/json"}
            )
            
            logger.info(f"   Response status: {token_response.status_code}")
            logger.info(f"   Response headers: {dict(token_response.headers)}")
            
            if token_response.status_code != 200:
                logger.error(f"❌ OAUTH ERROR: Token exchange failed with status {token_response.status_code}")
                logger.error(f"   Response body: {token_response.text}")
                return templates.TemplateResponse("login.html", {
                    "request": request, 
                    "error": "Failed to exchange authorization code for token"
                }, status_code=400)
            
            token_json = token_response.json()
            logger.info(f"   Response body: {dict(token_json, access_token='[HIDDEN]' if 'access_token' in token_json else None)}")
            
            if "error" in token_json:
                logger.error(f"❌ OAUTH ERROR: GitHub token endpoint returned error: {token_json}")
                return templates.TemplateResponse("login.html", {
                    "request": request, 
                    "error": f"GitHub token error: {token_json.get('error_description', token_json.get('error'))}"
                }, status_code=400)
            
            access_token = token_json.get("access_token")
            if not access_token:
                logger.error(f"❌ OAUTH ERROR: No access token in response")
                return templates.TemplateResponse("login.html", {
                    "request": request, 
                    "error": "No access token received from GitHub"
                }, status_code=400)
            
            logger.info(f"✅ OAUTH STEP 3 SUCCESS: Received access token")
            
        except Exception as e:
            logger.error(f"❌ OAUTH ERROR: Exception during token exchange: {e}")
            return templates.TemplateResponse("login.html", {
                "request": request, 
                "error": "Network error during OAuth token exchange"
            }, status_code=500)
    
    # Use access token to get user information
    user_api_url = "https://api.github.com/user"
    
    logger.info(f"🔄 OAUTH STEP 4: Fetching user information from GitHub API")
    logger.info(f"   Making GET request to: {user_api_url}")
    logger.info(f"   Using access token: {access_token[:20]}...")
    
    async with httpx.AsyncClient() as client:
        try:
            user_response = await client.get(
                user_api_url,
                headers={
                    "Authorization": f"Bearer {access_token}",
                    "Accept": "application/vnd.github.v3+json"
                }
            )
            
            logger.info(f"   Response status: {user_response.status_code}")
            logger.info(f"   Response headers: {dict(user_response.headers)}")
            
            if user_response.status_code != 200:
                logger.error(f"❌ OAUTH ERROR: User API request failed with status {user_response.status_code}")
                logger.error(f"   Response body: {user_response.text}")
                return templates.TemplateResponse("login.html", {
                    "request": request, 
                    "error": "Failed to fetch user information from GitHub"
                }, status_code=400)
            
            user_data = user_response.json()
            logger.info(f"   User data received: {dict(user_data, **{k: '[HIDDEN]' for k in user_data.keys() if 'email' in k.lower() or 'token' in k.lower()})}")
            
            github_username = user_data.get("login")
            if not github_username:
                logger.error(f"❌ OAUTH ERROR: No username in GitHub user data")
                return templates.TemplateResponse("login.html", {
                    "request": request, 
                    "error": "Failed to get username from GitHub"
                }, status_code=400)
            
            logger.info(f"✅ OAUTH STEP 4 SUCCESS: Retrieved user information for: {github_username}")
            
        except Exception as e:
            logger.error(f"❌ OAUTH ERROR: Exception during user info fetch: {e}")
            return templates.TemplateResponse("login.html", {
                "request": request, 
                "error": "Network error during user information fetch"
            }, status_code=500)
    
    # Create session for the GitHub user
    # In this demo, we'll use the GitHub username prefixed with "github_"
    session_username = f"github_{github_username}"
    
    logger.info(f"🔄 OAUTH STEP 5: Creating session for user: {session_username}")
    
    cookie_value = create_session_cookie(session_username, max_age_seconds=3600)
    response = RedirectResponse(url="/protected", status_code=302)
    response.set_cookie(
        key="session",
        value=cookie_value,
        max_age=3600,
        httponly=True,
        secure=False,  # change to True when serving over HTTPS in production
        samesite="lax",
        path="/",
    )
    
    logger.info(f"✅ OAUTH COMPLETE: User {session_username} successfully authenticated via GitHub OAuth")
    
    return response

@app.get("/protected", response_class=HTMLResponse)
async def protected(request: Request, user: str = Depends(require_user)):
    # user dependency ensures authentication; user is the username
    return templates.TemplateResponse("protected.html", {"request": request, "user": user})