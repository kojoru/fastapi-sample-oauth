# FastAPI Cookie Authentication Demo

> [!WARNING]  
> This code was vibecoded in its entirety. It is provided for educational and demonstration
> purposes only. Use at your own risk. No warranties are provided.

This is a small demonstration of manual cookie-based authentication in FastAPI, implemented without third-party auth libraries. It includes both traditional username/password authentication and GitHub OAuth integration.

## Features

- Session cookie is HMAC-signed (auth/auth.py) to prevent tampering.
- Middleware verifies the session cookie and sets request.state.user.
- `require_user` dependency enforces authentication on protected endpoints.
- Simple login form that sets the cookie; logout deletes it.
- **GitHub OAuth integration** - demonstrates the complete OAuth 2.0 flow without libraries
- **Detailed OAuth logging** - all backchannel requests are logged for educational purposes

## GitHub OAuth Setup

To use the GitHub OAuth feature:

1. **Create a GitHub OAuth App:**
   - Go to GitHub Settings → Developer settings → OAuth Apps
   - Click "New OAuth App"
   - Set Application name: `FastAPI OAuth Demo`
   - Set Homepage URL: `http://localhost:8000`
   - Set Authorization callback URL: `http://localhost:8000/auth/github/callback`
   - Note the Client ID and Client Secret

2. **Set Environment Variables:**

   ```bash
   export GITHUB_CLIENT_ID="your-github-client-id"
   export GITHUB_CLIENT_SECRET="your-github-client-secret"
   export REDIRECT_URI="http://localhost:8000/auth/github/callback"
   ```

   Or on Windows:

   ```cmd
   set GITHUB_CLIENT_ID=your-github-client-id
   set GITHUB_CLIENT_SECRET=your-github-client-secret
   set REDIRECT_URI=http://localhost:8000/auth/github/callback
   ```

## OAuth Flow Demonstration

The application logs each step of the OAuth flow:

1. **Step 1:** User clicks "Login with GitHub" → redirect to GitHub authorization
2. **Step 2:** GitHub redirects back with authorization code
3. **Step 3:** Backend exchanges code for access token (backchannel request)
4. **Step 4:** Backend uses token to fetch user info (backchannel request)
5. **Step 5:** Session created for GitHub user

All backchannel requests (steps 3-4) are logged with full details including URLs, headers, and response data (with secrets hidden).

## Important Security Notes

- The secret key (SESSION_SECRET) should be a strong random value in production and set via environment variable.
- Set cookie `secure=True` when serving over HTTPS.
- This demo stores passwords in plaintext for simplicity — do NOT do that in production. Use a proper password hashing library (e.g., bcrypt) and a real user store.
- OAuth state parameters are stored in memory - use Redis/database with expiration in production.

## Running Locally

1. Install dependencies using uv:

   ```bash
   uv sync
   ```

2. Set GitHub OAuth environment variables (see above)

3. Start the app:

   ```bash
   uv run uvicorn main:app --reload
   ```

4. Open <http://127.0.0.1:8000/>
   - Login as "alice" with password "wonderland", or "bob" with "builder"
   - Or click "Login with GitHub" to test OAuth flow

## Files

- `main.py` — FastAPI app + middleware + routes + GitHub OAuth endpoints
- `auth.py` — create/verify HMAC-signed session cookies
- `templates/` — HTML templates for index, login, protected

## License

This project is dedicated to the public domain under the CC0 1.0 Universal Public
Domain Dedication. See the `LICENSE` file in the repository root for the full text.
