# OAuth & Gemini API Setup

## 1. Google OAuth 2.0 (Sign-In)
1. Open Google Cloud Console → APIs & Services → Credentials.
2. Create an **OAuth 2.0 Client ID** (Web application).
3. Add Authorized Redirect URI:
   `http://127.0.0.1:5000/api/auth/google/callback`
4. Set `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` in `backend\.env`.

## 2. GitHub OAuth (Sign-In & Repository Access)
1. Open GitHub Settings → Developer settings → OAuth Apps → New OAuth App.
2. Set Authorization callback URL:
   `http://127.0.0.1:5000/api/auth/github/callback`
3. Set `GITHUB_CLIENT_ID` and `GITHUB_CLIENT_SECRET` in `backend\.env`.

## 3. Google Gemini API
1. Generate an API key in Google AI Studio (https://aistudio.google.com/).
2. Set `GEMINI_API_KEY` in `backend\.env` (never expose this key to frontend JS).
