from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from jose import jwt, JWTError

# 1. Create the FastAPI app
app = FastAPI()

# 2. Constants from the assignment
ISSUER = "https://idp.exam.local"
AUDIENCE = "tds-sw69v7yt.apps.exam.local"
ALGORITHM = "RS256"

# 3. The IdP public key (RS256) as a single Python string
PUBLIC_KEY = """-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA2okOHspNjgA+2rTLbeuY
cxiP/hG8C6Sb9iwg3yiLAA4HCnpITcbWCSelbvbYGuc3EbNy4xFyf5Cbj5DHJMID
EkryOgyd2giIIIBOUBj8S63uGcnRpOBh9NFatfNwheKuzsPuVNldu6A9cNteNpXc
WyJjG2axVfmq7i6SuKr1JoWYG7xTTAvKPujSl4OtsQfO3h5NepzdfXpr28oNnzfW
ed+zclR6BcmNNo/WVfJ4xyCLSf0BCOgdTgW6PdaChd1l9VDetJZVEgC5tkyvXsfI
SI6iyrYbKR0NEBSqq4XkadEjsCs4F1RncsS4LlgniT7GlkL9Mce3b0wGLs9/7ZIX
dQIDAQAB
-----END PUBLIC KEY-----"""

# 4. Request model: expects {"token": "<JWT string>"}
class TokenRequest(BaseModel):
    token: str

# 5. Response model for valid tokens
class VerifyResponse(BaseModel):
    valid: bool
    email: str | None = None
    sub: str | None = None
    aud: str | None = None


@app.post("/verify", response_model=VerifyResponse)
async def verify_token(body: TokenRequest):
    """
    POST /verify
    Request body: {"token": "<JWT string>"}
    On valid token: 200 + {"valid": true, "email": "...", "sub": "...", "aud": "..."}
    On invalid token: 401 + {"valid": false}
    """
    token = body.token

    try:
        # 6. Decode and verify the JWT
        # - PUBLIC_KEY: verifies the RS256 signature
        # - algorithms=[ALGORITHM]: only accept RS256
        # - audience=AUDIENCE, issuer=ISSUER: jose will check these claims
        payload = jwt.decode(
            token,
            PUBLIC_KEY,
            algorithms=[ALGORITHM],
            audience=AUDIENCE,
            issuer=ISSUER,
        )
        # If decode succeeds, signature, iss, aud, and exp are all valid.
        # jwt.decode will raise JWTError if anything fails.

    except JWTError:
        # Any problem (bad signature, wrong issuer/audience, expired, etc.)
        # → treat as invalid token.
        raise HTTPException(status_code=401, detail={"valid": False})

    # 7. Extract the claims we need to return
    email = payload.get("email")
    sub = payload.get("sub")
    aud = payload.get("aud")

    # 8. Return the structured response for a valid token
    return VerifyResponse(
        valid=True,
        email=email,
        sub=sub,
        aud=aud,
    )