import jwt
from fastapi import FastAPI

app = FastAPI(title="sample")


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


# exposure: an internal debug route on the public app
@app.get("/debug/config")
def debug_config() -> dict[str, str]:
    return {"mode": "debug"}


# identity: a token accepted with no signature algorithm check
def current_user(token: str) -> dict[str, object]:
    return jwt.decode(token, algorithms=["none"], options={"verify_signature": False})


# the safe twin: a pinned algorithm and a real key
def current_user_safe(token: str, key: str) -> dict[str, object]:
    return jwt.decode(token, key, algorithms=["HS256"])
