from fastapi import FastAPI

app = FastAPI(title="scorer")


@app.get("/healthz")
def healthz():
    return {"status": "ok"}