#!/usr/bin/env python3
"""JWT (JSON Web Token) creation and validation."""
import json,hmac,hashlib,base64,time
def b64url_encode(data):
    if isinstance(data,str): data=data.encode()
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()
def b64url_decode(s):
    s+="="*(4-len(s)%4);return base64.urlsafe_b64decode(s)
def create(payload,secret,algorithm="HS256"):
    header={"alg":algorithm,"typ":"JWT"}
    h=b64url_encode(json.dumps(header));p=b64url_encode(json.dumps(payload))
    signing_input=f"{h}.{p}"
    if algorithm=="HS256": sig=hmac.new(secret.encode(),signing_input.encode(),hashlib.sha256).digest()
    elif algorithm=="HS384": sig=hmac.new(secret.encode(),signing_input.encode(),hashlib.sha384).digest()
    elif algorithm=="HS512": sig=hmac.new(secret.encode(),signing_input.encode(),hashlib.sha512).digest()
    else: raise ValueError(f"Unsupported: {algorithm}")
    return f"{signing_input}.{b64url_encode(sig)}"
def decode(token,secret=None,verify=True):
    parts=token.split(".")
    if len(parts)!=3: raise ValueError("Invalid JWT")
    header=json.loads(b64url_decode(parts[0]))
    payload=json.loads(b64url_decode(parts[1]))
    if verify and secret:
        expected=create(payload,secret,header.get("alg","HS256"))
        if expected!=token: raise ValueError("Invalid signature")
    if "exp" in payload and payload["exp"]<time.time(): raise ValueError("Token expired")
    return header,payload
if __name__=="__main__":
    secret="my-secret-key"
    token=create({"sub":"user123","name":"Test","iat":int(time.time()),"exp":int(time.time())+3600},secret)
    print(f"JWT: {token[:50]}...")
    h,p=decode(token,secret)
    assert p["sub"]=="user123";assert h["alg"]=="HS256"
    try: decode(token,"wrong-secret")
    except ValueError: print("Invalid secret correctly rejected")
    print("JWT OK")
