#!/usr/bin/env python3
import base64, hashlib, json, os, signal, struct, time, urllib.request, zlib
from pathlib import Path
from blake3 import blake3

RPC_URL = os.getenv("BITCOIND_RPC_URL", "http://127.0.0.1:18443")
RPC_USER = os.getenv("BITCOIND_RPC_USER", "rpcuser")
RPC_PASSWORD = os.getenv("BITCOIND_RPC_PASSWORD", "rpcpassword")
AUTOSUBMIT = os.getenv("AUTOSUBMIT", "false").lower() in {"1","true","yes","on"}
INTERVAL = int(os.getenv("BLOCK_INTERVAL", "10"))
STATE_FILE = Path("data/godchain_state.json")
RUNNING = True
TAG = b"GODCHAIN"

def sha256(x): return hashlib.sha256(x).digest()
def hash256(x): return sha256(sha256(x))
def canonical(x): return json.dumps(x, sort_keys=True, separators=(",",":")).encode()
def blake3_256(x): return blake3(x).digest(length=32)
def tiger128_test(x): return sha256(b"TIGER128|TEST-ONLY|"+x)[:16]
def haval192_test(x): return sha256(b"HAVAL192|TEST-ONLY|"+x)[:24]

def joatt(payload, previous):
    b3 = blake3_256(b"JOATT-BLAKE3|"+previous+b"|"+payload)
    root = sha256(b"JOATT|"+previous+b"|"+b3+b"|"+payload)
    pbkdf = hashlib.pbkdf2_hmac("sha512", root, b"JOATT-SALT-TEST-ONLY", 2048, 64)
    tiger = tiger128_test(pbkdf)
    haval = haval192_test(tiger+pbkdf)
    adler = zlib.adler32(haval) & 0xffffffff
    ident = hash256(b"JOATT-ID64|"+b3+tiger+haval+adler.to_bytes(4,"big"))[:8]
    state = sha256(b"JOATT-STATE256|"+b3+root+pbkdf+tiger+haval+ident)
    return {"blake3":b3.hex(),"root_sha256":root.hex(),"pbkdf2_sha512":pbkdf.hex(),
            "tiger128_test":tiger.hex(),"haval192_test":haval.hex(),
            "adler32":f"{adler:08x}","identifier64":ident.hex(),"state256":state.hex()}

def rpc(method, params=None):
    body=json.dumps({"jsonrpc":"1.0","id":"godchain","method":method,"params":params or []}).encode()
    auth=base64.b64encode(f"{RPC_USER}:{RPC_PASSWORD}".encode()).decode()
    req=urllib.request.Request(RPC_URL,data=body,headers={"Content-Type":"application/json","Authorization":"Basic "+auth})
    with urllib.request.urlopen(req,timeout=30) as r: result=json.loads(r.read().decode())
    if result.get("error") is not None: raise RuntimeError(result["error"])
    return result["result"]

def varint(n):
    if n < 0xfd: return bytes([n])
    if n <= 0xffff: return b"\xfd"+struct.pack("<H",n)
    if n <= 0xffffffff: return b"\xfe"+struct.pack("<I",n)
    return b"\xff"+struct.pack("<Q",n)

def merkle_root(items):
    level=list(items)
    if not level: raise ValueError("empty transaction list")
    while len(level)>1:
        if len(level)%2: level.append(level[-1])
        level=[hash256(level[i]+level[i+1]) for i in range(0,len(level),2)]
    return level[0]

def build_coinbase(height, commitment):
    h=height.to_bytes(max(1,(height.bit_length()+7)//8),"little")
    script_sig=bytes([len(h)])+h+b"GODCHAIN"
    payload=TAG+b"|"+commitment
    script_pubkey=b"\x6a"+bytes([len(payload)])+payload
    tx=bytearray(struct.pack("<I",2))
    tx+=varint(1)+b"\x00"*32+b"\xff"*4
    tx+=varint(len(script_sig))+script_sig+b"\xff"*4
    tx+=varint(1)+struct.pack("<Q",0)+varint(len(script_pubkey))+script_pubkey
    tx+=b"\x00"*4
    raw=bytes(tx)
    return raw,hash256(raw)

def header(version, prev, merkle, timestamp, bits, nonce):
    return struct.pack("<I",version)+bytes.fromhex(prev)[::-1]+merkle+struct.pack("<I",timestamp)+bytes.fromhex(bits)[::-1]+struct.pack("<I",nonce)

def compact_target(bits):
    c=int(bits,16); e=c>>24; m=c&0x007fffff
    return m >> (8*(3-e)) if e<=3 else m << (8*(e-3))

def load_state():
    if not STATE_FILE.exists(): return b"\x00"*32
    try:
        raw=bytes.fromhex(json.loads(STATE_FILE.read_text()).get("state256",""))
        return raw if len(raw)==32 else b"\x00"*32
    except Exception: return b"\x00"*32

def save_state(s):
    STATE_FILE.parent.mkdir(parents=True,exist_ok=True)
    STATE_FILE.write_text(json.dumps(s,indent=2))

def cycle():
    previous=load_state()
    state=joatt(canonical({"time":int(time.time()),"purpose":"BITCOIN-REGTEST-COMMITMENT"}),previous)
    save_state(state)
    template=rpc("getblocktemplate",[{"rules":["segwit"]}])
    commitment=hash256(TAG+b"|"+bytes.fromhex(state["state256"]))
    coinbase,cbid=build_coinbase(int(template["height"]),commitment)
    txids=[cbid]+[bytes.fromhex(t["txid"])[::-1] for t in template.get("transactions",[])]
    rawtx=[coinbase]+[bytes.fromhex(t["data"]) for t in template.get("transactions",[])]
    merkle=merkle_root(txids)
    target=compact_target(template["bits"])
    for nonce in range(0,0x100000000):
        h=header(int(template["version"]),template["previousblockhash"],merkle,int(template["curtime"]),template["bits"],nonce)
        digest=hash256(h)[::-1]
        if int.from_bytes(digest,"big")<=target:
            block=(h+varint(len(rawtx))+b"".join(rawtx)).hex()
            Path("data").mkdir(exist_ok=True)
            Path("data/last_block.hex").write_text(block)
            print("[MINED]",digest.hex())
            if AUTOSUBMIT:
                print("[SUBMITBLOCK]",rpc("submitblock",[block]))
            else:
                print("[DRY RUN] AUTOSUBMIT=false; block saved to data/last_block.hex")
            return
    raise RuntimeError("nonce space exhausted")

def stop(signum,frame):
    global RUNNING
    RUNNING=False

signal.signal(signal.SIGINT,stop)
signal.signal(signal.SIGTERM,stop)

if __name__=="__main__":
    print("GODCHAIN -> Bitcoin Core automation")
    print("RPC:",RPC_URL,"AUTOSUBMIT:",AUTOSUBMIT)
    while RUNNING:
        try: cycle()
        except Exception as e: print("[ERROR]",e)
        for _ in range(INTERVAL):
            if not RUNNING: break
            time.sleep(1)
