#!/usr/bin/env python3
"""KAT Pi sync bootstrap: diagnose seed sync + relay blocks (fallback).
Path: gateway verifies header chain (hash/prev/subsidy) -> seed P2P getdata
(MSG_WITNESS_BLOCK) -> local katd submitblock RPC in height order.
katd itself validates RandomX/premine/scripts; nothing trusted blindly.
No transactions created."""
import argparse, base64, hashlib, json, os, socket, struct, sys, time, urllib.request, urllib.error
MAGIC=bytes.fromhex('4b415474'); GENESIS='00000000099973128de7aa365e79c0ef1493fd8f1e7ece02b0d7e3ed18f4d878'
H1='a311186624bd8df330da4c520c6d14cc29c313b0567c179a00868f76fe11fb2c'
def sha256d(b): return hashlib.sha256(hashlib.sha256(b).digest()).digest()
def varint(n):
    if n<0xfd: return bytes([n])
    if n<=0xffff: return b'\xfd'+struct.pack('<H',n)
    if n<=0xffffffff: return b'\xfe'+struct.pack('<I',n)
    return b'\xff'+struct.pack('<Q',n)
def read_varint(b,o):
    x=b[o]
    if x<0xfd: return x,o+1
    if x==0xfd: return struct.unpack_from('<H',b,o+1)[0],o+3
    if x==0xfe: return struct.unpack_from('<I',b,o+1)[0],o+5
    return struct.unpack_from('<Q',b,o+1)[0],o+9
def msg(cmd,payload=b''):
    return MAGIC+cmd.encode().ljust(12,b'\0')+struct.pack('<I',len(payload))+sha256d(payload)[:4]+payload
def addr_bytes(services=0):
    return struct.pack('<Q',services)+b'\0'*10+b'\xff\xff\0\0\0\0'+struct.pack('>H',19333)
def version_payload(proto=70016,services=0x409,ua=b'/Satoshi:29.0.0/',height=0,relay=1):
    return (struct.pack('<iQq',proto,services,int(time.time()))+addr_bytes(services)+addr_bytes(0)
            +struct.pack('<Q',0x4b41544e4f444531)+varint(len(ua))+ua+struct.pack('<iB',height,relay))
class Peer:
    def __init__(self,host,port,timeout=20):
        self.s=socket.create_connection((host,port),timeout=timeout); self.s.settimeout(timeout); self.buf=b''; self.counts={}
    def send(self,cmd,payload=b''): self.s.sendall(msg(cmd,payload))
    def recv_msg(self,timeout=None):
        if timeout: self.s.settimeout(timeout)
        while len(self.buf)<24:
            d=self.s.recv(65536)
            if not d: raise ConnectionError('peer closed')
            self.buf+=d
        if self.buf[:4]!=MAGIC: raise ValueError(f'bad magic {self.buf[:4].hex()}')
        cmd=self.buf[4:16].split(b'\0')[0].decode(); ln=struct.unpack_from('<I',self.buf,16)[0]
        while len(self.buf)<24+ln:
            d=self.s.recv(262144)
            if not d: raise ConnectionError('peer closed mid-msg')
            self.buf+=d
        payload=self.buf[24:24+ln]; chk=self.buf[20:24]; self.buf=self.buf[24+ln:]
        if sha256d(payload)[:4]!=chk: raise ValueError(f'bad checksum {cmd}')
        self.counts[cmd]=self.counts.get(cmd,0)+1
        return cmd,payload
    def handshake(self,**kw):
        self.send('version',version_payload(**kw)); peer_ver=None; got_verack=False; deadline=time.time()+20
        while time.time()<deadline and not (peer_ver and got_verack):
            cmd,p=self.recv_msg(max(1,deadline-time.time()))
            if cmd=='version':
                proto,services=struct.unpack_from('<iQ',p,0)
                # height near end: ua varstr then i32+relay
                o=4+8+8+26+26+8; ualen,o=read_varint(p,o); ua=p[o:o+ualen]; o+=ualen
                height=struct.unpack_from('<i',p,o)[0] if len(p)>=o+4 else None
                peer_ver={'protocol':proto,'services':hex(services),'ua':ua.decode(errors='replace'),'height':height}
                self.send('verack')
            elif cmd=='verack': got_verack=True
            elif cmd=='ping': self.send('pong',p)
        if not peer_ver: raise ConnectionError('no version from seed')
        return peer_ver
    def collect(self,seconds,want=()):
        out=[]; deadline=time.time()+seconds
        while time.time()<deadline:
            try: cmd,p=self.recv_msg(max(.1,deadline-time.time()))
            except (socket.timeout,TimeoutError): break
            if cmd=='ping': self.send('pong',p)
            if cmd in want: out.append((cmd,p))
            if want and len(out)>=len(want) and all(any(c==w for c,_ in out) for w in want): break
        return out
def getheaders_payload(locator_display):
    loc=bytes.fromhex(locator_display)[::-1]
    return struct.pack('<I',70016)+varint(1)+loc+b'\0'*32
def header_bytes(b):
    return (struct.pack('<i',b['version'])+bytes.fromhex(b['previousblockhash'])[::-1]
      +bytes.fromhex(b['merkleroot'])[::-1]+struct.pack('<III',b['time'],int(b['bits'],16),b['nonce']))
def verify_gateway_block(b,prev_hash):
    h=sha256d(header_bytes(b))[::-1].hex()
    if h!=b['hash']: raise ValueError(f"h{b['height']} header hash {h} != gateway {b['hash']}")
    if b['previousblockhash']!=prev_hash: raise ValueError(f"h{b['height']} prev discontinuity")
    # subsidy/premine: tranche heights 17280k none below; coinbase=subsidy+fees
    expect=1237500000+(175000000000 if b['height'] and b['height']%17280==0 and b['height']//17280<=120 else 0)
    if b.get('subsidySat') is not None and b['subsidySat']!=expect:
        raise ValueError(f"h{b['height']} subsidy {b['subsidySat']} != {expect}")
    return True
class Gateway:
    def __init__(self,base='https://gateway.8ie8ieengine.xyz',pace=0.55,cache=None):
        self.base=base.rstrip('/'); self.pace=pace; self.cache=cache; self.last=0
        self.data={}
        if cache and os.path.exists(cache):
            try: self.data=json.load(open(cache))
            except Exception: self.data={}
    def get(self,path):
        now=time.time(); wait=self.pace-(now-self.last)
        if wait>0: time.sleep(wait)
        req=urllib.request.Request(self.base+path,headers={'Origin':'https://8ie8ieengine.xyz','Accept':'application/json'})
        with urllib.request.urlopen(req,timeout=30) as r: d=json.load(r)
        self.last=time.time(); return d
    def status(self): return self.get('/status')
    def block(self,h):
        k=str(h)
        if k in self.data: return self.data[k]
        b=self.get(f'/block/{h}')['block']; self.data[k]=b
        if self.cache:
            tmp=self.cache+'.tmp'; json.dump(self.data,open(tmp,'w')); os.replace(tmp,self.cache)
        return b
class RPC:
    def __init__(self,datadir=None,port=19332):
        datadir=datadir or os.path.expanduser('~/.kat')
        cookie=open(os.path.join(datadir,'testnet3','.cookie')).read().strip()
        self.auth=base64.b64encode(cookie.encode()).decode(); self.url=f'http://127.0.0.1:{port}/'
    def call(self,method,params=[]):
        req=urllib.request.Request(self.url,data=json.dumps({'jsonrpc':'1.0','id':'bootstrap','method':method,'params':params}).encode(),
          headers={'Authorization':'Basic '+self.auth,'Content-Type':'text/plain'})
        try:
            with urllib.request.urlopen(req,timeout=120) as r: d=json.load(r)
        except urllib.error.HTTPError as e: d=json.load(e)
        if d.get('error'): raise RuntimeError(f"{method}: {d['error']}")
        return d.get('result')
def probe(host,port,variant):
    kw={'proto':70016,'services':0x409,'ua':b'/Satoshi:29.0.0/','height':0,'relay':1}
    if variant=='relay0': kw['relay']=0
    if variant=='svc0': kw['services']=0
    if variant=='proto70015': kw['proto']=70015
    if variant=='katua': kw['ua']=b'/katd:29.0.0/'
    p=Peer(host,port); info=p.handshake(**kw)
    p.send('sendheaders'); p.send('getheaders',getheaders_payload(GENESIS))
    got=p.collect(12,want=('headers',))
    headers=0
    for cmd,pay in got:
        if cmd=='headers': headers,_=read_varint(pay,0)
    # getdata block 1 (witness)
    inv=varint(1)+struct.pack('<I',0x40000002)+bytes.fromhex(H1)[::-1]
    p.send('getdata',inv); got2=p.collect(12,want=('block','notfound'))
    block_bytes=next((len(pay) for c,pay in got2 if c=='block'),0)
    return {'variant':variant,'peer':info,'msg_counts':p.counts,'headers_received':headers,'block1_bytes':block_bytes}
def sync(args):
    rpc=RPC(args.datadir); gw=Gateway(args.gateway,pace=args.pace,cache=args.cache)
    st=gw.status(); tip=st['height']
    if st.get('genesisHash')!=GENESIS: raise SystemExit('gateway genesis mismatch')
    local=rpc.call('getblockcount'); best=rpc.call('getbestblockhash')
    print(f'local height={local} best={best} gateway tip={tip}',flush=True)
    if local>=tip: print('already at tip'); return 0
    # verify gateway chain local+1..tip (prev continuity from local best)
    blocks=[]; prev=best
    for h in range(local+1,tip+1):
        b=gw.block(h); verify_gateway_block(b,prev); prev=b['hash']; blocks.append(b)
        if h%250==0: print(f'verified gateway headers to {h}',flush=True)
    print(f'gateway header chain verified {local+1}..{tip}',flush=True)
    p=Peer(args.seed,args.port); info=p.handshake(); print('seed',info,flush=True)
    p.send('sendheaders')
    idx=0
    while idx<len(blocks):
        batch=blocks[idx:idx+args.batch]
        inv=varint(len(batch))+b''.join(struct.pack('<I',0x40000002)+bytes.fromhex(b['hash'])[::-1] for b in batch)
        p.send('getdata',inv)
        received={}
        deadline=time.time()+args.block_timeout
        while len(received)<len(batch) and time.time()<deadline:
            try: cmd,pay=p.recv_msg(max(1,deadline-time.time()))
            except (socket.timeout,TimeoutError): break
            if cmd=='ping': p.send('pong',pay)
            elif cmd=='block':
                bh=sha256d(pay[:80])[::-1].hex(); received[bh]=pay
            elif cmd=='notfound': print('seed notfound',pay.hex()[:80],flush=True)
        if not received:
            raise SystemExit(f'seed served no blocks at height {batch[0]["height"]} counts={p.counts} — getdata also blocked; live seed code/operator needed')
        for b in batch:
            raw=received.get(b['hash'])
            if raw is None: raise SystemExit(f"missing block {b['height']} {b['hash']} got {list(received)}")
            res=rpc.call('submitblock',[raw.hex()])
            if res not in (None,'duplicate'):
                raise SystemExit(f"submitblock h{b['height']} rejected: {res}")
            idx+=1
            if idx%50==0 or idx==len(blocks):
                print(f"submitted to h{b['height']} local={rpc.call('getblockcount')}",flush=True)
    print('local height now',rpc.call('getblockcount'),'best',rpc.call('getbestblockhash'))
    print('headers',rpc.call('getblockchaininfo').get('headers'),'IBD',rpc.call('getblockchaininfo').get('initialblockdownload'))
    return 0
def main():
    ap=argparse.ArgumentParser(); sub=ap.add_subparsers(dest='cmd',required=True)
    for name in ('probe','sync'):
        s=sub.add_parser(name); s.add_argument('--seed',default='testnet-seed.8ie8ieengine.xyz'); s.add_argument('--port',type=int,default=19333)
        if name=='probe': s.add_argument('--variant',default='base',choices=['base','relay0','svc0','proto70015','katua','all'])
        else:
            s.add_argument('--gateway',default='https://gateway.8ie8ieengine.xyz'); s.add_argument('--datadir',default=None)
            s.add_argument('--pace',type=float,default=0.55); s.add_argument('--batch',type=int,default=16)
            s.add_argument('--block-timeout',type=int,default=60); s.add_argument('--cache',default=os.path.expanduser('~/.kat-bootstrap-cache.json'))
    a=ap.parse_args()
    if a.cmd=='probe':
        variants=['base','relay0','svc0','proto70015','katua'] if a.variant=='all' else [a.variant]
        for v in variants:
            try: print(json.dumps(probe(a.seed,a.port,v)))
            except Exception as e: print(json.dumps({'variant':v,'error':str(e)}))
        return 0
    return sync(a)
if __name__=='__main__': sys.exit(main())
