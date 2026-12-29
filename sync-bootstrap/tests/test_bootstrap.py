import json,os,socket,struct,sys,threading
sys.path.insert(0,os.path.join(os.path.dirname(__file__),'..'))
import kat_bootstrap as kb
def test_gateway_block1_verify():
    # Public testnet block 1 header fields (chain data, no wallet info).
    b={'height':1,'hash':'a311186624bd8df330da4c520c6d14cc29c313b0567c179a00868f76fe11fb2c',
       'previousblockhash':kb.GENESIS,'merkleroot':'f5ab516664ff37da4b14106f10d5cd7cf6b052a83b227203694a0a34fec334ae',
       'time':1797448461,'bits':'1f0fffff','nonce':2239,'version':4,'subsidySat':1237500000}
    assert kb.verify_gateway_block(b,kb.GENESIS)
    bad=dict(b); bad['nonce']=999
    try: kb.verify_gateway_block(bad,kb.GENESIS); assert False
    except ValueError: pass
def test_msg_framing():
    m=kb.msg('ping',b'12345678'); assert m[:4]==kb.MAGIC and m[4:8]==b'ping'
def mock_seed():
    srv=socket.socket(); srv.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); srv.bind(('127.0.0.1',0)); srv.listen(1)
    port=srv.getsockname()[1]
    def run():
        c,_=srv.accept(); buf=b''
        def recv():
            nonlocal buf
            while len(buf)<24: buf+=c.recv(65536)
            ln=struct.unpack_from('<I',buf,16)[0]
            while len(buf)<24+ln: buf+=c.recv(65536)
            cmd=buf[4:16].split(b'\0')[0].decode(); pay=buf[24:24+ln]; buf=buf[24+ln:]; return cmd,pay
        cmd,_=recv(); assert cmd=='version'
        c.sendall(kb.msg('version',kb.version_payload(height=4336))); c.sendall(kb.msg('verack'))
        for _ in range(6):
            cmd,pay=recv()
            if cmd=='getheaders':
                hdr=bytes(80); c.sendall(kb.msg('headers',kb.varint(1)+hdr+b'\0'))
            if cmd=='getdata':
                blk=bytes(80)+b'\x01'+bytes(100); c.sendall(kb.msg('block',blk))
    threading.Thread(target=run,daemon=True).start(); return port
def test_probe_mock():
    r=kb.probe('127.0.0.1',mock_seed(),'base')
    assert r['headers_received']==1 and r['block1_bytes']==181 and r['peer']['height']==4336
if __name__=='__main__':
    test_gateway_block1_verify(); test_msg_framing(); test_probe_mock(); print('3/3 pass')
