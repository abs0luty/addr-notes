import sys,os,json,time,threading,hashlib,concurrent.futures
from pathlib import Path
import requests
from embit.transaction import Transaction,TransactionInput,TransactionOutput,Witness
from embit.script import Script
TAG=hashlib.sha256(b'BIP0340/challenge').digest()
CURVE_N=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
CUTOFF_HEIGHT=962840
HOSTS=['https://blockstream.info/api','https://mempool.ninja/api']
_local=threading.local()
def session():
 if not hasattr(_local,'s'): _local.s=requests.Session()
 return _local.s
def getjson(host,path):
 s=session(); err=None
 for att in range(5):
  try:
   r=s.get(host+path,timeout=25); 
   if r.status_code==429: time.sleep(0.5+att*0.8); err='429'; continue
   r.raise_for_status(); return r.json()
  except Exception as e: err=str(e)[:120]; time.sleep(0.4+0.6*att)
 raise RuntimeError(err)
def fetch_one(addr,maxtx=None,detail=True):
 pub=Script.from_address(addr).data[2:]; txs=[]; last=None; seen=set(); pages=0
 while True:
  host=HOSTS[(hash(addr)+pages)%len(HOSTS)]
  page=getjson(host,f'/address/{addr}/txs'+(f'/chain/{last}' if last else ''))
  pages+=1
  if not page: break
  new=[x for x in page if x['txid'] not in seen]
  if not new: break
  txs+=new; seen.update(x['txid'] for x in new); last=new[-1]['txid']
  if maxtx and len(txs)>=maxtx: break
 pairs=[]; details=[]; pre_pairs=[]
 for tx in txs:
  rel=[(i,v) for i,v in enumerate(tx['vin']) if (v.get('prevout') or {}).get('scriptpubkey_address')==addr and (v.get('prevout') or {}).get('scriptpubkey','').startswith('5120')]
  if not rel: continue
  try:
   ins=[TransactionInput(bytes.fromhex(v['txid']),int(v['vout']),Script(bytes.fromhex(v.get('scriptsig',''))),int(v.get('sequence',0xffffffff)),Witness([bytes.fromhex(x) for x in (v.get('witness') or [])])) for v in tx['vin']]
   outs=[TransactionOutput(int(o['value']),Script(bytes.fromhex(o['scriptpubkey']))) for o in tx['vout']]
   parsed=Transaction(version=int(tx['version']),vin=ins,vout=outs,locktime=int(tx['locktime']))
   spks=[]; vals=[]
   for v in tx['vin']:
    pv=v['prevout']; spks.append(Script(bytes.fromhex(pv['scriptpubkey']))); vals.append(int(pv['value']))
  except Exception: continue
  for idx,vin in rel:
   wit=vin.get('witness') or []
   if len(wit) not in (1,2): continue
   sig=bytes.fromhex(wit[0]); annex=None
   if len(wit)==2:
    if wit[1].startswith('50'): annex=bytes.fromhex(wit[1])
    else: continue
   if len(sig)==64: sig64=sig; ht=0
   elif len(sig)==65: sig64=sig[:64]; ht=sig[64]
   else: continue
   try: e=parsed.sighash_taproot(idx,spks,vals,sighash=ht,annex=annex)
   except Exception: continue
   rr=sig64[:32]; ss=sig64[32:]; chal=int.from_bytes(hashlib.sha256(TAG+TAG+rr+pub+bytes.fromhex(e.hex())).digest(),'big')%CURVE_N
   pairs.append((chal,int.from_bytes(ss,'big')))
   h=tx.get('status',{}).get('block_height')
   if h is not None and h<=CUTOFF_HEIGHT: pre_pairs.append((chal,int.from_bytes(ss,'big')))
   if detail: details.append({'txid':tx['txid'],'vin':idx,'ht':ht,'height':h,'sighash':e.hex(),'challenge':f'{chal:064x}','r':rr.hex(),'s':ss.hex()})
 return pairs,details,pre_pairs,pages,len(txs)
def work(item):
 addr,n_tx,bal=item; t0=time.time()
 try:
  pairs,det,pre_pairs,pages,ntx=fetch_one(addr)
  Path(f'pairs/{addr}.txt').write_text(''.join(f'{e:064x},{s:064x}\n' for e,s in pairs))
  Path('pairs_pre').mkdir(exist_ok=True)
  Path(f'pairs_pre/{addr}.txt').write_text(''.join(f'{e:064x},{s:064x}\n' for e,s in pre_pairs))
  Path(f'pairdetails/{addr}.json').write_text(json.dumps(det,separators=(',',':')))
  return addr,len(pairs),len(pre_pairs),pages,ntx,time.time()-t0,None
 except Exception as e:
  return addr,0,0,0,time.time()-t0,str(e)[:200]
def main():
 inp=sys.argv[1]; idx=int(sys.argv[2]); n=int(sys.argv[3]); workers=int(sys.argv[4]) if len(sys.argv)>4 else 12
 rows=[l.strip().split('\t') for l in open(inp) if l.strip() and not l.startswith('address')]
 rows=[r for i,r in enumerate(rows) if i%n==idx]
 print('worker',idx,'rows',len(rows),'workers',workers,flush=True)
 out=[]; lock=threading.Lock(); t0=time.time()
 with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
  futs={ex.submit(work,r):r for r in rows}
  for k,fut in enumerate(concurrent.futures.as_completed(futs)):
   res=fut.result(); out.append(res)
   if k%5==0: print('done',k,'/',len(rows),'last',res,'elapsed',round(time.time()-t0,1),flush=True)
 print('DONE worker',idx,'elapsed',round(time.time()-t0,1),flush=True)
 json.dump(out,open(f'research/taproot_scan/fetch_status_{idx}.json','w'))
if __name__=='__main__': main()
