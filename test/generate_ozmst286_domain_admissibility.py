#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Derive public mathematical EC fixtures, not official vectors or Ozmst OID assignments."""
from pathlib import Path
import argparse,hashlib,json,math

BASES=(2,3,5,7,11,13,17,19,23,29,31,37,41,43,47,53,59,61,67,71,73,79,83,89,
       97,101,103,107,109,113,127,131,137,139,149,151,157,163,167,173,179,181,191,
       193,197,199,211,223,227,229,233,239,241,251,257,263,269,271,277,281,283,293,307,311)
def prime(n):
 if n<2:return False
 for b in BASES:
  if n%b==0:return n==b
 d=n-1;s=0
 while d%2==0:d//=2;s+=1
 for a in BASES:
  x=pow(a,d,n)
  if x in (1,n-1):continue
  for _ in range(s-1):
   x=x*x%n
   if x==n-1:break
  else:return False
 return True

def sqrt(n,p):
 n%=p
 if n==0:return 0
 if pow(n,(p-1)//2,p)!=1:return None
 if p%4==3:return pow(n,(p+1)//4,p)
 q=p-1;s=0
 while q%2==0:q//=2;s+=1
 z=2
 while pow(z,(p-1)//2,p)!=p-1:z+=1
 c=pow(z,q,p);x=pow(n,(q+1)//2,p);t=pow(n,q,p);m=s
 while t!=1:
  i=1;v=t*t%p
  while v!=1:v=v*v%p;i+=1
  b=pow(c,1<<(m-i-1),p);x=x*b%p;t=t*b*b%p;c=b*b%p;m=i
 return x

def add(P,Q,p,a):
 if P is None:return Q
 if Q is None:return P
 x,y=P;u,v=Q
 if x==u and (y+v)%p==0:return None
 slope=((3*x*x+a)*pow(2*y,-1,p) if P==Q else (v-y)*pow(u-x,-1,p))%p
 r=(slope*slope-x-u)%p
 return r,(slope*(x-r)-y)%p

def mul(k,P,p,a):
 R=None
 while k:
  if k&1:R=add(R,P,p,a)
  P=add(P,P,p,a);k>>=1
 return R

def point(p,a,b):
 for x in range(2,10000):
  y=sqrt((x*x*x+a*x+b)%p,p)
  if y not in (None,0):return x,y
 raise ValueError('Point search limit')

def domain(p,a,b,q,h):
 P=mul(h,point(p,a,b),p,a)
 if P is None or mul(q,P,p,a) is not None:return None
 assert prime(p) and prime(q)
 assert (p+1-h*q)**2<=4*p and q*q>16*p
 assert (4*a*a*a+27*b*b)%p!=0
 return {'p':p,'a':a,'b':b,'q':q,'h':h,'gx':P[0],'gy':P[1]}

def cm11(v,trace):
 for i in range(500000):
  u=v+8*i;p=(trace*trace+11*u*u)//4;q=p+1-trace
  if not prime(p) or not prime(q):continue
  k=(-32768)*pow(1728+32768,-1,p)%p;a=3*k%p;b=2*k%p
  n=2
  while pow(n,(p-1)//2,p)!=p-1:n+=1
  for twist in (1,n):
   result=domain(p,a*twist*twist%p,b*twist**3%p,q,1)
   if result:return result,i+1
 raise ValueError('CM candidate limit')

def embedding2():
 for i in range(500000):
  q=3*(1<<253)+1+2*i;p=2*q-1
  if not prime(q) or not prime(p) or pow(-7%p,(p-1)//2,p)!=p-1:continue
  result=domain(p,-35%p,-98%p,q,2)
  if result:
   assert pow(p,2,q)==1 and p%q!=1
   return result,i+1
 raise ValueError('Embedding candidate limit')

def j1728():
 for i in range(500000):
  p=(1<<256)-3-4*i
  if not prime(p):continue
  r=sqrt(p-1,p)
  for root in (r,p-r):
   x,y=p,root
   while y*y>p:x,y=y,x%y
   u=y;v=math.isqrt(p-u*u)
   if u*u+v*v==p:break
  else:continue
  for t in (2*u,-2*u,2*v,-2*v):
   w=p+1-t
   for h in (2,4):
    if w%h:continue
    q=w//h
    if not ((1<<254)<q<(1<<256)) or not prime(q):continue
    for a in range(1,17):
     result=domain(p,a,0,q,h)
     if result:return result,i+1
 raise ValueError('Special-j candidate limit')

def main():
 parser=argparse.ArgumentParser(description=__doc__)
 parser.add_argument('--cofactor-fixture',type=Path,required=True)
 parser.add_argument('--output',type=Path,required=True)
 args=parser.parse_args();records=[];counts={}
 original=json.loads(args.cofactor_fixture.read_text(encoding='utf-8'))
 for name in ('ANNEX-B','COFACTOR4-TEST'):
  item={k:int(v,16) for k,v in original['domains'][name].items()}
  assert prime(item['p']) and prime(item['q'])
  assert mul(item['q'],(item['gx'],item['gy']),item['p'],item['a']) is None
  records.append((name,1,item))
 for name,fn in [('FIELD255-TEST',lambda:cm11(3*(1<<125)+3,7)),
                 ('ANOMALOUS-TEST',lambda:cm11((1<<127)+1,1)),
                 ('EMBEDDING2-TEST',embedding2),('J1728-TEST',j1728)]:
  print('Deriving '+name,flush=True)
  item,count=fn();counts[name]=count;records.append((name,0,item))
 p=int('FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F',16)
 q=int('FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141',16)
 item={'p':p,'a':0,'b':7,'q':q,'h':1,'gx':int('79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798',16),'gy':int('483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8',16)}
 assert mul(q,(item['gx'],item['gy']),p,0) is None
 records.append(('J0-SECP256K1-TEST',0,item))
 # Isolate the intended mathematical conditions, rather than malformed points.
 for name,expected,d in records:
  p,q,h,a,b=(d[k] for k in ('p','q','h','a','b'))
  assert (d['gy']**2-d['gx']**3-a*d['gx']-b)%p==0
  assert (p+1-h*q)**2<=4*p and q*q>16*p
  if name=='FIELD255-TEST':assert p.bit_length()==255 and h*q!=p and a and b and all(pow(p,i,q)!=1 for i in range(1,32))
  if name=='ANOMALOUS-TEST':assert p.bit_length()==256 and h*q==p and a and b
  if name=='EMBEDDING2-TEST':assert p.bit_length()==256 and h*q!=p and a and b and pow(p,2,q)==1
  if expected:assert p.bit_length()==256 and a and b and h*q!=p and all(pow(p,i,q)!=1 for i in range(1,32))
 text='# Independent derived mathematical fixtures; not official vectors or production OID assignments.\n# name|admissible|p|a|b|q|h|gx|gy (hex integers)\n'
 for name,expected,d in records:text+='|'.join([name,str(expected)]+[format(d[k],'064x') for k in ('p','a','b','q','h','gx','gy')])+'\n'
 args.output.write_bytes(text.encode('ascii'))
 report={'source':'Supplied 1092:2009 section 5.2.3 admissibility conditions; derived regression fixtures, not official vectors','generator_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),'cofactor_fixture_sha256':hashlib.sha256(args.cofactor_fixture.read_bytes()).hexdigest(),'output_sha256':hashlib.sha256(args.output.read_bytes()).hexdigest(),'prime_checks':'64 fixed Miller-Rabin bases, additionally checked with OpenSSL BN_check_prime by consumer','candidate_counts':counts,'records':len(records),'domains':{n:{k:format(v,'x') for k,v in d.items()} for n,e,d in records}}
 args.output.with_suffix('.json').write_bytes((json.dumps(report,indent=2)+'\n').encode('utf-8'))
 print('Derived '+str(len(records))+' mathematically checked fixtures',flush=True)
if __name__=='__main__':main()