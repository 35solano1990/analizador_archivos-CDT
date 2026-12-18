"""Local, fixed-length binary analysis. No external dependency."""
import struct, math, re
from collections import Counter
from dataclasses import dataclass

MAX_FILE=50*1024*1024
MAX_EDIT=4096
MAX_HISTORY=200
PAGE=200

def hx(n): return f"0x{n:08X}"
def offset(s):
    s=s.strip()
    if not re.fullmatch(r"(?:0x[\da-f]+|[0-9]+)",s,re.I): raise ValueError("Offset inválido.")
    return int(s,16 if s.lower().startswith("0x") else 10)

def encode(kind,s,length=None):
    if kind=="Hex":
        v=re.sub(r"\s+","",s)
        if not re.fullmatch(r"(?:[0-9a-f]{2})+",v,re.I) or len(v)>MAX_EDIT*2: raise ValueError("Introduce pares hexadecimales (1–4096 bytes).")
        return bytes.fromhex(v)
    if kind=="ASCII":
        if not s or len(s)>MAX_EDIT or not all(32<=ord(x)<=126 for x in s): raise ValueError("Texto ASCII imprimible de 1–4096 bytes.")
        if length is not None and len(s)!=length: raise ValueError("Mantén exactamente la longitud indicada.")
        return s.encode("ascii")
    if kind=="Float32 LE":
        v=float(s)
        try: out=struct.pack("<f",v)
        except OverflowError: raise ValueError("Float32 fuera de rango.") from None
        if not math.isfinite(v) or not math.isfinite(struct.unpack("<f",out)[0]): raise ValueError("Float32 fuera de rango.")
        return out
    size={"UInt8":1,"UInt16 LE":2,"UInt32 LE":4}[kind]
    v=offset(s)
    if v>=2**(8*size): raise ValueError("Valor fuera de rango.")
    return v.to_bytes(size,"little")

def initial(data):
    if len(data)<24:return []
    n=struct.unpack_from("<I",data)[0]
    if not 2<=n<=100000 or 4+20*n>len(data): return []
    rows=[struct.unpack_from("<5I",data,4+20*i) for i in range(n)]
    return rows if all(r[0]==i for i,r in enumerate(rows)) else []

def protected(start,length,count):
    if not count:return False
    end=start+length
    if start<4:return True
    for i in range(max(0,(start-4)//20),min(count,(end-4)//20+1)):
        a=4+20*i
        if start<a+4 and end>a:return True
    return False

def texts(data,minimum=6,query=""):
    rx=re.compile(rb"[ -~]{"+str(minimum).encode()+rb",}")
    q=query.casefold()
    for m in rx.finditer(data):
        t=m.group().decode("ascii")
        if not q or q in t.casefold() or q in hx(m.start()).casefold(): yield m.start(),t

def search(data,pattern,limit=200):
    if not pattern:raise ValueError("Patrón vacío.")
    total=0;positions=[];i=0
    while True:
        i=data.find(pattern,i)
        if i<0:break
        total+=1
        if len(positions)<limit:positions.append(i)
        i+=1
    return total,positions

def entropy(counter,n):
    return -sum((c/n)*math.log2(c/n) for c in counter.values() if c) if n else 0

def analyze(data):
    count=Counter(data)
    blocks=[]
    for o in range(0,len(data),65536):
        b=data[o:o+65536];c=Counter(b)
        blocks.append({"offset":o,"bytes":len(b),"entropy":round(entropy(c,len(b)),4),"zeros":c[0],"ascii":sum(c[i] for i in range(32,127)),"padding_cc":c[204]})
    limit=min(len(data),4*1024*1024);candidates=[];seen=set()
    rows=initial(data)
    if rows:
        candidates.append({"offset":4,"stride":20,"count":len(rows),"evidence":"Contador e índices coincidentes"});seen.add((4,20))
    for o in range(0,max(0,limit-31),4):
        if data[o:o+4]!=b"\x01\x00\x00\x00":continue
        for stride in range(4,257,4):
            if o+6*stride+4>limit:break
            if not all(data[o+j*stride:o+j*stride+4]==struct.pack("<I",j+1) for j in range(1,7)):continue
            start=o;first=1;n=7
            if o>=stride and data[o-stride:o-stride+4]==b"\0"*4:start=o-stride;first=0;n+=1
            if (start,stride) in seen:continue
            while n<100000 and start+n*stride+4<=limit and struct.unpack_from("<I",data,start+n*stride)[0]==first+n:n+=1
            if n>=8:seen.add((start,stride));candidates.append({"offset":start,"stride":stride,"count":n,"evidence":"IDs UInt32 LE consecutivos"})
    candidates.sort(key=lambda x:(-x["count"],x["offset"]))
    return {"size":len(data),"entropy":round(entropy(count,len(data)),4),"zeros":count[0],"ascii":sum(count[i] for i in range(32,127)),"scan_limit":limit,"candidates":candidates[:100],"blocks":blocks,"heuristic":True}

def diff(a,b):
    total=0;first=[]
    for i in range(max(len(a),len(b))):
        x=a[i] if i<len(a) else None;y=b[i] if i<len(b) else None
        if x!=y:
            total+=1
            if len(first)<200:first.append({"offset":i,"working":x,"reference":y})
    return total,first

@dataclass(frozen=True)
class Change:
    offset:int
    before:bytes
    after:bytes

class Document:
    def __init__(self,data):
        if len(data)>MAX_FILE: raise ValueError("Archivo mayor a 50 MiB.")
        self.original=bytes(data);self.data=bytearray(data);self.baseline=len(initial(data));self.undo=[];self.redo=[]
    def preview(self,o,value):
        if not value or len(value)>MAX_EDIT or o<0 or o+len(value)>len(self.data):raise ValueError("Edición fuera de los límites.")
        if protected(o,len(value),self.baseline):raise ValueError("Contador e índices iniciales protegidos.")
        before=bytes(self.data[o:o+len(value)])
        if before==value:raise ValueError("Sin diferencias.")
        return Change(o,before,bytes(value))
    def apply(self,change):
        if len(self.undo)>=MAX_HISTORY:raise ValueError("Límite de 200 ediciones. Guarda una copia y vuelve a abrirla.")
        if self.preview(change.offset,change.after)!=change:raise ValueError("La vista previa caducó.")
        self.data[change.offset:change.offset+len(change.after)]=change.after;self.undo.append(change);self.redo.clear()
    def undo_one(self):
        if self.undo:
            p=self.undo.pop();self.data[p.offset:p.offset+len(p.before)]=p.before;self.redo.append(p)
    def redo_one(self):
        if self.redo:
            p=self.redo.pop();self.data[p.offset:p.offset+len(p.after)]=p.after;self.undo.append(p)
    def restore(self):self.data[:]=self.original;self.undo.clear();self.redo.clear()
    def valid(self):return len(self.data)==len(self.original) and (not self.baseline or len(initial(self.data))==self.baseline)
