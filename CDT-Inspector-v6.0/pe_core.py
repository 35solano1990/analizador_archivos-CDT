"""Bounded static Portable Executable inspection. Never executes input."""
from __future__ import annotations
import datetime, hashlib, math, re, struct
from collections import Counter
from dataclasses import dataclass, asdict

MAX_FILE=64*1024*1024
MAX_IMPORTS=4096
MAX_EXPORTS=4096
MAX_STRINGS=500
MACHINE={0x14c:"x86 (32 bits)",0x8664:"x64 (64 bits)",0xaa64:"ARM64",0x1c4:"ARM Thumb-2"}

def entropy(b):
 if not b:return 0.0
 return round(-sum((n/len(b))*math.log2(n/len(b)) for n in Counter(b).values()),3)

class PEError(ValueError):pass

@dataclass(frozen=True)
class Section:
 name:str
 rva:int
 virtual_size:int
 raw_offset:int
 raw_size:int
 flags:int
 entropy:float
 @property
 def executable(self):return bool(self.flags & 0x20000000)
 @property
 def writable(self):return bool(self.flags & 0x80000000)

class PE:
 def __init__(self,b):
  if len(b)>MAX_FILE:raise PEError("Archivo mayor a 64 MiB.")
  self.b=bytes(b);self.warnings=[];self.sections=[];self.directories=[];self.imports=[];self.exports=[]
  if len(b)<64 or b[:2]!=b"MZ":raise PEError("No es un archivo PE válido (MZ).")
  self.pe=self.u32(0x3c);self.check(self.pe,24)
  if b[self.pe:self.pe+4]!=b"PE\0\0":raise PEError("Firma PE inválida.")
  self.machine,self.nsec,self.timestamp,_,_,opt_size,self.characteristics=self.unpack("<HHIIIHH",self.pe+4)
  if not 1<=self.nsec<=96:raise PEError("Cantidad de secciones no admitida.")
  self.opt=self.pe+24;self.check(self.opt,opt_size)
  self.magic=self.u16(self.opt)
  if self.magic==0x10b:self.bits=32;self.dd=self.opt+96;self.ptr=4;numoff=self.opt+92;minimum=96
  elif self.magic==0x20b:self.bits=64;self.dd=self.opt+112;self.ptr=8;numoff=self.opt+108;minimum=112
  else:raise PEError("Formato opcional PE no admitido.")
  if opt_size<minimum:raise PEError("Cabecera opcional truncada.")
  self.entry=self.u32(self.opt+16);self.imagebase=self.u64(self.opt+24) if self.bits==64 else self.u32(self.opt+28)
  self.headers=self.u32(self.opt+60);self.subsystem=self.u16(self.opt+68);self.dllflags=self.u16(self.opt+70)
  n=min(self.u32(numoff),16,(self.opt+opt_size-self.dd)//8)
  self.directories=[self.unpack("<II",self.dd+i*8) for i in range(n)]
  st=self.opt+opt_size;self.check(st,self.nsec*40)
  for i in range(self.nsec):
   o=st+40*i;name=b[o:o+8].rstrip(b"\0").decode("ascii","replace");vs,rv,rs,raw=self.unpack("<IIII",o+8);fl=self.u32(o+36)
   if rs and (raw>len(b) or rs>len(b)-raw):self.warnings.append(f"Sección {name}: datos delimitados incompletos.");blob=b""
   else:blob=b[raw:raw+rs] if rs else b""
   self.sections.append(Section(name,rv,vs,raw,rs,fl,entropy(blob)))
  try:self.read_imports()
  except PEError as e:self.warnings.append("Importaciones incompletas: "+str(e))
  try:self.read_exports()
  except PEError as e:self.warnings.append("Exportaciones incompletas: "+str(e))
 def check(self,o,n):
  if o<0 or n<0 or o>len(self.b) or n>len(self.b)-o:raise PEError("Lectura fuera de los límites.")
 def unpack(self,fmt,o):
  self.check(o,struct.calcsize(fmt));return struct.unpack_from(fmt,self.b,o)
 def u16(self,o):return self.unpack("<H",o)[0]
 def u32(self,o):return self.unpack("<I",o)[0]
 def u64(self,o):return self.unpack("<Q",o)[0]
 def directory(self,i):return self.directories[i] if i<len(self.directories) else (0,0)
 def section(self,rva):
  for s in self.sections:
   if s.rva<=rva<s.rva+max(s.virtual_size,s.raw_size):return s
  return None
 def rva_offset(self,rva,n=1):
  if rva<0 or n<0:raise PEError("RVA inválido.")
  if rva<self.headers and rva+n<=min(self.headers,len(self.b)):return rva
  s=self.section(rva)
  if not s:raise PEError("RVA no mapeado.")
  delta=rva-s.rva
  if delta+n>s.raw_size:raise PEError("RVA sin datos en disco.")
  o=s.raw_offset+delta;self.check(o,n);return o
 def cstr(self,rva,limit=1024):
  o=self.rva_offset(rva);s=self.section(rva)
  end_limit=min(len(self.b),o+limit,(s.raw_offset+s.raw_size) if s else self.headers)
  end=self.b.find(b"\0",o,end_limit)
  if end<0:raise PEError("Cadena sin terminador dentro de sus límites.")
  return self.b[o:end].decode("ascii","replace")
 def read_imports(self):
  rv,sz=self.directory(1)
  if not rv or not sz:return
  total=0
  for j in range(min(sz//20,1024)):
   o=self.rva_offset(rv+20*j,20);oft,_,_,nm,ft=self.unpack("<IIIII",o)
   if not any(self.b[o:o+20]):break
   lib=self.cstr(nm)
   table=oft or ft
   if not table:continue
   funcs=[]
   for k in range(MAX_IMPORTS-total):
    q=self.rva_offset(table+k*self.ptr,self.ptr);v=self.u64(q) if self.ptr==8 else self.u32(q)
    if not v:break
    flag=1<<(self.bits-1)
    fn=f"Ordinal:{v&0xffff}" if v&flag else self.cstr(v+2)
    funcs.append(fn);total+=1
   self.imports.append({"library":lib,"functions":funcs})
   if total>=MAX_IMPORTS:self.warnings.append("Límite de importaciones alcanzado.");break
 def read_exports(self):
  rv,sz=self.directory(0)
  if not rv or sz<40:return
  o=self.rva_offset(rv,40);_,_,_,_,_,base,nfunc,nname,funcs,names,ords=self.unpack("<IIHHIIIIIII",o)
  if nfunc>MAX_EXPORTS or nname>MAX_EXPORTS:self.warnings.append("Exportaciones limitadas a 4096.")
  named={}
  for i in range(min(nname,MAX_EXPORTS)):
   idx=self.u16(self.rva_offset(ords+2*i,2));name=self.cstr(self.u32(self.rva_offset(names+4*i,4)))
   if idx<nfunc:named.setdefault(idx,[]).append(name)
  for i in range(min(nfunc,MAX_EXPORTS)):
   addr=self.u32(self.rva_offset(funcs+4*i,4))
   if not addr:continue
   entry={"ordinal":base+i,"names":named.get(i,[]),"rva":addr}
   if rv<=addr<rv+sz:
    try:entry["forwarder"]=self.cstr(addr)
    except PEError:entry["forwarder"]="No legible"
   self.exports.append(entry)
 def flags(self):
  o,sz=self.directory(4)
  return {"dll":bool(self.characteristics&0x2000),"aslr_flag":bool(self.dllflags&0x40),"dep_flag":bool(self.dllflags&0x100),
          "certificate_table_present":bool(o and sz and o+sz<=len(self.b)),"certificate_bytes":sz if o and sz and o+sz<=len(self.b) else 0}
 def indicators(self):
  names={v.lower() for x in self.imports for v in x["functions"]}
  libraries={x["library"].lower() for x in self.imports}
  result=[]
  def item(title,observed,interpretation):result.append({"indicator":title,"evidence":observed,"interpretation":interpretation})
  if not self.flags()["certificate_table_present"]:item("Certificado incrustado no detectado","Directorio de seguridad vacío o no válido.","No acredita confianza; podrían existir firmas por catálogo no evaluadas.")
  if {"openprocess","writeprocessmemory","createremotethread"}<=names:item("Manipulación de procesos","Importaciones asociadas a acceso y modificación de memoria de otros procesos.","Puede corresponder a herramientas de depuración, instrumentación o inyección. No confirma uso efectivo.")
  elif names & {"openprocess","writeprocessmemory","createremotethread"}:item("Acceso potencial a procesos","Importaciones relacionadas con operaciones de procesos.","Uso real no confirmado.")
  if any(s.name.lower().startswith(".vmp") for s in self.sections):item("Posible protección VMProtect","Nombres de secciones .vmp*","Heurística; no identifica con certeza el protector.")
  for s in self.sections:
   if s.raw_size>=4096 and s.entropy>=7.5:item("Entropía alta",f"Sección {s.name}: {s.entropy:.3f}/8","Puede indicar compresión, cifrado o datos de alta variabilidad.")
   if s.executable and s.writable:item("Sección ejecutable y escribible",s.name,"Configuración que merece revisión; no demuestra comportamiento malicioso.")
  if names & {"isdebuggerpresent","checkremotedebuggerpresent"}:item("Detección de depurador","Importación de consulta de depuración.","Puede tener usos legítimos o de evasión; no prueba intención.")
  if any(x in libraries for x in ["wininet.dll","winhttp.dll","ws2_32.dll"]):item("Capacidad de red","Bibliotecas de red importadas.","No verifica conexión ni destino.")
  if names & {"regsetvalueexa","regsetvalueexw","regcreatekeyexa","regcreatekeyexw"}:item("Posible escritura en registro","Importaciones de modificación del registro.","No demuestra persistencia ni destino real.")
  return result
 def summary(self):
  try:date=datetime.datetime.fromtimestamp(self.timestamp,datetime.timezone.utc).isoformat()
  except (ValueError,OverflowError,OSError):date="No interpretable"
  return {"sha256":hashlib.sha256(self.b).hexdigest(),"size":len(self.b),"machine":MACHINE.get(self.machine,f"0x{self.machine:04X}"),"bits":self.bits,"entry_rva":self.entry,"image_base_preferred":self.imagebase,"timestamp_unverified":date,"subsystem":self.subsystem,"entropy":entropy(self.b),**self.flags()}
 def report(self):
  return {"summary":self.summary(),"sections":[{**asdict(s),"execute":s.executable,"write":s.writable} for s in self.sections],"imports":self.imports,"exports":self.exports,"indicators":self.indicators(),"warnings":self.warnings,
          "limits":"Análisis estático. No reconstruye código fuente, no ejecuta, no verifica reputación, no verifica firmas criptográficamente y no confirma comportamiento efectivo."}
 def behavior(self):
  p=self.report();lines=["INFORME DE COMPORTAMIENTO INFERIDO","No es código fuente recuperado. Las inferencias se basan en la cabecera y las importaciones; no prueban que se ejecuten.","",f"Formato: {p['summary']['machine']}",f"Tipo: {'DLL' if p['summary']['dll'] else 'EXE'}",""]
  if not p["indicators"]:lines.append("No se detectaron indicadores de las reglas implementadas. Esto no acredita seguridad.")
  for i,x in enumerate(p["indicators"],1):
   lines.extend([f"{i}. {x['indicator']}",f"   Evidencia: {x['evidence']}",f"   Interpretación: {x['interpretation']}",""])
  lines.extend(["Pseudodescripción (no ejecutable):","  identificar formato y secciones","  identificar dependencias visibles","  describir capacidades observadas, sin inferir secuencia de ejecución","  marcar componentes no verificables","",p["limits"]])
  return "\n".join(lines)
 def code_bytes(self,rva,length=256):
  if not 1<=length<=1024:raise PEError("Longitud admitida: 1–1024 bytes.")
  sec=self.section(rva)
  if not sec or not sec.executable:raise PEError("Selecciona un RVA dentro de una sección ejecutable.")
  count=min(length,sec.raw_size-(rva-sec.rva))
  if count<=0:raise PEError("La región no tiene bytes en disco.")
  o=self.rva_offset(rva,count)
  return self.b[o:o+count]
 def disassemble(self,rva,length=256):
  raw=self.code_bytes(rva,length)
  header=f"RVA 0x{rva:X} | {len(raw)} bytes en disco\n"
  try:import capstone as c
  except ImportError:return header+"Desensamblador opcional no disponible; vista hexadecimal.\n"+hexview(raw,rva)
  if self.machine==0x14c:engine=c.Cs(c.CS_ARCH_X86,c.CS_MODE_32)
  elif self.machine==0x8664:engine=c.Cs(c.CS_ARCH_X86,c.CS_MODE_64)
  else:return header+"Arquitectura sin desensamblador en esta versión; hexadecimal.\n"+hexview(raw,rva)
  engine.skipdata=True
  lines=[f"{i.address:08X}  {i.bytes.hex(' ').upper():24}  {i.mnemonic:10} {i.op_str}" for i in engine.disasm(raw,rva)]
  return header+"Desensamblado lineal orientativo. Los bytes pueden representar datos, no instrucciones; no es código fuente.\n\n"+"\n".join(lines)

def hexview(b,start=0):
 return "\n".join(f"{start+i:08X}  {b[i:i+16].hex(' ').upper():47}  |{''.join(chr(x) if 32<=x<=126 else '.' for x in b[i:i+16])}|" for i in range(0,len(b),16))

def scan_strings(b,query="",minimum=6):
 if not 4<=minimum<=128:raise PEError("Longitud mínima entre 4 y 128.")
 out=[];total=0;query=query.casefold()
 for enc,rx in [("ASCII",re.compile(rb"[ -~]{"+str(minimum).encode()+rb",}")),("UTF-16LE",re.compile(rb"(?:[ -~]\x00){"+str(minimum).encode()+rb",}"))]:
  for m in rx.finditer(b):
   text=m.group().decode("ascii" if enc=="ASCII" else "utf-16le")
   if query and query not in text.casefold():continue
   total+=1
   if len(out)<MAX_STRINGS:out.append({"offset":m.start(),"encoding":enc,"text":text[:500],"truncated":len(text)>500})
 return total,out
