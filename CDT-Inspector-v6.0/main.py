"""CDT Inspector 6.0: visualizador estático PE."""
import json, tkinter as tk
from pathlib import Path
from tkinter import ttk,filedialog,messagebox
from tkinter.scrolledtext import ScrolledText
from pe_core import PE,PEError,MAX_FILE,scan_strings

GUIDE="""CDT INSPECTOR 6.0 — MANUAL

1. Abrir EXE/DLL: selecciona un archivo local. Si está en un RAR, extrae únicamente los archivos para inspeccionarlos, sin ejecutarlos. Nunca se cargan como bibliotecas ni se ejecutan dentro del analizador.
2. Resumen: obtén SHA-256, formato, arquitectura, entropía y banderas declaradas por el archivo. Certificate Table indica únicamente si existe la estructura incrustada; no verifica la firma ni la confianza.
3. Secciones: examina offsets, tamaños, entropía y permisos declarados. Una sección ejecutable/escribible o con alta entropía es una señal para investigar, no prueba de malware.
4. Importaciones y exportaciones: revisa bibliotecas y funciones declaradas. Importar una función no demuestra que se llame ni cuándo. Las cargas dinámicas o el código protegido pueden ocultar información.
5. Cadenas: busca texto ASCII y UTF-16LE. Muestra las primeras 500 coincidencias, limitadas a 500 caracteres; pueden contener datos sensibles o falsos positivos.
6. Código: muestra un desensamblado lineal x86/x64 en un RVA ejecutable, por defecto la entrada del archivo. Limitado a 1–1024 bytes. No es el código fuente original. Los datos embebidos pueden aparecer como instrucciones; si el archivo está empaquetado, solo podrás ver bytes visibles. ARM y otros formatos muestran hexadecimal.
7. Comportamiento: produce una explicación basada en evidencia estática, con límites. No genera código de inyección ni un clon del programa; no confirma ejecución real.
8. Exportar informe: guarda JSON del análisis o texto del comportamiento/código. No incluye las cadenas extraídas de forma automática.

RVA = dirección relativa a la base de imagen. Offset = posición dentro del archivo. Entropía = distribución de bytes de 0 a 8 bits/byte. SHA-256 = identificador criptográfico del contenido.

Esta herramienta no es antivirus, no identifica todos los riesgos, no desempaqueta protecciones, no ejecuta los archivos y no modifica el original. Usa archivos propios o autorizados. Para análisis de CDT usa la versión 4 y para memoria propia el laboratorio 5.
"""

class App:
 def __init__(self,root):
  self.root=root;self.pe=None;self.path=None;self.code_text="";root.title("CDT Inspector 6.0 · Analizador PE estático");root.geometry("1140x760");root.minsize(820,560)
  s=ttk.Style();s.theme_use("clam");s.configure("TFrame",background="#101923");s.configure("TLabel",background="#101923",foreground="#e4edf6",font=("Segoe UI",10));s.configure("Title.TLabel",font=("Segoe UI",21,"bold"),foreground="#62d9bb");s.configure("TButton",padding=(9,6),font=("Segoe UI",10));s.configure("TNotebook",background="#101923");s.configure("TNotebook.Tab",padding=(8,7));s.configure("Treeview",rowheight=26,font=("Segoe UI",10))
  frame=ttk.Frame(root,padding=14);frame.pack(fill="both",expand=True)
  ttk.Label(frame,text="CDT Inspector 6.0",style="Title.TLabel").pack(anchor="w");ttk.Label(frame,text="Análisis estático de ejecutables y bibliotecas · sin ejecutar archivos").pack(anchor="w",pady=(0,10))
  w=ttk.Frame(frame);w.pack(fill="x");self.button(w,"Abrir EXE / DLL",self.open);self.button(w,"Exportar informe JSON",self.export_report);self.button(w,"Exportar comportamiento TXT",self.export_behavior)
  self.status=tk.StringVar(value="Selecciona un archivo para empezar.");ttk.Label(frame,textvariable=self.status,wraplength=1000).pack(anchor="w",pady=8)
  self.tabs=ttk.Notebook(frame);self.tabs.pack(fill="both",expand=True);self.frames={}
  for name in ["Resumen","Secciones","Importaciones","Exportaciones","Cadenas","Código","Comportamiento","Manual"]:
   f=ttk.Frame(self.tabs,padding=10);self.tabs.add(f,text=name);self.frames[name]=f
  self.summary=self.box("Resumen");self.sections=self.tree("Secciones",("Sección","RVA","Offset","Tamaño disco","Tamaño virtual","Entropía","Permisos"),(100,100,100,110,110,100,100))
  self.imp=self.tree("Importaciones",("Biblioteca","Función"),(260,650));self.exp=self.tree("Exportaciones",("Ordinal","Nombre","RVA","Reenvío"),(90,320,100,270))
  self.build_strings();self.build_code();self.behavior=self.box("Comportamiento",wrap="word");self.box("Manual",GUIDE,wrap="word");self.tabs.select(self.frames["Manual"])
 def guard(self,f):
  try:f()
  except Exception as e:messagebox.showerror("CDT Inspector",str(e),parent=self.root)
 def button(self,w,label,f):ttk.Button(w,text=label,command=lambda:self.guard(f)).pack(side="left",padx=(0,6))
 def bar(self,tab):
  w=ttk.Frame(self.frames[tab]);w.pack(fill="x",pady=(0,8));return w
 def box(self,tab,text="",wrap="none"):
  t=ScrolledText(self.frames[tab],wrap=wrap,font=("Consolas" if wrap=="none" else "Segoe UI",11),bg="#17232f",fg="#e8edf4",relief="flat",padx=12,pady=12)
  t.pack(fill="both",expand=True);t.insert("1.0",text);t.configure(state="disabled");return t
 def show(self,box,t):
  box.configure(state="normal");box.delete("1.0","end");box.insert("1.0",t);box.configure(state="disabled")
 def tree(self,tab,columns,widths):
  f=ttk.Frame(self.frames[tab]);f.pack(fill="both",expand=True);t=ttk.Treeview(f,columns=columns,show="headings")
  for k,w in zip(columns,widths):t.heading(k,text=k);t.column(k,width=w,stretch=True)
  v=ttk.Scrollbar(f,command=t.yview);v.pack(side="right",fill="y");t.configure(yscrollcommand=v.set);t.pack(fill="both",expand=True);return t
 def fill(self,t,rows):
  t.delete(*t.get_children())
  for r in rows:t.insert("","end",values=r)
 def build_strings(self):
  w=self.bar("Cadenas");self.query=tk.StringVar();self.minimum=tk.StringVar(value="6");ttk.Label(w,text="Buscar").pack(side="left");ttk.Entry(w,textvariable=self.query,width=35).pack(side="left",padx=6);ttk.Label(w,text="Mínimo").pack(side="left");ttk.Entry(w,textvariable=self.minimum,width=5).pack(side="left",padx=6);self.button(w,"Buscar cadenas",self.search)
  self.stringinfo=tk.StringVar(value="No se hizo búsqueda.");ttk.Label(self.frames["Cadenas"],textvariable=self.stringinfo).pack(anchor="w");self.strings=self.tree("Cadenas",("Offset","Codificación","Cadena (máx. 500 caracteres)"),(110,120,650))
 def build_code(self):
  w=self.bar("Código");self.rva=tk.StringVar(value="0x0");self.length=tk.StringVar(value="256");ttk.Label(w,text="RVA").pack(side="left");ttk.Entry(w,textvariable=self.rva,width=14).pack(side="left",padx=5);ttk.Label(w,text="Bytes").pack(side="left");ttk.Entry(w,textvariable=self.length,width=6).pack(side="left",padx=5);self.button(w,"Ver código",self.disasm);self.button(w,"Entrada del PE",self.entry);self.button(w,"Exportar código TXT",self.export_code)
  ttk.Label(self.frames["Código"],text="Desensamblado lineal orientativo · no equivale al código fuente · no se ejecuta").pack(anchor="w",pady=(0,6));self.code=self.box("Código")
 def require(self):
  if not self.pe:raise PEError("Abre primero un archivo.")
  return self.pe
 def open(self):
  p=filedialog.askopenfilename(filetypes=[("Ejecutables Windows","*.exe *.dll *.ocx *.sys"),("Todos","*.*")])
  if not p:return
  path=Path(p)
  if path.stat().st_size>MAX_FILE:raise PEError("Archivo mayor a 64 MiB.")
  pe=PE(path.read_bytes());self.pe=pe;self.path=path;self.code_text="";self.fill(self.strings,[]);self.stringinfo.set("Busca cadenas si las necesitas.");self.query.set("")
  report=pe.report();x=report["summary"];self.status.set(f"{path.name} · {x['machine']} · {x['size']:,} bytes · análisis estático")
  lines=[f"Archivo: {path.name}",f"SHA-256: {x['sha256']}",f"Arquitectura: {x['machine']}",f"Tipo: {'DLL' if x['dll'] else 'EXE'}",f"Tamaño: {x['size']:,} bytes",f"Entropía: {x['entropy']:.3f}/8",f"RVA de entrada: 0x{x['entry_rva']:X}",f"Marca temporal declarada (no verificada): {x['timestamp_unverified']}",f"Bandera ASLR: {x['aslr_flag']} · Bandera DEP: {x['dep_flag']}",f"Tabla de certificado incrustado: {'Presente' if x['certificate_table_present'] else 'No detectada'} (no verificada)",f"Importaciones: {sum(len(v['functions']) for v in pe.imports)} · Exportaciones: {len(pe.exports)}","","INDICADORES"]
  lines.extend(f"- {i['indicator']}: {i['evidence']}" for i in report["indicators"]);lines.extend(["","AVISOS"]+report["warnings"]+["",report["limits"]]);self.show(self.summary,"\n".join(lines))
  self.fill(self.sections,[(s.name,f"0x{s.rva:X}",f"0x{s.raw_offset:X}",s.raw_size,s.virtual_size,f"{s.entropy:.3f}",f"{'X' if s.executable else '-'}{'W' if s.writable else '-'}") for s in pe.sections])
  self.fill(self.imp,[(x["library"],fn) for x in pe.imports for fn in x["functions"]]);self.fill(self.exp,[(x["ordinal"],", ".join(x["names"]),f"0x{x['rva']:X}",x.get("forwarder","")) for x in pe.exports])
  self.show(self.behavior,pe.behavior());self.rva.set(f"0x{pe.entry:X}");self.show(self.code,"Pulsa Ver código para inspeccionar los bytes visibles.");self.tabs.select(self.frames["Resumen"])
 def search(self):
  pe=self.require();self.status.set("Buscando cadenas…");self.root.update_idletasks();total,rows=scan_strings(pe.b,self.query.get(),int(self.minimum.get()));self.fill(self.strings,[(f"0x{x['offset']:X}",x["encoding"],x["text"]+("…" if x["truncated"] else "")) for x in rows]);self.stringinfo.set(f"{total:,} coincidencias · {len(rows)} mostradas");self.status.set("Búsqueda finalizada.")
 def entry(self):self.rva.set(f"0x{self.require().entry:X}");self.disasm()
 def disasm(self):
  self.code_text="";self.show(self.code,"");pe=self.require();v=self.rva.get().strip();r=int(v,16 if v.lower().startswith("0x") else 10);self.code_text=pe.disassemble(r,int(self.length.get()));self.show(self.code,self.code_text)
 def save_text(self,stem,ext,text):
  self.require();s=filedialog.asksaveasfilename(initialfile=self.path.stem+"-"+stem+ext,defaultextension=ext,filetypes=[("Informe","*"+ext)])
  if not s:return
  p=Path(s)
  if p.resolve()==self.path.resolve() or (p.exists() and p.samefile(self.path)):raise ValueError("No se permite reemplazar el archivo analizado.")
  p.write_text(text,encoding="utf-8");self.status.set(f"Exportado: {p.name}")
 def export_report(self):self.save_text("informe",".json",json.dumps(self.require().report(),ensure_ascii=False,indent=2))
 def export_behavior(self):self.save_text("comportamiento",".txt",self.require().behavior())
 def export_code(self):
  if not self.code_text:raise ValueError("Genera primero la vista de código.")
  self.save_text("codigo-estatico",".txt",self.code_text)
if __name__=="__main__":
 root=tk.Tk();App(root);root.mainloop()
