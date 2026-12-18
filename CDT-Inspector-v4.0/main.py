"""CDT Inspector 4.0 | Windows desktop application (Tk)."""
import csv, json, os, struct, tkinter as tk
from pathlib import Path
from tkinter import ttk, filedialog, messagebox
from tkinter.scrolledtext import ScrolledText
from cdt_core import *

TYPES=("Hex","ASCII","UInt8","UInt16 LE","UInt32 LE","Float32 LE")
HELP="""CDT INSPECTOR 4.0 — Manual de usuario

1. Abrir: selecciona un CDT, CDK o BIN local de hasta 50 MiB.
2. Textos: busca secuencias ASCII. Selecciona una fila y pulsa Editar texto para copiar su offset y longitud al editor.
3. Registros: muestra los IDs iniciales detectados y cuatro campos sin significado confirmado. Los valores son UInt32 LE; el contador y los IDs están protegidos.
4. Hexadecimal: introduce una posición decimal o 0x y pulsa Ir. Cada página muestra hasta 512 bytes, con interpretación numérica.
5. Editor: especifica offset, tipo y valor; para ASCII indica longitud exacta. Vista previa muestra los bytes anteriores y nuevos. Aplica solo cambios revisados.
6. Deshacer, rehacer y restaurar: controla los cambios en memoria. Guardar copia descarga a otra ruta; nunca sobrescribe el archivo original.
7. Análisis: obtiene candidatos a tablas y estadísticas por bloques. Son hipótesis, no una descripción oficial.
8. Búsqueda binaria: busca un patrón exacto. Comparar: contrasta byte por byte con el original u otro archivo.
9. Exportar: guarda la salida de la pestaña como JSON, CSV (cuando corresponda) o texto.

Trabaja únicamente con archivos para los que tengas autorización. No accede a memoria de procesos ni inyecta código. La validación conserva el tamaño y los IDs detectados, pero no garantiza compatibilidad con el programa original. El historial se pierde al cerrar.
"""
class App:
    def __init__(self,root):
        self.root=root; root.title("CDT Inspector 4.0 — Escritorio");root.geometry("1100x730");root.minsize(780,540)
        self.doc=None;self.path=None;self.pending=None;self.hexpos=0;self.outputs={};self.textrows=[];self.textpage=0;self.texttotal=0;self.recordpage=0
        self.style=ttk.Style();self.style.theme_use("clam")
        self.style.configure("TFrame",background="#101923");self.style.configure("TLabel",background="#101923",foreground="#e4edf6",font=("Segoe UI",10));self.style.configure("Title.TLabel",font=("Segoe UI",21,"bold"),foreground="#62d9bb");self.style.configure("TButton",padding=(9,6),font=("Segoe UI",10));self.style.configure("TNotebook",background="#101923");self.style.configure("TNotebook.Tab",padding=(10,7));self.style.configure("Treeview",rowheight=26,font=("Segoe UI",10))
        base=ttk.Frame(root,padding=14);base.pack(fill="both",expand=True)
        ttk.Label(base,text="CDT Inspector 4.0",style="Title.TLabel").pack(anchor="w")
        self.filelabel=tk.StringVar(value="Sin archivo · Edición local de longitud fija");ttk.Label(base,textvariable=self.filelabel).pack(anchor="w",pady=(2,10))
        bar=ttk.Frame(base);bar.pack(fill="x")
        for name,cmd in [("Abrir archivo",self.open),("Guardar copia",self.save),("Deshacer",self.undo),("Rehacer",self.redo),("Restaurar",self.restore),("Validar",self.validate),("Exportar pestaña",self.export)]:
            ttk.Button(bar,text=name,command=lambda f=cmd:self.guard(f)).pack(side="left",padx=(0,4))
        self.status=tk.StringVar(value="Abre un archivo para comenzar.");ttk.Label(base,textvariable=self.status,wraplength=1000).pack(fill="x",pady=8)
        self.tabs=ttk.Notebook(base);self.tabs.pack(fill="both",expand=True)
        self.frames={}
        for title in ["Textos","Registros","Hexadecimal","Editor","Historial","Análisis","Buscar bytes","Comparar","Manual"]:
            f=ttk.Frame(self.tabs,padding=10);self.tabs.add(f,text=title);self.frames[title]=f
        self.build_text();self.build_records();self.build_hex();self.build_edit();self.build_history();self.build_analysis();self.build_search();self.build_compare()
        self.boxes("Manual",HELP)
        self.tabs.select(self.frames["Manual"]);root.protocol("WM_DELETE_WINDOW",self.close)
    def guard(self,f):
        try:f()
        except Exception as e:messagebox.showerror("CDT Inspector",str(e),parent=self.root)
    def require(self):
        if not self.doc:raise ValueError("Abre primero un archivo.")
        return self.doc
    def bar(self,title):
        w=ttk.Frame(self.frames[title]);w.pack(fill="x",pady=(0,8));return w
    def button(self,w,label,fn):ttk.Button(w,text=label,command=lambda:self.guard(fn)).pack(side="left",padx=4)
    def entry(self,w,label,var,width=15):ttk.Label(w,text=label).pack(side="left",padx=(0,4));ttk.Entry(w,textvariable=var,width=width).pack(side="left",padx=(0,8))
    def boxes(self,title,text=""):
        t=ScrolledText(self.frames[title],wrap="none" if title!="Manual" else "word",font=("Consolas" if title!="Manual" else "Segoe UI",11),bg="#17232f",fg="#e8edf4",insertbackground="white",relief="flat",padx=10,pady=10)
        t.pack(fill="both",expand=True);t.insert("1.0",text);t.configure(state="disabled");return t
    def show(self,box,text):
        box.configure(state="normal");box.delete("1.0","end");box.insert("1.0",text);box.configure(state="disabled")
    def tree(self,title,columns,widths):
        frame=ttk.Frame(self.frames[title]);frame.pack(fill="both",expand=True);t=ttk.Treeview(frame,columns=columns,show="headings",selectmode="browse")
        for k,w in zip(columns,widths):t.heading(k,text=k);t.column(k,width=w,stretch=True)
        sc=ttk.Scrollbar(frame,command=t.yview);t.configure(yscrollcommand=sc.set);sc.pack(side="right",fill="y");t.pack(fill="both",expand=True);return t
    def fill(self,t,rows):
        t.delete(*t.get_children())
        for r in rows:t.insert("","end",values=r)
    def build_text(self):
        w=self.bar("Textos");self.query=tk.StringVar();self.minlen=tk.StringVar(value="6");self.entry(w,"Buscar",self.query,28);self.entry(w,"Mín.",self.minlen,4);self.button(w,"Buscar",lambda:self.view_text(0));self.button(w,"Anterior",lambda:self.view_text(max(0,self.textpage-1)));self.button(w,"Siguiente",lambda:self.view_text(self.textpage+1));self.button(w,"Editar texto",self.edit_selected)
        self.textinfo=tk.StringVar();ttk.Label(self.frames["Textos"],textvariable=self.textinfo).pack(anchor="w");self.texttree=self.tree("Textos",("Offset","Bytes","Texto"),(120,70,580))
    def build_records(self):
        w=self.bar("Registros");self.button(w,"Anterior",lambda:self.view_records(max(0,self.recordpage-1)));self.button(w,"Siguiente",lambda:self.view_records(self.recordpage+1));self.recordinfo=tk.StringVar();ttk.Label(self.frames["Registros"],textvariable=self.recordinfo).pack(anchor="w");self.recordtree=self.tree("Registros",("Offset","Índice","Campo 2","Campo 3","Campo 4","Campo 5"),(120,80,120,120,120,120))
    def build_hex(self):
        w=self.bar("Hexadecimal");self.hexvar=tk.StringVar(value="0x0");self.entry(w,"Offset",self.hexvar);self.button(w,"Ir",lambda:self.view_hex(offset(self.hexvar.get())));self.button(w,"Anterior",lambda:self.view_hex(max(0,self.hexpos-512)));self.button(w,"Siguiente",lambda:self.view_hex(self.hexpos+512));self.button(w,"Editar desde aquí",self.hex_to_edit);self.hexbox=self.boxes("Hexadecimal")
    def build_edit(self):
        w=self.bar("Editor");self.editoff=tk.StringVar(value="0x0");self.kind=tk.StringVar(value="Hex");self.editlen=tk.StringVar(value="4");self.entry(w,"Offset",self.editoff);ttk.Combobox(w,textvariable=self.kind,values=TYPES,state="readonly",width=14).pack(side="left",padx=8);self.entry(w,"Long. ASCII",self.editlen,6)
        ttk.Label(self.frames["Editor"],text="Nuevo valor (pares hex, ASCII o número según el tipo)").pack(anchor="w");self.value=tk.Text(self.frames["Editor"],height=3,font=("Consolas",11));self.value.pack(fill="x",pady=6)
        w=self.bar("Editor");self.button(w,"Vista previa",self.preview);self.button(w,"Aplicar cambio",self.apply)
        self.editbox=self.boxes("Editor","La edición conserva el tamaño del archivo.")
    def build_history(self):self.historybox=self.boxes("Historial")
    def build_analysis(self):
        w=self.bar("Análisis");self.button(w,"Analizar estructuras",self.analysis);self.analysisbox=self.boxes("Análisis","Detección heurística: no confirma el significado de los datos.")
    def build_search(self):
        w=self.bar("Buscar bytes");self.findkind=tk.StringVar(value="Hex");self.findvar=tk.StringVar();ttk.Combobox(w,textvariable=self.findkind,values=TYPES,state="readonly",width=14).pack(side="left");self.entry(w,"Patrón",self.findvar,35);self.button(w,"Buscar",self.find);self.findbox=self.boxes("Buscar bytes")
    def build_compare(self):
        w=self.bar("Comparar");self.button(w,"Con original",lambda:self.compare(False));self.button(w,"Con otro archivo",lambda:self.compare(True));self.comparebox=self.boxes("Comparar")
    def read(self,p):
        if Path(p).stat().st_size>MAX_FILE:raise ValueError("Archivo mayor a 50 MiB.")
        return Path(p).read_bytes()
    def open(self):
        p=filedialog.askopenfilename(title="Abrir archivo",filetypes=[("Archivos binarios","*.cdt *.cdk *.bin"),("Todos","*.*")])
        if not p:return
        if self.doc and self.doc.undo and not messagebox.askyesno("Cambios","¿Descartar cambios y abrir otro archivo?"):return
        self.doc=Document(self.read(p));self.path=Path(p);self.pending=None;self.hexpos=0;self.outputs.clear();self.query.set("");self.minlen.set("6");self.refresh();self.tabs.select(self.frames["Textos"])
    def refresh(self):
        d=self.require();self.pending=None;self.outputs.pop("Análisis",None);self.outputs.pop("Comparar",None);self.outputs.pop("Buscar bytes",None)
        self.show(self.analysisbox,"Análisis pendiente.");self.show(self.comparebox,"Comparación pendiente.");self.show(self.findbox,"Búsqueda pendiente.")
        self.filelabel.set(f"{self.path.name} · {len(d.data):,} bytes · {len(d.undo)} ediciones activas");self.status.set("Copia de trabajo local. El original permanece intacto.")
        self.view_text(0);self.view_records(0);self.view_hex(min(self.hexpos,max(0,len(d.data)-1)));self.show_history()
    def view_text(self,page):
        d=self.require();n=int(self.minlen.get())
        if not 4<=n<=256:raise ValueError("Longitud mínima entre 4 y 256.")
        q=self.query.get();matches=[];total=0
        for o,t in texts(d.data,n,q):
            if page*PAGE<=total<(page+1)*PAGE:matches.append((o,t))
            total+=1
        if page and not matches:return
        self.textpage=page;self.textrows=matches;self.texttotal=total;self.fill(self.texttree,[(hx(o),len(t),t[:400]) for o,t in matches]);self.textinfo.set(f"Página {page+1} · {total:,} coincidencias · exportación: página actual")
        self.outputs["Textos"]=[{"offset":o,"length":len(t),"text":t} for o,t in matches]
    def view_records(self,page):
        d=self.require();rows=initial(d.data)
        if page and page*PAGE>=len(rows):return
        self.recordpage=page;selected=rows[page*PAGE:(page+1)*PAGE];self.fill(self.recordtree,[(hx(4+20*(page*PAGE+i)),*r) for i,r in enumerate(selected)]);self.recordinfo.set(f"{len(rows):,} registros candidatos · página {page+1} · campos sin significado confirmado")
        self.outputs["Registros"]=[{"offset":4+20*i,"index":r[0],"field2":r[1],"field3":r[2],"field4":r[3],"field5":r[4]} for i,r in enumerate(rows)]
    def view_hex(self,o):
        d=self.require();n=len(d.data)
        if o<0 or (n and o>=n) or (not n and o!=0):raise ValueError("Offset fuera del archivo.")
        self.hexpos=o;self.hexvar.set(hx(o));lines=[]
        for i in range(o,min(o+512,n),16):
            b=d.data[i:min(i+16,o+512,n)];lines.append(f"{i:08X}  {b.hex(' ').upper():47}  |{''.join(chr(x) if 32<=x<=126 else '.' for x in b)}|")
        if n-o>=4:lines.extend(["",f"UInt32 LE: {struct.unpack_from('<I',d.data,o)[0]} · Float32 LE: {struct.unpack_from('<f',d.data,o)[0]}"])
        text="\n".join(lines) or "Archivo vacío.";self.show(self.hexbox,text);self.outputs["Hexadecimal"]=text
    def set_editor(self,o,kind,value,n=4):
        self.editoff.set(hx(o));self.kind.set(kind);self.editlen.set(str(n));self.value.delete("1.0","end");self.value.insert("1.0",value);self.pending=None;self.tabs.select(self.frames["Editor"])
    def edit_selected(self):
        sel=self.texttree.selection()
        if not sel:raise ValueError("Selecciona una fila.")
        i=self.texttree.index(sel[0]);o,t=self.textrows[i];self.set_editor(o,"ASCII",t,len(t))
    def hex_to_edit(self):
        d=self.require();self.set_editor(self.hexpos,"Hex",d.data[self.hexpos:self.hexpos+1].hex(" "))
    def candidate(self):
        k=self.kind.get();s=self.value.get("1.0","end-1c");return self.require().preview(offset(self.editoff.get()),encode(k,s,int(self.editlen.get()) if k=="ASCII" else None))
    def preview(self):
        self.pending=None;p=self.candidate();self.pending=p;self.show(self.editbox,f"Offset: {hx(p.offset)} · {len(p.after)} bytes\nANTES:   {p.before.hex(' ').upper()}\nDESPUÉS: {p.after.hex(' ').upper()}")
    def apply(self):
        if not self.pending or self.candidate()!=self.pending:raise ValueError("Genera y revisa una vista previa actual.")
        self.require().apply(self.pending);self.refresh();self.show(self.editbox,"Cambio aplicado a la copia de trabajo.")
    def show_history(self):
        d=self.require();out=[{"offset":p.offset,"before":p.before.hex(" "),"after":p.after.hex(" "),"state":"aplicado"} for p in d.undo]+[{"offset":p.offset,"before":p.before.hex(" "),"after":p.after.hex(" "),"state":"deshecho"} for p in reversed(d.redo)]
        self.outputs["Historial"]=out;self.show(self.historybox,"\n".join(f"{x['state']:9} {hx(x['offset'])}: {x['before']} → {x['after']}" for x in out) or "Sin modificaciones.")
    def undo(self):self.require().undo_one();self.refresh()
    def redo(self):self.require().redo_one();self.refresh()
    def restore(self):
        if self.require() and messagebox.askyesno("Restaurar","¿Descartar todas las modificaciones?"):self.doc.restore();self.refresh()
    def validate(self):
        if not self.require().valid():raise ValueError("Validación básica fallida.")
        self.status.set("Tamaño e índices iniciales (si detectados) válidos; compatibilidad no garantizada.")
    def save(self):
        d=self.require();self.validate();p=filedialog.asksaveasfilename(initialfile=self.path.stem+"-modificado"+self.path.suffix,defaultextension=self.path.suffix or ".bin")
        if not p:return
        dest=Path(p)
        if os.path.normcase(str(dest.resolve()))==os.path.normcase(str(self.path.resolve())) or (dest.exists() and os.path.samefile(dest,self.path)):raise ValueError("No se permite sobrescribir el archivo original.")
        dest.write_bytes(d.data);self.status.set(f"Copia guardada: {dest.name}")
    def analysis(self):
        d=self.require();self.status.set("Analizando…");self.root.update_idletasks();a=analyze(d.data);self.outputs["Análisis"]=a;lines=[f"Tamaño: {a['size']:,} bytes | Entropía: {a['entropy']} | Ceros: {a['zeros']:,} | ASCII: {a['ascii']:,}",f"Escaneo de candidatos: {a['scan_limit']:,} bytes; hipótesis no confirmadas.","","TABLAS CANDIDATAS"]
        lines.extend(f"{hx(c['offset'])}  espaciado={c['stride']}  registros={c['count']}  {c['evidence']}" for c in a["candidates"]);lines.append("\nBLOQUES DE 64 KiB");lines.extend(f"{hx(b['offset'])}  tamaño={b['bytes']}  entropía={b['entropy']:.3f}  cero={b['zeros']}  ASCII={b['ascii']}  CC={b['padding_cc']}" for b in a["blocks"]);self.show(self.analysisbox,"\n".join(lines));self.status.set("Análisis finalizado.")
    def find(self):
        d=self.require();p=encode(self.findkind.get(),self.findvar.get());n,found=search(d.data,p);self.outputs["Buscar bytes"]={"pattern":p.hex(" "),"total":n,"offsets":found};self.show(self.findbox,f"{n:,} coincidencias · {len(found)} mostradas\n\n"+"\n".join(hx(x) for x in found))
    def compare(self,external):
        d=self.require()
        if external:
            p=filedialog.askopenfilename(title="Seleccionar referencia")
            if not p:return
            ref=self.read(p);name=Path(p).name
        else:ref=d.original;name="original"
        n,first=diff(d.data,ref);self.outputs["Comparar"]={"reference":name,"total":n,"differences":first};self.show(self.comparebox,f"{n:,} bytes diferentes frente a {name}\n"+"\n".join(f"{hx(x['offset'])}  {x['working']} → {x['reference']}" for x in first))
    def export(self):
        name=self.tabs.tab(self.tabs.select(),"text");value=self.outputs.get(name)
        if value is None:raise ValueError("Primero genera resultados en esta pestaña.")
        fmt=[("JSON","*.json")]
        if isinstance(value,list):fmt.append(("CSV","*.csv"))
        if isinstance(value,str):fmt.append(("Texto","*.txt"))
        p=filedialog.asksaveasfilename(initialfile=f"{self.path.stem}-{name.lower().replace(' ','-')}.json",defaultextension=".json",filetypes=fmt)
        if not p:return
        dest=Path(p)
        if os.path.normcase(str(dest.resolve()))==os.path.normcase(str(self.path.resolve())) or (dest.exists() and os.path.samefile(dest,self.path)):raise ValueError("No se permite sobrescribir el archivo original.")
        if dest.suffix.lower()==".csv" and isinstance(value,list):
            with dest.open("w",newline="",encoding="utf-8-sig") as f:
                if value:
                    w=csv.DictWriter(f,fieldnames=list(value[0]));w.writeheader()
                    for row in value:w.writerow({k:("'"+v if isinstance(v,str) and v.lstrip().startswith(("=","+","-","@")) else v) for k,v in row.items()})
        elif dest.suffix.lower()==".txt" and isinstance(value,str):dest.write_text(value,encoding="utf-8")
        else:dest.write_text(json.dumps({"file":self.path.name,"type":name,"data":value},ensure_ascii=False,indent=2),encoding="utf-8")
        self.status.set(f"Exportado: {dest.name}")
    def close(self):
        if not self.doc or not self.doc.undo or messagebox.askyesno("Salir","¿Salir y descartar el historial local?"):self.root.destroy()

if __name__=="__main__":
    root=tk.Tk();App(root);root.mainloop()
