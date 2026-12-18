"""CDT Inspector 5.0 — Laboratorio educativo de memoria."""
import json
import tkinter as tk
from pathlib import Path
from tkinter import ttk, filedialog, messagebox
from tkinter.scrolledtext import ScrolledText
from memory_lab import Lab,FIELDS,SIZE,FORMATS

MANUAL="""LABORATORIO DE MEMORIA — Guía interactiva

Esta aplicación reserva una región propia de 128 bytes en su proceso. Todos los valores son ejemplos ficticios, no pertenecen a Operation7 ni a otro programa. Las direcciones mostradas son reales dentro de esta aplicación y pueden cambiar al volver a iniciarla. No son offsets CDT.

Ejercicio 1: encontrar una variable
1. Restablece el laboratorio.
2. En Buscar y refinar, selecciona UInt32, Exacto e introduce 120.
3. Pulsa Nueva búsqueda: aparecen Contador A y Contador B.
4. Pulsa Acción de prueba: A aumenta, B no cambia; Unidades y Nivel también cambian.
5. Selecciona Aumentó y pulsa Refinar. Solo debe quedar Contador A.
6. Selecciona el resultado y pulsa Enviar al editor.

Ejercicio 2: edición controlada
1. En Editor, elige una variable registrada.
2. Escribe un nuevo valor y pulsa Vista previa. Los bytes se muestran en little-endian.
3. Pulsa Aplicar cambio solo si el cambio es el que esperabas.
4. Deshacer y Rehacer revierten cada cambio individual. Restablecer vuelve al estado inicial y descarta búsquedas e historial.

Ejercicio 3: comparar memoria
1. En Memoria, pulsa Capturar referencia.
2. Realiza una Acción de prueba o edita un valor.
3. El mapa destaca los bytes diferentes y muestra las direcciones y offsets.
4. Puedes exportar un informe JSON con valores, offsets, historial y diferencias. No guarda las direcciones absolutas, que solo sirven durante esta sesión.

Tipos: UInt8 = entero de 1 byte; UInt32 = entero de 4 bytes; Float32 = coma flotante de 4 bytes.
Un offset expresa distancia desde el inicio de la región. Una dirección es su ubicación virtual en este proceso. El laboratorio no se conecta a procesos externos, no permite indicar direcciones arbitrarias ni realiza inyección. Para archivos CDT usa el editor 4.0.
"""
class App:
    def __init__(self,root):
        self.root=root;self.lab=Lab();self.pending=None;root.title("CDT Inspector 5.0 · Laboratorio de memoria");root.geometry("1100x740");root.minsize(820,550)
        s=ttk.Style();s.theme_use("clam");s.configure("TFrame",background="#101923");s.configure("TLabel",background="#101923",foreground="#e4edf6",font=("Segoe UI",10));s.configure("Title.TLabel",font=("Segoe UI",21,"bold"),foreground="#62d9bb");s.configure("TButton",padding=(8,5),font=("Segoe UI",10));s.configure("TNotebook",background="#101923");s.configure("TNotebook.Tab",padding=(10,7));s.configure("Treeview",rowheight=28,font=("Segoe UI",10))
        frame=ttk.Frame(root,padding=14);frame.pack(fill="both",expand=True)
        ttk.Label(frame,text="CDT Inspector 5.0",style="Title.TLabel").pack(anchor="w");ttk.Label(frame,text="Laboratorio educativo · memoria propia · sin inyección").pack(anchor="w",pady=(0,10))
        top=ttk.Frame(frame);top.pack(fill="x")
        for label,fn in [("Acción de prueba",self.tick),("Deshacer",self.undo),("Rehacer",self.redo),("Restablecer",self.reset),("Exportar informe",self.export)]:
            self.button(top,label,fn)
        self.status=tk.StringVar(value="Región de memoria local lista.");ttk.Label(frame,textvariable=self.status,wraplength=1000).pack(anchor="w",pady=8)
        self.tabs=ttk.Notebook(frame);self.tabs.pack(fill="both",expand=True);self.frames={}
        for name in ["Variables","Buscar y refinar","Editor","Memoria","Historial","Manual"]:
            f=ttk.Frame(self.tabs,padding=12);self.tabs.add(f,text=name);self.frames[name]=f
        self.build_variables();self.build_scan();self.build_editor();self.build_memory();self.historybox=self.box("Historial");self.box("Manual",MANUAL,wrap="word")
        self.refresh()
    def guard(self,fn):
        try:fn()
        except Exception as e:messagebox.showerror("Laboratorio",str(e),parent=self.root)
    def button(self,frame,name,fn):ttk.Button(frame,text=name,command=lambda:self.guard(fn)).pack(side="left",padx=(0,6),pady=3)
    def bar(self,tab):
        f=ttk.Frame(self.frames[tab]);f.pack(fill="x",pady=(0,6));return f
    def label(self,frame,text):ttk.Label(frame,text=text).pack(side="left",padx=(0,5))
    def combo(self,frame,var,vals,width=14):
        ttk.Combobox(frame,textvariable=var,values=vals,state="readonly",width=width).pack(side="left",padx=(0,8))
    def box(self,tab,text="",wrap="none"):
        t=ScrolledText(self.frames[tab],wrap=wrap,font=("Segoe UI" if wrap=="word" else "Consolas",11),bg="#17232f",fg="#dce9f3",relief="flat",padx=10,pady=10)
        t.pack(fill="both",expand=True);t.insert("1.0",text);t.configure(state="disabled");return t
    def show(self,box,text):
        box.configure(state="normal");box.delete("1.0","end");box.insert("1.0",text);box.configure(state="disabled")
    def tree(self,tab,columns,widths):
        f=ttk.Frame(self.frames[tab]);f.pack(fill="both",expand=True);t=ttk.Treeview(f,columns=columns,show="headings",selectmode="browse")
        for c,w in zip(columns,widths):t.heading(c,text=c);t.column(c,width=w,stretch=True)
        scroll=ttk.Scrollbar(f,command=t.yview);scroll.pack(side="right",fill="y");t.configure(yscrollcommand=scroll.set);t.pack(fill="both",expand=True);return t
    def fill(self,t,rows):
        for item in t.get_children():t.delete(item)
        for row in rows:t.insert("","end",values=row)
    def build_variables(self):
        w=self.bar("Variables");self.button(w,"Enviar al editor",lambda:self.select(self.variables));self.variables=self.tree("Variables",("Variable","Tipo","Offset","Dirección virtual","Valor","Bytes LE"),(130,90,75,170,90,220))
    def build_scan(self):
        w=self.bar("Buscar y refinar");self.scan_kind=tk.StringVar(value="UInt32");self.scan_mode=tk.StringVar(value="Exacto");self.scan_value=tk.StringVar(value="120")
        self.label(w,"Tipo");self.combo(w,self.scan_kind,tuple(FORMATS),12);self.label(w,"Inicio");self.combo(w,self.scan_mode,("Exacto","Desconocido"),14);self.label(w,"Valor");ttk.Entry(w,textvariable=self.scan_value,width=15).pack(side="left",padx=(0,8));self.button(w,"Nueva búsqueda",self.scan)
        w=self.bar("Buscar y refinar");self.refine_mode=tk.StringVar(value="Aumentó");self.label(w,"Refinamiento");self.combo(w,self.refine_mode,("Exacto","Cambió","No cambió","Aumentó","Disminuyó"),15);self.button(w,"Refinar",self.refine);self.button(w,"Enviar al editor",lambda:self.select(self.results))
        self.scan_info=tk.StringVar(value="Sin búsqueda activa.");ttk.Label(self.frames["Buscar y refinar"],textvariable=self.scan_info).pack(anchor="w",pady=4)
        self.results=self.tree("Buscar y refinar",("Variable","Tipo","Offset","Dirección virtual","Valor"),(150,100,100,220,120))
    def build_editor(self):
        w=self.bar("Editor");self.edit_name=tk.StringVar(value=FIELDS[0].name);self.edit_value=tk.StringVar(value="120");self.label(w,"Variable");self.combo(w,self.edit_name,tuple(f.name for f in FIELDS),16);self.label(w,"Nuevo valor");ttk.Entry(w,textvariable=self.edit_value,width=20).pack(side="left",padx=6)
        self.button(w,"Vista previa",self.preview);self.button(w,"Aplicar cambio",self.apply);self.editorbox=self.box("Editor","Selecciona una variable registrada y genera una vista previa.")
    def build_memory(self):
        w=self.bar("Memoria");self.button(w,"Capturar referencia",self.capture);self.memorybox=self.box("Memoria")
    def row(self,name):
        f=self.lab.field(name);return (name,f.kind,f"0x{f.offset:04X}",f"0x{self.lab.address(name):016X}",self.lab.read(name))
    def refresh(self):
        self.pending=None;self.fill(self.variables,[(*self.row(f.name),self.lab.raw(f.name).hex(" ").upper()) for f in FIELDS]);self.fill(self.results,[self.row(n) for n in self.lab.candidates])
        if self.lab.scan_snapshot is None:self.scan_info.set("Sin búsqueda activa.")
        else:self.scan_info.set(f"{len(self.lab.candidates)} candidatos · la próxima comparación usa la última búsqueda.")
        self.show_memory();self.show(self.historybox,"\n".join(f"{e.field:15} {e.before.hex(' ')} → {e.after.hex(' ')}" for e in self.lab.undo_stack) or "Sin cambios en el historial.")
        self.status.set(f"Memoria propia: {SIZE} bytes · {len(self.lab.undo_stack)} cambios activos · {len(self.lab.redo_stack)} disponibles para rehacer")
    def select(self,tree):
        selected=tree.selection()
        if not selected:raise ValueError("Selecciona una variable.")
        name=tree.item(selected[0],"values")[0];self.edit_name.set(name);self.edit_value.set(str(self.lab.read(name)));self.pending=None;self.tabs.select(self.frames["Editor"])
    def show_memory(self):
        data=self.lab.snapshot();changed={x["offset"] for x in self.lab.differences()};lines=[f"Base virtual: 0x{self.lab.base:016X} · {SIZE} bytes",f"Bytes distintos de referencia: {len(changed)}","* indica byte cambiado.\n"]
        for o in range(0,SIZE,16):
            vals=" ".join(f"{data[i]:02X}{'*' if i in changed else ' '}" for i in range(o,o+16))
            lines.append(f"0x{o:04X}  0x{self.lab.base+o:016X}  {vals}")
        self.show(self.memorybox,"\n".join(lines))
    def scan(self):
        self.lab.scan(self.scan_kind.get(),self.scan_mode.get(),self.scan_value.get());self.refresh()
    def refine(self):
        self.lab.refine(self.refine_mode.get(),self.scan_value.get());self.refresh()
    def preview(self):
        self.pending=None;p=self.lab.preview(self.edit_name.get(),self.edit_value.get());self.pending=p;self.show(self.editorbox,f"Variable: {p.field}\nDirección virtual: 0x{self.lab.address(p.field):016X}\nANTES:   {p.before.hex(' ').upper()}\nDESPUÉS: {p.after.hex(' ').upper()}\n\nSolo se modificará memoria propia registrada.")
    def apply(self):
        p=self.lab.preview(self.edit_name.get(),self.edit_value.get())
        if p!=self.pending:raise ValueError("Genera una vista previa actual antes de aplicar.")
        self.lab.apply(p);self.refresh();self.show(self.editorbox,"Cambio aplicado.")
    def tick(self):self.lab.tick();self.refresh()
    def undo(self):self.lab.undo();self.refresh();self.show(self.editorbox,"Última operación deshecha.")
    def redo(self):self.lab.redo();self.refresh();self.show(self.editorbox,"Operación rehecha.")
    def reset(self):
        if messagebox.askyesno("Restablecer","¿Volver a los valores originales de demostración?"):
            self.lab.reset();self.refresh();self.edit_name.set(FIELDS[0].name);self.edit_value.set(str(FIELDS[0].initial));self.show(self.editorbox,"Valores originales restaurados.")
    def capture(self):self.lab.capture();self.show_memory();self.status.set("Referencia capturada.")
    def export(self):
        p=filedialog.asksaveasfilename(initialfile="CDT-Laboratorio-v5-informe.json",defaultextension=".json",filetypes=[("JSON","*.json")])
        if not p:return
        Path(p).write_text(json.dumps(self.lab.report(),ensure_ascii=False,indent=2),encoding="utf-8");self.status.set("Informe exportado sin direcciones absolutas.")

if __name__=="__main__":
    root=tk.Tk();App(root);root.mainloop()
