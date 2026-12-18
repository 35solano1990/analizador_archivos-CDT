"""Laboratorio educativo: únicamente memoria asignada por este proceso."""
from __future__ import annotations
import ctypes
import math
import struct
from dataclasses import dataclass

SIZE = 128
HISTORY_LIMIT = 200

@dataclass(frozen=True)
class Field:
    name: str
    offset: int
    kind: str
    initial: int | float
    description: str

FIELDS = (
    Field("Contador A", 0, "UInt32", 120, "Contador que aumenta con la acción de prueba."),
    Field("Contador B", 4, "UInt32", 120, "Control estable; empieza igual que A."),
    Field("Unidades", 8, "UInt32", 8, "Disminuye de uno en uno con la acción de prueba."),
    Field("Nivel", 12, "Float32", 2.5, "Aumenta 0.5 en cada acción de prueba."),
    Field("Temperatura", 16, "Float32", 21.5, "Ejemplo independiente de coma flotante."),
    Field("Estado", 20, "UInt8", 1, "Indicador de estado de la demostración."),
)
FORMATS = {"UInt32": "<I", "Float32": "<f", "UInt8": "<B"}

@dataclass(frozen=True)
class Edit:
    field: str
    before: bytes
    after: bytes

def parse(kind, value):
    if kind not in FORMATS: raise ValueError("Tipo desconocido.")
    try:
        if kind == "Float32":
            n = float(value)
            if not math.isfinite(n): raise ValueError("Introduce un número finito.")
            packed = struct.pack(FORMATS[kind], n)
            if not math.isfinite(struct.unpack(FORMATS[kind], packed)[0]): raise ValueError("Float32 fuera de rango.")
        else:
            if isinstance(value, bool): raise ValueError("Introduce un entero.")
            if isinstance(value, int): n = value
            else:
                s = str(value).strip()
                n = int(s, 16 if s.lower().startswith("0x") else 10)
            packed = struct.pack(FORMATS[kind], n)
    except (ValueError, OverflowError, struct.error) as e:
        raise ValueError(f"Valor no válido para {kind}.") from e
    return packed

class Lab:
    def __init__(self):
        self._buffer = (ctypes.c_ubyte * SIZE)()
        self.fields = {f.name:f for f in FIELDS}
        self.undo_stack: list[Edit] = []
        self.redo_stack: list[Edit] = []
        self.candidates: list[str] = []
        self.scan_snapshot: bytes | None = None
        self.baseline: bytes | None = None
        self.reset()

    @property
    def base(self): return ctypes.addressof(self._buffer)

    def field(self, name):
        try: return self.fields[name]
        except KeyError: raise ValueError("Variable no registrada.") from None

    def size(self, name): return struct.calcsize(FORMATS[self.field(name).kind])

    def address(self, name): return self.base+self.field(name).offset

    def snapshot(self): return bytes(self._buffer)

    def read(self, name, data=None):
        f = self.field(name)
        return struct.unpack_from(FORMATS[f.kind], self.snapshot() if data is None else data, f.offset)[0]

    def raw(self, name):
        f = self.field(name)
        return self.snapshot()[f.offset:f.offset+self.size(name)]

    def _store(self, name, value):
        f = self.field(name)
        if len(value) != self.size(name): raise ValueError("Longitud incorrecta.")
        # Solo se escribe en una región propia y registrada. No se reciben direcciones externas.
        self._buffer[f.offset:f.offset+len(value)] = value

    def reset(self):
        self._buffer[:] = bytes(SIZE)
        for f in FIELDS: self._store(f.name, parse(f.kind, f.initial))
        self.undo_stack.clear();self.redo_stack.clear();self.candidates.clear()
        self.scan_snapshot=None;self.baseline=self.snapshot()

    def preview(self,name,value):
        after = parse(self.field(name).kind, value)
        before = self.raw(name)
        if before == after: raise ValueError("El valor no ha cambiado.")
        return Edit(name,before,after)

    def apply(self,e):
        if len(self.undo_stack)>=HISTORY_LIMIT: raise ValueError("Historial lleno. Restablece el laboratorio.")
        if self.raw(e.field)!=e.before: raise ValueError("La variable cambió; repite la vista previa.")
        if self.size(e.field)!=len(e.after): raise ValueError("Longitud incorrecta.")
        self._store(e.field,e.after);self.undo_stack.append(e);self.redo_stack.clear()

    def undo(self):
        if not self.undo_stack:return
        e=self.undo_stack.pop();self._store(e.field,e.before);self.redo_stack.append(e)

    def redo(self):
        if not self.redo_stack:return
        e=self.redo_stack.pop();self._store(e.field,e.after);self.undo_stack.append(e)

    def tick(self):
        # Acción reproducible: modifica tres variables propias como operación del laboratorio.
        targets={"Contador A":min(4294967295,self.read("Contador A")+1),
                 "Unidades":max(0,self.read("Unidades")-1),
                 "Nivel":min(1000000.0,self.read("Nivel")+0.5)}
        edits=[]
        for k,v in targets.items():
            raw=parse(self.field(k).kind,v)
            if raw!=self.raw(k):edits.append(Edit(k,self.raw(k),raw))
        if len(self.undo_stack)+len(edits)>HISTORY_LIMIT:raise ValueError("Historial lleno.")
        for e in edits:self.apply(e)
        return len(edits)

    def scan(self,kind,mode="Exacto",value=None):
        if kind not in FORMATS:raise ValueError("Tipo desconocido.")
        if mode not in ("Exacto","Desconocido"):raise ValueError("Modo de búsqueda inválido.")
        current=self.snapshot();target=parse(kind,value) if mode=="Exacto" else None
        self.candidates=[f.name for f in FIELDS if f.kind==kind and (target is None or current[f.offset:f.offset+self.size(f.name)]==target)]
        self.scan_snapshot=current
        return list(self.candidates)

    def refine(self,mode,value=None):
        if self.scan_snapshot is None:raise ValueError("Primero inicia una búsqueda.")
        if mode not in ("Exacto","Cambió","No cambió","Aumentó","Disminuyó"):raise ValueError("Modo de refinamiento inválido.")
        current=self.snapshot();out=[]
        for name in self.candidates:
            f=self.field(name);old=self.read(name,self.scan_snapshot);new=self.read(name,current)
            if mode=="Exacto":
                target=parse(f.kind,value)
                ok=current[f.offset:f.offset+self.size(name)]==target
            elif mode=="Cambió":ok=new!=old
            elif mode=="No cambió":ok=new==old
            elif mode=="Aumentó":ok=new>old
            else:ok=new<old
            if ok:out.append(name)
        self.candidates=out;self.scan_snapshot=current
        return list(out)

    def capture(self): self.baseline=self.snapshot()

    def differences(self):
        data=self.snapshot()
        return [{"offset":i,"before":a,"after":b} for i,(a,b) in enumerate(zip(self.baseline or data,data)) if a!=b]

    def report(self):
        return {"laboratory":"memoria propia","bytes":SIZE,"fields":[{"name":f.name,"offset":f.offset,"type":f.kind,"value":self.read(f.name)} for f in FIELDS],
                "candidates":list(self.candidates),"differences":self.differences(),
                "history":[{"field":e.field,"before":e.before.hex(" "),"after":e.after.hex(" ")} for e in self.undo_stack]}
