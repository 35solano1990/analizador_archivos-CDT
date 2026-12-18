# CDT Inspector 6.0 — Analizador PE estático

Aplicación de escritorio para analizar EXE y DLL de Windows (32 y 64 bits). Funciona localmente y **no ejecuta ni carga los archivos analizados**.

- Cabeceras PE, SHA-256, arquitectura, secciones, indicadores heurísticos y tabla de certificado incrustado.
- Importaciones y exportaciones acotadas.
- Cadenas ASCII y UTF-16LE con búsqueda.
- Desensamblado lineal x86/x64 con Capstone y vista hexadecimal alternativa.
- Descripción de comportamiento basada en evidencias, exportación JSON y TXT, y manual.
- No recupera el código fuente original, no desempaqueta protectores y no verifica firmas criptográficas ni reputación.

## Ejecutable Windows
En **Actions**, abra **Compilar CDT Inspector 6.0**, seleccione una ejecución exitosa y descargue el artefacto **CDT-Inspector-v6.0-Windows-x64**. Descomprima y ejecute `CDT-Inspector-v6.0.exe`. No necesita Python instalado; el ejecutable no tiene firma digital y debe comprobarse su procedencia.

## Código fuente
Desde Windows con Python 3.12 y Tcl/Tk:
```bat
cd CDT-Inspector-v6.0
py -3.12 -m pip install capstone==5.0.3
py -3.12 -m unittest -v test_pe
py -3.12 main.py
```

Para compilar:
```bat
py -3.12 -m pip install pyinstaller==6.13.0
py -3.12 -m PyInstaller --onefile --windowed --collect-all capstone --name CDT-Inspector-v6.0 main.py
```

La vista de código muestra instrucciones de máquina visibles, no un código fuente reconstruido ni instrucciones para ejecutar el binario. Puede contener datos interpretados como instrucciones. El informe de comportamiento no es una prueba de malware.
