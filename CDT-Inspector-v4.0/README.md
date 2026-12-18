# CDT Inspector 4.0 — Escritorio Windows

Interfaz de escritorio con Python y Tk (no navegador). Analiza archivos locales, edita una copia de longitud fija y proporciona historial, comparación, búsqueda, informes y manual. No se incluye ningún archivo CDT de terceros.

## Ejecutable de Windows
En la pestaña **Actions** del repositorio, abre el flujo **Compilar CDT Inspector 4.0**, selecciona una ejecución exitosa y descarga el artefacto **CDT-Inspector-v4.0-Windows-x64**. Descomprime el ZIP y ejecuta `CDT-Inspector-v4.0.exe`. El ejecutable no tiene firma digital; una advertencia de Windows puede aparecer. Comprueba la procedencia antes de ejecutarlo. No necesita Python instalado.

## Ejecutar el código fuente
En Windows con Python 3.12 instalado desde python.org (incluye Tcl/Tk):
```bat
cd CDT-Inspector-v4.0
py -3.12 main.py
```

## Compilar localmente
```bat
cd CDT-Inspector-v4.0
py -3.12 -m pip install pyinstaller==6.13.0
py -3.12 -m unittest -v test_core
py -3.12 -m PyInstaller --onefile --windowed --name CDT-Inspector-v4.0 main.py
```
El resultado se genera en `dist\CDT-Inspector-v4.0.exe`. El fichero original no se sobrescribe; no se garantiza la compatibilidad de un binario editado. Usa únicamente archivos autorizados.

## Alcance
Análisis con heurística de IDs secuenciales, por bloques de 64 KiB y primeros 4 MiB para candidatos. Edición sin insertar ni eliminar bytes; protección del contador e índices iniciales reconocidos. Exportación de cadenas: página actual; registros, historial e informes: conjunto disponible. La aplicación no accede a otros procesos ni inyecta código.
