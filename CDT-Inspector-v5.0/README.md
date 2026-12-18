# CDT Inspector 5.0 — Laboratorio educativo de memoria

Programa de escritorio para Windows. Reserva 128 bytes reales de **su propio proceso** y expone seis variables ficticias registradas. Permite inspeccionar tipos, buscar por valor, refinar por cambios, editar con vista previa, deshacer/rehacer, comparar capturas y exportar un informe JSON. El manual está dentro de la aplicación.

No se conecta a procesos externos, ni modifica juegos o servicios ni realiza inyección. Las direcciones virtuales solo son válidas durante la ejecución. Para archivos binarios CDT utiliza la versión 4.0.

## Ejecutable para Windows
En **Actions** del repositorio, abra el flujo **Compilar CDT Inspector 5.0**, seleccione una ejecución exitosa y descargue el artefacto **CDT-Inspector-v5.0-Windows-x64**. Descomprima y ejecute `CDT-Inspector-v5.0.exe`. Es un ejecutable sin firma digital; compruebe la procedencia. No requiere Python instalado.

## Ejercicio recomendado
1. Restablezca el laboratorio.
2. En Buscar y refinar, busque UInt32 exacto 120.
3. Aparecen Contador A y Contador B.
4. Pulse Acción de prueba.
5. Refine por Aumentó, quedará Contador A.
6. Envíelo al editor, escriba un valor y genere la vista previa.

## Ejecutar fuente y compilar
Desde Windows con Python 3.12 y Tcl/Tk:
```bat
cd CDT-Inspector-v5.0
py -3.12 main.py
py -3.12 -m unittest -v test_lab
py -3.12 -m pip install pyinstaller==6.13.0
py -3.12 -m PyInstaller --onefile --windowed --name CDT-Inspector-v5.0 main.py
```
