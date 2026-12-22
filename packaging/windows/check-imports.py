"""Refuse un exécutable Windows qui importe au chargement une DLL hors de la liste.

Une DLL importée qui manque empêche le programme de démarrer. La liste contient les DLL
présentes dès l'installation sur Windows 10 et 11 et sur Windows Server 2016, 2019, 2022 et
2025, avec ou sans bureau. Pour une autre DLL, charger les fonctions à l'exécution depuis
System32 et prévoir son absence. N'en ajouter une ici qu'après l'avoir vérifiée sur ces Windows
Server, sans rôle ni fonctionnalité ajoutés. Volontairement absentes de la liste :

- wlanapi.dll : fonctionnalité « Service de réseau local sans fil », facultative sur un serveur ;
- opengl32.dll : absente d'un Windows Server sans bureau.

Usage : check-imports.py <exécutable>...
"""
import re
import subprocess
import sys

ALLOWED = set(
    """
    advapi32 bcrypt bcryptprimitives combase comctl32 dwmapi dwrite gdi32 imm32 iphlpapi
    kernel32 ktmw32 mpr netapi32 ntdll ole32 oleaut32 propsys rpcrt4 shell32 shlwapi
    uiautomationcore user32 userenv uxtheme winhttp ws2_32
    api-ms-win-core-path-l1-1-0 api-ms-win-core-synch-l1-2-0
    api-ms-win-core-winrt-error-l1-1-0
    api-ms-win-crt-environment-l1-1-0 api-ms-win-crt-heap-l1-1-0 api-ms-win-crt-locale-l1-1-0
    api-ms-win-crt-math-l1-1-0 api-ms-win-crt-private-l1-1-0 api-ms-win-crt-runtime-l1-1-0
    api-ms-win-crt-stdio-l1-1-0 api-ms-win-crt-string-l1-1-0
    """.split()
)

failed = len(sys.argv) < 2
for path in sys.argv[1:]:
    dump = subprocess.run(
        ["x86_64-w64-mingw32-objdump", "-p", path], check=True, capture_output=True, text=True
    ).stdout
    names = {name.lower() for name in re.findall(r"DLL Name: (\S+)", dump)}
    refused = sorted(name for name in names if name.removesuffix(".dll") not in ALLOWED)
    if refused or not names:
        failed = True
        print(f"{path} : DLL refusées : {', '.join(refused) or 'aucun import lu'}", file=sys.stderr)
    else:
        print(f"{path} : {len(names)} DLL importées, toutes présentes sur les Windows visés")
sys.exit(failed)
