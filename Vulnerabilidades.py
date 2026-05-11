# ============================================================
# Vulnerability Collector
# ------------------------------------------------------------
# Descripción:
# Este script simula la recopilación de vulnerabilidades
# de sistemas y aplicaciones y exporta los resultados
# a un archivo Excel (.xlsx).
#
# Autor: Tu Nombre
# Requisitos:
#   pip install pandas openpyxl
#
# Uso:
#   python vulnerability_collector.py
#
# Resultado:
#   Se generará un archivo llamado:
#   vulnerabilities_report.xlsx
# ============================================================

# ------------------------------------------------------------
# Importación de librerías
# ------------------------------------------------------------

import pandas as pd
from datetime import datetime


# ------------------------------------------------------------
# Función para simular vulnerabilidades
# ------------------------------------------------------------

def collect_vulnerabilities():
    """
    Simula la recopilación de vulnerabilidades.
    En un entorno real, estos datos podrían venir de:
      - APIs de seguridad
      - Escáneres de vulnerabilidades
      - SIEM
      - Bases de datos CVE
    """

    vulnerabilities = [
        {
            "ID": "CVE-2026-1001",
            "System": "Apache Web Server",
            "Description": "Remote code execution vulnerability.",
            "Severity": "Critical",
            "Detection Date": "2026-05-11"
        },
        {
            "ID": "CVE-2026-1002",
            "System": "Windows Server 2022",
            "Description": "Privilege escalation vulnerability.",
            "Severity": "High",
            "Detection Date": "2026-05-10"
        },
        {
            "ID": "CVE-2026-1003",
            "System": "MySQL Database",
            "Description": "SQL injection vulnerability detected.",
            "Severity": "Medium",
            "Detection Date": "2026-05-09"
        },
        {
            "ID": "CVE-2026-1004",
            "System": "FortiGate Firewall",
            "Description": "Authentication bypass vulnerability.",
            "Severity": "Critical",
            "Detection Date": "2026-05-08"
        },
        {
            "ID": "CVE-2026-1005",
            "System": "Linux Ubuntu Server",
            "Description": "Kernel information disclosure issue.",
            "Severity": "Low",
            "Detection Date": "2026-05-07"
        }
    ]

    return vulnerabilities


# ------------------------------------------------------------
# Función para exportar a Excel
# ------------------------------------------------------------

def export_to_excel(vulnerabilities):
    """
    Convierte la lista de vulnerabilidades
    en un DataFrame y la exporta a Excel.
    """

    # Crear DataFrame
    df = pd.DataFrame(vulnerabilities)

    # Nombre del archivo Excel
    output_file = "vulnerabilities_report.xlsx"

    # Exportar a Excel
    df.to_excel(output_file, index=False, engine="openpyxl")

    print(f"\n[+] Report successfully exported to: {output_file}")


# ------------------------------------------------------------
# Función principal
# ------------------------------------------------------------

def main():

    print("===================================")
    print(" Vulnerability Collection Script ")
    print("===================================\n")

    # Recopilar vulnerabilidades
    vulnerabilities = collect_vulnerabilities()

    # Mostrar vulnerabilidades en consola
    print("[+] Vulnerabilities detected:\n")

    for vuln in vulnerabilities:
        print(f"ID: {vuln['ID']}")
        print(f"System: {vuln['System']}")
        print(f"Severity: {vuln['Severity']}")
        print(f"Description: {vuln['Description']}")
        print(f"Detection Date: {vuln['Detection Date']}")
        print("-" * 50)

    # Exportar a Excel
    export_to_excel(vulnerabilities)


# ------------------------------------------------------------
# Punto de entrada del script
# ------------------------------------------------------------

if __name__ == "__main__":
    main()