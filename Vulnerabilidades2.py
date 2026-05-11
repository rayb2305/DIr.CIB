# ============================================================
# Vulnerability Collector (Real Data)
# ------------------------------------------------------------
# Descripción:
# Este script recopila vulnerabilidades reales desde la API
# de la National Vulnerability Database (NVD) y exporta los
# resultados a un archivo Excel (.xlsx).
#
# Autor: Tu Nombre
# Requisitos:
#   pip install pandas openpyxl requests
#
# Uso:
#   python vulnerability_collector.py
#
# Resultado:
#   Se generará un archivo llamado:
#   vulnerabilities_report.xlsx
# ============================================================

import requests
import pandas as pd

# ------------------------------------------------------------
# Función para recopilar vulnerabilidades desde NVD
# ------------------------------------------------------------

def collect_vulnerabilities():
    """
    Recopila vulnerabilidades reales desde la API de NVD.
    """
    url = "https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=10"
    response = requests.get(url)

    if response.status_code == 200:
        data = response.json()
        vulnerabilities = []

        for item in data.get("vulnerabilities", []):
            cve = item.get("cve", {})
            vuln_info = {
                "ID": cve.get("id"),
                "Descripción": cve.get("descriptions", [{}])[0].get("value", ""),
                "Severidad": cve.get("metrics", {}).get("cvssMetricV2", [{}])[0].get("baseSeverity", "N/A"),
                "Fecha_Publicación": cve.get("published", "")
            }
            vulnerabilities.append(vuln_info)

        return vulnerabilities
    else:
        print("Error al obtener datos de NVD:", response.status_code)
        return []

# ------------------------------------------------------------
# Función para exportar a Excel
# ------------------------------------------------------------

def export_to_excel(vulnerabilities):
    """
    Convierte la lista de vulnerabilidades en un DataFrame
    y la exporta a Excel.
    """
    if not vulnerabilities:
        print("No se encontraron vulnerabilidades para exportar.")
        return

    df = pd.DataFrame(vulnerabilities)
    output_file = "vulnerabilities_report.xlsx"
    df.to_excel(output_file, index=False, engine="openpyxl")

    print(f"\n[+] Report successfully exported to: {output_file}")

# ------------------------------------------------------------
# Función principal
# ------------------------------------------------------------

def main():
    print("===================================")
    print(" Vulnerability Collection Script ")
    print("===================================\n")

    vulnerabilities = collect_vulnerabilities()

    print("[+] Vulnerabilities detected:\n")
    for vuln in vulnerabilities:
        print(f"ID: {vuln['ID']}")
        print(f"Severidad: {vuln['Severidad']}")
        print(f"Descripción: {vuln['Descripción'][:100]}...")  # Mostrar solo primeros 100 caracteres
        print(f"Fecha_Publicación: {vuln['Fecha_Publicación']}")
        print("-" * 50)

    export_to_excel(vulnerabilities)

# ------------------------------------------------------------
# Punto de entrada del script
# ------------------------------------------------------------

if __name__ == "__main__":
    main()
