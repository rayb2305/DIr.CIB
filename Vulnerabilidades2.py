# ============================================================
# CVE Collector from Official CVEProject GitHub
# ------------------------------------------------------------
# Descarga vulnerabilidades reales desde el repositorio
# oficial CVEProject y exporta a Excel.
#
# Requisitos:
#   pip install pandas openpyxl requests
#
# Uso:
#   python vulnerability_collector.py
# ============================================================

import requests
import pandas as pd
import json

from datetime import datetime, timedelta, timezone


# ------------------------------------------------------------
# Configuración
# ------------------------------------------------------------

OUTPUT_FILE = "cve_vulnerabilities.xlsx"

# Archivos JSON oficiales del proyecto CVE
CVE_FEEDS = [
    "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2024/0xxx/CVE-2024-0001.json",
    "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2025/0xxx/CVE-2025-0001.json"
]


# ------------------------------------------------------------
# Obtener vulnerabilidades
# ------------------------------------------------------------

def collect_vulnerabilities():

    vulnerabilities = []

    # Últimos 2 años
    two_years_ago = (
        datetime.now(timezone.utc)
        - timedelta(days=730)
    )

    # --------------------------------------------------------
    # Generar múltiples CVEs automáticamente
    # --------------------------------------------------------

    years = [2024, 2025]

    for year in years:

        print(f"\n[+] Procesando año {year}...")

        # Intentar miles de CVEs
        for number in range(1, 2000):

            # Formato CVE
            cve_number = str(number).zfill(4)

            url = (
                f"https://raw.githubusercontent.com/"
                f"CVEProject/cvelistV5/main/"
                f"cves/{year}/0xxx/"
                f"CVE-{year}-{cve_number}.json"
            )

            try:

                response = requests.get(
                    url,
                    timeout=10
                )

                # Si no existe
                if response.status_code != 200:
                    continue

                item = response.json()

            except Exception:
                continue

            # ------------------------------------------------
            # Obtener metadata
            # ------------------------------------------------

            metadata = item.get(
                "cveMetadata",
                {}
            )

            containers = item.get(
                "containers",
                {}
            )

            cna = containers.get(
                "cna",
                {}
            )

            # ------------------------------------------------
            # Fecha
            # ------------------------------------------------

            published = metadata.get(
                "datePublished",
                "N/A"
            )

            try:

                published_date = datetime.fromisoformat(
                    published.replace("Z", "+00:00")
                )

            except Exception:
                continue

            # Filtrar últimos 2 años
            if published_date < two_years_ago:
                continue

            # ------------------------------------------------
            # Descripción
            # ------------------------------------------------

            description = "N/A"

            descriptions = cna.get(
                "descriptions",
                []
            )

            if descriptions:

                description = descriptions[0].get(
                    "value",
                    "N/A"
                )

            # ------------------------------------------------
            # Severidad CVSS
            # ------------------------------------------------

            severity = "N/A"

            metrics = cna.get(
                "metrics",
                []
            )

            if metrics:

                cvss = metrics[0].get(
                    "cvssV3_1",
                    {}
                )

                severity = cvss.get(
                    "baseSeverity",
                    "N/A"
                )

            # ------------------------------------------------
            # Referencias
            # ------------------------------------------------

            references = []

            refs = cna.get(
                "references",
                []
            )

            for ref in refs:

                url_ref = ref.get("url")

                if url_ref:

                    references.append(url_ref)

            vulnerabilities.append({

                "CVE_ID": metadata.get(
                    "cveId",
                    "N/A"
                ),

                "Descripción": description,

                "Severidad": severity,

                "Publicado": published,

                "Referencias": ", ".join(references)

            })

            # Mostrar progreso
            if len(vulnerabilities) % 100 == 0:

                print(f"[+] "
                      f"{len(vulnerabilities)} "
                      f"CVEs recopiladas")

    return vulnerabilities


# ------------------------------------------------------------
# Exportar Excel
# ------------------------------------------------------------

def export_to_excel(vulnerabilities):

    df = pd.DataFrame(vulnerabilities)

    # Eliminar duplicados
    df.drop_duplicates(
        subset=["CVE_ID"],
        inplace=True
    )

    df.to_excel(
        OUTPUT_FILE,
        index=False,
        engine="openpyxl"
    )

    print(f"\n[+] Excel generado:")
    print(OUTPUT_FILE)

    print(f"[+] Total registros:")
    print(len(df))


# ------------------------------------------------------------
# Main
# ------------------------------------------------------------

def main():

    print("===================================")
    print(" CVE Collector ")
    print("===================================")

    vulnerabilities = collect_vulnerabilities()

    print(f"\n[+] Vulnerabilidades recopiladas:")
    print(len(vulnerabilities))

    export_to_excel(vulnerabilities)


# ------------------------------------------------------------
# Entry Point
# ------------------------------------------------------------

if __name__ == "__main__":
    main()