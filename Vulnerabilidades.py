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

from datetime import datetime, timedelta, timezone


# ------------------------------------------------------------
# Configuración
# ------------------------------------------------------------

OUTPUT_FILE = "cve2_vulnerabilities.xlsx"

BASE_URL = (
    "https://raw.githubusercontent.com/"
    "CVEProject/cvelistV5/main/"
)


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

    years = [2024, 2025]

    # --------------------------------------------------------
    # Procesar años
    # --------------------------------------------------------

    for year in years:

        print(f"\n[+] Procesando año {year}...")

        # Intentar miles de CVEs
        for number in range(1, 2000):

            cve_number = str(number).zfill(4)

            url = (
                f"{BASE_URL}"
                f"cves/{year}/0xxx/"
                f"CVE-{year}-{cve_number}.json"
            )

            try:

                response = requests.get(
                    url,
                    timeout=10
                )

                # Si el archivo no existe
                if response.status_code != 200:
                    continue

                item = response.json()

            except Exception:
                continue

            # ------------------------------------------------
            # Metadata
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
            # Fecha publicación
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

                # CVSS v3.1
                cvss = metrics[0].get(
                    "cvssV3_1",
                    {}
                )

                # CVSS v3.0 fallback
                if not cvss:

                    cvss = metrics[0].get(
                        "cvssV3_0",
                        {}
                    )

                severity = cvss.get(
                    "baseSeverity",
                    "N/A"
                )

            # ------------------------------------------------
            # Empresas y productos afectados
            # ------------------------------------------------

            vendors = []
            affected_products = []

            affected = cna.get(
                "affected",
                []
            )

            for item_affected in affected:

                vendor = item_affected.get(
                    "vendor",
                    ""
                )

                product = item_affected.get(
                    "product",
                    ""
                )

                # Vendors
                if vendor:

                    vendors.append(vendor)

                # Productos afectados
                if vendor or product:

                    affected_products.append(
                        f"{vendor} - {product}"
                    )

            # Eliminar duplicados
            vendors = list(set(vendors))
            affected_products = list(
                set(affected_products)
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

            # ------------------------------------------------
            # Guardar vulnerabilidad
            # ------------------------------------------------

            vulnerabilities.append({

                "CVE_ID": metadata.get(
                    "cveId",
                    "N/A"
                ),

                "Descripción": description,

                "Severidad": severity,

                "Publicado": published,

                "Empresas Afectadas": (
                    ", ".join(vendors)
                ),

                "Productos Afectados": (
                    ", ".join(affected_products)
                ),

                "Referencias": (
                    ", ".join(references)
                )

            })

            # Mostrar progreso
            if len(vulnerabilities) % 100 == 0:

                print(
                    f"[+] "
                    f"{len(vulnerabilities)} "
                    f"CVEs recopiladas"
                )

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

    # Ordenar por fecha
    df.sort_values(
        by="Publicado",
        ascending=False,
        inplace=True
    )

    # Exportar
    df.to_excel(
        OUTPUT_FILE,
        index=False,
        engine="openpyxl"
    )

    print("\n===================================")
    print("[+] Excel generado:")
    print(OUTPUT_FILE)

    print("[+] Total registros:")
    print(len(df))
    print("===================================")


# ------------------------------------------------------------
# Main
# ------------------------------------------------------------

def main():

    print("===================================")
    print(" CVE Collector ")
    print("===================================")

    vulnerabilities = collect_vulnerabilities()

    print(
        f"\n[+] Vulnerabilidades recopiladas:"
    )

    print(len(vulnerabilities))

    export_to_excel(vulnerabilities)


# ------------------------------------------------------------
# Entry Point
# ------------------------------------------------------------

if __name__ == "__main__":
    main()