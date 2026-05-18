import requests
import pandas as pd

from datetime import datetime, timedelta, timezone
from pathlib import Path


# ------------------------------------------------------------
# Configuración
# ------------------------------------------------------------

OUTPUT_FILE = "github_vulnerabilities.xlsx"

MAX_RESULTS = 500


# ------------------------------------------------------------
# Obtener vulnerabilidades
# ------------------------------------------------------------

def collect_vulnerabilities():

    vulnerabilities = []

    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "VulnerabilityCollector"
    }

    # Fecha límite: últimos 2 años
    two_years_ago = (
        datetime.now(timezone.utc)
        - timedelta(days=730)
    )

    page = 1

    print("\n[+] Consultando GitHub API...\n")

    while len(vulnerabilities) < MAX_RESULTS:

        url = "https://api.github.com/advisories"

        params = {
            "per_page": 100,
            "page": page
        }

        try:

            response = requests.get(
                url,
                headers=headers,
                params=params,
                timeout=30
            )

            response.raise_for_status()

            data = response.json()

        except requests.exceptions.RequestException as error:

            print(f"[!] Error en página {page}:")
            print(error)

            break

        # Si no hay más resultados
        if not data:
            break

        stop_collection = False

        for item in data:

            published = item.get(
                "published_at",
                ""
            )

            # Convertir fecha
            try:

                published_date = datetime.fromisoformat(
                    published.replace("Z", "+00:00")
                )

            except Exception:
                continue

            # Detener si ya pasó de 2 años
            if published_date < two_years_ago:

                stop_collection = True
                break

            vulnerabilities.append({

                "GHSA_ID": item.get(
                    "ghsa_id",
                    "N/A"
                ),

                "CVE_ID": item.get(
                    "cve_id",
                    "N/A"
                ),

                "Resumen": item.get(
                    "summary",
                    "N/A"
                ),

                "Descripción": item.get(
                    "description",
                    "N/A"
                ),

                "Severidad": item.get(
                    "severity",
                    "N/A"
                ),

                "Publicado": published,

                "Actualizado": item.get(
                    "updated_at",
                    "N/A"
                ),

                "URL": item.get(
                    "html_url",
                    "N/A"
                )

            })

        print(f"[+] Página {page} procesada.")

        if stop_collection:
            break

        page += 1

    return vulnerabilities


# ------------------------------------------------------------
# Evitar duplicados
# ------------------------------------------------------------

def remove_duplicates(new_data):

    new_df = pd.DataFrame(new_data)

    # Si el archivo existe
    if Path(OUTPUT_FILE).exists():

        existing_df = pd.read_excel(
            OUTPUT_FILE
        )

        # Combinar ambos
        combined_df = pd.concat(
            [existing_df, new_df],
            ignore_index=True
        )

        # Eliminar duplicados
        combined_df.drop_duplicates(
            subset=["GHSA_ID"],
            inplace=True
        )

        return combined_df

    # Si no existe
    return new_df


# ------------------------------------------------------------
# Exportar Excel
# ------------------------------------------------------------

def export_to_excel(df):

    df.to_excel(
        OUTPUT_FILE,
        index=False,
        engine="openpyxl"
    )

    print(f"\n[+] Excel actualizado:")
    print(OUTPUT_FILE)

    print(f"[+] Total registros:")
    print(len(df))


# ------------------------------------------------------------
# Main
# ------------------------------------------------------------

def main():

    print("===================================")
    print(" Advanced Vulnerability Collector ")
    print("===================================")

    vulnerabilities = collect_vulnerabilities()

    print(f"\n[+] Vulnerabilidades nuevas:"
          f" {len(vulnerabilities)}")

    # Evitar duplicados
    final_df = remove_duplicates(
        vulnerabilities
    )

    # Exportar
    export_to_excel(final_df)


# ------------------------------------------------------------
# Entry Point
# ------------------------------------------------------------

if __name__ == "__main__":
    main()