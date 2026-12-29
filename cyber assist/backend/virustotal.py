
import requests
import streamlit as st

def check_file_hash(sha256):

    api_key = st.secrets["VT_API_KEY"]

    url = f"https://www.virustotal.com/api/v3/files/{sha256}"

    headers = {
        "x-apikey": api_key
    }

    try:
        response = requests.get(
            url,
            headers=headers,
            timeout=20
        )

        if response.status_code == 200:

            data = response.json()
            stats = data["data"]["attributes"]["last_analysis_stats"]

            return {
                "status": "success",
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "harmless": stats.get("harmless", 0),
                "undetected": stats.get("undetected", 0)
            }

        elif response.status_code == 404:
            return {
                "status": "not_found",
                "message": "File hash not found in VirusTotal."
            }

        elif response.status_code == 401:
            return {
                "status": "error",
                "message": "Invalid API key."
            }

        elif response.status_code == 429:
            return {
                "status": "error",
                "message": "VirusTotal API rate limit reached."
            }

        else:
            return {
                "status": "error",
                "message": f"VirusTotal returned HTTP {response.status_code}."
            }

    except requests.RequestException as e:
        return {
            "status": "error",
            "message": str(e)
        }
