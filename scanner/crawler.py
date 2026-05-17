import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin

def crawl_page(url):
    data = {
        "links": [],
        "forms": []
    }

    try:
        response = requests.get(url, timeout=5)
        soup = BeautifulSoup(response.text, "html.parser")

        for link in soup.find_all("a", href=True):
            full_link = urljoin(url, link["href"])
            data["links"].append(full_link)

        for form in soup.find_all("form"):
            form_details = {
                "action": urljoin(url, form.get("action", "")),
                "method": form.get("method", "get").lower(),
                "inputs": []
            }

            for input_tag in form.find_all("input"):
                form_details["inputs"].append({
                    "name": input_tag.get("name"),
                    "type": input_tag.get("type", "text")
                })

            data["forms"].append(form_details)

    except Exception as e:
        data["error"] = str(e)

    return data
