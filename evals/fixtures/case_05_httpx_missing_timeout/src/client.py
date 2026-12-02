import httpx

def fetch_status(url):
    resp = httpx.get(url)
    return resp.status_code
