"""Optional server-side authentication for public GitHub scans."""
import re
from urllib.parse import urlsplit
from urllib.request import build_opener, HTTPRedirectHandler

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def authenticated_fetch(token):
    if not isinstance(token,str) or not re.fullmatch(r'[A-Za-z0-9_]{20,255}',token):
        raise ValueError('Invalid DEVPULSE_GITHUB_TOKEN format.')
    opener=build_opener(NoRedirect())
    def fetch(request, *, timeout):
        url=urlsplit(request.full_url)
        if url.scheme!='https' or url.netloc!='api.github.com' or not url.path.startswith('/repos/'):
            raise ValueError('GitHub authentication destination rejected.')
        request.add_unredirected_header('Authorization','Bearer '+token)
        return opener.open(request,timeout=timeout)
    return fetch
