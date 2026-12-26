"""A fake OIDC provider for Authlib's OAuth client.

Authlib sends its requests with httpx2 when that is installed (the `mcp` extra brings it) and with
httpx otherwise, and a transport only works with its own library. The tests answer with httpx.
"""

from __future__ import annotations

import httpx

try:
    import httpx2 as oauth_http
except ImportError:
    oauth_http = httpx


def oauth_transport(handler):
    """A mock transport for Authlib, whatever library it uses, that answers with `handler`."""
    def answer(request):
        response = handler(request)
        return oauth_http.Response(response.status_code, headers=list(response.headers.multi_items()),
                                   content=response.content)

    return oauth_http.MockTransport(answer)
