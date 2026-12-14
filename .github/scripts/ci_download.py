"""HTTPS downloads with an explicit allowlist for official release redirects."""

import urllib.parse
import urllib.request

from ci_policy import CiPolicyError

GITHUB_ASSET_HOSTS = frozenset(
    {
        "release-assets.githubusercontent.com",
        "objects.githubusercontent.com",
    }
)


def validate_redirect_url(original_url, new_url):
    """Allow GitHub's asset CDNs or same-host HTTPS redirects, nothing else."""
    original = urllib.parse.urlsplit(original_url)
    new = urllib.parse.urlsplit(new_url)
    if (
        original.scheme != "https"
        or new.scheme != "https"
        or not original.hostname
        or not new.hostname
        or original.username is not None
        or new.username is not None
        or original.password is not None
        or new.password is not None
    ):
        raise CiPolicyError("unsafe-download-redirect")
    if original_url == new_url:
        allowed = True
    elif original.hostname == "github.com":
        allowed = new.hostname in GITHUB_ASSET_HOSTS
    else:
        allowed = new.hostname == original.hostname
    if not allowed:
        raise CiPolicyError("unsafe-download-redirect")
    return new_url


class SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Validate every redirect before urllib follows it."""

    def __init__(self, original_url):
        super().__init__()
        self.original_url = original_url

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if newurl == self.original_url:
            raise CiPolicyError("unsafe-download-redirect")
        validate_redirect_url(self.original_url, newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def open_download(url, *, timeout):
    """Open a public URL with redirect policy and a final-destination check."""
    validate_redirect_url(url, url)
    request = urllib.request.Request(  # noqa: S310 - fixed public vendor URL
        url, headers={"User-Agent": "Collatral-Dynamics-CI/1"}
    )
    opener = urllib.request.build_opener(SafeRedirectHandler(url))
    response = opener.open(request, timeout=timeout)
    validate_redirect_url(url, response.geturl())
    return response
