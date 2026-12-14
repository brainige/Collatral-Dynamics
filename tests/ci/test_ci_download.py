import urllib.request

import pytest
from ci_download import SafeRedirectHandler, validate_redirect_url
from ci_policy import CiPolicyError

GITHUB = "https://github.com/brave/brave-browser/releases/download/v1.101.63/asset.exe"


@pytest.mark.parametrize(
    "new_url",
    [
        "https://release-assets.githubusercontent.com/github-production-release-asset/item?signature=abc",
        "https://objects.githubusercontent.com/github-production-release-asset/item?signature=abc",
    ],
)
def test_github_release_redirects_allow_only_official_asset_cdns(new_url):
    assert validate_redirect_url(GITHUB, new_url) == new_url
    handler = SafeRedirectHandler(GITHUB)
    redirected = handler.redirect_request(
        urllib.request.Request(GITHUB), None, 302, "Found", {}, new_url
    )
    assert redirected.full_url == new_url


@pytest.mark.parametrize(
    "new_url",
    [
        "https://evil.example/asset.exe",
        "http://release-assets.githubusercontent.com/item",
        "https://user@release-assets.githubusercontent.com/item",
        "https://release-assets.githubusercontent.com.evil.example/item",
    ],
)
def test_redirects_reject_untrusted_or_insecure_destinations(new_url):
    with pytest.raises(CiPolicyError, match="unsafe-download-redirect"):
        validate_redirect_url(GITHUB, new_url)


def test_non_github_downloads_allow_only_the_same_https_host():
    google = "https://dl.google.com/linux/linux_signing_key.pub"
    assert validate_redirect_url(google, google) == google
    with pytest.raises(CiPolicyError, match="unsafe-download-redirect"):
        validate_redirect_url(google, "https://github.com/google/key.pub")


def test_github_redirect_to_github_itself_is_rejected():
    with pytest.raises(CiPolicyError, match="unsafe-download-redirect"):
        validate_redirect_url(
            GITHUB,
            "https://github.com/brave/brave-browser/releases/another-asset.exe",
        )
