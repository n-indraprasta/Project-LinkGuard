"""Multi-tenant provider grouping used by dataset balancing."""

from __future__ import annotations

PROVIDER_GROUP_VERSION = "stage2d-1"

PROVIDER_GROUPS: dict[str, str] = {
    "google.com": "google",
    "googleapis.com": "google",
    "googleusercontent.com": "google",
    "forms.gle": "google",
    "goo.gl": "google",
    "gstatic.com": "google",
    "weebly.com": "weebly",
    "weeblysite.com": "weebly",
    "fleek.co": "fleek",
    "fleek.one": "fleek",
    "web.app": "firebase",
    "firebaseapp.com": "firebase",
    "netlify.app": "netlify",
    "vercel.app": "vercel",
    "github.io": "github",
    "gitlab.io": "gitlab",
    "pages.dev": "cloudflare-pages",
    "duckdns.org": "duckdns",
    "nsupdate.info": "nsupdate",
    "blogspot.com": "blogspot",
    "wordpress.com": "wordpress",
    "wixsite.com": "wix",
    "square.site": "square",
    "glitch.me": "glitch",
    "herokuapp.com": "heroku",
    "onrender.com": "render",
    "fly.dev": "fly",
    "railway.app": "railway",
    "replit.app": "replit",
    "godaddysites.com": "godaddy-sites",
    "webwave.dev": "webwave",
    "myportfolio.com": "myportfolio",
    "cutt.ly": "cutt.ly",
    "bit.ly": "bit.ly",
    "tinyurl.com": "tinyurl",
    "is.gd": "is.gd",
    "s.id": "s.id",
    "v.ht": "v.ht",
    "t.co": "t.co",
    "bit.do": "bit.do",
    "rb.gy": "rb.gy",
    "rebrand.ly": "rebrand.ly",
    "shorturl.at": "shorturl",
    "t.ly": "t.ly",
    "urlz.fr": "urlz.fr",
    "pxlme.me": "pxlme",
    "urlzs.com": "urlzs",
    "qrco.de": "qrco",
    "zpr.io": "zpr",
    "cutt.us": "cutt.us",
    "short.gy": "short.gy",
    "tinu.be": "tinu",
    "lnkd.in": "linkedin",
    "linkr.bio": "linkr",
    "bio.site": "bio.site",
    "taplink.cc": "taplink",
    "in.mt": "in.mt",
    "2ww.me": "2ww",
    "href.li": "href",
    "ipfs.io": "ipfs.io",
    "cloudflare-ipfs.com": "cloudflare-ipfs",
    "cf-ipfs.com": "cf-ipfs",
    "pinata.cloud": "pinata",
    "infura-ipfs.io": "infura-ipfs",
    "litnet.work": "litnet",
    "dweb.link": "dweb",
    "siasky.net": "siasky",
    "aragon.network": "aragon",
    "best-practice.se": "best-practice",
    "runfission.com": "runfission",
    "amazonaws.com": "aws",
    "aliyuncs.com": "aliyun",
    "myqcloud.com": "tencent-cloud",
    "usrfiles.com": "usrfiles",
    "regruhosting.ru": "regru",
    "selcdn.ru": "selcdn",
    "yandexcloud.net": "yandex-cloud",
    "oraclecloud.com": "oracle-cloud",
    "secureserver.net": "godaddy",
    "cprapid.com": "cprapid",
    "plesk.page": "plesk",
    "cloudwp.dev": "cloudwp",
    "codeanyapp.com": "codeanywhere",
}


def provider_for_domain(domain: str) -> str:
    """Return the provider group for a registrable domain or its free-hosting
    subdomain.

    Resolution is by *domain suffix* (longest base first), never arbitrary
    substring search. This lets multi-subdomain names such as app.netlify.app
    or example.vercel.app resolve to their provider (netlify, vercel) now that
    the PSL emits the full eTLD+1, while independent domains are left untouched.
    """
    if not domain:
        return ""
    domain = domain.strip().lower()
    for base in sorted(PROVIDER_GROUPS, key=len, reverse=True):
        if domain == base or domain.endswith("." + base):
            return PROVIDER_GROUPS[base]
    return ""
