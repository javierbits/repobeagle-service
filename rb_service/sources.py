"""Public catalog identities. Unqualified owner/name is the original Hub namespace."""

import re
from urllib.parse import urlsplit

HOSTS = {
    "huggingface.co": "huggingface",
    "github.com": "github",
    "modelscope.ai": "modelscope",
    "modelscope.cn": "modelscope",
}


def identity(repo):
    owner, sep, name = repo.partition("/")
    owner, at, host = owner.partition("@")
    if not at:
        host = "huggingface.co"
    if (
        not sep
        or host not in HOSTS
        or (at and host == "huggingface.co")
        or any(
            not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}", part)
            for part in (owner, name)
        )
    ):
        raise ValueError("invalid catalog repository")
    return host, owner, name


def revision(sha):
    if not re.fullmatch("[0-9a-f]{40}|[0-9a-f]{64}", sha):
        raise ValueError("full revision required")
    return sha


def target(repo):
    host, owner, name = identity(repo)
    prefix = "www." if host.startswith("modelscope.") else ""
    suffix = ".git" if host == "github.com" else ""
    return f"https://{prefix}{host}/{owner}/{name}{suffix}"


def source(url):
    u = urlsplit(url)
    host = u.netloc.removeprefix("www.")
    if u.scheme != "https" or host not in HOSTS or u.query or u.fragment:
        raise ValueError("unrecognized report source")
    owner, _, name = u.path.removeprefix("/").partition("/")
    if host == "github.com":
        name = name.removesuffix(".git")
    repo = owner + ("@" + host if host != "huggingface.co" else "") + "/" + name
    if identity(repo)[0] != host:
        raise ValueError("invalid provider")
    return repo


def legacy(repo):
    host, owner, name = identity(repo)
    return owner + "/" + name if host == "github.com" else repo
