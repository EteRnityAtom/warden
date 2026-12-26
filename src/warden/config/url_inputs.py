"""URL-file input shared by CLI and TUI."""

from .inputs import read_text


def read_urls(path: str) -> list[str]:
    from ..core import Rejected

    content = read_text(path)
    urls = [line.strip() for line in content.splitlines() if line.strip() and not line.strip().startswith("#")]
    if not urls or any(len(url) > 4096 for url in urls):
        raise Rejected("URL input requires at least 1 URL up to 4096 characters each")
    return urls
