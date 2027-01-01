"""Checks blocklist.toml and writes lists/ from it. With --check, only fails if lists/ is out of date."""
import pathlib
import re
import sys
import tomllib

ROOT = pathlib.Path(__file__).parent
HOME = "https://github.com/heathdutton/aiaway-blocklist"
TITLE = "aiaway: AI tools tied to sexual deepfakes or sexual content about children"
DOMAIN = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}")


def problems(tools):
    domains = [domain for tool in tools for domain in tool.get("domains", [])]
    for tool in tools:
        name = tool.get("name") or "a tool with no name"
        if not tool.get("domains"):
            yield f"{name} has no domains"
        if not tool.get("why"):
            yield f"{name} doesn't say why"
        if not tool.get("source", "").startswith("https://"):
            yield f"{name} has no source"
    for domain in domains:
        if not DOMAIN.fullmatch(domain):
            yield f"{domain} isn't a plain lowercase domain"
        if domains.count(domain) > 1:
            yield f"{domain} is listed twice"
        if any(domain.endswith("." + other) for other in domains):
            yield f"{domain} is already covered by its parent"


def render(tools):
    domains = sorted(domain for tool in tools for domain in tool["domains"])
    return {
        "adblock.txt": [f"! Title: {TITLE}", f"! Homepage: {HOME}", "! Expires: 1 day", *(f"||{d}^" for d in domains)],
        "domains.txt": [f"# {TITLE}", f"# {HOME}", "# Block each one with its subdomains.", *domains],
    }


def main():
    tools = tomllib.loads((ROOT / "blocklist.toml").read_text())["tool"]
    if found := sorted(set(problems(tools))):
        sys.exit("\n".join(found))
    for name, lines in render(tools).items():
        path, text = ROOT / "lists" / name, "\n".join(lines) + "\n"
        if "--check" not in sys.argv:
            path.parent.mkdir(exist_ok=True)
            path.write_text(text)
        elif not path.exists() or path.read_text() != text:
            sys.exit(f"lists/{name} is out of date, run build.py")


if __name__ == "__main__":
    main()
