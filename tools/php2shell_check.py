#!/usr/bin/env python3
"""Non-exploit remote PHP2Shell exposure and multipart-filter checker.

Uses Python's standard library. Does not send exploit payloads, upload files,
trigger memory exhaustion, or establish that a runtime is exploit-safe.
"""

import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass

TIMEOUT_SECONDS = 10
USER_AGENT = "PHP2Shell-SafeCheck/1.0"
MIN_PATCHED = {(8, 2): 35, (8, 3): 36, (8, 4): 27, (8, 5): 12}
RED = "\033[31m"
GREEN = "\033[32m"
YELLOW = "\033[33m"
CYAN = "\033[36m"
BOLD = "\033[1m"
RESET = "\033[0m"
COLOR = sys.stdout.isatty()


def paint(message, code):
    return code + str(message) + RESET if COLOR else str(message)


def report(kind, message):
    palettes = {"PATCHED": GREEN, "WARNING": YELLOW, "INFO": CYAN, "ERROR": RED}
    print(paint("[{}]".format(kind), palettes.get(kind, CYAN)), message)


@dataclass
class Probe:
    status: int = 0
    headers: object = None
    error: str = ""
    final_url: str = ""


class DoNotFollowRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        return None


OPENER = urllib.request.build_opener(DoNotFollowRedirects)


def request(url, method="GET", content_type=None, data=None):
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "text/html,application/xhtml+xml,*/*;q=0.5",
        "Cache-Control": "no-cache",
    }
    if content_type:
        headers["Content-Type"] = content_type
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with OPENER.open(req, timeout=TIMEOUT_SECONDS) as result:
            result.read(512)  # Do not print/download HTML pages
            return Probe(result.status, result.headers, final_url=result.url)
    except urllib.error.HTTPError as err:
        return Probe(err.code, err.headers, final_url=url)
    except (urllib.error.URLError, TimeoutError, ssl.SSLError, OSError) as err:
        return Probe(error=str(getattr(err, "reason", err)))


def test_forms(url):
    marker = b"probe=mitigation-check"
    boundary = "----PHP2ShellSafeCheck2026"
    multipart = (
        "--{b}\r\n"
        'Content-Disposition: form-data; name="probe"\r\n\r\n'
        "mitigation-check\r\n--{b}--\r\n"
    ).format(b=boundary).encode("ascii")

    return {
        "GET": request(url),
        "FORM": request(url, "POST", "application/x-www-form-urlencoded", marker),
        "MULTIPART": request(
            url, "POST", "multipart/form-data; boundary=" + boundary, multipart
        ),
    }


def php_versions(probes):
    versions = set()
    sources = []
    for path_name, rows in probes.items():
        for kind, probe in rows.items():
            if not probe.headers:
                continue
            power = probe.headers.get("X-Powered-By", "")
            for match in re.finditer(r"\bPHP/([0-9]+\.[0-9]+\.[0-9]+)\b", power, re.I):
                versions.add(match.group(1))
                sources.append("{} {}".format(path_name, kind))
    return sorted(versions), sources


def status_of(version):
    major, minor, patch = tuple(map(int, version.split(".")))
    branch = (major, minor)
    if branch in MIN_PATCHED:
        minimum = MIN_PATCHED[branch]
        if patch >= minimum:
            return ("PATCHED", "At/above the official fix ({major}.{minor}.{minimum})".format(
                major=major, minor=minor, minimum=minimum))
        return ("WARNING", "Below the official fix ({major}.{minor}.{minimum}); vendor backports may differ".format(
            major=major, minor=minor, minimum=minimum))
    if major < 8 or (major == 8 and minor <= 1):
        return ("WARNING", "No supported upstream patched release; vendor backports may exist")
    return ("INFO", "No authoritative version threshold recorded for this branch")


def response_label(probe):
    if probe.error:
        return paint("ERR", RED)
    if not probe.status:
        return "?"
    if 300 <= probe.status < 400:
        return paint(str(probe.status), YELLOW)
    if probe.status in (403, 406, 413, 415):
        return paint(str(probe.status), YELLOW)
    return str(probe.status)


def main(argv):
    if len(argv) != 2 or argv[1] in ("-h", "--help"):
        print("Usage: python3 php2shell_check.py https://example.com")
        return 2 if len(argv) != 2 else 0

    raw = argv[1].strip()
    if "://" not in raw:
        raw = "https://" + raw
    parsed = urllib.parse.urlsplit(raw)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        print("Provide a valid http(s) URL.", file=sys.stderr)
        return 2

    origin = urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, "/", "", ""))
    paths = [("/", origin)]
    if parsed.path not in ("", "/"):
        url = urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path, parsed.query, ""))
        paths = [(parsed.path, url)]
    else:
        paths.append(("/index.php", urllib.parse.urljoin(origin, "index.php")))

    print(paint("PHP2SHELL SAFE CHECK", BOLD), "·", parsed.netloc)
    print("Non-exploit test: version evidence + ordinary multipart rejection.\n")

    probes = {label: test_forms(url) for label, url in paths}
    for label, rows in probes.items():
        print("{:<16} GET {:<8} FORM {:<8} MULTIPART {}".format(
            label, response_label(rows["GET"]), response_label(rows["FORM"]), response_label(rows["MULTIPART"])
        ))
        for kind, response in rows.items():
            if response.error:
                report("ERROR", "{} {}: {}".format(label, kind, response.error[:130]))

    print()
    versions, _sources = php_versions(probes)
    if len(versions) > 1:
        report("WARNING", "Conflicting advertised PHP versions: {}. Cannot trust one version.".format(", ".join(versions)))
    elif versions:
        verdict, explanation = status_of(versions[0])
        report(verdict, "Advertised PHP {} — {}".format(versions[0], explanation))
    else:
        report("INFO", "PHP version not disclosed by response headers")

    blocked = []
    accepted = []
    ambiguous = []
    for label, rows in probes.items():
        regular, multipart = rows["FORM"], rows["MULTIPART"]
        if regular.error or multipart.error or not regular.status or not multipart.status:
            ambiguous.append(label)
        elif 200 <= regular.status < 400 and multipart.status in (403, 406, 413, 415):
            blocked.append(label)
        elif 200 <= multipart.status < 300:
            accepted.append(label)
        else:
            ambiguous.append(label)

    if blocked:
        report("INFO", "Multipart-specific rejection observed: {}".format(", ".join(blocked)))
        print("       It may be an app or frontend rule; the responsible layer is not proven.")
    if accepted:
        report("WARNING", "Multipart accepted (HTTP 2xx): {}".format(", ".join(accepted)))
        print("          No blanket multipart block observed. This does NOT prove PHP2Shell exposure.")
    if ambiguous and not (accepted or blocked):
        report("INFO", "Multipart enforcement cannot be determined externally")

    found_cache = set()
    for rows in probes.values():
        for entry in rows.values():
            if not entry.headers:
                continue
            server = entry.headers.get("Server", "")
            via = entry.headers.get("Via", "")
            if "cloudflare" in server.lower() or entry.headers.get("Cf-Ray", ""):
                found_cache.add("Cloudflare")
            if "varnish" in via.lower() or entry.headers.get("X-Varnish", ""):
                found_cache.add("Varnish")
    if found_cache:
        report("INFO", "Proxy/cache signals: {} (WAF protection unverified)".format(", ".join(sorted(found_cache))))

    if versions and len(versions) == 1 and status_of(versions[0])[0] == "PATCHED":
        report("INFO", "Published banner indicates fixed PHP; confirm actual runtime with hosting provider")
    else:
        report("INFO", "A remote HTTP test cannot prove either RCE flaw exploitable or absent")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))