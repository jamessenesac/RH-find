#!/usr/bin/env python3
"""rhfind: one search box over the Red Hat sites.

It searches them at the same time and shows the answers on one page:
knowledge articles and solutions, Red Hat's own suggestions, product documentation, errata, CVEs, Jira, Confluence, Bugzilla and the upstream
projects behind Satellite (Foreman, Katello, Pulp, Candlepin), and it gives you a link that runs the same search over
your cases in Lightning. Give it the release you work on (or paste text that names it) and each fix, erratum and guide
page says whether it is for that release.

  python3 rhfind.py            start it and open http://127.0.0.1:8765 in your browser
  python3 rhfind.py --no-open  start it without opening a browser
  python3 rhfind.py --port N   use another port
  python3 rhfind.py --install  add a rhfind command and (on Linux) an app-menu entry; Quit on the page stops it
  python3 rhfind.py --public   for a shared server: public results only, no Keys page, no keys file read

How it treats your access and your data:
- It runs on your own machine and listens on 127.0.0.1 only.
- Without keys every source gives its public results. With your own keys (the Keys page) a source gives what your
  account may see. Keys are kept in one file that only you can read (~/.config/rhfind/keys.json); each key is sent
  only to the system it belongs to, and the page never shows a saved key again.
- One search means one to four requests per source (a second try with other words when the first finds
  nothing; a long message is searched whole and by its last part). Nothing is downloaded in bulk, and no search text is written to disk.
- The star on a result saves it to your own list (the Saved page): the link, its title, and a note and tags if you
  add them. The list is one file next to your keys (~/.config/rhfind/saved.json), readable only by you. You can
  export it and import it on another machine.
- Pasted log lines are cleaned first: dates, host names in a syslog prefix, addresses, UUIDs and process numbers
  are taken out, so the search matches and details of the system stay out of it.

Python 3.8 or newer, standard library only.
"""
from itertools import zip_longest
import argparse, base64, colorsys, hmac, json, os, re, secrets, sys, threading, time, urllib.error, urllib.parse, urllib.request, webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VERSION = "1.12.2"
UA = "rhfind/%s (a personal search helper; a few requests per search and source)" % VERSION
CONF = os.environ.get("RHFIND_CONFIG") or os.path.join(os.path.expanduser("~"), ".config", "rhfind", "keys.json")
HYDRA = "https://access.redhat.com/hydra/rest/search/kcs"           # the Customer Portal's own search, public results
API = "https://api.access.redhat.com/support/search/kcs"            # the same search signed in (subscriber content)
SUGGEST = "https://access.redhat.com/hydra/rest/search/recommendations"   # the portal's matcher: text, product and version in, ranked documents out
SUGGEST_API = "https://api.access.redhat.com/support/search/recommendations"
SSO = "https://sso.redhat.com/auth/realms/redhat-external/protocol/openid-connect/token"
CVE = "https://access.redhat.com/hydra/rest/securitydata/cve/%s.json"
JIRA = "https://redhat.atlassian.net"
BZ = "https://bugzilla.redhat.com"
ROWS = 8
SAVED = os.path.join(os.path.dirname(CONF), "saved.json")           # the user's own list of results kept for later

# The portal search names products itself (the page offers them after a search). Jira and Bugzilla use other names:
# add a line here to make "narrow by product" reach them for another product.
PRODUCTS = {
    "Red Hat Satellite": {"jira": ["SAT"], "bugzilla": "Red Hat Satellite"},
    "Red Hat Enterprise Linux": {"jira": ["RHEL"], "bugzilla": ""},
    "Red Hat OpenShift Container Platform": {"jira": ["OCPBUGS"], "bugzilla": "OpenShift Container Platform"},
    "Red Hat OpenShift Data Foundation": {"jira": ["DFBUGS"], "bugzilla": ""},
    "Red Hat Ansible Automation Platform": {"jira": ["AAP"], "bugzilla": "Red Hat Ansible Automation Platform"},
}
# (name, label, help, secret). A secret is never shown again once saved; a setting that is not secret is.
KEYS = (("redhat_offline_token", "Red Hat offline token", "Knowledge, documentation, errata and CVE search signed in as you, including what only your account may see. Create one at https://access.redhat.com/management/api", True),
        ("search_api_key", "Red Hat search key", "Optional. Sent as X-API-Key with the public Customer Portal search (knowledge, documentation, errata, packages, Red Hat's suggestions), which Red Hat gives to registered applications. Not needed while your Red Hat offline token works: rhfind then searches signed in.", True),
        ("jira_email", "Atlassian e-mail address", "The address of your Jira and Confluence account (needed together with the API token).", False),
        ("jira_token", "Atlassian API token", "Jira and Confluence search signed in as you. Create one at https://id.atlassian.com/manage-profile/security/api-tokens", True),
        ("bugzilla_key", "Bugzilla API key", "Bugzilla search signed in as you. Create one at https://bugzilla.redhat.com under Preferences, API Keys.", True),
        ("github_token", "GitHub token", "Optional for Upstream, which searches GitHub for Pulp, Candlepin, Foreman and Katello: without a token GitHub allows 10 searches a minute (about 3 rhfind searches); with one, 30. Needed for the Source code card, since GitHub's code search takes no anonymous requests. A token with no scopes is enough: https://github.com/settings/tokens", True),
        ("lightning_url", "Lightning address", "Not a key. The address of Lightning as your browser shows it, for example https://yourcompany.lightning.force.com. rhfind then gives you a link that searches your cases there, with your own Lightning sign-in. rhfind itself never reads a case.", False))
LIGHTNING_SEARCH = "%s/_ui/search/ui/UnifiedSearchResults?searchType=2&str=%s"      # Salesforce's own search page; Lightning takes it over

ID_CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
ID_ERR = re.compile(r"\bRH[SBE]A-\d{4}:\d{4,6}\b", re.I)
ID_JIRA = re.compile(r"\b(?!CVE-|RHSA-|RHBA-|RHEA-|UTF-|ISO-|SHA-|TLS-|RFC-|X-)[A-Z][A-Z0-9]{1,11}-\d{1,7}\b")
ID_KCS = re.compile(r"access\.redhat\.com/(?:solutions|articles|kb)/(\d{4,9})")
ID_BZ = re.compile(r"(?:show_bug\.cgi\?id=|\bbz#?\s?|\bBZ#?\s?|bugzilla[^\d]{1,12})(\d{5,8})\b")
PUBLIC = False                                                      # --public: a shared server; no keys are read or kept
_tok = {"v": None, "exp": 0}
_lock = threading.Lock()


def keys():
    if PUBLIC:
        return {k[0]: "" for k in KEYS}
    try:
        d = json.load(open(CONF))
        return {k[0]: str(d.get(k[0]) or "").strip() for k in KEYS}
    except (OSError, ValueError):
        return {k[0]: "" for k in KEYS}


def save_keys(new):
    cur = keys()
    for k in (x[0] for x in KEYS):
        if k in new:                                    # an empty value removes the key; a missing one keeps it
            cur[k] = str(new[k]).strip()
    if cur["lightning_url"]:
        m = re.match(r"https://[A-Za-z0-9.-]+", cur["lightning_url"])
        if not m:
            raise ValueError("the Lightning address must start with https://")
        cur["lightning_url"] = m.group(0)
    os.makedirs(os.path.dirname(CONF), mode=0o700, exist_ok=True)
    fd = os.open(CONF + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(cur, f)
    os.replace(CONF + ".tmp", CONF)
    _tok.update(v=None, exp=0)
    _cache.clear()                                      # answers remembered under the old keys no longer hold


def saved():
    try:
        d = json.load(open(SAVED))
        return [x for x in d if isinstance(x, dict) and x.get("url")] if isinstance(d, list) else []
    except (OSError, ValueError):
        return []


def write_saved(items):
    os.makedirs(os.path.dirname(SAVED), mode=0o700, exist_ok=True)
    fd = os.open(SAVED + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(items, f, indent=1)
    os.replace(SAVED + ".tmp", SAVED)


def tidy_item(x):
    """One saved item, cut to size: a link with its title, where it came from, and the user's own note and tags."""
    url = str(x.get("url") or "").strip()
    if not re.match(r"https?://\S+$", url):
        raise ValueError("a saved item needs a link that starts with http:// or https://")
    tags = x.get("tags") or []
    tags = [t.strip() for t in (tags.split(",") if isinstance(tags, str) else tags) if str(t).strip()]
    return {"url": url[:600], "title": " ".join(str(x.get("title") or url).split())[:300], "source": str(x.get("source") or "link")[:60], "meta": str(x.get("meta") or "")[:200],
            "note": str(x.get("note") or "")[:2000], "tags": [str(t)[:40] for t in tags][:10], "saved": str(x.get("saved") or time.strftime("%Y-%m-%d"))[:10]}


def change_saved(d):
    with _lock:
        items, act = saved(), d.get("action")
        by = {x["url"]: x for x in items}
        if act == "add":
            n = tidy_item(d.get("item") or {})
            if n["url"] in by:
                by[n["url"]].update({k: n[k] for k in ("title", "source", "meta") if n[k]})
            else:
                items.insert(0, n)
        elif act == "remove":
            items = [x for x in items if x["url"] != d.get("url")]
        elif act == "update" and d.get("url") in by:
            cur = by[d["url"]]
            cur.update(tidy_item(dict(cur, note=d.get("note", cur.get("note", "")), tags=d.get("tags", cur.get("tags", [])))))
        elif act == "import":
            for x in d.get("items") or []:
                try:
                    n = tidy_item(x)
                except (ValueError, AttributeError):
                    continue
                if n["url"] not in by:
                    items.append(n)
                    by[n["url"]] = n
        else:
            raise ValueError("nothing to change")
        if len(items) > 5000:
            raise ValueError("the saved list is full (5,000 items)")
        write_saved(items)
        return len(items)


def search_saved(q):
    items = saved()
    words = [w for w in dict.fromkeys(q.lower().split()) if w not in STOP_WORDS and (len(w) > 2 or w.isdigit())] or q.lower().split()
    need = len(words) if len(words) <= 3 else -(-len(words) * 3 // 5)      # a long pasted line: most of its words, not all
    hay = lambda x: " ".join([x.get("title", ""), x.get("note", ""), " ".join(x.get("tags") or []), x.get("url", ""), x.get("meta", "")]).lower()
    hits = [x for x in items if sum(w in hay(x) for w in words) >= need]
    out = [{"title": x["title"], "url": x["url"], "snippet": x.get("note", ""), "ids": ids_in(x["title"] + " " + x.get("note", "")),
            "meta": " \u00b7 ".join(y for y in (x.get("source", ""), "saved " + x.get("saved", ""), ", ".join(x.get("tags") or [])) if y)} for x in hits[:ROWS]]
    return {"items": out, "total": len(hits), "auth": "on this machine",
            "note": "" if items else "Nothing saved yet. Press the star on a result to keep it here."}


def tilde(path):
    """A path as the page shows it: ~ for the home folder."""
    home = os.path.expanduser("~")
    return "~" + path[len(home):] if home not in ("", "/") and path.startswith(home + os.sep) else path


def install_self():
    """A rhfind command in ~/.local/bin and, on Linux, an entry in the app menu that starts it with no
    terminal (stop it with Quit on the page)."""
    import shutil
    dest_dir = os.path.expanduser("~/.local/bin")
    os.makedirs(dest_dir, exist_ok=True)
    dest = os.path.join(dest_dir, "rhfind")
    shutil.copyfile(os.path.abspath(__file__), dest)
    os.chmod(dest, 0o755)
    print("installed %s" % dest)
    if sys.platform.startswith("linux"):
        apps = os.path.expanduser("~/.local/share/applications")
        os.makedirs(apps, exist_ok=True)
        with open(os.path.join(apps, "rhfind.desktop"), "w") as f:
            f.write("[Desktop Entry]\nType=Application\nName=rhfind\nComment=One search over the Red Hat sites\nExec=%s %s\n"
                    "Terminal=false\nCategories=Development;Utility;\nIcon=system-search\n" % (sys.executable, dest))
        print("added rhfind to your app menu (%s/rhfind.desktop)" % apps)
    if dest_dir not in os.environ.get("PATH", "").split(os.pathsep):
        print('note: %s is not on your PATH; add  export PATH="$HOME/.local/bin:$PATH"  to ~/.bashrc' % dest_dir)
    return 0


_cool = {}                                               # host -> when it may be asked again (it said "slow down")
_seen = threading.local()                                # the headers of this thread's last answer, for the key check
COOL_MAX = 900


def wait_of(headers, now=None):
    """How long a site asked us to wait, in seconds, from its own answer: X-RateLimit-Delay (Red Hat), Retry-After
    (seconds or a date), or the time its window resets (GitHub's X-RateLimit-Reset). 30 when it does not say."""
    now = time.time() if now is None else now
    for name in ("X-RateLimit-Delay", "Retry-After"):
        v = (headers.get(name) or "").strip()
        if not v:
            continue
        try:
            return max(1, min(COOL_MAX, int(float(v))))
        except ValueError:
            try:
                import email.utils
                return max(1, min(COOL_MAX, int(email.utils.parsedate_to_datetime(v).timestamp() - now)))
            except Exception:
                pass
    v = (headers.get("X-RateLimit-Reset") or "").strip()
    if v.isdigit() and int(v) > now:
        return max(1, min(COOL_MAX, int(int(v) - now) + 1))
    return 30


def slowed(url):
    """Seconds until this address may be asked again, or 0."""
    left = _cool.get(urllib.parse.urlparse(url).netloc, 0) - time.time()
    return int(left) + 1 if left > 0 else 0


def slow_note():
    """One sentence naming the sites that asked rhfind to slow down, or ''."""
    now = time.time()
    left = sorted((h, int(t - now) + 1) for h, t in _cool.items() if t > now)
    return " ".join("%s asked rhfind to slow down; it is asked again in %d s." % (h, n) for h, n in left)


def http(url, headers=None, data=None, timeout=20):
    """One request. A site that answers "slow down" (429; GitHub's 403 with no requests left; 503 with a wait) is
    obeyed: a short wait is sat out and the request sent once more; a longer one is remembered, and until it has
    passed that site is not asked at all (the answer is 429 with the reason, without a request)."""
    host = urllib.parse.urlparse(url).netloc
    h = {"User-Agent": UA, "Accept": "application/json"}
    h.update(headers or {})
    for attempt in (0, 1):
        left = _cool.get(host, 0) - time.time()
        if left > 0:
            _seen.h = {}
            return 429, ("%s asked rhfind to slow down; it is asked again in %d s" % (host, int(left) + 1)).encode()
        try:
            with urllib.request.urlopen(urllib.request.Request(url, data=data, headers=h), timeout=timeout) as r:
                _seen.h = dict(r.headers.items())
                return r.status, r.read(4_000_000)
        except urllib.error.HTTPError as e:
            eh = e.headers or {}
            _seen.h = dict(eh.items()) if hasattr(eh, "items") else {}
            limited = e.code == 429 or (e.code == 403 and (eh.get("X-RateLimit-Remaining") or "") == "0") or (e.code == 503 and eh.get("Retry-After"))
            if limited:
                wait = wait_of(eh)
                if wait <= 5 and attempt == 0:
                    time.sleep(wait)
                    continue
                _cool[host] = time.time() + wait
                return 429, ("%s asked rhfind to slow down; it is asked again in %d s" % (host, wait)).encode()
            return e.code, e.read(400)
        except Exception as e:                              # no network, a timeout, a name that does not resolve
            _seen.h = {}
            return 0, str(e)[:160].encode()
    return 429, b"asked to slow down"


def key_health():
    """Try each saved key once against its own site and say whether it works and what is known about when it runs out.
    Four small requests at most; nothing is changed anywhere and no key is shown."""
    k = keys()
    out = {}
    off = k.get("redhat_offline_token")
    if off:
        issued = ""
        try:                                              # the token's own issue date (read here, not sent anywhere)
            part = off.split(".")[1]
            iat = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))).get("iat")
            issued = time.strftime("%Y-%m-%d", time.gmtime(int(iat))) if iat else ""
        except Exception:
            pass
        code, raw = http(SSO, data=urllib.parse.urlencode({"grant_type": "refresh_token", "client_id": "rhsm-api", "refresh_token": off}).encode())
        if code == 200:
            out["redhat_offline_token"] = {"ok": True, "text": "works%s. It lapses after 30 days without use; searching signed in counts as use." % ((", created " + issued) if issued else "")}
        else:
            out["redhat_offline_token"] = {"ok": False, "text": ("Red Hat's sign-in is asking rhfind to slow down; check again later." if code == 429 else
                                                                 "refused by Red Hat's sign-in (answer %s). It may have lapsed or been revoked: create a new one." % (code or "none"))}
    if k.get("search_api_key"):
        code, raw = http(HYDRA + "?" + urllib.parse.urlencode([("q", "rhfind"), ("rows", 1), ("fq", "documentKind:(Solution)")]), search_key())
        out["search_api_key"] = {"ok": code == 200, "text": "the public search answers with it." if code == 200 else
                                 "Red Hat's search is asking rhfind to slow down; check again later." if code == 429 else "the public search refused it (answer %s)." % (code or "none")}
    auth = atlassian_auth()
    if auth:
        code, raw = http(JIRA + "/rest/api/3/myself", auth)
        out["jira_token"] = {"ok": code == 200, "text": "works. Atlassian tokens run out on the date chosen when they were created (a year at most); that date is not readable from here." if code == 200 else
                             "Atlassian is asking rhfind to slow down; check again later." if code == 429 else "refused by Atlassian (answer %s): check the e-mail address and the token." % (code or "none")}
        out["jira_email"] = {"ok": code == 200, "text": "used together with the API token."}
    elif k.get("jira_email") or k.get("jira_token"):
        out["jira_token" if k.get("jira_token") else "jira_email"] = {"ok": False, "text": "not used: Jira and Confluence need both the e-mail address and the API token."}
    if k.get("bugzilla_key"):
        code, raw = http(BZ + "/rest/bug?limit=1&include_fields=id", {"Authorization": "Bearer " + k["bugzilla_key"]}, timeout=60)
        out["bugzilla_key"] = {"ok": code == 200, "text": "works. Bugzilla keys last 12 months, and one not used for 30 days is switched off (you can switch it on again in Bugzilla's preferences)." if code == 200 else
                               "Bugzilla is asking rhfind to slow down; check again later." if code == 429 else "refused by Bugzilla (answer %s): it may have run out or been switched off." % (code or "none")}
    if k.get("github_token"):
        code, raw = http(GITHUB + "/rate_limit", {"Accept": "application/vnd.github+json", "Authorization": "Bearer " + k["github_token"]})
        hd = {a.lower(): b for a, b in (getattr(_seen, "h", {}) or {}).items()}
        exp = (hd.get("github-authentication-token-expiration") or "")[:10]
        lim = ""
        try:
            lim = str(((json.loads(raw).get("resources") or {}).get("search") or {}).get("limit") or "")
        except Exception:
            pass
        out["github_token"] = {"ok": code == 200, "text": ("works%s%s." % ((", %s searches a minute" % lim) if lim else "", (", runs out on " + exp) if exp else ", with no end date set")) if code == 200 else
                               "GitHub is asking rhfind to slow down; check again later." if code == 429 else "refused by GitHub (answer %s): it may have run out." % (code or "none")}
    return out


STOP_WORDS = set("the a an and or of to in on for with from by at is are was were be been not no this that it its as error errors failed failure fail warning info debug "
                 "unable could cannot can t while when after before into request response evaluate making requested resource file install package running check returned "
                 "executing errno state".split())
ERRORISH = re.compile(r"Error|Exception|Failure|Fault|FATAL|CRITICAL|fail|refused|denied|timed out|timeout|cannot|can't|could not|couldn't|unable|not found|no such|missing|invalid|unreachable|rejected|mismatch|expired", re.I)


OOPS = re.compile(r"\bBUG: |kernel BUG at|general protection fault|\bOops: |Kernel panic|WARNING: CPU: |blocked for more than \d+ seconds|soft lockup|hard LOCKUP|NMI watchdog")


def structured(l):
    """A JSON log line ({"level":"error","msg":...,"error":...}) or a key=value one (level=error msg="..." err="...")
    -> its message and error as plain text; other lines as they are."""
    if l.startswith("{"):
        try:
            d = json.loads(l)
        except ValueError:
            d = None
        if isinstance(d, dict):
            got = [str(d[k]) for k in ("msg", "message", "MESSAGE", "error", "err", "reason", "exception") if isinstance(d.get(k), (str, int)) and str(d[k]).strip()]
            if got:
                return ": ".join(dict.fromkeys(got))
    if re.search(r'\b(?:msg|message)="', l):
        got = [m.group(2) for m in re.finditer(r'\b(msg|message|error|err|reason)="((?:[^"\\]|\\.)*)"', l)]
        if got:
            return ": ".join(dict.fromkeys(g.replace('\\"', '"') for g in got))
    return l


def key_line(raw):
    """From a paste of several lines, the one line that carries the error: the last "Caused by:" of a Java trace (the
    root cause), the first line of a kernel oops (with the function it stopped in), the last error line of a
    traceback, else the first line that reads like an error, else the first line."""
    lines = [structured(l.strip()) for l in raw.replace("\r", "").split("\n") if l.strip()]
    if len(lines) <= 1:
        return " ".join(lines), lines != [raw.strip()] if lines else False
    cause = [l for l in lines if re.match(r"(?:\[[^\]]*\]\s*)?Caused by:\s*\S", l)]
    if cause:
        return re.sub(r"^(?:\[[^\]]*\]\s*)?Caused by:\s*", "", cause[-1]), True
    oops = [l for l in lines if OOPS.search(l)]
    if oops:
        rip = next((m.group(1) for l in lines for m in [re.search(r"\bRIP: [0-9a-f]{4}:([A-Za-z_][\w.]*)\+0x", l)] if m), "")
        return re.sub(r"^\[\s*\d+\.\d+\]\s*", "", oops[0]) + (" " + rip if rip and rip not in oops[0] else ""), True
    hits = [l for l in lines if ERRORISH.search(l)]
    if not hits:
        return lines[0], True
    tb = max((i for i, l in enumerate(lines) if "Traceback" in l), default=-1)
    if tb >= 0:                                          # a traceback: the exception it ends with
        exc = [l for l in lines[tb + 1:] if re.search(r"\b[A-Za-z_][\w.:]*[a-z](?:Error|Exception|Failure|Fault)\b", l) and not l.lstrip().startswith(("File \"", "at ", "raise "))]
        if exc:
            return exc[-1], True
    return hits[0], True


def parts_of(line):
    """The clauses of a cleaned line, each worth searching alone: split at ': ', ' - ', brackets and an opening ' ('."""
    out = []
    for p in re.split(r":\s+|\s-\s|\s\(|\)\s*$|\[|\]|;\s", line):
        p = " ".join(p.split()).strip(" .,:;'\"")
        if len(p.split()) >= 2 and len(p) >= 8 and p.lower() != line.lower() and p.lower() not in [x.lower() for x in out]:
            out.append(p)
    return out[:6] if len(out) >= 2 else []


def error_lines(raw, picked):
    """The other lines of a paste that read like errors, each once, for the page to offer as searches of their own."""
    out, seen = [], {plain(clean(picked)).lower()}
    for l in raw.replace("\r", "").split("\n"):
        l = structured(l.strip())
        if not l or not (ERRORISH.search(l) or OOPS.search(l)) or l.startswith(("File \"", "at ", "Traceback")):
            continue
        k = plain(clean(l)).lower()
        if len(k) < 8 or k in seen:
            continue
        seen.add(k)
        out.append(clean(l)[:300])
        if len(out) == 5:
            break
    return out


OURS = re.compile(r"(?:^|\.)(?:redhat\.com|redhat\.io|fedoraproject\.org|centos\.org|theforeman\.org|pulpproject\.org)(?::\d+)?$", re.I)


def clean(q):
    """A pasted log line -> the words worth searching, with what identifies a system taken out: dates, the host
    name of a syslog prefix, host names, web and e-mail addresses, IP addresses, UUIDs, process numbers. A package
    name-version-release is cut to its name. IDs (a CVE, an erratum, a bug key, an article number) are left alone."""
    q = " ".join(q.split())
    if ID_CVE.fullmatch(q) or ID_ERR.fullmatch(q) or ID_JIRA.fullmatch(q) or re.fullmatch(r"\d{5,9}", q):
        return q
    q = re.sub(r"^\d*:?\s*[A-Z][a-z]{2}\s+\d{1,2} \d\d:\d\d:\d\d(?:[.,]\d+)? \S+ ", "", q)           # "Dec  1 02:00:09 host ", "Apr 06 08:57:19.284443 host "
    q = re.sub(r"^\d{1,6}:(?=\d{4}-)", "", q)                                                           # "937:" a grep line number
    q = re.sub(r"^[IWEF]\d{4}\s+\d\d:\d\d:\d\d\.\d+\s+\d+\s+[\w./-]+:\d+\]\s*", "", q)                       # klog "E1212 10:00:00.123456 1 file.go:12]"
    q = re.sub(r"^[DIWEF], \[[^\]]{6,60}\]\s+[A-Z]+\s+--\s*:?", " ", q)                                  # Ruby logger "E, [date #pid] ERROR -- :"
    q = re.sub(r"\b\d{4}-\d\d-\d\d(?:[T ]\d\d:\d\d(?::\d\d(?:[.,]\d+)?)?(?:Z|\s?[+-]\d\d(?::?\d\d)?(?!\d))?(?:\s+(?:UTC|GMT|[A-Z][SD]T|CES?T|IST|JST|AES?T))?)?(?![\w])", " ", q)  # dates, times, zones
    q = re.sub(r"(?:\b(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+)?\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d\d:\d\d:\d\d(?:[.,]\d+)?(?:\s+(?:19|20)\d\d\b)?", " ", q)   # "Fri May 22 07:50:42 2020"
    q = re.sub(r"(?<![\w:.])\d{1,2}:\d\d:\d\d(?:[.,]\d{1,9})?(?!\w|:\d)\s*:?", " ", q)             # a time of day alone: "17:09:11,677", "16:28:01.541:"
    q = re.sub(r"^\s*[+-]\d\d(?::?\d\d)?\s+(?=[A-Z\[(])", "", q)                                    # a time zone left at the start: "+02 ERROR"
    q = re.sub(r"^\s*\d{1,7}\s+(?=(?:ERROR|ERR|WARN|WARNING|INFO|DEBUG|NOTICE|CRITICAL|FATAL|TRACE)\b|\[|\()", "", q)   # a process number left at the start: "7 ERROR nova..."
    q = re.sub(r"\[\s*(?:ERROR|ERR|WARN|WARNING|INFO|DEBUG|NOTICE|CRITICAL|FATAL)\s*\]|\[\s*(?:root|configure|main|pre|post|pre_migrations|post_migrations)\s*\]", " ", q)  # installer log tags
    q = re.sub(r"https?://\S+", " ", q)                                                                 # web addresses
    q = re.sub(r"[\w.+-]+@[\w-]+\.[\w.-]+", " ", q)                                                     # e-mail addresses
    q = re.sub(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", " ", q, flags=re.I)  # UUIDs
    q = re.sub(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b", " ", q)                                         # IPv4
    q = re.sub(r"\b([A-Za-z][\w+]*(?:-[A-Za-z][\w+]*)*)-\d[\w.]*-\d[\w.]*\b", r"\1", q)                 # name-ver-rel.arch -> name
    q = re.sub(r"\b[\w-]+(?:\.[\w-]+)+:\d{2,5}\b", lambda m: m.group(0) if OURS.search(m.group(0)) else " ", q)      # host:port
    q = re.sub(r"\b[\w-]+(?:\.[\w-]+)*\.(?:com|net|org|local|localdomain|lan|internal|intra|intranet|corp|mil|gov|edu|io|lab|home|ad|cloud|priv|private|int|test|example|[a-z]{2}\.[a-z]{2})\b(?![\w.(])",
               lambda m: m.group(0) if OURS.search(m.group(0)) else " ", q)                                    # host names
    q = re.sub(r"\[[A-Z]\|[a-z]{2,5}\|[0-9a-f]*\]", " ", q)                                             # Foreman's [W|app|request id]
    q = re.sub(r"(?<=[\w.-])\[\d+\]", "", q)                                                         # sshd[2345]: the process number only
    q = re.sub(r"\b[0-9a-f]{16,}\b", " ", q, flags=re.I)                                                # long hex ids
    q = re.sub(r"\[[0-9a-f-]{8,}\]", " ", q)
    q = re.sub(r"\\[nrt]['\"]*", " ", q)                                                               # literal \n left in a pasted string
    q = re.sub(r"\[\s*\]:?", " ", q)                                                                    # brackets left empty by the above
    q = re.sub(r"\b\w+=(['\"])\s*(?:\1)?(?=[\s,;)]|$)", " ", q)                                         # key=' left empty by the above
    q = re.sub(r"\(\s*\)|'\s*'|\"\s*\"", " ", q)
    return " ".join(q.split())[:300]


def plain(q):
    """The words only: the sites' searches read brackets, colons and quotes as their own syntax and refuse them."""
    return " ".join(re.sub(r"[^\w .'/-]", " ", q).split())


def distinctive(q, n=6):
    """The words of a long line that are worth searching, in their order: names with a dot, dash, underscore or capital
    inside, long words and HTTP-style codes first; common words and long numbers dropped; at most n."""
    q = re.sub(r"(?:/[\w.+-]+)+/([\w.+-]+)", r"\1", q)                                                  # /usr/bin/x -> x
    words = re.findall(r"[A-Za-z][\w.:-]*[A-Za-z0-9]|\b\d+\b", re.sub(r"[\"'`\[\](){}<>|=,;/]", " ", q))
    seen, cand = set(), []
    for w in words:
        w = w.strip(".:-")
        lw = w.lower()
        if lw in STOP_WORDS or lw in seen or (len(lw) < 3 and not lw.isdigit()) or (re.fullmatch(r"[0-9a-f]{6,}", lw) and re.search(r"\d", lw)):
            continue
        seen.add(lw)
        score = 3 if ("_" in w or "-" in w or any(ch.isupper() for ch in w[1:]) or lw.isdigit()) else (2 if len(w) >= 7 else 1)
        cand.append((score, len(cand), w))
    best = sorted(cand, key=lambda x: (-x[0], x[1]))[:n]
    return " ".join(w for _, _, w in sorted(best, key=lambda x: x[1]))


def exc_message(q):
    """The message of an exception ("ValueError: x" -> "x"), cut where a bracket closes that opened before it; or ''."""
    m = re.search(r"\b[A-Za-z_.:]*(?:Error|Exception|Failure|Fault)\b\]?[:,]?\s+(.{8,})", q)
    if not m:
        return ""
    depth, out = 0, ""
    for ch in m.group(1):                             # stop where a bracket closes that was opened before this part began
        depth += ch in "([{"
        if ch in ")]}":
            depth -= 1
            if depth < 0:
                break
        out += ch
    return out


def core(q):
    """The stable heart of an error line: the message of an exception when there is one, else its distinctive words."""
    m = exc_message(q)
    return " ".join(plain(m).split()[:12]) if m else distinctive(q)


# Short names people type, and the words the articles and guides use. Only whole words are changed, never inside a
# "phrase"; when the long form finds nothing the short one is tried as typed.
ABBR = {"cv": "content view", "ccv": "composite content view", "cvv": "content view version", "lce": "lifecycle environment",
        "ak": "activation key", "rex": "remote execution", "sca": "simple content access", "hg": "host group",
        "sat": "Satellite", "cap": "Capsule", "rhsm": "subscription-manager", "rhel": "Red Hat Enterprise Linux",
        "ocp": "OpenShift Container Platform", "aap": "Ansible Automation Platform", "acm": "Advanced Cluster Management",
        "odf": "OpenShift Data Foundation", "rhv": "Red Hat Virtualization", "osp": "OpenStack Platform", "idm": "Identity Management",
        "rhui": "Red Hat Update Infrastructure", "cdn": "Content Delivery Network", "rhc": "remote host configuration",
        "fdi": "Foreman Discovery Image", "ldap": "LDAP", "pxe": "PXE"}
ABBR_ON = {k for k, v in ABBR.items() if v.lower() != k}


def expand(words):
    """Typed short names -> the words the sites use. Returns the new word list and what was read how."""
    out, said = [], []
    for w in words:
        lw = w.lower()
        if lw in ABBR_ON and (w.isupper() or w.islower()):
            out += ABBR[lw].split()
            said.append("%s as %s" % (w, ABBR[lw]))
        else:
            out.append(w)
    return out, said


def message(q, cut=True):
    """The error message as written: the message of an exception when there is one, without the exception class put
    after it in brackets, an ERF code or a [Class]: prefix."""
    m = re.match(r"\s*raise\s+[\w.:]+(?:\.new)?\((.*)\)\s*$", q)              # a line of code: the message it raises
    if m:
        q = re.sub(r"['\"]\s*\+\s*[\w.\[\]()]+\s*\+\s*['\"]", " ", m.group(1)).strip("'\" ")
        q = re.sub(r"#\{[^}]*\}", " ", q)
    tail = r"\s*\((?:(?:\w+::)+\w+|\w*(?:Error|Exception|Failure))\)\s*\.?$"
    t = q if re.search(tail, q) else (exc_message(q) or q)
    t = re.sub(tail, "", t)
    if cut and not exc_message(q):                       # "...: error: the message" -> the message
        m = list(re.finditer(r"\b(?:error|ERROR|Error|failed|FAILED)\s*:\s+", t))
        if m and len(t[m[-1].end():].split()) >= 3:
            t = t[m[-1].end():]
    for _ in range(4):                                   # leading labels: "pcs_snmp_agent:", "Manager(UnknownDevice):", "psql:/path:58:"
        n = re.sub(r"^\s*(?![A-Z][A-Z0-9]{1,7}-\d+\b)\[?[\w./-]+(?:\([\w.-]*\))?(?:\[\d+\])?\]?(?::\d+)*:\s+(?=\S+(?:\s+\S+){2})", "", t)   # labels, not error codes such as ORA-01555
        if n == t:
            break
        t = n
    t = re.sub(r"^\s*(?:(?:ERROR|ERR|INFO|WARN|WARNING|DEBUG|CRITICAL|FATAL|NOTICE)\b:?\s*)+", "", t)
    t = re.sub(r"^\s*\[\s*[\w:.]+\]:?\s*", "", t)
    t = re.sub(r"^(.{6,}?)\s*\(\1\)\s*$", r"\1", " ".join(t.split()))       # "Connection refused (Connection refused)"
    cls = re.search(r"\b(?:[\w]+[.:]+)*([A-Z]\w*(?:Error|Exception|Failure|Fault))\b\]?[:,]?\s", q)
    if cls and len(t.split()) < 4 and cls.group(1) not in t:   # a short message says little alone: keep its exception
        t = cls.group(1) + " " + t
    return " ".join(t.split())


def generic(t):
    """The same message without what belongs to one system: quoted names and paths. Numbers stay: an error number
    or a status code is often what finds the answer."""
    t = re.sub(r"(?<![\w`])(['\"\u2018\u201c`])[^'\"\u2019\u201d`]{1,100}['\"\u2019\u201d`](?!\w)", " ", t)
    t = re.sub(r"(?:/[\w.+*-]+){2,}/?", " ", t)
    return " ".join(plain(t).split())


def spec_of(text, exact=False):
    """What goes to a site: "quoted phrases", plain words and -excluded words, as the user typed them."""
    if exact:
        return {"text": text, "phrases": [plain(text)], "words": [], "minus": [], "id": False}
    phrases = [plain(p) for p in re.findall(r'"([^"]{2,80})"', text)]
    rest = re.sub(r'"[^"]*"', " ", text)
    minus = re.findall(r"(?:^|\s)-([\w.]{2,40})", rest)
    rest = re.sub(r"(?:^|\s)-[\w.]{2,40}", " ", rest)
    words, said = expand(plain(rest).split())
    return {"text": text, "phrases": [p for p in phrases if p], "words": words, "minus": minus, "id": False, "said": said, "typed": plain(rest).split()}


FEW = 3                                                      # words in the last, shortest try
FILLER = set("what why how when where which who does doesn't doesnt did isn't isnt aren't arent can could would should will shall may might must "
             "there here they them their we us our you your i me my he she his her its it's thats that's this these those then than so just also "
             "very really quite seems seem seemed looks look like think thought know wonder wondering weird strange odd interesting new old named "
             "called mention mentions mentioned say says said anyone someone something anything thing things way ways idea ideas intention behind "
             "about into onto over under again still even only some any all each every other another same such much many more most "
             "true false yes ok okay please thanks hi hello get gets got getting use used using want need needs make makes "
             "satellite rhel red hat linux enterprise server servers system systems customer customers issue issues problem problems "
             "upgrade upgraded upgrading update updated updating take takes taking took hour hours minute minutes day days time times "
             "long slow slowly fast help working works work worked run runs ran after before since now today yesterday "
             "suitable possible able unable show shows shown showing even though".split())   # product names and words every case has


COMPONENTS = set("capsule capsules postgresql postgres pulp pulpcore candlepin dynflow sidekiq puppet puppetserver foreman foreman-proxy "
                 "smart-proxy katello hammer errata erratum repository repositories repo repos sync publish promote manifest subscription "
                 "subscriptions registration ansible rex remote-execution provisioning kickstart pxe dhcp dns tftp certificate certificates "
                 "ssl tls httpd apache redis valkey qpid qpidd goferd rhsm subscription-manager insights leapp tomcat ldap kerberos sssd idm "
                 "openscap virt-who libvirt vmware ovirt bootdisk discovery iop advisor inventory webhook webhooks cdn proxy foremanctl "
                 "satellite-maintain foreman-maintain satellite-installer foreman-installer selinux firewalld podman container containers "
                 "dnf yum module modulestream modulestreams kernel memory oom disk inode".split())   # names of parts, not adjectives
ERR_OBJECT = re.compile(r"(?i)(?:provider for|could not find|couldn'?t find|unable to find|not find|no such|cannot find|can'?t find|failed to (?:start|load|connect to)|unknown)\s+(?:a |an |the )?['\"`]?([A-Za-z][\w.-]{2,})")


def few_words(q, n=FEW):
    """The n words that most likely name the topic of a long text, in their order: names with an underscore or a
    capital inside and file names first, then words the text repeats, then long words. Filler, common words and
    bare numbers are left out."""
    low = q.lower()
    objects = {m.lower().strip(".-'\"") for m in ERR_OBJECT.findall(q)}   # what an error says is missing or failing
    toks = re.findall(r"[A-Za-z][\w.-]*[A-Za-z0-9]", re.sub(r"(?:/[\w.+-]+)+/([\w.+-]+)", r"\1", q))
    seen, cand = set(), []
    for w in toks:
        w = w.strip(".-")
        lw = w.lower()
        if lw in seen or lw in STOP_WORDS or lw in FILLER or len(lw) < 3 or re.sub(r"\.[a-z0-9]{1,5}$", "", lw) in seen:
            continue                                         # a file name whose name part is already a word adds nothing
        seen.add(lw)
        if "_" in w or any(ch.isupper() for ch in w[1:]) or re.search(r"\.[a-z0-9]{1,5}$", lw):
            score = 5                                        # an exception, option or file name names the problem best
        else:
            score = 3 if len(w) >= 8 else (2 if len(w) >= 5 else 1)
        score += 2 * (len(re.findall(r"(?<![\w])%s(?![\w])" % re.escape(lw), low)) - 1)
        if lw in COMPONENTS:
            score += 3
        if lw in objects:
            score += 3
        cand.append((score, len(cand), w))
    best = sorted(cand, key=lambda x: (-x[0], x[1]))[:n]
    return " ".join(w for _, _, w in sorted(best, key=lambda x: x[1]))


def forms(q, exact, cut=True):
    """The searches to try, in order. An ID or a short text is searched as it is. A long pasted line is too specific to
    match anything whole, so its core goes first and its distinctive words are the next try. Short names that were
    read as their long form are tried as typed when the long form finds nothing."""
    if ID_CVE.fullmatch(q) or ID_ERR.fullmatch(q) or ID_JIRA.fullmatch(q.upper()) or re.fullmatch(r"\d{5,9}", q):
        return [{"text": q, "phrases": [q], "words": [], "minus": [], "id": True, "why": "id"}]   # an ID is searched as one piece
    pasted = bool(re.search(r"\w[:\[\]=]\s|[\w)]:\s|/\w+/|\w+\(\w*\)", q))   # a log line, not typed words
    if exact or (not pasted and (len(plain(q).split()) <= 8 or ('"' in q and len(plain(q).split()) <= 12))):
        base = [dict(spec_of(q, exact), why="typed")]
    else:
        raw, d = message(q, cut), distinctive(q, 8)
        m = " ".join(plain(raw).split())
        if len(m.split()) > 14:                              # too long to match whole: its core
            raw = m = core(q)
        g = generic(raw)
        base = [dict(spec_of(m), why="message")] if len(m.split()) >= 2 else []
        if g and g.lower() != m.lower() and len(re.findall(r"[A-Za-z]{3,}", g)) >= 3:
            base.append(dict(spec_of(g), why="generic"))
        if d and d.lower() not in (m.lower(), g.lower()) and len(d.split()) >= 2:
            base.append(dict(spec_of(d), why="distinctive"))
        base = base or [dict(spec_of(plain(q)), why="typed")]
    out = []
    for s in base:
        out.append(s)
        if s.get("said"):
            out.append(dict(s, words=s["typed"], said=[], asis=True))
    few = few_words(q)                                       # the last try: a site that needs every word finds nothing for a long text
    if len(few.split()) >= 2 and len(plain(q).split()) > FEW + 1 and not any(sorted(few.lower().split()) == sorted(w.lower() for w in x["phrases"] + x["words"]) for x in out):
        out.append(dict(spec_of(few), why="few"))
    return out


def q_portal(s):
    return " ".join(['"%s"' % p for p in s["phrases"]] + s["words"] + ["-" + m for m in s["minus"]])


def q_text(s, field="text"):
    """Jira and Confluence: field ~ "words \"a phrase\"", and NOT for each excluded word."""
    inner = " ".join(s["words"] + ['\\"%s\\"' % p for p in s["phrases"]])
    return " AND ".join(['%s ~ "%s"' % (field, inner)] + ['NOT %s ~ "%s"' % (field, m) for m in s["minus"]])


def shown(s):
    return q_portal(s) if not s["id"] else s["text"]


_cache = {}


def together(*calls):
    """Run a few requests at the same time; their answers in the same order."""
    out = [None] * len(calls)

    def one(i):
        try:
            out[i] = calls[i]()
        except Exception as e:
            out[i] = {"error": str(e)[:120]}
    ts = [threading.Thread(target=one, args=(i,)) for i in range(len(calls))]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    return out


def topic_words(fewf):
    return [w.lower().strip('"') for w in fewf["words"] + fewf["phrases"]]


def has_word(w, text):
    return w in text or (UP_NAMES.get(w) or "\0") in text


def title_hits(x, fewf):
    """How many topic words an answer's title holds."""
    t = str(x.get("title") or "").lower()
    return sum(1 for w in topic_words(fewf) if has_word(w, t))


def weak(items, fewf):
    """True when none of the first three answers mentions every topic word in its title or the lines shown under it
    (the full text is not counted: a long article mentions almost anything); Red Hat's command names also count in
    their upstream form."""
    ws = topic_words(fewf)
    need = len(ws)
    for x in items[:3]:
        text = " ".join(str(x.get(k) or "") for k in ("title", "snippet")).lower()
        if sum(1 for w in ws if has_word(w, text)) >= need:
            return False
    return True


NAME_COMMON = set("error errors failed failure exception warning fatal info debug traceback http https status code true false none null".split())


def line_names(line):
    """The words of a line that name something: with _ . :: or - inside, an inner capital, or ending in Error or
    Exception; a dotted name also counts by its last part. Lower case."""
    out = []
    for w in re.findall(r"[A-Za-z_][\w.:/-]*\w", re.sub(r"https?://\S+", " ", line)):
        w = w.strip(".:/-")
        parts = [w] + [p for p in re.split(r"[.:/]+", w) if p != w]
        for p in parts:
            lp = p.lower()
            if len(lp) < 4 or lp in NAME_COMMON or lp in out:
                continue
            if ("_" in p or re.search(r"[a-z][A-Z]", p) or (re.search(r"(?:Error|Exception|Failure|Fault)$", p) and len(p) > 9) or (re.search(r"[a-z]-[a-z]", p) and len(p) >= 6)
                    or (p is not w and "." in w and re.search(r"[a-z]{3}", p) and p == parts[-1] and len(p) >= 6)):
                out.append(lp)
    return out


_inflight, _flight_lock = {}, threading.Lock()
FUSE_K = 60                                                  # reciprocal rank fusion's usual constant
FUSE_MAX = 6                                                 # searches merged at most, per card


def laddered(name, fn, uses_product=True, whole=False, fuse=False, names=False):
    """Run one source: the first form of the text; if that finds nothing, the second; if a product filter leaves
    nothing, once more without it. Answers are remembered for ten minutes, so going back does not ask the site again,
    and a question already being asked is waited for, not asked twice. With whole, a message that the "error: ..." rule
    would cut to its last part is searched both ways, whole and cut, and the two answers are merged."""
    def run(q, product, exact, opts):
        key = (name, q, product, exact, opts["sort"], opts["page"], (opts.get("ver") or {}).get("text"), opts.get("days"), opts.get("status"))
        hit = _cache.get(key)
        if hit and time.time() - hit[0] < 600:
            return dict(hit[1])
        with _flight_lock:
            ev, first = _inflight.get(key), False
            if ev is None:
                ev, first = threading.Event(), True
                _inflight[key] = ev
        if not first:
            ev.wait(130)
            hit = _cache.get(key)
            if hit:
                return dict(hit[1])
        try:
            return ask(q, product, exact, opts, key)
        finally:
            if first:
                with _flight_lock:
                    _inflight.pop(key, None)
                ev.set()

    def ask(q, product, exact, opts, key):
        if fuse and not exact and opts["sort"] != "new":
            r = fused(q, product, opts, key)
            if r is not None:
                return r
        a, w = forms(q, exact), forms(q, exact, False)
        if not whole or exact or a[0]["why"] != "message" or shown(a[0]) == shown(w[0]):
            return ladder(q, product, exact, opts, key, True)
        rw, rc = together(lambda: ladder(q, product, exact, opts, key + ("whole",), False), lambda: ladder(q, product, exact, opts, key + ("cut",), True))
        if "error" in rw or not rw.get("items"):
            r = rc
        elif "error" in rc or not rc.get("items"):
            r = rw
        else:                                                # the whole message first, then its last part, turn by turn
            before = set()
            for p in range(opts["page"]):
                prev = _cache.get(key[:5] + (p,) + key[6:])
                before |= {x.get("url") for x in (prev[1].get("items") or [])} if prev else set()
            mine, seen = [], set(before)
            for pair in zip_longest(rw["items"], rc["items"]):
                for x in pair:
                    if x and x.get("url") not in seen:
                        seen.add(x.get("url")); mine.append(x)
            r = dict(rw, items=mine[:max(len(rw["items"]), len(rc["items"]))], has_more=rw.get("has_more") or rc.get("has_more"), total=max(rw.get("total") or 0, rc.get("total") or 0),
                     words=rw.get("words", []) + [x for x in rc.get("words", []) if x not in rw.get("words", [])], products=rw.get("products") or rc.get("products") or [],
                     note=" ".join(x for i, x in enumerate([rw.get("note", ""), rc.get("note", "")]) if x and x not in [rw.get("note", ""), rc.get("note", "")][:i]),
                     how="%s  (the whole message, and its last part: %s)" % (shown(w[0]), shown(a[0])))
        _cache[key] = (time.time(), dict(r))
        return r

    def fused(q, product, opts, key, noted=""):
        """Every form of the text is searched at once (the message, the same without names, its distinctive words, the
        few topic words) and the answers are merged by rank: what several searches agree on, or one search puts
        first, leads. None when there is only one form: the ladder handles that."""
        fs, seen = [], set()
        for f in forms(q, False, True) + forms(q, False, False):
            if f.get("id"):
                return None
            if shown(f) and shown(f).lower() not in seen:
                seen.add(shown(f).lower()); fs.append(f)
        fs = fs[:FUSE_MAX]
        if len(fs) < 2:
            return None
        rs = together(*[(lambda f=f: fn(f, product, opts)) for f in fs])
        good = [(f, r) for f, r in zip(fs, rs) if "error" not in r]
        if not good:
            return rs[0]
        before = set()
        for p in range(opts["page"]):
            prev = _cache.get(key[:5] + (p,) + key[6:])
            before |= {x.get("url") for x in (prev[1].get("items") or [])} if prev else set()
        score, first, item = {}, {}, {}
        for n, (f, r) in enumerate(good):
            for i, x in enumerate(r.get("items") or [], 1):
                u = x.get("url")
                if u in before:
                    continue
                score[u] = score.get(u, 0.0) + 1.0 / (FUSE_K + i)
                if u not in item:
                    item[u], first[u] = x, (i, n)
                elif i < first[u][0]:
                    first[u] = (i, first[u][1])
        order = sorted(score, key=lambda u: (-score[u], first[u]))
        ns = line_names(q) if names and opts["page"] == 0 else []
        if ns:                                               # on the first page the first answer stays; below it, what mentions a name from the line (a program, a class, a file) goes before what only shares common words
            says = lambda u: any(n in " ".join(str(item[u].get(k) or "") for k in ("title", "snippet", "text")).lower() for n in ns)
            order = order[:1] + sorted(order[1:ROWS], key=lambda u: not says(u)) + order[ROWS:]
        if not order and product and uses_product and opts["page"] == 0 and not noted:
            return fused(q, "", opts, key, "Nothing for %s, so this is every product." % product)
        base = good[0][1]
        used = [f for f, r in good if r.get("items")]
        words = []
        for f in used:
            words += [w for w in f["phrases"] + f["words"] if w not in words]
        notes = [noted] + [n for i, n in enumerate([r.get("note") or "" for _, r in good]) if n and n not in [r.get("note") or "" for _, r in good][:i]]
        if not order and opts["page"] == 0:
            notes.append("Nothing found. Try fewer words, or the two or three that name the problem.")
        r = dict(base, items=[item[u] for u in order[:ROWS]], total=max(r.get("total") or 0 for _, r in good), has_more=any(r.get("has_more") for _, r in good) or len(order) > ROWS,
                 products=next((r["products"] for _, r in good if r.get("products")), []), note=" ".join(n for n in notes if n), words=words,
                 how="%s  (%d searches merged by rank: %s)" % (shown(fs[0]), len(good), " | ".join(shown(f) for f, _ in good)),
                 read=("Read " + ", ".join(fs[0]["said"]) + ".") if fs[0].get("said") else "")
        if len(_cache) > 300:
            _cache.clear()
        _cache[key] = (time.time(), dict(r))
        return r

    def ladder(q, product, exact, opts, key, cut):
        f = forms(q, exact, cut)
        both = len(f) > 1 and f[0]["why"] == "message" and f[1]["why"] == "generic"
        if both:                                             # the message as written and without its names: both at once, interleaved
            r, r2 = together(lambda: fn(f[0], product, opts), lambda: fn(f[1], product, opts))
        else:
            r = fn(f[0], product, opts)
        used, notes = f[0], []
        if both and "error" in r and "error" not in r2:
            r, used, both = r2, f[1], False
            f = f[:1] + f[2:]
        if both and "error" not in r:
            if r2.get("items"):
                mine, seen = [], set()
                for pair in zip_longest(r.get("items") or [], r2["items"]):
                    for x in pair:
                        if x and x.get("url") not in seen:
                            seen.add(x.get("url")); mine.append(x)
                r = dict(r, items=mine[:len(r.get("items") or []) or ROWS], has_more=r.get("has_more") or r2.get("has_more"), total=max(r.get("total") or 0, r2.get("total") or 0))
                used = dict(f[0], words=f[0]["words"] + [w for w in f[1]["words"] if w not in f[0]["words"]], why="both")
            f = f[:1] + f[2:]
        for alt in f[1:]:
            if "error" not in r and r.get("items"):
                break
            r2 = fn(alt, product, opts)
            if r2.get("items") or "error" in r:
                r, used = r2, alt
        fewf = next((x for x in f if x.get("why") == "few"), None)
        if fewf and used is not fewf and "error" not in r and r.get("items") and opts["page"] == 0 and weak(r["items"], fewf):
            r2 = fn(fewf, product, opts)                     # the first answers miss the topic: the topic words too, first
            if "error" not in r2 and r2.get("items") and not weak(r2["items"], fewf):
                mine, seen = [], set()
                for pair in zip_longest(r2["items"], r["items"]):   # turn by turn, so a good first answer stays near the top
                    for x in pair:
                        if x and x.get("url") not in seen:
                            seen.add(x.get("url")); mine.append(x)
                first = {x.get("url") for x in r["items"]}
                mine.sort(key=lambda x: (-title_hits(x, fewf), x.get("url") not in first))   # most topic words in the title first; on a tie the first search's answer
                r = dict(r, items=mine[:max(len(r["items"]), len(r2["items"]))], has_more=r.get("has_more") or r2.get("has_more"))
                used = dict(used, words=used["words"] + [w for w in fewf["words"] if w not in used["words"]])
                notes.append("The first results did not mention all of %s, so results for those words are mixed in, turn by turn." % " ".join(fewf["words"]))
            elif "error" not in r2:
                notes.append("The first results did not mention all of %s; a search for only those words found nothing better, so these may not fit." % " ".join(fewf["words"]))
        how = ""
        if used["why"] == "both":
            how = "the error message, and the same without names and numbers"
        elif used["why"] == "message":
            how = "the error message"
        if used["why"] in ("generic", "distinctive", "few"):
            notes.append("Searched for %s: %s" % ({"message": "the error message", "generic": "the message without names and numbers, because the whole message matched nothing here",
                                                     "distinctive": "its distinctive words, because the message matched nothing here",
                                                     "few": "only %d topic words, because the longer searches found nothing here; check that they fit" % FEW}[used["why"]], shown(used)))
        if used.get("asis"):
            notes.append("Nothing for the long forms, so the short names as typed.")
        read = ("Read " + ", ".join(used["said"]) + ".") if used.get("said") and not used.get("asis") else ""
        if product and uses_product and "error" not in r and not r.get("items") and opts["page"] == 0:
            r2 = fn(used, "", opts)
            if r2.get("items"):
                r = r2
                notes.append("Nothing for %s, so this is every product." % product)
        if "error" not in r and opts["page"] > 0 and r.get("items"):
            shown_before = set()
            for p in range(opts["page"]):
                prev = _cache.get(key[:5] + (p,) + key[6:])
                shown_before |= {x.get("url") for x in (prev[1].get("items") or [])} if prev else set()
            r = dict(r, items=[x for x in r["items"] if x.get("url") not in shown_before])
        if "error" not in r:
            if not r.get("items") and opts["page"] == 0 and not r.get("note") and len(used["words"]) > 3:
                notes.append("Nothing found. Try fewer words, or the two or three that name the problem.")
            r["note"] = " ".join(notes + ([r["note"]] if r.get("note") else []))
            r["words"] = used["phrases"] + used["words"]
            r["how"], r["read"] = (shown(f[0]) + "  (" + how + ")") if how else "", read
            if len(_cache) > 300:
                _cache.clear()
            _cache[key] = (time.time(), dict(r))
        return r
    return run


def ids_in(text, skip=""):
    out = []
    for kind, rx in (("cve", ID_CVE), ("erratum", ID_ERR), ("jira", ID_JIRA)):
        for m in rx.finditer(text or ""):
            v = m.group(0).upper()
            if v != skip.upper() and (kind, v) not in out:
                out.append((kind, v))
    for m in ID_KCS.finditer(text or ""):
        if m.group(1) != skip and ("kcs", m.group(1)) not in out:
            out.append(("kcs", m.group(1)))
    for m in ID_BZ.finditer(text or ""):
        if ("bugzilla", m.group(1)) not in out:
            out.append(("bugzilla", m.group(1)))
    return [{"kind": k, "id": v} for k, v in out[:10]]


TOKEN_FILE = os.environ.get("RHFIND_REDHAT_TOKEN_FILE", "")   # a Red Hat offline token kept in a file of its own: for a copy that reads no keys file


def file_token():
    """The offline token in RHFIND_REDHAT_TOKEN_FILE, or ''. Read each time, so a renewed token needs no restart."""
    if not TOKEN_FILE:
        return ""
    try:
        with open(TOKEN_FILE) as f:
            return f.read().strip()
    except OSError:
        return ""


SEARCH_KEY_FILE = os.environ.get("RHFIND_SEARCH_KEY_FILE", "")   # the search key in a file of its own, the same way
NEEDS_KEY = "Red Hat's public search answers only with a search key or a sign-in. Add your Red Hat offline token or a search key under Keys, or open the same search on the site."


def search_key():
    """{"X-API-Key": key} for the public Customer Portal search when a key is set (Keys, or RHFIND_SEARCH_KEY_FILE), else {}."""
    k = keys().get("search_api_key") or ""
    if not k and SEARCH_KEY_FILE:
        try:
            with open(SEARCH_KEY_FILE) as f:
                k = f.read().strip()
        except OSError:
            k = ""
    return {"X-API-Key": k} if k else {}


def access_token():
    """Offline token -> a short-lived access token (kept in memory only). Returns (token or None, note)."""
    off = keys()["redhat_offline_token"] or file_token()
    if not off:
        return None, ""
    with _lock:
        if _tok["v"] and _tok["exp"] > time.time() + 30:
            return _tok["v"], ""
        body = urllib.parse.urlencode({"grant_type": "refresh_token", "client_id": "rhsm-api", "refresh_token": off}).encode()
        code, raw = http(SSO, data=body)
        if code != 200:
            return None, "Red Hat sign-in refused the offline token (answer %s); it may have expired or been revoked. Showing public results." % (code or "none")
        try:
            j = json.loads(raw)
            _tok.update(v=j["access_token"], exp=time.time() + int(j.get("expires_in", 300)))
            return _tok["v"], ""
        except (ValueError, KeyError):
            return None, "Red Hat sign-in gave an answer that could not be read. Showing public results."


# ---- versions: which release the user is working on, and how each result relates to it ----
SAT_V = re.compile(r"(?i)\b(?:satellite|capsule|sat)(?:[\s_-]+(?:server|capsule|version))*[\s_-]*(6)\.(\d{1,2})(?:\.(\d{1,2}))?(?![\d])")
RHEL_V = re.compile(r"(?i)\b(?:rhel|red hat enterprise linux(?: server| for x86_64)?(?: release)?)[\s_-]*(\d{1,2})(?:\.(\d{1,2}))?(?![\d.]*\d)")
EL_V = re.compile(r"\.el(\d{1,2})(?:_(\d{1,2}))?\b")
OCP_V = re.compile(r"(?i)\b(?:openshift(?: container platform)?|ocp)[\s_-]*v?(4)\.(\d{1,2})(?:\.(\d{1,3}))?(?![\d])")
AAP_V = re.compile(r"(?i)\b(?:ansible automation platform|aap)[\s_-]*v?(2)\.(\d{1,2})(?:\.(\d{1,2}))?(?![\d])")
FAMILY = {"Satellite": "Red Hat Satellite", "RHEL": "Red Hat Enterprise Linux", "OpenShift": "Red Hat OpenShift Container Platform", "AAP": "Red Hat Ansible Automation Platform"}
FAM_WORD = {"Satellite": "Satellite", "RHEL": "Enterprise Linux", "OpenShift": "OpenShift", "AAP": "Ansible"}     # as it appears in the sites' product names


def mine_of(v):
    """The user's release as the sites write it: "6.15", "4.14", "2.5"; RHEL by its major release."""
    return str(v["major"]) if v["product"] == "RHEL" or v["minor"] is None else "%d.%d" % (v["major"], v["minor"])
def since_of(opts):
    """The date filter as YYYY-MM-DD, or "" for any date."""
    d = opts.get("days") or 0
    return time.strftime("%Y-%m-%d", time.gmtime(time.time() - d * 86400)) if d else ""


DAYS = {"30": 30, "365": 365, "730": 730, "1825": 1825}       # the date filter's choices: past month, year, 2 years, 5 years
FIXED_BZ = ("ERRATA", "CURRENTRELEASE", "NEXTRELEASE", "UPSTREAM", "RAWHIDE")


def status_ok(status, res, fixed_res=None):
    """The status filter for Jira and Bugzilla: open = no resolution yet; fixed = closed with a fix;
    nofix = everything but closed without a fix."""
    res = str(res or "")
    if status == "open":
        return not res
    if status == "fixed":
        return bool(res) and (res in fixed_res if fixed_res else not NOT_FIXED.search(res))
    if status == "nofix":
        return not res or (res in fixed_res if fixed_res else not NOT_FIXED.search(res))
    return True


NOT_FIXED = re.compile(r"(?i)won'?t|wontfix|not a bug|notabug|duplicate|cannot reproduce|cantfix|insufficient|obsolete|deferred|rejected|declined|eol|migrated")


def version_of(raw, typed="", product=""):
    """The release the user works on: what they typed in the version box, else what the paste names (a Satellite
    version, a RHEL release, an .el8 package). None when neither says."""
    def mk(prod, ma, mi, pa, frm):
        ma, mi, pa = int(ma), (int(mi) if mi is not None else None), (int(pa) if pa is not None else None)
        txt = "%s %d%s%s" % (prod, ma, ".%d" % mi if mi is not None else "", ".%d" % pa if pa is not None else "")
        return {"product": prod, "major": ma, "minor": mi, "patch": pa, "text": txt, "from": frm}
    t = " ".join(str(typed or "").split())[:60]
    if t:
        for rx, prod in ((SAT_V, "Satellite"), (OCP_V, "OpenShift"), (AAP_V, "AAP")):
            m = rx.search(t)
            if m:
                return mk(prod, m.group(1), m.group(2), m.group(3), "typed")
        m = RHEL_V.search(t)
        if m:
            return mk("RHEL", m.group(1), m.group(2), None, "typed")
        m = re.search(r"\b(\d{1,2})(?:\.(\d{1,2}))?(?:\.(\d{1,2}))?\b", t)
        if not m:
            return None
        ma, mi = int(m.group(1)), m.group(2)
        hint = next((k for k, w in FAM_WORD.items() if w in product), "")
        prod = hint or ("Satellite" if ma == 6 and mi is not None and int(mi) >= 10 else "OpenShift" if ma == 4 and mi is not None else "AAP" if ma == 2 and mi is not None else "RHEL")
        return mk(prod, ma, mi, None if prod == "RHEL" else m.group(3), "typed")
    raw = str(raw or "")[:20000]
    for rx, prod in ((SAT_V, "Satellite"), (OCP_V, "OpenShift"), (AAP_V, "AAP")):
        m = rx.search(raw)
        if m:
            return mk(prod, m.group(1), m.group(2), m.group(3), "paste")
    m = RHEL_V.search(raw) or EL_V.search(raw)
    if m:
        return mk("RHEL", m.group(1), m.group(2), None, "paste")
    return None


def parse_v(text, v):
    """The release a fix-version or target name stands for, as (major, minor, patch or None), for v's product."""
    text = str(text or "")
    if v["product"] != "RHEL":                                  # Satellite 6.x, OpenShift 4.x, AAP 2.x
        m = re.search(r"(?<![\d.])(%d)\.(\d{1,2})(?:\.(\d{1,3}|z))?(?![\d])" % v["major"], text)
    else:
        m = re.search(r"(?i)(?:rhel|el)?[-_ ]?(?<![\d.])(\d{1,2})\.(\d{1,2})(?:\.(\d{1,2}|z))?(?![\d])", text)
    if not m:
        return None
    z = m.group(3)
    return int(m.group(1)), int(m.group(2)), (int(z) if z and z.isdigit() else -1 if z == "z" else None)


def vtext(p):
    return "%d.%d%s" % (p[0], p[1], ".z" if p[2] == -1 else ".%d" % p[2] if p[2] is not None else "")


def fix_label(fixes, v, fixed=True):
    """One line on how a bug's fix (or target) versions relate to the user's release."""
    if not v or v["minor"] is None and v["product"] != "RHEL":
        return ""
    got = sorted({p for p in (parse_v(f, v) for f in fixes) if p})
    word = "fixed in" if fixed else "targeted for"
    if not got:
        return "" if fixed else "no fix version yet"
    same = [p for p in got if p[0] == v["major"]]
    if not same:
        return "%s %s %s only, not %s %d" % (word, v["product"], ", ".join(vtext(p) for p in got[:3]), v["product"], v["major"])
    if v["minor"] is None:
        return "%s %s" % (word, ", ".join(vtext(p) for p in same[:3]))
    mine = (v["major"], v["minor"])
    for p in same:
        if p[:2] == mine:
            if p[2] == -1:
                return "%s a %d.%d update (%s): check which update has it" % (word, mine[0], mine[1], vtext(p))
            if p[2]:
                return "%s %s: in %d.%d from that update on%s" % (word, vtext(p), mine[0], mine[1], "" if v["patch"] is None else (", so not yet in %s" % vtext((mine[0], mine[1], v["patch"])) if v["patch"] < p[2] else ", so already in %s" % vtext((mine[0], mine[1], v["patch"]))))
            return "%s %s: your release" % (word, vtext(p))
    older = [p for p in same if p[:2] < mine]
    if older and fixed:
        return "%s %s, before %s: should already be in it" % (word, vtext(older[-1]), "%d.%d" % mine)
    later = [p for p in same if p[:2] > mine]
    if later:
        return "%s %s, later than %s" % (word, vtext(later[0]), "%d.%d" % mine)
    return "%s %s" % (word, ", ".join(vtext(p) for p in same[:3]))


def errata_versions(filters, v):
    """An erratum's product filters ("Red Hat Satellite|Red Hat Satellite Capsule|6.11|x86_64") -> whether it is for v."""
    fam = FAMILY[v["product"]]
    vers = []
    for f in filters if isinstance(filters, list) else [filters]:
        parts = str(f).split("|")
        if len(parts) >= 3 and parts[0].startswith(fam) and re.fullmatch(r"\d+(?:\.\d+)*", parts[2]) and parts[2] not in vers:
            vers.append(parts[2])
    if not vers:
        return ""
    mine = "%d.%d" % (v["major"], v["minor"]) if v["minor"] is not None else str(v["major"])
    hit = [x for x in vers if x == mine or x.split(".")[0] == mine]
    return ("for %s %s: your release" % (v["product"], hit[0])) if hit else ("for %s %s, not %s" % (v["product"], ", ".join(vers[:3]), mine))


def mentions(text, prods, v):
    """Which releases of v's product an article names, when it names any."""
    if not any(FAM_WORD[v["product"]] in p for p in prods) or (v["product"] != "RHEL" and v["minor"] is None):
        return ""
    rx = {"Satellite": r"(?<![\d.])(6\.(?:0|[1-9]\d?))(?![\d])", "OpenShift": r"(?<![\d.])(4\.(?:0|[1-9]\d?))(?![\d])",
          "AAP": r"(?i)\b(?:AAP|Automation Platform)\s*(2\.(?:0|[1-9]\d?))(?![\d])", "RHEL": r"(?i)\bRHEL[\s-]?(\d{1,2})(?:\.\d+)?\b"}[v["product"]]
    found = []
    for m in re.finditer(rx, text):
        if m.group(1) not in found:
            found.append(m.group(1))
    if not found:
        return ""
    mine = mine_of(v)
    return ("names %s %s: your release" % (v["product"], mine)) if mine in found else ("names %s %s only" % (v["product"], ", ".join(found[:4])))


def doc_versions(it, vers, prods, v):
    """A guide's page found in several versions: link the user's own version when it is among them, and say which
    versions have it."""
    have = [x for x in vers if x[0]]
    if len(vers) > 1:
        it["meta"] += " · the same page in %d other version%s" % (len(vers) - 1, "" if len(vers) == 2 else "s")
    if not v or not have:
        return
    if not any(FAM_WORD[v["product"]] in p for p in prods):
        return
    mine = mine_of(v)
    match = [x for x in have if x[0] == mine or (v["product"] == "RHEL" and x[0].split(".")[0] == mine)]
    allv = sorted({x[0] for x in have}, key=lambda s: [int(n) for n in re.findall(r"\d+", s)])
    if match:
        it["url"], it["title"] = match[0][1] or it["url"], match[0][2] or it["title"]
        it["vnote"] = "for %s %s: your release%s" % (v["product"], match[0][0], (" (also " + ", ".join(x for x in allv if x != match[0][0])[:60] + ")") if len(allv) > 1 else "")
    else:
        it["vnote"] = "%s %s's copy is not among these results; shown: %s" % (v["product"], mine, ", ".join(allv)[:60])


def doc_key(title):
    """A guide page's title without its chapter number and version, so the same page in every version matches."""
    return re.sub(r"\s\d+(?:\.\d+)*\b", "", re.sub(r"^(?:chapter|appendix)?\s*[\dA-Z]{0,3}(?:\.\d+)*\.\s+", "", title, flags=re.I)).lower()


def short_prod(name):
    """Red Hat Enterprise Linux 9 -> RHEL 9; Red Hat Satellite 6.15 -> Satellite 6.15."""
    name = str(name).replace("Red Hat Enterprise Linux", "RHEL").replace("Red Hat OpenShift Container Platform", "OCP")
    return re.sub(r"^Red Hat\s+", "", name).strip()


def join_versions(names):
    """[RHEL 8, RHEL 9, Satellite 6.15] -> RHEL 8, 9 · Satellite 6.15: one name, then its versions."""
    groups = {}
    for n in names:
        m = re.match(r"(.*?)\s+(\d[\w.]*)$", n)
        base, ver = (m.group(1), m.group(2)) if m else (n, "")
        groups.setdefault(base, [])
        if ver and ver not in groups[base]:
            groups[base].append(ver)
    return ", ".join((b + " " + ", ".join(sorted(vs, key=lambda x: [int(t) if t.isdigit() else 0 for t in re.split(r"\D+", x) if t]))).strip() for b, vs in groups.items())


def errata_release(d):
    """The products and releases an erratum is for, from its product filter (product|variant|version|arch)."""
    names = []
    for f in d.get("portal_product_filter") or []:
        parts = str(f).split("|")
        if len(parts) >= 3 and parts[0]:
            ver = parts[2].split(".")[0] if parts[0].startswith("Red Hat Enterprise Linux") and not parts[2].startswith("2.") else parts[2]
            n = short_prod(parts[0] + " " + ver)
            if n not in names:
                names.append(n)
    if not names:
        names = [short_prod(x) for x in (d.get("portal_product_names") or [])[:2]]
    return join_versions(names)


def cve_packages(pkgs):
    """satellite:el8/rubygem-katello -> rubygem-katello; at most four, each once."""
    names = []
    for x in pkgs:
        n = str(x).rsplit("/", 1)[-1]
        if n and n not in names:
            names.append(n)
    if not names:
        return ""
    return ("package: " if len(names) == 1 else "packages: ") + ", ".join(names[:4]) + (" +%d more" % (len(names) - 4) if len(names) > 4 else "")


CVE_STATES = ["Affected", "Fix deferred", "Will not fix", "Under investigation", "Fixed", "Not affected", "Out of support scope"]


def cve_status(d):
    """Short status per release: affected: RHEL 8, 9 · not affected: RHEL 10 · out of support: RHEL 6, 7."""
    by = {}
    for x in d.get("platform_state") or d.get("platform_state_string") or []:
        prod, _, state = str(x).partition("|")
        if prod and state:
            by.setdefault(state.strip(), []).append(short_prod(prod.split(" for ")[0]))     # Satellite 6.16 for RHEL 8 -> Satellite 6.16
    order = sorted(by, key=lambda st: CVE_STATES.index(st) if st in CVE_STATES else len(CVE_STATES))
    out = []
    for st in order[:4]:
        names = join_versions(by[st]).split(", ")
        out.append("%s: %s" % (st.lower().replace("out of support scope", "out of support"), ", ".join(names[:6]) + (" +%d more" % (len(names) - 6) if len(names) > 6 else "")))
    return " · ".join(out)


def doc_parts(title, prods, dver):
    """Chapter 19. Errno Tapset - Red Hat Enterprise Linux 7 SystemTap Tapset Reference -> (SystemTap Tapset Reference, Chapter 19. Errno Tapset)."""
    section, sep, rest = title.rpartition(" - ")
    if not sep:
        return "", ""
    guide = rest
    for p in sorted(prods, key=len, reverse=True):
        if guide.startswith(p):
            guide = guide[len(p):].strip()
            break
    if dver and guide.startswith(dver + " "):
        guide = guide[len(dver):].strip()
    return guide, section.strip()


# The Customer Portal's firewall answers 403 to a search that holds some file paths (seen: a path under /var/log).
# A path is never dropped: it is sent as its words (the search splits a path at its slashes anyway, so the same
# documents match). Paths known to be refused go as words at once; any other path only after a 403.
REFUSED_PATH = re.compile(r"['\"`(\[]*/var/log/[\w.+/-]*['\"`)\].,;:]*$")
ANY_PATH = re.compile(r"['\"`(\[]*/?(?:[\w.+-]+/){2,}[\w.+-]*['\"`)\].,;:]*$")


def unpath(s, rx):
    """The search with every word that is such a path written as its words. Returns (search, the paths changed)."""
    words, changed = [], []
    for w in s["words"]:
        if rx.match(w):
            changed.append(w)
            words += [x for x in re.split(r"[/'\"`()\[\],;:]+", w) if x]
        else:
            words.append(w)
    return (dict(s, words=words), changed) if changed else (s, [])


def portal(s, kinds, product, opts, label, raw=None, body=None):
    """The Customer Portal search for some document kinds: Solution/Article, Documentation, Errata, Cve. With body, the
    portal's matcher is asked instead (one POST: summary, description, product, version) and its documents are read the same way."""
    left = []
    if not raw and not s["id"]:
        s, left = unpath(s, REFUSED_PATH)
    query = raw or (("id:%s" % s["text"]) if s["id"] and re.fullmatch(r"\d{5,9}", s["text"]) and "Solution" in kinds else q_portal(s))
    dedupe, v = "Documentation" in kinds, opts.get("ver")
    rows = ROWS * (3 if dedupe and v else 2 if dedupe else 1)       # a guide's page comes back once per version: ask for more
    params = [("q", query), ("rows", rows), ("start", opts["page"] * rows), ("fq", "documentKind:(%s)" % " OR ".join(kinds))]
    if product:
        params.append(("fq", 'standard_product:"%s"' % product.replace('"', "")))
    if opts["sort"] == "new":
        params.append(("sort", "lastModifiedDate desc"))
    if "Solution" in kinds and opts["page"] == 0:
        params += [("facet", "true"), ("facet.field", "standard_product"), ("facet.limit", 12), ("facet.mincount", 1)]
    params.append(("fq", "language:en"))                 # the sites also hold translations; the search is in English
    if opts.get("days"):
        params.append(("fq", "lastModifiedDate:[NOW-%dDAYS TO *]" % opts["days"]))
    tok, note = access_token()
    signed = False

    def fetch(ps):
        nonlocal note, signed, tok
        code, raw = 0, b""
        data, jh = (json.dumps(body).encode(), {"Content-Type": "application/json"}) if body else (None, {})
        if tok:
            code, raw = http(SUGGEST_API if body else API + "?" + urllib.parse.urlencode(ps), dict(jh, Authorization="Bearer " + tok), data)
            signed = code == 200
            if not signed:
                note, tok = "The signed-in search answered %s. Showing public results." % (code or "nothing"), None
        if not signed:
            code, raw = http(SUGGEST if body else HYDRA + "?" + urllib.parse.urlencode(ps), dict(jh, **search_key()), data)
            if code == 401:
                return None, NEEDS_KEY
        if code == 403:
            return None, "%s search answered 403: Red Hat's site refused this request. It refuses some text (a file path, a piece of code): search a part of the line." % label
        if code != 200:
            return None, "%s search answered %s" % (label, code or raw.decode("utf-8", "replace")[:100])
        try:
            j = json.loads(raw)
            return j, ""
        except ValueError:
            return None, "%s search gave an answer that could not be read" % label
    j, err = fetch(params)
    if j is None and " answered 403" in err and not raw and not s["id"]:     # refused: once more with every path as its words
        s2, more = unpath(s, ANY_PATH)
        if more:
            s, left = s2, left + more
            params[0] = ("q", q_portal(s))
            j, err = fetch(params)
    if j is None and err == NEEDS_KEY:
        return {"items": [], "total": 0, "auth": "not signed in", "note": NEEDS_KEY, "has_more": False, "more": "https://access.redhat.com/search/?q=%s" % urllib.parse.quote(raw or q_portal(s))}
    if j is None:
        return {"error": err}
    r = j.get("response") or {}
    docs = list(r.get("docs") or [])
    got = len(docs)
    while dedupe and opts["page"] == 0 and len({doc_key(str(d.get("allTitle") or d.get("title") or "")) for d in docs}) < ROWS and got < min(int(r.get("numFound") or 0), rows * 4):
        jm, _ = fetch([p for p in params if p[0] != "start"] + [("start", got)])   # one page repeated in many versions fills a batch: read on
        more = list(((jm or {}).get("response") or {}).get("docs") or [])
        if not more:
            break
        docs, got = docs + more, got + len(more)
    if dedupe and v and opts["page"] == 0:              # the user's own version of the guides first
        mine, fam = mine_of(v), FAMILY[v["product"]]
        jv, _ = fetch([p for p in params if p[0] not in ("rows", "start")] + [("rows", ROWS * 3), ("start", 0), ("fq", 'documentation_version:"%s"' % mine), ("fq", 'standard_product:"%s"' % fam)])
        vdocs = list((jv or {}).get("response", {}).get("docs") or [])
        keyed = {doc_key(str(d.get("allTitle") or d.get("title") or "")): d for d in reversed(vdocs)}
        top = vdocs[:2]                                 # the two best pages of that version lead
        docs = top + [keyed.get(doc_key(str(d.get("allTitle") or d.get("title") or "")), d) if str(d.get("documentation_version") or "") != mine else d for d in docs]
        docs = [d for i, d in enumerate(docs) if d not in docs[:i]]
    items, seen = [], {}
    since = since_of(opts)
    for d in docs:
        if since and str(d.get("lastModifiedDate") or "")[:10] < since:     # the matcher takes no date: its answers are cut here
            continue
        prods = d.get("standard_product") or d.get("product") or []
        prods = prods if isinstance(prods, list) else [str(prods)]
        prod = ", ".join(prods[:2])
        text = " ".join(str(d.get(k) or "") for k in ("abstract", "publishedAbstract", "issue", "solution_resolution", "solution_rootcause"))
        title = str(d.get("allTitle") or d.get("title") or d.get("id") or "")
        kind = str(d.get("documentKind") or "")
        did = str(d.get("id") or "")
        dver = str(d.get("documentation_version") or "")
        if dedupe:                                      # the same page of a guide comes back once per product version
            k = doc_key(title)
            if k in seen:
                seen[k]["vers"].append((dver, d.get("view_uri") or "", title))
                continue
        artno = re.search(r"/(?:solutions|articles|kb)/(\d+)", str(d.get("view_uri") or "")) if kind in ("Solution", "Article") else None   # the article number
        label, extra, short, sevx = kind + ((" " + artno.group(1)) if artno else ""), [], "", ""
        if kind == "Errata":                            # severity, product and release, the one-line summary
            prod = errata_release(d) or prod
            short = " ".join(str(d.get("portal_summary") or "").split())
            sevx = str(d.get("portal_severity") or "")
            sevx = sevx if sevx in ("Critical", "Important", "Moderate", "Low") else ""
        elif kind == "Cve":                             # severity and score, packages, status per release
            label = "CVE"
            sevx = str(d.get("cve_threatSeverity") or "")
            extra = [("CVSS %s" % d["cvss3_base_score"]) if d.get("cvss3_base_score") else "",
                     cve_packages(d.get("release_packages") or []),
                     cve_status(d)]
        elif kind == "Documentation":                   # version, guide name and section
            if dver and prod and not prod.endswith(" " + dver):
                prod = prods[0] + " " + dver
            extra = list(doc_parts(title, prods, dver))
        vnote = ""
        if v and kind == "Errata":
            vnote = errata_versions(d.get("portal_product_filter") or [], v)
        elif v and kind in ("Solution", "Article"):
            vnote = mentions(title + " " + text, prods, v)
        it = {"title": title, "url": d.get("view_uri") or "", "snippet": short or " ".join(str(d.get("abstract") or d.get("publishedAbstract") or "").split())[:320],
              "text": " ".join(" ".join(str(d.get(k) or "") for k in ("abstract", "issue", "solution_environment", "solution_rootcause", "solution_resolution", "portal_synopsis", "portal_description")).split())[:2500],
              "vers": [(dver, d.get("view_uri") or "", title)], "prods": prods,
              "meta": " \u00b7 ".join(x for x in (label, prod, *extra, str(d.get("lastModifiedDate") or "")[:10],
                                                  ("KCS state: " + str(d["kcsState"])) if d.get("kcsState") and str(d["kcsState"]) != "verified" else "",
                                                  "not published (internal)" if str(d.get("hasPublishedRevision", "true")).lower() == "false" else "",
                                                  ("fixes bug " + ", ".join(b for b in (d.get("portal_BZ") or []) if b in opts["bugs"])[:60]) if opts.get("bugs") and set(d.get("portal_BZ") or []) & opts["bugs"] else "") if x),
              "ids": ids_in(title + " " + text, did if kind in ("Solution", "Article", "Errata", "Cve") else "")}
        if vnote:
            it["vnote"] = vnote
        sv = re.match(r"\(RH[SBE]A-[\d:]+\)\s*(Critical|Important|Moderate|Low):", title)
        if sv or sevx:
            it["sev"] = sv.group(1) if sv else sevx
        if dedupe:
            seen[k] = it
        items.append(it)
    for it in items:
        vers, prods = it.pop("vers"), it.pop("prods")
        if dedupe:
            doc_versions(it, vers, prods, v)
    items = items[:10 if body else ROWS]
    if body:                                             # the matcher ranks loosely over everything: its count says nothing
        return {"items": items, "total": len(items), "auth": "signed in as you" if signed else "public results", "note": note, "has_more": False,
                "more": "https://access.redhat.com/search/?q=%s" % urllib.parse.quote(body["summary"]), "products": []}
    facets = (j.get("facet_counts") or {}).get("facet_fields", {}).get("standard_product") or []
    total = r.get("numFound", len(items))
    if left and opts.get("plain"):
        note = (note + " " if note else "") + "Red Hat's site refuses a search that holds this file path, so it was searched as its words: %s." % " ".join(left)
    return {"items": items, "total": total, "auth": "signed in as you" if signed else "public results", "note": note, "has_more": (opts["page"] + 1) * rows < total,
            "more": "https://access.redhat.com/search/?q=%s" % urllib.parse.quote(raw or q_portal(s)), "products": [[facets[i], facets[i + 1]] for i in range(0, len(facets) - 1, 2)][:10]}


def suggest(q, product, exact, opts):
    """Red Hat's own matcher: it is given a short summary, the cleaned text, the product and the release, and ranks
    solutions, articles, guides and errata itself. One request, no search form of ours involved."""
    v = opts.get("ver")
    key = ("suggest", q, product, exact, (v or {}).get("text"), opts.get("days"))
    hit = _cache.get(key)
    if hit and time.time() - hit[0] < 600:
        return dict(hit[1])
    f = plain_spec(q, exact)                     # the whole cleaned line is the summary, in both modes
    if f["id"] or opts["page"] > 0:
        return {"items": [], "total": 0, "auth": "public results", "has_more": False, "words": [],
                "note": "Not asked: it works from the description of a problem, not from an ID." if f["id"] else ""}
    words = f["phrases"] + f["words"]
    body = {"summary": " ".join(words)[:300], "description": q[:2000]}
    prod = product or (FAMILY[v["product"]] if v else "")
    if prod:
        body["product"] = prod
    if v:
        body["version"] = mine_of(v)
    r = portal(f, [], "", opts, "Red Hat's suggestions", body=body)
    if "error" in r:                                      # this matcher has no published interface: it may change or go quiet without notice
        return {"items": [], "total": 0, "auth": "public results", "has_more": False, "words": words,
                "unavailable": "Red Hat's matcher is not answering right now. The other cards are not affected."}
    if r.get("auth") == "not signed in":                  # the public matcher wants a search key or a sign-in: say only that
        return dict(r, words=words)
    if "error" not in r:
        told = " and ".join(x for x in (prod, ("release " + mine_of(v)) if v else "") if x)
        r["note"] = " ".join(x for x in ("Red Hat's own matcher, given the text%s. Its order is Red Hat's." % ((", " + told) if told else "; type a release or narrow by product to tell it more"), r.get("note")) if x)
        r["words"], r["how"], r["read"] = words, "", ""
        _cache[key] = (time.time(), dict(r))
    return r


def cve(s, opts):
    q = s["text"]
    m = ID_CVE.fullmatch(q)
    if not m:
        return portal(s, ["Cve"], "", opts, "CVE")
    code, raw = http(CVE % q.upper())
    if code != 200:
        return {"items": [], "total": 0, "auth": "public results", "note": "Red Hat's CVE data has no entry for %s (answer %s)." % (q.upper(), code or "none")}
    j = json.loads(raw)
    fixes = j.get("affected_release") or []
    text = " ".join(j.get("details") or [])[:400]
    its = [{"title": "%s: %s" % (q.upper(), (j.get("bugzilla") or {}).get("description") or "Red Hat's entry"), "url": "https://access.redhat.com/security/cve/%s" % q.lower(),
            "sev": str(j.get("threat_severity") or ""),
            "meta": " \u00b7 ".join(x for x in ("public " + str(j.get("public_date") or "")[:10], "%d fixed releases listed" % len(fixes)) if x),
            "snippet": text, "ids": ids_in(" ".join(str(f.get("advisory") or "") for f in fixes) + " " + text, q)}]
    for f in fixes[:ROWS - 1]:
        its.append({"title": "%s: %s" % (f.get("advisory"), f.get("product_name")), "url": "https://access.redhat.com/errata/%s" % f.get("advisory"),
                    "meta": " \u00b7 ".join(x for x in ("fixed in " + str(f.get("package") or "?"), str(f.get("release_date") or "")[:10]) if x), "snippet": "", "ids": []})
    return {"items": its, "total": len(its), "auth": "public results", "note": "", "more": "https://access.redhat.com/security/cve/%s" % q.lower()}


def release_of(v):
    """What Jira's own version entry says about a fix version: " (released 2026-11-10)" when it is marked released,
    " (planned 2027-01-20)" when it is not and carries a date still ahead; otherwise ''. An entry that is not marked
    released says nothing certain (a stream name such as 6.16.z never is, and old entries are often left unmarked)."""
    day = str(v.get("releaseDate") or "")[:10]
    if v.get("released"):
        return " (released%s)" % (" " + day if day else "")
    if day and day > time.strftime("%Y-%m-%d"):
        return " (planned %s)" % day
    return ""


def bz_jira(b):
    """The Jira issues that continue a Bugzilla bug: Red Hat moved its product bugs to Jira and links the issue on the
    bug as "Red Hat Issue Tracker"."""
    out = []
    for e in b.get("external_bugs") or []:
        ty, ident = e.get("type") or {}, str(e.get("ext_bz_bug_id") or "")
        if ident and ID_JIRA.fullmatch(ident) and (str(ty.get("description") or "") == "Red Hat Issue Tracker" or re.search(r"issues\.redhat\.com|atlassian\.net", str(ty.get("url") or ""))) and ident not in out:
            out.append(ident)
    return out


def jira(s, product, opts):
    auth = atlassian_auth()
    proj = (PRODUCTS.get(product) or {}).get("jira")
    scope = ("project in (%s) AND " % ", ".join(proj)) if proj else ""
    if since_of(opts):
        scope += 'updated >= "%s" AND ' % since_of(opts)
    st_f = opts.get("status") or ""
    scope += {"open": "statusCategory != Done AND ", "fixed": "statusCategory = Done AND "}.get(st_f, "")
    need = (opts["page"] + 1) * ROWS
    if st_f in ("fixed", "nofix"):                      # a closed issue's resolution is checked here: ask for more
        need_ask = min(100, need * 3)
    else:
        need_ask = need
    fields = "summary,status,resolution,updated,fixVersions,versions,issuelinks"
    note, signed, tier = "", bool(auth), {}

    def ask(jql, n):
        nonlocal note, signed
        url = "%s/rest/api/3/search/jql?%s" % (JIRA, urllib.parse.urlencode({"jql": jql, "maxResults": n, "fields": fields}))
        code, raw = http(url, auth if signed else {})
        if signed and code in (401, 403):
            note, signed = "Jira refused the saved key (answer %s). Showing public results." % code, False
            code, raw = http(url)
        if code != 200:
            return None, "Jira answered %s" % (code or raw.decode("utf-8", "replace")[:100])
        try:
            return json.loads(raw).get("issues") or [], ""
        except ValueError:
            return None, "Jira gave an answer that could not be read"

    if s["id"] and ID_JIRA.fullmatch(s["text"].upper()):
        jql_all = "key = %s" % s["text"].upper()
        issues, err = ask(jql_all, 1)
    elif opts.get("plain"):                             # plain mode: one search, in Jira's own order
        jql_all = scope + q_text(s) + (" ORDER BY updated DESC" if opts["sort"] == "new" else "")
        issues, err = ask(jql_all, need_ask)
    elif opts["sort"] == "new":
        jql_all = scope + q_text(s) + " ORDER BY updated DESC"
        issues, err = ask(jql_all, need_ask)
    else:                                               # Jira gives no ranking, so: the issues with every word in the title first, then the rest
        jql_all = scope + q_text(s) + " ORDER BY updated DESC"
        issues, err = ask(scope + q_text(s, "summary") + " ORDER BY updated DESC", need_ask)
        if issues is not None:
            for i in issues:
                tier[i.get("key")] = "every word is in the title"
            if len(issues) < need:
                rest, err = ask(jql_all, need_ask)
                if rest is not None:
                    issues += [i for i in rest if i.get("key") not in tier]
                else:
                    err = "" if issues else err
    if issues is None:
        return {"error": err}
    if st_f and not s["id"]:
        issues = [i for i in issues if status_ok(st_f, ((i.get("fields") or {}).get("resolution") or {}).get("name"))]
    items = []
    for i in issues[opts["page"] * ROWS:need]:
        f = i.get("fields") or {}
        st = (f.get("status") or {}).get("name") or ""
        res = (f.get("resolution") or {}).get("name") or ""
        fixes = [x.get("name", "") for x in f.get("fixVersions") or []]
        fix = ", ".join(x.get("name", "") + release_of(x) for x in f.get("fixVersions") or [])
        aff = ", ".join(x.get("name", "") for x in f.get("versions") or [])
        vnote = "" if NOT_FIXED.search(res) else fix_label(fixes, opts.get("ver"), bool(res))
        linked = " ".join((l.get("inwardIssue") or l.get("outwardIssue") or {}).get("key", "") for l in f.get("issuelinks") or [])
        items.append({"title": "%s: %s" % (i.get("key"), f.get("summary") or ""), "url": "%s/browse/%s" % (JIRA, i.get("key")), "snippet": "",
                      "state": st + (" (%s)" % res if res else ""),
                      "meta": " \u00b7 ".join(x for x in ((("fixed in " if res else "fix version ") + fix) if fix else "", ("reported against " + aff) if aff else "",
                                                          "updated " + str(f.get("updated") or "")[:10], tier.get(i.get("key"), "")) if x),
                      "ids": ids_in(linked, i.get("key") or ""), "related": "jira:%s" % i.get("key"), "vnote": vnote})
    if product and not proj:
        note = (note + " " if note else "") + "No Jira project is known for this product, so Jira was searched across all projects."
    return {"items": items, "total": len(issues), "auth": "signed in as you" if signed else "public results", "note": note, "has_more": len(issues) >= need and not s["id"],
            "more": "%s/issues/?jql=%s" % (JIRA, urllib.parse.quote(jql_all))}


def bugzilla(s, product, opts):
    k = keys()
    auth = {"Authorization": "Bearer " + k["bugzilla_key"]} if k["bugzilla_key"] else {}
    fields = "id,summary,status,resolution,product,component,last_change_time,fixed_in,version,target_release,external_bugs"
    text = q_portal(s)
    if s["id"] and re.fullmatch(r"\d{5,8}", s["text"]):
        url = "%s/rest/bug/%s?include_fields=%s" % (BZ, s["text"], fields)
    else:
        url = None
    note, signed = "", bool(auth)

    def ask(u):
        nonlocal note, signed
        code, raw = http(u, auth if signed else {}, timeout=60)
        if signed and code in (400, 401, 403):
            note, signed = "Bugzilla refused the saved key (answer %s). Showing public results." % code, False
            code, raw = http(u, timeout=60)
        if code != 200:
            return None, "Bugzilla answered %s" % (code or raw.decode("utf-8", "replace")[:100])
        try:
            return json.loads(raw).get("bugs") or [], ""
        except ValueError:
            return None, "Bugzilla gave an answer that could not be read"
    tier = {}
    if url:
        bugs, err = ask(url)
    else:                                               # bugs with every word in the title first, then the full text of reports and comments, best match first
        need = (opts["page"] + 1) * ROWS
        base = {"include_fields": fields}
        if (PRODUCTS.get(product) or {}).get("bugzilla"):
            base["product"] = PRODUCTS[product]["bugzilla"]
        if since_of(opts):
            base["last_change_time"] = since_of(opts)             # changed on or after
        st_f = opts.get("status") or ""
        if st_f:
            base["resolution"] = {"open": ["---"], "fixed": list(FIXED_BZ), "nofix": ["---"] + list(FIXED_BZ)}[st_f]     # --- is no resolution yet
        p = dict(base, quicksearch=text, limit=need + 1, order="changeddate DESC")
        words = " ".join(s["words"] + ['"%s"' % x for x in s["phrases"]])
        p2 = dict(base, f1="content", o1="matches", v1=words, limit=need + 1, order="changeddate DESC" if opts["sort"] == "new" else "relevance DESC")
        if opts.get("plain"):                           # plain mode: Bugzilla's own full-text search only, in its own order
            p = None
        pair = together((lambda: ask("%s/rest/bug?%s" % (BZ, urllib.parse.urlencode(p, doseq=True)))) if p else (lambda: ([], "")),
                        (lambda: ask("%s/rest/bug?%s" % (BZ, urllib.parse.urlencode(p2, doseq=True)))) if not s["minus"] else (lambda: ([], "")))
        (bugs, err), (more, err2) = [x if isinstance(x, tuple) else (None, "Bugzilla failed: %s" % x.get("error", "")) for x in pair]
        for b in bugs or []:
            tier[b.get("id")] = "every word is in the title"
        if bugs is None and more is not None:          # the title search failed, the full-text one did not
            bugs = []
        if bugs is not None and len(bugs) <= need:
            if more is not None:
                bugs += [b for b in more if b.get("id") not in tier]
            elif not bugs:
                err = err2
        if bugs is not None:
            if st_f or since_of(opts):                  # the same filters once more on what came back
                bugs = [b for b in bugs if status_ok(st_f, b.get("resolution"), FIXED_BZ) and str(b.get("last_change_time") or "")[:10] >= since_of(opts)]
            bugs = bugs[opts["page"] * ROWS:]
    if bugs is None:
        return {"error": err}
    def tr(b):
        t = b.get("target_release") or []
        return [x for x in (t if isinstance(t, list) else [t]) if x and x != "---"]

    def vn(b):
        res = str(b.get("resolution") or "")
        if NOT_FIXED.search(res):
            return ""
        return fix_label(tr(b), opts.get("ver"), res in ("ERRATA", "CURRENTRELEASE", "NEXTRELEASE", "UPSTREAM") or str(b.get("status")) in ("VERIFIED", "RELEASE_PENDING"))

    items = [{"title": "%s: %s" % (b.get("id"), b.get("summary") or ""), "url": "%s/show_bug.cgi?id=%s" % (BZ, b.get("id")), "snippet": "",
              "state": str(b.get("status") or "") + (" (%s)" % b["resolution"] if b.get("resolution") else ""),
              "meta": " \u00b7 ".join(x for x in (str(b.get("product") or ""), str(b.get("component") or [""])[:40].strip("[]'"),
                                                 ("reported against " + ", ".join(b["version"] if isinstance(b.get("version"), list) else [str(b["version"])])) if b.get("version") and b.get("version") != ["unspecified"] else "",
                                                 ("target " + ", ".join(tr(b))) if tr(b) else "", ("fixed in " + str(b["fixed_in"])) if b.get("fixed_in") else "", ("continued in Jira " + ", ".join(bz_jira(b))) if bz_jira(b) else "", "changed " + str(b.get("last_change_time") or "")[:10], tier.get(b.get("id"), "")) if x),
              "ids": ids_in(str(b.get("summary") or "") + " " + " ".join(bz_jira(b))), "vnote": vn(b)} for b in bugs[:ROWS]]
    return {"items": items, "total": opts["page"] * ROWS + len(bugs), "auth": "signed in as you" if signed else "public results", "note": note, "has_more": len(bugs) > ROWS,
            "more": "%s/buglist.cgi?quicksearch=%s" % (BZ, urllib.parse.quote(text))}


REDMINE = "https://projects.theforeman.org"
UP_NAMES = {"satellitectl": "foremanctl", "satellite-maintain": "foreman-maintain", "satellite-installer": "foreman-installer",
            "satellite-change-hostname": "katello-change-hostname", "satellite-clone": "foreman-maintain"}   # Red Hat's command names, upstream


def up_names(words):
    """Red Hat's command names as the upstream projects call them; answers (words, what was swapped)."""
    out, swapped = [], []
    for w in words:
        u = UP_NAMES.get(w.lower().strip('"'))
        if u:
            swapped.append("%s → %s" % (w.strip('"'), u))
            w = u
        out.append(w)
    return out, swapped
GITHUB = "https://api.github.com"
GH_SCOPE = "(org:pulp OR repo:candlepin/candlepin)"                   # Pulp tracks issues on GitHub; Candlepin has pull requests only
GH_FOREMAN = "(org:theforeman OR org:Katello)"                       # Foreman's and Katello's pull requests, and foremanctl (Satellite 6.20's installer), which tracks issues on GitHub
GH_KIND = "(is:issue OR is:pull-request)"                       # GitHub refuses a signed-in issue search without one of these
UP_RM, UP_GH, UP_FM = 5, 3, 3                                   # per page: Redmine issues, Pulp/Candlepin, Foreman/Katello on GitHub


def gh_issues(words, minus, scope, label, per, page, opts, since_q, ghk):
    """One GitHub issue and pull request search in one scope: every word in the title first, then titles and
    descriptions. Answers (items, more, note)."""
    words = [w for w in words if not re.fullmatch(r"\d{1,2}", w)] or words   # GitHub matches a bare small number with issue numbers
    q = " ".join(words + ["NOT " + m for m in minus] + [scope, GH_KIND] + since_q)
    p = {"q": q, "per_page": per, "page": page + 1, "advanced_search": "true"}   # advanced search: spaces mean AND, so scopes are grouped with OR
    if opts["sort"] == "new":
        p.update(sort="updated", order="desc")
    h = {"Accept": "application/vnd.github+json", **({"Authorization": "Bearer " + ghk} if ghk else {})}
    tier = "" if opts.get("plain") else "every word is in the title"
    tq = q if opts.get("plain") else q + " in:title"
    code, raw = http(GITHUB + "/search/issues?" + urllib.parse.urlencode(dict(p, q=tq)), h)
    bad = False
    if ghk and code == 401:                                  # a refused token: once more without it
        bad, h = True, {"Accept": "application/vnd.github+json"}
        code, raw = http(GITHUB + "/search/issues?" + urllib.parse.urlencode(dict(p, q=tq)), h)
    try:
        if code == 200 and not json.loads(raw).get("items") and page == 0 and not opts.get("plain"):    # nothing in titles: titles and descriptions
            code, raw = http(GITHUB + "/search/issues?" + urllib.parse.urlencode(p), h)
            tier = ""
    except ValueError:
        pass
    if code in (401, 403, 429):
        return [], False, ("GitHub refused the token under Keys, and without it allows 10 searches a minute; %s were skipped." % label if bad else
                           "GitHub allows %s searches a minute%s; %s were skipped this time." % ((30, "") if ghk else (10, " without a token (add one under Keys for 30)")) + (label,))
    if code != 200:
        return [], False, "GitHub answered %s, so %s are missing." % (code or raw.decode("utf-8", "replace")[:60], label)
    try:
        j = json.loads(raw)
    except ValueError:
        j = {}
    out = []
    for i in j.get("items") or []:
        repo = "/".join(str(i.get("repository_url") or "").split("/")[-2:])
        ms = (i.get("milestone") or {}).get("title") or ""
        out.append({"title": "%s#%s: %s" % (repo, i.get("number"), i.get("title") or ""), "url": i.get("html_url") or "",
                    "snippet": " ".join(str(i.get("body") or "").split())[:240], "text": " ".join(str(i.get("body") or "").split())[:2000],
                    "state": ("pull request " if i.get("pull_request") else "issue ") + ("merged" if (i.get("pull_request") or {}).get("merged_at") else str(i.get("state") or "")),
                    "meta": " · ".join(x for x in (repo, ("milestone " + ms) if ms else "", "updated " + str(i.get("updated_at") or "")[:10], tier) if x)})
    return out, int(j.get("total_count") or 0) > (page + 1) * per, ("GitHub refused the token under Keys; these are public results." if bad else "")


def upstream(s, product, opts):
    """The open-source projects behind Satellite, searched anonymously: Foreman, Katello and their plugins on the
    Foreman project's Redmine (issues with every word in the title first, then the full-text search), Pulp and
    Candlepin on GitHub, and Foreman's and Katello's GitHub (pull requests, and foremanctl's issues)."""
    sw, swapped = up_names(s["words"])
    sp = [" ".join(up_names(p.split())[0]) for p in s["phrases"]]
    s = dict(s, words=sw, phrases=sp)
    words = [w for w in s["words"]] + ['"%s"' % p for p in s["phrases"]]
    plainq = " ".join(s["words"] + s["phrases"])
    minus = [m.lower() for m in s["minus"]]
    page, items, notes, seen = opts["page"], [], [], set()
    need = (page + 1) * UP_RM
    rm, rm_more, rm_err = [], False, ""
    if not s["id"] and not opts.get("plain"):             # plain mode skips the title-first step
        p = {"subject": "~" + plainq, "status_id": "*", "limit": need, "sort": "updated_on:desc"}
        if since_of(opts):
            p["updated_on"] = ">=" + since_of(opts)
        code, raw = http(REDMINE + "/issues.json?" + urllib.parse.urlencode(p))
        try:
            j = json.loads(raw) if code == 200 else {}
        except ValueError:
            j = {}
        if code != 200:
            rm_err = "Foreman's Redmine answered %s" % (code or raw.decode("utf-8", "replace")[:80])
        for i in j.get("issues") or []:
            fv = (i.get("fixed_version") or {}).get("name") or ""
            rm.append({"title": "Redmine #%s: %s" % (i.get("id"), i.get("subject") or ""), "url": "%s/issues/%s" % (REDMINE, i.get("id")),
                       "snippet": " ".join(str(i.get("description") or "").split())[:240], "text": " ".join(str(i.get("description") or "").split())[:2000],
                       "state": (i.get("status") or {}).get("name", ""),
                       "meta": " · ".join(x for x in ((i.get("project") or {}).get("name", ""), ("upstream fix version " + fv) if fv else "",
                                                        "updated " + str(i.get("updated_on") or "")[:10], "every word is in the title") if x)})
            seen.add(str(i.get("id")))
        rm_more = int(j.get("total_count") or 0) > need
    if len(rm) < need:                                       # the full-text search: titles and descriptions, every word
        p = {"q": " ".join(words), "issues": 1, "all_words": 1, "limit": need, "offset": 0}
        code, raw = http(REDMINE + "/search.json?" + urllib.parse.urlencode(p))
        try:
            j = json.loads(raw) if code == 200 else {}
        except ValueError:
            j = {}
        if code != 200 and not rm_err:
            rm_err = "Foreman's Redmine answered %s" % (code or raw.decode("utf-8", "replace")[:80])
        for x in j.get("results") or []:
            m = re.match(r"\w+ #(\d+) \(([^)]*)\): (.*)", str(x.get("title") or ""))
            if not m or m.group(1) in seen:
                continue
            seen.add(m.group(1))
            rm.append({"title": "Redmine #%s: %s" % (m.group(1), m.group(3)), "url": "%s/issues/%s" % (REDMINE, m.group(1)),
                       "snippet": " ".join(str(x.get("description") or "").split())[:240], "text": " ".join(str(x.get("description") or "").split())[:2000],
                       "state": m.group(2),
                       "meta": " · ".join(y for y in ("Foreman project", "updated " + str(x.get("datetime") or "")[:10]) if y)})
        rm_more = rm_more or int(j.get("total_count") or 0) > need
    since = since_of(opts)
    dated = lambda x: not since or (re.search(r"updated (\d{4}-\d\d-\d\d)", x.get("meta", "")) or [0, "9999"])[1] >= since   # Redmine's full-text search takes no date
    rm = [x for x in rm if not any(mm in x["title"].lower() for mm in minus) and dated(x)][page * UP_RM:need]
    since_q = ["updated:>=" + since_of(opts)] if since_of(opts) else []
    ghk = keys()["github_token"]
    (gh, gh_more, gh_n), (fm, fm_more, fm_n) = together(
        lambda: gh_issues(words, s["minus"], GH_SCOPE, "Pulp and Candlepin", UP_GH, page, opts, since_q, ghk),
        lambda: gh_issues(words, s["minus"], GH_FOREMAN, "Foreman and Katello on GitHub", UP_FM, page, opts, since_q, ghk))
    notes += [n for n in (gh_n, fm_n) if n and n not in notes]
    gh = fm + gh
    gh_more = gh_more or fm_more
    code = 200 if (gh or not (gh_n and fm_n)) else 0
    if rm_err:
        notes.append(rm_err + ", so Foreman and Katello are missing.")
    for it in rm + gh:
        it["ids"] = ids_in(it["title"] + " " + it["snippet"])
    items = rm + gh
    if not items and rm_err and code != 200:
        return {"error": " ".join(notes)}
    if product and "Satellite" not in product and opts["page"] == 0:
        notes.append("Upstream here means the projects behind Satellite; %s has little in them." % product)
    if swapped and opts["page"] == 0:
        notes.append("Searched with the upstream name%s: %s." % ("s" if len(swapped) > 1 else "", ", ".join(swapped)))
    if items and opts["page"] == 0:
        notes.append("Upstream is the open-source project, not Red Hat: a lead to the cause and the fix. Its version numbers are not Satellite versions.")
    return {"items": items, "total": len(items) + page * (UP_RM + UP_GH + UP_FM), "auth": "public results", "note": " ".join(notes),
            "has_more": rm_more or gh_more, "more": "%s/search?q=%s&issues=1" % (REDMINE, urllib.parse.quote(plainq))}


CODE_SCOPES = ("org:theforeman", "org:Katello")              # GitHub's code search takes one organisation per query
CODE_ROWS = 3                                                   # per organisation and page
CODE_NAME = re.compile(r"[A-Za-z][A-Za-z0-9]*_[A-Za-z0-9_]+|[a-z]+[A-Z][A-Za-z0-9]+|[A-Za-z0-9][\w-]*\.(?:ya?ml|rb|py|j2|rake|erb|conf|cfg|json|sh|ini|xml|service|repo|pp|go|java)\b")


def code_terms(q):
    """What a code search can use from a text: names with an underscore or a capital inside, and file names; a rake
    task's last part (foreman_tasks:export_tasks -> export_tasks). At most two, since a code search needs all of them."""
    out = []
    for m in CODE_NAME.findall(re.sub(r"(?:/[\w.+-]+)+/([\w.+-]+)", r"\1", q)):
        m = m.split(":")[-1]
        if m.lower() not in [x.lower() for x in out]:
            out.append(m)
    return out[:2]


def source_code(q, product, exact, opts):
    """GitHub's code search in the projects behind Satellite, for the names a text quotes: an option, a variable, a
    task or a file. Each hit links to the file at the version GitHub found, at the line that holds the name."""
    ghk = keys()["github_token"]
    if not ghk:
        return {"items": [], "total": 0, "unavailable": "GitHub's code search needs a GitHub token; add one under Keys."}
    terms = code_terms(q) or few_words(plain(q), 2).split()
    terms, swapped = up_names(terms)
    if not terms:
        return {"items": [], "total": 0, "note": "Nothing in this text to look for in source code."}
    qq = " ".join(("filename:" + x) if re.search(r"\.[a-z0-9]{1,5}$", x) else x for x in terms)
    h = {"Accept": "application/vnd.github.text-match+json", "Authorization": "Bearer " + ghk}

    def scope(sc):
        code, raw = http(GITHUB + "/search/code?" + urllib.parse.urlencode({"q": qq + " " + sc, "per_page": CODE_ROWS, "page": opts["page"] + 1}), h)
        if code in (403, 429):
            return {"error": "GitHub allows 10 code searches a minute (each search here takes two); try again shortly."}
        if code == 401:
            return {"error": "GitHub refused the token under Keys."}
        if code != 200:
            return {"error": "GitHub answered %s." % (code or raw.decode("utf-8", "replace")[:60])}
        try:
            return json.loads(raw)
        except ValueError:
            return {"error": "GitHub's answer could not be read."}
    answers = together(*[(lambda sc=sc: scope(sc)) for sc in CODE_SCOPES])
    if all("error" in a for a in answers):
        return {"error": answers[0]["error"]}
    hits = [i for pair in zip_longest(*[a.get("items") or [] for a in answers]) for i in pair if i]
    total = sum(int(a.get("total_count") or 0) for a in answers)
    items = []

    def one(i):
        repo = (i.get("repository") or {}).get("full_name") or ""
        url, path = i.get("html_url") or "", i.get("path") or ""
        frag = " ".join(" ".join(str(m.get("fragment") or "").split()) for m in (i.get("text_matches") or [])[:2])
        m = re.match(r"https://github\.com/([^/]+/[^/]+)/blob/([0-9a-f]{40})/(.+)$", url)
        line = 0
        if m:                                                # the line that holds the first name, read from the file itself
            c, body = http("https://raw.githubusercontent.com/%s/%s/%s" % m.groups(), timeout=15)
            if c == 200:
                look = [x.lower() for x in terms if not x.startswith("filename:")]
                for n, ln in enumerate(body.decode("utf-8", "replace").splitlines(), 1):
                    if any(x in ln.lower() for x in look):
                        line = n
                        break
        return {"title": "%s: %s" % (repo, path), "url": url + ("#L%d" % line if line else ""), "snippet": frag[:240], "text": frag[:2000],
                "state": "source code", "meta": " · ".join(x for x in (repo, ("line %d" % line) if line else "", "pinned to the version GitHub found") if x)}
    items = [x for x in together(*[(lambda i=i: one(i)) for i in hits]) if x and "error" not in x]
    return {"items": items, "total": total, "has_more": any(int(a.get("total_count") or 0) > (opts["page"] + 1) * CODE_ROWS for a in answers if "error" not in a),
            "words": terms, "auth": "your GitHub token",
            "note": "Searched source code for: %s%s. Code shows what a release does, not what Red Hat supports." % (", ".join(terms), (" (upstream name%s: %s)" % ("s" if len(swapped) > 1 else "", ", ".join(swapped))) if swapped else ""),
            "more": "https://github.com/search?type=code&q=" + urllib.parse.quote(qq + " org:theforeman")}


def atlassian_auth():
    k = keys()
    return {"Authorization": "Basic " + base64.b64encode(("%s:%s" % (k["jira_email"], k["jira_token"])).encode()).decode()} if k["jira_email"] and k["jira_token"] else {}


def confluence(s, product, opts):
    auth = atlassian_auth()
    cql = "type in (page, blogpost) AND " + ('lastmodified >= "%s" AND ' % since_of(opts) if since_of(opts) else "") + q_text(s) + (" ORDER BY lastmodified DESC" if opts["sort"] == "new" else "")
    url = "%s/wiki/rest/api/search?%s" % (JIRA, urllib.parse.urlencode({"cql": cql, "limit": ROWS, "start": opts["page"] * ROWS}))
    code, raw = http(url, auth)
    note, signed = "", bool(auth)
    if auth and code in (401, 403):
        note, signed = "Confluence refused the saved key (answer %s)." % code, False
        code, raw = http(url)
    if code != 200:
        return {"error": "Confluence answered %s" % (code or raw.decode("utf-8", "replace")[:100])}
    try:
        j = json.loads(raw)
    except ValueError:
        return {"error": "Confluence gave an answer that could not be read"}
    base = (j.get("_links") or {}).get("base") or (JIRA + "/wiki")
    items = []
    for r in j.get("results") or []:
        c = r.get("content") or {}
        text = re.sub(r"@@@(?:end)?hl@@@", "", re.sub(r"<[^>]+>", " ", str(r.get("excerpt") or "")))
        items.append({"title": str(r.get("title") or c.get("title") or ""), "url": base + str(r.get("url") or (c.get("_links") or {}).get("webui") or ""),
                      "meta": " \u00b7 ".join(x for x in (str((r.get("resultGlobalContainer") or {}).get("title") or ""), str(r.get("friendlyLastModified") or str(r.get("lastModified") or "")[:10])) if x),
                      "snippet": " ".join(text.split())[:320], "ids": ids_in(str(r.get("title") or "") + " " + text)})
    if not signed and not items:
        note = (note + " " if note else "") + "Confluence shows results only when you are signed in. Add your Atlassian e-mail address and API token under Keys; the Jira token works for Confluence too."
    total = j.get("totalSize", len(items))
    return {"items": items, "total": total, "auth": "signed in as you" if signed else "not signed in", "note": note, "has_more": (opts["page"] + 1) * ROWS < total,
            "more": "%s/wiki/search?text=%s" % (JIRA, urllib.parse.quote(s["text"]))}


def cases(q):
    """Cases live in Lightning, behind your own sign-in there. rhfind does not read them: it hands you the link that searches them."""
    base = keys()["lightning_url"]
    if not base:
        return {"items": [], "total": 0, "auth": "a link, not a search", "note": "Add your Lightning address under Keys to get a link here that searches your cases for the same text."}
    return {"items": [], "total": 0, "auth": "a link, not a search", "note": "", "linkout": LIGHTNING_SEARCH % (base, urllib.parse.quote(q)), "linktext": "Search cases in Lightning for: " + q}


def related(ref):
    """What one Jira issue links to: its remote links (errata, articles) and linked issues."""
    kind, _, key = ref.partition(":")
    if kind != "jira" or not ID_JIRA.fullmatch(key):
        return {"items": []}
    k = keys()
    auth = {"Authorization": "Basic " + base64.b64encode(("%s:%s" % (k["jira_email"], k["jira_token"])).encode()).decode()} if k["jira_email"] and k["jira_token"] else {}
    code, raw = http("%s/rest/api/3/issue/%s/remotelink" % (JIRA, key), auth)
    if code in (401, 403) and auth:
        code, raw = http("%s/rest/api/3/issue/%s/remotelink" % (JIRA, key))
    items = []
    if code == 200:
        try:
            for l in json.loads(raw):
                o = l.get("object") or {}
                items.append({"title": str(o.get("title") or o.get("url") or ""), "url": str(o.get("url") or ""), "ids": ids_in(str(o.get("title") or "") + " " + str(o.get("url") or ""), key)})
        except ValueError:
            pass
    return {"items": items[:12], "note": "" if code == 200 else "Jira answered %s for the links of %s" % (code or "nothing", key)}


def errata(q, product, exact, opts):
    """Errata are not written in the words of an error, so for pasted text: the errata that fix the Bugzilla bugs and
    Jira issues found for it. An ID, a package name or a few typed words are searched as they are."""
    f = forms(q, exact)
    if exact or f[0]["why"] == "id" or (f[0]["why"] == "typed" and len(f[0]["words"] + f[0]["phrases"]) <= 2):
        return ERRATA_TEXT(q, product, exact, opts)
    one = dict(opts, page=0)
    b, j = together(lambda: SOURCES["bugzilla"][1](q, product, exact, one), lambda: SOURCES["jira"][1](q, product, exact, one))
    ws = [w.lower() for w in f[0]["phrases"] + f[0]["words"] if w.lower() not in STOP_WORDS and len(w) > 2]
    close = lambda x: not ws or sum(w in x["title"].lower() for w in ws) * 2 >= len(ws)     # only bugs that are about this
    bz = [x["title"].split(":")[0] for x in (b.get("items") or []) if re.fullmatch(r"\d{5,8}", x["title"].split(":")[0]) and close(x)]
    keys_ = [x["title"].split(":")[0] for x in (j.get("items") or []) if ID_JIRA.fullmatch(x["title"].split(":")[0]) and close(x)]
    if not bz and not keys_:
        return {"items": [], "total": 0, "auth": "public results", "note": "Errata are found through the bugs they fix, and no Bugzilla bug or Jira issue close to this text was found. "
                "Search for a package name, an erratum or a CVE to search errata directly."}
    raw = " OR ".join((["portal_BZ:(%s)" % " OR ".join(bz)] if bz else []) + ['"%s"' % k for k in keys_])
    r = portal(f[0], ["Errata"], product, dict(opts, bugs=set(bz)), "Errata", raw=raw)
    if "error" not in r:
        r["note"] = ("Errata that fix the bugs and issues found for this text (Bugzilla %s; Jira %s). " % (", ".join(bz[:8]) or "none", ", ".join(keys_[:8]) or "none")
                     + ("" if r.get("items") else "None of them has an erratum yet, or the erratum does not name them. ") + (r.get("note") or "")).strip()
        r["words"] = []
    return r


def plain_spec(q, exact=False):
    """Plain mode: the cleaned line as it is, as words for the site's own search. Only an ID is kept whole, and what
    the user typed in quotes or with a minus stays a phrase or an exclusion; nothing is cut, expanded or reordered."""
    if ID_CVE.fullmatch(q) or ID_ERR.fullmatch(q) or ID_JIRA.fullmatch(q.upper()) or re.fullmatch(r"\d{5,9}", q):
        return {"text": q, "phrases": [q], "words": [], "minus": [], "id": True}
    if exact:
        return {"text": q, "phrases": [plain(q)], "words": [], "minus": [], "id": False}
    phrases = [plain(x) for x in re.findall(r'"([^"]{2,80})"', q)]
    rest = re.sub(r'"[^"]*"', " ", q)
    minus = re.findall(r"(?:^|\s)-([\w.]{2,40})", rest)
    rest = re.sub(r"(?:^|\s)-[\w.]{2,40}", " ", rest)
    return {"text": q, "phrases": [x for x in phrases if x], "words": plain(rest).split(), "minus": minus, "id": False}


def plainly(fn):
    """A source in plain mode: one search of the cleaned line, the site's own order, no second try."""
    def run(q, product, exact, opts):
        s = plain_spec(q, exact)
        r = fn(s, product, dict(opts, plain=True))
        if "error" not in r:
            r["words"] = s["phrases"] + s["words"]
            r["how"], r["read"] = "", ""
        return r
    return run


PLAIN = {
    "knowledge": plainly(lambda s, p, o: portal(s, ["Solution", "Article"], p, o, "Knowledge")),
    "suggest": lambda q, p, e, o: suggest(q, p, e, dict(o, plain=True)),
    "jira": plainly(jira),
    "bugzilla": plainly(bugzilla),
    "upstream": plainly(upstream),
    "confluence": plainly(confluence),
    "errata": plainly(lambda s, p, o: portal(s, ["Errata"], p, o, "Errata")),
    "cve": plainly(lambda s, p, o: cve(s, o)),
    "docs": plainly(lambda s, p, o: portal(s, ["Documentation"], p, o, "Documentation")),
}


ERRATA_TEXT = laddered("errata", lambda s, p, o: portal(s, ["Errata"], p, o, "Errata"))

PKG_RX = re.compile(r"^(.+)-([^-]+)-([^-]+)\.([^.]+)\.rpm$")                # name-version-release.arch.rpm
PKG_SIDE = re.compile(r"(?i)extended update|update services|\bAUS\b|\bTUS\b|\bE4S\b|extended life|beta|\bSAP\b|ARM|Power|IBM z|s390|aarch64|ppc64")
PKG_LINES = 10                                                              # release lines shown per package


def pkg_family(variant):
    """Red Hat Satellite Capsule -> Satellite Capsule; Red Hat Enterprise Linux for x86_64 -> RHEL."""
    v = re.sub(r"^Red Hat\s+", "", str(variant)).replace("Enterprise Linux", "RHEL").replace("Extended Update Support", "EUS")
    return re.sub(r"\s+for x86_64$", "", v).strip()


def pkg_side(variant):
    """A variant that is counted, not listed: another architecture, or one of RHEL's many update-service and long-life
    streams. A product's own EUS stream (Satellite 6.16 EUS) is listed: its newest builds are only there."""
    if re.search(r"(?i)ARM|Power|IBM z|s390|aarch64|ppc64|beta", variant):
        return True
    return "Enterprise Linux" in variant and (" - " in variant or PKG_SIDE.search(variant) is not None)


def vkey(v):
    return [int(t) for t in re.findall(r"\d+", str(v))[:4]]


def packages(q, product, exact, opts):
    """Red Hat's package records (the Customer Portal search, kind Packages): a package name gives its builds, grouped by
    package and then by product, release and RHEL base, the newest build of each. One request; each build links to its
    page in the Package Browser, where the portal lists its repositories and files."""
    f = plain_spec(q, exact)
    words = f["phrases"] + f["words"]
    raw = " ".join(str(q).split())
    name = raw.split(" ")[0] if raw else ""
    by_name = bool(name) and len(raw.split(" ")) == 1 and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]+", name) is not None
    base = [("fq", 'documentKind:"Packages"'), ("fl", "allTitle,abstract,view_uri,lastModifiedDate,portal_product_filter")]
    if opts.get("days"):
        base.append(("fq", "lastModifiedDate:[NOW-%dDAYS TO *]" % opts["days"]))
    tok, note = access_token()

    def fetch(params):
        code, body = http(API + "?" + urllib.parse.urlencode(params), {"Authorization": "Bearer " + tok}) if tok else (0, b"")
        if not tok or code != 200:
            code, body = http(HYDRA + "?" + urllib.parse.urlencode(params), search_key())
        if code == 401:
            return None, NEEDS_KEY
        if code != 200:
            return None, "Packages search answered %s" % (code or body.decode("utf-8", "replace")[:100])
        try:
            return json.loads(body).get("response") or {}, ""
        except ValueError:
            return None, "Packages search gave an answer that could not be read"

    r, err, how = None, "", ""
    if by_name:                                          # a package name: every build whose file name starts with it, newest first
        esc = re.sub(r'([+\-&|!(){}\[\]^"~*?:\\/])', r"\\\1", name)
        r, err = fetch([("q", "allTitle:%s*" % esc), ("rows", 200), ("start", opts["page"] * 200), ("sort", "lastModifiedDate desc")] + base)
        how = "packages whose name starts with %s" % name
    if not by_name or (r is not None and not r.get("docs")):
        r, err = fetch([("q", q_portal(f)), ("rows", 100), ("start", opts["page"] * 100)] + base)
        how = "packages whose name or description holds these words"
    if r is None:
        return {"error": err}
    v = opts.get("ver")
    mine_fam, mine_ver = (FAM_WORD.get(v["product"], ""), mine_of(v)) if v else ("", "")
    pk = {}
    for d in r.get("docs") or []:
        m = PKG_RX.match(str(d.get("allTitle") or ""))
        if not m:
            continue
        nm, build, arch = m.group(1), m.group(2) + "-" + m.group(3), m.group(4)
        dist = (re.search(r"\.(el\d+[a-z]*)", m.group(3)) or [0, ""])[1]
        e = pk.setdefault(nm, {"desc": " ".join(str(d.get("abstract") or "").split()), "lines": {}, "side": set(), "url": d.get("view_uri") or "", "date": str(d.get("lastModifiedDate") or "")[:10]})
        for pf in d.get("portal_product_filter") or []:
            p = str(pf).split("|")
            if len(p) < 4:
                continue
            if product and p[0] != product:
                continue
            if pkg_side(p[1]):                            # RHEL update-service and long-life streams, other architectures: counted, not listed
                e["side"].add((p[1], p[2]))
                continue
            key = (pkg_family(p[1]), p[2], dist)
            ln = e["lines"].get(key)
            if ln is None:                               # newest first: the first build seen for a line is its newest
                e["lines"][key] = {"build": build, "arch": {arch}, "date": str(d.get("lastModifiedDate") or "")[:10], "url": d.get("view_uri") or ""}
            elif ln["build"] == build:
                ln["arch"].add(arch)
    items = []
    order = sorted(pk, key=lambda n: (n != name, not n.startswith(name), len(n), n)) if by_name else list(pk)
    for nm in order:
        e = pk[nm]
        if not e["lines"] and not e["side"]:
            continue
        def mine(k):
            return bool(mine_fam) and (mine_fam in k[0] or (mine_fam == "Enterprise Linux" and k[0].startswith("RHEL"))) and (k[1] == mine_ver or k[1].startswith(mine_ver + "."))
        keys_ = sorted(e["lines"], key=lambda k: (not mine(k), not vkey(k[1]), [-x for x in vkey(k[1])], k[0], k[2]))
        rows = [[" ".join(x for x in (k[0], k[1]) if x), k[2], e["lines"][k]["build"], ", ".join(sorted(e["lines"][k]["arch"])), e["lines"][k]["date"], e["lines"][k]["url"], mine(k)] for k in keys_]
        items.append({"title": nm, "url": e["url"], "snippet": e["desc"][:320], "text": e["desc"][:2000], "ids": [],
                      "meta": " · ".join(x for x in ("Package", "%d release line%s" % (len(rows), "" if len(rows) == 1 else "s"), "newest " + e["date"],
                                                          ("also in %d other variant%s (update services, long-life, other architectures)" % (len(e["side"]), "" if len(e["side"]) == 1 else "s")) if e["side"] else "") if x),
                      "rows": rows[:PKG_LINES], "rows_more": max(0, len(rows) - PKG_LINES),
                      "vnote": ("has a build for %s" % v["text"]) if v and any(x[6] for x in rows) else ""})
    got = len(r.get("docs") or [])
    return {"items": items[:ROWS], "total": int(r.get("numFound") or 0), "unit": "builds", "auth": "signed in as you" if tok else "public results",
            "note": " ".join(x for x in (note, "Each line is the newest build for that release, among the newest %d builds found. A build opens its Package Browser page, which lists its repositories and files." % got if items else "") if x),
            "has_more": False, "words": [name] if by_name else words, "how": how, "read": "",
            "more": "https://access.redhat.com/downloads/content/package-browser"}


SOURCES = {
    "saved": ("Your saved items", lambda q, p, e, o: search_saved(plain(" ".join(forms(q, e)[0]["phrases"] + forms(q, e)[0]["words"])))),
    "knowledge": ("Knowledge articles and solutions", laddered("knowledge", lambda s, p, o: portal(s, ["Solution", "Article"], p, o, "Knowledge"), whole=True, fuse=True, names=True)),
    "suggest": ("Suggested by Red Hat", lambda q, p, e, o: suggest(q, p, e, o)),
    "jira": ("Jira", laddered("jira", jira, fuse=True)),
    "bugzilla": ("Bugzilla", laddered("bugzilla", bugzilla)),
    "upstream": ("Upstream (Foreman, Katello, Pulp, Candlepin)", laddered("upstream", upstream, False)),
    "confluence": ("Confluence", laddered("confluence", confluence, False)),
    "cases": ("Cases (Lightning)", lambda q, p, e, o: cases(shown(forms(q, e)[0]))),
    "errata": ("Errata", errata),
    "cve": ("CVEs", laddered("cve", lambda s, p, o: cve(s, o), False)),
    "docs": ("Product documentation", laddered("docs", lambda s, p, o: portal(s, ["Documentation"], p, o, "Documentation"))),
    "packages": ("Packages", packages),
    "source": ("Source code (Foreman, Katello, foremanctl)", source_code),
}

PAGE = r"""<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>rhfind</title><style>
*{box-sizing:border-box}body{margin:0;font-family:"Red Hat Text","Liberation Sans",Arial,Helvetica,sans-serif;font-size:14px;color:#151515;background:#f2f2f2}
a{color:#0066cc;text-decoration:none}a:hover{text-decoration:underline}
.top{background:#151515;color:#fff;padding:12px 22px;display:flex;gap:14px;align-items:center;flex-wrap:wrap}.logo{font-weight:700;font-size:17px}.logo span{color:#ee0000}
.qw{flex:1;min-width:280px;position:relative;display:flex}.top textarea{background:#fff;color:#151515;flex:1;min-width:0;width:100%;padding:9px 12px;border-radius:6px;border:0;font-size:15px;font-family:inherit;resize:none;line-height:1.35;max-height:170px}
.top textarea.fold{height:38px!important;line-height:38px;padding-top:0;padding-bottom:0;white-space:nowrap;overflow:hidden}
.top .foldb{cursor:pointer;position:absolute;right:0;top:2px;bottom:2px;display:flex;align-items:center;padding:0 8px 0 36px;border-radius:0 6px 6px 0;background:linear-gradient(90deg,rgba(255,255,255,0),#fff 40%)}.foldb span{padding:2px 9px;border-radius:9px;background:#e7e7e7;color:#151515;font-size:11px;white-space:nowrap}
.top>button{padding:9px 16px;border:0;border-radius:6px;background:#ee0000;color:#fff;font-size:14px;cursor:pointer}
.tabs{display:flex;gap:4px;align-items:center}.tabs a{color:#d2d2d2;font-size:13.5px;padding:6px 10px;border-radius:6px}.tabs a:hover{background:#2b2b2b;text-decoration:none}.tabs a.on{background:#3c3f42;color:#fff}
.badge{display:inline-block;background:#e3a008;color:#151515;font-size:11px;font-weight:700;border-radius:9px;padding:0 6px;margin-left:4px}.badge:empty{display:none}
.bar{padding:7px 22px;background:#fff;border-bottom:1px solid #d2d2d2;display:flex;gap:14px;align-items:center;flex-wrap:wrap;font-size:13px}.bar label{cursor:pointer;white-space:nowrap}
.pb{margin-left:auto;font-size:12.5px}.pb:empty{display:none}
.sel,#ver{padding:3px 9px;border:1px solid #b8bbbe;border-radius:5px;background:#fff;font-size:12.5px;font-family:inherit}.sel{cursor:pointer}
.srcw{position:relative}.pop{display:none;position:absolute;left:0;top:100%;background:#fff;border:1px solid #b8bbbe;border-radius:6px;padding:8px 12px;box-shadow:0 4px 14px rgba(0,0,0,.15);z-index:20;margin-top:4px;min-width:300px}.pop.on{display:block}.pop label{display:block;padding:3px 0}
mark{background:#fff3b0;padding:0 1px;border-radius:2px}
.srcn{font-size:11px;padding:1px 7px;border-radius:9px;background:#e7e7e7;min-width:72px;text-align:center;white-space:nowrap}
.chip{display:inline-block;padding:2px 9px;border-radius:11px;background:#e7e7e7;color:#151515;font-size:12px;cursor:pointer;margin:2px 3px 2px 0;border:0;font-family:inherit}
.chip:hover{background:#d2d2d2}.chip.on{background:#0066cc;color:#fff}.chip.ph{display:none}.k-cve{background:#fce3e3}.k-erratum,.k-errata{background:#e2f0ff}.k-jira{background:#eae6fb}.k-kcs,.k-knowledge{background:#e4f5e8}.k-suggest{background:#fde2ef}.k-bugzilla{background:#fdf0d5}.k-upstream{background:#e0f3f3}.k-docs{background:#f0eadf}.k-packages{background:#e0f1f1}.pk{border-collapse:collapse;width:100%;font-size:12.5px;margin:5px 0 2px}.pk th{text-align:left;font-weight:600;opacity:.7;border-bottom:1px solid #d2d2d2;padding:2px 6px 2px 0}.pk td{padding:3px 6px 3px 0;border-bottom:1px solid #eee;vertical-align:top}.pk td.b a{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12px}.pk tr.mine td{font-weight:600}.pk .dim{white-space:nowrap}.k-confluence{background:#e6eefb}
.sbar{background:#fff;border:1px solid #d2d2d2;border-left:4px solid #0066cc;border-radius:8px;padding:8px 14px;margin:12px 22px 0}.sl{margin:3px 0;line-height:1.6}
.lab{display:inline-block;min-width:96px;font-size:11px;text-transform:uppercase;letter-spacing:.05em;color:#6a6e73}
.sq{font-family:"Red Hat Mono",Menlo,Consolas,monospace;font-size:13px;background:#f3f3f3;padding:2px 7px;border-radius:4px;word-break:break-word}
.vchip{background:#e4f5e8;color:#1e6b34;padding:1px 8px;border-radius:10px;font-weight:600}
.best{background:#fff;border:1px solid #d2d2d2;border-radius:8px;margin:12px 22px 0;padding:6px 14px}.best:empty{display:none}.bh{font-weight:700;padding:4px 0 6px}
.bi{padding:5px 0;border-top:1px solid #f0f0f0;display:flex;gap:6px;align-items:baseline;flex-wrap:wrap}.bi a.bt{font-weight:600}
.wrap{padding:14px 22px;display:flex;gap:14px;align-items:flex-start}.col{flex:1 1 0;min-width:0;display:flex;flex-direction:column;gap:14px}
.arc{display:none;gap:3px;margin-left:auto;align-items:center}.arc button{border:1px solid #c7c7c7;background:none;color:inherit;border-radius:4px;padding:0 6px;font-size:12px;line-height:18px;cursor:pointer}.grip{cursor:grab;opacity:.55;padding:0 3px}
body.arr .arc{display:inline-flex}body.arr .ch[draggable]{cursor:grab}.card.fold>:not(.ch){display:none}.card.fold .ch{border-bottom:0}.card.drop{outline:2px dashed #0066cc;outline-offset:2px}
.card{background:#fff;border:1px solid #d2d2d2;border-radius:8px;overflow:hidden;min-width:0}.ch{padding:9px 14px;border-bottom:1px solid #e7e7e7;display:flex;justify-content:space-between;gap:10px;align-items:baseline}
.ch b{font-size:14px}.dim{color:#6a6e73;font-size:12px}.it{padding:8px 14px;border-bottom:1px solid #f0f0f0}.it.hid{display:none}.it .t{font-weight:600;line-height:1.35}.it .m{color:#6a6e73;font-size:12px;margin:3px 0}
.it .t>a:visited,.bi a.bt:visited{color:#6b3fa0}
.it .s{font-size:13px;line-height:1.45;color:#3c3f42;display:-webkit-box;-webkit-line-clamp:3;-webkit-box-orient:vertical;overflow:hidden;cursor:pointer}.it .s.open{display:block}
.note{padding:6px 14px;background:#fff8e6;border-bottom:1px solid #f0e3bd;font-size:12px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;cursor:pointer}.note.open{white-space:normal}
.foot{padding:7px 14px;font-size:12.5px}.rel{margin-top:3px;font-size:12.5px}.rel:empty{display:none}.rt{float:right;margin-left:10px;font-weight:400;font-size:12px;white-space:nowrap}
.web{float:right;margin-left:14px}.nm{margin-left:2px}.fchip{display:inline-block;padding:1px 9px;border-radius:11px;background:#fff;border:1px solid #d2d2d2;color:#6a6e73;font-size:12px;margin:2px 3px 2px 0;font-family:inherit;cursor:pointer}span.fchip{cursor:default}.fchip.err{color:#a30000;border-color:#e6b3b3}
.mt,.st,.agree{display:inline-block;font-size:11px;font-weight:600;padding:0 7px;border-radius:9px;margin-right:6px;line-height:17px}
.agree{background:#fde2ef;color:#8a1f52}.mt.m3{background:#d1f0da;color:#1e6b34}.mt.m2{background:#e2f0ff;color:#004d99}.mt.m1{background:#efefef;color:#6a6e73}
.st-ok{background:#d1f0da;color:#1e6b34}.st-no{background:#e7e7e7;color:#6a6e73}.st-wip{background:#e2f0ff;color:#004d99}.st-open{background:#fff1d6;color:#8a5a00}
.sev-critical{background:#a30000;color:#fff}.sev-important{background:#f9d3d3;color:#7d0000}.sev-moderate{background:#fff1d6;color:#8a5a00}.sev-low{background:#e7e7e7;color:#555}
.star{border:0;background:none;cursor:pointer;font-size:17px;line-height:1;color:#8a8d90;padding:0 6px 0 0;font-family:inherit}.star.on{color:#e3a008}.star:hover{color:#e3a008}
.quiet{margin:0 22px 22px;background:#fff;border:1px solid #d2d2d2;border-radius:8px;padding:4px 14px}.quiet:empty{display:none}.ql{padding:5px 0;font-size:12.5px;border-bottom:1px solid #f0f0f0}.ql:last-child{border:0}.ql.err{color:#a30000}
.vn{font-weight:600;color:#6a6e73}.vn.yes{color:#1e6b34}.vn.no{color:#a30000}.vn.warn{color:#8a5a00}
.sv{max-width:1000px;margin:18px auto;background:#fff;border:1px solid #d2d2d2;border-radius:8px;padding:16px 20px}.sv input[type=text],.sv textarea{width:100%;padding:7px 9px;border:1px solid #b8bbbe;border-radius:6px;font-size:13.5px;font-family:inherit}
.sv .row{padding:10px 0;border-bottom:1px solid #f0f0f0}.sv .row:last-child{border:0}.sv .tools{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin:10px 0}.sv .btn{padding:5px 11px;border:1px solid #b8bbbe;border-radius:6px;background:#fff;font-size:13px;cursor:pointer;font-family:inherit}
.sv .btn.p{background:#0066cc;border-color:#0066cc;color:#fff}.sv h4{margin:16px 0 2px;font-size:12px;letter-spacing:.06em;text-transform:uppercase;color:#6a6e73}.sv .nt{white-space:pre-wrap;font-size:13px;color:#3c3f42;margin-top:3px}
.rc{display:block;width:100%;text-align:left;background:none;border:0;border-bottom:1px solid #f0f0f0;padding:8px 0;cursor:pointer;font-family:inherit;font-size:13px}.rc:hover{background:#f7f9fc}
.keys{max-width:760px;margin:20px auto;background:#fff;border:1px solid #d2d2d2;border-radius:8px;padding:18px 22px}.keys input{width:100%;padding:8px 10px;border:1px solid #b8bbbe;border-radius:6px;font-size:14px;margin:4px 0 2px}
.keys h3{margin:16px 0 2px;font-size:14px}.kh{font-size:12.5px;margin:4px 0 0}.kh .ok{color:#1e4f18}.kh .bad{color:#a30000}.keys button{padding:8px 16px;border:0;border-radius:6px;background:#0066cc;color:#fff;font-size:14px;cursor:pointer;margin-top:14px}.ok{color:#1e6b34}.hello{max-width:760px;margin:26px auto;color:#3c3f42;line-height:1.55;padding:0 22px}
@media(max-width:640px){.top{padding:10px 12px;gap:8px}.qw{flex-basis:100%;min-width:0}.wrap{padding:10px}.bar{padding-left:10px;padding-right:10px}.sbar,.best,.quiet{margin-left:10px;margin-right:10px}.lab{display:block;min-width:0}.pop{min-width:260px}}
@THEMES@</style><script>try{var _t=JSON.parse(localStorage.getItem("rhfind.theme")||'"light"');if(_t==="dark"||_t==="neon")document.documentElement.setAttribute("data-theme",_t)}catch(e){}</script></head><body>
<form class="top" id="f"><span class="logo">rh<span>find</span></span><span class="qw"><textarea id="q" rows="1" placeholder='Paste an error, a log line or a traceback; or type words, "a phrase", -aword, a CVE, an erratum, a bug key or an article number' autofocus></textarea><span class="foldb" id="foldb" role="button" style="display:none" title="show the whole paste"></span></span>
<button>Search</button><nav class="tabs"><a href="#" id="tl" class="on">Results</a><a href="#" id="sl" title="your saved results">Saved<span class="badge" id="sbadge" title="saved items that match this search"></span></a><a href="#" id="rl">Recent</a><a href="#" id="kl">Keys</a><a href="#" id="ql" title="stop rhfind on this machine">Quit</a></nav></form>
<div class="bar"><label><input type="checkbox" id="exact"> exact phrase</label><label><input type="checkbox" id="newest"> newest first</label><select id="since" class="sel" title="Only results updated in this time, on every site"><option value="">any date</option><option value="30">past month</option><option value="365">past year</option><option value="730">past 2 years</option><option value="1825">past 5 years</option></select><select id="bstat" class="sel" title="Jira and Bugzilla: which issues and bugs to show"><option value="">bugs: any status</option><option value="open">bugs: open</option><option value="fixed">bugs: fixed</option><option value="nofix">bugs: hide closed without a fix</option></select><input id="ver" size="22" placeholder="version, e.g. 6.15, RHEL 9.4, OCP 4.14" title="The release you are working on. Results then say whether a fix or a page is for it. Left empty, rhfind reads it from the paste when the paste names one."><span class="srcw"><button type="button" class="sel" id="srcb"></button><span class="pop" id="srcp"></span></span><a href="#" id="model" title="tuned (the default): rhfind shortens the line, searches knowledge articles in several forms and merges the answers by rank, tries other forms on the other sites when nothing comes back, and picks best matches. plain: the cleaned line goes once to each site, and each site's own order is shown. This browser remembers it.">search: tuned</a><a href="#" id="themel" title="light, dark or neon; this browser remembers it">theme</a><a href="#" id="widel" title="more, narrower columns of cards on a large screen; this browser remembers it">wide: off</a><a href="#" id="arrl" title="on: move cards with the arrows or by dragging their title bar, and fold the ones you do not need. Off: the standard order. This browser remembers your order.">arrange cards: off</a><a href="#" id="arrr" title="the standard order again, nothing folded">reset order</a><span class="pb" id="prodbar"></span></div>
<div id="vs"><div id="said"></div><div class="best" id="best"></div><div id="main"></div><div class="quiet" id="quiet"></div></div><div id="vp" style="display:none"></div>
<script>
var T='@TOKEN@',PUB='@PUBLIC@',S=@SOURCES@,STOP=@STOP@,product='',SAVED={},HITS={},ITEMS={},WORDS={},HAS={},BEST={},PAGES={},FOUND={},ON=[],SEARCHED='',Q='',SAID=0,SHOW=4,ORDER=Object.keys(S),$=function(i){return document.getElementById(i)};
var SHORT={knowledge:'Article',suggest:'Suggested',jira:'Jira',bugzilla:'Bugzilla',upstream:'Upstream',confluence:'Confluence',errata:'Erratum',cve:'CVE',docs:'Docs',packages:'Package',source:'Code'},PL={knowledge:'Articles',suggest:'Suggested',jira:'Jira',bugzilla:'Bugzilla',upstream:'Upstream',confluence:'Confluence',errata:'Errata',cve:'CVEs',docs:'Docs',cases:'Cases',packages:'Packages',source:'Code'},STOPS={};STOP.forEach(function(w){STOPS[w]=1});
function E(s){return String(s==null?'':s).replace(/[&<>"]/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]})}
function ls(k,d){try{var v=localStorage.getItem(k);return v===null?d:JSON.parse(v)}catch(e){return d}}
function lss(k,v){try{localStorage.setItem(k,JSON.stringify(v))}catch(e){}}
function sapi(d){return fetch('api/saved',{method:'POST',headers:{'X-Rhfind':T,'Content-Type':'application/json'},body:JSON.stringify(d)}).then(function(r){return r.json()})}
function loadSaved(){return fetch('api/saved').then(function(r){return r.json()}).then(function(j){SAVED={};(j.items||[]).forEach(function(x){SAVED[x.url]=x});return j})}
/* sources: one drop-down, remembered in this browser */
var OFF=ls('rhfind.off',[]).filter(function(k){return S[k]});
$('srcp').innerHTML=ORDER.map(function(k){return '<label><input type="checkbox" class="src" value="'+k+'"'+(OFF.indexOf(k)<0?' checked':'')+'> '+E(S[k])+'</label>'}).join('');
function srcs(){var on=ORDER.filter(function(k){return OFF.indexOf(k)<0});$('srcb').textContent='Sources: '+(on.length===ORDER.length?'all '+on.length:on.length+' of '+ORDER.length)+' ▾';return on}
srcs();$('srcb').onclick=function(e){e.stopPropagation();$('srcp').classList.toggle('on')};
$('srcp').onchange=function(){OFF=[].filter.call(document.querySelectorAll('.src'),function(c){return !c.checked}).map(function(c){return c.value});lss('rhfind.off',OFF);srcs()};
/* themes: light (as written), dark and neon; the choice stays in this browser */
var Theme={list:['light','dark','neon'],cur:function(){return document.documentElement.getAttribute('data-theme')||'light'},
 set:function(t){if(t==='light')document.documentElement.removeAttribute('data-theme');else document.documentElement.setAttribute('data-theme',t);lss('rhfind.theme',t);$('themel').textContent='theme: '+t},
 cycle:function(){var l=this.list;this.set(l[(l.indexOf(this.cur())+1)%l.length])}};
$('themel').textContent='theme: '+Theme.cur();
var MODE=ls('rhfind.search','tuned')==='plain'?'plain':'tuned';$('model').textContent='search: '+MODE;$('model').onclick=function(e){e.preventDefault();MODE=MODE==='plain'?'tuned':'plain';lss('rhfind.search',MODE);$('model').textContent='search: '+MODE;if(Q)run()};$('themel').onclick=function(e){e.preventDefault();Theme.cycle()};
/* wide screen and arranged cards: both off unless switched on; the order and the folded cards are kept by this browser */
var WIDE=ls('rhfind.wide',false)===true,ARR=ls('rhfind.arrange',false)===true,AORD=ls('rhfind.order',[]),FOLD=ls('rhfind.fold',[]),DRAG='';
function lay(){$('widel').textContent='wide: '+(WIDE?'on':'off');$('arrl').textContent='arrange cards: '+(ARR?'on':'off');$('arrr').style.display=ARR?'':'none';document.body.classList.toggle('arr',ARR);
 document.querySelectorAll('.card .ch').forEach(function(h){if(ARR)h.setAttribute('draggable','true');else h.removeAttribute('draggable')})}
function order(){if(!ARR)return ORDER;var o=AORD.filter(function(k){return ORDER.indexOf(k)>=0});ORDER.forEach(function(k){if(o.indexOf(k)<0)o.push(k)});return o}
function folds(){document.querySelectorAll('.card').forEach(function(c){var f=ARR&&FOLD.indexOf(c.id.slice(2))>=0;c.classList.toggle('fold',f);var b=c.querySelector('[data-a=fold]');if(b)b.innerHTML=f?'&#9656;':'&#9662;'})}
function place(k,t,after){if(k===t)return;var o=order().slice();o.splice(o.indexOf(k),1);o.splice(o.indexOf(t)+(after?1:0),0,k);AORD=o;lss('rhfind.order',AORD);pack()}
function step(k,d){var vis=order().filter(function(x){return $('c-'+x)}),i=vis.indexOf(k),j=i+d;if(i<0||j<0||j>=vis.length)return;place(k,vis[j],d>0)}
$('widel').onclick=function(e){e.preventDefault();WIDE=!WIDE;lss('rhfind.wide',WIDE);lay();pack()};
$('arrl').onclick=function(e){e.preventDefault();ARR=!ARR;lss('rhfind.arrange',ARR);lay();pack()};
$('arrr').onclick=function(e){e.preventDefault();AORD=[];FOLD=[];lss('rhfind.order',AORD);lss('rhfind.fold',FOLD);pack()};
document.addEventListener('click',function(e){var b=e.target.closest&&e.target.closest('.arc [data-a]');if(!b||!ARR)return;e.preventDefault();var k=b.getAttribute('data-k'),a=b.getAttribute('data-a');
 if(a==='up')step(k,-1);else if(a==='down')step(k,1);else{var i=FOLD.indexOf(k);if(i<0)FOLD.push(k);else FOLD.splice(i,1);lss('rhfind.fold',FOLD);folds();pack()}});
document.addEventListener('dragstart',function(e){var h=e.target.closest&&e.target.closest('.ch');if(!h||!ARR)return;DRAG=h.parentNode.id.slice(2);try{e.dataTransfer.setData('text/plain',DRAG);e.dataTransfer.effectAllowed='move'}catch(x){}});
document.addEventListener('dragover',function(e){var c=DRAG&&e.target.closest&&e.target.closest('.card');if(!c)return;e.preventDefault();document.querySelectorAll('.card.drop').forEach(function(x){if(x!==c)x.classList.remove('drop')});c.classList.add('drop')});
document.addEventListener('drop',function(e){var c=DRAG&&e.target.closest&&e.target.closest('.card');document.querySelectorAll('.card.drop').forEach(function(x){x.classList.remove('drop')});if(!c)return;e.preventDefault();var r=c.getBoundingClientRect();place(DRAG,c.id.slice(2),e.clientY>r.top+r.height/2);DRAG=''});
document.addEventListener('dragend',function(){DRAG='';document.querySelectorAll('.card.drop').forEach(function(x){x.classList.remove('drop')})});
lay();
/* how a result relates to what was searched */
function terms(words){return termsW(words).map(function(e){return e.t})}
function rq(t){return t.replace(/[.*+?^${}()|[\]\\]/g,'\\$&')}
function has(text,t){return t.indexOf(' ')>=0?text.indexOf(t)>=0:new RegExp('(^|[^a-z0-9])'+rq(t)).test(text)}
function hl(text,words){var t=E(text);terms(words).sort(function(a,b){return b.length-a.length}).forEach(function(w){t=t.replace(new RegExp('(^|[^A-Za-z0-9&])('+rq(E(w))+')(?![^<]*>)','gi'),'$1<mark>$2</mark>')});return t}
function weight(o){return o.indexOf(' ')>=0||/\d|_|\w\.\w|::|[a-z][A-Z]/.test(o)||(/^[A-Z]{3,}$/.test(o))?3:/\w-\w/.test(o)||o.length>=8?2:1}
function termsW(words){var seen={},out=[];(words||[]).forEach(function(w){w=String(w).replace(/\s+/g,' ').trim();var lw=w.toLowerCase();if(!w||seen[lw]||(w.indexOf(' ')<0&&(STOPS[lw]||(lw.length<3&&!/^\d+$/.test(lw)))))return;seen[lw]=1;out.push({t:lw,o:w,w:weight(w)})});return out}
function match(x,words){var ts=termsW(words),n=ts.length;if(!n)return {s:0,tag:'',c:''};
 var ti=String(x.title||'').toLowerCase().replace(/\s+/g,' '),al=ti+' '+String(x.text||x.snippet||'').toLowerCase().replace(/\s+/g,' '),tot=0,got=0,nT=0,nA=0,ph=0,top=Math.max.apply(null,ts.map(function(e){return e.w}));
 ts.forEach(function(e){tot+=e.w;if(has(ti,e.t))nT++;if(has(al,e.t)){nA++;got+=e.w;e.f=1;if(e.t.split(' ').length>=3)ph=1}});
 var keys=ts.filter(function(e){return e.w===top}),miss=keys.filter(function(e){return !e.f}),r=got/tot,seq=(words||[]).filter(function(w){return String(w).indexOf(' ')<0}).map(function(w){return String(w).toLowerCase()}).filter(function(w){return !STOPS[w]&&w.length>2}),run=seq.length<3;
 for(var i=0;!run&&i+2<seq.length;i++)run=new RegExp('(^|[^a-z0-9])'+rq(seq[i])+'(?:\\W+\\w{1,3})?\\W+'+rq(seq[i+1])+'(?:\\W+\\w{1,3})?\\W+'+rq(seq[i+2])).test(al);   /* three searched words in a row: it describes this, not just mentions the words */
 if(ph)return {s:4,tag:'exact phrase',c:'m3',run:1};if(nT===n)return {s:3,tag:n>1?'all words in title':'in title',c:'m3',run:1};if(nA===n)return {s:2.9,tag:'all words',c:'m2',run:1};
 if(!String(x.text||'').trim()){var c=1+nA/n;return {s:c,run:1,tag:miss.length&&top>1?'missing '+miss.slice(0,2).map(function(e){return e.o}).join(', '):nA+' of '+n+' words',c:c>=1.5?'m2':'m1'}}   /* only a title to go on (Bugzilla): count words */
 if(!miss.length&&top>1)return {s:2+0.8*r,run:run||2+0.8*r>=2.5,seq:run,tag:'has '+keys.slice(0,3).map(function(e){return e.o}).join(', '),c:'m2'};
 if(top>1)return {s:1+0.45*r,tag:'missing '+miss.slice(0,2).map(function(e){return e.o}).join(', '),c:'m1'};
 return {s:1+0.45*r,tag:nA+' of '+n+' words',c:'m1'}}
/* the sentence of a result's own text that holds the most of what was searched */
function bit(x,words){var src=String(x.text||x.snippet||''),ts=termsW(words);if(!src||!ts.length)return x.snippet||'';
 var ss=src.split(/(?<=[.!?:])\s+(?=[A-Z0-9"'(])/),best=-1,bi=0;ss.forEach(function(sn,i){var l=sn.toLowerCase(),v=0;ts.forEach(function(e){if(has(l,e.t))v+=e.w});if(v>best){best=v;bi=i}});
 if(best<=0)return x.snippet||src.slice(0,320);var out=ss[bi];if(bi+1<ss.length&&out.length<140)out+=' '+ss[bi+1];return (bi>0?'\u2026 ':'')+(out.length>340?out.slice(0,340)+'\u2026':out)}
function stc(s){s=String(s||'').toLowerCase();return /won.?t|notabug|not a bug|duplicate|cannot reproduce|cantfix|insufficient|obsolete|rejected|deferred|\beol\b|migrated|declined/.test(s)?'st-no':/done|errata|currentrelease|nextrelease|verified|release_pending|resolved|fixed|merged|closed/.test(s)?'st-ok':/post|modified|on_qa|progress|review|assigned|ready|testing|\bdev/.test(s)?'st-wip':'st-open'}
function pills(x){return (x.state?'<span class="st '+stc(x.state)+'" title="status">'+E(x.state)+'</span>':'')+(x.sev?'<span class="st sev-'+E(String(x.sev).toLowerCase())+'" title="severity">'+E(x.sev)+'</span>':'')}
function vn(x,sep){var v=x.vnote||'';return v?(sep?' &middot; ':'')+'<span class="vn'+(/your release|should already be in it|so already in/.test(v)?' yes':/later than|so not yet in/.test(v)?' no':/no fix version|check which update/.test(v)?' warn':'')+'">'+E(v)+'</span>':''}
function star(k,i){var x=ITEMS[k][i];if(!x.url)return '';var on=!!SAVED[x.url];return '<button class="star'+(on?' on':'')+'" data-s="'+k+':'+i+'" title="'+(on?'saved; press to take it off your list':'save for later')+'">'+(on?'★':'☆')+'</button>'}
function chips(ids){return (ids||[]).map(function(x){return '<button class="chip k-'+x.kind+'" data-q="'+E(x.id)+'" title="search for this">'+E(x.id)+'</button>'}).join('')}
function card(k){return '<div class="card" id="c-'+k+'"><div class="ch"'+(ARR?' draggable="true"':'')+'><b>'+E(S[k])+'</b><span class="arc"><span class="grip" title="drag to move">&#10303;</span><button type="button" data-a="up" data-k="'+k+'" title="move earlier">&#8593;</button><button type="button" data-a="down" data-k="'+k+'" title="move later">&#8595;</button><button type="button" data-a="fold" data-k="'+k+'" title="fold or unfold">&#9662;</button></span><span class="dim" id="h-'+k+'">searching...</span></div><div id="b-'+k+'"></div></div>'}
function row(k,x,i,words,hide){var m=match(x,words);x._m=m;
 return '<div class="it'+(hide?' hid':'')+'"><div class="t"><span class="rt">'+(x.related?'<a href="#" class="relbtn" data-r="'+E(x.related)+'" title="show what it links to">links</a><span class="dot"> &middot; </span>':'')+'<a href="#" class="cp" data-c="'+k+':'+i+'" title="copy the title and the link, to paste into a case">copy</a></span>'+star(k,i)+'<a target="_blank" rel="noopener" href="'+E(x.url)+'">'+hl(x.title,words)+'</a></div>'+
  '<div class="m">'+(m.tag?'<span class="mt '+m.c+'" title="how much of what was searched this result contains">'+m.tag+'</span>':'')+pills(x)+E(x.meta||'')+vn(x,!!x.meta)+'</div>'+
  (x.snippet||x.text?'<div class="s" data-c="'+k+':'+i+'" title="click to read it all">'+hl(bit(x,words),words)+'</div>':'')+
  (x.rows&&x.rows.length?'<table class="pk"><tr><th>Release</th><th>Base</th><th>Newest build</th><th>Arch</th><th>Published</th></tr>'+x.rows.map(function(r){return '<tr'+(r[6]?' class="mine" title="your release"':'')+'><td>'+E(r[0])+'</td><td>'+E(r[1])+'</td><td class="b"><a target="_blank" rel="noopener" href="'+E(r[5])+'" title="open this build in the Package Browser: its repositories and files">'+E(r[2])+'</a></td><td>'+E(r[3])+'</td><td class="dim">'+E(r[4])+'</td></tr>'}).join('')+'</table>'+(x.rows_more?'<div class="dim">'+x.rows_more+' more release lines: open the package on the site</div>':''):'')+
  '<div class="rel">'+chips(x.ids)+'</div></div>'}
/* an article that both the portal search and Red Hat's matcher found is marked in both cards */
function artId(u){var m=/\/(?:solutions|articles|kb)\/(\d+)/.exec(String(u||''));return m?m[1]:''}
function agree(){if(!ITEMS.knowledge||!ITEMS.suggest)return;var pairs=[['knowledge','suggest'],['suggest','knowledge']];
 pairs.forEach(function(p){var other={};(ITEMS[p[1]]||[]).forEach(function(x){var d=artId(x.url);if(d)other[d]=1});var b=$('b-'+p[0]);if(!b)return;
  [].forEach.call(b.querySelectorAll('.it'),function(r,i){var x=ITEMS[p[0]][i],m=r.querySelector('.m'),old=r.querySelector('.agree');if(old)old.remove();
   if(x&&m&&other[artId(x.url)])m.insertAdjacentHTML('afterbegin','<span class="agree" title="the other card found this article too: the portal search and Red Hat\'s matcher agree">also in '+(p[1]==='suggest'?'Suggested':'Articles')+'</span>')})})}
function foot(k){var b=$('b-'+k);if(!b)return;var f=b.querySelector('.foot');if(f)f.remove();var n=b.querySelectorAll('.it.hid').length;
 if(n)b.insertAdjacentHTML('beforeend','<div class="foot"><a href="#" class="reveal" data-m="'+k+'">show '+n+' more</a></div>');
 else if(HAS[k])b.insertAdjacentHTML('beforeend','<div class="foot"><a href="#" class="morebtn" data-m="'+k+'">load more from the site</a></div>')}
function quiet(k,html,err,why){var c=$('c-'+k);if(c)c.remove();var o=$('q-'+k);if(o)o.remove();$('quiet').insertAdjacentHTML('beforeend','<div class="ql'+(err?' err':'')+'" id="q-'+k+'"><b>'+E(S[k])+'</b> &middot; '+html+'</div>');FOUND[k]={why:why||'none'};found();pack()}
/* what each site found, in one line under what was searched */
function found(){var f=$('found');if(!f)return;var a=[],b=[],c=[];ON.forEach(function(k){var s=FOUND[k],nm=E(PL[k]||S[k]);
  if(!s)b.push('<span class="fchip">'+nm+' <i>searching</i></span>');
  else if(s.n)a.push('<button class="chip k-'+k+'" data-j="c-'+k+'" title="go to these results"><b>'+nm+'</b> '+s.n+'</button>');
  else c.push('<button class="fchip'+(s.why==='failed'?' err':'')+'" data-j="q-'+k+'" title="why: see the bottom of the page">'+nm+' <i>'+E(s.why)+'</i></button>')});
 f.innerHTML='<span class="lab">Found</span>'+a.concat(b,c).join('')}
/* cards stack in columns of their own height, so a short card leaves no hole beside a long one */
function ncols(w,n){var pad=parseFloat(getComputedStyle(w).paddingLeft)||0;return Math.max(1,Math.min(n,Math.floor((w.clientWidth-2*pad+14)/(WIDE?344:444))))}
function pack(){var w=$('main').querySelector('.wrap');if(!w)return;var cards=order().map(function(k){return $('c-'+k)}).filter(Boolean),n=ncols(w,cards.length),cols=[];w._n=n;
 cards.forEach(function(c){c.remove()});w.innerHTML='';for(var i=0;i<n;i++){var d=document.createElement('div');d.className='col';w.appendChild(d);cols.push(d)}
 cards.forEach(function(c){var to=cols[0];cols.forEach(function(d){if(d.offsetHeight<to.offsetHeight)to=d});to.appendChild(c)});folds()}
window.addEventListener('resize',function(){var w=$('main').querySelector('.wrap');if(w&&ncols(w,w.querySelectorAll('.card').length)!==w._n)pack()});
function keyOf(k,x){var t=String(x.title||'');return k==='jira'||k==='bugzilla'?t.split(':')[0]:(/RH[SBE]A-\d{4}:\d+|CVE-\d{4}-\d+/.exec(t)||[''])[0]}
function best(k){if(MODE==='plain'){BEST={};$('best').innerHTML='';return}if(k==='packages'||k==='source')return;BEST[k]=ITEMS[k].slice(0,3).map(function(x,i){return {k:k,i:i,x:x,m:x._m||{s:0}}}).filter(function(e){return e.m.s>=1.5&&e.m.run&&(k!=='docs'||e.m.seq!==false)}).sort(function(a,b){return b.m.s-a.m.s||a.i-b.i}).slice(0,k==='knowledge'?2:1);
 var all=[];ORDER.forEach(function(s){(BEST[s]||[]).forEach(function(e){all.push(e)})});all.sort(function(a,b){return b.m.s-a.m.s||ORDER.indexOf(a.k)-ORDER.indexOf(b.k)});var bu={};all=all.filter(function(e){var u=e.x.url;if(u&&bu[u])return false;bu[u]=1;return true}).slice(0,8);
 $('best').innerHTML=all.length?'<div class="bh">Best matches <span class="dim" style="font-weight:400">the closest result from each site: the most of what was searched, among each site\'s first answers</span></div>'+all.map(function(e,idx){var x=e.x,nm='',key=e.k==='knowledge'?'':keyOf(e.k,x);
  if(key)all.forEach(function(a,ai){if(!nm&&a.k==='knowledge'&&(a.x.ids||[]).some(function(d){return d.id===key}))nm='<span class="dim nm" title="the article lists '+E(key)+'">'+(ai<idx?'↑ named in the article above':'↓ named in the article below')+'</span>'});
  return '<div class="bi"><span class="srcn k-'+e.k+'">'+E(SHORT[e.k]||S[e.k])+'</span>'+star(e.k,e.i)+'<a class="bt" target="_blank" rel="noopener" href="'+E(x.url)+'">'+hl(x.title,WORDS[e.k])+'</a><span class="mt '+e.m.c+'">'+e.m.tag+'</span>'+pills(x)+vn(x,0)+nm+'</div>'}).join(''):''}
function fill(k,j,ms,more){var h=$('h-'+k),b=$('b-'+k);
 if(!more&&MODE!=='plain'&&(k==='jira'||k==='bugzilla')&&j.items)j.items=j.items.map(function(x,i){return {x:x,i:i,s:match(x,j.words).s}}).sort(function(a,b){return b.s-a.s||a.i-b.i}).map(function(e){return e.x});
 if(j.unavailable){if(more){foot(k);return}return quiet(k,E(j.unavailable),0,'not answering')}
 if(j.error){if(more){foot(k);return}return quiet(k,E(j.error),1,'failed')}
 if(j.linkout||j.auth==='a link, not a search')return quiet(k,j.linkout?'<a target="_blank" rel="noopener" href="'+E(j.linkout)+'">'+E(j.linktext)+' &rarr;</a> <span class="dim">opens Lightning with your own sign-in; rhfind does not read cases</span>':E(j.note||''),0,j.linkout?'a link':'not set up');
 if(!h)return;var base=more?ITEMS[k].length:0;ITEMS[k]=more?ITEMS[k].concat(j.items):j.items;WORDS[k]=j.words;HAS[k]=j.has_more;var n=ITEMS[k].length;
 if(!more&&!n)return quiet(k,(j.auth==='not signed in'?'nothing: it needs your own sign-in (Keys)':'nothing found')+(j.more?' &middot; <a target="_blank" rel="noopener" href="'+E(j.more)+'">search the site</a>':'')+(j.note?' <span class="dim">'+E(j.note)+'</span>':''),0,j.auth==='not signed in'?'needs sign-in':'none');
 h.innerHTML=E(j.auth||'')+' &middot; '+(j.unit?n+' package'+(n===1?'':'s')+' &middot; '+j.total+' '+E(j.unit):j.total>n?n+' of '+j.total:n+' found')+' &middot; '+(ms/1000).toFixed(1)+' s'+(j.more?' &middot; <a target="_blank" rel="noopener" href="'+E(j.more)+'">all on the site</a>':'');
 var rows=j.items.map(function(x,i){return row(k,x,base+i,j.words,!more&&i>=SHOW)}).join('');
 if(more)b.insertAdjacentHTML('beforeend',rows);else{b.innerHTML=(j.note?'<div class="note" title="click to read it all">'+E(j.note)+'</div>':'')+rows;best(k)}
 foot(k);FOUND[k]={n:j.unit?n:j.total>n?j.total:n};found();if(k==='knowledge'||k==='suggest')agree();if(!more)pack();
 if(k==='knowledge'&&!more&&j.products&&j.products.length&&!product)$('prodbar').innerHTML='<span class="dim">narrow by product:</span> '+j.products.map(function(p,i){return '<button class="chip'+(i>=5?' ph':'')+'" data-p="'+E(p[0])+'">'+E(p[0])+' ('+p[1]+')</button>'}).join('')+(j.products.length>5?'<button class="chip" data-pm="1">'+(j.products.length-5)+' more</button>':'')}
function said(j){var v=j.version,s=j.searched||Q.replace(/\s+/g,' ').trim(),G='https://www.google.com/search?q=',changed=j.picked||s!==Q.replace(/\s+/g,' ').trim();SEARCHED=s;
 $('said').innerHTML='<div class="sbar"><div class="sl">'+
  (j.web?'<span class="web" title="with what was searched here, not your whole paste"><a target="_blank" rel="noopener noreferrer" href="'+G+encodeURIComponent(j.web)+'">Google</a> &middot; <a target="_blank" rel="noopener noreferrer" href="'+G+encodeURIComponent('site:access.redhat.com '+j.web)+'">Google, Red Hat\'s site only</a></span>':'')+
  '<span class="lab">Searched for</span><span class="sq" id="sq1">'+E(s)+'</span>'+
  (v?' <span class="vchip" title="'+(v.from==='typed'?'from the version box':'read from your paste; type another in the version box to change it')+'">'+E(v.text)+'</span>'+(v.from==='typed'?'':' <span class="dim">read from your paste</span>'):'')+
  ' <span class="dim" id="sq2"'+(changed?' title="dates, host names, addresses and ids taken out">'+(j.picked?'the error line of your paste, cleaned':'cleaned'):'>')+'</span> <span class="dim" id="readl"></span></div>'+
  ((j.others||[]).length?'<div class="sl"><span class="lab">Other errors</span>'+j.others.map(function(x){return '<button class="chip" data-q="'+E(x)+'" title="search this line instead: '+E(x)+'">'+E(x.length>70?x.slice(0,70)+'...':x)+'</button>'}).join('')+'</div>':'')+
  ((j.parts||[]).length?'<div class="sl"><span class="lab">Search a part</span>'+j.parts.map(function(x){return '<button class="chip" data-q="'+E(x)+'" title="search only this part of the line">'+E(x.length>70?x.slice(0,70)+'...':x)+'</button>'}).join('')+'</div>':'')+
  '<div class="sl" id="found"></div></div>';
 found();remember(s,v)}
/* what went to the sites replaces the cleaned line; the line stays readable beside it and whole on hover */
function how(j){var q1=$('sq1');if(!q1)return;
 if(j.how&&!q1.getAttribute('data-h')){var p=j.how.split('  ('),sent=p[0];q1.setAttribute('data-h','1');q1.textContent=sent;q1.title='sent to the sites: '+(p[1]||'').replace(/\)$/,'');
  if(sent!==SEARCHED){$('sq2').textContent='from the line “'+(SEARCHED.length>62?SEARCHED.slice(0,62)+'…':SEARCHED)+'”';$('sq2').title=SEARCHED+'   (dates, host names, addresses and ids taken out)'}}
 if(j.read&&!$('readl').textContent)$('readl').textContent='read '+j.read.replace(/^Read /,'').replace(/\.$/,'')}
function ask(k,page){var t0=Date.now();return fetch('api/search?'+new URLSearchParams({src:k,q:Q,product:product,exact:$('exact').checked?'1':'',sort:$('newest').checked?'new':'',since:$('since').value,status:$('bstat').value,ver:$('ver').value,page:page,mode:MODE})).then(function(r){return r.json()}).then(function(j){
   if(page===0&&!SAID&&!j.error){SAID=1;said(j)}if(page===0&&!j.error)how(j);fill(k,j,Date.now()-t0,page>0)}).catch(function(){fill(k,{error:'rhfind did not answer; is it still running?'},0,page>0)})}
function pkgish(q){var w=q.trim().split(/\s+/);return w.length===1&&/^[a-z0-9][a-z0-9._+-]{1,79}$/i.test(w[0])&&!/^(CVE-\d|RH[SBE]A-\d|[A-Z][A-Z0-9]+-\d+$|\d+$)/.test(w[0])}
function codeish(q){return /[A-Za-z][A-Za-z0-9]*_[A-Za-z0-9_]+|[a-z]+[A-Z][A-Za-z0-9]+|[A-Za-z0-9][\w-]*\.(?:ya?ml|rb|py|j2|rake|erb|conf|cfg|json|sh|ini|xml|service|repo|pp|go|java)\b/.test(q)}
function cveish(q){return /CVE-\d{4}|RH[SBE]A-\d{4}|secur|vulnerab|exploit|\bflaws?\b|attack|injection|overflow/i.test(q)||q.trim().split(/\s+/).length<=2}
function savedHits(){HITS={};$('sbadge').textContent='';fetch('api/search?'+new URLSearchParams({src:'saved',q:Q})).then(function(r){return r.json()}).then(function(j){(j.items||[]).forEach(function(x){HITS[x.url]=1});$('sbadge').textContent=(j.items||[]).length||''}).catch(function(){})}
function view(t){$('vs').style.display=t==='tl'?'':'none';$('vp').style.display=t==='tl'?'none':'';['tl','sl','rl','kl'].forEach(function(x){$(x).className=x===t?'on':''})}
function run(){Q=$('q').value;if(!Q.trim())return;view('tl');var on=srcs();
 $('main').innerHTML='<div class="wrap">'+on.map(card).join('')+'</div>';$('quiet').innerHTML='';$('best').innerHTML='';$('said').innerHTML='';SAID=0;BEST={};PAGES={};ITEMS={};FOUND={};ON=on;pack();fold();if(!product)$('prodbar').innerHTML='';
 on.forEach(function(k){PAGES[k]=0;if(k==='cve'&&!cveish(Q))quiet(k,'not searched: security entries rarely match an error message. <a href="#" class="force" data-m="cve">Search CVEs anyway</a>',0,'not searched');else if(k==='packages'&&!pkgish(Q))quiet(k,'not searched: this does not look like a package name. <a href="#" class="force" data-m="packages">Search packages anyway</a>',0,'not searched');else if(k==='source'&&!codeish(Q))quiet(k,'not searched: no option, variable, task or file name in this text. <a href="#" class="force" data-m="source">Search source code anyway</a>',0,'not searched');else ask(k,0)});
 savedHits();history.replaceState(null,'','#q='+encodeURIComponent(Q))}
function grow(){var q=$('q');q.style.height='auto';q.style.height=Math.min(170,q.scrollHeight)+'px'}
/* after a search the paste folds to one line; click it (or the button) to see it all again */
function fold(){var q=$('q'),n=q.value.split('\n').length;q.classList.add('fold');var over=n>1||q.scrollWidth>q.clientWidth+2;$('foldb').style.display=over?'':'none';$('foldb').innerHTML='<span>'+(n>1?n+' lines':'more')+' ▾</span>'}
function unfold(){var q=$('q');if(!q.classList.contains('fold'))return;q.classList.remove('fold');$('foldb').style.display='none';grow()}
$('f').onsubmit=function(e){e.preventDefault();run()};$('q').addEventListener('input',function(){unfold();grow()});$('q').addEventListener('click',unfold);$('foldb').onclick=function(){unfold();$('q').focus()};   /* it opens only when asked to, and never folds under a click: the page must not move while someone clicks a result */
$('q').addEventListener('keydown',function(e){if(e.key==='Enter'&&!e.shiftKey){e.preventDefault();run()}});
$('ver').addEventListener('keydown',function(e){if(e.key==='Enter'){e.preventDefault();run()}});
document.addEventListener('click',function(e){var t=e.target;if(!t.closest)return;if(!t.closest('.srcw'))$('srcp').classList.remove('on');
 if(t.classList.contains('note')){t.classList.toggle('open');return}
 var sn=t.closest('.it .s');if(sn){var c=sn.getAttribute('data-c').split(':'),sx=ITEMS[c[0]][+c[1]],op=sn.classList.toggle('open');sn.innerHTML=hl(op?(sx.text||sx.snippet):bit(sx,WORDS[c[0]]),WORDS[c[0]]);return}
 if(t.classList.contains('reveal')){e.preventDefault();var rk=t.getAttribute('data-m');[].forEach.call($('b-'+rk).querySelectorAll('.it.hid'),function(r){r.classList.remove('hid')});foot(rk);return}
 if(t.classList.contains('morebtn')){e.preventDefault();var mk=t.getAttribute('data-m');t.textContent='loading...';PAGES[mk]=(PAGES[mk]||0)+1;ask(mk,PAGES[mk]);return}
 if(t.classList.contains('force')){e.preventDefault();var fk=t.getAttribute('data-m');$('q-'+fk).remove();var w=$('main').querySelector('.wrap');if(w){delete FOUND[fk];w.insertAdjacentHTML('beforeend',card(fk));pack();found();ask(fk,0)}return}
 if(t.classList.contains('cp')){e.preventDefault();var cs=t.getAttribute('data-c').split(':'),cx=ITEMS[cs[0]][+cs[1]],ta=document.createElement('textarea');ta.value=cx.title+'\n'+cx.url;document.body.appendChild(ta);ta.select();
  var ok=false;try{ok=document.execCommand('copy')}catch(err){}document.body.removeChild(ta);t.textContent=ok?'copied':'copy failed';setTimeout(function(){t.textContent='copy'},1500);return}
 if(t.classList.contains('star')&&t.getAttribute('data-s')){e.preventDefault();var ks=t.getAttribute('data-s').split(':'),x=ITEMS[ks[0]][+ks[1]],on=!!SAVED[x.url];
  sapi(on?{action:'remove',url:x.url}:{action:'add',item:{url:x.url,title:x.title,source:S[ks[0]]||'link',meta:x.meta||''}}).then(function(j){if(j.error){alert(j.error);return}
   if(on)delete SAVED[x.url];else SAVED[x.url]={url:x.url};[].forEach.call(document.querySelectorAll('.star[data-s]'),function(b){var q=b.getAttribute('data-s').split(':'),y=ITEMS[q[0]][+q[1]],o=!!SAVED[y.url];b.className='star'+(o?' on':'');b.textContent=o?'★':'☆'})});return}
 var jj=t.closest('[data-j]');if(jj){e.preventDefault();var je=$(jj.getAttribute('data-j'));if(je)je.scrollIntoView({behavior:'smooth',block:'start'});return}
 if(t.getAttribute('data-q')){e.preventDefault();$('q').value=t.getAttribute('data-q');grow();product='';run();window.scrollTo(0,0)}
 else if(t.getAttribute('data-pm')){e.preventDefault();[].forEach.call(document.querySelectorAll('#prodbar .ph'),function(c){c.classList.remove('ph')});t.remove()}
 else if(t.getAttribute('data-p')){e.preventDefault();product=t.getAttribute('data-p');$('prodbar').innerHTML='<span class="dim">product:</span> <button class="chip on" data-px="1">'+E(product)+' &times;</button>';run()}
 else if(t.getAttribute('data-px')){e.preventDefault();product='';run()}
 else if(t.classList.contains('relbtn')){e.preventDefault();var rit=t.closest('.it');t.textContent='looking...';fetch('api/related?ref='+encodeURIComponent(t.getAttribute('data-r'))).then(function(r){return r.json()}).then(function(j){
   var d=document.createElement('div');d.className='rel';d.innerHTML=(j.items||[]).length?j.items.map(function(x){return '<div>&rarr; <a target="_blank" rel="noopener" href="'+E(x.url)+'">'+E(x.title)+'</a> '+chips(x.ids)+'</div>'}).join(''):'<span class="dim">'+E(j.note||'It links to nothing else.')+'</span>';rit.appendChild(d);var dt=t.nextElementSibling;if(dt&&dt.className==='dot')dt.remove();t.remove()})}});
/* Recent: only when switched on, only in this browser, only the cleaned text that was searched */
function remember(s,v){if(!ls('rhfind.recent.on',false))return;var r=ls('rhfind.recent',[]).filter(function(x){return x.q!==s});
 r.unshift({q:s,v:$('ver').value.trim()||(v&&v.from==='paste'?v.text:''),at:new Date().toLocaleString()});lss('rhfind.recent',r.slice(0,25))}
function recentList(n){var r=ls('rhfind.recent',[]);return r.length?r.slice(0,n||25).map(function(x,i){return '<button class="rc" data-rc="'+i+'"><b>'+E(x.q)+'</b>'+(x.v?' <span class="vchip">'+E(x.v)+'</span>':'')+' <span class="dim">'+E(x.at)+'</span></button>'}).join(''):'<p class="dim">No recent searches yet.</p>'}
function recentPage(){view('rl');var on=ls('rhfind.recent.on',false);
 $('vp').innerHTML='<div class="sv"><b style="font-size:16px">Recent searches</b><p class="dim" style="font-size:13px;margin:6px 0">Off unless you switch it on. When on, this browser keeps your last 25 searches: only the cleaned text that was searched (no dates, host names or addresses) and the release, never your whole paste. Nothing goes to rhfind or anywhere else.</p>'+
  '<div class="tools"><label><input type="checkbox" id="rcon"'+(on?' checked':'')+'> keep my recent searches in this browser</label> <button class="btn" id="rcx">Clear the list</button></div><div id="rcl">'+(on?recentList():'')+'</div></div>';
 $('rcon').onchange=function(){lss('rhfind.recent.on',this.checked);if(!this.checked)lss('rhfind.recent',[]);recentPage()};$('rcx').onclick=function(){lss('rhfind.recent',[]);recentPage()}}
document.addEventListener('click',function(e){var b=e.target.closest&&e.target.closest('.rc');if(!b)return;var x=ls('rhfind.recent',[])[+b.getAttribute('data-rc')];if(!x)return;$('q').value=x.q;$('ver').value=x.v||'';grow();product='';run()});
function keysPage(){view('kl');fetch('api/keys').then(function(r){return r.json()}).then(function(j){
 $('vp').innerHTML='<div class="keys"><b style="font-size:16px">Your keys and settings</b><p class="dim" style="font-size:13px">Each one is optional. Without it that source shows public results. Keys are saved in <code>'+E(j.file)+'</code>, readable only by you, and each is sent only to the system it belongs to. This page never shows a saved key again.</p>'+
  j.keys.map(function(k){return '<h3>'+E(k.label)+' '+(k.set?'<span class="ok">saved</span>':'<span class="dim">not set</span>')+'</h3><div class="dim">'+E(k.help)+'</div><input type="'+(k.secret?'password':'text')+'" autocomplete="off" data-k="'+k.name+'" value="'+E(k.value||'')+'" placeholder="'+(k.set&&k.secret?'leave empty to keep the saved one':'paste it here')+'">'+(k.set?'<label class="dim"><input type="checkbox" data-del="'+k.name+'"> remove the saved one</label>':'')+'<div class="kh" id="kh-'+k.name+'"></div>'}).join('')+
  '<div><button id="ks">Save</button> <button id="kc" type="button" title="tries each saved key once against its own site; nothing is changed">Check my keys</button> <span id="km" class="dim"></span></div></div>';
 $('kc').onclick=function(){$('km').textContent='checking...';fetch('api/keycheck',{method:'POST',headers:{'X-Rhfind':T,'Content-Type':'application/json'},body:'{}'}).then(function(r){return r.json()}).then(function(h){$('km').textContent=h.error||'';
   [].forEach.call(document.querySelectorAll('.kh'),function(e){e.innerHTML=''});Object.keys(h.keys||{}).forEach(function(n){var e=$('kh-'+n);if(e)e.innerHTML='<span class="'+(h.keys[n].ok?'ok':'bad')+'">'+(h.keys[n].ok?'&#10003; ':'&#10007; ')+E(h.keys[n].text)+'</span>'})}).catch(function(){$('km').textContent='rhfind did not answer'})};
 $('ks').onclick=function(){var d={};[].forEach.call(document.querySelectorAll('[data-k]'),function(i){if(i.value.trim())d[i.getAttribute('data-k')]=i.value.trim()});[].forEach.call(document.querySelectorAll('[data-del]'),function(c){if(c.checked)d[c.getAttribute('data-del')]=''});
  fetch('api/keys',{method:'POST',headers:{'X-Rhfind':T,'Content-Type':'application/json'},body:JSON.stringify(d)}).then(function(r){return r.json()}).then(function(j){if(j.ok)keysPage();else $('km').textContent=j.error||'not saved'})}})}
function savedPage(){view('sl');loadSaved().then(function(j){var all=j.items||[];
 $('vp').innerHTML='<div class="sv"><b style="font-size:16px">Saved</b> <span class="dim" id="svn"></span><p class="dim" style="font-size:13px;margin:6px 0">Your own list, kept in <code>'+E(j.file)+'</code> on this machine and readable only by you. Notes and tags are yours; nothing here is sent anywhere.</p>'+
  '<div class="tools"><input type="text" id="svf" placeholder="filter by words in the title, your note or a tag" style="flex:1;min-width:240px"><button class="btn" id="svx">Export</button><label class="btn">Import<input type="file" id="svi" accept=".json,application/json" style="display:none"></label></div>'+
  '<div class="tools"><input type="text" id="svu" placeholder="add a link yourself: https://..." style="flex:2;min-width:240px"><input type="text" id="svt" placeholder="its title (optional)" style="flex:2;min-width:180px"><button class="btn p" id="sva">Add</button></div><div id="svl"></div></div>';
 function draw(){var f=$('svf').value.toLowerCase().split(/\s+/).filter(Boolean),rows=all.filter(function(x){var h=(x.title+' '+(x.note||'')+' '+(x.tags||[]).join(' ')+' '+x.url+' '+(x.source||'')).toLowerCase();return f.every(function(w){return h.indexOf(w)>=0})}),g={},M='Matches your search';
  $('svn').textContent=rows.length+(rows.length===all.length?'':' of '+all.length)+' item'+(all.length===1?'':'s');rows.forEach(function(x){var gk=HITS[x.url]?M:(x.source||'link');(g[gk]=g[gk]||[]).push(x)});
  var keys=Object.keys(g).sort(function(a,b){return (b===M)-(a===M)});
  $('svl').innerHTML=rows.length?keys.map(function(k){return '<h4>'+E(k)+' ('+g[k].length+')</h4>'+g[k].map(function(x){var i=all.indexOf(x);
    return '<div class="row" data-i="'+i+'"><div class="t" style="font-weight:600"><a target="_blank" rel="noopener" href="'+E(x.url)+'">'+E(x.title)+'</a></div><div class="m dim">'+E([x.meta,'saved '+(x.saved||''),(x.tags||[]).join(', ')].filter(Boolean).join(' · '))+'</div>'+
     (x.note?'<div class="nt">'+E(x.note)+'</div>':'')+'<div class="tools" style="margin:6px 0 0"><button class="btn" data-e="'+i+'">'+(x.note||(x.tags||[]).length?'Edit note and tags':'Add a note or tags')+'</button><button class="btn" data-r="'+i+'">Remove</button></div></div>'}).join('')}).join(''):'<p class="dim">'+(all.length?'Nothing in your list matches.':'Nothing saved yet. Press the star on a search result, or add a link above.')+'</p>'}
 draw();$('svf').oninput=draw;
 $('svl').onclick=function(e){var t=e.target;if(t.hasAttribute&&t.hasAttribute('data-r')){var x=all[+t.getAttribute('data-r')];sapi({action:'remove',url:x.url}).then(savedPage)}
  else if(t.hasAttribute&&t.hasAttribute('data-e')){var x2=all[+t.getAttribute('data-e')],row=t.closest('.row');row.querySelector('.tools').outerHTML='<div style="margin-top:6px"><textarea rows="3" class="en" placeholder="your note: why you kept it, what it fixed">'+E(x2.note||'')+'</textarea><input type="text" class="et" style="margin-top:4px" placeholder="tags, separated by commas" value="'+E((x2.tags||[]).join(', '))+'"><div class="tools"><button class="btn p es">Save</button><button class="btn ec">Cancel</button></div></div>';
   row.querySelector('.es').onclick=function(){sapi({action:'update',url:x2.url,note:row.querySelector('.en').value,tags:row.querySelector('.et').value}).then(function(j){if(j.error)alert(j.error);savedPage()})};row.querySelector('.ec').onclick=savedPage}};
 $('sva').onclick=function(){var u=$('svu').value.trim();if(!u)return;sapi({action:'add',item:{url:u,title:$('svt').value.trim()||u,source:'Added by hand'}}).then(function(j){if(j.error)alert(j.error);else savedPage()})};
 $('svx').onclick=function(){var a=document.createElement('a');a.href=URL.createObjectURL(new Blob([JSON.stringify(all,null,1)],{type:'application/json'}));a.download='rhfind-saved-'+new Date().toISOString().slice(0,10)+'.json';a.click()};
 $('svi').onchange=function(){var f=this.files[0];if(!f)return;f.text().then(function(t){var d;try{d=JSON.parse(t)}catch(e){alert('That file is not a saved list.');return}sapi({action:'import',items:d}).then(function(j){if(j.error)alert(j.error);savedPage()})})}})}
$('tl').onclick=function(e){e.preventDefault();view('tl')};$('sl').onclick=function(e){e.preventDefault();savedPage()};$('rl').onclick=function(e){e.preventDefault();recentPage()};$('kl').onclick=function(e){e.preventDefault();keysPage()};loadSaved();
if(PUB){$('kl').style.display='none';$('ql').style.display='none'}
$('ql').onclick=function(e){e.preventDefault();if(!confirm('Stop rhfind? Start it again from the menu or with the rhfind command.'))return;fetch('api/quit',{method:'POST',headers:{'X-Rhfind':T}}).then(function(){document.body.innerHTML='<div class="hello"><p><b>rhfind has stopped.</b> You can close this tab. Start it again from your app menu, or with <code>rhfind</code> in a terminal.</p></div>'})};
window.addEventListener('hashchange',function(){if(location.hash.indexOf('#q=')===0){var h=decodeURIComponent(location.hash.slice(3));if(h!==Q){$('q').value=h;grow();product='';run()}}});
$('newest').onchange=function(){if(Q)run()};$('since').onchange=function(){if(Q)run()};$('bstat').onchange=function(){if(Q)run()};$('exact').onchange=function(){if(Q)run()};
if(location.hash.indexOf('#q=')===0){$('q').value=decodeURIComponent(location.hash.slice(3));grow();run()}
else{$('main').innerHTML='<div class="hello"><p><b>One search, every site.</b> It searches every site at the same time. <b>Best matches</b> at the top shows the closest result from each site; every result says how much of what you searched it contains, and its status in colour. An ID in a result (a bug key, an erratum, a CVE, an article number) is a button: press it to search for that. The star keeps a result in your <b>Saved</b> tab.</p><p>'+(PUB?'This copy runs on a shared server, so it shows each site\'s public results only and keeps no keys. Run your own copy on your machine to search signed in.':'Without keys you get each site\'s public results. Add your own under <b>Keys</b> to see what your account may see.')+' Search text is not stored, and it goes only to the sites being searched.</p>'+
 (ls('rhfind.recent.on',false)&&ls('rhfind.recent',[]).length?'<div class="sv" style="margin:18px 0"><b>Recent searches</b>'+recentList(8)+'</div>':'')+'</div>'}
</script></body></html>"""


# ---- themes: light (the stylesheet as written), dark and neon -------------------------------------------------------
# The dark and neon stylesheets are made from the written one. Every rule that sets a colour is repeated
# under html[data-theme=...] with each colour passed through the theme's mapping, then a few hand-set touches.

_COLOR_RX = re.compile(r"#[0-9a-fA-F]{6}\b|#[0-9a-fA-F]{3}\b|rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*(?:,\s*([\d.]+)\s*)?\)")


def _rgb(hexs):
    hexs = hexs.lstrip("#")
    if len(hexs) == 3:
        hexs = "".join(c * 2 for c in hexs)
    return tuple(int(hexs[i:i + 2], 16) / 255.0 for i in (0, 2, 4))


def _hex(rgb):
    return "#%02x%02x%02x" % tuple(max(0, min(255, int(round(c * 255)))) for c in rgb)


def _map_dark(rgb, prop="background", on_bright=False):
    """A colour of the light page -> the dark page. Text gets light, light surfaces get dark, pale tints become dark
    tints of the same hue; dark bars and strong button colours stay as they are."""
    h, l, s = colorsys.rgb_to_hls(*rgb)
    grey = max(rgb) - min(rgb) < 0.09
    if prop == "color":
        if on_bright:                               # dark text on a strong colour (the amber badge) stays dark
            return rgb
        if grey:
            return rgb if l >= 0.6 else colorsys.hls_to_rgb(0.58, 0.95 - l * 0.72, 0.12)
        return rgb if l >= 0.62 else colorsys.hls_to_rgb(h, 0.70, min(1.0, s * 0.9))
    if prop.startswith("border") or prop == "outline":
        if grey:
            return rgb if l < 0.5 else colorsys.hls_to_rgb(0.6, 0.16 + (1 - l) * 0.5, 0.14)
        return colorsys.hls_to_rgb(h, 0.28, s * 0.5) if l > 0.7 else rgb
    if grey:                                        # surfaces
        if l < 0.5:
            return rgb
        if l >= 0.975:
            return colorsys.hls_to_rgb(0.6, 0.105, 0.2)                      # cards and bars
        return colorsys.hls_to_rgb(0.6, min(0.27, 0.15 + max(0.0, 0.953 - l) * 1.2), 0.18)      # boxes, chips and grey pills on a card
    return colorsys.hls_to_rgb(h, 0.2, min(0.75, s * 0.9 + 0.15)) if l > 0.8 else rgb


NEON = {"red": (1.0, 0.0, 0.235), "yellow": (0.988, 0.933, 0.039), "green": (0.0, 1.0, 0.624), "cyan": (0.0, 0.941, 1.0), "pink": (1.0, 0.165, 0.427)}


def _map_neon(rgb, prop="background", on_bright=False):
    """The dark page's colour -> neon: near-black panels, teal lines, cyan-white text, five loud colours."""
    rgb = _map_dark(rgb, prop, on_bright)
    h, l, s = colorsys.rgb_to_hls(*rgb)
    if max(rgb) - min(rgb) < 0.09 or s < 0.25:
        if prop.startswith("border") or prop == "outline":
            return colorsys.hls_to_rgb(0.51, max(0.15, l * 0.85), 0.5)       # every line is a teal line
        if l < 0.3 and prop != "color":
            return colorsys.hls_to_rgb(0.53, l * 0.55, 0.45)
        if l < 0.5:
            return colorsys.hls_to_rgb(0.51, l * 0.85, 0.5)
        return colorsys.hls_to_rgb(0.52, 0.55 + l * 0.42, 0.9)
    deg = h * 360
    name = "red" if deg < 18 or deg >= 345 else "yellow" if deg < 70 else "green" if deg < 160 else "cyan" if deg < 255 else "pink"
    if l < 0.32:                                    # dark tinted backgrounds keep their darkness, in the neon hue
        return colorsys.hls_to_rgb(colorsys.rgb_to_hls(*NEON[name])[0], 0.11, 0.9)
    return NEON[name]


def _map_colors(text, fn, prop, on_bright):
    def one(m):
        if m.group(0).startswith("#"):
            return _hex(fn(_rgb(m.group(0)), prop, on_bright))
        r, g, b = (int(m.group(i)) / 255.0 for i in (1, 2, 3))
        a = m.group(4)
        if r == g == b and r < 0.1:                 # black shadows stay shadows
            return m.group(0)
        rr, gg, bb = fn((r, g, b), prop, on_bright)
        return ("rgba(%d,%d,%d,%s)" % (rr * 255, gg * 255, bb * 255, a)) if a is not None else _hex((rr, gg, bb))
    return _COLOR_RX.sub(one, text)


def _css_rules(css):
    """Top-level rules as (at, selector, body); at is the @media prelude for rules inside one, else ''."""
    out, i, at = [], 0, ""
    css = re.sub(r"/\*.*?\*/", "", css, flags=re.S)
    n = len(css)
    while i < n:
        j = css.find("{", i)
        if j < 0:
            break
        sel = css[i:j].strip()
        if sel.startswith("@"):
            depth, k = 1, j + 1
            while k < n and depth:
                depth += {"{": 1, "}": -1}.get(css[k], 0)
                k += 1
            if sel.startswith("@media") and "print" not in sel:
                for _, s2, b2 in _css_rules(css[j + 1:k - 1]):
                    out.append((sel, s2, b2))
            i = k
            continue
        k = css.find("}", j)
        out.append(("", sel, css[j + 1:k]))
        i = k + 1
    return out


def _bright(body):
    """Does this rule paint a strong colour behind its text (a button, a badge)?"""
    for d in body.split(";"):
        if d.split(":")[0].strip().startswith("background"):
            for m in re.findall(r"#[0-9a-fA-F]{6}\b|#[0-9a-fA-F]{3}\b", d):
                h, l, s = colorsys.rgb_to_hls(*_rgb(m))
                if 0.3 <= l <= 0.75 and s > 0.5:
                    return True
    return False


def _themed(css, theme, fn):
    pre, out = "html[data-theme=%s]" % theme, []
    for at, sel, body in _css_rules(css):
        decls = [d for d in body.split(";") if _COLOR_RX.search(d)]
        if not decls:
            continue
        sels = [pre + (" " + x.strip() if x.strip() not in ("html", ":root") else "") for x in sel.split(",")]
        ob = _bright(body)
        rule = "%s{%s}" % (",".join(sels), ";".join(_map_colors(d, fn, d.split(":")[0].strip(), ob) for d in decls))
        out.append(("%s{%s}" % (at, rule)) if at else rule)
    return "\n".join(out)


DARK_EXTRA = """
html[data-theme=dark]{color-scheme:dark}
html[data-theme=dark] body{background:#0d1117}
html[data-theme=dark] .top textarea{background:#0d1117;border:1px solid #3a424d}
html[data-theme=dark] .top .foldb{right:1px;background:linear-gradient(90deg,rgba(13,17,23,0),#0d1117 40%)}
html[data-theme=dark] mark{background:#5c4a12;color:#ffe08a}
html[data-theme=dark] ::selection{background:#1f4f8f;color:#fff}
"""

# neon: square corners, faint scan lines, a yellow line under the top bar, titles in yellow, links and marks that glow
NEON_EXTRA = """
html[data-theme=neon]{color-scheme:dark}
html[data-theme=neon] *{border-radius:0!important}
html[data-theme=neon] body{background:#05060a linear-gradient(rgba(0,240,255,.035) 1px,transparent 1px) 0 0/100% 3px}
html[data-theme=neon] .top{border-bottom:1px solid #fcee0a;box-shadow:0 1px 14px rgba(252,238,10,.18)}
html[data-theme=neon] .tabs a{text-transform:uppercase;letter-spacing:.08em;font-size:12.5px}
html[data-theme=neon] .tabs a.on{background:transparent;color:#fcee0a;box-shadow:inset 0 -2px 0 #fcee0a;text-shadow:0 0 8px rgba(252,238,10,.55)}
html[data-theme=neon] .card,html[data-theme=neon] .best,html[data-theme=neon] .quiet,html[data-theme=neon] .sbar,html[data-theme=neon] .sv,html[data-theme=neon] .keys{border-color:#1f4c55}
html[data-theme=neon] .sbar{border-left:4px solid #fcee0a}
html[data-theme=neon] .ch b,html[data-theme=neon] .bh{color:#fcee0a;text-transform:uppercase;letter-spacing:.06em}
html[data-theme=neon] .bh .dim{text-transform:none;letter-spacing:0}
html[data-theme=neon] a{text-shadow:0 0 6px rgba(0,240,255,.25)}
html[data-theme=neon] mark{background:#3a3600;color:#fcee0a;text-shadow:0 0 6px rgba(252,238,10,.6)}
html[data-theme=neon] .chip,html[data-theme=neon] .fchip,html[data-theme=neon] .sel,html[data-theme=neon] #ver{border:1px solid #1f4c55}
html[data-theme=neon] .chip:hover{border-color:#fcee0a;color:#fcee0a}
html[data-theme=neon] .chip.on{background:#2a2800;color:#fcee0a;border-color:#fcee0a;box-shadow:0 0 8px rgba(252,238,10,.3)}
html[data-theme=neon] .top textarea{border:1px solid #1f4c55}
html[data-theme=neon] .top .foldb{right:1px}
html[data-theme=neon] .top>button,html[data-theme=neon] .sv .btn.p,html[data-theme=neon] .keys button{background:#fcee0a;border-color:#fcee0a;color:#05060a;box-shadow:0 0 12px rgba(252,238,10,.35)}
html[data-theme=neon] .lab{letter-spacing:.1em}
html[data-theme=neon] ::selection{background:#ff003c;color:#fff}
"""

_THEME_CACHE = {}


def theme_css():
    """The dark and neon stylesheets, made once from the page's own."""
    if "css" not in _THEME_CACHE:
        i = PAGE.index("<style>") + 7
        base = PAGE[i:PAGE.index("</style>", i)].replace("@THEMES@", "")
        _THEME_CACHE["css"] = "\n" + _themed(base, "dark", _map_dark) + DARK_EXTRA + _themed(base, "neon", _map_neon) + NEON_EXTRA
    return _THEME_CACHE["css"]



class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    token = ""

    def log_message(self, *a):                                  # no search text on the terminal or in a log
        pass

    def send(self, code, body, ctype="application/json"):
        data = body if isinstance(body, bytes) else (json.dumps(body) if ctype == "application/json" else body).encode()
        try:
            self.send_response(code)
            self.send_header("Content-Type", ctype + "; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.end_headers()
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            pass                                    # the browser went away (a reload, a closed tab): nothing to answer

    def local(self):
        """Only this machine's own browser, on this page: another site cannot read results or touch the keys."""
        host = self.headers.get("Host") or ""
        if not re.fullmatch(r"(127\.0\.0\.1|localhost)(:\d{1,5})?", host):
            return False
        origin = self.headers.get("Origin")
        return not origin or origin == "http://" + host

    def do_GET(self):
        if not self.local():
            return self.send(403, {"error": "rhfind answers only on this machine"})
        u = urllib.parse.urlparse(self.path)
        qs = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
        if u.path == "/":
            self.send(200, PAGE.replace("@THEMES@", theme_css()).replace("@TOKEN@", self.token).replace("@PUBLIC@", "1" if PUBLIC else "").replace("@SOURCES@", json.dumps({k: v[0] for k, v in SOURCES.items() if k != "saved" and not (PUBLIC and k in ("confluence", "cases", "source"))})).replace("@STOP@", json.dumps(sorted(STOP_WORDS))), "text/html")
        elif u.path == "/api/search" and qs.get("src") in SOURCES and not (PUBLIC and qs.get("src") in ("confluence", "cases", "source")):
            line, picked = key_line(qs.get("q", ""))
            q = clean(line)
            if len(q) < 2:
                return self.send(200, {"error": "nothing left to search for after cleaning the text"})
            try:
                page = max(0, min(int(qs.get("page") or 0), 20))
            except ValueError:
                page = 0
            try:
                ver = version_of(qs.get("q", ""), qs.get("ver", ""), qs.get("product", ""))
                fn = PLAIN.get(qs["src"]) if qs.get("mode") == "plain" else None
                out = (fn or SOURCES[qs["src"]][1])(q, qs.get("product", ""), bool(qs.get("exact")), {"sort": "new" if qs.get("sort") == "new" else "", "page": page, "ver": ver,
                                                                                         "days": DAYS.get(qs.get("since", ""), 0), "status": qs.get("status") if qs.get("status") in ("open", "fixed", "nofix") else ""})
                out["version"] = ver
            except Exception as e:                              # one source failing must not take the page down
                out = {"error": "%s failed here: %s" % (SOURCES[qs["src"]][0], str(e)[:120])}
            if out.get("error") and re.search(r"\b429\b|slow down", out["error"]):
                out["error"] = (slow_note() or "This site asked rhfind to slow down.") + " The other sites are not affected."
            out["searched"], out["picked"] = q, picked
            if page == 0:
                out["others"] = error_lines(qs.get("q", ""), line) if picked else []
                out["parts"] = parts_of(q)
                try:
                    f0 = forms(q, bool(qs.get("exact")))[0]
                    out["web"] = q if (f0["id"] or qs.get("mode") == "plain") else shown(f0)
                except Exception:
                    out["web"] = q
            self.send(200, out)
        elif u.path == "/api/ping":
            self.send(200, {"rhfind": VERSION})
        elif u.path == "/api/related":
            self.send(200, related(qs.get("ref", "")))
        elif u.path == "/api/saved":
            self.send(200, {"items": saved(), "file": tilde(SAVED)})
        elif u.path == "/api/keys" and PUBLIC:
            self.send(200, {"public": True})
        elif u.path == "/api/keys":
            k = keys()
            self.send(200, {"file": tilde(CONF), "keys": [{"name": n, "label": l, "help": h, "set": bool(k[n]), "secret": sec, "value": "" if sec else k[n]} for n, l, h, sec in KEYS]})
        else:
            self.send(404, {"error": "not found"})

    def do_POST(self):
        if not self.local() or not hmac.compare_digest(self.headers.get("X-Rhfind") or "", self.token):
            return self.send(403, {"error": "not allowed"})
        if self.path == "/api/quit" and not PUBLIC:              # the page's Quit link: stop this copy
            self.send(200, {"ok": True})
            threading.Thread(target=self.server.shutdown, daemon=True).start()
            return
        if self.path == "/api/keycheck" and not PUBLIC:
            if not hmac.compare_digest(self.headers.get("X-Rhfind", ""), self.token):
                return self.send(403, {"error": "not from the rhfind page"})
            try:
                return self.send(200, {"keys": key_health()})
            except Exception as e:
                return self.send(200, {"error": "the check failed here: %s" % str(e)[:120]})
        if self.path not in ("/api/keys", "/api/saved") or (PUBLIC and self.path == "/api/keys"):
            return self.send(404, {"error": "not found"})
        try:
            d = json.loads(self.rfile.read(min(int(self.headers.get("Content-Length") or 0), 4_000_000)))
            if self.path == "/api/keys":
                save_keys({k: v for k, v in d.items() if isinstance(v, str)})
                self.send(200, {"ok": True})
            else:
                self.send(200, {"ok": True, "count": change_saved(d)})
        except Exception as e:
            self.send(200, {"error": "could not save: %s" % str(e)[:100]})


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="One search box over Red Hat's knowledge articles, documentation, errata, CVEs, Jira and Bugzilla.")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--no-open", action="store_true", help="do not open a browser")
    ap.add_argument("--public", action="store_true", help="for a shared server: public results only, no Keys page, no keys file read")
    ap.add_argument("--version", action="version", version="rhfind " + VERSION)
    ap.add_argument("--install", action="store_true", help="add a rhfind command to ~/.local/bin and, on Linux, rhfind to your app menu")
    a = ap.parse_args()
    if a.install:
        sys.exit(install_self())
    PUBLIC = a.public
    H.token = secrets.token_urlsafe(24)
    try:
        srv = ThreadingHTTPServer(("127.0.0.1", a.port), H)
    except OSError as e:
        url = "http://127.0.0.1:%d" % a.port
        try:                                                     # already running: open it instead
            json.loads(urllib.request.urlopen(url + "/api/ping", timeout=3).read())["rhfind"]
            print("rhfind is already running on %s; opening it." % url)
            if not a.no_open:
                webbrowser.open(url)
            sys.exit(0)
        except (OSError, ValueError, KeyError):
            pass
        sys.exit("rhfind: cannot listen on port %d (%s). Try --port with another number." % (a.port, e))
    url = "http://127.0.0.1:%d" % a.port
    print("rhfind %s on %s%s   (Ctrl-C to stop)" % (VERSION, url, ("  [no Keys page; Red Hat searches signed in from the token file]" if file_token() else "  [public results only, no keys]") if PUBLIC else ""))
    sys.stdout.flush()
    if not a.no_open:
        threading.Timer(0.5, lambda: webbrowser.open(url)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
