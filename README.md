# rhfind

One search box over the Red Hat sites. Paste an error, a log line or a traceback, and rhfind searches every site
at the same time and puts the answers side by side.

![rhfind results for a pasted error](docs/images/results-light.png)

*The screenshots on this page show made-up example data.*

It searches knowledge articles and solutions, product documentation, errata, CVEs, Jira, Bugzilla, Confluence and
the upstream projects behind Satellite (Foreman, Katello, Pulp, Candlepin), and asks the Customer Portal for its own
suggestions. It also gives you a link that runs the
same search over your cases in Lightning.

- **One file, nothing to install.** Python 3.8 or newer, standard library only.
- **Runs on your own machine.** It listens on 127.0.0.1 only.
- **Works without keys.** Every site shows its public results. Your own keys add what your account may see.
- **The same search every time.** Fixed rules pick the error line, clean it and build the search.

## Quick start

    python3 rhfind.py

It opens http://127.0.0.1:8765 in your browser. Keep the terminal open while you use it; Ctrl-C stops it.

To start it without a terminal, install it once:

    python3 rhfind.py --install

That adds a `rhfind` command in `~/.local/bin` and, on Linux, **rhfind** in your app menu. Started from the menu it
runs in the background, and **Quit** on the page stops it.

| Option | What it does |
|---|---|
| `--port N` | use another port (default 8765) |
| `--no-open` | start without opening the browser |
| `--install` | add the `rhfind` command and the app-menu entry |
| `--public` | for a shared server: public results only, no Keys page (see below) |
| `--version` | print the version |

## Keys

No key is required. Each one is optional and only adds what your own sign-in can see. Enter them on the **Keys**
tab.

| Key | Sites it is used for | Without it | Where you create it |
|---|---|---|---|
| Red Hat offline token | knowledge articles, Red Hat's suggestions, documentation, errata, CVEs | public results | https://access.redhat.com/management/api |
| Atlassian e-mail address and API token (both) | Jira, Confluence | Jira: public issues. Confluence: nothing | https://id.atlassian.com/manage-profile/security/api-tokens |
| Bugzilla API key | Bugzilla | public bugs | https://bugzilla.redhat.com, Preferences, API Keys |
| GitHub token (no scopes needed) | upstream search of Pulp and Candlepin | 10 searches a minute instead of 30 | https://github.com/settings/tokens |
| Lightning address (not a key) | the link that searches your cases | no cases link | copy it from your browser, for example `https://yourcompany.lightning.force.com` |

- Keys are saved in `~/.config/rhfind/keys.json`, readable only by you. Set `RHFIND_CONFIG` to keep the file
  somewhere else.
- Each key is sent only to the site it belongs to. The page never shows a saved key again; you can replace or
  remove one.
- A key that a site refuses is reported on that site's card, and the card falls back to public results.
- Each person uses their own keys. Do not share a key or a keys file.

![The Keys tab](docs/images/keys.png)

## How it works

```mermaid
flowchart LR
    A[Your paste or words] --> B[Pick the line that carries the error]
    B --> C[Clean it: dates, host names, addresses and ids out]
    C --> D[Build the search: the message, then its distinctive words]
    D --> E1[Customer Portal: articles, suggestions, docs, errata, CVEs]
    D --> E2[Jira and Confluence]
    D --> E3[Bugzilla]
    D --> E4[Upstream: Redmine and GitHub]
    D --> E5[Lightning: a link only]
    E1 --> F[One page: best matches, status, your release]
    E2 --> F
    E3 --> F
    E4 --> F
    E5 --> F
```

1. **Pick the line.** From a paste of several lines it takes the one that carries the error: the last error line of
   a Python or Ruby traceback, the last `Caused by:` of a Java trace, the first line of a kernel oops, the `msg` or
   `error` of a JSON or `key=value` line. The other error lines are offered as buttons.
2. **Clean it.** Dates, the host name of a syslog prefix, host names, addresses, UUIDs, process numbers and package
   versions are taken out. The page shows what was actually searched.
3. **Build the search.** A long line is searched by the message of its exception first. If a site finds nothing,
   its distinctive words are tried once. For knowledge articles a message of several clauses is searched whole and
   by its last clause, and the two answers are merged. Short names are read as the words the sites use (CV as content view, AK as
   activation key; the table `ABBR` in `rhfind.py`).
4. **Ask every site at once.** One search is one to four requests per site. Nothing is downloaded in
   bulk. Answers are remembered for ten minutes while rhfind runs.
5. **Show one page.** Each site's results keep that site's order. Jira and Bugzilla have no useful order of their
   own, so their first page is ordered by how much of the search each result holds.

## Reading the results

![A whole results page](docs/images/results-full.png)

- **Searched for** shows the words the sites were asked for, your release, and two Google links for the same words.
- **Search a part** offers the clauses of the line as buttons; press one to search only that part.
- **Suggested by Red Hat** is the Customer Portal's own matcher: given your text, the product and the release, it
  returns the solutions, articles, guides and errata it would suggest, in its own order.
- **Found** says what each site returned, and in grey the sites with nothing, the ones that need your sign-in and
  the ones not searched. Click one to go to it.
- **Best matches** lists the closest result from each site. A bug or erratum that the article names is marked
  *named in the article above*.
- Every result carries a **match tag** (*exact phrase*, *all words in title*, *all words*, *missing stale_lock*) and a
  **status** in colour: green for fixed or done, blue for being worked on, amber for open, grey for closed without a
  fix. Errata and CVEs show their severity.
- The summary under a result is the sentence of its text that holds the most searched words. Click it to read the
  whole text.
- An ID in a result (a bug key, an erratum, a CVE, an article number) is a button that searches for it.
- **copy** copies a result's title and address. **links** shows what a Jira issue links to.
- CVEs are searched only for a CVE, an erratum, a short name or security words. *Search CVEs anyway* is one click.
- **Sources** picks which sites to search. **exact phrase** treats everything you typed as one phrase, and
  **newest first** orders every site by date. Your own operators work: `"a phrase"` and `-word`.

## Your release

Type the release you work on in the version box (`6.15`, `RHEL 9.4`, `OCP 4.14`, `AAP 2.5`), or leave it empty and
rhfind reads it from the paste when the paste names one. Then:

- a Jira issue or Bugzilla bug says how its fix relates to your release: *fixed in 6.14.0, before 6.15: should
  already be in it*, *fixed in 6.16.0, later than 6.15*, *no fix version yet*;
- the Errata card shows the errata that fix the bugs and issues found for your text;
- a guide page links your release's copy when there is one;
- a knowledge article says which releases it names.

After a search you can also narrow every site to one product. Jira and Bugzilla use their own product names: the
table `PRODUCTS` in `rhfind.py` maps them (add a line for another product).

## Saved, Recent and themes

- **Saved.** The star on a result keeps it in your own list, with a note and tags if you add them. After a search,
  a number on the Saved tab says how many saved items match it. The list is `~/.config/rhfind/saved.json`, readable
  only by you. You can export it and import it on another machine.
- **Recent.** Off unless you switch it on. Your browser then keeps your last 25 searches: only the cleaned text and
  the release, never your whole paste.
- **Themes.** The theme link switches between light, dark and neon. Your browser remembers the choice.

![The Saved tab](docs/images/saved.png)

| Dark | Neon |
|---|---|
| ![Dark theme](docs/images/results-dark.png) | ![Neon theme](docs/images/results-neon.png) |

## What it keeps and what it sends

- Search text is not written to disk or printed. The only things kept are your keys and what you save yourself.
- Each site receives only the cleaned search text, the same as typing it into that site's search box.
- Cases are never read. The Lightning link opens the search in Lightning itself, in your browser, with your own
  sign-in.

## On a shared server

`python3 rhfind.py --public` is for a copy that several people reach through another app. It shows public results
only, has no Keys page, reads no keys file, and leaves out Confluence and Lightning. It still listens on 127.0.0.1
only; the other app passes requests on to it.
