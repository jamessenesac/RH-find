# rhfind

One search box over the Red Hat sites. Paste an error, a log line or a traceback, and rhfind searches every site
at the same time and puts the answers side by side.

*rhfind is an independent project. It is not an official Red Hat product and is not supported by Red Hat.*

![rhfind results for a pasted error](docs/images/results-light.png)

*The search screenshots on this page show made-up example data. The Release and Repositories pages show Red Hat's
public facts about Satellite.*

It searches knowledge articles and solutions, product documentation, errata, CVEs, Jira, Bugzilla,
Confluence and the upstream projects behind Satellite (Foreman, Katello, Pulp, Candlepin) with their source code, and
asks the Customer Portal for its own suggestions. With your own sign-in it can search support cases too, when you ask.

Two more tabs answer the questions around a search: **Release** puts what Red Hat publishes about one product version
on one page, and **Repositories** shows which repositories a version needs and what is in them.

- **One file, nothing to install.** Python 3.8 or newer, standard library only.
- **Runs on your own machine.** It listens on 127.0.0.1 only.
- **Works without keys.** Every site shows its public results. Your own keys add what your account may see.
- **Two ways to search.** *Tuned* shortens your line, searches it in several forms and merges the answers; *plain*
  sends it to each site as you wrote it. One click switches between them.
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
page, in the settings menu (the gear).

| Key | Sites it is used for | Without it | Where you create it |
|---|---|---|---|
| Red Hat offline token | knowledge articles, Red Hat's suggestions, documentation, errata, CVEs, support cases, and the packages and errata of a repository | public results; no cases, no repository contents | https://access.redhat.com/management/api |
| Red Hat search key | the public Customer Portal search: knowledge articles, Red Hat's suggestions, documentation, errata, packages | not sent. It is not needed while your offline token works | Red Hat gives these keys to registered applications |
| Atlassian e-mail address and API token (both) | Jira, Confluence | Jira: public issues. Confluence: nothing | https://id.atlassian.com/manage-profile/security/api-tokens |
| Bugzilla API key | Bugzilla | public bugs | https://bugzilla.redhat.com, Preferences, API Keys |
| GitHub token (no scopes needed) | upstream search on GitHub (Foreman, Katello, Pulp, Candlepin) and the Source code card | Upstream: 10 searches a minute instead of 30. Source code: not searched | https://github.com/settings/tokens |
| Lightning address (not a key) | the link that searches your cases | no cases link | copy it from your browser, for example `https://yourcompany.lightning.force.com` |

- Keys are saved in `~/.config/rhfind/keys.json`, readable only by you. Set `RHFIND_CONFIG` to keep the file
  somewhere else.
- Each key is sent only to the site it belongs to. The page never shows a saved key again; you can replace or
  remove one.
- A key that a site refuses is reported on that site's card, and the card falls back to public results.
- Each person uses their own keys. Do not share a key or a keys file.

![The Keys page](docs/images/keys.png)

## How it works

```mermaid
flowchart LR
    A[Your paste or words] --> B[Pick the line that carries the error]
    B --> C[Clean it: dates, host names, addresses and ids out]
    C --> D[Tuned: several forms of the line, merged. Plain: the line as written]
    D --> E1[Customer Portal: articles, suggestions, docs, errata, CVEs]
    D --> E2[Jira and Confluence]
    D --> E3[Bugzilla]
    D --> E4[Upstream: Redmine and GitHub, issues and source code]
    D --> E5[Support cases: only when you ask, signed in as you]
    E1 --> F[One page: every site's answers, status, your release]
    E2 --> F
    E3 --> F
    E4 --> F
    E5 --> F
```

1. **Pick the line.** From a paste of several lines it takes the one that carries the error: the last error line of
   a Python or Ruby traceback, the last `Caused by:` of a Java trace, the first line of a kernel oops, the `msg` or
   `error` of a JSON or `key=value` line. The other error lines are offered as buttons.
2. **Clean it.** Dates and times, the host name of a syslog prefix, host names, addresses, UUIDs, process numbers
   and package versions are taken out. The page shows what was actually searched.
3. **Build the search.** This depends on the search mode (see below). In plain mode the cleaned line goes to each
   site as it is. The Customer Portal refuses a search that holds some file paths (a path under `/var/log`, for
   one): such a path is searched as its words, which find the same documents, and in plain mode the card says so. In tuned mode a long line is turned into several shorter forms: the message of its exception, the
   same message without quoted names and paths, its distinctive words, and its few topic words. For knowledge
   articles and Jira every form is searched and the answers are merged by rank, so a result that several forms
   agree on leads. On the other sites the next form is tried when one finds nothing, and when the first results do
   not mention the topic words, a search for those words is mixed in and the card says so. Short names are read as
   the words the sites use (CV as content view, AK as activation key; the table `ABBR` in `rhfind.py`), and
   upstream a Red Hat command is searched under its upstream name (`satellite-installer` as `foreman-installer`).
   Error numbers and codes such as `Errno 13`, `404` or `ORA-01555` are kept in both modes.
4. **Ask every site at once.** In plain mode each site gets one search; in tuned mode up to six. Nothing is
   downloaded in bulk. Answers are remembered for ten minutes while rhfind runs.
5. **Show one page.** In plain mode each site's results keep that site's own order. In tuned mode the merged
   knowledge results keep their first answer, and below it the results that name a program, a class or a file from
   your line come before those that only share common words; Jira and Bugzilla, which have no useful order of their
   own, are ordered by how much of the search each result holds; and a Best matches list leads the page.

### Plain and tuned

The **search: tuned** switch beside the theme link changes the mode, runs the search again, and is remembered by your
browser. Tuned is the default.

| | Tuned | Plain |
|---|---|---|
| What each site receives | shortened forms of the line | the cleaned line, as you wrote it |
| Searches per site | up to six (every form for knowledge articles and Jira, other forms elsewhere when nothing comes back) | one |
| Order of results | knowledge articles and Jira merged by rank; Jira and Bugzilla by how much of the search a result holds | each site's own |
| Best matches | yes | no |

Tuned suits a pasted error or log line; plain suits words you have already picked and want searched exactly. Your
own operators (`"a phrase"`, `-word`) and the **exact phrase** box work in both.

## Reading the results

![A whole results page](docs/images/results-full.png)

- **Searched for** shows the words the sites were asked for, your release, and two Google links for the same words.
- **Search a part** offers the clauses of the line as buttons; press one to search only that part.
- **Suggested by Red Hat** is the Customer Portal's own matcher: given your whole cleaned line, the product and the
  release, it returns the solutions, articles, guides and errata it would suggest, in its own order.
- **also in Suggested** and **also in Articles** mark an article that both the knowledge search and Red Hat's matcher
  found.
- **Found** says what each site returned, and in grey the sites with nothing, the ones that need your sign-in and
  the ones not searched. Click one to go to it.
- **Best matches** (tuned mode) lists the closest result from each site. A bug or erratum that the article names is marked
  *named in the article above*.
- Each result line says what it is:
  - an article or solution: its number, product and date (`Solution 3153991 · Red Hat Subscription Management · 2026-04-07`);
  - an erratum: its severity, the products and releases it is for, and its one-line summary;
  - a CVE: its severity and CVSS score, the affected packages, and a short status per release
    (`fix deferred: RHEL 7 · not affected: RHEL 8, 9, 10`);
  - a documentation page: the product and version, the guide and the section.
- Every result carries a **match tag** (*exact phrase*, *all words in title*, *all words*, *missing stale_lock*) and a
  **status** in colour: green for fixed or done, blue for being worked on, amber for open, grey for closed without a
  fix. Errata and CVEs show their severity.
- The summary under a result is the sentence of its text that holds the most searched words. Click it to read the
  whole text.
- An ID in a result (a bug key, an erratum, a CVE, an article number) is a button that searches for it.
- A Bugzilla bug that Red Hat moved to Jira says *continued in Jira* with the issue's key, which is a button. A Jira
  fix version says when it was released, or its planned date when Jira gives one.
- **copy** copies a result's title and address. **links** shows what a Jira issue links to.
- CVEs are searched only for a CVE, an erratum, a short name or security words. *Search CVEs anyway* is one click.
- **Support cases** are searched only when you press *Search cases*, with your Red Hat offline token. You see the
  cases your account may read. With a Lightning address set, a link runs the same search in Lightning.
- **Upstream** shows the Foreman project's Redmine issues and, from GitHub, the issues and pull requests of Pulp,
  Candlepin, Foreman and Katello. Upstream version numbers are not Satellite versions.
- **Source code** searches the Foreman and Katello projects on GitHub for the names your text quotes (an option, a
  variable, a task, a file) and links each hit to its line. It needs a GitHub token and is searched only when the
  text holds such a name; *Search source code anyway* is one click.
- **Sources** picks which sites to search. **exact phrase** treats everything you typed as one phrase, and
  **newest first** orders every site by date. Your own operators work: `"a phrase"` and `-word`.
- The **date** list keeps results updated in the past month, year, 2 years or 5 years, on every site.
- The **bugs** list filters the Jira and Bugzilla cards: open only, fixed only, or everything but the issues closed
  without a fix.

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

## The Release tab

![The Release tab for one product version](docs/images/release.png)

Pick a product and a version (`sat 6.16`, `rhel 9.4`, `ocp 4.18`) and one page shows what Red Hat publishes about it.
Which cards appear depends on the product:

- **Support dates**: each phase and its end date, and the phase the version is in today.
- **Releases**: every update of the version with its date and erratum, and the versions planned next.
- **Packages**: the packages of the version and their builds, with a search box.
- **Check a package list**: paste the output of `rpm -qa` to compare it with the version.
- **Repositories**: the ones its install guide tells you to enable.
- **What is inside** and **Runs on**: component versions and the RHEL releases it runs on.
- **Documentation**: its guides, release notes and known issues, with a search over that version's guides.
- **Critical fixes**: the security updates and CVEs of the last 90 days.

Every card names its source and the day it was read. Add products to **My products** to see their new versions and
support changes on the start page.

## The Repositories tab

![The Repositories tab for one product version](docs/images/repositories.png)

- Pick a product and version to see the repositories it needs, the optional ones and those for its hosts.
- Find a repository by a part of its name, a product or a version. Star the ones you use.
- Look up a package by name: its builds, and the repositories that hold it.
- Open a repository for its packages and newest errata. This part needs your Red Hat offline token.

## Saved, Recent, themes and layout

- **Saved.** The star on a result keeps it in your own list, with a note and tags if you add them. After a search,
  a number on the Saved tab says how many saved items match it. The list is `~/.config/rhfind/saved.json`, readable
  only by you. You can export it and import it on another machine. The same tab keeps commands you use often, to copy.
- **Recent searches.** In the settings menu. Off unless you switch it on. Your browser then keeps your last 25 searches: only the cleaned text and
  the release, never your whole paste.
- **Themes.** The theme link switches between light, dark and neon. Your browser remembers the choice.
- **Wide.** On a large screen, the **wide** switch shows more, narrower columns of cards.
- **Arrange cards.** With the **arrange cards** switch on, each card can be moved with its arrows or by dragging its title
  bar, and folded to its title. Your browser keeps the order; **reset order** restores the standard one, and
  switching the option off shows the standard order without losing yours.

![The Saved tab](docs/images/saved.png)

| Dark | Neon |
|---|---|
| ![Dark theme](docs/images/results-dark.png) | ![Neon theme](docs/images/results-neon.png) |

## What it keeps and what it sends

- Search text is not written to disk or printed. What is kept is your keys, what you save
  yourself, and copies of Red Hat's public release and repository facts.
- Each site receives only the cleaned search text, the same as typing it into that site's search box.
- A package list checked on the Release tab goes to Red Hat's package service as package names and versions. It is
  not kept.
- Support cases are searched only when you ask, with your own token, and nothing of them is kept.

## On a shared server

`python3 rhfind.py --public` is for a copy that several people reach through another app. It shows public results
only, has no Keys page, reads no keys file, and leaves out Confluence, support cases and Source code. It still listens
on 127.0.0.1 only; the other app passes requests on to it.

A shared copy can search the Customer Portal signed in all the same: keep a Red Hat offline token in a file that only
the server can read and name the file in `RHFIND_REDHAT_TOKEN_FILE`. `RHFIND_SEARCH_KEY_FILE` does the same for a
search key. Everyone who reaches that copy then sees what that account may see.

On a shared copy each person's saved list and commands are kept in their own browser, not on the server.
