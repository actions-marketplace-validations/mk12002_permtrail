# Permtrail — distribution, open-source & promotion playbook

Everything needed to publish Permtrail to PyPI, set the GitHub repository up as a
real open-source project, cut a release, and promote it — in the order you'd
actually do it. Steps that need **your accounts and a human click** can't be
automated from inside the repo; those are marked ⬜.

- **Part A — [Publish to PyPI](#part-a--publish-to-pypi)**
- **Part B — [Set up GitHub as an open-source project](#part-b--set-up-github-as-an-open-source-project)**
- **Part C — [Cut a release](#part-c--cut-a-release)**
- **Part D — [Promotion playbook](#part-d--promotion-playbook)**
- **Part E — [After launch: metrics & follow-through](#part-e--after-launch-metrics--follow-through)**

Legend: ⬜ you must do it (account / click) · ✅ already in the repo · 💡 how/why.

---

## Part A — Publish to PyPI

### A.0 Accounts (once, ever)

- ⬜ Create a **PyPI** account: <https://pypi.org/account/register/> — and turn on
  **2FA** (required to upload).
- ⬜ Create a **TestPyPI** account (separate site, separate login):
  <https://test.pypi.org/account/register/> — for dry-runs.
- 💡 You do **not** need to create API tokens if you use Trusted Publishing (A.4),
  which is the recommended path and is already wired into `release.yml`.

### A.1 Know what you're shipping  ✅

Already correct in `pyproject.toml`:

- **Distribution name:** `permtrail` (what `pip install` uses). Free on PyPI as of
  Dec 2026 — claim it soon; PyPI only reserves a name once something is registered.
- **Version:** `0.1.0`, set in `pyproject.toml`. (Also mirrored in
  `src/permtrail/__init__.py`, `CITATION.cff`, `.zenodo.json` — keep them in step.)
- **Entry point:** `permtrail = "permtrail.cli:main"` → installs the `permtrail` command.
- **Build backend:** setuptools; **src layout** (`src/permtrail/`).
- **Runtime dependency:** `ruamel.yaml` only. Package data (`py.typed`, `data/*.json`)
  is declared, so the built-in role data ships inside the wheel.

### A.2 Build and inspect locally (do this first, every time)

```bash
python -m pip install --upgrade build twine
rm -rf dist build *.egg-info
python -m build                      # produces dist/permtrail-0.1.0.tar.gz + .whl
python -m twine check dist/*         # validates the README renders on PyPI
```

Then **confirm the wheel actually works and is complete** in a throwaway venv:

```bash
python -m venv /tmp/pt && . /tmp/pt/bin/activate   # Windows: /tmp/pt/Scripts/activate
pip install dist/permtrail-0.1.0-py3-none-any.whl
permtrail version
permtrail scan path/to/any/manifests --stdout --format json | head
python -c "import permtrail, permtrail.ai; print('import OK')"
deactivate
```

💡 Also peek inside the wheel to be sure `data/*.json` and `py.typed` are present:
`python -m zipfile -l dist/permtrail-0.1.0-py3-none-any.whl`.

### A.3 Dry-run on TestPyPI (optional but recommended for a first release)

```bash
python -m twine upload --repository testpypi dist/*
# then, in a clean venv, install from TestPyPI (pulling deps from real PyPI):
pip install --index-url https://test.pypi.org/simple/ \
            --extra-index-url https://pypi.org/simple/ permtrail
```

💡 TestPyPI is a full separate instance; a successful upload + install here means the
real one will work. You cannot reuse a version number, so if you re-test, bump a local
suffix (e.g. `0.1.0rc1`) or clean up on TestPyPI.

### A.4 Claim the name + first publish — via Trusted Publishing (recommended)

You do **not** need to upload a manual token-authenticated build to reserve the name.
PyPI supports a **"pending publisher"** for projects that don't exist yet — set it up
and the first `release.yml` run both creates the project and publishes it.

- ⬜ Go to <https://pypi.org/manage/account/publishing/> → **Add a pending publisher**:
  - **PyPI Project Name:** `permtrail`
  - **Owner:** `mk12002`
  - **Repository name:** `permtrail`
  - **Workflow name:** `release.yml`
  - **Environment name:** `pypi`
- 💡 This authorizes GitHub Actions (via OIDC) to publish `permtrail` with no stored
  secret. When `release.yml` runs on your version tag, it mints a short-lived token
  automatically. After the first successful publish, the "pending" publisher becomes a
  normal one.

**Alternative (manual first upload, if you prefer to grab the name this minute):**

```bash
python -m twine upload dist/*        # prompts for your PyPI token; reserves 'permtrail'
```

Then still set up Trusted Publishing (above) so future releases are tokenless.

### A.5 Verify the PyPI release  ⬜

- ⬜ Page live and README renders: <https://pypi.org/project/permtrail/>
- ⬜ Clean-venv install from **real** PyPI: `pip install permtrail && permtrail version`
- ⬜ The project URLs (Homepage/Repo/Docs/Changelog/Issues) resolve from the sidebar.

### A.6 Versioning going forward

- Follow **SemVer**: patch for fixes, minor for backward-compatible features
  (the AI `explain` command was a minor), major for breaking CLI/JSON-schema changes.
- A published version is **immutable**. You can `yank` a broken release
  (`twine`/PyPI UI) so new installs skip it, but you can never overwrite it — always
  bump and re-release.

---

## Part B — Set up GitHub as an open-source project

### B.1 Rename the repo and repoint your clone  ⬜

- ⬜ **Settings → General → Repository name** → `permtrail`.
- ⬜ `git remote set-url origin https://github.com/mk12002/permtrail.git`
- 💡 Every link, image path, docs URL and Action reference in the repo already uses
  `permtrail`, so nothing else changes. GitHub auto-redirects the old URL, but update
  the remote so pushes go to the canonical name.

### B.2 Fill in "About"  ⬜

- ⬜ Repo home → **About** (gear) →
  - **Description:** *Kubernetes RBAC & pod-security attack-path analyzer — offline, deterministic, explainable.*
  - **Website:** `https://mk12002.github.io/permtrail/` (once Pages is live)
  - **Topics:** `kubernetes`, `rbac`, `kubernetes-security`, `security`,
    `attack-path`, `static-analysis`, `sarif`, `devsecops`, `cli`, `python`
- 💡 Topics are how people browsing GitHub/`Topics` and search actually find you. No
  topics = effectively invisible.

### B.3 Social preview image  ⬜

- ⬜ **Settings → General → Social preview** → upload a 1280×640 PNG.
- ✅ **Ready to upload:** `docs/images/social-preview.png` (exactly 1280×640, on-brand,
  shows the wordmark, the one-line value prop, a sample escalation chain, and the
  "verified against the live authorizer" line). The editable source is
  `docs/images/social-preview.svg` — re-render with headless Chrome if you tweak it.
- 💡 This is the card shown when the repo is linked on LinkedIn/X/Slack/HN. A good card
  measurably lifts click-through.

### B.4 Community health files  ✅ (verify the green checks)

Already present: `README.md`, `LICENSE` (Apache-2.0), `CODE_OF_CONDUCT.md`,
`CONTRIBUTING.md`, `SECURITY.md`, `.github/ISSUE_TEMPLATE/*`,
`.github/PULL_REQUEST_TEMPLATE.md`, `CITATION.cff`.

- ⬜ Confirm GitHub shows them all: **Insights → Community Standards** — aim for 100%.

### B.5 Turn on the security features  ⬜

- ⬜ **Settings → Advanced Security / Security:**
  - **Dependabot alerts** + **Dependabot security updates** → On (`dependabot.yml` ✅ exists).
  - **Secret scanning** + **Push protection** → On.
  - **Private vulnerability reporting** → On (lets people report privately, matching
    your `SECURITY.md` policy).
  - **Code scanning (CodeQL)** ✅ `codeql.yml` already runs — confirm it's green.

### B.6 Protect `main`  ⬜

- ⬜ **Settings → Branches → Add branch ruleset (or protection rule)** for `main`:
  - Require a pull request before merging.
  - Require status checks to pass → select the **CI** checks (tests, lint, type, and
    the offline-scan + live-validation jobs).
  - Require branches up to date; block force-pushes and deletion.
- 💡 This makes the green badge mean something and protects the merge gate the whole
  project is about.

### B.7 Discussions, labels, pinned issues  ⬜

- ⬜ **Settings → Features → Discussions** → On (Q&A + announcements).
- ⬜ Create a few **good first issue** / **help wanted** labelled issues (e.g. "add
  rule X", "support external-dns chart values in the hunt script"). This is the single
  best way to convert a star-giver into a contributor.
- ⬜ Pin 1–2 issues: a roadmap/▢ "what to build next" thread and a "where used / field
  reports" thread.

### B.8 Docs site (GitHub Pages)  ⬜

- ⬜ **Settings → Pages → Source: GitHub Actions.** The `docs.yml` workflow builds and
  deploys MkDocs on the next push to `main`. Then set the About → Website to the Pages URL.

### B.9 Releases + DOI (make the project citable and provably yours)

A **DOI** is a permanent, citable identifier for the project, with you named as author and
a timestamp — it's one of the strongest "this is mine" records you can have, alongside the
LICENSE copyright line and your git history. The free, standard path for software is
**Zenodo** (run by CERN), and it's already wired up here (`.zenodo.json` carries the
author/metadata). You don't pay, and you don't need any academic affiliation.

**Do it in this order:**

1. ⬜ **(Recommended first) Get an ORCID iD** — free, 2 minutes, at <https://orcid.org>.
   It ties this repo, the DOI, and any future paper to one verified identity. Then
   uncomment the `orcid:` line in `CITATION.cff` and add `"orcid"` to your creator in
   `.zenodo.json`.
2. ⬜ **Rename the GitHub repo to `permtrail` first** (Section B.1) — Zenodo archives
   whatever the repo is called at release time.
3. ⬜ **Turn the Zenodo switch on:** sign in to <https://zenodo.org> **with GitHub** →
   **Settings → GitHub** → flip the toggle **ON** for `mk12002/permtrail`. Do this
   **before** you publish the release, or Zenodo won't catch it.
4. ⬜ **Publish a GitHub Release** (Part C). Zenodo automatically archives a snapshot and
   **mints the DOI** — no further action needed to create it.
5. ⬜ **You get two DOIs.** A *version DOI* (points at v0.1.0 forever) and a *concept DOI*
   (always resolves to the newest version). **Use the concept DOI** everywhere citations
   live, so they never go stale.
6. ⬜ **Wire the concept DOI back in:**
   - `README.md` — uncomment the DOI badge line and paste the number (placeholder already
     in place).
   - `CITATION.cff` — uncomment the `doi:` line and paste the concept DOI.
   - That's it; GitHub's "Cite this repository" button then shows a DOI-backed citation.
7. ⬜ **Verify the Zenodo record** after it appears: author name, ORCID, and license read
   from `.zenodo.json` / `CITATION.cff`, but confirm they're right on the record page.

> Already done for you: `LICENSE` carries `Copyright 2026 Mohit Kumar and Permtrail
> contributors`; `CITATION.cff` and `.zenodo.json` name you as author; your local git
> identity is set to your GitHub `noreply` email so pushed commits attribute to you
> **without exposing a personal email**. Copyright exists automatically on authored work —
> no office filing is needed. A name **trademark** is separate and optional (only pursue it
> if you later want exclusive commercial rights to "Permtrail").

Condensed release mechanics are in **Part C**; the authoritative runbook is
[`RELEASING.md`](RELEASING.md).

---

## Part C — Cut a release

Condensed; the authoritative runbook (incl. Zenodo/DOI) is [`RELEASING.md`](RELEASING.md).

1. ⬜ Confirm the version in `pyproject.toml`, `src/permtrail/__init__.py`,
   `CITATION.cff`, `.zenodo.json` (all `0.1.0`).
2. ⬜ In `CHANGELOG.md`, move `## [Unreleased]` under `## [0.1.0] — <today>` and add the
   compare/tag links at the bottom.
3. ⬜ Local gate, then tag and push:
   ```bash
   pytest -q && ruff check . && mypy src/permtrail
   git add -A && git commit -m "Release v0.1.0"
   git tag v0.1.0
   git push origin main --tags
   ```
   💡 The tag triggers `release.yml`: it builds sdist+wheel, **verifies the wheel runs
   a full offline scan**, checks the tag matches the version, publishes to PyPI via the
   trusted publisher (Part A.4), and pushes `ghcr.io/mk12002/permtrail`. Watch it in
   **Actions**. After the first image, make the GHCR package public under
   **Profile → Packages**.
4. ⬜ Set up the **Zenodo ↔ GitHub** switch (<https://zenodo.org> → Settings → GitHub →
   `mk12002/permtrail` → On) **before** publishing the release.
5. ⬜ **Releases → Draft a new release** → tag `v0.1.0` → paste
   [`docs/RELEASE_NOTES_v0.1.0.md`](docs/RELEASE_NOTES_v0.1.0.md) → Publish. Zenodo mints
   the DOI; add its badge to `README.md` and the `doi:` to `CITATION.cff`.
6. ⬜ **Post-release cleanup:** in `README.md`/`docs/CI_RECIPES.md`, swap any
   `mk12002/permtrail@main` references for `@v0.1.0` and drop the "not on PyPI yet" note.

---

## Part D — Promotion playbook

### D.0 Principles (read once)

- **Private-first on any findings.** The public-chart hunt surfaced a real, tightenable
  pattern in a few popular charts. Do **not** name any project publicly until it has
  merged or acknowledged a fix — this is Permtrail's own `SECURITY.md` policy, and the
  rollout for it is in your private `permtrail-disclosure/ROLLOUT_PLAN.md`. Launch posts
  talk about the **method and the aggregate**, not call-outs.
- **Honesty is the pitch.** Permtrail's edge is that it separates by-design access from
  avoidable mistakes and admits uncertainty (MEDIUM confidence, false-positive notes).
  Market exactly that. No "finds all your vulns."
- **Reproducibility is credibility.** Every number you quote should be re-derivable from
  a scripted run in the repo. Link it.

### D.1 Pre-launch readiness checklist

- ⬜ `pip install permtrail` works (Part A done).
- ⬜ Docs site live; README renders the animated demo (`docs/images/demo.svg`) and the
  live-validation screenshot.
- ⬜ 3–6 **good first issues** open (people who star often want a way in).
- ⬜ A pinned "field reports / where are you using this?" discussion.
- ⬜ Decide your headline. Suggested: *"Your Kubernetes linter finds misconfigs.
  Permtrail finds the path from a CI token to cluster-admin — offline, with the fix."*

### D.2 Launch-day sequence

1. Publish the GitHub Release + confirm PyPI + docs are live.
2. Post the **canonical long-form blog** first (Hashnode or Dev.to) — it's the thing
   everything else links to.
3. Then the short posts (LinkedIn, X) and the community posts (Reddit, HN), each linking
   the blog + repo. Space them over the day, not all at once.
4. Be at your keyboard for the next few hours. Early comments/questions decide whether a
   thread lives or dies; fast, humble replies convert lurkers into stars.

### D.3 Channels, and how to use each

| Channel | What to post | Notes |
|---|---|---|
| **Hashnode / Dev.to** | The canonical technical deep-dive (draft provided) | Cross-post with a canonical URL so you don't split SEO. Tag `kubernetes`, `security`, `devops`, `python`. |
| **Reddit r/kubernetes** | A genuine "I built this, here's the idea and the evidence" post (draft provided) | Lead with the problem, not the tool. No marketing voice. Link blog + repo. Check for a monthly "share your projects" thread first. |
| **Hacker News — Show HN** | `Show HN: Permtrail – trace who can reach cluster-admin in your Kubernetes RBAC` (draft provided) | Put repo URL in the url field; post the body as your own first comment. Weekday ~8–10am US Eastern. |
| **Lobste.rs** | Same, tagged `security`/`devops` | Invite-only; post if you have an account. |
| **LinkedIn** | The two short posts (drafts provided) | Native text + the demo GIF/PNG; put the repo link in the first comment (LinkedIn de-ranks external links in the body). |
| **X / Twitter** | A short thread: problem → the one-sentence output → offline/opt-in-AI → link | Attach the demo. |
| **Kubernetes Slack** (`#kubernetes-security`, `#sig-auth`) & **CNCF Slack** | A short, non-spammy heads-up where on-topic | Read the room; contribute to discussions, don't drive-by advertise. |
| **Artifact Hub** | List the Helm/OCI image if you publish one | Discoverability for k8s folks. |
| **"Awesome" lists** | PRs to `awesome-kubernetes`, `awesome-k8s-security`, `awesome-devsecops` | One-line entry; link repo. Highest-ROI durable traffic. |
| **Medium — InfoSec Write-ups / Better Programming** | A re-post of the canonical blog | Reaches a different audience. |

### D.4 Your ready-to-use content

Drafts are saved outside the repo (so marketing copy isn't committed to the OSS tree):
`~/Documents/permtrail-launch/` —
- `linkedin-launch.md` — short launch post.
- `linkedin-chart-hunt.md` — the "I scanned the 19 most-deployed charts" post (aggregate, no names).
- `blog-devto.md` — the canonical technical deep-dive.
- `blog-hashnode.md` — Hashnode-tuned variant.
- `show-hn.md` — Show HN title, url, and first-comment body (plain, caveats upfront).
- `reddit-r-kubernetes.md` — r/kubernetes post (technical, shows the chain, honest limits).

Edit the voice to sound like you before posting; they're a strong first draft, not a
script.

### D.5 The ongoing loop

- Reply to every issue/PR within a day for the first month. Responsiveness is what
  retains contributors.
- Keep `CHANGELOG.md` current; cut small, frequent releases — each is a reason to post
  an update.
- Re-run the public-chart hunt on a schedule so your "field results" stay current, and
  (once fixes land) add an honest "Field results" section to the README.

---

## Part E — After launch: metrics & follow-through

- ⬜ Watch **Insights → Traffic** (views/clones/referrers) to learn which channel worked.
- ⬜ Watch PyPI download stats (e.g. pypistats.org) and GHCR pulls.
- ⬜ Convert recurring questions into docs/FAQ entries.
- ⬜ Track the private disclosures (rollout plan); when a fix merges, you've earned the
  right to tell that story publicly — the single most credible thing you can post.
- ⬜ Optional credibility tiers: arXiv paper (`paper/`), a DOI badge, an OWASP Kubernetes
  contribution (`docs/OWASP_KUBERNETES_MAPPING.md`).

---

### Appendix — quick status of what's already done ✅

Repo scaffolding in place: Apache-2.0 license, Code of Conduct, Contributing, Security
policy, issue/PR templates, Dependabot, CI (tests + lint + type + offline-scan +
live-validation), CodeQL, docs workflow, release workflow (trusted publishing + GHCR),
CITATION.cff, `.zenodo.json`, release notes. What's left is almost entirely **account
clicks** (Parts A.0/A.4, B.1–B.8) and **pushing the tag** (Part C).
