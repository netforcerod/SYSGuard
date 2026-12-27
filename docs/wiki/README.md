# SYSGuard Wiki sources / Sorgenti della Wiki

The versioned Markdown sources for the bilingual Wiki live here.
Le sorgenti Markdown bilingui della Wiki sono versionate qui.

- [Italiano — Home](it/Home.md)
- [English — Home](en/Home-en.md)
- [Public GitHub Wiki](https://github.com/netforcerod/SYSGuard/wiki)

The Italian `Home` remains the default Wiki landing page, preserving all
existing Italian page names and links. Every page includes a language switch
to its counterpart. A single shared sidebar and footer serve both languages.

English pages provide an English overview, while detailed guides and man
pages that have not yet been translated are explicitly linked as Italian.
The application itself is not localized by this documentation change.

## Validate and render

From the repository root, as a normal user:

```bash
python3 -I docs/wiki/render.py
python3 -I docs/wiki/render.py --output /absolute/path/to/new-wiki-preview
```

The output must be a new directory outside the source repository. The renderer
validates local Markdown page links, language switches, sidebar coverage and
canonical documentation paths/headings. It converts relative Wiki page links
to public GitHub Wiki URLs. It creates 14 content pages and 2 shared navigation
files, without copying this README or the renderer to the Wiki.

No Git command, network request, automatic publication or overwrite is
performed. A failure during output creation may leave an incomplete preview;
inspect it and use a new directory. No external URL availability is attested.

## Publication policy

Edit and review the sources through a normal pull request in the main
repository before rendering a publication from an approved commit.
The Wiki has a separate Git repository: publishing its projection is a
distinct maintenance action, not the same as merging the source PR.
Compare the existing Wiki, review the rendered differences and preserve
unrelated content; never blindly overwrite the live Wiki. The source branch
may contain newer documentation than an installed SYSGuard release.

Copyright (C) 2026 Rodolfo Greco (NetForce) — GPL-3.0-only.
