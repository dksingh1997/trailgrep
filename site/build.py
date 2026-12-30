#!/usr/bin/env python3
"""Build the website: marketing pages, pricing and the documentation site.

    python3 site/build.py [--out site/dist] [--base-url /]

Reads Markdown from `docs/site/`, page content from `site/pages/` and styles and scripts
from `site/assets/`. Writes plain HTML, one CSS file and a little JavaScript. Standard
library plus PyYAML; there is no other build step.

The build fails, listing every bad link, when a page links to a page, file or heading that
does not exist. `--allow-broken-links` turns that into a warning.

A site that is published needs `--site-url https://<its host>`. Without it the pages carry no
canonical link and no `og:url`, `sitemap.xml` lists paths, which a search engine does not
accept, and `robots.txt` names no sitemap. It also needs `--repo-url https://<the public
repository>`: the Open source page links to it, and says nothing of a repository without
it. Build what is published with `--release`, which refuses to build without the two:

    python3 site/build.py --release --site-url https://<its host> --repo-url https://<repository>
"""

import argparse
import os
import sys
from typing import List, Optional

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from sitegen import builder, serve  # noqa: E402


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Build the static website.")
    parser.add_argument("--out", default=None, help="output folder (default: site/dist)")
    parser.add_argument("--base-url", default="/",
                        help="URL prefix the site is served under, for example / or /preview/; "
                             "a full URL such as https://example.com/ also sets the sitemap host")
    parser.add_argument("--site-url", default="",
                        help="scheme and host of the published site, for sitemap.xml, robots.txt, "
                             "canonical links and og:url; leave it out only for a local preview")
    parser.add_argument("--relative", action="store_true",
                        help="write relative links with explicit index.html so the output can "
                             "be opened straight from disk without a server")
    parser.add_argument("--docs", default=None, help="Markdown folder (default: docs/site)")
    parser.add_argument("--pages", default=None, help="marketing pages folder (default: site/pages)")
    parser.add_argument("--bench-results", default=None,
                        help="folder of benchmark result JSON files (default: bench/results)")
    parser.add_argument("--app-url", default="",
                        help="link Sign in to your Trailgrep workspace (HTTPS or local loopback)")
    parser.add_argument("--repo-url", default="",
                        help="HTTPS address of the public repository; the Open source page "
                             "links to it and the edit-this-page path becomes a link")
    parser.add_argument("--release", action="store_true",
                        help="the build that is published: refuse to build without --site-url "
                             "and --repo-url, with --relative or with --allow-broken-links")
    parser.add_argument("--allow-broken-links", action="store_true",
                        help="report broken internal links but still write the site")
    parser.add_argument("--serve", action="store_true",
                        help="after building, serve the output folder with http.server")
    parser.add_argument("--host", default="127.0.0.1", help="address for --serve")
    parser.add_argument("--port", type=int, default=8000, help="port for --serve")
    parser.add_argument("--quiet", action="store_true", help="print errors only")
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    config = builder.Config(out=args.out, base_url=args.base_url, relative=args.relative,
                            docs_dir=args.docs, pages_dir=args.pages, bench_dir=args.bench_results,
                            site_url=args.site_url, repo_url=args.repo_url, app_url=args.app_url,
                            allow_broken_links=args.allow_broken_links, release=args.release)
    try:
        result = builder.build(config)
    except builder.BuildError as error:
        sys.stderr.write("Build failed: %s\n" % error.summary)
        for problem in error.problems:
            sys.stderr.write("  %s\n" % problem)
        return 1
    if not args.quiet:
        for warning in result.warnings:
            sys.stderr.write("warning: %s\n" % warning)
        for problem in result.broken_links:
            sys.stderr.write("broken link (allowed): %s\n" % problem)
        for note in result.notes:
            print("note: %s" % note)
        print("Built %d HTML pages (%d documentation, %d site, %d generated) and %d files in "
              "total into %s" % (
                  result.html_pages, result.docs_pages, result.marketing_pages,
                  result.html_pages - result.docs_pages - result.marketing_pages,
                  len(result.files), result.out))
        print("Search index: %d entries. Warnings: %d. Broken links: %d." % (
            result.search_entries, len(result.warnings), len(result.broken_links)))
    if args.serve:
        return serve.run(config.out, args.host, args.port, builder.Urls(config.base_url).base)
    return 0


if __name__ == "__main__":
    sys.exit(main())
