"""Unit tests for the Markdown renderer: one or more per construct in docs-style.md."""

import os
import sys

import pytest

SITE = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "site")
if SITE not in sys.path:
    sys.path.insert(0, SITE)

from sitegen import markdown, mdinline  # noqa: E402


def html_of(source, resolve=None):
    return markdown.render(source, resolve).html


# -- front matter ------------------------------------------------------------------------

def test_front_matter_is_parsed_with_yaml():
    meta, body, offset, error = markdown.split_front_matter(
        "---\ntitle: Query syntax\ndescription: Write a filter.\norder: 10\n---\nBody text\n")
    assert meta == {"title": "Query syntax", "description": "Write a filter.", "order": 10}
    assert body == "Body text\n"
    assert offset == 5
    assert error is None


def test_page_without_front_matter_is_all_body():
    meta, body, offset, error = markdown.split_front_matter("# Title\n\nText\n")
    assert meta == {} and body == "# Title\n\nText\n" and offset == 0 and error is None


def test_invalid_front_matter_reports_an_error_and_keeps_the_body():
    meta, body, _offset, error = markdown.split_front_matter("---\ntitle: [unclosed\n---\nBody\n")
    assert meta == {}
    assert body == "Body\n"
    assert "not valid YAML" in error


def test_front_matter_that_is_not_a_mapping_is_an_error():
    meta, _body, _offset, error = markdown.split_front_matter("---\n- a\n- b\n---\nBody\n")
    assert meta == {} and "mapping" in error


def test_unclosed_front_matter_is_an_error():
    _meta, _body, _offset, error = markdown.split_front_matter("---\ntitle: x\nBody\n")
    assert "never closed" in error


def test_front_matter_tolerates_windows_line_endings():
    meta, body, _offset, error = markdown.split_front_matter("---\r\ntitle: A\r\n---\r\nBody\r\n")
    assert meta == {"title": "A"} and body == "Body\n" and error is None


# -- headings ----------------------------------------------------------------------------

def test_headings_levels_one_to_four_with_ids():
    doc = markdown.render("# One\n\n## Two words\n\n### Three\n\n#### Four\n")
    assert '<h1 id="one">One</h1>' in doc.html
    assert '<h2 id="two-words">Two words <a class="anchor" href="#two-words"' in doc.html
    assert '<h3 id="three">' in doc.html and '<h4 id="four">' in doc.html
    assert [h["level"] for h in doc.headings] == [1, 2, 3, 4]
    assert doc.title == "One"


def test_heading_ids_are_stable_and_unique():
    source = "## Field terms\n\n## Field terms\n\n## Field terms\n\n## `stats` & more!\n"
    first = markdown.render(source)
    second = markdown.render(source)
    assert first.ids == ["field-terms", "field-terms-2", "field-terms-3", "stats-more"]
    assert first.ids == second.ids


def test_duplicate_id_does_not_collide_with_a_numbered_heading():
    doc = markdown.render("## Step\n\n## Step 2\n\n## Step\n")
    assert len(set(doc.ids)) == 3


def test_heading_with_only_symbols_gets_a_fallback_id():
    assert markdown.render("## ???\n").ids == ["section"]


def test_only_the_first_h1_stays_an_h1():
    doc = markdown.render("# Title\n\n# Another\n")
    assert doc.html.count("<h1") == 1
    assert '<h2 id="another">' in doc.html


def test_heading_text_is_inline_rendered_and_escaped():
    doc = markdown.render("## The `where` stage <b>\n")
    assert "<code>where</code>" in doc.html
    assert "&lt;b&gt;" in doc.html and "<b>" not in doc.html
    assert doc.headings[0]["text"] == "The where stage <b>"


def test_hash_without_space_is_not_a_heading():
    assert html_of("#hashtag\n") == "<p>#hashtag</p>"


# -- paragraphs --------------------------------------------------------------------------

def test_paragraphs_are_split_on_blank_lines_and_joined_within():
    assert html_of("one\ntwo\n\nthree\n") == "<p>one\ntwo</p>\n<p>three</p>"


# -- lists -------------------------------------------------------------------------------

def test_bullet_list():
    assert html_of("- a\n- b\n") == "<ul>\n<li>a</li>\n<li>b</li>\n</ul>"


def test_ordered_list_and_start_number():
    assert html_of("1. a\n2. b\n") == "<ol>\n<li>a</li>\n<li>b</li>\n</ol>"
    assert '<ol start="3">' in html_of("3. c\n4. d\n")


def test_one_level_of_nesting_bullets_in_ordered():
    out = html_of("1. first\n   - inner a\n   - inner b\n2. second\n")
    assert out == ("<ol>\n<li>first\n<ul>\n<li>inner a</li>\n<li>inner b</li>\n</ul></li>\n"
                   "<li>second</li>\n</ol>")


def test_one_level_of_nesting_ordered_in_bullets_two_space_indent():
    out = html_of("- top\n  1. one\n  2. two\n- next\n")
    assert "<li>top\n<ol>\n<li>one</li>\n<li>two</li>\n</ol></li>" in out
    assert out.count("<ul>") == 1 and out.count("<ol>") == 1


def test_list_item_continuation_lines_join_the_item():
    out = html_of("- first line\n  wrapped line\n- second\n")
    assert "<li>first line\nwrapped line</li>" in out


def test_code_block_inside_a_list_item():
    out = html_of("1. Run it.\n\n   ```bash\n   trailgrep demo\n   ```\n\n2. Done.\n")
    assert out.count("<li>") == 2
    assert '<code class="language-bash">trailgrep demo</code>' in out
    assert out.index("language-bash") < out.index("Done.")


def test_a_bullet_list_and_an_ordered_list_are_separate_lists():
    out = html_of("- a\n\n1. b\n")
    assert out.count("<ul>") == 1 and out.count("<ol>") == 1


def test_a_list_ends_a_paragraph_without_a_blank_line():
    out = html_of("Steps:\n- a\n- b\n")
    assert out.startswith("<p>Steps:</p>\n<ul>")


# -- code --------------------------------------------------------------------------------

def test_fenced_code_keeps_text_verbatim_and_tags_the_language():
    out = html_of("```query\n_type=aws:cloudtrail | stats count() by `a b`\n```\n")
    assert 'data-lang="query"' in out
    assert '<code class="language-query">_type=aws:cloudtrail | stats count() by `a b`</code>' in out


def test_fenced_code_is_escaped_not_rendered():
    out = html_of("```text\n<script>alert(1)</script> **not bold** [x](y.md)\n```\n")
    assert "&lt;script&gt;alert(1)&lt;/script&gt; **not bold** [x](y.md)" in out
    assert "<script>" not in out and "<strong>" not in out and "<a " not in out


def test_fence_without_language_is_text_and_unclosed_fence_runs_to_the_end():
    out = html_of("```\nplain\n")
    assert 'data-lang="text"' in out and ">plain</code>" in out


def test_language_tag_cannot_inject_markup():
    out = html_of('```"><script>\ncode\n```\n')
    assert "<script>" not in out and 'data-lang="script"' in out


def test_longer_fence_can_hold_a_shorter_one():
    out = html_of("````text\n```\ninner\n```\n````\n")
    assert out.count("<pre") == 1 and "```\ninner\n```" in out


def test_inline_code():
    assert html_of("Use `stats count()` here.\n") == "<p>Use <code>stats count()</code> here.</p>"
    assert html_of("``a ` b``\n") == "<p><code>a ` b</code></p>"
    assert html_of("`<b>` and `**x**`\n") == "<p><code>&lt;b&gt;</code> and <code>**x**</code></p>"


def test_unclosed_backtick_is_literal():
    assert html_of("a ` b\n") == "<p>a ` b</p>"


# -- emphasis ----------------------------------------------------------------------------

def test_bold_and_italic():
    assert html_of("**bold** and *italic*\n") == "<p><strong>bold</strong> and <em>italic</em></p>"


def test_nested_and_combined_emphasis():
    assert html_of("**bold *both* bold**\n") == "<p><strong>bold <em>both</em> bold</strong></p>"
    assert html_of("***both***\n") == "<p><strong><em>both</em></strong></p>"


def test_stars_that_are_not_emphasis_stay_literal():
    assert html_of("5 * 3 * 2 and f:* and **\n") == "<p>5 * 3 * 2 and f:* and **</p>"
    assert html_of("\\*not italic\\*\n") == "<p>*not italic*</p>"


def test_underscores_are_never_emphasis():
    assert html_of("_time and _index_ stay\n") == "<p>_time and _index_ stay</p>"


# -- links and images --------------------------------------------------------------------

def test_link_and_resolver_rewrite():
    seen = []

    def resolve(target, line, kind):
        seen.append((target, line, kind))
        return "/docs/query/syntax/#wildcards"

    out = markdown.render("intro\n\nSee [the *syntax*](syntax.md#wildcards).\n", resolve).html
    assert '<a href="/docs/query/syntax/#wildcards">the <em>syntax</em></a>' in out
    assert seen == [("syntax.md#wildcards", 3, "link")]


def test_link_line_numbers_include_the_front_matter():
    meta, doc, error = markdown.render_page("---\ntitle: T\n---\n\n[a](b.md)\n")
    assert doc.links == [{"target": "b.md", "line": 5, "kind": "link"}]


def test_resolver_returning_none_drops_the_link_but_keeps_the_text():
    out = markdown.render("[gone](missing.md)\n", lambda target, line, kind: None).html
    assert out == "<p>gone</p>"


def test_external_links_are_kept_and_marked():
    out = html_of("[site](https://example.com/a?b=1&c=2)\n")
    assert out == ('<p><a href="https://example.com/a?b=1&amp;c=2" rel="noopener noreferrer">'
                   "site</a></p>")


def test_link_target_with_parentheses_and_title():
    out = html_of('[x](a_(b).md "Title")\n')
    assert '<a href="a_(b).md">x</a>' in out


def test_brackets_without_a_target_are_literal():
    assert html_of("[not a link] and [x] (y)\n") == "<p>[not a link] and [x] (y)</p>"


def test_image():
    out = html_of("![A diagram](_assets/d.svg)\n")
    assert out == '<p><img src="_assets/d.svg" alt="A diagram" loading="lazy"></p>'


# -- tables ------------------------------------------------------------------------------

def test_table_with_alignment():
    out = html_of("| Name | Left | Center | Right |\n|---|:--|:-:|--:|\n| a | b | c | d |\n")
    assert '<th scope="col">Name</th>' in out
    assert '<th scope="col" class="ta-left">Left</th>' in out
    assert '<th scope="col" class="ta-center">Center</th>' in out
    assert '<th scope="col" class="ta-right">Right</th>' in out
    assert '<td>a</td><td class="ta-left">b</td><td class="ta-center">c</td><td class="ta-right">d</td>' in out


def test_table_cells_render_inline_markup_and_escaped_pipes():
    out = html_of("| Stage | Meaning |\n|---|---|\n| `a \\| b` | **bold** \\| pipe |\n")
    assert "<td><code>a | b</code></td>" in out
    assert "<td><strong>bold</strong> | pipe</td>" in out


def test_pipe_inside_inline_code_does_not_split_a_cell():
    out = html_of("| Query | Note |\n|---|---|\n| `x | count` | n |\n")
    assert "<td><code>x | count</code></td><td>n</td>" in out


def test_short_and_long_rows_are_fitted_to_the_header():
    out = html_of("| a | b |\n|---|---|\n| 1 |\n| 1 | 2 | 3 |\n")
    assert "<tr><td>1</td><td></td></tr>" in out
    assert "<tr><td>1</td><td>2</td></tr>" in out


def test_table_without_outer_pipes():
    out = html_of("a | b\n--- | ---\n1 | 2\n")
    assert "<table>" in out and "<td>1</td><td>2</td>" in out


def test_a_line_with_a_pipe_but_no_delimiter_row_is_a_paragraph():
    assert html_of("a | b\nc | d\n") == "<p>a | b\nc | d</p>"


# -- block quotes, callouts, rules -------------------------------------------------------

def test_block_quote():
    assert html_of("> quoted\n> text\n") == "<blockquote><p>quoted\ntext</p></blockquote>"


@pytest.mark.parametrize("source,kind,label", [
    ("> **Note** Needs a server.\n", "note", "Note"),
    ("> **Note:** Needs a server.\n", "note", "Note"),
    ("> **Warning** Needs a server.\n", "warning", "Warning"),
    ("> **Warning**: Needs a server.\n", "warning", "Warning"),
])
def test_callouts(source, kind, label):
    out = html_of(source)
    assert out == ('<aside class="callout callout-%s" role="note"><p class="callout-title">%s</p>'
                   "<p>Needs a server.</p></aside>" % (kind, label))


def test_callout_can_hold_several_blocks():
    out = html_of("> **Warning**\n> First.\n>\n> - a\n> - b\n")
    assert 'class="callout callout-warning"' in out
    assert "<p>First.</p>" in out and "<li>a</li>" in out


def test_bold_text_that_is_not_a_callout_label_stays_a_quote():
    assert html_of("> **Important thing** here\n").startswith("<blockquote>")


def test_rule():
    assert html_of("a\n\n---\n\nb\n") == "<p>a</p>\n<hr>\n<p>b</p>"


# -- escaping ----------------------------------------------------------------------------

DANGEROUS = [
    "<script>alert(1)</script>",
    "<img src=x onerror=alert(1)>",
    "## <script>alert(1)</script>",
    "- <script>alert(1)</script>",
    "> <script>alert(1)</script>",
    "| <script>alert(1)</script> | b |\n|---|---|\n| <iframe src=x> | d |",
    "`<script>alert(1)</script>`",
    "**<script>alert(1)</script>**",
    "[<script>alert(1)</script>](x.md)",
    '[x](y.md" onmouseover="alert(1))',
    "![<script>](a.png)",
    "```<script>\n</code></pre><script>alert(1)</script>\n```",
    "&lt;script&gt; & <b>",
]


@pytest.mark.parametrize("source", DANGEROUS)
def test_markup_in_content_comes_out_inert(source):
    from html.parser import HTMLParser

    allowed = {"p", "h1", "h2", "h3", "h4", "a", "ul", "ol", "li", "blockquote", "table", "thead",
               "tbody", "tr", "th", "td", "div", "code", "pre", "strong", "em", "img", "span",
               "aside", "hr"}
    events = []

    class Audit(HTMLParser):
        def handle_starttag(self, tag, attrs):
            events.append((tag, dict(attrs)))

    parser = Audit()
    parser.feed(html_of(source + "\n"))
    parser.close()
    for tag, attrs in events:
        assert tag in allowed, "unexpected <%s> from %r" % (tag, source)
        assert not [name for name in attrs if name.startswith("on")], (tag, attrs)
    assert not [tag for tag, _ in events if tag in ("script", "iframe")]


@pytest.mark.parametrize("target", [
    "javascript:alert(1)", "JaVaScRiPt:alert(1)", " javascript:alert(1)", "data:text/html,<b>x</b>",
    "vbscript:x", "java\tscript:alert(1)",
])
def test_links_with_unsafe_schemes_lose_their_href(target):
    out = html_of("[click](<%s>)\n" % target)
    assert "<a " not in out and "click" in out
    assert not mdinline.is_safe_target(target)


def test_attribute_values_are_quoted_and_escaped():
    out = html_of('[x](a"b.md)\n')
    assert 'href="a&quot;b.md"' in out


def test_search_text_is_plain_text():
    doc = markdown.render("# T\n\nSome **bold** `code` and [a link](x.md).\n\n```bash\nls -la\n```\n")
    assert doc.text == "T Some bold code and a link. ls -la"


def test_deep_nesting_does_not_recurse_forever():
    source = "".join(">" * depth + " level\n" for depth in range(1, 40))
    assert "level" in html_of(source)
