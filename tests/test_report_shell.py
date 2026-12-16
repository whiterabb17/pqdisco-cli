from pathlib import Path
from pqdisco.report_shell import TocItem, markdown_to_basic_html


def test_markdown_to_basic_html_tables_and_headings():
    md = """# Title\n\n## Section\n\n| A | B |\n|---|---|\n| 1 | 2 |\n\n- item\n"""
    html = markdown_to_basic_html(md)
    assert "<h1 id=\"title\">Title</h1>" in html
    assert "<h2 id=\"section\">Section</h2>" in html
    assert "<table>" in html
    assert "<li>item</li>" in html


def test_markdown_inline_bold_and_code_are_escaped():
    html = markdown_to_basic_html("See **host** and `tls`")
    assert html == "<p>See <strong>host</strong> and <code>tls</code></p>"
    assert "*" not in html
    hostile = markdown_to_basic_html("**a <b>**")
    assert "<strong>a &lt;b&gt;</strong>" in hostile
    assert "<b>" not in hostile
