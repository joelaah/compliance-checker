from src.pages import profile_html
from src.email_view import welcome_html

def test_render_plain_username():
    assert profile_html('alice') == '<span>alice</span>'
    assert welcome_html('bob') == '<span>bob</span>'

def test_escapes_script_xss():
    out = profile_html('<script>alert(1)</script>')
    assert '<script>' not in out
    assert '&lt;script&gt;' in out
