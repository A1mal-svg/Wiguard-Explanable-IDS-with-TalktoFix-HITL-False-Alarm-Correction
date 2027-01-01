"""System tests: opens every dashboard page in a simulated browser session (Streamlit AppTest)."""
import pytest
from streamlit.testing.v1 import AppTest

PAGES = ["Home", "Check a recording", "Alerts", "Network map", "Summary report", "History", "My places", "Talk-to-fix", "My files"]


@pytest.mark.parametrize('page', PAGES)
def test_page_opens_without_error(page):
    at = AppTest.from_file('../dashboard.py', default_timeout=180).run()
    at.sidebar.radio[0].set_value(page).run()
    assert not at.exception
