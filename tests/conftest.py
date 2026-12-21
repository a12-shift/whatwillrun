import pytest

from server import Site


@pytest.fixture
def site():
    opened = []

    def build(pages):
        opened.append(Site(pages))
        return opened[-1]

    yield build
    for one in opened:
        one.close()
