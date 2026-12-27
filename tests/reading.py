"""Small helpers shared by the tests that read scripts."""

from attacks import whole

from whatwillrun.world import LINUX, WINDOWS, World


def read(language, text, pages=None, profile=None):
    """Read a script against made-up pages and return the recorded events. Its words can be cut by a dot (attacks.py)."""
    from whatwillrun import languages

    text, pages = whole(text), {address: whole(page) for address, page in (pages or {}).items()}
    profile = profile or (LINUX if language == "shell" else WINDOWS)
    world = World(profile, reader=pages.get)
    languages.read(language, text, world)
    return world.events


def pick(events, kind):
    return [event for event in events if event.kind == kind]


def urls(events, kind="download"):
    return [event.url for event in pick(events, kind)]


def acts(events):
    return [event.name for event in pick(events, "act")]


def gaps(events):
    return [event.name for event in pick(events, "gap")]
