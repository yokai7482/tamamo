"""Adapters that put tamamo under other HTTP libraries' APIs.

Each submodule imports its library only when it is imported itself:

* ``tamamo.adapters.requests``: a transport adapter for ``requests.Session.mount``.
* ``tamamo.adapters.httpx``: ``transport=`` for ``httpx.Client`` and ``httpx.AsyncClient``.
* ``tamamo.adapters.scrapy``: a Scrapy download handler.
"""
