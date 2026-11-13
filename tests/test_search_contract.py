from __future__ import annotations

"""Regression tests for the searchResults contract.

TIDAL's ``searchResults`` id is an opaque, server-generated handle. The query
text goes in ``filter[query]`` on the collection endpoint. Sending the query as
the path segment returns ``400 INVALID_RESOURCE_ID``.
"""

from unittest.mock import MagicMock

from tidalapi.api.catalog import (
    search,
    search_albums,
    search_suggestions,
    search_tracks,
)

SEARCH_ID = "1PduRqK6HvefsvoDZIAhTWd9NYTjpASacLUmK"


def _payload(rel: str, ids: list[str], rel_type: str, *, next_cursor: str | None = None) -> dict:
    """A searchResults collection response, shaped like the live API."""
    raw = {
        "data": [
            {
                "id": SEARCH_ID,
                "type": "searchResults",
                "attributes": {"query": "pink floyd", "trackingId": "t-1"},
                "relationships": {rel: {"data": [{"id": i, "type": rel_type} for i in ids]}},
            }
        ],
        "included": [
            {"id": i, "type": rel_type, "attributes": {"title": f"item {i}", "name": f"item {i}"}} for i in ids
        ],
        "links": {"self": "/searchResults?filter%5Bquery%5D=pink+floyd"},
    }
    if next_cursor:
        raw["links"]["next"] = f"/searchResults?page%5Bcursor%5D={next_cursor}"
    return raw


class TestSearchRequestShape:
    def test_query_is_a_filter_not_a_path_segment(self):
        client = MagicMock()
        client.oapi.return_value = _payload("tracks", ["1"], "tracks")

        search(client, "AC/DC", country_code="US", include=("tracks",))

        path, params = client.oapi.call_args[0]
        assert path == "searchResults"
        assert "AC/DC" not in path
        assert params["filter[query]"] == "AC/DC"
        assert params["countryCode"] == "US"
        assert params["include"] == "tracks"

    def test_include_is_comma_joined(self):
        client = MagicMock()
        client.oapi.return_value = _payload("tracks", [], "tracks")

        search(client, "q", include=("tracks", "albums", "artists"))

        _, params = client.oapi.call_args[0]
        assert params["include"] == "tracks,albums,artists"

    def test_optional_params_omitted_when_none(self):
        client = MagicMock()
        client.oapi.return_value = _payload("tracks", [], "tracks")

        search(client, "q", include=("tracks",))

        _, params = client.oapi.call_args[0]
        assert "countryCode" not in params
        assert "explicitFilter" not in params


class TestSearchResultsParsing:
    def test_relationships_resolve_through_list_primary(self):
        client = MagicMock()
        client.oapi.return_value = _payload("tracks", ["55391450", "77"], "tracks")

        res = search(client, "pink floyd", include=("tracks",))

        assert res.id == SEARCH_ID
        assert res.query == "pink floyd"
        assert res.tracking_id == "t-1"
        assert [t.id for t in res.tracks] == ["55391450", "77"]

    def test_empty_results_do_not_raise(self):
        client = MagicMock()
        client.oapi.return_value = {"data": [], "links": {}}

        res = search(client, "zzzz", include=("tracks",))

        assert res.id == ""
        assert res.tracks == []
        assert res.albums == []
        assert res.top_hits == []


class TestPerTypeSearch:
    def test_first_page_satisfies_limit_without_extra_request(self):
        client = MagicMock()
        client.oapi.return_value = _payload("tracks", [str(i) for i in range(20)], "tracks")

        tracks, _ = search_tracks(client, "pink floyd", limit=10)

        assert len(tracks) == 10
        assert client.oapi.call_count == 1, "should not page when the first page is enough"

    def test_pages_relationship_with_opaque_id_when_limit_exceeds_page(self):
        client = MagicMock()
        first = _payload("tracks", [str(i) for i in range(20)], "tracks")
        page = {
            "data": [{"id": str(i), "type": "tracks"} for i in range(20, 50)],
            "included": [
                {"id": str(i), "type": "tracks", "attributes": {"title": f"item {i}"}} for i in range(20, 50)
            ],
            "links": {},
        }
        client.oapi.side_effect = [first, page]

        tracks, _ = search_tracks(client, "pink floyd", limit=30)

        assert client.oapi.call_count == 2
        second_path = client.oapi.call_args_list[1][0][0]
        assert second_path == f"searchResults/{SEARCH_ID}/relationships/tracks"
        assert len(tracks) == 30

    def test_no_paging_request_when_search_returned_no_handle(self):
        client = MagicMock()
        client.oapi.return_value = {"data": [], "links": {}}

        albums, _ = search_albums(client, "zzzz", limit=50)

        assert albums == []
        assert client.oapi.call_count == 1


class TestSearchSuggestions:
    def test_suggestions_use_filter_query(self):
        client = MagicMock()
        client.oapi.return_value = {
            "data": [
                {
                    "id": "opaque",
                    "type": "searchSuggestions",
                    "attributes": {},
                    "relationships": {"directHits": {"data": [{"id": "9", "type": "tracks"}]}},
                }
            ],
            "included": [{"id": "9", "type": "tracks", "attributes": {"title": "Hit"}}],
        }

        res = search_suggestions(client, "pink floyd", country_code="US")

        path, params = client.oapi.call_args[0]
        assert path == "searchSuggestions"
        assert params["filter[query]"] == "pink floyd"
        assert [h.id for h in res.direct_hits] == ["9"]
