import contextlib
import io
import json
import os
import tempfile
import unittest
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlsplit

import gorks


class EndpointTests(unittest.TestCase):
    def setUp(self):
        self.env = patch.dict(os.environ, {}, clear=True)
        self.env.start()
        self.addCleanup(self.env.stop)
        self.sleep = patch.object(gorks, "sleep")
        self.sleep.start()
        self.addCleanup(self.sleep.stop)
        self.get = patch.object(gorks.requests, "get")
        self.request = self.get.start()
        self.addCleanup(self.get.stop)
        self.request.return_value.json.return_value = {
            "searchInformation": {"totalResults": "0"}, "items": []
        }

    def search(self, **kwargs):
        return gorks.google_search('site:example.com "a&b" + café #x',
                                   "engine&=id", "key+&=value", False,
                                   kwargs.pop("siterestrict", False), **kwargs)

    def test_default_and_query_encoding(self):
        result, url = self.search(num=10, start=1, extra="a&b#c")
        parsed = urlsplit(url)
        self.assertEqual(parsed.scheme + "://" + parsed.netloc + parsed.path,
                         gorks.DEFAULT_GOOGLE_CSE_BASE_URL)
        self.assertEqual(parse_qs(parsed.query), {
            "key": ["key+&=value"], "cx": ["engine&=id"],
            "q": ['site:example.com "a&b" + café #x'],
            "num": ["10"], "start": ["1"], "extra": ["a&b#c"]})
        self.assertEqual(result, {"totalResults": "0", "items": []})
        self.request.assert_called_once_with(url)

    def test_environment_override(self):
        os.environ["GOOGLE_CSE_BASE_URL"] = " https://env.example/v1/ "
        _, url = self.search()
        self.assertTrue(url.startswith("https://env.example/v1?"))

    def test_explicit_override_wins(self):
        os.environ["GOOGLE_CSE_BASE_URL"] = "https://env.example/v1"
        _, url = self.search(base_url="https://cli.example/search/")
        self.assertTrue(url.startswith("https://cli.example/search?"))

    def test_empty_configuration_uses_default(self):
        for value in ("", "   "):
            with self.subTest(value=value):
                os.environ["GOOGLE_CSE_BASE_URL"] = value
                self.assertEqual(gorks.resolve_cse_base_url(),
                                 gorks.DEFAULT_GOOGLE_CSE_BASE_URL)

    def test_siterestrict_path(self):
        for base in ("https://proxy.example/v1/",
                     "https://proxy.example/v1/siterestrict/",
                     "https://proxy.example/v1/siterestrict?adapter=yes"):
            with self.subTest(base=base):
                _, url = self.search(base_url=base, siterestrict=True)
                self.assertEqual(urlsplit(url).path, "/v1/siterestrict")

    def test_existing_query_preserved_and_search_params_override(self):
        _, url = self.search(
            base_url="https://proxy.example/v1/?adapter=x&key=old&q=old&start=99&blank=&prefix=a/",
            siterestrict=True, start=1)
        parsed = urlsplit(url)
        params = parse_qs(parsed.query, keep_blank_values=True)
        self.assertEqual(parsed.path, "/v1/siterestrict")
        self.assertEqual(params["adapter"], ["x"])
        self.assertEqual(params["key"], ["key+&=value"])
        self.assertEqual(params["start"], ["1"])
        self.assertEqual(params["blank"], [""])
        self.assertEqual(params["prefix"], ["a/"])
        self.assertEqual(params["q"], ['site:example.com "a&b" + café #x'])

    def test_retries_keep_endpoint(self):
        success = Mock()
        success.json.return_value = {"items": []}
        limited = Mock()
        limited.json.return_value = {"error": {"code": 429}}
        for failure in (Exception("Remote end closed connection without response"), limited):
            with self.subTest(failure=str(failure)):
                self.request.reset_mock()
                self.request.side_effect = [failure, success]
                with contextlib.redirect_stdout(io.StringIO()):
                    result, url = self.search(base_url="https://proxy.example/search")
                self.assertIsNotNone(result)
                self.assertEqual(self.request.call_count, 2)
                self.assertEqual(self.request.call_args_list[0].args[0], url)
                self.assertEqual(self.request.call_args_list[1].args[0], url)
                self.assertTrue(url.startswith("https://proxy.example/search?"))

    def test_pagination_keeps_endpoint(self):
        self.request.return_value.json.return_value = {
            "searchInformation": {"totalResults": "20"},
            "items": [{"link": "https://example.com"}]}
        results, _ = gorks.req_query("example query", "engine", "key", False,
                                     False, base_url="https://proxy.example/search")
        assert results is not None
        self.assertEqual(len(results), 2)
        self.assertEqual(self.request.call_count, 2)
        for call, start in zip(self.request.call_args_list, ("1", "11")):
            parsed = urlsplit(call.args[0])
            self.assertEqual(parsed.netloc, "proxy.example")
            self.assertEqual(parse_qs(parsed.query)["start"], [start])

    def test_check_dorks_forwards_endpoint(self):
        with patch.object(gorks, "req_query", return_value=([], "unused")) as query:
            with contextlib.redirect_stdout(io.StringIO()):
                gorks.check_dorks("example", [{"dork": "site:example.com", "description": "test"}],
                                  "engine", "key", False, False, "",
                                  base_url="https://proxy.example/search")
            self.assertEqual(query.call_args.kwargs["base_url"],
                             "https://proxy.example/search")

    def test_cli_forwards_endpoint(self):
        with tempfile.TemporaryDirectory() as directory:
            filename = os.path.join(directory, "dorks.json")
            with open(filename, "w") as handle:
                json.dump({"example": []}, handle)
            argv = ["gorks.py", "--cseid", "example-engine-id", "--api-key", "test-key",
                    "--dorks", filename, "--base-url", "https://cli.example/search"]
            with patch("sys.argv", argv), patch.object(gorks, "check_dorks") as check:
                gorks.main()
                self.assertTrue(check.called)
                for call in check.call_args_list:
                    self.assertEqual(call.kwargs["base_url"], "https://cli.example/search")


if __name__ == "__main__":
    unittest.main()
