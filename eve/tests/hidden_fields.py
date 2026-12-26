# -*- coding: utf-8 -*-

import json
import unittest

from flask import Flask
from werkzeug.exceptions import BadRequest

from eve.io.base import DataLayer
from eve.utils import (
    ParsedRequest,
    hidden_field_in_filter,
    hidden_field_in_sort,
    is_system_user_request,
    sort_fields,
    validate_sort,
)

HIDDEN = [
    "code",
    "number",
    "provider.owner",
    "provider.keys",
    "files.code",
]

# (filter, what the check reports)
REFUSED_FILTERS = [
    ({"code": "x"}, "code"),
    ({"code": {"$regex": "^a"}}, "code"),
    ({"provider.keys.first": {"$gt": "S"}}, "provider.keys"),
    ({"provider": {"$gt": {}}}, "provider.owner"),
    ({"provider.0.keys.first": "x"}, "provider.keys"),
    ({"$or": [{"name": "a"}, {"code": {"$regex": "^a"}}]}, "code"),
    ({"$nor": [{"number": "x"}]}, "number"),
    ({"$and": [{"$or": [{"files.code": "x"}]}]}, "files.code"),
    ({"number": {"$not": {"$regex": "^X"}}}, "number"),
    ({"files": {"$elemMatch": {"code": "x"}}}, "files.code"),
    ({"$expr": {"$eq": ["$code", "x"]}}, "$expr"),
    ({"$where": "this.code == 'x'"}, "$where"),
    ({"name": "a", "$jsonSchema": {"required": ["code"]}}, "$jsonSchema"),
    ({"$and": [{"$function": {"body": "f", "args": [], "lang": "js"}}]}, "$function"),
]

ALLOWED_FILTERS = [
    None,
    {},
    {"name": "a"},
    {"provider.endpoint": "https://s3.example.com"},
    {"files.path": {"$regex": "x"}},
    {"code_hint": "x"},
    {"providers": 1},
    {"$or": [{"name": "a"}, {"title": "b"}]},
    {"kind": {"$in": ["aws"]}},
    {"name": {"$not": {"$regex": "^a"}}},
    {"tags": {"$elemMatch": {"key": "a"}}},
    {"_id": {"$ne": "x"}, "uid": {"$exists": False}},
]

# (sort, its fields, what the check reports)
SORTS = [
    ("code", ["code"], "code"),
    ("-code", ["code"], "code"),
    (" -number ", ["number"], "number"),
    ([("code", 1)], ["code"], "code"),
    (
        [("name", 1), ("provider.keys.first", -1)],
        ["name", "provider.keys.first"],
        "provider.keys",
    ),
    ([["number", -1]], ["number"], "number"),
    (("code", 1), ["code"], "code"),
    ({"code": 1}, ["code"], "code"),
    ("provider", ["provider"], "provider.owner"),
    (
        [("files.code", 1)],
        ["files.code"],
        "files.code",
    ),
    (None, [], None),
    ("name", ["name"], None),
    ("-_created", ["_created"], None),
    ([("name", 1), ("title", -1)], ["name", "title"], None),
    ({"name": 1}, ["name"], None),
    ("provider.endpoint", ["provider.endpoint"], None),
]

PROJECTIONS = [{}, {"name": 1}, {"name": 0, "title": 0}, {"name": True}]

REFUSED_PROJECTIONS = [
    {"name": "x"},
    {"name": "$other"},
    {"name": {"first": 1}},
    {"name": {"$concat": ["x", "y"]}},
    {"name": ["x"]},
    {"title": 1, "name": "x"},
    {"name": None},
]


class TestHiddenFields(unittest.TestCase):
    def test_filter_on_a_hidden_field(self):
        for spec, found in REFUSED_FILTERS:
            self.assertEqual(hidden_field_in_filter(spec, HIDDEN), found, spec)

    def test_filter_on_other_fields(self):
        for spec in ALLOWED_FILTERS:
            self.assertIsNone(hidden_field_in_filter(spec, HIDDEN), spec)

    def test_sort(self):
        for sort, fields, found in SORTS:
            self.assertEqual(sort_fields(sort), fields, sort)
            self.assertEqual(hidden_field_in_sort(sort, HIDDEN), found, sort)

    def test_validate_sort(self):
        app = Flask(__name__)
        app.config["DOMAIN"] = {
            "open": {"allowed_filters": ["*"]},
            "limited": {"allowed_filters": ["u", "c.name"]},
        }
        with app.app_context():
            for sort in ("anything", [("c.other", 1)], None):
                self.assertIsNone(validate_sort(sort, "open"), sort)
            for sort in (
                "u",
                "-u",
                "c.name",
                "c.name.first",
                [("u", 1), ("c.name", -1)],
                None,
            ):
                self.assertIsNone(validate_sort(sort, "limited"), sort)
            for sort, field in (
                ("c", "c"),
                ("c.other", "c.other"),
                ([("u", 1), ("c.other", 1)], "c.other"),
                ({"other": 1}, "other"),
            ):
                self.assertEqual(
                    validate_sort(sort, "limited"),
                    "sort on '%s' not allowed" % field,
                    sort,
                )

    def test_projection_values(self):
        def parse(projection):
            req = ParsedRequest()
            req.projection = json.dumps(projection)
            return DataLayer._client_projection(None, req)

        with Flask(__name__).app_context():
            for projection in PROJECTIONS:
                self.assertEqual(parse(projection), projection)
            for projection in REFUSED_PROJECTIONS:
                with self.assertRaises(BadRequest, msg=projection):
                    parse(projection)

    def test_system_user_request(self):
        class Auth:
            def __init__(self, value):
                self.value = value

            def get_request_auth_value(self):
                return self.value

        class AskingAuth(Auth):
            def is_system_user_request(self):
                return False

        app = Flask(__name__)
        app.config["SYSTEM_USER_AUTH_FIELD_VALUES"] = ["system"]
        with app.app_context():
            for auth, expected in (
                (Auth("system"), True),
                (Auth("user"), False),
                (AskingAuth("system"), False),
                (None, False),
            ):
                self.assertEqual(
                    is_system_user_request({"authentication": auth}), expected
                )
