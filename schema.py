"""Validate CycloneDX documents offline against the pinned official release."""

import hashlib
import json
from functools import lru_cache
from pathlib import Path

from jsonschema.validators import validator_for
from referencing import Registry, Resource


SCHEMAS = {
    "bom-1.7.schema.json": "73308edec3ab2d38bfffd993e96a042b594314143b6971a6e9ed98bbb6bd76ce",
    "jsf-0.82.schema.json": "8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae",
    "spdx.schema.json": "ea6e844ee6fba1e93473d94834d0ee0996970533497935f932f73d488ffdf4a3",
}


@lru_cache(maxsize=1)
def official_validator():
    directory = Path(__file__).resolve().parent / "schemas"
    registry = Registry()
    for name, expected in SCHEMAS.items():
        data = (directory / name).read_bytes()
        if hashlib.sha256(data).hexdigest() != expected:
            raise ValueError(f"CycloneDX schema checksum mismatch for {name}")
        schema = json.loads(data)
        registry = registry.with_resource(f"http://cyclonedx.org/schema/{name}", Resource.from_contents(schema))
        if name == "bom-1.7.schema.json":
            release = schema
    return validator_for(release)(release, registry=registry)


def component_references(document):
    def walk(value):
        if isinstance(value, dict):
            for field, nested in value.items():
                if field == "bom-ref":
                    yield nested
                else:
                    yield from walk(nested)
        elif isinstance(value, list):
            for nested in value:
                yield from walk(nested)
    return list(walk(document))


def check_schema(document, filename):
    error = next(official_validator().iter_errors(document), None)
    if error:
        path = "/".join(str(part) for part in error.absolute_path) or "document"
        raise ValueError(f"{filename} fails CycloneDX schema at {path}: {error.message}")
    references = component_references(document)
    if len(references) != len(set(references)):
        raise ValueError(f"{filename} has duplicate bom-ref declarations")
