# CycloneDX 1.6 schemas

The JSON schemas `ci/validate_cbom.py` checks CycloneDX 1.6 documents against, kept here so CI
never downloads them. They are unchanged copies from the
[CycloneDX specification](https://github.com/CycloneDX/specification) at commit
`8a27bfd1be5be0dcb2c208a34d2f4fa0b6d75bd7` (tag 1.6.1), `schema/` folder, under the Apache License
2.0 (`LICENSE`, copied from the same commit). The validator checks each file's SHA-256 before use.

To move to a newer schema: copy the files from a tagged commit, and update the commit, the folder
name and the hashes in `ci/validate_cbom.py` together.
