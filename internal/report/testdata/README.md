# SARIF 2.1.0 JSON schema (test fixture)

`sarif-2.1.0.schema.json` is the official SARIF 2.1.0 JSON schema, used by
`sarif_schema_test.go` to validate the `findings.sarif` the reporter emits.

- Source URL: https://json.schemastore.org/sarif-2.1.0.json
- Downloaded: 2026-12-12
- sha256: `c96eb2d311c37b0a38cbd18c52d79a68f778bbd2d831abed7412d9850740f785`

It is a draft-07 schema with no external `$ref`s, so it validates standalone
with `github.com/santhosh-tekuri/jsonschema/v6`.

To refresh it, re-download from the source URL (or the OASIS errata copy at
https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json),
update the sha256 above, and re-run the report tests.
