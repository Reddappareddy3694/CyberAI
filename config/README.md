# Assessment configuration

`assessment.example.json` is a documented example for the version 1 offline
assessment configuration. Copy it to a project-local JSON file and pass it to
the report generator with `--config`.

The top-level `schema_version` is required and must be the integer `1`.

- `scope` accepts optional `assessment_name` and `description` strings plus
  `in_scope` and `out_of_scope` arrays of strings. These fields are descriptive
  metadata only.
- `analyzers` optionally accepts boolean switches for `headers`, `cookies`,
  and `authentication`. Each defaults to `true`.
- `report` optionally accepts `include_assessment_scope` (default `false`) and
  `include_empty_sections` (default `true`). Both must be booleans.

Unknown keys, unsupported versions, invalid types, and malformed JSON are
rejected. The config file is subject to the same 5 MiB local JSON limit and
project-root containment checks as other JSON inputs. No setting enables
collection or network access. With no `--config`, CyberAI retains its existing
input selection, report contents, and report path.
