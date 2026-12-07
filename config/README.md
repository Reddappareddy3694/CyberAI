# Assessment configuration

`assessment.example.json` is a documented example for the version 1 offline
assessment configuration. Copy it to a project-local JSON file and pass it to
the report generator with `--config`.

## Built-in profiles

Use `--profile` to select a reusable preset for the existing analyzers:

| Profile | Headers | Cookies | Authentication |
| --- | --- | --- | --- |
| `basic` | Enabled | Enabled | Disabled |
| `web-security` | Enabled | Enabled | Enabled |
| `authentication-focused` | Disabled | Disabled | Enabled |

Examples:

```powershell
python agent\report_generator.py --profile basic
python -m agent.report_generator --profile web-security
python -m agent.report_generator --profile authentication-focused
python -m agent.report_generator --config config\assessment.example.json
```

`--profile` and `--config` are mutually exclusive. If both are supplied, the
command fails before reading evidence. Choose a config file when you need
custom scope or report preferences.

The `authentication-focused` profile runs the existing analyzer against the
local synthetic authentication evidence fixture. It performs no live
authentication testing and makes no requests to a target.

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
