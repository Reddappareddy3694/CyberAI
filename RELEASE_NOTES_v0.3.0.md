# CyberAI v0.3.0 Release Notes

## Overview

CyberAI v0.3.0 focuses on configurable, repeatable offline assessments. It adds
JSON assessment configuration and built-in analyzer profiles while retaining
CyberAI's existing local evidence analysis and reporting workflow.

## New features

- **Assessment Configuration Engine:** optionally select a JSON configuration
  with `--config`. Configuration can describe assessment scope, choose which
  existing analyzers run, and set report preferences.
- **Built-in profiles:** select reusable presets with `--profile`:
  - `basic` enables header and cookie analysis and disables authentication
    analysis.
  - `web-security` enables all existing analyzers.
  - `authentication-focused` enables authentication analysis and disables
    header and cookie analysis. It uses the existing synthetic authentication
    evidence.
- **Strict validation and analyzer selection:** configuration requires a
  supported schema version, rejects unknown settings and invalid types, and
  applies safe defaults for omitted optional settings. `--config` and
  `--profile` are mutually exclusive.

## Existing capabilities

- Offline analysis of saved HTTP header and cookie evidence, and of the
  synthetic authentication evidence.
- Evidence quality assessment and evidence provenance validation.
- Bounded JSON input validation.
- Unified HTML security reporting.
- Offline assessment planning from saved evidence.

## Safety and limitations

- Analysis, planning, and report generation operate on local evidence. CyberAI
  does not perform live scanning, exploitation, or automatic target requests.
- The `authentication-focused` profile analyzes existing synthetic
  authentication evidence. It does not perform live authentication testing or
  verify a real service's authentication behavior.
- Analyzer findings are review results based on supplied evidence; they are
  not automatically confirmed vulnerabilities.

## Compatibility

When neither `--config` nor `--profile` is selected, CyberAI retains its
existing default analyzer selection, CLI behavior, and report paths.

## Testing

The verified test run completed with **104 passed tests and 28 passed
subtests**.
