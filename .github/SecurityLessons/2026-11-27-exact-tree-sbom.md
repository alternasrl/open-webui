# Security Lesson: Scan immutable source trees

## Metadata

- CreatedAt: 2026-11-27
- Status: active
- Supersedes: none

## Context

- Triggering scan/task: Open WebUI v0.13.5 reconciliation security gate
- Component analyzed: source SBOM and SCA scans

## Issue

- What went wrong: the first SBOM was generated from the live checkout and included ignored local `node_modules`, so it did not describe only the candidate Git tree.
- Expected behavior: scanner inputs should be an immutable export of the exact candidate tree.
- Actual behavior: the first SBOM contained 1,852 components; the corrected archived-tree SBOM contained 1,587. The first result was retained as superseded evidence, not used for the candidate gate.

## Root Cause

The live working directory contained installed dependencies outside the candidate tree. Excluding `.git` and build output did not exclude ignored local dependencies.

## Resolution

Generated the SBOM from an extracted archive of tree `3cd8abd6cf0573a987932bb828ffebda0ded3e4e`, then scanned that SBOM offline. The archive SHA-256 is `6b693bd6c015c298f971bc52fac91e0493929b1c4ab097288f1049ff61584abc`.

## Preventive Guidance

Create SBOMs from immutable candidate exports, not live checkouts. Record the tree and archive hashes, document manifest/cataloger coverage, and keep source SBOMs distinct from runtime-image SBOMs.
