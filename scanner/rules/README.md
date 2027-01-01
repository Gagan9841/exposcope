# Detection Rules

This directory contains configurable detection rule definitions.

## Purpose

- Store rule metadata and configurable patterns.
- Document supported rule categories.
- Allow future community-maintained rules.
- Keep rule configuration separate from detector implementation.

## Important

`rules.json` must always contain valid JSON. JSON does not support
comments, so explain rule fields and authoring conventions here.

Do not place real credentials or production secrets in rule files.
