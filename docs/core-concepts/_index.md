---
title: Core concepts
weight: 20
description: The normalized event model and the five formatters that map it onto each SIEM's real wire schema.
---

# Core concepts

The library is small: one value object you produce, one contract the formatters
implement, and a pure sink contract the delivery layer implements elsewhere.

- **[SIEM events](siem-events.md)** — the normalized `SiemEvent` value object, its
  enums, and the flattening contract for context.
- **[Formatters](formatters.md)** — how each of the five formatters maps a
  `SiemEvent` onto its SIEM's real schema, field by field.
