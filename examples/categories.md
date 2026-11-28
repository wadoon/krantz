+++
version = 1
default_category = "needs-review"
confidence_threshold = 0.75
+++

## Invoice
A bill, receipt, payment request, or tax document from a vendor.

Positive: "Rechnung", "invoice", "your receipt", an amount plus a due date.
Negative: marketing that mentions a price; order confirmations without an amount.

```krantz-actions
[[auto]]
action = "imap.move"
params = { folder = "Receipts" }

[[auto]]
action = "notify"
params = { urgency = "normal" }
```

## Meeting invite
A calendar invitation, or a mail proposing a concrete meeting time.

```krantz-actions
[[auto]]
action = "calendar.tentative_hold"
params = { duration_minutes = 30 }

[[auto]]
action = "notify"
params = { urgency = "critical" }
```

## Newsletter
Bulk or promotional mail the user did not personally write.

```krantz-actions
[[auto]]
action = "imap.move"
params = { folder = "Newsletters" }
```

## Needs review
Anything that does not clearly fit another category, or that the model is
unsure about.

```krantz-actions
[[auto]]
action = "notify"
params = { urgency = "normal" }
```
