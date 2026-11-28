+++
version = 1
default_category = "needs-review"
confidence_threshold = 0.75
+++
## Invoice
A vendor bill.
```krantz-actions
[[auto]]
action = "imap.move"
params = { folder = "Receipts" }
[[auto]]
action = "notify"
params = { urgency = "normal" }
```
## Needs review
Anything else.
```krantz-actions
[[auto]]
action = "notify"
```
