# Plans written by real Terraform

Output of `terraform show -json` from Terraform 1.17.3 with AWS provider 6.75.0 (`_p6`) and 5.100.0 (`_p5`).
The projects are our own. No AWS account was used: the provider pointed only at a local emulator, and every
plan was made with `-refresh=false` against a state written by hand. Provider credentials were removed; the
values marked sensitive were replaced by `placeholder-sensitive-N`.

| File | Change |
| --- | --- |
| `bucket_replaced_p6.json`, `bucket_replaced_p5.json` | A sensitive bucket is renamed, so it is replaced; its nested settings are unknown |
| `db_replaced_p6.json` | A new `username` replaces a database |
| `db_class_p5.json` | A database gets another `instance_class`, in place |
| `moved_into_module_p6.json` | A database moves into a local module with a `moved` block |
| `removed_destroy_p5.json` | A `removed` block with `destroy = true` deletes a sensitive bucket |
| `db_removed_p6.json` | A database is deleted |
| `region_changed_p6.json` | Only the region of the provider changes: Terraform shows no change at all |
| `sensitive_tag_p6.json` | A tag whose value is sensitive changes |
