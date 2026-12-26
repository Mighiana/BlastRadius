# Plans written by real Terraform

Output of `terraform show -json` from Terraform 1.17.3 with AWS provider 6.75.0 (`_p6`) and 5.100.0 (`_p5`).
The projects are our own. No AWS account was used: the provider pointed only at a local emulator, and every
plan was made with `-refresh=false` against a state written by hand, or, for `import`, a state of the emulator. Provider credentials were removed; the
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
| `tag_for_each_p6.json`, `tag_module_p5.json` | A tag changes on `for_each` log groups, and on queues of a local module with `for_each` |
| `tag_for_each_condition_p6.json` | The same tag change beside a policy whose condition reads that tag |
| `tag_count_and_open_p5.json` | A tag changes on `count` log groups while a group opens SSH to everyone |
| `forget_sg_p6.json` | A `removed` block with `destroy = false` stops managing a security group |
| `forget_db_p5.json` | The same for a database |
| `forget_and_open_p6.json` | The same for a log group, while a group opens SSH to everyone |
| `import_noop_p5.json` | An existing log group is imported unchanged |
| `import_changed_p6.json` | An existing log group is imported and its retention changes |
| `import_and_public_p5.json` | A log group is imported unchanged while a new bucket policy allows everyone |
| `group_description_p6.json`, `group_vpc_p5.json` | A security group gets another `description`, or another `vpc_id`, so it is replaced |
| `group_description_and_open_p6.json` | The same `description` change, while the group opens SSH to everyone |
