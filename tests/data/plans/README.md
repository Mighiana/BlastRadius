# Plans written by Terraform

Real output of `terraform show -json` (Terraform 1.17, AWS provider 5.100), made against a
local AWS emulator. No AWS account was used. Provider settings and sensitivity marks were removed.

| File | Content |
| --- | --- |
| `modules_new.json` | First plan: modules, `for_each`, `count`, SSH open, every ID still unknown |
| `modules_change.json` | Same project after apply; the only change opens SSH to everyone |
| `each_key_new.json` | First plan where `for_each` resources refer to each other through `each.key` |
| `close_ssh.json` | Applied project with an open SSH rule, a bucket policy and an attached policy; the plan closes SSH |
