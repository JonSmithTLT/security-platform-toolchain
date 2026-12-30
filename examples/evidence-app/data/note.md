# Finding

`cargo_free` did not free the data of a box [E1]. The new version does.

| Field | Written by            |
| ----- | --------------------- |
| len   | cargo_set             |
| data  | cargo_set, cargo_free |

- [x] compare the two versions [E2]
- [ ] look for other callers of cargo_free
