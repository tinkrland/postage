# prototype-node

the first spike: the same three surfaces written in node with `node:sqlite`, used to
validate the provider adapter shapes and the dns read-modify-write path before the python
service existed. it is kept for reference only. `src/` (python) is the backend; nothing in
this folder is imported by it, and it is not covered by `tests/`.
