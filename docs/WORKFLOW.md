# Repository Workflow

These rules govern all work in this repository and carry across conversations.

1. Work only on branch `main`. Do not create branches or pull requests.
2. Follow the task instructions exactly. Do not change code outside the requested scope.
3. If blocked, send one concise report containing the command executed and the exact error text. Do not propose a workaround involving another branch.
4. Report only after every job in the latest CI run has completed. Include each run ID and the conclusion of every job.
5. Tests must retain the sabotage pattern: demonstrate the failing test first, then restore the intended behavior identically and compare blob hashes.
6. Do not reconstruct or invent code that is absent. If something is missing, report it.
7. `engine/artifact_store.py` and `verification/independent_report_verifier.py` are byte-for-byte imports. Do not modify them during merges. If a conflict occurs, retain the version on `main` and report it.
