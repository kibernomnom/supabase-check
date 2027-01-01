# Cross-user check: private_notes

User A sees 6 row(s), user B sees 6 row(s).

**LEAK:** 6 row(s) are visible to both users: [1, 2, 3, 4, 5, 6].
This means a logged-in user can read another user's data.
The RLS policy is enabled but not actually scoped per user (often a `using (true)` select policy).

Fix: drop the broad policy and scope reads to the owner, e.g.
```sql
using (auth.uid() = user_id)
```
