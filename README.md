# supabase-check

Passive exposure check for Supabase apps: finds keys in frontend code and counts
rows readable without login. No row data is downloaded.

Run only against apps you own or have written permission to test.

    pip install httpx
    python3 sbcheck.py https://your-app.example --authorized

Demo: `demo.sql` + `index.html`. See `report-before.md` and `report-after.md`.

Sample report format (training target): [sample-report.md](sample-report.md)

## Cross-user check (authenticated users)

`sbcheck.py` only tests access before login. `crosscheck.py` signs in as two
real test users and checks whether one can read data the other inserted —
this catches an RLS policy that is enabled but not actually scoped per user
(e.g. `using (true)`).

    python3 crosscheck.py --url https://your-project.supabase.co \
      --anon-key your_publishable_key \
      --user-a userA@example.com passwordA \
      --user-b userB@example.com passwordB \
      --authorized

See `demo2.sql` for the broken policy, `cross-before.md` for the leak, and
`cross-after.md` after the fix.
