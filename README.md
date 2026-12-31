# supabase-check

Passive exposure check for Supabase apps: finds keys in frontend code and counts
rows readable without login. No row data is downloaded.

Run only against apps you own or have written permission to test.

    pip install httpx
    python3 sbcheck.py https://your-app.example --authorized

Demo: `demo.sql` + `index.html`. See `report-before.md` and `report-after.md`.

Sample report format (training target): [sample-report.md](sample-report.md)
