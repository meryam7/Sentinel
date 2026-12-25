# Sample logs

Synthetic logs covering 14 days up to 20 December 2026. External addresses come from ranges reserved for documentation (RFC 5737), so no real host is involved.

| File | Format | Records |
|---|---|---|
| `access.log` | Combined access log, with 3 broken lines | 12,858 |
| `auth.log` | sshd through syslog | 538 |
| `firewall.log` | UFW | 559 |
| `application.jsonl` | JSON Lines | 964 |
| `sso_logins.csv` | CSV with country and session length | 261 |

`labels.csv` lists the injected activity, except one location change for the account `hana`. Do not import it: it is the answer key, and Sentinel never reads it.

`companies/` holds the same sign-ins as three imaginary companies would export them, to try field mapping: `northwind_activity.csv` (US dates), `atlas_connexions.csv` (French, semicolons, Windows encoding, separate date and time) and `contoso_report.xlsx` (title row and a repeated column name). They contain the same events, so importing a second one into the same workspace mostly adds duplicates.

Create a set ending now, for example for a live demonstration:

```bash
cd backend
python -m scripts.generate_samples --out ../samples
```
