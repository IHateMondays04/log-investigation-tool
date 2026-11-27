# Security Log Investigation Tool

COMP H2702 Scripting for Cybersecurity - Individual Project (Scenario A)
Aaron Collier Jordan - A00039163

## About

This Python script reads the firewall log and authentication log supplied with the project and turns them into a short investigation summary. It counts allowed and blocked traffic, failed logins and account lockouts, finds the IPs causing the most trouble and gives each suspicious IP a risk level (LOW, MEDIUM or HIGH). Broken lines in the logs are skipped and listed instead of crashing the script.

## Requirements

- Python 3 (tested with Python 3.13)
- No extra packages. Only csv, os and re are used, which come with Python, so there is no requirements.txt.

## Files

- `log_investigator.py` - the script
- `data/` - the supplied logs: `firewall.log`, `authentication.log`, `suspicious_ips.txt` and the dataset `README.txt`
- `output/` - created when the script runs: `summary.txt` and `findings.csv`

## How to run

Open a terminal in this folder and run:

```
python3 log_investigator.py
```

(On Windows use `python log_investigator.py`.)

The summary is printed in the terminal and saved to `output/summary.txt`. The ranked findings are saved to `output/findings.csv`, which opens in Excel.

## Risk levels

Each IP with blocked traffic or failed logins gets points:

- 10 or more failed logins: +2
- caused an account lockout: +2
- logged in successfully after 10 or more failed logins: +3
- 20 or more blocked connections: +2
- blocked on 10 or more different ports: +2
- on the suspicious IP list: +1

5 or more points is HIGH, 3 to 4 is MEDIUM and 1 to 2 is LOW. The limits are at the top of the script and can be changed. A high score means the IP should be looked at first, it does not prove it is malicious.

## Error handling

- If a log file is missing, the script says so and carries on with the other log. If both are missing it stops.
- If `suspicious_ips.txt` is missing it gives a warning and carries on without it.
- Broken lines (missing fields, bad time, `not_an_ip`, `notaport`, unknown actions) are skipped and listed with their line numbers.
- If the output files can't be saved, an error message is shown instead of a crash.

## Data

The logs are synthetic teaching data from the module. The public looking IPs are documentation ranges. The script only reads the files, it does not contact any IP address.
