# Offline 2: Side-Channel Timing Attack

Exploits a timing side channel to recover a secret 4-digit PIN from a verification server. The server checks the PIN digit by digit and returns early on the first wrong digit, so a correct prefix takes measurably longer to reject. By measuring the average response time for each candidate digit at each position, the exploit recovers the PIN one digit at a time.

## Files

| File | What it does |
|---|---|
| `2105114.py` | The completed exploit: averages timing samples per digit, recovers the PIN position by position, and saves per-position and combined timing charts |
| `template.py` | The starter template provided by the course |

The full task description is in the assignment PDF (`Side_Channel_Timing_Attack_Assignment`).

## How to run

```bash
pip install requests matplotlib

# 1. Start the target server for your platform (provided separately), e.g.
#    ./server_linux   |   ./server_mac   |   server_windows.exe
#    It listens on http://127.0.0.1:5000

# 2. Run the exploit
python3 2105114.py
```

Set `STUDENT_ID` to the last three digits of your student ID (here, `114`). The server uses it to pick the secret PIN.

## Output

- `position_1_timing.png` ... `position_4_timing.png` — one bar chart per PIN position, with the chosen digit highlighted.
- `combined_timing_analysis.pdf` — all four positions in a single figure.

## Note on the server binaries

The provided target servers (`server_linux`, `server_mac`, `server_windows.exe`) are not included here: `server_linux` is 135 MB, over GitHub's 100 MB upload limit, and the binaries are the provided target rather than my own work.
