# Online 2: Web Security (SQL Injection, Stored XSS, XSS-to-CSRF)

Attacks a deliberately vulnerable Student Portal web app running locally. The login form is injectable, which is used to enumerate the database, read every student's marks, plant a stored XSS payload, and chain that XSS into a CSRF request against the Student Chat service.

## Files

- `2105114.sql` - my solution: the injection payloads for each task, with the recovered data and notes.

## Tasks covered

1. Student enumeration - UNION-based injection reads the schema, tables and columns, then lists every student ID and name.
2. Marks extraction - pulls each student's total_marks and computes the average (79.283...).
3. Stored XSS - a stacked UPDATE writes a script into the victim's own last_name, which fires when they view their profile.
4. XSS to CSRF - the injected script makes the victim's browser POST to Student Chat with their own credentials.
5. Victim chat message - the chain posts a message under the victim's account stating the correct average.
6. Bonus (cover tracks) - deletes only the attacker account's rows from the log table, leaving every other student's evidence intact.

## Note on the lab files

The provided target (`Online_B2.zip`: a 308 MB Docker image tar, the spec PDF, and `compose.yaml`) is not included. The archive is password-protected, and the image tar is well over GitHub's upload limit. Only my own solution is kept here.
