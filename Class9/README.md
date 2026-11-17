# Class 9 — Injection Fix

## Task

The goal was to test and fix SQL injection and command injection vulnerabilities in NotesApp.

## 1. SQL Injection

I tested the login page using `admin' --` as the username and `anything` as the password.

The login failed because the application still checked the password separately.

I fixed the SQL query by using a parameterized query instead of joining strings.

After the fix, the injected username was still rejected.

## 2. Command Injection

I logged in as admin and tested the ping function with:

`127.0.0.1; id`

The application executed the extra command and returned `uid=0(root)`.

![Command Injection Before Fix](./figure2_command_injection_before.png)

## 3. Fix

I updated the `admin_ping()` function in `web/app.py`.

I replaced `shell=True` and the command string with a list of arguments:

`subprocess.run(["ping", "-c", "1", host], ...)`

After rebuilding the application, I tested the same input again. The extra command was no longer executed.

![Command Injection After Fix](./figure3_command_injection_after.png)

I also tested a normal ping to `127.0.0.1`, and it still worked.

![Normal Ping](./figure4_valid_ping.png)

## Result

Both injection vulnerabilities were fixed. The malicious inputs no longer worked, and the normal functions were still available.