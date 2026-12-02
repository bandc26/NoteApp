# Class 13 — Login Rate Limiting

## 1. Before the fix

The login page did not limit failed login attempts (flaw #5). I tested the `alice` account on my local NotesApp. I entered a wrong password eight times and then logged in with the correct password. The log shows eight failures followed by a successful login.

![Login attempts before the fix](figure1_before_fix.png)

Without a limit, an attacker can keep guessing passwords. Password spraying is another risk: an attacker tries the same password on different accounts.

## 2. Limit attempts per account

I changed `web/app.py` to count failed login attempts for each username. The limit is five failures in a rolling 60-second window. When the limit is reached, the next login request returns HTTP 429 before checking the password.

The login page displays: “Too many attempts. Wait one minute.”

![Account blocked](figure2_account_blocked.png)

The log shows five failed attempts followed by a blocked attempt.

![Account limit logs](figure3_account_limit_logs.png)

After waiting, I could log in again and see Alice's grades.

![Login recovered](figure4_login_recovered.png)

## 3. Limit attempts per IP address

A limit per username alone does not stop someone from trying many different usernames. I added a second counter for the client IP address, with a limit of 20 failures in 60 seconds.

The app runs behind Nginx, so I added Werkzeug `ProxyFix` with `x_for=1` to read the client address forwarded by the trusted proxy. This assumes the web service is reached through that proxy, as in my local HTTPS setup.

I first used the Flask test client to set the IP counter to 20 and send one login request. The server returned HTTP 429. This checked the blocking condition directly.

![Initial IP limit test](figure5_ip_limit_test.png)

## 4. Final tests

I tested the account limit again after adding the IP limit. The browser still showed the warning after too many failed attempts.

![Final account limit test](figure6_final_account_blocked.png)

After the waiting period, Alice could log in normally. Her grades and comments were still available.

![Successful login after the waiting period](figure7_final_login_success.png)

The application log records failed logins, blocked attempts and successful logins. Failed login entries now include the client IP address.

![Final application logs](figure8_final_logs.png)

I also tested the full IP counter using the Flask test client. I sent 21 login requests with different test usernames and the same invalid password from a simulated IP address. The first 20 requests returned HTTP 200 (the login page, not a successful login). The 21st returned HTTP 429. The counter contained 20 failures.

![Full IP limit test](figure9_ip_limit_full_test.png)

| Test | Result |
| --- | --- |
| Account limit after five failures | Blocked |
| Login after the waiting period | Successful |
| IP limit after 20 failures | HTTP 429 |
| Student dashboard after the fix | Works |

## 5. Test method and limitations

The original `guess.py` and `spray.py` scripts use HTTP and do not send a CSRF token. My NotesApp already uses HTTPS and CSRF protection from previous labs. I downloaded the original scripts but did not run them. Instead, I used manual browser tests and the Flask test client. The IP tests check the application logic directly, not the full network path through Nginx.

The counters are stored in memory, so they reset when the app restarts and are not shared between multiple workers. An attacker can also cause a temporary account lockout by sending wrong passwords for another user. A shared rate limiter, better monitoring and multi-factor authentication could improve this design.

## Conclusion

I added rate limits for both usernames and IP addresses. The tests show that repeated failed login attempts are blocked and normal users can log in again after the waiting period. The existing HTTPS and CSRF protection were kept in place.
