# Class 12 — Secrets, Permissions and Docker

## Objective

In this lab, I fixed three NotesApp security flaws: leaked secrets (#12), unsafe file permissions (#6), and excessive Docker privileges (#13). I used my local NotesApp with the HTTPS Compose configuration.

## Part 1 — Finding leaked secrets

I used `git log --oneline -- web/config.py` to find the old configuration file. The file no longer existed in the current project, but it was still available in Git history.

![Git history](figure1_git_history.png)

I used `git show 9f1e9fe:web/config.py` to read the old configuration. It contained a database password, a JWT secret and a Flask session secret. A search for the old database password found four matches in three files: `docker-compose.yml`, `web/Dockerfile` and `web/app.py`.

![Old secrets in Git history](figure2_old_secrets.png)

The old secret values are hidden in the screenshots. Deleting a file does not remove its contents from Git history.

## Part 2 — Rotating secrets

I generated three new secrets and stored them in `.env`: `POSTGRES_PASSWORD`, `JWT_SECRET` and `SECRET_KEY`. I kept the existing comment encryption and HMAC keys so that previous data would still work.

I changed `docker-compose.yml` to use environment variables and removed the default passwords from `web/app.py`. I also changed the PostgreSQL role password using `psql` and `\password notesapp`.

After rebuilding the containers, Alice could still log in and see her grades and comments.

![Login after secret rotation](figure3_login_after_rotation.png)

I then tried connecting to PostgreSQL using the old password. The connection failed with `password authentication failed for user "notesapp"`. This shows that the old database password no longer works.

![Old password rejected](figure4_old_password_rejected.png)

## Part 3 — Permissions and Docker hardening

Before the fix, the web container ran as root. The configuration file had permission `0666`, and the password backup had permission `0777`. The Docker socket and the host project directory were also mounted in the container. I only checked their presence; I did not use the Docker socket.

![Permissions before the fix](figure5_permissions_before.png)

I changed `web/Dockerfile` to create a non-root user called `notesapp`. I removed the commands that created the configuration and password backup files. I set the log directory to `0750` and the log file to `0640`, with `notesapp` as the owner. I also removed both unnecessary mounts from the web service in `docker-compose.yml` and kept the database volume.

I rebuilt the application with:

```powershell
docker compose -f docker-compose.yml -f docker-compose.https.yml up -d --build
```

## Part 4 — Security verification

| Check | Before | After |
| --- | --- | --- |
| Web user | root (UID 0) | notesapp (UID 999) |
| Log directory | 0777 | 0750 |
| Log file | 0777 | 0640 |
| `/app/config.env` | 0666 | Not found |
| `/app/backups/users_backup.sql` | 0777 | Backup directory not found |
| `/var/run/docker.sock` | Present | Not found |
| `/host` | Present | Not found |

![Permissions after the fix](figure6_permissions_after.png)

I tried to create `/app/newfile` inside the web container. The result was `Permission denied`. The application user cannot write to this code directory.

I searched the current Git-tracked files for the three old secrets. The only match was an old JWT test value in `Class7/README.md`, not in the application configuration. The real `.env` file was ignored by Git and was not tracked. I created `.env.example` with empty values, including the two variables from earlier labs.

![Final security checks](figure7_final_security_check.png)

## Functional tests

### Student

Alice logged in and viewed her Computer Science grade (10.5) and Mathematics grade (11.0). Both comments were displayed correctly.

![Student dashboard](figure8_student_dashboard.png)

### Teacher

I logged in as `prof.turing` and updated Eve's Mathematics grade (note ID 10) to 15.0 with the comment `Class 12 security test.`. The new values appeared in the grades table.

![Teacher grade update](figure9_teacher_update.png)

### Admin

I used the admin server test to ping `127.0.0.1`. One packet was sent and one was received, with 0% packet loss.

![Admin ping](figure10_admin_ping.png)

| Functional test | Result |
| --- | --- |
| Student views grades | PASS |
| Teacher saves a grade | PASS |
| Admin pings localhost | PASS |

## Conclusion

The old database password was rejected, the web container ran as a non-root user, and the unnecessary files and mounts tested in this lab were removed. All three normal application tests passed. This lab shows why secret rotation and least privilege are important: if a vulnerability remains, limiting access can reduce its impact.

The old secrets remain in Git history, and the Git search only covers tracked files. The optional database port change was not made. Local untracked backups and the full Docker build context were not audited in this lab.
