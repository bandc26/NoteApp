# Class 11 – CSRF

## 1. Objective

The goal of this lab is to understand Cross-Site Request Forgery (CSRF) in NotesApp and protect grade updates with CSRF tokens.

## 2. Before the fix

NotesApp relied on the authentication cookie without checking whether a grade update was intentionally submitted by the teacher.

The first screenshot shows Eve's Mathematics grade (note ID 10) at 20.0 with the comment `Perfect work.`

![Teacher dashboard before the fix](figure1_teacher_form.png)

The CSRF test shows the same note at 20.0 with the comment `CSRF test`.

![CSRF test result](figure2_browser_csrf.png)

## 3. Fix

CSRF protection requires a secure token in legitimate forms. The server checks the token before accepting protected POST requests and rejects requests that do not provide a valid token.

## 4. Verification

### Forged request rejected

After the fix, a request without a CSRF token returned HTTP 403 with the message `CSRF validation failed`.

![CSRF request blocked](figure3_csrf_blocked.png)

### Normal grade update

The normal update still worked. Eve's Mathematics grade was changed to 15.5, with the comment `Normal update after CSRF fix.`

![Normal grade update](figure4_normal_update.png)

## 5. Conclusion

Authentication alone is not enough to prevent CSRF. CSRF tokens help reject unwanted requests while allowing normal grade updates to work.
