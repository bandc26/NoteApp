# Class 10 — Stored XSS Fix

## Task

The goal was to test and fix a stored XSS vulnerability in NotesApp.

## 1. XSS Test

I logged in as a teacher and saved this comment on Alice's grade:

`<script>alert('XSS by Eve')</script>`

When Alice opened her dashboard, an alert appeared with the message "XSS by Eve".

This showed that the browser executed the script instead of displaying it as normal text.

![XSS Before Fix](./figure1_xss_before.png)

## 2. Fix

I updated two files:

- `web/templates/dashboard.html`
- `web/templates/teacher.html`

Both files had `{% autoescape false %}`, which disabled HTML escaping.

I removed it and kept only:

`<td>{{ n.comment }}</td>`

After rebuilding the application, the same comment appeared as text and the alert no longer appeared.

![XSS After Fix](./figure2_xss_after.png)

## 3. Normal Comment Test

I also tested a normal comment:

`score < 10 on part 1 & 2, see me`

The HTML response contained `&lt;` and `&amp;`, and the browser displayed the comment correctly.

![Normal Comment](./figure3_normal_comment.png)

## Result

The stored XSS vulnerability was fixed. Scripts in grade comments no longer execute, and normal comments still display correctly.