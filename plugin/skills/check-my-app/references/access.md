# Who may open what

The question: what happens when someone skips the page and asks the server directly? A hidden button protects
nothing. Only a check on the server counts.

## Server routes and actions

List every route and server action that reads or changes something. For each, answer two separate questions:

1. **Is someone signed in?** The server checks a session or token before it does the work.
2. **Is it theirs?** The query is limited to the signed-in person, or the code compares the owner. This is
   the one that is missing most often. `find the invoice by id` is open to every user; `find the invoice
   by id and by this user` is not.

Also look at:

- Actions that a framework turns into routes, such as functions marked `"use server"`. They need their own
  check, also when the page around them has one.
- Admin pages where only the menu is hidden.
- A check in middleware only. Compare the pattern it covers with the real routes, and see
  if the route or the data layer checks again.
- A user id, role or plan that comes from the request. The server should take it from the session.
- An update that copies the whole request into a record. A user could then set `role`, `credits` or
  `owner_id` for themselves.
- Lists, exports, search and count routes. They leak as much as the detail page.
- Answers that contain more than the page shows, such as whole user records.
- Old, test and debug routes that still work.

## The database

- **Supabase and other Postgres with row rules.** For every table: is row level security on, and what does each
  policy say? `using (true)` on private data opens it to everyone the policy names. Check reading, adding,
  changing and deleting apart. An update rule without `with check` uses its `using` rule for the new
  row too, so that alone is no finding. Look for a `with check` that is looser than `using`, such as `true`,
  and for a `using` rule that never asks who owns the row. Look at storage buckets, views and `security definer` functions too.
- **The service key** (`service_role`, `sb_secret_`) skips all rules. It belongs in server code only, and each use needs its own
  owner check.
- **Firebase.** Read the rules file for `allow read, write: if true`, for rules that only ask if someone is
  signed in, and for test rules with a date.
- If the rules are not in the project, you cannot know them. Put this under Not checked and tell
  the user where to look.

## Sign-in and sessions

- Passwords are hashed with a slow method made for it (argon2, bcrypt, scrypt), not encrypted and not hashed with
  a fast one such as MD5 or SHA-256.
- A signed token is verified, not only decoded. The signing secret is long, random and not in the code.
- Session cookies are `HttpOnly`, `Secure` and have `SameSite`.
- Reset and invite links are random, expire and work once.
- Sign-in through another service checks the `state` value, and only returns people to addresses of the app itself.
- Tries to sign in are limited.
- Cross-site rules do not combine "any site" with cookies.

## Files

- Private uploads are not in a public folder or bucket, and links to them expire or check the owner.
- Names from the user are not used as a path.

## Often harmless

- Routes that are meant to be open: the home page, a health check, sign-in itself, a public blog.
- A shared wrapper that does the check. Open it, make sure it stops the request and not only notes it, and
  then drop the finding.
