# Secret keys, and what reaches the browser

The question: can a stranger copy something that opens an account, a database or a bill?

## Look for

- **Keys written in the code.** Search for names such as `secret`, `apiKey`, `password`, `private_key`
  and `connectionString`, next to a long value in quotes. Search too for the
  beginnings you know from payment, AI, cloud, code hosting and chat services, for private key blocks, and for
  database addresses with a password inside.
- **Secrets that are sent to the browser on purpose, by their name.** Web frameworks copy settings with a
  public prefix into the page: `NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`, `EXPO_PUBLIC_`, `NUXT_PUBLIC_`,
  `PUBLIC_`, `GATSBY_`. A secret behind such a name is public. Check the value's job, not only its
  name.
- **Server secrets used in browser code.** A file that runs in the browser, such as a client component or
  anything under a public folder, should not name an admin or service key.
- **An environment file that the ignore file does not cover.** Check the variants too, such as the one for
  production. An environment file on the user's own computer is normal when it is ignored, and is no finding. If it is
  not ignored, its values may be shared with everyone who can open the project. You cannot see the
  history, so say "may be leaked" and put the history under Not checked.
- **Keys that slip out sideways:** printed in logs, returned in an error message, placed in a web
  address, or included in a sample file with a real value.
- **A fallback secret.** Code such as "use the setting, or else the word `secret`" gives everyone the
  same sign-in secret when the setting is missing.

## Often harmless

Say nothing, or say why it is fine:

- Keys that are made to be public: a payment provider's publishable key (`pk_`), Supabase's `anon` or
  `sb_publishable_` key, a Firebase web key, an analytics id. What protects the data then is the database
  rule, so read that rule (see the access page).
- Example values, such as `your-key-here`, a row of the same letter, or a key in a test file that
  opens nothing.
- A name without a value: code that only reads a setting.

A key in a test file still counts when it has a live prefix.

## The fix

Move the value to a server setting without a public prefix, use it only in server code, and have the browser ask
the server. Then the user replaces the key at the service that issued it.
