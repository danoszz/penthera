section: Fixed
docs: none, the preview server only fails differently when a file cannot be read

- **`site/serve.mjs` no longer crashes on an unreadable file.** A read error after the headers were sent had no listener and ended the preview server; it now closes that one response and keeps serving.
