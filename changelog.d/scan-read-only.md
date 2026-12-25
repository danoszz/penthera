section: Security

- **A URL scan could delete or overwrite data in the app it checked.** If the app published an
  OpenAPI file that lists `DELETE`, `PUT` or `PATCH` on a route with an id, the access check
  sent those requests with the ids 1, 2, 999, 0 and admin. It happened in every profile,
  with your sign-in token if you gave one, in every version up to 2.6.0. The check now only reads.
  A second limit in the HTTP client refuses every method that can change data, unless you
  choose an active scan. Only `--adaptive` and templates you bring can still send `DELETE`.
  If you scanned an app with such a file, check its records with those ids.
