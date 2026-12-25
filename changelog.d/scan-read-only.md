section: Security

- **A URL scan could delete or overwrite data in the app it checked.** If the app published an
  OpenAPI file that lists `DELETE`, `PUT` or `PATCH` on a route with an id, the access check
  sent those requests with the ids 1, 2, 999, 0 and admin. It happened in every profile,
  with your sign-in token if you gave one, in every version up to 2.6.0. The check now sends
  only `GET`. A second limit in the HTTP client refuses `PUT`, `PATCH` and `DELETE` in every scan
  except `--adaptive` and templates you bring, and in a default scan every `POST` except one
  invalid login and one GraphQL schema query. If you scanned an app with such a file, check
  its records with those ids.
- **A default URL scan leaves routes that name an action alone**, such as `/api/cron/cleanup` or
  `/users/{id}/delete`: some apps act on a plain visit. It doesn't guess such addresses, doesn't
  visit the ones in the app's OpenAPI file or `robots.txt`, and tries no parameters such as
  `action` or `delete`. The report names the routes it left out, and a finding on such a route in
  an older report counts as not checked again, never as resolved. It goes by the name, and it
  follows the redirects your app sends, so prefer a staging copy.
- An OpenAPI file with an empty method entry no longer stops the scan.
